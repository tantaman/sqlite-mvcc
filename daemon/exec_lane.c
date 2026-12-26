/*
 * daemon/exec_lane.c — Generic Colocated Execution Lane Bridge (`libsqlite_mvcc` <-> `mvcc_exec_lane_*`).
 *
 * Responsibilities:
 *  - Per-thread cached `db_worker` + bounded LRU of `(db_engine* -> db_conn* + 64 prepared db_stmt*s)`,
 *    so steady-state colocated queries skip `db_conn_open`, SQL lexing/parsing, AST construction,
 *    and query planning (`RtStmt` keeps its parsed AST, `SqlPipeline`, `SqlPoint`, and `SqlWritePlan`).
 *  - Synchronous cross-thread eviction via `daemon_exec_lane_evict_engine_c(eng_ptr)` right before
 *    `db_engine_close`, plus full cleanup via `pthread_key_t` destructor on thread exit.
 *  - Hardened SQLite authorizer (blocks ATTACH, DETACH, PRAGMA, branch DDL; blocks all writes
 *    when `readonly_token` or `mode == "read"`). Cached statements track `ro_authorized` so a
 *    write statement prepared under a read-write token can NEVER be reused by a read-only caller.
 *  - Cooperative `db_step` loop respecting `DB_WAIT_IO` (polling `db_worker_poll`), `DB_YIELD`
 *    (cooperative fiber time-slice), and `stmt_timeout_ms` deadline (`sqlite3_interrupt`).
 *  - Zero-JSON typed parameter binding (`ExecLaneSqlParam`) and typed cell delivery (`ExecLaneResultSink`).
 */

#define _POSIX_C_SOURCE 200809L
#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#endif

#include "exec_lane.h"
#include "../include/mvcc_sqlite.h"

#include <limits.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* =========================================================================
 * Cache Bounds, Global Atomic Stats & Thread-Local Connection/Stmt Registry
 * ========================================================================= */

#define EXEC_LANE_CONN_CACHE_CAP   16u    /* max idle tenant db_conn* cached per worker thread */
#define EXEC_LANE_STMT_CACHE_CAP   64u    /* max prepared db_stmt* cached per tenant db_conn* */
#define EXEC_LANE_MAX_CACHED_SQL   16384u /* skip caching abnormally large dynamic SQL text */

static _Atomic int32_t  g_cache_enabled    = 1;
static _Atomic uint64_t g_conn_hits        = 0;
static _Atomic uint64_t g_conn_misses      = 0;
static _Atomic uint64_t g_conn_evictions   = 0;
static _Atomic uint64_t g_stmt_hits        = 0;
static _Atomic uint64_t g_stmt_misses      = 0;
static _Atomic uint64_t g_stmt_evictions   = 0;
static _Atomic uint64_t g_stmt_stale_retry = 0;

typedef struct ExecLaneCachedStmt {
    uint64_t sql_hash;
    size_t   sql_len;
    char    *sql;
    db_stmt *stmt;
    size_t   bound_params;
    bool     ro_authorized;
    uint64_t last_used;
} ExecLaneCachedStmt;

typedef struct ExecLaneCachedConn {
    void               *eng_ptr;
    db_conn            *conn;
    ExecLaneCachedStmt  stmts[EXEC_LANE_STMT_CACHE_CAP];
    size_t              stmt_count;
    uint64_t            stmt_lru_seq;
    uint64_t            last_used;
} ExecLaneCachedConn;

typedef struct ExecLaneThreadState {
    pthread_mutex_t             mu;
    db_worker                  *worker;
    ExecLaneCachedConn         *conns[EXEC_LANE_CONN_CACHE_CAP];
    size_t                      conn_count;
    uint64_t                    conn_lru_seq;
    struct ExecLaneThreadState *next;
} ExecLaneThreadState;

/* Lock ordering (strictly enforced to prevent deadlocks):
 *   1. `g_reg_mu`
 *   2. `ts->mu`
 * Never acquire `g_reg_mu` while holding `ts->mu`. */
static pthread_mutex_t      g_reg_mu = PTHREAD_MUTEX_INITIALIZER;
static ExecLaneThreadState *g_reg_head = NULL;

static pthread_once_t g_tl_key_once = PTHREAD_ONCE_INIT;
static pthread_key_t  g_tl_key;

static uint64_t fnv1a_64(const uint8_t *data, size_t len) {
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < len; i++) {
        h ^= (uint64_t)data[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static bool tail_is_empty(const char *tail, const char *sql_end) {
    if (!tail) return true;
    while (tail < sql_end && *tail != '\0') {
        char ch = *tail;
        if (ch != ' ' && ch != '\t' && ch != '\r' && ch != '\n' && ch != ';') {
            return false;
        }
        tail++;
    }
    return true;
}

static void cached_stmt_destroy(ExecLaneCachedStmt *e) {
    if (!e) return;
    if (e->stmt) {
        db_finalize(e->stmt);
        e->stmt = NULL;
    }
    free(e->sql);
    e->sql = NULL;
    e->sql_len = 0;
}

static void cached_conn_destroy(ExecLaneCachedConn *cc) {
    if (!cc) return;
    for (size_t i = 0; i < cc->stmt_count; i++) {
        cached_stmt_destroy(&cc->stmts[i]);
    }
    cc->stmt_count = 0;
    if (cc->conn) {
        sqlite3 *raw = db_conn_sqlite3(cc->conn);
        if (raw) {
            sqlite3_set_authorizer(raw, NULL, NULL);
        }
        db_rollback(cc->conn);
        db_conn_close(cc->conn);
        cc->conn = NULL;
    }
    free(cc);
}

static void destroy_tl_state(void *ptr) {
    ExecLaneThreadState *ts = (ExecLaneThreadState *)ptr;
    if (!ts) return;

    /* Unlink from global registry before freeing any per-thread resources. */
    pthread_mutex_lock(&g_reg_mu);
    ExecLaneThreadState **cur = &g_reg_head;
    while (*cur) {
        if (*cur == ts) {
            *cur = ts->next;
            break;
        }
        cur = &(*cur)->next;
    }
    pthread_mutex_unlock(&g_reg_mu);

    /* Close all cached tenant connections and prepared statements before destroying db_worker. */
    pthread_mutex_lock(&ts->mu);
    size_t n = ts->conn_count;
    ExecLaneCachedConn *local[EXEC_LANE_CONN_CACHE_CAP];
    for (size_t i = 0; i < n; i++) {
        local[i] = ts->conns[i];
        ts->conns[i] = NULL;
    }
    ts->conn_count = 0;
    pthread_mutex_unlock(&ts->mu);

    for (size_t i = 0; i < n; i++) {
        cached_conn_destroy(local[i]);
    }

    if (ts->worker) {
        db_worker_destroy(ts->worker);
        ts->worker = NULL;
    }
    pthread_mutex_destroy(&ts->mu);
    free(ts);
}

static void init_tl_key(void) {
    pthread_key_create(&g_tl_key, destroy_tl_state);
}

static ExecLaneThreadState *get_tl_state(uint64_t time_slice_us) {
    pthread_once(&g_tl_key_once, init_tl_key);
    ExecLaneThreadState *ts = (ExecLaneThreadState *)pthread_getspecific(g_tl_key);
    if (!ts) {
        db_worker *w = db_worker_create_async(1000, 0);
        if (!w) return NULL;
        ts = (ExecLaneThreadState *)calloc(1, sizeof(*ts));
        if (!ts) {
            db_worker_destroy(w);
            return NULL;
        }
        pthread_mutex_init(&ts->mu, NULL);
        ts->worker = w;

        pthread_mutex_lock(&g_reg_mu);
        ts->next = g_reg_head;
        g_reg_head = ts;
        pthread_mutex_unlock(&g_reg_mu);

        pthread_setspecific(g_tl_key, ts);
    }
    db_worker_set_time_slice(ts->worker, time_slice_us);
    return ts;
}

static ExecLaneCachedConn *tl_checkout_conn(ExecLaneThreadState *ts, void *eng_ptr, bool cache_on) {
    if (cache_on) {
        pthread_mutex_lock(&ts->mu);
        for (size_t i = 0; i < ts->conn_count; i++) {
            if (ts->conns[i] && ts->conns[i]->eng_ptr == eng_ptr) {
                ExecLaneCachedConn *hit = ts->conns[i];
                ts->conns[i] = ts->conns[ts->conn_count - 1];
                ts->conns[ts->conn_count - 1] = NULL;
                ts->conn_count--;
                pthread_mutex_unlock(&ts->mu);
                atomic_fetch_add_explicit(&g_conn_hits, 1, memory_order_relaxed);
                return hit;
            }
        }
        pthread_mutex_unlock(&ts->mu);
    }

    atomic_fetch_add_explicit(&g_conn_misses, 1, memory_order_relaxed);
    db_conn *conn = NULL;
    int rc = db_conn_open((db_engine *)eng_ptr, ts->worker, &conn);
    if (rc != DB_OK || !conn) {
        return NULL;
    }
    ExecLaneCachedConn *cc = (ExecLaneCachedConn *)calloc(1, sizeof(*cc));
    if (!cc) {
        db_conn_close(conn);
        return NULL;
    }
    cc->eng_ptr = eng_ptr;
    cc->conn = conn;
    return cc;
}

static void tl_checkin_conn(ExecLaneThreadState *ts, ExecLaneCachedConn *cc, bool reusable) {
    if (!cc) return;
    if (cc->conn) {
        sqlite3 *raw = db_conn_sqlite3(cc->conn);
        if (raw) {
            sqlite3_set_authorizer(raw, NULL, NULL);
        }
        /* Always roll back any uncommitted transaction so no MVCC snapshot sits idle. */
        db_rollback(cc->conn);
    }

    if (!reusable || !atomic_load_explicit(&g_cache_enabled, memory_order_relaxed)) {
        cached_conn_destroy(cc);
        return;
    }

    ExecLaneCachedConn *evicted = NULL;
    pthread_mutex_lock(&ts->mu);
    cc->last_used = ++ts->conn_lru_seq;
    if (ts->conn_count < EXEC_LANE_CONN_CACHE_CAP) {
        ts->conns[ts->conn_count++] = cc;
    } else {
        /* Evict oldest idle tenant connection on this thread. */
        size_t victim = 0;
        for (size_t i = 1; i < ts->conn_count; i++) {
            if (ts->conns[i]->last_used < ts->conns[victim]->last_used) {
                victim = i;
            }
        }
        evicted = ts->conns[victim];
        ts->conns[victim] = cc;
    }
    pthread_mutex_unlock(&ts->mu);

    if (evicted) {
        atomic_fetch_add_explicit(&g_conn_evictions, 1, memory_order_relaxed);
        cached_conn_destroy(evicted);
    }
}

void daemon_exec_lane_evict_engine_c(uint8_t *eng_ptr) {
    if (!eng_ptr) return;
    void *target = (void *)eng_ptr;

    /* Collect evicted connections outside locks before calling db_finalize/db_conn_close. */
    ExecLaneCachedConn *stack_buf[64];
    ExecLaneCachedConn **evicted = stack_buf;
    size_t cap = 64;
    size_t count = 0;

    pthread_mutex_lock(&g_reg_mu);
    for (ExecLaneThreadState *ts = g_reg_head; ts != NULL; ts = ts->next) {
        pthread_mutex_lock(&ts->mu);
        size_t i = 0;
        while (i < ts->conn_count) {
            if (ts->conns[i] && ts->conns[i]->eng_ptr == target) {
                ExecLaneCachedConn *cc = ts->conns[i];
                ts->conns[i] = ts->conns[ts->conn_count - 1];
                ts->conns[ts->conn_count - 1] = NULL;
                ts->conn_count--;

                if (count == cap) {
                    size_t next_cap = cap * 2;
                    ExecLaneCachedConn **grown = (ExecLaneCachedConn **)malloc(next_cap * sizeof(*grown));
                    if (grown) {
                        memcpy(grown, evicted, count * sizeof(*grown));
                        if (evicted != stack_buf) free(evicted);
                        evicted = grown;
                        cap = next_cap;
                    }
                }
                if (count < cap) {
                    evicted[count++] = cc;
                } else {
                    /* OOM fallback: destroy inline rather than leaking the connection. */
                    cached_conn_destroy(cc);
                }
            } else {
                i++;
            }
        }
        pthread_mutex_unlock(&ts->mu);
    }
    pthread_mutex_unlock(&g_reg_mu);

    if (count > 0) {
        atomic_fetch_add_explicit(&g_conn_evictions, (uint64_t)count, memory_order_relaxed);
        for (size_t i = 0; i < count; i++) {
            cached_conn_destroy(evicted[i]);
        }
    }
    if (evicted != stack_buf) {
        free(evicted);
    }
}

void daemon_exec_lane_cache_stats_c(DaemonExecLaneCacheStats *out) {
    if (!out) return;
    out->conn_hits          = atomic_load_explicit(&g_conn_hits, memory_order_relaxed);
    out->conn_misses        = atomic_load_explicit(&g_conn_misses, memory_order_relaxed);
    out->conn_evictions     = atomic_load_explicit(&g_conn_evictions, memory_order_relaxed);
    out->stmt_hits          = atomic_load_explicit(&g_stmt_hits, memory_order_relaxed);
    out->stmt_misses        = atomic_load_explicit(&g_stmt_misses, memory_order_relaxed);
    out->stmt_evictions     = atomic_load_explicit(&g_stmt_evictions, memory_order_relaxed);
    out->stmt_stale_retries = atomic_load_explicit(&g_stmt_stale_retry, memory_order_relaxed);
}

void daemon_exec_lane_cache_reset_stats_c(void) {
    atomic_store_explicit(&g_conn_hits, 0, memory_order_relaxed);
    atomic_store_explicit(&g_conn_misses, 0, memory_order_relaxed);
    atomic_store_explicit(&g_conn_evictions, 0, memory_order_relaxed);
    atomic_store_explicit(&g_stmt_hits, 0, memory_order_relaxed);
    atomic_store_explicit(&g_stmt_misses, 0, memory_order_relaxed);
    atomic_store_explicit(&g_stmt_evictions, 0, memory_order_relaxed);
    atomic_store_explicit(&g_stmt_stale_retry, 0, memory_order_relaxed);
}

void daemon_exec_lane_cache_set_enabled_c(int32_t enabled) {
    atomic_store_explicit(&g_cache_enabled, enabled ? 1 : 0, memory_order_relaxed);
}

static uint64_t mono_now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

/* =========================================================================
 * Per-Call Execution Context & Hardened SQL Authorizer
 * ========================================================================= */

typedef struct ExecLaneSqlCtx {
    db_worker          *worker;
    ExecLaneCachedConn *cached_conn;
    db_conn            *conn;
    bool                readonly_enforced;
    bool                tx_readonly;
    bool                cache_enabled;
    bool                poisoned;
    uint64_t            start_ms;
    uint64_t            daemon_timeout_ms;
    uint64_t            deadline_ms; /* 0 = no timeout */
} ExecLaneSqlCtx;

/* Action codes matching `include/mvcc_sqlite.h` */
#define EXEC_LANE_AUTH_DELETE      9
#define EXEC_LANE_AUTH_INSERT      18
#define EXEC_LANE_AUTH_READ        20
#define EXEC_LANE_AUTH_SELECT      21
#define EXEC_LANE_AUTH_UPDATE      23
#define EXEC_LANE_AUTH_FUNCTION    31
#define EXEC_LANE_AUTH_RECURSIVE   33

static int exec_lane_authorizer(void *ud, int action,
                                const char *arg1, const char *arg2,
                                const char *dbname, const char *trigger) {
    (void)arg1;
    (void)arg2;
    (void)dbname;
    (void)trigger;
    const ExecLaneSqlCtx *ctx = (const ExecLaneSqlCtx *)ud;
    /* Strict allowlist: colocated execution lane executes compiled SELECT/DML only.
     * Transaction lifecycle uses `db_begin`/`db_commit`/`db_rollback` directly, so SQL
     * TRANSACTION, SAVEPOINT, PRAGMA, ATTACH, DETACH, DDL, VACUUM, and MVCC_BRANCH are all denied. */
    if (!ctx || ctx->readonly_enforced || ctx->tx_readonly) {
        switch (action) {
            case EXEC_LANE_AUTH_SELECT:
            case EXEC_LANE_AUTH_READ:
            case EXEC_LANE_AUTH_FUNCTION:
            case EXEC_LANE_AUTH_RECURSIVE:
                return SQLITE_OK;
            default:
                return SQLITE_DENY;
        }
    }
    switch (action) {
        case EXEC_LANE_AUTH_SELECT:
        case EXEC_LANE_AUTH_READ:
        case EXEC_LANE_AUTH_FUNCTION:
        case EXEC_LANE_AUTH_RECURSIVE:
        case EXEC_LANE_AUTH_INSERT:
        case EXEC_LANE_AUTH_UPDATE:
        case EXEC_LANE_AUTH_DELETE:
            return SQLITE_OK;
        default:
            return SQLITE_DENY;
    }
}

static void report_sink_error(const ExecLaneResultSink *sink, const char *code, const char *msg) {
    if (!sink || !sink->set_error) return;
    if (!code) code = "SQL_ERROR";
    if (!msg)  msg  = "database error";
    sink->set_error(sink->ctx, (const uint8_t *)code, strlen(code),
                    (const uint8_t *)msg, strlen(msg));
}

static const char *map_rc_to_code(int rc, int errc, bool readonly_enforced) {
    int eff = (errc != 0) ? errc : rc;
    if (rc == DB_CONFLICT || eff == DB_CONFLICT ||
        eff == SQLITE_BUSY || eff == SQLITE_BUSY_SNAPSHOT || eff == SQLITE_LOCKED) {
        return "CONFLICT";
    }
    if (eff == SQLITE_INTERRUPT) {
        return "TIMEOUT";
    }
    if (eff == SQLITE_READONLY || (eff == SQLITE_AUTH && readonly_enforced)) {
        return "READONLY";
    }
    if (eff == SQLITE_AUTH) {
        return "FORBIDDEN";
    }
    return "SQL_ERROR";
}

static bool deadline_exceeded(const ExecLaneSqlCtx *ctx) {
    return ctx && ctx->deadline_ms > 0 && mono_now_ms() >= ctx->deadline_ms;
}

static void vtable_set_timeout_ms(void *ud, uint64_t req_timeout_ms) {
    ExecLaneSqlCtx *ctx = (ExecLaneSqlCtx *)ud;
    if (!ctx || req_timeout_ms == 0) return;
    uint64_t eff = req_timeout_ms;
    if (ctx->daemon_timeout_ms > 0 && eff > ctx->daemon_timeout_ms) {
        eff = ctx->daemon_timeout_ms;
    }
    if (UINT64_MAX - ctx->start_ms < eff) {
        ctx->deadline_ms = UINT64_MAX;
    } else {
        ctx->deadline_ms = ctx->start_ms + eff;
    }
}

static int32_t vtable_check_deadline(void *ud, const ExecLaneResultSink *sink) {
    ExecLaneSqlCtx *ctx = (ExecLaneSqlCtx *)ud;
    if (deadline_exceeded(ctx)) {
        ctx->poisoned = true;
        report_sink_error(sink, "TIMEOUT", "colocated execution exceeded timeout");
        return -1;
    }
    return 0;
}

static int32_t vtable_begin(void *ud, int32_t read_write, const ExecLaneResultSink *sink) {
    ExecLaneSqlCtx *ctx = (ExecLaneSqlCtx *)ud;
    if (!ctx || !ctx->conn) {
        report_sink_error(sink, "SQL_ERROR", "database connection not open");
        return -1;
    }
    if (deadline_exceeded(ctx)) {
        ctx->poisoned = true;
        report_sink_error(sink, "TIMEOUT", "colocated execution exceeded timeout");
        return -1;
    }
    if (read_write != 0 && ctx->readonly_enforced) {
        report_sink_error(sink, "READONLY", "read-only mode cannot begin a read-write transaction");
        return -1;
    }
    int mode = (read_write != 0) ? DB_READ_WRITE : DB_READ_ONLY;
    ctx->tx_readonly = (read_write == 0);
    int rc = db_begin(ctx->conn, mode);
    if (rc != DB_OK) {
        ctx->tx_readonly = false;
        int errc = db_errcode(ctx->conn);
        const char *msg = db_errmsg(ctx->conn);
        report_sink_error(sink, map_rc_to_code(rc, errc, ctx->readonly_enforced),
                          (msg && msg[0]) ? msg : "db_begin failed");
        return -1;
    }
    return 0;
}

static int32_t vtable_commit(void *ud, const ExecLaneResultSink *sink) {
    ExecLaneSqlCtx *ctx = (ExecLaneSqlCtx *)ud;
    if (!ctx || !ctx->conn) {
        report_sink_error(sink, "SQL_ERROR", "database connection not open");
        return -1;
    }
    if (deadline_exceeded(ctx)) {
        ctx->poisoned = true;
        report_sink_error(sink, "TIMEOUT", "colocated execution exceeded timeout");
        return -1;
    }
    int rc = db_commit(ctx->conn);
    if (rc != DB_OK) {
        int errc = db_errcode(ctx->conn);
        const char *msg = db_errmsg(ctx->conn);
        report_sink_error(sink, map_rc_to_code(rc, errc, ctx->readonly_enforced || ctx->tx_readonly),
                          (msg && msg[0]) ? msg : "db_commit failed");
        return -1;
    }
    ctx->tx_readonly = false;
    return 0;
}

static int32_t vtable_rollback(void *ud, const ExecLaneResultSink *sink) {
    ExecLaneSqlCtx *ctx = (ExecLaneSqlCtx *)ud;
    if (!ctx || !ctx->conn) return 0;
    ctx->tx_readonly = false;
    int rc = db_rollback(ctx->conn);
    if (rc != DB_OK) {
        int errc = db_errcode(ctx->conn);
        const char *msg = db_errmsg(ctx->conn);
        report_sink_error(sink, map_rc_to_code(rc, errc, ctx->readonly_enforced),
                          (msg && msg[0]) ? msg : "db_rollback failed");
        return -1;
    }
    return 0;
}

/* =========================================================================
 * Statement Cache Lookup, Eviction & Insertion (Per-Conn Exclusive Ownership)
 * ========================================================================= */

static bool stmt_cache_take(ExecLaneCachedConn *cc, uint64_t sql_hash,
                            const uint8_t *sql_ptr, size_t sql_len,
                            size_t params_len, bool readonly_enforced,
                            db_stmt **out_stmt, bool *out_ro_auth) {
    for (size_t i = 0; i < cc->stmt_count; i++) {
        ExecLaneCachedStmt *e = &cc->stmts[i];
        if (e->sql_hash == sql_hash && e->sql_len == sql_len &&
            memcmp(e->sql, sql_ptr, sql_len) == 0) {
            /* Security invariant: a read-only caller may ONLY reuse a statement that was
             * authorized under `readonly_enforced == true` at prepare time. */
            if (readonly_enforced && !e->ro_authorized) {
                continue;
            }
            /* Binding safety invariant: if parameter count ever differs, evict & re-prepare. */
            if (e->bound_params != params_len) {
                cached_stmt_destroy(e);
                cc->stmts[i] = cc->stmts[cc->stmt_count - 1];
                memset(&cc->stmts[cc->stmt_count - 1], 0, sizeof(ExecLaneCachedStmt));
                cc->stmt_count--;
                atomic_fetch_add_explicit(&g_stmt_evictions, 1, memory_order_relaxed);
                return false;
            }
            *out_stmt = e->stmt;
            *out_ro_auth = e->ro_authorized;
            free(e->sql);
            cc->stmts[i] = cc->stmts[cc->stmt_count - 1];
            memset(&cc->stmts[cc->stmt_count - 1], 0, sizeof(ExecLaneCachedStmt));
            cc->stmt_count--;
            atomic_fetch_add_explicit(&g_stmt_hits, 1, memory_order_relaxed);
            return true;
        }
    }
    return false;
}

static void stmt_cache_put(ExecLaneCachedConn *cc, uint64_t sql_hash,
                           const uint8_t *sql_ptr, size_t sql_len,
                           size_t params_len, bool ro_authorized,
                           db_stmt *stmt) {
    /* Replace any existing entry with matching SQL (an `ro_authorized` entry strictly
     * subsumes a non-ro entry since read-only is a subset of read-write). */
    for (size_t i = 0; i < cc->stmt_count; i++) {
        ExecLaneCachedStmt *e = &cc->stmts[i];
        if (e->sql_hash == sql_hash && e->sql_len == sql_len &&
            (ro_authorized || !e->ro_authorized) &&
            memcmp(e->sql, sql_ptr, sql_len) == 0) {
            cached_stmt_destroy(e);
            cc->stmts[i] = cc->stmts[cc->stmt_count - 1];
            memset(&cc->stmts[cc->stmt_count - 1], 0, sizeof(ExecLaneCachedStmt));
            cc->stmt_count--;
            atomic_fetch_add_explicit(&g_stmt_evictions, 1, memory_order_relaxed);
            break;
        }
    }

    char *sql_copy = (char *)malloc(sql_len);
    if (!sql_copy) {
        db_finalize(stmt);
        return;
    }
    memcpy(sql_copy, sql_ptr, sql_len);

    size_t slot = cc->stmt_count;
    if (cc->stmt_count >= EXEC_LANE_STMT_CACHE_CAP) {
        slot = 0;
        for (size_t i = 1; i < cc->stmt_count; i++) {
            if (cc->stmts[i].last_used < cc->stmts[slot].last_used) {
                slot = i;
            }
        }
        cached_stmt_destroy(&cc->stmts[slot]);
        atomic_fetch_add_explicit(&g_stmt_evictions, 1, memory_order_relaxed);
    } else {
        cc->stmt_count++;
    }

    ExecLaneCachedStmt *dst = &cc->stmts[slot];
    dst->sql_hash      = sql_hash;
    dst->sql_len       = sql_len;
    dst->sql           = sql_copy;
    dst->stmt          = stmt;
    dst->bound_params  = params_len;
    dst->ro_authorized = ro_authorized;
    dst->last_used     = ++cc->stmt_lru_seq;
}

static bool is_potential_stale_schema_rc(int rc, int errc) {
    int eff = (errc != 0) ? errc : rc;
    if (rc == DB_CONFLICT || eff == DB_CONFLICT ||
        eff == SQLITE_BUSY || eff == SQLITE_BUSY_SNAPSHOT || eff == SQLITE_LOCKED ||
        eff == SQLITE_INTERRUPT || eff == SQLITE_READONLY || eff == SQLITE_AUTH ||
        (eff & 0xFF) == SQLITE_CONSTRAINT) {
        return false;
    }
    return eff == SQLITE_SCHEMA || eff == SQLITE_ERROR;
}

static int32_t vtable_execute(void *ud,
                              const uint8_t *sql_ptr, size_t sql_len,
                              const ExecLaneSqlParam *params_ptr, size_t params_len,
                              const ExecLaneResultSink *sink) {
    ExecLaneSqlCtx *ctx = (ExecLaneSqlCtx *)ud;
    if (!ctx || !ctx->conn || !sql_ptr || sql_len == 0) {
        report_sink_error(sink, "SQL_ERROR", "empty SQL statement");
        return -1;
    }
    if (sql_len > (size_t)INT_MAX || params_len > (size_t)INT_MAX ||
        (params_len > 0 && !params_ptr)) {
        report_sink_error(sink, "SQL_ERROR", "SQL statement or parameter list exceeds limits");
        return -1;
    }
    if (deadline_exceeded(ctx)) {
        ctx->poisoned = true;
        report_sink_error(sink, "TIMEOUT", "colocated execution exceeded timeout");
        return -1;
    }

    const bool eff_ro = ctx->readonly_enforced || ctx->tx_readonly;
    const bool eligible_for_cache = ctx->cache_enabled && ctx->cached_conn &&
                                    sql_len <= EXEC_LANE_MAX_CACHED_SQL;
    const uint64_t sql_hash = eligible_for_cache ? fnv1a_64(sql_ptr, sql_len) : 0;

    for (int attempt = 0; attempt < 2; attempt++) {
        db_stmt *stmt = NULL;
        bool from_cache = false;
        bool stmt_ro_auth = eff_ro;
        bool cacheable_after = eligible_for_cache;

        if (attempt == 0 && eligible_for_cache) {
            from_cache = stmt_cache_take(ctx->cached_conn, sql_hash, sql_ptr, sql_len,
                                         params_len, eff_ro,
                                         &stmt, &stmt_ro_auth);
        }

        if (!from_cache) {
            atomic_fetch_add_explicit(&g_stmt_misses, 1, memory_order_relaxed);
            const char *tail = NULL;
            int rc = db_prepare(ctx->conn, (const char *)sql_ptr, (int)sql_len, &stmt, &tail);
            if (rc != DB_OK || !stmt) {
                int errc = db_errcode(ctx->conn);
                const char *msg = db_errmsg(ctx->conn);
                report_sink_error(sink, map_rc_to_code(rc, errc, eff_ro),
                                  (msg && msg[0]) ? msg : "db_prepare failed");
                return -1;
            }
            if (tail != NULL && tail >= (const char *)sql_ptr &&
                !tail_is_empty(tail, (const char *)sql_ptr + sql_len)) {
                db_finalize(stmt);
                report_sink_error(sink, "SQL_ERROR", "multi-statement SQL is not allowed");
                return -1;
            }
            stmt_ro_auth = eff_ro;
        }

        for (size_t i = 0; i < params_len; i++) {
            int idx = (int)(i + 1);
            int brc = DB_OK;
            const ExecLaneSqlParam *p = &params_ptr[i];
            switch (p->kind) {
                case EXEC_LANE_VAL_NULL:
                    brc = db_bind_null(stmt, idx);
                    break;
                case EXEC_LANE_VAL_INT64:
                    brc = db_bind_int64(stmt, idx, p->i64_val);
                    break;
                case EXEC_LANE_VAL_DOUBLE:
                    brc = db_bind_double(stmt, idx, p->f64_val);
                    break;
                case EXEC_LANE_VAL_TEXT:
                    if (p->text_len > (size_t)INT_MAX) {
                        db_finalize(stmt);
                        report_sink_error(sink, "SQL_ERROR", "text parameter exceeds maximum length");
                        return -1;
                    }
                    brc = db_bind_text(stmt, idx,
                                       p->text_ptr ? (const char *)p->text_ptr : "",
                                       (int)p->text_len);
                    break;
                default:
                    brc = db_bind_null(stmt, idx);
                    break;
            }
            if (brc != DB_OK) {
                int errc = db_errcode(ctx->conn);
                const char *msg = db_errmsg(ctx->conn);
                db_finalize(stmt);
                report_sink_error(sink, map_rc_to_code(brc, errc, eff_ro),
                                  (msg && msg[0]) ? msg : "parameter bind failed");
                return -1;
            }
        }

        int ncols = db_column_count(stmt);
        if (ncols > 0 && sink) {
            sink->set_cols(sink->ctx, (size_t)ncols);
            for (int c = 0; c < ncols; c++) {
                const char *cname = db_column_name(stmt, c);
                if (cname) {
                    sink->set_col_name(sink->ctx, (size_t)c,
                                       (const uint8_t *)cname, strlen(cname));
                }
            }
        }

        size_t rows_emitted = 0;
        bool retry_fresh = false;
        for (;;) {
            if (deadline_exceeded(ctx)) {
                ctx->poisoned = true;
                sqlite3 *raw = db_conn_sqlite3(ctx->conn);
                if (raw) sqlite3_interrupt(raw);
                db_finalize(stmt);
                report_sink_error(sink, "TIMEOUT", "statement exceeded timeout");
                return -1;
            }
            int rc = db_step(stmt);
            if (rc == DB_ROW) {
                rows_emitted++;
                if (sink) {
                    if (sink->begin_row(sink->ctx) != 0) {
                        db_finalize(stmt);
                        return -1;
                    }
                    for (int c = 0; c < ncols; c++) {
                        int ctype = db_column_type(stmt, c);
                        int32_t prc = 0;
                        switch (ctype) {
                            case SQLITE_NULL:
                                prc = sink->push_cell(sink->ctx, (size_t)c, EXEC_LANE_VAL_NULL, 0, 0.0, NULL, 0);
                                break;
                            case SQLITE_INTEGER: {
                                int64_t iv = db_column_int64(stmt, c);
                                prc = sink->push_cell(sink->ctx, (size_t)c, EXEC_LANE_VAL_INT64, iv, 0.0, NULL, 0);
                                break;
                            }
                            case SQLITE_FLOAT: {
                                double dv = db_column_double(stmt, c);
                                prc = sink->push_cell(sink->ctx, (size_t)c, EXEC_LANE_VAL_DOUBLE, 0, dv, NULL, 0);
                                break;
                            }
                            case SQLITE_TEXT:
                            case SQLITE_BLOB:
                            default: {
                                const char *tptr = NULL;
                                size_t tlen = 0;
                                if (db_column_text_span(stmt, c, &tptr, &tlen) != 0) {
                                    prc = sink->push_cell(sink->ctx, (size_t)c, EXEC_LANE_VAL_TEXT, 0, 0.0,
                                                          (const uint8_t *)tptr, tlen);
                                } else {
                                    const char *tp = db_column_text(stmt, c);
                                    int nb = db_column_bytes(stmt, c);
                                    if (tp && nb > 0) {
                                        prc = sink->push_cell(sink->ctx, (size_t)c, EXEC_LANE_VAL_TEXT, 0, 0.0,
                                                              (const uint8_t *)tp, (size_t)nb);
                                    } else {
                                        prc = sink->push_cell(sink->ctx, (size_t)c, EXEC_LANE_VAL_TEXT, 0, 0.0, NULL, 0);
                                    }
                                }
                                break;
                            }
                        }
                        if (prc != 0) {
                            db_finalize(stmt);
                            return -1;
                        }
                    }
                }
                continue;
            }
            if (rc == DB_DONE) {
                int ch = db_changes(ctx->conn);
                if (sink) sink->set_rows_affected(sink->ctx, ch > 0 ? (uint64_t)ch : 0ULL);
                if (cacheable_after) {
                    if (db_reset(stmt) == DB_OK) {
                        stmt_cache_put(ctx->cached_conn, sql_hash, sql_ptr, sql_len,
                                       params_len, stmt_ro_auth, stmt);
                    } else {
                        db_finalize(stmt);
                    }
                } else {
                    db_finalize(stmt);
                }
                return 0;
            }
            if (rc == DB_YIELD) {
                /* Cooperative time-slice yield: re-check deadline and resume. */
                continue;
            }
            if (rc == DB_WAIT_IO) {
                int poll_ms = 50;
                if (ctx->deadline_ms > 0) {
                    uint64_t now = mono_now_ms();
                    if (now >= ctx->deadline_ms) {
                        ctx->poisoned = true;
                        sqlite3 *raw = db_conn_sqlite3(ctx->conn);
                        if (raw) sqlite3_interrupt(raw);
                        db_finalize(stmt);
                        report_sink_error(sink, "TIMEOUT", "statement exceeded timeout waiting for storage I/O");
                        return -1;
                    }
                    uint64_t rem = ctx->deadline_ms - now;
                    if (rem < (uint64_t)poll_ms) poll_ms = (int)rem;
                }
                db_worker_poll(ctx->worker, poll_ms);
                while (db_worker_next_ready(ctx->worker) != NULL) { /* loop */ }
                continue;
            }
            int errc = db_errcode(ctx->conn);
            const char *msg = db_errmsg(ctx->conn);
            db_finalize(stmt);
            /* If a cached statement failed on step 0 due to a concurrent DDL/schema change,
             * evict it and transparently re-prepare ONCE on a fresh statement. */
            if (from_cache && attempt == 0 && rows_emitted == 0 &&
                is_potential_stale_schema_rc(rc, errc)) {
                atomic_fetch_add_explicit(&g_stmt_stale_retry, 1, memory_order_relaxed);
                retry_fresh = true;
                break;
            }
            report_sink_error(sink, map_rc_to_code(rc, errc, eff_ro),
                              (msg && msg[0]) ? msg : "db_step failed");
            return -1;
        }

        if (!retry_fresh) {
            return -1;
        }
    }
    return -1;
}

/* =========================================================================
 * Public Shims Called by `daemon/sqlite-client.rkt`
 * ========================================================================= */

int32_t daemon_exec_lane_is_enabled_c(void) {
    return mvcc_exec_lane_is_enabled();
}

int32_t daemon_exec_lane_set_manifest_dir_c(const uint8_t *dir, uint64_t dlen) {
    return mvcc_exec_lane_set_manifest_dir(dir, (size_t)dlen);
}

int32_t daemon_exec_lane_register_manifest_c(const uint8_t *body, uint64_t blen,
                                             uint8_t **out_ptr, uint64_t *out_len) {
    uint8_t *rp = NULL;
    size_t rl = 0;
    int32_t st = mvcc_exec_lane_register_manifest(body, (size_t)blen, &rp, &rl);
    if (out_ptr) *out_ptr = rp;
    if (out_len) *out_len = (uint64_t)rl;
    return st;
}

int32_t daemon_exec_lane_list_manifests_c(uint8_t **out_ptr, uint64_t *out_len) {
    uint8_t *rp = NULL;
    size_t rl = 0;
    int32_t st = mvcc_exec_lane_list_manifests(&rp, &rl);
    if (out_ptr) *out_ptr = rp;
    if (out_len) *out_len = (uint64_t)rl;
    return st;
}

int32_t daemon_exec_lane_delete_manifest_c(const uint8_t *sha, uint64_t slen,
                                           uint8_t **out_ptr, uint64_t *out_len) {
    uint8_t *rp = NULL;
    size_t rl = 0;
    int32_t st = mvcc_exec_lane_delete_manifest(sha, (size_t)slen, &rp, &rl);
    if (out_ptr) *out_ptr = rp;
    if (out_len) *out_len = (uint64_t)rl;
    return st;
}

int32_t daemon_exec_lane_req_is_tx_c(const uint8_t *body, uint64_t blen) {
    return mvcc_exec_lane_req_is_tx(body, (size_t)blen);
}

int64_t daemon_exec_lane_req_branch_c(const uint8_t *body, uint64_t blen,
                                      uint8_t *dst, uint64_t cap) {
    return mvcc_exec_lane_req_branch(body, (size_t)blen, dst, (size_t)cap);
}

int32_t daemon_exec_lane_exec_c(uint8_t *eng_ptr,
                                const uint8_t *body, uint64_t blen,
                                int32_t readonly_token,
                                uint64_t stmt_timeout_ms,
                                uint64_t time_slice_us,
                                int32_t *out_exec_status,
                                uint8_t **out_ptr, uint64_t *out_len) {
    if (out_ptr) *out_ptr = NULL;
    if (out_len) *out_len = 0;
    if (out_exec_status) *out_exec_status = 500;
    if (!mvcc_exec_lane_is_enabled()) {
        uint8_t *rp = NULL;
        size_t rl = 0;
        int32_t exec_st = 501;
        int32_t st = mvcc_exec_lane_exec(body, (size_t)blen, readonly_token, NULL, NULL,
                                         &exec_st, &rp, &rl);
        if (out_exec_status) *out_exec_status = exec_st;
        if (out_ptr) *out_ptr = rp;
        if (out_len) *out_len = (uint64_t)rl;
        return st;
    }
    if (!eng_ptr) {
        return 500;
    }

    ExecLaneThreadState *ts = get_tl_state(time_slice_us);
    if (!ts || !ts->worker) {
        return 500;
    }

    const bool cache_on = atomic_load_explicit(&g_cache_enabled, memory_order_relaxed) != 0;
    ExecLaneCachedConn *cc = tl_checkout_conn(ts, (void *)eng_ptr, cache_on);
    if (!cc || !cc->conn) {
        return 500;
    }

    ExecLaneSqlCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.worker            = ts->worker;
    ctx.cached_conn       = cc;
    ctx.conn              = cc->conn;
    ctx.readonly_enforced = (readonly_token != 0);
    ctx.tx_readonly       = false;
    ctx.cache_enabled     = cache_on;
    ctx.poisoned          = false;
    ctx.start_ms          = mono_now_ms();
    ctx.daemon_timeout_ms = stmt_timeout_ms;
    if (stmt_timeout_ms == 0) {
        ctx.deadline_ms = 0;
    } else if (UINT64_MAX - ctx.start_ms < stmt_timeout_ms) {
        ctx.deadline_ms = UINT64_MAX;
    } else {
        ctx.deadline_ms = ctx.start_ms + stmt_timeout_ms;
    }

    sqlite3 *raw = db_conn_sqlite3(cc->conn);
    if (raw) {
        sqlite3_set_authorizer(raw, exec_lane_authorizer, &ctx);
    }

    static const ExecLaneSqlVtable kVtable = {
        .begin          = vtable_begin,
        .execute        = vtable_execute,
        .commit         = vtable_commit,
        .rollback       = vtable_rollback,
        .check_deadline = vtable_check_deadline,
        .set_timeout_ms = vtable_set_timeout_ms,
    };

    uint8_t *rp = NULL;
    size_t rl = 0;
    int32_t exec_st = 500;
    int32_t st = mvcc_exec_lane_exec(body, (size_t)blen, readonly_token, &kVtable, &ctx,
                                     &exec_st, &rp, &rl);

    /* Park clean connections back into this thread's LRU; destroy on timeout/interrupt. */
    tl_checkin_conn(ts, cc, cache_on && !ctx.poisoned);

    if (out_exec_status) *out_exec_status = exec_st;
    if (out_ptr) *out_ptr = rp;
    if (out_len) *out_len = (uint64_t)rl;
    return st;
}

void daemon_exec_lane_free_c(uint8_t *ptr, uint64_t len) {
    if (ptr) {
        mvcc_exec_lane_free_buf(ptr, (size_t)len);
    }
}
