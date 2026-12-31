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

#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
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

static void ivm_evict_engine_slot(db_engine *eng);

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
    ivm_evict_engine_slot((db_engine *)eng_ptr);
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

void daemon_exec_lane_set_ivm_sub_idle_ttl_ms_c(int64_t ttl_ms) {
    mvcc_exec_lane_set_ivm_sub_idle_ttl_ms(ttl_ms);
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

/* =========================================================================
 * Per-Engine Pinned-Root IVM Cache & Native Dual-Root IVM Step Bridge
 * ========================================================================= */

typedef struct EngineIvmSlot {
    db_engine      *eng;
    uint64_t        slot_id;
    pthread_mutex_t step_mu;
    db_root_pin    *prev_pin;
    uint64_t        prev_txid;
    uint64_t        prev_lineage;
    uint64_t        refcount;
    bool            detached;

    /* Background `db_engine_set_commit_notify` coalescing auto-IVM worker state.
     * Lock order: `g_ivm_slots_mu` -> `step_mu` -> `notify_mu` (leaf lock). */
    pthread_mutex_t notify_mu;
    pthread_cond_t  notify_cv;
    pthread_t       worker_thread;
    bool            worker_starting;
    bool            worker_started;
    bool            auto_enabled;
    bool            auto_disabled_explicitly;
    bool            stop_worker;
    bool            dirty;
    char            db_name[128];
    char            branch[128];
    uint64_t        pending_txid;
    uint64_t        auto_runs;
    uint64_t        auto_notify_count;
    uint64_t        auto_wakes_enqueued;
    uint64_t        auto_last_txid;
    uint64_t        stmt_timeout_ms;
    uint64_t        time_slice_us;
} EngineIvmSlot;

static _Atomic int32_t g_auto_ivm_default = 0;

/* Process-wide IVM wake event ring buffer (`g_ivm_events_mu` is ALWAYS a leaf lock). */
#define IVM_EVENT_RING_CAP 256u

typedef struct IvmWakeEvent {
    uint64_t seq;
    char     db_name[128];
    char     branch[128];
    uint64_t wakes_enqueued;
    uint64_t txid;
    int64_t  next_at;
    uint64_t at_ms;
} IvmWakeEvent;

static pthread_mutex_t g_ivm_events_mu       = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_ivm_events_cv       = PTHREAD_COND_INITIALIZER;
static IvmWakeEvent    g_ivm_events_ring[IVM_EVENT_RING_CAP];
static uint64_t        g_ivm_events_seq      = 0;
static uint64_t        g_ivm_events_poke     = 0;
static bool            g_ivm_events_stopping = false;

static uint64_t wall_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

static size_t json_append_escaped(char *dst, size_t cap, size_t pos, const char *s) {
    if (pos + 1 < cap) dst[pos++] = '"';
    for (const unsigned char *p = (const unsigned char *)s; p && *p; p++) {
        unsigned char c = *p;
        if (c == '"' || c == '\\') {
            if (pos + 2 < cap) {
                dst[pos++] = '\\';
                dst[pos++] = (char)c;
            }
        } else if (c >= 0x20) {
            if (pos + 1 < cap) dst[pos++] = (char)c;
        }
    }
    if (pos + 1 < cap) dst[pos++] = '"';
    return pos;
}

static void ivm_record_wake_event(EngineIvmSlot *slot, uint64_t wakes, uint64_t txid, int64_t next_at) {
    if (!slot || wakes == 0) return;
    char db_copy[128];
    char br_copy[128];
    pthread_mutex_lock(&slot->notify_mu);
    snprintf(db_copy, sizeof(db_copy), "%s", slot->db_name);
    snprintf(br_copy, sizeof(br_copy), "%s", slot->branch[0] ? slot->branch : "main");
    pthread_mutex_unlock(&slot->notify_mu);

    uint64_t now = wall_now_ms();
    pthread_mutex_lock(&g_ivm_events_mu);
    uint64_t seq = ++g_ivm_events_seq;
    IvmWakeEvent *ev = &g_ivm_events_ring[(seq - 1u) % IVM_EVENT_RING_CAP];
    ev->seq = seq;
    snprintf(ev->db_name, sizeof(ev->db_name), "%s", db_copy);
    snprintf(ev->branch, sizeof(ev->branch), "%s", br_copy);
    ev->wakes_enqueued = wakes;
    ev->txid = txid;
    ev->next_at = next_at;
    ev->at_ms = now;
    pthread_cond_broadcast(&g_ivm_events_cv);
    pthread_mutex_unlock(&g_ivm_events_mu);
}

void daemon_exec_lane_set_auto_ivm_default_c(int32_t enabled) {
    atomic_store_explicit(&g_auto_ivm_default, enabled ? 1 : 0, memory_order_release);
}

uint64_t daemon_exec_lane_ivm_events_seq_c(void) {
    pthread_mutex_lock(&g_ivm_events_mu);
    uint64_t s = g_ivm_events_seq;
    pthread_mutex_unlock(&g_ivm_events_mu);
    return s;
}

void daemon_exec_lane_ivm_events_state_c(uint64_t *out_seq, uint64_t *out_poke) {
    pthread_mutex_lock(&g_ivm_events_mu);
    if (out_seq) *out_seq = g_ivm_events_seq;
    if (out_poke) *out_poke = g_ivm_events_poke;
    pthread_mutex_unlock(&g_ivm_events_mu);
}

size_t daemon_exec_lane_ivm_events_json_c(uint64_t after_seq, char *dst, size_t cap) {
    if (!dst || cap < 32) return 0;
    pthread_mutex_lock(&g_ivm_events_mu);
    uint64_t latest = g_ivm_events_seq;
    uint64_t oldest = (latest > IVM_EVENT_RING_CAP) ? (latest - IVM_EVENT_RING_CAP + 1u) : 1u;
    uint64_t start = after_seq + 1u;
    if (start < oldest) start = oldest;

    size_t pos = 0;
    int n = snprintf(dst, cap, "{\"seq\":%llu,\"events\":[", (unsigned long long)latest);
    if (n > 0) pos = ((size_t)n < cap) ? (size_t)n : cap - 1;

    bool first = true;
    for (uint64_t s = start; s <= latest; s++) {
        const IvmWakeEvent *ev = &g_ivm_events_ring[(s - 1u) % IVM_EVENT_RING_CAP];
        if (ev->seq != s) continue;
        if (pos + 384 >= cap) break;
        if (!first && pos + 1 < cap) dst[pos++] = ',';
        first = false;
        n = snprintf(dst + pos, cap - pos, "{\"seq\":%llu,\"db\":", (unsigned long long)ev->seq);
        if (n > 0) pos += ((size_t)n < cap - pos) ? (size_t)n : cap - pos - 1;
        pos = json_append_escaped(dst, cap, pos, ev->db_name);
        n = snprintf(dst + pos, cap - pos, ",\"branch\":");
        if (n > 0) pos += ((size_t)n < cap - pos) ? (size_t)n : cap - pos - 1;
        pos = json_append_escaped(dst, cap, pos, ev->branch);
        n = snprintf(dst + pos, cap - pos,
                     ",\"wakes_enqueued\":%llu,\"txid\":%llu,\"next_at\":%lld,\"at_ms\":%llu}",
                     (unsigned long long)ev->wakes_enqueued,
                     (unsigned long long)ev->txid,
                     (long long)ev->next_at,
                     (unsigned long long)ev->at_ms);
        if (n > 0) pos += ((size_t)n < cap - pos) ? (size_t)n : cap - pos - 1;
    }
    if (pos + 2 < cap) {
        dst[pos++] = ']';
        dst[pos++] = '}';
        dst[pos] = '\0';
    } else {
        dst[cap - 1] = '\0';
    }
    pthread_mutex_unlock(&g_ivm_events_mu);
    return pos;
}

void daemon_exec_lane_ivm_events_wait_c(uint64_t seen_seq, uint64_t seen_poke, uint64_t timeout_ms) {
    if (timeout_ms == 0) return;
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += (time_t)(timeout_ms / 1000u);
    ts.tv_nsec += (long)((timeout_ms % 1000u) * 1000000u);
    if (ts.tv_nsec >= 1000000000L) {
        ts.tv_sec += 1;
        ts.tv_nsec -= 1000000000L;
    }
    pthread_mutex_lock(&g_ivm_events_mu);
    while (!g_ivm_events_stopping &&
           g_ivm_events_seq == seen_seq &&
           g_ivm_events_poke == seen_poke) {
        int rc = pthread_cond_timedwait(&g_ivm_events_cv, &g_ivm_events_mu, &ts);
        if (rc == ETIMEDOUT) break;
    }
    pthread_mutex_unlock(&g_ivm_events_mu);
}

void daemon_exec_lane_ivm_events_poke_c(void) {
    pthread_mutex_lock(&g_ivm_events_mu);
    g_ivm_events_poke++;
    pthread_cond_broadcast(&g_ivm_events_cv);
    pthread_mutex_unlock(&g_ivm_events_mu);
}

void daemon_exec_lane_ivm_events_shutdown_c(void) {
    pthread_mutex_lock(&g_ivm_events_mu);
    g_ivm_events_stopping = true;
    g_ivm_events_poke++;
    pthread_cond_broadcast(&g_ivm_events_cv);
    pthread_mutex_unlock(&g_ivm_events_mu);
}

void daemon_exec_lane_ivm_events_reset_c(void) {
    pthread_mutex_lock(&g_ivm_events_mu);
    g_ivm_events_stopping = false;
    g_ivm_events_poke++;
    pthread_mutex_unlock(&g_ivm_events_mu);
}

static pthread_mutex_t g_ivm_slots_mu    = PTHREAD_MUTEX_INITIALIZER;
static EngineIvmSlot **g_ivm_slots       = NULL;
static size_t          g_ivm_slots_n     = 0;
static size_t          g_ivm_slots_cap   = 0;
static uint64_t        g_ivm_next_slot_id = 0;

static EngineIvmSlot *ivm_slot_acquire(db_engine *eng) {
    pthread_mutex_lock(&g_ivm_slots_mu);
    for (size_t i = 0; i < g_ivm_slots_n; i++) {
        if (g_ivm_slots[i]->eng == eng) {
            EngineIvmSlot *s = g_ivm_slots[i];
            s->refcount++;
            pthread_mutex_unlock(&g_ivm_slots_mu);
            return s;
        }
    }
    if (g_ivm_slots_n == g_ivm_slots_cap) {
        size_t ncap = (g_ivm_slots_cap == 0) ? 16 : g_ivm_slots_cap * 2;
        EngineIvmSlot **narr = (EngineIvmSlot **)realloc(g_ivm_slots, ncap * sizeof(EngineIvmSlot *));
        if (!narr) {
            pthread_mutex_unlock(&g_ivm_slots_mu);
            return NULL;
        }
        g_ivm_slots = narr;
        g_ivm_slots_cap = ncap;
    }
    EngineIvmSlot *s = (EngineIvmSlot *)calloc(1, sizeof(EngineIvmSlot));
    if (!s) {
        pthread_mutex_unlock(&g_ivm_slots_mu);
        return NULL;
    }
    s->eng = eng;
    s->slot_id = ++g_ivm_next_slot_id;
    pthread_mutex_init(&s->step_mu, NULL);
    pthread_mutex_init(&s->notify_mu, NULL);
    pthread_cond_init(&s->notify_cv, NULL);
    /* Initial refcount = 2: 1 for table entry + 1 for caller. */
    s->refcount = 2;
    g_ivm_slots[g_ivm_slots_n++] = s;
    pthread_mutex_unlock(&g_ivm_slots_mu);
    return s;
}

static void ivm_slot_release(EngineIvmSlot *s) {
    if (!s) return;
    bool do_free = false;
    pthread_mutex_lock(&g_ivm_slots_mu);
    if (s->refcount > 0) s->refcount--;
    if (s->refcount == 0 && s->detached) {
        do_free = true;
    }
    pthread_mutex_unlock(&g_ivm_slots_mu);
    if (do_free) {
        if (s->prev_pin) {
            db_root_pin_release(s->prev_pin);
            s->prev_pin = NULL;
        }
        pthread_cond_destroy(&s->notify_cv);
        pthread_mutex_destroy(&s->notify_mu);
        pthread_mutex_destroy(&s->step_mu);
        free(s);
    }
}

static void ivm_evict_engine_slot(db_engine *eng) {
    if (!eng) return;
    EngineIvmSlot *found = NULL;

    pthread_mutex_lock(&g_ivm_slots_mu);
    for (size_t i = 0; i < g_ivm_slots_n; i++) {
        if (g_ivm_slots[i]->eng == eng) {
            found = g_ivm_slots[i];
            g_ivm_slots[i] = g_ivm_slots[g_ivm_slots_n - 1];
            g_ivm_slots_n--;
            found->detached = true;
            break;
        }
    }
    pthread_mutex_unlock(&g_ivm_slots_mu);

    if (found) {
        /* Detach commit/sync notifications and cleanly join background auto-IVM worker
         * BEFORE taking `step_mu` or releasing `prev_pin`. Because `found` is already removed
         * from `g_ivm_slots`, any in-flight `ivm_commit_notify_cb` looking up `slot_id` under
         * `g_ivm_slots_mu` becomes an immediate safe no-op (zero UAF!). */
        (void)db_engine_set_commit_notify(eng, NULL, NULL);
        (void)db_engine_set_remote_sync_notify(eng, NULL, NULL);

        bool join_worker = false;
        pthread_t tid;
        pthread_mutex_lock(&found->notify_mu);
        found->auto_enabled = false;
        found->stop_worker = true;
        pthread_cond_broadcast(&found->notify_cv);
        while (found->worker_starting) {
            pthread_cond_wait(&found->notify_cv, &found->notify_mu);
        }
        join_worker = found->worker_started;
        tid = found->worker_thread;
        pthread_mutex_unlock(&found->notify_mu);

        /* Re-clear hooks in case a racing `ivm_enable_auto_on_slot` was finishing up. */
        (void)db_engine_set_commit_notify(eng, NULL, NULL);
        (void)db_engine_set_remote_sync_notify(eng, NULL, NULL);

        if (join_worker) {
            pthread_join(tid, NULL);
        }

        /* Serialize with any in-flight HTTP IVM step before releasing cached `prev_pin`. */
        pthread_mutex_lock(&found->step_mu);
        if (found->prev_pin) {
            db_root_pin_release(found->prev_pin);
            found->prev_pin = NULL;
        }
        pthread_mutex_unlock(&found->step_mu);
        mvcc_exec_lane_evict_engine((uint64_t)(uintptr_t)eng);
        daemon_exec_lane_ivm_events_poke_c();
        /* Drop the table's refcount (frees slot once any in-flight caller releases). */
        ivm_slot_release(found);
    }
}

/* `ExecLaneSqlCtx` MUST be the first member so `ExecLaneSqlVtable` callbacks cast cleanly! */
typedef struct ExecLaneIvmCtx {
    ExecLaneSqlCtx rw_ctx;
    db_engine     *eng;
    EngineIvmSlot *slot;
    uint64_t       stmt_timeout_ms;
    uint64_t       time_slice_us;
    bool           cache_on;
    db_root_pin   *curr_pin;
    uint64_t       curr_txid;
    uint64_t       curr_lineage;
    /* Pin slots: 1 = prev_pin (owned by slot), 2 = curr_pin (owned by ctx until promoted) */
    ExecLaneSqlCtx      pin_sql_ctx[3];
    db_conn            *pin_conns[3];
    ExecLaneCachedConn *pin_caches[3];
    /* Per-parallel-worker-slot pinned read connections (exclusive per worker_slot during
     * synchronous read-phase fan-out; closed on coordinator thread after barrier join). */
    ExecLaneSqlCtx      parallel_sql_ctx[EXEC_LANE_IVM_MAX_WORKERS][3];
    db_conn            *parallel_conns[EXEC_LANE_IVM_MAX_WORKERS][3];
    ExecLaneCachedConn *parallel_caches[EXEC_LANE_IVM_MAX_WORKERS][3];
} ExecLaneIvmCtx;

static void ivm_close_pinned_conn(db_conn **pconn, ExecLaneCachedConn **pcc) {
    if (pcc && *pcc) {
        ExecLaneCachedConn *cc = *pcc;
        for (size_t i = 0; i < cc->stmt_count; i++) {
            cached_stmt_destroy(&cc->stmts[i]);
        }
        cc->stmt_count = 0;
        cc->conn = NULL;
        free(cc);
        *pcc = NULL;
    }
    if (pconn && *pconn) {
        sqlite3 *raw = db_conn_sqlite3(*pconn);
        if (raw) {
            sqlite3_set_authorizer(raw, NULL, NULL);
        }
        db_conn_close(*pconn);
        *pconn = NULL;
    }
}

static db_root_pin *ivm_resolve_pin(ExecLaneIvmCtx *ic, int32_t pin_id) {
    if (!ic) return NULL;
    if (pin_id == 1) return ic->slot ? ic->slot->prev_pin : NULL;
    if (pin_id == 2) return ic->curr_pin;
    return NULL;
}

static int32_t ivm_pin_current_root(void *ud, uint64_t *out_txid, uint64_t *out_lineage,
                                    const ExecLaneResultSink *sink) {
    ExecLaneIvmCtx *ic = (ExecLaneIvmCtx *)ud;
    if (!ic || !ic->eng) {
        report_sink_error(sink, "SQL_ERROR", "engine unavailable");
        return -1;
    }
    ivm_close_pinned_conn(&ic->pin_conns[2], &ic->pin_caches[2]);
    for (uint32_t w = 0; w < EXEC_LANE_IVM_MAX_WORKERS; w++) {
        ivm_close_pinned_conn(&ic->parallel_conns[w][2], &ic->parallel_caches[w][2]);
    }
    if (ic->curr_pin) {
        db_root_pin_release(ic->curr_pin);
        ic->curr_pin = NULL;
    }
    db_root_pin *pin = NULL;
    int rc = db_engine_pin_current_root(ic->eng, &pin);
    if (rc != DB_OK || !pin) {
        report_sink_error(sink, "SQL_ERROR", "db_engine_pin_current_root failed");
        return -1;
    }
    ic->curr_pin = pin;
    ic->curr_txid = db_root_pin_txid(pin);
    ic->curr_lineage = db_root_pin_lineage(pin);
    if (out_txid) *out_txid = ic->curr_txid;
    if (out_lineage) *out_lineage = ic->curr_lineage;
    return 2;
}

static int32_t ivm_get_prev_pin(void *ud, uint64_t *out_txid, uint64_t *out_lineage) {
    ExecLaneIvmCtx *ic = (ExecLaneIvmCtx *)ud;
    if (!ic || !ic->slot || !ic->slot->prev_pin) return 0;
    if (out_txid) *out_txid = ic->slot->prev_txid;
    if (out_lineage) *out_lineage = ic->slot->prev_lineage;
    return 1;
}

static int32_t ivm_commit_prev_pin(void *ud, int32_t pin_id) {
    ExecLaneIvmCtx *ic = (ExecLaneIvmCtx *)ud;
    if (!ic || !ic->slot) return -1;
    if (pin_id == 1) return 0; /* already prev_pin */
    if (pin_id != 2 || !ic->curr_pin) return -1;

    ivm_close_pinned_conn(&ic->pin_conns[1], &ic->pin_caches[1]);
    for (uint32_t w = 0; w < EXEC_LANE_IVM_MAX_WORKERS; w++) {
        ivm_close_pinned_conn(&ic->parallel_conns[w][1], &ic->parallel_caches[w][1]);
    }
    if (ic->slot->prev_pin) {
        db_root_pin_release(ic->slot->prev_pin);
    }
    ic->slot->prev_pin = ic->curr_pin;
    ic->slot->prev_txid = ic->curr_txid;
    ic->slot->prev_lineage = ic->curr_lineage;
    ic->curr_pin = NULL;
    return 0;
}

typedef struct DiffBridgeState {
    ExecLaneDiffCb cb;
    void          *cb_ctx;
} DiffBridgeState;

static int ivm_diff_bridge_cb(void *ud, const db_diff_entry *e) {
    DiffBridgeState *bs = (DiffBridgeState *)ud;
    if (!bs || !bs->cb || !e) return 0;
    ExecLaneDiffEntry se;
    se.kind = (int32_t)e->kind;
    se.table_id = e->table_id;
    se.rowid = e->rowid;
    se.name_ptr = (const uint8_t *)e->name;
    se.name_len = e->name ? strlen(e->name) : 0;
    se.old_ptr = e->old_bytes;
    se.old_len = e->old_len;
    se.new_ptr = e->new_bytes;
    se.new_len = e->new_len;
    return (int)bs->cb(bs->cb_ctx, &se);
}

static int32_t ivm_diff_pins(void *ud, int32_t pin_a, int32_t pin_b, int32_t flags,
                             ExecLaneDiffCb cb, void *cb_ctx, ExecLaneDiffStats *out_stats,
                             const ExecLaneResultSink *sink) {
    ExecLaneIvmCtx *ic = (ExecLaneIvmCtx *)ud;
    db_root_pin *pa = ivm_resolve_pin(ic, pin_a);
    db_root_pin *pb = ivm_resolve_pin(ic, pin_b);
    if (!ic || !ic->eng || !pa || !pb) {
        report_sink_error(sink, "SQL_ERROR", "invalid root pin handle for diff");
        return -1;
    }
    DiffBridgeState bs = { .cb = cb, .cb_ctx = cb_ctx };
    db_diff_stats st;
    memset(&st, 0, sizeof(st));
    int rc = db_engine_diff_pins(ic->eng, pa, pb, (int)flags, ivm_diff_bridge_cb, &bs, &st);
    if (rc != DB_OK) {
        report_sink_error(sink, "SQL_ERROR", "db_engine_diff_pins failed");
        return -1;
    }
    if (out_stats) {
        out_stats->entry_count = st.entry_count;
        out_stats->subtrees_pruned = st.subtrees_pruned;
        out_stats->pages_loaded = st.pages_loaded;
    }
    return 0;
}

static int32_t ivm_exec_on_pin(void *ud, int32_t pin_id,
                               const uint8_t *sql_ptr, size_t sql_len,
                               const ExecLaneSqlParam *params_ptr, size_t params_len,
                               const ExecLaneResultSink *sink) {
    ExecLaneIvmCtx *ic = (ExecLaneIvmCtx *)ud;
    if (!ic || (pin_id != 1 && pin_id != 2)) {
        report_sink_error(sink, "SQL_ERROR", "invalid pin_id for pinned SQL read");
        return -1;
    }
    if (!ic->pin_conns[pin_id]) {
        db_root_pin *pin = ivm_resolve_pin(ic, pin_id);
        if (!pin) {
            report_sink_error(sink, "SQL_ERROR", "pinned root is not present");
            return -1;
        }
        db_conn *pconn = NULL;
        int rc = db_conn_open_pinned(ic->eng, ic->rw_ctx.worker, pin, &pconn);
        if (rc != DB_OK || !pconn) {
            report_sink_error(sink, "SQL_ERROR", "db_conn_open_pinned failed");
            return -1;
        }
        ic->pin_conns[pin_id] = pconn;
        ExecLaneCachedConn *pcc = NULL;
        if (ic->cache_on) {
            pcc = (ExecLaneCachedConn *)calloc(1, sizeof(*pcc));
            if (pcc) {
                pcc->eng_ptr = ic->eng;
                pcc->conn = pconn;
            }
        }
        ic->pin_caches[pin_id] = pcc;
        memset(&ic->pin_sql_ctx[pin_id], 0, sizeof(ExecLaneSqlCtx));
        ic->pin_sql_ctx[pin_id].worker = ic->rw_ctx.worker;
        ic->pin_sql_ctx[pin_id].cached_conn = pcc;
        ic->pin_sql_ctx[pin_id].conn = pconn;
        ic->pin_sql_ctx[pin_id].readonly_enforced = true;
        ic->pin_sql_ctx[pin_id].cache_enabled = (pcc != NULL);
        ic->pin_sql_ctx[pin_id].start_ms = ic->rw_ctx.start_ms;
        ic->pin_sql_ctx[pin_id].daemon_timeout_ms = ic->rw_ctx.daemon_timeout_ms;
        ic->pin_sql_ctx[pin_id].deadline_ms = ic->rw_ctx.deadline_ms;
        sqlite3 *raw = db_conn_sqlite3(pconn);
        if (raw) {
            sqlite3_set_authorizer(raw, exec_lane_authorizer, &ic->pin_sql_ctx[pin_id]);
        }
    }
    return vtable_execute(&ic->pin_sql_ctx[pin_id], sql_ptr, sql_len, params_ptr, params_len, sink);
}

static int32_t ivm_exec_on_pin_parallel(void *ud, uint32_t worker_slot, int32_t pin_id,
                                        const uint8_t *sql_ptr, size_t sql_len,
                                        const ExecLaneSqlParam *params_ptr, size_t params_len,
                                        const ExecLaneResultSink *sink) {
    ExecLaneIvmCtx *ic = (ExecLaneIvmCtx *)ud;
    if (!ic || worker_slot >= EXEC_LANE_IVM_MAX_WORKERS || (pin_id != 1 && pin_id != 2)) {
        report_sink_error(sink, "SQL_ERROR", "invalid worker_slot or pin_id for parallel pinned read");
        return -1;
    }
    if (!ic->parallel_conns[worker_slot][pin_id]) {
        ExecLaneThreadState *ts = get_tl_state(ic->time_slice_us);
        if (!ts || !ts->worker) {
            report_sink_error(sink, "SQL_ERROR", "failed initializing worker TLS for parallel pinned read");
            return -1;
        }
        db_root_pin *pin = ivm_resolve_pin(ic, pin_id);
        if (!pin) {
            report_sink_error(sink, "SQL_ERROR", "pinned root is not present");
            return -1;
        }
        db_conn *pconn = NULL;
        int rc = db_conn_open_pinned(ic->eng, ts->worker, pin, &pconn);
        if (rc != DB_OK || !pconn) {
            report_sink_error(sink, "SQL_ERROR", "db_conn_open_pinned failed in parallel worker");
            return -1;
        }
        ic->parallel_conns[worker_slot][pin_id] = pconn;
        ExecLaneCachedConn *pcc = NULL;
        if (ic->cache_on) {
            pcc = (ExecLaneCachedConn *)calloc(1, sizeof(*pcc));
            if (pcc) {
                pcc->eng_ptr = ic->eng;
                pcc->conn = pconn;
            }
        }
        ic->parallel_caches[worker_slot][pin_id] = pcc;
        ExecLaneSqlCtx *pctx = &ic->parallel_sql_ctx[worker_slot][pin_id];
        memset(pctx, 0, sizeof(ExecLaneSqlCtx));
        pctx->worker = ts->worker;
        pctx->cached_conn = pcc;
        pctx->conn = pconn;
        pctx->readonly_enforced = true;
        pctx->cache_enabled = (pcc != NULL);
        pctx->start_ms = ic->rw_ctx.start_ms;
        pctx->daemon_timeout_ms = ic->rw_ctx.daemon_timeout_ms;
        pctx->deadline_ms = ic->rw_ctx.deadline_ms;
        sqlite3 *raw = db_conn_sqlite3(pconn);
        if (raw) {
            sqlite3_set_authorizer(raw, exec_lane_authorizer, pctx);
        }
    }
    return vtable_execute(&ic->parallel_sql_ctx[worker_slot][pin_id], sql_ptr, sql_len, params_ptr, params_len, sink);
}

static int32_t ivm_run_step_on_slot(EngineIvmSlot *slot,
                                    const uint8_t *body, uint64_t blen,
                                    int32_t readonly_token,
                                    uint64_t stmt_timeout_ms,
                                    uint64_t time_slice_us,
                                    uint8_t **out_ptr, uint64_t *out_len);

/* Lightweight unsigned integer extractor for trusted JSON produced by `mvcc_exec_lane_ivm_step`. */
static uint64_t json_scan_u64_field(const uint8_t *buf, size_t len, const char *key) {
    if (!buf || len == 0 || !key) return 0;
    size_t klen = strlen(key);
    for (size_t i = 0; i + klen + 2 < len; i++) {
        if (buf[i] == '"' && memcmp(buf + i + 1, key, klen) == 0 && buf[i + 1 + klen] == '"') {
            size_t p = i + 2 + klen;
            while (p < len && (buf[p] == ' ' || buf[p] == ':')) p++;
            uint64_t val = 0;
            bool any = false;
            while (p < len && buf[p] >= '0' && buf[p] <= '9') {
                val = val * 10u + (uint64_t)(buf[p] - '0');
                any = true;
                p++;
            }
            if (any) return val;
        }
    }
    return 0;
}

/* Lightweight boolean extractor for trusted JSON produced by `mvcc_exec_lane_ivm_step`. */
static bool json_has_substring(const uint8_t *buf, size_t len, const char *needle) {
    if (!buf || len == 0 || !needle) return false;
    size_t nlen = strlen(needle);
    if (nlen == 0 || nlen > len) return false;
    for (size_t i = 0; i + nlen <= len; i++) {
        if (memcmp(buf + i, needle, nlen) == 0) return true;
    }
    return false;
}

/* Lock-free/O(1) `db_engine_set_commit_notify` & `db_engine_set_remote_sync_notify`
 * callback: NEVER drops notifications based on thread identity because group-commit batches
 * led by `worker_thread` can piggyback concurrent user transactions in the same commit!
 * Instead, a pure IVM self-write triggers one O(1) settle pass that finds zero user-table
 * changes, executes zero writes, advances `prev_pin`, and goes quiescent immediately. */
static void ivm_commit_notify_cb(void *user_data,
                                 uint64_t txid,
                                 const char *etag, size_t etag_len,
                                 const uint8_t *head_bytes, size_t head_len) {
    (void)etag;
    (void)etag_len;
    (void)head_bytes;
    (void)head_len;
    uint64_t target_slot_id = (uint64_t)(uintptr_t)user_data;
    if (target_slot_id == 0) return;

    /* Look up `slot_id` under `g_ivm_slots_mu` (lock order: `g_ivm_slots_mu` -> `notify_mu`)
     * so an in-flight callback racing with `ivm_evict_engine_slot` NEVER dereferences a freed slot. */
    pthread_mutex_lock(&g_ivm_slots_mu);
    EngineIvmSlot *slot = NULL;
    for (size_t i = 0; i < g_ivm_slots_n; i++) {
        if (g_ivm_slots[i]->slot_id == target_slot_id) {
            slot = g_ivm_slots[i];
            break;
        }
    }
    if (!slot) {
        pthread_mutex_unlock(&g_ivm_slots_mu);
        return;
    }
    pthread_mutex_lock(&slot->notify_mu);
    if (slot->auto_enabled && !slot->stop_worker) {
        bool from_self = slot->worker_started && pthread_equal(pthread_self(), slot->worker_thread);
        if (!from_self) {
            slot->auto_notify_count++;
        }
        if (txid > slot->pending_txid) slot->pending_txid = txid;
        slot->dirty = true;
        pthread_cond_signal(&slot->notify_cv);
    }
    pthread_mutex_unlock(&slot->notify_mu);
    pthread_mutex_unlock(&g_ivm_slots_mu);
}

static void *ivm_auto_worker_main(void *arg) {
    EngineIvmSlot *slot = (EngineIvmSlot *)arg;
    for (;;) {
        uint64_t timeout_ms = 0;
        uint64_t slice_us = 0;
        pthread_mutex_lock(&slot->notify_mu);
        while (!slot->stop_worker && (!slot->auto_enabled || !slot->dirty)) {
            pthread_cond_wait(&slot->notify_cv, &slot->notify_mu);
        }
        if (slot->stop_worker) {
            pthread_mutex_unlock(&slot->notify_mu);
            break;
        }
        slot->dirty = false;
        timeout_ms = slot->stmt_timeout_ms;
        slice_us = slot->time_slice_us;
        pthread_mutex_unlock(&slot->notify_mu);

        uint8_t *rp = NULL;
        uint64_t rl = 0;
        int32_t st = ivm_run_step_on_slot(
            slot, (const uint8_t *)"{}", 2, 0, timeout_ms, slice_us, &rp, &rl);
        uint64_t wakes = 0;
        uint64_t txid_curr = 0;
        bool did_work = false;
        if (st == 200 && rp && rl > 0) {
            wakes = json_scan_u64_field(rp, (size_t)rl, "wakes_enqueued");
            txid_curr = json_scan_u64_field(rp, (size_t)rl, "txid_curr");
            bool empty_changed = json_has_substring(rp, (size_t)rl, "\"changed_tables\":[]");
            bool empty_mat = json_has_substring(rp, (size_t)rl, "\"materialized_updated\":[]");
            bool seeded = json_has_substring(rp, (size_t)rl, "\"seeded\":true");
            did_work = wakes > 0 || !empty_changed || !empty_mat || seeded;
        }
        if (rp) mvcc_exec_lane_free_buf(rp, (size_t)rl);

        pthread_mutex_lock(&slot->notify_mu);
        if (did_work) {
            slot->auto_runs++;
        }
        slot->auto_wakes_enqueued += wakes;
        if (txid_curr > slot->auto_last_txid) slot->auto_last_txid = txid_curr;
        pthread_mutex_unlock(&slot->notify_mu);
    }
    return NULL;
}

static void ivm_enable_auto_on_slot(EngineIvmSlot *slot, db_engine *eng,
                                    uint64_t stmt_timeout_ms, uint64_t time_slice_us,
                                    bool explicit_enable) {
    if (!slot || !eng) return;
    bool need_spawn = false;
    bool should_arm = false;
    uint64_t sid = 0;

    pthread_mutex_lock(&slot->notify_mu);
    if (!slot->stop_worker && (explicit_enable || !slot->auto_disabled_explicitly)) {
        if (explicit_enable) slot->auto_disabled_explicitly = false;
        if (stmt_timeout_ms > 0) slot->stmt_timeout_ms = stmt_timeout_ms;
        if (time_slice_us > 0) slot->time_slice_us = time_slice_us;
        slot->auto_enabled = true;
        should_arm = true;
        sid = slot->slot_id;
        if (!slot->worker_started && !slot->worker_starting) {
            slot->worker_starting = true;
            need_spawn = true;
        }
    }
    pthread_mutex_unlock(&slot->notify_mu);

    if (!should_arm) return;

    if (need_spawn) {
        pthread_t tid;
        int rc = pthread_create(&tid, NULL, ivm_auto_worker_main, slot);
        pthread_mutex_lock(&slot->notify_mu);
        if (rc == 0) {
            slot->worker_thread = tid;
            slot->worker_started = true;
        }
        slot->worker_starting = false;
        should_arm = !slot->stop_worker && slot->auto_enabled && slot->worker_started;
        pthread_cond_broadcast(&slot->notify_cv);
        pthread_mutex_unlock(&slot->notify_mu);
    } else {
        pthread_mutex_lock(&slot->notify_mu);
        should_arm = !slot->stop_worker && slot->auto_enabled;
        pthread_mutex_unlock(&slot->notify_mu);
    }

    if (should_arm) {
        void *cb_ud = (void *)(uintptr_t)sid;
        (void)db_engine_set_commit_notify(eng, ivm_commit_notify_cb, cb_ud);
        (void)db_engine_set_remote_sync_notify(eng, ivm_commit_notify_cb, cb_ud);
    }
}

static void ivm_configure_auto_ivm(void *ud, int32_t mode, ExecLaneAutoIvmStats *out_stats) {
    ExecLaneIvmCtx *ic = (ExecLaneIvmCtx *)ud;
    if (!ic || !ic->slot || !ic->eng) return;
    EngineIvmSlot *slot = ic->slot;

    if (mode == 1) {
        ivm_enable_auto_on_slot(slot, ic->eng, ic->stmt_timeout_ms, ic->time_slice_us, true);
    } else if (mode == 0) {
        (void)db_engine_set_commit_notify(ic->eng, NULL, NULL);
        (void)db_engine_set_remote_sync_notify(ic->eng, NULL, NULL);
        pthread_mutex_lock(&slot->notify_mu);
        slot->auto_enabled = false;
        slot->auto_disabled_explicitly = true;
        slot->dirty = false;
        pthread_mutex_unlock(&slot->notify_mu);
    }

    if (out_stats) {
        pthread_mutex_lock(&slot->notify_mu);
        out_stats->enabled = slot->auto_enabled ? 1 : 0;
        out_stats->runs = slot->auto_runs;
        out_stats->notify_count = slot->auto_notify_count;
        out_stats->wakes_enqueued = slot->auto_wakes_enqueued;
        out_stats->last_txid = slot->auto_last_txid;
        pthread_mutex_unlock(&slot->notify_mu);
    }
}

void daemon_exec_lane_ivm_bind_c(uint8_t *eng_ptr,
                                 const uint8_t *db, uint64_t dlen,
                                 const uint8_t *branch, uint64_t blen,
                                 uint64_t stmt_timeout_ms,
                                 uint64_t time_slice_us,
                                 int32_t create_if_missing) {
    if (!eng_ptr || !mvcc_exec_lane_is_enabled()) return;
    db_engine *eng = (db_engine *)eng_ptr;
    bool auto_def = (atomic_load_explicit(&g_auto_ivm_default, memory_order_acquire) != 0);
    EngineIvmSlot *slot = NULL;
    if (create_if_missing || auto_def) {
        slot = ivm_slot_acquire(eng);
    } else {
        pthread_mutex_lock(&g_ivm_slots_mu);
        for (size_t i = 0; i < g_ivm_slots_n; i++) {
            if (g_ivm_slots[i]->eng == eng) {
                slot = g_ivm_slots[i];
                slot->refcount++;
                break;
            }
        }
        pthread_mutex_unlock(&g_ivm_slots_mu);
    }
    if (!slot) return;

    pthread_mutex_lock(&slot->notify_mu);
    if (db && dlen > 0) {
        size_t cp = (dlen < sizeof(slot->db_name) - 1) ? (size_t)dlen : sizeof(slot->db_name) - 1;
        memcpy(slot->db_name, db, cp);
        slot->db_name[cp] = '\0';
    }
    if (branch && blen > 0) {
        size_t cp = (blen < sizeof(slot->branch) - 1) ? (size_t)blen : sizeof(slot->branch) - 1;
        memcpy(slot->branch, branch, cp);
        slot->branch[cp] = '\0';
    } else if (!slot->branch[0]) {
        snprintf(slot->branch, sizeof(slot->branch), "main");
    }
    bool need_auto = auto_def && !slot->auto_enabled && !slot->auto_disabled_explicitly && !slot->stop_worker;
    pthread_mutex_unlock(&slot->notify_mu);

    if (need_auto) {
        ivm_enable_auto_on_slot(slot, eng, stmt_timeout_ms, time_slice_us, false);
    }
    ivm_slot_release(slot);
}

static uint64_t ivm_engine_id_cb(void *ud) {
    ExecLaneIvmCtx *ic = (ExecLaneIvmCtx *)ud;
    return (ic && ic->eng) ? (uint64_t)(uintptr_t)ic->eng : 0;
}

static void ivm_notify_sub_frames_cb(void *ud) {
    (void)ud;
    daemon_exec_lane_ivm_events_poke_c();
}

static const ExecLaneIvmVtable kIvmVtable = {
    .rw = {
        .begin          = vtable_begin,
        .execute        = vtable_execute,
        .commit         = vtable_commit,
        .rollback       = vtable_rollback,
        .check_deadline = vtable_check_deadline,
        .set_timeout_ms = vtable_set_timeout_ms,
    },
    .pin_current_root   = ivm_pin_current_root,
    .get_prev_pin       = ivm_get_prev_pin,
    .commit_prev_pin    = ivm_commit_prev_pin,
    .diff_pins          = ivm_diff_pins,
    .exec_on_pin        = ivm_exec_on_pin,
    .configure_auto_ivm   = ivm_configure_auto_ivm,
    .engine_id            = ivm_engine_id_cb,
    .notify_sub_frames    = ivm_notify_sub_frames_cb,
    .exec_on_pin_parallel = ivm_exec_on_pin_parallel,
};

static int32_t ivm_run_op_on_slot(EngineIvmSlot *slot,
                                  const uint8_t *body, uint64_t blen,
                                  int32_t readonly_token,
                                  uint64_t stmt_timeout_ms,
                                  uint64_t time_slice_us,
                                  bool is_sub_register,
                                  uint8_t **out_ptr, uint64_t *out_len) {
    if (out_ptr) *out_ptr = NULL;
    if (out_len) *out_len = 0;
    if (!slot || !slot->eng) return 500;

    ExecLaneThreadState *ts = get_tl_state(time_slice_us);
    if (!ts || !ts->worker) return 500;

    pthread_mutex_lock(&slot->step_mu);

    const bool cache_on = atomic_load_explicit(&g_cache_enabled, memory_order_relaxed) != 0;
    ExecLaneCachedConn *rw_cc = tl_checkout_conn(ts, (void *)slot->eng, cache_on);
    if (!rw_cc || !rw_cc->conn) {
        pthread_mutex_unlock(&slot->step_mu);
        return 500;
    }

    ExecLaneIvmCtx ic;
    memset(&ic, 0, sizeof(ic));
    ic.rw_ctx.worker = ts->worker;
    ic.rw_ctx.cached_conn = rw_cc;
    ic.rw_ctx.conn = rw_cc->conn;
    ic.rw_ctx.readonly_enforced = (readonly_token != 0);
    ic.rw_ctx.cache_enabled = cache_on;
    ic.rw_ctx.start_ms = mono_now_ms();
    ic.rw_ctx.daemon_timeout_ms = stmt_timeout_ms;
    if (stmt_timeout_ms == 0) {
        ic.rw_ctx.deadline_ms = 0;
    } else if (UINT64_MAX - ic.rw_ctx.start_ms < stmt_timeout_ms) {
        ic.rw_ctx.deadline_ms = UINT64_MAX;
    } else {
        ic.rw_ctx.deadline_ms = ic.rw_ctx.start_ms + stmt_timeout_ms;
    }
    ic.eng = slot->eng;
    ic.slot = slot;
    ic.stmt_timeout_ms = stmt_timeout_ms;
    ic.time_slice_us = time_slice_us;
    ic.cache_on = cache_on;

    sqlite3 *raw = db_conn_sqlite3(rw_cc->conn);
    if (raw) {
        sqlite3_set_authorizer(raw, exec_lane_authorizer, &ic.rw_ctx);
    }

    uint8_t *rp = NULL;
    size_t rl = 0;
    int32_t st = is_sub_register
        ? mvcc_exec_lane_ivm_sub_register(body, (size_t)blen, readonly_token, &kIvmVtable, &ic,
                                          &rp, &rl)
        : mvcc_exec_lane_ivm_step(body, (size_t)blen, readonly_token, &kIvmVtable, &ic,
                                  &rp, &rl);

    /* Close all pinned read connections (finalizing cached statements first!) and any unpromoted curr_pin. */
    for (int i = 1; i <= 2; i++) {
        ivm_close_pinned_conn(&ic.pin_conns[i], &ic.pin_caches[i]);
        for (uint32_t w = 0; w < EXEC_LANE_IVM_MAX_WORKERS; w++) {
            ivm_close_pinned_conn(&ic.parallel_conns[w][i], &ic.parallel_caches[w][i]);
        }
    }
    if (ic.curr_pin) {
        db_root_pin_release(ic.curr_pin);
        ic.curr_pin = NULL;
    }

    tl_checkin_conn(ts, rw_cc, !ic.rw_ctx.poisoned);

    pthread_mutex_unlock(&slot->step_mu);

    if (!is_sub_register && st == 200 && rp && rl > 0) {
        uint64_t wakes = json_scan_u64_field(rp, (size_t)rl, "wakes_enqueued");
        if (wakes > 0) {
            uint64_t txid_curr = json_scan_u64_field(rp, (size_t)rl, "txid_curr");
            uint64_t next_at = json_scan_u64_field(rp, (size_t)rl, "next_wake_at");
            ivm_record_wake_event(slot, wakes, txid_curr, (int64_t)next_at);
        }
    }

    if (out_ptr) *out_ptr = rp;
    if (out_len) *out_len = (uint64_t)rl;
    return st;
}

static int32_t ivm_run_step_on_slot(EngineIvmSlot *slot,
                                    const uint8_t *body, uint64_t blen,
                                    int32_t readonly_token,
                                    uint64_t stmt_timeout_ms,
                                    uint64_t time_slice_us,
                                    uint8_t **out_ptr, uint64_t *out_len) {
    return ivm_run_op_on_slot(slot, body, blen, readonly_token, stmt_timeout_ms, time_slice_us,
                              false, out_ptr, out_len);
}

int32_t daemon_exec_lane_ivm_step_c(uint8_t *eng_ptr,
                                    const uint8_t *body, uint64_t blen,
                                    int32_t readonly_token,
                                    uint64_t stmt_timeout_ms,
                                    uint64_t time_slice_us,
                                    uint8_t **out_ptr, uint64_t *out_len) {
    if (out_ptr) *out_ptr = NULL;
    if (out_len) *out_len = 0;
    if (!mvcc_exec_lane_is_enabled()) {
        uint8_t *rp = NULL;
        size_t rl = 0;
        int32_t st = mvcc_exec_lane_ivm_step(body, (size_t)blen, readonly_token, NULL, NULL,
                                             &rp, &rl);
        if (out_ptr) *out_ptr = rp;
        if (out_len) *out_len = (uint64_t)rl;
        return st;
    }
    if (!eng_ptr) return 500;

    db_engine *eng = (db_engine *)eng_ptr;
    EngineIvmSlot *slot = ivm_slot_acquire(eng);
    if (!slot) return 500;

    int32_t st = ivm_run_op_on_slot(
        slot, body, blen, readonly_token, stmt_timeout_ms, time_slice_us, false, out_ptr, out_len);
    ivm_slot_release(slot);
    return st;
}

int32_t daemon_exec_lane_ivm_sub_register_c(uint8_t *eng_ptr,
                                            const uint8_t *body, uint64_t blen,
                                            int32_t readonly_token,
                                            uint64_t stmt_timeout_ms,
                                            uint64_t time_slice_us,
                                            uint8_t **out_ptr, uint64_t *out_len) {
    if (out_ptr) *out_ptr = NULL;
    if (out_len) *out_len = 0;
    if (!mvcc_exec_lane_is_enabled()) {
        uint8_t *rp = NULL;
        size_t rl = 0;
        int32_t st = mvcc_exec_lane_ivm_sub_register(body, (size_t)blen, readonly_token, NULL, NULL,
                                                     &rp, &rl);
        if (out_ptr) *out_ptr = rp;
        if (out_len) *out_len = (uint64_t)rl;
        return st;
    }
    if (!eng_ptr) return 500;

    db_engine *eng = (db_engine *)eng_ptr;
    EngineIvmSlot *slot = ivm_slot_acquire(eng);
    if (!slot) return 500;

    int32_t st = ivm_run_op_on_slot(
        slot, body, blen, readonly_token, stmt_timeout_ms, time_slice_us, true, out_ptr, out_len);
    ivm_slot_release(slot);
    return st;
}

int32_t daemon_exec_lane_ivm_sub_ready_c(const uint8_t *sub_id, uint64_t slen) {
    if (!mvcc_exec_lane_is_enabled() || !sub_id || slen == 0) return -1;
    return mvcc_exec_lane_ivm_sub_ready(sub_id, (size_t)slen);
}

int32_t daemon_exec_lane_ivm_sub_poll_c(const uint8_t *sub_id, uint64_t slen,
                                        uint8_t **out_ptr, uint64_t *out_len) {
    if (out_ptr) *out_ptr = NULL;
    if (out_len) *out_len = 0;
    uint8_t *rp = NULL;
    size_t rl = 0;
    int32_t st = mvcc_exec_lane_ivm_sub_poll(sub_id, (size_t)slen, &rp, &rl);
    if (out_ptr) *out_ptr = rp;
    if (out_len) *out_len = (uint64_t)rl;
    return st;
}

int32_t daemon_exec_lane_ivm_sub_remove_c(const uint8_t *sub_id, uint64_t slen,
                                          uint8_t **out_ptr, uint64_t *out_len) {
    if (out_ptr) *out_ptr = NULL;
    if (out_len) *out_len = 0;
    uint8_t *rp = NULL;
    size_t rl = 0;
    int32_t st = mvcc_exec_lane_ivm_sub_remove(sub_id, (size_t)slen, &rp, &rl);
    daemon_exec_lane_ivm_events_poke_c();
    if (out_ptr) *out_ptr = rp;
    if (out_len) *out_len = (uint64_t)rl;
    return st;
}

void daemon_exec_lane_free_c(uint8_t *ptr, uint64_t len) {
    if (ptr) {
        mvcc_exec_lane_free_buf(ptr, (size_t)len);
    }
}
