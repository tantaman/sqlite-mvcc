/*
 * bakeoff.c — Head-to-Head Performance & Correctness Bake-Off Harness
 *             comparing Official SQLite 3.51.0 vs Lang-maker Bedrock MVCC SQLite.
 *
 * Build (Official SQLite 3.51.0):
 *   clang -O2 -std=c11 -Wall -Wextra -DBAKEOFF_USE_SYSTEM_SQLITE \
 *     benchmarks/bakeoff.c -lsqlite3 -lpthread -lm -o build/bakeoff_sqlite3
 *
 * Build (Bedrock MVCC SQLite):
 *   clang -O2 -std=c11 -Wall -Wextra -Iinclude \
 *     benchmarks/bakeoff.c build/libsqlite_mvcc.a -lpthread -lm -o build/bakeoff_mvcc
 *
 * Usage:
 *   ./build/bakeoff_<engine> [options]
 *     --scale <S>       Base rows N = 25 * S (default: 200 -> N = 5000)
 *     --mem             Use :memory: DB for Part 1 speedtest1 (default: temp file)
 *     --speedtest       Run Part 1 (single-thread speedtest1) only
 *     --concurrency     Run Part 2 (multi-threaded concurrency) only
 *     --all             Run Part 1 + Part 2 (default)
 *     --only <id>       Run only test ID (100..520 or 600..630)
 *     --repeat <k>      Repeat target test k times (default: 1; great with /usr/bin/sample)
 *     --timeout <sec>   Per-test soft loop timeout in seconds (default: 15, 0 = none)
 */

#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <inttypes.h>
#include <math.h>
#include <pthread.h>
#include <sched.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#ifdef BAKEOFF_USE_SYSTEM_SQLITE
#include <sqlite3.h>
#define ENGINE_NAME "sqlite3-3.51.0"
#else
#include "mvcc_sqlite.h"
#define ENGINE_NAME "mvcc-bedrock"
#endif

/* =========================================================================
 * Global Configuration & Temp File Cleanup
 * ========================================================================= */

typedef struct {
    int    scale;          /* default 200 -> N = 5000 */
    int    use_mem;        /* :memory: for Part 1 */
    int    run_speedtest;
    int    run_conc;
    int    run_counted;
    int    only_id;        /* 0 = all */
    int    repeat;         /* default 1 */
    double timeout_ms;     /* default 15000.0 ms, 0 = none */
} Config;

static Config g_cfg = {
    .scale         = 200,
    .use_mem       = 0,
    .run_speedtest = 1,
    .run_conc      = 1,
    .run_counted   = 0,
    .only_id       = 0,
    .repeat        = 1,
    .timeout_ms    = 15000.0,
};

static char g_tmp_st_path[256]   = {0};
static char g_tmp_conc_path[256] = {0};

static void unlink_db_bundle(const char *path) {
    if (!path || !path[0] || strcmp(path, ":memory:") == 0) return;
    (void)unlink(path);
    char side[320];
    snprintf(side, sizeof(side), "%s-wal", path);
    (void)unlink(side);
    snprintf(side, sizeof(side), "%s-shm", path);
    (void)unlink(side);
    snprintf(side, sizeof(side), "%s-journal", path);
    (void)unlink(side);
}

static void cleanup_all_temps(void) {
    unlink_db_bundle(g_tmp_st_path);
    unlink_db_bundle(g_tmp_conc_path);
    g_tmp_st_path[0] = '\0';
    g_tmp_conc_path[0] = '\0';
}

/* =========================================================================
 * High-Resolution Monotonic Clock & Portable Barrier
 * ========================================================================= */

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static double now_ms(void) {
    return (double)now_ns() / 1e6;
}

static void sleep_ms(double ms) {
    if (ms <= 0.0) return;
    struct timespec req;
    req.tv_sec = (time_t)(ms / 1000.0);
    double rem_ms = ms - (double)req.tv_sec * 1000.0;
    req.tv_nsec = (long)(rem_ms * 1e6);
    if (req.tv_nsec < 0) req.tv_nsec = 0;
    if (req.tv_nsec >= 1000000000L) {
        req.tv_sec += 1;
        req.tv_nsec -= 1000000000L;
    }
    while (nanosleep(&req, &req) == -1 && errno == EINTR) {
    }
}

typedef struct {
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    unsigned        threshold;
    unsigned        waiting;
    unsigned        generation;
} bakeoff_barrier_t;

static void barrier_init(bakeoff_barrier_t *b, unsigned count) {
    pthread_mutex_init(&b->mu, NULL);
    pthread_cond_init(&b->cv, NULL);
    b->threshold  = count;
    b->waiting    = 0;
    b->generation = 0;
}

static void barrier_wait(bakeoff_barrier_t *b) {
    pthread_mutex_lock(&b->mu);
    unsigned gen = b->generation;
    b->waiting++;
    if (b->waiting >= b->threshold) {
        b->generation++;
        b->waiting = 0;
        pthread_cond_broadcast(&b->cv);
    } else {
        while (gen == b->generation) {
            pthread_cond_wait(&b->cv, &b->mu);
        }
    }
    pthread_mutex_unlock(&b->mu);
}

static void barrier_destroy(bakeoff_barrier_t *b) {
    pthread_cond_destroy(&b->cv);
    pthread_mutex_destroy(&b->mu);
}

/* =========================================================================
 * Official SQLite speedtest1.c PRNG, Swizzle & Number-Name Generator
 * ========================================================================= */

static unsigned int g_st_x = 0xad131d0bu;
static unsigned int g_st_y = 0x44f9eac8u;

static void speedtest1_seed(void) {
    g_st_x = 0xad131d0bu;
    g_st_y = 0x44f9eac8u;
}

static unsigned int speedtest1_random(void) {
    g_st_x = (g_st_x >> 1) ^ ((1u + ~(g_st_x & 1u)) & 0xd0000001u);
    g_st_y = g_st_y * 1103515245u + 12345u;
    return g_st_x ^ g_st_y;
}

static unsigned int swizzle(unsigned int in, unsigned int limit) {
    unsigned int out = 0;
    while (limit) {
        out = (out << 1) | (in & 1u);
        in >>= 1;
        limit >>= 1;
    }
    return out;
}

static unsigned int roundup_allones(unsigned int limit) {
    unsigned int m = 1;
    while (m < limit) m = (m << 1) + 1u;
    return m;
}

static int speedtest1_numbername(unsigned int n, char *zOut, int nOut) {
    static const char *ones[] = {
        "zero", "one", "two", "three", "four", "five",
        "six", "seven", "eight", "nine", "ten", "eleven", "twelve",
        "thirteen", "fourteen", "fifteen", "sixteen", "seventeen",
        "eighteen", "nineteen"
    };
    static const char *tens[] = {
        "", "ten", "twenty", "thirty", "forty",
        "fifty", "sixty", "seventy", "eighty", "ninety"
    };
    int i = 0;
    if (nOut <= 0) return 0;
    zOut[0] = '\0';

    if (n >= 1000000000u) {
        i += speedtest1_numbername(n / 1000000000u, zOut + i, nOut - i);
        if (i < nOut) {
            snprintf(zOut + i, (size_t)(nOut - i), " billion");
            i += (int)strlen(zOut + i);
        }
        n %= 1000000000u;
    }
    if (n >= 1000000u) {
        if (i && i < nOut - 1) zOut[i++] = ' ';
        i += speedtest1_numbername(n / 1000000u, zOut + i, nOut - i);
        if (i < nOut) {
            snprintf(zOut + i, (size_t)(nOut - i), " million");
            i += (int)strlen(zOut + i);
        }
        n %= 1000000u;
    }
    if (n >= 1000u) {
        if (i && i < nOut - 1) zOut[i++] = ' ';
        i += speedtest1_numbername(n / 1000u, zOut + i, nOut - i);
        if (i < nOut) {
            snprintf(zOut + i, (size_t)(nOut - i), " thousand");
            i += (int)strlen(zOut + i);
        }
        n %= 1000u;
    }
    if (n >= 100u) {
        if (i && i < nOut - 1) zOut[i++] = ' ';
        if (i < nOut) {
            snprintf(zOut + i, (size_t)(nOut - i), "%s hundred", ones[n / 100u]);
            i += (int)strlen(zOut + i);
        }
        n %= 100u;
    }
    if (n >= 20u) {
        if (i && i < nOut - 1) zOut[i++] = ' ';
        if (i < nOut) {
            snprintf(zOut + i, (size_t)(nOut - i), "%s", tens[n / 10u]);
            i += (int)strlen(zOut + i);
        }
        n %= 10u;
    }
    if (n > 0u) {
        if (i && i < nOut - 1) zOut[i++] = ' ';
        if (i < nOut) {
            snprintf(zOut + i, (size_t)(nOut - i), "%s", ones[n]);
            i += (int)strlen(zOut + i);
        }
    }
    if (i == 0) {
        snprintf(zOut, (size_t)nOut, "zero");
        i = (int)strlen(zOut);
    }
    return i;
}

static uint64_t xorshift64(uint64_t *state) {
    uint64_t x = *state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    *state = x;
    return x * 2685821657736338717ULL;
}

/* =========================================================================
 * Deterministic Result Checksums (Ordered & Order-Independent Multiset)
 * ========================================================================= */

static uint64_t splitmix64(uint64_t x) {
    x += 0x9e3779b97f4a7c15ULL;
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
    return x ^ (x >> 31);
}

static uint64_t fnv1a_bytes(uint64_t h, const unsigned char *p, int len) {
    for (int i = 0; i < len; i++) {
        h ^= (uint64_t)p[i];
        h *= 0x100000001b3ULL;
    }
    return h;
}

typedef struct {
    uint64_t rows;
    uint64_t sum_h;
    uint64_t xor_h;
    uint64_t ord_h;
    int      ordered;
} Checksum;

static void csum_init(Checksum *cs, int ordered) {
    memset(cs, 0, sizeof(*cs));
    cs->ordered = ordered;
}

static uint64_t hash_stmt_row(sqlite3_stmt *st) {
    int ncols = sqlite3_column_count(st);
    uint64_t h = 0xcbf29ce484222325ULL ^ (uint64_t)ncols;
    for (int c = 0; c < ncols; c++) {
        int ty = sqlite3_column_type(st, c);
        h = splitmix64(h ^ (uint64_t)((c + 1) * 31 + ty));
        if (ty == SQLITE_INTEGER) {
            uint64_t v = (uint64_t)sqlite3_column_int64(st, c);
            h = splitmix64(h ^ v);
        } else if (ty == SQLITE_FLOAT) {
            double d = sqlite3_column_double(st, c);
            int64_t q = (int64_t)llround(d * 1000000.0);
            h = splitmix64(h ^ (uint64_t)q);
        } else if (ty == SQLITE_TEXT) {
            const unsigned char *s = sqlite3_column_text(st, c);
            int n = sqlite3_column_bytes(st, c);
            h = fnv1a_bytes(h ^ (uint64_t)n, s ? s : (const unsigned char *)"", n);
        } else if (ty == SQLITE_BLOB) {
            const unsigned char *b = (const unsigned char *)sqlite3_column_blob(st, c);
            int n = sqlite3_column_bytes(st, c);
            h = fnv1a_bytes(h ^ (uint64_t)n, b ? b : (const unsigned char *)"", n);
        }
    }
    return h;
}

static void csum_add_row(Checksum *cs, uint64_t rh) {
    cs->rows++;
    if (cs->ordered) {
        cs->ord_h = splitmix64(cs->ord_h ^ rh);
    } else {
        uint64_t m = splitmix64(rh);
        cs->sum_h += m;
        cs->xor_h ^= m;
    }
}

static uint64_t csum_digest(const Checksum *cs) {
    if (cs->ordered) {
        return splitmix64(cs->rows ^ cs->ord_h);
    }
    return splitmix64(cs->rows) ^ cs->sum_h ^ (cs->xor_h * 0x9e3779b97f4a7c15ULL);
}

/* =========================================================================
 * SQL Execution Helpers
 * ========================================================================= */

typedef enum {
    ST_OK = 0,
    ST_ERR = 1,
    ST_TIMEOUT = 2,
} TestStatus;

typedef struct {
    TestStatus status;
    double     elapsed_ms;
    uint64_t   rows;
    uint64_t   digest;
    int        completed_iters;
    int        target_iters;
    int        last_rc;
    char       errmsg[160];
} TestOutcome;

static void outcome_set_err(TestOutcome *o, sqlite3 *db, int rc, const char *ctx) {
    o->status = ST_ERR;
    o->last_rc = rc;
    const char *m = (db && sqlite3_errmsg(db)) ? sqlite3_errmsg(db) : "error";
    snprintf(o->errmsg, sizeof(o->errmsg), "%s: rc=%d (%s)", ctx, rc, m);
}

static int exec_simple(sqlite3 *db, const char *sql, TestOutcome *o) {
    char *err = NULL;
    int rc = sqlite3_exec(db, sql, NULL, NULL, &err);
    if (rc != SQLITE_OK) {
        if (o) {
            o->status = ST_ERR;
            o->last_rc = rc;
            snprintf(o->errmsg, sizeof(o->errmsg), "rc=%d (%s)",
                     rc, err ? err : (sqlite3_errmsg(db) ? sqlite3_errmsg(db) : "error"));
        }
        if (err) sqlite3_free(err);
        return rc;
    }
    if (err) sqlite3_free(err);
    return SQLITE_OK;
}

static void exec_rollback_quiet(sqlite3 *db) {
    char *err = NULL;
    (void)sqlite3_exec(db, "ROLLBACK;", NULL, NULL, &err);
    if (err) sqlite3_free(err);
}

static int step_and_checksum(sqlite3 *db, sqlite3_stmt *st, Checksum *cs,
                             uint64_t iter_salt, TestOutcome *o) {
    int rc;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        uint64_t rh = hash_stmt_row(st);
        if (iter_salt != 0) rh ^= splitmix64(iter_salt);
        csum_add_row(cs, rh);
    }
    if (rc != SQLITE_DONE) {
        if (o) outcome_set_err(o, db, rc, "step");
        return rc;
    }
    return SQLITE_OK;
}

static int query_checksum_sql(sqlite3 *db, const char *sql, Checksum *cs, TestOutcome *o) {
    sqlite3_stmt *st = NULL;
    int rc = sqlite3_prepare_v2(db, sql, -1, &st, NULL);
    if (rc != SQLITE_OK) {
        if (o) outcome_set_err(o, db, rc, "prepare");
        return rc;
    }
    rc = step_and_checksum(db, st, cs, 0, o);
    sqlite3_finalize(st);
    return rc;
}

static int timed_out(double t0_ms) {
    if (g_cfg.timeout_ms <= 0.0) return 0;
    return (now_ms() - t0_ms) > g_cfg.timeout_ms;
}

static int configure_connection(sqlite3 *db, int sync_full, int set_wal) {
    (void)exec_simple(db, "PRAGMA busy_timeout=10000;", NULL);
    if (set_wal) {
        (void)exec_simple(db, "PRAGMA journal_mode=WAL;", NULL);
    }
    if (sync_full) {
        (void)exec_simple(db, "PRAGMA synchronous=FULL;", NULL);
    } else {
        (void)exec_simple(db, "PRAGMA synchronous=NORMAL;", NULL);
    }
    return SQLITE_OK;
}

/* =========================================================================
 * Part 1: Official speedtest1 Single-Thread Tests (100 .. 520)
 * ========================================================================= */

typedef struct {
    int          N;      /* 25 * scale (default 5000) */
    unsigned int maxb;   /* roundup_allones(N) */
} StParams;

static int scale_count(int base_at_5000, int N, int min_v) {
    int64_t v = ((int64_t)base_at_5000 * (int64_t)N + 2500) / 5000;
    if (v < min_v) v = min_v;
    return (int)v;
}

/* Test 100: N INSERTs into unindexed t1(a INTEGER, b INTEGER, c TEXT) */
static void run_100(sqlite3 *db, const StParams *p, int silent, TestOutcome *o) {
    char zNum[256];
    sqlite3_stmt *st = NULL;
    double t0 = now_ms();
    int in_tx = 0;

    if (exec_simple(db, "BEGIN;", o) != SQLITE_OK) goto fail;
    in_tx = 1;
    if (exec_simple(db, "CREATE TABLE t1(a INTEGER, b INTEGER, c TEXT);", o) != SQLITE_OK) goto fail;
    int rc = sqlite3_prepare_v2(db, "INSERT INTO t1 VALUES(?1, ?2, ?3);", -1, &st, NULL);
    if (rc != SQLITE_OK) { outcome_set_err(o, db, rc, "prepare"); goto fail; }

    for (int i = 1; i <= p->N; i++) {
        if ((i & 31) == 0 && !silent && timed_out(t0)) {
            o->status = ST_TIMEOUT;
            o->completed_iters = i - 1;
            o->target_iters = p->N;
            goto cleanup;
        }
        unsigned int x1 = swizzle((unsigned int)i, p->maxb);
        speedtest1_numbername(x1, zNum, (int)sizeof(zNum));
        sqlite3_bind_int64(st, 1, (sqlite3_int64)x1);
        sqlite3_bind_int(st, 2, i);
        sqlite3_bind_text(st, 3, zNum, -1, SQLITE_STATIC);
        rc = sqlite3_step(st);
        if (rc != SQLITE_DONE) { outcome_set_err(o, db, rc, "step"); goto fail; }
        sqlite3_reset(st);
    }
    sqlite3_finalize(st);
    st = NULL;
    if (exec_simple(db, "COMMIT;", o) != SQLITE_OK) goto fail;
    in_tx = 0;
    o->elapsed_ms = now_ms() - t0;

    if (!silent) {
        Checksum cs;
        csum_init(&cs, 1);
        if (query_checksum_sql(db, "SELECT count(*), sum(a), sum(b), sum(length(c)) FROM t1;", &cs, o) != SQLITE_OK)
            return;
        o->rows = cs.rows;
        o->digest = csum_digest(&cs);
    }
    o->status = ST_OK;
    return;

cleanup:
    o->elapsed_ms = now_ms() - t0;
    if (st) sqlite3_finalize(st);
    if (in_tx) exec_rollback_quiet(db);
    return;

fail:
    o->elapsed_ms = now_ms() - t0;
    if (st) sqlite3_finalize(st);
    if (in_tx) exec_rollback_quiet(db);
}

/* Test 110: N ordered INSERTs into t2(a INTEGER PRIMARY KEY, b INTEGER, c TEXT) */
static void run_110(sqlite3 *db, const StParams *p, int silent, TestOutcome *o) {
    char zNum[256];
    sqlite3_stmt *st = NULL;
    double t0 = now_ms();
    int in_tx = 0;

    if (exec_simple(db, "BEGIN;", o) != SQLITE_OK) goto fail;
    in_tx = 1;
    if (exec_simple(db, "CREATE TABLE t2(a INTEGER PRIMARY KEY, b INTEGER, c TEXT);", o) != SQLITE_OK) goto fail;
    int rc = sqlite3_prepare_v2(db, "INSERT INTO t2 VALUES(?1, ?2, ?3);", -1, &st, NULL);
    if (rc != SQLITE_OK) { outcome_set_err(o, db, rc, "prepare"); goto fail; }

    for (int i = 1; i <= p->N; i++) {
        if ((i & 31) == 0 && !silent && timed_out(t0)) {
            o->status = ST_TIMEOUT;
            o->completed_iters = i - 1;
            o->target_iters = p->N;
            goto cleanup;
        }
        unsigned int x1 = swizzle((unsigned int)i, p->maxb);
        speedtest1_numbername(x1, zNum, (int)sizeof(zNum));
        sqlite3_bind_int(st, 1, i);
        sqlite3_bind_int64(st, 2, (sqlite3_int64)x1);
        sqlite3_bind_text(st, 3, zNum, -1, SQLITE_STATIC);
        rc = sqlite3_step(st);
        if (rc != SQLITE_DONE) { outcome_set_err(o, db, rc, "step"); goto fail; }
        sqlite3_reset(st);
    }
    sqlite3_finalize(st);
    st = NULL;
    if (exec_simple(db, "COMMIT;", o) != SQLITE_OK) goto fail;
    in_tx = 0;
    o->elapsed_ms = now_ms() - t0;

    if (!silent) {
        Checksum cs;
        csum_init(&cs, 1);
        if (query_checksum_sql(db, "SELECT count(*), sum(a), sum(b), sum(length(c)) FROM t2;", &cs, o) != SQLITE_OK)
            return;
        o->rows = cs.rows;
        o->digest = csum_digest(&cs);
    }
    o->status = ST_OK;
    return;

cleanup:
    o->elapsed_ms = now_ms() - t0;
    if (st) sqlite3_finalize(st);
    if (in_tx) exec_rollback_quiet(db);
    return;

fail:
    o->elapsed_ms = now_ms() - t0;
    if (st) sqlite3_finalize(st);
    if (in_tx) exec_rollback_quiet(db);
}

/* Test 120: N unordered INSERTs into t3(a INTEGER PRIMARY KEY, b INTEGER, c TEXT) */
static void run_120(sqlite3 *db, const StParams *p, int silent, TestOutcome *o) {
    char zNum[256];
    sqlite3_stmt *st = NULL;
    double t0 = now_ms();
    int in_tx = 0;

    if (exec_simple(db, "BEGIN;", o) != SQLITE_OK) goto fail;
    in_tx = 1;
    if (exec_simple(db, "CREATE TABLE t3(a INTEGER PRIMARY KEY, b INTEGER, c TEXT);", o) != SQLITE_OK) goto fail;
    int rc = sqlite3_prepare_v2(db, "INSERT INTO t3 VALUES(?1, ?2, ?3);", -1, &st, NULL);
    if (rc != SQLITE_OK) { outcome_set_err(o, db, rc, "prepare"); goto fail; }

    for (int i = 1; i <= p->N; i++) {
        if ((i & 31) == 0 && !silent && timed_out(t0)) {
            o->status = ST_TIMEOUT;
            o->completed_iters = i - 1;
            o->target_iters = p->N;
            goto cleanup;
        }
        unsigned int x1 = swizzle((unsigned int)i, p->maxb);
        speedtest1_numbername(x1, zNum, (int)sizeof(zNum));
        sqlite3_bind_int64(st, 1, (sqlite3_int64)x1);
        sqlite3_bind_int(st, 2, i);
        sqlite3_bind_text(st, 3, zNum, -1, SQLITE_STATIC);
        rc = sqlite3_step(st);
        if (rc != SQLITE_DONE) { outcome_set_err(o, db, rc, "step"); goto fail; }
        sqlite3_reset(st);
    }
    sqlite3_finalize(st);
    st = NULL;
    if (exec_simple(db, "COMMIT;", o) != SQLITE_OK) goto fail;
    in_tx = 0;
    o->elapsed_ms = now_ms() - t0;

    if (!silent) {
        Checksum cs;
        csum_init(&cs, 1);
        if (query_checksum_sql(db, "SELECT count(*), sum(a), sum(b), sum(length(c)) FROM t3;", &cs, o) != SQLITE_OK)
            return;
        o->rows = cs.rows;
        o->digest = csum_digest(&cs);
    }
    o->status = ST_OK;
    return;

cleanup:
    o->elapsed_ms = now_ms() - t0;
    if (st) sqlite3_finalize(st);
    if (in_tx) exec_rollback_quiet(db);
    return;

fail:
    o->elapsed_ms = now_ms() - t0;
    if (st) sqlite3_finalize(st);
    if (in_tx) exec_rollback_quiet(db);
}

/* Test 130: 50 SELECTs, numeric BETWEEN, unindexed (t1) */
static void run_130(sqlite3 *db, const StParams *p, int silent, TestOutcome *o) {
    (void)silent;
    int n = scale_count(50, p->N, 10);
    sqlite3_stmt *st = NULL;
    Checksum cs;
    csum_init(&cs, 1);
    speedtest1_seed();
    double t0 = now_ms();
    int in_tx = 0;

    if (exec_simple(db, "BEGIN;", o) != SQLITE_OK) goto fail;
    in_tx = 1;
    int rc = sqlite3_prepare_v2(
        db,
        "SELECT count(*), avg(b), sum(length(c)), group_concat(c) FROM t1 WHERE b BETWEEN ?1 AND ?2;",
        -1, &st, NULL);
    if (rc != SQLITE_OK) { outcome_set_err(o, db, rc, "prepare"); goto fail; }

    for (int i = 1; i <= n; i++) {
        if (timed_out(t0)) {
            o->status = ST_TIMEOUT;
            o->completed_iters = i - 1;
            o->target_iters = n;
            goto cleanup;
        }
        unsigned int x1 = speedtest1_random() % (unsigned int)p->N + 1u;
        unsigned int x2 = speedtest1_random() % 10u + (unsigned int)(p->N / 500 + 1) + x1;
        sqlite3_bind_int(st, 1, (int)x1);
        sqlite3_bind_int(st, 2, (int)x2);
        if (step_and_checksum(db, st, &cs, 0, o) != SQLITE_OK) goto fail;
        sqlite3_reset(st);
    }
    sqlite3_finalize(st);
    st = NULL;
    if (exec_simple(db, "COMMIT;", o) != SQLITE_OK) goto fail;
    in_tx = 0;
    o->elapsed_ms = now_ms() - t0;
    o->rows = cs.rows;
    o->digest = csum_digest(&cs);
    o->status = ST_OK;
    return;

cleanup:
    o->elapsed_ms = now_ms() - t0;
    if (st) sqlite3_finalize(st);
    if (in_tx) exec_rollback_quiet(db);
    return;

fail:
    o->elapsed_ms = now_ms() - t0;
    if (st) sqlite3_finalize(st);
    if (in_tx) exec_rollback_quiet(db);
}

/* Test 140: 50 SELECTs, LIKE, unindexed (t1) */
static void run_140(sqlite3 *db, const StParams *p, int silent, TestOutcome *o) {
    (void)silent;
    int n = scale_count(50, p->N, 10);
    char zNum[256];
    sqlite3_stmt *st = NULL;
    Checksum cs;
    csum_init(&cs, 1);
    speedtest1_seed();
    double t0 = now_ms();
    int in_tx = 0;

    if (exec_simple(db, "BEGIN;", o) != SQLITE_OK) goto fail;
    in_tx = 1;
    int rc = sqlite3_prepare_v2(
        db,
        "SELECT count(*), avg(b), sum(length(c)), group_concat(c) FROM t1 WHERE c LIKE ?1;",
        -1, &st, NULL);
    if (rc != SQLITE_OK) { outcome_set_err(o, db, rc, "prepare"); goto fail; }

    for (int i = 1; i <= n; i++) {
        if (timed_out(t0)) {
            o->status = ST_TIMEOUT;
            o->completed_iters = i - 1;
            o->target_iters = n;
            goto cleanup;
        }
        zNum[0] = '%';
        int len = speedtest1_numbername((unsigned int)i, zNum + 1, (int)sizeof(zNum) - 3);
        zNum[len + 1] = '%';
        zNum[len + 2] = '\0';
        sqlite3_bind_text(st, 1, zNum, len + 2, SQLITE_STATIC);
        if (step_and_checksum(db, st, &cs, 0, o) != SQLITE_OK) goto fail;
        sqlite3_reset(st);
    }
    sqlite3_finalize(st);
    st = NULL;
    if (exec_simple(db, "COMMIT;", o) != SQLITE_OK) goto fail;
    in_tx = 0;
    o->elapsed_ms = now_ms() - t0;
    o->rows = cs.rows;
    o->digest = csum_digest(&cs);
    o->status = ST_OK;
    return;

cleanup:
    o->elapsed_ms = now_ms() - t0;
    if (st) sqlite3_finalize(st);
    if (in_tx) exec_rollback_quiet(db);
    return;

fail:
    o->elapsed_ms = now_ms() - t0;
    if (st) sqlite3_finalize(st);
    if (in_tx) exec_rollback_quiet(db);
}

/* Test 142: 50 SELECTs w/ ORDER BY b, unindexed (t1) */
static void run_142(sqlite3 *db, const StParams *p, int silent, TestOutcome *o) {
    (void)silent;
    int n = scale_count(50, p->N, 10);
    char zNum[256];
    sqlite3_stmt *st = NULL;
    Checksum cs;
    csum_init(&cs, 1); /* order-sensitive: t1.b is unique */
    speedtest1_seed();
    double t0 = now_ms();
    int in_tx = 0;

    if (exec_simple(db, "BEGIN;", o) != SQLITE_OK) goto fail;
    in_tx = 1;
    int rc = sqlite3_prepare_v2(
        db,
        "SELECT a, b, c FROM t1 WHERE c LIKE ?1 ORDER BY b;",
        -1, &st, NULL);
    if (rc != SQLITE_OK) { outcome_set_err(o, db, rc, "prepare"); goto fail; }

    for (int i = 1; i <= n; i++) {
        if (timed_out(t0)) {
            o->status = ST_TIMEOUT;
            o->completed_iters = i - 1;
            o->target_iters = n;
            goto cleanup;
        }
        zNum[0] = '%';
        int len = speedtest1_numbername((unsigned int)i, zNum + 1, (int)sizeof(zNum) - 3);
        zNum[len + 1] = '%';
        zNum[len + 2] = '\0';
        sqlite3_bind_text(st, 1, zNum, len + 2, SQLITE_STATIC);
        if (step_and_checksum(db, st, &cs, 0, o) != SQLITE_OK) goto fail;
        sqlite3_reset(st);
    }
    sqlite3_finalize(st);
    st = NULL;
    if (exec_simple(db, "COMMIT;", o) != SQLITE_OK) goto fail;
    in_tx = 0;
    o->elapsed_ms = now_ms() - t0;
    o->rows = cs.rows;
    o->digest = csum_digest(&cs);
    o->status = ST_OK;
    return;

cleanup:
    o->elapsed_ms = now_ms() - t0;
    if (st) sqlite3_finalize(st);
    if (in_tx) exec_rollback_quiet(db);
    return;

fail:
    o->elapsed_ms = now_ms() - t0;
    if (st) sqlite3_finalize(st);
    if (in_tx) exec_rollback_quiet(db);
}

/* Test 145: 50 SELECTs w/ ORDER BY b LIMIT 10, unindexed (t1) */
static void run_145(sqlite3 *db, const StParams *p, int silent, TestOutcome *o) {
    (void)silent;
    int n = scale_count(50, p->N, 10);
    char zNum[256];
    sqlite3_stmt *st = NULL;
    Checksum cs;
    csum_init(&cs, 1);
    speedtest1_seed();
    double t0 = now_ms();
    int in_tx = 0;

    if (exec_simple(db, "BEGIN;", o) != SQLITE_OK) goto fail;
    in_tx = 1;
    int rc = sqlite3_prepare_v2(
        db,
        "SELECT a, b, c FROM t1 WHERE c LIKE ?1 ORDER BY b LIMIT 10;",
        -1, &st, NULL);
    if (rc != SQLITE_OK) { outcome_set_err(o, db, rc, "prepare"); goto fail; }

    for (int i = 1; i <= n; i++) {
        if (timed_out(t0)) {
            o->status = ST_TIMEOUT;
            o->completed_iters = i - 1;
            o->target_iters = n;
            goto cleanup;
        }
        zNum[0] = '%';
        int len = speedtest1_numbername((unsigned int)i, zNum + 1, (int)sizeof(zNum) - 3);
        zNum[len + 1] = '%';
        zNum[len + 2] = '\0';
        sqlite3_bind_text(st, 1, zNum, len + 2, SQLITE_STATIC);
        if (step_and_checksum(db, st, &cs, 0, o) != SQLITE_OK) goto fail;
        sqlite3_reset(st);
    }
    sqlite3_finalize(st);
    st = NULL;
    if (exec_simple(db, "COMMIT;", o) != SQLITE_OK) goto fail;
    in_tx = 0;
    o->elapsed_ms = now_ms() - t0;
    o->rows = cs.rows;
    o->digest = csum_digest(&cs);
    o->status = ST_OK;
    return;

cleanup:
    o->elapsed_ms = now_ms() - t0;
    if (st) sqlite3_finalize(st);
    if (in_tx) exec_rollback_quiet(db);
    return;

fail:
    o->elapsed_ms = now_ms() - t0;
    if (st) sqlite3_finalize(st);
    if (in_tx) exec_rollback_quiet(db);
}

/* Test 150: CREATE INDEX five times (t1b, t1c, t2b, t2c, t3b) */
static void run_150(sqlite3 *db, const StParams *p, int silent, TestOutcome *o) {
    (void)p;
    double t0 = now_ms();
    int in_tx = 0;

    if (exec_simple(db, "BEGIN;", o) != SQLITE_OK) goto fail;
    in_tx = 1;
    if (exec_simple(db, "CREATE UNIQUE INDEX t1b ON t1(b);", o) != SQLITE_OK) goto fail;
    if (exec_simple(db, "CREATE INDEX t1c ON t1(c);", o) != SQLITE_OK) goto fail;
    if (exec_simple(db, "CREATE UNIQUE INDEX t2b ON t2(b);", o) != SQLITE_OK) goto fail;
    if (exec_simple(db, "CREATE INDEX t2c ON t2(c);", o) != SQLITE_OK) goto fail;
    if (exec_simple(db, "CREATE INDEX t3b ON t3(b);", o) != SQLITE_OK) goto fail;
    if (exec_simple(db, "COMMIT;", o) != SQLITE_OK) goto fail;
    in_tx = 0;
    o->elapsed_ms = now_ms() - t0;

    if (!silent) {
        Checksum cs;
        csum_init(&cs, 1);
        if (query_checksum_sql(db, "SELECT count(*) FROM t1;", &cs, o) != SQLITE_OK) return;
        if (query_checksum_sql(db, "SELECT count(*) FROM t2;", &cs, o) != SQLITE_OK) return;
        if (query_checksum_sql(db, "SELECT count(*) FROM t3;", &cs, o) != SQLITE_OK) return;
        o->rows = cs.rows;
        o->digest = csum_digest(&cs);
    }
    o->status = ST_OK;
    return;

fail:
    o->elapsed_ms = now_ms() - t0;
    if (in_tx) exec_rollback_quiet(db);
}

/* Test 160: 500 SELECTs, numeric BETWEEN, secondary-indexed (t2.b) */
static void run_160(sqlite3 *db, const StParams *p, int silent, TestOutcome *o) {
    (void)silent;
    int n = scale_count(500, p->N, 50);
    sqlite3_stmt *st = NULL;
    Checksum cs;
    csum_init(&cs, 1);
    speedtest1_seed();
    double t0 = now_ms();
    int in_tx = 0;

    if (exec_simple(db, "BEGIN;", o) != SQLITE_OK) goto fail;
    in_tx = 1;
    int rc = sqlite3_prepare_v2(
        db,
        "SELECT count(*), avg(b), sum(length(c)), sum(a) FROM t2 WHERE b BETWEEN ?1 AND ?2;",
        -1, &st, NULL);
    if (rc != SQLITE_OK) { outcome_set_err(o, db, rc, "prepare"); goto fail; }

    for (int i = 1; i <= n; i++) {
        if ((i & 7) == 0 && timed_out(t0)) {
            o->status = ST_TIMEOUT;
            o->completed_iters = i - 1;
            o->target_iters = n;
            goto cleanup;
        }
        unsigned int x1 = speedtest1_random() % p->maxb;
        unsigned int x2 = speedtest1_random() % 10u + (unsigned int)(p->N / 500 + 1) + x1;
        sqlite3_bind_int(st, 1, (int)x1);
        sqlite3_bind_int(st, 2, (int)x2);
        if (step_and_checksum(db, st, &cs, 0, o) != SQLITE_OK) goto fail;
        sqlite3_reset(st);
    }
    sqlite3_finalize(st);
    st = NULL;
    if (exec_simple(db, "COMMIT;", o) != SQLITE_OK) goto fail;
    in_tx = 0;
    o->elapsed_ms = now_ms() - t0;
    o->rows = cs.rows;
    o->digest = csum_digest(&cs);
    o->status = ST_OK;
    return;

cleanup:
    o->elapsed_ms = now_ms() - t0;
    if (st) sqlite3_finalize(st);
    if (in_tx) exec_rollback_quiet(db);
    return;

fail:
    o->elapsed_ms = now_ms() - t0;
    if (st) sqlite3_finalize(st);
    if (in_tx) exec_rollback_quiet(db);
}

/* Test 161: 500 SELECTs, numeric BETWEEN, PK (t2.a) */
static void run_161(sqlite3 *db, const StParams *p, int silent, TestOutcome *o) {
    (void)silent;
    int n = scale_count(500, p->N, 50);
    sqlite3_stmt *st = NULL;
    Checksum cs;
    csum_init(&cs, 1);
    speedtest1_seed();
    double t0 = now_ms();
    int in_tx = 0;

    if (exec_simple(db, "BEGIN;", o) != SQLITE_OK) goto fail;
    in_tx = 1;
    int rc = sqlite3_prepare_v2(
        db,
        "SELECT count(*), avg(b), sum(length(c)), sum(a) FROM t2 WHERE a BETWEEN ?1 AND ?2;",
        -1, &st, NULL);
    if (rc != SQLITE_OK) { outcome_set_err(o, db, rc, "prepare"); goto fail; }

    for (int i = 1; i <= n; i++) {
        if ((i & 7) == 0 && timed_out(t0)) {
            o->status = ST_TIMEOUT;
            o->completed_iters = i - 1;
            o->target_iters = n;
            goto cleanup;
        }
        unsigned int x1 = speedtest1_random() % (unsigned int)p->N + 1u;
        unsigned int x2 = speedtest1_random() % 10u + (unsigned int)(p->N / 500 + 1) + x1;
        sqlite3_bind_int(st, 1, (int)x1);
        sqlite3_bind_int(st, 2, (int)x2);
        if (step_and_checksum(db, st, &cs, 0, o) != SQLITE_OK) goto fail;
        sqlite3_reset(st);
    }
    sqlite3_finalize(st);
    st = NULL;
    if (exec_simple(db, "COMMIT;", o) != SQLITE_OK) goto fail;
    in_tx = 0;
    o->elapsed_ms = now_ms() - t0;
    o->rows = cs.rows;
    o->digest = csum_digest(&cs);
    o->status = ST_OK;
    return;

cleanup:
    o->elapsed_ms = now_ms() - t0;
    if (st) sqlite3_finalize(st);
    if (in_tx) exec_rollback_quiet(db);
    return;

fail:
    o->elapsed_ms = now_ms() - t0;
    if (st) sqlite3_finalize(st);
    if (in_tx) exec_rollback_quiet(db);
}

/* Test 170: 500 SELECTs, text BETWEEN, secondary-indexed (t2.c) */
static void run_170(sqlite3 *db, const StParams *p, int silent, TestOutcome *o) {
    (void)silent;
    int n = scale_count(500, p->N, 50);
    char zNum[256];
    sqlite3_stmt *st = NULL;
    Checksum cs;
    csum_init(&cs, 1);
    speedtest1_seed();
    double t0 = now_ms();
    int in_tx = 0;

    if (exec_simple(db, "BEGIN;", o) != SQLITE_OK) goto fail;
    in_tx = 1;
    int rc = sqlite3_prepare_v2(
        db,
        "SELECT count(*), avg(b), sum(length(c)), sum(a) FROM t2 WHERE c BETWEEN ?1 AND (?1 || '~');",
        -1, &st, NULL);
    if (rc != SQLITE_OK) { outcome_set_err(o, db, rc, "prepare"); goto fail; }

    for (int i = 1; i <= n; i++) {
        if ((i & 7) == 0 && timed_out(t0)) {
            o->status = ST_TIMEOUT;
            o->completed_iters = i - 1;
            o->target_iters = n;
            goto cleanup;
        }
        unsigned int x1 = swizzle((unsigned int)i, p->maxb);
        int len = speedtest1_numbername(x1, zNum, (int)sizeof(zNum) - 1);
        sqlite3_bind_text(st, 1, zNum, len, SQLITE_STATIC);
        if (step_and_checksum(db, st, &cs, 0, o) != SQLITE_OK) goto fail;
        sqlite3_reset(st);
    }
    sqlite3_finalize(st);
    st = NULL;
    if (exec_simple(db, "COMMIT;", o) != SQLITE_OK) goto fail;
    in_tx = 0;
    o->elapsed_ms = now_ms() - t0;
    o->rows = cs.rows;
    o->digest = csum_digest(&cs);
    o->status = ST_OK;
    return;

cleanup:
    o->elapsed_ms = now_ms() - t0;
    if (st) sqlite3_finalize(st);
    if (in_tx) exec_rollback_quiet(db);
    return;

fail:
    o->elapsed_ms = now_ms() - t0;
    if (st) sqlite3_finalize(st);
    if (in_tx) exec_rollback_quiet(db);
}

/* Test 180: 2000 INSERTs into indexed table t2 (PK + 2 secondary indexes) */
static void run_180(sqlite3 *db, const StParams *p, int silent, TestOutcome *o) {
    int n = scale_count(2000, p->N, 100);
    unsigned int maxb2 = roundup_allones((unsigned int)n);
    char zNum[256];
    sqlite3_stmt *st = NULL;
    double t0 = now_ms();
    int in_tx = 0;

    if (exec_simple(db, "BEGIN;", o) != SQLITE_OK) goto fail;
    in_tx = 1;
    int rc = sqlite3_prepare_v2(db, "INSERT INTO t2 VALUES(?1, ?2, ?3);", -1, &st, NULL);
    if (rc != SQLITE_OK) { outcome_set_err(o, db, rc, "prepare"); goto fail; }

    for (int i = 1; i <= n; i++) {
        if ((i & 31) == 0 && !silent && timed_out(t0)) {
            o->status = ST_TIMEOUT;
            o->completed_iters = i - 1;
            o->target_iters = n;
            goto cleanup;
        }
        unsigned int bval = p->maxb + 1u + swizzle((unsigned int)i, maxb2);
        speedtest1_numbername(bval, zNum, (int)sizeof(zNum));
        sqlite3_bind_int(st, 1, p->N + i);
        sqlite3_bind_int64(st, 2, (sqlite3_int64)bval);
        sqlite3_bind_text(st, 3, zNum, -1, SQLITE_STATIC);
        rc = sqlite3_step(st);
        if (rc != SQLITE_DONE) { outcome_set_err(o, db, rc, "step"); goto fail; }
        sqlite3_reset(st);
    }
    sqlite3_finalize(st);
    st = NULL;
    if (exec_simple(db, "COMMIT;", o) != SQLITE_OK) goto fail;
    in_tx = 0;
    o->elapsed_ms = now_ms() - t0;

    if (!silent) {
        Checksum cs;
        csum_init(&cs, 1);
        if (query_checksum_sql(db, "SELECT count(*), sum(a), sum(b), sum(length(c)) FROM t2;", &cs, o) != SQLITE_OK)
            return;
        o->rows = cs.rows;
        o->digest = csum_digest(&cs);
    }
    o->status = ST_OK;
    return;

cleanup:
    o->elapsed_ms = now_ms() - t0;
    if (st) sqlite3_finalize(st);
    if (in_tx) exec_rollback_quiet(db);
    return;

fail:
    o->elapsed_ms = now_ms() - t0;
    if (st) sqlite3_finalize(st);
    if (in_tx) exec_rollback_quiet(db);
}

/* Test 190: DELETE FROM t1 + refill N rows */
static void run_190(sqlite3 *db, const StParams *p, int silent, TestOutcome *o) {
    (void)p;
    double t0 = now_ms();
    int in_tx = 0;

    if (exec_simple(db, "BEGIN;", o) != SQLITE_OK) goto fail;
    in_tx = 1;
    if (exec_simple(db, "DELETE FROM t1;", o) != SQLITE_OK) goto fail;
    if (exec_simple(db, "INSERT INTO t1 SELECT a, b, c FROM t3;", o) != SQLITE_OK) goto fail;
    if (exec_simple(db, "COMMIT;", o) != SQLITE_OK) goto fail;
    in_tx = 0;
    o->elapsed_ms = now_ms() - t0;

    if (!silent) {
        Checksum cs;
        csum_init(&cs, 1);
        if (query_checksum_sql(db, "SELECT count(*), sum(a), sum(b), sum(length(c)) FROM t1;", &cs, o) != SQLITE_OK)
            return;
        o->rows = cs.rows;
        o->digest = csum_digest(&cs);
    }
    o->status = ST_OK;
    return;

fail:
    o->elapsed_ms = now_ms() - t0;
    if (in_tx) exec_rollback_quiet(db);
}

/* Test 210: ALTER TABLE t2 ADD COLUMN d INTEGER DEFAULT 0 + query */
static void run_210(sqlite3 *db, const StParams *p, int silent, TestOutcome *o) {
    (void)p;
    Checksum cs;
    csum_init(&cs, 1);
    double t0 = now_ms();

    if (exec_simple(db, "ALTER TABLE t2 ADD COLUMN d INTEGER DEFAULT 0;", o) != SQLITE_OK) {
        o->elapsed_ms = now_ms() - t0;
        return;
    }
    if (!silent) {
        if (query_checksum_sql(db, "SELECT count(d), sum(d), sum(b) FROM t2;", &cs, o) != SQLITE_OK) {
            o->elapsed_ms = now_ms() - t0;
            return;
        }
        o->rows = cs.rows;
        o->digest = csum_digest(&cs);
    }
    o->elapsed_ms = now_ms() - t0;
    o->status = ST_OK;
}

/* Test 230: 200 UPDATEs, numeric BETWEEN, indexed (t2.b) */
static void run_230(sqlite3 *db, const StParams *p, int silent, TestOutcome *o) {
    int n = scale_count(200, p->N, 20);
    sqlite3_stmt *st = NULL;
    speedtest1_seed();
    double t0 = now_ms();
    int in_tx = 0;

    if (exec_simple(db, "BEGIN;", o) != SQLITE_OK) goto fail;
    in_tx = 1;
    int rc = sqlite3_prepare_v2(
        db,
        "UPDATE t2 SET d = b * 2 WHERE b BETWEEN ?1 AND ?2;",
        -1, &st, NULL);
    if (rc != SQLITE_OK) { outcome_set_err(o, db, rc, "prepare"); goto fail; }

    for (int i = 1; i <= n; i++) {
        if ((i & 7) == 0 && !silent && timed_out(t0)) {
            o->status = ST_TIMEOUT;
            o->completed_iters = i - 1;
            o->target_iters = n;
            goto cleanup;
        }
        unsigned int x1 = speedtest1_random() % p->maxb;
        unsigned int x2 = speedtest1_random() % 10u + (unsigned int)(p->N / 500 + 1) + x1;
        sqlite3_bind_int(st, 1, (int)x1);
        sqlite3_bind_int(st, 2, (int)x2);
        rc = sqlite3_step(st);
        if (rc != SQLITE_DONE) { outcome_set_err(o, db, rc, "step"); goto fail; }
        sqlite3_reset(st);
    }
    sqlite3_finalize(st);
    st = NULL;
    if (exec_simple(db, "COMMIT;", o) != SQLITE_OK) goto fail;
    in_tx = 0;
    o->elapsed_ms = now_ms() - t0;

    if (!silent) {
        Checksum cs;
        csum_init(&cs, 1);
        if (query_checksum_sql(db, "SELECT count(*), sum(d), sum(b) FROM t2;", &cs, o) != SQLITE_OK)
            return;
        o->rows = cs.rows;
        o->digest = csum_digest(&cs);
    }
    o->status = ST_OK;
    return;

cleanup:
    o->elapsed_ms = now_ms() - t0;
    if (st) sqlite3_finalize(st);
    if (in_tx) exec_rollback_quiet(db);
    return;

fail:
    o->elapsed_ms = now_ms() - t0;
    if (st) sqlite3_finalize(st);
    if (in_tx) exec_rollback_quiet(db);
}

/* Test 240: 1000 UPDATEs of individual rows by PK (t2.a) */
static void run_240(sqlite3 *db, const StParams *p, int silent, TestOutcome *o) {
    int n = scale_count(1000, p->N, 100);
    sqlite3_stmt *st = NULL;
    speedtest1_seed();
    double t0 = now_ms();
    int in_tx = 0;

    if (exec_simple(db, "BEGIN;", o) != SQLITE_OK) goto fail;
    in_tx = 1;
    int rc = sqlite3_prepare_v2(
        db,
        "UPDATE t2 SET d = b * 3 WHERE a = ?1;",
        -1, &st, NULL);
    if (rc != SQLITE_OK) { outcome_set_err(o, db, rc, "prepare"); goto fail; }

    for (int i = 1; i <= n; i++) {
        if ((i & 31) == 0 && !silent && timed_out(t0)) {
            o->status = ST_TIMEOUT;
            o->completed_iters = i - 1;
            o->target_iters = n;
            goto cleanup;
        }
        unsigned int x1 = speedtest1_random() % (unsigned int)p->N + 1u;
        sqlite3_bind_int(st, 1, (int)x1);
        rc = sqlite3_step(st);
        if (rc != SQLITE_DONE) { outcome_set_err(o, db, rc, "step"); goto fail; }
        sqlite3_reset(st);
    }
    sqlite3_finalize(st);
    st = NULL;
    if (exec_simple(db, "COMMIT;", o) != SQLITE_OK) goto fail;
    in_tx = 0;
    o->elapsed_ms = now_ms() - t0;

    if (!silent) {
        Checksum cs;
        csum_init(&cs, 1);
        if (query_checksum_sql(db, "SELECT count(*), sum(d), sum(a) FROM t2;", &cs, o) != SQLITE_OK)
            return;
        o->rows = cs.rows;
        o->digest = csum_digest(&cs);
    }
    o->status = ST_OK;
    return;

cleanup:
    o->elapsed_ms = now_ms() - t0;
    if (st) sqlite3_finalize(st);
    if (in_tx) exec_rollback_quiet(db);
    return;

fail:
    o->elapsed_ms = now_ms() - t0;
    if (st) sqlite3_finalize(st);
    if (in_tx) exec_rollback_quiet(db);
}

/* Test 250: One big UPDATE of all rows in t3 (UPDATE t3 SET b = b + 1) */
static void run_250(sqlite3 *db, const StParams *p, int silent, TestOutcome *o) {
    (void)p;
    double t0 = now_ms();
    int in_tx = 0;

    if (exec_simple(db, "BEGIN;", o) != SQLITE_OK) goto fail;
    in_tx = 1;
    if (exec_simple(db, "UPDATE t3 SET b = b + 1;", o) != SQLITE_OK) goto fail;
    if (exec_simple(db, "COMMIT;", o) != SQLITE_OK) goto fail;
    in_tx = 0;
    o->elapsed_ms = now_ms() - t0;

    if (!silent) {
        Checksum cs;
        csum_init(&cs, 1);
        if (query_checksum_sql(db, "SELECT count(*), sum(a), sum(b) FROM t3;", &cs, o) != SQLITE_OK)
            return;
        o->rows = cs.rows;
        o->digest = csum_digest(&cs);
    }
    o->status = ST_OK;
    return;

fail:
    o->elapsed_ms = now_ms() - t0;
    if (in_tx) exec_rollback_quiet(db);
}

/* Test 270: 200 DELETEs, numeric BETWEEN, indexed (t2.b) */
static void run_270(sqlite3 *db, const StParams *p, int silent, TestOutcome *o) {
    int n = scale_count(200, p->N, 20);
    sqlite3_stmt *st = NULL;
    speedtest1_seed();
    double t0 = now_ms();
    int in_tx = 0;

    if (exec_simple(db, "BEGIN;", o) != SQLITE_OK) goto fail;
    in_tx = 1;
    int rc = sqlite3_prepare_v2(
        db,
        "DELETE FROM t2 WHERE b BETWEEN ?1 AND ?2;",
        -1, &st, NULL);
    if (rc != SQLITE_OK) { outcome_set_err(o, db, rc, "prepare"); goto fail; }

    for (int i = 1; i <= n; i++) {
        if ((i & 7) == 0 && !silent && timed_out(t0)) {
            o->status = ST_TIMEOUT;
            o->completed_iters = i - 1;
            o->target_iters = n;
            goto cleanup;
        }
        unsigned int x1 = speedtest1_random() % p->maxb + 1u;
        unsigned int x2 = speedtest1_random() % 10u + (unsigned int)(p->N / 500 + 1) + x1;
        sqlite3_bind_int(st, 1, (int)x1);
        sqlite3_bind_int(st, 2, (int)x2);
        rc = sqlite3_step(st);
        if (rc != SQLITE_DONE) { outcome_set_err(o, db, rc, "step"); goto fail; }
        sqlite3_reset(st);
    }
    sqlite3_finalize(st);
    st = NULL;
    if (exec_simple(db, "COMMIT;", o) != SQLITE_OK) goto fail;
    in_tx = 0;
    o->elapsed_ms = now_ms() - t0;

    if (!silent) {
        Checksum cs;
        csum_init(&cs, 1);
        if (query_checksum_sql(db, "SELECT count(*), sum(a), sum(b), sum(d) FROM t2;", &cs, o) != SQLITE_OK)
            return;
        o->rows = cs.rows;
        o->digest = csum_digest(&cs);
    }
    o->status = ST_OK;
    return;

cleanup:
    o->elapsed_ms = now_ms() - t0;
    if (st) sqlite3_finalize(st);
    if (in_tx) exec_rollback_quiet(db);
    return;

fail:
    o->elapsed_ms = now_ms() - t0;
    if (st) sqlite3_finalize(st);
    if (in_tx) exec_rollback_quiet(db);
}

/* Test 280: 1000 DELETEs of individual rows by PK (t2.a) */
static void run_280(sqlite3 *db, const StParams *p, int silent, TestOutcome *o) {
    int n = scale_count(1000, p->N, 100);
    sqlite3_stmt *st = NULL;
    speedtest1_seed();
    double t0 = now_ms();
    int in_tx = 0;

    if (exec_simple(db, "BEGIN;", o) != SQLITE_OK) goto fail;
    in_tx = 1;
    int rc = sqlite3_prepare_v2(
        db,
        "DELETE FROM t2 WHERE a = ?1;",
        -1, &st, NULL);
    if (rc != SQLITE_OK) { outcome_set_err(o, db, rc, "prepare"); goto fail; }

    for (int i = 1; i <= n; i++) {
        if ((i & 31) == 0 && !silent && timed_out(t0)) {
            o->status = ST_TIMEOUT;
            o->completed_iters = i - 1;
            o->target_iters = n;
            goto cleanup;
        }
        unsigned int x1 = speedtest1_random() % (unsigned int)p->N + 1u;
        sqlite3_bind_int(st, 1, (int)x1);
        rc = sqlite3_step(st);
        if (rc != SQLITE_DONE) { outcome_set_err(o, db, rc, "step"); goto fail; }
        sqlite3_reset(st);
    }
    sqlite3_finalize(st);
    st = NULL;
    if (exec_simple(db, "COMMIT;", o) != SQLITE_OK) goto fail;
    in_tx = 0;
    o->elapsed_ms = now_ms() - t0;

    if (!silent) {
        Checksum cs;
        csum_init(&cs, 1);
        if (query_checksum_sql(db, "SELECT count(*), sum(a), sum(b), sum(d) FROM t2;", &cs, o) != SQLITE_OK)
            return;
        o->rows = cs.rows;
        o->digest = csum_digest(&cs);
    }
    o->status = ST_OK;
    return;

cleanup:
    o->elapsed_ms = now_ms() - t0;
    if (st) sqlite3_finalize(st);
    if (in_tx) exec_rollback_quiet(db);
    return;

fail:
    o->elapsed_ms = now_ms() - t0;
    if (st) sqlite3_finalize(st);
    if (in_tx) exec_rollback_quiet(db);
}

/* Test 310: 50 three-way JOINs (t3 JOIN t2 ON ... JOIN t1 ON ...) */
static void run_310(sqlite3 *db, const StParams *p, int silent, TestOutcome *o) {
    (void)silent;
    int n = scale_count(50, p->N, 10);
    sqlite3_stmt *st = NULL;
    Checksum cs;
    csum_init(&cs, 0); /* order-independent multiset checksum */
    speedtest1_seed();
    double t0 = now_ms();
    int in_tx = 0;

    if (exec_simple(db, "BEGIN;", o) != SQLITE_OK) goto fail;
    in_tx = 1;
    int rc = sqlite3_prepare_v2(
        db,
        "SELECT t1.a, t2.a, t3.b, t1.c "
        "FROM t3 "
        "JOIN t2 ON t2.a = t3.b "
        "JOIN t1 ON t1.b = t2.a "
        "WHERE t3.a BETWEEN ?1 AND ?2;",
        -1, &st, NULL);
    if (rc != SQLITE_OK) { outcome_set_err(o, db, rc, "prepare"); goto fail; }

    for (int i = 1; i <= n; i++) {
        if (timed_out(t0)) {
            o->status = ST_TIMEOUT;
            o->completed_iters = i - 1;
            o->target_iters = n;
            goto cleanup;
        }
        unsigned int x1 = speedtest1_random() % p->maxb + 1u;
        unsigned int x2 = speedtest1_random() % 10u + x1 + 4u;
        sqlite3_bind_int(st, 1, (int)x1);
        sqlite3_bind_int(st, 2, (int)x2);
        if (step_and_checksum(db, st, &cs, (uint64_t)i, o) != SQLITE_OK) goto fail;
        sqlite3_reset(st);
    }
    sqlite3_finalize(st);
    st = NULL;
    if (exec_simple(db, "COMMIT;", o) != SQLITE_OK) goto fail;
    in_tx = 0;
    o->elapsed_ms = now_ms() - t0;
    o->rows = cs.rows;
    o->digest = csum_digest(&cs);
    o->status = ST_OK;
    return;

cleanup:
    o->elapsed_ms = now_ms() - t0;
    if (st) sqlite3_finalize(st);
    if (in_tx) exec_rollback_quiet(db);
    return;

fail:
    o->elapsed_ms = now_ms() - t0;
    if (st) sqlite3_finalize(st);
    if (in_tx) exec_rollback_quiet(db);
}

/* Test 320: 100 scalar subqueries in SELECT list */
static void run_320(sqlite3 *db, const StParams *p, int silent, TestOutcome *o) {
    (void)silent;
    int n = scale_count(100, p->N, 20);
    sqlite3_stmt *st = NULL;
    Checksum cs;
    csum_init(&cs, 1);
    double t0 = now_ms();
    int in_tx = 0;

    if (exec_simple(db, "BEGIN;", o) != SQLITE_OK) goto fail;
    in_tx = 1;
    int rc = sqlite3_prepare_v2(
        db,
        "SELECT count(*), sum(t1.a), sum((SELECT t3.b FROM t3 WHERE t3.a = t1.a)) "
        "FROM t1 WHERE t1.b <= ?1;",
        -1, &st, NULL);
    if (rc != SQLITE_OK) { outcome_set_err(o, db, rc, "prepare"); goto fail; }

    sqlite3_bind_int(st, 1, n);
    if (step_and_checksum(db, st, &cs, 0, o) != SQLITE_OK) goto fail;
    sqlite3_finalize(st);
    st = NULL;
    if (exec_simple(db, "COMMIT;", o) != SQLITE_OK) goto fail;
    in_tx = 0;
    o->elapsed_ms = now_ms() - t0;
    o->rows = cs.rows;
    o->digest = csum_digest(&cs);
    o->status = ST_OK;
    return;

fail:
    o->elapsed_ms = now_ms() - t0;
    if (st) sqlite3_finalize(st);
    if (in_tx) exec_rollback_quiet(db);
}

/* Test 400: N INSERT OR REPLACE ops on an IPK table (t4) */
static void run_400(sqlite3 *db, const StParams *p, int silent, TestOutcome *o) {
    unsigned int maxb4 = roundup_allones((unsigned int)(p->N / 3 > 1 ? p->N / 3 : 1));
    char zNum[256];
    sqlite3_stmt *st = NULL;
    double t0 = now_ms();
    int in_tx = 0;

    if (exec_simple(db, "BEGIN;", o) != SQLITE_OK) goto fail;
    in_tx = 1;
    if (exec_simple(db, "CREATE TABLE t4(a INTEGER PRIMARY KEY, b TEXT);", o) != SQLITE_OK) goto fail;
    int rc = sqlite3_prepare_v2(db, "INSERT OR REPLACE INTO t4 VALUES(?1, ?2);", -1, &st, NULL);
    if (rc != SQLITE_OK) { outcome_set_err(o, db, rc, "prepare"); goto fail; }

    for (int i = 1; i <= p->N; i++) {
        if ((i & 31) == 0 && !silent && timed_out(t0)) {
            o->status = ST_TIMEOUT;
            o->completed_iters = i - 1;
            o->target_iters = p->N;
            goto cleanup;
        }
        unsigned int x1 = swizzle((unsigned int)i, maxb4);
        speedtest1_numbername((unsigned int)i, zNum, (int)sizeof(zNum));
        sqlite3_bind_int64(st, 1, (sqlite3_int64)x1);
        sqlite3_bind_text(st, 2, zNum, -1, SQLITE_STATIC);
        rc = sqlite3_step(st);
        if (rc != SQLITE_DONE) { outcome_set_err(o, db, rc, "step"); goto fail; }
        sqlite3_reset(st);
    }
    sqlite3_finalize(st);
    st = NULL;
    if (exec_simple(db, "COMMIT;", o) != SQLITE_OK) goto fail;
    in_tx = 0;
    o->elapsed_ms = now_ms() - t0;

    if (!silent) {
        Checksum cs;
        csum_init(&cs, 1);
        if (query_checksum_sql(db, "SELECT count(*), sum(a), sum(length(b)) FROM t4;", &cs, o) != SQLITE_OK)
            return;
        o->rows = cs.rows;
        o->digest = csum_digest(&cs);
    }
    o->status = ST_OK;
    return;

cleanup:
    o->elapsed_ms = now_ms() - t0;
    if (st) sqlite3_finalize(st);
    if (in_tx) exec_rollback_quiet(db);
    return;

fail:
    o->elapsed_ms = now_ms() - t0;
    if (st) sqlite3_finalize(st);
    if (in_tx) exec_rollback_quiet(db);
}

/* Test 410: N point SELECTs on an IPK (WHERE a = ?, prepared statement) */
static void run_410(sqlite3 *db, const StParams *p, int silent, TestOutcome *o) {
    (void)silent;
    unsigned int maxb4 = roundup_allones((unsigned int)(p->N / 3 > 1 ? p->N / 3 : 1));
    sqlite3_stmt *st = NULL;
    Checksum cs;
    csum_init(&cs, 1);
    double t0 = now_ms();

    int rc = sqlite3_prepare_v2(db, "SELECT b FROM t4 WHERE a = ?1;", -1, &st, NULL);
    if (rc != SQLITE_OK) { outcome_set_err(o, db, rc, "prepare"); goto fail; }

    for (int i = 1; i <= p->N; i++) {
        if ((i & 63) == 0 && timed_out(t0)) {
            o->status = ST_TIMEOUT;
            o->completed_iters = i - 1;
            o->target_iters = p->N;
            goto cleanup;
        }
        unsigned int x1 = swizzle((unsigned int)i, maxb4);
        sqlite3_bind_int64(st, 1, (sqlite3_int64)x1);
        if (step_and_checksum(db, st, &cs, 0, o) != SQLITE_OK) goto fail;
        sqlite3_reset(st);
    }
    sqlite3_finalize(st);
    st = NULL;
    o->elapsed_ms = now_ms() - t0;
    o->rows = cs.rows;
    o->digest = csum_digest(&cs);
    o->status = ST_OK;
    return;

cleanup:
    o->elapsed_ms = now_ms() - t0;
    if (st) sqlite3_finalize(st);
    return;

fail:
    o->elapsed_ms = now_ms() - t0;
    if (st) sqlite3_finalize(st);
}

/* Test 500: 2000 INSERT OR REPLACE on TEXT PK (t5(a TEXT PRIMARY KEY, b INT, c TEXT)) */
static void run_500(sqlite3 *db, const StParams *p, int silent, TestOutcome *o) {
    int n5 = scale_count(2000, p->N, 100);
    unsigned int maxb5 = roundup_allones((unsigned int)(n5 / 3 > 1 ? n5 / 3 : 1));
    char zKey[256];
    char zVal[256];
    sqlite3_stmt *st = NULL;
    double t0 = now_ms();
    int in_tx = 0;

    if (exec_simple(db, "BEGIN;", o) != SQLITE_OK) goto fail;
    in_tx = 1;
    if (exec_simple(db, "CREATE TABLE t5(a TEXT PRIMARY KEY, b INT, c TEXT);", o) != SQLITE_OK) goto fail;
    int rc = sqlite3_prepare_v2(db, "INSERT OR REPLACE INTO t5 VALUES(?1, ?2, ?3);", -1, &st, NULL);
    if (rc != SQLITE_OK) { outcome_set_err(o, db, rc, "prepare"); goto fail; }

    for (int i = 1; i <= n5; i++) {
        if ((i & 31) == 0 && !silent && timed_out(t0)) {
            o->status = ST_TIMEOUT;
            o->completed_iters = i - 1;
            o->target_iters = n5;
            goto cleanup;
        }
        unsigned int x1 = swizzle((unsigned int)i, maxb5);
        speedtest1_numbername(x1, zKey, (int)sizeof(zKey));
        speedtest1_numbername((unsigned int)i, zVal, (int)sizeof(zVal));
        sqlite3_bind_text(st, 1, zKey, -1, SQLITE_STATIC);
        sqlite3_bind_int(st, 2, i);
        sqlite3_bind_text(st, 3, zVal, -1, SQLITE_STATIC);
        rc = sqlite3_step(st);
        if (rc != SQLITE_DONE) { outcome_set_err(o, db, rc, "step"); goto fail; }
        sqlite3_reset(st);
    }
    sqlite3_finalize(st);
    st = NULL;
    if (exec_simple(db, "COMMIT;", o) != SQLITE_OK) goto fail;
    in_tx = 0;
    o->elapsed_ms = now_ms() - t0;

    if (!silent) {
        Checksum cs;
        csum_init(&cs, 1);
        if (query_checksum_sql(db, "SELECT count(*), sum(length(a)), sum(b), sum(length(c)) FROM t5;", &cs, o) != SQLITE_OK)
            return;
        o->rows = cs.rows;
        o->digest = csum_digest(&cs);
    }
    o->status = ST_OK;
    return;

cleanup:
    o->elapsed_ms = now_ms() - t0;
    if (st) sqlite3_finalize(st);
    if (in_tx) exec_rollback_quiet(db);
    return;

fail:
    o->elapsed_ms = now_ms() - t0;
    if (st) sqlite3_finalize(st);
    if (in_tx) exec_rollback_quiet(db);
}

/* Test 510: 2000 point SELECTs on TEXT PK (WHERE a = ?) */
static void run_510(sqlite3 *db, const StParams *p, int silent, TestOutcome *o) {
    (void)silent;
    int n5 = scale_count(2000, p->N, 100);
    unsigned int maxb5 = roundup_allones((unsigned int)(n5 / 3 > 1 ? n5 / 3 : 1));
    char zKey[256];
    sqlite3_stmt *st = NULL;
    Checksum cs;
    csum_init(&cs, 1);
    double t0 = now_ms();

    int rc = sqlite3_prepare_v2(db, "SELECT b, c FROM t5 WHERE a = ?1;", -1, &st, NULL);
    if (rc != SQLITE_OK) { outcome_set_err(o, db, rc, "prepare"); goto fail; }

    for (int i = 1; i <= n5; i++) {
        if ((i & 15) == 0 && timed_out(t0)) {
            o->status = ST_TIMEOUT;
            o->completed_iters = i - 1;
            o->target_iters = n5;
            goto cleanup;
        }
        unsigned int x1 = swizzle((unsigned int)i, maxb5);
        int len = speedtest1_numbername(x1, zKey, (int)sizeof(zKey));
        sqlite3_bind_text(st, 1, zKey, len, SQLITE_STATIC);
        if (step_and_checksum(db, st, &cs, 0, o) != SQLITE_OK) goto fail;
        sqlite3_reset(st);
    }
    sqlite3_finalize(st);
    st = NULL;
    o->elapsed_ms = now_ms() - t0;
    o->rows = cs.rows;
    o->digest = csum_digest(&cs);
    o->status = ST_OK;
    return;

cleanup:
    o->elapsed_ms = now_ms() - t0;
    if (st) sqlite3_finalize(st);
    return;

fail:
    o->elapsed_ms = now_ms() - t0;
    if (st) sqlite3_finalize(st);
}

/* Test 520: SELECT DISTINCT b FROM t3 + GROUP BY aggregate */
static void run_520(sqlite3 *db, const StParams *p, int silent, TestOutcome *o) {
    (void)p;
    (void)silent;
    Checksum cs1, cs2;
    csum_init(&cs1, 0);
    csum_init(&cs2, 0);
    double t0 = now_ms();
    int in_tx = 0;

    if (exec_simple(db, "BEGIN;", o) != SQLITE_OK) goto fail;
    in_tx = 1;
    if (query_checksum_sql(db, "SELECT DISTINCT b FROM t3;", &cs1, o) != SQLITE_OK) goto fail;
    if (query_checksum_sql(db, "SELECT b % 50, COUNT(*), SUM(a) FROM t3 GROUP BY b % 50;", &cs2, o) != SQLITE_OK) goto fail;
    if (exec_simple(db, "COMMIT;", o) != SQLITE_OK) goto fail;
    in_tx = 0;
    o->elapsed_ms = now_ms() - t0;
    o->rows = cs1.rows + cs2.rows;
    o->digest = splitmix64(csum_digest(&cs1)) ^ csum_digest(&cs2);
    o->status = ST_OK;
    return;

fail:
    o->elapsed_ms = now_ms() - t0;
    if (in_tx) exec_rollback_quiet(db);
}

typedef void (*StTestFn)(sqlite3 *db, const StParams *p, int silent, TestOutcome *o);

typedef struct {
    int         id;
    const char *name;
    int         mutates_state; /* prerequisite for later tests */
    StTestFn    fn;
} StTestDef;

static const StTestDef g_st_tests[] = {
    { 100, "INSERTs into unindexed t1",                   1, run_100 },
    { 110, "ordered INSERTs into IPK t2",                 1, run_110 },
    { 120, "unordered INSERTs into IPK t3",               1, run_120 },
    { 130, "SELECTs numeric BETWEEN unindexed (t1)",      0, run_130 },
    { 140, "SELECTs LIKE unindexed (t1)",                 0, run_140 },
    { 142, "SELECTs ORDER BY b unindexed (t1)",           0, run_142 },
    { 145, "SELECTs ORDER BY b LIMIT 10 unindexed (t1)",  0, run_145 },
    { 150, "CREATE INDEX five times (t1b..t3b)",          1, run_150 },
    { 160, "SELECTs numeric BETWEEN indexed (t2.b)",      0, run_160 },
    { 161, "SELECTs numeric BETWEEN PK (t2.a)",           0, run_161 },
    { 170, "SELECTs text BETWEEN indexed (t2.c)",         0, run_170 },
    { 180, "INSERTs into indexed t2 (PK + 2 sec idx)",    1, run_180 },
    { 190, "DELETE FROM t1 + refill from t3",             1, run_190 },
    { 210, "ALTER TABLE t2 ADD COLUMN d + query",         1, run_210 },
    { 230, "UPDATEs numeric BETWEEN indexed (t2.b)",      1, run_230 },
    { 240, "UPDATEs individual rows by PK (t2.a)",        1, run_240 },
    { 250, "Big UPDATE all rows in t3 (b = b + 1)",       1, run_250 },
    { 270, "DELETEs numeric BETWEEN indexed (t2.b)",      1, run_270 },
    { 280, "DELETEs individual rows by PK (t2.a)",        1, run_280 },
    { 310, "3-way JOINs (t3 JOIN t2 JOIN t1)",            0, run_310 },
    { 320, "Scalar subqueries in SELECT list",            0, run_320 },
    { 400, "INSERT OR REPLACE on IPK (t4)",               1, run_400 },
    { 410, "Point SELECTs on IPK (t4.a)",                 0, run_410 },
    { 500, "INSERT OR REPLACE on TEXT PK (t5)",           1, run_500 },
    { 510, "Point SELECTs on TEXT PK (t5.a)",             0, run_510 },
    { 520, "SELECT DISTINCT + GROUP BY aggregate (t3)",   0, run_520 },
};

static const size_t g_n_st_tests = sizeof(g_st_tests) / sizeof(g_st_tests[0]);

static int open_speedtest_db(sqlite3 **out_db) {
    const char *path = ":memory:";
    if (!g_cfg.use_mem) {
        snprintf(g_tmp_st_path, sizeof(g_tmp_st_path),
                 "/tmp/bakeoff_%s_%d.db", ENGINE_NAME, (int)getpid());
        unlink_db_bundle(g_tmp_st_path);
        path = g_tmp_st_path;
    }
    int rc = sqlite3_open_v2(path, out_db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL);
    if (rc != SQLITE_OK || !*out_db) {
        fprintf(stderr, "ERROR: sqlite3_open_v2(%s) failed rc=%d\n", path, rc);
        return rc != SQLITE_OK ? rc : SQLITE_ERROR;
    }
    if (!g_cfg.use_mem) {
        configure_connection(*out_db, 0 /* NORMAL */, 1 /* WAL */);
    }
    return SQLITE_OK;
}

static void close_speedtest_db(sqlite3 *db) {
    if (db) sqlite3_close(db);
    if (!g_cfg.use_mem && g_tmp_st_path[0]) {
        unlink_db_bundle(g_tmp_st_path);
        g_tmp_st_path[0] = '\0';
    }
}

static int run_prereqs_before(sqlite3 *db, const StParams *p, int target_id) {
    for (size_t i = 0; i < g_n_st_tests; i++) {
        if (g_st_tests[i].id >= target_id) break;
        if (!g_st_tests[i].mutates_state) continue;
        TestOutcome o;
        memset(&o, 0, sizeof(o));
        g_st_tests[i].fn(db, p, 1 /* silent */, &o);
        if (o.status != ST_OK) {
            fprintf(stderr, "PREREQ %d failed: %s\n", g_st_tests[i].id, o.errmsg);
            return -1;
        }
    }
    return 0;
}

static void print_st_row(int id, const char *name, const TestOutcome *o) {
    char csum_buf[48];
    char status_buf[64];

    if (o->status == ST_OK) {
        snprintf(csum_buf, sizeof(csum_buf), "rows=%" PRIu64 " hash=%016" PRIx64,
                 o->rows, o->digest);
        snprintf(status_buf, sizeof(status_buf), "OK");
    } else if (o->status == ST_TIMEOUT) {
        snprintf(csum_buf, sizeof(csum_buf), "partial=%d/%d",
                 o->completed_iters, o->target_iters);
        snprintf(status_buf, sizeof(status_buf), "TIMEOUT");
    } else {
        snprintf(csum_buf, sizeof(csum_buf), "-");
        snprintf(status_buf, sizeof(status_buf), "ERROR(%d)", o->last_rc);
    }

    printf("%4d | %-44s | %8.2f | %-34s | %s\n",
           id, name, o->elapsed_ms, csum_buf, status_buf);
    if (o->status == ST_ERR && o->errmsg[0]) {
        fprintf(stderr, "  [test %d detail] %s\n", id, o->errmsg);
    }
    fflush(stdout);
}

static int run_part1_speedtest(void) {
    StParams p;
    p.N = 25 * g_cfg.scale;
    if (p.N < 50) p.N = 50;
    p.maxb = roundup_allones((unsigned int)p.N);

    printf("# part=speedtest1 engine=%s mode=%s scale=%d base_rows=%d repeat=%d\n",
           ENGINE_NAME, g_cfg.use_mem ? "mem" : "file", g_cfg.scale, p.N, g_cfg.repeat);
    printf("TEST | %-44s | %8s | %-34s | %s\n", "NAME", "MS", "CHECKSUM", "STATUS");
    printf("-----+----------------------------------------------+----------+------------------------------------+--------\n");
    fflush(stdout);

    if (g_cfg.only_id != 0) {
        const StTestDef *target = NULL;
        for (size_t i = 0; i < g_n_st_tests; i++) {
            if (g_st_tests[i].id == g_cfg.only_id) {
                target = &g_st_tests[i];
                break;
            }
        }
        if (!target) return 0; /* Not a Part 1 test ID */

        TestOutcome agg;
        memset(&agg, 0, sizeof(agg));
        double total_ms = 0.0;

        if (!target->mutates_state) {
            sqlite3 *db = NULL;
            if (open_speedtest_db(&db) != SQLITE_OK) return 1;
            if (run_prereqs_before(db, &p, target->id) != 0) {
                close_speedtest_db(db);
                return 1;
            }
            for (int r = 0; r < g_cfg.repeat; r++) {
                memset(&agg, 0, sizeof(agg));
                target->fn(db, &p, 0, &agg);
                total_ms += agg.elapsed_ms;
                if (agg.status != ST_OK) break;
            }
            close_speedtest_db(db);
        } else {
            for (int r = 0; r < g_cfg.repeat; r++) {
                sqlite3 *db = NULL;
                if (open_speedtest_db(&db) != SQLITE_OK) return 1;
                if (run_prereqs_before(db, &p, target->id) != 0) {
                    close_speedtest_db(db);
                    return 1;
                }
                memset(&agg, 0, sizeof(agg));
                target->fn(db, &p, 0, &agg);
                total_ms += agg.elapsed_ms;
                close_speedtest_db(db);
                if (agg.status != ST_OK) break;
            }
        }
        agg.elapsed_ms = total_ms / (double)(g_cfg.repeat > 0 ? g_cfg.repeat : 1);
        print_st_row(target->id, target->name, &agg);
        if (g_cfg.repeat > 1) {
            printf("# repeat=%d total_ms=%.2f avg_ms=%.2f\n",
                   g_cfg.repeat, total_ms, agg.elapsed_ms);
        }
        return agg.status == ST_OK ? 0 : 1;
    }

    sqlite3 *db = NULL;
    if (open_speedtest_db(&db) != SQLITE_OK) return 1;

    double total_ms = 0.0;
    int ok_count = 0;
    uint64_t suite_hash = 0xcbf29ce484222325ULL;

    for (size_t i = 0; i < g_n_st_tests; i++) {
        TestOutcome o;
        memset(&o, 0, sizeof(o));
        g_st_tests[i].fn(db, &p, 0, &o);
        total_ms += o.elapsed_ms;
        if (o.status == ST_OK) {
            ok_count++;
            suite_hash = splitmix64(suite_hash ^ o.digest ^ (uint64_t)g_st_tests[i].id);
        }
        print_st_row(g_st_tests[i].id, g_st_tests[i].name, &o);
    }

    char tot_label[64];
    snprintf(tot_label, sizeof(tot_label), "Part 1 speedtest1 (%d/%zu OK)", ok_count, g_n_st_tests);
    printf("TOT  | %-44s | %8.2f | hash=%016" PRIx64 "              | %s\n\n",
           tot_label, total_ms, suite_hash,
           (ok_count == (int)g_n_st_tests) ? "OK" : "PARTIAL");
    fflush(stdout);

    close_speedtest_db(db);
    return 0;
}

/* =========================================================================
 * Part 2: Multi-Threaded Concurrency Bake-Off (600, 610, 620, 630)
 * ========================================================================= */

static int open_conc_worker_db(const char *path, int sync_full, sqlite3 **out_db) {
    int rc = sqlite3_open_v2(path, out_db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL);
    if (rc != SQLITE_OK || !*out_db) return rc != SQLITE_OK ? rc : SQLITE_ERROR;
    configure_connection(*out_db, sync_full, 0 /* WAL already enabled by setup */);
    return SQLITE_OK;
}

static int setup_conc_read_table(const char *path, int n_rows, sqlite3 **keep_open_db) {
    unlink_db_bundle(path);
    sqlite3 *db = NULL;
    int rc = sqlite3_open_v2(path, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL);
    if (rc != SQLITE_OK || !db) return rc != SQLITE_OK ? rc : SQLITE_ERROR;
    configure_connection(db, 0, 1);

    if (exec_simple(db, "BEGIN;", NULL) != SQLITE_OK) { sqlite3_close(db); return SQLITE_ERROR; }
    if (exec_simple(db, "CREATE TABLE conc(a INTEGER PRIMARY KEY, b INTEGER, c TEXT);", NULL) != SQLITE_OK) {
        exec_rollback_quiet(db); sqlite3_close(db); return SQLITE_ERROR;
    }
    sqlite3_stmt *st = NULL;
    rc = sqlite3_prepare_v2(db, "INSERT INTO conc VALUES(?1, ?2, ?3);", -1, &st, NULL);
    if (rc != SQLITE_OK) { exec_rollback_quiet(db); sqlite3_close(db); return rc; }

    char zNum[256];
    for (int i = 1; i <= n_rows; i++) {
        speedtest1_numbername((unsigned int)i, zNum, (int)sizeof(zNum));
        sqlite3_bind_int(st, 1, i);
        sqlite3_bind_int64(st, 2, (sqlite3_int64)i * 10LL);
        sqlite3_bind_text(st, 3, zNum, -1, SQLITE_STATIC);
        rc = sqlite3_step(st);
        if (rc != SQLITE_DONE) {
            sqlite3_finalize(st);
            exec_rollback_quiet(db);
            sqlite3_close(db);
            return rc;
        }
        sqlite3_reset(st);
    }
    sqlite3_finalize(st);
    if (exec_simple(db, "COMMIT;", NULL) != SQLITE_OK) {
        exec_rollback_quiet(db); sqlite3_close(db); return SQLITE_ERROR;
    }
    *keep_open_db = db;
    return SQLITE_OK;
}

/* --- Test 600: Concurrent Prepared Point Lookups (1T / 2T / 4T, 0.35s) --- */

typedef struct {
    const char        *path;
    bakeoff_barrier_t *start_bar;
    _Atomic int       *stop_flag;
    int                tid;
    int                n_rows;
    uint64_t           ops;
    uint64_t           checksum;
    uint64_t           errors;
} ConcReadArg;

static void *worker_600_point(void *vp) {
    ConcReadArg *a = (ConcReadArg *)vp;
    sqlite3 *db = NULL;
    sqlite3_stmt *st = NULL;

    if (open_conc_worker_db(a->path, 0, &db) != SQLITE_OK) {
        a->errors++;
        barrier_wait(a->start_bar);
        return NULL;
    }
    if (sqlite3_prepare_v2(db, "SELECT b FROM conc WHERE a = ?1;", -1, &st, NULL) != SQLITE_OK) {
        a->errors++;
        sqlite3_close(db);
        barrier_wait(a->start_bar);
        return NULL;
    }

    uint64_t rng = 0x9e3779b97f4a7c15ULL ^ ((uint64_t)(a->tid + 1) * 0xbf58476d1ce4e5b9ULL);
    uint64_t ops = 0;
    uint64_t acc = 0;
    uint64_t errs = 0;

    barrier_wait(a->start_bar);

    while (!atomic_load_explicit(a->stop_flag, memory_order_relaxed)) {
        int key = (int)(xorshift64(&rng) % (uint64_t)a->n_rows) + 1;
        sqlite3_bind_int(st, 1, key);
        int rc = sqlite3_step(st);
        if (rc == SQLITE_ROW) {
            int64_t bv = sqlite3_column_int64(st, 0);
            if (bv != (int64_t)key * 10LL) errs++;
            acc += (uint64_t)bv;
            int rc2 = sqlite3_step(st);
            if (rc2 != SQLITE_DONE) errs++;
            ops++;
        } else {
            errs++;
        }
        sqlite3_reset(st);
    }

    sqlite3_finalize(st);
    sqlite3_close(db);
    a->ops = ops;
    a->checksum = acc;
    a->errors = errs;
    return NULL;
}

static void run_600(void) {
    const int n_rows = 5000;
    const double win_ms = 350.0;
    const int tcounts[3] = { 1, 2, 4 };
    const char *labels[3] = { "600a", "600b", "600c" };

    snprintf(g_tmp_conc_path, sizeof(g_tmp_conc_path),
             "/tmp/bakeoff_conc_%s_%d_600.db", ENGINE_NAME, (int)getpid());

    sqlite3 *setup_db = NULL;
    if (setup_conc_read_table(g_tmp_conc_path, n_rows, &setup_db) != SQLITE_OK) {
        printf("600  | %-44s | %8.2f | %-48s | ERROR\n",
               "Concurrent Point Lookups setup", 0.0, "setup failed");
        unlink_db_bundle(g_tmp_conc_path);
        return;
    }

    double base_ops_s = 0.0;
    for (int ci = 0; ci < 3; ci++) {
        int nt = tcounts[ci];
        pthread_t th[8];
        ConcReadArg args[8];
        bakeoff_barrier_t bar;
        _Atomic int stop_flag = 0;

        barrier_init(&bar, (unsigned)(nt + 1));
        for (int t = 0; t < nt; t++) {
            memset(&args[t], 0, sizeof(args[t]));
            args[t].path      = g_tmp_conc_path;
            args[t].start_bar = &bar;
            args[t].stop_flag = &stop_flag;
            args[t].tid       = t;
            args[t].n_rows    = n_rows;
            pthread_create(&th[t], NULL, worker_600_point, &args[t]);
        }

        barrier_wait(&bar);
        double t0 = now_ms();
        sleep_ms(win_ms);
        atomic_store_explicit(&stop_flag, 1, memory_order_relaxed);
        for (int t = 0; t < nt; t++) pthread_join(th[t], NULL);
        double elapsed = now_ms() - t0;
        barrier_destroy(&bar);

        uint64_t total_ops = 0, total_err = 0;
        for (int t = 0; t < nt; t++) {
            total_ops += args[t].ops;
            total_err += args[t].errors;
        }
        double ops_s = (elapsed > 0.0) ? ((double)total_ops * 1000.0 / elapsed) : 0.0;
        if (ci == 0) base_ops_s = ops_s;
        double scale = (base_ops_s > 0.0) ? (ops_s / base_ops_s) : 0.0;

        char name[64], metric[96];
        snprintf(name, sizeof(name), "%dT Concurrent Point Lookups (0.35s)", nt);
        snprintf(metric, sizeof(metric), "ops=%" PRIu64 " ops_s=%.0f scale=%.2fx err=%" PRIu64,
                 total_ops, ops_s, scale, total_err);
        printf("%-4s | %-44s | %8.2f | %-48s | %s\n",
               labels[ci], name, elapsed, metric, total_err == 0 ? "OK" : "ERR");
        fflush(stdout);
    }

    sqlite3_close(setup_db);
    unlink_db_bundle(g_tmp_conc_path);
    g_tmp_conc_path[0] = '\0';
}

/* --- Test 610: Concurrent 100-Row Range Scans (1T / 2T / 4T, 0.30s) --- */

static void *worker_610_range(void *vp) {
    ConcReadArg *a = (ConcReadArg *)vp;
    sqlite3 *db = NULL;
    sqlite3_stmt *st = NULL;

    if (open_conc_worker_db(a->path, 0, &db) != SQLITE_OK) {
        a->errors++;
        barrier_wait(a->start_bar);
        return NULL;
    }
    if (sqlite3_prepare_v2(
            db,
            "SELECT COUNT(*), SUM(b) FROM conc WHERE a BETWEEN ?1 AND ?2;",
            -1, &st, NULL) != SQLITE_OK) {
        a->errors++;
        sqlite3_close(db);
        barrier_wait(a->start_bar);
        return NULL;
    }

    uint64_t rng = 0xd1b54a32d192ed03ULL ^ ((uint64_t)(a->tid + 1) * 0x94d049bb133111ebULL);
    uint64_t scans = 0;
    uint64_t acc = 0;
    uint64_t errs = 0;
    int max_lo = a->n_rows - 99;

    barrier_wait(a->start_bar);

    while (!atomic_load_explicit(a->stop_flag, memory_order_relaxed)) {
        int lo = (int)(xorshift64(&rng) % (uint64_t)max_lo) + 1;
        int hi = lo + 99;
        sqlite3_bind_int(st, 1, lo);
        sqlite3_bind_int(st, 2, hi);
        int rc = sqlite3_step(st);
        if (rc == SQLITE_ROW) {
            int64_t cnt = sqlite3_column_int64(st, 0);
            int64_t sum = sqlite3_column_int64(st, 1);
            int64_t expect_sum = 10LL * (int64_t)(lo + hi) * 50LL;
            if (cnt != 100 || sum != expect_sum) errs++;
            acc += (uint64_t)sum;
            int rc2 = sqlite3_step(st);
            if (rc2 != SQLITE_DONE) errs++;
            scans++;
        } else {
            errs++;
        }
        sqlite3_reset(st);
    }

    sqlite3_finalize(st);
    sqlite3_close(db);
    a->ops = scans;
    a->checksum = acc;
    a->errors = errs;
    return NULL;
}

static void run_610(void) {
    const int n_rows = 5000;
    const double win_ms = 300.0;
    const int tcounts[3] = { 1, 2, 4 };
    const char *labels[3] = { "610a", "610b", "610c" };

    snprintf(g_tmp_conc_path, sizeof(g_tmp_conc_path),
             "/tmp/bakeoff_conc_%s_%d_610.db", ENGINE_NAME, (int)getpid());

    sqlite3 *setup_db = NULL;
    if (setup_conc_read_table(g_tmp_conc_path, n_rows, &setup_db) != SQLITE_OK) {
        printf("610  | %-44s | %8.2f | %-48s | ERROR\n",
               "Concurrent 100-Row Range Scans setup", 0.0, "setup failed");
        unlink_db_bundle(g_tmp_conc_path);
        return;
    }

    double base_scans_s = 0.0;
    for (int ci = 0; ci < 3; ci++) {
        int nt = tcounts[ci];
        pthread_t th[8];
        ConcReadArg args[8];
        bakeoff_barrier_t bar;
        _Atomic int stop_flag = 0;

        barrier_init(&bar, (unsigned)(nt + 1));
        for (int t = 0; t < nt; t++) {
            memset(&args[t], 0, sizeof(args[t]));
            args[t].path      = g_tmp_conc_path;
            args[t].start_bar = &bar;
            args[t].stop_flag = &stop_flag;
            args[t].tid       = t;
            args[t].n_rows    = n_rows;
            pthread_create(&th[t], NULL, worker_610_range, &args[t]);
        }

        barrier_wait(&bar);
        double t0 = now_ms();
        sleep_ms(win_ms);
        atomic_store_explicit(&stop_flag, 1, memory_order_relaxed);
        for (int t = 0; t < nt; t++) pthread_join(th[t], NULL);
        double elapsed = now_ms() - t0;
        barrier_destroy(&bar);

        uint64_t total_scans = 0, total_err = 0;
        for (int t = 0; t < nt; t++) {
            total_scans += args[t].ops;
            total_err += args[t].errors;
        }
        double scans_s = (elapsed > 0.0) ? ((double)total_scans * 1000.0 / elapsed) : 0.0;
        if (ci == 0) base_scans_s = scans_s;
        double scale = (base_scans_s > 0.0) ? (scans_s / base_scans_s) : 0.0;

        char name[64], metric[96];
        snprintf(name, sizeof(name), "%dT Concurrent 100-Row Range Scans (0.30s)", nt);
        snprintf(metric, sizeof(metric), "scans=%" PRIu64 " scans_s=%.0f scale=%.2fx err=%" PRIu64,
                 total_scans, scans_s, scale, total_err);
        printf("%-4s | %-44s | %8.2f | %-48s | %s\n",
               labels[ci], name, elapsed, metric, total_err == 0 ? "OK" : "ERR");
        fflush(stdout);
    }

    sqlite3_close(setup_db);
    unlink_db_bundle(g_tmp_conc_path);
    g_tmp_conc_path[0] = '\0';
}

/* --- Test 620: Mixed 4 Readers + 1 Active Writer (0.40s) --- */

static void *worker_620_reader(void *vp) {
    ConcReadArg *a = (ConcReadArg *)vp;
    sqlite3 *db = NULL;
    sqlite3_stmt *st = NULL;

    if (open_conc_worker_db(a->path, 0, &db) != SQLITE_OK) {
        a->errors++;
        barrier_wait(a->start_bar);
        return NULL;
    }
    if (sqlite3_prepare_v2(db, "SELECT b FROM conc WHERE a = ?1;", -1, &st, NULL) != SQLITE_OK) {
        a->errors++;
        sqlite3_close(db);
        barrier_wait(a->start_bar);
        return NULL;
    }

    uint64_t rng = 0x243f6a8885a308d3ULL ^ ((uint64_t)(a->tid + 1) * 0xbf58476d1ce4e5b9ULL);
    uint64_t ops = 0, acc = 0, errs = 0;

    barrier_wait(a->start_bar);

    while (!atomic_load_explicit(a->stop_flag, memory_order_relaxed)) {
        int key = (int)(xorshift64(&rng) % (uint64_t)a->n_rows) + 1;
        sqlite3_bind_int(st, 1, key);
        int rc = sqlite3_step(st);
        if (rc == SQLITE_ROW) {
            int64_t bv = sqlite3_column_int64(st, 0);
            if (bv < (int64_t)key * 10LL) errs++; /* writer only increments b */
            acc += (uint64_t)bv;
            int rc2 = sqlite3_step(st);
            if (rc2 != SQLITE_DONE) errs++;
            ops++;
        } else {
            errs++;
        }
        sqlite3_reset(st);
    }

    sqlite3_finalize(st);
    sqlite3_close(db);
    a->ops = ops;
    a->checksum = acc;
    a->errors = errs;
    return NULL;
}

static void *worker_620_writer(void *vp) {
    ConcReadArg *a = (ConcReadArg *)vp;
    sqlite3 *db = NULL;
    sqlite3_stmt *st = NULL;

    if (open_conc_worker_db(a->path, 0, &db) != SQLITE_OK) {
        a->errors++;
        barrier_wait(a->start_bar);
        return NULL;
    }
    if (sqlite3_prepare_v2(db, "UPDATE conc SET b = b + 1 WHERE a = ?1;", -1, &st, NULL) != SQLITE_OK) {
        a->errors++;
        sqlite3_close(db);
        barrier_wait(a->start_bar);
        return NULL;
    }

    uint64_t commits = 0, errs = 0;
    int key = 1;

    barrier_wait(a->start_bar);

    while (!atomic_load_explicit(a->stop_flag, memory_order_relaxed)) {
        sqlite3_bind_int(st, 1, key);
        int rc = sqlite3_step(st);
        if (rc == SQLITE_DONE) {
            commits++;
        } else {
            errs++;
        }
        sqlite3_reset(st);
        key++;
        if (key > a->n_rows) key = 1;
    }

    sqlite3_finalize(st);
    sqlite3_close(db);
    a->ops = commits;
    a->errors = errs;
    return NULL;
}

static void run_620(void) {
    const int n_rows = 5000;
    const int n_readers = 4;
    const double win_ms = 400.0;

    snprintf(g_tmp_conc_path, sizeof(g_tmp_conc_path),
             "/tmp/bakeoff_conc_%s_%d_620.db", ENGINE_NAME, (int)getpid());

    sqlite3 *setup_db = NULL;
    if (setup_conc_read_table(g_tmp_conc_path, n_rows, &setup_db) != SQLITE_OK) {
        printf("620  | %-44s | %8.2f | %-48s | ERROR\n",
               "Mixed 4 Readers + 1 Active Writer setup", 0.0, "setup failed");
        unlink_db_bundle(g_tmp_conc_path);
        return;
    }

    int64_t initial_sum = 10LL * (int64_t)n_rows * (int64_t)(n_rows + 1) / 2LL;

    pthread_t r_th[4], w_th;
    ConcReadArg r_args[4], w_arg;
    bakeoff_barrier_t bar;
    _Atomic int stop_flag = 0;

    barrier_init(&bar, (unsigned)(n_readers + 2));
    for (int t = 0; t < n_readers; t++) {
        memset(&r_args[t], 0, sizeof(r_args[t]));
        r_args[t].path      = g_tmp_conc_path;
        r_args[t].start_bar = &bar;
        r_args[t].stop_flag = &stop_flag;
        r_args[t].tid       = t;
        r_args[t].n_rows    = n_rows;
        pthread_create(&r_th[t], NULL, worker_620_reader, &r_args[t]);
    }
    memset(&w_arg, 0, sizeof(w_arg));
    w_arg.path      = g_tmp_conc_path;
    w_arg.start_bar = &bar;
    w_arg.stop_flag = &stop_flag;
    w_arg.tid       = 99;
    w_arg.n_rows    = n_rows;
    pthread_create(&w_th, NULL, worker_620_writer, &w_arg);

    barrier_wait(&bar);
    double t0 = now_ms();
    sleep_ms(win_ms);
    atomic_store_explicit(&stop_flag, 1, memory_order_relaxed);
    for (int t = 0; t < n_readers; t++) pthread_join(r_th[t], NULL);
    pthread_join(w_th, NULL);
    double elapsed = now_ms() - t0;
    barrier_destroy(&bar);

    uint64_t r_ops = 0, errs = w_arg.errors;
    for (int t = 0; t < n_readers; t++) {
        r_ops += r_args[t].ops;
        errs += r_args[t].errors;
    }

    /* Verify durable sum invariant */
    sqlite3_stmt *chk = NULL;
    if (sqlite3_prepare_v2(setup_db, "SELECT SUM(b) FROM conc;", -1, &chk, NULL) == SQLITE_OK) {
        if (sqlite3_step(chk) == SQLITE_ROW) {
            int64_t final_sum = sqlite3_column_int64(chk, 0);
            if (final_sum != initial_sum + (int64_t)w_arg.ops) errs++;
        } else {
            errs++;
        }
        sqlite3_finalize(chk);
    } else {
        errs++;
    }

    double r_ops_s = (elapsed > 0.0) ? ((double)r_ops * 1000.0 / elapsed) : 0.0;
    double w_com_s = (elapsed > 0.0) ? ((double)w_arg.ops * 1000.0 / elapsed) : 0.0;

    char metric[96];
    snprintf(metric, sizeof(metric), "r_ops_s=%.0f w_com_s=%.0f w_n=%" PRIu64 " err=%" PRIu64,
             r_ops_s, w_com_s, w_arg.ops, errs);
    printf("620  | %-44s | %8.2f | %-48s | %s\n",
           "Mixed 4 Readers + 1 Active Writer (0.40s)",
           elapsed, metric, errs == 0 ? "OK" : "ERR");
    fflush(stdout);

    sqlite3_close(setup_db);
    unlink_db_bundle(g_tmp_conc_path);
    g_tmp_conc_path[0] = '\0';
}

/* --- Test 630: 1T / 4T / 8T Concurrent Disjoint Writers (WAL NORMAL, 40 commits/T) ---
 * Stock SQLite has no in-process wait queue for WAL_WRITE_LOCK: contending
 * connections fall into PRAGMA busy_timeout's 1..100ms usleep polling loop and
 * collapse well below 1T speed. To compare fairly against SQLite best practice,
 * the system-SQLite build serializes writer threads with an app-level mutex
 * (avoiding busy_timeout sleeps so SQLite holds its full 1T commit rate), while
 * MVCC-Bedrock runs unlocked through its built-in MPSC group-commit queue. */

typedef struct {
    const char        *path;
    bakeoff_barrier_t *start_bar;
    pthread_mutex_t   *write_mu;
    int                tid;
    int                commits_target;
    uint64_t           commits_done;
    uint64_t           retries;
    uint64_t           errors;
} ConcWriteArg;

static void *worker_630_writer(void *vp) {
    ConcWriteArg *a = (ConcWriteArg *)vp;
    sqlite3 *db = NULL;
    sqlite3_stmt *st = NULL;

    if (open_conc_worker_db(a->path, 0 /* NORMAL sync */, &db) != SQLITE_OK) {
        a->errors++;
        barrier_wait(a->start_bar);
        return NULL;
    }
    if (sqlite3_prepare_v2(db, "UPDATE conc_w SET b = b + 1 WHERE a = ?1;", -1, &st, NULL) != SQLITE_OK) {
        a->errors++;
        sqlite3_close(db);
        barrier_wait(a->start_bar);
        return NULL;
    }

    int base_key = a->tid * 100 + 1;
    uint64_t done = 0, retries = 0, errs = 0;

    barrier_wait(a->start_bar);

    for (int i = 0; i < a->commits_target; i++) {
        int key = base_key + (i % 100);
        int ok = 0;
        for (int attempt = 0; attempt < 100; attempt++) {
#ifdef BAKEOFF_USE_SYSTEM_SQLITE
            if (a->write_mu) pthread_mutex_lock(a->write_mu);
#endif
            sqlite3_bind_int(st, 1, key);
            int rc = sqlite3_step(st);
            sqlite3_reset(st);
#ifdef BAKEOFF_USE_SYSTEM_SQLITE
            if (a->write_mu) pthread_mutex_unlock(a->write_mu);
#endif
            if (rc == SQLITE_DONE) {
                done++;
                ok = 1;
                break;
            }
            if ((rc & 0xff) == SQLITE_BUSY) {
                retries++;
                sched_yield();
                continue;
            }
            errs++;
            break;
        }
        if (!ok) errs++;
    }

    sqlite3_finalize(st);
    sqlite3_close(db);
    a->commits_done = done;
    a->retries = retries;
    a->errors = errs;
    return NULL;
}

static void run_630(void) {
    const int commits_per_t = 40;
    const int tcounts[3] = { 1, 4, 8 };
    const char *labels[3] = { "630a", "630b", "630c" };

    for (int ci = 0; ci < 3; ci++) {
        int nt = tcounts[ci];
        snprintf(g_tmp_conc_path, sizeof(g_tmp_conc_path),
                 "/tmp/bakeoff_conc_%s_%d_630_%d.db", ENGINE_NAME, (int)getpid(), nt);
        unlink_db_bundle(g_tmp_conc_path);

        sqlite3 *setup_db = NULL;
        int rc = sqlite3_open_v2(g_tmp_conc_path, &setup_db,
                                 SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL);
        if (rc != SQLITE_OK || !setup_db) {
            printf("%-4s | %-44s | %8.2f | %-48s | ERROR\n",
                   labels[ci], "Disjoint Durable Writers setup", 0.0, "open failed");
            continue;
        }
        configure_connection(setup_db, 0 /* NORMAL */, 1 /* WAL */);

        /* Pre-seed 100 disjoint rows per thread */
        if (exec_simple(setup_db, "BEGIN;", NULL) != SQLITE_OK ||
            exec_simple(setup_db, "CREATE TABLE conc_w(a INTEGER PRIMARY KEY, b INTEGER, c TEXT);", NULL) != SQLITE_OK) {
            sqlite3_close(setup_db);
            unlink_db_bundle(g_tmp_conc_path);
            continue;
        }
        sqlite3_stmt *ins = NULL;
        sqlite3_prepare_v2(setup_db, "INSERT INTO conc_w VALUES(?1, 0, 'seed');", -1, &ins, NULL);
        for (int t = 0; t < nt; t++) {
            for (int k = 0; k < 100; k++) {
                sqlite3_bind_int(ins, 1, t * 100 + k + 1);
                sqlite3_step(ins);
                sqlite3_reset(ins);
            }
        }
        sqlite3_finalize(ins);
        exec_simple(setup_db, "COMMIT;", NULL);

        pthread_t th[16];
        ConcWriteArg args[16];
        bakeoff_barrier_t bar;
        pthread_mutex_t write_mu;
        barrier_init(&bar, (unsigned)(nt + 1));
        pthread_mutex_init(&write_mu, NULL);

        for (int t = 0; t < nt; t++) {
            memset(&args[t], 0, sizeof(args[t]));
            args[t].path           = g_tmp_conc_path;
            args[t].start_bar      = &bar;
            args[t].write_mu       = (nt > 1) ? &write_mu : NULL;
            args[t].tid            = t;
            args[t].commits_target = commits_per_t;
            pthread_create(&th[t], NULL, worker_630_writer, &args[t]);
        }

        barrier_wait(&bar);
        double t0 = now_ms();
        for (int t = 0; t < nt; t++) pthread_join(th[t], NULL);
        double elapsed = now_ms() - t0;
        pthread_mutex_destroy(&write_mu);
        barrier_destroy(&bar);

        uint64_t total_commits = 0, total_retries = 0, total_err = 0;
        for (int t = 0; t < nt; t++) {
            total_commits += args[t].commits_done;
            total_retries += args[t].retries;
            total_err += args[t].errors;
        }

        /* Verify exact committed sum */
        sqlite3_stmt *chk = NULL;
        if (sqlite3_prepare_v2(setup_db, "SELECT SUM(b) FROM conc_w;", -1, &chk, NULL) == SQLITE_OK) {
            if (sqlite3_step(chk) == SQLITE_ROW) {
                int64_t s = sqlite3_column_int64(chk, 0);
                if (s != (int64_t)total_commits) total_err++;
            } else {
                total_err++;
            }
            sqlite3_finalize(chk);
        } else {
            total_err++;
        }

        double com_s = (elapsed > 0.0) ? ((double)total_commits * 1000.0 / elapsed) : 0.0;
        char name[64], metric[96];
        snprintf(name, sizeof(name), "%dT Disjoint Writers, WAL NORMAL (%d/T)", nt, commits_per_t);
        snprintf(metric, sizeof(metric), "commits=%" PRIu64 " com_s=%.1f retries=%" PRIu64 " err=%" PRIu64,
                 total_commits, com_s, total_retries, total_err);
        printf("%-4s | %-44s | %8.2f | %-48s | %s\n",
               labels[ci], name, elapsed, metric,
               (total_err == 0 && total_commits == (uint64_t)(nt * commits_per_t)) ? "OK" : "ERR");
        fflush(stdout);

        sqlite3_close(setup_db);
        unlink_db_bundle(g_tmp_conc_path);
        g_tmp_conc_path[0] = '\0';
    }
}

static int run_part2_concurrency(void) {
    printf("# part=concurrency engine=%s mode=file repeat=%d\n", ENGINE_NAME, g_cfg.repeat);
    printf("TEST | %-44s | %8s | %-48s | %s\n", "NAME", "MS", "METRIC", "STATUS");
    printf("-----+----------------------------------------------+----------+--------------------------------------------------+--------\n");
    fflush(stdout);

    int reps = (g_cfg.only_id >= 600 && g_cfg.repeat > 1) ? g_cfg.repeat : 1;
    for (int r = 0; r < reps; r++) {
        if (g_cfg.only_id == 0 || g_cfg.only_id == 600) run_600();
        if (g_cfg.only_id == 0 || g_cfg.only_id == 610) run_610();
        if (g_cfg.only_id == 0 || g_cfg.only_id == 620) run_620();
        if (g_cfg.only_id == 0 || g_cfg.only_id == 630) run_630();
    }
    printf("\n");
    fflush(stdout);
    return 0;
}

/* =========================================================================
 * Part 3: Counted-Tree Benchmarks (700 .. 750) on N = 50,000 Rows
 * ========================================================================= */

typedef void (*CountedTestFn)(sqlite3 *db, int n_rows, int iters, TestOutcome *o);

static void run_700(sqlite3 *db, int n_rows, int iters, TestOutcome *o) {
    (void)n_rows;
    Checksum cs;
    csum_init(&cs, 1);
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, "SELECT COUNT(*) FROM big;", -1, &st, NULL) != SQLITE_OK) {
        outcome_set_err(o, db, sqlite3_errcode(db), "prepare 700");
        return;
    }
    double t0 = now_ms();
    for (int i = 0; i < iters; i++) {
        if (step_and_checksum(db, st, &cs, (uint64_t)(i + 1), o) != SQLITE_OK) {
            sqlite3_finalize(st);
            return;
        }
        sqlite3_reset(st);
    }
    o->elapsed_ms = now_ms() - t0;
    o->rows = cs.rows;
    o->digest = csum_digest(&cs);
    o->status = ST_OK;
    sqlite3_finalize(st);
}

static void run_710(sqlite3 *db, int n_rows, int iters, TestOutcome *o) {
    (void)n_rows;
    Checksum cs;
    csum_init(&cs, 1);
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, "SELECT COUNT(*) FROM big WHERE a BETWEEN ?1 AND ?2;", -1, &st, NULL) != SQLITE_OK) {
        outcome_set_err(o, db, sqlite3_errcode(db), "prepare 710");
        return;
    }
    double t0 = now_ms();
    for (int i = 0; i < iters; i++) {
        int lo = 5000 + (i % 200);
        int hi = 45000 - (i % 200);
        sqlite3_bind_int(st, 1, lo);
        sqlite3_bind_int(st, 2, hi);
        if (step_and_checksum(db, st, &cs, (uint64_t)(i + 1), o) != SQLITE_OK) {
            sqlite3_finalize(st);
            return;
        }
        sqlite3_reset(st);
    }
    o->elapsed_ms = now_ms() - t0;
    o->rows = cs.rows;
    o->digest = csum_digest(&cs);
    o->status = ST_OK;
    sqlite3_finalize(st);
}

static void run_720(sqlite3 *db, int n_rows, int iters, TestOutcome *o) {
    (void)n_rows;
    Checksum cs;
    csum_init(&cs, 1);
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, "SELECT COUNT(*) FROM big WHERE b BETWEEN ?1 AND ?2;", -1, &st, NULL) != SQLITE_OK) {
        outcome_set_err(o, db, sqlite3_errcode(db), "prepare 720");
        return;
    }
    double t0 = now_ms();
    for (int i = 0; i < iters; i++) {
        int lo = 5000 + (i % 200);
        int hi = 45000 - (i % 200);
        sqlite3_bind_int(st, 1, lo);
        sqlite3_bind_int(st, 2, hi);
        if (step_and_checksum(db, st, &cs, (uint64_t)(i + 1), o) != SQLITE_OK) {
            sqlite3_finalize(st);
            return;
        }
        sqlite3_reset(st);
    }
    o->elapsed_ms = now_ms() - t0;
    o->rows = cs.rows;
    o->digest = csum_digest(&cs);
    o->status = ST_OK;
    sqlite3_finalize(st);
}

static void run_730(sqlite3 *db, int n_rows, int iters, TestOutcome *o) {
    (void)n_rows;
    Checksum cs;
    csum_init(&cs, 1);
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, "SELECT a, b FROM big ORDER BY a LIMIT 10 OFFSET ?1;", -1, &st, NULL) != SQLITE_OK) {
        outcome_set_err(o, db, sqlite3_errcode(db), "prepare 730");
        return;
    }
    double t0 = now_ms();
    for (int i = 0; i < iters; i++) {
        int off = 45000 + (i % 500);
        sqlite3_bind_int(st, 1, off);
        if (step_and_checksum(db, st, &cs, (uint64_t)(i + 1), o) != SQLITE_OK) {
            sqlite3_finalize(st);
            return;
        }
        sqlite3_reset(st);
    }
    o->elapsed_ms = now_ms() - t0;
    o->rows = cs.rows;
    o->digest = csum_digest(&cs);
    o->status = ST_OK;
    sqlite3_finalize(st);
}

static void run_740(sqlite3 *db, int n_rows, int iters, TestOutcome *o) {
    (void)n_rows;
    Checksum cs;
    csum_init(&cs, 1);
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, "SELECT a, b FROM big ORDER BY b LIMIT 10 OFFSET ?1;", -1, &st, NULL) != SQLITE_OK) {
        outcome_set_err(o, db, sqlite3_errcode(db), "prepare 740");
        return;
    }
    double t0 = now_ms();
    for (int i = 0; i < iters; i++) {
        int off = 45000 + (i % 500);
        sqlite3_bind_int(st, 1, off);
        if (step_and_checksum(db, st, &cs, (uint64_t)(i + 1), o) != SQLITE_OK) {
            sqlite3_finalize(st);
            return;
        }
        sqlite3_reset(st);
    }
    o->elapsed_ms = now_ms() - t0;
    o->rows = cs.rows;
    o->digest = csum_digest(&cs);
    o->status = ST_OK;
    sqlite3_finalize(st);
}

static void run_750(sqlite3 *db, int n_rows, int iters, TestOutcome *o) {
    (void)n_rows;
    Checksum cs;
    csum_init(&cs, 0 /* multiset: index order may differ */);
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(
            db,
            "SELECT a, b, c FROM big WHERE b BETWEEN ?1 AND ?2 AND c BETWEEN ?3 AND ?4;",
            -1, &st, NULL) != SQLITE_OK) {
        outcome_set_err(o, db, sqlite3_errcode(db), "prepare 750");
        return;
    }
    double t0 = now_ms();
    for (int i = 0; i < iters; i++) {
        int lo = 5000 + (i % 500) * 10;
        if ((i & 1) == 0) {
            /* Even: wide b (39,901 rows) AND narrow c (11 rows) -> picks idx_big_c */
            sqlite3_bind_int(st, 1, 100);
            sqlite3_bind_int(st, 2, 40000);
            sqlite3_bind_int(st, 3, lo);
            sqlite3_bind_int(st, 4, lo + 10);
        } else {
            /* Odd: narrow b (11 rows) AND wide c (39,901 rows) -> picks idx_big_b */
            sqlite3_bind_int(st, 1, lo);
            sqlite3_bind_int(st, 2, lo + 10);
            sqlite3_bind_int(st, 3, 100);
            sqlite3_bind_int(st, 4, 40000);
        }
        if (step_and_checksum(db, st, &cs, (uint64_t)(i + 1), o) != SQLITE_OK) {
            sqlite3_finalize(st);
            return;
        }
        sqlite3_reset(st);
    }
    o->elapsed_ms = now_ms() - t0;
    o->rows = cs.rows;
    o->digest = csum_digest(&cs);
    o->status = ST_OK;
    sqlite3_finalize(st);
}

typedef struct {
    int           id;
    const char   *name;
    CountedTestFn fn;
} CountedTestDef;

static const CountedTestDef g_counted_tests[] = {
    { 700, "200x COUNT(*) FROM big (O(1))",               run_700 },
    { 710, "200x COUNT(*) PK BETWEEN 5k..45k (O(log N))", run_710 },
    { 720, "200x COUNT(*) idx b 5k..45k (O(log N))",      run_720 },
    { 730, "200x ORDER BY a LIMIT 10 OFFSET 45k",         run_730 },
    { 740, "200x ORDER BY b LIMIT 10 OFFSET 45k",         run_740 },
    { 750, "200x Multi-idx dynamic b/c selectivity",      run_750 },
};

static const size_t g_n_counted_tests = sizeof(g_counted_tests) / sizeof(g_counted_tests[0]);

static int run_part3_counted(void) {
    const int n_rows = 50000;
    const int iters  = 200;

    printf("# part=counted engine=%s mode=%s rows=%d iters=%d repeat=%d\n",
           ENGINE_NAME, g_cfg.use_mem ? "mem" : "file", n_rows, iters, g_cfg.repeat);
    printf("TEST | %-44s | %8s | %-34s | %s\n", "NAME", "MS", "CHECKSUM", "STATUS");
    printf("-----+----------------------------------------------+----------+------------------------------------+--------\n");
    fflush(stdout);

    sqlite3 *db = NULL;
    if (open_speedtest_db(&db) != SQLITE_OK) return 1;

    if (exec_simple(db,
                    "CREATE TABLE big (a INTEGER PRIMARY KEY, b INTEGER, c INTEGER, pad TEXT);"
                    "CREATE INDEX idx_big_b ON big(b);"
                    "CREATE INDEX idx_big_c ON big(c);",
                    NULL) != SQLITE_OK) {
        fprintf(stderr, "ERROR: counted setup DDL failed\n");
        close_speedtest_db(db);
        return 1;
    }

    if (exec_simple(db, "BEGIN;", NULL) != SQLITE_OK) {
        close_speedtest_db(db);
        return 1;
    }
    sqlite3_stmt *ins = NULL;
    if (sqlite3_prepare_v2(db, "INSERT INTO big VALUES(?1, ?2, ?3, ?4);", -1, &ins, NULL) != SQLITE_OK) {
        close_speedtest_db(db);
        return 1;
    }
    for (int i = 1; i <= n_rows; i++) {
        int bv = (int)(((uint64_t)i * 19997ULL) % (uint64_t)n_rows) + 1;
        int cv = (int)(((uint64_t)i * 3571ULL)  % (uint64_t)n_rows) + 1;
        char pad[32];
        snprintf(pad, sizeof(pad), "row_%06d", i);
        sqlite3_bind_int(ins, 1, i);
        sqlite3_bind_int(ins, 2, bv);
        sqlite3_bind_int(ins, 3, cv);
        sqlite3_bind_text(ins, 4, pad, -1, SQLITE_STATIC);
        if (sqlite3_step(ins) != SQLITE_DONE) {
            sqlite3_finalize(ins);
            close_speedtest_db(db);
            return 1;
        }
        sqlite3_reset(ins);
    }
    sqlite3_finalize(ins);
    if (exec_simple(db, "COMMIT;", NULL) != SQLITE_OK) {
        close_speedtest_db(db);
        return 1;
    }

    double total_ms = 0.0;
    uint64_t combined = 0;
    int n_ok = 0, n_run = 0;

    for (size_t i = 0; i < g_n_counted_tests; i++) {
        if (g_cfg.only_id != 0 && g_counted_tests[i].id != g_cfg.only_id) continue;
        for (int r = 0; r < g_cfg.repeat; r++) {
            TestOutcome o;
            memset(&o, 0, sizeof(o));
            g_counted_tests[i].fn(db, n_rows, iters, &o);
            print_st_row(g_counted_tests[i].id, g_counted_tests[i].name, &o);
            n_run++;
            if (o.status == ST_OK) {
                n_ok++;
                total_ms += o.elapsed_ms;
                combined = splitmix64(combined ^ o.digest ^ (uint64_t)g_counted_tests[i].id);
            }
        }
    }

    char tot_label[64], tot_csum[48];
    snprintf(tot_label, sizeof(tot_label), "Part 3 counted (%d/%d OK)", n_ok, n_run);
    snprintf(tot_csum, sizeof(tot_csum), "hash=%016" PRIx64, combined);
    printf("TOT  | %-44s | %8.2f | %-34s | %s\n\n",
           tot_label, total_ms, tot_csum, n_ok == n_run ? "OK" : "PARTIAL");
    fflush(stdout);

    close_speedtest_db(db);
    return (n_ok == n_run) ? 0 : 1;
}

/* =========================================================================
 * CLI Parsing & Main
 * ========================================================================= */

static void usage(const char *prog) {
    fprintf(stderr,
            "Usage: %s [options]\n"
            "  --scale <S>       Base rows N = 25 * S (default: 200 -> 5000 rows)\n"
            "  --mem             Use :memory: for Part 1/Part 3 (default: temp file)\n"
            "  --speedtest       Run Part 1 single-thread speedtest1 only\n"
            "  --concurrency     Run Part 2 multi-threaded concurrency only\n"
            "  --counted         Run Part 3 counted-tree benchmarks (N = 50,000)\n"
            "  --all             Run Part 1 + Part 2 (default)\n"
            "  --only <id>       Run only test ID (100..520, 600..630, or 700..750)\n"
            "  --repeat <k>      Repeat target test k times (default: 1)\n"
            "  --timeout <sec>   Soft per-test loop timeout in seconds (default: 15, 0=none)\n",
            prog);
}

int main(int argc, char **argv) {
    atexit(cleanup_all_temps);

    int explicit_mode = 0;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--scale") == 0 && i + 1 < argc) {
            g_cfg.scale = atoi(argv[++i]);
            if (g_cfg.scale < 2) g_cfg.scale = 2;
        } else if (strcmp(argv[i], "--mem") == 0) {
            g_cfg.use_mem = 1;
        } else if (strcmp(argv[i], "--speedtest") == 0) {
            if (!explicit_mode) { g_cfg.run_speedtest = 0; g_cfg.run_conc = 0; g_cfg.run_counted = 0; explicit_mode = 1; }
            g_cfg.run_speedtest = 1;
        } else if (strcmp(argv[i], "--concurrency") == 0) {
            if (!explicit_mode) { g_cfg.run_speedtest = 0; g_cfg.run_conc = 0; g_cfg.run_counted = 0; explicit_mode = 1; }
            g_cfg.run_conc = 1;
        } else if (strcmp(argv[i], "--counted") == 0) {
            if (!explicit_mode) { g_cfg.run_speedtest = 0; g_cfg.run_conc = 0; g_cfg.run_counted = 0; explicit_mode = 1; }
            g_cfg.run_counted = 1;
        } else if (strcmp(argv[i], "--all") == 0) {
            g_cfg.run_speedtest = 1;
            g_cfg.run_conc = 1;
            explicit_mode = 1;
        } else if (strcmp(argv[i], "--only") == 0 && i + 1 < argc) {
            g_cfg.only_id = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--repeat") == 0 && i + 1 < argc) {
            g_cfg.repeat = atoi(argv[++i]);
            if (g_cfg.repeat < 1) g_cfg.repeat = 1;
        } else if (strcmp(argv[i], "--timeout") == 0 && i + 1 < argc) {
            g_cfg.timeout_ms = atof(argv[++i]) * 1000.0;
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            usage(argv[0]);
            return 0;
        } else {
            fprintf(stderr, "Unknown option: %s\n", argv[i]);
            usage(argv[0]);
            return 1;
        }
    }

    if (g_cfg.only_id != 0) {
        if (g_cfg.only_id >= 700) {
            g_cfg.run_speedtest = 0;
            g_cfg.run_conc = 0;
            g_cfg.run_counted = 1;
        } else if (g_cfg.only_id >= 600) {
            g_cfg.run_speedtest = 0;
            g_cfg.run_conc = 1;
            g_cfg.run_counted = 0;
        } else {
            g_cfg.run_speedtest = 1;
            g_cfg.run_conc = 0;
            g_cfg.run_counted = 0;
        }
    }

    int rc = 0;
    if (g_cfg.run_speedtest) {
        rc |= run_part1_speedtest();
    }
    if (g_cfg.run_conc) {
        rc |= run_part2_concurrency();
    }
    if (g_cfg.run_counted) {
        rc |= run_part3_counted();
    }
    cleanup_all_temps();
    return rc;
}
