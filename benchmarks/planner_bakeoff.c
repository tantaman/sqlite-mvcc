/*
 * planner_bakeoff.c — Query Planner Head-to-Head Bake-Off Harness
 *                     comparing Official SQLite 3.51.0 (with ANALYZE) vs
 *                     Lang-maker Bedrock MVCC SQLite.
 *
 * Build (Official SQLite 3.51.0):
 *   clang -O2 -std=c11 -Wall -Wextra -DPLANNER_USE_SYSTEM_SQLITE \
 *     benchmarks/planner_bakeoff.c -lsqlite3 -lpthread -lm -o build/planner_sqlite3
 *
 * Build (Bedrock MVCC SQLite):
 *   clang -O2 -std=c11 -Wall -Wextra -Iinclude \
 *     benchmarks/planner_bakeoff.c build/libsqlite_mvcc.a -lpthread -lm -o build/planner_mvcc
 *
 * Usage:
 *   ./build/planner_<engine> [options]
 *     --only <P01..P15>  Run a single planner test
 *     --plans            Print EXPLAIN QUERY PLAN for each executed test query
 *     --mem              Use :memory: database (default)
 *     --file             Use temporary on-disk database file
 *     --scale <S>        Scale factor (default: 100 -> big/fact=50k, dim=1k, chain=2k, join=10k)
 *     --repeat <k>       Repeat each selected test k times (default: 1)
 *     --timeout <sec>    Per-test soft loop timeout in seconds (default: 15, 0 = none)
 */

#define _POSIX_C_SOURCE 200809L

#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <math.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#ifdef PLANNER_USE_SYSTEM_SQLITE
#include <sqlite3.h>
#define ENGINE_NAME "sqlite3-3.51.0"
#else
#include "mvcc_sqlite.h"
#define ENGINE_NAME "mvcc-bedrock"
#endif

/* =========================================================================
 * Global Configuration & Dataset Dimensions
 * ========================================================================= */

typedef struct {
    int    scale;       /* default 100 */
    int    use_mem;     /* default 1 (:memory:) */
    int    show_plans;  /* default 0 */
    int    only_id;     /* 0 = all, 1..15 = P01..P15 */
    int    repeat;      /* default 1 */
    double timeout_ms;  /* default 15000.0 ms, 0 = none */
} Config;

static Config g_cfg = {
    .scale      = 100,
    .use_mem    = 1,
    .show_plans = 0,
    .only_id    = 0,
    .repeat     = 1,
    .timeout_ms = 15000.0,
};

typedef struct {
    int n_big;      /* 500 * scale (50,000) */
    int n_dim;      /* 10  * scale (1,000)  */
    int n_fact;     /* 500 * scale (50,000) */
    int n_chain;    /* 20  * scale (2,000)  */
    int n_join;     /* 100 * scale (10,000) */
    int n_tiers;    /* n_dim / 2   (500)    */
    int n_chain_k;  /* n_chain / 2 (1,000)  */
    int n_join_k;   /* n_join / 2  (5,000)  */
} Dims;

static char g_tmp_db_path[256] = {0};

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

static void cleanup_temps(void) {
    unlink_db_bundle(g_tmp_db_path);
    g_tmp_db_path[0] = '\0';
}

/* =========================================================================
 * High-Resolution Monotonic Clock & Deterministic PRNG
 * ========================================================================= */

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static double now_ms(void) {
    return (double)now_ns() / 1e6;
}

static uint64_t xorshift64(uint64_t *state) {
    uint64_t x = *state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    *state = x;
    return x * 2685821657736338717ULL;
}

static void shuffle_ints(int *arr, int n, uint64_t *rng) {
    for (int i = n - 1; i > 0; i--) {
        int j = (int)(xorshift64(rng) % (uint64_t)(i + 1));
        int tmp = arr[i];
        arr[i] = arr[j];
        arr[j] = tmp;
    }
}

/* =========================================================================
 * Deterministic 64-bit FNV-1a / SplitMix64 Result Checksums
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

static uint64_t fnv1a_u64(uint64_t h, uint64_t v) {
    for (int i = 0; i < 8; i++) {
        h ^= (v & 0xffULL);
        h *= 0x100000001b3ULL;
        v >>= 8;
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
    uint64_t h = fnv1a_u64(0xcbf29ce484222325ULL, (uint64_t)ncols);
    for (int c = 0; c < ncols; c++) {
        int ty = sqlite3_column_type(st, c);
        h = fnv1a_u64(h, (uint64_t)((c + 1) * 31 + ty));
        if (ty == SQLITE_INTEGER) {
            uint64_t v = (uint64_t)sqlite3_column_int64(st, c);
            h = fnv1a_u64(h, v);
        } else if (ty == SQLITE_FLOAT) {
            double d = sqlite3_column_double(st, c);
            int64_t q = (int64_t)llround(d * 1000000.0);
            h = fnv1a_u64(h, (uint64_t)q);
        } else if (ty == SQLITE_TEXT) {
            const unsigned char *s = sqlite3_column_text(st, c);
            int n = sqlite3_column_bytes(st, c);
            h = fnv1a_u64(h, (uint64_t)n);
            h = fnv1a_bytes(h, s ? s : (const unsigned char *)"", n);
        } else if (ty == SQLITE_BLOB) {
            const unsigned char *b = (const unsigned char *)sqlite3_column_blob(st, c);
            int n = sqlite3_column_bytes(st, c);
            h = fnv1a_u64(h, (uint64_t)n);
            h = fnv1a_bytes(h, b ? b : (const unsigned char *)"", n);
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
 * SQL Execution Helpers & EXPLAIN QUERY PLAN Printer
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
    char       errmsg[200];
} TestOutcome;

static void outcome_set_err(TestOutcome *o, sqlite3 *db, int rc, const char *ctx) {
    o->status = ST_ERR;
    o->last_rc = rc;
    const char *m = (db && sqlite3_errmsg(db)) ? sqlite3_errmsg(db) : "error";
    snprintf(o->errmsg, sizeof(o->errmsg), "%s: rc=%d (%s)", ctx, rc, m);
}

static int exec_simple(sqlite3 *db, const char *sql) {
    char *err = NULL;
    int rc = sqlite3_exec(db, sql, NULL, NULL, &err);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "SQL error (rc=%d): %s\n  SQL: %.160s\n",
                rc, err ? err : (sqlite3_errmsg(db) ? sqlite3_errmsg(db) : "unknown"), sql);
        if (err) sqlite3_free(err);
        return rc;
    }
    if (err) sqlite3_free(err);
    return SQLITE_OK;
}

static int drain_stmt(sqlite3 *db, sqlite3_stmt *st, Checksum *cs, TestOutcome *o, const char *ctx) {
    int rc;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        csum_add_row(cs, hash_stmt_row(st));
    }
    if (rc != SQLITE_DONE) {
        outcome_set_err(o, db, rc, ctx);
        return rc;
    }
    sqlite3_reset(st);
    return SQLITE_OK;
}

static int timed_out(double t0) {
    return (g_cfg.timeout_ms > 0.0 && (now_ms() - t0) > g_cfg.timeout_ms);
}

typedef void (*BindSampleFn)(sqlite3_stmt *st, const Dims *d);

static void print_explain_plan(sqlite3 *db, const char *tag, const char *sql,
                               BindSampleFn bind_fn, const Dims *d) {
    char eqp[1024];
    snprintf(eqp, sizeof(eqp), "EXPLAIN QUERY PLAN %s", sql);
    sqlite3_stmt *st = NULL;
    int rc = sqlite3_prepare_v2(db, eqp, -1, &st, NULL);
    printf("  [%s] %s\n", tag, sql);
    if (rc != SQLITE_OK) {
        printf("    (EXPLAIN QUERY PLAN error rc=%d: %s)\n", rc, sqlite3_errmsg(db));
        return;
    }
    if (bind_fn) bind_fn(st, d);
    int n_plan_rows = 0;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        int ncols = sqlite3_column_count(st);
        int id = (ncols >= 1) ? sqlite3_column_int(st, 0) : 0;
        int parent = (ncols >= 2) ? sqlite3_column_int(st, 1) : 0;
        const unsigned char *detail = (ncols >= 4)
            ? sqlite3_column_text(st, 3)
            : sqlite3_column_text(st, ncols > 0 ? ncols - 1 : 0);
        printf("    id=%-2d parent=%-2d | %s\n", id, parent,
               detail ? (const char *)detail : "(null)");
        n_plan_rows++;
    }
    if (rc != SQLITE_DONE) {
        printf("    (step error rc=%d: %s)\n", rc, sqlite3_errmsg(db));
    } else if (n_plan_rows == 0) {
        printf("    (no plan rows)\n");
    }
    sqlite3_finalize(st);
}

/* =========================================================================
 * Database Open / Close & Deterministic Population
 * ========================================================================= */

static int open_db(sqlite3 **out_db) {
    const char *path = ":memory:";
    if (!g_cfg.use_mem) {
        snprintf(g_tmp_db_path, sizeof(g_tmp_db_path),
                 "/tmp/planner_bakeoff_%s_%d.db", ENGINE_NAME, (int)getpid());
        unlink_db_bundle(g_tmp_db_path);
        path = g_tmp_db_path;
    }
    int rc = sqlite3_open(path, out_db);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "ERROR: sqlite3_open(%s) failed: rc=%d\n", path, rc);
        return rc;
    }
    return SQLITE_OK;
}

static void close_db(sqlite3 *db) {
    if (db) sqlite3_close(db);
    if (!g_cfg.use_mem) {
        unlink_db_bundle(g_tmp_db_path);
        g_tmp_db_path[0] = '\0';
    }
}

static int populate_database(sqlite3 *db, const Dims *d) {
    static const char *DDL =
        /* 1. big table (50k rows) */
        "CREATE TABLE big("
        "  a INTEGER PRIMARY KEY,"
        "  b INTEGER,"
        "  c TEXT,"
        "  grp INTEGER,"
        "  skew_k INTEGER,"
        "  payload TEXT"
        ");"
        "CREATE INDEX idx_big_b ON big(b);"
        "CREATE INDEX idx_big_c ON big(c);"
        "CREATE INDEX idx_big_grp ON big(grp);"
        "CREATE INDEX idx_big_skew ON big(skew_k);"
        "CREATE INDEX idx_big_grp_b ON big(grp, b);"

        /* 2. Star schema: d1, d2, d3, fact */
        "CREATE TABLE d1("
        "  id INTEGER PRIMARY KEY,"
        "  code TEXT,"
        "  region INTEGER,"
        "  weight INTEGER"
        ");"
        "CREATE INDEX idx_d1_code ON d1(code);"
        "CREATE INDEX idx_d1_region ON d1(region);"

        "CREATE TABLE d2("
        "  id INTEGER PRIMARY KEY,"
        "  cat INTEGER,"
        "  tag TEXT"
        ");"
        "CREATE INDEX idx_d2_cat ON d2(cat);"

        "CREATE TABLE d3("
        "  id INTEGER PRIMARY KEY,"
        "  tier INTEGER,"
        "  label TEXT"
        ");"
        "CREATE INDEX idx_d3_tier ON d3(tier);"

        "CREATE TABLE fact("
        "  id INTEGER PRIMARY KEY,"
        "  d1_id INTEGER,"
        "  d2_id INTEGER,"
        "  d3_id INTEGER,"
        "  val INTEGER,"
        "  note TEXT"
        ");"
        "CREATE INDEX idx_fact_d1 ON fact(d1_id);"
        "CREATE INDEX idx_fact_d2 ON fact(d2_id);"
        "CREATE INDEX idx_fact_d3 ON fact(d3_id);"
        "CREATE INDEX idx_fact_val ON fact(val);"

        /* 3. 5-way chain join tables ch1..ch5 */
        "CREATE TABLE ch1(id INTEGER PRIMARY KEY, nxt INTEGER, k INTEGER, v INTEGER);"
        "CREATE INDEX idx_ch1_nxt ON ch1(nxt);"
        "CREATE INDEX idx_ch1_k   ON ch1(k);"
        "CREATE TABLE ch2(id INTEGER PRIMARY KEY, nxt INTEGER, k INTEGER, v INTEGER);"
        "CREATE INDEX idx_ch2_nxt ON ch2(nxt);"
        "CREATE INDEX idx_ch2_k   ON ch2(k);"
        "CREATE TABLE ch3(id INTEGER PRIMARY KEY, nxt INTEGER, k INTEGER, v INTEGER);"
        "CREATE INDEX idx_ch3_nxt ON ch3(nxt);"
        "CREATE INDEX idx_ch3_k   ON ch3(k);"
        "CREATE TABLE ch4(id INTEGER PRIMARY KEY, nxt INTEGER, k INTEGER, v INTEGER);"
        "CREATE INDEX idx_ch4_nxt ON ch4(nxt);"
        "CREATE INDEX idx_ch4_k   ON ch4(k);"
        "CREATE TABLE ch5(id INTEGER PRIMARY KEY, nxt INTEGER, k INTEGER, v INTEGER);"
        "CREATE INDEX idx_ch5_nxt ON ch5(nxt);"
        "CREATE INDEX idx_ch5_k   ON ch5(k);"

        /* 4. Balanced equi-join pair */
        "CREATE TABLE jleft(id INTEGER PRIMARY KEY, jk INTEGER, v INTEGER);"
        "CREATE INDEX idx_jleft_jk ON jleft(jk);"
        "CREATE INDEX idx_jleft_v  ON jleft(v);"
        "CREATE TABLE jright(id INTEGER PRIMARY KEY, jk INTEGER, w INTEGER);"
        "CREATE INDEX idx_jright_jk ON jright(jk);"
        "CREATE INDEX idx_jright_w  ON jright(w);";

    if (exec_simple(db, DDL) != SQLITE_OK) return 1;
    if (exec_simple(db, "BEGIN;") != SQLITE_OK) return 1;

    uint64_t rng = 0x504c414e4e455231ULL; /* fixed deterministic seed */
    int rc = 0;

    /* ---- 1. Populate big ---- */
    int *perm_b = (int *)malloc((size_t)d->n_big * sizeof(int));
    int *perm_c = (int *)malloc((size_t)d->n_big * sizeof(int));
    int *skew_a = (int *)malloc((size_t)d->n_big * sizeof(int));
    if (!perm_b || !perm_c || !skew_a) {
        free(perm_b); free(perm_c); free(skew_a);
        return 1;
    }
    int n80 = (d->n_big * 80) / 100;
    int n10 = (d->n_big * 10) / 100;
    for (int i = 0; i < d->n_big; i++) {
        perm_b[i] = i + 1;
        perm_c[i] = i + 1;
        if (i < n80) {
            skew_a[i] = 1;
        } else if (i < n80 + n10) {
            skew_a[i] = 2;
        } else {
            skew_a[i] = 3 + ((i - n80 - n10) % 998);
        }
    }
    shuffle_ints(perm_b, d->n_big, &rng);
    shuffle_ints(perm_c, d->n_big, &rng);
    shuffle_ints(skew_a, d->n_big, &rng);

    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, "INSERT INTO big VALUES(?1, ?2, ?3, ?4, ?5, ?6);", -1, &st, NULL) != SQLITE_OK) {
        free(perm_b); free(perm_c); free(skew_a);
        return 1;
    }
    for (int i = 1; i <= d->n_big; i++) {
        char cbuf[16];
        char pbuf[64];
        snprintf(cbuf, sizeof(cbuf), "t%07d", perm_c[i - 1]);
        snprintf(pbuf, sizeof(pbuf), "payload_row_%06d_padding_abcdefghijklmno", i);
        sqlite3_bind_int(st, 1, i);
        sqlite3_bind_int(st, 2, perm_b[i - 1]);
        sqlite3_bind_text(st, 3, cbuf, -1, SQLITE_STATIC);
        sqlite3_bind_int(st, 4, i % 20);
        sqlite3_bind_int(st, 5, skew_a[i - 1]);
        sqlite3_bind_text(st, 6, pbuf, -1, SQLITE_STATIC);
        if (sqlite3_step(st) != SQLITE_DONE) { rc = 1; break; }
        sqlite3_reset(st);
    }
    sqlite3_finalize(st);
    free(perm_b);
    free(perm_c);
    free(skew_a);
    if (rc) return 1;

    /* ---- 2. Populate d1, d2, d3, fact ---- */
    int *dim_shuf = (int *)malloc((size_t)d->n_dim * sizeof(int));
    if (!dim_shuf) return 1;

    /* d1: region in 0..99 (10 rows each at S=100), weight in 1..100 */
    for (int i = 0; i < d->n_dim; i++) dim_shuf[i] = i % 100;
    shuffle_ints(dim_shuf, d->n_dim, &rng);
    if (sqlite3_prepare_v2(db, "INSERT INTO d1 VALUES(?1, ?2, ?3, ?4);", -1, &st, NULL) != SQLITE_OK) {
        free(dim_shuf);
        return 1;
    }
    for (int i = 1; i <= d->n_dim; i++) {
        char code[24];
        snprintf(code, sizeof(code), "d1_%05d", i);
        int weight = (int)(xorshift64(&rng) % 100ULL) + 1;
        sqlite3_bind_int(st, 1, i);
        sqlite3_bind_text(st, 2, code, -1, SQLITE_STATIC);
        sqlite3_bind_int(st, 3, dim_shuf[i - 1]);
        sqlite3_bind_int(st, 4, weight);
        if (sqlite3_step(st) != SQLITE_DONE) { rc = 1; break; }
        sqlite3_reset(st);
    }
    sqlite3_finalize(st);
    if (rc) { free(dim_shuf); return 1; }

    /* d2: cat in 0..49 (20 rows each at S=100) */
    for (int i = 0; i < d->n_dim; i++) dim_shuf[i] = i % 50;
    shuffle_ints(dim_shuf, d->n_dim, &rng);
    if (sqlite3_prepare_v2(db, "INSERT INTO d2 VALUES(?1, ?2, ?3);", -1, &st, NULL) != SQLITE_OK) {
        free(dim_shuf);
        return 1;
    }
    for (int i = 1; i <= d->n_dim; i++) {
        char tag[24];
        snprintf(tag, sizeof(tag), "tag_%05d", i);
        sqlite3_bind_int(st, 1, i);
        sqlite3_bind_int(st, 2, dim_shuf[i - 1]);
        sqlite3_bind_text(st, 3, tag, -1, SQLITE_STATIC);
        if (sqlite3_step(st) != SQLITE_DONE) { rc = 1; break; }
        sqlite3_reset(st);
    }
    sqlite3_finalize(st);
    if (rc) { free(dim_shuf); return 1; }

    /* d3: tier in 0..(n_tiers-1) (2 rows each: 0..499 at S=100) */
    for (int i = 0; i < d->n_dim; i++) dim_shuf[i] = i % d->n_tiers;
    shuffle_ints(dim_shuf, d->n_dim, &rng);
    if (sqlite3_prepare_v2(db, "INSERT INTO d3 VALUES(?1, ?2, ?3);", -1, &st, NULL) != SQLITE_OK) {
        free(dim_shuf);
        return 1;
    }
    for (int i = 1; i <= d->n_dim; i++) {
        char label[24];
        snprintf(label, sizeof(label), "lbl_%05d", i);
        sqlite3_bind_int(st, 1, i);
        sqlite3_bind_int(st, 2, dim_shuf[i - 1]);
        sqlite3_bind_text(st, 3, label, -1, SQLITE_STATIC);
        if (sqlite3_step(st) != SQLITE_DONE) { rc = 1; break; }
        sqlite3_reset(st);
    }
    sqlite3_finalize(st);
    free(dim_shuf);
    if (rc) return 1;

    /* fact: 50,000 rows, foreign keys uniform in 1..n_dim, val in 1..10000 */
    if (sqlite3_prepare_v2(db, "INSERT INTO fact VALUES(?1, ?2, ?3, ?4, ?5, ?6);", -1, &st, NULL) != SQLITE_OK) {
        return 1;
    }
    for (int i = 1; i <= d->n_fact; i++) {
        int d1_id = (int)(xorshift64(&rng) % (uint64_t)d->n_dim) + 1;
        int d2_id = (int)(xorshift64(&rng) % (uint64_t)d->n_dim) + 1;
        int d3_id = (int)(xorshift64(&rng) % (uint64_t)d->n_dim) + 1;
        int val   = (int)(xorshift64(&rng) % 10000ULL) + 1;
        char note[32];
        snprintf(note, sizeof(note), "fact_note_%06d", i);
        sqlite3_bind_int(st, 1, i);
        sqlite3_bind_int(st, 2, d1_id);
        sqlite3_bind_int(st, 3, d2_id);
        sqlite3_bind_int(st, 4, d3_id);
        sqlite3_bind_int(st, 5, val);
        sqlite3_bind_text(st, 6, note, -1, SQLITE_STATIC);
        if (sqlite3_step(st) != SQLITE_DONE) { rc = 1; break; }
        sqlite3_reset(st);
    }
    sqlite3_finalize(st);
    if (rc) return 1;

    /* ---- 3. Populate ch1..ch5 ---- */
    int *perm_nxt = (int *)malloc((size_t)d->n_chain * sizeof(int));
    int *perm_k   = (int *)malloc((size_t)d->n_chain * sizeof(int));
    if (!perm_nxt || !perm_k) {
        free(perm_nxt); free(perm_k);
        return 1;
    }
    for (int t = 1; t <= 5; t++) {
        for (int i = 0; i < d->n_chain; i++) {
            perm_nxt[i] = i + 1;
            perm_k[i]   = (i % d->n_chain_k) + 1;
        }
        shuffle_ints(perm_nxt, d->n_chain, &rng);
        shuffle_ints(perm_k, d->n_chain, &rng);
        char sql[64];
        snprintf(sql, sizeof(sql), "INSERT INTO ch%d VALUES(?1, ?2, ?3, ?4);", t);
        if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) { rc = 1; break; }
        for (int i = 1; i <= d->n_chain; i++) {
            int v = (int)(xorshift64(&rng) % 100000ULL) + 1;
            sqlite3_bind_int(st, 1, i);
            sqlite3_bind_int(st, 2, perm_nxt[i - 1]);
            sqlite3_bind_int(st, 3, perm_k[i - 1]);
            sqlite3_bind_int(st, 4, v);
            if (sqlite3_step(st) != SQLITE_DONE) { rc = 1; break; }
            sqlite3_reset(st);
        }
        sqlite3_finalize(st);
        if (rc) break;
    }
    free(perm_nxt);
    free(perm_k);
    if (rc) return 1;

    /* ---- 4. Populate jleft & jright ---- */
    if (sqlite3_prepare_v2(db, "INSERT INTO jleft VALUES(?1, ?2, ?3);", -1, &st, NULL) != SQLITE_OK) {
        return 1;
    }
    for (int i = 1; i <= d->n_join; i++) {
        int jk = (int)(xorshift64(&rng) % (uint64_t)d->n_join_k) + 1;
        int v  = (int)(xorshift64(&rng) % 100ULL) + 1;
        sqlite3_bind_int(st, 1, i);
        sqlite3_bind_int(st, 2, jk);
        sqlite3_bind_int(st, 3, v);
        if (sqlite3_step(st) != SQLITE_DONE) { rc = 1; break; }
        sqlite3_reset(st);
    }
    sqlite3_finalize(st);
    if (rc) return 1;

    if (sqlite3_prepare_v2(db, "INSERT INTO jright VALUES(?1, ?2, ?3);", -1, &st, NULL) != SQLITE_OK) {
        return 1;
    }
    for (int i = 1; i <= d->n_join; i++) {
        int jk = (int)(xorshift64(&rng) % (uint64_t)d->n_join_k) + 1;
        int w  = (int)(xorshift64(&rng) % 100ULL) + 1;
        sqlite3_bind_int(st, 1, i);
        sqlite3_bind_int(st, 2, jk);
        sqlite3_bind_int(st, 3, w);
        if (sqlite3_step(st) != SQLITE_DONE) { rc = 1; break; }
        sqlite3_reset(st);
    }
    sqlite3_finalize(st);
    if (rc) return 1;

    if (exec_simple(db, "COMMIT;") != SQLITE_OK) return 1;

#ifdef PLANNER_USE_SYSTEM_SQLITE
    /* Give SQLite 3.51.0 full sqlite_stat1 statistics for its strongest cost-based planner */
    if (exec_simple(db, "ANALYZE;") != SQLITE_OK) return 1;
#endif

    return 0;
}

/* =========================================================================
 * Query Definitions & Sample Parameter Binders for P01..P15
 * ========================================================================= */

/* P01: Selective Dim -> Large Indexed Fact Join (INLJ) */
static const char *SQL_P01 =
    "SELECT f.id, f.val, d.label "
    "FROM fact f JOIN d3 d ON f.d3_id = d.id "
    "WHERE d.tier = ?1;";

static void bind_p01_sample(sqlite3_stmt *st, const Dims *d) {
    sqlite3_bind_int(st, 1, 7 % d->n_tiers);
}

static void plan_p01(sqlite3 *db, const Dims *d) {
    print_explain_plan(db, "P01", SQL_P01, bind_p01_sample, d);
}

static void run_p01(sqlite3 *db, const Dims *d, int iters, TestOutcome *o) {
    sqlite3_stmt *st = NULL;
    int rc = sqlite3_prepare_v2(db, SQL_P01, -1, &st, NULL);
    if (rc != SQLITE_OK) { outcome_set_err(o, db, rc, "prepare P01"); return; }

    Checksum cs;
    csum_init(&cs, 0); /* no ORDER BY -> order-independent multiset hash */
    o->target_iters = iters;
    double t0 = now_ms();
    for (int i = 0; i < iters; i++) {
        if (i > 0 && timed_out(t0)) { o->status = ST_TIMEOUT; break; }
        int tier = (i * 17 + 7) % d->n_tiers;
        sqlite3_bind_int(st, 1, tier);
        if (drain_stmt(db, st, &cs, o, "step P01") != SQLITE_OK) break;
        o->completed_iters = i + 1;
    }
    o->elapsed_ms = now_ms() - t0;
    o->rows = cs.rows;
    o->digest = csum_digest(&cs);
    sqlite3_finalize(st);
}

/* P02: 4-Way Star Join (fact + d1 + d2 + d3, selective d3) */
static const char *SQL_P02 =
    "SELECT f.id, d1.code, d2.tag, d3.label "
    "FROM fact f, d1, d2, d3 "
    "WHERE f.d1_id = d1.id AND f.d2_id = d2.id AND f.d3_id = d3.id "
    "AND d3.tier = ?1 AND d1.region < 50;";

static void bind_p02_sample(sqlite3_stmt *st, const Dims *d) {
    sqlite3_bind_int(st, 1, 13 % d->n_tiers);
}

static void plan_p02(sqlite3 *db, const Dims *d) {
    print_explain_plan(db, "P02", SQL_P02, bind_p02_sample, d);
}

static void run_p02(sqlite3 *db, const Dims *d, int iters, TestOutcome *o) {
    sqlite3_stmt *st = NULL;
    int rc = sqlite3_prepare_v2(db, SQL_P02, -1, &st, NULL);
    if (rc != SQLITE_OK) { outcome_set_err(o, db, rc, "prepare P02"); return; }

    Checksum cs;
    csum_init(&cs, 0);
    o->target_iters = iters;
    double t0 = now_ms();
    for (int i = 0; i < iters; i++) {
        if (i > 0 && timed_out(t0)) { o->status = ST_TIMEOUT; break; }
        int tier = (i * 23 + 13) % d->n_tiers;
        sqlite3_bind_int(st, 1, tier);
        if (drain_stmt(db, st, &cs, o, "step P02") != SQLITE_OK) break;
        o->completed_iters = i + 1;
    }
    o->elapsed_ms = now_ms() - t0;
    o->rows = cs.rows;
    o->digest = csum_digest(&cs);
    sqlite3_finalize(st);
}

/* P03: 5-Way Chain Join (middle table ch3 selective) */
static const char *SQL_P03 =
    "SELECT ch1.id, ch3.v, ch5.v "
    "FROM ch1, ch2, ch3, ch4, ch5 "
    "WHERE ch1.nxt = ch2.id AND ch2.nxt = ch3.id "
    "AND ch3.nxt = ch4.id AND ch4.nxt = ch5.id "
    "AND ch3.k = ?1;";

static void bind_p03_sample(sqlite3_stmt *st, const Dims *d) {
    sqlite3_bind_int(st, 1, (19 % d->n_chain_k) + 1);
}

static void plan_p03(sqlite3 *db, const Dims *d) {
    print_explain_plan(db, "P03", SQL_P03, bind_p03_sample, d);
}

static void run_p03(sqlite3 *db, const Dims *d, int iters, TestOutcome *o) {
    sqlite3_stmt *st = NULL;
    int rc = sqlite3_prepare_v2(db, SQL_P03, -1, &st, NULL);
    if (rc != SQLITE_OK) { outcome_set_err(o, db, rc, "prepare P03"); return; }

    Checksum cs;
    csum_init(&cs, 0);
    o->target_iters = iters;
    double t0 = now_ms();
    for (int i = 0; i < iters; i++) {
        if (i > 0 && timed_out(t0)) { o->status = ST_TIMEOUT; break; }
        int kv = ((i * 29 + 19) % d->n_chain_k) + 1;
        sqlite3_bind_int(st, 1, kv);
        if (drain_stmt(db, st, &cs, o, "step P03") != SQLITE_OK) break;
        o->completed_iters = i + 1;
    }
    o->elapsed_ms = now_ms() - t0;
    o->rows = cs.rows;
    o->digest = csum_digest(&cs);
    sqlite3_finalize(st);
}

/* P04: Skewed Column + Secondary Index Dynamic Choice (Hot vs Rare) */
static const char *SQL_P04A =
    "SELECT COUNT(*), SUM(b) FROM big WHERE skew_k = 1 AND b BETWEEN ?1 AND ?2;";

static void make_sql_p04b(char *buf, size_t n, const Dims *d) {
    int lo = d->n_big / 50;       /* 1000 at S=100 */
    int hi = (d->n_big * 4) / 5;  /* 40000 at S=100 */
    snprintf(buf, n,
             "SELECT COUNT(*), SUM(b) FROM big WHERE skew_k = ?1 AND b BETWEEN %d AND %d;",
             lo, hi);
}

static void bind_p04a_sample(sqlite3_stmt *st, const Dims *d) {
    int lo = d->n_big / 5;
    sqlite3_bind_int(st, 1, lo);
    sqlite3_bind_int(st, 2, lo + 49);
}

static void bind_p04b_sample(sqlite3_stmt *st, const Dims *d) {
    (void)d;
    sqlite3_bind_int(st, 1, 500);
}

static void plan_p04(sqlite3 *db, const Dims *d) {
    char sql_b[256];
    make_sql_p04b(sql_b, sizeof(sql_b), d);
    print_explain_plan(db, "P04-hot", SQL_P04A, bind_p04a_sample, d);
    print_explain_plan(db, "P04-rare", sql_b, bind_p04b_sample, d);
}

static void run_p04(sqlite3 *db, const Dims *d, int iters, TestOutcome *o) {
    char sql_b[256];
    make_sql_p04b(sql_b, sizeof(sql_b), d);

    sqlite3_stmt *st_a = NULL, *st_b = NULL;
    int rc = sqlite3_prepare_v2(db, SQL_P04A, -1, &st_a, NULL);
    if (rc != SQLITE_OK) { outcome_set_err(o, db, rc, "prepare P04A"); return; }
    rc = sqlite3_prepare_v2(db, sql_b, -1, &st_b, NULL);
    if (rc != SQLITE_OK) {
        sqlite3_finalize(st_a);
        outcome_set_err(o, db, rc, "prepare P04B");
        return;
    }

    Checksum cs;
    csum_init(&cs, 1); /* 1-row aggregates in deterministic loop order */
    int half = iters / 2;
    if (half < 1) half = 1;
    o->target_iters = half * 2;
    int max_lo = d->n_big - 60;
    if (max_lo < 1) max_lo = 1;

    double t0 = now_ms();
    for (int i = 0; i < half; i++) {
        if (i > 0 && timed_out(t0)) { o->status = ST_TIMEOUT; break; }
        /* Query A: hot skew_k=1 (40k rows) AND narrow b (~50 rows) -> pick idx_big_b */
        int lo = 1 + ((i * 977 + 137) % max_lo);
        sqlite3_bind_int(st_a, 1, lo);
        sqlite3_bind_int(st_a, 2, lo + 49);
        if (drain_stmt(db, st_a, &cs, o, "step P04A") != SQLITE_OK) break;

        /* Query B: rare skew_k (~5 rows) AND wide b (39k rows) -> pick idx_big_skew */
        int rare_k = 3 + ((i * 19 + 7) % 998);
        sqlite3_bind_int(st_b, 1, rare_k);
        if (drain_stmt(db, st_b, &cs, o, "step P04B") != SQLITE_OK) break;

        o->completed_iters = (i + 1) * 2;
    }
    o->elapsed_ms = now_ms() - t0;
    o->rows = cs.rows;
    o->digest = csum_digest(&cs);
    sqlite3_finalize(st_a);
    sqlite3_finalize(st_b);
}

/* P05: Low-Selectivity Range Cutoff (>60% of 50k rows) */
static void make_sql_p05(char *buf, size_t n, const Dims *d) {
    int lo = d->n_big / 10;       /* 5000 at S=100 */
    int hi = (d->n_big * 4) / 5;  /* 40000 at S=100 */
    snprintf(buf, n,
             "SELECT COUNT(*), SUM(grp) FROM big WHERE b BETWEEN %d AND %d;",
             lo, hi);
}

static void plan_p05(sqlite3 *db, const Dims *d) {
    char sql[256];
    make_sql_p05(sql, sizeof(sql), d);
    print_explain_plan(db, "P05", sql, NULL, d);
}

static void run_p05(sqlite3 *db, const Dims *d, int iters, TestOutcome *o) {
    char sql[256];
    make_sql_p05(sql, sizeof(sql), d);
    sqlite3_stmt *st = NULL;
    int rc = sqlite3_prepare_v2(db, sql, -1, &st, NULL);
    if (rc != SQLITE_OK) { outcome_set_err(o, db, rc, "prepare P05"); return; }

    Checksum cs;
    csum_init(&cs, 1);
    o->target_iters = iters;
    double t0 = now_ms();
    for (int i = 0; i < iters; i++) {
        if (i > 0 && timed_out(t0)) { o->status = ST_TIMEOUT; break; }
        if (drain_stmt(db, st, &cs, o, "step P05") != SQLITE_OK) break;
        o->completed_iters = i + 1;
    }
    o->elapsed_ms = now_ms() - t0;
    o->rows = cs.rows;
    o->digest = csum_digest(&cs);
    sqlite3_finalize(st);
}

/* P06: Covering Index-Only Range Scan */
static const char *SQL_P06 =
    "SELECT COUNT(*), SUM(b) FROM big WHERE b BETWEEN ?1 AND ?2;";

static void bind_p06_sample(sqlite3_stmt *st, const Dims *d) {
    int width = d->n_big / 10; /* 5000 at S=100 */
    int lo = d->n_big / 5;
    sqlite3_bind_int(st, 1, lo);
    sqlite3_bind_int(st, 2, lo + width - 1);
}

static void plan_p06(sqlite3 *db, const Dims *d) {
    print_explain_plan(db, "P06", SQL_P06, bind_p06_sample, d);
}

static void run_p06(sqlite3 *db, const Dims *d, int iters, TestOutcome *o) {
    sqlite3_stmt *st = NULL;
    int rc = sqlite3_prepare_v2(db, SQL_P06, -1, &st, NULL);
    if (rc != SQLITE_OK) { outcome_set_err(o, db, rc, "prepare P06"); return; }

    Checksum cs;
    csum_init(&cs, 1);
    o->target_iters = iters;
    int width = d->n_big / 10; /* 5000 at S=100 */
    int max_lo = d->n_big - width;
    if (max_lo < 1) max_lo = 1;

    double t0 = now_ms();
    for (int i = 0; i < iters; i++) {
        if (i > 0 && timed_out(t0)) { o->status = ST_TIMEOUT; break; }
        int lo = 1 + ((i * 881 + 101) % max_lo);
        sqlite3_bind_int(st, 1, lo);
        sqlite3_bind_int(st, 2, lo + width - 1);
        if (drain_stmt(db, st, &cs, o, "step P06") != SQLITE_OK) break;
        o->completed_iters = i + 1;
    }
    o->elapsed_ms = now_ms() - t0;
    o->rows = cs.rows;
    o->digest = csum_digest(&cs);
    sqlite3_finalize(st);
}

/* P07: O(log N) MIN/MAX on Indexed & Composite Columns */
static const char *SQL_P07_MIN = "SELECT MIN(b) FROM big;";
static const char *SQL_P07_MAX = "SELECT MAX(b) FROM big;";
static const char *SQL_P07_GRP = "SELECT MAX(b) FROM big WHERE grp = ?1;";

static void bind_p07_sample(sqlite3_stmt *st, const Dims *d) {
    (void)d;
    sqlite3_bind_int(st, 1, 7);
}

static void plan_p07(sqlite3 *db, const Dims *d) {
    print_explain_plan(db, "P07-min", SQL_P07_MIN, NULL, d);
    print_explain_plan(db, "P07-max", SQL_P07_MAX, NULL, d);
    print_explain_plan(db, "P07-grp", SQL_P07_GRP, bind_p07_sample, d);
}

static void run_p07(sqlite3 *db, const Dims *d, int iters, TestOutcome *o) {
    (void)d;
    sqlite3_stmt *s_min = NULL, *s_max = NULL, *s_grp = NULL;
    int rc = sqlite3_prepare_v2(db, SQL_P07_MIN, -1, &s_min, NULL);
    if (rc != SQLITE_OK) { outcome_set_err(o, db, rc, "prepare P07_MIN"); return; }
    rc = sqlite3_prepare_v2(db, SQL_P07_MAX, -1, &s_max, NULL);
    if (rc != SQLITE_OK) { sqlite3_finalize(s_min); outcome_set_err(o, db, rc, "prepare P07_MAX"); return; }
    rc = sqlite3_prepare_v2(db, SQL_P07_GRP, -1, &s_grp, NULL);
    if (rc != SQLITE_OK) {
        sqlite3_finalize(s_min); sqlite3_finalize(s_max);
        outcome_set_err(o, db, rc, "prepare P07_GRP");
        return;
    }

    Checksum cs;
    csum_init(&cs, 1);
    o->target_iters = iters;
    double t0 = now_ms();
    for (int i = 0; i < iters; i++) {
        if (i > 0 && timed_out(t0)) { o->status = ST_TIMEOUT; break; }
        if (drain_stmt(db, s_min, &cs, o, "step P07_MIN") != SQLITE_OK) break;
        if (drain_stmt(db, s_max, &cs, o, "step P07_MAX") != SQLITE_OK) break;
        sqlite3_bind_int(s_grp, 1, i % 20);
        if (drain_stmt(db, s_grp, &cs, o, "step P07_GRP") != SQLITE_OK) break;
        o->completed_iters = i + 1;
    }
    o->elapsed_ms = now_ms() - t0;
    o->rows = cs.rows;
    o->digest = csum_digest(&cs);
    sqlite3_finalize(s_min);
    sqlite3_finalize(s_max);
    sqlite3_finalize(s_grp);
}

/* P08: Reverse ORDER BY DESC LIMIT 10 OFFSET 40000 on ASC Index & PK */
static void make_sql_p08_pk(char *buf, size_t n, const Dims *d) {
    int off = (d->n_big * 4) / 5; /* 40000 at S=100 */
    snprintf(buf, n, "SELECT a, b FROM big ORDER BY a DESC LIMIT 10 OFFSET %d;", off);
}

static void make_sql_p08_idx(char *buf, size_t n, const Dims *d) {
    int off = (d->n_big * 4) / 5; /* 40000 at S=100 */
    snprintf(buf, n, "SELECT a, b FROM big ORDER BY b DESC LIMIT 10 OFFSET %d;", off);
}

static void plan_p08(sqlite3 *db, const Dims *d) {
    char s_pk[160], s_idx[160];
    make_sql_p08_pk(s_pk, sizeof(s_pk), d);
    make_sql_p08_idx(s_idx, sizeof(s_idx), d);
    print_explain_plan(db, "P08-pk", s_pk, NULL, d);
    print_explain_plan(db, "P08-idx", s_idx, NULL, d);
}

static void run_p08(sqlite3 *db, const Dims *d, int iters, TestOutcome *o) {
    char s_pk[160], s_idx[160];
    make_sql_p08_pk(s_pk, sizeof(s_pk), d);
    make_sql_p08_idx(s_idx, sizeof(s_idx), d);

    sqlite3_stmt *st_pk = NULL, *st_idx = NULL;
    int rc = sqlite3_prepare_v2(db, s_pk, -1, &st_pk, NULL);
    if (rc != SQLITE_OK) { outcome_set_err(o, db, rc, "prepare P08_PK"); return; }
    rc = sqlite3_prepare_v2(db, s_idx, -1, &st_idx, NULL);
    if (rc != SQLITE_OK) {
        sqlite3_finalize(st_pk);
        outcome_set_err(o, db, rc, "prepare P08_IDX");
        return;
    }

    Checksum cs;
    csum_init(&cs, 1); /* unique a and unique b -> strictly ordered */
    o->target_iters = iters;
    double t0 = now_ms();
    for (int i = 0; i < iters; i++) {
        if (i > 0 && timed_out(t0)) { o->status = ST_TIMEOUT; break; }
        if (drain_stmt(db, st_pk, &cs, o, "step P08_PK") != SQLITE_OK) break;
        if (drain_stmt(db, st_idx, &cs, o, "step P08_IDX") != SQLITE_OK) break;
        o->completed_iters = i + 1;
    }
    o->elapsed_ms = now_ms() - t0;
    o->rows = cs.rows;
    o->digest = csum_digest(&cs);
    sqlite3_finalize(st_pk);
    sqlite3_finalize(st_idx);
}

/* P09: Indexed IN (v1..v8) Multi-Seek */
static const char *SQL_P09 =
    "SELECT a, b, grp FROM big WHERE b IN (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8);";

static void bind_p09_sample(sqlite3_stmt *st, const Dims *d) {
    for (int k = 1; k <= 8; k++) {
        sqlite3_bind_int(st, k, ((k * 4099) % d->n_big) + 1);
    }
}

static void plan_p09(sqlite3 *db, const Dims *d) {
    print_explain_plan(db, "P09", SQL_P09, bind_p09_sample, d);
}

static void run_p09(sqlite3 *db, const Dims *d, int iters, TestOutcome *o) {
    sqlite3_stmt *st = NULL;
    int rc = sqlite3_prepare_v2(db, SQL_P09, -1, &st, NULL);
    if (rc != SQLITE_OK) { outcome_set_err(o, db, rc, "prepare P09"); return; }

    Checksum cs;
    csum_init(&cs, 0); /* no ORDER BY */
    o->target_iters = iters;
    double t0 = now_ms();
    for (int i = 0; i < iters; i++) {
        if (i > 0 && timed_out(t0)) { o->status = ST_TIMEOUT; break; }
        for (int k = 1; k <= 8; k++) {
            int val = ((i * 521 + k * 4099) % d->n_big) + 1;
            sqlite3_bind_int(st, k, val);
        }
        if (drain_stmt(db, st, &cs, o, "step P09") != SQLITE_OK) break;
        o->completed_iters = i + 1;
    }
    o->elapsed_ms = now_ms() - t0;
    o->rows = cs.rows;
    o->digest = csum_digest(&cs);
    sqlite3_finalize(st);
}

/* P10: Disjunctive OR Index-Union (b = ? OR c = ?) */
static const char *SQL_P10 =
    "SELECT a, b, c FROM big WHERE b = ?1 OR c = ?2;";

static void bind_p10_sample(sqlite3_stmt *st, const Dims *d) {
    char cbuf[16];
    snprintf(cbuf, sizeof(cbuf), "t%07d", (1234 % d->n_big) + 1);
    sqlite3_bind_int(st, 1, (567 % d->n_big) + 1);
    sqlite3_bind_text(st, 2, cbuf, -1, SQLITE_TRANSIENT);
}

static void plan_p10(sqlite3 *db, const Dims *d) {
    print_explain_plan(db, "P10", SQL_P10, bind_p10_sample, d);
}

static void run_p10(sqlite3 *db, const Dims *d, int iters, TestOutcome *o) {
    sqlite3_stmt *st = NULL;
    int rc = sqlite3_prepare_v2(db, SQL_P10, -1, &st, NULL);
    if (rc != SQLITE_OK) { outcome_set_err(o, db, rc, "prepare P10"); return; }

    Checksum cs;
    csum_init(&cs, 0); /* no ORDER BY */
    o->target_iters = iters;
    double t0 = now_ms();
    for (int i = 0; i < iters; i++) {
        if (i > 0 && timed_out(t0)) { o->status = ST_TIMEOUT; break; }
        int bv = ((i * 733 + 567) % d->n_big) + 1;
        int cv = ((i * 1277 + 1234) % d->n_big) + 1;
        char cbuf[16];
        snprintf(cbuf, sizeof(cbuf), "t%07d", cv);
        sqlite3_bind_int(st, 1, bv);
        sqlite3_bind_text(st, 2, cbuf, -1, SQLITE_STATIC);
        if (drain_stmt(db, st, &cs, o, "step P10") != SQLITE_OK) break;
        o->completed_iters = i + 1;
    }
    o->elapsed_ms = now_ms() - t0;
    o->rows = cs.rows;
    o->digest = csum_digest(&cs);
    sqlite3_finalize(st);
}

/* P11: Uncorrelated IN (SELECT ...) Semijoin & Scalar Subquery Hoisting */
static const char *SQL_P11_IN =
    "SELECT COUNT(*), SUM(f.val) FROM fact f "
    "WHERE f.d3_id IN (SELECT id FROM d3 WHERE tier < 5);";
static const char *SQL_P11_SCALAR =
    "SELECT COUNT(*) FROM d1 WHERE weight > (SELECT MAX(tier) / 10 FROM d3);";

static void plan_p11(sqlite3 *db, const Dims *d) {
    print_explain_plan(db, "P11-in", SQL_P11_IN, NULL, d);
    print_explain_plan(db, "P11-scalar", SQL_P11_SCALAR, NULL, d);
}

static void run_p11(sqlite3 *db, const Dims *d, int iters, TestOutcome *o) {
    (void)d;
    sqlite3_stmt *s_in = NULL, *s_sc = NULL;
    int rc = sqlite3_prepare_v2(db, SQL_P11_IN, -1, &s_in, NULL);
    if (rc != SQLITE_OK) { outcome_set_err(o, db, rc, "prepare P11_IN"); return; }
    rc = sqlite3_prepare_v2(db, SQL_P11_SCALAR, -1, &s_sc, NULL);
    if (rc != SQLITE_OK) {
        sqlite3_finalize(s_in);
        outcome_set_err(o, db, rc, "prepare P11_SCALAR");
        return;
    }

    Checksum cs;
    csum_init(&cs, 1);
    o->target_iters = iters;
    double t0 = now_ms();
    for (int i = 0; i < iters; i++) {
        if (i > 0 && timed_out(t0)) { o->status = ST_TIMEOUT; break; }
        if (drain_stmt(db, s_in, &cs, o, "step P11_IN") != SQLITE_OK) break;
        if (drain_stmt(db, s_sc, &cs, o, "step P11_SCALAR") != SQLITE_OK) break;
        o->completed_iters = i + 1;
    }
    o->elapsed_ms = now_ms() - t0;
    o->rows = cs.rows;
    o->digest = csum_digest(&cs);
    sqlite3_finalize(s_in);
    sqlite3_finalize(s_sc);
}

/* P12: Correlated EXISTS Early-Stop (LIMIT 1) */
static void make_sql_p12(char *buf, size_t n, const Dims *d) {
    int cap = d->n_dim / 5; /* 200 at S=100 */
    if (cap < 1) cap = 1;
    snprintf(buf, n,
             "SELECT d.id, d.label FROM d3 d "
             "WHERE d.id <= %d AND EXISTS ("
             "SELECT 1 FROM fact f WHERE f.d3_id = d.id AND f.val > 5000);",
             cap);
}

static void plan_p12(sqlite3 *db, const Dims *d) {
    char sql[256];
    make_sql_p12(sql, sizeof(sql), d);
    print_explain_plan(db, "P12", sql, NULL, d);
}

static void run_p12(sqlite3 *db, const Dims *d, int iters, TestOutcome *o) {
    char sql[256];
    make_sql_p12(sql, sizeof(sql), d);
    sqlite3_stmt *st = NULL;
    int rc = sqlite3_prepare_v2(db, sql, -1, &st, NULL);
    if (rc != SQLITE_OK) { outcome_set_err(o, db, rc, "prepare P12"); return; }

    Checksum cs;
    csum_init(&cs, 0); /* no ORDER BY */
    o->target_iters = iters;
    double t0 = now_ms();
    for (int i = 0; i < iters; i++) {
        if (i > 0 && timed_out(t0)) { o->status = ST_TIMEOUT; break; }
        if (drain_stmt(db, st, &cs, o, "step P12") != SQLITE_OK) break;
        o->completed_iters = i + 1;
    }
    o->elapsed_ms = now_ms() - t0;
    o->rows = cs.rows;
    o->digest = csum_digest(&cs);
    sqlite3_finalize(st);
}

/* P13: Low-Cardinality DISTINCT & GROUP BY COUNT(*) (Loose Index Skip-Scan) */
static const char *SQL_P13_DIST =
    "SELECT DISTINCT grp FROM big ORDER BY grp;";
static const char *SQL_P13_GRP =
    "SELECT grp, COUNT(*) FROM big GROUP BY grp ORDER BY grp;";

static void plan_p13(sqlite3 *db, const Dims *d) {
    print_explain_plan(db, "P13-dist", SQL_P13_DIST, NULL, d);
    print_explain_plan(db, "P13-grp", SQL_P13_GRP, NULL, d);
}

static void run_p13(sqlite3 *db, const Dims *d, int iters, TestOutcome *o) {
    (void)d;
    sqlite3_stmt *s_dist = NULL, *s_grp = NULL;
    int rc = sqlite3_prepare_v2(db, SQL_P13_DIST, -1, &s_dist, NULL);
    if (rc != SQLITE_OK) { outcome_set_err(o, db, rc, "prepare P13_DIST"); return; }
    rc = sqlite3_prepare_v2(db, SQL_P13_GRP, -1, &s_grp, NULL);
    if (rc != SQLITE_OK) {
        sqlite3_finalize(s_dist);
        outcome_set_err(o, db, rc, "prepare P13_GRP");
        return;
    }

    Checksum cs;
    csum_init(&cs, 1); /* ORDER BY unique grp */
    o->target_iters = iters;
    double t0 = now_ms();
    for (int i = 0; i < iters; i++) {
        if (i > 0 && timed_out(t0)) { o->status = ST_TIMEOUT; break; }
        if (drain_stmt(db, s_dist, &cs, o, "step P13_DIST") != SQLITE_OK) break;
        if (drain_stmt(db, s_grp, &cs, o, "step P13_GRP") != SQLITE_OK) break;
        o->completed_iters = i + 1;
    }
    o->elapsed_ms = now_ms() - t0;
    o->rows = cs.rows;
    o->digest = csum_digest(&cs);
    sqlite3_finalize(s_dist);
    sqlite3_finalize(s_grp);
}

/* P14: Composite Index (grp, b) Equality + Range + ORDER BY b DESC LIMIT 10 */
static void make_sql_p14(char *buf, size_t n, const Dims *d) {
    int lo = d->n_big / 5;        /* 10000 at S=100 */
    int hi = (d->n_big * 4) / 5;  /* 40000 at S=100 */
    snprintf(buf, n,
             "SELECT a, b FROM big WHERE grp = ?1 AND b BETWEEN %d AND %d "
             "ORDER BY b DESC LIMIT 10;",
             lo, hi);
}

static void bind_p14_sample(sqlite3_stmt *st, const Dims *d) {
    (void)d;
    sqlite3_bind_int(st, 1, 5);
}

static void plan_p14(sqlite3 *db, const Dims *d) {
    char sql[256];
    make_sql_p14(sql, sizeof(sql), d);
    print_explain_plan(db, "P14", sql, bind_p14_sample, d);
}

static void run_p14(sqlite3 *db, const Dims *d, int iters, TestOutcome *o) {
    char sql[256];
    make_sql_p14(sql, sizeof(sql), d);
    sqlite3_stmt *st = NULL;
    int rc = sqlite3_prepare_v2(db, sql, -1, &st, NULL);
    if (rc != SQLITE_OK) { outcome_set_err(o, db, rc, "prepare P14"); return; }

    Checksum cs;
    csum_init(&cs, 1); /* unique b -> strictly ordered */
    o->target_iters = iters;
    double t0 = now_ms();
    for (int i = 0; i < iters; i++) {
        if (i > 0 && timed_out(t0)) { o->status = ST_TIMEOUT; break; }
        sqlite3_bind_int(st, 1, i % 20);
        if (drain_stmt(db, st, &cs, o, "step P14") != SQLITE_OK) break;
        o->completed_iters = i + 1;
    }
    o->elapsed_ms = now_ms() - t0;
    o->rows = cs.rows;
    o->digest = csum_digest(&cs);
    sqlite3_finalize(st);
}

/* P15: Balanced Large Equi-Join (Hash Join vs Nested Loop) */
static const char *SQL_P15 =
    "SELECT COUNT(*), SUM(l.v + r.w) "
    "FROM jleft l JOIN jright r ON l.jk = r.jk "
    "WHERE l.v <= 50 AND r.w <= 50;";

static void plan_p15(sqlite3 *db, const Dims *d) {
    print_explain_plan(db, "P15", SQL_P15, NULL, d);
}

static void run_p15(sqlite3 *db, const Dims *d, int iters, TestOutcome *o) {
    (void)d;
    sqlite3_stmt *st = NULL;
    int rc = sqlite3_prepare_v2(db, SQL_P15, -1, &st, NULL);
    if (rc != SQLITE_OK) { outcome_set_err(o, db, rc, "prepare P15"); return; }

    Checksum cs;
    csum_init(&cs, 1);
    o->target_iters = iters;
    double t0 = now_ms();
    for (int i = 0; i < iters; i++) {
        if (i > 0 && timed_out(t0)) { o->status = ST_TIMEOUT; break; }
        if (drain_stmt(db, st, &cs, o, "step P15") != SQLITE_OK) break;
        o->completed_iters = i + 1;
    }
    o->elapsed_ms = now_ms() - t0;
    o->rows = cs.rows;
    o->digest = csum_digest(&cs);
    sqlite3_finalize(st);
}

/* =========================================================================
 * Test Registry & Runner
 * ========================================================================= */

typedef void (*PlannerRunFn)(sqlite3 *db, const Dims *d, int iters, TestOutcome *o);
typedef void (*PlannerPlanFn)(sqlite3 *db, const Dims *d);

typedef struct {
    int           id;
    const char   *code;
    const char   *name;
    int           iters;
    PlannerRunFn  run_fn;
    PlannerPlanFn plan_fn;
} PlannerTestDef;

static const PlannerTestDef g_tests[] = {
    {  1, "P01", "Selective Dim -> Indexed Fact Join (INLJ)",         100, run_p01, plan_p01 },
    {  2, "P02", "4-Way Star Join (fact+d1+d2+d3, sel d3)",            50, run_p02, plan_p02 },
    {  3, "P03", "5-Way Chain Join (middle ch3 selective)",            50, run_p03, plan_p03 },
    {  4, "P04", "Skewed Col + Secondary Idx Dynamic (Hot/Rare)",     100, run_p04, plan_p04 },
    {  5, "P05", "Low-Selectivity Range Cutoff (>60% of 50k)",         20, run_p05, plan_p05 },
    {  6, "P06", "Covering Index-Only Range Scan (SUM/COUNT)",         50, run_p06, plan_p06 },
    {  7, "P07", "O(log N) MIN/MAX on Indexed & Composite Cols",      200, run_p07, plan_p07 },
    {  8, "P08", "Reverse ORDER BY DESC LIMIT 10 OFFSET 40k",         100, run_p08, plan_p08 },
    {  9, "P09", "Indexed IN (v1..v8) Multi-Seek",                    100, run_p09, plan_p09 },
    { 10, "P10", "Disjunctive OR Index-Union (b=? OR c=?)",           100, run_p10, plan_p10 },
    { 11, "P11", "Uncorrelated IN (SELECT) & Scalar Hoisting",         20, run_p11, plan_p11 },
    { 12, "P12", "Correlated EXISTS Early-Stop (LIMIT 1)",            100, run_p12, plan_p12 },
    { 13, "P13", "Low-Card DISTINCT & GROUP BY (Skip-Scan)",          100, run_p13, plan_p13 },
    { 14, "P14", "Composite (grp,b) Eq+Range+ORDER BY DESC",          100, run_p14, plan_p14 },
    { 15, "P15", "Balanced Large Equi-Join (Hash vs NLJ)",             20, run_p15, plan_p15 },
};

static const size_t g_n_tests = sizeof(g_tests) / sizeof(g_tests[0]);

static void print_row(const PlannerTestDef *t, const TestOutcome *o) {
    char csum[48];
    char status[64];
    snprintf(csum, sizeof(csum), "rows=%" PRIu64 " hash=%016" PRIx64, o->rows, o->digest);
    if (o->status == ST_OK) {
        snprintf(status, sizeof(status), "OK");
    } else if (o->status == ST_TIMEOUT) {
        snprintf(status, sizeof(status), "TIMEOUT(%d/%d)", o->completed_iters, o->target_iters);
    } else {
        snprintf(status, sizeof(status), "ERR: %.52s", o->errmsg);
    }
    double us_per_iter = (o->completed_iters > 0)
        ? (o->elapsed_ms * 1000.0 / (double)o->completed_iters)
        : 0.0;
    printf("%-4s | %-48s | %5d | %8.2f | %8.1f | %-36s | %s\n",
           t->code, t->name, o->completed_iters, o->elapsed_ms, us_per_iter, csum, status);
    fflush(stdout);
}

static int parse_only_arg(const char *s) {
    if (!s || !s[0]) return -1;
    if (s[0] == 'P' || s[0] == 'p') s++;
    char *end = NULL;
    long v = strtol(s, &end, 10);
    if (!end || *end != '\0' || v < 1 || v > 15) return -1;
    return (int)v;
}

static void usage(const char *prog) {
    fprintf(stderr,
            "Usage: %s [options]\n"
            "  --only <P01..P15>  Run only the specified test (e.g., --only P04)\n"
            "  --plans            Print EXPLAIN QUERY PLAN for each selected test\n"
            "  --mem              Use :memory: database (default)\n"
            "  --file             Use temporary on-disk database file\n"
            "  --scale <S>        Scale factor (default: 100 -> 50k big/fact, 1k dim, 2k chain, 10k join)\n"
            "  --repeat <k>       Repeat each selected test k times (default: 1)\n"
            "  --timeout <sec>    Soft per-test timeout in seconds (default: 15, 0 = none)\n",
            prog);
}

int main(int argc, char **argv) {
    atexit(cleanup_temps);

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--only") == 0 && i + 1 < argc) {
            int id = parse_only_arg(argv[++i]);
            if (id < 1) {
                fprintf(stderr, "Invalid --only value: %s (expected P01..P15)\n", argv[i]);
                return 1;
            }
            g_cfg.only_id = id;
        } else if (strcmp(argv[i], "--plans") == 0) {
            g_cfg.show_plans = 1;
        } else if (strcmp(argv[i], "--mem") == 0) {
            g_cfg.use_mem = 1;
        } else if (strcmp(argv[i], "--file") == 0) {
            g_cfg.use_mem = 0;
        } else if (strcmp(argv[i], "--scale") == 0 && i + 1 < argc) {
            g_cfg.scale = atoi(argv[++i]);
            if (g_cfg.scale < 2) g_cfg.scale = 2;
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

    Dims d;
    d.n_big     = 500 * g_cfg.scale;
    d.n_dim     = 10  * g_cfg.scale;
    d.n_fact    = 500 * g_cfg.scale;
    d.n_chain   = 20  * g_cfg.scale;
    d.n_join    = 100 * g_cfg.scale;
    d.n_tiers   = (d.n_dim / 2 > 0) ? (d.n_dim / 2) : 1;
    d.n_chain_k = (d.n_chain / 2 > 0) ? (d.n_chain / 2) : 1;
    d.n_join_k  = (d.n_join / 2 > 0) ? (d.n_join / 2) : 1;

    sqlite3 *db = NULL;
    if (open_db(&db) != SQLITE_OK) return 1;

    double t_setup = now_ms();
    if (populate_database(db, &d) != 0) {
        fprintf(stderr, "ERROR: database population failed\n");
        close_db(db);
        return 1;
    }
    double setup_ms = now_ms() - t_setup;

#ifdef PLANNER_USE_SYSTEM_SQLITE
    const char *analyze_str = "yes";
#else
    const char *analyze_str = "no(counted-tree)";
#endif

    printf("# suite=planner-bakeoff engine=%s libversion=%s mode=%s scale=%d analyze=%s setup_ms=%.2f\n",
           ENGINE_NAME, sqlite3_libversion(), g_cfg.use_mem ? "mem" : "file",
           g_cfg.scale, analyze_str, setup_ms);
    printf("# rows: big=%d fact=%d dim=%d chain=%d(x5) join=%d(x2)\n",
           d.n_big, d.n_fact, d.n_dim, d.n_chain, d.n_join);
    printf("%-4s | %-48s | %5s | %8s | %8s | %-36s | %s\n",
           "TEST", "NAME", "ITERS", "MS", "US/ITER", "CHECKSUM", "STATUS");
    printf("-----+--------------------------------------------------+-------+----------+----------+--------------------------------------+--------\n");
    fflush(stdout);

    double total_ms = 0.0;
    uint64_t combined = 0;
    int n_ok = 0, n_run = 0;

    for (size_t i = 0; i < g_n_tests; i++) {
        const PlannerTestDef *t = &g_tests[i];
        if (g_cfg.only_id != 0 && t->id != g_cfg.only_id) continue;
        for (int r = 0; r < g_cfg.repeat; r++) {
            TestOutcome o;
            memset(&o, 0, sizeof(o));
            t->run_fn(db, &d, t->iters, &o);
            print_row(t, &o);
            n_run++;
            if (o.status == ST_OK) {
                n_ok++;
                total_ms += o.elapsed_ms;
                combined = splitmix64(combined ^ o.digest ^ (uint64_t)t->id);
            }
        }
    }

    char tot_label[64], tot_csum[48];
    snprintf(tot_label, sizeof(tot_label), "Planner bake-off (%d/%d OK)", n_ok, n_run);
    snprintf(tot_csum, sizeof(tot_csum), "hash=%016" PRIx64, combined);
    printf("-----+--------------------------------------------------+-------+----------+----------+--------------------------------------+--------\n");
    printf("TOT  | %-48s | %5s | %8.2f | %8s | %-36s | %s\n",
           tot_label, "", total_ms, "", tot_csum, (n_ok == n_run) ? "OK" : "PARTIAL");

    if (g_cfg.show_plans) {
        printf("\n=== EXPLAIN QUERY PLAN (%s) ===\n", ENGINE_NAME);
        for (size_t i = 0; i < g_n_tests; i++) {
            const PlannerTestDef *t = &g_tests[i];
            if (g_cfg.only_id != 0 && t->id != g_cfg.only_id) continue;
            if (t->plan_fn) t->plan_fn(db, &d);
        }
    }

    fflush(stdout);
    close_db(db);
    cleanup_temps();
    return (n_ok == n_run) ? 0 : 1;
}
