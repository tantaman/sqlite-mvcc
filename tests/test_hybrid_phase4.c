#include "mvcc_sqlite.h"

#include <math.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg)                                                           \
    do {                                                                           \
        if (!(cond)) {                                                             \
            fprintf(stderr, "  FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg));    \
            g_fail++;                                                              \
            return;                                                                \
        }                                                                          \
    } while (0)

#define EXEC_OK(db, sql)                                                           \
    do {                                                                           \
        char *_err = NULL;                                                         \
        int _rc = sqlite3_exec((db), (sql), NULL, NULL, &_err);                    \
        if (_rc != SQLITE_OK) {                                                    \
            fprintf(stderr, "  FAIL [%s:%d]: SQL error (%d): %s\n    SQL: %s\n",   \
                    __FILE__, __LINE__, _rc, _err ? _err : sqlite3_errmsg(db),     \
                    (sql));                                                        \
            sqlite3_free(_err);                                                    \
            g_fail++;                                                              \
            return;                                                                \
        }                                                                          \
    } while (0)

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

static uint64_t xorshift64(uint64_t *st) {
    uint64_t x = *st;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *st = x;
    return x;
}

static float rand_unit_f(uint64_t *st) {
    return (float)((double)(xorshift64(st) & 0xFFFFFF) / (double)0x800000 - 1.0);
}

static void normalize_f32(float *v, int dims) {
    double s = 0.0;
    for (int i = 0; i < dims; i++) s += (double)v[i] * (double)v[i];
    double inv = (s > 1e-18) ? (1.0 / sqrt(s)) : 0.0;
    for (int i = 0; i < dims; i++) v[i] = (float)((double)v[i] * inv);
}

static double cosine_dist_f32(const float *a, const float *b, int dims) {
    double dot = 0.0, na = 0.0, nb = 0.0;
    for (int i = 0; i < dims; i++) {
        dot += (double)a[i] * (double)b[i];
        na += (double)a[i] * (double)a[i];
        nb += (double)b[i] * (double)b[i];
    }
    if (na <= 0.0 || nb <= 0.0) return 1.0;
    return 1.0 - dot / (sqrt(na) * sqrt(nb));
}

static int query_text(sqlite3 *db, const char *sql, char *buf, size_t cap) {
    sqlite3_stmt *st = NULL;
    int rc = sqlite3_prepare_v2(db, sql, -1, &st, NULL);
    if (rc != SQLITE_OK) return rc;
    rc = sqlite3_step(st);
    if (rc == SQLITE_ROW) {
        const unsigned char *s = sqlite3_column_text(st, 0);
        snprintf(buf, cap, "%s", s ? (const char *)s : "");
        sqlite3_finalize(st);
        return SQLITE_OK;
    }
    sqlite3_finalize(st);
    return rc == SQLITE_DONE ? SQLITE_NOTFOUND : rc;
}

static int query_plan_detail(sqlite3 *db, const char *sql, char *buf, size_t cap) {
    sqlite3_stmt *st = NULL;
    int rc = sqlite3_prepare_v2(db, sql, -1, &st, NULL);
    if (rc != SQLITE_OK) return rc;
    buf[0] = '\0';
    size_t off = 0;
    while (sqlite3_step(st) == SQLITE_ROW) {
        const unsigned char *d = sqlite3_column_text(st, 3);
        if (d && off + 2 < cap) {
            int w = snprintf(buf + off, cap - off, "%s%s", off ? " | " : "", (const char *)d);
            if (w > 0) off += (size_t)w;
        }
    }
    sqlite3_finalize(st);
    return SQLITE_OK;
}

static void check_integrity(sqlite3 *db) {
    char buf[128] = {0};
    int rc = query_text(db, "PRAGMA integrity_check;", buf, sizeof(buf));
    if (rc != SQLITE_OK || strcmp(buf, "ok") != 0) {
        fprintf(stderr, "  FAIL: integrity_check returned rc=%d '%s'\n", rc, buf);
        g_fail++;
    }
}

typedef struct {
    int64_t id;
    double score;
} HitPair;

static int cmp_hit_dist_asc(const void *a, const void *b) {
    const HitPair *ha = (const HitPair *)a;
    const HitPair *hb = (const HitPair *)b;
    if (ha->score < hb->score) return -1;
    if (ha->score > hb->score) return 1;
    return (ha->id < hb->id) ? -1 : (ha->id > hb->id ? 1 : 0);
}

/* ============================================================================
 * 1. Cost-Based Pre-Filter vs Index-Driven Switch (B-Tree + PK + Hybrid + Empty)
 * ============================================================================ */
static void test_cost_based_prefilter_switch(void) {
    printf("1. Cost-based relational pre-filter switch (B-tree / PK / Hybrid / Empty)...\n");
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK, "open :memory:");
    EXEC_OK(db, "CREATE TABLE docs (id INTEGER PRIMARY KEY, tenant INTEGER NOT NULL, title TEXT, emb BLOB NOT NULL);");
    EXEC_OK(db, "CREATE INDEX idx_tenant ON docs(tenant);");

    const int N = 3000;
    const int DIMS = 32;
    const int T42_START = 2971; /* 30 rows for tenant 42 (<= 2048), 2970 rows for tenant 1 (> 2048) */
    uint64_t rng = 0x123456789ABCDEF0ULL;

    float qvec[32];
    memset(qvec, 0, sizeof(qvec));
    qvec[0] = 1.0f;

    float *t42_vecs = (float *)calloc(30 * (size_t)DIMS, sizeof(float));
    CHECK(t42_vecs != NULL, "alloc t42_vecs");

    EXEC_OK(db, "BEGIN;");
    sqlite3_stmt *ins = NULL;
    CHECK(sqlite3_prepare_v2(db, "INSERT INTO docs VALUES (?1, ?2, ?3, ?4);", -1, &ins, NULL) == SQLITE_OK, "prep ins");
    for (int i = 1; i <= N; i++) {
        int tenant = (i >= T42_START) ? 42 : 1;
        float v[32];
        for (int d = 0; d < DIMS; d++) v[d] = 0.04f * rand_unit_f(&rng);
        if (tenant == 1) {
            /* Very close to qvec = [1, 0, ...] so global top-50 is 100% tenant 1 */
            v[0] = 0.98f + 0.02f * rand_unit_f(&rng);
            v[1] = 0.05f * rand_unit_f(&rng);
        } else {
            /* Tenant 42 lives in orthogonal quadrant with gradual projection on dim 0 */
            int local = i - T42_START;
            v[0] = 0.05f + 0.015f * (float)local;
            v[1] = 0.95f;
            v[2] = 0.15f * rand_unit_f(&rng);
        }
        normalize_f32(v, DIMS);
        if (tenant == 42) {
            memcpy(&t42_vecs[(i - T42_START) * DIMS], v, (size_t)DIMS * sizeof(float));
        }
        char title[64];
        if (i == 2975 || i == 2980) {
            snprintf(title, sizeof(title), "special keyword target doc %d", i);
        } else {
            snprintf(title, sizeof(title), "ordinary background document %d", i);
        }
        sqlite3_reset(ins);
        sqlite3_bind_int64(ins, 1, i);
        sqlite3_bind_int(ins, 2, tenant);
        sqlite3_bind_text(ins, 3, title, -1, SQLITE_TRANSIENT);
        sqlite3_bind_blob(ins, 4, v, DIMS * (int)sizeof(float), SQLITE_TRANSIENT);
        CHECK(sqlite3_step(ins) == SQLITE_DONE, "insert doc");
    }
    sqlite3_finalize(ins);
    EXEC_OK(db, "COMMIT;");

    EXEC_OK(db, "CREATE INDEX docs_fts ON docs USING fts(title) WITH (stemmer='porter');");
    EXEC_OK(db, "CREATE INDEX docs_ivf ON docs USING vec_ivf(emb) WITH (dims=32, metric='cosine', quant='sq8', lists=16, nprobe=4);");

    /* Verify EXPLAIN QUERY PLAN picks PREFILTER for tenant=42 (30 <= 2048) and IVF for tenant=1 (2970 > 2048) */
    char plan[512];
    CHECK(query_plan_detail(db,
        "EXPLAIN QUERY PLAN SELECT id FROM docs WHERE tenant = 42 AND vec_match('docs_ivf', zeroblob(128), 10);",
        plan, sizeof(plan)) == SQLITE_OK, "explain t42");
    CHECK(strstr(plan, "USING INDEX idx_tenant") != NULL && strstr(plan, "VECTOR PREFILTER docs_ivf") != NULL,
          "expected B-tree + VECTOR PREFILTER plan for tenant=42");

    CHECK(query_plan_detail(db,
        "EXPLAIN QUERY PLAN SELECT id FROM docs WHERE tenant = 1 AND vec_match('docs_ivf', zeroblob(128), 10);",
        plan, sizeof(plan)) == SQLITE_OK, "explain t1");
    CHECK(strstr(plan, "USING VECTOR IVF INDEX docs_ivf") != NULL,
          "expected USING VECTOR IVF INDEX plan for wide tenant=1");

    CHECK(query_plan_detail(db,
        "EXPLAIN QUERY PLAN SELECT id FROM docs WHERE tenant = 42 AND (docs_fts MATCH 'target' OR vec_match('docs_ivf', zeroblob(128), 10));",
        plan, sizeof(plan)) == SQLITE_OK, "explain hybrid prefilter");
    CHECK(strstr(plan, "USING INDEX idx_tenant") != NULL && strstr(plan, "HYBRID PREFILTER (docs_fts OR docs_ivf)") != NULL,
          "expected B-tree + HYBRID PREFILTER plan for tenant=42");

    CHECK(query_plan_detail(db,
        "EXPLAIN QUERY PLAN SELECT id FROM docs WHERE id BETWEEN 2971 AND 3000 AND vec_match('docs_ivf', zeroblob(128), 5);",
        plan, sizeof(plan)) == SQLITE_OK, "explain pk prefilter");
    CHECK(strstr(plan, "INTEGER PRIMARY KEY") != NULL && strstr(plan, "VECTOR PREFILTER docs_ivf") != NULL,
          "expected PK + VECTOR PREFILTER plan");

    /* Compute exact brute-force ground truth for tenant=42 */
    HitPair gt[30];
    for (int j = 0; j < 30; j++) {
        gt[j].id = T42_START + j;
        gt[j].score = cosine_dist_f32(qvec, &t42_vecs[j * DIMS], DIMS);
    }
    qsort(gt, 30, sizeof(HitPair), cmp_hit_dist_asc);

    /* Execute pre-filtered vector search for tenant=42 -> must achieve 100% exact top-10 recall! */
    sqlite3_stmt *q = NULL;
    CHECK(sqlite3_prepare_v2(db,
        "SELECT id, vec_rank('docs_ivf', ?1, 10), vec_distance('docs_ivf', ?1, 10) "
        "FROM docs WHERE tenant = 42 AND vec_match('docs_ivf', ?1, 10) "
        "ORDER BY vec_distance('docs_ivf', ?1, 10) ASC;",
        -1, &q, NULL) == SQLITE_OK, "prep t42 vec");
    sqlite3_bind_blob(q, 1, qvec, DIMS * (int)sizeof(float), SQLITE_STATIC);
    int n_got = 0;
    while (sqlite3_step(q) == SQLITE_ROW) {
        int64_t id = sqlite3_column_int64(q, 0);
        int64_t rk = sqlite3_column_int64(q, 1);
        double dist = sqlite3_column_double(q, 2);
        CHECK(n_got < 10, "at most 10 rows");
        CHECK(id == gt[n_got].id, "exact pre-filter top-10 ID match");
        CHECK(rk == n_got + 1, "contiguous vec_rank 1..10");
        CHECK(fabs(dist - gt[n_got].score) < 1e-5, "exact f32 cosine distance");
        n_got++;
    }
    sqlite3_finalize(q);
    CHECK(n_got == 10, "exact 10 rows returned for tenant=42 pre-filter");

    /* Hybrid pre-filter for tenant=42: FTS finds docs 2975 & 2980 + vector finds top-5 -> all tenant=42 */
    CHECK(sqlite3_prepare_v2(db,
        "SELECT id, tenant, hybrid_rrf(fts_rank('docs_fts', 'target'), vec_rank('docs_ivf', ?1, 5), 60) AS rrf "
        "FROM docs WHERE tenant = 42 AND (docs_fts MATCH 'target' OR vec_match('docs_ivf', ?1, 5)) "
        "ORDER BY rrf DESC;",
        -1, &q, NULL) == SQLITE_OK, "prep hybrid prefilter");
    sqlite3_bind_blob(q, 1, qvec, DIMS * (int)sizeof(float), SQLITE_STATIC);
    int hcnt = 0, seen_2975 = 0, seen_2980 = 0;
    while (sqlite3_step(q) == SQLITE_ROW) {
        int64_t id = sqlite3_column_int64(q, 0);
        int64_t ten = sqlite3_column_int64(q, 1);
        double rrf = sqlite3_column_double(q, 2);
        CHECK(ten == 42, "hybrid pre-filter strictly enforces tenant=42");
        CHECK(rrf > 0.0, "positive hybrid_rrf score");
        if (id == 2975) seen_2975 = 1;
        if (id == 2980) seen_2980 = 1;
        hcnt++;
    }
    sqlite3_finalize(q);
    CHECK(seen_2975 && seen_2980 && hcnt >= 5 && hcnt <= 7, "hybrid prefilter unions FTS + top-5 vec");

    /* PK range pre-filter */
    CHECK(sqlite3_prepare_v2(db,
        "SELECT id FROM docs WHERE id BETWEEN 2971 AND 3000 AND vec_match('docs_ivf', ?1, 5) "
        "ORDER BY vec_distance('docs_ivf', ?1, 5) ASC;",
        -1, &q, NULL) == SQLITE_OK, "prep pk prefilter");
    sqlite3_bind_blob(q, 1, qvec, DIMS * (int)sizeof(float), SQLITE_STATIC);
    int pk_got = 0;
    while (sqlite3_step(q) == SQLITE_ROW) {
        CHECK(sqlite3_column_int64(q, 0) == gt[pk_got].id, "PK pre-filter exact top-5");
        pk_got++;
    }
    sqlite3_finalize(q);
    CHECK(pk_got == 5, "PK pre-filter returns 5 rows");

    /* Empty relational range returns 0 rows cleanly */
    CHECK(sqlite3_prepare_v2(db,
        "SELECT id FROM docs WHERE tenant = 999999 AND vec_match('docs_ivf', ?1, 10);",
        -1, &q, NULL) == SQLITE_OK, "prep empty prefilter");
    sqlite3_bind_blob(q, 1, qvec, DIMS * (int)sizeof(float), SQLITE_STATIC);
    CHECK(sqlite3_step(q) == SQLITE_DONE, "empty tenant returns 0 rows");
    sqlite3_finalize(q);

    check_integrity(db);
    free(t42_vecs);
    sqlite3_close(db);
    g_pass++;
    printf("  PASS (100%% exact recall on 30/3000 B-tree, PK & Hybrid pre-filter)\n");
}

/* ============================================================================
 * 2. Adaptive Post-Filter Over-Fetch (5% Unindexed Predicate Selectivity)
 * ============================================================================ */
static void test_adaptive_postfilter_overfetch(void) {
    printf("2. Adaptive post-filter over-fetch (5%% unindexed predicate selectivity)...\n");
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK, "open :memory:");
    EXEC_OK(db, "CREATE TABLE items (id INTEGER PRIMARY KEY, cat TEXT NOT NULL, emb BLOB NOT NULL);");

    const int N = 1000;
    const int DIMS = 32;
    uint64_t rng = 0xCAFEBABE1337ULL;
    float qvec[32];
    memset(qvec, 0, sizeof(qvec));
    qvec[0] = 1.0f;

    EXEC_OK(db, "BEGIN;");
    sqlite3_stmt *ins = NULL;
    CHECK(sqlite3_prepare_v2(db, "INSERT INTO items VALUES (?1, ?2, ?3);", -1, &ins, NULL) == SQLITE_OK, "prep ins");
    for (int i = 1; i <= N; i++) {
        /* Only 5% (50 rows, ids 951..1000) are 'rare', deliberately farther than the 950 'common' rows */
        int is_rare = (i > 950);
        float v[32];
        for (int d = 0; d < DIMS; d++) v[d] = 0.08f * rand_unit_f(&rng);
        if (!is_rare) {
            v[0] = 0.95f;
            v[1] = 0.10f * rand_unit_f(&rng);
        } else {
            int j = i - 951;
            v[0] = 0.20f + 0.01f * (float)j;
            v[1] = 0.85f;
        }
        normalize_f32(v, DIMS);
        sqlite3_reset(ins);
        sqlite3_bind_int64(ins, 1, i);
        sqlite3_bind_text(ins, 2, is_rare ? "rare" : "common", -1, SQLITE_STATIC);
        sqlite3_bind_blob(ins, 3, v, DIMS * (int)sizeof(float), SQLITE_TRANSIENT);
        CHECK(sqlite3_step(ins) == SQLITE_DONE, "insert item");
    }
    sqlite3_finalize(ins);
    EXEC_OK(db, "COMMIT;");

    /* Intentionally NO index on `cat` so planner MUST use IVF index + adaptive post-filter over-fetch! */
    EXEC_OK(db, "CREATE INDEX items_ivf ON items USING vec_ivf(emb) WITH (dims=32, metric='cosine', quant='sq8', lists=8, nprobe=2);");

    sqlite3_stmt *q = NULL;
    CHECK(sqlite3_prepare_v2(db,
        "SELECT id, cat, vec_rank('items_ivf', ?1, 10), vec_distance('items_ivf', ?1, 10) "
        "FROM items WHERE cat = 'rare' AND vec_match('items_ivf', ?1, 10) "
        "ORDER BY vec_distance('items_ivf', ?1, 10) ASC;",
        -1, &q, NULL) == SQLITE_OK, "prep postfilter");
    sqlite3_bind_blob(q, 1, qvec, DIMS * (int)sizeof(float), SQLITE_STATIC);
    int n_got = 0;
    double prev_dist = -1.0;
    while (sqlite3_step(q) == SQLITE_ROW) {
        int64_t id = sqlite3_column_int64(q, 0);
        const char *cat = (const char *)sqlite3_column_text(q, 1);
        int64_t rk = sqlite3_column_int64(q, 2);
        double dist = sqlite3_column_double(q, 3);
        CHECK(id > 950 && cat && strcmp(cat, "rare") == 0, "only rare items survive");
        CHECK(rk == n_got + 1, "vec_rank renumbered 1..10 over filtered survivors");
        CHECK(dist + 1e-9 >= prev_dist, "distances monotonic");
        prev_dist = dist;
        n_got++;
    }
    sqlite3_finalize(q);
    CHECK(n_got == 10, "adaptive over-fetch returned all 10 rare items despite 5%% selectivity");

    check_integrity(db);
    sqlite3_close(db);
    g_pass++;
    printf("  PASS (adaptive over-fetch returned 10/10 rare survivors with contiguous ranks)\n");
}

/* ============================================================================
 * 3. Block-Max WAND (0x03) Auto-Build, Exact Parity, Tail, Dirty & Disk Reopen
 * ============================================================================ */
static void test_wand_exactness_dirty_and_reopen(void) {
    printf("3. Block-Max WAND (0x03): auto-build, exactness, tail, dirty & disk reopen...\n");
    char path[256];
    snprintf(path, sizeof(path), "/tmp/test_hybrid_phase4_wand_%d.db", (int)getpid());
    unlink(path);

    sqlite3 *db = NULL;
    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "open disk db");
    EXEC_OK(db, "CREATE TABLE corpus (id INTEGER PRIMARY KEY, title TEXT NOT NULL, body TEXT NOT NULL);");

    EXEC_OK(db, "BEGIN;");
    sqlite3_stmt *ins = NULL;
    CHECK(sqlite3_prepare_v2(db, "INSERT INTO corpus VALUES (?1, ?2, ?3);", -1, &ins, NULL) == SQLITE_OK, "prep ins");
    for (int i = 1; i <= 800; i++) {
        const char *t = (i >= 796) ? "common common common" : "ordinary filler title";
        const char *b = (i >= 796)
            ? "common common common common common alpha alpha alpha"
            : "common alpha padding padding padding padding padding padding padding padding padding padding";
        sqlite3_reset(ins);
        sqlite3_bind_int64(ins, 1, i);
        sqlite3_bind_text(ins, 2, t, -1, SQLITE_STATIC);
        sqlite3_bind_text(ins, 3, b, -1, SQLITE_STATIC);
        CHECK(sqlite3_step(ins) == SQLITE_DONE, "insert corpus row");
    }
    sqlite3_finalize(ins);
    EXEC_OK(db, "COMMIT;");

    /* CREATE INDEX on >= 128 docs auto-builds 0x03 WAND blocks! */
    EXEC_OK(db, "CREATE INDEX corpus_fts ON corpus USING fts(title, body) WITH (stemmer='porter', weights='2.0,1.0');");

    /* Verify PRAGMA fts_info shows docs=800, wand_blocks>=20, dirty_overrides=0 */
    sqlite3_stmt *st = NULL;
    CHECK(sqlite3_prepare_v2(db, "PRAGMA fts_info('corpus_fts');", -1, &st, NULL) == SQLITE_OK, "prep fts_info");
    CHECK(sqlite3_step(st) == SQLITE_ROW, "fts_info row");
    int64_t n_docs = sqlite3_column_int64(st, 2);
    int64_t n_blks = sqlite3_column_int64(st, 3);
    int64_t n_dirty = sqlite3_column_int64(st, 4);
    sqlite3_finalize(st);
    CHECK(n_docs == 800 && n_blks >= 20 && n_dirty == 0, "auto-built WAND blocks on CREATE INDEX");

    /* EXPLAIN QUERY PLAN shows USING FTS WAND INDEX for 3-arg fts_match */
    char plan[512];
    CHECK(query_plan_detail(db,
        "EXPLAIN QUERY PLAN SELECT id FROM corpus WHERE fts_match('corpus_fts', 'common', 5);",
        plan, sizeof(plan)) == SQLITE_OK, "explain wand");
    CHECK(strstr(plan, "USING FTS WAND INDEX corpus_fts") != NULL, "expected USING FTS WAND INDEX plan");

    /* Compare single-term AND multi-term OR WAND against full-scan BM25 top-5 */
    const char *queries[2] = { "common", "common OR alpha" };
    for (int qi = 0; qi < 2; qi++) {
        char sql_full[256], sql_wand[256];
        snprintf(sql_full, sizeof(sql_full),
            "SELECT id, fts_bm25('corpus_fts', '%s') AS sc FROM corpus "
            "WHERE corpus_fts MATCH '%s' ORDER BY sc DESC, id ASC LIMIT 5;",
            queries[qi], queries[qi]);
        snprintf(sql_wand, sizeof(sql_wand),
            "SELECT id, fts_bm25('corpus_fts', '%s') AS sc, fts_rank('corpus_fts', '%s') AS rk FROM corpus "
            "WHERE fts_match('corpus_fts', '%s', 5) ORDER BY sc DESC, id ASC;",
            queries[qi], queries[qi], queries[qi]);
        HitPair fhits[5], whits[5];
        int fn = 0, wn = 0;
        CHECK(sqlite3_prepare_v2(db, sql_full, -1, &st, NULL) == SQLITE_OK, "prep full");
        while (sqlite3_step(st) == SQLITE_ROW && fn < 5) {
            fhits[fn].id = sqlite3_column_int64(st, 0);
            fhits[fn].score = sqlite3_column_double(st, 1);
            fn++;
        }
        sqlite3_finalize(st);
        CHECK(sqlite3_prepare_v2(db, sql_wand, -1, &st, NULL) == SQLITE_OK, "prep wand");
        while (sqlite3_step(st) == SQLITE_ROW && wn < 5) {
            whits[wn].id = sqlite3_column_int64(st, 0);
            whits[wn].score = sqlite3_column_double(st, 1);
            int64_t rk = sqlite3_column_int64(st, 2);
            CHECK(rk == wn + 1, "contiguous WAND fts_rank 1..5");
            wn++;
        }
        sqlite3_finalize(st);
        CHECK(fn == 5 && wn == 5, "both full and WAND returned 5 hits");
        for (int k = 0; k < 5; k++) {
            CHECK(fhits[k].id == whits[k].id, "exact WAND vs full rowid parity");
            CHECK(fabs(fhits[k].score - whits[k].score) < 1e-12, "exact WAND vs full BM25 score parity");
        }
    }

    /* Insert tail doc 801 (> watermark): dirty_overrides MUST stay 0! */
    EXEC_OK(db, "INSERT INTO corpus VALUES (801, 'common common common common', 'common common common common common common');");
    CHECK(sqlite3_prepare_v2(db, "PRAGMA fts_info('corpus_fts');", -1, &st, NULL) == SQLITE_OK, "prep info tail");
    CHECK(sqlite3_step(st) == SQLITE_ROW, "info tail row");
    CHECK(sqlite3_column_int64(st, 2) == 801 && sqlite3_column_int64(st, 4) == 0,
          "tail insert (> watermark) writes 0 dirty overrides");
    sqlite3_finalize(st);

    /* Update old doc 10 (<= watermark): dirty_overrides becomes 1 and WAND finds id=10 at #1! */
    EXEC_OK(db, "UPDATE corpus SET title = 'common common common common common', "
                "body = 'common common common common common common common common' WHERE id = 10;");
    CHECK(sqlite3_prepare_v2(db, "PRAGMA fts_info('corpus_fts');", -1, &st, NULL) == SQLITE_OK, "prep info dirty");
    CHECK(sqlite3_step(st) == SQLITE_ROW, "info dirty row");
    CHECK(sqlite3_column_int64(st, 4) == 1, "update (<= watermark) records 1 dirty override");
    sqlite3_finalize(st);

    /* Delete doc 800 too */
    EXEC_OK(db, "DELETE FROM corpus WHERE id = 800;");

    /* Verify WAND top-5 matches full scan with tail (801) + dirty (10) + delete (800)! */
    HitPair f2[5], w2[5];
    int n2f = 0, n2w = 0;
    CHECK(sqlite3_prepare_v2(db,
        "SELECT id, fts_bm25('corpus_fts', 'common') AS sc FROM corpus "
        "WHERE corpus_fts MATCH 'common' ORDER BY sc DESC, id ASC LIMIT 5;",
        -1, &st, NULL) == SQLITE_OK, "prep full post-dml");
    while (sqlite3_step(st) == SQLITE_ROW && n2f < 5) {
        f2[n2f].id = sqlite3_column_int64(st, 0);
        f2[n2f].score = sqlite3_column_double(st, 1);
        n2f++;
    }
    sqlite3_finalize(st);
    CHECK(sqlite3_prepare_v2(db,
        "SELECT id, fts_bm25('corpus_fts', 'common') AS sc FROM corpus "
        "WHERE fts_match('corpus_fts', 'common', 5) ORDER BY sc DESC, id ASC;",
        -1, &st, NULL) == SQLITE_OK, "prep wand post-dml");
    while (sqlite3_step(st) == SQLITE_ROW && n2w < 5) {
        w2[n2w].id = sqlite3_column_int64(st, 0);
        w2[n2w].score = sqlite3_column_double(st, 1);
        n2w++;
    }
    sqlite3_finalize(st);
    CHECK(n2f == 5 && n2w == 5 && w2[0].id == 10 && w2[1].id == 801,
          "WAND returns dirty id=10 at #1 and tail id=801 at #2");
    for (int k = 0; k < 5; k++) {
        CHECK(f2[k].id == w2[k].id && fabs(f2[k].score - w2[k].score) < 1e-12,
              "exact WAND vs full parity after tail + dirty + delete");
    }

    /* PRAGMA fts_optimize rebuilds blocks and clears dirty_overrides back to 0 */
    CHECK(sqlite3_prepare_v2(db, "PRAGMA fts_optimize('corpus_fts');", -1, &st, NULL) == SQLITE_OK, "prep opt");
    CHECK(sqlite3_step(st) == SQLITE_ROW && sqlite3_column_int64(st, 0) >= 20, "fts_optimize returns block count");
    sqlite3_finalize(st);
    CHECK(sqlite3_prepare_v2(db, "PRAGMA fts_info('corpus_fts');", -1, &st, NULL) == SQLITE_OK, "prep info opt");
    CHECK(sqlite3_step(st) == SQLITE_ROW && sqlite3_column_int64(st, 4) == 0, "dirty_overrides cleared to 0");
    sqlite3_finalize(st);

    check_integrity(db);
    sqlite3_close(db);

    /* Reopen from disk and verify WAND blocks & exact search survive */
    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "reopen disk db");
    CHECK(sqlite3_prepare_v2(db, "PRAGMA fts_info('corpus_fts');", -1, &st, NULL) == SQLITE_OK, "prep info reopen");
    CHECK(sqlite3_step(st) == SQLITE_ROW && sqlite3_column_int64(st, 2) == 800 &&
          sqlite3_column_int64(st, 3) >= 20 && sqlite3_column_int64(st, 4) == 0,
          "WAND blocks persisted across reopen");
    sqlite3_finalize(st);

    CHECK(sqlite3_prepare_v2(db,
        "SELECT id FROM corpus WHERE fts_match('corpus_fts', 'common', 5) "
        "ORDER BY fts_bm25('corpus_fts', 'common') DESC, id ASC;",
        -1, &st, NULL) == SQLITE_OK, "prep wand reopen");
    int nr = 0;
    while (sqlite3_step(st) == SQLITE_ROW && nr < 5) {
        CHECK(sqlite3_column_int64(st, 0) == w2[nr].id, "reopened WAND matches pre-close top-5");
        nr++;
    }
    sqlite3_finalize(st);
    CHECK(nr == 5, "reopened WAND returned 5 hits");
    check_integrity(db);
    sqlite3_close(db);
    unlink(path);
    g_pass++;
    printf("  PASS (WAND auto-build, single & OR parity, tail, dirty, optimize & disk reopen)\n");
}

/* ============================================================================
 * 4. Concurrent Writers on WAND-Optimized FTS Index (0 SSI Conflicts, 0 Races)
 * ============================================================================ */
typedef struct {
    const char *path;
    int tid;
    int rows;
    int conflicts;
    int errors;
} WandWriterArg;

static void *wand_writer_thread(void *arg) {
    WandWriterArg *wa = (WandWriterArg *)arg;
    sqlite3 *db = NULL;
    if (sqlite3_open(wa->path, &db) != SQLITE_OK) {
        wa->errors++;
        return NULL;
    }
    sqlite3_stmt *ins = NULL;
    if (sqlite3_prepare_v2(db, "INSERT INTO docs VALUES (?1, ?2);", -1, &ins, NULL) != SQLITE_OK) {
        wa->errors++;
        sqlite3_close(db);
        return NULL;
    }
    for (int i = 0; i < wa->rows; i++) {
        int64_t id = 1000 + (int64_t)wa->tid * 1000 + i;
        char body[128];
        snprintf(body, sizeof(body), "common alpha concurrent thread%d item%d", wa->tid, i);
        sqlite3_reset(ins);
        sqlite3_bind_int64(ins, 1, id);
        sqlite3_bind_text(ins, 2, body, -1, SQLITE_TRANSIENT);
        int rc = sqlite3_step(ins);
        if (rc == SQLITE_BUSY_SNAPSHOT || rc == SQLITE_BUSY) {
            wa->conflicts++;
        } else if (rc != SQLITE_DONE) {
            wa->errors++;
        }
    }
    sqlite3_finalize(ins);
    sqlite3_close(db);
    return NULL;
}

static void test_wand_concurrent_writers(void) {
    printf("4. Concurrent writers on WAND-optimized FTS index (0 SSI conflicts, 0 races)...\n");
    char path[256];
    snprintf(path, sizeof(path), "/tmp/test_hybrid_phase4_conc_%d.db", (int)getpid());
    unlink(path);

    sqlite3 *db = NULL;
    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "open conc db");
    EXEC_OK(db, "CREATE TABLE docs (id INTEGER PRIMARY KEY, body TEXT NOT NULL);");
    EXEC_OK(db, "BEGIN;");
    sqlite3_stmt *ins = NULL;
    CHECK(sqlite3_prepare_v2(db, "INSERT INTO docs VALUES (?1, ?2);", -1, &ins, NULL) == SQLITE_OK, "prep seed");
    for (int i = 1; i <= 300; i++) {
        sqlite3_reset(ins);
        sqlite3_bind_int64(ins, 1, i);
        sqlite3_bind_text(ins, 2, "common alpha filler words padding padding padding", -1, SQLITE_STATIC);
        CHECK(sqlite3_step(ins) == SQLITE_DONE, "seed row");
    }
    sqlite3_finalize(ins);
    EXEC_OK(db, "COMMIT;");
    EXEC_OK(db, "CREATE INDEX docs_fts ON docs USING fts(body);");

    /* 4 concurrent threads inserting 40 rows each (all disjoint rowids > watermark) */
    pthread_t th[4];
    WandWriterArg args[4];
    for (int t = 0; t < 4; t++) {
        args[t].path = path;
        args[t].tid = t;
        args[t].rows = 40;
        args[t].conflicts = 0;
        args[t].errors = 0;
        CHECK(pthread_create(&th[t], NULL, wand_writer_thread, &args[t]) == 0, "spawn writer");
    }
    int tot_conf = 0, tot_err = 0;
    for (int t = 0; t < 4; t++) {
        pthread_join(th[t], NULL);
        tot_conf += args[t].conflicts;
        tot_err += args[t].errors;
    }
    CHECK(tot_conf == 0, "0 SSI conflicts across 4 concurrent writers on WAND-optimized FTS");
    CHECK(tot_err == 0, "0 writer errors");

    sqlite3_stmt *st = NULL;
    CHECK(sqlite3_prepare_v2(db, "PRAGMA fts_info('docs_fts');", -1, &st, NULL) == SQLITE_OK, "prep info");
    CHECK(sqlite3_step(st) == SQLITE_ROW, "info row");
    int64_t ndocs = sqlite3_column_int64(st, 2);
    int64_t ndirty = sqlite3_column_int64(st, 4);
    sqlite3_finalize(st);
    CHECK(ndocs == 460 && ndirty == 0, "460 docs indexed with 0 dirty overrides");

    check_integrity(db);
    sqlite3_close(db);
    unlink(path);
    g_pass++;
    printf("  PASS (4 concurrent writers, 160 txns, 0 SSI conflicts, 0 dirty overrides)\n");
}

/* ============================================================================
 * 5. Hybrid WAND + IVF OR-Union + Pre-Filter End-to-End & Latency Microbench
 * ============================================================================ */
static void test_hybrid_wand_plus_ivf_e2e(void) {
    printf("5. Hybrid WAND + IVF OR-Union + Pre-Filter E2E & microbenchmark...\n");
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK, "open :memory:");
    EXEC_OK(db, "CREATE TABLE kb (id INTEGER PRIMARY KEY, tenant INTEGER NOT NULL, body TEXT NOT NULL, emb BLOB NOT NULL);");
    EXEC_OK(db, "CREATE INDEX kb_tenant ON kb(tenant);");

    const int N = 1200;
    const int DIMS = 32;
    uint64_t rng = 0xDEADBEEF4242ULL;
    float qvec[32];
    memset(qvec, 0, sizeof(qvec));
    qvec[0] = 1.0f;

    EXEC_OK(db, "BEGIN;");
    sqlite3_stmt *ins = NULL;
    CHECK(sqlite3_prepare_v2(db, "INSERT INTO kb VALUES (?1, ?2, ?3, ?4);", -1, &ins, NULL) == SQLITE_OK, "prep ins");
    for (int i = 1; i <= N; i++) {
        int tenant = (i <= 25) ? 7 : 1;
        float v[32];
        for (int d = 0; d < DIMS; d++) v[d] = 0.08f * rand_unit_f(&rng);
        if (i == 12 || i == 1005) {
            v[0] = 0.99f;
        } else if (tenant == 7) {
            v[0] = 0.25f;
            v[1] = 0.90f;
        } else {
            v[0] = 0.60f;
            v[2] = 0.70f;
        }
        normalize_f32(v, DIMS);
        const char *txt = (i == 12 || i == 1005)
            ? "snapshot mvcc snapshot mvcc snapshot mvcc hybrid"
            : "common snapshot filler padding padding padding padding padding padding padding";
        sqlite3_reset(ins);
        sqlite3_bind_int64(ins, 1, i);
        sqlite3_bind_int(ins, 2, tenant);
        sqlite3_bind_text(ins, 3, txt, -1, SQLITE_STATIC);
        sqlite3_bind_blob(ins, 4, v, DIMS * (int)sizeof(float), SQLITE_TRANSIENT);
        CHECK(sqlite3_step(ins) == SQLITE_DONE, "insert kb");
    }
    sqlite3_finalize(ins);
    EXEC_OK(db, "COMMIT;");

    EXEC_OK(db, "CREATE INDEX kb_fts ON kb USING fts(body);");
    EXEC_OK(db, "CREATE INDEX kb_ivf ON kb USING vec_ivf(emb) WITH (dims=32, metric='cosine', quant='sq8', lists=16, nprobe=4);");

    /* Global Hybrid OR-Union using WAND top-10 + IVF top-10 */
    double t0 = now_ms();
    sqlite3_stmt *q = NULL;
    CHECK(sqlite3_prepare_v2(db,
        "SELECT id, hybrid_rrf(fts_rank('kb_fts', 'snapshot'), vec_rank('kb_ivf', ?1, 10), 60) AS rrf, "
        "       fts_snippet(body, 'snapshot', '[', ']', '...', 6) "
        "FROM kb WHERE fts_match('kb_fts', 'snapshot', 10) OR vec_match('kb_ivf', ?1, 10) "
        "ORDER BY rrf DESC LIMIT 5;",
        -1, &q, NULL) == SQLITE_OK, "prep hybrid wand+ivf");
    sqlite3_bind_blob(q, 1, qvec, DIMS * (int)sizeof(float), SQLITE_STATIC);
    int top_ids[5] = {0};
    int got = 0;
    while (sqlite3_step(q) == SQLITE_ROW && got < 5) {
        top_ids[got] = (int)sqlite3_column_int64(q, 0);
        const char *sn = (const char *)sqlite3_column_text(q, 2);
        CHECK(sn != NULL && strlen(sn) > 0, "non-empty snippet");
        got++;
    }
    sqlite3_finalize(q);
    double hybrid_ms = now_ms() - t0;
    CHECK(got == 5, "hybrid WAND+IVF returned 5 rows");
    CHECK((top_ids[0] == 12 && top_ids[1] == 1005) || (top_ids[0] == 1005 && top_ids[1] == 12),
          "docs 12 and 1005 (both high BM25 + top vector) rank #1 and #2 via RRF");

    /* Pre-filtered Hybrid query on tenant=7 (25 rows <= 2048): id=12 MUST be #1! */
    t0 = now_ms();
    CHECK(sqlite3_prepare_v2(db,
        "SELECT id, tenant, hybrid_rrf(fts_rank('kb_fts', 'snapshot'), vec_rank('kb_ivf', ?1, 5), 60) AS rrf "
        "FROM kb WHERE tenant = 7 AND (fts_match('kb_fts', 'snapshot', 10) OR vec_match('kb_ivf', ?1, 5)) "
        "ORDER BY rrf DESC LIMIT 5;",
        -1, &q, NULL) == SQLITE_OK, "prep hybrid prefilter");
    sqlite3_bind_blob(q, 1, qvec, DIMS * (int)sizeof(float), SQLITE_STATIC);
    int64_t best_t7 = -1;
    int t7_cnt = 0;
    while (sqlite3_step(q) == SQLITE_ROW) {
        int64_t id = sqlite3_column_int64(q, 0);
        int64_t ten = sqlite3_column_int64(q, 1);
        CHECK(ten == 7, "strictly tenant=7");
        if (t7_cnt == 0) best_t7 = id;
        t7_cnt++;
    }
    sqlite3_finalize(q);
    double prefilter_ms = now_ms() - t0;
    CHECK(t7_cnt == 5 && best_t7 == 12, "tenant=7 pre-filtered hybrid puts id=12 at #1");

    check_integrity(db);
    sqlite3_close(db);
    g_pass++;
    printf("  PASS (hybrid WAND+IVF: %.2f ms, tenant pre-filter: %.2f ms)\n", hybrid_ms, prefilter_ms);
}

int main(void) {
    printf("=== Hybrid Search Phase 4 Test Suite (Pre-Filter + Adaptive Over-Fetch + Block-Max WAND) ===\n");
    test_cost_based_prefilter_switch();
    test_adaptive_postfilter_overfetch();
    test_wand_exactness_dirty_and_reopen();
    test_wand_concurrent_writers();
    test_hybrid_wand_plus_ivf_e2e();
    printf("\nSummary: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
