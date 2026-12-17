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

static int query_int64(sqlite3 *db, const char *sql, int64_t *out) {
    sqlite3_stmt *st = NULL;
    int rc = sqlite3_prepare_v2(db, sql, -1, &st, NULL);
    if (rc != SQLITE_OK) return rc;
    rc = sqlite3_step(st);
    if (rc == SQLITE_ROW) {
        *out = sqlite3_column_int64(st, 0);
        sqlite3_finalize(st);
        return SQLITE_OK;
    }
    sqlite3_finalize(st);
    return rc == SQLITE_DONE ? SQLITE_NOTFOUND : rc;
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

static int query_ids(sqlite3 *db, const char *sql, int64_t *ids, int cap) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) return -1;
    int n = 0;
    while (sqlite3_step(st) == SQLITE_ROW) {
        if (n < cap) ids[n] = sqlite3_column_int64(st, 0);
        n++;
    }
    sqlite3_finalize(st);
    return n;
}

static void check_integrity(sqlite3 *db) {
    char buf[128] = {0};
    int rc = query_text(db, "PRAGMA integrity_check;", buf, sizeof(buf));
    if (rc != SQLITE_OK || strcmp(buf, "ok") != 0) {
        fprintf(stderr, "  FAIL: integrity_check returned rc=%d '%s'\n", rc, buf);
        g_fail++;
    }
}

/* Generate deterministic clustered unit vectors (`n_clusters` modes + controlled jitter). */
static void make_clustered_vec(float *dst, int dims, int cluster, int idx) {
    double ss = 0.0;
    for (int d = 0; d < dims; d++) {
        float cval = sinf((float)((cluster + 1) * 1.73f + d * 0.61f)) +
                     0.7f * cosf((float)((cluster + 3) * 0.91f - d * 1.17f));
        float noise = 0.22f * sinf((float)((idx + 1) * 2.31f + d * 0.83f)) +
                      0.14f * cosf((float)((idx + 7) * 0.47f - d * 1.93f));
        dst[d] = cval + noise;
        ss += (double)dst[d] * (double)dst[d];
    }
    float inv = (float)(1.0 / sqrt(ss > 0.0 ? ss : 1.0));
    for (int d = 0; d < dims; d++) dst[d] *= inv;
}

/* 1. IVF DDL options, validation, EXPLAIN QUERY PLAN, PRAGMA vec_info */
static void test_ivf_ddl_options_and_eqp(void) {
    printf("test_ivf_ddl_options_and_eqp...\n");
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK, "open memory db");
    EXEC_OK(db, "CREATE TABLE docs (id INTEGER PRIMARY KEY, emb BLOB);");

    /* Invalid options rejected */
    CHECK(sqlite3_exec(db, "CREATE UNIQUE INDEX b1 ON docs USING vec_ivf(emb) WITH (dims=4);",
                       NULL, NULL, NULL) != SQLITE_OK, "UNIQUE vec_ivf rejected");
    CHECK(sqlite3_exec(db, "CREATE INDEX b2 ON docs USING vec_ivf(emb) WITH (dims=4, lists=0);",
                       NULL, NULL, NULL) != SQLITE_OK, "lists=0 rejected");
    CHECK(sqlite3_exec(db, "CREATE INDEX b3 ON docs USING vec_ivf(emb) WITH (dims=4, lists=9999);",
                       NULL, NULL, NULL) != SQLITE_OK, "lists>4096 rejected");
    CHECK(sqlite3_exec(db, "CREATE INDEX b4 ON docs USING vec_ivf(emb) WITH (dims=4, nprobe=0);",
                       NULL, NULL, NULL) != SQLITE_OK, "nprobe=0 rejected");
    CHECK(sqlite3_exec(db, "CREATE INDEX b5 ON docs USING vec_flat(emb) WITH (dims=4, lists=8);",
                       NULL, NULL, NULL) != SQLITE_OK, "lists on vec_flat rejected");
    CHECK(sqlite3_exec(db, "CREATE INDEX b6 ON docs USING vec_flat(emb) WITH (dims=4, nprobe=4);",
                       NULL, NULL, NULL) != SQLITE_OK, "nprobe on vec_flat rejected");

    /* Valid IVF index with explicit lists & nprobe (default quant='sq8') */
    EXEC_OK(db,
        "CREATE INDEX docs_ivf ON docs USING vec_ivf(emb) "
        "WITH (dims=4, metric='cosine', lists=4, nprobe=2);");

    /* EXPLAIN QUERY PLAN with 3-arg and 4-arg nprobe override */
    sqlite3_stmt *st = NULL;
    CHECK(sqlite3_prepare_v2(db,
        "EXPLAIN QUERY PLAN SELECT id FROM docs WHERE vec_match('docs_ivf', '[1,0,0,0]', 5, 3);",
        -1, &st, NULL) == SQLITE_OK, "prep EQP");
    int saw_ivf = 0;
    while (sqlite3_step(st) == SQLITE_ROW) {
        const char *d = (const char *)sqlite3_column_text(st, 3);
        if (d && strstr(d, "USING VECTOR IVF INDEX docs_ivf")) saw_ivf = 1;
    }
    sqlite3_finalize(st);
    CHECK(saw_ivf, "EXPLAIN QUERY PLAN shows USING VECTOR IVF INDEX docs_ivf");

    /* PRAGMA vec_info */
    CHECK(sqlite3_prepare_v2(db, "PRAGMA vec_info('docs_ivf');", -1, &st, NULL) == SQLITE_OK, "prep vec_info");
    CHECK(sqlite3_step(st) == SQLITE_ROW, "vec_info returns row");
    CHECK(strcmp((const char *)sqlite3_column_text(st, 1), "vec_ivf") == 0, "kind == vec_ivf");
    CHECK(sqlite3_column_int64(st, 2) == 4, "dims == 4");
    CHECK(strcmp((const char *)sqlite3_column_text(st, 3), "cosine") == 0, "metric == cosine");
    CHECK(strcmp((const char *)sqlite3_column_text(st, 4), "sq8") == 0, "default quant == sq8");
    CHECK(sqlite3_column_int64(st, 5) == 4, "lists == 4");
    CHECK(sqlite3_column_int64(st, 6) == 2, "nprobe == 2");
    CHECK(sqlite3_column_int64(st, 7) == 0, "centroids == 0 before training");
    sqlite3_finalize(st);

    sqlite3_close(db);
    g_pass++;
}

/* 2. Delta tier on empty-created IVF -> PRAGMA vec_compact trains & packs -> incremental 0x11 inserts */
static void test_ivf_delta_tier_and_compact(void) {
    printf("test_ivf_delta_tier_and_compact...\n");
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK, "open memory db");
    EXEC_OK(db,
        "CREATE TABLE items (id INTEGER PRIMARY KEY, emb BLOB);"
        "CREATE INDEX items_ivf ON items USING vec_ivf(emb) "
        "WITH (dims=32, metric='cosine', quant='sq8', lists=8, nprobe=4);");

    float vecs[140][32];
    sqlite3_stmt *ins = NULL;
    CHECK(sqlite3_prepare_v2(db, "INSERT INTO items VALUES (?, ?);", -1, &ins, NULL) == SQLITE_OK, "prep ins");
    for (int i = 0; i < 120; i++) {
        make_clustered_vec(vecs[i], 32, i % 8, i);
        sqlite3_reset(ins);
        sqlite3_bind_int64(ins, 1, i + 1);
        sqlite3_bind_blob(ins, 2, vecs[i], 32 * (int)sizeof(float), SQLITE_TRANSIENT);
        CHECK(sqlite3_step(ins) == SQLITE_DONE, "insert delta row");
    }

    /* Before compaction: 0 centroids, 0 clustered, 120 delta rows; exact search works! */
    sqlite3_stmt *st = NULL;
    CHECK(sqlite3_prepare_v2(db, "PRAGMA vec_info('items_ivf');", -1, &st, NULL) == SQLITE_OK, "prep info1");
    CHECK(sqlite3_step(st) == SQLITE_ROW, "info1 row");
    CHECK(sqlite3_column_int64(st, 7) == 0, "0 centroids pre-compact");
    CHECK(sqlite3_column_int64(st, 8) == 0, "0 clustered pre-compact");
    CHECK(sqlite3_column_int64(st, 9) == 120, "120 delta pre-compact");
    sqlite3_finalize(st);

    CHECK(sqlite3_prepare_v2(db,
        "SELECT id FROM items WHERE vec_match('items_ivf', ?1, 1);", -1, &st, NULL) == SQLITE_OK, "prep q1");
    sqlite3_bind_blob(st, 1, vecs[42], 32 * (int)sizeof(float), SQLITE_TRANSIENT);
    CHECK(sqlite3_step(st) == SQLITE_ROW && sqlite3_column_int64(st, 0) == 43, "delta tier finds exact id=43");
    sqlite3_finalize(st);

    /* Compact! Trains 8 centroids and packs all 120 rows into 0x12 cluster blocks */
    EXEC_OK(db, "PRAGMA vec_compact('items_ivf');");

    CHECK(sqlite3_prepare_v2(db, "PRAGMA vec_info('items_ivf');", -1, &st, NULL) == SQLITE_OK, "prep info2");
    CHECK(sqlite3_step(st) == SQLITE_ROW, "info2 row");
    CHECK(sqlite3_column_int64(st, 7) == 8, "8 centroids post-compact");
    CHECK(sqlite3_column_int64(st, 8) == 120, "120 clustered post-compact");
    CHECK(sqlite3_column_int64(st, 9) == 0, "0 delta post-compact");
    sqlite3_finalize(st);

    /* Insert 20 more rows -> routed incrementally to 0x11 clusters + 0x13 revmap */
    for (int i = 120; i < 140; i++) {
        make_clustered_vec(vecs[i], 32, i % 8, i);
        sqlite3_reset(ins);
        sqlite3_bind_int64(ins, 1, i + 1);
        sqlite3_bind_blob(ins, 2, vecs[i], 32 * (int)sizeof(float), SQLITE_TRANSIENT);
        CHECK(sqlite3_step(ins) == SQLITE_DONE, "insert incremental row");
    }
    sqlite3_finalize(ins);

    CHECK(sqlite3_prepare_v2(db, "PRAGMA vec_info('items_ivf');", -1, &st, NULL) == SQLITE_OK, "prep info3");
    CHECK(sqlite3_step(st) == SQLITE_ROW, "info3 row");
    CHECK(sqlite3_column_int64(st, 7) == 8, "still 8 centroids");
    CHECK(sqlite3_column_int64(st, 8) == 140, "140 clustered total");
    CHECK(sqlite3_column_int64(st, 9) == 0, "0 delta");
    sqlite3_finalize(st);

    /* Query newly inserted incremental row #135 (id=136) */
    CHECK(sqlite3_prepare_v2(db,
        "SELECT id FROM items WHERE vec_match('items_ivf', ?1, 1);", -1, &st, NULL) == SQLITE_OK, "prep q2");
    sqlite3_bind_blob(st, 1, vecs[135], 32 * (int)sizeof(float), SQLITE_TRANSIENT);
    CHECK(sqlite3_step(st) == SQLITE_ROW && sqlite3_column_int64(st, 0) == 136,
          "incremental 0x11 insert searchable immediately");
    sqlite3_finalize(st);

    check_integrity(db);
    sqlite3_close(db);
    g_pass++;
}

/* 3. Packed-block tombstone deletion, cross-cluster UPDATE, and anti-resurrection invariant */
static void test_ivf_update_delete_no_resurrection(void) {
    printf("test_ivf_update_delete_no_resurrection...\n");
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK, "open memory db");
    EXEC_OK(db, "CREATE TABLE docs (id INTEGER PRIMARY KEY, emb BLOB);");

    /* Seed 40 vectors in 4 orthogonal axis-aligned clusters (10 each) */
    EXEC_OK(db,
        "INSERT INTO docs VALUES "
        "  (1, vec_f32('[1, 0, 0, 0]')),   (2, vec_f32('[0.99, 0.01, 0, 0]')),"
        "  (3, vec_f32('[0, 1, 0, 0]')),   (4, vec_f32('[0, 0.99, 0.01, 0]')),"
        "  (5, vec_f32('[0, 0, 1, 0]')),   (6, vec_f32('[0, 0, 0.99, 0.01]')),"
        "  (7, vec_f32('[0, 0, 0, 1]')),   (8, vec_f32('[0.01, 0, 0, 0.99]'));");
    /* Build trained IVF index (packs all 8 rows into 0x12 blocks!) */
    EXEC_OK(db,
        "CREATE INDEX docs_ivf ON docs USING vec_ivf(emb) "
        "WITH (dims=4, metric='cosine', quant='sq8', lists=4, nprobe=4);");

    int64_t ids[8];
    CHECK(query_ids(db, "SELECT id FROM docs WHERE vec_match('docs_ivf', '[1,0,0,0]', 1);", ids, 8) == 1
          && ids[0] == 1, "initial top-1 for [1,0,0,0] is id=1");

    /* Delete packed row 1 -> tombstone suppresses 0x12 copy */
    EXEC_OK(db, "DELETE FROM docs WHERE id = 1;");
    CHECK(query_ids(db, "SELECT id FROM docs WHERE vec_match('docs_ivf', '[1,0,0,0]', 8);", ids, 8) == 7,
          "deleted packed row 1 excluded from all 7 remaining hits");
    for (int i = 0; i < 7; i++) CHECK(ids[i] != 1, "row 1 absent");

    /* Move packed row 2: cluster A ([1,0,0,0]) -> cluster C ([0,0,1,0]) -> back to cluster A -> DELETE! */
    EXEC_OK(db, "UPDATE docs SET emb = vec_f32('[0, 0, 1, 0]') WHERE id = 2;");
    CHECK(query_ids(db,
        "SELECT id FROM docs WHERE vec_match('docs_ivf', '[1,0,0,0]', 2) ORDER BY vec_distance('docs_ivf', '[1,0,0,0]', 2);",
        ids, 8) == 2 && ids[0] != 2, "row 2 no longer matches old cluster A");
    /* Move row 2 BACK to cluster A, then DELETE row 2 -> MUST NOT resurrect stale 0x12 copy! */
    EXEC_OK(db, "UPDATE docs SET emb = vec_f32('[1, 0, 0, 0]') WHERE id = 2;");
    CHECK(query_ids(db, "SELECT id FROM docs WHERE vec_match('docs_ivf', '[1,0,0,0]', 1);", ids, 8) == 1
          && ids[0] == 2, "row 2 back at cluster A");
    EXEC_OK(db, "DELETE FROM docs WHERE id = 2;");
    int nrem = query_ids(db, "SELECT id FROM docs WHERE vec_match('docs_ivf', '[1,0,0,0]', 8);", ids, 8);
    CHECK(nrem == 6, "only 6 rows remain after deleting row 2");
    for (int i = 0; i < nrem; i++) CHECK(ids[i] != 1 && ids[i] != 2, "neither row 1 nor row 2 resurrected!");

    /* SAVEPOINT + ROLLBACK TO over IVF mutation + in-tx PRAGMA vec_compact */
    EXEC_OK(db, "BEGIN;");
    EXEC_OK(db, "SAVEPOINT sp1;");
    EXEC_OK(db, "DELETE FROM docs WHERE id = 3;");
    CHECK(query_ids(db, "SELECT id FROM docs WHERE vec_match('docs_ivf', '[0,1,0,0]', 1);", ids, 8) == 1
          && ids[0] == 4, "delete visible inside savepoint");
    EXEC_OK(db, "ROLLBACK TO sp1;");
    CHECK(query_ids(db, "SELECT id FROM docs WHERE vec_match('docs_ivf', '[0,1,0,0]', 1);", ids, 8) == 1
          && ids[0] == 3, "rollback restores IVF tombstone cleanly");
    EXEC_OK(db, "RELEASE sp1;");
    EXEC_OK(db, "PRAGMA vec_compact('docs_ivf');");
    EXEC_OK(db, "COMMIT;");

    CHECK(query_ids(db, "SELECT id FROM docs WHERE vec_match('docs_ivf', '[0,1,0,0]', 1);", ids, 8) == 1
          && ids[0] == 3, "in-tx vec_compact committed cleanly");
    check_integrity(db);
    sqlite3_close(db);
    g_pass++;
}

/* 4. Recall@10 & latency benchmark across 1,000 clustered 64-dim vectors (SQ8, RaBitQ 1-bit, F16, F32) */
static void test_ivf_recall_all_quant_and_metrics(void) {
    printf("test_ivf_recall_all_quant_and_metrics...\n");
    const int N = 1000;
    const int D = 64;
    const int CLUSTERS = 16;
    const int NQ = 20;
    const int K = 10;

    float *vecs = (float *)malloc((size_t)(N * D) * sizeof(float));
    CHECK(vecs != NULL, "alloc 1000x64 vectors");

    sqlite3 *db = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK, "open memory db");
    EXEC_OK(db, "CREATE TABLE corpus (id INTEGER PRIMARY KEY, emb BLOB);");
    EXEC_OK(db, "BEGIN;");
    sqlite3_stmt *ins = NULL;
    CHECK(sqlite3_prepare_v2(db, "INSERT INTO corpus VALUES (?, ?);", -1, &ins, NULL) == SQLITE_OK, "prep ins");
    for (int i = 0; i < N; i++) {
        make_clustered_vec(vecs + i * D, D, i % CLUSTERS, i);
        sqlite3_reset(ins);
        sqlite3_bind_int64(ins, 1, i + 1);
        sqlite3_bind_blob(ins, 2, vecs + i * D, D * (int)sizeof(float), SQLITE_TRANSIENT);
        CHECK(sqlite3_step(ins) == SQLITE_DONE, "insert corpus row");
    }
    sqlite3_finalize(ins);
    EXEC_OK(db, "COMMIT;");

    /* Compute exact cosine ground truth top-10 for NQ queries */
    int64_t gt[20][10];
    double t0 = now_ms();
    sqlite3_stmt *gtst = NULL;
    CHECK(sqlite3_prepare_v2(db,
        "SELECT id FROM corpus ORDER BY vec_distance_cosine(emb, ?1) ASC, id ASC LIMIT 10;",
        -1, &gtst, NULL) == SQLITE_OK, "prep gt");
    for (int q = 0; q < NQ; q++) {
        sqlite3_reset(gtst);
        sqlite3_bind_blob(gtst, 1, vecs + (q * 47) * D, D * (int)sizeof(float), SQLITE_TRANSIENT);
        int j = 0;
        while (sqlite3_step(gtst) == SQLITE_ROW && j < K) gt[q][j++] = sqlite3_column_int64(gtst, 0);
        CHECK(j == K, "ground truth got 10");
    }
    sqlite3_finalize(gtst);
    double flat_ms = now_ms() - t0;

    const char *quants[4] = {"sq8", "bit", "f16", "f32"};
    const double min_recall[4] = {0.95, 0.90, 0.95, 0.95};

    for (int qi = 0; qi < 4; qi++) {
        char ddl[256];
        snprintf(ddl, sizeof(ddl),
                 "CREATE INDEX ivf_%s ON corpus USING vec_ivf(emb) "
                 "WITH (dims=%d, metric='cosine', quant='%s', lists=%d, nprobe=4);",
                 quants[qi], D, quants[qi], CLUSTERS);
        double tb = now_ms();
        EXEC_OK(db, ddl);
        double build_ms = now_ms() - tb;

        char qsql[256];
        snprintf(qsql, sizeof(qsql),
                 "SELECT id FROM corpus WHERE vec_match('ivf_%s', ?1, %d) "
                 "ORDER BY vec_distance('ivf_%s', ?1, %d) ASC, id ASC;",
                 quants[qi], K, quants[qi], K);
        sqlite3_stmt *qs = NULL;
        CHECK(sqlite3_prepare_v2(db, qsql, -1, &qs, NULL) == SQLITE_OK, "prep ivf q");
        int hits = 0, self_hits = 0;
        double tq = now_ms();
        for (int q = 0; q < NQ; q++) {
            sqlite3_reset(qs);
            sqlite3_bind_blob(qs, 1, vecs + (q * 47) * D, D * (int)sizeof(float), SQLITE_TRANSIENT);
            int64_t got[10];
            int gn = 0;
            while (sqlite3_step(qs) == SQLITE_ROW && gn < K) got[gn++] = sqlite3_column_int64(qs, 0);
            CHECK(gn == K, "ivf returned 10");
            if (got[0] == gt[q][0]) self_hits++;
            for (int a = 0; a < K; a++) {
                for (int b = 0; b < K; b++) {
                    if (got[a] == gt[q][b]) { hits++; break; }
                }
            }
        }
        double ivf_ms = now_ms() - tq;
        sqlite3_finalize(qs);

        double recall = (double)hits / (double)(NQ * K);
        printf("    [IVF-%s] build=%.1fms  recall@10=%.3f  top1=%d/%d  20q=%.2fms (brute-force=%.2fms, %.1fx speedup)\n",
               quants[qi], build_ms, recall, self_hits, NQ, ivf_ms, flat_ms, flat_ms / (ivf_ms > 0.001 ? ivf_ms : 0.001));
        CHECK(recall >= min_recall[qi], "IVF Recall@10 meets threshold");
        CHECK(self_hits == NQ, "IVF Recall@1 (exact self-match) == 100%");
    }

    /* Also verify L2 and DOT metrics on IVF-SQ8 */
    EXEC_OK(db, "CREATE INDEX ivf_l2 ON corpus USING vec_ivf(emb) WITH (dims=64, metric='l2', quant='sq8', lists=16, nprobe=6);");
    EXEC_OK(db, "CREATE INDEX ivf_dot ON corpus USING vec_ivf(emb) WITH (dims=64, metric='dot', quant='sq8', lists=16, nprobe=6);");
    sqlite3_stmt *qs = NULL;
    CHECK(sqlite3_prepare_v2(db, "SELECT id FROM corpus WHERE vec_match('ivf_l2', ?1, 1);", -1, &qs, NULL) == SQLITE_OK, "prep l2");
    sqlite3_bind_blob(qs, 1, vecs + 123 * D, D * (int)sizeof(float), SQLITE_TRANSIENT);
    CHECK(sqlite3_step(qs) == SQLITE_ROW && sqlite3_column_int64(qs, 0) == 124, "ivf_l2 top-1 == 124");
    sqlite3_finalize(qs);

    CHECK(sqlite3_prepare_v2(db, "SELECT id FROM corpus WHERE vec_match('ivf_dot', ?1, 1);", -1, &qs, NULL) == SQLITE_OK, "prep dot");
    sqlite3_bind_blob(qs, 1, vecs + 321 * D, D * (int)sizeof(float), SQLITE_TRANSIENT);
    CHECK(sqlite3_step(qs) == SQLITE_ROW && sqlite3_column_int64(qs, 0) == 322, "ivf_dot top-1 == 322");
    sqlite3_finalize(qs);

    free(vecs);
    sqlite3_close(db);
    g_pass++;
}

/* 5. Disk persistence & reopen (including 1536-dim SQ8 IVF!) */
static void test_ivf_persistence_reopen_and_1536d(void) {
    printf("test_ivf_persistence_reopen_and_1536d...\n");
    char path[128], shm[144];
    snprintf(path, sizeof(path), "/tmp/test_vec_ivf_disk_%d.db", (int)getpid());
    snprintf(shm, sizeof(shm), "%s-shm", path);
    unlink(path); unlink(shm);

    const int D = 1536;
    const int N = 32;
    float *vecs = (float *)malloc((size_t)(N * D) * sizeof(float));
    CHECK(vecs != NULL, "alloc 1536d");

    sqlite3 *db = NULL;
    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "open disk db");
    EXEC_OK(db, "CREATE TABLE emb (id INTEGER PRIMARY KEY, v BLOB);");
    sqlite3_stmt *ins = NULL;
    CHECK(sqlite3_prepare_v2(db, "INSERT INTO emb VALUES (?, ?);", -1, &ins, NULL) == SQLITE_OK, "prep");
    for (int i = 0; i < 24; i++) {
        make_clustered_vec(vecs + i * D, D, i % 4, i);
        sqlite3_reset(ins);
        sqlite3_bind_int64(ins, 1, i + 1);
        sqlite3_bind_blob(ins, 2, vecs + i * D, D * (int)sizeof(float), SQLITE_TRANSIENT);
        CHECK(sqlite3_step(ins) == SQLITE_DONE, "insert initial 24");
    }
    EXEC_OK(db,
        "CREATE INDEX emb_ivf ON emb USING vec_ivf(v) "
        "WITH (dims=1536, metric='cosine', quant='sq8', lists=4, nprobe=2);");
    /* Add 8 incremental rows + delete 1 packed row before closing */
    for (int i = 24; i < N; i++) {
        make_clustered_vec(vecs + i * D, D, i % 4, i);
        sqlite3_reset(ins);
        sqlite3_bind_int64(ins, 1, i + 1);
        sqlite3_bind_blob(ins, 2, vecs + i * D, D * (int)sizeof(float), SQLITE_TRANSIENT);
        CHECK(sqlite3_step(ins) == SQLITE_DONE, "insert incremental 8");
    }
    sqlite3_finalize(ins);
    EXEC_OK(db, "DELETE FROM emb WHERE id = 5;");
    sqlite3_close(db);

    /* Reopen from disk and verify both packed 0x12, incremental 0x11, and tombstone persist! */
    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "reopen disk db");
    sqlite3_stmt *st = NULL;
    CHECK(sqlite3_prepare_v2(db, "SELECT id FROM emb WHERE vec_match('emb_ivf', ?1, 1);", -1, &st, NULL) == SQLITE_OK, "prep1");
    sqlite3_bind_blob(st, 1, vecs + 28 * D, D * (int)sizeof(float), SQLITE_TRANSIENT);
    CHECK(sqlite3_step(st) == SQLITE_ROW && sqlite3_column_int64(st, 0) == 29, "reopened incremental 1536d row #29 found");
    sqlite3_finalize(st);

    CHECK(sqlite3_prepare_v2(db, "SELECT id FROM emb WHERE vec_match('emb_ivf', ?1, 32, 4);", -1, &st, NULL) == SQLITE_OK, "prep2");
    sqlite3_bind_blob(st, 1, vecs + 4 * D, D * (int)sizeof(float), SQLITE_TRANSIENT);
    int saw5 = 0, cnt = 0;
    while (sqlite3_step(st) == SQLITE_ROW) {
        if (sqlite3_column_int64(st, 0) == 5) saw5 = 1;
        cnt++;
    }
    sqlite3_finalize(st);
    CHECK(cnt == 31 && !saw5, "reopened tombstone suppresses deleted packed row #5");
    check_integrity(db);

    sqlite3_close(db);
    free(vecs);
    unlink(path); unlink(shm);
    g_pass++;
}

/* 6. Concurrent disjoint writers + live readers on trained IVF index -> 0 SSI conflicts */
typedef struct {
    const char *path;
    int tid;
    int rows;
    int conflicts;
    int errors;
} IvfWriterArg;

typedef struct {
    const char *path;
    atomic_int *stop;
    int queries;
    int errors;
} IvfReaderArg;

static void *ivf_writer_thread(void *arg) {
    IvfWriterArg *a = (IvfWriterArg *)arg;
    sqlite3 *db = NULL;
    if (sqlite3_open(a->path, &db) != SQLITE_OK) { a->errors++; return NULL; }
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, "INSERT INTO vecs VALUES (?, ?);", -1, &st, NULL) != SQLITE_OK) {
        a->errors++; sqlite3_close(db); return NULL;
    }
    float v[32];
    for (int i = 0; i < a->rows; i++) {
        int64_t id = (int64_t)a->tid * 10000 + i + 1;
        make_clustered_vec(v, 32, (int)(id % 8), (int)id);
        sqlite3_reset(st);
        sqlite3_bind_int64(st, 1, id);
        sqlite3_bind_blob(st, 2, v, (int)sizeof(v), SQLITE_TRANSIENT);
        int rc = sqlite3_step(st);
        if (rc == SQLITE_BUSY || rc == SQLITE_BUSY_SNAPSHOT) {
            a->conflicts++;
        } else if (rc != SQLITE_DONE) {
            a->errors++;
            break;
        }
    }
    sqlite3_finalize(st);
    sqlite3_close(db);
    return NULL;
}

static void *ivf_reader_thread(void *arg) {
    IvfReaderArg *a = (IvfReaderArg *)arg;
    sqlite3 *db = NULL;
    if (sqlite3_open(a->path, &db) != SQLITE_OK) { a->errors++; return NULL; }
    float q[32];
    make_clustered_vec(q, 32, 3, 3);
    while (!atomic_load_explicit(a->stop, memory_order_acquire)) {
        sqlite3_stmt *st = NULL;
        int rc = sqlite3_prepare_v2(db,
            "SELECT id, vec_distance('vecs_ivf', ?1, 5) FROM vecs WHERE vec_match('vecs_ivf', ?1, 5);",
            -1, &st, NULL);
        if (rc != SQLITE_OK) { a->errors++; break; }
        sqlite3_bind_blob(st, 1, q, (int)sizeof(q), SQLITE_TRANSIENT);
        while ((rc = sqlite3_step(st)) == SQLITE_ROW) {}
        sqlite3_finalize(st);
        if (rc != SQLITE_DONE) { a->errors++; break; }
        a->queries++;
    }
    sqlite3_close(db);
    return NULL;
}

static void test_ivf_concurrent_disjoint_writers(void) {
    printf("test_ivf_concurrent_disjoint_writers...\n");
    char path[128], shm[144];
    snprintf(path, sizeof(path), "/tmp/test_vec_ivf_conc_%d.db", (int)getpid());
    snprintf(shm, sizeof(shm), "%s-shm", path);
    unlink(path); unlink(shm);

    sqlite3 *db = NULL;
    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "open conc db");
    EXEC_OK(db, "CREATE TABLE vecs (id INTEGER PRIMARY KEY, emb BLOB);");
    /* Seed 32 rows and train 8 IVF centroids so concurrent writers hit trained 0x11+0x13 path! */
    sqlite3_stmt *ins = NULL;
    CHECK(sqlite3_prepare_v2(db, "INSERT INTO vecs VALUES (?, ?);", -1, &ins, NULL) == SQLITE_OK, "prep seed");
    float v[32];
    for (int i = 0; i < 32; i++) {
        make_clustered_vec(v, 32, i % 8, i);
        sqlite3_reset(ins);
        sqlite3_bind_int64(ins, 1, i + 1);
        sqlite3_bind_blob(ins, 2, v, (int)sizeof(v), SQLITE_TRANSIENT);
        CHECK(sqlite3_step(ins) == SQLITE_DONE, "seed");
    }
    sqlite3_finalize(ins);
    EXEC_OK(db,
        "CREATE INDEX vecs_ivf ON vecs USING vec_ivf(emb) "
        "WITH (dims=32, metric='cosine', quant='sq8', lists=8, nprobe=4);");

    atomic_int stop = 0;
    pthread_t wt[4], rt[2];
    IvfWriterArg wa[4];
    IvfReaderArg ra[2];
    for (int i = 0; i < 2; i++) {
        ra[i] = (IvfReaderArg){path, &stop, 0, 0};
        pthread_create(&rt[i], NULL, ivf_reader_thread, &ra[i]);
    }
    for (int i = 0; i < 4; i++) {
        wa[i] = (IvfWriterArg){path, i + 1, 50, 0, 0};
        pthread_create(&wt[i], NULL, ivf_writer_thread, &wa[i]);
    }
    for (int i = 0; i < 4; i++) pthread_join(wt[i], NULL);
    atomic_store_explicit(&stop, 1, memory_order_release);
    for (int i = 0; i < 2; i++) pthread_join(rt[i], NULL);

    int total_conflicts = 0, total_errors = 0;
    for (int i = 0; i < 4; i++) {
        total_conflicts += wa[i].conflicts;
        total_errors    += wa[i].errors;
    }
    for (int i = 0; i < 2; i++) total_errors += ra[i].errors;
    CHECK(total_errors == 0, "0 errors across 4 writers + 2 readers");
    CHECK(total_conflicts == 0, "trained IVF disjoint inserts must have 0 SSI conflicts");

    int64_t cnt = 0;
    CHECK(query_int64(db, "SELECT count(*) FROM vecs;", &cnt) == SQLITE_OK && cnt == 232,
          "all 32 seed + 200 concurrent rows present");
    check_integrity(db);

    sqlite3_close(db);
    unlink(path); unlink(shm);
    g_pass++;
}

/* 7. Object Storage (`mem://`) Parallel Multi-Cluster Prefetch + Zero-Copy Branching, Diff & Promote */
static void test_ivf_object_storage_prefetch_and_branching(void) {
    printf("test_ivf_object_storage_prefetch_and_branching...\n");
    const char *main_uri = "mem://ivf_br_test/app";
    const char *feat_uri = "mem://ivf_br_test/app?branch=feat";

    db_engine *eng_main = NULL;
    CHECK(db_engine_open(main_uri, 0, &eng_main) == DB_OK, "open mem:// main");
    db_worker *w = db_worker_create(0);
    db_conn *c_main = NULL;
    CHECK(db_conn_open(eng_main, w, &c_main) == DB_OK, "open main conn");

    CHECK(db_exec(c_main, "CREATE TABLE docs (id INTEGER PRIMARY KEY, emb BLOB);", NULL) == DB_OK, "create tbl");
    float vecs[120][32];
    db_stmt *ins = NULL;
    CHECK(db_prepare(c_main, "INSERT INTO docs VALUES (?, ?);", -1, &ins, NULL) == DB_OK, "prep ins");
    for (int i = 0; i < 100; i++) {
        make_clustered_vec(vecs[i], 32, i % 8, i);
        db_reset(ins);
        db_bind_int64(ins, 1, i + 1);
        db_bind_blob(ins, 2, vecs[i], 32 * (int)sizeof(float));
        CHECK(db_step_blocking(ins) == DB_DONE, "insert obj row");
    }
    db_finalize(ins);
    CHECK(db_exec(c_main,
        "CREATE INDEX docs_ivf ON docs USING vec_ivf(emb) "
        "WITH (dims=32, metric='cosine', quant='sq8', lists=8, nprobe=4);", NULL) == DB_OK, "create ivf on mem://");

    /* Query on mem:// exercises parallel 2-pass kbtree cluster prefetch + Stage-2 rowid prefetch! */
    db_stmt *st = NULL;
    CHECK(db_prepare(c_main, "SELECT id FROM docs WHERE vec_match('docs_ivf', ?1, 5);", -1, &st, NULL) == DB_OK, "prep q");
    db_bind_blob(st, 1, vecs[37], 32 * (int)sizeof(float));
    int saw38 = 0;
    while (db_step_blocking(st) == DB_ROW) {
        if (db_column_int64(st, 0) == 38) saw38 = 1;
    }
    db_finalize(st);
    CHECK(saw38, "mem:// IVF query with parallel prefetch finds row #38");

    /* Fork branch `feat` in O(1), insert distinct vector, verify isolation, diff, promote, sweep */
    CHECK(db_engine_branch_create(eng_main, "feat", DB_REF_BRANCH, "main") == DB_OK, "create feat");
    db_engine *eng_feat = NULL;
    CHECK(db_engine_open(feat_uri, 0, &eng_feat) == DB_OK, "open feat");
    db_conn *c_feat = NULL;
    CHECK(db_conn_open(eng_feat, w, &c_feat) == DB_OK, "open feat conn");

    make_clustered_vec(vecs[105], 32, 5, 9999);
    CHECK(db_prepare(c_feat, "INSERT INTO docs VALUES (106, ?1);", -1, &st, NULL) == DB_OK, "prep feat ins");
    db_bind_blob(st, 1, vecs[105], 32 * (int)sizeof(float));
    CHECK(db_step_blocking(st) == DB_DONE, "insert feat row 106");
    db_finalize(st);

    CHECK(db_prepare(c_feat, "SELECT id FROM docs WHERE vec_match('docs_ivf', ?1, 1);", -1, &st, NULL) == DB_OK, "prep feat q");
    db_bind_blob(st, 1, vecs[105], 32 * (int)sizeof(float));
    CHECK(db_step_blocking(st) == DB_ROW && db_column_int64(st, 0) == 106, "feat finds new vector #106");
    db_finalize(st);

    CHECK(db_prepare(c_main, "SELECT id FROM docs WHERE vec_match('docs_ivf', ?1, 1);", -1, &st, NULL) == DB_OK, "prep main q");
    db_bind_blob(st, 1, vecs[105], 32 * (int)sizeof(float));
    CHECK(db_step_blocking(st) == DB_ROW && db_column_int64(st, 0) != 106, "main isolated from feat vector #106");
    db_finalize(st);

    db_diff_stats dstats;
    memset(&dstats, 0, sizeof(dstats));
    CHECK(db_engine_diff(eng_main, DB_REF_BRANCH, "main", DB_REF_BRANCH, "feat", 0, NULL, NULL, &dstats) == DB_OK
          && dstats.entry_count >= 1, "diff main..feat");
    CHECK(db_engine_branch_promote(eng_main, "feat", "main", DB_PROMOTE_FAST_FORWARD) == DB_OK, "promote feat->main");

    CHECK(db_prepare(c_main, "SELECT id FROM docs WHERE vec_match('docs_ivf', ?1, 1);", -1, &st, NULL) == DB_OK, "prep post");
    db_bind_blob(st, 1, vecs[105], 32 * (int)sizeof(float));
    CHECK(db_step_blocking(st) == DB_ROW && db_column_int64(st, 0) == 106, "main sees promoted vector #106");
    db_finalize(st);

    db_sweep_stats sw;
    memset(&sw, 0, sizeof(sw));
    CHECK(db_engine_sweep_objects(eng_main, 0, &sw) == DB_OK, "sweep objects");

    db_conn_close(c_feat);
    db_conn_close(c_main);
    db_worker_destroy(w);
    db_engine_close(eng_feat);
    db_engine_close(eng_main);
    g_pass++;
}

/* 8. Logical Replication (`db_repl_*`) + Hybrid Search (FTS + IVF-SQ8 RRF) */
static void test_ivf_replication_and_hybrid_search(void) {
    printf("test_ivf_replication_and_hybrid_search...\n");
    db_engine *pub = NULL, *sub = NULL;
    CHECK(db_engine_open(":memory:", 0, &pub) == DB_OK, "open pub");
    CHECK(db_engine_open(":memory:", 0, &sub) == DB_OK, "open sub");

    db_repl_slot_info info;
    CHECK(db_repl_slot_create(pub, "s1", NULL, &info) == DB_OK, "create slot");

    db_worker *w = db_worker_create(0);
    db_conn *cp = NULL, *cs = NULL;
    CHECK(db_conn_open(pub, w, &cp) == DB_OK, "open pub conn");
    CHECK(db_conn_open(sub, w, &cs) == DB_OK, "open sub conn");

    CHECK(db_exec(cp,
        "CREATE TABLE docs (id INTEGER PRIMARY KEY, tenant INTEGER, body TEXT, emb BLOB);"
        "INSERT INTO docs VALUES "
        "  (1, 7, 'rust mvcc snapshot isolation', vec_f32('[0.98, 0.2, 0, 0]')),"
        "  (2, 7, 'rust mvcc locking guide',      vec_f32('[0, 0, 1, 0]')),"
        "  (3, 7, 'persistent immutable trees',   vec_f32('[1, 0, 0, 0]')),"
        "  (4, 9, 'rust mvcc secret tenant',      vec_f32('[1, 0, 0, 0]'));"
        "CREATE INDEX docs_fts ON docs USING fts(body);"
        "CREATE INDEX docs_ivf ON docs USING vec_ivf(emb) WITH (dims=4, metric='cosine', quant='sq8', lists=2, nprobe=2);"
        "INSERT INTO docs VALUES (5, 7, 'sourdough baking recipe', vec_f32('[0, 0, 0, 1]'));", NULL) == DB_OK,
        "pub seed hybrid IVF");

    uint64_t cursor = info.snapshot_lsn;
    for (;;) {
        db_repl_batch *batch = NULL;
        CHECK(db_repl_read(pub, cursor, NULL, &batch) == DB_OK, "repl read");
        uint64_t blen = 0;
        const uint8_t *bdata = db_repl_batch_data(batch, &blen);
        if (blen == 0) { db_repl_batch_free(batch); break; }
        uint64_t applied = 0;
        CHECK(db_repl_apply(sub, bdata, blen, NULL, &applied) == DB_OK, "repl apply");
        cursor = db_repl_batch_last_lsn(batch);
        int more = db_repl_batch_has_more(batch);
        db_repl_batch_free(batch);
        if (!more) break;
    }

    /* Run Hybrid RRF query on REPLICATED subscriber using BOTH FTS and IVF-SQ8! */
    db_stmt *st = NULL;
    CHECK(db_prepare(cs,
        "SELECT id FROM docs "
        "WHERE tenant = 7 "
        "  AND (docs_fts MATCH 'rust mvcc' OR vec_match('docs_ivf', '[1,0,0,0]', 3, 2)) "
        "ORDER BY hybrid_rrf(fts_rank('docs_fts', 'rust mvcc'), "
        "                    vec_rank('docs_ivf', '[1,0,0,0]', 3, 2), 60) DESC, id ASC;",
        -1, &st, NULL) == DB_OK, "prep sub hybrid IVF");
    int64_t ids[8];
    int n = 0;
    while (db_step_blocking(st) == DB_ROW && n < 8) ids[n++] = db_column_int64(st, 0);
    db_finalize(st);
    CHECK(n == 3 && ids[0] == 1, "replicated hybrid FTS+IVF RRF ranks dual-match doc #1 first and returns 3 tenant-7 docs");

    db_conn_close(cs);
    db_conn_close(cp);
    db_worker_destroy(w);
    db_engine_close(sub);
    db_engine_close(pub);
    g_pass++;
}

int main(void) {
    test_ivf_ddl_options_and_eqp();
    test_ivf_delta_tier_and_compact();
    test_ivf_update_delete_no_resurrection();
    test_ivf_recall_all_quant_and_metrics();
    test_ivf_persistence_reopen_and_1536d();
    test_ivf_concurrent_disjoint_writers();
    test_ivf_object_storage_prefetch_and_branching();
    test_ivf_replication_and_hybrid_search();

    printf("\nIVF Vector Index test summary: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
