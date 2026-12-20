#include "mvcc_sqlite.h"

#include <math.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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

static int query_double(sqlite3 *db, const char *sql, double *out) {
    sqlite3_stmt *st = NULL;
    int rc = sqlite3_prepare_v2(db, sql, -1, &st, NULL);
    if (rc != SQLITE_OK) return rc;
    rc = sqlite3_step(st);
    if (rc == SQLITE_ROW) {
        *out = sqlite3_column_double(st, 0);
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

static void make_f32_vec(float *dst, int dims, int seed) {
    double ss = 0.0;
    for (int i = 0; i < dims; i++) {
        dst[i] = sinf((float)((seed + 1) * 0.37f + i * 0.19f)) +
                 0.25f * cosf((float)(seed * 1.13f - i * 0.41f));
        ss += (double)dst[i] * (double)dst[i];
    }
    float inv = (float)(1.0 / sqrt(ss > 0.0 ? ss : 1.0));
    for (int i = 0; i < dims; i++) dst[i] *= inv;
}

/* 1. Scalar codecs, quantization functions, and pairwise distances */
static void test_scalar_codecs_and_distances(void) {
    printf("test_scalar_codecs_and_distances...\n");
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK, "open memory db");

    int64_t dims = 0;
    CHECK(query_int64(db, "SELECT vec_dims(vec_f32('[1.0, 2.5, -3.25, 0.0]'));", &dims) == SQLITE_OK
          && dims == 4, "vec_dims == 4");
    CHECK(query_int64(db, "SELECT length(vec_f32('[1, 2, 3, 4]'));", &dims) == SQLITE_OK
          && dims == 16, "f32 blob length == 16");

    char jbuf[128] = {0};
    CHECK(query_text(db, "SELECT vec_to_json(vec_f32('[1.5, -0.25, 0]'));", jbuf, sizeof(jbuf)) == SQLITE_OK,
          "vec_to_json");
    CHECK(strstr(jbuf, "1.5") != NULL && strstr(jbuf, "-0.25") != NULL, "vec_to_json content");

    double val = 0.0;
    CHECK(query_double(db, "SELECT vec_norm(vec_f32('[3.0, 4.0]'));", &val) == SQLITE_OK
          && fabs(val - 5.0) < 1e-6, "vec_norm([3,4]) == 5");
    CHECK(query_double(db, "SELECT vec_norm(vec_normalize(vec_f32('[3.0, 4.0]')));", &val) == SQLITE_OK
          && fabs(val - 1.0) < 1e-6, "vec_normalize unit norm");
    CHECK(query_double(db, "SELECT vec_dot('[1, 2, 3]', '[4, 5, 6]');", &val) == SQLITE_OK
          && fabs(val - 32.0) < 1e-6, "vec_dot == 32");
    CHECK(query_double(db, "SELECT vec_distance_cosine('[1, 0, 0]', '[1, 0, 0]');", &val) == SQLITE_OK
          && fabs(val) < 1e-6, "cosine identical == 0");
    CHECK(query_double(db, "SELECT vec_distance_cosine('[1, 0, 0]', '[0, 1, 0]');", &val) == SQLITE_OK
          && fabs(val - 1.0) < 1e-6, "cosine orthogonal == 1");
    CHECK(query_double(db, "SELECT vec_distance_cosine('[1, 0, 0]', '[-1, 0, 0]');", &val) == SQLITE_OK
          && fabs(val - 2.0) < 1e-6, "cosine opposite == 2");
    CHECK(query_double(db, "SELECT vec_distance_l2('[0, 0]', '[3, 4]');", &val) == SQLITE_OK
          && fabs(val - 5.0) < 1e-6, "l2([0,0],[3,4]) == 5");
    CHECK(query_double(db, "SELECT vec_distance_dot('[1, 2]', '[3, 4]');", &val) == SQLITE_OK
          && fabs(val + 11.0) < 1e-6, "dot distance == -11");

    int64_t ham = 0;
    CHECK(query_int64(db, "SELECT vec_distance_hamming(X'FF00', X'0F01');", &ham) == SQLITE_OK
          && ham == 5, "hamming(FF00, 0F01) == 5");

    /* f16 / sq8 / bit quantization roundtrips & quantized distance functions */
    CHECK(query_double(db,
        "SELECT vec_distance_l2(vec_f32('[1.5, -0.25, 0.5, 2.0]'), "
        "                       vec_from_f16(vec_f16('[1.5, -0.25, 0.5, 2.0]')));", &val) == SQLITE_OK
          && val < 1e-5, "f16 exact roundtrip on binary fractions");
    CHECK(query_double(db,
        "SELECT vec_distance_l2(vec_f32('[1.0, -0.5, 0.25, 2.0]'), "
        "                       vec_from_sq8(vec_sq8('[1.0, -0.5, 0.25, 2.0]')));", &val) == SQLITE_OK
          && val < 0.05, "sq8 decode accuracy");
    CHECK(query_double(db,
        "SELECT vec_distance_sq8(vec_sq8('[1, 0, 0, 0]'), vec_sq8('[0, 1, 0, 0]'), 'cosine');", &val) == SQLITE_OK
          && fabs(val - 1.0) < 0.02, "vec_distance_sq8 cosine orthogonal");
    CHECK(query_double(db,
        "SELECT vec_distance_bit(vec_bit('[1, -1, 1, -1]'), vec_bit('[1, -1, 1, -1]'), 'cosine');", &val) == SQLITE_OK
          && fabs(val) < 1e-6, "vec_distance_bit self == 0");

    /* NULL propagation & error rejection */
    CHECK(query_int64(db, "SELECT vec_dims(NULL) IS NULL;", &dims) == SQLITE_OK && dims == 1, "NULL propagates");
    CHECK(sqlite3_exec(db, "SELECT vec_f32('[]');", NULL, NULL, NULL) != SQLITE_OK, "empty [] rejected");
    CHECK(sqlite3_exec(db, "SELECT vec_f32('[1, bad]');", NULL, NULL, NULL) != SQLITE_OK, "bad JSON rejected");
    CHECK(sqlite3_exec(db, "SELECT vec_distance_cosine('[1, 2]', '[1, 2, 3]');", NULL, NULL, NULL) != SQLITE_OK,
          "dim mismatch rejected");

    /* Pure vector scalar functions on zero-copy table PK point lookups & WHERE scans */
    EXEC_OK(db,
        "CREATE TABLE vdocs (id INTEGER PRIMARY KEY, emb BLOB);"
        "INSERT INTO vdocs VALUES (1, vec_f32('[3, 4]')), (2, vec_f32('[0, 1]'));");
    CHECK(query_int64(db, "SELECT vec_dims(emb) FROM vdocs WHERE id = 1;", &dims) == SQLITE_OK && dims == 2,
          "vec_dims on PK point lookup");
    CHECK(query_double(db, "SELECT vec_norm(emb) FROM vdocs WHERE id = 1;", &val) == SQLITE_OK
          && fabs(val - 5.0) < 1e-5,
          "vec_norm on PK point lookup");
    CHECK(query_text(db, "SELECT vec_to_json(emb) FROM vdocs WHERE id = 2;", jbuf, sizeof(jbuf)) == SQLITE_OK
          && strstr(jbuf, "0") != NULL && strstr(jbuf, "1") != NULL,
          "vec_to_json on PK point lookup");
    CHECK(query_double(db, "SELECT vec_distance_cosine(emb, '[1, 0]') FROM vdocs WHERE id = 2;", &val) == SQLITE_OK
          && fabs(val - 1.0) < 1e-5,
          "vec_distance_cosine(col, json) on PK point lookup");
    int64_t vids[4];
    CHECK(query_ids(db, "SELECT id FROM vdocs WHERE vec_norm(emb) > 2.0;", vids, 4) == 1 && vids[0] == 1,
          "vec_norm in WHERE scan");
    char *verr = NULL;
    CHECK(sqlite3_exec(db, "SELECT vec_dims() FROM vdocs WHERE id = 1;", NULL, NULL, &verr) != SQLITE_OK
          && verr != NULL && strstr(verr, "vec_dims() requires 1 argument") != NULL,
          "vec_dims arg-count error propagates on PK point lookup");
    sqlite3_free(verr);

    sqlite3_close(db);
    g_pass++;
}

/* 2. DDL validation, dims checks, EXPLAIN QUERY PLAN, ALTER TABLE, DROP */
static void test_ddl_and_validation(void) {
    printf("test_ddl_and_validation...\n");
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK, "open memory db");

    EXEC_OK(db, "CREATE TABLE items (id INTEGER PRIMARY KEY, label TEXT, emb BLOB);");

    /* Invalid DDL rejections */
    CHECK(sqlite3_exec(db, "CREATE UNIQUE INDEX bad1 ON items USING vec_flat(emb) WITH (dims=4);",
                       NULL, NULL, NULL) != SQLITE_OK, "UNIQUE vector index rejected");
    CHECK(sqlite3_exec(db, "CREATE INDEX bad2 ON items USING vec_flat(emb);",
                       NULL, NULL, NULL) != SQLITE_OK, "missing dims rejected");
    CHECK(sqlite3_exec(db, "CREATE INDEX bad3 ON items USING vec_flat(label, emb) WITH (dims=4);",
                       NULL, NULL, NULL) != SQLITE_OK, "multi-column vector index rejected");
    CHECK(sqlite3_exec(db, "CREATE INDEX bad4 ON items USING vec_flat(emb) WITH (dims=0);",
                       NULL, NULL, NULL) != SQLITE_OK, "dims=0 rejected");
    CHECK(sqlite3_exec(db, "CREATE INDEX bad5 ON items USING vec_flat(emb) WITH (dims=4, metric='bogus');",
                       NULL, NULL, NULL) != SQLITE_OK, "bogus metric rejected");
    CHECK(sqlite3_exec(db, "CREATE INDEX bad6 ON items USING vec_flat(emb) WITH (dims=4, quant='bogus');",
                       NULL, NULL, NULL) != SQLITE_OK, "bogus quant rejected");
    CHECK(sqlite3_exec(db, "CREATE INDEX bad7 ON items USING vec_flat(emb) WITH (dims=4, nope=1);",
                       NULL, NULL, NULL) != SQLITE_OK, "unknown option rejected");

    /* Pre-existing invalid row must fail CREATE INDEX */
    EXEC_OK(db, "INSERT INTO items VALUES (1, 'bad', vec_f32('[1, 2, 3]'));");
    CHECK(sqlite3_exec(db, "CREATE INDEX bad_pop ON items USING vec_flat(emb) WITH (dims=4);",
                       NULL, NULL, NULL) == SQLITE_CONSTRAINT, "CREATE INDEX rejects wrong-dim existing row");
    EXEC_OK(db, "DELETE FROM items;");

    /* Valid CREATE INDEX + dim enforcement on INSERT & UPDATE */
    EXEC_OK(db, "CREATE INDEX items_vec ON items USING vec_flat(emb) WITH (dims=4, metric='cosine', quant='f32');");
    EXEC_OK(db, "INSERT INTO items VALUES (1, 'a', vec_f32('[1, 0, 0, 0]')), (2, 'n', NULL);");
    CHECK(sqlite3_exec(db, "INSERT INTO items VALUES (3, 'wrong', vec_f32('[1, 2]'));",
                       NULL, NULL, NULL) == SQLITE_CONSTRAINT, "INSERT rejects wrong-dim vector");
    CHECK(sqlite3_exec(db, "UPDATE items SET emb = vec_f32('[1, 2, 3]') WHERE id = 1;",
                       NULL, NULL, NULL) == SQLITE_CONSTRAINT, "UPDATE rejects wrong-dim vector");

    /* EXPLAIN QUERY PLAN must show USING VECTOR INDEX */
    sqlite3_stmt *st = NULL;
    CHECK(sqlite3_prepare_v2(db,
          "EXPLAIN QUERY PLAN SELECT id FROM items WHERE vec_match('items_vec', '[1,0,0,0]', 5);",
          -1, &st, NULL) == SQLITE_OK, "prepare EQP");
    int saw_vec_plan = 0;
    while (sqlite3_step(st) == SQLITE_ROW) {
        const char *detail = (const char *)sqlite3_column_text(st, 3);
        if (detail && strstr(detail, "USING VECTOR INDEX items_vec")) saw_vec_plan = 1;
    }
    sqlite3_finalize(st);
    CHECK(saw_vec_plan, "EXPLAIN QUERY PLAN shows USING VECTOR INDEX items_vec");

    /* ALTER TABLE RENAME preserves vector index */
    EXEC_OK(db, "ALTER TABLE items RENAME TO assets;");
    int64_t ids[4];
    CHECK(query_ids(db, "SELECT id FROM assets WHERE vec_match('items_vec', '[1,0,0,0]', 5);", ids, 4) == 1
          && ids[0] == 1, "vector search works after ALTER TABLE RENAME");

    check_integrity(db);
    EXEC_OK(db, "DROP INDEX items_vec;");
    CHECK(sqlite3_exec(db, "SELECT id FROM assets WHERE vec_match('items_vec', '[1,0,0,0]', 5);",
                       NULL, NULL, NULL) != SQLITE_OK, "dropped vector index errors");

    sqlite3_close(db);
    g_pass++;
}

/* 3. All 4 quant modes (f32, f16, sq8, bit) x 3 metrics (cosine, l2, dot) on 64-dim vectors */
static void test_all_metrics_and_quant_modes(void) {
    printf("test_all_metrics_and_quant_modes...\n");
    const char *quants[4]  = {"f32", "f16", "sq8", "bit"};
    const char *metrics[3] = {"cosine", "l2", "dot"};
    const int D = 64;
    const int N = 60;

    sqlite3 *db = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK, "open memory db");
    EXEC_OK(db, "CREATE TABLE vecs (id INTEGER PRIMARY KEY, emb BLOB);");

    float data[60][64];
    sqlite3_stmt *ins = NULL;
    CHECK(sqlite3_prepare_v2(db, "INSERT INTO vecs VALUES (?, ?);", -1, &ins, NULL) == SQLITE_OK, "prep ins");
    for (int i = 0; i < N; i++) {
        make_f32_vec(data[i], D, i);
        sqlite3_reset(ins);
        sqlite3_bind_int64(ins, 1, i + 1);
        sqlite3_bind_blob(ins, 2, data[i], D * (int)sizeof(float), SQLITE_TRANSIENT);
        CHECK(sqlite3_step(ins) == SQLITE_DONE, "insert 64d vec");
    }
    sqlite3_finalize(ins);

    /* Query = vector #17 (exact match at id=18) */
    float *q = data[17];

    for (int m = 0; m < 3; m++) {
        /* Compute exact ground-truth top-5 via SQL brute force */
        char gt_sql[256];
        snprintf(gt_sql, sizeof(gt_sql),
                 "SELECT id FROM vecs ORDER BY vec_distance_%s(emb, ?1) ASC, id ASC LIMIT 5;",
                 metrics[m]);
        sqlite3_stmt *gt = NULL;
        CHECK(sqlite3_prepare_v2(db, gt_sql, -1, &gt, NULL) == SQLITE_OK, "prep gt");
        sqlite3_bind_blob(gt, 1, q, D * (int)sizeof(float), SQLITE_TRANSIENT);
        int64_t gt_ids[5] = {0};
        int gt_n = 0;
        while (sqlite3_step(gt) == SQLITE_ROW && gt_n < 5) gt_ids[gt_n++] = sqlite3_column_int64(gt, 0);
        sqlite3_finalize(gt);
        CHECK(gt_n == 5 && gt_ids[0] == 18, "ground truth #1 is id=18");

        for (int qm = 0; qm < 4; qm++) {
            char ddl[256];
            snprintf(ddl, sizeof(ddl),
                     "CREATE INDEX v_%s_%s ON vecs USING vec_flat(emb) "
                     "WITH (dims=%d, metric='%s', quant='%s');",
                     metrics[m], quants[qm], D, metrics[m], quants[qm]);
            EXEC_OK(db, ddl);

            /* Verify indexed search + ORDER BY vec_distance (2-arg & 3-arg) + vec_rank */
            char qsql[512];
            snprintf(qsql, sizeof(qsql),
                     "SELECT id, vec_rank('v_%s_%s', ?1, 5), vec_distance('v_%s_%s', ?1, 5), "
                     "       vec_distance('v_%s_%s', ?1) "
                     "FROM vecs WHERE vec_match('v_%s_%s', ?1, 5) "
                     "ORDER BY vec_distance('v_%s_%s', ?1, 5) ASC, id ASC;",
                     metrics[m], quants[qm], metrics[m], quants[qm],
                     metrics[m], quants[qm], metrics[m], quants[qm],
                     metrics[m], quants[qm]);
            sqlite3_stmt *qs = NULL;
            CHECK(sqlite3_prepare_v2(db, qsql, -1, &qs, NULL) == SQLITE_OK, "prep vec query");
            sqlite3_bind_blob(qs, 1, q, D * (int)sizeof(float), SQLITE_TRANSIENT);
            int64_t got_ids[5] = {0};
            int got_n = 0;
            while (sqlite3_step(qs) == SQLITE_ROW && got_n < 5) {
                got_ids[got_n] = sqlite3_column_int64(qs, 0);
                int64_t rnk = sqlite3_column_int64(qs, 1);
                double d3 = sqlite3_column_double(qs, 2);
                double d2 = sqlite3_column_double(qs, 3);
                CHECK(rnk == got_n + 1, "vec_rank matches 1-based ordinal");
                CHECK(fabs(d3 - d2) < 1e-9, "2-arg vec_distance matches cached 3-arg distance");
                got_n++;
            }
            sqlite3_finalize(qs);
            CHECK(got_n == 5, "top-5 returned");
            CHECK(got_ids[0] == 18, "top-1 is exact self-match across all quant modes & metrics");
            /* f32, f16, sq8 (with 2-stage exact rerank!) should match exact top-5 100%! */
            if (qm < 3) {
                for (int k = 0; k < 5; k++) {
                    CHECK(got_ids[k] == gt_ids[k], "exact top-5 recall for f32/f16/sq8+rerank");
                }
            }
        }
    }

    check_integrity(db);
    sqlite3_close(db);
    g_pass++;
}

/* 4. DML, SAVEPOINT/ROLLBACK, TRUNCATE, UPSERT, and delete-only transaction scan */
static void test_dml_savepoint_and_delete_only_tx(void) {
    printf("test_dml_savepoint_and_delete_only_tx...\n");
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK, "open memory db");
    EXEC_OK(db,
        "CREATE TABLE docs (id INTEGER PRIMARY KEY, emb BLOB);"
        "CREATE INDEX docs_vec ON docs USING vec_flat(emb) WITH (dims=4, metric='cosine', quant='sq8');"
        "INSERT INTO docs VALUES "
        "  (1, vec_f32('[1, 0, 0, 0]')),"
        "  (2, vec_f32('[0.9, 0.1, 0, 0]')),"
        "  (3, '[0, 1, 0, 0]'),"          /* JSON text vector auto-indexed! */
        "  (4, NULL);");

    int64_t ids[8];
    CHECK(query_ids(db, "SELECT id FROM docs WHERE vec_match('docs_vec', '[1,0,0,0]', 2) ORDER BY vec_distance('docs_vec', '[1,0,0,0]', 2);", ids, 8) == 2
          && ids[0] == 1 && ids[1] == 2, "initial top-2 is 1, 2");

    /* Delete-only transaction: MUST preserve `val` on non-deleted entries while hiding deleted row 1! */
    EXEC_OK(db, "BEGIN;");
    EXEC_OK(db, "DELETE FROM docs WHERE id = 1;");
    CHECK(query_ids(db, "SELECT id FROM docs WHERE vec_match('docs_vec', '[1,0,0,0]', 2) ORDER BY vec_distance('docs_vec', '[1,0,0,0]', 2);", ids, 8) == 2
          && ids[0] == 2 && ids[1] == 3, "delete-only tx hides row 1 and preserves vals for rows 2, 3");
    EXEC_OK(db, "ROLLBACK;");

    /* Row 1 back after rollback */
    CHECK(query_ids(db, "SELECT id FROM docs WHERE vec_match('docs_vec', '[1,0,0,0]', 1);", ids, 8) == 1
          && ids[0] == 1, "rollback restores deleted vector");

    /* SAVEPOINT + UPDATE + ROLLBACK TO */
    EXEC_OK(db, "BEGIN;");
    EXEC_OK(db, "SAVEPOINT sp1;");
    EXEC_OK(db, "UPDATE docs SET emb = vec_f32('[0, 0, 0, 1]') WHERE id = 1;");
    CHECK(query_ids(db, "SELECT id FROM docs WHERE vec_match('docs_vec', '[0,0,0,1]', 1);", ids, 8) == 1
          && ids[0] == 1, "updated vector visible inside savepoint");
    EXEC_OK(db, "ROLLBACK TO sp1;");
    CHECK(query_ids(db, "SELECT id FROM docs WHERE vec_match('docs_vec', '[1,0,0,0]', 1);", ids, 8) == 1
          && ids[0] == 1, "rollback to savepoint restores old vector");
    EXEC_OK(db, "RELEASE sp1;");
    /* UPSERT updating vector */
    EXEC_OK(db, "INSERT INTO docs VALUES (3, vec_f32('[0.99, 0.01, 0, 0]')) "
                "ON CONFLICT(id) DO UPDATE SET emb = excluded.emb;");
    EXEC_OK(db, "COMMIT;");

    CHECK(query_ids(db, "SELECT id FROM docs WHERE vec_match('docs_vec', '[1,0,0,0]', 2) ORDER BY vec_distance('docs_vec', '[1,0,0,0]', 2);", ids, 8) == 2
          && ids[0] == 1 && ids[1] == 3, "UPSERT updated vector indexed");

    /* TRUNCATE (`DELETE FROM docs`) clears vector index */
    EXEC_OK(db, "DELETE FROM docs;");
    CHECK(query_ids(db, "SELECT id FROM docs WHERE vec_match('docs_vec', '[1,0,0,0]', 5);", ids, 8) == 0,
          "DELETE FROM clears vector index");

    check_integrity(db);
    sqlite3_close(db);
    g_pass++;
}

/* 5. High-dimensional 1536-dim f32 vectors (> 4064B single page -> Format-5 overflow chains!) */
static void test_large_vector_overflow_pages(void) {
    printf("test_large_vector_overflow_pages...\n");
    char path[128], shm[144];
    snprintf(path, sizeof(path), "/tmp/test_vec_1536_%d.db", (int)getpid());
    snprintf(shm, sizeof(shm), "%s-shm", path);
    unlink(path); unlink(shm);

    const int D = 1536; /* 6144 bytes per f32 vector! */
    float *vecs = (float *)malloc((size_t)(12 * D) * sizeof(float));
    CHECK(vecs != NULL, "alloc 1536d vectors");

    sqlite3 *db = NULL;
    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "open disk db");
    EXEC_OK(db,
        "CREATE TABLE embeddings (id INTEGER PRIMARY KEY, v BLOB);"
        "CREATE INDEX emb_vec ON embeddings USING vec_flat(v) WITH (dims=1536, metric='cosine', quant='f32');");

    sqlite3_stmt *ins = NULL;
    CHECK(sqlite3_prepare_v2(db, "INSERT INTO embeddings VALUES (?, ?);", -1, &ins, NULL) == SQLITE_OK, "prep");
    for (int i = 0; i < 12; i++) {
        make_f32_vec(vecs + i * D, D, i + 100);
        sqlite3_reset(ins);
        sqlite3_bind_int64(ins, 1, i + 1);
        sqlite3_bind_blob(ins, 2, vecs + i * D, D * (int)sizeof(float), SQLITE_TRANSIENT);
        CHECK(sqlite3_step(ins) == SQLITE_DONE, "insert 1536d f32");
    }
    sqlite3_finalize(ins);
    sqlite3_close(db);

    /* Reopen from disk and search 1536-dim overflow-paged vector index */
    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "reopen disk db");
    sqlite3_stmt *st = NULL;
    CHECK(sqlite3_prepare_v2(db,
        "SELECT id, vec_distance('emb_vec', ?1, 3) FROM embeddings "
        "WHERE vec_match('emb_vec', ?1, 3) ORDER BY vec_distance('emb_vec', ?1, 3) ASC;",
        -1, &st, NULL) == SQLITE_OK, "prep 1536d query");
    sqlite3_bind_blob(st, 1, vecs + 7 * D, D * (int)sizeof(float), SQLITE_TRANSIENT);
    CHECK(sqlite3_step(st) == SQLITE_ROW, "got hit");
    CHECK(sqlite3_column_int64(st, 0) == 8 && fabs(sqlite3_column_double(st, 1)) < 1e-5,
          "reopened 1536d overflow-chained f32 index finds exact match #8");
    sqlite3_finalize(st);
    check_integrity(db);

    sqlite3_close(db);
    free(vecs);
    unlink(path); unlink(shm);
    g_pass++;
}

/* 6. Disk persistence + ATTACHed database vector search */
static void test_persistence_reopen_and_attach(void) {
    printf("test_persistence_reopen_and_attach...\n");
    char p1[128], s1[144], p2[128], s2[144];
    snprintf(p1, sizeof(p1), "/tmp/test_vec_p1_%d.db", (int)getpid());
    snprintf(s1, sizeof(s1), "%s-shm", p1);
    snprintf(p2, sizeof(p2), "/tmp/test_vec_p2_%d.db", (int)getpid());
    snprintf(s2, sizeof(s2), "%s-shm", p2);
    unlink(p1); unlink(s1); unlink(p2); unlink(s2);

    sqlite3 *db = NULL;
    CHECK(sqlite3_open(p2, &db) == SQLITE_OK, "open aux db");
    EXEC_OK(db,
        "CREATE TABLE kb (id INTEGER PRIMARY KEY, emb BLOB);"
        "CREATE INDEX kb_vec ON kb USING vec_flat(emb) WITH (dims=4, metric='l2', quant='bit');"
        "INSERT INTO kb VALUES "
        "  (10, vec_f32('[1, 1, 1, 1]')),"
        "  (20, vec_f32('[-1, -1, -1, -1]')),"
        "  (30, vec_f32('[1, -1, 1, -1]'));");
    sqlite3_close(db);

    CHECK(sqlite3_open(p1, &db) == SQLITE_OK, "open main db");
    char attach_sql[256];
    snprintf(attach_sql, sizeof(attach_sql), "ATTACH DATABASE '%s' AS aux;", p2);
    EXEC_OK(db, attach_sql);

    int64_t ids[4];
    CHECK(query_ids(db,
        "SELECT id FROM aux.kb WHERE vec_match('aux.kb_vec', '[1, -1, 1, -1]', 1);", ids, 4) == 1
        && ids[0] == 30, "ATTACH schema-qualified vector search finds id=30");
    double dist = -1.0;
    CHECK(query_double(db,
        "SELECT vec_distance('aux.kb_vec', '[1, -1, 1, -1]', 1) FROM aux.kb "
        "WHERE vec_match('aux.kb_vec', '[1, -1, 1, -1]', 1);", &dist) == SQLITE_OK
        && fabs(dist) < 1e-6, "ATTACH reranked L2 distance == 0");

    sqlite3_close(db);
    unlink(p1); unlink(s1); unlink(p2); unlink(s2);
    g_pass++;
}

/* 7. MVCC Snapshot Isolation for Vector Index */
static void test_mvcc_snapshot_isolation(void) {
    printf("test_mvcc_snapshot_isolation...\n");
    char path[128], shm[144];
    snprintf(path, sizeof(path), "/tmp/test_vec_mvcc_%d.db", (int)getpid());
    snprintf(shm, sizeof(shm), "%s-shm", path);
    unlink(path); unlink(shm);

    sqlite3 *c1 = NULL, *c2 = NULL;
    CHECK(sqlite3_open(path, &c1) == SQLITE_OK, "open c1");
    CHECK(sqlite3_open(path, &c2) == SQLITE_OK, "open c2");
    EXEC_OK(c1,
        "CREATE TABLE docs (id INTEGER PRIMARY KEY, emb BLOB);"
        "CREATE INDEX docs_vec ON docs USING vec_flat(emb) WITH (dims=4, metric='cosine', quant='sq8');"
        "INSERT INTO docs VALUES (1, vec_f32('[1, 0, 0, 0]'));");

    /* Start snapshot reader on c1 */
    EXEC_OK(c1, "BEGIN;");
    int64_t ids[4];
    CHECK(query_ids(c1, "SELECT id FROM docs WHERE vec_match('docs_vec', '[0,1,0,0]', 5);", ids, 4) == 1
          && ids[0] == 1, "c1 snapshot before c2 write");

    /* c2 inserts exact match for [0,1,0,0] and commits */
    EXEC_OK(c2, "INSERT INTO docs VALUES (2, vec_f32('[0, 1, 0, 0]'));");

    /* c1 still sees old snapshot (only id=1)! */
    CHECK(query_ids(c1, "SELECT id FROM docs WHERE vec_match('docs_vec', '[0,1,0,0]', 5);", ids, 4) == 1
          && ids[0] == 1, "c1 snapshot isolated from committed c2 vector insert");
    EXEC_OK(c1, "COMMIT;");

    /* After new transaction, c1 sees id=2 as top-1 */
    CHECK(query_ids(c1,
        "SELECT id FROM docs WHERE vec_match('docs_vec', '[0,1,0,0]', 1);", ids, 4) == 1
        && ids[0] == 2, "c1 sees new vector after snapshot ends");

    sqlite3_close(c2);
    sqlite3_close(c1);
    unlink(path); unlink(shm);
    g_pass++;
}

/* 8. Concurrent disjoint vector writers + readers -> 0 SSI conflicts */
typedef struct {
    const char *path;
    int tid;
    int rows;
    int conflicts;
    int errors;
} VecWriterArg;

typedef struct {
    const char *path;
    atomic_int *stop;
    int queries;
    int errors;
} VecReaderArg;

static void *vec_writer_thread(void *arg) {
    VecWriterArg *a = (VecWriterArg *)arg;
    sqlite3 *db = NULL;
    if (sqlite3_open(a->path, &db) != SQLITE_OK) { a->errors++; return NULL; }
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, "INSERT INTO vecs VALUES (?, ?);", -1, &st, NULL) != SQLITE_OK) {
        a->errors++; sqlite3_close(db); return NULL;
    }
    float v[32];
    for (int i = 0; i < a->rows; i++) {
        int64_t id = (int64_t)a->tid * 10000 + i + 1;
        make_f32_vec(v, 32, (int)id);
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

static void *vec_reader_thread(void *arg) {
    VecReaderArg *a = (VecReaderArg *)arg;
    sqlite3 *db = NULL;
    if (sqlite3_open(a->path, &db) != SQLITE_OK) { a->errors++; return NULL; }
    float q[32];
    make_f32_vec(q, 32, 10001);
    while (!atomic_load_explicit(a->stop, memory_order_acquire)) {
        sqlite3_stmt *st = NULL;
        int rc = sqlite3_prepare_v2(db,
            "SELECT id, vec_distance('vecs_idx', ?1, 5) FROM vecs WHERE vec_match('vecs_idx', ?1, 5);",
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

static void test_concurrent_disjoint_writers(void) {
    printf("test_concurrent_disjoint_writers...\n");
    char path[128], shm[144];
    snprintf(path, sizeof(path), "/tmp/test_vec_conc_%d.db", (int)getpid());
    snprintf(shm, sizeof(shm), "%s-shm", path);
    unlink(path); unlink(shm);

    sqlite3 *db = NULL;
    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "open conc db");
    EXEC_OK(db,
        "CREATE TABLE vecs (id INTEGER PRIMARY KEY, emb BLOB);"
        "CREATE INDEX vecs_idx ON vecs USING vec_flat(emb) WITH (dims=32, metric='cosine', quant='sq8');");

    atomic_int stop = 0;
    pthread_t wt[4], rt[2];
    VecWriterArg wa[4];
    VecReaderArg ra[2];
    for (int i = 0; i < 2; i++) {
        ra[i] = (VecReaderArg){path, &stop, 0, 0};
        pthread_create(&rt[i], NULL, vec_reader_thread, &ra[i]);
    }
    for (int i = 0; i < 4; i++) {
        wa[i] = (VecWriterArg){path, i + 1, 60, 0, 0};
        pthread_create(&wt[i], NULL, vec_writer_thread, &wa[i]);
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
    CHECK(total_conflicts == 0, "disjoint vector inserts must have 0 SSI conflicts");

    int64_t cnt = 0;
    CHECK(query_int64(db, "SELECT count(*) FROM vecs;", &cnt) == SQLITE_OK && cnt == 240,
          "all 240 concurrent vectors inserted");
    float q[32];
    make_f32_vec(q, 32, 30015);
    sqlite3_stmt *st = NULL;
    CHECK(sqlite3_prepare_v2(db, "SELECT id FROM vecs WHERE vec_match('vecs_idx', ?1, 1);", -1, &st, NULL) == SQLITE_OK, "prep");
    sqlite3_bind_blob(st, 1, q, (int)sizeof(q), SQLITE_TRANSIENT);
    CHECK(sqlite3_step(st) == SQLITE_ROW && sqlite3_column_int64(st, 0) == 30015, "top-1 matches id=30015");
    sqlite3_finalize(st);
    check_integrity(db);

    sqlite3_close(db);
    unlink(path); unlink(shm);
    g_pass++;
}

/* 9. Object Storage (`mem://`) Zero-Copy Branching, Diff, Promote & Sweep */
static void test_object_storage_branching_and_diff(void) {
    printf("test_object_storage_branching_and_diff...\n");
    const char *main_uri = "mem://vec_br_test/app";
    const char *feat_uri = "mem://vec_br_test/app?branch=feat";

    db_engine *eng_main = NULL;
    CHECK(db_engine_open(main_uri, 0, &eng_main) == DB_OK, "open mem:// main");
    db_worker *w = db_worker_create(0);
    db_conn *c_main = NULL;
    CHECK(db_conn_open(eng_main, w, &c_main) == DB_OK, "open main conn");
    CHECK(db_exec(c_main,
        "CREATE TABLE docs (id INTEGER PRIMARY KEY, emb BLOB);"
        "CREATE INDEX docs_vec ON docs USING vec_flat(emb) WITH (dims=4, metric='cosine', quant='sq8');"
        "INSERT INTO docs VALUES (1, vec_f32('[1, 0, 0, 0]'));", NULL) == DB_OK, "seed main");

    CHECK(db_engine_branch_create(eng_main, "feat", DB_REF_BRANCH, "main") == DB_OK, "create feat branch");

    db_engine *eng_feat = NULL;
    CHECK(db_engine_open(feat_uri, 0, &eng_feat) == DB_OK, "open feat");
    db_conn *c_feat = NULL;
    CHECK(db_conn_open(eng_feat, w, &c_feat) == DB_OK, "open feat conn");
    CHECK(db_exec(c_feat, "INSERT INTO docs VALUES (2, vec_f32('[0, 1, 0, 0]'));", NULL) == DB_OK, "insert feat");

    /* Isolation check */
    db_stmt *st = NULL;
    CHECK(db_prepare(c_feat, "SELECT id FROM docs WHERE vec_match('docs_vec', '[0,1,0,0]', 1);", -1, &st, NULL) == DB_OK, "prep feat");
    CHECK(db_step_blocking(st) == DB_ROW && db_column_int64(st, 0) == 2, "feat finds vector #2");
    db_finalize(st);

    CHECK(db_prepare(c_main, "SELECT id FROM docs WHERE vec_match('docs_vec', '[0,1,0,0]', 1);", -1, &st, NULL) == DB_OK, "prep main");
    CHECK(db_step_blocking(st) == DB_ROW && db_column_int64(st, 0) == 1, "main still only sees vector #1");
    db_finalize(st);

    /* Diff + Promote + Sweep */
    db_diff_stats dstats;
    memset(&dstats, 0, sizeof(dstats));
    CHECK(db_engine_diff(eng_main, DB_REF_BRANCH, "main", DB_REF_BRANCH, "feat", 0, NULL, NULL, &dstats) == DB_OK
          && dstats.entry_count >= 1, "diff main..feat");
    CHECK(db_engine_branch_promote(eng_main, "feat", "main", DB_PROMOTE_FAST_FORWARD) == DB_OK, "promote feat->main");
    int updated = 0;
    CHECK(db_engine_sync_remote(eng_main, &updated) == DB_OK, "sync main");

    CHECK(db_prepare(c_main, "SELECT id FROM docs WHERE vec_match('docs_vec', '[0,1,0,0]', 1);", -1, &st, NULL) == DB_OK, "prep post-promote");
    CHECK(db_step_blocking(st) == DB_ROW && db_column_int64(st, 0) == 2, "main sees promoted vector #2");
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

/* 10. Logical Replication (`db_repl_*`) of vector DDL + DML */
static void test_logical_replication_vec(void) {
    printf("test_logical_replication_vec...\n");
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
        "CREATE TABLE docs (id INTEGER PRIMARY KEY, emb BLOB);"
        "CREATE INDEX docs_vec ON docs USING vec_flat(emb) WITH (dims=4, metric='cosine', quant='sq8');"
        "INSERT INTO docs VALUES (1, vec_f32('[1, 0, 0, 0]')), (2, vec_f32('[0, 1, 0, 0]'));"
        "UPDATE docs SET emb = vec_f32('[0, 0, 1, 0]') WHERE id = 2;", NULL) == DB_OK, "pub DML");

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

    db_stmt *st = NULL;
    CHECK(db_prepare(cs, "SELECT id FROM docs WHERE vec_match('docs_vec', '[0,0,1,0]', 1);", -1, &st, NULL) == DB_OK, "prep sub");
    CHECK(db_step_blocking(st) == DB_ROW && db_column_int64(st, 0) == 2, "subscriber finds updated vector #2");
    db_finalize(st);

    db_conn_close(cs);
    db_conn_close(cp);
    db_worker_destroy(w);
    db_engine_close(sub);
    db_engine_close(pub);
    g_pass++;
}

/* 11. End-to-End Hybrid Search: FTS (BM25) + Vector (SQ8+Rerank) + Relational Filter + RRF & Linear */
static void test_hybrid_search_rrf_and_or_union(void) {
    printf("test_hybrid_search_rrf_and_or_union...\n");
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK, "open memory db");
    EXEC_OK(db,
        "CREATE TABLE docs (id INTEGER PRIMARY KEY, tenant INTEGER, title TEXT, body TEXT, emb BLOB);"
        "CREATE INDEX docs_fts ON docs USING fts(title, body) WITH (stemmer='porter', weights='2.0,1.0');"
        "CREATE INDEX docs_vec ON docs USING vec_flat(emb) WITH (dims=4, metric='cosine', quant='sq8');"
        "INSERT INTO docs VALUES "
        /* Doc 1: Strong BM25 match AND strong vector match (tenant 42) -> MUST rank #1 in RRF! */
        "  (1, 42, 'Rust MVCC Storage', 'lock free copy on write snapshots', vec_f32('[0.98, 0.2, 0, 0]')),"
        /* Doc 2: Strong BM25 match ONLY (vector orthogonal) (tenant 42) */
        "  (2, 42, 'Rust MVCC Guide', 'detailed rust mvcc locking tutorial', vec_f32('[0, 0, 1, 0]')),"
        /* Doc 3: Strong vector match ONLY (no matching keywords!) (tenant 42) */
        "  (3, 42, 'Persistent Trees', 'immutable versioned btrees in memory', vec_f32('[1.0, 0, 0, 0]')),"
        /* Doc 4: Matches BOTH, but wrong tenant (tenant 99) -> MUST be filtered out! */
        "  (4, 99, 'Rust MVCC Secret', 'rust mvcc snapshots', vec_f32('[1.0, 0, 0, 0]')),"
        /* Doc 5: Irrelevant noise (tenant 42) */
        "  (5, 42, 'Sourdough Bread', 'flour water salt fermentation', vec_f32('[0, 0, 0, 1]'));");

    /* Verify EXPLAIN QUERY PLAN uses HYBRID INDEX (docs_fts OR docs_vec) */
    sqlite3_stmt *eqp = NULL;
    CHECK(sqlite3_prepare_v2(db,
        "EXPLAIN QUERY PLAN "
        "SELECT id FROM docs "
        "WHERE tenant = 42 AND (docs_fts MATCH 'rust mvcc' OR vec_match('docs_vec', '[1,0,0,0]', 3));",
        -1, &eqp, NULL) == SQLITE_OK, "prep hybrid EQP");
    int saw_hybrid = 0;
    while (sqlite3_step(eqp) == SQLITE_ROW) {
        const char *d = (const char *)sqlite3_column_text(eqp, 3);
        if (d && strstr(d, "USING HYBRID INDEX (docs_fts OR docs_vec)")) saw_hybrid = 1;
    }
    sqlite3_finalize(eqp);
    CHECK(saw_hybrid, "EXPLAIN QUERY PLAN uses HYBRID INDEX (docs_fts OR docs_vec)");

    /* Run Hybrid RRF query */
    int64_t ids[8];
    int n = query_ids(db,
        "SELECT id FROM docs "
        "WHERE tenant = 42 "
        "  AND (docs_fts MATCH 'rust mvcc' OR vec_match('docs_vec', '[1,0,0,0]', 3)) "
        "ORDER BY hybrid_rrf(fts_rank('docs_fts', 'rust mvcc'), "
        "                    vec_rank('docs_vec', '[1,0,0,0]', 3), 60) DESC, id ASC;",
        ids, 8);
    CHECK(n == 3, "hybrid OR-union + tenant filter returns exactly 3 docs (1, 2, 3)");
    CHECK(ids[0] == 1, "dual-modality doc #1 wins RRF over single-modality docs #2 and #3");
    CHECK((ids[1] == 2 && ids[2] == 3) || (ids[1] == 3 && ids[2] == 2),
          "both FTS-only doc #2 and Vector-only doc #3 are retrieved");

    /* Verify hybrid_linear fusion combining BM25 and cosine similarity (1 - vec_distance) */
    double top_lin = 0.0;
    CHECK(query_double(db,
        "SELECT hybrid_linear(fts_bm25('docs_fts', 'rust mvcc'), "
        "                     1.0 - vec_distance('docs_vec', '[1,0,0,0]'), 0.5) AS sc "
        "FROM docs "
        "WHERE tenant = 42 AND (docs_fts MATCH 'rust mvcc' OR vec_match('docs_vec', '[1,0,0,0]', 3)) "
        "ORDER BY sc DESC LIMIT 1;", &top_lin) == SQLITE_OK && top_lin > 0.5,
        "hybrid_linear fusion computes positive combined score");

    check_integrity(db);
    sqlite3_close(db);
    g_pass++;
}

int main(void) {
    test_scalar_codecs_and_distances();
    test_ddl_and_validation();
    test_all_metrics_and_quant_modes();
    test_dml_savepoint_and_delete_only_tx();
    test_large_vector_overflow_pages();
    test_persistence_reopen_and_attach();
    test_mvcc_snapshot_isolation();
    test_concurrent_disjoint_writers();
    test_object_storage_branching_and_diff();
    test_logical_replication_vec();
    test_hybrid_search_rrf_and_or_union();

    printf("\nVector & Hybrid Search test summary: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
