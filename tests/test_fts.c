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

/* 1. DDL, options, error validation, EXPLAIN QUERY PLAN, ALTER TABLE, DROP */
static void test_ddl_and_validation(void) {
    printf("test_ddl_and_validation...\n");
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK, "open :memory:");

    EXEC_OK(db, "CREATE TABLE docs (id INTEGER PRIMARY KEY, title TEXT, body TEXT);");
    EXEC_OK(db, "INSERT INTO docs VALUES (1, 'MVCC Guide', 'Copy on write snapshots');");

    /* UNIQUE FTS rejected */
    CHECK(sqlite3_exec(db, "CREATE UNIQUE INDEX bad ON docs USING fts(title);", NULL, NULL, NULL) != SQLITE_OK,
          "UNIQUE FTS must fail");
    /* Unsupported index method rejected */
    CHECK(sqlite3_exec(db, "CREATE INDEX bad2 ON docs USING gist(title);", NULL, NULL, NULL) != SQLITE_OK,
          "unsupported method must fail");
    /* Unknown WITH option rejected */
    CHECK(sqlite3_exec(db, "CREATE INDEX bad3 ON docs USING fts(title) WITH (bogus='1');", NULL, NULL, NULL) != SQLITE_OK,
          "unknown option must fail");
    /* Invalid weights rejected */
    CHECK(sqlite3_exec(db, "CREATE INDEX bad4 ON docs USING fts(title) WITH (weights='0');", NULL, NULL, NULL) != SQLITE_OK,
          "non-positive weight must fail");

    /* Valid FTS creation + IF NOT EXISTS */
    EXEC_OK(db, "CREATE INDEX docs_fts ON docs USING fts(title, body) WITH (stemmer='porter', weights='2.5,1.0');");
    EXEC_OK(db, "CREATE INDEX IF NOT EXISTS docs_fts ON docs USING fts(title, body);");

    /* EXPLAIN QUERY PLAN uses FTS index */
    sqlite3_stmt *st = NULL;
    CHECK(sqlite3_prepare_v2(db, "EXPLAIN QUERY PLAN SELECT id FROM docs WHERE docs_fts MATCH 'mvcc';", -1, &st, NULL) == SQLITE_OK,
          "prepare EXPLAIN QUERY PLAN");
    int saw_fts_plan = 0;
    while (sqlite3_step(st) == SQLITE_ROW) {
        const char *detail = (const char *)sqlite3_column_text(st, 3);
        if (detail && strstr(detail, "USING FTS INDEX docs_fts")) saw_fts_plan = 1;
    }
    sqlite3_finalize(st);
    CHECK(saw_fts_plan, "EXPLAIN QUERY PLAN should show USING FTS INDEX docs_fts");

    /* ALTER TABLE RENAME preserves FTS index */
    EXEC_OK(db, "ALTER TABLE docs RENAME TO articles;");
    int64_t ids[4];
    CHECK(query_ids(db, "SELECT id FROM articles WHERE docs_fts MATCH 'snapshot';", ids, 4) == 1 && ids[0] == 1,
          "FTS works after ALTER TABLE RENAME");
    check_integrity(db);

    /* DROP INDEX removes it cleanly */
    EXEC_OK(db, "DROP INDEX docs_fts;");
    CHECK(sqlite3_exec(db, "SELECT id FROM articles WHERE docs_fts MATCH 'snapshot';", NULL, NULL, NULL) != SQLITE_OK,
          "querying dropped FTS index must error");
    check_integrity(db);

    sqlite3_close(db);
    g_pass++;
}

/* 2. BM25 ranking, custom k1/b, column weights, fts_rank, hybrid_rrf/linear */
static void test_bm25_ranking_and_weights(void) {
    printf("test_bm25_ranking_and_weights...\n");
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK, "open :memory:");

    EXEC_OK(db,
        "CREATE TABLE docs (id INTEGER PRIMARY KEY, title TEXT, body TEXT);"
        "INSERT INTO docs VALUES"
        "  (1, 'Storage Notes', 'mvcc enables fast snapshot isolation in modern database engines'),"
        "  (2, 'MVCC Architecture', 'mvcc snapshots allow lock free reads'),"
        "  (3, 'Long Essay', 'mvcc mvcc mvcc appears three times inside a much longer rambling document about many unrelated topics and filler words'),"
        "  (4, 'Unrelated', 'nothing to see here');"
        "CREATE INDEX docs_fts ON docs USING fts(title, body) WITH (weights='3.0,1.0');");

    /* Doc 2 has 'mvcc' in title (3x boosted) + short body -> must rank #1! */
    int64_t ids[8];
    int n = query_ids(db,
        "SELECT id FROM docs WHERE docs_fts MATCH 'mvcc' ORDER BY fts_bm25('docs_fts', 'mvcc') DESC;",
        ids, 8);
    CHECK(n == 3, "3 docs match mvcc");
    CHECK(ids[0] == 2, "title-boosted doc 2 must rank #1");

    /* Verify fts_rank returns 1, 2, 3 and hybrid_rrf combines two retrievers cleanly */
    int64_t r1 = 0;
    CHECK(query_int64(db,
        "SELECT fts_rank('docs_fts', 'mvcc') FROM docs WHERE id = 2;", &r1) == SQLITE_OK && r1 == 1,
        "doc 2 has fts_rank == 1");

    sqlite3_stmt *st = NULL;
    CHECK(sqlite3_prepare_v2(db,
        "SELECT hybrid_rrf(1, 1, 60), hybrid_rrf(1, NULL, 60), hybrid_linear(0.8, 0.2, 0.75);",
        -1, &st, NULL) == SQLITE_OK, "prepare hybrid functions");
    CHECK(sqlite3_step(st) == SQLITE_ROW, "step hybrid functions");
    double rrf_both = sqlite3_column_double(st, 0);
    double rrf_one  = sqlite3_column_double(st, 1);
    double lin      = sqlite3_column_double(st, 2);
    sqlite3_finalize(st);
    CHECK(fabs(rrf_both - (2.0 / 61.0)) < 1e-12, "hybrid_rrf(1,1,60)");
    CHECK(fabs(rrf_one  - (1.0 / 61.0)) < 1e-12, "hybrid_rrf(1,NULL,60)");
    CHECK(fabs(lin      - 0.65) < 1e-12,         "hybrid_linear(0.8,0.2,0.75)");

    /* Custom k1/b parameters */
    CHECK(sqlite3_prepare_v2(db,
        "SELECT fts_bm25('docs_fts', 'mvcc', 2.0, 0.0) FROM docs WHERE id = 2;",
        -1, &st, NULL) == SQLITE_OK, "prepare custom k1/b");
    CHECK(sqlite3_step(st) == SQLITE_ROW && sqlite3_column_double(st, 0) > 0.0, "custom k1/b > 0");
    sqlite3_finalize(st);

    sqlite3_close(db);
    g_pass++;
}

/* 3. Boolean ops, prefix, column filters, phrases, NOT MATCH, and `match` alias safety */
static void test_boolean_prefix_column_phrase(void) {
    printf("test_boolean_prefix_column_phrase...\n");
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK, "open :memory:");

    EXEC_OK(db,
        "CREATE TABLE docs (id INTEGER PRIMARY KEY, title TEXT, body TEXT);"
        "INSERT INTO docs VALUES"
        "  (1, 'Copy On Write', 'Copy on write pages power MVCC snapshots'),"
        "  (2, 'Reversed Order', 'Write on copy is NOT the exact phrase we want'),"
        "  (3, 'Branching Guide', 'Instant branching and snapshot diffs over R2'),"
        "  (4, 'Vector Search', 'Quantized IVF clusters and branching');"
        "CREATE INDEX docs_fts ON docs USING fts(title, body);");

    int64_t ids[8];
    /* Exact phrase distinguishes contiguous order ("copy on write") from scrambled ("write on copy") */
    CHECK(query_ids(db, "SELECT id FROM docs WHERE docs_fts MATCH '\"copy on write\"' ORDER BY id;", ids, 8) == 1
          && ids[0] == 1, "phrase must match doc 1 only");

    /* Column-scoped phrase */
    CHECK(query_ids(db, "SELECT id FROM docs WHERE docs_fts MATCH 'title:\"copy on write\"';", ids, 8) == 1
          && ids[0] == 1, "column-scoped phrase matches doc 1");
    CHECK(query_ids(db, "SELECT id FROM docs WHERE docs_fts MATCH 'body:\"reversed order\"';", ids, 8) == 0,
          "wrong column phrase returns 0");

    /* Boolean OR + parens + NOT + prefix */
    CHECK(query_ids(db, "SELECT id FROM docs WHERE docs_fts MATCH '(branch* OR mvcc) NOT vector' ORDER BY id;", ids, 8) == 2
          && ids[0] == 1 && ids[1] == 3, "(branch* OR mvcc) NOT vector -> {1, 3}");

    /* Lowercase 'not' is a searchable term, not operator */
    CHECK(query_ids(db, "SELECT id FROM docs WHERE docs_fts MATCH 'not';", ids, 8) == 1
          && ids[0] == 2, "lowercase 'not' matches doc 2");

    /* NOT MATCH */
    CHECK(query_ids(db, "SELECT id FROM docs WHERE docs_fts NOT MATCH 'branch*' ORDER BY id;", ids, 8) == 2
          && ids[0] == 1 && ids[1] == 2, "NOT MATCH branch* -> {1, 2}");

    /* Soft-keyword safety: `SELECT id match FROM docs` must still work as an unquoted alias! */
    int64_t alias_val = 0;
    CHECK(query_int64(db, "SELECT id match FROM docs WHERE id = 3;", &alias_val) == SQLITE_OK && alias_val == 3,
          "unquoted `match` alias must still parse");

    sqlite3_close(db);
    g_pass++;
}

/* 4. Porter stemming vs unicode61, UTF-8 tokens, highlight & snippet */
static void test_stemming_unicode_highlight_snippet(void) {
    printf("test_stemming_unicode_highlight_snippet...\n");
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK, "open :memory:");

    EXEC_OK(db,
        "CREATE TABLE docs (id INTEGER PRIMARY KEY, body TEXT);"
        "INSERT INTO docs VALUES"
        "  (1, 'Running databases with indexed snapshots at the café in 東京'),"
        "  (2, 'The quick brown fox jumps over the lazy dog while MVCC writers commit fast snapshots on R2 object storage.');"
        "CREATE INDEX idx_porter ON docs USING fts(body) WITH (stemmer='porter');"
        "CREATE INDEX idx_raw    ON docs USING fts(body) WITH (tokenizer='unicode61');");

    int64_t ids[4];
    /* Porter stems 'run' == 'running' and 'database' == 'databases' */
    CHECK(query_ids(db, "SELECT id FROM docs WHERE idx_porter MATCH 'run database index';", ids, 4) == 1
          && ids[0] == 1, "porter stems run/database/index");
    /* unicode61 does NOT stem 'running' to 'run' */
    CHECK(query_ids(db, "SELECT id FROM docs WHERE idx_raw MATCH 'run';", ids, 4) == 0,
          "unicode61 must not stem running->run");
    CHECK(query_ids(db, "SELECT id FROM docs WHERE idx_raw MATCH 'running café 東京';", ids, 4) == 1
          && ids[0] == 1, "UTF-8 multibyte tokens match");

    char buf[512];
    CHECK(query_text(db, "SELECT fts_tokens('Running Databases!', 'porter');", buf, sizeof(buf)) == SQLITE_OK
          && strcmp(buf, "run databas") == 0, "fts_tokens porter");
    CHECK(query_text(db, "SELECT fts_tokens('Running Databases!', 'none');", buf, sizeof(buf)) == SQLITE_OK
          && strcmp(buf, "running databases") == 0, "fts_tokens none");
    CHECK(query_text(db, "SELECT fts_highlight('Fast MVCC writers', 'mvcc', '<b>', '</b>');", buf, sizeof(buf)) == SQLITE_OK
          && strcmp(buf, "Fast <b>MVCC</b> writers") == 0, "fts_highlight");
    CHECK(query_text(db, "SELECT fts_snippet(body, 'mvcc r2', '[', ']', '...', 8) FROM docs WHERE id = 2;", buf, sizeof(buf)) == SQLITE_OK
          && strstr(buf, "[MVCC]") != NULL && strstr(buf, "[R2]") != NULL,
          "fts_snippet centers best window on both matches");
    CHECK(query_text(db, "SELECT fts_highlight(body, 'mvcc', '[', ']') FROM docs WHERE id = 2;", buf, sizeof(buf)) == SQLITE_OK
          && strstr(buf, "[MVCC]") != NULL,
          "fts_highlight on PK point lookup");
    CHECK(query_text(db, "SELECT fts_tokens(body, 'porter') FROM docs WHERE id = 1;", buf, sizeof(buf)) == SQLITE_OK
          && strstr(buf, "run") != NULL && strstr(buf, "databas") != NULL,
          "fts_tokens on PK point lookup");
    CHECK(query_ids(db, "SELECT id FROM docs WHERE fts_tokens(body, 'porter') LIKE '%mvcc%';", ids, 4) == 1
          && ids[0] == 2,
          "fts_tokens in WHERE scan");
    double fval = 0.0;
    CHECK(query_double(db, "SELECT hybrid_rrf(1, 2) FROM docs WHERE id = 1;", &fval) == SQLITE_OK
          && fabs(fval - (1.0 / 61.0 + 1.0 / 62.0)) < 1e-9,
          "hybrid_rrf on PK point lookup");
    CHECK(query_double(db, "SELECT hybrid_linear(0.8, 0.2, 0.25) FROM docs WHERE id = 1;", &fval) == SQLITE_OK
          && fabs(fval - 0.35) < 1e-9,
          "hybrid_linear on PK point lookup");
    char *err = NULL;
    CHECK(sqlite3_exec(db, "SELECT fts_snippet(body) FROM docs WHERE id = 2;", NULL, NULL, &err) != SQLITE_OK
          && err != NULL && strstr(err, "fts_snippet() requires") != NULL,
          "fts_snippet arg-count error propagates on PK point lookup");
    sqlite3_free(err);

    sqlite3_close(db);
    g_pass++;
}

/* 5. DML (INSERT/UPDATE/DELETE/TRUNCATE/REPLACE/UPSERT/SAVEPOINT) & WITHOUT ROWID */
static void test_dml_and_savepoints(void) {
    printf("test_dml_and_savepoints...\n");
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK, "open :memory:");

    EXEC_OK(db,
        "CREATE TABLE docs (id INTEGER PRIMARY KEY, views INTEGER, title TEXT);"
        "CREATE INDEX docs_fts ON docs USING fts(title);"
        "INSERT INTO docs VALUES (1, 0, 'alpha beta'), (2, 0, 'beta gamma');");

    int64_t ids[4];
    /* Non-indexed column update preserves FTS */
    EXEC_OK(db, "UPDATE docs SET views = 99 WHERE id = 1;");
    CHECK(query_ids(db, "SELECT id FROM docs WHERE docs_fts MATCH 'alpha';", ids, 4) == 1 && ids[0] == 1,
          "non-indexed UPDATE preserves FTS");

    /* SAVEPOINT + ROLLBACK TO undoes FTS mutations atomically */
    EXEC_OK(db, "BEGIN;");
    EXEC_OK(db, "SAVEPOINT sp1;");
    EXEC_OK(db, "UPDATE docs SET title = 'delta epsilon' WHERE id = 1;");
    CHECK(query_ids(db, "SELECT id FROM docs WHERE docs_fts MATCH 'delta';", ids, 4) == 1 && ids[0] == 1,
          "tx overlay sees delta");
    CHECK(query_ids(db, "SELECT id FROM docs WHERE docs_fts MATCH 'alpha';", ids, 4) == 0,
          "tx overlay hides alpha");
    EXEC_OK(db, "ROLLBACK TO sp1;");
    CHECK(query_ids(db, "SELECT id FROM docs WHERE docs_fts MATCH 'alpha';", ids, 4) == 1 && ids[0] == 1,
          "ROLLBACK TO restores alpha");
    CHECK(query_ids(db, "SELECT id FROM docs WHERE docs_fts MATCH 'delta';", ids, 4) == 0,
          "ROLLBACK TO removes delta");
    EXEC_OK(db, "COMMIT;");

    /* INSERT OR REPLACE + UPSERT */
    EXEC_OK(db, "INSERT OR REPLACE INTO docs VALUES (1, 5, 'replaced zeta');");
    CHECK(query_ids(db, "SELECT id FROM docs WHERE docs_fts MATCH 'alpha';", ids, 4) == 0,
          "REPLACE removed old term");
    CHECK(query_ids(db, "SELECT id FROM docs WHERE docs_fts MATCH 'zeta';", ids, 4) == 1 && ids[0] == 1,
          "REPLACE indexed new term");

    EXEC_OK(db, "INSERT INTO docs VALUES (2, 7, 'omega') ON CONFLICT(id) DO UPDATE SET title = excluded.title;");
    CHECK(query_ids(db, "SELECT id FROM docs WHERE docs_fts MATCH 'gamma';", ids, 4) == 0,
          "UPSERT removed old term");
    CHECK(query_ids(db, "SELECT id FROM docs WHERE docs_fts MATCH 'omega';", ids, 4) == 1 && ids[0] == 2,
          "UPSERT indexed new term");

    /* Full table truncate (`DELETE FROM docs`) */
    EXEC_OK(db, "DELETE FROM docs;");
    CHECK(query_ids(db, "SELECT id FROM docs WHERE docs_fts MATCH 'omega OR zeta';", ids, 4) == 0,
          "TRUNCATE empties FTS index");
    check_integrity(db);

    /* Clustered WITHOUT ROWID tables reject FTS indexes; regular TEXT PRIMARY KEY tables support FTS */
    EXEC_OK(db, "CREATE TABLE kv_wr (k TEXT PRIMARY KEY, body TEXT) WITHOUT ROWID;");
    {
        char *err = NULL;
        int rc = sqlite3_exec(db, "CREATE INDEX kv_wr_fts ON kv_wr USING fts(body);", NULL, NULL, &err);
        CHECK(rc != SQLITE_OK && err &&
              strstr(err, "FTS/vector indexes are not supported on WITHOUT ROWID tables") != NULL,
              "WITHOUT ROWID table rejects FTS index");
        sqlite3_free(err);
    }
    EXEC_OK(db,
        "CREATE TABLE kv (k TEXT PRIMARY KEY, body TEXT);"
        "CREATE INDEX kv_fts ON kv USING fts(body);"
        "INSERT INTO kv VALUES ('a', 'bedrock verified kernel'), ('b', 'other text');");
    char kbuf[64];
    CHECK(query_text(db, "SELECT k FROM kv WHERE kv_fts MATCH 'bedrock';", kbuf, sizeof(kbuf)) == SQLITE_OK
          && strcmp(kbuf, "a") == 0, "TEXT PRIMARY KEY table supports FTS");
    check_integrity(db);

    sqlite3_close(db);
    g_pass++;
}

/* 6. Larger corpus (N=500 > 256) exercising deterministic stratified avgdl sampling */
static void test_large_corpus_stratified_avgdl(void) {
    printf("test_large_corpus_stratified_avgdl...\n");
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK, "open :memory:");

    EXEC_OK(db, "CREATE TABLE docs (id INTEGER PRIMARY KEY, body TEXT);");
    EXEC_OK(db, "BEGIN;");
    sqlite3_stmt *ins = NULL;
    CHECK(sqlite3_prepare_v2(db, "INSERT INTO docs VALUES (?1, ?2);", -1, &ins, NULL) == SQLITE_OK, "prepare ins");
    for (int i = 1; i <= 500; i++) {
        char text[256];
        if (i == 333) {
            snprintf(text, sizeof(text), "rareneedle rareneedle rareneedle concise hit");
        } else if (i % 50 == 0) {
            snprintf(text, sizeof(text), "rareneedle appears once in a much longer background document number %d with extra words", i);
        } else {
            snprintf(text, sizeof(text), "ordinary document %d discussing databases storage pages and queries", i);
        }
        sqlite3_bind_int(ins, 1, i);
        sqlite3_bind_text(ins, 2, text, -1, SQLITE_TRANSIENT);
        CHECK(sqlite3_step(ins) == SQLITE_DONE, "insert 500 docs");
        sqlite3_reset(ins);
    }
    sqlite3_finalize(ins);
    EXEC_OK(db, "COMMIT;");

    /* Bulk-build FTS index via IndexBuild fast path */
    EXEC_OK(db, "CREATE INDEX docs_fts ON docs USING fts(body);");

    int64_t ids[32];
    int n = query_ids(db,
        "SELECT id FROM docs WHERE docs_fts MATCH 'rareneedle' ORDER BY fts_bm25('docs_fts', 'rareneedle') DESC;",
        ids, 32);
    CHECK(n == 11, "11 docs match rareneedle (10 multiples of 50 + doc 333)");
    CHECK(ids[0] == 333, "doc 333 (high tf, short dl) must rank #1 under stratified avgdl");
    check_integrity(db);

    sqlite3_close(db);
    g_pass++;
}

/* 7. Persistence across close + reopen */
static void test_persistence_reopen(void) {
    printf("test_persistence_reopen...\n");
    char path[128];
    snprintf(path, sizeof(path), "/tmp/test_fts_persist_%d.db", (int)getpid());
    char shm[144];
    snprintf(shm, sizeof(shm), "%s-shm", path);
    unlink(path);
    unlink(shm);

    sqlite3 *db = NULL;
    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "open disk db");
    EXEC_OK(db,
        "CREATE TABLE docs (id INTEGER PRIMARY KEY, title TEXT, body TEXT);"
        "CREATE INDEX docs_fts ON docs USING fts(title, body) WITH (stemmer='porter', weights='3.0,1.0');"
        "INSERT INTO docs VALUES (1, 'Persisted MVCC', 'durable CoW pages'), (2, 'Other', 'mvcc in body only');");
    sqlite3_close(db);

    /* Reopen fresh */
    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "reopen disk db");
    int64_t ids[4];
    int n = query_ids(db,
        "SELECT id FROM docs WHERE docs_fts MATCH 'mvcc' ORDER BY fts_bm25('docs_fts', 'mvcc') DESC;",
        ids, 4);
    CHECK(n == 2 && ids[0] == 1 && ids[1] == 2, "persisted FTS + weights survive reopen");
    check_integrity(db);
    sqlite3_close(db);

    unlink(path);
    unlink(shm);
    g_pass++;
}

/* 8. ATTACHed database FTS queries (including schema-qualified & projection) */
static void test_attach_fts(void) {
    printf("test_attach_fts...\n");
    char path[128];
    snprintf(path, sizeof(path), "/tmp/test_fts_attach_%d.db", (int)getpid());
    char shm[144];
    snprintf(shm, sizeof(shm), "%s-shm", path);
    unlink(path);
    unlink(shm);

    sqlite3 *ext = NULL;
    CHECK(sqlite3_open(path, &ext) == SQLITE_OK, "open ext db");
    EXEC_OK(ext,
        "CREATE TABLE corpus (id INTEGER PRIMARY KEY, body TEXT);"
        "CREATE INDEX corpus_fts ON corpus USING fts(body);"
        "INSERT INTO corpus VALUES (10, 'cloudflare r2 object storage'), (20, 'local nvme cache');");
    sqlite3_close(ext);

    sqlite3 *db = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK, "open main db");
    char attach_sql[256];
    snprintf(attach_sql, sizeof(attach_sql), "ATTACH '%s' AS ext;", path);
    EXEC_OK(db, attach_sql);

    sqlite3_stmt *st = NULL;
    CHECK(sqlite3_prepare_v2(db,
        "SELECT id, fts_bm25('corpus_fts', 'storage'), fts_rank('ext.corpus_fts', 'storage') "
        "FROM ext.corpus WHERE corpus_fts MATCH 'storage';",
        -1, &st, NULL) == SQLITE_OK, "prepare ATTACH FTS query");
    CHECK(sqlite3_step(st) == SQLITE_ROW, "ATTACH FTS returns hit");
    CHECK(sqlite3_column_int64(st, 0) == 10, "ATTACH FTS rowid == 10");
    CHECK(sqlite3_column_double(st, 1) > 0.0, "ATTACH fts_bm25 > 0");
    CHECK(sqlite3_column_int64(st, 2) == 1, "ATTACH schema-qualified fts_rank == 1");
    CHECK(sqlite3_step(st) == SQLITE_DONE, "only 1 row");
    sqlite3_finalize(st);

    sqlite3_close(db);
    unlink(path);
    unlink(shm);
    g_pass++;
}

/* 9. MVCC Snapshot Isolation + SSI Phantom Conflict Detection */
static void test_mvcc_snapshot_and_ssi_phantom(void) {
    printf("test_mvcc_snapshot_and_ssi_phantom...\n");
    char path[128];
    snprintf(path, sizeof(path), "/tmp/test_fts_ssi_%d.db", (int)getpid());
    char shm[144];
    snprintf(shm, sizeof(shm), "%s-shm", path);
    unlink(path);
    unlink(shm);

    sqlite3 *c1 = NULL, *c2 = NULL;
    CHECK(sqlite3_open(path, &c1) == SQLITE_OK, "open c1");
    CHECK(sqlite3_open(path, &c2) == SQLITE_OK, "open c2");
    EXEC_OK(c1,
        "CREATE TABLE docs (id INTEGER PRIMARY KEY, body TEXT);"
        "CREATE INDEX docs_fts ON docs USING fts(body);"
        "INSERT INTO docs VALUES (1, 'initial baseline');");

    /* Snapshot isolation: c1 starts READONLY before c2 inserts 'ephemeral' */
    EXEC_OK(c1, "BEGIN READONLY;");
    int64_t ids[4];
    CHECK(query_ids(c1, "SELECT id FROM docs WHERE docs_fts MATCH 'ephemeral';", ids, 4) == 0, "c1 sees 0");
    EXEC_OK(c2, "INSERT INTO docs VALUES (2, 'ephemeral commit');");
    CHECK(query_ids(c1, "SELECT id FROM docs WHERE docs_fts MATCH 'ephemeral';", ids, 4) == 0,
          "pinned snapshot still sees 0");
    EXEC_OK(c1, "COMMIT;");
    CHECK(query_ids(c1, "SELECT id FROM docs WHERE docs_fts MATCH 'ephemeral';", ids, 4) == 1 && ids[0] == 2,
          "after commit c1 sees doc 2");

    /* SSI phantom detection: c1 queries 'unicorn' (0 hits), c2 inserts 'unicorn' & commits,
     * c1 inserts an unrelated row and tries to COMMIT -> must abort with SQLITE_BUSY_SNAPSHOT! */
    EXEC_OK(c1, "BEGIN;");
    CHECK(query_ids(c1, "SELECT id FROM docs WHERE docs_fts MATCH 'unicorn';", ids, 4) == 0, "c1 sees 0 unicorns");
    EXEC_OK(c2, "INSERT INTO docs VALUES (3, 'magical unicorn appears');");
    EXEC_OK(c1, "INSERT INTO docs VALUES (4, 'unrelated write');");
    int rc = sqlite3_exec(c1, "COMMIT;", NULL, NULL, NULL);
    CHECK(rc == SQLITE_BUSY_SNAPSHOT, "SSI phantom on FTS term range must return SQLITE_BUSY_SNAPSHOT");
    EXEC_OK(c1, "ROLLBACK;");

    sqlite3_close(c1);
    sqlite3_close(c2);
    unlink(path);
    unlink(shm);
    g_pass++;
}

/* 10. Multi-threaded concurrent disjoint writers (0 SSI conflicts!) + concurrent readers */
typedef struct {
    const char *path;
    int tid;
    int count;
    int conflicts;
    int errors;
} WriterArg;

static void *fts_writer_thread(void *p) {
    WriterArg *a = (WriterArg *)p;
    sqlite3 *db = NULL;
    if (sqlite3_open(a->path, &db) != SQLITE_OK) {
        a->errors++;
        return NULL;
    }
    sqlite3_stmt *ins = NULL;
    if (sqlite3_prepare_v2(db, "INSERT INTO docs VALUES (?1, ?2);", -1, &ins, NULL) != SQLITE_OK) {
        a->errors++;
        sqlite3_close(db);
        return NULL;
    }
    for (int i = 0; i < a->count; i++) {
        int id = a->tid * 1000 + i + 1;
        char body[160];
        snprintf(body, sizeof(body),
                 "the database storage engine mvcc concurrent writer %d item %d", a->tid, i);
        sqlite3_bind_int(ins, 1, id);
        sqlite3_bind_text(ins, 2, body, -1, SQLITE_TRANSIENT);
        int rc = sqlite3_step(ins);
        if (rc == SQLITE_BUSY_SNAPSHOT) {
            a->conflicts++;
        } else if (rc != SQLITE_DONE) {
            a->errors++;
        }
        sqlite3_reset(ins);
    }
    sqlite3_finalize(ins);
    sqlite3_close(db);
    return NULL;
}

typedef struct {
    const char *path;
    atomic_int *stop;
    int queries;
    int errors;
} ReaderArg;

static void *fts_reader_thread(void *p) {
    ReaderArg *a = (ReaderArg *)p;
    sqlite3 *db = NULL;
    if (sqlite3_open(a->path, &db) != SQLITE_OK) {
        a->errors++;
        return NULL;
    }
    while (!atomic_load_explicit(a->stop, memory_order_acquire)) {
        int64_t cnt = 0;
        if (query_int64(db, "SELECT count(*) FROM docs WHERE docs_fts MATCH 'database mvcc';", &cnt) != SQLITE_OK) {
            a->errors++;
            break;
        }
        a->queries++;
    }
    sqlite3_close(db);
    return NULL;
}

static void test_concurrent_disjoint_writers(void) {
    printf("test_concurrent_disjoint_writers...\n");
    char path[128];
    snprintf(path, sizeof(path), "/tmp/test_fts_conc_%d.db", (int)getpid());
    char shm[144];
    snprintf(shm, sizeof(shm), "%s-shm", path);
    unlink(path);
    unlink(shm);

    sqlite3 *db = NULL;
    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "open conc db");
    EXEC_OK(db,
        "CREATE TABLE docs (id INTEGER PRIMARY KEY, body TEXT);"
        "CREATE INDEX docs_fts ON docs USING fts(body);");

    atomic_int stop = 0;
    pthread_t wt[4], rt[2];
    WriterArg wa[4];
    ReaderArg ra[2];
    for (int i = 0; i < 2; i++) {
        ra[i] = (ReaderArg){path, &stop, 0, 0};
        pthread_create(&rt[i], NULL, fts_reader_thread, &ra[i]);
    }
    for (int i = 0; i < 4; i++) {
        wa[i] = (WriterArg){path, i + 1, 75, 0, 0};
        pthread_create(&wt[i], NULL, fts_writer_thread, &wa[i]);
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
    CHECK(total_conflicts == 0, "disjoint FTS inserts must have 0 SSI conflicts (no global counter contention!)");

    int64_t total_hits = 0;
    CHECK(query_int64(db, "SELECT count(*) FROM docs WHERE docs_fts MATCH 'database mvcc';", &total_hits) == SQLITE_OK
          && total_hits == 300, "all 300 concurrent docs indexed & searchable");
    check_integrity(db);

    sqlite3_close(db);
    unlink(path);
    unlink(shm);
    g_pass++;
}

/* 11. Object storage (`mem://`) + Zero-Copy Branching, Diff & Promote of FTS Indexes */
static void test_object_storage_branching_and_diff(void) {
    printf("test_object_storage_branching_and_diff...\n");
    const char *main_uri = "mem://fts_br_test/app";
    const char *feat_uri = "mem://fts_br_test/app?branch=feat";

    db_engine *eng_main = NULL;
    CHECK(db_engine_open(main_uri, 0, &eng_main) == DB_OK, "open mem:// main");
    db_worker *w = db_worker_create(0);
    db_conn *c_main = NULL;
    CHECK(db_conn_open(eng_main, w, &c_main) == DB_OK, "open main conn");
    CHECK(db_exec(c_main,
        "CREATE TABLE docs (id INTEGER PRIMARY KEY, body TEXT);"
        "CREATE INDEX docs_fts ON docs USING fts(body);"
        "INSERT INTO docs VALUES (1, 'main branch baseline document');", NULL) == DB_OK,
        "seed main");

    /* Fork `feat` in O(1) */
    CHECK(db_engine_branch_create(eng_main, "feat", DB_REF_BRANCH, "main") == DB_OK, "create feat branch");

    db_engine *eng_feat = NULL;
    CHECK(db_engine_open(feat_uri, 0, &eng_feat) == DB_OK, "open feat branch");
    db_conn *c_feat = NULL;
    CHECK(db_conn_open(eng_feat, w, &c_feat) == DB_OK, "open feat conn");

    /* Mutate `feat` independently */
    CHECK(db_exec(c_feat,
        "INSERT INTO docs VALUES (2, 'experimental neural retrieval branch');", NULL) == DB_OK,
        "insert on feat");

    /* Verify isolation: `feat` finds 'neural', `main` does NOT */
    db_stmt *st = NULL;
    CHECK(db_prepare(c_feat, "SELECT count(*) FROM docs WHERE docs_fts MATCH 'neural';", -1, &st, NULL) == DB_OK, "prep feat");
    CHECK(db_step_blocking(st) == DB_ROW && db_column_int64(st, 0) == 1, "feat sees neural");
    db_finalize(st);

    CHECK(db_prepare(c_main, "SELECT count(*) FROM docs WHERE docs_fts MATCH 'neural';", -1, &st, NULL) == DB_OK, "prep main");
    CHECK(db_step_blocking(st) == DB_ROW && db_column_int64(st, 0) == 0, "main isolated from feat");
    db_finalize(st);

    /* Structural diff between main and feat */
    db_diff_stats dstats;
    memset(&dstats, 0, sizeof(dstats));
    CHECK(db_engine_diff(eng_main, DB_REF_BRANCH, "main", DB_REF_BRANCH, "feat", 0, NULL, NULL, &dstats) == DB_OK,
          "diff main..feat");
    CHECK(dstats.entry_count >= 1, "diff found changed row");

    /* Promote `feat` -> `main`, sync `main`, verify `main` now finds 'neural' */
    CHECK(db_engine_branch_promote(eng_main, "feat", "main", DB_PROMOTE_FAST_FORWARD) == DB_OK, "promote feat->main");
    int updated = 0;
    CHECK(db_engine_sync_remote(eng_main, &updated) == DB_OK, "sync main");
    CHECK(db_prepare(c_main, "SELECT id FROM docs WHERE docs_fts MATCH 'neural';", -1, &st, NULL) == DB_OK, "prep main post-promote");
    CHECK(db_step_blocking(st) == DB_ROW && db_column_int64(st, 0) == 2, "main sees promoted FTS hit");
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

/* 12. Logical Replication (`db_repl_*`) replicates FTS DDL + DML seamlessly */
static void test_logical_replication_fts(void) {
    printf("test_logical_replication_fts...\n");
    db_engine *pub = NULL, *sub = NULL;
    CHECK(db_engine_open(":memory:", 0, &pub) == DB_OK, "open pub");
    CHECK(db_engine_open(":memory:", 0, &sub) == DB_OK, "open sub");

    db_repl_slot_info info;
    CHECK(db_repl_slot_create(pub, "s1", NULL, &info) == DB_OK, "create repl slot");

    db_worker *w = db_worker_create(0);
    db_conn *cp = NULL, *cs = NULL;
    CHECK(db_conn_open(pub, w, &cp) == DB_OK, "open pub conn");
    CHECK(db_conn_open(sub, w, &cs) == DB_OK, "open sub conn");

    CHECK(db_exec(cp,
        "CREATE TABLE docs (id INTEGER PRIMARY KEY, body TEXT);"
        "CREATE INDEX docs_fts ON docs USING fts(body) WITH (stemmer='porter');"
        "INSERT INTO docs VALUES (1, 'replicated full text indexing'), (2, 'second doc');"
        "UPDATE docs SET body = 'updated replicated databases' WHERE id = 2;", NULL) == DB_OK,
        "pub DDL+DML");

    uint64_t cursor = info.snapshot_lsn;
    for (;;) {
        db_repl_batch *batch = NULL;
        CHECK(db_repl_read(pub, cursor, NULL, &batch) == DB_OK, "repl read");
        uint64_t blen = 0;
        const uint8_t *bdata = db_repl_batch_data(batch, &blen);
        if (blen == 0) {
            db_repl_batch_free(batch);
            break;
        }
        uint64_t applied = 0;
        CHECK(db_repl_apply(sub, bdata, blen, NULL, &applied) == DB_OK, "repl apply");
        cursor = db_repl_batch_last_lsn(batch);
        int more = db_repl_batch_has_more(batch);
        db_repl_batch_free(batch);
        if (!more) break;
    }

    /* Subscriber must have working FTS index with stemmed & prefix matches */
    db_stmt *st = NULL;
    CHECK(db_prepare(cs, "SELECT count(*) FROM docs WHERE docs_fts MATCH 'replicated';", -1, &st, NULL) == DB_OK, "prep sub fts");
    CHECK(db_step_blocking(st) == DB_ROW && db_column_int64(st, 0) == 2, "sub finds both replicated docs");
    db_finalize(st);

    CHECK(db_prepare(cs, "SELECT count(*) FROM docs WHERE docs_fts MATCH 'repl*';", -1, &st, NULL) == DB_OK, "prep sub pfx");
    CHECK(db_step_blocking(st) == DB_ROW && db_column_int64(st, 0) == 2, "sub prefix repl* matches both");
    db_finalize(st);

    CHECK(db_prepare(cs, "SELECT id FROM docs WHERE docs_fts MATCH 'database';", -1, &st, NULL) == DB_OK, "prep sub stem");
    CHECK(db_step_blocking(st) == DB_ROW && db_column_int64(st, 0) == 2, "sub stems databases->database on doc 2");
    db_finalize(st);

    db_conn_close(cs);
    db_conn_close(cp);
    db_worker_destroy(w);
    db_engine_close(sub);
    db_engine_close(pub);
    g_pass++;
}

int main(void) {
    test_ddl_and_validation();
    test_bm25_ranking_and_weights();
    test_boolean_prefix_column_phrase();
    test_stemming_unicode_highlight_snippet();
    test_dml_and_savepoints();
    test_large_corpus_stratified_avgdl();
    test_persistence_reopen();
    test_attach_fts();
    test_mvcc_snapshot_and_ssi_phantom();
    test_concurrent_disjoint_writers();
    test_object_storage_branching_and_diff();
    test_logical_replication_fts();

    printf("\nFTS test summary: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
