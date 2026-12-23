/*
 * tests/test_production.c — Comprehensive Production Acceptance Test Suite
 *
 * Covers all 8 production-readiness pillars:
 *   Suite 1: Custom Scalar & Aggregate UDFs (nArg=1/2/-1, user_data, xDestroy, agg_context, auxdata, errors)
 *   Suite 2: Extended Result Codes (CONSTRAINT_*, BUSY_SNAPSHOT, TOOBIG, RANGE) & sqlite3_errstr / error_offset
 *   Suite 3: Statement & Column Introspection, Origin Metadata, expanded_sql, mprintf/snprintf, DB helpers
 *   Suite 4: sqlite3_busy_timeout, sqlite3_busy_handler, and Live Multi-Threaded sqlite3_interrupt
 *   Suite 5: Online MVCC Snapshot Backup (sqlite3_backup_init/step/finish/remaining/pagecount) + cold reopen
 *   Suite 6: Bounded-RAM Streaming Cursor sqlite3_step (50k rows O(1) RAM, DESC, WHERE, early-finalize, MVCC)
 *   Suite 7: Durability Fault-Injection (mvcc_io_inject_fail_after on COMMIT & VACUUM) + file shrink + EXTRA sync
 *   Suite 8: End-to-End Real-App ORM Workflow (Tx DDL, FK cascades, CHECK, UPSERT, RETURNING, Windows, Triggers,
 *            TEMP, ATTACH/DETACH, JSON1 ->/->>, Date/Time, printf)
 */

#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <limits.h>
#include <stdbool.h>
#include <string.h>
#include <math.h>
#include <pthread.h>
#include <stdatomic.h>
#include <unistd.h>
#include <time.h>
#include <sys/stat.h>
#include <fcntl.h>

#include "mvcc_sqlite.h"

/* Bedrock durability fault-injection hook linked in libsqlite_mvcc.a */
extern void mvcc_io_inject_fail_after(int64_t n);

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "  [FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
        g_fail++; \
        return 0; \
    } \
} while (0)

static void sleep_ms(int ms) {
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (long)(ms % 1000) * 1000000L;
    nanosleep(&ts, NULL);
}

static void unlink_db_files(const char *path) {
    if (!path) return;
    unlink(path);
    char side[512];
    snprintf(side, sizeof(side), "%s.shm", path);
    unlink(side);
    snprintf(side, sizeof(side), "%s-shm", path);
    unlink(side);
    snprintf(side, sizeof(side), "%s-wal", path);
    unlink(side);
}

static long long file_size_bytes(const char *path) {
    struct stat st;
    if (stat(path, &st) != 0) return -1;
    return (long long)st.st_size;
}

static int query_i64(sqlite3 *db, const char *sql, int64_t *out) {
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
    return rc;
}

static int query_text(sqlite3 *db, const char *sql, char *buf, size_t cap) {
    buf[0] = '\0';
    sqlite3_stmt *st = NULL;
    int rc = sqlite3_prepare_v2(db, sql, -1, &st, NULL);
    if (rc != SQLITE_OK) return rc;
    rc = sqlite3_step(st);
    if (rc == SQLITE_ROW) {
        const unsigned char *t = sqlite3_column_text(st, 0);
        if (t) snprintf(buf, cap, "%s", (const char *)t);
        sqlite3_finalize(st);
        return SQLITE_OK;
    }
    sqlite3_finalize(st);
    return rc;
}

/* =========================================================================
 * Suite 1: Custom Scalar & Aggregate UDFs
 * ========================================================================= */

typedef struct {
    int64_t bias;
    int *destroy_counter;
} UdfBias;

static void udf_bias_destroy(void *p) {
    UdfBias *b = (UdfBias *)p;
    if (b) {
        if (b->destroy_counter) (*b->destroy_counter)++;
        free(b);
    }
}

static void udf_double_it(sqlite3_context *ctx, int argc, sqlite3_value **argv) {
    (void)argc;
    if (sqlite3_value_type(argv[0]) == SQLITE_NULL) {
        sqlite3_result_null(ctx);
        return;
    }
    if (sqlite3_value_numeric_type(argv[0]) == SQLITE_INTEGER) {
        sqlite3_result_int64(ctx, sqlite3_value_int64(argv[0]) * 2);
    } else {
        sqlite3_result_double(ctx, sqlite3_value_double(argv[0]) * 2.0);
    }
}

static void udf_add_biased(sqlite3_context *ctx, int argc, sqlite3_value **argv) {
    (void)argc;
    UdfBias *b = (UdfBias *)sqlite3_user_data(ctx);
    int64_t x = sqlite3_value_int64(argv[0]);
    int64_t y = sqlite3_value_int64(argv[1]);
    sqlite3_result_int64(ctx, x + y + (b ? b->bias : 0));
}

static void udf_join_dash(sqlite3_context *ctx, int argc, sqlite3_value **argv) {
    char buf[512];
    size_t pos = 0;
    buf[0] = '\0';
    for (int i = 0; i < argc; i++) {
        if (i > 0 && pos + 1 < sizeof(buf)) buf[pos++] = '-';
        if (sqlite3_value_type(argv[i]) == SQLITE_NULL) {
            int n = snprintf(buf + pos, sizeof(buf) - pos, "NULL");
            if (n > 0) pos += (size_t)n;
        } else {
            const unsigned char *t = sqlite3_value_text(argv[i]);
            int nb = sqlite3_value_bytes(argv[i]);
            if (t && nb > 0) {
                size_t copy = (size_t)nb < sizeof(buf) - 1 - pos ? (size_t)nb : sizeof(buf) - 1 - pos;
                memcpy(buf + pos, t, copy);
                pos += copy;
            }
        }
    }
    buf[pos] = '\0';
    sqlite3_result_text(ctx, buf, (int)pos, SQLITE_TRANSIENT);
}

static void udf_fail_err(sqlite3_context *ctx, int argc, sqlite3_value **argv) {
    (void)argc;
    const unsigned char *msg = sqlite3_value_text(argv[0]);
    sqlite3_result_error(ctx, msg ? (const char *)msg : "boom", -1);
    sqlite3_result_error_code(ctx, SQLITE_CONSTRAINT_FUNCTION);
}

static void udf_override_abs(sqlite3_context *ctx, int argc, sqlite3_value **argv) {
    (void)argc; (void)argv;
    sqlite3_result_int(ctx, 999);
}

static void udf_aux_free(void *p) { free(p); }

static void udf_check_helpers(sqlite3_context *ctx, int argc, sqlite3_value **argv) {
    (void)argc;
    sqlite3 *db = sqlite3_context_db_handle(ctx);
    if (!db) { sqlite3_result_error(ctx, "missing db handle", -1); return; }
    int *aux = (int *)malloc(sizeof(int));
    *aux = 77;
    sqlite3_set_auxdata(ctx, 0, aux, udf_aux_free);
    int *got = (int *)sqlite3_get_auxdata(ctx, 0);
    if (!got || *got != 77) { sqlite3_result_error(ctx, "auxdata mismatch", -1); return; }
    sqlite3_value *dup = sqlite3_value_dup(argv[0]);
    sqlite3_result_value(ctx, dup);
    sqlite3_value_free(dup);
}

typedef struct {
    int64_t prod;
    int count;
} ProdAcc;

static void agg_product_step(sqlite3_context *ctx, int argc, sqlite3_value **argv) {
    (void)argc;
    if (sqlite3_value_type(argv[0]) == SQLITE_NULL) return;
    ProdAcc *acc = (ProdAcc *)sqlite3_aggregate_context(ctx, (int)sizeof(ProdAcc));
    if (!acc) return;
    if (acc->count == 0) acc->prod = 1;
    acc->prod *= sqlite3_value_int64(argv[0]);
    acc->count++;
}

static void agg_product_final(sqlite3_context *ctx) {
    ProdAcc *acc = (ProdAcc *)sqlite3_aggregate_context(ctx, 0);
    if (!acc || acc->count == 0) {
        sqlite3_result_null(ctx);
    } else {
        sqlite3_result_int64(ctx, acc->prod);
    }
}

typedef struct {
    int64_t total;
    int count;
} GeoSumAcc;

static void agg_geo_sum_step(sqlite3_context *ctx, int argc, sqlite3_value **argv) {
    (void)argc;
    if (sqlite3_value_type(argv[0]) == SQLITE_NULL || sqlite3_value_type(argv[1]) == SQLITE_NULL) return;
    GeoSumAcc *acc = (GeoSumAcc *)sqlite3_aggregate_context(ctx, (int)sizeof(GeoSumAcc));
    if (!acc) return;
    acc->total += sqlite3_value_int64(argv[0]) * sqlite3_value_int64(argv[1]);
    acc->count++;
}

static void agg_geo_sum_final(sqlite3_context *ctx) {
    GeoSumAcc *acc = (GeoSumAcc *)sqlite3_aggregate_context(ctx, 0);
    if (!acc || acc->count == 0) sqlite3_result_int64(ctx, 0);
    else sqlite3_result_int64(ctx, acc->total);
}

static int suite_1_udfs(void) {
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK, "open :memory:");
    int destroy_count = 0;

    /* Register scalar UDFs: nArg=1, nArg=2 (with user_data + xDestroy), nArg=-1 variadic */
    CHECK(sqlite3_create_function(db, "double_it", 1, SQLITE_UTF8 | SQLITE_DETERMINISTIC,
                                  NULL, udf_double_it, NULL, NULL) == SQLITE_OK, "reg double_it");

    UdfBias *b1 = (UdfBias *)malloc(sizeof(UdfBias));
    b1->bias = 100; b1->destroy_counter = &destroy_count;
    CHECK(sqlite3_create_function_v2(db, "add_biased", 2, SQLITE_UTF8,
                                     b1, udf_add_biased, NULL, NULL, udf_bias_destroy) == SQLITE_OK, "reg add_biased");

    int64_t v = 0;
    CHECK(query_i64(db, "SELECT double_it(21);", &v) == SQLITE_OK && v == 42, "double_it(21)==42");
    CHECK(query_i64(db, "SELECT double_it('15');", &v) == SQLITE_OK && v == 30, "double_it('15')==30 (numeric_type)");
    CHECK(query_i64(db, "SELECT add_biased(5, 7);", &v) == SQLITE_OK && v == 112, "add_biased(5,7)==112");

    /* Overwrite add_biased -> must invoke old xDestroy cleanly! */
    UdfBias *b2 = (UdfBias *)malloc(sizeof(UdfBias));
    b2->bias = 1000; b2->destroy_counter = &destroy_count;
    CHECK(sqlite3_create_function_v2(db, "add_biased", 2, SQLITE_UTF8,
                                     b2, udf_add_biased, NULL, NULL, udf_bias_destroy) == SQLITE_OK, "overwrite add_biased");
    CHECK(destroy_count == 1, "xDestroy called on UDF overwrite");
    CHECK(query_i64(db, "SELECT add_biased(5, 7);", &v) == SQLITE_OK && v == 1012, "add_biased overwritten==1012");

    /* Variadic nArg=-1 */
    CHECK(sqlite3_create_function(db, "join_dash", -1, SQLITE_UTF8,
                                  NULL, udf_join_dash, NULL, NULL) == SQLITE_OK, "reg join_dash");
    char sbuf[128];
    CHECK(query_text(db, "SELECT join_dash('a', 42, NULL, 'z');", sbuf, sizeof(sbuf)) == SQLITE_OK &&
          strcmp(sbuf, "a-42-NULL-z") == 0, "variadic join_dash");

    /* Helper APIs: db_handle, auxdata, value_dup, result_value */
    CHECK(sqlite3_create_function(db, "echo_helper", 1, SQLITE_UTF8,
                                  NULL, udf_check_helpers, NULL, NULL) == SQLITE_OK, "reg echo_helper");
    CHECK(query_text(db, "SELECT echo_helper('bedrock');", sbuf, sizeof(sbuf)) == SQLITE_OK &&
          strcmp(sbuf, "bedrock") == 0, "echo_helper round-trip");

    /* Built-in override + unregister */
    CHECK(sqlite3_create_function(db, "abs", 1, SQLITE_UTF8, NULL, udf_override_abs, NULL, NULL) == SQLITE_OK, "override abs");
    CHECK(query_i64(db, "SELECT abs(-7);", &v) == SQLITE_OK && v == 999, "abs overridden to 999");
    CHECK(sqlite3_create_function(db, "abs", 1, SQLITE_UTF8, NULL, NULL, NULL, NULL) == SQLITE_OK, "unregister abs");
    CHECK(query_i64(db, "SELECT abs(-7);", &v) == SQLITE_OK && v == 7, "abs restored to 7");

    /* UDF custom error & error_code */
    CHECK(sqlite3_create_function(db, "fail_udf", 1, SQLITE_UTF8, NULL, udf_fail_err, NULL, NULL) == SQLITE_OK, "reg fail_udf");
    sqlite3_extended_result_codes(db, 1);
    int frc = sqlite3_exec(db, "SELECT fail_udf('bad input');", NULL, NULL, NULL);
    CHECK(frc == SQLITE_CONSTRAINT_FUNCTION, "UDF result_error_code propagated");
    CHECK(strstr(sqlite3_errmsg(db), "bad input") != NULL, "UDF result_error message propagated");
    sqlite3_extended_result_codes(db, 0);

    /* Custom Aggregate UDFs: PRODUCT(x) & GEO_SUM(a, b) across GROUP BY + HAVING + DISTINCT + empty */
    CHECK(sqlite3_create_function(db, "product", 1, SQLITE_UTF8,
                                  NULL, NULL, agg_product_step, agg_product_final) == SQLITE_OK, "reg product agg");
    CHECK(sqlite3_create_function(db, "geo_sum", 2, SQLITE_UTF8,
                                  NULL, NULL, agg_geo_sum_step, agg_geo_sum_final) == SQLITE_OK, "reg geo_sum agg");

    CHECK(sqlite3_exec(db,
        "CREATE TABLE nums (grp TEXT, x INT, w INT);"
        "CREATE TABLE empty_nums (x INT);"
        "INSERT INTO nums VALUES ('a',2,10),('a',3,20),('a',4,30),('a',NULL,99),('b',5,2),('b',5,3),('c',1,7);",
        NULL, NULL, NULL) == SQLITE_OK, "populate agg tables");

    sqlite3_stmt *st = NULL;
    CHECK(sqlite3_prepare_v2(db,
        "SELECT grp, product(x), product(DISTINCT x), geo_sum(x, w) "
        "FROM nums GROUP BY grp HAVING product(x) >= 20 ORDER BY grp;",
        -1, &st, NULL) == SQLITE_OK, "prep agg query");
    CHECK(sqlite3_step(st) == SQLITE_ROW, "agg row 0");
    CHECK(strcmp((const char *)sqlite3_column_text(st, 0), "a") == 0, "grp a");
    CHECK(sqlite3_column_int64(st, 1) == 24, "product(a)==24");
    CHECK(sqlite3_column_int64(st, 2) == 24, "product(DISTINCT a)==24");
    CHECK(sqlite3_column_int64(st, 3) == 200, "geo_sum(a)==2*10+3*20+4*30=200");

    CHECK(sqlite3_step(st) == SQLITE_ROW, "agg row 1");
    CHECK(strcmp((const char *)sqlite3_column_text(st, 0), "b") == 0, "grp b");
    CHECK(sqlite3_column_int64(st, 1) == 25, "product(b)==25");
    CHECK(sqlite3_column_int64(st, 2) == 5, "product(DISTINCT b)==5");
    CHECK(sqlite3_column_int64(st, 3) == 25, "geo_sum(b)==5*2+5*3=25");
    CHECK(sqlite3_step(st) == SQLITE_DONE, "agg done (c filtered by HAVING)");
    sqlite3_finalize(st);

    /* Empty table ungrouped custom aggregate -> NULL (xStep never called!) */
    CHECK(sqlite3_prepare_v2(db, "SELECT product(x) FROM empty_nums;", -1, &st, NULL) == SQLITE_OK, "prep empty agg");
    CHECK(sqlite3_step(st) == SQLITE_ROW && sqlite3_column_type(st, 0) == SQLITE_NULL, "empty product==NULL");
    sqlite3_finalize(st);

    sqlite3_close(db);
    CHECK(destroy_count == 2, "xDestroy called on sqlite3_close (0 leaks)");
    printf("  [PASS] Suite 1: Custom Scalar & Aggregate UDFs (nArg=1/2/-1, xDestroy, agg_context, GROUP BY/HAVING)\n");
    return 1;
}

/* =========================================================================
 * Suite 2: Extended Result Codes, sqlite3_errstr & sqlite3_error_offset
 * ========================================================================= */

static int suite_2_extended_errors(void) {
    char path[256];
    snprintf(path, sizeof(path), "/tmp/mvcc_prod_s2_%d.db", (int)getpid());
    unlink_db_files(path);

    sqlite3 *db1 = NULL, *db2 = NULL;
    CHECK(sqlite3_open(path, &db1) == SQLITE_OK, "open db1");
    CHECK(sqlite3_open(path, &db2) == SQLITE_OK, "open db2");

    CHECK(sqlite3_exec(db1,
        "PRAGMA foreign_keys = ON;"
        "CREATE TABLE parents (pid INTEGER PRIMARY KEY);"
        "CREATE TABLE items ("
        "  id INTEGER PRIMARY KEY,"
        "  code TEXT UNIQUE NOT NULL,"
        "  qty INT CHECK (qty > 0),"
        "  pid INT REFERENCES parents(pid)"
        ");"
        "CREATE TABLE comp_pk (a INT, b INT, PRIMARY KEY (a, b));"
        "CREATE TRIGGER trg_block BEFORE INSERT ON items WHEN NEW.code = 'FORBID' "
        "  BEGIN SELECT RAISE(ABORT, 'forbidden code'); END;"
        "INSERT INTO parents VALUES (1);"
        "INSERT INTO items VALUES (1, 'A1', 10, 1);"
        "INSERT INTO comp_pk VALUES (1, 1);",
        NULL, NULL, NULL) == SQLITE_OK, "setup s2 schema");

    /* Default (extended_result_codes OFF): primary code returned, extended_errcode has full code */
    int rc = sqlite3_exec(db1, "INSERT INTO items VALUES (2, NULL, 5, 1);", NULL, NULL, NULL);
    CHECK(rc == SQLITE_CONSTRAINT, "primary NOT NULL code");
    CHECK(sqlite3_errcode(db1) == SQLITE_CONSTRAINT, "errcode primary when ext off");
    CHECK(sqlite3_extended_errcode(db1) == SQLITE_CONSTRAINT_NOTNULL, "extended_errcode == CONSTRAINT_NOTNULL");

    /* Enable extended result codes */
    CHECK(sqlite3_extended_result_codes(db1, 1) == SQLITE_OK, "enable extended_result_codes");

    rc = sqlite3_exec(db1, "INSERT INTO items VALUES (2, NULL, 5, 1);", NULL, NULL, NULL);
    CHECK(rc == SQLITE_CONSTRAINT_NOTNULL && sqlite3_errcode(db1) == SQLITE_CONSTRAINT_NOTNULL, "CONSTRAINT_NOTNULL");

    rc = sqlite3_exec(db1, "INSERT INTO items VALUES (1, 'B1', 5, 1);", NULL, NULL, NULL);
    CHECK(rc == SQLITE_CONSTRAINT_PRIMARYKEY, "CONSTRAINT_PRIMARYKEY (IPK)");

    rc = sqlite3_exec(db1, "INSERT INTO comp_pk VALUES (1, 1);", NULL, NULL, NULL);
    CHECK(rc == SQLITE_CONSTRAINT_PRIMARYKEY, "CONSTRAINT_PRIMARYKEY (composite)");

    rc = sqlite3_exec(db1, "INSERT INTO items VALUES (2, 'A1', 5, 1);", NULL, NULL, NULL);
    CHECK(rc == SQLITE_CONSTRAINT_UNIQUE, "CONSTRAINT_UNIQUE");

    rc = sqlite3_exec(db1, "INSERT INTO items VALUES (2, 'C1', -5, 1);", NULL, NULL, NULL);
    CHECK(rc == SQLITE_CONSTRAINT_CHECK, "CONSTRAINT_CHECK");

    rc = sqlite3_exec(db1, "INSERT INTO items VALUES (2, 'D1', 5, 999);", NULL, NULL, NULL);
    CHECK(rc == SQLITE_CONSTRAINT_FOREIGNKEY, "CONSTRAINT_FOREIGNKEY");

    rc = sqlite3_exec(db1, "INSERT INTO items VALUES (2, 'FORBID', 5, 1);", NULL, NULL, NULL);
    CHECK(rc == SQLITE_CONSTRAINT_TRIGGER, "CONSTRAINT_TRIGGER");

    /* SQLITE_TOOBIG & SQLITE_RANGE */
    sqlite3_stmt *st = NULL;
    CHECK(sqlite3_prepare_v2(db1, "SELECT ?1;", -1, &st, NULL) == SQLITE_OK, "prep param");
    CHECK(sqlite3_bind_zeroblob64(st, 1, 200000000ULL) == SQLITE_TOOBIG, "zeroblob64 > max -> SQLITE_TOOBIG");
    CHECK(sqlite3_bind_int(st, 99, 1) == SQLITE_RANGE, "out-of-range bind -> SQLITE_RANGE");
    sqlite3_finalize(st);

    /* SQLITE_BUSY_SNAPSHOT via write-skew SSI */
    CHECK(sqlite3_exec(db1, "CREATE TABLE kv (k INTEGER PRIMARY KEY, v INT); INSERT INTO kv VALUES (1, 10), (2, 20);", NULL, NULL, NULL) == SQLITE_OK, "kv");
    CHECK(sqlite3_exec(db1, "BEGIN;", NULL, NULL, NULL) == SQLITE_OK, "db1 begin");
    CHECK(sqlite3_exec(db2, "BEGIN;", NULL, NULL, NULL) == SQLITE_OK, "db2 begin");
    int64_t tmp = 0;
    CHECK(query_i64(db1, "SELECT v FROM kv WHERE k = 1;", &tmp) == SQLITE_OK, "db1 read 1");
    CHECK(query_i64(db2, "SELECT v FROM kv WHERE k = 2;", &tmp) == SQLITE_OK, "db2 read 2");
    CHECK(sqlite3_exec(db1, "UPDATE kv SET v = 11 WHERE k = 2;", NULL, NULL, NULL) == SQLITE_OK, "db1 upd 2");
    CHECK(sqlite3_exec(db2, "UPDATE kv SET v = 22 WHERE k = 1;", NULL, NULL, NULL) == SQLITE_OK, "db2 upd 1");
    CHECK(sqlite3_exec(db1, "COMMIT;", NULL, NULL, NULL) == SQLITE_OK, "db1 commit");
    rc = sqlite3_exec(db2, "COMMIT;", NULL, NULL, NULL);
    CHECK(rc == SQLITE_BUSY_SNAPSHOT && sqlite3_extended_errcode(db2) == SQLITE_BUSY_SNAPSHOT, "BUSY_SNAPSHOT");
    CHECK(sqlite3_exec(db2, "ROLLBACK;", NULL, NULL, NULL) == SQLITE_OK, "db2 rollback");

    /* Syntax error offset + sqlite3_errstr */
    CHECK(sqlite3_prepare_v2(db1, "SELECT 1 FROMM t;", -1, &st, NULL) == SQLITE_ERROR, "syntax error");
    CHECK(sqlite3_error_offset(db1) >= 9, "error_offset points near FROMM");
    CHECK(strstr(sqlite3_errstr(SQLITE_CONSTRAINT_NOTNULL), "NOT NULL") != NULL, "errstr NOTNULL");
    CHECK(strstr(sqlite3_errstr(SQLITE_BUSY_SNAPSHOT), "snapshot") != NULL, "errstr BUSY_SNAPSHOT");
    CHECK(strstr(sqlite3_errstr(SQLITE_TOOBIG), "too big") != NULL, "errstr TOOBIG");
    CHECK(strstr(sqlite3_errstr(SQLITE_INTERRUPT), "interrupted") != NULL, "errstr INTERRUPT");

    sqlite3_close(db1);
    sqlite3_close(db2);
    unlink_db_files(path);
    printf("  [PASS] Suite 2: Extended Result Codes (NOTNULL/PK/UNIQUE/CHECK/FK/TRIGGER/BUSY_SNAPSHOT/TOOBIG/RANGE)\n");
    return 1;
}

/* =========================================================================
 * Suite 3: Statement & Column Introspection, Origin Metadata, mprintf & Helpers
 * ========================================================================= */

/* 64 serial types of two bytes each force a multi-byte header length.
 * Exercise disjoint slices and a single large slice, then discard all binds
 * before committing to check the transaction owns the encoded bytes. */
static int test_wide_records(void) {
    sqlite3 *db = NULL;
    sqlite3_stmt *st = NULL;
    char create[512] = "CREATE TABLE wide(";
    char insert[512] = "INSERT INTO wide VALUES(";
    for (int i = 0; i < 64; i++) {
        snprintf(create + strlen(create), sizeof(create) - strlen(create), "c%d%c", i, i < 63 ? ',' : ')');
        strcat(insert, i < 63 ? "?," : "?)");
    }
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK, "open wide record test");
    CHECK(sqlite3_exec(db, create, NULL, NULL, NULL) == SQLITE_OK, "create wide table");
    CHECK(sqlite3_exec(db, "BEGIN", NULL, NULL, NULL) == SQLITE_OK, "begin wide records");
    CHECK(sqlite3_prepare_v2(db, insert, -1, &st, NULL) == SQLITE_OK, "prepare wide insert");
    char src[1200];
    for (int i = 0; i < 64; i++) {
        memset(src, 'a' + i % 26, 58);
        src[29] = '\0';
        int rc = (i & 1) ? sqlite3_bind_text(st, i+1, src, 58, SQLITE_TRANSIENT)
                         : sqlite3_bind_blob(st, i+1, src, 58, SQLITE_TRANSIENT);
        CHECK(rc == SQLITE_OK, "bind wide column");
    }
    CHECK(sqlite3_step(st) == SQLITE_DONE, "insert wide row");
    sqlite3_reset(st);
    sqlite3_clear_bindings(st);
    memset(src, 's', sizeof(src) - 1);
    src[sizeof(src) - 1] = '\0';
    CHECK(sqlite3_bind_text(st, 64, src, -1, SQLITE_STATIC) == SQLITE_OK, "bind large single text");
    CHECK(sqlite3_step(st) == SQLITE_DONE, "insert sparse row");
    sqlite3_finalize(st);
    memset(src, 0, sizeof(src));
    CHECK(sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) == SQLITE_OK, "commit after finalize");
    CHECK(sqlite3_prepare_v2(db, "SELECT * FROM wide ORDER BY rowid", -1, &st, NULL) == SQLITE_OK, "prepare wide read");
    CHECK(sqlite3_step(st) == SQLITE_ROW, "read wide row");
    for (int i = 0; i < 64; i++) {
        memset(src, 'a' + i % 26, 58);
        src[29] = '\0';
        CHECK(sqlite3_column_type(st, i) == ((i & 1) ? SQLITE_TEXT : SQLITE_BLOB), "wide column type");
        CHECK(sqlite3_column_bytes(st, i) == 58 &&
              memcmp(sqlite3_column_blob(st, i), src, 58) == 0, "wide column payload");
    }
    memset(src, 's', sizeof(src) - 1);
    CHECK(sqlite3_step(st) == SQLITE_ROW && sqlite3_column_type(st, 0) == SQLITE_NULL &&
          sqlite3_column_bytes(st, 63) == (int)sizeof(src) - 1 &&
          memcmp(sqlite3_column_text(st, 63), src, sizeof(src)) == 0, "large single text");
    sqlite3_finalize(st);
    sqlite3_close(db);
    return 1;
}

static int test_real_writes(void) {
    sqlite3 *db = NULL;
    sqlite3_stmt *st = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK, "open real table");
    CHECK(sqlite3_exec(db, "CREATE TABLE r(a REAL NOT NULL, b REAL); BEGIN", NULL, NULL, NULL)
          == SQLITE_OK, "create real table");
    CHECK(sqlite3_prepare_v2(db, "INSERT INTO r(b,a) VALUES(?1,?2)", -1, &st, NULL)
          == SQLITE_OK, "prepare real insert");
    CHECK(sqlite3_bind_text(st, 1, "1.25", -1, SQLITE_STATIC) == SQLITE_OK &&
          sqlite3_bind_int64(st, 2, INT64_MIN) == SQLITE_OK &&
          sqlite3_step(st) == SQLITE_DONE && sqlite3_changes(db) == 1 &&
          sqlite3_last_insert_rowid(db) == 1, "affinity and generated key");
    sqlite3_reset(st);
    CHECK(sqlite3_bind_double(st, 2, -3.125) == SQLITE_OK && sqlite3_step(st) == SQLITE_DONE,
          "reuse real insert");
    sqlite3_reset(st);
    CHECK(sqlite3_bind_null(st, 2) == SQLITE_OK && (sqlite3_step(st) & 255) == SQLITE_CONSTRAINT &&
          sqlite3_last_insert_rowid(db) == 2, "real not null failure");
    sqlite3_reset(st);
    CHECK(sqlite3_bind_blob(st, 1, "x", 1, SQLITE_STATIC) == SQLITE_OK &&
          sqlite3_bind_text(st, 2, "foo", -1, SQLITE_STATIC) == SQLITE_OK &&
          sqlite3_step(st) == SQLITE_DONE && sqlite3_last_insert_rowid(db) == 3,
          "mixed storage classes fall back");
    sqlite3_finalize(st);
    CHECK(sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) == SQLITE_OK, "commit real inserts");
    CHECK(sqlite3_prepare_v2(db, "SELECT a,b FROM r ORDER BY rowid", -1, &st, NULL)
          == SQLITE_OK, "read real records");
    CHECK(sqlite3_step(st) == SQLITE_ROW && sqlite3_column_type(st, 0) == SQLITE_FLOAT &&
          sqlite3_column_double(st, 0) == (double)INT64_MIN && sqlite3_column_double(st, 1) == 1.25,
          "real numeric affinity");
    CHECK(sqlite3_step(st) == SQLITE_ROW && sqlite3_column_double(st, 0) == -3.125 &&
          sqlite3_column_double(st, 1) == 1.25, "real bindings retained");
    CHECK(sqlite3_step(st) == SQLITE_ROW && sqlite3_column_type(st, 0) == SQLITE_TEXT &&
          sqlite3_column_type(st, 1) == SQLITE_BLOB && sqlite3_step(st) == SQLITE_DONE,
          "real mixed storage class round trip");
    sqlite3_finalize(st);
    sqlite3_close(db);
    return 1;
}

static int test_format_and_bindings(void) {
    char buf[384];
    char expected[384];
    snprintf(expected, sizeof(expected), "%% %d %u %i %s", INT_MIN, UINT_MAX, 0, "end");
    sqlite3_snprintf(sizeof(buf), buf, "%% %d %u %i %s", INT_MIN, UINT_MAX, 0, "end");
    CHECK(strcmp(buf, expected) == 0, "bounded formatting at integer limits");
    for (int64_t base = 1; base <= 1000000000; base *= 10) {
        for (int delta = -1; delta <= 1; delta++) {
            int v = (int)(base + delta);
            snprintf(expected, sizeof(expected), "%d/%u", -v, (unsigned)v);
            sqlite3_snprintf(sizeof(buf), buf, "%d/%u", -v, (unsigned)v);
            CHECK(strcmp(buf, expected) == 0, "decimal digit transitions");
        }
    }
    strcpy(buf, "abcdef");
    sqlite3_snprintf(4, buf, "%s%d", buf + 4, 31);
    CHECK(memcmp(buf, "ef3\0ef", 6) == 0, "overlap and truncation");
    sqlite3_snprintf(1, buf, "%s", "abc");
    CHECK(buf[0] == '\0' && buf[1] == 'f', "one-byte buffer");
    sqlite3_snprintf(sizeof(buf), buf, "%d %s %z %Q %03d", 3, "x", sqlite3_mprintf("y"), "a'b", 7);
    CHECK(strcmp(buf, "3 x y 'a''b' 007") == 0, "fallback preserves arguments and ownership");
    memset(expected, 'x', 300);
    expected[300] = '\0';
    sqlite3_snprintf(sizeof(buf), buf, "%s", expected);
    CHECK(strcmp(buf, expected) == 0, "long format fallback");

    sqlite3 *db = NULL;
    sqlite3_stmt *st = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK, "open bindings test");
    CHECK(sqlite3_prepare_v2(db, "SELECT ?1,?2,?3", -1, &st, NULL) == SQLITE_OK, "prepare bindings");
    const char slice[] = {'a', '\0', 'b'};
    char text[] = "live";
    CHECK(sqlite3_bind_text(st, 1, "static", -1, SQLITE_STATIC) == SQLITE_OK, "static binding");
    CHECK(sqlite3_bind_text(st, 2, slice, sizeof(slice), SQLITE_STATIC) == SQLITE_OK, "static slice");
    CHECK(sqlite3_bind_text(st, 3, text, -1, SQLITE_TRANSIENT) == SQLITE_OK, "transient binding");
    text[0] = '!';
    for (int pass = 0; pass < 2; pass++) {
        CHECK(sqlite3_step(st) == SQLITE_ROW, "read bound values");
        CHECK(strcmp((const char *)sqlite3_column_text(st, 0), "static") == 0, "static value");
        CHECK(sqlite3_column_bytes(st, 1) == 3 &&
              memcmp(sqlite3_column_text(st, 1), "a\0b\0", 4) == 0, "explicit length with NUL");
        CHECK(strcmp((const char *)sqlite3_column_text(st, 2), "live") == 0, "transient copied");
        CHECK(sqlite3_reset(st) == SQLITE_OK, "reset retains bindings");
    }
    CHECK(sqlite3_bind_text(st, 1, "second", -1, SQLITE_STATIC) == SQLITE_OK, "rebind static text");
    CHECK(sqlite3_clear_bindings(st) == SQLITE_OK, "clear static text");
    CHECK(sqlite3_step(st) == SQLITE_ROW && sqlite3_column_type(st, 0) == SQLITE_NULL, "binding cleared");
    sqlite3_reset(st);
    CHECK(sqlite3_bind_int64(st, 1, INT64_MIN) == SQLITE_OK &&
          sqlite3_bind_int64(st, 2, INT64_MAX) == SQLITE_OK &&
          sqlite3_step(st) == SQLITE_ROW, "bind full signed range");
    CHECK(strcmp((const char *)sqlite3_column_text(st, 0), "-9223372036854775808") == 0 &&
          strcmp((const char *)sqlite3_column_text(st, 1), "9223372036854775807") == 0,
          "signed decimal endpoints");
    sqlite3_finalize(st);
    sqlite3_close(db);
    return 1;
}

static int deny_select(void *ctx, int act, const char *a, const char *b,
                       const char *db, const char *source) {
    (void)ctx; (void)a; (void)b; (void)db; (void)source;
    return act == SQLITE_SELECT ? SQLITE_DENY : SQLITE_OK;
}

static int cancel_literal(void *ctx) {
    (void)ctx;
    return 1;
}

static int check_literal_select(sqlite3 *db) {
    const char sql[] =
        "; SELECT 9223372036854775807, 9223372036854775808, .5, 9007199254740993.0, "
        "1.234567890123456789e-286, 5e-324, 'a''b', x'00ff', true, NULL; SELECT 7;";
    sqlite3_stmt *s = NULL;
    const char *tail;
    CHECK(sqlite3_prepare_v2(db, sql, sizeof(sql) - 1, &s, &tail) == SQLITE_OK, "literal prepare");
    CHECK(!strcmp(tail, " SELECT 7;") && sqlite3_column_count(s) == 10, "literal tail and count");
    CHECK(!strcmp(sqlite3_column_name(s, 2), ".5") && !sqlite3_column_decltype(s, 2),
          "literal metadata before step");
    sqlite3_progress_handler(db, 1, cancel_literal, NULL);
    CHECK(sqlite3_step(s) == SQLITE_INTERRUPT && sqlite3_reset(s) == SQLITE_INTERRUPT, "cancel constant row");
    sqlite3_progress_handler(db, 0, NULL, NULL);
    for (int pass = 0; pass < 2; ++pass) {
        CHECK(sqlite3_step(s) == SQLITE_ROW, "literal step after reset");
        CHECK(sqlite3_column_int64(s, 0) == INT64_MAX && sqlite3_column_type(s, 1) == SQLITE_FLOAT &&
              sqlite3_column_double(s, 1) == 0x1p63, "literal integer boundary");
        CHECK(!strcmp((const char *)sqlite3_column_text(s, 2), "0.5") &&
              sqlite3_column_double(s, 3) == 0x1p53 &&
              sqlite3_column_double(s, 4) == strtod("1.234567890123456789e-286", NULL) &&
              sqlite3_column_double(s, 5) == strtod("5e-324", NULL), "decimal rounding and fallback");
        CHECK(!strcmp((const char *)sqlite3_column_text(s, 6), "a'b") && sqlite3_column_bytes(s, 7) == 2 &&
              !memcmp(sqlite3_column_blob(s, 7), "\0\xff", 2) && sqlite3_column_int(s, 8) == 1 &&
              sqlite3_column_type(s, 9) == SQLITE_NULL, "string, blob, bool and null");
        if (pass == 0) sqlite3_interrupt(db);
        CHECK(sqlite3_step(s) == (pass == 0 ? SQLITE_INTERRUPT : SQLITE_DONE), "literal finish");
        CHECK(sqlite3_reset(s) == (pass == 0 ? SQLITE_INTERRUPT : SQLITE_OK), "literal reset");
    }
    sqlite3_finalize(s);
    sqlite3_set_authorizer(db, deny_select, NULL);
    CHECK(sqlite3_prepare_v2(db, sql, -1, &s, NULL) == SQLITE_AUTH && !s, "literal authorization");
    sqlite3_set_authorizer(db, NULL, NULL);
    char long_num[256];
    snprintf(long_num, sizeof(long_num), "SELECT '%d%0150de-150'", 1, 0);
    CHECK(sqlite3_prepare_v2(db, long_num, -1, &s, NULL) == SQLITE_OK && sqlite3_step(s) == SQLITE_ROW &&
          sqlite3_column_double(s, 0) == 1.0, "exponent after long mantissa");
    sqlite3_finalize(s);
    CHECK(sqlite3_prepare_v2(db, "SELECT 1, 'hi', 2+? AS v", -1, &s, NULL) == SQLITE_OK &&
          sqlite3_bind_int(s, 1, 6) == SQLITE_OK && sqlite3_step(s) == SQLITE_ROW &&
          sqlite3_column_int(s, 2) == 8 && !strcmp(sqlite3_column_name(s, 2), "v"), "mixed expression fallback");
    sqlite3_finalize(s);
    return 1;
}

static int suite_3_introspection(void) {
    char path[256];
    snprintf(path, sizeof(path), "/tmp/mvcc_prod_s3_%d.db", (int)getpid());
    unlink_db_files(path);

    CHECK(sqlite3_initialize() == SQLITE_OK, "initialize");
    CHECK(test_format_and_bindings(), "bounded format and binding lifetimes");
    CHECK(test_wide_records(), "record payloads and binding lifetimes");
    CHECK(test_real_writes(), "real record specialization and fallback");
    CHECK(sqlite3_threadsafe() == 2, "threadsafe==2 (multi-thread)");
    CHECK(sqlite3_compileoption_used("THREADSAFE=2") == 1, "compileoption THREADSAFE=2");
    CHECK(sqlite3_compileoption_used("THREADSAFE=1") == 0, "compileoption THREADSAFE=1 absent");
    CHECK(sqlite3_config(SQLITE_CONFIG_MULTITHREAD) == SQLITE_OK, "config MULTITHREAD ok");
    CHECK(sqlite3_config(SQLITE_CONFIG_SERIALIZED) == SQLITE_ERROR, "config SERIALIZED rejected");
    CHECK(sqlite3_libversion_number() == 3051000, "libversion_number");
    CHECK(strstr(sqlite3_libversion(), "3.51.0") != NULL, "libversion");
    CHECK(strlen(sqlite3_sourceid()) > 5, "sourceid");
    CHECK(sqlite3_complete("SELECT 1;") == 1 && sqlite3_complete("SELECT 1") == 0, "sqlite3_complete");

    /* mprintf & snprintf with %q, %Q, %w, %z */
    char *sub = sqlite3_mprintf("O'Brien");
    char *fmt = sqlite3_mprintf("SELECT '%q', %Q, \"%w\", %z, %lld, %.2f;",
                                "a'b", "x'y", "col\"1", sub, (long long)42, 3.14159);
    CHECK(fmt != NULL && strcmp(fmt, "SELECT 'a''b', 'x''y', \"col\"\"1\", O'Brien, 42, 3.14;") == 0,
          "sqlite3_mprintf %q/%Q/%w/%z");
    sqlite3_free(fmt);

    char snbuf[64];
    CHECK(sqlite3_snprintf((int)sizeof(snbuf), snbuf, "k=%Q v=%d", (const char *)NULL, 7) == snbuf &&
          strcmp(snbuf, "k=NULL v=7") == 0, "sqlite3_snprintf");

    /* malloc/realloc64 */
    char *mb = (char *)sqlite3_malloc(16);
    CHECK(mb != NULL, "malloc");
    strcpy(mb, "hello");
    mb = (char *)sqlite3_realloc64(mb, 64);
    CHECK(mb != NULL && strcmp(mb, "hello") == 0, "realloc64");
    sqlite3_free(mb);
    CHECK(sqlite3_malloc(0) == NULL, "malloc(0)==NULL");

    sqlite3 *db = NULL;
    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "open file db");
    CHECK(sqlite3_db_readonly(db, "main") == 0, "db_readonly main==0");
    CHECK(sqlite3_db_readonly(db, "nope") == -1, "db_readonly unknown==-1");
    CHECK(strstr(sqlite3_db_filename(db, "main"), "mvcc_prod_s3_") != NULL, "db_filename main");
    CHECK(sqlite3_db_filename(db, "nope") == NULL, "db_filename unknown==NULL");
    CHECK(sqlite3_get_autocommit(db) == 1, "autocommit==1 initially");
    if (!check_literal_select(db)) return 0;

    CHECK(sqlite3_exec(db,
        "CREATE TABLE users (id INTEGER PRIMARY KEY, email VARCHAR(120), score REAL);"
        "INSERT INTO users VALUES (1, 'a@b.com', 9.5), (2, 'c@d.com', 8.0);"
        "CREATE TEMP TABLE scratch (k INT);"
        "ATTACH DATABASE ':memory:' AS aux;"
        "CREATE TABLE aux.ext (tag TEXT);",
        NULL, NULL, NULL) == SQLITE_OK, "create tables");

    CHECK(sqlite3_changes64(db) == 2 && sqlite3_total_changes64(db) >= 2, "changes64/total_changes64");

    /* Prepared statement introspection + expanded_sql + next_stmt */
    sqlite3_stmt *s1 = NULL, *s2 = NULL, *s_ins = NULL;
    CHECK(sqlite3_prepare_v3(db,
        "SELECT id AS uid, email, score + 1 FROM users WHERE id = ?1 AND email != :skip AND '?' = '?';",
        -1, SQLITE_PREPARE_PERSISTENT, &s1, NULL) == SQLITE_OK, "prepare_v3 s1");
    CHECK(sqlite3_prepare(db, "INSERT INTO users VALUES (?1, ?2, ?3);", -1, &s_ins, NULL) == SQLITE_OK, "prepare s_ins");
    CHECK(sqlite3_prepare_v2(db, "SELECT k FROM temp.scratch;", -1, &s2, NULL) == SQLITE_OK, "prepare s2");

    CHECK(sqlite3_db_handle(s1) == db, "db_handle");
    CHECK(sqlite3_stmt_readonly(s1) == 1, "SELECT readonly==1");
    CHECK(sqlite3_stmt_readonly(s_ins) == 0, "INSERT readonly==0");
    CHECK(sqlite3_stmt_busy(s1) == 0, "not busy before step");
    CHECK(strstr(sqlite3_sql(s1), "SELECT id AS uid") != NULL, "sqlite3_sql");

    /* Iterate active statements via sqlite3_next_stmt */
    int scount = 0;
    for (sqlite3_stmt *it = sqlite3_next_stmt(db, NULL); it != NULL; it = sqlite3_next_stmt(db, it)) scount++;
    CHECK(scount == 3, "next_stmt found all 3 active stmts");

    /* Column origin metadata BEFORE sqlite3_step! */
    CHECK(sqlite3_column_count(s1) == 3, "col count 3");
    CHECK(strcmp(sqlite3_column_name(s1, 0), "uid") == 0, "col0 alias");
    CHECK(strcmp(sqlite3_column_origin_name(s1, 0), "id") == 0, "col0 origin");
    CHECK(strcmp(sqlite3_column_table_name(s1, 0), "users") == 0, "col0 table");
    CHECK(strcmp(sqlite3_column_database_name(s1, 0), "main") == 0, "col0 db");
    CHECK(strcmp(sqlite3_column_decltype(s1, 0), "INTEGER") == 0, "col0 decltype");
    CHECK(strcmp(sqlite3_column_decltype(s1, 1), "VARCHAR(120)") == 0, "col1 decltype");
    CHECK(sqlite3_column_origin_name(s1, 2) == NULL && sqlite3_column_decltype(s1, 2) == NULL, "computed expr meta==NULL");
    CHECK(strcmp(sqlite3_column_database_name(s2, 0), "temp") == 0, "temp db origin");

    /* Bind & expanded_sql */
    CHECK(sqlite3_bind_int(s1, 1, 1) == SQLITE_OK, "bind 1");
    int skip_idx = sqlite3_bind_parameter_index(s1, ":skip");
    CHECK(skip_idx == 2, ":skip idx==2");
    CHECK(sqlite3_bind_text(s1, skip_idx, "bad'val", -1, SQLITE_TRANSIENT) == SQLITE_OK, "bind :skip");
    char *exp = sqlite3_expanded_sql(s1);
    CHECK(exp != NULL &&
          strstr(exp, "WHERE id = 1 AND email != 'bad''val' AND '?' = '?'") != NULL,
          "sqlite3_expanded_sql escapes quotes & skips string literals");
    sqlite3_free(exp);

    /* Step s1: busy==1, data_count==3, column_value -> bind_value round-trip */
    CHECK(sqlite3_step(s1) == SQLITE_ROW, "s1 row 0");
    CHECK(sqlite3_stmt_busy(s1) == 1, "s1 busy==1 while on row");
    CHECK(sqlite3_data_count(s1) == 3, "data_count==3");
    sqlite3_value *cv = sqlite3_column_value(s1, 1);
    CHECK(cv != NULL && strcmp((const char *)sqlite3_value_text(cv), "a@b.com") == 0, "column_value");

    CHECK(sqlite3_bind_int(s_ins, 1, 3) == SQLITE_OK, "bind ins 1");
    CHECK(sqlite3_bind_value(s_ins, 2, cv) == SQLITE_OK, "bind_value from column_value");
    CHECK(sqlite3_bind_double(s_ins, 3, 7.25) == SQLITE_OK, "bind ins 3");
    CHECK(sqlite3_step(s_ins) == SQLITE_DONE, "insert via bind_value");

    CHECK(sqlite3_step(s1) == SQLITE_DONE, "s1 done");
    CHECK(sqlite3_stmt_busy(s1) == 0 && sqlite3_data_count(s1) == 0, "s1 not busy after DONE");

    sqlite3_finalize(s1);
    sqlite3_finalize(s2);
    sqlite3_finalize(s_ins);
    CHECK(sqlite3_next_stmt(db, NULL) == NULL, "next_stmt empty after finalize");

    /* autocommit toggle + limit + db_config + wal_checkpoint_v2 */
    CHECK(sqlite3_exec(db, "BEGIN;", NULL, NULL, NULL) == SQLITE_OK, "begin");
    CHECK(sqlite3_get_autocommit(db) == 0, "autocommit==0 in tx");
    CHECK(sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL) == SQLITE_OK, "rollback");
    CHECK(sqlite3_get_autocommit(db) == 1, "autocommit==1 after rollback");

    int old_lim = sqlite3_limit(db, SQLITE_LIMIT_LENGTH, 50000);
    CHECK(old_lim > 50000 && sqlite3_limit(db, SQLITE_LIMIT_LENGTH, -1) == 50000, "sqlite3_limit");
    int fk_state = -1;
    CHECK(sqlite3_db_config(db, SQLITE_DBCONFIG_ENABLE_FKEY, 1, &fk_state) == SQLITE_OK && fk_state == 1, "db_config fkey");
    int nlog = -1, nckpt = -1;
    CHECK(sqlite3_wal_checkpoint_v2(db, "main", SQLITE_CHECKPOINT_PASSIVE, &nlog, &nckpt) == SQLITE_OK, "wal_checkpoint_v2");

    /* Readonly handle check */
    sqlite3 *ro = NULL;
    CHECK(sqlite3_open_v2(path, &ro, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK, "open readonly");
    CHECK(sqlite3_db_readonly(ro, "main") == 1, "ro db_readonly==1");
    sqlite3_close(ro);

    sqlite3_close(db);
    unlink_db_files(path);
    printf("  [PASS] Suite 3: Statement/Column Introspection, Origin Metadata, expanded_sql, mprintf & DB Helpers\n");
    return 1;
}

/* =========================================================================
 * Suite 4: Busy Handler / Timeout & Live Multi-Threaded sqlite3_interrupt
 * ========================================================================= */

typedef struct {
    sqlite3 *db;
    _Atomic int ready;
    int hold_ms;
} SnapHolderArg;

static void *snap_holder_thread(void *arg) {
    SnapHolderArg *a = (SnapHolderArg *)arg;
    sqlite3_exec(a->db, "BEGIN;", NULL, NULL, NULL);
    int64_t dummy = 0;
    query_i64(a->db, "SELECT count(*) FROM t;", &dummy);
    atomic_store_explicit(&a->ready, 1, memory_order_release);
    sleep_ms(a->hold_ms);
    sqlite3_exec(a->db, "ROLLBACK;", NULL, NULL, NULL);
    return NULL;
}

static int custom_busy_cb(void *arg, int count) {
    int *calls = (int *)arg;
    (*calls)++;
    if (count >= 100) return 0;
    sleep_ms(5);
    return 1;
}

typedef struct {
    sqlite3 *target_db;
    _Atomic int *stepped_rows;
} InterrupterArg;

static void *interrupter_thread(void *arg) {
    InterrupterArg *a = (InterrupterArg *)arg;
    while (atomic_load_explicit(a->stepped_rows, memory_order_acquire) < 300) {
        sleep_ms(1);
    }
    sqlite3_interrupt(a->target_db);
    return NULL;
}

static int suite_4_busy_and_interrupt(void) {
    char path[256];
    snprintf(path, sizeof(path), "/tmp/mvcc_prod_s4_%d.db", (int)getpid());
    unlink_db_files(path);

    sqlite3 *db1 = NULL, *db2 = NULL;
    CHECK(sqlite3_open(path, &db1) == SQLITE_OK, "open db1");
    CHECK(sqlite3_open(path, &db2) == SQLITE_OK, "open db2");
    CHECK(sqlite3_exec(db1, "CREATE TABLE t (id INTEGER PRIMARY KEY, v INT); INSERT INTO t VALUES (1, 10), (2, 20);",
                       NULL, NULL, NULL) == SQLITE_OK, "setup s4");

    /* 4A. Without busy handler, VACUUM while db2 holds snapshot returns SQLITE_BUSY */
    CHECK(sqlite3_exec(db2, "BEGIN;", NULL, NULL, NULL) == SQLITE_OK, "db2 begin");
    int64_t cnt = 0;
    CHECK(query_i64(db2, "SELECT count(*) FROM t;", &cnt) == SQLITE_OK && cnt == 2, "db2 pin");
    CHECK(sqlite3_exec(db1, "VACUUM;", NULL, NULL, NULL) == SQLITE_BUSY, "VACUUM BUSY without handler");
    CHECK(sqlite3_exec(db2, "ROLLBACK;", NULL, NULL, NULL) == SQLITE_OK, "db2 release");

    /* 4B. Custom sqlite3_busy_handler waits until db2 releases snapshot -> VACUUM succeeds! */
    SnapHolderArg ha = { db2, 0, 35 };
    pthread_t th;
    CHECK(pthread_create(&th, NULL, snap_holder_thread, &ha) == 0, "spawn holder 1");
    while (!atomic_load_explicit(&ha.ready, memory_order_acquire)) sleep_ms(1);

    int busy_calls = 0;
    CHECK(sqlite3_busy_handler(db1, custom_busy_cb, &busy_calls) == SQLITE_OK, "set busy_handler");
    CHECK(sqlite3_exec(db1, "VACUUM;", NULL, NULL, NULL) == SQLITE_OK, "VACUUM succeeds via busy_handler");
    pthread_join(th, NULL);
    CHECK(busy_calls >= 1, "busy_handler was invoked at least once");

    /* 4C. Built-in sqlite3_busy_timeout(db1, 1000) waits and succeeds! */
    SnapHolderArg ha2 = { db2, 0, 35 };
    CHECK(pthread_create(&th, NULL, snap_holder_thread, &ha2) == 0, "spawn holder 2");
    while (!atomic_load_explicit(&ha2.ready, memory_order_acquire)) sleep_ms(1);

    CHECK(sqlite3_busy_timeout(db1, 1000) == SQLITE_OK, "set busy_timeout 1000ms");
    CHECK(sqlite3_exec(db1, "VACUUM;", NULL, NULL, NULL) == SQLITE_OK, "VACUUM succeeds via busy_timeout");
    pthread_join(th, NULL);

    /* 4D. Live multi-threaded sqlite3_interrupt canceling a 50,000-row streaming query! */
    CHECK(sqlite3_exec(db1, "CREATE TABLE big_int (id INTEGER PRIMARY KEY, v INT);", NULL, NULL, NULL) == SQLITE_OK, "create big_int");
    CHECK(sqlite3_exec(db1, "BEGIN;", NULL, NULL, NULL) == SQLITE_OK, "begin bulk");
    sqlite3_stmt *ins = NULL;
    CHECK(sqlite3_prepare_v2(db1, "INSERT INTO big_int VALUES (?1, ?2);", -1, &ins, NULL) == SQLITE_OK, "prep ins");
    for (int i = 1; i <= 50000; i++) {
        sqlite3_bind_int(ins, 1, i);
        sqlite3_bind_int(ins, 2, i * 3);
        CHECK(sqlite3_step(ins) == SQLITE_DONE, "ins row");
        sqlite3_reset(ins);
    }
    sqlite3_finalize(ins);
    CHECK(sqlite3_exec(db1, "COMMIT;", NULL, NULL, NULL) == SQLITE_OK, "commit 50k");

    _Atomic int stepped = 0;
    InterrupterArg ia = { db1, &stepped };
    CHECK(pthread_create(&th, NULL, interrupter_thread, &ia) == 0, "spawn interrupter");

    sqlite3_stmt *q = NULL;
    CHECK(sqlite3_prepare_v2(db1, "SELECT id, v FROM big_int;", -1, &q, NULL) == SQLITE_OK, "prep 50k");
    int rc = SQLITE_OK;
    int rows = 0;
    while ((rc = sqlite3_step(q)) == SQLITE_ROW) {
        rows++;
        atomic_store_explicit(&stepped, rows, memory_order_release);
        if (rows >= 300 && (rows % 64) == 0) sleep_ms(1); /* ensure interrupter fires mid-stream */
    }
    pthread_join(th, NULL);
    CHECK(rc == SQLITE_INTERRUPT, "50k query aborted cleanly with SQLITE_INTERRUPT");
    CHECK(rows >= 300 && rows < 50000, "canceled mid-stream before reaching 50k");
    sqlite3_finalize(q);

    /* Subsequent query on db1 works cleanly (interrupt flag auto-cleared) */
    CHECK(sqlite3_is_interrupted(db1) == 0, "interrupt flag auto-cleared");
    CHECK(query_i64(db1, "SELECT count(*) FROM big_int;", &cnt) == SQLITE_OK && cnt == 50000, "db1 usable after interrupt");

    sqlite3_close(db1);
    sqlite3_close(db2);
    unlink_db_files(path);
    printf("  [PASS] Suite 4: busy_handler (%d retries), busy_timeout & live multi-threaded sqlite3_interrupt (canceled at row %d/50000)\n",
           busy_calls, rows);
    return 1;
}

/* =========================================================================
 * Suite 5: Online MVCC Snapshot Backup API (sqlite3_backup_*)
 * ========================================================================= */

static int suite_5_online_backup(void) {
    char src_path[256], dst_path[256];
    snprintf(src_path, sizeof(src_path), "/tmp/mvcc_prod_s5_src_%d.db", (int)getpid());
    snprintf(dst_path, sizeof(dst_path), "/tmp/mvcc_prod_s5_dst_%d.db", (int)getpid());
    unlink_db_files(src_path);
    unlink_db_files(dst_path);

    sqlite3 *src = NULL, *src_writer = NULL, *dst = NULL;
    CHECK(sqlite3_open(src_path, &src) == SQLITE_OK, "open src");
    CHECK(sqlite3_open(src_path, &src_writer) == SQLITE_OK, "open src_writer");
    CHECK(sqlite3_open(dst_path, &dst) == SQLITE_OK, "open dst");

    CHECK(sqlite3_exec(src,
        "CREATE TABLE accounts (id INTEGER PRIMARY KEY, name TEXT, bal REAL, raw BLOB);"
        "CREATE TABLE events (id INTEGER PRIMARY KEY, msg TEXT);"
        "CREATE INDEX idx_acc_bal ON accounts(bal);"
        "CREATE UNIQUE INDEX idx_acc_name ON accounts(name);"
        "CREATE TRIGGER trg_acc_ins AFTER INSERT ON accounts "
        "  BEGIN INSERT INTO events(msg) VALUES ('NEW:' || NEW.name); END;",
        NULL, NULL, NULL) == SQLITE_OK, "setup src schema");

    /* Insert 1,500 accounts + 500 extra events = 2,000+ rows */
    CHECK(sqlite3_exec(src, "BEGIN;", NULL, NULL, NULL) == SQLITE_OK, "begin src load");
    sqlite3_stmt *ins = NULL;
    CHECK(sqlite3_prepare_v2(src, "INSERT INTO accounts VALUES (?1, ?2, ?3, ?4);", -1, &ins, NULL) == SQLITE_OK, "prep acc");
    for (int i = 1; i <= 1500; i++) {
        char nm[32];
        snprintf(nm, sizeof(nm), "user_%04d", i);
        uint8_t blob[4] = { (uint8_t)(i & 0xFF), 0x00, (uint8_t)((i >> 8) & 0xFF), 0xAB };
        sqlite3_bind_int(ins, 1, i);
        sqlite3_bind_text(ins, 2, nm, -1, SQLITE_TRANSIENT);
        sqlite3_bind_double(ins, 3, (double)i * 1.5);
        sqlite3_bind_blob(ins, 4, blob, 4, SQLITE_TRANSIENT);
        CHECK(sqlite3_step(ins) == SQLITE_DONE, "ins acc");
        sqlite3_reset(ins);
    }
    sqlite3_finalize(ins);
    CHECK(sqlite3_exec(src, "COMMIT;", NULL, NULL, NULL) == SQLITE_OK, "commit src load");

    /* Initialize online MVCC backup */
    sqlite3_backup *bk = sqlite3_backup_init(dst, "main", src, "main");
    CHECK(bk != NULL, "backup_init");
    int total_pages = sqlite3_backup_pagecount(bk);
    CHECK(total_pages >= 10, "backup_pagecount >= 10");
    CHECK(sqlite3_backup_remaining(bk) == total_pages, "initial remaining == pagecount");

    /* Step incrementally (3 pages at a time) & do a live concurrent write on src_writer mid-backup! */
    int steps = 0;
    int brc = SQLITE_OK;
    bool did_concurrent_write = false;
    while ((brc = sqlite3_backup_step(bk, 3)) == SQLITE_OK) {
        steps++;
        if (!did_concurrent_write && steps == 2) {
            /* Online MVCC backup must NOT block concurrent writes on source, AND must NOT include them! */
            CHECK(sqlite3_exec(src_writer,
                "INSERT INTO accounts VALUES (9999, 'post_backup_user', 9999.5, X'DEADBEEF');",
                NULL, NULL, NULL) == SQLITE_OK, "concurrent write on source during online backup");
            did_concurrent_write = true;
        }
    }
    CHECK(brc == SQLITE_DONE, "backup_step finished with SQLITE_DONE");
    CHECK(sqlite3_backup_remaining(bk) == 0, "backup_remaining == 0 when done");
    CHECK(steps >= 2 && did_concurrent_write, "incremental stepping & concurrent write ran");
    CHECK(sqlite3_backup_finish(bk) == SQLITE_OK, "backup_finish == SQLITE_OK");

    /* Close all and reopen dst cold from disk to verify persistence, data, indexes & triggers! */
    sqlite3_close(src);
    sqlite3_close(src_writer);
    sqlite3_close(dst);

    sqlite3 *dst2 = NULL;
    CHECK(sqlite3_open(dst_path, &dst2) == SQLITE_OK, "cold reopen dst");
    int64_t n_acc = 0, n_ev = 0, n_idx = 0, n_trg = 0, post_cnt = 0;
    CHECK(query_i64(dst2, "SELECT count(*) FROM accounts;", &n_acc) == SQLITE_OK && n_acc == 1500, "dst has exact 1500 snapshot accounts");
    CHECK(query_i64(dst2, "SELECT count(*) FROM events;", &n_ev) == SQLITE_OK && n_ev == 1500, "dst has exact 1500 events (triggers did not double-fire)");
    CHECK(query_i64(dst2, "SELECT count(*) FROM accounts WHERE id = 9999;", &post_cnt) == SQLITE_OK && post_cnt == 0, "snapshot isolated from mid-backup write");
    CHECK(query_i64(dst2, "SELECT count(*) FROM sqlite_master WHERE type = 'index' AND sql IS NOT NULL;", &n_idx) == SQLITE_OK && n_idx == 2, "2 explicit indexes preserved");
    CHECK(query_i64(dst2, "SELECT count(*) FROM sqlite_master WHERE type = 'trigger';", &n_trg) == SQLITE_OK && n_trg == 1, "1 trigger preserved");

    /* Verify exact binary blob preserved with embedded NUL byte */
    sqlite3_stmt *bq = NULL;
    CHECK(sqlite3_prepare_v2(dst2, "SELECT raw FROM accounts WHERE id = 513;", -1, &bq, NULL) == SQLITE_OK, "prep blob check");
    CHECK(sqlite3_step(bq) == SQLITE_ROW, "blob row");
    const uint8_t *bp = (const uint8_t *)sqlite3_column_blob(bq, 0);
    CHECK(sqlite3_column_bytes(bq, 0) == 4 && bp[0] == 1 && bp[1] == 0 && bp[2] == 2 && bp[3] == 0xAB, "exact blob bytes");
    sqlite3_finalize(bq);

    /* Verify unique index & trigger work on reopened backup DB */
    CHECK(sqlite3_exec(dst2, "INSERT INTO accounts VALUES (2000, 'user_0001', 1.0, X'00');", NULL, NULL, NULL) == SQLITE_CONSTRAINT,
          "unique index enforced on backup");
    CHECK(sqlite3_exec(dst2, "INSERT INTO accounts VALUES (2001, 'fresh_after_restore', 5.0, X'01');", NULL, NULL, NULL) == SQLITE_OK,
          "insert on backup succeeds");
    CHECK(query_i64(dst2, "SELECT count(*) FROM events;", &n_ev) == SQLITE_OK && n_ev == 1501, "trigger fires on reopened backup");

    sqlite3_close(dst2);
    unlink_db_files(src_path);
    unlink_db_files(dst_path);
    printf("  [PASS] Suite 5: Online MVCC Backup (%d pages in %d incremental steps, cold reopen verified 1500+1500 rows, 2 indexes, 1 trigger)\n",
           total_pages, steps);
    return 1;
}

/* =========================================================================
 * Suite 6: Bounded-RAM Row-by-Row Streaming Cursor sqlite3_step
 * ========================================================================= */

static int suite_6_streaming_cursor(void) {
    char path[256];
    snprintf(path, sizeof(path), "/tmp/mvcc_prod_s6_%d.db", (int)getpid());
    unlink_db_files(path);

    sqlite3 *c1 = NULL, *c2 = NULL;
    CHECK(sqlite3_open(path, &c1) == SQLITE_OK, "open c1");
    CHECK(sqlite3_open(path, &c2) == SQLITE_OK, "open c2");

    CHECK(sqlite3_exec(c1,
        "CREATE TABLE big (id INTEGER PRIMARY KEY, v INT, tag TEXT);"
        "CREATE INDEX idx_big_v ON big(v);",
        NULL, NULL, NULL) == SQLITE_OK, "create big");

    CHECK(sqlite3_exec(c1, "BEGIN;", NULL, NULL, NULL) == SQLITE_OK, "begin 50k");
    sqlite3_stmt *ins = NULL;
    CHECK(sqlite3_prepare_v2(c1, "INSERT INTO big VALUES (?1, ?2, 'row');", -1, &ins, NULL) == SQLITE_OK, "prep ins");
    for (int i = 1; i <= 50000; i++) {
        sqlite3_bind_int(ins, 1, i);
        sqlite3_bind_int(ins, 2, i);
        CHECK(sqlite3_step(ins) == SQLITE_DONE, "ins big");
        sqlite3_reset(ins);
    }
    sqlite3_finalize(ins);
    CHECK(sqlite3_exec(c1, "COMMIT;", NULL, NULL, NULL) == SQLITE_OK, "commit 50k");

    /* 6A: Stream all 50,000 rows verifying exact sum AND buffered rows <= 256 at EVERY step! */
    sqlite3_stmt *st = NULL;
    CHECK(sqlite3_prepare_v2(c1, "SELECT id, v FROM big;", -1, &st, NULL) == SQLITE_OK, "prep 50k stream");
    int64_t sum = 0, count = 0;
    int max_buf = 0;
    while (sqlite3_step(st) == SQLITE_ROW) {
        int cur_buf = sqlite3_stmt_status(st, SQLITE_STMTSTATUS_STREAM_ROWS, 0);
        CHECK(cur_buf <= 256, "buffered chunk <= 256 on every step");
        if (cur_buf > max_buf) max_buf = cur_buf;
        int64_t id = sqlite3_column_int64(st, 0);
        int64_t val = sqlite3_column_int64(st, 1);
        CHECK(id == val, "id == v");
        sum += val;
        count++;
    }
    CHECK(count == 50000 && sum == 1250025000LL, "exact 50k sum == 1250025000");
    CHECK(sqlite3_stmt_status(st, SQLITE_STMTSTATUS_STREAM_PEAK, 0) <= 256, "stream peak <= 256");
    CHECK(sqlite3_stmt_status(st, SQLITE_STMTSTATUS_FULLSCAN_STEP, 0) == 50000, "fullscan_step == 50000");
    sqlite3_finalize(st);

    /* 6B: Ordered secondary-index DESC stream across all 50,000 rows */
    CHECK(sqlite3_prepare_v2(c1, "SELECT id, v FROM big ORDER BY v DESC;", -1, &st, NULL) == SQLITE_OK, "prep DESC stream");
    int64_t prev_v = 50001;
    count = 0;
    while (sqlite3_step(st) == SQLITE_ROW) {
        int64_t val = sqlite3_column_int64(st, 1);
        CHECK(val == prev_v - 1, "strictly descending");
        prev_v = val;
        count++;
    }
    CHECK(count == 50000 && prev_v == 1, "50k DESC stream exact");
    CHECK(sqlite3_stmt_status(st, SQLITE_STMTSTATUS_STREAM_PEAK, 0) <= 256, "DESC stream peak <= 256");
    sqlite3_finalize(st);

    /* 6C: Residual WHERE + OFFSET + LIMIT streaming */
    CHECK(sqlite3_prepare_v2(c1, "SELECT id FROM big WHERE id % 2 = 0 LIMIT 1000 OFFSET 500;", -1, &st, NULL) == SQLITE_OK, "prep WHERE stream");
    count = 0;
    int64_t first_id = 0, last_id = 0;
    while (sqlite3_step(st) == SQLITE_ROW) {
        int64_t id = sqlite3_column_int64(st, 0);
        if (count == 0) first_id = id;
        last_id = id;
        count++;
    }
    CHECK(count == 1000 && first_id == 1002 && last_id == 3000, "WHERE + LIMIT/OFFSET exact");
    CHECK(sqlite3_stmt_status(st, SQLITE_STMTSTATUS_STREAM_PEAK, 0) <= 256, "WHERE stream peak <= 256");
    sqlite3_finalize(st);

    /* 6D: Instant Early Finalize — step 5 rows out of 50,000 and finalize! Must scan <= 256 entries! */
    CHECK(sqlite3_prepare_v2(c1, "SELECT id, v FROM big;", -1, &st, NULL) == SQLITE_OK, "prep early finalize");
    for (int i = 0; i < 5; i++) {
        CHECK(sqlite3_step(st) == SQLITE_ROW, "early step");
        CHECK(sqlite3_column_int64(st, 0) == i + 1, "early row id");
    }
    int scanned_early = sqlite3_stmt_status(st, SQLITE_STMTSTATUS_FULLSCAN_STEP, 0);
    CHECK(scanned_early <= 256 && scanned_early >= 5, "early finalize scanned <= 256 entries out of 50,000");
    sqlite3_finalize(st);

    /* 6E: Frozen MVCC Snapshot Isolation mid-cursor under concurrent writer mutation! */
    CHECK(sqlite3_prepare_v2(c1, "SELECT id, v FROM big ORDER BY id;", -1, &st, NULL) == SQLITE_OK, "prep snapshot stream");
    for (int i = 1; i <= 10; i++) {
        CHECK(sqlite3_step(st) == SQLITE_ROW && sqlite3_column_int64(st, 1) == i, "pre-mutation step");
    }
    /* Concurrent writer updates rows > 500 while c1's cursor is parked at row 10! */
    CHECK(sqlite3_exec(c2, "UPDATE big SET v = v + 1000000 WHERE id BETWEEN 501 AND 600;", NULL, NULL, NULL) == SQLITE_OK,
          "concurrent update mid-cursor");
    int64_t rem_rows = 0;
    while (sqlite3_step(st) == SQLITE_ROW) {
        int64_t id = sqlite3_column_int64(st, 0);
        int64_t val = sqlite3_column_int64(st, 1);
        CHECK(val == id, "frozen MVCC cursor must NOT see concurrent post-open updates");
        rem_rows++;
    }
    CHECK(rem_rows == 49990, "all remaining 49,990 rows seen from frozen snapshot");
    sqlite3_finalize(st);

    /* New query after finalize DOES see the committed updates */
    int64_t updated_v = 0;
    CHECK(query_i64(c1, "SELECT v FROM big WHERE id = 550;", &updated_v) == SQLITE_OK && updated_v == 1000550,
          "new query sees concurrent commit");

    sqlite3_close(c1);
    sqlite3_close(c2);
    unlink_db_files(path);
    printf("  [PASS] Suite 6: Bounded-RAM Streaming Cursor (50k rows, peak=%d<=256, early-finalize scanned=%d/50000, frozen MVCC verified)\n",
           max_buf, scanned_early);
    return 1;
}

/* =========================================================================
 * Suite 7: Durability Fault-Injection, SQL VACUUM Shrink & synchronous=EXTRA
 * ========================================================================= */

extern uint32_t sqlite_crc32_fast(const uint8_t *buf, uint64_t len);

/* Compare the native frame checksum with the bit-at-a-time IEEE recurrence.
 * Cover unaligned inputs, all tails, and chaining more than one page. */
static int check_page_crc(void) {
    uint8_t data[8200];
    uint32_t seed = 1;
    for (size_t i = 0; i < sizeof(data); ++i) {
        seed = seed * 1664525u + 1013904223u;
        data[i] = (uint8_t)(seed >> 24);
    }
    for (size_t off = 0; off < 8; ++off) {
        uint32_t crc = 0xffffffffu;
        for (size_t n = 0; n < sizeof(data) - off; ++n) {
            if (n < 17 || (n >= 4063 && n <= 4097) || n >= 8127)
                CHECK(sqlite_crc32_fast(data + off, n) == ~crc, "IEEE frame checksum mismatch");
            crc ^= data[off + n];
            for (unsigned bit = 0; bit < 8; ++bit)
                crc = (crc >> 1) ^ ((crc & 1) ? 0xedb88320u : 0);
        }
    }
    return 1;
}

static int suite_7_durability_fault_injection(void) {
    if (!check_page_crc()) return 0;
    char path[256];
    snprintf(path, sizeof(path), "/tmp/mvcc_prod_s7_%d.db", (int)getpid());
    unlink_db_files(path);

    sqlite3 *db = NULL;
    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "open s7");
    CHECK(sqlite3_exec(db, "PRAGMA synchronous = EXTRA;", NULL, NULL, NULL) == SQLITE_OK, "set synchronous=EXTRA");
    int64_t sm = 0, ff = 0;
    CHECK(query_i64(db, "PRAGMA synchronous;", &sm) == SQLITE_OK && sm == 3, "synchronous == 3 (EXTRA)");
    CHECK(query_i64(db, "PRAGMA fullfsync;", &ff) == SQLITE_OK && ff == 1, "fullfsync == 1");

    CHECK(sqlite3_exec(db, "CREATE TABLE vault (id INTEGER PRIMARY KEY, amt INT, pad BLOB);", NULL, NULL, NULL) == SQLITE_OK, "create vault");
    CHECK(sqlite3_exec(db, "BEGIN;", NULL, NULL, NULL) == SQLITE_OK, "begin baseline");
    for (int i = 1; i <= 100; i++) {
        char sql[128];
        snprintf(sql, sizeof(sql), "INSERT INTO vault VALUES (%d, %d, zeroblob(64));", i, i);
        CHECK(sqlite3_exec(db, sql, NULL, NULL, NULL) == SQLITE_OK, "ins baseline");
    }
    CHECK(sqlite3_exec(db, "COMMIT;", NULL, NULL, NULL) == SQLITE_OK, "commit baseline");

    /* 7A: Inject ENOSPC fault on immediate next pwrite/fsync during autocommit INSERT */
    mvcc_io_inject_fail_after(0);
    int frc = sqlite3_exec(db, "INSERT INTO vault VALUES (101, 9999, zeroblob(64));", NULL, NULL, NULL);
    mvcc_io_inject_fail_after(-1);
    CHECK(frc != SQLITE_OK, "fault-injected INSERT must fail cleanly");
    CHECK(frc == SQLITE_FULL || (frc & 0xFF) == SQLITE_IOERR, "ENOSPC mapped to SQLITE_FULL / IOERR");

    /* Verify live DB intact */
    int64_t cnt = 0, sum = 0;
    CHECK(query_i64(db, "SELECT count(*) FROM vault;", &cnt) == SQLITE_OK && cnt == 100, "live count still 100");
    CHECK(query_i64(db, "SELECT sum(amt) FROM vault;", &sum) == SQLITE_OK && sum == 5050, "live sum still 5050");

    /* 7B: Inject fault mid-commit (after 1 I/O op) on multi-row transaction */
    CHECK(sqlite3_exec(db, "BEGIN;", NULL, NULL, NULL) == SQLITE_OK, "begin fault tx");
    for (int i = 200; i < 250; i++) {
        char sql[128];
        snprintf(sql, sizeof(sql), "INSERT INTO vault VALUES (%d, 1000, zeroblob(500));", i);
        CHECK(sqlite3_exec(db, sql, NULL, NULL, NULL) == SQLITE_OK, "stage fault rows");
    }
    mvcc_io_inject_fail_after(1);
    frc = sqlite3_exec(db, "COMMIT;", NULL, NULL, NULL);
    mvcc_io_inject_fail_after(-1);
    CHECK(frc != SQLITE_OK, "mid-commit fault failed cleanly");
    sqlite3_close(db);

    /* Cold reopen after commit fault: exact 100 baseline rows intact! */
    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "cold reopen after commit fault");
    CHECK(query_i64(db, "SELECT count(*) FROM vault;", &cnt) == SQLITE_OK && cnt == 100, "reopen count == 100");
    CHECK(query_i64(db, "SELECT sum(amt) FROM vault;", &sum) == SQLITE_OK && sum == 5050, "reopen sum == 5050");

    /* 7B-DDL: Fault-injected CREATE TABLE must unwind cleanly (0 double-drop) & not persist */
    mvcc_io_inject_fail_after(0);
    frc = sqlite3_exec(db, "CREATE TABLE fail_ddl(x INTEGER PRIMARY KEY);", NULL, NULL, NULL);
    mvcc_io_inject_fail_after(-1);
    CHECK(frc != SQLITE_OK, "fault-injected CREATE TABLE failed cleanly");
    CHECK(sqlite3_exec(db, "SELECT count(*) FROM fail_ddl;", NULL, NULL, NULL) != SQLITE_OK,
          "failed DDL table must not exist");
    CHECK(query_i64(db, "SELECT count(*) FROM vault;", &cnt) == SQLITE_OK && cnt == 100,
          "vault intact after failed DDL");

    /* Fail each write boundary until CREATE TABLE succeeds. A successful
       reopen must see the sequence and both constraints, or none of them. */
    int created = 0;
    for (int n = 0; n < 32 && !created; ++n) {
        mvcc_io_inject_fail_after(n);
        frc = sqlite3_exec(db, "CREATE TABLE bundle(id INTEGER PRIMARY KEY AUTOINCREMENT,"
                               "x TEXT UNIQUE, y INT, UNIQUE(y,x))", NULL, NULL, NULL);
        mvcc_io_inject_fail_after(-1);
        created = frc == SQLITE_OK;
        CHECK(sqlite3_close(db) == SQLITE_OK, "close after schema injection");
        CHECK(sqlite3_open(path, &db) == SQLITE_OK, "reopen after schema injection");
        CHECK(query_i64(db, "SELECT count(*) FROM sqlite_schema WHERE type='table'"
                            " AND name IN ('bundle','sqlite_sequence')", &cnt) == SQLITE_OK &&
              cnt == (created ? 2 : 0), "table and sequence appear together");
    }
    CHECK(created, "schema operation eventually succeeds");
    CHECK(sqlite3_exec(db, "INSERT INTO bundle(x,y) VALUES('a',1)", NULL, NULL, NULL) == SQLITE_OK,
          "use the autoincrement table after reopen");
    CHECK(query_i64(db, "SELECT seq FROM sqlite_sequence WHERE name='bundle'", &cnt) == SQLITE_OK &&
          cnt == 1, "sequence works after reopen");
    CHECK(sqlite3_exec(db, "INSERT INTO bundle(x,y) VALUES('a',2)", NULL, NULL, NULL) == SQLITE_CONSTRAINT,
          "unique index enforced after reopen");
    CHECK(sqlite3_exec(db, "DROP TABLE bundle", NULL, NULL, NULL) == SQLITE_OK, "drop bundle");

    /* 7C: Bloat DB, delete most rows, inject fault mid-VACUUM -> DB 100% intact, then clean VACUUM shrinks file > 5x! */
    CHECK(sqlite3_exec(db, "BEGIN;", NULL, NULL, NULL) == SQLITE_OK, "begin bloat");
    for (int i = 1000; i < 1800; i++) {
        char sql[128];
        snprintf(sql, sizeof(sql), "INSERT INTO vault VALUES (%d, 1, zeroblob(1500));", i);
        CHECK(sqlite3_exec(db, sql, NULL, NULL, NULL) == SQLITE_OK, "ins bloat");
    }
    CHECK(sqlite3_exec(db, "COMMIT;", NULL, NULL, NULL) == SQLITE_OK, "commit bloat");
    CHECK(sqlite3_exec(db, "DELETE FROM vault WHERE id >= 1000;", NULL, NULL, NULL) == SQLITE_OK, "delete bloat");

    long long sz_before = file_size_bytes(path);
    CHECK(sz_before > 500000, "bloated file > 500KB");

    mvcc_io_inject_fail_after(2);
    frc = sqlite3_exec(db, "VACUUM;", NULL, NULL, NULL);
    mvcc_io_inject_fail_after(-1);
    CHECK(frc != SQLITE_OK, "fault-injected VACUUM failed cleanly");
    CHECK(query_i64(db, "SELECT count(*) FROM vault;", &cnt) == SQLITE_OK && cnt == 100, "intact after failed VACUUM");
    CHECK(query_i64(db, "SELECT sum(amt) FROM vault;", &sum) == SQLITE_OK && sum == 5050, "sum intact after failed VACUUM");

    /* Now clean VACUUM succeeds and shrinks file > 5x! */
    CHECK(sqlite3_exec(db, "VACUUM;", NULL, NULL, NULL) == SQLITE_OK, "clean VACUUM succeeds");
    long long sz_after = file_size_bytes(path);
    CHECK(sz_after > 0 && sz_after * 5 < sz_before, "VACUUM shrank file > 5x");
    sqlite3_close(db);

    /* Final cold reopen verifies full durability post-VACUUM */
    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "cold reopen post-VACUUM");
    CHECK(query_i64(db, "SELECT count(*) FROM vault;", &cnt) == SQLITE_OK && cnt == 100, "post-VACUUM count == 100");
    CHECK(query_i64(db, "SELECT sum(amt) FROM vault;", &sum) == SQLITE_OK && sum == 5050, "post-VACUUM sum == 5050");
    sqlite3_close(db);

    unlink_db_files(path);
    printf("  [PASS] Suite 7: Durability Fault-Injection (COMMIT & VACUUM), PRAGMA synchronous=EXTRA & VACUUM shrink (%lld -> %lld bytes)\n",
           sz_before, sz_after);
    return 1;
}

/* =========================================================================
 * Suite 8: Real-App ORM End-to-End Workflow
 * ========================================================================= */

static int suite_8_orm_e2e(void) {
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK, "open :memory:");
    CHECK(sqlite3_exec(db, "PRAGMA foreign_keys = ON;", NULL, NULL, NULL) == SQLITE_OK, "enable fk");

    /* 1. Transactional DDL rollback + commit */
    CHECK(sqlite3_exec(db,
        "BEGIN;"
        "CREATE TABLE aborted_mig (id INTEGER PRIMARY KEY, x INT);"
        "INSERT INTO aborted_mig VALUES (1, 10);"
        "ROLLBACK;", NULL, NULL, NULL) == SQLITE_OK, "tx DDL rollback");
    int64_t cnt = 0;
    CHECK(query_i64(db, "SELECT count(*) FROM sqlite_master WHERE name='aborted_mig';", &cnt) == SQLITE_OK && cnt == 0,
          "rolled-back DDL table gone");

    /* 2. Full schema migration committed in a transaction */
    CHECK(sqlite3_exec(db,
        "BEGIN;"
        "CREATE TABLE orgs (id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL CHECK (length(name) > 0));"
        "CREATE TABLE members ("
        "  id INTEGER PRIMARY KEY,"
        "  org_id INT REFERENCES orgs(id) ON DELETE CASCADE ON UPDATE CASCADE,"
        "  backup_org_id INT REFERENCES orgs(id) ON DELETE SET NULL ON UPDATE CASCADE,"
        "  email TEXT UNIQUE NOT NULL,"
        "  score INT CHECK (score >= 0),"
        "  meta TEXT,"
        "  created_at TEXT"
        ");"
        "CREATE TABLE locked_child (id INTEGER PRIMARY KEY, org_id INT REFERENCES orgs(id) ON DELETE RESTRICT);"
        "CREATE TABLE audit_log (id INTEGER PRIMARY KEY, entry TEXT);"
        "CREATE TRIGGER trg_member_skip BEFORE INSERT ON members WHEN NEW.email = 'bot@ignore' "
        "  BEGIN SELECT RAISE(IGNORE); END;"
        "CREATE TRIGGER trg_member_ins AFTER INSERT ON members "
        "  BEGIN INSERT INTO audit_log(entry) VALUES (printf('INS:%s:%d', NEW.email, NEW.score)); END;"
        "COMMIT;", NULL, NULL, NULL) == SQLITE_OK, "committed DDL migration");

    /* 3. INSERT RETURNING + UPSERT (ON CONFLICT DO UPDATE with excluded.*) + JSON1 + Date/Time */
    char sbuf[256];
    CHECK(query_text(db,
        "INSERT INTO orgs VALUES (1, 'Acme'), (2, 'Beta'), (3, 'Locked') RETURNING name;",
        sbuf, sizeof(sbuf)) == SQLITE_OK && strcmp(sbuf, "Acme") == 0, "INSERT RETURNING");

    CHECK(sqlite3_exec(db,
        "INSERT INTO members VALUES "
        "  (1, 1, 2, 'alice@acme', 100, '{\"role\":\"eng\",\"tier\":1}', datetime('2024-06-01 09:00:00', '+2 hours')),"
        "  (2, 1, 2, 'bob@acme',   150, '{\"role\":\"ops\",\"tier\":2}', datetime('2024-06-01 09:00:00', '+1 day')),"
        "  (3, 2, 1, 'carol@beta', 200, '{\"role\":\"lead\",\"tier\":3}', strftime('%Y-%m-%d %H:%M:%S', '2024-06-03 12:30:00')),"
        "  (4, 1, 2, 'bot@ignore',  10, '{}', '2024-06-01 00:00:00');",
        NULL, NULL, NULL) == SQLITE_OK, "seed members (bot skipped by BEFORE trigger)");

    CHECK(query_i64(db, "SELECT count(*) FROM members;", &cnt) == SQLITE_OK && cnt == 3, "3 members inserted");
    CHECK(query_i64(db, "SELECT count(*) FROM audit_log;", &cnt) == SQLITE_OK && cnt == 3, "3 audit rows from AFTER trigger");

    /* UPSERT with excluded.* and JSON1 json_set / json_patch + RETURNING */
    CHECK(query_text(db,
        "INSERT INTO members VALUES (99, 1, 2, 'alice@acme', 180, json_set('{\"role\":\"eng\"}', '$.tier', 5), '2024-06-05 00:00:00') "
        "ON CONFLICT(email) DO UPDATE SET score = excluded.score, meta = json_patch(members.meta, excluded.meta) "
        "RETURNING (meta ->> '$.role') || ':' || (meta ->> '$.tier') || ':' || score;",
        sbuf, sizeof(sbuf)) == SQLITE_OK && strcmp(sbuf, "eng:5:180") == 0, "UPSERT + json_set/patch + ->> + RETURNING");

    /* 4. Window functions (ROW_NUMBER, RANK, running SUM) */
    CHECK(query_text(db,
        "SELECT email || '#' || ROW_NUMBER() OVER (PARTITION BY org_id ORDER BY score DESC) || '=' || "
        "       SUM(score) OVER (PARTITION BY org_id ORDER BY score DESC) "
        "FROM members WHERE org_id = 1 ORDER BY score DESC LIMIT 1;",
        sbuf, sizeof(sbuf)) == SQLITE_OK && strcmp(sbuf, "alice@acme#1=180") == 0, "window functions");

    /* 5. FK ON UPDATE CASCADE, ON DELETE CASCADE, ON DELETE SET NULL, ON DELETE RESTRICT */
    CHECK(sqlite3_exec(db, "INSERT INTO locked_child VALUES (1, 3);", NULL, NULL, NULL) == SQLITE_OK, "locked child");
    CHECK(sqlite3_exec(db, "DELETE FROM orgs WHERE id = 3;", NULL, NULL, NULL) == SQLITE_CONSTRAINT, "FK ON DELETE RESTRICT");
    CHECK(sqlite3_exec(db, "UPDATE orgs SET id = 10 WHERE id = 1;", NULL, NULL, NULL) == SQLITE_OK, "FK ON UPDATE CASCADE");
    CHECK(query_i64(db, "SELECT count(*) FROM members WHERE org_id = 10;", &cnt) == SQLITE_OK && cnt == 2, "2 members cascaded to org 10");
    CHECK(sqlite3_exec(db, "DELETE FROM orgs WHERE id = 2;", NULL, NULL, NULL) == SQLITE_OK, "FK ON DELETE CASCADE + SET NULL");
    CHECK(query_i64(db, "SELECT count(*) FROM members;", &cnt) == SQLITE_OK && cnt == 2, "carol deleted by CASCADE");
    CHECK(query_i64(db, "SELECT count(*) FROM members WHERE backup_org_id IS NULL;", &cnt) == SQLITE_OK && cnt == 2,
          "backup_org_id set NULL by ON DELETE SET NULL");

    /* 6. TEMP table shadowing + ATTACH/DETACH cross-DB join + printf + strftime */
    CHECK(sqlite3_exec(db,
        "CREATE TEMP TABLE orgs (id INTEGER PRIMARY KEY, name TEXT);"
        "INSERT INTO temp.orgs VALUES (10, 'TempShadow');"
        "ATTACH DATABASE ':memory:' AS analytics;"
        "CREATE TABLE analytics.weights (org_id INT, mult INT);"
        "INSERT INTO analytics.weights VALUES (10, 3);",
        NULL, NULL, NULL) == SQLITE_OK, "TEMP + ATTACH setup");

    CHECK(query_text(db,
        "SELECT printf('%s|%s|%d|%s', t.name, m.name, SUM(mb.score) * w.mult, strftime('%Y', MAX(mb.created_at))) "
        "FROM orgs t "
        "JOIN main.orgs m ON t.id = m.id "
        "JOIN main.members mb ON mb.org_id = m.id "
        "JOIN analytics.weights w ON w.org_id = m.id "
        "GROUP BY t.name, m.name, w.mult;",
        sbuf, sizeof(sbuf)) == SQLITE_OK && strcmp(sbuf, "TempShadow|Acme|990|2024") == 0,
        "TEMP shadow + cross-DB ATTACH join + printf + strftime");

    CHECK(sqlite3_exec(db, "DETACH DATABASE analytics;", NULL, NULL, NULL) == SQLITE_OK, "DETACH");

    sqlite3_close(db);
    printf("  [PASS] Suite 8: Real-App ORM End-to-End Workflow (Tx DDL, FK actions, CHECK, UPSERT, RETURNING, Windows, Triggers, TEMP, ATTACH, JSON1, Date/Time, printf)\n");
    return 1;
}

/* =========================================================================
 * Suite 9: SQLite parity (recursive CTEs, WITH before DML, UTF-8 functions,
 * integrity_check, WITHOUT ROWID, ANALYZE). Expected values are SQLite 3.51.0's.
 * ========================================================================= */

/* All rows of `sql`: columns joined by ',' and rows by ';' (NULL as "NULL"). */
static int query_rows(sqlite3 *db, const char *sql, char *buf, size_t cap) {
    buf[0] = '\0';
    sqlite3_stmt *st = NULL;
    int rc = sqlite3_prepare_v2(db, sql, -1, &st, NULL);
    if (rc != SQLITE_OK) return rc;
    size_t used = 0;
    bool first_row = true;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        int n = sqlite3_column_count(st);
        for (int i = 0; i < n; i++) {
            const char *sep = (i > 0) ? "," : (first_row ? "" : ";");
            const unsigned char *t = sqlite3_column_text(st, i);
            int w = snprintf(buf + used, cap - used, "%s%s", sep, t ? (const char *)t : "NULL");
            if (w < 0 || (size_t)w >= cap - used) { sqlite3_finalize(st); return SQLITE_TOOBIG; }
            used += (size_t)w;
        }
        first_row = false;
    }
    sqlite3_finalize(st);
    return rc == SQLITE_DONE ? SQLITE_OK : rc;
}

#define CHECK_ROWS(db, sql, want) do { \
    char got_[1024]; \
    int qrc_ = query_rows((db), (sql), got_, sizeof(got_)); \
    if (qrc_ != SQLITE_OK || strcmp(got_, (want)) != 0) { \
        fprintf(stderr, "  [FAIL] %s:%d: %s\n    want: %s\n    got:  %s (rc=%d %s)\n", __FILE__, __LINE__, \
                (sql), (want), got_, qrc_, sqlite3_errmsg(db)); \
        g_fail++; \
        return 0; \
    } \
} while (0)

/* `sql` fails (at prepare or step) with message `want`. */
#define CHECK_ERR(db, sql, want) do { \
    char *em_ = NULL; \
    int erc_ = sqlite3_exec((db), (sql), NULL, NULL, &em_); \
    bool ok_ = (erc_ != SQLITE_OK && em_ && strcmp(em_, (want)) == 0); \
    if (!ok_) { \
        fprintf(stderr, "  [FAIL] %s:%d: %s\n    want error: %s\n    got: rc=%d %s\n", __FILE__, __LINE__, \
                (sql), (want), erc_, em_ ? em_ : "(none)"); \
        sqlite3_free(em_); \
        g_fail++; \
        return 0; \
    } \
    sqlite3_free(em_); \
} while (0)

static int test_replace_keys(sqlite3 *db) {
    CHECK(sqlite3_exec(db,
        "CREATE TABLE r_plain(id INTEGER PRIMARY KEY,v);"
        "CREATE TABLE r_key(k TEXT COLLATE NOCASE,n INTEGER,v,PRIMARY KEY(k,n)) WITHOUT ROWID;"
        "CREATE TABLE r_nullable(k TEXT UNIQUE,v);"
        "INSERT INTO r_plain VALUES(9,1);"
        "BEGIN; REPLACE INTO r_key VALUES('Alpha',7,1);"
        "REPLACE INTO r_key VALUES('ALPHA',7,2);"
        "SAVEPOINT undo; REPLACE INTO r_key VALUES('alpha',7,3);"
        "ROLLBACK TO undo; RELEASE undo; COMMIT;",
        NULL, NULL, NULL) == SQLITE_OK, "replace composite key and roll back savepoint");
    CHECK(sqlite3_last_insert_rowid(db) == 9, "private rowid remains invisible");
    CHECK_ROWS(db, "SELECT k,n,v FROM r_key WHERE k='alpha' AND n=7", "ALPHA,7,2");
    CHECK(sqlite3_exec(db,
        "BEGIN; INSERT INTO r_nullable VALUES(NULL,1); INSERT INTO r_nullable VALUES(NULL,2);"
        "INSERT INTO r_nullable VALUES('A',3); REPLACE INTO r_nullable VALUES('A',4); COMMIT;",
        NULL, NULL, NULL) == SQLITE_OK, "single nullable unique index");
    CHECK_ROWS(db, "SELECT rowid,v FROM r_nullable ORDER BY rowid", "1,1;2,2;4,4");
    CHECK_ROWS(db, "SELECT rowid,v FROM r_nullable WHERE k='A'", "4,4");

    sqlite3 *other = NULL;
    CHECK(sqlite3_open(sqlite3_db_filename(db, "main"), &other) == SQLITE_OK, "open second writer");
    sqlite3_extended_result_codes(other, 1);
    const char *sql[] = {"BEGIN; REPLACE INTO r_plain VALUES(9,10)",
                         "BEGIN; REPLACE INTO r_key VALUES('alpha',7,11)"};
    for (int i = 0; i < 2; i++) {
        CHECK(sqlite3_exec(db, sql[i], NULL, NULL, NULL) == SQLITE_OK &&
              sqlite3_exec(other, sql[i], NULL, NULL, NULL) == SQLITE_OK, "independent uncommitted replacements");
        CHECK(sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) == SQLITE_OK, "first writer commits");
        CHECK(sqlite3_exec(other, "COMMIT", NULL, NULL, NULL) == SQLITE_BUSY_SNAPSHOT,
              "stale replacement conflicts at commit");
        CHECK(sqlite3_exec(other, "ROLLBACK", NULL, NULL, NULL) == SQLITE_OK, "roll back stale writer");
    }
    sqlite3_close(other);
    CHECK_ROWS(db, "SELECT v FROM r_key WHERE k='ALPHA' AND n=7", "11");
    CHECK_ROWS(db, "SELECT v FROM r_plain WHERE id=9", "10");
    CHECK(sqlite3_exec(db, "DROP TABLE r_plain; DROP TABLE r_key; DROP TABLE r_nullable",
          NULL, NULL, NULL) == SQLITE_OK, "drop replacement tables");
    return 1;
}

static int test_integer_expressions(sqlite3 *db) {
    sqlite3_stmt *st = NULL;
    CHECK(sqlite3_exec(db,
          "CREATE TABLE arithmetic(id INTEGER PRIMARY KEY, a, v INTEGER);"
          "INSERT INTO arithmetic VALUES (1,5,1),(2,NULL,2),(3,1.25,3),(4,'9',4),"
          "(5,9223372036854775807,5);"
          "CREATE TABLE selected(k);",
          NULL, NULL, NULL) == SQLITE_OK, "create dynamic arithmetic inputs");
    CHECK(sqlite3_prepare_v2(db, "UPDATE arithmetic SET v=(a+?1)*2 WHERE id BETWEEN 1 AND 5",
          -1, &st, NULL) == SQLITE_OK, "prepare arithmetic write");
    CHECK(sqlite3_bind_int(st, 1, 1) == SQLITE_OK && sqlite3_step(st) == SQLITE_DONE &&
          sqlite3_changes(db) == 5, "compute integer and mixed arithmetic");
    CHECK_ROWS(db, "SELECT id,typeof(v) FROM arithmetic ORDER BY id",
               "1,integer;2,null;3,real;4,integer;5,real");
    CHECK_ROWS(db, "SELECT v FROM arithmetic WHERE id=1", "12");
    sqlite3_reset(st);
    CHECK(sqlite3_bind_text(st, 1, "0.25", -1, SQLITE_STATIC) == SQLITE_OK &&
          sqlite3_step(st) == SQLITE_DONE, "non-integer parameter fallback");
    sqlite3_finalize(st);
    CHECK_ROWS(db, "SELECT v FROM arithmetic WHERE id=1", "10.5");
    CHECK(sqlite3_exec(db, "INSERT INTO selected SELECT id FROM arithmetic WHERE (a&3)=(id|0)",
          NULL, NULL, NULL) == SQLITE_OK, "nested integer predicate with text and NULL fallback");
    CHECK_ROWS(db, "SELECT k FROM selected ORDER BY k", "1");
    CHECK(sqlite3_exec(db,
          "UPDATE arithmetic SET v=10/(id-3);"
          "UPDATE arithmetic SET v=id+1+2+3+4+5+6+7 WHERE id=4",
          NULL, NULL, NULL) == SQLITE_OK, "zero division and large expression fallback");
    CHECK_ROWS(db, "SELECT id,coalesce(v,99) FROM arithmetic ORDER BY id",
               "1,-5;2,-10;3,99;4,32;5,5");
    CHECK(sqlite3_exec(db, "DROP TABLE arithmetic; DROP TABLE selected", NULL, NULL, NULL)
          == SQLITE_OK, "drop arithmetic tables");
    return 1;
}

static int test_modify_ranges(sqlite3 *db) {
    CHECK(sqlite3_exec(db,
        "CREATE TABLE mods(id INTEGER PRIMARY KEY,k TEXT COLLATE NOCASE UNIQUE,n INT,a INT NOT NULL,b INT,p BLOB);"
        "CREATE INDEX mods_n ON mods(n DESC);"
        "INSERT INTO mods VALUES (1,'A',1,10,11,NULL),(2,'B',3,20,21,zeroblob(900)),"
        "(3,'C',3,30,31,NULL),(4,'D',4,40,41,NULL);"
        "UPDATE mods SET a=b,b=a WHERE n BETWEEN 3 AND 4",
        NULL, NULL, NULL) == SQLITE_OK && sqlite3_changes(db) == 3,
        "nonunique descending range and simultaneous assignments");
    CHECK_ROWS(db, "SELECT id,a,b FROM mods ORDER BY id", "1,10,11;2,21,20;3,31,30;4,41,40");
    CHECK(sqlite3_exec(db, "UPDATE mods SET b=b+1 WHERE k='b'", NULL, NULL, NULL) == SQLITE_OK &&
          sqlite3_changes(db) == 1, "collated unique lookup");
    CHECK_ROWS(db, "SELECT b,length(p) FROM mods WHERE id=2", "21,900");
    CHECK(sqlite3_exec(db, "BEGIN", NULL, NULL, NULL) == SQLITE_OK, "begin modification");
    CHECK_ERR(db, "UPDATE mods SET a=10/(id-3) WHERE id BETWEEN 1 AND 4", "NOT NULL constraint failed: mods.a");
    CHECK_ROWS(db, "SELECT id,a FROM mods ORDER BY id", "1,10;2,21;3,31;4,41");
    CHECK(sqlite3_exec(db, "DELETE FROM mods WHERE n BETWEEN 4 AND 1", NULL, NULL, NULL) == SQLITE_OK &&
          sqlite3_changes(db) == 0, "reversed index range");
    CHECK(sqlite3_exec(db, "DELETE FROM mods WHERE n BETWEEN 2 AND 3", NULL, NULL, NULL) == SQLITE_OK &&
          sqlite3_changes(db) == 2, "delete while scanning index");
    CHECK_ROWS(db, "SELECT id FROM mods WHERE n BETWEEN 1 AND 4 ORDER BY id", "1;4");
    CHECK(sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL) == SQLITE_OK, "restore deleted rows");
    CHECK(sqlite3_exec(db,
          "BEGIN; UPDATE mods SET a=100 WHERE n BETWEEN 2 AND 3; SAVEPOINT after_first;"
          "UPDATE mods SET a=100 WHERE n BETWEEN 2 AND 3",
          NULL, NULL, NULL) == SQLITE_OK && sqlite3_changes(db) == 2,
          "identical private updates still count");
    CHECK(sqlite3_exec(db,
          "UPDATE mods SET a=101,p='different' WHERE id=2; ROLLBACK TO after_first; RELEASE after_first",
          NULL, NULL, NULL) == SQLITE_OK, "restore private updates");
    CHECK_ROWS(db, "SELECT a,length(p) FROM mods WHERE id=2", "100,900");
    CHECK(sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL) == SQLITE_OK, "rollback private updates");

    sqlite3_stmt *st = NULL;
    CHECK(sqlite3_prepare_v2(db, "UPDATE mods SET b=?1 WHERE id=?2", -1, &st, NULL) == SQLITE_OK,
          "prepare update");
    CHECK(sqlite3_bind_int(st, 1, 51) == SQLITE_OK && sqlite3_bind_int(st, 2, 1) == SQLITE_OK &&
          sqlite3_step(st) == SQLITE_DONE, "point update");
    sqlite3_reset(st);
    CHECK(sqlite3_bind_text(st, 2, "2", -1, SQLITE_STATIC) == SQLITE_OK &&
          sqlite3_step(st) == SQLITE_DONE, "rebind with conversion");
    sqlite3_reset(st);
    CHECK(sqlite3_exec(db, "CREATE INDEX mods_b ON mods(b)", NULL, NULL, NULL) == SQLITE_OK, "index SET column");
    CHECK(sqlite3_bind_int(st, 1, 52) == SQLITE_OK && sqlite3_bind_int(st, 2, 3) == SQLITE_OK &&
          sqlite3_step(st) == SQLITE_DONE, "index invalidates update plan");
    sqlite3_finalize(st);
    CHECK_ROWS(db, "SELECT id FROM mods WHERE b BETWEEN 51 AND 52 ORDER BY id", "1;2;3");

    sqlite3 *other = NULL;
    CHECK(sqlite3_open(sqlite3_db_filename(db, "main"), &other) == SQLITE_OK, "open phantom writer");
    CHECK(sqlite3_exec(db,
        "BEGIN; UPDATE mods SET a=1 WHERE n BETWEEN 7 AND 10; UPDATE mods SET a=2 WHERE id=1",
        NULL, NULL, NULL) == SQLITE_OK, "empty predicate then write");
    CHECK(sqlite3_exec(other, "INSERT INTO mods VALUES(5,'E',8,50,51,NULL)", NULL, NULL, NULL) == SQLITE_OK,
          "commit phantom");
    CHECK(sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) != SQLITE_OK &&
          sqlite3_extended_errcode(db) == SQLITE_BUSY_SNAPSHOT, "empty index range tracks phantoms");
    CHECK(sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL) == SQLITE_OK, "rollback after phantom");
    CHECK(sqlite3_exec(db, "BEGIN; UPDATE mods SET a=a WHERE id=1; UPDATE mods SET a=a WHERE id=1",
          NULL, NULL, NULL) == SQLITE_OK && sqlite3_changes(db) == 1, "snapshot no-op still writes");
    CHECK(sqlite3_exec(other, "UPDATE mods SET a=500 WHERE id=1", NULL, NULL, NULL) == SQLITE_OK,
          "commit concurrent change to same row");
    CHECK(sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) != SQLITE_OK &&
          sqlite3_extended_errcode(db) == SQLITE_BUSY_SNAPSHOT, "snapshot no-op preserves write conflict");
    CHECK(sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL) == SQLITE_OK, "rollback after no-op conflict");
    sqlite3_close(other);
    CHECK(sqlite3_exec(db, "DROP TABLE mods", NULL, NULL, NULL) == SQLITE_OK, "drop modification table");
    return 1;
}

static int test_bulk_unique_writes(sqlite3 *db) {
    const char *replace = "REPLACE INTO bulk_out SELECT * FROM bulk_src";
    CHECK(sqlite3_exec(db,
        "CREATE TABLE bulk_src(a INTEGER,b INTEGER,v TEXT);"
        "CREATE TABLE bulk_out(a INTEGER UNIQUE,b INTEGER UNIQUE,v TEXT NOT NULL);"
        "CREATE INDEX bulk_v ON bulk_out(v DESC);"
        "WITH RECURSIVE r(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM r WHERE i<256) "
        "INSERT INTO bulk_src SELECT i,i+1000,'new' FROM r;"
        "INSERT INTO bulk_out VALUES(1,-1,'one'),(-2,1002,'two'),(3,1003,'three');"
        "BEGIN; SAVEPOINT before_copy",
        NULL, NULL, NULL) == SQLITE_OK, "prepare overlapping unique keys");
    CHECK(sqlite3_exec(db, replace, NULL, NULL, NULL) == SQLITE_OK && sqlite3_changes(db) == 256 &&
          sqlite3_last_insert_rowid(db) == 259, "replace complete key set from old maximum");
    CHECK_ROWS(db, "SELECT count(*),min(rowid),max(rowid) FROM bulk_out", "256,4,259");
    CHECK_ROWS(db, "SELECT rowid,v FROM bulk_out WHERE b=1002", "5,new");
    CHECK(sqlite3_exec(db, "ROLLBACK TO before_copy; RELEASE before_copy; COMMIT",
          NULL, NULL, NULL) == SQLITE_OK, "restore table and index roots");
    CHECK_ROWS(db, "SELECT rowid,a FROM bulk_out WHERE v='two'", "2,-2");

    CHECK(sqlite3_exec(db, "UPDATE bulk_src SET v=NULL WHERE a=128", NULL, NULL, NULL) == SQLITE_OK,
          "add late constraint error");
    CHECK_ERR(db, replace, "NOT NULL constraint failed: bulk_out.v");
    CHECK_ROWS(db, "SELECT rowid,a FROM bulk_out ORDER BY rowid", "1,1;2,-2;3,3");
    CHECK(sqlite3_exec(db, "UPDATE bulk_src SET v='new'; BEGIN", NULL, NULL, NULL) == SQLITE_OK,
          "restore valid source");
    CHECK(sqlite3_exec(db, replace, NULL, NULL, NULL) == SQLITE_OK, "stage complete replacement");
    sqlite3 *other = NULL;
    CHECK(sqlite3_open(sqlite3_db_filename(db, "main"), &other) == SQLITE_OK, "open overlapping writer");
    CHECK(sqlite3_exec(other, "UPDATE bulk_out SET v='changed' WHERE a=1", NULL, NULL, NULL) == SQLITE_OK,
          "write an old row concurrently");
    CHECK(sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) != SQLITE_OK &&
          sqlite3_extended_errcode(db) == SQLITE_BUSY_SNAPSHOT, "old row change conflicts with replacement");
    CHECK(sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL) == SQLITE_OK, "rollback stale bulk write");
    sqlite3_close(other);
    CHECK_ROWS(db, "SELECT v FROM bulk_out WHERE a=1", "changed");

    CHECK(sqlite3_exec(db, "INSERT INTO bulk_out VALUES(999,1999,'keep')", NULL, NULL, NULL) == SQLITE_OK &&
          sqlite3_exec(db, replace, NULL, NULL, NULL) == SQLITE_OK, "incomplete key coverage");
    CHECK_ROWS(db, "SELECT count(*),min(rowid),max(rowid) FROM bulk_out", "257,4,260");
    CHECK_ROWS(db, "SELECT rowid,v FROM bulk_out WHERE b=1999", "4,keep");
    CHECK(sqlite3_exec(db,
          "DELETE FROM bulk_out; INSERT INTO bulk_src VALUES(1,1003,'last');",
          NULL, NULL, NULL) == SQLITE_OK, "duplicate incoming keys");
    CHECK(sqlite3_exec(db, "INSERT INTO bulk_out SELECT * FROM bulk_src", NULL, NULL, NULL) == SQLITE_CONSTRAINT,
          "mixed bulk and standard probes detect duplicate");
    CHECK_ROWS(db, "SELECT count(*) FROM bulk_out", "0");
    CHECK(sqlite3_exec(db, replace, NULL, NULL, NULL) == SQLITE_OK, "one replacement deletes two earlier rows");
    CHECK_ROWS(db, "SELECT count(*),max(rowid) FROM bulk_out", "255,257");
    CHECK_ROWS(db, "SELECT a,v FROM bulk_out WHERE b=1003", "1,last");
    CHECK(sqlite3_exec(db, "DROP TABLE bulk_out; DROP TABLE bulk_src", NULL, NULL, NULL) == SQLITE_OK,
          "drop bulk write tables");
    return 1;
}

static int test_integer_record_edit(sqlite3 *db) {
    CHECK(sqlite3_exec(db,
          "CREATE TABLE edited(id INTEGER PRIMARY KEY,a BLOB,v,b BLOB);"
          "INSERT INTO edited VALUES (1,zeroblob(900),zeroblob(600),x'005500');"
          "ALTER TABLE edited ADD COLUMN tail INTEGER DEFAULT 7;"
          "UPDATE edited SET tail=20000000;"
          "BEGIN",
          NULL, NULL, NULL) == SQLITE_OK, "append an integer to an older record");
    sqlite3_stmt *write = NULL, *read = NULL;
    CHECK(sqlite3_prepare_v2(db, "UPDATE edited SET v=?1 WHERE id=1", -1, &write, NULL) == SQLITE_OK &&
          sqlite3_prepare_v2(db, "SELECT length(a),v,b,tail FROM edited", -1, &read, NULL) == SQLITE_OK,
          "prepare integer field changes");
    const int64_t values[] = {0, 1, -1, 127, -128, 128, -32768, 32768, -8388608, 8388608,
                              INT32_MIN, 2147483648LL, -140737488355328LL, 140737488355328LL,
                              INT64_MIN, INT64_MAX, 1, 0};
    for (size_t i = 0; i < sizeof(values) / sizeof(values[0]); i++) {
        CHECK(sqlite3_bind_int64(write, 1, values[i]) == SQLITE_OK &&
              sqlite3_step(write) == SQLITE_DONE && sqlite3_changes(db) == 1, "change integer width");
        sqlite3_reset(write);
        CHECK(sqlite3_step(read) == SQLITE_ROW && sqlite3_column_int(read, 0) == 900 &&
              sqlite3_column_type(read, 1) == SQLITE_INTEGER && sqlite3_column_int64(read, 1) == values[i] &&
              sqlite3_column_bytes(read, 2) == 3 && !memcmp(sqlite3_column_blob(read, 2), "\0U\0", 3) &&
              sqlite3_column_int64(read, 3) == 20000000, "preserve integer and surrounding payloads");
        sqlite3_reset(read);
    }
    sqlite3_finalize(write);
    sqlite3_finalize(read);
    CHECK(sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) == SQLITE_OK, "commit edited records");
    CHECK_ROWS(db, "SELECT length(a),v,hex(b),tail FROM edited", "900,0,005500,20000000");
    CHECK(sqlite3_exec(db, "DROP TABLE edited", NULL, NULL, NULL) == SQLITE_OK, "drop edited records");
    return 1;
}

static int test_insert_record_copy(sqlite3 *db) {
    CHECK(sqlite3_exec(db,
        "CREATE TABLE old_rows(k,p BLOB);"
        "CREATE TABLE new_rows(k INTEGER UNIQUE,p BLOB,v INTEGER NOT NULL DEFAULT 9);"
        "INSERT INTO old_rows VALUES(1,zeroblob(800));"
        "ALTER TABLE old_rows ADD COLUMN v INTEGER DEFAULT 3;"
        "BEGIN; INSERT INTO old_rows VALUES(2,x'0055',4),('003',x'5F',5),(4,x'22',NULL);"
        "REPLACE INTO new_rows SELECT * FROM old_rows",
        NULL, NULL, NULL) == SQLITE_OK && sqlite3_changes(db) == 4,
        "copy complete records with ALTER, affinity, and default fallbacks");
    CHECK(sqlite3_exec(db, "DELETE FROM old_rows; COMMIT", NULL, NULL, NULL) == SQLITE_OK,
          "discard source before commit");
    CHECK_ROWS(db, "SELECT k,typeof(k),length(p),v FROM new_rows ORDER BY k",
               "1,integer,800,3;2,integer,2,4;3,integer,1,5;4,integer,1,9");
    CHECK_ROWS(db, "SELECT hex(p) FROM new_rows WHERE k=2", "0055");
    CHECK(sqlite3_exec(db,
          "INSERT INTO old_rows VALUES (2,zeroblob(1200),7);"
          "REPLACE INTO new_rows SELECT * FROM old_rows",
          NULL, NULL, NULL) == SQLITE_OK, "copy with unique conflict");
    CHECK_ROWS(db, "SELECT rowid,length(p),v FROM new_rows WHERE k=2", "5,1200,7");
    CHECK(sqlite3_exec(db, "INSERT INTO old_rows VALUES(5,x'20',0);"
                          "CREATE TABLE with_default(k,p,v,d INT DEFAULT 65536);"
                          "INSERT INTO with_default(k,p,v) SELECT * FROM old_rows",
          NULL, NULL, NULL) == SQLITE_OK, "append integer default to a copied record");
    CHECK_ROWS(db, "SELECT k,length(p),v,d FROM with_default ORDER BY k", "2,1200,7,65536;5,1,0,65536");
    CHECK(sqlite3_exec(db, "DROP TABLE with_default", NULL, NULL, NULL) == SQLITE_OK, "drop default table");
    CHECK(sqlite3_exec(db, "DROP TABLE old_rows; DROP TABLE new_rows", NULL, NULL, NULL)
          == SQLITE_OK, "drop copy tables");
    return 1;
}

static int test_insert_select(sqlite3 *db) {
    CHECK(sqlite3_exec(db,
        "CREATE TABLE src_copy(x TEXT,y BLOB);"
        "CREATE TABLE dst_copy(k INTEGER UNIQUE,b BLOB,d TEXT DEFAULT 'D');"
        "INSERT INTO src_copy VALUES('1',x'00FF'),('02',x'AA');"
        "BEGIN; INSERT INTO src_copy VALUES('3',x'01'),('02',x'FF');"
        "INSERT INTO dst_copy(k,b) VALUES(4,x'00');",
        NULL, NULL, NULL) == SQLITE_OK, "prepare streaming projection");
    CHECK_ERR(db, "INSERT INTO dst_copy(k,b) SELECT * FROM src_copy", "UNIQUE constraint failed: dst_copy.k");
    CHECK_ROWS(db, "SELECT k FROM dst_copy", "4");
    CHECK(sqlite3_exec(db,
        "INSERT OR IGNORE INTO dst_copy(b,k) SELECT s.y,s.x FROM src_copy s WHERE s.x BETWEEN '0' AND '3';",
        NULL, NULL, NULL) == SQLITE_OK && sqlite3_changes(db) == 3,
        "project uncommitted rows with filtering and ignore");
    CHECK_ROWS(db, "SELECT k,hex(b),d FROM dst_copy ORDER BY k", "1,00FF,D;2,AA,D;3,01,D;4,00,D");
    CHECK(sqlite3_exec(db, "REPLACE INTO dst_copy(k,b) SELECT * FROM src_copy; COMMIT",
          NULL, NULL, NULL) == SQLITE_OK, "replace from independent table");
    CHECK_ROWS(db, "SELECT k,hex(b),d FROM dst_copy ORDER BY k", "1,00FF,D;2,FF,D;3,01,D;4,00,D");
    CHECK(sqlite3_exec(db,
          "BEGIN; DELETE FROM dst_copy; INSERT INTO dst_copy(k) VALUES(2); SAVEPOINT before_ignore;"
          "INSERT OR IGNORE INTO dst_copy(k,b) SELECT * FROM src_copy",
          NULL, NULL, NULL) == SQLITE_OK && sqlite3_changes(db) == 2 &&
          sqlite3_last_insert_rowid(db) == 3, "ignored conflicts do not consume generated ids");
    CHECK_ROWS(db, "SELECT rowid,k FROM dst_copy ORDER BY rowid", "1,2;2,1;3,3");
    CHECK(sqlite3_exec(db,
          "ROLLBACK TO before_ignore; RELEASE before_ignore;"
          "INSERT OR IGNORE INTO dst_copy(k,b) SELECT * FROM src_copy; COMMIT",
          NULL, NULL, NULL) == SQLITE_OK && sqlite3_last_insert_rowid(db) == 3,
          "rollback restores generated id sequence");
    CHECK(sqlite3_exec(db, "BEGIN; INSERT INTO dst_copy(b) SELECT y FROM src_copy",
          NULL, NULL, NULL) == SQLITE_OK && sqlite3_last_insert_rowid(db) == 7,
          "generate fresh ids across statements");
    sqlite3 *other = NULL;
    CHECK(sqlite3_open(sqlite3_db_filename(db, "main"), &other) == SQLITE_OK, "open second writer");
    CHECK(sqlite3_exec(other, "INSERT INTO dst_copy(k) VALUES(4)", NULL, NULL, NULL) == SQLITE_OK &&
          sqlite3_last_insert_rowid(other) == 4, "concurrent generated id");
    CHECK(sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) != SQLITE_OK &&
          sqlite3_extended_errcode(db) == SQLITE_BUSY_SNAPSHOT, "concurrent generated id conflicts");
    CHECK(sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL) == SQLITE_OK, "rollback stale generation");
    sqlite3_close(other);
    CHECK_ROWS(db, "SELECT rowid,k FROM dst_copy ORDER BY rowid", "1,2;2,1;3,3;4,4");
    CHECK(sqlite3_exec(db, "INSERT INTO src_copy SELECT * FROM src_copy",
          NULL, NULL, NULL) == SQLITE_OK && sqlite3_changes(db) == 4, "self insert uses original source");
    CHECK(sqlite3_exec(db, "DROP TABLE src_copy; DROP TABLE dst_copy",
          NULL, NULL, NULL) == SQLITE_OK, "drop projection tables");
    return 1;
}

static int test_prepared_writes(sqlite3 *db) {
    sqlite3_stmt *ins = NULL;
    CHECK(sqlite3_exec(db,
        "CREATE TABLE bind_rows(id INTEGER PRIMARY KEY, k TEXT, n INTEGER NOT NULL DEFAULT 8);"
        "CREATE TABLE audit_rows(id);", NULL, NULL, NULL) == SQLITE_OK, "create bound row tables");
    CHECK(sqlite3_prepare_v2(db, "INSERT OR IGNORE INTO bind_rows(k,id) VALUES(?2,?1)",
          -1, &ins, NULL) == SQLITE_OK, "prepare mapped insert");
    CHECK(sqlite3_bind_text(ins, 2, "alpha", -1, SQLITE_STATIC) == SQLITE_OK, "bind key");
    CHECK(sqlite3_step(ins) == SQLITE_DONE && sqlite3_changes(db) == 1 &&
          sqlite3_last_insert_rowid(db) == 1, "insert with default");
    sqlite3_reset(ins);
    CHECK(sqlite3_exec(db, "CREATE UNIQUE INDEX u_bind ON bind_rows(k)", NULL, NULL, NULL) == SQLITE_OK,
          "add index after first step");
    CHECK(sqlite3_step(ins) == SQLITE_DONE && sqlite3_changes(db) == 0 &&
          sqlite3_last_insert_rowid(db) == 1, "new index visible on reset");
    sqlite3_reset(ins);
    CHECK(sqlite3_exec(db, "BEGIN; DROP INDEX u_bind;", NULL, NULL, NULL) == SQLITE_OK, "drop index in transaction");
    CHECK(sqlite3_step(ins) == SQLITE_DONE && sqlite3_changes(db) == 1, "index absent in transaction");
    sqlite3_reset(ins);
    CHECK(sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL) == SQLITE_OK, "restore index");
    CHECK(sqlite3_step(ins) == SQLITE_DONE && sqlite3_changes(db) == 0, "restored index visible on reset");
    sqlite3_reset(ins);
    CHECK(sqlite3_exec(db,
        "CREATE TRIGGER bind_audit AFTER INSERT ON bind_rows BEGIN "
        "INSERT INTO audit_rows VALUES(new.id); END;", NULL, NULL, NULL) == SQLITE_OK, "add trigger");
    CHECK(sqlite3_bind_text(ins, 1, "12", -1, SQLITE_STATIC) == SQLITE_OK &&
          sqlite3_bind_int(ins, 2, 31) == SQLITE_OK && sqlite3_step(ins) == SQLITE_DONE,
          "rebind with different types");
    sqlite3_finalize(ins);
    CHECK_ROWS(db, "SELECT id,k,n,typeof(k) FROM bind_rows ORDER BY id", "1,alpha,8,text;12,31,8,text");
    CHECK_ROWS(db, "SELECT id FROM audit_rows", "12");
    CHECK(sqlite3_exec(db, "DROP TRIGGER bind_audit", NULL, NULL, NULL) == SQLITE_OK, "drop trigger");
    CHECK(sqlite3_prepare_v2(db, "REPLACE INTO bind_rows VALUES(?1,'beta',?2)", -1, &ins, NULL) == SQLITE_OK,
          "prepare replacement with literal");
    CHECK(sqlite3_bind_int(ins, 1, 12) == SQLITE_OK && sqlite3_step(ins) == SQLITE_DONE, "replace with NULL default");
    sqlite3_reset(ins);
    CHECK(sqlite3_bind_text(ins, 1, "bad", -1, SQLITE_STATIC) == SQLITE_OK &&
          sqlite3_step(ins) == SQLITE_MISMATCH, "reject non-integer primary key");
    sqlite3_finalize(ins);
    CHECK_ROWS(db, "SELECT id,k,n FROM bind_rows ORDER BY id", "1,alpha,8;12,beta,8");
    CHECK(sqlite3_exec(db, "DROP TABLE bind_rows; DROP TABLE audit_rows", NULL, NULL, NULL) == SQLITE_OK,
          "drop bound row tables");
    return 1;
}

static int check_index_build(sqlite3 *db) {
    CHECK(sqlite3_exec(db,
        "CREATE TABLE ib(id INTEGER PRIMARY KEY, k TEXT, v INT);"
        "INSERT INTO ib VALUES(1,'one',1),(2,'two',2),(3,NULL,2),(4,NULL,3);",
        NULL, NULL, NULL) == SQLITE_OK, "seed index build");
    CHECK_ERR(db, "CREATE UNIQUE INDEX ib_v ON ib(v)", "UNIQUE constraint failed: ib.v");
    CHECK(sqlite3_exec(db,
        "CREATE INDEX ib_v ON ib(v DESC);"
        "BEGIN; INSERT INTO ib VALUES(5,'five',4);"
        "SAVEPOINT before_build; CREATE UNIQUE INDEX ib_k ON ib(k);"
        "SAVEPOINT after_build; UPDATE ib SET k='changed' WHERE id=5;"
        "DROP INDEX ib_k; ROLLBACK TO after_build;",
        NULL, NULL, NULL) == SQLITE_OK, "restore built index through savepoint replay");
    CHECK_ROWS(db, "SELECT id FROM ib WHERE k='five'", "5");
    CHECK_ERR(db, "INSERT INTO ib VALUES(6,'five',5)", "UNIQUE constraint failed: ib.k");
    CHECK(sqlite3_exec(db,
        "ROLLBACK TO before_build; INSERT INTO ib VALUES(6,'five',5);",
        NULL, NULL, NULL) == SQLITE_OK, "rollback removes the index and its constraint");
    CHECK_ERR(db, "CREATE UNIQUE INDEX ib_k ON ib(k)", "UNIQUE constraint failed: ib.k");
    CHECK(sqlite3_exec(db,
        "DELETE FROM ib WHERE id=6; CREATE UNIQUE INDEX ib_k ON ib(k);"
        "UPDATE ib SET k='six' WHERE id=5; DELETE FROM ib WHERE id=1;"
        "INSERT INTO ib VALUES(7,'seven',7); COMMIT;",
        NULL, NULL, NULL) == SQLITE_OK, "DML on a staged index");
    CHECK_ROWS(db, "SELECT id FROM ib WHERE k='six'", "5");
    CHECK_ROWS(db, "SELECT count(*) FROM ib WHERE k IS NULL", "2");
    CHECK_ROWS(db, "PRAGMA integrity_check", "ok");
    CHECK(sqlite3_exec(db,
        "BEGIN; DELETE FROM ib; INSERT INTO ib VALUES(10,'ten',10);"
        "CREATE INDEX ib_pair ON ib(k,v); COMMIT;"
        "BEGIN; CREATE UNIQUE INDEX ib_fresh ON ib(v); DELETE FROM ib;"
        "INSERT INTO ib VALUES(11,'eleven',11); COMMIT;",
        NULL, NULL, NULL) == SQLITE_OK, "truncate before and after CREATE INDEX");
    CHECK_ROWS(db, "SELECT id FROM ib WHERE v=11", "11");
    CHECK(sqlite3_exec(db,
        "CREATE TABLE enc(id INTEGER PRIMARY KEY, b BLOB, t TEXT COLLATE NOCASE, u TEXT COLLATE RTRIM);"
        "INSERT INTO enc VALUES(1,x'41','Ab','x  '),(2,x'4100','Az','x'),"
        "(3,x'4100ff','a','X'),(4,x'','B',' y');"
        "CREATE UNIQUE INDEX enc_blob ON enc(b DESC);"
        "CREATE UNIQUE INDEX enc_text ON enc(t, u DESC);"
        "INSERT INTO enc VALUES(5,x'410000','aB',' x');",
        NULL, NULL, NULL) == SQLITE_OK, "escaped and collated keys");
    CHECK_ROWS(db, "SELECT id FROM enc ORDER BY b DESC", "3;5;2;1;4");
    CHECK_ROWS(db, "SELECT id FROM enc WHERE b=x'4100'", "2");
    CHECK_ERR(db, "INSERT INTO enc VALUES(6,x'ff','ab','x')",
              "UNIQUE constraint failed: enc.t, enc.u");
    CHECK_ERR(db, "INSERT INTO enc VALUES(7,x'410000','z','x')",
              "UNIQUE constraint failed: enc.b");
    CHECK_ROWS(db, "PRAGMA integrity_check", "ok");
    return 1;
}

/* Upstream speedtest1 verifies the types of floating results, not their
 * values, and fp/150 uses sqlite3_exec without a callback. Check a prefix
 * of its input stream against SQLite 3.54.1 at full binary64 precision. */
static int32_t fp_random(uint32_t *x, uint32_t *y) {
    *x = (*x >> 1) ^ ((0u - (*x & 1)) & UINT32_C(0xd0000001));
    *y = *y * UINT32_C(1103515245) + 12345;
    return (int32_t)(*x ^ *y);
}

static int check_numeric_aggregates(sqlite3 *db) {
    CHECK(sqlite3_exec(db, "CREATE TABLE nums(v REAL, tag TEXT); BEGIN", NULL, NULL, NULL) == SQLITE_OK,
          "decimal inputs");
    sqlite3_stmt *s;
    CHECK(sqlite3_prepare_v2(db, "INSERT INTO nums VALUES(?1,'ok')", -1, &s, NULL) == SQLITE_OK,
          "decimal insert");
    uint32_t x = UINT32_C(0xad131d0b), y = UINT32_C(0x44f9eac8);
    for (int i = 0; i < 4096; ++i) {
        int exp = fp_random(&x, &y) % 200;
        int m = fp_random(&x, &y);
        fp_random(&x, &y); fp_random(&x, &y); /* skipped second column */
        char value[64];
        snprintf(value, sizeof(value), "%d.%de%d", m / 10, abs(m % 10), exp);
        CHECK(sqlite3_bind_text(s, 1, value, -1, SQLITE_TRANSIENT) == SQLITE_OK &&
              sqlite3_step(s) == SQLITE_DONE && sqlite3_reset(s) == SQLITE_OK, "decimal input binding");
    }
    sqlite3_finalize(s);
    CHECK(sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) == SQLITE_OK, "commit decimal inputs");
    const char *sql = "WITH formats(f) AS (VALUES('%g'),('%e'),('%!g'),('%.20f')) "
                      "SELECT sum(printf(f,v)),sum(format(f,v)||''),count(*),max(tag) "
                      "FROM nums AS n CROSS JOIN formats AS spec";
    CHECK(sqlite3_prepare_v2(db, sql, -1, &s, NULL) == SQLITE_OK && sqlite3_step(s) == SQLITE_ROW,
          "numeric product aggregate");
    CHECK(sqlite3_column_type(s, 0) == SQLITE_FLOAT &&
          sqlite3_column_double(s, 0) == 0x1.50187fd46f09ep+690 &&
          sqlite3_column_double(s, 0) == sqlite3_column_double(s, 1) &&
          sqlite3_column_int(s, 2) == 16384 &&
          !strcmp((const char *)sqlite3_column_text(s, 3), "ok"), "exact numeric aggregate and owned text");
    sqlite3_finalize(s);
    CHECK_ROWS(db, "WITH empty(f) AS (SELECT 1 WHERE 0) "
                   "SELECT count(*),sum(v),avg(v),total(v),min(tag) FROM nums,empty", "0,NULL,NULL,0.0,NULL");
    CHECK(sqlite3_exec(db, "BEGIN; DELETE FROM nums; INSERT INTO nums VALUES(2.5,'b'),(1.5,'a')",
                       NULL, NULL, NULL) == SQLITE_OK, "transactional product input");
    CHECK_ROWS(db, "WITH c(f) AS (VALUES('%.0f'),('%.0f')) "
                   "SELECT sum(format(f,v)),avg(format(f,v)),min(tag) FROM nums,c", "10,2.5,a");
    CHECK_ROWS(db, "WITH c(f) AS (VALUES('%.0f'),('%.0f')) "
                   "SELECT sum(DISTINCT format(f,v)) FROM nums,c", "5");
    CHECK_ROWS(db, "SELECT typeof(sum(printf('%.0f',v))),typeof(sum(printf('%!.0f',v))) FROM nums",
               "integer,real");
    CHECK_ROWS(db, "SELECT sum(printf('%g',1e400)),sum(printf('%0g',1e400)),"
                   "sum('NaN'),sum('0x12'),sum(' -Inf'),sum('1.5suffix')", "0.0,Inf,0.0,0.0,0.0,1.5");
    CHECK(sqlite3_create_function(db, "printf", 2, SQLITE_UTF8, NULL, udf_override_abs, NULL, NULL) == SQLITE_OK,
          "override numeric formatter");
    CHECK_ROWS(db, "WITH c(f) AS (VALUES('%g')) SELECT sum(printf(f,v)) FROM nums,c", "1998");
    CHECK(sqlite3_create_function(db, "printf", 2, SQLITE_UTF8, NULL, NULL, NULL, NULL) == SQLITE_OK,
          "restore numeric formatter");
    CHECK(sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL) == SQLITE_OK, "rollback product input");
    CHECK_ROWS(db, "WITH c(x) AS (VALUES(1),(2)) SELECT count(v) FROM nums,c", "8192");
    CHECK(sqlite3_exec(db, "DROP TABLE nums", NULL, NULL, NULL) == SQLITE_OK, "drop decimal input");
    return 1;
}

static int suite_9_sqlite_parity(void) {
    const char *path = "/tmp/mvcc_test_parity.db";
    unlink_db_files(path);
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "open parity db");
    CHECK(test_prepared_writes(db), "prepared write plan invalidation");
    CHECK(test_replace_keys(db), "replacement key semantics and concurrent writers");
    CHECK(test_insert_select(db), "streamed insert and statement atomicity");
    CHECK(test_modify_ranges(db), "bound update and delete ranges");
    if (!check_numeric_aggregates(db)) return 0;
    CHECK(test_integer_expressions(db), "bound integer operations and SQL fallback");
    CHECK(test_insert_record_copy(db), "unchanged record reuse and conversion fallback");
    CHECK(test_integer_record_edit(db), "integer field widths and record tails");
    CHECK(test_bulk_unique_writes(db), "bulk integer uniqueness and replacement");

    CHECK_ROWS(db, "WITH t(p,i,v) AS (VALUES(1,1,2),(1,2,2.5),(1,3,NULL),(1,4,3),(2,5,4)) "
                   "SELECT p,i,typeof(sum(v) OVER (PARTITION BY p ORDER BY i ROWS "
                   "BETWEEN CURRENT ROW AND CURRENT ROW)) FROM t ORDER BY p,i",
               "1,1,integer;1,2,real;1,3,null;1,4,real;2,5,integer");
    CHECK_ROWS(db, "WITH t(i,v) AS (VALUES(1,0.5),(2,1),(3,6)) "
                   "SELECT typeof(sum(v) OVER (ORDER BY i ROWS BETWEEN 1 FOLLOWING AND "
                   "2 FOLLOWING)) FROM t ORDER BY i", "real;real;null");
    /* One accumulator follows the frame: rows leave at the start as others
     * arrive at the end. Expected values are SQLite's. */
#define FRAME_ROWS(aggs, over) "WITH t(i,v) AS (VALUES(1,5),(2,NULL),(3,1),(4,4),(5,1),(6,9),(7,2)) " \
                              "SELECT " aggs(over) " FROM t ORDER BY i"
#define NUMBERS(over) "sum(v) OVER " over ",min(v) OVER " over ",max(v) OVER " over
#define NUMBERS_TEXT(over) NUMBERS(over) ",group_concat(v) OVER " over
#define COUNTS_ALL(over) "count(*) OVER " over ",count(v) OVER " over "," NUMBERS_TEXT(over)
    CHECK_ROWS(db, FRAME_ROWS(COUNTS_ALL, "(ORDER BY i ROWS BETWEEN 2 PRECEDING AND 1 PRECEDING)"),
               "0,0,NULL,NULL,NULL,NULL;1,1,5,5,5,5;2,1,5,5,5,5;2,1,1,1,1,1;2,2,5,1,4,1,4;"
               "2,2,5,1,4,4,1;2,2,10,1,9,1,9");
    CHECK_ROWS(db, FRAME_ROWS(NUMBERS, "(ORDER BY i ROWS BETWEEN 1 PRECEDING AND 1 FOLLOWING)"),
               "5,5,5;6,1,5;5,1,4;6,1,4;14,1,9;12,1,9;11,2,9");
    CHECK_ROWS(db, FRAME_ROWS(NUMBERS_TEXT, "(ORDER BY i ROWS BETWEEN 1 FOLLOWING AND UNBOUNDED FOLLOWING)"),
               "17,1,9,1,4,1,9,2;17,1,9,1,4,1,9,2;16,1,9,4,1,9,2;12,1,9,1,9,2;11,2,9,9,2;2,2,2,2;"
               "NULL,NULL,NULL,NULL");
    CHECK_ROWS(db, FRAME_ROWS(NUMBERS_TEXT, "(PARTITION BY i%2 ORDER BY i)"),
               "5,5,5,5;NULL,NULL,NULL,NULL;6,1,5,5,1;4,4,4,4;7,1,5,5,1,1;13,4,9,4,9;9,1,5,5,1,1,2");
#undef FRAME_ROWS
#undef NUMBERS
#undef NUMBERS_TEXT
#undef COUNTS_ALL
    /* No frame overflows, although the whole partition would. */
    CHECK_ROWS(db, "WITH t(i,v) AS (VALUES(1,9223372036854775807),(2,-1),(3,1),"
                   "(4,-9223372036854775808),(5,7)) SELECT sum(v) OVER (ORDER BY i ROWS BETWEEN "
                   "1 PRECEDING AND CURRENT ROW) FROM t ORDER BY i",
               "9223372036854775807;9223372036854775806;0;-9223372036854775807;-9223372036854775801");
    CHECK_ROWS(db, "WITH t(i,v) AS (VALUES(1,1e16),(2,1.0),(3,-1e16),(4,0.5)) SELECT s FROM "
                   "(SELECT i,sum(v) OVER (ORDER BY i) s FROM t) WHERE i>2 ORDER BY i", "1.0;1.5");
    /* A frame scan per row would step a billion values here. */
    CHECK_ROWS(db, "WITH RECURSIVE t(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM t WHERE i<60000) "
                   "SELECT count(*),sum(a),sum(b),sum(c),sum(d) FROM (SELECT sum(i) OVER (ORDER BY i) a,"
                   "sum(i) OVER (ORDER BY i ROWS BETWEEN 30000 PRECEDING AND CURRENT ROW) b,"
                   "max(i%1000) OVER (ORDER BY i ROWS BETWEEN 30000 PRECEDING AND CURRENT ROW) c,"
                   "count(*) OVER (ORDER BY i ROWS BETWEEN CURRENT ROW AND UNBOUNDED FOLLOWING) d FROM t)",
               "60000,36001800020000,31501800025000,59441499,1800030000");
    /* An unbounded RANGE side also takes the NULL and TEXT keys. */
#define RANGE_SUM(order, bounds) \
    "WITH t(i,k,v) AS (VALUES(1,NULL,1),(2,1,10),(3,2,100),(4,4,1000),(5,'x',10000),(6,NULL,100000)) " \
    "SELECT sum(v) OVER (ORDER BY " order " RANGE BETWEEN " bounds ") FROM t ORDER BY i"
    CHECK_ROWS(db, RANGE_SUM("k", "UNBOUNDED PRECEDING AND 1 FOLLOWING"),
               "100001;100111;100111;101111;111111;100001");
    CHECK_ROWS(db, RANGE_SUM("k", "UNBOUNDED PRECEDING AND 1 PRECEDING"),
               "100001;100001;100011;100111;111111;100001");
    CHECK_ROWS(db, RANGE_SUM("k", "1 PRECEDING AND UNBOUNDED FOLLOWING"),
               "111111;11110;11110;11000;10000;111111");
    CHECK_ROWS(db, RANGE_SUM("k", "1 FOLLOWING AND UNBOUNDED FOLLOWING"),
               "111111;11100;11000;10000;10000;111111");
    CHECK_ROWS(db, RANGE_SUM("k", "1 PRECEDING AND 1 FOLLOWING"),
               "100001;110;110;1000;10000;100001");
    CHECK_ROWS(db, RANGE_SUM("k DESC", "UNBOUNDED PRECEDING AND 1 FOLLOWING"),
               "111111;11110;11110;11000;10000;111111");
    CHECK_ROWS(db, RANGE_SUM("k DESC", "UNBOUNDED PRECEDING AND 1 PRECEDING"),
               "111111;11100;11000;10000;10000;111111");
    CHECK_ROWS(db, RANGE_SUM("k DESC", "1 PRECEDING AND UNBOUNDED FOLLOWING"),
               "100001;100111;100111;101111;111111;100001");
    CHECK_ROWS(db, RANGE_SUM("k DESC", "1 FOLLOWING AND UNBOUNDED FOLLOWING"),
               "100001;100001;100011;100111;111111;100001");
    CHECK_ROWS(db, RANGE_SUM("k DESC", "1 PRECEDING AND 1 FOLLOWING"),
               "100001;110;110;1000;10000;100001");
    CHECK_ROWS(db, RANGE_SUM("k NULLS LAST", "UNBOUNDED PRECEDING AND 1 PRECEDING"),
               "111111;NULL;10;110;11110;111111");
    CHECK_ROWS(db, RANGE_SUM("k DESC NULLS FIRST", "1 FOLLOWING AND UNBOUNDED FOLLOWING"),
               "111111;NULL;10;110;11110;111111");
#undef RANGE_SUM
    /* Aggregates decide comparisons of numeric columns from the record. The
     * expected values are SQLite's. */
    CHECK(sqlite3_exec(db, "CREATE TABLE flt(id INTEGER PRIMARY KEY,k INTEGER,r REAL,n INTEGER);"
                           "INSERT INTO flt VALUES(1,3,0.5,10),(2,-3,2.5,20),(3,NULL,3.0,30),(4,2.5,NULL,40),"
                           "(5,9007199254740993,9007199254740992.0,50),(6,4,-1.5,60),(7,3,7.0,70);"
                           "ALTER TABLE flt ADD COLUMN d INTEGER DEFAULT 5;"
                           "INSERT INTO flt VALUES(8,6,1.0,80,NULL);"
                           "CREATE TABLE flt_keys(x INTEGER,y TEXT);"
                           "INSERT INTO flt_keys VALUES(3,'2.5'),(6,'3'),(NULL,'x');",
                       NULL, NULL, NULL) == SQLITE_OK, "numeric filter input");
#define CHECK_FILTER(where, want) \
    CHECK_ROWS(db, "SELECT count(*),sum(n) FROM flt WHERE " where, want)
    CHECK_FILTER("k=3", "2,80");
    CHECK_FILTER("3=k", "2,80");
    CHECK_FILTER("k<>3", "5,250");
    CHECK_FILTER("k>2.5", "5,270");
    CHECK_FILTER("2.5<=k", "6,310");
    CHECK_FILTER("k<-2", "1,20");
    CHECK_FILTER("k<=9007199254740992", "6,280");
    CHECK_FILTER("r>=9007199254740993", "0,NULL");
    CHECK_FILTER("r<3", "4,170");
    CHECK_FILTER("k NOT BETWEEN 0 AND 3", "4,210");
    CHECK_FILTER("k BETWEEN 2 AND 3 AND r>0.5 AND 60<n", "1,70");
    CHECK_FILTER("k='3'", "2,80");
    CHECK_FILTER("k='x'", "0,NULL");
    CHECK_FILTER("k=NULL", "0,NULL");
    CHECK_FILTER("d=5", "7,280");
    CHECK_FILTER("d<>5", "0,NULL");
    CHECK_FILTER("k IN (3,2.5,'4')", "4,180");
    CHECK_FILTER("k NOT IN (3,4)", "4,190");
    CHECK_FILTER("k NOT IN (3,NULL)", "0,NULL");
    CHECK_FILTER("k IN ()", "0,NULL");
    CHECK_FILTER("k NOT IN ()", "8,360");
    CHECK_FILTER("k IN (SELECT x FROM flt_keys)", "3,160");
    CHECK_FILTER("k NOT IN (SELECT x FROM flt_keys)", "0,NULL");
    CHECK_FILTER("k NOT IN (SELECT x FROM flt_keys WHERE x>0)", "4,170");
    CHECK_FILTER("k IN (SELECT y FROM flt_keys)", "3,120");
    CHECK_FILTER("k NOT IN (SELECT x FROM flt_keys WHERE x>9)", "8,360");
    /* One TEXT value in the column sends the scan back to the evaluator. */
    CHECK(sqlite3_exec(db, "INSERT INTO flt VALUES(9,'abc',1.5,90,'z')", NULL, NULL, NULL) == SQLITE_OK,
          "text in a numeric column");
    CHECK_FILTER("k=3", "2,80");
    CHECK_FILTER("k>3", "4,280");
    CHECK_FILTER("k<3", "2,60");
    CHECK_FILTER("k IN (3,'abc')", "3,170");
    CHECK_FILTER("k NOT IN (3,4)", "5,280");
    CHECK_FILTER("d<>5", "1,90");
#undef CHECK_FILTER
    /* Rows whose columns differ in type and width, and so in offset. */
    CHECK(sqlite3_exec(db, "CREATE TABLE lay(id INTEGER PRIMARY KEY,s TEXT,a INTEGER,r REAL,b INTEGER);"
                           "WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM c WHERE i<700)"
                           "INSERT INTO lay SELECT i,substr(hex(zeroblob(200)),1,i*7%(i%3*90+1)),"
                           "CASE i%5 WHEN 0 THEN NULL WHEN 1 THEN i%2 WHEN 2 THEN i ELSE i*i*i END,"
                           "CASE i%4 WHEN 0 THEN NULL WHEN 1 THEN i ELSE i+0.5 END,(i%7-3)*i*1000 FROM c;"
                           "INSERT INTO lay VALUES(-1,NULL,9223372036854775807,-1e300,NULL),"
                           "(-2,'',-9223372036854775808,1e300,-1);"
                           "ALTER TABLE lay ADD COLUMN d INTEGER DEFAULT 40;"
                           "INSERT INTO lay VALUES(-3,'z',7,7.0,7,NULL),(-4,NULL,NULL,NULL,NULL,-5);",
                       NULL, NULL, NULL) == SQLITE_OK, "record layout input");
#define CHECK_LAYOUT(where, want) \
    CHECK_ROWS(db, "SELECT count(*),sum(b),count(r),min(b),max(b),sum(d),max(length(s)) FROM lay " where, want)
    CHECK_LAYOUT("", "704,700006,528,-2100000,2097000,28075,180");
    CHECK_LAYOUT("WHERE a>1", "422,2100007,317,-2079000,2097000,16840,180");
    CHECK_LAYOUT("WHERE a>=1 AND b<>0", "421,3500007,331,-2079000,2097000,16800,180");
    CHECK_LAYOUT("WHERE r>100.25 AND a<300", "121,-1847001,121,-2058000,2013000,4840,179");
    CHECK_LAYOUT("WHERE a>9223372036854775806", "1,NULL,1,NULL,NULL,40,NULL");
    CHECK_LAYOUT("WHERE a<=-9223372036854775808", "1,-1,1,-1,-1,40,0");
    CHECK_LAYOUT("WHERE r<-1e299", "1,NULL,1,NULL,NULL,40,NULL");
    CHECK_LAYOUT("WHERE a>=9.3e18", "0,NULL,0,NULL,NULL,NULL,NULL");
    CHECK_LAYOUT("WHERE a<9.3e18 AND a>-9.3e18", "563,2100006,423,-2079000,2097000,22480,180");
    CHECK_LAYOUT("WHERE b BETWEEN -5000.5 AND 5000.5", "105,6,79,-2000,4000,4160,175");
    CHECK_LAYOUT("WHERE a IN (0,1,7,343)", "142,-20993,107,-2058000,2013000,5640,179");
    CHECK_LAYOUT("WHERE b NOT IN (0,7)", "601,699999,451,-2100000,2097000,24040,180");
    CHECK_LAYOUT("WHERE d>39", "702,699999,527,-2100000,2097000,28080,180");
    CHECK_LAYOUT("WHERE id<0", "4,6,3,-1,7,75,1");
    CHECK_LAYOUT("WHERE id>600 AND a>600 AND b>600", "26,34633000,20,613000,2097000,1040,180");
#undef CHECK_LAYOUT
    CHECK_ROWS(db, "SELECT sum(b) FROM lay", "700006");
    CHECK_ROWS(db, "SELECT sum(d) FROM lay", "28075");
    CHECK_ROWS(db, "SELECT count(s),min(s),max(s) FROM lay", "702,,z");
    CHECK_ROWS(db, "SELECT max(s) FROM lay WHERE a>5 AND length(s)<3", "z");
    /* Table with INTEGER PRIMARY KEY at column 15 and BOOLEAN before INTEGER. */
    CHECK(sqlite3_exec(db, "CREATE TABLE wide_pk(a INTEGER,c1 INT,c2 INT,c3 INT,c4 INT,c5 INT,c6 INT,c7 INT,"
                           "c8 INT,c9 INT,c10 INT,c11 INT,c12 INT,c13 INT,c14 INT,id INTEGER PRIMARY KEY);"
                           "WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM c WHERE i<200)"
                           "INSERT INTO wide_pk(a,id) SELECT i*2,i FROM c;"
                           "CREATE TABLE bool_lay(id INTEGER PRIMARY KEY,b BOOLEAN,v INTEGER);"
                           "WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM c WHERE i<200)"
                           "INSERT INTO bool_lay SELECT i,i%2=1,i FROM c;",
                       NULL, NULL, NULL) == SQLITE_OK, "wide pk and bool layout input");
    CHECK_ROWS(db, "SELECT count(*),sum(a) FROM wide_pk WHERE id<>5", "199,40190");
    CHECK_ROWS(db, "SELECT count(*),sum(v) FROM bool_lay WHERE v>100", "100,15050");
    CHECK_ROWS(db, "SELECT count(*),sum(v) FROM bool_lay WHERE b=1", "100,10000");
    {
        sqlite3_stmt *st = NULL;
        const int want[] = {3, 2, 1};
        CHECK(sqlite3_prepare_v2(db, "SELECT count(*) FROM flt WHERE k IN (?1,?2) AND -?3<n", -1, &st, NULL) ==
                  SQLITE_OK, "prepare bound filter");
        for (int i = 0; i < 3; ++i) { /* rebinding must rebuild the filter */
            CHECK(sqlite3_bind_int(st, 1, i == 2 ? 4 : 3) == SQLITE_OK &&
                  sqlite3_bind_double(st, 2, i == 0 ? 2.5 : 100.5) == SQLITE_OK &&
                  sqlite3_bind_int(st, 3, 1) == SQLITE_OK, "bind filter");
            CHECK(sqlite3_step(st) == SQLITE_ROW && sqlite3_column_int(st, 0) == want[i], "bound filter");
            CHECK(sqlite3_reset(st) == SQLITE_OK, "reset filter");
        }
        CHECK(sqlite3_finalize(st) == SQLITE_OK, "finalize filter");
    }
    CHECK(sqlite3_exec(db, "DROP TABLE flt; DROP TABLE flt_keys; DROP TABLE lay; DROP TABLE wide_pk; DROP TABLE bool_lay",
                       NULL, NULL, NULL) == SQLITE_OK, "drop filter input");

    CHECK_ROWS(db, "SELECT typeof(sum('12')),typeof(sum(x'3132')),sum(x'3132')", "integer,real,12.0");
    /* The high bits cancel. Both the initial integer subtotal and any
     * integer arriving after the first REAL must retain their low bits. */
    CHECK_ROWS(db, "WITH t(v) AS (VALUES(9223372036854775807),(-9223372036854775808.0),(5),(0)) "
                   "SELECT sum(v),total(v),avg(v) FROM t", "4.0,4.0,1.0");
    CHECK_ROWS(db, "WITH t(v) AS (VALUES(-9223372036854775808.0),(9223372036854775807),(5),(0)) "
                   "SELECT sum(v),total(v),avg(v) FROM t", "4.0,4.0,1.0");
    CHECK_ROWS(db, "WITH t(v) AS (VALUES(9223372036854775807),(2),(-9223372036854775808),(0.0)) "
                   "SELECT sum(v),total(v),avg(v) FROM t", "1.0,1.0,0.25");
    CHECK_ROWS(db, "WITH t(v) AS (VALUES(9223372036854775807),(2),(-9223372036854775808),(0)) "
                   "SELECT total(v),avg(v) FROM t", "1.0,0.25");
    CHECK(sqlite3_exec(db, "CREATE TABLE mixed_sum(k INTEGER PRIMARY KEY,v);"
                           "INSERT INTO mixed_sum VALUES(1,-9223372036854775808.0),"
                           "(2,9223372036854775807),(3,5),(4,0);",
                       NULL, NULL, NULL) == SQLITE_OK, "mixed aggregate input");
    CHECK_ROWS(db, "SELECT sum(a.v),total(b.v),avg(a.v) FROM mixed_sum a "
                   "JOIN mixed_sum b ON a.k=b.k", "4.0,4.0,1.0");
    CHECK_ROWS(db, "SELECT typeof(v) FROM (SELECT 1 AS v UNION SELECT 1.0)", "real");
    CHECK_ROWS(db, "SELECT typeof(v) FROM (SELECT 1.0 AS v UNION SELECT 1 ORDER BY 1)", "integer");
    CHECK_ROWS(db, "SELECT 'a' COLLATE NOCASE UNION SELECT 'A'", "A");
    CHECK_ROWS(db, "WITH t(x) AS (VALUES('a'),('A')) SELECT DISTINCT x COLLATE NOCASE FROM t", "a");

    /* Recursive CTEs: no row cap, CTE LIMIT / OFFSET, outer LIMIT on an endless CTE,
     * ORDER BY as a priority queue, UNION dedup, a WITH RECURSIVE CTE that is not recursive */
    CHECK_ROWS(db, "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c WHERE x < 100000) "
                   "SELECT count(*), sum(x) FROM c", "100000,5000050000");
    CHECK_ROWS(db, "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c LIMIT 5 OFFSET 3) "
                   "SELECT group_concat(x) FROM c", "4,5,6,7,8");
    CHECK_ROWS(db, "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c) "
                   "SELECT x FROM c LIMIT 4 OFFSET 2", "3;4;5;6");
    CHECK_ROWS(db, "SELECT (WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c) "
                   "SELECT x FROM c WHERE x % 1000 = 0 LIMIT 1 OFFSET 6)", "7000");
    CHECK_ROWS(db, "WITH RECURSIVE t(n, d) AS (VALUES(1, 0) UNION ALL SELECT n * 2 + k, d + 1 "
                   "FROM t, (SELECT 0 AS k UNION ALL SELECT 1) WHERE d < 2 ORDER BY 2 DESC) "
                   "SELECT group_concat(n) FROM t", "1,2,4,5,3,6,7");
    CHECK_ROWS(db, "WITH RECURSIVE r(n) AS (SELECT 1 UNION SELECT (n * 7) % 101 FROM r) "
                   "SELECT count(*), sum(n) FROM r", "100,5050");
    CHECK_ROWS(db, "WITH RECURSIVE a(x) AS (SELECT 1 UNION ALL SELECT 2) SELECT group_concat(x) FROM a", "1,2");
    CHECK_ROWS(db, "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c WHERE x < 1000) "
                   "SELECT count(*) FROM (SELECT x FROM c EXCEPT SELECT x * 2 FROM c)", "500");
    CHECK_ROWS(db, "WITH RECURSIVE step(n) AS (VALUES(1),(2)), "
                   "walk(s,i) AS (VALUES('',0) UNION ALL SELECT w.s||v.n,w.i+1 "
                   "FROM walk AS w, step AS v WHERE w.i<3 AND NOT EXISTS "
                   "(SELECT 1 FROM step AS t WHERE t.n <= w.i AND "
                   "CAST(v.n AS text)=substr(w.s,t.n,1))) SELECT s FROM walk WHERE i>0",
               "1;2;12;21");
    CHECK_ROWS(db, "WITH RECURSIVE w(x) AS (VALUES(1),(2) UNION ALL SELECT x+2 FROM w WHERE x<6) "
                   "SELECT group_concat(x) FROM w", "1,2,3,4,5,6,7");
    /* Grow the result while consuming two rows per generation. Keep the
     * owned strings from earlier generations live through the final scan. */
    CHECK_ROWS(db, "WITH RECURSIVE w(i,s) AS (VALUES(1,'A'),(2,'B') UNION ALL "
                   "SELECT i+2,s||'.' FROM w WHERE i<80) "
                   "SELECT count(*),sum(i),sum(length(s)),max(length(s)) FROM w", "81,3321,1681,41");
    CHECK_ROWS(db, "WITH RECURSIVE r(i,x) AS (VALUES(0,9223372036854775805) UNION ALL "
                   "SELECT i+1,x+1 FROM r WHERE i<4) SELECT i,typeof(x) FROM r",
               "0,integer;1,integer;2,integer;3,real;4,real");
    CHECK_ROWS(db, "WITH t(x,y) AS (VALUES(9007199254740993,9007199254740992.0),"
                   "(2,2.0),(NULL,1.0),('3',2.5)) "
                   "SELECT x+0>y,x+0=y,typeof(x*y+1) FROM t",
               "1,0,real;0,1,real;NULL,NULL,null;1,0,real");
    CHECK_ROWS(db, "WITH t(s,k) AS (VALUES('abcdefghZ12345678',9),('abcéfgZ12345678',7),"
                   "('ab'||char(0)||'Zabcdefgh',4),('abcZdefghijk',4)) "
                   "SELECT k FROM t WHERE substr(s,k,1)='Z'", "9;7;4");
    CHECK_ROWS(db, "WITH t(s,k) AS (VALUES('abcéfgZ12345678',7),('abcZdefghijk',4)) "
                   "SELECT k FROM t WHERE 'é'<>substr(s,k-3,1)", "4");
    CHECK_ROWS(db, "WITH a(x,y) AS (VALUES(NULL,1),(1,2),(1,2),(2,3),(3,5)), "
                   "b(x,y) AS (VALUES(1.0,2),(1,2),(3,5)) "
                   "SELECT x,y FROM a EXCEPT SELECT x,y FROM b ORDER BY 1,2", "NULL,1;2,3");
    CHECK_ROWS(db, "WITH a(x) AS (VALUES(NULL),('A'),('b'),('b'),('d')), "
                   "b(x) AS (VALUES(NULL),('a'),('c'),('d')) "
                   "SELECT x COLLATE NOCASE FROM a INTERSECT SELECT x FROM b ORDER BY 1 DESC",
               "d;A;NULL");
    CHECK_ROWS(db, "WITH a(x) AS (VALUES(2),(1),(3),(2)), b(x) AS (VALUES(3),(2)) "
                   "SELECT x FROM a EXCEPT SELECT x FROM b ORDER BY 1", "1");
    CHECK_ROWS(db, "WITH t(s,p) AS (VALUES('abc',1),('a\xc3\xa9" "b',2),('\xc3\xa9" "a',-2),"
                   "('abc',NULL),('abc',0)) SELECT p FROM t "
                   "WHERE NULL OR '\xc3\xa9'=substr(s,(p*2)/2,1) OR substr(s,p,1)='a'", "1;2;-2");
    CHECK_ROWS(db, "WITH t(s,p) AS (VALUES(x'00ff',1),(x'00ff',2),(x'0000',2)) "
                   "SELECT p FROM t WHERE x'ff'=substr(s,p,1)", "2");
    CHECK(sqlite3_create_function(db, "substr", 3, SQLITE_UTF8, NULL, udf_override_abs,
                                  NULL, NULL) == SQLITE_OK, "override substr");
    CHECK_ROWS(db, "WITH t(x) AS (VALUES('abc'),('def')) "
                   "SELECT x FROM t WHERE substr(x,1,1)=999", "abc;def");
    CHECK(sqlite3_create_function(db, "substr", 3, SQLITE_UTF8, NULL, NULL,
                                  NULL, NULL) == SQLITE_OK, "restore substr");

    /* WITH before INSERT / UPDATE / DELETE / REPLACE */
    CHECK(sqlite3_exec(db,
        "CREATE TABLE w(a INTEGER PRIMARY KEY, b);"
        "WITH c(x) AS (SELECT 1 UNION ALL SELECT 2) INSERT INTO w SELECT x, x*10 FROM c;"
        "WITH RECURSIVE c(x) AS (SELECT 3 UNION ALL SELECT x+1 FROM c WHERE x < 8) INSERT INTO w SELECT x, x*10 FROM c;"
        "WITH d(k) AS (SELECT 4 UNION ALL SELECT 6) UPDATE w SET b = -b WHERE a IN (SELECT k FROM d);"
        "WITH d(k) AS (VALUES(7),(8)) DELETE FROM w WHERE a IN d;"
        "WITH d(k, v) AS (SELECT 1, 'r') REPLACE INTO w SELECT k, v FROM d;",
        NULL, NULL, NULL) == SQLITE_OK, "WITH before DML");
    CHECK_ROWS(db, "SELECT group_concat(a || ':' || b) FROM w", "1:r,2:20,3:30,4:-40,5:50,6:-60");

    /* UTF-8: TEXT counts characters, BLOB counts bytes */
    CHECK_ROWS(db, "SELECT length('h\xc3\xa9llo'), length('\xe6\x97\xa5\xe6\x9c\xac\xe8\xaa\x9e'), length(x'00ff'), "
                   "length(char(97, 0, 98))", "5,3,2,1");
    CHECK_ROWS(db, "SELECT substr('h\xc3\xa9llo', 2, 3), substr('\xe6\x97\xa5\xe6\x9c\xac\xe8\xaa\x9e', -2), "
                   "hex(substr(x'c3a9c3a9', 2))", "\xc3\xa9ll,\xe6\x9c\xac\xe8\xaa\x9e,A9C3A9");
    CHECK_ROWS(db, "SELECT instr('h\xc3\xa9llo w\xc3\xb6rld', 'w'), instr(x'00e9', x'e9'), instr('\xc3\xa9" "a', 'a')",
               "7,2,2");
    CHECK_ROWS(db, "SELECT '\xc3\xa9' LIKE '_', '\xe6\x97\xa5' LIKE '%__', 'x\xe6\x97\xa5' LIKE '%_'", "1,0,1");
    CHECK_ROWS(db, "SELECT '0123456789abcdeAxAaba' LIKE '%AbA%', 'a' LIKE '%%', "
                   "'0123456789012345x' LIKE '%a%', 'abc' LIKE '%a_c%', "
                   "'A_B' LIKE '%a!_b%' ESCAPE '!'", "1,1,0,1,1");
    CHECK_ROWS(db, "SELECT hex(trim('\xc3\xa3', '\xc3\xa9')), trim('x\xc3\xa9x', 'x')", "C3A3,\xc3\xa9");
    CHECK(sqlite3_exec(db,
        "CREATE TABLE u(s TEXT);"
        "INSERT INTO u VALUES('na\xc3\xafve'), ('\xe6\x97\xa5\xe6\x9c\xac'), ('ascii');",
        NULL, NULL, NULL) == SQLITE_OK, "utf8 table");
    CHECK_ROWS(db, "SELECT length(s), substr(s, 2, 2) FROM u WHERE length(s) <= 5 ORDER BY rowid",
               "5,a\xc3\xaf;2,\xe6\x9c\xac;5,sc");

    /* WITHOUT ROWID */
    int64_t lir_before = sqlite3_last_insert_rowid(db);
    CHECK(lir_before == 3, "last_insert_rowid after the rowid-table inserts");
    CHECK(sqlite3_exec(db,
        "CREATE TABLE kv(k TEXT PRIMARY KEY, v) WITHOUT ROWID;"
        "CREATE TABLE p2(a, b, c, PRIMARY KEY(b DESC, a)) WITHOUT ROWID;"
        "INSERT INTO kv VALUES('zeta', 1), ('alpha', 2), ('mid', 3);"
        "INSERT INTO p2 VALUES(1, 1, 'a'), (2, 1, 'b'), (1, 2, 'c');",
        NULL, NULL, NULL) == SQLITE_OK, "WITHOUT ROWID tables");
    CHECK_ROWS(db, "SELECT * FROM kv", "alpha,2;mid,3;zeta,1");
    CHECK_ROWS(db, "SELECT * FROM p2", "1,2,c;1,1,a;2,1,b");
    CHECK_ERR(db, "INSERT INTO kv VALUES(NULL, 4)", "NOT NULL constraint failed: kv.k");
    CHECK_ERR(db, "INSERT INTO kv VALUES('alpha', 5)", "UNIQUE constraint failed: kv.k");
    CHECK(sqlite3_exec(db, "REPLACE INTO kv VALUES('alpha', 6)", NULL, NULL, NULL) == SQLITE_OK, "REPLACE");
    CHECK(sqlite3_last_insert_rowid(db) == lir_before, "WITHOUT ROWID inserts keep last_insert_rowid");
    CHECK_ROWS(db, "SELECT * FROM kv WHERE v > 2 LIMIT 1", "alpha,6");
    CHECK_ERR(db, "SELECT rowid FROM kv", "no such column: rowid");
    CHECK_ERR(db, "SELECT x.oid FROM kv AS x", "no such column: x.oid");
    CHECK_ERR(db, "UPDATE kv SET rowid = 5", "no such column: rowid");
    CHECK_ERR(db, "CREATE TABLE bad(a, b) WITHOUT ROWID", "PRIMARY KEY missing on table bad");
    CHECK_ERR(db, "CREATE TABLE bad2(a INTEGER PRIMARY KEY AUTOINCREMENT) WITHOUT ROWID",
              "AUTOINCREMENT not allowed on WITHOUT ROWID tables");
    CHECK_ERR(db, "CREATE TABLE bad_coll(a TEXT COLLATE my_custom_coll PRIMARY KEY, b INT) WITHOUT ROWID",
              "custom collation not supported on WITHOUT ROWID PRIMARY KEY");
    CHECK_ERR(db, "CREATE INDEX bad_fts ON kv USING fts(k)",
              "FTS/vector indexes are not supported on WITHOUT ROWID tables");
    CHECK_ERR(db, "CREATE INDEX bad_vec ON kv USING vec_flat(k) WITH (dims=4)",
              "FTS/vector indexes are not supported on WITHOUT ROWID tables");

    /* Clustered WITHOUT ROWID feature matrix: NOCASE/RTRIM composite PK, covering secondary index
     * overlapping PK + NULLs, multi-row PK swap, OR-union, EXISTS, >4 KiB overflow grow/shrink, ALTER COLUMN TYPE */
    CHECK(sqlite3_exec(db,
        "CREATE TABLE wr_mat(k1 TEXT COLLATE NOCASE, k2 INT, grp TEXT COLLATE RTRIM, tag INT, body TEXT, "
        "PRIMARY KEY(k1, k2 DESC)) WITHOUT ROWID;"
        "CREATE INDEX idx_wr_grp ON wr_mat(grp, k1);"
        "CREATE INDEX idx_wr_tag ON wr_mat(tag);"
        "INSERT INTO wr_mat VALUES('Alpha', 1, 'g1 ', 10, 's1'), ('alpha', 2, 'g1', NULL, 's2'), "
        "('Beta', 1, 'g2', 20, 's3'), ('Gamma', 5, NULL, 10, 's4');",
        NULL, NULL, NULL) == SQLITE_OK, "wr_mat create+seed");
    CHECK_ERR(db, "INSERT INTO wr_mat VALUES('ALPHA', 1, 'dup', 0, 'x')", "UNIQUE constraint failed: wr_mat.k1, wr_mat.k2");
    CHECK_ROWS(db, "SELECT k1, k2 FROM wr_mat WHERE grp = 'g1' ORDER BY k1, k2", "Alpha,1;alpha,2");
    CHECK_ROWS(db, "SELECT k1, k2 FROM wr_mat WHERE tag = 10 OR k1 = 'beta' ORDER BY k1, k2", "Alpha,1;Beta,1;Gamma,5");
    CHECK_ROWS(db, "SELECT k1, k2 FROM wr_mat m WHERE EXISTS (SELECT 1 FROM wr_mat o WHERE o.tag = m.tag AND o.k1 != m.k1) ORDER BY k1",
               "Alpha,1;Gamma,5");
    /* Multi-row PK swap */
    CHECK(sqlite3_exec(db, "UPDATE wr_mat SET k2 = 3 - k2 WHERE k1 = 'alpha';", NULL, NULL, NULL) == SQLITE_OK,
          "wr_mat multi-row PK swap");
    CHECK_ROWS(db, "SELECT k1, k2, body FROM wr_mat WHERE k1 = 'ALPHA' ORDER BY k2", "alpha,1,s2;Alpha,2,s1");
    /* >4 KiB overflow row + in-place grow past 8 KiB + shrink back */
    CHECK(sqlite3_exec(db,
        "CREATE TABLE wr_ovf(k TEXT PRIMARY KEY, payload BLOB) WITHOUT ROWID;"
        "INSERT INTO wr_ovf VALUES('big', zeroblob(12000)), ('grow', zeroblob(16));"
        "UPDATE wr_ovf SET payload = zeroblob(9000) WHERE k = 'grow';"
        "UPDATE wr_ovf SET payload = zeroblob(32) WHERE k = 'big';",
        NULL, NULL, NULL) == SQLITE_OK, "wr_ovf overflow grow/shrink");
    CHECK_ROWS(db, "SELECT k, length(payload) FROM wr_ovf ORDER BY k", "big,32;grow,9000");
    /* ALTER COLUMN TYPE on WITHOUT ROWID PK column */
    CHECK(sqlite3_exec(db,
        "CREATE TABLE wr_alt(id TEXT PRIMARY KEY, v TEXT) WITHOUT ROWID;"
        "INSERT INTO wr_alt VALUES('10', 'ten'), ('2', 'two');"
        "ALTER TABLE wr_alt ALTER COLUMN id TYPE INTEGER;",
        NULL, NULL, NULL) == SQLITE_OK, "wr_alt alter PK type");
    CHECK_ROWS(db, "SELECT id, typeof(id), v FROM wr_alt", "2,integer,two;10,integer,ten");

    /* Clustered WITHOUT ROWID strict upper-bound regression (ASC `< X`, DESC `> X` on final PK col)
     * across SELECT, UPDATE, DELETE, COUNT/MIN/MAX, EXISTS, ORDER BY+LIMIT/OFFSET, OR-union, and skip-scan. */
    CHECK(sqlite3_exec(db,
        "CREATE TABLE wr_asc(id INT, v INT, PRIMARY KEY(id ASC)) WITHOUT ROWID;"
        "INSERT INTO wr_asc VALUES(2,10),(4,20),(6,30),(8,40),(10,50);"
        "CREATE TABLE wr_desc(id INT, v INT, PRIMARY KEY(id DESC)) WITHOUT ROWID;"
        "INSERT INTO wr_desc VALUES(2,10),(4,20),(6,30),(8,40),(10,50);"
        "CREATE TABLE wr_txt(k TEXT COLLATE NOCASE, v INT, PRIMARY KEY(k ASC)) WITHOUT ROWID;"
        "INSERT INTO wr_txt VALUES('a',1),('B',2),('c',3);"
        "CREATE TABLE wr_comp(a INT, b INT, v INT, PRIMARY KEY(a ASC, b DESC)) WITHOUT ROWID;"
        "INSERT INTO wr_comp VALUES(1,2,10),(1,4,20),(1,6,30),(2,2,40),(2,6,50);",
        NULL, NULL, NULL) == SQLITE_OK, "wr strict-bound setup");
    CHECK_ROWS(db, "SELECT id FROM wr_asc WHERE id < 6 ORDER BY id", "2;4");
    CHECK_ROWS(db, "SELECT COUNT(*), MIN(id), MAX(id) FROM wr_asc WHERE id < 6", "2,2,4");
    CHECK_ROWS(db, "SELECT EXISTS(SELECT 1 FROM wr_asc WHERE id < 2)", "0");
    CHECK_ROWS(db, "SELECT id FROM wr_asc WHERE id < 6 ORDER BY id LIMIT 2 OFFSET 1", "4");
    CHECK_ROWS(db, "SELECT id FROM wr_asc WHERE id < 4 OR id > 8 ORDER BY id", "2;10");
    CHECK(sqlite3_exec(db, "UPDATE wr_asc SET v = 99 WHERE id < 6;", NULL, NULL, NULL) == SQLITE_OK, "wr_asc update <6");
    CHECK(sqlite3_changes(db) == 2, "wr_asc update <6 excludes boundary 6");
    CHECK_ROWS(db, "SELECT id, v FROM wr_asc WHERE id <= 6 ORDER BY id", "2,99;4,99;6,30");
    CHECK(sqlite3_exec(db, "DELETE FROM wr_asc WHERE id < 4;", NULL, NULL, NULL) == SQLITE_OK, "wr_asc delete <4");
    CHECK(sqlite3_changes(db) == 1, "wr_asc delete <4 excludes boundary 4");
    CHECK_ROWS(db, "SELECT id FROM wr_asc ORDER BY id", "4;6;8;10");

    CHECK_ROWS(db, "SELECT id FROM wr_desc WHERE id > 6 ORDER BY id", "8;10");
    CHECK_ROWS(db, "SELECT COUNT(*), MIN(id), MAX(id) FROM wr_desc WHERE id > 6", "2,8,10");
    CHECK_ROWS(db, "SELECT EXISTS(SELECT 1 FROM wr_desc WHERE id > 10)", "0");
    CHECK_ROWS(db, "SELECT id FROM wr_desc WHERE id > 6 ORDER BY id DESC LIMIT 2 OFFSET 1", "8");
    CHECK_ROWS(db, "SELECT id FROM wr_desc WHERE id > 8 OR id < 4 ORDER BY id", "2;10");
    CHECK_ROWS(db, "SELECT k FROM wr_txt WHERE k < 'b' ORDER BY k", "a");
    CHECK_ROWS(db, "SELECT COUNT(*) FROM wr_txt WHERE k < 'b'", "1");
    CHECK_ROWS(db, "SELECT a, b FROM wr_comp WHERE a = 1 AND b > 4 ORDER BY b", "1,6");
    CHECK_ROWS(db, "SELECT COUNT(*), MIN(b), MAX(b) FROM wr_comp WHERE a = 1 AND b > 4", "1,6,6");
    CHECK_ROWS(db, "SELECT a, b FROM wr_comp WHERE a < 2 ORDER BY a, b", "1,2;1,4;1,6");
    /* Composite-PK prefix-skip scan candidate (low NDV on leading col, strict upper bound on trailing col) */
    CHECK(sqlite3_exec(db,
        "CREATE TABLE wr_skip(g INT, b INT, v INT, PRIMARY KEY(g ASC, b ASC)) WITHOUT ROWID;"
        "WITH RECURSIVE s(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM s WHERE x < 100) "
        "INSERT INTO wr_skip SELECT x % 3, x, x FROM s;",
        NULL, NULL, NULL) == SQLITE_OK, "wr_skip setup");
    CHECK_ROWS(db, "SELECT COUNT(*) FROM wr_skip WHERE b < 50", "49");
    CHECK_ROWS(db, "SELECT COUNT(*) FROM wr_skip WHERE b <= 50", "50");

    /* integrity_check / quick_check */
    CHECK_ROWS(db, "PRAGMA integrity_check", "ok");
    CHECK_ROWS(db, "PRAGMA quick_check", "ok");
    CHECK_ROWS(db, "PRAGMA integrity_check(kv)", "ok");
    CHECK_ERR(db, "PRAGMA integrity_check(nosuch)", "no such table: nosuch");

    /* ANALYZE checks its target and gathers nothing */
    CHECK(sqlite3_exec(db, "ANALYZE; ANALYZE kv; ANALYZE main.kv", NULL, NULL, NULL) == SQLITE_OK, "ANALYZE");
    CHECK_ERR(db, "ANALYZE nosuch", "no such table: nosuch");

    CHECK(check_index_build(db), "file-backed CREATE INDEX");
    sqlite3 *peer = NULL;
    CHECK(sqlite3_open(path, &peer) == SQLITE_OK, "open concurrent index writer");
    CHECK(sqlite3_exec(db, "BEGIN; CREATE INDEX pending ON ib(v,k);", NULL, NULL, NULL)
          == SQLITE_OK, "stage index over a snapshot");
    CHECK(sqlite3_exec(peer, "UPDATE ib SET k='new' WHERE id=11", NULL, NULL, NULL)
          == SQLITE_OK, "other connection can write during the build transaction");
    CHECK_ERR(db, "COMMIT", "database snapshot conflict (SSI)");
    CHECK(sqlite3_exec(db, "ROLLBACK; CREATE INDEX pending ON ib(v,k);", NULL, NULL, NULL)
          == SQLITE_OK, "aborted build unpublished, retry succeeds");
    CHECK_ROWS(peer, "SELECT id FROM ib WHERE v=11 AND k='new'", "11");
    CHECK_ROWS(peer, "PRAGMA integrity_check", "ok");
    sqlite3_close(peer);
    sqlite3 *mem = NULL;
    CHECK(sqlite3_open(":memory:", &mem) == SQLITE_OK, "open in-memory index test");
    CHECK(check_index_build(mem), "in-memory CREATE INDEX");
    sqlite3_close(mem);

    /* WITHOUT ROWID and packed indexes survive reopening */
    sqlite3_close(db);
    db = NULL;
    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "reopen parity db");
    CHECK_ERR(db, "INSERT INTO ib VALUES(12,'twelve',11)", "UNIQUE constraint failed: ib.v");
    CHECK_ROWS(db, "SELECT * FROM kv", "alpha,6;mid,3;zeta,1");
    CHECK_ERR(db, "SELECT rowid FROM kv", "no such column: rowid");
    CHECK_ROWS(db, "PRAGMA integrity_check", "ok");

    sqlite3_close(db);
    unlink_db_files(path);
    printf("  [PASS] Suite 9: SQLite parity (recursive CTEs, WITH before DML, UTF-8 functions, integrity_check, WITHOUT ROWID, ANALYZE)\n");
    return 1;
}

/* =========================================================================
 * Suite 10: Standard SQLite File Format Rejection (API-Compatible Only)
 * ========================================================================= */
static int write_raw_file(const char *path, const uint8_t *data, size_t len) {
    FILE *f = fopen(path, "wb");
    if (!f) return -1;
    size_t w = fwrite(data, 1, len, f);
    int crc = fclose(f);
    return (w == len && crc == 0) ? 0 : -1;
}

static int suite_10_sqlite_file_format_rejection(void) {
    char sq3_path[128], sq2_path[128], ro_path[128], wal_path[128], wal_shm[144], main_path[128], junk_path[128];
    snprintf(sq3_path,  sizeof(sq3_path),  "/tmp/mvcc_prod_sq3_%d.db",  (int)getpid());
    snprintf(sq2_path,  sizeof(sq2_path),  "/tmp/mvcc_prod_sq2_%d.db",  (int)getpid());
    snprintf(ro_path,   sizeof(ro_path),   "/tmp/mvcc_prod_ro_%d.db",   (int)getpid());
    snprintf(wal_path,  sizeof(wal_path),  "/tmp/mvcc_prod_wal_%d.db",  (int)getpid());
    snprintf(wal_shm,   sizeof(wal_shm),   "%s-shm", wal_path);
    snprintf(main_path, sizeof(main_path), "/tmp/mvcc_prod_main_%d.db", (int)getpid());
    snprintf(junk_path, sizeof(junk_path), "/tmp/mvcc_prod_junk_%d.db", (int)getpid());

    chmod(ro_path, 0644);
    unlink_db_files(sq3_path);
    unlink_db_files(sq2_path);
    unlink_db_files(ro_path);
    unlink_db_files(wal_path);
    unlink_db_files(main_path);
    unlink_db_files(junk_path);

    uint8_t sq3_page[4096];
    memset(sq3_page, 0, sizeof(sq3_page));
    memcpy(sq3_page, "SQLite format 3\0", 16);
    CHECK(write_raw_file(sq3_path, sq3_page, sizeof(sq3_page)) == 0, "write sqlite3 fixture");

    /* 1. sqlite3_open returns SQLITE_NOTADB with clear errmsg and creates no -shm sidecar */
    sqlite3 *db = NULL;
    int rc = sqlite3_open(sq3_path, &db);
    CHECK(rc == SQLITE_NOTADB, "sqlite3_open on SQLite 3 file must return SQLITE_NOTADB");
    CHECK(db != NULL, "sqlite3_open error handle should be allocated for sqlite3_errmsg");
    CHECK(sqlite3_errcode(db) == SQLITE_NOTADB, "sqlite3_errcode == SQLITE_NOTADB");
    CHECK(strstr(sqlite3_errmsg(db), "SQLite file format is not supported") != NULL,
          "sqlite3_errmsg must explain SQLite file format is not supported");
    CHECK(strstr(sqlite3_errmsg(db), "API-compatible") != NULL,
          "sqlite3_errmsg must mention API compatibility");
    sqlite3_close(db);
    db = NULL;

    char shm_check[144];
    snprintf(shm_check, sizeof(shm_check), "%s-shm", sq3_path);
    CHECK(file_size_bytes(shm_check) == -1, "opening SQLite 3 file must not create -shm sidecar");
    CHECK(file_size_bytes(sq3_path) == (long long)sizeof(sq3_page), "SQLite 3 file size untouched");

    /* 2. sqlite3_open_v2 with READONLY and file: URI */
    rc = sqlite3_open_v2(sq3_path, &db, SQLITE_OPEN_READONLY, NULL);
    CHECK(rc == SQLITE_NOTADB && db != NULL, "open_v2 READONLY on SQLite 3 file -> SQLITE_NOTADB");
    CHECK(strstr(sqlite3_errmsg(db), "SQLite file format is not supported") != NULL, "open_v2 READONLY errmsg");
    sqlite3_close(db);
    db = NULL;

    char uri[256];
    snprintf(uri, sizeof(uri), "file:%s?mode=ro", sq3_path);
    rc = sqlite3_open_v2(uri, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_URI, NULL);
    CHECK(rc == SQLITE_NOTADB && db != NULL, "open_v2 URI on SQLite 3 file -> SQLITE_NOTADB");
    CHECK(strstr(sqlite3_errmsg(db), "SQLite file format is not supported") != NULL, "open_v2 URI errmsg");
    sqlite3_close(db);
    db = NULL;

    /* 3. Read-only (0444) SQLite 3 file still reports SQLITE_NOTADB (not SQLITE_CANTOPEN) */
    CHECK(write_raw_file(ro_path, sq3_page, sizeof(sq3_page)) == 0, "write ro sqlite3 fixture");
    CHECK(chmod(ro_path, 0444) == 0, "chmod 0444 ro sqlite3 fixture");
    rc = sqlite3_open_v2(ro_path, &db, SQLITE_OPEN_READONLY, NULL);
    CHECK(rc == SQLITE_NOTADB && db != NULL, "0444 SQLite 3 file -> SQLITE_NOTADB");
    CHECK(strstr(sqlite3_errmsg(db), "SQLite file format is not supported") != NULL, "0444 SQLite 3 errmsg");
    sqlite3_close(db);
    db = NULL;
    chmod(ro_path, 0644);

    /* 4. Existing SQLite WAL -shm sidecar is left untouched */
    const uint8_t sentinel_shm[32] = "STOCK_SQLITE_WAL_SHM_SENTINEL__";
    CHECK(write_raw_file(wal_path, sq3_page, sizeof(sq3_page)) == 0, "write wal sqlite3 fixture");
    CHECK(write_raw_file(wal_shm, sentinel_shm, sizeof(sentinel_shm)) == 0, "write wal shm sentinel");
    rc = sqlite3_open(wal_path, &db);
    CHECK(rc == SQLITE_NOTADB, "WAL SQLite 3 file -> SQLITE_NOTADB");
    if (db) { sqlite3_close(db); db = NULL; }
    CHECK(file_size_bytes(wal_shm) == (long long)sizeof(sentinel_shm), "existing -shm size untouched");
    {
        uint8_t verify[32];
        FILE *f = fopen(wal_shm, "rb");
        CHECK(f != NULL && fread(verify, 1, sizeof(verify), f) == sizeof(verify), "read back -shm sentinel");
        fclose(f);
        CHECK(memcmp(verify, sentinel_shm, sizeof(sentinel_shm)) == 0, "existing -shm contents untouched");
    }

    /* 5. db_engine_open returns DB_NOTADB and sqlite3_errstr explains it */
    db_engine *eng = NULL;
    rc = db_engine_open(sq3_path, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, &eng);
    CHECK(rc == DB_NOTADB && eng == NULL, "db_engine_open on SQLite 3 file -> DB_NOTADB");
    CHECK(strstr(sqlite3_errstr(DB_NOTADB), "SQLite file format is not supported") != NULL,
          "sqlite3_errstr(DB_NOTADB) explains unsupported SQLite format");

    /* 6. ATTACH DATABASE on a SQLite 3 file returns SQLITE_NOTADB with clear errmsg */
    CHECK(sqlite3_open(main_path, &db) == SQLITE_OK, "open main mvcc db");
    char attach_sql[256];
    snprintf(attach_sql, sizeof(attach_sql), "ATTACH DATABASE '%s' AS legacy;", sq3_path);
    char *errmsg = NULL;
    rc = sqlite3_exec(db, attach_sql, NULL, NULL, &errmsg);
    CHECK(rc == SQLITE_NOTADB, "ATTACH SQLite 3 file -> SQLITE_NOTADB");
    CHECK(errmsg != NULL && strstr(errmsg, "SQLite file format is not supported") != NULL,
          "ATTACH errmsg explains unsupported SQLite format");
    sqlite3_free(errmsg);
    sqlite3_close(db);
    db = NULL;

    /* 7. SQLite 2.1 header also returns SQLITE_NOTADB */
    uint8_t sq2_page[64];
    memset(sq2_page, 0, sizeof(sq2_page));
    memcpy(sq2_page, "** This file contains an SQLite 2.1 database **\0", 48);
    CHECK(write_raw_file(sq2_path, sq2_page, sizeof(sq2_page)) == 0, "write sqlite2 fixture");
    rc = sqlite3_open(sq2_path, &db);
    CHECK(rc == SQLITE_NOTADB && db != NULL, "SQLite 2.1 file -> SQLITE_NOTADB");
    CHECK(strstr(sqlite3_errmsg(db), "SQLite file format is not supported") != NULL, "SQLite 2.1 errmsg");
    sqlite3_close(db);
    db = NULL;

    /* 8. Arbitrary non-SQLite corrupt bytes still return SQLITE_CORRUPT */
    uint8_t junk[4096];
    memset(junk, 0xAB, sizeof(junk));
    CHECK(write_raw_file(junk_path, junk, sizeof(junk)) == 0, "write junk fixture");
    rc = sqlite3_open(junk_path, &db);
    CHECK(rc == SQLITE_CORRUPT && db != NULL, "non-SQLite corrupt file -> SQLITE_CORRUPT");
    sqlite3_close(db);
    db = NULL;

    unlink_db_files(sq3_path);
    unlink_db_files(sq2_path);
    unlink_db_files(ro_path);
    unlink_db_files(wal_path);
    unlink_db_files(main_path);
    unlink_db_files(junk_path);
    printf("  [PASS] Suite 10: Standard SQLite file format rejection (SQLITE_NOTADB, errmsg, RO 0444, WAL -shm preserved, ATTACH, db_engine_open, SQLite 2.1)\n");
    return 1;
}

/* =========================================================================
 * Suite 11: Production-Hardening Parity (RO 0444/0555, Star Joins, Join Rowid,
 *           STRICT, GLOB, Index COLLATE, CTE Hints, GenCols, RENAME COL, Views)
 * ========================================================================= */
static int suite_11_production_hardening(void) {
    char ro_dir[128], ro_db[160], rw_db[128], bk_db[128];
    snprintf(ro_dir, sizeof(ro_dir), "/tmp/mvcc_prod_rodir_%d", (int)getpid());
    snprintf(ro_db,  sizeof(ro_db),  "%s/app.db", ro_dir);
    snprintf(rw_db,  sizeof(rw_db),  "/tmp/mvcc_prod_s11_%d.db", (int)getpid());
    snprintf(bk_db,  sizeof(bk_db),  "/tmp/mvcc_prod_s11_bk_%d.db", (int)getpid());

    chmod(ro_dir, 0755);
    chmod(ro_db, 0644);
    unlink_db_files(ro_db);
    rmdir(ro_dir);
    unlink_db_files(rw_db);
    unlink_db_files(bk_db);

    /* 1. True SQLITE_OPEN_READONLY on chmod 0444 file inside chmod 0555 directory + RO-then-RW */
    CHECK(mkdir(ro_dir, 0755) == 0, "mkdir ro_dir");
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(ro_db, &db) == SQLITE_OK, "create ro_db");
    CHECK(sqlite3_exec(db, "CREATE TABLE ro_t(id INTEGER PRIMARY KEY, v INT); INSERT INTO ro_t VALUES (1,10),(2,32);", NULL, NULL, NULL) == SQLITE_OK, "seed ro_db");
    CHECK(sqlite3_close(db) == SQLITE_OK, "close ro_db");
    db = NULL;
    {
        char shm[176];
        snprintf(shm, sizeof(shm), "%s-shm", ro_db);
        unlink(shm);
    }
    CHECK(chmod(ro_db, 0444) == 0, "chmod 0444 ro_db");
    CHECK(chmod(ro_dir, 0555) == 0, "chmod 0555 ro_dir");
    {
        sqlite3 *ro = NULL, *rw_fail = NULL;
        CHECK(sqlite3_open_v2(ro_db, &ro, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK, "open RO on 0444/0555");
        int64_t sum = 0;
        CHECK(query_i64(ro, "SELECT SUM(v) FROM ro_t", &sum) == SQLITE_OK && sum == 42, "read 0444/0555 sum==42");
        CHECK(sqlite3_exec(ro, "INSERT INTO ro_t VALUES (3, 1)", NULL, NULL, NULL) == SQLITE_READONLY, "write on RO fails");
        /* A privileged process (e.g. root in a container) may write a 0444
         * file in a 0555 directory, as stock SQLite would. Check the refusal
         * only where the OS enforces the mode bits. */
        int perms_enforced = faccessat(AT_FDCWD, ro_db, W_OK, AT_EACCESS) != 0;
        if (perms_enforced) {
            int rw_rc = sqlite3_open_v2(ro_db, &rw_fail, SQLITE_OPEN_READWRITE, NULL);
            CHECK(rw_rc != SQLITE_OK, "RW open on 0444 must not reuse RO SharedDb");
            if (rw_fail) sqlite3_close(rw_fail);
        }
        char shm[176];
        snprintf(shm, sizeof(shm), "%s-shm", ro_db);
        if (faccessat(AT_FDCWD, ro_dir, W_OK, AT_EACCESS) != 0)
            CHECK(file_size_bytes(shm) == -1, "RO open on 0444/0555 creates no -shm");
        CHECK(sqlite3_close(ro) == SQLITE_OK, "close RO");
    }
    chmod(ro_dir, 0755);
    chmod(ro_db, 0644);
    /* RO opened first on writable 0644 file, then RW in same process */
    {
        sqlite3 *ro = NULL, *rw = NULL;
        CHECK(sqlite3_open_v2(ro_db, &ro, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK, "open RO first on 0644");
        CHECK(sqlite3_open_v2(ro_db, &rw, SQLITE_OPEN_READWRITE, NULL) == SQLITE_OK, "open RW second on 0644");
        CHECK(sqlite3_exec(rw, "INSERT INTO ro_t VALUES (3, 58);", NULL, NULL, NULL) == SQLITE_OK, "RW insert after RO");
        int64_t sum_ro = 0, sum_rw = 0;
        CHECK(query_i64(rw, "SELECT SUM(v) FROM ro_t", &sum_rw) == SQLITE_OK && sum_rw == 100, "RW sees 100");
        CHECK(query_i64(ro, "SELECT SUM(v) FROM ro_t", &sum_ro) == SQLITE_OK && sum_ro == 100, "RO sees 100");
        CHECK(sqlite3_close(rw) == SQLITE_OK && sqlite3_close(ro) == SQLITE_OK, "close RW & RO");
    }

    /* 2. Open on-disk DB for SQL features + cold reopen */
    CHECK(sqlite3_open(rw_db, &db) == SQLITE_OK, "open s11 db");

    /* 2a. t.rowid / _rowid_ / oid in INNER & LEFT joins + WITHOUT ROWID error */
    CHECK(sqlite3_exec(db,
        "CREATE TABLE ja(x TEXT); INSERT INTO ja VALUES ('a'),('b');"
        "CREATE TABLE jb(k INT, y TEXT); INSERT INTO jb VALUES (1,'one');"
        "CREATE TABLE jwr(k TEXT PRIMARY KEY, v INT) WITHOUT ROWID; INSERT INTO jwr VALUES ('a',10);",
        NULL, NULL, NULL) == SQLITE_OK, "create join rowid tables");
    CHECK_ROWS(db, "SELECT ja.rowid, jb._rowid_, jb.oid FROM ja LEFT JOIN jb ON ja.rowid = jb.k ORDER BY ja.rowid",
               "1,1,1;2,NULL,NULL");
    CHECK_ERR(db, "SELECT jwr.rowid FROM ja JOIN jwr ON ja.x = jwr.k", "no such column: jwr.rowid");

    /* 2b. Star join (5-table indexed fact + 4 dims) completes without Cartesian explosion */
    CHECK(sqlite3_exec(db,
        "CREATE TABLE sf(id INTEGER PRIMARY KEY, a1 INT, a2 INT, a3 INT, a4 INT, val INT);"
        "CREATE TABLE sd1(id INT PRIMARY KEY, v INT); CREATE TABLE sd2(id INT PRIMARY KEY, v INT);"
        "CREATE TABLE sd3(id INT PRIMARY KEY, v INT); CREATE TABLE sd4(id INT PRIMARY KEY, v INT);"
        "WITH RECURSIVE c(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM c WHERE x<25) INSERT INTO sd1 SELECT x, x FROM c;"
        "INSERT INTO sd2 SELECT id, v FROM sd1; INSERT INTO sd3 SELECT id, v FROM sd1; INSERT INTO sd4 SELECT id, v FROM sd1;"
        "WITH RECURSIVE c(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM c WHERE x<2000) "
        "INSERT INTO sf SELECT x, (x%25)+1, ((x*3)%25)+1, ((x*7)%25)+1, ((x*11)%25)+1, 1 FROM c;"
        "CREATE INDEX sfa1 ON sf(a1); CREATE INDEX sfa2 ON sf(a2); CREATE INDEX sfa3 ON sf(a3); CREATE INDEX sfa4 ON sf(a4);",
        NULL, NULL, NULL) == SQLITE_OK, "seed star join tables");
    {
        int64_t cnt = 0;
        CHECK(query_i64(db,
            "SELECT COUNT(*) FROM sf JOIN sd1 ON sf.a1=sd1.id JOIN sd2 ON sf.a2=sd2.id "
            "JOIN sd3 ON sf.a3=sd3.id JOIN sd4 ON sf.a4=sd4.id", &cnt) == SQLITE_OK && cnt == 2000,
            "5-table star join count==2000");
        CHECK(query_i64(db,
            "SELECT COUNT(*) FROM sf LEFT JOIN sd1 ON sf.a1=sd1.id LEFT JOIN sd2 ON sf.a2=sd2.id "
            "LEFT JOIN sd3 ON sf.a3=sd3.id LEFT JOIN sd4 ON sf.a4=sd4.id", &cnt) == SQLITE_OK && cnt == 2000,
            "5-table LEFT star join count==2000");
    }

    /* 2c. STRICT tables + SQLITE_CONSTRAINT_DATATYPE */
    CHECK(sqlite3_exec(db,
        "CREATE TABLE st(id INTEGER PRIMARY KEY, n INT, r REAL, t TEXT, b BLOB, a ANY) STRICT;"
        "INSERT INTO st VALUES (1, '42', 3, 99, X'ABCD', 'keep');",
        NULL, NULL, NULL) == SQLITE_OK, "create & insert STRICT");
    CHECK_ROWS(db, "SELECT typeof(n), n, typeof(r), typeof(t), typeof(b), typeof(a) FROM st",
               "integer,42,real,text,blob,text");
    sqlite3_extended_result_codes(db, 1);
    CHECK(sqlite3_exec(db, "INSERT INTO st(id, n) VALUES (2, 'not_an_int')", NULL, NULL, NULL) == SQLITE_CONSTRAINT_DATATYPE,
          "STRICT INT rejects text with SQLITE_CONSTRAINT_DATATYPE");
    CHECK(sqlite3_exec(db, "INSERT INTO st(id, b) VALUES (3, 'text_not_blob')", NULL, NULL, NULL) == SQLITE_CONSTRAINT_DATATYPE,
          "STRICT BLOB rejects text with SQLITE_CONSTRAINT_DATATYPE");
    sqlite3_extended_result_codes(db, 0);

    /* 2d. GLOB / NOT GLOB / glob(pat, str) */
    CHECK_ROWS(db, "SELECT 'Hello' GLOB 'H*o', 'Hello' GLOB 'h*o', 'abc' GLOB 'a[a-z]?', 'abc' NOT GLOB 'a[^x]c', glob('foo*', 'foobar')",
               "1,0,1,0,1");

    /* 2e. COLLATE on CREATE INDEX + MATERIALIZED / NOT MATERIALIZED CTE hints */
    CHECK(sqlite3_exec(db,
        "CREATE TABLE ci(id INTEGER PRIMARY KEY, name TEXT);"
        "CREATE UNIQUE INDEX idx_ci_nc ON ci(name COLLATE NOCASE);"
        "INSERT INTO ci VALUES (1, 'Alice'), (2, 'Bob');",
        NULL, NULL, NULL) == SQLITE_OK, "CREATE UNIQUE INDEX COLLATE NOCASE");
    CHECK_ERR(db, "INSERT INTO ci VALUES (3, 'ALICE')", "UNIQUE constraint failed: ci.name");
    CHECK_ROWS(db,
        "WITH m AS MATERIALIZED (SELECT id FROM ci WHERE name = 'alice' COLLATE NOCASE), "
        "nm AS NOT MATERIALIZED (SELECT id FROM ci WHERE name = 'BOB' COLLATE NOCASE) "
        "SELECT id FROM m UNION ALL SELECT id FROM nm ORDER BY id",
        "1;2");

    /* 2f. Generated columns (VIRTUAL & STORED) + ALTER TABLE ADD COLUMN ... VIRTUAL + RENAME COLUMN */
    CHECK(sqlite3_exec(db,
        "CREATE TABLE gc(id INTEGER PRIMARY KEY, a INT, b INT, "
        "s INT GENERATED ALWAYS AS (a + b) STORED, "
        "v INT AS (s * 2) VIRTUAL);"
        "CREATE INDEX idx_gc_v ON gc(v);"
        "INSERT INTO gc VALUES (1, 3, 4), (2, 10, 5);"
        "UPDATE gc SET a = 6 WHERE id = 1;"
        "ALTER TABLE gc ADD COLUMN w INT AS (v + 1) VIRTUAL;"
        "ALTER TABLE gc RENAME COLUMN a TO alpha;",
        NULL, NULL, NULL) == SQLITE_OK, "gen cols + ADD VIRTUAL + RENAME COLUMN");
    CHECK_ROWS(db, "SELECT id, alpha, b, s, v, w FROM gc ORDER BY id", "1,6,4,10,20,21;2,10,5,15,30,31");
    CHECK_ERR(db, "INSERT INTO gc(id, s) VALUES (3, 99)", "cannot INSERT into generated column \"s\"");
    CHECK_ERR(db, "UPDATE gc SET v = 0 WHERE id = 1", "cannot UPDATE generated column \"v\"");
    CHECK_ROWS(db, "PRAGMA table_xinfo(gc)",
               "0,id,INTEGER,0,NULL,1,0;1,alpha,INT,0,NULL,0,0;2,b,INT,0,NULL,0,0;3,s,INT,0,NULL,0,3;4,v,INT,0,NULL,0,2;5,w,INT,0,NULL,0,2");

    /* 2g. CREATE VIEW / TEMP VIEW / DROP VIEW + backup + cold reopen */
    CHECK(sqlite3_exec(db,
        "CREATE VIEW v_gc(vid, total) AS SELECT id, w FROM gc WHERE v >= 20;"
        "CREATE TEMP VIEW tv_gc AS SELECT COUNT(*) AS n FROM v_gc;",
        NULL, NULL, NULL) == SQLITE_OK, "CREATE VIEW & TEMP VIEW");
    CHECK_ROWS(db, "SELECT vid, total FROM v_gc ORDER BY vid", "1,21;2,31");
    CHECK_ROWS(db, "SELECT n FROM tv_gc", "2");
    CHECK_ERR(db, "INSERT INTO v_gc VALUES (9, 9)", "cannot modify v_gc because it is a view");
    CHECK_ERR(db, "DROP TABLE v_gc", "use DROP VIEW to delete view v_gc");

    /* 2h. Non-literal DEFAULT (expr) + CURRENT_TIME/DATE/TIMESTAMP + validation */
    CHECK(sqlite3_exec(db,
        "CREATE TABLE dflt("
        "  id INTEGER PRIMARY KEY,"
        "  x INT NOT NULL DEFAULT (1 + 2 * 3),"
        "  s TEXT DEFAULT (lower('HELLO')),"
        "  ts TEXT DEFAULT CURRENT_TIMESTAMP,"
        "  d TEXT DEFAULT CURRENT_DATE,"
        "  t TEXT DEFAULT CURRENT_TIME,"
        "  u INT DEFAULT (unixepoch()),"
        "  bare TEXT DEFAULT hello_bare"
        ");"
        "INSERT INTO dflt(id) VALUES (1);"
        "INSERT INTO dflt DEFAULT VALUES;"
        "INSERT OR REPLACE INTO dflt(id, x, s) VALUES (3, NULL, 'explicit');"
        "UPDATE OR REPLACE dflt SET x = NULL WHERE id = 3;",
        NULL, NULL, NULL) == SQLITE_OK, "DEFAULT (expr) + CURRENT_* DDL & DML");
    CHECK_ROWS(db,
        "SELECT id, x, s, length(ts), length(d), length(t), typeof(u), bare FROM dflt ORDER BY id",
        "1,7,hello,19,10,8,integer,hello_bare;"
        "2,7,hello,19,10,8,integer,hello_bare;"
        "3,7,explicit,19,10,8,integer,hello_bare");
    CHECK_ROWS(db, "SELECT length(CURRENT_TIMESTAMP), length(CURRENT_DATE), length(CURRENT_TIME)",
               "19,10,8");
    CHECK_ROWS(db, "PRAGMA table_info(dflt)",
               "0,id,INTEGER,0,NULL,1;"
               "1,x,INT,1,1 + 2 * 3,0;"
               "2,s,TEXT,0,lower('HELLO'),0;"
               "3,ts,TEXT,0,CURRENT_TIMESTAMP,0;"
               "4,d,TEXT,0,CURRENT_DATE,0;"
               "5,t,TEXT,0,CURRENT_TIME,0;"
               "6,u,INT,0,unixepoch(),0;"
               "7,bare,TEXT,0,hello_bare,0");
    /* STRICT enforces type check on evaluated DEFAULT (expr) */
    CHECK(sqlite3_exec(db, "CREATE TABLE st_dflt(id INTEGER PRIMARY KEY, n INT DEFAULT (lower('BAD'))) STRICT;", NULL, NULL, NULL) == SQLITE_OK,
          "CREATE STRICT table with mismatched DEFAULT (expr)");
    CHECK_ERR(db, "INSERT INTO st_dflt(id) VALUES (1)", "cannot store TEXT value in INT column st_dflt.n");
    /* FK ON DELETE SET DEFAULT evaluates DEFAULT (expr) */
    CHECK(sqlite3_exec(db,
        "PRAGMA foreign_keys = ON;"
        "CREATE TABLE fk_p(id INTEGER PRIMARY KEY);"
        "CREATE TABLE fk_c(id INTEGER PRIMARY KEY, pid INT DEFAULT (1 + 9) REFERENCES fk_p(id) ON DELETE SET DEFAULT);"
        "INSERT INTO fk_p VALUES (1), (10);"
        "INSERT INTO fk_c VALUES (1, 1);"
        "DELETE FROM fk_p WHERE id = 1;",
        NULL, NULL, NULL) == SQLITE_OK, "FK ON DELETE SET DEFAULT with DEFAULT (expr)");
    CHECK_ROWS(db, "SELECT id, pid FROM fk_c", "1,10");
    CHECK_ERR(db, "CREATE TABLE bad_d1(a INT, b INT DEFAULT (a + 1))",
              "default value of column [b] is not constant");
    CHECK_ERR(db, "CREATE TABLE bad_d2(a INT, b INT DEFAULT (?1))",
              "default value of column [b] is not constant");
    CHECK_ERR(db, "CREATE TABLE bad_d3(a INT, b INT DEFAULT (count(*)))",
              "default value of column [b] is not constant");
    CHECK_ERR(db, "ALTER TABLE dflt ADD COLUMN bad_col INT DEFAULT (1 + 1)",
              "Cannot add a column with non-constant default");
    CHECK_ERR(db, "ALTER TABLE dflt ADD COLUMN bad_ts TEXT DEFAULT CURRENT_TIMESTAMP",
              "Cannot add a column with non-constant default");
    /* Constant parenthesized literal IS allowed in ALTER TABLE ADD COLUMN */
    CHECK(sqlite3_exec(db, "ALTER TABLE dflt ADD COLUMN c5 INT DEFAULT (5);", NULL, NULL, NULL) == SQLITE_OK,
          "ALTER TABLE ADD COLUMN DEFAULT (5) allowed");
    CHECK_ROWS(db, "SELECT c5 FROM dflt WHERE id = 1", "5");

    /* Online backup preserves views, generated cols, STRICT, renamed cols, and index collations */
    {
        sqlite3 *dst = NULL;
        CHECK(sqlite3_open(bk_db, &dst) == SQLITE_OK, "open backup dst");
        sqlite3_backup *bk = sqlite3_backup_init(dst, "main", db, "main");
        CHECK(bk != NULL && sqlite3_backup_step(bk, -1) == SQLITE_DONE && sqlite3_backup_finish(bk) == SQLITE_OK,
              "backup s11 db");
        CHECK_ROWS(dst, "SELECT vid, total FROM v_gc ORDER BY vid", "1,21;2,31");
        CHECK(sqlite3_close(dst) == SQLITE_OK, "close backup dst");
    }

    /* Only one of the two triggers names the edited column. Rewriting
       that trigger must preserve its position before and after reopen. */
    CHECK(sqlite3_exec(db, "CREATE TABLE ren(a,b); INSERT INTO ren VALUES(1,2);"
                           "CREATE TABLE log_ren(msg);"
                           "CREATE TRIGGER first_ren AFTER UPDATE OF a ON ren"
                           " BEGIN INSERT INTO log_ren VALUES(new.a); END;"
                           "CREATE TRIGGER next_ren AFTER UPDATE OF b ON ren"
                           " BEGIN INSERT INTO log_ren VALUES(new.b); END;"
                           "ALTER TABLE ren RENAME COLUMN a TO c;"
                           "UPDATE ren SET c=3,b=4;", NULL, NULL, NULL) == SQLITE_OK,
          "stage renamed trigger and keep the other trigger");
    CHECK_ROWS(db, "SELECT msg FROM log_ren ORDER BY rowid", "4;3");

    CHECK(sqlite3_close(db) == SQLITE_OK, "close s11 db");
    db = NULL;

    /* Cold reopen verifies on-disk persistence of views, gen cols, RENAME COLUMN, STRICT, index COLLATE, DEFAULT (expr) */
    CHECK(sqlite3_open(rw_db, &db) == SQLITE_OK, "cold reopen s11 db");
    CHECK(sqlite3_exec(db, "UPDATE ren SET c=5,b=6", NULL, NULL, NULL) == SQLITE_OK,
          "run the renamed trigger after reopening");
    CHECK_ROWS(db, "SELECT msg FROM log_ren ORDER BY rowid", "4;3;6;5");
    CHECK(sqlite3_exec(db, "DROP TABLE ren; DROP TABLE log_ren", NULL, NULL, NULL) == SQLITE_OK,
          "drop both triggers with their table");

    CHECK_ROWS(db, "SELECT vid, total FROM v_gc ORDER BY vid", "1,21;2,31");
    CHECK_ROWS(db, "SELECT id, alpha, s, v, w FROM gc ORDER BY id", "1,6,10,20,21;2,10,15,30,31");
    CHECK(sqlite3_exec(db, "INSERT INTO dflt(id) VALUES (4);", NULL, NULL, NULL) == SQLITE_OK,
          "INSERT DEFAULT (expr) after cold reopen");
    CHECK_ROWS(db, "SELECT id, x, s, length(ts), c5 FROM dflt WHERE id = 4", "4,7,hello,19,5");
    CHECK_ERR(db, "INSERT INTO st(id, n) VALUES (9, 'bad')", "cannot store TEXT value in INT column st.n");
    CHECK_ERR(db, "INSERT INTO ci VALUES (9, 'ALICE')", "UNIQUE constraint failed: ci.name");
    CHECK_ROWS(db, "PRAGMA integrity_check", "ok");
    CHECK(sqlite3_exec(db, "DROP VIEW v_gc;", NULL, NULL, NULL) == SQLITE_OK, "DROP VIEW after reopen");
    CHECK(sqlite3_close(db) == SQLITE_OK, "close reopened s11 db");

    unlink_db_files(ro_db);
    rmdir(ro_dir);
    unlink_db_files(rw_db);
    unlink_db_files(bk_db);
    printf("  [PASS] Suite 11: Production hardening (RO 0444/0555, star joins, join rowid, STRICT, GLOB, index COLLATE, CTE hints, gen cols, RENAME COL, views + cold reopen)\n");
    return 1;
}

int main(void) {
    printf("=== MVCC-Bedrock SQLite Production Acceptance Test Suite ===\n");
    if (suite_1_udfs()) g_pass++;
    if (suite_2_extended_errors()) g_pass++;
    if (suite_3_introspection()) g_pass++;
    if (suite_4_busy_and_interrupt()) g_pass++;
    if (suite_5_online_backup()) g_pass++;
    if (suite_6_streaming_cursor()) g_pass++;
    if (suite_7_durability_fault_injection()) g_pass++;
    if (suite_8_orm_e2e()) g_pass++;
    if (suite_9_sqlite_parity()) g_pass++;
    if (suite_10_sqlite_file_format_rejection()) g_pass++;
    if (suite_11_production_hardening()) g_pass++;

    printf("\nProduction Acceptance Summary: %d passed, %d failed\n", g_pass, g_fail);
    return (g_fail == 0 && g_pass == 11) ? 0 : 1;
}
