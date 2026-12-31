/* PRAGMA integrity_check against pinned roots and deliberately inconsistent
 * SQL/index contents. Corrupt only the dedicated private fixture, through
 * the same Bedrock storage API used by the SQL layer. */
#ifdef __APPLE__
#define _DARWIN_C_SOURCE 1
#else
#define _POSIX_C_SOURCE 200809L
#endif
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "mvcc_sqlite.h"
#include "../sqlite/core_api.h"

#define CHECK(test) do { if (!(test)) { \
    fprintf(stderr, "%s:%d: %s failed\n", __FILE__, __LINE__, #test); \
    exit(1); \
} } while (0)

static void run(sqlite3 *db, const char *sql) {
    if (sqlite3_exec(db, sql, NULL, NULL, NULL) != SQLITE_OK) {
        fprintf(stderr, "%s\n%s\n", sql, sqlite3_errmsg(db));
        exit(1);
    }
}

static void expect(sqlite3 *db, const char *sql, const char *rows) {
    sqlite3_stmt *st = NULL;
    CHECK(sqlite3_prepare_v2(db, sql, -1, &st, NULL) == SQLITE_OK);
    char buf[1024] = "";
    int rc;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        const char *v = (const char *)sqlite3_column_text(st, 0);
        CHECK(v && strlen(buf) + strlen(v) + 2 < sizeof(buf));
        if (buf[0]) strcat(buf, "|");
        strcat(buf, v);
    }
    if (rc != SQLITE_DONE || strcmp(buf, rows) != 0) {
        fprintf(stderr, "%s expected [%s], got [%s] rc=%d (%s)\n",
                sql, rows, buf, rc, sqlite3_errmsg(db));
        exit(1);
    }
    CHECK(sqlite3_finalize(st) == SQLITE_OK);
}

static void expect_corrupt(sqlite3 *db, const char *sql) {
    int rc = sqlite3_exec(db, sql, NULL, NULL, NULL);
    if (rc != SQLITE_CORRUPT) {
        fprintf(stderr, "%s expected SQLITE_CORRUPT, got %d (%s)\n", sql, rc, sqlite3_errmsg(db));
        exit(1);
    }
}

static int cancel_check(void *p) {
    int *calls = p;
    return ++*calls == 3;
}

static void valid_indexes(sqlite3 *db) {
    run(db, "CREATE TABLE sparse(id INTEGER PRIMARY KEY,k TEXT COLLATE NOCASE,n,b BLOB NOT NULL);"
            "CREATE UNIQUE INDEX sparse_kn ON sparse(k DESC,n);"
            "CREATE INDEX sparse_b ON sparse(b DESC);"
            "INSERT INTO sparse VALUES(-9223372036854775807,'a',NULL,x'00FF'),"
            "(-500,'A',NULL,x'00'),(0,NULL,5,x'00'),(42,NULL,5,x'0000'),"
            "(9223372036854775807,'A',1.5,x'');"
            "WITH RECURSIVE r(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM r WHERE i<1500)"
            " INSERT INTO sparse SELECT 100+i*11,'key',i,zeroblob(i%100) FROM r;"
            "CREATE TABLE no_row(k TEXT PRIMARY KEY,n UNIQUE) WITHOUT ROWID;"
            "INSERT INTO no_row VALUES('a',NULL),('b',NULL),('c',-1);");
    expect(db, "PRAGMA integrity_check", "ok");
    expect(db, "PRAGMA quick_check", "ok");
    expect(db, "PRAGMA integrity_check(sparse)", "ok");
    int calls = 0;
    sqlite3_progress_handler(db, 1, cancel_check, &calls);
    CHECK(sqlite3_exec(db, "PRAGMA integrity_check(sparse)", NULL, NULL, NULL) == SQLITE_INTERRUPT);
    sqlite3_progress_handler(db, 0, NULL, NULL);
    expect(db, "PRAGMA integrity_check(sparse)", "ok");
    run(db, "BEGIN; DELETE FROM sparse; CREATE TABLE staged(i);");
    expect(db, "PRAGMA integrity_check", "ok");
    run(db, "ROLLBACK; DROP TABLE sparse; DROP TABLE no_row");
}

typedef struct {
    sqlite3 *peer;
    int mode, calls;
} Guard;

static void gate(sqlite3_context *ctx, int argc, sqlite3_value **argv) {
    (void)argc;
    (void)argv;
    Guard *g = sqlite3_user_data(ctx);
    if (g->mode == 1 && ++g->calls == 1) {
        /* Force a commit and a catalog publication between the first and
         * second row, after the checker has already pinned the old trees. */
        run(g->peer, "DELETE FROM guarded WHERE id=2; DROP INDEX guarded_k");
    }
    if (g->mode == 3) sqlite3_result_null(ctx);
    else sqlite3_result_int(ctx, g->mode != 2);
}

static void snapshot_check(sqlite3 *db, const char *path) {
    Guard guard = {0};
    CHECK(sqlite3_open(path, &guard.peer) == SQLITE_OK);
    CHECK(sqlite3_create_function_v2(db, "gate", 1, SQLITE_UTF8, &guard, gate, NULL, NULL, NULL)
          == SQLITE_OK);
    run(db, "CREATE TABLE guarded(id INTEGER PRIMARY KEY,k TEXT CHECK(gate(k)));"
            "CREATE UNIQUE INDEX guarded_k ON guarded(k);"
            "INSERT INTO guarded VALUES(1,'a'),(2,'b'),(3,'c');");
    guard.mode = 1;
    expect(db, "PRAGMA integrity_check(guarded)", "ok");
    CHECK(guard.calls == 3);
    expect(db, "SELECT count(*) FROM guarded", "2");
    guard.mode = 2;
    expect(db, "PRAGMA integrity_check(1)", "CHECK constraint failed in guarded");
    expect(db, "PRAGMA quick_check(guarded)",
           "CHECK constraint failed in guarded|CHECK constraint failed in guarded");
    guard.mode = 3;
    expect(db, "PRAGMA integrity_check", "ok");
    run(db, "DROP TABLE guarded");
    CHECK(sqlite3_create_function_v2(db, "gate", 1, SQLITE_UTF8, NULL, NULL, NULL, NULL, NULL)
          == SQLITE_OK);
    CHECK(sqlite3_close(guard.peer) == SQLITE_OK);
}

static uint32_t table_id(DbEngine *eng, const char *name) {
    int32_t id = mvcc_engine_find_table(eng, (const uint8_t *)name, strlen(name));
    CHECK(id >= 0);
    return (uint32_t)id;
}

static uint32_t index_id(DbEngine *eng, const char *name) {
    int32_t id = mvcc_engine_find_index(eng, (const uint8_t *)name, strlen(name));
    CHECK(id >= 0);
    return (uint32_t)id;
}

static void inject_mismatches(const char *path) {
    int32_t err = 0;
    DbEngine *eng = mvcc_engine_open_cow((const uint8_t *)path, strlen(path), 8, &err);
    CHECK(eng && !err);
    TxState *tx = mvcc_tx_begin(eng, 0);
    uint8_t row[128];
    uint64_t len, version;
    uint32_t tid = table_id(eng, "missing");
    CHECK(mvcc_tx_get(tx, tid, 1, row, sizeof(row), &len) == 1);
    CHECK(mvcc_tx_put(tx, tid, 2, row, len) == 0);
    const uint8_t bad[] = {2, 1}; /* 1-byte integer missing its body */
    const uint8_t null_row[] = {2, 0};
    CHECK(mvcc_tx_put(tx, table_id(eng, "bad"), 1, bad, sizeof(bad)) == 0);
    CHECK(mvcc_tx_put(tx, table_id(eng, "bad_pk"), 1, bad, sizeof(bad)) == 0);
    CHECK(mvcc_tx_put(tx, table_id(eng, "bad_doc"), 1, bad, sizeof(bad)) == 0);
    CHECK(mvcc_tx_put(tx, table_id(eng, "nn"), 1, null_row, sizeof(null_row)) == 0);
    const uint8_t extra[] = {5, 0x80, 0, 0, 0, 0, 0, 0, 2};
    CHECK(mvcc_tx_idx_put(tx, index_id(eng, "extra_k"), extra, sizeof(extra), 2) == 0);
    /* The packed key says row 1, the accompanying index value says row 17. */
    const uint8_t wrong[] = {0x20, 'q', 0, 0, 0x80, 0, 0, 0, 0, 0, 0, 1};
    CHECK(mvcc_tx_idx_put(tx, index_id(eng, "wrong_k"), wrong, sizeof(wrong), 17) == 0);
    CHECK(mvcc_engine_commit_cow(eng, tx, &version) == 0);
    mvcc_tx_free(tx);
    mvcc_engine_free(eng);
}

static void pinned_freelist_v2_check(const char *dir) {
    char path[256], shm[300];
    snprintf(path, sizeof(path), "%s/fl_v2.db", dir);
    snprintf(shm, sizeof(shm), "%s-shm", path);
    unlink(path);
    unlink(shm);

    sqlite3 *wdb = NULL, *rdb = NULL;
    CHECK(sqlite3_open(path, &wdb) == SQLITE_OK);
    CHECK(sqlite3_open(path, &rdb) == SQLITE_OK);
    run(wdb, "PRAGMA synchronous=NORMAL;");
    run(wdb, "CREATE TABLE kv (id INTEGER PRIMARY KEY, val INTEGER, pad TEXT);");
    /* 3600B pad exceeds COW_DELTA_CAP so every UPDATE forces a physical CoW flush + freelist update. */
    char pad[3601];
    memset(pad, 'X', 3600);
    pad[3600] = '\0';
    char sql[4096];
    run(wdb, "BEGIN;");
    for (int i = 1; i <= 10; i++) {
        snprintf(sql, sizeof(sql), "INSERT INTO kv VALUES (%d, %d, '%s');", i, i, pad);
        run(wdb, sql);
    }
    run(wdb, "COMMIT;");

    /* Pin a long-lived reader snapshot, then push 600 physical commits (creating sealed V2 blocks). */
    run(rdb, "BEGIN READONLY;");
    expect(rdb, "SELECT SUM(val) FROM kv", "55");
    for (int c = 1; c <= 600; c++) {
        pad[0] = (char)('A' + (c % 26));
        snprintf(sql, sizeof(sql), "UPDATE kv SET val = %d, pad = '%s' WHERE id = %d;",
                 c + 100, pad, (c % 10) + 1);
        run(wdb, sql);
    }
    struct stat st_pin;
    CHECK(stat(path, &st_pin) == 0);
    /* Linear O(C) growth (~9-10 MiB for 600 x 16 KiB commits), never quadratic/exponential! */
    CHECK(st_pin.st_size < 24 * 1024 * 1024);

    /* Evict cache and verify pinned reader snapshot is 100% intact on disk. */
    run(rdb, "PRAGMA shrink_memory;");
    expect(rdb, "SELECT SUM(val) FROM kv", "55");
    run(rdb, "COMMIT;");

    /* Unpin + checkpoint: next 600 physical commits must reverse V2 back -> front and recycle cleanly! */
    run(wdb, "PRAGMA wal_checkpoint;");
    for (int c = 1; c <= 600; c++) {
        pad[0] = (char)('a' + (c % 26));
        snprintf(sql, sizeof(sql), "UPDATE kv SET val = %d, pad = '%s' WHERE id = %d;",
                 c + 1000, pad, (c % 10) + 1);
        run(wdb, sql);
    }
    struct stat st_reuse;
    CHECK(stat(path, &st_reuse) == 0);
    CHECK(st_reuse.st_size <= st_pin.st_size + 256 * 1024);

    CHECK(sqlite3_close(rdb) == SQLITE_OK);
    CHECK(sqlite3_close(wdb) == SQLITE_OK);

    /* Cold reopen + integrity_check + VACUUM shrink verification. */
    CHECK(sqlite3_open(path, &wdb) == SQLITE_OK);
    expect(wdb, "PRAGMA integrity_check", "ok");
    expect(wdb, "SELECT COUNT(*) FROM kv", "10");
    run(wdb, "VACUUM;");
    struct stat st_vac;
    CHECK(stat(path, &st_vac) == 0);
    CHECK(st_vac.st_size < 128 * 1024);
    expect(wdb, "PRAGMA integrity_check", "ok");
    CHECK(sqlite3_close(wdb) == SQLITE_OK);

    unlink(path);
    unlink(shm);
}

int main(void) {
    char dir[] = "/tmp/mvcc_integrity_XXXXXX";
    CHECK(mkdtemp(dir));
    pinned_freelist_v2_check(dir);
    char path[256], shm[300];
    snprintf(path, sizeof(path), "%s/db", dir);
    snprintf(shm, sizeof(shm), "%s-shm", path);
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(path, &db) == SQLITE_OK);
    valid_indexes(db);
    snapshot_check(db, path);
    run(db, "CREATE TABLE missing(k TEXT NOT NULL); CREATE UNIQUE INDEX missing_k ON missing(k);"
            "INSERT INTO missing VALUES('alpha'),('beta');"
            "CREATE TABLE bad(k TEXT NOT NULL); CREATE INDEX bad_k ON bad(k); INSERT INTO bad VALUES('k');"
            "CREATE TABLE bad_pk(k INTEGER,id INTEGER PRIMARY KEY); INSERT INTO bad_pk VALUES(7,1);"
            "CREATE TABLE bad_doc(k TEXT); CREATE INDEX bad_doc_k ON bad_doc USING fts(k);"
            "INSERT INTO bad_doc VALUES('word');"
            "CREATE TABLE nn(k TEXT NOT NULL); CREATE INDEX nn_k ON nn(k); INSERT INTO nn VALUES('k');"
            "CREATE TABLE extra(k TEXT); CREATE INDEX extra_k ON extra(k); INSERT INTO extra VALUES('k');"
            "CREATE TABLE wrong(k TEXT); CREATE INDEX wrong_k ON wrong(k); INSERT INTO wrong VALUES('q');");
    expect(db, "PRAGMA integrity_check", "ok");
    CHECK(sqlite3_close(db) == SQLITE_OK);
    inject_mismatches(path);
    CHECK(sqlite3_open(path, &db) == SQLITE_OK);
    expect(db, "PRAGMA quick_check(missing)", "ok");
    expect(db, "PRAGMA integrity_check(missing)",
           "non-unique entry in index missing_k|row 2 missing from index missing_k");
    expect(db, "PRAGMA integrity_check(bad)", "malformed record for row 1 of table bad");
    /* A rewrite or a search must report the record, not read it as NULLs. */
    expect_corrupt(db, "ALTER TABLE bad_pk DROP PRIMARY KEY");
    expect_corrupt(db, "SELECT k FROM bad_doc WHERE fts_match('bad_doc_k','word')");
    expect(db, "PRAGMA quick_check(nn)", "NULL value in nn.k");
    expect(db, "PRAGMA integrity_check(extra)", "wrong # of entries in index extra_k");
    expect(db, "PRAGMA integrity_check(wrong)", "row 1 missing from index wrong_k");
    CHECK(sqlite3_close(db) == SQLITE_OK);
    unlink(path);
    unlink(shm);
    CHECK(rmdir(dir) == 0);
    puts("Integrity checks passed");
    return 0;
}
