/* Writer snapshots, DDL publication, and transaction cleanup. */
#ifdef __APPLE__
#define _DARWIN_C_SOURCE 1
#else
#define _POSIX_C_SOURCE 200809L
#endif
#include "mvcc_sqlite.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CHECK(test) do { if (!(test)) { \
    fprintf(stderr, "%s:%d: %s failed\n", __FILE__, __LINE__, #test); \
    exit(1); \
} } while (0)

static void expect_rc(sqlite3 *db, const char *sql, int want) {
    int rc = sqlite3_exec(db, sql, NULL, NULL, NULL);
    if (rc != want) {
        fprintf(stderr, "%s\nexpected %d, got %d (%s)\n", sql, want, rc, sqlite3_errmsg(db));
        exit(1);
    }
}

static void run(sqlite3 *db, const char *sql) {
    expect_rc(db, sql, SQLITE_OK);
}

static void scalar(sqlite3 *db, const char *sql, const char *want) {
    sqlite3_stmt *s = NULL;
    CHECK(sqlite3_prepare_v2(db, sql, -1, &s, NULL) == SQLITE_OK);
    CHECK(sqlite3_step(s) == SQLITE_ROW);
    const char *v = (const char *)sqlite3_column_text(s, 0);
    if (!v || strcmp(v, want)) {
        fprintf(stderr, "%s\nexpected %s, got %s\n", sql, want, v ? v : "NULL");
        exit(1);
    }
    CHECK(sqlite3_step(s) == SQLITE_DONE);
    CHECK(sqlite3_finalize(s) == SQLITE_OK);
}

static void stale_writer(sqlite3 *a) {
    expect_rc(a, "COMMIT", SQLITE_BUSY_SNAPSHOT);
    CHECK(!sqlite3_get_autocommit(a));
    run(a, "ROLLBACK");
    scalar(a, "PRAGMA integrity_check", "ok");
}

static void insert(sqlite3_stmt *s, int id) {
    CHECK(sqlite3_bind_int(s, 1, id) == SQLITE_OK);
    CHECK(sqlite3_step(s) == SQLITE_DONE);
    CHECK(sqlite3_reset(s) == SQLITE_OK);
}

static void schema_changes(sqlite3 *a, sqlite3 *b) {
    run(a, "CREATE TABLE t(id INTEGER PRIMARY KEY, k INTEGER, v TEXT);"
           "CREATE TABLE other(id INTEGER PRIMARY KEY);"
           "INSERT INTO t VALUES(1,1,'a'),(2,2,'b')");
    sqlite3_stmt *s = NULL;
    CHECK(sqlite3_prepare_v2(a, "INSERT INTO t(id,k,v) VALUES(?1,?1,'c')", -1, &s, NULL) == SQLITE_OK);

    /* The older writer has no idea there is now another index to maintain. */
    run(a, "BEGIN");
    insert(s, 3);
    run(b, "CREATE INDEX t_v ON t(v)");
    stale_writer(a);
    insert(s, 3);
    scalar(a, "SELECT id FROM t WHERE v='c'", "3");

    /* The original catalog stays usable, even after reverting private DDL. */
    run(a, "BEGIN; SAVEPOINT undo; CREATE INDEX private_i ON t(id);"
           "UPDATE t SET v='private' WHERE k=1");
    run(b, "BEGIN; CREATE UNIQUE INDEX t_k ON t(k); COMMIT");
    run(a, "ROLLBACK TO undo; RELEASE undo; UPDATE t SET v='old' WHERE k=1");
    scalar(a, "SELECT v FROM t WHERE k=1", "old");
    stale_writer(a);
    scalar(a, "SELECT v FROM t WHERE k=1", "a");

    run(a, "BEGIN; DELETE FROM t WHERE k BETWEEN 1 AND 2");
    run(b, "DROP INDEX t_k; CREATE INDEX t_k ON t(v DESC)");
    stale_writer(a);
    scalar(a, "SELECT count(*) FROM t", "3");

    run(a, "BEGIN; UPDATE t SET k=k+10 WHERE id=1");
    run(b, "BEGIN; DROP INDEX t_k; COMMIT");
    stale_writer(a);
    run(a, "BEGIN; DELETE FROM t");
    run(b, "ALTER TABLE t ADD COLUMN d INTEGER DEFAULT 9");
    stale_writer(a);
    scalar(a, "SELECT sum(d) FROM t", "27");

    run(a, "BEGIN; UPDATE t SET d=k*2");
    run(b, "BEGIN; ALTER TABLE t ADD COLUMN e INTEGER DEFAULT 42; COMMIT");
    stale_writer(a);
    run(a, "BEGIN; INSERT INTO other VALUES(1)");
    run(b, "CREATE INDEX t_d ON t(d)");
    run(a, "COMMIT");  /* A different table's index does not invalidate this write. */
    scalar(a, "SELECT count(*) FROM other", "1");

    run(a, "BEGIN");
    insert(s, 4);
    run(b, "DROP TABLE t; CREATE TABLE t(v TEXT, id INTEGER PRIMARY KEY, k INTEGER UNIQUE);"
           "INSERT INTO t VALUES('new',1,1)");
    scalar(a, "SELECT v FROM t WHERE id=4", "c");
    stale_writer(a);
    insert(s, 4); /* Rebind the cached column positions and unique index. */
    CHECK(sqlite3_finalize(s) == SQLITE_OK);
    scalar(a, "SELECT v FROM t WHERE k=4", "c");
    scalar(a, "PRAGMA integrity_check", "ok");
}

typedef struct { int commits, rollbacks, veto; } Hooks;

static int commit(void *ctx) {
    Hooks *hooks = ctx;
    hooks->commits++;
    return hooks->veto;
}

static void rollback(void *ctx) {
    ((Hooks *)ctx)->rollbacks++;
}

static void transaction_cleanup(sqlite3 *a, sqlite3 *b) {
    Hooks hooks = {0};
    sqlite3_commit_hook(a, commit, &hooks);
    sqlite3_rollback_hook(a, rollback, &hooks);
    run(a, "BEGIN; SAVEPOINT stage; CREATE TABLE doomed(j INTEGER PRIMARY KEY);"
           "CREATE TRIGGER abort_me BEFORE INSERT ON t WHEN NEW.id=9 "
           "BEGIN SELECT RAISE(ROLLBACK, 'no'); END;"
           "INSERT INTO t VALUES('ok',8,8)");
    expect_rc(a, "INSERT INTO t VALUES('bad',9,9)", SQLITE_CONSTRAINT_TRIGGER);
    CHECK(sqlite3_get_autocommit(a) && hooks.rollbacks == 1 && sqlite3_changes(a) == 0);
    run(a, "BEGIN; CREATE TABLE doomed(j INTEGER PRIMARY KEY); INSERT INTO t VALUES('ok',9,9); COMMIT");
    scalar(a, "SELECT count(*) FROM t", "3");

    run(a, "SAVEPOINT outer_sp; CREATE TABLE vetoed(i); INSERT INTO vetoed VALUES(1);"
           "SAVEPOINT nested; RELEASE nested");
    CHECK(hooks.commits == 1);
    hooks.veto = 1;
    expect_rc(a, "RELEASE outer_sp", SQLITE_CONSTRAINT_COMMITHOOK);
    CHECK(hooks.commits == 2 && hooks.rollbacks == 2);
    hooks.veto = 0;
    run(a, "SAVEPOINT retry; CREATE TABLE vetoed(i); RELEASE retry");
    CHECK(hooks.commits == 3);
    sqlite3_commit_hook(a, NULL, NULL);
    sqlite3_rollback_hook(a, NULL, NULL);

    run(a, "SAVEPOINT root; UPDATE t SET v='first' WHERE id=1; SAVEPOINT nested");
    run(b, "UPDATE t SET v='second' WHERE id=1");
    expect_rc(a, "RELEASE root", SQLITE_BUSY_SNAPSHOT);
    CHECK(!sqlite3_get_autocommit(a));
    run(a, "ROLLBACK TO nested; ROLLBACK TO root; RELEASE root");
    scalar(a, "SELECT v FROM t WHERE id=1", "second");
    scalar(a, "PRAGMA integrity_check", "ok");
}

static void exercise(const char *path, int flags) {
    sqlite3 *a = NULL, *b = NULL;
    flags |= SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE;
    CHECK(sqlite3_open_v2(path, &a, flags, NULL) == SQLITE_OK);
    CHECK(sqlite3_open_v2(path, &b, flags, NULL) == SQLITE_OK);
    CHECK(sqlite3_extended_result_codes(a, 1) == SQLITE_OK);
    schema_changes(a, b);
    transaction_cleanup(a, b);
    CHECK(sqlite3_close(b) == SQLITE_OK);
    CHECK(sqlite3_close(a) == SQLITE_OK);
}

static void native_api(void) {
    db_engine *engine = NULL;
    db_conn *a = NULL, *b = NULL;
    CHECK(db_engine_open(":memory:", SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, &engine) == DB_OK);
    CHECK(db_conn_open(engine, NULL, &a) == DB_OK);
    CHECK(db_conn_open(engine, NULL, &b) == DB_OK);
    CHECK(db_begin(a, DB_READ_WRITE) == DB_OK);
    CHECK(db_exec(a, "CREATE TABLE n(id INTEGER PRIMARY KEY)", NULL) == DB_OK);
    CHECK(db_commit(a) == DB_OK);
    CHECK(db_exec(b, "INSERT INTO n VALUES(1)", NULL) == DB_OK);
    CHECK(db_begin(a, DB_READ_WRITE) == DB_OK);
    CHECK(db_exec(a, "CREATE TABLE undone(k)", NULL) == DB_OK);
    CHECK(db_rollback(a) == DB_OK);
    CHECK(db_begin(a, DB_READ_WRITE) == DB_OK);
    CHECK(db_exec(a, "CREATE TABLE undone(k)", NULL) == DB_OK);
    CHECK(db_exec(b, "INSERT INTO n VALUES(2)", NULL) == DB_OK);
    CHECK(db_commit(a) == DB_CONFLICT);
    CHECK(db_rollback(a) == DB_OK);
    CHECK(db_begin(a, DB_READ_WRITE) == DB_OK);
    CHECK(db_exec(a, "CREATE TABLE undone(k)", NULL) == DB_OK);
    CHECK(db_commit(a) == DB_OK);
    CHECK(db_conn_close(a) == DB_OK);
    CHECK(db_conn_close(b) == DB_OK);
    CHECK(db_engine_close(engine) == DB_OK);
}

int main(void) {
    exercise("write-paths", SQLITE_OPEN_MEMORY | SQLITE_OPEN_SHAREDCACHE);
    char dir[] = "/tmp/mvcc_write_paths_XXXXXX";
    CHECK(mkdtemp(dir));
    char path[256], shm[270];
    snprintf(path, sizeof(path), "%s/db", dir);
    snprintf(shm, sizeof(shm), "%s-shm", path);
    exercise(path, 0);
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(path, &db) == SQLITE_OK);
    scalar(db, "PRAGMA integrity_check", "ok");
    scalar(db, "SELECT v FROM t WHERE k=4", "c");
    CHECK(sqlite3_close(db) == SQLITE_OK);
    unlink(path);
    unlink(shm);
    CHECK(rmdir(dir) == 0);
    native_api();
    puts("Write path tests passed");
    return 0;
}
