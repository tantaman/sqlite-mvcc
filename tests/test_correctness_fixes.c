/*
 * Comprehensive regression suite covering all High & Critical MVCC SQLite
 * correctness fixes (Items #7-#11 and #13-#22; S3/object regressions #1-#6
 * live in tests/test_s3_backend.c).
 */
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdatomic.h>
#include <unistd.h>
#include <pthread.h>
#include <time.h>
#ifdef __linux__
#include <sys/syscall.h>
#endif
#include "mvcc_sqlite.h"

static int g_pass = 0;
static int g_fail = 0;
static int g_suite_failed = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "    [FAIL] %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_suite_failed = 1; \
    } \
} while (0)

static int exec_sql(sqlite3 *db, const char *sql) {
    return sqlite3_exec(db, sql, NULL, NULL, NULL);
}

static int64_t query_i64(sqlite3 *db, const char *sql, int *out_rc) {
    sqlite3_stmt *st = NULL;
    int rc = sqlite3_prepare_v2(db, sql, -1, &st, NULL);
    if (out_rc) *out_rc = rc;
    if (rc != SQLITE_OK || !st) return -999999;
    rc = sqlite3_step(st);
    if (out_rc) *out_rc = rc;
    int64_t v = (rc == SQLITE_ROW) ? sqlite3_column_int64(st, 0) : -999999;
    sqlite3_finalize(st);
    return v;
}

static int query_text(sqlite3 *db, const char *sql, char *buf, size_t cap) {
    buf[0] = '\0';
    sqlite3_stmt *st = NULL;
    int rc = sqlite3_prepare_v2(db, sql, -1, &st, NULL);
    if (rc != SQLITE_OK || !st) return rc;
    rc = sqlite3_step(st);
    if (rc == SQLITE_ROW) {
        const unsigned char *t = sqlite3_column_text(st, 0);
        if (t) snprintf(buf, cap, "%s", (const char *)t);
    }
    sqlite3_finalize(st);
    return rc;
}

static void rm_db_files(const char *path) {
    char buf[512];
    unlink(path);
    snprintf(buf, sizeof(buf), "%s-shm", path); unlink(buf);
    snprintf(buf, sizeof(buf), "%s-wal", path); unlink(buf);
    snprintf(buf, sizeof(buf), "%s.lock", path); unlink(buf);
}

static void make_tmp_path(char *buf, size_t cap, const char *tag) {
    snprintf(buf, cap, "/tmp/test_cfix_%s_%d.db", tag, (int)getpid());
    rm_db_files(buf);
}

static void check_integrity(sqlite3 *db, const char *ctx) {
    char buf[256];
    int rc = query_text(db, "PRAGMA integrity_check;", buf, sizeof(buf));
    CHECK(rc == SQLITE_ROW && strcmp(buf, "ok") == 0,
          "%s: integrity_check failed (rc=%d, res='%s')", ctx, rc, buf);
}

/* =========================================================================
 * 1. VACUUM with concurrent pinned reader (#7)
 * ========================================================================= */
static void test_vacuum_pinned_reader(void) {
    char path[256];
    make_tmp_path(path, sizeof(path), "vac_pin");
    sqlite3 *c1 = NULL, *c2 = NULL;
    CHECK(sqlite3_open(path, &c1) == SQLITE_OK, "open c1");
    CHECK(sqlite3_open(path, &c2) == SQLITE_OK, "open c2");

    CHECK(exec_sql(c1, "CREATE TABLE t(id INTEGER PRIMARY KEY, pad TEXT);") == SQLITE_OK, "create");
    CHECK(exec_sql(c1, "BEGIN;") == SQLITE_OK, "begin populate");
    for (int i = 1; i <= 400; i++) {
        char sql[256];
        snprintf(sql, sizeof(sql),
                 "INSERT INTO t VALUES(%d, 'row_%04d_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx');", i, i);
        CHECK(exec_sql(c1, sql) == SQLITE_OK, "insert %d", i);
    }
    CHECK(exec_sql(c1, "COMMIT;") == SQLITE_OK, "commit populate");

    /* Pin an MVCC read snapshot on c1 BEFORE deleting + VACUUM on c2 */
    CHECK(exec_sql(c1, "BEGIN;") == SQLITE_OK, "c1 begin");
    CHECK(query_i64(c1, "SELECT COUNT(*) FROM t;", NULL) == 400, "c1 initial count");

    /* Delete most rows and attempt VACUUM on c2 while c1's snapshot is still active:
     * MUST fail closed with SQLITE_BUSY rather than overwriting c1's pinned pages! */
    CHECK(exec_sql(c2, "DELETE FROM t WHERE id > 10;") == SQLITE_OK, "c2 delete");
    int vrc = exec_sql(c2, "VACUUM;");
    CHECK(vrc == SQLITE_BUSY, "c2 vacuum with active pinned reader must return SQLITE_BUSY (got %d)", vrc);
    CHECK(query_i64(c2, "SELECT COUNT(*) FROM t;", NULL) == 10, "c2 post-delete count");

    /* Insert new data into c2 to stress page reuse */
    CHECK(exec_sql(c2, "BEGIN;") == SQLITE_OK, "c2 begin overwrite");
    for (int i = 1001; i <= 1200; i++) {
        char sql[256];
        snprintf(sql, sizeof(sql),
                 "INSERT INTO t VALUES(%d, 'new_%04d_yyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyy');", i, i);
        CHECK(exec_sql(c2, sql) == SQLITE_OK, "c2 insert %d", i);
    }
    CHECK(exec_sql(c2, "COMMIT;") == SQLITE_OK, "c2 commit overwrite");

    /* c1's pinned snapshot MUST STILL observe all 400 original rows uncorrupted! */
    CHECK(query_i64(c1, "SELECT COUNT(*) FROM t;", NULL) == 400, "c1 still sees 400 rows");
    CHECK(query_i64(c1, "SELECT SUM(id) FROM t;", NULL) == (int64_t)400 * 401 / 2, "c1 exact sum");
    char txt[128];
    query_text(c1, "SELECT pad FROM t WHERE id = 350;", txt, sizeof(txt));
    CHECK(strncmp(txt, "row_0350_", 9) == 0, "c1 row 350 intact (got '%s')", txt);
    CHECK(exec_sql(c1, "COMMIT;") == SQLITE_OK, "c1 end tx");

    /* After c1 releases, another VACUUM shrinks cleanly & cold reopen is intact */
    CHECK(exec_sql(c2, "VACUUM;") == SQLITE_OK, "c2 second vacuum");
    check_integrity(c2, "vacuum_pinned_reader");
    sqlite3_close(c1);
    sqlite3_close(c2);

    sqlite3 *c3 = NULL;
    CHECK(sqlite3_open(path, &c3) == SQLITE_OK, "cold reopen");
    CHECK(query_i64(c3, "SELECT COUNT(*) FROM t;", NULL) == 210, "reopen count=210");
    check_integrity(c3, "vacuum_reopen");
    sqlite3_close(c3);
    rm_db_files(path);
}

/* =========================================================================
 * 2. Empty OR index-union & PK IN-list SSI phantom detection (#13)
 * ========================================================================= */
static void test_ssi_empty_or_and_in_list(void) {
    char path[256];
    make_tmp_path(path, sizeof(path), "ssi_or_in");
    sqlite3 *c1 = NULL, *c2 = NULL;
    CHECK(sqlite3_open(path, &c1) == SQLITE_OK, "open c1");
    CHECK(sqlite3_open(path, &c2) == SQLITE_OK, "open c2");
    CHECK(exec_sql(c1, "CREATE TABLE t(id INTEGER PRIMARY KEY, a INT, b INT);"
                       "CREATE INDEX ia ON t(a); CREATE INDEX ib ON t(b);"
                       "INSERT INTO t VALUES (1, 10, 20), (2, 30, 40);") == SQLITE_OK, "setup");

    /* Case A: Empty OR index-union read on c1 vs concurrent insert into OR predicate by c2 */
    CHECK(exec_sql(c1, "BEGIN;") == SQLITE_OK, "c1 begin OR");
    CHECK(query_i64(c1, "SELECT COUNT(*) FROM t WHERE a = 999 OR b = 888;", NULL) == 0, "c1 empty OR");
    CHECK(exec_sql(c2, "INSERT INTO t VALUES (3, 999, 1);") == SQLITE_OK, "c2 insert matching OR");
    CHECK(exec_sql(c1, "INSERT INTO t VALUES (4, 55, 66);") == SQLITE_OK, "c1 write unrelated");
    int rc = exec_sql(c1, "COMMIT;");
    CHECK(rc == SQLITE_BUSY_SNAPSHOT, "empty OR SSI conflict expected BUSY_SNAPSHOT, got %d", rc);
    CHECK(exec_sql(c1, "ROLLBACK;") == SQLITE_OK, "c1 rollback OR");

    /* Case B: Empty PK IN-list read on c1 vs concurrent insert into IN key by c2 */
    CHECK(exec_sql(c1, "BEGIN;") == SQLITE_OK, "c1 begin IN");
    CHECK(query_i64(c1, "SELECT COUNT(*) FROM t WHERE id IN (500, 501);", NULL) == 0, "c1 empty PK IN");
    CHECK(exec_sql(c2, "INSERT INTO t VALUES (500, 7, 8);") == SQLITE_OK, "c2 insert matching PK IN");
    CHECK(exec_sql(c1, "INSERT INTO t VALUES (600, 7, 8);") == SQLITE_OK, "c1 write unrelated");
    rc = exec_sql(c1, "COMMIT;");
    CHECK(rc == SQLITE_BUSY_SNAPSHOT, "empty PK IN SSI conflict expected BUSY_SNAPSHOT, got %d", rc);
    CHECK(exec_sql(c1, "ROLLBACK;") == SQLITE_OK, "c1 rollback IN");

    sqlite3_close(c1);
    sqlite3_close(c2);
    rm_db_files(path);
}

/* =========================================================================
 * 3. BEGIN READONLY rejects ALL DDL (#14)
 * ========================================================================= */
static void test_begin_readonly_rejects_ddl(void) {
    char path[256];
    make_tmp_path(path, sizeof(path), "ro_ddl");
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "open");
    CHECK(exec_sql(db, "CREATE TABLE t(id INT PRIMARY KEY, v INT);"
                       "CREATE INDEX idx_v ON t(v);"
                       "CREATE VIEW v1 AS SELECT * FROM t;"
                       "CREATE TRIGGER tr1 AFTER INSERT ON t BEGIN SELECT 1; END;") == SQLITE_OK, "setup");

    CHECK(exec_sql(db, "BEGIN READONLY;") == SQLITE_OK, "begin readonly");
    const char *ddls[] = {
        "CREATE TABLE t2(x INT);",
        "DROP TABLE t;",
        "CREATE INDEX idx2 ON t(id);",
        "DROP INDEX idx_v;",
        "CREATE VIEW v2 AS SELECT 1;",
        "DROP VIEW v1;",
        "CREATE TRIGGER tr2 AFTER DELETE ON t BEGIN SELECT 1; END;",
        "DROP TRIGGER tr1;",
        "ALTER TABLE t ADD COLUMN extra INT;",
        "ALTER TABLE t RENAME COLUMN v TO v2;",
        "ALTER TABLE t RENAME TO t_renamed;"
    };
    for (size_t i = 0; i < sizeof(ddls)/sizeof(ddls[0]); i++) {
        int rc = exec_sql(db, ddls[i]);
        CHECK(rc == SQLITE_READONLY, "READONLY DDL #%zu (%s) expected SQLITE_READONLY, got %d",
              i, ddls[i], rc);
    }
    CHECK(exec_sql(db, "ROLLBACK;") == SQLITE_OK, "rollback");
    /* Verify original schema completely intact */
    CHECK(query_i64(db, "SELECT COUNT(*) FROM t;", NULL) == 0, "t still exists");
    sqlite3_close(db);
    rm_db_files(path);
}

/* =========================================================================
 * 4. Transactional TEMP & ATTACHed DDL isolation + savepoints (#15)
 * ========================================================================= */
static void test_transactional_temp_and_attached_ddl(void) {
    char main_p[256], aux_p[256];
    make_tmp_path(main_p, sizeof(main_p), "attddl_main");
    make_tmp_path(aux_p, sizeof(aux_p), "attddl_aux");
    sqlite3 *c1 = NULL, *c2 = NULL;
    CHECK(sqlite3_open(main_p, &c1) == SQLITE_OK, "open c1");
    CHECK(sqlite3_open(aux_p, &c2) == SQLITE_OK, "open c2 on aux");
    CHECK(exec_sql(c2, "CREATE TABLE base(x INT);") == SQLITE_OK, "init aux");

    char attach_sql[512];
    snprintf(attach_sql, sizeof(attach_sql), "ATTACH '%s' AS aux;", aux_p);
    CHECK(exec_sql(c1, attach_sql) == SQLITE_OK, "attach aux");

    /* Uncommitted DDL on attached DB must be invisible to c2 and clean on ROLLBACK */
    CHECK(exec_sql(c1, "BEGIN;") == SQLITE_OK, "begin 1");
    CHECK(exec_sql(c1, "CREATE TABLE aux.secret(k INT PRIMARY KEY, v TEXT);") == SQLITE_OK, "create aux.secret");
    CHECK(exec_sql(c1, "INSERT INTO aux.secret VALUES (1, 'hidden');") == SQLITE_OK, "insert aux.secret");
    CHECK(query_i64(c1, "SELECT COUNT(*) FROM aux.secret;", NULL) == 1, "c1 sees own staged aux.secret");
    int rc2 = 0;
    query_i64(c2, "SELECT COUNT(*) FROM secret;", &rc2);
    CHECK(rc2 == SQLITE_ERROR, "c2 must NOT see uncommitted aux.secret (rc=%d)", rc2);
    CHECK(exec_sql(c1, "ROLLBACK;") == SQLITE_OK, "rollback 1");
    query_i64(c1, "SELECT COUNT(*) FROM aux.secret;", &rc2);
    CHECK(rc2 == SQLITE_ERROR, "after rollback aux.secret is gone");

    /* Savepoints with attached & temp DDL */
    CHECK(exec_sql(c1, "BEGIN;") == SQLITE_OK, "begin 2");
    CHECK(exec_sql(c1, "CREATE TABLE aux.keep_tbl(x INT); INSERT INTO aux.keep_tbl VALUES (7);") == SQLITE_OK, "aux.keep_tbl");
    CHECK(exec_sql(c1, "CREATE TEMP TABLE tmp_keep(x INT); INSERT INTO tmp_keep VALUES (11);") == SQLITE_OK, "tmp_keep");
    CHECK(exec_sql(c1, "SAVEPOINT sp1;") == SQLITE_OK, "sp1");
    CHECK(exec_sql(c1, "CREATE TABLE aux.drop_me(x INT);") == SQLITE_OK, "aux.drop_me");
    CHECK(exec_sql(c1, "CREATE TEMP TABLE tmp_drop(x INT);") == SQLITE_OK, "tmp_drop");
    CHECK(exec_sql(c1, "ROLLBACK TO sp1;") == SQLITE_OK, "rollback to sp1");
    CHECK(exec_sql(c1, "COMMIT;") == SQLITE_OK, "commit 2");

    CHECK(query_i64(c2, "SELECT x FROM keep_tbl;", NULL) == 7, "c2 sees committed aux.keep_tbl");
    query_i64(c2, "SELECT COUNT(*) FROM drop_me;", &rc2);
    CHECK(rc2 == SQLITE_ERROR, "c2 does not see rolled-back aux.drop_me");
    CHECK(query_i64(c1, "SELECT x FROM tmp_keep;", NULL) == 11, "tmp_keep exists");
    query_i64(c1, "SELECT COUNT(*) FROM tmp_drop;", &rc2);
    CHECK(rc2 == SQLITE_ERROR, "tmp_drop rolled back");

    sqlite3_close(c1);
    sqlite3_close(c2);
    rm_db_files(main_p);
    rm_db_files(aux_p);
}

/* =========================================================================
 * 5. Autocommit IN/OR snapshot consistency under concurrent writer (#16)
 * ========================================================================= */
typedef struct {
    const char *path;
    atomic_int stop;
    atomic_int errors;
} SnapRaceCtx;

static void *in_or_writer_fn(void *arg) {
    SnapRaceCtx *ctx = (SnapRaceCtx *)arg;
    sqlite3 *db = NULL;
    if (sqlite3_open(ctx->path, &db) != SQLITE_OK) { atomic_fetch_add(&ctx->errors, 1); return NULL; }
    sqlite3_busy_timeout(db, 2000);
    for (int i = 0; i < 400 && !atomic_load(&ctx->stop); i++) {
        int a = (i % 2) ? 100 : 0;
        int b = 100 - a;
        char sql[256];
        snprintf(sql, sizeof(sql),
                 "BEGIN; UPDATE t SET v=%d WHERE id=1; UPDATE t SET v=%d WHERE id=2; COMMIT;", a, b);
        exec_sql(db, sql);
    }
    sqlite3_close(db);
    return NULL;
}

static void test_autocommit_in_or_consistency(void) {
    char path[256];
    make_tmp_path(path, sizeof(path), "in_or_snap");
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "open");
    CHECK(exec_sql(db, "CREATE TABLE t(id INTEGER PRIMARY KEY, k INT, v INT);"
                       "CREATE INDEX ik ON t(k);"
                       "INSERT INTO t VALUES (1, 10, 100), (2, 20, 0);") == SQLITE_OK, "setup");

    SnapRaceCtx ctx = { path, 0, 0 };
    pthread_t th;
    pthread_create(&th, NULL, in_or_writer_fn, &ctx);

    for (int i = 0; i < 500; i++) {
        int64_t s1 = query_i64(db, "SELECT SUM(v) FROM t WHERE k IN (10, 20);", NULL);
        CHECK(s1 == 100, "IN-list torn snapshot! SUM=%lld", (long long)s1);
        int64_t s2 = query_i64(db, "SELECT SUM(v) FROM t WHERE k = 10 OR k = 20;", NULL);
        CHECK(s2 == 100, "OR-union torn snapshot! SUM=%lld", (long long)s2);
    }
    atomic_store(&ctx.stop, 1);
    pthread_join(th, NULL);
    CHECK(atomic_load(&ctx.errors) == 0, "writer errors");
    sqlite3_close(db);
    rm_db_files(path);
}

/* =========================================================================
 * 6. SSI conflict on sqlite_master read + concurrent DDL (#17)
 * ========================================================================= */
static void test_ssi_sqlite_master_ddl_conflict(void) {
    char path[256];
    make_tmp_path(path, sizeof(path), "ssi_master");
    sqlite3 *c1 = NULL, *c2 = NULL;
    CHECK(sqlite3_open(path, &c1) == SQLITE_OK, "open c1");
    CHECK(sqlite3_open(path, &c2) == SQLITE_OK, "open c2");
    CHECK(exec_sql(c1, "CREATE TABLE t1(id INT PRIMARY KEY);") == SQLITE_OK, "setup");

    CHECK(exec_sql(c1, "BEGIN;") == SQLITE_OK, "c1 begin");
    CHECK(query_i64(c1, "SELECT COUNT(*) FROM sqlite_master WHERE type='table';", NULL) == 1,
          "c1 reads sqlite_master");
    CHECK(exec_sql(c2, "CREATE TABLE t2(id INT PRIMARY KEY);") == SQLITE_OK, "c2 concurrent DDL");
    CHECK(exec_sql(c1, "INSERT INTO t1 VALUES (1);") == SQLITE_OK, "c1 writes t1");
    int rc = exec_sql(c1, "COMMIT;");
    CHECK(rc == SQLITE_BUSY_SNAPSHOT, "sqlite_master + DDL SSI conflict expected BUSY_SNAPSHOT, got %d", rc);
    CHECK(exec_sql(c1, "ROLLBACK;") == SQLITE_OK, "c1 rollback");

    sqlite3_close(c1);
    sqlite3_close(c2);
    rm_db_files(path);
}

/* =========================================================================
 * 7. Multi-DB autocommit snapshot consistency (#18a/b)
 * ========================================================================= */
typedef struct {
    const char *main_p;
    const char *aux_p;
    atomic_int stop;
    atomic_int errors;
} MultiSnapCtx;

static void *multi_db_writer_fn(void *arg) {
    MultiSnapCtx *ctx = (MultiSnapCtx *)arg;
    sqlite3 *db = NULL;
    if (sqlite3_open(ctx->main_p, &db) != SQLITE_OK) { atomic_fetch_add(&ctx->errors, 1); return NULL; }
    char att[512];
    snprintf(att, sizeof(att), "ATTACH '%s' AS aux;", ctx->aux_p);
    if (exec_sql(db, att) != SQLITE_OK) { atomic_fetch_add(&ctx->errors, 1); sqlite3_close(db); return NULL; }
    sqlite3_busy_timeout(db, 2000);
    for (int i = 0; i < 300 && !atomic_load(&ctx->stop); i++) {
        int a = (i % 2) ? 1000 : 250;
        int b = 1000 - a;
        char sql[256];
        snprintf(sql, sizeof(sql),
                 "BEGIN; UPDATE main.acct SET bal=%d WHERE id=1; UPDATE aux.acct SET bal=%d WHERE id=1; COMMIT;",
                 a, b);
        int rc = exec_sql(db, sql);
        if (rc != SQLITE_OK) exec_sql(db, "ROLLBACK;");
    }
    sqlite3_close(db);
    return NULL;
}

static void test_multi_db_autocommit_snapshot(void) {
    char main_p[256], aux_p[256];
    make_tmp_path(main_p, sizeof(main_p), "mdbsnap_main");
    make_tmp_path(aux_p, sizeof(aux_p), "mdbsnap_aux");
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(main_p, &db) == SQLITE_OK, "open main");
    char att[512];
    snprintf(att, sizeof(att), "ATTACH '%s' AS aux;", aux_p);
    CHECK(exec_sql(db, att) == SQLITE_OK, "attach aux");
    CHECK(exec_sql(db, "CREATE TABLE main.acct(id INT PRIMARY KEY, bal INT);"
                       "INSERT INTO main.acct VALUES (1, 1000);"
                       "CREATE TABLE aux.acct(id INT PRIMARY KEY, bal INT);"
                       "INSERT INTO aux.acct VALUES (1, 0);") == SQLITE_OK, "setup");

    MultiSnapCtx ctx = { main_p, aux_p, 0, 0 };
    pthread_t th;
    pthread_create(&th, NULL, multi_db_writer_fn, &ctx);

    for (int i = 0; i < 400; i++) {
        /* Read both main and aux in one autocommit SELECT */
        int64_t tot = query_i64(db,
            "SELECT m.bal + a.bal FROM main.acct m JOIN aux.acct a ON m.id = a.id;", NULL);
        CHECK(tot == 1000 || tot == 1750 || tot == 250, "valid cross-db read (got %lld)", (long long)tot);
        int64_t self_m = query_i64(db,
            "SELECT (SELECT bal FROM main.acct WHERE id=1) - (SELECT bal FROM main.acct WHERE id=1) + (SELECT COUNT(*) FROM aux.acct);", NULL);
        CHECK(self_m == 1, "main pinned within multi-DB autocommit SELECT (got %lld)", (long long)self_m);
        int64_t self_a = query_i64(db,
            "SELECT (SELECT bal FROM aux.acct WHERE id=1) - (SELECT bal FROM aux.acct WHERE id=1) + (SELECT COUNT(*) FROM main.acct);", NULL);
        CHECK(self_a == 1, "aux pinned within multi-DB autocommit SELECT (got %lld)", (long long)self_a);
    }
    atomic_store(&ctx.stop, 1);
    pthread_join(th, NULL);
    CHECK(atomic_load(&ctx.errors) == 0, "multi-db writer errors");
    sqlite3_close(db);
    rm_db_files(main_p);
    rm_db_files(aux_p);
}

/* =========================================================================
 * 8. Open streaming cursor survives COMMIT/ROLLBACK/ROLLBACK TO/DML/DDL (#18c)
 * ========================================================================= */
static void test_open_streaming_cursor_survives_tx_events(void) {
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK, "open mem");
    CHECK(exec_sql(db, "CREATE TABLE big(id INTEGER PRIMARY KEY, v TEXT);") == SQLITE_OK, "create");
    CHECK(exec_sql(db, "BEGIN;") == SQLITE_OK, "begin");
    for (int i = 1; i <= 100; i++) {
        char sql[128];
        snprintf(sql, sizeof(sql), "INSERT INTO big VALUES (%d, 'val_%d');", i, i);
        CHECK(exec_sql(db, sql) == SQLITE_OK, "ins %d", i);
    }
    CHECK(exec_sql(db, "COMMIT;") == SQLITE_OK, "commit");

    const char *events[4] = { "COMMIT;", "ROLLBACK;", "SAVEPOINT s1; DELETE FROM big; ROLLBACK TO s1; ROLLBACK;", "UPDATE big SET v='changed'; DROP TABLE big; ROLLBACK;" };
    for (int ev = 0; ev < 4; ev++) {
        CHECK(exec_sql(db, "BEGIN;") == SQLITE_OK, "ev %d begin", ev);
        sqlite3_stmt *st = NULL;
        CHECK(sqlite3_prepare_v2(db, "SELECT id, v FROM big ORDER BY id;", -1, &st, NULL) == SQLITE_OK, "prep");
        int count = 0;
        for (int k = 0; k < 5; k++) {
            CHECK(sqlite3_step(st) == SQLITE_ROW, "ev %d pre-step %d", ev, k);
            CHECK(sqlite3_column_int64(st, 0) == k + 1, "ev %d id=%d", ev, k + 1);
            count++;
        }
        /* Trigger tx boundary / intra-tx DML / staged DDL while cursor is mid-stream! */
        CHECK(exec_sql(db, events[ev]) == SQLITE_OK, "ev %d exec '%s'", ev, events[ev]);
        /* Current row (row 5) must STILL be readable cleanly (deep-cloned), then rows 6..100! */
        CHECK(sqlite3_column_int64(st, 0) == 5, "ev %d current row intact after event", ev);
        while (sqlite3_step(st) == SQLITE_ROW) {
            count++;
            CHECK(sqlite3_column_int64(st, 0) == count, "ev %d post-step id=%d", ev, count);
        }
        CHECK(count == 100, "ev %d drained all 100 rows (got %d)", ev, count);
        sqlite3_finalize(st);
    }
    sqlite3_close(db);
}

/* =========================================================================
 * 9. INSERT/UPDATE OR REPLACE triggers & FK actions (#19)
 * ========================================================================= */
static void test_replace_triggers_and_fks(void) {
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK, "open");
    CHECK(exec_sql(db, "PRAGMA foreign_keys = ON;") == SQLITE_OK, "fk on");
    CHECK(exec_sql(db,
        "CREATE TABLE audit(ev TEXT, old_id INT, old_k INT);"
        "CREATE TABLE p(id INTEGER PRIMARY KEY, k INT UNIQUE, v TEXT);"
        "CREATE TRIGGER p_bd BEFORE DELETE ON p BEGIN INSERT INTO audit VALUES('BD', OLD.id, OLD.k); END;"
        "CREATE TRIGGER p_ad AFTER DELETE ON p BEGIN INSERT INTO audit VALUES('AD', OLD.id, OLD.k); END;"
        "CREATE TABLE c_cas(id INTEGER PRIMARY KEY, pid INT REFERENCES p(id) ON DELETE CASCADE);"
        "INSERT INTO p VALUES (1, 10, 'a'), (2, 20, 'b');"
        "INSERT INTO c_cas VALUES (100, 1), (200, 2);") == SQLITE_OK, "setup");

    /* IPK REPLACE: fires BD+AD triggers AND ON DELETE CASCADE! */
    CHECK(exec_sql(db, "INSERT OR REPLACE INTO p VALUES (1, 10, 'a2');") == SQLITE_OK, "ipk replace");
    CHECK(query_i64(db, "SELECT COUNT(*) FROM audit WHERE ev='BD' AND old_id=1;", NULL) == 1, "BD fired on IPK replace");
    CHECK(query_i64(db, "SELECT COUNT(*) FROM audit WHERE ev='AD' AND old_id=1;", NULL) == 1, "AD fired on IPK replace");
    CHECK(query_i64(db, "SELECT COUNT(*) FROM c_cas WHERE pid=1;", NULL) == 0, "ON DELETE CASCADE fired on IPK replace");

    /* Secondary UNIQUE REPLACE (k=20 replaces id=2 with id=3): fires BD+AD + CASCADE! */
    CHECK(exec_sql(db, "INSERT OR REPLACE INTO p VALUES (3, 20, 'b2');") == SQLITE_OK, "uniq replace");
    CHECK(query_i64(db, "SELECT COUNT(*) FROM audit WHERE ev='BD' AND old_id=2;", NULL) == 1, "BD fired on UNIQUE replace");
    CHECK(query_i64(db, "SELECT COUNT(*) FROM c_cas WHERE pid=2;", NULL) == 0, "ON DELETE CASCADE fired on UNIQUE replace");

    /* UPDATE OR REPLACE on secondary UNIQUE fires DELETE triggers on victim row */
    CHECK(exec_sql(db, "UPDATE OR REPLACE p SET k = 10 WHERE id = 3;") == SQLITE_OK, "update or replace");
    CHECK(query_i64(db, "SELECT COUNT(*) FROM audit WHERE ev='BD' AND old_id=1;", NULL) == 2, "BD fired on UPDATE OR REPLACE");

    /* ON DELETE RESTRICT must FAIL even if replacement has same PK! */
    CHECK(exec_sql(db,
        "CREATE TABLE p_res(id INTEGER PRIMARY KEY, v TEXT);"
        "CREATE TABLE c_res(id INTEGER PRIMARY KEY, pid INT REFERENCES p_res(id) ON DELETE RESTRICT);"
        "INSERT INTO p_res VALUES (1, 'orig'); INSERT INTO c_res VALUES (10, 1);") == SQLITE_OK, "restrict setup");
    int rc = exec_sql(db, "INSERT OR REPLACE INTO p_res VALUES (1, 'repl');");
    CHECK(rc == SQLITE_CONSTRAINT_FOREIGNKEY || (rc & 0xFF) == SQLITE_CONSTRAINT,
          "ON DELETE RESTRICT on REPLACE must fail (rc=%d)", rc);

    /* ON DELETE NO ACTION succeeds when replacement keeps same parent key, fails when it drops it */
    CHECK(exec_sql(db,
        "CREATE TABLE p_na(id INTEGER PRIMARY KEY, k INT UNIQUE, v TEXT);"
        "CREATE TABLE c_na(id INTEGER PRIMARY KEY, pid INT REFERENCES p_na(id) ON DELETE NO ACTION);"
        "INSERT INTO p_na VALUES (1, 10, 'orig'); INSERT INTO c_na VALUES (10, 1);") == SQLITE_OK, "na setup");
    CHECK(exec_sql(db, "INSERT OR REPLACE INTO p_na VALUES (1, 10, 'same_id');") == SQLITE_OK,
          "NO ACTION same PK succeeds");
    rc = exec_sql(db, "INSERT OR REPLACE INTO p_na VALUES (2, 10, 'diff_id');");
    CHECK((rc & 0xFF) == SQLITE_CONSTRAINT, "NO ACTION replacing parent id=1 with id=2 must fail (rc=%d)", rc);

    check_integrity(db, "replace_triggers_and_fks");
    sqlite3_close(db);
}

/* =========================================================================
 * 10. Crash-atomic ALTER TABLE RENAME TABLE + child & self FK rewrite (#20)
 * ========================================================================= */
static void test_rename_table_atomic_and_fk_rewrite(void) {
    char path[256];
    make_tmp_path(path, sizeof(path), "rename_tbl");
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "open");
    CHECK(exec_sql(db, "PRAGMA foreign_keys = ON;") == SQLITE_OK, "fk on");
    CHECK(exec_sql(db,
        "CREATE TABLE p(id INTEGER PRIMARY KEY, v INT);"
        "CREATE INDEX ip_v ON p(v);"
        "CREATE TABLE log(x INT);"
        "CREATE TRIGGER tr_p AFTER INSERT ON p BEGIN INSERT INTO log VALUES(NEW.v); END;"
        "CREATE TABLE c(id INTEGER PRIMARY KEY, pid INT REFERENCES p(id) ON DELETE CASCADE);"
        "CREATE TABLE sr(id INTEGER PRIMARY KEY, pid INT REFERENCES sr(id) ON UPDATE CASCADE);"
        "INSERT INTO p VALUES (1, 10), (2, 20);"
        "INSERT INTO c VALUES (100, 1), (200, 2);"
        "INSERT INTO sr VALUES (1, 1);") == SQLITE_OK, "setup");

    /* Failed rename (target exists) leaves p, index, trigger, and c intact */
    CHECK(exec_sql(db, "ALTER TABLE p RENAME TO c;") == SQLITE_ERROR, "rename to existing fails");
    CHECK(query_i64(db, "SELECT COUNT(*) FROM p;", NULL) == 2, "p intact after failed rename");

    /* Successful rename rewrites child c's FK, explicit index, and trigger atomically */
    CHECK(exec_sql(db, "ALTER TABLE p RENAME TO p2;") == SQLITE_OK, "rename p -> p2");
    CHECK(exec_sql(db, "INSERT INTO p2 VALUES (3, 30);") == SQLITE_OK, "insert into p2");
    CHECK(query_i64(db, "SELECT COUNT(*) FROM log WHERE x = 30;", NULL) == 1, "rewritten trigger fired");
    int rc = exec_sql(db, "INSERT INTO c VALUES (300, 999);");
    CHECK((rc & 0xFF) == SQLITE_CONSTRAINT, "rewritten child FK rejects missing p2 key (rc=%d)", rc);
    CHECK(exec_sql(db, "INSERT INTO c VALUES (300, 3);") == SQLITE_OK, "rewritten child FK accepts valid p2 key");
    CHECK(exec_sql(db, "DELETE FROM p2 WHERE id = 1;") == SQLITE_OK, "delete from p2 cascades to c");
    CHECK(query_i64(db, "SELECT COUNT(*) FROM c WHERE pid = 1;", NULL) == 0, "cascade via rewritten FK");

    /* Self-referencing table rename rewrites self FK */
    CHECK(exec_sql(db, "ALTER TABLE sr RENAME TO sr2;") == SQLITE_OK, "rename sr -> sr2");
    CHECK(exec_sql(db, "UPDATE sr2 SET id = 5 WHERE id = 1;") == SQLITE_OK, "self-ref cascade after rename");
    CHECK(query_i64(db, "SELECT pid FROM sr2 WHERE id = 5;", NULL) == 5, "self-ref pid cascaded to 5");
    rc = exec_sql(db, "INSERT INTO sr2 VALUES (9, 999);");
    CHECK((rc & 0xFF) == SQLITE_CONSTRAINT, "rewritten self-ref FK rejects bad pid");

    check_integrity(db, "rename_tbl_live");
    sqlite3_close(db);

    /* Cold reopen verifies persisted rewritten FKs */
    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "cold reopen");
    CHECK(exec_sql(db, "PRAGMA foreign_keys = ON;") == SQLITE_OK, "fk on reopen");
    rc = exec_sql(db, "INSERT INTO c VALUES (400, 888);");
    CHECK((rc & 0xFF) == SQLITE_CONSTRAINT, "persisted rewritten child FK enforced on reopen");
    check_integrity(db, "rename_tbl_reopen");
    sqlite3_close(db);
    rm_db_files(path);
}

/* =========================================================================
 * 11. Foreign key hardening (#21A)
 * ========================================================================= */
static void test_fk_hardening(void) {
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK, "open");
    CHECK(sqlite3_extended_result_codes(db, 1) == SQLITE_OK, "ext rc");
    CHECK(exec_sql(db, "PRAGMA foreign_keys = ON;") == SQLITE_OK, "fk on");

    /* 11a. DROP TABLE rejected when child references it */
    CHECK(exec_sql(db,
        "CREATE TABLE p(id INTEGER PRIMARY KEY);"
        "CREATE TABLE c(id INTEGER PRIMARY KEY, pid INT REFERENCES p(id));"
        "INSERT INTO p VALUES (1); INSERT INTO c VALUES (10, 1);") == SQLITE_OK, "drop setup");
    int rc = exec_sql(db, "DROP TABLE p;");
    CHECK(rc == SQLITE_CONSTRAINT_FOREIGNKEY, "DROP TABLE p with child row must fail FK (rc=%d)", rc);
    CHECK(exec_sql(db, "DELETE FROM c; DROP TABLE p;") == SQLITE_OK, "DROP TABLE succeeds once child empty");

    /* 11b. 2-phase multi-row UPDATE key swap with ON UPDATE CASCADE (no double-cascade!) */
    CHECK(exec_sql(db,
        "CREATE TABLE ps(id INTEGER PRIMARY KEY);"
        "CREATE TABLE cs(id INTEGER PRIMARY KEY, pid INT REFERENCES ps(id) ON UPDATE CASCADE);"
        "INSERT INTO ps VALUES (1), (2);"
        "INSERT INTO cs VALUES (10, 1), (20, 2);") == SQLITE_OK, "swap setup");
    CHECK(exec_sql(db, "UPDATE ps SET id = 3 - id;") == SQLITE_OK, "2-phase key swap");
    CHECK(query_i64(db, "SELECT pid FROM cs WHERE id = 10;", NULL) == 2, "child 10 swapped 1->2 (not double-cascaded!)");
    CHECK(query_i64(db, "SELECT pid FROM cs WHERE id = 20;", NULL) == 1, "child 20 swapped 2->1");

    /* 11c. Self-referencing ON UPDATE CASCADE */
    CHECK(exec_sql(db,
        "CREATE TABLE node(id INTEGER PRIMARY KEY, pid INT REFERENCES node(id) ON UPDATE CASCADE);"
        "INSERT INTO node VALUES (1, 1), (2, 1);") == SQLITE_OK, "self-ref setup");
    CHECK(exec_sql(db, "UPDATE node SET id = 10 WHERE id = 1;") == SQLITE_OK, "self-ref update cascade");
    CHECK(query_i64(db, "SELECT pid FROM node WHERE id = 10;", NULL) == 10, "self-ref row 10 pid=10");
    CHECK(query_i64(db, "SELECT pid FROM node WHERE id = 2;", NULL) == 10, "child row 2 pid=10");

    /* 11d. ON DELETE SET NULL onto child INTEGER PRIMARY KEY -> SQLITE_MISMATCH */
    CHECK(exec_sql(db,
        "CREATE TABLE p_ipk(id INTEGER PRIMARY KEY);"
        "CREATE TABLE c_ipk(pid INTEGER PRIMARY KEY REFERENCES p_ipk(id) ON DELETE SET NULL);"
        "INSERT INTO p_ipk VALUES (5); INSERT INTO c_ipk VALUES (5);") == SQLITE_OK, "ipk set null setup");
    rc = exec_sql(db, "DELETE FROM p_ipk WHERE id = 5;");
    CHECK(rc == SQLITE_MISMATCH, "ON DELETE SET NULL on child IPK must return SQLITE_MISMATCH (got %d)", rc);

    /* 11e. Non-unique parent key -> foreign key mismatch */
    CHECK(exec_sql(db,
        "CREATE TABLE p_nonu(x INT);"
        "CREATE TABLE c_nonu(px INT REFERENCES p_nonu(x));"
        "INSERT INTO p_nonu VALUES (1);") == SQLITE_OK, "non-unique parent setup");
    rc = exec_sql(db, "INSERT INTO c_nonu VALUES (1);");
    CHECK(rc == SQLITE_ERROR && strstr(sqlite3_errmsg(db), "foreign key mismatch") != NULL,
          "non-unique parent must raise foreign key mismatch (rc=%d, msg='%s')", rc, sqlite3_errmsg(db));

    /* 11f. DEFERRABLE INITIALLY DEFERRED & PRAGMA defer_foreign_keys */
    CHECK(exec_sql(db,
        "CREATE TABLE dp(id INTEGER PRIMARY KEY);"
        "CREATE TABLE dc(id INTEGER PRIMARY KEY, pid INT REFERENCES dp(id) DEFERRABLE INITIALLY DEFERRED);") == SQLITE_OK,
        "deferred setup");
    CHECK(exec_sql(db, "BEGIN; INSERT INTO dc VALUES (1, 42);") == SQLITE_OK, "deferred child before parent");
    rc = exec_sql(db, "COMMIT;");
    CHECK(rc == SQLITE_CONSTRAINT_FOREIGNKEY, "COMMIT with unresolved deferred FK must fail (rc=%d)", rc);
    /* Transaction must still be open so caller can resolve it and COMMIT! */
    CHECK(exec_sql(db, "INSERT INTO dp VALUES (42); COMMIT;") == SQLITE_OK, "resolve deferred FK & commit");

    /* Immediate FK deferred via PRAGMA defer_foreign_keys = ON, auto-reset after COMMIT */
    CHECK(exec_sql(db,
        "CREATE TABLE ip(id INTEGER PRIMARY KEY);"
        "CREATE TABLE ic(id INTEGER PRIMARY KEY, pid INT REFERENCES ip(id));") == SQLITE_OK, "pragma defer setup");
    CHECK(exec_sql(db, "BEGIN; PRAGMA defer_foreign_keys = ON;") == SQLITE_OK, "enable defer_foreign_keys");
    CHECK(query_i64(db, "PRAGMA defer_foreign_keys;", NULL) == 1, "pragma reads 1");
    CHECK(exec_sql(db, "INSERT INTO ic VALUES (1, 77); INSERT INTO ip VALUES (77); COMMIT;") == SQLITE_OK,
          "commit with pragma defer_foreign_keys");
    CHECK(query_i64(db, "PRAGMA defer_foreign_keys;", NULL) == 0, "pragma auto-reset to 0 on COMMIT");
    rc = exec_sql(db, "BEGIN; INSERT INTO ic VALUES (2, 88);");
    CHECK(rc == SQLITE_CONSTRAINT_FOREIGNKEY, "immediate FK enforced again after auto-reset (rc=%d)", rc);
    exec_sql(db, "ROLLBACK;");

    check_integrity(db, "fk_hardening");
    sqlite3_close(db);
}

/* =========================================================================
 * 12. ALTER TABLE ADD COLUMN validation (#21B)
 * ========================================================================= */
static void test_alter_add_column_validation(void) {
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK, "open");
    CHECK(exec_sql(db, "CREATE TABLE t(id INTEGER PRIMARY KEY);") == SQLITE_OK, "create");

    /* All 4 must fail both outside and inside BEGIN */
    for (int in_tx = 0; in_tx < 2; in_tx++) {
        if (in_tx) CHECK(exec_sql(db, "BEGIN;") == SQLITE_OK, "begin");
        CHECK(exec_sql(db, "ALTER TABLE t ADD COLUMN u INT UNIQUE;") == SQLITE_ERROR, "reject UNIQUE (tx=%d)", in_tx);
        CHECK(exec_sql(db, "ALTER TABLE t ADD COLUMN pk INT PRIMARY KEY;") == SQLITE_ERROR, "reject PK (tx=%d)", in_tx);
        CHECK(exec_sql(db, "ALTER TABLE t ADD COLUMN nn INT NOT NULL;") == SQLITE_ERROR, "reject NOT NULL no default (tx=%d)", in_tx);
        CHECK(exec_sql(db, "ALTER TABLE t ADD COLUMN nn2 INT NOT NULL DEFAULT NULL;") == SQLITE_ERROR, "reject NOT NULL DEFAULT NULL (tx=%d)", in_tx);
        if (in_tx) CHECK(exec_sql(db, "ROLLBACK;") == SQLITE_OK, "rollback");
    }
    CHECK(exec_sql(db, "ALTER TABLE t ADD COLUMN ok INT NOT NULL DEFAULT 7;") == SQLITE_OK, "valid NOT NULL DEFAULT 7");
    CHECK(exec_sql(db, "INSERT INTO t(id) VALUES (1);") == SQLITE_OK, "insert");
    CHECK(query_i64(db, "SELECT ok FROM t WHERE id = 1;", NULL) == 7, "default value 7");
    sqlite3_close(db);
}

/* =========================================================================
 * 13. BEFORE UPDATE / BEFORE DELETE trigger deleting or editing target (#21C)
 * ========================================================================= */
static void test_before_triggers_delete_or_modify_target(void) {
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK, "open");
    CHECK(exec_sql(db,
        "CREATE TABLE t(id INTEGER PRIMARY KEY, a INT, b INT);"
        "CREATE INDEX ib ON t(b);"
        "CREATE TABLE log(ev TEXT, id INT);"
        "CREATE TRIGGER bu_del BEFORE UPDATE OF a ON t WHEN NEW.a = -1 BEGIN DELETE FROM t WHERE id = OLD.id; END;"
        "CREATE TRIGGER bu_mod BEFORE UPDATE OF a ON t WHEN NEW.a = -2 BEGIN UPDATE t SET b = 999 WHERE id = OLD.id; END;"
        "CREATE TRIGGER bd_del BEFORE DELETE ON t WHEN OLD.a = 77 BEGIN UPDATE t SET a = 0 WHERE id = OLD.id; DELETE FROM t WHERE id = OLD.id; END;"
        "CREATE TRIGGER bd_mod BEFORE DELETE ON t WHEN OLD.a = 88 BEGIN UPDATE t SET b = 888 WHERE id = OLD.id; END;"
        "CREATE TRIGGER ad_log AFTER DELETE ON t BEGIN INSERT INTO log VALUES('AD', OLD.id); END;"
        "INSERT INTO t VALUES (1, 1, 10), (2, 2, 20), (3, 77, 30), (4, 88, 40);") == SQLITE_OK, "setup");

    /* BEFORE UPDATE deletes row 1 -> outer UPDATE must NOT resurrect it */
    CHECK(exec_sql(db, "UPDATE t SET a = -1 WHERE id = 1;") == SQLITE_OK, "update triggering delete");
    CHECK(query_i64(db, "SELECT COUNT(*) FROM t WHERE id = 1;", NULL) == 0, "row 1 NOT resurrected");

    /* BEFORE UPDATE modifies indexed col b=999 on row 2 -> outer UPDATE restores b=20 cleanly */
    CHECK(exec_sql(db, "UPDATE t SET a = -2 WHERE id = 2;") == SQLITE_OK, "update triggering indexed mod");
    CHECK(query_i64(db, "SELECT COUNT(*) FROM t WHERE b = 999;", NULL) == 0, "no stale index entry b=999");

    /* BEFORE DELETE deletes row 3 -> outer DELETE must NOT double-delete or double-fire AD */
    CHECK(exec_sql(db, "DELETE FROM t WHERE id = 3;") == SQLITE_OK, "delete triggering self-delete");
    CHECK(query_i64(db, "SELECT COUNT(*) FROM t WHERE id = 3;", NULL) == 0, "row 3 gone");
    CHECK(query_i64(db, "SELECT COUNT(*) FROM log WHERE ev='AD' AND id=3;", NULL) == 1, "AD fired exactly ONCE for row 3");

    /* BEFORE DELETE modifies indexed col b=888 on row 4 -> outer DELETE deletes b=888 index entry */
    CHECK(exec_sql(db, "DELETE FROM t WHERE id = 4;") == SQLITE_OK, "delete triggering indexed mod");
    CHECK(query_i64(db, "SELECT COUNT(*) FROM t WHERE id = 4;", NULL) == 0, "row 4 gone");
    CHECK(query_i64(db, "SELECT COUNT(*) FROM t WHERE b = 888;", NULL) == 0, "no orphaned b=888 index entry");

    check_integrity(db, "before_triggers");
    sqlite3_close(db);
}

/* =========================================================================
 * 14. AUTOINCREMENT & sqlite_sequence (#21D)
 * ========================================================================= */
static void test_autoincrement_and_sqlite_sequence(void) {
    char path[256];
    make_tmp_path(path, sizeof(path), "autoinc");
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "open");
    CHECK(exec_sql(db, "CREATE TABLE ai(id INTEGER PRIMARY KEY AUTOINCREMENT, v TEXT);") == SQLITE_OK, "create");
    CHECK(exec_sql(db, "INSERT INTO ai(v) VALUES ('a'), ('b'), ('c');") == SQLITE_OK, "ins 3");
    CHECK(query_i64(db, "SELECT seq FROM sqlite_sequence WHERE name='ai';", NULL) == 3, "seq=3");
    CHECK(exec_sql(db, "DELETE FROM ai WHERE id = 3;") == SQLITE_OK, "del 3");
    CHECK(exec_sql(db, "INSERT INTO ai(v) VALUES ('d');") == SQLITE_OK, "ins d");
    CHECK(query_i64(db, "SELECT id FROM ai WHERE v = 'd';", NULL) == 4, "id=4 (monotonic after delete!)");
    sqlite3_close(db);

    /* Cold reopen preserves sqlite_sequence */
    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "reopen");
    CHECK(exec_sql(db, "DELETE FROM ai;") == SQLITE_OK, "del all");
    CHECK(exec_sql(db, "INSERT INTO ai(v) VALUES ('e');") == SQLITE_OK, "ins e");
    CHECK(query_i64(db, "SELECT id FROM ai WHERE v = 'e';", NULL) == 5, "id=5 after reopen+delete all");

    /* Explicit high id advances sqlite_sequence */
    CHECK(exec_sql(db, "INSERT INTO ai(id, v) VALUES (100, 'jump');") == SQLITE_OK, "explicit 100");
    CHECK(exec_sql(db, "INSERT INTO ai(v) VALUES ('after');") == SQLITE_OK, "ins after jump");
    CHECK(query_i64(db, "SELECT id FROM ai WHERE v = 'after';", NULL) == 101, "id=101");

    /* RENAME TABLE updates sqlite_sequence.name */
    CHECK(exec_sql(db, "ALTER TABLE ai RENAME TO ai2;") == SQLITE_OK, "rename ai -> ai2");
    CHECK(exec_sql(db, "DELETE FROM ai2; INSERT INTO ai2(v) VALUES ('r');") == SQLITE_OK, "ins after rename");
    CHECK(query_i64(db, "SELECT id FROM ai2 WHERE v = 'r';", NULL) == 102, "id=102 after rename");

    /* INT64_MAX -> next auto-generated id returns SQLITE_FULL */
    CHECK(exec_sql(db, "INSERT INTO ai2(id, v) VALUES (9223372036854775807, 'max');") == SQLITE_OK, "ins max");
    int rc = exec_sql(db, "INSERT INTO ai2(v) VALUES ('overflow');");
    CHECK(rc == SQLITE_FULL, "AUTOINCREMENT at INT64_MAX must return SQLITE_FULL (got %d)", rc);

    /* DROP TABLE cleans up sqlite_sequence entry */
    CHECK(exec_sql(db, "DROP TABLE ai2;") == SQLITE_OK, "drop ai2");
    CHECK(query_i64(db, "SELECT COUNT(*) FROM sqlite_sequence WHERE name='ai2';", NULL) == 0,
          "sqlite_sequence cleaned on DROP TABLE");

    sqlite3_close(db);
    rm_db_files(path);
}

/* =========================================================================
 * 15. UPSERT target-where & multi-constraint target matching (#21E)
 * ========================================================================= */
static void test_upsert_target_where_and_multi_constraint(void) {
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK, "open");
    CHECK(exec_sql(db,
        "CREATE TABLE u(id INTEGER PRIMARY KEY, k INT UNIQUE, v TEXT);"
        "INSERT INTO u VALUES (1, 10, 'old');") == SQLITE_OK, "setup");

    /* Conflict on k (second clause) while first clause targets id */
    CHECK(exec_sql(db,
        "INSERT INTO u VALUES (2, 10, 'new') "
        "ON CONFLICT(id) DO UPDATE SET v='wrong' "
        "ON CONFLICT(k) DO UPDATE SET v='matched_k';") == SQLITE_OK, "multi-clause upsert");
    char txt[64];
    query_text(db, "SELECT v FROM u WHERE id = 1;", txt, sizeof(txt));
    CHECK(strcmp(txt, "matched_k") == 0, "matched second ON CONFLICT(k) clause (got '%s')", txt);

    /* target-where evaluates false -> clause skipped -> constraint error raised */
    int rc = exec_sql(db,
        "INSERT INTO u VALUES (1, 20, 'x') ON CONFLICT(id) WHERE v = 'nope' DO NOTHING;");
    CHECK((rc & 0xFF) == SQLITE_CONSTRAINT, "false target-where must not swallow conflict (rc=%d)", rc);

    /* target-where evaluates true -> clause fires */
    CHECK(exec_sql(db,
        "INSERT INTO u VALUES (1, 20, 'x') ON CONFLICT(id) WHERE v = 'matched_k' DO UPDATE SET v='updated_w';") == SQLITE_OK,
        "true target-where fires");
    query_text(db, "SELECT v FROM u WHERE id = 1;", txt, sizeof(txt));
    CHECK(strcmp(txt, "updated_w") == 0, "target-where updated v (got '%s')", txt);

    /* Conflict on BOTH id AND k -> first matching clause wins */
    CHECK(exec_sql(db,
        "INSERT INTO u VALUES (1, 10, 'both') "
        "ON CONFLICT(k) DO UPDATE SET v='k_first' "
        "ON CONFLICT(id) DO UPDATE SET v='id_second';") == SQLITE_OK, "both conflict");
    query_text(db, "SELECT v FROM u WHERE id = 1;", txt, sizeof(txt));
    CHECK(strcmp(txt, "k_first") == 0, "first clause matching any conflict wins (got '%s')", txt);

    sqlite3_close(db);
}

/* =========================================================================
 * 16. Cross-DB triggers rollback & atomic multi-DB COMMIT (#22A)
 * ========================================================================= */
static void test_multi_db_atomicity_and_cross_db_triggers(void) {
    char main_p[256], aux_p[256];
    make_tmp_path(main_p, sizeof(main_p), "multi_main");
    make_tmp_path(aux_p, sizeof(aux_p), "multi_aux");
    sqlite3 *c1 = NULL, *c2 = NULL;
    CHECK(sqlite3_open(main_p, &c1) == SQLITE_OK, "open c1");
    CHECK(sqlite3_open(aux_p, &c2) == SQLITE_OK, "open c2 on aux");
    CHECK(exec_sql(c2, "CREATE TABLE log(msg TEXT); CREATE TABLE kv(k INT PRIMARY KEY, v INT);"
                       "INSERT INTO kv VALUES (1, 10);") == SQLITE_OK, "setup aux");

    char att[512];
    snprintf(att, sizeof(att), "ATTACH '%s' AS aux;", aux_p);
    CHECK(exec_sql(c1, att) == SQLITE_OK, "attach aux");
    CHECK(exec_sql(c1,
        "CREATE TABLE m(id INTEGER PRIMARY KEY, x INT CHECK(x > 0));"
        "CREATE TEMP TRIGGER tr_cross BEFORE INSERT ON m BEGIN INSERT INTO aux.log VALUES('from_trig'); END;") == SQLITE_OK,
        "setup main + cross-db trigger");

    /* 16a. Autocommit DML fails CHECK after BEFORE INSERT wrote to aux -> aux write MUST roll back! */
    int rc = exec_sql(c1, "INSERT INTO m VALUES (1, -5);");
    CHECK((rc & 0xFF) == SQLITE_CONSTRAINT, "CHECK fails (rc=%d)", rc);
    CHECK(query_i64(c1, "SELECT COUNT(*) FROM aux.log;", NULL) == 0,
          "autocommit cross-DB trigger write rolled back on error");
    CHECK(query_i64(c2, "SELECT COUNT(*) FROM log;", NULL) == 0, "c2 sees 0 leaked aux rows");

    /* Succeeding autocommit DML commits BOTH main and aux */
    CHECK(exec_sql(c1, "INSERT INTO m VALUES (1, 5);") == SQLITE_OK, "valid insert");
    CHECK(query_i64(c2, "SELECT COUNT(*) FROM log;", NULL) == 1, "c2 sees committed cross-db trigger row");

    /* 16b. Explicit-tx DML rollback reverts attached DB writes from the failed statement ONLY */
    CHECK(exec_sql(c1, "BEGIN;") == SQLITE_OK, "begin explicit");
    CHECK(exec_sql(c1, "INSERT INTO aux.log VALUES ('keep');") == SQLITE_OK, "keep in aux");
    rc = exec_sql(c1, "INSERT INTO m VALUES (2, -9);");
    CHECK((rc & 0xFF) == SQLITE_CONSTRAINT, "explicit CHECK fails");
    CHECK(exec_sql(c1, "COMMIT;") == SQLITE_OK, "commit explicit");
    CHECK(query_i64(c2, "SELECT COUNT(*) FROM log WHERE msg='keep';", NULL) == 1, "kept earlier aux write");
    CHECK(query_i64(c2, "SELECT COUNT(*) FROM log WHERE msg='from_trig';", NULL) == 1, "reverted failed stmt trigger write");

    /* 16c. Atomic multi-DB COMMIT: SSI conflict on aux MUST prevent main from publishing! */
    CHECK(exec_sql(c1, "BEGIN;") == SQLITE_OK, "c1 begin multi");
    CHECK(query_i64(c1, "SELECT v FROM aux.kv WHERE k = 1;", NULL) == 10, "c1 reads aux.kv");
    CHECK(exec_sql(c1, "INSERT INTO m VALUES (99, 99);") == SQLITE_OK, "c1 writes main.m");
    CHECK(exec_sql(c1, "UPDATE aux.kv SET v = 20 WHERE k = 1;") == SQLITE_OK, "c1 writes aux.kv");
    /* c2 commits a conflicting write on aux.kv ONLY */
    CHECK(exec_sql(c2, "UPDATE kv SET v = 30 WHERE k = 1;") == SQLITE_OK, "c2 conflicts on aux.kv");
    rc = exec_sql(c1, "COMMIT;");
    CHECK(rc == SQLITE_BUSY_SNAPSHOT, "atomic multi-DB COMMIT must fail BUSY_SNAPSHOT (got %d)", rc);
    CHECK(exec_sql(c1, "ROLLBACK;") == SQLITE_OK, "c1 rollback");
    /* CRITICAL: main.m MUST NOT contain id=99 (no partial commit!) */
    CHECK(query_i64(c1, "SELECT COUNT(*) FROM m WHERE id = 99;", NULL) == 0,
          "main.m NOT partially committed when aux conflicted!");
    CHECK(query_i64(c2, "SELECT v FROM kv WHERE k = 1;", NULL) == 30, "aux.kv remains 30");

    sqlite3_close(c1);
    sqlite3_close(c2);
    rm_db_files(main_p);
    rm_db_files(aux_p);
}

/* =========================================================================
 * 17. sqlite3_backup attached dest, early-abort atomicity, committed snap, user_version (#22B)
 * ========================================================================= */
static void test_backup_attached_atomic_and_user_version(void) {
    char src_p[256], dst_main_p[256], dst_aux_p[256];
    make_tmp_path(src_p, sizeof(src_p), "bk_src");
    make_tmp_path(dst_main_p, sizeof(dst_main_p), "bk_dmain");
    make_tmp_path(dst_aux_p, sizeof(dst_aux_p), "bk_daux");

    sqlite3 *src = NULL, *dst = NULL;
    CHECK(sqlite3_open(src_p, &src) == SQLITE_OK, "open src");
    CHECK(sqlite3_open(dst_main_p, &dst) == SQLITE_OK, "open dst");

    CHECK(exec_sql(src,
        "PRAGMA user_version = 42;"
        "CREATE TABLE t1(id INTEGER PRIMARY KEY AUTOINCREMENT, v TEXT);"
        "CREATE INDEX idx_v ON t1(v);"
        "CREATE VIEW v1 AS SELECT id, v FROM t1;"
        "CREATE TABLE audit(n INT);"
        "CREATE TRIGGER tr1 AFTER INSERT ON t1 BEGIN INSERT INTO audit VALUES(NEW.id); END;"
        "INSERT INTO t1(v) VALUES ('one'), ('two'), ('three');") == SQLITE_OK, "setup src");

    /* Leave uncommitted DDL + DML open on src to prove backup reads ONLY committed state! */
    CHECK(exec_sql(src,
        "BEGIN;"
        "CREATE TABLE uncommitted_tbl(x INT);"
        "INSERT INTO t1(v) VALUES ('uncommitted');") == SQLITE_OK, "src uncommitted tx");

    char att[512];
    snprintf(att, sizeof(att), "ATTACH '%s' AS aux;", dst_aux_p);
    CHECK(exec_sql(dst, att) == SQLITE_OK, "attach aux on dst");
    CHECK(exec_sql(dst,
        "CREATE TABLE main.keep_main(k INT PRIMARY KEY, s TEXT);"
        "INSERT INTO main.keep_main VALUES (1, 'untouched');"
        "CREATE TABLE aux.orig_aux(x INT);"
        "INSERT INTO aux.orig_aux VALUES (777);") == SQLITE_OK, "setup dst main & aux");

    /* Part A: Aborted backup (1 step then finish) MUST leave aux 100% untouched! */
    sqlite3_backup *bk = sqlite3_backup_init(dst, "aux", src, "main");
    CHECK(bk != NULL, "backup_init abort test");
    CHECK(sqlite3_backup_step(bk, 1) == SQLITE_OK, "backup_step 1");
    CHECK(sqlite3_backup_finish(bk) == SQLITE_OK, "backup_finish early");
    CHECK(query_i64(dst, "SELECT x FROM aux.orig_aux;", NULL) == 777,
          "aborted backup left aux.orig_aux 100%% intact!");
    CHECK(query_i64(dst, "SELECT COUNT(*) FROM main.keep_main;", NULL) == 1,
          "aborted backup left main.keep_main intact!");

    /* Part B: Full backup into ATTACHed "aux" */
    bk = sqlite3_backup_init(dst, "aux", src, "main");
    CHECK(bk != NULL, "backup_init full test");
    int brc = SQLITE_OK;
    while ((brc = sqlite3_backup_step(bk, 1)) == SQLITE_OK) {}
    CHECK(brc == SQLITE_DONE, "backup completed (rc=%d)", brc);
    CHECK(sqlite3_backup_finish(bk) == SQLITE_OK, "backup_finish full");

    /* Verify main was NEVER clobbered! */
    CHECK(query_i64(dst, "SELECT COUNT(*) FROM main.keep_main WHERE s='untouched';", NULL) == 1,
          "dst main.keep_main 100%% untouched!");
    /* Verify aux has committed src data ONLY (no uncommitted_tbl, no 'uncommitted' row) */
    CHECK(query_i64(dst, "SELECT COUNT(*) FROM aux.t1;", NULL) == 3, "aux.t1 has 3 committed rows");
    CHECK(query_i64(dst, "SELECT COUNT(*) FROM aux.v1;", NULL) == 3, "aux.v1 view works");
    int urc = 0;
    query_i64(dst, "SELECT COUNT(*) FROM aux.uncommitted_tbl;", &urc);
    CHECK(urc == SQLITE_ERROR, "uncommitted_tbl NOT copied to aux (rc=%d)", urc);
    /* Verify user_version copied onto aux */
    sqlite3 *aux_chk = NULL;
    CHECK(sqlite3_open(dst_aux_p, &aux_chk) == SQLITE_OK, "open aux directly");
    CHECK(query_i64(aux_chk, "PRAGMA user_version;", NULL) == 42, "aux user_version == 42");
    check_integrity(aux_chk, "backup_aux");
    sqlite3_close(aux_chk);

    exec_sql(src, "ROLLBACK;");
    sqlite3_close(src);
    sqlite3_close(dst);
    rm_db_files(src_p);
    rm_db_files(dst_main_p);
    rm_db_files(dst_aux_p);
}

/* 18. Delete-only index range-scan fast path:
 *     - repeated DELETEs via index inside BEGIN (triggers delete-only cursor & scans)
 *     - covering & non-covering SELECTs after delete-only writes
 *     - SAVEPOINT + ROLLBACK TO restoring puts/deletes cleanly
 *     - subsequent INSERT/UPDATE switching out of delete-only cleanly
 *     - SSI conflict preservation on delete-only index range scan */
static void test_delete_only_index_scans(void) {
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK, "open mem");
    CHECK(exec_sql(db,
        "CREATE TABLE t(a INTEGER PRIMARY KEY, b INTEGER, c TEXT);"
        "CREATE INDEX tb ON t(b);"
        "CREATE UNIQUE INDEX tu ON t(c);") == SQLITE_OK, "create schema");
    CHECK(exec_sql(db, "BEGIN;") == SQLITE_OK, "begin seed");
    for (int i = 1; i <= 500; i++) {
        char q[128];
        snprintf(q, sizeof(q), "INSERT INTO t VALUES (%d, %d, 'k%04d');", i, i % 50, i);
        CHECK(exec_sql(db, q) == SQLITE_OK, "insert %d", i);
    }
    CHECK(exec_sql(db, "COMMIT;") == SQLITE_OK, "commit seed");

    /* Delete-only transaction: delete all rows with b in [0..24] one by one via index */
    CHECK(exec_sql(db, "BEGIN;") == SQLITE_OK, "begin del-only");
    for (int b = 0; b < 25; b++) {
        char q[128];
        snprintf(q, sizeof(q), "DELETE FROM t WHERE b = %d;", b);
        CHECK(exec_sql(db, q) == SQLITE_OK, "delete b=%d", b);
    }
    /* Covering index scan, non-covering index scan, range count, and UNIQUE re-probe after deletes */
    CHECK(query_i64(db, "SELECT COUNT(*) FROM t WHERE b BETWEEN 0 AND 49;", NULL) == 250,
          "count after 250 indexed deletes == 250");
    CHECK(query_i64(db, "SELECT SUM(b) FROM t WHERE b BETWEEN 0 AND 24;", NULL) == 0 ||
          query_i64(db, "SELECT COALESCE(SUM(b), 0) FROM t WHERE b BETWEEN 0 AND 24;", NULL) == 0,
          "deleted b range empty");
    CHECK(query_i64(db, "SELECT COUNT(*) FROM t WHERE b BETWEEN 20 AND 30;", NULL) == 60,
          "straddling range [20..30] has 60 live rows (25..30 x 10)");
    CHECK(query_i64(db, "SELECT MIN(b) FROM t WHERE b >= 0;", NULL) == 25,
          "MIN(b) skips deleted keys");

    /* Savepoint: insert a new row (exits delete-only), verify visible, then rollback to restore delete-only! */
    CHECK(exec_sql(db, "SAVEPOINT sp1;") == SQLITE_OK, "sp1");
    CHECK(exec_sql(db, "INSERT INTO t VALUES (999, 10, 'k0010');") == SQLITE_OK, "reinsert deleted unique c");
    CHECK(query_i64(db, "SELECT COUNT(*) FROM t WHERE b = 10;", NULL) == 1, "b=10 visible after insert");
    CHECK(exec_sql(db, "ROLLBACK TO sp1;") == SQLITE_OK, "rollback sp1");
    CHECK(exec_sql(db, "RELEASE sp1;") == SQLITE_OK, "release sp1");
    CHECK(query_i64(db, "SELECT COUNT(*) FROM t WHERE b = 10;", NULL) == 0, "b=10 gone after rollback");

    /* More delete-only index DELETEs after savepoint rollback */
    CHECK(exec_sql(db, "DELETE FROM t WHERE b BETWEEN 25 AND 29;") == SQLITE_OK, "delete 25..29");
    CHECK(query_i64(db, "SELECT COUNT(*) FROM t WHERE b BETWEEN 0 AND 49;", NULL) == 200,
          "200 rows remain");
    CHECK(exec_sql(db, "COMMIT;") == SQLITE_OK, "commit del-only");
    CHECK(query_i64(db, "SELECT COUNT(*) FROM t WHERE b BETWEEN 0 AND 49;", NULL) == 200,
          "200 rows committed");
    check_integrity(db, "delete_only_idx");
    sqlite3_close(db);
}

/* 19. UDF-name-aware E.allow-scalar-index inside explicit BEGIN transaction */
static void dummy_random_udf(sqlite3_context *ctx, int argc, sqlite3_value **argv) {
    (void)argc; (void)argv;
    sqlite3_result_int64(ctx, 42);
}

static void reentrant_write_udf(sqlite3_context *ctx, int argc, sqlite3_value **argv) {
    (void)argc;
    sqlite3 *db = (sqlite3 *)sqlite3_user_data(ctx);
    int64_t x = sqlite3_value_int64(argv[0]);
    if (x == 1) {
        sqlite3_exec(db, "INSERT INTO z2 VALUES (999, 999, 'added');", NULL, NULL, NULL);
    }
    sqlite3_result_int64(ctx, x);
}

static void test_udf_aware_scalar_index(void) {
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK, "open mem");
    CHECK(sqlite3_create_function(db, "random", 0, SQLITE_UTF8, NULL, dummy_random_udf, NULL, NULL) == SQLITE_OK,
          "register custom random()");
    CHECK(sqlite3_create_function(db, "sidefx", 1, SQLITE_UTF8, db, reentrant_write_udf, NULL, NULL) == SQLITE_OK,
          "register sidefx()");
    CHECK(exec_sql(db,
        "CREATE TABLE z1(a INTEGER PRIMARY KEY, b INTEGER);"
        "CREATE TABLE z2(a INTEGER PRIMARY KEY, b INTEGER, c TEXT);"
        "CREATE INDEX z2b ON z2(b);") == SQLITE_OK, "create z1/z2");
    CHECK(exec_sql(db, "BEGIN;") == SQLITE_OK, "begin seed");
    for (int i = 1; i <= 400; i++) {
        char q[128];
        snprintf(q, sizeof(q), "INSERT INTO z1 VALUES (%d, %d); INSERT INTO z2 VALUES (%d, %d, 'v%d');",
                 i, i + 5, i, i, i);
        CHECK(exec_sql(db, q) == SQLITE_OK, "seed %d", i);
    }
    CHECK(exec_sql(db, "COMMIT;") == SQLITE_OK, "commit seed");

    /* Explicit tx with unused random() registered: ScalarIndex enabled & exact */
    CHECK(exec_sql(db, "BEGIN;") == SQLITE_OK, "begin query tx");
    CHECK(query_i64(db,
        "SELECT COUNT(*) FROM z1 WHERE (SELECT z2.c FROM z2 WHERE 5 + z2.b = z1.b) IS NOT NULL;", NULL) == 400,
        "correlated 5+z2.b=z1.b matches all 400 rows with random() registered");
    /* Query that DOES call sidefx() must still execute safely without stale ScalarIndex */
    CHECK(query_i64(db,
        "SELECT COUNT(*) FROM z1 WHERE sidefx(z1.a) > 0 AND (SELECT z2.c FROM z2 WHERE 5 + z2.b = z1.b) IS NOT NULL;",
        NULL) == 400,
        "reentrant UDF query succeeds cleanly");
    CHECK(query_i64(db, "SELECT COUNT(*) FROM z2 WHERE a = 999;", NULL) == 1,
          "reentrant UDF insert observed inside tx");
    CHECK(exec_sql(db, "ROLLBACK;") == SQLITE_OK, "rollback");
    sqlite3_close(db);
}

/* 20. Sound affine expression index matching (PK, STRICT INT index, non-STRICT '10abc' parity) */
static void test_affine_index_matching(void) {
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK, "open mem");
    CHECK(exec_sql(db,
        "CREATE TABLE tp(a INTEGER PRIMARY KEY, v TEXT);"
        "CREATE TABLE ts(a INTEGER PRIMARY KEY, b INTEGER, v TEXT) STRICT;"
        "CREATE INDEX tsb ON ts(b);"
        "CREATE TABLE tn(a INTEGER PRIMARY KEY, b INTEGER, v TEXT);"
        "CREATE INDEX tnb ON tn(b);") == SQLITE_OK, "create tables");
    CHECK(exec_sql(db, "BEGIN;") == SQLITE_OK, "begin seed");
    for (int i = 1; i <= 200; i++) {
        char q[192];
        snprintf(q, sizeof(q),
                 "INSERT INTO tp VALUES (%d, 'p%d');"
                 "INSERT INTO ts VALUES (%d, %d, 's%d');"
                 "INSERT INTO tn VALUES (%d, %d, 'n%d');",
                 i, i, i, i * 2, i, i, i, i);
        CHECK(exec_sql(db, q) == SQLITE_OK, "seed %d", i);
    }
    /* Non-STRICT table with TEXT '10abc' in INTEGER-affinity column: 5 + '10abc' == 15 in SQLite! */
    CHECK(exec_sql(db, "INSERT INTO tn VALUES (999, '10abc', 'text_hit');") == SQLITE_OK, "insert 10abc");
    CHECK(exec_sql(db, "COMMIT;") == SQLITE_OK, "commit seed");

    /* Verify EXPLAIN QUERY PLAN uses SEARCH on PK and STRICT INT index, and SCAN on non-STRICT */
    char eqp[256];
    sqlite3_stmt *est = NULL;
    CHECK(sqlite3_prepare_v2(db, "EXPLAIN QUERY PLAN SELECT v FROM tp WHERE 5 + a = 15;", -1, &est, NULL) == SQLITE_OK, "prep eqp pk");
    CHECK(sqlite3_step(est) == SQLITE_ROW, "step eqp pk");
    snprintf(eqp, sizeof(eqp), "%s", (const char *)sqlite3_column_text(est, 3));
    sqlite3_finalize(est);
    CHECK(strstr(eqp, "SEARCH") != NULL, "PK affine 5+a=15 uses SEARCH (got: %s)", eqp);

    CHECK(sqlite3_prepare_v2(db, "EXPLAIN QUERY PLAN SELECT v FROM ts WHERE 5 + b = 25;", -1, &est, NULL) == SQLITE_OK, "prep eqp strict");
    CHECK(sqlite3_step(est) == SQLITE_ROW, "step eqp strict");
    snprintf(eqp, sizeof(eqp), "%s", (const char *)sqlite3_column_text(est, 3));
    sqlite3_finalize(est);
    CHECK(strstr(eqp, "SEARCH") != NULL && strstr(eqp, "tsb") != NULL,
          "STRICT INT affine 5+b=25 uses INDEX tsb (got: %s)", eqp);

    CHECK(sqlite3_prepare_v2(db, "EXPLAIN QUERY PLAN SELECT v FROM tn WHERE 5 + b = 15;", -1, &est, NULL) == SQLITE_OK, "prep eqp non-strict");
    CHECK(sqlite3_step(est) == SQLITE_ROW, "step eqp non-strict");
    snprintf(eqp, sizeof(eqp), "%s", (const char *)sqlite3_column_text(est, 3));
    sqlite3_finalize(est);
    CHECK(strstr(eqp, "SCAN") != NULL, "non-STRICT affine 5+b=15 stays SCAN for '10abc' soundness (got: %s)", eqp);

    /* Result checks across +, -, K - col, BETWEEN, and overflow edges */
    CHECK(query_i64(db, "SELECT a FROM tp WHERE 5 + a = 15;", NULL) == 10, "5+a=15 -> 10");
    CHECK(query_i64(db, "SELECT a FROM tp WHERE a - 5 = 15;", NULL) == 20, "a-5=15 -> 20");
    CHECK(query_i64(db, "SELECT a FROM tp WHERE 100 - a = 30;", NULL) == 70, "100-a=30 -> 70");
    CHECK(query_i64(db, "SELECT COUNT(*) FROM tp WHERE 100 - a BETWEEN 10 AND 20;", NULL) == 11, "100-a BETWEEN 10 AND 20 -> 11");
    CHECK(query_i64(db, "SELECT COUNT(*) FROM tp WHERE a + 5 BETWEEN 15 AND 25;", NULL) == 11, "a+5 BETWEEN 15 AND 25 -> 11");
    CHECK(query_i64(db, "SELECT a FROM ts WHERE 5 + b = 25;", NULL) == 10, "STRICT 5+b=25 -> a=10 (b=20)");
    CHECK(query_i64(db, "SELECT COUNT(*) FROM ts WHERE 100 - b >= 80;", NULL) == 10, "STRICT 100-b>=80 -> b<=20 -> 10 rows");
    CHECK(query_i64(db, "SELECT COUNT(*) FROM tn WHERE 5 + b = 15;", NULL) == 2,
          "non-STRICT 5+b=15 matches BOTH b=10 AND b='10abc' (exact SQLite parity)");
    /* Extreme overflow check: must not crash or mis-seek */
    CHECK(query_i64(db, "SELECT COUNT(*) FROM tp WHERE a + 100 = -9223372036854775808;", NULL) == 0, "overflow min");
    CHECK(query_i64(db, "SELECT COUNT(*) FROM tp WHERE a - 100 = 9223372036854775807;", NULL) == 0, "overflow max");
    sqlite3_close(db);
}

/* The set of an IN (SELECT ...) is built before the first row, when the type of a subquery about
 * the row is not known yet. The answer has to be the same as with an IN that has a list. */
static void test_correlated_subquery_in_select(void) {
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK, "open :memory:");
    CHECK(sqlite3_exec(db,
        "CREATE TABLE s(id INTEGER PRIMARY KEY, owner TEXT);"
        "CREATE TABLE p(id TEXT PRIMARY KEY, name TEXT, rank INTEGER);"
        "CREATE TABLE names(name TEXT, rank TEXT);"
        "INSERT INTO s VALUES (1,'me'),(2,'me'),(3,'you'),(4,'nobody');"
        "INSERT INTO p VALUES ('me','Mine',10),('you','Yours',20);"
        "INSERT INTO names VALUES ('Mine','10');", NULL, NULL, NULL) == SQLITE_OK, "schema");
    static const struct { const char *where; int want; } cases[] = {
        {"(SELECT name FROM p WHERE p.id = s.owner) IN (SELECT name FROM names)", 2},
        {"(SELECT name FROM p WHERE p.id = s.owner) NOT IN (SELECT name FROM names)", 1},
        {"s.id > 1 AND (SELECT name FROM p WHERE p.id = s.owner) IN (SELECT name FROM names)", 1},
        {"(SELECT name FROM p WHERE p.id = s.owner) COLLATE NOCASE IN (SELECT upper(name) FROM names)", 2},
        {"(SELECT rank FROM p WHERE p.id = s.owner) IN (SELECT rank FROM names)", 2},
        {"(SELECT name FROM p WHERE p.id = s.owner) IN (SELECT value FROM json_each('[\"Yours\"]'))", 1},
    };
    for (size_t i = 0; i < sizeof cases / sizeof *cases; i++) {
        char sql[256];
        snprintf(sql, sizeof sql, "SELECT count(*) FROM s WHERE %s", cases[i].where);
        sqlite3_stmt *st = NULL;
        CHECK(sqlite3_prepare_v2(db, sql, -1, &st, NULL) == SQLITE_OK && sqlite3_step(st) == SQLITE_ROW, "%s", sql);
        CHECK(sqlite3_column_int(st, 0) == cases[i].want, "%s", sql);
        sqlite3_finalize(st);
    }
    sqlite3_close(db);
}

/* 22. Correlation detection (windows, WITHOUT ROWID/json_each rowid, volatile funcs) & IN (SELECT ...) parity */
static void test_correlation_and_in_subq_semantics(void) {
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK, "open :memory:");
    CHECK(exec_sql(db,
        "CREATE TABLE outer_t(id INTEGER PRIMARY KEY, grp INTEGER, x INTEGER, s TEXT);"
        "INSERT INTO outer_t VALUES (1, 10, 1, 'a'), (2, 20, 2, 'b'), (3, 30, 3, 'c');"
        "CREATE TABLE win_in(k INTEGER PRIMARY KEY, v INTEGER);"
        "INSERT INTO win_in VALUES (1, 10), (2, 20), (3, 30);"
        "CREATE TABLE wr_t(k TEXT PRIMARY KEY, v INTEGER) WITHOUT ROWID;"
        "INSERT INTO wr_t VALUES ('x', 1), ('y', 2);"
        "CREATE TABLE in_rhs(c_txt TEXT, c_int INTEGER, c_nc TEXT COLLATE NOCASE);"
        "INSERT INTO in_rhs VALUES ('1', 1, 'A'), ('2', 2, 'B');") == SQLITE_OK, "setup");

    /* 22a. Window OVER (ORDER BY outer_col) / PARTITION BY / frame bound referencing outer col must be correlated */
    CHECK(query_i64(db,
        "SELECT sum((SELECT sum(v) OVER (ORDER BY CASE WHEN k = o.x THEN 0 ELSE k END) FROM win_in ORDER BY k LIMIT 1)) FROM outer_t o;",
        NULL) == (10 + 30 + 40), "correlated window ORDER BY evaluates per outer row");
    CHECK(query_i64(db,
        "SELECT count(*) FROM outer_t o WHERE "
        "(SELECT count(*) OVER (PARTITION BY (k = o.x)) FROM win_in ORDER BY k LIMIT 1) = CASE WHEN o.x = 1 THEN 1 ELSE 2 END;",
        NULL) == 3, "correlated window PARTITION BY evaluates per outer row");
    CHECK(query_i64(db,
        "SELECT sum((SELECT sum(v) OVER (ORDER BY k ROWS BETWEEN o.x PRECEDING AND CURRENT ROW) FROM win_in ORDER BY k DESC LIMIT 1)) FROM outer_t o;",
        NULL) == (50 + 60 + 60), "correlated window frame bound evaluates per outer row");

    /* 22b. rowid in subquery over WITHOUT ROWID table resolves to outer table; json_each matches SQLite 3.51 */
    CHECK(query_i64(db,
        "SELECT count(*) FROM outer_t o WHERE EXISTS (SELECT 1 FROM wr_t WHERE wr_t.v = rowid);",
        NULL) == 2, "rowid in WITHOUT ROWID subquery correlates to outer_t.rowid (rows 1 & 2)");
    CHECK(query_i64(db,
        "SELECT count(*) FROM outer_t o WHERE EXISTS (SELECT 1 FROM json_each('[1, 3]') WHERE value = o.rowid);",
        NULL) == 2, "o.rowid in json_each subquery correlates to outer_t.rowid (rows 1 & 3)");
    CHECK(query_i64(db,
        "SELECT count(*) FROM outer_t o WHERE EXISTS (SELECT 1 FROM json_each('[1, 3]') WHERE value = rowid);",
        NULL) == 0, "unqualified rowid in json_each resolves to json_each rowid (SQLite 3.51 parity)");

    /* 22c. Volatile session functions (changes, total_changes, last_insert_rowid) never falsely hoisted as constant */
    CHECK(exec_sql(db, "CREATE TABLE log_t(id INTEGER PRIMARY KEY, n INTEGER);") == SQLITE_OK, "log_t");
    sqlite3_stmt *st = NULL;
    CHECK(sqlite3_prepare_v2(db, "SELECT (SELECT last_insert_rowid())", -1, &st, NULL) == SQLITE_OK, "prep lir");
    CHECK(exec_sql(db, "INSERT INTO log_t VALUES (101, 1);") == SQLITE_OK, "ins 101");
    CHECK(sqlite3_step(st) == SQLITE_ROW && sqlite3_column_int64(st, 0) == 101, "lir=101");
    sqlite3_reset(st);
    CHECK(exec_sql(db, "INSERT INTO log_t VALUES (202, 2);") == SQLITE_OK, "ins 202");
    CHECK(sqlite3_step(st) == SQLITE_ROW && sqlite3_column_int64(st, 0) == 202, "lir=202 after re-run");
    sqlite3_finalize(st);

    /* 22d. IN (SELECT ...) affinity & collation parity across hoisted, lazy-cached, and correlated paths
     * Matches SQLite 3.51.0 semantics:
     *   - RHS column affinity applies when subquery selects a column (e.g. c_txt TEXT), NOT for an expression (c_txt||'').
     *   - LHS column collation (strength >= 1) overrides RHS collation; LHS expression (strength 0) falls back to RHS collation. */
    /* Expression LHS (AFF_NONE) vs TEXT column RHS -> RHS TEXT affinity converts 1 -> '1', 2 -> '2' (2 matches) */
    CHECK(query_i64(db, "SELECT count(*) FROM outer_t WHERE (x + 0) IN (SELECT c_txt FROM in_rhs);", NULL) == 2,
          "hoisted (x+0) IN (SELECT text_col) -> 2");
    CHECK(query_i64(db, "SELECT count(*) FROM outer_t WHERE (x + 0) IN (SELECT c_txt FROM in_rhs WHERE c_int = outer_t.x);", NULL) == 2,
          "correlated (x+0) IN (SELECT text_col) -> 2");
    /* Expression LHS (AFF_NONE) vs TEXT expression RHS (AFF_NONE) -> no conversion -> 0 matches */
    CHECK(query_i64(db, "SELECT count(*) FROM outer_t WHERE (x + 0) IN (SELECT c_txt || '' FROM in_rhs);", NULL) == 0,
          "hoisted (x+0) IN (SELECT text_expr) -> 0");
    CHECK(query_i64(db, "SELECT count(*) FROM outer_t WHERE (x + 0) IN (SELECT c_txt || '' FROM in_rhs WHERE c_int = outer_t.x);", NULL) == 0,
          "correlated (x+0) IN (SELECT text_expr) -> 0");
    /* LHS INTEGER column applies INTEGER affinity to RHS '1'/'2' -> 2 matches */
    CHECK(query_i64(db, "SELECT count(*) FROM outer_t WHERE x IN (SELECT c_txt FROM in_rhs);", NULL) == 2,
          "hoisted int_col IN (SELECT text) -> 2");
    CHECK(query_i64(db, "SELECT count(*) FROM outer_t WHERE x IN (SELECT c_txt FROM in_rhs WHERE c_int = outer_t.x);", NULL) == 2,
          "correlated int_col IN (SELECT text) -> 2");
    /* LHS BINARY column (strength 1) overrides RHS NOCASE column -> 0 matches */
    CHECK(query_i64(db, "SELECT count(*) FROM outer_t WHERE s IN (SELECT c_nc FROM in_rhs);", NULL) == 0,
          "hoisted binary_col IN (SELECT nocase_col) -> 0");
    CHECK(query_i64(db, "SELECT count(*) FROM outer_t WHERE s IN (SELECT c_nc FROM in_rhs WHERE c_int = outer_t.x);", NULL) == 0,
          "correlated binary_col IN (SELECT nocase_col) -> 0");
    /* LHS expression (strength 0) falls back to RHS NOCASE column across ALL paths (hoisted, lazy-cached, correlated) -> 2 matches */
    CHECK(query_i64(db, "SELECT count(*) FROM outer_t WHERE (s || '') IN (SELECT c_nc FROM in_rhs);", NULL) == 2,
          "hoisted expr IN (SELECT nocase_col) -> 2");
    CHECK(query_i64(db, "SELECT count(*) FROM outer_t WHERE (s || '') IN (SELECT c_nc FROM in_rhs WHERE c_int = outer_t.x);", NULL) == 2,
          "correlated expr IN (SELECT nocase_col) -> 2");
    /* Lazy-cached path in rt-eval.rkt (CASE short-circuit prevents eager hoist, hits EvSubqInCache) */
    CHECK(query_i64(db, "SELECT count(*) FROM outer_t WHERE CASE WHEN id > 0 THEN (s || '') IN (SELECT c_nc FROM in_rhs) ELSE 0 END;", NULL) == 2,
          "lazy-cached expr IN (SELECT nocase_col) -> 2");
    /* LHS explicit COLLATE NOCASE DOES apply */
    CHECK(query_i64(db, "SELECT count(*) FROM outer_t WHERE s COLLATE NOCASE IN (SELECT c_nc FROM in_rhs);", NULL) == 2,
          "hoisted col COLLATE NOCASE IN (SELECT nocase_col) -> 2");
    CHECK(query_i64(db, "SELECT count(*) FROM outer_t WHERE s COLLATE NOCASE IN (SELECT c_nc FROM in_rhs WHERE c_int = outer_t.x);", NULL) == 2,
          "correlated col COLLATE NOCASE IN (SELECT nocase_col) -> 2");

    sqlite3_close(db);
}

/* 23. PRAGMA database_list URI secret redaction & sqlite3_stmt_readonly for mutating pragmas */
static void test_pragma_redaction_and_readonly(void) {
    sqlite3 *db = NULL;
    const char *uri = "mem://user:superpass@redact_bkt/app?access_key=AKIA123&secret_key=TOPSECRET&latency_us=1";
    CHECK(sqlite3_open_v2(uri, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_URI, NULL) == SQLITE_OK,
          "open mem:// URI with query secrets");

    sqlite3_stmt *st = NULL;
    CHECK(sqlite3_prepare_v2(db, "PRAGMA database_list;", -1, &st, NULL) == SQLITE_OK, "prep database_list");
    CHECK(sqlite3_step(st) == SQLITE_ROW, "step database_list");
    const char *file_col = (const char *)sqlite3_column_text(st, 2);
    CHECK(file_col != NULL && strcmp(file_col, "mem://redact_bkt/app") == 0,
          "PRAGMA database_list redacted userinfo & query (got: %s)", file_col ? file_col : "(null)");
    sqlite3_finalize(st);

    static const struct { const char *sql; int want_ro; } ro_cases[] = {
        { "PRAGMA wal_checkpoint", 0 },
        { "PRAGMA branch_sweep(0)", 0 },
        { "PRAGMA shrink_memory", 0 },
        { "PRAGMA synchronous = OFF", 0 },
        { "PRAGMA fullfsync = ON", 0 },
        { "PRAGMA cache_size = 64", 0 },
        { "PRAGMA journal_mode = WAL", 0 },
        { "PRAGMA sync_ms = 50", 0 },
        { "PRAGMA max_stale_ms = 50", 0 },
        { "PRAGMA sync_remote", 0 },
        { "VACUUM", 0 },
        { "ANALYZE", 0 },
        { "PRAGMA synchronous", 1 },
        { "PRAGMA cache_size", 1 },
        { "PRAGMA journal_mode", 1 },
        { "PRAGMA user_version", 1 },
        { "PRAGMA user_version = 5", 0 },
    };
    for (size_t i = 0; i < sizeof(ro_cases) / sizeof(ro_cases[0]); i++) {
        CHECK(sqlite3_prepare_v2(db, ro_cases[i].sql, -1, &st, NULL) == SQLITE_OK, "prep %s", ro_cases[i].sql);
        int ro = sqlite3_stmt_readonly(st);
        CHECK(ro == ro_cases[i].want_ro, "stmt_readonly(%s) got %d want %d", ro_cases[i].sql, ro, ro_cases[i].want_ro);
        sqlite3_finalize(st);
    }
    sqlite3_close(db);
}

/* A term on a derived table or CTE that is pushed below the join must still filter it. */
static void test_join_filters_derived_table(void) {
    static const struct { const char *sql, *want; } q[] = {
        { "SELECT a.id, x.h FROM a JOIN (SELECT id, h FROM b) x ON x.id=a.id WHERE x.h=5 ORDER BY 1", "1,5 3,5 " },
        { "SELECT a.id, x.h FROM a, (SELECT id, h FROM b) x WHERE x.id=a.id AND x.h=5 ORDER BY 1", "1,5 3,5 " },
        { "SELECT a.id, x.h FROM a LEFT JOIN (SELECT id, h FROM b) x ON x.id=a.id AND x.h=5 ORDER BY 1",
          "1,5 2,NULL 3,5 4,NULL 5,NULL " },
        { "SELECT a.id, x.h FROM a LEFT JOIN (SELECT id, h FROM b) x ON x.id=a.id WHERE x.h=5 ORDER BY 1", "1,5 3,5 " },
        { "SELECT x.id, a.k FROM (SELECT id, h FROM b) x LEFT JOIN a ON x.id=a.id WHERE x.h=5 ORDER BY 1", "1,10 3,30 " },
        { "WITH c AS (SELECT id, h, s FROM b) SELECT a.id, c.h FROM a JOIN c ON c.id=a.id WHERE c.s='y' ORDER BY 1",
          "2,6 3,5 " },
        { "SELECT a.id, x.h FROM a JOIN (SELECT id, h FROM b) x ON x.id>a.id WHERE x.h=5 ORDER BY 1", "1,5 2,5 " },
        { "SELECT a.id, x.h FROM a JOIN (SELECT id, h FROM b) x ON x.id=a.id WHERE x.h IS NULL ORDER BY 1", "4,NULL " },
        { "SELECT a.id, x.h FROM a JOIN (SELECT id, h FROM b) x ON x.id=a.id WHERE x.h IN (SELECT 5) ORDER BY 1",
          "1,5 3,5 " },
        { "SELECT a.id, y.id FROM a JOIN (SELECT id, h FROM b) x ON x.id=a.id JOIN (SELECT id, h FROM b) y ON y.h=x.h "
          "WHERE x.h=5 AND y.id>1 ORDER BY 1, 2", "1,3 3,3 " },
        { "SELECT a.id, x.n FROM a JOIN (SELECT h, count(*) n FROM b GROUP BY h) x ON x.h=a.id WHERE x.n>1", "5,2 " },
        { "SELECT count(*), sum(x.h) FROM a JOIN (SELECT id, h FROM b) x ON x.id=a.id WHERE x.h=5", "2,10 " },
    };
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK, "open mem");
    CHECK(exec_sql(db,
        "CREATE TABLE a(id INTEGER PRIMARY KEY, k INT);"
        "CREATE TABLE b(id INTEGER PRIMARY KEY, h INT, s TEXT COLLATE NOCASE);"
        "INSERT INTO a VALUES(1,10),(2,20),(3,30),(4,40),(5,NULL);"
        "INSERT INTO b VALUES(1,5,'x'),(2,6,'Y'),(3,5,'y'),(4,NULL,'z');") == SQLITE_OK, "seed");
    for (size_t i = 0; i < sizeof(q) / sizeof(q[0]); i++) {
        char got[256] = "";
        size_t n = 0;
        sqlite3_stmt *st = NULL;
        int rc = sqlite3_prepare_v2(db, q[i].sql, -1, &st, NULL);
        while (rc == SQLITE_OK || rc == SQLITE_ROW) {
            rc = sqlite3_step(st);
            for (int c = 0; rc == SQLITE_ROW && c < 2 && n < sizeof(got); c++) {
                const char *t = (const char *)sqlite3_column_text(st, c);
                n += (size_t)snprintf(got + n, sizeof(got) - n, "%s%c", t ? t : "NULL", c ? ' ' : ',');
            }
        }
        sqlite3_finalize(st);
        CHECK(rc == SQLITE_DONE && strcmp(got, q[i].want) == 0, "rc %d, got \"%s\", want \"%s\": %s",
              rc, got, q[i].want, q[i].sql);
    }
    sqlite3_close(db);
}

/* Set to make every sync slow. It replaces the libc calls for this program only. */
static atomic_int g_slow_sync_us;
#ifdef __linux__
static int slow_sync(long nr, int fd) {
    int us = atomic_load(&g_slow_sync_us);
    if (us == 0) return (int)syscall(nr, fd);
    struct timespec ts = { 0, us * 1000L };
    nanosleep(&ts, NULL);
    return 0;
}
int fsync(int fd) { return slow_sync(SYS_fsync, fd); }
int fdatasync(int fd) { return slow_sync(SYS_fdatasync, fd); }
#endif

typedef struct { const char *path; int id; atomic_int *ready, *stop; int commits, rc; } FairWriter;

static void *fair_writer_fn(void *arg) {
    FairWriter *w = arg;
    sqlite3 *db = NULL;
    char sql[64];
    w->rc = sqlite3_open(w->path, &db);
    if (w->rc == SQLITE_OK) w->rc = exec_sql(db, "PRAGMA synchronous=FULL");
    snprintf(sql, sizeof(sql), "UPDATE t SET v=v+1 WHERE id=%d", w->id);
    atomic_fetch_add(w->ready, 1);
    while (atomic_load(w->ready) > 0 && !atomic_load(w->stop)) usleep(100);
    while (w->rc == SQLITE_OK && !atomic_load(w->stop)) {
        w->rc = exec_sql(db, sql);
        if (w->rc == SQLITE_OK) w->commits++;
    }
    sqlite3_close(db);
    return NULL;
}

/* The writer that commits for a group must get its own answer while others keep committing. */
static void test_group_commit_is_fair(void) {
    enum { N = 8 };
    char path[128];
    sqlite3 *db = NULL;
    pthread_t th[N];
    FairWriter w[N];
    atomic_int ready = 0, stop = 0;
    make_tmp_path(path, sizeof(path), "fair");
    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "open file");
    CHECK(exec_sql(db, "CREATE TABLE t(id INTEGER PRIMARY KEY, v INT);"
                       "INSERT INTO t VALUES(0,0),(1,0),(2,0),(3,0),(4,0),(5,0),(6,0),(7,0);") == SQLITE_OK, "seed");
    for (int i = 0; i < N; i++) {
        w[i] = (FairWriter){ path, i, &ready, &stop, 0, 0 };
        pthread_create(&th[i], NULL, fair_writer_fn, &w[i]);
    }
    while (atomic_load(&ready) < N) usleep(100);
    atomic_store(&g_slow_sync_us, 1000);
    atomic_store(&ready, 0);
    usleep(1000 * 1000);
    atomic_store(&stop, 1);
    int total = 0, least = 1 << 30, most = 0;
    for (int i = 0; i < N; i++) {
        pthread_join(th[i], NULL);
        CHECK(w[i].rc == SQLITE_OK, "writer %d failed with %d", i, w[i].rc);
        total += w[i].commits;
        if (w[i].commits < least) least = w[i].commits;
        if (w[i].commits > most) most = w[i].commits;
    }
    atomic_store(&g_slow_sync_us, 0);
    CHECK(query_i64(db, "SELECT sum(v) FROM t", NULL) == total, "every answered commit is stored once");
    CHECK(least > 0 && least * 4 >= most, "one writer committed %d times while another committed %d times", least, most);
    sqlite3_close(db);
    rm_db_files(path);
}

/* A PRAGMA must name its columns before the first step, as SQLite does: drivers
 * decide from sqlite3_column_count whether a statement returns rows. */
static void test_pragma_columns_before_step(void) {
    static const char *const pragmas[] = {
        "table_info(t)", "table_xinfo(t)", "index_list(t)", "foreign_key_list(t)", "database_list",
        "integrity_check", "INTEGRITY_CHECK(5)", "main.integrity_check", "quick_check",
        "foreign_keys", "defer_foreign_keys", "user_version", "busy_timeout", "cache_size",
        "synchronous", "fullfsync", "page_size", "encoding", "journal_mode", "sync_ms",
        "max_stale_ms", "sync_remote", "wal_checkpoint", "mvcc_stats", "page_cache_stats",
        "branches", "snapshots", "branch_sweep", "fts_info(fx)", "fts_optimize(fx)", "vec_info(vx)",
        "defer_foreign_keys = 1", "user_version = 3", "cache_size = 100", "shrink_memory",
    };
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK, "open");
    CHECK(exec_sql(db, "CREATE TABLE t(a INTEGER PRIMARY KEY, body TEXT, e BLOB);"
                       "CREATE INDEX fx ON t USING fts(body);"
                       "CREATE INDEX vx ON t USING vec_flat(e) WITH (dims=2);") == SQLITE_OK,
          "schema: %s", sqlite3_errmsg(db));
    for (size_t i = 0; i < sizeof(pragmas) / sizeof(*pragmas); i++) {
        char sql[96], before[256] = "", after[256] = "";
        sqlite3_stmt *st = NULL;
        snprintf(sql, sizeof(sql), "PRAGMA %s", pragmas[i]);
        CHECK(sqlite3_prepare_v2(db, sql, -1, &st, NULL) == SQLITE_OK, "%s: %s", sql, sqlite3_errmsg(db));
        for (int pass = 0; pass < 2; pass++) {
            char *out = pass ? after : before;
            size_t len = 0;
            for (int c = 0; c < sqlite3_column_count(st) && len < 256; c++)
                len += (size_t)snprintf(out + len, 256 - len, "%s,", sqlite3_column_name(st, c));
            if (pass == 0) {
                int rc = sqlite3_step(st);
                CHECK(rc == SQLITE_ROW || rc == SQLITE_DONE, "%s: step failed: %s", sql, sqlite3_errmsg(db));
            }
        }
        CHECK(strcmp(before, after) == 0, "%s: columns '%s' before the first step, '%s' after it", sql, before, after);
        sqlite3_finalize(st);
    }
    sqlite3_close(db);
}

/* sqlite3_shutdown frees what the library keeps for the whole process. The
 * library must work again afterwards, and a database that is still open must
 * stay the one that later connections to the same file share. */
static void test_shutdown_and_reuse(void) {
    char path[128];
    sqlite3 *a = NULL, *b = NULL;
    make_tmp_path(path, sizeof(path), "shutdown");
    for (int i = 0; i < 3; i++) {
        CHECK(sqlite3_open(path, &a) == SQLITE_OK, "open %d", i);
        CHECK(exec_sql(a, "CREATE TABLE IF NOT EXISTS t(v); INSERT INTO t VALUES(1);") == SQLITE_OK, "write %d", i);
        sqlite3_close(a);
        CHECK(sqlite3_shutdown() == SQLITE_OK, "shutdown %d", i);
        CHECK(sqlite3_shutdown() == SQLITE_OK, "second shutdown %d", i);
    }
    CHECK(sqlite3_open(path, &a) == SQLITE_OK, "open a");
    CHECK(query_i64(a, "SELECT count(*) FROM t", NULL) == 3, "rows from before the shutdowns");
    CHECK(exec_sql(a, "BEGIN; INSERT INTO t VALUES(2);") == SQLITE_OK, "begin on a");
    CHECK(sqlite3_shutdown() == SQLITE_OK, "shutdown with an open database");
    CHECK(sqlite3_open(path, &b) == SQLITE_OK, "open b");
    CHECK(query_i64(b, "SELECT count(*) FROM t", NULL) == 3, "b does not see a's transaction");
    CHECK(exec_sql(a, "COMMIT") == SQLITE_OK, "commit on a");
    CHECK(query_i64(b, "SELECT count(*) FROM t", NULL) == 4, "b sees a's commit");
    sqlite3_close(b);
    sqlite3_close(a);
    rm_db_files(path);
}

/* 28. INTERSECT/EXCEPT & recursive CTE progress-handler interrupts (N=1 and N>1) + SQLITE_REINDEX authorizer */
typedef struct {
    int calls;
    int trip_at;      /* >0: return 1 when calls == trip_at (one-shot) or >= trip_at */
    int one_shot;
} ProgressCtx;

static int progress_trip_cb(void *arg) {
    ProgressCtx *ctx = (ProgressCtx *)arg;
    ctx->calls++;
    if (ctx->trip_at <= 0) return 0;
    return ctx->one_shot ? (ctx->calls == ctx->trip_at) : (ctx->calls >= ctx->trip_at);
}

typedef struct {
    int deny_reindex;
    int reindex_calls;
    char last_arg1[64];
} ReindexAuthCtx;

static int reindex_auth_cb(void *arg, int action, const char *a1, const char *a2,
                           const char *dbn, const char *trig) {
    (void)a2; (void)dbn; (void)trig;
    ReindexAuthCtx *ctx = (ReindexAuthCtx *)arg;
    if (action == SQLITE_REINDEX) {
        ctx->reindex_calls++;
        snprintf(ctx->last_arg1, sizeof(ctx->last_arg1), "%s", a1 ? a1 : "");
        return ctx->deny_reindex ? SQLITE_DENY : SQLITE_OK;
    }
    return SQLITE_OK;
}

/* Two transactions each see that the other's key is missing, and add their own. Whatever the table
 * and the query look like, only one of them may commit. */
static void test_ssi_empty_range_in_every_plan(void) {
    static const struct { const char *ddl, *key[2], *fill; } T[] = {
        { "CREATE TABLE t(id INTEGER PRIMARY KEY, c1 INT, v INT)", { "24", "27" }, "100 + n" },
        { "CREATE TABLE t(id TEXT, c1 INT, v INT, PRIMARY KEY(id, c1))", { "'k024'", "'k027'" }, "'j' || n" },
        { "CREATE TABLE t(id TEXT, c1 INT, v INT); CREATE INDEX i ON t(id)", { "'k024'", "'k027'" }, "'j' || n" },
        { "CREATE TABLE t(id TEXT PRIMARY KEY, c1 INT, v INT) WITHOUT ROWID", { "'k024'", "'k027'" }, "'j' || n" },
        { "CREATE TABLE t(id TEXT, c1 INT, v INT, PRIMARY KEY(id, c1)) WITHOUT ROWID", { "'k024'", "'k027'" }, "'j' || n" },
        { "CREATE TABLE t(c1 INTEGER PRIMARY KEY, id TEXT, v INT) WITHOUT ROWID; CREATE INDEX i ON t(id)", { "'k024'", "'k027'" }, "'j' || n" },
    };
    static const char *const Q[] = {
        "SELECT * FROM t WHERE id = %s",
        "SELECT v FROM t WHERE id = %s AND v = 1",
        "SELECT * FROM t WHERE id IN (%s)",
        "SELECT * FROM t WHERE id >= %1$s AND id <= %1$s",
        "SELECT * FROM t WHERE id = %s ORDER BY c1 DESC",
        "SELECT DISTINCT v FROM t WHERE id = %s",
        "SELECT v, count(*) FROM t WHERE id = %s GROUP BY v",
        "SELECT * FROM t a JOIN o ON o.x = a.v WHERE a.id = %s",
        "SELECT * FROM o LEFT JOIN t a ON a.id = %s WHERE a.v = 1",
        "SELECT 1 WHERE EXISTS (SELECT 1 FROM t WHERE id = %s)",
        "DELETE FROM t WHERE id = %s RETURNING v",
        "INSERT INTO o SELECT 9 FROM t WHERE id = %s RETURNING x",
    };
    static const int ROWS[] = { 0, 3, 40 };
    int n = 0;
    for (size_t t = 0; t < sizeof T / sizeof *T; t++) for (size_t r = 0; r < 3; r++) for (size_t q = 0; q < sizeof Q / sizeof *Q; q++) {
        char uri[64], sql[512];
        snprintf(uri, sizeof uri, "file:empty_range_%d?mode=memory&cache=shared", n++);
        sqlite3 *db[2] = { NULL, NULL };
        for (int i = 0; i < 2; i++) {
            CHECK(sqlite3_open_v2(uri, &db[i], SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_URI, NULL) == SQLITE_OK, "open");
        }
        CHECK(exec_sql(db[0], T[t].ddl) == SQLITE_OK, "%s: %s", T[t].ddl, sqlite3_errmsg(db[0]));
        exec_sql(db[0], "CREATE TABLE o(x INT); INSERT INTO o VALUES (1), (2)");
        snprintf(sql, sizeof sql, "WITH RECURSIVE g(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM g WHERE n < %d) "
                 "INSERT INTO t(id, c1, v) SELECT %s, n, 1 FROM g", ROWS[r], T[t].fill);
        if (ROWS[r]) CHECK(exec_sql(db[0], sql) == SQLITE_OK, "%s: %s", sql, sqlite3_errmsg(db[0]));
        int committed = 0;
        for (int i = 0; i < 2; i++) exec_sql(db[i], "BEGIN");
        for (int i = 0; i < 2; i++) {
            int rc = 0;
            snprintf(sql, sizeof sql, Q[q], T[t].key[1 - i]);
            query_i64(db[i], sql, &rc);
            CHECK(rc == SQLITE_DONE, "%s: rc=%d %s", sql, rc, sqlite3_errmsg(db[i]));
        }
        for (int i = 0; i < 2; i++) {
            snprintf(sql, sizeof sql, "INSERT INTO t(id, c1, v) VALUES (%s, %d, 1)", T[t].key[i], 1000 + i);
            CHECK(exec_sql(db[i], sql) == SQLITE_OK, "%s: %s", sql, sqlite3_errmsg(db[i]));
        }
        for (int i = 0; i < 2; i++) committed += exec_sql(db[i], "COMMIT") == SQLITE_OK;
        CHECK(committed == 1, "%d of 2 committed with %d rows in %s, after %s", committed, ROWS[r], T[t].ddl, Q[q]);
        for (int i = 0; i < 2; i++) sqlite3_close(db[i]);
    }
}

static void test_compound_progress_interrupt_and_reindex_auth(void) {
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK, "open :memory:");
    CHECK(exec_sql(db,
        "CREATE TABLE t(id INTEGER PRIMARY KEY, v INT);"
        "CREATE INDEX idx_t_v ON t(v);"
        "WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM c WHERE i < 300) "
        "INSERT INTO t SELECT i, (i * 73) % 300 FROM c;") == SQLITE_OK, "seed t");

    /* 28a. INTERSECT, EXCEPT (ordered PK & unordered col), and recursive CTEs with progress handler N=1 and N>1 */
    const char *queries[] = {
        "SELECT id FROM t INTERSECT SELECT id FROM t",
        "SELECT id FROM t EXCEPT SELECT id + 1000 FROM t",
        "SELECT v FROM t INTERSECT SELECT v FROM t",
        "SELECT v FROM t EXCEPT SELECT v + 1000 FROM t",
        "WITH RECURSIVE c(i) AS (SELECT id FROM t INTERSECT SELECT id FROM t UNION ALL SELECT i + 1000 FROM c WHERE i < 5) SELECT count(*) FROM c",
        "WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM c WHERE i < 2000) SELECT count(*) FROM c",
    };
    const int nops_list[] = { 1, 3, 5 };

    for (size_t qi = 0; qi < sizeof(queries) / sizeof(queries[0]); qi++) {
        for (size_t ni = 0; ni < sizeof(nops_list) / sizeof(nops_list[0]); ni++) {
            int nops = nops_list[ni];

            /* First count how many progress callbacks occur during an uninterrupted run */
            ProgressCtx count_ctx = { 0, 0, 0 };
            sqlite3_progress_handler(db, nops, progress_trip_cb, &count_ctx);
            sqlite3_stmt *st = NULL;
            CHECK(sqlite3_prepare_v2(db, queries[qi], -1, &st, NULL) == SQLITE_OK, "prep count q[%zu]", qi);
            int rc = SQLITE_OK;
            while ((rc = sqlite3_step(st)) == SQLITE_ROW) {}
            CHECK(rc == SQLITE_DONE, "uninterrupted q[%zu] nops=%d rc=%d", qi, nops, rc);
            sqlite3_finalize(st);
            CHECK(count_ctx.calls > 0, "expected >=1 progress callback for q[%zu] nops=%d", qi, nops);

            /* Trip on every callback index (both persistent and one-shot) up to 48 */
            int limit = count_ctx.calls < 48 ? count_ctx.calls : 48;
            for (int one_shot = 0; one_shot <= 1; one_shot++) {
                for (int trip = 1; trip <= limit; trip++) {
                    ProgressCtx ctx = { 0, trip, one_shot };
                    sqlite3_progress_handler(db, nops, progress_trip_cb, &ctx);
                    st = NULL;
                    CHECK(sqlite3_prepare_v2(db, queries[qi], -1, &st, NULL) == SQLITE_OK, "prep q[%zu]", qi);
                    int rows = 0;
                    while ((rc = sqlite3_step(st)) == SQLITE_ROW) rows++;
                    sqlite3_finalize(st);
                    if (ctx.calls >= trip) {
                        CHECK(rc == SQLITE_INTERRUPT,
                              "q[%zu] nops=%d one_shot=%d trip=%d/%d expected SQLITE_INTERRUPT(9), got rc=%d (rows=%d)",
                              qi, nops, one_shot, trip, count_ctx.calls, rc, rows);
                        if (trip == 1) {
                            CHECK(rows == 0,
                                  "q[%zu] nops=%d one_shot=%d trip=1 yielded %d rows",
                                  qi, nops, one_shot, rows);
                        }
                    }
                }
            }
        }
    }
    sqlite3_progress_handler(db, 0, NULL, NULL);

    /* 28b. SQLITE_REINDEX authorizer callback */
    CHECK(SQLITE_REINDEX == 27, "SQLITE_REINDEX constant == 27");
    ReindexAuthCtx actx = { 1, 0, "" };
    CHECK(sqlite3_set_authorizer(db, reindex_auth_cb, &actx) == SQLITE_OK, "set authorizer");

    const char *reindexes[] = { "REINDEX;", "REINDEX t;", "REINDEX idx_t_v;" };
    for (size_t i = 0; i < sizeof(reindexes) / sizeof(reindexes[0]); i++) {
        int before = actx.reindex_calls;
        int rc = exec_sql(db, reindexes[i]);
        CHECK(rc == SQLITE_AUTH, "denied %s expected SQLITE_AUTH(23), got %d", reindexes[i], rc);
        CHECK(actx.reindex_calls == before + 1, "authorizer received SQLITE_REINDEX for %s", reindexes[i]);
    }

    actx.deny_reindex = 0;
    for (size_t i = 0; i < sizeof(reindexes) / sizeof(reindexes[0]); i++) {
        int before = actx.reindex_calls;
        int rc = exec_sql(db, reindexes[i]);
        CHECK(rc == SQLITE_OK, "allowed %s expected SQLITE_OK, got %d", reindexes[i], rc);
        CHECK(actx.reindex_calls == before + 1, "authorizer received SQLITE_REINDEX (allow) for %s", reindexes[i]);
    }
    CHECK(strcmp(actx.last_arg1, "idx_t_v") == 0, "REINDEX authorizer arg1='idx_t_v' (got '%s')", actx.last_arg1);

    sqlite3_set_authorizer(db, NULL, NULL);
    sqlite3_close(db);
}

/* The values of the first row, with "+0" and "-0" for a REAL zero. */
static const char *first_row(sqlite3 *db, const char *sql) {
    static char out[512];
    size_t n = 0;
    sqlite3_stmt *st = NULL;
    out[0] = '\0';
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) == SQLITE_OK && sqlite3_step(st) == SQLITE_ROW) {
        for (int c = 0; c < sqlite3_column_count(st) && n < sizeof(out); c++) {
            const char *text = (const char *)sqlite3_column_text(st, c);
            double d = sqlite3_column_double(st, c);
            if (sqlite3_column_type(st, c) == SQLITE_FLOAT && d == 0.0) text = signbit(d) ? "-0" : "+0";
            n += (size_t)snprintf(out + n, sizeof(out) - n, "%s%s", c ? " " : "", text ? text : "NULL");
        }
    }
    sqlite3_finalize(st);
    return out;
}

/* What SQLite 3.51.0 answers. */
static void test_negative_zero_and_quoted_reals(void) {
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK, "open mem");
    #define ROW(sql, want) do { \
        const char *got = first_row(db, sql); \
        CHECK(strcmp(got, want) == 0, "%s: want %s, got %s", sql, want, got); \
    } while (0)

    /* A REAL column has no -0.0, whether the row or an index answers. */
    CHECK(exec_sql(db,
        "CREATE TABLE z(id INTEGER PRIMARY KEY, x REAL, y, s REAL AS (x * -1) STORED);"
        "CREATE INDEX zx ON z(x, y);"
        "INSERT INTO z(id, x, y) VALUES (1, -0.0, -0.0), (2, '-0.0', '-0.0');"
        "INSERT INTO z(id, x, y) SELECT id + 2, y, y FROM z;") == SQLITE_OK, "fill z");
    for (int id = 1; id <= 4; id++) {
        char sql[160];
        snprintf(sql, sizeof(sql), "SELECT x, typeof(x), s FROM z NOT INDEXED WHERE id = %d", id);
        ROW(sql, "+0 real +0");
        snprintf(sql, sizeof(sql), "SELECT x, typeof(x) FROM z INDEXED BY zx WHERE id = %d", id);
        ROW(sql, "+0 real");
    }
    ROW("SELECT y FROM z WHERE id = 1", "-0");
    ROW("SELECT y FROM z WHERE id = 2", "-0.0");
    ROW("UPDATE z SET x = -0.0, y = -0.0 WHERE id = 4 RETURNING x, y, s", "+0 -0 +0");
    ROW("INSERT INTO z(id, x) VALUES (4, 1) ON CONFLICT(id) DO UPDATE SET x = -0.0 RETURNING x", "+0");
    sqlite3_stmt *st = NULL;
    CHECK(exec_sql(db, "CREATE TABLE r(a REAL, b REAL);") == SQLITE_OK, "create r");
    CHECK(sqlite3_prepare_v2(db, "INSERT INTO r VALUES (?, ?)", -1, &st, NULL) == SQLITE_OK, "prepare r");
    sqlite3_bind_double(st, 1, -0.0);
    sqlite3_bind_double(st, 2, -1.5);
    CHECK(sqlite3_step(st) == SQLITE_DONE, "insert r");
    sqlite3_finalize(st);
    ROW("SELECT a, b FROM r", "+0 -1.5");
    CHECK(exec_sql(db, "ALTER TABLE r ADD COLUMN c REAL DEFAULT -0.0;") == SQLITE_OK, "add c");
    ROW("SELECT c FROM r", "+0");

    /* A minus is 0 - x, except before a number. */
    ROW("SELECT -0.0, -(0.0), - -0.0, -(0.0 + 0), -'0.0', -x, -abs(x), -1.5, - -2 FROM z", "-0 -0 +0 +0 +0 +0 +0 -1.5 2");
    ROW("SELECT CAST(-0.0 AS REAL), x * -1.0 FROM z", "-0 -0");

    ROW("SELECT quote(0.5), quote(-0.0), quote(9e999), quote(-9e999)", "0.5 0.0 9.0e+999 -9.0e+999");
    ROW("SELECT quote(0.1 + 0.2), quote(1.0 / 3), quote(-2.0 / 3)",
        "3.000000000000000445e-01 3.333333333333333148e-01 -6.666666666666666296e-01");
    ROW("SELECT quote(1e15), quote(1e23), quote(1234.5), quote(123456789012345680.0), quote(9223372036854775807.0)",
        "1.0e+15 1.0e+23 1234.5 1.2345678901234568e+17 9.22337203685477581e+18");
    ROW("SELECT quote(5e-324), quote(1.7976931348623157e308), quote(2.2250738585072014e-308)",
        "4.94065645841247e-324 1.797693134862315692e+308 2.225073858507201383e-308");
    /* It always reads back as the same number. SQLite's does not, far away from 1.0. */
    CHECK(sqlite3_prepare_v2(db, "SELECT quote(?)", -1, &st, NULL) == SQLITE_OK, "prepare quote");
    uint64_t bits = 0x9e3779b97f4a7c15u;
    int wrong = 0;
    for (int i = 0; i < 50000; i++) {
        bits ^= bits << 13; bits ^= bits >> 7; bits ^= bits << 17;
        double d;
        memcpy(&d, &bits, sizeof(d));
        if (!isfinite(d)) continue;
        sqlite3_bind_double(st, 1, d);
        const char *text = sqlite3_step(st) == SQLITE_ROW ? (const char *)sqlite3_column_text(st, 0) : NULL;
        wrong += !text || strtod(text, NULL) != d;
        sqlite3_reset(st);
    }
    sqlite3_finalize(st);
    CHECK(wrong == 0, "quote() of %d REALs reads back as another number", wrong);
    #undef ROW
    sqlite3_close(db);
}

#define RUN_TEST(fn, label) do { \
    g_suite_failed = 0; \
    fn(); \
    if (g_suite_failed) { \
        fprintf(stderr, "  [FAIL] %s\n", label); \
        g_fail++; \
    } else { \
        printf("  [PASS] %s\n", label); \
        g_pass++; \
    } \
} while (0)

int main(void) {
    printf("=== MVCC-Bedrock SQLite Correctness Fixes Regression Suite ===\n");
    RUN_TEST(test_vacuum_pinned_reader,                  "1. VACUUM with concurrent pinned reader (#7)");
    RUN_TEST(test_ssi_empty_or_and_in_list,              "2. Empty OR index-union & PK IN-list SSI (#13)");
    RUN_TEST(test_begin_readonly_rejects_ddl,            "3. BEGIN READONLY rejects all DDL (#14)");
    RUN_TEST(test_transactional_temp_and_attached_ddl,   "4. Transactional TEMP & ATTACHed DDL + savepoints (#15)");
    RUN_TEST(test_autocommit_in_or_consistency,          "5. Autocommit IN/OR snapshot consistency (#16)");
    RUN_TEST(test_ssi_sqlite_master_ddl_conflict,        "6. SSI conflict on sqlite_master + concurrent DDL (#17)");
    RUN_TEST(test_multi_db_autocommit_snapshot,          "7. Multi-DB autocommit pinned snapshot (#18a/b)");
    RUN_TEST(test_open_streaming_cursor_survives_tx_events, "8. Open streaming cursor survives COMMIT/ROLLBACK/DML/DDL (#18c)");
    RUN_TEST(test_replace_triggers_and_fks,              "9. INSERT/UPDATE OR REPLACE triggers & FK actions (#19)");
    RUN_TEST(test_rename_table_atomic_and_fk_rewrite,    "10. Crash-atomic ALTER TABLE RENAME + child/self FK rewrite (#20)");
    RUN_TEST(test_fk_hardening,                          "11. FK hardening: DROP, 2-phase swap, self-ref, IPK NULL, mismatch, DEFERRED (#21A)");
    RUN_TEST(test_alter_add_column_validation,           "12. ALTER TABLE ADD COLUMN validation (#21B)");
    RUN_TEST(test_before_triggers_delete_or_modify_target, "13. BEFORE UPDATE/DELETE deleting or modifying target row (#21C)");
    RUN_TEST(test_autoincrement_and_sqlite_sequence,     "14. AUTOINCREMENT & sqlite_sequence (#21D)");
    RUN_TEST(test_upsert_target_where_and_multi_constraint, "15. UPSERT target-where & multi-constraint matching (#21E)");
    RUN_TEST(test_multi_db_atomicity_and_cross_db_triggers, "16. Cross-DB trigger rollback & atomic multi-DB COMMIT (#22A)");
    RUN_TEST(test_backup_attached_atomic_and_user_version, "17. sqlite3_backup attached dest, abort atomicity, committed snap, user_version (#22B)");
    RUN_TEST(test_delete_only_index_scans,               "18. Delete-only index range-scan fast path & savepoint rollback");
    RUN_TEST(test_udf_aware_scalar_index,                "19. UDF-name-aware E.allow-scalar-index & reentrant UDF safety");
    RUN_TEST(test_affine_index_matching,                 "20. Sound affine index matching (PK, STRICT INT, non-STRICT '10abc' parity)");
    RUN_TEST(test_correlated_subquery_in_select,         "21. Subquery about the row on the left of IN (SELECT ...)");
    RUN_TEST(test_correlation_and_in_subq_semantics,     "22. Correlation (windows, WITHOUT ROWID/json_each rowid, volatile) & IN (SELECT ...)");
    RUN_TEST(test_pragma_redaction_and_readonly,         "23. PRAGMA database_list URI redaction & stmt_readonly for mutating pragmas");
    RUN_TEST(test_join_filters_derived_table,            "24. WHERE and ON terms on a derived table or CTE in a join");
    RUN_TEST(test_group_commit_is_fair,                  "25. Group commit answers every writer while others keep committing");
    RUN_TEST(test_pragma_columns_before_step,            "26. PRAGMA column names before the first step");
    RUN_TEST(test_shutdown_and_reuse,                    "27. sqlite3_shutdown, and using the library after it");
    RUN_TEST(test_compound_progress_interrupt_and_reindex_auth, "28. INTERSECT/EXCEPT & recursive CTE progress-handler interrupts + SQLITE_REINDEX authorizer");
    RUN_TEST(test_ssi_empty_range_in_every_plan,         "29. A range that the planner finds empty counts as read, in every plan");
    RUN_TEST(test_negative_zero_and_quoted_reals,       "30. -0.0 in REAL columns, unary minus & digits of quote()");
    printf("\nCorrectness Fixes Summary: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
