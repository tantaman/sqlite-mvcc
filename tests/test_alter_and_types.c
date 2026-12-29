/*
 * Comprehensive tests for extended ALTER TABLE and rich SQL types
 * (BOOLEAN, UUID, JSON/JSONB, ENUM, ARRAY) on MVCC SQLite.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h>
#include "mvcc_sqlite.h"

static int g_pass = 0;
static int g_fail = 0;

static void check_cond(int cond, const char *msg, int line) {
    if (cond) {
        g_pass++;
    } else {
        fprintf(stderr, "  [FAIL] line %d: %s\n", line, msg);
        g_fail++;
    }
}
#define CHECK(c, m) check_cond((c), (m), __LINE__)

static void check_ok(sqlite3 *db, const char *sql, const char *msg, int line) {
    char *err = NULL;
    int rc = sqlite3_exec(db, sql, NULL, NULL, &err);
    if (rc == SQLITE_OK) {
        g_pass++;
    } else {
        fprintf(stderr, "  [FAIL] line %d: %s (rc=%d err=%s)\n",
                line, msg, rc, err ? err : sqlite3_errmsg(db));
        g_fail++;
    }
    if (err) sqlite3_free(err);
}
#define CHECK_OK(db, sql, msg) check_ok((db), (sql), (msg), __LINE__)

static void check_err_rc(sqlite3 *db, const char *sql, int expect_rc, const char *sub, int line) {
    char *err = NULL;
    int rc = sqlite3_exec(db, sql, NULL, NULL, &err);
    const char *emsg = err ? err : sqlite3_errmsg(db);
    int ok = (rc != SQLITE_OK) &&
             (expect_rc < 0 || rc == expect_rc || sqlite3_extended_errcode(db) == expect_rc) &&
             (!sub || (emsg && strstr(emsg, sub) != NULL));
    if (ok) {
        g_pass++;
    } else {
        fprintf(stderr, "  [FAIL] line %d: expected err (rc=%d sub='%s'), got rc=%d ext=%d err='%s' for: %s\n",
                line, expect_rc, sub ? sub : "", rc, sqlite3_extended_errcode(db),
                emsg ? emsg : "", sql);
        g_fail++;
    }
    if (err) sqlite3_free(err);
}
#define CHECK_ERR(db, sql, rc, sub) check_err_rc((db), (sql), (rc), (sub), __LINE__)

static void query_str(sqlite3 *db, const char *sql, char *out, size_t cap) {
    out[0] = '\0';
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) {
        snprintf(out, cap, "PREP_ERR:%s", sqlite3_errmsg(db));
        return;
    }
    size_t pos = 0;
    int nrows = 0;
    while (sqlite3_step(st) == SQLITE_ROW) {
        if (nrows++ > 0 && pos + 1 < cap) out[pos++] = ';';
        int nc = sqlite3_column_count(st);
        for (int i = 0; i < nc; i++) {
            if (i > 0 && pos + 1 < cap) out[pos++] = ',';
            const char *v = (const char *)sqlite3_column_text(st, i);
            if (!v) v = "NULL";
            int n = snprintf(out + pos, cap - pos, "%s", v);
            if (n > 0) pos += (size_t)n < cap - pos ? (size_t)n : cap - pos - 1;
        }
    }
    sqlite3_finalize(st);
}

static void check_rows(sqlite3 *db, const char *sql, const char *expect, int line) {
    char buf[4096];
    query_str(db, sql, buf, sizeof(buf));
    if (strcmp(buf, expect) == 0) {
        g_pass++;
    } else {
        fprintf(stderr, "  [FAIL] line %d: query `%s`\n    got:    \"%s\"\n    expect: \"%s\"\n",
                line, sql, buf, expect);
        g_fail++;
    }
}
#define CHECK_ROWS(db, sql, expect) check_rows((db), (sql), (expect), __LINE__)

static void test_alter_drop_column(void) {
    printf("[1] ALTER TABLE DROP COLUMN (restrictions, CASCADE, rollback, cold reopen)\n");
    const char *path = "/tmp/test_alter_drop.db";
    unlink(path);
    unlink("/tmp/test_alter_drop.db-shm");

    sqlite3 *db = NULL;
    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "open db");

    CHECK_OK(db,
        "CREATE TABLE t (id INTEGER PRIMARY KEY, a TEXT, b INT UNIQUE, c REAL CHECK (c > 0), d TEXT DEFAULT 'x');"
        "INSERT INTO t VALUES (1, 'one', 10, 1.5, 'd1'), (2, 'two', 20, 2.5, 'd2');"
        "CREATE INDEX idx_a ON t(a);",
        "setup table t");

    /* Drop middle column with inline UNIQUE & drop column with inline CHECK */
    CHECK_OK(db, "ALTER TABLE t DROP COLUMN b;", "drop col b with inline UNIQUE");
    CHECK_ROWS(db, "SELECT * FROM t ORDER BY id", "1,one,1.5,d1;2,two,2.5,d2");
    CHECK_OK(db, "ALTER TABLE t DROP c;", "drop col c without COLUMN keyword");
    CHECK_ROWS(db, "SELECT * FROM t ORDER BY id", "1,one,d1;2,two,d2");
    /* Surviving explicit index idx_a still works after column index shift! */
    CHECK_ROWS(db, "SELECT id, d FROM t WHERE a = 'two'", "2,d2");

    /* DROP COLUMN IF EXISTS */
    CHECK_OK(db, "ALTER TABLE t DROP COLUMN IF EXISTS no_such;", "DROP COLUMN IF EXISTS no-op");
    CHECK_ERR(db, "ALTER TABLE t DROP COLUMN no_such;", SQLITE_ERROR, "no such column");

    /* Cannot drop PRIMARY KEY column */
    CHECK_ERR(db, "ALTER TABLE t DROP COLUMN id;", SQLITE_ERROR, "PRIMARY KEY");

    /* Cannot drop indexed column without CASCADE, succeeds with CASCADE */
    CHECK_ERR(db, "ALTER TABLE t DROP COLUMN a;", SQLITE_ERROR, "index");
    CHECK_OK(db, "ALTER TABLE t DROP COLUMN a CASCADE;", "DROP COLUMN a CASCADE drops idx_a");
    CHECK_ROWS(db, "SELECT * FROM t ORDER BY id", "1,d1;2,d2");
    CHECK_ROWS(db, "SELECT COUNT(*) FROM sqlite_schema WHERE type='index' AND name='idx_a'", "0");

    /* Cannot drop column referenced by table CHECK or generated column */
    CHECK_OK(db,
        "CREATE TABLE tc (id INTEGER PRIMARY KEY, x INT, y INT, g INT AS (x * 2) VIRTUAL, CHECK (x + y > 0));"
        "INSERT INTO tc(id, x, y) VALUES (1, 3, 4);",
        "create tc");
    CHECK_ERR(db, "ALTER TABLE tc DROP COLUMN x;", SQLITE_ERROR, "generated");
    CHECK_ERR(db, "ALTER TABLE tc DROP COLUMN y;", SQLITE_ERROR, "CHECK");

    /* Cannot drop column referenced by FK */
    CHECK_OK(db,
        "CREATE TABLE par (id INTEGER PRIMARY KEY, code TEXT UNIQUE);"
        "CREATE TABLE ch (id INTEGER PRIMARY KEY, pcode TEXT REFERENCES par(code));",
        "create par/ch");
    CHECK_ERR(db, "ALTER TABLE par DROP COLUMN code;", SQLITE_ERROR, "FOREIGN KEY");

    /* Cannot drop the only remaining column */
    CHECK_OK(db, "CREATE TABLE solo (only_col INT);", "create solo");
    CHECK_ERR(db, "ALTER TABLE solo DROP COLUMN only_col;", SQLITE_ERROR, "only column");

    /* Dropping first column works cleanly */
    CHECK_OK(db, "CREATE TABLE fdrop (a INT, b TEXT, c INT); INSERT INTO fdrop VALUES (1, 'hi', 9);", "create fdrop");
    CHECK_OK(db, "ALTER TABLE fdrop DROP COLUMN a;", "drop first col");
    CHECK_ROWS(db, "SELECT * FROM fdrop", "hi,9");

    /* Savepoint + ROLLBACK restores dropped column & data */
    CHECK_OK(db, "BEGIN; SAVEPOINT sp1; ALTER TABLE t DROP COLUMN d;", "tx drop d");
    CHECK_ROWS(db, "SELECT * FROM t ORDER BY id", "1;2");
    CHECK_OK(db, "ROLLBACK TO sp1; COMMIT;", "rollback savepoint");
    CHECK_ROWS(db, "SELECT * FROM t ORDER BY id", "1,d1;2,d2");

    /* Cold reopen from disk preserves dropped schema & rows */
    CHECK(sqlite3_close(db) == SQLITE_OK, "close db");
    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "reopen db");
    CHECK_ROWS(db, "SELECT * FROM t ORDER BY id", "1,d1;2,d2");
    CHECK_ROWS(db, "SELECT * FROM fdrop", "hi,9");
    CHECK(sqlite3_close(db) == SQLITE_OK, "close db 2");
    unlink(path);
    unlink("/tmp/test_alter_drop.db-shm");
}

static void test_alter_column_type_default_notnull(void) {
    printf("[2] ALTER COLUMN TYPE [USING], SET/DROP DEFAULT, SET/DROP NOT NULL\n");
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK, "open mem");

    CHECK_OK(db,
        "CREATE TABLE u (id INTEGER PRIMARY KEY, price TEXT, qty INT DEFAULT 1, note TEXT, "
        "total INT AS (qty * 10) VIRTUAL) STRICT;"
        "INSERT INTO u(id, price, qty, note) VALUES (1, '42', 3, 'ok'), (2, '100', 5, NULL);",
        "create u STRICT");

    /* SET NOT NULL fails when NULL exists, succeeds once fixed */
    CHECK_ERR(db, "ALTER TABLE u ALTER COLUMN note SET NOT NULL;", SQLITE_CONSTRAINT_NOTNULL, "NOT NULL");
    CHECK_OK(db, "UPDATE u SET note = 'fixed' WHERE note IS NULL;", "fill NULL");
    CHECK_OK(db, "ALTER TABLE u ALTER COLUMN note SET NOT NULL;", "SET NOT NULL succeeds");
    CHECK_ERR(db, "INSERT INTO u(id, price, qty, note) VALUES (3, '1', 1, NULL);",
              SQLITE_CONSTRAINT_NOTNULL, "NOT NULL");
    /* DROP NOT NULL allows NULL again */
    CHECK_OK(db, "ALTER TABLE u ALTER COLUMN note DROP NOT NULL;", "DROP NOT NULL");
    CHECK_OK(db, "INSERT INTO u(id, price, qty, note) VALUES (3, '7', 2, NULL);", "insert NULL after DROP NOT NULL");

    /* SET DEFAULT & DROP DEFAULT */
    CHECK_OK(db, "ALTER TABLE u ALTER COLUMN qty SET DEFAULT 99;", "SET DEFAULT 99");
    CHECK_OK(db, "ALTER TABLE u ALTER COLUMN note SET DEFAULT (lower('DEF'));", "SET DEFAULT expr");
    CHECK_OK(db, "INSERT INTO u(id, price) VALUES (4, '10');", "insert using new defaults");
    CHECK_ROWS(db, "SELECT id, qty, note, total FROM u WHERE id = 4", "4,99,def,990");
    CHECK_OK(db, "ALTER TABLE u ALTER COLUMN qty DROP DEFAULT;", "DROP DEFAULT");
    CHECK_OK(db, "INSERT INTO u(id, price) VALUES (5, '20');", "insert after DROP DEFAULT");
    CHECK_ROWS(db, "SELECT id, qty FROM u WHERE id = 5", "5,NULL");

    /* ALTER COLUMN TYPE (TEXT -> INT) on STRICT table */
    CHECK_OK(db, "CREATE INDEX idx_u_price ON u(price);", "index on price");
    CHECK_OK(db, "ALTER TABLE u ALTER COLUMN price SET DATA TYPE INT;", "TEXT -> INT on STRICT");
    CHECK_ROWS(db, "SELECT id, price, typeof(price) FROM u ORDER BY price",
               "3,7,integer;4,10,integer;5,20,integer;1,42,integer;2,100,integer");
    /* Index rebuilt with integer sort order! */
    CHECK_ROWS(db, "SELECT id FROM u WHERE price = 42", "1");

    /* Invalid conversion on STRICT rolls back atomically */
    CHECK_OK(db, "ALTER TABLE u ALTER COLUMN note TYPE TEXT;", "no-op TEXT->TEXT");
    CHECK_ERR(db, "ALTER TABLE u ALTER COLUMN note TYPE INT;", SQLITE_CONSTRAINT_DATATYPE, "INT");
    CHECK_ROWS(db, "SELECT note FROM u WHERE id = 1", "ok");

    /* ALTER COLUMN TYPE ... USING <expr> referencing multiple columns + recomputing generated cols */
    CHECK_OK(db, "ALTER TABLE u ALTER COLUMN qty TYPE INT USING COALESCE(qty, 0) + 1;", "USING expr");
    CHECK_ROWS(db, "SELECT id, qty, total FROM u WHERE id = 5", "5,1,10");
    CHECK_ROWS(db, "SELECT id, qty, total FROM u WHERE id = 1", "1,4,40");

    /* Overlapping INTEGER PRIMARY KEY shift via USING id + 1! */
    CHECK_OK(db, "ALTER TABLE u ALTER COLUMN id TYPE INTEGER USING id + 1;", "overlapping IPK shift");
    CHECK_ROWS(db, "SELECT id FROM u ORDER BY id", "2;3;4;5;6");

    /* UNIQUE violation after type conversion rolls back cleanly */
    CHECK_OK(db,
        "CREATE TABLE ux (id INTEGER PRIMARY KEY, v TEXT UNIQUE);"
        "INSERT INTO ux VALUES (1, '01'), (2, '1');",
        "create ux");
    CHECK_ERR(db, "ALTER TABLE ux ALTER COLUMN v TYPE INT;", SQLITE_CONSTRAINT_UNIQUE, "UNIQUE");
    CHECK_ROWS(db, "SELECT id, v FROM ux ORDER BY id", "1,01;2,1");

    CHECK(sqlite3_close(db) == SQLITE_OK, "close mem");
}

static void test_alter_constraints_and_strict(void) {
    printf("[3] ADD/DROP CONSTRAINT (CHECK, UNIQUE, FK, PK), DROP PRIMARY KEY, SET/DROP STRICT\n");
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK, "open mem");
    CHECK_OK(db, "PRAGMA foreign_keys = ON;", "enable FKs");

    CHECK_OK(db,
        "CREATE TABLE parents (pid INTEGER PRIMARY KEY);"
        "INSERT INTO parents VALUES (1), (2);"
        "CREATE TABLE items (id INTEGER, pid INT, code TEXT, val INT);"
        "INSERT INTO items VALUES (10, 1, 'A', 5), (20, 2, 'B', 10);",
        "create parents & items");

    /* ADD CONSTRAINT CHECK */
    CHECK_ERR(db, "ALTER TABLE items ADD CONSTRAINT chk_bad CHECK (val > 8);",
              SQLITE_CONSTRAINT_CHECK, "CHECK");
    CHECK_OK(db, "ALTER TABLE items ADD CONSTRAINT chk_pos CHECK (val > 0);", "ADD CHECK");
    CHECK_ERR(db, "INSERT INTO items VALUES (30, 1, 'C', -1);", SQLITE_CONSTRAINT_CHECK, "CHECK");

    /* ADD CONSTRAINT UNIQUE */
    CHECK_OK(db, "ALTER TABLE items ADD CONSTRAINT uq_code UNIQUE (code);", "ADD UNIQUE");
    CHECK_ERR(db, "INSERT INTO items VALUES (30, 1, 'A', 1);", SQLITE_CONSTRAINT_UNIQUE, "UNIQUE");

    /* ADD CONSTRAINT FOREIGN KEY */
    CHECK_OK(db, "ALTER TABLE items ADD CONSTRAINT fk_par FOREIGN KEY (pid) REFERENCES parents(pid);",
             "ADD FOREIGN KEY");
    CHECK_ERR(db, "INSERT INTO items VALUES (30, 99, 'C', 1);", SQLITE_CONSTRAINT_FOREIGNKEY, "FOREIGN KEY");

    /* ADD CONSTRAINT PRIMARY KEY (promotes id INTEGER -> INTEGER PRIMARY KEY!) */
    CHECK_OK(db, "ALTER TABLE items ADD CONSTRAINT pk_items PRIMARY KEY (id);", "ADD PRIMARY KEY");
    CHECK_ROWS(db, "SELECT rowid, id, code FROM items ORDER BY id", "10,10,A;20,20,B");
    CHECK_ERR(db, "INSERT INTO items VALUES (10, 1, 'Z', 1);", SQLITE_CONSTRAINT_PRIMARYKEY, "UNIQUE");

    /* DROP CONSTRAINT named CHECK, UNIQUE, FK */
    CHECK_OK(db, "ALTER TABLE items DROP CONSTRAINT chk_pos;", "DROP CHECK");
    CHECK_OK(db, "INSERT INTO items VALUES (30, 1, 'C', -5);", "negative val now allowed");
    CHECK_OK(db, "ALTER TABLE items DROP CONSTRAINT uq_code;", "DROP UNIQUE");
    CHECK_OK(db, "INSERT INTO items VALUES (40, 1, 'A', 1);", "duplicate code now allowed");
    CHECK_OK(db, "ALTER TABLE items DROP CONSTRAINT fk_par;", "DROP FK");
    CHECK_OK(db, "INSERT INTO items VALUES (50, 999, 'D', 1);", "orphan pid now allowed");
    CHECK_OK(db, "ALTER TABLE items DROP CONSTRAINT IF EXISTS nope;", "DROP CONSTRAINT IF EXISTS");
    CHECK_ERR(db, "ALTER TABLE items DROP CONSTRAINT nope;", SQLITE_ERROR, "no such constraint");

    /* DROP PRIMARY KEY materializes IPK into records */
    CHECK_OK(db, "ALTER TABLE items DROP PRIMARY KEY;", "DROP PRIMARY KEY");
    CHECK_ROWS(db, "SELECT id, code FROM items WHERE id = 10", "10,A");
    CHECK_OK(db, "INSERT INTO items VALUES (10, 1, 'DUP_ID', 2);", "duplicate id allowed after DROP PK");

    /* Column-level named constraint drop */
    CHECK_OK(db,
        "CREATE TABLE colc (id INTEGER PRIMARY KEY, x INT CONSTRAINT nn_x NOT NULL CONSTRAINT uq_x UNIQUE);"
        "INSERT INTO colc VALUES (1, 100);",
        "create colc");
    CHECK_ERR(db, "INSERT INTO colc VALUES (2, NULL);", SQLITE_CONSTRAINT_NOTNULL, "NOT NULL");
    CHECK_OK(db, "ALTER TABLE colc DROP CONSTRAINT nn_x;", "DROP col-level NOT NULL");
    CHECK_OK(db, "INSERT INTO colc VALUES (2, NULL);", "NULL allowed after DROP nn_x");
    CHECK_ERR(db, "INSERT INTO colc VALUES (3, 100);", SQLITE_CONSTRAINT_UNIQUE, "UNIQUE");
    CHECK_OK(db, "ALTER TABLE colc DROP CONSTRAINT uq_x;", "DROP col-level UNIQUE");
    CHECK_OK(db, "INSERT INTO colc VALUES (3, 100);", "dup allowed after DROP uq_x");

    /* SET STRICT / DROP STRICT */
    CHECK_OK(db,
        "CREATE TABLE flex (id INTEGER PRIMARY KEY, n INT);"
        "INSERT INTO flex VALUES (1, 'not_an_int');",
        "create flex");
    CHECK_ERR(db, "ALTER TABLE flex SET STRICT;", SQLITE_CONSTRAINT_DATATYPE, "INT");
    CHECK_OK(db, "UPDATE flex SET n = 7 WHERE id = 1;", "fix row type");
    CHECK_OK(db, "ALTER TABLE flex SET STRICT;", "SET STRICT succeeds");
    CHECK_ERR(db, "INSERT INTO flex VALUES (2, 'bad');", SQLITE_CONSTRAINT_DATATYPE, "INT");
    CHECK_OK(db, "ALTER TABLE flex DROP STRICT;", "DROP STRICT");
    CHECK_OK(db, "INSERT INTO flex VALUES (2, 'bad');", "non-strict insert succeeds again");

    CHECK(sqlite3_close(db) == SQLITE_OK, "close mem");
}

static void test_alter_mvcc_and_replication(void) {
    printf("[4] MVCC snapshot isolation & logical replication of extended ALTER TABLE\n");
    const char *path = "/tmp/test_alter_mvcc.db";
    unlink(path);
    unlink("/tmp/test_alter_mvcc.db-shm");

    sqlite3 *c1 = NULL, *c2 = NULL;
    CHECK(sqlite3_open(path, &c1) == SQLITE_OK, "open c1");
    CHECK(sqlite3_open(path, &c2) == SQLITE_OK, "open c2");
    CHECK_OK(c1, "CREATE TABLE m (id INTEGER PRIMARY KEY, a INT, b TEXT); INSERT INTO m VALUES (1, 10, 'hi');",
             "init m");

    /* c2 pins an old read-only snapshot before ALTER TABLE */
    CHECK_OK(c2, "BEGIN READONLY;", "c2 begin readonly");
    CHECK_ROWS(c2, "SELECT id, a, b FROM m", "1,10,hi");

    /* c1 drops b and alters a to TEXT */
    CHECK_OK(c1,
        "ALTER TABLE m DROP COLUMN b;"
        "ALTER TABLE m ALTER COLUMN a TYPE TEXT USING 'v' || a;",
        "c1 alter m");

    /* c2 STILL sees the old snapshot cleanly! */
    CHECK_ROWS(c2, "SELECT id, a, b FROM m", "1,10,hi");
    CHECK_OK(c2, "COMMIT;", "c2 commit readonly");

    /* After c2 starts a fresh query, c2 sees the new schema & data! */
    CHECK_ROWS(c2, "SELECT * FROM m", "1,v10");

    /* Read-write transaction concurrent with ALTER TABLE detects SSI conflict on COMMIT */
    CHECK_OK(c2, "BEGIN;", "c2 begin rw");
    CHECK_ROWS(c2, "SELECT id, a FROM m", "1,v10");
    CHECK_OK(c1, "ALTER TABLE m ALTER COLUMN a SET NOT NULL;", "c1 set not null");
    CHECK_ERR(c2, "COMMIT;", SQLITE_BUSY_SNAPSHOT, "snapshot");
    CHECK_OK(c2, "ROLLBACK;", "c2 rollback after conflict");
    CHECK_ERR(c2, "INSERT INTO m VALUES (2, NULL);", SQLITE_CONSTRAINT_NOTNULL, "NOT NULL");

    CHECK(sqlite3_close(c1) == SQLITE_OK, "close c1");
    CHECK(sqlite3_close(c2) == SQLITE_OK, "close c2");
    unlink(path);
    unlink("/tmp/test_alter_mvcc.db-shm");

    /* Logical replication end-to-end */
    db_engine *src = NULL, *dst = NULL;
    CHECK(db_engine_open(":memory:", 0, &src) == DB_OK, "open repl src");
    CHECK(db_engine_open(":memory:", 0, &dst) == DB_OK, "open repl dst");
    CHECK(db_repl_slot_create(src, "s1", NULL, NULL) == DB_OK, "create slot");
    db_worker *w1 = db_worker_create(0), *w2 = db_worker_create(0);
    db_conn *sc = NULL, *dc = NULL;
    CHECK(db_conn_open(src, w1, &sc) == DB_OK, "open sc");
    CHECK(db_conn_open(dst, w2, &dc) == DB_OK, "open dc");

    CHECK(db_exec(sc,
        "CREATE TABLE rt (id INTEGER PRIMARY KEY, x INT, y TEXT);"
        "INSERT INTO rt VALUES (1, 10, 'dropme'), (2, 20, 'bye');"
        "ALTER TABLE rt DROP COLUMN y;"
        "ALTER TABLE rt ALTER COLUMN x TYPE TEXT USING 'k' || x;"
        "ALTER TABLE rt ALTER COLUMN x SET NOT NULL;"
        "ALTER TABLE rt ADD CONSTRAINT chk_id CHECK (id > 0);"
        "INSERT INTO rt VALUES (3, 'k30');", NULL) == DB_OK, "src exec alters");

    db_repl_batch *batch = NULL;
    CHECK(db_repl_read(src, 0, NULL, &batch) == DB_OK && batch != NULL, "repl read");
    uint64_t blen = 0;
    const uint8_t *bdata = db_repl_batch_data(batch, &blen);
    uint64_t applied = 0;
    CHECK(db_repl_apply(dst, bdata, blen, NULL, &applied) == DB_OK,
          "repl apply");
    db_repl_batch_free(batch);

    CHECK_ROWS(db_conn_sqlite3(dc), "SELECT id, x FROM rt ORDER BY id", "1,k10;2,k20;3,k30");
    CHECK_ERR(db_conn_sqlite3(dc), "INSERT INTO rt VALUES (4, NULL);", SQLITE_CONSTRAINT_NOTNULL, "NOT NULL");
    CHECK_ERR(db_conn_sqlite3(dc), "INSERT INTO rt VALUES (-1, 'bad');", SQLITE_CONSTRAINT_CHECK, "CHECK");

    db_conn_close(sc);
    db_conn_close(dc);
    db_worker_destroy(w1);
    db_worker_destroy(w2);
    db_engine_close(src);
    db_engine_close(dst);
}

typedef struct {
    int saw_bool_true;
    int saw_bool_false;
    int saw_uuid;
    int saw_json;
    int saw_jsonb;
    int saw_enum;
    int saw_array;
    uint8_t uuid_bytes[16];
} RichReplDecodeCtx;

static int on_rich_repl_row(void *ud, const db_repl_row_event *ev) {
    RichReplDecodeCtx *ctx = (RichReplDecodeCtx *)ud;
    if (!ev || !ev->cols) return DB_OK;
    for (uint32_t i = 0; i < ev->ncols; i++) {
        const db_repl_val *v = &ev->cols[i];
        if (v->type == SQLITE_INTEGER && v->subtype == DB_SUBTYPE_BOOL) {
            if (v->i != 0) ctx->saw_bool_true++;
            else ctx->saw_bool_false++;
        } else if (v->type == SQLITE_BLOB && v->subtype == DB_SUBTYPE_UUID && v->len == 16 && v->data) {
            ctx->saw_uuid++;
            memcpy(ctx->uuid_bytes, v->data, 16);
        } else if (v->type == SQLITE_TEXT && v->subtype == DB_SUBTYPE_JSON) {
            ctx->saw_json++;
        } else if (v->type == SQLITE_BLOB && v->subtype == DB_SUBTYPE_JSONB) {
            ctx->saw_jsonb++;
        } else if (v->type == SQLITE_TEXT && v->subtype == DB_SUBTYPE_ENUM) {
            ctx->saw_enum++;
        } else if (v->type == SQLITE_BLOB && v->subtype == DB_SUBTYPE_ARRAY) {
            ctx->saw_array++;
        }
    }
    return DB_OK;
}

static void test_boolean_type(void) {
    printf("[5] First-class BOOLEAN type (storage, validation, JSON, indexes, C API, reopen)\n");
    const char *path = "/tmp/test_rich_bool.db";
    unlink(path);
    unlink("/tmp/test_rich_bool.db-shm");

    sqlite3 *db = NULL;
    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "open bool db");

    /* Literals, NOT, typeof, CAST, bool(), JSON integration */
    CHECK_ROWS(db, "SELECT true, false, NOT true, NOT false", "true,false,false,true");
    CHECK_ROWS(db, "SELECT typeof(true), typeof(false), typeof(NOT true), typeof(NOT 1)",
               "boolean,boolean,boolean,integer");
    CHECK_ROWS(db, "SELECT CAST('yes' AS BOOLEAN), CAST('off' AS BOOL), bool(1), bool(0), bool(NULL)",
               "true,false,true,false,NULL");
    CHECK_ERR(db, "SELECT CAST('maybe' AS BOOLEAN)", SQLITE_ERROR, "invalid input syntax");
    CHECK_ROWS(db, "SELECT json_object('a', true, 'b', false, 'n', 1)",
               "{\"a\":true,\"b\":false,\"n\":1}");
    CHECK_ROWS(db, "SELECT json_array(true, false, 1, 0, NULL)",
               "[true,false,1,0,null]");

    /* Verify C API sqlite3_column_type / subtype / int / text on boolean literal */
    sqlite3_stmt *st = NULL;
    CHECK(sqlite3_prepare_v2(db, "SELECT true, false", -1, &st, NULL) == SQLITE_OK, "prep bool lit");
    CHECK(sqlite3_step(st) == SQLITE_ROW, "step bool lit");
    CHECK(sqlite3_column_type(st, 0) == SQLITE_INTEGER, "bool col type is INTEGER");
    CHECK(sqlite3_column_subtype(st, 0) == DB_SUBTYPE_BOOL, "bool col 0 subtype is 'B'");
    CHECK(sqlite3_column_subtype(st, 1) == DB_SUBTYPE_BOOL, "bool col 1 subtype is 'B'");
    CHECK(sqlite3_column_int(st, 0) == 1 && sqlite3_column_int(st, 1) == 0, "bool int 1/0");
    CHECK(strcmp((const char *)sqlite3_column_text(st, 0), "true") == 0, "bool text true");
    CHECK(strcmp((const char *)sqlite3_column_text(st, 1), "false") == 0, "bool text false");
    sqlite3_finalize(st);

    /* Table with BOOLEAN + BOOL columns, defaults, generated column, index */
    CHECK_OK(db,
        "CREATE TABLE flags ("
        "  id INTEGER PRIMARY KEY,"
        "  active BOOLEAN NOT NULL DEFAULT true,"
        "  archived BOOL DEFAULT false,"
        "  tag TEXT GENERATED ALWAYS AS (typeof(active)) STORED"
        ");"
        "CREATE INDEX idx_flags_active ON flags(active);",
        "create flags table");

    CHECK_OK(db, "INSERT INTO flags(id) VALUES (1);", "insert defaults");
    CHECK_OK(db, "INSERT INTO flags(id, active, archived) VALUES (2, false, 'yes'), (3, 'on', 0), (4, 1, 'off'), (5, 'f', NULL);",
             "insert coerced booleans");

    /* Invalid boolean inputs rejected even on non-STRICT table */
    CHECK_ERR(db, "INSERT INTO flags(id, active) VALUES (10, 2);", SQLITE_CONSTRAINT_DATATYPE, "BOOLEAN");
    CHECK_ERR(db, "INSERT INTO flags(id, active) VALUES (11, -1);", SQLITE_CONSTRAINT_DATATYPE, "BOOLEAN");
    CHECK_ERR(db, "INSERT INTO flags(id, active) VALUES (12, 'maybe');", SQLITE_CONSTRAINT_DATATYPE, "BOOLEAN");
    CHECK_ERR(db, "INSERT INTO flags(id, active) VALUES (13, '1.0');", SQLITE_CONSTRAINT_DATATYPE, "BOOLEAN");
    CHECK_ERR(db, "INSERT INTO flags(id, active) VALUES (14, 3.14);", SQLITE_CONSTRAINT_DATATYPE, "BOOLEAN");
    CHECK_ERR(db, "INSERT INTO flags(id, active) VALUES (15, x'01');", SQLITE_CONSTRAINT_DATATYPE, "BOOLEAN");

    CHECK_ROWS(db, "SELECT id, active, archived, tag FROM flags ORDER BY id",
               "1,true,false,boolean;2,false,true,boolean;3,true,false,boolean;4,true,false,boolean;5,false,NULL,boolean");
    CHECK_ROWS(db, "SELECT id FROM flags WHERE active = true ORDER BY id", "1;3;4");
    CHECK_ROWS(db, "SELECT id FROM flags WHERE active = 'false' ORDER BY id", "2;5");
    CHECK_ROWS(db, "SELECT id FROM flags WHERE NOT active ORDER BY id", "2;5");
    CHECK_ROWS(db, "SELECT id, json_object('active', active, 'archived', archived) FROM flags WHERE id IN (1, 2) ORDER BY id",
               "1,{\"active\":true,\"archived\":false};2,{\"active\":false,\"archived\":true}");

    /* STRICT table with BOOLEAN */
    CHECK_OK(db, "CREATE TABLE sflags (id INT PRIMARY KEY, ok BOOLEAN) STRICT;", "create strict bool");
    CHECK_OK(db, "INSERT INTO sflags VALUES (1, true), (2, 'no'), (3, NULL);", "insert strict bool");
    CHECK_ERR(db, "INSERT INTO sflags VALUES (4, 'nope');", SQLITE_CONSTRAINT_DATATYPE, "BOOLEAN");
    CHECK_ROWS(db, "SELECT id, ok, typeof(ok) FROM sflags ORDER BY id", "1,true,boolean;2,false,boolean;3,NULL,null");

    /* UPDATE & ALTER COLUMN TYPE to/from BOOLEAN */
    CHECK_OK(db, "UPDATE flags SET active = 'no' WHERE id = 1;", "update bool");
    CHECK_ERR(db, "UPDATE flags SET active = 'invalid' WHERE id = 1;", SQLITE_CONSTRAINT_DATATYPE, "BOOLEAN");
    CHECK_ROWS(db, "SELECT active FROM flags WHERE id = 1", "false");

    CHECK_OK(db, "CREATE TABLE cvt (id INTEGER PRIMARY KEY, v TEXT);"
                 "INSERT INTO cvt VALUES (1, 'true'), (2, 'off'), (3, NULL);", "create cvt");
    CHECK_OK(db, "ALTER TABLE cvt ALTER COLUMN v TYPE BOOLEAN;", "alter TEXT -> BOOLEAN");
    CHECK_ROWS(db, "SELECT id, v, typeof(v) FROM cvt ORDER BY id", "1,true,boolean;2,false,boolean;3,NULL,null");
    CHECK_OK(db, "ALTER TABLE cvt ALTER COLUMN v TYPE TEXT;", "alter BOOLEAN -> TEXT");
    CHECK_ROWS(db, "SELECT id, v, typeof(v) FROM cvt ORDER BY id", "1,true,text;2,false,text;3,NULL,null");

    /* sqlite3_bind_bool */
    CHECK(sqlite3_prepare_v2(db, "INSERT INTO flags(id, active, archived) VALUES (6, ?1, ?2)", -1, &st, NULL) == SQLITE_OK, "prep bind bool");
    CHECK(sqlite3_bind_bool(st, 1, 1) == SQLITE_OK && sqlite3_bind_bool(st, 2, 0) == SQLITE_OK, "bind bool");
    CHECK(sqlite3_step(st) == SQLITE_DONE, "step bind bool");
    sqlite3_finalize(st);
    CHECK_ROWS(db, "SELECT active, archived, typeof(active) FROM flags WHERE id = 6", "true,false,boolean");

    /* Cold reopen persistence check */
    CHECK(sqlite3_close(db) == SQLITE_OK, "close bool db");
    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "reopen bool db");
    CHECK_ROWS(db, "SELECT id, active, typeof(active) FROM flags WHERE id IN (1, 3, 6) ORDER BY id",
               "1,false,boolean;3,true,boolean;6,true,boolean");
    CHECK(sqlite3_prepare_v2(db, "SELECT active FROM flags WHERE id = 6", -1, &st, NULL) == SQLITE_OK, "prep reopened bool");
    CHECK(sqlite3_step(st) == SQLITE_ROW, "step reopened bool");
    CHECK(sqlite3_column_subtype(st, 0) == DB_SUBTYPE_BOOL, "reopened bool keeps subtype 'B'");
    sqlite3_finalize(st);
    CHECK(sqlite3_close(db) == SQLITE_OK, "close reopened bool db");
    unlink(path);
    unlink("/tmp/test_rich_bool.db-shm");
}

static void test_uuid_type(void) {
    printf("[6] First-class UUID type (v4/v7, validation, indexes, joins, C API, CDC, reopen)\n");
    const char *path = "/tmp/test_rich_uuid.db";
    unlink(path);
    unlink("/tmp/test_rich_uuid.db-shm");

    sqlite3 *db = NULL;
    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "open uuid db");

    /* Parsing canonical, bare, braced, URN, uppercase, and error cases */
    CHECK_ROWS(db,
        "SELECT uuid('550E8400-E29B-41D4-A716-446655440000'),"
        "       uuid('550e8400e29b41d4a716446655440000'),"
        "       uuid('{550e8400-e29b-41d4-a716-446655440000}'),"
        "       uuid('urn:uuid:550e8400-e29b-41d4-a716-446655440000')",
        "550e8400-e29b-41d4-a716-446655440000,"
        "550e8400-e29b-41d4-a716-446655440000,"
        "550e8400-e29b-41d4-a716-446655440000,"
        "550e8400-e29b-41d4-a716-446655440000");
    CHECK_ROWS(db,
        "SELECT typeof(uuidv4()), typeof(gen_random_uuid()), typeof(uuidv7()),"
        "       uuid_version(uuidv4()), uuid_version(uuidv7()),"
        "       uuid_timestamp_ms(uuidv4()) IS NULL, uuid_timestamp_ms(uuidv7()) > 1700000000000",
        "uuid,uuid,uuid,4,7,1,1");
    CHECK_ROWS(db,
        "SELECT json_object('id', uuid('550E8400-E29B-41D4-A716-446655440000'))",
        "{\"id\":\"550e8400-e29b-41d4-a716-446655440000\"}");
    CHECK_ROWS(db,
        "SELECT length(uuid_blob(uuid('550e8400-e29b-41d4-a716-446655440000'))),"
        "       typeof(uuid_blob(uuidv4())), typeof(uuid_str(uuidv4()))",
        "16,blob,text");
    CHECK_ERR(db, "SELECT uuid('not-a-uuid')", SQLITE_ERROR, "invalid UUID");
    CHECK_ERR(db, "SELECT CAST('zzz' AS UUID)", SQLITE_ERROR, "invalid input syntax");

    /* Verify C API raw 16B blob vs formatted 36B text + subtype */
    sqlite3_stmt *st = NULL;
    CHECK(sqlite3_prepare_v2(db, "SELECT uuid('550e8400-e29b-41d4-a716-446655440000')", -1, &st, NULL) == SQLITE_OK, "prep uuid");
    CHECK(sqlite3_step(st) == SQLITE_ROW, "step uuid");
    CHECK(sqlite3_column_type(st, 0) == SQLITE_BLOB, "uuid col type is BLOB");
    CHECK(sqlite3_column_subtype(st, 0) == DB_SUBTYPE_UUID, "uuid col subtype is 'U'");
    CHECK(sqlite3_column_bytes(st, 0) == 16, "uuid raw bytes == 16 before text");
    const uint8_t *raw = (const uint8_t *)sqlite3_column_blob(st, 0);
    CHECK(raw != NULL && raw[0] == 0x55 && raw[1] == 0x0e && raw[15] == 0x00, "uuid raw bytes match");
    const char *utxt = (const char *)sqlite3_column_text(st, 0);
    CHECK(utxt != NULL && strcmp(utxt, "550e8400-e29b-41d4-a716-446655440000") == 0, "uuid formatted text");
    CHECK(sqlite3_column_bytes(st, 0) == 36, "uuid bytes == 36 after text");
    sqlite3_finalize(st);

    /* UUIDv7 strict monotonic chronological order across 64 rapid generations */
    CHECK_OK(db, "CREATE TABLE seq7 (seq INTEGER PRIMARY KEY, id UUID NOT NULL DEFAULT (uuidv7()));", "create seq7");
    for (int i = 1; i <= 64; i++) {
        char q[64];
        snprintf(q, sizeof(q), "INSERT INTO seq7(seq) VALUES (%d);", i);
        CHECK_OK(db, q, "insert seq7");
    }
    CHECK_ROWS(db,
        "SELECT count(*) FROM seq7 a JOIN seq7 b ON b.seq = a.seq + 1 WHERE a.id >= b.id",
        "0");

    /* UUID PRIMARY KEY, secondary index, STRICT table, joins, text/binary lookup, ALTER COLUMN */
    CHECK_OK(db,
        "CREATE TABLE orgs (id UUID PRIMARY KEY, name TEXT NOT NULL) STRICT;"
        "CREATE TABLE users ("
        "  id UUID PRIMARY KEY DEFAULT (uuidv7()),"
        "  org_id UUID NOT NULL REFERENCES orgs(id),"
        "  name TEXT NOT NULL"
        ") STRICT;"
        "CREATE INDEX idx_users_org ON users(org_id);",
        "create orgs/users UUID tables");

    const char *org1 = "11111111-2222-4333-8444-555555555555";
    const char *org2 = "22222222-3333-4444-8555-666666666666";
    const char *usr1 = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
    CHECK_OK(db,
        "INSERT INTO orgs VALUES ('11111111-2222-4333-8444-555555555555', 'Acme'),"
        "                        ('22222222-3333-4444-8555-666666666666', 'Globex');",
        "insert orgs");
    CHECK_OK(db,
        "INSERT INTO users(id, org_id, name) VALUES"
        "  ('aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee', '11111111-2222-4333-8444-555555555555', 'Alice');",
        "insert alice");
    CHECK_OK(db,
        "INSERT INTO users(org_id, name) VALUES ('22222222-3333-4444-8555-666666666666', 'Bob');",
        "insert bob with default uuidv7");

    /* Validation rejections */
    CHECK_ERR(db, "INSERT INTO orgs VALUES ('bad-uuid', 'X');", SQLITE_CONSTRAINT_DATATYPE, "UUID");
    CHECK_ERR(db, "INSERT INTO orgs VALUES (12345, 'X');", SQLITE_CONSTRAINT_DATATYPE, "UUID");
    CHECK_ERR(db, "INSERT INTO orgs VALUES (x'010203', 'X');", SQLITE_CONSTRAINT_DATATYPE, "UUID");

    /* Index lookups with text literal AND with bound UUID AND JOIN on UUID index */
    CHECK_ROWS(db, "SELECT name FROM orgs WHERE id = '11111111-2222-4333-8444-555555555555'", "Acme");
    CHECK_ROWS(db, "SELECT name FROM users WHERE org_id = '11111111-2222-4333-8444-555555555555'", "Alice");
    CHECK_ROWS(db, "SELECT u.name, o.name FROM users u JOIN orgs o ON u.org_id = o.id ORDER BY u.name",
               "Alice,Acme;Bob,Globex");
    (void)org1; (void)org2;

    /* sqlite3_bind_uuid lookup */
    uint8_t usr1_raw[16] = {0xaa,0xaa,0xaa,0xaa, 0xbb,0xbb, 0x4c,0xcc, 0x8d,0xdd, 0xee,0xee,0xee,0xee,0xee,0xee};
    CHECK(sqlite3_prepare_v2(db, "SELECT name, id FROM users WHERE id = ?1", -1, &st, NULL) == SQLITE_OK, "prep bind uuid");
    CHECK(sqlite3_bind_uuid(st, 1, usr1_raw) == SQLITE_OK, "bind uuid");
    CHECK(sqlite3_step(st) == SQLITE_ROW, "step bind uuid");
    CHECK(strcmp((const char *)sqlite3_column_text(st, 0), "Alice") == 0, "bind uuid found Alice");
    CHECK(strcmp((const char *)sqlite3_column_text(st, 1), usr1) == 0, "bind uuid returned canonical text");
    sqlite3_finalize(st);

    /* ALTER COLUMN TYPE UUID <-> TEXT */
    CHECK_OK(db, "CREATE TABLE ucvt (k INTEGER PRIMARY KEY, u TEXT);"
                 "INSERT INTO ucvt VALUES (1, '550e8400-e29b-41d4-a716-446655440000');", "create ucvt");
    CHECK_OK(db, "ALTER TABLE ucvt ALTER COLUMN u TYPE UUID;", "alter TEXT -> UUID");
    CHECK_ROWS(db, "SELECT typeof(u), u FROM ucvt", "uuid,550e8400-e29b-41d4-a716-446655440000");
    CHECK_OK(db, "ALTER TABLE ucvt ALTER COLUMN u TYPE TEXT;", "alter UUID -> TEXT");
    CHECK_ROWS(db, "SELECT typeof(u), u FROM ucvt", "text,550e8400-e29b-41d4-a716-446655440000");

    /* Cold reopen persistence */
    CHECK(sqlite3_close(db) == SQLITE_OK, "close uuid db");
    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "reopen uuid db");
    CHECK_ROWS(db, "SELECT typeof(id), name FROM users WHERE id = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee'",
               "uuid,Alice");
    CHECK(sqlite3_close(db) == SQLITE_OK, "close reopened uuid db");
    unlink(path);
    unlink("/tmp/test_rich_uuid.db-shm");

    /* Concurrency-first db_* C API + CDC replication with BOOLEAN and UUID */
    db_engine *src = NULL, *dst = NULL;
    CHECK(db_engine_open(":memory:", 0, &src) == DB_OK, "open rich repl src");
    CHECK(db_engine_open(":memory:", 0, &dst) == DB_OK, "open rich repl dst");
    CHECK(db_repl_slot_create(src, "rs1", NULL, NULL) == DB_OK, "create rich repl slot");
    db_worker *w1 = db_worker_create(0), *w2 = db_worker_create(0);
    db_conn *sc = NULL, *dc = NULL;
    CHECK(db_conn_open(src, w1, &sc) == DB_OK, "open rich sc");
    CHECK(db_conn_open(dst, w2, &dc) == DB_OK, "open rich dc");

    CHECK(db_exec(sc,
        "CREATE TABLE events (id UUID PRIMARY KEY, ok BOOLEAN NOT NULL, tag TEXT);"
        "CREATE INDEX idx_ev_ok ON events(ok);", NULL) == DB_OK, "create events");
    db_stmt *ds = NULL;
    CHECK(db_prepare(sc, "INSERT INTO events VALUES (?1, ?2, ?3)", -1, &ds, NULL) == DB_OK, "prep db_bind");
    CHECK(db_bind_uuid(ds, 1, usr1_raw) == DB_OK, "db_bind_uuid");
    CHECK(db_bind_bool(ds, 2, 1) == DB_OK, "db_bind_bool true");
    CHECK(db_bind_text(ds, 3, "evt1", -1) == DB_OK, "db_bind_text");
    CHECK(db_step_blocking(ds) == DB_DONE, "step db_bind");
    db_finalize(ds);
    CHECK(db_exec(sc, "INSERT INTO events VALUES ('11111111-2222-4333-8444-555555555555', false, 'evt2');", NULL) == DB_OK,
          "insert evt2");

    /* Verify db_column_subtype / db_column_bool / db_column_uuid */
    CHECK(db_prepare(sc, "SELECT id, ok FROM events WHERE tag = 'evt1'", -1, &ds, NULL) == DB_OK, "prep db_col");
    CHECK(db_step_blocking(ds) == DB_ROW, "step db_col");
    uint8_t got16[16];
    CHECK(db_column_subtype(ds, 0) == DB_SUBTYPE_UUID, "db_column_subtype uuid");
    CHECK(db_column_subtype(ds, 1) == DB_SUBTYPE_BOOL, "db_column_subtype bool");
    CHECK(db_column_uuid(ds, 0, got16) == 1 && memcmp(got16, usr1_raw, 16) == 0, "db_column_uuid matches");
    CHECK(db_column_bool(ds, 1) == 1, "db_column_bool == 1");
    db_finalize(ds);

    /* CDC read, decode (checking subtypes!), and apply to subscriber */
    db_repl_batch *batch = NULL;
    CHECK(db_repl_read(src, 0, NULL, &batch) == DB_OK && batch != NULL, "rich repl read");
    uint64_t blen = 0;
    const uint8_t *bdata = db_repl_batch_data(batch, &blen);
    RichReplDecodeCtx dctx;
    memset(&dctx, 0, sizeof(dctx));
    db_repl_callbacks cbs;
    memset(&cbs, 0, sizeof(cbs));
    cbs.on_row = on_rich_repl_row;
    CHECK(db_repl_decode(bdata, blen, &cbs, &dctx) == DB_OK, "rich repl decode");
    CHECK(dctx.saw_bool_true == 1 && dctx.saw_bool_false == 1 && dctx.saw_uuid == 2,
          "CDC decoded BOOL true/false and 2 UUIDs with exact subtypes");

    uint64_t applied = 0;
    CHECK(db_repl_apply(dst, bdata, blen, NULL, &applied) == DB_OK, "rich repl apply");
    db_repl_batch_free(batch);

    CHECK_ROWS(db_conn_sqlite3(dc),
        "SELECT id, ok, typeof(id), typeof(ok) FROM events ORDER BY tag",
        "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee,true,uuid,boolean;"
        "11111111-2222-4333-8444-555555555555,false,uuid,boolean");
    CHECK_ROWS(db_conn_sqlite3(dc),
        "SELECT tag FROM events WHERE id = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee'",
        "evt1");
    CHECK_ROWS(db_conn_sqlite3(dc),
        "SELECT tag FROM events WHERE ok = false",
        "evt2");

    db_conn_close(sc);
    db_conn_close(dc);
    db_worker_destroy(w1);
    db_worker_destroy(w2);
    db_engine_close(src);
    db_engine_close(dst);
}

static void test_json_and_jsonb_type(void) {
    printf("[7] First-class JSON & JSONB types (validation, binary JSONB, @>, zero double-escape, CDC, reopen)\n");
    const char *path = "/tmp/test_rich_json.db";
    unlink(path);
    unlink("/tmp/test_rich_json.db-shm");

    sqlite3 *db = NULL;
    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "open json db");

    /* Table with JSON and JSONB columns (STRICT + non-STRICT) */
    CHECK_OK(db,
        "CREATE TABLE docs ("
        "  id INTEGER PRIMARY KEY,"
        "  j JSON,"
        "  jb JSONB NOT NULL"
        ");"
        "CREATE TABLE sdocs (id INT PRIMARY KEY, j JSON, jb JSONB) STRICT;",
        "create json/jsonb tables");

    CHECK_OK(db,
        "INSERT INTO docs VALUES"
        "  (1, '{\"a\": 1, \"ok\": true}', '{\"a\": 1, \"nested\": {\"x\": true}, \"tags\": [\"sql\", \"mvcc\"]}'),"
        "  (2, jsonb('[1,2,3]'), json_object('flag', true, 'id', uuid('550e8400-e29b-41d4-a716-446655440000')));",
        "insert valid json/jsonb");
    CHECK_OK(db, "INSERT INTO sdocs VALUES (1, '{\"k\":\"v\"}', '{\"n\":42}');", "insert strict json/jsonb");

    /* Invalid JSON/JSONB rejected on write */
    CHECK_ERR(db, "INSERT INTO docs VALUES (10, '{bad', '{}');", SQLITE_CONSTRAINT_DATATYPE, "JSON");
    CHECK_ERR(db, "INSERT INTO docs VALUES (11, 'not-json', '{}');", SQLITE_CONSTRAINT_DATATYPE, "JSON");
    CHECK_ERR(db, "INSERT INTO docs VALUES (12, 123, '{}');", SQLITE_CONSTRAINT_DATATYPE, "JSON");
    CHECK_ERR(db, "INSERT INTO docs VALUES (13, '{}', '{bad');", SQLITE_CONSTRAINT_DATATYPE, "JSONB");
    CHECK_ERR(db, "INSERT INTO docs VALUES (14, '{}', x'deadbeef');", SQLITE_CONSTRAINT_DATATYPE, "JSONB");
    CHECK_ERR(db, "INSERT INTO sdocs VALUES (2, 'bad', '{}');", SQLITE_CONSTRAINT_DATATYPE, "JSON");
    CHECK_ERR(db, "INSERT INTO sdocs VALUES (3, '{}', 'bad');", SQLITE_CONSTRAINT_DATATYPE, "JSONB");

    /* typeof, zero double-escaping in json_object / json_array / jsonb_object */
    CHECK_ROWS(db, "SELECT typeof(j), typeof(jb) FROM docs WHERE id = 1", "json,jsonb");
    CHECK_ROWS(db, "SELECT j FROM docs WHERE id = 2", "[1,2,3]");
    CHECK_ROWS(db, "SELECT jb FROM docs WHERE id = 2",
               "{\"flag\":true,\"id\":\"550e8400-e29b-41d4-a716-446655440000\"}");
    CHECK_ROWS(db, "SELECT json_object('j', j, 'jb', jb) FROM docs WHERE id = 2",
               "{\"j\":[1,2,3],\"jb\":{\"flag\":true,\"id\":\"550e8400-e29b-41d4-a716-446655440000\"}}");

    /* C API: JSONB is stored as binary BLOB with subtype 'b', formatted to canonical text */
    sqlite3_stmt *st = NULL;
    CHECK(sqlite3_prepare_v2(db, "SELECT j, jb FROM docs WHERE id = 1", -1, &st, NULL) == SQLITE_OK, "prep json cols");
    CHECK(sqlite3_step(st) == SQLITE_ROW, "step json cols");
    CHECK(sqlite3_column_type(st, 0) == SQLITE_TEXT && sqlite3_column_subtype(st, 0) == DB_SUBTYPE_JSON,
          "col 0 is TEXT subtype 'J'");
    CHECK(sqlite3_column_type(st, 1) == SQLITE_BLOB && sqlite3_column_subtype(st, 1) == DB_SUBTYPE_JSONB,
          "col 1 is BLOB subtype 'b'");
    const uint8_t *jbraw = (const uint8_t *)sqlite3_column_blob(st, 1);
    int jblen = sqlite3_column_bytes(st, 1);
    CHECK(jbraw != NULL && jblen > 2 && jbraw[0] == 0x01, "jsonb binary has v1 magic byte");
    const char *jbtxt = (const char *)sqlite3_column_text(st, 1);
    CHECK(jbtxt != NULL && strcmp(jbtxt, "{\"a\":1,\"nested\":{\"x\":true},\"tags\":[\"sql\",\"mvcc\"]}") == 0,
          "jsonb formatted to canonical json text");
    sqlite3_finalize(st);

    /* JSON1 operators & functions work seamlessly on JSONB */
    CHECK_ROWS(db,
        "SELECT jb -> 'nested' -> 'x', jb ->> '$.tags[1]', json_type(jb, '$.nested'),"
        "       json_array_length(jb, '$.tags'), json_valid(jb)"
        " FROM docs WHERE id = 1",
        "true,mvcc,object,2,1");
    CHECK_ROWS(db,
        "SELECT typeof(jsonb_set(jb, '$.a', 99)), jsonb_set(jb, '$.a', 99) ->> '$.a',"
        "       typeof(jsonb_extract(jb, '$.nested')), jsonb_extract(jb, '$.a')"
        " FROM docs WHERE id = 1",
        "jsonb,99,jsonb,1");
    CHECK_ROWS(db,
        "SELECT jsonb_patch(jb, '{\"nested\":{\"y\":2},\"tags\":null}') FROM docs WHERE id = 1",
        "{\"a\":1,\"nested\":{\"x\":true,\"y\":2}}");
    CHECK_ROWS(db,
        "SELECT typeof(jsonb_array(1, true, 'hi')), jsonb_array(1, true, 'hi')",
        "jsonb,[1,true,\"hi\"]");

    /* Containment `@>` and key existence `jsonb_has_key` + whitespace-insensitive equality */
    CHECK_ROWS(db,
        "SELECT jb @> '{\"a\":1}', jb @> '{\"nested\":{\"x\":true}}',"
        "       jb @> '{\"tags\":[\"mvcc\"]}', jb @> '{\"a\":2}',"
        "       jsonb_has_key(jb, 'nested'), jsonb_has_key(jb, 'missing')"
        " FROM docs WHERE id = 1",
        "1,1,1,0,1,0");
    CHECK_ROWS(db,
        "SELECT id FROM sdocs WHERE jb = '{ \"n\" : 42 }'",
        "1");

    /* CAST(... AS JSON / JSONB) */
    CHECK_ROWS(db,
        "SELECT typeof(CAST(42 AS JSON)), CAST(42 AS JSON),"
        "       typeof(CAST(true AS JSONB)), CAST(true AS JSONB),"
        "       typeof(CAST('{\"k\":1}' AS JSONB)), CAST('{\"k\":1}' AS JSONB) ->> '$.k'",
        "json,42,jsonb,true,jsonb,1");
    CHECK_ERR(db, "SELECT CAST('{oops' AS JSON)", SQLITE_ERROR, "invalid input syntax");
    CHECK_ERR(db, "SELECT CAST('{oops' AS JSONB)", SQLITE_ERROR, "invalid input syntax");

    /* ALTER TABLE ALTER COLUMN TYPE JSON <-> JSONB */
    CHECK_OK(db, "ALTER TABLE sdocs ALTER COLUMN j TYPE JSONB;", "alter JSON -> JSONB");
    CHECK_ROWS(db, "SELECT typeof(j), j ->> '$.k' FROM sdocs WHERE id = 1", "jsonb,v");
    CHECK_OK(db, "ALTER TABLE sdocs ALTER COLUMN jb TYPE JSON;", "alter JSONB -> JSON");
    CHECK_ROWS(db, "SELECT typeof(jb), jb FROM sdocs WHERE id = 1", "json,{\"n\":42}");

    /* sqlite3_bind_json validation & subtype */
    CHECK(sqlite3_prepare_v2(db, "INSERT INTO docs VALUES (3, ?1, ?1)", -1, &st, NULL) == SQLITE_OK, "prep bind json");
    CHECK(sqlite3_bind_json(st, 1, "{bad", -1) != SQLITE_OK, "bind invalid json rejected");
    CHECK(sqlite3_bind_json(st, 1, "{\"bound\":true}", -1) == SQLITE_OK, "bind valid json ok");
    CHECK(sqlite3_step(st) == SQLITE_DONE, "step bind json");
    sqlite3_finalize(st);
    CHECK_ROWS(db, "SELECT typeof(j), typeof(jb), jb ->> '$.bound' FROM docs WHERE id = 3", "json,jsonb,1");

    /* Cold reopen persistence (preserves SUBTYPE_JSON & SUBTYPE_JSONB without double-escaping!) */
    CHECK(sqlite3_close(db) == SQLITE_OK, "close json db");
    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "reopen json db");
    CHECK_ROWS(db, "SELECT typeof(j), typeof(jb), json_object('a', j, 'b', jb) FROM docs WHERE id = 3",
               "json,jsonb,{\"a\":{\"bound\":true},\"b\":{\"bound\":true}}");
    CHECK_ROWS(db, "SELECT jb @> '{\"nested\":{\"x\":true}}' FROM docs WHERE id = 1", "1");
    CHECK(sqlite3_close(db) == SQLITE_OK, "close reopened json db");
    unlink(path);
    unlink("/tmp/test_rich_json.db-shm");

    /* CDC replication for JSON and JSONB */
    db_engine *src = NULL, *dst = NULL;
    CHECK(db_engine_open(":memory:", 0, &src) == DB_OK, "open json repl src");
    CHECK(db_engine_open(":memory:", 0, &dst) == DB_OK, "open json repl dst");
    CHECK(db_repl_slot_create(src, "js1", NULL, NULL) == DB_OK, "create json slot");
    db_worker *w1 = db_worker_create(0), *w2 = db_worker_create(0);
    db_conn *sc = NULL, *dc = NULL;
    CHECK(db_conn_open(src, w1, &sc) == DB_OK, "open json sc");
    CHECK(db_conn_open(dst, w2, &dc) == DB_OK, "open json dc");
    CHECK(db_exec(sc,
        "CREATE TABLE jlog (id INTEGER PRIMARY KEY, j JSON, jb JSONB);"
        "INSERT INTO jlog VALUES (1, '{\"a\":1}', '{\"b\":[1,2]}');", NULL) == DB_OK, "src json insert");

    db_repl_batch *batch = NULL;
    CHECK(db_repl_read(src, 0, NULL, &batch) == DB_OK && batch != NULL, "json repl read");
    uint64_t blen = 0;
    const uint8_t *bdata = db_repl_batch_data(batch, &blen);
    RichReplDecodeCtx dctx;
    memset(&dctx, 0, sizeof(dctx));
    db_repl_callbacks cbs;
    memset(&cbs, 0, sizeof(cbs));
    cbs.on_row = on_rich_repl_row;
    CHECK(db_repl_decode(bdata, blen, &cbs, &dctx) == DB_OK, "json repl decode");
    CHECK(dctx.saw_json == 1 && dctx.saw_jsonb == 1, "CDC decoded JSON and JSONB subtypes");

    uint64_t applied = 0;
    CHECK(db_repl_apply(dst, bdata, blen, NULL, &applied) == DB_OK, "json repl apply");
    db_repl_batch_free(batch);
    CHECK_ROWS(db_conn_sqlite3(dc),
        "SELECT typeof(j), typeof(jb), jb @> '{\"b\":[2]}' FROM jlog WHERE id = 1",
        "json,jsonb,1");

    db_conn_close(sc);
    db_conn_close(dc);
    db_worker_destroy(w1);
    db_worker_destroy(w2);
    db_engine_close(src);
    db_engine_close(dst);
}

static void test_enum_type(void) {
    printf("[8] First-class ENUM types (CREATE/ALTER/DROP TYPE, declaration order, indexes, CDC, reopen)\n");
    const char *path = "/tmp/test_rich_enum.db";
    unlink(path);
    unlink("/tmp/test_rich_enum.db-shm");

    sqlite3 *db = NULL;
    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "open enum db");

    /* Declaration order ('low','medium','high','critical') is intentionally opposite to alphabetical! */
    CHECK_OK(db, "CREATE TYPE priority AS ENUM ('low', 'medium', 'high', 'critical');", "create priority enum");
    CHECK_OK(db, "CREATE TYPE IF NOT EXISTS priority AS ENUM ('x');", "create enum if not exists");
    CHECK_ERR(db, "CREATE TYPE priority AS ENUM ('x');", SQLITE_ERROR, "already exists");
    CHECK_ERR(db, "CREATE TYPE bad_dup AS ENUM ('a', 'b', 'a');", SQLITE_ERROR, "duplicate enum label");
    CHECK_ERR(db, "CREATE TYPE bad_empty AS ENUM ();", SQLITE_ERROR, "at least one label");
    CHECK_ERR(db, "CREATE TYPE integer AS ENUM ('a');", SQLITE_ERROR, "built-in type");

    /* Verify STRICT rejects unknown non-enum types while accepting declared ENUM types */
    CHECK_ERR(db, "CREATE TABLE bad_strict (x bogus_type) STRICT;", SQLITE_ERROR, "unknown datatype");
    CHECK_ERR(db, "CREATE TABLE bad_def (id INT PRIMARY KEY, p priority DEFAULT 'nope') STRICT;",
              SQLITE_ERROR, "invalid input value for enum");

    CHECK_OK(db,
        "CREATE TABLE tasks ("
        "  id INTEGER PRIMARY KEY,"
        "  title TEXT NOT NULL,"
        "  prio priority NOT NULL DEFAULT 'medium'"
        ") STRICT;"
        "CREATE INDEX idx_tasks_prio ON tasks(prio);",
        "create strict tasks table with enum + index");

    CHECK_OK(db,
        "INSERT INTO tasks(id, title, prio) VALUES"
        "  (1, 't_crit', 'critical'),"
        "  (2, 't_low',  'low'),"
        "  (3, 't_high', 'high');"
        "INSERT INTO tasks(id, title) VALUES (4, 't_med');",
        "insert enum rows + default");

    /* Invalid enum values rejected */
    CHECK_ERR(db, "INSERT INTO tasks VALUES (5, 'bad', 'urgent');", SQLITE_CONSTRAINT_DATATYPE, "enum priority");
    CHECK_ERR(db, "INSERT INTO tasks VALUES (6, 'bad', 1);", SQLITE_CONSTRAINT_DATATYPE, "enum priority");
    CHECK_ERR(db, "UPDATE tasks SET prio = 'bogus' WHERE id = 1;", SQLITE_CONSTRAINT_DATATYPE, "enum priority");

    /* Declaration-order sorting, range scans, MIN/MAX, BETWEEN, CAST, introspection */
    CHECK_ROWS(db, "SELECT title, prio, enum_ordinal(prio) FROM tasks ORDER BY prio ASC",
               "t_low,low,0;t_med,medium,1;t_high,high,2;t_crit,critical,3");
    CHECK_ROWS(db, "SELECT title FROM tasks WHERE prio > 'medium' ORDER BY prio",
               "t_high;t_crit");
    CHECK_ROWS(db, "SELECT title FROM tasks WHERE prio BETWEEN 'medium' AND 'high' ORDER BY prio",
               "t_med;t_high");
    CHECK_ROWS(db, "SELECT MIN(prio), MAX(prio) FROM tasks", "low,critical");
    CHECK_ROWS(db,
        "SELECT typeof(prio), enum_type(prio), enum_range('priority'), json_object('p', prio)"
        " FROM tasks WHERE id = 3",
        "enum,priority,[\"low\",\"medium\",\"high\",\"critical\"],{\"p\":\"high\"}");
    CHECK_ROWS(db,
        "SELECT typeof(CAST('high' AS priority)), enum_ordinal(CAST('high' AS priority)),"
        "       CAST('low' AS priority) < CAST('critical' AS priority)",
        "enum,2,1");
    CHECK_ERR(db, "SELECT CAST('nope' AS priority)", SQLITE_ERROR, "invalid input value for enum");

    /* Verify C API subtype is DB_SUBTYPE_ENUM */
    sqlite3_stmt *st = NULL;
    CHECK(sqlite3_prepare_v2(db, "SELECT prio FROM tasks WHERE id = 1", -1, &st, NULL) == SQLITE_OK, "prep enum col");
    CHECK(sqlite3_step(st) == SQLITE_ROW, "step enum col");
    CHECK(sqlite3_column_type(st, 0) == SQLITE_TEXT, "enum type is TEXT");
    CHECK(sqlite3_column_subtype(st, 0) == DB_SUBTYPE_ENUM, "enum subtype is 'E'");
    CHECK(strcmp((const char *)sqlite3_column_text(st, 0), "critical") == 0, "enum text is critical");
    sqlite3_finalize(st);

    /* ALTER TYPE: ADD VALUE (end, BEFORE, AFTER, IF NOT EXISTS) + RENAME VALUE + tx rollback */
    CHECK_OK(db, "ALTER TYPE priority ADD VALUE 'blocker';", "add value at end");
    CHECK_OK(db, "ALTER TYPE priority ADD VALUE IF NOT EXISTS 'blocker';", "add value if not exists");
    CHECK_ERR(db, "ALTER TYPE priority ADD VALUE 'blocker';", SQLITE_ERROR, "already exists");
    CHECK_OK(db, "INSERT INTO tasks VALUES (5, 't_blk', 'blocker');", "insert blocker");

    /* Insert BEFORE 'low' -> shifts all existing ordinals & rebuilds idx_tasks_prio atomically! */
    CHECK_OK(db, "ALTER TYPE priority ADD VALUE 'trivial' BEFORE 'low';", "add value BEFORE low");
    CHECK_OK(db, "INSERT INTO tasks VALUES (6, 't_triv', 'trivial');", "insert trivial");
    CHECK_ROWS(db, "SELECT title, prio, enum_ordinal(prio) FROM tasks ORDER BY prio ASC",
               "t_triv,trivial,0;t_low,low,1;t_med,medium,2;t_high,high,3;t_crit,critical,4;t_blk,blocker,5");
    CHECK_ROWS(db, "SELECT title FROM tasks WHERE prio >= 'high' ORDER BY prio",
               "t_high;t_crit;t_blk");

    /* RENAME VALUE 'medium' TO 'normal' -> rewrites stored rows AND column default! */
    CHECK_OK(db, "ALTER TYPE priority RENAME VALUE 'medium' TO 'normal';", "rename enum value");
    CHECK_ROWS(db, "SELECT enum_range('priority')",
               "[\"trivial\",\"low\",\"normal\",\"high\",\"critical\",\"blocker\"]");
    CHECK_ROWS(db, "SELECT title, prio, enum_ordinal(prio) FROM tasks WHERE id = 4",
               "t_med,normal,2");
    CHECK_ERR(db, "INSERT INTO tasks VALUES (7, 'old_lbl', 'medium');", SQLITE_CONSTRAINT_DATATYPE, "enum priority");
    CHECK_OK(db, "INSERT INTO tasks(id, title) VALUES (7, 't_def_renamed');", "default reflects renamed label");
    CHECK_ROWS(db, "SELECT prio, enum_ordinal(prio) FROM tasks WHERE id = 7", "normal,2");

    /* Transactional ALTER TYPE rollback */
    CHECK_OK(db, "BEGIN;"
                 "ALTER TYPE priority ADD VALUE 'rollback_me';"
                 "ROLLBACK;", "tx alter type rollback");
    CHECK_ERR(db, "INSERT INTO tasks VALUES (8, 'x', 'rollback_me');", SQLITE_CONSTRAINT_DATATYPE, "enum priority");

    /* Cold reopen persistence */
    CHECK(sqlite3_close(db) == SQLITE_OK, "close enum db");
    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "reopen enum db");
    CHECK_ROWS(db, "SELECT enum_range('priority')",
               "[\"trivial\",\"low\",\"normal\",\"high\",\"critical\",\"blocker\"]");
    CHECK_ROWS(db, "SELECT title, prio FROM tasks WHERE prio > 'normal' ORDER BY prio",
               "t_high,high;t_crit,critical;t_blk,blocker");
    CHECK_ERR(db, "INSERT INTO tasks VALUES (9, 'bad', 'nope');", SQLITE_CONSTRAINT_DATATYPE, "enum priority");

    /* DROP TYPE RESTRICT fails while referenced; CASCADE converts column to TEXT preserving labels */
    CHECK_ERR(db, "DROP TYPE priority;", SQLITE_ERROR, "depends on it");
    CHECK_OK(db, "DROP TYPE IF EXISTS nonexistent_enum;", "drop type if exists");
    CHECK_OK(db, "DROP TYPE priority CASCADE;", "drop type cascade");
    CHECK_ROWS(db, "SELECT typeof(prio), prio FROM tasks WHERE id = 4", "text,normal");
    CHECK_OK(db, "INSERT INTO tasks VALUES (10, 'now_text', 'any_string');", "after cascade drop, column is TEXT");

    CHECK(sqlite3_close(db) == SQLITE_OK, "close reopened enum db");
    unlink(path);
    unlink("/tmp/test_rich_enum.db-shm");

    /* CDC replication for ENUM types */
    db_engine *src = NULL, *dst = NULL;
    CHECK(db_engine_open(":memory:", 0, &src) == DB_OK, "open enum repl src");
    CHECK(db_engine_open(":memory:", 0, &dst) == DB_OK, "open enum repl dst");
    CHECK(db_repl_slot_create(src, "es1", NULL, NULL) == DB_OK, "create enum slot");
    db_worker *w1 = db_worker_create(0), *w2 = db_worker_create(0);
    db_conn *sc = NULL, *dc = NULL;
    CHECK(db_conn_open(src, w1, &sc) == DB_OK, "open enum sc");
    CHECK(db_conn_open(dst, w2, &dc) == DB_OK, "open enum dc");

    CHECK(db_exec(sc,
        "CREATE TYPE mood AS ENUM ('sad', 'ok', 'happy');"
        "CREATE TABLE journal (id INTEGER PRIMARY KEY, m mood NOT NULL);"
        "CREATE INDEX idx_j_m ON journal(m);"
        "INSERT INTO journal VALUES (1, 'happy'), (2, 'sad'), (3, 'ok');"
        "ALTER TYPE mood ADD VALUE 'ecstatic';"
        "INSERT INTO journal VALUES (4, 'ecstatic');", NULL) == DB_OK, "src enum dml/ddl");

    db_repl_batch *batch = NULL;
    CHECK(db_repl_read(src, 0, NULL, &batch) == DB_OK && batch != NULL, "enum repl read");
    uint64_t blen = 0;
    const uint8_t *bdata = db_repl_batch_data(batch, &blen);
    RichReplDecodeCtx dctx;
    memset(&dctx, 0, sizeof(dctx));
    db_repl_callbacks cbs;
    memset(&cbs, 0, sizeof(cbs));
    cbs.on_row = on_rich_repl_row;
    CHECK(db_repl_decode(bdata, blen, &cbs, &dctx) == DB_OK, "enum repl decode");
    CHECK(dctx.saw_enum == 4, "CDC decoded 4 ENUM values with DB_SUBTYPE_ENUM");

    uint64_t applied = 0;
    CHECK(db_repl_apply(dst, bdata, blen, NULL, &applied) == DB_OK, "enum repl apply");
    db_repl_batch_free(batch);

    CHECK_ROWS(db_conn_sqlite3(dc),
        "SELECT id, m, enum_ordinal(m) FROM journal ORDER BY m ASC",
        "2,sad,0;3,ok,1;1,happy,2;4,ecstatic,3");
    CHECK_ROWS(db_conn_sqlite3(dc),
        "SELECT id FROM journal WHERE m > 'ok' ORDER BY m",
        "1;4");

    db_conn_close(sc);
    db_conn_close(dc);
    db_worker_destroy(w1);
    db_worker_destroy(w2);
    db_engine_close(src);
    db_engine_close(dst);
}

static void test_array_type(void) {
    printf("[9] First-class ARRAY types (T[], ARRAY[...], [i], ||, @>, &&, ANY/ALL, array_*, array_agg, unnest, JSON, CDC, reopen)\n");
    const char *path = "/tmp/test_rich_array.db";
    unlink(path);
    unlink("/tmp/test_rich_array.db-shm");

    sqlite3 *db = NULL;
    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "open array db");

    /* 1. ARRAY[...] literals, empty ARRAY[], nested 2D arrays, 1-based subscripting */
    CHECK_ROWS(db, "SELECT typeof(ARRAY[1, 2, 3]), ARRAY[1, 2, 3], ARRAY[]",
               "array,[1,2,3],[]");
    CHECK_ROWS(db, "SELECT ARRAY[10, 20, 30][1], ARRAY[10, 20, 30][3], ARRAY[10, 20, 30][0], ARRAY[10, 20, 30][4]",
               "10,30,NULL,NULL");
    CHECK_ROWS(db, "SELECT ARRAY[ARRAY[1, 2], ARRAY[3, 4]][2][1], ARRAY[1, 'a]b', true, NULL][2]",
               "3,a]b");
    CHECK_ROWS(db, "SELECT typeof(ARRAY[true, false][1]), ARRAY[true, false][1]",
               "boolean,true");
    CHECK_ROWS(db, "SELECT ARRAY[10, 20, 30][1 + 1], (ARRAY[1, 2] || ARRAY[3, 4])[4]",
               "20,4");

    /* Verify zero breakage to SQLite bracket-quoted identifiers & implicit bracket aliases! */
    CHECK_OK(db, "CREATE TABLE [my table] ([col 1] INT, [array] TEXT);"
                 "INSERT INTO [my table] VALUES (42, 'hello');", "bracket-quoted idents still work");
    CHECK_ROWS(db, "SELECT [col 1] [my alias], [array] [arr alias] FROM [my table]",
               "42,hello");
    CHECK_ROWS(db, "SELECT ARRAY[1, 2] [my arr col]", "[1,2]");

    /* 2. Operators: || (concat, append, prepend), @> (contains), && (overlap) */
    CHECK_ROWS(db, "SELECT ARRAY[1, 2] || ARRAY[3, 4], ARRAY[1, 2] || 3, 0 || ARRAY[1, 2]",
               "[1,2,3,4],[1,2,3],[0,1,2]");
    CHECK_ROWS(db, "SELECT ARRAY[1, 2, 3] @> ARRAY[3, 1], ARRAY[1, 2] @> ARRAY[2, 3], ARRAY[1, 2] @> ARRAY[], ARRAY[1, NULL] @> ARRAY[NULL]",
               "true,false,true,false");
    CHECK_ROWS(db, "SELECT ARRAY[1, 2] && ARRAY[2, 3], ARRAY[1, 2] && ARRAY[3, 4], ARRAY[1, NULL] && ARRAY[NULL]",
               "true,false,false");

    /* 3. Quantified comparisons: ANY / SOME / ALL with full SQL 3-valued logic */
    CHECK_ROWS(db, "SELECT 2 = ANY(ARRAY[1, 2, 3]), 5 = ANY(ARRAY[1, 2, 3]), 2 = SOME(ARRAY[1, 2, 3])",
               "true,false,true");
    CHECK_ROWS(db, "SELECT 2 = ANY(ARRAY[1, NULL]), 2 = ANY(ARRAY[2, NULL]), 2 = ANY(ARRAY[])",
               "NULL,true,false");
    CHECK_ROWS(db, "SELECT 5 > ALL(ARRAY[1, 2, 3]), 2 > ALL(ARRAY[1, 2, 3]), 5 > ALL(ARRAY[])",
               "true,false,true");
    CHECK_ROWS(db, "SELECT 5 > ALL(ARRAY[1, NULL]), 1 > ALL(ARRAY[2, NULL]), NULL = ANY(ARRAY[1, 2])",
               "NULL,false,NULL");

    /* 4. Scalar array functions */
    CHECK_ROWS(db, "SELECT array_length(ARRAY[10, 20, 30]), cardinality(ARRAY[10, 20, 30]), array_length(ARRAY[1, 2], 1), array_length(ARRAY[1, 2], 2)",
               "3,3,2,NULL");
    CHECK_ROWS(db, "SELECT array_append(ARRAY[1, 2], 3), array_append(NULL, 9), array_prepend(0, ARRAY[1, 2]), array_cat(ARRAY[1], ARRAY[2, 3])",
               "[1,2,3],[9],[0,1,2],[1,2,3]");
    CHECK_ROWS(db, "SELECT array_position(ARRAY['a', 'b', 'c', 'b'], 'b'), array_position(ARRAY['a', NULL], NULL), array_position(ARRAY['a'], 'z')",
               "2,2,NULL");
    CHECK_ROWS(db, "SELECT array_remove(ARRAY[1, 2, 1, 3, 1], 1), array_distinct(ARRAY[3, 1, 2, 1, 3]), array_slice(ARRAY[10, 20, 30, 40], 2, 3)",
               "[2,3],[3,1,2],[20,30]");
    CHECK_ROWS(db, "SELECT array_to_string(ARRAY['a', NULL, 'b'], '-'), array_to_string(ARRAY['a', NULL, 'b'], '-', '*'), string_to_array('x,y,z', ',')",
               "a-b,a-*-b,[\"x\",\"y\",\"z\"]");
    CHECK_ROWS(db, "SELECT string_to_array('a,,b', ',', ''), string_to_array('hi', NULL), array_contains(ARRAY[1, 2, 3], ARRAY[2]), array_overlap(ARRAY[1, 2], ARRAY[2, 9])",
               "[\"a\",null,\"b\"],[\"h\",\"i\"],true,true");

    /* 5. Typed array columns (INT[], TEXT[], BOOLEAN[], UUID[], JSONB[], ENUM[], ARRAY, STRICT) */
    CHECK_OK(db,
        "CREATE TYPE tag_kind AS ENUM ('bug', 'feat', 'docs');"
        "CREATE TABLE posts ("
        "  id INTEGER PRIMARY KEY,"
        "  nums INT[] NOT NULL,"
        "  tags TEXT[] DEFAULT '[\"general\"]',"
        "  flags BOOLEAN[],"
        "  refs UUID[],"
        "  meta JSONB[],"
        "  kinds tag_kind[],"
        "  any_arr ARRAY"
        ") STRICT;",
        "create STRICT table with all array column types");

    /* Reject unknown custom array element type in STRICT table */
    CHECK_ERR(db, "CREATE TABLE bad_strict (x nonexistent_type[]) STRICT;", SQLITE_ERROR, "unknown datatype");

    CHECK_OK(db,
        "INSERT INTO posts (id, nums, tags, flags, refs, meta, kinds, any_arr) VALUES "
        "(1, ARRAY[1, 2, 3], ARRAY['sql', 'mvcc', 'fast'], ARRAY[true, false], "
        " ARRAY['550e8400-e29b-41d4-a716-446655440000'], ARRAY['{\"k\":1}', '{\"k\":2}'], "
        " ARRAY['docs', 'bug'], ARRAY[1, 'two', true, NULL]);",
        "insert rich typed arrays via ARRAY[...]");

    /* JSON text array parsing + default column */
    CHECK_OK(db,
        "INSERT INTO posts (id, nums, kinds) VALUES (2, '[10, 20]', '[\"feat\", \"bug\"]');",
        "insert via JSON array string and default TEXT[]");

    CHECK_ROWS(db,
        "SELECT id, nums, tags, flags, refs, meta, kinds, any_arr FROM posts WHERE id = 1",
        "1,[1,2,3],[\"sql\",\"mvcc\",\"fast\"],[true,false],"
        "[\"550e8400-e29b-41d4-a716-446655440000\"],[{\"k\":1},{\"k\":2}],"
        "[\"docs\",\"bug\"],[1,\"two\",true,null]");
    CHECK_ROWS(db, "SELECT id, nums, tags, kinds FROM posts WHERE id = 2",
               "2,[10,20],[\"general\"],[\"feat\",\"bug\"]");

    /* Subtype and element subtype preservation */
    CHECK_ROWS(db, "SELECT typeof(nums), typeof(flags[1]), typeof(refs[1]), typeof(meta[1]), typeof(kinds[1]), enum_ordinal(kinds[1]), enum_ordinal(kinds[2]) FROM posts WHERE id = 1",
               "array,boolean,uuid,jsonb,enum,2,0");

    /* Element type validation errors */
    CHECK_ERR(db, "INSERT INTO posts (id, nums) VALUES (3, ARRAY['not_an_int']);", SQLITE_CONSTRAINT_DATATYPE, "invalid INT");
    CHECK_ERR(db, "INSERT INTO posts (id, nums, tags) VALUES (3, ARRAY[1], ARRAY[123]);", SQLITE_CONSTRAINT_DATATYPE, "invalid TEXT");
    CHECK_ERR(db, "INSERT INTO posts (id, nums, flags) VALUES (3, ARRAY[1], ARRAY['maybe']);", SQLITE_CONSTRAINT_DATATYPE, "invalid BOOLEAN");
    CHECK_ERR(db, "INSERT INTO posts (id, nums, refs) VALUES (3, ARRAY[1], ARRAY['not-uuid']);", SQLITE_CONSTRAINT_DATATYPE, "invalid UUID");
    CHECK_ERR(db, "INSERT INTO posts (id, nums, kinds) VALUES (3, ARRAY[1], ARRAY['invalid_enum']);", SQLITE_CONSTRAINT_DATATYPE, "invalid input value for enum");
    CHECK_ERR(db, "INSERT INTO posts (id, nums) VALUES (3, '{\"not\":\"array\"}');", SQLITE_CONSTRAINT_DATATYPE, "start with '['");

    /* Array equality, ordering, GROUP BY, DISTINCT, CAST */
    CHECK_ROWS(db, "SELECT id FROM posts WHERE nums = ARRAY[1, 2, 3]", "1");
    CHECK_ROWS(db, "SELECT id FROM posts WHERE 'mvcc' = ANY(tags)", "1");
    CHECK_ROWS(db, "SELECT id FROM posts WHERE tags && ARRAY['fast', 'other']", "1");
    CHECK_ROWS(db, "SELECT id FROM posts WHERE nums @> ARRAY[20]", "2");
    CHECK_ROWS(db, "SELECT CAST('[5, 6]' AS INT[]), typeof(CAST('[5, 6]' AS INT[])), CAST('[\"bug\"]' AS tag_kind[])[1]",
               "[5,6],array,bug");
    CHECK_ROWS(db, "SELECT ARRAY[-5] < ARRAY[5], ARRAY[1, 2] < ARRAY[1, 10], ARRAY[1, 2] = CAST('[1,2]' AS INT[])",
               "1,1,1");

    /* Zero double-escaping inside json_object / json_array! */
    CHECK_ROWS(db, "SELECT json_object('nums', nums, 'tags', tags) FROM posts WHERE id = 1",
               "{\"nums\":[1,2,3],\"tags\":[\"sql\",\"mvcc\",\"fast\"]}");

    /* 6. array_agg (with GROUP BY, DISTINCT, NULL elements, empty table, window) */
    CHECK_OK(db,
        "CREATE TABLE items (grp TEXT, val INT);"
        "INSERT INTO items VALUES ('a', 1), ('a', 2), ('a', 1), ('a', NULL), ('b', 10), ('b', 20);",
        "create items for array_agg");
    CHECK_ROWS(db,
        "SELECT grp, array_agg(val), array_agg(DISTINCT val) FROM items GROUP BY grp ORDER BY grp",
        "a,[1,2,1,null],[1,2,null];b,[10,20],[10,20]");
    CHECK_ROWS(db, "SELECT array_agg(val) FROM items WHERE 1 = 0", "NULL");
    CHECK_ROWS(db,
        "SELECT grp, val, array_agg(val) OVER (PARTITION BY grp ORDER BY val) FROM items WHERE val IS NOT NULL ORDER BY grp, val",
        "a,1,[1,1];a,1,[1,1];a,2,[1,1,2];b,10,[10];b,20,[10,20]");

    /* 7. unnest(): standalone, aliased, correlated/lateral join, LEFT JOIN with empty/NULL */
    CHECK_ROWS(db, "SELECT * FROM unnest(ARRAY[10, 20, 30])", "10;20;30");
    CHECK_ROWS(db, "SELECT u.x * 2 FROM unnest(ARRAY[3, 4, 5]) AS u(x) WHERE u.x > 3 ORDER BY u.x", "8;10");
    CHECK_ROWS(db, "SELECT p.id, u.tag FROM posts p, unnest(p.tags) AS u(tag) ORDER BY p.id, u.tag",
               "1,fast;1,mvcc;1,sql;2,general");
    CHECK_OK(db, "INSERT INTO posts (id, nums, tags) VALUES (3, ARRAY[], ARRAY[]), (4, ARRAY[], NULL);",
             "insert empty and NULL tag arrays");
    CHECK_ROWS(db,
        "SELECT p.id, u.tag FROM posts p LEFT JOIN unnest(p.tags) AS u(tag) ON 1=1 WHERE p.id >= 2 ORDER BY p.id, u.tag",
        "2,general;3,NULL;4,NULL");
    /* Nested multi-level lateral unnest */
    CHECK_ROWS(db,
        "SELECT c.v FROM unnest(ARRAY[ARRAY[1, 2], ARRAY[3, 4]]) AS r(arr), unnest(r.arr) AS c(v) ORDER BY c.v",
        "1;2;3;4");

    /* json_each(): every kind of value and key, one value by itself, NULL, a parameter, and in a condition */
    CHECK_ROWS(db, "SELECT key, value, type, atom, fullkey, path FROM json_each('[1, 2.5, \"a\\u00e9\", null, true, false, [1, 2], {\"a\" : 1}]')",
               "0,1,integer,1,$[0],$;1,2.5,real,2.5,$[1],$;2,a\xc3\xa9,text,a\xc3\xa9,$[2],$;3,NULL,null,NULL,$[3],$;"
               "4,1,true,1,$[4],$;5,0,false,0,$[5],$;6,[1,2],array,NULL,$[6],$;7,{\"a\":1},object,NULL,$[7],$");
    CHECK_ROWS(db, "SELECT key, value, fullkey FROM json_each('{\"a\":1,\"b c\":[2],\"d\\\"e\":3,\"\":4,\"9x\":5,\"x9\":1,\"a_b\":2}')",
               "a,1,$.a;b c,[2],$.\"b c\";d\"e,3,$.\"d\\\"e\";,4,$.\"\";9x,5,$.\"9x\";x9,1,$.x9;a_b,2,$.\"a_b\"");
    CHECK_ROWS(db, "SELECT key, value, type, parent, fullkey FROM json_each('\"q\"')", "NULL,q,text,NULL,$");
    CHECK_ROWS(db, "SELECT count(*) FROM json_each(NULL)", "0");
    CHECK_ROWS(db, "SELECT count(*) FROM json_each('[]')", "0");
    CHECK_ROWS(db, "SELECT e.value, count(DISTINCT e.id) FROM json_each(jsonb('[3, 3, 4]')) AS e GROUP BY e.value ORDER BY 1", "3,2;4,1");
    CHECK_ROWS(db, "SELECT id FROM posts WHERE id IN (SELECT value FROM json_each('[3, 1, 99]')) ORDER BY id", "1;3");
    CHECK_ROWS(db, "SELECT p.id, j.key FROM posts p JOIN json_each('[2, 1]') AS j ON j.value = p.id ORDER BY p.id", "1,1;2,0");
    /* One that takes its document from the row outside is read anew for each row */
    CHECK_ROWS(db, "WITH d(id, doc) AS (VALUES (1, '[1,2]'), (2, '[3]'), (3, '[]')) "
                   "SELECT id, (SELECT count(*) FROM json_each(d.doc)), EXISTS (SELECT 1 FROM json_each(d.doc) WHERE value = 3), 1 IN (SELECT value FROM json_each(d.doc)) "
                   "FROM d ORDER BY id", "1,2,0,1;2,1,1,0;3,0,0,0");
    CHECK_ROWS(db, "SELECT id, 2 IN (SELECT value + posts.id FROM json_each('[1]')) FROM posts WHERE id < 3 ORDER BY id", "1,1;2,0");
    CHECK_ROWS(db, "SELECT id FROM posts WHERE id IN (SELECT value FROM json_each('[1, 2, 3]') WHERE key = posts.id) ORDER BY id", "");
    CHECK_ROWS(db, "SELECT id FROM posts WHERE EXISTS (SELECT 1 FROM json_each('[1, 3]') AS j WHERE j.value = posts.id) ORDER BY id", "1;3");
    CHECK_ERR(db, "SELECT * FROM json_each('[1,')", SQLITE_ERROR, "malformed JSON");
    CHECK_ERR(db, "SELECT * FROM json_each(X'5b315d')", SQLITE_ERROR, "malformed JSON");
    CHECK_ERR(db, "SELECT * FROM json_each(X'deadbeef')", SQLITE_ERROR, "malformed JSON");
    CHECK_ERR(db, "SELECT * FROM json_each('[1]', '$', 2)", SQLITE_ERROR, "1 or 2 arguments");
    /* json_each(doc, path) starts at the path; a wrong path is an error, a missing one gives no rows */
    CHECK_ROWS(db, "SELECT key, value, fullkey, path FROM json_each('{\"n\":[1,[2]],\"s\":5}', '$.n')", "0,1,$.n[0],$.n;1,[2],$.n[1],$.n");
    CHECK_ROWS(db, "SELECT key, value, fullkey, path FROM json_each('{\"n\":[1],\"s\":5}', '$.s')", "NULL,5,$.s,$.s");
    CHECK_ROWS(db, "SELECT key, fullkey FROM json_each('{\"n\":{\"a b\":1}}', '$.n')", "a b,$.n.\"a b\"");
    CHECK_ROWS(db, "SELECT value FROM json_each('[[7,8],[9]]', '$[0]')", "7;8");
    CHECK_ROWS(db, "SELECT count(*) FROM json_each('[1]', '$.zz')", "0");
    CHECK_ROWS(db, "SELECT count(*) FROM json_each('[1]', NULL)", "0");
    CHECK_ERR(db, "SELECT * FROM json_each('[1,', NULL)", SQLITE_ERROR, "malformed JSON");
    CHECK_ERR(db, "SELECT * FROM json_each('[1]', 'bad')", SQLITE_ERROR, "bad JSON path: 'bad'");
    /* Clients ask for the encoding when they open a database, in either form */
    CHECK_ROWS(db, "SELECT encoding FROM pragma_encoding", "UTF-8");
    CHECK_ROWS(db, "SELECT p.encoding FROM pragma_encoding() AS p", "UTF-8");

    /* Correlated EXISTS over a rich-type CTE must preserve rich subtypes (ENUM/UUID/JSONB/BOOLEAN) */
    CHECK_OK(db,
        "CREATE TYPE exists_enum AS ENUM ('low', 'high');"
        "CREATE TABLE ex_rich(id INT PRIMARY KEY, e exists_enum, u UUID, b BOOLEAN, j JSONB);"
        "INSERT INTO ex_rich VALUES "
        "(1, 'low',  '550e8400-e29b-41d4-a716-446655440001', true,  '{\"k\":1}'),"
        "(2, 'high', '550e8400-e29b-41d4-a716-446655440002', false, '{\"k\":2}');",
        "create ex_rich table");
    CHECK_ROWS(db,
        "WITH c AS (SELECT e, u, b, j FROM ex_rich WHERE id = 2) "
        "SELECT id FROM ex_rich r WHERE EXISTS (SELECT 1 FROM c WHERE c.e = r.e)", "2");
    CHECK_ROWS(db,
        "WITH c AS (SELECT e, u, b, j FROM ex_rich WHERE id = 1) "
        "SELECT id FROM ex_rich r WHERE EXISTS (SELECT 1 FROM c WHERE c.u = r.u)", "1");
    CHECK_ROWS(db,
        "WITH c AS (SELECT e, u, b, j FROM ex_rich WHERE id = 1) "
        "SELECT id FROM ex_rich r WHERE EXISTS (SELECT 1 FROM c WHERE c.b = r.b)", "1");
    CHECK_ROWS(db,
        "WITH c AS (SELECT e, u, b, j FROM ex_rich WHERE id = 2) "
        "SELECT id FROM ex_rich r WHERE EXISTS (SELECT 1 FROM c WHERE c.j = r.j)", "2");
    sqlite3_stmt *each = NULL;
    CHECK(sqlite3_prepare_v2(db, "SELECT count(*), min(id) FROM posts WHERE id IN (SELECT value FROM json_each(?1))", -1, &each, NULL) == SQLITE_OK,
          "prepare json_each with a parameter");
    const char *lists[] = {"[2,3]", "[]", "[4]"};
    const int counts[] = {2, 0, 1}, firsts[] = {2, 0, 4};
    for (int i = 0; i < 3; i++) {
        sqlite3_bind_text(each, 1, lists[i], -1, SQLITE_STATIC);
        CHECK(sqlite3_step(each) == SQLITE_ROW && sqlite3_column_int(each, 0) == counts[i] && sqlite3_column_int(each, 1) == firsts[i],
              "json_each reads the parameter anew each time");
        sqlite3_reset(each);
    }
    sqlite3_finalize(each);

    /* 8. ALTER TYPE & DROP TYPE with ENUM[] columns */
    CHECK_OK(db, "ALTER TYPE tag_kind RENAME VALUE 'docs' TO 'documentation';", "rename enum value inside tag_kind[]");
    CHECK_ROWS(db, "SELECT kinds, enum_ordinal(kinds[1]) FROM posts WHERE id = 1",
               "[\"documentation\",\"bug\"],2");
    CHECK_ERR(db, "DROP TYPE tag_kind;", SQLITE_ERROR, "depends on it");

    /* 9. sqlite3_bind_array_json + sqlite3_column_subtype C API */
    sqlite3_stmt *st = NULL;
    CHECK(sqlite3_prepare_v2(db, "SELECT array_length(?1), ?1[2], ?1", -1, &st, NULL) == SQLITE_OK, "prep bind array");
    CHECK(sqlite3_bind_array_json(st, 1, "[100, \"two\", true]", -1) == SQLITE_OK, "bind_array_json");
    CHECK(sqlite3_step(st) == SQLITE_ROW, "step bind array");
    CHECK(sqlite3_column_int(st, 0) == 3, "bound array length == 3");
    CHECK(strcmp((const char *)sqlite3_column_text(st, 1), "two") == 0, "bound array [2] == two");
    CHECK(sqlite3_column_subtype(st, 2) == DB_SUBTYPE_ARRAY, "array column subtype is 'A'");
    CHECK(strcmp((const char *)sqlite3_column_text(st, 2), "[100,\"two\",true]") == 0, "bound array text");
    sqlite3_finalize(st);

    /* 10. ALTER TABLE ALTER COLUMN TYPE TEXT -> INT[] */
    CHECK_OK(db, "CREATE TABLE acvt (id INTEGER PRIMARY KEY, a TEXT);"
                 "INSERT INTO acvt VALUES (1, '[7, 8, 9]');", "create acvt");
    CHECK_OK(db, "ALTER TABLE acvt ALTER COLUMN a TYPE INT[];", "alter TEXT -> INT[]");
    CHECK_ROWS(db, "SELECT typeof(a), a[2], array_length(a) FROM acvt WHERE id = 1", "array,8,3");

    /* 11. Cold reopen persistence check */
    CHECK(sqlite3_close(db) == SQLITE_OK, "close array db");
    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "reopen array db");
    CHECK_ROWS(db, "SELECT nums, tags, kinds FROM posts WHERE id = 1",
               "[1,2,3],[\"sql\",\"mvcc\",\"fast\"],[\"documentation\",\"bug\"]");
    CHECK_ROWS(db, "SELECT typeof(a), a[3] FROM acvt WHERE id = 1", "array,9");
    /* DROP TYPE CASCADE converts tag_kind[] to TEXT[] preserving elements! */
    CHECK_OK(db, "DROP TYPE tag_kind CASCADE;", "drop type cascade on tag_kind[]");
    CHECK_ROWS(db, "SELECT kinds, typeof(kinds[1]) FROM posts WHERE id = 1",
               "[\"documentation\",\"bug\"],text");
    CHECK_OK(db, "INSERT INTO posts (id, nums, kinds) VALUES (5, ARRAY[9], ARRAY['anything']);",
             "after cascade drop, tag_kind[] became TEXT[]");
    CHECK(sqlite3_close(db) == SQLITE_OK, "close reopened array db");
    unlink(path);
    unlink("/tmp/test_rich_array.db-shm");

    /* 12. CDC replication with ARRAY subtype preservation */
    db_engine *src = NULL, *dst = NULL;
    CHECK(db_engine_open(":memory:", 0, &src) == DB_OK, "open array repl src");
    CHECK(db_engine_open(":memory:", 0, &dst) == DB_OK, "open array repl dst");
    CHECK(db_repl_slot_create(src, "as1", NULL, NULL) == DB_OK, "create array slot");
    db_worker *w1 = db_worker_create(0), *w2 = db_worker_create(0);
    db_conn *sc = NULL, *dc = NULL;
    CHECK(db_conn_open(src, w1, &sc) == DB_OK, "open array sc");
    CHECK(db_conn_open(dst, w2, &dc) == DB_OK, "open array dc");

    CHECK(db_exec(sc,
        "CREATE TABLE docs (id INTEGER PRIMARY KEY, tags TEXT[], scores INT[]);"
        "INSERT INTO docs VALUES (1, ARRAY['alpha', 'beta'], ARRAY[10, 20, 30]);", NULL) == DB_OK,
        "src array dml");

    db_repl_batch *batch = NULL;
    CHECK(db_repl_read(src, 0, NULL, &batch) == DB_OK && batch != NULL, "array repl read");
    uint64_t blen = 0;
    const uint8_t *bdata = db_repl_batch_data(batch, &blen);
    RichReplDecodeCtx dctx;
    memset(&dctx, 0, sizeof(dctx));
    db_repl_callbacks cbs;
    memset(&cbs, 0, sizeof(cbs));
    cbs.on_row = on_rich_repl_row;
    CHECK(db_repl_decode(bdata, blen, &cbs, &dctx) == DB_OK, "array repl decode");
    CHECK(dctx.saw_array == 2, "CDC decoded 2 ARRAY values with DB_SUBTYPE_ARRAY");

    uint64_t applied = 0;
    CHECK(db_repl_apply(dst, bdata, blen, NULL, &applied) == DB_OK, "array repl apply");
    db_repl_batch_free(batch);

    CHECK_ROWS(db_conn_sqlite3(dc),
        "SELECT typeof(tags), tags[2], scores @> ARRAY[20], array_length(scores) FROM docs WHERE id = 1",
        "array,beta,true,3");

    db_conn_close(sc);
    db_conn_close(dc);
    db_worker_destroy(w1);
    db_worker_destroy(w2);
    db_engine_close(src);
    db_engine_close(dst);
}

static void test_cross_feature_matrix(void) {
    printf("[10] Cross-feature matrix (UPSERT/RETURNING, TRIGGER, VIEW, TEMP/ATTACH, VACUUM, backup, BRANCH/DIFF, FTS/VEC + ALTER)\n");
    const char *path = "/tmp/test_rich_xfeat.db";
    const char *bak_path = "/tmp/test_rich_xfeat_bak.db";
    const char *att_path = "/tmp/test_rich_xfeat_att.db";
    unlink(path); unlink("/tmp/test_rich_xfeat.db-shm");
    unlink(bak_path); unlink("/tmp/test_rich_xfeat_bak.db-shm");
    unlink(att_path); unlink("/tmp/test_rich_xfeat_att.db-shm");

    sqlite3 *db = NULL;
    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "open xfeat db");

    /* 1. UPSERT + RETURNING + TRIGGER (OLD/NEW) + VIEW on rich columns */
    CHECK_OK(db,
        "CREATE TYPE job_state AS ENUM ('queued', 'running', 'done', 'failed');"
        "CREATE TABLE jobs ("
        "  id UUID PRIMARY KEY,"
        "  ok BOOLEAN NOT NULL DEFAULT false,"
        "  state job_state NOT NULL DEFAULT 'queued',"
        "  meta JSONB,"
        "  tags TEXT[]"
        ") STRICT;"
        "CREATE TABLE audit (seq INTEGER PRIMARY KEY AUTOINCREMENT, old_st TEXT, new_st TEXT, new_ok BOOLEAN, new_tags TEXT[]);"
        "CREATE TRIGGER tr_jobs_upd AFTER UPDATE ON jobs BEGIN "
        "  INSERT INTO audit (old_st, new_st, new_ok, new_tags) VALUES (OLD.state, NEW.state, NEW.ok, NEW.tags);"
        "END;"
        "CREATE VIEW v_active_jobs AS SELECT id, ok, state, meta, tags FROM jobs WHERE state <> 'failed';",
        "create jobs, audit trigger, and view");

    CHECK_ROWS(db,
        "INSERT INTO jobs (id, ok, state, meta, tags) VALUES "
        "('550e8400-e29b-41d4-a716-446655440001', true, 'queued', '{\"try\":1}', ARRAY['a', 'b']) "
        "RETURNING typeof(id), typeof(ok), typeof(state), typeof(meta), typeof(tags), state, tags",
        "uuid,boolean,enum,jsonb,array,queued,[\"a\",\"b\"]");

    /* UPSERT ON CONFLICT DO UPDATE + RETURNING + fires AFTER UPDATE trigger */
    CHECK_ROWS(db,
        "INSERT INTO jobs (id, ok, state, meta, tags) VALUES "
        "('550e8400-e29b-41d4-a716-446655440001', false, 'running', '{\"try\":2}', ARRAY['a', 'b', 'c']) "
        "ON CONFLICT(id) DO UPDATE SET ok = excluded.ok, state = excluded.state, meta = excluded.meta, tags = excluded.tags "
        "RETURNING ok, state, meta->>'try', tags[3]",
        "false,running,2,c");

    CHECK_ROWS(db, "SELECT old_st, new_st, new_ok, typeof(new_ok), new_tags, typeof(new_tags) FROM audit",
               "queued,running,false,boolean,[\"a\",\"b\",\"c\"],array");

    CHECK_OK(db,
        "INSERT INTO jobs (id, ok, state, meta, tags) VALUES "
        "('550e8400-e29b-41d4-a716-446655440002', true, 'done', '{\"try\":1}', ARRAY['z']), "
        "('550e8400-e29b-41d4-a716-446655440003', false, 'failed', '{\"err\":true}', ARRAY['x']);",
        "insert more jobs");

    CHECK_ROWS(db, "SELECT state, ok, meta->>'try' FROM v_active_jobs ORDER BY state ASC",
               "running,false,2;done,true,1");

    /* 2. TEMP table & ATTACH DATABASE with rich types */
    CHECK_OK(db,
        "CREATE TEMP TABLE tmp_rich (k INT PRIMARY KEY, b BOOLEAN, u UUID, jb JSONB, a INT[]);"
        "INSERT INTO tmp_rich VALUES (1, true, '550e8400-e29b-41d4-a716-446655440099', '{\"t\":1}', ARRAY[7, 8]);",
        "create & insert temp rich table");
    CHECK_ROWS(db, "SELECT typeof(b), typeof(u), typeof(jb), typeof(a), a[2] FROM tmp_rich WHERE k = 1",
               "boolean,uuid,jsonb,array,8");

    CHECK_OK(db, "ATTACH DATABASE '/tmp/test_rich_xfeat_att.db' AS aux;", "attach aux db");
    CHECK_OK(db,
        "CREATE TABLE aux.ext_tbl (id INT PRIMARY KEY, ok BOOLEAN, tags TEXT[], payload JSONB);"
        "INSERT INTO aux.ext_tbl VALUES (1, true, ARRAY['aux1', 'aux2'], '{\"src\":\"aux\"}');",
        "create & insert attached rich table");
    CHECK_ROWS(db, "SELECT typeof(ok), ok, tags[2], payload->>'src' FROM aux.ext_tbl",
               "boolean,true,aux2,aux");
    CHECK_OK(db, "DETACH DATABASE aux;", "detach aux db");

    /* 3. VACUUM + PRAGMA integrity_check preserves all Format 5 rich subtypes */
    CHECK_OK(db, "VACUUM;", "vacuum rich db");
    CHECK_ROWS(db, "PRAGMA integrity_check;", "ok");
    CHECK_ROWS(db,
        "SELECT typeof(id), typeof(ok), typeof(state), typeof(meta), typeof(tags), enum_ordinal(state) "
        "FROM jobs WHERE id = '550e8400-e29b-41d4-a716-446655440001'",
        "uuid,boolean,enum,jsonb,array,1");

    /* 4. Online sqlite3_backup preserves rich types & enum catalog */
    sqlite3 *bak = NULL;
    CHECK(sqlite3_open(bak_path, &bak) == SQLITE_OK, "open backup dest db");
    sqlite3_backup *bk = sqlite3_backup_init(bak, "main", db, "main");
    CHECK(bk != NULL, "backup_init");
    CHECK(sqlite3_backup_step(bk, -1) == SQLITE_DONE, "backup_step all");
    CHECK(sqlite3_backup_finish(bk) == SQLITE_OK, "backup_finish");
    CHECK(sqlite3_close(bak) == SQLITE_OK, "close backup dest");
    CHECK(sqlite3_open(bak_path, &bak) == SQLITE_OK, "reopen backup dest");
    CHECK_ROWS(bak, "SELECT state, enum_ordinal(state), tags[2], meta @> '{\"try\":2}' FROM jobs ORDER BY state ASC",
               "running,1,b,1;done,2,NULL,0;failed,3,NULL,0");
    CHECK(sqlite3_close(bak) == SQLITE_OK, "close reopened backup dest");

    /* 5. ALTER TABLE DROP COLUMN & ALTER COLUMN TYPE on tables with FTS & Vector indexes (post-merge!) */
    CHECK_OK(db,
        "CREATE TABLE docs_hybrid (id INTEGER PRIMARY KEY, title TEXT, body TEXT, extra TEXT, emb BLOB, flags BOOLEAN DEFAULT true);"
        "INSERT INTO docs_hybrid VALUES "
        "(1, 'mvcc sql', 'copy on write mvcc database', 'keep1', vec_f32('[1.0, 0.0, 0.0, 0.0]'), true),"
        "(2, 'rich types', 'boolean uuid jsonb enum array', 'keep2', vec_f32('[0.0, 1.0, 0.0, 0.0]'), false);"
        "CREATE INDEX idx_dh_fts ON docs_hybrid USING fts(title, body);"
        "CREATE INDEX idx_dh_vec ON docs_hybrid USING vec_flat(emb) WITH (dims=4, metric='cosine');",
        "create hybrid FTS+VEC table with rich column");
    CHECK_ROWS(db, "SELECT id FROM docs_hybrid WHERE idx_dh_fts MATCH 'mvcc'", "1");
    CHECK_ROWS(db, "SELECT id FROM docs_hybrid WHERE vec_match('idx_dh_vec', '[0.9, 0.1, 0.0, 0.0]', 1)", "1");

    /* Drop unrelated column 'extra' and alter unrelated column 'flags' -> FTS & VEC indexes MUST stay intact! */
    CHECK_OK(db, "ALTER TABLE docs_hybrid DROP COLUMN extra;", "drop unrelated col on FTS+VEC table");
    CHECK_OK(db, "ALTER TABLE docs_hybrid ALTER COLUMN flags TYPE TEXT;", "alter unrelated col on FTS+VEC table");
    CHECK_ROWS(db, "SELECT id, flags FROM docs_hybrid WHERE idx_dh_fts MATCH 'array'", "2,false");
    CHECK_ROWS(db, "SELECT id FROM docs_hybrid WHERE vec_match('idx_dh_vec', '[0.0, 1.0, 0.0, 0.0]', 1)", "2");
    /* Dropping FTS-indexed column without CASCADE must fail; with CASCADE drops dependent FTS index cleanly! */
    CHECK_ERR(db, "ALTER TABLE docs_hybrid DROP COLUMN body;", SQLITE_ERROR, "index");
    CHECK_OK(db, "ALTER TABLE docs_hybrid DROP COLUMN body CASCADE;", "drop FTS col CASCADE");
    CHECK_ROWS(db, "SELECT id FROM docs_hybrid WHERE vec_match('idx_dh_vec', '[1.0, 0.0, 0.0, 0.0]', 1)", "1");

    CHECK(sqlite3_close(db) == SQLITE_OK, "close xfeat db");
    unlink(path); unlink("/tmp/test_rich_xfeat.db-shm");
    unlink(bak_path); unlink("/tmp/test_rich_xfeat_bak.db-shm");
    unlink(att_path); unlink("/tmp/test_rich_xfeat_att.db-shm");

    /* 6. Object-storage BRANCH / SNAPSHOT / DIFF (`mem://`) with rich types + ALTER TABLE */
    db_engine *eng_main = NULL, *eng_feat = NULL;
    CHECK(db_engine_open("mem://rich-branch-test/db", 0, &eng_main) == DB_OK, "open mem:// main");
    db_worker *w = db_worker_create(0);
    db_conn *cm = NULL;
    CHECK(db_conn_open(eng_main, w, &cm) == DB_OK, "open main conn");
    CHECK(db_exec(cm,
        "CREATE TYPE sev AS ENUM ('low', 'high');"
        "CREATE TABLE alerts (id UUID PRIMARY KEY, s sev, ok BOOLEAN, tags TEXT[], meta JSONB);"
        "INSERT INTO alerts VALUES ('550e8400-e29b-41d4-a716-446655440010', 'low', true, ARRAY['net'], '{\"v\":1}');",
        NULL) == DB_OK, "seed mem:// main");
    CHECK(db_engine_snapshot_create(eng_main, "v1", NULL) == DB_OK, "create snapshot v1");
    CHECK(db_engine_branch_create(eng_main, "feat", 1, "v1") == DB_OK, "create branch feat from @v1");
    CHECK(db_engine_open("mem://rich-branch-test/db?branch=feat", 0, &eng_feat) == DB_OK, "open feat branch");
    db_conn *cf = NULL;
    CHECK(db_conn_open(eng_feat, w, &cf) == DB_OK, "open feat conn");
    CHECK(db_exec(cf,
        "ALTER TYPE sev ADD VALUE 'critical';"
        "ALTER TABLE alerts ADD COLUMN ack BOOLEAN DEFAULT false;"
        "INSERT INTO alerts VALUES ('550e8400-e29b-41d4-a716-446655440020', 'critical', false, ARRAY['db','io'], '{\"v\":2}', true);",
        NULL) == DB_OK, "evolve feat branch schema & data");
    CHECK_ROWS(db_conn_sqlite3(cm), "SELECT COUNT(*) FROM alerts", "1");
    CHECK_ROWS(db_conn_sqlite3(cf), "SELECT COUNT(*), MAX(s) FROM alerts", "2,critical");
    db_conn_close(cf);
    db_conn_close(cm);
    db_engine_close(eng_feat);
    db_engine_close(eng_main);
    db_worker_destroy(w);
}

static void test_edge_cases_and_adversarial(void) {
    printf("[11] Edge cases, Unicode/escaping, GROUP BY/JOIN on ARRAY/JSONB, multi-table ALTER TYPE & corrupt blobs\n");
    const char *path = "/tmp/test_rich_edges.db";
    unlink(path); unlink("/tmp/test_rich_edges.db-shm");

    sqlite3 *db = NULL;
    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "open edges db");

    /* 1. GROUP BY, DISTINCT, ORDER BY, and INNER JOIN on ARRAY and JSONB columns */
    CHECK_OK(db,
        "CREATE TABLE ga (id INT PRIMARY KEY, a INT[], jb JSONB);"
        "INSERT INTO ga VALUES "
        "(1, ARRAY[1, 2], '{\"x\": 1, \"y\": 2}'),"
        "(2, ARRAY[1, 2], '{\"y\":2,\"x\":1}'),"
        "(3, ARRAY[1, 10], '{\"x\": 2}'),"
        "(4, ARRAY[-5], '{\"x\": 2}');"
        "CREATE TABLE gb (k INT PRIMARY KEY, a INT[], lbl TEXT);"
        "INSERT INTO gb VALUES (10, ARRAY[1, 2], 'match12'), (20, ARRAY[-5], 'matchneg');",
        "create ga & gb");

    CHECK_ROWS(db, "SELECT a, COUNT(*) FROM ga GROUP BY a ORDER BY a ASC",
               "[-5],1;[1,2],2;[1,10],1");
    CHECK_ROWS(db, "SELECT DISTINCT a FROM ga ORDER BY a DESC", "[1,10];[1,2];[-5]");
    CHECK_ROWS(db, "SELECT ga.id, gb.lbl FROM ga INNER JOIN gb ON ga.a = gb.a ORDER BY ga.id",
               "1,match12;2,match12;4,matchneg");
    /* Note: JSONB key order in our binary JSONB preserves insertion order, so identical keys match */
    CHECK_ROWS(db, "SELECT jb, COUNT(*) FROM ga GROUP BY jb ORDER BY COUNT(*) DESC, jb->>'x' ASC",
               "{\"x\":2},2;{\"x\":1,\"y\":2},1;{\"y\":2,\"x\":1},1");

    /* 2. ENUM with single quotes, spaces, Unicode, empty label + cold reopen */
    CHECK_OK(db,
        "CREATE TYPE tricky_enum AS ENUM ('', 'it''s ok', 'hello world', '🚀rocket');"
        "CREATE TABLE te (id INT PRIMARY KEY, e tricky_enum NOT NULL);"
        "INSERT INTO te VALUES (1, '🚀rocket'), (2, ''), (3, 'it''s ok'), (4, 'hello world');",
        "create tricky enum with quotes/unicode/empty");
    CHECK_ROWS(db, "SELECT id, e, enum_ordinal(e) FROM te ORDER BY e ASC",
               "2,,0;3,it's ok,1;4,hello world,2;1,🚀rocket,3");

    /* 3. ARRAY JSON escaping: quotes, backslashes, newlines, tabs, Unicode & surrogate pairs */
    CHECK_OK(db,
        "CREATE TABLE esc_arr (id INT PRIMARY KEY, t TEXT[]);"
        "INSERT INTO esc_arr VALUES (1, '[\"a\\\"b\", \"c\\\\d\", \"line1\\nline2\", \"caf\\u00e9\", \"\\uD83D\\uDE80\"]');",
        "insert escaped JSON text into TEXT[]");
    CHECK_ROWS(db, "SELECT array_length(t), t[1], t[2], t[4], t[5] FROM esc_arr WHERE id = 1",
               "5,a\"b,c\\d,café,🚀");
    CHECK_ROWS(db, "SELECT json_extract(json_object('t', t), '$.t[3]'), json_extract(json_object('t', t), '$.t[4]') FROM esc_arr WHERE id = 1",
               "café,🚀");

    /* 4. ALTER COLUMN TYPE ... USING referencing multiple columns + CHECK & GENERATED columns */
    CHECK_OK(db,
        "CREATE TABLE multi_using ("
        "  id INT PRIMARY KEY,"
        "  a INT NOT NULL,"
        "  b INT NOT NULL,"
        "  pair TEXT,"
        "  total INT GENERATED ALWAYS AS (a + b) STORED"
        ");"
        "INSERT INTO multi_using (id, a, b, pair) VALUES (1, 10, 20, 'old'), (2, 3, 4, 'old2');"
        "ALTER TABLE multi_using ALTER COLUMN pair TYPE INT[] USING ARRAY[a, b];",
        "ALTER COLUMN TYPE USING multi-column ARRAY[a, b]");
    CHECK_ROWS(db, "SELECT id, pair, pair[1] + pair[2], total FROM multi_using ORDER BY id",
               "1,[10,20],30,30;2,[3,4],7,7");

    /* 5. Multi-table ALTER TYPE ... ADD VALUE BEFORE + RENAME VALUE across ENUM and ENUM[] columns + indexes */
    CHECK_OK(db,
        "CREATE TYPE tier AS ENUM ('bronze', 'gold');"
        "CREATE TABLE t_a (id INT PRIMARY KEY, tr tier DEFAULT 'gold');"
        "CREATE INDEX idx_ta_tr ON t_a(tr);"
        "CREATE TABLE t_b (id INT PRIMARY KEY, trs tier[]);"
        "INSERT INTO t_a VALUES (1, 'gold'), (2, 'bronze');"
        "INSERT INTO t_b VALUES (1, ARRAY['gold', 'bronze']);"
        "ALTER TYPE tier ADD VALUE 'silver' BEFORE 'gold';"
        "ALTER TYPE tier RENAME VALUE 'gold' TO 'platinum';"
        "INSERT INTO t_a (id) VALUES (3);"
        "INSERT INTO t_a VALUES (4, 'silver');",
        "multi-table ALTER TYPE BEFORE + RENAME VALUE");
    CHECK_ROWS(db, "SELECT id, tr, enum_ordinal(tr) FROM t_a ORDER BY tr ASC, id ASC",
               "2,bronze,0;4,silver,1;1,platinum,2;3,platinum,2");
    CHECK_ROWS(db, "SELECT trs, enum_ordinal(trs[1]), enum_ordinal(trs[2]) FROM t_b WHERE id = 1",
               "[\"platinum\",\"bronze\"],2,0");

    /* 6. array_agg inside CTEs and correlated subqueries */
    CHECK_OK(db,
        "CREATE TABLE dept (id INT PRIMARY KEY, name TEXT);"
        "CREATE TABLE emp (id INT PRIMARY KEY, did INT, ename TEXT);"
        "INSERT INTO dept VALUES (1, 'eng'), (2, 'ops'), (3, 'empty');"
        "INSERT INTO emp VALUES (1, 1, 'alice'), (2, 1, 'bob'), (3, 2, 'carol');",
        "create dept/emp for CTE + correlated array_agg");
    CHECK_ROWS(db,
        "WITH agg AS (SELECT did, array_agg(ename) AS names FROM emp GROUP BY did) "
        "SELECT d.name, COALESCE(a.names, ARRAY[]) FROM dept d LEFT JOIN agg a ON d.id = a.did ORDER BY d.id",
        "eng,[\"alice\",\"bob\"];ops,[\"carol\"];empty,[]");
    CHECK_ROWS(db,
        "SELECT d.name, (SELECT array_agg(e.ename) FROM emp e WHERE e.did = d.id) FROM dept d ORDER BY d.id",
        "eng,[\"alice\",\"bob\"];ops,[\"carol\"];empty,NULL");

    /* 7. Adversarial / corrupt binary JSONB & ARRAY inputs (must NEVER crash, trap, or leak!) */
    CHECK_ROWS(db,
        "SELECT json_valid(X'', 4), json_valid(X'00', 4), json_valid(X'01', 4),"
        "       json_valid(X'01ff', 4), json_valid(X'01060501', 4), json_valid(X'0107ffff', 4),"
        "       json_valid(X'0105ff', 4), json_valid(X'01038080808080808080808080', 4)",
        "0,0,0,0,0,0,0,0");
    CHECK_ERR(db, "SELECT jsonb_extract(X'01ff', '$.a')", SQLITE_ERROR, "malformed JSON");
    CHECK_ERR(db, "SELECT CAST('[1, 2' AS INT[])", SQLITE_ERROR, "invalid JSON");
    CHECK_ERR(db, "SELECT CAST('123' AS INT[])", SQLITE_ERROR, "start with '['");
    CHECK_ERR(db, "SELECT CAST('[1,,2]' AS INT[])", SQLITE_ERROR, "invalid JSON");
    CHECK_ERR(db, "SELECT CAST('' AS INT[])", SQLITE_ERROR, "invalid JSON");

    /* Deeply nested JSON > 256 levels rejected cleanly without stack overflow */
    char deep_sql[1024];
    size_t dp = 0;
    dp += (size_t)snprintf(deep_sql + dp, sizeof(deep_sql) - dp, "SELECT jsonb('");
    for (int i = 0; i < 300; i++) deep_sql[dp++] = '[';
    for (int i = 0; i < 300; i++) deep_sql[dp++] = ']';
    snprintf(deep_sql + dp, sizeof(deep_sql) - dp, "')");
    CHECK_ERR(db, deep_sql, SQLITE_ERROR, "malformed JSON");

    /* Cold reopen verifies tricky_enum and multi-table ALTER TYPE persisted */
    CHECK(sqlite3_close(db) == SQLITE_OK, "close edges db");
    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "reopen edges db");
    CHECK_ROWS(db, "SELECT id, e, enum_ordinal(e) FROM te ORDER BY e ASC",
               "2,,0;3,it's ok,1;4,hello world,2;1,🚀rocket,3");
    CHECK_ROWS(db, "SELECT id, tr, enum_ordinal(tr) FROM t_a ORDER BY tr ASC, id ASC",
               "2,bronze,0;4,silver,1;1,platinum,2;3,platinum,2");
    CHECK(sqlite3_close(db) == SQLITE_OK, "close reopened edges db");
    unlink(path); unlink("/tmp/test_rich_edges.db-shm");
}

typedef struct {
    int tid;
    int count;
    uint8_t (*out)[16];
    int monotonic_ok;
} UuidV7ThreadArg;

static void *uuidv7_worker(void *arg) {
    UuidV7ThreadArg *a = (UuidV7ThreadArg *)arg;
    sqlite3 *db = NULL;
    if (sqlite3_open(":memory:", &db) != SQLITE_OK) return NULL;
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, "SELECT uuidv7()", -1, &st, NULL) != SQLITE_OK) {
        sqlite3_close(db);
        return NULL;
    }
    a->monotonic_ok = 1;
    for (int i = 0; i < a->count; i++) {
        if (sqlite3_step(st) != SQLITE_ROW || sqlite3_column_bytes(st, 0) != 16) {
            a->monotonic_ok = 0;
            break;
        }
        memcpy(a->out[i], sqlite3_column_blob(st, 0), 16);
        if (i > 0 && memcmp(a->out[i - 1], a->out[i], 16) >= 0) {
            a->monotonic_ok = 0;
        }
        sqlite3_reset(st);
    }
    sqlite3_finalize(st);
    sqlite3_close(db);
    return NULL;
}

static int cmp_uuid16(const void *a, const void *b) {
    return memcmp(a, b, 16);
}

typedef struct {
    const char *path;
    int tid;
    int iters;
    int ok_writes;
    int ok_reads;
    int unexpected_errs;
} RichMtArg;

static void *rich_mt_worker(void *arg) {
    RichMtArg *a = (RichMtArg *)arg;
    sqlite3 *db = NULL;
    if (sqlite3_open(a->path, &db) != SQLITE_OK) {
        a->unexpected_errs++;
        return NULL;
    }
    sqlite3_busy_timeout(db, 2000);
    for (int i = 0; i < a->iters; i++) {
        char sql[512];
        int id = a->tid * 1000 + i + 1;
        snprintf(sql, sizeof(sql),
                 "INSERT INTO mt_rich (id, u, ok, st, jb, arr) VALUES "
                 "(%d, uuidv7(), %s, '%s', '{\"t\":%d,\"i\":%d}', ARRAY[%d, %d]);",
                 id, (i & 1) ? "true" : "false",
                 (i % 2 == 0) ? "open" : "closed",
                 a->tid, i, a->tid, i);
        int rc = sqlite3_exec(db, sql, NULL, NULL, NULL);
        if (rc == SQLITE_OK) {
            a->ok_writes++;
        } else if (rc != SQLITE_BUSY && rc != SQLITE_BUSY_SNAPSHOT && rc != SQLITE_LOCKED) {
            a->unexpected_errs++;
        }

        sqlite3_stmt *st = NULL;
        rc = sqlite3_prepare_v2(db,
            "SELECT COUNT(*), array_length(array_agg(id)) FROM mt_rich WHERE ok = true AND arr @> ARRAY[0]",
            -1, &st, NULL);
        if (rc == SQLITE_OK) {
            int src = sqlite3_step(st);
            if (src == SQLITE_ROW || src == SQLITE_DONE) a->ok_reads++;
            else if (src != SQLITE_BUSY && src != SQLITE_BUSY_SNAPSHOT) a->unexpected_errs++;
            sqlite3_finalize(st);
        } else if (rc != SQLITE_BUSY && rc != SQLITE_BUSY_SNAPSHOT) {
            a->unexpected_errs++;
        }

        if (a->tid == 0 && i == 15) {
            int drc = sqlite3_exec(db, "ALTER TYPE mt_state ADD VALUE IF NOT EXISTS 'archived';", NULL, NULL, NULL);
            if (drc != SQLITE_OK && drc != SQLITE_BUSY && drc != SQLITE_BUSY_SNAPSHOT) a->unexpected_errs++;
        }
        if (a->tid == 1 && i == 25) {
            int drc = sqlite3_exec(db, "ALTER TABLE mt_rich ADD COLUMN note TEXT DEFAULT 'ok';", NULL, NULL, NULL);
            if (drc != SQLITE_OK && drc != SQLITE_BUSY && drc != SQLITE_BUSY_SNAPSHOT &&
                strstr(sqlite3_errmsg(db), "duplicate column") == NULL) {
                a->unexpected_errs++;
            }
        }
    }
    sqlite3_close(db);
    return NULL;
}

static void test_concurrency_and_tsan_stress(void) {
    printf("[12] Multi-threaded concurrency & TSan stress (4-thread UUIDv7 monotonicity + concurrent rich DML/DDL)\n");

    /* 1. 4 threads x 1000 concurrent uuidv7() -> strictly monotonic per thread & 4000/4000 globally unique */
    enum { NT = 4, PER_T = 1000 };
    uint8_t (*all_u)[16] = (uint8_t (*)[16])calloc(NT * PER_T, 16);
    CHECK(all_u != NULL, "alloc uuidv7 buffer");
    pthread_t ths[NT];
    UuidV7ThreadArg args[NT];
    for (int t = 0; t < NT; t++) {
        args[t].tid = t;
        args[t].count = PER_T;
        args[t].out = all_u + t * PER_T;
        args[t].monotonic_ok = 0;
        pthread_create(&ths[t], NULL, uuidv7_worker, &args[t]);
    }
    int all_mono = 1;
    for (int t = 0; t < NT; t++) {
        pthread_join(ths[t], NULL);
        if (!args[t].monotonic_ok) all_mono = 0;
    }
    CHECK(all_mono == 1, "all 4 threads produced strictly monotonic UUIDv7 sequences");
    qsort(all_u, NT * PER_T, 16, cmp_uuid16);
    int dupes = 0;
    for (int i = 1; i < NT * PER_T; i++) {
        if (memcmp(all_u[i - 1], all_u[i], 16) == 0) dupes++;
    }
    CHECK(dupes == 0, "all 4000 concurrent UUIDv7s are globally unique");
    free(all_u);

    /* 2. 4-thread concurrent rich-type DML + ALTER TYPE + ALTER TABLE ADD COLUMN under MVCC */
    const char *path = "/tmp/test_rich_mt.db";
    unlink(path); unlink("/tmp/test_rich_mt.db-shm");
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "open mt rich db");
    CHECK_OK(db,
        "CREATE TYPE mt_state AS ENUM ('open', 'closed');"
        "CREATE TABLE mt_rich (id INT PRIMARY KEY, u UUID, ok BOOLEAN, st mt_state, jb JSONB, arr INT[]);"
        "CREATE INDEX idx_mt_ok ON mt_rich(ok);"
        "CREATE INDEX idx_mt_st ON mt_rich(st);",
        "create mt_rich schema");

    RichMtArg margs[NT];
    for (int t = 0; t < NT; t++) {
        memset(&margs[t], 0, sizeof(margs[t]));
        margs[t].path = path;
        margs[t].tid = t;
        margs[t].iters = 40;
        pthread_create(&ths[t], NULL, rich_mt_worker, &margs[t]);
    }
    int tot_w = 0, tot_r = 0, tot_err = 0;
    for (int t = 0; t < NT; t++) {
        pthread_join(ths[t], NULL);
        tot_w += margs[t].ok_writes;
        tot_r += margs[t].ok_reads;
        tot_err += margs[t].unexpected_errs;
    }
    CHECK(tot_err == 0, "zero unexpected errors under 4-thread rich DML+DDL stress");
    CHECK(tot_w > 0 && tot_r > 0, "concurrent rich writers and readers made progress");
    CHECK_ROWS(db, "PRAGMA integrity_check;", "ok");
    CHECK(sqlite3_close(db) == SQLITE_OK, "close mt rich db");
    unlink(path); unlink("/tmp/test_rich_mt.db-shm");
}

/* Stored numbers follow the new column type, on STRICT tables too. */
static void test_alter_number_type(void) {
    printf("[13] ALTER COLUMN TYPE between INTEGER and REAL\n");
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK, "open db");
    CHECK_OK(db,
        "CREATE TABLE n(id INTEGER PRIMARY KEY, a INTEGER);"
        "CREATE INDEX n_a ON n(a);"
        "INSERT INTO n VALUES(1,5),(2,NULL),(3,'abc'),(4,x'01');"
        "ALTER TABLE n ALTER COLUMN a TYPE REAL;", "INTEGER to REAL");
    CHECK_ROWS(db, "SELECT typeof(a) FROM n ORDER BY id", "real;null;text;blob");
    CHECK_ROWS(db, "SELECT id FROM n INDEXED BY n_a WHERE a=5", "1");
    CHECK_OK(db, "INSERT INTO n VALUES(5,2.5);"
                 "ALTER TABLE n ALTER COLUMN a TYPE INTEGER;", "REAL to INTEGER");
    CHECK_ROWS(db, "SELECT typeof(a) FROM n ORDER BY id", "integer;null;text;blob;real");
    CHECK_ROWS(db, "PRAGMA integrity_check", "ok");
    CHECK_OK(db,
        "CREATE TABLE s(a INTEGER) STRICT; INSERT INTO s VALUES(5);"
        "ALTER TABLE s ALTER COLUMN a TYPE REAL;", "STRICT INTEGER to REAL");
    CHECK_ROWS(db, "SELECT typeof(a), a FROM s", "real,5.0");
    CHECK(sqlite3_close(db) == SQLITE_OK, "close db");
}

int main(void) {
    printf("=== Extended ALTER TABLE & Rich Types Suite ===\n");
    test_alter_drop_column();
    test_alter_column_type_default_notnull();
    test_alter_constraints_and_strict();
    test_alter_mvcc_and_replication();
    test_boolean_type();
    test_uuid_type();
    test_json_and_jsonb_type();
    test_enum_type();
    test_array_type();
    test_cross_feature_matrix();
    test_edge_cases_and_adversarial();
    test_concurrency_and_tsan_stress();
    test_alter_number_type();
    printf("===============================================\n");
    printf("Summary: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}
