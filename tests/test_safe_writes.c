/* Exercise checked write programs through both Bedrock and sqlite3. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "mvcc_sqlite.h"
#include "../sqlite/core_api.h"

#define CHECK(cond) do { if (!(cond)) { \
    fprintf(stderr, "%s:%d: %s failed\n", __FILE__, __LINE__, #cond); \
    exit(1); \
} } while (0)

static void exec_ok(sqlite3 *db, const char *sql) {
    int rc = sqlite3_exec(db, sql, NULL, NULL, NULL);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "%s\n%d %s\n", sql, rc, sqlite3_errmsg(db));
        exit(1);
    }
}

static void check_text(sqlite3 *db, const char *sql, const char *want) {
    sqlite3_stmt *s = NULL;
    CHECK(sqlite3_prepare_v2(db, sql, -1, &s, NULL) == SQLITE_OK);
    CHECK(sqlite3_step(s) == SQLITE_ROW);
    const char *got = (const char *)sqlite3_column_text(s, 0);
    if (!got || strcmp(got, want)) {
        fprintf(stderr, "%s\nwanted %s, got %s\n", sql, want, got ? got : "(null)");
        exit(1);
    }
    CHECK(sqlite3_step(s) == SQLITE_DONE);
    CHECK(sqlite3_finalize(s) == SQLITE_OK);
}

static void expression_limits(void) {
    enum { PLUS = 7, DIVIDE = 10, INTEGER = 26, COLUMN = 30, PARAM = 31 };
    const uint8_t pair[] = {3, 1, 1, 4, 5};
    SqlWriteExpr p = {0};
    CHECK(!mvcc_write_op(&p, PLUS, 0, 0));   /* Empty stack. */
    CHECK(!mvcc_write_op(&p, COLUMN, -1, 0));
    CHECK(!mvcc_write_op(&p, COLUMN, 64, 0));
    CHECK(!mvcc_write_op(&p, PARAM, 0, 0));
    CHECK(!mvcc_write_op(&p, 999, 0, 0));
    CHECK(mvcc_write_op(&p, COLUMN, 0, 0));
    CHECK(!mvcc_write_op(&p, PLUS, 0, 0));
    CHECK(mvcc_write_op(&p, COLUMN, 1, 0));
    CHECK(mvcc_write_test(&p, pair, sizeof pair, 1, -1, 2) == 0); /* Unfinished. */
    CHECK(mvcc_write_op(&p, PLUS, 0, 0));
    CHECK(mvcc_write_test(&p, pair, sizeof pair, 1, -1, 2) == 1);
    CHECK(mvcc_write_test(&p, pair, sizeof pair, -5, 0, 2) == 2); /* PK alias. */
    CHECK(mvcc_write_test(&p, pair, sizeof pair - 1, 1, -1, 2) == 0);
    CHECK(mvcc_write_test(&p, pair, sizeof pair, 1, -1, 65) == 0);
    CHECK(mvcc_write_test(&p, pair, sizeof pair, INT64_MAX, 0, 2) == 0);
    for (int i = 0; i < 4; ++i) {
        CHECK(mvcc_write_op(&p, INTEGER, 0, i));
        CHECK(mvcc_write_op(&p, PLUS, 0, 0));
    }
    CHECK(!mvcc_write_op(&p, INTEGER, 0, 1)); /* No instruction slot left. */
    CHECK(mvcc_write_test(&p, pair, sizeof pair, 1, -1, 2) == 1);
    p.count = UINT64_MAX;
    CHECK(mvcc_write_test(&p, pair, sizeof pair, 1, -1, 2) == 0);
    p = (SqlWriteExpr){0};
    CHECK(mvcc_write_op(&p, INTEGER, 0, 1));
    CHECK(mvcc_write_op(&p, INTEGER, 0, 0));
    CHECK(mvcc_write_op(&p, DIVIDE, 0, 0));
    CHECK(mvcc_write_test(&p, pair, sizeof pair, 1, -1, 2) == 0);
}

static void write_reads(void) {
    DbEngine *eng = mvcc_engine_new();
    const uint8_t name = 't';
    int t = mvcc_engine_create_table(eng, &name, 1, &name, 1);
    CHECK(t >= 0);
    TxState *tx = mvcc_tx_begin(eng, 0);
    BvTableMeta *table = mvcc_write_table_new(t, -1);
    CHECK(mvcc_write_table_column(table, 0, 0, SQLITE_NULL, 0, 0, &name, 0));
    CHECK(mvcc_write_table_column(table, 1, 0, SQLITE_TEXT, 0, 0, (const uint8_t *)"alt", 3));
    SqlWriteReader *reader = mvcc_write_reader(table);
    SqlWriteView view = {0};
    uint8_t data[516] = {3, 0x88, 0x0c}; /* A 512-byte BLOB and an omitted ALTER column. */
    for (size_t i = 3; i < sizeof data; ++i) data[i] = (uint8_t)(i * 13);
    CHECK(mvcc_write_present(tx, t, 9) == 0);
    CHECK(mvcc_tx_read_key_count(tx) == 1);
    CHECK(mvcc_tx_put(tx, t, 1, data, 515) == 0);
    data[2] = 0x0e; /* 513-byte BLOB */
    CHECK(mvcc_tx_put(tx, t, 2, data, 516) == 0);
    CHECK(mvcc_write_fetch(reader, tx, 1, &view) == 1);
    CHECK(view.width == 2 && view.id == 1 && view.cells[0].value.len == 512);
    CHECK(view.cells[1].value.len == 3 && view.cells[1].value.tag == SQLITE_TEXT);
    CHECK(!memcmp((uint8_t *)view.slab.data.ptr + view.cells[1].value.off, "alt", 4));
    CHECK(mvcc_write_fetch(reader, tx, 2, &view) == 1);
    uint64_t version;
    CHECK(mvcc_tx_commit(eng, tx, &version) == 0);
    mvcc_tx_free(tx);
    CHECK(view.cells[0].value.len == 513 && view.cells[0].value.tag == SQLITE_BLOB);
    CHECK(!memcmp((uint8_t *)view.slab.data.ptr + view.cells[0].value.off, data + 3, 513));

    tx = mvcc_tx_begin(eng, 0);
    CHECK(mvcc_write_fetch(reader, tx, 1, &view) == 1 && view.cells[0].value.len == 512);
    CHECK(mvcc_write_fetch(reader, tx, 2, &view) == 1 && view.cells[0].value.len == 513);
    CHECK(mvcc_tx_read_key_count(tx) == 2);
    /* Encode records and compound keys directly from the same snapshot.
     * A bad second span must leave both writes incomplete. */
    SqlWriteIndexes *plan = mvcc_indexes_new(1);
    const int32_t cols[] = {0, 1};
    const uint8_t coll[] = {0, 1};
    const bool desc[] = {false, true};
    CHECK(mvcc_indexes_bind(plan, 1, cols, coll, desc, 2, false, true));
    view.id = 3;
    view.width = 65;
    CHECK(mvcc_write_view(tx, t, &view) == -SQLITE_CORRUPT);
    CHECK(!mvcc_indexes_view(plan, &view, false, false));
    view.width = 1;
    CHECK(!mvcc_indexes_view(plan, &view, false, false));
    view.width = 2;
    view.cells[1].value.len = UINT64_MAX;
    CHECK(mvcc_write_view(tx, t, &view) == -SQLITE_CORRUPT);
    CHECK(!mvcc_indexes_view(plan, &view, false, false));
    view.cells[1].value.len = 3;
    uint64_t off = view.cells[1].value.off;
    view.cells[1].value.off = UINT64_MAX;
    CHECK(mvcc_write_view(tx, t, &view) == -SQLITE_CORRUPT && !mvcc_tx_write_count(tx));
    CHECK(!mvcc_indexes_view(plan, &view, false, false));
    CHECK(mvcc_indexes_apply(plan, tx, false) < 0 && !mvcc_tx_idx_write_count(tx));
    view.cells[1].value.off = off;
    CHECK(!mvcc_write_view(tx, t, &view));
    CHECK(mvcc_indexes_view(plan, &view, true, false));
    CHECK(mvcc_indexes_view(plan, &view, false, false));
    CHECK(mvcc_indexes_changes(plan));
    CHECK(!mvcc_indexes_apply(plan, tx, true) && !mvcc_indexes_apply(plan, tx, false));
    CHECK(!mvcc_tx_idx_write_count(tx));
    mvcc_indexes_free(plan);
    SqlCascade *cascade = mvcc_cascade_new(coll, coll, 2, 2);
    SqlFkTarget terms = {.width = 2, .cols = {0, 1}};
    SqlWriteView empty = {0};
    CHECK(!mvcc_cascade_views(cascade, &terms, &view, &empty, 1));
    view.cells[0].value.off = UINT64_MAX;
    CHECK(!mvcc_cascade_views(cascade, &terms, &view, NULL, 0));
    CHECK(mvcc_cascade_count(cascade) < 0);
    CHECK(mvcc_write_fetch(reader, tx, 3, &view) == 1);
    CHECK(mvcc_cascade_views(cascade, &terms, &view, &view, 1));
    CHECK(mvcc_cascade_views(cascade, &terms, &view, NULL, 0));
    CHECK(mvcc_cascade_count(cascade) == 1);
    mvcc_cascade_free(cascade);
    CHECK(mvcc_write_fetch(reader, tx, 3, &view) == 1 && view.cells[0].value.len == 513);
    CHECK(!memcmp((uint8_t *)view.slab.data.ptr + view.cells[1].value.off, "alt", 4));
    CHECK(mvcc_tx_delete(tx, t, 2) == 0);
    CHECK(!memcmp((uint8_t *)view.slab.data.ptr + view.cells[0].value.off, data + 3, 513));
    CHECK(mvcc_write_fetch(reader, tx, 2, &view) == 0 && !view.width);
    CHECK(mvcc_write_present(tx, t, 2) == 0);
    CHECK(mvcc_write_present(tx, t, 1) == 1);
    CHECK(mvcc_tx_put(tx, t, 2, data, 515) == 0);
    CHECK(mvcc_write_fetch(reader, tx, 2, &view) == -11 && !view.width);
    mvcc_write_reader_free(reader, &view);
    mvcc_tx_free(tx);
    mvcc_engine_free(eng);
}

static void write_records(void) {
    DbEngine *eng = mvcc_engine_new();
    const uint8_t name = 't';
    int t = mvcc_engine_create_table(eng, &name, 1, &name, 1);
    CHECK(t >= 0);
    TxState *tx = mvcc_tx_begin(eng, 0);
    SqlWriteRecord rec = {0};
    CHECK(mvcc_write_start(&rec, 65) < 0);
    CHECK(mvcc_write_finish(tx, t, 1, &rec) < 0);
    rec.cells[0] = (BvCell){.tag = SQLITE_TEXT, .len = UINT64_MAX};
    CHECK(mvcc_write_start(&rec, 1) == -SQLITE_TOOBIG);

    /* All slots active, with each serial type and the header length itself
       occupying two bytes. Fill in reverse order from disjoint byte ranges. */
    uint8_t data[64][60];
    for (int i = 0; i < 64; ++i) {
        memset(data[i], i, sizeof data[i]);
        rec.cells[i] = (BvCell){.tag = i % 2 ? SQLITE_TEXT : SQLITE_BLOB, .len = sizeof data[i]};
    }
    CHECK(mvcc_write_start(&rec, 64) == 0 && rec.pending == UINT64_MAX);
    CHECK(!mvcc_write_bind(&rec, 64, data[0], 60));
    CHECK(!mvcc_write_bind(&rec, 0, data[0], 59));
    CHECK(mvcc_write_finish(tx, t, 1, &rec) < 0 && !mvcc_tx_write_count(tx));
    for (int i = 63; i >= 0; --i) {
        CHECK(mvcc_write_bind(&rec, i, data[i], 60));
        CHECK(!mvcc_write_bind(&rec, i, data[i], 60));
    }
    CHECK(!rec.pending && mvcc_write_finish(tx, t, 1, &rec) == 0);
    CHECK(mvcc_write_finish(tx, t, 1, &rec) < 0 && mvcc_tx_write_count(tx) == 1);
    uint8_t out[4096];
    uint64_t len;
    CHECK(mvcc_tx_get(tx, t, 1, out, sizeof out, &len) == 1);
    CHECK(len == 130 + sizeof data && out[0] == 0x81 && out[1] == 2);
    CHECK(!memcmp(out + 130, data, sizeof data));
    CHECK(mvcc_rec_col_count(out, len) == 64);

    /* Empty and missing payloads still have distinct serial types. */
    const int32_t tags[] = {SQLITE_NULL,SQLITE_INTEGER,SQLITE_TEXT,SQLITE_BLOB,SQLITE_TEXT};
    const int64_t ints[] = {0,1,0,0,0};
    const double reals[5] = {0};
    const uint64_t offs[] = {0,0,0,0,10}, lens[] = {0,0,0,1,8};
    const uint8_t expect[] = {6,0,9,13,14,13,'t'};
    CHECK(mvcc_rec_encode_cols(tags, ints, reals, &name, 1, offs, lens, 5, out, 6, &len) == -2);
    CHECK(len == sizeof expect);
    CHECK(mvcc_rec_encode_cols(tags, ints, reals, &name, 1, offs, lens, 5, out, len, &len) == 0);
    CHECK(len == sizeof expect && !memcmp(out, expect, len));
    CHECK(mvcc_tx_put_cols(tx, t, 2, tags, ints, reals, &name, 1, offs, lens, 5) == 0);
    CHECK(mvcc_tx_get(tx, t, 2, out, sizeof out, &len) == 1);
    CHECK(len == sizeof expect && !memcmp(out, expect, len));
    mvcc_tx_free(tx);
    mvcc_engine_free(eng);
}

static void check_constraints(void) {
    enum { STRICT_INT = 1, STRICT_REAL = 3, IGNORE = 1, REPLACE = 2 };
    const SqlWriteColumn cols[] = {
        {SQLITE_NULL, STRICT_INT, false, true},
        {SQLITE_TEXT, STRICT_REAL, true, false}
    };
    uint64_t i = 0;
    CHECK(mvcc_write_check(cols, 2, true, false, true, IGNORE, &i) == SQLITE_CONSTRAINT_DATATYPE);
    CHECK(i == 1);
    CHECK(mvcc_write_check(cols, 2, true, true, true, IGNORE, &i) == 1000);
    CHECK(mvcc_write_check(cols, 2, true, true, false, IGNORE, &i) == 0);
    CHECK(mvcc_write_check(cols, 2, false, false, true, REPLACE, &i) == SQLITE_CONSTRAINT_NOTNULL);
    CHECK(i == 0);
    CHECK(!mvcc_write_unchanged(SQLITE_NULL, 0, 0, true, REPLACE));
    CHECK(mvcc_write_unchanged(SQLITE_NULL, 0, 0, false, REPLACE));
    CHECK(mvcc_write_unchanged(SQLITE_FLOAT, 0.0, 4, false, REPLACE));
    CHECK(!mvcc_write_unchanged(SQLITE_FLOAT, -0.0, 4, false, REPLACE));
    CHECK(mvcc_write_unchanged(SQLITE_FLOAT, -0.0, 0, false, REPLACE));
    const uint8_t s[] = {'a',0,'b'}, t[] = {'a',0,'c'};
    CHECK(!mvcc_write_equal(SQLITE_TEXT,0,0,s,3, SQLITE_TEXT,0,0,t,3));
    CHECK(!mvcc_write_equal(SQLITE_TEXT,0,0,s,3, SQLITE_BLOB,0,0,s,3));
    CHECK(mvcc_write_equal(SQLITE_BLOB,0,0,s,2, SQLITE_BLOB,0,0,t,2));
    CHECK(!mvcc_write_equal(SQLITE_FLOAT,0,0.,s,0, SQLITE_FLOAT,0,-0.,t,0));

    SqlWriteConflicts *hits = mvcc_conflicts_new();
    const int32_t c1[] = {0,63}, c2[] = {63,0}, bad[] = {-1,0}, c3[] = {2,3};
    CHECK(mvcc_write_cols_equal(c1,c2,2));
    CHECK(!mvcc_write_cols_equal(c1,bad,2));
    CHECK(!mvcc_conflict_index(hits, 1, bad, 2));
    CHECK(mvcc_conflict_index(hits, 2, c1, 2));
    CHECK(mvcc_conflict_index(hits, 3, c3, 2));
    CHECK(mvcc_conflict_index(hits, 4, c2, 2));
    int64_t id = 0;
    CHECK(mvcc_conflict_next(hits, c2, 2, &i, &id) && id == 2);
    CHECK(mvcc_conflict_next(hits, c2, 2, &i, &id) && id == 4);
    CHECK(!mvcc_conflict_next(hits, c2, 2, &i, &id));
    i = 0;
    CHECK(mvcc_conflict_next(hits, c1, 0, &i, &id) && id == 2);
    CHECK(mvcc_conflict_next(hits, c1, 0, &i, &id) && id == 3);
    for (id = 5; id <= 130; ++id) CHECK(mvcc_conflict_index(hits, id, c1, 1));
    CHECK(mvcc_conflicts_count(hits) == 129);
    for (int expected = 5; expected <= 130; ++expected)
        CHECK(mvcc_conflict_next(hits, c1, 1, &i, &id) && id == expected);
    CHECK(!mvcc_conflict_next(hits, c1, 1, &i, &id));
    i = UINT64_MAX;
    CHECK(!mvcc_conflict_next(hits, c1, 0, &i, &id));
    mvcc_conflicts_free(hits);
}

static void upsert_clauses(sqlite3 *db) {
    exec_ok(db, "CREATE TABLE up(id INTEGER PRIMARY KEY, a TEXT, b INT NOT NULL, "
                "c REAL UNIQUE, d TEXT AS (a||b), UNIQUE(a,b)) STRICT;"
                "INSERT INTO up(id,a,b,c) VALUES (1,'a',1,3.5),(2,'b',2,4.5);"
                "INSERT INTO up(id,a,b,c) VALUES (1,'b',2,3.5)"
                " ON CONFLICT(id) WHERE id=7 DO NOTHING"
                " ON CONFLICT(b,a) DO UPDATE SET b=9"
                " ON CONFLICT DO UPDATE SET b=8");
    check_text(db, "SELECT d FROM up WHERE id=2", "b9");
    check_text(db, "SELECT d FROM up WHERE id=1", "a1");
    exec_ok(db, "INSERT OR IGNORE INTO up(id,a,b,c) VALUES(1,'b',NULL,4.5)"
                " ON CONFLICT DO UPDATE SET b=42");
    check_text(db, "SELECT d FROM up WHERE id=1", "a1");
    check_text(db, "PRAGMA integrity_check", "ok");
}

static void upsert_candidates(sqlite3 *db) {
    exec_ok(db, "CREATE TABLE ou(id INTEGER PRIMARY KEY,a TEXT COLLATE NOCASE UNIQUE,"
                "b INT CHECK(b<>-1),raw BLOB,g TEXT AS (a||b));"
                "INSERT INTO ou(id,a,b,raw) VALUES(1,'one',1,zeroblob(513)),(2,'two',2,X'000100');"
                "ALTER TABLE ou ADD COLUMN note TEXT DEFAULT 'later'; CREATE INDEX oug ON ou(g);"
                "INSERT INTO ou(id,a,b,raw) VALUES(1,'foo',10,zeroblob(4097)),(9,'TWO',20,X'33')"
                " ON CONFLICT(id) DO UPDATE SET b=0,b=excluded.b+b,note=g,raw=excluded.raw"
                " ON CONFLICT(a) DO UPDATE SET id=excluded.id+10,b=b+5");
    check_text(db, "SELECT g||':'||note||':'||length(raw) FROM ou WHERE id=1", "one11:one1:4097");
    check_text(db, "SELECT g||':'||note||':'||hex(raw) FROM ou WHERE id=19", "two7:later:000100");
    /* BEFORE and CHECK can reject the update before its rowid is validated. */
    exec_ok(db, "CREATE TRIGGER oui BEFORE UPDATE OF b ON ou WHEN new.b=12"
                " BEGIN SELECT raise(ignore); END;"
                "INSERT INTO ou(id,a,b) VALUES(1,'foo',10) ON CONFLICT(id) DO UPDATE SET id=NULL,b=12");
    CHECK(sqlite3_changes(db) == 0);
    CHECK(sqlite3_exec(db, "INSERT INTO ou(id,a,b) VALUES(1,'foo',10)"
                          " ON CONFLICT(id) DO UPDATE SET id=NULL,b=-1",
                       NULL, NULL, NULL) == SQLITE_CONSTRAINT);
    CHECK(sqlite3_exec(db, "INSERT INTO ou(id,a,b) VALUES(1,'foo',10)"
                          " ON CONFLICT(id) DO UPDATE SET id=NULL,b=11",
                       NULL, NULL, NULL) == SQLITE_MISMATCH);
    check_text(db, "SELECT id FROM ou INDEXED BY oug WHERE g='one11'", "1");
    check_text(db, "PRAGMA integrity_check", "ok");
}

static void proposed_rows(void) {
    SqlWriteView view = {0};
    SqlWriteRows *rows = mvcc_write_rows_new(2,2);
    uint8_t bytes[] = {'a',0,'b'};
    CHECK(mvcc_write_rows_value(rows, SQLITE_BLOB, 7, 0, 0, bytes, 3));
    bytes[0] = 'z';
    CHECK(!mvcc_write_rows_end(rows, 11) && !mvcc_write_rows_seal(rows, &view));
    CHECK(mvcc_write_rows_value(rows, SQLITE_INTEGER, 0, 42, 0, bytes, 0));
    CHECK(!mvcc_write_rows_value(rows, SQLITE_NULL, 0, 0, 0, bytes, 0));
    CHECK(mvcc_write_rows_end(rows, 11));
    CHECK(mvcc_write_rows_value(rows, SQLITE_TEXT, 'J', 0, 0, bytes, 0));
    CHECK(mvcc_write_rows_value(rows, SQLITE_NULL, 0, 0, 0, bytes, 0));
    CHECK(mvcc_write_rows_end(rows, 12));
    CHECK(!mvcc_write_rows_get(rows, 1, &view));
    CHECK(mvcc_write_rows_seal(rows, &view));
    CHECK(!mvcc_write_rows_seal(rows, &view));
    CHECK(!mvcc_write_rows_value(rows, SQLITE_NULL, 0, 0, 0, bytes, 0));
    CHECK(!mvcc_write_rows_get(rows, UINT64_MAX, &view));
    CHECK(mvcc_write_rows_get(rows, 0, &view) && view.id == 11);
    const uint8_t *blob = (const uint8_t *)view.slab.data.ptr + view.cells[0].value.off;
    CHECK(view.cells[0].value.len == 3 && view.cells[0].subtype == 7);
    CHECK(view.cells[1].value.ival == 42);
    CHECK(mvcc_write_rows_get(rows, 1, &view) && view.id == 12);
    CHECK(view.cells[0].value.len == 0 && view.cells[0].subtype == 'J');
    CHECK(!memcmp(blob, "a\0b", 4)); /* Still pinned after advancing. */
    mvcc_write_rows_free(rows, &view);
    CHECK(!view.slab.data.ptr);

    rows = mvcc_write_rows_new(65,1);
    CHECK(!mvcc_write_rows_value(rows, SQLITE_NULL, 0, 0, 0, bytes, 0));
    CHECK(!mvcc_write_rows_seal(rows, &view));
    mvcc_write_rows_free(rows, &view);
}

static void cascade_candidates(void) {
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK);
    exec_ok(db, "PRAGMA foreign_keys=ON;"
                "CREATE TABLE p(k INT UNIQUE,v TEXT COLLATE nocase,UNIQUE(k,v)) STRICT;"
                "CREATE TABLE c(id INTEGER PRIMARY KEY,a TEXT DEFAULT ('D'||'0'),b INT DEFAULT (40+2),"
                " tag TEXT AS (a||b) STORED,t TEXT AS (lower(tag)) VIRTUAL,payload BLOB,"
                " FOREIGN KEY(b,a) REFERENCES p(k,v) ON UPDATE CASCADE ON DELETE SET DEFAULT) STRICT;"
                "CREATE INDEX ci ON c(t,b); CREATE TABLE audit(o TEXT,n TEXT);"
                "CREATE TRIGGER ct AFTER UPDATE OF b ON c BEGIN INSERT INTO audit VALUES(old.tag,new.tag); END;"
                "INSERT INTO p VALUES(42,'D0'),(1,'a'),(2,'b');"
                "INSERT INTO c(id,a,b,payload) VALUES(1,'A',1,zeroblob(704)),(2,'a',1,x'00ff'),"
                "(3,'B',2,zeroblob(384));"
                "UPDATE p SET k=k+10,v='P'||k WHERE k<10");
    check_text(db, "SELECT count(*) FROM c INDEXED BY ci WHERE t='p111'", "2");
    exec_ok(db, "DELETE FROM p WHERE k=11");
    check_text(db, "SELECT count(*) FROM audit WHERE o='P111' AND n='D042'", "2");
    check_text(db, "SELECT length(payload) FROM c WHERE id=1", "704");
    check_text(db, "SELECT count(*) FROM c INDEXED BY ci WHERE t='d042'", "2");
    check_text(db, "SELECT t FROM c WHERE id=3", "p212");
    exec_ok(db, "CREATE TABLE kp(x TEXT COLLATE nocase UNIQUE);"
                "CREATE TABLE kc(i INTEGER PRIMARY KEY REFERENCES kp(x) ON UPDATE CASCADE);"
                "INSERT INTO kp VALUES('15'); INSERT INTO kc VALUES(15); UPDATE kp SET x='18'");
    CHECK(sqlite3_exec(db, "UPDATE kp SET x='bad'", NULL, NULL, NULL) == SQLITE_MISMATCH);
    check_text(db, "SELECT i FROM kc", "18");
    check_text(db, "PRAGMA integrity_check", "ok");
    CHECK(sqlite3_close(db) == SQLITE_OK);
}

static void cascade_keys(sqlite3 *db) {
    exec_ok(db, "PRAGMA foreign_keys=ON;"
                "CREATE TABLE parent(id INTEGER PRIMARY KEY,k INT,s TEXT COLLATE NOCASE,"
                "b BLOB,UNIQUE(k,s));"
                "CREATE TABLE child(id INTEGER PRIMARY KEY,key TEXT,name TEXT,"
                " FOREIGN KEY(name,key) REFERENCES parent(s,k) ON UPDATE CASCADE);"
                "CREATE TABLE log(id INT);"
                "CREATE TRIGGER note AFTER UPDATE ON child BEGIN INSERT INTO log VALUES(new.id);END;"
                "INSERT INTO parent VALUES(1,1,'Tea',zeroblob(6000)),(2,2,'TEA',x'00'),"
                "(3,3,'Coffee',NULL),(4,NULL,'Lemon',x'ff');"
                "INSERT INTO child VALUES(1,'01','tea'),(2,'2','tea'),(3,'3','coffee'),"
                "(4,NULL,'Lemon'),(5,'1','TEA');"
                "UPDATE parent SET k=CASE WHEN k<3 THEN 3-k ELSE k END,s=lower(s)");
    check_text(db, "SELECT group_concat(key,',') FROM (SELECT key FROM child ORDER BY id)", "2,1,3,2");
    check_text(db, "SELECT group_concat(id,',') FROM log", "1,2,5");
    /* Skip an unchanged parent before the two swapped NO ACTION keys. */
    exec_ok(db, "CREATE TABLE fixed(s TEXT, k INTEGER,FOREIGN KEY(s,k) REFERENCES parent(s,k));"
                "INSERT INTO fixed VALUES('TEA',2),('tea',1),('coffee',3);"
                "SAVEPOINT swap; UPDATE parent SET id=id+20 WHERE id IN (1,2);"
                "UPDATE parent SET k=CASE WHEN k<3 THEN 3-k ELSE k END;"
                "UPDATE parent SET k=CASE WHEN k<3 THEN 3-k ELSE k END");
    CHECK(sqlite3_exec(db, "UPDATE parent SET k=5 WHERE k=1", NULL, NULL, NULL) == SQLITE_CONSTRAINT);
    check_text(db, "SELECT count(*) FROM fixed", "3");
    exec_ok(db, "ROLLBACK TO swap; RELEASE swap; DROP TABLE fixed");
    check_text(db, "SELECT length(b) FROM parent WHERE k=2", "6000");
    CHECK(sqlite3_exec(db, "UPDATE parent SET k=1", NULL, NULL, NULL) != SQLITE_OK);
    check_text(db, "SELECT count(*) FROM log", "3");
    check_text(db, "PRAGMA integrity_check", "ok");
    exec_ok(db, "DROP TABLE child; DROP TABLE parent; DROP TABLE log; PRAGMA foreign_keys=OFF");
}

static void returning_rows(sqlite3 *db) {
    exec_ok(db, "CREATE TABLE rr(id INTEGER PRIMARY KEY,a TEXT,b BLOB,y INT AS (length(b)) VIRTUAL)");
    sqlite3_stmt *s = NULL;
    const char *sql = "INSERT INTO rr VALUES(1,?1,?2)"
                      " ON CONFLICT(id) DO UPDATE SET a=excluded.a, b=excluded.b"
                      " RETURNING *, RR.*, id AS X, rr.b, id+3, (SELECT 2)";
    CHECK(sqlite3_prepare_v2(db, sql, -1, &s, NULL) == SQLITE_OK);
    const char *names[] = {"id", "a", "b", "y", "id", "a", "b", "y", "X", "b", "id+3", "(SELECT 2)"};
    for (int i = 0; i < 3; ++i) {
        char text[] = {'x', 0, (char)('a' + i)};
        unsigned char blob[] = {0, 255, 2, 0};
        int n = i == 1 ? 0 : 4;
        CHECK(sqlite3_bind_text(s, 1, text, 3, SQLITE_STATIC) == SQLITE_OK);
        CHECK(sqlite3_bind_blob(s, 2, blob, n, SQLITE_STATIC) == SQLITE_OK);
        CHECK(sqlite3_step(s) == SQLITE_ROW);
        CHECK(sqlite3_column_count(s) == 12);
        for (int k = 0; k < 12; ++k) CHECK(!strcmp(sqlite3_column_name(s, k), names[k]));
        for (int k = 0; k <= 4; k += 4) {
            CHECK(sqlite3_column_int(s, k) == 1);
            CHECK(sqlite3_column_bytes(s, k+1) == 3);
            CHECK(!memcmp(sqlite3_column_text(s, k+1), text, 3));
            CHECK(sqlite3_column_type(s, k+2) == SQLITE_BLOB);
            CHECK(sqlite3_column_bytes(s, k+2) == n);
            if (n) CHECK(!memcmp(sqlite3_column_blob(s, k+2), blob, n));
            CHECK(sqlite3_column_int(s, k+3) == n);
        }
        CHECK(sqlite3_column_int(s, 8) == 1 && sqlite3_column_bytes(s, 9) == n);
        CHECK(sqlite3_column_int(s, 10) == 4 && sqlite3_column_int(s, 11) == 2);
        CHECK(sqlite3_step(s) == SQLITE_DONE);
        CHECK(sqlite3_reset(s) == SQLITE_OK);
        CHECK(sqlite3_clear_bindings(s) == SQLITE_OK);
    }
    CHECK(sqlite3_finalize(s) == SQLITE_OK);
    CHECK(sqlite3_exec(db, "UPDATE rr SET a='q' RETURNING *,bad.*", NULL, NULL, NULL) == SQLITE_ERROR);
    CHECK(!strcmp(sqlite3_errmsg(db), "no such table: bad"));
    /* Discard both a previously completed row and the partially populated
       second row when an explicit expression fails after star expansion. */
    CHECK(sqlite3_exec(db, "INSERT INTO rr VALUES(2,'y',x''),(3,'z',x'00')"
                           " RETURNING *,a||'abc',CASE WHEN id=3 THEN abs(-9223372036854775808) ELSE id END",
                       NULL, NULL, NULL) == SQLITE_ERROR);
    CHECK(!strcmp(sqlite3_errmsg(db), "integer overflow"));
    check_text(db, "SELECT count(*) FROM rr", "1");
    check_text(db, "UPDATE rr SET b=x'CAFE' RETURNING hex(b),rr.*", "CAFE");
    check_text(db, "DELETE FROM rr RETURNING hex(a),*,rr.*", "780063");
    exec_ok(db, "DROP TABLE rr");
}

static void insert_candidates(sqlite3 *db) {
    exec_ok(db, "CREATE TABLE cg(id INTEGER PRIMARY KEY AUTOINCREMENT, x TEXT NOT NULL DEFAULT (upper('a')),"
                "y TEXT AS (z||'b') STORED, z TEXT AS (x||'a') VIRTUAL,"
                "a INT DEFAULT (length('d')), b BLOB DEFAULT (zeroblob(75))) STRICT;"
                "CREATE TABLE cg_log(id,y,z,a,n);"
                "CREATE TRIGGER cg_tr AFTER INSERT ON cg BEGIN"
                " INSERT INTO cg_log VALUES(new.id,new.y,new.z,new.a,length(new.b)); END");
    check_text(db, "INSERT INTO cg DEFAULT VALUES RETURNING id||':'||x||':'||y||':'||z||':'||a||':'||length(b)",
               "1:A:Aab:Aa:1:75");
    exec_ok(db, "INSERT OR REPLACE INTO cg(x,x) VALUES('q',NULL),('d','7');"
                "INSERT INTO cg(x,a) SELECT x,a FROM cg ORDER BY id");
    check_text(db, "SELECT group_concat(y,':') FROM (SELECT y FROM cg_log ORDER BY id)",
               "Aab:Aab:7ab:Aab:Aab:7ab");
    check_text(db, "INSERT INTO cg(x) VALUES(json_object('v',1)) RETURNING json_array(x)", "[{\"v\":1}]");
    CHECK(sqlite3_exec(db, "INSERT INTO cg(x,a) VALUES('f','bad') RETURNING *",
                       NULL, NULL, NULL) == SQLITE_CONSTRAINT);
    CHECK(!strcmp(sqlite3_errmsg(db), "cannot store TEXT value in INT column cg.a"));
    check_text(db, "SELECT count(*) FROM cg", "7");
    /* The dependent expression would overflow if evaluated before the
       earlier STRICT error was reported. */
    exec_ok(db, "CREATE TABLE reject(a INT,z INT AS ('bad') STORED,"
                "y INT AS (abs(-9223372036854775808)+z) VIRTUAL) STRICT");
    CHECK(sqlite3_exec(db, "INSERT INTO reject VALUES(1)", NULL, NULL, NULL) == SQLITE_CONSTRAINT);
    CHECK(!strcmp(sqlite3_errmsg(db), "cannot store TEXT value in INT column reject.z"));
    CHECK(sqlite3_exec(db, "INSERT INTO reject VALUES('x')", NULL, NULL, NULL) == SQLITE_CONSTRAINT);
    CHECK(!strcmp(sqlite3_errmsg(db), "cannot store TEXT value in INT column reject.a"));
    exec_ok(db, "DROP TABLE reject; DROP TABLE cg; DROP TABLE cg_log");
}

static void staged_values(sqlite3 *db) {
    exec_ok(db, "CREATE TABLE vals(id INTEGER PRIMARY KEY, q INT DEFAULT 7, b BLOB DEFAULT x'00',"
                " t TEXT AS (q||'!') STORED);"
                "INSERT INTO vals DEFAULT VALUES;"
                "INSERT INTO vals(q,b) VALUES((SELECT count(*) FROM vals),zeroblob(1732)),"
                "((SELECT count(*) FROM vals),x'')");
    check_text(db, "SELECT group_concat(t||length(b),',') FROM "
                   "(SELECT * FROM vals ORDER BY id)", "7!1,1!1732,1!0");
    CHECK(sqlite3_exec(db, "INSERT INTO vals(q,b) VALUES (99,zeroblob(7111)),"
                           "(abs(-9223372036854775808),x'01')", NULL, NULL, NULL) == SQLITE_ERROR);
    check_text(db, "SELECT count(*) FROM vals", "3");
    exec_ok(db, "INSERT INTO vals(q,b) SELECT q,b FROM vals ORDER BY id DESC");
    check_text(db, "SELECT length(b) FROM vals WHERE id=5", "1732");
    /* Error order follows execution. A later short row cannot mask an
     * earlier expression error or commit a previously staged value. */
    CHECK(sqlite3_exec(db, "INSERT INTO vals(q,b) VALUES(abs(-9223372036854775808),X'04'),(1)",
                       NULL, NULL, NULL) == SQLITE_ERROR);
    CHECK(!strcmp(sqlite3_errmsg(db), "integer overflow"));
    CHECK(sqlite3_exec(db, "INSERT INTO vals(q,b) VALUES(1,zeroblob(8192)),(1)",
                       NULL, NULL, NULL) == SQLITE_ERROR);
    CHECK(!strcmp(sqlite3_errmsg(db), "table vals has 2 columns but 1 values were supplied"));
    check_text(db, "SELECT count(*) FROM vals", "6");
    exec_ok(db, "CREATE TABLE subtypes(x,y)");
    check_text(db, "INSERT INTO subtypes VALUES(json('[1]'),json('[2]')) RETURNING json_array(x,y)",
               "[[1],[2]]");
    check_text(db, "UPDATE subtypes SET x=json('[4]'),y=json('[3]') RETURNING json_array(x,y)",
               "[[4],[3]]");
    exec_ok(db, "DROP TABLE subtypes");
    check_text(db, "PRAGMA integrity_check", "ok");
}

static void target_plans(void) {
    SqlTargetMeta meta[64] = {0};
    SqlWriteTargets t = {0};
    const int32_t ids[] = {63,0}, duplicate[] = {1,1}, bad[] = {0,-1};
    const int32_t star = -1;
    int32_t out[64];
    meta[63].affinity = 3;
    meta[62].generated = true;
    CHECK(!mvcc_write_targets(&t, meta, 64, -1, false, ids, 0, true));
    CHECK(t.count == 63 && t.input[62] == -1 && t.input[63] == 62 && t.cols[62] == 63);
    CHECK(mvcc_write_project(&t, &star, 1, 63, -1, out, 64) == 1);
    CHECK(out[62] == -1 && out[63] == 62);
    const int32_t generated = 62;
    CHECK(mvcc_write_targets(&t, meta, 64, -1, false, &generated, 1, false) == 2);
    CHECK(mvcc_write_targets(&t, meta, 64, -1, false, bad, 2, false) == 1 && t.count == 1);
    CHECK(!mvcc_write_targets(&t, meta, 64, -1, false, ids, 1, false));
    CHECK(t.mask == (UINT64_C(1) << 63) && t.int_edit);
    const uint8_t coll = 0;
    const bool desc = false;
    SqlWriteIndexes *plan = mvcc_indexes_new(2);
    CHECK(mvcc_indexes_bind(plan, 1, &ids[1], &coll, &desc, 1, true, true));
    CHECK(mvcc_indexes_bind(plan, 2, &generated, &coll, &desc, 1, true, true));
    CHECK(mvcc_indexes_targets(plan, &t) && t.changes_unique);
    CHECK(mvcc_indexes_start(plan, false, 1, false) == generated);
    CHECK(!mvcc_indexes_targets(plan, &t));
    mvcc_indexes_free(plan);
    CHECK(!mvcc_write_targets(&t, meta, 64, 0, false, duplicate, 2, false));
    CHECK(!t.distinct && t.cols[0] == 1 && t.cols[1] == 1);
    CHECK(!mvcc_write_project(&t, &star, 1, 2, -1, out, 64));
    meta[62].generated = false;
    meta[63].int_default = true;
    int32_t fields[63];
    for (int i = 0; i < 63; ++i) fields[i] = i;
    CHECK(!mvcc_write_targets(&t, meta, 64, -1, false, fields, 63, false));
    CHECK(mvcc_write_project(&t, &star, 1, 63, -1, out, 64) == 2 && out[63] == -1);
    CHECK(!mvcc_write_project(&t, &star, 1, 64, -1, out, 64));
    CHECK(mvcc_write_project(&t, &star, 1, 63, 0, out, 64) == 1);
}

static void drop_rules(void) {
    DbEngine *eng = mvcc_engine_new();
    const uint8_t name = 't';
    int t = mvcc_engine_create_table(eng, &name, 1, &name, 1);
    CHECK(t >= 0);
    TxState *tx = mvcc_tx_begin(eng, 0);
    BvTableMeta *meta = mvcc_write_table_new(t, 0);
    for (int i = 0; i < 64; ++i)
        CHECK(mvcc_write_table_column(meta, 3, 0, i == 63 ? SQLITE_INTEGER : SQLITE_NULL, 3, 0, &name, 0));
    const int32_t invalid[] = {0, 64}, key[] = {0, 63}, pair[] = {0, 1};
    const uint8_t nil[] = {3,0,0}, row[] = {3,0,1,3};
    SqlDropRules *rules = mvcc_drop_rules_new(64);
    CHECK(!mvcc_drop_key(rules, invalid, 2, false));
    CHECK(!mvcc_drop_key(rules, pair, 0, false));
    CHECK(mvcc_drop_key(rules, key, 2, true));
    CHECK(mvcc_drop_key(rules, pair, 2, false));
    bool deferred = true;
    int32_t interrupted = 0;
    uint8_t *flag = (uint8_t *)&interrupted;
    CHECK(mvcc_drop_check(tx, meta, rules, &deferred, flag) == SQLITE_OK && !deferred);
    CHECK(!mvcc_tx_put(tx, t, 1, nil, sizeof nil));
    CHECK(mvcc_drop_check(tx, meta, rules, &deferred, flag) == SQLITE_OK && deferred);
    CHECK(!mvcc_tx_put(tx, t, 2, row, sizeof row));
    CHECK(mvcc_drop_check(tx, meta, rules, &deferred, flag) == SQLITE_CONSTRAINT_FOREIGNKEY && deferred);
    CHECK(!mvcc_tx_put(tx, t, 3, row, sizeof row - 1));
    CHECK(mvcc_drop_check(tx, meta, rules, &deferred, flag) == SQLITE_CORRUPT && !deferred);
    interrupted = 1;
    CHECK(mvcc_drop_check(tx, meta, rules, &deferred, flag) == SQLITE_INTERRUPT && !deferred);
    mvcc_drop_rules_free(rules);
    mvcc_write_table_free(meta);
    mvcc_tx_free(tx);
    mvcc_engine_free(eng);
}

static void drop_tables(sqlite3 *db) {
    exec_ok(db, "PRAGMA foreign_keys=ON;"
                "CREATE TABLE dp(id INTEGER PRIMARY KEY AUTOINCREMENT, a TEXT COLLATE NOCASE,"
                " b INTEGER, UNIQUE(a,b)); INSERT INTO dp(a,b) VALUES('abc',2);"
                "CREATE TABLE dc(x TEXT,y INTEGER,z INTEGER REFERENCES dp(id),"
                " FOREIGN KEY(x,y) REFERENCES dp(a,b) DEFERRABLE INITIALLY DEFERRED);"
                "INSERT INTO dc VALUES('ABC',2,NULL),(NULL,2,NULL)");
    CHECK(sqlite3_exec(db, "DROP TABLE dp", NULL, NULL, NULL) == SQLITE_CONSTRAINT);
    exec_ok(db, "BEGIN; DROP TABLE dp");
    check_text(db, "SELECT count(*) FROM sqlite_sequence WHERE name='dp'", "0");
    CHECK(sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) != SQLITE_OK);
    exec_ok(db, "ROLLBACK; BEGIN; ALTER TABLE dp RENAME TO dp2");
    check_text(db, "SELECT seq FROM sqlite_sequence WHERE name='dp2'", "1");
    exec_ok(db, "ROLLBACK; UPDATE dc SET x=NULL; DROP TABLE dp; DROP TABLE dc");
    check_text(db, "SELECT count(*) FROM sqlite_sequence WHERE name='dp'", "0");
    exec_ok(db, "PRAGMA foreign_keys=OFF");
}

static void populate_index(int truncate) {
    DbEngine *eng = mvcc_engine_new();
    const uint8_t name = 't', key = 'i';
    int t = mvcc_engine_create_table(eng, &name, 1, &name, 1);
    CHECK(t >= 0);
    TxState *tx = mvcc_tx_begin(eng, 0);
    if (truncate) CHECK(!mvcc_tx_truncate_table(tx, t));
    const uint8_t a[] = {2,15,'a'}, dup[] = {2,15,'A'}, nil[] = {2,0};
    CHECK(!mvcc_tx_put(tx, t, 1, a, sizeof a));
    CHECK(!mvcc_tx_put(tx, t, 2, dup, sizeof dup));
    const uint64_t ddl = mvcc_tx_ddl_savepoint(tx), data = mvcc_tx_write_count(tx);
    BvTableMeta *meta = mvcc_write_table_new(t, -1);
    CHECK(mvcc_write_table_column(meta, 1, 1, SQLITE_NULL, 0, 0, a, 0));
    SqlIndexColumn col = {.col = 1, .coll = 1, .desc = true};
    int32_t interrupted = 1;
    uint8_t *flag = (uint8_t *)&interrupted;
    CHECK(mvcc_populate_index(eng, tx, meta, &col, 1, true, &key, 1, &key, 1, flag)
          == -SQLITE_CORRUPT);
    col.col = 0;
    CHECK(mvcc_populate_index(eng, tx, meta, &col, 1, true, &key, 1, &key, 1, flag)
          == -SQLITE_INTERRUPT);
    interrupted = 0;
    CHECK(mvcc_populate_index(eng, tx, meta, &col, 1, true, &key, 1, &key, 1, flag)
          == -SQLITE_CONSTRAINT_UNIQUE);
    CHECK(mvcc_tx_ddl_savepoint(tx) == ddl && mvcc_tx_write_count(tx) == data);
    CHECK(mvcc_tx_idx_write_count(tx) == 0 && mvcc_tx_trunc_count(tx) == (uint64_t)truncate);
    CHECK(mvcc_tx_find_index(tx, &key, 1) < 0);
    CHECK(!mvcc_tx_put(tx, t, 2, dup, sizeof dup - 1));
    CHECK(mvcc_populate_index(eng, tx, meta, &col, 1, true, &key, 1, &key, 1, flag)
          == -SQLITE_CORRUPT);
    CHECK(mvcc_tx_ddl_savepoint(tx) == ddl && mvcc_tx_idx_write_count(tx) == 0);
    CHECK(!mvcc_tx_put(tx, t, 2, nil, sizeof nil));
    CHECK(!mvcc_tx_put(tx, t, 3, nil, sizeof nil));
    int i = mvcc_populate_index(eng, tx, meta, &col, 1, true, &key, 1, &key, 1, flag);
    CHECK(i >= 0 && mvcc_tx_find_index(tx, &key, 1) == i);
    CHECK(mvcc_tx_idx_write_count(tx) == (truncate ? 3u : 0u));
    mvcc_write_table_free(meta);
    uint64_t version;
    CHECK(!mvcc_tx_commit(eng, tx, &version));
    mvcc_tx_free(tx);
    CHECK(mvcc_engine_find_index(eng, &key, 1) == i);
    CHECK(mvcc_engine_idx_count_fast(eng, i) == 3);
    mvcc_engine_free(eng);
}

static void build_indexes(sqlite3 *db) {
    exec_ok(db, "CREATE TABLE build_keys(id INTEGER PRIMARY KEY, s TEXT COLLATE NOCASE);"
                "INSERT INTO build_keys VALUES(1,'abc'),(2,'ABC'),(3,NULL);"
                "ALTER TABLE build_keys ADD COLUMN suffix TEXT DEFAULT 'def ';"
                "BEGIN; SAVEPOINT before_build");
    CHECK(sqlite3_exec(db, "CREATE UNIQUE INDEX built ON build_keys(s DESC,suffix COLLATE RTRIM)",
                       NULL, NULL, NULL) == SQLITE_CONSTRAINT);
    exec_ok(db, "UPDATE build_keys SET s='xyz' WHERE id=2;"
                "CREATE UNIQUE INDEX built ON build_keys(s DESC,suffix COLLATE RTRIM);"
                "ROLLBACK TO before_build; DELETE FROM build_keys;"
                "INSERT INTO build_keys(id,s) VALUES(4,'xyz'),(5,NULL),(6,NULL);"
                "CREATE UNIQUE INDEX built ON build_keys(s DESC,suffix COLLATE RTRIM); COMMIT");
    check_text(db, "SELECT id FROM build_keys WHERE s='XYZ' AND suffix COLLATE RTRIM='def'", "4");
    check_text(db, "PRAGMA integrity_check", "ok");
    exec_ok(db, "DROP TABLE build_keys");
}

static void child_snapshots(void) {
    DbEngine *eng = mvcc_engine_new();
    const uint8_t name = 'c', affinity = 3, coll = 0;
    int t = mvcc_engine_create_table(eng, &name, 1, &name, 1);
    CHECK(t >= 0);
    TxState *tx = mvcc_tx_begin(eng, 0);
    const uint8_t a[] = {3,15,18,'1',1,0,2};
    const uint8_t b[] = {3,15,18,'2',3,0,4};
    const uint8_t x[] = {3,15,18,'3',5,0,6};
    for (int i = 1; i <= 520; ++i)
        CHECK(!mvcc_tx_put(tx, t, i, i == 7 ? a : i == 513 ? b : x, sizeof a));
    BvTableMeta *meta = mvcc_write_table_new(t, -1);
    CHECK(mvcc_write_table_column(meta, 1, 0, SQLITE_NULL, 0, 0, a, 0));
    CHECK(mvcc_write_table_column(meta, 0, 0, SQLITE_NULL, 0, 0, a, 0));
    CHECK(mvcc_write_table_column(meta, 1, 0, SQLITE_TEXT, 0, 0, (const uint8_t *)"abc", 3));
    SqlCascade *plan = mvcc_cascade_new(&affinity, &coll, 1, 2);
    CHECK(mvcc_cascade_parent(plan, SQLITE_INTEGER, 2, 0, a, 0, SQLITE_INTEGER, 1, 0, a, 0));
    CHECK(mvcc_cascade_parent(plan, SQLITE_INTEGER, 1, 0, a, 0, SQLITE_INTEGER, 2, 0, a, 0));
    int32_t interrupted = 0;
    const int32_t col = 0, bad = 3;
    SqlWriteRows *rows = mvcc_write_rows_new(3, 0);
    SqlWriteView view = {0};
    CHECK(mvcc_cascade_scan(plan, tx, meta, &bad, 1, rows, (uint8_t *)&interrupted) == -SQLITE_CORRUPT);
    CHECK(mvcc_cascade_scan(plan, tx, meta, &col, 1, rows, (uint8_t *)&interrupted) == 2);
    CHECK(mvcc_write_rows_seal(rows, &view));
    CHECK(mvcc_cascade_match(plan, 0) == 1);
    CHECK(mvcc_cascade_match(plan, 1) == 0);
    CHECK(mvcc_cascade_match(plan, 2) == -1);
    SqlTable parent = {0};
    SqlFkTarget target = {.width = 1, .cols = {0}};
    CHECK(mvcc_cascade_recheck(plan, 2, tx, &parent, t, &target, NULL) == -SQLITE_CORRUPT);
    CHECK(mvcc_cascade_recheck(plan, 0, tx, &parent, t, &target, NULL) == 1);
    CHECK(!mvcc_tx_delete(tx, t, 1));
    CHECK(mvcc_cascade_recheck(plan, 0, tx, &parent, t, &target, NULL) == 0);
    CHECK(mvcc_cascade_recheck(plan, 1, tx, &parent, t, &target, NULL) == 1);
    CHECK(mvcc_cascade_still(plan, tx, meta, &col, 1, 7, 1));
    CHECK(!mvcc_tx_put(tx, t, 7, b, sizeof b));
    CHECK(!mvcc_cascade_still(plan, tx, meta, &col, 1, 7, 1));
    CHECK(mvcc_cascade_still(plan, tx, meta, &col, 1, 7, 0));
    CHECK(!mvcc_tx_delete(tx, t, 513));
    CHECK(!mvcc_cascade_still(plan, tx, meta, &col, 1, 513, 0));
    mvcc_cascade_free(plan);
    mvcc_write_table_free(meta);
    mvcc_tx_free(tx);
    mvcc_engine_free(eng);
    for (int i = 0; i < 2; ++i) {
        CHECK(mvcc_write_rows_get(rows, i, &view));
        CHECK(view.id == (i ? 513 : 7));
        CHECK(!memcmp(view.slab.data.ptr + view.cells[1].value.off, (i ? b : a) + 4, 3));
        CHECK(!memcmp(view.slab.data.ptr + view.cells[2].value.off, "abc", 4));
    }
    mvcc_write_rows_free(rows, &view);
}

static void delete_actions(sqlite3 *db) {
    exec_ok(db, "PRAGMA foreign_keys=ON;"
                "CREATE TABLE pa(id INTEGER PRIMARY KEY, k TEXT COLLATE NOCASE UNIQUE);"
                "CREATE TABLE ch(id INTEGER PRIMARY KEY, f TEXT REFERENCES pa(k) ON DELETE CASCADE);"
                "CREATE INDEX ch_f ON ch(f);"
                "CREATE TABLE ref(f TEXT REFERENCES pa(k));"
                "INSERT INTO pa VALUES(1,'one'),(2,'two'),(3,'three');"
                "INSERT INTO ch VALUES(7,'ONE'),(8,'two'),(9,'THREE'),(10,NULL);"
                "INSERT INTO ref VALUES('ONE');"
                "INSERT OR REPLACE INTO pa VALUES(1,'ONE');"
                "CREATE TRIGGER skip BEFORE DELETE ON ch WHEN old.id=8 BEGIN SELECT RAISE(IGNORE);END;"
                "CREATE TRIGGER unlink BEFORE DELETE ON ch WHEN old.id=9 BEGIN "
                "UPDATE ch SET f=NULL WHERE id=9; SELECT RAISE(IGNORE);END;");
    check_text(db, "SELECT count(*) FROM ch", "3");
    CHECK(sqlite3_exec(db, "DELETE FROM pa WHERE id=2", NULL, NULL, NULL) == SQLITE_CONSTRAINT);
    exec_ok(db, "DELETE FROM pa WHERE id=3");
    check_text(db, "SELECT count(*) FROM pa", "2");
    check_text(db, "SELECT count(*) FROM ch WHERE f IS NULL", "2");
    check_text(db, "PRAGMA integrity_check", "ok");
    exec_ok(db, "DROP TABLE ch; DROP TABLE ref; DROP TABLE pa; PRAGMA foreign_keys=OFF");
}

static void parent_scan(void) {
    DbEngine *eng = mvcc_engine_new();
    const uint8_t name = 'p', record[] = {3,0,15,'X'};
    int t = mvcc_engine_create_table(eng, &name, 1, &name, 1);
    CHECK(t >= 0);
    TxState *tx = mvcc_tx_begin(eng, 0);
    for (int i = 1; i <= 600; ++i) CHECK(!mvcc_tx_put(tx, t, i, record, sizeof record));
    BvTableMeta *meta = mvcc_write_table_new(t, 0);
    CHECK(mvcc_write_table_column(meta, 3, 0, SQLITE_NULL, 0, 0, record, 0));
    CHECK(mvcc_write_table_column(meta, 1, 1, SQLITE_NULL, 0, 0, record, 0));
    CHECK(mvcc_write_table_column(meta, 1, 2, SQLITE_TEXT, 0, 0, (const uint8_t *)"zap  ", 5));
    CHECK(mvcc_write_table_column(meta, 1, 0, SQLITE_TEXT, 0, 0, (const uint8_t *)"7", 1));
    int32_t interrupted = 0; /* The engine lends an aligned i32 flag to storage-io. */
    SqlParentKey *key = mvcc_parent_new();
    CHECK(mvcc_parent_exists(tx, meta, key, (uint8_t *)&interrupted) == -SQLITE_CORRUPT);
    SqlFkTarget target = {.width = 4, .cols = {64, 1, 0, 3}, .aff = {1, 1, 3, 1}, .coll = {2, 1, 0, 0}};
    CHECK(!mvcc_parent_value(key, &target, SQLITE_INTEGER, 1, 0, record, 0));
    target.cols[0] = 2;
    CHECK(mvcc_parent_value(key, &target, SQLITE_TEXT, 0, 0, (const uint8_t *)"zap", 3));
    CHECK(mvcc_parent_value(key, &target, SQLITE_TEXT, 0, 0, (const uint8_t *)"x", 1));
    CHECK(mvcc_parent_value(key, &target, SQLITE_TEXT, 0, 0, (const uint8_t *)"511.0", 5));
    CHECK(mvcc_parent_exists(tx, meta, key, (uint8_t *)&interrupted) == -SQLITE_CORRUPT);
    CHECK(mvcc_parent_value(key, &target, SQLITE_INTEGER, 7, 0, record, 0));
    CHECK(mvcc_parent_exists(tx, meta, key, (uint8_t *)&interrupted) == 1);
    CHECK(mvcc_tx_read_range_count(tx) > 0);
    interrupted = 1;
    CHECK(mvcc_parent_exists(tx, meta, key, (uint8_t *)&interrupted) == -SQLITE_INTERRUPT);
    interrupted = 0;
    /* A malformed row after the match is still an error. */
    CHECK(!mvcc_tx_put(tx, t, 601, record, sizeof record - 1));
    CHECK(mvcc_parent_exists(tx, meta, key, (uint8_t *)&interrupted) == -SQLITE_CORRUPT);
    CHECK(!mvcc_tx_delete(tx, t, 601));
    CHECK(mvcc_parent_primary(tx, t, SQLITE_TEXT, 0, 0, (const uint8_t *)"511.0", 5));
    CHECK(!mvcc_parent_primary(tx, t, SQLITE_FLOAT, 0, 511.5, record, 0));
    CHECK(!mvcc_tx_delete(tx, t, 511));
    CHECK(!mvcc_parent_primary(tx, t, SQLITE_INTEGER, 511, 0, record, 0));
    CHECK(!mvcc_parent_exists(tx, meta, key, (uint8_t *)&interrupted));
    mvcc_parent_free(key);
    mvcc_write_table_free(meta);
    mvcc_tx_free(tx);
    mvcc_engine_free(eng);
}

static void self_references(sqlite3 *db) {
    exec_ok(db, "PRAGMA foreign_keys=ON;"
                "CREATE TABLE tree(id INTEGER PRIMARY KEY,p INT REFERENCES Tree(id) ON UPDATE CASCADE,"
                " v TEXT COLLATE NOCASE UNIQUE,name TEXT REFERENCES TREE(v) ON UPDATE CASCADE);"
                "INSERT INTO tree VALUES(1,1,'One','one'),(2,1,'two','ONE'),(3,3,'three','three');"
                "UPDATE tree SET id=11 WHERE id=1;"
                "UPDATE tree SET id=id+10 WHERE id<10;"
                "INSERT INTO tree(id) VALUES(11) ON CONFLICT(id) DO UPDATE SET id=31");
    /* Each update must see the replacement installed by its own cascade. */
    check_text(db, "SELECT count(*) FROM tree WHERE id=p", "2");
    check_text(db, "SELECT p FROM tree WHERE id=12", "31");
    check_text(db, "PRAGMA integrity_check", "ok");
    exec_ok(db, "CREATE TABLE broken(x REFERENCES missing(p))");
    CHECK(sqlite3_exec(db, "INSERT INTO broken VALUES(NULL)", NULL, NULL, NULL) == SQLITE_ERROR);
    CHECK(strstr(sqlite3_errmsg(db), "no such table") != NULL);
    exec_ok(db, "PRAGMA foreign_keys=OFF; DROP TABLE broken; DROP TABLE tree");
}

static void trigger_programs(void) {
    sqlite3 *db;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK);
    exec_ok(db, "CREATE TABLE a(id INTEGER PRIMARY KEY, k INTEGER);"
                "CREATE TABLE b(x INTEGER PRIMARY KEY, payload TEXT);"
                "CREATE TABLE audit(t TEXT);"
                "INSERT INTO b VALUES(2,'two'),(3,'three');"
                "CREATE TRIGGER log AFTER INSERT ON a"
                " WHEN EXISTS(SELECT 1 FROM b WHERE b.x=new.k) BEGIN"
                " INSERT INTO audit VALUES('a'||new.k);"
                " INSERT INTO audit SELECT payload FROM b WHERE b.x=new.k; END;"
                "CREATE TRIGGER descend AFTER INSERT ON a WHEN new.k<4 BEGIN"
                " INSERT INTO audit VALUES('enter'||new.k);"
                " INSERT INTO a VALUES(new.id+1,new.k+1);"
                " INSERT INTO audit VALUES('leave'||new.k); END;"
                "CREATE TRIGGER skip AFTER INSERT ON a WHEN new.k=3 BEGIN"
                " SELECT RAISE(IGNORE); INSERT INTO audit VALUES('ignored!'); END;"
                "INSERT INTO a VALUES(10,1)");
    check_text(db, "SELECT group_concat(t,',') FROM audit", "enter1,enter2,leave2,a2,two,leave1");
    CHECK(sqlite3_last_insert_rowid(db) == 10);

    /* Re-enter the same body and correlated WHEN at distinct row scopes.
     * The temporary trigger runs before either persistent trigger. */
    exec_ok(db, "DROP TRIGGER skip; DELETE FROM audit;"
                "CREATE TEMP TRIGGER local AFTER INSERT ON a BEGIN"
                " INSERT INTO audit VALUES('temp'||new.k); END;"
                "INSERT INTO a VALUES(30,3)");
    check_text(db, "SELECT group_concat(t,',') FROM audit", "temp3,enter3,temp4,leave3,a3,three");
    CHECK(sqlite3_last_insert_rowid(db) == 30);

    exec_ok(db, "CREATE TRIGGER fail AFTER INSERT ON a WHEN new.k<0 BEGIN"
                " INSERT INTO audit VALUES('x'); SELECT RAISE(ABORT,'negative');"
                " INSERT INTO audit VALUES('y'); END");
    CHECK(sqlite3_exec(db, "INSERT INTO a VALUES(1,-1)", NULL, NULL, NULL) == SQLITE_CONSTRAINT);
    CHECK(!strcmp(sqlite3_errmsg(db), "negative"));
    check_text(db, "SELECT group_concat(t,',') FROM audit", "temp3,enter3,temp4,leave3,a3,three");
    exec_ok(db, "CREATE TRIGGER recurse AFTER INSERT ON a WHEN new.k=42 BEGIN"
                " INSERT INTO a VALUES(new.id+1,42); END");
    CHECK(sqlite3_exec(db, "INSERT INTO a VALUES(100,42)", NULL, NULL, NULL) == SQLITE_ERROR);
    CHECK(strstr(sqlite3_errmsg(db), "trigger recursion"));
    check_text(db, "SELECT count(*) FROM a", "5");
    CHECK(sqlite3_close(db) == SQLITE_OK);
}

static int cancel_second_batch(void *count) {
    return ++*(int *)count == 2;
}

static void deferred_scan(void) {
    sqlite3 *db;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK);
    exec_ok(db, "PRAGMA foreign_keys=ON; CREATE TABLE p(id INTEGER PRIMARY KEY);"
                "CREATE TABLE c(id INTEGER PRIMARY KEY, v REFERENCES p(id) DEFERRABLE INITIALLY DEFERRED);"
                "INSERT INTO p VALUES(1); BEGIN;"
                "WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<513)"
                " INSERT INTO c SELECT x, CASE WHEN x=513 THEN 2 ELSE 1 END FROM n");
    int calls = 0;
    sqlite3_progress_handler(db, 1, cancel_second_batch, &calls);
    CHECK(sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) == SQLITE_INTERRUPT);
    CHECK(calls == 2 && !sqlite3_get_autocommit(db));
    sqlite3_progress_handler(db, 0, NULL, NULL);
    CHECK(sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) == SQLITE_CONSTRAINT);
    CHECK(!sqlite3_get_autocommit(db));
    exec_ok(db, "INSERT INTO p VALUES(2); COMMIT");
    check_text(db, "SELECT count(*) FROM c", "513");
    /* A replacement missing only on the final UPDATE proposal is also deferred. */
    exec_ok(db, "BEGIN; UPDATE c SET id=id+1000, v=v+1");
    CHECK(sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) == SQLITE_CONSTRAINT);
    exec_ok(db, "INSERT INTO p VALUES(3); COMMIT");
    check_text(db, "SELECT id FROM c WHERE v=3", "1513");
    CHECK(sqlite3_close(db) == SQLITE_OK);
}

static void deferred_parents(sqlite3 *db) {
    exec_ok(db, "PRAGMA foreign_keys=ON;"
                "CREATE TABLE fkp(a TEXT COLLATE NOCASE, b NUMERIC);"
                "INSERT INTO fkp VALUES('one',1);"
                "ALTER TABLE fkp ADD COLUMN c TEXT COLLATE RTRIM DEFAULT 'yes  ';"
                "CREATE UNIQUE INDEX fkp_ix ON fkp(a,b,c);"
                "CREATE TABLE fkc(x,y,z, FOREIGN KEY(x,y,z) REFERENCES fkp(c,a,b) "
                "DEFERRABLE INITIALLY DEFERRED);"
                "BEGIN; INSERT INTO fkc VALUES('yes','ONE','01'),('yes','two','2.0'),(NULL,9,8)");
    CHECK(sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) == SQLITE_CONSTRAINT);
    exec_ok(db, "INSERT INTO fkp(a,b) VALUES('TwO',2); COMMIT");
    check_text(db, "SELECT count(*) FROM fkc", "3");
    check_text(db, "PRAGMA integrity_check", "ok");
}

static void staged_indexes(void) {
    DbEngine *eng = mvcc_engine_new();
    const uint8_t name = 't', idx[] = {'a','b'};
    int table = mvcc_engine_create_table(eng, &name, 1, &name, 1);
    int a = mvcc_engine_create_index(eng, table, idx, 1);
    int b = mvcc_engine_create_index(eng, table, idx+1, 1);
    CHECK(table >= 0 && a >= 0 && b >= 0);
    TxState *tx = mvcc_tx_begin(eng, 0);
    SqlWriteIndexes *plan = mvcc_indexes_new(2);
    const int32_t cols[] = {63,0}, bad[] = {2,64};
    const uint8_t coll[] = {1,2};
    const bool desc[] = {true,false};
    const uint8_t before[] = "ABC\0X", after[] = "abc\0x";
    uint8_t bytes[385] = {0};
    CHECK(!mvcc_indexes_bind(plan, a, cols, coll, desc, 0, true, true));
    CHECK(!mvcc_indexes_bind(plan, a, bad, coll, desc, 2, true, true));
    CHECK(!mvcc_indexes_mask(plan));
    CHECK(mvcc_indexes_bind(plan, a, cols, coll, desc, 2, true, true));
    CHECK(mvcc_indexes_bind(plan, b, cols, coll, desc, 1, false, false));
    CHECK(mvcc_indexes_mask(plan) == ((UINT64_C(1)<<63) | 1));
    /* A sparse scan must still include every requested key column.
     * Reject a short original before any delete is appended. */
    SqlResultRow old = {0};
    mvcc_result_row_init(&old, 63);
    old.rowid = 2;
    CHECK(!mvcc_indexes_previous(plan, &old, false));
    CHECK(mvcc_update_remove(plan, tx, table, &old, 1, true) == -SQLITE_CORRUPT);
    CHECK(!mvcc_tx_idx_write_count(tx) && !mvcc_tx_write_count(tx));
    mvcc_result_row_drop(&old);
    mvcc_result_row_init(&old, 64);
    old.rowid = 2;
    CHECK(mvcc_indexes_previous(plan, &old, false));
    mvcc_result_row_drop(&old);
    CHECK(mvcc_indexes_start(plan, true, 2, false) == 63);
    CHECK(!mvcc_indexes_bind(plan, b, cols, coll, desc, 1, false, true));
    CHECK(mvcc_indexes_value(plan, SQLITE_TEXT, 0, 0, before, sizeof before) == 0);
    CHECK(mvcc_indexes_apply(plan, tx, true) < 0);
    CHECK(mvcc_indexes_value(plan, SQLITE_TEXT, 0, 0, (const uint8_t *)"x   ", 4) == -1);
    CHECK(mvcc_indexes_start(plan, false, 2, false) == 63);
    CHECK(mvcc_indexes_value(plan, SQLITE_TEXT, 0, 0, after, sizeof after) == 0);
    CHECK(mvcc_indexes_value(plan, SQLITE_TEXT, 0, 0, (const uint8_t *)"x", 1) == -1);
    CHECK(mvcc_indexes_changes(plan));
    CHECK(!mvcc_indexes_apply(plan, tx, true));
    CHECK(!mvcc_indexes_apply(plan, tx, false));
    CHECK(!mvcc_tx_idx_write_count(tx));
    for (int old = 1; old >= 0; --old) {
        CHECK(mvcc_indexes_start(plan, old, old ? -1 : 1, true) == 63);
        CHECK(mvcc_indexes_value(plan, SQLITE_BLOB, 0, 0, bytes, sizeof bytes) == 0);
        CHECK(mvcc_indexes_value(plan, SQLITE_INTEGER, INT64_MAX, 0, idx, 0) == 63);
        CHECK(mvcc_indexes_value(plan, SQLITE_NULL, 0, 0, idx, 0) == -1);
    }
    CHECK(mvcc_indexes_changes(plan));
    CHECK(!mvcc_indexes_apply(plan, tx, true));
    CHECK(mvcc_indexes_apply(plan, tx, true) < 0);
    CHECK(!mvcc_indexes_apply(plan, tx, false));
    CHECK(mvcc_indexes_apply(plan, tx, false) < 0);
    CHECK(mvcc_tx_idx_write_count(tx) == 4);

    SqlWriteConflicts *hits = mvcc_conflicts_new();
    int64_t id = 0;
    CHECK(mvcc_indexes_next(plan, tx, 0, &id, NULL) == -2);
    CHECK(mvcc_indexes_start(plan, false, 2, false) == 63);
    CHECK(mvcc_indexes_value(plan, SQLITE_BLOB, 0, 0, bytes, sizeof bytes) == 0);
    CHECK(mvcc_indexes_value(plan, SQLITE_INTEGER, INT64_MAX, 0, idx, 0) == -1);
    CHECK(mvcc_indexes_next(plan, tx, 0, &id, NULL) == 0 && id == 1);
    CHECK(mvcc_indexes_next(plan, tx, 1, &id, NULL) == -1);
    CHECK(!mvcc_indexes_conflicts(plan, tx, hits, NULL) && mvcc_conflicts_count(hits) == 1);
    uint64_t cursor = 0;
    CHECK(mvcc_conflict_next(hits, cols, 2, &cursor, &id) && id == 1);
    mvcc_conflicts_free(hits);
    CHECK(!mvcc_indexes_delete_hit(plan, tx, id)); /* Another index needs the old row. */
    mvcc_indexes_free(plan);

    plan = mvcc_indexes_new(1);
    CHECK(mvcc_indexes_bind(plan, a, cols, coll, desc, 2, true, true));
    CHECK(mvcc_indexes_start(plan, false, 3, false) == 63);
    CHECK(mvcc_indexes_value(plan, SQLITE_BLOB, 0, 0, bytes, sizeof bytes) == 0);
    CHECK(mvcc_indexes_value(plan, SQLITE_INTEGER, INT64_MAX, 0, idx, 0) == -1);
    CHECK(mvcc_indexes_next(plan, tx, 0, &id, NULL) == 0 && id == 1);
    CHECK(mvcc_indexes_delete_hit(plan, tx, id));
    CHECK(mvcc_indexes_next(plan, tx, 0, &id, NULL) == -1);
    CHECK(!mvcc_indexes_apply(plan, tx, false));
    CHECK(mvcc_indexes_start(plan, false, 4, false) == 63);
    CHECK(mvcc_indexes_value(plan, SQLITE_BLOB, 0, 0, bytes, sizeof bytes) == 0);
    CHECK(mvcc_indexes_value(plan, SQLITE_INTEGER, INT64_MAX, 0, idx, 0) == -1);
    CHECK(mvcc_indexes_next(plan, tx, 0, &id, NULL) == 0 && id == 3);
    CHECK(mvcc_indexes_start(plan, false, 4, false) == 63);
    CHECK(mvcc_indexes_value(plan, SQLITE_NULL, 0, 0, idx, 0) == 0);
    CHECK(mvcc_indexes_value(plan, SQLITE_INTEGER, INT64_MAX, 0, idx, 0) == -1);
    CHECK(mvcc_indexes_next(plan, tx, 0, &id, NULL) == -1);
    CHECK(!mvcc_indexes_delete_hit(plan, tx, id));
    mvcc_indexes_free(plan);
    mvcc_tx_free(tx);
    mvcc_engine_free(eng);
}

static void resume_updates(void) {
    DbEngine *eng = mvcc_engine_new();
    const uint8_t name = 'u', integer[] = {2,1,2}, text[] = {2,15,'q'};
    int t = mvcc_engine_create_table(eng, &name, 1, &name, 1);
    CHECK(t >= 0);
    TxState *tx = mvcc_tx_begin(eng, 0);
    int pauses[] = {1,64,256,520};
    for (int id = 1; id <= 520; ++id) CHECK(!mvcc_tx_put(tx, t, id, integer, sizeof integer));
    for (int i = 0; i < 4; ++i) CHECK(!mvcc_tx_put(tx, t, pauses[i], text, sizeof text));
    BvTableMeta *meta = mvcc_write_table_new(t, -1);
    CHECK(mvcc_write_table_column(meta, 3, 0, SQLITE_NULL, 0, 0, &name, 0));
    SqlWriteIndexes *plan = mvcc_indexes_new(0);
    CHECK(mvcc_indexes_table(plan, meta));
    SqlWriteTargets targets = {0};
    SqlTargetMeta col = {.affinity = 3};
    int32_t zero = 0;
    CHECK(!mvcc_write_targets(&targets, &col, 1, -1, false, &zero, 1, false));
    enum { PLUS = 7, INTEGER = 26, COLUMN = 30 };
    SqlWriteExpr p = {0};
    CHECK(mvcc_write_op(&p, COLUMN, 0, 0));
    CHECK(mvcc_write_op(&p, INTEGER, 0, 1));
    CHECK(mvcc_write_op(&p, PLUS, 0, 0));
    SqlUpdate *s = mvcc_update_table(plan, tx, 1, 520, false);
    SqlWriteView view = {0};
    int32_t interrupted = 0, tag;
    uint8_t *flag = (uint8_t *)&interrupted;
    uint64_t at;
    for (int i = 0; i < 4; ++i) {
        CHECK(mvcc_update_next(s, plan, tx, &targets, &p, true, &view, &at, &tag, flag) == 1);
        CHECK(view.id == pauses[i] && view.width == 1 && view.cells[0].value.tag == SQLITE_TEXT);
        CHECK(mvcc_update_value(s, plan, &targets, SQLITE_TEXT, 0, 0, (const uint8_t *)"44", 2));
        CHECK(!mvcc_update_value(s, plan, &targets, SQLITE_NULL, 0, 0, &name, 0));
        CHECK(((const uint8_t *)view.slab.data.ptr)[view.cells[0].value.off] == 'q');
    }
    CHECK(!mvcc_update_next(s, plan, tx, &targets, &p, true, &view, &at, &tag, flag));
    CHECK(mvcc_update_free(s, &view) == 520 && !view.slab.data.ptr);
    for (int id = 1; id <= 520; ++id) {
        uint8_t buf[4];
        uint64_t n;
        CHECK(mvcc_tx_get(tx, t, id, buf, sizeof buf, &n) == 1 && n == 3);
        CHECK(buf[2] == (id == 1 || id == 64 || id == 256 || id == 520 ? 44 : 3));
    }
    uint64_t writes = mvcc_tx_write_count(tx);
    s = mvcc_update_table(plan, tx, 1, 1, true);
    CHECK(mvcc_update_next(s, plan, tx, &targets, &p, false, &view, &at, &tag, flag) == 1);
    CHECK(mvcc_update_value(s, plan, &targets, SQLITE_INTEGER, 44, 0, &name, 0));
    CHECK(!mvcc_update_next(s, plan, tx, &targets, &p, false, &view, &at, &tag, flag));
    CHECK(mvcc_update_free(s, &view) == 1 && mvcc_tx_write_count(tx) == writes);
    s = mvcc_update_table(plan, tx, 1, 1, true);
    CHECK(mvcc_update_next(s, plan, tx, &targets, &p, false, &view, &at, &tag, flag) == 1);
    CHECK(mvcc_update_next(s, plan, tx, &targets, &p, false, &view, &at, &tag, flag) == -SQLITE_CORRUPT);
    CHECK(!mvcc_update_free(s, &view));
    interrupted = 1;
    s = mvcc_update_table(plan, tx, 1, 520, false);
    CHECK(mvcc_update_next(s, plan, tx, &targets, &p, true, &view, &at, &tag, flag) == -SQLITE_INTERRUPT);
    CHECK(!mvcc_update_free(s, &view) && mvcc_tx_write_count(tx) == writes);
    mvcc_indexes_free(plan);
    mvcc_tx_free(tx);
    mvcc_engine_free(eng);
}

static void update_candidates(sqlite3 *db) {
    exec_ok(db, "CREATE TABLE upd(id INTEGER PRIMARY KEY,x TEXT NOT NULL DEFAULT (upper('x')),"
                "y TEXT AS (z||'2') STORED,z TEXT AS (x||a) VIRTUAL,a INT NOT NULL UNIQUE,b BLOB) STRICT;"
                "INSERT INTO upd(id,x,a,b) VALUES(1,'a',3,x'00ff'),(2,'b',4,zeroblob(97));"
                "UPDATE upd SET a=7-a,id=3-id,x=x||id");
    check_text(db, "SELECT x||':'||a||':'||y||':'||length(b) FROM upd WHERE id=1", "b2:3:b232:97");
    exec_ok(db, "CREATE TRIGGER upd_t BEFORE UPDATE ON upd WHEN old.id=1 BEGIN SELECT raise(ignore); END");
    check_text(db, "UPDATE OR REPLACE upd SET x='a',x=NULL,a=a+8 WHERE id=2"
                   " RETURNING x||':'||a||':'||y||':'||hex(b)", "X:12:X122:00FF");
    exec_ok(db, "UPDATE upd SET x='f' WHERE id=1");
    check_text(db, "SELECT x FROM upd WHERE id=1", "b2");
    CHECK(sqlite3_exec(db, "UPDATE upd SET id=NULL WHERE id=2", NULL, NULL, NULL) == SQLITE_MISMATCH);
    exec_ok(db, "DROP TRIGGER upd_t");
    CHECK(sqlite3_exec(db, "UPDATE upd SET a=NULL WHERE id BETWEEN 1 AND 2",
                       NULL, NULL, NULL) == SQLITE_CONSTRAINT);
    CHECK(!strcmp(sqlite3_errmsg(db), "NOT NULL constraint failed: upd.a"));
    check_text(db, "SELECT sum(a) FROM upd", "15");
    check_text(db, "PRAGMA integrity_check", "ok");
    exec_ok(db, "DROP TABLE upd");
}

static void update_values(sqlite3 *db) {
    exec_ok(db, "CREATE TABLE pu(id INTEGER PRIMARY KEY,g INT,x INT,y TEXT,b BLOB);"
                "INSERT INTO pu VALUES(1,1,'1e999','7',x'00ff'),(2,1,'-1e999','8',zeroblob(1025)),"
                "(3,2,'NULL','9',x''); CREATE INDEX pu_g ON pu(g DESC);"
                "UPDATE pu SET y=x,x=y WHERE g=1");
    check_text(db, "SELECT x||':'||y FROM pu WHERE id=1", "7:Inf");
    check_text(db, "SELECT x||':'||y FROM pu WHERE id=2", "8:-Inf");
    exec_ok(db, "UPDATE pu SET b=y,y=b WHERE g BETWEEN 1 AND 2");
    check_text(db, "SELECT hex(b)||':'||hex(y) FROM pu WHERE id=1", "496E66:00FF");
    check_text(db, "SELECT hex(b)||':'||length(y) FROM pu WHERE id=2", "2D496E66:1025");
    check_text(db, "PRAGMA integrity_check", "ok");
    exec_ok(db, "DROP TABLE pu");
}

static void delete_scans(void) {
    DbEngine *eng = mvcc_engine_new();
    const uint8_t name = 't', key = 'i', rec[] = {2,1,7};
    int t = mvcc_engine_create_table(eng, &name, 1, &name, 1);
    CHECK(t >= 0);
    TxState *tx = mvcc_tx_begin(eng, 0);
    for (int id = 1; id <= 520; ++id) CHECK(!mvcc_tx_put(tx, t, id, rec, sizeof rec));
    BvTableMeta *meta = mvcc_write_table_new(t, -1);
    CHECK(mvcc_write_table_column(meta, 3, 0, SQLITE_NULL, 0, 0, &name, 0));
    SqlIndexColumn col = {.col = 0, .desc = true};
    int32_t interrupted = 0;
    uint8_t *flag = (uint8_t *)&interrupted;
    int index = mvcc_populate_index(eng, tx, meta, &col, 1, false, &key, 1, &key, 1, flag);
    CHECK(index >= 0);
    uint64_t version;
    CHECK(!mvcc_tx_commit(eng, tx, &version));
    mvcc_tx_free(tx);
    SqlWriteIndexes *plan = mvcc_indexes_new(1);
    CHECK(mvcc_indexes_bind(plan, index, &col.col, &col.coll, &col.desc, 1, false, true));
    CHECK(mvcc_indexes_table(plan, meta));
    tx = mvcc_tx_begin(eng, 1);
    CHECK(mvcc_delete_table(plan, tx, 1, 1, true, flag) == -SQLITE_READONLY);
    mvcc_tx_free(tx);
    tx = mvcc_tx_begin(eng, 0);
    CHECK(mvcc_delete_table(plan, tx, 0, 0, true, flag) == 0);
    CHECK(mvcc_delete_table(plan, tx, 1, 1, true, flag) == 1);
    CHECK(mvcc_tx_read_key_count(tx) == 2 && mvcc_tx_read_range_count(tx) == 0);
    CHECK(mvcc_delete_table(plan, tx, 9, 3, false, flag) == 0);
    CHECK(mvcc_delete_table(plan, tx, 3, 9, false, flag) == 7);
    CHECK(mvcc_tx_read_range_count(tx) == 1);
    CHECK(mvcc_delete_index(plan, tx, 1, true, SQLITE_INTEGER, 7, rec, 0, 7, rec, 0, flag)
          == -SQLITE_CORRUPT);
    interrupted = 1;
    CHECK(mvcc_delete_index(plan, tx, 0, true, SQLITE_INTEGER, 7, rec, 0, 7, rec, 0, flag)
          == -SQLITE_INTERRUPT);
    CHECK(mvcc_tx_idx_write_count(tx) == 8);
    interrupted = 0;
    CHECK(mvcc_delete_index(plan, tx, 0, false, SQLITE_INTEGER, 6, rec, 0, 8, rec, 0, flag) == 512);
    CHECK(mvcc_tx_table_count(tx, t) == 0 && mvcc_tx_idx_write_count(tx) == 520);
    CHECK(!mvcc_tx_commit(eng, tx, &version));
    mvcc_tx_free(tx);
    CHECK(mvcc_engine_idx_count_fast(eng, index) == 0);
    mvcc_indexes_free(plan);
    mvcc_engine_free(eng);
}

static void prepared_ranges(sqlite3 *db) {
    exec_ok(db, "CREATE TABLE bounds(id INTEGER PRIMARY KEY, k TEXT COLLATE NOCASE, n INTEGER);"
                "CREATE INDEX bounds_k ON bounds(k DESC);"
                "INSERT INTO bounds VALUES(1,'a',0),(2,'B',0),(3,'c',0)");
    sqlite3_stmt *s = NULL;
    CHECK(sqlite3_prepare_v2(db, "UPDATE bounds SET n=n+?3 WHERE k BETWEEN ?1 AND ?2",
                             -1, &s, NULL) == SQLITE_OK);
    CHECK(sqlite3_bind_text(s, 1, "A", -1, SQLITE_STATIC) == SQLITE_OK);
    CHECK(sqlite3_bind_text(s, 2, "b", -1, SQLITE_TRANSIENT) == SQLITE_OK);
    CHECK(sqlite3_bind_int(s, 3, 2) == SQLITE_OK);
    CHECK(sqlite3_step(s) == SQLITE_DONE && sqlite3_changes(db) == 2);
    CHECK(sqlite3_reset(s) == SQLITE_OK && sqlite3_clear_bindings(s) == SQLITE_OK);
    CHECK(sqlite3_step(s) == SQLITE_DONE && !sqlite3_changes(db));
    CHECK(sqlite3_reset(s) == SQLITE_OK);
    CHECK(sqlite3_bind_text(s, 1, "c", -1, SQLITE_TRANSIENT) == SQLITE_OK);
    CHECK(sqlite3_bind_text(s, 2, "C", -1, SQLITE_TRANSIENT) == SQLITE_OK);
    CHECK(sqlite3_bind_double(s, 3, 0.5) == SQLITE_OK);
    CHECK(sqlite3_step(s) == SQLITE_DONE && sqlite3_changes(db) == 1);
    CHECK(sqlite3_reset(s) == SQLITE_OK && sqlite3_bind_int(s, 3, 7) == SQLITE_OK);
    CHECK(sqlite3_step(s) == SQLITE_DONE && sqlite3_changes(db) == 1);
    CHECK(sqlite3_finalize(s) == SQLITE_OK);
    check_text(db, "SELECT group_concat(n,',') FROM (SELECT n FROM bounds ORDER BY id)", "2,2,7.5");
    exec_ok(db, "DROP TABLE bounds");
}

static void prepared_deletes(sqlite3 *db) {
    exec_ok(db, "CREATE TABLE pd(id INTEGER PRIMARY KEY, s TEXT COLLATE NOCASE);"
                "INSERT INTO pd VALUES(1,'abc'),(2,'xy'),(3,'XYZ'),(4,'extra');"
                "ALTER TABLE pd ADD COLUMN c TEXT DEFAULT 'xyz';"
                "CREATE UNIQUE INDEX pd_s ON pd(s DESC); CREATE INDEX pd_c ON pd(c)");
    sqlite3_stmt *s = NULL;
    CHECK(sqlite3_prepare_v2(db, "DELETE FROM pd WHERE s=?1", -1, &s, NULL) == SQLITE_OK);
    CHECK(sqlite3_bind_text(s, 1, "ABC", -1, SQLITE_STATIC) == SQLITE_OK);
    CHECK(sqlite3_step(s) == SQLITE_DONE && sqlite3_changes(db) == 1);
    CHECK(sqlite3_reset(s) == SQLITE_OK);
    exec_ok(db, "DROP INDEX pd_s; CREATE INDEX pd_s ON pd(s); INSERT INTO pd VALUES(5,'xy','def')");
    CHECK(sqlite3_bind_text(s, 1, "XY", -1, SQLITE_STATIC) == SQLITE_OK);
    CHECK(sqlite3_step(s) == SQLITE_DONE && sqlite3_changes(db) == 2);
    CHECK(sqlite3_finalize(s) == SQLITE_OK);
    check_text(db, "SELECT sum(id) FROM pd WHERE c='xyz'", "7");
    check_text(db, "PRAGMA integrity_check", "ok");
    exec_ok(db, "DROP TABLE pd");
}

static void replace_victims(void) {
    DbEngine *eng = mvcc_engine_new();
    const uint8_t name = 't', keys[] = {'a','b','c'};
    int t = mvcc_engine_create_table(eng, &name, 1, &name, 1);
    CHECK(t >= 0);
    TxState *tx = mvcc_tx_begin(eng, 0);
    const uint8_t row[] = {3,15,1,'a',7};
    for (int i = 0; i < 3; ++i) {
        uint8_t rec[] = {3,15,1,(uint8_t)('a' + i),(uint8_t)(7 + i)};
        CHECK(!mvcc_tx_put(tx, t, i + 1, rec, sizeof rec));
    }
    BvTableMeta *meta = mvcc_write_table_new(t, -1);
    CHECK(mvcc_write_table_column(meta, 1, 1, SQLITE_NULL, 0, 0, &name, 0));
    CHECK(mvcc_write_table_column(meta, 3, 0, SQLITE_NULL, 0, 0, &name, 0));
    CHECK(mvcc_write_table_column(meta, 1, 0, SQLITE_TEXT, 0, 0, &name, 1));
    SqlWriteIndexes *plan = mvcc_indexes_new(3);
    int32_t interrupted = 0;
    int ids[3];
    for (int i = 0; i < 3; ++i) {
        SqlIndexColumn col = {.col = i, .coll = i == 0, .desc = i != 0};
        ids[i] = mvcc_populate_index(eng, tx, meta, &col, 1, i != 2,
                                     keys + i, 1, keys + i, 1, (uint8_t *)&interrupted);
        CHECK(ids[i] >= 0);
        CHECK(mvcc_indexes_bind(plan, ids[i], &col.col, &col.coll, &col.desc, 1, i != 2, i != 2));
    }
    CHECK(mvcc_indexes_table(plan, meta)); /* Transfers defaults. */
    CHECK(mvcc_indexes_start(plan, false, 1, false) == 0);
    CHECK(mvcc_indexes_value(plan, SQLITE_TEXT, 0, 0, (const uint8_t *)"B", 1) == 1);
    CHECK(mvcc_indexes_value(plan, SQLITE_INTEGER, 9, 0, &name, 0) == -1);
    int64_t id;
    CHECK(!mvcc_tx_put(tx, t, 1, row, sizeof row - 1));
    CHECK(mvcc_indexes_replace(plan, tx, 1, true, false, &id, NULL) == -SQLITE_CORRUPT);
    CHECK(!mvcc_tx_idx_write_count(tx));
    CHECK(!mvcc_tx_put(tx, t, 1, row, sizeof row));
    /* One primary and two unique hits also erase the unselected index. */
    CHECK(mvcc_indexes_replace(plan, tx, 1, true, false, &id, NULL) == 1);
    CHECK(mvcc_tx_idx_write_count(tx) == 9);
    CHECK(mvcc_tx_table_count(tx, t) == 0);
    const uint8_t start = 0, end = 255;
    for (int i = 0; i < 3; ++i)
        CHECK(mvcc_tx_idx_range_count(tx, ids[i], &start, 1, &end, 1) == 0);
    CHECK(mvcc_indexes_next(plan, tx, 0, &id, NULL) == -1);
    CHECK(!mvcc_indexes_apply(plan, tx, false));
    CHECK(mvcc_tx_idx_write_count(tx) == 11);
    mvcc_indexes_free(plan);
    mvcc_tx_free(tx);
    mvcc_engine_free(eng);
}

static void updated_indexes(sqlite3 *db) {
    exec_ok(db, "CREATE TABLE ix(id INTEGER PRIMARY KEY,k TEXT,v BLOB,n INT);"
                "CREATE UNIQUE INDEX ix_u ON ix(k COLLATE NOCASE DESC,n);"
                "CREATE INDEX ix_b ON ix(v,n DESC);"
                "INSERT INTO ix VALUES(1,'A',zeroblob(390),1),(2,'b',x'00',2),(3,NULL,x'',2);"
                "UPDATE ix SET id=4-id,k=lower(k);"
                "UPDATE OR IGNORE ix SET k='B',n=2,v=x'0000' WHERE id=3");
    check_text(db, "SELECT k||':'||length(v) FROM ix WHERE id=3", "a:390");
    exec_ok(db, "CREATE TRIGGER ix_change BEFORE UPDATE OF n ON ix WHEN OLD.id=3 BEGIN "
                "UPDATE ix SET v=x'55' WHERE id=3; END;"
                "UPDATE ix SET n=5 WHERE id=3;"
                "DELETE FROM ix WHERE v=x'00'");
    check_text(db, "SELECT count(*) FROM ix", "2");
    check_text(db, "PRAGMA integrity_check", "ok");
}

static void prepared_indexes(sqlite3 *db) {
    exec_ok(db, "CREATE TABLE ixr(id INTEGER PRIMARY KEY,k TEXT COLLATE NOCASE UNIQUE,"
                "n INT,payload);");
    sqlite3_stmt *s = NULL;
    CHECK(sqlite3_prepare_v2(db, "INSERT OR REPLACE INTO ixr VALUES(?1,?2,?1,0)",
                             -1, &s, NULL) == SQLITE_OK);
    const char *keys[] = {"a","A","b","c","C","x"};
    for (int i = 0; i < 6; ++i) {
        if (i == 2) exec_ok(db, "CREATE INDEX ixr_n ON ixr(n DESC)");
        CHECK(sqlite3_bind_int(s, 1, i) == SQLITE_OK);
        CHECK(sqlite3_bind_text(s, 2, keys[i], -1, SQLITE_STATIC) == SQLITE_OK);
        CHECK(sqlite3_step(s) == SQLITE_DONE);
        CHECK(sqlite3_reset(s) == SQLITE_OK);
    }
    CHECK(sqlite3_finalize(s) == SQLITE_OK);
    exec_ok(db, "UPDATE ixr SET payload=payload+1 WHERE n BETWEEN 2 AND 4;"
                "UPDATE ixr SET payload=payload+8 WHERE n BETWEEN 4 AND 2;"
                "DELETE FROM ixr WHERE k='X'");
    check_text(db, "SELECT sum(payload)||':'||count(*) FROM ixr", "2:3");
    check_text(db, "PRAGMA integrity_check", "ok");
}

static void bound_values(void) {
    DbEngine *eng = mvcc_engine_new();
    uint8_t text[] = {'a',0,'z'};
    int t = mvcc_engine_create_table(eng, text, 1, text, 1);
    CHECK(t >= 0);
    TxState *tx = mvcc_tx_begin(eng, 0);
    SqlTable table = {0};
    BvTableMeta *meta = mvcc_write_table_new(t, -1);
    CHECK(mvcc_write_table_column(meta, 1, 0, SQLITE_NULL, 0, 0, text, 0));
    SqlWriteIndexes *plan = mvcc_indexes_new(0);
    CHECK(mvcc_indexes_table(plan, meta));
    SqlWriteTargets targets = {0};
    SqlTargetMeta col = {.affinity = 1};
    int32_t zero = 0;
    CHECK(!mvcc_write_targets(&targets, &col, 1, -1, false, &zero, 1, false));
    SqlInsertValues *s = mvcc_insert_values(&table, &targets, plan, 0, -1, false);
    SqlInsertResult result;
    CHECK(!mvcc_insert_input(s, SQLITE_TEXT, 0, 0, text, sizeof text));
    CHECK(mvcc_insert_start(s));
    CHECK(mvcc_insert_run(s, eng, tx, &result, NULL) == -SQLITE_CORRUPT && !result.changes);
    CHECK(mvcc_insert_start(s));
    CHECK(mvcc_insert_input(s, SQLITE_TEXT, 0, 0, text, sizeof text));
    memset(text, 'x', sizeof text);
    CHECK(!mvcc_insert_input(s, SQLITE_INTEGER, 123, 0, text, 0));
    CHECK(!mvcc_insert_run(s, eng, tx, &result, NULL) && result.changes == 1 && result.last_id == 1);
    CHECK(mvcc_insert_run(s, eng, tx, &result, NULL) == -SQLITE_CORRUPT);
    uint64_t n;
    uint8_t rec[8];
    CHECK(mvcc_tx_get(tx, t, 1, rec, sizeof rec, &n) == 1 && n == 5);
    CHECK(!memcmp(rec + 2, "a\0z", 3));
    CHECK(!mvcc_tx_put(tx, t, 99, rec, n));
    CHECK(mvcc_insert_start(s));
    CHECK(mvcc_insert_input(s, SQLITE_INTEGER, 123, 0, text, 0));
    CHECK(!mvcc_insert_run(s, eng, tx, &result, NULL) && result.changes == 1 && result.last_id == 100);
    CHECK(mvcc_tx_get(tx, t, 100, rec, sizeof rec, &n) == 1 && n == 5);
    CHECK(!memcmp(rec + 2, "123", 3));
    mvcc_insert_values_free(s);
    mvcc_tx_free(tx);
    mvcc_engine_free(eng);
}

static void packed_values(sqlite3 *db) {
    sqlite3_stmt *s = NULL;
    exec_ok(db, "CREATE TABLE pv(x REAL, y REAL NOT NULL DEFAULT 7.25)");
    CHECK(sqlite3_prepare_v2(db, "INSERT OR REPLACE INTO pv(y,x) VALUES(?1,?2)", -1, &s, NULL) == SQLITE_OK);
    CHECK(sqlite3_bind_text(s, 1, "3.125", -1, SQLITE_STATIC) == SQLITE_OK);
    CHECK(sqlite3_bind_int64(s, 2, 12) == SQLITE_OK);
    CHECK(sqlite3_step(s) == SQLITE_DONE);
    CHECK(sqlite3_reset(s) == SQLITE_OK);
    exec_ok(db, "SAVEPOINT packed");
    CHECK(sqlite3_bind_null(s, 1) == SQLITE_OK);
    CHECK(sqlite3_bind_blob(s, 2, "\x00\xaf", 2, SQLITE_STATIC) == SQLITE_OK);
    CHECK(sqlite3_step(s) == SQLITE_DONE);
    CHECK(sqlite3_reset(s) == SQLITE_OK);
    check_text(db, "SELECT hex(x)||':'||y FROM pv WHERE rowid=2", "00AF:7.25");
    exec_ok(db, "ROLLBACK TO packed; RELEASE packed");
    CHECK(sqlite3_bind_text(s, 2, "other", -1, SQLITE_STATIC) == SQLITE_OK);
    CHECK(sqlite3_step(s) == SQLITE_DONE);
    CHECK(sqlite3_finalize(s) == SQLITE_OK);
    check_text(db, "SELECT typeof(x)||':'||y FROM pv WHERE rowid=1", "real:3.125");
    check_text(db, "SELECT x||':'||y FROM pv WHERE rowid=2", "other:7.25");
    exec_ok(db, "DROP TABLE pv");
}

static void prepared_inputs(sqlite3 *db) {
    sqlite3_stmt *s = NULL;
    exec_ok(db, "CREATE TABLE input(a INT DEFAULT 47,b TEXT,c BLOB)");
    CHECK(sqlite3_prepare_v2(db, "INSERT INTO input(c,b) VALUES(?2,?1)", -1, &s, NULL) == SQLITE_OK);
    CHECK(sqlite3_bind_text(s, 1, "first", -1, SQLITE_TRANSIENT) == SQLITE_OK);
    CHECK(sqlite3_bind_blob(s, 2, "x\0y", 3, SQLITE_TRANSIENT) == SQLITE_OK);
    CHECK(sqlite3_step(s) == SQLITE_DONE);
    CHECK(sqlite3_reset(s) == SQLITE_OK);
    CHECK(sqlite3_clear_bindings(s) == SQLITE_OK);
    CHECK(sqlite3_bind_text(s, 1, "second", -1, SQLITE_TRANSIENT) == SQLITE_OK);
    CHECK(sqlite3_step(s) == SQLITE_DONE);
    CHECK(sqlite3_reset(s) == SQLITE_OK);
    char value[] = "static";
    CHECK(sqlite3_bind_text(s, 1, value, -1, SQLITE_STATIC) == SQLITE_OK);
    CHECK(sqlite3_step(s) == SQLITE_DONE);
    CHECK(sqlite3_reset(s) == SQLITE_OK);
    CHECK(sqlite3_bind_text(s, 1, "a\0b", 3, SQLITE_TRANSIENT) == SQLITE_OK);
    memset(value, 'x', sizeof value);
    CHECK(sqlite3_step(s) == SQLITE_DONE);
    CHECK(sqlite3_finalize(s) == SQLITE_OK);
    check_text(db, "SELECT a||b||hex(c) FROM input WHERE rowid=1", "47first780079");
    check_text(db, "SELECT a||b||typeof(c) FROM input WHERE rowid=2", "47secondnull");
    check_text(db, "SELECT b FROM input WHERE rowid=3", "static");
    check_text(db, "SELECT hex(b) FROM input WHERE rowid=4", "610062");
}

static void prepared_writes(sqlite3 *db) {
    exec_ok(db, "CREATE TABLE x(k INTEGER PRIMARY KEY, a INTEGER, b BLOB);"
                "INSERT INTO x VALUES(1,4,x'001133'),(2,3,zeroblob(3000));"
                "BEGIN; ALTER TABLE x ADD COLUMN c INT DEFAULT 33");
    sqlite3_stmt *s = NULL;
    CHECK(sqlite3_prepare_v2(db, "UPDATE x SET c=(a+?1)*?2 WHERE k=?3", -1, &s, NULL) == SQLITE_OK);
    CHECK(sqlite3_bind_int(s, 1, 5) == SQLITE_OK);
    CHECK(sqlite3_bind_int(s, 2, 3) == SQLITE_OK);
    CHECK(sqlite3_bind_int(s, 3, 1) == SQLITE_OK);
    CHECK(sqlite3_step(s) == SQLITE_DONE);
    CHECK(sqlite3_reset(s) == SQLITE_OK);
    check_text(db, "SELECT c||':'||hex(b) FROM x WHERE k=1", "27:001133");
    CHECK(sqlite3_bind_int64(s, 1, INT64_C(1) << 54) == SQLITE_OK);
    CHECK(sqlite3_bind_int(s, 3, 2) == SQLITE_OK);
    CHECK(sqlite3_step(s) == SQLITE_DONE);
    CHECK(sqlite3_reset(s) == SQLITE_OK);
    check_text(db, "SELECT c||':'||length(b) FROM x WHERE k=2", "54043195528445961:3000");
    exec_ok(db, "SAVEPOINT undo");
    CHECK(sqlite3_bind_text(s, 1, "2", -1, SQLITE_STATIC) == SQLITE_OK);
    CHECK(sqlite3_step(s) == SQLITE_DONE);
    CHECK(sqlite3_reset(s) == SQLITE_OK);
    check_text(db, "SELECT c FROM x WHERE k=2", "15");
    CHECK(sqlite3_clear_bindings(s) == SQLITE_OK);
    CHECK(sqlite3_bind_int(s, 3, 2) == SQLITE_OK);
    CHECK(sqlite3_step(s) == SQLITE_DONE);
    CHECK(sqlite3_finalize(s) == SQLITE_OK);
    check_text(db, "SELECT typeof(c) FROM x WHERE k=2", "null");
    exec_ok(db, "ROLLBACK TO undo; RELEASE undo; COMMIT");
    check_text(db, "SELECT c FROM x WHERE k=2", "54043195528445961");
    exec_ok(db, "CREATE TABLE y(i INTEGER);"
                "INSERT INTO y SELECT k FROM x WHERE a%2;"
                "UPDATE x SET c=c+9223372036854775807 WHERE k=1");
    check_text(db, "SELECT i FROM y", "2");
    check_text(db, "SELECT typeof(c) FROM x WHERE k=1", "real");
    check_text(db, "PRAGMA integrity_check", "ok");
}

/* For a bulk REPLACE, every row must be covered and rowids must fit.
   Inspect the transaction's SSI range set and truncation log directly. */
#ifdef TEST_BULK_OOM
/* Arm only for the direct preflight call. A failure must leave the
 * transaction intact and release any buffer already allocated. */
static size_t fail_bytes;
extern void *__real_calloc(size_t n, size_t size);
void *__wrap_calloc(size_t n, size_t size) {
    if (fail_bytes && n == 1 && size == fail_bytes) {
        fail_bytes = 0;
        return NULL;
    }
    return __real_calloc(n, size);
}
#endif

static void bulk_preflight(void) {
    DbEngine *eng = mvcc_engine_new();
    const uint8_t ids[] = {'a','b'};
    int source = mvcc_engine_create_table(eng, ids, 1, ids, 1);
    int target = mvcc_engine_create_table(eng, ids + 1, 1, ids + 1, 1);
    CHECK(source >= 0 && target >= 0 && source != target);
    enum { COVERED, UNMATCHED, DUPLICATE, FULL, INTERRUPTED, CORRUPT, INSERT };
    for (int mode = COVERED; mode <= INSERT; ++mode) {
        TxState *tx = mvcc_tx_begin(eng, 0);
        for (int i = 0; i < 128; ++i) {
            uint8_t record[] = {3,1,1, 0, (uint8_t)i};
            if (mode == DUPLICATE && i == 127) record[4] = 0;
            int bad = mode == CORRUPT && i == 127;
            CHECK(mvcc_tx_put(tx, source, i + 1, record, sizeof record - bad) == 0);
        }
        int64_t top = mode == FULL ? INT64_MAX : 999;
        const uint8_t record[] = {2,1, (mode == UNMATCHED ? 255 : 10)};
        CHECK(mvcc_tx_put(tx, target, top, record, sizeof record) == 0);
        SqlBulkPlan p = {.src = source, .dst = target, .pk = -1, .replace = mode != INSERT};
        CHECK(!mvcc_bulk_column(&p, 0, 0, 1)); /* TEXT affinity. */
        CHECK(!mvcc_bulk_column(&p, -1, 0, 3));
        CHECK(!mvcc_bulk_column(&p, 1, 64, 3));
        CHECK(mvcc_bulk_column(&p, 1, 0, 3));
        if (mode != INSERT) CHECK(mvcc_bulk_size(&p, tx, true) == 0);
        uint64_t cap = mvcc_bulk_size(&p, tx, false);
        CHECK(cap == (mode == INSERT ? 512 : 256));
        SqlBulk bulk = {.plan = p};
        int64_t last = -1;
        int32_t interrupt = mode == INTERRUPTED;
        if (mode != INSERT)
            CHECK(mvcc_bulk_prepare(tx, &bulk, true, &last, (uint8_t *)&interrupt) == 0);
#ifdef TEST_BULK_OOM
        if (mode == COVERED || mode == INSERT) {
            for (size_t stride = 8; stride; stride /= 8) {
                uint64_t before = mvcc_tx_read_range_count(tx);
                fail_bytes = cap * stride;
                CHECK(!mvcc_bulk_prepare(tx, &bulk, false, &last, (uint8_t *)&interrupt));
                CHECK(!fail_bytes && !bulk.plan.count && !bulk.tags.ptr && !bulk.values.ptr);
                CHECK(last == -1 && mvcc_tx_read_range_count(tx) == before);
                CHECK(mvcc_tx_trunc_count(tx) == 0 && mvcc_tx_table_count(tx, target) == 1);
            }
        }
#endif
        int rc = mvcc_bulk_prepare(tx, &bulk, false, &last, (uint8_t *)&interrupt);
        CHECK(bulk.tags.len == (rc == 1 ? cap : 0) && bulk.values.len == bulk.tags.len);
        if (mode == COVERED) {
            CHECK(rc == 2 && last == top && mvcc_tx_trunc_count(tx) == 1);
            CHECK(mvcc_tx_read_range_count(tx) >= 2);
            CHECK(mvcc_tx_table_count(tx, target) == 0);
        } else {
            CHECK(last == -1 && mvcc_tx_trunc_count(tx) == 0);
            CHECK(mvcc_tx_table_count(tx, target) == 1);
            if (mode == INSERT) {
                uint8_t row[] = {3,1,1,0,8};
                CHECK(rc == 1 && mvcc_bulk_track(&bulk, 1, row, sizeof row));
                CHECK(!mvcc_bulk_track(&bulk, 2, row, sizeof row));
                row[4] = 10;
                CHECK(!mvcc_bulk_track(&bulk, 3, row, sizeof row));
            } else if (mode == INTERRUPTED) CHECK(rc == -SQLITE_INTERRUPT);
            else if (mode == CORRUPT) CHECK(rc == -SQLITE_CORRUPT);
            else CHECK(rc == 0);
        }
        mvcc_bulk_clear(&bulk);
        CHECK(!bulk.tags.ptr && !bulk.values.ptr && !mvcc_bulk_track(&bulk, 1, record, sizeof record));
        mvcc_bulk_clear(&bulk);
        mvcc_tx_free(tx);
    }
    mvcc_engine_free(eng);
}

static void resume_inserts(void) {
    DbEngine *eng = mvcc_engine_new();
    const uint8_t names[] = {'a','b'}, integer[] = {2,1,2}, text[] = {2,15,'q'};
    int src = mvcc_engine_create_table(eng, names, 1, names, 1);
    int dst = mvcc_engine_create_table(eng, names + 1, 1, names + 1, 1);
    CHECK(src >= 0 && dst >= 0 && src != dst);
    const int pauses[] = {1,64,256,520};
    for (int interrupt = 0; interrupt <= 1; ++interrupt) {
        TxState *tx = mvcc_tx_begin(eng, 0);
        for (int i = 1; i <= 520; ++i) CHECK(!mvcc_tx_put(tx, src, i, integer, sizeof integer));
        for (int i = 0; i < 4; ++i) CHECK(!mvcc_tx_put(tx, src, pauses[i], text, sizeof text));
        BvTableMeta *from = mvcc_write_table_new(src, -1), *to = mvcc_write_table_new(dst, -1);
        CHECK(mvcc_write_table_column(from, 3, 0, SQLITE_NULL, 0, 0, names, 0));
        CHECK(mvcc_write_table_column(to, 3, 0, SQLITE_NULL, 0, 0, names, 0));
        CHECK(mvcc_write_table_column(to, 3, 0, SQLITE_INTEGER, 7, 0, names, 0));
        SqlWriteIndexes *plan = mvcc_indexes_new(0);
        CHECK(mvcc_indexes_table(plan, to));
        SqlTable table = {0};
        SqlTargetMeta meta[2] = {{.affinity = 3}, {.affinity = 3, .int_default = true}};
        SqlWriteTargets targets = {0};
        SqlInsertSpec spec = {.filtered = true, .identity = true};
        int32_t zero = 0, interrupted = 0;
        uint8_t *flag = (uint8_t *)&interrupted;
        CHECK(!mvcc_write_targets(&targets, meta, 2, -1, false, &zero, 1, false));
        CHECK(mvcc_write_project(&targets, &zero, 1, 1, -1, spec.src_col, 2) == 2);
        CHECK(mvcc_write_op(&spec.predicate, 30, 0, 0)); /* column */
        SqlInsertSelect *s = mvcc_insert_select(tx, &table, from, plan, &targets, &spec, flag);
        SqlWriteView view = {0};
        SqlInsertResult result = {0};
        /* The scan owns a frozen copy of the projection. */
        memset(&spec, 0, sizeof spec);
        memset(&targets, 0, sizeof targets);
        bool accepted = false;
        for (int i = 0; i < (interrupt ? 3 : 4); ++i) {
            CHECK(mvcc_insert_select_next(s, eng, tx, &view, accepted, flag) == 1);
            CHECK(view.width == 1 && view.id == pauses[i] && view.cells[0].value.tag == SQLITE_TEXT);
            CHECK(((const uint8_t *)view.slab.data.ptr)[view.cells[0].value.off] == 'q');
            accepted = i % 2;
        }
        interrupted = interrupt;
        CHECK(mvcc_insert_select_next(s, eng, tx, &view, accepted, flag) == (interrupt ? -SQLITE_INTERRUPT : 0));
        mvcc_insert_select_free(s, &view, &result);
        CHECK(!view.slab.data.ptr && result.changes == (interrupt ? 254 : 518));
        CHECK(result.last_id == result.changes);
        for (int i = 1; i <= result.changes; ++i) {
            uint8_t rec[5];
            uint64_t n;
            CHECK(mvcc_tx_get(tx, dst, i, rec, sizeof rec, &n) == 1 && n == sizeof rec);
            CHECK(rec[0] == 3 && rec[2] == 1 && rec[4] == 7);
            CHECK(rec[3] == (i == 63 || i == 518 ? 'q' : 2));
        }
        mvcc_tx_free(tx);
    }
    mvcc_engine_free(eng);
}

static void projected_inserts(sqlite3 *db) {
    exec_ok(db, "CREATE TABLE ps(k INT,q BLOB,v NUMERIC);"
                "INSERT INTO ps VALUES(-9,x'00ff','1e999'),(0,x'',NULL),(12,zeroblob(1280),'-1e999');"
                "ALTER TABLE ps ADD COLUMN d TEXT DEFAULT 'old';"
                "INSERT INTO ps VALUES(14,NULL,'-5.5','new');"
                "CREATE TABLE pd(k INT,q BLOB,v NUMERIC,d TEXT,extra INTEGER DEFAULT 42);"
                "INSERT INTO pd(k,q,v,d) SELECT * FROM ps WHERE q IS NOT NULL");
    check_text(db, "SELECT count(*)||':'||sum(length(q))||':'||min(extra) FROM pd WHERE d='old'", "3:1282:42");
    sqlite3_stmt *s = NULL;
    CHECK(sqlite3_prepare_v2(db, "INSERT INTO pd(k,q,v,d) SELECT q1.* FROM ps AS Q1 WHERE q1.k%?1=?2",
                             -1, &s, NULL) == SQLITE_OK);
    CHECK(sqlite3_bind_int(s, 1, 2) == SQLITE_OK && sqlite3_bind_int(s, 2, 0) == SQLITE_OK);
    CHECK(sqlite3_step(s) == SQLITE_DONE && sqlite3_changes(db) == 3);
    CHECK(sqlite3_reset(s) == SQLITE_OK && sqlite3_bind_double(s, 1, 3.0) == SQLITE_OK);
    CHECK(sqlite3_bind_int(s, 2, 2) == SQLITE_OK);
    CHECK(sqlite3_step(s) == SQLITE_DONE && sqlite3_changes(db) == 1);
    CHECK(sqlite3_finalize(s) == SQLITE_OK);
    check_text(db, "SELECT count(*)||':'||sum(k) FROM pd WHERE d='new'", "2:28");
    exec_ok(db, "CREATE TABLE pt(id INTEGER PRIMARY KEY AUTOINCREMENT, k INT UNIQUE, v TEXT,"
                " d TEXT NOT NULL DEFAULT 'blank', q BLOB);"
                "INSERT INTO pt(q,v,k,d) SELECT q,v,k,d FROM ps WHERE k%2 OR v IS NOT NULL;"
                "INSERT OR IGNORE INTO pt(k) SELECT k FROM ps");
    check_text(db, "SELECT v||':'||d||':'||hex(q) FROM pt WHERE k=-9", "Inf:old:00FF");
    check_text(db, "SELECT v||':'||d||':'||length(q) FROM pt WHERE k=12", "-Inf:old:1280");
    check_text(db, "SELECT id||':'||d FROM pt WHERE k=0", "5:blank");
    check_text(db, "SELECT seq FROM sqlite_sequence WHERE name='pt'", "7");
    exec_ok(db, "CREATE TABLE ps2(k INTEGER PRIMARY KEY, q BLOB UNIQUE);"
                "INSERT INTO ps2 VALUES(-9,x'aa'),(4,x'00ff');"
                "INSERT OR REPLACE INTO ps2 SELECT k,q FROM ps");
    check_text(db, "SELECT count(*) FROM ps2", "4");
    check_text(db, "SELECT k FROM ps2 WHERE q=x'00ff'", "-9");
    check_text(db, "PRAGMA integrity_check", "ok");
    exec_ok(db, "DROP TABLE pt; DROP TABLE ps2; DROP TABLE pd; DROP TABLE ps");
}

static void bulk_rows(sqlite3 *db) {
    exec_ok(db, "CREATE TABLE src(id INTEGER PRIMARY KEY,k INTEGER,s TEXT);"
                "CREATE TABLE dst(k INTEGER UNIQUE,id NUMERIC UNIQUE,s TEXT);"
                "WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<300)"
                " INSERT INTO src SELECT x,x*2,'fresh' FROM n;"
                "INSERT INTO dst VALUES(2,111,'old'),(-1,22,'old');"
                "BEGIN; SAVEPOINT before;"
                "INSERT OR REPLACE INTO dst(id,k,s) SELECT * FROM src");
    check_text(db, "SELECT count(*)||':'||min(rowid)||':'||max(rowid) FROM dst", "300:3:302");
    check_text(db, "SELECT count(*) FROM dst WHERE s='old'", "0");
    exec_ok(db, "ROLLBACK TO before; RELEASE before; COMMIT");
    check_text(db, "SELECT count(*) FROM dst WHERE s='old'", "2");
    exec_ok(db, "INSERT OR IGNORE INTO dst(id,k,s) SELECT * FROM src");
    check_text(db, "SELECT count(*) FROM dst", "299");
    check_text(db, "SELECT count(*) FROM dst WHERE s='old'", "2");
    check_text(db, "PRAGMA integrity_check", "ok");
}

static void rowids(sqlite3 *db) {
    exec_ok(db, "CREATE TABLE a(id INTEGER PRIMARY KEY AUTOINCREMENT,v INT UNIQUE);"
                "INSERT INTO a(v) VALUES(9),(8);"
                "INSERT INTO a VALUES('44',7); DELETE FROM a WHERE id=44;"
                "INSERT INTO a(v) VALUES(6)");
    check_text(db, "SELECT seq FROM sqlite_sequence WHERE name='a'", "45");
    exec_ok(db, "BEGIN; UPDATE sqlite_sequence SET seq=9223372036854775807 WHERE name='a'");
    CHECK(sqlite3_exec(db, "INSERT INTO a(v) VALUES(5)", NULL, NULL, NULL) == SQLITE_FULL);
    exec_ok(db, "ROLLBACK; ALTER TABLE a RENAME TO a2; INSERT INTO a2(v) VALUES(5)");
    check_text(db, "SELECT seq FROM sqlite_sequence WHERE name='a2'", "46");
    exec_ok(db, "DROP TABLE a2");
    check_text(db, "SELECT count(*) FROM sqlite_sequence", "0");

    exec_ok(db, "CREATE TABLE high(id INTEGER PRIMARY KEY,v INTEGER);"
                "INSERT INTO high VALUES(9223372036854775807,1);"
                "INSERT INTO high(v) VALUES(2),(3)");
    check_text(db, "SELECT count(*) FROM high WHERE id>0", "3");
    check_text(db, "PRAGMA integrity_check", "ok");
}

static void ddl_replay(void) {
    DbEngine *eng = mvcc_engine_new();
    const uint8_t names[] = {'a','b','c','i'};
    int a = mvcc_engine_create_table(eng, names, 1, names, 1);
    int b = mvcc_engine_create_table(eng, names + 1, 1, names + 1, 1);
    int c = mvcc_engine_create_table(eng, names + 2, 1, names + 2, 1);
    int index = mvcc_engine_create_index(eng, c, names + 3, 1);
    CHECK(a >= 0 && b >= 0 && c >= 0 && index >= 0);
    TxState *tx = mvcc_tx_begin(eng, 0);
    const uint8_t r1[] = {2,1,7}, r2[] = {2,1,8};
    CHECK(mvcc_tx_put(tx, a, 1, r1, sizeof r1) == 0);
    CHECK(mvcc_tx_truncate_table(tx, a) == 0);
    CHECK(mvcc_tx_put(tx, a, 2, r1, sizeof r1) == 0);
    CHECK(mvcc_tx_put(tx, a, 2, r2, sizeof r2) == 0);
    CHECK(mvcc_tx_put(tx, b, 1, r1, sizeof r1) == 0);
    CHECK(mvcc_tx_delete(tx, b, 2) == 0);
    SqlWriteBatch *batch = mvcc_ddl_batch_save(tx, a, c);
    CHECK(mvcc_ddl_batch_tables(batch) == 2);
    CHECK(mvcc_ddl_batch_rows(batch) == 3);
    CHECK(mvcc_ddl_batch_tid(batch, 0) == c);
    CHECK(mvcc_ddl_batch_tid(batch, 1) == b);
    CHECK(mvcc_ddl_batch_tid(batch, 2) == -1);
    CHECK(!mvcc_ddl_batch_bind(batch, 0, c, 65, -1));
    CHECK(mvcc_ddl_batch_bind(batch, 0, c, 2, -1));
    CHECK(mvcc_ddl_batch_bind(batch, 1, b, 1, -1));
    const int32_t cols[] = {1, 0};
    const uint8_t coll[] = {1, 0};
    const bool desc[] = {true, false};
    const uint8_t value[] = {'a', 0, 'b'};
    CHECK(mvcc_ddl_batch_default(batch, 0, 1, SQLITE_TEXT, 0, 0, value, sizeof value));
    CHECK(mvcc_ddl_batch_index(batch, 0, index, cols, coll, desc, 2));
    mvcc_tx_free(tx);

    tx = mvcc_tx_begin(eng, 0);
    CHECK(mvcc_tx_put(tx, b, 2, r2, sizeof r2) == 0);
    CHECK(mvcc_ddl_batch_replay(batch, eng, tx) == SQLITE_OK);
    CHECK(mvcc_ddl_batch_replay(batch, eng, tx) != SQLITE_OK); /* Single use. */
    mvcc_ddl_batch_free(batch);
    CHECK(mvcc_tx_trunc_count(tx) == 1 && mvcc_tx_get_trunc_tid(tx, 0) == c);
    CHECK(mvcc_tx_idx_write_count(tx) == 1);
    CHECK(mvcc_tx_table_count(tx, a) == 0);
    CHECK(mvcc_tx_table_count(tx, b) == 1);
    CHECK(mvcc_tx_table_count(tx, c) == 1);
    uint8_t out[8];
    uint64_t len;
    CHECK(mvcc_tx_get(tx, b, 2, out, sizeof out, &len) == 0);
    CHECK(mvcc_tx_get(tx, c, 2, out, sizeof out, &len) == 1);
    CHECK(len == sizeof r2 && memcmp(out, r2, len) == 0);
    const uint8_t start = 0, end = 255;
    CHECK(mvcc_tx_idx_range_count(tx, index, &start, 1, &end, 1) == 1);
    uint64_t version;
    CHECK(mvcc_tx_commit(eng, tx, &version) == 0);
    mvcc_tx_free(tx);

    tx = mvcc_tx_begin(eng, 0);
    CHECK(mvcc_tx_put(tx, c, 2, r1, sizeof r1) == 0);
    batch = mvcc_ddl_batch_save(tx, -1, -1);
    mvcc_tx_free(tx);
    tx = mvcc_tx_begin(eng, 0);
    CHECK(mvcc_ddl_batch_bind(batch, 0, c, 2, -1));
    CHECK(mvcc_ddl_batch_default(batch, 0, 1, SQLITE_TEXT, 0, 0, value, sizeof value));
    CHECK(mvcc_ddl_batch_index(batch, 0, index, cols, coll, desc, 2));
    CHECK(mvcc_ddl_batch_replay(batch, eng, tx) == SQLITE_OK);
    mvcc_ddl_batch_free(batch);
    CHECK(mvcc_tx_idx_write_count(tx) == 2); /* Remove old entry, insert new. */
    CHECK(mvcc_tx_idx_range_count(tx, index, &start, 1, &end, 1) == 1);
    CHECK(mvcc_tx_get(tx, c, 2, out, sizeof out, &len) == 1);
    CHECK(len == sizeof r1 && memcmp(out, r1, len) == 0);
    mvcc_tx_free(tx);

    /* A late corruption must undo the earlier truncate, primary insert
       and the index edit, preserving work already in the target log. */
    tx = mvcc_tx_begin(eng, 0);
    CHECK(mvcc_tx_truncate_table(tx, c) == 0);
    CHECK(mvcc_tx_put(tx, c, 3, r1, sizeof r1) == 0);
    CHECK(mvcc_tx_put(tx, c, 4, r1, sizeof r1 - 1) == 0);
    batch = mvcc_ddl_batch_save(tx, -1, -1);
    mvcc_tx_free(tx);
    tx = mvcc_tx_begin(eng, 0);
    CHECK(mvcc_tx_put(tx, b, 9, r2, sizeof r2) == 0);
    CHECK(mvcc_ddl_batch_bind(batch, 0, c, 2, -1));
    CHECK(mvcc_ddl_batch_index(batch, 0, index, cols, coll, desc, 2));
    CHECK(mvcc_ddl_batch_replay(batch, eng, tx) == SQLITE_CORRUPT);
    mvcc_ddl_batch_free(batch);
    CHECK(mvcc_tx_trunc_count(tx) == 0 && mvcc_tx_idx_write_count(tx) == 0);
    CHECK(mvcc_tx_write_count(tx) == 1 && mvcc_tx_table_count(tx, c) == 1);
    CHECK(mvcc_tx_get(tx, b, 9, out, sizeof out, &len) == 1);
    CHECK(mvcc_tx_get(tx, c, 3, out, sizeof out, &len) == 0);
    mvcc_tx_free(tx);
    mvcc_engine_free(eng);
}

/* Verify the successful packed path directly. The same read-only snapshot
 * must remain usable after an optional buffer fails or a scan is cancelled. */
static void packed_integrity(void) {
    enum { ROWS = 293 };
    const uint8_t ddl[] = "CREATE TABLE t(k INTEGER PRIMARY KEY, v TEXT NOT NULL)";
    const char *ix[] = {"CREATE INDEX ix ON t(v DESC)", "CREATE UNIQUE INDEX iy ON t(k DESC, v)"};
    const uint8_t name = 't', record[] = {3, 0, 19, 'A', 0, 'b'};
    uint8_t err[128];
    SqlAstArena *arena = bedrock_sql_arena_new();
    AstView ast = {0};
    bedrock_sql_parse_table_schema(arena, ddl, sizeof ddl - 1, &ast);
    CHECK(!ast.err);
    SqlTable *t = mvcc_table_schema(arena, ddl, sizeof ddl - 1);
    bedrock_sql_arena_free(arena);
    DbEngine *eng = mvcc_engine_new();
    int tid = mvcc_engine_create_table(eng, &name, 1, ddl, sizeof ddl - 1);
    CHECK(tid >= 0);
    TxState *tx = mvcc_tx_begin(eng, 0);
    for (int i = 0; i < ROWS; ++i)
        CHECK(!mvcc_tx_put(tx, tid, i * 3 - 45, record, sizeof record));
    SqlIndexes *indexes = mvcc_schema_indexes_new();
    SqlCollations registry = {0};
    for (int i = 0; i < 2; ++i) {
        SqlIndex *im = mvcc_schema_index_parse((const uint8_t *)ix[i], strlen(ix[i]), err, sizeof err);
        CHECK(!mvcc_schema_index_bind(im, t, err, sizeof err));
        CHECK(!mvcc_schema_populate(eng, tx, tid, t, im, &registry, NULL));
        mvcc_schema_index_put(indexes, im);
    }
    uint64_t version;
    CHECK(!mvcc_tx_commit(eng, tx, &version));
    mvcc_tx_free(tx);
    tx = mvcc_tx_begin(eng, 1);
    SqlIntegrity *s = mvcc_integrity_new(tx, tid, t, indexes, &registry, true);
    CHECK(!mvcc_integrity_status(s) && mvcc_integrity_mask(s) == 3);
    BvTableMeta *meta = mvcc_write_table_new(tid, 0);
    CHECK(mvcc_write_bind_table(meta, t));
    mvcc_table_schema_free(t);
    mvcc_schema_indexes_free(indexes);
    int32_t interrupted = 1;
    CHECK(mvcc_integrity_packed(s, tx, meta, (uint8_t *)&interrupted) == -SQLITE_INTERRUPT);
    CHECK(s->rows == ROWS);
    s->rows = INT64_MAX;
    CHECK(!mvcc_integrity_packed(s, tx, meta, NULL));
    s->rows = ROWS;
#ifdef TEST_BULK_OOM
    const size_t attempts[] = {8 * ROWS, 16 * ROWS, 4096, 8192};
    for (size_t i = 0; i < sizeof attempts / sizeof *attempts; ++i) {
        fail_bytes = attempts[i];
        CHECK(!mvcc_integrity_packed(s, tx, meta, NULL));
        CHECK(!fail_bytes);
    }
#endif
    CHECK(mvcc_integrity_packed(s, tx, meta, NULL) == 1);
    mvcc_integrity_counts(s);
    SqlIntegrityIssue issue = {0};
    CHECK(!mvcc_integrity_issue(s, 0, &issue));
    mvcc_write_table_free(meta);
    mvcc_integrity_free(s);
    mvcc_tx_free(tx);
    mvcc_engine_free(eng);
}

static void paused_scan(void) {
    DbEngine *eng = mvcc_engine_new();
    const uint8_t name = 's', value[] = {2, 19, 'a', 0, 'b'};
    int t = mvcc_engine_create_table(eng, &name, 1, &name, 1);
    TxState *tx = mvcc_tx_begin(eng, 0);
    CHECK(!mvcc_tx_put(tx, t, -1, value, sizeof value));
    CHECK(!mvcc_tx_put(tx, t, 1, value, sizeof value-1));
    CHECK(!mvcc_tx_put(tx, t, 2, value, sizeof value));
    BvTableMeta *meta = mvcc_write_table_new(t, -1);
    CHECK(mvcc_write_table_column(meta, 1, 0, SQLITE_NULL, 0, 0, &name, 0));
    CHECK(mvcc_write_table_column(meta, 1, 0, SQLITE_TEXT, 0, 0, &name, 1));
    SqlWriteView view = {0};
    SqlWriteWalk *walk = mvcc_write_walk(tx, meta, UINT64_MAX);
    CHECK(mvcc_tx_read_range_count(tx) > 0);
    CHECK(mvcc_write_walk_next(walk, &view) == 1 && view.id == -1 && view.width == 2);
    CHECK(!mvcc_tx_truncate_table(tx, t));
    CHECK(!mvcc_tx_put(tx, t, 3, value, sizeof value));
    CHECK(view.cells[0].value.len == 3);
    CHECK(!memcmp((uint8_t *)view.slab.data.ptr + view.cells[0].value.off, value+2, 3));
    CHECK(mvcc_write_walk_next(walk, &view) == -SQLITE_CORRUPT && view.id == 1 && !view.width);
    CHECK(mvcc_write_walk_next(walk, &view) == 1 && view.id == 2);
    CHECK(view.cells[1].value.len == 1 && view.cells[1].value.tag == SQLITE_TEXT);
    CHECK(!mvcc_write_walk_next(walk, &view) && !view.width);
    mvcc_write_walk_free(walk, &view);
    mvcc_tx_free(tx);
    mvcc_engine_free(eng);
}

static void checked_predicates(sqlite3 *db) {
    exec_ok(db, "CREATE TABLE thresholds(n INT); INSERT INTO thresholds VALUES(6);"
                "CREATE TABLE checked_rows(id INTEGER PRIMARY KEY,"
                " v TEXT CHECK(v) CHECK(v IN ('1a','1b','1c')),"
                " n INT CHECK(CASE WHEN n IS NULL THEN NULL ELSE n BETWEEN 1 AND 9 END),"
                " CHECK(id=rowid), CHECK(n < (SELECT max(n) FROM thresholds)));"
                "INSERT OR IGNORE INTO checked_rows VALUES"
                " (1,'1a',4),(2,'1x',5),(3,NULL,NULL),(4,'1c',7)");
    check_text(db, "SELECT group_concat(id) FROM checked_rows", "1,3");

    /* A nested SELECT may change its plan. A later execution must see
     * the new value while ordinary checks keep their schema bindings. */
    sqlite3_stmt *stmt = NULL;
    CHECK(sqlite3_prepare_v2(db, "UPDATE OR IGNORE checked_rows SET v='1b',n=7 WHERE id=1",
                             -1, &stmt, NULL) == SQLITE_OK);
    CHECK(sqlite3_step(stmt) == SQLITE_DONE && sqlite3_changes(db) == 0);
    CHECK(sqlite3_reset(stmt) == SQLITE_OK);
    exec_ok(db, "UPDATE thresholds SET n=8");
    CHECK(sqlite3_step(stmt) == SQLITE_DONE && sqlite3_changes(db) == 1);
    CHECK(sqlite3_finalize(stmt) == SQLITE_OK);
    check_text(db, "SELECT v||n FROM checked_rows WHERE id=1", "1b7");
    exec_ok(db, "UPDATE thresholds SET n=4");
    check_text(db, "PRAGMA integrity_check(checked_rows)", "CHECK constraint failed in checked_rows");
    exec_ok(db, "DROP TABLE checked_rows; DROP TABLE thresholds");
}

static void backfill_checks(sqlite3 *db) {
    exec_ok(db, "CREATE TABLE orig(id INTEGER PRIMARY KEY, v TEXT, b BLOB, "
                " w TEXT AS (upper(v)) VIRTUAL);"
                "WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<315)"
                " INSERT INTO orig(id,v,b) SELECT x,'a'||x,zeroblob(x+512) FROM n;"
                "ALTER TABLE orig ADD COLUMN suffix TEXT DEFAULT '-end'; BEGIN");
    CHECK(sqlite3_exec(db, "ALTER TABLE orig ADD COLUMN g TEXT AS (w||suffix) VIRTUAL CHECK(id<302)",
                       NULL, NULL, NULL) == SQLITE_CONSTRAINT);
    check_text(db, "SELECT length(b) FROM orig WHERE id=302", "814");
    exec_ok(db, "ALTER TABLE orig ADD COLUMN g TEXT AS (w||suffix) VIRTUAL NOT NULL; COMMIT");
    check_text(db, "SELECT g FROM orig WHERE id=302", "A302-end");
    check_text(db, "SELECT count(*) FROM orig WHERE g=w||suffix", "315");
    check_text(db, "PRAGMA integrity_check", "ok");
    exec_ok(db, "DROP TABLE orig");
}

static void ddl_rows(sqlite3 *db) {
    exec_ok(db, "CREATE TABLE source(id INTEGER PRIMARY KEY, k INT, v TEXT, b BLOB,"
                " UNIQUE(k DESC,v COLLATE NOCASE));"
                "WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<305)"
                " INSERT INTO source SELECT x,x,'Hi',zeroblob(321) FROM n;"
                "BEGIN; DELETE FROM source WHERE id%5=0;"
                "UPDATE source SET k=k+1000 WHERE id%7=0;"
                "ALTER TABLE source RENAME TO target;"
                "ALTER TABLE target ADD COLUMN extra INTEGER AS (k+1) VIRTUAL");
    check_text(db, "SELECT count(*) FROM target WHERE extra=k+1", "244");
    check_text(db, "SELECT length(b) FROM target WHERE k=1007 AND v='Hi'", "321");
    check_text(db, "PRAGMA integrity_check", "ok");
    exec_ok(db, "DROP TABLE target; ROLLBACK");
    check_text(db, "SELECT count(*) FROM source", "305");
    check_text(db, "PRAGMA integrity_check", "ok");
}

/* 128 records fit in one backup page. Include an empty table, a partial
 * page, sqlite_sequence, escaped DROP names, and multi-column autoindexes. */
static void backup_steps(void) {
    sqlite3 *src = NULL, *dst = NULL;
    CHECK(sqlite3_open(":memory:", &src) == SQLITE_OK);
    CHECK(sqlite3_open(":memory:", &dst) == SQLITE_OK);
    exec_ok(src, "CREATE TABLE empty(x TEXT);"
                 "CREATE TABLE a(id INTEGER PRIMARY KEY AUTOINCREMENT,k INT,s TEXT,b BLOB,"
                 " UNIQUE(k DESC,s COLLATE NOCASE));"
                 "WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<129)"
                 " INSERT INTO a(k,s,b) SELECT x,'Ai',zeroblob(512+x) FROM n;"
                 "CREATE TABLE b(id INTEGER PRIMARY KEY,s TEXT UNIQUE);"
                 "INSERT INTO b SELECT id-100,id||'z' FROM a WHERE id<=128;"
                 "CREATE VIEW v AS SELECT id,b FROM a WHERE k=129;");
    exec_ok(dst, "CREATE TABLE \"old\"\"t\"(x); INSERT INTO \"old\"\"t\" VALUES(41);"
                 "CREATE VIEW \"old\"\"v\" AS SELECT x+1 FROM \"old\"\"t\";");
    for (int abort = 1; abort >= 0; --abort) {
        sqlite3_backup *bk = sqlite3_backup_init(dst, "main", src, "main");
        CHECK(bk && sqlite3_backup_pagecount(bk) == 6 && sqlite3_backup_remaining(bk) == 6);
        CHECK(sqlite3_backup_step(bk, 0) == SQLITE_OK && sqlite3_backup_remaining(bk) == 6);
        CHECK(sqlite3_backup_step(bk, 3) == SQLITE_OK && sqlite3_backup_remaining(bk) == 3);
        CHECK(sqlite3_backup_step(bk, 2) == SQLITE_OK && sqlite3_backup_remaining(bk) == 1);
        if (!abort) {
            CHECK(sqlite3_backup_step(bk, 1) == SQLITE_DONE && sqlite3_backup_remaining(bk) == 0);
            CHECK(sqlite3_backup_step(bk, -1) == SQLITE_DONE && sqlite3_backup_pagecount(bk) == 6);
        }
        CHECK(sqlite3_backup_finish(bk) == SQLITE_OK);
        if (abort) check_text(dst, "SELECT * FROM \"old\"\"v\"", "42");
    }
    check_text(dst, "SELECT length(b) FROM v", "641");
    check_text(dst, "SELECT count(*) FROM empty", "0");
    check_text(dst, "SELECT count(*) FROM b", "128");
    check_text(dst, "SELECT s FROM b WHERE id=-99", "1z");
    CHECK(sqlite3_exec(dst, "INSERT INTO a(k,s) VALUES(129,'aI')", NULL, NULL, NULL) == SQLITE_CONSTRAINT);
    exec_ok(dst, "INSERT INTO a(k,s) VALUES(130,'ai')");
    check_text(dst, "SELECT id FROM a WHERE k=130", "130");
    check_text(dst, "PRAGMA integrity_check", "ok");
    CHECK(sqlite3_close(src) == SQLITE_OK && sqlite3_close(dst) == SQLITE_OK);
}

/* Several indexes can cover the same column. Change a key after the
 * first 64 entries and probe a different victim after 66 UNIQUE hits. */
/* Length-aware comparison, including escaped zero bytes in index keys. */
static int folded_char(const unsigned char **p, int *n) {
    while (*n > 0) {
        --*n;
        int c = *(*p)++;
        if (c != '.') return c >= 'A' && c <= 'Z' ? c + ('a' - 'A') : c;
    }
    return -1;
}

static int folded(void *arg, int n, const void *a, int m, const void *b) {
    const unsigned char *lhs = a, *rhs = b;
    (void)arg;
    for (;;) {
        int x = folded_char(&lhs, &n);
        int y = folded_char(&rhs, &m);
        if (x != y || x < 0) return x - y;
    }
}

static int all_equal(void *arg, int n, const void *a, int m, const void *b) {
    (void)arg; (void)n; (void)a; (void)m; (void)b;
    return 0;
}

static void collated_integrity(void) {
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK);
    CHECK(sqlite3_create_collation(db, "fold", SQLITE_UTF8, NULL, folded) == SQLITE_OK);
    exec_ok(db, "CREATE TABLE t(k TEXT COLLATE fold); CREATE UNIQUE INDEX uk ON t(k);"
                "INSERT INTO t VALUES('a'),('b'),(NULL),(NULL)");
    check_text(db, "PRAGMA integrity_check", "ok");
    CHECK(sqlite3_create_collation(db, "fold", SQLITE_UTF8, NULL, NULL) == SQLITE_OK);
    CHECK(sqlite3_exec(db, "PRAGMA quick_check", NULL, NULL, NULL) == SQLITE_ERROR);
    CHECK(strstr(sqlite3_errmsg(db), "no such collation sequence: fold") != NULL);
    CHECK(sqlite3_create_collation(db, "fold", SQLITE_UTF8, NULL, all_equal) == SQLITE_OK);
    check_text(db, "PRAGMA integrity_check", "non-unique entry in index uk");
    check_text(db, "PRAGMA quick_check", "ok");
    CHECK(sqlite3_close(db) == SQLITE_OK);
}

static void collated_index_ddl(void) {
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK);
    CHECK(sqlite3_create_collation(db, "fold", SQLITE_UTF8, NULL, folded) == SQLITE_OK);
    exec_ok(db, "CREATE TABLE ux(id INTEGER PRIMARY KEY,a TEXT COLLATE fold,b TEXT COLLATE nocase);"
                "INSERT INTO ux VALUES(1,'A.2','B'),(2,'a2','b'),(3,'a2','C'),(4,NULL,NULL),(5,NULL,NULL);"
                "BEGIN");
    const char *ddl = "CREATE UNIQUE INDEX uxa ON ux(a DESC,b)";
    CHECK(sqlite3_exec(db, ddl, NULL, NULL, NULL) == SQLITE_CONSTRAINT);
    check_text(db, "SELECT count(*) FROM sqlite_master WHERE name='uxa'", "0");
    exec_ok(db, "DELETE FROM ux; INSERT INTO ux VALUES(1,'A.2','B'),(2,'a2','b'),(3,'a2','C'),"
                "(4,'a2',NULL),(5,'A.2',NULL)");
    CHECK(sqlite3_exec(db, ddl, NULL, NULL, NULL) == SQLITE_CONSTRAINT);
    exec_ok(db, "UPDATE ux SET a='z' WHERE id=1");
    exec_ok(db, ddl);
    exec_ok(db, "COMMIT; ALTER TABLE ux RENAME COLUMN a TO k; ALTER TABLE ux RENAME TO u2");
    check_text(db, "PRAGMA integrity_check", "ok");
    CHECK(sqlite3_create_collation(db, "fold", SQLITE_UTF8, NULL, NULL) == SQLITE_OK);
    CHECK(sqlite3_exec(db, "CREATE INDEX uxk ON u2(k)", NULL, NULL, NULL) == SQLITE_ERROR);
    CHECK(strstr(sqlite3_errmsg(db), "no such collation sequence: fold") != NULL);
    exec_ok(db, "CREATE INDEX uxk ON u2(k COLLATE binary)");
    CHECK(sqlite3_close(db) == SQLITE_OK);
}

static void tracked_custom_probes(void) {
    DbEngine *eng = mvcc_engine_new();
    const uint8_t t = 't', x = 'x';
    int table = mvcc_engine_create_table(eng, &t, 1, &t, 1);
    int index = mvcc_engine_create_index(eng, table, &x, 1);
    CHECK(table >= 0 && index >= 0);
    TxState *tx = mvcc_tx_begin(eng, 0);
    SqlWriteIndexes *plan = mvcc_indexes_new(1);
    const int32_t cols[] = {0,1};
    const uint8_t coll[] = {0,3}, text[] = {'x',0,'y'};
    const bool desc[] = {false,true};
    CHECK(mvcc_indexes_bind(plan, index, cols, coll, desc, 2, true, true));
    int64_t id = 0;
    for (int i = 0; i < 2; ++i) {
        CHECK(mvcc_indexes_start(plan, false, i+1, false) == 0);
        CHECK(mvcc_indexes_value(plan, SQLITE_INTEGER, i, 0, text, 0) == 1);
        CHECK(mvcc_indexes_value(plan, SQLITE_TEXT, 0, 0, text, sizeof text) == -1);
        CHECK(mvcc_indexes_next(plan, tx, 0, &id, NULL) == -1);
        CHECK(mvcc_tx_idx_read_range_count(tx) == (uint64_t)i+1);
        CHECK(mvcc_indexes_apply(plan, tx, false) == 0);
    }
    CHECK(mvcc_indexes_start(plan, false, 3, false) == 0);
    CHECK(mvcc_indexes_value(plan, SQLITE_INTEGER, 1, 0, text, 0) == 1);
    CHECK(mvcc_indexes_value(plan, SQLITE_TEXT, 0, 0, text, sizeof text) == -1);
    int32_t interrupted = 1;
    CHECK(mvcc_indexes_next(plan, tx, 0, &id, (uint8_t *)&interrupted) == -SQLITE_INTERRUPT);
    CHECK(mvcc_indexes_next(plan, tx, 0, &id, NULL) == 0 && id == 2);
    CHECK(!mvcc_indexes_delete_hit(plan, tx, id));
    mvcc_indexes_free(plan);
    mvcc_tx_free(tx);
    mvcc_engine_free(eng);
}

static void collated_writes(void) {
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK);
    CHECK(sqlite3_create_collation(db, "fold", SQLITE_UTF8, NULL, folded) == SQLITE_OK);
    exec_ok(db, "CREATE TABLE t(id INTEGER PRIMARY KEY,a TEXT COLLATE fold UNIQUE,v INT);"
                "INSERT INTO t VALUES(1,'z.1',1),(2,'a.2',2)");
    CHECK(sqlite3_exec(db, "INSERT INTO t VALUES(3,'Z1',3)", NULL, NULL, NULL) == SQLITE_CONSTRAINT);
    exec_ok(db, "INSERT OR IGNORE INTO t VALUES(3,'Z1',3);"
                "INSERT INTO t VALUES(3,'Z1',3) ON CONFLICT(a) DO UPDATE SET v=excluded.v");
    check_text(db, "SELECT v FROM t WHERE id=1", "3");
    exec_ok(db, "REPLACE INTO t VALUES(3,'Z1',4)");
    check_text(db, "SELECT count(*) FROM t WHERE id=1", "0");
    check_text(db, "PRAGMA integrity_check", "ok");
    /* The first phase removes both old spellings before either new probe. */
    exec_ok(db, "UPDATE t SET a=CASE id WHEN 2 THEN 'z.1' ELSE 'A2' END");
    CHECK(sqlite3_exec(db, "UPDATE t SET a='a.2' WHERE id=2", NULL, NULL, NULL) == SQLITE_CONSTRAINT);
    check_text(db, "SELECT a FROM t WHERE id=2", "z.1");
    exec_ok(db, "CREATE TABLE u(a TEXT COLLATE fold,b TEXT COLLATE nocase,c TEXT COLLATE fold);"
                "CREATE UNIQUE INDEX uabc ON u(b DESC,a DESC,c);"
                "INSERT INTO u VALUES(CAST(X'410042' AS TEXT),'T','x.y'),"
                "(CAST(X'410042' AS TEXT),'T','q'),(NULL,'t','XY'),(NULL,'T','xy')");
    CHECK(sqlite3_exec(db, "INSERT INTO u VALUES(CAST(X'61002e62' AS TEXT),'t','XY')",
                       NULL, NULL, NULL) == SQLITE_CONSTRAINT);
    exec_ok(db, "REPLACE INTO u VALUES(CAST(X'61002e62' AS TEXT),'t','XY')");
    check_text(db, "SELECT count(*) FROM u", "4");
    check_text(db, "PRAGMA integrity_check", "ok");
    sqlite3_stmt *st = NULL;
    CHECK(sqlite3_prepare_v2(db, "INSERT OR IGNORE INTO t VALUES(4,'A.2',9)", -1, &st, NULL) == SQLITE_OK);
    CHECK(sqlite3_step(st) == SQLITE_DONE && sqlite3_changes(db) == 0);
    CHECK(sqlite3_reset(st) == SQLITE_OK);
    CHECK(sqlite3_create_collation(db, "fold", SQLITE_UTF8, NULL, NULL) == SQLITE_OK);
    CHECK(sqlite3_step(st) == SQLITE_ERROR);
    CHECK(strstr(sqlite3_errmsg(db), "no such collation sequence: fold") != NULL);
    sqlite3_reset(st);
    CHECK(sqlite3_exec(db, "DELETE FROM t WHERE id=2", NULL, NULL, NULL) == SQLITE_ERROR);
    CHECK(sqlite3_exec(db, "UPDATE t SET a='c' WHERE id=4", NULL, NULL, NULL) == SQLITE_ERROR);
    exec_ok(db, "UPDATE t SET v=5 WHERE id=2");
    CHECK(sqlite3_create_collation(db, "fold", SQLITE_UTF8, NULL, folded) == SQLITE_OK);
    CHECK(sqlite3_step(st) == SQLITE_DONE && sqlite3_changes(db) == 0);
    CHECK(sqlite3_finalize(st) == SQLITE_OK);
    check_text(db, "SELECT v FROM t WHERE id=2", "5");
    check_text(db, "PRAGMA integrity_check", "ok");
    CHECK(sqlite3_close(db) == SQLITE_OK);
}

static void collated_parents(void) {
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK);
    CHECK(sqlite3_create_collation(db, "fold", SQLITE_UTF8, NULL, folded) == SQLITE_OK);
    exec_ok(db, "PRAGMA foreign_keys=ON;"
                "CREATE TABLE p(id INTEGER PRIMARY KEY,k TEXT COLLATE fold,v TEXT COLLATE nocase,UNIQUE(v,k));"
                "CREATE TABLE c(id INTEGER PRIMARY KEY,f TEXT,w TEXT,"
                "FOREIGN KEY(f,w) REFERENCES p(k,v) ON UPDATE CASCADE ON DELETE CASCADE "
                "DEFERRABLE INITIALLY DEFERRED);"
                "INSERT INTO p VALUES(1,'a2','B'),(2,'b3','C');"
                "INSERT INTO c VALUES(1,'A.2','b'),(2,'B.3','C');"
                "UPDATE p SET k='A..2' WHERE id=1");
    /* An equal parent spelling leaves the original child spelling intact. */
    check_text(db, "SELECT f FROM c WHERE id=1", "A.2");
    exec_ok(db, "UPDATE p SET k='new'||id;"
                "BEGIN; INSERT INTO c VALUES(3,'New.3','d'); INSERT INTO p VALUES(3,'new3','D'); COMMIT;"
                "DELETE FROM p WHERE id=2");
    check_text(db, "SELECT f FROM c WHERE id=1", "new1");
    check_text(db, "SELECT count(*) FROM c", "2");
    CHECK(sqlite3_exec(db, "INSERT INTO c VALUES(4,'new.1','D')", NULL, NULL, NULL) == SQLITE_CONSTRAINT);
    exec_ok(db, "CREATE TABLE m(k TEXT COLLATE fold);"
                "CREATE UNIQUE INDEX mk ON m(k COLLATE binary);"
                "CREATE TABLE mc(v TEXT REFERENCES m(k));"
                "INSERT INTO m VALUES('a')");
    CHECK(sqlite3_exec(db, "INSERT INTO mc VALUES('a')", NULL, NULL, NULL) == SQLITE_ERROR);
    CHECK(strstr(sqlite3_errmsg(db), "foreign key mismatch") != NULL);
    exec_ok(db, "CREATE TABLE pk(k TEXT COLLATE fold,PRIMARY KEY(k COLLATE binary));"
                "CREATE TABLE kc(v TEXT REFERENCES pk);"
                "INSERT INTO pk VALUES('x'); INSERT INTO kc VALUES('x')");
    CHECK(sqlite3_exec(db, "INSERT INTO kc VALUES('X')", NULL, NULL, NULL) == SQLITE_CONSTRAINT);
    check_text(db, "PRAGMA integrity_check", "ok");
    CHECK(sqlite3_create_collation(db, "fold", SQLITE_UTF8, NULL, NULL) == SQLITE_OK);
    CHECK(sqlite3_exec(db, "INSERT INTO c VALUES(4,'new3','D')", NULL, NULL, NULL) == SQLITE_ERROR);
    CHECK(strstr(sqlite3_errmsg(db), "no such collation sequence: fold") != NULL);
    exec_ok(db, "INSERT INTO kc VALUES('x')");
    CHECK(sqlite3_close(db) == SQLITE_OK);
}

static void many_indexes(void) {
    sqlite3 *db = NULL;
    sqlite3_stmt *s = NULL;
    char sql[128];
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK);
    exec_ok(db, "CREATE TABLE w(id INTEGER PRIMARY KEY,a INT,b TEXT COLLATE NOCASE,v INT)");
    for (int i = 0; i < 66; ++i) {
        snprintf(sql, sizeof sql, "CREATE UNIQUE INDEX wa%d ON w(a %s)", i, i%2 ? "DESC" : "ASC");
        exec_ok(db, sql);
    }
    CHECK(sqlite3_prepare_v2(db, "INSERT INTO w VALUES(?1,100+?1,?2,10)", -1, &s, NULL) == SQLITE_OK);
    CHECK(sqlite3_bind_int(s, 1, 1) == SQLITE_OK);
    CHECK(sqlite3_bind_text(s, 2, "alpha", -1, SQLITE_STATIC) == SQLITE_OK);
    CHECK(sqlite3_step(s) == SQLITE_DONE);
    CHECK(sqlite3_reset(s) == SQLITE_OK);
    exec_ok(db, "CREATE UNIQUE INDEX wb ON w(b DESC)");
    CHECK(sqlite3_bind_int(s, 1, 2) == SQLITE_OK);
    CHECK(sqlite3_bind_text(s, 2, "beta", -1, SQLITE_STATIC) == SQLITE_OK);
    CHECK(sqlite3_step(s) == SQLITE_DONE);
    CHECK(sqlite3_finalize(s) == SQLITE_OK);
    check_text(db, "SELECT id FROM w INDEXED BY wb WHERE b='BETA'", "2");
    CHECK(sqlite3_exec(db, "INSERT INTO w VALUES(3,103,'ALPHA',30)", NULL, NULL, NULL) == SQLITE_CONSTRAINT);
    exec_ok(db, "INSERT INTO w VALUES(3,101,'beta',40) ON CONFLICT(b) DO UPDATE SET v=excluded.v");
    check_text(db, "SELECT v FROM w WHERE id=2", "40");
    exec_ok(db, "UPDATE OR IGNORE w SET b='Alpha' WHERE id=2;"
                "UPDATE w SET b=CASE id WHEN 1 THEN 'beta' ELSE 'alpha' END;"
                "UPDATE w SET v=v+1 WHERE b='ALPHA'");
    check_text(db, "SELECT v FROM w INDEXED BY wb WHERE b='alpha'", "41");
    exec_ok(db, "CREATE TABLE ws(id INTEGER PRIMARY KEY,a INT,b TEXT,v INT);"
                "INSERT INTO ws VALUES(3,103,'gamma',30),(4,104,'delta',40);"
                "INSERT INTO w SELECT * FROM ws;"
                "DELETE FROM w WHERE b='GAMMA'");
    check_text(db, "SELECT count(*) FROM w INDEXED BY wa65 WHERE a=103", "0");
    check_text(db, "DELETE FROM w WHERE id=4 RETURNING b", "delta");
    exec_ok(db, "REPLACE INTO w VALUES(5,101,'ALPHA',50)");
    check_text(db, "SELECT count(*) FROM w", "1");
    check_text(db, "SELECT id FROM w INDEXED BY wb WHERE b='alpha'", "5");
    check_text(db, "PRAGMA integrity_check", "ok");

    exec_ok(db, "PRAGMA foreign_keys=ON;"
                "CREATE TABLE wc(x,p INT REFERENCES w(id) ON UPDATE CASCADE ON DELETE CASCADE)");
    for (int i = 0; i < 65; ++i) {
        snprintf(sql, sizeof sql, "CREATE INDEX wc%d ON wc(x)", i);
        exec_ok(db, sql);
    }
    exec_ok(db, "CREATE INDEX wcp ON wc(p); INSERT INTO wc VALUES(6,5); UPDATE w SET id=8");
    check_text(db, "SELECT x FROM wc INDEXED BY wcp WHERE p=8", "6");
    exec_ok(db, "DELETE FROM w WHERE id=8");
    check_text(db, "SELECT count(*) FROM wc", "0");
    check_text(db, "PRAGMA integrity_check", "ok");
    CHECK(sqlite3_close(db) == SQLITE_OK);
}

int main(void) {
    sqlite3 *db = NULL;
    expression_limits();
    target_plans();
    bound_values();
    resume_inserts();
    resume_updates();
    delete_scans();
    replace_victims();
    staged_indexes();
    parent_scan();
    drop_rules();
    populate_index(0);
    populate_index(1);
    child_snapshots();
    proposed_rows();
    check_constraints();
    write_reads();
    write_records();
    ddl_replay();
    many_indexes();
    tracked_custom_probes();
    collated_writes();
    collated_parents();
    collated_index_ddl();
    backup_steps();
    bulk_preflight();
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK);
    drop_tables(db);
    build_indexes(db);
    prepared_writes(db);
    upsert_clauses(db);
    upsert_candidates(db);
    cascade_candidates();
    cascade_keys(db);
    delete_actions(db);
    returning_rows(db);
    insert_candidates(db);
    staged_values(db);
    packed_values(db);
    prepared_inputs(db);
    updated_indexes(db);
    update_candidates(db);
    update_values(db);
    prepared_ranges(db);
    prepared_deletes(db);
    prepared_indexes(db);
    self_references(db);
    trigger_programs();
    deferred_scan();
    deferred_parents(db);
    projected_inserts(db);
    bulk_rows(db);
    rowids(db);
    packed_integrity();
    collated_integrity();
    paused_scan();
    checked_predicates(db);
    backfill_checks(db);
    ddl_rows(db);
    CHECK(sqlite3_close(db) == SQLITE_OK);
    puts("Checked write tests passed");
    return 0;
}
