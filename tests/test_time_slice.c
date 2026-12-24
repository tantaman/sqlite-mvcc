/*
 * test_time_slice.c — statements that take turns on one thread
 * (`db_worker_set_time_slice`), on an in-memory object store.
 *
 *   1. Every kind of statement gives the same result when it pauses at every chance
 *   2. Another connection's queries run while a long statement is paused
 *   3. `db_reset` / `db_finalize` of a paused write undoes it
 *   4. `sqlite3_interrupt` stops a paused write, and it is undone
 *   5. A commit outside a statement, while a statement that is committing is paused
 *   6. Several paused writers on one table: every row lands once or is refused
 *   7. Threads that open the same database at the same time
 */

#if defined(__linux__)
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#endif

#include "mvcc_sqlite.h"

#include <inttypes.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define REQUIRE(cond, ...)                                                  \
    do {                                                                    \
        if (!(cond)) {                                                      \
            fprintf(stderr, "    [FAIL] %s:%d: ", __FILE__, __LINE__);      \
            fprintf(stderr, __VA_ARGS__);                                   \
            fprintf(stderr, "\n");                                          \
            goto fail;                                                      \
        }                                                                   \
    } while (0)

enum { N_ROWS = 3000 };

typedef struct {
    int rc;         /* DB_DONE, or the error */
    int yields;
    long rows;
    uint64_t hash;  /* of all values, in order */
} result;

/* One step that is not a wait for storage. */
static int step(db_worker *w, db_stmt *st) {
    int rc;
    while ((rc = db_step(st)) == DB_WAIT_IO) {
        db_worker_poll(w, 50);
        while (db_worker_next_ready(w)) { }
    }
    return rc;
}

static result finish(db_worker *w, db_stmt *st) {
    result r = { 0, 0, 0, 1469598103934665603ull };
    for (;;) {
        int rc = step(w, st);
        if (rc == DB_YIELD) {
            r.yields++;
            while (db_worker_next_ready(w)) { }
        } else if (rc == DB_ROW) {
            r.rows++;
            for (int i = 0; i < db_column_count(st); i++) {
                const char *s = db_column_text(st, i);
                for (; s && *s; s++) r.hash = (r.hash ^ (unsigned char)*s) * 1099511628211ull;
                r.hash = r.hash * 31 + (s ? 7 : 8);
            }
        } else {
            r.rc = rc;
            return r;
        }
    }
}

static result run(db_worker *w, db_conn *c, const char *sql) {
    db_stmt *st = NULL;
    result r = { 0, 0, 0, 0 };
    r.rc = db_prepare(c, sql, -1, &st, NULL);
    if (r.rc == DB_OK) r = finish(w, st);
    if (r.rc != DB_DONE) fprintf(stderr, "    %d %s: %s\n", r.rc, db_errmsg(c), sql);
    if (st) db_finalize(st);
    return r;
}

static int64_t number(db_worker *w, db_conn *c, const char *sql) {
    db_stmt *st = NULL;
    int64_t n = -1;
    if (db_prepare(c, sql, -1, &st, NULL) != DB_OK) return -1;
    int rc;
    while ((rc = step(w, st)) == DB_YIELD) { }
    if (rc == DB_ROW) n = db_column_int64(st, 0);
    db_finalize(st);
    return n;
}

typedef struct {
    const db_object_store_ops *ops;
    void *mem;
    db_engine *eng;
    db_worker *w;
    db_conn *c;
} fixture;

/* A table `t` with an index, and an empty `copy`. */
static int fixture_open(fixture *f, const char *name) {
    memset(f, 0, sizeof *f);
    f->mem = db_object_store_mem_create(0, &f->ops);
    if (!f->mem || db_engine_open_object(name, f->ops, f->mem, 0, NULL, 0, 64, 0, &f->eng) != DB_OK) return 0;
    f->w = db_worker_create_async(16, 0);
    if (!f->w || db_conn_open(f->eng, f->w, &f->c) != DB_OK) return 0;
    static const char *const setup[] = {
        "CREATE TABLE t (id INTEGER PRIMARY KEY, k INTEGER, g INTEGER, name TEXT)",
        "CREATE INDEX t_k ON t(k)",
        "CREATE TABLE copy (id INTEGER PRIMARY KEY, k INTEGER, name TEXT)",
        "CREATE INDEX copy_k ON copy(k)",
    };
    for (size_t i = 0; i < sizeof setup / sizeof *setup; i++)
        if (run(f->w, f->c, setup[i]).rc != DB_DONE) return 0;
    char sql[256];
    snprintf(sql, sizeof sql,
             "WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM c WHERE i < %d) "
             "INSERT INTO t SELECT i, (i * 7919) %% 5003, i %% 50, 'customer ' || i FROM c", N_ROWS);
    return run(f->w, f->c, sql).rc == DB_DONE;
}

static void fixture_close(fixture *f) {
    if (f->c) db_conn_close(f->c);
    if (f->w) db_worker_destroy(f->w);
    if (f->eng) db_engine_close(f->eng);
    if (f->mem) db_object_store_mem_destroy(f->mem);
}

/* ---- 1 ---- */

static const char *const KINDS[] = {
    "SELECT id FROM t WHERE name LIKE '%99%'",
    "SELECT a.id, b.id FROM t a JOIN t b ON a.k = b.k AND a.id < b.id",
    "SELECT id, name FROM t ORDER BY name LIMIT 20",
    "SELECT id FROM t ORDER BY k, id LIMIT 2000",
    "SELECT id, name FROM t ORDER BY name DESC",
    "SELECT DISTINCT k FROM t ORDER BY k",
    "SELECT count(*), sum(k), avg(g), max(name) FROM t WHERE name LIKE '%9%'",
    "SELECT g, count(*), sum(k), group_concat(id) FROM t GROUP BY g HAVING count(*) > 1",
    "SELECT k, count(*) FROM t GROUP BY k",
    "SELECT id, sum(k) OVER (PARTITION BY g ORDER BY id), rank() OVER (ORDER BY k) FROM t",
    "WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM c WHERE i < 5000) SELECT max(i), count(*) FROM c",
    "WITH x AS MATERIALIZED (SELECT k, id FROM t) SELECT count(*), sum(a.k) FROM x a JOIN x b ON a.id = b.id WHERE a.id <= 50",
    "SELECT k FROM t UNION SELECT id FROM t ORDER BY 1",
    "SELECT k FROM t INTERSECT SELECT id FROM t",
    "SELECT k FROM t EXCEPT SELECT g FROM t",
    "SELECT id FROM t a WHERE id <= 200 AND (SELECT count(*) FROM t b WHERE b.k > a.k AND b.id <= 200) > 100",
    "SELECT count(*) FROM t WHERE k IN (SELECT id FROM t WHERE g = 3)",
    "INSERT INTO copy SELECT id, k, name FROM t WHERE id % 3 > 0",
    "UPDATE copy SET k = k + 1, name = name || '!' WHERE id % 2 = 0",
    "INSERT INTO copy SELECT id, k, name FROM t ON CONFLICT(id) DO UPDATE SET k = excluded.k",
    "UPDATE copy SET name = name || 'x' WHERE id % 5 = 0 RETURNING id, name",
    "DELETE FROM copy WHERE id % 7 = 0",
    "CREATE INDEX t_name ON t(name)",
    "SELECT id FROM t WHERE name > 'customer 5' ORDER BY name",
    "ALTER TABLE copy ADD COLUMN extra TEXT DEFAULT 'x'",
    "PRAGMA integrity_check",
    "SELECT * FROM copy ORDER BY id",
    "SELECT k, id FROM copy INDEXED BY copy_k ORDER BY k, id",
    "DROP INDEX t_name",
    "DELETE FROM copy",
    "DROP TABLE copy",
};

static int test_same_results(void) {
    int ok = 0, yields = 0;
    fixture a, b;
    memset(&b, 0, sizeof b);
    REQUIRE(fixture_open(&a, "whole") && fixture_open(&b, "paused"), "setup failed");
    db_worker_set_time_slice(b.w, 1);
    for (size_t i = 0; i < sizeof KINDS / sizeof *KINDS; i++) {
        result x = run(a.w, a.c, KINDS[i]), y = run(b.w, b.c, KINDS[i]);
        REQUIRE(x.rc == DB_DONE && y.rc == DB_DONE, "rc %d and %d", x.rc, y.rc);
        REQUIRE(x.rows == y.rows && x.hash == y.hash, "%ld and %ld rows, or other values: %s",
                x.rows, y.rows, KINDS[i]);
        REQUIRE(db_changes(a.c) == db_changes(b.c), "%d and %d changes: %s",
                db_changes(a.c), db_changes(b.c), KINDS[i]);
        yields += y.yields;
    }
    REQUIRE(yields > 10000, "only %d pauses", yields);
    ok = 1;
fail:
    fixture_close(&a);
    fixture_close(&b);
    return ok;
}

/* ---- 2 ---- */

static int test_others_run(void) {
    static const char *const LONG[] = {
        "SELECT sum(k), max(name) FROM t WHERE name LIKE '%9%'",
        "SELECT id, sum(k) OVER (PARTITION BY g ORDER BY id) FROM t LIMIT 1",
        "SELECT id, name FROM t ORDER BY name LIMIT 1",
        "WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM c WHERE i < 20000) SELECT max(i) FROM c",
        "INSERT INTO copy SELECT id, k, name FROM t",
        "UPDATE copy SET k = k + 1",
        "DELETE FROM copy WHERE id > 0",
    };
    int ok = 0;
    fixture f;
    db_engine *other = NULL;
    db_conn *c2 = NULL;
    db_stmt *st = NULL;
    REQUIRE(fixture_open(&f, "long"), "setup failed");
    REQUIRE(db_engine_open_object("other", f.ops, f.mem, 0, NULL, 0, 64, 0, &other) == DB_OK, "open failed");
    REQUIRE(db_conn_open(other, f.w, &c2) == DB_OK, "conn failed");
    REQUIRE(run(f.w, c2, "CREATE TABLE s (id INTEGER PRIMARY KEY, n INTEGER)").rc == DB_DONE, "create failed");
    REQUIRE(run(f.w, c2, "INSERT INTO s VALUES (1, 0)").rc == DB_DONE, "insert failed");
    db_worker_set_time_slice(f.w, 1);
    int writes = 0;
    for (size_t i = 0; i < sizeof LONG / sizeof *LONG; i++) {
        REQUIRE(db_prepare(f.c, LONG[i], -1, &st, NULL) == DB_OK, "prepare failed: %s", LONG[i]);
        int rc, between = 0;
        while ((rc = step(f.w, st)) == DB_YIELD || rc == DB_ROW) {
            if (rc == DB_ROW) continue;
            if (between++ >= 20) continue;
            /* A whole read and a whole write of the other database. */
            REQUIRE(number(f.w, c2, "SELECT n FROM s WHERE id = 1") == writes, "a write is missing");
            REQUIRE(run(f.w, c2, "UPDATE s SET n = n + 1 WHERE id = 1").rc == DB_DONE, "update failed");
            writes++;
        }
        REQUIRE(rc == DB_DONE, "rc %d %s: %s", rc, db_errmsg(f.c), LONG[i]);
        REQUIRE(between > 2, "never paused: %s", LONG[i]);
        db_finalize(st);
        st = NULL;
    }
    ok = 1;
fail:
    if (st) db_finalize(st);
    if (c2) db_conn_close(c2);
    if (other) db_engine_close(other);
    fixture_close(&f);
    return ok;
}

/* ---- 3 and 4 ---- */

static const char *const WRITES[] = {
    "INSERT INTO copy SELECT id + 100000, k, name FROM t",
    "UPDATE copy SET k = k + 1, name = 'changed'",
    "DELETE FROM copy WHERE id > 0",
    "CREATE INDEX copy_name ON copy(name)",
};

static const char *const STATE =
    "SELECT id, k, name, (SELECT count(*) FROM sqlite_master) FROM copy WHERE id >= 0 ORDER BY id";

/* Whether the whole of each write is there. */
static const char *const WHOLE[] = {
    "SELECT count(*) = (SELECT count(*) FROM t) FROM copy WHERE id > 100000",
    "SELECT count(*) = 0 FROM copy WHERE name <> 'changed'",
    "SELECT count(*) = 0 FROM copy WHERE id > 0",
    "SELECT count(*) = 1 FROM sqlite_master WHERE name = 'copy_name'",
};

/* Stops each write after `pauses` pauses, within a transaction or without. */
static int stop_paused(fixture *f, int how, int in_tx) {
    db_stmt *st = NULL;
    result before = run(f->w, f->c, STATE);
    int stopped = 0;
    for (size_t i = 0; i < sizeof WRITES / sizeof *WRITES; i++) {
        for (int pauses = 1; pauses < 200000; pauses = pauses * 5 + 2) {
            if (in_tx) {
                REQUIRE(run(f->w, f->c, "BEGIN").rc == DB_DONE, "BEGIN failed");
                REQUIRE(run(f->w, f->c, "INSERT INTO copy VALUES (-1, 0, 'kept')").rc == DB_DONE, "insert failed");
            }
            db_worker_set_time_slice(f->w, 1);
            REQUIRE(db_prepare(f->c, WRITES[i], -1, &st, NULL) == DB_OK, "prepare failed: %s", WRITES[i]);
            int rc = DB_OK;
            for (int k = 0; k < pauses && (rc = step(f->w, st)) == DB_YIELD; k++) { }
            int unfinished = rc == DB_YIELD;
            REQUIRE(unfinished || rc == DB_DONE, "rc %d %s: %s", rc, db_errmsg(f->c), WRITES[i]);
            if (unfinished && how == 0) {
                REQUIRE((rc = db_reset(st)) == DB_OK, "reset of a paused write: %d", rc);
            } else if (unfinished && how == 2) {
                sqlite3_interrupt(db_conn_sqlite3(f->c));
                while ((rc = step(f->w, st)) == DB_YIELD) { }
                REQUIRE(rc == SQLITE_INTERRUPT || rc == DB_DONE, "rc %d after an interrupt", rc);
            }
            REQUIRE((rc = db_finalize(st)) == DB_OK || how == 2, "finalize of a paused write: %d", rc);
            st = NULL;
            db_worker_set_time_slice(f->w, 0);
            if (in_tx) {
                REQUIRE(number(f->w, f->c, "SELECT count(*) FROM copy WHERE id = -1") == 1,
                        "the transaction lost its first statement");
                int undone = run(f->w, f->c, STATE).hash == before.hash;
                REQUIRE(undone || number(f->w, f->c, WHOLE[i]) == 1,
                        "half a write in the transaction, after %d pauses: %s", pauses, WRITES[i]);
                stopped += unfinished && undone;
                REQUIRE(run(f->w, f->c, "ROLLBACK").rc == DB_DONE, "the transaction is gone");
            }
            result after = run(f->w, f->c, STATE);
            if (after.hash == before.hash) {
                stopped += unfinished && !in_tx;
            } else {
                /* Stopped too late: all of it must be there. */
                REQUIRE(!in_tx, "a rollback left something behind: %s", WRITES[i]);
                REQUIRE(number(f->w, f->c, WHOLE[i]) == 1, "half a write, after %d pauses: %s", pauses, WRITES[i]);
                REQUIRE(run(f->w, f->c, "DROP INDEX IF EXISTS copy_name").rc == DB_DONE
                        && run(f->w, f->c, "DELETE FROM copy").rc == DB_DONE
                        && run(f->w, f->c, "INSERT INTO copy SELECT id, k, name FROM t").rc == DB_DONE, "refill failed");
                REQUIRE(run(f->w, f->c, STATE).hash == before.hash, "other rows after the refill");
            }
            REQUIRE(run(f->w, f->c, "PRAGMA integrity_check").rows == 1, "integrity check failed");
            if (!unfinished) break;
        }
    }
    REQUIRE(stopped >= 8, "only %d writes were stopped", stopped);
    return 1;
fail:
    if (st) db_finalize(st);
    return 0;
}

static int test_stop(int how) {
    int ok = 0;
    fixture f;
    REQUIRE(fixture_open(&f, "stop"), "setup failed");
    REQUIRE(run(f.w, f.c, "INSERT INTO copy SELECT id, k, name FROM t").rc == DB_DONE, "fill failed");
    REQUIRE(stop_paused(&f, how, 0), "without a transaction");
    REQUIRE(stop_paused(&f, how, 1), "within a transaction");
    ok = 1;
fail:
    fixture_close(&f);
    return ok;
}

static int test_reset(void) { return test_stop(0); }
static int test_finalize(void) { return test_stop(1); }
static int test_interrupt(void) { return test_stop(2); }

/* ---- 5 ---- */

static int test_commit_outside(void) {
    int ok = 0;
    fixture f;
    db_conn *c2 = NULL;
    db_stmt *st = NULL;
    REQUIRE(fixture_open(&f, "outside"), "setup failed");
    REQUIRE(run(f.w, f.c, "CREATE TABLE s (id INTEGER PRIMARY KEY)").rc == DB_DONE, "create failed");
    REQUIRE(db_conn_open(f.eng, f.w, &c2) == DB_OK, "conn failed");
    int n = 0, done = 0;
    for (int pauses = 50; !done; pauses = pauses * 5 / 4) {
        db_worker_set_time_slice(f.w, 1);
        REQUIRE(db_prepare(f.c, "INSERT INTO copy SELECT id, k, name FROM t WHERE id <= 2000", -1, &st, NULL) == DB_OK,
                "prepare failed");
        int rc = DB_OK;
        for (int k = 0; k < pauses && (rc = step(f.w, st)) == DB_YIELD; k++) { }
        /* `db_exec` and `db_commit` block this thread until they are done. */
        REQUIRE(db_begin(c2, DB_READ_WRITE) == DB_OK, "begin failed");
        char sql[64];
        snprintf(sql, sizeof sql, "INSERT INTO s VALUES (%d)", ++n);
        REQUIRE(db_exec(c2, sql, NULL) == DB_OK, "insert failed: %s", db_errmsg(c2));
        int crc = db_commit(c2);
        REQUIRE(crc == DB_OK, "commit failed: %d %s", crc, db_errmsg(c2));
        done = rc == DB_DONE;
        result r = finish(f.w, st);
        REQUIRE(r.rc == DB_DONE, "rc %d %s", r.rc, db_errmsg(f.c));
        db_finalize(st);
        st = NULL;
        db_worker_set_time_slice(f.w, 0);
        REQUIRE(number(f.w, c2, "SELECT count(*) FROM copy") == 2000, "rows are missing");
        REQUIRE(number(f.w, f.c, "SELECT count(*) FROM s") == n, "a commit is missing");
        REQUIRE(run(f.w, f.c, "DELETE FROM copy").rc == DB_DONE, "delete failed");
    }
    ok = 1;
fail:
    if (st) db_finalize(st);
    if (c2) db_conn_close(c2);
    fixture_close(&f);
    return ok;
}

/* ---- 6 ---- */

static int test_writers(void) {
    enum { N = 6 };
    int ok = 0;
    fixture f;
    db_conn *c[N] = { 0 };
    db_stmt *st[N] = { 0 };
    REQUIRE(fixture_open(&f, "writers"), "setup failed");
    for (int i = 0; i < N; i++) REQUIRE(db_conn_open(f.eng, f.w, &c[i]) == DB_OK, "conn failed");
    for (int round = 0; round < 12; round++) {
        int landed = 0, open = N, rc[N];
        db_worker_set_time_slice(f.w, 1);
        for (int i = 0; i < N; i++) {
            char sql[160];
            /* Odd rounds write the same rows, and at most one of them can win at a time. */
            snprintf(sql, sizeof sql, round % 2
                     ? "INSERT INTO copy SELECT id, %d, name FROM t WHERE id <= 300"
                     : "INSERT INTO copy SELECT id + %d * 10000, k, name FROM t WHERE id <= 300", i);
            REQUIRE(db_prepare(c[i], sql, -1, &st[i], NULL) == DB_OK, "prepare failed");
            rc[i] = DB_YIELD;
        }
        while (open > 0) {
            int waiting = 0;
            for (int i = 0; i < N; i++) {
                if (rc[i] != DB_YIELD && rc[i] != DB_WAIT_IO) continue;
                rc[i] = db_step(st[i]);
                waiting += rc[i] == DB_WAIT_IO;
                if (rc[i] != DB_YIELD && rc[i] != DB_WAIT_IO) {
                    open--;
                    landed += rc[i] == DB_DONE;
                }
            }
            if (open > 0 && waiting == open) db_worker_poll(f.w, 5);
            while (db_worker_next_ready(f.w)) { }
        }
        for (int i = 0; i < N; i++) {
            db_finalize(st[i]);
            st[i] = NULL;
        }
        db_worker_set_time_slice(f.w, 0);
        REQUIRE(landed >= 1, "nobody got through");
        REQUIRE(round % 2 || landed == N, "%d of %d writers of different rows got through", landed, N);
        REQUIRE(number(f.w, f.c, "SELECT count(*) FROM copy") == (round % 2 ? 300 : 300 * landed),
                "%d writers got through, but not with all of their rows", landed);
        REQUIRE(number(f.w, f.c, "SELECT count(*) FROM copy INDEXED BY copy_k WHERE k >= 0") == (round % 2 ? 300 : 300 * landed),
                "the index has other rows than the table");
        REQUIRE(run(f.w, f.c, "PRAGMA integrity_check").rows == 1, "integrity check failed");
        REQUIRE(run(f.w, f.c, "DELETE FROM copy").rc == DB_DONE, "delete failed");
    }
    ok = 1;
fail:
    for (int i = 0; i < N; i++) if (st[i]) db_finalize(st[i]);
    for (int i = 0; i < N; i++) if (c[i]) db_conn_close(c[i]);
    fixture_close(&f);
    return ok;
}

/* ---- 7 ---- */

static atomic_int g_go;

static void *opener(void *arg) {
    char uri[64];
    long bad = 0;
    for (int round = 0; round < 30; round++) {
        while (atomic_load(&g_go) < round * 4) { }
        snprintf(uri, sizeof uri, "mem://time-slice-open/db%d", round);
        sqlite3 *db = NULL;
        if (sqlite3_open_v2(uri, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_URI, NULL) != SQLITE_OK) bad++;
        else {
            sqlite3_busy_timeout(db, 5000);
            char sql[96];
            if (sqlite3_exec(db, "CREATE TABLE IF NOT EXISTS t (id INTEGER PRIMARY KEY)", NULL, NULL, NULL) != SQLITE_OK) bad++;
            snprintf(sql, sizeof sql, "INSERT INTO t VALUES (%d)", (int)(intptr_t)arg);
            int rc = SQLITE_BUSY;
            for (int k = 0; k < 200 && rc != SQLITE_OK; k++) rc = sqlite3_exec(db, sql, NULL, NULL, NULL);
            if (rc != SQLITE_OK) bad++;
        }
        sqlite3_close(db);
        atomic_fetch_add(&g_go, 1);
    }
    return (void *)bad;
}

static int test_open_together(void) {
    int ok = 0;
    pthread_t th[4];
    long bad = 0;
    atomic_store(&g_go, 0);
    for (int i = 0; i < 4; i++) pthread_create(&th[i], NULL, opener, (void *)(intptr_t)i);
    for (int i = 0; i < 4; i++) {
        void *r;
        pthread_join(th[i], &r);
        bad += (long)r;
    }
    REQUIRE(bad == 0, "%ld failures", bad);
    ok = 1;
fail:
    return ok;
}

/* ---- 8: Cancel paused time-slice fiber preserves concurrent sqlite3_interrupt ---- */

static int test_cancel_preserves_user_interrupt(void) {
    int ok = 0;
    fixture f;
    db_stmt *st1 = NULL, *st2 = NULL;
    REQUIRE(fixture_open(&f, "cancel_user_intr"), "setup failed");
    db_worker_set_time_slice(f.w, 1);

    REQUIRE(db_prepare(f.c, "SELECT id, name FROM t ORDER BY name DESC, id DESC", -1, &st1, NULL) == DB_OK,
            "prepare st1 failed");
    REQUIRE(db_prepare(f.c, "SELECT id FROM t ORDER BY id", -1, &st2, NULL) == DB_OK,
            "prepare st2 failed");

    /* Pause st1 on TIME_SLICE_TOKEN, and leave st2 busy at row 1. */
    REQUIRE(step(f.w, st1) == DB_YIELD, "st1 did not yield on time slice");
    int rc2 = DB_YIELD;
    for (int k = 0; k < 200 && rc2 == DB_YIELD; k++) rc2 = step(f.w, st2);
    REQUIRE(rc2 == DB_ROW, "st2 did not reach row 1 (rc=%d)", rc2);

    /* Fire user sqlite3_interrupt, then cancel st1 via db_reset. */
    sqlite3 *raw = db_conn_sqlite3(f.c);
    REQUIRE(raw != NULL, "db_conn_sqlite3 null");
    sqlite3_interrupt(raw);
    REQUIRE(db_reset(st1) == SQLITE_INTERRUPT, "db_reset st1 expected SQLITE_INTERRUPT");

    /* User interrupt MUST remain active (not clobbered by rt-stmt-cancel-end!). */
    REQUIRE(sqlite3_is_interrupted(raw) == 1, "user sqlite3_interrupt was clobbered by cancel");
    int rc2_after = DB_YIELD;
    for (int k = 0; k < 200 && (rc2_after == DB_YIELD || rc2_after == DB_ROW); k++)
        rc2_after = step(f.w, st2);
    REQUIRE(rc2_after == SQLITE_INTERRUPT, "st2 expected SQLITE_INTERRUPT, got %d", rc2_after);

    db_finalize(st2); st2 = NULL;
    db_finalize(st1); st1 = NULL;
    db_worker_set_time_slice(f.w, 0);
    REQUIRE(number(f.w, f.c, "SELECT count(*) FROM t") == N_ROWS, "connection unusable after interrupt");
    ok = 1;
fail:
    if (st2) db_finalize(st2);
    if (st1) db_finalize(st1);
    fixture_close(&f);
    return ok;
}

/* ---- 9: Time-sliced ORDER BY / DISTINCT / UNION / INTERSECT / window / json_each / EXISTS / agg honor interrupt & cancel ---- */

static int test_cancel_sliced_loops(void) {
    int ok = 0;
    fixture f;
    db_stmt *st = NULL;
    char *json_sql = NULL;
    REQUIRE(fixture_open(&f, "cancel_loops"), "setup failed");

    /* Build a 1500-element JSON array query for json_each(). */
    size_t jcap = 16384;
    json_sql = (char *)malloc(jcap);
    REQUIRE(json_sql != NULL, "malloc json_sql failed");
    size_t pos = (size_t)snprintf(json_sql, jcap, "SELECT count(*) FROM json_each('[");
    for (int i = 0; i < 1500; i++) {
        pos += (size_t)snprintf(json_sql + pos, jcap - pos, "%s%d", i ? "," : "", i);
    }
    snprintf(json_sql + pos, jcap - pos, "]')");

    const char *queries[] = {
        "SELECT id, name FROM t ORDER BY name DESC, id DESC",
        "SELECT DISTINCT g, k % 500 FROM t",
        "SELECT k FROM t UNION SELECT k + 1 FROM t",
        "SELECT k FROM t INTERSECT SELECT k FROM t",
        "SELECT id, row_number() OVER (PARTITION BY g ORDER BY k DESC) FROM t",
        "SELECT sum(k) FROM t",
        json_sql,
        "WITH c AS (SELECT id, k FROM t WHERE id <= 1500) "
            "SELECT count(*) FROM t WHERE EXISTS (SELECT 1 FROM c WHERE c.k = t.k)",
    };

    for (size_t q = 0; q < sizeof queries / sizeof *queries; q++) {
        db_worker_set_time_slice(f.w, 1);

        /* Part A: interrupt mid-yield must return DB_INTERRUPT (never DB_CORRUPT). */
        REQUIRE(db_prepare(f.c, queries[q], -1, &st, NULL) == DB_OK, "prep[%zu] failed", q);
        int rc = step(f.w, st);
        REQUIRE(rc == DB_YIELD, "q[%zu] did not yield (rc=%d)", q, rc);
        sqlite3_interrupt(db_conn_sqlite3(f.c));
        result r = finish(f.w, st);
        REQUIRE(r.rc == SQLITE_INTERRUPT, "q[%zu] expected SQLITE_INTERRUPT, got %d (%s)", q, r.rc, db_errmsg(f.c));
        db_finalize(st); st = NULL;

        /* Part B: db_reset & db_finalize mid-yield must unwind cleanly without hanging. */
        REQUIRE(db_prepare(f.c, queries[q], -1, &st, NULL) == DB_OK, "prep2[%zu] failed", q);
        rc = step(f.w, st);
        REQUIRE(rc == DB_YIELD, "q2[%zu] did not yield (rc=%d)", q, rc);
        REQUIRE(db_reset(st) == DB_OK, "reset[%zu] failed", q);
        rc = step(f.w, st);
        REQUIRE(rc == DB_YIELD, "q3[%zu] did not yield after reset (rc=%d)", q, rc);
        REQUIRE(db_finalize(st) == DB_OK, "finalize[%zu] failed", q);
        st = NULL;
    }

    db_worker_set_time_slice(f.w, 0);
    REQUIRE(number(f.w, f.c, "SELECT count(*) FROM t") == N_ROWS, "db unhealthy after cancel loop suite");
    ok = 1;
fail:
    if (st) db_finalize(st);
    free(json_sql);
    fixture_close(&f);
    return ok;
}

/* ---- 10: Multi-DB commit (object DB + local DB) without deadlock or TS_HOLDS leak ---- */

typedef struct {
    const char *obj_uri;
    const char *loc_path;
    int tid;
    int fails;
} MultiDbCommitArg;

static void *multidb_commit_worker(void *arg) {
    MultiDbCommitArg *a = (MultiDbCommitArg *)arg;
    sqlite3 *db = NULL;
    if (sqlite3_open_v2(a->obj_uri, &db,
                        SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_URI, NULL) != SQLITE_OK) {
        a->fails++;
        return NULL;
    }
    sqlite3_busy_timeout(db, 5000);
    char attach_sql[256];
    snprintf(attach_sql, sizeof attach_sql, "ATTACH DATABASE '%s' AS loc", a->loc_path);
    if (sqlite3_exec(db, attach_sql, NULL, NULL, NULL) != SQLITE_OK) {
        a->fails++;
        sqlite3_close(db);
        return NULL;
    }
    for (int i = 0; i < 20; i++) {
        int id = a->tid * 1000 + i + 1;
        char sql[256];
        snprintf(sql, sizeof sql,
                 "BEGIN; INSERT INTO main.m VALUES (%d); INSERT INTO loc.l VALUES (%d); COMMIT;",
                 id, id);
        int rc = SQLITE_BUSY;
        for (int tries = 0; tries < 50 && (rc == SQLITE_BUSY || rc == SQLITE_BUSY_SNAPSHOT || rc == SQLITE_LOCKED); tries++) {
            rc = sqlite3_exec(db, sql, NULL, NULL, NULL);
            if (rc != SQLITE_OK) sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
        }
        if (rc != SQLITE_OK) a->fails++;
    }
    sqlite3_close(db);
    return NULL;
}

static int test_multidb_object_local_commit(void) {
    int ok = 0;
    char obj_uri[96], loc_path[128], shm_path[140];
    snprintf(obj_uri, sizeof obj_uri, "mem://ts-multidb/db_%ld", (long)time(NULL));
    snprintf(loc_path, sizeof loc_path, "/tmp/test_ts_multidb_loc_%ld.db", (long)time(NULL));
    snprintf(shm_path, sizeof shm_path, "%s-shm", loc_path);
    remove(loc_path);
    remove(shm_path);

    sqlite3 *db = NULL;
    REQUIRE(sqlite3_open_v2(obj_uri, &db,
                            SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_URI, NULL) == SQLITE_OK,
            "open obj_uri");
    char attach_sql[256];
    snprintf(attach_sql, sizeof attach_sql, "ATTACH DATABASE '%s' AS loc", loc_path);
    REQUIRE(sqlite3_exec(db, attach_sql, NULL, NULL, NULL) == SQLITE_OK, "attach loc");
    REQUIRE(sqlite3_exec(db,
        "CREATE TABLE main.m(id INTEGER PRIMARY KEY);"
        "CREATE TABLE loc.l(id INTEGER PRIMARY KEY);", NULL, NULL, NULL) == SQLITE_OK, "create m & l");
    sqlite3_close(db); db = NULL;

    pthread_t th[3];
    MultiDbCommitArg args[3];
    for (int t = 0; t < 3; t++) {
        args[t] = (MultiDbCommitArg){ obj_uri, loc_path, t + 1, 0 };
        pthread_create(&th[t], NULL, multidb_commit_worker, &args[t]);
    }
    int total_fails = 0;
    for (int t = 0; t < 3; t++) {
        pthread_join(th[t], NULL);
        total_fails += args[t].fails;
    }
    REQUIRE(total_fails == 0, "multi-DB object+local commits had %d failures", total_fails);

    REQUIRE(sqlite3_open_v2(obj_uri, &db,
                            SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_URI, NULL) == SQLITE_OK,
            "reopen obj_uri");
    REQUIRE(sqlite3_exec(db, attach_sql, NULL, NULL, NULL) == SQLITE_OK, "re-attach loc");
    sqlite3_stmt *st = NULL;
    int64_t cm = -1, cl = -1;
    REQUIRE(sqlite3_prepare_v2(db, "SELECT (SELECT count(*) FROM main.m), (SELECT count(*) FROM loc.l)", -1, &st, NULL) == SQLITE_OK
            && sqlite3_step(st) == SQLITE_ROW, "count query");
    cm = sqlite3_column_int64(st, 0);
    cl = sqlite3_column_int64(st, 1);
    sqlite3_finalize(st);
    REQUIRE(cm == 60 && cl == 60, "expected 60/60 rows, got %" PRId64 "/%" PRId64, cm, cl);
    sqlite3_close(db); db = NULL;
    ok = 1;
fail:
    if (db) sqlite3_close(db);
    remove(loc_path);
    remove(shm_path);
    return ok;
}

int main(int argc, char **argv) {
    static const struct { const char *name; int (*fn)(void); } tests[] = {
        { "Every kind of statement gives the same result when it pauses", test_same_results },
        { "Others run while a long statement is paused", test_others_run },
        { "db_reset undoes a paused write", test_reset },
        { "db_finalize undoes a paused write", test_finalize },
        { "sqlite3_interrupt undoes a paused write", test_interrupt },
        { "A commit outside a statement does not wait for ever", test_commit_outside },
        { "Paused writers on one table", test_writers },
        { "Threads that open the same database", test_open_together },
        { "Canceling a paused fiber preserves concurrent sqlite3_interrupt", test_cancel_preserves_user_interrupt },
        { "Time-sliced sort/distinct/compound/window/json_each/EXISTS/agg honor interrupt & cancel", test_cancel_sliced_loops },
        { "Multi-DB object+local concurrent commit has no deadlock or TS_HOLDS leak", test_multidb_object_local_commit },
    };
    int failed = 0, ran = 0;
    for (size_t i = 0; i < sizeof tests / sizeof *tests; i++) {
        struct timespec a, b;
        clock_gettime(CLOCK_MONOTONIC, &a);
        if (argc > 1 && !strstr(tests[i].name, argv[1])) continue;
        int ok = tests[i].fn();
        clock_gettime(CLOCK_MONOTONIC, &b);
        printf("  [%s] %s (%.1f s)\n", ok ? "PASS" : "FAIL", tests[i].name,
               (double)(b.tv_sec - a.tv_sec) + (double)(b.tv_nsec - a.tv_nsec) / 1e9);
        fflush(stdout);
        ran++;
        failed += !ok;
    }
    printf("Time slice tests: %d passed, %d failed\n", ran - failed, failed);
    return failed != 0;
}
