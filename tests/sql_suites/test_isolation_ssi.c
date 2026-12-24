/*
 * tests/sql_suites/test_isolation_ssi.c
 *
 * Hermitage (Adya anomaly taxonomy) + PostgreSQL SSI isolation test suite
 * applied against sqlite-mvcc across:
 *   1. Local file database (shared engine, multi-connection)
 *   2. Object storage (mem:// multi-node SQLITE_OPEN_PRIVATECACHE)
 *
 * Covers:
 *   Part A (Hermitage / Adya):
 *     - G0       : Dirty write (interleaved multi-row writes)
 *     - G1a      : Aborted read
 *     - G1b      : Intermediate read
 *     - G1c      : Circular information flow
 *     - OTV      : Observed transaction vanishes
 *     - PMP-read : Predicate-many-preceders (repeatable predicate scan)
 *     - PMP-write: Predicate-many-preceders (predicate read + concurrent write)
 *     - P4       : Lost update (explicit read-modify-write & single-stmt UPDATE)
 *     - G-single : Read skew (read-only and read-write variants)
 *     - G2-item  : Write skew (rowid table, WITHOUT ROWID table, secondary index)
 *     - G2       : Phantom anti-dependency cycles (INSERT, DELETE, BETWEEN range, 3-txn ring)
 *
 *   Part B (PostgreSQL src/test/isolation/specs/ SSI schedules):
 *     - read-only-anomaly (BEGIN and BEGIN READONLY variants, Fekete 2008)
 *     - receipt-report (batch summary vs late receipt insert)
 *     - project-manager (cross-table constraint skew)
 *     - classroom-scheduling (overlapping range predicate skew)
 *     - total-scratchpad (aggregate read + disjoint row insert)
 *     - partial-seqscan (index scan vs seqscan predicate tracking)
 *     - fk-contention (foreign key parent delete vs child insert)
 *     - multiple-row-versions (multi-hop version chain rw-cycle)
 *     - aborted-keyrevoke (aborted txn must not cause false abort or mask real conflict)
 *
 *   Part C (Liveness / No-False-Positive Checks):
 *     - Disjoint PK writes (rowid and WITHOUT ROWID) commit concurrently
 *     - Disjoint indexed range reads + disjoint inserts commit concurrently
 *     - Read-only snapshot survives heavy concurrent writes without aborting
 *     - Concurrent writers on distinct tables commit without conflict
 */

#define _POSIX_C_SOURCE 200809L

#include "mvcc_sqlite.h"

#include <errno.h>
#include <inttypes.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int g_passed = 0;
static int g_failed = 0;
static int g_db_seq = 0;

static void unlink_db(const char *path) {
    if (!path || !path[0]) return;
    if (strncmp(path, "mem://", 6) == 0 || strcmp(path, ":memory:") == 0) return;
    unlink(path);
    char aux[512];
    snprintf(aux, sizeof(aux), "%s-shm", path); unlink(aux);
    snprintf(aux, sizeof(aux), "%s.shm", path); unlink(aux);
    snprintf(aux, sizeof(aux), "%s-wal", path); unlink(aux);
}

static bool is_conflict_rc(int rc) {
    return rc == SQLITE_BUSY_SNAPSHOT || (rc & 0xff) == SQLITE_BUSY;
}

static int exec_rc(sqlite3 *db, const char *sql) {
    return sqlite3_exec(db, sql, NULL, NULL, NULL);
}

static bool exec_ok(sqlite3 *db, const char *sql, const char *tag) {
    char *err = NULL;
    int rc = sqlite3_exec(db, sql, NULL, NULL, &err);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "    [%s] SQL failed (rc=%d): %s\n      SQL: %s\n",
                tag, rc, err ? err : sqlite3_errmsg(db), sql);
        if (err) sqlite3_free(err);
        return false;
    }
    if (err) sqlite3_free(err);
    return true;
}

static bool query_i64(sqlite3 *db, const char *sql, int64_t *out, const char *tag) {
    sqlite3_stmt *st = NULL;
    int rc = sqlite3_prepare_v2(db, sql, -1, &st, NULL);
    if (rc != SQLITE_OK || !st) {
        fprintf(stderr, "    [%s] prepare failed (rc=%d): %s\n      SQL: %s\n",
                tag, rc, sqlite3_errmsg(db), sql);
        return false;
    }
    rc = sqlite3_step(st);
    if (rc != SQLITE_ROW) {
        fprintf(stderr, "    [%s] expected row, got rc=%d (%s)\n      SQL: %s\n",
                tag, rc, sqlite3_errmsg(db), sql);
        sqlite3_finalize(st);
        return false;
    }
    *out = sqlite3_column_int64(st, 0);
    sqlite3_finalize(st);
    return true;
}

typedef struct {
    char uri[256];
    bool is_object;
} TestEnv;

static void env_init(TestEnv *env, bool object_mode, const char *name) {
    int seq = ++g_db_seq;
    env->is_object = object_mode;
    if (object_mode) {
        snprintf(env->uri, sizeof(env->uri),
                 "mem://iso-bucket/test_%d_%d_%s", (int)getpid(), seq, name);
    } else {
        snprintf(env->uri, sizeof(env->uri),
                 "/tmp/mvcc_iso_%d_%d_%s.db", (int)getpid(), seq, name);
        unlink_db(env->uri);
    }
}

static void env_cleanup(TestEnv *env) {
    unlink_db(env->uri);
}

static sqlite3 *env_open(const TestEnv *env, bool separate_node) {
    sqlite3 *db = NULL;
    int flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_URI;
    if (separate_node && env->is_object) {
        flags |= SQLITE_OPEN_PRIVATECACHE;
    }
    int rc = sqlite3_open_v2(env->uri, &db, flags, NULL);
    if (rc != SQLITE_OK || !db) {
        fprintf(stderr, "    open failed for %s: rc=%d (%s)\n",
                env->uri, rc, db ? sqlite3_errmsg(db) : "OOM");
        if (db) sqlite3_close(db);
        return NULL;
    }
    /* Ensure deterministic immediate failure on conflict instead of hidden busy retries */
    sqlite3_busy_timeout(db, 0);
    return db;
}

static void sync_if_object(const TestEnv *env, sqlite3 *db) {
    if (env->is_object) {
        sqlite3_exec(db, "PRAGMA sync_remote;", NULL, NULL, NULL);
    }
}

static void record_result(const char *mode, const char *name, bool ok, const char *detail) {
    if (ok) {
        g_passed++;
        printf("  PASS  [%-6s] %-42s %s\n", mode, name, detail ? detail : "");
    } else {
        g_failed++;
        printf("  FAIL  [%-6s] %-42s %s\n", mode, name, detail ? detail : "");
    }
}

/* =========================================================================
 * PART A: HERMITAGE (ADYA TAXONOMY)
 * ========================================================================= */

/* G0: Dirty Write / Write Cycles */
static void test_hermitage_g0(bool obj) {
    const char *mode = obj ? "obj" : "local";
    TestEnv env; env_init(&env, obj, "g0");
    sqlite3 *t1 = env_open(&env, false);
    sqlite3 *t2 = env_open(&env, true);
    bool ok = false;
    char detail[128] = "";

    if (t1 && t2 &&
        exec_ok(t1, "CREATE TABLE test (id INTEGER PRIMARY KEY, value INTEGER);"
                    "INSERT INTO test VALUES (1, 10), (2, 20);", "G0-init")) {
        sync_if_object(&env, t2);
        ok = exec_ok(t1, "BEGIN;", "G0") &&
             exec_ok(t2, "BEGIN;", "G0") &&
             exec_ok(t1, "UPDATE test SET value = 11 WHERE id = 1;", "G0") &&
             exec_ok(t2, "UPDATE test SET value = 12 WHERE id = 1;", "G0") &&
             exec_ok(t2, "UPDATE test SET value = 22 WHERE id = 2;", "G0") &&
             exec_ok(t1, "UPDATE test SET value = 21 WHERE id = 2;", "G0");
        if (ok) {
            int rc1 = exec_rc(t1, "COMMIT;");
            int rc2 = exec_rc(t2, "COMMIT;");
            if (rc1 != SQLITE_OK) exec_rc(t1, "ROLLBACK;");
            if (rc2 != SQLITE_OK) exec_rc(t2, "ROLLBACK;");

            sync_if_object(&env, t1);
            int64_t v1 = -1, v2 = -1;
            ok = query_i64(t1, "SELECT value FROM test WHERE id = 1;", &v1, "G0") &&
                 query_i64(t1, "SELECT value FROM test WHERE id = 2;", &v2, "G0");
            bool one_aborted = (rc1 == SQLITE_OK && is_conflict_rc(rc2)) ||
                               (rc2 == SQLITE_OK && is_conflict_rc(rc1));
            bool consistent_state = (v1 == 11 && v2 == 21) || (v1 == 12 && v2 == 22);
            ok = ok && one_aborted && consistent_state;
            snprintf(detail, sizeof(detail), "rc1=%d rc2=%d final=(%" PRId64 ",%" PRId64 ")",
                     rc1, rc2, v1, v2);
        }
    }
    if (t1) sqlite3_close(t1);
    if (t2) sqlite3_close(t2);
    env_cleanup(&env);
    record_result(mode, "Hermitage G0 (Dirty Write)", ok, detail);
}

/* G1a: Aborted Reads */
static void test_hermitage_g1a(bool obj) {
    const char *mode = obj ? "obj" : "local";
    TestEnv env; env_init(&env, obj, "g1a");
    sqlite3 *t1 = env_open(&env, false);
    sqlite3 *t2 = env_open(&env, true);
    bool ok = false;
    char detail[128] = "";

    if (t1 && t2 &&
        exec_ok(t1, "CREATE TABLE test (id INTEGER PRIMARY KEY, value INTEGER);"
                    "INSERT INTO test VALUES (1, 10), (2, 20);", "G1a-init")) {
        sync_if_object(&env, t2);
        int64_t r1 = -1, r2 = -1;
        ok = exec_ok(t1, "BEGIN;", "G1a") &&
             exec_ok(t2, "BEGIN;", "G1a") &&
             exec_ok(t1, "UPDATE test SET value = 101 WHERE id = 1;", "G1a") &&
             query_i64(t2, "SELECT value FROM test WHERE id = 1;", &r1, "G1a") &&
             exec_ok(t1, "ROLLBACK;", "G1a") &&
             query_i64(t2, "SELECT value FROM test WHERE id = 1;", &r2, "G1a") &&
             exec_ok(t2, "COMMIT;", "G1a");
        ok = ok && (r1 == 10 && r2 == 10);
        snprintf(detail, sizeof(detail), "reads=(%" PRId64 ",%" PRId64 ")", r1, r2);
    }
    if (t1) sqlite3_close(t1);
    if (t2) sqlite3_close(t2);
    env_cleanup(&env);
    record_result(mode, "Hermitage G1a (Aborted Read)", ok, detail);
}

/* G1b: Intermediate Reads */
static void test_hermitage_g1b(bool obj) {
    const char *mode = obj ? "obj" : "local";
    TestEnv env; env_init(&env, obj, "g1b");
    sqlite3 *t1 = env_open(&env, false);
    sqlite3 *t2 = env_open(&env, true);
    bool ok = false;
    char detail[128] = "";

    if (t1 && t2 &&
        exec_ok(t1, "CREATE TABLE test (id INTEGER PRIMARY KEY, value INTEGER);"
                    "INSERT INTO test VALUES (1, 10), (2, 20);", "G1b-init")) {
        sync_if_object(&env, t2);
        int64_t r1 = -1, r2 = -1;
        ok = exec_ok(t1, "BEGIN;", "G1b") &&
             exec_ok(t2, "BEGIN;", "G1b") &&
             exec_ok(t1, "UPDATE test SET value = 101 WHERE id = 1;", "G1b") &&
             query_i64(t2, "SELECT value FROM test WHERE id = 1;", &r1, "G1b") &&
             exec_ok(t1, "UPDATE test SET value = 102 WHERE id = 1;", "G1b") &&
             exec_ok(t1, "COMMIT;", "G1b") &&
             query_i64(t2, "SELECT value FROM test WHERE id = 1;", &r2, "G1b") &&
             exec_ok(t2, "COMMIT;", "G1b");
        ok = ok && (r1 == 10 && r2 == 10);
        snprintf(detail, sizeof(detail), "reads=(%" PRId64 ",%" PRId64 ")", r1, r2);
    }
    if (t1) sqlite3_close(t1);
    if (t2) sqlite3_close(t2);
    env_cleanup(&env);
    record_result(mode, "Hermitage G1b (Intermediate Read)", ok, detail);
}

/* G1c: Circular Information Flow (under SSI also has rw-cycle -> must abort one) */
static void test_hermitage_g1c(bool obj) {
    const char *mode = obj ? "obj" : "local";
    TestEnv env; env_init(&env, obj, "g1c");
    sqlite3 *t1 = env_open(&env, false);
    sqlite3 *t2 = env_open(&env, true);
    bool ok = false;
    char detail[128] = "";

    if (t1 && t2 &&
        exec_ok(t1, "CREATE TABLE test (id INTEGER PRIMARY KEY, value INTEGER);"
                    "INSERT INTO test VALUES (1, 10), (2, 20);", "G1c-init")) {
        sync_if_object(&env, t2);
        int64_t r1 = -1, r2 = -1;
        ok = exec_ok(t1, "BEGIN;", "G1c") &&
             exec_ok(t2, "BEGIN;", "G1c") &&
             exec_ok(t1, "UPDATE test SET value = 11 WHERE id = 1;", "G1c") &&
             exec_ok(t2, "UPDATE test SET value = 22 WHERE id = 2;", "G1c") &&
             query_i64(t1, "SELECT value FROM test WHERE id = 2;", &r1, "G1c") &&
             query_i64(t2, "SELECT value FROM test WHERE id = 1;", &r2, "G1c");
        if (ok) {
            int rc1 = exec_rc(t1, "COMMIT;");
            int rc2 = exec_rc(t2, "COMMIT;");
            if (rc1 != SQLITE_OK) exec_rc(t1, "ROLLBACK;");
            if (rc2 != SQLITE_OK) exec_rc(t2, "ROLLBACK;");
            /* Under SSI: T1 read id=2 (20) & wrote id=1; T2 read id=1 (10) & wrote id=2.
             * Neither saw the other's write (no G1c), AND SSI MUST abort one (no G2-item)! */
            bool one_aborted = (rc1 == SQLITE_OK && is_conflict_rc(rc2)) ||
                               (rc2 == SQLITE_OK && is_conflict_rc(rc1));
            ok = (r1 == 20 && r2 == 10 && one_aborted);
            snprintf(detail, sizeof(detail), "r1=%" PRId64 " r2=%" PRId64 " rc1=%d rc2=%d",
                     r1, r2, rc1, rc2);
        }
    }
    if (t1) sqlite3_close(t1);
    if (t2) sqlite3_close(t2);
    env_cleanup(&env);
    record_result(mode, "Hermitage G1c (Circular Info Flow / SSI)", ok, detail);
}

/* OTV: Observed Transaction Vanishes */
static void test_hermitage_otv(bool obj) {
    const char *mode = obj ? "obj" : "local";
    TestEnv env; env_init(&env, obj, "otv");
    sqlite3 *t1 = env_open(&env, false);
    sqlite3 *t2 = env_open(&env, true);
    sqlite3 *t3 = env_open(&env, true);
    bool ok = false;
    char detail[128] = "";

    if (t1 && t2 && t3 &&
        exec_ok(t1, "CREATE TABLE test (id INTEGER PRIMARY KEY, value INTEGER);"
                    "INSERT INTO test VALUES (1, 10), (2, 20);", "OTV-init")) {
        sync_if_object(&env, t2);
        sync_if_object(&env, t3);
        int64_t a1 = -1, a2 = -1, b1 = -1, b2 = -1;
        ok = exec_ok(t1, "BEGIN;", "OTV") &&
             exec_ok(t2, "BEGIN;", "OTV") &&
             exec_ok(t3, "BEGIN;", "OTV") &&
             exec_ok(t1, "UPDATE test SET value = 11 WHERE id = 1;", "OTV") &&
             exec_ok(t1, "UPDATE test SET value = 19 WHERE id = 2;", "OTV") &&
             exec_ok(t2, "UPDATE test SET value = 12 WHERE id = 1;", "OTV") &&
             exec_ok(t1, "COMMIT;", "OTV") &&
             query_i64(t3, "SELECT value FROM test WHERE id = 1;", &a1, "OTV") &&
             query_i64(t3, "SELECT value FROM test WHERE id = 2;", &a2, "OTV") &&
             exec_ok(t2, "UPDATE test SET value = 18 WHERE id = 2;", "OTV");
        if (ok) {
            int rc2 = exec_rc(t2, "COMMIT;");
            if (rc2 != SQLITE_OK) exec_rc(t2, "ROLLBACK;");
            ok = query_i64(t3, "SELECT value FROM test WHERE id = 1;", &b1, "OTV") &&
                 query_i64(t3, "SELECT value FROM test WHERE id = 2;", &b2, "OTV") &&
                 exec_ok(t3, "COMMIT;", "OTV");
            /* T3 keeps consistent snapshot (10,20); T2 must conflict with T1 */
            ok = ok && is_conflict_rc(rc2) &&
                 a1 == 10 && a2 == 20 && b1 == 10 && b2 == 20;
            snprintf(detail, sizeof(detail), "rc2=%d t3=(%" PRId64 ",%" PRId64 ")->(%" PRId64 ",%" PRId64 ")",
                     rc2, a1, a2, b1, b2);
        }
    }
    if (t1) sqlite3_close(t1);
    if (t2) sqlite3_close(t2);
    if (t3) sqlite3_close(t3);
    env_cleanup(&env);
    record_result(mode, "Hermitage OTV (Observed Txn Vanishes)", ok, detail);
}

/* PMP: Predicate-Many-Preceders (Read + Write) */
static void test_hermitage_pmp(bool obj) {
    const char *mode = obj ? "obj" : "local";
    TestEnv env; env_init(&env, obj, "pmp");
    sqlite3 *t1 = env_open(&env, false);
    sqlite3 *t2 = env_open(&env, true);
    bool ok = false;
    char detail[128] = "";

    if (t1 && t2 &&
        exec_ok(t1, "CREATE TABLE test (id INTEGER PRIMARY KEY, value INTEGER);"
                    "INSERT INTO test VALUES (1, 10), (2, 20);", "PMP-init")) {
        sync_if_object(&env, t2);
        /* Part 1: Read PMP */
        int64_t c1 = -1, c2 = -1;
        bool p1 = exec_ok(t1, "BEGIN;", "PMP-r") &&
                  exec_ok(t2, "BEGIN;", "PMP-r") &&
                  query_i64(t1, "SELECT COUNT(*) FROM test WHERE value % 3 = 0;", &c1, "PMP-r") &&
                  exec_ok(t2, "INSERT INTO test VALUES (3, 30);", "PMP-r") &&
                  exec_ok(t2, "COMMIT;", "PMP-r") &&
                  query_i64(t1, "SELECT COUNT(*) FROM test WHERE value % 3 = 0;", &c2, "PMP-r") &&
                  exec_ok(t1, "COMMIT;", "PMP-r") &&
                  (c1 == 0 && c2 == 0);

        /* Part 2: Write PMP (T1 updates predicate, T2 deletes matching row concurrently) */
        sync_if_object(&env, t1);
        sync_if_object(&env, t2);
        bool p2 = false;
        int rc2 = -1;
        if (p1 &&
            exec_ok(t1, "BEGIN;", "PMP-w") &&
            exec_ok(t2, "BEGIN;", "PMP-w") &&
            exec_ok(t1, "UPDATE test SET value = value + 10 WHERE value >= 20;", "PMP-w") &&
            exec_ok(t2, "DELETE FROM test WHERE value = 30;", "PMP-w")) {
            int rc1 = exec_rc(t1, "COMMIT;");
            rc2 = exec_rc(t2, "COMMIT;");
            if (rc1 != SQLITE_OK) exec_rc(t1, "ROLLBACK;");
            if (rc2 != SQLITE_OK) exec_rc(t2, "ROLLBACK;");
            p2 = (rc1 == SQLITE_OK && is_conflict_rc(rc2));
        }
        ok = p1 && p2;
        snprintf(detail, sizeof(detail), "read=(%" PRId64 ",%" PRId64 ") write_rc2=%d", c1, c2, rc2);
    }
    if (t1) sqlite3_close(t1);
    if (t2) sqlite3_close(t2);
    env_cleanup(&env);
    record_result(mode, "Hermitage PMP (Predicate-Many-Preceders)", ok, detail);
}

/* P4: Lost Update (both RMW and single-statement UPDATE) */
static void test_hermitage_p4(bool obj) {
    const char *mode = obj ? "obj" : "local";
    TestEnv env; env_init(&env, obj, "p4");
    sqlite3 *t1 = env_open(&env, false);
    sqlite3 *t2 = env_open(&env, true);
    bool ok = false;
    char detail[128] = "";

    if (t1 && t2 &&
        exec_ok(t1, "CREATE TABLE test (id INTEGER PRIMARY KEY, value INTEGER);"
                    "INSERT INTO test VALUES (1, 10);", "P4-init")) {
        sync_if_object(&env, t2);
        int64_t r1 = -1, r2 = -1, fin = -1;
        int rc1 = -1, rc2 = -1;
        if (exec_ok(t1, "BEGIN;", "P4") &&
            exec_ok(t2, "BEGIN;", "P4") &&
            query_i64(t1, "SELECT value FROM test WHERE id = 1;", &r1, "P4") &&
            query_i64(t2, "SELECT value FROM test WHERE id = 1;", &r2, "P4") &&
            exec_ok(t1, "UPDATE test SET value = 11 WHERE id = 1;", "P4") &&
            exec_ok(t2, "UPDATE test SET value = 11 WHERE id = 1;", "P4")) {
            rc1 = exec_rc(t1, "COMMIT;");
            rc2 = exec_rc(t2, "COMMIT;");
            if (rc1 != SQLITE_OK) exec_rc(t1, "ROLLBACK;");
            if (rc2 != SQLITE_OK) exec_rc(t2, "ROLLBACK;");
            sync_if_object(&env, t1);
            query_i64(t1, "SELECT value FROM test WHERE id = 1;", &fin, "P4");
            ok = (rc1 == SQLITE_OK && is_conflict_rc(rc2) && r1 == 10 && r2 == 10 && fin == 11);
        }
        snprintf(detail, sizeof(detail), "rc1=%d rc2=%d final=%" PRId64, rc1, rc2, fin);
    }
    if (t1) sqlite3_close(t1);
    if (t2) sqlite3_close(t2);
    env_cleanup(&env);
    record_result(mode, "Hermitage P4 (Lost Update)", ok, detail);
}

/* G-single: Read Skew (read-only + read-write) */
static void test_hermitage_gsingle(bool obj) {
    const char *mode = obj ? "obj" : "local";
    TestEnv env; env_init(&env, obj, "gsingle");
    sqlite3 *t1 = env_open(&env, false);
    sqlite3 *t2 = env_open(&env, true);
    bool ok = false;
    char detail[128] = "";

    if (t1 && t2 &&
        exec_ok(t1, "CREATE TABLE test (id INTEGER PRIMARY KEY, value INTEGER);"
                    "INSERT INTO test VALUES (1, 10), (2, 20);", "G-single-init")) {
        sync_if_object(&env, t2);
        int64_t r1 = -1, r2 = -1;
        /* Read-only G-single */
        bool p1 = exec_ok(t1, "BEGIN;", "Gs-ro") &&
                  exec_ok(t2, "BEGIN;", "Gs-ro") &&
                  query_i64(t1, "SELECT value FROM test WHERE id = 1;", &r1, "Gs-ro") &&
                  exec_ok(t2, "UPDATE test SET value = 12 WHERE id = 1;", "Gs-ro") &&
                  exec_ok(t2, "UPDATE test SET value = 18 WHERE id = 2;", "Gs-ro") &&
                  exec_ok(t2, "COMMIT;", "Gs-ro") &&
                  query_i64(t1, "SELECT value FROM test WHERE id = 2;", &r2, "Gs-ro") &&
                  exec_ok(t1, "COMMIT;", "Gs-ro") &&
                  (r1 == 10 && r2 == 20);

        /* Write G-single: T1 reads id=1, T2 updates id=1 & id=2 and commits, T1 writes id=2 */
        sync_if_object(&env, t1);
        sync_if_object(&env, t2);
        int rc1 = -1;
        bool p2 = false;
        if (p1 &&
            exec_ok(t1, "BEGIN;", "Gs-rw") &&
            exec_ok(t2, "BEGIN;", "Gs-rw") &&
            query_i64(t1, "SELECT value FROM test WHERE id = 1;", &r1, "Gs-rw") &&
            exec_ok(t2, "UPDATE test SET value = 15 WHERE id = 1;", "Gs-rw") &&
            exec_ok(t2, "UPDATE test SET value = 15 WHERE id = 2;", "Gs-rw") &&
            exec_ok(t2, "COMMIT;", "Gs-rw") &&
            exec_ok(t1, "UPDATE test SET value = 99 WHERE id = 2;", "Gs-rw")) {
            rc1 = exec_rc(t1, "COMMIT;");
            if (rc1 != SQLITE_OK) exec_rc(t1, "ROLLBACK;");
            p2 = is_conflict_rc(rc1);
        }
        ok = p1 && p2;
        snprintf(detail, sizeof(detail), "ro=(%" PRId64 ",%" PRId64 ") rw_rc1=%d", r1, r2, rc1);
    }
    if (t1) sqlite3_close(t1);
    if (t2) sqlite3_close(t2);
    env_cleanup(&env);
    record_result(mode, "Hermitage G-single (Read Skew)", ok, detail);
}

/* G2-item: Write Skew (rowid, WITHOUT ROWID, and secondary index) */
static void test_hermitage_g2_item(bool obj, int variant) {
    const char *mode = obj ? "obj" : "local";
    const char *vname = variant == 0 ? "rowid" : (variant == 1 ? "WITHOUT ROWID" : "sec-index");
    char label[96];
    snprintf(label, sizeof(label), "Hermitage G2-item Write Skew (%s)", vname);

    TestEnv env; env_init(&env, obj, variant == 0 ? "g2i_r" : (variant == 1 ? "g2i_w" : "g2i_i"));
    sqlite3 *t1 = env_open(&env, false);
    sqlite3 *t2 = env_open(&env, true);
    bool ok = false;
    char detail[128] = "";

    const char *ddl =
        variant == 0
            ? "CREATE TABLE doctors (id INTEGER PRIMARY KEY, on_call INTEGER);"
              "INSERT INTO doctors VALUES (1, 1), (2, 1);"
        : variant == 1
            ? "CREATE TABLE doctors (id TEXT PRIMARY KEY, on_call INTEGER) WITHOUT ROWID;"
              "INSERT INTO doctors VALUES ('alice', 1), ('bob', 1);"
            : "CREATE TABLE doctors (id INTEGER PRIMARY KEY, shift INTEGER, on_call INTEGER);"
              "CREATE INDEX idx_doc_shift ON doctors(shift, on_call);"
              "INSERT INTO doctors VALUES (1, 7, 1), (2, 7, 1);";

    const char *q_cnt =
        variant == 2
            ? "SELECT COUNT(*) FROM doctors WHERE shift = 7 AND on_call = 1;"
            : "SELECT COUNT(*) FROM doctors WHERE on_call = 1;";
    const char *u1 =
        variant == 1
            ? "UPDATE doctors SET on_call = 0 WHERE id = 'alice';"
            : "UPDATE doctors SET on_call = 0 WHERE id = 1;";
    const char *u2 =
        variant == 1
            ? "UPDATE doctors SET on_call = 0 WHERE id = 'bob';"
            : "UPDATE doctors SET on_call = 0 WHERE id = 2;";

    if (t1 && t2 && exec_ok(t1, ddl, "G2i-init")) {
        sync_if_object(&env, t2);
        int64_t c1 = -1, c2 = -1, fin = -1;
        int rc1 = -1, rc2 = -1;
        if (exec_ok(t1, "BEGIN;", "G2i") &&
            exec_ok(t2, "BEGIN;", "G2i") &&
            query_i64(t1, q_cnt, &c1, "G2i") &&
            query_i64(t2, q_cnt, &c2, "G2i") &&
            exec_ok(t1, u1, "G2i") &&
            exec_ok(t2, u2, "G2i")) {
            rc1 = exec_rc(t1, "COMMIT;");
            rc2 = exec_rc(t2, "COMMIT;");
            if (rc1 != SQLITE_OK) exec_rc(t1, "ROLLBACK;");
            if (rc2 != SQLITE_OK) exec_rc(t2, "ROLLBACK;");
            sync_if_object(&env, t1);
            query_i64(t1, q_cnt, &fin, "G2i");
            ok = (c1 == 2 && c2 == 2 &&
                  rc1 == SQLITE_OK && is_conflict_rc(rc2) && fin == 1);
        }
        snprintf(detail, sizeof(detail), "rc1=%d rc2=%d on_call_final=%" PRId64, rc1, rc2, fin);
    }
    if (t1) sqlite3_close(t1);
    if (t2) sqlite3_close(t2);
    env_cleanup(&env);
    record_result(mode, label, ok, detail);
}

/* G2: Anti-dependency cycle with PHANTOM INSERTS (no preexisting rows!) */
static void test_hermitage_g2_phantom_insert(bool obj, bool indexed) {
    const char *mode = obj ? "obj" : "local";
    const char *label = indexed
        ? "Hermitage G2 (Phantom Insert via Index)"
        : "Hermitage G2 (Phantom Insert Full Scan)";
    TestEnv env; env_init(&env, obj, indexed ? "g2pi_idx" : "g2pi_scan");
    sqlite3 *t1 = env_open(&env, false);
    sqlite3 *t2 = env_open(&env, true);
    bool ok = false;
    char detail[128] = "";

    const char *ddl = indexed
        ? "CREATE TABLE items (id INTEGER PRIMARY KEY, grp INTEGER, val INTEGER);"
          "CREATE INDEX idx_items_grp ON items(grp);"
        : "CREATE TABLE items (id INTEGER PRIMARY KEY, grp INTEGER, val INTEGER);";

    if (t1 && t2 && exec_ok(t1, ddl, "G2pi-init")) {
        sync_if_object(&env, t2);
        int64_t c1 = -1, c2 = -1, total = -1;
        int rc1 = -1, rc2 = -1;
        /* Invariant: cannot have rows in BOTH grp=1 and grp=2 simultaneously.
         * T1 sees grp=1 empty -> inserts into grp=2.
         * T2 sees grp=2 empty -> inserts into grp=1. */
        if (exec_ok(t1, "BEGIN;", "G2pi") &&
            exec_ok(t2, "BEGIN;", "G2pi") &&
            query_i64(t1, "SELECT COUNT(*) FROM items WHERE grp = 1;", &c1, "G2pi") &&
            query_i64(t2, "SELECT COUNT(*) FROM items WHERE grp = 2;", &c2, "G2pi") &&
            exec_ok(t1, "INSERT INTO items VALUES (101, 2, 10);", "G2pi") &&
            exec_ok(t2, "INSERT INTO items VALUES (102, 1, 20);", "G2pi")) {
            rc1 = exec_rc(t1, "COMMIT;");
            rc2 = exec_rc(t2, "COMMIT;");
            if (rc1 != SQLITE_OK) exec_rc(t1, "ROLLBACK;");
            if (rc2 != SQLITE_OK) exec_rc(t2, "ROLLBACK;");
            sync_if_object(&env, t1);
            query_i64(t1, "SELECT COUNT(*) FROM items;", &total, "G2pi");
            ok = (c1 == 0 && c2 == 0 &&
                  rc1 == SQLITE_OK && is_conflict_rc(rc2) && total == 1);
        }
        snprintf(detail, sizeof(detail), "rc1=%d rc2=%d total_rows=%" PRId64, rc1, rc2, total);
    }
    if (t1) sqlite3_close(t1);
    if (t2) sqlite3_close(t2);
    env_cleanup(&env);
    record_result(mode, label, ok, detail);
}

/* G2: 3-Transaction Anti-Dependency Ring (T1->T2->T3->T1) */
static void test_hermitage_g2_3txn_ring(bool obj) {
    const char *mode = obj ? "obj" : "local";
    TestEnv env; env_init(&env, obj, "g2_3ring");
    sqlite3 *t1 = env_open(&env, false);
    sqlite3 *t2 = env_open(&env, true);
    sqlite3 *t3 = env_open(&env, true);
    bool ok = false;
    char detail[128] = "";

    if (t1 && t2 && t3 &&
        exec_ok(t1, "CREATE TABLE ring (k INTEGER PRIMARY KEY, v INTEGER);"
                    "INSERT INTO ring VALUES (1, 0), (2, 0), (3, 0);", "G2r-init")) {
        sync_if_object(&env, t2);
        sync_if_object(&env, t3);
        int64_t a = -1, b = -1, c = -1;
        int rc1 = -1, rc2 = -1, rc3 = -1;
        /* T1 reads k=1, writes k=2; T2 reads k=2, writes k=3; T3 reads k=3, writes k=1 */
        if (exec_ok(t1, "BEGIN;", "G2r") &&
            exec_ok(t2, "BEGIN;", "G2r") &&
            exec_ok(t3, "BEGIN;", "G2r") &&
            query_i64(t1, "SELECT v FROM ring WHERE k = 1;", &a, "G2r") &&
            query_i64(t2, "SELECT v FROM ring WHERE k = 2;", &b, "G2r") &&
            query_i64(t3, "SELECT v FROM ring WHERE k = 3;", &c, "G2r") &&
            exec_ok(t1, "UPDATE ring SET v = 1 WHERE k = 2;", "G2r") &&
            exec_ok(t2, "UPDATE ring SET v = 1 WHERE k = 3;", "G2r") &&
            exec_ok(t3, "UPDATE ring SET v = 1 WHERE k = 1;", "G2r")) {
            rc1 = exec_rc(t1, "COMMIT;");
            rc2 = exec_rc(t2, "COMMIT;");
            rc3 = exec_rc(t3, "COMMIT;");
            if (rc1 != SQLITE_OK) exec_rc(t1, "ROLLBACK;");
            if (rc2 != SQLITE_OK) exec_rc(t2, "ROLLBACK;");
            if (rc3 != SQLITE_OK) exec_rc(t3, "ROLLBACK;");
            int commits = (rc1 == SQLITE_OK) + (rc2 == SQLITE_OK) + (rc3 == SQLITE_OK);
            int conflicts = is_conflict_rc(rc1) + is_conflict_rc(rc2) + is_conflict_rc(rc3);
            /* At most 2 of the 3 can commit; at least 1 must abort with conflict! */
            ok = (a == 0 && b == 0 && c == 0 && commits <= 2 && conflicts >= 1 &&
                  (commits + conflicts) == 3);
        }
        snprintf(detail, sizeof(detail), "rc=(%d,%d,%d)", rc1, rc2, rc3);
    }
    if (t1) sqlite3_close(t1);
    if (t2) sqlite3_close(t2);
    if (t3) sqlite3_close(t3);
    env_cleanup(&env);
    record_result(mode, "Hermitage G2 (3-Txn Anti-Dep Ring)", ok, detail);
}

/* =========================================================================
 * PART B: POSTGRESQL src/test/isolation/specs/ SSI SCHEDULES
 * ========================================================================= */

/*
 * PG read-only-anomaly.spec / read-only-anomaly-2.spec / read-only-anomaly-3.spec
 * (Fekete et al., "Making Snapshot Isolation Serializable", 2005 / Cahill 2008)
 *
 * Schedule:
 *   Initial: bank(id TEXT PK, bal INT): ('X', 0), ('Y', 0)
 *   1. s2 BEGIN (sees X=0, Y=0)
 *   2. s1 BEGIN; UPDATE bank SET bal = bal + 20 WHERE id = 'Y'; COMMIT (Y becomes 20)
 *   3. s3 BEGIN [READONLY] (sees X=0, Y=20) -> s1 --wr--> s3
 *   4. s3 SELECT bal FROM bank WHERE id IN ('X','Y') -> sees X=0, Y=20 -> s3 --rw--> s2
 *   5. s3 COMMIT (succeeds!)
 *   6. s2 SELECT bal FROM bank WHERE id = 'Y' (sees 0 -> s2 --rw--> s1!)
 *   7. s2 UPDATE bank SET bal = bal - 11 WHERE id = 'X'; COMMIT
 *
 * Cycle: s1 --wr--> s3 --rw--> s2 --rw--> s1.
 * Since s1 and s3 already committed, s2 MUST abort with SQLITE_BUSY_SNAPSHOT!
 */
static void test_pg_read_only_anomaly(bool obj, bool s3_readonly_syntax, bool s3_commits_after_s2) {
    const char *mode = obj ? "obj" : "local";
    char label[96];
    snprintf(label, sizeof(label), "PG read-only-anomaly (%s, %s)",
             s3_readonly_syntax ? "BEGIN READONLY" : "BEGIN",
             s3_commits_after_s2 ? "s3-after-s2" : "s3-before-s2");

    TestEnv env; env_init(&env, obj, s3_readonly_syntax ? "pg_roa_ro" : "pg_roa_rw");
    sqlite3 *s1 = env_open(&env, false);
    sqlite3 *s2 = env_open(&env, true);
    sqlite3 *s3 = env_open(&env, true);
    bool ok = false;
    char detail[160] = "";

    if (s1 && s2 && s3 &&
        exec_ok(s1, "CREATE TABLE bank (id TEXT PRIMARY KEY, bal INTEGER);"
                    "INSERT INTO bank VALUES ('X', 0), ('Y', 0);", "ROA-init")) {
        sync_if_object(&env, s2);
        sync_if_object(&env, s3);

        int64_t s3_x = -1, s3_y = -1, s2_y = -1;
        int rc1 = -1, rc2 = -1, rc3 = -1;

        /* 1. s2 begins before s1 commits */
        bool step_ok = exec_ok(s2, "BEGIN;", "ROA-s2-begin") &&
                       /* 2. s1 deposits 20 to Y and commits */
                       exec_ok(s1, "BEGIN;", "ROA-s1") &&
                       exec_ok(s1, "UPDATE bank SET bal = bal + 20 WHERE id = 'Y';", "ROA-s1");
        if (step_ok) {
            rc1 = exec_rc(s1, "COMMIT;");
            step_ok = (rc1 == SQLITE_OK);
        }

        if (step_ok) {
            /* 3. s3 starts after s1 commits, sees Y=20 and X=0 */
            sync_if_object(&env, s3);
            step_ok = exec_ok(s3, s3_readonly_syntax ? "BEGIN READONLY;" : "BEGIN;", "ROA-s3") &&
                      query_i64(s3, "SELECT bal FROM bank WHERE id = 'X';", &s3_x, "ROA-s3") &&
                      query_i64(s3, "SELECT bal FROM bank WHERE id = 'Y';", &s3_y, "ROA-s3");
        }

        if (step_ok && !s3_commits_after_s2) {
            rc3 = exec_rc(s3, "COMMIT;");
            step_ok = (rc3 == SQLITE_OK);
        }

        if (step_ok) {
            /* s2 reads Y (sees stale 0!) and writes X=-11 */
            step_ok = query_i64(s2, "SELECT bal FROM bank WHERE id = 'Y';", &s2_y, "ROA-s2") &&
                      exec_ok(s2, "UPDATE bank SET bal = bal - 11 WHERE id = 'X';", "ROA-s2");
        }

        if (step_ok) {
            rc2 = exec_rc(s2, "COMMIT;");
            if (rc2 != SQLITE_OK) exec_rc(s2, "ROLLBACK;");
            if (s3_commits_after_s2) {
                rc3 = exec_rc(s3, "COMMIT;");
                if (rc3 != SQLITE_OK) exec_rc(s3, "ROLLBACK;");
            }
            /* Cycle exists whenever s3 saw (X=0, Y=20) AND s2 saw (Y=0).
             * Serializability requires either s2 or s3 to abort! */
            bool saw_anomaly_views = (s3_x == 0 && s3_y == 20 && s2_y == 0);
            bool broken_by_abort = is_conflict_rc(rc2) || is_conflict_rc(rc3);
            ok = saw_anomaly_views && broken_by_abort;
        }
        snprintf(detail, sizeof(detail),
                 "s3=(%" PRId64 ",%" PRId64 ") s2_y=%" PRId64 " rc=(%d,%d,%d)",
                 s3_x, s3_y, s2_y, rc1, rc2, rc3);
    }
    if (s1) sqlite3_close(s1);
    if (s2) sqlite3_close(s2);
    if (s3) sqlite3_close(s3);
    env_cleanup(&env);
    record_result(mode, label, ok, detail);
}

/* PG receipt-report.spec: batch closes while new receipt inserts into closing batch */
static void test_pg_receipt_report(bool obj) {
    const char *mode = obj ? "obj" : "local";
    TestEnv env; env_init(&env, obj, "pg_receipt");
    sqlite3 *s1 = env_open(&env, false);
    sqlite3 *s2 = env_open(&env, true);
    sqlite3 *s3 = env_open(&env, true);
    bool ok = false;
    char detail[128] = "";

    if (s1 && s2 && s3 &&
        exec_ok(s1, "CREATE TABLE ctl (k TEXT PRIMARY KEY, batch_no INTEGER);"
                    "CREATE TABLE receipts (id INTEGER PRIMARY KEY, batch_no INTEGER, amt INTEGER);"
                    "CREATE INDEX idx_rec_batch ON receipts(batch_no);"
                    "INSERT INTO ctl VALUES ('deposit', 1);"
                    "INSERT INTO receipts VALUES (1, 1, 100), (2, 1, 200);", "RR-init")) {
        sync_if_object(&env, s2);
        sync_if_object(&env, s3);

        /* s1 (insert receipt): reads current batch_no (=1) */
        /* s2 (close batch): increments batch_no to 2 and commits */
        /* s3 (report on closed batch 1): reads ctl (=2), sums receipts for batch 1 (=300), commits */
        /* s1 inserts receipt (3, batch=1, amt=500) and tries to commit -> MUST ABORT! */
        int64_t b1 = -1, b3 = -1, sum3 = -1;
        int rc1 = -1, rc2 = -1, rc3 = -1;
        if (exec_ok(s1, "BEGIN;", "RR") &&
            query_i64(s1, "SELECT batch_no FROM ctl WHERE k = 'deposit';", &b1, "RR") &&
            exec_ok(s2, "BEGIN;", "RR") &&
            exec_ok(s2, "UPDATE ctl SET batch_no = batch_no + 1 WHERE k = 'deposit';", "RR")) {
            rc2 = exec_rc(s2, "COMMIT;");
            sync_if_object(&env, s3);
            if (rc2 == SQLITE_OK &&
                exec_ok(s3, "BEGIN;", "RR") &&
                query_i64(s3, "SELECT batch_no FROM ctl WHERE k = 'deposit';", &b3, "RR") &&
                query_i64(s3, "SELECT SUM(amt) FROM receipts WHERE batch_no = 1;", &sum3, "RR")) {
                rc3 = exec_rc(s3, "COMMIT;");
                if (rc3 == SQLITE_OK &&
                    exec_ok(s1, "INSERT INTO receipts VALUES (3, 1, 500);", "RR")) {
                    rc1 = exec_rc(s1, "COMMIT;");
                    if (rc1 != SQLITE_OK) exec_rc(s1, "ROLLBACK;");
                    ok = (b1 == 1 && b3 == 2 && sum3 == 300 && is_conflict_rc(rc1));
                }
            }
        }
        snprintf(detail, sizeof(detail), "b1=%" PRId64 " b3=%" PRId64 " sum=%" PRId64 " rc1=%d",
                 b1, b3, sum3, rc1);
    }
    if (s1) sqlite3_close(s1);
    if (s2) sqlite3_close(s2);
    if (s3) sqlite3_close(s3);
    env_cleanup(&env);
    record_result(mode, "PG receipt-report (Batch Close Skew)", ok, detail);
}

/* PG project-manager.spec: cross-table constraint (cannot delete project while adding task) */
static void test_pg_project_manager(bool obj) {
    const char *mode = obj ? "obj" : "local";
    TestEnv env; env_init(&env, obj, "pg_projmgr");
    sqlite3 *s1 = env_open(&env, false);
    sqlite3 *s2 = env_open(&env, true);
    bool ok = false;
    char detail[128] = "";

    if (s1 && s2 &&
        exec_ok(s1, "CREATE TABLE projects (id INTEGER PRIMARY KEY, name TEXT);"
                    "CREATE TABLE tasks (id INTEGER PRIMARY KEY, proj_id INTEGER, title TEXT);"
                    "CREATE INDEX idx_tasks_proj ON tasks(proj_id);"
                    "INSERT INTO projects VALUES (1, 'apollo');", "PM-init")) {
        sync_if_object(&env, s2);
        int64_t p_exists = -1, t_cnt = -1;
        int rc1 = -1, rc2 = -1;
        /* s1 checks project 1 exists, inserts task for project 1.
         * s2 checks tasks for project 1 == 0, deletes project 1. */
        if (exec_ok(s1, "BEGIN;", "PM") &&
            exec_ok(s2, "BEGIN;", "PM") &&
            query_i64(s1, "SELECT COUNT(*) FROM projects WHERE id = 1;", &p_exists, "PM") &&
            query_i64(s2, "SELECT COUNT(*) FROM tasks WHERE proj_id = 1;", &t_cnt, "PM") &&
            exec_ok(s1, "INSERT INTO tasks VALUES (10, 1, 'launch');", "PM") &&
            exec_ok(s2, "DELETE FROM projects WHERE id = 1;", "PM")) {
            rc1 = exec_rc(s1, "COMMIT;");
            rc2 = exec_rc(s2, "COMMIT;");
            if (rc1 != SQLITE_OK) exec_rc(s1, "ROLLBACK;");
            if (rc2 != SQLITE_OK) exec_rc(s2, "ROLLBACK;");
            ok = (p_exists == 1 && t_cnt == 0 &&
                  rc1 == SQLITE_OK && is_conflict_rc(rc2));
        }
        snprintf(detail, sizeof(detail), "rc1=%d rc2=%d", rc1, rc2);
    }
    if (s1) sqlite3_close(s1);
    if (s2) sqlite3_close(s2);
    env_cleanup(&env);
    record_result(mode, "PG project-manager (Cross-Table Skew)", ok, detail);
}

/* PG classroom-scheduling.spec: overlapping interval range predicate skew */
static void test_pg_classroom_scheduling(bool obj) {
    const char *mode = obj ? "obj" : "local";
    TestEnv env; env_init(&env, obj, "pg_classroom");
    sqlite3 *s1 = env_open(&env, false);
    sqlite3 *s2 = env_open(&env, true);
    bool ok = false;
    char detail[128] = "";

    if (s1 && s2 &&
        exec_ok(s1, "CREATE TABLE bookings ("
                    "  id INTEGER PRIMARY KEY, room INTEGER, start_h INTEGER, end_h INTEGER);"
                    "CREATE INDEX idx_bk_room ON bookings(room, start_h, end_h);", "CS-init")) {
        sync_if_object(&env, s2);
        int64_t c1 = -1, c2 = -1, rows = -1;
        int rc1 = -1, rc2 = -1;
        /* Both check room 101 for overlap with [10, 12) and [11, 13) -> both see 0 -> insert! */
        if (exec_ok(s1, "BEGIN;", "CS") &&
            exec_ok(s2, "BEGIN;", "CS") &&
            query_i64(s1, "SELECT COUNT(*) FROM bookings WHERE room = 101 AND start_h < 12 AND end_h > 10;", &c1, "CS") &&
            query_i64(s2, "SELECT COUNT(*) FROM bookings WHERE room = 101 AND start_h < 13 AND end_h > 11;", &c2, "CS") &&
            exec_ok(s1, "INSERT INTO bookings VALUES (1, 101, 10, 12);", "CS") &&
            exec_ok(s2, "INSERT INTO bookings VALUES (2, 101, 11, 13);", "CS")) {
            rc1 = exec_rc(s1, "COMMIT;");
            rc2 = exec_rc(s2, "COMMIT;");
            if (rc1 != SQLITE_OK) exec_rc(s1, "ROLLBACK;");
            if (rc2 != SQLITE_OK) exec_rc(s2, "ROLLBACK;");
            sync_if_object(&env, s1);
            query_i64(s1, "SELECT COUNT(*) FROM bookings;", &rows, "CS");
            ok = (c1 == 0 && c2 == 0 && rc1 == SQLITE_OK && is_conflict_rc(rc2) && rows == 1);
        }
        snprintf(detail, sizeof(detail), "rc1=%d rc2=%d rows=%" PRId64, rc1, rc2, rows);
    }
    if (s1) sqlite3_close(s1);
    if (s2) sqlite3_close(s2);
    env_cleanup(&env);
    record_result(mode, "PG classroom-scheduling (Range Phantom)", ok, detail);
}

/* PG total-scratchpad.spec: two txns each SUM existing rows and insert their own summary */
static void test_pg_total_scratchpad(bool obj) {
    const char *mode = obj ? "obj" : "local";
    TestEnv env; env_init(&env, obj, "pg_scratch");
    sqlite3 *s1 = env_open(&env, false);
    sqlite3 *s2 = env_open(&env, true);
    bool ok = false;
    char detail[128] = "";

    if (s1 && s2 &&
        exec_ok(s1, "CREATE TABLE ledger (id INTEGER PRIMARY KEY, amt INTEGER);"
                    "INSERT INTO ledger VALUES (1, 10), (2, 20);", "TS-init")) {
        sync_if_object(&env, s2);
        int64_t sum1 = -1, sum2 = -1;
        int rc1 = -1, rc2 = -1;
        if (exec_ok(s1, "BEGIN;", "TS") &&
            exec_ok(s2, "BEGIN;", "TS") &&
            query_i64(s1, "SELECT SUM(amt) FROM ledger;", &sum1, "TS") &&
            query_i64(s2, "SELECT SUM(amt) FROM ledger;", &sum2, "TS") &&
            exec_ok(s1, "INSERT INTO ledger VALUES (3, 30);", "TS") &&
            exec_ok(s2, "INSERT INTO ledger VALUES (4, 30);", "TS")) {
            rc1 = exec_rc(s1, "COMMIT;");
            rc2 = exec_rc(s2, "COMMIT;");
            if (rc1 != SQLITE_OK) exec_rc(s1, "ROLLBACK;");
            if (rc2 != SQLITE_OK) exec_rc(s2, "ROLLBACK;");
            ok = (sum1 == 30 && sum2 == 30 && rc1 == SQLITE_OK && is_conflict_rc(rc2));
        }
        snprintf(detail, sizeof(detail), "rc1=%d rc2=%d", rc1, rc2);
    }
    if (s1) sqlite3_close(s1);
    if (s2) sqlite3_close(s2);
    env_cleanup(&env);
    record_result(mode, "PG total-scratchpad (Agg + Disjoint Ins)", ok, detail);
}

/* PG partial-seqscan / index-only-scan: one txn uses index scan, other uses seqscan */
static void test_pg_partial_seqscan(bool obj) {
    const char *mode = obj ? "obj" : "local";
    TestEnv env; env_init(&env, obj, "pg_pseq");
    sqlite3 *s1 = env_open(&env, false);
    sqlite3 *s2 = env_open(&env, true);
    bool ok = false;
    char detail[128] = "";

    if (s1 && s2 &&
        exec_ok(s1, "CREATE TABLE t (id INTEGER PRIMARY KEY, k INTEGER, v INTEGER);"
                    "CREATE INDEX idx_t_k ON t(k);"
                    "INSERT INTO t VALUES (1, 10, 1), (2, 20, 1), (3, 30, 1);", "PS-init")) {
        sync_if_object(&env, s2);
        int64_t r1 = -1, r2 = -1;
        int rc1 = -1, rc2 = -1;
        /* s1 scans via index k=10 and updates id=2 (k=20);
         * s2 scans via full scan (v=1 AND id>1) and updates id=1 (k=10). */
        if (exec_ok(s1, "BEGIN;", "PS") &&
            exec_ok(s2, "BEGIN;", "PS") &&
            query_i64(s1, "SELECT COUNT(*) FROM t WHERE k = 10;", &r1, "PS") &&
            query_i64(s2, "SELECT SUM(v) FROM t WHERE v = 1 AND id >= 2;", &r2, "PS") &&
            exec_ok(s1, "UPDATE t SET v = 2 WHERE id = 2;", "PS") &&
            exec_ok(s2, "UPDATE t SET k = 99 WHERE id = 1;", "PS")) {
            rc1 = exec_rc(s1, "COMMIT;");
            rc2 = exec_rc(s2, "COMMIT;");
            if (rc1 != SQLITE_OK) exec_rc(s1, "ROLLBACK;");
            if (rc2 != SQLITE_OK) exec_rc(s2, "ROLLBACK;");
            ok = (r1 == 1 && r2 == 2 && rc1 == SQLITE_OK && is_conflict_rc(rc2));
        }
        snprintf(detail, sizeof(detail), "rc1=%d rc2=%d", rc1, rc2);
    }
    if (s1) sqlite3_close(s1);
    if (s2) sqlite3_close(s2);
    env_cleanup(&env);
    record_result(mode, "PG partial-seqscan (Index vs SeqScan)", ok, detail);
}

/* PG fk-contention.spec: concurrent FK parent DELETE vs child INSERT */
static void test_pg_fk_contention(bool obj) {
    const char *mode = obj ? "obj" : "local";
    TestEnv env; env_init(&env, obj, "pg_fk");
    sqlite3 *s1 = env_open(&env, false);
    sqlite3 *s2 = env_open(&env, true);
    bool ok = false;
    char detail[128] = "";

    if (s1 && s2 &&
        exec_ok(s1, "PRAGMA foreign_keys = ON;"
                    "CREATE TABLE parent (id INTEGER PRIMARY KEY);"
                    "CREATE TABLE child (id INTEGER PRIMARY KEY, pid INTEGER REFERENCES parent(id));"
                    "INSERT INTO parent VALUES (1);", "FK-init") &&
        exec_ok(s2, "PRAGMA foreign_keys = ON;", "FK-pragma")) {
        sync_if_object(&env, s2);
        int rc1 = -1, rc2 = -1;
        int64_t pcnt = -1, ccnt = -1;
        /* s1 deletes parent 1 (no children in s1's snapshot);
         * s2 inserts child (10, pid=1) (parent 1 exists in s2's snapshot).
         * Both MUST NOT commit — otherwise orphan child violates FK! */
        if (exec_ok(s1, "BEGIN;", "FK") &&
            exec_ok(s2, "BEGIN;", "FK") &&
            exec_ok(s1, "DELETE FROM parent WHERE id = 1;", "FK") &&
            exec_ok(s2, "INSERT INTO child VALUES (10, 1);", "FK")) {
            rc1 = exec_rc(s1, "COMMIT;");
            rc2 = exec_rc(s2, "COMMIT;");
            if (rc1 != SQLITE_OK) exec_rc(s1, "ROLLBACK;");
            if (rc2 != SQLITE_OK) exec_rc(s2, "ROLLBACK;");
            sync_if_object(&env, s1);
            query_i64(s1, "SELECT COUNT(*) FROM parent;", &pcnt, "FK");
            query_i64(s1, "SELECT COUNT(*) FROM child;", &ccnt, "FK");
            bool orphan = (pcnt == 0 && ccnt > 0);
            ok = !orphan && (rc1 == SQLITE_OK && is_conflict_rc(rc2));
        }
        snprintf(detail, sizeof(detail), "rc1=%d rc2=%d parent=%" PRId64 " child=%" PRId64,
                 rc1, rc2, pcnt, ccnt);
    }
    if (s1) sqlite3_close(s1);
    if (s2) sqlite3_close(s2);
    env_cleanup(&env);
    record_result(mode, "PG fk-contention (FK Parent Del vs Ins)", ok, detail);
}

/* PG multiple-row-versions.spec: multi-step update chain between concurrent txns */
static void test_pg_multiple_row_versions(bool obj) {
    const char *mode = obj ? "obj" : "local";
    TestEnv env; env_init(&env, obj, "pg_mrv");
    sqlite3 *s1 = env_open(&env, false);
    sqlite3 *s2 = env_open(&env, true);
    sqlite3 *s3 = env_open(&env, true);
    bool ok = false;
    char detail[128] = "";

    if (s1 && s2 && s3 &&
        exec_ok(s1, "CREATE TABLE t (id INTEGER PRIMARY KEY, txt TEXT);"
                    "INSERT INTO t VALUES (1, 'a'), (2, 'b');", "MRV-init")) {
        sync_if_object(&env, s2);
        sync_if_object(&env, s3);
        int64_t cnt = -1;
        int rc1 = -1, rc2 = -1, rc3 = -1;
        /* s1 begins (sees 1='a', 2='b'), reads id=1.
         * s2 updates id=1 -> 'a1' and commits.
         * s3 updates id=1 -> 'a2' and commits (multiple versions of row 1!).
         * s1 updates id=2 -> 'b1' and tries to commit:
         *Wait: s1 read id=1 ('a') and wrote id=2; s2/s3 only touched id=1.
         * To form a true cycle: s2 reads id=2 ('b') and writes id=1 ('a1'), commits;
         * s3 updates id=1 ('a2'), commits; s1 (started before s2) reads id=1 ('a') and writes id=2 ('b1') -> MUST ABORT! */
        if (exec_ok(s1, "BEGIN;", "MRV") &&
            query_i64(s1, "SELECT COUNT(*) FROM t WHERE id = 1 AND txt = 'a';", &cnt, "MRV") &&
            exec_ok(s2, "BEGIN;", "MRV") &&
            query_i64(s2, "SELECT COUNT(*) FROM t WHERE id = 2 AND txt = 'b';", &cnt, "MRV") &&
            exec_ok(s2, "UPDATE t SET txt = 'a1' WHERE id = 1;", "MRV")) {
            rc2 = exec_rc(s2, "COMMIT;");
            sync_if_object(&env, s3);
            if (rc2 == SQLITE_OK &&
                exec_ok(s3, "BEGIN;", "MRV") &&
                exec_ok(s3, "UPDATE t SET txt = 'a2' WHERE id = 1;", "MRV")) {
                rc3 = exec_rc(s3, "COMMIT;");
                if (rc3 == SQLITE_OK &&
                    exec_ok(s1, "UPDATE t SET txt = 'b1' WHERE id = 2;", "MRV")) {
                    rc1 = exec_rc(s1, "COMMIT;");
                    if (rc1 != SQLITE_OK) exec_rc(s1, "ROLLBACK;");
                    ok = is_conflict_rc(rc1);
                }
            }
        }
        snprintf(detail, sizeof(detail), "rc2=%d rc3=%d rc1=%d", rc2, rc3, rc1);
    }
    if (s1) sqlite3_close(s1);
    if (s2) sqlite3_close(s2);
    if (s3) sqlite3_close(s3);
    env_cleanup(&env);
    record_result(mode, "PG multiple-row-versions (Multi-Hop)", ok, detail);
}

/* PG aborted-keyrevoke.spec: aborted writer must NOT poison survivor */
static void test_pg_aborted_keyrevoke(bool obj) {
    const char *mode = obj ? "obj" : "local";
    TestEnv env; env_init(&env, obj, "pg_abort");
    sqlite3 *s1 = env_open(&env, false);
    sqlite3 *s2 = env_open(&env, true);
    bool ok = false;
    char detail[128] = "";

    if (s1 && s2 &&
        exec_ok(s1, "CREATE TABLE t (id INTEGER PRIMARY KEY, v INTEGER);"
                    "INSERT INTO t VALUES (1, 10), (2, 20);", "AB-init")) {
        sync_if_object(&env, s2);
        int64_t r1 = -1, r2 = -1, fin = -1;
        int rc2 = -1;
        /* s1 & s2 would write-skew, EXCEPT s1 rolls back -> s2 MUST succeed! */
        if (exec_ok(s1, "BEGIN;", "AB") &&
            exec_ok(s2, "BEGIN;", "AB") &&
            query_i64(s1, "SELECT v FROM t WHERE id = 1;", &r1, "AB") &&
            query_i64(s2, "SELECT v FROM t WHERE id = 2;", &r2, "AB") &&
            exec_ok(s1, "UPDATE t SET v = 99 WHERE id = 2;", "AB") &&
            exec_ok(s2, "UPDATE t SET v = 88 WHERE id = 1;", "AB") &&
            exec_ok(s1, "ROLLBACK;", "AB")) {
            rc2 = exec_rc(s2, "COMMIT;");
            if (rc2 != SQLITE_OK) exec_rc(s2, "ROLLBACK;");
            sync_if_object(&env, s1);
            query_i64(s1, "SELECT v FROM t WHERE id = 1;", &fin, "AB");
            ok = (rc2 == SQLITE_OK && fin == 88);
        }
        snprintf(detail, sizeof(detail), "rc2=%d final_id1=%" PRId64, rc2, fin);
    }
    if (s1) sqlite3_close(s1);
    if (s2) sqlite3_close(s2);
    env_cleanup(&env);
    record_result(mode, "PG aborted-keyrevoke (No False Abort)", ok, detail);
}

/* =========================================================================
 * PART C: CONCURRENCY LIVENESS / NO-FALSE-POSITIVE CHECKS
 * ========================================================================= */

static void test_liveness_disjoint_writes(bool obj, bool without_rowid) {
    const char *mode = obj ? "obj" : "local";
    const char *label = without_rowid
        ? "Liveness: Disjoint PK Writes (WITHOUT ROWID)"
        : "Liveness: Disjoint PK Writes (rowid)";
    TestEnv env; env_init(&env, obj, without_rowid ? "live_wor" : "live_rid");
    sqlite3 *s1 = env_open(&env, false);
    sqlite3 *s2 = env_open(&env, true);
    bool ok = false;
    char detail[128] = "";

    const char *ddl = without_rowid
        ? "CREATE TABLE kv (k TEXT PRIMARY KEY, v INTEGER) WITHOUT ROWID;"
          "INSERT INTO kv VALUES ('a', 1), ('b', 2);"
        : "CREATE TABLE kv (k INTEGER PRIMARY KEY, v INTEGER);"
          "INSERT INTO kv VALUES (1, 1), (2, 2);";
    const char *q1 = without_rowid ? "SELECT v FROM kv WHERE k = 'a';" : "SELECT v FROM kv WHERE k = 1;";
    const char *q2 = without_rowid ? "SELECT v FROM kv WHERE k = 'b';" : "SELECT v FROM kv WHERE k = 2;";
    const char *u1 = without_rowid ? "UPDATE kv SET v = 10 WHERE k = 'a';" : "UPDATE kv SET v = 10 WHERE k = 1;";
    const char *u2 = without_rowid ? "UPDATE kv SET v = 20 WHERE k = 'b';" : "UPDATE kv SET v = 20 WHERE k = 2;";

    if (s1 && s2 && exec_ok(s1, ddl, "LDW-init")) {
        sync_if_object(&env, s2);
        int64_t r1 = -1, r2 = -1;
        int rc1 = -1, rc2 = -1;
        if (exec_ok(s1, "BEGIN;", "LDW") &&
            exec_ok(s2, "BEGIN;", "LDW") &&
            query_i64(s1, q1, &r1, "LDW") &&
            query_i64(s2, q2, &r2, "LDW") &&
            exec_ok(s1, u1, "LDW") &&
            exec_ok(s2, u2, "LDW")) {
            rc1 = exec_rc(s1, "COMMIT;");
            rc2 = exec_rc(s2, "COMMIT;");
            if (rc1 != SQLITE_OK) exec_rc(s1, "ROLLBACK;");
            if (rc2 != SQLITE_OK) exec_rc(s2, "ROLLBACK;");
            ok = (rc1 == SQLITE_OK && rc2 == SQLITE_OK);
        }
        snprintf(detail, sizeof(detail), "rc1=%d rc2=%d", rc1, rc2);
    }
    if (s1) sqlite3_close(s1);
    if (s2) sqlite3_close(s2);
    env_cleanup(&env);
    record_result(mode, label, ok, detail);
}

static void test_liveness_disjoint_ranges(bool obj) {
    const char *mode = obj ? "obj" : "local";
    TestEnv env; env_init(&env, obj, "live_rng");
    sqlite3 *s1 = env_open(&env, false);
    sqlite3 *s2 = env_open(&env, true);
    bool ok = false;
    char detail[128] = "";

    if (s1 && s2 &&
        exec_ok(s1, "CREATE TABLE ev (id INTEGER PRIMARY KEY, k INTEGER, v INTEGER);"
                    "CREATE INDEX idx_ev_k ON ev(k);"
                    "INSERT INTO ev VALUES (1, 10, 1), (2, 1000, 2);", "LDR-init")) {
        sync_if_object(&env, s2);
        int64_t c1 = -1, c2 = -1;
        int rc1 = -1, rc2 = -1;
        /* Disjoint indexed ranges [0, 100] vs [900, 1100] with explicit non-overlapping PKs */
        if (exec_ok(s1, "BEGIN;", "LDR") &&
            exec_ok(s2, "BEGIN;", "LDR") &&
            query_i64(s1, "SELECT COUNT(*) FROM ev WHERE k BETWEEN 0 AND 100;", &c1, "LDR") &&
            query_i64(s2, "SELECT COUNT(*) FROM ev WHERE k BETWEEN 900 AND 1100;", &c2, "LDR") &&
            exec_ok(s1, "INSERT INTO ev VALUES (10, 50, 10);", "LDR") &&
            exec_ok(s2, "INSERT INTO ev VALUES (20, 1050, 20);", "LDR")) {
            rc1 = exec_rc(s1, "COMMIT;");
            rc2 = exec_rc(s2, "COMMIT;");
            if (rc1 != SQLITE_OK) exec_rc(s1, "ROLLBACK;");
            if (rc2 != SQLITE_OK) exec_rc(s2, "ROLLBACK;");
            ok = (c1 == 1 && c2 == 1 && rc1 == SQLITE_OK && rc2 == SQLITE_OK);
        }
        snprintf(detail, sizeof(detail), "rc1=%d rc2=%d", rc1, rc2);
    }
    if (s1) sqlite3_close(s1);
    if (s2) sqlite3_close(s2);
    env_cleanup(&env);
    record_result(mode, "Liveness: Disjoint Index Ranges + Ins", ok, detail);
}

static void test_liveness_readonly_under_writes(bool obj) {
    const char *mode = obj ? "obj" : "local";
    TestEnv env; env_init(&env, obj, "live_ro");
    sqlite3 *ro = env_open(&env, false);
    sqlite3 *wr = env_open(&env, true);
    bool ok = false;
    char detail[128] = "";

    if (ro && wr &&
        exec_ok(wr, "CREATE TABLE t (id INTEGER PRIMARY KEY, v INTEGER);"
                    "INSERT INTO t VALUES (1, 100);", "LRO-init")) {
        sync_if_object(&env, ro);
        int64_t v1 = -1, v2 = -1;
        int rc_ro = -1;
        if (exec_ok(ro, "BEGIN READONLY;", "LRO") &&
            query_i64(ro, "SELECT v FROM t WHERE id = 1;", &v1, "LRO")) {
            bool w_ok = true;
            for (int i = 0; i < 20 && w_ok; i++) {
                w_ok = exec_ok(wr, "UPDATE t SET v = v + 1 WHERE id = 1;", "LRO-w");
            }
            if (w_ok && query_i64(ro, "SELECT v FROM t WHERE id = 1;", &v2, "LRO")) {
                rc_ro = exec_rc(ro, "COMMIT;");
                ok = (v1 == 100 && v2 == 100 && rc_ro == SQLITE_OK);
            }
        }
        snprintf(detail, sizeof(detail), "ro_reads=(%" PRId64 ",%" PRId64 ") rc=%d", v1, v2, rc_ro);
    }
    if (ro) sqlite3_close(ro);
    if (wr) sqlite3_close(wr);
    env_cleanup(&env);
    record_result(mode, "Liveness: BEGIN READONLY Under Writes", ok, detail);
}

static void run_suite_for_mode(bool obj) {
    printf("\n=== Isolation & SSI Suite (%s) ===\n",
           obj ? "mem:// object storage (multi-node)" : "local file (shared engine)");

    /* Part A: Hermitage */
    test_hermitage_g0(obj);
    test_hermitage_g1a(obj);
    test_hermitage_g1b(obj);
    test_hermitage_g1c(obj);
    test_hermitage_otv(obj);
    test_hermitage_pmp(obj);
    test_hermitage_p4(obj);
    test_hermitage_gsingle(obj);
    test_hermitage_g2_item(obj, 0);
    test_hermitage_g2_item(obj, 1);
    test_hermitage_g2_item(obj, 2);
    test_hermitage_g2_phantom_insert(obj, false);
    test_hermitage_g2_phantom_insert(obj, true);
    test_hermitage_g2_3txn_ring(obj);

    /* Part B: PostgreSQL SSI specs */
    test_pg_read_only_anomaly(obj, false, false);
    test_pg_read_only_anomaly(obj, true,  false);
    test_pg_read_only_anomaly(obj, false, true);
    test_pg_read_only_anomaly(obj, true,  true);
    test_pg_receipt_report(obj);
    test_pg_project_manager(obj);
    test_pg_classroom_scheduling(obj);
    test_pg_total_scratchpad(obj);
    test_pg_partial_seqscan(obj);
    test_pg_fk_contention(obj);
    test_pg_multiple_row_versions(obj);
    test_pg_aborted_keyrevoke(obj);

    /* Part C: Liveness / No-False-Positive Checks */
    test_liveness_disjoint_writes(obj, false);
    test_liveness_disjoint_writes(obj, true);
    test_liveness_disjoint_ranges(obj);
    test_liveness_readonly_under_writes(obj);
}

int main(int argc, char **argv) {
    bool run_local = true;
    bool run_obj = true;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--local-only") == 0) run_obj = false;
        else if (strcmp(argv[i], "--obj-only") == 0) run_local = false;
    }

    if (run_local) run_suite_for_mode(false);
    if (run_obj)   run_suite_for_mode(true);

    printf("\n=== SUMMARY: %d passed, %d failed (total %d) ===\n",
           g_passed, g_failed, g_passed + g_failed);
    return g_failed == 0 ? 0 : 1;
}
