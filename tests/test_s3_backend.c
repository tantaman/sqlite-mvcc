/*
 * test_s3_backend.c — Comprehensive native C11 end-to-end, concurrency,
 * throughput, GC, and real loopback HTTP/1.1 AWS SigV4 S3 server test suite
 * for the optional async S3 / object-storage MVCC SQLite backend.
 *
 * Tests:
 *   1. Basic SQL CRUD, secondary indexes, joins, aggregates & cold reopen
 *      (both `db_engine_open_object` and `sqlite3_open_v2("mem://...")`)
 *   2. Concurrent page-fault multiplexing throughput proof on 1 OS thread
 *   3. Single-flight coalescing on hot contended cold page
 *   4. Tier-2 immutable local disk cache across cold reopen
 *   5. Multi-node optimistic ETag CAS (412), SSI conflict & 4-thread contention
 *   6. Compaction & snapshot-safe segment GC (`db_engine_gc_objects`)
 *   7. Early `db_reset` / `db_finalize` while parked in `DB_WAIT_IO`
 *   8. Real loopback HTTP/1.1 S3 server with AWS SigV4 + `sqlite3_open_v2("s3://...")`
 */

#if defined(__linux__)
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#elif defined(__APPLE__)
#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE
#endif
#else
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#endif

#include "mvcc_sqlite.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <math.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

/* =========================================================================
 * Common Helpers, Timing & Test Harness
 * ========================================================================= */

static int g_tests_passed = 0;
static int g_tests_failed = 0;

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

static void rm_rf(const char *path) {
    if (!path || !path[0]) return;
    struct stat st;
    if (lstat(path, &st) != 0) return;
    if (S_ISDIR(st.st_mode)) {
        DIR *d = opendir(path);
        if (d) {
            struct dirent *ent;
            while ((ent = readdir(d)) != NULL) {
                if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
                    continue;
                }
                char child[1024];
                int n = snprintf(child, sizeof(child), "%s/%s", path, ent->d_name);
                if (n > 0 && (size_t)n < sizeof(child)) {
                    rm_rf(child);
                }
            }
            closedir(d);
        }
        (void)rmdir(path);
    } else {
        (void)unlink(path);
    }
}

static char *xstrdup_n(const char *s, size_t n) {
    char *p = (char *)malloc(n + 1);
    if (!p) return NULL;
    if (n > 0 && s) memcpy(p, s, n);
    p[n] = '\0';
    return p;
}

static int ci_eq_n(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        int ca = tolower((unsigned char)a[i]);
        int cb = tolower((unsigned char)b[i]);
        if (ca != cb) return 0;
        if (ca == '\0') return 1;
    }
    return 1;
}

static int ci_contains(const char *hay, size_t hlen, const char *needle) {
    size_t nlen = strlen(needle);
    if (nlen == 0) return 1;
    if (nlen > hlen) return 0;
    for (size_t i = 0; i + nlen <= hlen; i++) {
        if (ci_eq_n(hay + i, needle, nlen)) return 1;
    }
    return 0;
}

#define FAIL(fmt, ...) do { \
    fprintf(stderr, "    [FAIL] %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
    goto fail; \
} while (0)

#define REQUIRE(cond, fmt, ...) do { \
    if (!(cond)) { \
        FAIL(fmt, ##__VA_ARGS__); \
    } \
} while (0)

static int conn_exec_ok(db_conn *c, const char *sql) {
    char *err = NULL;
    int rc = db_exec(c, sql, &err);
    if (rc != DB_OK) {
        fprintf(stderr, "    db_exec failed (rc=%d): %s\n    SQL: %s\n",
                rc, err ? err : db_errmsg(c), sql);
        if (err) sqlite3_free(err);
        return 0;
    }
    if (err) sqlite3_free(err);
    return 1;
}

static int conn_query_i64(db_conn *c, const char *sql, int64_t *out) {
    db_stmt *st = NULL;
    int rc = db_prepare(c, sql, -1, &st, NULL);
    if (rc != DB_OK || !st) {
        fprintf(stderr, "    db_prepare failed (rc=%d): %s\n    SQL: %s\n",
                rc, db_errmsg(c), sql);
        return 0;
    }
    rc = db_step_blocking(st);
    if (rc != DB_ROW) {
        fprintf(stderr, "    expected DB_ROW, got %d (%s)\n    SQL: %s\n",
                rc, db_errmsg(c), sql);
        db_finalize(st);
        return 0;
    }
    *out = db_column_int64(st, 0);
    rc = db_step_blocking(st);
    db_finalize(st);
    if (rc != DB_DONE) {
        fprintf(stderr, "    expected DB_DONE, got %d\n    SQL: %s\n", rc, sql);
        return 0;
    }
    return 1;
}

static int conn_query_text(db_conn *c, const char *sql, char *buf, size_t cap) {
    db_stmt *st = NULL;
    int rc = db_prepare(c, sql, -1, &st, NULL);
    if (rc != DB_OK || !st) {
        fprintf(stderr, "    db_prepare failed (rc=%d): %s\n    SQL: %s\n",
                rc, db_errmsg(c), sql);
        return 0;
    }
    rc = db_step_blocking(st);
    if (rc != DB_ROW) {
        fprintf(stderr, "    expected DB_ROW, got %d (%s)\n    SQL: %s\n",
                rc, db_errmsg(c), sql);
        db_finalize(st);
        return 0;
    }
    const char *txt = db_column_text(st, 0);
    if (!txt) {
        buf[0] = '\0';
    } else {
        snprintf(buf, cap, "%s", txt);
    }
    rc = db_step_blocking(st);
    db_finalize(st);
    if (rc != DB_DONE) {
        fprintf(stderr, "    expected DB_DONE, got %d\n    SQL: %s\n", rc, sql);
        return 0;
    }
    return 1;
}

static int sq_exec_ok(sqlite3 *db, const char *sql) {
    char *err = NULL;
    int rc = sqlite3_exec(db, sql, NULL, NULL, &err);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "    sqlite3_exec failed (rc=%d): %s\n    SQL: %s\n",
                rc, err ? err : sqlite3_errmsg(db), sql);
        if (err) sqlite3_free(err);
        return 0;
    }
    if (err) sqlite3_free(err);
    return 1;
}

static int sq_query_i64(sqlite3 *db, const char *sql, int64_t *out) {
    sqlite3_stmt *st = NULL;
    int rc = sqlite3_prepare_v2(db, sql, -1, &st, NULL);
    if (rc != SQLITE_OK || !st) {
        fprintf(stderr, "    sqlite3_prepare_v2 failed (rc=%d): %s\n    SQL: %s\n",
                rc, sqlite3_errmsg(db), sql);
        return 0;
    }
    rc = sqlite3_step(st);
    if (rc != SQLITE_ROW) {
        fprintf(stderr, "    expected SQLITE_ROW, got %d (%s)\n    SQL: %s\n",
                rc, sqlite3_errmsg(db), sql);
        sqlite3_finalize(st);
        return 0;
    }
    *out = sqlite3_column_int64(st, 0);
    rc = sqlite3_step(st);
    sqlite3_finalize(st);
    if (rc != SQLITE_DONE) {
        fprintf(stderr, "    expected SQLITE_DONE, got %d\n    SQL: %s\n", rc, sql);
        return 0;
    }
    return 1;
}

static int sq_query_text(sqlite3 *db, const char *sql, char *buf, size_t cap) {
    sqlite3_stmt *st = NULL;
    int rc = sqlite3_prepare_v2(db, sql, -1, &st, NULL);
    if (rc != SQLITE_OK || !st) {
        fprintf(stderr, "    sqlite3_prepare_v2 failed (rc=%d): %s\n    SQL: %s\n",
                rc, sqlite3_errmsg(db), sql);
        return 0;
    }
    rc = sqlite3_step(st);
    if (rc != SQLITE_ROW) {
        fprintf(stderr, "    expected SQLITE_ROW, got %d (%s)\n    SQL: %s\n",
                rc, sqlite3_errmsg(db), sql);
        sqlite3_finalize(st);
        return 0;
    }
    const unsigned char *txt = sqlite3_column_text(st, 0);
    if (!txt) {
        buf[0] = '\0';
    } else {
        snprintf(buf, cap, "%s", (const char *)txt);
    }
    rc = sqlite3_step(st);
    sqlite3_finalize(st);
    if (rc != SQLITE_DONE) {
        fprintf(stderr, "    expected SQLITE_DONE, got %d\n    SQL: %s\n", rc, sql);
        return 0;
    }
    return 1;
}

static void make_big_payload(int id, char *buf, size_t cap) {
    /* ~145 bytes per row so 2,500 rows span ~90+ 4 KiB B+Tree leaf pages across 2-3 levels. */
    snprintf(buf, cap,
             "row-%05d-payload-0123456789abcdef0123456789abcdef0123456789abcdef"
             "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
             id);
}

static int populate_big_table(void *mem, const db_object_store_ops *ops,
                              const char *prefix, int nrows) {
    db_engine *eng = NULL;
    db_conn *conn = NULL;
    db_stmt *ins = NULL;
    int ok = 0;

    if (db_engine_open_object(prefix, ops, mem, 0, NULL, 0, 16, 0, &eng) != DB_OK) {
        fprintf(stderr, "    populate_big_table: open failed\n");
        goto done;
    }
    if (db_conn_open(eng, NULL, &conn) != DB_OK) {
        fprintf(stderr, "    populate_big_table: conn_open failed\n");
        goto done;
    }
    if (!conn_exec_ok(conn, "CREATE TABLE big(id INTEGER PRIMARY KEY, payload TEXT NOT NULL)")) {
        goto done;
    }
    if (db_begin(conn, DB_READ_WRITE) != DB_OK) {
        fprintf(stderr, "    populate_big_table: begin failed\n");
        goto done;
    }
    if (db_prepare(conn, "INSERT INTO big(id, payload) VALUES(?1, ?2)", -1, &ins, NULL) != DB_OK) {
        fprintf(stderr, "    populate_big_table: prepare failed\n");
        goto done;
    }
    for (int i = 1; i <= nrows; i++) {
        char payload[256];
        make_big_payload(i, payload, sizeof(payload));
        if (db_bind_int64(ins, 1, i) != DB_OK ||
            db_bind_text(ins, 2, payload, -1) != DB_OK ||
            db_step_blocking(ins) != DB_DONE ||
            db_reset(ins) != DB_OK) {
            fprintf(stderr, "    populate_big_table: insert %d failed: %s\n", i, db_errmsg(conn));
            goto done;
        }
    }
    if (db_commit(conn) != DB_OK) {
        fprintf(stderr, "    populate_big_table: commit failed: %s\n", db_errmsg(conn));
        goto done;
    }
    ok = 1;

done:
    if (ins) db_finalize(ins);
    if (conn) db_conn_close(conn);
    if (eng) db_engine_close(eng);
    return ok;
}

/* =========================================================================
 * Test 1: Basic SQL CRUD, Secondary Indexes, Joins, Aggregates & Cold Reopen
 * ========================================================================= */

static int test_1_crud_and_reopen(void) {
    int ok = 0;
    const db_object_store_ops *ops = NULL;
    void *mem = NULL;
    db_engine *eng = NULL;
    db_engine *eng2 = NULL;
    db_conn *conn = NULL;
    db_conn *conn2 = NULL;
    db_stmt *st = NULL;
    sqlite3 *db = NULL;
    sqlite3 *db2 = NULL;

    mem = db_object_store_mem_create(0, &ops);
    REQUIRE(mem != NULL && ops != NULL, "mem store creation failed");

    REQUIRE(db_engine_open_object("crud", ops, mem, 0, NULL, 0, 16, 0, &eng) == DB_OK,
            "db_engine_open_object failed");
    REQUIRE(db_conn_open(eng, NULL, &conn) == DB_OK, "db_conn_open failed");

    REQUIRE(conn_exec_ok(conn,
        "CREATE TABLE departments(id INTEGER PRIMARY KEY, dept_name TEXT NOT NULL);"
        "CREATE TABLE items("
        "  id INTEGER PRIMARY KEY,"
        "  dept_id INTEGER NOT NULL,"
        "  category TEXT NOT NULL,"
        "  score INTEGER NOT NULL,"
        "  payload TEXT NOT NULL"
        ");"
        "CREATE INDEX idx_items_category ON items(category);"
        "CREATE INDEX idx_items_dept ON items(dept_id);"),
        "DDL failed");

    REQUIRE(db_begin(conn, DB_READ_WRITE) == DB_OK, "begin seed failed");
    REQUIRE(db_prepare(conn, "INSERT INTO departments(id, dept_name) VALUES(?1, ?2)", -1, &st, NULL) == DB_OK,
            "prepare dept insert failed");
    for (int d = 1; d <= 5; d++) {
        char dname[32];
        snprintf(dname, sizeof(dname), "dept_%d", d);
        REQUIRE(db_bind_int64(st, 1, d) == DB_OK, "bind dept id");
        REQUIRE(db_bind_text(st, 2, dname, -1) == DB_OK, "bind dept name");
        REQUIRE(db_step_blocking(st) == DB_DONE, "insert dept");
        REQUIRE(db_reset(st) == DB_OK, "reset dept");
    }
    db_finalize(st);
    st = NULL;

    REQUIRE(db_prepare(conn,
        "INSERT INTO items(id, dept_id, category, score, payload) VALUES(?1, ?2, ?3, ?4, ?5)",
        -1, &st, NULL) == DB_OK, "prepare items insert failed");
    for (int i = 1; i <= 300; i++) {
        int dept_id = ((i - 1) % 5) + 1;
        char cat[32];
        char pay[64];
        snprintf(cat, sizeof(cat), "cat_%d", i % 6);
        snprintf(pay, sizeof(pay), "item_payload_%03d", i);
        REQUIRE(db_bind_int64(st, 1, i) == DB_OK, "bind item id");
        REQUIRE(db_bind_int64(st, 2, dept_id) == DB_OK, "bind dept_id");
        REQUIRE(db_bind_text(st, 3, cat, -1) == DB_OK, "bind category");
        REQUIRE(db_bind_int64(st, 4, i * 3) == DB_OK, "bind score");
        REQUIRE(db_bind_text(st, 5, pay, -1) == DB_OK, "bind payload");
        REQUIRE(db_step_blocking(st) == DB_DONE, "insert item");
        REQUIRE(db_reset(st) == DB_OK, "reset item");
    }
    db_finalize(st);
    st = NULL;
    REQUIRE(db_commit(conn) == DB_OK, "commit seed failed");

    /* Update 30 rows (multiples of 10), delete 20 rows (id > 280) */
    REQUIRE(conn_exec_ok(conn,
        "UPDATE items SET score = score + 100, category = 'cat_updated' WHERE id % 10 = 0"),
        "update failed");
    REQUIRE(conn_exec_ok(conn, "DELETE FROM items WHERE id > 280"), "delete failed");

    /* Compute expected aggregates analytically for ids 1..280 */
    int64_t expected_sum = 0;
    int64_t expected_updated_cnt = 0;
    int64_t expected_dept3_sum = 0;
    for (int i = 1; i <= 280; i++) {
        int64_t sc = (int64_t)i * 3 + ((i % 10 == 0) ? 100 : 0);
        expected_sum += sc;
        if (i % 10 == 0) expected_updated_cnt++;
        if (((i - 1) % 5) + 1 == 3) expected_dept3_sum += sc;
    }

    int64_t cnt = 0, total_sum = 0, upd_cnt = 0, dept3_sum = 0;
    char ic[64] = {0};
    REQUIRE(conn_query_i64(conn, "SELECT COUNT(*) FROM items", &cnt) && cnt == 280,
            "warm count mismatch: got %" PRId64, cnt);
    REQUIRE(conn_query_i64(conn, "SELECT SUM(score) FROM items", &total_sum) && total_sum == expected_sum,
            "warm sum mismatch: got %" PRId64 " want %" PRId64, total_sum, expected_sum);
    REQUIRE(conn_query_i64(conn, "SELECT COUNT(*) FROM items WHERE category = 'cat_updated'", &upd_cnt) &&
            upd_cnt == expected_updated_cnt,
            "warm index count mismatch: got %" PRId64 " want %" PRId64, upd_cnt, expected_updated_cnt);
    REQUIRE(conn_query_i64(conn,
            "SELECT SUM(i.score) FROM items i JOIN departments d ON i.dept_id = d.id "
            "WHERE d.dept_name = 'dept_3'", &dept3_sum) && dept3_sum == expected_dept3_sum,
            "warm join sum mismatch: got %" PRId64 " want %" PRId64, dept3_sum, expected_dept3_sum);
    REQUIRE(conn_query_text(conn, "PRAGMA integrity_check", ic, sizeof(ic)) && strcmp(ic, "ok") == 0,
            "warm integrity_check failed: %s", ic);

    /* Close warm engine; open brand-new engine against same `mem` (cold RAM cache) */
    db_conn_close(conn);
    conn = NULL;
    db_engine_close(eng);
    eng = NULL;

    REQUIRE(db_engine_open_object("crud", ops, mem, 0, NULL, 0, 16, 0, &eng2) == DB_OK,
            "cold reopen db_engine_open_object failed");
    REQUIRE(db_conn_open(eng2, NULL, &conn2) == DB_OK, "cold db_conn_open failed");

    /* Verify every single surviving row and absence of deleted rows */
    REQUIRE(db_prepare(conn2, "SELECT id, dept_id, category, score, payload FROM items ORDER BY id",
                       -1, &st, NULL) == DB_OK, "prepare cold scan failed");
    int seen = 0;
    while (1) {
        int rc = db_step_blocking(st);
        if (rc == DB_DONE) break;
        REQUIRE(rc == DB_ROW, "unexpected rc=%d during cold scan", rc);
        seen++;
        int64_t id = db_column_int64(st, 0);
        int64_t dept_id = db_column_int64(st, 1);
        const char *cat = db_column_text(st, 2);
        int64_t score = db_column_int64(st, 3);
        const char *pay = db_column_text(st, 4);

        char want_cat[32], want_pay[64];
        if (seen % 10 == 0) snprintf(want_cat, sizeof(want_cat), "cat_updated");
        else snprintf(want_cat, sizeof(want_cat), "cat_%d", seen % 6);
        snprintf(want_pay, sizeof(want_pay), "item_payload_%03d", seen);
        int64_t want_dept = ((seen - 1) % 5) + 1;
        int64_t want_score = (int64_t)seen * 3 + ((seen % 10 == 0) ? 100 : 0);

        REQUIRE(id == seen && dept_id == want_dept && score == want_score &&
                cat != NULL && strcmp(cat, want_cat) == 0 &&
                pay != NULL && strcmp(pay, want_pay) == 0,
                "cold row %d mismatch (id=%" PRId64 " dept=%" PRId64 " cat=%s score=%" PRId64 ")",
                seen, id, dept_id, cat ? cat : "NULL", score);
    }
    db_finalize(st);
    st = NULL;
    REQUIRE(seen == 280, "cold scan saw %d rows, expected 280", seen);

    /* Verify secondary index query, join + GROUP BY aggregate, and integrity_check */
    cnt = total_sum = upd_cnt = dept3_sum = 0;
    REQUIRE(conn_query_i64(conn2, "SELECT COUNT(*) FROM items WHERE category = 'cat_updated'", &upd_cnt) &&
            upd_cnt == expected_updated_cnt, "cold index count mismatch");
    REQUIRE(conn_query_i64(conn2, "SELECT SUM(score) FROM items", &total_sum) &&
            total_sum == expected_sum, "cold sum mismatch");
    REQUIRE(conn_query_i64(conn2,
            "SELECT SUM(i.score) FROM items i JOIN departments d ON i.dept_id = d.id "
            "WHERE d.dept_name = 'dept_3'", &dept3_sum) && dept3_sum == expected_dept3_sum,
            "cold join sum mismatch");

    /* Check GROUP BY across all 5 departments */
    REQUIRE(db_prepare(conn2,
        "SELECT d.id, COUNT(i.id), SUM(i.score) "
        "FROM departments d JOIN items i ON d.id = i.dept_id "
        "GROUP BY d.id ORDER BY d.id", -1, &st, NULL) == DB_OK, "prepare group-by failed");
    int grp_rows = 0;
    int64_t grp_total_sum = 0;
    while (1) {
        int rc = db_step_blocking(st);
        if (rc == DB_DONE) break;
        REQUIRE(rc == DB_ROW, "group-by step rc=%d", rc);
        grp_rows++;
        REQUIRE(db_column_int64(st, 0) == grp_rows, "group-by dept id order");
        REQUIRE(db_column_int64(st, 1) == 56, "each dept should have 280/5=56 rows");
        grp_total_sum += db_column_int64(st, 2);
    }
    db_finalize(st);
    st = NULL;
    REQUIRE(grp_rows == 5 && grp_total_sum == expected_sum, "group-by mismatch");

    memset(ic, 0, sizeof(ic));
    REQUIRE(conn_query_text(conn2, "PRAGMA integrity_check", ic, sizeof(ic)) && strcmp(ic, "ok") == 0,
            "cold integrity_check failed: %s", ic);

    db_conn_close(conn2);
    conn2 = NULL;
    db_engine_close(eng2);
    eng2 = NULL;
    db_object_store_mem_destroy(mem);
    mem = NULL;

    /* Also test sqlite3_open_v2("mem://bucket1/crud_uri", ...) open/write/close/reopen */
    const char *mem_uri = "mem://bucket1/crud_uri";
    REQUIRE(sqlite3_open_v2(mem_uri, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL) == SQLITE_OK,
            "sqlite3_open_v2(mem://) failed");
    REQUIRE(sq_exec_ok(db,
        "CREATE TABLE kv(k INTEGER PRIMARY KEY, v TEXT NOT NULL);"
        "CREATE INDEX idx_kv_v ON kv(v);"
        "INSERT INTO kv VALUES(1,'alpha'),(2,'beta'),(3,'gamma');"
        "UPDATE kv SET v = 'beta_v2' WHERE k = 2;"
        "DELETE FROM kv WHERE k = 3;"),
        "mem:// URI SQL failed");
    REQUIRE(sqlite3_close(db) == SQLITE_OK, "sqlite3_close(mem://) failed");
    db = NULL;

    REQUIRE(sqlite3_open_v2(mem_uri, &db2, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL) == SQLITE_OK,
            "reopen sqlite3_open_v2(mem://) failed");
    int64_t uri_cnt = 0;
    char vbuf[64] = {0};
    REQUIRE(sq_query_i64(db2, "SELECT COUNT(*) FROM kv", &uri_cnt) && uri_cnt == 2,
            "mem:// reopen count mismatch: got %" PRId64, uri_cnt);
    REQUIRE(sq_query_text(db2, "SELECT v FROM kv WHERE k = 2", vbuf, sizeof(vbuf)) &&
            strcmp(vbuf, "beta_v2") == 0, "mem:// reopen value mismatch: %s", vbuf);
    memset(ic, 0, sizeof(ic));
    REQUIRE(sq_query_text(db2, "PRAGMA integrity_check", ic, sizeof(ic)) && strcmp(ic, "ok") == 0,
            "mem:// reopen integrity_check failed: %s", ic);
    REQUIRE(sqlite3_close(db2) == SQLITE_OK, "sqlite3_close(db2) failed");
    db2 = NULL;

    ok = 1;
fail:
    if (st) db_finalize(st);
    if (conn) db_conn_close(conn);
    if (conn2) db_conn_close(conn2);
    if (eng) db_engine_close(eng);
    if (eng2) db_engine_close(eng2);
    if (mem) db_object_store_mem_destroy(mem);
    if (db) sqlite3_close(db);
    if (db2) sqlite3_close(db2);
    return ok;
}

/* =========================================================================
 * Test 2: Concurrent Page-Fault Multiplexing Throughput Proof on 1 OS Thread
 * ========================================================================= */

static int test_2_fiber_multiplexing(void) {
    int ok = 0;
    const db_object_store_ops *ops = NULL;
    void *mem = NULL;
    db_engine *eng_seq = NULL;
    db_conn *conn_seq = NULL;
    db_stmt *st_seq = NULL;

    db_engine *eng_mux = NULL;
    db_worker *w = NULL;
    enum { N_SEQ = 16, N_MUX = 32 };
    db_conn *conns[N_MUX];
    db_stmt *stmts[N_MUX];
    int keys[N_MUX];
    int got_row[N_MUX];
    int finished[N_MUX];
    memset(conns, 0, sizeof(conns));
    memset(stmts, 0, sizeof(stmts));
    memset(got_row, 0, sizeof(got_row));
    memset(finished, 0, sizeof(finished));

    mem = db_object_store_mem_create(0, &ops);
    REQUIRE(mem != NULL && ops != NULL, "mem store create failed");
    REQUIRE(populate_big_table(mem, ops, "mux", 2500), "populate 2500 rows failed");

    /* Set 10 ms simulated S3 GET latency */
    db_object_store_mem_set_latency(mem, 10000);

    /* 2a. Sequential cold baseline: 16 disjoint leaf keys */
    REQUIRE(db_engine_open_object("mux", ops, mem, 0, NULL, 0, 1, 0, &eng_seq) == DB_OK,
            "open seq cold engine failed");
    REQUIRE(db_conn_open(eng_seq, NULL, &conn_seq) == DB_OK, "open seq conn failed");
    REQUIRE(db_prepare(conn_seq, "SELECT payload FROM big WHERE id = ?1", -1, &st_seq, NULL) == DB_OK,
            "prepare seq stmt failed");

    double t0 = now_ms();
    for (int i = 0; i < N_SEQ; i++) {
        int key = 50 + i * 150;
        char want[256];
        make_big_payload(key, want, sizeof(want));
        REQUIRE(db_bind_int64(st_seq, 1, key) == DB_OK, "bind seq key");
        int rc = db_step_blocking(st_seq);
        REQUIRE(rc == DB_ROW, "seq step key=%d got rc=%d", key, rc);
        const char *got = db_column_text(st_seq, 0);
        REQUIRE(got != NULL && strcmp(got, want) == 0, "seq payload mismatch key=%d", key);
        REQUIRE(db_step_blocking(st_seq) == DB_DONE, "seq expected DB_DONE");
        REQUIRE(db_reset(st_seq) == DB_OK, "seq reset failed");
    }
    double seq_ms = now_ms() - t0;

    db_finalize(st_seq);
    st_seq = NULL;
    db_conn_close(conn_seq);
    conn_seq = NULL;
    db_engine_close(eng_seq);
    eng_seq = NULL;

    REQUIRE(seq_ms >= 120.0, "sequential 16 cold queries too fast: %.1f ms (expected >= 120 ms)", seq_ms);

    /* 2b. Multiplexed 1-OS-thread fiber concurrency: 32 disjoint cold leaves */
    REQUIRE(db_engine_open_object("mux", ops, mem, 0, NULL, 0, 1, 0, &eng_mux) == DB_OK,
            "open mux cold engine failed");
    w = db_worker_create_async(0, 0);
    REQUIRE(w != NULL, "db_worker_create_async failed");

    for (int i = 0; i < N_MUX; i++) {
        keys[i] = 40 + i * 75;
        REQUIRE(db_conn_open(eng_mux, w, &conns[i]) == DB_OK, "conn_open %d failed", i);
        REQUIRE(db_prepare(conns[i], "SELECT payload FROM big WHERE id = ?1", -1, &stmts[i], NULL) == DB_OK,
                "prepare %d failed", i);
        REQUIRE(db_bind_int64(stmts[i], 1, keys[i]) == DB_OK, "bind %d failed", i);
    }

    int done_count = 0;
    double m0 = now_ms();

    /* Kick off all 32 queries on the single OS thread */
    for (int i = 0; i < N_MUX; i++) {
        int rc = db_step(stmts[i]);
        if (rc == DB_WAIT_IO || rc == DB_YIELD) {
            continue;
        } else if (rc == DB_ROW) {
            char want[256];
            make_big_payload(keys[i], want, sizeof(want));
            const char *got = db_column_text(stmts[i], 0);
            REQUIRE(got != NULL && strcmp(got, want) == 0, "kickoff payload mismatch idx=%d", i);
            got_row[i] = 1;
            int rc2 = db_step(stmts[i]);
            if (rc2 == DB_DONE) {
                finished[i] = 1;
                done_count++;
            } else {
                REQUIRE(rc2 == DB_WAIT_IO || rc2 == DB_YIELD, "unexpected kickoff rc2=%d", rc2);
            }
        } else {
            FAIL("unexpected kickoff db_step rc=%d for idx=%d", rc, i);
        }
    }

    /* Drive the single-thread async event loop until all 32 finish */
    double deadline = now_ms() + 15000.0;
    while (done_count < N_MUX) {
        REQUIRE(now_ms() < deadline, "mux event loop timed out (done=%d/%d)", done_count, N_MUX);
        (void)db_worker_poll(w, 50);
        db_stmt *ready = NULL;
        while ((ready = db_worker_next_ready(w)) != NULL) {
            int idx = -1;
            for (int i = 0; i < N_MUX; i++) {
                if (stmts[i] == ready) { idx = i; break; }
            }
            REQUIRE(idx >= 0, "unknown ready statement returned by db_worker_next_ready");

            for (;;) {
                int rc = db_step(ready);
                if (rc == DB_WAIT_IO || rc == DB_YIELD) {
                    break;
                } else if (rc == DB_ROW) {
                    char want[256];
                    make_big_payload(keys[idx], want, sizeof(want));
                    const char *got = db_column_text(ready, 0);
                    REQUIRE(got != NULL && strcmp(got, want) == 0,
                            "mux payload mismatch idx=%d key=%d", idx, keys[idx]);
                    got_row[idx] = 1;
                    /* Step again to drive to DB_DONE */
                    continue;
                } else if (rc == DB_DONE) {
                    if (!finished[idx]) {
                        finished[idx] = 1;
                        done_count++;
                    }
                    break;
                } else {
                    FAIL("unexpected mux db_step rc=%d for idx=%d", rc, idx);
                }
            }
        }
    }
    double mux_ms = now_ms() - m0;

    for (int i = 0; i < N_MUX; i++) {
        REQUIRE(got_row[i] == 1 && finished[i] == 1, "query %d did not return expected row", i);
    }

    uint64_t io_waits = db_worker_io_wait_count(w);
    db_obj_stats obj_stats;
    REQUIRE(db_engine_obj_stats(eng_mux, &obj_stats) == DB_OK, "db_engine_obj_stats failed");

    printf("    [INFO] Test 2: seq_ms (16 queries)=%.1f ms | mux_ms (32 queries, 1 thread)=%.1f ms | "
           "peak_in_flight=%" PRIu64 " | io_waits=%" PRIu64 " | gets=%" PRIu64 "\n",
           seq_ms, mux_ms, obj_stats.peak_in_flight, io_waits, obj_stats.gets);

    REQUIRE(io_waits >= 32, "expected io_waits >= 32, got %" PRIu64, io_waits);
    REQUIRE(obj_stats.peak_in_flight >= 16,
            "expected peak_in_flight >= 16, got %" PRIu64, obj_stats.peak_in_flight);
    REQUIRE(mux_ms < seq_ms,
            "expected mux_ms (%.1f ms for 32 queries) < seq_ms (%.1f ms for 16 queries)",
            mux_ms, seq_ms);

    ok = 1;
fail:
    if (st_seq) db_finalize(st_seq);
    if (conn_seq) db_conn_close(conn_seq);
    if (eng_seq) db_engine_close(eng_seq);
    for (int i = 0; i < N_MUX; i++) {
        if (stmts[i]) db_finalize(stmts[i]);
    }
    for (int i = 0; i < N_MUX; i++) {
        if (conns[i]) db_conn_close(conns[i]);
    }
    if (w) db_worker_destroy(w);
    if (eng_mux) db_engine_close(eng_mux);
    if (mem) db_object_store_mem_destroy(mem);
    return ok;
}

/* =========================================================================
 * Test 3: Single-Flight Coalescing on Hot Contended Cold Page
 * ========================================================================= */

static int test_3_single_flight_coalescing(void) {
    int ok = 0;
    const db_object_store_ops *ops = NULL;
    void *mem = NULL;
    db_engine *eng = NULL;
    db_worker *w = NULL;
    enum { N_CONC = 32, HOT_KEY = 1234 };
    db_conn *conns[N_CONC];
    db_stmt *stmts[N_CONC];
    int got_row[N_CONC];
    int finished[N_CONC];
    memset(conns, 0, sizeof(conns));
    memset(stmts, 0, sizeof(stmts));
    memset(got_row, 0, sizeof(got_row));
    memset(finished, 0, sizeof(finished));

    mem = db_object_store_mem_create(0, &ops);
    REQUIRE(mem != NULL && ops != NULL, "mem store create failed");
    REQUIRE(populate_big_table(mem, ops, "coal", 2500), "populate 2500 rows failed");

    db_object_store_mem_set_latency(mem, 15000);

    REQUIRE(db_engine_open_object("coal", ops, mem, 0, NULL, 0, 16, 0, &eng) == DB_OK,
            "open cold engine failed");
    w = db_worker_create_async(0, 0);
    REQUIRE(w != NULL, "db_worker_create_async failed");

    char want[256];
    make_big_payload(HOT_KEY, want, sizeof(want));

    for (int i = 0; i < N_CONC; i++) {
        REQUIRE(db_conn_open(eng, w, &conns[i]) == DB_OK, "conn_open %d", i);
        REQUIRE(db_prepare(conns[i], "SELECT payload FROM big WHERE id = ?1", -1, &stmts[i], NULL) == DB_OK,
                "prepare %d", i);
        REQUIRE(db_bind_int64(stmts[i], 1, HOT_KEY) == DB_OK, "bind %d", i);
    }

    int done_count = 0;
    for (int i = 0; i < N_CONC; i++) {
        int rc = db_step(stmts[i]);
        if (rc == DB_WAIT_IO || rc == DB_YIELD) continue;
        if (rc == DB_ROW) {
            const char *got = db_column_text(stmts[i], 0);
            REQUIRE(got != NULL && strcmp(got, want) == 0, "hot key mismatch %d", i);
            got_row[i] = 1;
            int rc2 = db_step(stmts[i]);
            if (rc2 == DB_DONE) { finished[i] = 1; done_count++; }
            else REQUIRE(rc2 == DB_WAIT_IO || rc2 == DB_YIELD, "rc2=%d", rc2);
        } else {
            FAIL("kickoff unexpected rc=%d at %d", rc, i);
        }
    }

    double deadline = now_ms() + 15000.0;
    while (done_count < N_CONC) {
        REQUIRE(now_ms() < deadline, "coalesce event loop timed out (done=%d/%d)", done_count, N_CONC);
        (void)db_worker_poll(w, 50);
        db_stmt *ready = NULL;
        while ((ready = db_worker_next_ready(w)) != NULL) {
            int idx = -1;
            for (int i = 0; i < N_CONC; i++) {
                if (stmts[i] == ready) { idx = i; break; }
            }
            REQUIRE(idx >= 0, "unknown ready stmt");
            for (;;) {
                int rc = db_step(ready);
                if (rc == DB_WAIT_IO || rc == DB_YIELD) break;
                if (rc == DB_ROW) {
                    const char *got = db_column_text(ready, 0);
                    REQUIRE(got != NULL && strcmp(got, want) == 0, "hot key mismatch idx=%d", idx);
                    got_row[idx] = 1;
                    continue;
                }
                if (rc == DB_DONE) {
                    if (!finished[idx]) { finished[idx] = 1; done_count++; }
                    break;
                }
                FAIL("unexpected rc=%d idx=%d", rc, idx);
            }
        }
    }

    for (int i = 0; i < N_CONC; i++) {
        REQUIRE(got_row[i] == 1 && finished[i] == 1, "hot query %d incomplete", i);
    }

    db_obj_stats obj_stats;
    REQUIRE(db_engine_obj_stats(eng, &obj_stats) == DB_OK, "obj_stats failed");
    printf("    [INFO] Test 3: 32 hot concurrent queries -> gets=%" PRIu64 " | coalesced_hits=%" PRIu64 "\n",
           obj_stats.gets, obj_stats.coalesced_hits);
    REQUIRE(obj_stats.coalesced_hits >= 25,
            "expected coalesced_hits >= 25, got %" PRIu64, obj_stats.coalesced_hits);

    ok = 1;
fail:
    for (int i = 0; i < N_CONC; i++) {
        if (stmts[i]) db_finalize(stmts[i]);
    }
    for (int i = 0; i < N_CONC; i++) {
        if (conns[i]) db_conn_close(conns[i]);
    }
    if (w) db_worker_destroy(w);
    if (eng) db_engine_close(eng);
    if (mem) db_object_store_mem_destroy(mem);
    return ok;
}

/* =========================================================================
 * Test 4: Tier-2 Immutable Local Disk Cache
 * ========================================================================= */

static int test_4_tier2_disk_cache(void) {
    int ok = 0;
    const db_object_store_ops *ops = NULL;
    void *mem = NULL;
    db_engine *eng1 = NULL;
    db_engine *eng2 = NULL;
    db_conn *c1 = NULL;
    db_conn *c2 = NULL;
    db_stmt *st = NULL;
    char tmpdir[256];
    snprintf(tmpdir, sizeof(tmpdir), "/tmp/sqlite_s3_diskcache_%ld", (long)getpid());
    rm_rf(tmpdir);

    mem = db_object_store_mem_create(0, &ops);
    REQUIRE(mem != NULL && ops != NULL, "mem store create failed");
    REQUIRE(populate_big_table(mem, ops, "diskc", 500), "populate 500 rows failed");

    /* First cold open populates Tier-2 immutable local disk cache */
    REQUIRE(db_engine_open_object("diskc", ops, mem, 0, tmpdir, 16, 16, 0, &eng1) == DB_OK,
            "open eng1 with disk cache failed");
    REQUIRE(db_conn_open(eng1, NULL, &c1) == DB_OK, "conn_open c1 failed");
    REQUIRE(db_prepare(c1, "SELECT payload FROM big WHERE id = ?1", -1, &st, NULL) == DB_OK,
            "prepare c1 failed");
    for (int i = 1; i <= 100; i++) {
        int key = i * 5;
        char want[256];
        make_big_payload(key, want, sizeof(want));
        REQUIRE(db_bind_int64(st, 1, key) == DB_OK, "bind c1");
        REQUIRE(db_step_blocking(st) == DB_ROW, "step c1 key=%d", key);
        const char *got = db_column_text(st, 0);
        REQUIRE(got != NULL && strcmp(got, want) == 0, "c1 mismatch key=%d", key);
        REQUIRE(db_step_blocking(st) == DB_DONE, "c1 done");
        REQUIRE(db_reset(st) == DB_OK, "c1 reset");
    }
    db_finalize(st);
    st = NULL;
    db_conn_close(c1);
    c1 = NULL;
    db_engine_close(eng1);
    eng1 = NULL;

    /* Snapshot backend GET count before reopening with empty RAM/ring cache */
    db_obj_mem_stats ms_before, ms_after;
    db_object_store_mem_get_stats(mem, &ms_before);
    uint64_t gets_before = ms_before.gets;

    REQUIRE(db_engine_open_object("diskc", ops, mem, 0, tmpdir, 16, 16, 0, &eng2) == DB_OK,
            "open eng2 with same disk cache failed");
    REQUIRE(db_conn_open(eng2, NULL, &c2) == DB_OK, "conn_open c2 failed");
    REQUIRE(db_prepare(c2, "SELECT payload FROM big WHERE id = ?1", -1, &st, NULL) == DB_OK,
            "prepare c2 failed");
    for (int i = 1; i <= 100; i++) {
        int key = i * 5;
        char want[256];
        make_big_payload(key, want, sizeof(want));
        REQUIRE(db_bind_int64(st, 1, key) == DB_OK, "bind c2");
        REQUIRE(db_step_blocking(st) == DB_ROW, "step c2 key=%d", key);
        const char *got = db_column_text(st, 0);
        REQUIRE(got != NULL && strcmp(got, want) == 0, "c2 mismatch key=%d", key);
        REQUIRE(db_step_blocking(st) == DB_DONE, "c2 done");
        REQUIRE(db_reset(st) == DB_OK, "c2 reset");
    }
    db_finalize(st);
    st = NULL;

    db_obj_stats obj_stats;
    REQUIRE(db_engine_obj_stats(eng2, &obj_stats) == DB_OK, "eng2 obj_stats failed");
    db_object_store_mem_get_stats(mem, &ms_after);
    uint64_t delta_gets = ms_after.gets - gets_before;

    printf("    [INFO] Test 4: disk_cache_hits=%" PRIu64 " | ring_cache_hits=%" PRIu64
           " | s3_gets_on_cold_reopen=%" PRIu64 "\n",
           obj_stats.disk_cache_hits, obj_stats.ring_cache_hits, delta_gets);

    REQUIRE(obj_stats.disk_cache_hits > 0,
            "expected disk_cache_hits > 0, got %" PRIu64, obj_stats.disk_cache_hits);
    REQUIRE(delta_gets <= 2,
            "expected <= 2 S3 GETs on warm disk cache reopen, got %" PRIu64, delta_gets);

    ok = 1;
fail:
    if (st) db_finalize(st);
    if (c1) db_conn_close(c1);
    if (c2) db_conn_close(c2);
    if (eng1) db_engine_close(eng1);
    if (eng2) db_engine_close(eng2);
    if (mem) db_object_store_mem_destroy(mem);
    rm_rf(tmpdir);
    return ok;
}

/* =========================================================================
 * Test 5: Multi-Node Optimistic ETag CAS & SSI Conflict Resolution
 * ========================================================================= */

typedef struct CasThreadArg {
    db_engine *eng;
    int        tid;
    int        start_id;
    int        count;
    int        ok;
    int        app_retries;
} CasThreadArg;

static void *cas_worker_thread(void *arg) {
    CasThreadArg *a = (CasThreadArg *)arg;
    a->ok = 0;
    a->app_retries = 0;

    db_conn *conn = NULL;
    db_stmt *st = NULL;
    if (db_conn_open(a->eng, NULL, &conn) != DB_OK) goto done;
    if (db_prepare(conn, "UPDATE kv SET val = ?1 WHERE id = ?2", -1, &st, NULL) != DB_OK) goto done;

    for (int k = 0; k < a->count; k++) {
        int row_id = a->start_id + k;
        char vbuf[64];
        snprintf(vbuf, sizeof(vbuf), "t%d_row%d", a->tid, row_id);

        int committed = 0;
        for (int attempt = 0; attempt < 64; attempt++) {
            if (db_begin(conn, DB_READ_WRITE) != DB_OK) goto done;
            if (db_bind_text(st, 1, vbuf, -1) != DB_OK ||
                db_bind_int64(st, 2, row_id) != DB_OK) {
                db_rollback(conn);
                goto done;
            }
            int src = db_step_blocking(st);
            db_reset(st);
            if (src != DB_DONE) {
                db_rollback(conn);
                goto done;
            }
            int crc = db_commit(conn);
            if (crc == DB_OK) {
                committed = 1;
                break;
            } else if (crc == DB_CONFLICT) {
                /* Retry if 16 internal CAS attempts exhausted under heavy 4-thread contention */
                a->app_retries++;
                (void)db_engine_sync_remote(a->eng, NULL);
                continue;
            } else {
                fprintf(stderr, "    cas thread %d row %d commit err=%d (%s)\n",
                        a->tid, row_id, crc, db_errmsg(conn));
                goto done;
            }
        }
        if (!committed) {
            fprintf(stderr, "    cas thread %d row %d failed to commit after retries\n", a->tid, row_id);
            goto done;
        }
    }
    a->ok = 1;

done:
    if (st) db_finalize(st);
    if (conn) db_conn_close(conn);
    return NULL;
}

static int test_5_cas_and_ssi(void) {
    int ok = 0;
    const db_object_store_ops *ops = NULL;
    void *mem = NULL;
    db_engine *engA = NULL;
    db_engine *engB = NULL;
    db_conn *cA = NULL;
    db_conn *cB = NULL;
    db_stmt *st = NULL;

    mem = db_object_store_mem_create(0, &ops);
    REQUIRE(mem != NULL && ops != NULL, "mem store create failed");

    REQUIRE(db_engine_open_object("cas", ops, mem, 0, NULL, 0, 16, 0, &engA) == DB_OK,
            "open engA failed");
    int rc_open_b = db_engine_open_object("cas", ops, mem, 0, NULL, 0, 16, 0, &engB);
    REQUIRE(rc_open_b == DB_OK, "open engB failed (rc=%d)", rc_open_b);
    REQUIRE(db_conn_open(engA, NULL, &cA) == DB_OK, "conn_open cA failed");
    REQUIRE(db_conn_open(engB, NULL, &cB) == DB_OK, "conn_open cB failed");

    /* 5a: Create table & seed rows on engA, sync engB */
    REQUIRE(conn_exec_ok(cA, "CREATE TABLE kv(id INTEGER PRIMARY KEY, val TEXT NOT NULL)"),
            "create kv on engA failed");
    REQUIRE(db_begin(cA, DB_READ_WRITE) == DB_OK, "begin seed failed");
    REQUIRE(db_prepare(cA, "INSERT INTO kv(id, val) VALUES(?1, ?2)", -1, &st, NULL) == DB_OK,
            "prepare seed failed");
    for (int i = 1; i <= 80; i++) {
        char val[32];
        snprintf(val, sizeof(val), "init_%d", i);
        REQUIRE(db_bind_int64(st, 1, i) == DB_OK &&
                db_bind_text(st, 2, val, -1) == DB_OK &&
                db_step_blocking(st) == DB_DONE &&
                db_reset(st) == DB_OK, "seed row %d failed", i);
    }
    db_finalize(st);
    st = NULL;
    REQUIRE(db_commit(cA) == DB_OK, "commit seed failed");

    int updated = 0;
    REQUIRE(db_engine_sync_remote(engB, &updated) == DB_OK && updated == 1,
            "5a: expected engB sync_remote updated == 1, got %d", updated);

    /* 5b: Disjoint writes -> engB has stale ETag, commits via 412 CAS retry */
    REQUIRE(conn_exec_ok(cA, "UPDATE kv SET val = 'from_A_1' WHERE id = 1"),
            "5b: engA update id=1 failed");

    /* Do NOT call sync_remote on engB before committing! */
    REQUIRE(db_begin(cB, DB_READ_WRITE) == DB_OK, "5b: engB begin failed");
    REQUIRE(conn_exec_ok(cB, "UPDATE kv SET val = 'from_B_2' WHERE id = 2"),
            "5b: engB update id=2 failed");
    REQUIRE(db_commit(cB) == DB_OK,
            "5b: engB disjoint commit should succeed via 412 CAS retry (%s)", db_errmsg(cB));

    db_obj_mem_stats ms;
    db_object_store_mem_get_stats(mem, &ms);
    REQUIRE(ms.cas_conflicts >= 1,
            "5b: expected mem_stats.cas_conflicts >= 1, got %" PRIu64, ms.cas_conflicts);

    updated = 0;
    REQUIRE(db_engine_sync_remote(engA, &updated) == DB_OK && updated == 1,
            "5b: expected engA sync_remote updated == 1, got %d", updated);

    char v1[64] = {0}, v2[64] = {0};
    REQUIRE(conn_query_text(cA, "SELECT val FROM kv WHERE id = 1", v1, sizeof(v1)) &&
            strcmp(v1, "from_A_1") == 0, "5b: engA id=1 mismatch: %s", v1);
    REQUIRE(conn_query_text(cA, "SELECT val FROM kv WHERE id = 2", v2, sizeof(v2)) &&
            strcmp(v2, "from_B_2") == 0, "5b: engA id=2 mismatch: %s", v2);
    REQUIRE(conn_query_text(cB, "SELECT val FROM kv WHERE id = 1", v1, sizeof(v1)) &&
            strcmp(v1, "from_A_1") == 0, "5b: engB id=1 mismatch: %s", v1);
    REQUIRE(conn_query_text(cB, "SELECT val FROM kv WHERE id = 2", v2, sizeof(v2)) &&
            strcmp(v2, "from_B_2") == 0, "5b: engB id=2 mismatch: %s", v2);

    /* 5c: Conflicting writes (SSI protection) -> loser MUST return DB_CONFLICT */
    REQUIRE(db_begin(cA, DB_READ_WRITE) == DB_OK, "5c: engA begin failed");
    REQUIRE(db_begin(cB, DB_READ_WRITE) == DB_OK, "5c: engB begin failed");
    REQUIRE(conn_query_text(cA, "SELECT val FROM kv WHERE id = 5", v1, sizeof(v1)) &&
            strcmp(v1, "init_5") == 0, "5c: engA read id=5 failed");
    REQUIRE(conn_query_text(cB, "SELECT val FROM kv WHERE id = 5", v2, sizeof(v2)) &&
            strcmp(v2, "init_5") == 0, "5c: engB read id=5 failed");
    REQUIRE(conn_exec_ok(cA, "UPDATE kv SET val = 'conflict_A' WHERE id = 5"),
            "5c: engA update id=5 failed");
    REQUIRE(conn_exec_ok(cB, "UPDATE kv SET val = 'conflict_B' WHERE id = 5"),
            "5c: engB update id=5 failed");
    REQUIRE(db_commit(cA) == DB_OK, "5c: engA commit failed");
    int rc_conflict = db_commit(cB);
    REQUIRE(rc_conflict == DB_CONFLICT,
            "5c: expected engB commit DB_CONFLICT (%d), got %d", DB_CONFLICT, rc_conflict);
    REQUIRE(db_rollback(cB) == DB_OK, "5c: post-conflict rollback no-op failed");
    REQUIRE(db_engine_sync_remote(engB, NULL) == DB_OK, "5c: engB sync failed");
    REQUIRE(conn_query_text(cB, "SELECT val FROM kv WHERE id = 5", v2, sizeof(v2)) &&
            strcmp(v2, "conflict_A") == 0, "5c: engB should see winner conflict_A, got %s", v2);

    /* 5d: 4-thread concurrent CAS contention across 2 independent engines */
    pthread_t threads[4];
    CasThreadArg args[4];
    for (int t = 0; t < 4; t++) {
        args[t].eng = (t < 2) ? engA : engB;
        args[t].tid = t;
        args[t].start_id = 10 + t * 15;
        args[t].count = 15;
        args[t].ok = 0;
        args[t].app_retries = 0;
        REQUIRE(pthread_create(&threads[t], NULL, cas_worker_thread, &args[t]) == 0,
                "5d: pthread_create %d failed", t);
    }
    int total_app_retries = 0;
    for (int t = 0; t < 4; t++) {
        pthread_join(threads[t], NULL);
        REQUIRE(args[t].ok == 1, "5d: worker thread %d failed", t);
        total_app_retries += args[t].app_retries;
    }

    REQUIRE(db_engine_sync_remote(engA, NULL) == DB_OK, "5d: engA final sync failed");
    REQUIRE(db_engine_sync_remote(engB, NULL) == DB_OK, "5d: engB final sync failed");

    for (int t = 0; t < 4; t++) {
        for (int k = 0; k < 15; k++) {
            int row_id = 10 + t * 15 + k;
            char sql[96], want[64], gotA[64], gotB[64];
            snprintf(sql, sizeof(sql), "SELECT val FROM kv WHERE id = %d", row_id);
            snprintf(want, sizeof(want), "t%d_row%d", t, row_id);
            REQUIRE(conn_query_text(cA, sql, gotA, sizeof(gotA)) && strcmp(gotA, want) == 0,
                    "5d: engA row %d mismatch: got %s want %s", row_id, gotA, want);
            REQUIRE(conn_query_text(cB, sql, gotB, sizeof(gotB)) && strcmp(gotB, want) == 0,
                    "5d: engB row %d mismatch: got %s want %s", row_id, gotB, want);
        }
    }

    db_object_store_mem_get_stats(mem, &ms);
    printf("    [INFO] Test 5: cas_puts=%" PRIu64 " | cas_conflicts=%" PRIu64
           " | 4-thread app_retries=%d\n",
           ms.cas_puts, ms.cas_conflicts, total_app_retries);

    ok = 1;
fail:
    if (st) db_finalize(st);
    if (cA) db_conn_close(cA);
    if (cB) db_conn_close(cB);
    if (engA) db_engine_close(engA);
    if (engB) db_engine_close(engB);
    if (mem) db_object_store_mem_destroy(mem);
    return ok;
}

/* =========================================================================
 * Test 6: Compaction & Snapshot-Safe Segment GC
 * ========================================================================= */

static int test_6_compaction_and_gc(void) {
    int ok = 0;
    const db_object_store_ops *ops = NULL;
    void *mem = NULL;
    db_engine *eng = NULL;
    db_engine *eng2 = NULL;
    db_conn *conn_w = NULL;
    db_conn *conn_snap = NULL;
    db_conn *conn2 = NULL;

    mem = db_object_store_mem_create(0, &ops);
    REQUIRE(mem != NULL && ops != NULL, "mem store create failed");
    REQUIRE(db_engine_open_object("gc", ops, mem, 0, NULL, 0, 16, 0, &eng) == DB_OK,
            "open gc engine failed");
    REQUIRE(db_conn_open(eng, NULL, &conn_w) == DB_OK, "conn_open writer failed");
    REQUIRE(db_conn_open(eng, NULL, &conn_snap) == DB_OK, "conn_open snap failed");

    REQUIRE(conn_exec_ok(conn_w, "CREATE TABLE t(id INTEGER PRIMARY KEY, val TEXT NOT NULL)"),
            "create table failed");
    REQUIRE(conn_exec_ok(conn_w, "INSERT INTO t VALUES(1, 'rev-0'), (2, 'stable')"),
            "initial insert failed");

    /* 15 separate commits updating row 1 with > 1960B payload -> exceeds inline delta cap,
     * emitting >= 15 immutable segments to test compaction & snapshot-safe GC! */
    char pad[2101];
    memset(pad, 'G', 2100);
    pad[2100] = '\0';
    for (int i = 1; i <= 15; i++) {
        char sql[2300];
        snprintf(sql, sizeof(sql), "UPDATE t SET val = 'rev-%d-%s' WHERE id = 1", i, pad);
        REQUIRE(conn_exec_ok(conn_w, sql), "update rev-%d failed", i);
    }

    /* Pin an active read-only snapshot at rev-15 */
    REQUIRE(db_begin(conn_snap, DB_READ_ONLY) == DB_OK, "begin RO snapshot failed");
    char v_old[2200] = {0};
    char want_15[2200] = {0};
    char want_16[2200] = {0};
    snprintf(want_15, sizeof(want_15), "rev-15-%s", pad);
    snprintf(want_16, sizeof(want_16), "rev-16-%s", pad);
    REQUIRE(conn_query_text(conn_snap, "SELECT val FROM t WHERE id = 1", v_old, sizeof(v_old)) &&
            strcmp(v_old, want_15) == 0,
            "snapshot expected rev-15");

    /* Advance writer to rev-16 */
    {
        char sql16[2300];
        snprintf(sql16, sizeof(sql16), "UPDATE t SET val = 'rev-16-%s' WHERE id = 1", pad);
        REQUIRE(conn_exec_ok(conn_w, sql16), "update rev-16 failed");
    }

    /* Compact while snapshot is active -> MUST delete 0 segments! */
    int64_t del_pinned = db_engine_gc_objects(eng, /*compact=*/1, /*min_keep_txid=*/0);
    REQUIRE(del_pinned == 0,
            "expected deleted == 0 while snapshot active, got %" PRId64, del_pinned);

    /* Perform a small inline-delta update BEFORE sweep-only GC to verify sweep-only GC
     * folds any pending inline delta cleanly without losing it! */
    REQUIRE(conn_exec_ok(conn_w, "INSERT INTO t VALUES(3, 'small-delta-before-sweep')"),
            "insert small delta before sweep failed");

    /* Evict RAM cache and verify conn_snap STILL reads rev-15 cleanly from old segment */
    (void)db_engine_evict_cache(eng);
    char v_snap_cold[2200] = {0};
    REQUIRE(conn_query_text(conn_snap, "SELECT val FROM t WHERE id = 1", v_snap_cold, sizeof(v_snap_cold)) &&
            strcmp(v_snap_cold, want_15) == 0,
            "evicted snapshot expected rev-15");

    /* Release snapshot and run sweep GC -> deletes >= 10 retired segments */
    REQUIRE(db_rollback(conn_snap) == DB_OK, "rollback snapshot failed");
    int64_t del_after = db_engine_gc_objects(eng, /*compact=*/0, /*min_keep_txid=*/0);

    db_obj_mem_stats ms;
    db_object_store_mem_get_stats(mem, &ms);
    printf("    [INFO] Test 6: del_pinned=%" PRId64 " | del_after=%" PRId64
           " | mem_stats.deletes=%" PRIu64 "\n",
           del_pinned, del_after, ms.deletes);

    REQUIRE(del_after >= 10, "expected del_after >= 10, got %" PRId64, del_after);
    REQUIRE(ms.deletes >= 10, "expected mem_stats.deletes >= 10, got %" PRIu64, ms.deletes);

    /* Close engine and reopen cold against same mem */
    db_conn_close(conn_snap);
    conn_snap = NULL;
    db_conn_close(conn_w);
    conn_w = NULL;
    db_engine_close(eng);
    eng = NULL;

    REQUIRE(db_engine_open_object("gc", ops, mem, 0, NULL, 0, 16, 0, &eng2) == DB_OK,
            "reopen compacted engine failed");
    REQUIRE(db_conn_open(eng2, NULL, &conn2) == DB_OK, "conn_open conn2 failed");
    char v_new[2200] = {0}, v2[64] = {0}, v3[64] = {0}, ic[64] = {0};
    REQUIRE(conn_query_text(conn2, "SELECT val FROM t WHERE id = 1", v_new, sizeof(v_new)) &&
            strcmp(v_new, want_16) == 0,
            "reopened row 1 expected rev-16");
    REQUIRE(conn_query_text(conn2, "SELECT val FROM t WHERE id = 2", v2, sizeof(v2)) &&
            strcmp(v2, "stable") == 0,
            "reopened row 2 expected stable, got %s", v2);
    REQUIRE(conn_query_text(conn2, "SELECT val FROM t WHERE id = 3", v3, sizeof(v3)) &&
            strcmp(v3, "small-delta-before-sweep") == 0,
            "reopened row 3 expected small-delta-before-sweep, got %s", v3);
    REQUIRE(conn_query_text(conn2, "PRAGMA integrity_check", ic, sizeof(ic)) &&
            strcmp(ic, "ok") == 0,
            "reopened compacted integrity_check failed: %s", ic);

    ok = 1;
fail:
    if (conn_snap) db_conn_close(conn_snap);
    if (conn_w) db_conn_close(conn_w);
    if (conn2) db_conn_close(conn2);
    if (eng) db_engine_close(eng);
    if (eng2) db_engine_close(eng2);
    if (mem) db_object_store_mem_destroy(mem);
    return ok;
}

/* =========================================================================
 * Test 7: Early `db_reset` / `db_finalize` While Parked in `DB_WAIT_IO`
 * ========================================================================= */

static int test_7_early_cancel_parked(void) {
    int ok = 0;
    const db_object_store_ops *ops = NULL;
    void *mem = NULL;
    db_engine *eng = NULL;
    db_worker *w = NULL;
    enum { N_CANCEL = 16 };
    db_conn *conns[N_CANCEL];
    db_stmt *stmts[N_CANCEL];
    memset(conns, 0, sizeof(conns));
    memset(stmts, 0, sizeof(stmts));

    mem = db_object_store_mem_create(0, &ops);
    REQUIRE(mem != NULL && ops != NULL, "mem store create failed");
    REQUIRE(populate_big_table(mem, ops, "cancel", 1200), "populate 1200 rows failed");

    db_object_store_mem_set_latency(mem, 25000);

    REQUIRE(db_engine_open_object("cancel", ops, mem, 0, NULL, 0, 1, 0, &eng) == DB_OK,
            "open cold engine failed");
    w = db_worker_create_async(0, 0);
    REQUIRE(w != NULL, "db_worker_create_async failed");

    for (int i = 0; i < N_CANCEL; i++) {
        REQUIRE(db_conn_open(eng, w, &conns[i]) == DB_OK, "conn_open %d", i);
        REQUIRE(db_prepare(conns[i], "SELECT payload FROM big WHERE id = ?1", -1, &stmts[i], NULL) == DB_OK,
                "prepare %d", i);
        REQUIRE(db_bind_int64(stmts[i], 1, 50 + i * 70) == DB_OK, "bind %d", i);
    }

    int parked = 0;
    for (int i = 0; i < N_CANCEL; i++) {
        int rc = db_step(stmts[i]);
        REQUIRE(rc == DB_WAIT_IO, "expected DB_WAIT_IO at %d, got %d", i, rc);
        parked++;
    }
    REQUIRE(parked == N_CANCEL && db_worker_wait_count(w) == N_CANCEL,
            "expected %d parked fibers, wait_count=%" PRIu64, N_CANCEL, db_worker_wait_count(w));

    /* Immediately db_reset half and db_finalize all 16 without ever polling! */
    for (int i = 0; i < N_CANCEL / 2; i++) {
        REQUIRE(db_reset(stmts[i]) == DB_OK, "early db_reset %d failed", i);
    }
    for (int i = 0; i < N_CANCEL; i++) {
        REQUIRE(db_finalize(stmts[i]) == DB_OK, "early db_finalize %d failed", i);
        stmts[i] = NULL;
    }

    REQUIRE(db_worker_wait_count(w) == 0,
            "expected wait_count == 0 after cancel, got %" PRIu64, db_worker_wait_count(w));

    ok = 1;
fail:
    for (int i = 0; i < N_CANCEL; i++) {
        if (stmts[i]) db_finalize(stmts[i]);
    }
    for (int i = 0; i < N_CANCEL; i++) {
        if (conns[i]) db_conn_close(conns[i]);
    }
    if (w) db_worker_destroy(w);
    if (eng) db_engine_close(eng);
    if (mem) db_object_store_mem_destroy(mem);
    return ok;
}

/* =========================================================================
 * Test 8: Real Loopback HTTP/1.1 S3 Server with AWS SigV4
 * ========================================================================= */

typedef struct SrvObj {
    char          *key;
    uint8_t       *data;
    uint64_t       len;
    char           etag[64];
    struct SrvObj *next;
} SrvObj;

typedef struct SrvBuf {
    uint8_t *data;
    size_t   len;
    size_t   cap;
} SrvBuf;

static int srv_buf_append(SrvBuf *b, const void *src, size_t n) {
    if (n == 0) return 0;
    if (b->len + n > b->cap) {
        size_t ncap = b->cap ? b->cap * 2 : 4096;
        while (ncap < b->len + n) ncap *= 2;
        uint8_t *nd = (uint8_t *)realloc(b->data, ncap);
        if (!nd) return -1;
        b->data = nd;
        b->cap = ncap;
    }
    memcpy(b->data + b->len, src, n);
    b->len += n;
    return 0;
}

struct HttpS3Server;

typedef struct SrvClientNode {
    pthread_t             thread;
    int                   fd;
    struct HttpS3Server  *srv;
    struct SrvClientNode *next;
} SrvClientNode;

typedef struct HttpS3Server {
    int             listen_fd;
    int             port;
    int             stop_pipe[2];
    atomic_int      stop;
    pthread_t       accept_thread;
    int             started;

    pthread_mutex_t mu;
    SrvObj         *objects;
    uint64_t        etag_seq;
    SrvClientNode  *clients;

    /* Verified server-side telemetry */
    uint64_t        total_reqs;
    uint64_t        sigv4_reqs;
    uint64_t        bad_auth_reqs;
    uint64_t        range_gets;
    uint64_t        head_gets;
    uint64_t        not_modified_304;
    uint64_t        puts;
    uint64_t        cas_puts;
    uint64_t        cas_conflicts;
    uint64_t        deletes;
    uint64_t        throttled_responses;

    /* Optional HTTP 429 / 503 throttle fault injection (protected by mu) */
    uint64_t        inject_throttle_remaining;
    int             inject_throttle_code;        /* 429 or 503 */
    int             inject_throttle_retry_after; /* >= 0 emits Retry-After header; < 0 omits */
    int             inject_throttle_put_cas_only;/* 1 => only throttle conditional PUTs */
    int             inject_throttle_conn_close;  /* 1 => send Connection: close on throttled resp */
} HttpS3Server;

static SrvObj *srv_find_obj_locked(HttpS3Server *srv, const char *key) {
    for (SrvObj *o = srv->objects; o; o = o->next) {
        if (strcmp(o->key, key) == 0) return o;
    }
    return NULL;
}

static int srv_etag_matches(const char *stored, const char *hdr) {
    if (!stored || !hdr) return 0;
    if (strcmp(stored, hdr) == 0) return 1;
    /* Also allow quoted vs unquoted comparison */
    const char *s1 = stored;
    size_t l1 = strlen(s1);
    if (l1 >= 2 && s1[0] == '"' && s1[l1 - 1] == '"') { s1++; l1 -= 2; }
    const char *s2 = hdr;
    size_t l2 = strlen(s2);
    if (l2 >= 2 && s2[0] == '"' && s2[l2 - 1] == '"') { s2++; l2 -= 2; }
    return (l1 == l2 && memcmp(s1, s2, l1) == 0);
}

static int srv_send_all(int fd, HttpS3Server *srv, const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    size_t off = 0;
    while (off < len) {
        if (atomic_load(&srv->stop)) return -1;
        int flags = 0;
#if defined(MSG_NOSIGNAL)
        flags |= MSG_NOSIGNAL;
#endif
        ssize_t n = send(fd, p + off, len - off, flags);
        if (n > 0) {
            off += (size_t)n;
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            struct pollfd pfds[2];
            pfds[0].fd = fd;
            pfds[0].events = POLLOUT;
            pfds[0].revents = 0;
            pfds[1].fd = srv->stop_pipe[0];
            pfds[1].events = POLLIN;
            pfds[1].revents = 0;
            int prc = poll(pfds, 2, 500);
            if (prc < 0 && errno == EINTR) continue;
            if (pfds[1].revents & POLLIN) return -1;
        } else {
            return -1;
        }
    }
    return 0;
}

static int srv_recv_more(int fd, HttpS3Server *srv, SrvBuf *buf) {
    for (;;) {
        if (atomic_load(&srv->stop)) return -1;
        struct pollfd pfds[2];
        pfds[0].fd = fd;
        pfds[0].events = POLLIN;
        pfds[0].revents = 0;
        pfds[1].fd = srv->stop_pipe[0];
        pfds[1].events = POLLIN;
        pfds[1].revents = 0;
        int prc = poll(pfds, 2, 500);
        if (prc < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (pfds[1].revents & POLLIN) return -1;
        if (prc == 0) continue;
        if (pfds[0].revents & (POLLIN | POLLHUP | POLLERR)) {
            uint8_t tmp[16384];
            ssize_t n = recv(fd, tmp, sizeof(tmp), 0);
            if (n > 0) {
                if (srv_buf_append(buf, tmp, (size_t)n) != 0) return -1;
                return 1;
            }
            if (n == 0) return 0; /* clean EOF */
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            return -1;
        }
    }
}

static size_t srv_find_hdr_end(const SrvBuf *b) {
    if (b->len < 4) return SIZE_MAX;
    for (size_t i = 0; i + 3 < b->len; i++) {
        if (b->data[i] == '\r' && b->data[i + 1] == '\n' &&
            b->data[i + 2] == '\r' && b->data[i + 3] == '\n') {
            return i;
        }
    }
    return SIZE_MAX;
}

static void *srv_client_thread(void *arg) {
    SrvClientNode *node = (SrvClientNode *)arg;
    HttpS3Server *srv = node->srv;
    int fd = node->fd;

    SrvBuf buf = {0};

    for (;;) {
        size_t hdr_end = srv_find_hdr_end(&buf);
        while (hdr_end == SIZE_MAX) {
            int rrc = srv_recv_more(fd, srv, &buf);
            if (rrc <= 0) goto cleanup;
            if (buf.len > 128 * 1024) goto cleanup;
            hdr_end = srv_find_hdr_end(&buf);
        }

        /* Parse request line */
        const char *p = (const char *)buf.data;
        const char *end = p + hdr_end;
        const char *eol = p;
        while (eol < end && *eol != '\r' && *eol != '\n') eol++;

        const char *sp1 = p;
        while (sp1 < eol && *sp1 != ' ') sp1++;
        if (sp1 >= eol) goto cleanup;
        char method[16];
        size_t mlen = (size_t)(sp1 - p);
        if (mlen == 0 || mlen >= sizeof(method)) goto cleanup;
        memcpy(method, p, mlen);
        method[mlen] = '\0';

        const char *tstart = sp1 + 1;
        while (tstart < eol && *tstart == ' ') tstart++;
        const char *sp2 = tstart;
        while (sp2 < eol && *sp2 != ' ') sp2++;
        if (sp2 <= tstart) goto cleanup;
        char target[1024];
        size_t tlen = (size_t)(sp2 - tstart);
        if (tlen >= sizeof(target)) goto cleanup;
        memcpy(target, tstart, tlen);
        target[tlen] = '\0';
        /* Strip optional query string from target key */
        char *qpos = strchr(target, '?');
        if (qpos) *qpos = '\0';

        int is_http10 = (eol - sp2 >= 9 && ci_contains(sp2, (size_t)(eol - sp2), "HTTP/1.0"));

        /* Parse headers */
        uint64_t content_len = 0;
        int has_range = 0;
        uint64_t range_start = 0, range_end = 0;
        int has_if_match = 0;
        char if_match[128] = {0};
        int has_if_none_match = 0;
        char if_none_match[128] = {0};
        char auth_hdr[512] = {0};
        int conn_close = is_http10 ? 1 : 0;

        const char *cur = eol;
        while (cur < end) {
            while (cur < end && (*cur == '\r' || *cur == '\n')) cur++;
            if (cur >= end) break;
            const char *lend = cur;
            while (lend < end && *lend != '\r' && *lend != '\n') lend++;
            const char *colon = cur;
            while (colon < lend && *colon != ':') colon++;
            if (colon < lend) {
                size_t nlen = (size_t)(colon - cur);
                const char *val = colon + 1;
                while (val < lend && (*val == ' ' || *val == '\t')) val++;
                const char *vend = lend;
                while (vend > val && (vend[-1] == ' ' || vend[-1] == '\t')) vend--;
                size_t vlen = (size_t)(vend - val);

                if (nlen == 14 && ci_eq_n(cur, "Content-Length", 14)) {
                    uint64_t cl = 0;
                    for (size_t k = 0; k < vlen; k++) {
                        if (isdigit((unsigned char)val[k])) {
                            cl = cl * 10 + (uint64_t)(val[k] - '0');
                        }
                    }
                    content_len = cl;
                } else if (nlen == 5 && ci_eq_n(cur, "Range", 5)) {
                    char rbuf[128];
                    size_t rc = vlen < sizeof(rbuf) - 1 ? vlen : sizeof(rbuf) - 1;
                    memcpy(rbuf, val, rc);
                    rbuf[rc] = '\0';
                    unsigned long long rs = 0, re = 0;
                    if (sscanf(rbuf, "bytes=%llu-%llu", &rs, &re) == 2) {
                        has_range = 1;
                        range_start = (uint64_t)rs;
                        range_end = (uint64_t)re;
                    }
                } else if (nlen == 8 && ci_eq_n(cur, "If-Match", 8)) {
                    size_t c = vlen < sizeof(if_match) - 1 ? vlen : sizeof(if_match) - 1;
                    memcpy(if_match, val, c);
                    if_match[c] = '\0';
                    has_if_match = 1;
                } else if (nlen == 13 && ci_eq_n(cur, "If-None-Match", 13)) {
                    size_t c = vlen < sizeof(if_none_match) - 1 ? vlen : sizeof(if_none_match) - 1;
                    memcpy(if_none_match, val, c);
                    if_none_match[c] = '\0';
                    has_if_none_match = 1;
                } else if (nlen == 13 && ci_eq_n(cur, "Authorization", 13)) {
                    size_t c = vlen < sizeof(auth_hdr) - 1 ? vlen : sizeof(auth_hdr) - 1;
                    memcpy(auth_hdr, val, c);
                    auth_hdr[c] = '\0';
                } else if (nlen == 10 && ci_eq_n(cur, "Connection", 10)) {
                    if (ci_contains(val, vlen, "close")) conn_close = 1;
                    else if (ci_contains(val, vlen, "keep-alive")) conn_close = 0;
                }
            }
            cur = lend;
        }

        size_t body_start = hdr_end + 4;
        size_t total_req_bytes = body_start + (size_t)content_len;
        while (buf.len < total_req_bytes) {
            int rrc = srv_recv_more(fd, srv, &buf);
            if (rrc <= 0) goto cleanup;
        }

        const uint8_t *body = buf.data + body_start;
        const char *conn_hdr = conn_close ? "close" : "keep-alive";

        /* Verify AWS SigV4 Authorization header on EVERY request! */
        static const char WANT_AUTH_PREFIX[] = "AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/";
        int auth_ok = (strncmp(auth_hdr, WANT_AUTH_PREFIX, sizeof(WANT_AUTH_PREFIX) - 1) == 0);

        char resp_hdr[512];
        uint8_t *resp_body = NULL;
        size_t resp_body_len = 0;

        pthread_mutex_lock(&srv->mu);
        srv->total_reqs++;
        if (!auth_ok) {
            srv->bad_auth_reqs++;
            pthread_mutex_unlock(&srv->mu);
            int hn = snprintf(resp_hdr, sizeof(resp_hdr),
                              "HTTP/1.1 403 Forbidden\r\n"
                              "Content-Length: 0\r\n"
                              "Connection: %s\r\n\r\n", conn_hdr);
            if (srv_send_all(fd, srv, resp_hdr, (size_t)hn) != 0) goto cleanup;
        } else {
            srv->sigv4_reqs++;
            int is_put_cas = (strcmp(method, "PUT") == 0 && (has_if_match || has_if_none_match));
            int do_throttle = 0;
            int th_code = 503;
            int th_ra = -1;
            int th_close = 0;
            if (srv->inject_throttle_remaining > 0 &&
                (!srv->inject_throttle_put_cas_only || is_put_cas)) {
                srv->inject_throttle_remaining--;
                srv->throttled_responses++;
                do_throttle = 1;
                th_code = srv->inject_throttle_code ? srv->inject_throttle_code : 503;
                th_ra = srv->inject_throttle_retry_after;
                th_close = srv->inject_throttle_conn_close;
            }
            if (do_throttle) {
                pthread_mutex_unlock(&srv->mu);
                const char *reason = (th_code == 429) ? "Too Many Requests" : "Service Unavailable";
                const char *th_body = (th_code == 429)
                    ? "<Error><Code>TooManyRequests</Code></Error>"
                    : "<Error><Code>SlowDown</Code></Error>";
                size_t th_blen = strlen(th_body);
                const char *th_conn = (th_close || conn_close) ? "close" : "keep-alive";
                char ra_line[64];
                if (th_ra >= 0) {
                    snprintf(ra_line, sizeof(ra_line), "Retry-After: %d\r\n", th_ra);
                } else {
                    ra_line[0] = '\0';
                }
                int hn = snprintf(resp_hdr, sizeof(resp_hdr),
                                  "HTTP/1.1 %d %s\r\n"
                                  "%s"
                                  "Content-Length: %zu\r\n"
                                  "Connection: %s\r\n\r\n",
                                  th_code, reason, ra_line, th_blen, th_conn);
                int s1 = srv_send_all(fd, srv, resp_hdr, (size_t)hn);
                int s2 = (s1 == 0) ? srv_send_all(fd, srv, th_body, th_blen) : -1;
                if (s1 != 0 || s2 != 0) goto cleanup;
                if (th_close) conn_close = 1;
            } else if (strcmp(method, "GET") == 0) {
                if (has_range) srv->range_gets++;
                else srv->head_gets++;

                SrvObj *obj = srv_find_obj_locked(srv, target);
                if (!obj) {
                    pthread_mutex_unlock(&srv->mu);
                    int hn = snprintf(resp_hdr, sizeof(resp_hdr),
                                      "HTTP/1.1 404 Not Found\r\n"
                                      "Content-Length: 0\r\n"
                                      "Connection: %s\r\n\r\n", conn_hdr);
                    if (srv_send_all(fd, srv, resp_hdr, (size_t)hn) != 0) goto cleanup;
                } else if (has_range) {
                    if (obj->len == 0 || range_start >= obj->len) {
                        char et[64];
                        snprintf(et, sizeof(et), "%s", obj->etag);
                        pthread_mutex_unlock(&srv->mu);
                        int hn = snprintf(resp_hdr, sizeof(resp_hdr),
                                          "HTTP/1.1 200 OK\r\n"
                                          "ETag: %s\r\n"
                                          "Content-Length: 0\r\n"
                                          "Connection: %s\r\n\r\n", et, conn_hdr);
                        if (srv_send_all(fd, srv, resp_hdr, (size_t)hn) != 0) goto cleanup;
                    } else {
                        uint64_t r_end = range_end;
                        if (r_end >= obj->len) r_end = obj->len - 1;
                        uint64_t slice_len = (r_end >= range_start) ? (r_end - range_start + 1) : 0;
                        uint64_t total_len = obj->len;
                        char et[64];
                        snprintf(et, sizeof(et), "%s", obj->etag);
                        if (slice_len > 0) {
                            resp_body = (uint8_t *)malloc((size_t)slice_len);
                            if (resp_body) {
                                memcpy(resp_body, obj->data + range_start, (size_t)slice_len);
                                resp_body_len = (size_t)slice_len;
                            }
                        }
                        pthread_mutex_unlock(&srv->mu);
                        int hn = snprintf(resp_hdr, sizeof(resp_hdr),
                                          "HTTP/1.1 206 Partial Content\r\n"
                                          "ETag: %s\r\n"
                                          "Content-Range: bytes %" PRIu64 "-%" PRIu64 "/%" PRIu64 "\r\n"
                                          "Content-Length: %zu\r\n"
                                          "Connection: %s\r\n\r\n",
                                          et, range_start, r_end, total_len, resp_body_len, conn_hdr);
                        int s1 = srv_send_all(fd, srv, resp_hdr, (size_t)hn);
                        int s2 = (s1 == 0 && resp_body_len > 0)
                                 ? srv_send_all(fd, srv, resp_body, resp_body_len) : 0;
                        free(resp_body);
                        resp_body = NULL;
                        if (s1 != 0 || s2 != 0) goto cleanup;
                    }
                } else if (has_if_none_match && srv_etag_matches(obj->etag, if_none_match)) {
                    srv->not_modified_304++;
                    char et[64];
                    snprintf(et, sizeof(et), "%s", obj->etag);
                    pthread_mutex_unlock(&srv->mu);
                    int hn = snprintf(resp_hdr, sizeof(resp_hdr),
                                      "HTTP/1.1 304 Not Modified\r\n"
                                      "ETag: %s\r\n"
                                      "Content-Length: 0\r\n"
                                      "Connection: %s\r\n\r\n",
                                      et, conn_hdr);
                    if (srv_send_all(fd, srv, resp_hdr, (size_t)hn) != 0) goto cleanup;
                } else {
                    char et[64];
                    snprintf(et, sizeof(et), "%s", obj->etag);
                    if (obj->len > 0) {
                        resp_body = (uint8_t *)malloc((size_t)obj->len);
                        if (resp_body) {
                            memcpy(resp_body, obj->data, (size_t)obj->len);
                            resp_body_len = (size_t)obj->len;
                        }
                    }
                    pthread_mutex_unlock(&srv->mu);
                    int hn = snprintf(resp_hdr, sizeof(resp_hdr),
                                      "HTTP/1.1 200 OK\r\n"
                                      "ETag: %s\r\n"
                                      "Content-Length: %zu\r\n"
                                      "Connection: %s\r\n\r\n",
                                      et, resp_body_len, conn_hdr);
                    int s1 = srv_send_all(fd, srv, resp_hdr, (size_t)hn);
                    int s2 = (s1 == 0 && resp_body_len > 0)
                             ? srv_send_all(fd, srv, resp_body, resp_body_len) : 0;
                    free(resp_body);
                    resp_body = NULL;
                    if (s1 != 0 || s2 != 0) goto cleanup;
                }
            } else if (strcmp(method, "PUT") == 0) {
                SrvObj *obj = srv_find_obj_locked(srv, target);
                int precondition_failed = 0;
                if (has_if_none_match) {
                    srv->cas_puts++;
                    if (obj != NULL) precondition_failed = 1;
                } else if (has_if_match) {
                    srv->cas_puts++;
                    if (obj == NULL || !srv_etag_matches(obj->etag, if_match)) {
                        precondition_failed = 1;
                    }
                } else {
                    srv->puts++;
                }

                if (precondition_failed) {
                    srv->cas_conflicts++;
                    pthread_mutex_unlock(&srv->mu);
                    int hn = snprintf(resp_hdr, sizeof(resp_hdr),
                                      "HTTP/1.1 412 Precondition Failed\r\n"
                                      "Content-Length: 0\r\n"
                                      "Connection: %s\r\n\r\n", conn_hdr);
                    if (srv_send_all(fd, srv, resp_hdr, (size_t)hn) != 0) goto cleanup;
                } else {
                    uint8_t *copy = NULL;
                    if (content_len > 0) {
                        copy = (uint8_t *)malloc((size_t)content_len);
                        if (!copy) {
                            pthread_mutex_unlock(&srv->mu);
                            goto cleanup;
                        }
                        memcpy(copy, body, (size_t)content_len);
                    }
                    uint64_t seq = ++srv->etag_seq;
                    char new_etag[64];
                    snprintf(new_etag, sizeof(new_etag), "\"%016" PRIx64 "\"", seq);
                    if (obj) {
                        free(obj->data);
                        obj->data = copy;
                        obj->len = content_len;
                        snprintf(obj->etag, sizeof(obj->etag), "%s", new_etag);
                    } else {
                        SrvObj *nobj = (SrvObj *)calloc(1, sizeof(SrvObj));
                        if (!nobj) {
                            free(copy);
                            pthread_mutex_unlock(&srv->mu);
                            goto cleanup;
                        }
                        nobj->key = xstrdup_n(target, strlen(target));
                        nobj->data = copy;
                        nobj->len = content_len;
                        snprintf(nobj->etag, sizeof(nobj->etag), "%s", new_etag);
                        nobj->next = srv->objects;
                        srv->objects = nobj;
                    }
                    pthread_mutex_unlock(&srv->mu);
                    int hn = snprintf(resp_hdr, sizeof(resp_hdr),
                                      "HTTP/1.1 200 OK\r\n"
                                      "ETag: %s\r\n"
                                      "Content-Length: 0\r\n"
                                      "Connection: %s\r\n\r\n",
                                      new_etag, conn_hdr);
                    if (srv_send_all(fd, srv, resp_hdr, (size_t)hn) != 0) goto cleanup;
                }
            } else if (strcmp(method, "DELETE") == 0) {
                srv->deletes++;
                SrvObj **pp = &srv->objects;
                while (*pp) {
                    SrvObj *o = *pp;
                    if (strcmp(o->key, target) == 0) {
                        *pp = o->next;
                        free(o->key);
                        free(o->data);
                        free(o);
                        break;
                    }
                    pp = &o->next;
                }
                pthread_mutex_unlock(&srv->mu);
                int hn = snprintf(resp_hdr, sizeof(resp_hdr),
                                  "HTTP/1.1 204 No Content\r\n"
                                  "Connection: %s\r\n\r\n", conn_hdr);
                if (srv_send_all(fd, srv, resp_hdr, (size_t)hn) != 0) goto cleanup;
            } else {
                pthread_mutex_unlock(&srv->mu);
                int hn = snprintf(resp_hdr, sizeof(resp_hdr),
                                  "HTTP/1.1 405 Method Not Allowed\r\n"
                                  "Content-Length: 0\r\n"
                                  "Connection: close\r\n\r\n");
                (void)srv_send_all(fd, srv, resp_hdr, (size_t)hn);
                goto cleanup;
            }
        }

        /* Consume processed request from buffer */
        size_t rem = buf.len - total_req_bytes;
        if (rem > 0) {
            memmove(buf.data, buf.data + total_req_bytes, rem);
        }
        buf.len = rem;

        if (conn_close) break;
    }

cleanup:
    free(buf.data);
    shutdown(fd, SHUT_RDWR);
    close(fd);
    return NULL;
}

static void *srv_accept_thread(void *arg) {
    HttpS3Server *srv = (HttpS3Server *)arg;
    while (!atomic_load(&srv->stop)) {
        struct pollfd pfds[2];
        pfds[0].fd = srv->listen_fd;
        pfds[0].events = POLLIN;
        pfds[0].revents = 0;
        pfds[1].fd = srv->stop_pipe[0];
        pfds[1].events = POLLIN;
        pfds[1].revents = 0;

        int prc = poll(pfds, 2, 500);
        if (prc < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pfds[1].revents & POLLIN) break;
        if (prc == 0) continue;

        if (pfds[0].revents & POLLIN) {
            int cfd = accept(srv->listen_fd, NULL, NULL);
            if (cfd < 0) {
                if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
                if (atomic_load(&srv->stop)) break;
                continue;
            }
            int one = 1;
            (void)setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
#if defined(SO_NOSIGPIPE)
            (void)setsockopt(cfd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
            SrvClientNode *node = (SrvClientNode *)calloc(1, sizeof(SrvClientNode));
            if (!node) {
                close(cfd);
                continue;
            }
            node->fd = cfd;
            node->srv = srv;
            if (pthread_create(&node->thread, NULL, srv_client_thread, node) != 0) {
                close(cfd);
                free(node);
                continue;
            }
            pthread_mutex_lock(&srv->mu);
            node->next = srv->clients;
            srv->clients = node;
            pthread_mutex_unlock(&srv->mu);
        }
    }
    return NULL;
}

static int s3_server_start(HttpS3Server *srv) {
    memset(srv, 0, sizeof(*srv));
    srv->listen_fd = -1;
    srv->stop_pipe[0] = -1;
    srv->stop_pipe[1] = -1;
    atomic_init(&srv->stop, 0);
    if (pthread_mutex_init(&srv->mu, NULL) != 0) return -1;

    if (pipe(srv->stop_pipe) != 0) {
        pthread_mutex_destroy(&srv->mu);
        return -1;
    }

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        close(srv->stop_pipe[0]);
        close(srv->stop_pipe[1]);
        pthread_mutex_destroy(&srv->mu);
        return -1;
    }
    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(0); /* ephemeral port */

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        listen(fd, 128) != 0) {
        close(fd);
        close(srv->stop_pipe[0]);
        close(srv->stop_pipe[1]);
        pthread_mutex_destroy(&srv->mu);
        return -1;
    }

    socklen_t alen = sizeof(addr);
    if (getsockname(fd, (struct sockaddr *)&addr, &alen) != 0) {
        close(fd);
        close(srv->stop_pipe[0]);
        close(srv->stop_pipe[1]);
        pthread_mutex_destroy(&srv->mu);
        return -1;
    }

    srv->listen_fd = fd;
    srv->port = (int)ntohs(addr.sin_port);

    if (pthread_create(&srv->accept_thread, NULL, srv_accept_thread, srv) != 0) {
        close(fd);
        close(srv->stop_pipe[0]);
        close(srv->stop_pipe[1]);
        pthread_mutex_destroy(&srv->mu);
        return -1;
    }
    srv->started = 1;
    return 0;
}

static void s3_server_stop(HttpS3Server *srv) {
    if (!srv->started) return;
    atomic_store(&srv->stop, 1);
    uint8_t b = 1;
    (void)write(srv->stop_pipe[1], &b, 1);
    if (srv->listen_fd >= 0) {
        shutdown(srv->listen_fd, SHUT_RDWR);
    }
    pthread_join(srv->accept_thread, NULL);
    if (srv->listen_fd >= 0) {
        close(srv->listen_fd);
        srv->listen_fd = -1;
    }

    SrvClientNode *c = srv->clients;
    srv->clients = NULL;
    while (c) {
        SrvClientNode *nxt = c->next;
        pthread_join(c->thread, NULL);
        free(c);
        c = nxt;
    }

    if (srv->stop_pipe[0] >= 0) { close(srv->stop_pipe[0]); srv->stop_pipe[0] = -1; }
    if (srv->stop_pipe[1] >= 0) { close(srv->stop_pipe[1]); srv->stop_pipe[1] = -1; }

    SrvObj *o = srv->objects;
    srv->objects = NULL;
    while (o) {
        SrvObj *nxt = o->next;
        free(o->key);
        free(o->data);
        free(o);
        o = nxt;
    }
    pthread_mutex_destroy(&srv->mu);
    srv->started = 0;
}

static void make_doc_body(int id, char *buf, size_t cap) {
    /* ~520 bytes per row so 100 rows span ~15-18 distinct 4 KiB leaf pages */
    int n = snprintf(buf, cap, "doc-%03d-", id);
    if (n < 0 || (size_t)n >= cap) return;
    size_t pos = (size_t)n;
    const char *pat = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ__";
    size_t plen = strlen(pat);
    while (pos + plen + 1 < cap && pos < 520) {
        memcpy(buf + pos, pat, plen);
        pos += plen;
    }
    buf[pos] = '\0';
}

static int test_8_real_http_s3_server(void) {
    int ok = 0;
    HttpS3Server srv;
    memset(&srv, 0, sizeof(srv));
    sqlite3 *db = NULL;
    sqlite3 *db2 = NULL;
    sqlite3_stmt *ins = NULL;
    db_engine *eng = NULL;
    db_worker *w = NULL;
    enum { N_CONC = 16 };
    db_conn *conns[N_CONC];
    db_stmt *stmts[N_CONC];
    int keys[N_CONC];
    int got_row[N_CONC];
    int finished[N_CONC];
    memset(conns, 0, sizeof(conns));
    memset(stmts, 0, sizeof(stmts));
    memset(got_row, 0, sizeof(got_row));
    memset(finished, 0, sizeof(finished));

    char cache_dir[256];
    snprintf(cache_dir, sizeof(cache_dir), "/tmp/sqlite_s3_httpcache_%ld", (long)getpid());
    rm_rf(cache_dir);

    REQUIRE(s3_server_start(&srv) == 0, "failed to start loopback HTTP/1.1 S3 server");

    char uri[1024];
    snprintf(uri, sizeof(uri),
             "s3://testbucket/db1?endpoint=http://127.0.0.1:%d"
             "&access_key=AKIAEXAMPLE&secret_key=SECRETKEY123"
             "&region=us-east-1&cache_dir=%s",
             srv.port, cache_dir);

    /* Open via standard sqlite3_open_v2("s3://...") */
    int rc_open = sqlite3_open_v2(uri, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL);
    if (rc_open != SQLITE_OK) {
        pthread_mutex_lock(&srv.mu);
        uint64_t tr = srv.total_reqs, sr = srv.sigv4_reqs, br = srv.bad_auth_reqs;
        pthread_mutex_unlock(&srv.mu);
        FAIL("sqlite3_open_v2(s3://) failed (rc=%d, msg=%s, srv port=%d total=%" PRIu64
             " sigv4=%" PRIu64 " bad_auth=%" PRIu64 ")",
             rc_open, db ? sqlite3_errmsg(db) : "NULL", srv.port, tr, sr, br);
    }

    REQUIRE(sq_exec_ok(db,
        "CREATE TABLE docs(id INTEGER PRIMARY KEY, tag TEXT NOT NULL, body TEXT NOT NULL);"
        "CREATE INDEX idx_docs_tag ON docs(tag);"),
        "create table + index over S3 HTTP failed");

    /* Insert 100 rows across 2 commits + 1 update commit so VACUUM has superseded segments to DELETE */
    REQUIRE(sqlite3_prepare_v2(db, "INSERT INTO docs(id, tag, body) VALUES(?1, ?2, ?3)",
                               -1, &ins, NULL) == SQLITE_OK, "prepare docs insert failed");

    for (int batch = 0; batch < 2; batch++) {
        REQUIRE(sq_exec_ok(db, "BEGIN"), "BEGIN batch failed");
        int start = batch * 50 + 1;
        int end = start + 49;
        for (int i = start; i <= end; i++) {
            char tag[32], body[600];
            snprintf(tag, sizeof(tag), "tag_%d", i % 5);
            make_doc_body(i, body, sizeof(body));
            REQUIRE(sqlite3_bind_int64(ins, 1, i) == SQLITE_OK &&
                    sqlite3_bind_text(ins, 2, tag, -1, SQLITE_TRANSIENT) == SQLITE_OK &&
                    sqlite3_bind_text(ins, 3, body, -1, SQLITE_TRANSIENT) == SQLITE_OK &&
                    sqlite3_step(ins) == SQLITE_DONE &&
                    sqlite3_reset(ins) == SQLITE_OK,
                    "insert doc %d failed", i);
        }
        REQUIRE(sq_exec_ok(db, "COMMIT"), "COMMIT batch failed");
    }
    sqlite3_finalize(ins);
    ins = NULL;

    REQUIRE(sq_exec_ok(db, "UPDATE docs SET tag = 'tag_hot' WHERE id % 10 = 0"),
            "update docs failed");

    int64_t cnt = 0, hot_cnt = 0;
    REQUIRE(sq_query_i64(db, "SELECT COUNT(*) FROM docs", &cnt) && cnt == 100,
            "warm docs count mismatch: %" PRId64, cnt);
    REQUIRE(sq_query_i64(db, "SELECT COUNT(*) FROM docs WHERE tag = 'tag_hot'", &hot_cnt) && hot_cnt == 10,
            "warm hot index count mismatch: %" PRId64, hot_cnt);

    /* Run VACUUM to compact trees and issue real HTTP DELETEs for superseded segments */
    REQUIRE(sq_exec_ok(db, "VACUUM"), "VACUUM over S3 HTTP failed");

    REQUIRE(sqlite3_close(db) == SQLITE_OK, "sqlite3_close(db) failed");
    db = NULL;

    /* Reopen via sqlite3_open_v2 and verify all 100 rows + integrity_check */
    REQUIRE(sqlite3_open_v2(uri, &db2, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL) == SQLITE_OK,
            "reopen sqlite3_open_v2(s3://) failed");
    REQUIRE(sq_query_i64(db2, "SELECT COUNT(*) FROM docs", &cnt) && cnt == 100,
            "reopen docs count mismatch: %" PRId64, cnt);
    REQUIRE(sq_query_i64(db2, "SELECT COUNT(*) FROM docs WHERE tag = 'tag_hot'", &hot_cnt) && hot_cnt == 10,
            "reopen hot index count mismatch: %" PRId64, hot_cnt);

    sqlite3_stmt *scan = NULL;
    REQUIRE(sqlite3_prepare_v2(db2, "SELECT id, tag, body FROM docs ORDER BY id", -1, &scan, NULL) == SQLITE_OK,
            "prepare reopen scan failed");
    int seen = 0;
    while (1) {
        int rc = sqlite3_step(scan);
        if (rc == SQLITE_DONE) break;
        REQUIRE(rc == SQLITE_ROW, "reopen scan rc=%d", rc);
        seen++;
        int64_t id = sqlite3_column_int64(scan, 0);
        const char *tag = (const char *)sqlite3_column_text(scan, 1);
        const char *body = (const char *)sqlite3_column_text(scan, 2);
        char want_tag[32], want_body[600];
        if (seen % 10 == 0) snprintf(want_tag, sizeof(want_tag), "tag_hot");
        else snprintf(want_tag, sizeof(want_tag), "tag_%d", seen % 5);
        make_doc_body(seen, want_body, sizeof(want_body));
        REQUIRE(id == seen &&
                tag != NULL && strcmp(tag, want_tag) == 0 &&
                body != NULL && strcmp(body, want_body) == 0,
                "reopen doc %d mismatch", seen);
    }
    sqlite3_finalize(scan);
    REQUIRE(seen == 100, "reopen scan saw %d rows", seen);

    char ic[64] = {0};
    REQUIRE(sq_query_text(db2, "PRAGMA integrity_check", ic, sizeof(ic)) && strcmp(ic, "ok") == 0,
            "reopen integrity_check failed: %s", ic);
    REQUIRE(sqlite3_close(db2) == SQLITE_OK, "sqlite3_close(db2) failed");
    db2 = NULL;

    /* Open private-cache cold db_engine (no disk cache, chunk_pages=1) and run
     * 16 concurrent multiplexed cold queries over real TCP HTTP/1.1! */
    char uri_cold[1024];
    snprintf(uri_cold, sizeof(uri_cold),
             "s3://testbucket/db1?endpoint=http://127.0.0.1:%d"
             "&access_key=AKIAEXAMPLE&secret_key=SECRETKEY123"
             "&region=us-east-1&chunk_pages=1",
             srv.port);

    REQUIRE(db_engine_open(uri_cold, SQLITE_OPEN_READWRITE | SQLITE_OPEN_PRIVATECACHE, &eng) == DB_OK,
            "db_engine_open(s3://, PRIVATECACHE) failed");
    w = db_worker_create_async(0, 0);
    REQUIRE(w != NULL, "db_worker_create_async failed");

    for (int i = 0; i < N_CONC; i++) {
        keys[i] = 3 + i * 6; /* 3, 9, 15, ..., 93 across distinct cold leaf pages */
        REQUIRE(db_conn_open(eng, w, &conns[i]) == DB_OK, "http mux conn_open %d", i);
        REQUIRE(db_prepare(conns[i], "SELECT body FROM docs WHERE id = ?1", -1, &stmts[i], NULL) == DB_OK,
                "http mux prepare %d", i);
        REQUIRE(db_bind_int64(stmts[i], 1, keys[i]) == DB_OK, "http mux bind %d", i);
    }

    int done_count = 0;
    for (int i = 0; i < N_CONC; i++) {
        int rc = db_step(stmts[i]);
        if (rc == DB_WAIT_IO || rc == DB_YIELD) continue;
        if (rc == DB_ROW) {
            char want_body[600];
            make_doc_body(keys[i], want_body, sizeof(want_body));
            const char *got = db_column_text(stmts[i], 0);
            REQUIRE(got != NULL && strcmp(got, want_body) == 0, "http mux kickoff mismatch %d", i);
            got_row[i] = 1;
            int rc2 = db_step(stmts[i]);
            if (rc2 == DB_DONE) { finished[i] = 1; done_count++; }
            else REQUIRE(rc2 == DB_WAIT_IO || rc2 == DB_YIELD, "http mux kickoff rc2=%d", rc2);
        } else {
            FAIL("http mux kickoff unexpected rc=%d at %d", rc, i);
        }
    }

    double deadline = now_ms() + 15000.0;
    while (done_count < N_CONC) {
        REQUIRE(now_ms() < deadline, "http mux loop timed out (%d/%d)", done_count, N_CONC);
        (void)db_worker_poll(w, 50);
        db_stmt *ready = NULL;
        while ((ready = db_worker_next_ready(w)) != NULL) {
            int idx = -1;
            for (int i = 0; i < N_CONC; i++) {
                if (stmts[i] == ready) { idx = i; break; }
            }
            REQUIRE(idx >= 0, "http mux unknown ready stmt");
            for (;;) {
                int rc = db_step(ready);
                if (rc == DB_WAIT_IO || rc == DB_YIELD) break;
                if (rc == DB_ROW) {
                    char want_body[600];
                    make_doc_body(keys[idx], want_body, sizeof(want_body));
                    const char *got = db_column_text(ready, 0);
                    REQUIRE(got != NULL && strcmp(got, want_body) == 0,
                            "http mux body mismatch idx=%d key=%d", idx, keys[idx]);
                    got_row[idx] = 1;
                    continue;
                }
                if (rc == DB_DONE) {
                    if (!finished[idx]) { finished[idx] = 1; done_count++; }
                    break;
                }
                FAIL("http mux unexpected rc=%d idx=%d", rc, idx);
            }
        }
    }

    for (int i = 0; i < N_CONC; i++) {
        REQUIRE(got_row[i] == 1 && finished[i] == 1, "http mux query %d incomplete", i);
    }

    db_obj_stats obj_stats;
    REQUIRE(db_engine_obj_stats(eng, &obj_stats) == DB_OK, "http eng obj_stats failed");

    /* Close all client handles before checking server telemetry & stopping server */
    for (int i = 0; i < N_CONC; i++) { db_finalize(stmts[i]); stmts[i] = NULL; }
    for (int i = 0; i < N_CONC; i++) { db_conn_close(conns[i]); conns[i] = NULL; }
    db_worker_destroy(w);
    w = NULL;
    db_engine_close(eng);
    eng = NULL;

    pthread_mutex_lock(&srv.mu);
    uint64_t sigv4_reqs = srv.sigv4_reqs;
    uint64_t bad_auth_reqs = srv.bad_auth_reqs;
    uint64_t range_gets = srv.range_gets;
    uint64_t cas_puts = srv.cas_puts;
    uint64_t deletes = srv.deletes;
    uint64_t total_reqs = srv.total_reqs;
    pthread_mutex_unlock(&srv.mu);

    printf("    [INFO] Test 8: port=%d | total_reqs=%" PRIu64 " | sigv4_reqs=%" PRIu64
           " | bad_auth=%" PRIu64 " | range_gets=%" PRIu64 " | cas_puts=%" PRIu64
           " | deletes=%" PRIu64 " | cold_peak_in_flight=%" PRIu64 "\n",
           srv.port, total_reqs, sigv4_reqs, bad_auth_reqs, range_gets,
           cas_puts, deletes, obj_stats.peak_in_flight);

    REQUIRE(sigv4_reqs > 0, "expected server.sigv4_reqs > 0");
    REQUIRE(bad_auth_reqs == 0, "expected server.bad_auth_reqs == 0, got %" PRIu64, bad_auth_reqs);
    REQUIRE(range_gets > 0, "expected server.range_gets > 0");
    REQUIRE(cas_puts > 0, "expected server.cas_puts > 0");
    REQUIRE(deletes > 0, "expected server.deletes > 0");

    s3_server_stop(&srv);
    rm_rf(cache_dir);
    ok = 1;

fail:
    if (ins) sqlite3_finalize(ins);
    if (db) sqlite3_close(db);
    if (db2) sqlite3_close(db2);
    for (int i = 0; i < N_CONC; i++) {
        if (stmts[i]) db_finalize(stmts[i]);
    }
    for (int i = 0; i < N_CONC; i++) {
        if (conns[i]) db_conn_close(conns[i]);
    }
    if (w) db_worker_destroy(w);
    if (eng) db_engine_close(eng);
    s3_server_stop(&srv);
    rm_rf(cache_dir);
    return ok;
}

/* =========================================================================
 * Test 9: Tier 1 — Inline `meta/head` Delta 1-PUT Commits & Auto-Fold
 * ========================================================================= */

static int test_9_inline_delta_and_autofold(void) {
    int ok = 0;
    const db_object_store_ops *ops = NULL;
    void *mem = NULL;
    db_engine *eng = NULL;
    db_engine *eng_re1 = NULL;
    db_engine *eng_re2 = NULL;
    db_conn *c = NULL;
    db_conn *c_re1 = NULL;
    db_conn *c_re2 = NULL;

    mem = db_object_store_mem_create(0, &ops);
    REQUIRE(mem != NULL && ops != NULL, "mem store create failed");
    REQUIRE(db_engine_open_object("t1delta", ops, mem, 0, NULL, 0, 16, 0, &eng) == DB_OK,
            "open eng failed");
    REQUIRE(db_conn_open(eng, NULL, &c) == DB_OK, "conn_open failed");

    REQUIRE(conn_exec_ok(c, "CREATE TABLE items(id INTEGER PRIMARY KEY, name TEXT, score INT)"),
            "create table failed");
    REQUIRE(conn_exec_ok(c, "CREATE INDEX idx_score ON items(score)"),
            "create index failed");

    db_obj_mem_stats ms0, ms1, ms2;
    db_obj_stats os0, os1, os2;
    db_object_store_mem_get_stats(mem, &ms0);
    REQUIRE(db_engine_obj_stats(eng, &os0) == DB_OK, "obj_stats 0 failed");

    /* 15 small single-row INSERTs + 2 UPDATEs + 1 DELETE = 18 small commits (table + secondary index!).
     * Each entry is ~40-60 bytes, so all 18 fit comfortably under COW_DELTA_CAP (1960 B) ->
     * ZERO segment PUTs, exactly 18 conditional PUT meta/head! */
    for (int i = 1; i <= 15; i++) {
        char sql[128];
        snprintf(sql, sizeof(sql), "INSERT INTO items VALUES(%d, 'it%d', %d)", i, i, i * 10);
        REQUIRE(conn_exec_ok(c, sql), "insert %d failed", i);
    }
    REQUIRE(conn_exec_ok(c, "UPDATE items SET score = 999 WHERE id = 5"), "update 5 failed");
    REQUIRE(conn_exec_ok(c, "UPDATE items SET name = 'renamed' WHERE id = 10"), "update 10 failed");
    REQUIRE(conn_exec_ok(c, "DELETE FROM items WHERE id = 3"), "delete 3 failed");

    db_object_store_mem_get_stats(mem, &ms1);
    REQUIRE(db_engine_obj_stats(eng, &os1) == DB_OK, "obj_stats 1 failed");
    uint64_t seg_puts_small = os1.puts - os0.puts;
    uint64_t cas_puts_small = os1.cas_puts - os0.cas_puts;

    REQUIRE(seg_puts_small == 0,
            "expected ZERO segment PUTs for 18 small commits, got %" PRIu64, seg_puts_small);
    REQUIRE(cas_puts_small == 18 && ms1.cas_puts - ms0.cas_puts == 18,
            "expected 18 CAS PUTs for 18 small commits, got %" PRIu64 "/%" PRIu64,
            cas_puts_small, ms1.cas_puts - ms0.cas_puts);

    /* Cold reopen replays inline meta/head delta (both primary table AND secondary index!) */
    REQUIRE(db_engine_open_object("t1delta", ops, mem, 0, NULL, 0, 16, 0, &eng_re1) == DB_OK,
            "reopen eng_re1 failed");
    REQUIRE(db_conn_open(eng_re1, NULL, &c_re1) == DB_OK, "conn_open c_re1 failed");

    int64_t cnt = 0, hi_cnt = 0;
    char nm[64] = {0}, ic[64] = {0};
    REQUIRE(conn_query_i64(c_re1, "SELECT COUNT(*) FROM items", &cnt) && cnt == 14,
            "re1 expected count=14, got %" PRId64, cnt);
    REQUIRE(conn_query_i64(c_re1, "SELECT COUNT(*) FROM items WHERE score >= 100", &hi_cnt) && hi_cnt == 7,
            "re1 expected idx score>=100 count=7, got %" PRId64, hi_cnt);
    REQUIRE(conn_query_text(c_re1, "SELECT name FROM items WHERE id = 10", nm, sizeof(nm)) &&
            strcmp(nm, "renamed") == 0, "re1 expected id=10 renamed, got %s", nm);
    REQUIRE(conn_query_text(c_re1, "PRAGMA integrity_check", ic, sizeof(ic)) &&
            strcmp(ic, "ok") == 0, "re1 integrity_check failed: %s", ic);

    db_conn_close(c_re1); c_re1 = NULL;
    db_engine_close(eng_re1); eng_re1 = NULL;

    /* Insert 80 more rows (~80 bytes each -> > 6 KiB) to trigger multiple automatic delta folds! */
    for (int i = 16; i <= 95; i++) {
        char sql[256];
        snprintf(sql, sizeof(sql),
                 "INSERT INTO items VALUES(%d, 'autofold_payload_%03d_0123456789abcdef0123456789', %d)",
                 i, i, i * 10);
        REQUIRE(conn_exec_ok(c, sql), "autofold insert %d failed", i);
    }

    db_object_store_mem_get_stats(mem, &ms2);
    REQUIRE(db_engine_obj_stats(eng, &os2) == DB_OK, "obj_stats 2 failed");
    uint64_t seg_puts_fold = os2.puts - os0.puts;
    printf("    [INFO] Test 9: 18 small commits -> seg_puts=%" PRIu64 " cas_puts=%" PRIu64
           " | +80 larger commits -> total_seg_puts=%" PRIu64 " (all If-None-Match: *)\n",
           seg_puts_small, cas_puts_small, seg_puts_fold);
    REQUIRE(seg_puts_fold >= 2, "expected auto-fold to emit >= 2 segments, got %" PRIu64, seg_puts_fold);
    REQUIRE(ms2.cas_puts - ms0.cas_puts == (os2.puts - os0.puts) + (os2.cas_puts - os0.cas_puts),
            "expected segment PUTs to use create-only If-None-Match CAS");

    /* Cold reopen verifies all 94 surviving rows + secondary index + integrity_check */
    REQUIRE(db_engine_open_object("t1delta", ops, mem, 0, NULL, 0, 16, 0, &eng_re2) == DB_OK,
            "reopen eng_re2 failed");
    REQUIRE(db_conn_open(eng_re2, NULL, &c_re2) == DB_OK, "conn_open c_re2 failed");
    REQUIRE(conn_query_i64(c_re2, "SELECT COUNT(*) FROM items", &cnt) && cnt == 94,
            "re2 expected count=94, got %" PRId64, cnt);
    REQUIRE(conn_query_i64(c_re2, "SELECT COUNT(*) FROM items WHERE score >= 500", &hi_cnt) && hi_cnt == 47,
            "re2 expected idx score>=500 count=47, got %" PRId64, hi_cnt);
    REQUIRE(conn_query_text(c_re2, "PRAGMA integrity_check", ic, sizeof(ic)) &&
            strcmp(ic, "ok") == 0, "re2 integrity_check failed: %s", ic);

    ok = 1;
fail:
    if (c) db_conn_close(c);
    if (c_re1) db_conn_close(c_re1);
    if (c_re2) db_conn_close(c_re2);
    if (eng) db_engine_close(eng);
    if (eng_re1) db_engine_close(eng_re1);
    if (eng_re2) db_engine_close(eng_re2);
    if (mem) db_object_store_mem_destroy(mem);
    return ok;
}

/* =========================================================================
 * Test 10: Tier 2 — Multi-Thread & Multi-Fiber Group Commit (+ linger_ms + 412 Batch SSI)
 * ========================================================================= */

typedef struct GcThreadArg {
    db_engine  *eng;
    int         tid;
    int         n_commits;
    atomic_int *ready_cnt;
    atomic_int *go_flag;
    int         ok;
} GcThreadArg;

static void *gc_writer_thread(void *arg) {
    GcThreadArg *a = (GcThreadArg *)arg;
    db_conn *c = NULL;
    if (db_conn_open(a->eng, NULL, &c) != DB_OK) return NULL;
    atomic_fetch_add(a->ready_cnt, 1);
    while (!atomic_load(a->go_flag)) {
        struct timespec ts = { 0, 200000 };
        nanosleep(&ts, NULL);
    }
    for (int k = 0; k < a->n_commits; k++) {
        int id = a->tid * 100 + k + 1;
        char sql[128];
        snprintf(sql, sizeof(sql), "INSERT INTO gc_t VALUES(%d, 't%d_k%d')", id, a->tid, k);
        if (!conn_exec_ok(c, sql)) {
            db_conn_close(c);
            return NULL;
        }
    }
    db_conn_close(c);
    a->ok = 1;
    return NULL;
}

typedef struct Batch412Arg {
    db_conn    *conn;
    atomic_int *ready_cnt;
    atomic_int *go_flag;
    int         rc;
} Batch412Arg;

static void *batch_412_commit_thread(void *arg) {
    Batch412Arg *a = (Batch412Arg *)arg;
    atomic_fetch_add(a->ready_cnt, 1);
    while (!atomic_load(a->go_flag)) {
        struct timespec ts = { 0, 100000 };
        nanosleep(&ts, NULL);
    }
    a->rc = db_commit(a->conn);
    return NULL;
}

static int test_10_group_commit_threads_fibers_412(void) {
    int ok = 0;
    const db_object_store_ops *ops = NULL;
    void *mem = NULL;
    db_engine *eng = NULL;
    db_engine *eng_re = NULL;
    db_engine *engA = NULL;
    db_engine *engB = NULL;
    db_engine *eng412_re = NULL;
    db_conn *c = NULL;
    db_conn *c_re = NULL;
    db_worker *w = NULL;
    enum { N_THREADS = 8, PER_THREAD = 8, N_FIBERS = 16 };
    db_conn *fconns[N_FIBERS];
    db_stmt *fstmts[N_FIBERS];
    int fdone[N_FIBERS];
    memset(fconns, 0, sizeof(fconns));
    memset(fstmts, 0, sizeof(fstmts));
    memset(fdone, 0, sizeof(fdone));

    db_conn *cA = NULL;
    db_conn *bconns[3] = { NULL, NULL, NULL };
    db_conn *c412_re = NULL;

    /* 10a: 8 OS threads x 8 commits = 64 durable commits under 15 ms S3 latency */
    mem = db_object_store_mem_create(15000, &ops);
    REQUIRE(mem != NULL && ops != NULL, "10a: mem store create failed");
    REQUIRE(db_engine_open_object("t2gc", ops, mem, 0, NULL, 0, 16, 0, &eng) == DB_OK,
            "10a: open eng failed");
    REQUIRE(db_conn_open(eng, NULL, &c) == DB_OK, "10a: conn_open failed");
    REQUIRE(conn_exec_ok(c, "CREATE TABLE gc_t(id INTEGER PRIMARY KEY, val TEXT)"),
            "10a: create table failed");
    REQUIRE(db_engine_set_commit_policy(eng, /*linger_ms=*/3, 0, 0) == DB_OK,
            "10a: set linger_ms=3 failed");

    db_obj_mem_stats ms0, ms1;
    db_object_store_mem_get_stats(mem, &ms0);

    pthread_t ths[N_THREADS];
    GcThreadArg targs[N_THREADS];
    atomic_int ready_cnt = 0;
    atomic_int go_flag = 0;
    for (int t = 0; t < N_THREADS; t++) {
        targs[t].eng = eng;
        targs[t].tid = t;
        targs[t].n_commits = PER_THREAD;
        targs[t].ready_cnt = &ready_cnt;
        targs[t].go_flag = &go_flag;
        targs[t].ok = 0;
        REQUIRE(pthread_create(&ths[t], NULL, gc_writer_thread, &targs[t]) == 0,
                "10a: pthread_create %d failed", t);
    }
    while (atomic_load(&ready_cnt) < N_THREADS) {
        struct timespec ts = { 0, 500000 };
        nanosleep(&ts, NULL);
    }
    double t0 = now_ms();
    atomic_store(&go_flag, 1);
    for (int t = 0; t < N_THREADS; t++) {
        pthread_join(ths[t], NULL);
        REQUIRE(targs[t].ok == 1, "10a: thread %d failed", t);
    }
    double mt_ms = now_ms() - t0;

    db_object_store_mem_get_stats(mem, &ms1);
    db_stats dst;
    REQUIRE(db_engine_stats(eng, &dst) == DB_OK, "10a: db_engine_stats failed");
    uint64_t mt_cas = ms1.cas_puts - ms0.cas_puts;
    printf("    [INFO] Test 10a (8 threads x 8 commits @ 15ms S3): wall=%.1f ms | "
           "cas_puts=%" PRIu64 " (vs 64 unbatched) | group_commits=%" PRIu64 "\n",
           mt_ms, mt_cas, dst.group_commits);
    REQUIRE(dst.group_commits > 0, "10a: expected group_commits > 0");
    REQUIRE(mt_cas <= 32, "10a: expected heavy amortization (cas_puts <= 32), got %" PRIu64, mt_cas);

    /* 10b: 16 concurrent autocommit INSERT fibers on ONE db_worker_create_async OS thread */
    REQUIRE(db_engine_set_commit_policy(eng, /*linger_ms=*/8, 0, 0) == DB_OK,
            "10b: set linger_ms=8 failed");
    w = db_worker_create_async(0, 0);
    REQUIRE(w != NULL, "10b: db_worker_create_async failed");

    for (int i = 0; i < N_FIBERS; i++) {
        REQUIRE(db_conn_open(eng, w, &fconns[i]) == DB_OK, "10b: conn_open %d", i);
        char sql[128];
        snprintf(sql, sizeof(sql), "INSERT INTO gc_t VALUES(%d, 'fib_%d')", 5000 + i, i);
        REQUIRE(db_prepare(fconns[i], sql, -1, &fstmts[i], NULL) == DB_OK, "10b: prepare %d", i);
    }

    db_obj_mem_stats fms0, fms1;
    db_object_store_mem_get_stats(mem, &fms0);
    double fm0 = now_ms();

    int done_cnt = 0;
    for (int i = 0; i < N_FIBERS; i++) {
        int rc = db_step(fstmts[i]);
        if (rc == DB_WAIT_IO || rc == DB_YIELD) continue;
        if (rc == DB_DONE) { fdone[i] = 1; done_cnt++; continue; }
        FAIL("10b: unexpected kickoff rc=%d at fiber %d", rc, i);
    }
    double deadline = now_ms() + 15000.0;
    while (done_cnt < N_FIBERS) {
        REQUIRE(now_ms() < deadline, "10b: fiber group commit timed out (%d/%d)", done_cnt, N_FIBERS);
        (void)db_worker_poll(w, 50);
        db_stmt *ready = NULL;
        while ((ready = db_worker_next_ready(w)) != NULL) {
            int idx = -1;
            for (int i = 0; i < N_FIBERS; i++) {
                if (fstmts[i] == ready) { idx = i; break; }
            }
            REQUIRE(idx >= 0, "10b: unknown ready stmt");
            for (;;) {
                int rc = db_step(ready);
                if (rc == DB_WAIT_IO || rc == DB_YIELD) break;
                if (rc == DB_DONE) {
                    if (!fdone[idx]) { fdone[idx] = 1; done_cnt++; }
                    break;
                }
                FAIL("10b: unexpected rc=%d at fiber %d", rc, idx);
            }
        }
    }
    double fib_ms = now_ms() - fm0;
    db_object_store_mem_get_stats(mem, &fms1);
    uint64_t fib_cas = fms1.cas_puts - fms0.cas_puts;
    uint64_t fib_io_waits = db_worker_io_wait_count(w);
    printf("    [INFO] Test 10b (16 fibers on 1 OS thread @ 15ms S3 + linger=8ms): wall=%.1f ms | "
           "cas_puts=%" PRIu64 " | io_waits=%" PRIu64 "\n",
           fib_ms, fib_cas, fib_io_waits);
    REQUIRE(fib_cas <= 4, "10b: expected 16 fiber commits in <= 4 batches, got %" PRIu64, fib_cas);
    REQUIRE(fib_io_waits >= 15, "10b: expected >= 15 cooperative DB_WAIT_IO parks, got %" PRIu64, fib_io_waits);

    for (int i = 0; i < N_FIBERS; i++) { db_finalize(fstmts[i]); fstmts[i] = NULL; }
    for (int i = 0; i < N_FIBERS; i++) { db_conn_close(fconns[i]); fconns[i] = NULL; }
    db_worker_destroy(w); w = NULL;
    db_conn_close(c); c = NULL;
    db_engine_close(eng); eng = NULL;

    /* Cold reopen verifies all 64 + 16 = 80 rows intact */
    REQUIRE(db_engine_open_object("t2gc", ops, mem, 0, NULL, 0, 16, 0, &eng_re) == DB_OK,
            "10ab: reopen failed");
    REQUIRE(db_conn_open(eng_re, NULL, &c_re) == DB_OK, "10ab: conn_open failed");
    int64_t total_rows = 0;
    char ic[64] = {0};
    REQUIRE(conn_query_i64(c_re, "SELECT COUNT(*) FROM gc_t", &total_rows) &&
            total_rows == N_THREADS * PER_THREAD + N_FIBERS,
            "10ab: expected 80 rows, got %" PRId64, total_rows);
    REQUIRE(conn_query_text(c_re, "PRAGMA integrity_check", ic, sizeof(ic)) &&
            strcmp(ic, "ok") == 0, "10ab: integrity_check failed: %s", ic);
    db_conn_close(c_re); c_re = NULL;
    db_engine_close(eng_re); eng_re = NULL;

    /* 10c: Multi-node HTTP 412 Batch CAS conflict + selective per-tx SSI retry */
    db_object_store_mem_set_latency(mem, 5000);
    REQUIRE(db_engine_open_object("t2cas412", ops, mem, 0, NULL, 0, 16, 0, &engA) == DB_OK,
            "10c: open engA failed");
    REQUIRE(db_conn_open(engA, NULL, &cA) == DB_OK, "10c: open cA failed");
    REQUIRE(conn_exec_ok(cA, "CREATE TABLE kv(id INTEGER PRIMARY KEY, val TEXT)"), "10c: create kv");
    REQUIRE(conn_exec_ok(cA, "INSERT INTO kv VALUES(1,'init1'),(2,'init2'),(3,'init3')"), "10c: seed kv");

    REQUIRE(db_engine_open_object("t2cas412", ops, mem, 0, NULL, 0, 16, 0, &engB) == DB_OK,
            "10c: open engB failed");
    REQUIRE(db_engine_set_commit_policy(engB, /*linger_ms=*/15, 0, 0) == DB_OK,
            "10c: engB linger_ms=15 failed");

    for (int i = 0; i < 3; i++) {
        REQUIRE(db_conn_open(engB, NULL, &bconns[i]) == DB_OK, "10c: open bconns[%d]", i);
        REQUIRE(db_begin(bconns[i], DB_READ_WRITE) == DB_OK, "10c: begin bconns[%d]", i);
        char sel[64], upd[96], dummy[64];
        snprintf(sel, sizeof(sel), "SELECT val FROM kv WHERE id = %d", i + 1);
        REQUIRE(conn_query_text(bconns[i], sel, dummy, sizeof(dummy)), "10c: read bconns[%d]", i);
        snprintf(upd, sizeof(upd), "UPDATE kv SET val = 'from_b%d' WHERE id = %d", i + 1, i + 1);
        REQUIRE(conn_exec_ok(bconns[i], upd), "10c: update bconns[%d]", i);
    }

    /* Node A wins on row 1 -> makes Node B's cached ETag stale AND conflicts with bconns[0]! */
    REQUIRE(conn_exec_ok(cA, "UPDATE kv SET val = 'winner_A' WHERE id = 1"), "10c: Node A update");

    db_obj_mem_stats cms0, cms1;
    db_object_store_mem_get_stats(mem, &cms0);

    pthread_t bths[3];
    Batch412Arg bargs[3];
    atomic_int b_ready = 0;
    atomic_int b_go = 0;
    for (int i = 0; i < 3; i++) {
        bargs[i].conn = bconns[i];
        bargs[i].ready_cnt = &b_ready;
        bargs[i].go_flag = &b_go;
        bargs[i].rc = -999;
        REQUIRE(pthread_create(&bths[i], NULL, batch_412_commit_thread, &bargs[i]) == 0,
                "10c: pthread_create %d", i);
    }
    while (atomic_load(&b_ready) < 3) {
        struct timespec ts = { 0, 200000 };
        nanosleep(&ts, NULL);
    }
    atomic_store(&b_go, 1);
    for (int i = 0; i < 3; i++) pthread_join(bths[i], NULL);

    db_object_store_mem_get_stats(mem, &cms1);
    printf("    [INFO] Test 10c (412 batch SSI): b0_rc=%d (want DB_CONFLICT=%d) | "
           "b1_rc=%d | b2_rc=%d | cas_conflicts=+%" PRIu64 "\n",
           bargs[0].rc, DB_CONFLICT, bargs[1].rc, bargs[2].rc,
           cms1.cas_conflicts - cms0.cas_conflicts);

    REQUIRE(bargs[0].rc == DB_CONFLICT, "10c: expected b0 DB_CONFLICT, got %d", bargs[0].rc);
    REQUIRE(bargs[1].rc == DB_OK, "10c: expected b1 DB_OK, got %d", bargs[1].rc);
    REQUIRE(bargs[2].rc == DB_OK, "10c: expected b2 DB_OK, got %d", bargs[2].rc);
    REQUIRE(cms1.cas_conflicts > cms0.cas_conflicts, "10c: expected >= 1 HTTP 412 CAS conflict");

    /* Cold reopen verifies exact selective persistence */
    REQUIRE(db_engine_open_object("t2cas412", ops, mem, 0, NULL, 0, 16, 0, &eng412_re) == DB_OK,
            "10c: reopen failed");
    REQUIRE(db_conn_open(eng412_re, NULL, &c412_re) == DB_OK, "10c: conn_open failed");
    char v1[64] = {0}, v2[64] = {0}, v3[64] = {0};
    REQUIRE(conn_query_text(c412_re, "SELECT val FROM kv WHERE id = 1", v1, sizeof(v1)) &&
            strcmp(v1, "winner_A") == 0, "10c: row 1 expected winner_A, got %s", v1);
    REQUIRE(conn_query_text(c412_re, "SELECT val FROM kv WHERE id = 2", v2, sizeof(v2)) &&
            strcmp(v2, "from_b2") == 0, "10c: row 2 expected from_b2, got %s", v2);
    REQUIRE(conn_query_text(c412_re, "SELECT val FROM kv WHERE id = 3", v3, sizeof(v3)) &&
            strcmp(v3, "from_b3") == 0, "10c: row 3 expected from_b3, got %s", v3);

    ok = 1;
fail:
    for (int i = 0; i < N_FIBERS; i++) { if (fstmts[i]) db_finalize(fstmts[i]); }
    for (int i = 0; i < N_FIBERS; i++) { if (fconns[i]) db_conn_close(fconns[i]); }
    if (w) db_worker_destroy(w);
    if (c) db_conn_close(c);
    if (c_re) db_conn_close(c_re);
    if (eng) db_engine_close(eng);
    if (eng_re) db_engine_close(eng_re);
    for (int i = 0; i < 3; i++) { if (bconns[i]) db_conn_close(bconns[i]); }
    if (cA) db_conn_close(cA);
    if (c412_re) db_conn_close(c412_re);
    if (engA) db_engine_close(engA);
    if (engB) db_engine_close(engB);
    if (eng412_re) db_engine_close(eng412_re);
    if (mem) db_object_store_mem_destroy(mem);
    return ok;
}

/* =========================================================================
 * Test 11: Tier 3 — Opt-In Deferred Single-Writer Flush (URI + Policy + Close)
 * ========================================================================= */

static int test_11_deferred_flush_single_writer(void) {
    int ok = 0;
    sqlite3 *db1 = NULL;
    sqlite3 *db2 = NULL;
    const db_object_store_ops *ops = NULL;
    void *mem = NULL;
    db_engine *eng = NULL;
    db_engine *eng_re = NULL;
    db_conn *c = NULL;
    db_conn *c_re = NULL;

    /* 11a: URI query params ?latency_us=15000&flush_ms=200&flush_max_commits=500 + clean close */
    char uri_def[256], uri_re[256];
    snprintf(uri_def, sizeof(uri_def),
             "mem://tier3_uri_%ld/db1?latency_us=15000&flush_ms=200&flush_max_commits=500",
             (long)getpid());
    snprintf(uri_re, sizeof(uri_re), "mem://tier3_uri_%ld/db1", (long)getpid());

    REQUIRE(sqlite3_open_v2(uri_def, &db1, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL) == SQLITE_OK,
            "11a: sqlite3_open_v2 failed");
    REQUIRE(sqlite3_exec(db1, "CREATE TABLE counters(id INTEGER PRIMARY KEY, n INT NOT NULL)",
                         NULL, NULL, NULL) == SQLITE_OK, "11a: create counters failed");
    REQUIRE(sqlite3_exec(db1, "INSERT INTO counters VALUES(1,0),(2,0),(3,0),(4,0),(5,0)",
                         NULL, NULL, NULL) == SQLITE_OK, "11a: seed counters failed");

    double t0 = now_ms();
    for (int i = 0; i < 200; i++) {
        char sql[96];
        snprintf(sql, sizeof(sql), "UPDATE counters SET n = n + 1 WHERE id = %d", (i % 5) + 1);
        REQUIRE(sqlite3_exec(db1, sql, NULL, NULL, NULL) == SQLITE_OK, "11a: update %d failed", i);
    }
    double loop_ms = now_ms() - t0;

    /* Clean close MUST flush 100% of remaining dirty RAM commits to S3! */
    REQUIRE(sqlite3_close(db1) == SQLITE_OK, "11a: sqlite3_close failed");
    db1 = NULL;

    /* Cold reopen verifies all 200 commits survived clean close */
    REQUIRE(sqlite3_open_v2(uri_re, &db2, SQLITE_OPEN_READWRITE, NULL) == SQLITE_OK,
            "11a: reopen failed");
    sqlite3_stmt *q = NULL;
    REQUIRE(sqlite3_prepare_v2(db2, "SELECT SUM(n) FROM counters", -1, &q, NULL) == SQLITE_OK,
            "11a: prepare sum failed");
    REQUIRE(sqlite3_step(q) == SQLITE_ROW, "11a: step sum failed");
    int64_t sum_n = sqlite3_column_int64(q, 0);
    sqlite3_finalize(q);
    REQUIRE(sum_n == 200, "11a: expected SUM(n)==200 after clean close flush, got %" PRId64, sum_n);
    sqlite3_close(db2);
    db2 = NULL;

    /* 11b: Programmatic policy, 0-PUT verification, db_engine_flush, timer flush, max_commits wake,
     * and transition back to flush_ms=0 durable mode */
    mem = db_object_store_mem_create(10000, &ops);
    REQUIRE(mem != NULL && ops != NULL, "11b: mem store create failed");
    REQUIRE(db_engine_open_object("t3prog", ops, mem, 0, NULL, 0, 16, 0, &eng) == DB_OK,
            "11b: open eng failed");
    REQUIRE(db_conn_open(eng, NULL, &c) == DB_OK, "11b: conn_open failed");
    REQUIRE(conn_exec_ok(c, "CREATE TABLE ctr(id INTEGER PRIMARY KEY, n INT NOT NULL)"), "11b: create");
    REQUIRE(conn_exec_ok(c, "INSERT INTO ctr VALUES(1, 0)"), "11b: seed");

    db_obj_mem_stats ms0, ms1, ms2, ms3, ms4, ms5, ms6;
    db_obj_stats os0, os2;
    db_object_store_mem_get_stats(mem, &ms0);
    REQUIRE(db_engine_obj_stats(eng, &os0) == DB_OK, "11b: obj_stats 0 failed");

    /* Enable deferred mode: 250 ms timer, 500 max commits */
    REQUIRE(db_engine_set_commit_policy(eng, 0, /*flush_ms=*/250, /*flush_max_commits=*/500) == DB_OK,
            "11b: enable deferred policy failed");

    /* 40 hot-key commits -> ZERO S3 PUTs before flush! */
    for (int i = 0; i < 40; i++) {
        REQUIRE(conn_exec_ok(c, "UPDATE ctr SET n = n + 1 WHERE id = 1"), "11b: upd40 %d", i);
    }
    db_object_store_mem_get_stats(mem, &ms1);
    REQUIRE(ms1.puts == ms0.puts && ms1.cas_puts == ms0.cas_puts,
            "11b: expected 0 S3 PUTs for 40 deferred commits, got puts=+%" PRIu64 " cas=+%" PRIu64,
            ms1.puts - ms0.puts, ms1.cas_puts - ms0.cas_puts);

    /* Explicit db_engine_flush collapses all 40 into 1 create-only seg PUT + 1 head CAS PUT! */
    REQUIRE(db_engine_flush(eng) == DB_OK, "11b: db_engine_flush failed");
    db_object_store_mem_get_stats(mem, &ms2);
    REQUIRE(db_engine_obj_stats(eng, &os2) == DB_OK, "11b: obj_stats 2 failed");
    REQUIRE(os2.puts == os0.puts + 1 && os2.cas_puts == os0.cas_puts + 1 &&
            ms2.puts == ms0.puts && ms2.cas_puts == ms0.cas_puts + 2,
            "11b: expected +1 seg PUT and +1 head CAS PUT (2 conditional PUTs), got seg=+%" PRIu64
            " head=+%" PRIu64 " mem_puts=+%" PRIu64 " mem_cas=+%" PRIu64,
            os2.puts - os0.puts, os2.cas_puts - os0.cas_puts,
            ms2.puts - ms0.puts, ms2.cas_puts - ms0.cas_puts);

    /* 15 more commits -> automatic background timer flushes within 400 ms! */
    for (int i = 0; i < 15; i++) {
        REQUIRE(conn_exec_ok(c, "UPDATE ctr SET n = n + 1 WHERE id = 1"), "11b: upd15 %d", i);
    }
    double wait_end = now_ms() + 1500.0;
    do {
        db_object_store_mem_get_stats(mem, &ms3);
        if (ms3.cas_puts > ms2.cas_puts) break;
        struct timespec ts = { 0, 20000000 }; /* 20 ms */
        nanosleep(&ts, NULL);
    } while (now_ms() < wait_end);
    REQUIRE(ms3.cas_puts > ms2.cas_puts, "11b: background timer failed to flush within 1.5s");

    /* Set very long timer (5000 ms) + low flush_max_commits=50 -> 55 commits trigger early wake! */
    REQUIRE(db_engine_set_commit_policy(eng, 0, /*flush_ms=*/5000, /*flush_max_commits=*/50) == DB_OK,
            "11b: set flush_ms=5000 max=50 failed");
    db_object_store_mem_get_stats(mem, &ms3);
    for (int i = 0; i < 55; i++) {
        REQUIRE(conn_exec_ok(c, "UPDATE ctr SET n = n + 1 WHERE id = 1"), "11b: upd55 %d", i);
    }
    double wake_start = now_ms();
    double wake_end = wake_start + 1500.0;
    do {
        db_object_store_mem_get_stats(mem, &ms4);
        if (ms4.cas_puts > ms3.cas_puts) break;
        struct timespec ts = { 0, 10000000 }; /* 10 ms */
        nanosleep(&ts, NULL);
    } while (now_ms() < wake_end);
    double wake_ms = now_ms() - wake_start;
    REQUIRE(ms4.cas_puts > ms3.cas_puts && wake_ms < 1500.0,
            "11b: flush_max_commits did not trigger early flush (wake_ms=%.1f)", wake_ms);

    /* 10 more commits -> switch back to flush_ms=0 -> synchronously drains all 10! */
    for (int i = 0; i < 10; i++) {
        REQUIRE(conn_exec_ok(c, "UPDATE ctr SET n = n + 1 WHERE id = 1"), "11b: upd10 %d", i);
    }
    REQUIRE(db_engine_set_commit_policy(eng, 0, 0, 0) == DB_OK, "11b: disable deferred failed");
    db_object_store_mem_get_stats(mem, &ms5);
    REQUIRE(ms5.cas_puts > ms4.cas_puts, "11b: switching flush_ms->0 did not drain dirty commits");

    /* Next single commit in durable mode is immediately persisted via 1-PUT inline delta! */
    REQUIRE(conn_exec_ok(c, "UPDATE ctr SET n = n + 1 WHERE id = 1"), "11b: durable upd1 failed");
    db_object_store_mem_get_stats(mem, &ms6);
    REQUIRE(ms6.puts == ms5.puts && ms6.cas_puts == ms5.cas_puts + 1,
            "11b: durable post-transition commit expected +0 seg / +1 cas, got +%" PRIu64 "/+%" PRIu64,
            ms6.puts - ms5.puts, ms6.cas_puts - ms5.cas_puts);

    printf("    [INFO] Test 11: 200 URI deferred commits=%.1f ms (vs 3000ms durable) | "
           "max_commits early wake=%.1f ms (vs 5000ms timer) | total_cas=%" PRIu64 "\n",
           loop_ms, wake_ms, ms6.cas_puts - ms0.cas_puts);
    REQUIRE(loop_ms < 500.0, "11a: expected 200 deferred commits < 500ms, got %.1f ms", loop_ms);

    db_conn_close(c); c = NULL;
    db_engine_close(eng); eng = NULL;

    /* Cold reopen verifies final value = 40 + 15 + 55 + 10 + 1 = 121 */
    REQUIRE(db_engine_open_object("t3prog", ops, mem, 0, NULL, 0, 16, 0, &eng_re) == DB_OK,
            "11b: reopen failed");
    REQUIRE(db_conn_open(eng_re, NULL, &c_re) == DB_OK, "11b: conn_open failed");
    int64_t final_n = 0;
    char ic[64] = {0};
    REQUIRE(conn_query_i64(c_re, "SELECT n FROM ctr WHERE id = 1", &final_n) && final_n == 121,
            "11b: expected final_n=121, got %" PRId64, final_n);
    REQUIRE(conn_query_text(c_re, "PRAGMA integrity_check", ic, sizeof(ic)) &&
            strcmp(ic, "ok") == 0, "11b: integrity_check failed: %s", ic);

    ok = 1;
fail:
    if (db1) sqlite3_close(db1);
    if (db2) sqlite3_close(db2);
    if (c) db_conn_close(c);
    if (c_re) db_conn_close(c_re);
    if (eng) db_engine_close(eng);
    if (eng_re) db_engine_close(eng_re);
    if (mem) db_object_store_mem_destroy(mem);
    return ok;
}

/* =========================================================================
 * Test 12: Real Loopback HTTP/1.1 SigV4 S3 Server — All Three Commit Tiers
 * ========================================================================= */

static int test_12_http_s3_commit_tiers(void) {
    int ok = 0;
    HttpS3Server srv;
    memset(&srv, 0, sizeof(srv));
    sqlite3 *db = NULL;
    sqlite3 *db_def = NULL;
    sqlite3 *db_re = NULL;

    REQUIRE(s3_server_start(&srv) == 0, "12: start loopback HTTP S3 server failed");

    /* 12a: 1-PUT inline delta over real HTTP/1.1 SigV4 */
    char uri1[1024];
    snprintf(uri1, sizeof(uri1),
             "s3://tiers-bucket/inline?endpoint=http://127.0.0.1:%d"
             "&region=us-east-1&access_key=AKIAEXAMPLE&secret_key=SECRETKEY123&path_style=1",
             srv.port);
    REQUIRE(sqlite3_open_v2(uri1, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL) == SQLITE_OK,
            "12a: open s3:// failed");
    REQUIRE(sqlite3_exec(db, "CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)", NULL, NULL, NULL) == SQLITE_OK,
            "12a: create table failed");

    pthread_mutex_lock(&srv.mu);
    uint64_t puts0 = srv.puts;
    uint64_t cas0 = srv.cas_puts;
    pthread_mutex_unlock(&srv.mu);

    for (int i = 1; i <= 10; i++) {
        char sql[96];
        snprintf(sql, sizeof(sql), "INSERT INTO t VALUES(%d, 'v%d')", i, i);
        REQUIRE(sqlite3_exec(db, sql, NULL, NULL, NULL) == SQLITE_OK, "12a: insert %d failed", i);
    }

    pthread_mutex_lock(&srv.mu);
    uint64_t puts1 = srv.puts;
    uint64_t cas1 = srv.cas_puts;
    pthread_mutex_unlock(&srv.mu);

    REQUIRE(puts1 == puts0, "12a: expected 0 HTTP segment PUTs for 10 small commits, got %" PRIu64, puts1 - puts0);
    REQUIRE(cas1 == cas0 + 10, "12a: expected 10 HTTP CAS PUTs, got %" PRIu64, cas1 - cas0);
    sqlite3_close(db); db = NULL;

    /* 12b: Deferred flush URI over real HTTP/1.1 SigV4 + clean close flush */
    char uri2[1024], uri2_re[1024];
    snprintf(uri2, sizeof(uri2),
             "s3://tiers-bucket/deferred?endpoint=http://127.0.0.1:%d"
             "&region=us-east-1&access_key=AKIAEXAMPLE&secret_key=SECRETKEY123&path_style=1"
             "&flush_ms=100&flush_max_commits=200",
             srv.port);
    snprintf(uri2_re, sizeof(uri2_re),
             "s3://tiers-bucket/deferred?endpoint=http://127.0.0.1:%d"
             "&region=us-east-1&access_key=AKIAEXAMPLE&secret_key=SECRETKEY123&path_style=1",
             srv.port);

    REQUIRE(sqlite3_open_v2(uri2, &db_def, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL) == SQLITE_OK,
            "12b: open deferred s3:// failed");
    REQUIRE(sqlite3_exec(db_def, "CREATE TABLE c(id INTEGER PRIMARY KEY, n INT)", NULL, NULL, NULL) == SQLITE_OK,
            "12b: create c failed");
    REQUIRE(sqlite3_exec(db_def, "INSERT INTO c VALUES(1, 0)", NULL, NULL, NULL) == SQLITE_OK,
            "12b: seed c failed");

    pthread_mutex_lock(&srv.mu);
    uint64_t d_cas0 = srv.cas_puts;
    pthread_mutex_unlock(&srv.mu);

    for (int i = 0; i < 50; i++) {
        REQUIRE(sqlite3_exec(db_def, "UPDATE c SET n = n + 1 WHERE id = 1", NULL, NULL, NULL) == SQLITE_OK,
                "12b: update %d failed", i);
    }
    REQUIRE(sqlite3_close(db_def) == SQLITE_OK, "12b: close deferred failed");
    db_def = NULL;

    pthread_mutex_lock(&srv.mu);
    uint64_t d_cas1 = srv.cas_puts;
    uint64_t bad_auth = srv.bad_auth_reqs;
    pthread_mutex_unlock(&srv.mu);

    printf("    [INFO] Test 12 (HTTP/1.1 SigV4): 10 inline commits -> seg_puts=+%" PRIu64 " cas=+%" PRIu64
           " | 50 deferred commits -> cas=+%" PRIu64 " | bad_auth=%" PRIu64 "\n",
           puts1 - puts0, cas1 - cas0, d_cas1 - d_cas0, bad_auth);

    REQUIRE(d_cas1 - d_cas0 <= 4,
            "12b: expected 50 deferred HTTP commits in <= 4 CAS PUTs, got %" PRIu64, d_cas1 - d_cas0);
    REQUIRE(bad_auth == 0, "12: expected 0 bad SigV4 auth requests, got %" PRIu64, bad_auth);

    /* Cold reopen over HTTP/1.1 verifies all 50 deferred updates survived */
    REQUIRE(sqlite3_open_v2(uri2_re, &db_re, SQLITE_OPEN_READWRITE, NULL) == SQLITE_OK,
            "12b: reopen failed");
    sqlite3_stmt *q = NULL;
    REQUIRE(sqlite3_prepare_v2(db_re, "SELECT n FROM c WHERE id = 1", -1, &q, NULL) == SQLITE_OK,
            "12b: prepare failed");
    REQUIRE(sqlite3_step(q) == SQLITE_ROW, "12b: step failed");
    int64_t nval = sqlite3_column_int64(q, 0);
    sqlite3_finalize(q);
    REQUIRE(nval == 50, "12b: expected n==50 over HTTP reopen, got %" PRId64, nval);

    sqlite3_close(db_re); db_re = NULL;
    s3_server_stop(&srv);
    ok = 1;
fail:
    if (db) sqlite3_close(db);
    if (db_def) sqlite3_close(db_def);
    if (db_re) sqlite3_close(db_re);
    s3_server_stop(&srv);
    return ok;
}

/* =========================================================================
 * Test 13: Conditional GET (304), ETag Notify, Callbacks & Push Fan-Out
 * ========================================================================= */

typedef struct FanoutCtx {
    db_engine     *readers[2];
    atomic_int     commit_calls;
    atomic_uint_fast64_t last_txid;
    atomic_int     apply_errors;
    atomic_int     apply_updates;
} FanoutCtx;

static void test13_on_commit_fanout(void *user_data, uint64_t txid,
                                    const char *etag, size_t etag_len,
                                    const uint8_t *head_bytes, size_t head_len) {
    FanoutCtx *ctx = (FanoutCtx *)user_data;
    atomic_fetch_add(&ctx->commit_calls, 1);
    atomic_store(&ctx->last_txid, txid);
    if (head_len != 4096 || !head_bytes || !etag || etag_len == 0) {
        atomic_fetch_add(&ctx->apply_errors, 1);
        return;
    }
    for (int i = 0; i < 2; i++) {
        if (!ctx->readers[i]) continue;
        int upd = 0;
        int rc = db_engine_apply_remote_head(ctx->readers[i], head_bytes, head_len,
                                             etag, etag_len, &upd);
        if (rc != DB_OK) {
            atomic_fetch_add(&ctx->apply_errors, 1);
        } else if (upd) {
            atomic_fetch_add(&ctx->apply_updates, 1);
        }
    }
}

typedef struct ReaderNotifyCtx {
    atomic_int           calls;
    atomic_uint_fast64_t last_txid;
    atomic_size_t        last_head_len;
} ReaderNotifyCtx;

static void test13_on_remote_sync(void *user_data, uint64_t txid,
                                  const char *etag, size_t etag_len,
                                  const uint8_t *head_bytes, size_t head_len) {
    (void)etag; (void)etag_len; (void)head_bytes;
    ReaderNotifyCtx *ctx = (ReaderNotifyCtx *)user_data;
    atomic_store(&ctx->last_txid, txid);
    atomic_store(&ctx->last_head_len, head_len);
    atomic_fetch_add(&ctx->calls, 1);
}

static int test_13_conditional_etag_notify_and_fanout(void) {
    int ok = 0;
    const db_object_store_ops *ops = NULL;
    void *mem = NULL;
    db_engine *engW = NULL, *engR1 = NULL, *engR2 = NULL;
    db_conn *cW = NULL, *cR1 = NULL, *cR2 = NULL;

    mem = db_object_store_mem_create(0, &ops);
    REQUIRE(mem != NULL && ops != NULL, "13: mem store create failed");

    REQUIRE(db_engine_open_object("notify", ops, mem, 0, NULL, 0, 16, 0, &engW) == DB_OK,
            "13: open engW failed");
    REQUIRE(db_conn_open(engW, NULL, &cW) == DB_OK, "13: conn W failed");
    REQUIRE(conn_exec_ok(cW, "CREATE TABLE kv(id INTEGER PRIMARY KEY, val TEXT NOT NULL)"),
            "13: create table failed");
    REQUIRE(conn_exec_ok(cW, "INSERT INTO kv VALUES(1, 'init')"), "13: seed row failed");

    REQUIRE(db_engine_open_object("notify", ops, mem, 0, NULL, 0, 16, 0, &engR1) == DB_OK,
            "13: open engR1 failed");
    REQUIRE(db_engine_open_object("notify", ops, mem, 0, NULL, 0, 16, 0, &engR2) == DB_OK,
            "13: open engR2 failed");
    REQUIRE(db_conn_open(engR1, NULL, &cR1) == DB_OK, "13: conn R1 failed");
    REQUIRE(db_conn_open(engR2, NULL, &cR2) == DB_OK, "13: conn R2 failed");

    /* Warm catalog + row 1 on readers */
    char vbuf[128] = {0};
    REQUIRE(conn_query_text(cR1, "SELECT val FROM kv WHERE id = 1", vbuf, sizeof(vbuf)) &&
            strcmp(vbuf, "init") == 0, "13: R1 initial read failed");
    REQUIRE(conn_query_text(cR2, "SELECT val FROM kv WHERE id = 1", vbuf, sizeof(vbuf)) &&
            strcmp(vbuf, "init") == 0, "13: R2 initial read failed");

    /* 13a: Conditional GET (304) downloads 0 body bytes when unchanged */
    db_obj_mem_stats ms0, ms1;
    db_object_store_mem_get_stats(mem, &ms0);
    int updated = 99;
    REQUIRE(db_engine_sync_remote(engR1, &updated) == DB_OK && updated == 0,
            "13a: expected unchanged sync updated==0, got %d", updated);
    db_object_store_mem_get_stats(mem, &ms1);
    REQUIRE(ms1.gets == ms0.gets + 1, "13a: expected +1 conditional GET, got +%" PRIu64,
            ms1.gets - ms0.gets);
    REQUIRE(ms1.bytes_read == ms0.bytes_read,
            "13a: expected 0 bytes_read on 304 Not Modified, got +%" PRIu64,
            ms1.bytes_read - ms0.bytes_read);

    /* 13b: db_engine_head_etag + db_engine_notify_etag with quote normalization (0 GETs on match) */
    char etag_w[128] = {0};
    size_t elen_w = 0;
    REQUIRE(db_engine_head_etag(engW, etag_w, sizeof(etag_w), &elen_w) == DB_OK && elen_w > 0,
            "13b: db_engine_head_etag failed");
    char quoted_etag[140];
    snprintf(quoted_etag, sizeof(quoted_etag), "\"%s\"", etag_w);

    db_object_store_mem_get_stats(mem, &ms0);
    updated = 99;
    REQUIRE(db_engine_notify_etag(engR1, etag_w, elen_w, &updated) == DB_OK && updated == 0,
            "13b: exact ETag notify should be no-op");
    REQUIRE(db_engine_notify_etag(engR1, quoted_etag, strlen(quoted_etag), &updated) == DB_OK &&
            updated == 0, "13b: quoted ETag notify should be no-op");
    db_object_store_mem_get_stats(mem, &ms1);
    REQUIRE(ms1.gets == ms0.gets,
            "13b: matching notify_etag must issue 0 GETs, got +%" PRIu64, ms1.gets - ms0.gets);

    /* Commit on engW and notify engR1 with the new ETag */
    REQUIRE(conn_exec_ok(cW, "INSERT INTO kv VALUES(2, 'via_etag_notify')"), "13b: insert 2 failed");
    REQUIRE(db_engine_head_etag(engW, etag_w, sizeof(etag_w), &elen_w) == DB_OK && elen_w > 0,
            "13b: head_etag after commit failed");
    snprintf(quoted_etag, sizeof(quoted_etag), "\"%s\"", etag_w);
    REQUIRE(db_engine_notify_etag(engR1, quoted_etag, strlen(quoted_etag), &updated) == DB_OK &&
            updated == 1, "13b: new ETag notify should advance engR1");
    REQUIRE(conn_query_text(cR1, "SELECT val FROM kv WHERE id = 2", vbuf, sizeof(vbuf)) &&
            strcmp(vbuf, "via_etag_notify") == 0, "13b: engR1 missing row 2: %s", vbuf);
    REQUIRE(db_engine_sync_remote(engR2, NULL) == DB_OK, "13b: sync engR2 failed");

    /* 13c: Writer on_commit callback -> direct apply_remote_head fan-out to 2 readers (0 GETs!) */
    FanoutCtx fctx;
    memset(&fctx, 0, sizeof(fctx));
    fctx.readers[0] = engR1;
    fctx.readers[1] = engR2;
    ReaderNotifyCtx r1_cb = {0}, r2_cb = {0};

    REQUIRE(db_engine_set_remote_sync_notify(engR1, test13_on_remote_sync, &r1_cb) == DB_OK,
            "13c: set remote_sync_notify R1 failed");
    REQUIRE(db_engine_set_remote_sync_notify(engR2, test13_on_remote_sync, &r2_cb) == DB_OK,
            "13c: set remote_sync_notify R2 failed");
    REQUIRE(db_engine_set_commit_notify(engW, test13_on_commit_fanout, &fctx) == DB_OK,
            "13c: set commit_notify W failed");

    db_obj_stats rs1_0, rs2_0, rs1_1, rs2_1;
    REQUIRE(db_engine_obj_stats(engR1, &rs1_0) == DB_OK &&
            db_engine_obj_stats(engR2, &rs2_0) == DB_OK, "13c: obj_stats pre failed");

    /* Small Tier-1 inline delta commits pushed directly via apply_remote_head */
    REQUIRE(conn_exec_ok(cW, "INSERT INTO kv VALUES(3, 'pushed_3')"), "13c: insert 3 failed");
    REQUIRE(conn_exec_ok(cW, "UPDATE kv SET val = 'pushed_1' WHERE id = 1"), "13c: update 1 failed");

    REQUIRE(db_engine_obj_stats(engR1, &rs1_1) == DB_OK &&
            db_engine_obj_stats(engR2, &rs2_1) == DB_OK, "13c: obj_stats post failed");
    REQUIRE(atomic_load(&fctx.apply_errors) == 0, "13c: fanout had apply errors");
    REQUIRE(atomic_load(&fctx.commit_calls) == 2, "13c: expected 2 commit callbacks, got %d",
            atomic_load(&fctx.commit_calls));
    REQUIRE(atomic_load(&r1_cb.calls) == 2 && atomic_load(&r2_cb.calls) == 2,
            "13c: expected 2 reader callbacks each (got %d, %d)",
            atomic_load(&r1_cb.calls), atomic_load(&r2_cb.calls));
    REQUIRE(rs1_1.gets == rs1_0.gets && rs2_1.gets == rs2_0.gets,
            "13c: pushed Tier-1 inline fanout must issue 0 reader GETs (got R1:+%" PRIu64 " R2:+%" PRIu64 ")",
            rs1_1.gets - rs1_0.gets, rs2_1.gets - rs2_0.gets);

    REQUIRE(conn_query_text(cR1, "SELECT val FROM kv WHERE id = 3", vbuf, sizeof(vbuf)) &&
            strcmp(vbuf, "pushed_3") == 0, "13c: R1 row 3 mismatch: %s", vbuf);
    REQUIRE(conn_query_text(cR2, "SELECT val FROM kv WHERE id = 1", vbuf, sizeof(vbuf)) &&
            strcmp(vbuf, "pushed_1") == 0, "13c: R2 row 1 mismatch: %s", vbuf);

    /* Non-transactional DDL + Tier-3 deferred flush also trigger on_commit fanout */
    REQUIRE(conn_exec_ok(cW, "CREATE TABLE t2(k INTEGER PRIMARY KEY, s TEXT)"),
            "13c: DDL CREATE TABLE t2 failed");
    REQUIRE(db_engine_set_commit_policy(engW, 0, 5000, 100) == DB_OK, "13c: set deferred policy failed");
    REQUIRE(conn_exec_ok(cW, "INSERT INTO t2 VALUES(7, 'deferred_pushed')"), "13c: insert t2 failed");
    REQUIRE(db_engine_flush(engW) == DB_OK, "13c: explicit flush failed");
    REQUIRE(db_engine_set_commit_policy(engW, 0, 0, 0) == DB_OK, "13c: restore durable policy failed");

    REQUIRE(conn_query_text(cR1, "SELECT s FROM t2 WHERE k = 7", vbuf, sizeof(vbuf)) &&
            strcmp(vbuf, "deferred_pushed") == 0, "13c: R1 did not see DDL+flushed row: %s", vbuf);
    REQUIRE(conn_query_text(cR2, "SELECT s FROM t2 WHERE k = 7", vbuf, sizeof(vbuf)) &&
            strcmp(vbuf, "deferred_pushed") == 0, "13c: R2 did not see DDL+flushed row: %s", vbuf);

    /* 13d: Invalid/corrupt apply_remote_head rejected cleanly with DB_CORRUPT */
    uint8_t bad_head[4096];
    memset(bad_head, 0xAB, sizeof(bad_head));
    int bad_upd = 99;
    REQUIRE(db_engine_apply_remote_head(engR1, bad_head, 128, "x", 1, &bad_upd) == DB_CORRUPT &&
            bad_upd == 0, "13d: short head must return DB_CORRUPT");
    REQUIRE(db_engine_apply_remote_head(engR1, bad_head, sizeof(bad_head), "x", 1, &bad_upd) == DB_CORRUPT &&
            bad_upd == 0, "13d: corrupt CRC32 head must return DB_CORRUPT");

    /* Clear callbacks before teardown */
    REQUIRE(db_engine_set_commit_notify(engW, NULL, NULL) == DB_OK, "13: clear commit cb failed");
    REQUIRE(db_engine_set_remote_sync_notify(engR1, NULL, NULL) == DB_OK, "13: clear R1 cb failed");
    REQUIRE(db_engine_set_remote_sync_notify(engR2, NULL, NULL) == DB_OK, "13: clear R2 cb failed");

    printf("    [INFO] Test 13: 304 bytes_read=+0 | notify_etag self=0 GETs | push fanout R1/R2=0 GETs | commit_cbs=%d\n",
           atomic_load(&fctx.commit_calls));
    ok = 1;
fail:
    if (cR2) db_conn_close(cR2);
    if (cR1) db_conn_close(cR1);
    if (cW) db_conn_close(cW);
    if (engR2) db_engine_close(engR2);
    if (engR1) db_engine_close(engR1);
    if (engW) db_engine_close(engW);
    if (mem) db_object_store_mem_destroy(mem);
    return ok;
}

/* =========================================================================
 * Test 14: Sync Policies (max_stale_ms, sync_ms Poller, URI & PRAGMAs)
 * ========================================================================= */

static int test_14_sync_policies_and_pragmas(void) {
    int ok = 0;
    const db_object_store_ops *ops = NULL;
    void *mem = NULL;
    db_engine *engA = NULL, *engB = NULL, *engR = NULL;
    db_conn *cA = NULL, *cB = NULL, *cR = NULL;
    sqlite3 *dbU1 = NULL, *dbU2 = NULL;

    mem = db_object_store_mem_create(0, &ops);
    REQUIRE(mem != NULL && ops != NULL, "14: mem create failed");
    REQUIRE(db_engine_open_object("pol", ops, mem, 0, NULL, 0, 16, 0, &engA) == DB_OK,
            "14: open engA failed");
    REQUIRE(db_engine_open_object("pol", ops, mem, 0, NULL, 0, 16, 0, &engB) == DB_OK,
            "14: open engB failed");
    REQUIRE(db_engine_open_object("pol", ops, mem, 0, NULL, 0, 16, 0, &engR) == DB_OK,
            "14: open engR failed");
    REQUIRE(db_conn_open(engA, NULL, &cA) == DB_OK &&
            db_conn_open(engB, NULL, &cB) == DB_OK &&
            db_conn_open(engR, NULL, &cR) == DB_OK, "14: conn_open failed");

    /* 14a: max_stale_ms = 0 (CLI / always-fresh mode) + MVCC snapshot isolation inside BEGIN */
    REQUIRE(db_engine_set_sync_policy(engB, 0, 0) == DB_OK, "14a: set max_stale_ms=0 failed");
    REQUIRE(conn_exec_ok(cA, "CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT)"), "14a: create failed");
    REQUIRE(conn_exec_ok(cA, "INSERT INTO t VALUES(1, 'v1')"), "14a: insert v1 failed");

    char vbuf[128] = {0};
    REQUIRE(conn_query_text(cB, "SELECT v FROM t WHERE id = 1", vbuf, sizeof(vbuf)) &&
            strcmp(vbuf, "v1") == 0, "14a: engB max_stale_ms=0 did not auto-sync v1: %s", vbuf);

    /* Open explicit transaction on engB -> must stay pinned to v1 even while engA commits v2! */
    REQUIRE(db_begin(cB, DB_READ_ONLY) == DB_OK, "14a: begin RO failed");
    REQUIRE(conn_exec_ok(cA, "UPDATE t SET v = 'v2' WHERE id = 1"), "14a: update v2 failed");
    REQUIRE(conn_query_text(cB, "SELECT v FROM t WHERE id = 1", vbuf, sizeof(vbuf)) &&
            strcmp(vbuf, "v1") == 0, "14a: open tx on engB broke MVCC isolation: %s", vbuf);
    REQUIRE(db_commit(cB) == DB_OK, "14a: commit RO failed");

    /* Next statement outside tx sees v2 immediately */
    REQUIRE(conn_query_text(cB, "SELECT v FROM t WHERE id = 1", vbuf, sizeof(vbuf)) &&
            strcmp(vbuf, "v2") == 0, "14a: engB did not see v2 after tx ended: %s", vbuf);

    /* 14b: max_stale_ms = 120 -> 0 GETs within window, auto-syncs after window expires */
    REQUIRE(db_engine_set_sync_policy(engB, 0, 120) == DB_OK, "14b: set max_stale_ms=120 failed");
    REQUIRE(conn_exec_ok(cA, "UPDATE t SET v = 'v3' WHERE id = 1"), "14b: update v3 failed");
    db_obj_stats bs0, bs1;
    REQUIRE(db_engine_obj_stats(engB, &bs0) == DB_OK, "14b: stats0 failed");
    for (int i = 0; i < 10; i++) {
        REQUIRE(conn_query_text(cB, "SELECT v FROM t WHERE id = 1", vbuf, sizeof(vbuf)) &&
                strcmp(vbuf, "v2") == 0, "14b: expected cached v2 inside stale window, got %s", vbuf);
    }
    REQUIRE(db_engine_obj_stats(engB, &bs1) == DB_OK, "14b: stats1 failed");
    REQUIRE(bs1.gets == bs0.gets,
            "14b: expected 0 GETs inside 120ms stale window, got +%" PRIu64, bs1.gets - bs0.gets);

    usleep(145000);
    REQUIRE(conn_query_text(cB, "SELECT v FROM t WHERE id = 1", vbuf, sizeof(vbuf)) &&
            strcmp(vbuf, "v3") == 0, "14b: expected auto-sync v3 after 145ms, got %s", vbuf);

    /* 14c: sync_ms = 25 background poller + on_remote_sync callback */
    ReaderNotifyCtx bg_cb = {0};
    REQUIRE(db_engine_set_remote_sync_notify(engR, test13_on_remote_sync, &bg_cb) == DB_OK,
            "14c: set bg remote notify failed");
    REQUIRE(db_engine_set_sync_policy(engR, 25, DB_SYNC_STALE_DISABLED) == DB_OK,
            "14c: start bg sync_ms=25 failed");

    /* Wait for bg poller to pick up existing table + v3 */
    double t_start = now_ms();
    while (atomic_load(&bg_cb.calls) < 1 && (now_ms() - t_start) < 1000.0) {
        usleep(10000);
    }
    REQUIRE(atomic_load(&bg_cb.calls) >= 1, "14c: bg poller never fired initial sync");
    REQUIRE(conn_query_text(cR, "SELECT v FROM t WHERE id = 1", vbuf, sizeof(vbuf)) &&
            strcmp(vbuf, "v3") == 0, "14c: bg synced engR mismatch: %s", vbuf);

    int prev_calls = atomic_load(&bg_cb.calls);
    REQUIRE(conn_exec_ok(cA, "UPDATE t SET v = 'v4_bg' WHERE id = 1"), "14c: update v4_bg failed");
    t_start = now_ms();
    while (atomic_load(&bg_cb.calls) <= prev_calls && (now_ms() - t_start) < 1000.0) {
        usleep(10000);
    }
    REQUIRE(atomic_load(&bg_cb.calls) > prev_calls, "14c: bg poller did not detect v4_bg");
    REQUIRE(conn_query_text(cR, "SELECT v FROM t WHERE id = 1", vbuf, sizeof(vbuf)) &&
            strcmp(vbuf, "v4_bg") == 0, "14c: bg poller engR v4_bg mismatch: %s", vbuf);

    /* Stop background poller cleanly */
    REQUIRE(db_engine_set_sync_policy(engR, 0, DB_SYNC_STALE_DISABLED) == DB_OK,
            "14c: stop bg syncer failed");
    REQUIRE(db_engine_set_remote_sync_notify(engR, NULL, NULL) == DB_OK, "14c: clear bg cb failed");

    /* 14d: SQL PRAGMA sync_remote, PRAGMA sync_ms, PRAGMA max_stale_ms & URI params */
    REQUIRE(conn_exec_ok(cA, "UPDATE t SET v = 'v5_pragma' WHERE id = 1"), "14d: update v5 failed");
    db_stmt *ps = NULL;
    REQUIRE(db_prepare(cR, "PRAGMA sync_remote", -1, &ps, NULL) == DB_OK, "14d: prep sync_remote failed");
    REQUIRE(db_step_blocking(ps) == DB_ROW, "14d: step sync_remote row failed");
    int64_t p_upd = db_column_int64(ps, 0);
    int64_t p_seq = db_column_int64(ps, 1);
    REQUIRE(p_upd == 1 && p_seq > 0, "14d: expected PRAGMA sync_remote updated=1, got %" PRId64, p_upd);
    db_finalize(ps); ps = NULL;

    REQUIRE(db_prepare(cR, "PRAGMA sync_remote", -1, &ps, NULL) == DB_OK, "14d: prep sync_remote 2 failed");
    REQUIRE(db_step_blocking(ps) == DB_ROW, "14d: step sync_remote 2 failed");
    REQUIRE(db_column_int64(ps, 0) == 0, "14d: expected second PRAGMA sync_remote updated=0");
    db_finalize(ps); ps = NULL;

    REQUIRE(conn_exec_ok(cR, "PRAGMA max_stale_ms = 0"), "14d: set PRAGMA max_stale_ms=0 failed");
    int64_t mval = -99;
    REQUIRE(conn_query_i64(cR, "PRAGMA max_stale_ms", &mval) && mval == 0,
            "14d: expected PRAGMA max_stale_ms==0, got %" PRId64, mval);
    REQUIRE(conn_exec_ok(cR, "PRAGMA max_stale_ms = off"), "14d: set PRAGMA max_stale_ms=off failed");
    REQUIRE(conn_query_i64(cR, "PRAGMA max_stale_ms", &mval) && mval == -1,
            "14d: expected PRAGMA max_stale_ms==-1 (off), got %" PRId64, mval);

    REQUIRE(conn_exec_ok(cR, "PRAGMA sync_ms = 30"), "14d: set PRAGMA sync_ms=30 failed");
    REQUIRE(conn_query_i64(cR, "PRAGMA sync_ms", &mval) && mval == 30,
            "14d: expected PRAGMA sync_ms==30, got %" PRId64, mval);
    REQUIRE(conn_exec_ok(cR, "PRAGMA sync_ms = 0"), "14d: set PRAGMA sync_ms=0 failed");
    REQUIRE(conn_query_i64(cR, "PRAGMA sync_ms", &mval) && mval == 0,
            "14d: expected PRAGMA sync_ms==0, got %" PRId64, mval);

    /* URI query params on mem:// with SQLITE_OPEN_PRIVATECACHE (independent engines!) */
    int oflags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_PRIVATECACHE;
    REQUIRE(sqlite3_open_v2("mem://sync-uri-bkt/u1", &dbU1, oflags, NULL) == SQLITE_OK,
            "14d: open dbU1 failed");
    REQUIRE(sqlite3_open_v2("mem://sync-uri-bkt/u1?max_stale_ms=0", &dbU2, oflags, NULL) == SQLITE_OK,
            "14d: open dbU2 failed");
    REQUIRE(sqlite3_exec(dbU1, "CREATE TABLE u(k INTEGER PRIMARY KEY, x TEXT); INSERT INTO u VALUES(1, 'uri_fresh');",
                         NULL, NULL, NULL) == SQLITE_OK, "14d: dbU1 write failed");
    sqlite3_stmt *us = NULL;
    REQUIRE(sqlite3_prepare_v2(dbU2, "SELECT x FROM u WHERE k = 1", -1, &us, NULL) == SQLITE_OK,
            "14d: dbU2 prepare failed");
    REQUIRE(sqlite3_step(us) == SQLITE_ROW, "14d: dbU2 step failed");
    REQUIRE(strcmp((const char *)sqlite3_column_text(us, 0), "uri_fresh") == 0,
            "14d: dbU2 ?max_stale_ms=0 did not auto-sync");
    sqlite3_finalize(us);

    printf("    [INFO] Test 14: max_stale_ms=0/120 ok | bg sync_ms=25 callbacks=%d | PRAGMAs & URI params ok\n",
           atomic_load(&bg_cb.calls));
    ok = 1;
fail:
    if (dbU2) sqlite3_close(dbU2);
    if (dbU1) sqlite3_close(dbU1);
    if (cR) db_conn_close(cR);
    if (cB) db_conn_close(cB);
    if (cA) db_conn_close(cA);
    if (engR) db_engine_close(engR);
    if (engB) db_engine_close(engB);
    if (engA) db_engine_close(engA);
    if (mem) db_object_store_mem_destroy(mem);
    return ok;
}

/* =========================================================================
 * Test 15: Real Loopback HTTP/1.1 SigV4 Server — HTTP 304, Multi-Writer CLI
 *          Auto-Fresh & Fiber-Safe Lazy Sync
 * ========================================================================= */

static int test_15_http_304_and_fiber_sync(void) {
    int ok = 0;
    HttpS3Server srv;
    memset(&srv, 0, sizeof(srv));
    db_engine *engA = NULL, *engB = NULL;
    db_conn *cA = NULL, *cB = NULL;
    db_worker *worker = NULL;
    db_stmt *fstmts[4] = {0};

    REQUIRE(s3_server_start(&srv) == 0, "15: s3_server_start failed");

    char uriA[512], uriB[512];
    snprintf(uriA, sizeof(uriA),
             "s3://test-bucket/sync304?endpoint=http://127.0.0.1:%d&access_key=AKIAEXAMPLE&secret_key=SECRETKEY123&region=us-east-1&max_stale_ms=0",
             srv.port);
    snprintf(uriB, sizeof(uriB),
             "s3://test-bucket/sync304?endpoint=http://127.0.0.1:%d&access_key=AKIAEXAMPLE&secret_key=SECRETKEY123&region=us-east-1&max_stale_ms=0",
             srv.port);

    int oflags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_PRIVATECACHE;
    REQUIRE(db_engine_open(uriA, oflags, &engA) == DB_OK, "15: open engA failed");
    REQUIRE(db_engine_open(uriB, oflags, &engB) == DB_OK, "15: open engB failed");
    REQUIRE(db_conn_open(engA, NULL, &cA) == DB_OK, "15: conn A failed");

    worker = db_worker_create_async(0, 0);
    REQUIRE(worker != NULL, "15: async worker create failed");
    REQUIRE(db_conn_open(engB, worker, &cB) == DB_OK, "15: conn B failed");

    /* 15a: Multi-writer CLI-style alternating DDL/INSERT/SELECT over HTTP/1.1 SigV4 with 0 manual syncs */
    REQUIRE(conn_exec_ok(cA, "CREATE TABLE chat(id INTEGER PRIMARY KEY, msg TEXT)"), "15a: create failed");
    REQUIRE(conn_exec_ok(cA, "INSERT INTO chat VALUES(1, 'hello_from_A')"), "15a: insert 1 failed");

    char msg[128] = {0};
    REQUIRE(conn_query_text(cB, "SELECT msg FROM chat WHERE id = 1", msg, sizeof(msg)) &&
            strcmp(msg, "hello_from_A") == 0, "15a: B did not see A's insert: %s", msg);

    /* Unchanged sync on B must hit HTTP 304 Not Modified with valid SigV4 and 0 bytes_read! */
    pthread_mutex_lock(&srv.mu);
    uint64_t n304_0 = srv.not_modified_304;
    pthread_mutex_unlock(&srv.mu);
    db_obj_stats bs0, bs1;
    REQUIRE(db_engine_obj_stats(engB, &bs0) == DB_OK, "15a: stats0 failed");

    int upd = 99;
    REQUIRE(db_engine_sync_remote(engB, &upd) == DB_OK && upd == 0,
            "15a: expected unchanged HTTP 304 sync updated==0, got %d", upd);

    REQUIRE(db_engine_obj_stats(engB, &bs1) == DB_OK, "15a: stats1 failed");
    pthread_mutex_lock(&srv.mu);
    uint64_t n304_1 = srv.not_modified_304;
    uint64_t bad_auth = srv.bad_auth_reqs;
    pthread_mutex_unlock(&srv.mu);

    REQUIRE(bad_auth == 0, "15a: SigV4 auth failed on If-None-Match (bad_auth=%" PRIu64 ")", bad_auth);
    REQUIRE(n304_1 > n304_0, "15a: expected server HTTP 304 count to increase (%" PRIu64 " -> %" PRIu64 ")",
            n304_0, n304_1);
    REQUIRE(bs1.bytes_read == bs0.bytes_read,
            "15a: expected 0 bytes_read on HTTP 304, got +%" PRIu64, bs1.bytes_read - bs0.bytes_read);

    /* B writes back, A sees it automatically */
    REQUIRE(conn_exec_ok(cB, "INSERT INTO chat VALUES(2, 'reply_from_B')"), "15a: B insert 2 failed");
    REQUIRE(conn_query_text(cA, "SELECT msg FROM chat WHERE id = 2", msg, sizeof(msg)) &&
            strcmp(msg, "reply_from_B") == 0, "15a: A did not see B's reply: %s", msg);

    /* 15b: Fiber-safe lazy max_stale_ms=0 sync inside async db_worker (DB_WAIT_IO suspension!) */
    REQUIRE(conn_exec_ok(cA, "INSERT INTO chat VALUES(3, 'fiber_sync_ok')"), "15b: A insert 3 failed");
    for (int i = 0; i < 4; i++) {
        REQUIRE(db_prepare(cB, "SELECT msg FROM chat WHERE id = 3", -1, &fstmts[i], NULL) == DB_OK,
                "15b: prepare fiber stmt %d failed", i);
    }
    int done_cnt = 0;
    int got_row[4] = {0};
    int wait_io_seen = 0;
    for (int i = 0; i < 4; i++) {
        int rc = db_step(fstmts[i]);
        if (rc == DB_WAIT_IO) {
            wait_io_seen++;
        } else if (rc == DB_ROW) {
            REQUIRE(strcmp(db_column_text(fstmts[i], 0), "fiber_sync_ok") == 0, "15b: row mismatch");
            got_row[i] = 1;
            REQUIRE(db_step_blocking(fstmts[i]) == DB_DONE, "15b: finish row failed");
            done_cnt++;
        } else {
            REQUIRE(0, "15b: unexpected initial step rc=%d", rc);
        }
    }
    double deadline = now_ms() + 3000.0;
    while (done_cnt < 4 && now_ms() < deadline) {
        db_worker_poll(worker, 50);
        db_stmt *ready = NULL;
        while ((ready = db_worker_next_ready(worker)) != NULL) {
            int idx = -1;
            for (int i = 0; i < 4; i++) if (fstmts[i] == ready) idx = i;
            REQUIRE(idx >= 0, "15b: unknown ready stmt");
            int rc = db_step(ready);
            if (rc == DB_WAIT_IO) {
                wait_io_seen++;
            } else if (rc == DB_ROW) {
                REQUIRE(strcmp(db_column_text(ready, 0), "fiber_sync_ok") == 0,
                        "15b: woken fiber row mismatch");
                got_row[idx] = 1;
                int rc2 = db_step(ready);
                if (rc2 == DB_DONE) done_cnt++;
                else if (rc2 == DB_WAIT_IO) wait_io_seen++;
                else REQUIRE(0, "15b: unexpected rc2=%d", rc2);
            } else if (rc == DB_DONE) {
                done_cnt++;
            } else {
                REQUIRE(0, "15b: unexpected woken rc=%d", rc);
            }
        }
    }
    REQUIRE(done_cnt == 4, "15b: expected all 4 async fibers done, got %d", done_cnt);
    for (int i = 0; i < 4; i++) {
        REQUIRE(got_row[i] == 1, "15b: fiber %d did not observe fiber_sync_ok", i);
        db_finalize(fstmts[i]); fstmts[i] = NULL;
    }

    pthread_mutex_lock(&srv.mu);
    uint64_t final_304 = srv.not_modified_304;
    uint64_t final_bad = srv.bad_auth_reqs;
    pthread_mutex_unlock(&srv.mu);
    REQUIRE(final_bad == 0, "15: final bad_auth=%" PRIu64, final_bad);

    printf("    [INFO] Test 15 (HTTP/1.1 SigV4): http_304=%" PRIu64 " | fiber_wait_io=%d | bad_auth=0\n",
           final_304, wait_io_seen);

    s3_server_stop(&srv);
    ok = 1;
fail:
    for (int i = 0; i < 4; i++) if (fstmts[i]) db_finalize(fstmts[i]);
    if (cB) db_conn_close(cB);
    if (cA) db_conn_close(cA);
    if (worker) db_worker_destroy(worker);
    if (engB) db_engine_close(engB);
    if (engA) db_engine_close(engA);
    s3_server_stop(&srv);
    return ok;
}

/* =========================================================================
 * Test 16: S3 Correctness Regressions (db_conn_close DB_BUSY, CSPRNG seg-ids
 *          + S3 DDL sync, single-worker fiber follower cancel, max_stale err)
 * ========================================================================= */

static int test_16_s3_correctness_regressions(void) {
    int ok = 0;
    HttpS3Server srv;
    memset(&srv, 0, sizeof(srv));
    db_engine *engA = NULL, *engB = NULL;
    db_conn *cA = NULL, *cB = NULL, *cF1 = NULL, *cF2 = NULL;
    db_worker *worker = NULL;
    db_stmt *st_open = NULL, *s1 = NULL, *s2 = NULL;

    REQUIRE(s3_server_start(&srv) == 0, "16: s3_server_start failed");

    char uri[512];
    snprintf(uri, sizeof(uri),
             "s3://test-bucket/cfix16?endpoint=http://127.0.0.1:%d&access_key=AKIAEXAMPLE&secret_key=SECRETKEY123&region=us-east-1&max_stale_ms=0",
             srv.port);
    int oflags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_PRIVATECACHE;
    REQUIRE(db_engine_open(uri, oflags, &engA) == DB_OK, "16: open engA failed");
    REQUIRE(db_engine_open(uri, oflags, &engB) == DB_OK, "16: open engB failed");
    REQUIRE(db_conn_open(engA, NULL, &cA) == DB_OK, "16: open cA failed");
    REQUIRE(db_conn_open(engB, NULL, &cB) == DB_OK, "16: open cB failed");

    /* 16a: db_conn_close with open unfinalized statement MUST return DB_BUSY (no UAF!) */
    REQUIRE(conn_exec_ok(cA, "CREATE TABLE t(id INTEGER PRIMARY KEY, pad TEXT)"), "16a: create failed");
    REQUIRE(db_prepare(cA, "SELECT id FROM t", -1, &st_open, NULL) == DB_OK, "16a: prepare failed");
    int crc = db_conn_close(cA);
    REQUIRE(crc == SQLITE_BUSY, "16a: expected SQLITE_BUSY closing conn with open stmt, got %d", crc);
    REQUIRE(db_finalize(st_open) == DB_OK, "16a: finalize failed");
    st_open = NULL;
    REQUIRE(db_conn_close(cA) == DB_OK, "16a: close after finalize failed");
    cA = NULL;
    REQUIRE(db_conn_open(engA, NULL, &cA) == DB_OK, "16a: reopen cA failed");

    /* 16b: Independent engines write large multi-page commits + autocommit DDL with CSPRNG seg-ids */
    REQUIRE(conn_exec_ok(cA, "BEGIN"), "16b: A begin");
    for (int i = 1; i <= 80; i++) {
        char sql[256];
        snprintf(sql, sizeof(sql), "INSERT INTO t VALUES(%d, 'nodeA_%04d_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa')", i, i);
        REQUIRE(conn_exec_ok(cA, sql), "16b: A ins %d", i);
    }
    REQUIRE(conn_exec_ok(cA, "COMMIT"), "16b: A commit");

    REQUIRE(conn_exec_ok(cB, "BEGIN"), "16b: B begin");
    for (int i = 1001; i <= 1080; i++) {
        char sql[256];
        snprintf(sql, sizeof(sql), "INSERT INTO t VALUES(%d, 'nodeB_%04d_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb')", i, i);
        REQUIRE(conn_exec_ok(cB, sql), "16b: B ins %d", i);
    }
    REQUIRE(conn_exec_ok(cB, "COMMIT"), "16b: B commit");

    /* S3 autocommit DDL (ADD COLUMN + RENAME TABLE) on A immediately visible on B via max_stale_ms=0 */
    REQUIRE(conn_exec_ok(cA, "ALTER TABLE t ADD COLUMN tag TEXT DEFAULT 'ok'"), "16b: A alter add col");
    REQUIRE(conn_exec_ok(cA, "ALTER TABLE t RENAME TO t2"), "16b: A rename table");
    int64_t cntB = -1;
    REQUIRE(conn_query_i64(cB, "SELECT COUNT(*) FROM t2 WHERE tag = 'ok'", &cntB) && cntB == 160,
            "16b: B expected 160 rows in renamed t2, got %" PRId64, cntB);

    /* 16c: Single async db_worker running 2 concurrent write fibers with linger_ms=25;
     *      cancel follower while parked in DB_WAIT_IO -> ZERO deadlock & leader commits cleanly! */
    REQUIRE(db_engine_set_commit_policy(engA, 25, 0, 0) == DB_OK, "16c: set linger=25");
    worker = db_worker_create_async(0, 0);
    REQUIRE(worker != NULL, "16c: create worker");
    REQUIRE(db_conn_open(engA, worker, &cF1) == DB_OK, "16c: open cF1");
    REQUIRE(db_conn_open(engA, worker, &cF2) == DB_OK, "16c: open cF2");
    REQUIRE(db_prepare(cF1, "INSERT INTO t2(id, pad) VALUES(5001, 'fiber_leader')", -1, &s1, NULL) == DB_OK, "16c: prep s1");
    REQUIRE(db_prepare(cF2, "INSERT INTO t2(id, pad) VALUES(5002, 'fiber_follower')", -1, &s2, NULL) == DB_OK, "16c: prep s2");

    int r1 = db_step(s1);
    int r2 = db_step(s2);
    REQUIRE(r1 == DB_WAIT_IO || r1 == DB_DONE, "16c: s1 initial rc=%d", r1);
    REQUIRE(r2 == DB_WAIT_IO || r2 == DB_DONE, "16c: s2 initial rc=%d", r2);
    /* Cancel follower s2 (even if parked in DB_WAIT_IO on the same single worker as s1!) */
    REQUIRE(db_finalize(s2) == DB_OK, "16c: cancel follower s2");
    s2 = NULL;

    double deadline = now_ms() + 3000.0;
    while (r1 == DB_WAIT_IO && now_ms() < deadline) {
        db_worker_poll(worker, 25);
        db_stmt *ready = NULL;
        while ((ready = db_worker_next_ready(worker)) != NULL) {
            if (ready == s1) r1 = db_step(s1);
        }
    }
    REQUIRE(r1 == DB_DONE, "16c: leader fiber s1 must finish DB_DONE (got %d)", r1);
    REQUIRE(db_finalize(s1) == DB_OK, "16c: finalize s1");
    s1 = NULL;
    REQUIRE(db_conn_close(cF2) == DB_OK, "16c: close cF2"); cF2 = NULL;
    REQUIRE(db_conn_close(cF1) == DB_OK, "16c: close cF1"); cF1 = NULL;
    db_worker_destroy(worker); worker = NULL;

    REQUIRE(db_engine_set_commit_policy(engA, 0, 0, 0) == DB_OK, "16c: reset linger=0");
    REQUIRE(conn_query_i64(cB, "SELECT COUNT(*) FROM t2 WHERE id = 5001", &cntB) && cntB == 1,
            "16c: B sees leader fiber row 5001");

    /* 16d: max_stale_ms=0 MUST propagate sync I/O failure when S3 endpoint goes down (no silent stale read!) */
    s3_server_stop(&srv);
    int64_t dummy = 0;
    REQUIRE(!conn_query_i64(cB, "SELECT COUNT(*) FROM t2", &dummy),
            "16d: read with max_stale_ms=0 must fail closed when S3 server is down!");

    ok = 1;
fail:
    if (st_open) db_finalize(st_open);
    if (s1) db_finalize(s1);
    if (s2) db_finalize(s2);
    if (cF2) db_conn_close(cF2);
    if (cF1) db_conn_close(cF1);
    if (worker) db_worker_destroy(worker);
    if (cB) db_conn_close(cB);
    if (cA) db_conn_close(cA);
    if (engB) db_engine_close(engB);
    if (engA) db_engine_close(engA);
    s3_server_stop(&srv);
    return ok;
}

/* =========================================================================
 * Test 17: HTTP 503 SlowDown & 429 Too Many Requests Jittered Backoff,
 *          Retry-After Handling, Concurrent Bursts & Retry Exhaustion
 * ========================================================================= */

typedef struct ThrottleWriterArg {
    db_engine *eng;
    int        id_base;
    int        count;
    int        ok_commits;
    int        failed;
} ThrottleWriterArg;

static void *throttle_writer_thread(void *arg) {
    ThrottleWriterArg *a = (ThrottleWriterArg *)arg;
    db_conn *c = NULL;
    if (db_conn_open(a->eng, NULL, &c) != DB_OK || !c) {
        a->failed = 1;
        return NULL;
    }
    for (int i = 0; i < a->count; i++) {
        char sql[128];
        snprintf(sql, sizeof(sql), "INSERT INTO th(id, v) VALUES(%d, 'w_%d')",
                 a->id_base + i, a->id_base + i);
        int committed = 0;
        for (int tries = 0; tries < 16; tries++) {
            int rc = db_exec(c, sql, NULL);
            if (rc == DB_OK) {
                committed = 1;
                break;
            }
            if ((rc & 0xff) == SQLITE_BUSY || rc == DB_CONFLICT) {
                continue;
            }
            break;
        }
        if (committed) a->ok_commits++;
        else a->failed++;
    }
    db_conn_close(c);
    return NULL;
}

static int test_17_http_429_503_backoff(void) {
    int ok = 0;
    HttpS3Server srv;
    memset(&srv, 0, sizeof(srv));
    db_engine *engA = NULL, *engB = NULL;
    db_conn *cA = NULL, *cB = NULL;

    REQUIRE(s3_server_start(&srv) == 0, "17: s3_server_start failed");

    char uri[512];
    snprintf(uri, sizeof(uri),
             "s3://test-bucket/th17?endpoint=http://127.0.0.1:%d"
             "&access_key=AKIAEXAMPLE&secret_key=SECRETKEY123&region=us-east-1&max_stale_ms=0",
             srv.port);
    int oflags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_PRIVATECACHE;
    REQUIRE(db_engine_open(uri, oflags, &engA) == DB_OK, "17: open engA failed");
    REQUIRE(db_engine_open(uri, oflags, &engB) == DB_OK, "17: open engB failed");
    REQUIRE(db_conn_open(engA, NULL, &cA) == DB_OK, "17: open cA failed");
    REQUIRE(db_conn_open(engB, NULL, &cB) == DB_OK, "17: open cB failed");

    REQUIRE(conn_exec_ok(cA, "CREATE TABLE th(id INTEGER PRIMARY KEY, v TEXT)"), "17: create failed");

    /* 17a: Transient HTTP 503 SlowDown on PUT_CAS (3x keep-alive) & GET (2x Connection: close) */
    pthread_mutex_lock(&srv.mu);
    srv.inject_throttle_remaining = 3;
    srv.inject_throttle_code = 503;
    srv.inject_throttle_retry_after = -1;
    srv.inject_throttle_put_cas_only = 1;
    srv.inject_throttle_conn_close = 0;
    uint64_t th0 = srv.throttled_responses;
    pthread_mutex_unlock(&srv.mu);

    double t0 = now_ms();
    REQUIRE(conn_exec_ok(cA, "INSERT INTO th VALUES(1, 'after_503_cas')"),
            "17a: PUT_CAS must recover from 3x HTTP 503 SlowDown");
    double dt_503 = now_ms() - t0;

    pthread_mutex_lock(&srv.mu);
    uint64_t th1 = srv.throttled_responses;
    uint64_t bad1 = srv.bad_auth_reqs;
    pthread_mutex_unlock(&srv.mu);
    REQUIRE(th1 - th0 == 3, "17a: expected 3 throttled 503s, got %" PRIu64, th1 - th0);
    REQUIRE(bad1 == 0, "17a: SigV4 failed on 503 retry (bad_auth=%" PRIu64 ")", bad1);
    /* Equal-jitter minimum across attempts 0,1,2 is 25 + 50 + 100 = 175 ms */
    REQUIRE(dt_503 >= 150.0, "17a: expected backoff delay >= 150 ms, got %.1f ms", dt_503);

    /* Throttle GET with Connection: close */
    pthread_mutex_lock(&srv.mu);
    srv.inject_throttle_remaining = 2;
    srv.inject_throttle_code = 503;
    srv.inject_throttle_retry_after = -1;
    srv.inject_throttle_put_cas_only = 0;
    srv.inject_throttle_conn_close = 1;
    pthread_mutex_unlock(&srv.mu);

    char vbuf[64] = {0};
    REQUIRE(conn_query_text(cB, "SELECT v FROM th WHERE id = 1", vbuf, sizeof(vbuf)) &&
            strcmp(vbuf, "after_503_cas") == 0,
            "17a: GET must recover from 2x HTTP 503 with Connection: close (got '%s')", vbuf);
    pthread_mutex_lock(&srv.mu);
    uint64_t th2 = srv.throttled_responses;
    pthread_mutex_unlock(&srv.mu);
    REQUIRE(th2 - th1 == 2, "17a: expected 2 throttled GET 503s, got %" PRIu64, th2 - th1);

    /* 17b: HTTP 429 Too Many Requests with Retry-After: 1 must honor server hint */
    pthread_mutex_lock(&srv.mu);
    srv.inject_throttle_remaining = 1;
    srv.inject_throttle_code = 429;
    srv.inject_throttle_retry_after = 1;
    srv.inject_throttle_put_cas_only = 1;
    srv.inject_throttle_conn_close = 0;
    pthread_mutex_unlock(&srv.mu);

    double t_ra0 = now_ms();
    REQUIRE(conn_exec_ok(cA, "INSERT INTO th VALUES(2, 'after_429_ra')"),
            "17b: PUT_CAS must recover from HTTP 429 + Retry-After: 1");
    double dt_ra = now_ms() - t_ra0;
    REQUIRE(dt_ra >= 950.0, "17b: Retry-After: 1 not honored (elapsed %.1f ms)", dt_ra);
    REQUIRE(conn_query_text(cB, "SELECT v FROM th WHERE id = 2", vbuf, sizeof(vbuf)) &&
            strcmp(vbuf, "after_429_ra") == 0,
            "17b: B did not observe row 2 after 429 recovery");

    /* 17c: Concurrent 2-node write burst under transient 503 SlowDown on PUT_CAS */
    pthread_mutex_lock(&srv.mu);
    srv.inject_throttle_remaining = 4;
    srv.inject_throttle_code = 503;
    srv.inject_throttle_retry_after = -1;
    srv.inject_throttle_put_cas_only = 1;
    srv.inject_throttle_conn_close = 0;
    pthread_mutex_unlock(&srv.mu);

    ThrottleWriterArg wa = { engA, 100, 5, 0, 0 };
    ThrottleWriterArg wb = { engB, 200, 5, 0, 0 };
    pthread_t ta, tb;
    REQUIRE(pthread_create(&ta, NULL, throttle_writer_thread, &wa) == 0, "17c: create ta");
    REQUIRE(pthread_create(&tb, NULL, throttle_writer_thread, &wb) == 0, "17c: create tb");
    pthread_join(ta, NULL);
    pthread_join(tb, NULL);
    REQUIRE(wa.failed == 0 && wa.ok_commits == 5,
            "17c: writer A ok=%d failed=%d", wa.ok_commits, wa.failed);
    REQUIRE(wb.failed == 0 && wb.ok_commits == 5,
            "17c: writer B ok=%d failed=%d", wb.ok_commits, wb.failed);

    int64_t total_rows = -1;
    REQUIRE(conn_query_i64(cA, "SELECT COUNT(*) FROM th", &total_rows) && total_rows == 12,
            "17c: expected 12 total rows, got %" PRId64, total_rows);

    /* 17d: Persistent 429 (> max retries) must fail cleanly after 1 + 6 = 7 attempts */
    pthread_mutex_lock(&srv.mu);
    srv.inject_throttle_remaining = 20;
    srv.inject_throttle_code = 429;
    srv.inject_throttle_retry_after = -1;
    srv.inject_throttle_put_cas_only = 1;
    srv.inject_throttle_conn_close = 0;
    uint64_t th_ex0 = srv.throttled_responses;
    pthread_mutex_unlock(&srv.mu);

    int ex_rc = db_exec(cA, "INSERT INTO th VALUES(999, 'must_fail')", NULL);
    REQUIRE(ex_rc != DB_OK, "17d: persistent 429 must fail after exhausting retries");

    pthread_mutex_lock(&srv.mu);
    uint64_t th_ex1 = srv.throttled_responses;
    uint64_t final_bad = srv.bad_auth_reqs;
    srv.inject_throttle_remaining = 0;
    pthread_mutex_unlock(&srv.mu);

    REQUIRE(th_ex1 - th_ex0 == 7,
            "17d: expected exactly 7 attempts (1 initial + 6 retries), got %" PRIu64,
            th_ex1 - th_ex0);
    REQUIRE(final_bad == 0, "17: final bad_auth=%" PRIu64, final_bad);

    printf("    [INFO] Test 17 (429/503 backoff): 3x503=%.1fms | 429+RA(1s)=%.1fms | total_throttled=%" PRIu64 " | bad_auth=0\n",
           dt_503, dt_ra, th_ex1);

    ok = 1;
fail:
    if (cB) db_conn_close(cB);
    if (cA) db_conn_close(cA);
    if (engB) db_engine_close(engB);
    if (engA) db_engine_close(engA);
    s3_server_stop(&srv);
    return ok;
}

/* =========================================================================
 * Test 18: Clustered WITHOUT ROWID — Zero-SSI Disjoint Concurrency,
 *          Tier-1 1-PUT Inline Deltas, 412 CAS Retry & Range Locality
 * ========================================================================= */

typedef struct WrWorkerArg {
    db_engine *eng;
    int tid;
    int ops;
    int ok;
    int app_retries;
} WrWorkerArg;

static int wr_exec_cas_retry(db_conn *c, const char *sql, int *retries) {
    for (int a = 0; a < 64; a++) {
        int rc = db_exec(c, sql, NULL);
        if (rc == DB_OK) return DB_OK;
        if (rc == DB_CONFLICT) {
            (*retries)++;
            continue;
        }
        return rc;
    }
    return DB_CONFLICT;
}

static void *wr_disjoint_worker(void *arg) {
    WrWorkerArg *a = (WrWorkerArg *)arg;
    db_conn *c = NULL;
    if (db_conn_open(a->eng, NULL, &c) != DB_OK) return NULL;
    int ok = 1;
    for (int i = 0; i < a->ops; i++) {
        char sql[256];
        /* Disjoint PK namespace per thread: org = 't<tid>' */
        snprintf(sql, sizeof(sql),
                 "INSERT INTO wr_kv VALUES('t%d', %d, 'v_%d_%d', %d)",
                 a->tid, i, a->tid, i, a->tid * 1000 + i);
        if (wr_exec_cas_retry(c, sql, &a->app_retries) != DB_OK) { ok = 0; break; }

        snprintf(sql, sizeof(sql),
                 "INSERT INTO wr_kv VALUES('t%d', %d, 'ups_%d_%d', %d) "
                 "ON CONFLICT(org, id) DO UPDATE SET val=excluded.val, score=excluded.score",
                 a->tid, i, a->tid, i, a->tid * 1000 + i + 1);
        if (wr_exec_cas_retry(c, sql, &a->app_retries) != DB_OK) { ok = 0; break; }
    }
    /* Delete every 4th row in this thread's namespace */
    if (ok) {
        for (int i = 0; i < a->ops; i += 4) {
            char sql[128];
            snprintf(sql, sizeof(sql), "DELETE FROM wr_kv WHERE org='t%d' AND id=%d", a->tid, i);
            if (wr_exec_cas_retry(c, sql, &a->app_retries) != DB_OK) { ok = 0; break; }
        }
    }
    db_conn_close(c);
    a->ok = ok;
    return NULL;
}

static int test_18_without_rowid_clustered_concurrency_and_tier1(void) {
    int ok = 0;
    const db_object_store_ops *ops = NULL;
    void *mem = NULL;
    db_engine *engA = NULL, *engB = NULL, *engRe = NULL, *engLoc = NULL, *engLocRe = NULL;
    db_conn *cA = NULL, *cB = NULL, *cRe = NULL, *cLoc = NULL, *cLocRe = NULL;

    mem = db_object_store_mem_create(0, &ops);
    REQUIRE(mem != NULL && ops != NULL, "18: mem store create failed");

    /* 18a: Tier-1 1-PUT inline meta/head deltas (kind 4 kbtree-put-val) on WITHOUT ROWID */
    REQUIRE(db_engine_open_object("wr_t18", ops, mem, 0, NULL, 0, 16, 0, &engA) == DB_OK, "18a: open engA");
    REQUIRE(db_conn_open(engA, NULL, &cA) == DB_OK, "18a: conn cA");
    REQUIRE(conn_exec_ok(cA,
        "CREATE TABLE wr_kv(org TEXT, id INT, val TEXT, score INT, PRIMARY KEY(org, id)) WITHOUT ROWID;"
        "CREATE INDEX idx_wr_score ON wr_kv(score);"),
        "18a: create WITHOUT ROWID table + secondary index");

    db_obj_stats os0, os1;
    REQUIRE(db_engine_obj_stats(engA, &os0) == DB_OK, "18a: obj_stats 0");

    for (int i = 1; i <= 12; i++) {
        char sql[128];
        snprintf(sql, sizeof(sql), "INSERT INTO wr_kv VALUES('seed', %d, 's%d', %d)", i, i, i * 10);
        REQUIRE(conn_exec_ok(cA, sql), "18a: insert %d", i);
    }
    REQUIRE(conn_exec_ok(cA, "UPDATE wr_kv SET score = 999 WHERE org='seed' AND id=5"), "18a: upd 5");
    REQUIRE(conn_exec_ok(cA, "INSERT INTO wr_kv VALUES('seed', 10, 'ups10', 888) "
                             "ON CONFLICT(org, id) DO UPDATE SET val=excluded.val, score=excluded.score"), "18a: upsert 10");
    REQUIRE(conn_exec_ok(cA, "DELETE FROM wr_kv WHERE org='seed' AND id=3"), "18a: del 3");

    REQUIRE(db_engine_obj_stats(engA, &os1) == DB_OK, "18a: obj_stats 1");
    uint64_t seg_puts = os1.puts - os0.puts;
    uint64_t cas_puts = os1.cas_puts - os0.cas_puts;
    REQUIRE(seg_puts == 0, "18a: expected ZERO segment PUTs for 15 WITHOUT ROWID inline commits, got %" PRIu64, seg_puts);
    REQUIRE(cas_puts == 15, "18a: expected 15 CAS PUTs for 15 inline commits, got %" PRIu64, cas_puts);

    /* Cold reopen verifies inline delta replay for clustered PK + secondary index */
    REQUIRE(db_engine_open_object("wr_t18", ops, mem, 0, NULL, 0, 16, 0, &engRe) == DB_OK, "18a: reopen engRe");
    REQUIRE(db_conn_open(engRe, NULL, &cRe) == DB_OK, "18a: conn cRe");
    int64_t cnt = -1, hi = -1;
    char vbuf[64] = {0}, ic[64] = {0};
    REQUIRE(conn_query_i64(cRe, "SELECT COUNT(*) FROM wr_kv", &cnt) && cnt == 11,
            "18a: reopen count expected 11, got %" PRId64, cnt);
    REQUIRE(conn_query_i64(cRe, "SELECT COUNT(*) FROM wr_kv WHERE score >= 100", &hi) && hi == 4,
            "18a: reopen sec-idx score>=100 expected 4, got %" PRId64, hi);
    REQUIRE(conn_query_text(cRe, "SELECT val FROM wr_kv WHERE org='seed' AND id=10", vbuf, sizeof(vbuf)) &&
            strcmp(vbuf, "ups10") == 0, "18a: reopen upsert value mismatch: %s", vbuf);
    REQUIRE(conn_query_text(cRe, "PRAGMA integrity_check", ic, sizeof(ic)) && strcmp(ic, "ok") == 0,
            "18a: reopen integrity_check failed: %s", ic);
    db_conn_close(cRe); cRe = NULL;
    db_engine_close(engRe); engRe = NULL;

    /* 18b: Two independent engines on same snapshot: overlapping disjoint-PK INSERT/UPDATE/UPSERT/DELETE -> 0 SSI conflicts! */
    REQUIRE(db_engine_open_object("wr_t18", ops, mem, 0, NULL, 0, 16, 0, &engB) == DB_OK, "18b: open engB");
    REQUIRE(db_conn_open(engB, NULL, &cB) == DB_OK, "18b: conn cB");

    db_obj_mem_stats ms0, ms1;
    db_object_store_mem_get_stats(mem, &ms0);

    REQUIRE(db_begin(cA, DB_READ_WRITE) == DB_OK, "18b: begin cA");
    REQUIRE(db_begin(cB, DB_READ_WRITE) == DB_OK, "18b: begin cB");
    REQUIRE(conn_exec_ok(cA,
        "INSERT INTO wr_kv VALUES('nodeA', 1, 'a1', 101), ('nodeA', 2, 'a2', 102);"
        "UPDATE wr_kv SET val='a1_u' WHERE org='nodeA' AND id=1;"
        "DELETE FROM wr_kv WHERE org='nodeA' AND id=2;"), "18b: cA disjoint writes");
    REQUIRE(conn_exec_ok(cB,
        "INSERT INTO wr_kv VALUES('nodeB', 1, 'b1', 201), ('nodeB', 2, 'b2', 202);"
        "REPLACE INTO wr_kv VALUES('nodeB', 1, 'b1_r', 211);"
        "DELETE FROM wr_kv WHERE org='nodeB' AND id=2;"), "18b: cB disjoint writes");
    REQUIRE(db_commit(cA) == DB_OK, "18b: commit cA");
    REQUIRE(db_commit(cB) == DB_OK,
            "18b: disjoint-PK WITHOUT ROWID commit on stale nodeB MUST succeed with 0 SSI conflicts (%s)", db_errmsg(cB));

    /* Deterministic overlapping disjoint UPSERT on engA vs engB! */
    REQUIRE(db_engine_sync_remote(engA, NULL) == DB_OK, "18b2: sync A");
    REQUIRE(db_engine_sync_remote(engB, NULL) == DB_OK, "18b2: sync B");
    REQUIRE(db_begin(cA, DB_READ_WRITE) == DB_OK && db_begin(cB, DB_READ_WRITE) == DB_OK, "18b2: begin");
    REQUIRE(conn_exec_ok(cA,
        "INSERT INTO wr_kv VALUES('nodeA', 1, 'a1_ups', 105) "
        "ON CONFLICT(org, id) DO UPDATE SET val=excluded.val, score=excluded.score"), "18b2: upsert A");
    REQUIRE(conn_exec_ok(cB,
        "INSERT INTO wr_kv VALUES('nodeB', 1, 'b1_ups', 215) "
        "ON CONFLICT(org, id) DO UPDATE SET val=excluded.val, score=excluded.score"), "18b2: upsert B");
    REQUIRE(db_commit(cA) == DB_OK, "18b2: commit A");
    REQUIRE(db_commit(cB) == DB_OK, "18b2: disjoint UPSERT B MUST succeed with 0 SSI conflicts (%s)", db_errmsg(cB));

    db_object_store_mem_get_stats(mem, &ms1);
    REQUIRE(ms1.cas_conflicts > ms0.cas_conflicts,
            "18b: expected 412 CAS retry on stale engB (before=%" PRIu64 " after=%" PRIu64 ")",
            ms0.cas_conflicts, ms1.cas_conflicts);

    /* Same-PK concurrent conflict MUST still abort loser with DB_CONFLICT! */
    REQUIRE(db_engine_sync_remote(engA, NULL) == DB_OK, "18b: sync A");
    REQUIRE(db_engine_sync_remote(engB, NULL) == DB_OK, "18b: sync B");
    REQUIRE(db_begin(cA, DB_READ_WRITE) == DB_OK && db_begin(cB, DB_READ_WRITE) == DB_OK, "18b: begin same-pk");
    REQUIRE(conn_query_text(cA, "SELECT val FROM wr_kv WHERE org='nodeA' AND id=1", vbuf, sizeof(vbuf)), "18b: read A");
    REQUIRE(conn_query_text(cB, "SELECT val FROM wr_kv WHERE org='nodeA' AND id=1", vbuf, sizeof(vbuf)), "18b: read B");
    REQUIRE(conn_exec_ok(cA, "UPDATE wr_kv SET val='win_A' WHERE org='nodeA' AND id=1"), "18b: upd A");
    REQUIRE(conn_exec_ok(cB, "UPDATE wr_kv SET val='lose_B' WHERE org='nodeA' AND id=1"), "18b: upd B");
    REQUIRE(db_commit(cA) == DB_OK, "18b: commit winner A");
    int c_rc = db_commit(cB);
    REQUIRE(c_rc == DB_CONFLICT, "18b: same-PK concurrent update MUST return DB_CONFLICT, got %d", c_rc);
    REQUIRE(db_rollback(cB) == DB_OK, "18b: rollback loser B");

    /* 18c: 4 concurrent threads across 2 engines writing disjoint WITHOUT ROWID PK ranges -> 0 SSI conflicts */
    db_stats stA0 = {0}, stB0 = {0}, stA1 = {0}, stB1 = {0};
    REQUIRE(db_engine_stats(engA, &stA0) == DB_OK && db_engine_stats(engB, &stB0) == DB_OK, "18c: stats before");

    pthread_t th[4];
    WrWorkerArg args[4];
    int created = 0;
    for (int t = 0; t < 4; t++) {
        args[t].eng = (t < 2) ? engA : engB;
        args[t].tid = t;
        args[t].ops = 16;
        args[t].ok = 0;
        args[t].app_retries = 0;
        if (pthread_create(&th[t], NULL, wr_disjoint_worker, &args[t]) != 0) break;
        created++;
    }
    for (int t = 0; t < created; t++) pthread_join(th[t], NULL);
    REQUIRE(created == 4, "18c: expected 4 threads created, got %d", created);
    int total_app_retries = 0;
    for (int t = 0; t < 4; t++) {
        total_app_retries += args[t].app_retries;
        REQUIRE(args[t].ok == 1, "18c: thread %d failed (app_retries=%d)", t, args[t].app_retries);
    }
    REQUIRE(db_engine_stats(engA, &stA1) == DB_OK && db_engine_stats(engB, &stB1) == DB_OK, "18c: stats after");
    uint64_t total_ssi = (stA1.conflicts - stA0.conflicts) + (stB1.conflicts - stB0.conflicts);
    REQUIRE(total_ssi == 0,
            "18c: expected ZERO engine SSI conflicts across 4 disjoint WITHOUT ROWID threads, got %" PRIu64, total_ssi);

    /* Cold reopen verifies exact count (11 seed + 2 nodeA/B + 4 * 12 surviving = 61) & integrity */
    REQUIRE(db_engine_open_object("wr_t18", ops, mem, 0, NULL, 0, 16, 0, &engRe) == DB_OK, "18c: reopen");
    REQUIRE(db_conn_open(engRe, NULL, &cRe) == DB_OK, "18c: conn reopen");
    REQUIRE(conn_query_i64(cRe, "SELECT COUNT(*) FROM wr_kv", &cnt) && cnt == 61,
            "18c: expected 61 rows after 4-thread concurrent writes, got %" PRId64, cnt);
    REQUIRE(conn_query_text(cRe, "SELECT val FROM wr_kv WHERE org='nodeA' AND id=1", vbuf, sizeof(vbuf)) &&
            strcmp(vbuf, "win_A") == 0, "18c: nodeA winner value mismatch: %s", vbuf);
    REQUIRE(conn_query_text(cRe, "PRAGMA integrity_check", ic, sizeof(ic)) && strcmp(ic, "ok") == 0,
            "18c: final integrity_check failed: %s", ic);
    db_conn_close(cRe); cRe = NULL;
    db_engine_close(engRe); engRe = NULL;

    /* 18d: Clustered Range GET locality on cold reopen (1,500 rows across 15 orgs -> scan 1 org) */
    REQUIRE(db_engine_open_object("wr_loc", ops, mem, 0, NULL, 0, 16, 0, &engLoc) == DB_OK, "18d: open engLoc");
    REQUIRE(db_conn_open(engLoc, NULL, &cLoc) == DB_OK, "18d: conn cLoc");
    REQUIRE(conn_exec_ok(cLoc,
        "CREATE TABLE logs(org TEXT, seq INT, body TEXT, PRIMARY KEY(org, seq)) WITHOUT ROWID;"), "18d: create logs");
    REQUIRE(db_begin(cLoc, DB_READ_WRITE) == DB_OK, "18d: begin bulk");
    for (int o = 0; o < 15; o++) {
        for (int s = 0; s < 100; s++) {
            char sql[256];
            snprintf(sql, sizeof(sql),
                     "INSERT INTO logs VALUES('org_%02d', %d, 'payload_%02d_%03d_0123456789abcdef0123456789abcdef')",
                     o, s, o, s);
            REQUIRE(conn_exec_ok(cLoc, sql), "18d: insert %d/%d", o, s);
        }
    }
    REQUIRE(db_commit(cLoc) == DB_OK, "18d: commit bulk");
    db_conn_close(cLoc); cLoc = NULL;
    db_engine_close(engLoc); engLoc = NULL;

    /* Cold reopen with fresh empty cache: scan a single org's 100 clustered rows */
    REQUIRE(db_engine_open_object("wr_loc", ops, mem, 0, NULL, 0, 16, 0, &engLocRe) == DB_OK, "18d: cold reopen");
    REQUIRE(db_conn_open(engLocRe, NULL, &cLocRe) == DB_OK, "18d: conn cold");
    db_obj_stats ls0, ls1;
    REQUIRE(db_engine_obj_stats(engLocRe, &ls0) == DB_OK, "18d: stats before scan");
    int64_t lcnt = -1, lsum = -1;
    REQUIRE(conn_query_i64(cLocRe, "SELECT COUNT(*) FROM logs WHERE org='org_07'", &lcnt) && lcnt == 100,
            "18d: org_07 count expected 100, got %" PRId64, lcnt);
    REQUIRE(conn_query_i64(cLocRe, "SELECT SUM(seq) FROM logs WHERE org='org_07'", &lsum) && lsum == 4950,
            "18d: org_07 sum expected 4950, got %" PRId64, lsum);
    REQUIRE(db_engine_obj_stats(engLocRe, &ls1) == DB_OK, "18d: stats after scan");
    uint64_t range_gets = ls1.gets - ls0.gets;
    REQUIRE(range_gets <= 8,
            "18d: clustered 100-row PK range scan should fetch <= 8 pages on cold open, got %" PRIu64, range_gets);

    printf("    [INFO] Test 18 (WITHOUT ROWID): inline seg_puts=%" PRIu64 " cas_puts=%" PRIu64
           " | 4-thread disjoint ssi_conflicts=%" PRIu64 " (cas_retries=%d) | cold 100-row PK range GETs=%" PRIu64 "\n",
           seg_puts, cas_puts, total_ssi, total_app_retries, range_gets);

    ok = 1;
fail:
    if (cLocRe) db_conn_close(cLocRe);
    if (engLocRe) db_engine_close(engLocRe);
    if (cLoc) db_conn_close(cLoc);
    if (engLoc) db_engine_close(engLoc);
    if (cRe) db_conn_close(cRe);
    if (engRe) db_engine_close(engRe);
    if (cB) db_conn_close(cB);
    if (cA) db_conn_close(cA);
    if (engB) db_engine_close(engB);
    if (engA) db_engine_close(engA);
    if (mem) db_object_store_mem_destroy(mem);
    return ok;
}

/* =========================================================================
 * Main Entry Point
 * ========================================================================= */

typedef struct TestCase {
    const char *name;
    int (*fn)(void);
} TestCase;

int main(void) {
    signal(SIGPIPE, SIG_IGN);

    static const TestCase tests[] = {
        { "Test 1: Basic SQL CRUD, Indexes, Joins, Aggregates & Cold Reopen", test_1_crud_and_reopen },
        { "Test 2: Concurrent Page-Fault Multiplexing Throughput (1 OS Thread)", test_2_fiber_multiplexing },
        { "Test 3: Single-Flight Coalescing on Hot Contended Cold Page", test_3_single_flight_coalescing },
        { "Test 4: Tier-2 Immutable Local Disk Cache", test_4_tier2_disk_cache },
        { "Test 5: Multi-Node Optimistic ETag CAS & SSI Conflict Resolution", test_5_cas_and_ssi },
        { "Test 6: Compaction & Snapshot-Safe Segment GC", test_6_compaction_and_gc },
        { "Test 7: Early db_reset / db_finalize While Parked in DB_WAIT_IO", test_7_early_cancel_parked },
        { "Test 8: Real Loopback HTTP/1.1 S3 Server + SigV4 + s3:// URI", test_8_real_http_s3_server },
        { "Test 9: Tier 1 Inline meta/head Delta 1-PUT Commits & Auto-Fold", test_9_inline_delta_and_autofold },
        { "Test 10: Tier 2 Multi-Thread & Multi-Fiber Group Commit (+ linger_ms + 412 SSI)", test_10_group_commit_threads_fibers_412 },
        { "Test 11: Tier 3 Opt-In Deferred Single-Writer Flush (URI + Policy + Close)", test_11_deferred_flush_single_writer },
        { "Test 12: Real Loopback HTTP/1.1 SigV4 S3 Server — All Three Commit Tiers", test_12_http_s3_commit_tiers },
        { "Test 13: Conditional GET (304), ETag Notify, Callbacks & Zero-GET Push Fan-Out", test_13_conditional_etag_notify_and_fanout },
        { "Test 14: Sync Policies (max_stale_ms, sync_ms Poller, URI & PRAGMAs)", test_14_sync_policies_and_pragmas },
        { "Test 15: Real Loopback HTTP/1.1 SigV4 — HTTP 304, Multi-Writer Auto-Fresh & Fiber Sync", test_15_http_304_and_fiber_sync },
        { "Test 16: S3 Correctness Regressions (DB_BUSY close, CSPRNG+DDL sync, fiber cancel, max_stale err)", test_16_s3_correctness_regressions },
        { "Test 17: HTTP 429/503 Jittered Backoff, Retry-After, Concurrent Bursts & Retry Exhaustion", test_17_http_429_503_backoff },
        { "Test 18: Clustered WITHOUT ROWID — Zero-SSI Disjoint Concurrency, Tier-1 Inline Deltas & Locality", test_18_without_rowid_clustered_concurrency_and_tier1 },
    };

    size_t n = sizeof(tests) / sizeof(tests[0]);
    printf("=== MVCC SQLite S3 / Object-Storage Native C Test Suite (%zu tests) ===\n", n);

    for (size_t i = 0; i < n; i++) {
        double t0 = now_ms();
        int pass = tests[i].fn();
        double dt = now_ms() - t0;
        if (pass) {
            g_tests_passed++;
            printf("[PASS] %s (%.1f ms)\n", tests[i].name, dt);
        } else {
            g_tests_failed++;
            printf("[FAIL] %s (%.1f ms)\n", tests[i].name, dt);
        }
        fflush(stdout);
    }

    printf("\nSummary: %d passed, %d failed\n", g_tests_passed, g_tests_failed);
    return g_tests_failed == 0 ? 0 : 1;
}
