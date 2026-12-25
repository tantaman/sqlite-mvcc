/*
 * test_multiprocess.c — Real OS Multi-Process (`fork()` / `SIGKILL`) &
 *                       Bigger-Than-RAM Tiny-Cache (`PRAGMA cache_size = 16`)
 *                       Verification Suite for Path B CoW MVCC SQLite.
 *
 * Scenarios:
 *   1. Multi-Process Concurrent Readers + Writers (4 readers + 2 writers via fork())
 *   2. Cross-Process MVCC Snapshot Isolation & Epoch-Gated Page Protection (fork())
 *   3. Cross-Process Serializable Snapshot Isolation (SSI) Write-Skew (fork())
 *   4. Cross-Process DDL Visibility & Zero-Rebuild Reopen (fork())
 *   5. Dead-Process SIGKILL Reader Recovery (fork() + kill(SIGKILL) + ESRCH reclaim)
 *   6. Bigger-Than-RAM Tiny-Cache Stress Test (PRAGMA cache_size = 16 = 64 KiB on >2 MiB DB
 *      + 10 KiB overflow blobs + shrink_memory + reopen verification)
 *   7. SHM 254-Slot Exhaustion Fail-Closed & Sticky TLS Slot Cap (zero unpinned reads)
 *   8. Cross-Process RESET / PROMOTE BRANCH Fencing of Open Transactions (fork())
 *
 * Usage:
 *   ./build/test_multiprocess               # Run all 8 tests
 *   ./build/test_multiprocess --single-proc # Run single-process Tests 6 & 7 (for leaks/ASan)
 */

#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <inttypes.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "mvcc_sqlite.h"

static int g_passed = 0;
static int g_failed = 0;

static void unlink_db(const char *path) {
    if (!path || !path[0]) return;
    (void)unlink(path);
    char side[512];
    snprintf(side, sizeof(side), "%s-shm", path);
    (void)unlink(side);
    snprintf(side, sizeof(side), "%s-wal", path);
    (void)unlink(side);
}

static int pipe_send_byte(int fd, uint8_t b) {
    for (;;) {
        ssize_t w = write(fd, &b, 1);
        if (w == 1) return 0;
        if (w < 0 && errno == EINTR) continue;
        return -1;
    }
}

static int pipe_recv_byte(int fd, uint8_t *out) {
    for (;;) {
        uint8_t b = 0;
        ssize_t r = read(fd, &b, 1);
        if (r == 1) {
            if (out) *out = b;
            return 0;
        }
        if (r < 0 && errno == EINTR) continue;
        return -1;
    }
}

static int exec_sql(sqlite3 *db, const char *sql) {
    char *err = NULL;
    int rc = sqlite3_exec(db, sql, NULL, NULL, &err);
    if (err) sqlite3_free(err);
    return rc;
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
    return (rc == SQLITE_DONE) ? SQLITE_ERROR : rc;
}

static int query_2_i64(sqlite3 *db, const char *sql, int64_t *o0, int64_t *o1) {
    sqlite3_stmt *st = NULL;
    int rc = sqlite3_prepare_v2(db, sql, -1, &st, NULL);
    if (rc != SQLITE_OK) return rc;
    rc = sqlite3_step(st);
    if (rc == SQLITE_ROW) {
        *o0 = sqlite3_column_int64(st, 0);
        *o1 = sqlite3_column_int64(st, 1);
        sqlite3_finalize(st);
        return SQLITE_OK;
    }
    sqlite3_finalize(st);
    return (rc == SQLITE_DONE) ? SQLITE_ERROR : rc;
}

static int query_text(sqlite3 *db, const char *sql, char *buf, size_t cap) {
    sqlite3_stmt *st = NULL;
    int rc = sqlite3_prepare_v2(db, sql, -1, &st, NULL);
    if (rc != SQLITE_OK) return rc;
    rc = sqlite3_step(st);
    if (rc == SQLITE_ROW) {
        const char *txt = (const char *)sqlite3_column_text(st, 0);
        snprintf(buf, cap, "%s", txt ? txt : "");
        sqlite3_finalize(st);
        return SQLITE_OK;
    }
    sqlite3_finalize(st);
    return (rc == SQLITE_DONE) ? SQLITE_ERROR : rc;
}

typedef struct {
    int64_t hits;
    int64_t misses;
    int64_t evictions;
    int64_t resident;
    int64_t capacity;
    int64_t pages_written;
    int64_t pages_recycled;
    int64_t fsyncs;
} PageCacheStats;

static int query_page_cache_stats(sqlite3 *db, PageCacheStats *out) {
    memset(out, 0, sizeof(*out));
    sqlite3_stmt *st = NULL;
    int rc = sqlite3_prepare_v2(db, "PRAGMA page_cache_stats;", -1, &st, NULL);
    if (rc != SQLITE_OK) return rc;
    rc = sqlite3_step(st);
    if (rc == SQLITE_ROW) {
        out->hits           = sqlite3_column_int64(st, 0);
        out->misses         = sqlite3_column_int64(st, 1);
        out->evictions      = sqlite3_column_int64(st, 2);
        out->resident       = sqlite3_column_int64(st, 3);
        out->capacity       = sqlite3_column_int64(st, 4);
        out->pages_written  = sqlite3_column_int64(st, 5);
        out->pages_recycled = sqlite3_column_int64(st, 6);
        out->fsyncs         = sqlite3_column_int64(st, 7);
        sqlite3_finalize(st);
        return SQLITE_OK;
    }
    sqlite3_finalize(st);
    return SQLITE_ERROR;
}

static uint64_t fnv1a_mix(uint64_t h, const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    for (size_t i = 0; i < len; i++) {
        h ^= (uint64_t)p[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static uint64_t fnv1a_i64(uint64_t h, int64_t v) {
    uint64_t u = (uint64_t)v;
    return fnv1a_mix(h, &u, sizeof(u));
}

#define CHECK(cond, fmt, ...) do {                                           \
    if (!(cond)) {                                                           \
        fprintf(stderr, "  [FAIL DETAIL] %s:%d: " fmt "\n",                  \
                __func__, __LINE__, ##__VA_ARGS__);                          \
        ok = 0;                                                              \
        goto cleanup;                                                        \
    }                                                                        \
} while (0)

/* =========================================================================
 * Test 1: Multi-Process Concurrent Readers + Writers (4 readers + 2 writers)
 * ========================================================================= */
static int multiprocess_readers_writers(int normal) {
    int ok = 1;
    char path[256];
    snprintf(path, sizeof(path), "/tmp/mp_test1_%ld.db", (long)getpid());
    unlink_db(path);

    sqlite3 *db = NULL;
    int start_pipe[2] = { -1, -1 };
    int ready_pipe[2] = { -1, -1 };
    pid_t kids[6] = { 0, 0, 0, 0, 0, 0 };
    int nkids = 0;

    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "parent open init failed");
    CHECK(exec_sql(db,
        "CREATE TABLE kv(id INTEGER PRIMARY KEY, v INTEGER, tag TEXT);"
        "CREATE INDEX idx_kv_v ON kv(v);") == SQLITE_OK, "create kv + idx failed");
    CHECK(exec_sql(db, "BEGIN;") == SQLITE_OK, "seed begin failed");
    for (int i = 1; i <= 200; i++) {
        char sql[160];
        snprintf(sql, sizeof(sql), "INSERT INTO kv VALUES (%d, %d, 'init_%03d');", i, i * 10, i);
        CHECK(exec_sql(db, sql) == SQLITE_OK, "seed row %d failed", i);
    }
    CHECK(exec_sql(db, "COMMIT;") == SQLITE_OK, "seed commit failed");
    sqlite3_close(db);
    db = NULL;

    CHECK(pipe(start_pipe) == 0 && pipe(ready_pipe) == 0, "pipe failed");

    /* Fork 2 writer processes */
    for (int w = 0; w < 2; w++) {
        pid_t pid = fork();
        CHECK(pid >= 0, "fork writer %d failed", w);
        if (pid == 0) {
            close(start_pipe[1]);
            close(ready_pipe[0]);
            sqlite3 *cdb = NULL;
            if (sqlite3_open(path, &cdb) != SQLITE_OK) _exit(10);
            if (exec_sql(cdb, normal ? "PRAGMA synchronous=NORMAL" : "PRAGMA synchronous=FULL") != SQLITE_OK) _exit(13);
            if (pipe_send_byte(ready_pipe[1], 1) != 0) _exit(11);
            uint8_t go = 0;
            if (pipe_recv_byte(start_pipe[0], &go) != 0) _exit(12);
            close(start_pipe[0]);
            close(ready_pipe[1]);

            for (int k = 0; k < 40; k++) {
                int upd_id = w * 100 + k + 1;
                int ins_id = 1000 + w * 100 + k;
                int ins_v  = 50000 + w * 100 + k;
                char sql[256];
                if (exec_sql(cdb, "BEGIN;") != SQLITE_OK) _exit(20);
                snprintf(sql, sizeof(sql),
                         "UPDATE kv SET v = v + 1000, tag = 'w%d_%02d' WHERE id = %d;",
                         w, k, upd_id);
                if (exec_sql(cdb, sql) != SQLITE_OK) _exit(21);
                snprintf(sql, sizeof(sql),
                         "INSERT INTO kv VALUES (%d, %d, 'new_w%d_%02d');",
                         ins_id, ins_v, w, k);
                if (exec_sql(cdb, sql) != SQLITE_OK) _exit(22);
                int crc = exec_sql(cdb, "COMMIT;");
                if (crc != SQLITE_OK) {
                    fprintf(stderr, "writer %d commit %d failed rc=%d (%s)\n",
                            w, k, crc, sqlite3_errmsg(cdb));
                    _exit(23);
                }
            }
            sqlite3_close(cdb);
            _exit(0);
        }
        kids[nkids++] = pid;
    }

    /* Fork 4 reader processes */
    for (int r = 0; r < 4; r++) {
        pid_t pid = fork();
        CHECK(pid >= 0, "fork reader %d failed", r);
        if (pid == 0) {
            close(start_pipe[1]);
            close(ready_pipe[0]);
            sqlite3 *cdb = NULL;
            if (sqlite3_open(path, &cdb) != SQLITE_OK) _exit(30);
            if (pipe_send_byte(ready_pipe[1], 1) != 0) _exit(31);
            uint8_t go = 0;
            if (pipe_recv_byte(start_pipe[0], &go) != 0) _exit(32);
            close(start_pipe[0]);
            close(ready_pipe[1]);

            int64_t prev_cnt = 200;
            int64_t prev_idx = 0;
            for (int q = 0; q < 200; q++) {
                int mode = q & 3;
                if (mode == 0) {
                    int64_t cnt = 0;
                    if (query_i64(cdb, "SELECT COUNT(*) FROM kv;", &cnt) != SQLITE_OK) _exit(40);
                    if (cnt < prev_cnt || cnt > 280) _exit(41);
                    prev_cnt = cnt;
                } else if (mode == 1) {
                    int target = 1 + ((r * 37 + q * 13) % 200);
                    char sql[128];
                    snprintf(sql, sizeof(sql), "SELECT v FROM kv WHERE id = %d;", target);
                    int64_t v = 0;
                    if (query_i64(cdb, sql, &v) != SQLITE_OK) _exit(42);
                    if (v != (int64_t)target * 10 && v != (int64_t)target * 10 + 1000) _exit(43);
                } else if (mode == 2) {
                    int lo = 1 + ((r * 19 + q * 7) % 150);
                    char sql[160];
                    snprintf(sql, sizeof(sql),
                             "SELECT COUNT(*), MIN(id) FROM kv WHERE id BETWEEN %d AND %d;",
                             lo, lo + 25);
                    int64_t rc_cnt = 0, mn = 0;
                    if (query_2_i64(cdb, sql, &rc_cnt, &mn) != SQLITE_OK) _exit(44);
                    if (rc_cnt != 26 || mn != lo) _exit(45);
                } else {
                    int64_t ic = 0;
                    if (query_i64(cdb, "SELECT COUNT(*) FROM kv WHERE v >= 50000;", &ic) != SQLITE_OK) _exit(46);
                    if (ic < prev_idx || ic > 80) _exit(47);
                    prev_idx = ic;
                }
            }
            sqlite3_close(cdb);
            _exit(0);
        }
        kids[nkids++] = pid;
    }

    close(start_pipe[0]); start_pipe[0] = -1;
    close(ready_pipe[1]); ready_pipe[1] = -1;
    for (int i = 0; i < 6; i++) {
        uint8_t b = 0;
        CHECK(pipe_recv_byte(ready_pipe[0], &b) == 0, "ready recv %d failed", i);
    }
    for (int i = 0; i < 6; i++) {
        CHECK(pipe_send_byte(start_pipe[1], 1) == 0, "start send %d failed", i);
    }
    close(start_pipe[1]); start_pipe[1] = -1;
    close(ready_pipe[0]); ready_pipe[0] = -1;

    for (int i = 0; i < nkids; i++) {
        int status = 0;
        CHECK(waitpid(kids[i], &status, 0) == kids[i], "waitpid %d failed", i);
        kids[i] = -1;
        CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0,
              "child %d exited abnormally (status=%d, code=%d)",
              i, status, WIFEXITED(status) ? WEXITSTATUS(status) : -1);
    }
    nkids = 0;

    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "parent reopen failed");
    int64_t cnt = 0, sum_v = 0, idx_cnt = 0, idx_sum = 0;
    CHECK(query_2_i64(db, "SELECT COUNT(*), SUM(v) FROM kv;", &cnt, &sum_v) == SQLITE_OK,
          "final count/sum query failed");
    CHECK(query_2_i64(db, "SELECT COUNT(*), SUM(v) FROM kv WHERE v >= 50000;",
                      &idx_cnt, &idx_sum) == SQLITE_OK, "final idx query failed");
    /* Analytical: init=201000, +80*1000=80000, new w0=2000780, new w1=2004780 -> total=4286560 */
    CHECK(cnt == 280, "expected 280 rows, got %" PRId64, cnt);
    CHECK(sum_v == 4286560, "expected SUM(v)=4286560, got %" PRId64, sum_v);
    CHECK(idx_cnt == 80 && idx_sum == 4005560,
          "expected idx_cnt=80 idx_sum=4005560, got %" PRId64 " %" PRId64, idx_cnt, idx_sum);

    printf("  [PASS] Test 1: Multi-Process 4 Readers + 2 Writers, %s (280 rows, SUM=%" PRId64 ", 800 queries, 0 errors)\n",
           normal ? "NORMAL" : "FULL", sum_v);

cleanup:
    for (int i = 0; i < nkids; i++) {
        if (kids[i] > 0) { (void)kill(kids[i], SIGKILL); (void)waitpid(kids[i], NULL, 0); }
    }
    if (start_pipe[0] >= 0) close(start_pipe[0]);
    if (start_pipe[1] >= 0) close(start_pipe[1]);
    if (ready_pipe[0] >= 0) close(ready_pipe[0]);
    if (ready_pipe[1] >= 0) close(ready_pipe[1]);
    if (db) sqlite3_close(db);
    unlink_db(path);
    return ok ? 0 : -1;
}

static int test1_multiprocess_readers_writers(void) {
    /* Repeat the same indexed workload with delta publication and replay. */
    if (multiprocess_readers_writers(0) != 0) return -1;
    return multiprocess_readers_writers(1);
}

/* =========================================================================
 * Test 2: Cross-Process MVCC Snapshot Isolation & Epoch-Gated Page Protection
 * ========================================================================= */
static int test2_cross_process_snapshot_and_recycling(void) {
    int ok = 1;
    char path[256];
    snprintf(path, sizeof(path), "/tmp/mp_test2_%ld.db", (long)getpid());
    unlink_db(path);

    sqlite3 *db = NULL;
    int c2p[2] = { -1, -1 };
    int p2c[2] = { -1, -1 };
    pid_t child = -1;

    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "open init failed");
    CHECK(exec_sql(db,
        "CREATE TABLE t(id INTEGER PRIMARY KEY, val TEXT);"
        "INSERT INTO t VALUES (1, 'v1-initial-payload-0123456789abcdef');") == SQLITE_OK,
        "seed t failed");
    sqlite3_close(db);
    db = NULL;

    CHECK(pipe(c2p) == 0 && pipe(p2c) == 0, "pipe failed");
    child = fork();
    CHECK(child >= 0, "fork failed");

    if (child == 0) {
        close(c2p[0]);
        close(p2c[1]);
        sqlite3 *cdb = NULL;
        if (sqlite3_open(path, &cdb) != SQLITE_OK) _exit(10);
        if (exec_sql(cdb, "BEGIN;") != SQLITE_OK) _exit(11);
        char buf[128] = {0};
        if (query_text(cdb, "SELECT val FROM t WHERE id = 1;", buf, sizeof(buf)) != SQLITE_OK) _exit(12);
        if (strcmp(buf, "v1-initial-payload-0123456789abcdef") != 0) _exit(13);

        /* Signal parent: snapshot v1 is pinned! */
        if (pipe_send_byte(c2p[1], 1) != 0) _exit(14);
        /* Wait for parent to finish 20 updates */
        uint8_t b = 0;
        if (pipe_recv_byte(p2c[0], &b) != 0) _exit(15);

        /* Evict local PageCache so re-read MUST hit disk! */
        if (exec_sql(cdb, "PRAGMA shrink_memory;") != SQLITE_OK) _exit(16);
        buf[0] = '\0';
        if (query_text(cdb, "SELECT val FROM t WHERE id = 1;", buf, sizeof(buf)) != SQLITE_OK) _exit(17);
        if (strcmp(buf, "v1-initial-payload-0123456789abcdef") != 0) {
            fprintf(stderr, "child snapshot corrupted! got '%s'\n", buf);
            _exit(18);
        }

        /* Release snapshot, then verify fresh read sees v21! */
        if (exec_sql(cdb, "COMMIT;") != SQLITE_OK) _exit(19);
        buf[0] = '\0';
        if (query_text(cdb, "SELECT val FROM t WHERE id = 1;", buf, sizeof(buf)) != SQLITE_OK) _exit(20);
        if (strcmp(buf, "v21-updated-payload-0123456789abcdef") != 0) {
            fprintf(stderr, "child post-commit read mismatch! got '%s'\n", buf);
            _exit(21);
        }

        sqlite3_close(cdb);
        (void)pipe_send_byte(c2p[1], 2);
        close(c2p[1]);
        close(p2c[0]);
        _exit(0);
    }

    close(c2p[1]); c2p[1] = -1;
    close(p2c[0]); p2c[0] = -1;

    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "parent open failed");
    CHECK(exec_sql(db, "PRAGMA synchronous=FULL;") == SQLITE_OK, "parent sync FULL failed");
    uint8_t sig = 0;
    CHECK(pipe_recv_byte(c2p[0], &sig) == 0 && sig == 1, "wait child pin failed");

    /* 20 consecutive committed UPDATEs while child holds v1 pinned in .shm */
    for (int v = 2; v <= 21; v++) {
        char sql[160];
        snprintf(sql, sizeof(sql),
                 "UPDATE t SET val = 'v%d-updated-payload-0123456789abcdef' WHERE id = 1;", v);
        CHECK(exec_sql(db, sql) == SQLITE_OK, "parent update v%d failed", v);
    }

    CHECK(pipe_send_byte(p2c[1], 1) == 0, "signal child after 20 updates failed");
    CHECK(pipe_recv_byte(c2p[0], &sig) == 0 && sig == 2, "wait child release failed");

    int status = 0;
    CHECK(waitpid(child, &status, 0) == child, "waitpid child failed");
    child = -1;
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0,
          "child exited with code %d", WIFEXITED(status) ? WEXITSTATUS(status) : -1);

    /* 3 more commits after child released snapshot -> retired pages MUST recycle! */
    for (int v = 22; v <= 24; v++) {
        char sql[160];
        snprintf(sql, sizeof(sql),
                 "UPDATE t SET val = 'v%d-updated-payload-0123456789abcdef' WHERE id = 1;", v);
        CHECK(exec_sql(db, sql) == SQLITE_OK, "parent post-unpin update v%d failed", v);
    }

    PageCacheStats pcs;
    CHECK(query_page_cache_stats(db, &pcs) == SQLITE_OK, "query page_cache_stats failed");
    CHECK(pcs.pages_recycled > 0,
          "expected pages_recycled > 0 after child unpinned, got %" PRId64, pcs.pages_recycled);

    printf("  [PASS] Test 2: Cross-Process MVCC Snapshot Isolation & Page Recycling (v1 preserved across 20 updates + shrink_memory; pages_recycled=%" PRId64 " after release)\n",
           pcs.pages_recycled);

cleanup:
    if (child > 0) { (void)kill(child, SIGKILL); (void)waitpid(child, NULL, 0); }
    if (c2p[0] >= 0) close(c2p[0]);
    if (c2p[1] >= 0) close(c2p[1]);
    if (p2c[0] >= 0) close(p2c[0]);
    if (p2c[1] >= 0) close(p2c[1]);
    if (db) sqlite3_close(db);
    unlink_db(path);
    return ok ? 0 : -1;
}

/* =========================================================================
 * Test 3: Cross-Process Serializable Snapshot Isolation (SSI) Write-Skew
 * ========================================================================= */
static int test3_cross_process_ssi_write_skew(void) {
    int ok = 1;
    char path[256];
    snprintf(path, sizeof(path), "/tmp/mp_test3_%ld.db", (long)getpid());
    unlink_db(path);

    sqlite3 *db = NULL;
    int c2p[2] = { -1, -1 };
    int p2c[2] = { -1, -1 };
    pid_t child = -1;

    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "init open failed");
    CHECK(exec_sql(db,
        "CREATE TABLE acct(id INTEGER PRIMARY KEY, bal INTEGER);"
        "INSERT INTO acct VALUES (1, 100), (2, 100);") == SQLITE_OK, "seed acct failed");
    sqlite3_close(db);
    db = NULL;

    CHECK(pipe(c2p) == 0 && pipe(p2c) == 0, "pipe failed");
    child = fork();
    CHECK(child >= 0, "fork failed");

    if (child == 0) {
        close(c2p[0]);
        close(p2c[1]);
        sqlite3 *cdb = NULL;
        if (sqlite3_open(path, &cdb) != SQLITE_OK) _exit(10);
        if (exec_sql(cdb, "BEGIN;") != SQLITE_OK) _exit(11);
        int64_t b1 = 0;
        if (query_i64(cdb, "SELECT bal FROM acct WHERE id = 1;", &b1) != SQLITE_OK || b1 != 100) _exit(12);
        if (exec_sql(cdb, "UPDATE acct SET bal = 50 WHERE id = 2;") != SQLITE_OK) _exit(13);
        if (pipe_send_byte(c2p[1], 1) != 0) _exit(14);
        uint8_t b = 0;
        if (pipe_recv_byte(p2c[0], &b) != 0) _exit(15);

        /* Parent already committed UPDATE id=1 -> child MUST hit SQLITE_BUSY_SNAPSHOT! */
        int rc = exec_sql(cdb, "COMMIT;");
        if (rc != SQLITE_BUSY_SNAPSHOT) {
            fprintf(stderr, "child expected SQLITE_BUSY_SNAPSHOT (%d), got %d\n",
                    SQLITE_BUSY_SNAPSHOT, rc);
            _exit(16);
        }
        if (exec_sql(cdb, "ROLLBACK;") != SQLITE_OK) _exit(17);
        sqlite3_close(cdb);
        close(c2p[1]);
        close(p2c[0]);
        _exit(0);
    }

    close(c2p[1]); c2p[1] = -1;
    close(p2c[0]); p2c[0] = -1;

    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "parent open failed");
    CHECK(exec_sql(db, "BEGIN;") == SQLITE_OK, "parent begin failed");
    int64_t b2 = 0;
    CHECK(query_i64(db, "SELECT bal FROM acct WHERE id = 2;", &b2) == SQLITE_OK && b2 == 100,
          "parent read acct id=2 failed");
    CHECK(exec_sql(db, "UPDATE acct SET bal = 50 WHERE id = 1;") == SQLITE_OK,
          "parent update id=1 failed");

    uint8_t sig = 0;
    CHECK(pipe_recv_byte(c2p[0], &sig) == 0 && sig == 1, "wait child ready failed");
    CHECK(exec_sql(db, "COMMIT;") == SQLITE_OK, "parent commit MUST succeed");
    CHECK(pipe_send_byte(p2c[1], 1) == 0, "signal child to commit failed");

    int status = 0;
    CHECK(waitpid(child, &status, 0) == child, "waitpid child failed");
    child = -1;
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0,
          "child SSI test failed with code %d", WIFEXITED(status) ? WEXITSTATUS(status) : -1);

    int64_t sum_bal = 0;
    CHECK(query_i64(db, "SELECT SUM(bal) FROM acct;", &sum_bal) == SQLITE_OK && sum_bal == 150,
          "expected SUM(bal)==150, got %" PRId64, sum_bal);

    printf("  [PASS] Test 3: Cross-Process SSI Write-Skew (parent committed, child aborted with SQLITE_BUSY_SNAPSHOT, SUM=150)\n");

cleanup:
    if (child > 0) { (void)kill(child, SIGKILL); (void)waitpid(child, NULL, 0); }
    if (c2p[0] >= 0) close(c2p[0]);
    if (c2p[1] >= 0) close(c2p[1]);
    if (p2c[0] >= 0) close(p2c[0]);
    if (p2c[1] >= 0) close(p2c[1]);
    if (db) sqlite3_close(db);
    unlink_db(path);
    return ok ? 0 : -1;
}

/* =========================================================================
 * Test 4: Cross-Process DDL Visibility & Zero-Rebuild Reopen
 * ========================================================================= */
static int test4_cross_process_ddl_visibility(void) {
    int ok = 1;
    char path[256];
    snprintf(path, sizeof(path), "/tmp/mp_test4_%ld.db", (long)getpid());
    unlink_db(path);

    sqlite3 *db = NULL;
    int c2p[2] = { -1, -1 };
    int p2c[2] = { -1, -1 };
    pid_t child = -1;

    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "init open failed");
    CHECK(exec_sql(db,
        "CREATE TABLE t1(id INTEGER PRIMARY KEY, x INTEGER);"
        "INSERT INTO t1 VALUES (1, 42);") == SQLITE_OK, "seed t1 failed");
    sqlite3_close(db);
    db = NULL;

    CHECK(pipe(c2p) == 0 && pipe(p2c) == 0, "pipe failed");
    child = fork();
    CHECK(child >= 0, "fork failed");

    if (child == 0) {
        close(c2p[0]);
        close(p2c[1]);
        sqlite3 *cdb = NULL;
        if (sqlite3_open(path, &cdb) != SQLITE_OK) _exit(10);
        int64_t x = 0;
        if (query_i64(cdb, "SELECT x FROM t1 WHERE id = 1;", &x) != SQLITE_OK || x != 42) _exit(11);
        /* Signal parent: child is open with only t1 */
        if (pipe_send_byte(c2p[1], 1) != 0) _exit(12);
        uint8_t b = 0;
        if (pipe_recv_byte(p2c[0], &b) != 0) _exit(13);

        /* Child (already open!) queries newly created t2 + idx_t2_score */
        int64_t cnt = 0, mx = 0;
        if (query_2_i64(cdb,
                "SELECT COUNT(*), MAX(score) FROM t2 WHERE score BETWEEN 100 AND 200;",
                &cnt, &mx) != SQLITE_OK) {
            fprintf(stderr, "child query t2 failed: %s\n", sqlite3_errmsg(cdb));
            _exit(14);
        }
        if (cnt != 101 || mx != 200) {
            fprintf(stderr, "child t2 mismatch: cnt=%" PRId64 " mx=%" PRId64 "\n", cnt, mx);
            _exit(15);
        }

        /* Verify EXPLAIN QUERY PLAN uses idx_t2_score */
        sqlite3_stmt *eqp = NULL;
        if (sqlite3_prepare_v2(cdb,
                "EXPLAIN QUERY PLAN SELECT id, name FROM t2 WHERE score BETWEEN 100 AND 105;",
                -1, &eqp, NULL) != SQLITE_OK) _exit(16);
        int saw_idx = 0;
        while (sqlite3_step(eqp) == SQLITE_ROW) {
            const char *detail = (const char *)sqlite3_column_text(eqp, 3);
            if (detail && strstr(detail, "idx_t2_score") != NULL) saw_idx = 1;
        }
        sqlite3_finalize(eqp);
        if (!saw_idx) {
            fprintf(stderr, "child EXPLAIN QUERY PLAN did not use idx_t2_score!\n");
            _exit(17);
        }

        sqlite3_close(cdb);
        close(c2p[1]);
        close(p2c[0]);
        _exit(0);
    }

    close(c2p[1]); c2p[1] = -1;
    close(p2c[0]); p2c[0] = -1;

    uint8_t sig = 0;
    CHECK(pipe_recv_byte(c2p[0], &sig) == 0 && sig == 1, "wait child open failed");

    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "parent open failed");
    CHECK(exec_sql(db,
        "CREATE TABLE t2(id INTEGER PRIMARY KEY, name TEXT, score INTEGER);"
        "CREATE INDEX idx_t2_score ON t2(score);") == SQLITE_OK, "create t2 + idx failed");
    CHECK(exec_sql(db, "BEGIN;") == SQLITE_OK, "t2 begin failed");
    for (int i = 1; i <= 500; i++) {
        char sql[160];
        snprintf(sql, sizeof(sql), "INSERT INTO t2 VALUES (%d, 'user_%03d', %d);", i, i, i);
        CHECK(exec_sql(db, sql) == SQLITE_OK, "insert t2 row %d failed", i);
    }
    CHECK(exec_sql(db, "COMMIT;") == SQLITE_OK, "t2 commit failed");
    sqlite3_close(db);
    db = NULL;

    CHECK(pipe_send_byte(p2c[1], 1) == 0, "signal child after DDL failed");

    int status = 0;
    CHECK(waitpid(child, &status, 0) == child, "waitpid child failed");
    child = -1;
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0,
          "child DDL visibility test failed with code %d",
          WIFEXITED(status) ? WEXITSTATUS(status) : -1);

    printf("  [PASS] Test 4: Cross-Process DDL Visibility & Zero-Rebuild Index Usage (t2 + idx_t2_score live in already-open child)\n");

cleanup:
    if (child > 0) { (void)kill(child, SIGKILL); (void)waitpid(child, NULL, 0); }
    if (c2p[0] >= 0) close(c2p[0]);
    if (c2p[1] >= 0) close(c2p[1]);
    if (p2c[0] >= 0) close(p2c[0]);
    if (p2c[1] >= 0) close(p2c[1]);
    if (db) sqlite3_close(db);
    unlink_db(path);
    return ok ? 0 : -1;
}

/* =========================================================================
 * Test 5: Dead-Process SIGKILL Reader Recovery (ESRCH .shm slot reclaim)
 * ========================================================================= */
static int test5_sigkill_dead_reader_recovery(void) {
    int ok = 1;
    char path[256];
    snprintf(path, sizeof(path), "/tmp/mp_test5_%ld.db", (long)getpid());
    unlink_db(path);

    sqlite3 *db = NULL;
    int c2p[2] = { -1, -1 };
    pid_t child = -1;

    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "init open failed");
    CHECK(exec_sql(db,
        "CREATE TABLE t(id INTEGER PRIMARY KEY, val TEXT);"
        "INSERT INTO t VALUES (1, 'seed-row');") == SQLITE_OK, "seed t failed");
    sqlite3_close(db);
    db = NULL;

    CHECK(pipe(c2p) == 0, "pipe failed");
    child = fork();
    CHECK(child >= 0, "fork failed");

    if (child == 0) {
        close(c2p[0]);
        sqlite3 *cdb = NULL;
        if (sqlite3_open(path, &cdb) != SQLITE_OK) _exit(10);
        if (exec_sql(cdb, "BEGIN;") != SQLITE_OK) _exit(11);
        char buf[64] = {0};
        if (query_text(cdb, "SELECT val FROM t WHERE id = 1;", buf, sizeof(buf)) != SQLITE_OK) _exit(12);
        (void)pipe_send_byte(c2p[1], 1);
        close(c2p[1]);
        /* Hold .shm reader slot forever until SIGKILL! */
        for (;;) pause();
    }

    close(c2p[1]); c2p[1] = -1;
    uint8_t sig = 0;
    CHECK(pipe_recv_byte(c2p[0], &sig) == 0 && sig == 1, "wait child pin failed");
    close(c2p[0]); c2p[0] = -1;

    /* Crash child hard with SIGKILL (no unpin, no cleanup!) */
    CHECK(kill(child, SIGKILL) == 0, "kill SIGKILL failed");
    int status = 0;
    CHECK(waitpid(child, &status, 0) == child, "waitpid SIGKILL failed");
    child = -1;
    CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL, "child not terminated by SIGKILL");

    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "parent reopen failed");
    CHECK(exec_sql(db, "PRAGMA synchronous=FULL;") == SQLITE_OK, "parent sync FULL failed");
    for (int i = 1; i <= 15; i++) {
        char sql[128];
        snprintf(sql, sizeof(sql), "UPDATE t SET val = 'after-kill-%02d' WHERE id = 1;", i);
        CHECK(exec_sql(db, sql) == SQLITE_OK, "update %d after SIGKILL failed", i);
    }

    PageCacheStats pcs;
    CHECK(query_page_cache_stats(db, &pcs) == SQLITE_OK, "query stats failed");
    CHECK(pcs.pages_recycled > 0,
          "expected pages_recycled > 0 after SIGKILL ESRCH reclaim, got %" PRId64,
          pcs.pages_recycled);

    printf("  [PASS] Test 5: Dead-Process SIGKILL Reader Recovery (ESRCH reclaimed dead .shm slot, pages_recycled=%" PRId64 ")\n",
           pcs.pages_recycled);

cleanup:
    if (child > 0) { (void)kill(child, SIGKILL); (void)waitpid(child, NULL, 0); }
    if (c2p[0] >= 0) close(c2p[0]);
    if (c2p[1] >= 0) close(c2p[1]);
    if (db) sqlite3_close(db);
    unlink_db(path);
    return ok ? 0 : -1;
}

/* =========================================================================
 * Test 6: Bigger-Than-RAM Tiny-Cache Stress Test (PRAGMA cache_size = 16)
 * ========================================================================= */
static void make_text_payload(int id, char *out, size_t len) {
    int n = snprintf(out, len + 1, "ROW_%06d:", id);
    if (n < 0) n = 0;
    for (size_t i = (size_t)n; i < len; i++) {
        out[i] = (char)('A' + ((id * 7 + (int)i) % 26));
    }
    out[len] = '\0';
}

static void make_blob_payload(int idx, uint8_t *out, size_t len) {
    for (size_t i = 0; i < len; i++) {
        out[i] = (uint8_t)(((uint64_t)idx * 131ULL + i * 17ULL + 0x5AU) & 0xFFU);
    }
}

static uint64_t compute_full_table_checksum(sqlite3 *db, int64_t *out_rows, int *out_blob_ok) {
    uint64_t h = 14695981039346656037ULL;
    int64_t rows = 0;
    int blob_ok = 1;
    uint8_t expect_blob[10000];
    char expect_txt[401];

    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, "SELECT id, b, pad FROM big ORDER BY id;", -1, &st, NULL) != SQLITE_OK) {
        *out_rows = -1;
        *out_blob_ok = 0;
        return 0;
    }
    while (sqlite3_step(st) == SQLITE_ROW) {
        int64_t id = sqlite3_column_int64(st, 0);
        int64_t b  = sqlite3_column_int64(st, 1);
        int ty     = sqlite3_column_type(st, 2);
        int nbytes = sqlite3_column_bytes(st, 2);
        const void *ptr = (ty == SQLITE_BLOB) ? sqlite3_column_blob(st, 2)
                                              : (const void *)sqlite3_column_text(st, 2);
        h = fnv1a_i64(h, id);
        h = fnv1a_i64(h, b);
        h = fnv1a_i64(h, ty);
        h = fnv1a_i64(h, nbytes);
        if (ptr && nbytes > 0) h = fnv1a_mix(h, ptr, (size_t)nbytes);

        if (id >= 5001 && id <= 5020) {
            make_blob_payload((int)(id - 5000), expect_blob, sizeof(expect_blob));
            if (ty != SQLITE_BLOB || nbytes != (int)sizeof(expect_blob) ||
                !ptr || memcmp(ptr, expect_blob, sizeof(expect_blob)) != 0) {
                blob_ok = 0;
            }
        } else if (id >= 1 && id <= 4000) {
            make_text_payload((int)id, expect_txt, 400);
            if (ty != SQLITE_TEXT || nbytes != 400 || !ptr || memcmp(ptr, expect_txt, 400) != 0) {
                blob_ok = 0;
            }
        }
        rows++;
    }
    sqlite3_finalize(st);
    *out_rows = rows;
    *out_blob_ok = blob_ok;
    return h;
}

static int test6_bigger_than_ram_tiny_cache(void) {
    int ok = 1;
    char path[256];
    snprintf(path, sizeof(path), "/tmp/mp_test6_%ld.db", (long)getpid());
    unlink_db(path);

    sqlite3 *db = NULL;
    sqlite3_stmt *ins = NULL;
    sqlite3_stmt *st = NULL;

    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "open failed");
    CHECK(exec_sql(db, "PRAGMA cache_size = 16;") == SQLITE_OK, "PRAGMA cache_size=16 failed");
    int64_t cs_val = 0;
    CHECK(query_i64(db, "PRAGMA cache_size;", &cs_val) == SQLITE_OK && cs_val == 16,
          "expected PRAGMA cache_size == 16, got %" PRId64, cs_val);

    /* Also check negative KiB syntax (-64 KiB == 16 x 4 KiB pages) */
    CHECK(exec_sql(db, "PRAGMA cache_size = -64;") == SQLITE_OK, "PRAGMA cache_size=-64 failed");
    CHECK(query_i64(db, "PRAGMA cache_size;", &cs_val) == SQLITE_OK && cs_val == 16,
          "expected PRAGMA cache_size(-64 KiB) == 16, got %" PRId64, cs_val);

    CHECK(exec_sql(db,
        "CREATE TABLE big(id INTEGER PRIMARY KEY, b INTEGER, pad BLOB);"
        "CREATE INDEX idx_big_b ON big(b);") == SQLITE_OK, "create big + idx failed");

    /* Insert 4,000 rows x 400B text payloads (~2+ MiB of B+Tree + KB+Tree pages) */
    CHECK(sqlite3_prepare_v2(db, "INSERT INTO big VALUES (?, ?, ?);", -1, &ins, NULL) == SQLITE_OK,
          "prepare insert failed");
    char txt[401];
    for (int base = 0; base < 4000; base += 500) {
        CHECK(exec_sql(db, "BEGIN;") == SQLITE_OK, "batch begin failed");
        for (int i = base + 1; i <= base + 500; i++) {
            int64_t bval = ((int64_t)i * 7919LL) % 4000LL + 1LL;
            make_text_payload(i, txt, 400);
            CHECK(sqlite3_bind_int64(ins, 1, i) == SQLITE_OK, "bind id");
            CHECK(sqlite3_bind_int64(ins, 2, bval) == SQLITE_OK, "bind b");
            CHECK(sqlite3_bind_text(ins, 3, txt, 400, SQLITE_TRANSIENT) == SQLITE_OK, "bind txt");
            CHECK(sqlite3_step(ins) == SQLITE_DONE, "insert step %d", i);
            sqlite3_reset(ins);
        }
        CHECK(exec_sql(db, "COMMIT;") == SQLITE_OK, "batch commit failed");
    }

    /* Insert 20 rows with 10,000-byte overflow blobs (multi-page overflow chains!) */
    uint8_t blob[10000];
    CHECK(exec_sql(db, "BEGIN;") == SQLITE_OK, "blob begin failed");
    for (int j = 1; j <= 20; j++) {
        make_blob_payload(j, blob, sizeof(blob));
        CHECK(sqlite3_bind_int64(ins, 1, 5000 + j) == SQLITE_OK, "bind blob id");
        CHECK(sqlite3_bind_int64(ins, 2, 5000 + j) == SQLITE_OK, "bind blob b");
        CHECK(sqlite3_bind_blob(ins, 3, blob, (int)sizeof(blob), SQLITE_TRANSIENT) == SQLITE_OK,
              "bind blob");
        CHECK(sqlite3_step(ins) == SQLITE_DONE, "insert blob %d", j);
        sqlite3_reset(ins);
    }
    CHECK(exec_sql(db, "COMMIT;") == SQLITE_OK, "blob commit failed");
    sqlite3_finalize(ins);
    ins = NULL;

    /* Evict ALL 16 slots! */
    CHECK(exec_sql(db, "PRAGMA shrink_memory;") == SQLITE_OK, "shrink_memory failed");
    PageCacheStats pcs0;
    CHECK(query_page_cache_stats(db, &pcs0) == SQLITE_OK, "stats after shrink failed");
    CHECK(pcs0.capacity == 16 && pcs0.resident == 0,
          "expected cap=16 resident=0 after shrink_memory, got cap=%" PRId64 " res=%" PRId64,
          pcs0.capacity, pcs0.resident);

    /* 1. COUNT(*) & MIN/MAX */
    int64_t cnt = 0, mn = 0, mx = 0;
    CHECK(query_i64(db, "SELECT COUNT(*) FROM big;", &cnt) == SQLITE_OK && cnt == 4020,
          "expected COUNT==4020, got %" PRId64, cnt);
    CHECK(query_2_i64(db, "SELECT MIN(b), MAX(b) FROM big;", &mn, &mx) == SQLITE_OK &&
          mn == 1 && mx == 5020,
          "expected MIN=1 MAX=5020, got %" PRId64 " %" PRId64, mn, mx);

    /* 2. Secondary-index range scan */
    int64_t rcnt = 0, rsum = 0;
    CHECK(query_2_i64(db, "SELECT COUNT(*), SUM(b) FROM big WHERE b BETWEEN 500 AND 1500;",
                      &rcnt, &rsum) == SQLITE_OK && rcnt == 1001 && rsum == 1001000,
          "range scan mismatch: cnt=%" PRId64 " sum=%" PRId64, rcnt, rsum);

    /* 3. ORDER BY b DESC LIMIT 10 OFFSET 3500 (since b is permutation of 1..4000 + 5001..5020,
     *    top 20 are 5020..5001, next 3480 are 4000..521, so offset 3500 yields 520..511!) */
    CHECK(sqlite3_prepare_v2(db,
        "SELECT id, b FROM big ORDER BY b DESC LIMIT 10 OFFSET 3500;", -1, &st, NULL) == SQLITE_OK,
        "prepare desc offset failed");
    int64_t exp_b = 520;
    int got_desc = 0;
    while (sqlite3_step(st) == SQLITE_ROW) {
        int64_t got_b = sqlite3_column_int64(st, 1);
        CHECK(got_b == exp_b, "DESC OFFSET mismatch: got %" PRId64 ", expected %" PRId64, got_b, exp_b);
        exp_b--;
        got_desc++;
    }
    sqlite3_finalize(st);
    st = NULL;
    CHECK(got_desc == 10, "expected 10 DESC OFFSET rows, got %d", got_desc);

    /* 4. Point lookups across 200 pseudo-random rows + all 20 overflow rows */
    CHECK(sqlite3_prepare_v2(db, "SELECT b, pad FROM big WHERE id = ?;", -1, &st, NULL) == SQLITE_OK,
          "prepare point lookup failed");
    for (int k = 0; k < 200; k++) {
        int id = 1 + ((k * 397) % 4000);
        int64_t exp_bv = ((int64_t)id * 7919LL) % 4000LL + 1LL;
        make_text_payload(id, txt, 400);
        sqlite3_bind_int64(st, 1, id);
        CHECK(sqlite3_step(st) == SQLITE_ROW, "point lookup id=%d missing", id);
        CHECK(sqlite3_column_int64(st, 0) == exp_bv, "point lookup b mismatch id=%d", id);
        const char *got_p = (const char *)sqlite3_column_text(st, 1);
        CHECK(got_p && sqlite3_column_bytes(st, 1) == 400 && memcmp(got_p, txt, 400) == 0,
              "point lookup text mismatch id=%d", id);
        sqlite3_reset(st);
    }
    for (int j = 1; j <= 20; j++) {
        make_blob_payload(j, blob, sizeof(blob));
        sqlite3_bind_int64(st, 1, 5000 + j);
        CHECK(sqlite3_step(st) == SQLITE_ROW, "overflow lookup %d missing", j);
        const void *got_b = sqlite3_column_blob(st, 1);
        CHECK(got_b && sqlite3_column_bytes(st, 1) == (int)sizeof(blob) &&
              memcmp(got_b, blob, sizeof(blob)) == 0,
              "overflow blob mismatch %d", j);
        sqlite3_reset(st);
    }
    sqlite3_finalize(st);
    st = NULL;

    /* 5. UPDATE 50 rows & DELETE 50 rows under tiny 16-slot cache */
    CHECK(exec_sql(db, "UPDATE big SET b = b + 10000 WHERE id BETWEEN 1 AND 50;") == SQLITE_OK,
          "UPDATE 50 rows failed");
    CHECK(exec_sql(db, "DELETE FROM big WHERE id BETWEEN 51 AND 100;") == SQLITE_OK,
          "DELETE 50 rows failed");

    /* 6. Full checksum & tiny-cache stats verification */
    int64_t rows1 = 0;
    int blobs_ok1 = 0;
    uint64_t cksum1 = compute_full_table_checksum(db, &rows1, &blobs_ok1);
    CHECK(rows1 == 3970 && blobs_ok1 == 1,
          "checksum1 invalid: rows=%" PRId64 " blobs_ok=%d", rows1, blobs_ok1);

    PageCacheStats pcs1;
    CHECK(query_page_cache_stats(db, &pcs1) == SQLITE_OK, "query stats1 failed");
    CHECK(pcs1.capacity == 16 && pcs1.resident <= 16,
          "cache exceeded 16 slots: cap=%" PRId64 " res=%" PRId64, pcs1.capacity, pcs1.resident);
    CHECK(pcs1.evictions > 500 && pcs1.misses > 500,
          "expected evictions>500 & misses>500 on tiny cache, got evict=%" PRId64 " misses=%" PRId64,
          pcs1.evictions, pcs1.misses);

    /* 7. Close & reopen completely cold with PRAGMA cache_size = 16 -> exact checksum match! */
    sqlite3_close(db);
    db = NULL;

    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "reopen failed");
    CHECK(exec_sql(db, "PRAGMA cache_size = 16;") == SQLITE_OK, "reopen cache_size=16 failed");

    int64_t rows2 = 0;
    int blobs_ok2 = 0;
    uint64_t cksum2 = compute_full_table_checksum(db, &rows2, &blobs_ok2);
    CHECK(rows2 == 3970 && blobs_ok2 == 1 && cksum2 == cksum1,
          "reopen checksum mismatch: rows=%" PRId64 " blobs=%d cksum=%016" PRIx64 " vs %016" PRIx64,
          rows2, blobs_ok2, cksum2, cksum1);

    /* Verify secondary index survived cold reopen with updated/deleted keys */
    int64_t upd_cnt = 0;
    CHECK(query_i64(db, "SELECT COUNT(*) FROM big WHERE b > 10000;", &upd_cnt) == SQLITE_OK &&
          upd_cnt == 50,
          "expected 50 updated b>10000 rows via index after reopen, got %" PRId64, upd_cnt);

    PageCacheStats pcs2;
    CHECK(query_page_cache_stats(db, &pcs2) == SQLITE_OK, "query stats2 failed");
    CHECK(pcs2.capacity == 16 && pcs2.resident <= 16 && pcs2.evictions > 100,
          "reopen tiny-cache stats mismatch: cap=%" PRId64 " res=%" PRId64 " evict=%" PRId64,
          pcs2.capacity, pcs2.resident, pcs2.evictions);

    printf("  [PASS] Test 6: Bigger-Than-RAM Tiny-Cache (cap=16 [64 KiB], 4020->3970 rows + 20x10KB blobs, "
           "misses=%" PRId64 ", evictions=%" PRId64 ", resident=%" PRId64 "/16, cksum=%016" PRIx64 " == reopen)\n",
           pcs1.misses, pcs1.evictions, pcs1.resident, cksum1);

cleanup:
    if (st)  sqlite3_finalize(st);
    if (ins) sqlite3_finalize(ins);
    if (db)  sqlite3_close(db);
    db_engine_reclaim_epoch();
    db_engine_reclaim_epoch();
    unlink_db(path);
    return ok ? 0 : -1;
}

typedef struct {
    const char *path;
    pthread_mutex_t *mu;
    pthread_cond_t *cv;
    int *ready_count;
    int *release;
    int ok;
} StickyWorkerCtx;

static void *sticky_idle_worker(void *arg) {
    StickyWorkerCtx *ctx = (StickyWorkerCtx *)arg;
    sqlite3 *db = NULL;
    int ok = 0;
    if (sqlite3_open(ctx->path, &db) == SQLITE_OK) {
        int64_t v = 0;
        if (query_i64(db, "SELECT v FROM t WHERE id = 1;", &v) == SQLITE_OK && v == 10) {
            ok = 1;
        }
    }
    ctx->ok = ok;

    pthread_mutex_lock(ctx->mu);
    (*ctx->ready_count)++;
    pthread_cond_broadcast(ctx->cv);
    while (!(*ctx->release)) {
        pthread_cond_wait(ctx->cv, ctx->mu);
    }
    pthread_mutex_unlock(ctx->mu);

    if (db) sqlite3_close(db);
    return NULL;
}

/* ============================================================================
 * Test 7: Per-Process SHM Overflow (>254 tx), Cross-Process 254-Slot Fail-Closed & Sticky Cap
 * ============================================================================ */
static void test7_shm_holder_child(const char *path, int max_pins, int report_fd, int stop_fd) {
    sqlite3 *dbs[64];
    int n_open = 0, n_pinned = 0;
    if (max_pins > 64) max_pins = 64;
    for (int i = 0; i < max_pins; i++) {
        sqlite3 *db = NULL;
        if (sqlite3_open(path, &db) != SQLITE_OK) break;
        dbs[n_open++] = db;
        sqlite3_busy_timeout(db, 0);
        if (exec_sql(db, "BEGIN READONLY;") != SQLITE_OK) break;
        n_pinned++;
    }
    ssize_t wr = write(report_fd, &n_pinned, sizeof(n_pinned));
    (void)wr;
    close(report_fd);
    uint8_t b = 0;
    ssize_t rd = read(stop_fd, &b, 1);
    (void)rd;
    close(stop_fd);
    for (int i = 0; i < n_open; i++) {
        (void)exec_sql(dbs[i], "ROLLBACK;");
        sqlite3_close(dbs[i]);
    }
    _exit(0);
}

static int test7_shm_slot_exhaustion_and_sticky_cap(void) {
    int ok = 1;
    char path_a[256], path_b[256];
    snprintf(path_a, sizeof(path_a), "/tmp/mvcc_mp_test7a_%d.db", (int)getpid());
    snprintf(path_b, sizeof(path_b), "/tmp/mvcc_mp_test7b_%d.db", (int)getpid());
    unlink_db(path_a);
    unlink_db(path_b);

    enum { NUM_HOLDER_PROCS = 6, PINS_PER_PROC = 46 };
    pid_t hpids[NUM_HOLDER_PROCS] = { -1, -1, -1, -1, -1, -1 };
    int hstop[NUM_HOLDER_PROCS]   = { -1, -1, -1, -1, -1, -1 };
    sqlite3 *setup = NULL;
    sqlite3 *c255 = NULL;
    sqlite3 *dest_mem = NULL;
    sqlite3_stmt *st = NULL;
    db_engine *deng = NULL;
    db_conn *dconn = NULL;

    /* --- Part A: 80 live idle fast-path threads must not hoard >64 SHM slots --- */
    {
        CHECK(sqlite3_open(path_a, &setup) == SQLITE_OK, "Part A open failed");
        CHECK(exec_sql(setup,
                       "CREATE TABLE t(id INTEGER PRIMARY KEY, v INTEGER);"
                       "CREATE INDEX idx_v ON t(v);") == SQLITE_OK,
              "Part A schema failed");
        CHECK(exec_sql(setup, "BEGIN;") == SQLITE_OK, "Part A BEGIN failed");
        for (int i = 1; i <= 20; i++) {
            char sql[128];
            snprintf(sql, sizeof(sql), "INSERT INTO t VALUES (%d, %d);", i, i * 10);
            CHECK(exec_sql(setup, sql) == SQLITE_OK, "Part A insert %d failed", i);
        }
        CHECK(exec_sql(setup, "COMMIT;") == SQLITE_OK, "Part A COMMIT failed");

        enum { NUM_STICKY_THREADS = 80, NUM_CONC_TX = 400 };
        pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
        pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
        int ready_count = 0;
        int release = 0;
        pthread_t tids[NUM_STICKY_THREADS];
        StickyWorkerCtx ctxs[NUM_STICKY_THREADS];
        int spawned = 0;

        for (int i = 0; i < NUM_STICKY_THREADS; i++) {
            ctxs[i].path = path_a;
            ctxs[i].mu = &mu;
            ctxs[i].cv = &cv;
            ctxs[i].ready_count = &ready_count;
            ctxs[i].release = &release;
            ctxs[i].ok = 0;
            if (pthread_create(&tids[i], NULL, sticky_idle_worker, &ctxs[i]) == 0) {
                spawned++;
            } else {
                ok = 0;
                fprintf(stderr, "FAIL: pthread_create %d failed\n", i);
                break;
            }
        }

        pthread_mutex_lock(&mu);
        while (ready_count < spawned) {
            pthread_cond_wait(&cv, &mu);
        }
        pthread_mutex_unlock(&mu);

        for (int i = 0; i < spawned; i++) {
            if (!ctxs[i].ok) {
                ok = 0;
                fprintf(stderr, "FAIL: sticky worker %d fast SELECT failed\n", i);
                break;
            }
        }

        /* With sticky slots capped at 64 and per-process SHM overflow multiplexing
         * onto a single anchor slot, 400 (>254!) concurrent explicit transactions
         * in one process must ALL succeed while all 80 threads stay idle. */
        sqlite3 *conns[NUM_CONC_TX];
        memset(conns, 0, sizeof(conns));
        int opened = 0;
        for (int i = 0; ok && i < NUM_CONC_TX; i++) {
            if (sqlite3_open(path_a, &conns[i]) != SQLITE_OK) {
                ok = 0;
                fprintf(stderr, "FAIL: Part A open conn %d failed\n", i);
                break;
            }
            opened++;
            int rc = exec_sql(conns[i], "BEGIN READONLY;");
            if (rc != SQLITE_OK) {
                ok = 0;
                fprintf(stderr, "FAIL: Part A BEGIN READONLY #%d failed (rc=%d: %s) — sticky cap broken?\n",
                        i, rc, sqlite3_errmsg(conns[i]));
                break;
            }
        }
        for (int i = 0; i < opened; i++) {
            (void)exec_sql(conns[i], "ROLLBACK;");
            sqlite3_close(conns[i]);
        }

        pthread_mutex_lock(&mu);
        release = 1;
        pthread_cond_broadcast(&cv);
        pthread_mutex_unlock(&mu);
        for (int i = 0; i < spawned; i++) {
            pthread_join(tids[i], NULL);
        }
        pthread_cond_destroy(&cv);
        pthread_mutex_destroy(&mu);

        sqlite3_close(setup);
        setup = NULL;
        unlink_db(path_a);
        if (!ok) goto cleanup;
    }

    /* --- Part B: Fill all 254 SHM reader slots -> #255 must FAIL CLOSED (SQLITE_BUSY) --- */
    {
        CHECK(sqlite3_open(path_b, &setup) == SQLITE_OK, "Part B setup open failed");
        CHECK(exec_sql(setup,
                       "CREATE TABLE t(id INTEGER PRIMARY KEY, v INTEGER);"
                       "CREATE INDEX idx_v ON t(v);") == SQLITE_OK,
              "Part B schema failed");
        CHECK(exec_sql(setup, "BEGIN;") == SQLITE_OK, "Part B BEGIN failed");
        for (int i = 1; i <= 20; i++) {
            char sql[128];
            snprintf(sql, sizeof(sql), "INSERT INTO t VALUES (%d, %d);", i, i * 10);
            CHECK(exec_sql(setup, sql) == SQLITE_OK, "Part B insert %d failed", i);
        }
        CHECK(exec_sql(setup, "COMMIT;") == SQLITE_OK, "Part B COMMIT failed");
        sqlite3_close(setup);
        setup = NULL;
    }

    /* Open c255 and db_conn BEFORE children saturate all 254 OS .shm slots so their
     * catalog is loaded and we exercise every read/write/begin/backup fail-closed path. */
    CHECK(sqlite3_open(path_b, &c255) == SQLITE_OK, "c255 open failed");
    CHECK(db_engine_open(path_b, SQLITE_OPEN_READWRITE, &deng) == DB_OK, "db_engine_open failed");
    CHECK(db_conn_open(deng, NULL, &dconn) == DB_OK, "db_conn_open failed");

    /* Fill all 254 OS .shm reader slots across 6 child processes (46 slots each, <64 soft cap)
     * so the parent process observes genuine cross-process 254/254 table exhaustion! */
    int hrep[NUM_HOLDER_PROCS] = { -1, -1, -1, -1, -1, -1 };
    for (int i = 0; i < NUM_HOLDER_PROCS; i++) {
        int rfd[2], sfd[2];
        CHECK(pipe(rfd) == 0 && pipe(sfd) == 0, "Part B pipe failed");
        pid_t pid = fork();
        CHECK(pid >= 0, "Part B fork failed");
        if (pid == 0) {
            close(rfd[0]); close(sfd[1]);
            for (int j = 0; j < i; j++) {
                if (hrep[j] >= 0) close(hrep[j]);
                if (hstop[j] >= 0) close(hstop[j]);
            }
            test7_shm_holder_child(path_b, PINS_PER_PROC, rfd[1], sfd[0]);
        }
        close(rfd[1]); close(sfd[0]);
        hpids[i] = pid;
        hrep[i]  = rfd[0];
        hstop[i] = sfd[1];
    }
    int total_pinned = 0;
    for (int i = 0; i < NUM_HOLDER_PROCS; i++) {
        int np = 0;
        ssize_t got = read(hrep[i], &np, sizeof(np));
        close(hrep[i]);
        hrep[i] = -1;
        if (got == (ssize_t)sizeof(np)) total_pinned += np;
    }
    CHECK(total_pinned == 254, "expected 254 cross-process pinned SHM slots, got %d", total_pinned);

    /* 1. Explicit BEGIN READONLY / BEGIN / SAVEPOINT must return SQLITE_BUSY and stay autocommit. */
    CHECK(exec_sql(c255, "BEGIN READONLY;") == SQLITE_BUSY && sqlite3_get_autocommit(c255) == 1,
          "c255 BEGIN READONLY should fail closed with SQLITE_BUSY");
    CHECK(exec_sql(c255, "BEGIN;") == SQLITE_BUSY && sqlite3_get_autocommit(c255) == 1,
          "c255 BEGIN should fail closed with SQLITE_BUSY");
    CHECK(exec_sql(c255, "SAVEPOINT sp1;") == SQLITE_BUSY && sqlite3_get_autocommit(c255) == 1,
          "c255 SAVEPOINT should fail closed with SQLITE_BUSY");

    /* 2. Autocommit fast point lookup (prepared stmt-try-point -> db-engine-get-span-fast). */
    CHECK(sqlite3_prepare_v2(c255, "SELECT v FROM t WHERE id = ?1;", -1, &st, NULL) == SQLITE_OK,
          "prepare point lookup failed");
    sqlite3_bind_int64(st, 1, 1);
    {
        int rc = sqlite3_step(st);
        CHECK(rc == SQLITE_BUSY, "fast point lookup must fail closed with SQLITE_BUSY, got %d", rc);
    }
    sqlite3_finalize(st);
    st = NULL;

    /* 3. Autocommit range scan (Volcano streaming open -> engine-tx-begin). */
    CHECK(sqlite3_prepare_v2(c255, "SELECT id, v FROM t WHERE id BETWEEN 1 AND 10;", -1, &st, NULL) == SQLITE_OK,
          "prepare range scan failed");
    {
        int rc = sqlite3_step(st);
        CHECK(rc == SQLITE_BUSY, "range scan must fail closed with SQLITE_BUSY, got %d", rc);
    }
    sqlite3_finalize(st);
    st = NULL;

    /* 4. Autocommit indexed range count (db-engine-idx-range-count-fast). */
    CHECK(sqlite3_prepare_v2(c255, "SELECT COUNT(*) FROM t WHERE v BETWEEN 10 AND 100;", -1, &st, NULL) == SQLITE_OK,
          "prepare idx range count failed");
    {
        int rc = sqlite3_step(st);
        CHECK(rc == SQLITE_BUSY, "indexed range count must fail closed with SQLITE_BUSY, got %d", rc);
    }
    sqlite3_finalize(st);
    st = NULL;

    /* 5. Autocommit multi-aggregate (fast min/max snapshot tx). */
    CHECK(sqlite3_prepare_v2(c255, "SELECT MIN(v), MAX(v) FROM t;", -1, &st, NULL) == SQLITE_OK,
          "prepare min/max failed");
    {
        int rc = sqlite3_step(st);
        CHECK(rc == SQLITE_BUSY, "multi-agg MIN/MAX must fail closed with SQLITE_BUSY, got %d", rc);
    }
    sqlite3_finalize(st);
    st = NULL;

    /* 6. Autocommit DML write. */
    {
        int rc = exec_sql(c255, "INSERT INTO t VALUES (999, 999);");
        CHECK(rc == SQLITE_BUSY, "autocommit INSERT must fail closed with SQLITE_BUSY, got %d", rc);
    }

    /* 7. Concurrency-first db_* API (`db_begin`). */
    {
        int rc = db_begin(dconn, DB_READ_ONLY);
        CHECK(rc == SQLITE_BUSY, "db_begin must fail closed with SQLITE_BUSY, got %d", rc);
    }

    /* 8. Online Backup API (`sqlite3_backup_init`). */
    CHECK(sqlite3_open(":memory:", &dest_mem) == SQLITE_OK, "backup dest open failed");
    {
        sqlite3_backup *bk = sqlite3_backup_init(dest_mem, "main", c255, "main");
        CHECK(bk == NULL && sqlite3_errcode(dest_mem) == SQLITE_BUSY,
              "sqlite3_backup_init must fail closed with SQLITE_BUSY (bk=%p err=%d)",
              (void *)bk, sqlite3_errcode(dest_mem));
    }

    /* --- Part C: Release 1 child process's slots -> c255 immediately recovers across read & write paths --- */
    {
        uint8_t b = 1;
        ssize_t wr = write(hstop[0], &b, 1);
        (void)wr;
        close(hstop[0]);
        hstop[0] = -1;
        if (hpids[0] > 0) {
            (void)waitpid(hpids[0], NULL, 0);
            hpids[0] = -1;
        }
    }

    {
        int64_t v = 0;
        CHECK(query_i64(c255, "SELECT v FROM t WHERE id = 1;", &v) == SQLITE_OK && v == 10,
              "recovery point lookup failed (v=%" PRId64 ")", v);

        int64_t cnt = 0;
        CHECK(query_i64(c255, "SELECT COUNT(*) FROM t WHERE v BETWEEN 10 AND 100;", &cnt) == SQLITE_OK && cnt == 10,
              "recovery indexed range count failed (cnt=%" PRId64 ")", cnt);

        CHECK(sqlite3_prepare_v2(c255, "SELECT id, v FROM t WHERE id BETWEEN 1 AND 10;", -1, &st, NULL) == SQLITE_OK,
              "recovery prepare range scan failed");
        int rows = 0;
        int rc;
        while ((rc = sqlite3_step(st)) == SQLITE_ROW) rows++;
        CHECK(rc == SQLITE_DONE && rows == 10, "recovery range scan failed (rc=%d rows=%d)", rc, rows);
        sqlite3_finalize(st);
        st = NULL;

        CHECK(exec_sql(c255, "BEGIN;") == SQLITE_OK, "recovery BEGIN failed");
        CHECK(exec_sql(c255, "INSERT INTO t VALUES (999, 999);") == SQLITE_OK, "recovery INSERT failed");
        CHECK(exec_sql(c255, "COMMIT;") == SQLITE_OK, "recovery COMMIT failed");
        CHECK(query_i64(c255, "SELECT v FROM t WHERE id = 999;", &v) == SQLITE_OK && v == 999,
              "recovery read-back of row 999 failed (v=%" PRId64 ")", v);
    }

    printf("  [PASS] Test 7: SHM Per-Process Overflow + 254-Slot Fail-Closed (80 idle threads + 400 in-proc tx OK; "
           "6-proc 254/254 -> #255 SQLITE_BUSY across BEGIN/point/range/idx-cnt/min-max/INSERT/db_begin/backup; "
           "release -> immediate recovery)\n");

cleanup:
    if (st) sqlite3_finalize(st);
    if (setup) sqlite3_close(setup);
    if (dest_mem) sqlite3_close(dest_mem);
    if (dconn) db_conn_close(dconn);
    if (deng) db_engine_close(deng);
    if (c255) sqlite3_close(c255);
    for (int i = 0; i < NUM_HOLDER_PROCS; i++) {
        if (hstop[i] >= 0) {
            uint8_t b = 1;
            ssize_t wr = write(hstop[i], &b, 1);
            (void)wr;
            close(hstop[i]);
            hstop[i] = -1;
        }
        if (hpids[i] > 0) {
            (void)waitpid(hpids[i], NULL, 0);
            hpids[i] = -1;
        }
    }
    db_engine_reclaim_epoch();
    db_engine_reclaim_epoch();
    unlink_db(path_a);
    unlink_db(path_b);
    return ok ? 0 : -1;
}

/* =========================================================================
 * Test 8: RESET / PROMOTE BRANCH vs a Transaction Open in Another Process
 *
 * The child opens a write transaction on main; the parent then replaces main. Nothing the
 * child wrote or read has a newer version afterwards, so only the bumped table epochs on
 * disk tell the child that the root it is about to commit onto is not its own.
 * ========================================================================= */
#define T8_BAL1  "SELECT bal FROM acct WHERE id = 1;"
#define T8_BAL2  "SELECT bal FROM acct WHERE id = 2;"
#define T8_WRITE "UPDATE acct SET bal = (SELECT bal FROM acct WHERE id = 1) WHERE id = 2;"

static int t8_child(const char *path, int go_rd, int ready_wr, int64_t want, const char *pre_ddl) {
    sqlite3 *db = NULL;
    uint8_t b = 0;
    int64_t v = 0;
    if (pipe_recv_byte(go_rd, &b) != 0) return 10;
    if (sqlite3_open(path, &db) != SQLITE_OK) return 11;
    if (pre_ddl && exec_sql(db, pre_ddl) != SQLITE_OK) return 11;
    if (exec_sql(db, "BEGIN;") != SQLITE_OK) return 12;
    if (query_i64(db, T8_BAL1, &v) != SQLITE_OK || v != 999) return 13;
    if (exec_sql(db, T8_WRITE) != SQLITE_OK) return 14;
    if (pipe_send_byte(ready_wr, 1) != 0) return 15;
    if (pipe_recv_byte(go_rd, &b) != 0) return 16;

    int rc = exec_sql(db, "COMMIT;");
    if (rc != SQLITE_BUSY_SNAPSHOT) {
        fprintf(stderr, "child expected SQLITE_BUSY_SNAPSHOT (%d), got %d\n", SQLITE_BUSY_SNAPSHOT, rc);
        return 17;
    }
    if (exec_sql(db, "ROLLBACK;") != SQLITE_OK) return 18;
    if (query_i64(db, T8_BAL1, &v) != SQLITE_OK || v != want) return 19;
    if (query_i64(db, T8_BAL2, &v) != SQLITE_OK || v != 200) return 20;
    char ic[64] = {0};
    if (query_text(db, "PRAGMA integrity_check;", ic, sizeof(ic)) != SQLITE_OK || strcmp(ic, "ok") != 0) {
        fprintf(stderr, "child integrity_check after reset: %s\n", ic);
        return 22;
    }
    if (exec_sql(db, T8_WRITE) != SQLITE_OK) return 21;
    sqlite3_close(db);
    return 0;
}

/* `from_branch`: the parent is on branch b, not main, when it replaces main.
 * `extra_b_writes`: extra commits on b so b.commit_seq exceeds main's shm.commit_seq.
 * `child_pre_ddl`: DDL/writes the child commits on main before opening its fenced tx. */
static int t8_case(const char *op, int from_branch, int extra_b_writes,
                   const char *child_pre_ddl, int64_t want) {
    int ok = 1;
    char path[256];
    snprintf(path, sizeof(path), "/tmp/mp_test8_%ld.db", (long)getpid());
    unlink_db(path);

    sqlite3 *db = NULL;
    int c2p[2] = { -1, -1 };
    int p2c[2] = { -1, -1 };
    pid_t child = -1;

    CHECK(pipe(c2p) == 0 && pipe(p2c) == 0, "pipe failed");
    fflush(stdout);
    child = fork();
    CHECK(child >= 0, "fork failed");
    if (child == 0) {
        close(c2p[0]);
        close(p2c[1]);
        _exit(t8_child(path, p2c[0], c2p[1], want, child_pre_ddl));
    }
    close(c2p[1]); c2p[1] = -1;
    close(p2c[0]); p2c[0] = -1;

    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "parent open failed");
    CHECK(exec_sql(db,
        "CREATE TABLE acct(id INTEGER PRIMARY KEY, bal INTEGER);"
        "CREATE INDEX acct_bal ON acct(bal);"
        "INSERT INTO acct VALUES (1, 100), (2, 200);"
        "CREATE SNAPSHOT s0; CREATE BRANCH b; USE BRANCH b;"
        "UPDATE acct SET bal = 500 WHERE id = 1;"
        "USE BRANCH main;"
        "UPDATE acct SET bal = 999 WHERE id = 1;") == SQLITE_OK, "seed failed");
    if (from_branch) {
        CHECK(exec_sql(db, "USE BRANCH b;") == SQLITE_OK, "use b failed");
        for (int i = 0; i < extra_b_writes; i++) {
            CHECK(exec_sql(db, "UPDATE acct SET bal = 500 WHERE id = 1;") == SQLITE_OK, "extra b write failed");
        }
    }

    uint8_t sig = 0;
    CHECK(pipe_send_byte(p2c[1], 1) == 0, "signal child to begin failed");
    CHECK(pipe_recv_byte(c2p[0], &sig) == 0 && sig == 1, "wait child ready failed");
    CHECK(exec_sql(db, op) == SQLITE_OK, "`%s` failed: %s", op, sqlite3_errmsg(db));
    CHECK(pipe_send_byte(p2c[1], 1) == 0, "signal child to commit failed");

    int status = 0;
    CHECK(waitpid(child, &status, 0) == child, "waitpid child failed");
    child = -1;
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0, "child open across `%s`%s failed with code %d",
          op, from_branch ? " from b" : "", WIFEXITED(status) ? WEXITSTATUS(status) : -1);

    if (from_branch) CHECK(exec_sql(db, "USE BRANCH main;") == SQLITE_OK, "use main failed");
    int64_t v = 0;
    CHECK(query_i64(db, T8_BAL2, &v) == SQLITE_OK && v == want, "child's retry: acct[2] = %" PRId64, v);
    sqlite3_close(db);
    db = NULL;
    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "reopen failed");
    char ic[64] = {0};
    CHECK(query_text(db, "PRAGMA integrity_check;", ic, sizeof(ic)) == SQLITE_OK && strcmp(ic, "ok") == 0,
          "integrity_check: %s", ic);
    CHECK(query_i64(db, T8_BAL2, &v) == SQLITE_OK && v == want, "reopened acct[2] = %" PRId64, v);

cleanup:
    if (child > 0) { (void)kill(child, SIGKILL); (void)waitpid(child, NULL, 0); }
    if (c2p[0] >= 0) close(c2p[0]);
    if (c2p[1] >= 0) close(c2p[1]);
    if (p2c[0] >= 0) close(p2c[0]);
    if (p2c[1] >= 0) close(p2c[1]);
    if (db) sqlite3_close(db);
    unlink_db(path);
    return ok ? 0 : -1;
}

static int test8_cross_process_branch_reset_fencing(void) {
    for (int from_branch = 0; from_branch < 2; from_branch++) {
        if (t8_case("RESET BRANCH main TO SNAPSHOT s0", from_branch, 0, NULL, 100) != 0) return -1;
        if (t8_case("PROMOTE BRANCH b TO main FORCE", from_branch, 0, NULL, 500) != 0) return -1;
    }
    /* Scratch branch ahead of disk main while child commits DDL on main: parent must still
     * sync cp & table epochs from disk before bumping epochs and flushing. */
    if (t8_case("RESET BRANCH main TO SNAPSHOT s0", 1, 8,
                "CREATE INDEX tmp_idx ON acct(bal); DROP INDEX tmp_idx;", 100) != 0) return -1;
    if (t8_case("RESET BRANCH main TO SNAPSHOT s0", 1, 8,
                "CREATE INDEX extra_idx ON acct(bal);", 100) != 0) return -1;
    if (t8_case("PROMOTE BRANCH b TO main FORCE", 1, 8,
                "CREATE INDEX tmp_idx ON acct(bal); DROP INDEX tmp_idx;", 500) != 0) return -1;
    printf("  [PASS] Test 8: Cross-Process RESET/PROMOTE BRANCH Fencing (open transactions abort with SQLITE_BUSY_SNAPSHOT)\n");
    return 0;
}

static void run_test(int (*fn)(void)) {
    if (fn() == 0) g_passed++;
    else g_failed++;
}

int main(int argc, char **argv) {
    int single_proc_only = 0;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--single-proc") == 0) {
            single_proc_only = 1;
        }
    }

    printf("=== Path B Multi-Process (fork/SIGKILL) & Bigger-Than-RAM Verification Suite ===\n");
    if (!single_proc_only) {
        run_test(test1_multiprocess_readers_writers);
        run_test(test2_cross_process_snapshot_and_recycling);
        run_test(test3_cross_process_ssi_write_skew);
        run_test(test4_cross_process_ddl_visibility);
        run_test(test5_sigkill_dead_reader_recovery);
        run_test(test8_cross_process_branch_reset_fencing);
    }
    run_test(test6_bigger_than_ram_tiny_cache);
    run_test(test7_shm_slot_exhaustion_and_sticky_cap);

    db_engine_reclaim_epoch();
    db_engine_reclaim_epoch();
    printf("\nMulti-Process & Tiny-Cache Summary: %d passed, %d failed\n", g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
