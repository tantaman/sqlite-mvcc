/*
 * test_crash_torture.c — Crash & Torn-Page Torture Suite for Bedrock MVCC SQLite.
 *
 * Part A — Real fork() + SIGKILL Live-Writer Crash Torture:
 *   A1.  Mid-Commit SIGKILL Loop (30 kill cycles, 0..8000 us sweep)
 *   A2.  Multi-Process Concurrent Writers + Readers Under Live Writer SIGKILL
 *   A3a. Mid-DDL SIGKILL Loop — Autocommit DDL (12 kill cycles: CREATE/INDEX/INSERT/DROP)
 *   A3b. Mid-DDL SIGKILL Loop — Transactional DDL Atomicity (BEGIN CREATE/DROP + SIGKILL)
 *   A4.  Mid-VACUUM SIGKILL Torture (18 calibrated kill cycles across all phases + >5x shrink)
 *
 * Part B — Deterministic Torn-Page, Bit-Flip & Truncation CRC32 Corruption Recovery:
 *   B1. Torn / Corrupted Meta Slot 0 (garbage, zeros, half-page; with & without stale -shm)
 *   B2. Torn / Corrupted Meta Slot 1 (garbage, zeros, half-page; with & without stale -shm)
 *   B3. Both Meta Slots Corrupted (garbage, zeros, 1-bit CRC32 flip -> clean open failure)
 *   B4a. Bit-Flip Inside Live Catalog Page (CRC32 caught on open)
 *   B4b. Bit-Flip Inside Live B-Tree Data Page >= 2 (CRC32 caught on SELECT, no silent loss)
 *   B4c. Bit-Flip Inside Live Secondary Index Page >= 2 (CRC32 caught on indexed SELECT)
 *   B5. Mid-Page DB File Truncation (2000B, 6000B, size - 2048B -> no SIGBUS, no silent loss)
 *   B6a. Corrupted / Truncated -shm File Before Open (0B truncate + magic corrupt)
 *   B6b. Truncated -shm File (0B) While Open (no SIGBUS, no crash)
 *   B6c. Corrupted -shm Magic Header While Open (no SIGBUS, no crash)
 *   B7. Trailing Partial Garbage Bytes (+1337B) After EOF (ignored cleanly + commits + VACUUM)
 *
 * Every top-level test runs in an isolated process group with a strict watchdog timeout so
 * any deadlock, SIGBUS, SIGSEGV, SIGABRT, or ASan abort is caught and reported cleanly
 * without aborting the rest of the suite.
 */

#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "mvcc_sqlite.h"

/* =========================================================================
 * Common Helpers & On-Disk Constants (mirrors sqlite/cow-format.rkt)
 * ========================================================================= */

#define COW_PAGE_SIZE      4096U
#define COW_FRAME_MAGIC    0x4C4D4350U /* "LMCP" */
#define COW_META_MAGIC     0x4C4D434DU /* "LMCM" */

#define COW_PT_META        0U
#define COW_PT_BLEAF       1U
#define COW_PT_BINTERNAL   2U
#define COW_PT_KBLEAF      3U
#define COW_PT_KBINTERNAL  4U
#define COW_PT_CATALOG     5U
#define COW_PT_FREELIST    6U
#define COW_PT_OVERFLOW    7U

static pid_t g_root_pid = 0;
static int   g_passed   = 0;
static int   g_failed   = 0;

static void sleep_us(uint64_t us) {
    if (us == 0) return;
    struct timespec ts;
    ts.tv_sec  = (time_t)(us / 1000000ULL);
    ts.tv_nsec = (long)((us % 1000000ULL) * 1000ULL);
    while (nanosleep(&ts, &ts) == -1 && errno == EINTR) {
    }
}

static uint64_t monotonic_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)ts.tv_nsec / 1000ULL;
}

static void unlink_db(const char *path) {
    if (!path || !path[0]) return;
    (void)unlink(path);
    char side[512];
    snprintf(side, sizeof(side), "%s-shm", path);
    (void)unlink(side);
    snprintf(side, sizeof(side), "%s-wal", path);
    (void)unlink(side);
}

static void make_db_path(char *buf, size_t cap, const char *tag) {
    snprintf(buf, cap, "/tmp/mvcc_crash_%ld_%s.db", (long)g_root_pid, tag);
}

static int64_t file_size_bytes(const char *path) {
    struct stat st;
    if (stat(path, &st) != 0) return -1;
    return (int64_t)st.st_size;
}

static uint32_t load_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |
           ((uint32_t)p[3]);
}

static uint64_t load_be64(const uint8_t *p) {
    return ((uint64_t)load_be32(p) << 32) | (uint64_t)load_be32(p + 4);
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

static int waitpid_timeout(pid_t pid, int *status_out, int timeout_ms) {
    uint64_t start = monotonic_us();
    uint64_t limit = (uint64_t)timeout_ms * 1000ULL;
    for (;;) {
        int st = 0;
        pid_t r = waitpid(pid, &st, WNOHANG);
        if (r == pid) {
            if (status_out) *status_out = st;
            return 0;
        }
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (monotonic_us() - start >= limit) {
            return 1; /* timed out */
        }
        sleep_us(2000);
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
        int fin = sqlite3_finalize(st);
        return (fin == SQLITE_OK) ? SQLITE_OK : fin;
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
        int fin = sqlite3_finalize(st);
        return (fin == SQLITE_OK) ? SQLITE_OK : fin;
    }
    sqlite3_finalize(st);
    return (rc == SQLITE_DONE) ? SQLITE_ERROR : rc;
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

static int pwrite_all(int fd, const void *buf, size_t len, off_t off) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t done = 0;
    while (done < len) {
        ssize_t w = pwrite(fd, p + done, len - done, off + (off_t)done);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        done += (size_t)w;
    }
    return 0;
}

static int pread_all(int fd, void *buf, size_t len, off_t off) {
    uint8_t *p = (uint8_t *)buf;
    size_t done = 0;
    while (done < len) {
        ssize_t r = pread(fd, p + done, len - done, off + (off_t)done);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (r == 0) return -1;
        done += (size_t)r;
    }
    return 0;
}

static int copy_file(const char *src, const char *dst) {
    int in_fd = open(src, O_RDONLY);
    if (in_fd < 0) return -1;
    int out_fd = open(dst, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (out_fd < 0) {
        close(in_fd);
        return -1;
    }
    uint8_t buf[16384];
    for (;;) {
        ssize_t r = read(in_fd, buf, sizeof(buf));
        if (r < 0) {
            if (errno == EINTR) continue;
            close(in_fd);
            close(out_fd);
            return -1;
        }
        if (r == 0) break;
        size_t off = 0;
        while (off < (size_t)r) {
            ssize_t w = write(out_fd, buf + off, (size_t)r - off);
            if (w < 0) {
                if (errno == EINTR) continue;
                close(in_fd);
                close(out_fd);
                return -1;
            }
            off += (size_t)w;
        }
    }
    fsync(out_fd);
    close(in_fd);
    close(out_fd);
    return 0;
}

static void fill_garbage(uint8_t *buf, size_t len, uint32_t seed) {
    uint32_t x = seed ? seed : 0xDEADBEEFU;
    for (size_t i = 0; i < len; i++) {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        buf[i] = (uint8_t)(x & 0xFFU);
    }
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
 * Part A1: Mid-Commit SIGKILL Loop (30 kill cycles, 0..8000 us sweep)
 * ========================================================================= */

static int test_A1_mid_commit_sigkill(void) {
    int ok = 1;
    char path[256];
    make_db_path(path, sizeof(path), "A1");
    unlink_db(path);

    sqlite3 *db = NULL;
    pid_t child = -1;
    int rpipe[2] = { -1, -1 };

    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "init open failed");
    CHECK(exec_sql(db,
        "CREATE TABLE accounts(id INTEGER PRIMARY KEY, bal INTEGER NOT NULL, tag TEXT);"
        "CREATE INDEX idx_acct_bal ON accounts(bal);"
        "CREATE TABLE batches(id INTEGER PRIMARY KEY, batch_id INTEGER NOT NULL, "
        "  seq INTEGER NOT NULL, val INTEGER NOT NULL, payload TEXT);"
        "CREATE INDEX idx_batches_bid ON batches(batch_id);") == SQLITE_OK,
        "create schema failed: %s", sqlite3_errmsg(db));

    CHECK(exec_sql(db, "BEGIN;") == SQLITE_OK, "seed begin failed");
    for (int i = 1; i <= 200; i++) {
        char sql[200];
        snprintf(sql, sizeof(sql),
                 "INSERT INTO accounts VALUES (%d, 1000, 'seed_%03d_aaaaaaaaaaaaaaaaaaaa');", i, i);
        CHECK(exec_sql(db, sql) == SQLITE_OK, "seed acct %d failed", i);
    }
    CHECK(exec_sql(db, "COMMIT;") == SQLITE_OK, "seed commit failed");
    CHECK(sqlite3_close(db) == SQLITE_OK, "init close failed");
    db = NULL;

    static const uint64_t delays_us[30] = {
        0, 25, 50, 100, 150, 200, 300, 400, 500, 650,
        800, 1000, 1200, 1500, 1800, 2100, 2500, 2900, 3300, 3700,
        4100, 4500, 5000, 5500, 6000, 6500, 7000, 7500, 7800, 8000
    };

    int64_t total_batch_rows_seen = 0;
    int cycles_with_child_progress = 0;

    for (int cyc = 0; cyc < 30; cyc++) {
        CHECK(pipe(rpipe) == 0, "pipe failed at cycle %d", cyc);
        fflush(stdout);
        fflush(stderr);
        child = fork();
        CHECK(child >= 0, "fork failed at cycle %d", cyc);

        if (child == 0) {
            close(rpipe[0]);
            sqlite3 *cdb = NULL;
            if (sqlite3_open(path, &cdb) != SQLITE_OK) _exit(10);
            if (pipe_send_byte(rpipe[1], 1) != 0) _exit(11);
            close(rpipe[1]);

            for (int iter = 0; iter < 500; iter++) {
                if ((cyc & 1) == 0) {
                    /* Atomic multi-pair zero-sum transfer */
                    if (exec_sql(cdb, "BEGIN;") != SQLITE_OK) _exit(20);
                    for (int p = 0; p < 5; p++) {
                        int a = 1 + ((cyc * 17 + iter * 13 + p * 7) % 200);
                        int b = 1 + ((a + 37 + p * 11) % 200);
                        if (a == b) b = (b % 200) + 1;
                        int delta = 1 + ((iter + p) % 25);
                        char sql[256];
                        snprintf(sql, sizeof(sql),
                                 "UPDATE accounts SET bal = bal - %d, tag = 'c%d_i%d_p%d_from' WHERE id = %d;",
                                 delta, cyc, iter, p, a);
                        if (exec_sql(cdb, sql) != SQLITE_OK) _exit(21);
                        snprintf(sql, sizeof(sql),
                                 "UPDATE accounts SET bal = bal + %d, tag = 'c%d_i%d_p%d_to' WHERE id = %d;",
                                 delta, cyc, iter, p, b);
                        if (exec_sql(cdb, sql) != SQLITE_OK) _exit(22);
                    }
                    if (exec_sql(cdb, "COMMIT;") != SQLITE_OK) _exit(23);
                } else {
                    /* Atomic 50-row batch insert + paired transfer */
                    int64_t batch_id = (int64_t)cyc * 10000 + (int64_t)iter + 1;
                    int64_t base_id  = batch_id * 100;
                    if (exec_sql(cdb, "BEGIN;") != SQLITE_OK) _exit(30);
                    for (int s = 0; s < 50; s++) {
                        char sql[256];
                        snprintf(sql, sizeof(sql),
                                 "INSERT INTO batches VALUES (%" PRId64 ", %" PRId64 ", %d, %" PRId64 ", 'batch_%06" PRId64 "_s%02d_payload_0123456789');",
                                 base_id + s, batch_id, s, batch_id + s, batch_id, s);
                        if (exec_sql(cdb, sql) != SQLITE_OK) _exit(31);
                    }
                    int a = 1 + ((cyc * 19 + iter * 5) % 200);
                    int b = 1 + ((a + 53) % 200);
                    char sql[256];
                    snprintf(sql, sizeof(sql),
                             "UPDATE accounts SET bal = bal - 7 WHERE id = %d;"
                             "UPDATE accounts SET bal = bal + 7 WHERE id = %d;",
                             a, b);
                    if (exec_sql(cdb, sql) != SQLITE_OK) _exit(32);
                    if (exec_sql(cdb, "COMMIT;") != SQLITE_OK) _exit(33);
                }
            }
            sqlite3_close(cdb);
            _exit(0);
        }

        close(rpipe[1]); rpipe[1] = -1;
        uint8_t ready = 0;
        CHECK(pipe_recv_byte(rpipe[0], &ready) == 0 && ready == 1,
              "cycle %d: wait child ready failed", cyc);
        close(rpipe[0]); rpipe[0] = -1;

        sleep_us(delays_us[cyc]);
        (void)kill(child, SIGKILL);
        int st = 0;
        CHECK(waitpid(child, &st, 0) == child, "cycle %d: waitpid failed", cyc);
        child = -1;

        /* Cold reopen immediately after SIGKILL */
        CHECK(sqlite3_open(path, &db) == SQLITE_OK,
              "cycle %d (delay=%" PRIu64 " us): cold reopen failed", cyc, delays_us[cyc]);

        int64_t cnt = 0, sum_bal = 0;
        CHECK(query_2_i64(db, "SELECT COUNT(*), SUM(bal) FROM accounts;", &cnt, &sum_bal) == SQLITE_OK,
              "cycle %d: query accounts failed: %s", cyc, sqlite3_errmsg(db));
        CHECK(cnt == 200 && sum_bal == 200000,
              "cycle %d: accounts invariant BROKEN! cnt=%" PRId64 " sum=%" PRId64 " (expected 200, 200000)",
              cyc, cnt, sum_bal);

        int64_t idx_cnt = 0, idx_sum = 0;
        CHECK(query_2_i64(db, "SELECT COUNT(*), SUM(bal) FROM accounts WHERE bal > -1000000000;",
                          &idx_cnt, &idx_sum) == SQLITE_OK,
              "cycle %d: indexed accounts query failed", cyc);
        CHECK(idx_cnt == 200 && idx_sum == 200000,
              "cycle %d: accounts index mismatch! idx_cnt=%" PRId64 " idx_sum=%" PRId64,
              cyc, idx_cnt, idx_sum);

        int64_t b_cnt = 0;
        CHECK(query_i64(db, "SELECT COUNT(*) FROM batches;", &b_cnt) == SQLITE_OK,
              "cycle %d: query batches count failed", cyc);
        CHECK((b_cnt % 50) == 0,
              "cycle %d: TORN BATCH! batches count=%" PRId64 " (not a multiple of 50!)",
              cyc, b_cnt);

        int64_t b_idx_cnt = 0;
        CHECK(query_i64(db, "SELECT COUNT(*) FROM batches WHERE batch_id >= 0;", &b_idx_cnt) == SQLITE_OK,
              "cycle %d: indexed batches count failed", cyc);
        CHECK(b_idx_cnt == b_cnt,
              "cycle %d: batches index mismatch! tbl=%" PRId64 " idx=%" PRId64,
              cyc, b_cnt, b_idx_cnt);

        /* Verify every batch_id group has exact 50 rows and exact arithmetic sum */
        sqlite3_stmt *gst = NULL;
        CHECK(sqlite3_prepare_v2(db,
              "SELECT batch_id, COUNT(*), SUM(val) FROM batches GROUP BY batch_id;",
              -1, &gst, NULL) == SQLITE_OK,
              "cycle %d: prepare group verify failed", cyc);
        int gstep = SQLITE_OK;
        while ((gstep = sqlite3_step(gst)) == SQLITE_ROW) {
            int64_t bid  = sqlite3_column_int64(gst, 0);
            int64_t gcnt = sqlite3_column_int64(gst, 1);
            int64_t gsum = sqlite3_column_int64(gst, 2);
            int64_t exp_sum = 50 * bid + 1225; /* sum_{s=0..49} (bid + s) */
            if (gcnt != 50 || gsum != exp_sum) {
                sqlite3_finalize(gst);
                CHECK(0, "cycle %d: batch %" PRId64 " CORRUPT! cnt=%" PRId64 " sum=%" PRId64 " (exp 50, %" PRId64 ")",
                      cyc, bid, gcnt, gsum, exp_sum);
            }
        }
        CHECK(gstep == SQLITE_DONE, "cycle %d: group scan ended with rc=%d (%s)",
              cyc, gstep, sqlite3_errmsg(db));
        sqlite3_finalize(gst);

        if (b_cnt > total_batch_rows_seen) {
            cycles_with_child_progress++;
            total_batch_rows_seen = b_cnt;
        }

        /* Immediately execute and commit a new write transaction in parent (proves dead writer lock reclaimed!) */
        CHECK(exec_sql(db,
              "BEGIN;"
              "UPDATE accounts SET bal = bal - 1, tag = 'parent_ok' WHERE id = 1;"
              "UPDATE accounts SET bal = bal + 1, tag = 'parent_ok' WHERE id = 2;"
              "COMMIT;") == SQLITE_OK,
              "cycle %d: parent post-SIGKILL commit failed: %s", cyc, sqlite3_errmsg(db));

        CHECK(sqlite3_close(db) == SQLITE_OK, "cycle %d: close failed", cyc);
        db = NULL;
    }

    printf("  [PASS] Part A1: Mid-Commit SIGKILL Loop (30 cycles, 0..8000 us; %" PRId64 " atomic batch rows in %d progressing batch cycles, 0 corruption, 0 hangs)\n",
           total_batch_rows_seen, cycles_with_child_progress);

cleanup:
    if (child > 0) { (void)kill(child, SIGKILL); (void)waitpid(child, NULL, 0); }
    if (rpipe[0] >= 0) close(rpipe[0]);
    if (rpipe[1] >= 0) close(rpipe[1]);
    if (db) sqlite3_close(db);
    unlink_db(path);
    return ok ? 0 : -1;
}

/* =========================================================================
 * Part A2: Multi-Process Concurrent Writers + Readers Under Live Writer SIGKILL
 * ========================================================================= */

static int test_A2_multiprocess_concurrent_under_sigkill(void) {
    int ok = 1;
    char path[256];
    char stop_flag[280];
    make_db_path(path, sizeof(path), "A2");
    snprintf(stop_flag, sizeof(stop_flag), "%s.stop", path);
    unlink_db(path);
    (void)unlink(stop_flag);

    sqlite3 *db = NULL;
    pid_t readers[2] = { -1, -1 };
    pid_t surv_writer = -1;
    pid_t doomed = -1;
    int ready_pipe[2] = { -1, -1 };
    int doomed_pipe[2] = { -1, -1 };

    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "init open failed");
    CHECK(exec_sql(db,
        "CREATE TABLE ledger(id INTEGER PRIMARY KEY, bal INTEGER NOT NULL, ver INTEGER NOT NULL);"
        "CREATE TABLE surv_log(id INTEGER PRIMARY KEY, seq INTEGER NOT NULL, val INTEGER NOT NULL);"
        "CREATE TABLE doom_log(id INTEGER PRIMARY KEY, batch INTEGER NOT NULL, val INTEGER NOT NULL);"
        "CREATE INDEX idx_doom_batch ON doom_log(batch);") == SQLITE_OK,
        "schema create failed: %s", sqlite3_errmsg(db));
    CHECK(exec_sql(db, "BEGIN;") == SQLITE_OK, "seed begin");
    for (int i = 1; i <= 100; i++) {
        char sql[128];
        snprintf(sql, sizeof(sql), "INSERT INTO ledger VALUES (%d, 1000, 0);", i);
        CHECK(exec_sql(db, sql) == SQLITE_OK, "seed ledger %d", i);
    }
    CHECK(exec_sql(db, "COMMIT;") == SQLITE_OK, "seed commit");
    CHECK(sqlite3_close(db) == SQLITE_OK, "init close");
    db = NULL;

    CHECK(pipe(ready_pipe) == 0, "ready_pipe failed");

    /* Spawn 2 continuous reader processes */
    for (int r = 0; r < 2; r++) {
        fflush(stdout);
        fflush(stderr);
        pid_t pid = fork();
        CHECK(pid >= 0, "fork reader %d failed", r);
        if (pid == 0) {
            close(ready_pipe[0]);
            sqlite3 *cdb = NULL;
            if (sqlite3_open(path, &cdb) != SQLITE_OK) _exit(10);
            if (pipe_send_byte(ready_pipe[1], 1) != 0) _exit(11);
            close(ready_pipe[1]);

            int64_t prev_surv = 0;
            int64_t prev_doom = 0;
            int64_t queries = 0;
            while (access(stop_flag, F_OK) != 0 || queries < 100) {
                /* Mix autocommit and explicit BEGIN..COMMIT multi-statement snapshots */
                if ((queries & 1) == 0) {
                    if (exec_sql(cdb, "BEGIN;") != SQLITE_OK) {
                        fprintf(stderr, "reader %d BEGIN failed: %s\n", r, sqlite3_errmsg(cdb));
                        _exit(20);
                    }
                }
                int64_t cnt = 0, sum_bal = 0;
                int rc = query_2_i64(cdb, "SELECT COUNT(*), SUM(bal) FROM ledger;", &cnt, &sum_bal);
                if (rc != SQLITE_OK) {
                    fprintf(stderr, "reader %d ledger query failed rc=%d (%s)\n", r, rc, sqlite3_errmsg(cdb));
                    _exit(21);
                }
                if (cnt != 100 || sum_bal != 100000) {
                    fprintf(stderr, "reader %d SAW TORN LEDGER! cnt=%" PRId64 " sum=%" PRId64 "\n",
                            r, cnt, sum_bal);
                    _exit(22);
                }
                int64_t dcnt = 0;
                rc = query_i64(cdb, "SELECT COUNT(*) FROM doom_log;", &dcnt);
                if (rc != SQLITE_OK) {
                    fprintf(stderr, "reader %d doom_log query failed rc=%d (%s)\n", r, rc, sqlite3_errmsg(cdb));
                    _exit(23);
                }
                if ((dcnt % 20) != 0 || dcnt < prev_doom) {
                    fprintf(stderr, "reader %d SAW TORN/REGRESSING DOOM_LOG! dcnt=%" PRId64 " prev=%" PRId64 "\n",
                            r, dcnt, prev_doom);
                    _exit(24);
                }
                int64_t scnt = 0;
                rc = query_i64(cdb, "SELECT COUNT(*) FROM surv_log;", &scnt);
                if (rc != SQLITE_OK) {
                    fprintf(stderr, "reader %d surv_log query failed rc=%d (%s)\n", r, rc, sqlite3_errmsg(cdb));
                    _exit(25);
                }
                if (scnt < prev_surv) {
                    fprintf(stderr, "reader %d SAW REGRESSING SURV_LOG! scnt=%" PRId64 " prev=%" PRId64 "\n",
                            r, scnt, prev_surv);
                    _exit(26);
                }
                if ((queries & 1) == 0) {
                    if (exec_sql(cdb, "COMMIT;") != SQLITE_OK) {
                        fprintf(stderr, "reader %d COMMIT failed: %s\n", r, sqlite3_errmsg(cdb));
                        _exit(27);
                    }
                }
                prev_doom = dcnt;
                prev_surv = scnt;
                queries++;
                sleep_us(200);
            }
            sqlite3_close(cdb);
            _exit(0);
        }
        readers[r] = pid;
    }

    /* Spawn 1 continuous surviving writer process (operates on ledger 1..50 + surv_log) */
    fflush(stdout);
    fflush(stderr);
    surv_writer = fork();
    CHECK(surv_writer >= 0, "fork surviving writer failed");
    if (surv_writer == 0) {
        close(ready_pipe[0]);
        sqlite3 *cdb = NULL;
        if (sqlite3_open(path, &cdb) != SQLITE_OK) _exit(30);
        sqlite3_busy_timeout(cdb, 5000);
        if (pipe_send_byte(ready_pipe[1], 1) != 0) _exit(31);
        close(ready_pipe[1]);

        for (int seq = 1; seq <= 60; seq++) {
            int retries = 0;
            for (;;) {
                int a = 1 + ((seq * 7) % 50);
                int b = 1 + ((a + 13) % 50);
                if (a == b) b = (b % 50) + 1;
                char sql[256];
                if (exec_sql(cdb, "BEGIN;") != SQLITE_OK) _exit(32);
                snprintf(sql, sizeof(sql),
                         "UPDATE ledger SET bal = bal - 5, ver = ver + 1 WHERE id = %d;"
                         "UPDATE ledger SET bal = bal + 5, ver = ver + 1 WHERE id = %d;"
                         "INSERT INTO surv_log VALUES (%d, %d, %d);",
                         a, b, seq, seq, seq * 10);
                int erc = exec_sql(cdb, sql);
                if (erc != SQLITE_OK) {
                    exec_sql(cdb, "ROLLBACK;");
                    if ((erc == SQLITE_BUSY || erc == SQLITE_BUSY_SNAPSHOT) && retries < 20) {
                        retries++;
                        sleep_us(500);
                        continue;
                    }
                    fprintf(stderr, "surviving writer exec seq=%d failed rc=%d (%s)\n",
                            seq, erc, sqlite3_errmsg(cdb));
                    _exit(33);
                }
                int crc = exec_sql(cdb, "COMMIT;");
                if (crc == SQLITE_OK) break;
                exec_sql(cdb, "ROLLBACK;");
                if ((crc == SQLITE_BUSY || crc == SQLITE_BUSY_SNAPSHOT) && retries < 20) {
                    retries++;
                    sleep_us(500);
                    continue;
                }
                fprintf(stderr, "surviving writer commit seq=%d failed rc=%d (%s)\n",
                        seq, crc, sqlite3_errmsg(cdb));
                _exit(34);
            }
            sleep_us(400);
        }
        sqlite3_close(cdb);
        _exit(0);
    }

    close(ready_pipe[1]); ready_pipe[1] = -1;
    for (int i = 0; i < 3; i++) {
        uint8_t b = 0;
        CHECK(pipe_recv_byte(ready_pipe[0], &b) == 0 && b == 1, "wait worker %d ready failed", i);
    }
    close(ready_pipe[0]); ready_pipe[0] = -1;

    /* Repeatedly spawn and SIGKILL doomed writer processes while readers + surviving writer run */
    static const uint64_t doom_delays[12] = {
        300, 800, 1500, 2200, 500, 3000, 1200, 4000, 700, 2500, 5000, 1800
    };
    for (int k = 0; k < 12; k++) {
        CHECK(pipe(doomed_pipe) == 0, "doomed_pipe failed");
        fflush(stdout);
        fflush(stderr);
        doomed = fork();
        CHECK(doomed >= 0, "fork doomed %d failed", k);
        if (doomed == 0) {
            close(doomed_pipe[0]);
            sqlite3 *cdb = NULL;
            if (sqlite3_open(path, &cdb) != SQLITE_OK) _exit(40);
            if (pipe_send_byte(doomed_pipe[1], 1) != 0) _exit(41);
            close(doomed_pipe[1]);

            for (int it = 0; it < 200; it++) {
                int64_t batch = (int64_t)(k + 1) * 1000 + it;
                if (exec_sql(cdb, "BEGIN;") != SQLITE_OK) _exit(42);
                int a = 51 + ((k * 11 + it * 7) % 50);
                int b = 51 + ((a - 51 + 19) % 50);
                if (a == b) b = 51 + ((b - 51 + 1) % 50);
                char sql[256];
                snprintf(sql, sizeof(sql),
                         "UPDATE ledger SET bal = bal - 3, ver = ver + 1 WHERE id = %d;"
                         "UPDATE ledger SET bal = bal + 3, ver = ver + 1 WHERE id = %d;",
                         a, b);
                if (exec_sql(cdb, sql) != SQLITE_OK) {
                    exec_sql(cdb, "ROLLBACK;");
                    continue;
                }
                int batch_ok = 1;
                for (int s = 0; s < 20; s++) {
                    snprintf(sql, sizeof(sql),
                             "INSERT INTO doom_log VALUES (%" PRId64 ", %" PRId64 ", %" PRId64 ");",
                             batch * 100 + s, batch, batch + s);
                    if (exec_sql(cdb, sql) != SQLITE_OK) {
                        exec_sql(cdb, "ROLLBACK;");
                        batch_ok = 0;
                        break;
                    }
                }
                if (!batch_ok) continue;
                int crc = exec_sql(cdb, "COMMIT;");
                if (crc != SQLITE_OK) {
                    exec_sql(cdb, "ROLLBACK;");
                }
            }
            sqlite3_close(cdb);
            _exit(0);
        }
        close(doomed_pipe[1]); doomed_pipe[1] = -1;
        uint8_t rb = 0;
        CHECK(pipe_recv_byte(doomed_pipe[0], &rb) == 0 && rb == 1, "wait doomed %d ready failed", k);
        close(doomed_pipe[0]); doomed_pipe[0] = -1;

        sleep_us(doom_delays[k]);
        (void)kill(doomed, SIGKILL);
        int st = 0;
        CHECK(waitpid(doomed, &st, 0) == doomed, "waitpid doomed %d failed", k);
        doomed = -1;
    }

    /* Wait for surviving writer (proves it never deadlocked on any dead doomed writer!) */
    int sw_st = 0;
    CHECK(waitpid_timeout(surv_writer, &sw_st, 20000) == 0,
          "surviving writer DEADLOCKED / TIMED OUT after doomed writer SIGKILLs!");
    surv_writer = -1;
    CHECK(WIFEXITED(sw_st) && WEXITSTATUS(sw_st) == 0,
          "surviving writer failed abnormally (status=%d, code=%d, sig=%d)",
          sw_st, WIFEXITED(sw_st) ? WEXITSTATUS(sw_st) : -1,
          WIFSIGNALED(sw_st) ? WTERMSIG(sw_st) : 0);

    /* Stop the 2 continuous readers and verify clean exit */
    int sfd = open(stop_flag, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (sfd >= 0) close(sfd);

    for (int r = 0; r < 2; r++) {
        int rst = 0;
        CHECK(waitpid_timeout(readers[r], &rst, 15000) == 0,
              "reader %d TIMED OUT!", r);
        readers[r] = -1;
        CHECK(WIFEXITED(rst) && WEXITSTATUS(rst) == 0,
              "reader %d failed abnormally (status=%d, code=%d, sig=%d)",
              r, rst, WIFEXITED(rst) ? WEXITSTATUS(rst) : -1,
              WIFSIGNALED(rst) ? WTERMSIG(rst) : 0);
    }

    /* Cold reopen and verify exact final invariants */
    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "final cold reopen failed");
    int64_t lcnt = 0, lsum = 0, scnt = 0, ssum = 0, dcnt = 0;
    CHECK(query_2_i64(db, "SELECT COUNT(*), SUM(bal) FROM ledger;", &lcnt, &lsum) == SQLITE_OK,
          "final ledger query failed");
    CHECK(lcnt == 100 && lsum == 100000,
          "final ledger BROKEN: cnt=%" PRId64 " sum=%" PRId64, lcnt, lsum);
    CHECK(query_2_i64(db, "SELECT COUNT(*), SUM(val) FROM surv_log;", &scnt, &ssum) == SQLITE_OK,
          "final surv_log query failed");
    CHECK(scnt == 60 && ssum == 18300,
          "final surv_log mismatch: cnt=%" PRId64 " sum=%" PRId64 " (exp 60, 18300)", scnt, ssum);
    CHECK(query_i64(db, "SELECT COUNT(*) FROM doom_log;", &dcnt) == SQLITE_OK,
          "final doom_log count failed");
    CHECK((dcnt % 20) == 0,
          "final doom_log TORN: cnt=%" PRId64 " (not multiple of 20)", dcnt);

    sqlite3_stmt *dst = NULL;
    CHECK(sqlite3_prepare_v2(db, "SELECT batch, COUNT(*), SUM(val) FROM doom_log GROUP BY batch;",
                             -1, &dst, NULL) == SQLITE_OK, "prepare doom group failed");
    int dstep = SQLITE_OK;
    while ((dstep = sqlite3_step(dst)) == SQLITE_ROW) {
        int64_t b = sqlite3_column_int64(dst, 0);
        int64_t c = sqlite3_column_int64(dst, 1);
        int64_t s = sqlite3_column_int64(dst, 2);
        if (c != 20 || s != 20 * b + 190) {
            sqlite3_finalize(dst);
            CHECK(0, "doom batch %" PRId64 " CORRUPT: cnt=%" PRId64 " sum=%" PRId64, b, c, s);
        }
    }
    CHECK(dstep == SQLITE_DONE, "doom group scan error rc=%d", dstep);
    sqlite3_finalize(dst);

    CHECK(exec_sql(db, "INSERT INTO surv_log VALUES (999, 999, 9990);") == SQLITE_OK,
          "post-test write failed");

    printf("  [PASS] Part A2: Multi-Process Concurrent (2 readers + 1 surviving writer [60/60 commits] + 12 doomed writer SIGKILLs; %" PRId64 " atomic doom rows, 0 torn reads, 0 deadlocks)\n",
           dcnt);

cleanup:
    if (doomed > 0) { (void)kill(doomed, SIGKILL); (void)waitpid(doomed, NULL, 0); }
    if (surv_writer > 0) { (void)kill(surv_writer, SIGKILL); (void)waitpid(surv_writer, NULL, 0); }
    for (int r = 0; r < 2; r++) {
        if (readers[r] > 0) { (void)kill(readers[r], SIGKILL); (void)waitpid(readers[r], NULL, 0); }
    }
    if (ready_pipe[0] >= 0) close(ready_pipe[0]);
    if (ready_pipe[1] >= 0) close(ready_pipe[1]);
    if (doomed_pipe[0] >= 0) close(doomed_pipe[0]);
    if (doomed_pipe[1] >= 0) close(doomed_pipe[1]);
    if (db) sqlite3_close(db);
    (void)unlink(stop_flag);
    unlink_db(path);
    return ok ? 0 : -1;
}

/* =========================================================================
 * Part A3a: Mid-DDL SIGKILL Loop — Autocommit DDL (12 kill cycles)
 * ========================================================================= */

static int verify_catalog_consistency(sqlite3 *db, int cyc, int check_txdyn_strict,
                                      int *out_dyn_tables, char *errbuf, size_t errcap) {
    char tables[512][64];
    int n_tables = 0;
    char idx_names[512][64];
    char idx_tbls[512][64];
    int n_indexes = 0;

    sqlite3_stmt *mst = NULL;
    if (sqlite3_prepare_v2(db, "SELECT type, name, tbl_name FROM sqlite_master;", -1, &mst, NULL) != SQLITE_OK) {
        snprintf(errbuf, errcap, "cycle %d: prepare sqlite_master failed: %s", cyc, sqlite3_errmsg(db));
        return -1;
    }
    int mstep = SQLITE_OK;
    while ((mstep = sqlite3_step(mst)) == SQLITE_ROW) {
        const char *ty = (const char *)sqlite3_column_text(mst, 0);
        const char *nm = (const char *)sqlite3_column_text(mst, 1);
        const char *tn = (const char *)sqlite3_column_text(mst, 2);
        if (!ty || !nm || !tn) {
            sqlite3_finalize(mst);
            snprintf(errbuf, errcap, "cycle %d: NULL column in sqlite_master", cyc);
            return -1;
        }
        if (strcmp(ty, "table") == 0) {
            if (n_tables < 512) {
                for (int j = 0; j < n_tables; j++) {
                    if (strcmp(tables[j], nm) == 0) {
                        sqlite3_finalize(mst);
                        snprintf(errbuf, errcap, "cycle %d: duplicate table '%s' in sqlite_master", cyc, nm);
                        return -1;
                    }
                }
                snprintf(tables[n_tables++], 64, "%s", nm);
            }
        } else if (strcmp(ty, "index") == 0) {
            if (n_indexes < 512) {
                for (int j = 0; j < n_indexes; j++) {
                    if (strcmp(idx_names[j], nm) == 0) {
                        sqlite3_finalize(mst);
                        snprintf(errbuf, errcap, "cycle %d: duplicate index '%s' in sqlite_master", cyc, nm);
                        return -1;
                    }
                }
                snprintf(idx_names[n_indexes], 64, "%s", nm);
                snprintf(idx_tbls[n_indexes], 64, "%s", tn);
                n_indexes++;
            }
        }
    }
    sqlite3_finalize(mst);
    if (mstep != SQLITE_DONE) {
        snprintf(errbuf, errcap, "cycle %d: sqlite_master scan error rc=%d", cyc, mstep);
        return -1;
    }

    /* Zero dangling indexes: every index's tbl_name MUST exist as a table */
    for (int i = 0; i < n_indexes; i++) {
        int found = 0;
        for (int j = 0; j < n_tables; j++) {
            if (strcmp(idx_tbls[i], tables[j]) == 0) { found = 1; break; }
        }
        if (!found) {
            snprintf(errbuf, errcap, "cycle %d: DANGLING INDEX '%s' references missing table '%s'!",
                     cyc, idx_names[i], idx_tbls[i]);
            return -1;
        }
    }

    /* Every table in sqlite_master is cleanly queryable with atomic row counts */
    for (int j = 0; j < n_tables; j++) {
        char qsql[160];
        int64_t tcnt = -1;
        snprintf(qsql, sizeof(qsql), "SELECT COUNT(*) FROM \"%s\";", tables[j]);
        if (query_i64(db, qsql, &tcnt) != SQLITE_OK) {
            snprintf(errbuf, errcap, "cycle %d: failed to query table '%s': %s",
                     cyc, tables[j], sqlite3_errmsg(db));
            return -1;
        }
        if (strncmp(tables[j], "dyn_", 4) == 0) {
            if (tcnt != 0 && tcnt != 25) {
                snprintf(errbuf, errcap, "cycle %d: dyn table '%s' has partial row count %" PRId64 " (exp 0 or 25)!",
                         cyc, tables[j], tcnt);
                return -1;
            }
        } else if (check_txdyn_strict && strncmp(tables[j], "txdyn_", 6) == 0) {
            if (tcnt != 25) {
                snprintf(errbuf, errcap,
                         "cycle %d: UNCOMMITTED TX DDL LEAKED! table '%s' persisted with %" PRId64 " rows (exp 25) after SIGKILL before COMMIT!",
                         cyc, tables[j], tcnt);
                return -1;
            }
            char exp_idx[96];
            snprintf(exp_idx, sizeof(exp_idx), "idx_%s", tables[j]);
            int found_idx = 0;
            for (int i = 0; i < n_indexes; i++) {
                if (strcmp(idx_names[i], exp_idx) == 0) { found_idx = 1; break; }
            }
            if (!found_idx) {
                snprintf(errbuf, errcap,
                         "cycle %d: UNCOMMITTED TX DDL LEAKED! table '%s' missing its index '%s'!",
                         cyc, tables[j], exp_idx);
                return -1;
            }
        }
    }

    if (out_dyn_tables) *out_dyn_tables = (n_tables > 0) ? (n_tables - 1) : 0;
    return 0;
}

static int test_A3a_mid_ddl_autocommit_sigkill(void) {
    int ok = 1;
    char path[256];
    make_db_path(path, sizeof(path), "A3a");
    unlink_db(path);

    sqlite3 *db = NULL;
    pid_t child = -1;
    int rpipe[2] = { -1, -1 };

    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "init open failed");
    CHECK(exec_sql(db,
        "CREATE TABLE base_tbl(id INTEGER PRIMARY KEY, k INTEGER NOT NULL, name TEXT);"
        "CREATE INDEX idx_base_k ON base_tbl(k);") == SQLITE_OK, "create base_tbl failed");
    CHECK(exec_sql(db, "BEGIN;") == SQLITE_OK, "seed begin");
    for (int i = 1; i <= 100; i++) {
        char sql[160];
        snprintf(sql, sizeof(sql), "INSERT INTO base_tbl VALUES (%d, %d, 'base_%03d');", i, i * 3, i);
        CHECK(exec_sql(db, sql) == SQLITE_OK, "seed base_tbl %d", i);
    }
    CHECK(exec_sql(db, "COMMIT;") == SQLITE_OK, "seed commit");
    CHECK(sqlite3_close(db) == SQLITE_OK, "init close");
    db = NULL;

    static const uint64_t ddl_delays[12] = {
        0, 150, 400, 800, 1200, 1800, 2500, 3500, 4500, 6000, 8000, 10000
    };
    int total_dyn_tables_observed = 0;

    for (int cyc = 0; cyc < 12; cyc++) {
        CHECK(pipe(rpipe) == 0, "pipe failed at cycle %d", cyc);
        fflush(stdout);
        fflush(stderr);
        child = fork();
        CHECK(child >= 0, "fork failed at cycle %d", cyc);

        if (child == 0) {
            close(rpipe[0]);
            sqlite3 *cdb = NULL;
            if (sqlite3_open(path, &cdb) != SQLITE_OK) _exit(10);
            if (pipe_send_byte(rpipe[1], 1) != 0) _exit(11);
            close(rpipe[1]);

            for (int it = 0; it < 60; it++) {
                char sql[512];
                snprintf(sql, sizeof(sql),
                         "CREATE TABLE dyn_%d_%d(id INTEGER PRIMARY KEY, v INTEGER, txt TEXT);",
                         cyc, it);
                if (exec_sql(cdb, sql) != SQLITE_OK) _exit(20);
                snprintf(sql, sizeof(sql),
                         "CREATE INDEX idx_dyn_%d_%d ON dyn_%d_%d(v);",
                         cyc, it, cyc, it);
                if (exec_sql(cdb, sql) != SQLITE_OK) _exit(21);
                if (exec_sql(cdb, "BEGIN;") != SQLITE_OK) _exit(22);
                for (int r = 1; r <= 25; r++) {
                    snprintf(sql, sizeof(sql),
                             "INSERT INTO dyn_%d_%d VALUES (%d, %d, 'row_%d_%d_%d');",
                             cyc, it, r, r * 10, cyc, it, r);
                    if (exec_sql(cdb, sql) != SQLITE_OK) _exit(23);
                }
                if (exec_sql(cdb, "COMMIT;") != SQLITE_OK) _exit(24);
                /* Drop every other iteration to exercise DROP TABLE + index drop */
                if ((it & 1) == 1) {
                    snprintf(sql, sizeof(sql), "DROP TABLE dyn_%d_%d;", cyc, it);
                    if (exec_sql(cdb, sql) != SQLITE_OK) _exit(25);
                }
            }
            sqlite3_close(cdb);
            _exit(0);
        }

        close(rpipe[1]); rpipe[1] = -1;
        uint8_t ready = 0;
        CHECK(pipe_recv_byte(rpipe[0], &ready) == 0 && ready == 1,
              "cycle %d: wait ready failed", cyc);
        close(rpipe[0]); rpipe[0] = -1;

        sleep_us(ddl_delays[cyc]);
        (void)kill(child, SIGKILL);
        int st = 0;
        CHECK(waitpid(child, &st, 0) == child, "cycle %d: waitpid failed", cyc);
        child = -1;

        CHECK(sqlite3_open(path, &db) == SQLITE_OK, "cycle %d: cold reopen failed", cyc);

        /* 1. Baseline table & index 100% intact */
        int64_t bcnt = 0, bsum = 0, bicnt = 0;
        CHECK(query_2_i64(db, "SELECT COUNT(*), SUM(k) FROM base_tbl;", &bcnt, &bsum) == SQLITE_OK,
              "cycle %d: base_tbl query failed: %s", cyc, sqlite3_errmsg(db));
        CHECK(bcnt == 100 && bsum == 15150,
              "cycle %d: base_tbl CORRUPT! cnt=%" PRId64 " sum=%" PRId64, cyc, bcnt, bsum);
        CHECK(query_i64(db, "SELECT COUNT(*) FROM base_tbl WHERE k >= 3;", &bicnt) == SQLITE_OK && bicnt == 100,
              "cycle %d: base_tbl index query failed (bicnt=%" PRId64 ")", cyc, bicnt);

        /* 2. Full catalog consistency check */
        char cerr[256] = {0};
        CHECK(verify_catalog_consistency(db, cyc, 0, &total_dyn_tables_observed, cerr, sizeof(cerr)) == 0,
              "%s", cerr);

        /* 3. Post-crash DDL + DML + DROP succeeds cleanly */
        char psql[512];
        snprintf(psql, sizeof(psql),
                 "CREATE TABLE post_ok_%d(id INTEGER PRIMARY KEY, x INTEGER);"
                 "CREATE INDEX idx_post_ok_%d ON post_ok_%d(x);"
                 "INSERT INTO post_ok_%d VALUES (1, 777), (2, 888);"
                 "DELETE FROM post_ok_%d WHERE id = 1;"
                 "DROP TABLE post_ok_%d;",
                 cyc, cyc, cyc, cyc, cyc, cyc);
        CHECK(exec_sql(db, psql) == SQLITE_OK,
              "cycle %d: post-crash DDL+DML failed: %s", cyc, sqlite3_errmsg(db));

        CHECK(sqlite3_close(db) == SQLITE_OK, "cycle %d: close failed", cyc);
        db = NULL;
    }

    printf("  [PASS] Part A3a: Mid-DDL SIGKILL Loop — Autocommit DDL (12 cycles, %d live dynamic tables, 0 dangling indexes, baseline intact, post-crash DDL+DML OK)\n",
           total_dyn_tables_observed);

cleanup:
    if (child > 0) { (void)kill(child, SIGKILL); (void)waitpid(child, NULL, 0); }
    if (rpipe[0] >= 0) close(rpipe[0]);
    if (rpipe[1] >= 0) close(rpipe[1]);
    if (db) sqlite3_close(db);
    unlink_db(path);
    return ok ? 0 : -1;
}

/* =========================================================================
 * Part A3b: Mid-DDL SIGKILL — Transactional DDL Crash Atomicity
 *   Verifies that DDL inside BEGIN ... (SIGKILL before COMMIT) NEVER leaks
 *   uncommitted CREATE TABLE or permanently destroys uncommitted DROP TABLE!
 * ========================================================================= */

static int test_A3b_mid_tx_ddl_sigkill_atomicity(void) {
    int ok = 1;
    char path[256];
    make_db_path(path, sizeof(path), "A3b");
    unlink_db(path);

    sqlite3 *db = NULL;
    pid_t child = -1;
    int rpipe[2] = { -1, -1 };

    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "init open failed");
    CHECK(exec_sql(db,
        "CREATE TABLE precious(id INTEGER PRIMARY KEY, v INTEGER NOT NULL);"
        "INSERT INTO precious VALUES (1, 100), (2, 200), (3, 300);") == SQLITE_OK,
        "seed precious failed");
    CHECK(sqlite3_close(db) == SQLITE_OK, "init close");
    db = NULL;

    /* Subtest 1: BEGIN; CREATE TABLE uncommitted_tbl ...; <SIGKILL before COMMIT> */
    CHECK(pipe(rpipe) == 0, "pipe 1 failed");
    fflush(stdout);
    fflush(stderr);
    child = fork();
    CHECK(child >= 0, "fork 1 failed");
    if (child == 0) {
        close(rpipe[0]);
        sqlite3 *cdb = NULL;
        if (sqlite3_open(path, &cdb) != SQLITE_OK) _exit(10);
        if (exec_sql(cdb, "BEGIN;") != SQLITE_OK) _exit(11);
        if (exec_sql(cdb,
            "CREATE TABLE uncommitted_tbl(id INTEGER PRIMARY KEY, x INT);"
            "CREATE INDEX idx_uncommitted ON uncommitted_tbl(x);"
            "INSERT INTO uncommitted_tbl VALUES (1, 42);") != SQLITE_OK) _exit(12);
        /* Signal parent BEFORE COMMIT and wait to be SIGKILLed! */
        if (pipe_send_byte(rpipe[1], 1) != 0) _exit(13);
        close(rpipe[1]);
        for (;;) pause();
    }
    close(rpipe[1]); rpipe[1] = -1;
    uint8_t ready = 0;
    CHECK(pipe_recv_byte(rpipe[0], &ready) == 0 && ready == 1, "wait child 1 failed");
    close(rpipe[0]); rpipe[0] = -1;
    (void)kill(child, SIGKILL);
    (void)waitpid(child, NULL, 0);
    child = -1;

    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "reopen after uncommitted CREATE failed");
    int64_t leaked = 0;
    CHECK(query_i64(db, "SELECT COUNT(*) FROM sqlite_master WHERE name='uncommitted_tbl';", &leaked) == SQLITE_OK,
          "query sqlite_master failed");
    int64_t leaked_rows = -1;
    if (leaked > 0) {
        (void)query_i64(db, "SELECT COUNT(*) FROM uncommitted_tbl;", &leaked_rows);
    }
    sqlite3_close(db);
    db = NULL;

    /* Subtest 2: BEGIN; DROP TABLE precious; <SIGKILL before COMMIT> */
    CHECK(pipe(rpipe) == 0, "pipe 2 failed");
    fflush(stdout);
    fflush(stderr);
    child = fork();
    CHECK(child >= 0, "fork 2 failed");
    if (child == 0) {
        close(rpipe[0]);
        sqlite3 *cdb = NULL;
        if (sqlite3_open(path, &cdb) != SQLITE_OK) _exit(20);
        if (exec_sql(cdb, "BEGIN;") != SQLITE_OK) _exit(21);
        if (exec_sql(cdb, "DROP TABLE precious;") != SQLITE_OK) _exit(22);
        /* Signal parent BEFORE COMMIT and wait to be SIGKILLed! */
        if (pipe_send_byte(rpipe[1], 1) != 0) _exit(23);
        close(rpipe[1]);
        for (;;) pause();
    }
    close(rpipe[1]); rpipe[1] = -1;
    ready = 0;
    CHECK(pipe_recv_byte(rpipe[0], &ready) == 0 && ready == 1, "wait child 2 failed");
    close(rpipe[0]); rpipe[0] = -1;
    (void)kill(child, SIGKILL);
    (void)waitpid(child, NULL, 0);
    child = -1;

    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "reopen after uncommitted DROP failed");
    int64_t precious_exists = 0, precious_sum = 0;
    CHECK(query_i64(db, "SELECT COUNT(*) FROM sqlite_master WHERE name='precious';", &precious_exists) == SQLITE_OK,
          "query sqlite_master for precious failed");
    if (precious_exists > 0) {
        (void)query_i64(db, "SELECT SUM(v) FROM precious;", &precious_sum);
    }
    sqlite3_close(db);
    db = NULL;

    CHECK(leaked == 0 && precious_exists == 1 && precious_sum == 600,
          "TX DDL CRASH-ATOMICITY VIOLATION: uncommitted CREATE leaked=%lld (with %lld rows instead of rolled back); "
          "uncommitted DROP left precious_exists=%lld (sum=%lld, expected exists=1 sum=600)!",
          (long long)leaked, (long long)leaked_rows,
          (long long)precious_exists, (long long)precious_sum);

    printf("  [PASS] Part A3b: Transactional DDL Crash Atomicity (uncommitted CREATE rolled back, uncommitted DROP preserved precious table)\n");

cleanup:
    if (child > 0) { (void)kill(child, SIGKILL); (void)waitpid(child, NULL, 0); }
    if (rpipe[0] >= 0) close(rpipe[0]);
    if (rpipe[1] >= 0) close(rpipe[1]);
    if (db) sqlite3_close(db);
    unlink_db(path);
    return ok ? 0 : -1;
}

/* =========================================================================
 * Part A4: Mid-VACUUM SIGKILL Torture (18 calibrated kill cycles + >5x shrink)
 * ========================================================================= */

static void make_vault_payload(int id, char *out, size_t len) {
    int n = snprintf(out, len + 1, "VAULT_%04d:", id);
    if (n < 0) n = 0;
    for (size_t i = (size_t)n; i < len; i++) {
        out[i] = (char)('a' + ((id * 13 + (int)i * 7) % 26));
    }
    out[len] = '\0';
}

typedef struct {
    uint64_t txid;
    uint64_t prev_txid;
    uint64_t catalog_pid;
    uint64_t catalog_txid;
    uint64_t next_page_id;
    int      valid;
} DiskMetaInfo;

static int read_disk_meta(const char *path, int slot, DiskMetaInfo *out) {
    memset(out, 0, sizeof(*out));
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    uint8_t page[COW_PAGE_SIZE];
    int r = pread_all(fd, page, COW_PAGE_SIZE, (off_t)slot * (off_t)COW_PAGE_SIZE);
    close(fd);
    if (r != 0) return -1;
    uint32_t magic = load_be32(page);
    uint32_t ver   = load_be32(page + 4);
    if (magic == COW_META_MAGIC && ver == 6) {
        out->valid        = 1;
        out->txid         = load_be64(page + 8);
        out->prev_txid    = load_be64(page + 16);
        out->catalog_pid  = load_be64(page + 24);
        out->catalog_txid = load_be64(page + 32);
        out->next_page_id = load_be64(page + 56);
    }
    return 0;
}

static int seed_and_bloat_vacuum_db(const char *path, int init_schema, uint64_t *out_checksum) {
    sqlite3 *db = NULL;
    if (sqlite3_open(path, &db) != SQLITE_OK) return -1;

    if (init_schema) {
        if (exec_sql(db,
            "CREATE TABLE vault(id INTEGER PRIMARY KEY, amt INTEGER NOT NULL, pad TEXT NOT NULL);"
            "CREATE INDEX idx_vault_amt ON vault(amt);") != SQLITE_OK) {
            sqlite3_close(db);
            return -1;
        }
        if (exec_sql(db, "BEGIN;") != SQLITE_OK) { sqlite3_close(db); return -1; }
        sqlite3_stmt *ins0 = NULL;
        if (sqlite3_prepare_v2(db, "INSERT INTO vault VALUES (?1, ?2, ?3);", -1, &ins0, NULL) != SQLITE_OK) {
            sqlite3_close(db);
            return -1;
        }
        /* 100 baseline live rows x 1024B (~100 KB live -> ~30 live pages) */
        for (int i = 1; i <= 100; i++) {
            char pad[1025];
            make_vault_payload(i, pad, 1024);
            sqlite3_reset(ins0);
            sqlite3_bind_int(ins0, 1, i);
            sqlite3_bind_int(ins0, 2, i * 17);
            sqlite3_bind_text(ins0, 3, pad, 1024, SQLITE_TRANSIENT);
            if (sqlite3_step(ins0) != SQLITE_DONE) {
                sqlite3_finalize(ins0);
                sqlite3_close(db);
                return -1;
            }
        }
        sqlite3_finalize(ins0);
        if (exec_sql(db, "COMMIT;") != SQLITE_OK) { sqlite3_close(db); return -1; }
    }

    /* Bloat to ~2.5 MB by inserting 1,200 ~1,400B rows then deleting them (so clean VACUUM shrinks > 10x!) */
    char junk[1401];
    memset(junk, 'Z', 1400);
    junk[1400] = '\0';

    if (exec_sql(db, "BEGIN;") != SQLITE_OK) { sqlite3_close(db); return -1; }
    sqlite3_stmt *ins = NULL;
    if (sqlite3_prepare_v2(db, "INSERT INTO vault VALUES (?1, ?2, ?3);", -1, &ins, NULL) != SQLITE_OK) {
        sqlite3_close(db);
        return -1;
    }
    for (int i = 1001; i <= 2200; i++) {
        sqlite3_reset(ins);
        sqlite3_bind_int(ins, 1, i);
        sqlite3_bind_int(ins, 2, i);
        sqlite3_bind_text(ins, 3, junk, 1400, SQLITE_STATIC);
        if (sqlite3_step(ins) != SQLITE_DONE) {
            sqlite3_finalize(ins);
            sqlite3_close(db);
            return -1;
        }
    }
    sqlite3_finalize(ins);
    if (exec_sql(db, "COMMIT;") != SQLITE_OK) { sqlite3_close(db); return -1; }

    /* Delete all 1,200 bloat rows in a second commit so file stays ~2.5+ MB */
    if (exec_sql(db, "DELETE FROM vault WHERE id >= 1001;") != SQLITE_OK) {
        sqlite3_close(db);
        return -1;
    }

    if (out_checksum) {
        uint64_t h = 14695981039346656037ULL;
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(db, "SELECT id, amt, pad FROM vault ORDER BY id;", -1, &st, NULL) != SQLITE_OK) {
            sqlite3_close(db);
            return -1;
        }
        while (sqlite3_step(st) == SQLITE_ROW) {
            int64_t id  = sqlite3_column_int64(st, 0);
            int64_t amt = sqlite3_column_int64(st, 1);
            const char *txt = (const char *)sqlite3_column_text(st, 2);
            int n = sqlite3_column_bytes(st, 2);
            h = fnv1a_i64(h, id);
            h = fnv1a_i64(h, amt);
            if (txt && n > 0) h = fnv1a_mix(h, txt, (size_t)n);
        }
        sqlite3_finalize(st);
        *out_checksum = h;
    }

    sqlite3_close(db);
    return 0;
}

static int verify_vault_db(sqlite3 *db, uint64_t expected_checksum, char *errbuf, size_t errcap) {
    int64_t cnt = 0, sum_amt = 0, idx_cnt = 0, idx_sum = 0;
    if (query_2_i64(db, "SELECT COUNT(*), SUM(amt) FROM vault;", &cnt, &sum_amt) != SQLITE_OK) {
        snprintf(errbuf, errcap, "SELECT COUNT/SUM failed: %s", sqlite3_errmsg(db));
        return -1;
    }
    if (cnt != 100 || sum_amt != 85850) {
        snprintf(errbuf, errcap, "vault invariant mismatch: cnt=%" PRId64 " sum=%" PRId64 " (exp 100, 85850)",
                 cnt, sum_amt);
        return -1;
    }
    if (query_2_i64(db, "SELECT COUNT(*), SUM(amt) FROM vault WHERE amt >= 17;", &idx_cnt, &idx_sum) != SQLITE_OK) {
        snprintf(errbuf, errcap, "indexed vault query failed: %s", sqlite3_errmsg(db));
        return -1;
    }
    if (idx_cnt != 100 || idx_sum != 85850) {
        snprintf(errbuf, errcap, "vault index mismatch: cnt=%" PRId64 " sum=%" PRId64, idx_cnt, idx_sum);
        return -1;
    }

    uint64_t h = 14695981039346656037ULL;
    int64_t seen = 0;
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, "SELECT id, amt, pad FROM vault ORDER BY id;", -1, &st, NULL) != SQLITE_OK) {
        snprintf(errbuf, errcap, "prepare scan failed: %s", sqlite3_errmsg(db));
        return -1;
    }
    int rc = SQLITE_OK;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        int64_t id  = sqlite3_column_int64(st, 0);
        int64_t amt = sqlite3_column_int64(st, 1);
        const char *txt = (const char *)sqlite3_column_text(st, 2);
        int n = sqlite3_column_bytes(st, 2);
        h = fnv1a_i64(h, id);
        h = fnv1a_i64(h, amt);
        if (txt && n > 0) h = fnv1a_mix(h, txt, (size_t)n);
        seen++;
    }
    sqlite3_finalize(st);
    if (rc != SQLITE_DONE) {
        snprintf(errbuf, errcap, "scan ended rc=%d (%s)", rc, sqlite3_errmsg(db));
        return -1;
    }
    if (seen != 100 || h != expected_checksum) {
        snprintf(errbuf, errcap, "checksum mismatch: seen=%" PRId64 " got=%016" PRIx64 " exp=%016" PRIx64,
                 seen, h, expected_checksum);
        return -1;
    }
    return 0;
}

static int test_A4_mid_vacuum_sigkill(void) {
    int ok = 1;
    char path[256];
    char cal_path[256];
    make_db_path(path, sizeof(path), "A4");
    make_db_path(cal_path, sizeof(cal_path), "A4_cal");
    unlink_db(path);
    unlink_db(cal_path);

    sqlite3 *db = NULL;
    pid_t child = -1;
    int rpipe[2] = { -1, -1 };

    /* Calibrate single VACUUM duration on an identical ~1.5 MB bloated DB */
    uint64_t cal_ck = 0;
    CHECK(seed_and_bloat_vacuum_db(cal_path, 1, &cal_ck) == 0, "calibration seed failed");
    int64_t cal_sz = file_size_bytes(cal_path);
    CHECK(cal_sz > 1000000, "calibration DB too small: %" PRId64 " bytes", cal_sz);

    uint64_t t0 = monotonic_us();
    CHECK(sqlite3_open(cal_path, &db) == SQLITE_OK, "cal open failed");
    uint64_t t_vac0 = monotonic_us();
    CHECK(exec_sql(db, "VACUUM;") == SQLITE_OK, "cal VACUUM failed: %s", sqlite3_errmsg(db));
    uint64_t vac_us = monotonic_us() - t_vac0;
    CHECK(sqlite3_close(db) == SQLITE_OK, "cal close failed");
    db = NULL;
    (void)t0;
    if (vac_us < 400) vac_us = 400;
    unlink_db(cal_path);

    /* Create primary bloated DB */
    uint64_t base_checksum = 0;
    CHECK(seed_and_bloat_vacuum_db(path, 1, &base_checksum) == 0, "seed primary bloated DB failed");

    /* Sweep 18 kill points from 0% to 120% of calibrated VACUUM time */
    static const int pcts[18] = {
        0, 5, 10, 15, 22, 28, 35, 42, 50, 58, 66, 74, 82, 90, 98, 105, 112, 120
    };
    int killed_mid_flight = 0;
    int hit_pre_p1 = 0, hit_p1 = 0, hit_p2a = 0, hit_p2b_pre_trunc = 0, hit_post_trunc = 0;

    for (int cyc = 0; cyc < 18; cyc++) {
        /* Ensure DB is bloated (> 1.5 MB) before every VACUUM kill cycle */
        int64_t cur_sz = file_size_bytes(path);
        if (cur_sz < 1500000) {
            CHECK(seed_and_bloat_vacuum_db(path, 0, NULL) == 0,
                  "cycle %d: re-bloat failed", cyc);
            cur_sz = file_size_bytes(path);
            CHECK(cur_sz > 1500000, "cycle %d: re-bloated size %" PRId64 " too small", cyc, cur_sz);
        }

        DiskMetaInfo bm0, bm1;
        CHECK(read_disk_meta(path, 0, &bm0) == 0 && read_disk_meta(path, 1, &bm1) == 0,
              "cycle %d: read pre-VACUUM meta failed", cyc);
        uint64_t pre_txid = (bm0.txid >= bm1.txid) ? bm0.txid : bm1.txid;

        uint64_t delay = (vac_us * (uint64_t)pcts[cyc]) / 100ULL;

        CHECK(pipe(rpipe) == 0, "cycle %d: pipe failed", cyc);
        fflush(stdout);
        fflush(stderr);
        child = fork();
        CHECK(child >= 0, "cycle %d: fork failed", cyc);

        if (child == 0) {
            close(rpipe[0]);
            sqlite3 *cdb = NULL;
            if (sqlite3_open(path, &cdb) != SQLITE_OK) _exit(10);
            if (pipe_send_byte(rpipe[1], 1) != 0) _exit(11);
            close(rpipe[1]);

            int vrc = exec_sql(cdb, "VACUUM;");
            sqlite3_close(cdb);
            _exit(vrc == SQLITE_OK ? 0 : 20);
        }

        close(rpipe[1]); rpipe[1] = -1;
        uint8_t ready = 0;
        CHECK(pipe_recv_byte(rpipe[0], &ready) == 0 && ready == 1,
              "cycle %d: wait ready failed", cyc);
        close(rpipe[0]); rpipe[0] = -1;

        sleep_us(delay);
        (void)kill(child, SIGKILL);
        int st = 0;
        CHECK(waitpid(child, &st, 0) == child, "cycle %d: waitpid failed", cyc);
        child = -1;
        if (WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL) {
            killed_mid_flight++;
        } else {
            CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0,
                  "cycle %d: VACUUM child failed before SIGKILL (status=%d, code=%d)",
                  cyc, st, WIFEXITED(st) ? WEXITSTATUS(st) : -1);
        }

        /* Classify exact VACUUM phase reached on disk before reopening */
        DiskMetaInfo am0, am1;
        (void)read_disk_meta(path, 0, &am0);
        (void)read_disk_meta(path, 1, &am1);
        uint64_t post_txid = 0;
        if (am0.valid && am0.txid > post_txid) post_txid = am0.txid;
        if (am1.valid && am1.txid > post_txid) post_txid = am1.txid;
        int64_t after_sz = file_size_bytes(path);
        uint64_t delta = (post_txid >= pre_txid) ? (post_txid - pre_txid) : 0;
        if (delta == 0) hit_pre_p1++;
        else if (delta == 1) hit_p1++;
        else if (delta == 2) hit_p2a++;
        else if (after_sz > 0 && after_sz * 5 >= cur_sz) hit_p2b_pre_trunc++;
        else hit_post_trunc++;

        /* Cold reopen and verify 100% integrity + normal write succeeds */
        CHECK(sqlite3_open(path, &db) == SQLITE_OK,
              "cycle %d (pct=%d%%, delay=%" PRIu64 " us): cold reopen failed",
              cyc, pcts[cyc], delay);

        char vmsg[256] = {0};
        CHECK(verify_vault_db(db, base_checksum, vmsg, sizeof(vmsg)) == 0,
              "cycle %d (pct=%d%%): %s", cyc, pcts[cyc], vmsg);

        /* Verify normal write + delete commits cleanly post-VACUUM-crash */
        CHECK(exec_sql(db, "INSERT INTO vault VALUES (9999, 1, 'post_vac_crash');") == SQLITE_OK,
              "cycle %d: post-crash insert failed: %s", cyc, sqlite3_errmsg(db));
        int64_t c101 = 0;
        CHECK(query_i64(db, "SELECT COUNT(*) FROM vault;", &c101) == SQLITE_OK && c101 == 101,
              "cycle %d: post-crash insert count=%" PRId64, cyc, c101);
        CHECK(exec_sql(db, "DELETE FROM vault WHERE id = 9999;") == SQLITE_OK,
              "cycle %d: post-crash delete failed: %s", cyc, sqlite3_errmsg(db));

        CHECK(sqlite3_close(db) == SQLITE_OK, "cycle %d: close failed", cyc);
        db = NULL;
    }

    /* Final clean VACUUM on bloated DB MUST succeed and shrink > 5x */
    if (file_size_bytes(path) < 1000000) {
        CHECK(seed_and_bloat_vacuum_db(path, 0, NULL) == 0, "final re-bloat failed");
    }
    int64_t sz_before = file_size_bytes(path);
    CHECK(sz_before > 1000000, "final pre-VACUUM size too small: %" PRId64, sz_before);

    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "final VACUUM open failed");
    CHECK(exec_sql(db, "VACUUM;") == SQLITE_OK, "final clean VACUUM failed: %s", sqlite3_errmsg(db));
    CHECK(sqlite3_close(db) == SQLITE_OK, "final VACUUM close failed");
    db = NULL;

    int64_t sz_after = file_size_bytes(path);
    CHECK(sz_after > 0 && sz_after * 5 < sz_before,
          "final clean VACUUM did not shrink > 5x: %" PRId64 " -> %" PRId64 " bytes",
          sz_before, sz_after);

    /* Final cold reopen verify */
    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "post-VACUUM cold reopen failed");
    char vmsg[256] = {0};
    CHECK(verify_vault_db(db, base_checksum, vmsg, sizeof(vmsg)) == 0,
          "post-VACUUM verify failed: %s", vmsg);
    CHECK(sqlite3_close(db) == SQLITE_OK, "post-VACUUM close failed");
    db = NULL;

    printf("  [PASS] Part A4: Mid-VACUUM SIGKILL Torture (18 cycles, cal=%" PRIu64 " us, %d killed mid-flight, phases[preP1=%d P1=%d P2A=%d P2B=%d trunc=%d]; final VACUUM %" PRId64 " -> %" PRId64 " bytes [%.1fx])\n",
           vac_us, killed_mid_flight, hit_pre_p1, hit_p1, hit_p2a, hit_p2b_pre_trunc, hit_post_trunc,
           sz_before, sz_after, (double)sz_before / (double)sz_after);

cleanup:
    if (child > 0) { (void)kill(child, SIGKILL); (void)waitpid(child, NULL, 0); }
    if (rpipe[0] >= 0) close(rpipe[0]);
    if (rpipe[1] >= 0) close(rpipe[1]);
    if (db) sqlite3_close(db);
    unlink_db(cal_path);
    unlink_db(path);
    return ok ? 0 : -1;
}

/* =========================================================================
 * Part B Common Fixtures (Multi-Commit DB with Both Meta Slots Populated)
 * ========================================================================= */

/*
 * Builds a clean multi-commit DB where:
 *   - Commit 1: CREATE TABLE items + CREATE INDEX idx_items_grp
 *   - Commit 2 (previous meta slot): 60 rows, id=1..60,  SUM(val) = 18300
 *   - Commit 3 (latest meta slot):  100 rows, id=1..100, SUM(val) = 50500
 * Both Meta Slot 0 and Meta Slot 1 hold valid distinct committed snapshots!
 */
static int build_part_b_fixture_impl(const char *path, int close_db);

/* The Part B fixture as a process crash leaves it: built by a child that exits without
 * closing. A clean close writes a self-anchored copy of the newest meta into the other slot
 * (so both slots then hold the last commit); after a crash the slots still hold the last two
 * commits, which B1/B2 need. */
static int build_part_b_fixture_crashed(const char *path) {
    fflush(stdout);
    fflush(stderr);
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) _exit(build_part_b_fixture_impl(path, 0) == 0 ? 0 : 1);
    int status = 0;
    if (waitpid(pid, &status, 0) != pid) return -1;
    return (WIFEXITED(status) && WEXITSTATUS(status) == 0) ? 0 : -1;
}

static int build_part_b_fixture_impl(const char *path, int close_db) {
    unlink_db(path);
    sqlite3 *db = NULL;
    if (sqlite3_open(path, &db) != SQLITE_OK) return -1;
    /* FULL ensures Commit 2 (60 rows) and Commit 3 (100 rows) alternate durable meta slots 0 & 1. */
    if (exec_sql(db, "PRAGMA synchronous=FULL;") != SQLITE_OK) { sqlite3_close(db); return -1; }

    if (exec_sql(db,
        "CREATE TABLE items(id INTEGER PRIMARY KEY, grp INTEGER NOT NULL, "
        "  val INTEGER NOT NULL, body TEXT NOT NULL);"
        "CREATE INDEX idx_items_grp ON items(grp);") != SQLITE_OK) {
        sqlite3_close(db);
        return -1;
    }

    char body[201];
    if (exec_sql(db, "BEGIN;") != SQLITE_OK) { sqlite3_close(db); return -1; }
    for (int i = 1; i <= 60; i++) {
        memset(body, 'A' + (i % 26), 200);
        body[200] = '\0';
        char sql[320];
        snprintf(sql, sizeof(sql), "INSERT INTO items VALUES (%d, %d, %d, 'r%03d_%s');",
                 i, i % 10, i * 10, i, body);
        if (exec_sql(db, sql) != SQLITE_OK) { sqlite3_close(db); return -1; }
    }
    if (exec_sql(db, "COMMIT;") != SQLITE_OK) { sqlite3_close(db); return -1; }

    if (exec_sql(db, "BEGIN;") != SQLITE_OK) { sqlite3_close(db); return -1; }
    for (int i = 61; i <= 100; i++) {
        memset(body, 'a' + (i % 26), 200);
        body[200] = '\0';
        char sql[320];
        snprintf(sql, sizeof(sql), "INSERT INTO items VALUES (%d, %d, %d, 'r%03d_%s');",
                 i, i % 10, i * 10, i, body);
        if (exec_sql(db, sql) != SQLITE_OK) { sqlite3_close(db); return -1; }
    }
    if (exec_sql(db, "COMMIT;") != SQLITE_OK) { sqlite3_close(db); return -1; }

    if (!close_db) return 0;
    if (sqlite3_close(db) != SQLITE_OK) return -1;
    return 0;
}

static int build_part_b_fixture(const char *path) {
    return build_part_b_fixture_impl(path, 1);
}

static int verify_items_valid_snapshot(sqlite3 *db, int64_t *out_cnt, int64_t *out_sum,
                                       char *errbuf, size_t errcap) {
    int64_t cnt = 0, sum_v = 0, icnt = 0, isum = 0;
    if (query_2_i64(db, "SELECT COUNT(*), SUM(val) FROM items;", &cnt, &sum_v) != SQLITE_OK) {
        snprintf(errbuf, errcap, "SELECT items failed: %s", sqlite3_errmsg(db));
        return -1;
    }
    if (!((cnt == 100 && sum_v == 50500) || (cnt == 60 && sum_v == 18300))) {
        snprintf(errbuf, errcap, "unexpected items snapshot: cnt=%" PRId64 " sum=%" PRId64
                 " (expected (100,50500) or (60,18300))", cnt, sum_v);
        return -1;
    }
    if (query_2_i64(db, "SELECT COUNT(*), SUM(val) FROM items WHERE grp >= 0;", &icnt, &isum) != SQLITE_OK) {
        snprintf(errbuf, errcap, "indexed items query failed: %s", sqlite3_errmsg(db));
        return -1;
    }
    if (icnt != cnt || isum != sum_v) {
        snprintf(errbuf, errcap, "index/table mismatch: tbl=(%" PRId64 ",%" PRId64 ") idx=(%" PRId64 ",%" PRId64 ")",
                 cnt, sum_v, icnt, isum);
        return -1;
    }
    /* Scan every row and validate body prefix */
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, "SELECT id, grp, val, body FROM items ORDER BY id;", -1, &st, NULL) != SQLITE_OK) {
        snprintf(errbuf, errcap, "prepare row scan failed: %s", sqlite3_errmsg(db));
        return -1;
    }
    int64_t expected_id = 1;
    int step = SQLITE_OK;
    while ((step = sqlite3_step(st)) == SQLITE_ROW) {
        int64_t id  = sqlite3_column_int64(st, 0);
        int64_t grp = sqlite3_column_int64(st, 1);
        int64_t val = sqlite3_column_int64(st, 2);
        const char *txt = (const char *)sqlite3_column_text(st, 3);
        char prefix[16];
        snprintf(prefix, sizeof(prefix), "r%03" PRId64 "_", id);
        if (id != expected_id || grp != (id % 10) || val != id * 10 ||
            !txt || strncmp(txt, prefix, 5) != 0) {
            sqlite3_finalize(st);
            snprintf(errbuf, errcap, "corrupt row at id=%" PRId64 " (exp %" PRId64 ")", id, expected_id);
            return -1;
        }
        expected_id++;
    }
    sqlite3_finalize(st);
    if (step != SQLITE_DONE || expected_id - 1 != cnt) {
        snprintf(errbuf, errcap, "row scan incomplete: step=%d rows=%" PRId64 "/%" PRId64,
                 step, expected_id - 1, cnt);
        return -1;
    }
    if (out_cnt) *out_cnt = cnt;
    if (out_sum) *out_sum = sum_v;
    return 0;
}

/* =========================================================================
 * Part B1 & B2: Torn / Corrupted Meta Slot 0 or Slot 1
 * ========================================================================= */

static int run_meta_slot_corruption(int target_slot, const char *tag) {
    int ok = 1;
    char base[256], path[256], shm_path[280];
    make_db_path(base, sizeof(base), tag);
    snprintf(path, sizeof(path), "%s.work", base);
    snprintf(shm_path, sizeof(shm_path), "%s-shm", path);
    unlink_db(base);
    unlink_db(path);

    sqlite3 *db = NULL;
    CHECK(build_part_b_fixture_crashed(base) == 0, "fixture build failed");

    DiskMetaInfo m0, m1;
    CHECK(read_disk_meta(base, 0, &m0) == 0 && m0.valid, "meta slot 0 invalid in fixture");
    CHECK(read_disk_meta(base, 1, &m1) == 0 && m1.valid, "meta slot 1 invalid in fixture");
    CHECK(m0.txid != m1.txid, "meta slots did not alternate: %" PRIu64 " vs %" PRIu64, m0.txid, m1.txid);

    int newer_slot = (m0.txid > m1.txid) ? 0 : 1;
    int64_t expected_cnt = (target_slot == newer_slot) ? 60 : 100;
    int64_t expected_sum = (target_slot == newer_slot) ? 18300 : 50500;

    /* Test 3 corruption modes x 2 shm states (unlinked vs stale -shm preserved) */
    const char *mode_names[3] = { "garbage", "all-zeros", "torn-half-page" };
    for (int mode = 0; mode < 3; mode++) {
        for (int keep_shm = 0; keep_shm <= 1; keep_shm++) {
            unlink_db(path);
            CHECK(copy_file(base, path) == 0, "copy fixture failed");
            if (keep_shm) {
                char base_shm[280];
                snprintf(base_shm, sizeof(base_shm), "%s-shm", base);
                (void)copy_file(base_shm, shm_path);
            }

            int fd = open(path, O_RDWR);
            CHECK(fd >= 0, "open work db failed");
            uint8_t buf[COW_PAGE_SIZE];
            off_t off = (off_t)target_slot * (off_t)COW_PAGE_SIZE;
            if (mode == 0) {
                fill_garbage(buf, COW_PAGE_SIZE, 0xCAFE0000U + (uint32_t)target_slot * 17U);
                CHECK(pwrite_all(fd, buf, COW_PAGE_SIZE, off) == 0, "pwrite garbage failed");
            } else if (mode == 1) {
                memset(buf, 0, COW_PAGE_SIZE);
                CHECK(pwrite_all(fd, buf, COW_PAGE_SIZE, off) == 0, "pwrite zeros failed");
            } else {
                fill_garbage(buf, 2048, 0xBEEF1234U);
                CHECK(pwrite_all(fd, buf, 2048, off + 2048) == 0, "pwrite torn-half failed");
            }
            fsync(fd);
            close(fd);

            CHECK(sqlite3_open(path, &db) == SQLITE_OK,
                  "slot %d (%s, keep_shm=%d): cold reopen failed!",
                  target_slot, mode_names[mode], keep_shm);

            int64_t cnt = 0, sum_v = 0;
            char emsg[256] = {0};
            CHECK(verify_items_valid_snapshot(db, &cnt, &sum_v, emsg, sizeof(emsg)) == 0,
                  "slot %d (%s, keep_shm=%d): %s", target_slot, mode_names[mode], keep_shm, emsg);
            CHECK(cnt == expected_cnt && sum_v == expected_sum,
                  "slot %d (%s, keep_shm=%d): recovered (%" PRId64 ",%" PRId64 ") expected (%" PRId64 ",%" PRId64 ")",
                  target_slot, mode_names[mode], keep_shm, cnt, sum_v, expected_cnt, expected_sum);

            /* Subsequent commit MUST work and heal the corrupted meta slot! */
            CHECK(exec_sql(db, "INSERT INTO items VALUES (201, 1, 2010, 'r201_healed_after_meta_corrupt');") == SQLITE_OK,
                  "slot %d (%s, keep_shm=%d): subsequent commit failed: %s",
                  target_slot, mode_names[mode], keep_shm, sqlite3_errmsg(db));
            CHECK(sqlite3_close(db) == SQLITE_OK, "close after heal failed");
            db = NULL;

            /* Reopen again and verify the new commit survived */
            CHECK(sqlite3_open(path, &db) == SQLITE_OK,
                  "slot %d (%s, keep_shm=%d): post-heal reopen failed",
                  target_slot, mode_names[mode], keep_shm);
            int64_t c2 = 0, s2 = 0;
            CHECK(query_2_i64(db, "SELECT COUNT(*), SUM(val) FROM items;", &c2, &s2) == SQLITE_OK,
                  "slot %d (%s, keep_shm=%d): post-heal query failed",
                  target_slot, mode_names[mode], keep_shm);
            CHECK(c2 == expected_cnt + 1 && s2 == expected_sum + 2010,
                  "slot %d (%s, keep_shm=%d): post-heal mismatch (%" PRId64 ",%" PRId64 ") vs (%" PRId64 ",%" PRId64 ")",
                  target_slot, mode_names[mode], keep_shm, c2, s2, expected_cnt + 1, expected_sum + 2010);
            CHECK(sqlite3_close(db) == SQLITE_OK, "final close failed");
            db = NULL;
        }
    }

    printf("  [PASS] Part %s: Corrupted Meta Slot %d (%s slot; garbage + zeros + torn-half x {clean,stale}-shm -> fell back to Slot %d with %" PRId64 " rows & healed on commit)\n",
           tag, target_slot, (target_slot == newer_slot) ? "active/newer" : "backup/older",
           1 - target_slot, expected_cnt);

cleanup:
    if (db) sqlite3_close(db);
    unlink_db(path);
    unlink_db(base);
    return ok ? 0 : -1;
}

static int test_B1_corrupt_meta_slot_0(void) { return run_meta_slot_corruption(0, "B1"); }
static int test_B2_corrupt_meta_slot_1(void) { return run_meta_slot_corruption(1, "B2"); }

/* =========================================================================
 * Part B3: Both Meta Slots Corrupted -> Clean Open Failure
 * ========================================================================= */

static int test_B3_corrupt_both_meta_slots(void) {
    int ok = 1;
    char base[256], path[256];
    make_db_path(base, sizeof(base), "B3");
    snprintf(path, sizeof(path), "%s.work", base);
    unlink_db(base);
    unlink_db(path);

    sqlite3 *db = NULL;
    CHECK(build_part_b_fixture(base) == 0, "fixture build failed");

    const char *modes[3] = { "garbage", "all-zeros", "1-bit-crc-flip" };
    for (int mode = 0; mode < 3; mode++) {
        unlink_db(path);
        CHECK(copy_file(base, path) == 0, "copy fixture failed");
        int fd = open(path, O_RDWR);
        CHECK(fd >= 0, "open work db failed");

        uint8_t buf[COW_PAGE_SIZE * 2];
        if (mode == 0) {
            fill_garbage(buf, sizeof(buf), 0xBAD0BEEFU);
            CHECK(pwrite_all(fd, buf, sizeof(buf), 0) == 0, "pwrite garbage failed");
        } else if (mode == 1) {
            memset(buf, 0, sizeof(buf));
            CHECK(pwrite_all(fd, buf, sizeof(buf), 0) == 0, "pwrite zeros failed");
        } else {
            /* Keep LMCM magic & version intact; flip 1 bit in payload of both slots */
            CHECK(pread_all(fd, buf, sizeof(buf), 0) == 0, "pread meta failed");
            buf[200] ^= 0x01U;
            buf[COW_PAGE_SIZE + 200] ^= 0x01U;
            CHECK(pwrite_all(fd, buf, sizeof(buf), 0) == 0, "pwrite bit-flip failed");
        }
        fsync(fd);
        close(fd);

        db = NULL;
        int rc = sqlite3_open(path, &db);
        CHECK(rc != SQLITE_OK,
              "mode=%s: sqlite3_open SUCCEEDED when BOTH meta slots were corrupted!", modes[mode]);
        if (db) {
            sqlite3_close(db);
            db = NULL;
        }
    }

    printf("  [PASS] Part B3: Both Meta Slots Corrupted (garbage, all-zeros, 1-bit CRC32 flip -> clean non-OK open error, 0 crashes)\n");

cleanup:
    if (db) sqlite3_close(db);
    unlink_db(path);
    unlink_db(base);
    return ok ? 0 : -1;
}

/* =========================================================================
 * Part B4: Bit-Flip Inside Live Pages (Catalog, B-Tree Data, Secondary Index)
 * ========================================================================= */

static int find_pages_of_types(const char *path, uint8_t t1, uint8_t t2,
                               uint64_t *out_pids, int max_out) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0) { close(fd); return -1; }
    uint64_t npages = (uint64_t)st.st_size / COW_PAGE_SIZE;
    int found = 0;
    uint8_t hdr[28];
    for (uint64_t pid = 2; pid < npages && found < max_out; pid++) {
        if (pread_all(fd, hdr, sizeof(hdr), (off_t)(pid * COW_PAGE_SIZE)) != 0) break;
        if (load_be32(hdr) == COW_FRAME_MAGIC) {
            uint8_t pt = hdr[4];
            if (pt == t1 || pt == t2) {
                out_pids[found++] = pid;
            }
        }
    }
    close(fd);
    return found;
}

static int flip_bit_at(const char *path, off_t byte_off) {
    int fd = open(path, O_RDWR);
    if (fd < 0) return -1;
    uint8_t b = 0;
    if (pread_all(fd, &b, 1, byte_off) != 0) { close(fd); return -1; }
    b ^= 0x01U;
    if (pwrite_all(fd, &b, 1, byte_off) != 0) { close(fd); return -1; }
    fsync(fd);
    close(fd);
    return 0;
}

static int test_B4a_bitflip_catalog_page(void) {
    int ok = 1;
    char base[256], path[256];
    make_db_path(base, sizeof(base), "B4a");
    snprintf(path, sizeof(path), "%s.work", base);
    unlink_db(base);
    unlink_db(path);

    sqlite3 *db = NULL;
    CHECK(build_part_b_fixture(base) == 0, "fixture build failed");

    DiskMetaInfo m0, m1;
    CHECK(read_disk_meta(base, 0, &m0) == 0 && read_disk_meta(base, 1, &m1) == 0, "read meta failed");
    uint64_t live_cat_pid = (m0.txid >= m1.txid) ? m0.catalog_pid : m1.catalog_pid;
    CHECK(live_cat_pid >= 2, "expected live catalog pid >= 2, got %" PRIu64, live_cat_pid);

    unlink_db(path);
    CHECK(copy_file(base, path) == 0, "copy fixture failed");
    CHECK(flip_bit_at(path, (off_t)(live_cat_pid * COW_PAGE_SIZE + 100)) == 0, "flip catalog bit failed");

    int rc = sqlite3_open(path, &db);
    CHECK(rc != SQLITE_OK,
          "bit-flip on live CATALOG page %" PRIu64 " was NOT caught on sqlite3_open (rc=SQLITE_OK)!",
          live_cat_pid);
    if (db) { sqlite3_close(db); db = NULL; }

    printf("  [PASS] Part B4a: Bit-Flip Inside Live Catalog Page (pid=%" PRIu64 ", off=%" PRIu64 " -> sqlite3_open caught CRC32 error rc=%d)\n",
           live_cat_pid, live_cat_pid * COW_PAGE_SIZE + 100, rc);

cleanup:
    if (db) sqlite3_close(db);
    unlink_db(path);
    unlink_db(base);
    return ok ? 0 : -1;
}

static int test_B4b_bitflip_live_btree_data_page(void) {
    int ok = 1;
    char base[256], path[256];
    make_db_path(base, sizeof(base), "B4b");
    snprintf(path, sizeof(path), "%s.work", base);
    unlink_db(base);
    unlink_db(path);

    sqlite3 *db = NULL;
    CHECK(build_part_b_fixture(base) == 0, "fixture build failed");

    /* Also compact via VACUUM so page 2 (offset 2*4096 + 100) is guaranteed to be a live B-Tree page! */
    CHECK(sqlite3_open(base, &db) == SQLITE_OK, "open base for VACUUM failed");
    CHECK(exec_sql(db, "VACUUM;") == SQLITE_OK, "VACUUM base failed");
    CHECK(sqlite3_close(db) == SQLITE_OK, "close base after VACUUM failed");
    db = NULL;

    DiskMetaInfo m0, m1;
    CHECK(read_disk_meta(base, 0, &m0) == 0 && read_disk_meta(base, 1, &m1) == 0, "read meta failed");
    uint64_t latest_txid = (m0.txid >= m1.txid) ? m0.txid : m1.txid;

    uint64_t btree_pids[64];
    int n_bt = find_pages_of_types(base, COW_PT_BLEAF, COW_PT_BINTERNAL, btree_pids, 64);
    CHECK(n_bt > 0, "no BLEAF/BINTERNAL pages found in fixture!");

    /* Collect distinct live B-Tree pages (starting with page 2 / lowest BLEAF, plus root/highest B-Tree page) */
    uint64_t live_pids[4];
    int n_live = 0;
    live_pids[n_live++] = btree_pids[0]; /* Guaranteed pid == 2 after VACUUM (first leaf)! */
    if (n_bt > 1) live_pids[n_live++] = btree_pids[n_bt - 1]; /* Root/internal or last leaf */
    (void)latest_txid;

    /* Test flipping 1 bit inside each live B-Tree data page at +100 and at CRC byte +4095 */
    int caught_count = 0;
    for (int i = 0; i < n_live; i++) {
        uint64_t pid = live_pids[i];
        static const uint64_t offsets[2] = { 100, 4095 };
        for (int oi = 0; oi < 2; oi++) {
            unlink_db(path);
            CHECK(copy_file(base, path) == 0, "copy fixture failed");
            off_t bit_off = (off_t)(pid * COW_PAGE_SIZE + offsets[oi]);
            CHECK(flip_bit_at(path, bit_off) == 0, "flip bit failed");

            db = NULL;
            int orc = sqlite3_open(path, &db);
            if (orc != SQLITE_OK) {
                /* Caught eagerly on open */
                caught_count++;
                if (db) { sqlite3_close(db); db = NULL; }
                continue;
            }

            /* Scan all rows via SELECT -> MUST return non-OK error code! */
            sqlite3_stmt *st = NULL;
            int prc = sqlite3_prepare_v2(db, "SELECT id, grp, val, body FROM items ORDER BY id;", -1, &st, NULL);
            if (prc != SQLITE_OK) {
                caught_count++;
                sqlite3_close(db);
                db = NULL;
                continue;
            }
            int64_t rows = 0;
            int step_rc = SQLITE_OK;
            while ((step_rc = sqlite3_step(st)) == SQLITE_ROW) {
                rows++;
            }
            int fin_rc = sqlite3_finalize(st);
            int final_rc = (step_rc != SQLITE_DONE) ? step_rc : fin_rc;

            CHECK(final_rc != SQLITE_OK && final_rc != SQLITE_DONE,
                  "SILENT CORRUPTION BUG: 1-bit flip on live B-Tree data page pid=%" PRIu64 " (off=%lld) "
                  "was NOT reported as an error! SELECT returned SQLITE_DONE with %" PRId64 "/100 rows!",
                  pid, (long long)bit_off, rows);
            caught_count++;
            sqlite3_close(db);
            db = NULL;
        }
    }

    printf("  [PASS] Part B4b: Bit-Flip Inside Live B-Tree Data Pages (%d/%d flips across %d live pages caught cleanly as CRC32 error)\n",
           caught_count, n_live * 2, n_live);

cleanup:
    if (db) sqlite3_close(db);
    unlink_db(path);
    unlink_db(base);
    return ok ? 0 : -1;
}

static int test_B4c_bitflip_live_index_page(void) {
    int ok = 1;
    char base[256], path[256];
    make_db_path(base, sizeof(base), "B4c");
    snprintf(path, sizeof(path), "%s.work", base);
    unlink_db(base);
    unlink_db(path);

    sqlite3 *db = NULL;
    CHECK(build_part_b_fixture(base) == 0, "fixture build failed");

    DiskMetaInfo m0, m1;
    CHECK(read_disk_meta(base, 0, &m0) == 0 && read_disk_meta(base, 1, &m1) == 0, "read meta failed");
    uint64_t latest_txid = (m0.txid >= m1.txid) ? m0.txid : m1.txid;

    uint64_t kb_pids[64];
    int n_kb = find_pages_of_types(base, COW_PT_KBLEAF, COW_PT_KBINTERNAL, kb_pids, 64);
    CHECK(n_kb > 0, "no KBLEAF/KBINTERNAL pages found in fixture!");

    uint64_t live_pid = 0;
    int fd = open(base, O_RDONLY);
    CHECK(fd >= 0, "open base failed");
    for (int i = n_kb - 1; i >= 0; i--) {
        uint8_t hdr[28];
        if (pread_all(fd, hdr, sizeof(hdr), (off_t)(kb_pids[i] * COW_PAGE_SIZE)) == 0) {
            if (load_be64(hdr + 8) == latest_txid) {
                live_pid = kb_pids[i];
                break;
            }
        }
    }
    close(fd);
    CHECK(live_pid >= 2, "no live KBLEAF/KBINTERNAL page found for latest_txid=%" PRIu64, latest_txid);

    unlink_db(path);
    CHECK(copy_file(base, path) == 0, "copy fixture failed");
    off_t bit_off = (off_t)(live_pid * COW_PAGE_SIZE + 100);
    CHECK(flip_bit_at(path, bit_off) == 0, "flip index bit failed");

    int orc = sqlite3_open(path, &db);
    if (orc == SQLITE_OK) {
        sqlite3_stmt *st = NULL;
        int prc = sqlite3_prepare_v2(db, "SELECT id, val FROM items WHERE grp >= 0;", -1, &st, NULL);
        if (prc == SQLITE_OK) {
            int64_t rows = 0;
            int step_rc = SQLITE_OK;
            while ((step_rc = sqlite3_step(st)) == SQLITE_ROW) rows++;
            int fin_rc = sqlite3_finalize(st);
            int final_rc = (step_rc != SQLITE_DONE) ? step_rc : fin_rc;
            CHECK(final_rc != SQLITE_OK && final_rc != SQLITE_DONE,
                  "SILENT CORRUPTION BUG: 1-bit flip on live KB-Tree index page pid=%" PRIu64 " (off=%lld) "
                  "was NOT reported as an error! Indexed SELECT returned SQLITE_DONE with %" PRId64 "/100 rows!",
                  live_pid, (long long)bit_off, rows);
        }
        sqlite3_close(db);
        db = NULL;
    }

    printf("  [PASS] Part B4c: Bit-Flip Inside Live Secondary Index Page (pid=%" PRIu64 ", off=%lld caught cleanly as CRC32 error)\n",
           live_pid, (long long)bit_off);

cleanup:
    if (db) sqlite3_close(db);
    unlink_db(path);
    unlink_db(base);
    return ok ? 0 : -1;
}

/* =========================================================================
 * Part B5: Mid-Page DB File Truncation
 * ========================================================================= */

static int test_B5_mid_page_db_truncation(void) {
    int ok = 1;
    char base[256], path[256];
    make_db_path(base, sizeof(base), "B5");
    snprintf(path, sizeof(path), "%s.work", base);
    unlink_db(base);
    unlink_db(path);

    sqlite3 *db = NULL;
    CHECK(build_part_b_fixture(base) == 0, "fixture build failed");
    int64_t orig_sz = file_size_bytes(base);
    CHECK(orig_sz >= 5 * (int64_t)COW_PAGE_SIZE, "fixture too small: %" PRId64, orig_sz);

    /* Case 5A: Truncate to 2000 bytes (mid meta-page-0 -> must fail cleanly) */
    unlink_db(path);
    CHECK(copy_file(base, path) == 0, "copy 5A failed");
    CHECK(truncate(path, 2000) == 0, "truncate 2000 failed");
    int rc5a = sqlite3_open(path, &db);
    CHECK(rc5a != SQLITE_OK, "5A: open succeeded on 2000-byte truncated DB!");
    if (db) { sqlite3_close(db); db = NULL; }

    /* Case 5B: Truncate to 6000 bytes (mid meta-page-1; page 0 intact, data pages gone) */
    unlink_db(path);
    CHECK(copy_file(base, path) == 0, "copy 5B failed");
    CHECK(truncate(path, 6000) == 0, "truncate 6000 failed");
    int rc5b = sqlite3_open(path, &db);
    /* Page 0's catalog_pid >= 2 is past 6000B EOF, so open MUST fail cleanly (no SIGBUS!). */
    CHECK(rc5b != SQLITE_OK, "5B: open succeeded on 6000-byte DB missing its catalog page!");
    if (db) { sqlite3_close(db); db = NULL; }

    /* Case 5C: Truncate to 6000 bytes when Page 0 is an empty txid=0 DB (1 commit only -> Slot 0 has txid=0, Slot 1 has txid=1) */
    {
        char fresh[256];
        make_db_path(fresh, sizeof(fresh), "B5c");
        unlink_db(fresh);
        CHECK(sqlite3_open(fresh, &db) == SQLITE_OK, "5C open init failed");
        CHECK(exec_sql(db, "CREATE TABLE t(id INTEGER PRIMARY KEY);") == SQLITE_OK, "5C create failed");
        CHECK(sqlite3_close(db) == SQLITE_OK, "5C close failed");
        db = NULL;
        unlink_db(path);
        CHECK(copy_file(fresh, path) == 0, "copy 5C failed");
        unlink_db(fresh);
        CHECK(truncate(path, 6000) == 0, "truncate 5C to 6000 failed");
        int rc5c = sqlite3_open(path, &db);
        if (rc5c == SQLITE_OK) {
            /* Recovered cleanly from intact Slot 0 (empty txid=0)! Verify schema query works. */
            int64_t mc = -1;
            CHECK(query_i64(db, "SELECT COUNT(*) FROM sqlite_master;", &mc) == SQLITE_OK && mc == 0,
                  "5C: recovered Slot 0 expected empty sqlite_master, got %" PRId64, mc);
            sqlite3_close(db);
            db = NULL;
        }
    }

    /* Case 5D: Truncate full fixture to (orig_sz - 2048) bytes (mid last data/catalog page) */
    unlink_db(path);
    CHECK(copy_file(base, path) == 0, "copy 5D failed");
    CHECK(truncate(path, (off_t)(orig_sz - 2048)) == 0, "truncate orig_sz-2048 failed");
    int rc5d = sqlite3_open(path, &db);
    if (rc5d == SQLITE_OK) {
        /* If last page wasn't catalog, reading all rows MUST either return a clean error
         * OR (if last page wasn't live) return 100% intact 100 rows — NEVER silent partial rows! */
        sqlite3_stmt *st = NULL;
        int prc = sqlite3_prepare_v2(db, "SELECT id, grp, val, body FROM items ORDER BY id;", -1, &st, NULL);
        if (prc == SQLITE_OK) {
            int64_t rows = 0;
            int step = SQLITE_OK;
            while ((step = sqlite3_step(st)) == SQLITE_ROW) rows++;
            int fin = sqlite3_finalize(st);
            if (step == SQLITE_DONE && fin == SQLITE_OK) {
                CHECK(rows == 100,
                      "5D SILENT DATA LOSS: truncated DB (%" PRId64 " -> %" PRId64 " B) returned SQLITE_DONE with %" PRId64 "/100 rows!",
                      orig_sz, orig_sz - 2048, rows);
            }
        }
        sqlite3_close(db);
        db = NULL;
    }

    /* Case 5E: Truncate mid-way into a known live B-Tree data page (below catalog if possible,
     * or right inside the highest live BLEAF page). */
    DiskMetaInfo m0, m1;
    CHECK(read_disk_meta(base, 0, &m0) == 0 && read_disk_meta(base, 1, &m1) == 0, "read meta failed");
    uint64_t latest_txid = (m0.txid >= m1.txid) ? m0.txid : m1.txid;
    uint64_t bt_pids[64];
    int n_bt = find_pages_of_types(base, COW_PT_BLEAF, COW_PT_BINTERNAL, bt_pids, 64);
    uint64_t max_live_bt = 0;
    int fd = open(base, O_RDONLY);
    if (fd >= 0) {
        for (int i = n_bt - 1; i >= 0; i--) {
            uint8_t hdr[28];
            if (pread_all(fd, hdr, sizeof(hdr), (off_t)(bt_pids[i] * COW_PAGE_SIZE)) == 0 &&
                load_be64(hdr + 8) == latest_txid) {
                max_live_bt = bt_pids[i];
                break;
            }
        }
        close(fd);
    }
    if (max_live_bt >= 2) {
        unlink_db(path);
        CHECK(copy_file(base, path) == 0, "copy 5E failed");
        off_t tlen = (off_t)(max_live_bt * COW_PAGE_SIZE + 2048);
        CHECK(truncate(path, tlen) == 0, "truncate 5E failed");
        int rc5e = sqlite3_open(path, &db);
        if (rc5e == SQLITE_OK) {
            sqlite3_stmt *st = NULL;
            int prc = sqlite3_prepare_v2(db, "SELECT id, val FROM items ORDER BY id;", -1, &st, NULL);
            if (prc == SQLITE_OK) {
                int64_t rows = 0;
                int step = SQLITE_OK;
                while ((step = sqlite3_step(st)) == SQLITE_ROW) rows++;
                int fin = sqlite3_finalize(st);
                int final_rc = (step != SQLITE_DONE) ? step : fin;
                CHECK(final_rc != SQLITE_OK && final_rc != SQLITE_DONE,
                      "5E SILENT DATA LOSS: truncated mid-BLEAF page %" PRIu64 " (len=%lld) returned SQLITE_DONE with %" PRId64 "/100 rows!",
                      max_live_bt, (long long)tlen, rows);
            }
            sqlite3_close(db);
            db = NULL;
        }
    }

    printf("  [PASS] Part B5: Mid-Page DB File Truncation (2000B, 6000B, size-2048B, mid-BLEAF -> clean error/recovery, 0 SIGBUS, 0 silent loss)\n");

cleanup:
    if (db) sqlite3_close(db);
    unlink_db(path);
    unlink_db(base);
    return ok ? 0 : -1;
}

/* =========================================================================
 * Part B6a/b/c: Corrupted / Truncated -shm File (Before Open & While Open)
 * ========================================================================= */

static int test_B6a_shm_corrupt_before_open(void) {
    int ok = 1;
    char path[256], shm_path[280];
    make_db_path(path, sizeof(path), "B6a");
    snprintf(shm_path, sizeof(shm_path), "%s-shm", path);
    unlink_db(path);

    sqlite3 *db = NULL;
    CHECK(build_part_b_fixture(path) == 0, "fixture build failed");

    /* 1. Truncate -shm to 0 bytes BEFORE open */
    CHECK(truncate(shm_path, 0) == 0, "truncate -shm to 0 failed");
    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "open after 0-byte -shm failed");
    int64_t cnt = 0, sum_v = 0;
    char emsg[256] = {0};
    CHECK(verify_items_valid_snapshot(db, &cnt, &sum_v, emsg, sizeof(emsg)) == 0 && cnt == 100,
          "verify after 0-byte -shm failed: %s", emsg);
    CHECK(exec_sql(db, "INSERT INTO items VALUES (301, 1, 3010, 'r301_after_shm_zero');") == SQLITE_OK,
          "commit after 0-byte -shm failed: %s", sqlite3_errmsg(db));
    CHECK(sqlite3_close(db) == SQLITE_OK, "close after 0-byte -shm failed");
    db = NULL;

    /* 2. Overwrite -shm magic header with garbage BEFORE open */
    int sfd = open(shm_path, O_RDWR);
    CHECK(sfd >= 0, "open -shm failed");
    uint8_t bad[64];
    fill_garbage(bad, sizeof(bad), 0xBAD54111U);
    CHECK(pwrite_all(sfd, bad, sizeof(bad), 0) == 0, "corrupt -shm magic failed");
    fsync(sfd);
    close(sfd);

    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "open after magic-corrupt -shm failed");
    CHECK(query_2_i64(db, "SELECT COUNT(*), SUM(val) FROM items;", &cnt, &sum_v) == SQLITE_OK,
          "query after magic-corrupt -shm failed");
    CHECK(cnt == 101 && sum_v == 53510,
          "data mismatch after magic-corrupt -shm: cnt=%" PRId64 " sum=%" PRId64, cnt, sum_v);
    CHECK(exec_sql(db, "INSERT INTO items VALUES (302, 2, 3020, 'r302_after_shm_magic');") == SQLITE_OK,
          "commit after magic-corrupt -shm failed: %s", sqlite3_errmsg(db));
    CHECK(sqlite3_close(db) == SQLITE_OK, "close after magic-corrupt -shm failed");
    db = NULL;

    printf("  [PASS] Part B6a: Corrupted / Truncated -shm Before Open (0B truncate + magic corrupt -> cleanly reinitialized, reads & commits OK)\n");

cleanup:
    if (db) sqlite3_close(db);
    unlink_db(path);
    return ok ? 0 : -1;
}

static int test_B6b_shm_truncate_while_open(void) {
    int ok = 1;
    char path[256], shm_path[280];
    make_db_path(path, sizeof(path), "B6b");
    snprintf(shm_path, sizeof(shm_path), "%s-shm", path);
    unlink_db(path);

    sqlite3 *db = NULL;
    CHECK(build_part_b_fixture(path) == 0, "fixture build failed");

    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "open failed");
    int64_t cnt = 0;
    CHECK(query_i64(db, "SELECT COUNT(*) FROM items;", &cnt) == SQLITE_OK && cnt == 100,
          "initial query failed");

    /* Truncate -shm to 0 bytes WHILE db is open and actively mapped! */
    CHECK(truncate(shm_path, 0) == 0, "live truncate -shm to 0 failed");

    /* Must NOT SIGBUS or crash on subsequent read, write, VACUUM, or close! */
    int rrc = query_i64(db, "SELECT COUNT(*) FROM items;", &cnt);
    int wrc = exec_sql(db, "INSERT INTO items VALUES (401, 1, 4010, 'r401_live_shm_trunc');");
    int vrc = exec_sql(db, "VACUUM;");
    int crc = sqlite3_close(db);
    db = NULL;

    /* Either succeeded cleanly OR returned a graceful non-OK error code — zero SIGBUS! */
    CHECK(crc == SQLITE_OK, "close after live -shm truncate returned %d", crc);

    /* Cold reopen afterwards MUST recover intact DB (100 or 101 rows, zero corruption!) */
    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "reopen after live -shm truncate failed");
    int64_t c2 = 0, s2 = 0;
    CHECK(query_2_i64(db, "SELECT COUNT(*), SUM(val) FROM items;", &c2, &s2) == SQLITE_OK,
          "post-truncate query failed");
    CHECK((c2 == 100 && s2 == 50500) || (c2 == 101 && s2 == 54510),
          "post-truncate DB inconsistent: cnt=%" PRId64 " sum=%" PRId64, c2, s2);
    sqlite3_close(db);
    db = NULL;

    printf("  [PASS] Part B6b: Truncated -shm (0B) While Open (0 SIGBUS, 0 crash; read_rc=%d write_rc=%d vac_rc=%d, reopen cnt=%" PRId64 ")\n",
           rrc, wrc, vrc, c2);

cleanup:
    if (db) sqlite3_close(db);
    unlink_db(path);
    return ok ? 0 : -1;
}

static int test_B6c_shm_magic_corrupt_while_open(void) {
    int ok = 1;
    char path[256], shm_path[280];
    make_db_path(path, sizeof(path), "B6c");
    snprintf(shm_path, sizeof(shm_path), "%s-shm", path);
    unlink_db(path);

    sqlite3 *db = NULL;
    CHECK(build_part_b_fixture(path) == 0, "fixture build failed");

    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "open failed");
    int64_t cnt = 0;
    CHECK(query_i64(db, "SELECT COUNT(*) FROM items;", &cnt) == SQLITE_OK && cnt == 100,
          "initial query failed");

    /* Overwrite -shm magic header with garbage WHILE db is open */
    int sfd = open(shm_path, O_RDWR);
    CHECK(sfd >= 0, "open -shm failed");
    uint8_t bad[64];
    fill_garbage(bad, sizeof(bad), 0xDEAD5411U);
    CHECK(pwrite_all(sfd, bad, sizeof(bad), 0) == 0, "corrupt live -shm magic failed");
    close(sfd);

    int rrc = query_i64(db, "SELECT COUNT(*) FROM items;", &cnt);
    int wrc = exec_sql(db, "INSERT INTO items VALUES (402, 2, 4020, 'r402_live_shm_magic');");
    int vrc = exec_sql(db, "VACUUM;");
    CHECK(sqlite3_close(db) == SQLITE_OK, "close after live -shm magic corrupt failed");
    db = NULL;

    /* Cold reopen afterwards MUST recover intact DB (100 or 101 rows, zero corruption!) */
    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "reopen after live -shm magic corrupt failed");
    int64_t c2 = 0, s2 = 0;
    CHECK(query_2_i64(db, "SELECT COUNT(*), SUM(val) FROM items;", &c2, &s2) == SQLITE_OK,
          "post-magic-corrupt query failed");
    CHECK((c2 == 100 && s2 == 50500) || (c2 == 101 && s2 == 54520),
          "post-magic-corrupt DB inconsistent: cnt=%" PRId64 " sum=%" PRId64, c2, s2);
    sqlite3_close(db);
    db = NULL;

    printf("  [PASS] Part B6c: Corrupted -shm Magic Header While Open (0 SIGBUS, 0 crash; read_rc=%d write_rc=%d vac_rc=%d, reopen cnt=%" PRId64 ")\n",
           rrc, wrc, vrc, c2);

cleanup:
    if (db) sqlite3_close(db);
    unlink_db(path);
    return ok ? 0 : -1;
}

/* =========================================================================
 * Part B7: Trailing Partial Garbage Bytes (+1337B) After EOF
 * ========================================================================= */

static int test_B7_trailing_garbage_after_eof(void) {
    int ok = 1;
    char path[256];
    make_db_path(path, sizeof(path), "B7");
    unlink_db(path);

    sqlite3 *db = NULL;
    CHECK(build_part_b_fixture(path) == 0, "fixture build failed");

    DiskMetaInfo m0, m1;
    CHECK(read_disk_meta(path, 0, &m0) == 0 && read_disk_meta(path, 1, &m1) == 0, "read meta failed");
    uint64_t next_pid = (m0.txid >= m1.txid) ? m0.next_page_id : m1.next_page_id;
    int64_t orig_sz = file_size_bytes(path);
    CHECK(orig_sz == (int64_t)(next_pid * COW_PAGE_SIZE),
          "expected orig_sz=%" PRIu64 " got %" PRId64, next_pid * COW_PAGE_SIZE, orig_sz);

    /* Append 1,337 partial garbage bytes past next_page_id * 4096 */
    int fd = open(path, O_RDWR | O_APPEND);
    CHECK(fd >= 0, "open for append failed");
    uint8_t junk[1337];
    fill_garbage(junk, sizeof(junk), 0x1337BEEFU);
    ssize_t w = write(fd, junk, sizeof(junk));
    CHECK(w == (ssize_t)sizeof(junk), "append 1337 bytes failed");
    fsync(fd);
    close(fd);
    CHECK(file_size_bytes(path) == orig_sz + 1337, "file size after append mismatch");

    /* Cold reopen MUST ignore trailing junk and preserve 100% of rows */
    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "cold reopen with trailing junk failed");
    int64_t cnt = 0, sum_v = 0;
    char emsg[256] = {0};
    CHECK(verify_items_valid_snapshot(db, &cnt, &sum_v, emsg, sizeof(emsg)) == 0 && cnt == 100,
          "verify with trailing junk failed: %s", emsg);

    /* Subsequent commits MUST work cleanly */
    CHECK(exec_sql(db, "BEGIN;") == SQLITE_OK, "post-junk begin failed");
    for (int i = 101; i <= 120; i++) {
        char sql[200];
        snprintf(sql, sizeof(sql), "INSERT INTO items VALUES (%d, %d, %d, 'r%03d_post_trailing_junk');",
                 i, i % 10, i * 10, i);
        CHECK(exec_sql(db, sql) == SQLITE_OK, "post-junk insert %d failed", i);
    }
    CHECK(exec_sql(db, "COMMIT;") == SQLITE_OK, "post-junk commit failed");
    CHECK(sqlite3_close(db) == SQLITE_OK, "post-junk close failed");
    db = NULL;

    /* Cold reopen + verify new rows + clean VACUUM */
    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "second reopen failed");
    CHECK(query_2_i64(db, "SELECT COUNT(*), SUM(val) FROM items;", &cnt, &sum_v) == SQLITE_OK,
          "second query failed");
    /* 1..120 * 10 = 120*121/2 * 10 = 72600 */
    CHECK(cnt == 120 && sum_v == 72600,
          "post-junk commit mismatch: cnt=%" PRId64 " sum=%" PRId64 " (exp 120, 72600)", cnt, sum_v);
    CHECK(exec_sql(db, "VACUUM;") == SQLITE_OK, "post-junk VACUUM failed: %s", sqlite3_errmsg(db));
    CHECK(sqlite3_close(db) == SQLITE_OK, "final close failed");
    db = NULL;

    /* After VACUUM, file size must be exact multiple of 4096 */
    int64_t final_sz = file_size_bytes(path);
    CHECK(final_sz > 0 && (final_sz % (int64_t)COW_PAGE_SIZE) == 0,
          "post-VACUUM file size %" PRId64 " not page-aligned!", final_sz);

    printf("  [PASS] Part B7: Trailing Partial Garbage (+1337B after EOF) (ignored cleanly, 100%% rows intact, +20 commits durable, VACUUM page-aligned to %" PRId64 " B)\n",
           final_sz);

cleanup:
    if (db) sqlite3_close(db);
    unlink_db(path);
    return ok ? 0 : -1;
}

/* =========================================================================
 * Isolated Watchdog Test Runner & Cleanup
 * ========================================================================= */

static void cleanup_tag_files(const char *tag) {
    char p[256], w[280], s[280];
    make_db_path(p, sizeof(p), tag);
    unlink_db(p);
    snprintf(w, sizeof(w), "%s.work", p);
    unlink_db(w);
    snprintf(s, sizeof(s), "%s.stop", p);
    (void)unlink(s);
}

static void run_isolated(const char *name, const char *cleanup_tag,
                         int (*fn)(void), int timeout_ms) {
    const char *only = getenv("CT_ONLY"); /* run one part by tag, e.g. CT_ONLY=A2 */
    if (only && *only && strcmp(only, cleanup_tag) != 0) return;
    fflush(stdout);
    fflush(stderr);
    pid_t pid = fork();
    if (pid < 0) {
        fprintf(stderr, "  [FAIL] %s: fork() failed (%s)\n", name, strerror(errno));
        g_failed++;
        return;
    }
    if (pid == 0) {
        (void)setpgid(0, 0);
        int rc = fn();
        fflush(stdout);
        fflush(stderr);
        _exit(rc == 0 ? 0 : 1);
    }

    int st = 0;
    int wr = waitpid_timeout(pid, &st, timeout_ms);
    if (wr == 1) {
        (void)kill(-pid, SIGKILL);
        (void)kill(pid, SIGKILL);
        (void)waitpid(pid, &st, 0);
        fprintf(stderr, "  [FAIL] %s: TIMED OUT / DEADLOCKED after %d ms!\n", name, timeout_ms);
        g_failed++;
    } else if (wr < 0) {
        (void)kill(-pid, SIGKILL);
        fprintf(stderr, "  [FAIL] %s: waitpid error (%s)\n", name, strerror(errno));
        g_failed++;
    } else {
        /* Ensure no lingering grandchildren remain in the test's process group */
        (void)kill(-pid, SIGKILL);
        if (WIFSIGNALED(st)) {
            int sig = WTERMSIG(st);
            fprintf(stderr, "  [FAIL] %s: CRASHED with signal %d (%s)!\n",
                    name, sig, strsignal(sig));
            g_failed++;
        } else if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
            fprintf(stderr, "  [FAIL] %s: FAILED (exit code %d)\n",
                    name, WIFEXITED(st) ? WEXITSTATUS(st) : -1);
            g_failed++;
        } else {
            g_passed++;
        }
    }

    cleanup_tag_files(cleanup_tag);
    if (strcmp(cleanup_tag, "A4") == 0) cleanup_tag_files("A4_cal");
    if (strcmp(cleanup_tag, "B5") == 0) cleanup_tag_files("B5c");
}

int main(void) {
    g_root_pid = getpid();
    printf("=== Bedrock MVCC SQLite Crash & Torn-Page Torture Suite (pid=%ld) ===\n",
           (long)g_root_pid);

    printf("\n--- Part A: Real fork() + SIGKILL Live-Writer Crash Torture ---\n");
    run_isolated("Part A1: Mid-Commit SIGKILL Loop",            "A1",  test_A1_mid_commit_sigkill,                 60000);
    run_isolated("Part A2: Concurrent Writers+Readers+SIGKILL", "A2",  test_A2_multiprocess_concurrent_under_sigkill, 60000);
    run_isolated("Part A3a: Mid-DDL SIGKILL (Autocommit)",      "A3a", test_A3a_mid_ddl_autocommit_sigkill,        60000);
    run_isolated("Part A3b: Mid-DDL SIGKILL (Tx Atomicity)",    "A3b", test_A3b_mid_tx_ddl_sigkill_atomicity,      20000);
    run_isolated("Part A4: Mid-VACUUM SIGKILL Torture",         "A4",  test_A4_mid_vacuum_sigkill,                 90000);

    printf("\n--- Part B: Deterministic Torn-Page, Bit-Flip & Truncation Recovery ---\n");
    run_isolated("Part B1: Corrupted Meta Slot 0",              "B1",  test_B1_corrupt_meta_slot_0,               20000);
    run_isolated("Part B2: Corrupted Meta Slot 1",              "B2",  test_B2_corrupt_meta_slot_1,               20000);
    run_isolated("Part B3: Both Meta Slots Corrupted",          "B3",  test_B3_corrupt_both_meta_slots,           20000);
    run_isolated("Part B4a: Bit-Flip Live Catalog Page",        "B4a", test_B4a_bitflip_catalog_page,             20000);
    run_isolated("Part B4b: Bit-Flip Live B-Tree Data Page",    "B4b", test_B4b_bitflip_live_btree_data_page,     20000);
    run_isolated("Part B4c: Bit-Flip Live Index Page",          "B4c", test_B4c_bitflip_live_index_page,          20000);
    run_isolated("Part B5: Mid-Page DB File Truncation",        "B5",  test_B5_mid_page_db_truncation,            20000);
    run_isolated("Part B6a: -shm Corrupt Before Open",          "B6a", test_B6a_shm_corrupt_before_open,          20000);
    run_isolated("Part B6b: -shm Truncate (0B) While Open",     "B6b", test_B6b_shm_truncate_while_open,          20000);
    run_isolated("Part B6c: -shm Magic Corrupt While Open",     "B6c", test_B6c_shm_magic_corrupt_while_open,     20000);
    run_isolated("Part B7: Trailing Partial Garbage (+1337B)",  "B7",  test_B7_trailing_garbage_after_eof,        20000);

    printf("\n=== Summary: %d PASSED, %d FAILED (total %d) ===\n",
           g_passed, g_failed, g_passed + g_failed);
    return (g_failed == 0) ? 0 : 1;
}
