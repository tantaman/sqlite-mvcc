/*
 * tests/fuzz_concurrent.c — Comprehensive Concurrent On-Disk MVCC Fuzz Harness
 *                           (Multi-Thread + Multi-Process + Multi-Engine)
 *
 * Fuzzes concurrent readers, writers, transactions, savepoints, overflow blobs,
 * secondary indexes, DDL, VACUUM, checkpoints, cache resizes, and live SIGKILL
 * crashes against an on-disk database while verifying:
 *   1. Correctness:
 *      - Conservation of value (`SUM(bal) == const`) across threads & processes
 *      - Cross-table atomic commit (`SUM(accounts.ver) == SUM(tx_log.ver_inc)`)
 *      - Exact durability across cold reopen (count + XOR/sum of committed tx IDs)
 *      - Snapshot isolation (repeatable reads across concurrent writes + shrink_memory)
 *      - Serializable Snapshot Isolation (SSI) write-skew prevention (`v1 + v2 >= 100`)
 *      - Row-level payload/overflow-blob integrity checksums (`kv_churn`)
 *      - Secondary index <-> primary table equivalence & `PRAGMA integrity_check`
 *   2. Stat Maintenance:
 *      - Counted B+Tree & KB+Tree subtree/child counts (`COUNT(*)`, range counts,
 *        `ORDER BY ... DESC LIMIT/OFFSET`) vs manual full-scan ground truth
 *      - `db_engine_stats` (`commits`, `group_commits`, `conflicts`, `commit_seq`,
 *        `active_snapshots == 0` on idle, `epoch_retired` / `epoch_reclaimed`,
 *        `fsyncs`, `checkpoints`, `wal_bytes`)
 *      - `PRAGMA page_cache_stats` (`resident <= capacity`, `resident == 0` after
 *        `shrink_memory`, monotonic `pages_written` / `pages_recycled` / `fsyncs`)
 *      - `PRAGMA mvcc_stats`, `sqlite3_changes`, `sqlite3_total_changes`,
 *        `sqlite3_get_autocommit`, `sqlite3_txn_state`
 *   3. DB Size Growth & Space Reclamation:
 *      - Steady-state churn file size plateau (BOTH `FULL` and `NORMAL` sync modes)
 *      - Constant `-shm` sidecar size
 *      - Cross-process pinned snapshot protection -> release -> page recycling
 *      - `VACUUM` file shrinkage + post-vacuum integrity & checksums
 *   4. RSS Memory Bounds:
 *      - Continuous live RSS (`mach_task_basic_info` / `/proc/self/statm`) and peak
 *        RSS (`getrusage`) tracking in parent and every child process
 *      - Repeated open/churn/close soak leak detector + EBR reclaim drain check
 *   5. Crashes, Deadlocks & Signals:
 *      - Child exit/signal auditing (`SIGSEGV`, `SIGBUS`, `SIGABRT`, etc.)
 *      - Live `SIGKILL` chaos on active reader & writer processes + `-shm` ESRCH reclaim
 *      - Strict per-scenario watchdog deadlines to catch deadlocks/livelocks
 *
 * Scenarios:
 *   1. In-Process Multi-Thread Shared-Engine Fuzz (`sqlite3_*`, FULL & NORMAL)
 *   2. `db_engine`/`db_worker`/`db_conn` Cooperative Yield + Exact `db_stats`
 *      + In-Process Multi-Engine (`SQLITE_OPEN_PRIVATECACHE`) Cross-Engine Fuzz
 *   3. True Multi-Process (`fork()`) + Multi-Thread-Per-Process Fuzz (FULL & NORMAL)
 *   4. Steady-State DB Size Growth, Recycling, Pinned Reader & `VACUUM` (FULL & NORMAL)
 *   5. Multi-Process Live Chaos + Random `SIGKILL` + Concurrent DDL + Tiny Cache
 *   6. Repeated Open/Churn/Close RSS & Epoch Reclamation Leak Soak
 *
 * Usage:
 *   ./build/fuzz_concurrent [--seed N] [--duration SEC] [--quick]
 *                           [--single-proc] [--scenario 1..6] [--verbose]
 */

#ifdef __APPLE__
#define _DARWIN_C_SOURCE 1
#include <mach/mach.h>
#include <malloc/malloc.h>
#else
#define _POSIX_C_SOURCE 200809L
#endif

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "mvcc_sqlite.h"

/* Power-loss simulator hooks exported by sqlite/c_mem.c */
extern void    sqlite_io_sim_enable(int32_t on);
extern int64_t sqlite_io_sim_pending(void);
extern int64_t sqlite_io_sim_power_loss(uint64_t seed, uint32_t drop_pct);
extern void    sqlite_io_inject_fail_after(int64_t n);

#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__) || \
    (defined(__has_feature) && (__has_feature(address_sanitizer) || __has_feature(thread_sanitizer)))
#define FUZZ_UNDER_SANITIZER 1
#else
#define FUZZ_UNDER_SANITIZER 0
#endif

/* =========================================================================
 * Global Configuration & Counters
 * ========================================================================= */

static uint64_t g_seed = 0x5EED20261213ULL;
static int g_duration_sec = 3;
static int g_quick = 0;
static int g_single_proc = 0;
static int g_only_scenario = 0;
static int g_verbose = 0;

static int g_passed = 0;
static int g_failed = 0;

/* Schema constants */
#define N_ACCTS       64
#define INIT_BAL      10000LL
#define TOTAL_BAL     ((int64_t)N_ACCTS * INIT_BAL)
#define N_SSI_PAIRS   16
#define KV_MAX_KEY    400
#define KV_INIT_KEYS  250

/* =========================================================================
 * Time, PRNG, Hash, RSS & File Size Utilities
 * ========================================================================= */

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static double elapsed_sec(uint64_t start_ns) {
    return (double)(now_ns() - start_ns) / 1e9;
}

static void sleep_us(uint64_t us) {
    struct timespec ts;
    ts.tv_sec = (time_t)(us / 1000000ULL);
    ts.tv_nsec = (long)((us % 1000000ULL) * 1000ULL);
    nanosleep(&ts, NULL);
}

typedef struct {
    uint64_t s;
} Rng;

static uint64_t rng_next(Rng *r) {
    uint64_t x = r->s;
    if (x == 0) x = 0x9e3779b97f4a7c15ULL;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    r->s = x;
    return x * 2685821657736338717ULL;
}

static uint64_t rng_range(Rng *r, uint64_t bound) {
    return bound ? (rng_next(r) % bound) : 0;
}

static uint64_t fnv1a_bytes(uint64_t h, const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    for (size_t i = 0; i < len; i++) {
        h ^= (uint64_t)p[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static uint64_t fnv1a_i64(uint64_t h, int64_t v) {
    uint64_t u = (uint64_t)v;
    return fnv1a_bytes(h, &u, sizeof(u));
}

static int64_t compute_kv_chk(int64_t id, int64_t v, int64_t seq, const void *data, int len) {
    uint64_t h = 14695981039346656037ULL;
    h = fnv1a_i64(h, id);
    h = fnv1a_i64(h, v);
    h = fnv1a_i64(h, seq);
    h = fnv1a_i64(h, (int64_t)len);
    if (data && len > 0) h = fnv1a_bytes(h, data, (size_t)len);
    /* Mask to signed positive 63-bit for clean SQLite integer storage */
    return (int64_t)(h & 0x7FFFFFFFFFFFFFFFULL);
}

static uint64_t mix_seq_id(int64_t seq_id) {
    return fnv1a_i64(0x9e3779b97f4a7c15ULL, seq_id);
}

static uint64_t get_current_rss_bytes(void) {
#ifdef __APPLE__
    struct mach_task_basic_info info;
    mach_msg_type_number_t count = MACH_TASK_BASIC_INFO_COUNT;
    if (task_info(mach_task_self(), MACH_TASK_BASIC_INFO,
                  (task_info_t)&info, &count) == KERN_SUCCESS) {
        return (uint64_t)info.resident_size;
    }
    return 0;
#else
    FILE *f = fopen("/proc/self/statm", "r");
    if (!f) return 0;
    unsigned long size = 0, resident = 0;
    int got = fscanf(f, "%lu %lu", &size, &resident);
    fclose(f);
    if (got != 2) return 0;
    long ps = sysconf(_SC_PAGESIZE);
    return (uint64_t)resident * (uint64_t)(ps > 0 ? ps : 4096);
#endif
}

static uint64_t get_heap_in_use_bytes(void) {
#ifdef __APPLE__
    malloc_statistics_t ms;
    memset(&ms, 0, sizeof(ms));
    malloc_zone_statistics(NULL, &ms);
    return (uint64_t)ms.size_in_use;
#else
    return get_current_rss_bytes();
#endif
}

static uint64_t get_peak_rss_bytes(void) {
    struct rusage ru;
    memset(&ru, 0, sizeof(ru));
    if (getrusage(RUSAGE_SELF, &ru) != 0) return 0;
#ifdef __APPLE__
    return (uint64_t)ru.ru_maxrss; /* bytes on macOS */
#else
    return (uint64_t)ru.ru_maxrss * 1024ULL; /* KiB on Linux */
#endif
}

static int64_t get_file_size(const char *path) {
    struct stat st;
    if (stat(path, &st) != 0) return -1;
    return (int64_t)st.st_size;
}

static void unlink_db_files(const char *path) {
    if (!path || !path[0]) return;
    (void)unlink(path);
    char aux[512];
    snprintf(aux, sizeof(aux), "%s-shm", path);
    (void)unlink(aux);
    snprintf(aux, sizeof(aux), "%s-wal", path);
    (void)unlink(aux);
    snprintf(aux, sizeof(aux), "%s-journal", path);
    (void)unlink(aux);
}

static int pipe_write_all(int fd, const void *buf, size_t n) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0;
    while (off < n) {
        ssize_t w = write(fd, p + off, n - off);
        if (w > 0) { off += (size_t)w; continue; }
        if (w < 0 && errno == EINTR) continue;
        return -1;
    }
    return 0;
}

static int pipe_read_all(int fd, void *buf, size_t n) {
    uint8_t *p = (uint8_t *)buf;
    size_t off = 0;
    while (off < n) {
        ssize_t r = read(fd, p + off, n - off);
        if (r > 0) { off += (size_t)r; continue; }
        if (r == 0) return -1;
        if (errno == EINTR) continue;
        return -1;
    }
    return 0;
}

static void fill_blob(uint8_t *buf, int len, uint64_t seed) {
    uint64_t x = seed ^ 0xA5A5A5A55A5A5A5AULL;
    for (int i = 0; i < len; i++) {
        x = x * 6364136223846793005ULL + 1442695040888963407ULL;
        buf[i] = (uint8_t)(x >> 56);
    }
}

/* =========================================================================
 * SQLite Query & Stat Helpers
 * ========================================================================= */

static bool is_retryable_rc(int rc) {
    int base = rc & 0xFF;
    return base == SQLITE_BUSY || base == SQLITE_LOCKED || rc == SQLITE_BUSY_SNAPSHOT;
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
    int frc = sqlite3_finalize(st);
    if (rc == SQLITE_DONE) return SQLITE_NOTFOUND;
    return (rc != SQLITE_OK) ? rc : frc;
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
    int frc = sqlite3_finalize(st);
    if (rc == SQLITE_DONE) return SQLITE_NOTFOUND;
    return (rc != SQLITE_OK) ? rc : frc;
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
    return (rc == SQLITE_DONE) ? SQLITE_ERROR : rc;
}

static int check_integrity(sqlite3 *db, bool quick, char *errbuf, size_t errcap) {
    const char *sql = quick ? "PRAGMA quick_check;" : "PRAGMA integrity_check;";
    sqlite3_stmt *st = NULL;
    int rc = sqlite3_prepare_v2(db, sql, -1, &st, NULL);
    if (rc != SQLITE_OK) {
        snprintf(errbuf, errcap, "%s prepare rc=%d (%s)", sql, rc, sqlite3_errmsg(db));
        return -1;
    }
    int rows = 0;
    int ok = 1;
    errbuf[0] = '\0';
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        const char *txt = (const char *)sqlite3_column_text(st, 0);
        if (rows > 0 || !txt || strcmp(txt, "ok") != 0) {
            ok = 0;
            size_t cur = strlen(errbuf);
            if (cur + 128 < errcap) {
                snprintf(errbuf + cur, errcap - cur, "%s%s", cur ? " | " : "", txt ? txt : "<null>");
            }
        }
        rows++;
    }
    sqlite3_finalize(st);
    if (rc != SQLITE_DONE) {
        snprintf(errbuf, errcap, "%s step rc=%d (%s)", sql, rc, sqlite3_errmsg(db));
        return -1;
    }
    if (rows != 1 || !ok) {
        if (!errbuf[0]) snprintf(errbuf, errcap, "%s returned %d rows", sql, rows);
        return -1;
    }
    return 0;
}

/* =========================================================================
 * Schema Initialization & Full-Snapshot Invariant Verifier
 * ========================================================================= */

static int init_fuzz_db(const char *path, int normal_sync) {
    unlink_db_files(path);
    sqlite3 *db = NULL;
    int rc = sqlite3_open(path, &db);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "init_fuzz_db: open failed rc=%d\n", rc);
        return -1;
    }
    if (exec_sql(db, normal_sync ? "PRAGMA synchronous=NORMAL;" : "PRAGMA synchronous=FULL;") != SQLITE_OK) {
        fprintf(stderr, "init_fuzz_db: PRAGMA synchronous failed\n");
        sqlite3_close(db);
        return -1;
    }
    const char *ddl =
        "CREATE TABLE accounts("
        "  id INTEGER PRIMARY KEY,"
        "  grp INTEGER NOT NULL,"
        "  bal INTEGER NOT NULL,"
        "  ver INTEGER NOT NULL,"
        "  tag TEXT NOT NULL,"
        "  payload BLOB"
        ");"
        "CREATE INDEX idx_acct_grp ON accounts(grp, bal);"
        "CREATE INDEX idx_acct_tag ON accounts(tag);"
        "CREATE TABLE tx_log("
        "  seq_id INTEGER PRIMARY KEY,"
        "  worker_id INTEGER NOT NULL,"
        "  ver_inc INTEGER NOT NULL,"
        "  memo TEXT NOT NULL"
        ");"
        "CREATE INDEX idx_txlog_worker ON tx_log(worker_id);"
        "CREATE TABLE ssi_pair("
        "  id INTEGER PRIMARY KEY,"
        "  val INTEGER NOT NULL"
        ");"
        "CREATE TABLE kv_churn("
        "  id INTEGER PRIMARY KEY,"
        "  v INTEGER NOT NULL,"
        "  seq INTEGER NOT NULL,"
        "  chk INTEGER NOT NULL,"
        "  data BLOB"
        ");"
        "CREATE INDEX idx_kv_v ON kv_churn(v);";

    rc = exec_sql(db, ddl);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "init_fuzz_db: ddl failed rc=%d (%s)\n", rc, sqlite3_errmsg(db));
        sqlite3_close(db);
        return -1;
    }

    if (exec_sql(db, "BEGIN;") != SQLITE_OK) { sqlite3_close(db); return -1; }

    sqlite3_stmt *st = NULL;
    rc = sqlite3_prepare_v2(db, "INSERT INTO accounts VALUES (?1, ?2, ?3, 0, ?4, ?5);", -1, &st, NULL);
    if (rc != SQLITE_OK) { sqlite3_close(db); return -1; }
    uint8_t blob[1024];
    for (int i = 1; i <= N_ACCTS; i++) {
        char tag[32];
        snprintf(tag, sizeof(tag), "acct_%03d_v0", i);
        fill_blob(blob, 64, (uint64_t)i);
        sqlite3_bind_int64(st, 1, i);
        sqlite3_bind_int64(st, 2, i % 8);
        sqlite3_bind_int64(st, 3, INIT_BAL);
        sqlite3_bind_text(st, 4, tag, -1, SQLITE_TRANSIENT);
        sqlite3_bind_blob(st, 5, blob, 64, SQLITE_TRANSIENT);
        if (sqlite3_step(st) != SQLITE_DONE) {
            fprintf(stderr, "init_fuzz_db: seed acct %d failed (%s)\n", i, sqlite3_errmsg(db));
            sqlite3_finalize(st);
            sqlite3_close(db);
            return -1;
        }
        sqlite3_reset(st);
    }
    sqlite3_finalize(st);

    for (int p = 0; p < N_SSI_PAIRS; p++) {
        char sql[128];
        snprintf(sql, sizeof(sql),
                 "INSERT INTO ssi_pair VALUES (%d, 100), (%d, 100);",
                 p * 2 + 1, p * 2 + 2);
        if (exec_sql(db, sql) != SQLITE_OK) { sqlite3_close(db); return -1; }
    }

    rc = sqlite3_prepare_v2(db, "INSERT INTO kv_churn VALUES (?1, ?2, ?3, ?4, ?5);", -1, &st, NULL);
    if (rc != SQLITE_OK) { sqlite3_close(db); return -1; }
    uint8_t big_blob[9000];
    for (int k = 1; k <= KV_INIT_KEYS; k++) {
        int64_t v = (k * 37) % 1000;
        int blen = (k % 17 == 0) ? 7000 : ((k % 5 == 0) ? 600 : 48);
        fill_blob(big_blob, blen, (uint64_t)k * 131ULL);
        int64_t chk = compute_kv_chk(k, v, 1, big_blob, blen);
        sqlite3_bind_int64(st, 1, k);
        sqlite3_bind_int64(st, 2, v);
        sqlite3_bind_int64(st, 3, 1);
        sqlite3_bind_int64(st, 4, chk);
        sqlite3_bind_blob(st, 5, big_blob, blen, SQLITE_TRANSIENT);
        if (sqlite3_step(st) != SQLITE_DONE) {
            fprintf(stderr, "init_fuzz_db: seed kv %d failed (%s)\n", k, sqlite3_errmsg(db));
            sqlite3_finalize(st);
            sqlite3_close(db);
            return -1;
        }
        sqlite3_reset(st);
    }
    sqlite3_finalize(st);

    if (exec_sql(db, "COMMIT;") != SQLITE_OK) {
        fprintf(stderr, "init_fuzz_db: commit failed (%s)\n", sqlite3_errmsg(db));
        sqlite3_close(db);
        return -1;
    }
    sqlite3_close(db);
    return 0;
}

typedef struct {
    int64_t acct_sum_bal;
    int64_t acct_sum_ver;
    int64_t txlog_count;
    int64_t txlog_sum_ver;
    uint64_t txlog_seq_xor;
    uint64_t txlog_seq_sum;
    int64_t kv_count;
} SnapshotSummary;

static int cmp_i64_desc(const void *a, const void *b) {
    int64_t x = *(const int64_t *)a;
    int64_t y = *(const int64_t *)b;
    return (x < y) ? 1 : (x > y ? -1 : 0);
}

/*
 * Verify ALL data & counted-BTree/KBTree stat invariants inside a SINGLE
 * consistent snapshot (`BEGIN READONLY`).
 * Optionally exercises `PRAGMA shrink_memory` mid-snapshot to verify snapshot
 * isolation against concurrent writers and page recycling.
 */
static int verify_snapshot_invariants(
    sqlite3 *db,
    Rng *rng,
    bool do_full_kv_and_counts,
    bool do_repeatable_read_check,
    bool do_shrink_mid_snap,
    SnapshotSummary *out_sum,
    char *errbuf,
    size_t errcap)
{
    int rc = exec_sql(db, "BEGIN READONLY;");
    if (rc != SQLITE_OK) {
        snprintf(errbuf, errcap, "BEGIN READONLY failed rc=%d (%s)", rc, sqlite3_errmsg(db));
        return -1;
    }
    if (sqlite3_get_autocommit(db) != 0) {
        snprintf(errbuf, errcap, "sqlite3_get_autocommit != 0 inside BEGIN READONLY");
        exec_sql(db, "ROLLBACK;");
        return -1;
    }

    int64_t acct_cnt = 0, acct_sum = 0, acct_ver = 0;
    rc = query_2_i64(db, "SELECT COUNT(*), SUM(bal) FROM accounts;", &acct_cnt, &acct_sum);
    if (rc != SQLITE_OK) {
        snprintf(errbuf, errcap, "accounts count/sum failed rc=%d (%s)", rc, sqlite3_errmsg(db));
        exec_sql(db, "ROLLBACK;");
        return -1;
    }
    if (acct_cnt != N_ACCTS || acct_sum != TOTAL_BAL) {
        snprintf(errbuf, errcap,
                 "CONSERVATION VIOLATION: acct_cnt=%" PRId64 " (exp %d) sum_bal=%" PRId64 " (exp %" PRId64 ")",
                 acct_cnt, N_ACCTS, acct_sum, TOTAL_BAL);
        exec_sql(db, "ROLLBACK;");
        return -1;
    }

    rc = query_i64(db, "SELECT SUM(ver) FROM accounts;", &acct_ver);
    if (rc != SQLITE_OK) {
        snprintf(errbuf, errcap, "accounts sum(ver) failed rc=%d (%s)", rc, sqlite3_errmsg(db));
        exec_sql(db, "ROLLBACK;");
        return -1;
    }

    /* Index consistency on accounts(grp, bal) */
    int64_t idx_sum_bal = 0;
    rc = query_i64(db, "SELECT SUM(bal) FROM accounts WHERE grp >= 0;", &idx_sum_bal);
    if (rc != SQLITE_OK || idx_sum_bal != TOTAL_BAL) {
        snprintf(errbuf, errcap, "accounts idx_acct_grp SUM(bal)=%" PRId64 " (exp %" PRId64 ") rc=%d",
                 idx_sum_bal, TOTAL_BAL, rc);
        exec_sql(db, "ROLLBACK;");
        return -1;
    }
    int g = (int)rng_range(rng, 8);
    char gsql[128];
    int64_t g_idx_cnt = 0, g_scan_cnt = 0;
    snprintf(gsql, sizeof(gsql), "SELECT COUNT(*) FROM accounts WHERE grp = %d;", g);
    rc = query_i64(db, gsql, &g_idx_cnt);
    if (rc != SQLITE_OK) {
        snprintf(errbuf, errcap, "accounts grp idx count failed rc=%d", rc);
        exec_sql(db, "ROLLBACK;");
        return -1;
    }
    snprintf(gsql, sizeof(gsql), "SELECT COUNT(*) FROM accounts WHERE +grp = %d;", g);
    rc = query_i64(db, gsql, &g_scan_cnt);
    if (rc != SQLITE_OK || g_idx_cnt != g_scan_cnt) {
        snprintf(errbuf, errcap, "accounts grp=%d idx_cnt=%" PRId64 " != scan_cnt=%" PRId64 " rc=%d",
                 g, g_idx_cnt, g_scan_cnt, rc);
        exec_sql(db, "ROLLBACK;");
        return -1;
    }

    /* Cross-table atomic invariant: SUM(accounts.ver) == COALESCE(SUM(tx_log.ver_inc), 0) */
    int64_t log_cnt = 0, log_ver = 0;
    rc = query_2_i64(db, "SELECT COUNT(*), COALESCE(SUM(ver_inc), 0) FROM tx_log;", &log_cnt, &log_ver);
    if (rc != SQLITE_OK) {
        snprintf(errbuf, errcap, "tx_log agg failed rc=%d (%s)", rc, sqlite3_errmsg(db));
        exec_sql(db, "ROLLBACK;");
        return -1;
    }
    if (acct_ver != log_ver) {
        snprintf(errbuf, errcap,
                 "CROSS-TABLE ATOMICITY VIOLATION: accounts.SUM(ver)=%" PRId64 " != tx_log.SUM(ver_inc)=%" PRId64 " (log_cnt=%" PRId64 ")",
                 acct_ver, log_ver, log_cnt);
        exec_sql(db, "ROLLBACK;");
        return -1;
    }

    /* SSI write-skew invariant on ssi_pair */
    {
        int64_t vals[N_SSI_PAIRS * 2];
        int seen[N_SSI_PAIRS * 2];
        memset(vals, 0, sizeof(vals));
        memset(seen, 0, sizeof(seen));
        sqlite3_stmt *st = NULL;
        rc = sqlite3_prepare_v2(db, "SELECT id, val FROM ssi_pair ORDER BY id;", -1, &st, NULL);
        if (rc != SQLITE_OK) {
            snprintf(errbuf, errcap, "ssi_pair prepare rc=%d", rc);
            exec_sql(db, "ROLLBACK;");
            return -1;
        }
        int n_seen = 0;
        while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
            int64_t id = sqlite3_column_int64(st, 0);
            int64_t v  = sqlite3_column_int64(st, 1);
            if (id < 1 || id > N_SSI_PAIRS * 2 || v < 0) {
                snprintf(errbuf, errcap, "SSI INVALID ROW: id=%" PRId64 " val=%" PRId64, id, v);
                sqlite3_finalize(st);
                exec_sql(db, "ROLLBACK;");
                return -1;
            }
            vals[id - 1] = v;
            seen[id - 1] = 1;
            n_seen++;
        }
        sqlite3_finalize(st);
        if (rc != SQLITE_DONE || n_seen != N_SSI_PAIRS * 2) {
            snprintf(errbuf, errcap, "ssi_pair scan rc=%d n_seen=%d (exp %d)", rc, n_seen, N_SSI_PAIRS * 2);
            exec_sql(db, "ROLLBACK;");
            return -1;
        }
        for (int p = 0; p < N_SSI_PAIRS; p++) {
            if (!seen[2 * p] || !seen[2 * p + 1] || vals[2 * p] + vals[2 * p + 1] < 100) {
                snprintf(errbuf, errcap,
                         "SSI WRITE-SKEW VIOLATION on pair %d: (%d)=%" PRId64 " + (%d)=%" PRId64 " = %" PRId64 " < 100",
                         p, 2 * p + 1, vals[2 * p], 2 * p + 2, vals[2 * p + 1],
                         vals[2 * p] + vals[2 * p + 1]);
                exec_sql(db, "ROLLBACK;");
                return -1;
            }
        }
    }

    int64_t kv_cnt_fast = 0;
    rc = query_i64(db, "SELECT COUNT(*) FROM kv_churn;", &kv_cnt_fast);
    if (rc != SQLITE_OK) {
        snprintf(errbuf, errcap, "kv_churn COUNT(*) failed rc=%d (%s)", rc, sqlite3_errmsg(db));
        exec_sql(db, "ROLLBACK;");
        return -1;
    }

    if (do_full_kv_and_counts) {
        /* Full scan of kv_churn to verify row checksums AND counted B+Tree / KB+Tree stats */
        int64_t id_lo = (int64_t)(1 + rng_range(rng, KV_MAX_KEY / 2));
        int64_t id_hi = id_lo + (int64_t)(20 + rng_range(rng, KV_MAX_KEY / 2));
        int64_t v_lo  = (int64_t)rng_range(rng, 600);
        int64_t v_hi  = v_lo + (int64_t)(50 + rng_range(rng, 400));

        int64_t scan_cnt = 0;
        int64_t scan_id_range = 0;
        int64_t scan_v_range = 0;
        int64_t ids_arr[KV_MAX_KEY + 64];
        int64_t vs_arr[KV_MAX_KEY + 64];
        int arr_cap = KV_MAX_KEY + 64;

        sqlite3_stmt *st = NULL;
        rc = sqlite3_prepare_v2(db, "SELECT id, v, seq, chk, data FROM kv_churn ORDER BY id;", -1, &st, NULL);
        if (rc != SQLITE_OK) {
            snprintf(errbuf, errcap, "kv_churn scan prepare rc=%d (%s)", rc, sqlite3_errmsg(db));
            exec_sql(db, "ROLLBACK;");
            return -1;
        }
        int64_t prev_id = INT64_MIN;
        while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
            int64_t id  = sqlite3_column_int64(st, 0);
            int64_t v   = sqlite3_column_int64(st, 1);
            int64_t seq = sqlite3_column_int64(st, 2);
            int64_t chk = sqlite3_column_int64(st, 3);
            int len = sqlite3_column_bytes(st, 4);
            const void *blob = sqlite3_column_blob(st, 4);
            if (id <= prev_id) {
                snprintf(errbuf, errcap, "kv_churn ORDER BY id out of order: %" PRId64 " <= %" PRId64, id, prev_id);
                sqlite3_finalize(st);
                exec_sql(db, "ROLLBACK;");
                return -1;
            }
            prev_id = id;
            int64_t exp_chk = compute_kv_chk(id, v, seq, blob, len);
            if (chk != exp_chk) {
                snprintf(errbuf, errcap,
                         "KV ROW CHECKSUM CORRUPTION id=%" PRId64 " v=%" PRId64 " seq=%" PRId64 " len=%d got=%" PRId64 " exp=%" PRId64,
                         id, v, seq, len, chk, exp_chk);
                sqlite3_finalize(st);
                exec_sql(db, "ROLLBACK;");
                return -1;
            }
            if (scan_cnt < arr_cap) {
                ids_arr[scan_cnt] = id;
                vs_arr[scan_cnt] = v;
            }
            if (id >= id_lo && id <= id_hi) scan_id_range++;
            if (v >= v_lo && v <= v_hi) scan_v_range++;
            scan_cnt++;
        }
        sqlite3_finalize(st);
        if (rc != SQLITE_DONE) {
            snprintf(errbuf, errcap, "kv_churn scan step rc=%d (%s)", rc, sqlite3_errmsg(db));
            exec_sql(db, "ROLLBACK;");
            return -1;
        }

        /* STAT MAINTENANCE 1: B-Tree total subtree_count == manual full scan count */
        if (kv_cnt_fast != scan_cnt) {
            snprintf(errbuf, errcap,
                     "BTREE SUBTREE_COUNT DRIFT: COUNT(*)=%" PRId64 " != scan_cnt=%" PRId64,
                     kv_cnt_fast, scan_cnt);
            exec_sql(db, "ROLLBACK;");
            return -1;
        }

        /* STAT MAINTENANCE 2: B-Tree range subtree_count == manual count */
        char rsql[160];
        int64_t cnt_id_fast = 0;
        snprintf(rsql, sizeof(rsql),
                 "SELECT COUNT(*) FROM kv_churn WHERE id BETWEEN %" PRId64 " AND %" PRId64 ";",
                 id_lo, id_hi);
        rc = query_i64(db, rsql, &cnt_id_fast);
        if (rc != SQLITE_OK || cnt_id_fast != scan_id_range) {
            snprintf(errbuf, errcap,
                     "BTREE RANGE COUNT DRIFT [%" PRId64 "..%" PRId64 "]: fast=%" PRId64 " != scan=%" PRId64 " rc=%d",
                     id_lo, id_hi, cnt_id_fast, scan_id_range, rc);
            exec_sql(db, "ROLLBACK;");
            return -1;
        }

        /* STAT MAINTENANCE 3: KB-Tree secondary index range subtree_count == manual & full scan */
        int64_t cnt_v_idx = 0, cnt_v_noscan = 0;
        snprintf(rsql, sizeof(rsql),
                 "SELECT COUNT(*) FROM kv_churn WHERE v BETWEEN %" PRId64 " AND %" PRId64 ";",
                 v_lo, v_hi);
        rc = query_i64(db, rsql, &cnt_v_idx);
        if (rc != SQLITE_OK || cnt_v_idx != scan_v_range) {
            snprintf(errbuf, errcap,
                     "KBTREE IDX RANGE COUNT DRIFT [%" PRId64 "..%" PRId64 "]: idx=%" PRId64 " != scan=%" PRId64 " rc=%d",
                     v_lo, v_hi, cnt_v_idx, scan_v_range, rc);
            exec_sql(db, "ROLLBACK;");
            return -1;
        }
        snprintf(rsql, sizeof(rsql),
                 "SELECT COUNT(*) FROM kv_churn WHERE +v BETWEEN %" PRId64 " AND %" PRId64 ";",
                 v_lo, v_hi);
        rc = query_i64(db, rsql, &cnt_v_noscan);
        if (rc != SQLITE_OK || cnt_v_noscan != scan_v_range) {
            snprintf(errbuf, errcap,
                     "KV FULLSCAN RANGE COUNT DRIFT [%" PRId64 "..%" PRId64 "]: +v=%" PRId64 " != scan=%" PRId64 " rc=%d",
                     v_lo, v_hi, cnt_v_noscan, scan_v_range, rc);
            exec_sql(db, "ROLLBACK;");
            return -1;
        }

        /* STAT MAINTENANCE 4: O(log N) B+Tree & KB+Tree DESC LIMIT/OFFSET via child_counts */
        if (scan_cnt >= 20 && scan_cnt <= arr_cap) {
            int64_t off = (int64_t)rng_range(rng, (uint64_t)(scan_cnt - 10));
            snprintf(rsql, sizeof(rsql),
                     "SELECT id FROM kv_churn ORDER BY id DESC LIMIT 8 OFFSET %" PRId64 ";", off);
            rc = sqlite3_prepare_v2(db, rsql, -1, &st, NULL);
            if (rc != SQLITE_OK) {
                snprintf(errbuf, errcap, "ORDER BY id DESC OFFSET prepare rc=%d", rc);
                exec_sql(db, "ROLLBACK;");
                return -1;
            }
            int idx = 0;
            while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
                int64_t got = sqlite3_column_int64(st, 0);
                int64_t exp = ids_arr[scan_cnt - 1 - off - idx];
                if (got != exp) {
                    snprintf(errbuf, errcap,
                             "BTREE DESC OFFSET DRIFT off=%" PRId64 " pos=%d: got=%" PRId64 " exp=%" PRId64,
                             off, idx, got, exp);
                    sqlite3_finalize(st);
                    exec_sql(db, "ROLLBACK;");
                    return -1;
                }
                idx++;
            }
            sqlite3_finalize(st);
            if (rc != SQLITE_DONE || idx != 8) {
                snprintf(errbuf, errcap, "BTREE DESC OFFSET rc=%d got %d rows (exp 8)", rc, idx);
                exec_sql(db, "ROLLBACK;");
                return -1;
            }

            qsort(vs_arr, (size_t)scan_cnt, sizeof(int64_t), cmp_i64_desc);
            snprintf(rsql, sizeof(rsql),
                     "SELECT v FROM kv_churn ORDER BY v DESC LIMIT 8 OFFSET %" PRId64 ";", off);
            rc = sqlite3_prepare_v2(db, rsql, -1, &st, NULL);
            if (rc != SQLITE_OK) {
                snprintf(errbuf, errcap, "ORDER BY v DESC OFFSET prepare rc=%d", rc);
                exec_sql(db, "ROLLBACK;");
                return -1;
            }
            idx = 0;
            while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
                int64_t got = sqlite3_column_int64(st, 0);
                int64_t exp = vs_arr[off + idx];
                if (got != exp) {
                    snprintf(errbuf, errcap,
                             "KBTREE DESC OFFSET DRIFT off=%" PRId64 " pos=%d: got=%" PRId64 " exp=%" PRId64,
                             off, idx, got, exp);
                    sqlite3_finalize(st);
                    exec_sql(db, "ROLLBACK;");
                    return -1;
                }
                idx++;
            }
            sqlite3_finalize(st);
            if (rc != SQLITE_DONE || idx != 8) {
                snprintf(errbuf, errcap, "KBTREE DESC OFFSET rc=%d got %d rows (exp 8)", rc, idx);
                exec_sql(db, "ROLLBACK;");
                return -1;
            }
        }
    }

    /* Snapshot Isolation (Repeatable Read) check across delay + optional shrink_memory */
    if (do_repeatable_read_check) {
        if (do_shrink_mid_snap) {
            (void)exec_sql(db, "PRAGMA shrink_memory;");
        }
        sleep_us(1500 + rng_range(rng, 4000));
        int64_t cnt2 = 0, sum2 = 0, ver2 = 0, log_cnt2 = 0, log_ver2 = 0, kv_cnt2 = 0;
        if (query_2_i64(db, "SELECT COUNT(*), SUM(bal) FROM accounts;", &cnt2, &sum2) != SQLITE_OK ||
            query_i64(db, "SELECT SUM(ver) FROM accounts;", &ver2) != SQLITE_OK ||
            query_2_i64(db, "SELECT COUNT(*), COALESCE(SUM(ver_inc), 0) FROM tx_log;", &log_cnt2, &log_ver2) != SQLITE_OK ||
            query_i64(db, "SELECT COUNT(*) FROM kv_churn;", &kv_cnt2) != SQLITE_OK) {
            snprintf(errbuf, errcap, "repeatable-read second query failed (%s)", sqlite3_errmsg(db));
            exec_sql(db, "ROLLBACK;");
            return -1;
        }
        if (cnt2 != acct_cnt || sum2 != acct_sum || ver2 != acct_ver ||
            log_cnt2 != log_cnt || log_ver2 != log_ver || kv_cnt2 != kv_cnt_fast) {
            snprintf(errbuf, errcap,
                     "SNAPSHOT ISOLATION VIOLATION: ver %" PRId64 "->%" PRId64 ", log %" PRId64 "->%" PRId64 ", kv %" PRId64 "->%" PRId64,
                     acct_ver, ver2, log_cnt, log_cnt2, kv_cnt_fast, kv_cnt2);
            exec_sql(db, "ROLLBACK;");
            return -1;
        }
    }

    if (out_sum) {
        out_sum->acct_sum_bal = acct_sum;
        out_sum->acct_sum_ver = acct_ver;
        out_sum->txlog_count = log_cnt;
        out_sum->txlog_sum_ver = log_ver;
        out_sum->txlog_seq_xor = 0;
        out_sum->txlog_seq_sum = 0;
        out_sum->kv_count = kv_cnt_fast;
        /* Compute exact tx_log seq_id XOR/sum when requested by caller */
        sqlite3_stmt *st = NULL;
        rc = sqlite3_prepare_v2(db, "SELECT seq_id, ver_inc FROM tx_log;", -1, &st, NULL);
        if (rc != SQLITE_OK) {
            snprintf(errbuf, errcap, "tx_log seq_id scan prepare rc=%d", rc);
            exec_sql(db, "ROLLBACK;");
            return -1;
        }
        int64_t exact_cnt = 0, exact_ver = 0;
        while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
            int64_t sid = sqlite3_column_int64(st, 0);
            int64_t vi  = sqlite3_column_int64(st, 1);
            out_sum->txlog_seq_xor ^= mix_seq_id(sid);
            out_sum->txlog_seq_sum += (uint64_t)sid;
            exact_cnt++;
            exact_ver += vi;
        }
        sqlite3_finalize(st);
        if (rc != SQLITE_DONE || exact_cnt != log_cnt || exact_ver != log_ver) {
            snprintf(errbuf, errcap,
                     "tx_log COUNT(*)/SUM vs scan mismatch: cnt=%" PRId64 "/%" PRId64 " ver=%" PRId64 "/%" PRId64,
                     log_cnt, exact_cnt, log_ver, exact_ver);
            exec_sql(db, "ROLLBACK;");
            return -1;
        }
    }

    rc = exec_sql(db, "COMMIT;");
    if (rc != SQLITE_OK) {
        snprintf(errbuf, errcap, "BEGIN READONLY COMMIT failed rc=%d (%s)", rc, sqlite3_errmsg(db));
        exec_sql(db, "ROLLBACK;");
        return -1;
    }
    if (sqlite3_get_autocommit(db) != 1) {
        snprintf(errbuf, errcap, "sqlite3_get_autocommit != 1 after COMMIT");
        return -1;
    }
    return 0;
}

/* =========================================================================
 * Randomized Concurrent Writer Operations (sqlite3_* API)
 * ========================================================================= */

typedef struct {
    uint64_t committed_tx;
    uint64_t committed_transfers;
    int64_t  committed_ver_inc;
    uint64_t committed_seq_xor;
    uint64_t committed_seq_sum;
    uint64_t conflicts;
    uint64_t rollbacks;
    uint64_t reads_ok;
    uint64_t errors;
    char     first_err[512];
} WorkerStats;

static void record_err(WorkerStats *ws, const char *fmt, ...) {
    ws->errors++;
    if (!ws->first_err[0]) {
        va_list ap;
        va_start(ap, fmt);
        vsnprintf(ws->first_err, sizeof(ws->first_err), fmt, ap);
        va_end(ap);
    }
}

/* Perform one randomized write transaction against the fuzz schema.
 * Returns 0 on success/expected conflict/rollback, -1 on hard error. */
static int run_random_writer_tx(
    sqlite3 *db,
    Rng *rng,
    int proc_id,
    int tid,
    uint64_t *local_seq,
    WorkerStats *ws)
{
    uint64_t op = rng_range(rng, 100);
    int rc;

    if (op < 38) {
        /* Op A: Multi-account conservation transfer + tx_log insert + optional overflow blob */
        int k = 2 + (int)rng_range(rng, 3); /* 2..4 accounts */
        int ids[4];
        for (int i = 0; i < k; i++) {
            int cand;
            int dup;
            do {
                dup = 0;
                cand = 1 + (int)rng_range(rng, N_ACCTS);
                for (int j = 0; j < i; j++) if (ids[j] == cand) dup = 1;
            } while (dup);
            ids[i] = cand;
        }
        int64_t deltas[4] = {0, 0, 0, 0};
        int64_t sum_d = 0;
        for (int i = 0; i < k - 1; i++) {
            int64_t d = (int64_t)rng_range(rng, 2001) - 1000;
            deltas[i] = d;
            sum_d += d;
        }
        deltas[k - 1] = -sum_d; /* exact zero sum! */

        bool use_savepoint_abort = (rng_range(rng, 8) == 0);
        bool full_rollback = (rng_range(rng, 14) == 0);
        const char *begin_sql = (rng_range(rng, 2) == 0) ? "BEGIN;" : "BEGIN CONCURRENT;";

        rc = exec_sql(db, begin_sql);
        if (rc != SQLITE_OK) {
            if (is_retryable_rc(rc)) { ws->conflicts++; return 0; }
            record_err(ws, "transfer %s rc=%d (%s)", begin_sql, rc, sqlite3_errmsg(db));
            return -1;
        }
        if (sqlite3_get_autocommit(db) != 0) {
            record_err(ws, "autocommit != 0 after %s", begin_sql);
            exec_sql(db, "ROLLBACK;");
            return -1;
        }

        uint64_t lseq = ++(*local_seq);
        int64_t seq_id = ((int64_t)(proc_id & 0x3F) << 40)
                       | ((int64_t)(tid & 0x3F) << 28)
                       | (int64_t)(lseq & 0x0FFFFFFFULL);

        /* Optional nested savepoint that mutates accounts wildly then rolls back! */
        if (use_savepoint_abort) {
            if (exec_sql(db, "SAVEPOINT sp_chaos;") != SQLITE_OK ||
                exec_sql(db, "UPDATE accounts SET bal = bal + 999999, ver = ver + 77 WHERE id = 1;") != SQLITE_OK ||
                exec_sql(db, "ROLLBACK TO sp_chaos;") != SQLITE_OK ||
                exec_sql(db, "RELEASE sp_chaos;") != SQLITE_OK) {
                int erc = sqlite3_extended_errcode(db);
                exec_sql(db, "ROLLBACK;");
                if (is_retryable_rc(erc)) { ws->conflicts++; return 0; }
                record_err(ws, "transfer savepoint chaos rc=%d (%s)", erc, sqlite3_errmsg(db));
                return -1;
            }
        }

        uint8_t pbuf[6400];
        for (int i = 0; i < k; i++) {
            sqlite3_stmt *st = NULL;
            rc = sqlite3_prepare_v2(db,
                "UPDATE accounts SET bal = bal + ?1, ver = ver + 1, grp = ?2, tag = ?3, payload = ?4 WHERE id = ?5;",
                -1, &st, NULL);
            if (rc != SQLITE_OK) {
                exec_sql(db, "ROLLBACK;");
                record_err(ws, "transfer update prepare rc=%d (%s)", rc, sqlite3_errmsg(db));
                return -1;
            }
            char tag[48];
            snprintf(tag, sizeof(tag), "p%d_t%d_s%" PRIu64 "_a%d", proc_id, tid, lseq, ids[i]);
            int plen = (rng_range(rng, 10) == 0) ? (int)(4500 + rng_range(rng, 1800)) : (int)(24 + rng_range(rng, 160));
            fill_blob(pbuf, plen, lseq ^ (uint64_t)ids[i]);
            sqlite3_bind_int64(st, 1, deltas[i]);
            sqlite3_bind_int64(st, 2, (int64_t)rng_range(rng, 8));
            sqlite3_bind_text(st, 3, tag, -1, SQLITE_TRANSIENT);
            sqlite3_bind_blob(st, 4, pbuf, plen, SQLITE_TRANSIENT);
            sqlite3_bind_int64(st, 5, ids[i]);
            rc = sqlite3_step(st);
            sqlite3_finalize(st);
            if (rc != SQLITE_DONE) {
                exec_sql(db, "ROLLBACK;");
                if (is_retryable_rc(rc)) { ws->conflicts++; return 0; }
                record_err(ws, "transfer update step rc=%d (%s)", rc, sqlite3_errmsg(db));
                return -1;
            }
            if (sqlite3_changes(db) != 1) {
                exec_sql(db, "ROLLBACK;");
                record_err(ws, "transfer sqlite3_changes=%d (exp 1)", sqlite3_changes(db));
                return -1;
            }
        }

        /* Insert matching tx_log entry */
        {
            sqlite3_stmt *st = NULL;
            rc = sqlite3_prepare_v2(db,
                "INSERT INTO tx_log(seq_id, worker_id, ver_inc, memo) VALUES (?1, ?2, ?3, ?4);",
                -1, &st, NULL);
            if (rc != SQLITE_OK) {
                exec_sql(db, "ROLLBACK;");
                record_err(ws, "tx_log prepare rc=%d (%s)", rc, sqlite3_errmsg(db));
                return -1;
            }
            char memo[64];
            snprintf(memo, sizeof(memo), "xfer_p%d_t%d_k%d", proc_id, tid, k);
            sqlite3_bind_int64(st, 1, seq_id);
            sqlite3_bind_int64(st, 2, (int64_t)(proc_id * 100 + tid));
            sqlite3_bind_int64(st, 3, (int64_t)k);
            sqlite3_bind_text(st, 4, memo, -1, SQLITE_TRANSIENT);
            rc = sqlite3_step(st);
            sqlite3_finalize(st);
            if (rc != SQLITE_DONE) {
                exec_sql(db, "ROLLBACK;");
                if (is_retryable_rc(rc)) { ws->conflicts++; return 0; }
                record_err(ws, "tx_log insert rc=%d (%s)", rc, sqlite3_errmsg(db));
                return -1;
            }
            if (sqlite3_last_insert_rowid(db) != seq_id) {
                exec_sql(db, "ROLLBACK;");
                record_err(ws, "last_insert_rowid=%" PRId64 " != seq_id=%" PRId64,
                           (int64_t)sqlite3_last_insert_rowid(db), seq_id);
                return -1;
            }
        }

        if (full_rollback) {
            rc = exec_sql(db, "ROLLBACK;");
            if (rc != SQLITE_OK) {
                record_err(ws, "transfer intentional ROLLBACK rc=%d (%s)", rc, sqlite3_errmsg(db));
                return -1;
            }
            ws->rollbacks++;
            return 0;
        }

        rc = exec_sql(db, "COMMIT;");
        if (rc == SQLITE_OK) {
            ws->committed_tx++;
            ws->committed_transfers++;
            ws->committed_ver_inc += k;
            ws->committed_seq_xor ^= mix_seq_id(seq_id);
            ws->committed_seq_sum += (uint64_t)seq_id;
            return 0;
        }
        if (is_retryable_rc(rc)) {
            int rbrc = exec_sql(db, "ROLLBACK;");
            if (rbrc != SQLITE_OK) {
                record_err(ws, "ROLLBACK after conflict failed rc=%d (%s)", rbrc, sqlite3_errmsg(db));
                return -1;
            }
            ws->conflicts++;
            return 0;
        }
        exec_sql(db, "ROLLBACK;");
        record_err(ws, "transfer COMMIT unexpected rc=%d (%s)", rc, sqlite3_errmsg(db));
        return -1;
    } else if (op < 58) {
        /* Op B: SSI write-skew probe on ssi_pair */
        int p = (int)rng_range(rng, N_SSI_PAIRS);
        int id1 = p * 2 + 1;
        int id2 = p * 2 + 2;
        rc = exec_sql(db, "BEGIN;");
        if (rc != SQLITE_OK) {
            if (is_retryable_rc(rc)) { ws->conflicts++; return 0; }
            record_err(ws, "ssi BEGIN rc=%d (%s)", rc, sqlite3_errmsg(db));
            return -1;
        }
        int64_t v1 = 0, v2 = 0;
        char q1[96], q2[96];
        snprintf(q1, sizeof(q1), "SELECT val FROM ssi_pair WHERE id = %d;", id1);
        snprintf(q2, sizeof(q2), "SELECT val FROM ssi_pair WHERE id = %d;", id2);
        if (query_i64(db, q1, &v1) != SQLITE_OK || query_i64(db, q2, &v2) != SQLITE_OK) {
            int erc = sqlite3_extended_errcode(db);
            exec_sql(db, "ROLLBACK;");
            if (is_retryable_rc(erc)) { ws->conflicts++; return 0; }
            record_err(ws, "ssi select rc=%d (%s)", erc, sqlite3_errmsg(db));
            return -1;
        }
        if (v1 + v2 < 100 || v1 < 0 || v2 < 0) {
            exec_sql(db, "ROLLBACK;");
            record_err(ws, "SSI VIOLATION inside writer pair %d: v1=%" PRId64 " v2=%" PRId64, p, v1, v2);
            return -1;
        }
        char upd[128];
        if (v1 + v2 >= 150) {
            int pick = (v1 >= 100 && v2 >= 100) ? (int)rng_range(rng, 2) : (v1 >= 100 ? 0 : 1);
            int target = pick == 0 ? id1 : id2;
            snprintf(upd, sizeof(upd), "UPDATE ssi_pair SET val = val - 100 WHERE id = %d;", target);
            rc = exec_sql(db, upd);
        } else {
            snprintf(upd, sizeof(upd), "UPDATE ssi_pair SET val = 100 WHERE id IN (%d, %d);", id1, id2);
            rc = exec_sql(db, upd);
        }
        if (rc != SQLITE_OK) {
            exec_sql(db, "ROLLBACK;");
            if (is_retryable_rc(rc)) { ws->conflicts++; return 0; }
            record_err(ws, "ssi update rc=%d (%s)", rc, sqlite3_errmsg(db));
            return -1;
        }
        rc = exec_sql(db, "COMMIT;");
        if (rc == SQLITE_OK) {
            ws->committed_tx++;
            return 0;
        }
        if (is_retryable_rc(rc)) {
            exec_sql(db, "ROLLBACK;");
            ws->conflicts++;
            return 0;
        }
        exec_sql(db, "ROLLBACK;");
        record_err(ws, "ssi COMMIT rc=%d (%s)", rc, sqlite3_errmsg(db));
        return -1;
    } else if (op < 92) {
        /* Op C: kv_churn INSERT/UPSERT/UPDATE/DELETE + overflow blobs + nested SAVEPOINT */
        rc = exec_sql(db, "BEGIN;");
        if (rc != SQLITE_OK) {
            if (is_retryable_rc(rc)) { ws->conflicts++; return 0; }
            record_err(ws, "kv BEGIN rc=%d (%s)", rc, sqlite3_errmsg(db));
            return -1;
        }

        int n_ops = 1 + (int)rng_range(rng, 6);
        uint8_t bbuf[11000];
        bool do_sp = (rng_range(rng, 5) == 0);
        if (do_sp) {
            rc = exec_sql(db, "SAVEPOINT kv_sp1;");
            if (rc != SQLITE_OK) {
                exec_sql(db, "ROLLBACK;");
                record_err(ws, "kv SAVEPOINT rc=%d (%s)", rc, sqlite3_errmsg(db));
                return -1;
            }
        }

        for (int step = 0; step < n_ops; step++) {
            uint64_t sub = rng_range(rng, 100);
            int key = 1 + (int)rng_range(rng, KV_MAX_KEY);
            int64_t new_v = (int64_t)rng_range(rng, 1000);
            uint64_t lseq = ++(*local_seq);
            int64_t seq_val = (int64_t)(((uint64_t)(proc_id & 0xFF) << 40) | ((uint64_t)(tid & 0xFF) << 32) | lseq);
            int blen;
            uint64_t br = rng_range(rng, 100);
            if (br < 60) blen = (int)(16 + rng_range(rng, 112));
            else if (br < 86) blen = (int)(400 + rng_range(rng, 1200));
            else blen = (int)(4500 + rng_range(rng, 6000)); /* multi-page overflow blob */

            fill_blob(bbuf, blen, (uint64_t)seq_val ^ (uint64_t)key);
            int64_t chk = compute_kv_chk(key, new_v, seq_val, bbuf, blen);

            if (sub < 40) {
                /* UPSERT (ON CONFLICT DO UPDATE) */
                sqlite3_stmt *st = NULL;
                rc = sqlite3_prepare_v2(db,
                    "INSERT INTO kv_churn(id, v, seq, chk, data) VALUES (?1, ?2, ?3, ?4, ?5) "
                    "ON CONFLICT(id) DO UPDATE SET v = excluded.v, seq = excluded.seq, chk = excluded.chk, data = excluded.data;",
                    -1, &st, NULL);
                if (rc != SQLITE_OK) {
                    exec_sql(db, "ROLLBACK;");
                    record_err(ws, "kv upsert prepare rc=%d (%s)", rc, sqlite3_errmsg(db));
                    return -1;
                }
                sqlite3_bind_int64(st, 1, key);
                sqlite3_bind_int64(st, 2, new_v);
                sqlite3_bind_int64(st, 3, seq_val);
                sqlite3_bind_int64(st, 4, chk);
                sqlite3_bind_blob(st, 5, bbuf, blen, SQLITE_TRANSIENT);
                rc = sqlite3_step(st);
                sqlite3_finalize(st);
            } else if (sub < 70) {
                /* INSERT OR REPLACE */
                sqlite3_stmt *st = NULL;
                rc = sqlite3_prepare_v2(db,
                    "INSERT OR REPLACE INTO kv_churn(id, v, seq, chk, data) VALUES (?1, ?2, ?3, ?4, ?5);",
                    -1, &st, NULL);
                if (rc != SQLITE_OK) {
                    exec_sql(db, "ROLLBACK;");
                    record_err(ws, "kv replace prepare rc=%d (%s)", rc, sqlite3_errmsg(db));
                    return -1;
                }
                sqlite3_bind_int64(st, 1, key);
                sqlite3_bind_int64(st, 2, new_v);
                sqlite3_bind_int64(st, 3, seq_val);
                sqlite3_bind_int64(st, 4, chk);
                sqlite3_bind_blob(st, 5, bbuf, blen, SQLITE_TRANSIENT);
                rc = sqlite3_step(st);
                sqlite3_finalize(st);
            } else if (sub < 90) {
                /* DELETE single key */
                char dsql[96];
                snprintf(dsql, sizeof(dsql), "DELETE FROM kv_churn WHERE id = %d;", key);
                rc = exec_sql(db, dsql);
                if (rc == SQLITE_OK) rc = SQLITE_DONE;
            } else {
                /* Intentional PK constraint failure check (must NOT abort tx or corrupt indexes!) */
                sqlite3_stmt *st = NULL;
                rc = sqlite3_prepare_v2(db,
                    "INSERT INTO kv_churn(id, v, seq, chk, data) VALUES (?1, ?2, ?3, ?4, ?5);",
                    -1, &st, NULL);
                if (rc != SQLITE_OK) {
                    exec_sql(db, "ROLLBACK;");
                    record_err(ws, "kv insert-dup prepare rc=%d (%s)", rc, sqlite3_errmsg(db));
                    return -1;
                }
                sqlite3_bind_int64(st, 1, key);
                sqlite3_bind_int64(st, 2, new_v);
                sqlite3_bind_int64(st, 3, seq_val);
                sqlite3_bind_int64(st, 4, chk);
                sqlite3_bind_blob(st, 5, bbuf, blen, SQLITE_TRANSIENT);
                rc = sqlite3_step(st);
                sqlite3_finalize(st);
                if ((rc & 0xFF) == SQLITE_CONSTRAINT) rc = SQLITE_DONE;
            }

            if (rc != SQLITE_DONE) {
                exec_sql(db, "ROLLBACK;");
                if (is_retryable_rc(rc)) { ws->conflicts++; return 0; }
                record_err(ws, "kv op step rc=%d (%s)", rc, sqlite3_errmsg(db));
                return -1;
            }

            if (do_sp && step == n_ops / 2) {
                if (rng_range(rng, 2) == 0) {
                    rc = exec_sql(db, "ROLLBACK TO kv_sp1;");
                    if (rc != SQLITE_OK) {
                        exec_sql(db, "ROLLBACK;");
                        record_err(ws, "kv ROLLBACK TO rc=%d (%s)", rc, sqlite3_errmsg(db));
                        return -1;
                    }
                }
            }
        }

        if (do_sp) {
            rc = exec_sql(db, "RELEASE kv_sp1;");
            if (rc != SQLITE_OK) {
                exec_sql(db, "ROLLBACK;");
                if (is_retryable_rc(rc)) { ws->conflicts++; return 0; }
                record_err(ws, "kv RELEASE rc=%d (%s)", rc, sqlite3_errmsg(db));
                return -1;
            }
        }

        if (rng_range(rng, 12) == 0) {
            exec_sql(db, "ROLLBACK;");
            ws->rollbacks++;
            return 0;
        }
        rc = exec_sql(db, "COMMIT;");
        if (rc == SQLITE_OK) {
            ws->committed_tx++;
            return 0;
        }
        if (is_retryable_rc(rc)) {
            exec_sql(db, "ROLLBACK;");
            ws->conflicts++;
            return 0;
        }
        exec_sql(db, "ROLLBACK;");
        record_err(ws, "kv COMMIT rc=%d (%s)", rc, sqlite3_errmsg(db));
        return -1;
    } else {
        /* Op D: Autocommit single-row UPSERT on kv_churn (tests busy_timeout retry path) */
        int key = 1 + (int)rng_range(rng, KV_MAX_KEY);
        int64_t new_v = (int64_t)rng_range(rng, 1000);
        uint64_t lseq = ++(*local_seq);
        int64_t seq_val = (int64_t)(((uint64_t)(proc_id & 0xFF) << 40) | ((uint64_t)(tid & 0xFF) << 32) | lseq);
        uint8_t bbuf[256];
        int blen = (int)(16 + rng_range(rng, 200));
        fill_blob(bbuf, blen, (uint64_t)seq_val);
        int64_t chk = compute_kv_chk(key, new_v, seq_val, bbuf, blen);

        sqlite3_stmt *st = NULL;
        rc = sqlite3_prepare_v2(db,
            "INSERT OR REPLACE INTO kv_churn(id, v, seq, chk, data) VALUES (?1, ?2, ?3, ?4, ?5);",
            -1, &st, NULL);
        if (rc != SQLITE_OK) {
            record_err(ws, "autocommit kv prepare rc=%d (%s)", rc, sqlite3_errmsg(db));
            return -1;
        }
        sqlite3_bind_int64(st, 1, key);
        sqlite3_bind_int64(st, 2, new_v);
        sqlite3_bind_int64(st, 3, seq_val);
        sqlite3_bind_int64(st, 4, chk);
        sqlite3_bind_blob(st, 5, bbuf, blen, SQLITE_TRANSIENT);
        rc = sqlite3_step(st);
        sqlite3_finalize(st);
        if (rc == SQLITE_DONE) {
            ws->committed_tx++;
            return 0;
        }
        if (is_retryable_rc(rc)) {
            ws->conflicts++;
            return 0;
        }
        record_err(ws, "autocommit kv step rc=%d (%s)", rc, sqlite3_errmsg(db));
        return -1;
    }
}

/* =========================================================================
 * Scenario 1: In-Process Multi-Thread Shared-Engine Fuzz (FULL & NORMAL)
 * ========================================================================= */

typedef struct {
    const char *path;
    int proc_id;
    int tid;
    int role; /* 0 = writer, 1 = reader, 2 = maintainer */
    int normal_sync;
    int open_flags;
    _Atomic int *stop;
    uint64_t seed;
    WorkerStats stats;
    uint64_t peak_rss;
    uint64_t end_rss;
} ThreadArg;

static void *s1_thread_fn(void *argp) {
    ThreadArg *a = (ThreadArg *)argp;
    Rng rng = { a->seed };
    sqlite3 *db = NULL;
    int rc = (a->open_flags != 0)
        ? sqlite3_open_v2(a->path, &db, a->open_flags, NULL)
        : sqlite3_open(a->path, &db);
    if (rc != SQLITE_OK) {
        record_err(&a->stats, "sqlite3_open rc=%d", rc);
        return NULL;
    }
    sqlite3_busy_timeout(db, 200);
    if (exec_sql(db, a->normal_sync ? "PRAGMA synchronous=NORMAL;" : "PRAGMA synchronous=FULL;") != SQLITE_OK) {
        record_err(&a->stats, "PRAGMA synchronous failed");
        sqlite3_close(db);
        return NULL;
    }

    uint64_t local_seq = 0;
    uint64_t iter = 0;
    int64_t prev_ver = 0;
    char errbuf[512];

    while (!atomic_load_explicit(a->stop, memory_order_acquire)) {
        iter++;
        if (a->role == 0) {
            if (run_random_writer_tx(db, &rng, a->proc_id, a->tid, &local_seq, &a->stats) != 0) {
                atomic_store_explicit(a->stop, 1, memory_order_release);
                break;
            }
        } else if (a->role == 1) {
            bool full_kv = (iter % 4 == 0);
            bool rep_rd  = (iter % 7 == 0);
            bool shrink  = (iter % 23 == 0);
            SnapshotSummary ss;
            if (verify_snapshot_invariants(db, &rng, full_kv, rep_rd, shrink,
                                           (iter % 15 == 0) ? &ss : NULL,
                                           errbuf, sizeof(errbuf)) != 0) {
                record_err(&a->stats, "reader iter=%" PRIu64 ": %s", iter, errbuf);
                atomic_store_explicit(a->stop, 1, memory_order_release);
                break;
            }
            if (iter % 15 == 0) {
                if (ss.acct_sum_ver < prev_ver) {
                    record_err(&a->stats, "NON-MONOTONIC acct_sum_ver: %" PRId64 " < %" PRId64,
                               ss.acct_sum_ver, prev_ver);
                    atomic_store_explicit(a->stop, 1, memory_order_release);
                    break;
                }
                prev_ver = ss.acct_sum_ver;
            }
            /* Also exercise optimistic lock-free autocommit multi-table SELECT (E.tx == NULL
             * with publish_seq seqlock validation!) concurrently with writers! */
            if (iter % 5 == 0) {
                sqlite3_stmt *ast = NULL;
                int arc = sqlite3_prepare_v2(db,
                    "SELECT (SELECT SUM(bal) FROM accounts), "
                    "       (SELECT SUM(ver) FROM accounts), "
                    "       (SELECT COALESCE(SUM(ver_inc), 0) FROM tx_log);",
                    -1, &ast, NULL);
                if (arc != SQLITE_OK) {
                    record_err(&a->stats, "autocommit multi-table prepare rc=%d (%s)", arc, sqlite3_errmsg(db));
                    atomic_store_explicit(a->stop, 1, memory_order_release);
                    break;
                }
                arc = sqlite3_step(ast);
                if (arc == SQLITE_ROW) {
                    int64_t abal = sqlite3_column_int64(ast, 0);
                    int64_t aver = sqlite3_column_int64(ast, 1);
                    int64_t lver = sqlite3_column_int64(ast, 2);
                    sqlite3_finalize(ast);
                    if (abal != TOTAL_BAL || aver != lver) {
                        record_err(&a->stats,
                                   "AUTOCOMMIT MULTI-TABLE TORN READ: bal=%" PRId64 " (exp %" PRId64 ") ver=%" PRId64 " != log_ver=%" PRId64,
                                   abal, TOTAL_BAL, aver, lver);
                        atomic_store_explicit(a->stop, 1, memory_order_release);
                        break;
                    }
                } else {
                    sqlite3_finalize(ast);
                    record_err(&a->stats, "autocommit multi-table step rc=%d (%s)", arc, sqlite3_errmsg(db));
                    atomic_store_explicit(a->stop, 1, memory_order_release);
                    break;
                }
            }
            a->stats.reads_ok++;
        } else {
            /* Maintainer / chaos thread: checkpoints, integrity_check, cache resize, VACUUM, aux DDL */
            uint64_t act = rng_range(&rng, 100);
            if (act < 25) {
                if (check_integrity(db, (act < 15), errbuf, sizeof(errbuf)) != 0) {
                    record_err(&a->stats, "maintainer integrity: %s", errbuf);
                    atomic_store_explicit(a->stop, 1, memory_order_release);
                    break;
                }
            } else if (act < 45) {
                int crc = exec_sql(db, "PRAGMA wal_checkpoint;");
                if (crc != SQLITE_OK && !is_retryable_rc(crc)) {
                    record_err(&a->stats, "PRAGMA wal_checkpoint rc=%d (%s)", crc, sqlite3_errmsg(db));
                    atomic_store_explicit(a->stop, 1, memory_order_release);
                    break;
                }
            } else if (act < 65) {
                int sizes[3] = { 16, 64, 256 };
                char psql[64];
                snprintf(psql, sizeof(psql), "PRAGMA cache_size = %d;", sizes[rng_range(&rng, 3)]);
                int crc = exec_sql(db, psql);
                if (crc != SQLITE_OK) {
                    record_err(&a->stats, "%s rc=%d (%s)", psql, crc, sqlite3_errmsg(db));
                    atomic_store_explicit(a->stop, 1, memory_order_release);
                    break;
                }
            } else if (act < 75) {
                int crc = exec_sql(db, "PRAGMA shrink_memory;");
                if (crc != SQLITE_OK) {
                    record_err(&a->stats, "PRAGMA shrink_memory rc=%d", crc);
                    atomic_store_explicit(a->stop, 1, memory_order_release);
                    break;
                }
            } else if (act < 85) {
                int crc = exec_sql(db, "VACUUM;");
                if (crc != SQLITE_OK && !is_retryable_rc(crc)) {
                    record_err(&a->stats, "VACUUM rc=%d (%s)", crc, sqlite3_errmsg(db));
                    atomic_store_explicit(a->stop, 1, memory_order_release);
                    break;
                }
            } else if (act < 93) {
                /* Aux DDL create/insert/index/analyze/drop */
                char dsql[256];
                uint64_t tag = iter;
                snprintf(dsql, sizeof(dsql),
                         "CREATE TABLE IF NOT EXISTS aux_t(id INTEGER PRIMARY KEY, x INTEGER);"
                         "CREATE INDEX IF NOT EXISTS idx_aux_x ON aux_t(x);"
                         "INSERT OR REPLACE INTO aux_t VALUES (%" PRIu64 ", %" PRIu64 ");"
                         "ANALYZE aux_t;"
                         "DROP TABLE IF EXISTS aux_t;",
                         (tag % 16) + 1, tag);
                int crc = exec_sql(db, dsql);
                if (crc != SQLITE_OK && !is_retryable_rc(crc) && crc != SQLITE_SCHEMA) {
                    record_err(&a->stats, "aux DDL rc=%d (%s)", crc, sqlite3_errmsg(db));
                    atomic_store_explicit(a->stop, 1, memory_order_release);
                    break;
                }
            } else {
                /* Online snapshot backup check into an in-memory DB */
                sqlite3 *dst = NULL;
                if (sqlite3_open(":memory:", &dst) == SQLITE_OK) {
                    sqlite3_backup *bk = sqlite3_backup_init(dst, "main", db, "main");
                    if (bk) {
                        int brc = sqlite3_backup_step(bk, -1);
                        int frc = sqlite3_backup_finish(bk);
                        if (brc != SQLITE_DONE || frc != SQLITE_OK) {
                            record_err(&a->stats, "backup failed step=%d finish=%d", brc, frc);
                            atomic_store_explicit(a->stop, 1, memory_order_release);
                        } else {
                            int64_t bsum = 0;
                            if (query_i64(dst, "SELECT SUM(bal) FROM accounts;", &bsum) != SQLITE_OK ||
                                bsum != TOTAL_BAL) {
                                record_err(&a->stats, "backup DB SUM(bal)=%" PRId64 " != %" PRId64,
                                           bsum, TOTAL_BAL);
                                atomic_store_explicit(a->stop, 1, memory_order_release);
                            }
                        }
                    }
                    sqlite3_close(dst);
                }
            }
            sleep_us(20000);
        }
    }

    sqlite3_close(db);
    return NULL;
}

static int run_scenario1_mode(int normal_sync) {
    char path[256];
    snprintf(path, sizeof(path), "/tmp/fuzz_conc_s1_%s_%ld.db",
             normal_sync ? "norm" : "full", (long)getpid());
    if (init_fuzz_db(path, normal_sync) != 0) return -1;

    int ok = 1;
    const int n_writers = 4;
    const int n_readers = 4;
    const int n_threads = n_writers + n_readers + 1;
    ThreadArg args[9];
    pthread_t ths[9];
    memset(args, 0, sizeof(args));
    _Atomic int stop = 0;

    for (int i = 0; i < n_threads; i++) {
        args[i].path = path;
        args[i].proc_id = 1;
        args[i].tid = i;
        args[i].role = (i < n_writers) ? 0 : ((i < n_writers + n_readers) ? 1 : 2);
        args[i].normal_sync = normal_sync;
        args[i].open_flags = 0;
        args[i].stop = &stop;
        args[i].seed = g_seed ^ ((uint64_t)(i + 1) * 0x9E3779B97F4A7C15ULL) ^ (uint64_t)(normal_sync * 777);
    }

    /* Monitor connection */
    sqlite3 *mon = NULL;
    if (sqlite3_open(path, &mon) != SQLITE_OK) {
        fprintf(stderr, "  [FAIL] S1 monitor open failed\n");
        unlink_db_files(path);
        return -1;
    }

    uint64_t t0 = now_ns();
    uint64_t dur_ns = (uint64_t)g_duration_sec * 1000000000ULL;
    uint64_t rss_start = get_current_rss_bytes();
    uint64_t rss_mid = 0, rss_max_live = rss_start;

    for (int i = 0; i < n_threads; i++) {
        if (pthread_create(&ths[i], NULL, s1_thread_fn, &args[i]) != 0) {
            fprintf(stderr, "  [FAIL] pthread_create %d failed\n", i);
            atomic_store(&stop, 1);
            ok = 0;
        }
    }

    /* Live telemetry + stat monotonicity checks during run */
    uint64_t prev_commits = 0, prev_conflicts = 0, prev_seq = 0;
    int64_t prev_written = 0, prev_recycled = 0, prev_fsyncs = 0;
    int64_t max_db_sz = 0, max_shm_sz = 0;
    char shm_path[300];
    snprintf(shm_path, sizeof(shm_path), "%s-shm", path);

    while (!atomic_load_explicit(&stop, memory_order_acquire) && (now_ns() - t0) < dur_ns) {
        sleep_us(150000);
        uint64_t c = 0, cf = 0, sq = 0;
        sqlite3_mvcc_stats(mon, &c, &cf, &sq);
        PageCacheStats pcs;
        if (query_page_cache_stats(mon, &pcs) == SQLITE_OK) {
            if (pcs.resident > pcs.capacity) {
                fprintf(stderr, "  [FAIL] S1 cache resident %" PRId64 " > capacity %" PRId64 "\n",
                        pcs.resident, pcs.capacity);
                ok = 0; atomic_store(&stop, 1); break;
            }
            if (pcs.pages_written < prev_written || pcs.pages_recycled < prev_recycled ||
                pcs.fsyncs < prev_fsyncs) {
                fprintf(stderr, "  [FAIL] S1 pager counters regressed!\n");
                ok = 0; atomic_store(&stop, 1); break;
            }
            prev_written = pcs.pages_written;
            prev_recycled = pcs.pages_recycled;
            prev_fsyncs = pcs.fsyncs;
        }
        if (c < prev_commits || cf < prev_conflicts || sq < prev_seq) {
            fprintf(stderr, "  [FAIL] S1 mvcc_stats regressed: c=%" PRIu64 "/%" PRIu64
                    " cf=%" PRIu64 "/%" PRIu64 " seq=%" PRIu64 "/%" PRIu64 "\n",
                    c, prev_commits, cf, prev_conflicts, sq, prev_seq);
            ok = 0; atomic_store(&stop, 1); break;
        }
        prev_commits = c; prev_conflicts = cf; prev_seq = sq;

        uint64_t cur_rss = get_current_rss_bytes();
        if (cur_rss > rss_max_live) rss_max_live = cur_rss;
        if (rss_mid == 0 && (now_ns() - t0) >= dur_ns / 2) rss_mid = cur_rss;

        int64_t dsz = get_file_size(path);
        int64_t ssz = get_file_size(shm_path);
        if (dsz > max_db_sz) max_db_sz = dsz;
        if (ssz > max_shm_sz) max_shm_sz = ssz;
        if (ssz > 65536) {
            fprintf(stderr, "  [FAIL] S1 -shm grew unexpectedly: %" PRId64 " bytes\n", ssz);
            ok = 0; atomic_store(&stop, 1); break;
        }
        if (g_verbose) {
            printf("    [S1-%s t=%.2fs] commits=%" PRIu64 " conflicts=%" PRIu64 " seq=%" PRIu64
                   " db=%.1fKiB rss=%.1fMiB wr=%" PRId64 " rec=%" PRId64 " res=%" PRId64 "/%" PRId64 "\n",
                   normal_sync ? "NORM" : "FULL", elapsed_sec(t0), c, cf, sq,
                   (double)dsz / 1024.0, (double)cur_rss / (1024.0 * 1024.0),
                   pcs.pages_written, pcs.pages_recycled, pcs.resident, pcs.capacity);
        }
    }

    atomic_store_explicit(&stop, 1, memory_order_release);
    for (int i = 0; i < n_threads; i++) {
        pthread_join(ths[i], NULL);
    }

    /* Aggregate worker results */
    uint64_t tot_tx = 0, tot_xfers = 0, tot_conflicts = 0, tot_reads = 0;
    int64_t tot_ver_inc = 0;
    uint64_t tot_seq_xor = 0, tot_seq_sum = 0;
    for (int i = 0; i < n_threads; i++) {
        tot_tx += args[i].stats.committed_tx;
        tot_xfers += args[i].stats.committed_transfers;
        tot_ver_inc += args[i].stats.committed_ver_inc;
        tot_seq_xor ^= args[i].stats.committed_seq_xor;
        tot_seq_sum += args[i].stats.committed_seq_sum;
        tot_conflicts += args[i].stats.conflicts;
        tot_reads += args[i].stats.reads_ok;
        if (args[i].stats.errors > 0) {
            fprintf(stderr, "  [FAIL] S1-%s thread %d (role=%d) err: %s\n",
                    normal_sync ? "NORM" : "FULL", i, args[i].role, args[i].stats.first_err);
            ok = 0;
        }
    }

    /* Check shrink_memory -> resident == 0 while idle */
    if (ok) {
        if (exec_sql(mon, "PRAGMA shrink_memory;") != SQLITE_OK) {
            fprintf(stderr, "  [FAIL] S1 idle shrink_memory failed\n");
            ok = 0;
        }
        PageCacheStats idle_pcs;
        if (query_page_cache_stats(mon, &idle_pcs) != SQLITE_OK || idle_pcs.resident != 0) {
            fprintf(stderr, "  [FAIL] S1 post-shrink resident=%" PRId64 " (exp 0)\n", idle_pcs.resident);
            ok = 0;
        }
    }

    uint64_t end_c = 0, end_cf = 0, end_sq = 0;
    sqlite3_mvcc_stats(mon, &end_c, &end_cf, &end_sq);
    sqlite3_close(mon);
    mon = NULL;

    /* Cold reopen verification */
    db_engine_reclaim_epoch();
    db_engine_reclaim_epoch();
    if (ok) {
        sqlite3 *re = NULL;
        char errbuf[512];
        if (sqlite3_open(path, &re) != SQLITE_OK) {
            fprintf(stderr, "  [FAIL] S1 cold reopen failed\n");
            ok = 0;
        } else {
            if (check_integrity(re, false, errbuf, sizeof(errbuf)) != 0) {
                fprintf(stderr, "  [FAIL] S1 cold integrity_check: %s\n", errbuf);
                ok = 0;
            }
            Rng vrng = { g_seed ^ 0x1111 };
            SnapshotSummary ss;
            if (ok && verify_snapshot_invariants(re, &vrng, true, false, false, &ss, errbuf, sizeof(errbuf)) != 0) {
                fprintf(stderr, "  [FAIL] S1 cold snapshot verify: %s\n", errbuf);
                ok = 0;
            }
            if (ok && (ss.txlog_count != (int64_t)tot_xfers ||
                       ss.txlog_sum_ver != tot_ver_inc ||
                       ss.txlog_seq_xor != tot_seq_xor ||
                       ss.txlog_seq_sum != tot_seq_sum)) {
                fprintf(stderr,
                        "  [FAIL] S1-%s DURABILITY MISMATCH on cold reopen: "
                        "log_cnt=%" PRId64 " (exp %" PRIu64 ") ver=%" PRId64 " (exp %" PRId64 ") "
                        "xor=%016" PRIx64 " (exp %016" PRIx64 ")\n",
                        normal_sync ? "NORM" : "FULL",
                        ss.txlog_count, tot_xfers, ss.txlog_sum_ver, tot_ver_inc,
                        ss.txlog_seq_xor, tot_seq_xor);
                ok = 0;
            }
            /* Verify MVCC engine stats didn't undercount non-empty write commits
             * (zero-write commits like DELETE of missing key take the read-only fast path) */
            if (ok && end_c < tot_xfers) {
                fprintf(stderr, "  [FAIL] S1-%s mvcc_stats commits=%" PRIu64 " < tot_xfers=%" PRIu64 "\n",
                        normal_sync ? "NORM" : "FULL", end_c, tot_xfers);
                ok = 0;
            }
            sqlite3_close(re);
        }
    }

    uint64_t rss_end = get_current_rss_bytes();
    int64_t final_db_sz = get_file_size(path);
#if !FUZZ_UNDER_SANITIZER
    if (ok) {
        if (rss_mid > 0 && rss_end > rss_mid + 64ULL * 1024ULL * 1024ULL) {
            fprintf(stderr, "  [FAIL] S1-%s RSS grew >64MiB after mid-run: mid=%.1fMiB end=%.1fMiB\n",
                    normal_sync ? "NORM" : "FULL",
                    (double)rss_mid / (1024.0 * 1024.0), (double)rss_end / (1024.0 * 1024.0));
            ok = 0;
        }
    }
#endif

    if (ok) {
        printf("  [PASS] Scenario 1 (%s): tx=%" PRIu64 " (xfers=%" PRIu64 ") conflicts=%" PRIu64
               " reads=%" PRIu64 " mvcc_seq=%" PRIu64 " db=%.1fKiB(max %.1fKiB) rss=%.1f->%.1fMiB(max %.1fMiB)\n",
               normal_sync ? "NORMAL" : "FULL",
               tot_tx, tot_xfers, tot_conflicts, tot_reads, end_sq,
               (double)final_db_sz / 1024.0, (double)max_db_sz / 1024.0,
               (double)rss_start / (1024.0 * 1024.0), (double)rss_end / (1024.0 * 1024.0),
               (double)rss_max_live / (1024.0 * 1024.0));
    }

    unlink_db_files(path);
    return ok ? 0 : -1;
}

static int scenario1_multithread_shared(void) {
    if (run_scenario1_mode(0) != 0) return -1;
    return run_scenario1_mode(1);
}

/* =========================================================================
 * Scenario 2: `db_*` Cooperative Yield + Exact `db_stats` Maintenance
 *             + In-Process Multi-Engine (`SQLITE_OPEN_PRIVATECACHE`)
 * ========================================================================= */

typedef struct {
    db_engine *eng;
    int tid;
    int is_writer;
    _Atomic int *stop;
    uint64_t seed;
    uint64_t commits;
    uint64_t transfers;
    int64_t  ver_inc;
    uint64_t seq_xor;
    uint64_t conflicts;
    uint64_t reads_ok;
    uint64_t yields_seen;
    uint64_t errors;
    char     first_err[512];
} S2ThreadArg;

static int db_step_cooperative(db_worker *w, db_stmt *st, uint64_t *yields) {
    for (;;) {
        int rc = db_step(st);
        if (rc == DB_YIELD) {
            if (yields) (*yields)++;
            db_worker_tick(w);
            continue;
        }
        if (rc == DB_WAIT_IO) {
            db_worker_poll(w, 50);
            while (db_worker_next_ready(w) != NULL) { /* drain ready queue */ }
            continue;
        }
        return rc;
    }
}

static int db_query_i64_coop(db_worker *w, db_conn *c, const char *sql, int64_t *out, uint64_t *yields) {
    db_stmt *st = NULL;
    int rc = db_prepare(c, sql, -1, &st, NULL);
    if (rc != DB_OK) return rc;
    rc = db_step_cooperative(w, st, yields);
    if (rc == DB_ROW) {
        *out = db_column_int64(st, 0);
        db_finalize(st);
        return DB_OK;
    }
    db_finalize(st);
    return (rc == DB_DONE) ? DB_ERROR : rc;
}

static void *s2_db_api_thread(void *argp) {
    S2ThreadArg *a = (S2ThreadArg *)argp;
    Rng rng = { a->seed };
    uint32_t quantum = (uint32_t)(2 + (a->tid % 5)); /* aggressive cooperative yield quantum */
    db_worker *w = db_worker_create(quantum);
    if (!w) {
        a->errors++;
        snprintf(a->first_err, sizeof(a->first_err), "db_worker_create failed");
        return NULL;
    }
    /* Open 2 multiplexed connections per worker thread! */
    db_conn *c0 = NULL, *c1 = NULL;
    if (db_conn_open(a->eng, w, &c0) != DB_OK || db_conn_open(a->eng, w, &c1) != DB_OK) {
        a->errors++;
        snprintf(a->first_err, sizeof(a->first_err), "db_conn_open failed");
        if (c0) db_conn_close(c0);
        if (c1) db_conn_close(c1);
        db_worker_destroy(w);
        return NULL;
    }

    uint64_t lseq = 0;
    uint64_t iter = 0;

    while (!atomic_load_explicit(a->stop, memory_order_acquire)) {
        iter++;
        if (a->is_writer) {
            db_conn *c = (iter & 1) ? c0 : c1;
            int id1 = 1 + (int)rng_range(&rng, N_ACCTS);
            int id2 = 1 + (int)rng_range(&rng, N_ACCTS);
            if (id2 == id1) id2 = (id1 % N_ACCTS) + 1;
            int64_t amt = (int64_t)(1 + rng_range(&rng, 500));

            int rc = db_begin(c, DB_READ_WRITE);
            if (rc != DB_OK) {
                a->errors++;
                snprintf(a->first_err, sizeof(a->first_err), "db_begin RW rc=%d (%s)", rc, db_errmsg(c));
                atomic_store(a->stop, 1);
                break;
            }
            char sql[256];
            snprintf(sql, sizeof(sql),
                     "UPDATE accounts SET bal = bal - %" PRId64 ", ver = ver + 1 WHERE id = %d;", amt, id1);
            rc = db_exec(c, sql, NULL);
            if (rc == DB_OK) {
                snprintf(sql, sizeof(sql),
                         "UPDATE accounts SET bal = bal + %" PRId64 ", ver = ver + 1 WHERE id = %d;", amt, id2);
                rc = db_exec(c, sql, NULL);
            }
            uint64_t my_seq = ++lseq;
            int64_t seq_id = ((int64_t)2 << 40) | ((int64_t)(a->tid & 0x3F) << 28) | (int64_t)my_seq;
            if (rc == DB_OK) {
                snprintf(sql, sizeof(sql),
                         "INSERT INTO tx_log(seq_id, worker_id, ver_inc, memo) VALUES (%" PRId64 ", %d, 2, 'dbapi');",
                         seq_id, a->tid);
                rc = db_exec(c, sql, NULL);
            }
            if (rc == DB_CONFLICT) {
                /* DB_CONFLICT auto-cleans up; db_rollback must be a safe no-op returning DB_OK */
                int rrc = db_rollback(c);
                if (rrc != DB_OK) {
                    a->errors++;
                    snprintf(a->first_err, sizeof(a->first_err), "db_rollback after conflict rc=%d", rrc);
                    atomic_store(a->stop, 1);
                    break;
                }
                a->conflicts++;
                continue;
            }
            if (rc != DB_OK) {
                db_rollback(c);
                a->errors++;
                snprintf(a->first_err, sizeof(a->first_err), "db_exec rc=%d (%s)", rc, db_errmsg(c));
                atomic_store(a->stop, 1);
                break;
            }
            if (rng_range(&rng, 10) == 0) {
                /* Intentional rollback */
                db_rollback(c);
                continue;
            }
            rc = db_commit(c);
            if (rc == DB_OK) {
                a->commits++;
                a->transfers++;
                a->ver_inc += 2;
                a->seq_xor ^= mix_seq_id(seq_id);
            } else if (rc == DB_CONFLICT) {
                int rrc = db_rollback(c);
                if (rrc != DB_OK) {
                    a->errors++;
                    snprintf(a->first_err, sizeof(a->first_err), "post-commit-conflict rollback rc=%d", rrc);
                    atomic_store(a->stop, 1);
                    break;
                }
                a->conflicts++;
            } else {
                db_rollback(c);
                a->errors++;
                snprintf(a->first_err, sizeof(a->first_err), "db_commit rc=%d (%s)", rc, db_errmsg(c));
                atomic_store(a->stop, 1);
                break;
            }
        } else {
            /* Cooperatively multiplex two concurrent READ_ONLY scans on c0 and c1 in the same thread! */
            if (db_begin(c0, DB_READ_ONLY) != DB_OK || db_begin(c1, DB_READ_ONLY) != DB_OK) {
                a->errors++;
                snprintf(a->first_err, sizeof(a->first_err), "db_begin RO failed");
                atomic_store(a->stop, 1);
                break;
            }
            db_stmt *s0 = NULL, *s1 = NULL;
            int rc0 = db_prepare(c0, "SELECT id, bal, ver, tag FROM accounts ORDER BY id;", -1, &s0, NULL);
            int rc1 = db_prepare(c1, "SELECT id, v, seq, chk, data FROM kv_churn ORDER BY id;", -1, &s1, NULL);
            if (rc0 != DB_OK || rc1 != DB_OK) {
                if (s0) db_finalize(s0);
                if (s1) db_finalize(s1);
                db_rollback(c0); db_rollback(c1);
                a->errors++;
                snprintf(a->first_err, sizeof(a->first_err), "db_prepare RO failed rc0=%d rc1=%d", rc0, rc1);
                atomic_store(a->stop, 1);
                break;
            }
            int done0 = 0, done1 = 0;
            int64_t sum_bal0 = 0, sum_ver0 = 0, rows0 = 0;
            while ((!done0 || !done1) && !a->errors) {
                if (!done0) {
                    int r = db_step(s0);
                    if (r == DB_ROW) {
                        sum_bal0 += db_column_int64(s0, 1);
                        sum_ver0 += db_column_int64(s0, 2);
                        /* Also exercise zero-copy span accessor! */
                        const char *sp = NULL; size_t sl = 0;
                        if (db_column_text_span(s0, 3, &sp, &sl) != 1 || !sp || sl == 0) {
                            a->errors++;
                            snprintf(a->first_err, sizeof(a->first_err), "db_column_text_span failed");
                            atomic_store(a->stop, 1);
                            break;
                        }
                        rows0++;
                    } else if (r == DB_YIELD) {
                        a->yields_seen++;
                        db_worker_tick(w);
                    } else if (r == DB_DONE) {
                        done0 = 1;
                    } else {
                        a->errors++;
                        snprintf(a->first_err, sizeof(a->first_err), "s0 step rc=%d (%s)", r, db_errmsg(c0));
                        atomic_store(a->stop, 1);
                        break;
                    }
                }
                if (!done1 && !a->errors) {
                    int r = db_step(s1);
                    if (r == DB_ROW) {
                        int64_t id  = db_column_int64(s1, 0);
                        int64_t v   = db_column_int64(s1, 1);
                        int64_t seq = db_column_int64(s1, 2);
                        int64_t chk = db_column_int64(s1, 3);
                        int len = db_column_bytes(s1, 4);
                        const void *blob = db_column_blob(s1, 4);
                        if (compute_kv_chk(id, v, seq, blob, len) != chk) {
                            a->errors++;
                            snprintf(a->first_err, sizeof(a->first_err), "s1 kv chk corrupt id=%" PRId64, id);
                            atomic_store(a->stop, 1);
                            break;
                        }
                    } else if (r == DB_YIELD) {
                        a->yields_seen++;
                        db_worker_tick(w);
                    } else if (r == DB_DONE) {
                        done1 = 1;
                    } else {
                        a->errors++;
                        snprintf(a->first_err, sizeof(a->first_err), "s1 step rc=%d (%s)", r, db_errmsg(c1));
                        atomic_store(a->stop, 1);
                        break;
                    }
                }
            }
            db_finalize(s0);
            db_finalize(s1);
            if (!a->errors) {
                int64_t log_ver0 = 0;
                if (db_query_i64_coop(w, c0, "SELECT COALESCE(SUM(ver_inc), 0) FROM tx_log;",
                                      &log_ver0, &a->yields_seen) != DB_OK) {
                    a->errors++;
                    snprintf(a->first_err, sizeof(a->first_err), "c0 tx_log sum failed");
                    atomic_store(a->stop, 1);
                } else if (rows0 != N_ACCTS || sum_bal0 != TOTAL_BAL || sum_ver0 != log_ver0) {
                    a->errors++;
                    snprintf(a->first_err, sizeof(a->first_err),
                             "db_conn RO invariant fail: rows=%" PRId64 " bal=%" PRId64 " ver=%" PRId64 "/%" PRId64,
                             rows0, sum_bal0, sum_ver0, log_ver0);
                    atomic_store(a->stop, 1);
                }
            }
            db_commit(c0);
            db_commit(c1);
            a->reads_ok++;
        }
    }

    a->yields_seen += db_worker_yield_count(w);
    db_conn_close(c0);
    db_conn_close(c1);
    db_worker_destroy(w);
    return NULL;
}

static int scenario2_db_api_stats_and_privatecache(void) {
    char path[256];
    snprintf(path, sizeof(path), "/tmp/fuzz_conc_s2_%ld.db", (long)getpid());
    if (init_fuzz_db(path, 0) != 0) return -1;

    int ok = 1;
    db_engine *eng = NULL;
    if (db_engine_open(path, 0, &eng) != DB_OK || !eng) {
        fprintf(stderr, "  [FAIL] S2 db_engine_open failed\n");
        unlink_db_files(path);
        return -1;
    }

    db_stats st0;
    if (db_engine_stats(eng, &st0) != DB_OK || st0.active_snapshots != 0) {
        fprintf(stderr, "  [FAIL] S2 initial db_engine_stats active_snapshots=%" PRIu64 "\n",
                st0.active_snapshots);
        ok = 0;
    }

    const int n_w = 4, n_th = 8;
    S2ThreadArg args[8];
    pthread_t ths[8];
    memset(args, 0, sizeof(args));
    _Atomic int stop = 0;

    if (g_verbose) printf("    [S2] starting Part 2A (db_* API, 4W+4R)\n");

    for (int i = 0; i < n_th; i++) {
        args[i].eng = eng;
        args[i].tid = i;
        args[i].is_writer = (i < n_w);
        args[i].stop = &stop;
        args[i].seed = g_seed ^ ((uint64_t)(i + 100) * 0x517cc1b727220a95ULL);
    }

    uint64_t t0 = now_ns();
    uint64_t dur_ns = (uint64_t)g_duration_sec * 1000000000ULL;
    for (int i = 0; i < n_th; i++) {
        pthread_create(&ths[i], NULL, s2_db_api_thread, &args[i]);
    }

    db_stats prev = st0;
    uint64_t ckpt_calls = 0;
    while (!atomic_load_explicit(&stop, memory_order_acquire) && (now_ns() - t0) < dur_ns) {
        sleep_us(150000);
        db_stats cur;
        if (db_engine_stats(eng, &cur) != DB_OK) {
            fprintf(stderr, "  [FAIL] S2 db_engine_stats failed\n");
            ok = 0; atomic_store(&stop, 1); break;
        }
        /* Strict stat maintenance invariants! */
        if (cur.commits < prev.commits || cur.conflicts < prev.conflicts ||
            cur.commit_seq < prev.commit_seq || cur.fsyncs < prev.fsyncs ||
            cur.group_commits < prev.group_commits || cur.checkpoints < prev.checkpoints) {
            fprintf(stderr, "  [FAIL] S2 db_stats regressed!\n");
            ok = 0; atomic_store(&stop, 1); break;
        }
        if (cur.group_commits > cur.commits) {
            fprintf(stderr, "  [FAIL] S2 group_commits=%" PRIu64 " > commits=%" PRIu64 "\n",
                    cur.group_commits, cur.commits);
            ok = 0; atomic_store(&stop, 1); break;
        }
        if (cur.epoch_reclaimed > cur.epoch_retired) {
            fprintf(stderr, "  [FAIL] S2 epoch_reclaimed=%" PRIu64 " > epoch_retired=%" PRIu64 "\n",
                    cur.epoch_reclaimed, cur.epoch_retired);
            ok = 0; atomic_store(&stop, 1); break;
        }
        if (cur.active_snapshots > 1000) {
            fprintf(stderr, "  [FAIL] S2 active_snapshots underflow/leak: %" PRIu64 "\n",
                    cur.active_snapshots);
            ok = 0; atomic_store(&stop, 1); break;
        }
        prev = cur;
        if (g_verbose) {
            uint64_t crss = get_current_rss_bytes();
            uint64_t ch = get_heap_in_use_bytes();
            printf("    [S2-2A t=%.2fs] commits=%" PRIu64 " grp=%" PRIu64 " active_snaps=%" PRIu64
                   " ebr_pend=%" PRIu64 " rss=%.1fMiB heap=%.1fMiB db=%.1fKiB\n",
                   elapsed_sec(t0), cur.commits, cur.group_commits, cur.active_snapshots,
                   (cur.epoch_retired >= cur.epoch_reclaimed) ? (cur.epoch_retired - cur.epoch_reclaimed) : 0,
                   (double)crss / (1024.0 * 1024.0), (double)ch / (1024.0 * 1024.0),
                   (double)get_file_size(path) / 1024.0);
        }

        /* Exercise db_engine_checkpoint and verify checkpoints stat increments */
        if ((ckpt_calls < 3) && (now_ns() - t0) > (ckpt_calls + 1) * (dur_ns / 4)) {
            uint64_t frames = 0;
            int crc = db_engine_checkpoint(eng, &frames);
            if (crc != DB_OK) {
                fprintf(stderr, "  [FAIL] S2 db_engine_checkpoint rc=%d\n", crc);
                ok = 0; atomic_store(&stop, 1); break;
            }
            ckpt_calls++;
        }
    }

    atomic_store_explicit(&stop, 1, memory_order_release);
    if (g_verbose) printf("    [S2] joining Part 2A threads...\n");
    for (int i = 0; i < n_th; i++) pthread_join(ths[i], NULL);
    if (g_verbose) printf("    [S2] Part 2A threads joined\n");

    uint64_t sum_commits = 0, sum_conflicts = 0, sum_reads = 0, sum_yields = 0, sum_xfers = 0;
    int64_t sum_ver = 0;
    uint64_t sum_xor = 0;
    for (int i = 0; i < n_th; i++) {
        sum_commits += args[i].commits;
        sum_conflicts += args[i].conflicts;
        sum_reads += args[i].reads_ok;
        sum_yields += args[i].yields_seen;
        sum_xfers += args[i].transfers;
        sum_ver += args[i].ver_inc;
        sum_xor ^= args[i].seq_xor;
        if (args[i].errors > 0) {
            fprintf(stderr, "  [FAIL] S2 thread %d err: %s\n", i, args[i].first_err);
            ok = 0;
        }
    }

    /* Trigger epoch reclamation & check idle stats */
    for (int k = 0; k < 4; k++) db_engine_reclaim_epoch();
    db_stats st_end;
    if (db_engine_stats(eng, &st_end) != DB_OK) {
        fprintf(stderr, "  [FAIL] S2 end db_engine_stats failed\n");
        ok = 0;
    }

    if (ok) {
        /* 1. active_snapshots MUST return to EXACTLY 0 when all connections are closed! */
        if (st_end.active_snapshots != 0) {
            fprintf(stderr, "  [FAIL] S2 active_snapshots LEAKED: %" PRIu64 " != 0\n",
                    st_end.active_snapshots);
            ok = 0;
        }
        /* 2. Exact commits & conflicts stat maintenance */
        if (st_end.commits != sum_commits) {
            fprintf(stderr, "  [FAIL] S2 db_stats.commits=%" PRIu64 " != observed=%" PRIu64 "\n",
                    st_end.commits, sum_commits);
            ok = 0;
        }
        if (st_end.conflicts != sum_conflicts) {
            fprintf(stderr, "  [FAIL] S2 db_stats.conflicts=%" PRIu64 " != observed=%" PRIu64 "\n",
                    st_end.conflicts, sum_conflicts);
            ok = 0;
        }
        /* 3. checkpoints stat maintenance */
        if (st_end.checkpoints != ckpt_calls) {
            fprintf(stderr, "  [FAIL] S2 db_stats.checkpoints=%" PRIu64 " != called=%" PRIu64 "\n",
                    st_end.checkpoints, ckpt_calls);
            ok = 0;
        }
        /* 4. group_commits <= commits and > 0 when commits > 0 */
        if (sum_commits > 0 && (st_end.group_commits == 0 || st_end.group_commits > st_end.commits)) {
            fprintf(stderr, "  [FAIL] S2 group_commits=%" PRIu64 " invalid for commits=%" PRIu64 "\n",
                    st_end.group_commits, st_end.commits);
            ok = 0;
        }
        /* 5. EBR reclamation must actually reclaim retired objects */
        if (st_end.epoch_retired > 100 && st_end.epoch_reclaimed == 0) {
            fprintf(stderr, "  [FAIL] S2 epoch_reclaimed==0 despite epoch_retired=%" PRIu64 "\n",
                    st_end.epoch_retired);
            ok = 0;
        }
    }

    /* Also test db_engine_set_max_snapshot_lag enforcement & clean active_snapshots */
    if (ok) {
        db_worker *lw = db_worker_create(0);
        db_conn *c_lag = NULL, *c_adv = NULL;
        if (db_engine_set_max_snapshot_lag(eng, 3) != DB_OK ||
            db_conn_open(eng, lw, &c_lag) != DB_OK ||
            db_conn_open(eng, lw, &c_adv) != DB_OK) {
            fprintf(stderr, "  [FAIL] S2 max_snapshot_lag setup failed\n");
            ok = 0;
        } else {
            db_begin(c_lag, DB_READ_WRITE);
            int64_t dummy = 0;
            db_query_i64_coop(lw, c_lag, "SELECT bal FROM accounts WHERE id = 1;", &dummy, NULL);
            db_exec(c_lag, "UPDATE accounts SET tag = 'lag_test' WHERE id = 64;", NULL);
            for (int k = 0; k < 5; k++) {
                db_begin(c_adv, DB_READ_WRITE);
                db_exec(c_adv, "UPDATE accounts SET tag = 'adv' WHERE id = 2;", NULL);
                db_commit(c_adv);
            }
            int lrc = db_commit(c_lag);
            if (lrc != DB_CONFLICT) {
                fprintf(stderr, "  [FAIL] S2 expected DB_CONFLICT for lag > 3, got %d\n", lrc);
                ok = 0;
            }
            db_rollback(c_lag);
            db_engine_set_max_snapshot_lag(eng, 0);
            db_conn_close(c_lag);
            db_conn_close(c_adv);
        }
        db_worker_destroy(lw);
        db_stats st_after_lag;
        db_engine_stats(eng, &st_after_lag);
        if (ok && (st_after_lag.active_snapshots != 0 || st_after_lag.max_snapshot_lag != 0)) {
            fprintf(stderr, "  [FAIL] S2 post-lag active_snapshots=%" PRIu64 " max_lag=%" PRIu64 "\n",
                    st_after_lag.active_snapshots, st_after_lag.max_snapshot_lag);
            ok = 0;
        }
    }

    db_engine_close(eng);
    eng = NULL;
    for (int k = 0; k < 4; k++) db_engine_reclaim_epoch();

    /* Part 2B: In-Process Multi-Engine (`SQLITE_OPEN_PRIVATECACHE`) against the SAME on-disk DB!
     * Runs 2 writer + 2 reader independent CowPager engines concurrently in the same process
     * (great for TSan/ASan coverage of the cross-engine `-shm` + reload-cow! path!). */
    if (ok) {
        if (g_verbose) printf("    [S2] starting Part 2B (PRIVATECACHE 2W+2R)...\n");
        ThreadArg pargs[4];
        pthread_t pths[4];
        memset(pargs, 0, sizeof(pargs));
        _Atomic int pstop = 0;
        int pflags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_PRIVATECACHE;
        for (int i = 0; i < 4; i++) {
            pargs[i].path = path;
            pargs[i].proc_id = 3 + i;
            pargs[i].tid = i;
            pargs[i].role = (i < 2) ? 0 : 1;
            pargs[i].normal_sync = (i & 1);
            pargs[i].open_flags = pflags;
            pargs[i].stop = &pstop;
            pargs[i].seed = g_seed ^ ((uint64_t)(i + 500) * 0x9E3779B97F4A7C15ULL);
        }
        uint64_t pt0 = now_ns();
        uint64_t pdur = (uint64_t)(g_duration_sec > 2 ? 2 : g_duration_sec) * 1000000000ULL;
        for (int i = 0; i < 4; i++) pthread_create(&pths[i], NULL, s1_thread_fn, &pargs[i]);
        while (!atomic_load(&pstop) && (now_ns() - pt0) < pdur) sleep_us(50000);
        atomic_store(&pstop, 1);
        if (g_verbose) printf("    [S2] joining Part 2B threads...\n");
        for (int i = 0; i < 4; i++) pthread_join(pths[i], NULL);
        if (g_verbose) printf("    [S2] Part 2B threads joined (rss=%.1fMiB heap=%.1fMiB)\n",
                              (double)get_current_rss_bytes() / (1024.0 * 1024.0),
                              (double)get_heap_in_use_bytes() / (1024.0 * 1024.0));

        for (int i = 0; i < 4; i++) {
            sum_xfers += pargs[i].stats.committed_transfers;
            sum_ver += pargs[i].stats.committed_ver_inc;
            sum_xor ^= pargs[i].stats.committed_seq_xor;
            if (pargs[i].stats.errors > 0) {
                fprintf(stderr, "  [FAIL] S2B PRIVATECACHE thread %d err: %s\n",
                        i, pargs[i].stats.first_err);
                ok = 0;
            }
        }
    }

    /* Final cold reopen verify */
    if (ok) {
        sqlite3 *re = NULL;
        char errbuf[512];
        Rng vrng = { g_seed ^ 0x2222 };
        SnapshotSummary ss;
        if (sqlite3_open(path, &re) != SQLITE_OK ||
            check_integrity(re, false, errbuf, sizeof(errbuf)) != 0 ||
            verify_snapshot_invariants(re, &vrng, true, false, false, &ss, errbuf, sizeof(errbuf)) != 0) {
            fprintf(stderr, "  [FAIL] S2 cold verify failed: %s\n", errbuf);
            ok = 0;
        } else if (ss.txlog_count != (int64_t)sum_xfers ||
                   ss.txlog_sum_ver != sum_ver ||
                   ss.txlog_seq_xor != sum_xor) {
            fprintf(stderr, "  [FAIL] S2 durability mismatch: cnt=%" PRId64 "/%" PRIu64 " ver=%" PRId64 "/%" PRId64 "\n",
                    ss.txlog_count, sum_xfers, ss.txlog_sum_ver, sum_ver);
            ok = 0;
        }
        if (re) sqlite3_close(re);
    }

    if (ok) {
        printf("  [PASS] Scenario 2 (db_* + PRIVATECACHE): commits=%" PRIu64 " grp=%" PRIu64
               " conflicts=%" PRIu64 " reads=%" PRIu64 " yields=%" PRIu64
               " active_snaps=0 ckpts=%" PRIu64 " epoch=%" PRIu64 "/%" PRIu64 "\n",
               st_end.commits, st_end.group_commits, st_end.conflicts, sum_reads, sum_yields,
               st_end.checkpoints, st_end.epoch_reclaimed, st_end.epoch_retired);
    }

    unlink_db_files(path);
    return ok ? 0 : -1;
}

/* =========================================================================
 * Scenario 3: True Multi-Process (`fork()`) + Multi-Thread-Per-Process Fuzz
 * ========================================================================= */

typedef struct {
    int proc_id;
    int kind; /* 0 = mt_mixed (2W+2R), 1 = writer, 2 = reader_tiny_cache */
    WorkerStats ws;
    uint64_t rss_start;
    uint64_t rss_mid;
    uint64_t rss_before_shrink;
    uint64_t rss_after_shrink;
    uint64_t rss_end;
    uint64_t rss_peak;
    int64_t  pages_written;
    int64_t  pages_recycled;
    int64_t  fsyncs;
    int64_t  cache_res;
    int64_t  cache_cap;
    uint64_t mvcc_commits;
    uint64_t mvcc_conflicts;
    uint64_t mvcc_seq;
} ChildReport;

static void run_s3_child(const char *path, int proc_id, int kind, int normal_sync,
                         int dur_sec, int report_fd, uint64_t seed) {
    ChildReport rep;
    memset(&rep, 0, sizeof(rep));
    rep.proc_id = proc_id;
    rep.kind = kind;
    rep.rss_start = get_current_rss_bytes();

    uint64_t t0 = now_ns();
    uint64_t dur_ns = (uint64_t)dur_sec * 1000000000ULL;

    if (kind == 0) {
        /* Multi-threaded process: 2 writers + 2 readers sharing one CowPager inside this child! */
        ThreadArg targs[4];
        pthread_t ths[4];
        memset(targs, 0, sizeof(targs));
        _Atomic int stop = 0;
        for (int i = 0; i < 4; i++) {
            targs[i].path = path;
            targs[i].proc_id = proc_id;
            targs[i].tid = i;
            targs[i].role = (i < 2) ? 0 : 1;
            targs[i].normal_sync = normal_sync;
            targs[i].open_flags = 0;
            targs[i].stop = &stop;
            targs[i].seed = seed ^ ((uint64_t)(i + 1) * 0x9E3779B97F4A7C15ULL);
            pthread_create(&ths[i], NULL, s1_thread_fn, &targs[i]);
        }
        while (!atomic_load(&stop) && (now_ns() - t0) < dur_ns) {
            sleep_us(100000);
            if (rep.rss_mid == 0 && (now_ns() - t0) >= dur_ns / 2)
                rep.rss_mid = get_current_rss_bytes();
        }
        atomic_store(&stop, 1);
        for (int i = 0; i < 4; i++) pthread_join(ths[i], NULL);
        for (int i = 0; i < 4; i++) {
            rep.ws.committed_tx        += targs[i].stats.committed_tx;
            rep.ws.committed_transfers += targs[i].stats.committed_transfers;
            rep.ws.committed_ver_inc   += targs[i].stats.committed_ver_inc;
            rep.ws.committed_seq_xor   ^= targs[i].stats.committed_seq_xor;
            rep.ws.committed_seq_sum   += targs[i].stats.committed_seq_sum;
            rep.ws.conflicts           += targs[i].stats.conflicts;
            rep.ws.rollbacks           += targs[i].stats.rollbacks;
            rep.ws.reads_ok            += targs[i].stats.reads_ok;
            if (targs[i].stats.errors > 0) {
                record_err(&rep.ws, "p%d/t%d: %s", proc_id, i, targs[i].stats.first_err);
            }
        }
    } else {
        sqlite3 *db = NULL;
        int open_rc = (kind == 3)
            ? sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL)
            : sqlite3_open(path, &db);
        if (open_rc != SQLITE_OK) {
            record_err(&rep.ws, "child open (kind=%d) failed rc=%d", kind, open_rc);
            goto done;
        }
        sqlite3_busy_timeout(db, 200);
        if (kind != 3) (void)exec_sql(db, normal_sync ? "PRAGMA synchronous=NORMAL;" : "PRAGMA synchronous=FULL;");
        if (kind == 2) {
            /* Tiny cache reader process to stress disk reads + cross-process page recycling */
            (void)exec_sql(db, "PRAGMA cache_size = 16;");
        }
        if (kind == 3) {
            /* Verify read-only process rejects writes with SQLITE_READONLY! */
            int wrc = exec_sql(db, "UPDATE accounts SET bal = bal WHERE id = 1;");
            if ((wrc & 0xFF) != SQLITE_READONLY) {
                record_err(&rep.ws, "READONLY child allowed/misreported write: rc=%d", wrc);
                sqlite3_close(db);
                goto done;
            }
        }

        Rng rng = { seed };
        uint64_t lseq = 0, iter = 0;
        int64_t prev_ver = 0;
        char errbuf[512];

        while ((now_ns() - t0) < dur_ns) {
            iter++;
            if (rep.rss_mid == 0 && (now_ns() - t0) >= dur_ns / 2)
                rep.rss_mid = get_current_rss_bytes();
            if (kind == 1) {
                if (run_random_writer_tx(db, &rng, proc_id, 0, &lseq, &rep.ws) != 0) break;
            } else {
                bool full_kv = (iter % 3 == 0);
                bool rep_rd  = (iter % 6 == 0);
                bool shrink  = (iter % 11 == 0);
                SnapshotSummary ss;
                if (verify_snapshot_invariants(db, &rng, full_kv, rep_rd, shrink,
                                               (iter % 10 == 0) ? &ss : NULL,
                                               errbuf, sizeof(errbuf)) != 0) {
                    record_err(&rep.ws, "reader p%d iter=%" PRIu64 ": %s", proc_id, iter, errbuf);
                    break;
                }
                if (iter % 10 == 0) {
                    if (ss.acct_sum_ver < prev_ver) {
                        record_err(&rep.ws, "p%d non-monotonic ver %" PRId64 " < %" PRId64,
                                   proc_id, ss.acct_sum_ver, prev_ver);
                        break;
                    }
                    prev_ver = ss.acct_sum_ver;
                }
                rep.ws.reads_ok++;
                if (iter % 5 == 0) {
                    /* Optimistic autocommit multi-table SELECT across processes! */
                    sqlite3_stmt *ast = NULL;
                    int arc = sqlite3_prepare_v2(db,
                        "SELECT (SELECT SUM(bal) FROM accounts), "
                        "       (SELECT SUM(ver) FROM accounts), "
                        "       (SELECT COALESCE(SUM(ver_inc), 0) FROM tx_log);",
                        -1, &ast, NULL);
                    if (arc == SQLITE_OK) {
                        arc = sqlite3_step(ast);
                        if (arc == SQLITE_ROW) {
                            int64_t abal = sqlite3_column_int64(ast, 0);
                            int64_t aver = sqlite3_column_int64(ast, 1);
                            int64_t lver = sqlite3_column_int64(ast, 2);
                            sqlite3_finalize(ast);
                            if (abal != TOTAL_BAL || aver != lver) {
                                record_err(&rep.ws,
                                           "p%d AUTOCOMMIT TORN READ: bal=%" PRId64 " ver=%" PRId64 "/%" PRId64,
                                           proc_id, abal, aver, lver);
                                break;
                            }
                        } else {
                            sqlite3_finalize(ast);
                            record_err(&rep.ws, "p%d autocommit multi-table step rc=%d (%s)",
                                       proc_id, arc, sqlite3_errmsg(db));
                            break;
                        }
                    } else {
                        record_err(&rep.ws, "p%d autocommit multi-table prepare rc=%d", proc_id, arc);
                        break;
                    }
                }
                if (iter % 25 == 0) {
                    if (check_integrity(db, true, errbuf, sizeof(errbuf)) != 0) {
                        record_err(&rep.ws, "p%d quick_check: %s", proc_id, errbuf);
                        break;
                    }
                }
            }
        }

        PageCacheStats pcs;
        if (query_page_cache_stats(db, &pcs) == SQLITE_OK) {
            rep.pages_written = pcs.pages_written;
            rep.pages_recycled = pcs.pages_recycled;
            rep.fsyncs = pcs.fsyncs;
            rep.cache_res = pcs.resident;
            rep.cache_cap = pcs.capacity;
        }
        sqlite3_mvcc_stats(db, &rep.mvcc_commits, &rep.mvcc_conflicts, &rep.mvcc_seq);
        rep.rss_before_shrink = get_current_rss_bytes();
        (void)exec_sql(db, "PRAGMA shrink_memory;");
        db_engine_reclaim_epoch();
        db_engine_reclaim_epoch();
        rep.rss_after_shrink = get_current_rss_bytes();
        sqlite3_close(db);
    }

done:
    db_engine_reclaim_epoch();
    db_engine_reclaim_epoch();
    rep.rss_end = get_current_rss_bytes();
    rep.rss_peak = get_peak_rss_bytes();
    (void)pipe_write_all(report_fd, &rep, sizeof(rep));
    close(report_fd);
    _exit(rep.ws.errors == 0 ? 0 : 2);
}

static int run_scenario3_mode(int normal_sync) {
    char path[256], shm_path[300];
    snprintf(path, sizeof(path), "/tmp/fuzz_conc_s3_%s_%ld.db",
             normal_sync ? "norm" : "full", (long)getpid());
    snprintf(shm_path, sizeof(shm_path), "%s-shm", path);
    if (init_fuzz_db(path, normal_sync) != 0) return -1;

    int ok = 1;
    const int n_procs = 7;
    /* 2 multi-threaded mixed procs (2W+2R each) + 2 writer procs + 2 tiny-cache reader procs + 1 SQLITE_OPEN_READONLY proc */
    int kinds[7] = { 0, 0, 1, 1, 2, 2, 3 };
    pid_t pids[7] = { -1, -1, -1, -1, -1, -1, -1 };
    int pfds[7] = { -1, -1, -1, -1, -1, -1, -1 };

    for (int i = 0; i < n_procs; i++) {
        int pfd[2];
        if (pipe(pfd) != 0) { ok = 0; break; }
        pid_t pid = fork();
        if (pid < 0) { close(pfd[0]); close(pfd[1]); ok = 0; break; }
        if (pid == 0) {
            close(pfd[0]);
            for (int j = 0; j < i; j++) if (pfds[j] >= 0) close(pfds[j]);
            uint64_t cseed = g_seed ^ ((uint64_t)(i + 1) * 0xBF58476D1CE4E5B9ULL) ^ (uint64_t)(normal_sync * 999);
            run_s3_child(path, i + 1, kinds[i], normal_sync, g_duration_sec, pfd[1], cseed);
        }
        close(pfd[1]);
        pids[i] = pid;
        pfds[i] = pfd[0];
    }

    /* Parent concurrently monitors DB size, -shm size, runs periodic checkpoints & integrity_check */
    sqlite3 *pdb = NULL;
    if (ok && sqlite3_open(path, &pdb) != SQLITE_OK) {
        fprintf(stderr, "  [FAIL] S3 parent open failed\n");
        ok = 0;
    }
    if (pdb) (void)exec_sql(pdb, normal_sync ? "PRAGMA synchronous=NORMAL;" : "PRAGMA synchronous=FULL;");

    uint64_t t0 = now_ns();
    uint64_t watchdog_ns = (uint64_t)(g_duration_sec + 30) * 1000000000ULL;
    int alive = n_procs;
    int status_arr[7] = {0};
    int reaped[7] = {0};
    int64_t max_db_sz = 0, max_shm_sz = 0;
    char errbuf[512];
    int p_iter = 0;

    while (alive > 0) {
        if ((now_ns() - t0) > watchdog_ns) {
            fprintf(stderr, "  [FAIL] S3-%s WATCHDOG TIMEOUT (deadlock/hang! %d children still alive)\n",
                    normal_sync ? "NORM" : "FULL", alive);
            ok = 0;
            for (int i = 0; i < n_procs; i++) {
                if (!reaped[i] && pids[i] > 0) (void)kill(pids[i], SIGKILL);
            }
            break;
        }
        for (int i = 0; i < n_procs; i++) {
            if (!reaped[i] && pids[i] > 0) {
                int st = 0;
                pid_t r = waitpid(pids[i], &st, WNOHANG);
                if (r == pids[i]) {
                    reaped[i] = 1;
                    status_arr[i] = st;
                    alive--;
                }
            }
        }
        if (alive > 0) {
            sleep_us(150000);
            int64_t dsz = get_file_size(path);
            int64_t ssz = get_file_size(shm_path);
            if (dsz > max_db_sz) max_db_sz = dsz;
            if (ssz > max_shm_sz) max_shm_sz = ssz;
            if (ssz > 65536) {
                fprintf(stderr, "  [FAIL] S3-%s -shm bloated: %" PRId64 " bytes\n",
                        normal_sync ? "NORM" : "FULL", ssz);
                ok = 0;
            }
            if (pdb && (++p_iter % 4 == 0)) {
                (void)exec_sql(pdb, "PRAGMA wal_checkpoint;");
                if (check_integrity(pdb, true, errbuf, sizeof(errbuf)) != 0) {
                    fprintf(stderr, "  [FAIL] S3-%s live parent quick_check: %s\n",
                            normal_sync ? "NORM" : "FULL", errbuf);
                    ok = 0;
                }
            }
        }
    }

    if (pdb) { sqlite3_close(pdb); pdb = NULL; }

    /* Collect all child reports & audit exit status/signals */
    uint64_t tot_tx = 0, tot_xfers = 0, tot_conflicts = 0, tot_reads = 0;
    int64_t tot_ver_inc = 0;
    uint64_t tot_seq_xor = 0, tot_seq_sum = 0;
    uint64_t max_child_rss_peak = 0;

    for (int i = 0; i < n_procs; i++) {
        if (!reaped[i] && pids[i] > 0) {
            (void)waitpid(pids[i], &status_arr[i], 0);
            reaped[i] = 1;
        }
        int st = status_arr[i];
        if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
            fprintf(stderr, "  [FAIL] S3-%s child %d (kind=%d) abnormal exit: signaled=%d sig=%d code=%d\n",
                    normal_sync ? "NORM" : "FULL", i, kinds[i],
                    WIFSIGNALED(st), WIFSIGNALED(st) ? WTERMSIG(st) : 0,
                    WIFEXITED(st) ? WEXITSTATUS(st) : -1);
            ok = 0;
        }
        ChildReport rep;
        memset(&rep, 0, sizeof(rep));
        if (pfds[i] >= 0) {
            if (pipe_read_all(pfds[i], &rep, sizeof(rep)) == 0) {
                tot_tx        += rep.ws.committed_tx;
                tot_xfers     += rep.ws.committed_transfers;
                tot_ver_inc   += rep.ws.committed_ver_inc;
                tot_seq_xor   ^= rep.ws.committed_seq_xor;
                tot_seq_sum   += rep.ws.committed_seq_sum;
                tot_conflicts += rep.ws.conflicts;
                tot_reads     += rep.ws.reads_ok;
                if (rep.rss_peak > max_child_rss_peak) max_child_rss_peak = rep.rss_peak;
                if (rep.ws.errors > 0) {
                    fprintf(stderr, "  [FAIL] S3-%s child %d error: %s\n",
                            normal_sync ? "NORM" : "FULL", i, rep.ws.first_err);
                    ok = 0;
                }
#if !FUZZ_UNDER_SANITIZER
                if (rep.rss_mid > 0 && rep.rss_end > rep.rss_mid + 64ULL * 1024ULL * 1024ULL) {
                    fprintf(stderr, "  [FAIL] S3-%s child %d RSS growth >64MiB: %.1f->%.1fMiB\n",
                            normal_sync ? "NORM" : "FULL", i,
                            (double)rep.rss_mid / (1024.0 * 1024.0),
                            (double)rep.rss_end / (1024.0 * 1024.0));
                    ok = 0;
                }
#endif
                if (g_verbose) {
                    printf("    [S3-%s child %d kind=%d] tx=%" PRIu64 " cf=%" PRIu64 " rd=%" PRIu64
                           " wr=%" PRId64 " rec=%" PRId64 " fs=%" PRId64 " cache=%" PRId64 "/%" PRId64
                           " rss=%.1f->pre=%.1f->shr=%.1f->end=%.1fMiB(peak %.1fMiB)\n",
                           normal_sync ? "NORM" : "FULL", i, kinds[i],
                           rep.ws.committed_tx, rep.ws.conflicts, rep.ws.reads_ok,
                           rep.pages_written, rep.pages_recycled, rep.fsyncs,
                           rep.cache_res, rep.cache_cap,
                           (double)rep.rss_start / (1024.0 * 1024.0),
                           (double)rep.rss_before_shrink / (1024.0 * 1024.0),
                           (double)rep.rss_after_shrink / (1024.0 * 1024.0),
                           (double)rep.rss_end / (1024.0 * 1024.0),
                           (double)rep.rss_peak / (1024.0 * 1024.0));
                }
            } else {
                fprintf(stderr, "  [FAIL] S3-%s child %d sent no report (crashed?)\n",
                        normal_sync ? "NORM" : "FULL", i);
                ok = 0;
            }
            close(pfds[i]);
        }
    }

    /* Cold reopen verification across ALL 6 processes! */
    if (ok) {
        sqlite3 *re = NULL;
        Rng vrng = { g_seed ^ 0x3333 };
        SnapshotSummary ss;
        if (sqlite3_open(path, &re) != SQLITE_OK) {
            fprintf(stderr, "  [FAIL] S3-%s cold reopen failed\n", normal_sync ? "NORM" : "FULL");
            ok = 0;
        } else {
            if (check_integrity(re, false, errbuf, sizeof(errbuf)) != 0) {
                fprintf(stderr, "  [FAIL] S3-%s cold integrity_check: %s\n",
                        normal_sync ? "NORM" : "FULL", errbuf);
                ok = 0;
            }
            if (ok && verify_snapshot_invariants(re, &vrng, true, false, false, &ss, errbuf, sizeof(errbuf)) != 0) {
                fprintf(stderr, "  [FAIL] S3-%s cold snapshot verify: %s\n",
                        normal_sync ? "NORM" : "FULL", errbuf);
                ok = 0;
            }
            if (ok && (ss.txlog_count != (int64_t)tot_xfers ||
                       ss.txlog_sum_ver != tot_ver_inc ||
                       ss.txlog_seq_xor != tot_seq_xor ||
                       ss.txlog_seq_sum != tot_seq_sum)) {
                fprintf(stderr,
                        "  [FAIL] S3-%s MULTI-PROCESS DURABILITY MISMATCH: "
                        "log_cnt=%" PRId64 " (exp %" PRIu64 ") ver=%" PRId64 " (exp %" PRId64 ") "
                        "xor=%016" PRIx64 " (exp %016" PRIx64 ") sum=%" PRIu64 " (exp %" PRIu64 ")\n",
                        normal_sync ? "NORM" : "FULL",
                        ss.txlog_count, tot_xfers, ss.txlog_sum_ver, tot_ver_inc,
                        ss.txlog_seq_xor, tot_seq_xor, ss.txlog_seq_sum, tot_seq_sum);
                ok = 0;
            }
            sqlite3_close(re);
        }
    }

    int64_t final_db_sz = get_file_size(path);
    if (ok && final_db_sz > max_db_sz) max_db_sz = final_db_sz;
    /* Regression guard for NORMAL-mode freelist snowball (previously hit 148.9 MiB in 8s) */
    int64_t db_limit = (int64_t)(32ULL * 1024ULL * 1024ULL) + (int64_t)(tot_xfers * 512ULL);
    if (ok && max_db_sz > db_limit) {
        fprintf(stderr, "  [FAIL] S3-%s DB size bloated: max=%.1fMiB final=%.1fMiB (limit %.1fMiB)\n",
                normal_sync ? "NORM" : "FULL",
                (double)max_db_sz / (1024.0 * 1024.0),
                (double)final_db_sz / (1024.0 * 1024.0),
                (double)db_limit / (1024.0 * 1024.0));
        ok = 0;
    }
#if !FUZZ_UNDER_SANITIZER
    /* Regression guard for NodeCache live heap amplification (previously hit 140-176 MiB) */
    if (ok && max_child_rss_peak > 96ULL * 1024ULL * 1024ULL) {
        fprintf(stderr, "  [FAIL] S3-%s child peak RSS exceeded 96MiB: %.1fMiB\n",
                normal_sync ? "NORM" : "FULL",
                (double)max_child_rss_peak / (1024.0 * 1024.0));
        ok = 0;
    }
#endif
    if (ok) {
        printf("  [PASS] Scenario 3 (7 procs [2 MT + 2W + 2R + 1 RO], %s): tx=%" PRIu64 " (xfers=%" PRIu64
               ") conflicts=%" PRIu64 " reads=%" PRIu64 " db=%.1fKiB(max %.1fKiB) max_child_rss=%.1fMiB\n",
               normal_sync ? "NORMAL" : "FULL",
               tot_tx, tot_xfers, tot_conflicts, tot_reads,
               (double)final_db_sz / 1024.0, (double)max_db_sz / 1024.0,
               (double)max_child_rss_peak / (1024.0 * 1024.0));
    }

    unlink_db_files(path);
    return ok ? 0 : -1;
}

static int scenario3_multiprocess_fuzz(void) {
    if (run_scenario3_mode(0) != 0) return -1;
    return run_scenario3_mode(1);
}

/* =========================================================================
 * Scenario 4: Steady-State DB Size Growth, Recycling, Pinned Reader & VACUUM
 * ========================================================================= */

static int run_scenario4_mode(int normal_sync) {
    char path[256], shm_path[300];
    snprintf(path, sizeof(path), "/tmp/fuzz_conc_s4_%s_%ld.db",
             normal_sync ? "norm" : "full", (long)getpid());
    snprintf(shm_path, sizeof(shm_path), "%s-shm", path);
    if (init_fuzz_db(path, normal_sync) != 0) return -1;

    int ok = 1;
    sqlite3 *db = NULL;
    if (sqlite3_open(path, &db) != SQLITE_OK) {
        unlink_db_files(path);
        return -1;
    }
    sqlite3_busy_timeout(db, 200);
    (void)exec_sql(db, normal_sync ? "PRAGMA synchronous=NORMAL;" : "PRAGMA synchronous=FULL;");

    /* Phase A: 8 rounds of steady-state overwrite churn with concurrent reader process */
    const int n_rounds = g_quick ? 6 : 8;
    const int tx_per_round = g_quick ? 60 : 120;
    int64_t round_sizes[16];
    int64_t round_recycled[16];
    int64_t round_written[16];
    uint64_t round_rss[16];
    memset(round_sizes, 0, sizeof(round_sizes));

    /* Spawn a background short-lived-snapshot reader process during Phase A */
    int stop_pipe[2] = { -1, -1 };
    pid_t reader_pid = -1;
    if (pipe(stop_pipe) == 0) {
        reader_pid = fork();
        if (reader_pid == 0) {
            close(stop_pipe[1]);
            fcntl(stop_pipe[0], F_SETFL, O_NONBLOCK);
            sqlite3 *rdb = NULL;
            if (sqlite3_open(path, &rdb) != SQLITE_OK) _exit(10);
            Rng rrng = { g_seed ^ 0x4444 };
            char eb[256];
            for (;;) {
                uint8_t b;
                if (read(stop_pipe[0], &b, 1) > 0) break;
                if (verify_snapshot_invariants(rdb, &rrng, true, false, false, NULL, eb, sizeof(eb)) != 0) {
                    fprintf(stderr, "  [S4 reader err] %s\n", eb);
                    sqlite3_close(rdb);
                    _exit(11);
                }
                sleep_us(2000);
            }
            sqlite3_close(rdb);
            close(stop_pipe[0]);
            _exit(0);
        }
        close(stop_pipe[0]); stop_pipe[0] = -1;
    }

    Rng wrng = { g_seed ^ (uint64_t)(normal_sync ? 0x4001 : 0x4000) };
    uint64_t lseq = 0;
    WorkerStats ws;
    memset(&ws, 0, sizeof(ws));
    int64_t init_sz = get_file_size(path);

    for (int r = 0; r < n_rounds && ok; r++) {
        for (int t = 0; t < tx_per_round; t++) {
            if (run_random_writer_tx(db, &wrng, 1, 0, &lseq, &ws) != 0) {
                fprintf(stderr, "  [FAIL] S4-%s Phase A write err: %s\n",
                        normal_sync ? "NORM" : "FULL", ws.first_err);
                ok = 0; break;
            }
        }
        /* In NORMAL mode, also let checkpoint occasionally anchor or see natural sync behavior */
        PageCacheStats pcs;
        query_page_cache_stats(db, &pcs);
        round_sizes[r] = get_file_size(path);
        round_recycled[r] = pcs.pages_recycled;
        round_written[r] = pcs.pages_written;
        round_rss[r] = get_current_rss_bytes();
        int64_t ssz = get_file_size(shm_path);
        if (ssz > 65536) {
            fprintf(stderr, "  [FAIL] S4-%s -shm grew to %" PRId64 "\n",
                    normal_sync ? "NORM" : "FULL", ssz);
            ok = 0;
        }
        if (g_verbose) {
            printf("    [S4-%s R%d] db=%.1fKiB wr=%" PRId64 " rec=%" PRId64 " rss=%.1fMiB\n",
                   normal_sync ? "NORM" : "FULL", r,
                   (double)round_sizes[r] / 1024.0, round_written[r], round_recycled[r],
                   (double)round_rss[r] / (1024.0 * 1024.0));
        }
    }

    if (reader_pid > 0) {
        uint8_t b = 1;
        (void)write(stop_pipe[1], &b, 1);
        close(stop_pipe[1]); stop_pipe[1] = -1;
        int st = 0;
        waitpid(reader_pid, &st, 0);
        reader_pid = -1;
        if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
            fprintf(stderr, "  [FAIL] S4-%s Phase A reader process failed (st=%d)\n",
                    normal_sync ? "NORM" : "FULL", st);
            ok = 0;
        }
    }

    /* Check recycling & DB size plateau in Phase A! */
    if (ok) {
        int64_t sz_r2 = round_sizes[2];
        int64_t sz_end = round_sizes[n_rounds - 1];
        if (round_recycled[n_rounds - 1] <= 0) {
            fprintf(stderr, "  [FAIL] S4-%s ZERO pages recycled after %d rounds (wr=%" PRId64 " db=%.1f->%.1fKiB)\n",
                    normal_sync ? "NORM" : "FULL", n_rounds, round_written[n_rounds - 1],
                    (double)init_sz / 1024.0, (double)sz_end / 1024.0);
            ok = 0;
        }
        /* Steady-state plateau: final size should not explode > 3x round-2 size + 512 KiB */
        if (sz_end > sz_r2 * 3 + 512 * 1024) {
            fprintf(stderr, "  [FAIL] S4-%s DB SIZE UNBOUNDED GROWTH: init=%.1fKiB R2=%.1fKiB R%d=%.1fKiB (wr=%" PRId64 " rec=%" PRId64 ")\n",
                    normal_sync ? "NORM" : "FULL",
                    (double)init_sz / 1024.0, (double)sz_r2 / 1024.0,
                    n_rounds - 1, (double)sz_end / 1024.0,
                    round_written[n_rounds - 1], round_recycled[n_rounds - 1]);
            ok = 0;
        }
    }

    /* Phase B: Pinned cross-process snapshot protects old pages -> release -> recycling resumes */
    int64_t sz_before_pin = get_file_size(path);
    int64_t sz_pinned_peak = 0;
    int64_t rec_before_release = 0, rec_after_release = 0;
    if (ok) {
        int c2p[2] = {-1, -1}, p2c[2] = {-1, -1};
        if (pipe(c2p) != 0 || pipe(p2c) != 0) { ok = 0; }
        else {
            pid_t pin_pid = fork();
            if (pin_pid == 0) {
                close(c2p[0]); close(p2c[1]);
                sqlite3 *pdb = NULL;
                if (sqlite3_open(path, &pdb) != SQLITE_OK) _exit(20);
                if (exec_sql(pdb, "BEGIN READONLY;") != SQLITE_OK) _exit(21);
                int64_t v0 = 0, c0 = 0;
                if (query_2_i64(pdb, "SELECT SUM(ver), SUM(bal) FROM accounts;", &v0, &c0) != SQLITE_OK ||
                    c0 != TOTAL_BAL) _exit(22);
                uint8_t sig = 1;
                (void)pipe_write_all(c2p[1], &sig, 1);
                (void)pipe_read_all(p2c[0], &sig, 1);
                /* Evict page cache so re-read MUST hit disk pages protected from recycling! */
                if (exec_sql(pdb, "PRAGMA shrink_memory;") != SQLITE_OK) _exit(23);
                int64_t v1 = 0, c1 = 0;
                if (query_2_i64(pdb, "SELECT SUM(ver), SUM(bal) FROM accounts;", &v1, &c1) != SQLITE_OK ||
                    v1 != v0 || c1 != TOTAL_BAL) {
                    fprintf(stderr, "  [S4 pinned reader corrupted] v0=%" PRId64 " v1=%" PRId64 " c1=%" PRId64 "\n",
                            v0, v1, c1);
                    _exit(24);
                }
                if (exec_sql(pdb, "COMMIT;") != SQLITE_OK) _exit(25);
                sqlite3_close(pdb);
                close(c2p[1]); close(p2c[0]);
                _exit(0);
            }
            close(c2p[1]); close(p2c[0]);
            uint8_t sig = 0;
            if (pipe_read_all(c2p[0], &sig, 1) != 0) { ok = 0; }
            else {
                /* Write 80 heavy transactions while reader pins old snapshot */
                for (int t = 0; t < 80 && ok; t++) {
                    if (run_random_writer_tx(db, &wrng, 1, 0, &lseq, &ws) != 0) ok = 0;
                }
                sz_pinned_peak = get_file_size(path);
                /* VACUUM MUST return SQLITE_BUSY while remote reader is pinned! */
                int vrc = exec_sql(db, "VACUUM;");
                if (vrc != SQLITE_BUSY) {
                    fprintf(stderr, "  [FAIL] S4-%s VACUUM with active cross-proc reader returned %d (exp SQLITE_BUSY=%d)\n",
                            normal_sync ? "NORM" : "FULL", vrc, SQLITE_BUSY);
                    ok = 0;
                }
                PageCacheStats pcs_b;
                query_page_cache_stats(db, &pcs_b);
                rec_before_release = pcs_b.pages_recycled;

                sig = 2;
                (void)pipe_write_all(p2c[1], &sig, 1);
            }
            close(c2p[0]); close(p2c[1]);
            int st = 0;
            waitpid(pin_pid, &st, 0);
            if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
                fprintf(stderr, "  [FAIL] S4-%s pinned reader child failed (st=%d code=%d)\n",
                        normal_sync ? "NORM" : "FULL", st, WIFEXITED(st) ? WEXITSTATUS(st) : -1);
                ok = 0;
            }
        }
    }

    /* Phase C: Post-release recycling + Phase D: VACUUM shrink + cold integrity verify */
    int64_t sz_after_vac = 0;
    if (ok) {
        if (normal_sync) (void)exec_sql(db, "PRAGMA wal_checkpoint;");
        for (int t = 0; t < 40 && ok; t++) {
            if (run_random_writer_tx(db, &wrng, 1, 0, &lseq, &ws) != 0) ok = 0;
        }
        PageCacheStats pcs_a;
        query_page_cache_stats(db, &pcs_a);
        rec_after_release = pcs_a.pages_recycled;
        if (rec_after_release <= rec_before_release) {
            fprintf(stderr, "  [FAIL] S4-%s pages_recycled did not advance after reader release (%" PRId64 " -> %" PRId64 ")\n",
                    normal_sync ? "NORM" : "FULL", rec_before_release, rec_after_release);
            ok = 0;
        }

        int64_t sz_pre_vac = get_file_size(path);
        int vrc = exec_sql(db, "VACUUM;");
        if (vrc != SQLITE_OK) {
            fprintf(stderr, "  [FAIL] S4-%s idle VACUUM failed rc=%d (%s)\n",
                    normal_sync ? "NORM" : "FULL", vrc, sqlite3_errmsg(db));
            ok = 0;
        }
        sz_after_vac = get_file_size(path);
        if (ok && sz_after_vac >= sz_pre_vac) {
            fprintf(stderr, "  [FAIL] S4-%s VACUUM did not shrink file: pre=%.1fKiB post=%.1fKiB\n",
                    normal_sync ? "NORM" : "FULL",
                    (double)sz_pre_vac / 1024.0, (double)sz_after_vac / 1024.0);
            ok = 0;
        }
    }

    sqlite3_close(db);
    db = NULL;

    /* Cold reopen verify after VACUUM */
    if (ok) {
        sqlite3 *re = NULL;
        char errbuf[512];
        Rng vrng = { g_seed ^ 0x4567 };
        SnapshotSummary ss;
        if (sqlite3_open(path, &re) != SQLITE_OK ||
            check_integrity(re, false, errbuf, sizeof(errbuf)) != 0 ||
            verify_snapshot_invariants(re, &vrng, true, false, false, &ss, errbuf, sizeof(errbuf)) != 0) {
            fprintf(stderr, "  [FAIL] S4-%s post-VACUUM cold verify: %s\n",
                    normal_sync ? "NORM" : "FULL", errbuf);
            ok = 0;
        } else if (ss.txlog_count != (int64_t)ws.committed_transfers ||
                   ss.txlog_sum_ver != ws.committed_ver_inc ||
                   ss.txlog_seq_xor != ws.committed_seq_xor) {
            fprintf(stderr, "  [FAIL] S4-%s post-VACUUM tx_log mismatch!\n",
                    normal_sync ? "NORM" : "FULL");
            ok = 0;
        }
        if (re) sqlite3_close(re);
    }

    if (ok) {
        printf("  [PASS] Scenario 4 (DB Size & Recycling, %s): init=%.1fKiB R2=%.1fKiB R%d=%.1fKiB "
               "pinned=%.1fKiB vacuum=%.1fKiB (recycled=%" PRId64 "->%" PRId64 ")\n",
               normal_sync ? "NORMAL" : "FULL",
               (double)init_sz / 1024.0, (double)round_sizes[2] / 1024.0,
               n_rounds - 1, (double)round_sizes[n_rounds - 1] / 1024.0,
               (double)(sz_pinned_peak > sz_before_pin ? sz_pinned_peak : sz_before_pin) / 1024.0,
               (double)sz_after_vac / 1024.0,
               round_recycled[n_rounds - 1], rec_after_release);
    }

    if (stop_pipe[0] >= 0) close(stop_pipe[0]);
    if (stop_pipe[1] >= 0) close(stop_pipe[1]);
    unlink_db_files(path);
    return ok ? 0 : -1;
}

static int scenario4_db_size_and_recycling(void) {
    if (run_scenario4_mode(0) != 0) return -1;
    return run_scenario4_mode(1);
}

/* =========================================================================
 * Scenario 5: Multi-Process Live Chaos + Random SIGKILL + Concurrent DDL
 * ========================================================================= */

static void s5_victim_child(const char *path, int proc_id, int role, int normal_sync,
                            int stop_fd, uint64_t seed) {
    fcntl(stop_fd, F_SETFL, O_NONBLOCK);
    sqlite3 *db = NULL;
    if (sqlite3_open(path, &db) != SQLITE_OK) _exit(10);
    sqlite3_busy_timeout(db, 100);
    (void)exec_sql(db, normal_sync ? "PRAGMA synchronous=NORMAL;" : "PRAGMA synchronous=FULL;");
    if (role == 1) (void)exec_sql(db, "PRAGMA cache_size = 16;");

    Rng rng = { seed };
    WorkerStats ws;
    memset(&ws, 0, sizeof(ws));
    uint64_t lseq = 0, iter = 0;
    char errbuf[512];

    for (;;) {
        uint8_t b;
        if (read(stop_fd, &b, 1) > 0) break;
        iter++;
        if (role == 0) {
            /* Writer */
            if (run_random_writer_tx(db, &rng, proc_id, 0, &lseq, &ws) != 0) {
                fprintf(stderr, "  [S5 survivor writer p%d err] %s\n", proc_id, ws.first_err);
                sqlite3_close(db);
                _exit(20);
            }
        } else if (role == 1) {
            /* Reader with occasional longer pinned snapshot (prime SIGKILL target!) */
            if (verify_snapshot_invariants(db, &rng, (iter % 3 == 0), (iter % 4 == 0),
                                           (iter % 5 == 0), NULL, errbuf, sizeof(errbuf)) != 0) {
                fprintf(stderr, "  [S5 survivor reader p%d err] %s\n", proc_id, errbuf);
                sqlite3_close(db);
                _exit(21);
            }
        } else {
            /* Concurrent DDL + VACUUM + checkpoint chaos process */
            char dsql[256];
            int tid = (int)(iter % 4);
            if (iter % 3 == 0) {
                snprintf(dsql, sizeof(dsql),
                         "CREATE TABLE IF NOT EXISTS chaos_%d(id INTEGER PRIMARY KEY, val TEXT);"
                         "CREATE INDEX IF NOT EXISTS idx_chaos_%d ON chaos_%d(val);"
                         "INSERT OR REPLACE INTO chaos_%d VALUES (1, 'v%" PRIu64 "');",
                         tid, tid, tid, tid, iter);
                int crc = exec_sql(db, dsql);
                if (crc != SQLITE_OK && !is_retryable_rc(crc) && crc != SQLITE_SCHEMA) {
                    fprintf(stderr, "  [S5 DDL create err] rc=%d (%s)\n", crc, sqlite3_errmsg(db));
                    sqlite3_close(db);
                    _exit(22);
                }
            } else if (iter % 3 == 1) {
                snprintf(dsql, sizeof(dsql), "DROP TABLE IF EXISTS chaos_%d;", tid);
                int crc = exec_sql(db, dsql);
                if (crc != SQLITE_OK && !is_retryable_rc(crc) && crc != SQLITE_SCHEMA) {
                    fprintf(stderr, "  [S5 DDL drop err] rc=%d (%s)\n", crc, sqlite3_errmsg(db));
                    sqlite3_close(db);
                    _exit(23);
                }
            } else {
                int crc = exec_sql(db, (iter & 1) ? "VACUUM;" : "PRAGMA wal_checkpoint;");
                if (crc != SQLITE_OK && !is_retryable_rc(crc)) {
                    fprintf(stderr, "  [S5 maint err] rc=%d (%s)\n", crc, sqlite3_errmsg(db));
                    sqlite3_close(db);
                    _exit(24);
                }
            }
            sleep_us(5000);
        }
    }

    sqlite3_close(db);
    close(stop_fd);
    _exit(0);
}

static int run_scenario5_mode(int normal_sync) {
    char path[256];
    snprintf(path, sizeof(path), "/tmp/fuzz_conc_s5_%s_%ld.db",
             normal_sync ? "norm" : "full", (long)getpid());
    if (init_fuzz_db(path, normal_sync) != 0) return -1;

    int ok = 1;
    const int n_slots = 5; /* 2 writers, 2 readers, 1 DDL/maint */
    int roles[5] = { 0, 0, 1, 1, 2 };
    pid_t pids[5] = { -1, -1, -1, -1, -1 };
    int stop_wfd[5] = { -1, -1, -1, -1, -1 };
    int next_pid_id = 1;
    Rng rng = { g_seed ^ (uint64_t)(normal_sync ? 0x55551 : 0x55550) };

    for (int i = 0; i < n_slots; i++) {
        int pfd[2];
        if (pipe(pfd) != 0) { ok = 0; break; }
        pid_t pid = fork();
        if (pid == 0) {
            close(pfd[1]);
            for (int j = 0; j < i; j++) if (stop_wfd[j] >= 0) close(stop_wfd[j]);
            s5_victim_child(path, next_pid_id, roles[i], normal_sync, pfd[0], rng_next(&rng));
        }
        if (pid < 0) {
            close(pfd[0]); close(pfd[1]);
            fprintf(stderr, "  [FAIL] S5-%s fork() failed: errno=%d\n",
                    normal_sync ? "NORM" : "FULL", errno);
            ok = 0; break;
        }
        close(pfd[0]);
        pids[i] = pid;
        stop_wfd[i] = pfd[1];
        next_pid_id++;
    }

    /* Repeatedly SIGKILL random writers & readers and respawn replacements! */
    int n_kills = g_quick ? 6 : 12;
    int kills_done = 0;
    for (int k = 0; k < n_kills && ok; k++) {
        sleep_us(120000 + rng_range(&rng, 180000));
        int slot = (int)rng_range(&rng, 4); /* kill one of the writers or readers */
        if (pids[slot] > 0) {
            /* Check none of the OTHER processes crashed before we kill `slot` */
            for (int j = 0; j < n_slots; j++) {
                if (j == slot || pids[j] <= 0) continue;
                int st = 0;
                pid_t r = waitpid(pids[j], &st, WNOHANG);
                if (r == pids[j]) {
                    fprintf(stderr, "  [FAIL] S5-%s non-killed child slot %d (role=%d) died prematurely! sig=%d code=%d\n",
                            normal_sync ? "NORM" : "FULL", j, roles[j],
                            WIFSIGNALED(st) ? WTERMSIG(st) : 0,
                            WIFEXITED(st) ? WEXITSTATUS(st) : -1);
                    pids[j] = -1;
                    if (stop_wfd[j] >= 0) { close(stop_wfd[j]); stop_wfd[j] = -1; }
                    ok = 0;
                }
            }
            if (!ok) break;
            (void)kill(pids[slot], SIGKILL);
            int st = 0;
            (void)waitpid(pids[slot], &st, 0);
            if (stop_wfd[slot] >= 0) { close(stop_wfd[slot]); stop_wfd[slot] = -1; }
            pids[slot] = -1;
            kills_done++;

            /* Respawn fresh replacement into `slot` */
            int pfd[2];
            if (pipe(pfd) == 0) {
                pid_t pid = fork();
                if (pid == 0) {
                    close(pfd[1]);
                    for (int j = 0; j < n_slots; j++) if (stop_wfd[j] >= 0) close(stop_wfd[j]);
                    s5_victim_child(path, next_pid_id, roles[slot], normal_sync, pfd[0], rng_next(&rng));
                }
                if (pid < 0) {
                    close(pfd[0]); close(pfd[1]);
                    fprintf(stderr, "  [FAIL] S5-%s respawn fork() failed: errno=%d\n",
                            normal_sync ? "NORM" : "FULL", errno);
                    ok = 0; break;
                }
                close(pfd[0]);
                pids[slot] = pid;
                stop_wfd[slot] = pfd[1];
                next_pid_id++;
            }
        }
    }

    /* Stop all surviving children cleanly with watchdog */
    for (int i = 0; i < n_slots; i++) {
        if (stop_wfd[i] >= 0) {
            uint8_t b = 1;
            (void)write(stop_wfd[i], &b, 1);
            close(stop_wfd[i]);
            stop_wfd[i] = -1;
        }
    }
    uint64_t wt0 = now_ns();
    int rem = 0;
    for (int i = 0; i < n_slots; i++) if (pids[i] > 0) rem++;
    while (rem > 0) {
        if ((now_ns() - wt0) > 20ULL * 1000000000ULL) {
            fprintf(stderr, "  [FAIL] S5-%s surviving child hung after SIGKILL chaos (%d left)\n",
                    normal_sync ? "NORM" : "FULL", rem);
            ok = 0;
            for (int i = 0; i < n_slots; i++) {
                if (pids[i] > 0) { (void)kill(pids[i], SIGKILL); (void)waitpid(pids[i], NULL, 0); pids[i] = -1; }
            }
            break;
        }
        for (int i = 0; i < n_slots; i++) {
            if (pids[i] > 0) {
                int st = 0;
                pid_t r = waitpid(pids[i], &st, WNOHANG);
                if (r == pids[i]) {
                    pids[i] = -1;
                    rem--;
                    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
                        fprintf(stderr, "  [FAIL] S5-%s surviving slot %d (role=%d) failed: sig=%d code=%d\n",
                                normal_sync ? "NORM" : "FULL", i, roles[i],
                                WIFSIGNALED(st) ? WTERMSIG(st) : 0,
                                WIFEXITED(st) ? WEXITSTATUS(st) : -1);
                        ok = 0;
                    }
                }
            }
        }
        if (rem > 0) sleep_us(50000);
    }

    /* Cold reopen verify + dead reader ESRCH reclaim + post-chaos writes & VACUUM! */
    int64_t final_ver = 0;
    if (ok) {
        sqlite3 *re = NULL;
        char errbuf[512];
        SnapshotSummary ss;
        if (sqlite3_open(path, &re) != SQLITE_OK) {
            fprintf(stderr, "  [FAIL] S5-%s cold reopen failed\n", normal_sync ? "NORM" : "FULL");
            ok = 0;
        } else {
            if (check_integrity(re, false, errbuf, sizeof(errbuf)) != 0) {
                fprintf(stderr, "  [FAIL] S5-%s cold integrity_check after SIGKILL: %s\n",
                        normal_sync ? "NORM" : "FULL", errbuf);
                ok = 0;
            }
            if (ok && verify_snapshot_invariants(re, &rng, true, false, false, &ss, errbuf, sizeof(errbuf)) != 0) {
                fprintf(stderr, "  [FAIL] S5-%s cold snapshot verify after SIGKILL: %s\n",
                        normal_sync ? "NORM" : "FULL", errbuf);
                ok = 0;
            }
            final_ver = ss.acct_sum_ver;

            /* Verify dead reader slots are reclaimed so writes recycle pages & VACUUM succeeds! */
            WorkerStats pws;
            memset(&pws, 0, sizeof(pws));
            uint64_t pseq = 1;
            for (int t = 0; t < 20 && ok; t++) {
                if (run_random_writer_tx(re, &rng, 60, 0, &pseq, &pws) != 0) {
                    fprintf(stderr, "  [FAIL] S5-%s post-SIGKILL write failed: %s\n",
                            normal_sync ? "NORM" : "FULL", pws.first_err);
                    ok = 0;
                }
            }
            int vrc = exec_sql(re, "VACUUM;");
            if (ok && vrc != SQLITE_OK) {
                fprintf(stderr, "  [FAIL] S5-%s post-SIGKILL VACUUM failed rc=%d (%s) — leaked dead .shm reader slot?\n",
                        normal_sync ? "NORM" : "FULL", vrc, sqlite3_errmsg(re));
                ok = 0;
            }
            if (ok && check_integrity(re, false, errbuf, sizeof(errbuf)) != 0) {
                fprintf(stderr, "  [FAIL] S5-%s post-VACUUM integrity_check: %s\n",
                        normal_sync ? "NORM" : "FULL", errbuf);
                ok = 0;
            }
            sqlite3_close(re);
        }
    }

    if (ok) {
        printf("  [PASS] Scenario 5 (SIGKILL + DDL Chaos, %s): %d SIGKILLs survived, "
               "accounts.SUM(ver)=%" PRId64 ", dead .shm slots reclaimed, VACUUM+integrity OK\n",
               normal_sync ? "NORMAL" : "FULL", kills_done, final_ver);
    }

    unlink_db_files(path);
    return ok ? 0 : -1;
}

static int scenario5_sigkill_and_ddl_chaos(void) {
    if (run_scenario5_mode(0) != 0) return -1;
    return run_scenario5_mode(1);
}

/* =========================================================================
 * Scenario 6: Repeated Open/Churn/Close RSS & Epoch Reclamation Leak Soak
 * ========================================================================= */

static int scenario6_rss_and_ebr_soak(void) {
    char path[256];
    snprintf(path, sizeof(path), "/tmp/fuzz_conc_s6_%ld.db", (long)getpid());
    if (init_fuzz_db(path, 0) != 0) return -1;

    int ok = 1;
    const int n_cycles = g_quick ? 6 : 12;
    uint64_t cycle_rss[16];
    uint64_t cycle_ebr_pending[16];
    memset(cycle_rss, 0, sizeof(cycle_rss));
    memset(cycle_ebr_pending, 0, sizeof(cycle_ebr_pending));

    for (int cyc = 0; cyc < n_cycles && ok; cyc++) {
        /* Open via db_engine + sqlite3, churn with 4 threads, close cleanly */
        db_engine *eng = NULL;
        if (db_engine_open(path, 0, &eng) != DB_OK) { ok = 0; break; }

        ThreadArg targs[4];
        pthread_t ths[4];
        memset(targs, 0, sizeof(targs));
        _Atomic int stop = 0;
        for (int i = 0; i < 4; i++) {
            targs[i].path = path;
            targs[i].proc_id = 10 + (cyc % 40);
            targs[i].tid = i;
            targs[i].role = (i < 2) ? 0 : 1;
            targs[i].normal_sync = (cyc & 1);
            targs[i].open_flags = 0;
            targs[i].stop = &stop;
            targs[i].seed = g_seed ^ ((uint64_t)(cyc * 17 + i) * 0x9E3779B97F4A7C15ULL);
            pthread_create(&ths[i], NULL, s1_thread_fn, &targs[i]);
        }
        sleep_us(g_quick ? 180000 : 300000);
        atomic_store(&stop, 1);
        for (int i = 0; i < 4; i++) pthread_join(ths[i], NULL);

        for (int i = 0; i < 4; i++) {
            if (targs[i].stats.errors > 0) {
                fprintf(stderr, "  [FAIL] S6 cycle %d thread %d err: %s\n",
                        cyc, i, targs[i].stats.first_err);
                ok = 0;
            }
        }

        db_engine_evict_cache(eng);
        for (int k = 0; k < 4; k++) db_engine_reclaim_epoch();

        db_stats st;
        if (db_engine_stats(eng, &st) != DB_OK) { ok = 0; break; }
        if (st.active_snapshots != 0) {
            fprintf(stderr, "  [FAIL] S6 cycle %d active_snapshots=%" PRIu64 " != 0\n",
                    cyc, st.active_snapshots);
            ok = 0;
        }
        if (st.epoch_reclaimed > st.epoch_retired) {
            fprintf(stderr, "  [FAIL] S6 cycle %d epoch_reclaimed > epoch_retired\n", cyc);
            ok = 0;
        }
        cycle_ebr_pending[cyc] = st.epoch_retired - st.epoch_reclaimed;
        db_engine_close(eng);
        for (int k = 0; k < 4; k++) db_engine_reclaim_epoch();
        cycle_rss[cyc] = get_current_rss_bytes();
        uint64_t heap_use = get_heap_in_use_bytes();

        if (g_verbose) {
            printf("    [S6 cyc %2d] rss=%.2fMiB heap_in_use=%.2fMiB ebr_pending=%" PRIu64 " (ret=%" PRIu64 " rec=%" PRIu64 ")\n",
                   cyc, (double)cycle_rss[cyc] / (1024.0 * 1024.0),
                   (double)heap_use / (1024.0 * 1024.0),
                   cycle_ebr_pending[cyc], st.epoch_retired, st.epoch_reclaimed);
        }
    }

    if (ok) {
        /* Compare steady-state RSS after warmup (cycle 2) vs final cycle */
        uint64_t base_rss = cycle_rss[2];
        uint64_t end_rss = cycle_rss[n_cycles - 1];
#if !FUZZ_UNDER_SANITIZER
        uint64_t delta_mb = (end_rss > base_rss) ? ((end_rss - base_rss) / (1024ULL * 1024ULL)) : 0;
        if (delta_mb > 32) {
            fprintf(stderr, "  [FAIL] S6 RSS LEAK SUSPECTED: cyc2=%.2fMiB -> cyc%d=%.2fMiB (+%" PRIu64 "MiB)\n",
                    (double)base_rss / (1024.0 * 1024.0), n_cycles - 1,
                    (double)end_rss / (1024.0 * 1024.0), delta_mb);
            ok = 0;
        }
#endif
        /* Check EBR pending backlog didn't grow monotonically without bound */
        if (cycle_ebr_pending[n_cycles - 1] > cycle_ebr_pending[2] + 50000ULL) {
            fprintf(stderr, "  [FAIL] S6 EBR PENDING BACKLOG GREW: cyc2=%" PRIu64 " -> cyc%d=%" PRIu64 "\n",
                    cycle_ebr_pending[2], n_cycles - 1, cycle_ebr_pending[n_cycles - 1]);
            ok = 0;
        }

        /* Cold integrity check after soak */
        sqlite3 *re = NULL;
        char errbuf[512];
        Rng vrng = { g_seed ^ 0x6666 };
        if (sqlite3_open(path, &re) != SQLITE_OK ||
            check_integrity(re, false, errbuf, sizeof(errbuf)) != 0 ||
            verify_snapshot_invariants(re, &vrng, true, false, false, NULL, errbuf, sizeof(errbuf)) != 0) {
            fprintf(stderr, "  [FAIL] S6 final cold verify: %s\n", errbuf);
            ok = 0;
        }
        if (re) sqlite3_close(re);

        if (ok) {
            printf("  [PASS] Scenario 6 (RSS & EBR Leak Soak, %d cycles): "
                   "rss cyc0=%.2fMiB cyc2=%.2fMiB cyc%d=%.2fMiB (peak %.2fMiB), ebr_pending=%" PRIu64 "\n",
                   n_cycles,
                   (double)cycle_rss[0] / (1024.0 * 1024.0),
                   (double)base_rss / (1024.0 * 1024.0),
                   n_cycles - 1, (double)end_rss / (1024.0 * 1024.0),
                   (double)get_peak_rss_bytes() / (1024.0 * 1024.0),
                   cycle_ebr_pending[n_cycles - 1]);
        }
    }

    unlink_db_files(path);
    return ok ? 0 : -1;
}

/* =========================================================================
 * Scenario 7: Mixed Sync-Mode Matrix (NORMAL + FULL + EXTRA + OFF + RO)
 *             + Online Backup + sqlite3_interrupt + WITHOUT ROWID / UPSERT / Index DDL
 * ========================================================================= */

static int64_t compute_wr_chk(const char *k, int64_t v) {
    uint64_t h = 14695981039346656037ULL;
    h ^= (uint64_t)v; h *= 1099511628211ULL;
    for (const unsigned char *p = (const unsigned char *)k; *p; p++) {
        h ^= (uint64_t)(*p);
        h *= 1099511628211ULL;
    }
    return (int64_t)(h & 0x7FFFFFFFFFFFFFFFULL);
}

static int verify_kv_wr_table(sqlite3 *db, int *out_rows, char *errbuf, size_t errcap) {
    sqlite3_stmt *st = NULL;
    int rc = sqlite3_prepare_v2(db, "SELECT k, v, chk FROM kv_wr ORDER BY k;", -1, &st, NULL);
    if (rc != SQLITE_OK) {
        snprintf(errbuf, errcap, "kv_wr prepare rc=%d (%s)", rc, sqlite3_errmsg(db));
        return -1;
    }
    int rows = 0;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        const char *k = (const char *)sqlite3_column_text(st, 0);
        int64_t v   = sqlite3_column_int64(st, 1);
        int64_t chk = sqlite3_column_int64(st, 2);
        if (!k || compute_wr_chk(k, v) != chk) {
            snprintf(errbuf, errcap, "kv_wr CORRUPT k=%s v=%" PRId64 " chk=%" PRId64,
                     k ? k : "(null)", v, chk);
            sqlite3_finalize(st);
            return -1;
        }
        rows++;
    }
    sqlite3_finalize(st);
    if (rc != SQLITE_DONE) {
        snprintf(errbuf, errcap, "kv_wr scan rc=%d (%s)", rc, sqlite3_errmsg(db));
        return -1;
    }
    if (rows < 20) {
        snprintf(errbuf, errcap, "kv_wr unexpected row count=%d", rows);
        return -1;
    }
    if (out_rows) *out_rows = rows;
    return 0;
}

typedef struct {
    const char *path;
    int proc_id;
    int tid;
    _Atomic int *stop;
    uint64_t seed;
    WorkerStats ws;
} S7ThreadArg;

static void *s7_mt_normal_thread(void *argp) {
    S7ThreadArg *a = (S7ThreadArg *)argp;
    Rng rng = { a->seed };
    sqlite3 *db = NULL;
    if (sqlite3_open(a->path, &db) != SQLITE_OK) {
        record_err(&a->ws, "s7 mt open failed");
        atomic_store(a->stop, 1);
        return NULL;
    }
    sqlite3_busy_timeout(db, 100);
    /* Verify default synchronous mode is NORMAL (1)! */
    int64_t sm = -1;
    if (query_i64(db, "PRAGMA synchronous;", &sm) != SQLITE_OK || sm != 1) {
        record_err(&a->ws, "expected default PRAGMA synchronous==1 (NORMAL), got %" PRId64, sm);
        sqlite3_close(db);
        atomic_store(a->stop, 1);
        return NULL;
    }

    uint64_t lseq = 0, iter = 0;
    while (!atomic_load_explicit(a->stop, memory_order_acquire)) {
        iter++;
        if (a->tid < 2) {
            if ((iter % 3) == 0) {
                /* UPSERT ... ON CONFLICT DO UPDATE RETURNING on WITHOUT ROWID table */
                int idx = (int)rng_range(&rng, 40);
                char k[32];
                snprintf(k, sizeof(k), "wr_%02d", idx);
                int64_t nv = (int64_t)(100 + rng_range(&rng, 100000));
                int64_t nchk = compute_wr_chk(k, nv);
                char sql[256];
                snprintf(sql, sizeof(sql),
                         "INSERT INTO kv_wr(k, v, chk) VALUES ('%s', %" PRId64 ", %" PRId64 ") "
                         "ON CONFLICT(k) DO UPDATE SET v = excluded.v, chk = excluded.chk RETURNING v;",
                         k, nv, nchk);
                sqlite3_stmt *st = NULL;
                int rc = sqlite3_prepare_v2(db, sql, -1, &st, NULL);
                if (rc == SQLITE_OK) {
                    int s = sqlite3_step(st);
                    if (s == SQLITE_ROW) {
                        int64_t rv = sqlite3_column_int64(st, 0);
                        int s2 = sqlite3_step(st);
                        sqlite3_finalize(st);
                        if (s2 == SQLITE_DONE && rv == nv) {
                            a->ws.committed_tx++;
                        } else if (is_retryable_rc(s2)) {
                            a->ws.conflicts++;
                        } else {
                            record_err(&a->ws, "UPSERT RETURNING mismatch rv=%" PRId64 "/%" PRId64 " s2=%d",
                                       rv, nv, s2);
                            atomic_store(a->stop, 1);
                            break;
                        }
                    } else {
                        sqlite3_finalize(st);
                        if (is_retryable_rc(s)) {
                            a->ws.conflicts++;
                        } else {
                            record_err(&a->ws, "UPSERT step rc=%d (%s)", s, sqlite3_errmsg(db));
                            atomic_store(a->stop, 1);
                            break;
                        }
                    }
                } else if (!is_retryable_rc(rc) && rc != SQLITE_SCHEMA) {
                    record_err(&a->ws, "UPSERT prepare rc=%d (%s)", rc, sqlite3_errmsg(db));
                    atomic_store(a->stop, 1);
                    break;
                }
            } else {
                if (run_random_writer_tx(db, &rng, a->proc_id, a->tid, &lseq, &a->ws) != 0) {
                    atomic_store(a->stop, 1);
                    break;
                }
            }
        } else {
            char errbuf[512];
            if (verify_kv_wr_table(db, NULL, errbuf, sizeof(errbuf)) != 0) {
                record_err(&a->ws, "s7 mt wr verify: %s", errbuf);
                atomic_store(a->stop, 1);
                break;
            }
            if (verify_snapshot_invariants(db, &rng, (iter % 4 == 0), false, false,
                                           NULL, errbuf, sizeof(errbuf)) != 0) {
                record_err(&a->ws, "s7 mt snap verify: %s", errbuf);
                atomic_store(a->stop, 1);
                break;
            }
            a->ws.reads_ok++;
        }
    }
    sqlite3_close(db);
    return NULL;
}

typedef struct {
    const char *path;
    _Atomic int *stop;
    _Atomic uint64_t interrupts_fired;
    _Atomic uint64_t interrupts_caught;
    sqlite3 *_Atomic target_db;
    WorkerStats ws;
} S7InterruptArg;

static void *s7_interrupter_thread(void *argp) {
    S7InterruptArg *ia = (S7InterruptArg *)argp;
    Rng rng = { g_seed ^ 0x77771111ULL };
    while (!atomic_load_explicit(ia->stop, memory_order_acquire)) {
        sleep_us(1500 + rng_range(&rng, 3500));
        sqlite3 *tdb = atomic_load_explicit(&ia->target_db, memory_order_acquire);
        if (tdb) {
            sqlite3_interrupt(tdb);
            atomic_fetch_add(&ia->interrupts_fired, 1);
        }
    }
    return NULL;
}

static void *s7_interrupt_victim_thread(void *argp) {
    S7InterruptArg *ia = (S7InterruptArg *)argp;
    sqlite3 *db = NULL;
    if (sqlite3_open(ia->path, &db) != SQLITE_OK) {
        record_err(&ia->ws, "s7 interrupt victim open failed");
        atomic_store(ia->stop, 1);
        return NULL;
    }
    sqlite3_busy_timeout(db, 50);
    atomic_store_explicit(&ia->target_db, db, memory_order_release);

    uint64_t iter = 0;
    while (!atomic_load_explicit(ia->stop, memory_order_acquire)) {
        iter++;
        sqlite3_stmt *st = NULL;
        const char *sql = (iter & 1)
            ? "SELECT a.id, b.id, a.bal + b.bal FROM accounts a, accounts b ORDER BY a.id, b.id;"
            : "SELECT a.id, k.v FROM accounts a LEFT JOIN kv_churn k ON k.id = a.id ORDER BY a.id DESC;";
        int rc = sqlite3_prepare_v2(db, sql, -1, &st, NULL);
        if (rc == SQLITE_OK) {
            while ((rc = sqlite3_step(st)) == SQLITE_ROW) { /* stream until DONE or INTERRUPT */ }
            sqlite3_finalize(st);
            if (rc == SQLITE_INTERRUPT) {
                atomic_fetch_add(&ia->interrupts_caught, 1);
            } else if (rc == SQLITE_DONE) {
                ia->ws.reads_ok++;
            } else if (is_retryable_rc(rc) || rc == SQLITE_SCHEMA) {
                ia->ws.conflicts++;
            } else {
                record_err(&ia->ws, "s7 interrupt scan rc=%d (%s)", rc, sqlite3_errmsg(db));
                atomic_store(ia->stop, 1);
                break;
            }
        } else if (rc == SQLITE_INTERRUPT) {
            atomic_fetch_add(&ia->interrupts_caught, 1);
        } else if (!is_retryable_rc(rc) && rc != SQLITE_SCHEMA) {
            record_err(&ia->ws, "s7 interrupt prepare rc=%d (%s)", rc, sqlite3_errmsg(db));
            atomic_store(ia->stop, 1);
            break;
        }
    }

    atomic_store_explicit(&ia->target_db, NULL, memory_order_release);
    sleep_us(10000);
    sqlite3_close(db);
    return NULL;
}

static void s7_child_main(const char *path, int proc_id, int role, int dur_sec, int report_fd, uint64_t seed) {
    ChildReport rep;
    memset(&rep, 0, sizeof(rep));
    rep.proc_id = proc_id;
    rep.kind = role;
    rep.rss_start = get_current_rss_bytes();
    uint64_t t0 = now_ns();
    uint64_t dur_ns = (uint64_t)dur_sec * 1000000000ULL;
    Rng rng = { seed };

    if (role == 0) {
        /* Default NORMAL (verified == 1), 2W + 1R threads + UPSERT/WITHOUT ROWID */
        _Atomic int stop = 0;
        S7ThreadArg ta[3];
        pthread_t th[3];
        memset(ta, 0, sizeof(ta));
        for (int i = 0; i < 3; i++) {
            ta[i].path = path;
            ta[i].proc_id = proc_id;
            ta[i].tid = i;
            ta[i].stop = &stop;
            ta[i].seed = seed ^ ((uint64_t)(i + 1) * 0x9E3779B97F4A7C15ULL);
            pthread_create(&th[i], NULL, s7_mt_normal_thread, &ta[i]);
        }
        while (!atomic_load(&stop) && (now_ns() - t0) < dur_ns) sleep_us(50000);
        atomic_store(&stop, 1);
        for (int i = 0; i < 3; i++) {
            pthread_join(th[i], NULL);
            rep.ws.committed_tx        += ta[i].ws.committed_tx;
            rep.ws.committed_transfers += ta[i].ws.committed_transfers;
            rep.ws.committed_ver_inc   += ta[i].ws.committed_ver_inc;
            rep.ws.committed_seq_xor   ^= ta[i].ws.committed_seq_xor;
            rep.ws.committed_seq_sum   += ta[i].ws.committed_seq_sum;
            rep.ws.conflicts           += ta[i].ws.conflicts;
            rep.ws.reads_ok            += ta[i].ws.reads_ok;
            if (ta[i].ws.errors > 0) record_err(&rep.ws, "mt[%d]: %s", i, ta[i].ws.first_err);
        }
    } else if (role == 1 || role == 2 || role == 3) {
        /* role 1=FULL+ckpt, role 2=EXTRA+IndexDDL+VACUUM, role 3=OFF */
        sqlite3 *db = NULL;
        if (sqlite3_open(path, &db) != SQLITE_OK) {
            record_err(&rep.ws, "role %d open failed", role);
            (void)pipe_write_all(report_fd, &rep, sizeof(rep));
            _exit(2);
        }
        sqlite3_busy_timeout(db, 100);
        const char *sync_sql = (role == 1) ? "PRAGMA synchronous=FULL;"
                             : (role == 2) ? "PRAGMA synchronous=EXTRA;"
                                           : "PRAGMA synchronous=OFF;";
        if (exec_sql(db, sync_sql) != SQLITE_OK) {
            record_err(&rep.ws, "role %d set sync failed", role);
        }
        uint64_t lseq = 0, iter = 0;
        while (rep.ws.errors == 0 && (now_ns() - t0) < dur_ns) {
            iter++;
            if (role == 1 && (iter % 25) == 0) {
                int rc = exec_sql(db, "PRAGMA wal_checkpoint;");
                if (rc != SQLITE_OK && !is_retryable_rc(rc)) {
                    record_err(&rep.ws, "FULL checkpoint rc=%d (%s)", rc, sqlite3_errmsg(db));
                    break;
                }
            } else if (role == 2 && (iter % 15) == 0) {
                const char *ddl = ((iter / 15) % 3 == 0)
                    ? "CREATE INDEX IF NOT EXISTS idx_acct_bal_dyn ON accounts(bal);"
                    : ((iter / 15) % 3 == 1)
                    ? "DROP INDEX IF EXISTS idx_acct_bal_dyn;"
                    : "VACUUM;";
                int rc = exec_sql(db, ddl);
                if (rc != SQLITE_OK && !is_retryable_rc(rc) && rc != SQLITE_SCHEMA) {
                    record_err(&rep.ws, "EXTRA ddl/vac rc=%d (%s)", rc, sqlite3_errmsg(db));
                    break;
                }
            }
            if (run_random_writer_tx(db, &rng, proc_id, 0, &lseq, &rep.ws) != 0) break;
        }
        sqlite3_close(db);
    } else if (role == 4) {
        /* READONLY complex SQL oracle: autocommit multi-table CTE/JOIN/subquery + WITHOUT ROWID + snapshot */
        sqlite3 *db = NULL;
        if (sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL) != SQLITE_OK) {
            record_err(&rep.ws, "role 4 RO open failed");
            (void)pipe_write_all(report_fd, &rep, sizeof(rep));
            _exit(2);
        }
        sqlite3_busy_timeout(db, 100);
        uint64_t iter = 0;
        while (rep.ws.errors == 0 && (now_ns() - t0) < dur_ns) {
            iter++;
            char errbuf[512];
            /* Autocommit multi-table CTE + cross-join + scalar subquery atomic check */
            sqlite3_stmt *st = NULL;
            const char *cte_sql =
                "WITH tot AS (SELECT SUM(bal) AS sb, SUM(ver) AS sv FROM accounts), "
                "     lg  AS (SELECT COALESCE(SUM(ver_inc), 0) AS lv FROM tx_log) "
                "SELECT tot.sb, tot.sv, lg.lv, (SELECT COUNT(*) FROM accounts WHERE bal > 0) "
                "FROM tot, lg;";
            int rc = sqlite3_prepare_v2(db, cte_sql, -1, &st, NULL);
            if (rc == SQLITE_OK) {
                int s = sqlite3_step(st);
                if (s == SQLITE_ROW) {
                    int64_t sb = sqlite3_column_int64(st, 0);
                    int64_t sv = sqlite3_column_int64(st, 1);
                    int64_t lv = sqlite3_column_int64(st, 2);
                    int64_t pos = sqlite3_column_int64(st, 3);
                    sqlite3_finalize(st);
                    if (sb != TOTAL_BAL || sv != lv || pos <= 0) {
                        record_err(&rep.ws,
                                   "RO AUTOCOMMIT CTE TORN READ: sb=%" PRId64 " sv=%" PRId64 " lv=%" PRId64 " pos=%" PRId64,
                                   sb, sv, lv, pos);
                        break;
                    }
                    rep.ws.reads_ok++;
                } else {
                    sqlite3_finalize(st);
                    if (!is_retryable_rc(s) && s != SQLITE_SCHEMA) {
                        record_err(&rep.ws, "RO CTE step rc=%d (%s)", s, sqlite3_errmsg(db));
                        break;
                    }
                }
            } else if (!is_retryable_rc(rc) && rc != SQLITE_SCHEMA) {
                record_err(&rep.ws, "RO CTE prepare rc=%d (%s)", rc, sqlite3_errmsg(db));
                break;
            }
            if ((iter % 3) == 0) {
                if (verify_kv_wr_table(db, NULL, errbuf, sizeof(errbuf)) != 0) {
                    record_err(&rep.ws, "RO kv_wr: %s", errbuf);
                    break;
                }
            }
            if ((iter % 5) == 0) {
                if (verify_snapshot_invariants(db, &rng, false, false, false, NULL, errbuf, sizeof(errbuf)) != 0) {
                    record_err(&rep.ws, "RO snap: %s", errbuf);
                    break;
                }
                sqlite3_stmt *jst = NULL;
                int jrc = sqlite3_prepare_v2(db,
                    "SELECT a.id, a.bal FROM accounts a ORDER BY a.bal DESC, a.id ASC LIMIT 10 OFFSET 5;",
                    -1, &jst, NULL);
                if (jrc == SQLITE_OK) {
                    int cnt = 0;
                    int64_t prev_bal = INT64_MAX;
                    while ((jrc = sqlite3_step(jst)) == SQLITE_ROW) {
                        int64_t b = sqlite3_column_int64(jst, 1);
                        if (b > prev_bal) {
                            record_err(&rep.ws, "ORDER BY bal DESC unsorted: %" PRId64 " > %" PRId64, b, prev_bal);
                            break;
                        }
                        prev_bal = b;
                        cnt++;
                    }
                    sqlite3_finalize(jst);
                    if (rep.ws.errors == 0 && jrc != SQLITE_DONE && !is_retryable_rc(jrc) && jrc != SQLITE_SCHEMA) {
                        record_err(&rep.ws, "ORDER BY bal DESC rc=%d (%s)", jrc, sqlite3_errmsg(db));
                        break;
                    }
                    if (rep.ws.errors == 0 && jrc == SQLITE_DONE && cnt != 10) {
                        record_err(&rep.ws, "ORDER BY bal DESC cnt=%d != 10", cnt);
                        break;
                    }
                } else if (!is_retryable_rc(jrc) && jrc != SQLITE_SCHEMA) {
                    record_err(&rep.ws, "ORDER BY bal DESC prepare rc=%d", jrc);
                    break;
                }
            }
        }
        sqlite3_close(db);
    } else {
        /* role 5: Incremental Online MVCC Backups + concurrent sqlite3_interrupt chaos */
        _Atomic int istop = 0;
        S7InterruptArg ia;
        memset(&ia, 0, sizeof(ia));
        ia.path = path;
        ia.stop = &istop;
        pthread_t th_vic, th_int;
        pthread_create(&th_vic, NULL, s7_interrupt_victim_thread, &ia);
        pthread_create(&th_int, NULL, s7_interrupter_thread, &ia);

        sqlite3 *src = NULL;
        if (sqlite3_open_v2(path, &src, SQLITE_OPEN_READONLY, NULL) != SQLITE_OK) {
            record_err(&rep.ws, "backup src open failed");
        } else {
            sqlite3_busy_timeout(src, 100);
            char bak_path[256];
            snprintf(bak_path, sizeof(bak_path), "/tmp/fuzz_conc_s7_bak_%ld.db", (long)getpid());
            int backups_ok = 0;
            while (rep.ws.errors == 0 && (now_ns() - t0) < dur_ns) {
                unlink_db_files(bak_path);
                sqlite3 *dst = NULL;
                if (sqlite3_open(bak_path, &dst) != SQLITE_OK) {
                    record_err(&rep.ws, "backup dst open failed");
                    break;
                }
                sqlite3_backup *bak = sqlite3_backup_init(dst, "main", src, "main");
                if (!bak) {
                    sqlite3_close(dst);
                    sleep_us(2000);
                    continue;
                }
                int brc;
                int steps = 0;
                do {
                    brc = sqlite3_backup_step(bak, 4);
                    steps++;
                    if (brc == SQLITE_BUSY || brc == SQLITE_LOCKED) sleep_us(500);
                } while ((brc == SQLITE_OK || brc == SQLITE_BUSY || brc == SQLITE_LOCKED) &&
                         steps < 20000);
                int frc = sqlite3_backup_finish(bak);
                sqlite3_close(dst);
                if (brc != SQLITE_DONE || frc != SQLITE_OK) {
                    if (is_retryable_rc(brc) || is_retryable_rc(frc)) {
                        unlink_db_files(bak_path);
                        continue;
                    }
                    record_err(&rep.ws, "online backup failed brc=%d frc=%d", brc, frc);
                    unlink_db_files(bak_path);
                    break;
                }
                /* Cold-verify EVERY completed online backup as an atomic point-in-time snapshot! */
                sqlite3 *chkdb = NULL;
                char errbuf[512];
                if (sqlite3_open(bak_path, &chkdb) != SQLITE_OK) {
                    record_err(&rep.ws, "backup cold reopen failed");
                } else {
                    if (check_integrity(chkdb, false, errbuf, sizeof(errbuf)) != 0) {
                        record_err(&rep.ws, "backup integrity_check failed: %s", errbuf);
                    } else if (verify_snapshot_invariants(chkdb, &rng, false, false, false,
                                                          NULL, errbuf, sizeof(errbuf)) != 0) {
                        record_err(&rep.ws, "backup snapshot verify failed: %s", errbuf);
                    } else if (verify_kv_wr_table(chkdb, NULL, errbuf, sizeof(errbuf)) != 0) {
                        record_err(&rep.ws, "backup kv_wr verify failed: %s", errbuf);
                    } else {
                        backups_ok++;
                        rep.ws.reads_ok++;
                    }
                    sqlite3_close(chkdb);
                }
                unlink_db_files(bak_path);
            }
            sqlite3_close(src);
            if (rep.ws.errors == 0 && backups_ok == 0) {
                record_err(&rep.ws, "0 online backups completed");
            }
        }

        atomic_store(&istop, 1);
        pthread_join(th_int, NULL);
        pthread_join(th_vic, NULL);
        if (ia.ws.errors > 0) record_err(&rep.ws, "interrupt victim: %s", ia.ws.first_err);
        rep.ws.reads_ok += ia.ws.reads_ok;
        rep.ws.conflicts += atomic_load(&ia.interrupts_caught);
    }

    rep.rss_end = get_current_rss_bytes();
    rep.rss_peak = get_peak_rss_bytes();
    (void)pipe_write_all(report_fd, &rep, sizeof(rep));
    close(report_fd);
    _exit(rep.ws.errors == 0 ? 0 : 1);
}

static int scenario7_mixed_sync_backup_interrupt_ddl(void) {
    char path[256];
    snprintf(path, sizeof(path), "/tmp/fuzz_conc_s7_%ld.db", (long)getpid());
    if (init_fuzz_db(path, 1) != 0) return -1;

    /* Add WITHOUT ROWID table `kv_wr` */
    {
        sqlite3 *db = NULL;
        if (sqlite3_open(path, &db) != SQLITE_OK) { unlink_db_files(path); return -1; }
        int64_t def_sm = -1;
        if (query_i64(db, "PRAGMA synchronous;", &def_sm) != SQLITE_OK || def_sm != 1) {
            fprintf(stderr, "  [FAIL] S7 default PRAGMA synchronous=%" PRId64 " (exp 1=NORMAL)\n", def_sm);
            sqlite3_close(db); unlink_db_files(path); return -1;
        }
        if (exec_sql(db,
            "CREATE TABLE kv_wr(k TEXT PRIMARY KEY, v INTEGER NOT NULL, chk INTEGER NOT NULL) WITHOUT ROWID;"
            "BEGIN;") != SQLITE_OK) {
            fprintf(stderr, "  [FAIL] S7 create kv_wr failed: %s\n", sqlite3_errmsg(db));
            sqlite3_close(db); unlink_db_files(path); return -1;
        }
        for (int i = 0; i < 40; i++) {
            char k[32], sql[160];
            snprintf(k, sizeof(k), "wr_%02d", i);
            int64_t v = (int64_t)(i * 10);
            snprintf(sql, sizeof(sql), "INSERT INTO kv_wr VALUES ('%s', %" PRId64 ", %" PRId64 ");",
                     k, v, compute_wr_chk(k, v));
            if (exec_sql(db, sql) != SQLITE_OK) {
                sqlite3_close(db); unlink_db_files(path); return -1;
            }
        }
        if (exec_sql(db, "COMMIT;") != SQLITE_OK) {
            sqlite3_close(db); unlink_db_files(path); return -1;
        }
        sqlite3_close(db);
    }

    const int n_procs = 6;
    pid_t pids[6] = { -1, -1, -1, -1, -1, -1 };
    int pfds[6] = { -1, -1, -1, -1, -1, -1 };
    int reaped[6] = { 0 };
    int st_arr[6] = { 0 };
    int ok = 1;

    for (int i = 0; i < n_procs; i++) {
        int pfd[2];
        if (pipe(pfd) != 0) { ok = 0; break; }
        pid_t pid = fork();
        if (pid < 0) { close(pfd[0]); close(pfd[1]); ok = 0; break; }
        if (pid == 0) {
            close(pfd[0]);
            for (int j = 0; j < i; j++) if (pfds[j] >= 0) close(pfds[j]);
            s7_child_main(path, 20 + i, i, g_duration_sec, pfd[1],
                          g_seed ^ ((uint64_t)(i + 71) * 0x517cc1b727220a95ULL));
        }
        close(pfd[1]);
        pids[i] = pid;
        pfds[i] = pfd[0];
    }

    uint64_t t0 = now_ns();
    uint64_t deadline = ((uint64_t)g_duration_sec + 25ULL) * 1000000000ULL;
    int alive = n_procs;
    while (alive > 0) {
        if ((now_ns() - t0) > deadline) {
            fprintf(stderr, "  [FAIL] S7 watchdog expired (%d procs hung)!\n", alive);
            ok = 0;
            for (int i = 0; i < n_procs; i++) if (!reaped[i] && pids[i] > 0) kill(pids[i], SIGKILL);
            break;
        }
        for (int i = 0; i < n_procs; i++) {
            if (!reaped[i] && pids[i] > 0) {
                int st = 0;
                if (waitpid(pids[i], &st, WNOHANG) == pids[i]) {
                    reaped[i] = 1; st_arr[i] = st; alive--;
                }
            }
        }
        if (alive > 0) sleep_us(50000);
    }

    uint64_t tot_tx = 0, tot_xfers = 0, tot_reads = 0, tot_cf = 0;
    int64_t tot_ver = 0;
    uint64_t tot_xor = 0, tot_sum = 0;
    uint64_t max_rss = 0;
    for (int i = 0; i < n_procs; i++) {
        if (!reaped[i] && pids[i] > 0) (void)waitpid(pids[i], &st_arr[i], 0);
        if (!WIFEXITED(st_arr[i]) || WEXITSTATUS(st_arr[i]) != 0) {
            fprintf(stderr, "  [FAIL] S7 child %d abnormal exit sig=%d code=%d\n",
                    i, WIFSIGNALED(st_arr[i]) ? WTERMSIG(st_arr[i]) : 0,
                    WIFEXITED(st_arr[i]) ? WEXITSTATUS(st_arr[i]) : -1);
            ok = 0;
        }
        ChildReport rep;
        memset(&rep, 0, sizeof(rep));
        if (pfds[i] >= 0) {
            if (pipe_read_all(pfds[i], &rep, sizeof(rep)) == 0) {
                tot_tx    += rep.ws.committed_tx;
                tot_xfers += rep.ws.committed_transfers;
                tot_ver   += rep.ws.committed_ver_inc;
                tot_xor   ^= rep.ws.committed_seq_xor;
                tot_sum   += rep.ws.committed_seq_sum;
                tot_cf    += rep.ws.conflicts;
                tot_reads += rep.ws.reads_ok;
                if (rep.rss_peak > max_rss) max_rss = rep.rss_peak;
                if (rep.ws.errors > 0) {
                    fprintf(stderr, "  [FAIL] S7 child %d err: %s\n", i, rep.ws.first_err);
                    ok = 0;
                }
                if (g_verbose) {
                    printf("    [S7 child %d] tx=%" PRIu64 " cf=%" PRIu64 " rd=%" PRIu64 " rss_peak=%.1fMiB\n",
                           i, rep.ws.committed_tx, rep.ws.conflicts, rep.ws.reads_ok,
                           (double)rep.rss_peak / (1024.0 * 1024.0));
                }
            } else {
                fprintf(stderr, "  [FAIL] S7 child %d no report\n", i);
                ok = 0;
            }
            close(pfds[i]);
        }
    }

    if (ok) {
        sqlite3 *re = NULL;
        char errbuf[512];
        Rng vrng = { g_seed ^ 0x7777 };
        SnapshotSummary ss;
        int wr_rows = 0;
        if (sqlite3_open(path, &re) != SQLITE_OK ||
            check_integrity(re, false, errbuf, sizeof(errbuf)) != 0 ||
            verify_snapshot_invariants(re, &vrng, true, false, false, &ss, errbuf, sizeof(errbuf)) != 0 ||
            verify_kv_wr_table(re, &wr_rows, errbuf, sizeof(errbuf)) != 0) {
            fprintf(stderr, "  [FAIL] S7 cold verify: %s\n", errbuf);
            ok = 0;
        } else if (ss.txlog_count != (int64_t)tot_xfers ||
                   ss.txlog_sum_ver != tot_ver ||
                   ss.txlog_seq_xor != tot_xor ||
                   ss.txlog_seq_sum != tot_sum) {
            fprintf(stderr, "  [FAIL] S7 DURABILITY MISMATCH: cnt=%" PRId64 "/%" PRIu64 " ver=%" PRId64 "/%" PRId64 "\n",
                    ss.txlog_count, tot_xfers, ss.txlog_sum_ver, tot_ver);
            ok = 0;
        }
        if (re) sqlite3_close(re);
    }

    int64_t fsz = get_file_size(path);
    if (ok) {
        printf("  [PASS] Scenario 7 (Mixed NORMAL+FULL+EXTRA+OFF+RO + Backup + Interrupt + DDL/UPSERT/WR): "
               "tx=%" PRIu64 " (xfers=%" PRIu64 ") rd/bak=%" PRIu64 " cf/int=%" PRIu64
               " db=%.1fKiB max_rss=%.1fMiB\n",
               tot_tx, tot_xfers, tot_reads, tot_cf,
               (double)fsz / 1024.0, (double)max_rss / (1024.0 * 1024.0));
    }
    unlink_db_files(path);
    return ok ? 0 : -1;
}

/* =========================================================================
 * Scenario 8: Bigger-Than-RAM Multi-Process Overflow BLOB Churn (`cache_size=16`)
 *             + SHM 254-Slot Exhaustion Under Live `SIGKILL`
 * ========================================================================= */

static void fill_pattern_blob(uint8_t *buf, int len, int64_t id, int64_t ver) {
    uint64_t s = ((uint64_t)id * 0x9E3779B97F4A7C15ULL) ^ ((uint64_t)ver * 0xBF58476D1CE4E5B9ULL);
    for (int i = 0; i < len; i++) {
        s = s * 6364136223846793005ULL + 1442695040888963407ULL;
        buf[i] = (uint8_t)(s >> 56);
    }
}

static void s8_overflow_child(const char *path, int proc_id, int is_writer, int n_blobs,
                              int dur_sec, int report_fd, uint64_t seed) {
    ChildReport rep;
    memset(&rep, 0, sizeof(rep));
    rep.proc_id = proc_id;
    rep.kind = is_writer;
    rep.rss_start = get_current_rss_bytes();
    Rng rng = { seed };

    sqlite3 *db = NULL;
    if (sqlite3_open(path, &db) != SQLITE_OK) {
        record_err(&rep.ws, "s8 open failed");
        (void)pipe_write_all(report_fd, &rep, sizeof(rep));
        _exit(2);
    }
    sqlite3_busy_timeout(db, 100);
    if (exec_sql(db, "PRAGMA cache_size = 16;") != SQLITE_OK) {
        record_err(&rep.ws, "s8 cache_size=16 failed");
    }

    uint8_t *blob = (uint8_t *)malloc(40960);
    uint64_t t0 = now_ns();
    uint64_t dur_ns = (uint64_t)dur_sec * 1000000000ULL;
    uint64_t iter = 0;

    while (rep.ws.errors == 0 && (now_ns() - t0) < dur_ns) {
        iter++;
        if (is_writer) {
            int id = 1 + (int)rng_range(&rng, (uint64_t)n_blobs);
            int64_t ver = (int64_t)((proc_id * 1000000LL) + (int64_t)iter);
            /* Alternate between 64B inline and 12-36 KiB multi-page overflow BLOBs */
            int blen = (rng_range(&rng, 4) == 0)
                ? (64 + (int)rng_range(&rng, 192))
                : (12288 + (int)rng_range(&rng, 24576));
            fill_pattern_blob(blob, blen, id, ver);
            int64_t chk = compute_kv_chk(id, ver, blen, blob, blen);

            int rc = exec_sql(db, "BEGIN;");
            if (rc != SQLITE_OK) {
                if (is_retryable_rc(rc)) { rep.ws.conflicts++; continue; }
                record_err(&rep.ws, "s8 BEGIN rc=%d", rc); break;
            }
            if ((iter % 11) == 0) {
                char dsql[64];
                snprintf(dsql, sizeof(dsql), "DELETE FROM blobs WHERE id = %d;", id);
                rc = exec_sql(db, dsql);
            }
            if (rc == SQLITE_OK) {
                sqlite3_stmt *st = NULL;
                rc = sqlite3_prepare_v2(db,
                    "INSERT OR REPLACE INTO blobs(id, ver, blen, chk, data) VALUES (?1, ?2, ?3, ?4, ?5);",
                    -1, &st, NULL);
                if (rc == SQLITE_OK) {
                    sqlite3_bind_int64(st, 1, id);
                    sqlite3_bind_int64(st, 2, ver);
                    sqlite3_bind_int64(st, 3, blen);
                    sqlite3_bind_int64(st, 4, chk);
                    sqlite3_bind_blob(st, 5, blob, blen, SQLITE_TRANSIENT);
                    int s = sqlite3_step(st);
                    sqlite3_finalize(st);
                    rc = (s == SQLITE_DONE) ? SQLITE_OK : s;
                }
            }
            if (rc == SQLITE_OK) rc = exec_sql(db, "COMMIT;");
            if (rc == SQLITE_OK) {
                rep.ws.committed_tx++;
            } else if (is_retryable_rc(rc)) {
                exec_sql(db, "ROLLBACK;");
                rep.ws.conflicts++;
            } else {
                exec_sql(db, "ROLLBACK;");
                record_err(&rep.ws, "s8 write rc=%d (%s)", rc, sqlite3_errmsg(db));
                break;
            }
            if (proc_id == 0 && (iter % 40) == 0) {
                int vrc = exec_sql(db, "VACUUM;");
                if (vrc != SQLITE_OK && !is_retryable_rc(vrc)) {
                    record_err(&rep.ws, "s8 VACUUM rc=%d (%s)", vrc, sqlite3_errmsg(db));
                    break;
                }
            }
        } else {
            int rc = exec_sql(db, "BEGIN READONLY;");
            if (rc != SQLITE_OK) {
                if (is_retryable_rc(rc)) { rep.ws.conflicts++; continue; }
                record_err(&rep.ws, "s8 RO BEGIN rc=%d", rc); break;
            }
            sqlite3_stmt *st = NULL;
            rc = sqlite3_prepare_v2(db, "SELECT id, ver, blen, chk, data FROM blobs ORDER BY id;", -1, &st, NULL);
            if (rc != SQLITE_OK) {
                exec_sql(db, "ROLLBACK;");
                record_err(&rep.ws, "s8 RO prepare rc=%d", rc); break;
            }
            int64_t rows = 0;
            while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
                int64_t id   = sqlite3_column_int64(st, 0);
                int64_t ver  = sqlite3_column_int64(st, 1);
                int64_t blen = sqlite3_column_int64(st, 2);
                int64_t chk  = sqlite3_column_int64(st, 3);
                int got_len  = sqlite3_column_bytes(st, 4);
                const void *data = sqlite3_column_blob(st, 4);
                if (got_len != blen || compute_kv_chk(id, ver, blen, data, got_len) != chk) {
                    record_err(&rep.ws, "s8 OVERFLOW BLOB CORRUPT id=%" PRId64 " len=%d/%" PRId64,
                               id, got_len, blen);
                    break;
                }
                rows++;
            }
            sqlite3_finalize(st);
            if (rep.ws.errors == 0 && rc != SQLITE_DONE) {
                record_err(&rep.ws, "s8 RO scan rc=%d (%s)", rc, sqlite3_errmsg(db));
            }
            int64_t icnt = 0;
            if (rep.ws.errors == 0) {
                if (query_i64(db, "SELECT COUNT(*) FROM blobs WHERE blen >= 0;", &icnt) != SQLITE_OK ||
                    icnt != rows) {
                    record_err(&rep.ws, "s8 idx_blobs_blen count mismatch %" PRId64 " vs %" PRId64, icnt, rows);
                }
            }
            exec_sql(db, "COMMIT;");
            if (rep.ws.errors == 0) {
                PageCacheStats pcs;
                if (query_page_cache_stats(db, &pcs) == SQLITE_OK && pcs.resident > 16) {
                    record_err(&rep.ws, "s8 tiny cache overflowed: resident=%" PRId64 " > 16", pcs.resident);
                    break;
                }
                rep.ws.reads_ok++;
            }
        }
    }

    PageCacheStats epcs;
    if (query_page_cache_stats(db, &epcs) == SQLITE_OK) {
        rep.pages_written = epcs.pages_written;
        rep.pages_recycled = epcs.pages_recycled;
        rep.cache_res = epcs.resident;
        rep.cache_cap = epcs.capacity;
    }
    free(blob);
    sqlite3_close(db);
    rep.rss_end = get_current_rss_bytes();
    rep.rss_peak = get_peak_rss_bytes();
    (void)pipe_write_all(report_fd, &rep, sizeof(rep));
    close(report_fd);
    _exit(rep.ws.errors == 0 ? 0 : 1);
}

static void s8_shm_holder_child(const char *path, int max_pins, int report_fd, int stop_fd) {
    sqlite3 *dbs[64];
    int n_open = 0, n_pinned = 0;
    if (max_pins > 64) max_pins = 64;
    for (int i = 0; i < max_pins; i++) {
        sqlite3 *db = NULL;
        if (sqlite3_open(path, &db) != SQLITE_OK) break;
        dbs[n_open++] = db;
        sqlite3_busy_timeout(db, 0);
        if (exec_sql(db, "BEGIN READONLY;") != SQLITE_OK) break;
        int64_t cnt = 0;
        if (query_i64(db, "SELECT COUNT(*) FROM blobs;", &cnt) != SQLITE_OK) {
            (void)exec_sql(db, "ROLLBACK;");
            break;
        }
        n_pinned++;
    }
    (void)pipe_write_all(report_fd, &n_pinned, sizeof(n_pinned));
    close(report_fd);
    uint8_t b = 0;
    (void)read(stop_fd, &b, 1);
    close(stop_fd);
    for (int i = 0; i < n_open; i++) {
        (void)exec_sql(dbs[i], "ROLLBACK;");
        sqlite3_close(dbs[i]);
    }
    _exit(0);
}

static int scenario8_overflow_tiny_cache_and_shm_exhaust(void) {
    char path[256];
    snprintf(path, sizeof(path), "/tmp/fuzz_conc_s8_%ld.db", (long)getpid());
    unlink_db_files(path);

    const int n_blobs = g_quick ? 80 : 160;
    int ok = 1;

    /* Seed bigger-than-RAM overflow BLOB table (2.5 - 5.0 MiB vs 64 KiB cache_size=16) */
    {
        sqlite3 *db = NULL;
        if (sqlite3_open(path, &db) != SQLITE_OK) return -1;
        if (exec_sql(db,
            "CREATE TABLE blobs(id INTEGER PRIMARY KEY, ver INTEGER NOT NULL, "
            "  blen INTEGER NOT NULL, chk INTEGER NOT NULL, data BLOB NOT NULL);"
            "CREATE INDEX idx_blobs_blen ON blobs(blen);"
            "BEGIN;") != SQLITE_OK) {
            sqlite3_close(db); unlink_db_files(path); return -1;
        }
        uint8_t *buf = (uint8_t *)malloc(40960);
        Rng rng = { g_seed ^ 0x88880001ULL };
        sqlite3_stmt *st = NULL;
        sqlite3_prepare_v2(db, "INSERT INTO blobs VALUES (?1, ?2, ?3, ?4, ?5);", -1, &st, NULL);
        for (int i = 1; i <= n_blobs; i++) {
            int blen = 12288 + (int)rng_range(&rng, 24576);
            fill_pattern_blob(buf, blen, i, 1);
            int64_t chk = compute_kv_chk(i, 1, blen, buf, blen);
            sqlite3_reset(st);
            sqlite3_bind_int64(st, 1, i);
            sqlite3_bind_int64(st, 2, 1);
            sqlite3_bind_int64(st, 3, blen);
            sqlite3_bind_int64(st, 4, chk);
            sqlite3_bind_blob(st, 5, buf, blen, SQLITE_TRANSIENT);
            if (sqlite3_step(st) != SQLITE_DONE) { ok = 0; break; }
        }
        sqlite3_finalize(st);
        free(buf);
        if (ok && exec_sql(db, "COMMIT;") != SQLITE_OK) ok = 0;
        sqlite3_close(db);
        if (!ok) { unlink_db_files(path); return -1; }
    }

    int64_t init_sz = get_file_size(path);

    /* Part 8A: 4 processes (2W + 2R) ALL with cache_size=16 churning 12-36 KiB overflow BLOBs */
    pid_t pids[4] = { -1, -1, -1, -1 };
    int pfds[4] = { -1, -1, -1, -1 };
    for (int i = 0; i < 4; i++) {
        int pfd[2];
        if (pipe(pfd) != 0) { ok = 0; break; }
        pid_t pid = fork();
        if (pid < 0) { close(pfd[0]); close(pfd[1]); ok = 0; break; }
        if (pid == 0) {
            close(pfd[0]);
            for (int j = 0; j < i; j++) if (pfds[j] >= 0) close(pfds[j]);
            s8_overflow_child(path, i, (i < 2) ? 1 : 0, n_blobs, g_duration_sec, pfd[1],
                              g_seed ^ ((uint64_t)(i + 81) * 0x9E3779B97F4A7C15ULL));
        }
        close(pfd[1]);
        pids[i] = pid;
        pfds[i] = pfd[0];
    }

    uint64_t tot_wr_tx = 0, tot_rd = 0, max_rss = 0;
    for (int i = 0; i < 4; i++) {
        int st = 0;
        if (pids[i] > 0) (void)waitpid(pids[i], &st, 0);
        if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
            fprintf(stderr, "  [FAIL] S8A child %d abnormal exit sig=%d code=%d\n",
                    i, WIFSIGNALED(st) ? WTERMSIG(st) : 0, WIFEXITED(st) ? WEXITSTATUS(st) : -1);
            ok = 0;
        }
        ChildReport rep;
        memset(&rep, 0, sizeof(rep));
        if (pfds[i] >= 0) {
            if (pipe_read_all(pfds[i], &rep, sizeof(rep)) == 0) {
                tot_wr_tx += rep.ws.committed_tx;
                tot_rd    += rep.ws.reads_ok;
                if (rep.rss_peak > max_rss) max_rss = rep.rss_peak;
                if (rep.ws.errors > 0) {
                    fprintf(stderr, "  [FAIL] S8A child %d err: %s\n", i, rep.ws.first_err);
                    ok = 0;
                }
            } else { ok = 0; }
            close(pfds[i]);
        }
    }

    int64_t post_a_sz = get_file_size(path);
    if (ok && post_a_sz > 64LL * 1024LL * 1024LL) {
        fprintf(stderr, "  [FAIL] S8A overflow DB bloated to %.1fMiB\n", (double)post_a_sz / (1024.0 * 1024.0));
        ok = 0;
    }
#if !FUZZ_UNDER_SANITIZER
    if (ok && max_rss > 64ULL * 1024ULL * 1024ULL) {
        fprintf(stderr, "  [FAIL] S8A tiny-cache child RSS exceeded 64MiB: %.1fMiB\n",
                (double)max_rss / (1024.0 * 1024.0));
        ok = 0;
    }
#endif

    /* Part 8B: SHM 254-slot exhaustion across 6 processes + live SIGKILL of 3 holders -> ESRCH recovery! */
    int total_pinned = 0;
    if (ok) {
        pid_t hpids[6] = { -1, -1, -1, -1, -1, -1 };
        int hrep[6] = { -1, -1, -1, -1, -1, -1 };
        int hstop[6] = { -1, -1, -1, -1, -1, -1 };
        for (int i = 0; i < 6; i++) {
            int rfd[2], sfd[2];
            if (pipe(rfd) != 0 || pipe(sfd) != 0) { ok = 0; break; }
            pid_t pid = fork();
            if (pid < 0) { ok = 0; break; }
            if (pid == 0) {
                close(rfd[0]); close(sfd[1]);
                for (int j = 0; j < i; j++) {
                    if (hrep[j] >= 0) close(hrep[j]);
                    if (hstop[j] >= 0) close(hstop[j]);
                }
                s8_shm_holder_child(path, 46, rfd[1], sfd[0]);
            }
            close(rfd[1]); close(sfd[0]);
            hpids[i] = pid; hrep[i] = rfd[0]; hstop[i] = sfd[1];
        }
        for (int i = 0; i < 6; i++) {
            int np = 0;
            if (hrep[i] >= 0) {
                if (pipe_read_all(hrep[i], &np, sizeof(np)) == 0) total_pinned += np;
                close(hrep[i]);
            }
        }
        if (ok && total_pinned < 250) {
            fprintf(stderr, "  [FAIL] S8B expected >=250 pinned SHM slots, got %d\n", total_pinned);
            ok = 0;
        }
        if (ok) {
            sqlite3 *probe = NULL;
            if (sqlite3_open(path, &probe) == SQLITE_OK) {
                sqlite3_busy_timeout(probe, 0);
                int prc = exec_sql(probe, "BEGIN READONLY;");
                if (prc == SQLITE_OK) {
                    int64_t dummy = 0;
                    prc = query_i64(probe, "SELECT COUNT(*) FROM blobs;", &dummy);
                    exec_sql(probe, "ROLLBACK;");
                }
                if (prc != SQLITE_BUSY) {
                    fprintf(stderr, "  [FAIL] S8B #255 probe expected SQLITE_BUSY, got rc=%d\n", prc);
                    ok = 0;
                }
                sqlite3_close(probe);
            }
        }
        for (int i = 0; i < 3; i++) {
            if (hpids[i] > 0) {
                (void)kill(hpids[i], SIGKILL);
                (void)waitpid(hpids[i], NULL, 0);
                hpids[i] = -1;
            }
            if (hstop[i] >= 0) { close(hstop[i]); hstop[i] = -1; }
        }
        sleep_us(20000);
        if (ok) {
            sqlite3 *rdbs[10];
            memset(rdbs, 0, sizeof(rdbs));
            for (int r = 0; r < 10 && ok; r++) {
                if (sqlite3_open(path, &rdbs[r]) != SQLITE_OK ||
                    exec_sql(rdbs[r], "BEGIN READONLY;") != SQLITE_OK) {
                    fprintf(stderr, "  [FAIL] S8B post-SIGKILL reader %d failed\n", r);
                    ok = 0;
                } else {
                    int64_t cnt = 0;
                    if (query_i64(rdbs[r], "SELECT COUNT(*) FROM blobs;", &cnt) != SQLITE_OK ||
                        cnt != n_blobs) {
                        fprintf(stderr, "  [FAIL] S8B post-SIGKILL reader %d cnt=%" PRId64 "\n", r, cnt);
                        ok = 0;
                    }
                }
            }
            for (int r = 0; r < 10; r++) {
                if (rdbs[r]) { exec_sql(rdbs[r], "COMMIT;"); sqlite3_close(rdbs[r]); }
            }
            sqlite3 *wdb = NULL;
            if (ok && sqlite3_open(path, &wdb) == SQLITE_OK) {
                for (int w = 0; w < 10 && ok; w++) {
                    if (exec_sql(wdb, "UPDATE blobs SET ver = ver WHERE id = 1;") != SQLITE_OK) {
                        fprintf(stderr, "  [FAIL] S8B post-SIGKILL write %d failed: %s\n",
                                w, sqlite3_errmsg(wdb));
                        ok = 0;
                    }
                }
                sqlite3_close(wdb);
            }
        }
        for (int i = 3; i < 6; i++) {
            if (hstop[i] >= 0) { uint8_t b = 1; (void)write(hstop[i], &b, 1); close(hstop[i]); }
            if (hpids[i] > 0) (void)waitpid(hpids[i], NULL, 0);
        }
    }

    if (ok) {
        sqlite3 *re = NULL;
        char errbuf[512];
        if (sqlite3_open(path, &re) != SQLITE_OK ||
            check_integrity(re, false, errbuf, sizeof(errbuf)) != 0) {
            fprintf(stderr, "  [FAIL] S8 cold integrity: %s\n", errbuf);
            ok = 0;
        } else {
            sqlite3_stmt *st = NULL;
            sqlite3_prepare_v2(re, "SELECT id, ver, blen, chk, data FROM blobs ORDER BY id;", -1, &st, NULL);
            int rows = 0;
            while (sqlite3_step(st) == SQLITE_ROW) {
                int64_t id   = sqlite3_column_int64(st, 0);
                int64_t ver  = sqlite3_column_int64(st, 1);
                int64_t blen = sqlite3_column_int64(st, 2);
                int64_t chk  = sqlite3_column_int64(st, 3);
                int got_len  = sqlite3_column_bytes(st, 4);
                const void *data = sqlite3_column_blob(st, 4);
                if (got_len != blen || compute_kv_chk(id, ver, blen, data, got_len) != chk) {
                    fprintf(stderr, "  [FAIL] S8 cold BLOB corrupt id=%" PRId64 "\n", id);
                    ok = 0; break;
                }
                rows++;
            }
            sqlite3_finalize(st);
            if (ok && rows != n_blobs) {
                fprintf(stderr, "  [FAIL] S8 cold row count %d != %d\n", rows, n_blobs);
                ok = 0;
            }
        }
        if (re) sqlite3_close(re);
    }

    if (ok) {
        printf("  [PASS] Scenario 8 (Overflow BLOBs cache=16 + SHM 254-slot SIGKILL): "
               "tx=%" PRIu64 " reads=%" PRIu64 " db=%.1f->%.1fMiB max_rss=%.1fMiB shm_pinned=%d->ESRCH OK\n",
               tot_wr_tx, tot_rd,
               (double)init_sz / (1024.0 * 1024.0), (double)post_a_sz / (1024.0 * 1024.0),
               (double)max_rss / (1024.0 * 1024.0), total_pinned);
    }
    unlink_db_files(path);
    return ok ? 0 : -1;
}

/* =========================================================================
 * Scenario 9: Multi-Node Concurrent Object-Storage (`mem://`) Fuzzing
 *             (4 Independent Engines, 412 CAS, Push Fan-Out, sync_ms, GC)
 * ========================================================================= */

typedef struct {
    db_engine *eng;
    int node_id;
    int tid;
    int is_writer;
    int do_manual_sync;
    _Atomic int *stop;
    uint64_t seed;
    uint64_t commits;
    int64_t  ver_inc;
    uint64_t seq_xor;
    uint64_t conflicts;
    uint64_t reads_ok;
    uint64_t errors;
    char     first_err[512];
} S9ThreadArg;

typedef struct {
    db_engine *target;
    _Atomic uint64_t pushes;
} S9PushCtx;

static void s9_push_head_cb(void *user_data, uint64_t txid,
                            const char *etag, size_t etag_len,
                            const uint8_t *head_bytes, size_t head_len) {
    (void)txid;
    S9PushCtx *pc = (S9PushCtx *)user_data;
    if (!pc || !pc->target || !head_bytes || head_len == 0) return;
    int upd = 0;
    if (db_engine_apply_remote_head(pc->target, head_bytes, head_len, etag, etag_len, &upd) == DB_OK && upd) {
        atomic_fetch_add(&pc->pushes, 1);
    }
}

static void *s9_object_thread(void *argp) {
    S9ThreadArg *a = (S9ThreadArg *)argp;
    Rng rng = { a->seed };
    db_worker *w = db_worker_create(100000U);
    db_conn *c = NULL;
    if (!w || db_conn_open(a->eng, w, &c) != DB_OK) {
        a->errors++;
        snprintf(a->first_err, sizeof(a->first_err), "s9 conn open failed");
        if (w) db_worker_destroy(w);
        atomic_store(a->stop, 1);
        return NULL;
    }

    uint64_t lseq = 0, iter = 0;
    int64_t prev_ver = 0;
    while (!atomic_load_explicit(a->stop, memory_order_acquire)) {
        iter++;
        if (a->is_writer) {
            int id1 = 1 + (int)rng_range(&rng, N_ACCTS);
            int id2 = 1 + (int)rng_range(&rng, N_ACCTS);
            if (id2 == id1) id2 = (id1 % N_ACCTS) + 1;
            int64_t amt = (int64_t)(1 + rng_range(&rng, 400));

            int rc = db_begin(c, DB_READ_WRITE);
            if (rc != DB_OK) {
                if (rc == DB_CONFLICT || rc == SQLITE_BUSY) { a->conflicts++; continue; }
                a->errors++; snprintf(a->first_err, sizeof(a->first_err), "s9 begin rc=%d", rc);
                atomic_store(a->stop, 1); break;
            }
            char sql[320];
            snprintf(sql, sizeof(sql),
                     "UPDATE accounts SET bal = bal - %" PRId64 ", ver = ver + 1 WHERE id = %d;", amt, id1);
            rc = db_exec(c, sql, NULL);
            if (rc == DB_OK) {
                snprintf(sql, sizeof(sql),
                         "UPDATE accounts SET bal = bal + %" PRId64 ", ver = ver + 1 WHERE id = %d;", amt, id2);
                rc = db_exec(c, sql, NULL);
            }
            uint64_t my_seq = ++lseq;
            int64_t seq_id = ((int64_t)(a->node_id + 1) << 40) | ((int64_t)(a->tid & 0x3F) << 28) | (int64_t)my_seq;
            if (rc == DB_OK) {
                snprintf(sql, sizeof(sql),
                         "INSERT INTO tx_log(seq_id, worker_id, ver_inc, memo) VALUES (%" PRId64 ", %d, 2, 's3');",
                         seq_id, a->node_id * 10 + a->tid);
                rc = db_exec(c, sql, NULL);
            }
            if (rc == DB_OK && (iter % 8) == 0) {
                int kid = 1 + (int)rng_range(&rng, 64);
                snprintf(sql, sizeof(sql),
                         "UPDATE accounts SET tag = 's3_%d_%" PRIu64 "' WHERE id = %d;",
                         a->node_id, iter, kid);
                rc = db_exec(c, sql, NULL);
            }
            if (rc == DB_OK) rc = db_commit(c);
            if (rc == DB_OK) {
                a->commits++;
                a->ver_inc += 2;
                a->seq_xor ^= mix_seq_id(seq_id);
            } else if (rc == DB_CONFLICT || rc == SQLITE_BUSY) {
                db_rollback(c);
                a->conflicts++;
            } else {
                db_rollback(c);
                a->errors++;
                snprintf(a->first_err, sizeof(a->first_err), "s9 commit rc=%d (%s)", rc, db_errmsg(c));
                atomic_store(a->stop, 1);
                break;
            }
        } else {
            if (a->do_manual_sync && (iter % 3) == 0) {
                int upd = 0;
                (void)db_engine_sync_remote(a->eng, &upd);
            }
            if (!a->do_manual_sync && (iter % 10) == 0) {
                (void)db_engine_evict_cache(a->eng);
            }
            int rc = db_begin(c, DB_READ_ONLY);
            if (rc != DB_OK) {
                a->errors++; snprintf(a->first_err, sizeof(a->first_err), "s9 RO begin rc=%d", rc);
                atomic_store(a->stop, 1); break;
            }
            int64_t sb = 0, sv = 0, lv = 0;
            if (db_query_i64_coop(w, c, "SELECT SUM(bal) FROM accounts;", &sb, NULL) != DB_OK ||
                db_query_i64_coop(w, c, "SELECT SUM(ver) FROM accounts;", &sv, NULL) != DB_OK ||
                db_query_i64_coop(w, c, "SELECT COALESCE(SUM(ver_inc), 0) FROM tx_log;", &lv, NULL) != DB_OK) {
                db_rollback(c);
                a->errors++; snprintf(a->first_err, sizeof(a->first_err), "s9 RO query failed (%s)", db_errmsg(c));
                atomic_store(a->stop, 1); break;
            }
            db_commit(c);
            if (sb != TOTAL_BAL || sv != lv || sv < prev_ver) {
                a->errors++;
                snprintf(a->first_err, sizeof(a->first_err),
                         "s9 OBJECT INVARIANT FAIL: bal=%" PRId64 " sv=%" PRId64 " lv=%" PRId64 " prev=%" PRId64,
                         sb, sv, lv, prev_ver);
                atomic_store(a->stop, 1); break;
            }
            prev_ver = sv;
            a->reads_ok++;
            sleep_us(2000);
        }
    }

    db_conn_close(c);
    db_worker_destroy(w);
    return NULL;
}

static int scenario9_object_store_multinode_fuzz(void) {
    const db_object_store_ops *ops = NULL;
    void *mem = db_object_store_mem_create(/*latency_us=*/200, &ops);
    if (!mem || !ops) {
        fprintf(stderr, "  [FAIL] S9 db_object_store_mem_create failed\n");
        return -1;
    }

    int ok = 1;
    db_engine *engA = NULL, *engB = NULL, *engC = NULL, *engD = NULL, *eng_re = NULL;
    const char *prefix = "fuzz_s9_mn";

    if (db_engine_open_object(prefix, ops, mem, 0, NULL, 0, 16, 0, &engA) != DB_OK) {
        fprintf(stderr, "  [FAIL] S9 open engA failed\n");
        db_object_store_mem_destroy(mem);
        return -1;
    }

    {
        db_worker *sw = db_worker_create(100000U);
        db_conn *sc = NULL;
        if (!sw || db_conn_open(engA, sw, &sc) != DB_OK ||
            db_exec(sc,
                "CREATE TABLE accounts(id INTEGER PRIMARY KEY, bal INTEGER NOT NULL, ver INTEGER NOT NULL, tag TEXT NOT NULL);"
                "CREATE INDEX idx_accounts_ver ON accounts(ver);"
                "CREATE TABLE tx_log(seq_id INTEGER PRIMARY KEY, worker_id INTEGER NOT NULL, ver_inc INTEGER NOT NULL, memo TEXT NOT NULL);",
                NULL) != DB_OK ||
            db_begin(sc, DB_READ_WRITE) != DB_OK) {
            ok = 0;
        }
        for (int i = 1; i <= N_ACCTS && ok; i++) {
            char sql[128];
            snprintf(sql, sizeof(sql), "INSERT INTO accounts VALUES (%d, %lld, 0, 'init_%02d');",
                     i, (long long)INIT_BAL, i);
            if (db_exec(sc, sql, NULL) != DB_OK) ok = 0;
        }
        if (ok && db_commit(sc) != DB_OK) ok = 0;
        if (sc) db_conn_close(sc);
        if (sw) db_worker_destroy(sw);
    }

    if (ok && (db_engine_open_object(prefix, ops, mem, 0, NULL, 0, 16, 0, &engB) != DB_OK ||
               db_engine_open_object(prefix, ops, mem, 0, NULL, 0, 16, 0, &engC) != DB_OK ||
               db_engine_open_object(prefix, ops, mem, 0, NULL, 0, 16, 0, &engD) != DB_OK)) {
        fprintf(stderr, "  [FAIL] S9 open engB/C/D failed\n");
        ok = 0;
    }

    S9PushCtx push_ctx;
    memset(&push_ctx, 0, sizeof(push_ctx));
    push_ctx.target = engD;

    if (ok) {
        (void)db_engine_set_commit_policy(engA, /*linger_ms=*/2, 0, 0);
        (void)db_engine_set_commit_policy(engB, /*linger_ms=*/2, 0, 0);
        (void)db_engine_set_commit_notify(engA, s9_push_head_cb, &push_ctx);
        (void)db_engine_set_sync_policy(engC, /*sync_ms=*/10, /*max_stale_ms=*/5);
    }

    S9ThreadArg args[6];
    pthread_t ths[6];
    memset(args, 0, sizeof(args));
    _Atomic int stop = 0;

    if (ok) {
        db_engine *engs[6] = { engA, engA, engB, engB, engC, engD };
        int nids[6] = { 0, 0, 1, 1, 2, 3 };
        int is_w[6] = { 1, 1, 1, 1, 0, 0 };
        int msync[6] = { 0, 0, 0, 0, 0, 1 };
        for (int i = 0; i < 6; i++) {
            args[i].eng = engs[i];
            args[i].node_id = nids[i];
            args[i].tid = i;
            args[i].is_writer = is_w[i];
            args[i].do_manual_sync = msync[i];
            args[i].stop = &stop;
            args[i].seed = g_seed ^ ((uint64_t)(i + 91) * 0x9E3779B97F4A7C15ULL);
            pthread_create(&ths[i], NULL, s9_object_thread, &args[i]);
        }
        uint64_t t0 = now_ns();
        uint64_t dur = (uint64_t)(g_quick ? 1 : (g_duration_sec > 3 ? 3 : g_duration_sec)) * 1000000000ULL;
        while (!atomic_load(&stop) && (now_ns() - t0) < dur) sleep_us(50000);
        atomic_store(&stop, 1);
        for (int i = 0; i < 6; i++) pthread_join(ths[i], NULL);
    }

    if (engA) (void)db_engine_set_commit_notify(engA, NULL, NULL);
    if (engC) (void)db_engine_set_sync_policy(engC, 0, DB_SYNC_STALE_DISABLED);

    uint64_t tot_c = 0, tot_cf = 0, tot_rd = 0, tot_xor = 0;
    int64_t tot_ver = 0;
    for (int i = 0; i < 6; i++) {
        tot_c   += args[i].commits;
        tot_ver += args[i].ver_inc;
        tot_xor ^= args[i].seq_xor;
        tot_cf  += args[i].conflicts;
        tot_rd  += args[i].reads_ok;
        if (args[i].errors > 0) {
            fprintf(stderr, "  [FAIL] S9 thread %d err: %s\n", i, args[i].first_err);
            ok = 0;
        }
    }

    int64_t gc_deleted = 0;
    if (ok) {
        db_engine *all4[4] = { engA, engB, engC, engD };
        for (int i = 0; i < 4; i++) {
            db_stats st;
            if (db_engine_stats(all4[i], &st) != DB_OK || st.active_snapshots != 0) {
                fprintf(stderr, "  [FAIL] S9 node %d leaked active_snapshots=%" PRIu64 "\n",
                        i, st.active_snapshots);
                ok = 0;
            }
        }
        int upd = 0;
        (void)db_engine_sync_remote(engA, &upd);
        gc_deleted = db_engine_gc_objects(engA, /*compact=*/1, /*min_keep_txid=*/0);
        if (gc_deleted < 0) {
            fprintf(stderr, "  [FAIL] S9 db_engine_gc_objects failed: %" PRId64 "\n", gc_deleted);
            ok = 0;
        }
    }

    if (engD) db_engine_close(engD);
    if (engC) db_engine_close(engC);
    if (engB) db_engine_close(engB);
    if (engA) db_engine_close(engA);

    db_obj_mem_stats mstats;
    memset(&mstats, 0, sizeof(mstats));
    db_object_store_mem_get_stats(mem, &mstats);
    if (ok) {
        if (db_engine_open_object(prefix, ops, mem, 0, NULL, 0, 16, 0, &eng_re) != DB_OK) {
            fprintf(stderr, "  [FAIL] S9 cold reopen failed\n");
            ok = 0;
        } else {
            db_worker *rw = db_worker_create(100000U);
            db_conn *rc_c = NULL;
            if (!rw || db_conn_open(eng_re, rw, &rc_c) != DB_OK) {
                ok = 0;
            } else {
                int64_t sb = 0, sv = 0, lc = 0, lv = 0;
                int q1 = db_query_i64_coop(rw, rc_c, "SELECT SUM(bal) FROM accounts;", &sb, NULL);
                int q2 = (q1 == DB_OK) ? db_query_i64_coop(rw, rc_c, "SELECT SUM(ver) FROM accounts;", &sv, NULL) : q1;
                int q3 = (q2 == DB_OK) ? db_query_i64_coop(rw, rc_c, "SELECT COUNT(*) FROM tx_log;", &lc, NULL) : q2;
                int q4 = (q3 == DB_OK) ? db_query_i64_coop(rw, rc_c, "SELECT COALESCE(SUM(ver_inc), 0) FROM tx_log;", &lv, NULL) : q3;
                if (q4 != DB_OK) {
                    fprintf(stderr, "  [FAIL] S9 cold verify queries failed q=(%d,%d,%d,%d) gc_del=%" PRId64 " tot_c=%" PRIu64 " err=%s\n",
                            q1, q2, q3, q4, gc_deleted, tot_c, db_errmsg(rc_c));
                    ok = 0;
                } else if (sb != TOTAL_BAL || sv != tot_ver || lc != (int64_t)tot_c || lv != tot_ver) {
                    fprintf(stderr, "  [FAIL] S9 OBJECT DURABILITY MISMATCH: bal=%" PRId64 " sv=%" PRId64 "/%" PRId64 " lc=%" PRId64 "/%" PRIu64 "\n",
                            sb, sv, tot_ver, lc, tot_c);
                    ok = 0;
                } else {
                    db_stmt *st = NULL;
                    uint64_t rxor = 0;
                    if (db_prepare(rc_c, "SELECT seq_id FROM tx_log;", -1, &st, NULL) == DB_OK) {
                        while (db_step_cooperative(rw, st, NULL) == DB_ROW) {
                            rxor ^= mix_seq_id(db_column_int64(st, 0));
                        }
                        db_finalize(st);
                        if (rxor != tot_xor) {
                            fprintf(stderr, "  [FAIL] S9 tx_log XOR mismatch %016" PRIx64 " vs %016" PRIx64 "\n",
                                    rxor, tot_xor);
                            ok = 0;
                        }
                    }
                }
                db_conn_close(rc_c);
            }
            if (rw) db_worker_destroy(rw);
            db_engine_close(eng_re);
        }
    }

    db_object_store_mem_destroy(mem);

    if (ok) {
        printf("  [PASS] Scenario 9 (Object-Store 4-Node Fuzz: CAS412 + Push + sync_ms + GC): "
               "commits=%" PRIu64 " conflicts=%" PRIu64 " reads=%" PRIu64 " cas_puts=%" PRIu64
               " cas_412=%" PRIu64 " pushes=%" PRIu64 " gc_del=%" PRId64 "\n",
               tot_c, tot_cf, tot_rd, mstats.cas_puts, mstats.cas_conflicts,
               atomic_load(&push_ctx.pushes), gc_deleted);
    }
    return ok ? 0 : -1;
}

/* =========================================================================
 * Scenario 10: Multi-Thread Concurrent + Chained Rolling Power-Loss Fuzzing
 * ========================================================================= */

typedef struct {
    const char *path;
    int wave;
    int tid;
    int sync_mode; /* 0=NORMAL, 1=FULL, 2=EXTRA */
    _Atomic int *stop;
    uint64_t seed;
    uint64_t commits;
    uint64_t errors;
    char     first_err[256];
} S10WaveThreadArg;

static void *s10_wave_thread(void *argp) {
    S10WaveThreadArg *a = (S10WaveThreadArg *)argp;
    Rng rng = { a->seed };
    sqlite3 *db = NULL;
    if (sqlite3_open(a->path, &db) != SQLITE_OK) return NULL;
    sqlite3_busy_timeout(db, 50);
    const char *sm = (a->sync_mode == 0) ? "PRAGMA synchronous=NORMAL;"
                   : (a->sync_mode == 1) ? "PRAGMA synchronous=FULL;"
                                         : "PRAGMA synchronous=EXTRA;";
    (void)exec_sql(db, sm);

    WorkerStats ws;
    memset(&ws, 0, sizeof(ws));
    uint64_t lseq = 0;
    while (!atomic_load_explicit(a->stop, memory_order_acquire)) {
        if (a->tid < 3) {
            if (run_random_writer_tx(db, &rng, 40 + a->wave, a->tid, &lseq, &ws) != 0) {
                break;
            }
        } else {
            char errbuf[256];
            if (verify_snapshot_invariants(db, &rng, false, false, false, NULL, errbuf, sizeof(errbuf)) != 0) {
                a->errors++;
                snprintf(a->first_err, sizeof(a->first_err), "%s", errbuf);
                atomic_store(a->stop, 1);
                break;
            }
        }
    }
    a->commits = ws.committed_tx;
    sqlite3_close(db);
    return NULL;
}

static int scenario10_chained_power_loss_concurrent(void) {
    char path[256], shm_path[300];
    snprintf(path, sizeof(path), "/tmp/fuzz_conc_s10_%ld.db", (long)getpid());
    snprintf(shm_path, sizeof(shm_path), "%s-shm", path);
    if (init_fuzz_db(path, 1) != 0) return -1;

    {
        sqlite3 *db = NULL;
        if (sqlite3_open(path, &db) != SQLITE_OK || exec_sql(db, "PRAGMA wal_checkpoint;") != SQLITE_OK) {
            if (db) sqlite3_close(db);
            unlink_db_files(path);
            return -1;
        }
        sqlite3_close(db);
    }

    int ok = 1;
    const int n_waves = g_quick ? 4 : 8;
    Rng rng = { g_seed ^ 0x10101010ULL };
    int64_t last_durable_ver = 0;
    int64_t final_ver = 0;
    uint32_t drop_pcts[5] = { 0, 25, 50, 75, 100 };

    for (int w = 0; w < n_waves && ok; w++) {
        int mode = w % 3;
        uint32_t drop_pct = drop_pcts[(w + (int)rng_range(&rng, 5)) % 5];

        sqlite_io_sim_enable(1);
        sqlite3 *anchor_db = NULL;
        if (sqlite3_open(path, &anchor_db) != SQLITE_OK) {
            sqlite_io_sim_enable(0);
            fprintf(stderr, "  [FAIL] S10 wave %d open failed\n", w);
            ok = 0; break;
        }
        const char *sm = (mode == 0) ? "PRAGMA synchronous=NORMAL;"
                       : (mode == 1) ? "PRAGMA synchronous=FULL;"
                                     : "PRAGMA synchronous=EXTRA;";
        (void)exec_sql(anchor_db, sm);

        _Atomic int stop = 0;
        S10WaveThreadArg ta[4];
        pthread_t th[4];
        memset(ta, 0, sizeof(ta));
        for (int i = 0; i < 4; i++) {
            ta[i].path = path;
            ta[i].wave = w;
            ta[i].tid = i;
            ta[i].sync_mode = mode;
            ta[i].stop = &stop;
            ta[i].seed = rng_next(&rng);
            pthread_create(&th[i], NULL, s10_wave_thread, &ta[i]);
        }

        sleep_us(g_quick ? 120000 : 250000);
        if ((w % 3) == 1) {
            (void)exec_sql(anchor_db, "VACUUM;");
        }
        atomic_store(&stop, 1);
        for (int i = 0; i < 4; i++) {
            pthread_join(th[i], NULL);
            if (ta[i].errors > 0) {
                fprintf(stderr, "  [FAIL] S10 wave %d reader err: %s\n", w, ta[i].first_err);
                ok = 0;
            }
        }

        if (ok && (w & 1)) {
            sqlite_io_inject_fail_after((int64_t)rng_range(&rng, 10));
            WorkerStats fws;
            memset(&fws, 0, sizeof(fws));
            uint64_t fseq = 900000ULL + (uint64_t)w;
            (void)run_random_writer_tx(anchor_db, &rng, 55, 0, &fseq, &fws);
            sqlite_io_inject_fail_after(-1);
        }

        (void)sqlite_io_sim_power_loss(rng_next(&rng), drop_pct);
        sqlite3_close(anchor_db);
        anchor_db = NULL;
        sqlite_io_sim_enable(0);

        if ((w & 1) == 0) unlink(shm_path);

        if (ok) {
            sqlite3 *re = NULL;
            char errbuf[512];
            SnapshotSummary ss;
            if (sqlite3_open(path, &re) != SQLITE_OK) {
                fprintf(stderr, "  [FAIL] S10 wave %d cold reopen failed\n", w);
                ok = 0;
            } else {
                if (check_integrity(re, false, errbuf, sizeof(errbuf)) != 0) {
                    fprintf(stderr, "  [FAIL] S10 wave %d (mode=%d drop=%u%%) integrity: %s\n",
                            w, mode, drop_pct, errbuf);
                    ok = 0;
                } else if (verify_snapshot_invariants(re, &rng, true, false, false,
                                                      &ss, errbuf, sizeof(errbuf)) != 0) {
                    fprintf(stderr, "  [FAIL] S10 wave %d (mode=%d drop=%u%%) invariants: %s\n",
                            w, mode, drop_pct, errbuf);
                    ok = 0;
                } else if (ss.acct_sum_ver < last_durable_ver) {
                    fprintf(stderr, "  [FAIL] S10 wave %d LOST DURABLE COMMITS: ver=%" PRId64 " < durable=%" PRId64 "\n",
                            w, ss.acct_sum_ver, last_durable_ver);
                    ok = 0;
                } else {
                    final_ver = ss.acct_sum_ver;
                    if ((w & 1) == 0) {
                        if (exec_sql(re, "PRAGMA wal_checkpoint;") == SQLITE_OK) {
                            last_durable_ver = final_ver;
                        }
                    } else if (mode != 0) {
                        last_durable_ver = final_ver;
                    }
                    if (g_verbose) {
                        printf("    [S10 wave %d mode=%s drop=%u%% shm=%s] recovered ver=%" PRId64 " (durable>=%" PRId64 ")\n",
                               w, mode == 0 ? "NORM" : (mode == 1 ? "FULL" : "EXTRA"),
                               drop_pct, (w & 1) == 0 ? "wiped" : "stale",
                               final_ver, last_durable_ver);
                    }
                }
                sqlite3_close(re);
            }
        }
    }

    sqlite_io_inject_fail_after(-1);
    sqlite_io_sim_enable(0);
    if (ok) {
        printf("  [PASS] Scenario 10 (Chained Rolling Power-Loss + MT Writers, %d waves): "
               "final SUM(ver)=%" PRId64 ", 0 corruption, 0 durable loss\n",
               n_waves, final_ver);
    }
    unlink_db_files(path);
    return ok ? 0 : -1;
}

/* =========================================================================
 * Scenario 11: Concurrent Pinned-Root MVCC Diff & Shadow IVM Reader Fuzzing
 * ========================================================================= */

typedef struct {
    db_engine   *eng;
    int          tid;
    int          is_ivm_reader;
    _Atomic int *stop;
    uint64_t     seed;
    uint64_t     commits;
    uint64_t     conflicts;
    uint64_t     ivm_steps;
    uint64_t     diff_entries;
    uint64_t     errors;
    char         first_err[256];
} S11ThreadArg;

typedef struct {
    int64_t *shadow_bal;
    int64_t *shadow_ver;
    uint64_t entries;
    int      decode_err;
} S11DiffAcc;

static size_t s11_read_varint(const uint8_t *buf, size_t len, uint64_t *out) {
    if (len == 0) return 0;
    uint64_t v = 0;
    for (size_t i = 0; i < 8 && i < len; i++) {
        uint8_t b = buf[i];
        v = (v << 7) | (uint64_t)(b & 0x7fu);
        if ((b & 0x80u) == 0) { *out = v; return i + 1; }
    }
    if (len < 9) return 0;
    *out = (v << 8) | (uint64_t)buf[8];
    return 9;
}

static bool s11_decode_i64_col(const uint8_t *buf, size_t len, size_t *bpos, uint64_t st, int64_t *out) {
    if (st == 0) { *out = 0; return true; }
    if (st == 8) { *out = 0; return true; }
    if (st == 9) { *out = 1; return true; }
    if (st == 1 && *bpos + 1 <= len) { *out = (int64_t)(int8_t)buf[(*bpos)++]; return true; }
    if (st == 2 && *bpos + 2 <= len) {
        uint16_t u = ((uint16_t)buf[*bpos] << 8) | (uint16_t)buf[*bpos + 1];
        *bpos += 2; *out = (int64_t)(int16_t)u; return true;
    }
    if (st == 3 && *bpos + 3 <= len) {
        uint32_t u = ((uint32_t)buf[*bpos] << 16) | ((uint32_t)buf[*bpos + 1] << 8) | (uint32_t)buf[*bpos + 2];
        if (u & 0x800000u) u |= 0xFF000000u;
        *bpos += 3; *out = (int64_t)(int32_t)u; return true;
    }
    if (st == 4 && *bpos + 4 <= len) {
        uint32_t u = ((uint32_t)buf[*bpos] << 24) | ((uint32_t)buf[*bpos + 1] << 16) |
                     ((uint32_t)buf[*bpos + 2] << 8) | (uint32_t)buf[*bpos + 3];
        *bpos += 4; *out = (int64_t)(int32_t)u; return true;
    }
    if (st == 5 && *bpos + 6 <= len) {
        uint64_t u = ((uint64_t)buf[*bpos] << 40) | ((uint64_t)buf[*bpos + 1] << 32) |
                     ((uint64_t)buf[*bpos + 2] << 24) | ((uint64_t)buf[*bpos + 3] << 16) |
                     ((uint64_t)buf[*bpos + 4] << 8) | (uint64_t)buf[*bpos + 5];
        if (u & (1ULL << 47)) u |= 0xFFFF000000000000ULL;
        *bpos += 6; *out = (int64_t)u; return true;
    }
    if (st == 6 && *bpos + 8 <= len) {
        uint64_t u = 0;
        for (int k = 0; k < 8; k++) u = (u << 8) | (uint64_t)buf[(*bpos)++];
        *out = (int64_t)u; return true;
    }
    return false;
}

static int s11_diff_cb(void *ud, const db_diff_entry *e) {
    S11DiffAcc *acc = (S11DiffAcc *)ud;
    if (!e || !e->name) return 0;
    if (e->kind != DB_DIFF_ROW_INSERT && e->kind != DB_DIFF_ROW_DELETE && e->kind != DB_DIFF_ROW_UPDATE) return 0;
    acc->entries++;
    if (strcmp(e->name, "accounts") != 0) return 0;
    if (e->rowid < 1 || e->rowid > N_ACCTS) { acc->decode_err++; return 0; }
    if (e->kind == DB_DIFF_ROW_DELETE) {
        acc->shadow_bal[e->rowid - 1] = 0;
        acc->shadow_ver[e->rowid - 1] = 0;
        return 0;
    }
    if (!e->new_bytes || e->new_len == 0) { acc->decode_err++; return 0; }
    uint64_t hlen = 0;
    size_t hpos = s11_read_varint(e->new_bytes, e->new_len, &hlen);
    if (hpos == 0 || hlen < hpos || hlen > e->new_len) { acc->decode_err++; return 0; }
    uint64_t st[8];
    int nst = 0;
    while (hpos < (size_t)hlen && nst < 8) {
        size_t n = s11_read_varint(e->new_bytes + hpos, (size_t)hlen - hpos, &st[nst]);
        if (n == 0) { acc->decode_err++; return 0; }
        hpos += n;
        nst++;
    }
    if (nst < 4) { acc->decode_err++; return 0; }
    /* accounts(id, grp, bal, ver, tag, payload) */
    size_t bpos = (size_t)hlen;
    int64_t c0 = 0, c1 = 0, bal = 0, ver = 0;
    if (!s11_decode_i64_col(e->new_bytes, e->new_len, &bpos, st[0], &c0) ||
        !s11_decode_i64_col(e->new_bytes, e->new_len, &bpos, st[1], &c1) ||
        !s11_decode_i64_col(e->new_bytes, e->new_len, &bpos, st[2], &bal) ||
        !s11_decode_i64_col(e->new_bytes, e->new_len, &bpos, st[3], &ver)) {
        acc->decode_err++;
        return 0;
    }
    acc->shadow_bal[e->rowid - 1] = bal;
    acc->shadow_ver[e->rowid - 1] = ver;
    return 0;
}

static void *s11_worker_thread(void *argp) {
    S11ThreadArg *a = (S11ThreadArg *)argp;
    Rng rng = { a->seed };
    db_worker *w = db_worker_create(0);
    if (!w) { a->errors++; snprintf(a->first_err, sizeof(a->first_err), "db_worker_create failed"); return NULL; }

    if (!a->is_ivm_reader) {
        db_conn *c = NULL;
        if (db_conn_open(a->eng, w, &c) != DB_OK || !c) {
            db_worker_destroy(w);
            a->errors++; snprintf(a->first_err, sizeof(a->first_err), "db_conn_open failed");
            return NULL;
        }
        uint64_t lseq = 0;
        while (!atomic_load_explicit(a->stop, memory_order_acquire)) {
            int rc = db_begin(c, DB_READ_WRITE);
            if (rc != DB_OK) { a->conflicts++; continue; }
            int from_id = 1 + (int)rng_range(&rng, N_ACCTS);
            int to_id = 1 + (int)rng_range(&rng, N_ACCTS);
            if (to_id == from_id) to_id = (from_id % N_ACCTS) + 1;
            int amt = 1 + (int)rng_range(&rng, 50);
            char sql[256];
            snprintf(sql, sizeof(sql),
                     "UPDATE accounts SET bal = bal - %d, ver = ver + 1 WHERE id = %d;"
                     "UPDATE accounts SET bal = bal + %d, ver = ver + 1 WHERE id = %d;",
                     amt, from_id, amt, to_id);
            char *err = NULL;
            rc = db_exec(c, sql, &err);
            if (err) sqlite3_free(err);
            if (rc == DB_OK) {
                if ((++lseq % 4) == 0) {
                    int kid = 1 + (int)rng_range(&rng, KV_MAX_KEY);
                    snprintf(sql, sizeof(sql),
                             "INSERT OR REPLACE INTO kv_churn(id, v, seq, chk, data) VALUES (%d, %d, %" PRIu64 ", 0, X'01020304');",
                             kid, amt, lseq);
                    rc = db_exec(c, sql, &err);
                    if (err) sqlite3_free(err);
                }
            }
            if (rc == DB_OK) {
                rc = db_commit(c);
            }
            if (rc == DB_OK) {
                a->commits++;
            } else {
                db_rollback(c);
                a->conflicts++;
            }
        }
        db_conn_close(c);
        db_worker_destroy(w);
        return NULL;
    }

    /* Concurrent Pinned-Root IVM Reader: maintains shadow accounts[] purely from `db_engine_diff_pins`! */
    int64_t shadow_bal[N_ACCTS];
    int64_t shadow_ver[N_ACCTS];
    memset(shadow_bal, 0, sizeof(shadow_bal));
    memset(shadow_ver, 0, sizeof(shadow_ver));

    db_root_pin *pin_prev = NULL;
    if (db_engine_pin_current_root(a->eng, &pin_prev) != DB_OK || !pin_prev) {
        a->errors++; snprintf(a->first_err, sizeof(a->first_err), "initial pin failed");
        db_worker_destroy(w);
        return NULL;
    }
    uint64_t prev_txid = db_root_pin_txid(pin_prev);
    uint64_t prev_lin  = db_root_pin_lineage(pin_prev);

    /* Hydrate initial shadow state on pin_prev */
    db_conn *c_init = NULL;
    if (db_conn_open_pinned(a->eng, w, pin_prev, &c_init) != DB_OK || !c_init) {
        a->errors++; snprintf(a->first_err, sizeof(a->first_err), "open_pinned init failed");
        db_root_pin_release(pin_prev);
        db_worker_destroy(w);
        return NULL;
    }
    db_stmt *st = NULL;
    if (db_prepare(c_init, "SELECT id, bal, ver FROM accounts ORDER BY id;", -1, &st, NULL) == DB_OK) {
        while (db_step_blocking(st) == DB_ROW) {
            int64_t id = db_column_int64(st, 0);
            if (id >= 1 && id <= N_ACCTS) {
                shadow_bal[id - 1] = db_column_int64(st, 1);
                shadow_ver[id - 1] = db_column_int64(st, 2);
            }
        }
        db_finalize(st);
    }
    db_conn_close(c_init);

    while (!atomic_load_explicit(a->stop, memory_order_acquire)) {
        db_root_pin *pin_curr = NULL;
        if (db_engine_pin_current_root(a->eng, &pin_curr) != DB_OK || !pin_curr) {
            a->errors++; snprintf(a->first_err, sizeof(a->first_err), "pin_curr failed");
            break;
        }
        uint64_t curr_txid = db_root_pin_txid(pin_curr);
        uint64_t curr_lin  = db_root_pin_lineage(pin_curr);
        if (curr_lin != prev_lin || curr_txid < prev_txid) {
            a->errors++;
            snprintf(a->first_err, sizeof(a->first_err), "monotonicity/lineage violation: %" PRIu64 "/%" PRIu64 " -> %" PRIu64 "/%" PRIu64,
                     prev_lin, prev_txid, curr_lin, curr_txid);
            db_root_pin_release(pin_curr);
            break;
        }

        S11DiffAcc acc = { shadow_bal, shadow_ver, 0, 0 };
        db_diff_stats dst;
        memset(&dst, 0, sizeof(dst));
        int drc = db_engine_diff_pins(a->eng, pin_prev, pin_curr, DB_DIFF_DEFAULT, s11_diff_cb, &acc, &dst);
        if (drc != DB_OK || acc.decode_err > 0) {
            a->errors++;
            snprintf(a->first_err, sizeof(a->first_err), "diff_pins rc=%d decode_err=%d", drc, acc.decode_err);
            db_root_pin_release(pin_curr);
            break;
        }
        a->diff_entries += acc.entries;

        /* Verify shadow_bal conservation & exact row-by-row match with conn_curr! */
        int64_t shadow_sum = 0;
        for (int i = 0; i < N_ACCTS; i++) shadow_sum += shadow_bal[i];
        if (shadow_sum != TOTAL_BAL) {
            a->errors++;
            snprintf(a->first_err, sizeof(a->first_err), "IVM shadow conservation fail: %" PRId64 " != %" PRId64,
                     shadow_sum, TOTAL_BAL);
            db_root_pin_release(pin_curr);
            break;
        }

        db_conn *c_prev = NULL, *c_curr = NULL;
        if (db_conn_open_pinned(a->eng, w, pin_prev, &c_prev) != DB_OK ||
            db_conn_open_pinned(a->eng, w, pin_curr, &c_curr) != DB_OK) {
            a->errors++; snprintf(a->first_err, sizeof(a->first_err), "open_pinned prev/curr failed");
            if (c_prev) db_conn_close(c_prev);
            if (c_curr) db_conn_close(c_curr);
            db_root_pin_release(pin_curr);
            break;
        }

        int64_t sb_prev = 0;
        if (db_query_i64_coop(w, c_prev, "SELECT SUM(bal) FROM accounts;", &sb_prev, NULL) != DB_OK ||
            sb_prev != TOTAL_BAL) {
            a->errors++;
            snprintf(a->first_err, sizeof(a->first_err), "pin_prev SUM(bal)=%" PRId64 " != %" PRId64, sb_prev, TOTAL_BAL);
        }

        db_stmt *cst = NULL;
        if (a->errors == 0 &&
            db_prepare(c_curr, "SELECT id, bal, ver FROM accounts ORDER BY id;", -1, &cst, NULL) == DB_OK) {
            int seen = 0;
            while (db_step_blocking(cst) == DB_ROW) {
                int64_t id = db_column_int64(cst, 0);
                int64_t bal = db_column_int64(cst, 1);
                int64_t ver = db_column_int64(cst, 2);
                if (id < 1 || id > N_ACCTS || shadow_bal[id - 1] != bal || shadow_ver[id - 1] != ver) {
                    a->errors++;
                    snprintf(a->first_err, sizeof(a->first_err),
                             "IVM shadow mismatch id=%" PRId64 " shadow=(%" PRId64 ",%" PRId64 ") actual=(%" PRId64 ",%" PRId64 ")",
                             id, shadow_bal[id - 1], shadow_ver[id - 1], bal, ver);
                    break;
                }
                seen++;
            }
            db_finalize(cst);
            if (a->errors == 0 && seen != N_ACCTS) {
                a->errors++;
                snprintf(a->first_err, sizeof(a->first_err), "expected %d accounts, saw %d", N_ACCTS, seen);
            }
        }

        db_conn_close(c_prev);
        db_conn_close(c_curr);
        db_root_pin_release(pin_prev);
        pin_prev = pin_curr;
        prev_txid = curr_txid;
        prev_lin = curr_lin;
        a->ivm_steps++;
        if (a->errors > 0) {
            atomic_store(a->stop, 1);
            break;
        }
        sleep_us(200);
    }

    db_root_pin_release(pin_prev);
    db_worker_destroy(w);
    return NULL;
}

static int scenario11_concurrent_ivm_pin_diff(void) {
    char path[256];
    snprintf(path, sizeof(path), "/tmp/fuzz_conc_s11_%ld.db", (long)getpid());
    if (init_fuzz_db(path, 1) != 0) return -1;

    db_engine *eng = NULL;
    if (db_engine_open(path, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, &eng) != DB_OK || !eng) {
        fprintf(stderr, "  [FAIL] S11 db_engine_open failed\n");
        unlink_db_files(path);
        return -1;
    }

    _Atomic int stop = 0;
    S11ThreadArg args[5];
    pthread_t th[5];
    memset(args, 0, sizeof(args));
    for (int i = 0; i < 5; i++) {
        args[i].eng = eng;
        args[i].tid = i;
        args[i].is_ivm_reader = (i >= 3) ? 1 : 0;
        args[i].stop = &stop;
        args[i].seed = g_seed ^ ((uint64_t)(i + 111) * 0x9E3779B97F4A7C15ULL);
        pthread_create(&th[i], NULL, s11_worker_thread, &args[i]);
    }

    uint64_t t0 = now_ns();
    uint64_t dur = (uint64_t)(g_quick ? 1 : (g_duration_sec > 3 ? 3 : g_duration_sec)) * 1000000000ULL;
    while (!atomic_load(&stop) && (now_ns() - t0) < dur) sleep_us(25000);
    atomic_store(&stop, 1);
    for (int i = 0; i < 5; i++) pthread_join(th[i], NULL);

    int ok = 1;
    uint64_t tot_c = 0, tot_cf = 0, tot_ivm = 0, tot_ent = 0;
    for (int i = 0; i < 5; i++) {
        tot_c   += args[i].commits;
        tot_cf  += args[i].conflicts;
        tot_ivm += args[i].ivm_steps;
        tot_ent += args[i].diff_entries;
        if (args[i].errors > 0) {
            fprintf(stderr, "  [FAIL] S11 thread %d err: %s\n", i, args[i].first_err);
            ok = 0;
        }
    }

    db_stats st;
    if (ok && (db_engine_stats(eng, &st) != DB_OK || st.active_snapshots != 0)) {
        fprintf(stderr, "  [FAIL] S11 leaked active_snapshots=%" PRIu64 "\n", st.active_snapshots);
        ok = 0;
    }

    db_engine_close(eng);

    if (ok) {
        sqlite3 *re = NULL;
        char errbuf[256];
        if (sqlite3_open(path, &re) != SQLITE_OK || check_integrity(re, false, errbuf, sizeof(errbuf)) != 0) {
            fprintf(stderr, "  [FAIL] S11 post-close integrity failed: %s\n", re ? errbuf : "open failed");
            ok = 0;
        }
        if (re) sqlite3_close(re);
    }

    if (ok) {
        printf("  [PASS] Scenario 11 (Concurrent Pinned-Root IVM Diff + Shadow Conservation): "
               "commits=%" PRIu64 " conflicts=%" PRIu64 " ivm_steps=%" PRIu64 " diff_entries=%" PRIu64 " leaked_pins=0\n",
               tot_c, tot_cf, tot_ivm, tot_ent);
    }
    unlink_db_files(path);
    return ok ? 0 : -1;
}

/* =========================================================================
 * Main Entry Point
 * ========================================================================= */

static void run_scenario(int id, int (*fn)(void)) {
    if (g_only_scenario != 0 && g_only_scenario != id) return;
    if (fn() == 0) g_passed++;
    else g_failed++;
}

int main(int argc, char **argv) {
    signal(SIGPIPE, SIG_IGN);
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--seed") == 0 && i + 1 < argc) {
            const char *s = argv[++i];
            if (strcmp(s, "random") == 0) {
                g_seed = (uint64_t)time(NULL) ^ ((uint64_t)getpid() << 32) ^ now_ns();
            } else {
                g_seed = strtoull(s, NULL, 0);
            }
        } else if (strcmp(argv[i], "--duration") == 0 && i + 1 < argc) {
            g_duration_sec = atoi(argv[++i]);
            if (g_duration_sec < 1) g_duration_sec = 1;
        } else if (strcmp(argv[i], "--quick") == 0) {
            g_quick = 1;
            g_duration_sec = 1;
        } else if (strcmp(argv[i], "--single-proc") == 0) {
            g_single_proc = 1;
        } else if (strcmp(argv[i], "--scenario") == 0 && i + 1 < argc) {
            g_only_scenario = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--verbose") == 0) {
            g_verbose = 1;
        } else {
            fprintf(stderr, "Usage: %s [--seed N|random] [--duration SEC] [--quick] [--single-proc] [--scenario 1..11] [--verbose]\n", argv[0]);
            return 2;
        }
    }

    printf("=== Concurrent On-Disk MVCC Fuzz Suite (seed=0x%016" PRIx64 ", dur=%ds%s%s) ===\n",
           g_seed, g_duration_sec, g_quick ? ", quick" : "", g_single_proc ? ", single-proc" : "");
    fflush(stdout);

    run_scenario(1, scenario1_multithread_shared);
    run_scenario(2, scenario2_db_api_stats_and_privatecache);
    if (!g_single_proc) {
        run_scenario(3, scenario3_multiprocess_fuzz);
        run_scenario(4, scenario4_db_size_and_recycling);
        run_scenario(5, scenario5_sigkill_and_ddl_chaos);
    }
    run_scenario(6, scenario6_rss_and_ebr_soak);
    if (!g_single_proc) {
        run_scenario(7, scenario7_mixed_sync_backup_interrupt_ddl);
        run_scenario(8, scenario8_overflow_tiny_cache_and_shm_exhaust);
    }
    run_scenario(9, scenario9_object_store_multinode_fuzz);
    run_scenario(10, scenario10_chained_power_loss_concurrent);
    run_scenario(11, scenario11_concurrent_ivm_pin_diff);

    db_engine_reclaim_epoch();
    db_engine_reclaim_epoch();
    printf("\nConcurrent On-Disk Fuzz Summary: %d passed, %d failed (peak RSS: %.2f MiB)\n",
           g_passed, g_failed, (double)get_peak_rss_bytes() / (1024.0 * 1024.0));
    return g_failed == 0 ? 0 : 1;
}
