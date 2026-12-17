/*
 * bench_mvcc.c — Native Multi-Threaded Stress, Correctness, Sanitizer &
 *                Benchmark Suite for Lang-maker MVCC SQLite.
 *
 * Usage:
 *   ./build/bench_mvcc                # Run all 9 correctness & stress tests
 *   ./build/bench_mvcc --test         # Run all 9 correctness & stress tests
 *   ./build/bench_mvcc --bench        # Run read-scaling & group-commit benchmarks
 *   ./build/bench_mvcc --all          # Run tests followed by benchmarks
 *   ./build/bench_mvcc --quick        # Lighter iteration counts (ideal for TSan/ASan)
 */

#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <inttypes.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "mvcc_sqlite.h"

/* =========================================================================
 * Global Config & Test Harness Counters
 * ========================================================================= */

static int g_quick = 0;
static int g_tests_passed = 0;
static int g_tests_failed = 0;

static const char *db_rc_name(int rc) {
    switch (rc) {
        case DB_OK:         return "DB_OK";
        case DB_ERROR:      return "DB_ERROR";
        case DB_NOMEM:      return "DB_NOMEM";
        case DB_READONLY:   return "DB_READONLY";
        case DB_CORRUPT:    return "DB_CORRUPT";
        case DB_CANTOPEN:   return "DB_CANTOPEN";
        case DB_CONSTRAINT: return "DB_CONSTRAINT";
        case DB_MISUSE:     return "DB_MISUSE";
        case DB_ROW:        return "DB_ROW";
        case DB_DONE:       return "DB_DONE";
        case DB_YIELD:      return "DB_YIELD";
        case DB_CONFLICT:   return "DB_CONFLICT";
        default:            return "DB_UNKNOWN";
    }
}

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static uint64_t rng_next(uint64_t *state) {
    uint64_t x = *state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    *state = x;
    return x * 2685821657736338717ULL;
}

static void unlink_db_files(const char *path) {
    if (!path || !path[0]) return;
    (void)unlink(path);
    char sidecar[512];
    snprintf(sidecar, sizeof(sidecar), "%s-wal", path);
    (void)unlink(sidecar);
    snprintf(sidecar, sizeof(sidecar), "%s-shm", path);
    (void)unlink(sidecar);
}

/* =========================================================================
 * Portable Custom Barrier (macOS lacks pthread_barrier_t)
 * ========================================================================= */

typedef struct {
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    unsigned        threshold;
    unsigned        waiting;
    unsigned        generation;
} mvcc_barrier_t;

static void mvcc_barrier_init(mvcc_barrier_t *b, unsigned count) {
    pthread_mutex_init(&b->mu, NULL);
    pthread_cond_init(&b->cv, NULL);
    b->threshold  = count;
    b->waiting    = 0;
    b->generation = 0;
}

static void mvcc_barrier_wait(mvcc_barrier_t *b) {
    pthread_mutex_lock(&b->mu);
    unsigned gen = b->generation;
    b->waiting++;
    if (b->waiting >= b->threshold) {
        b->generation++;
        b->waiting = 0;
        pthread_cond_broadcast(&b->cv);
    } else {
        while (gen == b->generation) {
            pthread_cond_wait(&b->cv, &b->mu);
        }
    }
    pthread_mutex_unlock(&b->mu);
}

static void mvcc_barrier_destroy(mvcc_barrier_t *b) {
    pthread_cond_destroy(&b->cv);
    pthread_mutex_destroy(&b->mu);
}

/* =========================================================================
 * SQL Convenience Helpers
 * ========================================================================= */

static int exec_sql_quiet(db_conn *conn, const char *sql) {
    char *err = NULL;
    int rc = db_exec(conn, sql, &err);
    if (err) sqlite3_free(err);
    return rc;
}

static int exec_sql(db_conn *conn, const char *sql, const char *ctx) {
    char *err = NULL;
    int rc = db_exec(conn, sql, &err);
    if (rc != DB_OK) {
        fprintf(stderr, "  [ERR] %s: sql=\"%s\" rc=%d (%s) errmsg=\"%s\"\n",
                ctx, sql, rc, db_rc_name(rc), err ? err : db_errmsg(conn));
    }
    if (err) sqlite3_free(err);
    return rc;
}

static int query_i64(db_conn *conn, const char *sql, int64_t *out) {
    db_stmt *st = NULL;
    int rc = db_prepare(conn, sql, -1, &st, NULL);
    if (rc != DB_OK) return rc;
    rc = db_step_blocking(st);
    if (rc == DB_ROW) {
        *out = db_column_int64(st, 0);
        int rc2 = db_step_blocking(st);
        db_finalize(st);
        return (rc2 == DB_DONE || rc2 == DB_ROW) ? DB_OK : rc2;
    }
    db_finalize(st);
    return (rc == DB_DONE) ? DB_ERROR : rc;
}

static int query_2_i64(db_conn *conn, const char *sql, int64_t *out0, int64_t *out1) {
    db_stmt *st = NULL;
    int rc = db_prepare(conn, sql, -1, &st, NULL);
    if (rc != DB_OK) return rc;
    rc = db_step_blocking(st);
    if (rc == DB_ROW) {
        *out0 = db_column_int64(st, 0);
        *out1 = db_column_int64(st, 1);
        int rc2 = db_step_blocking(st);
        db_finalize(st);
        return (rc2 == DB_DONE || rc2 == DB_ROW) ? DB_OK : rc2;
    }
    db_finalize(st);
    return (rc == DB_DONE) ? DB_ERROR : rc;
}

#define TEST_FAIL(msg, ...) do {                                            \
    fprintf(stderr, "  [DETAIL] %s:%d: " msg "\n",                          \
            __func__, __LINE__, ##__VA_ARGS__);                             \
    ok = 0;                                                                 \
    goto cleanup;                                                           \
} while (0)

#define REQUIRE(cond, msg, ...) do {                                        \
    if (!(cond)) {                                                          \
        TEST_FAIL(msg, ##__VA_ARGS__);                                      \
    }                                                                       \
} while (0)

/* =========================================================================
 * Test 1: Parallel Wait-Free Readers vs Active Writer
 * ========================================================================= */

typedef struct {
    db_engine       *eng;
    mvcc_barrier_t  *barrier;
    _Atomic int     *writer_done;
    int              tid;
    int              n_rows;
    int64_t          expected_sum;
    uint64_t         snapshots_checked;
    uint64_t         point_lookups;
    uint64_t         read_conflicts;
    uint64_t         torn_snapshots;
    int              err;
    char             err_msg[160];
} t1_reader_arg;

typedef struct {
    db_engine       *eng;
    mvcc_barrier_t  *barrier;
    _Atomic int     *writer_done;
    int              n_rows;
    int              n_transfers;
    int              commits_done;
    int              err;
    char             err_msg[160];
} t1_writer_arg;

static void *t1_reader_fn(void *p) {
    t1_reader_arg *a = (t1_reader_arg *)p;
    db_worker *w = db_worker_create(1000000U);
    db_conn *conn = NULL;
    db_stmt *st_agg = NULL;
    db_stmt *st_pt = NULL;

    if (!w) {
        a->err = 1;
        snprintf(a->err_msg, sizeof(a->err_msg), "reader %d: db_worker_create failed", a->tid);
        mvcc_barrier_wait(a->barrier);
        return NULL;
    }
    int rc = db_conn_open(a->eng, w, &conn);
    if (rc != DB_OK) {
        a->err = 1;
        snprintf(a->err_msg, sizeof(a->err_msg), "reader %d: db_conn_open rc=%d", a->tid, rc);
        mvcc_barrier_wait(a->barrier);
        goto done;
    }
    rc = db_prepare(conn, "SELECT COUNT(*), SUM(bal) FROM accounts", -1, &st_agg, NULL);
    if (rc != DB_OK) {
        a->err = 1;
        snprintf(a->err_msg, sizeof(a->err_msg), "reader %d: prepare agg rc=%d", a->tid, rc);
        mvcc_barrier_wait(a->barrier);
        goto done;
    }
    rc = db_prepare(conn, "SELECT bal FROM accounts WHERE id = ?", -1, &st_pt, NULL);
    if (rc != DB_OK) {
        a->err = 1;
        snprintf(a->err_msg, sizeof(a->err_msg), "reader %d: prepare point rc=%d", a->tid, rc);
        mvcc_barrier_wait(a->barrier);
        goto done;
    }

    mvcc_barrier_wait(a->barrier);

    uint64_t rng = 0x9e3779b97f4a7c15ULL ^ (uint64_t)(a->tid + 1) * 0xbf58476d1ce4e5b9ULL;
    while (!atomic_load_explicit(a->writer_done, memory_order_acquire) ||
           a->snapshots_checked < 12) {
        rc = db_begin(conn, DB_READ_ONLY);
        if (rc != DB_OK) {
            if (rc == DB_CONFLICT) a->read_conflicts++;
            a->err = 1;
            snprintf(a->err_msg, sizeof(a->err_msg),
                     "reader %d: db_begin(READ_ONLY) failed rc=%d (%s)",
                     a->tid, rc, db_rc_name(rc));
            break;
        }

        rc = db_step_blocking(st_agg);
        if (rc != DB_ROW) {
            if (rc == DB_CONFLICT) a->read_conflicts++;
            a->err = 1;
            snprintf(a->err_msg, sizeof(a->err_msg),
                     "reader %d: agg step rc=%d (%s)", a->tid, rc, db_rc_name(rc));
            db_reset(st_agg);
            db_rollback(conn);
            break;
        }
        int64_t cnt = db_column_int64(st_agg, 0);
        int64_t sum = db_column_int64(st_agg, 1);
        int rc_end = db_step_blocking(st_agg);
        db_reset(st_agg);

        if (rc_end != DB_DONE) {
            a->err = 1;
            snprintf(a->err_msg, sizeof(a->err_msg),
                     "reader %d: agg expected DB_DONE, got %d", a->tid, rc_end);
            db_rollback(conn);
            break;
        }
        if (cnt != a->n_rows || sum != a->expected_sum) {
            a->torn_snapshots++;
            a->err = 1;
            snprintf(a->err_msg, sizeof(a->err_msg),
                     "reader %d: TORN SNAPSHOT cnt=%" PRId64 " sum=%" PRId64 " (expected %d, %" PRId64 ")",
                     a->tid, cnt, sum, a->n_rows, a->expected_sum);
            db_rollback(conn);
            break;
        }
        a->snapshots_checked++;

        /* Perform 2 point lookups inside the same immutable read snapshot */
        for (int k = 0; k < 2; k++) {
            int64_t id = 1 + (int64_t)(rng_next(&rng) % (uint64_t)a->n_rows);
            db_bind_int64(st_pt, 1, id);
            rc = db_step_blocking(st_pt);
            if (rc != DB_ROW) {
                a->err = 1;
                snprintf(a->err_msg, sizeof(a->err_msg),
                         "reader %d: point lookup id=%" PRId64 " rc=%d", a->tid, id, rc);
                db_reset(st_pt);
                break;
            }
            int64_t bal = db_column_int64(st_pt, 0);
            db_reset(st_pt);
            if (bal < 0 || bal > a->expected_sum) {
                a->err = 1;
                snprintf(a->err_msg, sizeof(a->err_msg),
                         "reader %d: invalid bal=%" PRId64 " for id=%" PRId64, a->tid, bal, id);
                break;
            }
            a->point_lookups++;
        }
        if (a->err) {
            db_rollback(conn);
            break;
        }

        rc = db_commit(conn);
        if (rc != DB_OK) {
            if (rc == DB_CONFLICT) a->read_conflicts++;
            a->err = 1;
            snprintf(a->err_msg, sizeof(a->err_msg),
                     "reader %d: db_commit(READ_ONLY) rc=%d (%s)",
                     a->tid, rc, db_rc_name(rc));
            break;
        }
    }

done:
    if (st_pt)  db_finalize(st_pt);
    if (st_agg) db_finalize(st_agg);
    if (conn)   db_conn_close(conn);
    if (w)      db_worker_destroy(w);
    return NULL;
}

static void *t1_writer_fn(void *p) {
    t1_writer_arg *a = (t1_writer_arg *)p;
    db_worker *w = db_worker_create(1000000U);
    db_conn *conn = NULL;
    db_stmt *st_get = NULL;
    db_stmt *st_upd = NULL;

    if (!w) {
        a->err = 1;
        snprintf(a->err_msg, sizeof(a->err_msg), "writer: db_worker_create failed");
        mvcc_barrier_wait(a->barrier);
        atomic_store_explicit(a->writer_done, 1, memory_order_release);
        return NULL;
    }
    int rc = db_conn_open(a->eng, w, &conn);
    if (rc != DB_OK) {
        a->err = 1;
        snprintf(a->err_msg, sizeof(a->err_msg), "writer: db_conn_open rc=%d", rc);
        mvcc_barrier_wait(a->barrier);
        atomic_store_explicit(a->writer_done, 1, memory_order_release);
        goto done;
    }
    rc = db_prepare(conn, "SELECT bal FROM accounts WHERE id = ?", -1, &st_get, NULL);
    if (rc != DB_OK) {
        a->err = 1;
        snprintf(a->err_msg, sizeof(a->err_msg), "writer: prepare select rc=%d", rc);
        mvcc_barrier_wait(a->barrier);
        atomic_store_explicit(a->writer_done, 1, memory_order_release);
        goto done;
    }
    rc = db_prepare(conn, "UPDATE accounts SET bal = ? WHERE id = ?", -1, &st_upd, NULL);
    if (rc != DB_OK) {
        a->err = 1;
        snprintf(a->err_msg, sizeof(a->err_msg), "writer: prepare update rc=%d", rc);
        mvcc_barrier_wait(a->barrier);
        atomic_store_explicit(a->writer_done, 1, memory_order_release);
        goto done;
    }

    mvcc_barrier_wait(a->barrier);

    uint64_t rng = 0x123456789abcdef1ULL;
    for (int i = 0; i < a->n_transfers; i++) {
        int64_t id_a = 1 + (int64_t)(rng_next(&rng) % (uint64_t)a->n_rows);
        int64_t step = 1 + (int64_t)(rng_next(&rng) % (uint64_t)(a->n_rows - 1));
        int64_t id_b = 1 + ((id_a - 1 + step) % a->n_rows);

        rc = db_begin(conn, DB_READ_WRITE);
        if (rc != DB_OK) {
            a->err = 1;
            snprintf(a->err_msg, sizeof(a->err_msg), "writer: begin rc=%d", rc);
            break;
        }

        int64_t bal_a = 0, bal_b = 0;
        db_bind_int64(st_get, 1, id_a);
        rc = db_step_blocking(st_get);
        if (rc != DB_ROW) {
            a->err = 1;
            snprintf(a->err_msg, sizeof(a->err_msg), "writer: select a rc=%d", rc);
            db_reset(st_get);
            db_rollback(conn);
            break;
        }
        bal_a = db_column_int64(st_get, 0);
        db_reset(st_get);

        db_bind_int64(st_get, 1, id_b);
        rc = db_step_blocking(st_get);
        if (rc != DB_ROW) {
            a->err = 1;
            snprintf(a->err_msg, sizeof(a->err_msg), "writer: select b rc=%d", rc);
            db_reset(st_get);
            db_rollback(conn);
            break;
        }
        bal_b = db_column_int64(st_get, 0);
        db_reset(st_get);

        db_bind_int64(st_upd, 1, bal_a - 10);
        db_bind_int64(st_upd, 2, id_a);
        rc = db_step_blocking(st_upd);
        db_reset(st_upd);
        if (rc != DB_DONE) {
            a->err = 1;
            snprintf(a->err_msg, sizeof(a->err_msg), "writer: update a rc=%d", rc);
            db_rollback(conn);
            break;
        }

        db_bind_int64(st_upd, 1, bal_b + 10);
        db_bind_int64(st_upd, 2, id_b);
        rc = db_step_blocking(st_upd);
        db_reset(st_upd);
        if (rc != DB_DONE) {
            a->err = 1;
            snprintf(a->err_msg, sizeof(a->err_msg), "writer: update b rc=%d", rc);
            db_rollback(conn);
            break;
        }

        rc = db_commit(conn);
        if (rc != DB_OK) {
            a->err = 1;
            snprintf(a->err_msg, sizeof(a->err_msg),
                     "writer: commit #%d failed rc=%d (%s)", i, rc, db_rc_name(rc));
            break;
        }
        a->commits_done++;
    }

    atomic_store_explicit(a->writer_done, 1, memory_order_release);

done:
    if (st_upd) db_finalize(st_upd);
    if (st_get) db_finalize(st_get);
    if (conn)   db_conn_close(conn);
    if (w)      db_worker_destroy(w);
    return NULL;
}

static int test_parallel_readers_vs_writer(void) {
    int ok = 1;
    db_engine *eng = NULL;
    db_worker *w = NULL;
    db_conn *setup = NULL;
    db_stmt *ins = NULL;
    mvcc_barrier_t barrier;
    int barrier_init = 0;

    const int n_rows = 200;
    const int64_t init_bal = 1000;
    const int64_t expected_sum = (int64_t)n_rows * init_bal;
    const int n_transfers = g_quick ? 40 : 80;

    REQUIRE(db_engine_open(":memory:",
                           SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_MEMORY,
                           &eng) == DB_OK, "db_engine_open failed");
    w = db_worker_create(1000000U);
    REQUIRE(w != NULL, "db_worker_create failed");
    REQUIRE(db_conn_open(eng, w, &setup) == DB_OK, "db_conn_open failed");
    REQUIRE(exec_sql(setup,
                     "CREATE TABLE accounts(id INTEGER PRIMARY KEY, bal INTEGER, note TEXT)",
                     "t1_create") == DB_OK, "CREATE TABLE accounts failed");

    REQUIRE(db_prepare(setup, "INSERT INTO accounts VALUES (?, ?, ?)", -1, &ins, NULL) == DB_OK,
            "prepare insert failed");
    /* Seed in batches of 50 so every commit stays compact */
    for (int base = 0; base < n_rows; base += 50) {
        REQUIRE(db_begin(setup, DB_READ_WRITE) == DB_OK, "seed begin failed");
        for (int i = base + 1; i <= base + 50 && i <= n_rows; i++) {
            char note[32];
            snprintf(note, sizeof(note), "acct-%d", i);
            REQUIRE(db_bind_int64(ins, 1, i) == DB_OK, "bind id");
            REQUIRE(db_bind_int64(ins, 2, init_bal) == DB_OK, "bind bal");
            REQUIRE(db_bind_text(ins, 3, note, -1) == DB_OK, "bind note");
            REQUIRE(db_step_blocking(ins) == DB_DONE, "seed step");
            db_reset(ins);
        }
        REQUIRE(db_commit(setup) == DB_OK, "seed commit failed");
    }
    db_finalize(ins);
    ins = NULL;

    _Atomic int writer_done = 0;
    mvcc_barrier_init(&barrier, 5);
    barrier_init = 1;

    pthread_t r_th[4], w_th;
    t1_reader_arg r_args[4];
    t1_writer_arg w_arg;
    memset(r_args, 0, sizeof(r_args));
    memset(&w_arg, 0, sizeof(w_arg));

    for (int i = 0; i < 4; i++) {
        r_args[i].eng = eng;
        r_args[i].barrier = &barrier;
        r_args[i].writer_done = &writer_done;
        r_args[i].tid = i;
        r_args[i].n_rows = n_rows;
        r_args[i].expected_sum = expected_sum;
        REQUIRE(pthread_create(&r_th[i], NULL, t1_reader_fn, &r_args[i]) == 0,
                "pthread_create reader failed");
    }
    w_arg.eng = eng;
    w_arg.barrier = &barrier;
    w_arg.writer_done = &writer_done;
    w_arg.n_rows = n_rows;
    w_arg.n_transfers = n_transfers;
    REQUIRE(pthread_create(&w_th, NULL, t1_writer_fn, &w_arg) == 0,
            "pthread_create writer failed");

    pthread_join(w_th, NULL);
    uint64_t total_snaps = 0, total_pts = 0, total_conflicts = 0, total_torn = 0;
    for (int i = 0; i < 4; i++) {
        pthread_join(r_th[i], NULL);
        total_snaps += r_args[i].snapshots_checked;
        total_pts += r_args[i].point_lookups;
        total_conflicts += r_args[i].read_conflicts;
        total_torn += r_args[i].torn_snapshots;
    }

    REQUIRE(w_arg.err == 0, "writer error: %s", w_arg.err_msg);
    REQUIRE(w_arg.commits_done == n_transfers, "expected %d writer commits, got %d",
            n_transfers, w_arg.commits_done);
    for (int i = 0; i < 4; i++) {
        REQUIRE(r_args[i].err == 0, "reader %d error: %s", i, r_args[i].err_msg);
    }
    REQUIRE(total_torn == 0, "observed %" PRIu64 " torn snapshots", total_torn);
    REQUIRE(total_conflicts == 0, "observed %" PRIu64 " read-only conflicts", total_conflicts);
    REQUIRE(total_snaps >= 48, "too few reader snapshots: %" PRIu64, total_snaps);

    int64_t final_cnt = 0, final_sum = 0;
    REQUIRE(query_2_i64(setup, "SELECT COUNT(*), SUM(bal) FROM accounts",
                        &final_cnt, &final_sum) == DB_OK, "final verify query failed");
    REQUIRE(final_cnt == n_rows && final_sum == expected_sum,
            "final invariant violated: cnt=%" PRId64 " sum=%" PRId64, final_cnt, final_sum);

    printf("  [PASS] test_parallel_readers_vs_writer "
           "(4 readers: %" PRIu64 " snapshots, %" PRIu64 " point lookups, 0 torn, 0 conflicts vs %d writes)\n",
           total_snaps, total_pts, w_arg.commits_done);

cleanup:
    if (barrier_init) mvcc_barrier_destroy(&barrier);
    if (ins)   db_finalize(ins);
    if (setup) db_conn_close(setup);
    if (w)     db_worker_destroy(w);
    if (eng)   db_engine_close(eng);
    db_engine_reclaim_epoch();
    if (!ok) printf("  [FAIL] test_parallel_readers_vs_writer\n");
    return ok ? 0 : -1;
}

/* =========================================================================
 * Test 2: Multi-Threaded R/W Bank Transfers with SSI
 * ========================================================================= */

typedef struct {
    db_engine      *eng;
    mvcc_barrier_t *barrier;
    int             tid;
    int             n_accounts;
    int             n_transfers;
    int             committed;
    uint64_t        retries;
    int             err;
    char            err_msg[160];
} t2_worker_arg;

static void *t2_transfer_fn(void *p) {
    t2_worker_arg *a = (t2_worker_arg *)p;
    db_worker *w = db_worker_create(1000000U);
    db_conn *conn = NULL;
    db_stmt *st_get = NULL;
    db_stmt *st_upd = NULL;

    if (!w) {
        a->err = 1;
        snprintf(a->err_msg, sizeof(a->err_msg), "t%d: db_worker_create failed", a->tid);
        mvcc_barrier_wait(a->barrier);
        return NULL;
    }
    int rc = db_conn_open(a->eng, w, &conn);
    if (rc != DB_OK) {
        a->err = 1;
        snprintf(a->err_msg, sizeof(a->err_msg), "t%d: db_conn_open rc=%d", a->tid, rc);
        mvcc_barrier_wait(a->barrier);
        goto done;
    }
    rc = db_prepare(conn, "SELECT bal FROM bank WHERE id = ?", -1, &st_get, NULL);
    if (rc != DB_OK) {
        a->err = 1;
        snprintf(a->err_msg, sizeof(a->err_msg), "t%d: prepare get rc=%d", a->tid, rc);
        mvcc_barrier_wait(a->barrier);
        goto done;
    }
    rc = db_prepare(conn, "UPDATE bank SET bal = ? WHERE id = ?", -1, &st_upd, NULL);
    if (rc != DB_OK) {
        a->err = 1;
        snprintf(a->err_msg, sizeof(a->err_msg), "t%d: prepare upd rc=%d", a->tid, rc);
        mvcc_barrier_wait(a->barrier);
        goto done;
    }

    mvcc_barrier_wait(a->barrier);

    uint64_t rng = 0xa5a5a5a5deadbeefULL ^ ((uint64_t)(a->tid + 1) * 0x9e3779b97f4a7c15ULL);
    for (int i = 0; i < a->n_transfers; i++) {
        int64_t id_a = 1 + (int64_t)(rng_next(&rng) % (uint64_t)a->n_accounts);
        int64_t off  = 1 + (int64_t)(rng_next(&rng) % (uint64_t)(a->n_accounts - 1));
        int64_t id_b = 1 + ((id_a - 1 + off) % a->n_accounts);

        int attempts = 0;
        for (;;) {
            if (++attempts > 5000) {
                a->err = 1;
                snprintf(a->err_msg, sizeof(a->err_msg),
                         "t%d: exceeded max retries on transfer %d", a->tid, i);
                goto done;
            }
            rc = db_begin(conn, DB_READ_WRITE);
            if (rc != DB_OK) {
                a->err = 1;
                snprintf(a->err_msg, sizeof(a->err_msg), "t%d: begin rc=%d", a->tid, rc);
                goto done;
            }

            int64_t bal_a = 0, bal_b = 0;
            db_bind_int64(st_get, 1, id_a);
            rc = db_step_blocking(st_get);
            if (rc != DB_ROW) {
                db_reset(st_get);
                db_rollback(conn);
                a->err = 1;
                snprintf(a->err_msg, sizeof(a->err_msg), "t%d: get a rc=%d", a->tid, rc);
                goto done;
            }
            bal_a = db_column_int64(st_get, 0);
            db_reset(st_get);

            db_bind_int64(st_get, 1, id_b);
            rc = db_step_blocking(st_get);
            if (rc != DB_ROW) {
                db_reset(st_get);
                db_rollback(conn);
                a->err = 1;
                snprintf(a->err_msg, sizeof(a->err_msg), "t%d: get b rc=%d", a->tid, rc);
                goto done;
            }
            bal_b = db_column_int64(st_get, 0);
            db_reset(st_get);

            db_bind_int64(st_upd, 1, bal_a - 10);
            db_bind_int64(st_upd, 2, id_a);
            rc = db_step_blocking(st_upd);
            db_reset(st_upd);
            if (rc != DB_DONE) {
                db_rollback(conn);
                a->err = 1;
                snprintf(a->err_msg, sizeof(a->err_msg), "t%d: upd a rc=%d", a->tid, rc);
                goto done;
            }

            db_bind_int64(st_upd, 1, bal_b + 10);
            db_bind_int64(st_upd, 2, id_b);
            rc = db_step_blocking(st_upd);
            db_reset(st_upd);
            if (rc != DB_DONE) {
                db_rollback(conn);
                a->err = 1;
                snprintf(a->err_msg, sizeof(a->err_msg), "t%d: upd b rc=%d", a->tid, rc);
                goto done;
            }

            rc = db_commit(conn);
            if (rc == DB_OK) {
                a->committed++;
                break;
            }
            if (rc == DB_CONFLICT) {
                a->retries++;
                /* Contract: db_rollback after DB_CONFLICT is a safe no-op returning DB_OK */
                int rb_rc = db_rollback(conn);
                if (rb_rc != DB_OK) {
                    a->err = 1;
                    snprintf(a->err_msg, sizeof(a->err_msg),
                             "t%d: rollback after conflict rc=%d", a->tid, rb_rc);
                    goto done;
                }
                sched_yield();
                continue;
            }
            a->err = 1;
            snprintf(a->err_msg, sizeof(a->err_msg),
                     "t%d: unexpected commit rc=%d (%s)", a->tid, rc, db_rc_name(rc));
            goto done;
        }
    }

done:
    if (st_upd) db_finalize(st_upd);
    if (st_get) db_finalize(st_get);
    if (conn)   db_conn_close(conn);
    if (w)      db_worker_destroy(w);
    return NULL;
}

static int test_concurrent_rw_transfers(void) {
    int ok = 1;
    db_engine *eng = NULL;
    db_worker *w = NULL;
    db_conn *setup = NULL;
    mvcc_barrier_t barrier;
    int barrier_init = 0;

    const int n_accounts = 16;
    const int64_t expected_sum = 16000;
    const int n_per_thread = g_quick ? 25 : 40;
    const int expected_commits = 4 * n_per_thread;

    REQUIRE(db_engine_open(":memory:",
                           SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_MEMORY,
                           &eng) == DB_OK, "db_engine_open failed");
    w = db_worker_create(1000000U);
    REQUIRE(w != NULL, "db_worker_create failed");
    REQUIRE(db_conn_open(eng, w, &setup) == DB_OK, "db_conn_open failed");
    REQUIRE(exec_sql(setup, "CREATE TABLE bank(id INTEGER PRIMARY KEY, bal INTEGER)",
                     "t2_create") == DB_OK, "CREATE TABLE bank failed");
    REQUIRE(db_begin(setup, DB_READ_WRITE) == DB_OK, "seed begin");
    for (int i = 1; i <= n_accounts; i++) {
        char sql[96];
        snprintf(sql, sizeof(sql), "INSERT INTO bank VALUES (%d, 1000)", i);
        REQUIRE(exec_sql(setup, sql, "t2_seed") == DB_OK, "seed insert failed");
    }
    REQUIRE(db_commit(setup) == DB_OK, "seed commit failed");

    mvcc_barrier_init(&barrier, 4);
    barrier_init = 1;

    pthread_t th[4];
    t2_worker_arg args[4];
    memset(args, 0, sizeof(args));
    for (int i = 0; i < 4; i++) {
        args[i].eng = eng;
        args[i].barrier = &barrier;
        args[i].tid = i;
        args[i].n_accounts = n_accounts;
        args[i].n_transfers = n_per_thread;
        REQUIRE(pthread_create(&th[i], NULL, t2_transfer_fn, &args[i]) == 0,
                "pthread_create failed");
    }

    int total_committed = 0;
    uint64_t total_retries = 0;
    for (int i = 0; i < 4; i++) {
        pthread_join(th[i], NULL);
        total_committed += args[i].committed;
        total_retries += args[i].retries;
    }
    for (int i = 0; i < 4; i++) {
        REQUIRE(args[i].err == 0, "worker %d error: %s", i, args[i].err_msg);
    }

    int64_t final_sum = 0;
    REQUIRE(query_i64(setup, "SELECT SUM(bal) FROM bank", &final_sum) == DB_OK,
            "SUM(bal) failed");
    db_stats st;
    memset(&st, 0, sizeof(st));
    REQUIRE(db_engine_stats(eng, &st) == DB_OK, "db_engine_stats failed");

    REQUIRE(final_sum == expected_sum,
            "conservation violated: SUM(bal)=%" PRId64 " expected %" PRId64,
            final_sum, expected_sum);
    REQUIRE(total_committed == expected_commits,
            "committed=%d expected=%d", total_committed, expected_commits);
    REQUIRE(st.conflicts > 0,
            "expected real concurrent SSI conflicts > 0, got %" PRIu64 " (retries=%" PRIu64 ")",
            st.conflicts, total_retries);

    printf("  [PASS] test_concurrent_rw_transfers "
           "(%d/%d commits, SUM=%" PRId64 ", conflicts=%" PRIu64 ", retries=%" PRIu64 ")\n",
           total_committed, expected_commits, final_sum, st.conflicts, total_retries);

cleanup:
    if (barrier_init) mvcc_barrier_destroy(&barrier);
    if (setup) db_conn_close(setup);
    if (w)     db_worker_destroy(w);
    if (eng)   db_engine_close(eng);
    db_engine_reclaim_epoch();
    if (!ok) printf("  [FAIL] test_concurrent_rw_transfers\n");
    return ok ? 0 : -1;
}

/* =========================================================================
 * Test 3: Write-Skew & Phantom Range SSI
 * ========================================================================= */

static int test_write_skew_and_phantom(void) {
    int ok = 1;
    db_engine *eng = NULL;
    db_worker *w = NULL;
    db_conn *c1 = NULL, *c2 = NULL;

    REQUIRE(db_engine_open(":memory:",
                           SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_MEMORY,
                           &eng) == DB_OK, "db_engine_open failed");
    w = db_worker_create(1000000U);
    REQUIRE(w != NULL, "db_worker_create failed");
    REQUIRE(db_conn_open(eng, w, &c1) == DB_OK, "open c1");
    REQUIRE(db_conn_open(eng, w, &c2) == DB_OK, "open c2");

    /* 3A. Same-table write skew (2 doctors on call) */
    REQUIRE(exec_sql(c1,
                     "CREATE TABLE doctors(id INTEGER PRIMARY KEY, on_call INTEGER)",
                     "t3a_create") == DB_OK, "create doctors");
    REQUIRE(exec_sql(c1,
                     "INSERT INTO doctors VALUES (1, 1), (2, 1)",
                     "t3a_seed") == DB_OK, "seed doctors");

    REQUIRE(db_begin(c1, DB_READ_WRITE) == DB_OK, "c1 begin");
    REQUIRE(db_begin(c2, DB_READ_WRITE) == DB_OK, "c2 begin");

    int64_t cnt1 = 0, cnt2 = 0;
    REQUIRE(query_i64(c1, "SELECT COUNT(*) FROM doctors WHERE on_call = 1", &cnt1) == DB_OK,
            "c1 read doctors");
    REQUIRE(query_i64(c2, "SELECT COUNT(*) FROM doctors WHERE on_call = 1", &cnt2) == DB_OK,
            "c2 read doctors");
    REQUIRE(cnt1 == 2 && cnt2 == 2, "expected 2 doctors on call, got %" PRId64 ", %" PRId64,
            cnt1, cnt2);

    REQUIRE(exec_sql(c1, "UPDATE doctors SET on_call = 0 WHERE id = 1", "t3a_u1") == DB_OK,
            "c1 update doctor 1");
    REQUIRE(exec_sql(c2, "UPDATE doctors SET on_call = 0 WHERE id = 2", "t3a_u2") == DB_OK,
            "c2 update doctor 2");

    REQUIRE(db_commit(c1) == DB_OK, "c1 commit should succeed");
    int rc_skew = db_commit(c2);
    REQUIRE(rc_skew == DB_CONFLICT,
            "c2 write-skew commit MUST return DB_CONFLICT, got %d (%s)",
            rc_skew, db_rc_name(rc_skew));
    REQUIRE(db_rollback(c2) == DB_OK, "c2 rollback after conflict");

    int64_t on_call_after = 0;
    REQUIRE(query_i64(c1, "SELECT COUNT(*) FROM doctors WHERE on_call = 1", &on_call_after) == DB_OK,
            "verify doctors invariant");
    REQUIRE(on_call_after == 1, "expected 1 doctor on call, got %" PRId64, on_call_after);

    /* 3B. Phantom range SSI */
    REQUIRE(exec_sql(c1, "CREATE TABLE items(id INTEGER PRIMARY KEY, v INTEGER)",
                     "t3b_create") == DB_OK, "create items");
    REQUIRE(exec_sql(c1, "INSERT INTO items VALUES (10, 10)", "t3b_seed") == DB_OK, "seed items");

    REQUIRE(db_begin(c1, DB_READ_WRITE) == DB_OK, "3b c1 begin");
    REQUIRE(db_begin(c2, DB_READ_WRITE) == DB_OK, "3b c2 begin");

    int64_t range_sum = 0;
    REQUIRE(query_i64(c1, "SELECT SUM(v) FROM items WHERE id BETWEEN 10 AND 20",
                      &range_sum) == DB_OK, "3b c1 range scan");
    REQUIRE(range_sum == 10, "expected initial range sum 10, got %" PRId64, range_sum);

    REQUIRE(exec_sql(c2, "INSERT INTO items VALUES (15, 999)", "t3b_c2_ins") == DB_OK,
            "3b c2 phantom insert");
    REQUIRE(db_commit(c2) == DB_OK, "3b c2 commit");

    REQUIRE(exec_sql(c1, "INSERT INTO items VALUES (100, 1)", "t3b_c1_ins") == DB_OK,
            "3b c1 insert 100");
    int rc_phantom = db_commit(c1);
    REQUIRE(rc_phantom == DB_CONFLICT,
            "3b c1 phantom commit MUST return DB_CONFLICT, got %d (%s)",
            rc_phantom, db_rc_name(rc_phantom));
    REQUIRE(db_rollback(c1) == DB_OK, "3b c1 rollback");

    int64_t has_100 = -1;
    REQUIRE(query_i64(c2, "SELECT COUNT(*) FROM items WHERE id = 100", &has_100) == DB_OK,
            "check id=100 absent");
    REQUIRE(has_100 == 0, "aborted row 100 must not be present");

    /* 3C. Disjoint range control */
    REQUIRE(db_begin(c1, DB_READ_WRITE) == DB_OK, "3c c1 begin");
    REQUIRE(db_begin(c2, DB_READ_WRITE) == DB_OK, "3c c2 begin");

    int64_t range_sum2 = 0;
    REQUIRE(query_i64(c1, "SELECT SUM(v) FROM items WHERE id BETWEEN 10 AND 20",
                      &range_sum2) == DB_OK, "3c c1 range scan");
    REQUIRE(range_sum2 == 1009, "expected range sum 1009, got %" PRId64, range_sum2);

    REQUIRE(exec_sql(c2, "INSERT INTO items VALUES (50, 999)", "t3c_c2_ins") == DB_OK,
            "3c c2 insert 50");
    REQUIRE(db_commit(c2) == DB_OK, "3c c2 commit");

    REQUIRE(exec_sql(c1, "INSERT INTO items VALUES (19, 1)", "t3c_c1_ins") == DB_OK,
            "3c c1 insert 19");
    int rc_disjoint = db_commit(c1);
    REQUIRE(rc_disjoint == DB_OK,
            "3c disjoint commit MUST succeed (DB_OK), got %d (%s)",
            rc_disjoint, db_rc_name(rc_disjoint));

    int64_t final_range_sum = 0, has_50 = 0;
    REQUIRE(query_i64(c1, "SELECT SUM(v) FROM items WHERE id BETWEEN 10 AND 20",
                      &final_range_sum) == DB_OK, "3c verify range");
    REQUIRE(query_i64(c1, "SELECT COUNT(*) FROM items WHERE id = 50", &has_50) == DB_OK,
            "3c verify 50");
    REQUIRE(final_range_sum == 1010 && has_50 == 1,
            "3c final state mismatch: range_sum=%" PRId64 " has_50=%" PRId64,
            final_range_sum, has_50);

    printf("  [PASS] test_write_skew_and_phantom "
           "(write-skew=DB_CONFLICT, phantom=DB_CONFLICT, disjoint=DB_OK)\n");

cleanup:
    if (c2)  db_conn_close(c2);
    if (c1)  db_conn_close(c1);
    if (w)   db_worker_destroy(w);
    if (eng) db_engine_close(eng);
    db_engine_reclaim_epoch();
    if (!ok) printf("  [FAIL] test_write_skew_and_phantom\n");
    return ok ? 0 : -1;
}

/* =========================================================================
 * Test 4: MPSC Group Commit Coalescing & fsync Amortization
 * ========================================================================= */

typedef struct {
    db_engine      *eng;
    mvcc_barrier_t *barrier;
    int             tid;
    int             n_commits;
    int             committed;
    int             err;
    char            err_msg[160];
} t4_writer_arg;

static void *t4_writer_fn(void *p) {
    t4_writer_arg *a = (t4_writer_arg *)p;
    db_worker *w = db_worker_create(1000000U);
    db_conn *conn = NULL;
    db_stmt *ins = NULL;

    if (!w) {
        a->err = 1;
        snprintf(a->err_msg, sizeof(a->err_msg), "w%d: db_worker_create failed", a->tid);
        mvcc_barrier_wait(a->barrier);
        return NULL;
    }
    int rc = db_conn_open(a->eng, w, &conn);
    if (rc != DB_OK) {
        a->err = 1;
        snprintf(a->err_msg, sizeof(a->err_msg), "w%d: db_conn_open rc=%d", a->tid, rc);
        mvcc_barrier_wait(a->barrier);
        goto done;
    }
    rc = db_prepare(conn, "INSERT INTO kv VALUES (?, ?)", -1, &ins, NULL);
    if (rc != DB_OK) {
        a->err = 1;
        snprintf(a->err_msg, sizeof(a->err_msg), "w%d: prepare insert rc=%d", a->tid, rc);
        mvcc_barrier_wait(a->barrier);
        goto done;
    }

    mvcc_barrier_wait(a->barrier);

    for (int i = 1; i <= a->n_commits; i++) {
        int64_t key = (int64_t)a->tid * 1000 + i;
        int64_t val = key * 3;
        rc = db_begin(conn, DB_READ_WRITE);
        if (rc != DB_OK) {
            a->err = 1;
            snprintf(a->err_msg, sizeof(a->err_msg), "w%d: begin #%d rc=%d", a->tid, i, rc);
            break;
        }
        db_bind_int64(ins, 1, key);
        db_bind_int64(ins, 2, val);
        rc = db_step_blocking(ins);
        db_reset(ins);
        if (rc != DB_DONE) {
            db_rollback(conn);
            a->err = 1;
            snprintf(a->err_msg, sizeof(a->err_msg), "w%d: insert #%d rc=%d", a->tid, i, rc);
            break;
        }
        rc = db_commit(conn);
        if (rc != DB_OK) {
            a->err = 1;
            snprintf(a->err_msg, sizeof(a->err_msg),
                     "w%d: disjoint commit #%d failed rc=%d (%s)",
                     a->tid, i, rc, db_rc_name(rc));
            break;
        }
        a->committed++;
    }

done:
    if (ins)  db_finalize(ins);
    if (conn) db_conn_close(conn);
    if (w)    db_worker_destroy(w);
    return NULL;
}

static int test_group_commit_amortization(void) {
    int ok = 1;
    char path[256];
    snprintf(path, sizeof(path), "/tmp/mvcc_bench_gc_%ld.db", (long)getpid());
    unlink_db_files(path);

    db_engine *eng = NULL;
    db_worker *w = NULL;
    db_conn *setup = NULL;
    db_engine *eng2 = NULL;
    db_worker *w2 = NULL;
    db_conn *c2 = NULL;
    mvcc_barrier_t barrier;
    int barrier_init = 0;

    const int n_threads = 4;
    const int n_per_thread = 25; /* 100 total disjoint commits */
    int64_t expected_sum = 0;
    for (int t = 0; t < n_threads; t++) {
        for (int i = 1; i <= n_per_thread; i++) {
            expected_sum += ((int64_t)t * 1000 + i) * 3;
        }
    }

    REQUIRE(db_engine_open(path, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, &eng) == DB_OK,
            "open durable db %s failed", path);
    w = db_worker_create(1000000U);
    REQUIRE(w != NULL, "worker create");
    REQUIRE(db_conn_open(eng, w, &setup) == DB_OK, "setup conn open");
    REQUIRE(exec_sql(setup, "PRAGMA synchronous=FULL", "t4_sync_full") == DB_OK,
            "PRAGMA synchronous=FULL");
    REQUIRE(exec_sql(setup, "CREATE TABLE kv(id INTEGER PRIMARY KEY, v INTEGER)",
                     "t4_create") == DB_OK, "CREATE TABLE kv");

    db_stats st0;
    memset(&st0, 0, sizeof(st0));
    REQUIRE(db_engine_stats(eng, &st0) == DB_OK, "db_engine_stats baseline");

    mvcc_barrier_init(&barrier, (unsigned)n_threads);
    barrier_init = 1;

    pthread_t th[4];
    t4_writer_arg args[4];
    memset(args, 0, sizeof(args));
    for (int i = 0; i < n_threads; i++) {
        args[i].eng = eng;
        args[i].barrier = &barrier;
        args[i].tid = i;
        args[i].n_commits = n_per_thread;
        REQUIRE(pthread_create(&th[i], NULL, t4_writer_fn, &args[i]) == 0,
                "pthread_create writer %d", i);
    }

    int total_committed = 0;
    for (int i = 0; i < n_threads; i++) {
        pthread_join(th[i], NULL);
        total_committed += args[i].committed;
    }
    for (int i = 0; i < n_threads; i++) {
        REQUIRE(args[i].err == 0, "writer %d error: %s", i, args[i].err_msg);
    }
    REQUIRE(total_committed == 100, "expected 100 commits, got %d", total_committed);

    int64_t cnt = 0, sum = 0;
    REQUIRE(query_2_i64(setup, "SELECT COUNT(*), SUM(v) FROM kv", &cnt, &sum) == DB_OK,
            "verify kv count/sum");
    REQUIRE(cnt == 100 && sum == expected_sum,
            "before reopen: cnt=%" PRId64 " sum=%" PRId64 " (expected 100, %" PRId64 ")",
            cnt, sum, expected_sum);

    db_stats st;
    memset(&st, 0, sizeof(st));
    REQUIRE(db_engine_stats(eng, &st) == DB_OK, "db_engine_stats");
    uint64_t d_commits = st.commits - st0.commits;
    uint64_t d_gc      = st.group_commits - st0.group_commits;
    uint64_t d_fsyncs  = st.fsyncs - st0.fsyncs;
    REQUIRE(d_commits >= 100, "delta commits=%" PRIu64 " < 100", d_commits);
    REQUIRE(d_gc > 0 && d_gc < d_commits,
            "expected group-commit coalescing (0 < group_commits < commits), got group_commits=%" PRIu64
            " commits=%" PRIu64, d_gc, d_commits);
    /* LMDB dual-header pager performs 2 fsyncs per durable batch (WAL + header flip),
     * so unbatched 100 commits would perform 200 fsyncs. Amortization means d_fsyncs < 2*d_commits. */
    REQUIRE(d_fsyncs > 0 && d_fsyncs < 2 * d_commits,
            "expected fsync amortization (0 < fsyncs < 2*commits), got fsyncs=%" PRIu64
            " unbatched=%" PRIu64, d_fsyncs, 2 * d_commits);

    /* Close and reopen to verify full durability */
    db_conn_close(setup); setup = NULL;
    db_worker_destroy(w); w = NULL;
    db_engine_close(eng); eng = NULL;

    REQUIRE(db_engine_open(path, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, &eng2) == DB_OK,
            "reopen durable db failed");
    w2 = db_worker_create(1000000U);
    REQUIRE(w2 != NULL, "reopen worker");
    REQUIRE(db_conn_open(eng2, w2, &c2) == DB_OK, "reopen conn");

    int64_t r_cnt = 0, r_sum = 0;
    REQUIRE(query_2_i64(c2, "SELECT COUNT(*), SUM(v) FROM kv", &r_cnt, &r_sum) == DB_OK,
            "reopen verify query");
    REQUIRE(r_cnt == 100 && r_sum == expected_sum,
            "after reopen: cnt=%" PRId64 " sum=%" PRId64 " (expected 100, %" PRId64 ")",
            r_cnt, r_sum, expected_sum);

    printf("  [PASS] test_group_commit_amortization "
           "(commits=%" PRIu64 ", group_commits=%" PRIu64 ", fsyncs=%" PRIu64 "/%" PRIu64 " unbatched"
           ", avg_batch=%.2fx, persisted=100 rows)\n",
           d_commits, d_gc, d_fsyncs, 2 * d_commits,
           (double)d_commits / (double)d_gc);

cleanup:
    if (barrier_init) mvcc_barrier_destroy(&barrier);
    if (c2)    db_conn_close(c2);
    if (w2)    db_worker_destroy(w2);
    if (eng2)  db_engine_close(eng2);
    if (setup) db_conn_close(setup);
    if (w)     db_worker_destroy(w);
    if (eng)   db_engine_close(eng);
    db_engine_reclaim_epoch();
    unlink_db_files(path);
    if (!ok) printf("  [FAIL] test_group_commit_amortization\n");
    return ok ? 0 : -1;
}

/* =========================================================================
 * Test 5: Transactional DDL `table-epoch` Conflict
 * ========================================================================= */

static int test_ddl_table_epoch_conflict(void) {
    int ok = 1;
    db_engine *eng = NULL;
    db_worker *w = NULL;
    db_conn *c1 = NULL, *c2 = NULL;

    REQUIRE(db_engine_open(":memory:",
                           SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_MEMORY,
                           &eng) == DB_OK, "open engine");
    w = db_worker_create(1000000U);
    REQUIRE(w != NULL, "worker");
    REQUIRE(db_conn_open(eng, w, &c1) == DB_OK, "open c1");
    REQUIRE(db_conn_open(eng, w, &c2) == DB_OK, "open c2");

    REQUIRE(exec_sql(c1, "CREATE TABLE ep(id INTEGER PRIMARY KEY, v INTEGER)",
                     "t5_create") == DB_OK, "create ep");
    REQUIRE(exec_sql(c1, "INSERT INTO ep VALUES (1, 10)", "t5_seed") == DB_OK, "seed ep");

    /* Conn1 starts R/W tx and reads row (1, 10) from old epoch */
    REQUIRE(db_begin(c1, DB_READ_WRITE) == DB_OK, "c1 begin");
    int64_t v1 = 0;
    REQUIRE(query_i64(c1, "SELECT v FROM ep WHERE id = 1", &v1) == DB_OK, "c1 read ep");
    REQUIRE(v1 == 10, "expected v=10, got %" PRId64, v1);

    /* Conn2 drops & recreates ep with fresh epoch and row (1, 99) */
    REQUIRE(exec_sql(c2, "DROP TABLE ep", "t5_drop") == DB_OK, "c2 drop ep");
    REQUIRE(exec_sql(c2, "CREATE TABLE ep(id INTEGER PRIMARY KEY, v INTEGER)",
                     "t5_recreate") == DB_OK, "c2 recreate ep");
    REQUIRE(exec_sql(c2, "INSERT INTO ep VALUES (1, 99)", "t5_reseed") == DB_OK, "c2 insert 99");

    /* Conn1 attempts to write into old epoch & commit — must NOT succeed */
    int rc_ins = exec_sql_quiet(c1, "INSERT INTO ep VALUES (2, 20)");
    int rc_commit = DB_OK;
    if (rc_ins == DB_OK) {
        rc_commit = db_commit(c1);
        REQUIRE(rc_commit != DB_OK,
                "stale table-epoch commit MUST fail (expected DB_CONFLICT), got %d (%s)",
                rc_commit, db_rc_name(rc_commit));
    }
    (void)db_rollback(c1);

    int64_t cnt = 0, v_new = 0, cnt2 = -1;
    REQUIRE(query_i64(c2, "SELECT COUNT(*) FROM ep", &cnt) == DB_OK, "count ep");
    REQUIRE(query_i64(c2, "SELECT v FROM ep WHERE id = 1", &v_new) == DB_OK, "read id=1");
    REQUIRE(query_i64(c2, "SELECT COUNT(*) FROM ep WHERE id = 2", &cnt2) == DB_OK, "check id=2");
    REQUIRE(cnt == 1 && v_new == 99 && cnt2 == 0,
            "recreated table corrupted: cnt=%" PRId64 " v1=%" PRId64 " cnt2=%" PRId64,
            cnt, v_new, cnt2);

    printf("  [PASS] test_ddl_table_epoch_conflict "
           "(rc_ins=%s, rc_commit=%s, recreated row (1,99) intact, row 2 absent)\n",
           db_rc_name(rc_ins), db_rc_name(rc_commit));

cleanup:
    if (c2)  db_conn_close(c2);
    if (c1)  db_conn_close(c1);
    if (w)   db_worker_destroy(w);
    if (eng) db_engine_close(eng);
    db_engine_reclaim_epoch();
    if (!ok) printf("  [FAIL] test_ddl_table_epoch_conflict\n");
    return ok ? 0 : -1;
}

/* =========================================================================
 * Test 6: Idle Snapshot Lag Abort Policy
 * ========================================================================= */

static int test_snapshot_lag_policy(void) {
    int ok = 1;
    db_engine *eng = NULL;
    db_worker *w = NULL;
    db_conn *c1 = NULL, *c2 = NULL;

    REQUIRE(db_engine_open(":memory:",
                           SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_MEMORY,
                           &eng) == DB_OK, "open engine");
    w = db_worker_create(1000000U);
    REQUIRE(w != NULL, "worker");
    REQUIRE(db_conn_open(eng, w, &c1) == DB_OK, "open c1");
    REQUIRE(db_conn_open(eng, w, &c2) == DB_OK, "open c2");

    REQUIRE(exec_sql(c1, "CREATE TABLE lag(id INTEGER PRIMARY KEY, v INTEGER)",
                     "t6_create") == DB_OK, "create lag");
    REQUIRE(exec_sql(c1, "INSERT INTO lag VALUES (1, 100), (2, 200)",
                     "t6_seed") == DB_OK, "seed lag");

    REQUIRE(db_engine_set_max_snapshot_lag(eng, 5) == DB_OK, "set max_snapshot_lag=5");
    db_stats st_lag;
    memset(&st_lag, 0, sizeof(st_lag));
    REQUIRE(db_engine_stats(eng, &st_lag) == DB_OK, "stats after set lag");
    REQUIRE(st_lag.max_snapshot_lag == 5,
            "expected stats.max_snapshot_lag=5, got %" PRIu64, st_lag.max_snapshot_lag);

    /* Conn1 opens snapshot and reads key 1 */
    REQUIRE(db_begin(c1, DB_READ_WRITE) == DB_OK, "c1 begin");
    int64_t v1 = 0;
    REQUIRE(query_i64(c1, "SELECT v FROM lag WHERE id = 1", &v1) == DB_OK, "c1 read key 1");
    REQUIRE(v1 == 100, "expected v1=100, got %" PRId64, v1);

    /* Conn2 advances commit_seq by 8 (> 5) on unrelated key 2 */
    for (int i = 1; i <= 8; i++) {
        char sql[96];
        snprintf(sql, sizeof(sql), "UPDATE lag SET v = %d WHERE id = 2", 200 + i);
        REQUIRE(db_begin(c2, DB_READ_WRITE) == DB_OK, "c2 begin");
        REQUIRE(exec_sql(c2, sql, "t6_c2_upd") == DB_OK, "c2 update key 2");
        REQUIRE(db_commit(c2) == DB_OK, "c2 commit #%d", i);
    }

    /* Conn1 writes disjoint key 1 and tries to commit -> MUST abort with DB_CONFLICT */
    REQUIRE(exec_sql(c1, "UPDATE lag SET v = 101 WHERE id = 1", "t6_c1_upd") == DB_OK,
            "c1 update key 1");
    int rc_lag = db_commit(c1);
    REQUIRE(rc_lag == DB_CONFLICT,
            "stale lag commit MUST return DB_CONFLICT, got %d (%s)",
            rc_lag, db_rc_name(rc_lag));
    REQUIRE(db_rollback(c1) == DB_OK, "c1 rollback");

    /* Reset lag policy to 0 (disabled) and verify fresh commit succeeds even after 8 commits */
    REQUIRE(db_engine_set_max_snapshot_lag(eng, 0) == DB_OK, "reset max_snapshot_lag=0");
    memset(&st_lag, 0, sizeof(st_lag));
    REQUIRE(db_engine_stats(eng, &st_lag) == DB_OK, "stats after reset lag");
    REQUIRE(st_lag.max_snapshot_lag == 0,
            "expected stats.max_snapshot_lag=0, got %" PRIu64, st_lag.max_snapshot_lag);

    REQUIRE(db_begin(c1, DB_READ_WRITE) == DB_OK, "c1 fresh begin");
    REQUIRE(query_i64(c1, "SELECT v FROM lag WHERE id = 1", &v1) == DB_OK, "c1 fresh read");
    for (int i = 9; i <= 16; i++) {
        char sql[96];
        snprintf(sql, sizeof(sql), "UPDATE lag SET v = %d WHERE id = 2", 200 + i);
        REQUIRE(db_begin(c2, DB_READ_WRITE) == DB_OK, "c2 begin 2");
        REQUIRE(exec_sql(c2, sql, "t6_c2_upd2") == DB_OK, "c2 update 2");
        REQUIRE(db_commit(c2) == DB_OK, "c2 commit 2");
    }
    REQUIRE(exec_sql(c1, "UPDATE lag SET v = 102 WHERE id = 1", "t6_c1_upd2") == DB_OK,
            "c1 update 2");
    REQUIRE(db_commit(c1) == DB_OK, "commit with lag=0 MUST succeed");

    int64_t final_v1 = 0, final_v2 = 0;
    REQUIRE(query_i64(c1, "SELECT v FROM lag WHERE id = 1", &final_v1) == DB_OK, "read final v1");
    REQUIRE(query_i64(c1, "SELECT v FROM lag WHERE id = 2", &final_v2) == DB_OK, "read final v2");
    REQUIRE(final_v1 == 102 && final_v2 == 216,
            "unexpected final values: v1=%" PRId64 " v2=%" PRId64, final_v1, final_v2);

    printf("  [PASS] test_snapshot_lag_policy "
           "(lag=5 aborted at delta=8 with DB_CONFLICT; lag=0 committed cleanly)\n");

cleanup:
    if (c2)  db_conn_close(c2);
    if (c1)  db_conn_close(c1);
    if (w)   db_worker_destroy(w);
    if (eng) db_engine_close(eng);
    db_engine_reclaim_epoch();
    if (!ok) printf("  [FAIL] test_snapshot_lag_policy\n");
    return ok ? 0 : -1;
}

/* =========================================================================
 * Test 7: WAL Checkpointing, Truncation & Reopen Persistence
 * ========================================================================= */

static int test_checkpoint_truncation_reopen(void) {
    int ok = 1;
    char path[256];
    snprintf(path, sizeof(path), "/tmp/mvcc_bench_ckpt_%ld.db", (long)getpid());
    unlink_db_files(path);

    db_engine *eng = NULL;
    db_worker *w = NULL;
    db_conn *c1 = NULL;
    db_stmt *upd = NULL;
    db_engine *eng2 = NULL;
    db_worker *w2 = NULL;
    db_conn *c2 = NULL;
    db_stmt *idx_st = NULL;

    REQUIRE(db_engine_open(path, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, &eng) == DB_OK,
            "open durable db %s", path);
    w = db_worker_create(1000000U);
    REQUIRE(w != NULL, "worker");
    REQUIRE(db_conn_open(eng, w, &c1) == DB_OK, "open c1");

    REQUIRE(exec_sql(c1,
                     "CREATE TABLE items(id INTEGER PRIMARY KEY, grp TEXT, val INTEGER)",
                     "t7_create") == DB_OK, "create items");
    REQUIRE(exec_sql(c1,
                     "CREATE INDEX idx_grp ON items(grp)",
                     "t7_index") == DB_OK, "create idx_grp");

    /* Insert 20 rows: id=1..20, grp='a' (even) / 'b' (odd), val=id*10 */
    REQUIRE(db_begin(c1, DB_READ_WRITE) == DB_OK, "seed begin");
    for (int i = 1; i <= 20; i++) {
        char sql[128];
        snprintf(sql, sizeof(sql), "INSERT INTO items VALUES (%d, '%s', %d)",
                 i, (i % 2 == 0) ? "a" : "b", i * 10);
        REQUIRE(exec_sql(c1, sql, "t7_seed") == DB_OK, "seed row %d", i);
    }
    REQUIRE(db_commit(c1) == DB_OK, "seed commit");

    /* Run 40 UPDATE commits so every row gets +10 (2 rounds of +5) and WAL grows */
    REQUIRE(db_prepare(c1, "UPDATE items SET val = val + 5 WHERE id = ?", -1, &upd, NULL) == DB_OK,
            "prepare update");
    for (int r = 0; r < 40; r++) {
        int64_t id = 1 + (r % 20);
        REQUIRE(db_begin(c1, DB_READ_WRITE) == DB_OK, "upd begin");
        db_bind_int64(upd, 1, id);
        REQUIRE(db_step_blocking(upd) == DB_DONE, "upd step");
        db_reset(upd);
        REQUIRE(db_commit(c1) == DB_OK, "upd commit %d", r);
    }
    db_finalize(upd);
    upd = NULL;

    db_stats before, after;
    memset(&before, 0, sizeof(before));
    memset(&after, 0, sizeof(after));
    REQUIRE(db_engine_stats(eng, &before) == DB_OK, "stats before ckpt");
    uint64_t wal_bytes_before = before.wal_bytes;

    uint64_t frames = 0;
    REQUIRE(db_engine_checkpoint(eng, &frames) == DB_OK, "db_engine_checkpoint failed");
    REQUIRE(db_engine_stats(eng, &after) == DB_OK, "stats after ckpt");

    REQUIRE(frames >= 20, "expected checkpoint frames >= 20, got %" PRIu64, frames);
    REQUIRE(after.checkpoints >= 1, "expected checkpoints >= 1, got %" PRIu64, after.checkpoints);
    REQUIRE(after.wal_bytes < wal_bytes_before,
            "expected WAL truncation: wal_bytes after (%" PRIu64 ") >= before (%" PRIu64 ")",
            after.wal_bytes, wal_bytes_before);

    /* Close and reopen same durable file */
    db_conn_close(c1); c1 = NULL;
    db_worker_destroy(w); w = NULL;
    db_engine_close(eng); eng = NULL;

    REQUIRE(db_engine_open(path, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, &eng2) == DB_OK,
            "reopen db after checkpoint");
    w2 = db_worker_create(1000000U);
    REQUIRE(w2 != NULL, "worker 2");
    REQUIRE(db_conn_open(eng2, w2, &c2) == DB_OK, "conn 2");

    /* Expected: SUM(1..20)*10 + 40*5 = 2100 + 200 = 2300 */
    int64_t cnt = 0, sum = 0;
    REQUIRE(query_2_i64(c2, "SELECT COUNT(*), SUM(val) FROM items", &cnt, &sum) == DB_OK,
            "reopen count/sum");
    REQUIRE(cnt == 20 && sum == 2300,
            "reopen mismatch: cnt=%" PRId64 " sum=%" PRId64 " (expected 20, 2300)", cnt, sum);

    /* Secondary-index lookup WHERE grp = 'a' (even ids 2..20): count=10, sum=1100+100=1200 */
    int64_t grp_cnt = 0, grp_sum = 0;
    REQUIRE(query_2_i64(c2, "SELECT COUNT(*), SUM(val) FROM items WHERE grp = 'a'",
                        &grp_cnt, &grp_sum) == DB_OK, "reopen secondary index agg");
    REQUIRE(grp_cnt == 10 && grp_sum == 1200,
            "secondary index mismatch: cnt=%" PRId64 " sum=%" PRId64 " (expected 10, 1200)",
            grp_cnt, grp_sum);

    /* Verify exact rows returned through index lookup */
    REQUIRE(db_prepare(c2, "SELECT id, val FROM items WHERE grp = 'a' ORDER BY id",
                       -1, &idx_st, NULL) == DB_OK, "prepare index scan");
    int64_t expected_id = 2;
    int rows_seen = 0;
    for (;;) {
        int rc = db_step_blocking(idx_st);
        if (rc == DB_DONE) break;
        REQUIRE(rc == DB_ROW, "index scan step rc=%d", rc);
        int64_t rid = db_column_int64(idx_st, 0);
        int64_t rval = db_column_int64(idx_st, 1);
        REQUIRE(rid == expected_id && rval == expected_id * 10 + 10,
                "index row mismatch: got (%" PRId64 ", %" PRId64 "), expected (%" PRId64 ", %" PRId64 ")",
                rid, rval, expected_id, expected_id * 10 + 10);
        expected_id += 2;
        rows_seen++;
    }
    REQUIRE(rows_seen == 10, "expected 10 indexed rows, got %d", rows_seen);
    db_finalize(idx_st);
    idx_st = NULL;

    printf("  [PASS] test_checkpoint_truncation_reopen "
           "(frames=%" PRIu64 ", wal_bytes %" PRIu64 " -> %" PRIu64 ", reopen & idx_grp verified)\n",
           frames, wal_bytes_before, after.wal_bytes);

cleanup:
    if (idx_st) db_finalize(idx_st);
    if (upd)    db_finalize(upd);
    if (c2)     db_conn_close(c2);
    if (w2)     db_worker_destroy(w2);
    if (eng2)   db_engine_close(eng2);
    if (c1)     db_conn_close(c1);
    if (w)      db_worker_destroy(w);
    if (eng)    db_engine_close(eng);
    db_engine_reclaim_epoch();
    unlink_db_files(path);
    if (!ok) printf("  [FAIL] test_checkpoint_truncation_reopen\n");
    return ok ? 0 : -1;
}

/* =========================================================================
 * Test 8: Single-Thread Cooperative Multiplexing & Bedrock SqlYieldVdbe
 * ========================================================================= */

static int test_cooperative_worker_multiplex(void) {
    int ok = 1;
    db_engine *eng = NULL;
    db_worker *w = NULL;
    db_conn *c1 = NULL, *c2 = NULL;
    db_stmt *s1 = NULL, *s2 = NULL;
    int tx1_open = 0, tx2_open = 0;

    REQUIRE(db_engine_open(":memory:",
                           SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_MEMORY,
                           &eng) == DB_OK, "open engine");
    w = db_worker_create(4); /* Yield every 4 rows */
    REQUIRE(w != NULL, "db_worker_create(4)");
    REQUIRE(db_conn_open(eng, w, &c1) == DB_OK, "open c1 on worker");
    REQUIRE(db_conn_open(eng, w, &c2) == DB_OK, "open c2 on worker");

    REQUIRE(exec_sql(c1, "CREATE TABLE nums(id INTEGER PRIMARY KEY, v INTEGER)",
                     "t8_create") == DB_OK, "create nums");
    REQUIRE(db_begin(c1, DB_READ_WRITE) == DB_OK, "seed begin");
    for (int i = 1; i <= 40; i++) {
        char sql[96];
        snprintf(sql, sizeof(sql), "INSERT INTO nums VALUES (%d, %d)", i, i);
        REQUIRE(exec_sql(c1, sql, "t8_seed") == DB_OK, "seed num %d", i);
    }
    REQUIRE(db_commit(c1) == DB_OK, "seed commit");

    REQUIRE(db_begin(c1, DB_READ_ONLY) == DB_OK, "c1 read begin");
    tx1_open = 1;
    REQUIRE(db_begin(c2, DB_READ_ONLY) == DB_OK, "c2 read begin");
    tx2_open = 1;

    REQUIRE(db_prepare(c1, "SELECT id, v FROM nums ORDER BY id", -1, &s1, NULL) == DB_OK,
            "prepare s1");
    REQUIRE(db_prepare(c2, "SELECT id, v FROM nums ORDER BY id", -1, &s2, NULL) == DB_OK,
            "prepare s2");

    int done1 = 0, done2 = 0;
    int64_t exp1 = 1, exp2 = 1;
    int64_t sum1 = 0, sum2 = 0;
    uint64_t yields1 = 0, yields2 = 0;
    int interleaved = 0;
    int guard = 0;

    while ((!done1 || !done2) && guard < 10000) {
        guard++;
        if (!done1) {
            for (;;) {
                int rc = db_step(s1);
                if (rc == DB_ROW) {
                    int64_t id = db_column_int64(s1, 0);
                    int64_t v  = db_column_int64(s1, 1);
                    REQUIRE(id == exp1 && v == exp1,
                            "s1 order mismatch: got (%" PRId64 ",%" PRId64 "), expected %" PRId64,
                            id, v, exp1);
                    sum1 += v;
                    exp1++;
                } else if (rc == DB_YIELD) {
                    yields1++;
                    break;
                } else if (rc == DB_DONE) {
                    done1 = 1;
                    break;
                } else {
                    TEST_FAIL("s1 unexpected rc=%d (%s)", rc, db_rc_name(rc));
                }
            }
        }
        if (!done2) {
            for (;;) {
                int rc = db_step(s2);
                if (rc == DB_ROW) {
                    int64_t id = db_column_int64(s2, 0);
                    int64_t v  = db_column_int64(s2, 1);
                    REQUIRE(id == exp2 && v == exp2,
                            "s2 order mismatch: got (%" PRId64 ",%" PRId64 "), expected %" PRId64,
                            id, v, exp2);
                    if (!done1 && exp1 > 1) interleaved = 1;
                    sum2 += v;
                    exp2++;
                } else if (rc == DB_YIELD) {
                    yields2++;
                    break;
                } else if (rc == DB_DONE) {
                    done2 = 1;
                    break;
                } else {
                    TEST_FAIL("s2 unexpected rc=%d (%s)", rc, db_rc_name(rc));
                }
            }
        }
        (void)db_worker_tick(w);
    }

    REQUIRE(done1 && done2, "round-robin did not finish (done1=%d done2=%d)", done1, done2);
    REQUIRE(exp1 == 41 && exp2 == 41, "expected 40 rows each, got %" PRId64 ", %" PRId64,
            exp1 - 1, exp2 - 1);
    REQUIRE(sum1 == 820 && sum2 == 820, "expected sum=820 each, got %" PRId64 ", %" PRId64,
            sum1, sum2);
    REQUIRE(yields1 >= 2 && yields2 >= 2,
            "expected multiple DB_YIELD events per stmt, got yields1=%" PRIu64 " yields2=%" PRIu64,
            yields1, yields2);
    REQUIRE(interleaved == 1, "c1 and c2 did not cooperatively interleave");

    uint64_t w_yields = db_worker_yield_count(w);
    REQUIRE(w_yields > 0, "db_worker_yield_count(w) == 0");

    db_finalize(s1); s1 = NULL;
    db_finalize(s2); s2 = NULL;
    REQUIRE(db_commit(c1) == DB_OK, "c1 read commit"); tx1_open = 0;
    REQUIRE(db_commit(c2) == DB_OK, "c2 read commit"); tx2_open = 0;

    /* Exercise Bedrock's compiled cooperative SqlYieldVdbe (#:effects (Suspend)) */
    uint64_t vyields = 0;
    int64_t vsum = db_worker_run_yield_vdbe(w, 200, &vyields);
    REQUIRE(vsum == 20100, "SqlYieldVdbe sum(1..200) expected 20100, got %" PRId64, vsum);
    REQUIRE(vyields >= 10, "SqlYieldVdbe expected >= 10 yields, got %" PRIu64, vyields);

    printf("  [PASS] test_cooperative_worker_multiplex "
           "(s1/s2 yields=%" PRIu64 "/%" PRIu64 ", worker_yields=%" PRIu64
           ", SqlYieldVdbe sum=%" PRId64 " vyields=%" PRIu64 ")\n",
           yields1, yields2, w_yields, vsum, vyields);

cleanup:
    if (s2) db_finalize(s2);
    if (s1) db_finalize(s1);
    if (tx2_open && c2) (void)db_rollback(c2);
    if (tx1_open && c1) (void)db_rollback(c1);
    if (c2)  db_conn_close(c2);
    if (c1)  db_conn_close(c1);
    if (w)   db_worker_destroy(w);
    if (eng) db_engine_close(eng);
    db_engine_reclaim_epoch();
    if (!ok) printf("  [FAIL] test_cooperative_worker_multiplex\n");
    return ok ? 0 : -1;
}

/* =========================================================================
 * Test 9: Epoch Reclamation & Zero-Leak Stress
 * ========================================================================= */

typedef struct {
    db_engine      *eng;
    mvcc_barrier_t *barrier;
    _Atomic int    *writer_done;
    int             tid;
    int             n_commits;
    uint64_t        ops;
    int             err;
    char            err_msg[160];
} t9_arg;

static void *t9_reader_fn(void *p) {
    t9_arg *a = (t9_arg *)p;
    db_worker *w = db_worker_create(1000000U);
    db_conn *conn = NULL;
    db_stmt *st = NULL;

    if (!w || db_conn_open(a->eng, w, &conn) != DB_OK ||
        db_prepare(conn, "SELECT COUNT(*), SUM(val) FROM e_tbl", -1, &st, NULL) != DB_OK) {
        a->err = 1;
        snprintf(a->err_msg, sizeof(a->err_msg), "t9 reader %d init failed", a->tid);
        mvcc_barrier_wait(a->barrier);
        goto done;
    }

    mvcc_barrier_wait(a->barrier);

    while (!atomic_load_explicit(a->writer_done, memory_order_acquire) || a->ops < 10) {
        int rc = db_begin(conn, DB_READ_ONLY);
        if (rc != DB_OK) {
            a->err = 1;
            snprintf(a->err_msg, sizeof(a->err_msg), "t9 reader %d begin rc=%d", a->tid, rc);
            break;
        }
        rc = db_step_blocking(st);
        if (rc != DB_ROW) {
            db_reset(st);
            db_rollback(conn);
            a->err = 1;
            snprintf(a->err_msg, sizeof(a->err_msg), "t9 reader %d step rc=%d", a->tid, rc);
            break;
        }
        int64_t cnt = db_column_int64(st, 0);
        db_reset(st);
        if (cnt != 40) {
            db_rollback(conn);
            a->err = 1;
            snprintf(a->err_msg, sizeof(a->err_msg),
                     "t9 reader %d bad count %" PRId64, a->tid, cnt);
            break;
        }
        rc = db_commit(conn);
        if (rc != DB_OK) {
            a->err = 1;
            snprintf(a->err_msg, sizeof(a->err_msg), "t9 reader %d commit rc=%d", a->tid, rc);
            break;
        }
        a->ops++;
    }

done:
    if (st)   db_finalize(st);
    if (conn) db_conn_close(conn);
    if (w)    db_worker_destroy(w);
    return NULL;
}

static void *t9_writer_fn(void *p) {
    t9_arg *a = (t9_arg *)p;
    db_worker *w = db_worker_create(1000000U);
    db_conn *conn = NULL;
    db_stmt *upd = NULL;

    if (!w || db_conn_open(a->eng, w, &conn) != DB_OK ||
        db_prepare(conn, "UPDATE e_tbl SET val = val + 1 WHERE id = ?", -1, &upd, NULL) != DB_OK) {
        a->err = 1;
        snprintf(a->err_msg, sizeof(a->err_msg), "t9 writer init failed");
        mvcc_barrier_wait(a->barrier);
        atomic_store_explicit(a->writer_done, 1, memory_order_release);
        goto done;
    }

    mvcc_barrier_wait(a->barrier);

    for (int i = 0; i < a->n_commits; i++) {
        int64_t id = 1 + (i % 40);
        int rc = db_begin(conn, DB_READ_WRITE);
        if (rc != DB_OK) {
            a->err = 1;
            snprintf(a->err_msg, sizeof(a->err_msg), "t9 writer begin rc=%d", rc);
            break;
        }
        db_bind_int64(upd, 1, id);
        rc = db_step_blocking(upd);
        db_reset(upd);
        if (rc != DB_DONE) {
            db_rollback(conn);
            a->err = 1;
            snprintf(a->err_msg, sizeof(a->err_msg), "t9 writer upd rc=%d", rc);
            break;
        }
        rc = db_commit(conn);
        if (rc != DB_OK) {
            a->err = 1;
            snprintf(a->err_msg, sizeof(a->err_msg), "t9 writer commit #%d rc=%d", i, rc);
            break;
        }
        a->ops++;
    }

    atomic_store_explicit(a->writer_done, 1, memory_order_release);

done:
    if (upd)  db_finalize(upd);
    if (conn) db_conn_close(conn);
    if (w)    db_worker_destroy(w);
    return NULL;
}

static int test_epoch_reclamation_and_cleanup(void) {
    int ok = 1;
    db_engine *eng = NULL;
    db_worker *w = NULL;
    db_conn *setup = NULL;
    mvcc_barrier_t barrier;
    int barrier_init = 0;

    const int n_commits = g_quick ? 50 : 100;

    REQUIRE(db_engine_open(":memory:",
                           SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_MEMORY,
                           &eng) == DB_OK, "open engine");
    w = db_worker_create(1000000U);
    REQUIRE(w != NULL, "worker");
    REQUIRE(db_conn_open(eng, w, &setup) == DB_OK, "setup conn");
    REQUIRE(exec_sql(setup,
                     "CREATE TABLE e_tbl(id INTEGER PRIMARY KEY, val INTEGER, pad TEXT)",
                     "t9_create") == DB_OK, "create e_tbl");

    REQUIRE(db_begin(setup, DB_READ_WRITE) == DB_OK, "seed begin");
    for (int i = 1; i <= 40; i++) {
        char sql[160];
        snprintf(sql, sizeof(sql),
                 "INSERT INTO e_tbl VALUES (%d, %d, 'payload-row-%03d-epoch-stress')",
                 i, i, i);
        REQUIRE(exec_sql(setup, sql, "t9_seed") == DB_OK, "seed row %d", i);
    }
    REQUIRE(db_commit(setup) == DB_OK, "seed commit");

    _Atomic int writer_done = 0;
    mvcc_barrier_init(&barrier, 5);
    barrier_init = 1;

    pthread_t r_th[4], w_th;
    t9_arg r_args[4], w_arg;
    memset(r_args, 0, sizeof(r_args));
    memset(&w_arg, 0, sizeof(w_arg));

    for (int i = 0; i < 4; i++) {
        r_args[i].eng = eng;
        r_args[i].barrier = &barrier;
        r_args[i].writer_done = &writer_done;
        r_args[i].tid = i;
        REQUIRE(pthread_create(&r_th[i], NULL, t9_reader_fn, &r_args[i]) == 0,
                "create reader %d", i);
    }
    w_arg.eng = eng;
    w_arg.barrier = &barrier;
    w_arg.writer_done = &writer_done;
    w_arg.n_commits = n_commits;
    REQUIRE(pthread_create(&w_th, NULL, t9_writer_fn, &w_arg) == 0, "create writer");

    pthread_join(w_th, NULL);
    for (int i = 0; i < 4; i++) pthread_join(r_th[i], NULL);

    REQUIRE(w_arg.err == 0, "writer error: %s", w_arg.err_msg);
    for (int i = 0; i < 4; i++) {
        REQUIRE(r_args[i].err == 0, "reader %d error: %s", i, r_args[i].err_msg);
    }

    db_engine_reclaim_epoch();
    db_stats st;
    memset(&st, 0, sizeof(st));
    REQUIRE(db_engine_stats(eng, &st) == DB_OK, "db_engine_stats");
    if (st.epoch_reclaimed == 0) {
        /* Advance across 2/3-epoch grace periods if needed */
        db_engine_reclaim_epoch();
        db_engine_reclaim_epoch();
        REQUIRE(db_engine_stats(eng, &st) == DB_OK, "db_engine_stats retry");
    }

    REQUIRE(st.epoch_retired > 0, "expected epoch_retired > 0, got %" PRIu64, st.epoch_retired);
    REQUIRE(st.epoch_reclaimed > 0, "expected epoch_reclaimed > 0, got %" PRIu64,
            st.epoch_reclaimed);

    printf("  [PASS] test_epoch_reclamation_and_cleanup "
           "(commits=%" PRIu64 ", epoch_retired=%" PRIu64 ", epoch_reclaimed=%" PRIu64
           ", active_snaps=%" PRIu64 ")\n",
           w_arg.ops, st.epoch_retired, st.epoch_reclaimed, st.active_snapshots);

cleanup:
    if (barrier_init) mvcc_barrier_destroy(&barrier);
    if (setup) db_conn_close(setup);
    if (w)     db_worker_destroy(w);
    if (eng)   db_engine_close(eng);
    db_engine_reclaim_epoch();
    db_engine_reclaim_epoch();
    if (!ok) printf("  [FAIL] test_epoch_reclamation_and_cleanup\n");
    return ok ? 0 : -1;
}

/* =========================================================================
 * Benchmarks (--bench)
 * ========================================================================= */

/* Read benchmark modes:
 *   0 = Zero-write autocommit point lookup (no db_begin/db_commit; pure with-epoch + span)
 *   1 = Explicit snapshot DB_READ_ONLY point lookup (striped active_snapshots + tx-get-span)
 *   2 = Explicit snapshot DB_READ_ONLY 100-row range scan (packed leaves + tx-scan-range-span)
 */
enum {
    BENCH_READ_AUTOCOMMIT_POINT = 0,
    BENCH_READ_SNAPSHOT_POINT   = 1,
    BENCH_READ_SNAPSHOT_RANGE   = 2
};

typedef struct {
    db_engine      *eng;
    mvcc_barrier_t *barrier;
    uint64_t        duration_ns;
    int             tid;
    int             n_rows;
    int             read_mode;
    uint64_t        ops;
    int64_t         checksum;
    int             err;
} bench_read_arg;

static void *bench_read_worker(void *p) {
    bench_read_arg *a = (bench_read_arg *)p;
    db_worker *w = db_worker_create(1000000U);
    db_conn *conn = NULL;
    db_stmt *st = NULL;

    if (!w || db_conn_open(a->eng, w, &conn) != DB_OK) {
        a->err = 1;
        mvcc_barrier_wait(a->barrier);
        goto done;
    }
    const char *sql = (a->read_mode == BENCH_READ_SNAPSHOT_RANGE)
        ? "SELECT COUNT(*), SUM(v) FROM kv WHERE id BETWEEN ? AND ?"
        : "SELECT v FROM kv WHERE id = ?";
    if (db_prepare(conn, sql, -1, &st, NULL) != DB_OK) {
        a->err = 1;
        mvcc_barrier_wait(a->barrier);
        goto done;
    }

    mvcc_barrier_wait(a->barrier);

    uint64_t deadline = now_ns() + a->duration_ns;
    uint64_t rng = 0x517cc1b727220a95ULL ^ ((uint64_t)(a->tid + 1) * 0x94d049bb133111ebULL);
    uint64_t ops = 0;
    int64_t sum = 0;
    const int use_explicit_tx = (a->read_mode != BENCH_READ_AUTOCOMMIT_POINT);
    const int is_range = (a->read_mode == BENCH_READ_SNAPSHOT_RANGE);

    for (;;) {
        for (int batch = 0; batch < 64; batch++) {
            if (use_explicit_tx && db_begin(conn, DB_READ_ONLY) != DB_OK) {
                a->err = 1;
                goto loop_end;
            }
            if (!is_range) {
                int64_t id = 1 + (int64_t)(rng_next(&rng) % (uint64_t)a->n_rows);
                db_bind_int64(st, 1, id);
                int rc = db_step_blocking(st);
                if (rc == DB_ROW) {
                    sum += db_column_int64(st, 0);
                } else {
                    a->err = 1;
                }
                db_reset(st);
            } else {
                int64_t lo = 1 + (int64_t)(rng_next(&rng) % (uint64_t)(a->n_rows - 100));
                db_bind_int64(st, 1, lo);
                db_bind_int64(st, 2, lo + 99);
                int rc = db_step_blocking(st);
                if (rc == DB_ROW) {
                    sum += db_column_int64(st, 1);
                } else {
                    a->err = 1;
                }
                db_reset(st);
            }
            if (use_explicit_tx && db_commit(conn) != DB_OK) {
                a->err = 1;
                goto loop_end;
            }
            if (a->err) goto loop_end;
            ops++;
        }
        if (now_ns() >= deadline) break;
    }

loop_end:
    a->ops = ops;
    a->checksum = sum;

done:
    if (st)   db_finalize(st);
    if (conn) db_conn_close(conn);
    if (w)    db_worker_destroy(w);
    return NULL;
}

static int run_bench_read_scaling(void) {
    db_engine *eng = NULL;
    db_worker *w = NULL;
    db_conn *setup = NULL;
    db_stmt *ins = NULL;

    const int n_rows = 2000;
    if (db_engine_open(":memory:",
                       SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_MEMORY,
                       &eng) != DB_OK) {
        fprintf(stderr, "bench_read_scaling: db_engine_open failed\n");
        return -1;
    }
    w = db_worker_create(1000000U);
    if (!w || db_conn_open(eng, w, &setup) != DB_OK) {
        fprintf(stderr, "bench_read_scaling: setup failed\n");
        if (setup) db_conn_close(setup);
        if (w) db_worker_destroy(w);
        db_engine_close(eng);
        return -1;
    }
    if (exec_sql(setup,
                 "CREATE TABLE kv(id INTEGER PRIMARY KEY, v INTEGER, payload TEXT)",
                 "bench_create") != DB_OK ||
        db_prepare(setup, "INSERT INTO kv VALUES (?, ?, ?)", -1, &ins, NULL) != DB_OK) {
        if (ins) db_finalize(ins);
        db_conn_close(setup);
        db_worker_destroy(w);
        db_engine_close(eng);
        return -1;
    }
    for (int base = 0; base < n_rows; base += 50) {
        if (db_begin(setup, DB_READ_WRITE) != DB_OK) {
            db_finalize(ins);
            db_conn_close(setup);
            db_worker_destroy(w);
            db_engine_close(eng);
            return -1;
        }
        for (int i = base + 1; i <= base + 50 && i <= n_rows; i++) {
            char payload[48];
            snprintf(payload, sizeof(payload), "val-%06d-mvcc-read-bench", i);
            db_bind_int64(ins, 1, i);
            db_bind_int64(ins, 2, (int64_t)i * 7);
            db_bind_text(ins, 3, payload, -1);
            if (db_step_blocking(ins) != DB_DONE) {
                db_reset(ins);
                db_rollback(setup);
                db_finalize(ins);
                db_conn_close(setup);
                db_worker_destroy(w);
                db_engine_close(eng);
                return -1;
            }
            db_reset(ins);
        }
        if (db_commit(setup) != DB_OK) {
            db_finalize(ins);
            db_conn_close(setup);
            db_worker_destroy(w);
            db_engine_close(eng);
            return -1;
        }
    }
    db_finalize(ins);
    db_conn_close(setup);
    db_worker_destroy(w);

    const int thread_counts[3] = {1, 2, 4};
    const uint64_t pt_dur_ns    = g_quick ? 150000000ULL : 350000000ULL;
    const uint64_t range_dur_ns = g_quick ? 120000000ULL : 300000000ULL;
    const char *mode_labels[3] = {
        "Zero-Write Autocommit Prepared Point Lookups",
        "Explicit Snapshot DB_READ_ONLY Prepared Point Lookups",
        "100-Row Snapshot Range Scans"
    };
    const char mode_tags[3] = {'A', 'B', 'C'};

    int any_err = 0;
    for (int mode = 0; mode < 3; mode++) {
        const uint64_t dur_ns = (mode == BENCH_READ_SNAPSHOT_RANGE) ? range_dur_ns : pt_dur_ns;
        printf("\n--- Benchmark 1%c: Wait-Free Read Scaling — %s (%d rows, :memory:) ---\n",
               mode_tags[mode], mode_labels[mode], n_rows);
        printf("Threads |    Total Ops | Elapsed (ms) |     Ops / sec | Speedup vs 1T\n");
        printf("--------+--------------+--------------+---------------+--------------\n");

        double base_ops_sec = 0.0;
        for (int tc = 0; tc < 3; tc++) {
            int T = thread_counts[tc];
            mvcc_barrier_t bar;
            mvcc_barrier_init(&bar, (unsigned)(T + 1));

            pthread_t th[4];
            bench_read_arg args[4];
            memset(args, 0, sizeof(args));
            for (int i = 0; i < T; i++) {
                args[i].eng = eng;
                args[i].barrier = &bar;
                args[i].duration_ns = dur_ns;
                args[i].tid = i;
                args[i].n_rows = n_rows;
                args[i].read_mode = mode;
                pthread_create(&th[i], NULL, bench_read_worker, &args[i]);
            }

            mvcc_barrier_wait(&bar);
            uint64_t t0 = now_ns();
            uint64_t total_ops = 0;
            int64_t total_cksum = 0;
            for (int i = 0; i < T; i++) {
                pthread_join(th[i], NULL);
                total_ops += args[i].ops;
                total_cksum += args[i].checksum;
                if (args[i].err) any_err = 1;
            }
            uint64_t t1 = now_ns();
            mvcc_barrier_destroy(&bar);

            double elapsed_ms = (double)(t1 - t0) / 1e6;
            double ops_sec = elapsed_ms > 0.0 ? ((double)total_ops / (elapsed_ms / 1000.0)) : 0.0;
            if (tc == 0) base_ops_sec = ops_sec;
            double speedup = base_ops_sec > 0.0 ? (ops_sec / base_ops_sec) : 0.0;

            printf("%7d | %12" PRIu64 " | %12.1f | %13.0f | %12.2fx\n",
                   T, total_ops, elapsed_ms, ops_sec, speedup);
            if (total_cksum == 0) {
                fprintf(stderr, "  [WARN] unexpected zero checksum\n");
            }
        }
    }

    db_engine_close(eng);
    db_engine_reclaim_epoch();
    return any_err ? -1 : 0;
}

typedef struct {
    db_engine      *eng;
    mvcc_barrier_t *barrier;
    int             tid;
    int             n_commits;
    int             committed;
    int             err;
} bench_write_arg;

static void *bench_write_worker(void *p) {
    bench_write_arg *a = (bench_write_arg *)p;
    db_worker *w = db_worker_create(1000000U);
    db_conn *conn = NULL;
    db_stmt *ins = NULL;

    if (!w || db_conn_open(a->eng, w, &conn) != DB_OK ||
        db_prepare(conn, "INSERT INTO wkv VALUES (?, ?)", -1, &ins, NULL) != DB_OK) {
        a->err = 1;
        mvcc_barrier_wait(a->barrier);
        goto done;
    }

    mvcc_barrier_wait(a->barrier);

    for (int i = 1; i <= a->n_commits; i++) {
        int64_t k = (int64_t)a->tid * 100000 + i;
        if (db_begin(conn, DB_READ_WRITE) != DB_OK) { a->err = 1; break; }
        db_bind_int64(ins, 1, k);
        db_bind_int64(ins, 2, k * 11);
        int rc = db_step_blocking(ins);
        db_reset(ins);
        if (rc != DB_DONE) { db_rollback(conn); a->err = 1; break; }
        if (db_commit(conn) != DB_OK) { a->err = 1; break; }
        a->committed++;
    }

done:
    if (ins)  db_finalize(ins);
    if (conn) db_conn_close(conn);
    if (w)    db_worker_destroy(w);
    return NULL;
}

static int run_bench_group_commit_writes(void) {
    char path[256];
    snprintf(path, sizeof(path), "/tmp/mvcc_bench_write_%ld.db", (long)getpid());
    const int n_per_thread = g_quick ? 20 : 40;
    const int thread_counts[3] = {1, 4, 8};

    printf("\n--- Benchmark 2: Group-Commit Write Throughput & fsync Amortization (durable file) ---\n");
    printf("Threads | Commits | GroupCommits | AvgBatch | Fsyncs | Commits/Fsync | Elapsed (ms) | Commits/sec\n");
    printf("--------+---------+--------------+----------+--------+---------------+--------------+------------\n");

    int any_err = 0;
    for (int tc = 0; tc < 3; tc++) {
        int T = thread_counts[tc];
        unlink_db_files(path);

        db_engine *eng = NULL;
        db_worker *w = NULL;
        db_conn *setup = NULL;
        if (db_engine_open(path, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, &eng) != DB_OK) {
            fprintf(stderr, "bench_write: open %s failed\n", path);
            any_err = 1;
            continue;
        }
        w = db_worker_create(1000000U);
        if (!w || db_conn_open(eng, w, &setup) != DB_OK ||
            exec_sql(setup, "PRAGMA synchronous=FULL", "bench_w_sync") != DB_OK ||
            exec_sql(setup, "CREATE TABLE wkv(id INTEGER PRIMARY KEY, v INTEGER)",
                     "bench_w_create") != DB_OK) {
            any_err = 1;
            if (setup) db_conn_close(setup);
            if (w) db_worker_destroy(w);
            db_engine_close(eng);
            unlink_db_files(path);
            continue;
        }
        db_conn_close(setup);
        db_worker_destroy(w);

        db_stats s0, s1;
        memset(&s0, 0, sizeof(s0));
        memset(&s1, 0, sizeof(s1));
        db_engine_stats(eng, &s0);

        mvcc_barrier_t bar;
        mvcc_barrier_init(&bar, (unsigned)(T + 1));

        pthread_t th[8];
        bench_write_arg args[8];
        memset(args, 0, sizeof(args));
        for (int i = 0; i < T; i++) {
            args[i].eng = eng;
            args[i].barrier = &bar;
            args[i].tid = i;
            args[i].n_commits = n_per_thread;
            pthread_create(&th[i], NULL, bench_write_worker, &args[i]);
        }

        mvcc_barrier_wait(&bar);
        uint64_t t0 = now_ns();
        for (int i = 0; i < T; i++) {
            pthread_join(th[i], NULL);
            if (args[i].err) any_err = 1;
        }
        uint64_t t1 = now_ns();
        mvcc_barrier_destroy(&bar);

        db_engine_stats(eng, &s1);
        uint64_t d_commits = s1.commits - s0.commits;
        uint64_t d_gc      = s1.group_commits - s0.group_commits;
        uint64_t d_fsyncs  = s1.fsyncs - s0.fsyncs;
        double elapsed_ms  = (double)(t1 - t0) / 1e6;
        double avg_batch   = d_gc > 0 ? ((double)d_commits / (double)d_gc) : 0.0;
        double c_per_f     = d_fsyncs > 0 ? ((double)d_commits / (double)d_fsyncs) : 0.0;
        double c_per_sec   = elapsed_ms > 0.0 ? ((double)d_commits / (elapsed_ms / 1000.0)) : 0.0;

        printf("%7d | %7" PRIu64 " | %12" PRIu64 " | %7.2fx | %6" PRIu64 " | %12.2fx | %12.1f | %11.1f\n",
               T, d_commits, d_gc, avg_batch, d_fsyncs, c_per_f, elapsed_ms, c_per_sec);

        db_engine_close(eng);
        db_engine_reclaim_epoch();
        unlink_db_files(path);
    }

    return any_err ? -1 : 0;
}

/* =========================================================================
 * Main Entrypoint
 * ========================================================================= */

typedef int (*test_fn_t)(void);

static void run_one_test(test_fn_t fn) {
    if (fn() == 0) {
        g_tests_passed++;
    } else {
        g_tests_failed++;
    }
}

int main(int argc, char **argv) {
    int opt_test = 0;
    int opt_bench = 0;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--test") == 0) {
            opt_test = 1;
        } else if (strcmp(argv[i], "--bench") == 0) {
            opt_bench = 1;
        } else if (strcmp(argv[i], "--all") == 0) {
            opt_test = 1;
            opt_bench = 1;
        } else if (strcmp(argv[i], "--quick") == 0) {
            g_quick = 1;
        } else {
            fprintf(stderr, "Usage: %s [--test] [--bench] [--all] [--quick]\n", argv[0]);
            return 2;
        }
    }
    if (!opt_test && !opt_bench) {
        opt_test = 1;
    }

    int bench_rc = 0;

    if (opt_test) {
        printf("=== MVCC SQLite Native Multi-Threaded Stress & Correctness Suite%s ===\n",
               g_quick ? " (--quick)" : "");
        uint64_t t0 = now_ns();
        run_one_test(test_parallel_readers_vs_writer);
        run_one_test(test_concurrent_rw_transfers);
        run_one_test(test_write_skew_and_phantom);
        run_one_test(test_group_commit_amortization);
        run_one_test(test_ddl_table_epoch_conflict);
        run_one_test(test_snapshot_lag_policy);
        run_one_test(test_checkpoint_truncation_reopen);
        run_one_test(test_cooperative_worker_multiplex);
        run_one_test(test_epoch_reclamation_and_cleanup);
        double elapsed_s = (double)(now_ns() - t0) / 1e9;
        printf("\nStress Suite Summary: %d passed, %d failed (%.2fs)\n",
               g_tests_passed, g_tests_failed, elapsed_s);
    }

    if (opt_bench) {
        printf("\n=== MVCC SQLite Native Multi-Core & Group-Commit Benchmarks%s ===\n",
               g_quick ? " (--quick)" : "");
        if (run_bench_read_scaling() != 0) bench_rc = 1;
        if (run_bench_group_commit_writes() != 0) bench_rc = 1;
    }

    db_engine_reclaim_epoch();
    return (g_tests_failed == 0 && bench_rc == 0) ? 0 : 1;
}
