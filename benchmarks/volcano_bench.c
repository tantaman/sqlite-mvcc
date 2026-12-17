/*
 * volcano_bench.c — Volcano streaming-executor micro-benchmark.
 *
 * Each query is chosen to hit one Volcano operator (scan, filter, projection,
 * index scan, IN list, OR union, TopK, DISTINCT, NLJ, INLJ, hash join, UNION ALL).
 * The harness reports the median time over several runs, a result checksum,
 * and which executor ran the query (SQLITE_STMTSTATUS_ENGINE: 0 = materialized,
 * 1 = C Volcano, 2 = Bedrock Volcano).
 *
 * Build:  make volcano-bench
 * Usage:  ./build/volcano_bench [--runs N] [--only Vxx] [--scale S] [--csv]
 */

#define _POSIX_C_SOURCE 200809L

#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef VBENCH_USE_SYSTEM_SQLITE
#include <sqlite3.h>
#define ENGINE_NAME "sqlite3"
#else
#include "mvcc_sqlite.h"
#define ENGINE_NAME "mvcc-bedrock"
#endif

#ifndef SQLITE_STMTSTATUS_ENGINE
#define SQLITE_STMTSTATUS_ENGINE 102
#endif

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static uint64_t mix(uint64_t h, uint64_t x) {
    h ^= x + 0x9e3779b97f4a7c15ULL + (h << 6) + (h >> 2);
    return h;
}

static void die(sqlite3 *db, const char *what) {
    fprintf(stderr, "error: %s: %s\n", what, db ? sqlite3_errmsg(db) : "?");
    exit(1);
}

static void exec(sqlite3 *db, const char *sql) {
    char *err = NULL;
    if (sqlite3_exec(db, sql, NULL, NULL, &err) != SQLITE_OK) {
        fprintf(stderr, "exec failed: %s\n  sql: %s\n", err ? err : "?", sql);
        exit(1);
    }
}

typedef struct {
    const char *id;
    const char *name;
    const char *sql;
} Query;

static const Query QUERIES[] = {
    {"V01", "Full scan + int filter",       "SELECT id, b FROM t WHERE b % 7 = 3"},
    {"V02", "Full scan SELECT *",           "SELECT * FROM t"},
    {"V03", "Scan + text projection",       "SELECT s, r FROM t WHERE r > 0.5"},
    {"V04", "Scan + LIKE filter",           "SELECT id FROM t WHERE s LIKE 'k1%'"},
    {"V05", "Scan + text equality",         "SELECT id, a FROM t WHERE s = 'k12345x'"},
    {"V06", "PK range scan",                "SELECT id, a, s FROM t WHERE id BETWEEN 1000 AND 60000"},
    {"V07", "Index range scan",             "SELECT id, a, s FROM t WHERE a BETWEEN 100 AND 3000"},
    {"V08", "IN-list index scan",           "SELECT id, s FROM t WHERE a IN (5, 77, 300, 901, 1500, 2222, 4000, 4999)"},
    {"V09", "OR index union",               "SELECT id, s FROM t WHERE a = 17 OR c = 4242"},
    {"V10", "TopK ORDER BY int LIMIT 100",  "SELECT id, s FROM t ORDER BY b DESC LIMIT 100"},
    {"V11", "TopK ORDER BY text LIMIT 1000","SELECT id, s FROM t ORDER BY s LIMIT 1000"},
    {"V12", "DISTINCT unindexed",           "SELECT DISTINCT b % 1000 FROM t WHERE id > 0"},
    {"V13", "PK INLJ",                      "SELECT t.id, u.name FROM t JOIN u ON u.id = t.b WHERE t.a < 1000"},
    {"V14", "Index INLJ",                   "SELECT u.id, t.s FROM u JOIN t ON t.a = u.k WHERE u.id <= 2000"},
    {"V15", "Hash join (unindexed key)",    "SELECT t.id, u.name FROM t JOIN u ON t.e = u.k2 WHERE t.id <= 50000"},
    {"V16", "LEFT JOIN with NULLs",         "SELECT u.id, t.id FROM u LEFT JOIN t ON t.a = u.k + 100000 WHERE u.id <= 5000"},
    {"V17", "UNION ALL",                    "SELECT id FROM t WHERE b < 2000 UNION ALL SELECT id FROM u WHERE k < 2000"},
    {"V18", "Filter + arithmetic project",  "SELECT id * 2 + b, a - c, r * 1.5 FROM t WHERE c < 50000"},
    {"V19", "Cross join small",             "SELECT x.id, y.id FROM u x, u y WHERE x.id <= 100 AND y.id <= 100"},
    {"V20", "Scan + CASE/func expr",        "SELECT CASE WHEN b % 2 = 0 THEN upper(s) ELSE length(s) END FROM t WHERE id <= 30000"},
};
#define N_QUERIES ((int)(sizeof(QUERIES) / sizeof(QUERIES[0])))

static void setup(sqlite3 *db, int scale) {
    int n_t = 1000 * scale;
    int n_u = 100 * scale;
    exec(db, "CREATE TABLE t(id INTEGER PRIMARY KEY, a INT, b INT, c INT, e INT, s TEXT, r REAL)");
    exec(db, "CREATE TABLE u(id INTEGER PRIMARY KEY, k INT, k2 INT, name TEXT)");
    exec(db, "BEGIN");
    sqlite3_stmt *ins = NULL;
    if (sqlite3_prepare_v2(db, "INSERT INTO t VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7)", -1, &ins, NULL) != SQLITE_OK) {
        die(db, "prepare insert t");
    }
    uint64_t rng = 0x1234567ULL;
    for (int i = 1; i <= n_t; i++) {
        rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
        char sbuf[32];
        snprintf(sbuf, sizeof(sbuf), "k%dx", (int)(rng % 100000));
        sqlite3_bind_int64(ins, 1, i);
        sqlite3_bind_int64(ins, 2, (int64_t)(rng % 5000));
        sqlite3_bind_int64(ins, 3, (int64_t)((rng >> 16) % (uint64_t)n_u) + 1);
        sqlite3_bind_int64(ins, 4, (int64_t)((rng >> 24) % 100000));
        sqlite3_bind_int64(ins, 5, (int64_t)((rng >> 32) % (uint64_t)(n_u * 4)));
        sqlite3_bind_text(ins, 6, sbuf, -1, SQLITE_TRANSIENT);
        sqlite3_bind_double(ins, 7, (double)((rng >> 40) % 1000) / 1000.0);
        if (sqlite3_step(ins) != SQLITE_DONE) die(db, "insert t");
        sqlite3_reset(ins);
    }
    sqlite3_finalize(ins);
    if (sqlite3_prepare_v2(db, "INSERT INTO u VALUES(?1, ?2, ?3, ?4)", -1, &ins, NULL) != SQLITE_OK) {
        die(db, "prepare insert u");
    }
    for (int i = 1; i <= n_u; i++) {
        rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
        char nbuf[32];
        snprintf(nbuf, sizeof(nbuf), "name-%d", i);
        sqlite3_bind_int64(ins, 1, i);
        sqlite3_bind_int64(ins, 2, (int64_t)(rng % 5000));
        sqlite3_bind_int64(ins, 3, (int64_t)i * 4);
        sqlite3_bind_text(ins, 4, nbuf, -1, SQLITE_TRANSIENT);
        if (sqlite3_step(ins) != SQLITE_DONE) die(db, "insert u");
        sqlite3_reset(ins);
    }
    sqlite3_finalize(ins);
    exec(db, "COMMIT");
    exec(db, "CREATE INDEX t_a ON t(a)");
    exec(db, "CREATE INDEX t_c ON t(c)");
    exec(db, "CREATE INDEX u_k ON u(k)");
}

/* Runs one query to completion, folding every cell into a checksum. */
static uint64_t run_once(sqlite3 *db, sqlite3_stmt *st, int64_t *rows_out, int *engine_out) {
    uint64_t h = 1469598103934665603ULL;
    int64_t rows = 0;
    int ncols = sqlite3_column_count(st);
    int rc;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        rows++;
        for (int i = 0; i < ncols; i++) {
            switch (sqlite3_column_type(st, i)) {
                case SQLITE_INTEGER: h = mix(h, (uint64_t)sqlite3_column_int64(st, i)); break;
                case SQLITE_FLOAT: {
                    double d = sqlite3_column_double(st, i);
                    uint64_t bits;
                    memcpy(&bits, &d, sizeof(bits));
                    h = mix(h, bits);
                    break;
                }
                case SQLITE_TEXT:
                case SQLITE_BLOB: {
                    const unsigned char *p = sqlite3_column_text(st, i);
                    int n = sqlite3_column_bytes(st, i);
                    uint64_t x = 0xcbf29ce484222325ULL;
                    for (int k = 0; k < n; k++) x = (x ^ p[k]) * 0x100000001b3ULL;
                    h = mix(h, x);
                    break;
                }
                default: h = mix(h, 0x5a5a); break;
            }
        }
    }
    if (rc != SQLITE_DONE) die(db, "step");
    *engine_out = sqlite3_stmt_status(st, SQLITE_STMTSTATUS_ENGINE, 0);
    sqlite3_reset(st);
    *rows_out = rows;
    return h;
}

static int cmp_u64(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return x < y ? -1 : x > y;
}

int main(int argc, char **argv) {
    int runs = 15;
    int scale = 100;
    int csv = 0;
    const char *only = NULL;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--runs") && i + 1 < argc) runs = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--scale") && i + 1 < argc) scale = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--only") && i + 1 < argc) only = argv[++i];
        else if (!strcmp(argv[i], "--csv")) csv = 1;
        else {
            fprintf(stderr, "usage: %s [--runs N] [--scale S] [--only Vxx] [--csv]\n", argv[0]);
            return 2;
        }
    }
    if (runs < 1) runs = 1;

    sqlite3 *db = NULL;
    if (sqlite3_open(":memory:", &db) != SQLITE_OK) die(db, "open");
    uint64_t t0 = now_ns();
    setup(db, scale);
    double setup_ms = (double)(now_ns() - t0) / 1e6;

    if (!csv) {
        printf("# suite=volcano-bench engine=%s scale=%d runs=%d setup_ms=%.1f\n",
               ENGINE_NAME, scale, runs, setup_ms);
        printf("ID  | %-30s | ENG |     ROWS |   MEDIAN_US |      MIN_US | CHECKSUM\n", "NAME");
        printf("----+--------------------------------+-----+----------+-------------+-------------+-----------------\n");
    } else {
        printf("id,name,engine,rows,median_us,min_us,checksum\n");
    }

    uint64_t *samples = (uint64_t *)malloc(sizeof(uint64_t) * (size_t)runs);
    double total_median = 0.0;
    uint64_t total_hash = 0;
    for (int q = 0; q < N_QUERIES; q++) {
        if (only && strcmp(only, QUERIES[q].id) != 0) continue;
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(db, QUERIES[q].sql, -1, &st, NULL) != SQLITE_OK) die(db, QUERIES[q].sql);
        int64_t rows = 0;
        int engine = -1;
        uint64_t h = run_once(db, st, &rows, &engine); /* warm-up */
        for (int r = 0; r < runs; r++) {
            uint64_t s = now_ns();
            int64_t rr = 0;
            int ee = 0;
            uint64_t hh = run_once(db, st, &rr, &ee);
            samples[r] = now_ns() - s;
            if (hh != h || rr != rows) {
                fprintf(stderr, "%s: non-deterministic result\n", QUERIES[q].id);
                return 1;
            }
        }
        sqlite3_finalize(st);
        qsort(samples, (size_t)runs, sizeof(uint64_t), cmp_u64);
        double med = (double)samples[runs / 2] / 1e3;
        double mn = (double)samples[0] / 1e3;
        total_median += med;
        total_hash = mix(total_hash, h);
        if (csv) {
            printf("%s,%s,%d,%" PRId64 ",%.1f,%.1f,%016" PRIx64 "\n",
                   QUERIES[q].id, QUERIES[q].name, engine, rows, med, mn, h);
        } else {
            printf("%s | %-30s | %3d | %8" PRId64 " | %11.1f | %11.1f | %016" PRIx64 "\n",
                   QUERIES[q].id, QUERIES[q].name, engine, rows, med, mn, h);
        }
    }
    if (!csv) {
        printf("----+--------------------------------+-----+----------+-------------+-------------+-----------------\n");
        printf("TOT | %-30s |     |          | %11.1f |             | %016" PRIx64 "\n",
               "sum of medians", total_median, total_hash);
    }
    free(samples);
    sqlite3_close(db);
    return 0;
}
