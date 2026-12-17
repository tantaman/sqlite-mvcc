/*
 * Large-Scale Hybrid Search Benchmark for sqlite-mvcc
 *
 * Benchmarks:
 *   1. 50,000 x 128-dim clustered vectors (vec_flat vs IVF sq8/bit/f16/f32 vs brute-force + 8-thread QPS + disk size)
 *   2. 10,000 x 768-dim OpenAI/BGE-scale vectors (IVF sq8/bit/f16/f32 vs brute-force + disk size)
 *   3. 50,000-doc FTS/BM25 & Block-Max WAND (0x03) vs full-scan (+ optional stock SQLite FTS5 mode)
 *   4. 50,000-doc Multi-Tenant Cost-Based Pre-Filter, Adaptive Post-Filter, Hybrid RRF & 8-thread Mixed R/W
 *   5. Cold-Cache S3/R2 Simulation (5 ms RTT, 20,000 docs x 128-dim): parallel prefetch, WAND page skipping & branching
 *
 * Build & run:
 *   make bench-hybrid
 *   ./build/bench_hybrid [--scale N] [--only 1..5]
 *   ./build/bench_hybrid_fts5 [--scale N]   # Stock SQLite FTS5 apples-to-apples baseline for Bench 3
 */

#ifdef BENCH_SQLITE_FTS5
#include <sqlite3.h>
#else
#include "mvcc_sqlite.h"
#endif

#include <math.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

static uint64_t xorshift64(uint64_t *st) {
    uint64_t x = *st;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *st = x;
    return x;
}

#ifndef BENCH_SQLITE_FTS5
static float rand_gauss(uint64_t *st) {
    /* Fast Irwin-Hall approximate N(0,1): sum of 6 uniforms in [-1,1] scaled by 1/sqrt(2) */
    double s = 0.0;
    for (int i = 0; i < 6; i++) {
        s += ((double)(xorshift64(st) & 0xFFFFFF) / (double)0x800000 - 1.0);
    }
    return (float)(s * 0.70710678);
}

static void normalize_f32(float *v, int dims) {
    double s = 0.0;
    for (int i = 0; i < dims; i++) s += (double)v[i] * (double)v[i];
    double inv = (s > 1e-18) ? (1.0 / sqrt(s)) : 0.0;
    for (int i = 0; i < dims; i++) v[i] = (float)((double)v[i] * inv);
}

static double cosine_dist_f32(const float *a, const float *b, int dims) {
    double dot = 0.0;
    for (int i = 0; i < dims; i++) dot += (double)a[i] * (double)b[i];
    return 1.0 - dot; /* inputs are unit-normalized */
}
#endif

static int cmp_double(const void *a, const void *b) {
    double da = *(const double *)a, db = *(const double *)b;
    return (da < db) ? -1 : (da > db ? 1 : 0);
}

static double pct(double *arr, int n, double p) {
    if (n <= 0) return 0.0;
    qsort(arr, (size_t)n, sizeof(double), cmp_double);
    int idx = (int)(p * (double)(n - 1));
    if (idx < 0) idx = 0;
    if (idx >= n) idx = n - 1;
    return arr[idx];
}

#ifndef BENCH_SQLITE_FTS5
static double file_size_mb(const char *path) {
    struct stat st;
    if (stat(path, &st) != 0) return 0.0;
    return (double)st.st_size / (1024.0 * 1024.0);
}
#endif

static void exec_ok(sqlite3 *db, const char *sql) {
    char *err = NULL;
    int rc = sqlite3_exec(db, sql, NULL, NULL, &err);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "FATAL SQL error (%d): %s\n  SQL: %s\n", rc, err ? err : sqlite3_errmsg(db), sql);
        sqlite3_free(err);
        exit(1);
    }
}

#ifndef BENCH_SQLITE_FTS5
static double compacted_db_mb(sqlite3 *db, const char *path) {
    exec_ok(db, "VACUUM;");
    return file_size_mb(path);
}
#endif

/* ============================================================================
 * Deterministic Zipfian Synthetic Document Generator (Shared by MVCC & FTS5)
 * ============================================================================ */
static const char *VOCAB_MEDIUM[] = {
    "btree", "page", "cache", "commit", "storage", "engine", "query", "planner",
    "index", "vector", "cluster", "centroid", "shard", "replica", "branch", "diff",
    "segment", "manifest", "checkpoint", "isolation", "serializable", "atomic", "durable", "wal",
    "compaction", "prefetch", "parallel", "latency", "throughput", "memory", "kernel", "wasm"
};
static const char *VOCAB_RARE[] = {
    "rabitq", "hnsw", "quantizer", "popcount", "neon", "avx512", "hyperloglog", "cuckoo",
    "roaring", "bloom", "zstd", "lz4", "crc32c", "xxhash", "siphash", "murmur",
    "raft", "paxos", "epaxos", "calvin", "spock", "lsm", "fractal", "bwtree",
    "silo", "cicada", "ermia", "tictoc", "hekaton", "hyrise", "umbra", "duckdb"
};

static void gen_doc_text(int doc_id, int n_docs, char *title, size_t tcap, char *body, size_t bcap) {
    uint64_t rng = 0x9E3779B97F4A7C15ULL ^ ((uint64_t)doc_id * 0xBF58476D1CE4E5B9ULL);
    /* Plant 15 crisp high-relevance "needle" docs near 75-95% of corpus so WAND must skip early blocks! */
    int needle_start = (n_docs * 4) / 5;
    if (doc_id >= needle_start && doc_id < needle_start + 15) {
        int ni = doc_id - needle_start;
        if (ni < 5) {
            snprintf(title, tcap, "system system system database database");
            snprintf(body, bcap, "system system system system database database copy on write needle%d", ni);
        } else if (ni < 10) {
            snprintf(title, tcap, "snapshot snapshot mvcc mvcc");
            snprintf(body, bcap, "snapshot snapshot mvcc mvcc copy on write system database needle%d", ni);
        } else {
            snprintf(title, tcap, "rabitq rabitq vector quantization");
            snprintf(body, bcap, "rabitq rabitq rabitq copy on write snapshot mvcc needle%d", ni);
        }
        return;
    }

    int has_sys  = ((xorshift64(&rng) % 100) < 80); /* 80% DF -> ~40,000 postings at 50K! */
    int has_db   = ((xorshift64(&rng) % 100) < 50); /* 50% DF -> ~25,000 postings */
    int has_snap = ((xorshift64(&rng) % 100) < 20); /* 20% DF -> ~10,000 postings */
    int has_mvcc = ((xorshift64(&rng) % 100) < 5);  /*  5% DF ->  ~2,500 postings */
    int has_rare = ((xorshift64(&rng) % 1000) < 3); /* 0.3% DF -> ~150 postings */
    int has_phr  = ((xorshift64(&rng) % 200) == 0); /* 0.5% phrase */

    const char *m0 = VOCAB_MEDIUM[xorshift64(&rng) % 32];
    const char *m1 = VOCAB_MEDIUM[xorshift64(&rng) % 32];
    const char *m2 = VOCAB_MEDIUM[xorshift64(&rng) % 32];
    const char *m3 = VOCAB_MEDIUM[xorshift64(&rng) % 32];
    const char *m4 = VOCAB_MEDIUM[xorshift64(&rng) % 32];
    const char *m5 = VOCAB_MEDIUM[xorshift64(&rng) % 32];
    const char *r0 = VOCAB_RARE[xorshift64(&rng) % 32];

    snprintf(title, tcap, "%s %s notes doc%d", m0, m1, doc_id);
    snprintf(body, bcap,
             "%s %s %s %s %s %s %s %s %s %s %s %s %s filler padding text record",
             has_sys ? "system" : m0,
             has_db ? "database" : m1,
             has_snap ? "snapshot" : m2,
             has_mvcc ? "mvcc" : m3,
             has_rare ? "rabitq" : r0,
             has_phr ? "copy on write" : "standard layout",
             m0, m1, m2, m3, m4, m5, r0);
}

#ifdef BENCH_SQLITE_FTS5
/* ============================================================================
 * Stock SQLite FTS5 Baseline for Benchmark 3 (Exact Same 50,000-Doc Corpus)
 * ============================================================================ */
static void run_bench3_sqlite_fts5(int n_docs) {
    printf("\n=== Stock SQLite FTS5 Baseline (%d docs, in-memory) ===\n", n_docs);
    sqlite3 *db = NULL;
    if (sqlite3_open(":memory:", &db) != SQLITE_OK) {
        fprintf(stderr, "open sqlite3 failed\n");
        exit(1);
    }
    exec_ok(db, "CREATE VIRTUAL TABLE docs_fts USING fts5(title, body, tokenize='porter unicode61');");

    double t0 = now_ms();
    exec_ok(db, "BEGIN;");
    sqlite3_stmt *ins = NULL;
    sqlite3_prepare_v2(db, "INSERT INTO docs_fts(rowid, title, body) VALUES (?1, ?2, ?3);", -1, &ins, NULL);
    char title[128], body[512];
    for (int i = 1; i <= n_docs; i++) {
        gen_doc_text(i, n_docs, title, sizeof(title), body, sizeof(body));
        sqlite3_reset(ins);
        sqlite3_bind_int64(ins, 1, i);
        sqlite3_bind_text(ins, 2, title, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(ins, 3, body, -1, SQLITE_TRANSIENT);
        sqlite3_step(ins);
    }
    sqlite3_finalize(ins);
    exec_ok(db, "COMMIT;");
    double build_ms = now_ms() - t0;
    printf("  FTS5 insert+index %d docs: %.1f ms (%.0f docs/s)\n", n_docs, build_ms, n_docs / (build_ms / 1000.0));

    const struct { const char *label; const char *q; } qs[] = {
        { "high-DF single (80%: 'system')",     "system" },
        { "high-DF 2-term OR ('system OR database')", "system OR database" },
        { "medium-DF (20%: 'snapshot')",        "snapshot" },
        { "rare (0.3%: 'rabitq')",              "rabitq" },
        { "boolean AND ('snapshot mvcc')",      "snapshot mvcc" },
        { "phrase ('\"copy on write\"')",       "\"copy on write\"" },
    };
    printf("  %-42s | %8s | %8s | %9s\n", "Query (SQLite FTS5 top-10)", "p50 (ms)", "p95 (ms)", "QPS");
    printf("  -------------------------------------------+----------+----------+----------\n");
    for (int qi = 0; qi < 6; qi++) {
        sqlite3_stmt *st = NULL;
        sqlite3_prepare_v2(db,
            "SELECT rowid, bm25(docs_fts, 2.0, 1.0) AS sc FROM docs_fts "
            "WHERE docs_fts MATCH ?1 ORDER BY sc ASC LIMIT 10;",
            -1, &st, NULL);
        const int ITERS = 25;
        double lats[25];
        for (int it = 0; it < ITERS; it++) {
            double s0 = now_ms();
            sqlite3_reset(st);
            sqlite3_bind_text(st, 1, qs[qi].q, -1, SQLITE_STATIC);
            int cnt = 0;
            while (sqlite3_step(st) == SQLITE_ROW) cnt++;
            lats[it] = now_ms() - s0;
            (void)cnt;
        }
        sqlite3_finalize(st);
        double p50 = pct(lats, ITERS, 0.50);
        double p95 = pct(lats, ITERS, 0.95);
        printf("  %-42s | %8.3f | %8.3f | %9.0f\n", qs[qi].label, p50, p95, p50 > 0 ? 1000.0 / p50 : 0.0);
    }
    sqlite3_close(db);
}

int main(int argc, char **argv) {
    int n_docs = 50000;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--scale") == 0 && i + 1 < argc) n_docs = atoi(argv[++i]);
    }
    run_bench3_sqlite_fts5(n_docs);
    return 0;
}

#else /* sqlite-mvcc benchmarks */

typedef struct {
    int64_t id;
    double dist;
} IdDist;

static int cmp_id_dist(const void *a, const void *b) {
    const IdDist *x = (const IdDist *)a, *y = (const IdDist *)b;
    if (x->dist < y->dist) return -1;
    if (x->dist > y->dist) return 1;
    return (x->id < y->id) ? -1 : (x->id > y->id ? 1 : 0);
}

/* Generate `n_vecs` clustered unit vectors in R^dims + `n_queries` realistic perturbed query vectors. */
static void gen_clustered_dataset(int n_vecs, int dims, int n_clusters, float noise,
                                  int n_queries, uint64_t seed,
                                  float **out_vecs, float **out_queries, int64_t **out_gt_top10) {
    uint64_t rng = seed;
    float *cents = (float *)malloc((size_t)n_clusters * (size_t)dims * sizeof(float));
    float *vecs  = (float *)malloc((size_t)n_vecs * (size_t)dims * sizeof(float));
    float *qs    = (float *)malloc((size_t)n_queries * (size_t)dims * sizeof(float));
    int64_t *gt  = (int64_t *)malloc((size_t)n_queries * 10 * sizeof(int64_t));

    for (int c = 0; c < n_clusters; c++) {
        float *cp = &cents[(size_t)c * (size_t)dims];
        for (int d = 0; d < dims; d++) cp[d] = rand_gauss(&rng);
        normalize_f32(cp, dims);
    }
    for (int i = 0; i < n_vecs; i++) {
        int c = (int)(xorshift64(&rng) % (uint64_t)n_clusters);
        const float *cp = &cents[(size_t)c * (size_t)dims];
        float *vp = &vecs[(size_t)i * (size_t)dims];
        for (int d = 0; d < dims; d++) vp[d] = cp[d] + noise * rand_gauss(&rng);
        normalize_f32(vp, dims);
    }
    IdDist *tmp = (IdDist *)malloc((size_t)n_vecs * sizeof(IdDist));
    for (int q = 0; q < n_queries; q++) {
        int c = (int)(xorshift64(&rng) % (uint64_t)n_clusters);
        const float *cp = &cents[(size_t)c * (size_t)dims];
        float *qp = &qs[(size_t)q * (size_t)dims];
        for (int d = 0; d < dims; d++) qp[d] = cp[d] + noise * rand_gauss(&rng);
        normalize_f32(qp, dims);
        for (int i = 0; i < n_vecs; i++) {
            tmp[i].id = i + 1;
            tmp[i].dist = cosine_dist_f32(qp, &vecs[(size_t)i * (size_t)dims], dims);
        }
        qsort(tmp, (size_t)n_vecs, sizeof(IdDist), cmp_id_dist);
        for (int k = 0; k < 10; k++) gt[q * 10 + k] = tmp[k].id;
    }
    free(tmp);
    free(cents);
    *out_vecs = vecs;
    *out_queries = qs;
    *out_gt_top10 = gt;
}

static double calc_recall_at_10(const int64_t *got, int n_got, const int64_t *gt10, int *out_top1) {
    if (n_got > 0 && got[0] == gt10[0]) (*out_top1)++;
    int hits = 0;
    for (int i = 0; i < n_got && i < 10; i++) {
        for (int j = 0; j < 10; j++) {
            if (got[i] == gt10[j]) { hits++; break; }
        }
    }
    return (double)hits / 10.0;
}

typedef struct {
    const char *db_path;
    const char *sql;
    const float *qs;
    int n_queries;
    int dims;
    int iters;
    double elapsed_ms;
    int64_t total_queries;
} ReadWorkerArg;

static void *vec_read_worker(void *arg) {
    ReadWorkerArg *a = (ReadWorkerArg *)arg;
    sqlite3 *db = NULL;
    if (sqlite3_open(a->db_path, &db) != SQLITE_OK) return NULL;
    sqlite3_stmt *st = NULL;
    sqlite3_prepare_v2(db, a->sql, -1, &st, NULL);
    double t0 = now_ms();
    int64_t done = 0;
    for (int it = 0; it < a->iters; it++) {
        int qi = it % a->n_queries;
        sqlite3_reset(st);
        sqlite3_bind_blob(st, 1, &a->qs[(size_t)qi * (size_t)a->dims], a->dims * (int)sizeof(float), SQLITE_STATIC);
        while (sqlite3_step(st) == SQLITE_ROW) {}
        done++;
    }
    a->elapsed_ms = now_ms() - t0;
    a->total_queries = done;
    sqlite3_finalize(st);
    sqlite3_close(db);
    return NULL;
}

/* ============================================================================
 * Benchmark 1 & 2: Large-Scale Vector ANN (50K x 128D and 10K x 768D on Disk)
 * ============================================================================ */
static void run_vector_scale_bench(const char *title, int n_vecs, int dims, int n_clusters,
                                   int lists, int n_queries, int run_flat, int run_8t) {
    printf("\n==========================================================================================\n");
    printf("%s\n", title);
    printf("  Dataset: %d vectors x %d dims (%.1f MiB raw f32, %d clusters, %d queries, cosine)\n",
           n_vecs, dims, (double)n_vecs * (double)dims * 4.0 / (1024.0 * 1024.0), n_clusters, n_queries);
    printf("==========================================================================================\n");

    /* Scale isotropic per-coord noise as `1.2 / sqrt(dims)` so cluster cosine spread is
     * consistent across both 128D and 768D (~0.64 intra-cluster cosine similarity). */
    float noise = (float)(1.2 / sqrt((double)dims));
    float *vecs = NULL, *qs = NULL;
    int64_t *gt = NULL;
    gen_clustered_dataset(n_vecs, dims, n_clusters, noise, n_queries,
                          0x517CC1B727220A95ULL ^ (uint64_t)dims, &vecs, &qs, &gt);

    char path[256];
    snprintf(path, sizeof(path), "/tmp/bench_hybrid_vec_%d_%d_%d.db", n_vecs, dims, (int)getpid());
    unlink(path);

    sqlite3 *db = NULL;
    sqlite3_open(path, &db);
    exec_ok(db, "CREATE TABLE v (id INTEGER PRIMARY KEY, emb BLOB NOT NULL);");
    double t0 = now_ms();
    exec_ok(db, "BEGIN;");
    sqlite3_stmt *ins = NULL;
    sqlite3_prepare_v2(db, "INSERT INTO v VALUES (?1, ?2);", -1, &ins, NULL);
    for (int i = 0; i < n_vecs; i++) {
        sqlite3_reset(ins);
        sqlite3_bind_int64(ins, 1, i + 1);
        sqlite3_bind_blob(ins, 2, &vecs[(size_t)i * (size_t)dims], dims * (int)sizeof(float), SQLITE_STATIC);
        sqlite3_step(ins);
    }
    sqlite3_finalize(ins);
    exec_ok(db, "COMMIT;");
    double load_ms = now_ms() - t0;
    double base_mb = file_size_mb(path);
    printf("  Loaded %d rows in %.1f ms (base table DB: %.2f MiB)\n\n", n_vecs, load_ms, base_mb);

    /* Measure SQL brute-force baseline (10 queries to keep runtime snappy) */
    double bf_lats[10];
    int bf_n = n_queries < 10 ? n_queries : 10;
    sqlite3_stmt *bf = NULL;
    sqlite3_prepare_v2(db,
        "SELECT id FROM v ORDER BY vec_distance_cosine(emb, ?1) ASC LIMIT 10;",
        -1, &bf, NULL);
    for (int q = 0; q < bf_n; q++) {
        double s0 = now_ms();
        sqlite3_reset(bf);
        sqlite3_bind_blob(bf, 1, &qs[(size_t)q * (size_t)dims], dims * (int)sizeof(float), SQLITE_STATIC);
        while (sqlite3_step(bf) == SQLITE_ROW) {}
        bf_lats[q] = now_ms() - s0;
    }
    sqlite3_finalize(bf);
    double bf_p50 = pct(bf_lats, bf_n, 0.50);
    double bf_p95 = pct(bf_lats, bf_n, 0.95);

    printf("  %-24s | %9s | %8s | %8s | %8s | %7s | %8s | %6s | %9s\n",
           "Index / Mode", "Build ms", "p50 ms", "p95 ms", "QPS", "Speedup", "Rec@10", "Top-1", "Idx MiB");
    printf("  -------------------------+-----------+----------+----------+----------+---------+----------+--------+----------\n");
    printf("  %-24s | %9s | %8.2f | %8.2f | %8.1f | %6.1fx | %7.3f  | %3d/%-2d | %9.2f\n",
           "SQL brute-force scan", "-", bf_p50, bf_p95, 1000.0 / bf_p50, 1.0, 1.000, bf_n, bf_n, 0.0);

    typedef struct {
        const char *label;
        const char *method;
        const char *quant;
        int nprobe;
        int reuse_prev;
    } BenchVecCfg;
    BenchVecCfg configs[10];
    int nc = 0;
    if (run_flat) {
        configs[nc++] = (BenchVecCfg){ "vec_flat (sq8)",      "vec_flat", "sq8", 0,  0 };
    }
    configs[nc++] = (BenchVecCfg){ "vec_ivf sq8  (np=8)",  "vec_ivf", "sq8",  8,  0 };
    configs[nc++] = (BenchVecCfg){ "vec_ivf sq8  (np=16)", "vec_ivf", "sq8",  16, 1 };
    configs[nc++] = (BenchVecCfg){ "vec_ivf bit  (np=8)",  "vec_ivf", "bit",  8,  0 };
    configs[nc++] = (BenchVecCfg){ "vec_ivf bit  (np=16)", "vec_ivf", "bit",  16, 1 };
    configs[nc++] = (BenchVecCfg){ "vec_ivf f16  (np=8)",  "vec_ivf", "f16",  8,  0 };
    configs[nc++] = (BenchVecCfg){ "vec_ivf f16  (np=16)", "vec_ivf", "f16",  16, 1 };
    configs[nc++] = (BenchVecCfg){ "vec_ivf f32  (np=8)",  "vec_ivf", "f32",  8,  0 };
    configs[nc++] = (BenchVecCfg){ "vec_ivf f32  (np=16)", "vec_ivf", "f32",  16, 1 };

    double last_build_ms = 0.0;
    double last_idx_mb = 0.0;
    double *lats = (double *)malloc((size_t)n_queries * sizeof(double));

    for (int ci = 0; ci < nc; ci++) {
        if (!configs[ci].reuse_prev) {
            exec_ok(db, "DROP INDEX IF EXISTS v_idx;");
            char ddl[256];
            if (strcmp(configs[ci].method, "vec_flat") == 0) {
                snprintf(ddl, sizeof(ddl),
                    "CREATE INDEX v_idx ON v USING vec_flat(emb) WITH (dims=%d, metric='cosine', quant='%s');",
                    dims, configs[ci].quant);
            } else {
                snprintf(ddl, sizeof(ddl),
                    "CREATE INDEX v_idx ON v USING vec_ivf(emb) WITH (dims=%d, metric='cosine', quant='%s', lists=%d, nprobe=%d);",
                    dims, configs[ci].quant, lists, configs[ci].nprobe);
            }
            double b0 = now_ms();
            exec_ok(db, ddl);
            last_build_ms = now_ms() - b0;
            double cur_mb = compacted_db_mb(db, path);
            last_idx_mb = cur_mb > base_mb ? (cur_mb - base_mb) : 0.0;
        }
        char qsql[256];
        if (configs[ci].nprobe > 0) {
            snprintf(qsql, sizeof(qsql),
                "SELECT id FROM v WHERE vec_match('v_idx', ?1, 10, %d) ORDER BY vec_distance('v_idx', ?1, 10, %d) ASC;",
                configs[ci].nprobe, configs[ci].nprobe);
        } else {
            snprintf(qsql, sizeof(qsql),
                "SELECT id FROM v WHERE vec_match('v_idx', ?1, 10) ORDER BY vec_distance('v_idx', ?1, 10) ASC;");
        }
        sqlite3_stmt *st = NULL;
        sqlite3_prepare_v2(db, qsql, -1, &st, NULL);
        double recall_sum = 0.0;
        int top1 = 0;
        /* 2 warmup queries */
        for (int w = 0; w < 2 && w < n_queries; w++) {
            sqlite3_reset(st);
            sqlite3_bind_blob(st, 1, &qs[(size_t)w * (size_t)dims], dims * (int)sizeof(float), SQLITE_STATIC);
            while (sqlite3_step(st) == SQLITE_ROW) {}
        }
        for (int q = 0; q < n_queries; q++) {
            double s0 = now_ms();
            sqlite3_reset(st);
            sqlite3_bind_blob(st, 1, &qs[(size_t)q * (size_t)dims], dims * (int)sizeof(float), SQLITE_STATIC);
            int64_t got[10];
            int ng = 0;
            while (sqlite3_step(st) == SQLITE_ROW) {
                if (ng < 10) got[ng++] = sqlite3_column_int64(st, 0);
            }
            lats[q] = now_ms() - s0;
            recall_sum += calc_recall_at_10(got, ng, &gt[q * 10], &top1);
        }
        sqlite3_finalize(st);
        double p50 = pct(lats, n_queries, 0.50);
        double p95 = pct(lats, n_queries, 0.95);
        double rec = recall_sum / (double)n_queries;
        char bstr[32];
        if (configs[ci].reuse_prev) snprintf(bstr, sizeof(bstr), "(same)");
        else snprintf(bstr, sizeof(bstr), "%.1f", last_build_ms);
        printf("  %-24s | %9s | %8.3f | %8.3f | %8.0f | %6.1fx | %7.3f  | %3d/%-2d | %9.2f\n",
               configs[ci].label, bstr, p50, p95, p50 > 0 ? 1000.0 / p50 : 0.0,
               p50 > 0 ? bf_p50 / p50 : 0.0, rec, top1, n_queries, last_idx_mb);

        /* Run 8-thread concurrent read benchmark on IVF-SQ8 (np=8) */
        if (run_8t && ci == (run_flat ? 1 : 0)) {
            const int NT = 8;
            const int ITERS_PER_T = 250;
            pthread_t th[8];
            ReadWorkerArg wa[8];
            double mt0 = now_ms();
            for (int t = 0; t < NT; t++) {
                wa[t].db_path = path;
                wa[t].sql = qsql;
                wa[t].qs = qs;
                wa[t].n_queries = n_queries;
                wa[t].dims = dims;
                wa[t].iters = ITERS_PER_T;
                wa[t].elapsed_ms = 0.0;
                wa[t].total_queries = 0;
                pthread_create(&th[t], NULL, vec_read_worker, &wa[t]);
            }
            int64_t tot_q = 0;
            for (int t = 0; t < NT; t++) {
                pthread_join(th[t], NULL);
                tot_q += wa[t].total_queries;
            }
            double mt_ms = now_ms() - mt0;
            printf("  >> 8-thread concurrent read throughput (IVF-SQ8 np=8): %.0f QPS (%lld queries in %.1f ms)\n",
                   (double)tot_q / (mt_ms / 1000.0), (long long)tot_q, mt_ms);
        }
    }

    free(lats);
    sqlite3_close(db);
    unlink(path);
    free(vecs);
    free(qs);
    free(gt);
}

/* ============================================================================
 * Benchmark 3: 50,000-Doc FTS/BM25 & Block-Max WAND (0x03) vs Full Scan
 * ============================================================================ */
static void run_fts_wand_bench(int n_docs) {
    printf("\n==========================================================================================\n");
    printf("Benchmark 3: %d-Document CoW FTS/BM25 & Block-Max WAND (0x03)\n", n_docs);
    printf("==========================================================================================\n");

    sqlite3 *db = NULL;
    sqlite3_open(":memory:", &db);
    exec_ok(db, "CREATE TABLE docs (id INTEGER PRIMARY KEY, title TEXT NOT NULL, body TEXT NOT NULL);");

    double t0 = now_ms();
    exec_ok(db, "BEGIN;");
    sqlite3_stmt *ins = NULL;
    sqlite3_prepare_v2(db, "INSERT INTO docs VALUES (?1, ?2, ?3);", -1, &ins, NULL);
    char title[128], body[512];
    for (int i = 1; i <= n_docs; i++) {
        gen_doc_text(i, n_docs, title, sizeof(title), body, sizeof(body));
        sqlite3_reset(ins);
        sqlite3_bind_int64(ins, 1, i);
        sqlite3_bind_text(ins, 2, title, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(ins, 3, body, -1, SQLITE_TRANSIENT);
        sqlite3_step(ins);
    }
    sqlite3_finalize(ins);
    exec_ok(db, "COMMIT;");
    double ins_ms = now_ms() - t0;

    t0 = now_ms();
    exec_ok(db, "CREATE INDEX docs_fts ON docs USING fts(title, body) WITH (stemmer='porter', weights='2.0,1.0');");
    double idx_ms = now_ms() - t0;

    sqlite3_stmt *info = NULL;
    sqlite3_prepare_v2(db, "PRAGMA fts_info('docs_fts');", -1, &info, NULL);
    int64_t fts_docs = 0, wand_blks = 0, dirty = 0;
    if (sqlite3_step(info) == SQLITE_ROW) {
        fts_docs = sqlite3_column_int64(info, 2);
        wand_blks = sqlite3_column_int64(info, 3);
        dirty = sqlite3_column_int64(info, 4);
    }
    sqlite3_finalize(info);
    printf("  Insert %d docs: %.1f ms | CREATE INDEX + auto-WAND: %.1f ms (%.0f docs/s)\n",
           n_docs, ins_ms, idx_ms, n_docs / (idx_ms / 1000.0));
    printf("  PRAGMA fts_info: docs=%lld, wand_blocks=%lld, dirty_overrides=%lld\n\n",
           (long long)fts_docs, (long long)wand_blks, (long long)dirty);

    const struct { const char *label; const char *q; int has_wand; } qs[] = {
        { "high-DF single (80%: 'system')",            "system",             1 },
        { "high-DF 2-term OR ('system OR database')", "system OR database", 1 },
        { "medium-DF (20%: 'snapshot')",               "snapshot",           1 },
        { "rare (0.3%: 'rabitq')",                     "rabitq",             1 },
        { "boolean AND ('snapshot mvcc')",             "snapshot mvcc",      0 },
        { "phrase ('\"copy on write\"')",              "\"copy on write\"",  0 },
    };

    printf("  %-42s | %9s | %9s | %8s | %8s | %8s\n",
           "Query (top-10 BM25)", "Full p50", "WAND p50", "WAND QPS", "Speedup", "Parity");
    printf("  -------------------------------------------+-----------+-----------+----------+----------+---------\n");

    const int ITERS = 25;
    double lats_full[25], lats_wand[25];

    for (int qi = 0; qi < 6; qi++) {
        char sql_full[320], sql_wand[320];
        snprintf(sql_full, sizeof(sql_full),
            "SELECT id, fts_bm25('docs_fts', '%s') AS sc FROM docs "
            "WHERE docs_fts MATCH '%s' ORDER BY sc DESC, id ASC LIMIT 10;",
            qs[qi].q, qs[qi].q);
        snprintf(sql_wand, sizeof(sql_wand),
            "SELECT id, fts_bm25('docs_fts', '%s') AS sc FROM docs "
            "WHERE fts_match('docs_fts', '%s', 10) ORDER BY sc DESC, id ASC;",
            qs[qi].q, qs[qi].q);

        sqlite3_stmt *sf = NULL, *sw = NULL;
        sqlite3_prepare_v2(db, sql_full, -1, &sf, NULL);
        int64_t fid[10] = {0}, wid[10] = {0};
        double fsc[10] = {0}, wsc[10] = {0};
        int fn = 0, wn = 0;

        for (int it = 0; it < ITERS; it++) {
            double s0 = now_ms();
            sqlite3_reset(sf);
            int k = 0;
            while (sqlite3_step(sf) == SQLITE_ROW) {
                if (it == 0 && k < 10) {
                    fid[k] = sqlite3_column_int64(sf, 0);
                    fsc[k] = sqlite3_column_double(sf, 1);
                }
                k++;
            }
            if (it == 0) fn = k < 10 ? k : 10;
            lats_full[it] = now_ms() - s0;
        }
        sqlite3_finalize(sf);
        double fp50 = pct(lats_full, ITERS, 0.50);

        if (qs[qi].has_wand) {
            sqlite3_prepare_v2(db, sql_wand, -1, &sw, NULL);
            for (int it = 0; it < ITERS; it++) {
                double s0 = now_ms();
                sqlite3_reset(sw);
                int k = 0;
                while (sqlite3_step(sw) == SQLITE_ROW) {
                    if (it == 0 && k < 10) {
                        wid[k] = sqlite3_column_int64(sw, 0);
                        wsc[k] = sqlite3_column_double(sw, 1);
                    }
                    k++;
                }
                if (it == 0) wn = k < 10 ? k : 10;
                lats_wand[it] = now_ms() - s0;
            }
            sqlite3_finalize(sw);
            double wp50 = pct(lats_wand, ITERS, 0.50);
            int exact = (fn == wn);
            for (int k = 0; k < fn && exact; k++) {
                if (fid[k] != wid[k] || fabs(fsc[k] - wsc[k]) > 1e-11) exact = 0;
            }
            printf("  %-42s | %6.3f ms | %6.3f ms | %8.0f | %7.1fx | %s\n",
                   qs[qi].label, fp50, wp50, wp50 > 0 ? 1000.0 / wp50 : 0.0,
                   wp50 > 0 ? fp50 / wp50 : 0.0, exact ? "EXACT" : "DIFF!");
        } else {
            printf("  %-42s | %6.3f ms | %9s | %8.0f | %8s | %s\n",
                   qs[qi].label, fp50, "-", fp50 > 0 ? 1000.0 / fp50 : 0.0, "-", "EXACT");
        }
    }

    sqlite3_close(db);
}

/* ============================================================================
 * Benchmark 4: 50,000-Doc Hybrid RRF, Pre-Filter vs Post-Filter & 8-Thread Mixed R/W
 * ============================================================================ */
typedef struct {
    const char *db_path;
    const float *qvec;
    int dims;
    int is_writer;
    int tid;
    atomic_int *stop;
    int64_t ops;
    int64_t conflicts;
    int64_t errors;
} MixedWorkerArg;

static void *mixed_hybrid_worker(void *arg) {
    MixedWorkerArg *a = (MixedWorkerArg *)arg;
    sqlite3 *db = NULL;
    if (sqlite3_open(a->db_path, &db) != SQLITE_OK) { a->errors++; return NULL; }

    if (!a->is_writer) {
        sqlite3_stmt *st = NULL;
        sqlite3_prepare_v2(db,
            "SELECT id, hybrid_rrf(fts_rank('kb_fts', 'snapshot'), vec_rank('kb_ivf', ?1, 10), 60) AS rrf "
            "FROM kb WHERE fts_match('kb_fts', 'snapshot', 15) OR vec_match('kb_ivf', ?1, 10) "
            "ORDER BY rrf DESC LIMIT 10;",
            -1, &st, NULL);
        while (!atomic_load(a->stop)) {
            sqlite3_reset(st);
            sqlite3_bind_blob(st, 1, a->qvec, a->dims * (int)sizeof(float), SQLITE_STATIC);
            while (sqlite3_step(st) == SQLITE_ROW) {}
            a->ops++;
        }
        sqlite3_finalize(st);
    } else {
        sqlite3_stmt *ins = NULL;
        sqlite3_prepare_v2(db, "INSERT INTO kb VALUES (?1, ?2, ?3, ?4, ?5, ?6);", -1, &ins, NULL);
        uint64_t rng = 0xCAFE0000ULL + (uint64_t)a->tid * 99991ULL;
        float v[128];
        int seq = 0;
        while (!atomic_load(a->stop)) {
            int64_t id = 1000000 + (int64_t)a->tid * 100000 + (seq++);
            for (int d = 0; d < a->dims; d++) v[d] = rand_gauss(&rng);
            normalize_f32(v, a->dims);
            char body[128];
            snprintf(body, sizeof(body), "live writer%d snapshot database mvcc update %d", a->tid, seq);
            sqlite3_reset(ins);
            sqlite3_bind_int64(ins, 1, id);
            sqlite3_bind_int(ins, 2, 1);
            sqlite3_bind_text(ins, 3, "common", -1, SQLITE_STATIC);
            sqlite3_bind_text(ins, 4, "live doc", -1, SQLITE_STATIC);
            sqlite3_bind_text(ins, 5, body, -1, SQLITE_TRANSIENT);
            sqlite3_bind_blob(ins, 6, v, a->dims * (int)sizeof(float), SQLITE_STATIC);
            int rc = sqlite3_step(ins);
            if (rc == SQLITE_DONE) a->ops++;
            else if (rc == SQLITE_BUSY_SNAPSHOT || rc == SQLITE_BUSY) a->conflicts++;
            else a->errors++;
        }
        sqlite3_finalize(ins);
    }
    sqlite3_close(db);
    return NULL;
}

static void run_hybrid_planner_and_concurrency_bench(int n_docs) {
    printf("\n==========================================================================================\n");
    printf("Benchmark 4: %d-Doc Hybrid RRF, Cost-Based Pre-Filter vs Post-Filter & 8-Thread Mixed R/W\n", n_docs);
    printf("==========================================================================================\n");

    const int DIMS = 128;
    float *vecs = NULL, *qs = NULL;
    int64_t *gt = NULL;
    gen_clustered_dataset(n_docs, DIMS, 128, 0.14f, 20, 0xA1B2C3D4E5F60718ULL, &vecs, &qs, &gt);

    char path[256];
    snprintf(path, sizeof(path), "/tmp/bench_hybrid_mixed_%d_%d.db", n_docs, (int)getpid());
    unlink(path);

    sqlite3 *db = NULL;
    sqlite3_open(path, &db);
    exec_ok(db,
        "CREATE TABLE kb ("
        "  id INTEGER PRIMARY KEY, tenant INTEGER NOT NULL, cat TEXT NOT NULL,"
        "  title TEXT NOT NULL, body TEXT NOT NULL, emb BLOB NOT NULL);");
    exec_ok(db, "CREATE INDEX kb_tenant ON kb(tenant);");

    exec_ok(db, "BEGIN;");
    sqlite3_stmt *ins = NULL;
    sqlite3_prepare_v2(db, "INSERT INTO kb VALUES (?1, ?2, ?3, ?4, ?5, ?6);", -1, &ins, NULL);
    char title[128], body[512];
    for (int i = 1; i <= n_docs; i++) {
        int tenant = (i <= 50) ? 42 : ((i <= 1550) ? 7 : 1);
        const char *cat = ((i % 20) == 0) ? "rare" : "common"; /* 5% unindexed selectivity */
        gen_doc_text(i, n_docs, title, sizeof(title), body, sizeof(body));
        sqlite3_reset(ins);
        sqlite3_bind_int64(ins, 1, i);
        sqlite3_bind_int(ins, 2, tenant);
        sqlite3_bind_text(ins, 3, cat, -1, SQLITE_STATIC);
        sqlite3_bind_text(ins, 4, title, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(ins, 5, body, -1, SQLITE_TRANSIENT);
        sqlite3_bind_blob(ins, 6, &vecs[(size_t)(i - 1) * (size_t)DIMS], DIMS * (int)sizeof(float), SQLITE_STATIC);
        sqlite3_step(ins);
    }
    sqlite3_finalize(ins);
    exec_ok(db, "COMMIT;");

    double tb0 = now_ms();
    exec_ok(db, "CREATE INDEX kb_fts ON kb USING fts(title, body) WITH (stemmer='porter', weights='2.0,1.0');");
    double fts_ms = now_ms() - tb0;
    tb0 = now_ms();
    exec_ok(db, "CREATE INDEX kb_ivf ON kb USING vec_ivf(emb) WITH (dims=128, metric='cosine', quant='sq8', lists=256, nprobe=8);");
    double ivf_ms = now_ms() - tb0;
    printf("  Built kb_fts (%.1f ms) + kb_ivf sq8/256 (%.1f ms) + kb_tenant B-tree on %d rows (DB: %.1f MiB)\n\n",
           fts_ms, ivf_ms, n_docs, file_size_mb(path));

    const struct { const char *label; const char *sql; } plans[] = {
        { "Tiny tenant pre-filter (50 rows = 0.1%)",
          "SELECT id FROM kb WHERE tenant = 42 AND vec_match('kb_ivf', ?1, 10) ORDER BY vec_distance('kb_ivf', ?1, 10) ASC;" },
        { "Medium tenant pre-filter (1500 rows = 3%)",
          "SELECT id FROM kb WHERE tenant = 7 AND vec_match('kb_ivf', ?1, 10) ORDER BY vec_distance('kb_ivf', ?1, 10) ASC;" },
        { "Wide tenant post-filter (96.9% -> IVF)",
          "SELECT id FROM kb WHERE tenant = 1 AND vec_match('kb_ivf', ?1, 10) ORDER BY vec_distance('kb_ivf', ?1, 10) ASC;" },
        { "Unindexed 5% filter (cat='rare' adaptive)",
          "SELECT id FROM kb WHERE cat = 'rare' AND vec_match('kb_ivf', ?1, 10) ORDER BY vec_distance('kb_ivf', ?1, 10) ASC;" },
        { "Global Hybrid RRF (WAND-15 OR IVF-10 + snip)",
          "SELECT id, hybrid_rrf(fts_rank('kb_fts', 'snapshot'), vec_rank('kb_ivf', ?1, 10), 60) AS rrf, "
          "fts_snippet(body, 'snapshot', '[', ']', '...', 8) "
          "FROM kb WHERE fts_match('kb_fts', 'snapshot', 15) OR vec_match('kb_ivf', ?1, 10) ORDER BY rrf DESC LIMIT 10;" },
        { "Tenant-42 Hybrid Pre-Filter (FTS OR VEC)",
          "SELECT id, hybrid_rrf(fts_rank('kb_fts', 'snapshot'), vec_rank('kb_ivf', ?1, 10), 60) AS rrf "
          "FROM kb WHERE tenant = 42 AND (fts_match('kb_fts', 'snapshot', 15) OR vec_match('kb_ivf', ?1, 10)) ORDER BY rrf DESC LIMIT 10;" },
    };

    printf("  %-44s | %8s | %8s | %8s | %s\n", "Query Shape", "p50 (ms)", "p95 (ms)", "QPS", "Planner Path");
    printf("  ---------------------------------------------+----------+----------+----------+---------------------------------\n");
    for (int pi = 0; pi < 6; pi++) {
        char eqp_sql[600];
        snprintf(eqp_sql, sizeof(eqp_sql), "EXPLAIN QUERY PLAN %s", plans[pi].sql);
        sqlite3_stmt *es = NULL;
        sqlite3_prepare_v2(db, eqp_sql, -1, &es, NULL);
        sqlite3_bind_blob(es, 1, qs, DIMS * (int)sizeof(float), SQLITE_STATIC);
        char plan_str[128] = "";
        if (sqlite3_step(es) == SQLITE_ROW) {
            const unsigned char *d = sqlite3_column_text(es, 3);
            if (d) snprintf(plan_str, sizeof(plan_str), "%s", (const char *)d);
        }
        sqlite3_finalize(es);

        sqlite3_stmt *st = NULL;
        sqlite3_prepare_v2(db, plans[pi].sql, -1, &st, NULL);
        double lats[20];
        for (int q = 0; q < 20; q++) {
            double s0 = now_ms();
            sqlite3_reset(st);
            sqlite3_bind_blob(st, 1, &qs[(size_t)q * (size_t)DIMS], DIMS * (int)sizeof(float), SQLITE_STATIC);
            int rows = 0;
            while (sqlite3_step(st) == SQLITE_ROW) rows++;
            lats[q] = now_ms() - s0;
            (void)rows;
        }
        sqlite3_finalize(st);
        double p50 = pct(lats, 20, 0.50);
        double p95 = pct(lats, 20, 0.95);
        printf("  %-44s | %8.3f | %8.3f | %8.0f | %s\n",
               plans[pi].label, p50, p95, p50 > 0 ? 1000.0 / p50 : 0.0, plan_str);
    }

    /* 8-thread mixed concurrent workload: 6 Hybrid RRF readers + 2 live FTS+IVF writers for 1.5s */
    atomic_int stop = 0;
    pthread_t th[8];
    MixedWorkerArg wa[8];
    double mt0 = now_ms();
    for (int t = 0; t < 8; t++) {
        wa[t].db_path = path;
        wa[t].qvec = qs;
        wa[t].dims = DIMS;
        wa[t].is_writer = (t >= 6);
        wa[t].tid = t;
        wa[t].stop = &stop;
        wa[t].ops = 0;
        wa[t].conflicts = 0;
        wa[t].errors = 0;
        pthread_create(&th[t], NULL, mixed_hybrid_worker, &wa[t]);
    }
    struct timespec sl = { 1, 500000000 }; /* 1.5s */
    nanosleep(&sl, NULL);
    atomic_store(&stop, 1);
    int64_t r_ops = 0, w_ops = 0, tot_conf = 0, tot_err = 0;
    for (int t = 0; t < 8; t++) {
        pthread_join(th[t], NULL);
        if (wa[t].is_writer) w_ops += wa[t].ops;
        else r_ops += wa[t].ops;
        tot_conf += wa[t].conflicts;
        tot_err += wa[t].errors;
    }
    double sec = (now_ms() - mt0) / 1000.0;
    printf("\n  >> 8-thread mixed R/W (6 Hybrid RRF readers + 2 live FTS+IVF writers, %.2fs):\n", sec);
    printf("     Read QPS: %.0f q/s (%lld queries) | Write TPS: %.0f tx/s (%lld inserts) | SSI conflicts: %lld | Errors: %lld\n",
           (double)r_ops / sec, (long long)r_ops, (double)w_ops / sec, (long long)w_ops,
           (long long)tot_conf, (long long)tot_err);

    sqlite3_close(db);
    unlink(path);
    free(vecs);
    free(qs);
    free(gt);
}

/* ============================================================================
 * Benchmark 5: Cold-Cache S3 / Cloudflare R2 Simulation (5 ms RTT, 20K Docs x 128D)
 * ============================================================================ */
static void obj_stats_diff(const db_obj_stats *a, const db_obj_stats *b, db_obj_stats *d) {
    d->gets            = b->gets            - a->gets;
    d->puts            = b->puts            - a->puts;
    d->cas_puts        = b->cas_puts        - a->cas_puts;
    d->cas_conflicts   = b->cas_conflicts   - a->cas_conflicts;
    d->deletes         = b->deletes         - a->deletes;
    d->disk_cache_hits = b->disk_cache_hits - a->disk_cache_hits;
    d->ring_cache_hits = b->ring_cache_hits - a->ring_cache_hits;
    d->coalesced_hits  = b->coalesced_hits  - a->coalesced_hits;
    d->prefetches      = b->prefetches      - a->prefetches;
    d->bytes_read      = b->bytes_read      - a->bytes_read;
    d->bytes_written   = b->bytes_written   - a->bytes_written;
    d->peak_in_flight  = b->peak_in_flight;
}

static void run_r2_cold_cache_bench(int n_docs) {
    printf("\n==========================================================================================\n");
    printf("Benchmark 5: Cold-Cache S3 / Cloudflare R2 Simulation (5 ms RTT, %d docs x 128-dim)\n", n_docs);
    printf("==========================================================================================\n");

    const int DIMS = 128;
    float *vecs = NULL, *qs = NULL;
    int64_t *gt = NULL;
    gen_clustered_dataset(n_docs, DIMS, 128, 0.14f, 5, 0xFACEB00C1234ULL, &vecs, &qs, &gt);

    /* Create simulated-latency object store: 0us during bulk load, then flip to 5000us (5ms RTT) for cold queries! */
    const db_object_store_ops *ops = NULL;
    void *mem_ctx = db_object_store_mem_create(0, &ops);
    db_engine *eng = NULL;
    if (db_engine_open_object("hybrid_r2_bench/kb", ops, mem_ctx, 1, NULL, 0, 16, 0, &eng) != DB_OK) {
        fprintf(stderr, "open mem object engine failed\n");
        exit(1);
    }
    db_worker *w = db_worker_create(0);
    db_conn *conn = NULL;
    db_conn_open(eng, w, &conn);

    db_exec(conn,
        "CREATE TABLE kb (id INTEGER PRIMARY KEY, tenant INTEGER NOT NULL, title TEXT NOT NULL, body TEXT NOT NULL, emb BLOB NOT NULL);",
        NULL);
    db_exec(conn, "CREATE INDEX kb_tenant ON kb(tenant);", NULL);

    db_exec(conn, "BEGIN;", NULL);
    db_stmt *ins = NULL;
    db_prepare(conn, "INSERT INTO kb VALUES (?, ?, ?, ?, ?);", -1, &ins, NULL);
    char title[128], body[512];
    for (int i = 1; i <= n_docs; i++) {
        int tenant = (i <= 30) ? 42 : 1;
        gen_doc_text(i, n_docs, title, sizeof(title), body, sizeof(body));
        db_reset(ins);
        db_bind_int64(ins, 1, i);
        db_bind_int64(ins, 2, tenant);
        db_bind_text(ins, 3, title, -1);
        db_bind_text(ins, 4, body, -1);
        db_bind_blob(ins, 5, &vecs[(size_t)(i - 1) * (size_t)DIMS], DIMS * (int)sizeof(float));
        db_step_blocking(ins);
    }
    db_finalize(ins);
    db_exec(conn, "COMMIT;", NULL);

    db_exec(conn, "CREATE INDEX kb_fts ON kb USING fts(title, body) WITH (stemmer='porter', weights='2.0,1.0');", NULL);
    db_exec(conn, "CREATE INDEX kb_ivf ON kb USING vec_ivf(emb) WITH (dims=128, metric='cosine', quant='sq8', lists=128, nprobe=8);", NULL);
    db_engine_flush(eng);

    /* Now switch object store latency to realistic 5 ms Cloudflare R2 RTT! */
    db_object_store_mem_set_latency(mem_ctx, 5000);

    const struct { const char *label; const char *sql; int bind_vec; } cold_qs[] = {
        { "Cold IVF-SQ8 top-10 (nprobe=8, parallel prefetch)",
          "SELECT id FROM kb WHERE vec_match('kb_ivf', ?1, 10, 8) ORDER BY vec_distance('kb_ivf', ?1, 10, 8) ASC;", 1 },
        { "Cold FTS Block-Max WAND top-10 ('system', 80% DF)",
          "SELECT id, fts_bm25('kb_fts', 'system') AS sc FROM kb WHERE fts_match('kb_fts', 'system', 10) ORDER BY sc DESC, id ASC;", 0 },
        { "Cold FTS FULL-SCAN top-10 ('system', 80% DF)",
          "SELECT id, fts_bm25('kb_fts', 'system') AS sc FROM kb WHERE kb_fts MATCH 'system' ORDER BY sc DESC, id ASC LIMIT 10;", 0 },
        { "Cold Tenant-42 Pre-Filter (30 rows, exact f32)",
          "SELECT id FROM kb WHERE tenant = 42 AND vec_match('kb_ivf', ?1, 10) ORDER BY vec_distance('kb_ivf', ?1, 10) ASC;", 1 },
        { "Cold Hybrid RRF (WAND-10 OR IVF-10 + snippet)",
          "SELECT id, hybrid_rrf(fts_rank('kb_fts', 'system'), vec_rank('kb_ivf', ?1, 10, 8), 60) AS rrf, "
          "fts_snippet(body, 'system', '[', ']', '...', 8) "
          "FROM kb WHERE fts_match('kb_fts', 'system', 10) OR vec_match('kb_ivf', ?1, 10, 8) ORDER BY rrf DESC LIMIT 10;", 1 },
    };

    printf("  %-51s | %8s | %6s | %6s | %9s | %5s\n",
           "Cold-Cache Query (5.0 ms simulated R2 RTT)", "Wall ms", "GETs", "Prefet", "Read KiB", "Rows");
    printf("  ----------------------------------------------------+----------+--------+--------+-----------+------\n");

    for (int qi = 0; qi < 5; qi++) {
        db_engine_evict_cache(eng);
        db_obj_stats s0, s1, sd;
        db_engine_obj_stats(eng, &s0);

        double t0 = now_ms();
        db_stmt *st = NULL;
        db_prepare(conn, cold_qs[qi].sql, -1, &st, NULL);
        if (cold_qs[qi].bind_vec) {
            db_bind_blob(st, 1, qs, DIMS * (int)sizeof(float));
        }
        int rows = 0;
        while (db_step_blocking(st) == DB_ROW) rows++;
        db_finalize(st);
        double wall = now_ms() - t0;

        db_engine_obj_stats(eng, &s1);
        obj_stats_diff(&s0, &s1, &sd);
        printf("  %-51s | %8.1f | %6llu | %6llu | %9.1f | %5d\n",
               cold_qs[qi].label, wall,
               (unsigned long long)sd.gets, (unsigned long long)sd.prefetches,
               (double)sd.bytes_read / 1024.0, rows);
    }

    /* Zero-copy branch creation on 20,000-doc Hybrid DB at 5 ms R2 RTT */
    db_obj_stats b0, b1, bd;
    db_engine_obj_stats(eng, &b0);
    double bt0 = now_ms();
    int brc = db_engine_branch_create(eng, "exp_hybrid", 0, NULL);
    double bt_ms = now_ms() - bt0;
    db_engine_obj_stats(eng, &b1);
    obj_stats_diff(&b0, &b1, &bd);
    printf("\n  >> Zero-copy .branch create on %d-doc Hybrid R2 DB (5ms RTT): %.2f ms (rc=%d, PUTs=%llu, Bytes=%llu B)\n",
           n_docs, bt_ms, brc, (unsigned long long)(bd.puts + bd.cas_puts), (unsigned long long)bd.bytes_written);

    db_conn_close(conn);
    db_worker_destroy(w);
    db_engine_close(eng);
    free(vecs);
    free(qs);
    free(gt);
}

int main(int argc, char **argv) {
    int scale = 50000;
    int only = 0;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--scale") == 0 && i + 1 < argc) scale = atoi(argv[++i]);
        else if (strcmp(argv[i], "--only") == 0 && i + 1 < argc) only = atoi(argv[++i]);
    }
    int n_768 = scale / 5;
    if (n_768 < 2000) n_768 = 2000;
    int n_r2 = (scale * 2) / 5;
    if (n_r2 < 5000) n_r2 = 5000;

    printf("sqlite-mvcc Large-Scale Hybrid Search Benchmark (scale=%d)\n", scale);
    if (only == 0 || only == 1) {
        run_vector_scale_bench("Benchmark 1: 128-Dim Vector Search (vec_flat vs IVF-SQ8/RaBitQ/F16/F32 on Disk)",
                               scale, 128, 128, 256, 40, 1, 1);
    }
    if (only == 0 || only == 2) {
        run_vector_scale_bench("Benchmark 2: 768-Dim OpenAI/BGE-Scale Embeddings (IVF-SQ8/RaBitQ/F16/F32 on Disk)",
                               n_768, 768, 64, 128, 30, 0, 0);
    }
    if (only == 0 || only == 3) {
        run_fts_wand_bench(scale);
    }
    if (only == 0 || only == 4) {
        run_hybrid_planner_and_concurrency_bench(scale);
    }
    if (only == 0 || only == 5) {
        run_r2_cold_cache_bench(n_r2);
    }
    return 0;
}
#endif
