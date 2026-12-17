#include "evalh.h"
#include "api.h"
#include "reference.c"

/* Each call builds a counter from N keys using T threads (each thread adds its own slice
   in batches of 4096), reads a few counts back, and frees the counter. */
#define N 4000000
static uint64_t *pool64k, *keys64k, *keys16, *pool1m, *keys1m;

static void init(void) {
    if (keys64k) return;
    eh_rng r = {777};
    pool64k = ref_pool(&r, 50000);
    keys64k = malloc(N * 8); keys16 = malloc(N * 8); keys1m = malloc(N * 8);
    ref_draw(&r, keys64k, N, pool64k, 50000);
    for (uint64_t i = 0; i < N; i++) keys16[i] = pool64k[eh_below(&r, 16)];
    pool1m = ref_pool(&r, 1000000);
    ref_draw(&r, keys1m, N, pool1m, 1000000);
}

typedef struct { Counter *c; const uint64_t *keys; uint64_t n; } bjob;
static void *bworker(void *p) {
    bjob *j = p;
    for (uint64_t i = 0; i < j->n; i += 4096) counter_add(j->c, j->keys + i, j->n - i < 4096 ? j->n - i : 4096);
    return NULL;
}

typedef struct { const uint64_t *keys, *pool; uint64_t max; int threads; } bcase;
static uint64_t run_case(void *p) {
    bcase *b = p;
    Counter *c = counter_new(b->max);
    bjob jobs[8];
    for (int t = 0; t < b->threads; t++) {
        uint64_t lo = (uint64_t)N * t / b->threads, hi = (uint64_t)N * (t + 1) / b->threads;
        jobs[t] = (bjob){c, b->keys + lo, hi - lo};
    }
    if (b->threads == 1) bworker(&jobs[0]);
    else ref_run_threads(b->threads, bworker, jobs, sizeof jobs[0]);
    uint64_t check = counter_distinct(c) * 1000003;
    for (int i = 0; i < 16; i++) check = check * 31 + counter_get(c, b->pool[i]);
    counter_free(c);
    return check;
}

BENCH(add_4M_50k_keys_1_thread) { init(); bcase b = {keys64k, pool64k, 65536, 1}; eh_bench_run("add_4M_50k_keys_1_thread", run_case, &b, N, 7); }
BENCH(add_4M_50k_keys_4_threads) { init(); bcase b = {keys64k, pool64k, 65536, 4}; eh_bench_run("add_4M_50k_keys_4_threads", run_case, &b, N, 7); }
BENCH(add_4M_16_hot_keys_4_threads) { init(); bcase b = {keys16, pool64k, 1024, 4}; eh_bench_run("add_4M_16_hot_keys_4_threads", run_case, &b, N, 7); }
BENCH(add_4M_1M_keys_4_threads) { init(); bcase b = {keys1m, pool1m, 1u << 20, 4}; eh_bench_run("add_4M_1M_keys_4_threads", run_case, &b, N, 7); }
