#include "evalh.h"
#include "api.h"
#include "reference.c"

#define N 4000000
static uint64_t *rep, *uniq, *strided, *few;

static void init(void) {
    if (rep) return;
    eh_rng r = {4242};
    rep = malloc(N * 8); uniq = malloc(N * 8); strided = malloc(N * 8); few = malloc(N * 8);
    uint64_t *pool = ref_pool(&r, N / 4);
    ref_draw(&r, rep, N, pool, N / 4);                 /* 4M values, ~1M distinct */
    for (uint64_t i = 0; i < N; i++) uniq[i] = eh_next(&r);  /* 4M distinct */
    for (uint64_t i = 0; i < N; i++) strided[i] = (eh_below(&r, N / 4)) << 32;  /* ~1M distinct multiples of 2^32 */
    uint64_t *pool2 = ref_pool(&r, 1000);
    ref_draw(&r, few, N, pool2, 1000);                 /* 4M values, 1000 distinct */
    free(pool); free(pool2);
}
static uint64_t b_rep(void *c) { (void)c; return count_distinct(rep, N); }
static uint64_t b_uniq(void *c) { (void)c; return count_distinct(uniq, N); }
static uint64_t b_strided(void *c) { (void)c; return count_distinct(strided, N); }
static uint64_t b_few(void *c) { (void)c; return count_distinct(few, N); }
BENCH(count_distinct_4M_1M_distinct) { init(); eh_bench_run("count_distinct_4M_1M_distinct", b_rep, NULL, N, 7); }
BENCH(count_distinct_4M_all_distinct) { init(); eh_bench_run("count_distinct_4M_all_distinct", b_uniq, NULL, N, 7); }
BENCH(count_distinct_4M_strided_2_32) { init(); eh_bench_run("count_distinct_4M_strided_2_32", b_strided, NULL, N, 7); }
BENCH(count_distinct_4M_1000_distinct) { init(); eh_bench_run("count_distinct_4M_1000_distinct", b_few, NULL, N, 7); }
