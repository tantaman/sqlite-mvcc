#include "evalh.h"
#include "api.h"

static uint8_t *big;
static uint8_t *small;
#define BIG (4u << 20)
#define SMALL_N 4096
#define SMALL_LEN 37

static void init(void) {
    if (big) return;
    big = malloc(BIG); small = malloc((size_t)SMALL_N * SMALL_LEN);
    eh_rng r = {5};
    eh_fill(&r, big, BIG); eh_fill(&r, small, (size_t)SMALL_N * SMALL_LEN);
}
static uint64_t b_adler_big(void *c) { (void)c; return adler32(big, BIG); }
static uint64_t b_fnv_big(void *c) { (void)c; return fnv1a64(big, BIG); }
static uint64_t b_adler_small(void *c) {
    (void)c; uint64_t s = 0;
    for (int i = 0; i < SMALL_N; i++) s += adler32(small + (size_t)i * SMALL_LEN, SMALL_LEN);
    return s;
}
static uint64_t b_fnv_small(void *c) {
    (void)c; uint64_t s = 0;
    for (int i = 0; i < SMALL_N; i++) s ^= fnv1a64(small + (size_t)i * SMALL_LEN, SMALL_LEN);
    return s;
}
BENCH(adler32_4MiB) { init(); eh_bench_run("adler32_4MiB", b_adler_big, NULL, BIG, 9); }
BENCH(fnv1a64_4MiB) { init(); eh_bench_run("fnv1a64_4MiB", b_fnv_big, NULL, BIG, 9); }
BENCH(adler32_4096x37B) { init(); eh_bench_run("adler32_4096x37B", b_adler_small, NULL, (uint64_t)SMALL_N * SMALL_LEN, 9); }
BENCH(fnv1a64_4096x37B) { init(); eh_bench_run("fnv1a64_4096x37B", b_fnv_small, NULL, (uint64_t)SMALL_N * SMALL_LEN, 9); }
