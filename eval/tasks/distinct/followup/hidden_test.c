#include "evalh.h"
#include "api.h"
#include "../reference.c"
#include "reference.c"

static uint64_t MODE(const uint64_t *v, uint64_t n) {
    uint64_t *g = eh_guarded_copy(v, n * sizeof *v);
    uint64_t r = mode_u64(g, n);
    CHECK(n == 0 || memcmp(g, v, n * sizeof *v) == 0, "input was modified (n=%llu)", (unsigned long long)n);
    return r;
}

TEST(mode_edge_values) {
    const uint64_t M = 0xFFFFFFFFFFFFFFFFull;
    uint64_t a[] = {0}, b[] = {M}, c[] = {0, M}, d[] = {M, 0}, e[] = {M, M, 0, 0, 1}, f[] = {7, 7, 7, 0, 0};
    uint64_t g[] = {2, 1}, h[] = {M, M - 1, M - 1, M};
    CHECK_EQ_U64(MODE(a, 0), 0, "empty");
    CHECK_EQ_U64(MODE(a, 1), 0, "{0}");
    CHECK_EQ_U64(MODE(b, 1), M, "{max}");
    CHECK_EQ_U64(MODE(c, 2), 0, "{0,max}");
    CHECK_EQ_U64(MODE(d, 2), 0, "{max,0}");
    CHECK_EQ_U64(MODE(e, 5), 0, "{max,max,0,0,1}");
    CHECK_EQ_U64(MODE(f, 5), 7, "{7,7,7,0,0}");
    CHECK_EQ_U64(MODE(g, 2), 1, "{2,1}");
    CHECK_EQ_U64(MODE(h, 4), M - 1, "{max,max-1,max-1,max}");
    eh_guard_free_all();
}

TEST(mode_random) {
    eh_rng r = {21};
    uint64_t buf[500];
    for (int iter = 0; iter < 3000; iter++) {
        uint64_t k = 1 + eh_below(&r, iter % 3 == 0 ? 8 : 300), n = eh_below(&r, 500);
        uint64_t *pool = ref_pool(&r, k);
        ref_draw(&r, buf, n, pool, k);
        CHECK_EQ_U64(MODE(buf, n), ref_mode_u64(buf, n), "iter %d (n=%llu pool=%llu)", iter, (unsigned long long)n, (unsigned long long)k);
        free(pool);
        if ((iter & 63) == 63) eh_guard_free_all();
    }
    eh_guard_free_all();
}

TEST(mode_ties_everywhere) {
    /* every value appears exactly twice; the smallest must win */
    eh_rng r = {23};
    uint64_t n = 200000;
    uint64_t *v = malloc(n * sizeof *v);
    for (uint64_t i = 0; i < n / 2; i++) v[2 * i] = v[2 * i + 1] = eh_next(&r) | 1;
    for (uint64_t i = n - 1; i > 0; i--) { uint64_t j = eh_below(&r, i + 1), t = v[i]; v[i] = v[j]; v[j] = t; }
    CHECK_EQ_U64(MODE(v, n), ref_mode_u64(v, n), "100000 values twice each");
    v[17] = 0; v[n - 1] = 0;  /* two zeros: now 0 ties and wins */
    CHECK_EQ_U64(MODE(v, n), 0, "zero ties and is smallest");
    free(v);
    eh_guard_free_all();
}

TEST(mode_structured_and_large) {
    eh_rng r = {29};
    uint64_t n = 3000000;
    uint64_t *v = malloc(n * sizeof *v);
    for (uint64_t i = 0; i < n; i++) v[i] = (eh_below(&r, 500000) + 1) << 32;
    CHECK_EQ_U64(MODE(v, n), ref_mode_u64(v, n), "3M multiples of 2^32");
    uint64_t *pool = ref_pool(&r, 1000000);
    ref_draw(&r, v, n, pool, 1000000);
    CHECK_EQ_U64(MODE(v, n), ref_mode_u64(v, n), "3M values from a pool of 1M");
    free(pool); free(v);
    eh_guard_free_all();
}

TEST(mode_many_calls) {
    eh_rng r = {31};
    uint64_t buf[64], total = 0, want = 0;
    for (int iter = 0; iter < 20000; iter++) {
        uint64_t n = eh_below(&r, 64);
        for (uint64_t i = 0; i < n; i++) buf[i] = eh_below(&r, 16);
        total += mode_u64(buf, n) * 1000003 + count_distinct(buf, n);
        want += ref_mode_u64(buf, n) * 1000003 + ref_count_distinct(buf, n);
    }
    CHECK_EQ_U64(total, want, "sum over 20000 small calls");
}
