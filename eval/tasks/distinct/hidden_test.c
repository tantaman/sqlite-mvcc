#include "evalh.h"
#include "api.h"
#include "reference.c"

/* Runs count_distinct on a guarded copy and checks the input was not modified. */
static uint64_t CD(const uint64_t *v, uint64_t n) {
    uint64_t *g = eh_guarded_copy(v, n * sizeof *v);
    uint64_t r = count_distinct(g, n);
    CHECK(n == 0 || memcmp(g, v, n * sizeof *v) == 0, "input was modified (n=%llu)", (unsigned long long)n);
    return r;
}

TEST(edge_values) {
    const uint64_t M = 0xFFFFFFFFFFFFFFFFull;
    uint64_t a[] = {0, 0, 0}, b[] = {M}, c[] = {0, M}, d[] = {1, 0, 1, 0}, e[] = {M, M - 1, M, 1, 0};
    CHECK_EQ_U64(CD(a, 0), 0, "empty");
    CHECK_EQ_U64(CD(a, 1), 1, "{0}");
    CHECK_EQ_U64(CD(a, 3), 1, "{0,0,0}");
    CHECK_EQ_U64(CD(b, 1), 1, "{max}");
    CHECK_EQ_U64(CD(c, 2), 2, "{0,max}");
    CHECK_EQ_U64(CD(d, 4), 2, "{1,0,1,0}");
    CHECK_EQ_U64(CD(e, 5), 4, "{max,max-1,max,1,0}");
    eh_guard_free_all();
}

TEST(random_small) {
    eh_rng r = {7};
    uint64_t buf[400];
    for (int iter = 0; iter < 3000; iter++) {
        uint64_t k = 1 + eh_below(&r, 400), n = eh_below(&r, 400);
        uint64_t *pool = ref_pool(&r, k);
        ref_draw(&r, buf, n, pool, k);
        CHECK_EQ_U64(CD(buf, n), ref_count_distinct(buf, n), "iter %d (n=%llu pool=%llu)", iter, (unsigned long long)n, (unsigned long long)k);
        free(pool);
        if ((iter & 63) == 63) eh_guard_free_all();
    }
    eh_guard_free_all();
}

TEST(growth_boundaries) {
    /* exactly 2^k - 1, 2^k and 2^k + 1 distinct values, sequential and random */
    eh_rng r = {11};
    uint64_t *v = malloc((1u << 18) * 3 * sizeof *v);
    for (int k = 1; k <= 17; k++) {
        for (int64_t delta = -1; delta <= 1; delta++) {
            uint64_t d = (1ull << k) + (uint64_t)delta;
            for (int kind = 0; kind < 2; kind++) {
                uint64_t *pool = malloc(d * sizeof *pool);
                for (uint64_t i = 0; i < d; i++) pool[i] = kind ? eh_next(&r) : i;
                uint64_t n = 2 * d;
                for (uint64_t i = 0; i < n; i++) v[i] = pool[i % d];
                uint64_t want = ref_count_distinct(v, n);
                CHECK_EQ_U64(CD(v, n), want, "%llu distinct (%s)", (unsigned long long)d, kind ? "random" : "sequential");
                free(pool);
                eh_guard_free_all();
            }
        }
    }
    free(v);
}

TEST(structured_keys) {
    uint64_t n = 300000;
    uint64_t *v = malloc(n * sizeof *v);
    struct { const char *name; int shift; uint64_t mod, mul, or_; } pats[] = {
        {"i << 32", 32, 0, 1, 0}, {"i << 40", 40, 0, 1, 0}, {"(i % 4096) << 52", 52, 4096, 1, 0},
        {"(i << 32) | 7", 32, 0, 1, 7}, {"i * 2^20 + 1", 20, 0, 1, 1}, {"i", 0, 0, 1, 0},
        {"i * 65536 * 65537", 0, 0, 65536ull * 65537ull, 0}, {"(i % 1000) * 2^48", 48, 1000, 1, 0},
    };
    for (size_t p = 0; p < sizeof pats / sizeof pats[0]; p++) {
        for (uint64_t i = 0; i < n; i++) {
            uint64_t x = pats[p].mod ? i % pats[p].mod : i;
            v[i] = ((x * pats[p].mul) << pats[p].shift) | pats[p].or_;
        }
        CHECK_EQ_U64(CD(v, n), ref_count_distinct(v, n), "pattern %s", pats[p].name);
        eh_guard_free_all();
    }
    free(v);
}

TEST(large_inputs) {
    eh_rng r = {13};
    uint64_t n = 4000000, k = 1000000;
    uint64_t *v = malloc(n * sizeof *v), *pool = ref_pool(&r, k);
    ref_draw(&r, v, n, pool, k);
    CHECK_EQ_U64(CD(v, n), ref_count_distinct(v, n), "4M values from a pool of 1M");
    for (uint64_t i = 0; i < n; i++) v[i] = i * 0x9E3779B97F4A7C15ull;  /* all distinct */
    CHECK_EQ_U64(CD(v, n), n, "4M distinct values");
    free(v); free(pool);
    eh_guard_free_all();
}

TEST(many_calls) {
    eh_rng r = {17};
    uint64_t buf[64];
    uint64_t total = 0, want = 0;
    for (int iter = 0; iter < 20000; iter++) {
        uint64_t n = eh_below(&r, 64);
        for (uint64_t i = 0; i < n; i++) buf[i] = eh_below(&r, 32);
        total += count_distinct(buf, n);
        want += ref_count_distinct(buf, n);
    }
    CHECK_EQ_U64(total, want, "sum over 20000 small calls");
}
