#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static int ref_cmp_u64(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return x < y ? -1 : x > y;
}
static uint64_t *ref_sorted_copy(const uint64_t *v, uint64_t n) {
    uint64_t *c = malloc(n * sizeof *c + 1);
    if (n) memcpy(c, v, n * sizeof *c);
    qsort(c, n, sizeof *c, ref_cmp_u64);
    return c;
}
static uint64_t ref_count_distinct(const uint64_t *v, uint64_t n) {
    uint64_t *c = ref_sorted_copy(v, n), d = 0;
    for (uint64_t i = 0; i < n; i++) d += i == 0 || c[i] != c[i - 1];
    free(c);
    return d;
}

/* Test data: values drawn from a pool of `k` values that includes the edge cases. */
static uint64_t *ref_pool(eh_rng *r, uint64_t k) {
    static const uint64_t special[] = {0, 0xFFFFFFFFFFFFFFFFull, 1, 0x8000000000000000ull, 0x100000000ull};
    uint64_t *p = malloc((k + 1) * sizeof *p);
    for (uint64_t i = 0; i < k; i++) p[i] = i < 5 && eh_below(r, 2) ? special[i] : eh_next(r);
    return p;
}
static void ref_draw(eh_rng *r, uint64_t *out, uint64_t n, const uint64_t *pool, uint64_t k) {
    for (uint64_t i = 0; i < n; i++) out[i] = pool[eh_below(r, k)];
}
