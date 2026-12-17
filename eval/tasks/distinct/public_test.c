#include "evalh.h"
#include "api.h"

TEST(examples) {
    uint64_t a[] = {3, 1, 3, 2, 1};
    CHECK_EQ_U64(count_distinct(a, 5), 3, "3 1 3 2 1");
    CHECK_EQ_U64(count_distinct(a, 0), 0, "empty");
    uint64_t b[] = {0, 0, 0xFFFFFFFFFFFFFFFFull, 0};
    CHECK_EQ_U64(count_distinct(b, 4), 2, "0 and 2^64-1");
}

TEST(many_values) {
    uint64_t *v = malloc(100000 * sizeof *v);
    for (uint64_t i = 0; i < 100000; i++) v[i] = (i % 1000) << 32;
    CHECK_EQ_U64(count_distinct(v, 100000), 1000, "1000 distinct multiples of 2^32");
    free(v);
}
