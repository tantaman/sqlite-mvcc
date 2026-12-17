#include "evalh.h"
#include "api.h"

TEST(mode_examples) {
    uint64_t a[] = {3, 1, 3, 2, 1, 3};
    CHECK_EQ_U64(mode_u64(a, 6), 3, "3 occurs three times");
    uint64_t b[] = {5, 9, 9, 5};
    CHECK_EQ_U64(mode_u64(b, 4), 5, "tie between 5 and 9");
    CHECK_EQ_U64(mode_u64(a, 0), 0, "empty");
    uint64_t c[] = {0xFFFFFFFFFFFFFFFFull, 0, 0xFFFFFFFFFFFFFFFFull};
    CHECK_EQ_U64(mode_u64(c, 3), 0xFFFFFFFFFFFFFFFFull, "2^64-1 twice");
}

TEST(count_distinct_still_works) {
    uint64_t a[] = {3, 1, 3, 2, 1};
    CHECK_EQ_U64(count_distinct(a, 5), 3, "3 1 3 2 1");
}
