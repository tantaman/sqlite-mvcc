#include "evalh.h"
#include "api.h"

TEST(example) {
    uint8_t out[16];
    Lru *c = lru_new(10);
    CHECK_EQ_I64(lru_put(c, 1, (const uint8_t *)"aaaa", 4), 0, "put 1");
    CHECK_EQ_I64(lru_put(c, 2, (const uint8_t *)"bbbb", 4), 0, "put 2");
    CHECK_EQ_I64(lru_get(c, 1, out, 16), 4, "get 1");
    CHECK(memcmp(out, "aaaa", 4) == 0, "value of 1");
    CHECK_EQ_I64(lru_put(c, 3, (const uint8_t *)"cccc", 4), 1, "put 3 evicts 2");
    CHECK_EQ_I64(lru_get(c, 2, out, 16), -1, "2 is gone");
    CHECK_EQ_I64(lru_put(c, 1, (const uint8_t *)"zz", 2), 0, "replace 1");
    CHECK_EQ_U64(lru_bytes(c), 6, "bytes");
    CHECK_EQ_I64(lru_put(c, 4, (const uint8_t *)"0123456789", 10), 2, "put 4 evicts 3 and 1");
    CHECK_EQ_I64(lru_put(c, 5, (const uint8_t *)"01234567890", 11), -1, "too large");
    CHECK_EQ_I64(lru_get(c, 4, out, 3), 10, "short get");
    CHECK(memcmp(out, "012", 3) == 0, "prefix");
    CHECK_EQ_U64(lru_count(c), 1, "count");
    CHECK(lru_remove(c, 4), "remove");
    CHECK_EQ_U64(lru_count(c), 0, "empty");
    lru_free(c);
}

TEST(many_entries) {
    uint8_t v[64] = {0}, out[64];
    Lru *c = lru_new(64 * 1000);
    for (uint64_t k = 0; k < 5000; k++) { v[0] = (uint8_t)k; lru_put(c, k, v, 64); }
    CHECK_EQ_U64(lru_count(c), 1000, "holds 1000 values of 64 bytes");
    CHECK_EQ_I64(lru_get(c, 3999, out, 64), -1, "old key evicted");
    CHECK_EQ_I64(lru_get(c, 4999, out, 64), 64, "recent key kept");
    CHECK(out[0] == (uint8_t)4999, "its value");
    lru_free(c);
}
