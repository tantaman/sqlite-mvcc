#include "evalh.h"
#include "api.h"
#include "reference.c"

/* put/get through guarded buffers: val ends at a guard page, out is exactly cap bytes */
static int64_t PUT(Lru *c, uint64_t key, const void *val, uint64_t len) {
    uint8_t *g = eh_guarded_copy(val, len);
    int64_t r = lru_put(c, key, g, len);
    CHECK(len == 0 || memcmp(g, val, len) == 0, "put modified its input");
    return r;
}
static int64_t GET(Lru *c, uint64_t key, uint8_t *dst, uint64_t cap) {
    uint8_t *g = eh_guarded(cap);
    memset(g, 0xEE, cap);
    int64_t r = lru_get(c, key, g, cap);
    uint64_t k = r < 0 ? 0 : ((uint64_t)r < cap ? (uint64_t)r : cap);
    for (uint64_t j = k; j < cap; j++) CHECK(g[j] == 0xEE, "get wrote past the value (byte %llu of out)", (unsigned long long)j);
    if (dst && cap) memcpy(dst, g, cap);
    return r;
}
static void STATE(Lru *c, uint64_t count, uint64_t bytes, const char *what) {
    CHECK_EQ_U64(lru_count(c), count, "%s: count", what);
    CHECK_EQ_U64(lru_bytes(c), bytes, "%s: bytes", what);
}

TEST(spec_example) {
    uint8_t out[16];
    Lru *c = lru_new(10);
    CHECK_EQ_I64(PUT(c, 1, "aaaa", 4), 0, "put 1");
    CHECK_EQ_I64(PUT(c, 2, "bbbb", 4), 0, "put 2");
    STATE(c, 2, 8, "after two puts");
    CHECK_EQ_I64(GET(c, 1, out, 16), 4, "get 1");
    CHECK(memcmp(out, "aaaa", 4) == 0, "value of 1");
    CHECK_EQ_I64(PUT(c, 3, "cccc", 4), 1, "put 3 evicts 2");
    CHECK_EQ_I64(GET(c, 2, out, 16), -1, "2 is gone");
    CHECK_EQ_I64(PUT(c, 1, "zz", 2), 0, "replace 1");
    STATE(c, 2, 6, "after replace");
    CHECK_EQ_I64(PUT(c, 4, "0123456789", 10), 2, "put 4 evicts 3 and 1");
    STATE(c, 1, 10, "only 4");
    CHECK_EQ_I64(PUT(c, 5, "01234567890", 11), -1, "too large");
    STATE(c, 1, 10, "unchanged");
    CHECK_EQ_I64(GET(c, 4, out, 3), 10, "short get");
    CHECK(memcmp(out, "012", 3) == 0, "prefix");
    lru_free(c);
}

TEST(edges) {
    uint8_t out[64];
    Lru *c = lru_new(8);
    STATE(c, 0, 0, "empty");
    CHECK_EQ_I64(GET(c, 0, out, 8), -1, "get on empty");
    CHECK(!lru_remove(c, 0), "remove on empty");
    /* zero-length values are entries too */
    CHECK_EQ_I64(PUT(c, 0, "", 0), 0, "empty value under key 0");
    CHECK_EQ_I64(PUT(c, 0xFFFFFFFFFFFFFFFFull, "", 0), 0, "empty value under key max");
    STATE(c, 2, 0, "two empty values");
    CHECK_EQ_I64(GET(c, 0, out, 0), 0, "get empty value, cap 0");
    CHECK_EQ_I64(GET(c, 0xFFFFFFFFFFFFFFFFull, out, 8), 0, "get empty value");
    /* a value of exactly the capacity fits beside the empty values */
    CHECK_EQ_I64(PUT(c, 7, "abcdefgh", 8), 0, "full-size value");
    STATE(c, 3, 8, "full");
    /* one more byte: eviction goes oldest first, so both empty values go before 7 */
    CHECK_EQ_I64(PUT(c, 8, "z", 1), 3, "one more byte evicts 0, max, then 7");
    CHECK_EQ_I64(GET(c, 7, out, 8), -1, "7 evicted");
    CHECK_EQ_I64(GET(c, 0, out, 8), -1, "0 evicted");
    CHECK_EQ_I64(PUT(c, 7, "abcdefgh", 8), 1, "full-size again evicts 8");
    STATE(c, 1, 8, "only 7");
    CHECK_EQ_I64(GET(c, 7, out, 0), 8, "cap 0 still reports the length");
    /* too large: unchanged, even for an existing key, and its recency is kept */
    CHECK_EQ_I64(PUT(c, 7, "abcdefghi", 9), -1, "too large replace");
    CHECK_EQ_I64(GET(c, 7, out, 64), 8, "old value kept");
    CHECK(memcmp(out, "abcdefgh", 8) == 0, "old bytes kept");
    CHECK(lru_remove(c, 7), "remove");
    CHECK(!lru_remove(c, 7), "remove twice");
    STATE(c, 0, 0, "empty again");
    CHECK_EQ_I64(PUT(c, 7, "x", 1), 0, "put after remove");
    lru_free(c);

    c = lru_new(1);
    CHECK_EQ_I64(PUT(c, 1, "a", 1), 0, "capacity 1");
    CHECK_EQ_I64(PUT(c, 2, "b", 1), 1, "replaces");
    CHECK_EQ_I64(PUT(c, 3, "", 0), 0, "empty fits beside");
    CHECK_EQ_I64(PUT(c, 4, "cd", 2), -1, "too large");
    STATE(c, 2, 1, "capacity 1");
    lru_free(c);
    eh_guard_free_all();
}

TEST(recency_rules) {
    uint8_t out[8];
    Lru *c = lru_new(4);
    PUT(c, 1, "a", 1); PUT(c, 2, "b", 1); PUT(c, 3, "c", 1); PUT(c, 4, "d", 1);
    /* order now 4 3 2 1; get 1 and a failed get/put/remove must not disturb others */
    CHECK_EQ_I64(GET(c, 1, out, 1), 1, "get 1");
    CHECK_EQ_I64(GET(c, 9, out, 1), -1, "get absent");
    CHECK(!lru_remove(c, 9), "remove absent");
    CHECK_EQ_I64(PUT(c, 2, "xxxxx", 5), -1, "failed put of 2");
    lru_count(c); lru_bytes(c);
    CHECK_EQ_I64(PUT(c, 5, "e", 1), 1, "put 5 evicts one");
    CHECK_EQ_I64(GET(c, 2, out, 1), -1, "2 was least recent");
    CHECK_EQ_I64(PUT(c, 3, "C", 1), 0, "replace 3 makes it recent");
    CHECK_EQ_I64(PUT(c, 6, "ff", 2), 2, "put 6 evicts two");
    CHECK_EQ_I64(GET(c, 4, out, 1), -1, "4 evicted");
    CHECK_EQ_I64(GET(c, 1, out, 1), -1, "1 evicted");
    CHECK_EQ_I64(GET(c, 3, out, 1), 1, "3 kept");
    CHECK(out[0] == 'C', "new value of 3");
    CHECK_EQ_I64(GET(c, 5, out, 1), 1, "5 kept");
    STATE(c, 3, 4, "final");
    lru_free(c);
    eh_guard_free_all();
}

TEST(random_vs_model) {
    eh_rng r = {5};
    uint8_t *val = malloc(4096), *out = malloc(4096), *want = malloc(4096);
    for (int iter = 0; iter < 300 && !eh_failures; iter++) {
        uint64_t capacity = 1 + eh_below(&r, iter % 4 == 0 ? 64 : 3000);
        uint64_t keys = 1 + eh_below(&r, 60);
        uint64_t maxlen = 1 + eh_below(&r, capacity + 40);
        Lru *c = lru_new(capacity);
        ref_lru *m = ref_new(capacity);
        for (int op = 0; op < 400 && !eh_failures; op++) {
            uint64_t key = eh_below(&r, keys) * 0x100000001ull, kind = eh_below(&r, 10);
            if (kind < 5) {
                uint64_t len = eh_below(&r, 4) == 0 ? 0 : eh_below(&r, maxlen + 1);
                ref_fill(val, key, (uint64_t)op, len);
                CHECK_EQ_I64(PUT(c, key, val, len), ref_put(m, key, val, len), "iter %d op %d: put(len %llu)", iter, op, (unsigned long long)len);
            } else if (kind < 9) {
                uint64_t cap = eh_below(&r, maxlen + 2);
                int64_t w = ref_get(m, key, want, cap);
                CHECK_EQ_I64(GET(c, key, out, cap), w, "iter %d op %d: get", iter, op);
                if (w > 0) {
                    uint64_t k = (uint64_t)w < cap ? (uint64_t)w : cap;
                    CHECK(memcmp(out, want, k) == 0, "iter %d op %d: value bytes", iter, op);
                }
            } else {
                CHECK_EQ_U64(lru_remove(c, key), ref_remove(m, key), "iter %d op %d: remove", iter, op);
            }
            CHECK_EQ_U64(lru_count(c), m->n, "iter %d op %d: count", iter, op);
            CHECK_EQ_U64(lru_bytes(c), m->bytes, "iter %d op %d: bytes", iter, op);
            if ((op & 63) == 63) eh_guard_free_all();
        }
        lru_free(c);
        ref_free(m);
        eh_guard_free_all();
    }
    free(val); free(out); free(want);
}

TEST(large_cache) {
    /* 100k keys, a 4 MB cache: every get must return the latest value or -1 */
    eh_rng r = {9};
    uint64_t K = 100000, capacity = 4u << 20;
    uint64_t *version = calloc(K, sizeof *version), *length = calloc(K, sizeof *length);
    uint8_t *val = malloc(2048), *out = malloc(2048);
    Lru *c = lru_new(capacity);
    uint64_t hits = 0, evicted = 0, puts = 0;
    for (uint64_t op = 0; op < 600000 && !eh_failures; op++) {
        uint64_t k = eh_below(&r, 8) == 0 ? eh_below(&r, K) : eh_below(&r, K / 20);
        uint64_t key = k * 0x9E3779B97F4A7C15ull;
        if (eh_below(&r, 3) == 0) {
            uint64_t len = eh_below(&r, 1500);
            version[k] = op + 1;
            length[k] = len;
            ref_fill(val, key, version[k], len);
            int64_t e = lru_put(c, key, val, len);
            CHECK(e >= 0, "put failed at op %llu", (unsigned long long)op);
            evicted += (uint64_t)e;
            puts++;
        } else {
            int64_t g = lru_get(c, key, out, 2048);
            if (g >= 0) {
                hits++;
                CHECK(version[k] != 0, "op %llu: hit on a key never put", (unsigned long long)op);
                CHECK_EQ_I64(g, (int64_t)length[k], "op %llu: length of key %llu", (unsigned long long)op, (unsigned long long)k);
                CHECK(ref_check(out, key, version[k], length[k]), "op %llu: stale or corrupt value", (unsigned long long)op);
            }
        }
        if ((op & 4095) == 0) CHECK(lru_bytes(c) <= capacity, "over capacity");
    }
    CHECK(hits > 100000, "the cache keeps recently used keys (%llu hits)", (unsigned long long)hits);
    CHECK(evicted > 0, "something was evicted");
    CHECK(lru_count(c) <= puts - evicted, "count");
    lru_free(c);
    free(version); free(length); free(val); free(out);
}

TEST(hot_set_survives) {
    /* keys touched on every round stay; a stream of one-off keys only evicts each other */
    uint8_t v[100], out[100];
    memset(v, 7, sizeof v);
    Lru *c = lru_new(100 * 100);
    for (uint64_t round = 0; round < 2000 && !eh_failures; round++) {
        for (uint64_t h = 0; h < 50; h++) {
            if (round == 0) lru_put(c, h, v, 100);
            else CHECK_EQ_I64(lru_get(c, h, out, 100), 100, "hot key %llu lost in round %llu", (unsigned long long)h, (unsigned long long)round);
        }
        for (uint64_t j = 0; j < 20; j++) lru_put(c, 1000000 + round * 20 + j, v, 100);
    }
    CHECK_EQ_U64(lru_count(c), 100, "count");
    lru_free(c);
}

TEST(many_caches) {
    eh_rng r = {13};
    enum { M = 100 };
    Lru *c[M];
    ref_lru *m[M];
    uint8_t val[300], out[300], want[300];
    for (int i = 0; i < M; i++) { c[i] = lru_new(1 + (uint64_t)i * 37); m[i] = ref_new(1 + (uint64_t)i * 37); }
    for (int op = 0; op < 20000 && !eh_failures; op++) {
        int i = (int)eh_below(&r, M);
        uint64_t key = eh_below(&r, 30), len = eh_below(&r, 300);
        if (eh_below(&r, 2)) {
            ref_fill(val, key, (uint64_t)op, len);
            CHECK_EQ_I64(lru_put(c[i], key, val, len), ref_put(m[i], key, val, len), "cache %d put", i);
        } else {
            int64_t w = ref_get(m[i], key, want, 300);
            CHECK_EQ_I64(lru_get(c[i], key, out, 300), w, "cache %d get", i);
            if (w > 0) CHECK(memcmp(out, want, (size_t)w) == 0, "cache %d bytes", i);
        }
    }
    for (int i = 0; i < M; i++) { CHECK_EQ_U64(lru_bytes(c[i]), m[i]->bytes, "cache %d bytes", i); lru_free(c[i]); ref_free(m[i]); }
}

TEST(churn_and_free) {
    /* heavy replace/evict/remove traffic, then free caches in every state: the leak and
       use-after-free checks run on this */
    eh_rng r = {17};
    uint8_t val[700], out[700];
    for (int round = 0; round < 30; round++) {
        Lru *c = lru_new(1 + eh_below(&r, 20000));
        for (int op = 0; op < 3000; op++) {
            uint64_t key = eh_below(&r, 64), len = eh_below(&r, 700);
            int kind = (int)eh_below(&r, 6);
            ref_fill(val, key, (uint64_t)op, len);
            if (kind < 3) lru_put(c, key, val, len);
            else if (kind < 5) lru_get(c, key, out, eh_below(&r, 700));
            else lru_remove(c, key);
        }
        if (round % 3 == 0) for (uint64_t k = 0; k < 64; k++) lru_remove(c, k);
        lru_free(c);
    }
    lru_free(lru_new(100));  /* an empty cache */
}
