#include "evalh.h"
#include "api.h"
#include "reference.c"

static int64_t mixed_signed(eh_rng *r) {
    int bits = (int)eh_below(r, 64);
    int64_t v = (int64_t)(bits == 0 ? 0 : eh_next(r) & ((1ull << bits) - 1));
    return eh_below(r, 2) ? -v - (int64_t)eh_below(r, 2) : v;
}

TEST(zigzag_known_values) {
    struct { int64_t v; int n; uint8_t b[10]; } cases[] = {
        {0, 1, {0}}, {-1, 1, {1}}, {1, 1, {2}}, {-64, 1, {0x7f}}, {64, 2, {0x80, 1}},
        {INT64_MAX, 10, {0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01}},
        {INT64_MIN, 10, {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01}},
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        int64_t *v = eh_guarded_copy(&cases[i].v, 8);
        uint8_t *out = eh_guarded((size_t)cases[i].n);
        int64_t r = zigzag_encode(v, 1, out, (uint64_t)cases[i].n);
        CHECK_EQ_I64(r, cases[i].n, "length of %lld", (long long)cases[i].v);
        if (r == cases[i].n) CHECK(memcmp(out, cases[i].b, (size_t)cases[i].n) == 0, "bytes of %lld", (long long)cases[i].v);
        int64_t *back = eh_guarded(8);
        CHECK_EQ_I64(zigzag_decode(out, (uint64_t)cases[i].n, back, 1), 1, "decode %lld", (long long)cases[i].v);
        CHECK_EQ_I64(back[0], cases[i].v, "round trip");
        CHECK_EQ_I64(zigzag_encode(v, 1, out + 1, (uint64_t)cases[i].n - 1), -1, "one byte short");
    }
}

TEST(zigzag_matches_reference) {
    eh_rng r = {31};
    for (int iter = 0; iter < 300; iter++) {
        uint64_t n = eh_below(&r, 2000);
        int64_t *vals = eh_guarded(n * 8);
        for (uint64_t i = 0; i < n; i++) vals[i] = mixed_signed(&r);
        uint8_t *want = malloc(n * 10 + 1);
        int64_t wn = ref_zigzag_encode(vals, n, want, n * 10);
        uint64_t cap = eh_below(&r, 4) == 0 && wn > 0 ? (uint64_t)wn - 1 - eh_below(&r, (uint64_t)wn) : (uint64_t)wn;
        uint8_t *out = eh_guarded(cap);
        int64_t got = zigzag_encode(vals, n, out, cap);
        CHECK_EQ_I64(got, ref_zigzag_encode(vals, n, want, cap), "iter %d cap %llu", iter, (unsigned long long)cap);
        if (got >= 0) {
            ref_zigzag_encode(vals, n, want, cap);
            CHECK(memcmp(out, want, (size_t)got) == 0, "iter %d bytes", iter);
            int64_t *back = eh_guarded(n * 8);
            CHECK_EQ_I64(zigzag_decode(out, (uint64_t)got, back, n), (int64_t)n, "iter %d decode", iter);
            CHECK(n == 0 || memcmp(back, vals, n * 8) == 0, "iter %d round trip", iter);
        }
        free(want);
    }
        eh_guard_free_all();
}

TEST(zigzag_decode_errors_match_reference) {
    eh_rng r = {32};
    for (int iter = 0; iter < 3000; iter++) {
        uint64_t len = eh_below(&r, 48);
        uint8_t *in = eh_guarded(len);
        for (uint64_t i = 0; i < len; i++) {
            uint64_t k = eh_below(&r, 4);
            in[i] = k == 0 ? (uint8_t)eh_below(&r, 128) : (k == 3 ? (uint8_t)eh_below(&r, 3) : (uint8_t)(0x80 | eh_next(&r)));
        }
        uint64_t cap = eh_below(&r, 10);
        int64_t want[48];
        int64_t wn = ref_zigzag_decode(in, len, want, cap);
        int64_t *out = eh_guarded(cap * 8);
        int64_t got = zigzag_decode(in, len, out, cap);
        CHECK_EQ_I64(got, wn, "iter %d", iter);
        if (got == wn && wn > 0) CHECK(memcmp(out, want, (size_t)wn * 8) == 0, "iter %d values", iter);
        eh_guard_free_all();
    }
}
