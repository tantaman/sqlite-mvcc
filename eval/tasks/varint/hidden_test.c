#include "evalh.h"
#include "api.h"
#include "reference.c"

/* Values with a spread of encoded lengths: biased toward small numbers like real data. */
static uint64_t mixed_value(eh_rng *r) {
    int bits = (int)eh_below(r, 65);
    uint64_t v = eh_next(r);
    return bits == 64 ? v : (bits == 0 ? 0 : v & ((1ull << bits) - 1));
}

static int64_t ENC(const uint64_t *v, uint64_t n, uint8_t **outp, uint64_t cap) {
    uint64_t *vv = eh_guarded_copy(v, n * sizeof *v);
    uint8_t *out = eh_guarded(cap);
    *outp = out;
    return varint_encode(vv, n, out, cap);
}
static int64_t DEC(const uint8_t *in, uint64_t len, uint64_t **outp, uint64_t cap) {
    uint8_t *ii = eh_guarded_copy(in, len);
    uint64_t *out = eh_guarded(cap * sizeof *out);
    *outp = out;
    return varint_decode(ii, len, out, cap);
}

TEST(encode_known_values) {
    struct { uint64_t v; int n; uint8_t b[10]; } cases[] = {
        {0, 1, {0}}, {1, 1, {1}}, {127, 1, {0x7f}}, {128, 2, {0x80, 1}}, {300, 2, {0xac, 2}},
        {16383, 2, {0xff, 0x7f}}, {16384, 3, {0x80, 0x80, 1}},
        {0xFFFFFFFFull, 5, {0xff, 0xff, 0xff, 0xff, 0x0f}},
        {1ull << 63, 10, {0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01}},
        {0xFFFFFFFFFFFFFFFFull, 10, {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01}},
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        uint8_t *out;
        int64_t r = ENC(&cases[i].v, 1, &out, (uint64_t)cases[i].n);  /* exact fit, at the guard page */
        CHECK_EQ_I64(r, cases[i].n, "length of %llu", (unsigned long long)cases[i].v);
        if (r == cases[i].n) CHECK(memcmp(out, cases[i].b, (size_t)cases[i].n) == 0, "bytes of %llu", (unsigned long long)cases[i].v);
    }
}

TEST(encode_capacity_edges) {
    eh_rng r = {3};
    for (int iter = 0; iter < 400; iter++) {
        uint64_t n = eh_below(&r, 40);
        uint64_t vals[40];
        for (uint64_t i = 0; i < n; i++) vals[i] = mixed_value(&r);
        uint8_t tmp[400];
        int64_t need = ref_varint_encode(vals, n, tmp, sizeof tmp);
        uint8_t *out;
        CHECK_EQ_I64(ENC(vals, n, &out, (uint64_t)need), need, "exact capacity, n=%llu", (unsigned long long)n);
        if (need > 0) {
            CHECK_EQ_I64(ENC(vals, n, &out, (uint64_t)need - 1), -1, "one byte short, n=%llu", (unsigned long long)n);
            CHECK_EQ_I64(ENC(vals, n, &out, 0), -1, "zero capacity, n=%llu", (unsigned long long)n);
        }
        eh_guard_free_all();
    }
    uint8_t *out;
    CHECK_EQ_I64(ENC(NULL, 0, &out, 0), 0, "nothing to encode, no space");
}

TEST(encode_matches_reference) {
    eh_rng r = {4};
    for (int iter = 0; iter < 200; iter++) {
        uint64_t n = eh_below(&r, 3000);
        uint64_t *vals = malloc((n + 1) * 8);
        for (uint64_t i = 0; i < n; i++) vals[i] = mixed_value(&r);
        uint8_t *want = malloc(n * 10 + 1);
        int64_t wn = ref_varint_encode(vals, n, want, n * 10);
        uint8_t *out;
        int64_t got = ENC(vals, n, &out, n * 10);
        CHECK_EQ_I64(got, wn, "iter %d", iter);
        if (got == wn) CHECK(memcmp(out, want, (size_t)wn) == 0, "iter %d bytes differ", iter);
        eh_guard_free_all();
        free(vals); free(want);
    }
}

TEST(decode_known_inputs) {
    uint64_t *out;
    uint8_t a[] = {0x80, 0x00};  /* non-minimal zero */
    CHECK_EQ_I64(DEC(a, 2, &out, 1), 1, "80 00"); CHECK_EQ_U64(out[0], 0u, "80 00 value");
    uint8_t b[] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01};
    CHECK_EQ_I64(DEC(b, 10, &out, 1), 1, "max u64"); CHECK_EQ_U64(out[0], 0xFFFFFFFFFFFFFFFFull, "max u64 value");
    uint8_t c[] = {0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00};
    CHECK_EQ_I64(DEC(c, 10, &out, 1), 1, "10-byte zero"); CHECK_EQ_U64(out[0], 0u, "10-byte zero value");
    CHECK_EQ_I64(DEC(NULL, 0, &out, 0), 0, "empty input, no space");
}

TEST(decode_errors) {
    uint64_t *out;
    uint8_t t1[] = {0x80};
    CHECK_EQ_I64(DEC(t1, 1, &out, 4), -1, "lone continuation byte");
    uint8_t t2[] = {0x01, 0x02, 0xff, 0xff};
    CHECK_EQ_I64(DEC(t2, 4, &out, 4), -1, "ends inside the third value");
    uint8_t o1[] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02};
    CHECK_EQ_I64(DEC(o1, 10, &out, 4), -2, "10th byte 2");
    uint8_t o2[] = {0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00};
    CHECK_EQ_I64(DEC(o2, 11, &out, 4), -2, "11 bytes");
    uint8_t o3[] = {0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80};
    CHECK_EQ_I64(DEC(o3, 10, &out, 4), -2, "10th byte has continuation, input ends: -2 comes first");
    uint8_t o4[] = {0x05, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f, 0x01};
    CHECK_EQ_I64(DEC(o4, 12, &out, 4), -2, "overflow in the second value");
    uint8_t m1[] = {0x01, 0x02, 0x03};
    CHECK_EQ_I64(DEC(m1, 3, &out, 2), -3, "three values, room for two");
    CHECK_EQ_I64(DEC(m1, 3, &out, 0), -3, "room for none");
    CHECK_EQ_I64(DEC(m1, 3, &out, 3), 3, "exactly enough room");
    uint8_t m2[] = {0x01, 0x02, 0x83};
    CHECK_EQ_I64(DEC(m2, 3, &out, 2), -1, "the extra value is truncated: -1, not -3");
}

TEST(decode_roundtrip) {
    eh_rng r = {5};
    for (int iter = 0; iter < 200; iter++) {
        uint64_t n = eh_below(&r, 5000);
        uint64_t *vals = malloc((n + 1) * 8);
        for (uint64_t i = 0; i < n; i++) vals[i] = mixed_value(&r);
        uint8_t *enc = malloc(n * 10 + 1);
        int64_t len = ref_varint_encode(vals, n, enc, n * 10);
        uint64_t *out;
        int64_t got = DEC(enc, (uint64_t)len, &out, n);
        CHECK_EQ_I64(got, (int64_t)n, "iter %d", iter);
        if (got == (int64_t)n) CHECK(n == 0 || memcmp(out, vals, n * 8) == 0, "iter %d values differ", iter);
        eh_guard_free_all();
        free(vals); free(enc);
    }
}

TEST(decode_random_bytes_match_reference) {
    eh_rng r = {6};
    for (int iter = 0; iter < 3000; iter++) {
        uint64_t len = eh_below(&r, 64);
        uint8_t in[64];
        for (uint64_t i = 0; i < len; i++) {
            uint64_t k = eh_below(&r, 4);  /* lots of continuation bytes */
            in[i] = k == 0 ? (uint8_t)eh_below(&r, 128) : (k == 3 ? (uint8_t)eh_below(&r, 3) : (uint8_t)(0x80 | eh_next(&r)));
        }
        uint64_t cap = eh_below(&r, 12);
        uint64_t want[64];
        int64_t wn = ref_varint_decode(in, len, want, cap);
        uint64_t *out;
        int64_t got = DEC(in, len, &out, cap);
        CHECK_EQ_I64(got, wn, "iter %d len %llu cap %llu", iter, (unsigned long long)len, (unsigned long long)cap);
        if (got == wn && wn > 0) CHECK(memcmp(out, want, (size_t)wn * 8) == 0, "iter %d values differ", iter);
        eh_guard_free_all();
    }
}
