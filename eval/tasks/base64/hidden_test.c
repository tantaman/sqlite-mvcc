#include "evalh.h"
#include "api.h"
#include "reference.c"

static int64_t ENC(const void *in, uint64_t len, uint8_t **outp, uint64_t cap) {
    uint8_t *ii = eh_guarded_copy(in, len), *out = eh_guarded(cap);
    *outp = out;
    return base64_encode(ii, len, out, cap);
}
static int64_t DEC(const void *in, uint64_t len, uint8_t **outp, uint64_t cap) {
    uint8_t *ii = eh_guarded_copy(in, len), *out = eh_guarded(cap);
    *outp = out;
    return base64_decode(ii, len, out, cap);
}
static int64_t DECS(const char *s, uint64_t cap) { uint8_t *o; return DEC(s, strlen(s), &o, cap); }

TEST(rfc4648_vectors) {
    const char *plain[] = {"", "f", "fo", "foo", "foob", "fooba", "foobar"};
    const char *coded[] = {"", "Zg==", "Zm8=", "Zm9v", "Zm9vYg==", "Zm9vYmE=", "Zm9vYmFy"};
    for (int i = 0; i < 7; i++) {
        uint8_t *out;
        uint64_t pl = strlen(plain[i]), cl = strlen(coded[i]);
        CHECK_EQ_I64(ENC(plain[i], pl, &out, cl), (int64_t)cl, "encode %s", plain[i]);
        CHECK(memcmp(out, coded[i], cl) == 0, "encode %s bytes", plain[i]);
        CHECK_EQ_I64(DEC(coded[i], cl, &out, pl), (int64_t)pl, "decode %s", coded[i]);
        CHECK(memcmp(out, plain[i], pl) == 0, "decode %s bytes", coded[i]);
    }
}

TEST(all_byte_values) {
    uint8_t in[256];
    for (int i = 0; i < 256; i++) in[i] = (uint8_t)i;
    uint8_t want[400], *out, *back;
    int64_t wn = ref_base64_encode(in, 256, want, sizeof want);
    CHECK_EQ_I64(ENC(in, 256, &out, (uint64_t)wn), wn, "encode 0..255");
    CHECK(memcmp(out, want, (size_t)wn) == 0, "encode 0..255 bytes");
    CHECK_EQ_I64(DEC(want, (uint64_t)wn, &back, 256), 256, "decode 0..255");
    CHECK(memcmp(back, in, 256) == 0, "round trip 0..255");
}

TEST(capacity_edges) {
    eh_rng r = {51};
    for (int iter = 0; iter < 500; iter++) {
        uint64_t n = eh_below(&r, 50);
        uint8_t in[50], want[80];
        eh_fill(&r, in, n);
        int64_t wn = ref_base64_encode(in, n, want, sizeof want);
        uint8_t *out;
        CHECK_EQ_I64(ENC(in, n, &out, (uint64_t)wn), wn, "encode exact, n=%llu", (unsigned long long)n);
        if (wn > 0) CHECK_EQ_I64(ENC(in, n, &out, (uint64_t)wn - 1), -1, "encode short, n=%llu", (unsigned long long)n);
        CHECK_EQ_I64(DEC(want, (uint64_t)wn, &out, n), (int64_t)n, "decode exact, n=%llu", (unsigned long long)n);
        if (n > 0) CHECK_EQ_I64(DEC(want, (uint64_t)wn, &out, n - 1), -2, "decode short, n=%llu", (unsigned long long)n);
        eh_guard_free_all();
    }
}

TEST(invalid_inputs) {
    CHECK_EQ_I64(DECS("Z", 8), -1, "length 1");
    CHECK_EQ_I64(DECS("Zg", 8), -1, "length 2");
    CHECK_EQ_I64(DECS("Zm9vY", 8), -1, "length 5");
    CHECK_EQ_I64(DECS("====", 8), -1, "all padding");
    CHECK_EQ_I64(DECS("Z===", 8), -1, "three padding");
    CHECK_EQ_I64(DECS("Zg=A", 8), -1, "padding then data");
    CHECK_EQ_I64(DECS("Zg==Zg==", 8), -1, "padding in the middle");
    CHECK_EQ_I64(DECS("Zm8=Zm8=", 8), -1, "single padding in the middle");
    CHECK_EQ_I64(DECS("Zh==", 8), -1, "non-zero bits after one byte");
    CHECK_EQ_I64(DECS("Zm9=", 8), -1, "non-zero bits after two bytes");
    CHECK_EQ_I64(DECS("Zm9v\n", 8), -1, "trailing newline");
    CHECK_EQ_I64(DECS("Zm9-", 8), -1, "url-safe character");
    CHECK_EQ_I64(DECS("Zm9_", 8), -1, "url-safe character");
    CHECK_EQ_I64(DECS("Zm9vYmFy", 8), 6, "valid control");
}

TEST(every_bad_byte_at_every_position) {
    const char *base = "QUJDRA==";  /* "ABCD" */
    uint8_t s[8], *out;
    for (int pos = 0; pos < 8; pos++) {
        for (int c = 0; c < 256; c++) {
            memcpy(s, base, 8);
            s[pos] = (uint8_t)c;
            uint8_t want[8];
            int64_t wn = ref_base64_decode(s, 8, want, 8);
            int64_t got = DEC(s, 8, &out, 8);
            CHECK_EQ_I64(got, wn, "byte %02x at %d", c, pos);
            if (got == wn && wn > 0) CHECK(memcmp(out, want, (size_t)wn) == 0, "byte %02x at %d: data", c, pos);
            eh_guard_free_all();
        }
    }
}

TEST(invalid_wins_over_capacity) {
    CHECK_EQ_I64(DECS("Zm9vYmF!", 0), -1, "bad char, no room");
    CHECK_EQ_I64(DECS("Zh==", 0), -1, "bad bits, no room");
    CHECK_EQ_I64(DECS("Zm9vYmFyZm9vYmFyZm9vYmFyZm9vYmF*", 3), -1, "bad char at the end, little room");
    CHECK_EQ_I64(DECS("Zm9vYmFyZm9vYmFyZm9vYmFyZm9vYmFy", 3), -2, "valid, little room");
}

TEST(random_roundtrip_and_corruption) {
    eh_rng r = {52};
    uint8_t *in = malloc(100000), *want = malloc(140000), *wdec = malloc(100000);
    for (int iter = 0; iter < 400; iter++) {
        uint64_t n = eh_below(&r, iter < 300 ? 300 : 100000);
        eh_fill(&r, in, n);
        int64_t wn = ref_base64_encode(in, n, want, 140000);
        uint8_t *out;
        CHECK_EQ_I64(ENC(in, n, &out, (uint64_t)wn), wn, "iter %d encode", iter);
        if (wn >= 0) CHECK(memcmp(out, want, (size_t)wn) == 0, "iter %d encode bytes", iter);
        if (wn > 0 && eh_below(&r, 2)) want[eh_below(&r, (uint64_t)wn)] = (uint8_t)eh_next(&r);
        int64_t dn = ref_base64_decode(want, (uint64_t)wn, wdec, n);
        int64_t got = DEC(want, (uint64_t)wn, &out, n);
        CHECK_EQ_I64(got, dn, "iter %d decode", iter);
        if (got == dn && dn > 0) CHECK(memcmp(out, wdec, (size_t)dn) == 0, "iter %d decode bytes", iter);
        eh_guard_free_all();
    }
    free(in); free(want); free(wdec);
}
