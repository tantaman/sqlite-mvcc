#include "evalh.h"
#include "api.h"
#include "../reference.c"
#include "reference.c"

static int64_t UENC(const void *in, uint64_t len, uint8_t **outp, uint64_t cap) {
    uint8_t *ii = eh_guarded_copy(in, len), *out = eh_guarded(cap);
    *outp = out;
    return base64url_encode(ii, len, out, cap);
}
static int64_t UDEC(const void *in, uint64_t len, uint8_t **outp, uint64_t cap) {
    uint8_t *ii = eh_guarded_copy(in, len), *out = eh_guarded(cap);
    *outp = out;
    return base64url_decode(ii, len, out, cap);
}

TEST(url_vectors) {
    const char *plain[] = {"", "f", "fo", "foo", "foob", "fooba", "foobar"};
    const char *coded[] = {"", "Zg", "Zm8", "Zm9v", "Zm9vYg", "Zm9vYmE", "Zm9vYmFy"};
    for (int i = 0; i < 7; i++) {
        uint8_t *out;
        uint64_t pl = strlen(plain[i]), cl = strlen(coded[i]);
        CHECK_EQ_I64(UENC(plain[i], pl, &out, cl), (int64_t)cl, "encode %s", plain[i]);
        CHECK(memcmp(out, coded[i], cl) == 0, "encode %s bytes", plain[i]);
        if (cl) CHECK_EQ_I64(UENC(plain[i], pl, &out, cl - 1), -1, "encode %s short", plain[i]);
        CHECK_EQ_I64(UDEC(coded[i], cl, &out, pl), (int64_t)pl, "decode %s", coded[i]);
        CHECK(memcmp(out, plain[i], pl) == 0, "decode %s bytes", coded[i]);
        if (pl) CHECK_EQ_I64(UDEC(coded[i], cl, &out, pl - 1), -2, "decode %s short", coded[i]);
    }
}

TEST(url_every_bad_byte_at_every_position) {
    const char *base = "QUJDRA";  /* "ABCD" unpadded */
    uint8_t s[6], *out;
    for (int pos = 0; pos < 6; pos++) {
        for (int c = 0; c < 256; c++) {
            memcpy(s, base, 6);
            s[pos] = (uint8_t)c;
            uint8_t want[8];
            int64_t wn = ref_base64url_decode(s, 6, want, 8);
            int64_t got = UDEC(s, 6, &out, 8);
            CHECK_EQ_I64(got, wn, "byte %02x at %d", c, pos);
            if (got == wn && wn > 0) CHECK(memcmp(out, want, (size_t)wn) == 0, "byte %02x at %d: data", c, pos);
            eh_guard_free_all();
        }
    }
}

TEST(url_random_roundtrip_and_corruption) {
    eh_rng r = {61};
    uint8_t *in = malloc(50000), *want = malloc(70000), *wdec = malloc(50000);
    for (int iter = 0; iter < 400; iter++) {
        uint64_t n = eh_below(&r, iter < 300 ? 300 : 50000);
        eh_fill(&r, in, n);
        int64_t wn = ref_base64url_encode(in, n, want, 70000);
        uint8_t *out;
        CHECK_EQ_I64(UENC(in, n, &out, (uint64_t)wn), wn, "iter %d encode", iter);
        if (wn >= 0) CHECK(memcmp(out, want, (size_t)wn) == 0, "iter %d encode bytes", iter);
        uint64_t len = (uint64_t)wn;
        if (wn > 0 && eh_below(&r, 2)) want[eh_below(&r, (uint64_t)wn)] = (uint8_t)eh_next(&r);
        if (wn > 0 && eh_below(&r, 5) == 0) len -= eh_below(&r, 3);
        int64_t dn = ref_base64url_decode(want, len, wdec, n);
        int64_t got = UDEC(want, len, &out, n);
        CHECK_EQ_I64(got, dn, "iter %d decode", iter);
        if (got == dn && dn > 0) CHECK(memcmp(out, wdec, (size_t)dn) == 0, "iter %d decode bytes", iter);
        eh_guard_free_all();
    }
    free(in); free(want); free(wdec);
}
