#include "evalh.h"
#include "api.h"
#include "../reference.c"
#include "reference.c"

static size_t put_cp(uint8_t *o, uint32_t cp) {
    if (cp < 0x80) { o[0] = (uint8_t)cp; return 1; }
    if (cp < 0x800) { o[0] = (uint8_t)(0xC0 | cp >> 6); o[1] = (uint8_t)(0x80 | (cp & 63)); return 2; }
    if (cp < 0x10000) { o[0] = (uint8_t)(0xE0 | cp >> 12); o[1] = (uint8_t)(0x80 | ((cp >> 6) & 63)); o[2] = (uint8_t)(0x80 | (cp & 63)); return 3; }
    o[0] = (uint8_t)(0xF0 | cp >> 18); o[1] = (uint8_t)(0x80 | ((cp >> 12) & 63)); o[2] = (uint8_t)(0x80 | ((cp >> 6) & 63)); o[3] = (uint8_t)(0x80 | (cp & 63)); return 4;
}
static uint32_t random_cp(eh_rng *r) {
    for (;;) {
        uint64_t k = eh_below(r, 8);
        uint32_t cp = k < 4 ? (uint32_t)eh_below(r, 0x80) : k < 6 ? (uint32_t)eh_below(r, 0x800)
                    : k < 7 ? (uint32_t)eh_below(r, 0x10000) : (uint32_t)eh_below(r, 0x110000);
        if (cp < 0xD800 || cp > 0xDFFF) return cp;
    }
}
static int64_t T16(const uint8_t *s, size_t n, uint16_t **outp, uint64_t cap) {
    uint8_t *ss = eh_guarded_copy(s, n);
    uint16_t *out = eh_guarded(cap * 2);
    *outp = out;
    return utf8_to_utf16(ss, n, out, cap);
}

TEST(boundary_code_points) {
    uint32_t cps[] = {0, 0x7F, 0x80, 0x7FF, 0x800, 0xD7FF, 0xE000, 0xFFFF, 0x10000, 0x10FFFF};
    for (size_t i = 0; i < sizeof cps / sizeof cps[0]; i++) {
        uint8_t b[4]; size_t n = put_cp(b, cps[i]);
        uint16_t want[2]; int64_t wn = ref_utf8_to_utf16(b, n, want, 2);
        uint16_t *out;
        CHECK_EQ_I64(T16(b, n, &out, (uint64_t)wn), wn, "U+%04X exact fit", cps[i]);
        CHECK(memcmp(out, want, (size_t)wn * 2) == 0, "U+%04X units", cps[i]);
        CHECK_EQ_I64(T16(b, n, &out, (uint64_t)wn - 1), -2, "U+%04X one unit short", cps[i]);
    }
}

TEST(random_text_matches_reference) {
    eh_rng r = {41};
    uint8_t *buf = malloc(200000);
    uint16_t *want = malloc(200000 * 2);
    for (int iter = 0; iter < 300; iter++) {
        size_t n = 0, cps = (size_t)eh_below(&r, iter < 250 ? 200 : 40000);
        for (size_t c = 0; c < cps; c++) n += put_cp(buf + n, random_cp(&r));
        int64_t wn = ref_utf8_to_utf16(buf, n, want, 200000);
        uint16_t *out;
        CHECK_EQ_I64(T16(buf, n, &out, (uint64_t)wn), wn, "iter %d", iter);
        if (wn >= 0) CHECK(memcmp(out, want, (size_t)wn * 2) == 0, "iter %d units", iter);
        if (wn > 0) {
            uint64_t cap = eh_below(&r, (uint64_t)wn);
            CHECK_EQ_I64(T16(buf, n, &out, cap), -2, "iter %d cap %llu", iter, (unsigned long long)cap);
        }
        eh_guard_free_all();
    }
    free(buf); free(want);
}

TEST(invalid_input_wins_over_capacity) {
    eh_rng r = {42};
    uint8_t *buf = malloc(100000);
    uint16_t *want = malloc(100000 * 2);
    for (int iter = 0; iter < 1500; iter++) {
        size_t n = 0, cps = (size_t)eh_below(&r, 60);
        for (size_t c = 0; c < cps; c++) n += put_cp(buf + n, random_cp(&r));
        if (n) buf[eh_below(&r, n)] = (uint8_t)eh_next(&r);
        uint64_t cap = eh_below(&r, 80);
        int64_t wn = ref_utf8_to_utf16(buf, n, want, cap);
        uint16_t *out;
        int64_t got = T16(buf, n, &out, cap);
        CHECK_EQ_I64(got, wn, "iter %d cap %llu", iter, (unsigned long long)cap);
        if (got == wn && wn > 0) CHECK(memcmp(out, want, (size_t)wn * 2) == 0, "iter %d units", iter);
        eh_guard_free_all();
    }
    /* an error far beyond where the output fills up */
    size_t n = 50000;
    memset(buf, 'a', n); buf[n - 1] = 0xFF;
    uint16_t *out;
    CHECK_EQ_I64(T16(buf, n, &out, 10), -1, "error after the output is full");
    free(buf); free(want);
}
