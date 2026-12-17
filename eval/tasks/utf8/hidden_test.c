#include "evalh.h"
#include "api.h"
#include "reference.c"

static int64_t VB(const uint8_t *p, size_t n) { return utf8_validate(eh_guarded_copy(p, n), n); }
static int64_t VS(const char *s) { return VB((const uint8_t *)s, strlen(s)); }

/* Appends the UTF-8 encoding of cp. */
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

TEST(valid_boundaries) {
    uint32_t cps[] = {0, 0x7F, 0x80, 0x7FF, 0x800, 0xFFF, 0x1000, 0xCFFF, 0xD000, 0xD7FF, 0xE000, 0xFFFD, 0xFFFF,
                      0x10000, 0x3FFFF, 0x40000, 0xFFFFF, 0x100000, 0x10FFFF};
    for (size_t i = 0; i < sizeof cps / sizeof cps[0]; i++) {
        uint8_t b[4]; size_t n = put_cp(b, cps[i]);
        CHECK_EQ_I64(VB(b, n), 1, "U+%04X", cps[i]);
    }
}

TEST(every_two_byte_prefix) {
    /* Every lead byte followed by every second byte, then valid continuations. */
    uint8_t *g = eh_guarded(4);
    for (int b0 = 0; b0 < 256; b0++) for (int b1 = 0; b1 < 256; b1++) {
        uint8_t s[4] = {(uint8_t)b0, (uint8_t)b1, 0x80, 0x80};
        memcpy(g, s, 4);
        CHECK_EQ_I64(utf8_validate(g, 4), ref_utf8_validate(s, 4), "%02x %02x 80 80", b0, b1);
        CHECK_EQ_I64(utf8_validate(g, 2), ref_utf8_validate(s, 2), "%02x %02x (2 bytes)", b0, b1);
    }
}

TEST(invalid_sequences) {
    CHECK_EQ_I64(VS("\xC0\x80"), -1, "C0 80");
    CHECK_EQ_I64(VS("\xC1\xBF"), -1, "C1 BF");
    CHECK_EQ_I64(VS("\xE0\x9F\xBF"), -1, "overlong 3-byte");
    CHECK_EQ_I64(VS("\xF0\x8F\xBF\xBF"), -1, "overlong 4-byte");
    CHECK_EQ_I64(VS("\xED\xA0\x80"), -1, "high surrogate");
    CHECK_EQ_I64(VS("\xED\xBF\xBF"), -1, "low surrogate");
    CHECK_EQ_I64(VS("\xF4\x90\x80\x80"), -1, "above U+10FFFF");
    CHECK_EQ_I64(VS("\xF5\x80\x80\x80"), -1, "F5");
    CHECK_EQ_I64(VS("\xFF"), -1, "FF");
    CHECK_EQ_I64(VS("xyz\xBF"), -4, "stray continuation");
    CHECK_EQ_I64(VS("\xC3\xA9\xC3"), -3, "truncated 2-byte at end");
    CHECK_EQ_I64(VS("\xF0\x9F\x98"), -1, "truncated 4-byte at end");
    CHECK_EQ_I64(VS("\xE2\x28\xA1"), -1, "bad second byte");
    CHECK_EQ_I64(VS("\xE2\x82\x28"), -1, "bad third byte");
    CHECK_EQ_I64(VS("\xF0\x9F\x98\x28"), -1, "bad fourth byte");
}

TEST(truncation_at_guard_page) {
    /* Every proper prefix of a multi-byte sequence, ending exactly at the guard page. */
    uint8_t b[4];
    uint32_t cps[] = {0xE9, 0x20AC, 0x1F600, 0x10FFFF};
    for (size_t i = 0; i < 4; i++) {
        size_t n = put_cp(b, cps[i]);
        for (size_t cut = 1; cut < n; cut++) {
            uint8_t s[16]; memset(s, 'a', 10); memcpy(s + 10, b, cut);
            CHECK_EQ_I64(VB(s, 10 + cut), -11, "U+%04X cut to %zu bytes", cps[i], cut);
        }
    }
}

TEST(random_valid_text) {
    eh_rng r = {8};
    uint8_t *buf = malloc(400000);
    for (int iter = 0; iter < 200; iter++) {
        size_t n = 0, cps = 0, want = (size_t)eh_below(&r, iter < 150 ? 300 : 90000);
        while (cps < want) { n += put_cp(buf + n, random_cp(&r)); cps++; }
        CHECK_EQ_I64(VB(buf, n), (int64_t)cps, "iter %d (%zu bytes)", iter, n);
        eh_guard_free_all();
    }
    free(buf);
}

TEST(random_corruption_matches_reference) {
    eh_rng r = {9};
    uint8_t *buf = malloc(100000);
    for (int iter = 0; iter < 2000; iter++) {
        size_t n = 0, want = (size_t)eh_below(&r, iter < 1800 ? 40 : 20000);
        for (size_t c = 0; c < want; c++) n += put_cp(buf + n, random_cp(&r));
        int flips = 1 + (int)eh_below(&r, 3);
        for (int f = 0; f < flips && n; f++) buf[eh_below(&r, n)] = (uint8_t)eh_next(&r);
        if (n && eh_below(&r, 4) == 0) n -= (size_t)eh_below(&r, n < 3 ? n : 3);  /* sometimes truncate */
        CHECK_EQ_I64(VB(buf, n), ref_utf8_validate(buf, n), "iter %d", iter);
        eh_guard_free_all();
    }
    free(buf);
}

TEST(long_ascii_then_error) {
    /* Catches word-at-a-time fast paths that skip over the error or misreport its offset. */
    size_t n = 100000;
    uint8_t *s = malloc(n);
    for (size_t pos = 0; pos < 70; pos++) {
        memset(s, 'x', n);
        size_t at = n - 1 - pos * 997 % 5000;
        s[at] = 0x80;
        CHECK_EQ_I64(VB(s, n), -1 - (int64_t)at, "error at %zu", at);
        s[at] = 'x';
        size_t p = at - 1 - pos % 7;  /* a valid pair spanning word boundaries */
        s[p] = 0xC3;
        s[p + 1] = 0xA9;
        CHECK_EQ_I64(VB(s, n), (int64_t)n - 1, "pair at %zu", p);
        s[p] = s[p + 1] = 'x';
        eh_guard_free_all();
    }
    free(s);
}
