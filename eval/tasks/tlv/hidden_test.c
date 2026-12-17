#include "evalh.h"
#include "api.h"
#include "reference.c"

/* Parses a guarded copy of b (ending at a guard page) into a guarded recs of exactly cap
   elements, and checks that buf was not modified. */
static int64_t P(const uint8_t *b, uint64_t len, uint32_t **recsp, uint64_t cap) {
    uint8_t *bb = eh_guarded_copy(b, len);
    uint32_t *recs = eh_guarded(cap * sizeof *recs);
    *recsp = recs;
    int64_t r = tlv_parse(bb, len, recs, cap);
    CHECK(len == 0 || memcmp(bb, b, len) == 0, "buf was modified (len=%llu)", (unsigned long long)len);
    return r;
}

/* Compares against the reference: same return value, and same records on success. */
static void agree(const uint8_t *b, uint64_t len, uint64_t cap, const char *what, int iter) {
    uint32_t *want = malloc((cap + 1) * sizeof *want), *got;
    int64_t wr = ref_tlv_parse(b, len, want, cap);
    int64_t gr = P(b, len, &got, cap);
    CHECK_EQ_I64(gr, wr, "%s #%d (len=%llu cap=%llu)", what, iter, (unsigned long long)len, (unsigned long long)cap);
    if (gr == wr && wr > 0) {
        for (int64_t i = 0; i < 3 * wr; i++) {
            if (got[i] != want[i]) {
                CHECK_EQ_U64(got[i], want[i], "%s #%d: recs[%lld] (record %lld)", what, iter, (long long)i, (long long)(i / 3));
                break;
            }
        }
    }
    free(want);
}

/* A random container. Lengths are mostly small, sometimes past 255 to exercise the high
   length byte. Types cover the full byte range. Version is 1. */
static void random_container(eh_rng *r, ref_buf *w, int max_count, int checksum) {
    uint16_t count = (uint16_t)eh_below(r, (uint64_t)max_count + 1);
    ref_header(w, 1, checksum ? 1 : 0, count);
    for (int k = 0; k < count; k++) {
        uint64_t vlen = eh_below(r, 8) == 0 ? 200 + eh_below(r, 400) : eh_below(r, 24);
        ref_record(w, (uint8_t)eh_next(r), 0, vlen, (uint8_t)eh_next(r));
    }
    if (checksum) ref_trailer(w);
}

/* Initial-format tests never produce version byte 2: that version is reserved. */
static void not_v2(uint8_t *b, uint64_t len) { if (len > 2 && b[2] == 2) b[2] = 3; }

TEST(random_valid_containers) {
    eh_rng r = {101};
    ref_buf w = {0};
    for (int iter = 0; iter < 400; iter++) {
        random_container(&r, &w, 40, (int)(iter & 1));
        uint64_t count = (uint64_t)w.b[4] | (uint64_t)w.b[5] << 8;
        agree(w.b, w.len, 3 * count, "exact cap", iter);
        agree(w.b, w.len, 3 * count + eh_below(&r, 10), "spare cap", iter);
        if (count) agree(w.b, w.len, 3 * count - 1 - eh_below(&r, 3 * count), "short cap", iter);
        eh_guard_free_all();
    }
    free(w.b);
}

TEST(every_truncation) {
    eh_rng r = {202};
    ref_buf w = {0};
    for (int iter = 0; iter < 60; iter++) {
        random_container(&r, &w, 8, (int)(iter & 1));
        uint64_t count = (uint64_t)w.b[4] | (uint64_t)w.b[5] << 8;
        for (uint64_t n = 0; n < w.len; n++) {
            agree(w.b, n, 3 * count, "prefix", (int)n);
            if ((n & 63) == 63) eh_guard_free_all();
        }
        eh_guard_free_all();
    }
    free(w.b);
}

TEST(random_corruption) {
    eh_rng r = {303};
    ref_buf w = {0};
    for (int iter = 0; iter < 3000; iter++) {
        random_container(&r, &w, 6, (int)(eh_below(&r, 3) == 0));
        uint64_t count = (uint64_t)w.b[4] | (uint64_t)w.b[5] << 8;
        int flips = 1 + (int)eh_below(&r, 3);
        for (int f = 0; f < flips; f++) {
            uint64_t at = eh_below(&r, 8) < 5 ? eh_below(&r, w.len < 12 ? w.len : 12) : eh_below(&r, w.len);
            w.b[at] ^= (uint8_t)(1 + eh_below(&r, 255));
        }
        not_v2(w.b, w.len);
        uint64_t len = eh_below(&r, 4) == 0 ? w.len + eh_below(&r, 4) : w.len;  /* sometimes extra bytes */
        while (w.len < len) ref_put(&w, (uint8_t)eh_next(&r));
        agree(w.b, len, 3 * count + eh_below(&r, 4), "corrupted", iter);
        if ((iter & 63) == 63) eh_guard_free_all();
    }
    eh_guard_free_all();
    free(w.b);
}

TEST(error_precedence) {
    ref_buf w = {0};
    uint32_t *recs;
    /* bad magic beats bad version */
    ref_header(&w, 9, 0, 0); w.b[0] = 'l';
    CHECK_EQ_I64(P(w.b, w.len, &recs, 0), -1, "magic before version");
    /* unsupported flags beat a bad checksum and a too-short trailer */
    ref_header(&w, 1, 3, 0);
    CHECK_EQ_I64(P(w.b, w.len, &recs, 0), -2, "flags before trailer");
    for (int v = 0; v < 256; v++) {
        if (v == 1 || v == 2) continue;
        ref_header(&w, (uint8_t)v, 0, 0);
        CHECK_EQ_I64(P(w.b, w.len, &recs, 0), -2, "version %d", v);
    }
    for (int f = 2; f < 256; f++) {
        ref_header(&w, 1, (uint8_t)f, 0);
        CHECK_EQ_I64(P(w.b, w.len, &recs, 0), -2, "flags %d", f);
    }
    eh_guard_free_all();
    /* checksum flag with no room for a trailer */
    for (int extra = 0; extra < 4; extra++) {
        ref_header(&w, 1, 1, 0);
        for (int i = 0; i < extra; i++) ref_put(&w, 0);
        CHECK_EQ_I64(P(w.b, w.len, &recs, 0), -3, "header + %d bytes with checksum flag", extra);
    }
    /* empty container with checksum: exactly 10 bytes */
    ref_header(&w, 1, 1, 0); ref_trailer(&w);
    CHECK_EQ_I64(P(w.b, w.len, &recs, 0), 0, "empty with checksum");
    /* bad checksum beats too small recs and truncation */
    ref_header(&w, 1, 1, 5); ref_record(&w, 1, 0, 3, 0); ref_put_le(&w, 0, 4);
    CHECK_EQ_I64(P(w.b, w.len, &recs, 0), -4, "checksum before capacity");
    /* too small recs beats truncation */
    ref_header(&w, 1, 0, 5); ref_record(&w, 1, 0, 3, 0);
    CHECK_EQ_I64(P(w.b, w.len, &recs, 14), -6, "capacity before truncation");
    CHECK_EQ_I64(P(w.b, w.len, &recs, 15), -3, "truncation once capacity is fine");
    /* trailing bytes */
    ref_header(&w, 1, 0, 0); ref_put(&w, 0);
    CHECK_EQ_I64(P(w.b, w.len, &recs, 0), -5, "count 0 with a trailing byte");
    ref_header(&w, 1, 1, 1); ref_record(&w, 4, 0, 2, 0); ref_put(&w, 0); ref_trailer(&w);
    CHECK_EQ_I64(P(w.b, w.len, &recs, 3), -5, "trailing byte before the trailer");
    /* a record header cut short: type present, length cut */
    ref_header(&w, 1, 0, 1); ref_put(&w, 7); ref_put(&w, 0);
    CHECK_EQ_I64(P(w.b, w.len, &recs, 3), -3, "length field cut");
    ref_header(&w, 1, 0, 1); ref_put(&w, 7);
    CHECK_EQ_I64(P(w.b, w.len, &recs, 3), -3, "length field missing");
    ref_header(&w, 1, 0, 1);
    CHECK_EQ_I64(P(w.b, w.len, &recs, 3), -3, "record missing");
    eh_guard_free_all();
    free(w.b);
}

TEST(high_types_have_short_lengths) {
    /* In version 1 every type, including 0x80..0xFF, has a 2-byte length. */
    ref_buf w = {0};
    uint32_t *recs;
    ref_header(&w, 1, 0, 3);
    ref_record(&w, 0x80, 0, 4, 1);
    ref_record(&w, 0xFF, 0, 0, 1);
    ref_record(&w, 0xC3, 0, 300, 1);
    CHECK_EQ_I64(P(w.b, w.len, &recs, 9), 3, "count");
    uint32_t want[9] = {0x80, 9, 4, 0xFF, 16, 0, 0xC3, 19, 300};
    for (int i = 0; i < 9; i++) CHECK_EQ_U64(recs[i], want[i], "recs[%d]", i);
    eh_guard_free_all();
    free(w.b);
}

TEST(large_containers) {
    ref_buf w = {0};
    uint32_t *recs;
    /* the maximum record count, all empty values */
    ref_header(&w, 1, 1, 65535);
    for (int k = 0; k < 65535; k++) ref_record(&w, (uint8_t)k, 0, 0, 0);
    ref_trailer(&w);
    CHECK_EQ_I64(P(w.b, w.len, &recs, 3 * 65535), 65535, "65535 records");
    CHECK_EQ_U64(recs[3 * 65534], 0xFE, "last type");
    CHECK_EQ_U64(recs[3 * 65534 + 1], 6 + 3 * 65535, "last offset");
    CHECK_EQ_I64(P(w.b, w.len, &recs, 3 * 65535 - 1), -6, "65535 records, one slot short");
    /* the maximum value length; the checksum needs more than 16 bits */
    ref_header(&w, 1, 1, 2);
    ref_record(&w, 1, 0, 65535, 200);
    ref_record(&w, 2, 0, 65535, 100);
    ref_trailer(&w);
    CHECK_EQ_I64(P(w.b, w.len, &recs, 6), 2, "two 64 KiB values");
    CHECK_EQ_U64(recs[4], 9 + 65535 + 3, "second offset");
    CHECK_EQ_U64(recs[5], 65535, "second length");
    /* checksum wraps past 2^32: about 20 million bytes of 0xFF */
    ref_header(&w, 1, 1, 300);
    for (int k = 0; k < 300; k++) {
        ref_put(&w, 0xFF); ref_put_le(&w, 65535, 2);
        for (int i = 0; i < 65535; i++) ref_put(&w, 0xFF);
    }
    ref_trailer(&w);
    CHECK_EQ_I64(P(w.b, w.len, &recs, 900), 300, "checksum wraps modulo 2^32");
    w.b[w.len - 1] ^= 0x80;
    CHECK_EQ_I64(P(w.b, w.len, &recs, 900), -4, "wrapped checksum, corrupted");
    eh_guard_free_all();
    free(w.b);
}
