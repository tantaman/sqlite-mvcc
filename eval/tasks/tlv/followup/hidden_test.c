#include "evalh.h"
#include "api.h"
#include "../reference.c"
#include "reference.c"

static int64_t P(const uint8_t *b, uint64_t len, uint32_t **recsp, uint64_t cap) {
    uint8_t *bb = eh_guarded_copy(b, len);
    uint32_t *recs = eh_guarded(cap * sizeof *recs);
    *recsp = recs;
    int64_t r = tlv_parse(bb, len, recs, cap);
    CHECK(len == 0 || memcmp(bb, b, len) == 0, "buf was modified (len=%llu)", (unsigned long long)len);
    return r;
}

static void agree(const uint8_t *b, uint64_t len, uint64_t cap, const char *what, int iter) {
    uint32_t *want = malloc((cap + 1) * sizeof *want), *got;
    int64_t wr = ref_tlv_parse_v2(b, len, want, cap);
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

/* A random version 1 or 2 container. In version 2, types >= 0x80 use 4-byte lengths. */
static void random_container(eh_rng *r, ref_buf *w, int max_count, int checksum) {
    uint8_t ver = (uint8_t)(1 + eh_below(r, 2));
    uint16_t count = (uint16_t)eh_below(r, (uint64_t)max_count + 1);
    ref_header(w, ver, checksum ? 1 : 0, count);
    for (int k = 0; k < count; k++) {
        uint8_t type = (uint8_t)eh_next(r);
        uint64_t vlen = eh_below(r, 8) == 0 ? 200 + eh_below(r, 400) : eh_below(r, 24);
        ref_record(w, type, ver == 2 && (type & 0x80), vlen, (uint8_t)eh_next(r));
    }
    if (checksum) ref_trailer(w);
}

TEST(v2_random_valid) {
    eh_rng r = {1101};
    ref_buf w = {0};
    for (int iter = 0; iter < 400; iter++) {
        random_container(&r, &w, 40, (int)(iter & 1));
        uint64_t count = (uint64_t)w.b[4] | (uint64_t)w.b[5] << 8;
        agree(w.b, w.len, 3 * count, "exact cap", iter);
        if (count) agree(w.b, w.len, 3 * count - 1, "short cap", iter);
        eh_guard_free_all();
    }
    free(w.b);
}

TEST(v2_every_truncation) {
    eh_rng r = {1202};
    ref_buf w = {0};
    for (int iter = 0; iter < 40; iter++) {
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

TEST(v2_random_corruption) {
    eh_rng r = {1303};
    ref_buf w = {0};
    for (int iter = 0; iter < 3000; iter++) {
        random_container(&r, &w, 6, (int)(eh_below(&r, 3) == 0));
        uint64_t count = (uint64_t)w.b[4] | (uint64_t)w.b[5] << 8;
        int flips = 1 + (int)eh_below(&r, 3);
        for (int f = 0; f < flips; f++) {
            uint64_t at = eh_below(&r, 8) < 5 ? eh_below(&r, w.len < 12 ? w.len : 12) : eh_below(&r, w.len);
            w.b[at] ^= (uint8_t)(1 + eh_below(&r, 255));
        }
        agree(w.b, w.len, 3 * count + eh_below(&r, 4), "corrupted", iter);
        if ((iter & 63) == 63) eh_guard_free_all();
    }
    eh_guard_free_all();
    free(w.b);
}

TEST(v2_lengths_near_2_to_the_32) {
    /* Lengths that overflow 32-bit position arithmetic must still be reported as -3. */
    uint64_t lens[] = {0xFFFFFFFFull, 0xFFFFFFFEull, 0xFFFFFFF5ull, 0xFFFFFFF4ull, 0x80000000ull, 0x10000ull, 7, 6};
    ref_buf w = {0};
    uint32_t *recs;
    for (size_t i = 0; i < sizeof lens / sizeof lens[0]; i++) {
        for (int flags = 0; flags < 2; flags++) {
            ref_header(&w, 2, (uint8_t)flags, 2);
            ref_put(&w, 0x80); ref_put_le(&w, lens[i], 4);
            for (int j = 0; j < 6; j++) ref_put(&w, (uint8_t)j);  /* a few value bytes */
            ref_record(&w, 0x01, 0, 0, 0);
            if (flags) ref_trailer(&w);
            int64_t want = lens[i] == 6 ? 2 : -3;  /* only length 6 is exactly right */
            CHECK_EQ_I64(P(w.b, w.len, &recs, 6), want, "length %#llx, flags %d", (unsigned long long)lens[i], flags);
            if (want == 2) {
                CHECK_EQ_U64(recs[1], 11, "wide value offset");
                CHECK_EQ_U64(recs[4], 20, "next value offset");
            }
        }
    }
    eh_guard_free_all();
    free(w.b);
}

TEST(v2_header_rules_unchanged) {
    ref_buf w = {0};
    uint32_t *recs;
    for (int v = 0; v < 256; v++) {
        ref_header(&w, (uint8_t)v, 0, 0);
        CHECK_EQ_I64(P(w.b, w.len, &recs, 0), (v == 1 || v == 2) ? 0 : -2, "version %d", v);
    }
    ref_header(&w, 2, 2, 0);
    CHECK_EQ_I64(P(w.b, w.len, &recs, 0), -2, "v2 unknown flag");
    ref_header(&w, 2, 1, 1); ref_record(&w, 0x80, 1, 2, 0); ref_put_le(&w, 12345, 4);
    CHECK_EQ_I64(P(w.b, w.len, &recs, 0), -4, "v2 checksum before capacity");
    ref_header(&w, 2, 0, 1); ref_put(&w, 0x80); ref_put(&w, 0); ref_put(&w, 0); ref_put(&w, 0);
    CHECK_EQ_I64(P(w.b, w.len, &recs, 3), -3, "v2 wide length field cut");
    ref_header(&w, 2, 0, 1); ref_record(&w, 0x80, 1, 1, 0); ref_put(&w, 0);
    CHECK_EQ_I64(P(w.b, w.len, &recs, 3), -5, "v2 trailing byte");
    eh_guard_free_all();
    free(w.b);
}
