#include "evalh.h"
#include "api.h"
#include "reference.c"

static uint32_t A(const void *p, size_t n) { return adler32(eh_guarded_copy(p, n), n); }
static uint64_t F(const void *p, size_t n) { return fnv1a64(eh_guarded_copy(p, n), n); }

TEST(adler32_known_vectors) {
    CHECK_EQ_U64(A("", 0), 1u, "empty");
    CHECK_EQ_U64(A("a", 1), 0x00620062u, "a");
    CHECK_EQ_U64(A("abc", 3), 0x024d0127u, "abc");
    CHECK_EQ_U64(A("message digest", 14), 0x29750586u, "message digest");
    CHECK_EQ_U64(A("Wikipedia", 9), 0x11E60398u, "Wikipedia");
    const char *alpha = "abcdefghijklmnopqrstuvwxyz";
    CHECK_EQ_U64(A(alpha, 26), 0x90860B20u, "alphabet");
}

TEST(fnv1a64_known_vectors) {
    CHECK_EQ_U64(F("", 0), 0xcbf29ce484222325ull, "empty");
    CHECK_EQ_U64(F("a", 1), 0xaf63dc4c8601ec8cull, "a");
    CHECK_EQ_U64(F("foobar", 6), 0x85944171f73967e8ull, "foobar");
    uint8_t z = 0;
    CHECK_EQ_U64(F(&z, 1), 0xaf63bd4c8601b7dfull, "one zero byte");
}

TEST(adler32_every_small_length) {
    eh_rng r = {1};
    uint8_t buf[600];
    eh_fill(&r, buf, sizeof buf);
    for (size_t n = 0; n <= sizeof buf; n++) { CHECK_EQ_U64(A(buf, n), ref_adler32(buf, n), "len %zu", n); eh_guard_free_all(); }
}

TEST(fnv1a64_every_small_length) {
    eh_rng r = {2};
    uint8_t buf[600];
    eh_fill(&r, buf, sizeof buf);
    for (size_t n = 0; n <= sizeof buf; n++) { CHECK_EQ_U64(F(buf, n), ref_fnv1a64(buf, n), "len %zu", n); eh_guard_free_all(); }
}

/* All-0xFF input maximises both sums: catches deferred-modulo overflow bugs. */
TEST(adler32_saturating_inputs) {
    size_t sizes[] = {5551, 5552, 5553, 11104, 65536, 1u << 20, (1u << 20) + 3, 3u << 22};
    for (size_t i = 0; i < sizeof sizes / sizeof sizes[0]; i++) {
        size_t n = sizes[i];
        uint8_t *p = eh_guarded(n);
        memset(p, 0xFF, n);
        CHECK_EQ_U64(adler32(p, n), ref_adler32(p, n), "0xFF x %zu", n);
        memset(p, 0x00, n);
        CHECK_EQ_U64(adler32(p, n), ref_adler32(p, n), "0x00 x %zu", n);
    }
}

TEST(randomized_differential) {
    eh_rng r = {42};
    for (int iter = 0; iter < 200; iter++) {
        size_t n = (size_t)eh_below(&r, iter < 150 ? 20000 : 300000);
        uint8_t *p = eh_guarded(n);
        eh_fill(&r, p, n);
        CHECK_EQ_U64(adler32(p, n), ref_adler32(p, n), "adler32 iter %d len %zu", iter, n);
        CHECK_EQ_U64(fnv1a64(p, n), ref_fnv1a64(p, n), "fnv1a64 iter %d len %zu", iter, n);
        eh_guard_free_all();
    }
}

TEST(unaligned_starts) {
    eh_rng r = {7};
    uint8_t *big = eh_guarded(4096 + 64);
    eh_fill(&r, big, 4096 + 64);
    for (size_t off = 0; off < 64; off++) {
        size_t n = 4096 + 64 - off;  /* every slice ends at the guard page */
        CHECK_EQ_U64(adler32(big + off, n), ref_adler32(big + off, n), "off %zu", off);
        CHECK_EQ_U64(fnv1a64(big + off, n), ref_fnv1a64(big + off, n), "off %zu", off);
    }
}

TEST(large_buffer) {
    size_t n = (size_t)64 << 20;
    uint8_t *p = eh_guarded(n);
    eh_rng r = {99};
    for (size_t i = 0; i < n; i += 8) { uint64_t v = eh_next(&r); memcpy(p + i, &v, 8); }
    CHECK_EQ_U64(adler32(p, n), ref_adler32(p, n), "64 MiB");
    CHECK_EQ_U64(fnv1a64(p, n), ref_fnv1a64(p, n), "64 MiB");
}
