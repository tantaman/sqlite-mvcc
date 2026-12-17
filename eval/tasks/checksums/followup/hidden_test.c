#include "evalh.h"
#include "api.h"
#include "../reference.c"
#include "reference.c"

static uint32_t C(const void *p, size_t n) { return crc32(eh_guarded_copy(p, n), n); }
static uint32_t U(uint32_t s, const void *p, size_t n) { return adler32_update(s, eh_guarded_copy(p, n), n); }

TEST(crc32_known_vectors) {
    CHECK_EQ_U64(C("", 0), 0u, "empty");
    CHECK_EQ_U64(C("a", 1), 0xE8B7BE43u, "a");
    CHECK_EQ_U64(C("abc", 3), 0x352441C2u, "abc");
    CHECK_EQ_U64(C("123456789", 9), 0xCBF43926u, "123456789");
    CHECK_EQ_U64(C("The quick brown fox jumps over the lazy dog", 43), 0x414FA339u, "fox");
}

TEST(crc32_every_small_length) {
    eh_rng r = {11};
    uint8_t buf[600];
    eh_fill(&r, buf, sizeof buf);
    for (size_t n = 0; n <= sizeof buf; n++) { CHECK_EQ_U64(C(buf, n), ref_crc32(buf, n), "len %zu", n); eh_guard_free_all(); }
}

TEST(crc32_randomized_and_unaligned) {
    eh_rng r = {12};
    for (int iter = 0; iter < 100; iter++) {
        size_t n = (size_t)eh_below(&r, 200000);
        uint8_t *p = eh_guarded(n);
        eh_fill(&r, p, n);
        CHECK_EQ_U64(crc32(p, n), ref_crc32(p, n), "iter %d len %zu", iter, n);
        size_t off = n ? (size_t)eh_below(&r, n < 16 ? n : 16) : 0;
        CHECK_EQ_U64(crc32(p + off, n - off), ref_crc32(p + off, n - off), "iter %d off %zu", iter, off);
        eh_guard_free_all();
    }
}

TEST(crc32_large) {
    size_t n = (size_t)32 << 20;
    uint8_t *p = eh_guarded(n);
    eh_rng r = {13};
    eh_fill(&r, p, n);
    CHECK_EQ_U64(crc32(p, n), ref_crc32(p, n), "32 MiB");
}

TEST(adler32_update_identities) {
    eh_rng r = {21};
    for (int iter = 0; iter < 300; iter++) {
        size_t n = (size_t)eh_below(&r, 30000);
        uint8_t *p = eh_guarded(n);
        eh_fill(&r, p, n);
        size_t cut = n ? (size_t)eh_below(&r, n + 1) : 0;
        uint32_t whole = ref_adler32(p, n);
        CHECK_EQ_U64(adler32_update(1, p, n), whole, "from 1, len %zu", n);
        CHECK_EQ_U64(adler32_update(adler32(p, cut), p + cut, n - cut), whole, "split %zu/%zu", cut, n);
        eh_guard_free_all();
    }
}

TEST(adler32_update_arbitrary_states) {
    eh_rng r = {22};
    for (int iter = 0; iter < 500; iter++) {
        uint32_t a = (uint32_t)eh_below(&r, 65521), b = (uint32_t)eh_below(&r, 65521);
        uint32_t s = (b << 16) | a;
        size_t n = (size_t)eh_below(&r, iter < 400 ? 64 : 20000);
        uint8_t buf[20000];
        eh_fill(&r, buf, n);
        CHECK_EQ_U64(U(s, buf, n), ref_adler32_update(s, buf, n), "state %08x len %zu", s, n);
        eh_guard_free_all();
    }
    /* The worst case for deferred reduction: maximal state and all-0xFF data. */
    size_t n = 1u << 20;
    uint8_t *p = eh_guarded(n);
    memset(p, 0xFF, n);
    uint32_t s = (65520u << 16) | 65520u;
    CHECK_EQ_U64(adler32_update(s, p, n), ref_adler32_update(s, p, n), "max state, 0xFF x 1 MiB");
}
