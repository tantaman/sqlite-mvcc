/* Trusted, deliberately simple implementations: the oracle for differential tests. */
#include <stdint.h>

static uint32_t ref_adler32(const uint8_t *buf, uint64_t len) {
    uint32_t a = 1, b = 0;
    for (uint64_t i = 0; i < len; i++) { a = (a + buf[i]) % 65521u; b = (b + a) % 65521u; }
    return (b << 16) | a;
}

static uint64_t ref_fnv1a64(const uint8_t *buf, uint64_t len) {
    uint64_t h = 0xcbf29ce484222325ull;
    for (uint64_t i = 0; i < len; i++) { h ^= buf[i]; h *= 0x100000001b3ull; }
    return h;
}
