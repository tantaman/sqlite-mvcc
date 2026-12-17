#include "api.h"

#define MOD 65521u
#define NMAX 5552u /* largest n with 255n(n+1)/2 + (n+1)(MOD-1) < 2^32 */

uint32_t adler32(const uint8_t *buf, uint64_t len) {
    uint32_t a = 1, b = 0;
    while (len > 0) {
        uint32_t n = len < NMAX ? (uint32_t)len : NMAX;
        len -= n;
        while (n >= 16) {
            for (int k = 0; k < 16; k++) { a += buf[k]; b += a; }
            buf += 16; n -= 16;
        }
        while (n--) { a += *buf++; b += a; }
        a %= MOD; b %= MOD;
    }
    return (b << 16) | a;
}

uint64_t fnv1a64(const uint8_t *buf, uint64_t len) {
    uint64_t h = 0xcbf29ce484222325ull;
    for (uint64_t i = 0; i < len; i++) { h ^= buf[i]; h *= 0x100000001b3ull; }
    return h;
}
