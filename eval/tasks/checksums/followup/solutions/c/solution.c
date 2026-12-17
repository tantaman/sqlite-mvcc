#include "api.h"

#define MOD 65521u
#define NMAX 5552u /* largest n with 255n(n+1)/2 + (n+1)(MOD-1) < 2^32 */

uint32_t adler32_update(uint32_t adler, const uint8_t *buf, uint64_t len) {
    uint32_t a = (adler & 0xFFFF) % MOD, b = (adler >> 16) % MOD;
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

uint32_t adler32(const uint8_t *buf, uint64_t len) { return adler32_update(1, buf, len); }

uint64_t fnv1a64(const uint8_t *buf, uint64_t len) {
    uint64_t h = 0xcbf29ce484222325ull;
    for (uint64_t i = 0; i < len; i++) { h ^= buf[i]; h *= 0x100000001b3ull; }
    return h;
}

static uint32_t crc_tab[8][256];
static int crc_ready;

static void crc_init(void) {
    for (uint32_t n = 0; n < 256; n++) {
        uint32_t c = n;
        for (int k = 0; k < 8; k++) c = (c >> 1) ^ (0xEDB88320u & (0u - (c & 1u)));
        crc_tab[0][n] = c;
    }
    for (uint32_t n = 0; n < 256; n++)
        for (int t = 1; t < 8; t++) crc_tab[t][n] = (crc_tab[t - 1][n] >> 8) ^ crc_tab[0][crc_tab[t - 1][n] & 0xFF];
    crc_ready = 1;
}

/* Slicing-by-8. */
uint32_t crc32(const uint8_t *buf, uint64_t len) {
    if (!crc_ready) crc_init();
    uint32_t c = 0xFFFFFFFFu;
    while (len >= 8) {
        uint32_t lo = c ^ ((uint32_t)buf[0] | (uint32_t)buf[1] << 8 | (uint32_t)buf[2] << 16 | (uint32_t)buf[3] << 24);
        c = crc_tab[7][lo & 0xFF] ^ crc_tab[6][(lo >> 8) & 0xFF] ^ crc_tab[5][(lo >> 16) & 0xFF] ^ crc_tab[4][lo >> 24] ^
            crc_tab[3][buf[4]] ^ crc_tab[2][buf[5]] ^ crc_tab[1][buf[6]] ^ crc_tab[0][buf[7]];
        buf += 8; len -= 8;
    }
    while (len--) c = (c >> 8) ^ crc_tab[0][(c ^ *buf++) & 0xFF];
    return c ^ 0xFFFFFFFFu;
}
