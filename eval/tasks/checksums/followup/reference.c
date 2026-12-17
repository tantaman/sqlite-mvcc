#include <stdint.h>

static uint32_t ref_adler32_update(uint32_t adler, const uint8_t *buf, uint64_t len) {
    uint32_t a = adler & 0xFFFF, b = adler >> 16;
    for (uint64_t i = 0; i < len; i++) { a = (a + buf[i]) % 65521u; b = (b + a) % 65521u; }
    return (b << 16) | a;
}

static uint32_t ref_crc32(const uint8_t *buf, uint64_t len) {
    uint32_t c = 0xFFFFFFFFu;
    for (uint64_t i = 0; i < len; i++) {
        c ^= buf[i];
        for (int k = 0; k < 8; k++) c = (c >> 1) ^ (0xEDB88320u & (0u - (c & 1u)));
    }
    return c ^ 0xFFFFFFFFu;
}
