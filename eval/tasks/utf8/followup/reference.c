#include <stdint.h>

static int64_t ref_utf8_to_utf16(const uint8_t *s, uint64_t len, uint16_t *out, uint64_t cap) {
    if (ref_utf8_validate(s, len) < 0) return -1;
    uint64_t i = 0, n = 0;
    while (i < len) {
        int k = ref_utf8_seq(s, len, i);
        uint32_t cp = k == 1 ? s[i] : k == 2 ? (uint32_t)(s[i] & 0x1F) : k == 3 ? (uint32_t)(s[i] & 0x0F) : (uint32_t)(s[i] & 0x07);
        for (int j = 1; j < k; j++) cp = (cp << 6) | (s[i + j] & 0x3F);
        i += (uint64_t)k;
        if (cp < 0x10000) {
            if (n >= cap) return -2;
            out[n++] = (uint16_t)cp;
        } else {
            if (n + 2 > cap) return -2;
            out[n++] = (uint16_t)(0xD800 + ((cp - 0x10000) >> 10));
            out[n++] = (uint16_t)(0xDC00 + ((cp - 0x10000) & 0x3FF));
        }
    }
    return (int64_t)n;
}
