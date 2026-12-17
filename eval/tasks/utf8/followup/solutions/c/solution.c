#include <string.h>
#include "api.h"

static inline int cont(uint8_t x) { return (x & 0xC0) == 0x80; }

int64_t utf8_validate(const uint8_t *s, uint64_t len) {
    uint64_t i = 0;
    int64_t count = 0;
    while (i < len) {
        if (len - i >= 16) { /* ASCII fast path, 16 bytes at a time */
            uint64_t w0, w1;
            memcpy(&w0, s + i, 8); memcpy(&w1, s + i + 8, 8);
            if (((w0 | w1) & 0x8080808080808080ull) == 0) { i += 16; count += 16; continue; }
        }
        uint8_t b = s[i];
        uint64_t left = len - i;
        if (b < 0x80) { i++; count++; continue; }
        if (b >= 0xC2 && b <= 0xDF) {
            if (left < 2 || !cont(s[i + 1])) return -1 - (int64_t)i;
            i += 2;
        } else if (b >= 0xE0 && b <= 0xEF) {
            uint8_t lo = b == 0xE0 ? 0xA0 : 0x80, hi = b == 0xED ? 0x9F : 0xBF;
            if (left < 3 || s[i + 1] < lo || s[i + 1] > hi || !cont(s[i + 2])) return -1 - (int64_t)i;
            i += 3;
        } else if (b >= 0xF0 && b <= 0xF4) {
            uint8_t lo = b == 0xF0 ? 0x90 : 0x80, hi = b == 0xF4 ? 0x8F : 0xBF;
            if (left < 4 || s[i + 1] < lo || s[i + 1] > hi || !cont(s[i + 2]) || !cont(s[i + 3])) return -1 - (int64_t)i;
            i += 4;
        } else {
            return -1 - (int64_t)i;
        }
        count++;
    }
    return count;
}

/* Valid input only: decodes the sequence at s[i] and returns its length. */
static inline int decode_cp(const uint8_t *s, uint64_t i, uint32_t *cp) {
    uint8_t b = s[i];
    if (b < 0x80) { *cp = b; return 1; }
    if (b < 0xE0) { *cp = (uint32_t)(b & 0x1F) << 6 | (s[i + 1] & 0x3F); return 2; }
    if (b < 0xF0) { *cp = (uint32_t)(b & 0x0F) << 12 | (uint32_t)(s[i + 1] & 0x3F) << 6 | (s[i + 2] & 0x3F); return 3; }
    *cp = (uint32_t)(b & 0x07) << 18 | (uint32_t)(s[i + 1] & 0x3F) << 12 | (uint32_t)(s[i + 2] & 0x3F) << 6 | (s[i + 3] & 0x3F);
    return 4;
}

int64_t utf8_to_utf16(const uint8_t *s, uint64_t len, uint16_t *out, uint64_t cap) {
    if (utf8_validate(s, len) < 0) return -1;
    uint64_t i = 0, n = 0;
    while (i < len) {
        if (len - i >= 8 && cap - n >= 8) {
            uint64_t w; memcpy(&w, s + i, 8);
            if ((w & 0x8080808080808080ull) == 0) {
                for (int k = 0; k < 8; k++) out[n + k] = s[i + k];
                i += 8; n += 8; continue;
            }
        }
        uint32_t cp;
        i += (uint64_t)decode_cp(s, i, &cp);
        if (cp < 0x10000) {
            if (n >= cap) return -2;
            out[n++] = (uint16_t)cp;
        } else {
            if (cap - n < 2) return -2;
            cp -= 0x10000;
            out[n++] = (uint16_t)(0xD800 + (cp >> 10));
            out[n++] = (uint16_t)(0xDC00 + (cp & 0x3FF));
        }
    }
    return (int64_t)n;
}
