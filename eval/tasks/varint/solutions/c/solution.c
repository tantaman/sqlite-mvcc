#include "api.h"

int64_t varint_encode(const uint64_t *vals, uint64_t n, uint8_t *out, uint64_t cap) {
    uint64_t pos = 0;
    for (uint64_t i = 0; i < n; i++) {
        uint64_t v = vals[i];
        if (cap - pos >= 10) { /* fast path: no per-byte capacity checks */
            while (v >= 0x80) { out[pos++] = (uint8_t)(v | 0x80); v >>= 7; }
            out[pos++] = (uint8_t)v;
        } else {
            for (;;) {
                if (pos >= cap) return -1;
                if (v < 0x80) { out[pos++] = (uint8_t)v; break; }
                out[pos++] = (uint8_t)(v | 0x80); v >>= 7;
            }
        }
    }
    return (int64_t)pos;
}

int64_t varint_decode(const uint8_t *in, uint64_t len, uint64_t *out, uint64_t cap) {
    uint64_t pos = 0, count = 0;
    while (pos < len) {
        uint8_t b = in[pos];
        uint64_t v;
        if (b < 0x80) { v = b; pos++; }
        else {
            v = b & 0x7f;
            int k = 1;
            for (;;) {
                if (++pos >= len) return -1;
                b = in[pos];
                if (k == 9 && b > 1) return -2;
                v |= (uint64_t)(b & 0x7f) << (7 * k);
                if (b < 0x80) { pos++; break; }
                k++;
            }
        }
        if (count == cap) return -3;
        out[count++] = v;
    }
    return (int64_t)count;
}
