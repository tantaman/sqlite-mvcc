#include "api.h"

static inline int64_t put_all(uint64_t (*map)(const void *, uint64_t), const void *vals, uint64_t n,
                              uint8_t *out, uint64_t cap) {
    uint64_t pos = 0;
    for (uint64_t i = 0; i < n; i++) {
        uint64_t v = map(vals, i);
        if (cap - pos >= 10) {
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

static inline uint64_t get_u(const void *p, uint64_t i) { return ((const uint64_t *)p)[i]; }
static inline uint64_t get_zz(const void *p, uint64_t i) {
    int64_t v = ((const int64_t *)p)[i];
    return ((uint64_t)v << 1) ^ (uint64_t)(v >> 63);
}

int64_t varint_encode(const uint64_t *vals, uint64_t n, uint8_t *out, uint64_t cap) {
    return put_all(get_u, vals, n, out, cap);
}
int64_t zigzag_encode(const int64_t *vals, uint64_t n, uint8_t *out, uint64_t cap) {
    return put_all(get_zz, vals, n, out, cap);
}

static inline int64_t get_all(const uint8_t *in, uint64_t len, uint64_t *out, uint64_t cap, int zigzag) {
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
        out[count++] = zigzag ? ((v >> 1) ^ (0 - (v & 1))) : v;
    }
    return (int64_t)count;
}

int64_t varint_decode(const uint8_t *in, uint64_t len, uint64_t *out, uint64_t cap) {
    return get_all(in, len, out, cap, 0);
}
int64_t zigzag_decode(const uint8_t *in, uint64_t len, int64_t *out, uint64_t cap) {
    return get_all(in, len, (uint64_t *)out, cap, 1);
}
