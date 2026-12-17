#include <stdint.h>

static int64_t ref_zigzag_encode(const int64_t *vals, uint64_t n, uint8_t *out, uint64_t cap) {
    uint64_t pos = 0;
    for (uint64_t i = 0; i < n; i++) {
        uint64_t v = ((uint64_t)vals[i] << 1) ^ (uint64_t)(vals[i] >> 63);
        do {
            if (pos >= cap) return -1;
            uint8_t b = v & 0x7f;
            v >>= 7;
            out[pos++] = v ? (uint8_t)(b | 0x80) : b;
        } while (v);
    }
    return (int64_t)pos;
}

static int64_t ref_zigzag_decode(const uint8_t *in, uint64_t len, int64_t *out, uint64_t cap) {
    uint64_t count = 0, cur = 0;
    int k = 0;
    for (uint64_t pos = 0; pos < len; pos++) {
        uint8_t b = in[pos];
        if (k == 9 && b > 1) return -2;
        cur |= (uint64_t)(b & 0x7f) << (7 * k);
        if (b & 0x80) { k++; continue; }
        if (count == cap) return -3;
        out[count++] = (int64_t)((cur >> 1) ^ (0 - (cur & 1)));
        cur = 0; k = 0;
    }
    return k ? -1 : (int64_t)count;
}
