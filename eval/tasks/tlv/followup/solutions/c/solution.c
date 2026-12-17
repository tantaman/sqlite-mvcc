#include <stdint.h>
#include "api.h"

static inline uint32_t rd16(const uint8_t *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8; }
static inline uint32_t rd32(const uint8_t *p) {
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static uint32_t byte_sum(const uint8_t *b, uint64_t n) {
    uint32_t s = 0;
    for (uint64_t i = 0; i < n; i++) s += b[i];
    return s;
}

int64_t tlv_parse(const uint8_t *buf, uint64_t len, uint32_t *recs, uint64_t cap) {
    if (len < 6 || buf[0] != 'L' || buf[1] != 'M') return -1;
    unsigned ver = buf[2], flags = buf[3];
    if ((ver != 1 && ver != 2) || (flags & ~1u)) return -2;
    int wide_ok = ver == 2;  /* version 2: types >= 0x80 have a 4-byte length */
    uint64_t end = len;
    if (flags & 1) {
        if (len < 10) return -3;
        end = len - 4;
        if (byte_sum(buf, end) != rd32(buf + end)) return -4;
    }
    uint64_t count = rd16(buf + 4);
    if (cap < 3 * count) return -6;
    uint64_t pos = 6;  /* invariant: pos <= end */
    uint32_t *r = recs;
    for (uint64_t k = 0; k < count; k++, r += 3) {
        uint64_t left = end - pos;
        if (left < 3) return -3;
        uint32_t type = buf[pos];
        uint64_t vlen;
        if (wide_ok && (type & 0x80)) {
            if (left < 5) return -3;
            vlen = rd32(buf + pos + 1);
            pos += 5;
        } else {
            vlen = rd16(buf + pos + 1);
            pos += 3;
        }
        if (end - pos < vlen) return -3;
        r[0] = type;
        r[1] = (uint32_t)pos;
        r[2] = (uint32_t)vlen;
        pos += vlen;
    }
    return pos == end ? (int64_t)count : -5;
}
