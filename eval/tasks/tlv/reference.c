#include <stdint.h>
#include <stdlib.h>

/* Straightforward reference parser; max_version 1 is the initial format, 2 the follow-up. */
static int64_t ref_tlv_parse_impl(int max_version, const uint8_t *b, uint64_t len, uint32_t *recs, uint64_t cap) {
    if (len < 6 || b[0] != 'L' || b[1] != 'M') return -1;
    uint8_t ver = b[2], flags = b[3];
    if (ver < 1 || ver > max_version || (flags & 0xFE)) return -2;
    uint64_t end = len;
    if (flags & 1) {
        if (len < 10) return -3;
        end = len - 4;
        uint32_t sum = 0;
        for (uint64_t i = 0; i < end; i++) sum += b[i];
        uint32_t want = (uint32_t)b[end] | (uint32_t)b[end + 1] << 8 | (uint32_t)b[end + 2] << 16 | (uint32_t)b[end + 3] << 24;
        if (sum != want) return -4;
    }
    uint64_t count = (uint64_t)b[4] | (uint64_t)b[5] << 8;
    if (cap < 3 * count) return -6;
    uint64_t pos = 6;
    for (uint64_t k = 0; k < count; k++) {
        if (end - pos < 1) return -3;
        uint8_t type = b[pos];
        int wide = ver >= 2 && (type & 0x80);
        uint64_t hdr = wide ? 5 : 3;
        if (end - pos < hdr) return -3;
        uint64_t vlen = (uint64_t)b[pos + 1] | (uint64_t)b[pos + 2] << 8;
        if (wide) vlen |= (uint64_t)b[pos + 3] << 16 | (uint64_t)b[pos + 4] << 24;
        pos += hdr;
        if (end - pos < vlen) return -3;
        recs[3 * k] = type;
        recs[3 * k + 1] = (uint32_t)pos;
        recs[3 * k + 2] = (uint32_t)vlen;
        pos += vlen;
    }
    if (pos != end) return -5;
    return (int64_t)count;
}

static int64_t ref_tlv_parse(const uint8_t *b, uint64_t len, uint32_t *recs, uint64_t cap) {
    return ref_tlv_parse_impl(1, b, len, recs, cap);
}

/* ---- container builder shared by the hidden tests and the benchmark ---- */

typedef struct { uint8_t *b; uint64_t len, cap; } ref_buf;

static void ref_put(ref_buf *w, uint8_t v) {
    if (w->len == w->cap) { w->cap = w->cap ? w->cap * 2 : 256; w->b = realloc(w->b, w->cap); }
    w->b[w->len++] = v;
}
static void ref_put_le(ref_buf *w, uint64_t v, int n) { for (int i = 0; i < n; i++) ref_put(w, (uint8_t)(v >> (8 * i))); }
static void ref_header(ref_buf *w, uint8_t ver, uint8_t flags, uint16_t count) {
    w->len = 0;
    ref_put(w, 'L'); ref_put(w, 'M'); ref_put(w, ver); ref_put(w, flags); ref_put_le(w, count, 2);
}
/* Appends a record; wide selects the 4-byte length of format version 2. */
static void ref_record(ref_buf *w, uint8_t type, int wide, uint64_t vlen, uint8_t fill) {
    ref_put(w, type);
    ref_put_le(w, vlen, wide ? 4 : 2);
    for (uint64_t i = 0; i < vlen; i++) ref_put(w, (uint8_t)(fill + i * 7));
}
static void ref_trailer(ref_buf *w) {
    uint32_t sum = 0;
    for (uint64_t i = 0; i < w->len; i++) sum += w->b[i];
    ref_put_le(w, sum, 4);
}
