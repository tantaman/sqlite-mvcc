#include <stdint.h>
#include "api.h"

static const char STD[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
static const uint8_t STD_VAL[256] = {
    255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,
    255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,
    255,255,255,255,255,255,255,255,255,255,255, 62,255,255,255, 63,
     52, 53, 54, 55, 56, 57, 58, 59, 60, 61,255,255,255,255,255,255,
    255,  0,  1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14,
     15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,255,255,255,255,255,
    255, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40,
     41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51,255,255,255,255,255,
    255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,
    255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,
    255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,
    255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,
    255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,
    255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,
    255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,
    255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,
};
static const char URL[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
static const uint8_t URL_VAL[256] = {
    255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,
    255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,
    255,255,255,255,255,255,255,255,255,255,255,255,255, 62,255,255,
     52, 53, 54, 55, 56, 57, 58, 59, 60, 61,255,255,255,255,255,255,
    255,  0,  1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14,
     15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,255,255,255,255, 63,
    255, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40,
     41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51,255,255,255,255,255,
    255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,
    255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,
    255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,
    255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,
    255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,
    255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,
    255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,
    255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,255,
};

/* Encodes with alphabet `alpha`; `pad` selects '=' padding. */
static int64_t b64_encode(const char *alpha, int pad, const uint8_t *in, uint64_t len, uint8_t *out, uint64_t cap) {
    uint64_t full = len / 3, rem = len % 3;
    uint64_t need = full * 4 + (rem ? (pad ? 4 : rem + 1) : 0);
    if (need > cap) return -1;
    uint8_t *o = out;
    const uint8_t *p = in, *end = in + full * 3;
    while (p != end) {
        uint32_t v = (uint32_t)p[0] << 16 | (uint32_t)p[1] << 8 | p[2];
        o[0] = (uint8_t)alpha[v >> 18];
        o[1] = (uint8_t)alpha[(v >> 12) & 63];
        o[2] = (uint8_t)alpha[(v >> 6) & 63];
        o[3] = (uint8_t)alpha[v & 63];
        p += 3; o += 4;
    }
    if (rem) {
        uint32_t v = (uint32_t)p[0] << 16 | (rem == 2 ? (uint32_t)p[1] << 8 : 0);
        *o++ = (uint8_t)alpha[v >> 18];
        *o++ = (uint8_t)alpha[(v >> 12) & 63];
        if (rem == 2) *o++ = (uint8_t)alpha[(v >> 6) & 63];
        if (pad) { if (rem == 1) *o++ = '='; *o++ = '='; }
    }
    return (int64_t)(o - out);
}

/* Strict decoder. Everything is validated before anything is written. */
static int64_t b64_decode(const uint8_t *tbl, int pad, const uint8_t *in, uint64_t len, uint8_t *out, uint64_t cap) {
    uint64_t chars = len;
    if (pad) {
        if (len % 4) return -1;
        if (len && in[len - 1] == '=') { chars--; if (in[len - 2] == '=') chars--; }
    } else if (len % 4 == 1) {
        return -1;
    }
    uint64_t rem = chars % 4, full = chars / 4;
    /* Validation: OR of all table values has bit 7 set iff some character is invalid. */
    uint8_t bad = 0;
    for (uint64_t i = 0; i < chars; i++) bad |= tbl[in[i]];
    if (bad & 0x80) return -1;
    if (rem == 2 && (tbl[in[chars - 1]] & 15)) return -1;
    if (rem == 3 && (tbl[in[chars - 1]] & 3)) return -1;
    uint64_t need = full * 3 + (rem ? rem - 1 : 0);
    if (need > cap) return -2;
    const uint8_t *p = in;
    uint8_t *o = out;
    for (uint64_t g = 0; g < full; g++) {
        uint32_t v = (uint32_t)tbl[p[0]] << 18 | (uint32_t)tbl[p[1]] << 12 | (uint32_t)tbl[p[2]] << 6 | tbl[p[3]];
        o[0] = (uint8_t)(v >> 16); o[1] = (uint8_t)(v >> 8); o[2] = (uint8_t)v;
        p += 4; o += 3;
    }
    if (rem >= 2) {
        uint32_t v = (uint32_t)tbl[p[0]] << 18 | (uint32_t)tbl[p[1]] << 12 | (rem == 3 ? (uint32_t)tbl[p[2]] << 6 : 0);
        *o++ = (uint8_t)(v >> 16);
        if (rem == 3) *o++ = (uint8_t)(v >> 8);
    }
    return (int64_t)(o - out);
}

int64_t base64_encode(const uint8_t *in, uint64_t len, uint8_t *out, uint64_t cap) { return b64_encode(STD, 1, in, len, out, cap); }
int64_t base64_decode(const uint8_t *in, uint64_t len, uint8_t *out, uint64_t cap) { return b64_decode(STD_VAL, 1, in, len, out, cap); }
int64_t base64url_encode(const uint8_t *in, uint64_t len, uint8_t *out, uint64_t cap) { return b64_encode(URL, 0, in, len, out, cap); }
int64_t base64url_decode(const uint8_t *in, uint64_t len, uint8_t *out, uint64_t cap) { return b64_decode(URL_VAL, 0, in, len, out, cap); }
