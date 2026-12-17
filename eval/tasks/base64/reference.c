#include <stdint.h>
#include <string.h>

static const char ref_b64_std[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static int ref_b64_val(const char *alpha, uint8_t c) {
    for (int i = 0; i < 64; i++) if ((uint8_t)alpha[i] == c) return i;
    return -1;
}

static int64_t ref_b64_encode(const char *alpha, int pad, const uint8_t *in, uint64_t len, uint8_t *out, uint64_t cap) {
    uint64_t need = pad ? (len + 2) / 3 * 4 : len / 3 * 4 + (len % 3 ? len % 3 + 1 : 0);
    if (need > cap) return -1;
    uint64_t o = 0;
    for (uint64_t i = 0; i < len; i += 3) {
        uint32_t v = (uint32_t)in[i] << 16 | (i + 1 < len ? (uint32_t)in[i + 1] << 8 : 0) | (i + 2 < len ? in[i + 2] : 0);
        uint64_t k = len - i >= 3 ? 4 : len - i + 1;
        for (uint64_t j = 0; j < 4; j++) {
            if (j < k) out[o++] = (uint8_t)alpha[(v >> (18 - 6 * j)) & 63];
            else if (pad) out[o++] = '=';
        }
    }
    return (int64_t)o;
}

static int64_t ref_b64_decode(const char *alpha, int pad, const uint8_t *in, uint64_t len, uint8_t *out, uint64_t cap) {
    uint64_t chars = len;
    if (pad) {
        if (len % 4) return -1;
        if (len && in[len - 1] == '=') chars--;
        if (len && in[len - 2] == '=') chars--;
    } else if (len % 4 == 1) return -1;
    for (uint64_t i = 0; i < chars; i++) if (ref_b64_val(alpha, in[i]) < 0) return -1;
    uint64_t rem = chars % 4;
    if (rem == 1) return -1;
    if (rem) {
        int last = ref_b64_val(alpha, in[chars - 1]);
        if ((rem == 2 && (last & 15)) || (rem == 3 && (last & 3))) return -1;
    }
    uint64_t need = chars / 4 * 3 + (rem ? rem - 1 : 0);
    if (need > cap) return -2;
    uint64_t o = 0;
    for (uint64_t i = 0; i < chars; i += 4) {
        uint32_t v = 0; uint64_t k = chars - i >= 4 ? 4 : chars - i;
        for (uint64_t j = 0; j < 4; j++) v = v << 6 | (j < k ? (uint32_t)ref_b64_val(alpha, in[i + j]) : 0);
        for (uint64_t j = 0; j + 1 < k; j++) out[o++] = (uint8_t)(v >> (16 - 8 * j));
    }
    return (int64_t)o;
}

static int64_t ref_base64_encode(const uint8_t *in, uint64_t len, uint8_t *out, uint64_t cap) { return ref_b64_encode(ref_b64_std, 1, in, len, out, cap); }
static int64_t ref_base64_decode(const uint8_t *in, uint64_t len, uint8_t *out, uint64_t cap) { return ref_b64_decode(ref_b64_std, 1, in, len, out, cap); }
