#include <stdint.h>

/* Length of the valid sequence at s[i..], or 0 if the sequence starting there is ill-formed. */
static int ref_utf8_seq(const uint8_t *s, uint64_t len, uint64_t i) {
    uint8_t b = s[i];
    uint64_t left = len - i;
    if (b < 0x80) return 1;
    int n; uint8_t lo = 0x80, hi = 0xBF;
    if (b >= 0xC2 && b <= 0xDF) n = 2;
    else if (b >= 0xE0 && b <= 0xEF) { n = 3; if (b == 0xE0) lo = 0xA0; if (b == 0xED) hi = 0x9F; }
    else if (b >= 0xF0 && b <= 0xF4) { n = 4; if (b == 0xF0) lo = 0x90; if (b == 0xF4) hi = 0x8F; }
    else return 0;
    if (left < (uint64_t)n) return 0;
    if (s[i + 1] < lo || s[i + 1] > hi) return 0;
    for (int k = 2; k < n; k++) if (s[i + k] < 0x80 || s[i + k] > 0xBF) return 0;
    return n;
}

static int64_t ref_utf8_validate(const uint8_t *s, uint64_t len) {
    uint64_t i = 0; int64_t count = 0;
    while (i < len) {
        int n = ref_utf8_seq(s, len, i);
        if (!n) return -1 - (int64_t)i;
        i += (uint64_t)n; count++;
    }
    return count;
}
