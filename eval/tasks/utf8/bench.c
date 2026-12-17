#include "evalh.h"
#include "api.h"

#define SZ (4u << 20)
static uint8_t *ascii, *mixed;
static size_t mixed_len;

static size_t put_cp(uint8_t *o, uint32_t cp) {
    if (cp < 0x80) { o[0] = (uint8_t)cp; return 1; }
    if (cp < 0x800) { o[0] = (uint8_t)(0xC0 | cp >> 6); o[1] = (uint8_t)(0x80 | (cp & 63)); return 2; }
    if (cp < 0x10000) { o[0] = (uint8_t)(0xE0 | cp >> 12); o[1] = (uint8_t)(0x80 | ((cp >> 6) & 63)); o[2] = (uint8_t)(0x80 | (cp & 63)); return 3; }
    o[0] = (uint8_t)(0xF0 | cp >> 18); o[1] = (uint8_t)(0x80 | ((cp >> 12) & 63)); o[2] = (uint8_t)(0x80 | ((cp >> 6) & 63)); o[3] = (uint8_t)(0x80 | (cp & 63)); return 4;
}
static void init(void) {
    if (ascii) return;
    ascii = malloc(SZ); mixed = malloc(SZ + 8);
    eh_rng r = {4};
    for (size_t i = 0; i < SZ; i++) ascii[i] = (uint8_t)(32 + eh_below(&r, 95));
    /* runs of ASCII words mixed with Cyrillic, CJK and emoji */
    while (mixed_len < SZ - 8) {
        uint64_t k = eh_below(&r, 10);
        uint32_t cp = k < 6 ? 32 + (uint32_t)eh_below(&r, 95) : k < 8 ? 0x410 + (uint32_t)eh_below(&r, 64)
                    : k < 9 ? 0x4E00 + (uint32_t)eh_below(&r, 2000) : 0x1F600 + (uint32_t)eh_below(&r, 80);
        mixed_len += put_cp(mixed + mixed_len, cp);
    }
}
static uint64_t b_ascii(void *c) { (void)c; return (uint64_t)utf8_validate(ascii, SZ); }
static uint64_t b_mixed(void *c) { (void)c; return (uint64_t)utf8_validate(mixed, mixed_len); }
BENCH(utf8_validate_ascii_4MiB) { init(); eh_bench_run("utf8_validate_ascii_4MiB", b_ascii, NULL, SZ, 9); }
BENCH(utf8_validate_mixed_4MiB) { init(); eh_bench_run("utf8_validate_mixed_4MiB", b_mixed, NULL, mixed_len, 9); }
