#include "evalh.h"
#include "api.h"

#define N 1000000
static uint64_t *vals, *dec;
static uint8_t *enc;
static int64_t enc_len;

static void init(void) {
    if (vals) return;
    vals = malloc(N * 8); dec = malloc(N * 8); enc = malloc(N * 10);
    eh_rng r = {77};
    for (int i = 0; i < N; i++) {
        uint64_t k = eh_below(&r, 16);  /* 50% 1 byte, 25% 2 bytes, ... */
        int bits = k < 8 ? 7 : k < 12 ? 14 : k < 14 ? 28 : k < 15 ? 42 : 64;
        uint64_t v = eh_next(&r);
        vals[i] = bits == 64 ? v : v & ((1ull << bits) - 1);
    }
    enc_len = varint_encode(vals, N, enc, (uint64_t)N * 10);
}
static uint64_t b_enc(void *c) { (void)c; return (uint64_t)varint_encode(vals, N, enc, (uint64_t)N * 10); }
static uint64_t b_dec(void *c) {
    (void)c;
    int64_t n = varint_decode(enc, (uint64_t)enc_len, dec, N);
    uint64_t s = (uint64_t)n;
    for (int i = 0; i < N; i += 997) s += dec[i];
    return s;
}
BENCH(varint_encode_1M) { init(); eh_bench_run("varint_encode_1M", b_enc, NULL, N, 9); }
BENCH(varint_decode_1M) { init(); eh_bench_run("varint_decode_1M", b_dec, NULL, N, 9); }
