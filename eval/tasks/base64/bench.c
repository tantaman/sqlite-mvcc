#include "evalh.h"
#include "api.h"

#define N (3u << 20)
static uint8_t *raw, *enc, *dec;
static int64_t enc_len;
static void init(void) {
    if (raw) return;
    raw = malloc(N); enc = malloc(N / 3 * 4 + 8); dec = malloc(N);
    eh_rng r = {6};
    eh_fill(&r, raw, N);
    enc_len = base64_encode(raw, N, enc, N / 3 * 4 + 8);
}
static uint64_t b_enc(void *c) { (void)c; return (uint64_t)base64_encode(raw, N, enc, N / 3 * 4 + 8) ^ enc[12345]; }
static uint64_t b_dec(void *c) { (void)c; return (uint64_t)base64_decode(enc, (uint64_t)enc_len, dec, N) ^ dec[54321]; }
BENCH(base64_encode_3MiB) { init(); eh_bench_run("base64_encode_3MiB", b_enc, NULL, N, 9); }
BENCH(base64_decode_4MiB) { init(); eh_bench_run("base64_decode_4MiB", b_dec, NULL, (uint64_t)N / 3 * 4, 9); }
