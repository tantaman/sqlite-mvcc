#include "evalh.h"
#include "api.h"
#include "reference.c"

static ref_buf plain, summed;
static uint32_t *recs;

static void init(void) {
    if (recs) return;
    recs = malloc(3 * 65535 * sizeof *recs);
    eh_rng r = {909};
    /* 65535 records of mostly small values, as in a typical message stream */
    ref_header(&plain, 1, 0, 65535);
    for (int k = 0; k < 65535; k++) ref_record(&plain, (uint8_t)eh_next(&r), 0, eh_below(&r, 16), 0);
    /* 4096 records of 0-511 bytes (about 1 MiB) with a checksum */
    ref_header(&summed, 1, 1, 4096);
    for (int k = 0; k < 4096; k++) ref_record(&summed, (uint8_t)eh_next(&r), 0, eh_below(&r, 512), (uint8_t)k);
    ref_trailer(&summed);
}
static uint64_t run(ref_buf *b) {
    int64_t n = tlv_parse(b->b, b->len, recs, 3 * 65535);
    uint64_t s = (uint64_t)n;
    for (int64_t i = 0; i < 3 * n; i += 61) s = s * 31 + recs[i];
    return s;
}
static uint64_t b_plain(void *c) { (void)c; return run(&plain); }
static uint64_t b_summed(void *c) { (void)c; return run(&summed); }
BENCH(tlv_parse_64k_small_records) { init(); eh_bench_run("tlv_parse_64k_small_records", b_plain, NULL, 65535, 9); }
BENCH(tlv_parse_1MiB_checksummed) { init(); eh_bench_run("tlv_parse_1MiB_checksummed", b_summed, NULL, summed.len, 9); }
