#include "evalh.h"
#include "api.h"
#include "reference.c"

/* Each call creates a cache, runs a fixed trace of operations, and frees the cache. Keys
   follow a skewed distribution (most traffic on a hot subset), values are 16..1024 bytes. */
#define OPS 1000000
typedef struct { uint64_t key; uint32_t len; uint8_t is_put; } op_t;
typedef struct { op_t *ops; uint64_t capacity; } trace_t;
static uint8_t *vals;  /* values are slices of one big random buffer */
static uint8_t outbuf[2048];

static trace_t make_trace(uint64_t seed, uint64_t keys, uint64_t capacity, int put_pct, uint64_t minlen, uint64_t maxlen) {
    eh_rng r = {seed};
    trace_t t = {malloc(OPS * sizeof(op_t)), capacity};
    for (uint64_t i = 0; i < OPS; i++) {
        uint64_t k = eh_below(&r, 10) < 8 ? eh_below(&r, keys / 10 + 1) : eh_below(&r, keys);
        t.ops[i].key = k * 0x9E3779B97F4A7C15ull + 1;
        t.ops[i].is_put = (int)eh_below(&r, 100) < put_pct;
        t.ops[i].len = (uint32_t)(minlen + eh_below(&r, maxlen - minlen + 1));
    }
    return t;
}

static uint64_t run_trace(void *p) {
    trace_t *t = p;
    Lru *c = lru_new(t->capacity);
    uint64_t check = 0;
    for (uint64_t i = 0; i < OPS; i++) {
        op_t o = t->ops[i];
        if (o.is_put) {
            /* first warm-up pass fills the cache; misses are refilled like a real cache */
            check += (uint64_t)lru_put(c, o.key, vals + (o.key & 4095), o.len);
        } else {
            int64_t g = lru_get(c, o.key, outbuf, sizeof outbuf);
            if (g < 0) check += 1000003 + (uint64_t)lru_put(c, o.key, vals + (o.key & 4095), o.len);
            else check += (uint64_t)g + outbuf[0];
        }
    }
    check = check * 31 + lru_count(c) * 7 + lru_bytes(c);
    lru_free(c);
    return check;
}

static trace_t small, large, churn;
static void init(void) {
    if (vals) return;
    vals = malloc(8192);
    eh_rng r = {99};
    eh_fill(&r, vals, 8192);
    small = make_trace(1, 20000, 4u << 20, 10, 16, 512);       /* ~16k entries fit, 90% gets */
    large = make_trace(2, 400000, 64u << 20, 30, 64, 1024);    /* ~120k entries fit */
    churn = make_trace(3, 2000000, 1u << 20, 100, 16, 1024);   /* all puts, constant eviction */
}

BENCH(gets_and_puts_20k_keys_4MB) { init(); eh_bench_run("gets_and_puts_20k_keys_4MB", run_trace, &small, OPS, 5); }
BENCH(gets_and_puts_400k_keys_64MB) { init(); eh_bench_run("gets_and_puts_400k_keys_64MB", run_trace, &large, OPS, 5); }
BENCH(put_churn_1MB) { init(); eh_bench_run("put_churn_1MB", run_trace, &churn, OPS, 5); }
