#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* A plain single-threaded model of the counter: a growable open-addressing table. It is
   the oracle for the sequential semantics (which occurrences are dropped). */
typedef struct {
    uint64_t *keys, *counts, cap, used, max, zero_count;
    int zero_present;
} ref_counter;

static uint64_t ref_mix(uint64_t x) { x ^= x >> 31; x *= 0x9E3779B97F4A7C15ull; return x ^ (x >> 29); }

static ref_counter *ref_counter_new(uint64_t max) {
    ref_counter *c = calloc(1, sizeof *c);
    c->cap = 64; c->max = max;
    c->keys = calloc(c->cap, 8); c->counts = calloc(c->cap, 8);
    return c;
}
static void ref_counter_free(ref_counter *c) { free(c->keys); free(c->counts); free(c); }
static uint64_t ref_slot(const ref_counter *c, uint64_t k) {
    uint64_t i = ref_mix(k) & (c->cap - 1);
    while (c->keys[i] != 0 && c->keys[i] != k) i = (i + 1) & (c->cap - 1);
    return i;
}
static uint64_t ref_distinct(const ref_counter *c) { return c->used + (uint64_t)c->zero_present; }
static uint64_t ref_get(const ref_counter *c, uint64_t k) {
    if (k == 0) return c->zero_count;
    uint64_t i = ref_slot(c, k);
    return c->keys[i] == k ? c->counts[i] : 0;
}
static int ref_add_one(ref_counter *c, uint64_t k) {
    if (k == 0) {
        if (!c->zero_present) { if (ref_distinct(c) >= c->max) return 0; c->zero_present = 1; }
        c->zero_count++;
        return 1;
    }
    uint64_t i = ref_slot(c, k);
    if (c->keys[i] != k) {
        if (ref_distinct(c) >= c->max) return 0;
        if (2 * (c->used + 1) > c->cap) {
            uint64_t *ok = c->keys, *oc = c->counts, ocap = c->cap;
            c->cap *= 2; c->keys = calloc(c->cap, 8); c->counts = calloc(c->cap, 8);
            for (uint64_t j = 0; j < ocap; j++)
                if (ok[j]) { uint64_t s = ref_slot(c, ok[j]); c->keys[s] = ok[j]; c->counts[s] = oc[j]; }
            free(ok); free(oc);
            i = ref_slot(c, k);
        }
        c->keys[i] = k; c->used++;
    }
    c->counts[i]++;
    return 1;
}
static uint64_t ref_add(ref_counter *c, const uint64_t *keys, uint64_t n) {
    uint64_t d = 0;
    for (uint64_t i = 0; i < n; i++) d += !ref_add_one(c, keys[i]);
    return d;
}

/* Key pools that include the edge values. */
static uint64_t *ref_pool(eh_rng *r, uint64_t k) {
    static const uint64_t special[] = {0, 0xFFFFFFFFFFFFFFFFull, 1, 0x8000000000000000ull, 0x100000000ull};
    uint64_t *p = malloc((k + 1) * sizeof *p);
    for (uint64_t i = 0; i < k; i++) p[i] = i < 5 && eh_below(r, 2) ? special[i] : eh_next(r);
    /* make the pool's values distinct */
    for (uint64_t i = 0; i < k; i++)
        for (uint64_t j = 0; j < i && j < 8; j++)
            if (p[i] == p[j]) p[i] = eh_next(r) | 2;
    return p;
}
static void ref_draw(eh_rng *r, uint64_t *out, uint64_t n, const uint64_t *pool, uint64_t k) {
    for (uint64_t i = 0; i < n; i++) out[i] = pool[eh_below(r, k)];
}

/* Runs fn(arg_i) on `t` threads at once (released together by a barrier) and joins them. */
typedef struct { pthread_barrier_t *bar; void *(*fn)(void *); void *arg; } ref_thread_box;
static void *ref_thread_main(void *p) {
    ref_thread_box *b = p;
    pthread_barrier_wait(b->bar);
    return b->fn(b->arg);
}
static void ref_run_threads(int t, void *(*fn)(void *), void *args, size_t arg_size) {
    pthread_t th[64];
    ref_thread_box box[64];
    pthread_barrier_t bar;
    pthread_barrier_init(&bar, NULL, (unsigned)t);
    for (int i = 0; i < t; i++) {
        box[i].bar = &bar; box[i].fn = fn; box[i].arg = (char *)args + (size_t)i * arg_size;
        pthread_create(&th[i], NULL, ref_thread_main, &box[i]);
    }
    for (int i = 0; i < t; i++) pthread_join(th[i], NULL);
    pthread_barrier_destroy(&bar);
}
