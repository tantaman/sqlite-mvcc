#include <stdint.h>
#include <stdlib.h>
#include "api.h"

/* Open-addressing hash table from value to occurrence count (linear probing, grown at
   load 1/2). Key 0 marks an empty slot, so occurrences of 0 are counted separately. */

static inline uint64_t mix(uint64_t x) {
    x = (x ^ (x >> 32)) * 0xD6E8FEB86659FD93ull;
    x = (x ^ (x >> 32)) * 0xD6E8FEB86659FD93ull;
    return x ^ (x >> 32);
}

typedef struct { uint64_t *keys, *counts, mask, used, zeros; } table_t;

static uint64_t probe(const table_t *t, uint64_t v) {
    uint64_t i = mix(v) & t->mask;
    while (t->keys[i] != v && t->keys[i] != 0) i = (i + 1) & t->mask;
    return i;
}

static void table_init(table_t *t, uint64_t cap) {
    t->keys = calloc(cap, sizeof(uint64_t));
    t->counts = malloc(cap * sizeof(uint64_t));
    if (!t->keys || !t->counts) abort();
    t->mask = cap - 1;
}

static void grow(table_t *t) {
    table_t n = {0};
    table_init(&n, (t->mask + 1) * 2);
    for (uint64_t i = 0; i <= t->mask; i++) {
        if (t->keys[i]) {
            uint64_t j = probe(&n, t->keys[i]);
            n.keys[j] = t->keys[i];
            n.counts[j] = t->counts[i];
        }
    }
    free(t->keys); free(t->counts);
    t->keys = n.keys; t->counts = n.counts; t->mask = n.mask;
}

static void count_all(table_t *t, const uint64_t *vals, uint64_t n) {
    *t = (table_t){0};
    table_init(t, 1024);
    for (uint64_t i = 0; i < n; i++) {
        uint64_t v = vals[i];
        if (v == 0) { t->zeros++; continue; }
        uint64_t j = probe(t, v);
        if (t->keys[j] == v) { t->counts[j]++; continue; }
        t->keys[j] = v;
        t->counts[j] = 1;
        if (++t->used * 2 > t->mask + 1) grow(t);
    }
}

static void table_free(table_t *t) { free(t->keys); free(t->counts); }

uint64_t count_distinct(const uint64_t *vals, uint64_t n) {
    table_t t;
    count_all(&t, vals, n);
    uint64_t d = t.used + (t.zeros > 0);
    table_free(&t);
    return d;
}

uint64_t mode_u64(const uint64_t *vals, uint64_t n) {
    table_t t;
    count_all(&t, vals, n);
    uint64_t best = 0, best_count = t.zeros;  /* 0 is the smallest value, so it wins ties */
    for (uint64_t i = 0; i <= t.mask; i++) {
        uint64_t k = t.keys[i], c = t.counts[i];
        if (k && (c > best_count || (c == best_count && k < best))) { best = k; best_count = c; }
    }
    table_free(&t);
    return best;
}
