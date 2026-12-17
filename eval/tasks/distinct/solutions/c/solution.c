#include <stdint.h>
#include <stdlib.h>
#include "api.h"

/* Open-addressing hash set with linear probing, grown at load 1/2. Key 0 marks an empty
   slot, so the value 0 is tracked separately. */

static inline uint64_t mix(uint64_t x) {
    x = (x ^ (x >> 32)) * 0xD6E8FEB86659FD93ull;
    x = (x ^ (x >> 32)) * 0xD6E8FEB86659FD93ull;
    return x ^ (x >> 32);
}

typedef struct { uint64_t *keys, mask, used; } set_t;

static uint64_t *probe(const set_t *s, uint64_t v) {
    uint64_t i = mix(v) & s->mask;
    while (s->keys[i] != v && s->keys[i] != 0) i = (i + 1) & s->mask;
    return &s->keys[i];
}

static void grow(set_t *s) {
    uint64_t cap = s->mask + 1;
    set_t n = {calloc(cap * 2, sizeof(uint64_t)), cap * 2 - 1, s->used};
    if (!n.keys) abort();
    for (uint64_t i = 0; i < cap; i++)
        if (s->keys[i]) *probe(&n, s->keys[i]) = s->keys[i];
    free(s->keys);
    *s = n;
}

uint64_t count_distinct(const uint64_t *vals, uint64_t n) {
    set_t s = {calloc(1024, sizeof(uint64_t)), 1023, 0};
    if (!s.keys) abort();
    int zero = 0;
    for (uint64_t i = 0; i < n; i++) {
        uint64_t v = vals[i];
        if (v == 0) { zero = 1; continue; }
        uint64_t *slot = probe(&s, v);
        if (*slot == 0) {
            *slot = v;
            if (++s.used * 2 > s.mask + 1) grow(&s);
        }
    }
    free(s.keys);
    return s.used + (uint64_t)zero;
}
