#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* A deliberately simple model of the cache: an array of entries with a recency stamp,
   searched linearly. The oracle for the small randomized tests. */
typedef struct { uint64_t key, stamp, len; uint8_t *val; } ref_entry;
typedef struct { ref_entry *e; uint64_t n, cap, capacity, bytes, clock; } ref_lru;

static ref_lru *ref_new(uint64_t capacity) { ref_lru *c = calloc(1, sizeof *c); c->capacity = capacity; return c; }
static void ref_free(ref_lru *c) { for (uint64_t i = 0; i < c->n; i++) free(c->e[i].val); free(c->e); free(c); }
static int64_t ref_find(ref_lru *c, uint64_t key) {
    for (uint64_t i = 0; i < c->n; i++) if (c->e[i].key == key) return (int64_t)i;
    return -1;
}
static void ref_drop(ref_lru *c, uint64_t i) {
    c->bytes -= c->e[i].len;
    free(c->e[i].val);
    c->e[i] = c->e[--c->n];
}
static int64_t ref_put(ref_lru *c, uint64_t key, const uint8_t *val, uint64_t len) {
    if (len > c->capacity) return -1;
    int64_t i = ref_find(c, key);
    if (i < 0) {
        if (c->n == c->cap) { c->cap = c->cap ? 2 * c->cap : 16; c->e = realloc(c->e, c->cap * sizeof *c->e); }
        i = (int64_t)c->n++;
        c->e[i].key = key; c->e[i].len = 0; c->e[i].val = NULL;
    }
    c->bytes -= c->e[i].len;
    free(c->e[i].val);
    c->e[i].val = malloc(len + 1);
    if (len) memcpy(c->e[i].val, val, len);
    c->e[i].len = len;
    c->e[i].stamp = ++c->clock;
    c->bytes += len;
    int64_t evicted = 0;
    while (c->bytes > c->capacity) {
        uint64_t lo = 0;
        for (uint64_t j = 1; j < c->n; j++) if (c->e[j].stamp < c->e[lo].stamp) lo = j;
        ref_drop(c, lo);
        evicted++;
    }
    return evicted;
}
static int64_t ref_get(ref_lru *c, uint64_t key, uint8_t *out, uint64_t cap) {
    int64_t i = ref_find(c, key);
    if (i < 0) return -1;
    uint64_t k = c->e[i].len < cap ? c->e[i].len : cap;
    if (k) memcpy(out, c->e[i].val, k);
    c->e[i].stamp = ++c->clock;
    return (int64_t)c->e[i].len;
}
static int ref_remove(ref_lru *c, uint64_t key) {
    int64_t i = ref_find(c, key);
    if (i < 0) return 0;
    ref_drop(c, (uint64_t)i);
    return 1;
}

/* Deterministic value contents: byte j of version v of key k. */
static inline uint8_t ref_byte(uint64_t k, uint64_t v, uint64_t j) {
    uint64_t x = (k * 0x9E3779B97F4A7C15ull) ^ (v * 0xC2B2AE3D27D4EB4Full) ^ (j * 0x165667B19E3779F9ull);
    x ^= x >> 29; x *= 0xBF58476D1CE4E5B9ull; x ^= x >> 32;
    return (uint8_t)x;
}
static void ref_fill(uint8_t *p, uint64_t k, uint64_t v, uint64_t len) { for (uint64_t j = 0; j < len; j++) p[j] = ref_byte(k, v, j); }
static int ref_check(const uint8_t *p, uint64_t k, uint64_t v, uint64_t len) {
    for (uint64_t j = 0; j < len; j++) if (p[j] != ref_byte(k, v, j)) return 0;
    return 1;
}
