#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include "api.h"

/* Lock-free fixed-capacity hash table with linear probing. The table has at least
   2 * max_keys slots and a key needs a reservation (reserved < max) before it may claim
   a slot, so the table is never more than half full. Key 0 marks an empty slot, so the
   key 0 lives in its own cell. `present` counts inserted keys and only grows; `reserved`
   also counts in-flight inserts and bounds the table's occupancy. */

typedef struct {
    _Atomic uint64_t key;
    _Atomic uint64_t count;
} slot_t;

struct Counter {
    slot_t *slots;
    uint64_t mask, max;
    _Atomic uint64_t reserved, present;
    _Atomic uint64_t zero_present, zero_count;
};

static inline uint64_t mix(uint64_t x) {
    x = (x ^ (x >> 32)) * 0xD6E8FEB86659FD93ull;
    x = (x ^ (x >> 32)) * 0xD6E8FEB86659FD93ull;
    return x ^ (x >> 32);
}

Counter *counter_new(uint64_t max_keys) {
    Counter *c = calloc(1, sizeof *c);
    if (!c) abort();
    uint64_t cap = 16;
    while (cap < 2 * max_keys) cap <<= 1;
    c->slots = calloc(cap, sizeof(slot_t));
    if (!c->slots) abort();
    c->mask = cap - 1;
    c->max = max_keys;
    return c;
}

/* Reserves room for one new key. Fails only when max keys are actually present: while the
   reservations are used up by inserts still in flight (which either land or are given
   back within a few instructions), it waits for them, so a key is never dropped while the
   counter has room. */
static int reserve(Counter *c) {
    uint64_t r = atomic_load_explicit(&c->reserved, memory_order_relaxed);
    for (;;) {
        if (r < c->max) {
            if (atomic_compare_exchange_weak_explicit(&c->reserved, &r, r + 1, memory_order_acq_rel,
                                                      memory_order_relaxed))
                return 1;
            continue;
        }
        if (atomic_load_explicit(&c->present, memory_order_acquire) >= c->max) return 0;
        r = atomic_load_explicit(&c->reserved, memory_order_relaxed);
    }
}

static void unreserve(Counter *c) { atomic_fetch_sub_explicit(&c->reserved, 1, memory_order_acq_rel); }

/* Returns 1 if the occurrence was counted, 0 if it was dropped. */
static int add_one(Counter *c, uint64_t k) {
    if (k == 0) {
        if (!atomic_load_explicit(&c->zero_present, memory_order_acquire)) {
            if (!reserve(c)) {
                if (!atomic_load_explicit(&c->zero_present, memory_order_acquire)) return 0;
            } else {
                uint64_t expect = 0;
                if (atomic_compare_exchange_strong_explicit(&c->zero_present, &expect, 1, memory_order_acq_rel,
                                                            memory_order_acquire))
                    atomic_fetch_add_explicit(&c->present, 1, memory_order_acq_rel);
                else
                    unreserve(c);
            }
        }
        atomic_fetch_add_explicit(&c->zero_count, 1, memory_order_relaxed);
        return 1;
    }
    uint64_t i = mix(k) & c->mask;
    for (;;) {
        slot_t *s = &c->slots[i];
        uint64_t cur = atomic_load_explicit(&s->key, memory_order_acquire);
        if (cur == 0) {
            if (!reserve(c)) {
                /* Full: the key may still have been inserted here a moment ago. */
                cur = atomic_load_explicit(&s->key, memory_order_acquire);
                if (cur == 0) return 0;
            } else {
                uint64_t expect = 0;
                if (atomic_compare_exchange_strong_explicit(&s->key, &expect, k, memory_order_acq_rel,
                                                            memory_order_acquire)) {
                    atomic_fetch_add_explicit(&c->present, 1, memory_order_acq_rel);
                    atomic_fetch_add_explicit(&s->count, 1, memory_order_relaxed);
                    return 1;
                }
                unreserve(c);
                cur = expect;
            }
        }
        if (cur == k) {
            atomic_fetch_add_explicit(&s->count, 1, memory_order_relaxed);
            return 1;
        }
        i = (i + 1) & c->mask;
    }
}

uint64_t counter_add(Counter *c, const uint64_t *keys, uint64_t n) {
    uint64_t dropped = 0;
    for (uint64_t i = 0; i < n; i++) dropped += !add_one(c, keys[i]);
    return dropped;
}

uint64_t counter_get(Counter *c, uint64_t key) {
    if (key == 0) return atomic_load_explicit(&c->zero_count, memory_order_relaxed);
    uint64_t i = mix(key) & c->mask;
    for (;;) {
        uint64_t cur = atomic_load_explicit(&c->slots[i].key, memory_order_acquire);
        if (cur == key) return atomic_load_explicit(&c->slots[i].count, memory_order_relaxed);
        if (cur == 0) return 0;
        i = (i + 1) & c->mask;
    }
}

uint64_t counter_distinct(Counter *c) { return atomic_load_explicit(&c->present, memory_order_relaxed); }

void counter_free(Counter *c) {
    free(c->slots);
    free(c);
}
