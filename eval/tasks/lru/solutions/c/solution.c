#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "api.h"

/* Entries live in a node array linked into a doubly linked recency list (head = most
   recent) and are found through an open-addressing index (linear probing, backward-shift
   deletion, load <= 1/2) that maps a key to its node. Each value is one malloc'd block.
   Freed nodes go on a free list. */

#define NIL UINT32_MAX

typedef struct {
    uint64_t key;
    uint8_t *val;
    uint64_t len;
    uint32_t prev, next;
} node_t;

struct Lru {
    uint64_t capacity, bytes, count;
    node_t *nodes;
    uint32_t nnodes, cap_nodes, free_head, head, tail;
    uint32_t *index; /* node id + 1, 0 = empty */
    uint64_t imask;
};

static inline uint64_t mix(uint64_t x) {
    x = (x ^ (x >> 32)) * 0xD6E8FEB86659FD93ull;
    x = (x ^ (x >> 32)) * 0xD6E8FEB86659FD93ull;
    return x ^ (x >> 32);
}

static void *xrealloc(void *p, size_t n) {
    p = realloc(p, n);
    if (!p && n) abort();
    return p;
}

Lru *lru_new(uint64_t capacity) {
    Lru *c = calloc(1, sizeof *c);
    if (!c) abort();
    c->capacity = capacity;
    c->free_head = c->head = c->tail = NIL;
    c->imask = 15;
    c->index = calloc(16, sizeof *c->index);
    if (!c->index) abort();
    return c;
}

/* Index slot holding key, or the empty slot where it would go. */
static uint64_t slot_of(const Lru *c, uint64_t key) {
    uint64_t i = mix(key) & c->imask;
    while (c->index[i] && c->nodes[c->index[i] - 1].key != key) i = (i + 1) & c->imask;
    return i;
}

static void index_grow(Lru *c) {
    uint64_t old_cap = c->imask + 1;
    uint32_t *old = c->index;
    c->imask = old_cap * 2 - 1;
    c->index = calloc(old_cap * 2, sizeof *c->index);
    if (!c->index) abort();
    for (uint64_t i = 0; i < old_cap; i++)
        if (old[i]) c->index[slot_of(c, c->nodes[old[i] - 1].key)] = old[i];
    free(old);
}

static void index_delete(Lru *c, uint64_t i) {
    /* backward-shift deletion keeps probe sequences intact without tombstones */
    uint64_t j = i;
    for (;;) {
        j = (j + 1) & c->imask;
        if (!c->index[j]) break;
        uint64_t home = mix(c->nodes[c->index[j] - 1].key) & c->imask;
        /* move j back to i if its home is not cyclically in (i, j] */
        if (((j - home) & c->imask) >= ((j - i) & c->imask)) {
            c->index[i] = c->index[j];
            i = j;
        }
    }
    c->index[i] = 0;
}

static void unlink_node(Lru *c, uint32_t id) {
    node_t *n = &c->nodes[id];
    if (n->prev != NIL) c->nodes[n->prev].next = n->next; else c->head = n->next;
    if (n->next != NIL) c->nodes[n->next].prev = n->prev; else c->tail = n->prev;
}

static void push_front(Lru *c, uint32_t id) {
    node_t *n = &c->nodes[id];
    n->prev = NIL;
    n->next = c->head;
    if (c->head != NIL) c->nodes[c->head].prev = id; else c->tail = id;
    c->head = id;
}

static void drop_node(Lru *c, uint32_t id) {
    node_t *n = &c->nodes[id];
    unlink_node(c, id);
    index_delete(c, slot_of(c, n->key));
    c->bytes -= n->len;
    c->count--;
    free(n->val);
    n->val = NULL;
    n->next = c->free_head;
    c->free_head = id;
}

int64_t lru_put(Lru *c, uint64_t key, const uint8_t *val, uint64_t len) {
    if (len > c->capacity) return -1;
    uint8_t *copy = malloc(len ? len : 1);
    if (!copy) abort();
    if (len) memcpy(copy, val, len);
    uint64_t s = slot_of(c, key);
    uint32_t id;
    if (c->index[s]) {
        id = c->index[s] - 1;
        node_t *n = &c->nodes[id];
        c->bytes -= n->len;
        free(n->val);
        unlink_node(c, id);
    } else {
        if (c->free_head != NIL) {
            id = c->free_head;
            c->free_head = c->nodes[id].next;
        } else {
            if (c->nnodes == c->cap_nodes) {
                c->cap_nodes = c->cap_nodes ? c->cap_nodes * 2 : 16;
                c->nodes = xrealloc(c->nodes, c->cap_nodes * sizeof *c->nodes);
            }
            id = c->nnodes++;
        }
        c->nodes[id].key = key;
        c->count++;
        if (2 * (c->count + 1) > c->imask + 1) {
            index_grow(c);
            s = slot_of(c, key);
        }
        c->index[s] = id + 1;
    }
    node_t *n = &c->nodes[id];
    n->val = copy;
    n->len = len;
    c->bytes += len;
    push_front(c, id);
    int64_t evicted = 0;
    while (c->bytes > c->capacity) {
        drop_node(c, c->tail);
        evicted++;
    }
    return evicted;
}

int64_t lru_get(Lru *c, uint64_t key, uint8_t *out, uint64_t cap) {
    uint32_t e = c->index[slot_of(c, key)];
    if (!e) return -1;
    uint32_t id = e - 1;
    node_t *n = &c->nodes[id];
    uint64_t k = n->len < cap ? n->len : cap;
    if (k) memcpy(out, n->val, k);
    if (c->head != id) {
        unlink_node(c, id);
        push_front(c, id);
    }
    return (int64_t)n->len;
}

bool lru_remove(Lru *c, uint64_t key) {
    uint32_t e = c->index[slot_of(c, key)];
    if (!e) return false;
    drop_node(c, e - 1);
    return true;
}

uint64_t lru_count(Lru *c) { return c->count; }

uint64_t lru_bytes(Lru *c) { return c->bytes; }

void lru_free(Lru *c) {
    for (uint32_t id = c->head; id != NIL; id = c->nodes[id].next) free(c->nodes[id].val);
    free(c->nodes);
    free(c->index);
    free(c);
}
