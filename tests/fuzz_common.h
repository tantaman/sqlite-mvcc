/*
 * fuzz_common.h: helpers shared by the fuzzers that compare this engine with
 * stock SQLite (fuzz_diff.c, perf_fuzz/).
 *
 * Stock SQLite is loaded with dlopen(RTLD_LOCAL), so both engines run in one
 * process without their identical sqlite3_* names colliding.
 */

#ifndef FUZZ_COMMON_H
#define FUZZ_COMMON_H

#include <dlfcn.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* =========================================================================
 * Timing & Deterministic PRNG (xorshift64*)
 * ========================================================================= */

static inline double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

typedef struct {
    uint64_t s;
} Rng;

static inline void rng_seed(Rng *r, uint64_t seed) {
    uint64_t z = seed + 0x9E3779B97F4A7C15ULL;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    r->s = z ^ (z >> 31);
    if (r->s == 0) r->s = 0xDEADBEEFCAFEBABEULL;
}

static inline uint64_t rng_next(Rng *r) {
    uint64_t x = r->s;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    r->s = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static inline uint64_t rng_u64(Rng *r, uint64_t bound) {
    if (bound == 0) return 0;
    return rng_next(r) % bound;
}

static inline int rng_int(Rng *r, int lo, int hi) {
    if (hi <= lo) return lo;
    return lo + (int)(rng_next(r) % (uint64_t)(hi - lo + 1));
}

static inline bool rng_prob(Rng *r, int num, int den) {
    return (int)(rng_next(r) % (uint64_t)den) < num;
}

/* =========================================================================
 * Dynamic String Buffer
 * ========================================================================= */

typedef struct {
    char *data;
    size_t len;
    size_t cap;
} StrBuf;

static inline void sb_init(StrBuf *sb) {
    sb->data = NULL;
    sb->len = 0;
    sb->cap = 0;
}

static inline void sb_free(StrBuf *sb) {
    free(sb->data);
    sb->data = NULL;
    sb->len = 0;
    sb->cap = 0;
}

static inline void sb_reset(StrBuf *sb) {
    sb->len = 0;
    if (sb->data) sb->data[0] = '\0';
}

static inline void sb_reserve(StrBuf *sb, size_t extra) {
    size_t need = sb->len + extra + 1;
    if (need <= sb->cap) return;
    size_t nc = sb->cap ? sb->cap * 2 : 128;
    while (nc < need) nc *= 2;
    char *p = (char *)realloc(sb->data, nc);
    if (!p) {
        fprintf(stderr, "OOM allocating %zu bytes\n", nc);
        abort();
    }
    sb->data = p;
    sb->cap = nc;
}

static inline void sb_append_mem(StrBuf *sb, const char *s, size_t n) {
    sb_reserve(sb, n);
    if (n > 0) memcpy(sb->data + sb->len, s, n);
    sb->len += n;
    sb->data[sb->len] = '\0';
}

static inline void sb_append(StrBuf *sb, const char *s) {
    sb_append_mem(sb, s, strlen(s));
}

static inline void sb_append_ch(StrBuf *sb, char c) {
    sb_reserve(sb, 1);
    sb->data[sb->len++] = c;
    sb->data[sb->len] = '\0';
}

static inline void sb_printf(StrBuf *sb, const char *fmt, ...) {
    va_list ap, ap2;
    va_start(ap, fmt);
    va_copy(ap2, ap);
    int n = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (n > 0) {
        sb_reserve(sb, (size_t)n);
        vsnprintf(sb->data + sb->len, (size_t)n + 1, fmt, ap2);
        sb->len += (size_t)n;
    }
    va_end(ap2);
}

static inline bool load_sym(void *handle, const char *name, void *dst, size_t sz) {
    void *sym = dlsym(handle, name);
    if (!sym) {
        fprintf(stderr, "dlsym(%s) failed: %s\n", name, dlerror());
        return false;
    }
    memcpy(dst, &sym, sz);
    return true;
}

/* Opens stock SQLite: `reference` if given, else the system library. Prints why
 * and returns NULL on failure. *out_name is the name that was tried last. */
static inline void *open_reference_sqlite(const char *reference, const char **out_name) {
#if defined(__APPLE__)
    const char *lib = reference ? reference : "/usr/lib/libsqlite3.dylib";
#else
    const char *lib = reference ? reference : "libsqlite3.so.0";
#endif
    void *handle = dlopen(lib, RTLD_LAZY | RTLD_LOCAL);
#if !defined(__APPLE__)
    if (!handle && !reference) {
        lib = "libsqlite3.so";
        handle = dlopen(lib, RTLD_LAZY | RTLD_LOCAL);
    }
#endif
    if (!handle) fprintf(stderr, "dlopen(%s) failed: %s\n", lib, dlerror());
    if (out_name) *out_name = lib;
    return handle;
}

#endif /* FUZZ_COMMON_H */
