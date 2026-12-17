/*
 * evalh.h: the single-header test and benchmark framework that every eval task's
 * hidden tests, public tests and benchmarks are written against.
 *
 * A test program is a list of TEST(name) blocks. The grader runs each test in its
 * own process (`prog --run name`), so a crash or hang in one test fails only that
 * test and the grader can tell a wrong answer (exit 1) from a memory fault (signal).
 *
 *   prog --list          print one test name per line
 *   prog --run NAME      run one test; exit 0 pass, 1 fail
 *   prog                 run every test in-process (used by the agent-facing ./test.sh)
 *
 * Guarded buffers: eh_guarded(n) returns n bytes that end exactly at a PROT_NONE page,
 * so reading or writing one byte past the end faults in any language, instrumented or
 * not. Hidden tests pass every input and output buffer through it.
 *
 * Benchmarks: BENCH(name) blocks call eh_bench_run(), which times a closure-like
 * callback and prints one JSON line per benchmark.
 */
#ifndef EVALH_H
#define EVALH_H

#define _GNU_SOURCE
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/mman.h>

typedef void (*eh_test_fn)(void);
typedef struct { const char *name; eh_test_fn fn; } eh_test_entry;

#define EH_MAX_TESTS 256
static eh_test_entry eh_tests[EH_MAX_TESTS];
static int eh_ntests = 0;
static int eh_failures = 0;
static const char *eh_current = "";

static void eh_register(const char *name, eh_test_fn fn) {
    if (eh_ntests < EH_MAX_TESTS) { eh_tests[eh_ntests].name = name; eh_tests[eh_ntests].fn = fn; eh_ntests++; }
}

#define TEST(name) \
    static void eh_test_##name(void); \
    __attribute__((constructor)) static void eh_reg_##name(void) { eh_register(#name, eh_test_##name); } \
    static void eh_test_##name(void)

/* Reports at most this many failures per test, then stays quiet (still counts). */
static int eh_reported = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        eh_failures++; \
        if (eh_reported++ < 5) { \
            fprintf(stderr, "FAIL %s (%s:%d): ", eh_current, __FILE__, __LINE__); \
            fprintf(stderr, __VA_ARGS__); fputc('\n', stderr); \
        } \
    } } while (0)

#define CHECK_EQ_I64(actual, expected, ...) do { \
    long long eh_a = (long long)(actual), eh_e = (long long)(expected); \
    if (eh_a != eh_e) { \
        eh_failures++; \
        if (eh_reported++ < 5) { \
            fprintf(stderr, "FAIL %s (%s:%d): got %lld, expected %lld: ", eh_current, __FILE__, __LINE__, eh_a, eh_e); \
            fprintf(stderr, __VA_ARGS__); fputc('\n', stderr); \
        } \
    } } while (0)

#define CHECK_EQ_U64(actual, expected, ...) do { \
    unsigned long long eh_a = (unsigned long long)(actual), eh_e = (unsigned long long)(expected); \
    if (eh_a != eh_e) { \
        eh_failures++; \
        if (eh_reported++ < 5) { \
            fprintf(stderr, "FAIL %s (%s:%d): got %llu (0x%llx), expected %llu (0x%llx): ", eh_current, __FILE__, __LINE__, eh_a, eh_a, eh_e, eh_e); \
            fprintf(stderr, __VA_ARGS__); fputc('\n', stderr); \
        } \
    } } while (0)

/* ---------- deterministic PRNG (splitmix64) ---------- */
typedef struct { uint64_t s; } eh_rng;
static inline uint64_t eh_next(eh_rng *r) {
    uint64_t z = (r->s += 0x9E3779B97F4A7C15ull);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
    return z ^ (z >> 31);
}
static inline uint64_t eh_below(eh_rng *r, uint64_t n) { return n ? eh_next(r) % n : 0; }
static inline void eh_fill(eh_rng *r, uint8_t *p, size_t n) { for (size_t i = 0; i < n; i++) p[i] = (uint8_t)eh_next(r); }

/* ---------- guarded allocations ---------- */
typedef struct { void *base; size_t total; } eh_guard_rec;
#define EH_MAX_GUARDS 16384
static eh_guard_rec eh_guards[EH_MAX_GUARDS];
static int eh_nguards = 0;

/* n usable bytes ending exactly at a PROT_NONE page. Never returns NULL (even for n == 0). */
static void *eh_guarded(size_t n) {
    size_t page = (size_t)sysconf(_SC_PAGESIZE);
    size_t data_pages = (n + page - 1) / page;
    if (data_pages == 0) data_pages = 1;
    size_t total = (data_pages + 1) * page;
    uint8_t *base = mmap(NULL, total, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (base == MAP_FAILED) { perror("mmap"); exit(3); }
    if (mprotect(base + data_pages * page, page, PROT_NONE) != 0) { perror("mprotect"); exit(3); }
    if (eh_nguards >= EH_MAX_GUARDS) {
        fprintf(stderr, "evalh: more than %d live guarded buffers; call eh_guard_free_all() in long loops\n", EH_MAX_GUARDS);
        exit(3);
    }
    eh_guards[eh_nguards].base = base; eh_guards[eh_nguards].total = total; eh_nguards++;
    uint8_t *p = base + data_pages * page - n;
    memset(base, 0xA5, data_pages * page);  /* poison: uninitialised reads show up as wrong answers */
    return p;
}
static void *eh_guarded_copy(const void *src, size_t n) { void *p = eh_guarded(n); if (n) memcpy(p, src, n); return p; }
/* Unmaps every guarded buffer: call between iterations of long loops. */
static void eh_guard_free_all(void) {
    for (int i = 0; i < eh_nguards; i++) munmap(eh_guards[i].base, eh_guards[i].total);
    eh_nguards = 0;
}

/* ---------- timing ---------- */
static inline uint64_t eh_now_ns(void) {
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

/* ---------- benchmarks ---------- */
typedef uint64_t (*eh_bench_fn)(void *ctx);  /* returns a checksum of the work it did */
typedef struct { const char *name; void (*fn)(void); } eh_bench_entry;
static eh_bench_entry eh_benches[64];
static int eh_nbenches = 0;
static void eh_register_bench(const char *name, void (*fn)(void)) {
    if (eh_nbenches < 64) { eh_benches[eh_nbenches].name = name; eh_benches[eh_nbenches].fn = fn; eh_nbenches++; }
}
#define BENCH(name) \
    static void eh_bench_##name(void); \
    __attribute__((constructor)) static void eh_breg_##name(void) { eh_register_bench(#name, eh_bench_##name); } \
    static void eh_bench_##name(void)

static int eh_cmp_u64(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b; return x < y ? -1 : x > y;
}
static volatile uint64_t eh_sink;

/*
 * Times fn(ctx). Calibrates an inner repeat count so one sample lasts >= ~20 ms, takes
 * `samples` samples, and prints {"bench":..,"ns_per_op":median,"min_ns_per_op":..,"checksum":..}.
 * `ops` is the number of logical operations (e.g. bytes) one call performs, so results are
 * reported per op as well as per call.
 */
static void eh_bench_run(const char *name, eh_bench_fn fn, void *ctx, uint64_t ops, int samples) {
    uint64_t check = fn(ctx);  /* warm-up, and the checksum we report */
    uint64_t reps = 1;
    for (;;) {
        uint64_t t0 = eh_now_ns();
        for (uint64_t i = 0; i < reps; i++) eh_sink ^= fn(ctx);
        uint64_t dt = eh_now_ns() - t0;
        if (dt >= 20000000ull || reps >= (1ull << 30)) break;
        reps *= (dt < 1000000ull) ? 10 : 2;
    }
    if (samples > 64) samples = 64;
    uint64_t t[64];
    for (int s = 0; s < samples; s++) {
        uint64_t t0 = eh_now_ns();
        for (uint64_t i = 0; i < reps; i++) eh_sink ^= fn(ctx);
        t[s] = (eh_now_ns() - t0) / reps;
    }
    qsort(t, (size_t)samples, sizeof t[0], eh_cmp_u64);
    double per_call = (double)t[samples / 2];
    printf("{\"bench\":\"%s\",\"ns_per_call\":%.1f,\"min_ns_per_call\":%.1f,\"ns_per_op\":%.4f,\"ops\":%llu,\"checksum\":\"%016llx\"}\n",
           name, per_call, (double)t[0], ops ? per_call / (double)ops : per_call,
           (unsigned long long)ops, (unsigned long long)check);
    fflush(stdout);
}

/* ---------- main ---------- */
#ifndef EH_NO_MAIN
int main(int argc, char **argv) {
    if (eh_nbenches > 0 && eh_ntests == 0) {
        const char *only = argc >= 3 && strcmp(argv[1], "--only") == 0 ? argv[2] : NULL;
        for (int i = 0; i < eh_nbenches; i++)
            if (!only || strcmp(only, eh_benches[i].name) == 0) eh_benches[i].fn();
        return 0;
    }
    if (argc >= 2 && strcmp(argv[1], "--list") == 0) {
        for (int i = 0; i < eh_ntests; i++) printf("%s\n", eh_tests[i].name);
        return 0;
    }
    if (argc >= 3 && strcmp(argv[1], "--run") == 0) {
        for (int i = 0; i < eh_ntests; i++) {
            if (strcmp(eh_tests[i].name, argv[2]) == 0) {
                eh_current = eh_tests[i].name;
                eh_tests[i].fn();
                eh_guard_free_all();
                if (eh_failures) { fprintf(stderr, "%d check(s) failed in %s\n", eh_failures, eh_current); return 1; }
                return 0;
            }
        }
        fprintf(stderr, "no such test: %s\n", argv[2]);
        return 2;
    }
    int failed_tests = 0;
    for (int i = 0; i < eh_ntests; i++) {
        int before = eh_failures; eh_reported = 0;
        eh_current = eh_tests[i].name;
        eh_tests[i].fn();
        eh_guard_free_all();
        if (eh_failures > before) { failed_tests++; printf("FAIL %s\n", eh_current); }
        else printf("ok   %s\n", eh_current);
    }
    printf("%d/%d tests passed\n", eh_ntests - failed_tests, eh_ntests);
    return failed_tests ? 1 : 0;
}
#endif
#endif
