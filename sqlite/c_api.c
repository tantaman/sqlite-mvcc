/*
 * Native calling conventions and POSIX adapters for the Bedrock SQL engine.
 * Keep va_list in C. Some targets pass it as an array and others as a
 * pointer or struct. The engine always receives the address of a local copy.
 */
#if defined(__linux__)
#define _GNU_SOURCE
#elif defined(__APPLE__)
#define _DARWIN_C_SOURCE 1
#else
#define _POSIX_C_SOURCE 200809L
#endif

#include "mvcc_sqlite.h"
#include <errno.h>
#include <libgen.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

#define CHECK_STORAGE(T, words)                                              \
    _Static_assert(sizeof(T) <= (words) * sizeof(uint64_t), #T " size");    \
    _Static_assert(_Alignof(T) <= _Alignof(uint64_t), #T " alignment")
CHECK_STORAGE(pthread_mutex_t, 8);
CHECK_STORAGE(pthread_cond_t, 8);
CHECK_STORAGE(pthread_mutexattr_t, 4);
_Static_assert(sizeof(void *) == 8 && sizeof(long) == 8, "LP64 ABI required");

pthread_mutex_t *os_registry_mutex(void) {
    static pthread_mutex_t registry = PTHREAD_MUTEX_INITIALIZER;
    return &registry;
}

void os_uuidv7_next(uint64_t now_ms, uint64_t rand_seed, uint64_t *out_ms, uint64_t *out_seq) {
    static _Atomic uint64_t g_state = 0;
    now_ms &= 0xFFFFFFFFFFFFULL;
    uint64_t prev = atomic_load_explicit(&g_state, memory_order_acquire);
    for (;;) {
        uint64_t prev_ms = prev >> 12;
        uint64_t prev_seq = prev & 0xFFFULL;
        uint64_t next_ms, next_seq;
        if (now_ms > prev_ms) {
            next_ms = now_ms;
            next_seq = rand_seed & 0x3FFULL;
        } else {
            next_ms = prev_ms;
            next_seq = prev_seq + 1;
            if (next_seq > 0xFFFULL) {
                next_ms = (prev_ms + 1) & 0xFFFFFFFFFFFFULL;
                next_seq = 0;
            }
        }
        uint64_t desired = (next_ms << 12) | (next_seq & 0xFFFULL);
        if (atomic_compare_exchange_weak_explicit(&g_state, &prev, desired,
                                                  memory_order_acq_rel, memory_order_acquire)) {
            *out_ms = next_ms;
            *out_seq = next_seq;
            return;
        }
    }
}

int os_recursive_mutex_kind(void) { return PTHREAD_MUTEX_RECURSIVE; }
int *os_error_ptr(void) { return &errno; }
char *os_dirname(char *path) { return dirname(path); }
char *os_basename(char *path) { return basename(path); }
char *os_realpath(const char *path, char *dest) { return realpath(path, dest); }

int os_nanosleep(const int64_t *request, int64_t *remaining) {
    struct timespec t = { request[0], request[1] };
    struct timespec rem;
    int rc = nanosleep(&t, &rem);
    if (rc < 0 && errno == EINTR && remaining) {
        remaining[0] = rem.tv_sec;
        remaining[1] = rem.tv_nsec;
    }
    return rc;
}

int os_arg_i32(void *p) { return va_arg(*(va_list *)p, int); }
unsigned os_arg_u32(void *p) { return va_arg(*(va_list *)p, unsigned); }
long long os_arg_i64(void *p) { return va_arg(*(va_list *)p, long long); }
unsigned long long os_arg_u64(void *p) { return va_arg(*(va_list *)p, unsigned long long); }
long os_arg_long(void *p) { return va_arg(*(va_list *)p, long); }
unsigned long os_arg_ulong(void *p) { return va_arg(*(va_list *)p, unsigned long); }
double os_arg_f64(void *p) { return va_arg(*(va_list *)p, double); }
void *os_arg_ptr(void *p) { return va_arg(*(va_list *)p, void *); }

int os_vsnprintf(char *buf, uint64_t len, const char *fmt, void *p) {
    return vsnprintf(buf, len, fmt, *(va_list *)p);
}

extern int mvcc_v_sqlite3_config(int, void *);
extern int mvcc_v_sqlite3_db_config(sqlite3 *, int, void *);
extern char *mvcc_v_sqlite3_vmprintf(const char *, void *);
extern char *mvcc_v_sqlite3_vsnprintf(int, char *, const char *, void *, void *);

int sqlite3_config(int op, ...) {
    va_list args;
    va_start(args, op);
    int rc = mvcc_v_sqlite3_config(op, &args);
    va_end(args);
    return rc;
}

int sqlite3_db_config(sqlite3 *db, int op, ...) {
    va_list args;
    va_start(args, op);
    int rc = mvcc_v_sqlite3_db_config(db, op, &args);
    va_end(args);
    return rc;
}

char *sqlite3_vmprintf(const char *fmt, va_list args) {
    va_list copy;
    va_copy(copy, args);
    char *out = mvcc_v_sqlite3_vmprintf(fmt, &copy);
    va_end(copy);
    return out;
}

char *sqlite3_mprintf(const char *fmt, ...) {
    va_list args;
    va_start(args, fmt);
    char *out = mvcc_v_sqlite3_vmprintf(fmt, &args);
    va_end(args);
    return out;
}

char *sqlite3_vsnprintf(int n, char *dst, const char *fmt, va_list args) {
    va_list fast, fallback;
    va_copy(fast, args);
    va_copy(fallback, args);
    char *out = mvcc_v_sqlite3_vsnprintf(n, dst, fmt, &fast, &fallback);
    va_end(fallback);
    va_end(fast);
    return out;
}

char *sqlite3_snprintf(int n, char *dst, const char *fmt, ...) {
    va_list args;
    va_start(args, fmt);
    char *out = sqlite3_vsnprintf(n, dst, fmt, args);
    va_end(args);
    return out;
}

extern void mvcc_v_db_set_error(sqlite3 *, int, const char *, void *);
extern void mvcc_v_exec_set_err(void *, int, const char *, void *);
extern void mvcc_v_ic_error(void *, const char *, void *);
extern void mvcc_v_qp_add_row(void *, int, int, const char *, void *);

void mvcc_db_error(sqlite3 *db, int code, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    mvcc_v_db_set_error(db, code, fmt, &ap);
    va_end(ap);
}

void mvcc_exec_error(void *exec, int code, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    mvcc_v_exec_set_err(exec, code, fmt, &ap);
    va_end(ap);
}

void mvcc_integrity_error(void *report, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    mvcc_v_ic_error(report, fmt, &ap);
    va_end(ap);
}

void mvcc_add_plan_row(void *rows, int id, int parent, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    mvcc_v_qp_add_row(rows, id, parent, fmt, &ap);
    va_end(ap);
}
