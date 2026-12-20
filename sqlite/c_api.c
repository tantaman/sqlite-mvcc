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

int os_fmt_i32(char *dst, uint64_t cap, const char *fmt, int32_t v) { return snprintf(dst, cap, fmt, v); }
int os_fmt_u32(char *dst, uint64_t cap, const char *fmt, uint32_t v) { return snprintf(dst, cap, fmt, v); }
int os_fmt_i64(char *dst, uint64_t cap, const char *fmt, int64_t v) { return snprintf(dst, cap, fmt, (long long)v); }
int os_fmt_u64(char *dst, uint64_t cap, const char *fmt, uint64_t v) { return snprintf(dst, cap, fmt, (unsigned long long)v); }
int os_fmt_f64(char *dst, uint64_t cap, const char *fmt, double v) { return snprintf(dst, cap, fmt, v); }
int os_fmt_ptr(char *dst, uint64_t cap, const char *fmt, void *v) { return snprintf(dst, cap, fmt, v); }
int os_fmt_str(char *dst, uint64_t cap, const char *fmt, const char *v) { return snprintf(dst, cap, fmt, v); }

void *sqlite3_malloc(int n) { return n <= 0 ? NULL : malloc((size_t)n); }
void *sqlite3_malloc64(uint64_t n) { return n == 0 ? NULL : malloc((size_t)n); }
void *sqlite3_realloc(void *p, int n) { if (n <= 0) { free(p); return NULL; } return realloc(p, (size_t)n); }
void *sqlite3_realloc64(void *p, uint64_t n) { if (n == 0) { free(p); return NULL; } return realloc(p, (size_t)n); }
void sqlite3_free(void *p) { free(p); }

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
