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

int os_fmt_i32(char *dst, uint64_t cap, const char *fmt, int32_t v) { return snprintf(dst, cap, fmt, v); }
int os_fmt_u32(char *dst, uint64_t cap, const char *fmt, uint32_t v) { return snprintf(dst, cap, fmt, v); }
int os_fmt_i64(char *dst, uint64_t cap, const char *fmt, int64_t v) { return snprintf(dst, cap, fmt, (long long)v); }
int os_fmt_u64(char *dst, uint64_t cap, const char *fmt, uint64_t v) { return snprintf(dst, cap, fmt, (unsigned long long)v); }
int os_fmt_f64(char *dst, uint64_t cap, const char *fmt, double v) { return snprintf(dst, cap, fmt, v); }
int os_fmt_ptr(char *dst, uint64_t cap, const char *fmt, void *v) { return snprintf(dst, cap, fmt, v); }
int os_fmt_str(char *dst, uint64_t cap, const char *fmt, const char *v) { return snprintf(dst, cap, fmt, v); }

extern const uint8_t *mvcc_lib_version(void);
extern const uint8_t *mvcc_lib_sourceid(void);
extern const uint8_t *mvcc_lib_compileoption_get(int32_t);
extern int32_t mvcc_lib_compileoption_used(const uint8_t *);
extern int32_t mvcc_lib_stricmp(const uint8_t *, const uint8_t *);
extern int32_t mvcc_lib_strnicmp(const uint8_t *, const uint8_t *, int32_t);
extern int32_t mvcc_lib_complete(const uint8_t *);
extern const uint8_t *mvcc_lib_errstr(int32_t);
extern int32_t mvcc_lib_exec(void *, const uint8_t *, int (*)(void *, int, uint8_t **, uint8_t **), void *, uint8_t **);
extern int32_t mvcc_repl_decode(const uint8_t *, uint64_t, const void *, void *);
extern void mvcc_repl_batch_free(void *);
extern const uint8_t *mvcc_repl_batch_data(const void *, uint64_t *);
extern uint64_t mvcc_repl_batch_first_lsn(const void *);
extern uint64_t mvcc_repl_batch_last_lsn(const void *);
extern uint16_t mvcc_repl_batch_flags(const void *);
extern int32_t mvcc_repl_batch_has_more(const void *);
extern void *mvcc_worker_create(uint32_t);
extern void *mvcc_worker_create_async(uint32_t, uint64_t);
extern void mvcc_worker_set_wake_cb(void *, void (*)(void *), void *);
extern void mvcc_worker_destroy(void *);
extern int32_t mvcc_worker_tick(void *);
extern int32_t mvcc_worker_run(void *, uint32_t);
extern uint64_t mvcc_worker_yield_count(const void *);
extern int32_t mvcc_worker_poll(void *, int32_t);
extern void *mvcc_worker_next_ready(void *);
extern uint64_t mvcc_worker_wait_count(const void *);
extern uint64_t mvcc_worker_ready_count(const void *);
extern uint64_t mvcc_worker_io_wait_count(const void *);
extern int64_t mvcc_worker_run_yield_vdbe(void *, uint64_t, uint64_t *);
extern int32_t mvcc_wstmt_bind_null(void *, int32_t);
extern int32_t mvcc_wstmt_bind_int64(void *, int32_t, int64_t);
extern int32_t mvcc_wstmt_bind_double(void *, int32_t, double);
extern int32_t mvcc_wstmt_bind_text(void *, int32_t, const uint8_t *, int32_t);
extern int32_t mvcc_wstmt_bind_blob(void *, int32_t, const uint8_t *, int32_t);
extern int32_t mvcc_wstmt_bind_bool(void *, int32_t, int32_t);
extern int32_t mvcc_wstmt_bind_uuid(void *, int32_t, const uint8_t *);
extern int32_t mvcc_wstmt_bind_json(void *, int32_t, const uint8_t *, int32_t);
extern int32_t mvcc_wstmt_bind_array_json(void *, int32_t, const uint8_t *, int32_t);
extern int32_t mvcc_wstmt_step(void *);
extern int32_t mvcc_wstmt_step_blocking(void *);
extern int32_t mvcc_wstmt_reset(void *);
extern int32_t mvcc_wstmt_finalize(void *);
extern int32_t mvcc_wstmt_column_count(void *);
extern const uint8_t *mvcc_wstmt_column_name(void *, int32_t);
extern int32_t mvcc_wstmt_column_type(void *, int32_t);
extern uint32_t mvcc_wstmt_column_subtype(void *, int32_t);
extern int32_t mvcc_wstmt_column_bool(void *, int32_t);
extern int32_t mvcc_wstmt_column_uuid(void *, int32_t, uint8_t *);
extern int64_t mvcc_wstmt_column_int64(void *, int32_t);
extern double mvcc_wstmt_column_double(void *, int32_t);
extern const uint8_t *mvcc_wstmt_column_text(void *, int32_t);
extern const uint8_t *mvcc_wstmt_column_blob(void *, int32_t);
extern int32_t mvcc_wstmt_column_bytes(void *, int32_t);
extern int32_t mvcc_wstmt_column_text_span(void *, int32_t, const uint8_t **, uint64_t *);

const char *sqlite3_libversion(void) { return (const char *)mvcc_lib_version(); }
const char *sqlite3_sourceid(void) { return (const char *)mvcc_lib_sourceid(); }
const char *sqlite3_compileoption_get(int n) { return (const char *)mvcc_lib_compileoption_get(n); }
int sqlite3_compileoption_used(const char *zOptName) { return mvcc_lib_compileoption_used((const uint8_t *)zOptName); }
int sqlite3_stricmp(const char *a, const char *b) { return mvcc_lib_stricmp((const uint8_t *)a, (const uint8_t *)b); }
int sqlite3_strnicmp(const char *a, const char *b, int n) { return mvcc_lib_strnicmp((const uint8_t *)a, (const uint8_t *)b, n); }
int sqlite3_complete(const char *sql) { return mvcc_lib_complete((const uint8_t *)sql); }
const char *sqlite3_errstr(int rc) { return (const char *)mvcc_lib_errstr(rc); }
int sqlite3_exec(sqlite3 *db, const char *sql, int (*callback)(void *, int, char **, char **), void *arg, char **errmsg) {
    return mvcc_lib_exec(db, (const uint8_t *)sql, (int (*)(void *, int, uint8_t **, uint8_t **))(void *)callback, arg, (uint8_t **)errmsg);
}
int db_repl_decode(const uint8_t *data, uint64_t len, const db_repl_callbacks *cbs, void *user_data) {
    return mvcc_repl_decode(data, len, (const void *)cbs, user_data);
}
void db_repl_batch_free(db_repl_batch *batch) { if (batch) mvcc_repl_batch_free(batch); }
const uint8_t *db_repl_batch_data(const db_repl_batch *batch, uint64_t *out_len) {
    uint64_t len = 0;
    const uint8_t *p = batch ? mvcc_repl_batch_data(batch, &len) : NULL;
    if (out_len) *out_len = len;
    return p;
}
uint64_t db_repl_batch_first_lsn(const db_repl_batch *batch) { return batch ? mvcc_repl_batch_first_lsn(batch) : 0; }
uint64_t db_repl_batch_last_lsn(const db_repl_batch *batch) { return batch ? mvcc_repl_batch_last_lsn(batch) : 0; }
uint16_t db_repl_batch_flags(const db_repl_batch *batch) { return batch ? mvcc_repl_batch_flags(batch) : 0; }
int db_repl_batch_has_more(const db_repl_batch *batch) { return batch ? mvcc_repl_batch_has_more(batch) : 0; }
db_worker *db_worker_create(uint32_t yield_quantum) { return (db_worker *)mvcc_worker_create(yield_quantum); }
db_worker *db_worker_create_async(uint32_t yield_quantum, uint64_t fiber_stack_bytes) { return (db_worker *)mvcc_worker_create_async(yield_quantum, fiber_stack_bytes); }
void db_worker_set_wake_cb(db_worker *worker, db_worker_wake_cb cb, void *user_data) { mvcc_worker_set_wake_cb(worker, cb, user_data); }
void db_worker_destroy(db_worker *worker) { mvcc_worker_destroy(worker); }
int db_worker_tick(db_worker *worker) { return mvcc_worker_tick(worker); }
int db_worker_run(db_worker *worker, uint32_t max_ticks) { return mvcc_worker_run(worker, max_ticks); }
uint64_t db_worker_yield_count(const db_worker *worker) { return mvcc_worker_yield_count(worker); }
int db_worker_poll(db_worker *worker, int timeout_ms) { return mvcc_worker_poll(worker, timeout_ms); }
db_stmt *db_worker_next_ready(db_worker *worker) { return (db_stmt *)mvcc_worker_next_ready(worker); }
uint64_t db_worker_wait_count(const db_worker *worker) { return mvcc_worker_wait_count(worker); }
uint64_t db_worker_ready_count(const db_worker *worker) { return mvcc_worker_ready_count(worker); }
uint64_t db_worker_io_wait_count(const db_worker *worker) { return mvcc_worker_io_wait_count(worker); }
int64_t db_worker_run_yield_vdbe(db_worker *worker, uint64_t iterations, uint64_t *out_yields) { return mvcc_worker_run_yield_vdbe(worker, iterations, out_yields); }
int db_bind_null(db_stmt *stmt, int idx) { return mvcc_wstmt_bind_null(stmt, idx); }
int db_bind_int64(db_stmt *stmt, int idx, int64_t val) { return mvcc_wstmt_bind_int64(stmt, idx, val); }
int db_bind_double(db_stmt *stmt, int idx, double val) { return mvcc_wstmt_bind_double(stmt, idx, val); }
int db_bind_text(db_stmt *stmt, int idx, const char *val, int n_bytes) { return mvcc_wstmt_bind_text(stmt, idx, (const uint8_t *)val, n_bytes); }
int db_bind_blob(db_stmt *stmt, int idx, const void *val, int n_bytes) { return mvcc_wstmt_bind_blob(stmt, idx, (const uint8_t *)val, n_bytes); }
int db_bind_bool(db_stmt *stmt, int idx, int val) { return mvcc_wstmt_bind_bool(stmt, idx, val); }
int db_bind_uuid(db_stmt *stmt, int idx, const uint8_t uuid16[16]) { return mvcc_wstmt_bind_uuid(stmt, idx, uuid16); }
int db_bind_json(db_stmt *stmt, int idx, const char *json, int n_bytes) { return mvcc_wstmt_bind_json(stmt, idx, (const uint8_t *)json, n_bytes); }
int db_bind_array_json(db_stmt *stmt, int idx, const char *json, int n_bytes) { return mvcc_wstmt_bind_array_json(stmt, idx, (const uint8_t *)json, n_bytes); }
int db_step(db_stmt *stmt) { return mvcc_wstmt_step(stmt); }
int db_step_blocking(db_stmt *stmt) { return mvcc_wstmt_step_blocking(stmt); }
int db_reset(db_stmt *stmt) { return mvcc_wstmt_reset(stmt); }
int db_finalize(db_stmt *stmt) { return mvcc_wstmt_finalize(stmt); }
int db_column_count(db_stmt *stmt) { return mvcc_wstmt_column_count(stmt); }
const char *db_column_name(db_stmt *stmt, int col) { return (const char *)mvcc_wstmt_column_name(stmt, col); }
int db_column_type(db_stmt *stmt, int col) { return mvcc_wstmt_column_type(stmt, col); }
unsigned int db_column_subtype(db_stmt *stmt, int col) { return mvcc_wstmt_column_subtype(stmt, col); }
int db_column_bool(db_stmt *stmt, int col) { return mvcc_wstmt_column_bool(stmt, col); }
int db_column_uuid(db_stmt *stmt, int col, uint8_t out16[16]) { return mvcc_wstmt_column_uuid(stmt, col, out16); }
int64_t db_column_int64(db_stmt *stmt, int col) { return mvcc_wstmt_column_int64(stmt, col); }
double db_column_double(db_stmt *stmt, int col) { return mvcc_wstmt_column_double(stmt, col); }
const char *db_column_text(db_stmt *stmt, int col) { return (const char *)mvcc_wstmt_column_text(stmt, col); }
const void *db_column_blob(db_stmt *stmt, int col) { return (const void *)mvcc_wstmt_column_blob(stmt, col); }
int db_column_bytes(db_stmt *stmt, int col) { return mvcc_wstmt_column_bytes(stmt, col); }
int db_column_text_span(db_stmt *stmt, int col, const char **out_ptr, size_t *out_len) {
    uint64_t len = 0;
    int rc = mvcc_wstmt_column_text_span(stmt, col, (const uint8_t **)out_ptr, &len);
    if (out_len) *out_len = (size_t)len;
    return rc;
}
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

extern void mvcc_v_db_set_error(sqlite3 *, int, const char *, void *);
extern void mvcc_v_exec_set_err(void *, int, const char *, void *);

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
