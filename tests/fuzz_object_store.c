/*
 * fuzz_object_store.c — Concurrent Object-Storage & Segment-GC Fuzz Harness
 *
 * Exercises the full SQLite/MVCC engine over the async `db_object_store_ops`
 * object-storage backend (`db_engine_open_object` + `mem://` URI) wrapped in an
 * exact bucket-level `OracleObjectStore` that tracks every live object key and
 * byte size, detects any 404 on `seg/<id>.cow`, injects randomized transient I/O
 * faults, and proves segment GC shrinkage + zero orphan leaks.
 *
 * Scenarios:
 *   1. Single-Engine Full-SQL Heavy Churn + Concurrent Readers/Writers + Live Compact/GC + VACUUM
 *   2. Snapshot-Safe Segment Pinning Under GC Storms (Explicit BEGIN, Streaming Cursors,
 *      Autocommit Uncached Reads, AND 16-Fiber Async DB_WAIT_IO Multiplexing + SQL VACUUM)
 *   3. 4-Node Multi-Engine Concurrent Fuzz + 412 CAS + Explicit min_keep_txid Safe GC +
 *      Push Fan-Out (on_commit -> apply_remote_head) + notify_etag + sync_ms/max_stale_ms +
 *      Tier-2 Local Disk Cache
 *   4. Commit Tier Transitions (Tier-1 Inline Delta <-> Tier-2 Group Commit linger_ms <->
 *      Tier-3 Deferred flush_ms/flush_max_commits) + Live Policy Switching + Flush + GC
 *   5. Concurrent Cross-Node DDL + VACUUM + mem:// URI sqlite3_* + Online sqlite3_backup
 *   6. Transient Object-Store Fault Injection (Random DB_OBJ_ERR on PUT/CAS/GET/DELETE) +
 *      Recovery + Orphan Segment Audit
 *   7. 10-Wave High-Churn GC + Bucket Size Plateau & RSS/EBR Leak Soak
 *   8. Differential `db_engine_diff` Oracle + Adversarial Registry & Head Corruption Audit
 *   9. Multi-Thread Concurrent Branch/Snapshot/Reset/Promote/Compact/Sweep Chaos +
 *      Transient DB_OBJ_ERR Fault Injection + Zero-404 / Zero-Orphan Audit
 */

#if defined(__linux__)
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#elif defined(__APPLE__)
#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE
#endif
#else
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#endif

#include "mvcc_sqlite.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#if defined(__APPLE__)
#include <mach/mach.h>
#endif

#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
#define FUZZ_UNDER_SANITIZER 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer) || __has_feature(thread_sanitizer)
#define FUZZ_UNDER_SANITIZER 1
#else
#define FUZZ_UNDER_SANITIZER 0
#endif
#else
#define FUZZ_UNDER_SANITIZER 0
#endif

/* =========================================================================
 * Global Config, PRNG, Timing, RSS & Cleanup Helpers
 * ========================================================================= */

static uint64_t g_base_seed = 0x517cc1b727220a95ULL;
static int g_duration_sec = 4;
static int g_quick = 0;
static int g_only_scenario = 0;
static int g_verbose = 0;
static int g_passed = 0;
static int g_failed = 0;

typedef struct {
    uint64_t s;
} Rng;

static inline void rng_init(Rng *r, uint64_t seed) {
    r->s = seed ? seed : 0x9e3779b97f4a7c15ULL;
}

static inline uint64_t rng_next(Rng *r) {
    uint64_t x = r->s;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    r->s = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static inline uint64_t rng_range(Rng *r, uint64_t bound) {
    return bound ? (rng_next(r) % bound) : 0;
}

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

static void sleep_us(uint64_t us) {
    struct timespec ts;
    ts.tv_sec = (time_t)(us / 1000000ULL);
    ts.tv_nsec = (long)((us % 1000000ULL) * 1000ULL);
    nanosleep(&ts, NULL);
}

static size_t current_rss_kb(void) {
#if defined(__APPLE__)
    struct mach_task_basic_info info;
    mach_msg_type_number_t count = MACH_TASK_BASIC_INFO_COUNT;
    if (task_info(mach_task_self(), MACH_TASK_BASIC_INFO,
                  (task_info_t)&info, &count) == KERN_SUCCESS) {
        return (size_t)(info.resident_size / 1024ULL);
    }
    return 0;
#elif defined(__linux__)
    FILE *f = fopen("/proc/self/statm", "r");
    if (!f) return 0;
    unsigned long size_pages = 0, rss_pages = 0;
    int ok = (fscanf(f, "%lu %lu", &size_pages, &rss_pages) == 2);
    fclose(f);
    if (!ok) return 0;
    long ps = sysconf(_SC_PAGESIZE);
    return (size_t)((rss_pages * (unsigned long)(ps > 0 ? ps : 4096)) / 1024UL);
#else
    return 0;
#endif
}

static void rm_rf(const char *path) {
    if (!path || !path[0]) return;
    struct stat st;
    if (lstat(path, &st) != 0) return;
    if (S_ISDIR(st.st_mode)) {
        DIR *d = opendir(path);
        if (d) {
            struct dirent *ent;
            while ((ent = readdir(d)) != NULL) {
                if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) continue;
                char child[1024];
                int n = snprintf(child, sizeof(child), "%s/%s", path, ent->d_name);
                if (n > 0 && (size_t)n < sizeof(child)) rm_rf(child);
            }
            closedir(d);
        }
        (void)rmdir(path);
    } else {
        (void)unlink(path);
    }
}

static void make_temp_dir(char *buf, size_t cap, const char *tag) {
    snprintf(buf, cap, "/tmp/fuzz_obj_%s_%ld_%llu",
             tag, (long)getpid(), (unsigned long long)(rng_next(&(Rng){g_base_seed ^ (uint64_t)clock()}) & 0xFFFFULL));
    rm_rf(buf);
    (void)mkdir(buf, 0755);
}

/* =========================================================================
 * Thread-Safe Failure Reporting
 * ========================================================================= */

typedef struct {
    atomic_int failed;
    pthread_mutex_t mu;
    char msg[1024];
} FailState;

static void fail_init(FailState *fs) {
    atomic_store(&fs->failed, 0);
    pthread_mutex_init(&fs->mu, NULL);
    fs->msg[0] = '\0';
}

static void fail_destroy(FailState *fs) {
    pthread_mutex_destroy(&fs->mu);
}

static void fail_record(FailState *fs, const char *fmt, ...) {
    if (atomic_exchange(&fs->failed, 1) == 0) {
        pthread_mutex_lock(&fs->mu);
        va_list ap;
        va_start(ap, fmt);
        vsnprintf(fs->msg, sizeof(fs->msg), fmt, ap);
        va_end(ap);
        pthread_mutex_unlock(&fs->mu);
    }
}

/* =========================================================================
 * Exact Bucket-Level OracleObjectStore (wraps db_object_store_mem_create)
 * ========================================================================= */

#define ORACLE_FAULT_GET  (1u << 0)
#define ORACLE_FAULT_HEAD (1u << 1)
#define ORACLE_FAULT_PUT  (1u << 2)
#define ORACLE_FAULT_CAS  (1u << 3)
#define ORACLE_FAULT_DEL  (1u << 4)
#define ORACLE_FAULT_ALL  (0x1Fu)

typedef enum {
    O_OP_GET_RANGE = 0,
    O_OP_GET_HEAD,
    O_OP_GET_HEAD_INM,
    O_OP_PUT,
    O_OP_PUT_CAS,
    O_OP_DELETE
} OracleOpKind;

typedef struct OracleObj {
    char *key;
    uint64_t size;
    int is_seg;
    struct OracleObj *next;
} OracleObj;

typedef struct OracleObjectStore {
    void *inner_ctx;
    const db_object_store_ops *inner_ops;
    db_object_store_ops vtable;

    pthread_mutex_t mu;
    OracleObj **buckets;
    size_t bucket_count;
    uint64_t live_obj_count;
    uint64_t live_seg_count;
    uint64_t live_seg_bytes;
    uint64_t peak_seg_count;
    uint64_t peak_seg_bytes;

    uint64_t total_gets;
    uint64_t total_head_gets;
    uint64_t total_304;
    uint64_t total_puts;
    uint64_t total_cas_ok;
    uint64_t total_cas_412;
    uint64_t total_deletes;
    uint64_t total_seg_deletes;
    uint64_t total_seg_404;
    uint64_t total_io_errs;
    uint64_t injected_faults;
    char first_404_key[256];

    /* Configurable fault injection */
    atomic_uint fault_ppm;   /* 0..1000000 */
    atomic_uint fault_mask;
    Rng fault_rng;
} OracleObjectStore;

typedef struct {
    OracleObjectStore *o;
    OracleOpKind kind;
    char *key;
    uint64_t put_len;
    db_obj_complete_cb orig_cb;
    void *orig_cb_ctx;
} OracleOpCtx;

static uint64_t fnv1a_str(const char *s) {
    uint64_t h = 14695981039346656037ULL;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        h ^= (uint64_t)(*p);
        h *= 1099511628211ULL;
    }
    return h;
}

static int key_is_seg(const char *key) {
    if (!key) return 0;
    if (strncmp(key, "seg/", 4) == 0) return 1;
    if (strstr(key, "/seg/") != NULL) return 1;
    return 0;
}

static void oracle_upsert_locked(OracleObjectStore *o, const char *key, uint64_t size) {
    size_t idx = (size_t)(fnv1a_str(key) & (o->bucket_count - 1));
    int seg = key_is_seg(key);
    for (OracleObj *cur = o->buckets[idx]; cur; cur = cur->next) {
        if (strcmp(cur->key, key) == 0) {
            if (cur->is_seg) {
                o->live_seg_bytes = (o->live_seg_bytes >= cur->size ? o->live_seg_bytes - cur->size : 0) + size;
            }
            cur->size = size;
            if (o->live_seg_bytes > o->peak_seg_bytes) o->peak_seg_bytes = o->live_seg_bytes;
            return;
        }
    }
    OracleObj *node = (OracleObj *)calloc(1, sizeof(OracleObj));
    if (!node) return;
    node->key = strdup(key);
    node->size = size;
    node->is_seg = seg;
    node->next = o->buckets[idx];
    o->buckets[idx] = node;
    o->live_obj_count++;
    if (seg) {
        o->live_seg_count++;
        o->live_seg_bytes += size;
        if (o->live_seg_count > o->peak_seg_count) o->peak_seg_count = o->live_seg_count;
        if (o->live_seg_bytes > o->peak_seg_bytes) o->peak_seg_bytes = o->live_seg_bytes;
    }
}

static int oracle_remove_locked(OracleObjectStore *o, const char *key, int *out_was_seg) {
    if (out_was_seg) *out_was_seg = 0;
    size_t idx = (size_t)(fnv1a_str(key) & (o->bucket_count - 1));
    OracleObj **pp = &o->buckets[idx];
    while (*pp) {
        OracleObj *cur = *pp;
        if (strcmp(cur->key, key) == 0) {
            *pp = cur->next;
            if (o->live_obj_count > 0) o->live_obj_count--;
            if (cur->is_seg) {
                if (out_was_seg) *out_was_seg = 1;
                if (o->live_seg_count > 0) o->live_seg_count--;
                o->live_seg_bytes = (o->live_seg_bytes >= cur->size) ? (o->live_seg_bytes - cur->size) : 0;
            }
            free(cur->key);
            free(cur);
            return 1;
        }
        pp = &cur->next;
    }
    return 0;
}

static int oracle_should_fault(OracleObjectStore *o, unsigned bit) {
    unsigned ppm = atomic_load_explicit(&o->fault_ppm, memory_order_relaxed);
    if (ppm == 0) return 0;
    unsigned mask = atomic_load_explicit(&o->fault_mask, memory_order_relaxed);
    if ((mask & bit) == 0) return 0;
    pthread_mutex_lock(&o->mu);
    uint64_t r = rng_range(&o->fault_rng, 1000000ULL);
    int hit = (r < (uint64_t)ppm);
    if (hit) o->injected_faults++;
    pthread_mutex_unlock(&o->mu);
    return hit;
}

static void oracle_on_complete(void *raw_ctx, int status,
                               const uint8_t *data, uint64_t len,
                               const char *etag, uint64_t etag_len) {
    OracleOpCtx *ctx = (OracleOpCtx *)raw_ctx;
    OracleObjectStore *o = ctx->o;

    pthread_mutex_lock(&o->mu);
    switch (ctx->kind) {
    case O_OP_GET_RANGE:
        o->total_gets++;
        if (status == DB_OBJ_NOT_FOUND && key_is_seg(ctx->key)) {
            o->total_seg_404++;
            if (o->first_404_key[0] == '\0') {
                snprintf(o->first_404_key, sizeof(o->first_404_key), "%s", ctx->key);
            }
        }
        break;
    case O_OP_GET_HEAD:
    case O_OP_GET_HEAD_INM:
        o->total_head_gets++;
        if (status == DB_OBJ_NOT_MODIFIED) o->total_304++;
        break;
    case O_OP_PUT:
        if (status == DB_OBJ_OK) {
            o->total_puts++;
            oracle_upsert_locked(o, ctx->key, ctx->put_len);
        }
        break;
    case O_OP_PUT_CAS:
        if (status == DB_OBJ_OK) {
            o->total_cas_ok++;
            oracle_upsert_locked(o, ctx->key, ctx->put_len);
        } else if (status == DB_OBJ_CAS_CONFLICT) {
            o->total_cas_412++;
        }
        break;
    case O_OP_DELETE:
        if (status == DB_OBJ_OK) {
            int was_seg = 0;
            o->total_deletes++;
            if (oracle_remove_locked(o, ctx->key, &was_seg) && was_seg) {
                o->total_seg_deletes++;
            }
        }
        break;
    }
    if (status == DB_OBJ_ERR) o->total_io_errs++;
    pthread_mutex_unlock(&o->mu);

    db_obj_complete_cb cb = ctx->orig_cb;
    void *cb_ctx = ctx->orig_cb_ctx;
    free(ctx->key);
    free(ctx);

    if (cb) cb(cb_ctx, status, data, len, etag, etag_len);
}

static OracleOpCtx *oracle_alloc_op(OracleObjectStore *o, OracleOpKind kind,
                                    const char *key, uint64_t put_len,
                                    db_obj_complete_cb cb, void *cb_ctx) {
    OracleOpCtx *c = (OracleOpCtx *)calloc(1, sizeof(OracleOpCtx));
    if (!c) return NULL;
    c->o = o;
    c->kind = kind;
    c->key = key ? strdup(key) : strdup("");
    c->put_len = put_len;
    c->orig_cb = cb;
    c->orig_cb_ctx = cb_ctx;
    return c;
}

static int oracle_get_range_async(void *ctx, const char *key, uint64_t offset, uint64_t length,
                                  db_obj_complete_cb cb, void *cb_ctx) {
    OracleObjectStore *o = (OracleObjectStore *)ctx;
    if (oracle_should_fault(o, ORACLE_FAULT_GET)) {
        if (cb) cb(cb_ctx, DB_OBJ_ERR, NULL, 0, NULL, 0);
        return DB_OBJ_OK;
    }
    OracleOpCtx *op = oracle_alloc_op(o, O_OP_GET_RANGE, key, 0, cb, cb_ctx);
    if (!op) return DB_OBJ_ERR;
    int rc = o->inner_ops->get_range_async(o->inner_ctx, key, offset, length, oracle_on_complete, op);
    if (rc != DB_OBJ_OK && rc != DB_OBJ_PENDING) {
        free(op->key);
        free(op);
    }
    return rc;
}

static int oracle_get_head_async(void *ctx, const char *key,
                                 db_obj_complete_cb cb, void *cb_ctx) {
    OracleObjectStore *o = (OracleObjectStore *)ctx;
    if (oracle_should_fault(o, ORACLE_FAULT_HEAD)) {
        if (cb) cb(cb_ctx, DB_OBJ_ERR, NULL, 0, NULL, 0);
        return DB_OBJ_OK;
    }
    OracleOpCtx *op = oracle_alloc_op(o, O_OP_GET_HEAD, key, 0, cb, cb_ctx);
    if (!op) return DB_OBJ_ERR;
    int rc = o->inner_ops->get_head_async(o->inner_ctx, key, oracle_on_complete, op);
    if (rc != DB_OBJ_OK && rc != DB_OBJ_PENDING) {
        free(op->key);
        free(op);
    }
    return rc;
}

static int oracle_get_head_inm_async(void *ctx, const char *key,
                                     const char *inm_etag, uint64_t etag_len,
                                     db_obj_complete_cb cb, void *cb_ctx) {
    OracleObjectStore *o = (OracleObjectStore *)ctx;
    if (oracle_should_fault(o, ORACLE_FAULT_HEAD)) {
        if (cb) cb(cb_ctx, DB_OBJ_ERR, NULL, 0, NULL, 0);
        return DB_OBJ_OK;
    }
    OracleOpCtx *op = oracle_alloc_op(o, O_OP_GET_HEAD_INM, key, 0, cb, cb_ctx);
    if (!op) return DB_OBJ_ERR;
    int rc;
    if (o->inner_ops->get_head_if_none_match_async) {
        rc = o->inner_ops->get_head_if_none_match_async(o->inner_ctx, key, inm_etag, etag_len,
                                                        oracle_on_complete, op);
    } else {
        rc = o->inner_ops->get_head_async(o->inner_ctx, key, oracle_on_complete, op);
    }
    if (rc != DB_OBJ_OK && rc != DB_OBJ_PENDING) {
        free(op->key);
        free(op);
    }
    return rc;
}

static int oracle_put_async(void *ctx, const char *key, const uint8_t *data, uint64_t len,
                            db_obj_complete_cb cb, void *cb_ctx) {
    OracleObjectStore *o = (OracleObjectStore *)ctx;
    if (oracle_should_fault(o, ORACLE_FAULT_PUT)) {
        if (cb) cb(cb_ctx, DB_OBJ_ERR, NULL, 0, NULL, 0);
        return DB_OBJ_OK;
    }
    OracleOpCtx *op = oracle_alloc_op(o, O_OP_PUT, key, len, cb, cb_ctx);
    if (!op) return DB_OBJ_ERR;
    int rc = o->inner_ops->put_async(o->inner_ctx, key, data, len, oracle_on_complete, op);
    if (rc != DB_OBJ_OK && rc != DB_OBJ_PENDING) {
        free(op->key);
        free(op);
    }
    return rc;
}

static int oracle_put_cas_async(void *ctx, const char *key,
                                const char *if_match_etag, uint64_t etag_len,
                                const uint8_t *data, uint64_t len,
                                db_obj_complete_cb cb, void *cb_ctx) {
    OracleObjectStore *o = (OracleObjectStore *)ctx;
    if (oracle_should_fault(o, ORACLE_FAULT_CAS)) {
        if (cb) cb(cb_ctx, DB_OBJ_ERR, NULL, 0, NULL, 0);
        return DB_OBJ_OK;
    }
    OracleOpCtx *op = oracle_alloc_op(o, O_OP_PUT_CAS, key, len, cb, cb_ctx);
    if (!op) return DB_OBJ_ERR;
    int rc = o->inner_ops->put_cas_async(o->inner_ctx, key, if_match_etag, etag_len,
                                         data, len, oracle_on_complete, op);
    if (rc != DB_OBJ_OK && rc != DB_OBJ_PENDING) {
        free(op->key);
        free(op);
    }
    return rc;
}

static int oracle_delete_async(void *ctx, const char *key,
                               db_obj_complete_cb cb, void *cb_ctx) {
    OracleObjectStore *o = (OracleObjectStore *)ctx;
    if (oracle_should_fault(o, ORACLE_FAULT_DEL)) {
        if (cb) cb(cb_ctx, DB_OBJ_ERR, NULL, 0, NULL, 0);
        return DB_OBJ_OK;
    }
    OracleOpCtx *op = oracle_alloc_op(o, O_OP_DELETE, key, 0, cb, cb_ctx);
    if (!op) return DB_OBJ_ERR;
    int rc = o->inner_ops->delete_async(o->inner_ctx, key, oracle_on_complete, op);
    if (rc != DB_OBJ_OK && rc != DB_OBJ_PENDING) {
        free(op->key);
        free(op);
    }
    return rc;
}

static void oracle_noop_destroy(void *ctx) {
    (void)ctx;
}

static OracleObjectStore *oracle_create(uint64_t latency_us, uint64_t seed) {
    OracleObjectStore *o = (OracleObjectStore *)calloc(1, sizeof(OracleObjectStore));
    if (!o) return NULL;
    o->inner_ctx = db_object_store_mem_create(latency_us, &o->inner_ops);
    if (!o->inner_ctx || !o->inner_ops) {
        free(o);
        return NULL;
    }
    o->bucket_count = 1024;
    o->buckets = (OracleObj **)calloc(o->bucket_count, sizeof(OracleObj *));
    pthread_mutex_init(&o->mu, NULL);
    atomic_store(&o->fault_ppm, 0);
    atomic_store(&o->fault_mask, 0);
    rng_init(&o->fault_rng, seed ^ 0xA11CE5EEDULL);

    o->vtable.get_range_async = oracle_get_range_async;
    o->vtable.get_head_async = oracle_get_head_async;
    o->vtable.put_async = oracle_put_async;
    o->vtable.put_cas_async = oracle_put_cas_async;
    o->vtable.delete_async = oracle_delete_async;
    o->vtable.destroy = oracle_noop_destroy;
    o->vtable.get_head_if_none_match_async = oracle_get_head_inm_async;
    return o;
}

static void oracle_set_latency(OracleObjectStore *o, uint64_t latency_us) {
    db_object_store_mem_set_latency(o->inner_ctx, latency_us);
}

static void oracle_set_faults(OracleObjectStore *o, unsigned ppm, unsigned mask) {
    atomic_store_explicit(&o->fault_mask, mask, memory_order_release);
    atomic_store_explicit(&o->fault_ppm, ppm, memory_order_release);
}

typedef struct {
    uint64_t live_obj_count;
    uint64_t live_seg_count;
    uint64_t live_seg_bytes;
    uint64_t peak_seg_count;
    uint64_t peak_seg_bytes;
    uint64_t total_gets;
    uint64_t total_head_gets;
    uint64_t total_304;
    uint64_t total_puts;
    uint64_t total_cas_ok;
    uint64_t total_cas_412;
    uint64_t total_deletes;
    uint64_t total_seg_deletes;
    uint64_t total_seg_404;
    uint64_t total_io_errs;
    uint64_t injected_faults;
    char first_404_key[256];
} OracleSnapshot;

static void oracle_snapshot(OracleObjectStore *o, OracleSnapshot *out) {
    pthread_mutex_lock(&o->mu);
    out->live_obj_count = o->live_obj_count;
    out->live_seg_count = o->live_seg_count;
    out->live_seg_bytes = o->live_seg_bytes;
    out->peak_seg_count = o->peak_seg_count;
    out->peak_seg_bytes = o->peak_seg_bytes;
    out->total_gets = o->total_gets;
    out->total_head_gets = o->total_head_gets;
    out->total_304 = o->total_304;
    out->total_puts = o->total_puts;
    out->total_cas_ok = o->total_cas_ok;
    out->total_cas_412 = o->total_cas_412;
    out->total_deletes = o->total_deletes;
    out->total_seg_deletes = o->total_seg_deletes;
    out->total_seg_404 = o->total_seg_404;
    out->total_io_errs = o->total_io_errs;
    out->injected_faults = o->injected_faults;
    memcpy(out->first_404_key, o->first_404_key, sizeof(out->first_404_key));
    pthread_mutex_unlock(&o->mu);
}

static void oracle_dump_live_segs(OracleObjectStore *o, const char *label) {
    pthread_mutex_lock(&o->mu);
    fprintf(stderr, "    [oracle %s] live_objs=%" PRIu64 " live_segs=%" PRIu64 " (%" PRIu64 " B):\n",
            label, o->live_obj_count, o->live_seg_count, o->live_seg_bytes);
    int printed = 0;
    for (size_t i = 0; i < o->bucket_count && printed < 24; i++) {
        for (OracleObj *cur = o->buckets[i]; cur && printed < 24; cur = cur->next) {
            if (cur->is_seg) {
                fprintf(stderr, "      - %s (%" PRIu64 " B)\n", cur->key, cur->size);
                printed++;
            }
        }
    }
    if (o->live_seg_count > (uint64_t)printed) {
        fprintf(stderr, "      ... (%" PRIu64 " more)\n", o->live_seg_count - (uint64_t)printed);
    }
    pthread_mutex_unlock(&o->mu);
}

static uint64_t oracle_count_substr_keys(OracleObjectStore *o, const char *substr) {
    uint64_t cnt = 0;
    pthread_mutex_lock(&o->mu);
    for (size_t i = 0; i < o->bucket_count; i++) {
        for (OracleObj *cur = o->buckets[i]; cur; cur = cur->next) {
            if (cur->key && strstr(cur->key, substr) != NULL) cnt++;
        }
    }
    pthread_mutex_unlock(&o->mu);
    return cnt;
}

static int oracle_find_first_substr_key(OracleObjectStore *o, const char *substr,
                                        char *out, size_t cap) {
    int found = 0;
    pthread_mutex_lock(&o->mu);
    for (size_t i = 0; i < o->bucket_count && !found; i++) {
        for (OracleObj *cur = o->buckets[i]; cur; cur = cur->next) {
            if (cur->key && strstr(cur->key, substr) != NULL) {
                snprintf(out, cap, "%s", cur->key);
                found = 1;
                break;
            }
        }
    }
    pthread_mutex_unlock(&o->mu);
    return found;
}

typedef struct {
    pthread_mutex_t mu;
    pthread_cond_t cv;
    int done;
    int status;
    uint8_t *data;
    uint64_t len;
} RawSyncOp;

static void raw_sync_cb(void *raw, int status, const uint8_t *data, uint64_t len,
                        const char *etag, uint64_t etag_len) {
    (void)etag; (void)etag_len;
    RawSyncOp *op = (RawSyncOp *)raw;
    pthread_mutex_lock(&op->mu);
    op->status = status;
    if (data && len > 0) {
        op->data = (uint8_t *)malloc((size_t)len);
        if (op->data) {
            memcpy(op->data, data, (size_t)len);
            op->len = len;
        }
    }
    op->done = 1;
    pthread_cond_signal(&op->cv);
    pthread_mutex_unlock(&op->mu);
}

static int oracle_raw_get(OracleObjectStore *o, const char *key, uint8_t **out_data, uint64_t *out_len) {
    RawSyncOp op;
    memset(&op, 0, sizeof(op));
    pthread_mutex_init(&op.mu, NULL);
    pthread_cond_init(&op.cv, NULL);
    int rc = o->inner_ops->get_head_async(o->inner_ctx, key, raw_sync_cb, &op);
    if (rc == DB_OBJ_OK || rc == DB_OBJ_PENDING) {
        pthread_mutex_lock(&op.mu);
        while (!op.done) pthread_cond_wait(&op.cv, &op.mu);
        pthread_mutex_unlock(&op.mu);
        rc = op.status;
    }
    pthread_cond_destroy(&op.cv);
    pthread_mutex_destroy(&op.mu);
    *out_data = op.data;
    *out_len = op.len;
    return rc;
}

static int oracle_raw_put(OracleObjectStore *o, const char *key, const uint8_t *data, uint64_t len) {
    RawSyncOp op;
    memset(&op, 0, sizeof(op));
    pthread_mutex_init(&op.mu, NULL);
    pthread_cond_init(&op.cv, NULL);
    int rc = o->inner_ops->put_async(o->inner_ctx, key, data, len, raw_sync_cb, &op);
    if (rc == DB_OBJ_OK || rc == DB_OBJ_PENDING) {
        pthread_mutex_lock(&op.mu);
        while (!op.done) pthread_cond_wait(&op.cv, &op.mu);
        pthread_mutex_unlock(&op.mu);
        rc = op.status;
    }
    pthread_cond_destroy(&op.cv);
    pthread_mutex_destroy(&op.mu);
    free(op.data);
    if (rc == DB_OBJ_OK) {
        pthread_mutex_lock(&o->mu);
        oracle_upsert_locked(o, key, len);
        pthread_mutex_unlock(&o->mu);
    }
    return rc;
}

static int oracle_raw_delete(OracleObjectStore *o, const char *key) {
    RawSyncOp op;
    memset(&op, 0, sizeof(op));
    pthread_mutex_init(&op.mu, NULL);
    pthread_cond_init(&op.cv, NULL);
    int rc = o->inner_ops->delete_async(o->inner_ctx, key, raw_sync_cb, &op);
    if (rc == DB_OBJ_OK || rc == DB_OBJ_PENDING) {
        pthread_mutex_lock(&op.mu);
        while (!op.done) pthread_cond_wait(&op.cv, &op.mu);
        pthread_mutex_unlock(&op.mu);
        rc = op.status;
    }
    pthread_cond_destroy(&op.cv);
    pthread_mutex_destroy(&op.mu);
    free(op.data);
    if (rc == DB_OBJ_OK) {
        int was_seg = 0;
        pthread_mutex_lock(&o->mu);
        oracle_remove_locked(o, key, &was_seg);
        pthread_mutex_unlock(&o->mu);
    }
    return rc;
}

static void oracle_destroy(OracleObjectStore *o) {
    if (!o) return;
    if (o->inner_ctx) db_object_store_mem_destroy(o->inner_ctx);
    pthread_mutex_lock(&o->mu);
    for (size_t i = 0; i < o->bucket_count; i++) {
        OracleObj *cur = o->buckets[i];
        while (cur) {
            OracleObj *nxt = cur->next;
            free(cur->key);
            free(cur);
            cur = nxt;
        }
    }
    free(o->buckets);
    pthread_mutex_unlock(&o->mu);
    pthread_mutex_destroy(&o->mu);
    free(o);
}

/* =========================================================================
 * SQL Execution Helpers
 * ========================================================================= */

static int exec_ok(db_conn *c, const char *sql, char *errbuf, size_t errcap) {
    char *err = NULL;
    int rc = db_exec(c, sql, &err);
    if (rc != DB_OK) {
        if (errbuf && errcap) {
            snprintf(errbuf, errcap, "rc=%d (%s) SQL=%s", rc, err ? err : db_errmsg(c), sql);
        }
        if (err) sqlite3_free(err);
        return rc;
    }
    if (err) sqlite3_free(err);
    return DB_OK;
}

static int query_i64(db_conn *c, const char *sql, int64_t *out, char *errbuf, size_t errcap) {
    db_stmt *st = NULL;
    int rc = db_prepare(c, sql, -1, &st, NULL);
    if (rc != DB_OK || !st) {
        if (errbuf && errcap) snprintf(errbuf, errcap, "prep rc=%d (%s) SQL=%s", rc, db_errmsg(c), sql);
        return rc ? rc : DB_ERROR;
    }
    rc = db_step_blocking(st);
    if (rc != DB_ROW) {
        if (errbuf && errcap) snprintf(errbuf, errcap, "step rc=%d (%s) SQL=%s", rc, db_errmsg(c), sql);
        db_finalize(st);
        return rc == DB_DONE ? DB_ERROR : rc;
    }
    *out = db_column_int64(st, 0);
    int rc2 = db_step_blocking(st);
    db_finalize(st);
    if (rc2 != DB_DONE) {
        if (errbuf && errcap) snprintf(errbuf, errcap, "step2 rc=%d SQL=%s", rc2, sql);
        return rc2;
    }
    return DB_OK;
}

static int query_text(db_conn *c, const char *sql, char *buf, size_t cap, char *errbuf, size_t errcap) {
    db_stmt *st = NULL;
    int rc = db_prepare(c, sql, -1, &st, NULL);
    if (rc != DB_OK || !st) {
        if (errbuf && errcap) snprintf(errbuf, errcap, "prep rc=%d (%s) SQL=%s", rc, db_errmsg(c), sql);
        return rc ? rc : DB_ERROR;
    }
    rc = db_step_blocking(st);
    if (rc != DB_ROW) {
        if (errbuf && errcap) snprintf(errbuf, errcap, "step rc=%d (%s) SQL=%s", rc, db_errmsg(c), sql);
        db_finalize(st);
        return rc == DB_DONE ? DB_ERROR : rc;
    }
    const char *t = db_column_text(st, 0);
    snprintf(buf, cap, "%s", t ? t : "");
    int rc2 = db_step_blocking(st);
    db_finalize(st);
    return (rc2 == DB_DONE) ? DB_OK : rc2;
}

static int check_integrity(db_conn *c, char *errbuf, size_t errcap) {
    char res[256] = {0};
    int rc = query_text(c, "PRAGMA integrity_check", res, sizeof(res), errbuf, errcap);
    if (rc != DB_OK) return 0;
    if (strcmp(res, "ok") != 0) {
        if (errbuf && errcap) snprintf(errbuf, errcap, "integrity_check=%s", res);
        return 0;
    }
    return 1;
}

static void fill_blob_pattern(uint8_t *buf, size_t len, uint64_t tag) {
    uint64_t x = tag ^ 0x9e3779b97f4a7c15ULL;
    for (size_t i = 0; i < len; i++) {
        if ((i & 7) == 0) {
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            x *= 0x2545F4914F6CDD1DULL;
        }
        buf[i] = (uint8_t)((x >> ((i & 7) * 8)) & 0xFF);
    }
    if (len >= 16) {
        memcpy(buf, &tag, 8);
        uint64_t inv = ~tag;
        memcpy(buf + len - 8, &inv, 8);
    }
}

static int verify_blob_pattern(const uint8_t *buf, size_t len, uint64_t expected_tag) {
    if (!buf || len < 16) return 0;
    uint64_t head = 0, tail = 0;
    memcpy(&head, buf, 8);
    memcpy(&tail, buf + len - 8, 8);
    if (head != expected_tag || tail != ~expected_tag) return 0;
    uint8_t check[64];
    uint64_t x = expected_tag ^ 0x9e3779b97f4a7c15ULL;
    size_t sample = len < 64 ? len : 64;
    for (size_t i = 0; i < sample; i++) {
        if ((i & 7) == 0) {
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            x *= 0x2545F4914F6CDD1DULL;
        }
        check[i] = (uint8_t)((x >> ((i & 7) * 8)) & 0xFF);
    }
    if (sample > 16 && memcmp(buf + 8, check + 8, sample - 16) != 0) return 0;
    return 1;
}

/* Shared schema initializer for full-SQL conservation + overflow BLOBs + secondary index + WITHOUT ROWID */
#define N_ACCOUNTS 40
#define INIT_BAL   10000
#define TOTAL_BAL  ((int64_t)N_ACCOUNTS * (int64_t)INIT_BAL)

static int init_full_schema(db_engine *eng, char *errbuf, size_t errcap) {
    db_conn *c = NULL;
    int rc = db_conn_open(eng, NULL, &c);
    if (rc != DB_OK) {
        snprintf(errbuf, errcap, "open conn rc=%d", rc);
        return 0;
    }
    const char *ddl =
        "CREATE TABLE accounts("
        "  id INTEGER PRIMARY KEY,"
        "  bal INTEGER NOT NULL,"
        "  ver INTEGER NOT NULL DEFAULT 0"
        ");"
        "CREATE TABLE tx_log("
        "  id INTEGER PRIMARY KEY,"
        "  src INTEGER NOT NULL,"
        "  dst INTEGER NOT NULL,"
        "  amt INTEGER NOT NULL"
        ");"
        "CREATE INDEX idx_tx_src ON tx_log(src);"
        "CREATE TABLE kv_churn("
        "  k INTEGER PRIMARY KEY,"
        "  tag INTEGER NOT NULL,"
        "  grp TEXT NOT NULL,"
        "  blob_val BLOB NOT NULL"
        ");"
        "CREATE INDEX idx_kv_grp ON kv_churn(grp);"
        "CREATE TABLE kv_wr("
        "  grp TEXT COLLATE NOCASE,"
        "  k TEXT,"
        "  cnt INTEGER NOT NULL,"
        "  tag INTEGER NOT NULL,"
        "  note TEXT NOT NULL,"
        "  blob_val BLOB NOT NULL,"
        "  PRIMARY KEY(grp, k DESC)"
        ") WITHOUT ROWID;"
        "CREATE INDEX idx_kv_wr_tag ON kv_wr(tag);"
        "CREATE INDEX idx_kv_wr_cnt_grp ON kv_wr(cnt DESC, grp);";
    if (exec_ok(c, ddl, errbuf, errcap) != DB_OK) {
        db_conn_close(c);
        return 0;
    }
    if (db_begin(c, DB_READ_WRITE) != DB_OK) {
        snprintf(errbuf, errcap, "begin seed failed");
        db_conn_close(c);
        return 0;
    }
    db_stmt *st = NULL;
    if (db_prepare(c, "INSERT INTO accounts(id, bal, ver) VALUES(?1, ?2, 0)", -1, &st, NULL) != DB_OK) {
        snprintf(errbuf, errcap, "prep seed accounts failed");
        db_rollback(c);
        db_conn_close(c);
        return 0;
    }
    for (int i = 1; i <= N_ACCOUNTS; i++) {
        db_bind_int64(st, 1, i);
        db_bind_int64(st, 2, INIT_BAL);
        if (db_step_blocking(st) != DB_DONE) {
            snprintf(errbuf, errcap, "seed account %d failed", i);
            db_finalize(st);
            db_rollback(c);
            db_conn_close(c);
            return 0;
        }
        db_reset(st);
    }
    db_finalize(st);
    st = NULL;

    /* Seed initial overflow BLOBs and WITHOUT ROWID rows */
    if (db_prepare(c, "INSERT INTO kv_churn(k, tag, grp, blob_val) VALUES(?1, ?2, ?3, ?4)", -1, &st, NULL) != DB_OK) {
        snprintf(errbuf, errcap, "prep seed kv_churn failed");
        db_rollback(c);
        db_conn_close(c);
        return 0;
    }
    uint8_t blob[16384];
    for (int i = 1; i <= 60; i++) {
        size_t blen = (i % 4 == 0) ? 12288 : (i % 3 == 0 ? 5000 : 256);
        uint64_t tag = 0x10000ULL + (uint64_t)i;
        fill_blob_pattern(blob, blen, tag);
        char grp[32];
        snprintf(grp, sizeof(grp), "g_%d", i % 6);
        db_bind_int64(st, 1, i);
        db_bind_int64(st, 2, (int64_t)tag);
        db_bind_text(st, 3, grp, -1);
        db_bind_blob(st, 4, blob, (int)blen);
        if (db_step_blocking(st) != DB_DONE) {
            snprintf(errbuf, errcap, "seed kv_churn %d failed", i);
            db_finalize(st);
            db_rollback(c);
            db_conn_close(c);
            return 0;
        }
        db_reset(st);
    }
    db_finalize(st);
    st = NULL;

    if (db_prepare(c, "INSERT INTO kv_wr(grp, k, cnt, tag, note, blob_val) VALUES(?1, ?2, 1, ?3, 'init', ?4)", -1, &st, NULL) != DB_OK) {
        snprintf(errbuf, errcap, "prep seed kv_wr failed");
        db_rollback(c);
        db_conn_close(c);
        return 0;
    }
    for (int i = 1; i <= 40; i++) {
        char gbuf[16], kbuf[32];
        snprintf(gbuf, sizeof(gbuf), "WGrp_%d", i % 5);
        snprintf(kbuf, sizeof(kbuf), "wr_%03d", i);
        size_t blen = (i % 5 == 0) ? 10240 : (i % 3 == 0 ? 4800 : 128);
        uint64_t tag = 0x20000ULL + (uint64_t)i;
        fill_blob_pattern(blob, blen, tag);
        db_bind_text(st, 1, gbuf, -1);
        db_bind_text(st, 2, kbuf, -1);
        db_bind_int64(st, 3, (int64_t)tag);
        db_bind_blob(st, 4, blob, (int)blen);
        if (db_step_blocking(st) != DB_DONE) {
            snprintf(errbuf, errcap, "seed kv_wr %d failed", i);
            db_finalize(st);
            db_rollback(c);
            db_conn_close(c);
            return 0;
        }
        db_reset(st);
    }
    db_finalize(st);

    if (db_commit(c) != DB_OK) {
        snprintf(errbuf, errcap, "commit seed failed: %s", db_errmsg(c));
        db_conn_close(c);
        return 0;
    }
    db_conn_close(c);
    return 1;
}

/* Verify full-SQL invariants on a connection (can be called inside a RO snapshot OR cold reopen) */
static int verify_full_invariants(db_conn *c, int verify_blobs, char *errbuf, size_t errcap) {
    int64_t sum_bal = 0, cnt_acc = 0, sum_ver = 0, cnt_tx = 0;
    if (query_i64(c, "SELECT SUM(bal) FROM accounts", &sum_bal, errbuf, errcap) != DB_OK) return 0;
    if (sum_bal != TOTAL_BAL) {
        snprintf(errbuf, errcap, "conservation violated: SUM(bal)=%" PRId64 " want %" PRId64, sum_bal, TOTAL_BAL);
        return 0;
    }
    if (query_i64(c, "SELECT COUNT(*) FROM accounts", &cnt_acc, errbuf, errcap) != DB_OK) return 0;
    if (cnt_acc != N_ACCOUNTS) {
        snprintf(errbuf, errcap, "accounts count=%" PRId64 " want %d", cnt_acc, N_ACCOUNTS);
        return 0;
    }
    if (query_i64(c, "SELECT SUM(ver) FROM accounts", &sum_ver, errbuf, errcap) != DB_OK) return 0;
    if (query_i64(c, "SELECT COUNT(*) FROM tx_log", &cnt_tx, errbuf, errcap) != DB_OK) return 0;
    if (sum_ver != cnt_tx * 2) {
        snprintf(errbuf, errcap, "cross-table atomicity violated: SUM(ver)=%" PRId64 " != 2*COUNT(tx_log)=%" PRId64,
                 sum_ver, cnt_tx * 2);
        return 0;
    }
    /* Secondary index vs full scan agreement on kv_churn */
    int64_t idx_cnt = 0, full_cnt = 0;
    if (query_i64(c, "SELECT COUNT(*) FROM kv_churn WHERE grp = 'g_0'", &idx_cnt, errbuf, errcap) != DB_OK) return 0;
    if (query_i64(c, "SELECT COUNT(*) FROM kv_churn WHERE +grp = 'g_0'", &full_cnt, errbuf, errcap) != DB_OK) return 0;
    if (idx_cnt != full_cnt) {
        snprintf(errbuf, errcap, "kv_churn index mismatch: idx=%" PRId64 " full=%" PRId64, idx_cnt, full_cnt);
        return 0;
    }
    /* Secondary index vs clustered PK full-scan agreement on WITHOUT ROWID kv_wr */
    int64_t wr_idx_cnt = 0, wr_full_cnt = 0;
    if (query_i64(c, "SELECT COUNT(*) FROM kv_wr WHERE tag >= 131072", &wr_idx_cnt, errbuf, errcap) != DB_OK) return 0;
    if (query_i64(c, "SELECT COUNT(*) FROM kv_wr NOT INDEXED WHERE tag >= 131072", &wr_full_cnt, errbuf, errcap) != DB_OK) return 0;
    if (wr_idx_cnt != wr_full_cnt) {
        snprintf(errbuf, errcap, "kv_wr idx_tag mismatch: idx=%" PRId64 " full=%" PRId64, wr_idx_cnt, wr_full_cnt);
        return 0;
    }
    if (query_i64(c, "SELECT COUNT(*) FROM kv_wr WHERE cnt >= 1 AND grp = 'wgrp_0'", &wr_idx_cnt, errbuf, errcap) != DB_OK) return 0;
    if (query_i64(c, "SELECT COUNT(*) FROM kv_wr NOT INDEXED WHERE cnt >= 1 AND grp = 'wgrp_0'", &wr_full_cnt, errbuf, errcap) != DB_OK) return 0;
    if (wr_idx_cnt != wr_full_cnt) {
        snprintf(errbuf, errcap, "kv_wr idx_cnt_grp mismatch: idx=%" PRId64 " full=%" PRId64, wr_idx_cnt, wr_full_cnt);
        return 0;
    }
    if (verify_blobs) {
        db_stmt *st = NULL;
        if (db_prepare(c, "SELECT k, tag, blob_val FROM kv_churn ORDER BY k", -1, &st, NULL) != DB_OK) {
            snprintf(errbuf, errcap, "prep blob verify failed: %s", db_errmsg(c));
            return 0;
        }
        int rc;
        while ((rc = db_step_blocking(st)) == DB_ROW) {
            int64_t k = db_column_int64(st, 0);
            uint64_t tag = (uint64_t)db_column_int64(st, 1);
            const uint8_t *bv = (const uint8_t *)db_column_blob(st, 2);
            int blen = db_column_bytes(st, 2);
            if (!verify_blob_pattern(bv, (size_t)blen, tag)) {
                snprintf(errbuf, errcap, "corrupt BLOB on k=%" PRId64 " tag=%" PRIu64 " len=%d", k, tag, blen);
                db_finalize(st);
                return 0;
            }
        }
        db_finalize(st);
        if (rc != DB_DONE) {
            snprintf(errbuf, errcap, "blob scan rc=%d (%s)", rc, db_errmsg(c));
            return 0;
        }
        /* Verify overflow BLOB integrity on clustered WITHOUT ROWID table kv_wr */
        if (db_prepare(c, "SELECT grp, k, tag, blob_val FROM kv_wr ORDER BY grp, k", -1, &st, NULL) != DB_OK) {
            snprintf(errbuf, errcap, "prep kv_wr blob verify failed: %s", db_errmsg(c));
            return 0;
        }
        while ((rc = db_step_blocking(st)) == DB_ROW) {
            const char *g = db_column_text(st, 0);
            const char *k = db_column_text(st, 1);
            uint64_t tag = (uint64_t)db_column_int64(st, 2);
            const uint8_t *bv = (const uint8_t *)db_column_blob(st, 3);
            int blen = db_column_bytes(st, 3);
            if (!verify_blob_pattern(bv, (size_t)blen, tag)) {
                snprintf(errbuf, errcap, "corrupt WITHOUT ROWID BLOB on (%s,%s) tag=%" PRIu64 " len=%d",
                         g ? g : "", k ? k : "", tag, blen);
                db_finalize(st);
                return 0;
            }
        }
        db_finalize(st);
        if (rc != DB_DONE) {
            snprintf(errbuf, errcap, "kv_wr blob scan rc=%d (%s)", rc, db_errmsg(c));
            return 0;
        }
    }
    return 1;
}

static int verify_cold_reopen(OracleObjectStore *o, const char *prefix,
                              int64_t min_tx_log, char *errbuf, size_t errcap) {
    db_engine *eng = NULL;
    db_conn *c = NULL;
    if (db_engine_open_object(prefix, &o->vtable, o, 0, NULL, 0, 16, 0, &eng) != DB_OK) {
        snprintf(errbuf, errcap, "cold reopen db_engine_open_object failed");
        return 0;
    }
    if (db_conn_open(eng, NULL, &c) != DB_OK) {
        snprintf(errbuf, errcap, "cold reopen db_conn_open failed");
        db_engine_close(eng);
        return 0;
    }
    int ok = 1;
    if (!check_integrity(c, errbuf, errcap)) ok = 0;
    if (ok && !verify_full_invariants(c, 1, errbuf, errcap)) ok = 0;
    if (ok) {
        int64_t cnt_tx = 0;
        if (query_i64(c, "SELECT COUNT(*) FROM tx_log", &cnt_tx, errbuf, errcap) != DB_OK) {
            ok = 0;
        } else if (cnt_tx < min_tx_log) {
            snprintf(errbuf, errcap, "cold reopen lost commits: tx_log=%" PRId64 " < expected %" PRId64,
                     cnt_tx, min_tx_log);
            ok = 0;
        }
    }
    db_conn_close(c);
    db_engine_close(eng);
    return ok;
}

/* =========================================================================
 * Scenario 1: Single-Engine Full-SQL Heavy Churn + Concurrent Readers/Writers
 *             + Live Compact/GC + SQL VACUUM
 * ========================================================================= */

typedef struct {
    db_engine *eng;
    int tid;
    uint64_t seed;
    atomic_int *stop;
    FailState *fs;
    atomic_uint_fast64_t *commits;
    atomic_uint_fast64_t *conflicts;
    atomic_uint_fast64_t *transfers;
    int allow_fault_io;
} S1WriterArg;

static int s1_run_one_write(db_conn *c, Rng *r, int tid, uint64_t seq,
                            int *out_is_transfer, int allow_fault_io,
                            FailState *fs) {
    *out_is_transfer = 0;
    uint64_t pick = rng_range(r, 100);
    int rc = db_begin(c, DB_READ_WRITE);
    if (rc != DB_OK) {
        if (allow_fault_io) return rc;
        fail_record(fs, "w%d db_begin rc=%d (%s)", tid, rc, db_errmsg(c));
        return rc;
    }

    if (pick < 45) {
        /* Atomic balance transfer + tx_log row */
        int a = (int)rng_range(r, N_ACCOUNTS) + 1;
        int b = (int)rng_range(r, N_ACCOUNTS - 1) + 1;
        if (b >= a) b++;
        int amt = (int)rng_range(r, 50) + 1;

        db_stmt *st = NULL;
        rc = db_prepare(c, "UPDATE accounts SET bal = bal - ?1, ver = ver + 1 WHERE id = ?2", -1, &st, NULL);
        if (rc == DB_OK) {
            db_bind_int64(st, 1, amt);
            db_bind_int64(st, 2, a);
            rc = db_step_blocking(st);
            db_finalize(st);
            if (rc == DB_DONE) rc = DB_OK;
        }
        if (rc == DB_OK) {
            rc = db_prepare(c, "UPDATE accounts SET bal = bal + ?1, ver = ver + 1 WHERE id = ?2", -1, &st, NULL);
            if (rc == DB_OK) {
                db_bind_int64(st, 1, amt);
                db_bind_int64(st, 2, b);
                rc = db_step_blocking(st);
                db_finalize(st);
                if (rc == DB_DONE) rc = DB_OK;
            }
        }
        if (rc == DB_OK) {
            rc = db_prepare(c, "INSERT INTO tx_log(src, dst, amt) VALUES(?1, ?2, ?3)", -1, &st, NULL);
            if (rc == DB_OK) {
                db_bind_int64(st, 1, a);
                db_bind_int64(st, 2, b);
                db_bind_int64(st, 3, amt);
                rc = db_step_blocking(st);
                db_finalize(st);
                if (rc == DB_DONE) rc = DB_OK;
            }
        }
        if (rc == DB_OK) *out_is_transfer = 1;
    } else if (pick < 80) {
        /* Overflow BLOB upsert / delete churn (100B .. 20KiB) */
        int k = (int)rng_range(r, 90) + 1;
        if (rng_range(r, 5) == 0 && k > 60) {
            db_stmt *st = NULL;
            rc = db_prepare(c, "DELETE FROM kv_churn WHERE k = ?1", -1, &st, NULL);
            if (rc == DB_OK) {
                db_bind_int64(st, 1, k);
                rc = db_step_blocking(st);
                db_finalize(st);
                if (rc == DB_DONE) rc = DB_OK;
            }
        } else {
            size_t sizes[4] = {128, 4500, 12000, 20480};
            size_t blen = sizes[rng_range(r, 4)];
            uint8_t *blob = (uint8_t *)malloc(blen);
            uint64_t tag = (((uint64_t)(tid + 1)) << 40) ^ (seq * 0x9e3779b9ULL) ^ (uint64_t)k;
            fill_blob_pattern(blob, blen, tag);
            char grp[32];
            snprintf(grp, sizeof(grp), "g_%d", (int)rng_range(r, 6));
            db_stmt *st = NULL;
            rc = db_prepare(c,
                "INSERT INTO kv_churn(k, tag, grp, blob_val) VALUES(?1, ?2, ?3, ?4) "
                "ON CONFLICT(k) DO UPDATE SET tag=excluded.tag, grp=excluded.grp, blob_val=excluded.blob_val",
                -1, &st, NULL);
            if (rc == DB_OK) {
                db_bind_int64(st, 1, k);
                db_bind_int64(st, 2, (int64_t)tag);
                db_bind_text(st, 3, grp, -1);
                db_bind_blob(st, 4, blob, (int)blen);
                rc = db_step_blocking(st);
                db_finalize(st);
                if (rc == DB_DONE) rc = DB_OK;
            }
            free(blob);
        }
    } else {
        /* Clustered WITHOUT ROWID composite-PK + secondary index + overflow BLOB mutations */
        int idx = (int)rng_range(r, 48) + 1;
        int wop = (int)rng_range(r, 4);
        char gbuf[16], kbuf[32], note[48];
        snprintf(gbuf, sizeof(gbuf), (idx & 1) ? "WGrp_%d" : "wgrp_%d", idx % 5);
        snprintf(kbuf, sizeof(kbuf), "wr_%03d", idx);
        snprintf(note, sizeof(note), "w%d_%" PRIu64, tid, seq);
        size_t blen = (rng_range(r, 3) == 0) ? (5200 + (size_t)rng_range(r, 6000))
                                             : (64 + (size_t)rng_range(r, 300));
        uint64_t tag = (uint64_t)0x30000ULL + ((uint64_t)(tid + 1) << 28) + (seq & 0xFFFFFFFULL);
        uint8_t *blob = (uint8_t *)malloc(blen);
        if (!blob) {
            db_rollback(c);
            return DB_NOMEM;
        }
        fill_blob_pattern(blob, blen, tag);
        db_stmt *st = NULL;
        if (wop == 0 || wop == 1) {
            /* UPSERT ... ON CONFLICT(grp, k) DO UPDATE RETURNING cnt (grows/shrinks overflow blobs) */
            rc = db_prepare(c,
                "INSERT INTO kv_wr(grp, k, cnt, tag, note, blob_val) VALUES(?1, ?2, 1, ?3, ?4, ?5) "
                "ON CONFLICT(grp, k) DO UPDATE SET cnt = cnt + 1, tag = excluded.tag, "
                "note = excluded.note, blob_val = excluded.blob_val RETURNING cnt",
                -1, &st, NULL);
            if (rc == DB_OK) {
                db_bind_text(st, 1, gbuf, -1);
                db_bind_text(st, 2, kbuf, -1);
                db_bind_int64(st, 3, (int64_t)tag);
                db_bind_text(st, 4, note, -1);
                db_bind_blob(st, 5, blob, (int)blen);
                rc = db_step_blocking(st);
                if (rc == DB_ROW) {
                    int64_t cnt = db_column_int64(st, 0);
                    if (cnt < 1) {
                        fail_record(fs, "w%d RETURNING cnt=%" PRId64 " < 1", tid, cnt);
                    }
                    rc = db_step_blocking(st);
                }
                db_finalize(st);
                if (rc == DB_DONE) rc = DB_OK;
            }
        } else if (wop == 2) {
            /* INSERT OR REPLACE on composite NOCASE/DESC PK */
            rc = db_prepare(c,
                "INSERT OR REPLACE INTO kv_wr(grp, k, cnt, tag, note, blob_val) VALUES(?1, ?2, ?3, ?4, ?5, ?6)",
                -1, &st, NULL);
            if (rc == DB_OK) {
                db_bind_text(st, 1, gbuf, -1);
                db_bind_text(st, 2, kbuf, -1);
                db_bind_int64(st, 3, (int64_t)(1 + (seq % 10)));
                db_bind_int64(st, 4, (int64_t)tag);
                db_bind_text(st, 5, note, -1);
                db_bind_blob(st, 6, blob, (int)blen);
                rc = db_step_blocking(st);
                db_finalize(st);
                if (rc == DB_DONE) rc = DB_OK;
            }
        } else {
            /* DELETE or PK-moving UPDATE on kv_wr */
            if (rng_range(r, 2) == 0) {
                rc = db_prepare(c, "DELETE FROM kv_wr WHERE grp = ?1 AND k = ?2", -1, &st, NULL);
                if (rc == DB_OK) {
                    db_bind_text(st, 1, gbuf, -1);
                    db_bind_text(st, 2, kbuf, -1);
                    rc = db_step_blocking(st);
                    db_finalize(st);
                    if (rc == DB_DONE) rc = DB_OK;
                }
            } else {
                char new_k[32];
                snprintf(new_k, sizeof(new_k), "wr_%03d_m", idx);
                rc = db_prepare(c,
                    "UPDATE OR REPLACE kv_wr SET k = ?1, tag = ?2, blob_val = ?3 WHERE grp = ?4 AND k = ?5",
                    -1, &st, NULL);
                if (rc == DB_OK) {
                    db_bind_text(st, 1, new_k, -1);
                    db_bind_int64(st, 2, (int64_t)tag);
                    db_bind_blob(st, 3, blob, (int)blen);
                    db_bind_text(st, 4, gbuf, -1);
                    db_bind_text(st, 5, kbuf, -1);
                    rc = db_step_blocking(st);
                    db_finalize(st);
                    if (rc == DB_DONE) rc = DB_OK;
                }
            }
        }
        free(blob);
    }

    if (rc != DB_OK) {
        db_rollback(c);
        if (rc == DB_CONFLICT || rc == SQLITE_BUSY || allow_fault_io) return rc;
        fail_record(fs, "w%d DML rc=%d (%s)", tid, rc, db_errmsg(c));
        return rc;
    }

    rc = db_commit(c);
    if (rc != DB_OK) {
        db_rollback(c);
        if (rc == DB_CONFLICT || rc == SQLITE_BUSY || allow_fault_io) return rc;
        fail_record(fs, "w%d commit rc=%d (%s)", tid, rc, db_errmsg(c));
        return rc;
    }
    return DB_OK;
}

static void *s1_writer_thread(void *arg) {
    S1WriterArg *a = (S1WriterArg *)arg;
    Rng r;
    rng_init(&r, a->seed);
    db_conn *c = NULL;
    if (db_conn_open(a->eng, NULL, &c) != DB_OK) {
        fail_record(a->fs, "w%d db_conn_open failed", a->tid);
        return NULL;
    }
    uint64_t seq = 0;
    while (!atomic_load_explicit(a->stop, memory_order_relaxed) &&
           !atomic_load_explicit(&a->fs->failed, memory_order_relaxed)) {
        int is_tx = 0;
        int rc = s1_run_one_write(c, &r, a->tid, ++seq, &is_tx, a->allow_fault_io, a->fs);
        if (rc == DB_OK) {
            atomic_fetch_add(a->commits, 1);
            if (is_tx) atomic_fetch_add(a->transfers, 1);
        } else if (rc == DB_CONFLICT || rc == SQLITE_BUSY) {
            atomic_fetch_add(a->conflicts, 1);
        }
    }
    db_conn_close(c);
    db_engine_reclaim_epoch();
    return NULL;
}

typedef struct {
    db_engine *eng;
    int tid;
    uint64_t seed;
    atomic_int *stop;
    FailState *fs;
    atomic_uint_fast64_t *reads;
    int evict_occasionally;
    int allow_fault_io;
    atomic_uint_fast64_t *pinned_txid;
} S1ReaderArg;

static void *s1_reader_thread(void *arg) {
    S1ReaderArg *a = (S1ReaderArg *)arg;
    Rng r;
    rng_init(&r, a->seed);
    db_conn *c = NULL;
    if (db_conn_open(a->eng, NULL, &c) != DB_OK) {
        fail_record(a->fs, "r%d db_conn_open failed", a->tid);
        return NULL;
    }
    char err[512];
    uint64_t it = 0;
    while (!atomic_load_explicit(a->stop, memory_order_relaxed) &&
           !atomic_load_explicit(&a->fs->failed, memory_order_relaxed)) {
        it++;
        if (a->evict_occasionally && (it % 7 == 0)) {
            (void)db_engine_evict_cache(a->eng);
        }
        if (a->pinned_txid) {
            db_stats st0;
            if (db_engine_stats(a->eng, &st0) == DB_OK) {
                atomic_store_explicit(a->pinned_txid, st0.commit_seq, memory_order_seq_cst);
            }
        }
        uint64_t mode = rng_range(&r, 3);
        if (mode == 0) {
            /* Explicit RO snapshot repeatability check */
            int rc = db_begin(c, DB_READ_ONLY);
            if (rc != DB_OK) {
                if (a->pinned_txid) atomic_store_explicit(a->pinned_txid, UINT64_MAX, memory_order_release);
                if (a->allow_fault_io) continue;
                fail_record(a->fs, "r%d begin ro rc=%d (%s)", a->tid, rc, db_errmsg(c));
                break;
            }
            int64_t s1 = 0, s2 = 0, c1 = 0, c2 = 0;
            if (query_i64(c, "SELECT SUM(bal) FROM accounts", &s1, err, sizeof(err)) != DB_OK ||
                query_i64(c, "SELECT COUNT(*) FROM tx_log", &c1, err, sizeof(err)) != DB_OK) {
                db_rollback(c);
                if (a->pinned_txid) atomic_store_explicit(a->pinned_txid, UINT64_MAX, memory_order_release);
                if (a->allow_fault_io) continue;
                fail_record(a->fs, "r%d snap read1 failed: %s", a->tid, err);
                break;
            }
            /* Hold snapshot briefly across concurrent writes + GC */
            if ((it % 5) == 0) sleep_us(800);
            if (!verify_full_invariants(c, (it % 4 == 0), err, sizeof(err))) {
                db_rollback(c);
                if (a->pinned_txid) atomic_store_explicit(a->pinned_txid, UINT64_MAX, memory_order_release);
                if (a->allow_fault_io) continue;
                fail_record(a->fs, "r%d snap invariant failed: %s", a->tid, err);
                break;
            }
            if (query_i64(c, "SELECT SUM(bal) FROM accounts", &s2, err, sizeof(err)) != DB_OK ||
                query_i64(c, "SELECT COUNT(*) FROM tx_log", &c2, err, sizeof(err)) != DB_OK) {
                db_rollback(c);
                if (a->pinned_txid) atomic_store_explicit(a->pinned_txid, UINT64_MAX, memory_order_release);
                if (a->allow_fault_io) continue;
                fail_record(a->fs, "r%d snap read2 failed: %s", a->tid, err);
                break;
            }
            db_rollback(c);
            if (s1 != TOTAL_BAL || s2 != TOTAL_BAL || c1 != c2) {
                fail_record(a->fs, "r%d snapshot isolation broken: s1=%" PRId64 " s2=%" PRId64 " c1=%" PRId64 " c2=%" PRId64,
                            a->tid, s1, s2, c1, c2);
                break;
            }
        } else if (mode == 1) {
            /* Autocommit multi-table query (exercises untracked read path!) */
            int64_t diff = 0;
            int rc = query_i64(c,
                "SELECT (SELECT SUM(ver) FROM accounts) - 2 * (SELECT COUNT(*) FROM tx_log)",
                &diff, err, sizeof(err));
            if (rc != DB_OK) {
                if (a->pinned_txid) atomic_store_explicit(a->pinned_txid, UINT64_MAX, memory_order_release);
                if (a->allow_fault_io) continue;
                fail_record(a->fs, "r%d autocommit multi-table failed: %s", a->tid, err);
                break;
            }
            if (diff != 0) {
                fail_record(a->fs, "r%d autocommit torn read: SUM(ver)-2*COUNT(tx_log)=%" PRId64, a->tid, diff);
                break;
            }
        } else {
            /* Autocommit single-table point/range scan with ORDER BY DESC + BLOB decode */
            db_stmt *st = NULL;
            int rc = db_prepare(c,
                "SELECT k, tag, blob_val FROM kv_churn ORDER BY k DESC LIMIT 12 OFFSET 3",
                -1, &st, NULL);
            if (rc != DB_OK) {
                if (a->pinned_txid) atomic_store_explicit(a->pinned_txid, UINT64_MAX, memory_order_release);
                if (a->allow_fault_io) continue;
                fail_record(a->fs, "r%d prep desc failed: %s", a->tid, db_errmsg(c));
                break;
            }
            while ((rc = db_step_blocking(st)) == DB_ROW) {
                uint64_t tag = (uint64_t)db_column_int64(st, 1);
                const uint8_t *bv = (const uint8_t *)db_column_blob(st, 2);
                int blen = db_column_bytes(st, 2);
                if (!verify_blob_pattern(bv, (size_t)blen, tag)) {
                    fail_record(a->fs, "r%d corrupt BLOB in autocommit scan", a->tid);
                    break;
                }
            }
            db_finalize(st);
            if (rc != DB_DONE && !atomic_load(&a->fs->failed)) {
                if (a->pinned_txid) atomic_store_explicit(a->pinned_txid, UINT64_MAX, memory_order_release);
                if (a->allow_fault_io) continue;
                fail_record(a->fs, "r%d autocommit scan rc=%d (%s)", a->tid, rc, db_errmsg(c));
                break;
            }
        }
        if (a->pinned_txid) atomic_store_explicit(a->pinned_txid, UINT64_MAX, memory_order_release);
        atomic_fetch_add(a->reads, 1);
    }
    if (a->pinned_txid) atomic_store_explicit(a->pinned_txid, UINT64_MAX, memory_order_release);
    db_conn_close(c);
    db_engine_reclaim_epoch();
    return NULL;
}

typedef struct {
    db_engine *eng;
    atomic_int *stop;
    FailState *fs;
    atomic_uint_fast64_t *gc_calls;
    atomic_uint_fast64_t *gc_deleted;
    atomic_uint_fast64_t *vacuum_calls;
    int do_vacuum;
    int allow_fault_io;
} S1GcArg;

static void *s1_gc_thread(void *arg) {
    S1GcArg *a = (S1GcArg *)arg;
    db_conn *c = NULL;
    if (a->do_vacuum) {
        if (db_conn_open(a->eng, NULL, &c) != DB_OK) {
            fail_record(a->fs, "gc conn open failed");
            return NULL;
        }
    }
    uint64_t iter = 0;
    while (!atomic_load_explicit(a->stop, memory_order_relaxed) &&
           !atomic_load_explicit(&a->fs->failed, memory_order_relaxed)) {
        sleep_us(15000);
        iter++;
        if (a->do_vacuum && (iter % 4 == 0)) {
            char *err = NULL;
            int rc = db_exec(c, "VACUUM", &err);
            if (err) sqlite3_free(err);
            if (rc == DB_OK) {
                atomic_fetch_add(a->vacuum_calls, 1);
            } else if (rc != DB_CONFLICT && rc != SQLITE_BUSY && !a->allow_fault_io) {
                fail_record(a->fs, "gc VACUUM failed rc=%d (%s)", rc, db_errmsg(c));
                break;
            }
        } else {
            int compact = ((iter % 3) != 0) ? 1 : 0;
            int64_t d = db_engine_gc_objects(a->eng, compact, 0);
            if (d < 0) {
                if (!a->allow_fault_io) {
                    fail_record(a->fs, "gc_objects(compact=%d) returned %" PRId64, compact, d);
                    break;
                }
            } else {
                atomic_fetch_add(a->gc_calls, 1);
                atomic_fetch_add(a->gc_deleted, (uint64_t)d);
            }
        }
    }
    if (c) db_conn_close(c);
    db_engine_reclaim_epoch();
    return NULL;
}

static int run_scenario_1(uint64_t seed) {
    printf("[Scenario 1] Full-SQL Heavy Churn + Concurrent Readers/Writers + Live Compact/GC + VACUUM...\n");
    int dur = g_quick ? 2 : g_duration_sec;
    OracleObjectStore *o = oracle_create(250, seed);
    db_engine *eng = NULL;
    FailState fs;
    fail_init(&fs);
    char err[512] = {0};
    int ok = 1;

    if (!o || db_engine_open_object("s1", &o->vtable, o, 0, NULL, 0, 16, 0, &eng) != DB_OK) {
        fprintf(stderr, "  FAIL: open s1 engine\n");
        oracle_destroy(o);
        fail_destroy(&fs);
        return 0;
    }
    if (!init_full_schema(eng, err, sizeof(err))) {
        fprintf(stderr, "  FAIL: init_full_schema: %s\n", err);
        ok = 0;
        goto cleanup;
    }

    atomic_int stop = 0;
    atomic_uint_fast64_t commits = 0, conflicts = 0, transfers = 0, reads = 0;
    atomic_uint_fast64_t gc_calls = 0, gc_deleted = 0, vac_calls = 0;

    const int NW = 4, NR = 3;
    pthread_t wt[4], rt[3], gct;
    S1WriterArg wa[4];
    S1ReaderArg ra[3];
    for (int i = 0; i < NW; i++) {
        wa[i] = (S1WriterArg){eng, i, seed + 100 + (uint64_t)i, &stop, &fs, &commits, &conflicts, &transfers, 0};
        pthread_create(&wt[i], NULL, s1_writer_thread, &wa[i]);
    }
    for (int i = 0; i < NR; i++) {
        ra[i] = (S1ReaderArg){eng, i, seed + 200 + (uint64_t)i, &stop, &fs, &reads, 1, 0, NULL};
        pthread_create(&rt[i], NULL, s1_reader_thread, &ra[i]);
    }
    S1GcArg ga = {eng, &stop, &fs, &gc_calls, &gc_deleted, &vac_calls, 1, 0};
    pthread_create(&gct, NULL, s1_gc_thread, &ga);

    double end_t = now_ms() + (double)dur * 1000.0;
    while (now_ms() < end_t && !atomic_load(&fs.failed)) {
        sleep_us(20000);
    }
    atomic_store(&stop, 1);

    for (int i = 0; i < NW; i++) pthread_join(wt[i], NULL);
    for (int i = 0; i < NR; i++) pthread_join(rt[i], NULL);
    pthread_join(gct, NULL);

    if (atomic_load(&fs.failed)) {
        fprintf(stderr, "  FAIL: %s\n", fs.msg);
        ok = 0;
        goto cleanup;
    }

    /* Final quiesced compact + sweep GC: verify ALL dead segments are actually reclaimed! */
    int64_t final_del1 = db_engine_gc_objects(eng, 1, 0);
    int64_t final_del2 = db_engine_gc_objects(eng, 0, 0);
    if (final_del1 < 0 || final_del2 < 0) {
        fprintf(stderr, "  FAIL: final GC failed (d1=%" PRId64 " d2=%" PRId64 ")\n", final_del1, final_del2);
        ok = 0;
        goto cleanup;
    }

    OracleSnapshot os;
    oracle_snapshot(o, &os);
    db_stats st;
    db_engine_stats(eng, &st);

    if (os.total_seg_404 > 0) {
        fprintf(stderr, "  FAIL: %" PRIu64 " segment 404 errors! first=%s\n", os.total_seg_404, os.first_404_key);
        ok = 0;
    }
    if (os.live_seg_count > 2) {
        fprintf(stderr, "  FAIL: orphan segments leaked after final GC: live_segs=%" PRIu64 " (want <= 2)\n",
                os.live_seg_count);
        oracle_dump_live_segs(o, "s1");
        ok = 0;
    }
    if (os.total_seg_deletes == 0 && os.total_puts > 3) {
        fprintf(stderr, "  FAIL: zero segments deleted despite %" PRIu64 " PUTs\n", os.total_puts);
        ok = 0;
    }
    if (st.active_snapshots != 0) {
        fprintf(stderr, "  FAIL: active_snapshots=%" PRIu64 " after quiesce\n", st.active_snapshots);
        ok = 0;
    }

    db_engine_close(eng);
    eng = NULL;

    if (ok && !verify_cold_reopen(o, "s1", (int64_t)atomic_load(&transfers), err, sizeof(err))) {
        fprintf(stderr, "  FAIL: cold reopen verification failed: %s\n", err);
        ok = 0;
    }
    oracle_snapshot(o, &os);
    if (ok && os.total_seg_404 > 0) {
        fprintf(stderr, "  FAIL: cold reopen hit %" PRIu64 " segment 404s (first=%s)\n",
                os.total_seg_404, os.first_404_key);
        ok = 0;
    }

    if (ok) {
        printf("  PASS: commits=%" PRIu64 " reads=%" PRIu64 " gc=%" PRIu64 " vac=%" PRIu64
               " puts=%" PRIu64 " seg_dels=%" PRIu64 " peak_segs=%" PRIu64 " live_segs=%" PRIu64
               " (%" PRIu64 " KiB -> %" PRIu64 " KiB) 404s=0\n",
               (uint64_t)atomic_load(&commits), (uint64_t)atomic_load(&reads),
               (uint64_t)atomic_load(&gc_calls), (uint64_t)atomic_load(&vac_calls),
               os.total_puts, os.total_seg_deletes, os.peak_seg_count, os.live_seg_count,
               os.peak_seg_bytes / 1024, os.live_seg_bytes / 1024);
    }

cleanup:
    if (eng) db_engine_close(eng);
    oracle_destroy(o);
    fail_destroy(&fs);
    return ok;
}

/* =========================================================================
 * Scenario 2: Snapshot-Safe Segment Pinning Under GC Storms
 *   - Reader A: explicit DB_READ_ONLY transaction
 *   - Reader B: open streaming cursor (paused mid-scan)
 *   - Reader C: 16 async fibers on 1 OS thread parked in DB_WAIT_IO (2 ms latency)
 *   - Storm: heavy writes + db_engine_gc_objects(1,0) + (0,0) + SQL VACUUM + cache evictions
 *   - Then release all readers & prove immediate segment GC collapse!
 * ========================================================================= */

typedef struct {
    db_engine *eng;
    atomic_int *stop;
    FailState *fs;
    atomic_uint_fast64_t *fiber_queries;
    atomic_uint_fast64_t *io_waits;
} S2FiberArg;

static void *s2_fiber_thread(void *arg) {
    S2FiberArg *a = (S2FiberArg *)arg;
    const int NF = 16;
    db_worker *w = db_worker_create_async(0, 0);
    if (!w) {
        fail_record(a->fs, "s2 db_worker_create_async failed");
        return NULL;
    }
    db_conn *conns[16] = {0};
    db_stmt *stmts[16] = {0};
    int keys[16] = {0};
    int ok = 1;

    for (int i = 0; i < NF; i++) {
        if (db_conn_open(a->eng, w, &conns[i]) != DB_OK) {
            fail_record(a->fs, "s2 fiber conn %d failed", i);
            ok = 0;
            break;
        }
        if (db_prepare(conns[i], "SELECT k, tag, blob_val FROM kv_churn WHERE k = ?1", -1, &stmts[i], NULL) != DB_OK) {
            fail_record(a->fs, "s2 fiber prep %d failed: %s", i, db_errmsg(conns[i]));
            ok = 0;
            break;
        }
    }

    Rng r;
    rng_init(&r, g_base_seed ^ 0xF1BE2ULL);

    while (ok && !atomic_load_explicit(a->stop, memory_order_relaxed) &&
           !atomic_load_explicit(&a->fs->failed, memory_order_relaxed)) {
        /* Evict RAM cache occasionally so fibers MUST hit S3 and park in DB_WAIT_IO! */
        (void)db_engine_evict_cache(a->eng);
        int finished[16] = {0};
        int done = 0;

        for (int i = 0; i < NF; i++) {
            keys[i] = (int)(i * 3 + 1);
            db_reset(stmts[i]);
            db_bind_int64(stmts[i], 1, keys[i]);
            int rc = db_step(stmts[i]);
            if (rc == DB_WAIT_IO || rc == DB_YIELD) {
                continue;
            } else if (rc == DB_ROW) {
                uint64_t tag = (uint64_t)db_column_int64(stmts[i], 1);
                const uint8_t *bv = (const uint8_t *)db_column_blob(stmts[i], 2);
                int blen = db_column_bytes(stmts[i], 2);
                if (!verify_blob_pattern(bv, (size_t)blen, tag)) {
                    fail_record(a->fs, "s2 fiber kickoff corrupt blob k=%d", keys[i]);
                    ok = 0;
                    break;
                }
                int rc2 = db_step(stmts[i]);
                if (rc2 == DB_DONE) {
                    finished[i] = 1;
                    done++;
                    atomic_fetch_add(a->fiber_queries, 1);
                } else if (rc2 != DB_WAIT_IO && rc2 != DB_YIELD) {
                    fail_record(a->fs, "s2 fiber kickoff step2 rc=%d (%s)", rc2, db_errmsg(conns[i]));
                    ok = 0;
                    break;
                }
            } else if (rc == DB_DONE) {
                finished[i] = 1;
                done++;
                atomic_fetch_add(a->fiber_queries, 1);
            } else {
                fail_record(a->fs, "s2 fiber kickoff rc=%d (%s)", rc, db_errmsg(conns[i]));
                ok = 0;
                break;
            }
        }

        double deadline = now_ms() + 10000.0;
        while (ok && done < NF && !atomic_load_explicit(&a->fs->failed, memory_order_relaxed)) {
            if (now_ms() > deadline) {
                fail_record(a->fs, "s2 fiber loop timed out done=%d/%d", done, NF);
                ok = 0;
                break;
            }
            (void)db_worker_poll(w, 20);
            db_stmt *ready = NULL;
            while ((ready = db_worker_next_ready(w)) != NULL) {
                int idx = -1;
                for (int i = 0; i < NF; i++) {
                    if (stmts[i] == ready) { idx = i; break; }
                }
                if (idx < 0) {
                    fail_record(a->fs, "s2 unknown ready stmt");
                    ok = 0;
                    break;
                }
                for (;;) {
                    int rc = db_step(ready);
                    if (rc == DB_WAIT_IO || rc == DB_YIELD) break;
                    if (rc == DB_ROW) {
                        uint64_t tag = (uint64_t)db_column_int64(ready, 1);
                        const uint8_t *bv = (const uint8_t *)db_column_blob(ready, 2);
                        int blen = db_column_bytes(ready, 2);
                        if (!verify_blob_pattern(bv, (size_t)blen, tag)) {
                            fail_record(a->fs, "s2 fiber corrupt blob k=%d", keys[idx]);
                            ok = 0;
                            break;
                        }
                    } else if (rc == DB_DONE) {
                        if (!finished[idx]) {
                            finished[idx] = 1;
                            done++;
                            atomic_fetch_add(a->fiber_queries, 1);
                        }
                        break;
                    } else {
                        fail_record(a->fs, "s2 fiber resume rc=%d (%s)", rc, db_errmsg(conns[idx]));
                        ok = 0;
                        break;
                    }
                }
                if (!ok) break;
            }
        }
    }

    atomic_store(a->io_waits, db_worker_io_wait_count(w));
    for (int i = 0; i < NF; i++) {
        if (stmts[i]) db_finalize(stmts[i]);
        if (conns[i]) db_conn_close(conns[i]);
    }
    db_worker_destroy(w);
    db_engine_reclaim_epoch();
    return NULL;
}

static int run_scenario_2(uint64_t seed) {
    printf("[Scenario 2] Snapshot-Safe Segment Pinning (BEGIN, Streaming Cursor, 16-Fiber DB_WAIT_IO, VACUUM)...\n");
    OracleObjectStore *o = oracle_create(0, seed);
    db_engine *eng = NULL;
    db_conn *c_snap = NULL, *c_cur = NULL, *c_wr = NULL;
    db_stmt *st_cur = NULL;
    FailState fs;
    fail_init(&fs);
    char err[512] = {0};
    int ok = 1;

    if (!o || db_engine_open_object("s2", &o->vtable, o, 0, NULL, 0, 1, 0, &eng) != DB_OK) {
        fprintf(stderr, "  FAIL: open s2 engine\n");
        oracle_destroy(o);
        fail_destroy(&fs);
        return 0;
    }
    if (!init_full_schema(eng, err, sizeof(err))) {
        fprintf(stderr, "  FAIL: init_full_schema: %s\n", err);
        ok = 0;
        goto cleanup;
    }

    /* Close & reopen COLD so all B+Tree leaves start as on-disk stubs (forcing real DB_WAIT_IO!). */
    db_engine_close(eng);
    eng = NULL;
    if (db_engine_open_object("s2", &o->vtable, o, 0, NULL, 0, 1, 0, &eng) != DB_OK) {
        fprintf(stderr, "  FAIL: cold reopen s2 engine\n");
        ok = 0;
        goto cleanup;
    }

    /* Pin Reader A: explicit DB_READ_ONLY snapshot */
    if (db_conn_open(eng, NULL, &c_snap) != DB_OK || db_begin(c_snap, DB_READ_ONLY) != DB_OK) {
        fprintf(stderr, "  FAIL: open Reader A\n");
        ok = 0;
        goto cleanup;
    }
    int64_t snap_a_bal1 = 0;
    if (query_i64(c_snap, "SELECT bal FROM accounts WHERE id = 1", &snap_a_bal1, err, sizeof(err)) != DB_OK ||
        snap_a_bal1 != INIT_BAL) {
        fprintf(stderr, "  FAIL: Reader A initial read failed: %s\n", err);
        ok = 0;
        goto cleanup;
    }

    /* Pin Reader B: streaming cursor paused after reading 3 rows */
    if (db_conn_open(eng, NULL, &c_cur) != DB_OK ||
        db_prepare(c_cur, "SELECT k, tag, blob_val FROM kv_churn ORDER BY k", -1, &st_cur, NULL) != DB_OK) {
        fprintf(stderr, "  FAIL: open Reader B cursor\n");
        ok = 0;
        goto cleanup;
    }
    int cur_rows_seen = 0;
    for (int i = 0; i < 3; i++) {
        int rc = db_step_blocking(st_cur);
        if (rc != DB_ROW) {
            fprintf(stderr, "  FAIL: Reader B initial step %d rc=%d\n", i, rc);
            ok = 0;
            goto cleanup;
        }
        cur_rows_seen++;
    }

    /* Enable 1500 us simulated S3 latency so Reader C's 16 fibers park in DB_WAIT_IO! */
    oracle_set_latency(o, 1500);

    atomic_int stop_fibers = 0;
    atomic_uint_fast64_t fiber_queries = 0, io_waits = 0;
    pthread_t ft;
    S2FiberArg farg = {eng, &stop_fibers, &fs, &fiber_queries, &io_waits};
    pthread_create(&ft, NULL, s2_fiber_thread, &farg);

    /* Writer + GC + VACUUM storm while A, B, and 16 async fibers are active! */
    if (db_conn_open(eng, NULL, &c_wr) != DB_OK) {
        fprintf(stderr, "  FAIL: open writer conn\n");
        atomic_store(&stop_fibers, 1);
        pthread_join(ft, NULL);
        ok = 0;
        goto cleanup;
    }

    Rng r;
    rng_init(&r, seed ^ 0x2222ULL);
    int n_churn = g_quick ? 35 : 70;
    int64_t tx_done = 0;
    for (int i = 0; i < n_churn && !atomic_load(&fs.failed); i++) {
        int is_tx = 0;
        int rc = s1_run_one_write(c_wr, &r, 0, (uint64_t)(i + 1), &is_tx, 0, &fs);
        if (rc == DB_OK && is_tx) tx_done++;
        if (i == 10 || i == 25 || i == 45) {
            /* Hammer GC compact=1, compact=0, AND SQL VACUUM while snapshots are pinned! */
            int64_t d1 = db_engine_gc_objects(eng, 1, 0);
            int64_t d2 = db_engine_gc_objects(eng, 0, 0);
            if (d1 < 0 || d2 < 0) {
                fail_record(&fs, "s2 storm GC failed d1=%" PRId64 " d2=%" PRId64, d1, d2);
                break;
            }
            char *verr = NULL;
            int vrc = db_exec(c_wr, "VACUUM", &verr);
            if (verr) sqlite3_free(verr);
            /* VACUUM may either succeed while safely keeping pinned segments, or return SQLITE_BUSY */
            if (vrc != DB_OK && vrc != SQLITE_BUSY && vrc != DB_CONFLICT) {
                fail_record(&fs, "s2 storm VACUUM unexpected rc=%d (%s)", vrc, db_errmsg(c_wr));
                break;
            }
            (void)db_engine_evict_cache(eng);
        }
    }

    /* Evict ALL RAM cache and verify pinned Reader A & Reader B STILL read their exact original snapshots! */
    (void)db_engine_evict_cache(eng);

    if (!atomic_load(&fs.failed)) {
        int64_t snap_a_cnt = 0;
        if (query_i64(c_snap, "SELECT COUNT(*) FROM tx_log", &snap_a_cnt, err, sizeof(err)) != DB_OK) {
            fail_record(&fs, "Reader A post-GC cold read failed: %s", err);
        } else if (snap_a_cnt != 0) {
            fail_record(&fs, "Reader A snapshot mutated: tx_log=%" PRId64 " want 0", snap_a_cnt);
        } else if (!verify_full_invariants(c_snap, 1, err, sizeof(err))) {
            fail_record(&fs, "Reader A post-GC full blob verify failed: %s", err);
        }
    }

    /* Drain remaining rows of streaming cursor Reader B AFTER cache eviction + GC + VACUUM! */
    if (!atomic_load(&fs.failed)) {
        int rc;
        while ((rc = db_step_blocking(st_cur)) == DB_ROW) {
            uint64_t tag = (uint64_t)db_column_int64(st_cur, 1);
            const uint8_t *bv = (const uint8_t *)db_column_blob(st_cur, 2);
            int blen = db_column_bytes(st_cur, 2);
            if (!verify_blob_pattern(bv, (size_t)blen, tag)) {
                fail_record(&fs, "Reader B cursor corrupt blob at row %d", cur_rows_seen);
                break;
            }
            cur_rows_seen++;
        }
        if (rc != DB_DONE && !atomic_load(&fs.failed)) {
            fail_record(&fs, "Reader B cursor post-GC step rc=%d (%s)", rc, db_errmsg(c_cur));
        } else if (cur_rows_seen != 60 && !atomic_load(&fs.failed)) {
            fail_record(&fs, "Reader B cursor saw %d rows, want 60", cur_rows_seen);
        }
    }

    /* Stop fibers, release Reader A & B */
    atomic_store(&stop_fibers, 1);
    pthread_join(ft, NULL);

    db_finalize(st_cur); st_cur = NULL;
    db_conn_close(c_cur); c_cur = NULL;
    db_rollback(c_snap);
    db_conn_close(c_snap); c_snap = NULL;
    db_conn_close(c_wr); c_wr = NULL;

    if (atomic_load(&fs.failed)) {
        fprintf(stderr, "  FAIL: %s\n", fs.msg);
        ok = 0;
        goto cleanup;
    }

    OracleSnapshot before_gc, after_gc;
    oracle_snapshot(o, &before_gc);
    if (before_gc.total_seg_404 > 0) {
        fprintf(stderr, "  FAIL: %" PRIu64 " segment 404 errors while readers pinned! first=%s\n",
                before_gc.total_seg_404, before_gc.first_404_key);
        ok = 0;
        goto cleanup;
    }
    if (atomic_load(&io_waits) == 0) {
        fprintf(stderr, "  FAIL: expected real DB_WAIT_IO async fiber parks, got io_waits=0\n");
        ok = 0;
        goto cleanup;
    }

    /* Drop latency back to 0 and run final GC now that ZERO snapshots are active! */
    oracle_set_latency(o, 0);
    int64_t del1 = db_engine_gc_objects(eng, 1, 0);
    int64_t del2 = db_engine_gc_objects(eng, 0, 0);
    oracle_snapshot(o, &after_gc);

    if (del1 < 0 || del2 < 0) {
        fprintf(stderr, "  FAIL: post-release GC failed (d1=%" PRId64 " d2=%" PRId64 ")\n", del1, del2);
        ok = 0;
    } else if (after_gc.live_seg_count > 2) {
        fprintf(stderr, "  FAIL: segments not reclaimed after reader release: live_segs=%" PRIu64 " (before=%" PRIu64 ")\n",
                after_gc.live_seg_count, before_gc.live_seg_count);
        oracle_dump_live_segs(o, "s2");
        ok = 0;
    } else if (before_gc.live_seg_count <= after_gc.live_seg_count + 5) {
        fprintf(stderr, "  FAIL: expected significant GC shrinkage: before=%" PRIu64 " after=%" PRIu64 "\n",
                before_gc.live_seg_count, after_gc.live_seg_count);
        ok = 0;
    }

    db_engine_close(eng); eng = NULL;
    if (ok && !verify_cold_reopen(o, "s2", tx_done, err, sizeof(err))) {
        fprintf(stderr, "  FAIL: s2 cold reopen failed: %s\n", err);
        ok = 0;
    }

    if (ok) {
        printf("  PASS: pinned_segs=%" PRIu64 " -> post_gc_segs=%" PRIu64 " (%" PRIu64 " KiB -> %" PRIu64 " KiB)"
               " fiber_q=%" PRIu64 " io_waits=%" PRIu64 " 404s=0\n",
               before_gc.live_seg_count, after_gc.live_seg_count,
               before_gc.live_seg_bytes / 1024, after_gc.live_seg_bytes / 1024,
               (uint64_t)atomic_load(&fiber_queries), (uint64_t)atomic_load(&io_waits));
    }

cleanup:
    if (st_cur) db_finalize(st_cur);
    if (c_cur) db_conn_close(c_cur);
    if (c_snap) db_conn_close(c_snap);
    if (c_wr) db_conn_close(c_wr);
    if (eng) db_engine_close(eng);
    oracle_destroy(o);
    fail_destroy(&fs);
    return ok;
}

/* =========================================================================
 * Scenario 3: 4-Node Multi-Engine Concurrent Fuzz + 412 CAS + Explicit min_keep_txid
 *             Safe GC + Push Fan-Out + notify_etag + sync_ms/max_stale_ms +
 *             Tier-2 Local Disk Cache
 * ========================================================================= */

typedef struct {
    db_engine *push_target;
    db_engine *etag_target;
    atomic_uint_fast64_t *push_applied;
    atomic_uint_fast64_t *etag_notified;
    atomic_int *active;
} S3FanoutCtx;

static void s3_on_commit_fanout(void *user_data, uint64_t txid,
                                const char *etag, size_t etag_len,
                                const uint8_t *head_bytes, size_t head_len) {
    (void)txid;
    S3FanoutCtx *fc = (S3FanoutCtx *)user_data;
    if (!fc || !atomic_load_explicit(fc->active, memory_order_acquire)) return;
    if (fc->push_target && head_bytes && head_len > 0) {
        int upd = 0;
        if (db_engine_apply_remote_head(fc->push_target, head_bytes, head_len, etag, etag_len, &upd) == DB_OK && upd) {
            atomic_fetch_add(fc->push_applied, 1);
        }
    }
    if (fc->etag_target && etag && etag_len > 0) {
        int upd = 0;
        if (db_engine_notify_etag(fc->etag_target, etag, etag_len, &upd) == DB_OK && upd) {
            atomic_fetch_add(fc->etag_notified, 1);
        }
    }
}

typedef struct {
    db_engine *nodes[4];
    int n_nodes;
    atomic_uint_fast64_t *pins[4];
    int n_pins;
    int allow_fault_io;
    atomic_int *stop;
    FailState *fs;
    atomic_uint_fast64_t *gc_calls;
    atomic_uint_fast64_t *gc_deleted;
} S3SafeGcArg;

static void *s3_safe_gc_thread(void *arg) {
    S3SafeGcArg *a = (S3SafeGcArg *)arg;
    while (!atomic_load_explicit(a->stop, memory_order_relaxed) &&
           !atomic_load_explicit(&a->fs->failed, memory_order_relaxed)) {
        sleep_us(25000);
        /* Compute safe cross-node min_keep_txid strictly below ALL nodes & active reader pins! */
        uint64_t min_seq = UINT64_MAX;
        for (int i = 0; i < a->n_nodes; i++) {
            db_stats st;
            if (db_engine_stats(a->nodes[i], &st) == DB_OK) {
                if (st.commit_seq < min_seq) min_seq = st.commit_seq;
            }
        }
        for (int i = 0; i < a->n_pins; i++) {
            uint64_t p = atomic_load_explicit(a->pins[i], memory_order_seq_cst);
            if (p < min_seq) min_seq = p;
        }
        uint64_t safe_keep = (min_seq > 2) ? (min_seq - 2) : 1;
        int64_t d = db_engine_gc_objects(a->nodes[0], 1, safe_keep);
        if (d < 0) {
            if (!a->allow_fault_io) {
                fail_record(a->fs, "multi-node GC(keep=%" PRIu64 ") failed", safe_keep);
                break;
            }
            continue;
        }
        atomic_fetch_add(a->gc_calls, 1);
        atomic_fetch_add(a->gc_deleted, (uint64_t)d);
    }
    db_engine_reclaim_epoch();
    return NULL;
}

static int run_scenario_3(uint64_t seed) {
    printf("[Scenario 3] 4-Node Multi-Engine + 412 CAS + Safe Multi-Node GC + Push/ETag + Tier-2 Disk Cache...\n");
    int dur = g_quick ? 2 : g_duration_sec;
    OracleObjectStore *o = oracle_create(200, seed);
    char cache_dir[256];
    make_temp_dir(cache_dir, sizeof(cache_dir), "s3cache");

    db_engine *nodes[4] = {0};
    FailState fs;
    fail_init(&fs);
    char err[512] = {0};
    int ok = 1;

    if (!o) {
        fprintf(stderr, "  FAIL: oracle_create\n");
        rm_rf(cache_dir);
        fail_destroy(&fs);
        return 0;
    }

    /* Node 0: Writer A + Tier-2 disk cache; Node 1: Writer B (forces 412 CAS!);
     * Node 2: Reader with sync_ms=8, max_stale_ms=5 + Tier-2 disk cache;
     * Node 3: Push-fanout + notify_etag reader */
    for (int i = 0; i < 4; i++) {
        const char *cdir = (i == 0 || i == 2) ? cache_dir : NULL;
        uint64_t cmb = cdir ? 32 : 0;
        if (db_engine_open_object("s3", &o->vtable, o, 0, cdir, cmb, 16, 0, &nodes[i]) != DB_OK) {
            fprintf(stderr, "  FAIL: open node %d\n", i);
            ok = 0;
            goto cleanup;
        }
    }

    if (!init_full_schema(nodes[0], err, sizeof(err))) {
        fprintf(stderr, "  FAIL: init_full_schema: %s\n", err);
        ok = 0;
        goto cleanup;
    }
    for (int i = 1; i < 4; i++) {
        if (db_engine_sync_remote(nodes[i], NULL) != DB_OK) {
            fprintf(stderr, "  FAIL: initial sync node %d\n", i);
            ok = 0;
            goto cleanup;
        }
    }

    /* Configure policies: Node 0/1 group commit linger_ms=2; Node 2 sync_ms=8, max_stale_ms=5 */
    db_engine_set_commit_policy(nodes[0], 2, 0, 0);
    db_engine_set_commit_policy(nodes[1], 2, 0, 0);
    db_engine_set_sync_policy(nodes[2], 8, 5);

    atomic_int fanout_active = 1;
    atomic_uint_fast64_t push_applied = 0, etag_notified = 0;
    S3FanoutCtx fc0 = {nodes[3], nodes[2], &push_applied, &etag_notified, &fanout_active};
    S3FanoutCtx fc1 = {nodes[3], nodes[2], &push_applied, &etag_notified, &fanout_active};
    db_engine_set_commit_notify(nodes[0], s3_on_commit_fanout, &fc0);
    db_engine_set_commit_notify(nodes[1], s3_on_commit_fanout, &fc1);

    atomic_int stop = 0;
    atomic_uint_fast64_t commits = 0, conflicts = 0, transfers = 0, reads = 0;
    atomic_uint_fast64_t gc_calls = 0, gc_deleted = 0;

    pthread_t wt[4], rt[2], gct;
    S1WriterArg wa[4] = {
        {nodes[0], 0, seed + 301, &stop, &fs, &commits, &conflicts, &transfers, 0},
        {nodes[0], 1, seed + 302, &stop, &fs, &commits, &conflicts, &transfers, 0},
        {nodes[1], 2, seed + 303, &stop, &fs, &commits, &conflicts, &transfers, 0},
        {nodes[1], 3, seed + 304, &stop, &fs, &commits, &conflicts, &transfers, 0},
    };
    atomic_uint_fast64_t rpin0 = UINT64_MAX, rpin1 = UINT64_MAX;
    S1ReaderArg ra[2] = {
        {nodes[2], 0, seed + 401, &stop, &fs, &reads, 1, 0, &rpin0},
        {nodes[3], 1, seed + 402, &stop, &fs, &reads, 1, 0, &rpin1},
    };
    S3SafeGcArg ga = {
        {nodes[0], nodes[1], nodes[2], nodes[3]}, 4,
        {&rpin0, &rpin1, NULL, NULL}, 2, 0,
        &stop, &fs, &gc_calls, &gc_deleted
    };

    for (int i = 0; i < 4; i++) pthread_create(&wt[i], NULL, s1_writer_thread, &wa[i]);
    for (int i = 0; i < 2; i++) pthread_create(&rt[i], NULL, s1_reader_thread, &ra[i]);
    pthread_create(&gct, NULL, s3_safe_gc_thread, &ga);

    double end_t = now_ms() + (double)dur * 1000.0;
    while (now_ms() < end_t && !atomic_load(&fs.failed)) {
        sleep_us(20000);
    }
    atomic_store(&stop, 1);

    for (int i = 0; i < 4; i++) pthread_join(wt[i], NULL);
    for (int i = 0; i < 2; i++) pthread_join(rt[i], NULL);
    pthread_join(gct, NULL);

    /* Unregister callbacks before closing engines */
    atomic_store(&fanout_active, 0);
    db_engine_set_commit_notify(nodes[0], NULL, NULL);
    db_engine_set_commit_notify(nodes[1], NULL, NULL);
    db_engine_set_sync_policy(nodes[2], 0, DB_SYNC_STALE_DISABLED);

    if (atomic_load(&fs.failed)) {
        fprintf(stderr, "  FAIL: %s\n", fs.msg);
        ok = 0;
        goto cleanup;
    }

    /* Sync all nodes to latest, verify identical state across all 4 nodes */
    int64_t expected_tx = -1;
    for (int i = 0; i < 4; i++) {
        if (db_engine_sync_remote(nodes[i], NULL) != DB_OK) {
            fprintf(stderr, "  FAIL: final sync node %d\n", i);
            ok = 0;
            break;
        }
        db_conn *c = NULL;
        db_conn_open(nodes[i], NULL, &c);
        int64_t tx_cnt = 0;
        if (!verify_full_invariants(c, 1, err, sizeof(err)) ||
            query_i64(c, "SELECT COUNT(*) FROM tx_log", &tx_cnt, err, sizeof(err)) != DB_OK) {
            fprintf(stderr, "  FAIL: node %d final check: %s\n", i, err);
            ok = 0;
        } else if (expected_tx < 0) {
            expected_tx = tx_cnt;
        } else if (tx_cnt != expected_tx) {
            fprintf(stderr, "  FAIL: node %d diverged tx_log=%" PRId64 " vs node0=%" PRId64 "\n",
                    i, tx_cnt, expected_tx);
            ok = 0;
        }
        db_conn_close(c);
    }

    /* Check Tier-2 disk cache hits on node 2 */
    db_obj_stats ostats2;
    memset(&ostats2, 0, sizeof(ostats2));
    (void)db_engine_obj_stats(nodes[2], &ostats2);

    /* Quiesced final full GC on node 0 (all remote readers synced & idle) */
    int64_t fdel1 = db_engine_gc_objects(nodes[0], 1, 0);
    int64_t fdel2 = db_engine_gc_objects(nodes[0], 0, 0);
    if (fdel1 < 0 || fdel2 < 0) {
        fprintf(stderr, "  FAIL: s3 final GC failed\n");
        ok = 0;
    }

    OracleSnapshot os;
    oracle_snapshot(o, &os);
    if (os.total_seg_404 > 0) {
        fprintf(stderr, "  FAIL: s3 hit %" PRIu64 " segment 404s! first=%s\n",
                os.total_seg_404, os.first_404_key);
        ok = 0;
    }
    if (os.live_seg_count > 2) {
        fprintf(stderr, "  FAIL: s3 orphan segments leaked after 412 CAS + GC: live_segs=%" PRIu64 " (want <= 2)\n",
                os.live_seg_count);
        oracle_dump_live_segs(o, "s3");
        ok = 0;
    }

    for (int i = 0; i < 4; i++) {
        db_engine_close(nodes[i]);
        nodes[i] = NULL;
    }
    if (ok && !verify_cold_reopen(o, "s3", (int64_t)atomic_load(&transfers), err, sizeof(err))) {
        fprintf(stderr, "  FAIL: s3 cold reopen failed: %s\n", err);
        ok = 0;
    }

    if (ok) {
        printf("  PASS: commits=%" PRIu64 " cas_412=%" PRIu64 " push=%" PRIu64 " etag=%" PRIu64
               " 304s=%" PRIu64 " disk_hits=%" PRIu64 " live_segs=%" PRIu64 " (peak=%" PRIu64 ") 404s=0\n",
               (uint64_t)atomic_load(&commits), os.total_cas_412,
               (uint64_t)atomic_load(&push_applied), (uint64_t)atomic_load(&etag_notified),
               os.total_304, ostats2.disk_cache_hits, os.live_seg_count, os.peak_seg_count);
    }

cleanup:
    for (int i = 0; i < 4; i++) {
        if (nodes[i]) db_engine_close(nodes[i]);
    }
    oracle_destroy(o);
    rm_rf(cache_dir);
    fail_destroy(&fs);
    return ok;
}

/* =========================================================================
 * Scenario 4: Commit Tier Transitions (Tier-1 Inline Delta <-> Tier-2 linger_ms
 *             <-> Tier-3 Deferred flush_ms/flush_max_commits) + Live Switching
 *             + Flush + Sweep/Compact GC
 * ========================================================================= */

typedef struct {
    db_engine *eng;
    atomic_int *stop;
    FailState *fs;
    atomic_uint_fast64_t *switches;
    atomic_uint_fast64_t *flushes;
    atomic_uint_fast64_t *gc_calls;
} S4PolicyArg;

static void *s4_policy_thread(void *arg) {
    S4PolicyArg *a = (S4PolicyArg *)arg;
    const uint32_t modes[5][3] = {
        {0,  0,  0},   /* Tier-1 durable inline delta */
        {3,  0,  0},   /* Tier-2 group commit linger_ms=3 */
        {0, 25, 16},   /* Tier-3 deferred flush_ms=25, max=16 */
        {0, 50, 32},   /* Tier-3 deferred flush_ms=50, max=32 */
        {0,  0,  0},   /* Back to durable (must synchronously flush!) */
    };
    uint64_t step = 0;
    while (!atomic_load_explicit(a->stop, memory_order_relaxed) &&
           !atomic_load_explicit(&a->fs->failed, memory_order_relaxed)) {
        sleep_us(40000);
        const uint32_t *m = modes[step % 5];
        int rc = db_engine_set_commit_policy(a->eng, m[0], m[1], m[2]);
        if (rc != DB_OK) {
            fail_record(a->fs, "s4 set_commit_policy(%u,%u,%u) rc=%d", m[0], m[1], m[2], rc);
            break;
        }
        atomic_fetch_add(a->switches, 1);
        if ((step % 2) == 1) {
            rc = db_engine_flush(a->eng);
            if (rc != DB_OK) {
                fail_record(a->fs, "s4 db_engine_flush rc=%d", rc);
                break;
            }
            atomic_fetch_add(a->flushes, 1);
        }
        if ((step % 3) == 2) {
            /* Exercise BOTH sweep-only (compact=0) folding pending Tier-1/Tier-3 commits AND compact=1 */
            int compact = ((step % 6) == 5) ? 1 : 0;
            if (db_engine_gc_objects(a->eng, compact, 0) < 0) {
                fail_record(a->fs, "s4 gc_objects(%d) failed", compact);
                break;
            }
            atomic_fetch_add(a->gc_calls, 1);
        }
        step++;
    }
    db_engine_reclaim_epoch();
    return NULL;
}

static int run_scenario_4(uint64_t seed) {
    printf("[Scenario 4] Commit Tier Transitions (Tier-1 <-> Tier-2 linger_ms <-> Tier-3 flush_ms) + GC...\n");
    int dur = g_quick ? 2 : g_duration_sec;
    OracleObjectStore *o = oracle_create(150, seed);
    db_engine *eng = NULL;
    FailState fs;
    fail_init(&fs);
    char err[512] = {0};
    int ok = 1;

    if (!o || db_engine_open_object("s4", &o->vtable, o, 0, NULL, 0, 16, 0, &eng) != DB_OK) {
        fprintf(stderr, "  FAIL: open s4 engine\n");
        oracle_destroy(o);
        fail_destroy(&fs);
        return 0;
    }
    if (!init_full_schema(eng, err, sizeof(err))) {
        fprintf(stderr, "  FAIL: init_full_schema: %s\n", err);
        ok = 0;
        goto cleanup;
    }

    atomic_int stop = 0;
    atomic_uint_fast64_t commits = 0, conflicts = 0, transfers = 0, reads = 0;
    atomic_uint_fast64_t switches = 0, flushes = 0, gc_calls = 0;

    pthread_t wt[4], rt[2], pt;
    S1WriterArg wa[4];
    S1ReaderArg ra[2];
    for (int i = 0; i < 4; i++) {
        wa[i] = (S1WriterArg){eng, i, seed + 500 + (uint64_t)i, &stop, &fs, &commits, &conflicts, &transfers, 0};
        pthread_create(&wt[i], NULL, s1_writer_thread, &wa[i]);
    }
    for (int i = 0; i < 2; i++) {
        ra[i] = (S1ReaderArg){eng, i, seed + 600 + (uint64_t)i, &stop, &fs, &reads, 0, 0, NULL};
        pthread_create(&rt[i], NULL, s1_reader_thread, &ra[i]);
    }
    S4PolicyArg pa = {eng, &stop, &fs, &switches, &flushes, &gc_calls};
    pthread_create(&pt, NULL, s4_policy_thread, &pa);

    double end_t = now_ms() + (double)dur * 1000.0;
    while (now_ms() < end_t && !atomic_load(&fs.failed)) {
        sleep_us(20000);
    }
    atomic_store(&stop, 1);

    for (int i = 0; i < 4; i++) pthread_join(wt[i], NULL);
    for (int i = 0; i < 2; i++) pthread_join(rt[i], NULL);
    pthread_join(pt, NULL);

    if (atomic_load(&fs.failed)) {
        fprintf(stderr, "  FAIL: %s\n", fs.msg);
        ok = 0;
        goto cleanup;
    }

    /* Switch back to durable (flushes all deferred commits) + compact/GC */
    if (db_engine_set_commit_policy(eng, 0, 0, 0) != DB_OK || db_engine_flush(eng) != DB_OK) {
        fprintf(stderr, "  FAIL: final flush failed\n");
        ok = 0;
        goto cleanup;
    }
    if (db_engine_gc_objects(eng, 1, 0) < 0 || db_engine_gc_objects(eng, 0, 0) < 0) {
        fprintf(stderr, "  FAIL: final GC failed\n");
        ok = 0;
        goto cleanup;
    }

    OracleSnapshot os;
    oracle_snapshot(o, &os);
    if (os.total_seg_404 > 0) {
        fprintf(stderr, "  FAIL: s4 hit %" PRIu64 " seg 404s (%s)\n", os.total_seg_404, os.first_404_key);
        ok = 0;
    }
    if (os.live_seg_count > 2) {
        fprintf(stderr, "  FAIL: s4 orphan segments: live_segs=%" PRIu64 "\n", os.live_seg_count);
        oracle_dump_live_segs(o, "s4");
        ok = 0;
    }

    db_engine_close(eng); eng = NULL;
    if (ok && !verify_cold_reopen(o, "s4", (int64_t)atomic_load(&transfers), err, sizeof(err))) {
        fprintf(stderr, "  FAIL: s4 cold reopen lost deferred commits or corrupted: %s\n", err);
        ok = 0;
    }

    if (ok) {
        printf("  PASS: commits=%" PRIu64 " transfers=%" PRIu64 " switches=%" PRIu64 " flushes=%" PRIu64
               " gc=%" PRIu64 " live_segs=%" PRIu64 " (peak=%" PRIu64 ") 404s=0\n",
               (uint64_t)atomic_load(&commits), (uint64_t)atomic_load(&transfers),
               (uint64_t)atomic_load(&switches), (uint64_t)atomic_load(&flushes),
               (uint64_t)atomic_load(&gc_calls), os.live_seg_count, os.peak_seg_count);
    }

cleanup:
    if (eng) db_engine_close(eng);
    oracle_destroy(o);
    fail_destroy(&fs);
    return ok;
}

/* =========================================================================
 * Scenario 5: Concurrent Cross-Node DDL + GC/VACUUM Catalog Sync +
 *             mem:// URI sqlite3_* + Online sqlite3_backup
 * ========================================================================= */

static int run_scenario_5(uint64_t seed) {
    printf("[Scenario 5] Cross-Node DDL + GC/VACUUM Catalog Sync + mem:// URI + Online sqlite3_backup...\n");
    OracleObjectStore *o = oracle_create(100, seed);
    db_engine *engA = NULL, *engB = NULL;
    db_conn *cA = NULL, *cB = NULL;
    sqlite3 *uri_db1 = NULL, *uri_db2 = NULL, *bak_dst = NULL;
    char err[512] = {0};
    int ok = 1;

    if (!o ||
        db_engine_open_object("s5", &o->vtable, o, 0, NULL, 0, 16, 0, &engA) != DB_OK ||
        db_engine_open_object("s5", &o->vtable, o, 0, NULL, 0, 16, 0, &engB) != DB_OK) {
        fprintf(stderr, "  FAIL: open s5 engines\n");
        ok = 0;
        goto cleanup;
    }
    if (!init_full_schema(engA, err, sizeof(err))) {
        fprintf(stderr, "  FAIL: init_full_schema: %s\n", err);
        ok = 0;
        goto cleanup;
    }
    if (db_engine_sync_remote(engB, NULL) != DB_OK) {
        fprintf(stderr, "  FAIL: initial sync engB\n");
        ok = 0;
        goto cleanup;
    }
    db_conn_open(engA, NULL, &cA);
    db_conn_open(engB, NULL, &cB);

    /* 5a. Remote DDL on Node A, then Node B calls db_engine_gc_objects (or VACUUM) directly
     * WITHOUT calling db_engine_sync_remote first! Node B MUST see the new remote table! */
    int rounds = g_quick ? 4 : 8;
    for (int i = 0; i < rounds; i++) {
        char sql[256];
        snprintf(sql, sizeof(sql),
                 "CREATE TABLE dyn_%d(id INTEGER PRIMARY KEY, val TEXT NOT NULL);"
                 "CREATE INDEX idx_dyn_%d ON dyn_%d(val);"
                 "INSERT INTO dyn_%d VALUES(1, 'v_%d'), (2, 'w_%d');",
                 i, i, i, i, i, i);
        if (exec_ok(cA, sql, err, sizeof(err)) != DB_OK) {
            fprintf(stderr, "  FAIL: Node A DDL round %d: %s\n", i, err);
            ok = 0;
            goto cleanup;
        }

        if ((i % 2) == 0) {
            /* Pull remote DDL via db_engine_gc_objects on Node B! */
            int64_t gd = db_engine_gc_objects(engB, 1, 0);
            if (gd < 0) {
                fprintf(stderr, "  FAIL: Node B gc_objects round %d failed\n", i);
                ok = 0;
                goto cleanup;
            }
        } else {
            /* Pull remote DDL via SQL VACUUM on Node B! */
            if (exec_ok(cB, "VACUUM", err, sizeof(err)) != DB_OK) {
                fprintf(stderr, "  FAIL: Node B VACUUM round %d: %s\n", i, err);
                ok = 0;
                goto cleanup;
            }
        }

        int64_t cnt = 0;
        snprintf(sql, sizeof(sql), "SELECT COUNT(*) FROM dyn_%d WHERE val = 'v_%d'", i, i);
        if (query_i64(cB, sql, &cnt, err, sizeof(err)) != DB_OK || cnt != 1) {
            fprintf(stderr, "  FAIL: Node B stale catalog after %s on round %d: cnt=%" PRId64 " err=%s\n",
                    (i % 2 == 0) ? "gc_objects" : "VACUUM", i, cnt, err);
            ok = 0;
            goto cleanup;
        }

        /* Drop table from Node B, verify Node A sees drop after PRAGMA sync_remote */
        snprintf(sql, sizeof(sql), "DROP TABLE dyn_%d", i);
        if (exec_ok(cB, sql, err, sizeof(err)) != DB_OK) {
            fprintf(stderr, "  FAIL: Node B DROP TABLE dyn_%d: %s\n", i, err);
            ok = 0;
            goto cleanup;
        }
        db_stmt *ps = NULL;
        if (db_prepare(cA, "PRAGMA sync_remote", -1, &ps, NULL) != DB_OK ||
            db_step_blocking(ps) != DB_ROW) {
            fprintf(stderr, "  FAIL: Node A PRAGMA sync_remote failed\n");
            if (ps) db_finalize(ps);
            ok = 0;
            goto cleanup;
        }
        db_finalize(ps);

        snprintf(sql, sizeof(sql), "SELECT COUNT(*) FROM dyn_%d", i);
        if (query_i64(cA, sql, &cnt, err, sizeof(err)) == DB_OK) {
            fprintf(stderr, "  FAIL: Node A still saw dropped table dyn_%d\n", i);
            ok = 0;
            goto cleanup;
        }
    }

    /* Final GC & segment check on s5 */
    db_engine_gc_objects(engA, 1, 0);
    db_engine_gc_objects(engA, 0, 0);
    OracleSnapshot os;
    oracle_snapshot(o, &os);
    if (os.total_seg_404 > 0 || os.live_seg_count > 2) {
        fprintf(stderr, "  FAIL: s5 GC check failed: 404s=%" PRIu64 " live_segs=%" PRIu64 "\n",
                os.total_seg_404, os.live_seg_count);
        ok = 0;
        goto cleanup;
    }

    /* 5b. mem:// URI via sqlite3_open_v2 + SQLITE_OPEN_PRIVATECACHE + VACUUM + online sqlite3_backup */
    char uri1[160], uri2[160];
    snprintf(uri1, sizeof(uri1), "mem://fuzz_uri_%ld/db5?latency_us=100", (long)getpid());
    snprintf(uri2, sizeof(uri2), "mem://fuzz_uri_%ld/db5?max_stale_ms=0", (long)getpid());
    int oflags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_URI | SQLITE_OPEN_PRIVATECACHE;
    if (sqlite3_open_v2(uri1, &uri_db1, oflags, NULL) != SQLITE_OK ||
        sqlite3_open_v2(uri2, &uri_db2, oflags, NULL) != SQLITE_OK) {
        fprintf(stderr, "  FAIL: sqlite3_open_v2(mem://) failed\n");
        ok = 0;
        goto cleanup;
    }

    char *serr = NULL;
    if (sqlite3_exec(uri_db1,
            "CREATE TABLE t(id INTEGER PRIMARY KEY, x INTEGER, s TEXT);"
            "CREATE INDEX idx_t_x ON t(x);"
            "INSERT INTO t VALUES(1,10,'a'),(2,20,'b'),(3,30,'c');",
            NULL, NULL, &serr) != SQLITE_OK) {
        fprintf(stderr, "  FAIL: uri_db1 setup: %s\n", serr ? serr : "err");
        sqlite3_free(serr);
        ok = 0;
        goto cleanup;
    }
    for (int k = 4; k <= 40; k++) {
        char q[128];
        snprintf(q, sizeof(q), "INSERT INTO t VALUES(%d, %d, 'row_%d')", k, k * 10, k);
        if (sqlite3_exec(uri_db1, q, NULL, NULL, &serr) != SQLITE_OK) {
            fprintf(stderr, "  FAIL: uri_db1 insert %d: %s\n", k, serr ? serr : "err");
            sqlite3_free(serr);
            ok = 0;
            goto cleanup;
        }
    }
    if (sqlite3_exec(uri_db1, "DELETE FROM t WHERE id % 3 = 0; VACUUM;", NULL, NULL, &serr) != SQLITE_OK) {
        fprintf(stderr, "  FAIL: uri_db1 VACUUM: %s\n", serr ? serr : "err");
        sqlite3_free(serr);
        ok = 0;
        goto cleanup;
    }

    /* Reader on uri_db2 with max_stale_ms=0 must see latest count immediately */
    sqlite3_stmt *sst = NULL;
    if (sqlite3_prepare_v2(uri_db2, "SELECT COUNT(*), SUM(x) FROM t", -1, &sst, NULL) != SQLITE_OK ||
        sqlite3_step(sst) != SQLITE_ROW) {
        fprintf(stderr, "  FAIL: uri_db2 query failed: %s\n", sqlite3_errmsg(uri_db2));
        if (sst) sqlite3_finalize(sst);
        ok = 0;
        goto cleanup;
    }
    int64_t u_cnt = sqlite3_column_int64(sst, 0);
    int64_t u_sum = sqlite3_column_int64(sst, 1);
    sqlite3_finalize(sst);

    /* Online sqlite3_backup from mem:// object DB into :memory: DB */
    if (sqlite3_open(":memory:", &bak_dst) != SQLITE_OK) {
        fprintf(stderr, "  FAIL: open backup dst\n");
        ok = 0;
        goto cleanup;
    }
    sqlite3_backup *bak = sqlite3_backup_init(bak_dst, "main", uri_db2, "main");
    if (!bak) {
        fprintf(stderr, "  FAIL: sqlite3_backup_init failed: %s\n", sqlite3_errmsg(bak_dst));
        ok = 0;
        goto cleanup;
    }
    int brc = sqlite3_backup_step(bak, -1);
    int frc = sqlite3_backup_finish(bak);
    if (brc != SQLITE_DONE || frc != SQLITE_OK) {
        fprintf(stderr, "  FAIL: sqlite3_backup step=%d finish=%d\n", brc, frc);
        ok = 0;
        goto cleanup;
    }
    if (sqlite3_prepare_v2(bak_dst, "SELECT COUNT(*), SUM(x) FROM t", -1, &sst, NULL) != SQLITE_OK ||
        sqlite3_step(sst) != SQLITE_ROW) {
        fprintf(stderr, "  FAIL: backup verify query failed\n");
        if (sst) sqlite3_finalize(sst);
        ok = 0;
        goto cleanup;
    }
    int64_t b_cnt = sqlite3_column_int64(sst, 0);
    int64_t b_sum = sqlite3_column_int64(sst, 1);
    sqlite3_finalize(sst);

    if (b_cnt != u_cnt || b_sum != u_sum || u_cnt != 27) {
        fprintf(stderr, "  FAIL: backup/uri mismatch: u=(%" PRId64 ",%" PRId64 ") b=(%" PRId64 ",%" PRId64 ") want cnt=27\n",
                u_cnt, u_sum, b_cnt, b_sum);
        ok = 0;
        goto cleanup;
    }

    printf("  PASS: cross_node_ddl_rounds=%d live_segs=%" PRIu64 " backup_rows=%" PRId64 " 404s=0\n",
           rounds, os.live_seg_count, b_cnt);

cleanup:
    if (bak_dst) sqlite3_close(bak_dst);
    if (uri_db2) sqlite3_close(uri_db2);
    if (uri_db1) sqlite3_close(uri_db1);
    if (cB) db_conn_close(cB);
    if (cA) db_conn_close(cA);
    if (engB) db_engine_close(engB);
    if (engA) db_engine_close(engA);
    oracle_destroy(o);
    return ok;
}

/* =========================================================================
 * Scenario 6: Transient Object-Store Fault Injection (Random DB_OBJ_ERR on
 *             PUT/CAS/GET/DELETE) + Recovery + Orphan Segment Audit
 * ========================================================================= */

static int run_scenario_6(uint64_t seed) {
    printf("[Scenario 6] Transient Fault Injection (DB_OBJ_ERR on PUT/CAS/GET/DELETE) + Recovery + Orphan Audit...\n");
    int dur = g_quick ? 2 : g_duration_sec;
    OracleObjectStore *o = oracle_create(100, seed);
    db_engine *engA = NULL, *engB = NULL;
    FailState fs;
    fail_init(&fs);
    char err[512] = {0};
    int ok = 1;

    if (!o ||
        db_engine_open_object("s6", &o->vtable, o, 0, NULL, 0, 16, 0, &engA) != DB_OK ||
        db_engine_open_object("s6", &o->vtable, o, 0, NULL, 0, 16, 0, &engB) != DB_OK) {
        fprintf(stderr, "  FAIL: open s6 engines\n");
        ok = 0;
        goto cleanup;
    }
    if (!init_full_schema(engA, err, sizeof(err)) || db_engine_sync_remote(engB, NULL) != DB_OK) {
        fprintf(stderr, "  FAIL: s6 setup: %s\n", err);
        ok = 0;
        goto cleanup;
    }

    /* Inject ~4% transient DB_OBJ_ERR across PUT, CAS, GET, HEAD, DELETE! */
    oracle_set_faults(o, 40000, ORACLE_FAULT_ALL);

    atomic_int stop = 0;
    atomic_uint_fast64_t commits = 0, conflicts = 0, transfers = 0, reads = 0;
    atomic_uint_fast64_t gc_calls = 0, gc_deleted = 0;
    atomic_uint_fast64_t rpin0 = UINT64_MAX, rpin1 = UINT64_MAX;

    pthread_t wt[3], rt[2], gct;
    S1WriterArg wa[3] = {
        {engA, 0, seed + 701, &stop, &fs, &commits, &conflicts, &transfers, 1},
        {engA, 1, seed + 702, &stop, &fs, &commits, &conflicts, &transfers, 1},
        {engB, 2, seed + 703, &stop, &fs, &commits, &conflicts, &transfers, 1},
    };
    S1ReaderArg ra[2] = {
        {engA, 0, seed + 801, &stop, &fs, &reads, 1, 1, &rpin0},
        {engB, 1, seed + 802, &stop, &fs, &reads, 1, 1, &rpin1},
    };
    S3SafeGcArg ga = {
        {engA, engB, NULL, NULL}, 2,
        {&rpin0, &rpin1, NULL, NULL}, 2, 1,
        &stop, &fs, &gc_calls, &gc_deleted
    };

    for (int i = 0; i < 3; i++) pthread_create(&wt[i], NULL, s1_writer_thread, &wa[i]);
    for (int i = 0; i < 2; i++) pthread_create(&rt[i], NULL, s1_reader_thread, &ra[i]);
    pthread_create(&gct, NULL, s3_safe_gc_thread, &ga);

    double end_t = now_ms() + (double)dur * 1000.0;
    while (now_ms() < end_t && !atomic_load(&fs.failed)) {
        sleep_us(20000);
    }
    atomic_store(&stop, 1);

    for (int i = 0; i < 3; i++) pthread_join(wt[i], NULL);
    for (int i = 0; i < 2; i++) pthread_join(rt[i], NULL);
    pthread_join(gct, NULL);

    /* Clear faults and recover both nodes! */
    oracle_set_faults(o, 0, 0);

    if (atomic_load(&fs.failed)) {
        fprintf(stderr, "  FAIL: invariant violated under faults: %s\n", fs.msg);
        ok = 0;
        goto cleanup;
    }

    if (db_engine_sync_remote(engA, NULL) != DB_OK || db_engine_sync_remote(engB, NULL) != DB_OK) {
        fprintf(stderr, "  FAIL: post-fault sync failed\n");
        ok = 0;
        goto cleanup;
    }

    /* Perform a clean post-fault write + final compact/sweep GC */
    {
        db_conn *c = NULL;
        db_conn_open(engA, NULL, &c);
        int is_tx = 0;
        Rng r; rng_init(&r, seed ^ 0x6666ULL);
        if (s1_run_one_write(c, &r, 99, 999, &is_tx, 0, &fs) != DB_OK) {
            fprintf(stderr, "  FAIL: post-fault recovery write failed: %s\n", fs.msg);
            ok = 0;
        } else if (is_tx) {
            atomic_fetch_add(&transfers, 1);
        }
        db_conn_close(c);
    }

    /* Drain any deferred failed-DELETE orphans on BOTH engB and engA, then compact + sweep! */
    int64_t fdel0 = db_engine_gc_objects(engB, 0, 0);
    int64_t fdel1 = db_engine_gc_objects(engA, 1, 0);
    int64_t fdel2 = db_engine_gc_objects(engA, 0, 0);
    if (fdel0 < 0 || fdel1 < 0 || fdel2 < 0) {
        fprintf(stderr, "  FAIL: post-fault GC failed (%" PRId64 ", %" PRId64 ", %" PRId64 ")\n",
                fdel0, fdel1, fdel2);
        ok = 0;
    }

    OracleSnapshot os;
    oracle_snapshot(o, &os);
    if (os.total_seg_404 > 0) {
        fprintf(stderr, "  FAIL: s6 hit %" PRIu64 " seg 404s (%s)\n", os.total_seg_404, os.first_404_key);
        ok = 0;
    }
    if (os.live_seg_count > 2) {
        fprintf(stderr, "  FAIL: s6 orphan segments leaked even after post-fault GC retry: live_segs=%" PRIu64 " (want <= 2)\n",
                os.live_seg_count);
        oracle_dump_live_segs(o, "s6-leaked");
        ok = 0;
    }

    db_engine_close(engB); engB = NULL;
    db_engine_close(engA); engA = NULL;

    /* Note: when DELETE itself is randomly faulted during CAS cleanup or GC, a small bounded
     * number of orphan segments could survive only if a DELETE failed; report exact count! */
    if (ok && !verify_cold_reopen(o, "s6", (int64_t)atomic_load(&transfers), err, sizeof(err))) {
        fprintf(stderr, "  FAIL: s6 cold reopen failed: %s\n", err);
        ok = 0;
    }

    if (ok) {
        printf("  PASS: commits=%" PRIu64 " injected_faults=%" PRIu64 " live_segs=%" PRIu64
               " (peak=%" PRIu64 ") 404s=0\n",
               (uint64_t)atomic_load(&commits), os.injected_faults,
               os.live_seg_count, os.peak_seg_count);
        if (g_verbose && os.live_seg_count > 2) {
            oracle_dump_live_segs(o, "s6-post-fault-del-errs");
        }
    }

cleanup:
    if (engB) db_engine_close(engB);
    if (engA) db_engine_close(engA);
    oracle_destroy(o);
    fail_destroy(&fs);
    return ok;
}

/* =========================================================================
 * Scenario 7: 10-Wave High-Churn GC + Bucket Size Plateau & RSS/EBR Leak Soak
 * ========================================================================= */

static int run_scenario_7(uint64_t seed) {
    printf("[Scenario 7] 10-Wave High-Churn GC + Bucket Size Plateau & RSS/EBR Leak Soak...\n");
    OracleObjectStore *o = oracle_create(0, seed);
    db_engine *eng = NULL;
    db_conn *c = NULL;
    char err[512] = {0};
    int ok = 1;

    if (!o || db_engine_open_object("s7", &o->vtable, o, 0, NULL, 0, 16, 0, &eng) != DB_OK) {
        fprintf(stderr, "  FAIL: open s7 engine\n");
        oracle_destroy(o);
        return 0;
    }
    if (!init_full_schema(eng, err, sizeof(err))) {
        fprintf(stderr, "  FAIL: init_full_schema: %s\n", err);
        ok = 0;
        goto cleanup;
    }
    db_conn_open(eng, NULL, &c);

    const int WAVES = g_quick ? 6 : 10;
    uint64_t wave_bytes[16] = {0};
    uint64_t wave_segs[16] = {0};
    size_t rss_wave2 = 0, rss_end = 0;

    uint8_t blob[16384];
    db_stmt *st_up = NULL, *st_del = NULL;
    db_prepare(c,
        "INSERT INTO kv_churn(k, tag, grp, blob_val) VALUES(?1, ?2, ?3, ?4) "
        "ON CONFLICT(k) DO UPDATE SET tag=excluded.tag, grp=excluded.grp, blob_val=excluded.blob_val",
        -1, &st_up, NULL);
    db_prepare(c, "DELETE FROM kv_churn WHERE k > 60", -1, &st_del, NULL);

    for (int w = 0; w < WAVES; w++) {
        /* Heavy overwrite churn of 40 x 16 KiB BLOBs across 40 separate commits = 640+ KiB/wave */
        for (int k = 1; k <= 40; k++) {
            uint64_t tag = ((uint64_t)(w + 1) << 32) | (uint64_t)k;
            fill_blob_pattern(blob, sizeof(blob), tag);
            char grp[32];
            snprintf(grp, sizeof(grp), "g_%d", (k + w) % 6);
            db_bind_int64(st_up, 1, k);
            db_bind_int64(st_up, 2, (int64_t)tag);
            db_bind_text(st_up, 3, grp, -1);
            db_bind_blob(st_up, 4, blob, (int)sizeof(blob));
            if (db_step_blocking(st_up) != DB_DONE) {
                fprintf(stderr, "  FAIL: wave %d upsert k=%d failed: %s\n", w, k, db_errmsg(c));
                ok = 0;
                break;
            }
            db_reset(st_up);
        }
        if (!ok) break;
        /* Also insert & delete 30 transient rows per wave */
        for (int k = 61; k <= 90; k++) {
            uint64_t tag = ((uint64_t)(w + 1) << 40) | (uint64_t)k;
            fill_blob_pattern(blob, 8192, tag);
            db_bind_int64(st_up, 1, k);
            db_bind_int64(st_up, 2, (int64_t)tag);
            db_bind_text(st_up, 3, "g_tmp", -1);
            db_bind_blob(st_up, 4, blob, 8192);
            db_step_blocking(st_up);
            db_reset(st_up);
        }
        db_step_blocking(st_del);
        db_reset(st_del);

        OracleSnapshot pre, post;
        oracle_snapshot(o, &pre);
        int64_t d1 = db_engine_gc_objects(eng, 1, 0);
        int64_t d2 = db_engine_gc_objects(eng, 0, 0);
        oracle_snapshot(o, &post);
        db_engine_reclaim_epoch();

        if (d1 < 0 || d2 < 0) {
            fprintf(stderr, "  FAIL: wave %d GC failed\n", w);
            ok = 0;
            break;
        }
        wave_segs[w] = post.live_seg_count;
        wave_bytes[w] = post.live_seg_bytes;
        if (g_verbose) {
            printf("    wave %d: pre=(%" PRIu64 " segs, %" PRIu64 " KiB) -> post=(%" PRIu64 " segs, %" PRIu64 " KiB) del=%" PRId64 "\n",
                   w, pre.live_seg_count, pre.live_seg_bytes / 1024,
                   post.live_seg_count, post.live_seg_bytes / 1024, d1 + d2);
        }
        if (post.live_seg_count > 2) {
            fprintf(stderr, "  FAIL: wave %d live_segs=%" PRIu64 " > 2\n", w, post.live_seg_count);
            oracle_dump_live_segs(o, "s7");
            ok = 0;
            break;
        }
        if (w == 2) rss_wave2 = current_rss_kb();
        rss_end = current_rss_kb();
    }

    db_finalize(st_up);
    db_finalize(st_del);
    db_conn_close(c); c = NULL;

    db_stats st;
    db_engine_stats(eng, &st);
    db_engine_reclaim_epoch();
    db_engine_stats(eng, &st);

    if (ok) {
        /* Verify bucket bytes plateaued: last wave <= 1.25x wave 1 + 64 KiB */
        uint64_t base_b = wave_bytes[1];
        uint64_t end_b = wave_bytes[WAVES - 1];
        if (end_b > base_b + base_b / 4 + 65536ULL) {
            fprintf(stderr, "  FAIL: monotonic bucket byte growth: wave1=%" PRIu64 " KiB -> wave%d=%" PRIu64 " KiB\n",
                    base_b / 1024, WAVES - 1, end_b / 1024);
            ok = 0;
        }
        if (st.active_snapshots != 0) {
            fprintf(stderr, "  FAIL: active_snapshots=%" PRIu64 "\n", st.active_snapshots);
            ok = 0;
        }
        uint64_t ebr_pending = (st.epoch_retired >= st.epoch_reclaimed)
                               ? (st.epoch_retired - st.epoch_reclaimed) : 0;
        if (ebr_pending > 32) {
            fprintf(stderr, "  FAIL: EBR leak: retired=%" PRIu64 " reclaimed=%" PRIu64 "\n",
                    st.epoch_retired, st.epoch_reclaimed);
            ok = 0;
        }
#if !FUZZ_UNDER_SANITIZER
        if (rss_wave2 > 0 && rss_end > rss_wave2 + 64 * 1024) {
            fprintf(stderr, "  FAIL: RSS leak: wave2=%zu KiB -> end=%zu KiB\n", rss_wave2, rss_end);
            ok = 0;
        }
#endif
    }

    OracleSnapshot os;
    oracle_snapshot(o, &os);
    db_engine_close(eng); eng = NULL;

    if (ok && !verify_cold_reopen(o, "s7", 0, err, sizeof(err))) {
        fprintf(stderr, "  FAIL: s7 cold reopen failed: %s\n", err);
        ok = 0;
    }

    if (ok) {
        printf("  PASS: waves=%d wave1=%" PRIu64 " KiB -> wave%d=%" PRIu64 " KiB (peak=%" PRIu64 " KiB)"
               " live_segs=%" PRIu64 " seg_dels=%" PRIu64 " rss=%zu->%zu KiB 404s=0\n",
               WAVES, wave_bytes[1] / 1024, WAVES - 1, wave_bytes[WAVES - 1] / 1024,
               os.peak_seg_bytes / 1024, os.live_seg_count, os.total_seg_deletes,
               rss_wave2, rss_end);
    }

cleanup:
    if (c) db_conn_close(c);
    if (eng) db_engine_close(eng);
    oracle_destroy(o);
    return ok;
}

/* =========================================================================
 * Scenario 8: Differential `db_engine_diff` Oracle + Adversarial Registry
 *             & Head Corruption Fail-Closed Audit
 * ========================================================================= */

typedef struct {
    int64_t rowid;
    uint64_t pk_hash;
    uint64_t hash;
    int seen_diff;
} S8RowEntry;

typedef struct {
    char name[64];
    int is_without_rowid;
    S8RowEntry *rows;
    size_t len;
    size_t cap;
} S8TableSnap;

typedef struct {
    S8TableSnap tables[16];
    int n_tables;
    char idxs[16][64];
    int n_idxs;
} S8DbSnap;

static void s8_snap_free(S8DbSnap *s) {
    for (int i = 0; i < s->n_tables; i++) free(s->tables[i].rows);
    memset(s, 0, sizeof(*s));
}

static S8TableSnap *s8_snap_find_table(S8DbSnap *s, const char *name) {
    for (int i = 0; i < s->n_tables; i++) {
        if (strcmp(s->tables[i].name, name) == 0) return &s->tables[i];
    }
    return NULL;
}

static int s8_snap_has_idx(const S8DbSnap *s, const char *name) {
    for (int i = 0; i < s->n_idxs; i++) {
        if (strcmp(s->idxs[i], name) == 0) return 1;
    }
    return 0;
}

static S8RowEntry *s8_table_find_row(S8TableSnap *t, int64_t rowid) {
    size_t lo = 0, hi = t->len;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (t->rows[mid].rowid == rowid) return &t->rows[mid];
        if (t->rows[mid].rowid < rowid) lo = mid + 1;
        else hi = mid;
    }
    return NULL;
}

static S8RowEntry *s8_table_find_pk_hash(S8TableSnap *t, uint64_t pk_hash) {
    for (size_t i = 0; i < t->len; i++) {
        if (t->rows[i].pk_hash == pk_hash) return &t->rows[i];
    }
    return NULL;
}

static uint64_t s8_hash_bytes(uint64_t h, const uint8_t *p, size_t n) {
    for (size_t i = 0; i < n; i++) {
        h ^= (uint64_t)p[i];
        h *= 1099511628211ULL;
    }
    h ^= 0xFFULL;
    h *= 1099511628211ULL;
    return h;
}

static int s8_capture_db_snap(db_engine *eng, S8DbSnap *out, char *errbuf, size_t errcap) {
    memset(out, 0, sizeof(*out));
    db_conn *c = NULL;
    if (db_conn_open(eng, NULL, &c) != DB_OK) {
        snprintf(errbuf, errcap, "s8_capture: conn_open failed");
        return 0;
    }
    /* List user tables and indexes from sqlite_master */
    db_stmt *st = NULL;
    if (db_prepare(c, "SELECT type, name, COALESCE(sql, '') FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY name",
                   -1, &st, NULL) != DB_OK) {
        snprintf(errbuf, errcap, "s8_capture: prep sqlite_master failed: %s", db_errmsg(c));
        db_conn_close(c);
        return 0;
    }
    int rc;
    while ((rc = db_step_blocking(st)) == DB_ROW) {
        const char *tp = db_column_text(st, 0);
        const char *nm = db_column_text(st, 1);
        const char *sq = db_column_text(st, 2);
        if (!tp || !nm) continue;
        if (strcmp(tp, "table") == 0 && out->n_tables < 16) {
            snprintf(out->tables[out->n_tables].name, sizeof(out->tables[0].name), "%s", nm);
            out->tables[out->n_tables].is_without_rowid = (sq && strstr(sq, "WITHOUT ROWID") != NULL) ? 1 : 0;
            out->n_tables++;
        } else if (strcmp(tp, "index") == 0 && out->n_idxs < 16) {
            snprintf(out->idxs[out->n_idxs], sizeof(out->idxs[0]), "%s", nm);
            out->n_idxs++;
        }
    }
    db_finalize(st);
    if (rc != DB_DONE) {
        snprintf(errbuf, errcap, "s8_capture: scan sqlite_master rc=%d", rc);
        db_conn_close(c);
        return 0;
    }

    for (int t = 0; t < out->n_tables; t++) {
        S8TableSnap *ts = &out->tables[t];
        char sql[256];
        if (ts->is_without_rowid) {
            snprintf(sql, sizeof(sql), "SELECT * FROM \"%s\"", ts->name);
        } else {
            snprintf(sql, sizeof(sql), "SELECT rowid, * FROM \"%s\" ORDER BY rowid", ts->name);
        }
        if (db_prepare(c, sql, -1, &st, NULL) != DB_OK) {
            snprintf(errbuf, errcap, "s8_capture: prep %s failed: %s", sql, db_errmsg(c));
            db_conn_close(c);
            return 0;
        }
        int ncols = db_column_count(st);
        int start_col = ts->is_without_rowid ? 0 : 1;
        while ((rc = db_step_blocking(st)) == DB_ROW) {
            int64_t rid = ts->is_without_rowid ? 0 : db_column_int64(st, 0);
            uint64_t h = 14695981039346656037ULL;
            uint64_t pkh = 14695981039346656037ULL;
            for (int col = start_col; col < ncols; col++) {
                int ct = db_column_type(st, col);
                uint8_t tag = (uint8_t)ct;
                h = s8_hash_bytes(h, &tag, 1);
                int is_pk_col = (ts->is_without_rowid && col < 2);
                if (is_pk_col) pkh = s8_hash_bytes(pkh, &tag, 1);
                if (ct == SQLITE_INTEGER) {
                    int64_t iv = db_column_int64(st, col);
                    h = s8_hash_bytes(h, (const uint8_t *)&iv, sizeof(iv));
                    if (is_pk_col) pkh = s8_hash_bytes(pkh, (const uint8_t *)&iv, sizeof(iv));
                } else if (ct == SQLITE_TEXT) {
                    const char *tv = db_column_text(st, col);
                    int nb = db_column_bytes(st, col);
                    h = s8_hash_bytes(h, (const uint8_t *)(tv ? tv : ""), (size_t)(nb > 0 ? nb : 0));
                    if (is_pk_col) {
                        /* Normalize ASCII case for NOCASE PK column 0 */
                        if (col == 0 && tv && nb > 0) {
                            for (int bi = 0; bi < nb; bi++) {
                                uint8_t ch = (uint8_t)tv[bi];
                                if (ch >= 'A' && ch <= 'Z') ch = (uint8_t)(ch + 32);
                                pkh = s8_hash_bytes(pkh, &ch, 1);
                            }
                        } else {
                            pkh = s8_hash_bytes(pkh, (const uint8_t *)(tv ? tv : ""), (size_t)(nb > 0 ? nb : 0));
                        }
                    }
                } else if (ct == SQLITE_BLOB) {
                    const uint8_t *bv = (const uint8_t *)db_column_blob(st, col);
                    int nb = db_column_bytes(st, col);
                    h = s8_hash_bytes(h, bv ? bv : (const uint8_t *)"", (size_t)(nb > 0 ? nb : 0));
                }
            }
            if (ts->len == ts->cap) {
                size_t ncap = ts->cap ? ts->cap * 2 : 64;
                S8RowEntry *nr = (S8RowEntry *)realloc(ts->rows, ncap * sizeof(S8RowEntry));
                if (!nr) { db_finalize(st); db_conn_close(c); return 0; }
                ts->rows = nr;
                ts->cap = ncap;
            }
            ts->rows[ts->len].rowid = rid;
            ts->rows[ts->len].pk_hash = pkh;
            ts->rows[ts->len].hash = h;
            ts->rows[ts->len].seen_diff = 0;
            ts->len++;
        }
        db_finalize(st);
        if (rc != DB_DONE) {
            snprintf(errbuf, errcap, "s8_capture: scan %s rc=%d", ts->name, rc);
            db_conn_close(c);
            return 0;
        }
    }
    db_conn_close(c);
    return 1;
}

typedef struct {
    S8DbSnap *snap_a;
    S8DbSnap *snap_b;
    int check_oracle;
    int bad;
    char err[256];
    uint64_t inserts, deletes, updates;
    uint64_t wr_inserts, wr_deletes, wr_updates;
    uint64_t tab_adds, tab_drops, idx_adds, idx_drops;
} S8DiffAcc;

static int s8_diff_cb(void *ud, const db_diff_entry *e) {
    S8DiffAcc *acc = (S8DiffAcc *)ud;
    if (acc->bad) return 1;
    const char *nm = e->name ? e->name : "";
    switch (e->kind) {
    case DB_DIFF_TABLE_ADD:
        acc->tab_adds++;
        if (acc->check_oracle) {
            if (s8_snap_find_table(acc->snap_a, nm) != NULL || s8_snap_find_table(acc->snap_b, nm) == NULL) {
                snprintf(acc->err, sizeof(acc->err), "spurious TABLE_ADD '%s'", nm);
                acc->bad = 1;
            }
        }
        break;
    case DB_DIFF_TABLE_DROP:
        acc->tab_drops++;
        if (acc->check_oracle) {
            if (s8_snap_find_table(acc->snap_a, nm) == NULL || s8_snap_find_table(acc->snap_b, nm) != NULL) {
                snprintf(acc->err, sizeof(acc->err), "spurious TABLE_DROP '%s'", nm);
                acc->bad = 1;
            }
        }
        break;
    case DB_DIFF_INDEX_ADD:
        acc->idx_adds++;
        if (acc->check_oracle) {
            if (s8_snap_has_idx(acc->snap_a, nm) || !s8_snap_has_idx(acc->snap_b, nm)) {
                snprintf(acc->err, sizeof(acc->err), "spurious INDEX_ADD '%s'", nm);
                acc->bad = 1;
            }
        }
        break;
    case DB_DIFF_INDEX_DROP:
        acc->idx_drops++;
        if (acc->check_oracle) {
            if (!s8_snap_has_idx(acc->snap_a, nm) || s8_snap_has_idx(acc->snap_b, nm)) {
                snprintf(acc->err, sizeof(acc->err), "spurious INDEX_DROP '%s'", nm);
                acc->bad = 1;
            }
        }
        break;
    case DB_DIFF_ROW_INSERT:
        acc->inserts++;
        if (acc->check_oracle) {
            S8TableSnap *ta = s8_snap_find_table(acc->snap_a, nm);
            S8TableSnap *tb = s8_snap_find_table(acc->snap_b, nm);
            if (!tb || e->old_len != 0 || e->new_len == 0) {
                snprintf(acc->err, sizeof(acc->err), "invalid ROW_INSERT %s rowid=%" PRId64, nm, e->rowid);
                acc->bad = 1;
                break;
            }
            if (tb->is_without_rowid) {
                acc->wr_inserts++;
                break;
            }
            if (ta && s8_table_find_row(ta, e->rowid) != NULL) {
                snprintf(acc->err, sizeof(acc->err), "ROW_INSERT %s rowid=%" PRId64 " already in A", nm, e->rowid);
                acc->bad = 1;
                break;
            }
            S8RowEntry *rb = s8_table_find_row(tb, e->rowid);
            if (!rb) {
                snprintf(acc->err, sizeof(acc->err), "ROW_INSERT %s rowid=%" PRId64 " missing in B", nm, e->rowid);
                acc->bad = 1;
            } else if (rb->seen_diff) {
                snprintf(acc->err, sizeof(acc->err), "duplicate ROW_INSERT %s rowid=%" PRId64, nm, e->rowid);
                acc->bad = 1;
            } else {
                rb->seen_diff = 1;
            }
        }
        break;
    case DB_DIFF_ROW_DELETE:
        acc->deletes++;
        if (acc->check_oracle) {
            S8TableSnap *ta = s8_snap_find_table(acc->snap_a, nm);
            S8TableSnap *tb = s8_snap_find_table(acc->snap_b, nm);
            if (!ta || e->old_len == 0 || e->new_len != 0) {
                snprintf(acc->err, sizeof(acc->err), "invalid ROW_DELETE %s rowid=%" PRId64, nm, e->rowid);
                acc->bad = 1;
                break;
            }
            if (ta->is_without_rowid) {
                acc->wr_deletes++;
                break;
            }
            if (tb && s8_table_find_row(tb, e->rowid) != NULL) {
                snprintf(acc->err, sizeof(acc->err), "ROW_DELETE %s rowid=%" PRId64 " still in B", nm, e->rowid);
                acc->bad = 1;
                break;
            }
            S8RowEntry *ra = s8_table_find_row(ta, e->rowid);
            if (!ra) {
                snprintf(acc->err, sizeof(acc->err), "ROW_DELETE %s rowid=%" PRId64 " missing in A", nm, e->rowid);
                acc->bad = 1;
            } else if (ra->seen_diff) {
                snprintf(acc->err, sizeof(acc->err), "duplicate ROW_DELETE %s rowid=%" PRId64, nm, e->rowid);
                acc->bad = 1;
            } else {
                ra->seen_diff = 1;
            }
        }
        break;
    case DB_DIFF_ROW_UPDATE:
        acc->updates++;
        if (acc->check_oracle) {
            S8TableSnap *ta = s8_snap_find_table(acc->snap_a, nm);
            S8TableSnap *tb = s8_snap_find_table(acc->snap_b, nm);
            if (!ta || !tb || e->old_len == 0 || e->new_len == 0) {
                snprintf(acc->err, sizeof(acc->err), "invalid ROW_UPDATE %s rowid=%" PRId64, nm, e->rowid);
                acc->bad = 1;
                break;
            }
            if (e->old_len == e->new_len && memcmp(e->old_bytes, e->new_bytes, e->old_len) == 0) {
                snprintf(acc->err, sizeof(acc->err), "identical bytes in ROW_UPDATE %s rowid=%" PRId64, nm, e->rowid);
                acc->bad = 1;
                break;
            }
            if (ta->is_without_rowid || tb->is_without_rowid) {
                acc->wr_updates++;
                break;
            }
            S8RowEntry *ra = s8_table_find_row(ta, e->rowid);
            S8RowEntry *rb = s8_table_find_row(tb, e->rowid);
            if (!ra || !rb) {
                snprintf(acc->err, sizeof(acc->err), "missing row in ROW_UPDATE %s rowid=%" PRId64, nm, e->rowid);
                acc->bad = 1;
                break;
            }
            if (ra->hash == rb->hash) {
                snprintf(acc->err, sizeof(acc->err), "unchanged row reported as ROW_UPDATE %s rowid=%" PRId64, nm, e->rowid);
                acc->bad = 1;
                break;
            }
            if (ra->seen_diff || rb->seen_diff) {
                snprintf(acc->err, sizeof(acc->err), "duplicate ROW_UPDATE %s rowid=%" PRId64, nm, e->rowid);
                acc->bad = 1;
                break;
            }
            ra->seen_diff = 1;
            rb->seen_diff = 1;
        }
        break;
    default:
        break;
    }
    return acc->bad ? 1 : 0;
}

static int s8_verify_diff_pair(OracleObjectStore *o, const char *prefix,
                               db_engine *ctrl_eng,
                               int ka, const char *na,
                               int kb, const char *nb,
                               uint64_t *out_pruned, uint64_t *out_entries,
                               char *errbuf, size_t errcap) {
    db_engine *ea = NULL, *eb = NULL;
    S8DbSnap sa, sb;
    memset(&sa, 0, sizeof(sa));
    memset(&sb, 0, sizeof(sb));
    int ok = 1;

    if (db_engine_open_object_ex(prefix, &o->vtable, o, 0, NULL, 0, 16, ka, na, 0, &ea) != DB_OK ||
        db_engine_open_object_ex(prefix, &o->vtable, o, 0, NULL, 0, 16, kb, nb, 0, &eb) != DB_OK) {
        snprintf(errbuf, errcap, "open refs (%s, %s) failed", na ? na : "main", nb ? nb : "main");
        ok = 0;
        goto done;
    }
    if (!s8_capture_db_snap(ea, &sa, errbuf, errcap) || !s8_capture_db_snap(eb, &sb, errbuf, errcap)) {
        ok = 0;
        goto done;
    }

    S8DiffAcc fwd, rev;
    memset(&fwd, 0, sizeof(fwd));
    memset(&rev, 0, sizeof(rev));
    fwd.snap_a = &sa;
    fwd.snap_b = &sb;
    fwd.check_oracle = 1;

    db_diff_stats st_fwd, st_rev;
    memset(&st_fwd, 0, sizeof(st_fwd));
    memset(&st_rev, 0, sizeof(st_rev));

    int drc = db_engine_diff(ctrl_eng, ka, na, kb, nb, DB_DIFF_DEFAULT, s8_diff_cb, &fwd, &st_fwd);
    if (drc != DB_OK || fwd.bad) {
        snprintf(errbuf, errcap, "fwd diff (%s -> %s) failed rc=%d err=%s",
                 na ? na : "main", nb ? nb : "main", drc, fwd.err);
        ok = 0;
        goto done;
    }

    /* Check completeness: EVERY added/dropped table, index, and changed row in common tables was reported! */
    uint64_t exp_tadd = 0, exp_tdrop = 0, exp_iadd = 0, exp_idrop = 0;
    for (int i = 0; i < sb.n_tables; i++) {
        if (!s8_snap_find_table(&sa, sb.tables[i].name)) exp_tadd++;
    }
    for (int i = 0; i < sa.n_tables; i++) {
        if (!s8_snap_find_table(&sb, sa.tables[i].name)) exp_tdrop++;
    }
    for (int i = 0; i < sb.n_idxs; i++) {
        if (!s8_snap_has_idx(&sa, sb.idxs[i])) exp_iadd++;
    }
    for (int i = 0; i < sa.n_idxs; i++) {
        if (!s8_snap_has_idx(&sb, sa.idxs[i])) exp_idrop++;
    }
    if (fwd.tab_adds != exp_tadd || fwd.tab_drops != exp_tdrop ||
        fwd.idx_adds != exp_iadd || fwd.idx_drops != exp_idrop) {
        snprintf(errbuf, errcap, "schema diff mismatch: got (+T=%" PRIu64 " -T=%" PRIu64 " +I=%" PRIu64 " -I=%" PRIu64
                 ") want (+T=%" PRIu64 " -T=%" PRIu64 " +I=%" PRIu64 " -I=%" PRIu64 ")",
                 fwd.tab_adds, fwd.tab_drops, fwd.idx_adds, fwd.idx_drops,
                 exp_tadd, exp_tdrop, exp_iadd, exp_idrop);
        ok = 0;
        goto done;
    }

    /* Check row-level completeness on every table present in BOTH A and B */
    uint64_t exp_wr_ins = 0, exp_wr_del = 0, exp_wr_upd = 0;
    for (int i = 0; i < sa.n_tables && ok; i++) {
        S8TableSnap *ta = &sa.tables[i];
        S8TableSnap *tb = s8_snap_find_table(&sb, ta->name);
        if (!tb) continue;
        if (ta->is_without_rowid || tb->is_without_rowid) {
            for (size_t j = 0; j < ta->len; j++) {
                S8RowEntry *rb = s8_table_find_pk_hash(tb, ta->rows[j].pk_hash);
                if (!rb) exp_wr_del++;
                else if (ta->rows[j].hash != rb->hash) exp_wr_upd++;
            }
            for (size_t j = 0; j < tb->len; j++) {
                if (!s8_table_find_pk_hash(ta, tb->rows[j].pk_hash)) exp_wr_ins++;
            }
            continue;
        }
        for (size_t j = 0; j < ta->len; j++) {
            S8RowEntry *rb = s8_table_find_row(tb, ta->rows[j].rowid);
            if (!rb) {
                if (!ta->rows[j].seen_diff) {
                    snprintf(errbuf, errcap, "missed ROW_DELETE on %s rowid=%" PRId64, ta->name, ta->rows[j].rowid);
                    ok = 0;
                    break;
                }
            } else if (ta->rows[j].hash != rb->hash) {
                if (!ta->rows[j].seen_diff || !rb->seen_diff) {
                    snprintf(errbuf, errcap, "missed ROW_UPDATE on %s rowid=%" PRId64, ta->name, ta->rows[j].rowid);
                    ok = 0;
                    break;
                }
            } else if (ta->rows[j].seen_diff || rb->seen_diff) {
                snprintf(errbuf, errcap, "unchanged row flagged in diff on %s rowid=%" PRId64, ta->name, ta->rows[j].rowid);
                ok = 0;
                break;
            }
        }
        for (size_t j = 0; j < tb->len && ok; j++) {
            S8RowEntry *ra = s8_table_find_row(ta, tb->rows[j].rowid);
            if (!ra && !tb->rows[j].seen_diff) {
                snprintf(errbuf, errcap, "missed ROW_INSERT on %s rowid=%" PRId64, tb->name, tb->rows[j].rowid);
                ok = 0;
                break;
            }
        }
    }
    if (ok && (fwd.wr_inserts != exp_wr_ins || fwd.wr_deletes != exp_wr_del || fwd.wr_updates != exp_wr_upd)) {
        snprintf(errbuf, errcap, "WITHOUT ROWID diff mismatch: got(+%" PRIu64 "/-%" PRIu64 "/~%" PRIu64
                 ") want(+%" PRIu64 "/-%" PRIu64 "/~%" PRIu64 ")",
                 fwd.wr_inserts, fwd.wr_deletes, fwd.wr_updates,
                 exp_wr_ins, exp_wr_del, exp_wr_upd);
        ok = 0;
    }

    /* Reverse diff symmetry check */
    if (ok) {
        int rrc = db_engine_diff(ctrl_eng, kb, nb, ka, na, DB_DIFF_DEFAULT, s8_diff_cb, &rev, &st_rev);
        if (rrc != DB_OK || rev.bad) {
            snprintf(errbuf, errcap, "rev diff failed rc=%d", rrc);
            ok = 0;
        } else if (rev.inserts != fwd.deletes || rev.deletes != fwd.inserts ||
                   rev.updates != fwd.updates ||
                   rev.tab_adds != fwd.tab_drops || rev.tab_drops != fwd.tab_adds ||
                   rev.idx_adds != fwd.idx_drops || rev.idx_drops != fwd.idx_adds) {
            snprintf(errbuf, errcap, "diff symmetry broken: fwd(+%" PRIu64 "/-%" PRIu64 "/~%" PRIu64
                     ") vs rev(+%" PRIu64 "/-%" PRIu64 "/~%" PRIu64 ")",
                     fwd.inserts, fwd.deletes, fwd.updates,
                     rev.inserts, rev.deletes, rev.updates);
            ok = 0;
        }
    }

    if (ok) {
        if (out_pruned) *out_pruned += st_fwd.subtrees_pruned;
        if (out_entries) *out_entries += st_fwd.entry_count;
    }

done:
    s8_snap_free(&sa);
    s8_snap_free(&sb);
    if (eb) db_engine_close(eb);
    if (ea) db_engine_close(ea);
    return ok;
}

static int s8_mutate_branch(db_engine *eng, Rng *rng, int round, int is_br, char *errbuf, size_t errcap) {
    db_conn *c = NULL;
    if (db_conn_open(eng, NULL, &c) != DB_OK) {
        snprintf(errbuf, errcap, "mutate: conn_open failed");
        return 0;
    }
    int ok = 1;
    uint8_t blob[4096];

    /* 1. Mix of 4..10 small single-row commits (exercises Tier-1 inline meta/head delta!) */
    int n_small = 4 + (int)rng_range(rng, 7);
    for (int i = 0; i < n_small && ok; i++) {
        int op = (int)rng_range(rng, 3);
        int64_t k = 1 + (int64_t)rng_range(rng, 450);
        char sql[256];
        if (op == 0) {
            snprintf(sql, sizeof(sql),
                     "INSERT INTO t1(id, v, n) VALUES(%" PRId64 ", 'r%d_%c_%d', %d) "
                     "ON CONFLICT(id) DO UPDATE SET v=excluded.v, n=excluded.n",
                     k, round, is_br ? 'b' : 'm', i, (int)rng_range(rng, 500));
        } else if (op == 1) {
            snprintf(sql, sizeof(sql),
                     "UPDATE t1 SET v='upd_%d_%c_%d', n=%d WHERE id=%" PRId64,
                     round, is_br ? 'b' : 'm', i, (int)rng_range(rng, 500), k);
        } else {
            snprintf(sql, sizeof(sql), "DELETE FROM t1 WHERE id=%" PRId64, k);
        }
        if (exec_ok(c, sql, errbuf, errcap) != DB_OK) ok = 0;
    }
    /* 1b. Small inline-delta mutations on clustered WITHOUT ROWID table `t_wr` */
    int n_wr_small = 3 + (int)rng_range(rng, 5);
    for (int i = 0; i < n_wr_small && ok; i++) {
        int op = (int)rng_range(rng, 3);
        int64_t k = 1 + (int64_t)rng_range(rng, 450);
        char org[16];
        snprintf(org, sizeof(org), (i & 1) ? "Org_%02d" : "org_%02d", (int)(k % 16));
        char sql[256];
        if (op == 0) {
            snprintf(sql, sizeof(sql),
                     "INSERT INTO t_wr(org, id, v, n) VALUES('%s', %" PRId64 ", 'wr_%d_%c_%d', %d) "
                     "ON CONFLICT(org, id) DO UPDATE SET v=excluded.v, n=excluded.n",
                     org, k, round, is_br ? 'b' : 'm', i, (int)rng_range(rng, 500));
        } else if (op == 1) {
            snprintf(sql, sizeof(sql),
                     "UPDATE t_wr SET v='wrupd_%d_%c_%d', n=%d WHERE org='%s' AND id=%" PRId64,
                     round, is_br ? 'b' : 'm', i, (int)rng_range(rng, 500), org, k);
        } else {
            snprintf(sql, sizeof(sql), "DELETE FROM t_wr WHERE org='%s' AND id=%" PRId64, org, k);
        }
        if (exec_ok(c, sql, errbuf, errcap) != DB_OK) ok = 0;
    }

    /* 2. Occasional bulk insert/delete/blob transaction (forces B+Tree height change + overflow pages!) */
    int bulk_kind = (int)rng_range(rng, 4);
    if (ok && bulk_kind == 0) {
        if (db_begin(c, DB_READ_WRITE) == DB_OK) {
            int base = 500 + (is_br ? 300 : 0) + round * 10;
            int cnt = 120 + (int)rng_range(rng, 100);
            db_stmt *st = NULL;
            if (db_prepare(c, "INSERT OR REPLACE INTO t1(id, v, n) VALUES(?1, ?2, ?3)", -1, &st, NULL) == DB_OK) {
                for (int i = 0; i < cnt && ok; i++) {
                    char vbuf[64];
                    snprintf(vbuf, sizeof(vbuf), "bulk_%d_%c_%04d_padding_for_splits", round, is_br ? 'b' : 'm', i);
                    db_bind_int64(st, 1, base + i);
                    db_bind_text(st, 2, vbuf, -1);
                    db_bind_int64(st, 3, (base + i) % 97);
                    if (db_step_blocking(st) != DB_DONE) ok = 0;
                    db_reset(st);
                }
                db_finalize(st);
            }
            if (ok && db_commit(c) != DB_OK) ok = 0;
            if (!ok) db_rollback(c);
        }
    } else if (ok && bulk_kind == 1) {
        /* Large delete to trigger B+Tree height collapse / leaf merges */
        char sql[128];
        snprintf(sql, sizeof(sql), "DELETE FROM t1 WHERE id BETWEEN %d AND %d",
                 10 + (int)rng_range(rng, 100), 180 + (int)rng_range(rng, 150));
        if (exec_ok(c, sql, errbuf, errcap) != DB_OK) ok = 0;
    } else if (ok && bulk_kind == 2) {
        /* Overflow BLOB upserts in t2 */
        db_stmt *st = NULL;
        if (db_prepare(c, "INSERT OR REPLACE INTO t2(id, b) VALUES(?1, ?2)", -1, &st, NULL) == DB_OK) {
            for (int i = 0; i < 6 && ok; i++) {
                int64_t bk = 1 + (int64_t)rng_range(rng, 25);
                size_t blen = 256 + (size_t)rng_range(rng, 3800);
                fill_blob_pattern(blob, blen, ((uint64_t)round << 32) | (uint64_t)(is_br * 100 + i));
                db_bind_int64(st, 1, bk);
                db_bind_blob(st, 2, blob, (int)blen);
                if (db_step_blocking(st) != DB_DONE) ok = 0;
                db_reset(st);
            }
            db_finalize(st);
        }
    }

    /* 3. Occasional DDL difference (CREATE TABLE / CREATE INDEX) */
    if (ok && is_br && (round % 2 == 0)) {
        char ddl[256];
        snprintf(ddl, sizeof(ddl),
                 "CREATE TABLE IF NOT EXISTS t_ex_%d (id INTEGER PRIMARY KEY, x INT);"
                 "INSERT OR REPLACE INTO t_ex_%d VALUES (1, %d), (2, %d);",
                 round, round, round * 10, round * 20);
        if (exec_ok(c, ddl, errbuf, errcap) != DB_OK) ok = 0;
    }
    if (ok && !is_br && (round % 3 == 1)) {
        char ddl[128];
        snprintf(ddl, sizeof(ddl), "CREATE INDEX IF NOT EXISTS idx_v_%d ON t1(v)", round);
        if (exec_ok(c, ddl, errbuf, errcap) != DB_OK) ok = 0;
    }

    /* 4. Leave one tiny trailing inline-delta write on alternating rounds so diff exercises delta replay! */
    if (ok && (round & 1)) {
        char sql[160];
        snprintf(sql, sizeof(sql), "INSERT OR REPLACE INTO t1 VALUES(%d, 'tail_%d_%c', %d)",
                 9990 + (is_br ? 1 : 0), round, is_br ? 'b' : 'm', round);
        if (exec_ok(c, sql, errbuf, errcap) != DB_OK) ok = 0;
        snprintf(sql, sizeof(sql), "INSERT OR REPLACE INTO t_wr VALUES('org_99', %d, 'wrtail_%d_%c', %d)",
                 9990 + (is_br ? 1 : 0), round, is_br ? 'b' : 'm', round);
        if (ok && exec_ok(c, sql, errbuf, errcap) != DB_OK) ok = 0;
    }

    db_conn_close(c);
    return ok;
}

static int run_scenario_8(uint64_t seed) {
    printf("[Scenario 8] Differential db_engine_diff Oracle + Adversarial Registry/Head Corruption...\n");
    Rng rng;
    rng_init(&rng, seed);
    char err[512] = {0};
    int ok = 1;

    /* --- Part 8A: Randomized Differential db_engine_diff Oracle --- */
    OracleObjectStore *o = oracle_create(0, seed);
    db_engine *eng_main = NULL;
    db_conn *c_main = NULL;
    const int ROUNDS = g_quick ? 5 : 10;
    uint64_t total_pairs = 0, total_entries = 0, total_pruned = 0;

    if (!o || db_engine_open_object("s8_diff", &o->vtable, o, 0, NULL, 0, 16, 0, &eng_main) != DB_OK) {
        fprintf(stderr, "  FAIL: s8a open main failed\n");
        oracle_destroy(o);
        return 0;
    }
    db_conn_open(eng_main, NULL, &c_main);
    if (exec_ok(c_main,
                "CREATE TABLE t1(id INTEGER PRIMARY KEY, v TEXT, n INT);"
                "CREATE INDEX idx_t1_n ON t1(n);"
                "CREATE TABLE t2(id INTEGER PRIMARY KEY, b BLOB);"
                "CREATE TABLE t_wr(org TEXT COLLATE NOCASE, id INTEGER, v TEXT, n INT, PRIMARY KEY(org, id DESC)) WITHOUT ROWID;"
                "CREATE INDEX idx_twr_n ON t_wr(n);",
                err, sizeof(err)) != DB_OK) {
        fprintf(stderr, "  FAIL: s8a schema: %s\n", err);
        ok = 0;
    }
    /* Seed 320 initial rows in both rowid t1 and clustered WITHOUT ROWID t_wr for multi-level subtree pruning */
    if (ok && db_begin(c_main, DB_READ_WRITE) == DB_OK) {
        db_stmt *st = NULL;
        db_prepare(c_main, "INSERT INTO t1 VALUES(?1, ?2, ?3)", -1, &st, NULL);
        for (int i = 1; i <= 320 && ok; i++) {
            char vbuf[64];
            snprintf(vbuf, sizeof(vbuf), "seed_row_%04d_payload_abcdefghij", i);
            db_bind_int64(st, 1, i);
            db_bind_text(st, 2, vbuf, -1);
            db_bind_int64(st, 3, i % 50);
            if (db_step_blocking(st) != DB_DONE) ok = 0;
            db_reset(st);
        }
        db_finalize(st);
        st = NULL;
        db_prepare(c_main, "INSERT INTO t_wr VALUES(?1, ?2, ?3, ?4)", -1, &st, NULL);
        for (int i = 1; i <= 320 && ok; i++) {
            char obuf[16], vbuf[64];
            snprintf(obuf, sizeof(obuf), "org_%02d", i % 16);
            snprintf(vbuf, sizeof(vbuf), "wr_seed_%04d_payload_abcdefghij", i);
            db_bind_text(st, 1, obuf, -1);
            db_bind_int64(st, 2, i);
            db_bind_text(st, 3, vbuf, -1);
            db_bind_int64(st, 4, i % 50);
            if (db_step_blocking(st) != DB_DONE) ok = 0;
            db_reset(st);
        }
        db_finalize(st);
        if (ok && db_commit(c_main) != DB_OK) ok = 0;
    }
    db_conn_close(c_main); c_main = NULL;

    for (int r = 0; r < ROUNDS && ok; r++) {
        char sname[32], bname[32];
        snprintf(sname, sizeof(sname), "snap_%d", r);
        snprintf(bname, sizeof(bname), "br_%d", r);

        if (db_engine_snapshot_create(eng_main, sname, "main") != DB_OK) {
            fprintf(stderr, "  FAIL: s8a round %d snapshot_create failed\n", r);
            ok = 0; break;
        }
        int from_snap = (r & 1);
        if (db_engine_branch_create(eng_main, bname, from_snap ? DB_REF_SNAPSHOT : DB_REF_BRANCH,
                                    from_snap ? sname : "main") != DB_OK) {
            fprintf(stderr, "  FAIL: s8a round %d branch_create failed\n", r);
            ok = 0; break;
        }
        db_engine *eng_br = NULL;
        if (db_engine_open_object_ex("s8_diff", &o->vtable, o, 0, NULL, 0, 16,
                                     DB_REF_BRANCH, bname, 0, &eng_br) != DB_OK) {
            fprintf(stderr, "  FAIL: s8a round %d open %s failed\n", r, bname);
            ok = 0; break;
        }

        if (!s8_mutate_branch(eng_main, &rng, r, 0, err, sizeof(err)) ||
            !s8_mutate_branch(eng_br, &rng, r, 1, err, sizeof(err))) {
            fprintf(stderr, "  FAIL: s8a round %d mutate: %s\n", r, err);
            db_engine_close(eng_br);
            ok = 0; break;
        }
        /* Occasionally compact the branch so physical segment layouts diverge */
        if ((r % 2) == 0) {
            if (db_engine_gc_objects(eng_br, 1, 0) < 0) {
                fprintf(stderr, "  FAIL: s8a round %d compact %s failed\n", r, bname);
                db_engine_close(eng_br);
                ok = 0; break;
            }
        }
        db_engine_close(eng_br); eng_br = NULL;

        /* Verify 3 pairs per round (6 diff calls including reverse symmetry!) */
        if (!s8_verify_diff_pair(o, "s8_diff", eng_main, DB_REF_BRANCH, "main", DB_REF_BRANCH, bname,
                                 &total_pruned, &total_entries, err, sizeof(err)) ||
            !s8_verify_diff_pair(o, "s8_diff", eng_main, DB_REF_SNAPSHOT, sname, DB_REF_BRANCH, "main",
                                 &total_pruned, &total_entries, err, sizeof(err)) ||
            !s8_verify_diff_pair(o, "s8_diff", eng_main, DB_REF_SNAPSHOT, sname, DB_REF_BRANCH, bname,
                                 &total_pruned, &total_entries, err, sizeof(err))) {
            fprintf(stderr, "  FAIL: s8a round %d diff oracle: %s\n", r, err);
            ok = 0; break;
        }
        total_pairs += 3;

        /* Occasionally exercise branch_reset / force-promote and re-verify diff == 0 entries! */
        if (r == ROUNDS - 1) {
            if (db_engine_branch_reset(eng_main, bname, DB_REF_BRANCH, "main") != DB_OK) {
                fprintf(stderr, "  FAIL: s8a reset %s->main failed\n", bname);
                ok = 0; break;
            }
            uint64_t zero_ent = 0;
            if (!s8_verify_diff_pair(o, "s8_diff", eng_main, DB_REF_BRANCH, "main", DB_REF_BRANCH, bname,
                                     &total_pruned, &zero_ent, err, sizeof(err)) || zero_ent != 0) {
                fprintf(stderr, "  FAIL: s8a post-reset diff expected 0 entries, got %" PRIu64 " (%s)\n", zero_ent, err);
                ok = 0; break;
            }
            total_pairs++;
        }

        if (db_engine_branch_delete(eng_main, bname) != DB_OK ||
            db_engine_snapshot_delete(eng_main, sname) != DB_OK) {
            fprintf(stderr, "  FAIL: s8a round %d delete refs failed\n", r);
            ok = 0; break;
        }
        db_sweep_stats sw;
        if (db_engine_sweep_objects(eng_main, 0, &sw) != DB_OK) {
            fprintf(stderr, "  FAIL: s8a round %d sweep failed\n", r);
            ok = 0; break;
        }
    }

    if (ok && total_pruned == 0) {
        fprintf(stderr, "  FAIL: s8a expected subtrees_pruned > 0 on multi-level tree diffs\n");
        ok = 0;
    }
    if (eng_main) { db_engine_close(eng_main); eng_main = NULL; }
    OracleSnapshot os_a;
    oracle_snapshot(o, &os_a);
    if (ok && os_a.total_seg_404 > 0) {
        fprintf(stderr, "  FAIL: s8a hit %" PRIu64 " seg 404s (%s)\n", os_a.total_seg_404, os_a.first_404_key);
        ok = 0;
    }
    oracle_destroy(o); o = NULL;

    /* --- Part 8B: Adversarial Registry & Missing Head Corruption Fail-Closed Audit --- */
    OracleObjectStore *oc = oracle_create(0, seed ^ 0x8B8BULL);
    db_engine *ec = NULL;
    db_conn *cc = NULL;
    uint8_t *good_reg = NULL;
    uint64_t good_reg_len = 0;
    int corrupt_checks = 0;

    if (ok) {
        if (!oc || db_engine_open_object("s8_corrupt", &oc->vtable, oc, 0, NULL, 0, 16, 0, &ec) != DB_OK) {
            fprintf(stderr, "  FAIL: s8b open failed\n");
            ok = 0;
        }
    }
    if (ok) {
        db_conn_open(ec, NULL, &cc);
        if (exec_ok(cc, "CREATE TABLE x(id INTEGER PRIMARY KEY, v TEXT); INSERT INTO x VALUES(1,'a'),(2,'b');", err, sizeof(err)) != DB_OK ||
            db_engine_branch_create(ec, "feat", DB_REF_BRANCH, "main") != DB_OK ||
            db_engine_snapshot_create(ec, "v1", "main") != DB_OK ||
            exec_ok(cc, "UPDATE x SET v='c' WHERE id=1; INSERT INTO x VALUES(3,'d');", err, sizeof(err)) != DB_OK ||
            db_engine_gc_objects(ec, 1, 0) < 0) {
            fprintf(stderr, "  FAIL: s8b seed failed: %s\n", err);
            ok = 0;
        }
        db_conn_close(cc); cc = NULL;
    }
    if (ok) {
        if (oracle_raw_get(oc, "s8_corrupt/meta/registry", &good_reg, &good_reg_len) != DB_OBJ_OK ||
            !good_reg || good_reg_len < 24) {
            fprintf(stderr, "  FAIL: s8b could not read valid meta/registry (len=%" PRIu64 ")\n", good_reg_len);
            ok = 0;
        }
    }

    /* 8B.1 Truncated registry, 8B.2 1-bit CRC32 flip, 8B.3 Bad magic */
    for (int mode = 0; mode < 3 && ok; mode++) {
        uint8_t *bad_buf = (uint8_t *)malloc((size_t)good_reg_len);
        uint64_t bad_len = good_reg_len;
        memcpy(bad_buf, good_reg, (size_t)good_reg_len);
        if (mode == 0) {
            bad_len = 12; /* Truncated */
        } else if (mode == 1) {
            bad_buf[good_reg_len / 2] ^= 0x04; /* 1-bit CRC flip */
        } else {
            bad_buf[0] = 'X'; bad_buf[1] = 'X'; bad_buf[2] = 'X'; bad_buf[3] = 'X'; /* Bad magic */
        }
        oracle_raw_put(oc, "s8_corrupt/meta/registry", bad_buf, bad_len);
        free(bad_buf);

        OracleSnapshot pre, post;
        oracle_snapshot(oc, &pre);

        db_engine *ef = NULL;
        db_sweep_stats sw;
        int rc_open = db_engine_open_object_ex("s8_corrupt", &oc->vtable, oc, 0, NULL, 0, 16,
                                               DB_REF_BRANCH, "feat", 0, &ef);
        if (ef) db_engine_close(ef);
        int rc_br   = db_engine_branch_create(ec, "should_fail", DB_REF_BRANCH, "main");
        int rc_sn   = db_engine_snapshot_create(ec, "sn_fail", "main");
        int rc_sw   = db_engine_sweep_objects(ec, 0, &sw);
        int64_t rc_gc = db_engine_gc_objects(ec, 1, 0);

        oracle_snapshot(oc, &post);
        if (rc_open == DB_OK || rc_br == DB_OK || rc_sn == DB_OK || rc_sw == DB_OK || rc_gc >= 0) {
            fprintf(stderr, "  FAIL: s8b mode=%d did not fail closed (open=%d br=%d sn=%d sw=%d gc=%" PRId64 ")\n",
                    mode, rc_open, rc_br, rc_sn, rc_sw, rc_gc);
            ok = 0;
        }
        if (post.total_seg_deletes != pre.total_seg_deletes) {
            fprintf(stderr, "  FAIL: s8b mode=%d deleted segments despite corrupt registry!\n", mode);
            ok = 0;
        }
        corrupt_checks++;
    }

    /* 8B.4 Restore valid registry, delete feat's meta/heads/<uid> out-of-band -> sweep MUST fail closed! */
    if (ok) {
        oracle_raw_put(oc, "s8_corrupt/meta/registry", good_reg, good_reg_len);
        char head_key[256] = {0};
        if (!oracle_find_first_substr_key(oc, "/meta/heads/", head_key, sizeof(head_key))) {
            fprintf(stderr, "  FAIL: s8b could not locate meta/heads/<uid>\n");
            ok = 0;
        } else {
            oracle_raw_delete(oc, head_key);
            OracleSnapshot pre, post;
            oracle_snapshot(oc, &pre);

            db_engine *ef = NULL;
            db_sweep_stats sw;
            db_diff_stats ds;
            int rc_open = db_engine_open_object_ex("s8_corrupt", &oc->vtable, oc, 0, NULL, 0, 16,
                                                   DB_REF_BRANCH, "feat", 0, &ef);
            if (ef) db_engine_close(ef);
            int rc_diff = db_engine_diff(ec, DB_REF_BRANCH, "main", DB_REF_BRANCH, "feat",
                                         DB_DIFF_DEFAULT, NULL, NULL, &ds);
            int rc_sw   = db_engine_sweep_objects(ec, 0, &sw);
            oracle_snapshot(oc, &post);

            if (rc_open == DB_OK || rc_diff == DB_OK || rc_sw == DB_OK) {
                fprintf(stderr, "  FAIL: s8b missing branch head did not fail closed (open=%d diff=%d sw=%d)\n",
                        rc_open, rc_diff, rc_sw);
                ok = 0;
            }
            if (post.total_seg_deletes != pre.total_seg_deletes) {
                fprintf(stderr, "  FAIL: s8b sweep deleted segments despite missing branch head!\n");
                ok = 0;
            }
            /* Verify main & @v1 remain 100% healthy and readable */
            db_engine *esnap = NULL;
            db_conn *cs = NULL;
            if (ok && db_engine_open_object_ex("s8_corrupt", &oc->vtable, oc, 0, NULL, 0, 16,
                                               DB_REF_SNAPSHOT, "v1", 0, &esnap) == DB_OK) {
                db_conn_open(esnap, NULL, &cs);
                int64_t cnt = 0;
                if (query_i64(cs, "SELECT COUNT(*) FROM x", &cnt, err, sizeof(err)) != DB_OK || cnt != 2 ||
                    !check_integrity(cs, err, sizeof(err))) {
                    fprintf(stderr, "  FAIL: s8b snapshot v1 damaged: %s\n", err);
                    ok = 0;
                }
                db_conn_close(cs);
                db_engine_close(esnap);
            } else if (ok) {
                fprintf(stderr, "  FAIL: s8b could not open snapshot v1\n");
                ok = 0;
            }
            corrupt_checks++;
        }
    }

    free(good_reg);
    if (ec) db_engine_close(ec);
    oracle_destroy(oc);

    if (ok) {
        printf("  PASS: diff_pairs=%" PRIu64 " (x2 symmetry) entries=%" PRIu64 " subtrees_pruned=%" PRIu64
               " corrupt_fail_closed=%d/4 404s=0\n",
               total_pairs, total_entries, total_pruned, corrupt_checks);
    }
    return ok;
}

/* =========================================================================
 * Scenario 9: Multi-Thread Concurrent Branch / Snapshot / Reset / Promote /
 *             Compact / Sweep Chaos + Transient DB_OBJ_ERR Fault Injection +
 *             Zero-404 / Zero-Orphan Bucket Oracle Audit
 * ========================================================================= */

typedef struct {
    db_engine *eng;
    int tid;
    int sync_on_conflict;
    uint64_t seed;
    atomic_int *stop;
    FailState *fs;
    atomic_uint_fast64_t *commits;
    atomic_uint_fast64_t *conflicts;
} S9WriterArg;

static void *s9_writer_thread(void *raw) {
    S9WriterArg *a = (S9WriterArg *)raw;
    Rng r;
    rng_init(&r, a->seed);
    db_conn *c = NULL;
    if (db_conn_open(a->eng, NULL, &c) != DB_OK) {
        fail_record(a->fs, "s9 writer %d conn_open failed", a->tid);
        return NULL;
    }
    uint64_t seq = 0;
    while (!atomic_load(a->stop) && !atomic_load(&a->fs->failed)) {
        int is_tx = 0;
        int rc = s1_run_one_write(c, &r, a->tid, ++seq, &is_tx, 1, a->fs);
        if (rc == DB_OK) {
            atomic_fetch_add(a->commits, 1);
        } else if (rc == DB_CONFLICT || rc == SQLITE_BUSY) {
            atomic_fetch_add(a->conflicts, 1);
            if (a->sync_on_conflict) (void)db_engine_sync_remote(a->eng, NULL);
        } else {
            /* Transient injected DB_OBJ_ERR -> sync and retry */
            (void)db_engine_sync_remote(a->eng, NULL);
        }
    }
    db_conn_close(c);
    return NULL;
}

typedef struct {
    char names[32][64];
    int count;
} S9NameList;

static int s9_branch_list_cb(void *ud, const db_branch_info *info) {
    S9NameList *nl = (S9NameList *)ud;
    if (!info || !info->name || info->name[0] == '\0') return 1;
    if (nl->count < 32) {
        snprintf(nl->names[nl->count++], sizeof(nl->names[0]), "%s", info->name);
    }
    return 0;
}

static int s9_snap_list_cb(void *ud, const db_snapshot_info *info) {
    S9NameList *nl = (S9NameList *)ud;
    if (!info || !info->name || info->name[0] == '\0') return 1;
    if (nl->count < 32) {
        snprintf(nl->names[nl->count++], sizeof(nl->names[0]), "%s", info->name);
    }
    return 0;
}

typedef struct {
    db_engine *eng_ctrl;
    uint64_t seed;
    atomic_int *stop;
    FailState *fs;
    atomic_uint_fast64_t *ctrl_ops;
    atomic_uint_fast64_t *resets;
    atomic_uint_fast64_t *promotes;
} S9CtrlArg;

static void *s9_ctrl_thread(void *raw) {
    S9CtrlArg *a = (S9CtrlArg *)raw;
    Rng r;
    rng_init(&r, a->seed);
    static const char *ephem_br[4] = {"ep_0", "ep_1", "ep_2", "ep_3"};
    static const char *ephem_sn[3] = {"sn_0", "sn_1", "sn_2"};
    static const char *base_br[3]  = {"main", "br_a", "br_b"};

    while (!atomic_load(a->stop) && !atomic_load(&a->fs->failed)) {
        uint64_t pick = rng_range(&r, 100);
        if (pick < 25) {
            const char *bn = ephem_br[rng_range(&r, 4)];
            int from_snap = (rng_range(&r, 3) == 0);
            const char *src = from_snap ? "s0" : base_br[rng_range(&r, 3)];
            int rc = db_engine_branch_create(a->eng_ctrl, bn,
                                             from_snap ? DB_REF_SNAPSHOT : DB_REF_BRANCH, src);
            if (rc == DB_OK) atomic_fetch_add(a->ctrl_ops, 1);
            else if (rc != DB_CONSTRAINT && rc != DB_NOTFOUND && rc != DB_CONFLICT &&
                     rc != SQLITE_IOERR && rc != DB_ERROR) {
                fail_record(a->fs, "s9 branch_create unexpected rc=%d", rc);
            }
        } else if (pick < 48) {
            const char *bn = ephem_br[rng_range(&r, 4)];
            int rc = db_engine_branch_delete(a->eng_ctrl, bn);
            if (rc == DB_OK) atomic_fetch_add(a->ctrl_ops, 1);
            else if (rc != DB_NOTFOUND && rc != DB_CONFLICT && rc != SQLITE_IOERR && rc != DB_ERROR) {
                fail_record(a->fs, "s9 branch_delete unexpected rc=%d", rc);
            }
        } else if (pick < 62) {
            const char *sn = ephem_sn[rng_range(&r, 3)];
            const char *sb = base_br[rng_range(&r, 3)];
            int rc = db_engine_snapshot_create(a->eng_ctrl, sn, sb);
            if (rc == DB_OK) atomic_fetch_add(a->ctrl_ops, 1);
            else if (rc != DB_CONSTRAINT && rc != DB_NOTFOUND && rc != DB_CONFLICT &&
                     rc != SQLITE_IOERR && rc != DB_ERROR) {
                fail_record(a->fs, "s9 snapshot_create unexpected rc=%d", rc);
            }
        } else if (pick < 74) {
            const char *sn = ephem_sn[rng_range(&r, 3)];
            int rc = db_engine_snapshot_delete(a->eng_ctrl, sn);
            if (rc == DB_OK) atomic_fetch_add(a->ctrl_ops, 1);
            else if (rc != DB_NOTFOUND && rc != DB_CONFLICT && rc != SQLITE_IOERR && rc != DB_ERROR) {
                fail_record(a->fs, "s9 snapshot_delete unexpected rc=%d", rc);
            }
        } else if (pick < 84) {
            int from_snap = (rng_range(&r, 2) == 0);
            int rc = db_engine_branch_reset(a->eng_ctrl, "br_b",
                                            from_snap ? DB_REF_SNAPSHOT : DB_REF_BRANCH,
                                            from_snap ? "s0" : (rng_range(&r, 2) ? "main" : "br_a"));
            if (rc == DB_OK) atomic_fetch_add(a->resets, 1);
            else if (rc != DB_CONFLICT && rc != SQLITE_IOERR && rc != DB_ERROR && rc != DB_NOTFOUND) {
                fail_record(a->fs, "s9 branch_reset unexpected rc=%d", rc);
            }
        } else if (pick < 92) {
            int fl = (rng_range(&r, 2) == 0) ? DB_PROMOTE_FAST_FORWARD : DB_PROMOTE_FORCE;
            int rc = db_engine_branch_promote(a->eng_ctrl, "br_a", "br_b", fl);
            if (rc == DB_OK) atomic_fetch_add(a->promotes, 1);
            else if (rc != DB_CONFLICT && rc != SQLITE_IOERR && rc != DB_ERROR && rc != DB_NOTFOUND) {
                fail_record(a->fs, "s9 branch_promote unexpected rc=%d", rc);
            }
        } else {
            S9NameList bl, sl;
            memset(&bl, 0, sizeof(bl));
            memset(&sl, 0, sizeof(sl));
            (void)db_engine_branch_list(a->eng_ctrl, s9_branch_list_cb, &bl);
            (void)db_engine_snapshot_list(a->eng_ctrl, s9_snap_list_cb, &sl);
            atomic_fetch_add(a->ctrl_ops, 1);
        }
        sleep_us(500);
    }
    return NULL;
}

typedef struct {
    OracleObjectStore *o;
    db_engine *eng_main;
    uint64_t seed;
    atomic_int *stop;
    FailState *fs;
    atomic_uint_fast64_t *checks;
    atomic_uint_fast64_t *diffs;
} S9ReaderArg;

static void *s9_reader_thread(void *raw) {
    S9ReaderArg *a = (S9ReaderArg *)raw;
    Rng r;
    rng_init(&r, a->seed);
    static const char *refs[4] = {"main", "br_a", "br_b", "s0"};
    char err[256];

    while (!atomic_load(a->stop) && !atomic_load(&a->fs->failed)) {
        int idx = (int)rng_range(&r, 4);
        int kind = (idx == 3) ? DB_REF_SNAPSHOT : DB_REF_BRANCH;
        db_engine *e = NULL;
        int orc = db_engine_open_object_ex("s9", &a->o->vtable, a->o, 0, NULL, 0, 16, kind, refs[idx], 0, &e);
        if (orc == DB_OK && e) {
            db_conn *c = NULL;
            if (db_conn_open(e, NULL, &c) == DB_OK && c) {
                int64_t sbal = 0;
                int qrc = query_i64(c, "SELECT SUM(bal) FROM accounts", &sbal, err, sizeof(err));
                if (qrc == DB_OK) {
                    if (sbal != TOTAL_BAL) {
                        fail_record(a->fs, "s9 ref=%s conservation broken: SUM(bal)=%" PRId64 " want %" PRId64,
                                    refs[idx], sbal, TOTAL_BAL);
                    }
                    atomic_fetch_add(a->checks, 1);
                }
                if (kind == DB_REF_SNAPSHOT) {
                    int wrc = db_exec(c, "UPDATE accounts SET bal = 0 WHERE id = 1", NULL);
                    if (wrc != DB_READONLY) {
                        fail_record(a->fs, "s9 snapshot write expected DB_READONLY, got %d", wrc);
                    }
                }
                db_conn_close(c);
            }
            db_engine_close(e);
        }

        /* Periodically run streaming diff under faults & concurrent writes */
        if (rng_range(&r, 4) == 0) {
            db_diff_stats ds;
            memset(&ds, 0, sizeof(ds));
            int drc = db_engine_diff(a->eng_main, DB_REF_SNAPSHOT, "s0",
                                     DB_REF_BRANCH, (rng_range(&r, 2) ? "br_a" : "main"),
                                     DB_DIFF_DEFAULT, NULL, NULL, &ds);
            if (drc == DB_OK) atomic_fetch_add(a->diffs, 1);
        }
        sleep_us(800);
    }
    return NULL;
}

typedef struct {
    db_engine *engs[3];
    uint64_t seed;
    atomic_int *stop;
    FailState *fs;
    atomic_uint_fast64_t *compacts;
    atomic_uint_fast64_t *sweeps;
} S9GcArg;

static void *s9_gc_thread(void *raw) {
    S9GcArg *a = (S9GcArg *)raw;
    Rng r;
    rng_init(&r, a->seed);
    while (!atomic_load(a->stop) && !atomic_load(&a->fs->failed)) {
        int pick = (int)rng_range(&r, 3);
        int64_t grc = db_engine_gc_objects(a->engs[pick], 1, 0);
        if (grc >= 0) atomic_fetch_add(a->compacts, 1);

        /* Use safe grace window (30s > chaos duration) while live readers/forkers race! */
        db_sweep_stats sw;
        memset(&sw, 0, sizeof(sw));
        int src = db_engine_sweep_objects(a->engs[0], 30000, &sw);
        if (src == DB_OK) atomic_fetch_add(a->sweeps, 1);
        sleep_us(4000);
    }
    return NULL;
}

static int s9_verify_cold_ref(OracleObjectStore *o, int kind, const char *name,
                              char *errbuf, size_t errcap) {
    db_engine *e = NULL;
    db_conn *c = NULL;
    if (db_engine_open_object_ex("s9", &o->vtable, o, 0, NULL, 0, 16, kind, name, 0, &e) != DB_OK) {
        snprintf(errbuf, errcap, "cold reopen %s failed", name);
        return 0;
    }
    if (db_conn_open(e, NULL, &c) != DB_OK) {
        db_engine_close(e);
        snprintf(errbuf, errcap, "cold conn %s failed", name);
        return 0;
    }
    int ok = check_integrity(c, errbuf, errcap) && verify_full_invariants(c, 1, errbuf, errcap);
    db_conn_close(c);
    db_engine_close(e);
    return ok;
}

static int run_scenario_9(uint64_t seed) {
    printf("[Scenario 9] Concurrent Branch/Snapshot/Reset/Promote/Compact/Sweep Chaos + Fault Injection...\n");
    int dur = g_quick ? 2 : g_duration_sec;
    OracleObjectStore *o = oracle_create(50, seed);
    db_engine *eng_main = NULL, *eng_a = NULL, *eng_b = NULL;
    FailState fs;
    fail_init(&fs);
    char err[512] = {0};
    int ok = 1;

    if (!o || db_engine_open_object("s9", &o->vtable, o, 0, NULL, 0, 16, 0, &eng_main) != DB_OK) {
        fprintf(stderr, "  FAIL: open s9 main\n");
        ok = 0;
        goto cleanup;
    }
    if (!init_full_schema(eng_main, err, sizeof(err))) {
        fprintf(stderr, "  FAIL: s9 init_full_schema: %s\n", err);
        ok = 0;
        goto cleanup;
    }
    if (db_engine_snapshot_create(eng_main, "s0", "main") != DB_OK ||
        db_engine_branch_create(eng_main, "br_a", DB_REF_BRANCH, "main") != DB_OK ||
        db_engine_branch_create(eng_main, "br_b", DB_REF_BRANCH, "main") != DB_OK ||
        db_engine_open_object_ex("s9", &o->vtable, o, 0, NULL, 0, 16, DB_REF_BRANCH, "br_a", 0, &eng_a) != DB_OK ||
        db_engine_open_object_ex("s9", &o->vtable, o, 0, NULL, 0, 16, DB_REF_BRANCH, "br_b", 0, &eng_b) != DB_OK) {
        fprintf(stderr, "  FAIL: s9 setup branches/snapshot failed\n");
        ok = 0;
        goto cleanup;
    }

    /* Inject 3% transient DB_OBJ_ERR across ALL object-store ops (PUT/CAS/GET/HEAD/DELETE)! */
    oracle_set_faults(o, 30000, ORACLE_FAULT_ALL);

    atomic_int stop = 0;
    atomic_uint_fast64_t commits = 0, conflicts = 0, ctrl_ops = 0, resets = 0, promotes = 0;
    atomic_uint_fast64_t checks = 0, diffs = 0, compacts = 0, sweeps = 0;

    pthread_t wt[3], ct, rt, gt;
    S9WriterArg wa[3] = {
        {eng_main, 0, 1, seed + 101, &stop, &fs, &commits, &conflicts},
        {eng_a,    1, 1, seed + 102, &stop, &fs, &commits, &conflicts},
        {eng_b,    2, 1, seed + 103, &stop, &fs, &commits, &conflicts},
    };
    S9CtrlArg ca = {eng_main, seed + 201, &stop, &fs, &ctrl_ops, &resets, &promotes};
    S9ReaderArg ra = {o, eng_main, seed + 301, &stop, &fs, &checks, &diffs};
    S9GcArg ga = {{eng_main, eng_a, eng_b}, seed + 401, &stop, &fs, &compacts, &sweeps};

    for (int i = 0; i < 3; i++) pthread_create(&wt[i], NULL, s9_writer_thread, &wa[i]);
    pthread_create(&ct, NULL, s9_ctrl_thread, &ca);
    pthread_create(&rt, NULL, s9_reader_thread, &ra);
    pthread_create(&gt, NULL, s9_gc_thread, &ga);

    double end_t = now_ms() + (double)dur * 1000.0;
    while (now_ms() < end_t && !atomic_load(&fs.failed)) {
        sleep_us(20000);
    }
    atomic_store(&stop, 1);

    for (int i = 0; i < 3; i++) pthread_join(wt[i], NULL);
    pthread_join(ct, NULL);
    pthread_join(rt, NULL);
    pthread_join(gt, NULL);

    /* Clear faults and verify complete recovery across every surviving branch & snapshot! */
    oracle_set_faults(o, 0, 0);

    if (atomic_load(&fs.failed)) {
        fprintf(stderr, "  FAIL: s9 invariant violated under chaos/faults: %s\n", fs.msg);
        ok = 0;
        goto cleanup;
    }

    if (db_engine_sync_remote(eng_main, NULL) != DB_OK ||
        db_engine_sync_remote(eng_a, NULL) != DB_OK ||
        db_engine_sync_remote(eng_b, NULL) != DB_OK) {
        fprintf(stderr, "  FAIL: s9 post-chaos sync_remote failed\n");
        ok = 0;
        goto cleanup;
    }

    /* Cold reopen every persistent ref and verify full SQL + BLOB + index invariants */
    if (!s9_verify_cold_ref(o, DB_REF_BRANCH, "main", err, sizeof(err)) ||
        !s9_verify_cold_ref(o, DB_REF_BRANCH, "br_a", err, sizeof(err)) ||
        !s9_verify_cold_ref(o, DB_REF_BRANCH, "br_b", err, sizeof(err)) ||
        !s9_verify_cold_ref(o, DB_REF_SNAPSHOT, "s0", err, sizeof(err))) {
        fprintf(stderr, "  FAIL: s9 post-chaos cold verify: %s\n", err);
        ok = 0;
        goto cleanup;
    }

    /* Flush any RAM deferred-gc segs on br_a and br_b into meta/registry before closing them */
    (void)db_engine_gc_objects(eng_a, 0, 0);
    (void)db_engine_gc_objects(eng_b, 0, 0);
    db_engine_close(eng_a); eng_a = NULL;
    db_engine_close(eng_b); eng_b = NULL;

    /* Delete all non-main branches and all snapshots, then compact main & sweep with grace=0! */
    S9NameList bl, sl;
    memset(&bl, 0, sizeof(bl));
    memset(&sl, 0, sizeof(sl));
    if (db_engine_branch_list(eng_main, s9_branch_list_cb, &bl) != DB_OK ||
        db_engine_snapshot_list(eng_main, s9_snap_list_cb, &sl) != DB_OK) {
        fprintf(stderr, "  FAIL: s9 final list failed\n");
        ok = 0;
        goto cleanup;
    }
    for (int i = 0; i < bl.count; i++) {
        if (strcmp(bl.names[i], "main") == 0) continue;
        if (db_engine_branch_delete(eng_main, bl.names[i]) != DB_OK) {
            fprintf(stderr, "  FAIL: s9 delete branch '%s' failed\n", bl.names[i]);
            ok = 0;
        }
    }
    for (int i = 0; i < sl.count; i++) {
        if (db_engine_snapshot_delete(eng_main, sl.names[i]) != DB_OK) {
            fprintf(stderr, "  FAIL: s9 delete snapshot '%s' failed\n", sl.names[i]);
            ok = 0;
        }
    }

    db_sweep_stats sw_final;
    memset(&sw_final, 0, sizeof(sw_final));
    if (ok) {
        if (db_engine_gc_objects(eng_main, 1, 0) < 0 ||
            db_engine_sweep_objects(eng_main, 0, &sw_final) != DB_OK) {
            fprintf(stderr, "  FAIL: s9 final compact/sweep failed\n");
            ok = 0;
        } else {
            /* Second sweep verifies idempotence & drains any trailing retired entries */
            db_sweep_stats sw2;
            (void)db_engine_sweep_objects(eng_main, 0, &sw2);
            sw_final.segs_deleted += sw2.segs_deleted;
            sw_final.heads_deleted += sw2.heads_deleted;
        }
    }

    OracleSnapshot os;
    oracle_snapshot(o, &os);
    uint64_t live_branch_heads = oracle_count_substr_keys(o, "/meta/heads/");
    uint64_t live_snap_heads   = oracle_count_substr_keys(o, "/meta/snaps/");

    if (os.total_seg_404 > 0) {
        fprintf(stderr, "  FAIL: s9 hit %" PRIu64 " seg 404s (%s)\n", os.total_seg_404, os.first_404_key);
        ok = 0;
    }
    if (ok && os.live_seg_count > 2) {
        fprintf(stderr, "  FAIL: s9 orphan segments leaked after final sweep: live_segs=%" PRIu64 " (want <= 2)"
                " [sw: br=%" PRIu64 " sn=%" PRIu64 " live=%" PRIu64 " del_s=%" PRIu64 " del_h=%" PRIu64
                " grace=%" PRIu64 " drop_live=%" PRIu64 " | rem_heads=%" PRIu64 " rem_snaps=%" PRIu64 "]\n",
                os.live_seg_count, sw_final.branches_scanned, sw_final.snapshots_scanned,
                sw_final.live_segs, sw_final.segs_deleted, sw_final.heads_deleted,
                sw_final.segs_kept_grace, sw_final.segs_dropped_live,
                live_branch_heads, live_snap_heads);
        oracle_dump_live_segs(o, "s9-leaked");
        ok = 0;
    }
    /* Double-fault (both registry CAS AND cleanup DELETE faulted) can leave at most a tiny bound;
     * with 3% faults, expect <= 2 orphan meta heads. */
    if (ok && (live_branch_heads + live_snap_heads) > 2) {
        fprintf(stderr, "  FAIL: s9 orphan meta heads leaked: heads=%" PRIu64 " snaps=%" PRIu64 "\n",
                live_branch_heads, live_snap_heads);
        ok = 0;
    }

    db_engine_close(eng_main); eng_main = NULL;
    if (ok && !s9_verify_cold_ref(o, DB_REF_BRANCH, "main", err, sizeof(err))) {
        fprintf(stderr, "  FAIL: s9 final cold verify main: %s\n", err);
        ok = 0;
    }

    if (ok) {
        printf("  PASS: commits=%" PRIu64 " ctrl=%" PRIu64 " resets=%" PRIu64 " promotes=%" PRIu64
               " checks=%" PRIu64 " diffs=%" PRIu64 " compacts=%" PRIu64 " faults=%" PRIu64
               " live_segs=%" PRIu64 " (peak=%" PRIu64 ") swept_segs=%" PRIu64 " swept_heads=%" PRIu64
               " rem_heads=%" PRIu64 " 404s=0\n",
               (uint64_t)atomic_load(&commits), (uint64_t)atomic_load(&ctrl_ops),
               (uint64_t)atomic_load(&resets), (uint64_t)atomic_load(&promotes),
               (uint64_t)atomic_load(&checks), (uint64_t)atomic_load(&diffs),
               (uint64_t)atomic_load(&compacts), os.injected_faults,
               os.live_seg_count, os.peak_seg_count,
               sw_final.segs_deleted, sw_final.heads_deleted,
               live_branch_heads + live_snap_heads);
    }

cleanup:
    if (eng_b) db_engine_close(eng_b);
    if (eng_a) db_engine_close(eng_a);
    if (eng_main) db_engine_close(eng_main);
    oracle_destroy(o);
    fail_destroy(&fs);
    return ok;
}

/* =========================================================================
 * Main Entrypoint
 * ========================================================================= */

int main(int argc, char **argv) {
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--seed") == 0 && i + 1 < argc) {
            g_base_seed = strtoull(argv[++i], NULL, 0);
        } else if (strcmp(argv[i], "--duration") == 0 && i + 1 < argc) {
            g_duration_sec = atoi(argv[++i]);
            if (g_duration_sec < 1) g_duration_sec = 1;
        } else if (strcmp(argv[i], "--quick") == 0) {
            g_quick = 1;
        } else if (strcmp(argv[i], "--scenario") == 0 && i + 1 < argc) {
            g_only_scenario = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--verbose") == 0) {
            g_verbose = 1;
        } else {
            fprintf(stderr, "Usage: %s [--seed N] [--duration SEC] [--quick] [--scenario 1..9] [--verbose]\n", argv[0]);
            return 2;
        }
    }

    printf("=== Object-Storage Concurrent & Segment-GC Fuzzer (seed=0x%" PRIx64 ", duration=%ds%s) ===\n",
           g_base_seed, g_duration_sec, g_quick ? ", quick" : "");

    typedef int (*ScenarioFn)(uint64_t);
    ScenarioFn fns[9] = {
        run_scenario_1,
        run_scenario_2,
        run_scenario_3,
        run_scenario_4,
        run_scenario_5,
        run_scenario_6,
        run_scenario_7,
        run_scenario_8,
        run_scenario_9,
    };

    for (int i = 0; i < 9; i++) {
        int id = i + 1;
        if (g_only_scenario && g_only_scenario != id) continue;
        double t0 = now_ms();
        int ok = fns[i](g_base_seed + (uint64_t)id * 0x10001ULL);
        double dt = now_ms() - t0;
        if (ok) {
            g_passed++;
            if (g_verbose) printf("  (Scenario %d took %.1f ms)\n", id, dt);
        } else {
            g_failed++;
            fprintf(stderr, "  >>> Scenario %d FAILED (%.1f ms, seed=0x%" PRIx64 ")\n",
                    id, dt, g_base_seed);
        }
    }

    printf("=== Summary: %d passed, %d failed (seed=0x%" PRIx64 ") ===\n",
           g_passed, g_failed, g_base_seed);
    return g_failed ? 1 : 0;
}
