/*
 * s3_store.c — Optional async S3 / object-storage backend for lang-maker MVCC SQLite.
 *
 * Implements:
 *   1. Built-in simulated-latency async in-memory object store (`db_object_store_mem_*`)
 *      with monotonic deadline min-heap timer thread for true parallel latency overlap
 *   2. Built-in async HTTP/1.1 S3 client (poll() reactor, up to 64 concurrent keep-alive
 *      non-blocking sockets, stale-socket retry), delegating SHA-256 / SigV4 / HTTP
 *      response & chunked parsing / URI parsing to 0-unsafe Z3-verified Bedrock
 *      (`sqlite/s3-crypto.rkt`, `sqlite/s3-http.rkt`)
 *   3. Optional dlopen() libcurl async HTTPS S3 client (curl_multi + HTTP/2 multiplexing)
 *   4. Engine-facing async handle (`sqlite_obj_*`) and sharded waiter registry,
 *      delegating ring cache, single-flight map, Tier-2 disk-cache LRU index, and
 *      adaptive sequential readahead to 0-unsafe Z3-verified Bedrock (`sqlite/s3-cache.rkt`)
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

#include "s3_store.h"

/* Verified 0-unsafe Bedrock S3 crypto, SigV4, HTTP/1.1, URI & Cache/Readahead
 * (exported from `sqlite/core_bridge.rkt` via `s3-crypto.rkt`, `s3-http.rkt` & `s3-cache.rkt`). */
typedef struct S3HttpRespParser S3HttpRespParser;
typedef struct S3UriParsed      S3UriParsed;
typedef struct S3StoreCache     S3StoreCache;

extern int32_t bedrock_s3_canonical_uri(
    const uint8_t *base_path, uint64_t bplen,
    const uint8_t *bucket,    uint64_t bklen,
    int32_t path_style,
    const uint8_t *key,       uint64_t klen,
    uint8_t *out,             uint64_t ocap,
    uint64_t *out_len);

extern int32_t bedrock_s3_sigv4_sign(
    const uint8_t *method,          uint64_t mlen,
    const uint8_t *canonical_uri,   uint64_t ulen,
    const uint8_t *canonical_query, uint64_t qlen,
    const uint8_t *host_hdr,        uint64_t hlen,
    const uint8_t *region,          uint64_t rlen,
    const uint8_t *access_key,      uint64_t aklen,
    const uint8_t *secret_key,      uint64_t sklen,
    const uint8_t *session_token,   uint64_t stlen,
    const uint8_t *range_hdr,       uint64_t rglen,
    const uint8_t *if_match,        uint64_t imlen,
    const uint8_t *if_none_match,   uint64_t inmlen,
    const uint8_t *body,            uint64_t blen,
    const uint8_t *amz_date,        uint64_t dlen,
    uint8_t *out_payload_hex,       uint64_t phcap,
    uint8_t *out_auth,              uint64_t acap);

extern S3HttpRespParser *bedrock_s3_http_resp_new(void);
extern void     bedrock_s3_http_resp_free(S3HttpRespParser *p);
extern void     bedrock_s3_http_resp_reset(S3HttpRespParser *p);
extern int32_t  bedrock_s3_http_resp_feed(S3HttpRespParser *p, const uint8_t *data, uint64_t len);
extern int64_t  bedrock_s3_http_resp_status(const S3HttpRespParser *p);
extern int32_t  bedrock_s3_http_resp_conn_close(const S3HttpRespParser *p);
extern uint64_t bedrock_s3_http_resp_body_len(const S3HttpRespParser *p);
extern uint64_t bedrock_s3_http_resp_copy_body(const S3HttpRespParser *p, uint8_t *dst, uint64_t cap);
extern uint64_t bedrock_s3_http_resp_etag_len(const S3HttpRespParser *p);
extern uint64_t bedrock_s3_http_resp_copy_etag(const S3HttpRespParser *p, uint8_t *dst, uint64_t cap);
extern int32_t  bedrock_s3_http_resp_is_pristine(const S3HttpRespParser *p);
extern int32_t  bedrock_s3_http_resp_eof_complete(const S3HttpRespParser *p);
extern uint64_t bedrock_s3_http_resp_retry_after_ms(const S3HttpRespParser *p);

extern int32_t bedrock_s3_parse_endpoint_url(
    const uint8_t *url, uint64_t len,
    int32_t *out_is_https,
    uint8_t *out_host, uint64_t hcap,
    int32_t *out_port,
    uint8_t *out_base_path, uint64_t bpcap);

extern void bedrock_s3_parse_uri_sync_policy(
    const uint8_t *uri, uint64_t len,
    uint32_t *out_sync_ms, uint32_t *out_max_stale_ms);

extern void bedrock_s3_parse_uri_commit_policy(
    const uint8_t *uri, uint64_t len,
    uint32_t *out_linger_ms, uint32_t *out_flush_ms, uint32_t *out_flush_max_commits);

extern S3UriParsed *bedrock_s3_uri_parse(const uint8_t *uri, uint64_t len);
extern void         bedrock_s3_uri_free(S3UriParsed *u);
extern int32_t      bedrock_s3_uri_ok(const S3UriParsed *u);
extern int32_t      bedrock_s3_uri_is_mem(const S3UriParsed *u);
extern uint64_t     bedrock_s3_uri_copy_field(const S3UriParsed *u, int32_t field_id,
                                              uint8_t *dst, uint64_t cap);
extern void         bedrock_s3_uri_numbers(const S3UriParsed *u,
                                           uint64_t *out_cache_mb, uint64_t *out_chunk_pages,
                                           int32_t *out_ps_set, int32_t *out_ps,
                                           int32_t *out_has_lat, uint64_t *out_lat_us);

extern S3StoreCache *bedrock_s3_cache_new(uint64_t chunk_pages, uint64_t disk_budget_bytes);
extern void          bedrock_s3_cache_free(S3StoreCache *c);
extern int32_t       bedrock_s3_cache_ring_contains(const S3StoreCache *c,
                                                    uint64_t seg_id, uint64_t chunk_idx);
extern int64_t       bedrock_s3_cache_ring_get_page(S3StoreCache *c,
                                                    uint64_t seg_id, uint64_t chunk_idx,
                                                    uint64_t chunk_start_page, uint64_t page_idx,
                                                    uint8_t *out_buf, uint64_t ocap);
extern void          bedrock_s3_cache_ring_put(S3StoreCache *c,
                                               uint64_t seg_id, uint64_t chunk_idx,
                                               const uint8_t *data, uint64_t dlen);
extern void          bedrock_s3_cache_ring_evict_seg(S3StoreCache *c, uint64_t seg_id);
extern uint64_t      bedrock_s3_cache_sf_find(const S3StoreCache *c,
                                              uint64_t seg_id, uint64_t chunk_idx);
extern void          bedrock_s3_cache_sf_insert(S3StoreCache *c,
                                                uint64_t seg_id, uint64_t chunk_idx,
                                                uint64_t req_tag);
extern void          bedrock_s3_cache_sf_remove_if(S3StoreCache *c,
                                                   uint64_t seg_id, uint64_t chunk_idx,
                                                   uint64_t expected_tag);
extern void          bedrock_s3_cache_disk_touch(S3StoreCache *c,
                                                 const uint8_t *fname, uint64_t flen);
extern uint64_t      bedrock_s3_cache_disk_record_and_evict(S3StoreCache *c,
                                                            const uint8_t *fname, uint64_t flen,
                                                            uint64_t size);
extern uint64_t      bedrock_s3_cache_disk_pop_evicted(S3StoreCache *c,
                                                       uint8_t *dst, uint64_t cap);
extern void          bedrock_s3_cache_ra_note_eof(S3StoreCache *c,
                                                  uint64_t seg_id, uint64_t max_chunk);
extern uint64_t      bedrock_s3_cache_ra_plan(S3StoreCache *c,
                                              uint64_t seg_id, uint64_t chunk_idx,
                                              uint64_t in_flight_ops,
                                              uint64_t *out_chunks, uint64_t cap);

#include <ctype.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

/* =========================================================================
 * Constants
 * ========================================================================= */

#define OBJ_PAGE_SIZE         4096ULL
#define OBJ_DEFAULT_CHUNKPAGES 16ULL
#define OBJ_MAX_CHUNKPAGES    256ULL
#define OBJ_REQ_SHARDS        64U
#define OBJ_REQ_SHARD_BUCKETS 64U
#define OBJ_MAX_ETAG_LEN      255U
#define OBJ_RA_MAX_WINDOW     12U

#define HTTP_MAX_CONNS              64U
#define HTTP_IDLE_TIMEOUT_NS        (30ULL * 1000000000ULL)
#define HTTP_REQ_TIMEOUT_NS         (60ULL * 1000000000ULL)
#define HTTP_MAX_HEADER_BYTES       (64U * 1024U)
#define HTTP_THROTTLE_MAX_RETRIES   6U
#define HTTP_THROTTLE_BASE_MS       50ULL
#define HTTP_THROTTLE_MAX_MS        2000ULL
#define HTTP_THROTTLE_RETRY_AFTER_CAP 5000ULL

/* =========================================================================
 * 1. Portable Time, Condvar, String, Buffer & Filesystem Helpers
 * ========================================================================= */

static uint64_t s3_mono_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int s3_cond_init_mono(pthread_cond_t *cv) {
#if defined(__APPLE__)
    return pthread_cond_init(cv, NULL);
#else
    pthread_condattr_t attr;
    if (pthread_condattr_init(&attr) != 0) return -1;
    int rc = pthread_condattr_setclock(&attr, CLOCK_MONOTONIC);
    if (rc == 0) {
        rc = pthread_cond_init(cv, &attr);
    }
    pthread_condattr_destroy(&attr);
    return rc;
#endif
}

static int s3_cond_timedwait_mono(pthread_cond_t *cv, pthread_mutex_t *mu, uint64_t deadline_ns) {
#if defined(__APPLE__)
    uint64_t now = s3_mono_ns();
    if (deadline_ns <= now) return ETIMEDOUT;
    uint64_t diff = deadline_ns - now;
    struct timespec rel;
    rel.tv_sec = (time_t)(diff / 1000000000ULL);
    rel.tv_nsec = (long)(diff % 1000000000ULL);
    return pthread_cond_timedwait_relative_np(cv, mu, &rel);
#else
    struct timespec abs_ts;
    abs_ts.tv_sec = (time_t)(deadline_ns / 1000000000ULL);
    abs_ts.tv_nsec = (long)(deadline_ns % 1000000000ULL);
    return pthread_cond_timedwait(cv, mu, &abs_ts);
#endif
}

static inline char s3_tolower(char c) {
    return (c >= 'A' && c <= 'Z') ? (char)(c + ('a' - 'A')) : c;
}

static int s3_strncasecmp(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        unsigned char ca = (unsigned char)s3_tolower(a[i]);
        unsigned char cb = (unsigned char)s3_tolower(b[i]);
        if (ca != cb) return (int)ca - (int)cb;
        if (ca == '\0') return 0;
    }
    return 0;
}

static uint64_t s3_fnv1a_64(const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < len; i++) {
        h ^= (uint64_t)p[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static char *s3_strdup_n(const char *s, size_t n) {
    char *out = (char *)malloc(n + 1);
    if (!out) return NULL;
    if (n > 0 && s) memcpy(out, s, n);
    out[n] = '\0';
    return out;
}

/* Dynamic byte buffer */
typedef struct S3Buf {
    uint8_t *data;
    size_t   len;
    size_t   cap;
} S3Buf;

static void s3_buf_init(S3Buf *b) {
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
}

static void s3_buf_free(S3Buf *b) {
    free(b->data);
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
}

static int s3_buf_reserve(S3Buf *b, size_t need) {
    if (need <= b->cap) return 0;
    size_t ncap = b->cap ? b->cap : 256;
    while (ncap < need) {
        if (ncap > SIZE_MAX / 2) {
            ncap = need;
            break;
        }
        ncap *= 2;
    }
    uint8_t *nd = (uint8_t *)realloc(b->data, ncap);
    if (!nd) return -1;
    b->data = nd;
    b->cap = ncap;
    return 0;
}

static int s3_buf_append(S3Buf *b, const void *src, size_t n) {
    if (n == 0) return 0;
    if (b->len > SIZE_MAX - n - 1) return -1;
    if (s3_buf_reserve(b, b->len + n + 1) != 0) return -1;
    memcpy(b->data + b->len, src, n);
    b->len += n;
    b->data[b->len] = '\0';
    return 0;
}

static int s3_buf_append_str(S3Buf *b, const char *s) {
    return s ? s3_buf_append(b, s, strlen(s)) : 0;
}

static int s3_buf_append_char(S3Buf *b, char c) {
    return s3_buf_append(b, &c, 1);
}

static int s3_mkdir_p(const char *path) {
    if (!path || path[0] == '\0') return -1;
    size_t len = strlen(path);
    char *tmp = s3_strdup_n(path, len);
    if (!tmp) return -1;
    while (len > 1 && tmp[len - 1] == '/') {
        tmp[--len] = '\0';
    }
    for (size_t i = 1; i < len; i++) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            if (mkdir(tmp, 0755) != 0 && errno != EEXIST) {
                free(tmp);
                return -1;
            }
            tmp[i] = '/';
        }
    }
    if (mkdir(tmp, 0755) != 0 && errno != EEXIST) {
        free(tmp);
        return -1;
    }
    free(tmp);
    return 0;
}

static int s3_set_nonblock(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) return -1;
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

static void s3_set_cloexec(int fd) {
    int flags = fcntl(fd, F_GETFD, 0);
    if (flags >= 0) {
        (void)fcntl(fd, F_SETFD, flags | FD_CLOEXEC);
    }
}

/* =========================================================================
 * 2. AWS Signature V4 Adapter -> Verified 0-Unsafe Bedrock (`s3-crypto.rkt`)
 * ========================================================================= */

typedef struct S3SigV4Input {
    const char    *method;
    const char    *canonical_uri;
    const char    *canonical_query;
    const char    *host_hdr;
    const char    *region;
    const char    *access_key;
    const char    *secret_key;
    const char    *session_token;
    const char    *range_hdr;       /* optional, e.g. "bytes=0-65535" */
    const char    *if_match;        /* optional */
    const char    *if_none_match;   /* optional, e.g. "*" or "\"etag\"" */
    const uint8_t *body;
    size_t         body_len;
    const char    *amz_date_override; /* optional YYYYMMDDTHHMMSSZ for tests */
} S3SigV4Input;

typedef struct S3SigV4Output {
    char amz_date[32];
    char payload_hash[65];
    char auth_header[1024];
    int  has_auth;
} S3SigV4Output;

static inline const uint8_t *s3_nonnull_bytes(const void *p) {
    static const uint8_t empty = 0;
    return p ? (const uint8_t *)p : &empty;
}

static int s3_sigv4_sign(const S3SigV4Input *in, S3SigV4Output *out) {
    memset(out, 0, sizeof(*out));

    if (in->amz_date_override && strlen(in->amz_date_override) >= 16) {
        snprintf(out->amz_date, sizeof(out->amz_date), "%.16s", in->amz_date_override);
    } else {
        time_t now = time(NULL);
        struct tm gmt;
        gmtime_r(&now, &gmt);
        snprintf(out->amz_date, sizeof(out->amz_date), "%04d%02d%02dT%02d%02d%02dZ",
                 gmt.tm_year + 1900, gmt.tm_mon + 1, gmt.tm_mday,
                 gmt.tm_hour, gmt.tm_min, gmt.tm_sec);
    }

    int32_t rc = bedrock_s3_sigv4_sign(
        s3_nonnull_bytes(in->method),          in->method ? (uint64_t)strlen(in->method) : 0,
        s3_nonnull_bytes(in->canonical_uri),   in->canonical_uri ? (uint64_t)strlen(in->canonical_uri) : 0,
        s3_nonnull_bytes(in->canonical_query), in->canonical_query ? (uint64_t)strlen(in->canonical_query) : 0,
        s3_nonnull_bytes(in->host_hdr),        in->host_hdr ? (uint64_t)strlen(in->host_hdr) : 0,
        s3_nonnull_bytes(in->region),          in->region ? (uint64_t)strlen(in->region) : 0,
        s3_nonnull_bytes(in->access_key),      in->access_key ? (uint64_t)strlen(in->access_key) : 0,
        s3_nonnull_bytes(in->secret_key),      in->secret_key ? (uint64_t)strlen(in->secret_key) : 0,
        s3_nonnull_bytes(in->session_token),   in->session_token ? (uint64_t)strlen(in->session_token) : 0,
        s3_nonnull_bytes(in->range_hdr),       in->range_hdr ? (uint64_t)strlen(in->range_hdr) : 0,
        s3_nonnull_bytes(in->if_match),        in->if_match ? (uint64_t)strlen(in->if_match) : 0,
        s3_nonnull_bytes(in->if_none_match),   in->if_none_match ? (uint64_t)strlen(in->if_none_match) : 0,
        s3_nonnull_bytes(in->body),            (uint64_t)in->body_len,
        (const uint8_t *)out->amz_date,        (uint64_t)strlen(out->amz_date),
        (uint8_t *)out->payload_hash,          (uint64_t)sizeof(out->payload_hash),
        (uint8_t *)out->auth_header,           (uint64_t)sizeof(out->auth_header));
    if (rc < 0) return -1;
    out->has_auth = (rc > 0) ? 1 : 0;
    return 0;
}

/* =========================================================================
 * 3. Built-in Async Simulated-Latency In-Memory Object Store
 * ========================================================================= */

typedef enum MemOpKind {
    MEM_OP_GET_RANGE = 0,
    MEM_OP_GET_HEAD  = 1,
    MEM_OP_PUT       = 2,
    MEM_OP_PUT_CAS   = 3,
    MEM_OP_DELETE    = 4
} MemOpKind;

typedef struct MemObject {
    char             *key;
    size_t            key_len;
    uint8_t          *data;
    uint64_t          len;
    char              etag[32];
    uint64_t          etag_len;
    struct MemObject *next;
} MemObject;

typedef struct MemOp {
    MemOpKind          kind;
    uint64_t           deadline_ns;
    uint64_t           submit_seq;
    char              *key;
    size_t             key_len;
    uint64_t           offset;
    uint64_t           length;
    uint8_t           *data;
    uint64_t           data_len;
    char              *if_match_etag;
    uint64_t           if_match_len;
    char              *if_none_match_etag;
    uint64_t           if_none_match_len;
    db_obj_complete_cb cb;
    void              *cb_ctx;
} MemOp;

typedef struct MemExecResult {
    int                status;
    uint8_t           *data;
    uint64_t           len;
    char               etag[32];
    uint64_t           etag_len;
    db_obj_complete_cb cb;
    void              *cb_ctx;
} MemExecResult;

typedef struct MemStore {
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    pthread_t       thread;
    int             thread_started;
    int             stop;

    uint64_t        refcount;
    uint64_t        latency_us;
    int64_t         fail_after;
    uint64_t        next_etag_seq;
    uint64_t        next_submit_seq;

    db_obj_mem_stats stats;

    /* Chained hash table for objects */
    MemObject     **buckets;
    size_t          bucket_count;
    size_t          obj_count;

    /* Binary min-heap ordered by (deadline_ns, submit_seq) */
    MemOp         **heap;
    size_t          heap_len;
    size_t          heap_cap;
} MemStore;

static void mem_op_free(MemOp *op) {
    if (!op) return;
    free(op->key);
    free(op->data);
    free(op->if_match_etag);
    free(op->if_none_match_etag);
    free(op);
}

static inline int mem_op_less(const MemOp *a, const MemOp *b) {
    if (a->deadline_ns != b->deadline_ns) return a->deadline_ns < b->deadline_ns;
    return a->submit_seq < b->submit_seq;
}

static int mem_heap_push_locked(MemStore *m, MemOp *op) {
    if (m->heap_len == m->heap_cap) {
        size_t ncap = m->heap_cap ? m->heap_cap * 2 : 64;
        MemOp **nh = (MemOp **)realloc(m->heap, ncap * sizeof(MemOp *));
        if (!nh) return -1;
        m->heap = nh;
        m->heap_cap = ncap;
    }
    size_t idx = m->heap_len++;
    m->heap[idx] = op;
    while (idx > 0) {
        size_t parent = (idx - 1) / 2;
        if (!mem_op_less(m->heap[idx], m->heap[parent])) break;
        MemOp *tmp = m->heap[parent];
        m->heap[parent] = m->heap[idx];
        m->heap[idx] = tmp;
        idx = parent;
    }
    return 0;
}

static MemOp *mem_heap_pop_locked(MemStore *m) {
    if (m->heap_len == 0) return NULL;
    MemOp *top = m->heap[0];
    m->heap_len--;
    if (m->heap_len > 0) {
        m->heap[0] = m->heap[m->heap_len];
        size_t idx = 0;
        for (;;) {
            size_t left = idx * 2 + 1;
            size_t right = idx * 2 + 2;
            size_t smallest = idx;
            if (left < m->heap_len && mem_op_less(m->heap[left], m->heap[smallest])) {
                smallest = left;
            }
            if (right < m->heap_len && mem_op_less(m->heap[right], m->heap[smallest])) {
                smallest = right;
            }
            if (smallest == idx) break;
            MemOp *tmp = m->heap[idx];
            m->heap[idx] = m->heap[smallest];
            m->heap[smallest] = tmp;
            idx = smallest;
        }
    }
    return top;
}

static int mem_table_rehash_locked(MemStore *m, size_t new_buckets) {
    MemObject **nb = (MemObject **)calloc(new_buckets, sizeof(MemObject *));
    if (!nb) return -1;
    for (size_t i = 0; i < m->bucket_count; i++) {
        MemObject *cur = m->buckets[i];
        while (cur) {
            MemObject *nxt = cur->next;
            size_t b = (size_t)(s3_fnv1a_64(cur->key, cur->key_len) & (new_buckets - 1));
            cur->next = nb[b];
            nb[b] = cur;
            cur = nxt;
        }
    }
    free(m->buckets);
    m->buckets = nb;
    m->bucket_count = new_buckets;
    return 0;
}

static MemObject *mem_find_locked(MemStore *m, const char *key, size_t key_len, size_t *out_bucket) {
    size_t b = (size_t)(s3_fnv1a_64(key, key_len) & (m->bucket_count - 1));
    if (out_bucket) *out_bucket = b;
    for (MemObject *cur = m->buckets[b]; cur; cur = cur->next) {
        if (cur->key_len == key_len && memcmp(cur->key, key, key_len) == 0) {
            return cur;
        }
    }
    return NULL;
}

static int mem_consume_fault_locked(MemStore *m) {
    if (m->fail_after < 0) return 0;
    if (m->fail_after == 0) return 1;
    m->fail_after--;
    return 0;
}

static void mem_exec_op_locked(MemStore *m, MemOp *op, MemExecResult *res) {
    memset(res, 0, sizeof(*res));
    res->cb = op->cb;
    res->cb_ctx = op->cb_ctx;

    if (m->stats.active_in_flight > 0) {
        m->stats.active_in_flight--;
    }

    if (mem_consume_fault_locked(m)) {
        res->status = DB_OBJ_ERR;
        return;
    }

    size_t b = 0;
    MemObject *obj = mem_find_locked(m, op->key, op->key_len, &b);

    switch (op->kind) {
    case MEM_OP_GET_RANGE: {
        m->stats.gets++;
        if (!obj) {
            res->status = DB_OBJ_NOT_FOUND;
            return;
        }
        res->status = DB_OBJ_OK;
        memcpy(res->etag, obj->etag, (size_t)obj->etag_len + 1);
        res->etag_len = obj->etag_len;
        if (op->offset >= obj->len || op->length == 0) {
            res->data = NULL;
            res->len = 0;
            return;
        }
        uint64_t avail = obj->len - op->offset;
        uint64_t take = op->length < avail ? op->length : avail;
        uint8_t *copy = (uint8_t *)malloc((size_t)(take ? take : 1));
        if (!copy) {
            res->status = DB_OBJ_ERR;
            return;
        }
        if (take > 0) memcpy(copy, obj->data + op->offset, (size_t)take);
        res->data = copy;
        res->len = take;
        m->stats.bytes_read += take;
        return;
    }

    case MEM_OP_GET_HEAD: {
        m->stats.gets++;
        if (!obj) {
            res->status = DB_OBJ_NOT_FOUND;
            return;
        }
        if (op->if_none_match_etag && op->if_none_match_len > 0 &&
            obj->etag_len == op->if_none_match_len &&
            memcmp(obj->etag, op->if_none_match_etag, (size_t)obj->etag_len) == 0) {
            res->status = DB_OBJ_NOT_MODIFIED;
            memcpy(res->etag, obj->etag, (size_t)obj->etag_len + 1);
            res->etag_len = obj->etag_len;
            return;
        }
        res->status = DB_OBJ_OK;
        memcpy(res->etag, obj->etag, (size_t)obj->etag_len + 1);
        res->etag_len = obj->etag_len;
        if (obj->len > 0) {
            uint8_t *copy = (uint8_t *)malloc((size_t)obj->len);
            if (!copy) {
                res->status = DB_OBJ_ERR;
                return;
            }
            memcpy(copy, obj->data, (size_t)obj->len);
            res->data = copy;
            res->len = obj->len;
            m->stats.bytes_read += obj->len;
        }
        return;
    }

    case MEM_OP_PUT: {
        m->stats.puts++;
        uint8_t *ndata = NULL;
        if (op->data_len > 0) {
            ndata = (uint8_t *)malloc((size_t)op->data_len);
            if (!ndata) {
                res->status = DB_OBJ_ERR;
                return;
            }
            memcpy(ndata, op->data, (size_t)op->data_len);
        }
        uint64_t seq = ++m->next_etag_seq;
        char etag_buf[32];
        int elen = snprintf(etag_buf, sizeof(etag_buf), "e%llu", (unsigned long long)seq);

        if (obj) {
            free(obj->data);
            obj->data = ndata;
            obj->len = op->data_len;
            memcpy(obj->etag, etag_buf, (size_t)elen + 1);
            obj->etag_len = (uint64_t)elen;
        } else {
            MemObject *nobj = (MemObject *)calloc(1, sizeof(MemObject));
            if (!nobj) {
                free(ndata);
                res->status = DB_OBJ_ERR;
                return;
            }
            nobj->key = s3_strdup_n(op->key, op->key_len);
            if (!nobj->key) {
                free(ndata);
                free(nobj);
                res->status = DB_OBJ_ERR;
                return;
            }
            nobj->key_len = op->key_len;
            nobj->data = ndata;
            nobj->len = op->data_len;
            memcpy(nobj->etag, etag_buf, (size_t)elen + 1);
            nobj->etag_len = (uint64_t)elen;
            nobj->next = m->buckets[b];
            m->buckets[b] = nobj;
            m->obj_count++;
            if (m->obj_count > m->bucket_count * 2) {
                (void)mem_table_rehash_locked(m, m->bucket_count * 2);
            }
        }
        m->stats.bytes_written += op->data_len;
        res->status = DB_OBJ_OK;
        memcpy(res->etag, etag_buf, (size_t)elen + 1);
        res->etag_len = (uint64_t)elen;
        return;
    }

    case MEM_OP_PUT_CAS: {
        m->stats.cas_puts++;
        if (op->if_match_etag == NULL || op->if_match_len == 0) {
            /* If-None-Match: * => must not exist */
            if (obj != NULL) {
                m->stats.cas_conflicts++;
                res->status = DB_OBJ_CAS_CONFLICT;
                return;
            }
        } else {
            /* If-Match: <etag> => must exist and match exactly */
            if (obj == NULL ||
                obj->etag_len != op->if_match_len ||
                memcmp(obj->etag, op->if_match_etag, (size_t)op->if_match_len) != 0) {
                m->stats.cas_conflicts++;
                res->status = DB_OBJ_CAS_CONFLICT;
                return;
            }
        }

        uint8_t *ndata = NULL;
        if (op->data_len > 0) {
            ndata = (uint8_t *)malloc((size_t)op->data_len);
            if (!ndata) {
                res->status = DB_OBJ_ERR;
                return;
            }
            memcpy(ndata, op->data, (size_t)op->data_len);
        }
        uint64_t seq = ++m->next_etag_seq;
        char etag_buf[32];
        int elen = snprintf(etag_buf, sizeof(etag_buf), "e%llu", (unsigned long long)seq);

        if (obj) {
            free(obj->data);
            obj->data = ndata;
            obj->len = op->data_len;
            memcpy(obj->etag, etag_buf, (size_t)elen + 1);
            obj->etag_len = (uint64_t)elen;
        } else {
            MemObject *nobj = (MemObject *)calloc(1, sizeof(MemObject));
            if (!nobj) {
                free(ndata);
                res->status = DB_OBJ_ERR;
                return;
            }
            nobj->key = s3_strdup_n(op->key, op->key_len);
            if (!nobj->key) {
                free(ndata);
                free(nobj);
                res->status = DB_OBJ_ERR;
                return;
            }
            nobj->key_len = op->key_len;
            nobj->data = ndata;
            nobj->len = op->data_len;
            memcpy(nobj->etag, etag_buf, (size_t)elen + 1);
            nobj->etag_len = (uint64_t)elen;
            nobj->next = m->buckets[b];
            m->buckets[b] = nobj;
            m->obj_count++;
            if (m->obj_count > m->bucket_count * 2) {
                (void)mem_table_rehash_locked(m, m->bucket_count * 2);
            }
        }
        m->stats.bytes_written += op->data_len;
        res->status = DB_OBJ_OK;
        memcpy(res->etag, etag_buf, (size_t)elen + 1);
        res->etag_len = (uint64_t)elen;
        return;
    }

    case MEM_OP_DELETE: {
        m->stats.deletes++;
        MemObject **pp = &m->buckets[b];
        while (*pp) {
            MemObject *cur = *pp;
            if (cur->key_len == op->key_len && memcmp(cur->key, op->key, op->key_len) == 0) {
                *pp = cur->next;
                free(cur->key);
                free(cur->data);
                free(cur);
                m->obj_count--;
                break;
            }
            pp = &cur->next;
        }
        res->status = DB_OBJ_OK;
        return;
    }
    }
}

static void *mem_timer_thread(void *arg) {
    MemStore *m = (MemStore *)arg;
    MemExecResult *batch = NULL;
    size_t batch_cap = 0;

    pthread_mutex_lock(&m->mu);
    for (;;) {
        while (!m->stop && m->heap_len == 0) {
            pthread_cond_wait(&m->cv, &m->mu);
        }
        if (m->stop) break;

        uint64_t now = s3_mono_ns();
        uint64_t earliest = m->heap[0]->deadline_ns;
        if (earliest > now) {
            (void)s3_cond_timedwait_mono(&m->cv, &m->mu, earliest);
            continue;
        }

        size_t batch_len = 0;
        while (m->heap_len > 0 && m->heap[0]->deadline_ns <= now) {
            if (batch_len == batch_cap) {
                size_t ncap = batch_cap ? batch_cap * 2 : 64;
                MemExecResult *nb = (MemExecResult *)realloc(batch, ncap * sizeof(MemExecResult));
                if (!nb) break;
                batch = nb;
                batch_cap = ncap;
            }
            MemOp *op = mem_heap_pop_locked(m);
            mem_exec_op_locked(m, op, &batch[batch_len++]);
            mem_op_free(op);
        }

        pthread_mutex_unlock(&m->mu);
        for (size_t i = 0; i < batch_len; i++) {
            MemExecResult *r = &batch[i];
            if (r->cb) {
                r->cb(r->cb_ctx, r->status, r->data, r->len,
                      r->etag_len ? r->etag : NULL, r->etag_len);
            }
            free(r->data);
        }
        pthread_mutex_lock(&m->mu);
    }
    pthread_mutex_unlock(&m->mu);
    free(batch);
    return NULL;
}

static int mem_submit_op(MemStore *m, MemOp *op) {
    if (!m || !op) {
        mem_op_free(op);
        return DB_OBJ_ERR;
    }

    pthread_mutex_lock(&m->mu);
    if (m->stop) {
        pthread_mutex_unlock(&m->mu);
        mem_op_free(op);
        return DB_OBJ_ERR;
    }

    m->stats.active_in_flight++;
    if (m->stats.active_in_flight > m->stats.peak_in_flight) {
        m->stats.peak_in_flight = m->stats.active_in_flight;
    }

    /* Direct execution fast path when latency_us == 0 and no queued delayed ops */
    if (m->latency_us == 0 && m->heap_len == 0) {
        MemExecResult res;
        mem_exec_op_locked(m, op, &res);
        pthread_mutex_unlock(&m->mu);
        mem_op_free(op);
        if (res.cb) {
            res.cb(res.cb_ctx, res.status, res.data, res.len,
                   res.etag_len ? res.etag : NULL, res.etag_len);
        }
        free(res.data);
        return DB_OBJ_OK;
    }

    if (!m->thread_started) {
        if (pthread_create(&m->thread, NULL, mem_timer_thread, m) != 0) {
            m->stats.active_in_flight--;
            pthread_mutex_unlock(&m->mu);
            mem_op_free(op);
            return DB_OBJ_ERR;
        }
        m->thread_started = 1;
    }

    op->deadline_ns = s3_mono_ns() + m->latency_us * 1000ULL;
    op->submit_seq = ++m->next_submit_seq;
    uint64_t prev_earliest = (m->heap_len > 0) ? m->heap[0]->deadline_ns : UINT64_MAX;
    if (mem_heap_push_locked(m, op) != 0) {
        m->stats.active_in_flight--;
        pthread_mutex_unlock(&m->mu);
        mem_op_free(op);
        return DB_OBJ_ERR;
    }
    if (op->deadline_ns < prev_earliest) {
        pthread_cond_signal(&m->cv);
    }
    pthread_mutex_unlock(&m->mu);
    return DB_OBJ_OK;
}

static MemOp *mem_op_alloc(MemOpKind kind, const char *key,
                           db_obj_complete_cb cb, void *cb_ctx) {
    if (!key) return NULL;
    MemOp *op = (MemOp *)calloc(1, sizeof(MemOp));
    if (!op) return NULL;
    op->kind = kind;
    op->key_len = strlen(key);
    op->key = s3_strdup_n(key, op->key_len);
    if (!op->key) {
        free(op);
        return NULL;
    }
    op->cb = cb;
    op->cb_ctx = cb_ctx;
    return op;
}

static int mem_get_range_async(void *ctx, const char *key, uint64_t offset, uint64_t length,
                               db_obj_complete_cb cb, void *cb_ctx) {
    MemOp *op = mem_op_alloc(MEM_OP_GET_RANGE, key, cb, cb_ctx);
    if (!op) return DB_OBJ_ERR;
    op->offset = offset;
    op->length = length;
    return mem_submit_op((MemStore *)ctx, op);
}

static int mem_get_head_async(void *ctx, const char *key,
                              db_obj_complete_cb cb, void *cb_ctx) {
    MemOp *op = mem_op_alloc(MEM_OP_GET_HEAD, key, cb, cb_ctx);
    if (!op) return DB_OBJ_ERR;
    return mem_submit_op((MemStore *)ctx, op);
}

static int mem_get_head_if_none_match_async(void *ctx, const char *key,
                                            const char *if_none_match_etag, uint64_t etag_len,
                                            db_obj_complete_cb cb, void *cb_ctx) {
    MemOp *op = mem_op_alloc(MEM_OP_GET_HEAD, key, cb, cb_ctx);
    if (!op) return DB_OBJ_ERR;
    if (if_none_match_etag && etag_len > 0) {
        op->if_none_match_etag = s3_strdup_n(if_none_match_etag, (size_t)etag_len);
        if (!op->if_none_match_etag) {
            mem_op_free(op);
            return DB_OBJ_ERR;
        }
        op->if_none_match_len = etag_len;
    }
    return mem_submit_op((MemStore *)ctx, op);
}

static int mem_put_async(void *ctx, const char *key, const uint8_t *data, uint64_t len,
                         db_obj_complete_cb cb, void *cb_ctx) {
    MemOp *op = mem_op_alloc(MEM_OP_PUT, key, cb, cb_ctx);
    if (!op) return DB_OBJ_ERR;
    if (len > 0) {
        if (!data) {
            mem_op_free(op);
            return DB_OBJ_ERR;
        }
        op->data = (uint8_t *)malloc((size_t)len);
        if (!op->data) {
            mem_op_free(op);
            return DB_OBJ_ERR;
        }
        memcpy(op->data, data, (size_t)len);
        op->data_len = len;
    }
    return mem_submit_op((MemStore *)ctx, op);
}

static int mem_put_cas_async(void *ctx, const char *key,
                             const char *if_match_etag, uint64_t etag_len,
                             const uint8_t *data, uint64_t len,
                             db_obj_complete_cb cb, void *cb_ctx) {
    MemOp *op = mem_op_alloc(MEM_OP_PUT_CAS, key, cb, cb_ctx);
    if (!op) return DB_OBJ_ERR;
    if (if_match_etag && etag_len > 0) {
        op->if_match_etag = s3_strdup_n(if_match_etag, (size_t)etag_len);
        if (!op->if_match_etag) {
            mem_op_free(op);
            return DB_OBJ_ERR;
        }
        op->if_match_len = etag_len;
    }
    if (len > 0) {
        if (!data) {
            mem_op_free(op);
            return DB_OBJ_ERR;
        }
        op->data = (uint8_t *)malloc((size_t)len);
        if (!op->data) {
            mem_op_free(op);
            return DB_OBJ_ERR;
        }
        memcpy(op->data, data, (size_t)len);
        op->data_len = len;
    }
    return mem_submit_op((MemStore *)ctx, op);
}

static int mem_delete_async(void *ctx, const char *key,
                            db_obj_complete_cb cb, void *cb_ctx) {
    MemOp *op = mem_op_alloc(MEM_OP_DELETE, key, cb, cb_ctx);
    if (!op) return DB_OBJ_ERR;
    return mem_submit_op((MemStore *)ctx, op);
}

static const db_object_store_ops g_mem_store_ops = {
    .get_range_async              = mem_get_range_async,
    .get_head_async               = mem_get_head_async,
    .put_async                    = mem_put_async,
    .put_cas_async                = mem_put_cas_async,
    .delete_async                 = mem_delete_async,
    .destroy                      = db_object_store_mem_destroy,
    .get_head_if_none_match_async = mem_get_head_if_none_match_async
};

void *db_object_store_mem_create(uint64_t latency_us, const db_object_store_ops **out_ops) {
    MemStore *m = (MemStore *)calloc(1, sizeof(MemStore));
    if (!m) return NULL;
    if (pthread_mutex_init(&m->mu, NULL) != 0) {
        free(m);
        return NULL;
    }
    if (s3_cond_init_mono(&m->cv) != 0) {
        pthread_mutex_destroy(&m->mu);
        free(m);
        return NULL;
    }
    m->bucket_count = 256;
    m->buckets = (MemObject **)calloc(m->bucket_count, sizeof(MemObject *));
    if (!m->buckets) {
        pthread_cond_destroy(&m->cv);
        pthread_mutex_destroy(&m->mu);
        free(m);
        return NULL;
    }
    m->refcount = 1;
    m->latency_us = latency_us;
    m->fail_after = -1;
    if (out_ops) *out_ops = &g_mem_store_ops;
    return m;
}

void db_object_store_mem_retain(void *mem_ctx) {
    MemStore *m = (MemStore *)mem_ctx;
    if (!m) return;
    pthread_mutex_lock(&m->mu);
    m->refcount++;
    pthread_mutex_unlock(&m->mu);
}

void db_object_store_mem_destroy(void *mem_ctx) {
    MemStore *m = (MemStore *)mem_ctx;
    if (!m) return;

    pthread_mutex_lock(&m->mu);
    if (m->refcount > 1) {
        m->refcount--;
        pthread_mutex_unlock(&m->mu);
        return;
    }
    m->refcount = 0;
    m->stop = 1;
    int join_thread = m->thread_started;
    pthread_cond_broadcast(&m->cv);
    pthread_mutex_unlock(&m->mu);

    if (join_thread) {
        pthread_join(m->thread, NULL);
    }

    for (size_t i = 0; i < m->heap_len; i++) {
        mem_op_free(m->heap[i]);
    }
    free(m->heap);

    for (size_t i = 0; i < m->bucket_count; i++) {
        MemObject *cur = m->buckets[i];
        while (cur) {
            MemObject *nxt = cur->next;
            free(cur->key);
            free(cur->data);
            free(cur);
            cur = nxt;
        }
    }
    free(m->buckets);

    pthread_cond_destroy(&m->cv);
    pthread_mutex_destroy(&m->mu);
    free(m);
}

void db_object_store_mem_set_latency(void *mem_ctx, uint64_t latency_us) {
    MemStore *m = (MemStore *)mem_ctx;
    if (!m) return;
    pthread_mutex_lock(&m->mu);
    m->latency_us = latency_us;
    pthread_mutex_unlock(&m->mu);
}

void db_object_store_mem_inject_fail_next(void *mem_ctx, int64_t fail_after) {
    MemStore *m = (MemStore *)mem_ctx;
    if (!m) return;
    pthread_mutex_lock(&m->mu);
    m->fail_after = fail_after;
    pthread_mutex_unlock(&m->mu);
}

void db_object_store_mem_get_stats(void *mem_ctx, db_obj_mem_stats *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    MemStore *m = (MemStore *)mem_ctx;
    if (!m) return;
    pthread_mutex_lock(&m->mu);
    *out = m->stats;
    pthread_mutex_unlock(&m->mu);
}

/* Process-global named mem:// bucket registry (cleaned up at exit for ASan/LSan) */
typedef struct MemRegEntry {
    char               *name;
    MemStore           *store;
    struct MemRegEntry *next;
} MemRegEntry;

static pthread_mutex_t g_mem_reg_mu = PTHREAD_MUTEX_INITIALIZER;
static MemRegEntry    *g_mem_reg_head = NULL;
static int             g_mem_reg_atexit_installed = 0;

static void mem_registry_atexit(void) {
    pthread_mutex_lock(&g_mem_reg_mu);
    MemRegEntry *cur = g_mem_reg_head;
    g_mem_reg_head = NULL;
    pthread_mutex_unlock(&g_mem_reg_mu);
    while (cur) {
        MemRegEntry *nxt = cur->next;
        free(cur->name);
        db_object_store_mem_destroy(cur->store);
        free(cur);
        cur = nxt;
    }
}

static void *mem_registry_open(const char *name, int has_latency, uint64_t latency_us,
                               const db_object_store_ops **out_ops) {
    if (!name || name[0] == '\0') return NULL;
    pthread_mutex_lock(&g_mem_reg_mu);
    if (!g_mem_reg_atexit_installed) {
        atexit(mem_registry_atexit);
        g_mem_reg_atexit_installed = 1;
    }
    for (MemRegEntry *e = g_mem_reg_head; e; e = e->next) {
        if (strcmp(e->name, name) == 0) {
            db_object_store_mem_retain(e->store);
            if (has_latency) {
                db_object_store_mem_set_latency(e->store, latency_us);
            }
            if (out_ops) *out_ops = &g_mem_store_ops;
            MemStore *found = e->store;
            pthread_mutex_unlock(&g_mem_reg_mu);
            return found;
        }
    }
    MemStore *ms = (MemStore *)db_object_store_mem_create(has_latency ? latency_us : 0, out_ops);
    if (!ms) {
        pthread_mutex_unlock(&g_mem_reg_mu);
        return NULL;
    }
    MemRegEntry *entry = (MemRegEntry *)calloc(1, sizeof(MemRegEntry));
    if (!entry) {
        pthread_mutex_unlock(&g_mem_reg_mu);
        db_object_store_mem_destroy(ms);
        return NULL;
    }
    entry->name = s3_strdup_n(name, strlen(name));
    if (!entry->name) {
        free(entry);
        pthread_mutex_unlock(&g_mem_reg_mu);
        db_object_store_mem_destroy(ms);
        return NULL;
    }
    entry->store = ms;
    /* One ref held by registry, one ref returned to caller */
    db_object_store_mem_retain(ms);
    entry->next = g_mem_reg_head;
    g_mem_reg_head = entry;
    pthread_mutex_unlock(&g_mem_reg_mu);
    return ms;
}

/* =========================================================================
 * 4. Shared S3 Endpoint Configuration & Request Builder
 * ========================================================================= */

typedef struct S3EndpointCfg {
    int  is_https;
    int  path_style;
    int  port;
    char host[256];       /* TCP connect host (without port) */
    char host_hdr[300];   /* HTTP Host header value (host or host:port) */
    char base_path[256];  /* optional endpoint base path, no trailing slash */
    char bucket[256];
    char region[64];
    char access_key[256];
    char secret_key[256];
    char session_token[2048];
} S3EndpointCfg;

static int s3_build_canonical_uri(const S3EndpointCfg *cfg, const char *key, S3Buf *out) {
    s3_buf_init(out);
    uint8_t tmp[4096];
    uint64_t ulen = 0;
    int32_t rc = bedrock_s3_canonical_uri(
        (const uint8_t *)cfg->base_path, (uint64_t)strlen(cfg->base_path),
        (const uint8_t *)cfg->bucket,    (uint64_t)strlen(cfg->bucket),
        cfg->path_style ? 1 : 0,
        s3_nonnull_bytes(key),           key ? (uint64_t)strlen(key) : 0,
        tmp, (uint64_t)sizeof(tmp), &ulen);
    if (rc == 0) {
        if (s3_buf_append(out, tmp, (size_t)ulen) != 0) {
            s3_buf_free(out);
            return -1;
        }
        return 0;
    }
    if (ulen == 0 || s3_buf_reserve(out, (size_t)ulen + 1) != 0) {
        s3_buf_free(out);
        return -1;
    }
    rc = bedrock_s3_canonical_uri(
        (const uint8_t *)cfg->base_path, (uint64_t)strlen(cfg->base_path),
        (const uint8_t *)cfg->bucket,    (uint64_t)strlen(cfg->bucket),
        cfg->path_style ? 1 : 0,
        s3_nonnull_bytes(key),           key ? (uint64_t)strlen(key) : 0,
        out->data, (uint64_t)out->cap, &ulen);
    if (rc != 0) {
        s3_buf_free(out);
        return -1;
    }
    out->len = (size_t)ulen;
    return 0;
}

static int s3_map_http_status(long code) {
    if (code == 200 || code == 206 || code == 204) return DB_OBJ_OK;
    if (code == 304) return DB_OBJ_NOT_MODIFIED;
    if (code == 404) return DB_OBJ_NOT_FOUND;
    if (code == 412 || code == 409) return DB_OBJ_CAS_CONFLICT;
    return DB_OBJ_ERR;
}

static int s3_http_status_is_throttle(long code) {
    return code == 429L || code == 503L;
}

static uint64_t s3_rng_next(uint64_t *state) {
    uint64_t z = (*state += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

/* Equal-jitter exponential backoff in ms for HTTP 429 / 503 responses.
 * Honors optional Retry-After (delta-seconds converted to ms, 0 if absent),
 * clamped to HTTP_THROTTLE_RETRY_AFTER_CAP with small jitter to avoid herd sync. */
static uint64_t s3_throttle_backoff_ms(uint32_t attempt, uint64_t retry_after_ms, uint64_t *rng_state) {
    uint32_t shift = attempt < 16U ? attempt : 16U;
    uint64_t cap = HTTP_THROTTLE_BASE_MS << shift;
    if (cap > HTTP_THROTTLE_MAX_MS) cap = HTTP_THROTTLE_MAX_MS;
    uint64_t half = cap >> 1;
    uint64_t span = cap - half;
    uint64_t jitter = span > 0ULL ? (s3_rng_next(rng_state) % (span + 1ULL)) : 0ULL;
    uint64_t delay_ms = half + jitter;

    if (retry_after_ms > 0ULL) {
        uint64_t ra = retry_after_ms > HTTP_THROTTLE_RETRY_AFTER_CAP
                      ? HTTP_THROTTLE_RETRY_AFTER_CAP : retry_after_ms;
        uint64_t ra_jitter = s3_rng_next(rng_state) % (HTTP_THROTTLE_BASE_MS + 1ULL);
        uint64_t ra_total = ra + ra_jitter;
        if (ra_total > HTTP_THROTTLE_RETRY_AFTER_CAP) ra_total = HTTP_THROTTLE_RETRY_AFTER_CAP;
        if (ra_total > delay_ms) delay_ms = ra_total;
    }
    return delay_ms;
}

/* =========================================================================
 * 5. Real Async HTTP/1.1 S3 Reactor Client (http:// endpoints)
 * ========================================================================= */

typedef enum HttpReqKind {
    HTTP_REQ_GET_RANGE = 0,
    HTTP_REQ_GET_HEAD  = 1,
    HTTP_REQ_PUT       = 2,
    HTTP_REQ_PUT_CAS   = 3,
    HTTP_REQ_DELETE    = 4
} HttpReqKind;

typedef struct S3HttpReq {
    HttpReqKind         kind;
    char               *key;
    uint64_t            offset;
    uint64_t            length;
    uint8_t            *body;
    uint64_t            body_len;
    char               *if_match;
    char               *if_none_match;
    db_obj_complete_cb  cb;
    void               *cb_ctx;
    uint32_t            throttle_retries;
    uint64_t            retry_at_ns;
    struct S3HttpReq   *next;
} S3HttpReq;

typedef enum HttpSlotState {
    HTTP_SLOT_IDLE = 0,
    HTTP_SLOT_CONNECTING,
    HTTP_SLOT_SENDING,
    HTTP_SLOT_RECV_HEADERS,
    HTTP_SLOT_RECV_BODY
} HttpSlotState;

typedef struct HttpSlot {
    HttpSlotState     state;
    int               fd;
    int               reused_conn;
    int               retries;
    uint64_t          start_ns;
    S3HttpReq        *req;

    S3Buf             send_buf;
    size_t            send_pos;

    /* Verified 0-unsafe Bedrock HTTP/1.1 response & chunked decoder (`s3-http.rkt`) */
    S3HttpRespParser *resp;
} HttpSlot;

typedef struct HttpIdleConn {
    int      fd;
    uint64_t idle_since_ns;
} HttpIdleConn;

typedef struct S3HttpClient {
    S3EndpointCfg   cfg;
    pthread_mutex_t mu;
    pthread_t       thread;
    int             wake_pipe[2];
    int             stop;

    S3HttpReq      *pending_head;
    S3HttpReq      *pending_tail;

    /* Reactor-thread-only state */
    int                     addr_valid;
    struct sockaddr_storage addr;
    socklen_t               addr_len;
    int                     addr_family;

    HttpSlot                slots[HTTP_MAX_CONNS];
    HttpIdleConn            idle[HTTP_MAX_CONNS];
    size_t                  idle_count;
    S3HttpReq              *backoff_head;
    uint64_t                rng_state;
} S3HttpClient;

static void http_backoff_insert(S3HttpReq **head, S3HttpReq *req) {
    req->next = NULL;
    S3HttpReq **pp = head;
    while (*pp && (*pp)->retry_at_ns <= req->retry_at_ns) {
        pp = &(*pp)->next;
    }
    req->next = *pp;
    *pp = req;
}

static void http_req_free(S3HttpReq *r) {
    if (!r) return;
    free(r->key);
    free(r->body);
    free(r->if_match);
    free(r->if_none_match);
    free(r);
}

static void http_slot_reset_io(HttpSlot *s) {
    if (!s->resp) {
        s->resp = bedrock_s3_http_resp_new();
    } else {
        bedrock_s3_http_resp_reset(s->resp);
    }
}

static void http_slot_clear(HttpSlot *s) {
    if (s->fd >= 0) {
        close(s->fd);
        s->fd = -1;
    }
    s->state = HTTP_SLOT_IDLE;
    s->reused_conn = 0;
    s->retries = 0;
    s->req = NULL;
    s->send_pos = 0;
    s->send_buf.len = 0;
    http_slot_reset_io(s);
}

static int http_resolve_addr(S3HttpClient *c) {
    if (c->addr_valid) return 0;
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%d", c->cfg.port);
    struct addrinfo *res = NULL;
    if (getaddrinfo(c->cfg.host, port_str, &hints, &res) != 0 || !res) {
        return -1;
    }
    memcpy(&c->addr, res->ai_addr, res->ai_addrlen);
    c->addr_len = res->ai_addrlen;
    c->addr_family = res->ai_family;
    c->addr_valid = 1;
    freeaddrinfo(res);
    return 0;
}

static int http_pop_idle_fd(S3HttpClient *c, uint64_t now_ns) {
    while (c->idle_count > 0) {
        HttpIdleConn ic = c->idle[--c->idle_count];
        if (now_ns - ic.idle_since_ns > HTTP_IDLE_TIMEOUT_NS) {
            close(ic.fd);
            continue;
        }
        /* Quick 0-ms poll to reject sockets already closed by peer */
        struct pollfd pfd;
        pfd.fd = ic.fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int prc = poll(&pfd, 1, 0);
        if (prc != 0) {
            close(ic.fd);
            continue;
        }
        return ic.fd;
    }
    return -1;
}

static void http_push_idle_fd(S3HttpClient *c, int fd, uint64_t now_ns) {
    if (fd < 0) return;
    if (c->idle_count < HTTP_MAX_CONNS) {
        c->idle[c->idle_count].fd = fd;
        c->idle[c->idle_count].idle_since_ns = now_ns;
        c->idle_count++;
    } else {
        close(fd);
    }
}

static void http_prune_idle(S3HttpClient *c, uint64_t now_ns) {
    size_t dst = 0;
    for (size_t i = 0; i < c->idle_count; i++) {
        if (now_ns - c->idle[i].idle_since_ns > HTTP_IDLE_TIMEOUT_NS) {
            close(c->idle[i].fd);
        } else {
            c->idle[dst++] = c->idle[i];
        }
    }
    c->idle_count = dst;
}

static int http_build_request(const S3EndpointCfg *cfg, const S3HttpReq *req, S3Buf *out) {
    out->len = 0;
    const char *method = "GET";
    switch (req->kind) {
    case HTTP_REQ_GET_RANGE:
    case HTTP_REQ_GET_HEAD: method = "GET"; break;
    case HTTP_REQ_PUT:
    case HTTP_REQ_PUT_CAS:  method = "PUT"; break;
    case HTTP_REQ_DELETE:   method = "DELETE"; break;
    }

    S3Buf uri;
    if (s3_build_canonical_uri(cfg, req->key, &uri) != 0) return -1;

    char range_buf[64];
    range_buf[0] = '\0';
    if (req->kind == HTTP_REQ_GET_RANGE && req->length > 0) {
        uint64_t end = req->offset + req->length - 1ULL;
        snprintf(range_buf, sizeof(range_buf), "bytes=%llu-%llu",
                 (unsigned long long)req->offset, (unsigned long long)end);
    }

    S3SigV4Input sin;
    memset(&sin, 0, sizeof(sin));
    sin.method = method;
    sin.canonical_uri = (const char *)uri.data;
    sin.canonical_query = "";
    sin.host_hdr = cfg->host_hdr;
    sin.region = cfg->region;
    sin.access_key = cfg->access_key;
    sin.secret_key = cfg->secret_key;
    sin.session_token = cfg->session_token;
    sin.range_hdr = range_buf[0] ? range_buf : NULL;
    sin.if_match = req->if_match;
    sin.if_none_match = req->if_none_match;
    sin.body = req->body;
    sin.body_len = (size_t)req->body_len;

    S3SigV4Output sout;
    if (s3_sigv4_sign(&sin, &sout) != 0) {
        s3_buf_free(&uri);
        return -1;
    }

    char line[512];
    int err = 0;
    err |= s3_buf_append_str(out, method);
    err |= s3_buf_append_char(out, ' ');
    err |= s3_buf_append(out, uri.data, uri.len);
    err |= s3_buf_append_str(out, " HTTP/1.1\r\n");

    snprintf(line, sizeof(line), "Host: %s\r\nConnection: keep-alive\r\n", cfg->host_hdr);
    err |= s3_buf_append_str(out, line);

    if (range_buf[0]) {
        snprintf(line, sizeof(line), "Range: %s\r\n", range_buf);
        err |= s3_buf_append_str(out, line);
    }
    if (req->if_match && req->if_match[0]) {
        err |= s3_buf_append_str(out, "If-Match: ");
        err |= s3_buf_append_str(out, req->if_match);
        err |= s3_buf_append_str(out, "\r\n");
    }
    if (req->if_none_match && req->if_none_match[0]) {
        err |= s3_buf_append_str(out, "If-None-Match: ");
        err |= s3_buf_append_str(out, req->if_none_match);
        err |= s3_buf_append_str(out, "\r\n");
    }
    if (req->kind == HTTP_REQ_PUT || req->kind == HTTP_REQ_PUT_CAS) {
        snprintf(line, sizeof(line), "Content-Length: %llu\r\n",
                 (unsigned long long)req->body_len);
        err |= s3_buf_append_str(out, line);
    }

    snprintf(line, sizeof(line), "x-amz-content-sha256: %s\r\nx-amz-date: %s\r\n",
             sout.payload_hash, sout.amz_date);
    err |= s3_buf_append_str(out, line);

    if (cfg->session_token[0]) {
        err |= s3_buf_append_str(out, "x-amz-security-token: ");
        err |= s3_buf_append_str(out, cfg->session_token);
        err |= s3_buf_append_str(out, "\r\n");
    }
    if (sout.has_auth) {
        err |= s3_buf_append_str(out, "Authorization: ");
        err |= s3_buf_append_str(out, sout.auth_header);
        err |= s3_buf_append_str(out, "\r\n");
    }
    err |= s3_buf_append_str(out, "\r\n");

    if (req->body_len > 0 && req->body) {
        err |= s3_buf_append(out, req->body, (size_t)req->body_len);
    }

    s3_buf_free(&uri);
    return err == 0 ? 0 : -1;
}

static int http_open_socket(S3HttpClient *c, int *out_connecting) {
    *out_connecting = 0;
    if (http_resolve_addr(c) != 0) return -1;
    int fd = socket(c->addr_family, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    s3_set_cloexec(fd);
    if (s3_set_nonblock(fd) != 0) {
        close(fd);
        return -1;
    }
    int one = 1;
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
#if defined(SO_NOSIGPIPE)
    (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
    int rc = connect(fd, (const struct sockaddr *)&c->addr, c->addr_len);
    if (rc == 0) {
        return fd;
    }
    if (errno == EINPROGRESS) {
        *out_connecting = 1;
        return fd;
    }
    close(fd);
    c->addr_valid = 0;
    return -1;
}

static void http_slot_complete(S3HttpClient *c, HttpSlot *s, int status, int reuse_ok, uint64_t now_ns) {
    S3HttpReq *req = s->req;
    int conn_close = s->resp ? bedrock_s3_http_resp_conn_close(s->resp) : 1;
    if (reuse_ok && !conn_close && s->fd >= 0) {
        http_push_idle_fd(c, s->fd, now_ns);
        s->fd = -1;
    }
    uint8_t *resp_data = NULL;
    uint64_t resp_len = 0;
    char etag_copy[OBJ_MAX_ETAG_LEN + 1];
    size_t etag_len = 0;

    if (status == DB_OBJ_OK && s->resp) {
        if (req->kind == HTTP_REQ_GET_RANGE || req->kind == HTTP_REQ_GET_HEAD) {
            uint64_t blen = bedrock_s3_http_resp_body_len(s->resp);
            if (blen > 0) {
                resp_data = (uint8_t *)malloc((size_t)blen);
                if (resp_data) {
                    resp_len = bedrock_s3_http_resp_copy_body(s->resp, resp_data, blen);
                } else {
                    status = DB_OBJ_ERR;
                }
            }
        }
        uint64_t elen = bedrock_s3_http_resp_etag_len(s->resp);
        if (elen > 0) {
            etag_len = (size_t)bedrock_s3_http_resp_copy_etag(
                s->resp, (uint8_t *)etag_copy, (uint64_t)sizeof(etag_copy));
        }
    }

    http_slot_clear(s);

    if (req && req->cb) {
        req->cb(req->cb_ctx, status, resp_data, resp_len,
                etag_len ? etag_copy : NULL, (uint64_t)etag_len);
    }
    free(resp_data);
    http_req_free(req);
}

/* Schedule a non-blocking jittered backoff retry on HTTP 429 / 503 if retries remain.
 * Releases the slot immediately (preserving clean keep-alive connections) so other
 * concurrent requests continue without waiting. Returns 1 if rescheduled, 0 otherwise. */
static int http_slot_maybe_retry_throttle(S3HttpClient *c, HttpSlot *s,
                                          long http_code, int reuse_ok, uint64_t now_ns) {
    if (!s3_http_status_is_throttle(http_code)) return 0;
    S3HttpReq *req = s->req;
    if (!req || req->throttle_retries >= HTTP_THROTTLE_MAX_RETRIES) return 0;

    uint64_t retry_after_ms = s->resp ? bedrock_s3_http_resp_retry_after_ms(s->resp) : 0ULL;
    int conn_close = s->resp ? bedrock_s3_http_resp_conn_close(s->resp) : 1;
    if (reuse_ok && !conn_close && s->fd >= 0) {
        http_push_idle_fd(c, s->fd, now_ns);
        s->fd = -1;
    }

    http_slot_clear(s);

    uint64_t delay_ms = s3_throttle_backoff_ms(req->throttle_retries, retry_after_ms, &c->rng_state);
    req->throttle_retries++;
    req->retry_at_ns = now_ns + delay_ms * 1000000ULL;
    http_backoff_insert(&c->backoff_head, req);
    return 1;
}

static int http_slot_reconnect_and_send(S3HttpClient *c, HttpSlot *s, uint64_t now_ns) {
    if (s->fd >= 0) {
        close(s->fd);
        s->fd = -1;
    }
    http_slot_reset_io(s);
    s->send_pos = 0;
    s->start_ns = now_ns;

    int connecting = 0;
    int fd = http_open_socket(c, &connecting);
    if (fd < 0) return -1;
    s->fd = fd;
    s->reused_conn = 0;
    s->state = connecting ? HTTP_SLOT_CONNECTING : HTTP_SLOT_SENDING;
    return 0;
}

static void http_slot_start(S3HttpClient *c, HttpSlot *s, S3HttpReq *req, uint64_t now_ns) {
    s->req = req;
    s->retries = 0;
    s->send_pos = 0;
    s->start_ns = now_ns;
    http_slot_reset_io(s);

    if (http_build_request(&c->cfg, req, &s->send_buf) != 0) {
        http_slot_complete(c, s, DB_OBJ_ERR, 0, now_ns);
        return;
    }

    int fd = http_pop_idle_fd(c, now_ns);
    if (fd >= 0) {
        s->fd = fd;
        s->reused_conn = 1;
        s->state = HTTP_SLOT_SENDING;
        return;
    }

    if (http_slot_reconnect_and_send(c, s, now_ns) != 0) {
        http_slot_complete(c, s, DB_OBJ_ERR, 0, now_ns);
    }
}

/* Feed newly received bytes into slot via verified 0-unsafe Bedrock HTTP/1.1 parser.
 * Returns 1 if finished, 0 if need more, -1 if protocol error. */
static int http_slot_feed_recv(HttpSlot *s, const uint8_t *buf, size_t len) {
    if (!s->resp) return -1;
    int32_t rc = bedrock_s3_http_resp_feed(s->resp, s3_nonnull_bytes(buf), (uint64_t)len);
    if (rc == 0 && !bedrock_s3_http_resp_is_pristine(s->resp)) {
        if (bedrock_s3_http_resp_status(s->resp) >= 200) {
            s->state = HTTP_SLOT_RECV_BODY;
        }
    }
    return (int)rc;
}

static void *s3_http_reactor_thread(void *arg) {
    S3HttpClient *c = (S3HttpClient *)arg;
    struct pollfd pfds[1 + HTTP_MAX_CONNS];
    int slot_idx[1 + HTTP_MAX_CONNS];
    uint8_t rbuf[16384];
    c->rng_state = sqlite_obj_rand_u64();

    for (;;) {
        uint64_t now = s3_mono_ns();

        /* 1. Drain due backoff retries and pending queue into free slots & check stop */
        pthread_mutex_lock(&c->mu);
        int stopping = c->stop;
        S3HttpReq *to_start[HTTP_MAX_CONNS];
        size_t to_start_slot[HTTP_MAX_CONNS];
        size_t n_start = 0;
        if (!stopping) {
            for (size_t i = 0; i < HTTP_MAX_CONNS; i++) {
                if (c->slots[i].state != HTTP_SLOT_IDLE) continue;
                S3HttpReq *r = NULL;
                if (c->backoff_head && c->backoff_head->retry_at_ns <= now) {
                    r = c->backoff_head;
                    c->backoff_head = r->next;
                } else if (c->pending_head) {
                    r = c->pending_head;
                    c->pending_head = r->next;
                    if (!c->pending_head) c->pending_tail = NULL;
                } else {
                    break;
                }
                r->next = NULL;
                to_start[n_start] = r;
                to_start_slot[n_start] = i;
                n_start++;
            }
        }
        int more_pending = (!stopping && c->pending_head != NULL);
        pthread_mutex_unlock(&c->mu);

        if (stopping) break;

        int any_immediate_free = 0;
        for (size_t k = 0; k < n_start; k++) {
            HttpSlot *s = &c->slots[to_start_slot[k]];
            http_slot_start(c, s, to_start[k], now);
            if (s->state == HTTP_SLOT_IDLE) any_immediate_free = 1;
        }
        int more_backoff_due = (c->backoff_head != NULL && c->backoff_head->retry_at_ns <= now);
        if ((more_pending || more_backoff_due) && any_immediate_free) {
            continue;
        }

        /* 2. Build pollfd set */
        nfds_t nfds = 0;
        pfds[nfds].fd = c->wake_pipe[0];
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        slot_idx[nfds] = -1;
        nfds++;

        size_t active_count = 0;
        for (size_t i = 0; i < HTTP_MAX_CONNS; i++) {
            HttpSlot *s = &c->slots[i];
            if (s->state == HTTP_SLOT_IDLE) continue;
            active_count++;
            pfds[nfds].fd = s->fd;
            pfds[nfds].events = (s->state == HTTP_SLOT_CONNECTING || s->state == HTTP_SLOT_SENDING)
                                ? POLLOUT : POLLIN;
            pfds[nfds].revents = 0;
            slot_idx[nfds] = (int)i;
            nfds++;
        }

        int has_free_slot = (active_count < HTTP_MAX_CONNS);
        int timeout_ms = (has_free_slot && (more_pending || more_backoff_due))
                         ? 0
                         : ((active_count > 0 || c->idle_count > 0) ? 200 : -1);
        if (c->backoff_head && has_free_slot && timeout_ms != 0) {
            uint64_t next_ns = c->backoff_head->retry_at_ns;
            int wait_ms;
            if (next_ns <= now) {
                wait_ms = 0;
            } else {
                uint64_t diff_ms = (next_ns - now + 999999ULL) / 1000000ULL;
                wait_ms = diff_ms > 200ULL ? 200 : (int)diff_ms;
            }
            if (timeout_ms < 0 || wait_ms < timeout_ms) {
                timeout_ms = wait_ms;
            }
        }
        int prc = poll(pfds, nfds, timeout_ms);
        if (prc < 0) {
            if (errno == EINTR) continue;
            break;
        }

        now = s3_mono_ns();

        /* 3. Drain wake pipe */
        if (pfds[0].revents & POLLIN) {
            uint8_t drain[64];
            while (read(c->wake_pipe[0], drain, sizeof(drain)) > 0) {}
        }

        /* 4. Process active sockets */
        for (nfds_t k = 1; k < nfds; k++) {
            HttpSlot *s = &c->slots[slot_idx[k]];
            if (s->state == HTTP_SLOT_IDLE) continue;
            short rev = pfds[k].revents;

            if (rev == 0) {
                if (now - s->start_ns > HTTP_REQ_TIMEOUT_NS) {
                    http_slot_complete(c, s, DB_OBJ_ERR, 0, now);
                }
                continue;
            }

            if (s->state == HTTP_SLOT_CONNECTING) {
                int so_err = 0;
                socklen_t slen = sizeof(so_err);
                if (getsockopt(s->fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) != 0 || so_err != 0) {
                    c->addr_valid = 0;
                    http_slot_complete(c, s, DB_OBJ_ERR, 0, now);
                    continue;
                }
                s->state = HTTP_SLOT_SENDING;
                /* Fall through to start sending immediately */
            }

            if (s->state == HTTP_SLOT_SENDING) {
                int send_failed = 0;
                while (s->send_pos < s->send_buf.len) {
                    int sflags = 0;
#if defined(MSG_NOSIGNAL)
                    sflags |= MSG_NOSIGNAL;
#endif
                    ssize_t n = send(s->fd, s->send_buf.data + s->send_pos,
                                     s->send_buf.len - s->send_pos, sflags);
                    if (n > 0) {
                        s->send_pos += (size_t)n;
                    } else if (n < 0 && errno == EINTR) {
                        continue;
                    } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                        break;
                    } else {
                        send_failed = 1;
                        break;
                    }
                }
                if (send_failed) {
                    int can_retry = s->reused_conn && s->retries == 0 &&
                                    (!s->req || s->req->kind != HTTP_REQ_PUT_CAS || s->send_pos == 0);
                    if (can_retry) {
                        s->retries++;
                        if (http_slot_reconnect_and_send(c, s, now) != 0) {
                            http_slot_complete(c, s, DB_OBJ_ERR, 0, now);
                        }
                    } else {
                        http_slot_complete(c, s, DB_OBJ_ERR, 0, now);
                    }
                    continue;
                }
                if (s->send_pos >= s->send_buf.len) {
                    s->state = HTTP_SLOT_RECV_HEADERS;
                }
                continue;
            }

            if (s->state == HTTP_SLOT_RECV_HEADERS || s->state == HTTP_SLOT_RECV_BODY) {
                for (;;) {
                    ssize_t n = recv(s->fd, rbuf, sizeof(rbuf), 0);
                    if (n > 0) {
                        int frc = http_slot_feed_recv(s, rbuf, (size_t)n);
                        if (frc > 0) {
                            long http_code = (long)bedrock_s3_http_resp_status(s->resp);
                            if (!http_slot_maybe_retry_throttle(c, s, http_code, 1, now)) {
                                int st = s3_map_http_status(http_code);
                                http_slot_complete(c, s, st, 1, now);
                            }
                            break;
                        } else if (frc < 0) {
                            http_slot_complete(c, s, DB_OBJ_ERR, 0, now);
                            break;
                        }
                    } else if (n == 0) {
                        /* Peer closed connection. NEVER auto-retry non-idempotent PUT_CAS once
                         * bytes were sent: S3 may have already committed meta/head, so a retry
                         * would manufacture a false 412 and trigger orphan deletion of live segments! */
                        int can_retry = s->resp && bedrock_s3_http_resp_is_pristine(s->resp) &&
                                        s->reused_conn && s->retries == 0 &&
                                        (!s->req || s->req->kind != HTTP_REQ_PUT_CAS || s->send_pos == 0);
                        if (can_retry) {
                            /* Stale keep-alive connection: retry once on a fresh socket */
                            s->retries++;
                            if (http_slot_reconnect_and_send(c, s, now) != 0) {
                                http_slot_complete(c, s, DB_OBJ_ERR, 0, now);
                            }
                        } else if (s->resp && bedrock_s3_http_resp_eof_complete(s->resp)) {
                            long http_code = (long)bedrock_s3_http_resp_status(s->resp);
                            if (!http_slot_maybe_retry_throttle(c, s, http_code, 0, now)) {
                                int st = s3_map_http_status(http_code);
                                http_slot_complete(c, s, st, 0, now);
                            }
                        } else {
                            http_slot_complete(c, s, DB_OBJ_ERR, 0, now);
                        }
                        break;
                    } else {
                        if (errno == EINTR) continue;
                        if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                        int can_retry = s->resp && bedrock_s3_http_resp_is_pristine(s->resp) &&
                                        s->reused_conn && s->retries == 0 &&
                                        (!s->req || s->req->kind != HTTP_REQ_PUT_CAS || s->send_pos == 0);
                        if (can_retry) {
                            s->retries++;
                            if (http_slot_reconnect_and_send(c, s, now) != 0) {
                                http_slot_complete(c, s, DB_OBJ_ERR, 0, now);
                            }
                        } else {
                            http_slot_complete(c, s, DB_OBJ_ERR, 0, now);
                        }
                        break;
                    }
                }
            }
        }

        http_prune_idle(c, now);
    }

    /* Clean up reactor-owned resources */
    for (size_t i = 0; i < HTTP_MAX_CONNS; i++) {
        if (c->slots[i].state != HTTP_SLOT_IDLE && c->slots[i].req) {
            S3HttpReq *r = c->slots[i].req;
            http_slot_clear(&c->slots[i]);
            if (r->cb) r->cb(r->cb_ctx, DB_OBJ_ERR, NULL, 0, NULL, 0);
            http_req_free(r);
        }
        s3_buf_free(&c->slots[i].send_buf);
        if (c->slots[i].resp) {
            bedrock_s3_http_resp_free(c->slots[i].resp);
            c->slots[i].resp = NULL;
        }
    }
    for (size_t i = 0; i < c->idle_count; i++) {
        close(c->idle[i].fd);
    }
    c->idle_count = 0;

    S3HttpReq *brem = c->backoff_head;
    c->backoff_head = NULL;
    while (brem) {
        S3HttpReq *nxt = brem->next;
        if (brem->cb) brem->cb(brem->cb_ctx, DB_OBJ_ERR, NULL, 0, NULL, 0);
        http_req_free(brem);
        brem = nxt;
    }

    pthread_mutex_lock(&c->mu);
    S3HttpReq *rem = c->pending_head;
    c->pending_head = c->pending_tail = NULL;
    pthread_mutex_unlock(&c->mu);
    while (rem) {
        S3HttpReq *nxt = rem->next;
        if (rem->cb) rem->cb(rem->cb_ctx, DB_OBJ_ERR, NULL, 0, NULL, 0);
        http_req_free(rem);
        rem = nxt;
    }

    return NULL;
}

static int s3_http_enqueue(S3HttpClient *c, S3HttpReq *req) {
    if (!c || !req) {
        http_req_free(req);
        return DB_OBJ_ERR;
    }
    pthread_mutex_lock(&c->mu);
    if (c->stop) {
        pthread_mutex_unlock(&c->mu);
        http_req_free(req);
        return DB_OBJ_ERR;
    }
    if (c->pending_tail) {
        c->pending_tail->next = req;
    } else {
        c->pending_head = req;
    }
    c->pending_tail = req;
    pthread_mutex_unlock(&c->mu);

    uint8_t b = 1;
    ssize_t wr = write(c->wake_pipe[1], &b, 1);
    (void)wr;
    return DB_OBJ_OK;
}

static int s3_http_get_range_async(void *ctx, const char *key, uint64_t offset, uint64_t length,
                                   db_obj_complete_cb cb, void *cb_ctx) {
    if (!key) return DB_OBJ_ERR;
    S3HttpReq *r = (S3HttpReq *)calloc(1, sizeof(S3HttpReq));
    if (!r) return DB_OBJ_ERR;
    r->kind = HTTP_REQ_GET_RANGE;
    r->key = s3_strdup_n(key, strlen(key));
    if (!r->key) { free(r); return DB_OBJ_ERR; }
    r->offset = offset;
    r->length = length;
    r->cb = cb;
    r->cb_ctx = cb_ctx;
    return s3_http_enqueue((S3HttpClient *)ctx, r);
}

static int s3_http_get_head_async(void *ctx, const char *key,
                                  db_obj_complete_cb cb, void *cb_ctx) {
    if (!key) return DB_OBJ_ERR;
    S3HttpReq *r = (S3HttpReq *)calloc(1, sizeof(S3HttpReq));
    if (!r) return DB_OBJ_ERR;
    r->kind = HTTP_REQ_GET_HEAD;
    r->key = s3_strdup_n(key, strlen(key));
    if (!r->key) { free(r); return DB_OBJ_ERR; }
    r->cb = cb;
    r->cb_ctx = cb_ctx;
    return s3_http_enqueue((S3HttpClient *)ctx, r);
}

static int s3_http_get_head_if_none_match_async(void *ctx, const char *key,
                                                const char *if_none_match_etag, uint64_t etag_len,
                                                db_obj_complete_cb cb, void *cb_ctx) {
    if (!key) return DB_OBJ_ERR;
    S3HttpReq *r = (S3HttpReq *)calloc(1, sizeof(S3HttpReq));
    if (!r) return DB_OBJ_ERR;
    r->kind = HTTP_REQ_GET_HEAD;
    r->key = s3_strdup_n(key, strlen(key));
    if (!r->key) { free(r); return DB_OBJ_ERR; }
    if (if_none_match_etag && etag_len > 0) {
        r->if_none_match = s3_strdup_n(if_none_match_etag, (size_t)etag_len);
        if (!r->if_none_match) { http_req_free(r); return DB_OBJ_ERR; }
    }
    r->cb = cb;
    r->cb_ctx = cb_ctx;
    return s3_http_enqueue((S3HttpClient *)ctx, r);
}

static int s3_http_put_async(void *ctx, const char *key, const uint8_t *data, uint64_t len,
                             db_obj_complete_cb cb, void *cb_ctx) {
    if (!key) return DB_OBJ_ERR;
    S3HttpReq *r = (S3HttpReq *)calloc(1, sizeof(S3HttpReq));
    if (!r) return DB_OBJ_ERR;
    r->kind = HTTP_REQ_PUT;
    r->key = s3_strdup_n(key, strlen(key));
    if (!r->key) { free(r); return DB_OBJ_ERR; }
    if (len > 0) {
        if (!data) { http_req_free(r); return DB_OBJ_ERR; }
        r->body = (uint8_t *)malloc((size_t)len);
        if (!r->body) { http_req_free(r); return DB_OBJ_ERR; }
        memcpy(r->body, data, (size_t)len);
        r->body_len = len;
    }
    r->cb = cb;
    r->cb_ctx = cb_ctx;
    return s3_http_enqueue((S3HttpClient *)ctx, r);
}

static int s3_http_put_cas_async(void *ctx, const char *key,
                                 const char *if_match_etag, uint64_t etag_len,
                                 const uint8_t *data, uint64_t len,
                                 db_obj_complete_cb cb, void *cb_ctx) {
    if (!key) return DB_OBJ_ERR;
    S3HttpReq *r = (S3HttpReq *)calloc(1, sizeof(S3HttpReq));
    if (!r) return DB_OBJ_ERR;
    r->kind = HTTP_REQ_PUT_CAS;
    r->key = s3_strdup_n(key, strlen(key));
    if (!r->key) { free(r); return DB_OBJ_ERR; }
    if (if_match_etag && etag_len > 0) {
        r->if_match = s3_strdup_n(if_match_etag, (size_t)etag_len);
        if (!r->if_match) { http_req_free(r); return DB_OBJ_ERR; }
    } else {
        r->if_none_match = s3_strdup_n("*", 1);
        if (!r->if_none_match) { http_req_free(r); return DB_OBJ_ERR; }
    }
    if (len > 0) {
        if (!data) { http_req_free(r); return DB_OBJ_ERR; }
        r->body = (uint8_t *)malloc((size_t)len);
        if (!r->body) { http_req_free(r); return DB_OBJ_ERR; }
        memcpy(r->body, data, (size_t)len);
        r->body_len = len;
    }
    r->cb = cb;
    r->cb_ctx = cb_ctx;
    return s3_http_enqueue((S3HttpClient *)ctx, r);
}

static int s3_http_delete_async(void *ctx, const char *key,
                                db_obj_complete_cb cb, void *cb_ctx) {
    if (!key) return DB_OBJ_ERR;
    S3HttpReq *r = (S3HttpReq *)calloc(1, sizeof(S3HttpReq));
    if (!r) return DB_OBJ_ERR;
    r->kind = HTTP_REQ_DELETE;
    r->key = s3_strdup_n(key, strlen(key));
    if (!r->key) { free(r); return DB_OBJ_ERR; }
    r->cb = cb;
    r->cb_ctx = cb_ctx;
    return s3_http_enqueue((S3HttpClient *)ctx, r);
}

static void s3_http_destroy(void *ctx) {
    S3HttpClient *c = (S3HttpClient *)ctx;
    if (!c) return;
    pthread_mutex_lock(&c->mu);
    c->stop = 1;
    pthread_mutex_unlock(&c->mu);
    uint8_t b = 1;
    ssize_t wr = write(c->wake_pipe[1], &b, 1);
    (void)wr;
    pthread_join(c->thread, NULL);
    close(c->wake_pipe[0]);
    close(c->wake_pipe[1]);
    pthread_mutex_destroy(&c->mu);
    free(c);
}

static const db_object_store_ops g_s3_http_ops = {
    .get_range_async              = s3_http_get_range_async,
    .get_head_async               = s3_http_get_head_async,
    .put_async                    = s3_http_put_async,
    .put_cas_async                = s3_http_put_cas_async,
    .delete_async                 = s3_http_delete_async,
    .destroy                      = s3_http_destroy,
    .get_head_if_none_match_async = s3_http_get_head_if_none_match_async
};

static S3HttpClient *s3_http_client_create(const S3EndpointCfg *cfg) {
    S3HttpClient *c = (S3HttpClient *)calloc(1, sizeof(S3HttpClient));
    if (!c) return NULL;
    c->cfg = *cfg;
    for (size_t i = 0; i < HTTP_MAX_CONNS; i++) {
        c->slots[i].fd = -1;
        s3_buf_init(&c->slots[i].send_buf);
        c->slots[i].resp = NULL;
    }
    if (pipe(c->wake_pipe) != 0) {
        free(c);
        return NULL;
    }
    s3_set_cloexec(c->wake_pipe[0]);
    s3_set_cloexec(c->wake_pipe[1]);
    (void)s3_set_nonblock(c->wake_pipe[0]);
    (void)s3_set_nonblock(c->wake_pipe[1]);

    if (pthread_mutex_init(&c->mu, NULL) != 0) {
        close(c->wake_pipe[0]);
        close(c->wake_pipe[1]);
        free(c);
        return NULL;
    }
    if (pthread_create(&c->thread, NULL, s3_http_reactor_thread, c) != 0) {
        pthread_mutex_destroy(&c->mu);
        close(c->wake_pipe[0]);
        close(c->wake_pipe[1]);
        free(c);
        return NULL;
    }
    return c;
}

/* =========================================================================
 * 6. Optional dlopen() libcurl Async HTTPS Reactor Client (https:// endpoints)
 * ========================================================================= */

/* Stable public libcurl ABI constants (no <curl/curl.h> compile dependency!) */
#define S3_CURL_GLOBAL_ALL             3L
#define S3_CURLOPT_WRITEDATA           10001
#define S3_CURLOPT_URL                 10002
#define S3_CURLOPT_READDATA            10009
#define S3_CURLOPT_WRITEFUNCTION       20011
#define S3_CURLOPT_READFUNCTION        20012
#define S3_CURLOPT_TIMEOUT             13
#define S3_CURLOPT_HTTPHEADER          10023
#define S3_CURLOPT_HEADERDATA          10029
#define S3_CURLOPT_CUSTOMREQUEST       10036
#define S3_CURLOPT_UPLOAD              46
#define S3_CURLOPT_CONNECTTIMEOUT      78
#define S3_CURLOPT_HEADERFUNCTION      20079
#define S3_CURLOPT_HTTP_VERSION        84
#define S3_CURLOPT_NOSIGNAL            99
#define S3_CURLOPT_PRIVATE             10103
#define S3_CURLOPT_INFILESIZE_LARGE    30115
#define S3_CURLOPT_PIPEWAIT            237

#define S3_CURL_HTTP_VERSION_2TLS      4L
#define S3_CURLINFO_RESPONSE_CODE      0x200002
#define S3_CURLINFO_PRIVATE            (0x100000 + 21)
#define S3_CURLMOPT_PIPELINING         3
#define S3_CURLMOPT_MAX_TOTAL_CONNS    13
#define S3_CURLPIPE_MULTIPLEX          2L
#define S3_CURLMSG_DONE                1
#define S3_CURL_WAIT_POLLIN            0x0001

typedef struct S3CurlWaitFd {
    int   fd;
    short events;
    short revents;
} S3CurlWaitFd;

typedef struct S3CurlMsg {
    int   msg;
    void *easy_handle;
    union {
        void *whatever;
        int   result;
    } data;
} S3CurlMsg;

typedef struct S3CurlApi {
    void *dl_handle;
    int   loaded;
    int   (*global_init)(long flags);
    void *(*easy_init)(void);
    int   (*easy_setopt)(void *curl, int option, ...);
    void  (*easy_cleanup)(void *curl);
    int   (*easy_getinfo)(void *curl, int info, ...);
    void *(*slist_append)(void *list, const char *str);
    void  (*slist_free_all)(void *list);
    void *(*multi_init)(void);
    int   (*multi_cleanup)(void *multi);
    int   (*multi_add_handle)(void *multi, void *easy);
    int   (*multi_remove_handle)(void *multi, void *easy);
    int   (*multi_perform)(void *multi, int *running_handles);
    S3CurlMsg *(*multi_info_read)(void *multi, int *msgs_in_queue);
    int   (*multi_setopt)(void *multi, int option, ...);
    int   (*multi_poll)(void *multi, S3CurlWaitFd extra_fds[], unsigned int extra_nfds,
                        int timeout_ms, int *numfds);
    int   (*multi_wait)(void *multi, S3CurlWaitFd extra_fds[], unsigned int extra_nfds,
                        int timeout_ms, int *numfds);
} S3CurlApi;

static pthread_once_t g_curl_once = PTHREAD_ONCE_INIT;
static S3CurlApi      g_curl_api;

static int s3_load_sym(void *handle, const char *name, void *fn_out, size_t fn_size) {
    void *sym = dlsym(handle, name);
    if (!sym) return -1;
    memcpy(fn_out, &sym, fn_size);
    return 0;
}

static void s3_curl_load_once(void) {
    memset(&g_curl_api, 0, sizeof(g_curl_api));
    void *h = NULL;
#if defined(__APPLE__)
    h = dlopen("libcurl.4.dylib", RTLD_LAZY | RTLD_LOCAL);
    if (!h) h = dlopen("libcurl.dylib", RTLD_LAZY | RTLD_LOCAL);
#else
    h = dlopen("libcurl.so.4", RTLD_LAZY | RTLD_LOCAL);
    if (!h) h = dlopen("libcurl.so", RTLD_LAZY | RTLD_LOCAL);
#endif
    if (!h) return;

    int err = 0;
    err |= s3_load_sym(h, "curl_global_init", &g_curl_api.global_init, sizeof(g_curl_api.global_init));
    err |= s3_load_sym(h, "curl_easy_init", &g_curl_api.easy_init, sizeof(g_curl_api.easy_init));
    err |= s3_load_sym(h, "curl_easy_setopt", &g_curl_api.easy_setopt, sizeof(g_curl_api.easy_setopt));
    err |= s3_load_sym(h, "curl_easy_cleanup", &g_curl_api.easy_cleanup, sizeof(g_curl_api.easy_cleanup));
    err |= s3_load_sym(h, "curl_easy_getinfo", &g_curl_api.easy_getinfo, sizeof(g_curl_api.easy_getinfo));
    err |= s3_load_sym(h, "curl_slist_append", &g_curl_api.slist_append, sizeof(g_curl_api.slist_append));
    err |= s3_load_sym(h, "curl_slist_free_all", &g_curl_api.slist_free_all, sizeof(g_curl_api.slist_free_all));
    err |= s3_load_sym(h, "curl_multi_init", &g_curl_api.multi_init, sizeof(g_curl_api.multi_init));
    err |= s3_load_sym(h, "curl_multi_cleanup", &g_curl_api.multi_cleanup, sizeof(g_curl_api.multi_cleanup));
    err |= s3_load_sym(h, "curl_multi_add_handle", &g_curl_api.multi_add_handle, sizeof(g_curl_api.multi_add_handle));
    err |= s3_load_sym(h, "curl_multi_remove_handle", &g_curl_api.multi_remove_handle, sizeof(g_curl_api.multi_remove_handle));
    err |= s3_load_sym(h, "curl_multi_perform", &g_curl_api.multi_perform, sizeof(g_curl_api.multi_perform));
    err |= s3_load_sym(h, "curl_multi_info_read", &g_curl_api.multi_info_read, sizeof(g_curl_api.multi_info_read));
    err |= s3_load_sym(h, "curl_multi_setopt", &g_curl_api.multi_setopt, sizeof(g_curl_api.multi_setopt));
    /* Optional curl_multi_poll; require at least multi_poll or multi_wait */
    (void)s3_load_sym(h, "curl_multi_poll", &g_curl_api.multi_poll, sizeof(g_curl_api.multi_poll));
    (void)s3_load_sym(h, "curl_multi_wait", &g_curl_api.multi_wait, sizeof(g_curl_api.multi_wait));
    if (!g_curl_api.multi_poll && !g_curl_api.multi_wait) err = 1;

    if (err != 0) {
        dlclose(h);
        memset(&g_curl_api, 0, sizeof(g_curl_api));
        return;
    }

    if (g_curl_api.global_init(S3_CURL_GLOBAL_ALL) != 0) {
        dlclose(h);
        memset(&g_curl_api, 0, sizeof(g_curl_api));
        return;
    }
    g_curl_api.dl_handle = h;
    g_curl_api.loaded = 1;
}

typedef struct CurlXfer {
    void            *easy;
    void            *headers;
    S3HttpReq       *req;
    size_t           upload_pos;
    S3Buf            resp_body;
    char             etag[OBJ_MAX_ETAG_LEN + 1];
    size_t           etag_len;
    uint64_t         retry_after_ms;
    struct CurlXfer *prev;
    struct CurlXfer *next;
} CurlXfer;

typedef struct S3CurlClient {
    S3EndpointCfg   cfg;
    pthread_mutex_t mu;
    pthread_t       thread;
    int             wake_pipe[2];
    int             stop;

    S3HttpReq      *pending_head;
    S3HttpReq      *pending_tail;

    /* Reactor-thread-only */
    void           *multi;
    CurlXfer       *active_head;
    S3HttpReq      *backoff_head;
    uint64_t        rng_state;
} S3CurlClient;

static size_t s3_curl_write_cb(char *ptr, size_t size, size_t nmemb, void *userdata) {
    CurlXfer *x = (CurlXfer *)userdata;
    size_t total = size * nmemb;
    if (x->req->kind == HTTP_REQ_GET_RANGE || x->req->kind == HTTP_REQ_GET_HEAD) {
        if (s3_buf_append(&x->resp_body, ptr, total) != 0) return 0;
    }
    return total;
}

static size_t s3_curl_read_cb(char *buffer, size_t size, size_t nitems, void *userdata) {
    CurlXfer *x = (CurlXfer *)userdata;
    size_t max_bytes = size * nitems;
    if (!x->req->body || x->upload_pos >= x->req->body_len) return 0;
    size_t rem = (size_t)x->req->body_len - x->upload_pos;
    size_t take = rem < max_bytes ? rem : max_bytes;
    if (take > 0) {
        memcpy(buffer, x->req->body + x->upload_pos, take);
        x->upload_pos += take;
    }
    return take;
}

static size_t s3_curl_header_cb(char *buffer, size_t size, size_t nitems, void *userdata) {
    CurlXfer *x = (CurlXfer *)userdata;
    size_t total = size * nitems;
    if (total >= 5 && s3_strncasecmp(buffer, "HTTP/", 5) == 0) {
        /* Reset ETag and Retry-After on new response header block */
        x->etag[0] = '\0';
        x->etag_len = 0;
        x->retry_after_ms = 0;
        return total;
    }
    if (total >= 5 && s3_strncasecmp(buffer, "ETag:", 5) == 0) {
        const char *val = buffer + 5;
        const char *end = buffer + total;
        while (val < end && (*val == ' ' || *val == '\t')) val++;
        while (end > val && (end[-1] == '\r' || end[-1] == '\n' || end[-1] == ' ' || end[-1] == '\t')) end--;
        size_t len = (size_t)(end - val);
        if (len > OBJ_MAX_ETAG_LEN) len = OBJ_MAX_ETAG_LEN;
        if (len > 0) memcpy(x->etag, val, len);
        x->etag[len] = '\0';
        x->etag_len = len;
    } else if (total >= 12 && s3_strncasecmp(buffer, "Retry-After:", 12) == 0) {
        const char *val = buffer + 12;
        const char *end = buffer + total;
        while (val < end && (*val == ' ' || *val == '\t')) val++;
        while (end > val && (end[-1] == '\r' || end[-1] == '\n' || end[-1] == ' ' || end[-1] == '\t')) end--;
        if (val < end) {
            uint64_t secs = 0;
            int all_digits = 1;
            for (const char *p = val; p < end; p++) {
                if (*p < '0' || *p > '9') { all_digits = 0; break; }
                if (secs > 3600ULL) { secs = 3600ULL; }
                else { secs = secs * 10ULL + (uint64_t)(*p - '0'); }
            }
            if (all_digits) {
                x->retry_after_ms = secs * 1000ULL;
            }
        }
    }
    return total;
}

static void s3_curl_xfer_free(S3CurlClient *c, CurlXfer *x) {
    if (!x) return;
    if (x->prev) x->prev->next = x->next;
    else if (c->active_head == x) c->active_head = x->next;
    if (x->next) x->next->prev = x->prev;

    if (x->easy) {
        g_curl_api.multi_remove_handle(c->multi, x->easy);
        g_curl_api.easy_cleanup(x->easy);
    }
    if (x->headers) {
        g_curl_api.slist_free_all(x->headers);
    }
    s3_buf_free(&x->resp_body);
    http_req_free(x->req);
    free(x);
}

static int s3_curl_start_req(S3CurlClient *c, S3HttpReq *req) {
    CurlXfer *x = (CurlXfer *)calloc(1, sizeof(CurlXfer));
    if (!x) return -1;
    x->req = req;
    s3_buf_init(&x->resp_body);

    const char *method = "GET";
    switch (req->kind) {
    case HTTP_REQ_GET_RANGE:
    case HTTP_REQ_GET_HEAD: method = "GET"; break;
    case HTTP_REQ_PUT:
    case HTTP_REQ_PUT_CAS:  method = "PUT"; break;
    case HTTP_REQ_DELETE:   method = "DELETE"; break;
    }

    S3Buf uri, url;
    if (s3_build_canonical_uri(&c->cfg, req->key, &uri) != 0) {
        free(x);
        return -1;
    }
    s3_buf_init(&url);
    int err = 0;
    err |= s3_buf_append_str(&url, c->cfg.is_https ? "https://" : "http://");
    err |= s3_buf_append_str(&url, c->cfg.host_hdr);
    err |= s3_buf_append(&url, uri.data, uri.len);

    char range_buf[64];
    range_buf[0] = '\0';
    if (req->kind == HTTP_REQ_GET_RANGE && req->length > 0) {
        uint64_t end = req->offset + req->length - 1ULL;
        snprintf(range_buf, sizeof(range_buf), "bytes=%llu-%llu",
                 (unsigned long long)req->offset, (unsigned long long)end);
    }

    S3SigV4Input sin;
    memset(&sin, 0, sizeof(sin));
    sin.method = method;
    sin.canonical_uri = (const char *)uri.data;
    sin.canonical_query = "";
    sin.host_hdr = c->cfg.host_hdr;
    sin.region = c->cfg.region;
    sin.access_key = c->cfg.access_key;
    sin.secret_key = c->cfg.secret_key;
    sin.session_token = c->cfg.session_token;
    sin.range_hdr = range_buf[0] ? range_buf : NULL;
    sin.if_match = req->if_match;
    sin.if_none_match = req->if_none_match;
    sin.body = req->body;
    sin.body_len = (size_t)req->body_len;

    S3SigV4Output sout;
    if (err != 0 || s3_sigv4_sign(&sin, &sout) != 0) {
        s3_buf_free(&uri);
        s3_buf_free(&url);
        free(x);
        return -1;
    }
    s3_buf_free(&uri);

    void *easy = g_curl_api.easy_init();
    if (!easy) {
        s3_buf_free(&url);
        free(x);
        return -1;
    }

    void *hdrs = NULL;
    char hline[1280];
    snprintf(hline, sizeof(hline), "x-amz-content-sha256: %s", sout.payload_hash);
    hdrs = g_curl_api.slist_append(hdrs, hline);
    snprintf(hline, sizeof(hline), "x-amz-date: %s", sout.amz_date);
    hdrs = g_curl_api.slist_append(hdrs, hline);

    if (c->cfg.session_token[0]) {
        S3Buf tok;
        s3_buf_init(&tok);
        if (s3_buf_append_str(&tok, "x-amz-security-token: ") == 0 &&
            s3_buf_append_str(&tok, c->cfg.session_token) == 0) {
            hdrs = g_curl_api.slist_append(hdrs, (const char *)tok.data);
        }
        s3_buf_free(&tok);
    }
    if (sout.has_auth) {
        snprintf(hline, sizeof(hline), "Authorization: %s", sout.auth_header);
        hdrs = g_curl_api.slist_append(hdrs, hline);
    }
    if (range_buf[0]) {
        snprintf(hline, sizeof(hline), "Range: %s", range_buf);
        hdrs = g_curl_api.slist_append(hdrs, hline);
    }
    if (req->if_match && req->if_match[0]) {
        snprintf(hline, sizeof(hline), "If-Match: %s", req->if_match);
        hdrs = g_curl_api.slist_append(hdrs, hline);
    }
    if (req->if_none_match && req->if_none_match[0]) {
        snprintf(hline, sizeof(hline), "If-None-Match: %s", req->if_none_match);
        hdrs = g_curl_api.slist_append(hdrs, hline);
    }
    /* Suppress 100-continue delay on PUT */
    hdrs = g_curl_api.slist_append(hdrs, "Expect:");

    g_curl_api.easy_setopt(easy, S3_CURLOPT_URL, (const char *)url.data);
    g_curl_api.easy_setopt(easy, S3_CURLOPT_CUSTOMREQUEST, method);
    g_curl_api.easy_setopt(easy, S3_CURLOPT_HTTPHEADER, hdrs);
    g_curl_api.easy_setopt(easy, S3_CURLOPT_WRITEFUNCTION, s3_curl_write_cb);
    g_curl_api.easy_setopt(easy, S3_CURLOPT_WRITEDATA, x);
    g_curl_api.easy_setopt(easy, S3_CURLOPT_HEADERFUNCTION, s3_curl_header_cb);
    g_curl_api.easy_setopt(easy, S3_CURLOPT_HEADERDATA, x);
    g_curl_api.easy_setopt(easy, S3_CURLOPT_NOSIGNAL, 1L);
    g_curl_api.easy_setopt(easy, S3_CURLOPT_HTTP_VERSION, S3_CURL_HTTP_VERSION_2TLS);
    g_curl_api.easy_setopt(easy, S3_CURLOPT_PIPEWAIT, 1L);
    g_curl_api.easy_setopt(easy, S3_CURLOPT_CONNECTTIMEOUT, 15L);
    g_curl_api.easy_setopt(easy, S3_CURLOPT_TIMEOUT, 60L);
    g_curl_api.easy_setopt(easy, S3_CURLOPT_PRIVATE, x);

    if (req->kind == HTTP_REQ_PUT || req->kind == HTTP_REQ_PUT_CAS) {
        g_curl_api.easy_setopt(easy, S3_CURLOPT_UPLOAD, 1L);
        g_curl_api.easy_setopt(easy, S3_CURLOPT_READFUNCTION, s3_curl_read_cb);
        g_curl_api.easy_setopt(easy, S3_CURLOPT_READDATA, x);
        g_curl_api.easy_setopt(easy, S3_CURLOPT_INFILESIZE_LARGE, (int64_t)req->body_len);
    }

    s3_buf_free(&url);

    x->easy = easy;
    x->headers = hdrs;
    if (g_curl_api.multi_add_handle(c->multi, easy) != 0) {
        g_curl_api.easy_cleanup(easy);
        g_curl_api.slist_free_all(hdrs);
        free(x);
        return -1;
    }

    x->next = c->active_head;
    if (c->active_head) c->active_head->prev = x;
    c->active_head = x;
    return 0;
}

static void *s3_curl_reactor_thread(void *arg) {
    S3CurlClient *c = (S3CurlClient *)arg;
    c->multi = g_curl_api.multi_init();
    if (!c->multi) return NULL;
    g_curl_api.multi_setopt(c->multi, S3_CURLMOPT_PIPELINING, S3_CURLPIPE_MULTIPLEX);
    g_curl_api.multi_setopt(c->multi, S3_CURLMOPT_MAX_TOTAL_CONNS, (long)HTTP_MAX_CONNS);
    c->rng_state = sqlite_obj_rand_u64();

    for (;;) {
        uint64_t now = s3_mono_ns();

        pthread_mutex_lock(&c->mu);
        int stopping = c->stop;
        S3HttpReq *batch = c->pending_head;
        c->pending_head = c->pending_tail = NULL;
        pthread_mutex_unlock(&c->mu);

        if (stopping) {
            while (batch) {
                S3HttpReq *nxt = batch->next;
                if (batch->cb) batch->cb(batch->cb_ctx, DB_OBJ_ERR, NULL, 0, NULL, 0);
                http_req_free(batch);
                batch = nxt;
            }
            break;
        }

        /* Start any due throttle-backoff retries first */
        while (c->backoff_head && c->backoff_head->retry_at_ns <= now) {
            S3HttpReq *r = c->backoff_head;
            c->backoff_head = r->next;
            r->next = NULL;
            if (s3_curl_start_req(c, r) != 0) {
                if (r->cb) r->cb(r->cb_ctx, DB_OBJ_ERR, NULL, 0, NULL, 0);
                http_req_free(r);
            }
        }

        while (batch) {
            S3HttpReq *nxt = batch->next;
            batch->next = NULL;
            if (s3_curl_start_req(c, batch) != 0) {
                if (batch->cb) batch->cb(batch->cb_ctx, DB_OBJ_ERR, NULL, 0, NULL, 0);
                http_req_free(batch);
            }
            batch = nxt;
        }

        int running = 0;
        g_curl_api.multi_perform(c->multi, &running);

        /* Reap completed transfers */
        int msgs_left = 0;
        S3CurlMsg *msg;
        while ((msg = g_curl_api.multi_info_read(c->multi, &msgs_left)) != NULL) {
            if (msg->msg != S3_CURLMSG_DONE) continue;
            CurlXfer *x = NULL;
            g_curl_api.easy_getinfo(msg->easy_handle, S3_CURLINFO_PRIVATE, &x);
            if (!x) continue;

            int status = DB_OBJ_ERR;
            if (msg->data.result == 0) {
                long http_code = 0;
                g_curl_api.easy_getinfo(msg->easy_handle, S3_CURLINFO_RESPONSE_CODE, &http_code);
                if (s3_http_status_is_throttle(http_code) &&
                    x->req && x->req->throttle_retries < HTTP_THROTTLE_MAX_RETRIES) {
                    S3HttpReq *req = x->req;
                    uint64_t retry_after_ms = x->retry_after_ms;
                    x->req = NULL; /* detach so s3_curl_xfer_free preserves req */
                    s3_curl_xfer_free(c, x);
                    uint64_t now_r = s3_mono_ns();
                    uint64_t delay_ms = s3_throttle_backoff_ms(
                        req->throttle_retries, retry_after_ms, &c->rng_state);
                    req->throttle_retries++;
                    req->retry_at_ns = now_r + delay_ms * 1000000ULL;
                    http_backoff_insert(&c->backoff_head, req);
                    continue;
                }
                status = s3_map_http_status(http_code);
            }

            db_obj_complete_cb cb = x->req->cb;
            void *cb_ctx = x->req->cb_ctx;
            uint8_t *data = NULL;
            uint64_t len = 0;
            char etag[OBJ_MAX_ETAG_LEN + 1];
            size_t elen = 0;

            if (status == DB_OBJ_OK) {
                if ((x->req->kind == HTTP_REQ_GET_RANGE || x->req->kind == HTTP_REQ_GET_HEAD) &&
                    x->resp_body.len > 0) {
                    data = x->resp_body.data;
                    len = (uint64_t)x->resp_body.len;
                    s3_buf_init(&x->resp_body);
                }
                if (x->etag_len > 0) {
                    memcpy(etag, x->etag, x->etag_len + 1);
                    elen = x->etag_len;
                }
            }

            s3_curl_xfer_free(c, x);
            if (cb) {
                cb(cb_ctx, status, data, len, elen ? etag : NULL, (uint64_t)elen);
            }
            free(data);
        }

        S3CurlWaitFd wfd;
        wfd.fd = c->wake_pipe[0];
        wfd.events = S3_CURL_WAIT_POLLIN;
        wfd.revents = 0;
        int numfds = 0;
        int timeout_ms = running > 0 ? 100 : 500;
        if (c->backoff_head) {
            uint64_t now_w = s3_mono_ns();
            uint64_t next_ns = c->backoff_head->retry_at_ns;
            if (next_ns <= now_w) {
                continue;
            }
            uint64_t diff_ms = (next_ns - now_w + 999999ULL) / 1000000ULL;
            if (diff_ms < (uint64_t)timeout_ms) {
                timeout_ms = (int)diff_ms;
            }
        }
        if (g_curl_api.multi_poll) {
            g_curl_api.multi_poll(c->multi, &wfd, 1, timeout_ms, &numfds);
        } else {
            g_curl_api.multi_wait(c->multi, &wfd, 1, timeout_ms, &numfds);
        }
        if (wfd.revents & S3_CURL_WAIT_POLLIN) {
            uint8_t drain[64];
            while (read(c->wake_pipe[0], drain, sizeof(drain)) > 0) {}
        }
    }

    while (c->active_head) {
        CurlXfer *x = c->active_head;
        db_obj_complete_cb cb = x->req->cb;
        void *cb_ctx = x->req->cb_ctx;
        s3_curl_xfer_free(c, x);
        if (cb) cb(cb_ctx, DB_OBJ_ERR, NULL, 0, NULL, 0);
    }
    S3HttpReq *brem = c->backoff_head;
    c->backoff_head = NULL;
    while (brem) {
        S3HttpReq *nxt = brem->next;
        if (brem->cb) brem->cb(brem->cb_ctx, DB_OBJ_ERR, NULL, 0, NULL, 0);
        http_req_free(brem);
        brem = nxt;
    }
    g_curl_api.multi_cleanup(c->multi);
    c->multi = NULL;
    return NULL;
}

static int s3_curl_enqueue(S3CurlClient *c, S3HttpReq *req) {
    if (!c || !req) {
        http_req_free(req);
        return DB_OBJ_ERR;
    }
    pthread_mutex_lock(&c->mu);
    if (c->stop) {
        pthread_mutex_unlock(&c->mu);
        http_req_free(req);
        return DB_OBJ_ERR;
    }
    if (c->pending_tail) {
        c->pending_tail->next = req;
    } else {
        c->pending_head = req;
    }
    c->pending_tail = req;
    pthread_mutex_unlock(&c->mu);

    uint8_t b = 1;
    ssize_t wr = write(c->wake_pipe[1], &b, 1);
    (void)wr;
    return DB_OBJ_OK;
}

static int s3_curl_get_range_async(void *ctx, const char *key, uint64_t offset, uint64_t length,
                                   db_obj_complete_cb cb, void *cb_ctx) {
    if (!key) return DB_OBJ_ERR;
    S3HttpReq *r = (S3HttpReq *)calloc(1, sizeof(S3HttpReq));
    if (!r) return DB_OBJ_ERR;
    r->kind = HTTP_REQ_GET_RANGE;
    r->key = s3_strdup_n(key, strlen(key));
    if (!r->key) { free(r); return DB_OBJ_ERR; }
    r->offset = offset;
    r->length = length;
    r->cb = cb;
    r->cb_ctx = cb_ctx;
    return s3_curl_enqueue((S3CurlClient *)ctx, r);
}

static int s3_curl_get_head_async(void *ctx, const char *key,
                                  db_obj_complete_cb cb, void *cb_ctx) {
    if (!key) return DB_OBJ_ERR;
    S3HttpReq *r = (S3HttpReq *)calloc(1, sizeof(S3HttpReq));
    if (!r) return DB_OBJ_ERR;
    r->kind = HTTP_REQ_GET_HEAD;
    r->key = s3_strdup_n(key, strlen(key));
    if (!r->key) { free(r); return DB_OBJ_ERR; }
    r->cb = cb;
    r->cb_ctx = cb_ctx;
    return s3_curl_enqueue((S3CurlClient *)ctx, r);
}

static int s3_curl_get_head_if_none_match_async(void *ctx, const char *key,
                                                const char *if_none_match_etag, uint64_t etag_len,
                                                db_obj_complete_cb cb, void *cb_ctx) {
    if (!key) return DB_OBJ_ERR;
    S3HttpReq *r = (S3HttpReq *)calloc(1, sizeof(S3HttpReq));
    if (!r) return DB_OBJ_ERR;
    r->kind = HTTP_REQ_GET_HEAD;
    r->key = s3_strdup_n(key, strlen(key));
    if (!r->key) { free(r); return DB_OBJ_ERR; }
    if (if_none_match_etag && etag_len > 0) {
        r->if_none_match = s3_strdup_n(if_none_match_etag, (size_t)etag_len);
        if (!r->if_none_match) { http_req_free(r); return DB_OBJ_ERR; }
    }
    r->cb = cb;
    r->cb_ctx = cb_ctx;
    return s3_curl_enqueue((S3CurlClient *)ctx, r);
}

static int s3_curl_put_async(void *ctx, const char *key, const uint8_t *data, uint64_t len,
                             db_obj_complete_cb cb, void *cb_ctx) {
    if (!key) return DB_OBJ_ERR;
    S3HttpReq *r = (S3HttpReq *)calloc(1, sizeof(S3HttpReq));
    if (!r) return DB_OBJ_ERR;
    r->kind = HTTP_REQ_PUT;
    r->key = s3_strdup_n(key, strlen(key));
    if (!r->key) { free(r); return DB_OBJ_ERR; }
    if (len > 0) {
        if (!data) { http_req_free(r); return DB_OBJ_ERR; }
        r->body = (uint8_t *)malloc((size_t)len);
        if (!r->body) { http_req_free(r); return DB_OBJ_ERR; }
        memcpy(r->body, data, (size_t)len);
        r->body_len = len;
    }
    r->cb = cb;
    r->cb_ctx = cb_ctx;
    return s3_curl_enqueue((S3CurlClient *)ctx, r);
}

static int s3_curl_put_cas_async(void *ctx, const char *key,
                                 const char *if_match_etag, uint64_t etag_len,
                                 const uint8_t *data, uint64_t len,
                                 db_obj_complete_cb cb, void *cb_ctx) {
    if (!key) return DB_OBJ_ERR;
    S3HttpReq *r = (S3HttpReq *)calloc(1, sizeof(S3HttpReq));
    if (!r) return DB_OBJ_ERR;
    r->kind = HTTP_REQ_PUT_CAS;
    r->key = s3_strdup_n(key, strlen(key));
    if (!r->key) { free(r); return DB_OBJ_ERR; }
    if (if_match_etag && etag_len > 0) {
        r->if_match = s3_strdup_n(if_match_etag, (size_t)etag_len);
        if (!r->if_match) { http_req_free(r); return DB_OBJ_ERR; }
    } else {
        r->if_none_match = s3_strdup_n("*", 1);
        if (!r->if_none_match) { http_req_free(r); return DB_OBJ_ERR; }
    }
    if (len > 0) {
        if (!data) { http_req_free(r); return DB_OBJ_ERR; }
        r->body = (uint8_t *)malloc((size_t)len);
        if (!r->body) { http_req_free(r); return DB_OBJ_ERR; }
        memcpy(r->body, data, (size_t)len);
        r->body_len = len;
    }
    r->cb = cb;
    r->cb_ctx = cb_ctx;
    return s3_curl_enqueue((S3CurlClient *)ctx, r);
}

static int s3_curl_delete_async(void *ctx, const char *key,
                                db_obj_complete_cb cb, void *cb_ctx) {
    if (!key) return DB_OBJ_ERR;
    S3HttpReq *r = (S3HttpReq *)calloc(1, sizeof(S3HttpReq));
    if (!r) return DB_OBJ_ERR;
    r->kind = HTTP_REQ_DELETE;
    r->key = s3_strdup_n(key, strlen(key));
    if (!r->key) { free(r); return DB_OBJ_ERR; }
    r->cb = cb;
    r->cb_ctx = cb_ctx;
    return s3_curl_enqueue((S3CurlClient *)ctx, r);
}

static void s3_curl_destroy(void *ctx) {
    S3CurlClient *c = (S3CurlClient *)ctx;
    if (!c) return;
    pthread_mutex_lock(&c->mu);
    c->stop = 1;
    pthread_mutex_unlock(&c->mu);
    uint8_t b = 1;
    ssize_t wr = write(c->wake_pipe[1], &b, 1);
    (void)wr;
    pthread_join(c->thread, NULL);
    close(c->wake_pipe[0]);
    close(c->wake_pipe[1]);
    pthread_mutex_destroy(&c->mu);
    free(c);
}

static const db_object_store_ops g_s3_curl_ops = {
    .get_range_async              = s3_curl_get_range_async,
    .get_head_async               = s3_curl_get_head_async,
    .put_async                    = s3_curl_put_async,
    .put_cas_async                = s3_curl_put_cas_async,
    .delete_async                 = s3_curl_delete_async,
    .destroy                      = s3_curl_destroy,
    .get_head_if_none_match_async = s3_curl_get_head_if_none_match_async
};

static S3CurlClient *s3_curl_client_create(const S3EndpointCfg *cfg) {
    pthread_once(&g_curl_once, s3_curl_load_once);
    if (!g_curl_api.loaded) return NULL;

    S3CurlClient *c = (S3CurlClient *)calloc(1, sizeof(S3CurlClient));
    if (!c) return NULL;
    c->cfg = *cfg;
    if (pipe(c->wake_pipe) != 0) {
        free(c);
        return NULL;
    }
    s3_set_cloexec(c->wake_pipe[0]);
    s3_set_cloexec(c->wake_pipe[1]);
    (void)s3_set_nonblock(c->wake_pipe[0]);
    (void)s3_set_nonblock(c->wake_pipe[1]);

    if (pthread_mutex_init(&c->mu, NULL) != 0) {
        close(c->wake_pipe[0]);
        close(c->wake_pipe[1]);
        free(c);
        return NULL;
    }
    if (pthread_create(&c->thread, NULL, s3_curl_reactor_thread, c) != 0) {
        pthread_mutex_destroy(&c->mu);
        close(c->wake_pipe[0]);
        close(c->wake_pipe[1]);
        free(c);
        return NULL;
    }
    return c;
}

/* =========================================================================
 * 6b. Refcounted Shared S3 Client Pool (shares 1 HTTP/curl client & thread
 *     across all prefixes targeting the same bucket/endpoint)
 * ========================================================================= */

typedef struct S3SharedClientEntry {
    S3EndpointCfg               cfg;
    const db_object_store_ops  *inner_ops;
    void                       *inner_ctx;
    uint64_t                    refs;
    struct S3SharedClientEntry *next;
} S3SharedClientEntry;

static pthread_mutex_t      g_s3_client_mu   = PTHREAD_MUTEX_INITIALIZER;
static S3SharedClientEntry *g_s3_client_head = NULL;

static int s3_endpoint_cfg_eq(const S3EndpointCfg *a, const S3EndpointCfg *b) {
    return a->is_https == b->is_https &&
           a->path_style == b->path_style &&
           a->port == b->port &&
           strcmp(a->host, b->host) == 0 &&
           strcmp(a->host_hdr, b->host_hdr) == 0 &&
           strcmp(a->base_path, b->base_path) == 0 &&
           strcmp(a->bucket, b->bucket) == 0 &&
           strcmp(a->region, b->region) == 0 &&
           strcmp(a->access_key, b->access_key) == 0 &&
           strcmp(a->secret_key, b->secret_key) == 0 &&
           strcmp(a->session_token, b->session_token) == 0;
}

static int s3_shared_get_range_async(void *ctx, const char *key, uint64_t offset, uint64_t length,
                                     db_obj_complete_cb cb, void *cb_ctx) {
    S3SharedClientEntry *e = (S3SharedClientEntry *)ctx;
    return e->inner_ops->get_range_async(e->inner_ctx, key, offset, length, cb, cb_ctx);
}

static int s3_shared_get_head_async(void *ctx, const char *key,
                                    db_obj_complete_cb cb, void *cb_ctx) {
    S3SharedClientEntry *e = (S3SharedClientEntry *)ctx;
    return e->inner_ops->get_head_async(e->inner_ctx, key, cb, cb_ctx);
}

static int s3_shared_get_head_inm_async(void *ctx, const char *key,
                                        const char *if_none_match_etag, uint64_t etag_len,
                                        db_obj_complete_cb cb, void *cb_ctx) {
    S3SharedClientEntry *e = (S3SharedClientEntry *)ctx;
    if (e->inner_ops->get_head_if_none_match_async) {
        return e->inner_ops->get_head_if_none_match_async(
            e->inner_ctx, key, if_none_match_etag, etag_len, cb, cb_ctx);
    }
    return e->inner_ops->get_head_async(e->inner_ctx, key, cb, cb_ctx);
}

static int s3_shared_put_async(void *ctx, const char *key, const uint8_t *data, uint64_t len,
                               db_obj_complete_cb cb, void *cb_ctx) {
    S3SharedClientEntry *e = (S3SharedClientEntry *)ctx;
    return e->inner_ops->put_async(e->inner_ctx, key, data, len, cb, cb_ctx);
}

static int s3_shared_put_cas_async(void *ctx, const char *key,
                                   const char *if_match_etag, uint64_t etag_len,
                                   const uint8_t *data, uint64_t len,
                                   db_obj_complete_cb cb, void *cb_ctx) {
    S3SharedClientEntry *e = (S3SharedClientEntry *)ctx;
    return e->inner_ops->put_cas_async(e->inner_ctx, key, if_match_etag, etag_len, data, len, cb, cb_ctx);
}

static int s3_shared_delete_async(void *ctx, const char *key,
                                  db_obj_complete_cb cb, void *cb_ctx) {
    S3SharedClientEntry *e = (S3SharedClientEntry *)ctx;
    return e->inner_ops->delete_async(e->inner_ctx, key, cb, cb_ctx);
}

static void s3_shared_destroy(void *ctx) {
    S3SharedClientEntry *e = (S3SharedClientEntry *)ctx;
    if (!e) return;
    int do_free = 0;
    pthread_mutex_lock(&g_s3_client_mu);
    if (e->refs > 0) e->refs--;
    if (e->refs == 0) {
        S3SharedClientEntry **pp = &g_s3_client_head;
        while (*pp) {
            if (*pp == e) {
                *pp = e->next;
                break;
            }
            pp = &(*pp)->next;
        }
        do_free = 1;
    }
    pthread_mutex_unlock(&g_s3_client_mu);
    if (do_free) {
        if (e->inner_ops && e->inner_ops->destroy) {
            e->inner_ops->destroy(e->inner_ctx);
        }
        free(e);
    }
}

static const db_object_store_ops g_s3_shared_ops = {
    .get_range_async              = s3_shared_get_range_async,
    .get_head_async               = s3_shared_get_head_async,
    .put_async                    = s3_shared_put_async,
    .put_cas_async                = s3_shared_put_cas_async,
    .delete_async                 = s3_shared_delete_async,
    .destroy                      = s3_shared_destroy,
    .get_head_if_none_match_async = s3_shared_get_head_inm_async
};

static S3SharedClientEntry *s3_shared_client_open(const S3EndpointCfg *cfg,
                                                  const db_object_store_ops **out_ops) {
    pthread_mutex_lock(&g_s3_client_mu);
    for (S3SharedClientEntry *it = g_s3_client_head; it; it = it->next) {
        if (s3_endpoint_cfg_eq(&it->cfg, cfg)) {
            it->refs++;
            pthread_mutex_unlock(&g_s3_client_mu);
            *out_ops = &g_s3_shared_ops;
            return it;
        }
    }
    pthread_mutex_unlock(&g_s3_client_mu);

    const db_object_store_ops *iops = NULL;
    void *ictx = NULL;
    if (cfg->is_https) {
        ictx = s3_curl_client_create(cfg);
        iops = &g_s3_curl_ops;
    } else {
        ictx = s3_http_client_create(cfg);
        iops = &g_s3_http_ops;
    }
    if (!ictx) return NULL;

    S3SharedClientEntry *ne = (S3SharedClientEntry *)calloc(1, sizeof(S3SharedClientEntry));
    if (!ne) {
        if (iops->destroy) iops->destroy(ictx);
        return NULL;
    }
    ne->cfg = *cfg;
    ne->inner_ops = iops;
    ne->inner_ctx = ictx;
    ne->refs = 1;

    pthread_mutex_lock(&g_s3_client_mu);
    for (S3SharedClientEntry *it = g_s3_client_head; it; it = it->next) {
        if (s3_endpoint_cfg_eq(&it->cfg, cfg)) {
            it->refs++;
            pthread_mutex_unlock(&g_s3_client_mu);
            if (iops->destroy) iops->destroy(ictx);
            free(ne);
            *out_ops = &g_s3_shared_ops;
            return it;
        }
    }
    ne->next = g_s3_client_head;
    g_s3_client_head = ne;
    pthread_mutex_unlock(&g_s3_client_mu);
    *out_ops = &g_s3_shared_ops;
    return ne;
}

uint64_t sqlite_obj_shared_client_count(void) {
    uint64_t n = 0;
    pthread_mutex_lock(&g_s3_client_mu);
    for (S3SharedClientEntry *it = g_s3_client_head; it; it = it->next) {
        n++;
    }
    pthread_mutex_unlock(&g_s3_client_mu);
    return n;
}

int32_t sqlite_obj_has_misses(void) { return 0; }
void    sqlite_obj_clear_misses(void) {}

/* =========================================================================
 * 7. Global Sharded Request & Waiter Registry (`ObjReq`)
 * ========================================================================= */

typedef struct ObjStore ObjStore;

typedef enum ObjReqKind {
    REQ_READ_CHUNK = 0,
    REQ_PUT_SEG,
    REQ_GET_HEAD,
    REQ_CAS_HEAD,
    REQ_DELETE_SEG,
    REQ_DELETE_META,
    REQ_BARRIER,
    REQ_TIMER
} ObjReqKind;

typedef struct WaiterNode {
    sqlite_obj_wake_cb cb;
    void              *ctx;
    struct WaiterNode *next;
} WaiterNode;

typedef struct ObjReq {
    uint64_t          id;
    ObjReqKind        kind;
    ObjStore         *store;

    /* Chunk / segment metadata */
    uint64_t          seg_id;
    uint64_t          chunk_idx;
    uint64_t          chunk_start_page;
    uint64_t          chunk_pages;
    uint64_t          req_write_len;

    /* Copy of segment payload for warming ring/disk cache on PUT_SEG success */
    uint8_t          *put_data;
    uint64_t          put_len;

    /* Protected by g_req_shards[id & (OBJ_REQ_SHARDS - 1)].mu */
    int               backend_done;
    int               status;
    uint32_t          refs;
    uint32_t          blocking_waiters;
    uint8_t          *resp_data;
    uint64_t          resp_len;
    char              resp_etag[OBJ_MAX_ETAG_LEN + 1];
    uint64_t          resp_etag_len;
    WaiterNode       *waiters;

    struct ObjReq    *hash_next;
} ObjReq;

typedef struct ReqShard {
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    ObjReq         *buckets[OBJ_REQ_SHARD_BUCKETS];
} ReqShard;

static pthread_once_t   g_reqs_once = PTHREAD_ONCE_INIT;
static ReqShard         g_req_shards[OBJ_REQ_SHARDS];
static _Atomic uint64_t g_next_req_id = 1;

static void req_shards_init(void) {
    for (size_t i = 0; i < OBJ_REQ_SHARDS; i++) {
        pthread_mutex_init(&g_req_shards[i].mu, NULL);
        pthread_cond_init(&g_req_shards[i].cv, NULL);
        memset(g_req_shards[i].buckets, 0, sizeof(g_req_shards[i].buckets));
    }
}

static inline ReqShard *req_shard_for(uint64_t req_id) {
    pthread_once(&g_reqs_once, req_shards_init);
    return &g_req_shards[req_id & (OBJ_REQ_SHARDS - 1)];
}

static inline size_t req_bucket_for(uint64_t req_id) {
    return (size_t)((req_id / OBJ_REQ_SHARDS) & (OBJ_REQ_SHARD_BUCKETS - 1));
}

static ObjReq *req_find_locked(ReqShard *sh, uint64_t req_id) {
    size_t b = req_bucket_for(req_id);
    for (ObjReq *r = sh->buckets[b]; r; r = r->hash_next) {
        if (r->id == req_id) return r;
    }
    return NULL;
}

static void req_insert_locked(ReqShard *sh, ObjReq *req) {
    size_t b = req_bucket_for(req->id);
    req->hash_next = sh->buckets[b];
    sh->buckets[b] = req;
}

static void req_remove_locked(ReqShard *sh, ObjReq *req) {
    size_t b = req_bucket_for(req->id);
    ObjReq **pp = &sh->buckets[b];
    while (*pp) {
        if (*pp == req) {
            *pp = req->hash_next;
            req->hash_next = NULL;
            return;
        }
        pp = &(*pp)->hash_next;
    }
}

static void obj_req_free(ObjReq *req) {
    if (!req) return;
    free(req->put_data);
    free(req->resp_data);
    WaiterNode *w = req->waiters;
    while (w) {
        WaiterNode *nxt = w->next;
        free(w);
        w = nxt;
    }
    free(req);
}

static void obj_req_release_by_id(uint64_t req_id) {
    if (req_id == 0) return;
    ReqShard *sh = req_shard_for(req_id);
    ObjReq *to_free = NULL;
    pthread_mutex_lock(&sh->mu);
    ObjReq *req = req_find_locked(sh, req_id);
    if (req) {
        if (req->refs > 0) req->refs--;
        if (req->refs == 0) {
            req_remove_locked(sh, req);
            to_free = req;
        }
    }
    pthread_mutex_unlock(&sh->mu);
    obj_req_free(to_free);
}

void sqlite_obj_register_waiter(uint64_t req_id, sqlite_obj_wake_cb wake_cb, void *ctx) {
    if (!wake_cb) return;
    if (req_id == 0) {
        wake_cb(ctx, req_id, DB_OBJ_ERR);
        return;
    }
    ReqShard *sh = req_shard_for(req_id);
    int ready = 0;
    int64_t st = DB_OBJ_ERR;

    pthread_mutex_lock(&sh->mu);
    ObjReq *req = req_find_locked(sh, req_id);
    if (!req) {
        ready = 1;
        st = DB_OBJ_ERR;
    } else if (req->backend_done) {
        ready = 1;
        st = (int64_t)req->status;
    } else {
        WaiterNode *wn = (WaiterNode *)malloc(sizeof(WaiterNode));
        if (wn) {
            wn->cb = wake_cb;
            wn->ctx = ctx;
            wn->next = req->waiters;
            req->waiters = wn;
        } else {
            /* OOM fallback: wake immediately with error */
            ready = 1;
            st = DB_OBJ_ERR;
        }
    }
    pthread_mutex_unlock(&sh->mu);

    if (ready) {
        wake_cb(ctx, req_id, st);
    }
}

int64_t sqlite_obj_wait_blocking(uint64_t req_id) {
    if (req_id == 0) return DB_OBJ_OK;
    ReqShard *sh = req_shard_for(req_id);
    ObjReq *to_free = NULL;

    pthread_mutex_lock(&sh->mu);
    ObjReq *req = req_find_locked(sh, req_id);
    if (!req) {
        pthread_mutex_unlock(&sh->mu);
        return DB_OBJ_ERR;
    }
    req->refs++;
    req->blocking_waiters++;
    while (!req->backend_done) {
        pthread_cond_wait(&sh->cv, &sh->mu);
    }
    int64_t st = (int64_t)req->status;
    req->blocking_waiters--;
    req->refs--;
    if (req->refs == 0) {
        req_remove_locked(sh, req);
        to_free = req;
    }
    pthread_mutex_unlock(&sh->mu);

    obj_req_free(to_free);
    return st;
}

int32_t sqlite_obj_req_is_ready(uint64_t req_id) {
    if (req_id == 0) return 1;
    ReqShard *sh = req_shard_for(req_id);
    pthread_mutex_lock(&sh->mu);
    ObjReq *req = req_find_locked(sh, req_id);
    int32_t ready = (!req || req->backend_done) ? 1 : 0;
    pthread_mutex_unlock(&sh->mu);
    return ready;
}

/* ---- Barrier Waiter Primitives ---- */

static uint64_t obj_barrier_create_kind(ObjReqKind kind) {
    ObjReq *req = (ObjReq *)calloc(1, sizeof(ObjReq));
    if (!req) return 0;

    uint64_t rid = atomic_fetch_add_explicit(&g_next_req_id, 1, memory_order_relaxed);
    if (rid == 0) {
        rid = atomic_fetch_add_explicit(&g_next_req_id, 1, memory_order_relaxed);
    }
    req->id = rid;
    req->kind = kind;
    req->store = NULL;
    req->refs = 2; /* 1 ref for completer, 1 ref for waiter/owner */

    ReqShard *sh = req_shard_for(rid);
    pthread_mutex_lock(&sh->mu);
    req_insert_locked(sh, req);
    pthread_mutex_unlock(&sh->mu);
    return rid;
}

uint64_t sqlite_obj_barrier_create(void) {
    return obj_barrier_create_kind(REQ_BARRIER);
}

void sqlite_obj_barrier_complete(uint64_t req_id, int64_t status) {
    if (req_id == 0) return;
    ReqShard *sh = req_shard_for(req_id);
    WaiterNode *waiters = NULL;
    ObjReq *to_free = NULL;

    pthread_mutex_lock(&sh->mu);
    ObjReq *req = req_find_locked(sh, req_id);
    if (!req || req->backend_done) {
        pthread_mutex_unlock(&sh->mu);
        return;
    }
    req->status = (int)status;
    req->backend_done = 1;
    waiters = req->waiters;
    req->waiters = NULL;
    if (req->blocking_waiters > 0) {
        pthread_cond_broadcast(&sh->cv);
    }
    if (req->refs > 0) req->refs--;
    if (req->refs == 0) {
        req_remove_locked(sh, req);
        to_free = req;
    }
    pthread_mutex_unlock(&sh->mu);

    while (waiters) {
        WaiterNode *nxt = waiters->next;
        if (waiters->cb) {
            waiters->cb(waiters->ctx, req_id, status);
        }
        free(waiters);
        waiters = nxt;
    }
    obj_req_free(to_free);
}

void sqlite_obj_barrier_release(uint64_t req_id) {
    obj_req_release_by_id(req_id);
}

/* ---- Lazy-Started Async Monotonic Timer Primitive ---- */

typedef struct ObjTimerEntry {
    uint64_t deadline_ns;
    uint64_t seq;
    uint64_t req_id;
} ObjTimerEntry;

typedef struct ObjTimerState {
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    pthread_t       thread;
    int             initialized;
    int             thread_started;
    int             stop;
    uint64_t        next_seq;
    ObjTimerEntry  *heap;
    size_t          heap_len;
    size_t          heap_cap;
} ObjTimerState;

static pthread_once_t g_timer_once = PTHREAD_ONCE_INIT;
static ObjTimerState  g_timer;

static inline int obj_timer_entry_less(const ObjTimerEntry *a, const ObjTimerEntry *b) {
    if (a->deadline_ns != b->deadline_ns) return a->deadline_ns < b->deadline_ns;
    return a->seq < b->seq;
}

static int obj_timer_heap_push_locked(ObjTimerEntry entry) {
    if (g_timer.heap_len == g_timer.heap_cap) {
        size_t ncap = g_timer.heap_cap ? g_timer.heap_cap * 2 : 64;
        ObjTimerEntry *nh = (ObjTimerEntry *)realloc(g_timer.heap, ncap * sizeof(ObjTimerEntry));
        if (!nh) return -1;
        g_timer.heap = nh;
        g_timer.heap_cap = ncap;
    }
    size_t idx = g_timer.heap_len++;
    g_timer.heap[idx] = entry;
    while (idx > 0) {
        size_t parent = (idx - 1) / 2;
        if (!obj_timer_entry_less(&g_timer.heap[idx], &g_timer.heap[parent])) break;
        ObjTimerEntry tmp = g_timer.heap[parent];
        g_timer.heap[parent] = g_timer.heap[idx];
        g_timer.heap[idx] = tmp;
        idx = parent;
    }
    return 0;
}

static ObjTimerEntry obj_timer_heap_pop_locked(void) {
    ObjTimerEntry top = g_timer.heap[0];
    g_timer.heap_len--;
    if (g_timer.heap_len > 0) {
        g_timer.heap[0] = g_timer.heap[g_timer.heap_len];
        size_t idx = 0;
        for (;;) {
            size_t left = idx * 2 + 1;
            size_t right = idx * 2 + 2;
            size_t smallest = idx;
            if (left < g_timer.heap_len &&
                obj_timer_entry_less(&g_timer.heap[left], &g_timer.heap[smallest])) {
                smallest = left;
            }
            if (right < g_timer.heap_len &&
                obj_timer_entry_less(&g_timer.heap[right], &g_timer.heap[smallest])) {
                smallest = right;
            }
            if (smallest == idx) break;
            ObjTimerEntry tmp = g_timer.heap[idx];
            g_timer.heap[idx] = g_timer.heap[smallest];
            g_timer.heap[smallest] = tmp;
            idx = smallest;
        }
    }
    return top;
}

static void *obj_timer_thread(void *arg) {
    (void)arg;
    uint64_t *due = NULL;
    size_t due_cap = 0;

    pthread_mutex_lock(&g_timer.mu);
    for (;;) {
        while (!g_timer.stop && g_timer.heap_len == 0) {
            pthread_cond_wait(&g_timer.cv, &g_timer.mu);
        }
        if (g_timer.stop) break;

        uint64_t now = s3_mono_ns();
        uint64_t earliest = g_timer.heap[0].deadline_ns;
        if (earliest > now) {
            uint64_t wait_until = earliest;
            uint64_t max_sleep = now + 3600ULL * 1000000000ULL;
            if (max_sleep > now && wait_until > max_sleep) {
                wait_until = max_sleep;
            }
            (void)s3_cond_timedwait_mono(&g_timer.cv, &g_timer.mu, wait_until);
            continue;
        }

        size_t due_len = 0;
        while (g_timer.heap_len > 0 && g_timer.heap[0].deadline_ns <= now) {
            if (due_len == due_cap) {
                size_t ncap = due_cap ? due_cap * 2 : 64;
                uint64_t *nd = (uint64_t *)realloc(due, ncap * sizeof(uint64_t));
                if (!nd) break;
                due = nd;
                due_cap = ncap;
            }
            ObjTimerEntry e = obj_timer_heap_pop_locked();
            due[due_len++] = e.req_id;
        }

        uint64_t single_id = 0;
        if (due_len == 0 && g_timer.heap_len > 0 && g_timer.heap[0].deadline_ns <= now) {
            single_id = obj_timer_heap_pop_locked().req_id;
        }

        pthread_mutex_unlock(&g_timer.mu);
        if (single_id != 0) {
            sqlite_obj_barrier_complete(single_id, DB_OBJ_OK);
        }
        for (size_t i = 0; i < due_len; i++) {
            sqlite_obj_barrier_complete(due[i], DB_OBJ_OK);
        }
        pthread_mutex_lock(&g_timer.mu);
    }
    pthread_mutex_unlock(&g_timer.mu);
    free(due);
    return NULL;
}

static void obj_timer_shutdown(void) {
    if (!g_timer.initialized) return;

    pthread_mutex_lock(&g_timer.mu);
    g_timer.stop = 1;
    pthread_cond_broadcast(&g_timer.cv);
    int started = g_timer.thread_started;
    g_timer.thread_started = 0;
    pthread_mutex_unlock(&g_timer.mu);

    if (started) {
        pthread_join(g_timer.thread, NULL);
    }

    pthread_mutex_lock(&g_timer.mu);
    ObjTimerEntry *rem = g_timer.heap;
    size_t rem_len = g_timer.heap_len;
    g_timer.heap = NULL;
    g_timer.heap_len = 0;
    g_timer.heap_cap = 0;
    pthread_mutex_unlock(&g_timer.mu);

    for (size_t i = 0; i < rem_len; i++) {
        sqlite_obj_barrier_complete(rem[i].req_id, DB_OBJ_OK);
    }
    free(rem);
}

static void obj_timer_init_once(void) {
    memset(&g_timer, 0, sizeof(g_timer));
    if (pthread_mutex_init(&g_timer.mu, NULL) != 0) {
        return;
    }
    if (s3_cond_init_mono(&g_timer.cv) != 0) {
        pthread_mutex_destroy(&g_timer.mu);
        return;
    }
    g_timer.thread_started = 1;
    if (pthread_create(&g_timer.thread, NULL, obj_timer_thread, NULL) != 0) {
        g_timer.thread_started = 0;
        pthread_cond_destroy(&g_timer.cv);
        pthread_mutex_destroy(&g_timer.mu);
        return;
    }
    g_timer.initialized = 1;
    atexit(obj_timer_shutdown);
}

uint64_t sqlite_obj_timer_create(uint64_t delay_ms) {
    uint64_t req_id = obj_barrier_create_kind(REQ_TIMER);
    if (req_id == 0) return 0;

    if (delay_ms == 0) {
        sqlite_obj_barrier_complete(req_id, DB_OBJ_OK);
        return req_id;
    }

    pthread_once(&g_timer_once, obj_timer_init_once);
    if (!g_timer.initialized) {
        sqlite_obj_barrier_complete(req_id, DB_OBJ_ERR);
        return req_id;
    }

    uint64_t now = s3_mono_ns();
    uint64_t delay_ns = (delay_ms > (UINT64_MAX - now) / 1000000ULL)
                        ? (UINT64_MAX - now)
                        : (delay_ms * 1000000ULL);
    uint64_t deadline_ns = now + delay_ns;

    pthread_mutex_lock(&g_timer.mu);
    if (g_timer.stop) {
        pthread_mutex_unlock(&g_timer.mu);
        sqlite_obj_barrier_complete(req_id, DB_OBJ_OK);
        return req_id;
    }
    int was_empty = (g_timer.heap_len == 0);
    uint64_t prev_earliest = was_empty ? UINT64_MAX : g_timer.heap[0].deadline_ns;
    ObjTimerEntry entry;
    entry.deadline_ns = deadline_ns;
    entry.seq = ++g_timer.next_seq;
    entry.req_id = req_id;
    int rc = obj_timer_heap_push_locked(entry);
    if (rc == 0 && (was_empty || deadline_ns < prev_earliest)) {
        pthread_cond_signal(&g_timer.cv);
    }
    pthread_mutex_unlock(&g_timer.mu);

    if (rc != 0) {
        sqlite_obj_barrier_complete(req_id, DB_OBJ_ERR);
    }
    return req_id;
}

/* ---- Portable Background Flusher Thread Helper ---- */

typedef struct ObjFlusher {
    pthread_mutex_t     mu;
    pthread_cond_t      cv;
    pthread_t           thread;
    sqlite_obj_flush_fn fn;
    void               *ctx;
    uint32_t            interval_ms;
    int                 stop;
    int                 wake_pending;
} ObjFlusher;

static void *obj_flusher_thread(void *arg) {
    ObjFlusher *f = (ObjFlusher *)arg;

    pthread_mutex_lock(&f->mu);
    for (;;) {
        if (f->stop) break;

        uint64_t start_ns = s3_mono_ns();
        while (!f->stop && !f->wake_pending) {
            uint64_t wait_ns = (uint64_t)f->interval_ms * 1000000ULL;
            uint64_t deadline_ns = (wait_ns > UINT64_MAX - start_ns)
                                   ? UINT64_MAX : (start_ns + wait_ns);
            uint64_t now = s3_mono_ns();
            if (now >= deadline_ns) {
                break;
            }
            uint64_t wait_until = deadline_ns;
            uint64_t max_sleep = now + 3600ULL * 1000000000ULL;
            if (max_sleep > now && wait_until > max_sleep) {
                wait_until = max_sleep;
            }
            (void)s3_cond_timedwait_mono(&f->cv, &f->mu, wait_until);
        }

        if (f->stop) break;

        f->wake_pending = 0;
        sqlite_obj_flush_fn fn = f->fn;
        void *ctx = f->ctx;
        pthread_mutex_unlock(&f->mu);

        if (fn) {
            fn(ctx);
        }

        pthread_mutex_lock(&f->mu);
    }
    pthread_mutex_unlock(&f->mu);
    return NULL;
}

void *sqlite_obj_flusher_start(sqlite_obj_flush_fn fn, void *ctx, uint32_t interval_ms) {
    if (!fn) return NULL;
    ObjFlusher *f = (ObjFlusher *)calloc(1, sizeof(ObjFlusher));
    if (!f) return NULL;

    f->fn = fn;
    f->ctx = ctx;
    f->interval_ms = (interval_ms == 0) ? 1U : interval_ms;
    f->stop = 0;
    f->wake_pending = 0;

    if (pthread_mutex_init(&f->mu, NULL) != 0) {
        free(f);
        return NULL;
    }
    if (s3_cond_init_mono(&f->cv) != 0) {
        pthread_mutex_destroy(&f->mu);
        free(f);
        return NULL;
    }
    if (pthread_create(&f->thread, NULL, obj_flusher_thread, f) != 0) {
        pthread_cond_destroy(&f->cv);
        pthread_mutex_destroy(&f->mu);
        free(f);
        return NULL;
    }
    return f;
}

void sqlite_obj_flusher_set_interval(void *flusher, uint32_t interval_ms) {
    ObjFlusher *f = (ObjFlusher *)flusher;
    if (!f) return;
    uint32_t clamped = (interval_ms == 0) ? 1U : interval_ms;
    pthread_mutex_lock(&f->mu);
    f->interval_ms = clamped;
    pthread_cond_signal(&f->cv);
    pthread_mutex_unlock(&f->mu);
}

void sqlite_obj_flusher_wake(void *flusher) {
    ObjFlusher *f = (ObjFlusher *)flusher;
    if (!f) return;
    pthread_mutex_lock(&f->mu);
    f->wake_pending = 1;
    pthread_cond_signal(&f->cv);
    pthread_mutex_unlock(&f->mu);
}

void sqlite_obj_flusher_stop(void *flusher) {
    ObjFlusher *f = (ObjFlusher *)flusher;
    if (!f) return;
    pthread_mutex_lock(&f->mu);
    f->stop = 1;
    pthread_cond_signal(&f->cv);
    pthread_mutex_unlock(&f->mu);

    pthread_join(f->thread, NULL);
    pthread_cond_destroy(&f->cv);
    pthread_mutex_destroy(&f->mu);
    free(f);
}

/* =========================================================================
 * 8. Engine-Facing ObjStore: Ring Cache, Tier-2 Disk Cache, Single-Flight
 *    (backed by 0-unsafe Z3-verified Bedrock `sqlite/s3-cache.rkt`)
 * ========================================================================= */

typedef struct ObjDeferredSeg {
    uint64_t seg_id;
    uint64_t retired_at;
} ObjDeferredSeg;
struct ObjStore {
    int64_t                   handle;
    char                     *prefix;
    uint64_t                  prefix_hash;
    uint64_t                  seg_salt; /* 64-bit CSPRNG salt for cross-process unique segment IDs */
    const db_object_store_ops *ops;
    void                     *ops_ctx;
    int32_t                   take_ownership;
    uint64_t                  chunk_pages;

    /* Immutable Tier-2 disk cache config (safe to read outside lock) */
    int                       disk_cache_enabled;
    char                     *cache_dir;
    uint64_t                  disk_budget_bytes;

    /* Protected by store->mu */
    pthread_mutex_t           mu;
    pthread_cond_t            drain_cv;
    int                       closing;
    uint64_t                  handle_refs;
    uint64_t                  in_flight_ops;

    /* Branch / snapshot routing (protected by store->mu) */
    char                     *head_rel_key;
    char                     *ref_name;
    int32_t                   ref_kind;

    sqlite_obj_stats_t        stats;

    /* Verified 0-unsafe Bedrock ring cache + single-flight + disk LRU + readahead */
    S3StoreCache             *cache;

    /* Deferred GC segments (racing readers / failed DELETE retries, protected by store->mu) */
    ObjDeferredSeg           *deferred_gc;
    size_t                    deferred_gc_len;
    size_t                    deferred_gc_cap;

    struct ObjStore          *handle_next;
};

/* Global handle table (lock order: g_handles_mu -> store->mu -> g_req_shards[s].mu) */
static pthread_mutex_t  g_handles_mu = PTHREAD_MUTEX_INITIALIZER;
static ObjStore        *g_handles_head = NULL;
static int64_t          g_next_handle_id = 1;
static _Atomic uint64_t g_tmp_file_seq = 1;

static ObjStore *obj_store_acquire(int64_t handle) {
    if (handle <= 0) return NULL;
    pthread_mutex_lock(&g_handles_mu);
    ObjStore *found = NULL;
    for (ObjStore *s = g_handles_head; s; s = s->handle_next) {
        if (s->handle == handle) {
            pthread_mutex_lock(&s->mu);
            if (!s->closing) {
                s->handle_refs++;
                found = s;
            }
            pthread_mutex_unlock(&s->mu);
            break;
        }
    }
    pthread_mutex_unlock(&g_handles_mu);
    return found;
}

static void obj_store_release(ObjStore *s) {
    if (!s) return;
    pthread_mutex_lock(&s->mu);
    if (s->handle_refs > 0) s->handle_refs--;
    if (s->closing && s->handle_refs == 0 && s->in_flight_ops == 0) {
        pthread_cond_broadcast(&s->drain_cv);
    }
    pthread_mutex_unlock(&s->mu);
}

/* Key formatting helpers */
static void obj_format_seg_key(const ObjStore *s, uint64_t seg_id, char *buf, size_t cap) {
    if (s->prefix && s->prefix[0] != '\0') {
        snprintf(buf, cap, "%s/seg/%016llx.cow", s->prefix, (unsigned long long)seg_id);
    } else {
        snprintf(buf, cap, "seg/%016llx.cow", (unsigned long long)seg_id);
    }
}

static void obj_format_meta_key(const ObjStore *s, const char *rel, size_t rel_len,
                                char *buf, size_t cap) {
    if (s->prefix && s->prefix[0] != '\0') {
        snprintf(buf, cap, "%s/%.*s", s->prefix, (int)rel_len, rel);
    } else {
        snprintf(buf, cap, "%.*s", (int)rel_len, rel);
    }
}

static void obj_format_head_key(ObjStore *s, char *buf, size_t cap) {
    char rel[256];
    pthread_mutex_lock(&s->mu);
    const char *hr = (s->head_rel_key && s->head_rel_key[0] != '\0') ? s->head_rel_key : "meta/head";
    snprintf(rel, sizeof(rel), "%s", hr);
    pthread_mutex_unlock(&s->mu);
    obj_format_meta_key(s, rel, strlen(rel), buf, cap);
}

static void obj_format_disk_filename(const ObjStore *s, uint64_t seg_id, uint64_t chunk_idx,
                                     char *fname, size_t fcap) {
    snprintf(fname, fcap, "%016llx_%016llx_%08llx_%llu.chk",
             (unsigned long long)s->prefix_hash,
             (unsigned long long)seg_id,
             (unsigned long long)chunk_idx,
             (unsigned long long)s->chunk_pages);
}

static void obj_format_disk_path(const ObjStore *s, const char *fname, char *path, size_t pcap) {
    snprintf(path, pcap, "%s/%s", s->cache_dir, fname);
}

/* ---- Ring Cache, Single-Flight & Tier-2 Disk Index wrappers -> Bedrock `s3-cache.rkt` ---- */

static inline void ring_put_locked(ObjStore *s, uint64_t seg_id, uint64_t chunk_idx,
                                   const uint8_t *data, uint64_t len) {
    if (!data || len == 0) return;
    bedrock_s3_cache_ring_put(s->cache, seg_id, chunk_idx, data, len);
}

static inline void ring_evict_seg_locked(ObjStore *s, uint64_t seg_id) {
    bedrock_s3_cache_ring_evict_seg(s->cache, seg_id);
}

static inline ObjReq *sf_find_locked(ObjStore *s, uint64_t seg_id, uint64_t chunk_idx) {
    return (ObjReq *)(uintptr_t)bedrock_s3_cache_sf_find(s->cache, seg_id, chunk_idx);
}

static inline int sf_insert_locked(ObjStore *s, uint64_t seg_id, uint64_t chunk_idx, ObjReq *req) {
    bedrock_s3_cache_sf_insert(s->cache, seg_id, chunk_idx, (uint64_t)(uintptr_t)req);
    return 0;
}

static inline void sf_remove_locked(ObjStore *s, uint64_t seg_id, uint64_t chunk_idx, ObjReq *req) {
    bedrock_s3_cache_sf_remove_if(s->cache, seg_id, chunk_idx, (uint64_t)(uintptr_t)req);
}

static void disk_unlink_list_free(char **paths, size_t count) {
    for (size_t i = 0; i < count; i++) {
        if (paths[i]) {
            (void)unlink(paths[i]);
            free(paths[i]);
        }
    }
    free(paths);
}

static void disk_record_and_evict(ObjStore *s, const char *fname, uint64_t size) {
    if (!s->disk_cache_enabled) return;

    char **to_unlink = NULL;
    size_t unlink_cnt = 0;
    size_t unlink_cap = 0;

    pthread_mutex_lock(&s->mu);
    uint64_t ev_cnt = bedrock_s3_cache_disk_record_and_evict(
        s->cache, (const uint8_t *)fname, (uint64_t)strlen(fname), size);
    if (ev_cnt > 0) {
        to_unlink = (char **)calloc((size_t)ev_cnt, sizeof(char *));
        if (to_unlink) {
            unlink_cap = (size_t)ev_cnt;
        }
        char ev_name[256];
        for (;;) {
            uint64_t elen = bedrock_s3_cache_disk_pop_evicted(
                s->cache, (uint8_t *)ev_name, (uint64_t)sizeof(ev_name));
            if (elen == 0) break;
            if (unlink_cnt < unlink_cap) {
                char fullpath[PATH_MAX];
                obj_format_disk_path(s, ev_name, fullpath, sizeof(fullpath));
                to_unlink[unlink_cnt++] = s3_strdup_n(fullpath, strlen(fullpath));
            }
        }
    }
    pthread_mutex_unlock(&s->mu);

    disk_unlink_list_free(to_unlink, unlink_cnt);
}

static void disk_write_chunk(ObjStore *s, uint64_t seg_id, uint64_t chunk_idx,
                             const uint8_t *data, uint64_t len) {
    if (!s->disk_cache_enabled || !data || len == 0) return;
    if (len > s->disk_budget_bytes) return;

    char fname[128];
    obj_format_disk_filename(s, seg_id, chunk_idx, fname, sizeof(fname));
    char final_path[PATH_MAX];
    obj_format_disk_path(s, fname, final_path, sizeof(final_path));

    uint64_t seq = atomic_fetch_add_explicit(&g_tmp_file_seq, 1, memory_order_relaxed);
    char tmp_path[PATH_MAX];
    int tn = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%ld.%llu",
                      final_path, (long)getpid(), (unsigned long long)seq);
    if (tn < 0 || (size_t)tn >= sizeof(tmp_path)) return;

    int fd = open(tmp_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return;

    uint64_t written = 0;
    int ok = 1;
    while (written < len) {
        ssize_t n = write(fd, data + written, (size_t)(len - written));
        if (n > 0) {
            written += (uint64_t)n;
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else {
            ok = 0;
            break;
        }
    }
    if (ok && fsync(fd) != 0) ok = 0;
    if (close(fd) != 0) ok = 0;

    if (!ok || rename(tmp_path, final_path) != 0) {
        (void)unlink(tmp_path);
        return;
    }

    disk_record_and_evict(s, fname, len);
}

static void disk_unlink_seg_chunks(ObjStore *s, uint64_t seg_id) {
    if (!s->disk_cache_enabled || !s->cache_dir) return;
    char match_pref[64];
    int mlen = snprintf(match_pref, sizeof(match_pref), "%016llx_%016llx_",
                        (unsigned long long)s->prefix_hash,
                        (unsigned long long)seg_id);
    if (mlen <= 0) return;
    DIR *dir = opendir(s->cache_dir);
    if (!dir) return;
    struct dirent *de;
    while ((de = readdir(dir)) != NULL) {
        if (strncmp(de->d_name, match_pref, (size_t)mlen) == 0) {
            char full[PATH_MAX];
            obj_format_disk_path(s, de->d_name, full, sizeof(full));
            (void)unlink(full);
        }
    }
    closedir(dir);
}

static void disk_unlink_single_chunk(ObjStore *s, uint64_t seg_id, uint64_t chunk_idx) {
    if (!s->disk_cache_enabled || !s->cache_dir) return;
    char fname[128];
    obj_format_disk_filename(s, seg_id, chunk_idx, fname, sizeof(fname));
    char full_path[PATH_MAX];
    obj_format_disk_path(s, fname, full_path, sizeof(full_path));
    (void)unlink(full_path);
}

static int disk_read_chunk(ObjStore *s, uint64_t seg_id, uint64_t chunk_idx,
                           uint8_t **out_data, uint64_t *out_len) {
    *out_data = NULL;
    *out_len = 0;
    if (!s->disk_cache_enabled) return 0;

    char fname[128];
    obj_format_disk_filename(s, seg_id, chunk_idx, fname, sizeof(fname));
    char full_path[PATH_MAX];
    obj_format_disk_path(s, fname, full_path, sizeof(full_path));

    int fd = open(full_path, O_RDONLY);
    if (fd < 0) return 0;

    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size <= 0 ||
        (uint64_t)st.st_size > s->chunk_pages * OBJ_PAGE_SIZE) {
        close(fd);
        return 0;
    }

    uint64_t fsz = (uint64_t)st.st_size;
    uint8_t *buf = (uint8_t *)malloc((size_t)fsz);
    if (!buf) {
        close(fd);
        return 0;
    }

    uint64_t got = 0;
    while (got < fsz) {
        ssize_t n = read(fd, buf + got, (size_t)(fsz - got));
        if (n > 0) {
            got += (uint64_t)n;
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else {
            break;
        }
    }
    close(fd);

    if (got != fsz) {
        free(buf);
        return 0;
    }

    /* Update disk LRU MRU position */
    pthread_mutex_lock(&s->mu);
    bedrock_s3_cache_disk_touch(s->cache, (const uint8_t *)fname, (uint64_t)strlen(fname));
    pthread_mutex_unlock(&s->mu);

    *out_data = buf;
    *out_len = got;
    return 1;
}

typedef struct DiskScanItem {
    char    *name;
    uint64_t size;
    time_t   mtime;
} DiskScanItem;

static int disk_scan_cmp(const void *a, const void *b) {
    const DiskScanItem *da = (const DiskScanItem *)a;
    const DiskScanItem *db = (const DiskScanItem *)b;
    if (da->mtime < db->mtime) return -1;
    if (da->mtime > db->mtime) return 1;
    return strcmp(da->name, db->name);
}

static void disk_scan_existing(ObjStore *s) {
    if (!s->disk_cache_enabled) return;
    DIR *dir = opendir(s->cache_dir);
    if (!dir) return;

    DiskScanItem *items = NULL;
    size_t count = 0, cap = 0;
    struct dirent *de;
    while ((de = readdir(dir)) != NULL) {
        const char *name = de->d_name;
        size_t nlen = strlen(name);
        if (nlen < 5 || strcmp(name + nlen - 4, ".chk") != 0) continue;
        char full[PATH_MAX];
        obj_format_disk_path(s, name, full, sizeof(full));
        struct stat st;
        if (stat(full, &st) != 0 || !S_ISREG(st.st_mode)) continue;
        if (count == cap) {
            size_t ncap = cap ? cap * 2 : 64;
            DiskScanItem *ni = (DiskScanItem *)realloc(items, ncap * sizeof(DiskScanItem));
            if (!ni) break;
            items = ni;
            cap = ncap;
        }
        items[count].name = s3_strdup_n(name, nlen);
        if (!items[count].name) break;
        items[count].size = (uint64_t)st.st_size;
        items[count].mtime = st.st_mtime;
        count++;
    }
    closedir(dir);

    if (count > 1) {
        qsort(items, count, sizeof(DiskScanItem), disk_scan_cmp);
    }
    /* Insert oldest first so newest ends up at MRU head */
    for (size_t i = 0; i < count; i++) {
        disk_record_and_evict(s, items[i].name, items[i].size);
        free(items[i].name);
    }
    free(items);
}

/* ---- Page extraction helper ---- */

static int64_t obj_extract_page(const uint8_t *chunk_data, uint64_t chunk_len,
                                uint64_t chunk_start_page, uint64_t page_idx,
                                uint8_t *out_buf, uint64_t out_cap) {
    if (page_idx < chunk_start_page) return DB_OBJ_ERR;
    uint64_t rel_off = (page_idx - chunk_start_page) * OBJ_PAGE_SIZE;
    uint64_t want = out_cap < OBJ_PAGE_SIZE ? out_cap : OBJ_PAGE_SIZE;
    if (rel_off >= chunk_len) {
        if (out_buf && want > 0) memset(out_buf, 0, (size_t)want);
        return 0;
    }
    uint64_t avail = chunk_len - rel_off;
    uint64_t to_copy = avail < want ? avail : want;
    if (out_buf && to_copy > 0) {
        memcpy(out_buf, chunk_data + rel_off, (size_t)to_copy);
    }
    if (out_buf && to_copy < want) {
        memset(out_buf + to_copy, 0, (size_t)(want - to_copy));
    }
    return (int64_t)to_copy;
}

/* ---- Unified Async Backend Completion Handler ---- */

/* Forward declaration for EOF tracking in obj_req_complete & disk cache hits */
static inline void obj_ra_note_eof_locked(ObjStore *s, uint64_t seg_id, uint64_t max_chunk);

static void obj_req_complete(ObjReq *req, int status,
                             const uint8_t *data, uint64_t len,
                             const char *etag, uint64_t etag_len) {
    ObjStore *store = req->store;
    uint64_t req_id = req->id;
    ObjReqKind kind = req->kind;
    uint64_t seg_id = req->seg_id;
    uint64_t chunk_idx = req->chunk_idx;

    /* 1. Prepare response buffer copy & warm Tier-2 disk cache OUTSIDE locks */
    uint8_t *resp_copy = NULL;
    uint64_t resp_len = 0;
    if (status == DB_OBJ_OK && (kind == REQ_READ_CHUNK || kind == REQ_GET_HEAD)) {
        if (len > 0 && data) {
            resp_copy = (uint8_t *)malloc((size_t)len);
            if (!resp_copy) {
                status = DB_OBJ_ERR;
            } else {
                memcpy(resp_copy, data, (size_t)len);
                resp_len = len;
            }
        }
    }

    if (status == DB_OBJ_OK && kind == REQ_READ_CHUNK && resp_copy && resp_len > 0) {
        disk_write_chunk(store, seg_id, chunk_idx, resp_copy, resp_len);
    } else if (status == DB_OBJ_OK && kind == REQ_PUT_SEG && req->put_data && req->put_len > 0) {
        uint64_t chunk_bytes = store->chunk_pages * OBJ_PAGE_SIZE;
        uint64_t n_chunks = (req->put_len + chunk_bytes - 1ULL) / chunk_bytes;
        for (uint64_t ci = 0; ci < n_chunks; ci++) {
            uint64_t off = ci * chunk_bytes;
            uint64_t clen = req->put_len - off;
            if (clen > chunk_bytes) clen = chunk_bytes;
            disk_write_chunk(store, seg_id, ci, req->put_data + off, clen);
        }
    }

    /* 2. Update store ring cache, single-flight map & stats under store->mu */
    pthread_mutex_lock(&store->mu);
    if (kind == REQ_READ_CHUNK) {
        if (status == DB_OBJ_OK && resp_copy && resp_len > 0) {
            ring_put_locked(store, seg_id, chunk_idx, resp_copy, resp_len);
            store->stats.bytes_read += resp_len;
            uint64_t full_chunk_bytes = req->chunk_pages * OBJ_PAGE_SIZE;
            if (resp_len < full_chunk_bytes) {
                /* Short tail read reveals exact EOF chunk of this immutable segment. */
                obj_ra_note_eof_locked(store, seg_id, chunk_idx);
            }
        } else if (status != DB_OBJ_OK && chunk_idx > 0) {
            /* Speculative Range GET past segment EOF (e.g. HTTP 416): cap max_chunk. */
            obj_ra_note_eof_locked(store, seg_id, chunk_idx - 1ULL);
        }
        sf_remove_locked(store, seg_id, chunk_idx, req);
    } else if (kind == REQ_GET_HEAD) {
        if (status == DB_OBJ_OK) {
            store->stats.bytes_read += resp_len;
        }
    } else if (kind == REQ_PUT_SEG) {
        if (status == DB_OBJ_OK && req->put_data && req->put_len > 0) {
            uint64_t chunk_bytes = store->chunk_pages * OBJ_PAGE_SIZE;
            uint64_t n_chunks = (req->put_len + chunk_bytes - 1ULL) / chunk_bytes;
            for (uint64_t ci = 0; ci < n_chunks; ci++) {
                uint64_t off = ci * chunk_bytes;
                uint64_t clen = req->put_len - off;
                if (clen > chunk_bytes) clen = chunk_bytes;
                ring_put_locked(store, seg_id, ci, req->put_data + off, clen);
            }
            if (n_chunks > 0) {
                obj_ra_note_eof_locked(store, seg_id, n_chunks - 1ULL);
            }
            store->stats.bytes_written += req->put_len;
        } else if (status == DB_OBJ_CAS_CONFLICT) {
            store->stats.cas_conflicts++;
        }
    } else if (kind == REQ_CAS_HEAD) {
        if (status == DB_OBJ_OK) {
            store->stats.bytes_written += req->req_write_len;
        } else if (status == DB_OBJ_CAS_CONFLICT) {
            store->stats.cas_conflicts++;
        }
    } else if (kind == REQ_DELETE_SEG) {
        if (status == DB_OBJ_OK) {
            ring_evict_seg_locked(store, seg_id);
        }
    }
    pthread_mutex_unlock(&store->mu);

    if (kind == REQ_DELETE_SEG && status == DB_OBJ_OK) {
        disk_unlink_seg_chunks(store, seg_id);
    }

    /* Free put_data before dropping backend ref so we never touch req after unlock */
    if (req->put_data) {
        free(req->put_data);
        req->put_data = NULL;
        req->put_len = 0;
    }

    /* 3. Publish completion on ObjReq under req shard lock and collect waiters */
    ReqShard *sh = req_shard_for(req_id);
    WaiterNode *waiters = NULL;
    ObjReq *to_free = NULL;

    pthread_mutex_lock(&sh->mu);
    req->resp_data = resp_copy;
    req->resp_len = resp_len;
    if (status == DB_OBJ_OK && etag && etag_len > 0) {
        size_t copy = (size_t)(etag_len < OBJ_MAX_ETAG_LEN ? etag_len : OBJ_MAX_ETAG_LEN);
        memcpy(req->resp_etag, etag, copy);
        req->resp_etag[copy] = '\0';
        req->resp_etag_len = copy;
    } else {
        req->resp_etag[0] = '\0';
        req->resp_etag_len = 0;
    }
    req->status = status;
    req->backend_done = 1;
    waiters = req->waiters;
    req->waiters = NULL;
    if (req->blocking_waiters > 0) {
        pthread_cond_broadcast(&sh->cv);
    }
    if (req->refs > 0) req->refs--;
    if (req->refs == 0) {
        req_remove_locked(sh, req);
        to_free = req;
    }
    pthread_mutex_unlock(&sh->mu);

    /* 4. Invoke wake callbacks OUTSIDE all locks */
    while (waiters) {
        WaiterNode *nxt = waiters->next;
        if (waiters->cb) {
            waiters->cb(waiters->ctx, req_id, (int64_t)status);
        }
        free(waiters);
        waiters = nxt;
    }
    obj_req_free(to_free);

    /* 5. Mark in-flight op drained on store (enables clean close) */
    pthread_mutex_lock(&store->mu);
    if (store->in_flight_ops > 0) store->in_flight_ops--;
    if (store->closing && store->handle_refs == 0 && store->in_flight_ops == 0) {
        pthread_cond_broadcast(&store->drain_cv);
    }
    pthread_mutex_unlock(&store->mu);
}

static void obj_req_backend_cb(void *cb_ctx, int status,
                               const uint8_t *data, uint64_t len,
                               const char *etag, uint64_t etag_len) {
    obj_req_complete((ObjReq *)cb_ctx, status, data, len, etag, etag_len);
}

/* ---- Open / Close ---- */

static uint64_t obj_csprng_u64(void) {
    uint64_t val = 0;
    int got = 0;
#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
    arc4random_buf(&val, sizeof(val));
    got = 1;
#else
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        if (read(fd, &val, sizeof(val)) == (ssize_t)sizeof(val)) got = 1;
        close(fd);
    }
#endif
    static _Atomic uint64_t fallback_seq = 1;
    uint64_t mix = ((uint64_t)getpid() << 32) ^ s3_mono_ns() ^
                   (atomic_fetch_add_explicit(&fallback_seq, 1, memory_order_relaxed) * 0x9E3779B97F4A7C15ULL) ^
                   (uint64_t)(uintptr_t)&val;
    val ^= mix;
    if (!got || val == 0) {
        val = mix ? mix : 0xA5A5A5A55A5A5A5AULL;
    }
    /* SplitMix64 finalizer */
    val = (val ^ (val >> 30)) * 0xBF58476D1CE4E5B9ULL;
    val = (val ^ (val >> 27)) * 0x94D049BB133111EBULL;
    val = val ^ (val >> 31);
    return val ? val : 1ULL;
}

static int64_t obj_open_custom_scoped(const uint8_t *prefix, uint64_t prefix_len,
                                      const char *scope_key,
                                      const db_object_store_ops *ops, void *ops_ctx,
                                      int32_t take_ownership,
                                      const uint8_t *cache_dir, uint64_t cache_dir_len,
                                      uint64_t cache_mb, uint64_t chunk_pages) {
    if (!ops || !ops->get_range_async || !ops->get_head_async ||
        !ops->put_async || !ops->put_cas_async || !ops->delete_async) {
        if (take_ownership && ops && ops->destroy) ops->destroy(ops_ctx);
        return DB_OBJ_ERR;
    }

    ObjStore *s = (ObjStore *)calloc(1, sizeof(ObjStore));
    if (!s) {
        if (take_ownership && ops->destroy) ops->destroy(ops_ctx);
        return DB_OBJ_ERR;
    }

    /* Strip leading/trailing '/' from prefix */
    const char *pstr = (const char *)prefix;
    size_t plen = (prefix && prefix_len > 0) ? (size_t)prefix_len : 0;
    while (plen > 0 && pstr[0] == '/') { pstr++; plen--; }
    while (plen > 0 && pstr[plen - 1] == '/') { plen--; }
    s->prefix = s3_strdup_n(pstr ? pstr : "", plen);
    s->head_rel_key = s3_strdup_n("meta/head", 9);
    s->ref_name = s3_strdup_n("", 0);
    s->ref_kind = 0;
    if (!s->prefix || !s->head_rel_key || !s->ref_name) {
        free(s->prefix);
        free(s->head_rel_key);
        free(s->ref_name);
        free(s);
        if (take_ownership && ops->destroy) ops->destroy(ops_ctx);
        return DB_OBJ_ERR;
    }
    if (scope_key && scope_key[0] != '\0') {
        s->prefix_hash = s3_fnv1a_64(scope_key, strlen(scope_key));
    } else {
        /* Custom backend with no URI: mix ops_ctx identity + prefix so distinct buckets don't alias */
        uint64_t h = s3_fnv1a_64(s->prefix, plen);
        h ^= ((uint64_t)(uintptr_t)ops * 0x9E3779B97F4A7C15ULL);
        s->prefix_hash = h;
    }
    s->seg_salt = obj_csprng_u64();

    s->ops = ops;
    s->ops_ctx = ops_ctx;
    s->take_ownership = take_ownership ? 1 : 0;

    if (chunk_pages == 0) chunk_pages = OBJ_DEFAULT_CHUNKPAGES;
    if (chunk_pages > OBJ_MAX_CHUNKPAGES) chunk_pages = OBJ_MAX_CHUNKPAGES;
    s->chunk_pages = chunk_pages;

    if (pthread_mutex_init(&s->mu, NULL) != 0) {
        free(s->head_rel_key);
        free(s->ref_name);
        free(s->prefix);
        free(s);
        if (take_ownership && ops->destroy) ops->destroy(ops_ctx);
        return DB_OBJ_ERR;
    }
    if (pthread_cond_init(&s->drain_cv, NULL) != 0) {
        pthread_mutex_destroy(&s->mu);
        free(s->head_rel_key);
        free(s->ref_name);
        free(s->prefix);
        free(s);
        if (take_ownership && ops->destroy) ops->destroy(ops_ctx);
        return DB_OBJ_ERR;
    }

    if (cache_dir && cache_dir_len > 0) {
        size_t clen = (size_t)cache_dir_len;
        while (clen > 1 && cache_dir[clen - 1] == '/') clen--;
        s->cache_dir = s3_strdup_n((const char *)cache_dir, clen);
        if (s->cache_dir && s3_mkdir_p(s->cache_dir) == 0) {
            uint64_t mb = cache_mb ? cache_mb : 64ULL;
            s->disk_budget_bytes = mb * 1024ULL * 1024ULL;
            s->disk_cache_enabled = 1;
        } else {
            free(s->cache_dir);
            s->cache_dir = NULL;
        }
    }

    s->cache = bedrock_s3_cache_new(s->chunk_pages, s->disk_budget_bytes);
    if (!s->cache) {
        free(s->cache_dir);
        pthread_cond_destroy(&s->drain_cv);
        pthread_mutex_destroy(&s->mu);
        free(s->head_rel_key);
        free(s->ref_name);
        free(s->prefix);
        free(s);
        if (take_ownership && ops->destroy) ops->destroy(ops_ctx);
        return DB_OBJ_ERR;
    }

    if (s->disk_cache_enabled) {
        disk_scan_existing(s);
    }

    pthread_mutex_lock(&g_handles_mu);
    s->handle = g_next_handle_id++;
    s->handle_next = g_handles_head;
    g_handles_head = s;
    pthread_mutex_unlock(&g_handles_mu);

    return s->handle;
}

int64_t sqlite_obj_open_custom(const uint8_t *prefix, uint64_t prefix_len,
                               const db_object_store_ops *ops, void *ops_ctx,
                               int32_t take_ownership,
                               const uint8_t *cache_dir, uint64_t cache_dir_len,
                               uint64_t cache_mb, uint64_t chunk_pages) {
    return obj_open_custom_scoped(prefix, prefix_len, NULL, ops, ops_ctx, take_ownership,
                                  cache_dir, cache_dir_len, cache_mb, chunk_pages);
}

void sqlite_obj_close(int64_t handle) {
    if (handle <= 0) return;
    ObjStore *s = NULL;

    pthread_mutex_lock(&g_handles_mu);
    ObjStore **pp = &g_handles_head;
    while (*pp) {
        if ((*pp)->handle == handle) {
            s = *pp;
            *pp = s->handle_next;
            s->handle_next = NULL;
            pthread_mutex_lock(&s->mu);
            s->closing = 1;
            pthread_mutex_unlock(&s->mu);
            break;
        }
        pp = &(*pp)->handle_next;
    }
    pthread_mutex_unlock(&g_handles_mu);

    if (!s) return;

    /* Drain all active callers & in-flight backend operations before freeing */
    pthread_mutex_lock(&s->mu);
    while (s->handle_refs > 0 || s->in_flight_ops > 0) {
        pthread_cond_wait(&s->drain_cv, &s->mu);
    }
    pthread_mutex_unlock(&s->mu);

    if (s->take_ownership && s->ops && s->ops->destroy) {
        s->ops->destroy(s->ops_ctx);
    }

    /* Free verified Bedrock ring cache, single-flight, disk LRU & readahead state */
    if (s->cache) {
        bedrock_s3_cache_free(s->cache);
        s->cache = NULL;
    }

    free(s->deferred_gc);
    free(s->head_rel_key);
    free(s->ref_name);
    free(s->prefix);
    free(s->cache_dir);
    pthread_cond_destroy(&s->drain_cv);
    pthread_mutex_destroy(&s->mu);
    free(s);
}

/* ---- URI Parser & sqlite_obj_open_uri (delegated to 0-unsafe Bedrock `s3-http.rkt`) ---- */

static int s3_parse_endpoint_url(const char *url, int *out_is_https,
                                 char *out_host, size_t host_cap,
                                 int *out_port, char *out_base_path, size_t bp_cap) {
    if (!url || !url[0]) return -1;
    int32_t is_https = 0, port = 0;
    int32_t rc = bedrock_s3_parse_endpoint_url(
        (const uint8_t *)url, (uint64_t)strlen(url),
        &is_https,
        (uint8_t *)out_host, (uint64_t)host_cap,
        &port,
        (uint8_t *)out_base_path, (uint64_t)bp_cap);
    if (rc != 0) return -1;
    *out_is_https = (int)is_https;
    *out_port = (int)port;
    return 0;
}

int64_t sqlite_obj_open_uri(const uint8_t *uri, uint64_t uri_len) {
    if (!uri || uri_len == 0) return DB_OBJ_ERR;
    S3UriParsed *pu = bedrock_s3_uri_parse(uri, uri_len);
    if (!pu) return DB_OBJ_ERR;
    if (!bedrock_s3_uri_ok(pu)) {
        bedrock_s3_uri_free(pu);
        return DB_OBJ_ERR;
    }

    int is_mem = (int)bedrock_s3_uri_is_mem(pu);
    char bucket[256] = "";
    char prefix[512] = "";
    char endpoint[512] = "";
    char region[64] = "";
    char access_key[256] = "";
    char secret_key[256] = "";
    char session_token[2048] = "";
    char cache_dir[PATH_MAX] = "";
    char branch[256] = "";
    char snapshot[256] = "";
    bedrock_s3_uri_copy_field(pu, 0, (uint8_t *)bucket,        (uint64_t)sizeof(bucket));
    bedrock_s3_uri_copy_field(pu, 1, (uint8_t *)prefix,        (uint64_t)sizeof(prefix));
    bedrock_s3_uri_copy_field(pu, 2, (uint8_t *)endpoint,      (uint64_t)sizeof(endpoint));
    bedrock_s3_uri_copy_field(pu, 3, (uint8_t *)region,        (uint64_t)sizeof(region));
    bedrock_s3_uri_copy_field(pu, 4, (uint8_t *)access_key,    (uint64_t)sizeof(access_key));
    bedrock_s3_uri_copy_field(pu, 5, (uint8_t *)secret_key,    (uint64_t)sizeof(secret_key));
    bedrock_s3_uri_copy_field(pu, 6, (uint8_t *)session_token, (uint64_t)sizeof(session_token));
    bedrock_s3_uri_copy_field(pu, 7, (uint8_t *)cache_dir,     (uint64_t)sizeof(cache_dir));
    bedrock_s3_uri_copy_field(pu, 8, (uint8_t *)branch,        (uint64_t)sizeof(branch));
    bedrock_s3_uri_copy_field(pu, 9, (uint8_t *)snapshot,      (uint64_t)sizeof(snapshot));

    uint64_t cache_mb = 64, chunk_pages = OBJ_DEFAULT_CHUNKPAGES, latency_us = 0;
    int32_t path_style_set = 0, path_style = 0, has_latency = 0;
    bedrock_s3_uri_numbers(pu, &cache_mb, &chunk_pages,
                           &path_style_set, &path_style, &has_latency, &latency_us);
    bedrock_s3_uri_free(pu);

    if (is_mem) {
        const db_object_store_ops *mops = NULL;
        void *mctx = mem_registry_open(bucket, has_latency, latency_us, &mops);
        if (!mctx) return DB_OBJ_ERR;
        char scope[1024];
        snprintf(scope, sizeof(scope), "mem://%s/%s", bucket, prefix);
        int64_t h = obj_open_custom_scoped((const uint8_t *)prefix, strlen(prefix),
                                           scope,
                                           mops, mctx, 1,
                                           cache_dir[0] ? (const uint8_t *)cache_dir : NULL,
                                           strlen(cache_dir), cache_mb, chunk_pages);
        if (h > 0) {
            if (snapshot[0] != '\0') {
                sqlite_obj_set_ref_info(h, 1, (const uint8_t *)snapshot, strlen(snapshot));
            } else if (branch[0] != '\0') {
                sqlite_obj_set_ref_info(h, 0, (const uint8_t *)branch, strlen(branch));
            }
        }
        return h;
    }

    /* Apply AWS_* env var defaults */
    if (!endpoint[0]) {
        const char *ev = getenv("AWS_ENDPOINT_URL");
        if (ev && ev[0]) snprintf(endpoint, sizeof(endpoint), "%s", ev);
    }
    if (!region[0]) {
        const char *ev = getenv("AWS_REGION");
        if (!ev || !ev[0]) ev = getenv("AWS_DEFAULT_REGION");
        snprintf(region, sizeof(region), "%s", (ev && ev[0]) ? ev : "us-east-1");
    }
    if (!access_key[0]) {
        const char *ev = getenv("AWS_ACCESS_KEY_ID");
        if (ev && ev[0]) snprintf(access_key, sizeof(access_key), "%s", ev);
    }
    if (!secret_key[0]) {
        const char *ev = getenv("AWS_SECRET_ACCESS_KEY");
        if (ev && ev[0]) snprintf(secret_key, sizeof(secret_key), "%s", ev);
    }
    if (!session_token[0]) {
        const char *ev = getenv("AWS_SESSION_TOKEN");
        if (ev && ev[0]) snprintf(session_token, sizeof(session_token), "%s", ev);
    }

    S3EndpointCfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    snprintf(cfg.bucket, sizeof(cfg.bucket), "%s", bucket);
    snprintf(cfg.region, sizeof(cfg.region), "%s", region);
    snprintf(cfg.access_key, sizeof(cfg.access_key), "%s", access_key);
    snprintf(cfg.secret_key, sizeof(cfg.secret_key), "%s", secret_key);
    snprintf(cfg.session_token, sizeof(cfg.session_token), "%s", session_token);

    if (endpoint[0]) {
        if (s3_parse_endpoint_url(endpoint, &cfg.is_https, cfg.host, sizeof(cfg.host),
                                  &cfg.port, cfg.base_path, sizeof(cfg.base_path)) != 0) {
            return DB_OBJ_ERR;
        }
        cfg.path_style = path_style_set ? path_style : 1;
    } else {
        cfg.is_https = 1;
        cfg.port = 443;
        cfg.path_style = path_style_set ? path_style : 0;
        snprintf(cfg.host, sizeof(cfg.host), "s3.%s.amazonaws.com", cfg.region);
    }

    /* Virtual-hosted style prepends <bucket>. to host */
    if (!cfg.path_style) {
        char vhost[256];
        int vn = snprintf(vhost, sizeof(vhost), "%s.%s", cfg.bucket, cfg.host);
        if (vn < 0 || (size_t)vn >= sizeof(vhost)) return DB_OBJ_ERR;
        memcpy(cfg.host, vhost, (size_t)vn + 1);
    }

    int std_port = (cfg.is_https && cfg.port == 443) || (!cfg.is_https && cfg.port == 80);
    int is_ipv6 = (strchr(cfg.host, ':') != NULL);
    if (std_port) {
        if (is_ipv6) snprintf(cfg.host_hdr, sizeof(cfg.host_hdr), "[%s]", cfg.host);
        else snprintf(cfg.host_hdr, sizeof(cfg.host_hdr), "%s", cfg.host);
    } else {
        if (is_ipv6) snprintf(cfg.host_hdr, sizeof(cfg.host_hdr), "[%s]:%d", cfg.host, cfg.port);
        else snprintf(cfg.host_hdr, sizeof(cfg.host_hdr), "%s:%d", cfg.host, cfg.port);
    }

    const db_object_store_ops *sops = NULL;
    void *sctx = s3_shared_client_open(&cfg, &sops);
    if (!sctx) return DB_OBJ_ERR;

    char scope[1536];
    snprintf(scope, sizeof(scope), "%s://%s%s/%s/%s",
             cfg.is_https ? "https" : "http",
             cfg.host_hdr, cfg.base_path, cfg.bucket, prefix);
    int64_t h = obj_open_custom_scoped((const uint8_t *)prefix, strlen(prefix),
                                       scope,
                                       sops, sctx, 1,
                                       cache_dir[0] ? (const uint8_t *)cache_dir : NULL,
                                       strlen(cache_dir), cache_mb, chunk_pages);
    if (h > 0) {
        if (snapshot[0] != '\0') {
            sqlite_obj_set_ref_info(h, 1, (const uint8_t *)snapshot, strlen(snapshot));
        } else if (branch[0] != '\0') {
            sqlite_obj_set_ref_info(h, 0, (const uint8_t *)branch, strlen(branch));
        }
    }
    return h;
}

uint64_t sqlite_obj_mono_ms(void) {
    return s3_mono_ns() / 1000000ULL;
}

uint64_t sqlite_obj_wall_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) return 0ULL;
    if (ts.tv_sec < 0) return 0ULL;
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

uint64_t sqlite_obj_rand_u64(void) {
    uint64_t v = obj_csprng_u64();
    return v == 0ULL ? 1ULL : v;
}

int32_t sqlite_obj_set_ref_info(int64_t handle, int32_t ref_kind,
                                const uint8_t *ref_name, uint64_t ref_len) {
    ObjStore *s = obj_store_acquire(handle);
    if (!s) return DB_OBJ_ERR;
    char *copy = s3_strdup_n((ref_name && ref_len > 0) ? (const char *)ref_name : "",
                             (size_t)(ref_name ? ref_len : 0));
    if (!copy) {
        obj_store_release(s);
        return DB_OBJ_ERR;
    }
    pthread_mutex_lock(&s->mu);
    free(s->ref_name);
    s->ref_name = copy;
    s->ref_kind = ref_kind ? 1 : 0;
    pthread_mutex_unlock(&s->mu);
    obj_store_release(s);
    return DB_OBJ_OK;
}

int32_t sqlite_obj_get_ref_info(int64_t handle, int32_t *out_ref_kind,
                                uint8_t *out_name, uint64_t cap, uint64_t *out_len) {
    if (out_ref_kind) *out_ref_kind = 0;
    if (out_len) *out_len = 0;
    if (out_name && cap > 0) out_name[0] = 0;
    ObjStore *s = obj_store_acquire(handle);
    if (!s) return DB_OBJ_ERR;
    pthread_mutex_lock(&s->mu);
    if (out_ref_kind) *out_ref_kind = s->ref_kind;
    const char *nm = s->ref_name ? s->ref_name : "";
    size_t nlen = strlen(nm);
    if (out_len) *out_len = (uint64_t)nlen;
    if (out_name && cap > 0) {
        size_t cp = nlen < (size_t)cap ? nlen : (size_t)cap;
        if (cp > 0) memcpy(out_name, nm, cp);
        if (cp < (size_t)cap) out_name[cp] = 0;
    }
    pthread_mutex_unlock(&s->mu);
    obj_store_release(s);
    return DB_OBJ_OK;
}

int32_t sqlite_obj_set_head_rel_key(int64_t handle,
                                    const uint8_t *rel_key, uint64_t rel_len) {
    if (!rel_key || rel_len == 0 || rel_len >= 256) return DB_OBJ_ERR;
    ObjStore *s = obj_store_acquire(handle);
    if (!s) return DB_OBJ_ERR;
    char *copy = s3_strdup_n((const char *)rel_key, (size_t)rel_len);
    if (!copy) {
        obj_store_release(s);
        return DB_OBJ_ERR;
    }
    pthread_mutex_lock(&s->mu);
    free(s->head_rel_key);
    s->head_rel_key = copy;
    pthread_mutex_unlock(&s->mu);
    obj_store_release(s);
    return DB_OBJ_OK;
}

void sqlite_obj_parse_uri_sync_policy(const uint8_t *uri, uint64_t uri_len,
                                      uint32_t *out_sync_ms,
                                      uint32_t *out_max_stale_ms) {
    uint32_t sm = 0, ms = DB_SYNC_STALE_DISABLED;
    if (uri && uri_len > 0) {
        bedrock_s3_parse_uri_sync_policy(uri, uri_len, &sm, &ms);
    }
    if (out_sync_ms) *out_sync_ms = sm;
    if (out_max_stale_ms) *out_max_stale_ms = ms;
}

void sqlite_obj_parse_uri_policy(const uint8_t *uri, uint64_t uri_len,
                                 uint32_t *out_linger_ms,
                                 uint32_t *out_flush_ms,
                                 uint32_t *out_flush_max_commits) {
    uint32_t lm = 0, fm = 0, fc = 0;
    if (uri && uri_len > 0) {
        bedrock_s3_parse_uri_commit_policy(uri, uri_len, &lm, &fm, &fc);
    }
    if (out_linger_ms) *out_linger_ms = lm;
    if (out_flush_ms) *out_flush_ms = fm;
    if (out_flush_max_commits) *out_flush_max_commits = fc;
}

/* ---- Read Page / Single-Flight / Window Copy / Prefetch ---- */

/* ---- Adaptive Sequential Chunk Readahead & Prefetch Helper (Bedrock `s3-cache.rkt`) ---- */

static inline void obj_ra_note_eof_locked(ObjStore *s, uint64_t seg_id, uint64_t max_chunk) {
    bedrock_s3_cache_ra_note_eof(s->cache, seg_id, max_chunk);
}

static inline void obj_ra_plan_locked(ObjStore *s, uint64_t seg_id, uint64_t chunk_idx,
                                      uint64_t *out_chunks, size_t *out_n, size_t cap) {
    if (seg_id == 0 || s->closing || cap == 0) {
        *out_n = 0;
        return;
    }
    *out_n = (size_t)bedrock_s3_cache_ra_plan(
        s->cache, seg_id, chunk_idx, s->in_flight_ops, out_chunks, (uint64_t)cap);
}

static void obj_prefetch_chunk_acquired(ObjStore *s, uint64_t seg_id, uint64_t chunk_idx) {
    uint64_t chunk_pages = s->chunk_pages;
    uint64_t chunk_start_page = chunk_idx * chunk_pages;
    if (chunk_start_page >= 65536ULL) return;

    pthread_mutex_lock(&s->mu);
    if (s->closing ||
        bedrock_s3_cache_ring_contains(s->cache, seg_id, chunk_idx) ||
        sf_find_locked(s, seg_id, chunk_idx) != NULL) {
        pthread_mutex_unlock(&s->mu);
        return;
    }
    int check_disk = s->disk_cache_enabled;
    pthread_mutex_unlock(&s->mu);

    if (check_disk) {
        uint8_t *ddata = NULL;
        uint64_t dlen = 0;
        if (disk_read_chunk(s, seg_id, chunk_idx, &ddata, &dlen)) {
            pthread_mutex_lock(&s->mu);
            ring_put_locked(s, seg_id, chunk_idx, ddata, dlen);
            if (dlen < chunk_pages * OBJ_PAGE_SIZE) {
                obj_ra_note_eof_locked(s, seg_id, chunk_idx);
            }
            s->stats.disk_cache_hits++;
            pthread_mutex_unlock(&s->mu);
            free(ddata);
            return;
        }
    }

    pthread_mutex_lock(&s->mu);
    if (s->closing ||
        bedrock_s3_cache_ring_contains(s->cache, seg_id, chunk_idx) ||
        sf_find_locked(s, seg_id, chunk_idx) != NULL) {
        pthread_mutex_unlock(&s->mu);
        return;
    }

    ObjReq *req = (ObjReq *)calloc(1, sizeof(ObjReq));
    if (!req) {
        pthread_mutex_unlock(&s->mu);
        return;
    }
    uint64_t rid = atomic_fetch_add_explicit(&g_next_req_id, 1, memory_order_relaxed);
    req->id = rid;
    req->kind = REQ_READ_CHUNK;
    req->store = s;
    req->seg_id = seg_id;
    req->chunk_idx = chunk_idx;
    req->chunk_start_page = chunk_start_page;
    req->chunk_pages = chunk_pages;
    req->refs = 2; /* 1 temporary submit pin (dropped right after submit) + 1 backend ref */

    if (sf_insert_locked(s, seg_id, chunk_idx, req) != 0) {
        pthread_mutex_unlock(&s->mu);
        free(req);
        return;
    }

    ReqShard *sh = req_shard_for(rid);
    pthread_mutex_lock(&sh->mu);
    req_insert_locked(sh, req);
    pthread_mutex_unlock(&sh->mu);

    s->in_flight_ops++;
    if (s->in_flight_ops > s->stats.peak_in_flight) {
        s->stats.peak_in_flight = s->in_flight_ops;
    }
    s->stats.gets++;
    s->stats.prefetches++;
    pthread_mutex_unlock(&s->mu);

    char key[640];
    obj_format_seg_key(s, seg_id, key, sizeof(key));
    int rc = s->ops->get_range_async(s->ops_ctx, key,
                                     chunk_start_page * OBJ_PAGE_SIZE,
                                     chunk_pages * OBJ_PAGE_SIZE,
                                     obj_req_backend_cb, req);
    if (rc != DB_OBJ_OK) {
        obj_req_complete(req, DB_OBJ_ERR, NULL, 0, NULL, 0);
    }
    /* Drop temporary submit pin: req now has 0 waiter refs unless a reader joined mid-flight */
    obj_req_release_by_id(rid);
}

static void obj_dispatch_ra(ObjStore *s, uint64_t seg_id, const uint64_t *chunks, size_t n) {
    for (size_t i = 0; i < n; i++) {
        obj_prefetch_chunk_acquired(s, seg_id, chunks[i]);
    }
}

int64_t sqlite_obj_begin_read_page(int64_t handle, uint64_t seg_id, uint64_t page_idx,
                                   uint8_t *out_buf, uint64_t out_cap, uint64_t *out_req_id) {
    if (out_req_id) *out_req_id = 0;
    if (!out_req_id) return DB_OBJ_ERR;

    ObjStore *s = obj_store_acquire(handle);
    if (!s) return DB_OBJ_ERR;

    uint64_t chunk_pages = s->chunk_pages;
    uint64_t chunk_idx = page_idx / chunk_pages;
    uint64_t chunk_start_page = chunk_idx * chunk_pages;
    uint64_t ra_chunks[OBJ_RA_MAX_WINDOW];
    size_t ra_n = 0;

    uint8_t dummy_out = 0;
    uint8_t *safe_out = out_buf ? out_buf : &dummy_out;
    uint64_t safe_cap = out_buf ? out_cap : 0;

    /* 1. Fast path: ring cache or existing single-flight under store->mu */
    pthread_mutex_lock(&s->mu);
    int64_t rn = bedrock_s3_cache_ring_get_page(
        s->cache, seg_id, chunk_idx, chunk_start_page, page_idx, safe_out, safe_cap);
    if (rn != -2) {
        s->stats.ring_cache_hits++;
        obj_ra_plan_locked(s, seg_id, chunk_idx, ra_chunks, &ra_n, OBJ_RA_MAX_WINDOW);
        pthread_mutex_unlock(&s->mu);
        if (ra_n > 0) obj_dispatch_ra(s, seg_id, ra_chunks, ra_n);
        obj_store_release(s);
        *out_req_id = 0;
        return rn;
    }

    ObjReq *existing = sf_find_locked(s, seg_id, chunk_idx);
    if (existing) {
        uint64_t rid = existing->id;
        ReqShard *sh = req_shard_for(rid);
        pthread_mutex_lock(&sh->mu);
        existing->refs++;
        pthread_mutex_unlock(&sh->mu);
        s->stats.coalesced_hits++;
        obj_ra_plan_locked(s, seg_id, chunk_idx, ra_chunks, &ra_n, OBJ_RA_MAX_WINDOW);
        pthread_mutex_unlock(&s->mu);
        if (ra_n > 0) obj_dispatch_ra(s, seg_id, ra_chunks, ra_n);
        obj_store_release(s);
        *out_req_id = rid;
        return DB_OBJ_PENDING;
    }
    int try_disk = s->disk_cache_enabled;
    pthread_mutex_unlock(&s->mu);

    /* 2. Tier-2 immutable local disk cache (checked outside store->mu) */
    if (try_disk) {
        uint8_t *ddata = NULL;
        uint64_t dlen = 0;
        if (disk_read_chunk(s, seg_id, chunk_idx, &ddata, &dlen)) {
            int64_t n = obj_extract_page(ddata, dlen, chunk_start_page, page_idx, out_buf, out_cap);
            pthread_mutex_lock(&s->mu);
            ring_put_locked(s, seg_id, chunk_idx, ddata, dlen);
            if (dlen < chunk_pages * OBJ_PAGE_SIZE) {
                obj_ra_note_eof_locked(s, seg_id, chunk_idx);
            }
            s->stats.disk_cache_hits++;
            obj_ra_plan_locked(s, seg_id, chunk_idx, ra_chunks, &ra_n, OBJ_RA_MAX_WINDOW);
            pthread_mutex_unlock(&s->mu);
            free(ddata);
            if (ra_n > 0) obj_dispatch_ra(s, seg_id, ra_chunks, ra_n);
            obj_store_release(s);
            *out_req_id = 0;
            return n;
        }
    }

    /* 3. Re-acquire store->mu, re-check ring & single-flight, else launch async Range GET */
    pthread_mutex_lock(&s->mu);
    rn = bedrock_s3_cache_ring_get_page(
        s->cache, seg_id, chunk_idx, chunk_start_page, page_idx, safe_out, safe_cap);
    if (rn != -2) {
        s->stats.ring_cache_hits++;
        obj_ra_plan_locked(s, seg_id, chunk_idx, ra_chunks, &ra_n, OBJ_RA_MAX_WINDOW);
        pthread_mutex_unlock(&s->mu);
        if (ra_n > 0) obj_dispatch_ra(s, seg_id, ra_chunks, ra_n);
        obj_store_release(s);
        *out_req_id = 0;
        return rn;
    }
    existing = sf_find_locked(s, seg_id, chunk_idx);
    if (existing) {
        uint64_t rid = existing->id;
        ReqShard *sh = req_shard_for(rid);
        pthread_mutex_lock(&sh->mu);
        existing->refs++;
        pthread_mutex_unlock(&sh->mu);
        s->stats.coalesced_hits++;
        obj_ra_plan_locked(s, seg_id, chunk_idx, ra_chunks, &ra_n, OBJ_RA_MAX_WINDOW);
        pthread_mutex_unlock(&s->mu);
        if (ra_n > 0) obj_dispatch_ra(s, seg_id, ra_chunks, ra_n);
        obj_store_release(s);
        *out_req_id = rid;
        return DB_OBJ_PENDING;
    }

    ObjReq *req = (ObjReq *)calloc(1, sizeof(ObjReq));
    if (!req) {
        pthread_mutex_unlock(&s->mu);
        obj_store_release(s);
        return DB_OBJ_ERR;
    }
    uint64_t rid = atomic_fetch_add_explicit(&g_next_req_id, 1, memory_order_relaxed);
    req->id = rid;
    req->kind = REQ_READ_CHUNK;
    req->store = s;
    req->seg_id = seg_id;
    req->chunk_idx = chunk_idx;
    req->chunk_start_page = chunk_start_page;
    req->chunk_pages = chunk_pages;
    req->refs = 2; /* 1 caller waiter ref + 1 backend completion ref */

    if (sf_insert_locked(s, seg_id, chunk_idx, req) != 0) {
        pthread_mutex_unlock(&s->mu);
        free(req);
        obj_store_release(s);
        return DB_OBJ_ERR;
    }

    ReqShard *sh = req_shard_for(rid);
    pthread_mutex_lock(&sh->mu);
    req_insert_locked(sh, req);
    pthread_mutex_unlock(&sh->mu);

    s->in_flight_ops++;
    if (s->in_flight_ops > s->stats.peak_in_flight) {
        s->stats.peak_in_flight = s->in_flight_ops;
    }
    s->stats.gets++;
    obj_ra_plan_locked(s, seg_id, chunk_idx, ra_chunks, &ra_n, OBJ_RA_MAX_WINDOW);
    pthread_mutex_unlock(&s->mu);

    char key[640];
    obj_format_seg_key(s, seg_id, key, sizeof(key));
    uint64_t byte_off = chunk_start_page * OBJ_PAGE_SIZE;
    uint64_t byte_len = chunk_pages * OBJ_PAGE_SIZE;

    int rc = s->ops->get_range_async(s->ops_ctx, key, byte_off, byte_len,
                                     obj_req_backend_cb, req);
    if (rc != DB_OBJ_OK) {
        /* Submission failed synchronously (cb was NOT called). Wake any coalesced waiters too! */
        obj_req_complete(req, DB_OBJ_ERR, NULL, 0, NULL, 0);
        obj_req_release_by_id(rid);
        obj_store_release(s);
        *out_req_id = 0;
        return DB_OBJ_ERR;
    }

    /* Fire adaptive sequential lookahead chunks in parallel with this Range GET! */
    if (ra_n > 0) obj_dispatch_ra(s, seg_id, ra_chunks, ra_n);

    obj_store_release(s);
    *out_req_id = rid;
    return DB_OBJ_PENDING;
}

int64_t sqlite_obj_copy_window_from_req(int64_t handle, uint64_t req_id,
                                        uint64_t start_page, uint64_t max_pages,
                                        uint8_t *out_buf, uint64_t out_cap) {
    (void)handle;
    if (req_id == 0) return DB_OBJ_ERR;
    ReqShard *sh = req_shard_for(req_id);

    pthread_mutex_lock(&sh->mu);
    ObjReq *req = req_find_locked(sh, req_id);
    if (!req) {
        pthread_mutex_unlock(&sh->mu);
        return DB_OBJ_ERR;
    }
    if (!req->backend_done) {
        req->refs++;
        req->blocking_waiters++;
        while (!req->backend_done) {
            pthread_cond_wait(&sh->cv, &sh->mu);
        }
        req->blocking_waiters--;
        req->refs--;
    }
    if (req->status != DB_OBJ_OK) {
        int64_t st = (int64_t)req->status;
        pthread_mutex_unlock(&sh->mu);
        return st;
    }
    if (start_page < req->chunk_start_page ||
        start_page >= req->chunk_start_page + req->chunk_pages) {
        pthread_mutex_unlock(&sh->mu);
        return 0;
    }
    uint64_t rel_start = start_page - req->chunk_start_page;
    uint64_t rel_off = rel_start * OBJ_PAGE_SIZE;
    if (rel_off >= req->resp_len) {
        pthread_mutex_unlock(&sh->mu);
        return 0;
    }
    uint64_t avail_pages = (req->resp_len - rel_off) / OBJ_PAGE_SIZE;
    uint64_t chunk_rem_pages = req->chunk_pages - rel_start;
    uint64_t cap_pages = out_cap / OBJ_PAGE_SIZE;
    uint64_t n_pages = max_pages;
    if (avail_pages < n_pages) n_pages = avail_pages;
    if (chunk_rem_pages < n_pages) n_pages = chunk_rem_pages;
    if (cap_pages < n_pages) n_pages = cap_pages;

    uint64_t copy_bytes = n_pages * OBJ_PAGE_SIZE;
    if (copy_bytes > 0 && out_buf && req->resp_data) {
        memcpy(out_buf, req->resp_data + rel_off, (size_t)copy_bytes);
    }
    pthread_mutex_unlock(&sh->mu);
    return (int64_t)copy_bytes;
}

int64_t sqlite_obj_finish_read_page(int64_t handle, uint64_t req_id, uint64_t page_idx,
                                    uint8_t *out_buf, uint64_t out_cap) {
    (void)handle;
    if (req_id == 0) return DB_OBJ_ERR;
    ReqShard *sh = req_shard_for(req_id);
    ObjReq *to_free = NULL;
    int64_t ret = DB_OBJ_ERR;

    pthread_mutex_lock(&sh->mu);
    ObjReq *req = req_find_locked(sh, req_id);
    if (!req) {
        pthread_mutex_unlock(&sh->mu);
        return DB_OBJ_ERR;
    }
    if (!req->backend_done) {
        req->blocking_waiters++;
        while (!req->backend_done) {
            pthread_cond_wait(&sh->cv, &sh->mu);
        }
        req->blocking_waiters--;
    }
    if (req->status != DB_OBJ_OK) {
        ret = (int64_t)req->status;
    } else {
        ret = obj_extract_page(req->resp_data, req->resp_len,
                               req->chunk_start_page, page_idx, out_buf, out_cap);
    }
    if (req->refs > 0) req->refs--;
    if (req->refs == 0) {
        req_remove_locked(sh, req);
        to_free = req;
    }
    pthread_mutex_unlock(&sh->mu);

    obj_req_free(to_free);
    return ret;
}

void sqlite_obj_prefetch_page(int64_t handle, uint64_t seg_id, uint64_t page_idx) {
    ObjStore *s = obj_store_acquire(handle);
    if (!s) return;
    obj_prefetch_chunk_acquired(s, seg_id, page_idx / s->chunk_pages);
    obj_store_release(s);
}

/* ---- PUT Segment, GET Head, CAS Head, DELETE Segment ---- */

int64_t sqlite_obj_begin_put_seg(int64_t handle, uint64_t seg_id,
                                 const uint8_t *data, uint64_t len, uint64_t *out_req_id) {
    if (out_req_id) *out_req_id = 0;
    if (!out_req_id || (len > 0 && !data)) return DB_OBJ_ERR;

    ObjStore *s = obj_store_acquire(handle);
    if (!s) return DB_OBJ_ERR;

    ObjReq *req = (ObjReq *)calloc(1, sizeof(ObjReq));
    if (!req) {
        obj_store_release(s);
        return DB_OBJ_ERR;
    }
    if (len > 0 && len <= 64ULL * 1024ULL * 1024ULL) {
        req->put_data = (uint8_t *)malloc((size_t)len);
        if (req->put_data) {
            memcpy(req->put_data, data, (size_t)len);
            req->put_len = len;
        }
    }

    uint64_t rid = atomic_fetch_add_explicit(&g_next_req_id, 1, memory_order_relaxed);
    req->id = rid;
    req->kind = REQ_PUT_SEG;
    req->store = s;
    req->seg_id = seg_id;
    req->req_write_len = len;
    req->refs = 2;

    ReqShard *sh = req_shard_for(rid);
    pthread_mutex_lock(&sh->mu);
    req_insert_locked(sh, req);
    pthread_mutex_unlock(&sh->mu);

    pthread_mutex_lock(&s->mu);
    s->in_flight_ops++;
    if (s->in_flight_ops > s->stats.peak_in_flight) {
        s->stats.peak_in_flight = s->in_flight_ops;
    }
    s->stats.puts++;
    pthread_mutex_unlock(&s->mu);

    char key[640];
    obj_format_seg_key(s, seg_id, key, sizeof(key));
    /* Create-only segment PUT (`If-None-Match: *`) prevents cross-branch seg_id collision overwrites. */
    int rc = s->ops->put_cas_async(s->ops_ctx, key, NULL, 0, data, len, obj_req_backend_cb, req);
    if (rc != DB_OBJ_OK) {
        obj_req_complete(req, DB_OBJ_ERR, NULL, 0, NULL, 0);
        obj_req_release_by_id(rid);
        obj_store_release(s);
        *out_req_id = 0;
        return DB_OBJ_ERR;
    }

    obj_store_release(s);
    *out_req_id = rid;
    return DB_OBJ_PENDING;
}

int32_t sqlite_obj_finish_op(int64_t handle, uint64_t req_id) {
    (void)handle;
    if (req_id == 0) return DB_OBJ_ERR;
    ReqShard *sh = req_shard_for(req_id);
    ObjReq *to_free = NULL;

    pthread_mutex_lock(&sh->mu);
    ObjReq *req = req_find_locked(sh, req_id);
    if (!req) {
        pthread_mutex_unlock(&sh->mu);
        return DB_OBJ_ERR;
    }
    if (!req->backend_done) {
        req->blocking_waiters++;
        while (!req->backend_done) {
            pthread_cond_wait(&sh->cv, &sh->mu);
        }
        req->blocking_waiters--;
    }
    int32_t st = (int32_t)req->status;
    if (req->refs > 0) req->refs--;
    if (req->refs == 0) {
        req_remove_locked(sh, req);
        to_free = req;
    }
    pthread_mutex_unlock(&sh->mu);

    obj_req_free(to_free);
    return st;
}

int64_t sqlite_obj_begin_get_head_cond(int64_t handle,
                                       const uint8_t *if_none_match_etag,
                                       uint64_t etag_len,
                                       uint64_t *out_req_id) {
    if (out_req_id) *out_req_id = 0;
    if (!out_req_id) return DB_OBJ_ERR;

    ObjStore *s = obj_store_acquire(handle);
    if (!s) return DB_OBJ_ERR;

    ObjReq *req = (ObjReq *)calloc(1, sizeof(ObjReq));
    if (!req) {
        obj_store_release(s);
        return DB_OBJ_ERR;
    }
    uint64_t rid = atomic_fetch_add_explicit(&g_next_req_id, 1, memory_order_relaxed);
    req->id = rid;
    req->kind = REQ_GET_HEAD;
    req->store = s;
    req->refs = 2;

    ReqShard *sh = req_shard_for(rid);
    pthread_mutex_lock(&sh->mu);
    req_insert_locked(sh, req);
    pthread_mutex_unlock(&sh->mu);

    pthread_mutex_lock(&s->mu);
    s->in_flight_ops++;
    if (s->in_flight_ops > s->stats.peak_in_flight) {
        s->stats.peak_in_flight = s->in_flight_ops;
    }
    s->stats.gets++;
    pthread_mutex_unlock(&s->mu);

    char key[640];
    obj_format_head_key(s, key, sizeof(key));
    int rc;
    if (if_none_match_etag && etag_len > 0 && s->ops->get_head_if_none_match_async) {
        char inm[OBJ_MAX_ETAG_LEN + 1];
        size_t copy = (size_t)(etag_len < OBJ_MAX_ETAG_LEN ? etag_len : OBJ_MAX_ETAG_LEN);
        memcpy(inm, if_none_match_etag, copy);
        inm[copy] = '\0';
        rc = s->ops->get_head_if_none_match_async(s->ops_ctx, key, inm, (uint64_t)copy,
                                                  obj_req_backend_cb, req);
    } else {
        rc = s->ops->get_head_async(s->ops_ctx, key, obj_req_backend_cb, req);
    }
    if (rc != DB_OBJ_OK) {
        obj_req_complete(req, DB_OBJ_ERR, NULL, 0, NULL, 0);
        obj_req_release_by_id(rid);
        obj_store_release(s);
        *out_req_id = 0;
        return DB_OBJ_ERR;
    }

    obj_store_release(s);
    *out_req_id = rid;
    return DB_OBJ_PENDING;
}

int64_t sqlite_obj_begin_get_head(int64_t handle, uint64_t *out_req_id) {
    return sqlite_obj_begin_get_head_cond(handle, NULL, 0, out_req_id);
}

int64_t sqlite_obj_finish_get_head(int64_t handle, uint64_t req_id,
                                   uint8_t *out_data, uint64_t dcap,
                                   uint8_t *out_etag, uint64_t ecap,
                                   uint64_t *out_etag_len) {
    (void)handle;
    if (out_etag_len) *out_etag_len = 0;
    if (req_id == 0) return DB_OBJ_ERR;

    ReqShard *sh = req_shard_for(req_id);
    ObjReq *to_free = NULL;
    int64_t ret = DB_OBJ_ERR;

    pthread_mutex_lock(&sh->mu);
    ObjReq *req = req_find_locked(sh, req_id);
    if (!req) {
        pthread_mutex_unlock(&sh->mu);
        return DB_OBJ_ERR;
    }
    if (!req->backend_done) {
        req->blocking_waiters++;
        while (!req->backend_done) {
            pthread_cond_wait(&sh->cv, &sh->mu);
        }
        req->blocking_waiters--;
    }

    if (req->status != DB_OBJ_OK) {
        ret = (int64_t)req->status;
    } else if (req->resp_len > dcap) {
        ret = DB_OBJ_ERR;
    } else {
        if (req->resp_len > 0 && out_data && req->resp_data) {
            memcpy(out_data, req->resp_data, (size_t)req->resp_len);
        }
        uint64_t elen = req->resp_etag_len;
        if (out_etag && ecap > 0) {
            if (elen > ecap) elen = ecap;
            if (elen > 0) memcpy(out_etag, req->resp_etag, (size_t)elen);
            if (elen < ecap) out_etag[elen] = '\0';
        }
        if (out_etag_len) *out_etag_len = elen;
        ret = (int64_t)req->resp_len;
    }

    if (req->refs > 0) req->refs--;
    if (req->refs == 0) {
        req_remove_locked(sh, req);
        to_free = req;
    }
    pthread_mutex_unlock(&sh->mu);

    obj_req_free(to_free);
    return ret;
}

int64_t sqlite_obj_begin_cas_head(int64_t handle,
                                  const uint8_t *expected_etag, uint64_t expected_etag_len,
                                  const uint8_t *data, uint64_t len, uint64_t *out_req_id) {
    if (out_req_id) *out_req_id = 0;
    if (!out_req_id || (len > 0 && !data)) return DB_OBJ_ERR;

    ObjStore *s = obj_store_acquire(handle);
    if (!s) return DB_OBJ_ERR;

    ObjReq *req = (ObjReq *)calloc(1, sizeof(ObjReq));
    if (!req) {
        obj_store_release(s);
        return DB_OBJ_ERR;
    }
    uint64_t rid = atomic_fetch_add_explicit(&g_next_req_id, 1, memory_order_relaxed);
    req->id = rid;
    req->kind = REQ_CAS_HEAD;
    req->store = s;
    req->req_write_len = len;
    req->refs = 2;

    ReqShard *sh = req_shard_for(rid);
    pthread_mutex_lock(&sh->mu);
    req_insert_locked(sh, req);
    pthread_mutex_unlock(&sh->mu);

    pthread_mutex_lock(&s->mu);
    s->in_flight_ops++;
    if (s->in_flight_ops > s->stats.peak_in_flight) {
        s->stats.peak_in_flight = s->in_flight_ops;
    }
    s->stats.cas_puts++;
    pthread_mutex_unlock(&s->mu);

    char key[640];
    obj_format_head_key(s, key, sizeof(key));
    int rc = s->ops->put_cas_async(s->ops_ctx, key,
                                   (expected_etag && expected_etag_len > 0)
                                       ? (const char *)expected_etag : NULL,
                                   (expected_etag && expected_etag_len > 0)
                                       ? expected_etag_len : 0,
                                   data, len, obj_req_backend_cb, req);
    if (rc != DB_OBJ_OK) {
        obj_req_complete(req, DB_OBJ_ERR, NULL, 0, NULL, 0);
        obj_req_release_by_id(rid);
        obj_store_release(s);
        *out_req_id = 0;
        return DB_OBJ_ERR;
    }

    obj_store_release(s);
    *out_req_id = rid;
    return DB_OBJ_PENDING;
}

int64_t sqlite_obj_finish_cas_head(int64_t handle, uint64_t req_id,
                                   uint8_t *out_etag, uint64_t ecap) {
    (void)handle;
    if (req_id == 0) return DB_OBJ_ERR;

    ReqShard *sh = req_shard_for(req_id);
    ObjReq *to_free = NULL;
    int64_t ret = DB_OBJ_ERR;

    pthread_mutex_lock(&sh->mu);
    ObjReq *req = req_find_locked(sh, req_id);
    if (!req) {
        pthread_mutex_unlock(&sh->mu);
        return DB_OBJ_ERR;
    }
    if (!req->backend_done) {
        req->blocking_waiters++;
        while (!req->backend_done) {
            pthread_cond_wait(&sh->cv, &sh->mu);
        }
        req->blocking_waiters--;
    }

    if (req->status != DB_OBJ_OK) {
        ret = (int64_t)req->status;
    } else {
        uint64_t elen = req->resp_etag_len;
        if (out_etag && ecap > 0) {
            if (elen > ecap) elen = ecap;
            if (elen > 0) memcpy(out_etag, req->resp_etag, (size_t)elen);
            if (elen < ecap) out_etag[elen] = '\0';
        }
        ret = (int64_t)elen;
    }

    if (req->refs > 0) req->refs--;
    if (req->refs == 0) {
        req_remove_locked(sh, req);
        to_free = req;
    }
    pthread_mutex_unlock(&sh->mu);

    obj_req_free(to_free);
    return ret;
}

int64_t sqlite_obj_begin_delete_seg(int64_t handle, uint64_t seg_id, uint64_t *out_req_id) {
    if (out_req_id) *out_req_id = 0;
    if (!out_req_id) return DB_OBJ_ERR;

    ObjStore *s = obj_store_acquire(handle);
    if (!s) return DB_OBJ_ERR;

    ObjReq *req = (ObjReq *)calloc(1, sizeof(ObjReq));
    if (!req) {
        obj_store_release(s);
        return DB_OBJ_ERR;
    }
    uint64_t rid = atomic_fetch_add_explicit(&g_next_req_id, 1, memory_order_relaxed);
    req->id = rid;
    req->kind = REQ_DELETE_SEG;
    req->store = s;
    req->seg_id = seg_id;
    req->refs = 2;

    ReqShard *sh = req_shard_for(rid);
    pthread_mutex_lock(&sh->mu);
    req_insert_locked(sh, req);
    pthread_mutex_unlock(&sh->mu);

    pthread_mutex_lock(&s->mu);
    s->in_flight_ops++;
    if (s->in_flight_ops > s->stats.peak_in_flight) {
        s->stats.peak_in_flight = s->in_flight_ops;
    }
    s->stats.deletes++;
    pthread_mutex_unlock(&s->mu);

    char key[640];
    obj_format_seg_key(s, seg_id, key, sizeof(key));
    int rc = s->ops->delete_async(s->ops_ctx, key, obj_req_backend_cb, req);
    if (rc != DB_OBJ_OK) {
        obj_req_complete(req, DB_OBJ_ERR, NULL, 0, NULL, 0);
        obj_req_release_by_id(rid);
        obj_store_release(s);
        *out_req_id = 0;
        return DB_OBJ_ERR;
    }

    obj_store_release(s);
    *out_req_id = rid;
    return DB_OBJ_PENDING;
}

/* ---- Generic <prefix>/<rel_key> Meta Object Operations ---- */

int64_t sqlite_obj_begin_get_meta(int64_t handle,
                                  const uint8_t *rel_key, uint64_t rel_len,
                                  uint64_t *out_req_id) {
    if (out_req_id) *out_req_id = 0;
    if (!out_req_id || !rel_key || rel_len == 0 || rel_len >= 256) return DB_OBJ_ERR;

    ObjStore *s = obj_store_acquire(handle);
    if (!s) return DB_OBJ_ERR;

    ObjReq *req = (ObjReq *)calloc(1, sizeof(ObjReq));
    if (!req) {
        obj_store_release(s);
        return DB_OBJ_ERR;
    }
    uint64_t rid = atomic_fetch_add_explicit(&g_next_req_id, 1, memory_order_relaxed);
    req->id = rid;
    req->kind = REQ_GET_HEAD;
    req->store = s;
    req->refs = 2;

    ReqShard *sh = req_shard_for(rid);
    pthread_mutex_lock(&sh->mu);
    req_insert_locked(sh, req);
    pthread_mutex_unlock(&sh->mu);

    pthread_mutex_lock(&s->mu);
    s->in_flight_ops++;
    if (s->in_flight_ops > s->stats.peak_in_flight) {
        s->stats.peak_in_flight = s->in_flight_ops;
    }
    s->stats.gets++;
    pthread_mutex_unlock(&s->mu);

    char key[896];
    obj_format_meta_key(s, (const char *)rel_key, (size_t)rel_len, key, sizeof(key));
    int rc = s->ops->get_head_async(s->ops_ctx, key, obj_req_backend_cb, req);
    if (rc != DB_OBJ_OK) {
        obj_req_complete(req, DB_OBJ_ERR, NULL, 0, NULL, 0);
        obj_req_release_by_id(rid);
        obj_store_release(s);
        *out_req_id = 0;
        return DB_OBJ_ERR;
    }

    obj_store_release(s);
    *out_req_id = rid;
    return DB_OBJ_PENDING;
}

int64_t sqlite_obj_peek_req_len(int64_t handle, uint64_t req_id) {
    (void)handle;
    if (req_id == 0) return DB_OBJ_ERR;

    ReqShard *sh = req_shard_for(req_id);
    int64_t ret = DB_OBJ_ERR;

    pthread_mutex_lock(&sh->mu);
    ObjReq *req = req_find_locked(sh, req_id);
    if (req) {
        if (!req->backend_done) {
            req->blocking_waiters++;
            while (!req->backend_done) {
                pthread_cond_wait(&sh->cv, &sh->mu);
            }
            req->blocking_waiters--;
        }
        ret = (req->status == DB_OBJ_OK) ? (int64_t)req->resp_len : (int64_t)req->status;
    }
    pthread_mutex_unlock(&sh->mu);
    return ret;
}

int64_t sqlite_obj_finish_get_meta(int64_t handle, uint64_t req_id,
                                   uint8_t *out_data, uint64_t dcap,
                                   uint8_t *out_etag, uint64_t ecap,
                                   uint64_t *out_etag_len) {
    return sqlite_obj_finish_get_head(handle, req_id, out_data, dcap, out_etag, ecap, out_etag_len);
}

int64_t sqlite_obj_begin_cas_meta(int64_t handle,
                                  const uint8_t *rel_key, uint64_t rel_len,
                                  const uint8_t *expected_etag, uint64_t expected_etag_len,
                                  const uint8_t *data, uint64_t len,
                                  uint64_t *out_req_id) {
    if (out_req_id) *out_req_id = 0;
    if (!out_req_id || !rel_key || rel_len == 0 || rel_len >= 256 || (len > 0 && !data)) {
        return DB_OBJ_ERR;
    }

    ObjStore *s = obj_store_acquire(handle);
    if (!s) return DB_OBJ_ERR;

    ObjReq *req = (ObjReq *)calloc(1, sizeof(ObjReq));
    if (!req) {
        obj_store_release(s);
        return DB_OBJ_ERR;
    }
    uint64_t rid = atomic_fetch_add_explicit(&g_next_req_id, 1, memory_order_relaxed);
    req->id = rid;
    req->kind = REQ_CAS_HEAD;
    req->store = s;
    req->req_write_len = len;
    req->refs = 2;

    ReqShard *sh = req_shard_for(rid);
    pthread_mutex_lock(&sh->mu);
    req_insert_locked(sh, req);
    pthread_mutex_unlock(&sh->mu);

    pthread_mutex_lock(&s->mu);
    s->in_flight_ops++;
    if (s->in_flight_ops > s->stats.peak_in_flight) {
        s->stats.peak_in_flight = s->in_flight_ops;
    }
    s->stats.cas_puts++;
    pthread_mutex_unlock(&s->mu);

    char key[896];
    obj_format_meta_key(s, (const char *)rel_key, (size_t)rel_len, key, sizeof(key));
    int rc = s->ops->put_cas_async(s->ops_ctx, key,
                                   (expected_etag && expected_etag_len > 0)
                                       ? (const char *)expected_etag : NULL,
                                   (expected_etag && expected_etag_len > 0)
                                       ? expected_etag_len : 0,
                                   data, len, obj_req_backend_cb, req);
    if (rc != DB_OBJ_OK) {
        obj_req_complete(req, DB_OBJ_ERR, NULL, 0, NULL, 0);
        obj_req_release_by_id(rid);
        obj_store_release(s);
        *out_req_id = 0;
        return DB_OBJ_ERR;
    }

    obj_store_release(s);
    *out_req_id = rid;
    return DB_OBJ_PENDING;
}

int64_t sqlite_obj_begin_delete_meta(int64_t handle,
                                     const uint8_t *rel_key, uint64_t rel_len,
                                     uint64_t *out_req_id) {
    if (out_req_id) *out_req_id = 0;
    if (!out_req_id || !rel_key || rel_len == 0 || rel_len >= 256) return DB_OBJ_ERR;

    ObjStore *s = obj_store_acquire(handle);
    if (!s) return DB_OBJ_ERR;

    ObjReq *req = (ObjReq *)calloc(1, sizeof(ObjReq));
    if (!req) {
        obj_store_release(s);
        return DB_OBJ_ERR;
    }
    uint64_t rid = atomic_fetch_add_explicit(&g_next_req_id, 1, memory_order_relaxed);
    req->id = rid;
    req->kind = REQ_DELETE_META;
    req->store = s;
    req->refs = 2;

    ReqShard *sh = req_shard_for(rid);
    pthread_mutex_lock(&sh->mu);
    req_insert_locked(sh, req);
    pthread_mutex_unlock(&sh->mu);

    pthread_mutex_lock(&s->mu);
    s->in_flight_ops++;
    if (s->in_flight_ops > s->stats.peak_in_flight) {
        s->stats.peak_in_flight = s->in_flight_ops;
    }
    s->stats.deletes++;
    pthread_mutex_unlock(&s->mu);

    char key[896];
    obj_format_meta_key(s, (const char *)rel_key, (size_t)rel_len, key, sizeof(key));
    int rc = s->ops->delete_async(s->ops_ctx, key, obj_req_backend_cb, req);
    if (rc != DB_OBJ_OK) {
        obj_req_complete(req, DB_OBJ_ERR, NULL, 0, NULL, 0);
        obj_req_release_by_id(rid);
        obj_store_release(s);
        *out_req_id = 0;
        return DB_OBJ_ERR;
    }

    obj_store_release(s);
    *out_req_id = rid;
    return DB_OBJ_PENDING;
}

void sqlite_obj_defer_gc_seg(int64_t handle, uint64_t seg_id, uint64_t retired_at) {
    if (handle <= 0 || seg_id == 0) return;
    ObjStore *s = obj_store_acquire(handle);
    if (!s) return;
    pthread_mutex_lock(&s->mu);
    for (size_t i = 0; i < s->deferred_gc_len; i++) {
        if (s->deferred_gc[i].seg_id == seg_id) {
            if (retired_at < s->deferred_gc[i].retired_at) {
                s->deferred_gc[i].retired_at = retired_at;
            }
            pthread_mutex_unlock(&s->mu);
            obj_store_release(s);
            return;
        }
    }
    if (s->deferred_gc_len == s->deferred_gc_cap) {
        size_t ncap = s->deferred_gc_cap ? (s->deferred_gc_cap * 2) : 16;
        ObjDeferredSeg *nb = (ObjDeferredSeg *)realloc(s->deferred_gc, ncap * sizeof(ObjDeferredSeg));
        if (nb) {
            s->deferred_gc = nb;
            s->deferred_gc_cap = ncap;
        }
    }
    if (s->deferred_gc_len < s->deferred_gc_cap) {
        s->deferred_gc[s->deferred_gc_len].seg_id = seg_id;
        s->deferred_gc[s->deferred_gc_len].retired_at = retired_at;
        s->deferred_gc_len++;
    }
    pthread_mutex_unlock(&s->mu);
    obj_store_release(s);
}

uint64_t sqlite_obj_deferred_gc_count(int64_t handle) {
    if (handle <= 0) return 0;
    ObjStore *s = obj_store_acquire(handle);
    if (!s) return 0;
    pthread_mutex_lock(&s->mu);
    uint64_t n = (uint64_t)s->deferred_gc_len;
    pthread_mutex_unlock(&s->mu);
    obj_store_release(s);
    return n;
}

uint64_t sqlite_obj_take_deferred_gc_seg(int64_t handle, uint64_t max_retired_at) {
    if (handle <= 0) return 0;
    ObjStore *s = obj_store_acquire(handle);
    if (!s) return 0;
    uint64_t sid = 0;
    pthread_mutex_lock(&s->mu);
    for (size_t i = 0; i < s->deferred_gc_len; i++) {
        if (s->deferred_gc[i].retired_at <= max_retired_at) {
            sid = s->deferred_gc[i].seg_id;
            s->deferred_gc_len--;
            if (i < s->deferred_gc_len) {
                s->deferred_gc[i] = s->deferred_gc[s->deferred_gc_len];
            }
            break;
        }
    }
    pthread_mutex_unlock(&s->mu);
    obj_store_release(s);
    return sid;
}

uint64_t sqlite_obj_peek_deferred_gc_seg(int64_t handle, uint64_t idx, uint64_t *out_retired_at) {
    if (out_retired_at) *out_retired_at = 0;
    if (handle <= 0) return 0;
    ObjStore *s = obj_store_acquire(handle);
    if (!s) return 0;
    uint64_t sid = 0;
    pthread_mutex_lock(&s->mu);
    if (idx < (uint64_t)s->deferred_gc_len) {
        sid = s->deferred_gc[idx].seg_id;
        if (out_retired_at) *out_retired_at = s->deferred_gc[idx].retired_at;
    }
    pthread_mutex_unlock(&s->mu);
    obj_store_release(s);
    return sid;
}

uint64_t sqlite_obj_seg_salt(int64_t handle) {
    if (handle <= 0) return obj_csprng_u64();
    ObjStore *s = obj_store_acquire(handle);
    if (!s) return obj_csprng_u64();
    uint64_t salt = s->seg_salt;
    obj_store_release(s);
    return salt ? salt : 1ULL;
}

void sqlite_obj_evict_page_cache(int64_t handle, uint64_t seg_id, uint64_t page_idx) {
    if (handle <= 0 || seg_id == 0) return;
    ObjStore *s = obj_store_acquire(handle);
    if (!s) return;
    uint64_t chunk_idx = page_idx / (s->chunk_pages ? s->chunk_pages : 1ULL);
    pthread_mutex_lock(&s->mu);
    ring_evict_seg_locked(s, seg_id);
    pthread_mutex_unlock(&s->mu);
    disk_unlink_single_chunk(s, seg_id, chunk_idx);
    obj_store_release(s);
}

/* ---- Stats ---- */

void sqlite_obj_get_stats(int64_t handle, sqlite_obj_stats_t *out) {
    if (!out) return;
    memset(out, 0, sizeof(*out));
    ObjStore *s = obj_store_acquire(handle);
    if (!s) return;
    pthread_mutex_lock(&s->mu);
    *out = s->stats;
    pthread_mutex_unlock(&s->mu);
    obj_store_release(s);
}

void sqlite_obj_get_stats_raw(int64_t handle,
                              uint64_t *gets, uint64_t *puts,
                              uint64_t *cas_puts, uint64_t *cas_conflicts,
                              uint64_t *deletes, uint64_t *disk_hits,
                              uint64_t *ring_hits, uint64_t *coalesced,
                              uint64_t *prefetches, uint64_t *bytes_read,
                              uint64_t *bytes_written, uint64_t *peak_in_flight) {
    sqlite_obj_stats_t st;
    sqlite_obj_get_stats(handle, &st);
    if (gets) *gets = st.gets;
    if (puts) *puts = st.puts;
    if (cas_puts) *cas_puts = st.cas_puts;
    if (cas_conflicts) *cas_conflicts = st.cas_conflicts;
    if (deletes) *deletes = st.deletes;
    if (disk_hits) *disk_hits = st.disk_cache_hits;
    if (ring_hits) *ring_hits = st.ring_cache_hits;
    if (coalesced) *coalesced = st.coalesced_hits;
    if (prefetches) *prefetches = st.prefetches;
    if (bytes_read) *bytes_read = st.bytes_read;
    if (bytes_written) *bytes_written = st.bytes_written;
    if (peak_in_flight) *peak_in_flight = st.peak_in_flight;
}
