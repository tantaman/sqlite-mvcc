/*
 * s3_store.c — Thin OS/Transport C Shims for Async S3 / Object Storage.
 *
 * Pure state machines & data structures live in 0-unsafe Z3-verified `#lang bedrock`
 * (`sqlite/s3_bridge.rkt` -> `build/s3_runtime.o`):
 *   - `sqlite/s3-crypto.rkt`   : SHA-256, HMAC-SHA256, AWS SigV4
 *   - `sqlite/s3-http.rkt`     : HTTP/1.1 streaming response/chunked parser & URI parser
 *   - `sqlite/s3-cache.rkt`    : O(1) SwissTable ring cache, single-flight, disk LRU, readahead
 *   - `sqlite/s3-mem.rkt`      : Simulated-latency in-memory object store & `mem://` registry
 *   - `sqlite/s3-registry.rkt` : Shared client pool, 64-shard `ObjReq` waiter/barrier registry, timer heap
 *   - `sqlite/s3-runtime.rkt`  : Engine-facing `ObjStore` handle table, key formatting, GC & stats
 *
 * This C file keeps ONLY genuine OS/transport primitives:
 *   1. Portable monotonic clock, condvar timedwait, CSPRNG, non-blocking socket & POSIX disk I/O
 *   2. AWS SigV4 `gmtime_r` adapter -> Bedrock `bedrock_s3_sigv4_sign`
 *   3. `g_mem_store_ops` C vtable trampoline -> Bedrock `s3_br_mem_*`
 *   4. Async HTTP/1.1 TCP `poll()` reactor client (64 keep-alive sockets)
 *   5. Optional `dlopen("libcurl")` async HTTPS client (`curl_multi`)
 *   6. Portable background flusher pthread helper (`sqlite_obj_flusher_*`)
 *   7. Thin `s3_os_*` shims called by `sqlite/s3_bridge.rkt`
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
#include "gcs_auth.h"

/* Verified 0-unsafe Bedrock S3 runtime exports (`sqlite/s3_bridge.rkt` -> `s3_runtime.o`). */
typedef struct S3HttpRespParser S3HttpRespParser;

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
extern uint64_t bedrock_s3_http_resp_goog_gen_len(const S3HttpRespParser *p);
extern uint64_t bedrock_s3_http_resp_copy_goog_gen(const S3HttpRespParser *p, uint8_t *dst, uint64_t cap);
extern int32_t  bedrock_s3_http_resp_is_pristine(const S3HttpRespParser *p);
extern int32_t  bedrock_s3_http_resp_eof_complete(const S3HttpRespParser *p);
extern uint64_t bedrock_s3_http_resp_retry_after_ms(const S3HttpRespParser *p);

/* Bedrock S3 runtime bridge entrypoints (`sqlite/s3_bridge.rkt`) */
extern int32_t s3_br_mem_get_range(void *mem_ctx, const uint8_t *key, uint64_t klen,
                                   uint64_t offset, uint64_t length, uint64_t cb_fn, uint64_t cb_ctx);
extern int32_t s3_br_mem_get_head(void *mem_ctx, const uint8_t *key, uint64_t klen,
                                  const uint8_t *inm, uint64_t ilen, uint64_t cb_fn, uint64_t cb_ctx);
extern int32_t s3_br_mem_put(void *mem_ctx, const uint8_t *key, uint64_t klen,
                             const uint8_t *data, uint64_t dlen, uint64_t cb_fn, uint64_t cb_ctx);
extern int32_t s3_br_mem_put_cas(void *mem_ctx, const uint8_t *key, uint64_t klen,
                                 const uint8_t *im, uint64_t ilen, const uint8_t *data, uint64_t dlen,
                                 uint64_t cb_fn, uint64_t cb_ctx);
extern int32_t s3_br_mem_delete(void *mem_ctx, const uint8_t *key, uint64_t klen,
                                uint64_t cb_fn, uint64_t cb_ctx);
extern void    s3_br_mem_timer_loop(uint64_t mem_id);
extern void    s3_br_mem_registry_shutdown(void);
extern void    s3_br_timer_loop(void);
extern void    s3_br_timer_shutdown(void);
extern void    s3_br_obj_req_complete(uint64_t req_id, int32_t status,
                                      const uint8_t *data, uint64_t dlen,
                                      const uint8_t *etag, uint64_t elen);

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

#define OBJ_MAX_ETAG_LEN              255U

#define HTTP_MAX_CONNS                64U
#define HTTP_IDLE_TIMEOUT_NS          (30ULL * 1000000000ULL)
#define HTTP_REQ_TIMEOUT_NS           (60ULL * 1000000000ULL)
#define HTTP_THROTTLE_MAX_RETRIES     6U
#define HTTP_THROTTLE_BASE_MS         50ULL
#define HTTP_THROTTLE_MAX_MS          2000ULL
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

static char *s3_strdup_n(const char *s, size_t n) {
    char *out = (char *)malloc(n + 1);
    if (!out) return NULL;
    if (n > 0 && s) memcpy(out, s, n);
    out[n] = '\0';
    return out;
}

/* Dynamic byte buffer (for HTTP/1.1 & libcurl transport clients) */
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

static int s3_mkdir_p_cstr(const char *path) {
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
    const char    *range_hdr;
    const char    *if_match;
    const char    *if_none_match;
    const uint8_t *body;
    size_t         body_len;
    const char    *amz_date_override;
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
 * 3. `g_mem_store_ops` Vtable Trampoline -> Verified Bedrock (`s3-mem.rkt`)
 * ========================================================================= */

static int mem_get_range_async(void *ctx, const char *key, uint64_t offset, uint64_t length,
                               db_obj_complete_cb cb, void *cb_ctx) {
    if (!key) return DB_OBJ_ERR;
    return (int)s3_br_mem_get_range(ctx, (const uint8_t *)key, (uint64_t)strlen(key),
                                    offset, length, (uint64_t)(uintptr_t)cb, (uint64_t)(uintptr_t)cb_ctx);
}

static int mem_get_head_async(void *ctx, const char *key,
                              db_obj_complete_cb cb, void *cb_ctx) {
    if (!key) return DB_OBJ_ERR;
    return (int)s3_br_mem_get_head(ctx, (const uint8_t *)key, (uint64_t)strlen(key),
                                   NULL, 0, (uint64_t)(uintptr_t)cb, (uint64_t)(uintptr_t)cb_ctx);
}

static int mem_get_head_if_none_match_async(void *ctx, const char *key,
                                            const char *if_none_match_etag, uint64_t etag_len,
                                            db_obj_complete_cb cb, void *cb_ctx) {
    if (!key) return DB_OBJ_ERR;
    return (int)s3_br_mem_get_head(ctx, (const uint8_t *)key, (uint64_t)strlen(key),
                                   (const uint8_t *)if_none_match_etag, etag_len,
                                   (uint64_t)(uintptr_t)cb, (uint64_t)(uintptr_t)cb_ctx);
}

static int mem_put_async(void *ctx, const char *key, const uint8_t *data, uint64_t len,
                         db_obj_complete_cb cb, void *cb_ctx) {
    if (!key) return DB_OBJ_ERR;
    return (int)s3_br_mem_put(ctx, (const uint8_t *)key, (uint64_t)strlen(key),
                              data, len, (uint64_t)(uintptr_t)cb, (uint64_t)(uintptr_t)cb_ctx);
}

static int mem_put_cas_async(void *ctx, const char *key,
                             const char *if_match_etag, uint64_t etag_len,
                             const uint8_t *data, uint64_t len,
                             db_obj_complete_cb cb, void *cb_ctx) {
    if (!key) return DB_OBJ_ERR;
    return (int)s3_br_mem_put_cas(ctx, (const uint8_t *)key, (uint64_t)strlen(key),
                                  (const uint8_t *)if_match_etag, etag_len,
                                  data, len, (uint64_t)(uintptr_t)cb, (uint64_t)(uintptr_t)cb_ctx);
}

static int mem_delete_async(void *ctx, const char *key,
                            db_obj_complete_cb cb, void *cb_ctx) {
    if (!key) return DB_OBJ_ERR;
    return (int)s3_br_mem_delete(ctx, (const uint8_t *)key, (uint64_t)strlen(key),
                                 (uint64_t)(uintptr_t)cb, (uint64_t)(uintptr_t)cb_ctx);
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

/* =========================================================================
 * 4. Shared S3 Endpoint Configuration & Request Builder
 * ========================================================================= */

typedef struct S3EndpointCfg {
    int  is_https;
    int  path_style;
    int  port;
    int  is_gcs;
    int  force_curl;
    char host[256];       /* TCP connect host (without port) */
    char host_hdr[300];   /* HTTP Host header value (host or host:port) */
    char base_path[256];  /* optional endpoint base path, no trailing slash */
    char bucket[256];
    char region[64];
    char access_key[256];
    char secret_key[256];
    char session_token[2048];
    char user_project[128];
} S3EndpointCfg;

/* Dual-token helpers for GCS XML API (`g:<generation>;e:<etag>`).
 * Keeps `db_object_store_ops` opaque etag ABI 100% unchanged while supporting
 * both `x-goog-if-generation-match` CAS PUTs and `If-None-Match` 304 GETs. */
static size_t gcs_compose_token(const char *goog_gen, size_t gen_len,
                                const char *etag, size_t etag_len,
                                char *out, size_t cap) {
    if (!out || cap == 0) return 0;
    out[0] = '\0';
    if (gen_len > 0) {
        size_t need_g = 2U + gen_len;
        if (need_g >= cap) return 0;
        if (etag_len > 0 && need_g + 3U + etag_len < cap) {
            int n = snprintf(out, cap, "g:%.*s;e:%.*s",
                             (int)gen_len, goog_gen, (int)etag_len, etag);
            return (n > 0 && (size_t)n < cap) ? (size_t)n : 0;
        }
        int n = snprintf(out, cap, "g:%.*s", (int)gen_len, goog_gen);
        return (n > 0 && (size_t)n < cap) ? (size_t)n : 0;
    }
    if (etag_len > 0) {
        size_t cp = etag_len < (cap - 1U) ? etag_len : (cap - 1U);
        memcpy(out, etag, cp);
        out[cp] = '\0';
        return cp;
    }
    return 0;
}

static int gcs_extract_generation(const char *token, size_t tok_len, char *out, size_t cap) {
    if (!token || tok_len < 3 || !out || cap < 2) return 0;
    if (token[0] != 'g' || token[1] != ':') return 0;
    const char *start = token + 2;
    const char *end = token + tok_len;
    const char *p = start;
    while (p < end && *p != ';' && *p != '\0') p++;
    size_t glen = (size_t)(p - start);
    if (glen == 0 || glen >= cap) return 0;
    memcpy(out, start, glen);
    out[glen] = '\0';
    return 1;
}

static int gcs_extract_etag(const char *token, size_t tok_len, char *out, size_t cap) {
    if (!token || tok_len == 0 || !out || cap < 2) return 0;
    if (tok_len >= 2 && token[0] == 'g' && token[1] == ':') {
        const char *end = token + tok_len;
        for (const char *p = token + 2; p + 3 <= end; p++) {
            if (p[0] == ';' && p[1] == 'e' && p[2] == ':') {
                const char *es = p + 3;
                size_t elen = (size_t)(end - es);
                if (elen == 0 || elen >= cap) return 0;
                memcpy(out, es, elen);
                out[elen] = '\0';
                return 1;
            }
        }
        return 0;
    }
    size_t cp = tok_len < (cap - 1U) ? tok_len : (cap - 1U);
    memcpy(out, token, cp);
    out[cp] = '\0';
    return cp > 0 ? 1 : 0;
}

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

typedef enum HttpReqKind {
    HTTP_REQ_GET_RANGE = 0,
    HTTP_REQ_GET_HEAD  = 1,
    HTTP_REQ_PUT       = 2,
    HTTP_REQ_PUT_CAS   = 3,
    HTTP_REQ_DELETE    = 4
} HttpReqKind;

static int s3_map_http_status_ex(long code, HttpReqKind kind, int is_gcs) {
    if (code == 200 || code == 201 || code == 204 || code == 206) return DB_OBJ_OK;
    if (code == 304) return DB_OBJ_NOT_MODIFIED;
    if (code == 404) return (is_gcs && kind == HTTP_REQ_DELETE) ? DB_OBJ_OK : DB_OBJ_NOT_FOUND;
    if (code == 412 || (!is_gcs && code == 409)) return DB_OBJ_CAS_CONFLICT;
    return DB_OBJ_ERR;
}

static int s3_http_status_is_throttle_ex(long code, int is_gcs) {
    if (is_gcs) {
        return code == 408L || code == 429L ||
               code == 500L || code == 502L || code == 503L || code == 504L;
    }
    return code == 429L || code == 503L;
}

/* GCS can store an object and still answer 408 or 5xx. After such an attempt a 412 may come from
 * our own write, and the engine deletes a commit's segments on a conflict, so report an error:
 * then it only defers them. A 429 is always rejected before the write. */
static int s3_cas_retry_is_ambiguous(HttpReqKind kind, long code, int is_gcs) {
    return is_gcs && kind == HTTP_REQ_PUT_CAS && code != 429L;
}

static int s3_cas_settle_status(int status, int cas_ambiguous) {
    return (status == DB_OBJ_CAS_CONFLICT && cas_ambiguous) ? DB_OBJ_ERR : status;
}

static uint64_t s3_rng_next(uint64_t *state) {
    uint64_t z = (*state += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

/* Exponential backoff with jitter in ms for retryable HTTP statuses (429/503 on S3;
 * 408/429/5xx full jitter with 5s cap on GCS). Honors Retry-After if larger. */
static uint64_t s3_throttle_backoff_ms_ex(uint32_t attempt, uint64_t retry_after_ms,
                                          uint64_t *rng_state, int is_gcs) {
    uint32_t shift = attempt < 16U ? attempt : 16U;
    uint64_t max_ms = is_gcs ? HTTP_THROTTLE_RETRY_AFTER_CAP : HTTP_THROTTLE_MAX_MS;
    uint64_t cap = HTTP_THROTTLE_BASE_MS << shift;
    if (cap > max_ms) cap = max_ms;
    uint64_t delay_ms;
    if (is_gcs) {
        delay_ms = cap > 0ULL ? (1ULL + (s3_rng_next(rng_state) % cap)) : 1ULL;
    } else {
        uint64_t half = cap >> 1;
        uint64_t span = cap - half;
        uint64_t jitter = span > 0ULL ? (s3_rng_next(rng_state) % (span + 1ULL)) : 0ULL;
        delay_ms = half + jitter;
    }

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
 * 5. Real Async HTTP/1.1 S3/GCS Reactor Client (http:// endpoints)
 * ========================================================================= */

typedef struct S3HttpReq {
    HttpReqKind         kind;
    char               *key;
    uint64_t            offset;
    uint64_t            length;
    uint8_t            *body;
    uint64_t            body_len;
    char               *if_match;
    char               *if_none_match;
    char               *goog_if_gen_match;
    db_obj_complete_cb  cb;
    void               *cb_ctx;
    uint32_t            throttle_retries;
    uint64_t            retry_at_ns;
    uint64_t            auth_token_gen;
    uint8_t             auth_retried;
    uint8_t             cas_ambiguous; /* an earlier attempt may have been stored */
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
    S3EndpointCfg    cfg;
    GcsAuthProvider *gcs_auth;
    pthread_mutex_t  mu;
    pthread_t        thread;
    int              wake_pipe[2];
    int              stop;
    atomic_int       auth_woke;

    S3HttpReq       *pending_head;
    S3HttpReq       *pending_tail;

    /* Reactor-thread-only state */
    int                     addr_valid;
    struct sockaddr_storage addr;
    socklen_t               addr_len;
    int                     addr_family;

    HttpSlot                slots[HTTP_MAX_CONNS];
    HttpIdleConn            idle[HTTP_MAX_CONNS];
    size_t                  idle_count;
    S3HttpReq              *backoff_head;
    S3HttpReq              *auth_wait_head;
    S3HttpReq              *auth_wait_tail;
    int                     auth_retry_now;
    uint64_t                rng_state;
} S3HttpClient;

static void http_auth_wake_cb(void *ctx) {
    S3HttpClient *c = (S3HttpClient *)ctx;
    if (!c) return;
    atomic_store_explicit(&c->auth_woke, 1, memory_order_release);
    uint8_t b = 1;
    ssize_t wr = write(c->wake_pipe[1], &b, 1);
    (void)wr;
}

static void http_auth_wait_push(S3HttpClient *c, S3HttpReq *req) {
    req->next = NULL;
    if (c->auth_wait_tail) {
        c->auth_wait_tail->next = req;
    } else {
        c->auth_wait_head = req;
    }
    c->auth_wait_tail = req;
}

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
    free(r->goog_if_gen_match);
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

static int http_build_request(const S3EndpointCfg *cfg, const S3HttpReq *req,
                              int use_sigv4, const char *bearer_tok, S3Buf *out) {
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

    S3SigV4Output sout;
    memset(&sout, 0, sizeof(sout));
    if (use_sigv4) {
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

        if (s3_sigv4_sign(&sin, &sout) != 0) {
            s3_buf_free(&uri);
            return -1;
        }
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
        if (cfg->is_gcs) {
            err |= s3_buf_append_str(out, "Accept-Encoding: identity\r\n");
        }
    }
    if (req->goog_if_gen_match && req->goog_if_gen_match[0]) {
        err |= s3_buf_append_str(out, "x-goog-if-generation-match: ");
        err |= s3_buf_append_str(out, req->goog_if_gen_match);
        err |= s3_buf_append_str(out, "\r\n");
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
    if (cfg->is_gcs && cfg->user_project[0]) {
        err |= s3_buf_append_str(out, "x-goog-user-project: ");
        err |= s3_buf_append_str(out, cfg->user_project);
        err |= s3_buf_append_str(out, "\r\n");
    }
    if (req->kind == HTTP_REQ_PUT || req->kind == HTTP_REQ_PUT_CAS) {
        snprintf(line, sizeof(line), "Content-Length: %llu\r\n",
                 (unsigned long long)req->body_len);
        err |= s3_buf_append_str(out, line);
    }

    if (use_sigv4) {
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
    } else if (bearer_tok && bearer_tok[0]) {
        err |= s3_buf_append_str(out, "Authorization: Bearer ");
        err |= s3_buf_append_str(out, bearer_tok);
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
        char raw_etag[OBJ_MAX_ETAG_LEN + 1];
        size_t raw_etag_len = 0;
        uint64_t elen = bedrock_s3_http_resp_etag_len(s->resp);
        if (elen > 0) {
            raw_etag_len = (size_t)bedrock_s3_http_resp_copy_etag(
                s->resp, (uint8_t *)raw_etag, (uint64_t)sizeof(raw_etag));
        } else {
            raw_etag[0] = '\0';
        }
        if (c->cfg.is_gcs) {
            char raw_gen[65];
            size_t raw_gen_len = 0;
            uint64_t glen = bedrock_s3_http_resp_goog_gen_len(s->resp);
            if (glen > 0) {
                raw_gen_len = (size_t)bedrock_s3_http_resp_copy_goog_gen(
                    s->resp, (uint8_t *)raw_gen, (uint64_t)sizeof(raw_gen));
            } else {
                raw_gen[0] = '\0';
            }
            etag_len = gcs_compose_token(raw_gen, raw_gen_len, raw_etag, raw_etag_len,
                                         etag_copy, sizeof(etag_copy));
        } else if (raw_etag_len > 0) {
            memcpy(etag_copy, raw_etag, raw_etag_len + 1);
            etag_len = raw_etag_len;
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

static int http_slot_maybe_retry_auth(S3HttpClient *c, HttpSlot *s,
                                      long http_code, int reuse_ok, uint64_t now_ns) {
    if (http_code != 401L || !c->gcs_auth ||
        gcs_auth_uses_hmac(c->gcs_auth) || gcs_auth_is_none(c->gcs_auth)) {
        return 0;
    }
    S3HttpReq *req = s->req;
    if (!req || req->auth_retried) return 0;

    int conn_close = s->resp ? bedrock_s3_http_resp_conn_close(s->resp) : 1;
    if (reuse_ok && !conn_close && s->fd >= 0) {
        http_push_idle_fd(c, s->fd, now_ns);
        s->fd = -1;
    }

    req->auth_retried = 1;
    http_slot_clear(s);

    int arc = gcs_auth_invalidate_and_refresh(c->gcs_auth, req->auth_token_gen,
                                              http_auth_wake_cb, c);
    if (arc == GCS_AUTH_OK) {
        http_auth_wait_push(c, req);
        c->auth_retry_now = 1;
        return 1;
    }
    if (arc == GCS_AUTH_PENDING) {
        http_auth_wait_push(c, req);
        return 1;
    }
    if (req->cb) req->cb(req->cb_ctx, DB_OBJ_ERR, NULL, 0, NULL, 0);
    http_req_free(req);
    return 1;
}

/* Schedule a non-blocking jittered backoff retry on retryable HTTP status if retries remain. */
static int http_slot_maybe_retry_throttle(S3HttpClient *c, HttpSlot *s,
                                          long http_code, int reuse_ok, uint64_t now_ns) {
    if (!s3_http_status_is_throttle_ex(http_code, c->cfg.is_gcs)) return 0;
    S3HttpReq *req = s->req;
    if (!req || req->throttle_retries >= HTTP_THROTTLE_MAX_RETRIES) return 0;

    uint64_t retry_after_ms = s->resp ? bedrock_s3_http_resp_retry_after_ms(s->resp) : 0ULL;
    int conn_close = s->resp ? bedrock_s3_http_resp_conn_close(s->resp) : 1;
    if (reuse_ok && !conn_close && s->fd >= 0) {
        http_push_idle_fd(c, s->fd, now_ns);
        s->fd = -1;
    }

    http_slot_clear(s);

    if (s3_cas_retry_is_ambiguous(req->kind, http_code, c->cfg.is_gcs)) req->cas_ambiguous = 1;
    uint64_t delay_ms = s3_throttle_backoff_ms_ex(
        req->throttle_retries, retry_after_ms, &c->rng_state, c->cfg.is_gcs);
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
    int use_sigv4 = (!c->cfg.is_gcs) || (c->gcs_auth && gcs_auth_uses_hmac(c->gcs_auth));
    char bearer_tok[GCS_AUTH_MAX_TOKEN_LEN];
    bearer_tok[0] = '\0';

    if (c->cfg.is_gcs && c->gcs_auth && !use_sigv4 && !gcs_auth_is_none(c->gcs_auth)) {
        size_t tlen = 0;
        uint64_t tgen = 0;
        int arc = gcs_auth_try_get_token(c->gcs_auth, bearer_tok, sizeof(bearer_tok),
                                         &tlen, &tgen, http_auth_wake_cb, c);
        if (arc == GCS_AUTH_PENDING) {
            gcs_secure_zero(bearer_tok, sizeof(bearer_tok));
            http_auth_wait_push(c, req);
            return;
        }
        if (arc != GCS_AUTH_OK) {
            gcs_secure_zero(bearer_tok, sizeof(bearer_tok));
            if (req->cb) req->cb(req->cb_ctx, DB_OBJ_ERR, NULL, 0, NULL, 0);
            http_req_free(req);
            return;
        }
        req->auth_token_gen = tgen;
    }

    s->req = req;
    s->retries = 0;
    s->send_pos = 0;
    s->start_ns = now_ns;
    http_slot_reset_io(s);

    int brc = http_build_request(&c->cfg, req, use_sigv4, bearer_tok[0] ? bearer_tok : NULL, &s->send_buf);
    gcs_secure_zero(bearer_tok, sizeof(bearer_tok));
    if (brc != 0) {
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

        /* 1. Drain auth-woken retries, due backoff retries, and pending queue into free slots */
        int try_auth = atomic_exchange_explicit(&c->auth_woke, 0, memory_order_acq_rel) || c->auth_retry_now;
        c->auth_retry_now = 0;
        S3HttpReq *auth_batch = NULL;
        if (try_auth && c->auth_wait_head) {
            auth_batch = c->auth_wait_head;
            c->auth_wait_head = c->auth_wait_tail = NULL;
        }

        pthread_mutex_lock(&c->mu);
        int stopping = c->stop;
        S3HttpReq *to_start[HTTP_MAX_CONNS];
        size_t to_start_slot[HTTP_MAX_CONNS];
        size_t n_start = 0;
        if (!stopping) {
            for (size_t i = 0; i < HTTP_MAX_CONNS; i++) {
                if (c->slots[i].state != HTTP_SLOT_IDLE) continue;
                S3HttpReq *r = NULL;
                if (auth_batch) {
                    r = auth_batch;
                    auth_batch = r->next;
                } else if (c->backoff_head && c->backoff_head->retry_at_ns <= now) {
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

        if (stopping) {
            while (auth_batch) {
                S3HttpReq *nxt = auth_batch->next;
                if (auth_batch->cb) auth_batch->cb(auth_batch->cb_ctx, DB_OBJ_ERR, NULL, 0, NULL, 0);
                http_req_free(auth_batch);
                auth_batch = nxt;
            }
            break;
        }

        if (auth_batch) {
            while (auth_batch) {
                S3HttpReq *nxt = auth_batch->next;
                http_auth_wait_push(c, auth_batch);
                auth_batch = nxt;
            }
            c->auth_retry_now = 1;
        }

        int any_immediate_free = 0;
        for (size_t k = 0; k < n_start; k++) {
            HttpSlot *s = &c->slots[to_start_slot[k]];
            http_slot_start(c, s, to_start[k], now);
            if (s->state == HTTP_SLOT_IDLE) any_immediate_free = 1;
        }
        int more_backoff_due = (c->backoff_head != NULL && c->backoff_head->retry_at_ns <= now);
        if ((more_pending || more_backoff_due || c->auth_retry_now) && any_immediate_free) {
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
        int timeout_ms = (has_free_slot && (more_pending || more_backoff_due || c->auth_retry_now))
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
                            if (!http_slot_maybe_retry_auth(c, s, http_code, 1, now) &&
                                !http_slot_maybe_retry_throttle(c, s, http_code, 1, now)) {
                                int st = s3_cas_settle_status(
                                    s3_map_http_status_ex(http_code, s->req->kind, c->cfg.is_gcs),
                                    s->req->cas_ambiguous);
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
                            if (!http_slot_maybe_retry_auth(c, s, http_code, 0, now) &&
                                !http_slot_maybe_retry_throttle(c, s, http_code, 0, now)) {
                                int st = s3_cas_settle_status(
                                    s3_map_http_status_ex(http_code, s->req->kind, c->cfg.is_gcs),
                                    s->req->cas_ambiguous);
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

    S3HttpReq *arem = c->auth_wait_head;
    c->auth_wait_head = c->auth_wait_tail = NULL;
    while (arem) {
        S3HttpReq *nxt = arem->next;
        if (arem->cb) arem->cb(arem->cb_ctx, DB_OBJ_ERR, NULL, 0, NULL, 0);
        http_req_free(arem);
        arem = nxt;
    }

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
    S3HttpClient *c = (S3HttpClient *)ctx;
    S3HttpReq *r = (S3HttpReq *)calloc(1, sizeof(S3HttpReq));
    if (!r) return DB_OBJ_ERR;
    r->kind = HTTP_REQ_GET_HEAD;
    r->key = s3_strdup_n(key, strlen(key));
    if (!r->key) { free(r); return DB_OBJ_ERR; }
    if (if_none_match_etag && etag_len > 0) {
        if (c->cfg.is_gcs) {
            char ebuf[OBJ_MAX_ETAG_LEN + 1];
            if (gcs_extract_etag(if_none_match_etag, (size_t)etag_len, ebuf, sizeof(ebuf))) {
                r->if_none_match = s3_strdup_n(ebuf, strlen(ebuf));
                if (!r->if_none_match) { http_req_free(r); return DB_OBJ_ERR; }
            }
        } else {
            r->if_none_match = s3_strdup_n(if_none_match_etag, (size_t)etag_len);
            if (!r->if_none_match) { http_req_free(r); return DB_OBJ_ERR; }
        }
    }
    r->cb = cb;
    r->cb_ctx = cb_ctx;
    return s3_http_enqueue(c, r);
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
    S3HttpClient *c = (S3HttpClient *)ctx;
    S3HttpReq *r = (S3HttpReq *)calloc(1, sizeof(S3HttpReq));
    if (!r) return DB_OBJ_ERR;
    r->kind = HTTP_REQ_PUT_CAS;
    r->key = s3_strdup_n(key, strlen(key));
    if (!r->key) { free(r); return DB_OBJ_ERR; }
    if (c->cfg.is_gcs) {
        if (!if_match_etag || etag_len == 0) {
            r->goog_if_gen_match = s3_strdup_n("0", 1);
            if (!r->goog_if_gen_match) { http_req_free(r); return DB_OBJ_ERR; }
        } else {
            char gbuf[65];
            if (gcs_extract_generation(if_match_etag, (size_t)etag_len, gbuf, sizeof(gbuf))) {
                r->goog_if_gen_match = s3_strdup_n(gbuf, strlen(gbuf));
                if (!r->goog_if_gen_match) { http_req_free(r); return DB_OBJ_ERR; }
            } else {
                r->if_match = s3_strdup_n(if_match_etag, (size_t)etag_len);
                if (!r->if_match) { http_req_free(r); return DB_OBJ_ERR; }
            }
        }
    } else if (if_match_etag && etag_len > 0) {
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
    return s3_http_enqueue(c, r);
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
    if (c->gcs_auth) {
        gcs_auth_destroy(c->gcs_auth);
        c->gcs_auth = NULL;
    }
    close(c->wake_pipe[0]);
    close(c->wake_pipe[1]);
    pthread_mutex_destroy(&c->mu);
    gcs_secure_zero(&c->cfg, sizeof(c->cfg));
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

static S3HttpClient *s3_http_client_create(const S3EndpointCfg *cfg, GcsAuthProvider *gcs_auth) {
    S3HttpClient *c = (S3HttpClient *)calloc(1, sizeof(S3HttpClient));
    if (!c) return NULL;
    c->cfg = *cfg;
    c->gcs_auth = gcs_auth;
    atomic_init(&c->auth_woke, 0);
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
    char             goog_gen[65];
    size_t           goog_gen_len;
    uint64_t         retry_after_ms;
    struct CurlXfer *prev;
    struct CurlXfer *next;
} CurlXfer;

typedef struct S3CurlClient {
    S3EndpointCfg    cfg;
    GcsAuthProvider *gcs_auth;
    pthread_mutex_t  mu;
    pthread_t        thread;
    int              wake_pipe[2];
    int              stop;
    atomic_int       auth_woke;

    S3HttpReq       *pending_head;
    S3HttpReq       *pending_tail;

    /* Reactor-thread-only */
    void            *multi;
    CurlXfer        *active_head;
    S3HttpReq       *backoff_head;
    S3HttpReq       *auth_wait_head;
    S3HttpReq       *auth_wait_tail;
    int              auth_retry_now;
    uint64_t         rng_state;
} S3CurlClient;

static void curl_auth_wake_cb(void *ctx) {
    S3CurlClient *c = (S3CurlClient *)ctx;
    if (!c) return;
    atomic_store_explicit(&c->auth_woke, 1, memory_order_release);
    uint8_t b = 1;
    ssize_t wr = write(c->wake_pipe[1], &b, 1);
    (void)wr;
}

static void curl_auth_wait_push(S3CurlClient *c, S3HttpReq *req) {
    req->next = NULL;
    if (c->auth_wait_tail) {
        c->auth_wait_tail->next = req;
    } else {
        c->auth_wait_head = req;
    }
    c->auth_wait_tail = req;
}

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
        x->etag[0] = '\0';
        x->etag_len = 0;
        x->goog_gen[0] = '\0';
        x->goog_gen_len = 0;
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
    } else if (total >= 18 && s3_strncasecmp(buffer, "x-goog-generation:", 18) == 0) {
        const char *val = buffer + 18;
        const char *end = buffer + total;
        while (val < end && (*val == ' ' || *val == '\t')) val++;
        while (end > val && (end[-1] == '\r' || end[-1] == '\n' || end[-1] == ' ' || end[-1] == '\t')) end--;
        size_t len = (size_t)(end - val);
        if (len > 64) len = 64;
        if (len > 0) memcpy(x->goog_gen, val, len);
        x->goog_gen[len] = '\0';
        x->goog_gen_len = len;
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

/* Returns 0 on started, 1 if deferred to auth_wait queue, -1 on fatal error. */
static int s3_curl_start_req(S3CurlClient *c, S3HttpReq *req) {
    int use_sigv4 = (!c->cfg.is_gcs) || (c->gcs_auth && gcs_auth_uses_hmac(c->gcs_auth));
    char bearer_tok[GCS_AUTH_MAX_TOKEN_LEN];
    bearer_tok[0] = '\0';

    if (c->cfg.is_gcs && c->gcs_auth && !use_sigv4 && !gcs_auth_is_none(c->gcs_auth)) {
        size_t tlen = 0;
        uint64_t tgen = 0;
        int arc = gcs_auth_try_get_token(c->gcs_auth, bearer_tok, sizeof(bearer_tok),
                                         &tlen, &tgen, curl_auth_wake_cb, c);
        if (arc == GCS_AUTH_PENDING) {
            gcs_secure_zero(bearer_tok, sizeof(bearer_tok));
            curl_auth_wait_push(c, req);
            return 1;
        }
        if (arc != GCS_AUTH_OK) {
            gcs_secure_zero(bearer_tok, sizeof(bearer_tok));
            return -1;
        }
        req->auth_token_gen = tgen;
    }

    CurlXfer *x = (CurlXfer *)calloc(1, sizeof(CurlXfer));
    if (!x) {
        gcs_secure_zero(bearer_tok, sizeof(bearer_tok));
        return -1;
    }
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
        gcs_secure_zero(bearer_tok, sizeof(bearer_tok));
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

    S3SigV4Output sout;
    memset(&sout, 0, sizeof(sout));
    if (use_sigv4) {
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

        if (err != 0 || s3_sigv4_sign(&sin, &sout) != 0) {
            gcs_secure_zero(bearer_tok, sizeof(bearer_tok));
            s3_buf_free(&uri);
            s3_buf_free(&url);
            free(x);
            return -1;
        }
    } else if (err != 0) {
        gcs_secure_zero(bearer_tok, sizeof(bearer_tok));
        s3_buf_free(&uri);
        s3_buf_free(&url);
        free(x);
        return -1;
    }
    s3_buf_free(&uri);

    void *easy = g_curl_api.easy_init();
    if (!easy) {
        gcs_secure_zero(bearer_tok, sizeof(bearer_tok));
        s3_buf_free(&url);
        free(x);
        return -1;
    }

    void *hdrs = NULL;
    char hline[1280];
    if (use_sigv4) {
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
    } else if (bearer_tok[0]) {
        S3Buf ahdr;
        s3_buf_init(&ahdr);
        if (s3_buf_append_str(&ahdr, "Authorization: Bearer ") == 0 &&
            s3_buf_append_str(&ahdr, bearer_tok) == 0) {
            hdrs = g_curl_api.slist_append(hdrs, (const char *)ahdr.data);
        }
        if (ahdr.data) gcs_secure_zero(ahdr.data, ahdr.cap);
        s3_buf_free(&ahdr);
    }
    gcs_secure_zero(bearer_tok, sizeof(bearer_tok));

    if (range_buf[0]) {
        snprintf(hline, sizeof(hline), "Range: %s", range_buf);
        hdrs = g_curl_api.slist_append(hdrs, hline);
        if (c->cfg.is_gcs) {
            hdrs = g_curl_api.slist_append(hdrs, "Accept-Encoding: identity");
        }
    }
    if (req->goog_if_gen_match && req->goog_if_gen_match[0]) {
        snprintf(hline, sizeof(hline), "x-goog-if-generation-match: %s", req->goog_if_gen_match);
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
    if (c->cfg.is_gcs && c->cfg.user_project[0]) {
        snprintf(hline, sizeof(hline), "x-goog-user-project: %s", c->cfg.user_project);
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

        /* Drain auth-woken retries first */
        int try_auth = atomic_exchange_explicit(&c->auth_woke, 0, memory_order_acq_rel) || c->auth_retry_now;
        c->auth_retry_now = 0;
        if (try_auth && c->auth_wait_head) {
            S3HttpReq *aw = c->auth_wait_head;
            c->auth_wait_head = c->auth_wait_tail = NULL;
            while (aw) {
                S3HttpReq *nxt = aw->next;
                aw->next = NULL;
                int src = s3_curl_start_req(c, aw);
                if (src < 0) {
                    if (aw->cb) aw->cb(aw->cb_ctx, DB_OBJ_ERR, NULL, 0, NULL, 0);
                    http_req_free(aw);
                }
                aw = nxt;
            }
        }

        /* Start any due throttle-backoff retries */
        while (c->backoff_head && c->backoff_head->retry_at_ns <= now) {
            S3HttpReq *r = c->backoff_head;
            c->backoff_head = r->next;
            r->next = NULL;
            int src = s3_curl_start_req(c, r);
            if (src < 0) {
                if (r->cb) r->cb(r->cb_ctx, DB_OBJ_ERR, NULL, 0, NULL, 0);
                http_req_free(r);
            }
        }

        while (batch) {
            S3HttpReq *nxt = batch->next;
            batch->next = NULL;
            int src = s3_curl_start_req(c, batch);
            if (src < 0) {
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
                if (http_code == 401L && c->gcs_auth &&
                    !gcs_auth_uses_hmac(c->gcs_auth) && !gcs_auth_is_none(c->gcs_auth) &&
                    x->req && !x->req->auth_retried) {
                    S3HttpReq *req = x->req;
                    req->auth_retried = 1;
                    x->req = NULL;
                    s3_curl_xfer_free(c, x);
                    int arc = gcs_auth_invalidate_and_refresh(c->gcs_auth, req->auth_token_gen,
                                                              curl_auth_wake_cb, c);
                    if (arc == GCS_AUTH_OK) {
                        curl_auth_wait_push(c, req);
                        c->auth_retry_now = 1;
                    } else if (arc == GCS_AUTH_PENDING) {
                        curl_auth_wait_push(c, req);
                    } else {
                        if (req->cb) req->cb(req->cb_ctx, DB_OBJ_ERR, NULL, 0, NULL, 0);
                        http_req_free(req);
                    }
                    continue;
                }
                if (s3_http_status_is_throttle_ex(http_code, c->cfg.is_gcs) &&
                    x->req && x->req->throttle_retries < HTTP_THROTTLE_MAX_RETRIES) {
                    S3HttpReq *req = x->req;
                    uint64_t retry_after_ms = x->retry_after_ms;
                    x->req = NULL;
                    s3_curl_xfer_free(c, x);
                    if (s3_cas_retry_is_ambiguous(req->kind, http_code, c->cfg.is_gcs)) req->cas_ambiguous = 1;
                    uint64_t now_r = s3_mono_ns();
                    uint64_t delay_ms = s3_throttle_backoff_ms_ex(
                        req->throttle_retries, retry_after_ms, &c->rng_state, c->cfg.is_gcs);
                    req->throttle_retries++;
                    req->retry_at_ns = now_r + delay_ms * 1000000ULL;
                    http_backoff_insert(&c->backoff_head, req);
                    continue;
                }
                status = s3_cas_settle_status(
                    s3_map_http_status_ex(http_code, x->req->kind, c->cfg.is_gcs),
                    x->req->cas_ambiguous);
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
                if (c->cfg.is_gcs) {
                    elen = gcs_compose_token(x->goog_gen, x->goog_gen_len,
                                             x->etag, x->etag_len,
                                             etag, sizeof(etag));
                } else if (x->etag_len > 0) {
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

        if (c->auth_retry_now) continue;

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
    S3HttpReq *arem = c->auth_wait_head;
    c->auth_wait_head = c->auth_wait_tail = NULL;
    while (arem) {
        S3HttpReq *nxt = arem->next;
        if (arem->cb) arem->cb(arem->cb_ctx, DB_OBJ_ERR, NULL, 0, NULL, 0);
        http_req_free(arem);
        arem = nxt;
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
    S3CurlClient *c = (S3CurlClient *)ctx;
    S3HttpReq *r = (S3HttpReq *)calloc(1, sizeof(S3HttpReq));
    if (!r) return DB_OBJ_ERR;
    r->kind = HTTP_REQ_GET_HEAD;
    r->key = s3_strdup_n(key, strlen(key));
    if (!r->key) { free(r); return DB_OBJ_ERR; }
    if (if_none_match_etag && etag_len > 0) {
        if (c->cfg.is_gcs) {
            char ebuf[OBJ_MAX_ETAG_LEN + 1];
            if (gcs_extract_etag(if_none_match_etag, (size_t)etag_len, ebuf, sizeof(ebuf))) {
                r->if_none_match = s3_strdup_n(ebuf, strlen(ebuf));
                if (!r->if_none_match) { http_req_free(r); return DB_OBJ_ERR; }
            }
        } else {
            r->if_none_match = s3_strdup_n(if_none_match_etag, (size_t)etag_len);
            if (!r->if_none_match) { http_req_free(r); return DB_OBJ_ERR; }
        }
    }
    r->cb = cb;
    r->cb_ctx = cb_ctx;
    return s3_curl_enqueue(c, r);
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
    S3CurlClient *c = (S3CurlClient *)ctx;
    S3HttpReq *r = (S3HttpReq *)calloc(1, sizeof(S3HttpReq));
    if (!r) return DB_OBJ_ERR;
    r->kind = HTTP_REQ_PUT_CAS;
    r->key = s3_strdup_n(key, strlen(key));
    if (!r->key) { free(r); return DB_OBJ_ERR; }
    if (c->cfg.is_gcs) {
        if (!if_match_etag || etag_len == 0) {
            r->goog_if_gen_match = s3_strdup_n("0", 1);
            if (!r->goog_if_gen_match) { http_req_free(r); return DB_OBJ_ERR; }
        } else {
            char gbuf[65];
            if (gcs_extract_generation(if_match_etag, (size_t)etag_len, gbuf, sizeof(gbuf))) {
                r->goog_if_gen_match = s3_strdup_n(gbuf, strlen(gbuf));
                if (!r->goog_if_gen_match) { http_req_free(r); return DB_OBJ_ERR; }
            } else {
                r->if_match = s3_strdup_n(if_match_etag, (size_t)etag_len);
                if (!r->if_match) { http_req_free(r); return DB_OBJ_ERR; }
            }
        }
    } else if (if_match_etag && etag_len > 0) {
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
    return s3_curl_enqueue(c, r);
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
    if (c->gcs_auth) {
        gcs_auth_destroy(c->gcs_auth);
        c->gcs_auth = NULL;
    }
    close(c->wake_pipe[0]);
    close(c->wake_pipe[1]);
    pthread_mutex_destroy(&c->mu);
    gcs_secure_zero(&c->cfg, sizeof(c->cfg));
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

static S3CurlClient *s3_curl_client_create(const S3EndpointCfg *cfg, GcsAuthProvider *gcs_auth) {
    pthread_once(&g_curl_once, s3_curl_load_once);
    if (!g_curl_api.loaded) return NULL;

    S3CurlClient *c = (S3CurlClient *)calloc(1, sizeof(S3CurlClient));
    if (!c) return NULL;
    c->cfg = *cfg;
    c->gcs_auth = gcs_auth;
    atomic_init(&c->auth_woke, 0);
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
 * 7. Portable Background Flusher Thread Helper
 * ========================================================================= */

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
 * 8. Thin OS/Transport Shims for Verified Bedrock (`sqlite/s3_bridge.rkt`)
 * ========================================================================= */

static _Atomic uint64_t g_tmp_file_seq = 1;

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
    val = (val ^ (val >> 30)) * 0xBF58476D1CE4E5B9ULL;
    val = (val ^ (val >> 27)) * 0x94D049BB133111EBULL;
    val = val ^ (val >> 31);
    return val ? val : 1ULL;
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

uint64_t s3_os_mono_ns(void) {
    return s3_mono_ns();
}

uint64_t s3_os_csprng_u64(void) {
    return obj_csprng_u64();
}

uint64_t s3_os_mem_ops_ptr(void) {
    return (uint64_t)(uintptr_t)&g_mem_store_ops;
}

static void *c_mem_timer_entry(void *arg) {
    s3_br_mem_timer_loop((uint64_t)(uintptr_t)arg);
    return NULL;
}

uint64_t s3_os_spawn_mem_timer(uint64_t mem_id) {
    pthread_t *tp = (pthread_t *)malloc(sizeof(pthread_t));
    if (!tp) return 0;
    if (pthread_create(tp, NULL, c_mem_timer_entry, (void *)(uintptr_t)mem_id) != 0) {
        free(tp);
        return 0;
    }
    return (uint64_t)(uintptr_t)tp;
}

void s3_os_join_thread(uint64_t th) {
    if (th == 0) return;
    pthread_t *tp = (pthread_t *)(uintptr_t)th;
    (void)pthread_join(*tp, NULL);
    free(tp);
}

static void c_mem_registry_atexit(void) {
    s3_br_mem_registry_shutdown();
}

void s3_os_mem_install_atexit(void) {
    atexit(c_mem_registry_atexit);
}

static void *c_obj_timer_entry(void *arg) {
    (void)arg;
    s3_br_timer_loop();
    return NULL;
}

static void c_obj_timer_atexit(void) {
    s3_br_timer_shutdown();
}

uint64_t s3_os_spawn_obj_timer(void) {
    pthread_t *tp = (pthread_t *)malloc(sizeof(pthread_t));
    if (!tp) return 0;
    if (pthread_create(tp, NULL, c_obj_timer_entry, NULL) != 0) {
        free(tp);
        return 0;
    }
    atexit(c_obj_timer_atexit);
    return (uint64_t)(uintptr_t)tp;
}

void s3_os_invoke_complete_cb(uint64_t cb_fn, uint64_t cb_ctx, int32_t status,
                              const uint8_t *data, uint64_t dlen,
                              const uint8_t *etag, uint64_t elen) {
    if (cb_fn == 0) return;
    db_obj_complete_cb cb = (db_obj_complete_cb)(uintptr_t)cb_fn;
    char ebuf[OBJ_MAX_ETAG_LEN + 1];
    const char *ep = NULL;
    uint64_t ec = 0;
    if (etag && elen > 0) {
        ec = elen < OBJ_MAX_ETAG_LEN ? elen : OBJ_MAX_ETAG_LEN;
        memcpy(ebuf, etag, (size_t)ec);
        ebuf[ec] = '\0';
        ep = ebuf;
    }
    cb((void *)(uintptr_t)cb_ctx, (int)status, dlen > 0 ? data : NULL, dlen, ep, ec);
}

void s3_os_invoke_wake_cb(uint64_t cb_fn, uint64_t cb_ctx, uint64_t req_id, int64_t status) {
    if (cb_fn == 0) return;
    sqlite_obj_wake_cb cb = (sqlite_obj_wake_cb)(uintptr_t)cb_fn;
    cb((void *)(uintptr_t)cb_ctx, req_id, status);
}

static void copy_slice_to_cstr(const uint8_t *src, uint64_t slen, char *dst, size_t dcap) {
    if (dcap == 0) return;
    if (!src || slen == 0) {
        dst[0] = '\0';
        return;
    }
    size_t n = (size_t)slen < dcap - 1 ? (size_t)slen : dcap - 1;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

int32_t s3_os_create_backend_client(
    int32_t is_https, int32_t path_style, int32_t port,
    int32_t is_gcs, int32_t force_curl,
    const uint8_t *host, uint64_t host_len,
    const uint8_t *host_hdr, uint64_t host_hdr_len,
    const uint8_t *base_path, uint64_t base_path_len,
    const uint8_t *bucket, uint64_t bucket_len,
    const uint8_t *region, uint64_t region_len,
    const uint8_t *ak, uint64_t ak_len,
    const uint8_t *sk, uint64_t sk_len,
    const uint8_t *st, uint64_t st_len,
    const uint8_t *gcs_auth, uint64_t gcs_auth_len,
    const uint8_t *gcs_tok, uint64_t gcs_tok_len,
    const uint8_t *gcs_tf, uint64_t gcs_tf_len,
    const uint8_t *gcs_proj, uint64_t gcs_proj_len,
    const uint8_t *gcs_adc, uint64_t gcs_adc_len,
    const uint8_t *gcs_meta, uint64_t gcs_meta_len,
    uint64_t *out_ops, uint64_t *out_ctx) {
    S3EndpointCfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.is_https = (int)is_https;
    cfg.path_style = (int)path_style;
    cfg.port = (int)port;
    cfg.is_gcs = (int)is_gcs;
    cfg.force_curl = (int)force_curl;
    copy_slice_to_cstr(host, host_len, cfg.host, sizeof(cfg.host));
    copy_slice_to_cstr(host_hdr, host_hdr_len, cfg.host_hdr, sizeof(cfg.host_hdr));
    copy_slice_to_cstr(base_path, base_path_len, cfg.base_path, sizeof(cfg.base_path));
    copy_slice_to_cstr(bucket, bucket_len, cfg.bucket, sizeof(cfg.bucket));
    copy_slice_to_cstr(region, region_len, cfg.region, sizeof(cfg.region));
    copy_slice_to_cstr(ak, ak_len, cfg.access_key, sizeof(cfg.access_key));
    copy_slice_to_cstr(sk, sk_len, cfg.secret_key, sizeof(cfg.secret_key));
    copy_slice_to_cstr(st, st_len, cfg.session_token, sizeof(cfg.session_token));
    copy_slice_to_cstr(gcs_proj, gcs_proj_len, cfg.user_project, sizeof(cfg.user_project));

    GcsAuthProvider *gauth = NULL;
    if (cfg.is_gcs) {
        char auth_mode_str[64] = "";
        copy_slice_to_cstr(gcs_auth, gcs_auth_len, auth_mode_str, sizeof(auth_mode_str));
        GcsAuthConfig gcfg;
        memset(&gcfg, 0, sizeof(gcfg));
        if (gcs_auth_parse_mode(auth_mode_str, &gcfg.mode) != 0) {
            gcs_secure_zero(&cfg, sizeof(cfg));
            return -1;
        }
        copy_slice_to_cstr(gcs_tok, gcs_tok_len, gcfg.bearer_token, sizeof(gcfg.bearer_token));
        copy_slice_to_cstr(gcs_tf, gcs_tf_len, gcfg.token_file, sizeof(gcfg.token_file));
        copy_slice_to_cstr(gcs_adc, gcs_adc_len, gcfg.adc_path, sizeof(gcfg.adc_path));
        copy_slice_to_cstr(gcs_meta, gcs_meta_len, gcfg.metadata_host, sizeof(gcfg.metadata_host));
        gcfg.has_hmac = (cfg.access_key[0] && cfg.secret_key[0]) ? 1 : 0;

        gauth = gcs_auth_create(&gcfg);
        gcs_secure_zero(&gcfg, sizeof(gcfg));
        if (!gauth) {
            gcs_secure_zero(&cfg, sizeof(cfg));
            return -1;
        }
    }

    const db_object_store_ops *iops = NULL;
    void *ictx = NULL;
    if (cfg.is_https || cfg.force_curl) {
        ictx = s3_curl_client_create(&cfg, gauth);
        iops = &g_s3_curl_ops;
    } else {
        ictx = s3_http_client_create(&cfg, gauth);
        iops = &g_s3_http_ops;
    }
    gcs_secure_zero(&cfg, sizeof(cfg));
    if (!ictx) {
        gcs_auth_destroy(gauth);
        return -1;
    }
    *out_ops = (uint64_t)(uintptr_t)iops;
    *out_ctx = (uint64_t)(uintptr_t)ictx;
    return 0;
}

void s3_os_destroy_backend_client(uint64_t ops_u, uint64_t ctx_u) {
    const db_object_store_ops *ops = (const db_object_store_ops *)(uintptr_t)ops_u;
    if (ops && ops->destroy) {
        ops->destroy((void *)(uintptr_t)ctx_u);
    }
}

int32_t s3_os_validate_vtable(uint64_t ops_u) {
    const db_object_store_ops *ops = (const db_object_store_ops *)(uintptr_t)ops_u;
    if (!ops || !ops->get_range_async || !ops->get_head_async ||
        !ops->put_async || !ops->put_cas_async || !ops->delete_async) {
        return 0;
    }
    return 1;
}

int32_t s3_os_vtable_has_remote_readers(uint64_t ops_u) {
    const db_object_store_ops *ops = (const db_object_store_ops *)(uintptr_t)ops_u;
    return (ops && (ops->flags & DB_OBJ_STORE_HAS_REMOTE_READERS)) ? 1 : 0;
}

static void obj_req_backend_cb(void *cb_ctx, int status,
                               const uint8_t *data, uint64_t len,
                               const char *etag, uint64_t etag_len) {
    s3_br_obj_req_complete((uint64_t)(uintptr_t)cb_ctx, (int32_t)status,
                           data, len, (const uint8_t *)etag, etag_len);
}

static char *slice_to_cstr_buf(const uint8_t *s, uint64_t slen, char *stack_buf, size_t stack_cap) {
    if (slen < stack_cap) {
        if (slen > 0 && s) memcpy(stack_buf, s, (size_t)slen);
        stack_buf[slen] = '\0';
        return stack_buf;
    }
    return s3_strdup_n((const char *)s, (size_t)slen);
}

int32_t s3_os_vtable_get_range(uint64_t ops_u, uint64_t ops_ctx,
                               const uint8_t *key, uint64_t klen,
                               uint64_t off, uint64_t len, uint64_t req_id) {
    const db_object_store_ops *ops = (const db_object_store_ops *)(uintptr_t)ops_u;
    char kbuf[1024];
    char *ks = slice_to_cstr_buf(key, klen, kbuf, sizeof(kbuf));
    if (!ks) return DB_OBJ_ERR;
    int rc = ops->get_range_async((void *)(uintptr_t)ops_ctx, ks, off, len,
                                  obj_req_backend_cb, (void *)(uintptr_t)req_id);
    if (ks != kbuf) free(ks);
    return (int32_t)rc;
}

int32_t s3_os_vtable_get_head(uint64_t ops_u, uint64_t ops_ctx,
                              const uint8_t *key, uint64_t klen,
                              int32_t has_inm, const uint8_t *inm, uint64_t ilen,
                              uint64_t req_id) {
    const db_object_store_ops *ops = (const db_object_store_ops *)(uintptr_t)ops_u;
    char kbuf[1024];
    char *ks = slice_to_cstr_buf(key, klen, kbuf, sizeof(kbuf));
    if (!ks) return DB_OBJ_ERR;
    int rc;
    if (has_inm && inm && ilen > 0 && ops->get_head_if_none_match_async) {
        char ebuf[OBJ_MAX_ETAG_LEN + 1];
        size_t ec = (size_t)(ilen < OBJ_MAX_ETAG_LEN ? ilen : OBJ_MAX_ETAG_LEN);
        memcpy(ebuf, inm, ec);
        ebuf[ec] = '\0';
        rc = ops->get_head_if_none_match_async((void *)(uintptr_t)ops_ctx, ks, ebuf, (uint64_t)ec,
                                               obj_req_backend_cb, (void *)(uintptr_t)req_id);
    } else {
        rc = ops->get_head_async((void *)(uintptr_t)ops_ctx, ks,
                                 obj_req_backend_cb, (void *)(uintptr_t)req_id);
    }
    if (ks != kbuf) free(ks);
    return (int32_t)rc;
}

int32_t s3_os_vtable_put_cas(uint64_t ops_u, uint64_t ops_ctx,
                             const uint8_t *key, uint64_t klen,
                             int32_t has_im, const uint8_t *im, uint64_t ilen,
                             const uint8_t *data, uint64_t dlen, uint64_t req_id) {
    const db_object_store_ops *ops = (const db_object_store_ops *)(uintptr_t)ops_u;
    char kbuf[1024];
    char *ks = slice_to_cstr_buf(key, klen, kbuf, sizeof(kbuf));
    if (!ks) return DB_OBJ_ERR;
    int rc = ops->put_cas_async((void *)(uintptr_t)ops_ctx, ks,
                                (has_im && im && ilen > 0) ? (const char *)im : NULL,
                                (has_im && im && ilen > 0) ? ilen : 0,
                                dlen > 0 ? data : NULL, dlen,
                                obj_req_backend_cb, (void *)(uintptr_t)req_id);
    if (ks != kbuf) free(ks);
    return (int32_t)rc;
}

int32_t s3_os_vtable_delete(uint64_t ops_u, uint64_t ops_ctx,
                            const uint8_t *key, uint64_t klen, uint64_t req_id) {
    const db_object_store_ops *ops = (const db_object_store_ops *)(uintptr_t)ops_u;
    char kbuf[1024];
    char *ks = slice_to_cstr_buf(key, klen, kbuf, sizeof(kbuf));
    if (!ks) return DB_OBJ_ERR;
    int rc = ops->delete_async((void *)(uintptr_t)ops_ctx, ks,
                               obj_req_backend_cb, (void *)(uintptr_t)req_id);
    if (ks != kbuf) free(ks);
    return (int32_t)rc;
}

uint64_t s3_os_getenv(const uint8_t *name, uint64_t nlen, uint8_t *out, uint64_t cap) {
    if (!name || nlen == 0 || nlen >= 128 || !out || cap == 0) return 0;
    char nbuf[128];
    memcpy(nbuf, name, (size_t)nlen);
    nbuf[nlen] = '\0';
    const char *v = getenv(nbuf);
    if (!v || v[0] == '\0') return 0;
    size_t vl = strlen(v);
    if (vl > (size_t)cap) vl = (size_t)cap;
    memcpy(out, v, vl);
    return (uint64_t)vl;
}

int32_t s3_os_mkdir_p(const uint8_t *path, uint64_t plen) {
    if (!path || plen == 0) return -1;
    char pbuf[PATH_MAX];
    char *ps = slice_to_cstr_buf(path, plen, pbuf, sizeof(pbuf));
    if (!ps) return -1;
    int rc = s3_mkdir_p_cstr(ps);
    if (ps != pbuf) free(ps);
    return (int32_t)rc;
}

int32_t s3_os_disk_read(const uint8_t *path, uint64_t plen, uint64_t max_len,
                        uint8_t **out_buf, uint64_t *out_len) {
    *out_buf = NULL;
    *out_len = 0;
    if (!path || plen == 0) return 0;
    char pbuf[PATH_MAX];
    char *ps = slice_to_cstr_buf(path, plen, pbuf, sizeof(pbuf));
    if (!ps) return 0;

    int fd = open(ps, O_RDONLY);
    if (ps != pbuf) free(ps);
    if (fd < 0) return 0;

    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size <= 0 || (uint64_t)st.st_size > max_len) {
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
    *out_buf = buf;
    *out_len = got;
    return 1;
}

void s3_os_free_buf(uint8_t *p) {
    free(p);
}

int32_t s3_os_disk_write_atomic(const uint8_t *dir, uint64_t dlen,
                                const uint8_t *fname, uint64_t flen,
                                const uint8_t *data, uint64_t len) {
    if (!dir || dlen == 0 || !fname || flen == 0 || !data || len == 0) return 0;
    char final_path[PATH_MAX];
    int fn = snprintf(final_path, sizeof(final_path), "%.*s/%.*s",
                      (int)dlen, (const char *)dir, (int)flen, (const char *)fname);
    if (fn < 0 || (size_t)fn >= sizeof(final_path)) return 0;

    uint64_t seq = atomic_fetch_add_explicit(&g_tmp_file_seq, 1, memory_order_relaxed);
    char tmp_path[PATH_MAX];
    int tn = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%ld.%llu",
                      final_path, (long)getpid(), (unsigned long long)seq);
    if (tn < 0 || (size_t)tn >= sizeof(tmp_path)) return 0;

    int fd = open(tmp_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return 0;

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
        return 0;
    }
    return 1;
}

void s3_os_disk_unlink(const uint8_t *path, uint64_t plen) {
    if (!path || plen == 0) return;
    char pbuf[PATH_MAX];
    char *ps = slice_to_cstr_buf(path, plen, pbuf, sizeof(pbuf));
    if (!ps) return;
    (void)unlink(ps);
    if (ps != pbuf) free(ps);
}

void s3_os_disk_unlink_prefix(const uint8_t *dir, uint64_t dlen,
                              const uint8_t *pref, uint64_t plen) {
    if (!dir || dlen == 0 || !pref || plen == 0) return;
    char dbuf[PATH_MAX];
    char *ds = slice_to_cstr_buf(dir, dlen, dbuf, sizeof(dbuf));
    if (!ds) return;
    DIR *dp = opendir(ds);
    if (dp) {
        struct dirent *de;
        while ((de = readdir(dp)) != NULL) {
            if (strncmp(de->d_name, (const char *)pref, (size_t)plen) == 0) {
                char full[PATH_MAX];
                int fn = snprintf(full, sizeof(full), "%s/%s", ds, de->d_name);
                if (fn > 0 && (size_t)fn < sizeof(full)) {
                    (void)unlink(full);
                }
            }
        }
        closedir(dp);
    }
    if (ds != dbuf) free(ds);
}

typedef struct DiskScanItem {
    char    *name;
    uint64_t size;
    time_t   mtime;
} DiskScanItem;

typedef struct DiskScanList {
    DiskScanItem *items;
    size_t        count;
} DiskScanList;

static int disk_scan_cmp(const void *a, const void *b) {
    const DiskScanItem *da = (const DiskScanItem *)a;
    const DiskScanItem *db = (const DiskScanItem *)b;
    if (da->mtime < db->mtime) return -1;
    if (da->mtime > db->mtime) return 1;
    return strcmp(da->name, db->name);
}

uint64_t s3_os_disk_scan_open(const uint8_t *dir, uint64_t dlen) {
    if (!dir || dlen == 0) return 0;
    char dbuf[PATH_MAX];
    char *ds = slice_to_cstr_buf(dir, dlen, dbuf, sizeof(dbuf));
    if (!ds) return 0;
    DIR *dp = opendir(ds);
    if (!dp) {
        if (ds != dbuf) free(ds);
        return 0;
    }

    DiskScanItem *items = NULL;
    size_t count = 0, cap = 0;
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        const char *name = de->d_name;
        size_t nlen = strlen(name);
        if (nlen < 5 || strcmp(name + nlen - 4, ".chk") != 0) continue;
        char full[PATH_MAX];
        int fn = snprintf(full, sizeof(full), "%s/%s", ds, name);
        if (fn <= 0 || (size_t)fn >= sizeof(full)) continue;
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
    closedir(dp);
    if (ds != dbuf) free(ds);

    if (count > 1) {
        qsort(items, count, sizeof(DiskScanItem), disk_scan_cmp);
    }
    DiskScanList *list = (DiskScanList *)calloc(1, sizeof(DiskScanList));
    if (!list) {
        for (size_t i = 0; i < count; i++) free(items[i].name);
        free(items);
        return 0;
    }
    list->items = items;
    list->count = count;
    return (uint64_t)(uintptr_t)list;
}

uint64_t s3_os_disk_scan_count(uint64_t sh) {
    DiskScanList *list = (DiskScanList *)(uintptr_t)sh;
    return list ? (uint64_t)list->count : 0ULL;
}

uint64_t s3_os_disk_scan_item(uint64_t sh, uint64_t idx,
                              uint8_t *out_name, uint64_t cap, uint64_t *out_size) {
    *out_size = 0;
    DiskScanList *list = (DiskScanList *)(uintptr_t)sh;
    if (!list || idx >= (uint64_t)list->count || !out_name || cap == 0) return 0;
    const DiskScanItem *it = &list->items[idx];
    size_t nlen = strlen(it->name);
    if (nlen > (size_t)cap) nlen = (size_t)cap;
    memcpy(out_name, it->name, nlen);
    *out_size = it->size;
    return (uint64_t)nlen;
}

void s3_os_disk_scan_close(uint64_t sh) {
    DiskScanList *list = (DiskScanList *)(uintptr_t)sh;
    if (!list) return;
    for (size_t i = 0; i < list->count; i++) {
        free(list->items[i].name);
    }
    free(list->items);
    free(list);
}
