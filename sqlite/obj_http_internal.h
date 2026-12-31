/*
 * obj_http_internal.h — Internal HTTP transport, shared libcurl loader, and
 * pluggable cloud dialect/auth interface shared by S3 (`s3_store.c`),
 * GCS (`gcs_backend.c`), and OAuth2 (`gcs_auth.c`).
 */

#ifndef SQLITE_OBJ_HTTP_INTERNAL_H
#define SQLITE_OBJ_HTTP_INTERNAL_H

#include "s3_store.h"
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define OBJ_MAX_ETAG_LEN              255U
#define OBJ_MAX_AUTH_TOKEN_LEN        4096U

#define HTTP_MAX_CONNS                64U
#define HTTP_IDLE_TIMEOUT_NS          (30ULL * 1000000000ULL)
#define HTTP_REQ_TIMEOUT_NS           (60ULL * 1000000000ULL)
#define HTTP_THROTTLE_MAX_RETRIES     6U
#define HTTP_THROTTLE_BASE_MS         50ULL
#define HTTP_THROTTLE_MAX_MS          2000ULL
#define HTTP_THROTTLE_RETRY_AFTER_CAP 5000ULL

/* Verified 0-unsafe Bedrock HTTP/1.1 response parser (`sqlite/s3/s3-http.rkt`) */
typedef struct S3HttpRespParser S3HttpRespParser;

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

/* =========================================================================
 * Shared Utilities (implemented in `s3_store.c`)
 * ========================================================================= */

void     obj_secure_zero(void *ptr, size_t len);
int      obj_str_has_ctrl(const char *s, size_t len);
char    *obj_strdup_n(const char *s, size_t n);
void     obj_copy_slice_to_cstr(const uint8_t *src, uint64_t slen, char *dst, size_t dcap);
uint64_t obj_rng_next(uint64_t *state);
uint64_t obj_backoff_equal_jitter(uint32_t attempt, uint64_t retry_after_ms, uint64_t *rng_state);
uint64_t obj_backoff_full_jitter(uint32_t attempt, uint64_t retry_after_ms, uint64_t *rng_state);

/* =========================================================================
 * Shared Process-Global dlopen(libcurl) Loader (single curl_global_init!)
 * ========================================================================= */

#define OBJ_CURL_GLOBAL_ALL             3L
#define OBJ_CURLOPT_WRITEDATA           10001
#define OBJ_CURLOPT_URL                 10002
#define OBJ_CURLOPT_READDATA            10009
#define OBJ_CURLOPT_POSTFIELDS          10015
#define OBJ_CURLOPT_WRITEFUNCTION       20011
#define OBJ_CURLOPT_READFUNCTION        20012
#define OBJ_CURLOPT_TIMEOUT             13
#define OBJ_CURLOPT_NOPROGRESS          43
#define OBJ_CURLOPT_HTTPHEADER          10023
#define OBJ_CURLOPT_HEADERDATA          10029
#define OBJ_CURLOPT_CUSTOMREQUEST       10036
#define OBJ_CURLOPT_XFERINFODATA        10057
#define OBJ_CURLOPT_UPLOAD              46
#define OBJ_CURLOPT_POST                47
#define OBJ_CURLOPT_POSTFIELDSIZE       60
#define OBJ_CURLOPT_CONNECTTIMEOUT      78
#define OBJ_CURLOPT_HEADERFUNCTION      20079
#define OBJ_CURLOPT_XFERINFOFUNCTION    20219
#define OBJ_CURLOPT_HTTP_VERSION        84
#define OBJ_CURLOPT_NOSIGNAL            99
#define OBJ_CURLOPT_PRIVATE             10103
#define OBJ_CURLOPT_CONNECTTIMEOUT_MS   156
#define OBJ_CURLOPT_INFILESIZE_LARGE    30115
#define OBJ_CURLOPT_PIPEWAIT            237

#define OBJ_CURL_HTTP_VERSION_2TLS      4L
#define OBJ_CURLINFO_RESPONSE_CODE      0x200002
#define OBJ_CURLINFO_PRIVATE            (0x100000 + 21)
#define OBJ_CURLMOPT_PIPELINING         3
#define OBJ_CURLMOPT_MAX_TOTAL_CONNS    13
#define OBJ_CURLPIPE_MULTIPLEX          2L
#define OBJ_CURLMSG_DONE                1
#define OBJ_CURL_WAIT_POLLIN            0x0001

typedef struct ObjCurlWaitFd {
    int   fd;
    short events;
    short revents;
} ObjCurlWaitFd;

typedef struct ObjCurlMsg {
    int   msg;
    void *easy_handle;
    union {
        void *whatever;
        int   result;
    } data;
} ObjCurlMsg;

typedef struct ObjCurlApi {
    void *dl_handle;
    int   loaded;
    int   (*global_init)(long flags);
    void *(*easy_init)(void);
    int   (*easy_setopt)(void *curl, int option, ...);
    int   (*easy_perform)(void *curl);
    void  (*easy_cleanup)(void *curl);
    int   (*easy_getinfo)(void *curl, int info, ...);
    void *(*slist_append)(void *list, const char *str);
    void  (*slist_free_all)(void *list);
    void *(*multi_init)(void);
    int   (*multi_cleanup)(void *multi);
    int   (*multi_add_handle)(void *multi, void *easy);
    int   (*multi_remove_handle)(void *multi, void *easy);
    int   (*multi_perform)(void *multi, int *running_handles);
    ObjCurlMsg *(*multi_info_read)(void *multi, int *msgs_in_queue);
    int   (*multi_setopt)(void *multi, int option, ...);
    int   (*multi_poll)(void *multi, ObjCurlWaitFd extra_fds[], unsigned int extra_nfds,
                        int timeout_ms, int *numfds);
    int   (*multi_wait)(void *multi, ObjCurlWaitFd extra_fds[], unsigned int extra_nfds,
                        int timeout_ms, int *numfds);
} ObjCurlApi;

/* Thread-safe process-wide loader; returns NULL if libcurl is unavailable. */
const ObjCurlApi *obj_curl_load(void);

/* =========================================================================
 * Backend-Agnostic HTTP Transport Dialect & Auth Vtable
 * ========================================================================= */

typedef enum ObjHttpReqKind {
    OBJ_REQ_GET_RANGE = 0,
    OBJ_REQ_GET_HEAD  = 1,
    OBJ_REQ_PUT       = 2,
    OBJ_REQ_PUT_CAS   = 3,
    OBJ_REQ_DELETE    = 4
} ObjHttpReqKind;

typedef struct ObjEndpointCfg {
    int  is_https;
    int  path_style;
    int  port;
    int  force_curl;
    char host[256];       /* TCP connect host (without port) */
    char host_hdr[300];   /* HTTP Host header value (host or host:port) */
    char base_path[256];  /* optional endpoint base path, no trailing slash */
    char bucket[256];
    char region[64];
    char access_key[256];
    char secret_key[256];
    char session_token[2048];
} ObjEndpointCfg;

typedef struct ObjSignReq {
    const ObjEndpointCfg *cfg;
    ObjHttpReqKind        kind;
    const char           *method;
    const char           *canonical_uri;
    const char           *range_hdr;      /* NULL or "bytes=a-b" */
    const char           *precond_name;   /* NULL or CAS header name */
    const char           *precond_value;  /* NULL or CAS header value */
    const char           *if_none_match;  /* NULL or conditional GET ETag */
    const uint8_t        *body;
    size_t                body_len;
    const char           *bearer_tok;     /* NULL or freshly-acquired bearer token */
} ObjSignReq;

typedef int (*obj_emit_header_fn)(void *emit_ctx, const char *name, const char *value);
typedef void (*obj_auth_wake_cb)(void *ctx);

#define OBJ_AUTH_NO_HEADER  2
#define OBJ_AUTH_PENDING    1
#define OBJ_AUTH_OK         0
#define OBJ_AUTH_ERR       -1

typedef struct ObjHttpDialect {
    int (*prepare_cas_precond)(void *dialect_ctx,
                               const char *if_match_etag, uint64_t etag_len,
                               const char **out_hdr_name, char **out_hdr_val);
    int (*prepare_inm_value)(void *dialect_ctx,
                             const char *etag, uint64_t etag_len,
                             char **out_inm);
    int (*try_get_bearer)(void *dialect_ctx,
                          char *out_buf, size_t out_cap,
                          size_t *out_len, uint64_t *out_gen,
                          obj_auth_wake_cb wake_cb, void *wake_ctx);
    int (*on_401)(void *dialect_ctx, uint64_t failed_gen,
                  obj_auth_wake_cb wake_cb, void *wake_ctx);
    int (*emit_request_headers)(void *dialect_ctx, const ObjSignReq *sreq,
                                obj_emit_header_fn emit, void *emit_ctx);
    int (*map_status)(long http_code, ObjHttpReqKind kind);
    int (*is_retryable)(long http_code);
    int (*cas_retry_is_ambiguous)(ObjHttpReqKind kind, long http_code);
    uint64_t (*backoff_ms)(uint32_t attempt, uint64_t retry_after_ms, uint64_t *rng_state);
    size_t (*compose_token)(const char *raw_etag, size_t etag_len,
                            const char *raw_gen, size_t gen_len,
                            char *out, size_t cap);
    void (*destroy_ctx)(void *dialect_ctx);
} ObjHttpDialect;

/* Create an async HTTP/1.1 or libcurl client backed by the given cloud dialect.
 * On success takes ownership of `dialect_ctx`, sets *out_ops and *out_ctx, returns 0.
 * On failure does NOT destroy `dialect_ctx` and returns -1. */
int32_t obj_http_create_client(const ObjEndpointCfg *cfg,
                               const ObjHttpDialect *dialect,
                               void *dialect_ctx,
                               uint64_t *out_ops,
                               uint64_t *out_ctx);

#ifdef __cplusplus
}
#endif

#endif /* SQLITE_OBJ_HTTP_INTERNAL_H */
