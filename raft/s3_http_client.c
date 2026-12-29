/*
 * raft/s3_http_client.c — Minimal HTTP/1.1 + AWS SigV4 `db_object_store_ops` client.
 *
 * Reuses the zero-unsafe, Z3-verified `#lang bedrock` S3 crypto & HTTP response
 * parser symbols already exported by `libsqlite_mvcc.a`:
 *   - `bedrock_s3_uri_parse` / `bedrock_s3_parse_endpoint_url`
 *   - `bedrock_s3_canonical_uri` / `bedrock_s3_sigv4_sign`
 *   - `bedrock_s3_http_resp_*`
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

#include "raft_store.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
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
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

/* Extern declarations for Bedrock S3 crypto/HTTP symbols already linked in libsqlite_mvcc.a */
typedef struct S3HttpRespParser S3HttpRespParser;
typedef struct S3UriParsed      S3UriParsed;

extern int32_t bedrock_s3_canonical_uri(
    const uint8_t *base_path, uint64_t bplen,
    const uint8_t *bucket, uint64_t bklen,
    int32_t path_style,
    const uint8_t *key, uint64_t klen,
    uint8_t *out, uint64_t ocap, uint64_t *out_len);

extern int32_t bedrock_s3_sigv4_sign(
    const uint8_t *method, uint64_t mlen,
    const uint8_t *canonical_uri, uint64_t ulen,
    const uint8_t *canonical_query, uint64_t qlen,
    const uint8_t *host_hdr, uint64_t hlen,
    const uint8_t *region, uint64_t rlen,
    const uint8_t *access_key, uint64_t aklen,
    const uint8_t *secret_key, uint64_t sklen,
    const uint8_t *session_token, uint64_t stlen,
    const uint8_t *range_hdr, uint64_t rglen,
    const uint8_t *if_match, uint64_t imlen,
    const uint8_t *if_none_match, uint64_t inmlen,
    const uint8_t *body, uint64_t blen,
    const uint8_t *amz_date, uint64_t dlen,
    uint8_t *out_payload_hex, uint64_t phcap,
    uint8_t *out_auth, uint64_t acap);

extern S3HttpRespParser *bedrock_s3_http_resp_new(void);
extern void     bedrock_s3_http_resp_free(S3HttpRespParser *p);
extern int32_t  bedrock_s3_http_resp_feed(S3HttpRespParser *p, const uint8_t *data, uint64_t len);
extern int64_t  bedrock_s3_http_resp_status(const S3HttpRespParser *p);
extern uint64_t bedrock_s3_http_resp_body_len(const S3HttpRespParser *p);
extern uint64_t bedrock_s3_http_resp_copy_body(const S3HttpRespParser *p, uint8_t *dst, uint64_t cap);
extern uint64_t bedrock_s3_http_resp_etag_len(const S3HttpRespParser *p);
extern uint64_t bedrock_s3_http_resp_copy_etag(const S3HttpRespParser *p, uint8_t *dst, uint64_t cap);
extern int32_t  bedrock_s3_http_resp_eof_complete(const S3HttpRespParser *p);

extern int32_t bedrock_s3_parse_endpoint_url(
    const uint8_t *url, uint64_t len,
    int32_t *out_is_https,
    uint8_t *out_host, uint64_t hcap,
    int32_t *out_port,
    uint8_t *out_base_path, uint64_t bpcap);

extern S3UriParsed *bedrock_s3_uri_parse(const uint8_t *uri, uint64_t len);
extern void     bedrock_s3_uri_free(S3UriParsed *u);
extern int32_t  bedrock_s3_uri_ok(const S3UriParsed *u);
extern int32_t  bedrock_s3_uri_is_mem(const S3UriParsed *u);
extern int32_t  bedrock_s3_uri_scheme(const S3UriParsed *u);
extern uint64_t bedrock_s3_uri_copy_field(const S3UriParsed *u, int32_t field_id,
                                          uint8_t *dst, uint64_t cap);
extern void     bedrock_s3_uri_numbers(const S3UriParsed *u,
                                       uint64_t *out_cache_mb, uint64_t *out_chunk_pages,
                                       int32_t *out_ps_set, int32_t *out_ps,
                                       int32_t *out_has_lat, uint64_t *out_lat_us);

#define RAFT_S3_CURL_POOL_MAX 8

/* Stable public libcurl ABI constants (zero <curl/curl.h> build dependency) */
#define R_CURL_GLOBAL_ALL             3L
#define R_CURLOPT_WRITEDATA           10001
#define R_CURLOPT_URL                 10002
#define R_CURLOPT_READDATA            10009
#define R_CURLOPT_WRITEFUNCTION       20011
#define R_CURLOPT_READFUNCTION        20012
#define R_CURLOPT_TIMEOUT             13
#define R_CURLOPT_HTTPHEADER          10023
#define R_CURLOPT_HEADERDATA          10029
#define R_CURLOPT_CUSTOMREQUEST       10036
#define R_CURLOPT_UPLOAD              46
#define R_CURLOPT_CONNECTTIMEOUT      78
#define R_CURLOPT_HEADERFUNCTION      20079
#define R_CURLOPT_HTTP_VERSION        84
#define R_CURLOPT_NOSIGNAL            99
#define R_CURLOPT_INFILESIZE_LARGE    30115
#define R_CURL_HTTP_VERSION_2TLS      4L
#define R_CURLINFO_RESPONSE_CODE      0x200002

typedef struct RaftCurlApi {
    void *dl;
    int   loaded;
    int   (*global_init)(long flags);
    void *(*easy_init)(void);
    void  (*easy_reset)(void *curl);
    int   (*easy_setopt)(void *curl, int option, ...);
    int   (*easy_perform)(void *curl);
    void  (*easy_cleanup)(void *curl);
    int   (*easy_getinfo)(void *curl, int info, ...);
    void *(*slist_append)(void *list, const char *str);
    void  (*slist_free_all)(void *list);
} RaftCurlApi;

static pthread_once_t g_raft_curl_once = PTHREAD_ONCE_INIT;
static RaftCurlApi    g_raft_curl;

static int load_curl_sym(void *h, const char *name, void *dst, size_t sz) {
    void *s = dlsym(h, name);
    if (!s) return -1;
    memcpy(dst, &s, sz);
    return 0;
}

static void raft_curl_init_once(void) {
    memset(&g_raft_curl, 0, sizeof(g_raft_curl));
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
    err |= load_curl_sym(h, "curl_global_init", &g_raft_curl.global_init, sizeof(g_raft_curl.global_init));
    err |= load_curl_sym(h, "curl_easy_init", &g_raft_curl.easy_init, sizeof(g_raft_curl.easy_init));
    err |= load_curl_sym(h, "curl_easy_reset", &g_raft_curl.easy_reset, sizeof(g_raft_curl.easy_reset));
    err |= load_curl_sym(h, "curl_easy_setopt", &g_raft_curl.easy_setopt, sizeof(g_raft_curl.easy_setopt));
    err |= load_curl_sym(h, "curl_easy_perform", &g_raft_curl.easy_perform, sizeof(g_raft_curl.easy_perform));
    err |= load_curl_sym(h, "curl_easy_cleanup", &g_raft_curl.easy_cleanup, sizeof(g_raft_curl.easy_cleanup));
    err |= load_curl_sym(h, "curl_easy_getinfo", &g_raft_curl.easy_getinfo, sizeof(g_raft_curl.easy_getinfo));
    err |= load_curl_sym(h, "curl_slist_append", &g_raft_curl.slist_append, sizeof(g_raft_curl.slist_append));
    err |= load_curl_sym(h, "curl_slist_free_all", &g_raft_curl.slist_free_all, sizeof(g_raft_curl.slist_free_all));
    if (err != 0) {
        dlclose(h);
        memset(&g_raft_curl, 0, sizeof(g_raft_curl));
        return;
    }
    g_raft_curl.global_init(R_CURL_GLOBAL_ALL);
    g_raft_curl.dl = h;
    g_raft_curl.loaded = 1;
}

typedef struct RaftS3HttpClient {
    char host[256];
    char host_hdr[320];
    char base_path[256];
    char bucket[256];
    char region[128];
    char access_key[256];
    char secret_key[256];
    char session_token[512];
    int  port;
    int  is_https;
    int  path_style;
    atomic_int offline;
    pthread_mutex_t curl_mu;
    void *curl_pool[RAFT_S3_CURL_POOL_MAX];
    int   curl_pool_len;
} RaftS3HttpClient;

typedef struct CurlRespBuf {
    uint8_t *data;
    size_t   len;
    size_t   cap;
    int      oom;
    char     etag[256];
    size_t   etag_len;
} CurlRespBuf;

typedef struct CurlReadSlice {
    const uint8_t *data;
    size_t         len;
    size_t         off;
} CurlReadSlice;

static size_t curl_write_cb(char *ptr, size_t size, size_t nmemb, void *userdata) {
    CurlRespBuf *b = (CurlRespBuf *)userdata;
    size_t n = size * nmemb;
    if (n == 0) return 0;
    if (b->oom) return 0;
    if (b->len + n > b->cap) {
        size_t ncap = b->cap ? b->cap * 2 : 4096;
        while (ncap < b->len + n) ncap *= 2;
        uint8_t *nb = (uint8_t *)realloc(b->data, ncap);
        if (!nb) {
            b->oom = 1;
            return 0;
        }
        b->data = nb;
        b->cap = ncap;
    }
    memcpy(b->data + b->len, ptr, n);
    b->len += n;
    return n;
}

static size_t curl_read_cb(char *ptr, size_t size, size_t nmemb, void *userdata) {
    CurlReadSlice *s = (CurlReadSlice *)userdata;
    size_t want = size * nmemb;
    if (!s->data || s->off >= s->len) return 0;
    size_t avail = s->len - s->off;
    size_t take = avail < want ? avail : want;
    memcpy(ptr, s->data + s->off, take);
    s->off += take;
    return take;
}

static size_t curl_header_cb(char *buf, size_t size, size_t nitems, void *userdata) {
    CurlRespBuf *b = (CurlRespBuf *)userdata;
    size_t n = size * nitems;
    if (n >= 5 &&
        tolower((unsigned char)buf[0]) == 'e' &&
        tolower((unsigned char)buf[1]) == 't' &&
        tolower((unsigned char)buf[2]) == 'a' &&
        tolower((unsigned char)buf[3]) == 'g' &&
        buf[4] == ':') {
        size_t p = 5;
        while (p < n && (buf[p] == ' ' || buf[p] == '\t')) p++;
        size_t end = n;
        while (end > p && (buf[end - 1] == '\r' || buf[end - 1] == '\n' ||
                           buf[end - 1] == ' ' || buf[end - 1] == '\t')) {
            end--;
        }
        size_t elen = end - p;
        if (elen > 255) elen = 255;
        memcpy(b->etag, buf + p, elen);
        b->etag[elen] = '\0';
        b->etag_len = elen;
    }
    return n;
}

static int s3_https_exec_curl(RaftS3HttpClient *c,
                              const char *method,
                              const char *curi, size_t curi_len,
                              const char *amz_date,
                              const char *payload_hex,
                              const char *auth_hdr, int has_auth,
                              const char *range_hdr,
                              const char *if_match, size_t imlen,
                              const char *if_none_match, size_t inmlen,
                              const uint8_t *body, uint64_t blen,
                              int *out_http_status,
                              uint8_t **out_body, uint64_t *out_body_len,
                              char *out_etag, uint64_t *out_etag_len) {
    if (!g_raft_curl.loaded) return DB_OBJ_ERR;

    void *eh = NULL;
    pthread_mutex_lock(&c->curl_mu);
    if (c->curl_pool_len > 0) {
        eh = c->curl_pool[--c->curl_pool_len];
    }
    pthread_mutex_unlock(&c->curl_mu);
    if (!eh) eh = g_raft_curl.easy_init();
    if (!eh) return DB_OBJ_ERR;

    g_raft_curl.easy_reset(eh);

    char url[2560];
    int ulen = snprintf(url, sizeof(url), "https://%s%.*s", c->host_hdr, (int)curi_len, curi);
    if (ulen <= 0 || (size_t)ulen >= sizeof(url)) {
        g_raft_curl.easy_cleanup(eh);
        return DB_OBJ_ERR;
    }

    void *hdrs = NULL;
    char hline[1536];
    hdrs = g_raft_curl.slist_append(hdrs, "Expect:");
    snprintf(hline, sizeof(hline), "x-amz-date: %s", amz_date);
    hdrs = g_raft_curl.slist_append(hdrs, hline);
    snprintf(hline, sizeof(hline), "x-amz-content-sha256: %s", payload_hex);
    hdrs = g_raft_curl.slist_append(hdrs, hline);
    if (has_auth && auth_hdr[0] != '\0') {
        snprintf(hline, sizeof(hline), "Authorization: %s", auth_hdr);
        hdrs = g_raft_curl.slist_append(hdrs, hline);
    }
    if (c->session_token[0] != '\0') {
        snprintf(hline, sizeof(hline), "x-amz-security-token: %s", c->session_token);
        hdrs = g_raft_curl.slist_append(hdrs, hline);
    }
    if (range_hdr && range_hdr[0] != '\0') {
        snprintf(hline, sizeof(hline), "Range: %s", range_hdr);
        hdrs = g_raft_curl.slist_append(hdrs, hline);
    }
    if (if_match && imlen > 0) {
        snprintf(hline, sizeof(hline), "If-Match: %.*s", (int)imlen, if_match);
        hdrs = g_raft_curl.slist_append(hdrs, hline);
    }
    if (if_none_match && inmlen > 0) {
        snprintf(hline, sizeof(hline), "If-None-Match: %.*s", (int)inmlen, if_none_match);
        hdrs = g_raft_curl.slist_append(hdrs, hline);
    }

    CurlRespBuf resp;
    memset(&resp, 0, sizeof(resp));
    CurlReadSlice rslice = { body, (size_t)blen, 0 };

    g_raft_curl.easy_setopt(eh, R_CURLOPT_URL, url);
    g_raft_curl.easy_setopt(eh, R_CURLOPT_HTTPHEADER, hdrs);
    g_raft_curl.easy_setopt(eh, R_CURLOPT_NOSIGNAL, 1L);
    g_raft_curl.easy_setopt(eh, R_CURLOPT_CONNECTTIMEOUT, 5L);
    g_raft_curl.easy_setopt(eh, R_CURLOPT_TIMEOUT, 15L);
    g_raft_curl.easy_setopt(eh, R_CURLOPT_HTTP_VERSION, R_CURL_HTTP_VERSION_2TLS);
    g_raft_curl.easy_setopt(eh, R_CURLOPT_WRITEFUNCTION, curl_write_cb);
    g_raft_curl.easy_setopt(eh, R_CURLOPT_WRITEDATA, &resp);
    g_raft_curl.easy_setopt(eh, R_CURLOPT_HEADERFUNCTION, curl_header_cb);
    g_raft_curl.easy_setopt(eh, R_CURLOPT_HEADERDATA, &resp);

    if (strcmp(method, "PUT") == 0) {
        g_raft_curl.easy_setopt(eh, R_CURLOPT_UPLOAD, 1L);
        g_raft_curl.easy_setopt(eh, R_CURLOPT_READFUNCTION, curl_read_cb);
        g_raft_curl.easy_setopt(eh, R_CURLOPT_READDATA, &rslice);
        g_raft_curl.easy_setopt(eh, R_CURLOPT_INFILESIZE_LARGE, (int64_t)blen);
    } else if (strcmp(method, "DELETE") == 0) {
        g_raft_curl.easy_setopt(eh, R_CURLOPT_CUSTOMREQUEST, "DELETE");
    }

    int crc = g_raft_curl.easy_perform(eh);
    long http_code = 0;
    if (crc == 0) {
        g_raft_curl.easy_getinfo(eh, R_CURLINFO_RESPONSE_CODE, &http_code);
    }
    g_raft_curl.slist_free_all(hdrs);

    /* Return handle to keep-alive pool on success, or destroy on transport error */
    if (crc == 0) {
        pthread_mutex_lock(&c->curl_mu);
        if (c->curl_pool_len < RAFT_S3_CURL_POOL_MAX) {
            c->curl_pool[c->curl_pool_len++] = eh;
            eh = NULL;
        }
        pthread_mutex_unlock(&c->curl_mu);
    }
    if (eh) g_raft_curl.easy_cleanup(eh);

    if (crc != 0 || resp.oom) {
        free(resp.data);
        return DB_OBJ_ERR;
    }

    *out_http_status = (int)http_code;
    if (resp.etag_len > 0) {
        memcpy(out_etag, resp.etag, resp.etag_len + 1);
        *out_etag_len = resp.etag_len;
    } else {
        out_etag[0] = '\0';
        *out_etag_len = 0;
    }
    *out_body = resp.data;
    *out_body_len = resp.len;

    if (http_code == 200 || http_code == 201 || http_code == 204 || http_code == 206) return DB_OBJ_OK;
    if (http_code == 304) return DB_OBJ_NOT_MODIFIED;
    if (http_code == 404) return DB_OBJ_NOT_FOUND;
    if (http_code == 409 || http_code == 412) return DB_OBJ_CAS_CONFLICT;
    return DB_OBJ_ERR;
}

static int connect_tcp_timeout(const char *host, int port, int timeout_ms) {
    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%d", port);

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_family = AF_UNSPEC;

    struct addrinfo *res = NULL;
    if (getaddrinfo(host, port_str, &hints, &res) != 0 || !res) {
        return -1;
    }

    int fd = -1;
    for (struct addrinfo *ai = res; ai != NULL; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) continue;

        int flags = fcntl(fd, F_GETFL, 0);
        if (flags >= 0) fcntl(fd, F_SETFL, flags | O_NONBLOCK);

        int rc = connect(fd, ai->ai_addr, ai->ai_addrlen);
        if (rc < 0 && errno != EINPROGRESS) {
            close(fd);
            fd = -1;
            continue;
        }
        if (rc < 0) {
            struct pollfd pfd;
            pfd.fd = fd;
            pfd.events = POLLOUT;
            pfd.revents = 0;
            int pr = poll(&pfd, 1, timeout_ms);
            int soerr = 0;
            socklen_t slen = sizeof(soerr);
            if (pr <= 0 || getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &slen) != 0 || soerr != 0) {
                close(fd);
                fd = -1;
                continue;
            }
        }
        /* Restore blocking mode with SO_RCVTIMEO / SO_SNDTIMEO */
        if (flags >= 0) fcntl(fd, F_SETFL, flags & ~O_NONBLOCK);
        struct timeval tv;
        tv.tv_sec = timeout_ms / 1000;
        tv.tv_usec = (timeout_ms % 1000) * 1000;
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        int one = 1;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        break;
    }
    freeaddrinfo(res);
    return fd;
}

static int send_all(int fd, const uint8_t *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = send(fd, buf + off, len - off,
#ifdef MSG_NOSIGNAL
                         MSG_NOSIGNAL
#else
                         0
#endif
        );
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        off += (size_t)n;
    }
    return 0;
}

static void format_amz_date(char out[32]) {
    time_t now = time(NULL);
    struct tm gmt;
    gmtime_r(&now, &gmt);
    snprintf(out, 32, "%04d%02d%02dT%02d%02d%02dZ",
             gmt.tm_year + 1900, gmt.tm_mon + 1, gmt.tm_mday,
             gmt.tm_hour, gmt.tm_min, gmt.tm_sec);
}

static int s3_http_exec(RaftS3HttpClient *c,
                        const char *method,
                        const char *key,
                        const char *range_hdr,
                        const char *if_match, size_t imlen,
                        const char *if_none_match, size_t inmlen,
                        const uint8_t *body, uint64_t blen,
                        int *out_http_status,
                        uint8_t **out_body, uint64_t *out_body_len,
                        char *out_etag, uint64_t *out_etag_len) {
    *out_http_status = 0;
    *out_body = NULL;
    *out_body_len = 0;
    *out_etag_len = 0;

    if (atomic_load_explicit(&c->offline, memory_order_acquire) != 0) {
        return DB_OBJ_ERR;
    }

    uint8_t curi[2048];
    uint64_t curi_len = 0;
    const uint8_t *empty = (const uint8_t *)"";
    int32_t rc = bedrock_s3_canonical_uri(
        (const uint8_t *)c->base_path, (uint64_t)strlen(c->base_path),
        (const uint8_t *)c->bucket, (uint64_t)strlen(c->bucket),
        c->path_style,
        (const uint8_t *)key, (uint64_t)strlen(key),
        curi, sizeof(curi) - 1, &curi_len);
    if (rc != 0 || curi_len >= sizeof(curi)) return DB_OBJ_ERR;
    curi[curi_len] = '\0';

    char amz_date[32];
    format_amz_date(amz_date);

    uint8_t payload_hex[128];
    uint8_t auth_hdr[1024];
    memset(payload_hex, 0, sizeof(payload_hex));
    memset(auth_hdr, 0, sizeof(auth_hdr));

    rc = bedrock_s3_sigv4_sign(
        (const uint8_t *)method, (uint64_t)strlen(method),
        curi, curi_len,
        empty, 0,
        (const uint8_t *)c->host_hdr, (uint64_t)strlen(c->host_hdr),
        (const uint8_t *)c->region, (uint64_t)strlen(c->region),
        (const uint8_t *)c->access_key, (uint64_t)strlen(c->access_key),
        (const uint8_t *)c->secret_key, (uint64_t)strlen(c->secret_key),
        (const uint8_t *)c->session_token, (uint64_t)strlen(c->session_token),
        range_hdr ? (const uint8_t *)range_hdr : empty, range_hdr ? (uint64_t)strlen(range_hdr) : 0,
        (if_match && imlen > 0) ? (const uint8_t *)if_match : empty, (uint64_t)imlen,
        (if_none_match && inmlen > 0) ? (const uint8_t *)if_none_match : empty, (uint64_t)inmlen,
        (body && blen > 0) ? body : empty, blen,
        (const uint8_t *)amz_date, (uint64_t)strlen(amz_date),
        payload_hex, sizeof(payload_hex),
        auth_hdr, sizeof(auth_hdr));
    if (rc < 0) return DB_OBJ_ERR;
    int has_auth = (rc > 0) ? 1 : 0;

    if (c->is_https) {
        return s3_https_exec_curl(c, method, (const char *)curi, (size_t)curi_len,
                                  amz_date, (const char *)payload_hex,
                                  (const char *)auth_hdr, has_auth,
                                  range_hdr, if_match, imlen, if_none_match, inmlen,
                                  body, blen,
                                  out_http_status, out_body, out_body_len,
                                  out_etag, out_etag_len);
    }

    char hdr[4096];
    int hlen = snprintf(
        hdr, sizeof(hdr),
        "%s %.*s HTTP/1.1\r\n"
        "Host: %s\r\n"
        "Connection: close\r\n"
        "x-amz-date: %s\r\n"
        "x-amz-content-sha256: %s\r\n"
        "Content-Length: %llu\r\n",
        method, (int)curi_len, (const char *)curi,
        c->host_hdr, amz_date, (const char *)payload_hex,
        (unsigned long long)blen);
    if (hlen <= 0 || (size_t)hlen >= sizeof(hdr)) return DB_OBJ_ERR;

    if (has_auth && auth_hdr[0] != '\0') {
        int n = snprintf(hdr + hlen, sizeof(hdr) - (size_t)hlen, "Authorization: %s\r\n", (const char *)auth_hdr);
        if (n < 0 || (size_t)(hlen + n) >= sizeof(hdr)) return DB_OBJ_ERR;
        hlen += n;
    }
    if (c->session_token[0] != '\0') {
        int n = snprintf(hdr + hlen, sizeof(hdr) - (size_t)hlen, "x-amz-security-token: %s\r\n", c->session_token);
        if (n < 0 || (size_t)(hlen + n) >= sizeof(hdr)) return DB_OBJ_ERR;
        hlen += n;
    }
    if (range_hdr && range_hdr[0] != '\0') {
        int n = snprintf(hdr + hlen, sizeof(hdr) - (size_t)hlen, "Range: %s\r\n", range_hdr);
        if (n < 0 || (size_t)(hlen + n) >= sizeof(hdr)) return DB_OBJ_ERR;
        hlen += n;
    }
    if (if_match && imlen > 0) {
        int n = snprintf(hdr + hlen, sizeof(hdr) - (size_t)hlen, "If-Match: %.*s\r\n", (int)imlen, if_match);
        if (n < 0 || (size_t)(hlen + n) >= sizeof(hdr)) return DB_OBJ_ERR;
        hlen += n;
    }
    if (if_none_match && inmlen > 0) {
        int n = snprintf(hdr + hlen, sizeof(hdr) - (size_t)hlen, "If-None-Match: %.*s\r\n", (int)inmlen, if_none_match);
        if (n < 0 || (size_t)(hlen + n) >= sizeof(hdr)) return DB_OBJ_ERR;
        hlen += n;
    }
    if ((size_t)(hlen + 2) >= sizeof(hdr)) return DB_OBJ_ERR;
    hdr[hlen++] = '\r';
    hdr[hlen++] = '\n';

    int fd = connect_tcp_timeout(c->host, c->port, 2000);
    if (fd < 0) return DB_OBJ_ERR;

    if (send_all(fd, (const uint8_t *)hdr, (size_t)hlen) != 0 ||
        (blen > 0 && body && send_all(fd, body, (size_t)blen) != 0)) {
        close(fd);
        return DB_OBJ_ERR;
    }

    S3HttpRespParser *parser = bedrock_s3_http_resp_new();
    if (!parser) {
        close(fd);
        return DB_OBJ_ERR;
    }

    uint8_t rbuf[16384];
    int done = 0;
    int err = 0;
    for (;;) {
        ssize_t n = recv(fd, rbuf, sizeof(rbuf), 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            err = 1;
            break;
        }
        if (n == 0) {
            if (bedrock_s3_http_resp_eof_complete(parser)) {
                done = 1;
            } else {
                err = 1;
            }
            break;
        }
        int32_t st = bedrock_s3_http_resp_feed(parser, rbuf, (uint64_t)n);
        if (st == 1) {
            done = 1;
            break;
        }
        if (st < 0) {
            err = 1;
            break;
        }
    }
    close(fd);

    if (err || !done) {
        bedrock_s3_http_resp_free(parser);
        return DB_OBJ_ERR;
    }

    int64_t status = bedrock_s3_http_resp_status(parser);
    *out_http_status = (int)status;

    uint64_t elen = bedrock_s3_http_resp_etag_len(parser);
    if (elen > 255) elen = 255;
    if (elen > 0) {
        elen = bedrock_s3_http_resp_copy_etag(parser, (uint8_t *)out_etag, 256);
    }
    out_etag[elen] = '\0';
    *out_etag_len = elen;

    uint64_t rlen = bedrock_s3_http_resp_body_len(parser);
    if (rlen > 0) {
        uint8_t *b = (uint8_t *)malloc((size_t)rlen);
        if (!b) {
            bedrock_s3_http_resp_free(parser);
            return DB_OBJ_ERR;
        }
        bedrock_s3_http_resp_copy_body(parser, b, rlen);
        *out_body = b;
        *out_body_len = rlen;
    }

    bedrock_s3_http_resp_free(parser);

    if (status == 200 || status == 201 || status == 204 || status == 206) return DB_OBJ_OK;
    if (status == 304) return DB_OBJ_NOT_MODIFIED;
    if (status == 404) return DB_OBJ_NOT_FOUND;
    if (status == 409 || status == 412) return DB_OBJ_CAS_CONFLICT;
    return DB_OBJ_ERR;
}

static int s3_ops_get_range(void *ctx, const char *key, uint64_t offset, uint64_t length,
                            db_obj_complete_cb cb, void *cb_ctx) {
    RaftS3HttpClient *c = (RaftS3HttpClient *)ctx;
    if (length == 0) {
        cb(cb_ctx, DB_OBJ_OK, NULL, 0, NULL, 0);
        return DB_OBJ_OK;
    }
    char rng[96];
    snprintf(rng, sizeof(rng), "bytes=%llu-%llu",
             (unsigned long long)offset,
             (unsigned long long)(offset + length - 1));
    int http_st = 0;
    uint8_t *body = NULL;
    uint64_t blen = 0;
    char etag[256];
    uint64_t elen = 0;
    int st = s3_http_exec(c, "GET", key, rng, NULL, 0, NULL, 0, NULL, 0,
                          &http_st, &body, &blen, etag, &elen);
    if (http_st == 416) {
        /* Past-EOF speculative readahead -> clean 0-byte OK */
        free(body);
        cb(cb_ctx, DB_OBJ_OK, NULL, 0, NULL, 0);
        return DB_OBJ_OK;
    }
    cb(cb_ctx, st, st == DB_OBJ_OK ? body : NULL, st == DB_OBJ_OK ? blen : 0,
       elen > 0 ? etag : NULL, elen);
    free(body);
    return DB_OBJ_OK;
}

static int s3_ops_get_head(void *ctx, const char *key,
                           db_obj_complete_cb cb, void *cb_ctx) {
    RaftS3HttpClient *c = (RaftS3HttpClient *)ctx;
    int http_st = 0;
    uint8_t *body = NULL;
    uint64_t blen = 0;
    char etag[256];
    uint64_t elen = 0;
    int st = s3_http_exec(c, "GET", key, NULL, NULL, 0, NULL, 0, NULL, 0,
                          &http_st, &body, &blen, etag, &elen);
    cb(cb_ctx, st, st == DB_OBJ_OK ? body : NULL, st == DB_OBJ_OK ? blen : 0,
       elen > 0 ? etag : NULL, elen);
    free(body);
    return DB_OBJ_OK;
}

static int s3_ops_get_head_inm(void *ctx, const char *key,
                               const char *if_none_match_etag, uint64_t etag_len,
                               db_obj_complete_cb cb, void *cb_ctx) {
    RaftS3HttpClient *c = (RaftS3HttpClient *)ctx;
    int http_st = 0;
    uint8_t *body = NULL;
    uint64_t blen = 0;
    char etag[256];
    uint64_t elen = 0;
    int st = s3_http_exec(c, "GET", key, NULL,
                          NULL, 0,
                          if_none_match_etag, (size_t)etag_len,
                          NULL, 0,
                          &http_st, &body, &blen, etag, &elen);
    cb(cb_ctx, st, st == DB_OBJ_OK ? body : NULL, st == DB_OBJ_OK ? blen : 0,
       elen > 0 ? etag : NULL, elen);
    free(body);
    return DB_OBJ_OK;
}

static int s3_ops_put(void *ctx, const char *key, const uint8_t *data, uint64_t len,
                      db_obj_complete_cb cb, void *cb_ctx) {
    RaftS3HttpClient *c = (RaftS3HttpClient *)ctx;
    int http_st = 0;
    uint8_t *body = NULL;
    uint64_t blen = 0;
    char etag[256];
    uint64_t elen = 0;
    int st = s3_http_exec(c, "PUT", key, NULL, NULL, 0, NULL, 0, data, len,
                          &http_st, &body, &blen, etag, &elen);
    cb(cb_ctx, st, NULL, 0, elen > 0 ? etag : NULL, elen);
    free(body);
    return DB_OBJ_OK;
}

static int s3_ops_put_cas(void *ctx, const char *key,
                          const char *if_match_etag, uint64_t etag_len,
                          const uint8_t *data, uint64_t len,
                          db_obj_complete_cb cb, void *cb_ctx) {
    RaftS3HttpClient *c = (RaftS3HttpClient *)ctx;
    int http_st = 0;
    uint8_t *body = NULL;
    uint64_t blen = 0;
    char etag[256];
    uint64_t elen = 0;
    int st;
    if (!if_match_etag || etag_len == 0) {
        st = s3_http_exec(c, "PUT", key, NULL, NULL, 0, "*", 1, data, len,
                          &http_st, &body, &blen, etag, &elen);
    } else {
        st = s3_http_exec(c, "PUT", key, NULL, if_match_etag, (size_t)etag_len, NULL, 0, data, len,
                          &http_st, &body, &blen, etag, &elen);
    }
    cb(cb_ctx, st, NULL, 0, elen > 0 ? etag : NULL, elen);
    free(body);
    return DB_OBJ_OK;
}

static int s3_ops_delete(void *ctx, const char *key,
                         db_obj_complete_cb cb, void *cb_ctx) {
    RaftS3HttpClient *c = (RaftS3HttpClient *)ctx;
    int http_st = 0;
    uint8_t *body = NULL;
    uint64_t blen = 0;
    char etag[256];
    uint64_t elen = 0;
    int st = s3_http_exec(c, "DELETE", key, NULL, NULL, 0, NULL, 0, NULL, 0,
                          &http_st, &body, &blen, etag, &elen);
    if (st == DB_OBJ_NOT_FOUND) st = DB_OBJ_OK;
    cb(cb_ctx, st, NULL, 0, NULL, 0);
    free(body);
    return DB_OBJ_OK;
}

static void s3_ops_destroy(void *ctx) {
    RaftS3HttpClient *c = (RaftS3HttpClient *)ctx;
    if (!c) return;
    if (g_raft_curl.loaded) {
        for (int i = 0; i < c->curl_pool_len; i++) {
            if (c->curl_pool[i]) g_raft_curl.easy_cleanup(c->curl_pool[i]);
        }
    }
    pthread_mutex_destroy(&c->curl_mu);
    free(c);
}

static const db_object_store_ops g_raft_s3_http_ops = {
    .get_range_async              = s3_ops_get_range,
    .get_head_async               = s3_ops_get_head,
    .put_async                    = s3_ops_put,
    .put_cas_async                = s3_ops_put_cas,
    .delete_async                 = s3_ops_delete,
    .destroy                      = s3_ops_destroy,
    .get_head_if_none_match_async = s3_ops_get_head_inm,
};

void *raft_s3_http_open_uri(const char *uri,
                            const db_object_store_ops **out_ops,
                            char *out_prefix,
                            size_t prefix_cap) {
    if (!uri || !out_ops) return NULL;
    S3UriParsed *pu = bedrock_s3_uri_parse((const uint8_t *)uri, (uint64_t)strlen(uri));
    /* This client speaks S3 only; the shared parser also accepts mem:// and gs://. */
    if (!pu || !bedrock_s3_uri_ok(pu) || bedrock_s3_uri_scheme(pu) != 0) {
        if (pu) bedrock_s3_uri_free(pu);
        return NULL;
    }

    RaftS3HttpClient *c = (RaftS3HttpClient *)calloc(1, sizeof(*c));
    if (!c) {
        bedrock_s3_uri_free(pu);
        return NULL;
    }

    char prefix[512] = "";
    char endpoint[512] = "";
    bedrock_s3_uri_copy_field(pu, 0, (uint8_t *)c->bucket, sizeof(c->bucket));
    bedrock_s3_uri_copy_field(pu, 1, (uint8_t *)prefix, sizeof(prefix));
    bedrock_s3_uri_copy_field(pu, 2, (uint8_t *)endpoint, sizeof(endpoint));
    bedrock_s3_uri_copy_field(pu, 3, (uint8_t *)c->region, sizeof(c->region));
    bedrock_s3_uri_copy_field(pu, 4, (uint8_t *)c->access_key, sizeof(c->access_key));
    bedrock_s3_uri_copy_field(pu, 5, (uint8_t *)c->secret_key, sizeof(c->secret_key));
    bedrock_s3_uri_copy_field(pu, 6, (uint8_t *)c->session_token, sizeof(c->session_token));

    uint64_t cm = 0, cp = 0, lat = 0;
    int32_t ps_set = 0, ps = 0, has_lat = 0;
    bedrock_s3_uri_numbers(pu, &cm, &cp, &ps_set, &ps, &has_lat, &lat);
    bedrock_s3_uri_free(pu);

    if (!endpoint[0]) {
        const char *ev = getenv("AWS_ENDPOINT_URL");
        if (ev && ev[0]) snprintf(endpoint, sizeof(endpoint), "%s", ev);
    }
    if (!c->region[0]) {
        const char *ev = getenv("AWS_REGION");
        if (!ev || !ev[0]) ev = getenv("AWS_DEFAULT_REGION");
        snprintf(c->region, sizeof(c->region), "%s", (ev && ev[0]) ? ev : "us-east-1");
    }
    if (!c->access_key[0]) {
        const char *ev = getenv("AWS_ACCESS_KEY_ID");
        if (ev && ev[0]) snprintf(c->access_key, sizeof(c->access_key), "%s", ev);
    }
    if (!c->secret_key[0]) {
        const char *ev = getenv("AWS_SECRET_ACCESS_KEY");
        if (ev && ev[0]) snprintf(c->secret_key, sizeof(c->secret_key), "%s", ev);
    }
    if (!c->session_token[0]) {
        const char *ev = getenv("AWS_SESSION_TOKEN");
        if (ev && ev[0]) snprintf(c->session_token, sizeof(c->session_token), "%s", ev);
    }

    int32_t is_https = 0;
    int32_t port = 80;
    int explicit_endpoint = (endpoint[0] != '\0');
    if (!explicit_endpoint) {
        /* Standard AWS S3 HTTPS endpoint when endpoint= / AWS_ENDPOINT_URL is omitted */
        snprintf(endpoint, sizeof(endpoint), "https://s3.%s.amazonaws.com", c->region);
    }
    if (bedrock_s3_parse_endpoint_url((const uint8_t *)endpoint, (uint64_t)strlen(endpoint),
                                      &is_https,
                                      (uint8_t *)c->host, sizeof(c->host),
                                      &port,
                                      (uint8_t *)c->base_path, sizeof(c->base_path)) != 0) {
        free(c);
        return NULL;
    }
    c->is_https = (int)is_https;
    if (c->is_https) {
        pthread_once(&g_raft_curl_once, raft_curl_init_once);
        if (!g_raft_curl.loaded) {
            free(c);
            return NULL;
        }
    }
    c->port = (int)port;
    c->path_style = ps_set ? (int)ps : (explicit_endpoint ? 1 : 0);

    if (!c->path_style) {
        char vhost[256];
        int vn = snprintf(vhost, sizeof(vhost), "%s.%s", c->bucket, c->host);
        if (vn < 0 || (size_t)vn >= sizeof(vhost)) {
            free(c);
            return NULL;
        }
        memcpy(c->host, vhost, (size_t)vn + 1);
    }
    int is_ipv6 = (strchr(c->host, ':') != NULL);
    int std_port = (c->is_https && c->port == 443) || (!c->is_https && c->port == 80);
    if (std_port) {
        if (is_ipv6) snprintf(c->host_hdr, sizeof(c->host_hdr), "[%s]", c->host);
        else snprintf(c->host_hdr, sizeof(c->host_hdr), "%s", c->host);
    } else {
        if (is_ipv6) snprintf(c->host_hdr, sizeof(c->host_hdr), "[%s]:%d", c->host, c->port);
        else snprintf(c->host_hdr, sizeof(c->host_hdr), "%s:%d", c->host, c->port);
    }

    if (out_prefix && prefix_cap > 0) {
        snprintf(out_prefix, prefix_cap, "%s", prefix);
    }
    pthread_mutex_init(&c->curl_mu, NULL);
    atomic_init(&c->offline, 0);
    *out_ops = &g_raft_s3_http_ops;
    return c;
}

void raft_s3_http_set_offline(void *s3_ctx, int offline) {
    if (!s3_ctx) return;
    RaftS3HttpClient *c = (RaftS3HttpClient *)s3_ctx;
    atomic_store_explicit(&c->offline, offline ? 1 : 0, memory_order_release);
}
