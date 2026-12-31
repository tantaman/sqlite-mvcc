/*
 * An S3 server on a loopback port, for tests that need object storage: GET with
 * ranges, conditional PUT, DELETE, keep-alive. It keeps objects in memory and
 * refuses requests without an AWS SigV4 signature for the key AKIAEXAMPLE.
 */

#ifndef TESTS_S3_SERVER_H
#define TESTS_S3_SERVER_H

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static char *xstrdup_n(const char *s, size_t n) {
    char *p = (char *)malloc(n + 1);
    if (!p) return NULL;
    if (n > 0 && s) memcpy(p, s, n);
    p[n] = '\0';
    return p;
}

static int ci_eq_n(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        int ca = tolower((unsigned char)a[i]);
        int cb = tolower((unsigned char)b[i]);
        if (ca != cb) return 0;
        if (ca == '\0') return 1;
    }
    return 1;
}

static int ci_contains(const char *hay, size_t hlen, const char *needle) {
    size_t nlen = strlen(needle);
    if (nlen == 0) return 1;
    if (nlen > hlen) return 0;
    for (size_t i = 0; i + nlen <= hlen; i++) {
        if (ci_eq_n(hay + i, needle, nlen)) return 1;
    }
    return 0;
}

typedef struct SrvObj {
    char          *key;
    uint8_t       *data;
    uint64_t       len;
    char           etag[64];
    struct SrvObj *next;
} SrvObj;

typedef struct SrvBuf {
    uint8_t *data;
    size_t   len;
    size_t   cap;
} SrvBuf;

static int srv_buf_append(SrvBuf *b, const void *src, size_t n) {
    if (n == 0) return 0;
    if (b->len + n > b->cap) {
        size_t ncap = b->cap ? b->cap * 2 : 4096;
        while (ncap < b->len + n) ncap *= 2;
        uint8_t *nd = (uint8_t *)realloc(b->data, ncap);
        if (!nd) return -1;
        b->data = nd;
        b->cap = ncap;
    }
    memcpy(b->data + b->len, src, n);
    b->len += n;
    return 0;
}

struct HttpS3Server;

typedef struct SrvClientNode {
    pthread_t             thread;
    int                   fd;
    struct HttpS3Server  *srv;
    struct SrvClientNode *next;
} SrvClientNode;

typedef struct HttpS3Server {
    int             listen_fd;
    int             port;
    int             stop_pipe[2];
    atomic_int      stop;
    atomic_int      open_conns;     /* accepted and not closed yet */
    pthread_t       accept_thread;
    int             started;
    unsigned        latency_us;     /* added to every request; set before the first one */

    pthread_mutex_t mu;
    SrvObj         *objects;
    uint64_t        etag_seq;
    SrvClientNode  *clients;

    /* Verified server-side telemetry */
    uint64_t        total_reqs;
    uint64_t        sigv4_reqs;
    uint64_t        bad_auth_reqs;
    uint64_t        range_gets;
    uint64_t        head_gets;
    uint64_t        not_modified_304;
    uint64_t        puts;
    uint64_t        cas_puts;
    uint64_t        cas_conflicts;
    uint64_t        deletes;
    uint64_t        throttled_responses;

    /* Optional HTTP 429 / 503 throttle fault injection (protected by mu) */
    uint64_t        inject_throttle_remaining;
    int             inject_throttle_code;        /* 429 or 503 */
    int             inject_throttle_retry_after; /* >= 0 emits Retry-After header; < 0 omits */
    int             inject_throttle_put_cas_only;/* 1 => only throttle conditional PUTs */
    int             inject_throttle_conn_close;  /* 1 => send Connection: close on throttled resp */
} HttpS3Server;

/* Moves the object to the front of the list. Most requests are for the few
 * objects used last, such as a database's head. */
static SrvObj *srv_find_obj_locked(HttpS3Server *srv, const char *key) {
    for (SrvObj **pp = &srv->objects; *pp; pp = &(*pp)->next) {
        SrvObj *o = *pp;
        if (strcmp(o->key, key) == 0) {
            *pp = o->next;
            o->next = srv->objects;
            srv->objects = o;
            return o;
        }
    }
    return NULL;
}

static int srv_etag_matches(const char *stored, const char *hdr) {
    if (!stored || !hdr) return 0;
    if (strcmp(stored, hdr) == 0) return 1;
    /* Also allow quoted vs unquoted comparison */
    const char *s1 = stored;
    size_t l1 = strlen(s1);
    if (l1 >= 2 && s1[0] == '"' && s1[l1 - 1] == '"') { s1++; l1 -= 2; }
    const char *s2 = hdr;
    size_t l2 = strlen(s2);
    if (l2 >= 2 && s2[0] == '"' && s2[l2 - 1] == '"') { s2++; l2 -= 2; }
    return (l1 == l2 && memcmp(s1, s2, l1) == 0);
}

static int srv_send_all(int fd, HttpS3Server *srv, const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    size_t off = 0;
    while (off < len) {
        if (atomic_load(&srv->stop)) return -1;
        int flags = 0;
#if defined(MSG_NOSIGNAL)
        flags |= MSG_NOSIGNAL;
#endif
        ssize_t n = send(fd, p + off, len - off, flags);
        if (n > 0) {
            off += (size_t)n;
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            struct pollfd pfds[2];
            pfds[0].fd = fd;
            pfds[0].events = POLLOUT;
            pfds[0].revents = 0;
            pfds[1].fd = srv->stop_pipe[0];
            pfds[1].events = POLLIN;
            pfds[1].revents = 0;
            int prc = poll(pfds, 2, 500);
            if (prc < 0 && errno == EINTR) continue;
            if (pfds[1].revents & POLLIN) return -1;
        } else {
            return -1;
        }
    }
    return 0;
}

static int srv_recv_more(int fd, HttpS3Server *srv, SrvBuf *buf) {
    for (;;) {
        if (atomic_load(&srv->stop)) return -1;
        struct pollfd pfds[2];
        pfds[0].fd = fd;
        pfds[0].events = POLLIN;
        pfds[0].revents = 0;
        pfds[1].fd = srv->stop_pipe[0];
        pfds[1].events = POLLIN;
        pfds[1].revents = 0;
        int prc = poll(pfds, 2, 500);
        if (prc < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (pfds[1].revents & POLLIN) return -1;
        if (prc == 0) continue;
        if (pfds[0].revents & (POLLIN | POLLHUP | POLLERR)) {
            uint8_t tmp[16384];
            ssize_t n = recv(fd, tmp, sizeof(tmp), 0);
            if (n > 0) {
                if (srv_buf_append(buf, tmp, (size_t)n) != 0) return -1;
                return 1;
            }
            if (n == 0) return 0; /* clean EOF */
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            return -1;
        }
    }
}

static size_t srv_find_hdr_end(const SrvBuf *b) {
    if (b->len < 4) return SIZE_MAX;
    for (size_t i = 0; i + 3 < b->len; i++) {
        if (b->data[i] == '\r' && b->data[i + 1] == '\n' &&
            b->data[i + 2] == '\r' && b->data[i + 3] == '\n') {
            return i;
        }
    }
    return SIZE_MAX;
}

static void *srv_client_thread(void *arg) {
    SrvClientNode *node = (SrvClientNode *)arg;
    HttpS3Server *srv = node->srv;
    int fd = node->fd;

    SrvBuf buf = {0};

    for (;;) {
        size_t hdr_end = srv_find_hdr_end(&buf);
        while (hdr_end == SIZE_MAX) {
            int rrc = srv_recv_more(fd, srv, &buf);
            if (rrc <= 0) goto cleanup;
            if (buf.len > 128 * 1024) goto cleanup;
            hdr_end = srv_find_hdr_end(&buf);
        }

        /* Parse request line */
        const char *p = (const char *)buf.data;
        const char *end = p + hdr_end;
        const char *eol = p;
        while (eol < end && *eol != '\r' && *eol != '\n') eol++;

        const char *sp1 = p;
        while (sp1 < eol && *sp1 != ' ') sp1++;
        if (sp1 >= eol) goto cleanup;
        char method[16];
        size_t mlen = (size_t)(sp1 - p);
        if (mlen == 0 || mlen >= sizeof(method)) goto cleanup;
        memcpy(method, p, mlen);
        method[mlen] = '\0';

        const char *tstart = sp1 + 1;
        while (tstart < eol && *tstart == ' ') tstart++;
        const char *sp2 = tstart;
        while (sp2 < eol && *sp2 != ' ') sp2++;
        if (sp2 <= tstart) goto cleanup;
        char target[1024];
        size_t tlen = (size_t)(sp2 - tstart);
        if (tlen >= sizeof(target)) goto cleanup;
        memcpy(target, tstart, tlen);
        target[tlen] = '\0';
        /* Strip optional query string from target key */
        char *qpos = strchr(target, '?');
        if (qpos) *qpos = '\0';

        int is_http10 = (eol - sp2 >= 9 && ci_contains(sp2, (size_t)(eol - sp2), "HTTP/1.0"));

        /* Parse headers */
        uint64_t content_len = 0;
        int has_range = 0;
        uint64_t range_start = 0, range_end = 0;
        int has_if_match = 0;
        char if_match[128] = {0};
        int has_if_none_match = 0;
        char if_none_match[128] = {0};
        char auth_hdr[512] = {0};
        int conn_close = is_http10 ? 1 : 0;

        const char *cur = eol;
        while (cur < end) {
            while (cur < end && (*cur == '\r' || *cur == '\n')) cur++;
            if (cur >= end) break;
            const char *lend = cur;
            while (lend < end && *lend != '\r' && *lend != '\n') lend++;
            const char *colon = cur;
            while (colon < lend && *colon != ':') colon++;
            if (colon < lend) {
                size_t nlen = (size_t)(colon - cur);
                const char *val = colon + 1;
                while (val < lend && (*val == ' ' || *val == '\t')) val++;
                const char *vend = lend;
                while (vend > val && (vend[-1] == ' ' || vend[-1] == '\t')) vend--;
                size_t vlen = (size_t)(vend - val);

                if (nlen == 14 && ci_eq_n(cur, "Content-Length", 14)) {
                    uint64_t cl = 0;
                    for (size_t k = 0; k < vlen; k++) {
                        if (isdigit((unsigned char)val[k])) {
                            cl = cl * 10 + (uint64_t)(val[k] - '0');
                        }
                    }
                    content_len = cl;
                } else if (nlen == 5 && ci_eq_n(cur, "Range", 5)) {
                    char rbuf[128];
                    size_t rc = vlen < sizeof(rbuf) - 1 ? vlen : sizeof(rbuf) - 1;
                    memcpy(rbuf, val, rc);
                    rbuf[rc] = '\0';
                    unsigned long long rs = 0, re = 0;
                    if (sscanf(rbuf, "bytes=%llu-%llu", &rs, &re) == 2) {
                        has_range = 1;
                        range_start = (uint64_t)rs;
                        range_end = (uint64_t)re;
                    }
                } else if (nlen == 8 && ci_eq_n(cur, "If-Match", 8)) {
                    size_t c = vlen < sizeof(if_match) - 1 ? vlen : sizeof(if_match) - 1;
                    memcpy(if_match, val, c);
                    if_match[c] = '\0';
                    has_if_match = 1;
                } else if (nlen == 13 && ci_eq_n(cur, "If-None-Match", 13)) {
                    size_t c = vlen < sizeof(if_none_match) - 1 ? vlen : sizeof(if_none_match) - 1;
                    memcpy(if_none_match, val, c);
                    if_none_match[c] = '\0';
                    has_if_none_match = 1;
                } else if (nlen == 13 && ci_eq_n(cur, "Authorization", 13)) {
                    size_t c = vlen < sizeof(auth_hdr) - 1 ? vlen : sizeof(auth_hdr) - 1;
                    memcpy(auth_hdr, val, c);
                    auth_hdr[c] = '\0';
                } else if (nlen == 10 && ci_eq_n(cur, "Connection", 10)) {
                    if (ci_contains(val, vlen, "close")) conn_close = 1;
                    else if (ci_contains(val, vlen, "keep-alive")) conn_close = 0;
                }
            }
            cur = lend;
        }

        size_t body_start = hdr_end + 4;
        size_t total_req_bytes = body_start + (size_t)content_len;
        while (buf.len < total_req_bytes) {
            int rrc = srv_recv_more(fd, srv, &buf);
            if (rrc <= 0) goto cleanup;
        }

        const uint8_t *body = buf.data + body_start;
        const char *conn_hdr = conn_close ? "close" : "keep-alive";

        /* Verify AWS SigV4 Authorization header on EVERY request! */
        static const char WANT_AUTH_PREFIX[] = "AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/";
        int auth_ok = (strncmp(auth_hdr, WANT_AUTH_PREFIX, sizeof(WANT_AUTH_PREFIX) - 1) == 0);

        if (srv->latency_us) usleep(srv->latency_us);

        char resp_hdr[512];
        uint8_t *resp_body = NULL;
        size_t resp_body_len = 0;

        pthread_mutex_lock(&srv->mu);
        srv->total_reqs++;
        if (!auth_ok) {
            srv->bad_auth_reqs++;
            pthread_mutex_unlock(&srv->mu);
            int hn = snprintf(resp_hdr, sizeof(resp_hdr),
                              "HTTP/1.1 403 Forbidden\r\n"
                              "Content-Length: 0\r\n"
                              "Connection: %s\r\n\r\n", conn_hdr);
            if (srv_send_all(fd, srv, resp_hdr, (size_t)hn) != 0) goto cleanup;
        } else {
            srv->sigv4_reqs++;
            int is_put_cas = (strcmp(method, "PUT") == 0 && (has_if_match || has_if_none_match));
            int do_throttle = 0;
            int th_code = 503;
            int th_ra = -1;
            int th_close = 0;
            if (srv->inject_throttle_remaining > 0 &&
                (!srv->inject_throttle_put_cas_only || is_put_cas)) {
                srv->inject_throttle_remaining--;
                srv->throttled_responses++;
                do_throttle = 1;
                th_code = srv->inject_throttle_code ? srv->inject_throttle_code : 503;
                th_ra = srv->inject_throttle_retry_after;
                th_close = srv->inject_throttle_conn_close;
            }
            if (do_throttle) {
                pthread_mutex_unlock(&srv->mu);
                const char *reason = (th_code == 429) ? "Too Many Requests" : "Service Unavailable";
                const char *th_body = (th_code == 429)
                    ? "<Error><Code>TooManyRequests</Code></Error>"
                    : "<Error><Code>SlowDown</Code></Error>";
                size_t th_blen = strlen(th_body);
                const char *th_conn = (th_close || conn_close) ? "close" : "keep-alive";
                char ra_line[64];
                if (th_ra >= 0) {
                    snprintf(ra_line, sizeof(ra_line), "Retry-After: %d\r\n", th_ra);
                } else {
                    ra_line[0] = '\0';
                }
                int hn = snprintf(resp_hdr, sizeof(resp_hdr),
                                  "HTTP/1.1 %d %s\r\n"
                                  "%s"
                                  "Content-Length: %zu\r\n"
                                  "Connection: %s\r\n\r\n",
                                  th_code, reason, ra_line, th_blen, th_conn);
                int s1 = srv_send_all(fd, srv, resp_hdr, (size_t)hn);
                int s2 = (s1 == 0) ? srv_send_all(fd, srv, th_body, th_blen) : -1;
                if (s1 != 0 || s2 != 0) goto cleanup;
                if (th_close) conn_close = 1;
            } else if (strcmp(method, "GET") == 0) {
                if (has_range) srv->range_gets++;
                else srv->head_gets++;

                SrvObj *obj = srv_find_obj_locked(srv, target);
                if (!obj) {
                    pthread_mutex_unlock(&srv->mu);
                    int hn = snprintf(resp_hdr, sizeof(resp_hdr),
                                      "HTTP/1.1 404 Not Found\r\n"
                                      "Content-Length: 0\r\n"
                                      "Connection: %s\r\n\r\n", conn_hdr);
                    if (srv_send_all(fd, srv, resp_hdr, (size_t)hn) != 0) goto cleanup;
                } else if (has_range) {
                    if (obj->len == 0 || range_start >= obj->len) {
                        char et[64];
                        snprintf(et, sizeof(et), "%s", obj->etag);
                        pthread_mutex_unlock(&srv->mu);
                        int hn = snprintf(resp_hdr, sizeof(resp_hdr),
                                          "HTTP/1.1 200 OK\r\n"
                                          "ETag: %s\r\n"
                                          "Content-Length: 0\r\n"
                                          "Connection: %s\r\n\r\n", et, conn_hdr);
                        if (srv_send_all(fd, srv, resp_hdr, (size_t)hn) != 0) goto cleanup;
                    } else {
                        uint64_t r_end = range_end;
                        if (r_end >= obj->len) r_end = obj->len - 1;
                        uint64_t slice_len = (r_end >= range_start) ? (r_end - range_start + 1) : 0;
                        uint64_t total_len = obj->len;
                        char et[64];
                        snprintf(et, sizeof(et), "%s", obj->etag);
                        if (slice_len > 0) {
                            resp_body = (uint8_t *)malloc((size_t)slice_len);
                            if (resp_body) {
                                memcpy(resp_body, obj->data + range_start, (size_t)slice_len);
                                resp_body_len = (size_t)slice_len;
                            }
                        }
                        pthread_mutex_unlock(&srv->mu);
                        int hn = snprintf(resp_hdr, sizeof(resp_hdr),
                                          "HTTP/1.1 206 Partial Content\r\n"
                                          "ETag: %s\r\n"
                                          "Content-Range: bytes %" PRIu64 "-%" PRIu64 "/%" PRIu64 "\r\n"
                                          "Content-Length: %zu\r\n"
                                          "Connection: %s\r\n\r\n",
                                          et, range_start, r_end, total_len, resp_body_len, conn_hdr);
                        int s1 = srv_send_all(fd, srv, resp_hdr, (size_t)hn);
                        int s2 = (s1 == 0 && resp_body_len > 0)
                                 ? srv_send_all(fd, srv, resp_body, resp_body_len) : 0;
                        free(resp_body);
                        resp_body = NULL;
                        if (s1 != 0 || s2 != 0) goto cleanup;
                    }
                } else if (has_if_none_match && srv_etag_matches(obj->etag, if_none_match)) {
                    srv->not_modified_304++;
                    char et[64];
                    snprintf(et, sizeof(et), "%s", obj->etag);
                    pthread_mutex_unlock(&srv->mu);
                    int hn = snprintf(resp_hdr, sizeof(resp_hdr),
                                      "HTTP/1.1 304 Not Modified\r\n"
                                      "ETag: %s\r\n"
                                      "Content-Length: 0\r\n"
                                      "Connection: %s\r\n\r\n",
                                      et, conn_hdr);
                    if (srv_send_all(fd, srv, resp_hdr, (size_t)hn) != 0) goto cleanup;
                } else {
                    char et[64];
                    snprintf(et, sizeof(et), "%s", obj->etag);
                    if (obj->len > 0) {
                        resp_body = (uint8_t *)malloc((size_t)obj->len);
                        if (resp_body) {
                            memcpy(resp_body, obj->data, (size_t)obj->len);
                            resp_body_len = (size_t)obj->len;
                        }
                    }
                    pthread_mutex_unlock(&srv->mu);
                    int hn = snprintf(resp_hdr, sizeof(resp_hdr),
                                      "HTTP/1.1 200 OK\r\n"
                                      "ETag: %s\r\n"
                                      "Content-Length: %zu\r\n"
                                      "Connection: %s\r\n\r\n",
                                      et, resp_body_len, conn_hdr);
                    int s1 = srv_send_all(fd, srv, resp_hdr, (size_t)hn);
                    int s2 = (s1 == 0 && resp_body_len > 0)
                             ? srv_send_all(fd, srv, resp_body, resp_body_len) : 0;
                    free(resp_body);
                    resp_body = NULL;
                    if (s1 != 0 || s2 != 0) goto cleanup;
                }
            } else if (strcmp(method, "PUT") == 0) {
                SrvObj *obj = srv_find_obj_locked(srv, target);
                int precondition_failed = 0;
                if (has_if_none_match) {
                    srv->cas_puts++;
                    if (obj != NULL) precondition_failed = 1;
                } else if (has_if_match) {
                    srv->cas_puts++;
                    if (obj == NULL || !srv_etag_matches(obj->etag, if_match)) {
                        precondition_failed = 1;
                    }
                } else {
                    srv->puts++;
                }

                if (precondition_failed) {
                    srv->cas_conflicts++;
                    pthread_mutex_unlock(&srv->mu);
                    int hn = snprintf(resp_hdr, sizeof(resp_hdr),
                                      "HTTP/1.1 412 Precondition Failed\r\n"
                                      "Content-Length: 0\r\n"
                                      "Connection: %s\r\n\r\n", conn_hdr);
                    if (srv_send_all(fd, srv, resp_hdr, (size_t)hn) != 0) goto cleanup;
                } else {
                    uint8_t *copy = NULL;
                    if (content_len > 0) {
                        copy = (uint8_t *)malloc((size_t)content_len);
                        if (!copy) {
                            pthread_mutex_unlock(&srv->mu);
                            goto cleanup;
                        }
                        memcpy(copy, body, (size_t)content_len);
                    }
                    uint64_t seq = ++srv->etag_seq;
                    char new_etag[64];
                    snprintf(new_etag, sizeof(new_etag), "\"%016" PRIx64 "\"", seq);
                    if (obj) {
                        free(obj->data);
                        obj->data = copy;
                        obj->len = content_len;
                        snprintf(obj->etag, sizeof(obj->etag), "%s", new_etag);
                    } else {
                        SrvObj *nobj = (SrvObj *)calloc(1, sizeof(SrvObj));
                        if (!nobj) {
                            free(copy);
                            pthread_mutex_unlock(&srv->mu);
                            goto cleanup;
                        }
                        nobj->key = xstrdup_n(target, strlen(target));
                        nobj->data = copy;
                        nobj->len = content_len;
                        snprintf(nobj->etag, sizeof(nobj->etag), "%s", new_etag);
                        nobj->next = srv->objects;
                        srv->objects = nobj;
                    }
                    pthread_mutex_unlock(&srv->mu);
                    int hn = snprintf(resp_hdr, sizeof(resp_hdr),
                                      "HTTP/1.1 200 OK\r\n"
                                      "ETag: %s\r\n"
                                      "Content-Length: 0\r\n"
                                      "Connection: %s\r\n\r\n",
                                      new_etag, conn_hdr);
                    if (srv_send_all(fd, srv, resp_hdr, (size_t)hn) != 0) goto cleanup;
                }
            } else if (strcmp(method, "DELETE") == 0) {
                srv->deletes++;
                SrvObj **pp = &srv->objects;
                while (*pp) {
                    SrvObj *o = *pp;
                    if (strcmp(o->key, target) == 0) {
                        *pp = o->next;
                        free(o->key);
                        free(o->data);
                        free(o);
                        break;
                    }
                    pp = &o->next;
                }
                pthread_mutex_unlock(&srv->mu);
                int hn = snprintf(resp_hdr, sizeof(resp_hdr),
                                  "HTTP/1.1 204 No Content\r\n"
                                  "Connection: %s\r\n\r\n", conn_hdr);
                if (srv_send_all(fd, srv, resp_hdr, (size_t)hn) != 0) goto cleanup;
            } else {
                pthread_mutex_unlock(&srv->mu);
                int hn = snprintf(resp_hdr, sizeof(resp_hdr),
                                  "HTTP/1.1 405 Method Not Allowed\r\n"
                                  "Content-Length: 0\r\n"
                                  "Connection: close\r\n\r\n");
                (void)srv_send_all(fd, srv, resp_hdr, (size_t)hn);
                goto cleanup;
            }
        }

        /* Consume processed request from buffer */
        size_t rem = buf.len - total_req_bytes;
        if (rem > 0) {
            memmove(buf.data, buf.data + total_req_bytes, rem);
        }
        buf.len = rem;

        if (conn_close) break;
    }

cleanup:
    free(buf.data);
    shutdown(fd, SHUT_RDWR);
    close(fd);
    atomic_fetch_sub(&srv->open_conns, 1);
    return NULL;
}

static void *srv_accept_thread(void *arg) {
    HttpS3Server *srv = (HttpS3Server *)arg;
    while (!atomic_load(&srv->stop)) {
        struct pollfd pfds[2];
        pfds[0].fd = srv->listen_fd;
        pfds[0].events = POLLIN;
        pfds[0].revents = 0;
        pfds[1].fd = srv->stop_pipe[0];
        pfds[1].events = POLLIN;
        pfds[1].revents = 0;

        int prc = poll(pfds, 2, 500);
        if (prc < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pfds[1].revents & POLLIN) break;
        if (prc == 0) continue;

        if (pfds[0].revents & POLLIN) {
            int cfd = accept(srv->listen_fd, NULL, NULL);
            if (cfd < 0) {
                if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
                if (atomic_load(&srv->stop)) break;
                continue;
            }
            int one = 1;
            (void)setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
#if defined(SO_NOSIGPIPE)
            (void)setsockopt(cfd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
            SrvClientNode *node = (SrvClientNode *)calloc(1, sizeof(SrvClientNode));
            if (!node) {
                close(cfd);
                continue;
            }
            node->fd = cfd;
            node->srv = srv;
            atomic_fetch_add(&srv->open_conns, 1);
            if (pthread_create(&node->thread, NULL, srv_client_thread, node) != 0) {
                atomic_fetch_sub(&srv->open_conns, 1);
                close(cfd);
                free(node);
                continue;
            }
            pthread_mutex_lock(&srv->mu);
            node->next = srv->clients;
            srv->clients = node;
            pthread_mutex_unlock(&srv->mu);
        }
    }
    return NULL;
}

static int s3_server_start(HttpS3Server *srv) {
    memset(srv, 0, sizeof(*srv));
    srv->listen_fd = -1;
    srv->stop_pipe[0] = -1;
    srv->stop_pipe[1] = -1;
    atomic_init(&srv->stop, 0);
    if (pthread_mutex_init(&srv->mu, NULL) != 0) return -1;

    if (pipe(srv->stop_pipe) != 0) {
        pthread_mutex_destroy(&srv->mu);
        return -1;
    }

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        close(srv->stop_pipe[0]);
        close(srv->stop_pipe[1]);
        pthread_mutex_destroy(&srv->mu);
        return -1;
    }
    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(0); /* ephemeral port */

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        listen(fd, 128) != 0) {
        close(fd);
        close(srv->stop_pipe[0]);
        close(srv->stop_pipe[1]);
        pthread_mutex_destroy(&srv->mu);
        return -1;
    }

    socklen_t alen = sizeof(addr);
    if (getsockname(fd, (struct sockaddr *)&addr, &alen) != 0) {
        close(fd);
        close(srv->stop_pipe[0]);
        close(srv->stop_pipe[1]);
        pthread_mutex_destroy(&srv->mu);
        return -1;
    }

    srv->listen_fd = fd;
    srv->port = (int)ntohs(addr.sin_port);

    if (pthread_create(&srv->accept_thread, NULL, srv_accept_thread, srv) != 0) {
        close(fd);
        close(srv->stop_pipe[0]);
        close(srv->stop_pipe[1]);
        pthread_mutex_destroy(&srv->mu);
        return -1;
    }
    srv->started = 1;
    return 0;
}

/* Deletes every object. */
static void s3_server_clear(HttpS3Server *srv) {
    pthread_mutex_lock(&srv->mu);
    SrvObj *o = srv->objects;
    srv->objects = NULL;
    pthread_mutex_unlock(&srv->mu);
    while (o) {
        SrvObj *nxt = o->next;
        free(o->key);
        free(o->data);
        free(o);
        o = nxt;
    }
}

static void s3_server_stop(HttpS3Server *srv) {
    if (!srv->started) return;
    atomic_store(&srv->stop, 1);
    uint8_t b = 1;
    (void)write(srv->stop_pipe[1], &b, 1);
    if (srv->listen_fd >= 0) {
        shutdown(srv->listen_fd, SHUT_RDWR);
    }
    pthread_join(srv->accept_thread, NULL);
    if (srv->listen_fd >= 0) {
        close(srv->listen_fd);
        srv->listen_fd = -1;
    }

    SrvClientNode *c = srv->clients;
    srv->clients = NULL;
    while (c) {
        SrvClientNode *nxt = c->next;
        pthread_join(c->thread, NULL);
        free(c);
        c = nxt;
    }

    if (srv->stop_pipe[0] >= 0) { close(srv->stop_pipe[0]); srv->stop_pipe[0] = -1; }
    if (srv->stop_pipe[1] >= 0) { close(srv->stop_pipe[1]); srv->stop_pipe[1] = -1; }

    s3_server_clear(srv);
    pthread_mutex_destroy(&srv->mu);
    srv->started = 0;
}

#endif /* TESTS_S3_SERVER_H */
