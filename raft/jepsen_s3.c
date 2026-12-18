/*
 * raft/jepsen_s3.c — Standalone Multi-Threaded Loopback HTTP/1.1 S3 Server for Jepsen.
 *
 * Usage: build/raft-jepsen-s3 [port]
 *   - Supports S3 PUT (If-Match, If-None-Match: *), GET (Range, If-None-Match 304), DELETE.
 *   - Admin endpoints:
 *       POST /_admin/offline?v=1|0  -> simulate complete S3 outage / recovery
 *       GET  /_admin/stats          -> print request/object counters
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

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

typedef struct S3Obj {
    char         *key;
    uint8_t      *data;
    size_t        len;
    char          etag[64];
    struct S3Obj *next;
} S3Obj;

typedef struct S3Server {
    pthread_mutex_t mu;
    S3Obj          *objs;
    uint64_t        etag_seq;
    uint64_t        puts;
    uint64_t        gets;
    uint64_t        deletes;
    uint64_t        conflicts;
    atomic_int      offline;
} S3Server;

static S3Server g_srv;

static int ci_eq_n(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (tolower((unsigned char)a[i]) != tolower((unsigned char)b[i])) return 0;
    }
    return 1;
}

static int etag_eq_stripped(const char *a, const char *b) {
    if (!a || !b) return 0;
    size_t al = strlen(a), bl = strlen(b);
    if (al >= 2 && a[0] == '"' && a[al - 1] == '"') { a++; al -= 2; }
    if (bl >= 2 && b[0] == '"' && b[bl - 1] == '"') { b++; bl -= 2; }
    return al == bl && memcmp(a, b, al) == 0;
}

static S3Obj *find_obj_locked(const char *key) {
    for (S3Obj *o = g_srv.objs; o; o = o->next) {
        if (strcmp(o->key, key) == 0) return o;
    }
    return NULL;
}

static void send_all(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t w = send(fd, p + off, len - off,
#ifdef MSG_NOSIGNAL
                         MSG_NOSIGNAL
#else
                         0
#endif
        );
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) return;
        off += (size_t)w;
    }
}

static void send_resp(int fd, int code, const char *reason,
                      const char *etag, const void *body, size_t blen) {
    char hdr[1024];
    int hlen;
    if (etag && etag[0]) {
        hlen = snprintf(hdr, sizeof(hdr),
                        "HTTP/1.1 %d %s\r\n"
                        "ETag: %s\r\n"
                        "Content-Length: %zu\r\n"
                        "Connection: close\r\n\r\n",
                        code, reason, etag, blen);
    } else {
        hlen = snprintf(hdr, sizeof(hdr),
                        "HTTP/1.1 %d %s\r\n"
                        "Content-Length: %zu\r\n"
                        "Connection: close\r\n\r\n",
                        code, reason, blen);
    }
    if (hlen > 0) send_all(fd, hdr, (size_t)hlen);
    if (body && blen > 0) send_all(fd, body, blen);
}

static void *conn_worker(void *arg) {
    int cfd = *(int *)arg;
    free(arg);

    struct timeval tv;
    tv.tv_sec = 5;
    tv.tv_usec = 0;
    setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    int one = 1;
    setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

    size_t cap = 65536, len = 0;
    uint8_t *buf = (uint8_t *)malloc(cap);
    if (!buf) { close(cfd); return NULL; }

    size_t hdr_end = 0;
    for (;;) {
        if (len + 4096 > cap) {
            cap *= 2;
            if (cap > 64 * 1024 * 1024) { free(buf); close(cfd); return NULL; }
            uint8_t *nb = (uint8_t *)realloc(buf, cap);
            if (!nb) { free(buf); close(cfd); return NULL; }
            buf = nb;
        }
        ssize_t r = recv(cfd, buf + len, cap - len, 0);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) { free(buf); close(cfd); return NULL; }
        len += (size_t)r;
        for (size_t i = 0; i + 3 < len; i++) {
            if (buf[i] == '\r' && buf[i+1] == '\n' && buf[i+2] == '\r' && buf[i+3] == '\n') {
                hdr_end = i + 4;
                break;
            }
        }
        if (hdr_end > 0) break;
    }

    char method[16] = "";
    char raw_target[1024] = "";
    char path[1024] = "";
    char query[256] = "";
    size_t content_len = 0;
    char if_match[256] = "";
    char if_none_match[256] = "";
    char range_hdr[128] = "";

    char *line_end = (char *)memchr(buf, '\r', hdr_end);
    if (!line_end) { free(buf); close(cfd); return NULL; }
    char req_line[1200];
    size_t rllen = (size_t)(line_end - (char *)buf);
    if (rllen >= sizeof(req_line)) rllen = sizeof(req_line) - 1;
    memcpy(req_line, buf, rllen);
    req_line[rllen] = '\0';
    sscanf(req_line, "%15s %1023s", method, raw_target);

    char *q = strchr(raw_target, '?');
    if (q) {
        size_t plen = (size_t)(q - raw_target);
        if (plen >= sizeof(path)) plen = sizeof(path) - 1;
        memcpy(path, raw_target, plen);
        path[plen] = '\0';
        snprintf(query, sizeof(query), "%s", q + 1);
    } else {
        snprintf(path, sizeof(path), "%s", raw_target);
    }

    const char *p = line_end + 2;
    const char *end = (const char *)buf + hdr_end;
    while (p < end) {
        const char *nl = (const char *)memchr(p, '\r', (size_t)(end - p));
        if (!nl || nl == p) break;
        const char *colon = (const char *)memchr(p, ':', (size_t)(nl - p));
        if (colon) {
            size_t klen = (size_t)(colon - p);
            const char *val = colon + 1;
            while (val < nl && (*val == ' ' || *val == '\t')) val++;
            size_t vlen = (size_t)(nl - val);
            if (klen == 14 && ci_eq_n(p, "content-length", 14)) {
                char tmp[32];
                size_t tl = vlen < 31 ? vlen : 31;
                memcpy(tmp, val, tl); tmp[tl] = '\0';
                content_len = (size_t)strtoull(tmp, NULL, 10);
            } else if (klen == 8 && ci_eq_n(p, "if-match", 8)) {
                size_t tl = vlen < 255 ? vlen : 255;
                memcpy(if_match, val, tl); if_match[tl] = '\0';
            } else if (klen == 13 && ci_eq_n(p, "if-none-match", 13)) {
                size_t tl = vlen < 255 ? vlen : 255;
                memcpy(if_none_match, val, tl); if_none_match[tl] = '\0';
            } else if (klen == 5 && ci_eq_n(p, "range", 5)) {
                size_t tl = vlen < 127 ? vlen : 127;
                memcpy(range_hdr, val, tl); range_hdr[tl] = '\0';
            }
        }
        p = nl + 2;
    }

    size_t total_need = hdr_end + content_len;
    if (total_need > cap) {
        uint8_t *nb = (uint8_t *)realloc(buf, total_need);
        if (!nb) { free(buf); close(cfd); return NULL; }
        buf = nb;
        cap = total_need;
    }
    while (len < total_need) {
        ssize_t r = recv(cfd, buf + len, total_need - len, 0);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) { free(buf); close(cfd); return NULL; }
        len += (size_t)r;
    }

    /* Admin control routes bypass offline flag */
    if (strcmp(path, "/_admin/offline") == 0) {
        int v = (strstr(query, "v=1") != NULL) ? 1 : 0;
        atomic_store_explicit(&g_srv.offline, v, memory_order_release);
        send_resp(cfd, 200, "OK", NULL, v ? "offline\n" : "online\n", v ? 8 : 7);
        free(buf);
        close(cfd);
        return NULL;
    }
    if (strcmp(path, "/_admin/stats") == 0) {
        pthread_mutex_lock(&g_srv.mu);
        size_t nobj = 0;
        for (S3Obj *o = g_srv.objs; o; o = o->next) nobj++;
        char out[256];
        int n = snprintf(out, sizeof(out),
                         "puts=%llu gets=%llu deletes=%llu conflicts=%llu objects=%zu offline=%d\n",
                         (unsigned long long)g_srv.puts,
                         (unsigned long long)g_srv.gets,
                         (unsigned long long)g_srv.deletes,
                         (unsigned long long)g_srv.conflicts,
                         nobj,
                         atomic_load_explicit(&g_srv.offline, memory_order_acquire));
        pthread_mutex_unlock(&g_srv.mu);
        send_resp(cfd, 200, "OK", NULL, out, n > 0 ? (size_t)n : 0);
        free(buf);
        close(cfd);
        return NULL;
    }

    if (atomic_load_explicit(&g_srv.offline, memory_order_acquire) != 0) {
        send_resp(cfd, 503, "Service Unavailable", NULL, NULL, 0);
        free(buf);
        close(cfd);
        return NULL;
    }

    const uint8_t *body = buf + hdr_end;

    pthread_mutex_lock(&g_srv.mu);
    if (strcmp(method, "PUT") == 0) {
        g_srv.puts++;
        S3Obj *ex = find_obj_locked(path);
        if (if_none_match[0] == '*' && ex != NULL) {
            g_srv.conflicts++;
            pthread_mutex_unlock(&g_srv.mu);
            send_resp(cfd, 412, "Precondition Failed", NULL, NULL, 0);
        } else if (if_match[0] != '\0' && (!ex || !etag_eq_stripped(ex->etag, if_match))) {
            g_srv.conflicts++;
            pthread_mutex_unlock(&g_srv.mu);
            send_resp(cfd, 412, "Precondition Failed", NULL, NULL, 0);
        } else {
            uint8_t *copy = content_len > 0 ? (uint8_t *)malloc(content_len) : NULL;
            if (content_len > 0 && copy) memcpy(copy, body, content_len);
            if (!ex) {
                ex = (S3Obj *)calloc(1, sizeof(*ex));
                ex->key = strdup(path);
                ex->next = g_srv.objs;
                g_srv.objs = ex;
            } else {
                free(ex->data);
            }
            ex->data = copy;
            ex->len = content_len;
            snprintf(ex->etag, sizeof(ex->etag), "\"jepsen-s3-%llu\"",
                     (unsigned long long)(++g_srv.etag_seq));
            char et[64];
            memcpy(et, ex->etag, sizeof(et));
            pthread_mutex_unlock(&g_srv.mu);
            send_resp(cfd, 200, "OK", et, NULL, 0);
        }
    } else if (strcmp(method, "GET") == 0) {
        g_srv.gets++;
        S3Obj *o = find_obj_locked(path);
        if (!o) {
            pthread_mutex_unlock(&g_srv.mu);
            send_resp(cfd, 404, "Not Found", NULL, NULL, 0);
        } else if (if_none_match[0] != '\0' && etag_eq_stripped(o->etag, if_none_match)) {
            char et[64];
            memcpy(et, o->etag, sizeof(et));
            pthread_mutex_unlock(&g_srv.mu);
            send_resp(cfd, 304, "Not Modified", et, NULL, 0);
        } else if (range_hdr[0] != '\0' && strncmp(range_hdr, "bytes=", 6) == 0) {
            unsigned long long r0 = 0, r1 = 0;
            if (sscanf(range_hdr + 6, "%llu-%llu", &r0, &r1) == 2 && r0 <= r1) {
                if ((size_t)r0 >= o->len) {
                    pthread_mutex_unlock(&g_srv.mu);
                    send_resp(cfd, 416, "Range Not Satisfiable", NULL, NULL, 0);
                } else {
                    size_t end_byte = (size_t)r1 < o->len ? (size_t)r1 : (o->len - 1);
                    size_t take = end_byte - (size_t)r0 + 1;
                    uint8_t *copy = (uint8_t *)malloc(take);
                    memcpy(copy, o->data + r0, take);
                    char et[64];
                    memcpy(et, o->etag, sizeof(et));
                    pthread_mutex_unlock(&g_srv.mu);
                    send_resp(cfd, 206, "Partial Content", et, copy, take);
                    free(copy);
                }
            } else {
                pthread_mutex_unlock(&g_srv.mu);
                send_resp(cfd, 400, "Bad Request", NULL, NULL, 0);
            }
        } else {
            uint8_t *copy = o->len > 0 ? (uint8_t *)malloc(o->len) : NULL;
            if (o->len > 0 && copy) memcpy(copy, o->data, o->len);
            size_t olen = o->len;
            char et[64];
            memcpy(et, o->etag, sizeof(et));
            pthread_mutex_unlock(&g_srv.mu);
            send_resp(cfd, 200, "OK", et, copy, olen);
            free(copy);
        }
    } else if (strcmp(method, "DELETE") == 0) {
        g_srv.deletes++;
        S3Obj **pp = &g_srv.objs;
        while (*pp) {
            if (strcmp((*pp)->key, path) == 0) {
                S3Obj *dead = *pp;
                *pp = dead->next;
                free(dead->key);
                free(dead->data);
                free(dead);
                break;
            }
            pp = &(*pp)->next;
        }
        pthread_mutex_unlock(&g_srv.mu);
        send_resp(cfd, 204, "No Content", NULL, NULL, 0);
    } else {
        pthread_mutex_unlock(&g_srv.mu);
        send_resp(cfd, 405, "Method Not Allowed", NULL, NULL, 0);
    }

    free(buf);
    close(cfd);
    return NULL;
}

int main(int argc, char **argv) {
    signal(SIGPIPE, SIG_IGN);
    int port = argc > 1 ? atoi(argv[1]) : 23100;
    if (port <= 0 || port > 65535) {
        fprintf(stderr, "usage: %s [port]\n", argv[0]);
        return 1;
    }

    memset(&g_srv, 0, sizeof(g_srv));
    pthread_mutex_init(&g_srv.mu, NULL);
    atomic_init(&g_srv.offline, 0);

    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0) { perror("socket"); return 1; }
    int one = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((uint16_t)port);
    if (bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(lfd, 128) != 0) {
        perror("bind/listen");
        close(lfd);
        return 1;
    }

    printf("READY %d\n", port);
    fflush(stdout);

    for (;;) {
        int cfd = accept(lfd, NULL, NULL);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            break;
        }
        int *pfd = (int *)malloc(sizeof(int));
        if (!pfd) { close(cfd); continue; }
        *pfd = cfd;
        pthread_t th;
        pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
        if (pthread_create(&th, &attr, conn_worker, pfd) != 0) {
            close(cfd);
            free(pfd);
        }
        pthread_attr_destroy(&attr);
    }
    close(lfd);
    return 0;
}
