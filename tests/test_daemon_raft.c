/*
 * tests/test_daemon_raft.c — Multi-Node `sqlite-mvccd` Raft Cluster E2E Suite
 *
 * Tests 3 real `DaemonCore` + `DaemonHttpServer` nodes talking over real loopback
 * TCP (Raft RPC + HTTP/1.1 client/forward traffic) backed by a real loopback
 * HTTP/1.1 AWS SigV4 S3 server:
 *   1. Leader discovery (`GET /v1/cluster`, `/readyz`, `/readyz?role=leader`, Raft headers)
 *   2. Transparent follower->leader write forwarding (default), RO token denial & hop-limit
 *   3. Strict reject mode (`X-MVCC-Routing: reject` and `--raft-no-forward`)
 *   4. Local 0-hop follower reads (`eventual` and `session` Read-Your-Writes via `min_raft_index`)
 *   5. Strong linearizable reads (`consistency: "strong"`, zero-WAL Raft §8 ReadIndex)
 *   6. Multi-turn interactive v2 batons across followers/leader + raw SQL BEGIN + local RO tx
 *   7. Multi-DB + Branching + Checkpoint S3 flush + unmodified `sqlite3_open_v2("s3://...")`
 *   8. Partitioned stale-leader ReadIndex/probe fencing + live failover + recovery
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

#include "../daemon/core.h"
#include "../daemon/http_server.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { \
        g_pass++; \
    } else { \
        g_fail++; \
        fprintf(stderr, "  [FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
    } \
} while (0)

static void sleep_ms(int ms) {
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (long)(ms % 1000) * 1000000L;
    nanosleep(&ts, NULL);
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

static uint16_t pick_ephemeral_port(void) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return 0;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return 0;
    }
    socklen_t slen = sizeof(addr);
    if (getsockname(fd, (struct sockaddr *)&addr, &slen) != 0) {
        close(fd);
        return 0;
    }
    uint16_t port = ntohs(addr.sin_port);
    close(fd);
    return port;
}

static int ci_eq_n(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (tolower((unsigned char)a[i]) != tolower((unsigned char)b[i])) return 0;
    }
    return 1;
}

/* =========================================================================
 * Loopback HTTP/1.1 S3 Server (GET, Range, 304, PUT, If-Match, If-None-Match, DELETE)
 * ========================================================================= */

typedef struct S3Obj {
    char         *key;
    uint8_t      *data;
    size_t        len;
    char          etag[64];
    struct S3Obj *next;
} S3Obj;

typedef struct LoopbackS3 {
    int             listen_fd;
    uint16_t        port;
    atomic_int      stop;
    pthread_mutex_t mu;
    S3Obj          *objs;
    uint64_t        etag_seq;
    pthread_t       thread;
} LoopbackS3;

static S3Obj *s3_find_locked(LoopbackS3 *s, const char *key) {
    for (S3Obj *o = s->objs; o; o = o->next) {
        if (strcmp(o->key, key) == 0) return o;
    }
    return NULL;
}

static int etag_matches_stripped(const char *a, const char *b) {
    if (!a || !b) return 0;
    size_t al = strlen(a), bl = strlen(b);
    if (al >= 2 && a[0] == '"' && a[al - 1] == '"') { a++; al -= 2; }
    if (bl >= 2 && b[0] == '"' && b[bl - 1] == '"') { b++; bl -= 2; }
    return al == bl && memcmp(a, b, al) == 0;
}

static void s3_send_resp(int fd, int code, const char *reason,
                         const char *etag, const uint8_t *body, size_t blen) {
    char hdr[1024];
    int hlen = (etag && etag[0])
        ? snprintf(hdr, sizeof(hdr),
                   "HTTP/1.1 %d %s\r\nETag: %s\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n",
                   code, reason, etag, blen)
        : snprintf(hdr, sizeof(hdr),
                   "HTTP/1.1 %d %s\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n",
                   code, reason, blen);
    if (hlen > 0) {
        size_t off = 0;
        while (off < (size_t)hlen) {
            ssize_t w = send(fd, hdr + off, (size_t)hlen - off,
#ifdef MSG_NOSIGNAL
                             MSG_NOSIGNAL
#else
                             0
#endif
            );
            if (w <= 0) return;
            off += (size_t)w;
        }
    }
    if (body && blen > 0) {
        size_t off = 0;
        while (off < blen) {
            ssize_t w = send(fd, body + off, blen - off,
#ifdef MSG_NOSIGNAL
                             MSG_NOSIGNAL
#else
                             0
#endif
            );
            if (w <= 0) return;
            off += (size_t)w;
        }
    }
}

static void s3_handle_conn(LoopbackS3 *s, int fd) {
    size_t cap = 16384, len = 0;
    uint8_t *buf = (uint8_t *)malloc(cap);
    if (!buf) { close(fd); return; }

    size_t hdr_end = 0;
    size_t content_len = 0;
    int got_hdr = 0;

    while (len < 16ULL * 1024ULL * 1024ULL) {
        if (got_hdr && len >= hdr_end + content_len) break;
        if (len + 4096 > cap) {
            cap *= 2;
            uint8_t *nb = (uint8_t *)realloc(buf, cap);
            if (!nb) { free(buf); close(fd); return; }
            buf = nb;
        }
        ssize_t r = recv(fd, buf + len, cap - len, 0);
        if (r <= 0) break;
        len += (size_t)r;
        if (!got_hdr && len >= 4) {
            for (size_t i = 0; i + 3 < len; i++) {
                if (buf[i] == '\r' && buf[i+1] == '\n' && buf[i+2] == '\r' && buf[i+3] == '\n') {
                    hdr_end = i + 4;
                    got_hdr = 1;
                    size_t p = 0;
                    while (p < hdr_end) {
                        size_t le = p;
                        while (le + 1 < hdr_end && !(buf[le] == '\r' && buf[le+1] == '\n')) le++;
                        if (le - p > 15 && ci_eq_n((const char *)buf + p, "Content-Length:", 15)) {
                            const char *v = (const char *)buf + p + 15;
                            while (v < (const char *)buf + le && (*v == ' ' || *v == '\t')) v++;
                            content_len = (size_t)strtoull(v, NULL, 10);
                        }
                        p = le + 2;
                    }
                    break;
                }
            }
        }
    }

    if (!got_hdr || len < hdr_end + content_len) {
        free(buf);
        close(fd);
        return;
    }

    char method[16] = "", path[1024] = "";
    char if_match[128] = "", if_none_match[128] = "", range_hdr[128] = "";
    size_t le0 = 0;
    while (le0 + 1 < hdr_end && !(buf[le0] == '\r' && buf[le0+1] == '\n')) le0++;
    {
        char reqline[1200];
        size_t rl = le0 < sizeof(reqline) - 1 ? le0 : sizeof(reqline) - 1;
        memcpy(reqline, buf, rl);
        reqline[rl] = '\0';
        sscanf(reqline, "%15s %1023s", method, path);
    }
    size_t p = le0 + 2;
    while (p < hdr_end) {
        size_t le = p;
        while (le + 1 < hdr_end && !(buf[le] == '\r' && buf[le+1] == '\n')) le++;
        if (le == p) break;
        const char *line = (const char *)buf + p;
        size_t ll = le - p;
        if (ll > 9 && ci_eq_n(line, "If-Match:", 9)) {
            const char *v = line + 9;
            while (v < line + ll && (*v == ' ' || *v == '\t')) v++;
            size_t vl = (size_t)(line + ll - v);
            if (vl >= sizeof(if_match)) vl = sizeof(if_match) - 1;
            memcpy(if_match, v, vl); if_match[vl] = '\0';
        } else if (ll > 14 && ci_eq_n(line, "If-None-Match:", 14)) {
            const char *v = line + 14;
            while (v < line + ll && (*v == ' ' || *v == '\t')) v++;
            size_t vl = (size_t)(line + ll - v);
            if (vl >= sizeof(if_none_match)) vl = sizeof(if_none_match) - 1;
            memcpy(if_none_match, v, vl); if_none_match[vl] = '\0';
        } else if (ll > 6 && ci_eq_n(line, "Range:", 6)) {
            const char *v = line + 6;
            while (v < line + ll && (*v == ' ' || *v == '\t')) v++;
            size_t vl = (size_t)(line + ll - v);
            if (vl >= sizeof(range_hdr)) vl = sizeof(range_hdr) - 1;
            memcpy(range_hdr, v, vl); range_hdr[vl] = '\0';
        }
        p = le + 2;
    }

    char *q = strchr(path, '?');
    if (q) *q = '\0';
    const char *key = path;
    while (*key == '/') key++;

    pthread_mutex_lock(&s->mu);
    if (strcmp(method, "GET") == 0) {
        S3Obj *o = s3_find_locked(s, key);
        if (!o) {
            pthread_mutex_unlock(&s->mu);
            s3_send_resp(fd, 404, "Not Found", NULL, NULL, 0);
        } else if (if_none_match[0] && etag_matches_stripped(o->etag, if_none_match)) {
            char et[64];
            snprintf(et, sizeof(et), "%s", o->etag);
            pthread_mutex_unlock(&s->mu);
            s3_send_resp(fd, 304, "Not Modified", et, NULL, 0);
        } else if (range_hdr[0] && strncmp(range_hdr, "bytes=", 6) == 0) {
            uint64_t r0 = 0, r1 = 0;
            if (sscanf(range_hdr + 6, "%" SCNu64 "-%" SCNu64, &r0, &r1) == 2 && r0 < o->len) {
                if (r1 >= o->len) r1 = o->len - 1;
                size_t slice_len = (size_t)(r1 - r0 + 1);
                uint8_t *cp = (uint8_t *)malloc(slice_len);
                char et[64];
                snprintf(et, sizeof(et), "%s", o->etag);
                if (cp) memcpy(cp, o->data + r0, slice_len);
                pthread_mutex_unlock(&s->mu);
                s3_send_resp(fd, 206, "Partial Content", et, cp, cp ? slice_len : 0);
                free(cp);
            } else {
                pthread_mutex_unlock(&s->mu);
                s3_send_resp(fd, 416, "Range Not Satisfiable", NULL, NULL, 0);
            }
        } else {
            uint8_t *cp = o->len > 0 ? (uint8_t *)malloc(o->len) : NULL;
            size_t olen = o->len;
            char et[64];
            snprintf(et, sizeof(et), "%s", o->etag);
            if (cp && olen > 0) memcpy(cp, o->data, olen);
            pthread_mutex_unlock(&s->mu);
            s3_send_resp(fd, 200, "OK", et, cp, olen);
            free(cp);
        }
    } else if (strcmp(method, "PUT") == 0) {
        S3Obj *o = s3_find_locked(s, key);
        if (if_none_match[0] && strcmp(if_none_match, "*") == 0) {
            if (o) {
                pthread_mutex_unlock(&s->mu);
                s3_send_resp(fd, 412, "Precondition Failed", NULL, NULL, 0);
                goto done;
            }
        } else if (if_match[0]) {
            if (!o || !etag_matches_stripped(o->etag, if_match)) {
                pthread_mutex_unlock(&s->mu);
                s3_send_resp(fd, 412, "Precondition Failed", NULL, NULL, 0);
                goto done;
            }
        }
        uint8_t *nd = content_len > 0 ? (uint8_t *)malloc(content_len) : NULL;
        if (content_len > 0 && !nd) {
            pthread_mutex_unlock(&s->mu);
            s3_send_resp(fd, 500, "OOM", NULL, NULL, 0);
            goto done;
        }
        if (content_len > 0) memcpy(nd, buf + hdr_end, content_len);
        if (!o) {
            o = (S3Obj *)calloc(1, sizeof(*o));
            o->key = strdup(key);
            o->next = s->objs;
            s->objs = o;
        } else {
            free(o->data);
        }
        o->data = nd;
        o->len = content_len;
        s->etag_seq++;
        snprintf(o->etag, sizeof(o->etag), "\"s3-v%" PRIu64 "\"", s->etag_seq);
        char et[64];
        snprintf(et, sizeof(et), "%s", o->etag);
        pthread_mutex_unlock(&s->mu);
        s3_send_resp(fd, 200, "OK", et, NULL, 0);
    } else if (strcmp(method, "DELETE") == 0) {
        S3Obj **pp = &s->objs;
        while (*pp) {
            if (strcmp((*pp)->key, key) == 0) {
                S3Obj *dead = *pp;
                *pp = dead->next;
                free(dead->key);
                free(dead->data);
                free(dead);
                break;
            }
            pp = &(*pp)->next;
        }
        pthread_mutex_unlock(&s->mu);
        s3_send_resp(fd, 204, "No Content", NULL, NULL, 0);
    } else {
        pthread_mutex_unlock(&s->mu);
        s3_send_resp(fd, 405, "Method Not Allowed", NULL, NULL, 0);
    }

done:
    free(buf);
    close(fd);
}

static void *s3_server_thread(void *arg) {
    LoopbackS3 *s = (LoopbackS3 *)arg;
    while (!atomic_load_explicit(&s->stop, memory_order_acquire)) {
        struct pollfd pfd = { .fd = s->listen_fd, .events = POLLIN, .revents = 0 };
        int r = poll(&pfd, 1, 50);
        if (r > 0 && (pfd.revents & POLLIN)) {
            int cfd = accept(s->listen_fd, NULL, NULL);
            if (cfd >= 0) {
                int one = 1;
                setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
                s3_handle_conn(s, cfd);
            }
        }
    }
    return NULL;
}

static int s3_start(LoopbackS3 *s) {
    memset(s, 0, sizeof(*s));
    s->listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (s->listen_fd < 0) return -1;
    int one = 1;
    setsockopt(s->listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(s->listen_fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        listen(s->listen_fd, 64) != 0) {
        close(s->listen_fd);
        return -1;
    }
    socklen_t slen = sizeof(addr);
    getsockname(s->listen_fd, (struct sockaddr *)&addr, &slen);
    s->port = ntohs(addr.sin_port);
    pthread_mutex_init(&s->mu, NULL);
    atomic_init(&s->stop, 0);
    if (pthread_create(&s->thread, NULL, s3_server_thread, s) != 0) {
        close(s->listen_fd);
        pthread_mutex_destroy(&s->mu);
        return -1;
    }
    return 0;
}

static void s3_stop(LoopbackS3 *s) {
    atomic_store_explicit(&s->stop, 1, memory_order_release);
    pthread_join(s->thread, NULL);
    close(s->listen_fd);
    pthread_mutex_lock(&s->mu);
    S3Obj *o = s->objs;
    s->objs = NULL;
    pthread_mutex_unlock(&s->mu);
    while (o) {
        S3Obj *next = o->next;
        free(o->key);
        free(o->data);
        free(o);
        o = next;
    }
    pthread_mutex_destroy(&s->mu);
}

/* =========================================================================
 * Minimal HTTP/1.1 Client Helper (Supports Custom Headers & Header Lookup)
 * ========================================================================= */

typedef struct HttpResp {
    int    status;
    char  *headers;
    char  *body;
    size_t body_len;
} HttpResp;

static void http_resp_free(HttpResp *r) {
    if (!r) return;
    free(r->headers);
    free(r->body);
    memset(r, 0, sizeof(*r));
}

static bool write_all(int fd, const void *buf, size_t n) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0;
    while (off < n) {
        ssize_t w = write(fd, p + off, n - off);
        if (w > 0) { off += (size_t)w; continue; }
        if (w < 0 && errno == EINTR) continue;
        return false;
    }
    return true;
}

static int http_req_ex(uint16_t port, const char *method, const char *path,
                       const char *token, const char *extra_hdrs,
                       const char *body, HttpResp *out) {
    memset(out, 0, sizeof(*out));
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    inet_pton(AF_INET, "127.0.0.1", &sa.sin_addr);
    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        close(fd);
        return -1;
    }
    size_t blen = body ? strlen(body) : 0;
    char req[4096];
    int rlen = snprintf(req, sizeof(req),
                        "%s %s HTTP/1.1\r\n"
                        "Host: 127.0.0.1:%u\r\n"
                        "Content-Type: application/json\r\n"
                        "Content-Length: %zu\r\n"
                        "Connection: close\r\n"
                        "%s%s%s"
                        "%s"
                        "\r\n",
                        method, path, (unsigned)port, blen,
                        token ? "Authorization: Bearer " : "",
                        token ? token : "",
                        token ? "\r\n" : "",
                        extra_hdrs ? extra_hdrs : "");
    if (rlen <= 0 || !write_all(fd, req, (size_t)rlen) ||
        (blen > 0 && !write_all(fd, body, blen))) {
        close(fd);
        return -1;
    }

    size_t cap = 4096, len = 0;
    char *buf = (char *)malloc(cap);
    if (!buf) { close(fd); return -1; }
    for (;;) {
        if (len + 4096 >= cap) {
            cap *= 2;
            char *nb = (char *)realloc(buf, cap);
            if (!nb) { free(buf); close(fd); return -1; }
            buf = nb;
        }
        ssize_t r = read(fd, buf + len, cap - len - 1);
        if (r > 0) { len += (size_t)r; continue; }
        if (r < 0 && errno == EINTR) continue;
        break;
    }
    close(fd);
    buf[len] = '\0';

    char *sep = strstr(buf, "\r\n\r\n");
    if (!sep) { free(buf); return -1; }
    size_t hlen = (size_t)(sep - buf);
    out->headers = (char *)malloc(hlen + 1);
    memcpy(out->headers, buf, hlen);
    out->headers[hlen] = '\0';
    const char *sp = strchr(out->headers, ' ');
    out->status = sp ? atoi(sp + 1) : 0;
    size_t body_off = hlen + 4;
    out->body_len = (len > body_off) ? (len - body_off) : 0;
    out->body = (char *)malloc(out->body_len + 1);
    if (out->body_len > 0) memcpy(out->body, buf + body_off, out->body_len);
    out->body[out->body_len] = '\0';
    free(buf);
    return 0;
}

static bool resp_header_val(const HttpResp *r, const char *name, char *out, size_t cap) {
    if (out && cap > 0) out[0] = '\0';
    if (!r || !r->headers || !name) return false;
    size_t nlen = strlen(name);
    const char *p = r->headers;
    while (*p) {
        const char *eol = strstr(p, "\r\n");
        size_t llen = eol ? (size_t)(eol - p) : strlen(p);
        if (llen > nlen + 1 && ci_eq_n(p, name, nlen) && p[nlen] == ':') {
            const char *v = p + nlen + 1;
            const char *end = p + llen;
            while (v < end && (*v == ' ' || *v == '\t')) v++;
            size_t vl = (size_t)(end - v);
            while (vl > 0 && (v[vl - 1] == ' ' || v[vl - 1] == '\t')) vl--;
            if (vl >= cap) vl = cap - 1;
            memcpy(out, v, vl);
            out[vl] = '\0';
            return true;
        }
        if (!eol) break;
        p = eol + 2;
    }
    return false;
}

static bool extract_json_u64(const char *json, const char *key, uint64_t *out) {
    if (!json || !key) return false;
    char pat[128];
    snprintf(pat, sizeof(pat), "\"%s\":", key);
    const char *p = strstr(json, pat);
    if (!p) return false;
    p += strlen(pat);
    while (*p == ' ') p++;
    if (!isdigit((unsigned char)*p)) return false;
    *out = strtoull(p, NULL, 10);
    return true;
}

static bool extract_json_str(const char *json, const char *key, char *out, size_t cap) {
    if (out && cap > 0) out[0] = '\0';
    if (!json || !key) return false;
    char pat[128];
    snprintf(pat, sizeof(pat), "\"%s\":\"", key);
    const char *p = strstr(json, pat);
    if (!p) return false;
    p += strlen(pat);
    const char *end = strchr(p, '"');
    if (!end) return false;
    size_t len = (size_t)(end - p);
    if (len >= cap) len = cap - 1;
    memcpy(out, p, len);
    out[len] = '\0';
    return true;
}

static int sqlite3_query_i64(sqlite3 *db, const char *sql, int64_t *out) {
    sqlite3_stmt *st = NULL;
    int rc = sqlite3_prepare_v2(db, sql, -1, &st, NULL);
    if (rc != SQLITE_OK) return rc;
    rc = sqlite3_step(st);
    if (rc == SQLITE_ROW) {
        *out = sqlite3_column_int64(st, 0);
        sqlite3_finalize(st);
        return SQLITE_OK;
    }
    sqlite3_finalize(st);
    return rc;
}

/* =========================================================================
 * 3-Node `sqlite-mvccd` Raft Cluster Harness
 * ========================================================================= */

typedef struct ClusterNode {
    uint64_t          node_id;
    uint16_t          raft_port;
    uint16_t          http_port;
    char              raft_dir[256];
    char              http_url[128];
    DaemonCore       *core;
    DaemonHttpServer *srv;
    bool              running;
} ClusterNode;

typedef struct DaemonCluster {
    char        base_dir[256];
    char        s3_uri[512];
    ClusterNode nodes[3];
} DaemonCluster;

static int cluster_start_node(DaemonCluster *cl, int idx, bool no_forward,
                              const char *baton_secret) {
    ClusterNode *n = &cl->nodes[idx];
    DaemonConfig cfg;
    daemon_config_init_defaults(&cfg);
    cfg.storage_mode = DAEMON_STORAGE_S3_PREFIX;
    snprintf(cfg.s3_base_uri, sizeof(cfg.s3_base_uri), "%s", cl->s3_uri);
    snprintf(cfg.listen_addr, sizeof(cfg.listen_addr), "127.0.0.1:%u", (unsigned)n->http_port);
    cfg.num_workers = 2;
    cfg.quiet = true;
    snprintf(cfg.auth_token, sizeof(cfg.auth_token), "rw-secret");
    snprintf(cfg.ro_token, sizeof(cfg.ro_token), "ro-secret");
    snprintf(cfg.admin_token, sizeof(cfg.admin_token), "admin-secret");
    if (baton_secret && baton_secret[0]) {
        size_t sl = strlen(baton_secret);
        if (sl > 32) sl = 32;
        memcpy(cfg.baton_secret, baton_secret, sl);
        cfg.baton_secret_len = sl;
    }

    cfg.raft_enabled = true;
    cfg.raft_id = n->node_id;
    snprintf(cfg.raft_dir, sizeof(cfg.raft_dir), "%s", n->raft_dir);
    cfg.raft_peer_count = 3;
    for (int i = 0; i < 3; i++) {
        cfg.raft_peers[i].node_id = cl->nodes[i].node_id;
        snprintf(cfg.raft_peers[i].raft_host, sizeof(cfg.raft_peers[i].raft_host), "127.0.0.1");
        cfg.raft_peers[i].raft_port = cl->nodes[i].raft_port;
        snprintf(cfg.raft_peers[i].http_url, sizeof(cfg.raft_peers[i].http_url),
                 "%s", cl->nodes[i].http_url);
    }
    cfg.raft_flush_ms = 0; /* explicit flush via /checkpoint so tests control S3 timing */
    cfg.raft_heartbeat_ms = 30;
    cfg.raft_election_min_ms = 120;
    cfg.raft_election_max_ms = 240;
    cfg.raft_no_forward = no_forward;

    n->core = daemon_core_create(&cfg);
    if (!n->core) return -1;
    char err[256] = {0};
    n->srv = daemon_http_server_create(n->core, err, sizeof(err));
    if (!n->srv) {
        fprintf(stderr, "  http_server_create node %d failed: %s\n", idx + 1, err);
        daemon_core_destroy(n->core);
        n->core = NULL;
        return -1;
    }
    if (daemon_http_server_start(n->srv) != 0) {
        daemon_http_server_destroy(n->srv);
        daemon_core_destroy(n->core);
        n->srv = NULL;
        n->core = NULL;
        return -1;
    }
    n->running = true;
    return 0;
}

static void cluster_stop_node(DaemonCluster *cl, int idx) {
    ClusterNode *n = &cl->nodes[idx];
    if (!n->running) return;
    daemon_http_server_stop(n->srv);
    daemon_http_server_destroy(n->srv);
    daemon_core_destroy(n->core);
    n->srv = NULL;
    n->core = NULL;
    n->running = false;
}

static int cluster_wait_leader(DaemonCluster *cl, int exclude_idx, int timeout_ms) {
    int elapsed = 0;
    while (elapsed < timeout_ms) {
        int leader = -1;
        for (int i = 0; i < 3; i++) {
            if (i == exclude_idx || !cl->nodes[i].running) continue;
            if (raft_node_is_leader(cl->nodes[i].core->raft)) {
                leader = i;
                break;
            }
        }
        if (leader >= 0) {
            /* Also wait for at least one follower to learn leader_id */
            bool follower_knows = false;
            for (int i = 0; i < 3; i++) {
                if (i == exclude_idx || i == leader || !cl->nodes[i].running) continue;
                if (raft_node_leader_id(cl->nodes[i].core->raft) == cl->nodes[leader].node_id) {
                    follower_knows = true;
                    break;
                }
            }
            if (follower_knows) return leader;
        }
        sleep_ms(25);
        elapsed += 25;
    }
    return -1;
}

static int cluster_find_follower(DaemonCluster *cl, int leader_idx, int skip_idx) {
    for (int i = 0; i < 3; i++) {
        if (i != leader_idx && i != skip_idx && cl->nodes[i].running) return i;
    }
    return -1;
}

/* =========================================================================
 * Main E2E Suite
 * ========================================================================= */

int main(void) {
    printf("=== Multi-Node `sqlite-mvccd` Raft Cluster E2E Suite ===\n");

    LoopbackS3 s3;
    if (s3_start(&s3) != 0) {
        fprintf(stderr, "Failed to start loopback S3 server\n");
        return 1;
    }

    DaemonCluster cl;
    memset(&cl, 0, sizeof(cl));
    snprintf(cl.base_dir, sizeof(cl.base_dir), "/tmp/test_daemon_raft_%d", (int)getpid());
    rm_rf(cl.base_dir);
    mkdir(cl.base_dir, 0755);
    snprintf(cl.s3_uri, sizeof(cl.s3_uri),
             "s3://testbucket/cluster?endpoint=http://127.0.0.1:%u&region=us-east-1"
             "&access_key=AKIA&secret_key=SECRET&path_style=1",
             (unsigned)s3.port);

    for (int i = 0; i < 3; i++) {
        cl.nodes[i].node_id = (uint64_t)(i + 1);
        cl.nodes[i].raft_port = pick_ephemeral_port();
        cl.nodes[i].http_port = pick_ephemeral_port();
        snprintf(cl.nodes[i].raft_dir, sizeof(cl.nodes[i].raft_dir),
                 "%s/node%d", cl.base_dir, i + 1);
        snprintf(cl.nodes[i].http_url, sizeof(cl.nodes[i].http_url),
                 "http://127.0.0.1:%u", (unsigned)cl.nodes[i].http_port);
    }
    for (int i = 0; i < 3; i++) {
        /* Deliberately give each node a DIFFERENT baton secret to prove v2 node_id
         * forwarding works even without a shared --baton-secret! */
        char sec[32];
        snprintf(sec, sizeof(sec), "node-secret-%d", i + 1);
        if (cluster_start_node(&cl, i, false, sec) != 0) {
            fprintf(stderr, "Failed to start cluster node %d\n", i + 1);
            for (int j = 0; j < i; j++) cluster_stop_node(&cl, j);
            s3_stop(&s3);
            rm_rf(cl.base_dir);
            return 1;
        }
    }

    int leader = cluster_wait_leader(&cl, -1, 5000);
    CHECK(leader >= 0, "3-node sqlite-mvccd Raft cluster elected a leader");
    if (leader < 0) goto cleanup;

    int f1 = cluster_find_follower(&cl, leader, -1);
    int f2 = cluster_find_follower(&cl, leader, f1);
    CHECK(f1 >= 0 && f2 >= 0, "cluster has 2 followers");

    /* ---------------------------------------------------------------------
     * [1/8] Leader discovery, /v1/cluster, /readyz & /readyz?role=leader
     * --------------------------------------------------------------------- */
    printf("--- [1/8] Leader discovery (/v1/cluster), LB probes (/readyz?role=leader) & headers ---\n");
    {
        for (int i = 0; i < 3; i++) {
            HttpResp r;
            CHECK(http_req_ex(cl.nodes[i].http_port, "GET", "/v1/cluster", "ro-secret", NULL, NULL, &r) == 0 &&
                  r.status == 200, "GET /v1/cluster 200 on all nodes (RO token allowed)");
            uint64_t lid = 0;
            char lurl[128] = {0}, role_h[64] = {0}, lurl_h[128] = {0}, idx_h[64] = {0};
            CHECK(extract_json_u64(r.body, "leader_id", &lid) && lid == cl.nodes[leader].node_id,
                  "/v1/cluster reports consistent leader_id");
            CHECK(extract_json_str(r.body, "leader_url", lurl, sizeof(lurl)) &&
                  strcmp(lurl, cl.nodes[leader].http_url) == 0,
                  "/v1/cluster reports accurate leader_url");
            CHECK(strstr(r.body, "\"mode\":\"raft\"") != NULL &&
                  strstr(r.body, "\"healthy\":true") != NULL,
                  "/v1/cluster reports raft mode & healthy=true");
            CHECK(resp_header_val(&r, "X-MVCC-Role", role_h, sizeof(role_h)) &&
                  strcmp(role_h, i == leader ? "leader" : "follower") == 0,
                  "X-MVCC-Role header matches node role");
            CHECK(resp_header_val(&r, "X-MVCC-Leader-URL", lurl_h, sizeof(lurl_h)) &&
                  strcmp(lurl_h, cl.nodes[leader].http_url) == 0,
                  "X-MVCC-Leader-URL header matches leader URL");
            CHECK(resp_header_val(&r, "X-MVCC-Raft-Index", idx_h, sizeof(idx_h)),
                  "X-MVCC-Raft-Index header present");
            http_resp_free(&r);

            CHECK(http_req_ex(cl.nodes[i].http_port, "GET", "/readyz", NULL, NULL, NULL, &r) == 0 &&
                  r.status == 200, "GET /readyz 200 on all healthy nodes");
            http_resp_free(&r);

            CHECK(http_req_ex(cl.nodes[i].http_port, "GET", "/readyz?role=leader", NULL, NULL, NULL, &r) == 0 &&
                  r.status == (i == leader ? 200 : 503),
                  "GET /readyz?role=leader returns 200 ONLY on leader and 503 on followers");
            http_resp_free(&r);
        }
    }

    /* ---------------------------------------------------------------------
     * [2/8] Transparent follower->leader write forwarding + auth + hop limit
     * --------------------------------------------------------------------- */
    printf("--- [2/8] Transparent follower->leader write forwarding, auth & hop limit ---\n");
    uint64_t write_idx = 0;
    {
        HttpResp r;
        char fwd_h[32] = {0}, lurl_h[128] = {0};

        /* Brand-new DB 'app' created via FOLLOWER! */
        CHECK(http_req_ex(cl.nodes[f1].http_port, "POST", "/v1/dbs/app/execute", "rw-secret", NULL,
                          "{\"sql\":\"CREATE TABLE kv(k INTEGER PRIMARY KEY, v TEXT)\"}", &r) == 0 &&
              r.status == 200, "CREATE TABLE on brand-new DB sent to follower succeeds via forwarding");
        CHECK(resp_header_val(&r, "X-MVCC-Forwarded", fwd_h, sizeof(fwd_h)) && strcmp(fwd_h, "1") == 0,
              "follower write response includes X-MVCC-Forwarded: 1");
        CHECK(resp_header_val(&r, "X-MVCC-Leader-URL", lurl_h, sizeof(lurl_h)) &&
              strcmp(lurl_h, cl.nodes[leader].http_url) == 0,
              "forwarded response includes X-MVCC-Leader-URL");
        http_resp_free(&r);

        /* INSERT sent to FOLLOWER 2 -> forwarded to leader! */
        CHECK(http_req_ex(cl.nodes[f2].http_port, "POST", "/v1/dbs/app/execute", "rw-secret", NULL,
                          "{\"sql\":\"INSERT INTO kv VALUES (1, 'hello_raft')\"}", &r) == 0 &&
              r.status == 200, "INSERT sent to follower 2 transparently forwarded to leader");
        CHECK(resp_header_val(&r, "X-MVCC-Forwarded", fwd_h, sizeof(fwd_h)) && strcmp(fwd_h, "1") == 0,
              "follower 2 INSERT response has X-MVCC-Forwarded: 1");
        CHECK(extract_json_u64(r.body, "raft_index", &write_idx) && write_idx > 0,
              "forwarded write JSON includes raft_index bookmark");
        http_resp_free(&r);

        /* Verify RO token write on follower is DENIED locally (403, NOT forwarded!) */
        CHECK(http_req_ex(cl.nodes[f1].http_port, "POST", "/v1/dbs/app/execute", "ro-secret", NULL,
                          "{\"sql\":\"INSERT INTO kv VALUES (999, 'evil')\"}", &r) == 0 &&
              r.status == 403, "RO token INSERT on follower rejected locally with 403");
        CHECK(!resp_header_val(&r, "X-MVCC-Forwarded", fwd_h, sizeof(fwd_h)),
              "RO token denial is NOT forwarded to leader");
        http_resp_free(&r);

        /* Verify hop-limit prevents forwarding loops (X-MVCC-Hop: 1 on follower -> 503 NOT_LEADER) */
        CHECK(http_req_ex(cl.nodes[f1].http_port, "POST", "/v1/dbs/app/execute", "rw-secret",
                          "X-MVCC-Hop: 1\r\n",
                          "{\"sql\":\"INSERT INTO kv VALUES (998, 'loop')\"}", &r) == 0 &&
              r.status == 503 && strstr(r.body, "\"NOT_LEADER\"") != NULL,
              "X-MVCC-Hop: 1 on follower stops loop and returns 503 NOT_LEADER");
        http_resp_free(&r);

        /* Verify Prometheus metric sqlite_mvccd_raft_forwarded_total incremented on f1 */
        CHECK(http_req_ex(cl.nodes[f1].http_port, "GET", "/metrics", "ro-secret", NULL, NULL, &r) == 0 &&
              r.status == 200 && strstr(r.body, "sqlite_mvccd_raft_forwarded_total 1") != NULL,
              "GET /metrics exposes sqlite_mvccd_raft_forwarded_total");
        http_resp_free(&r);
    }

    /* ---------------------------------------------------------------------
     * [3/8] Strict reject mode (`X-MVCC-Routing: reject`)
     * --------------------------------------------------------------------- */
    printf("--- [3/8] Strict reject mode (X-MVCC-Routing: reject) ---\n");
    {
        HttpResp r;
        char lurl[128] = {0}, ra[32] = {0};
        CHECK(http_req_ex(cl.nodes[f1].http_port, "POST", "/v1/dbs/app/execute", "rw-secret",
                          "X-MVCC-Routing: reject\r\n",
                          "{\"sql\":\"INSERT INTO kv VALUES (2, 'rejected')\"}", &r) == 0 &&
              r.status == 503, "X-MVCC-Routing: reject on follower write returns 503");
        CHECK(strstr(r.body, "\"NOT_LEADER\"") != NULL &&
              extract_json_str(r.body, "leader_url", lurl, sizeof(lurl)) &&
              strcmp(lurl, cl.nodes[leader].http_url) == 0,
              "503 NOT_LEADER JSON includes accurate leader_url");
        CHECK(resp_header_val(&r, "Retry-After", ra, sizeof(ra)) && strcmp(ra, "1") == 0,
              "503 NOT_LEADER includes Retry-After: 1");
        http_resp_free(&r);
    }

    /* ---------------------------------------------------------------------
     * [4/8] Local 0-hop follower reads: eventual + session RYW (`min_raft_index`)
     * --------------------------------------------------------------------- */
    printf("--- [4/8] Local 0-hop follower reads (eventual & session RYW) ---\n");
    {
        HttpResp r;
        char fwd_h[32] = {0}, idx_h[64] = {0};

        /* Write directly on leader to get fresh bookmark */
        CHECK(http_req_ex(cl.nodes[leader].http_port, "POST", "/v1/dbs/app/execute", "rw-secret", NULL,
                          "{\"sql\":\"INSERT INTO kv VALUES (42, 'ryw_magic')\"}", &r) == 0 &&
              r.status == 200, "direct leader INSERT succeeds");
        uint64_t ridx = 0;
        CHECK(extract_json_u64(r.body, "raft_index", &ridx) && ridx > write_idx,
              "leader INSERT returns monotonically increasing raft_index");
        CHECK(resp_header_val(&r, "X-MVCC-Raft-Index", idx_h, sizeof(idx_h)) &&
              strtoull(idx_h, NULL, 10) == ridx,
              "X-MVCC-Raft-Index header matches JSON raft_index");
        http_resp_free(&r);

        /* Immediately query FOLLOWER 1 with session consistency + min_raft_index in JSON body! */
        char body[256];
        snprintf(body, sizeof(body),
                 "{\"sql\":\"SELECT v FROM kv WHERE k=42\",\"consistency\":\"session\",\"min_raft_index\":%" PRIu64 "}",
                 ridx);
        CHECK(http_req_ex(cl.nodes[f1].http_port, "POST", "/v1/dbs/app/execute", "rw-secret", NULL,
                          body, &r) == 0 && r.status == 200,
              "session RYW SELECT on follower 1 returns 200");
        CHECK(strstr(r.body, "ryw_magic") != NULL,
              "follower 1 session RYW sees newly committed row immediately");
        CHECK(!resp_header_val(&r, "X-MVCC-Forwarded", fwd_h, sizeof(fwd_h)),
              "follower 1 session RYW served LOCALLY in 0 hops (no X-MVCC-Forwarded)");
        http_resp_free(&r);

        /* Query FOLLOWER 2 using HTTP headers X-MVCC-Consistency + X-MVCC-Min-Raft-Index + RO token */
        char hdrs[128];
        snprintf(hdrs, sizeof(hdrs),
                 "X-MVCC-Consistency: session\r\nX-MVCC-Min-Raft-Index: %" PRIu64 "\r\n", ridx);
        CHECK(http_req_ex(cl.nodes[f2].http_port, "POST", "/v1/dbs/app/execute", "ro-secret", hdrs,
                          "{\"sql\":\"SELECT v FROM kv WHERE k=42\"}", &r) == 0 && r.status == 200,
              "header-based session RYW SELECT on follower 2 with RO token returns 200");
        CHECK(strstr(r.body, "ryw_magic") != NULL &&
              !resp_header_val(&r, "X-MVCC-Forwarded", fwd_h, sizeof(fwd_h)),
              "follower 2 header RYW served locally and sees exact row");
        http_resp_free(&r);

        /* Plain eventual SELECT on follower with RW token -> served locally (0 hops)! */
        CHECK(http_req_ex(cl.nodes[f1].http_port, "POST", "/v1/dbs/app/execute", "rw-secret", NULL,
                          "{\"sql\":\"SELECT v FROM kv WHERE k=1\"}", &r) == 0 &&
              r.status == 200 && strstr(r.body, "hello_raft") != NULL &&
              !resp_header_val(&r, "X-MVCC-Forwarded", fwd_h, sizeof(fwd_h)),
              "unclassified SELECT on follower with RW token runs locally in 0 hops");
        http_resp_free(&r);
    }

    /* ---------------------------------------------------------------------
     * [5/8] Strong linearizable reads (`consistency: "strong"`, zero-WAL ReadIndex)
     * --------------------------------------------------------------------- */
    printf("--- [5/8] Strong linearizable reads (zero-WAL Raft §8 ReadIndex) ---\n");
    {
        HttpResp r;
        char fwd_h[32] = {0};

        /* Snapshot leader wal_bytes before strong reads */
        uint64_t wal_before = 0, wal_after = 0;
        CHECK(http_req_ex(cl.nodes[leader].http_port, "GET", "/v1/cluster", "ro-secret", NULL, NULL, &r) == 0 &&
              extract_json_u64(r.body, "wal_bytes", &wal_before),
              "captured leader wal_bytes before strong reads");
        http_resp_free(&r);

        /* Strong read on FOLLOWER (with RO token!) -> transparently forwards to leader */
        CHECK(http_req_ex(cl.nodes[f1].http_port, "POST", "/v1/dbs/app/execute", "ro-secret", NULL,
                          "{\"sql\":\"SELECT COUNT(*) FROM kv\",\"consistency\":\"strong\"}", &r) == 0 &&
              r.status == 200 && strstr(r.body, "\"2\"") != NULL,
              "strong read on follower with RO token returns exact count=2");
        CHECK(resp_header_val(&r, "X-MVCC-Forwarded", fwd_h, sizeof(fwd_h)) && strcmp(fwd_h, "1") == 0,
              "strong read on follower transparently forwarded to leader");
        http_resp_free(&r);

        /* 5 strong reads directly on LEADER via header -> zero WAL growth! */
        for (int i = 0; i < 5; i++) {
            CHECK(http_req_ex(cl.nodes[leader].http_port, "POST", "/v1/dbs/app/execute", "ro-secret",
                              "X-MVCC-Consistency: strong\r\n",
                              "{\"sql\":\"SELECT v FROM kv WHERE k=42\"}", &r) == 0 &&
                  r.status == 200 && strstr(r.body, "ryw_magic") != NULL &&
                  !resp_header_val(&r, "X-MVCC-Forwarded", fwd_h, sizeof(fwd_h)),
                  "direct leader strong read succeeds via ReadIndex");
            http_resp_free(&r);
        }

        CHECK(http_req_ex(cl.nodes[leader].http_port, "GET", "/v1/cluster", "ro-secret", NULL, NULL, &r) == 0 &&
              extract_json_u64(r.body, "wal_bytes", &wal_after),
              "captured leader wal_bytes after strong reads");
        http_resp_free(&r);
        CHECK(wal_after == wal_before, "6 strong linearizable reads wrote 0 bytes to leader raft.wal");
    }

    /* ---------------------------------------------------------------------
     * [6/8] Multi-turn interactive v2 batons across followers/leader + raw SQL BEGIN + local RO tx
     * --------------------------------------------------------------------- */
    printf("--- [6/8] Multi-turn interactive v2 batons across followers/leader ---\n");
    {
        HttpResp r;
        char baton1[128] = {0}, baton2[128] = {0}, base_url[128] = {0}, fwd_h[32] = {0};

        /* Turn 1: BEGIN read_write + INSERT sent to FOLLOWER 1 -> forwards to leader! */
        CHECK(http_req_ex(cl.nodes[f1].http_port, "POST", "/v1/dbs/app/pipeline", "rw-secret", NULL,
                          "{\"requests\":["
                          "{\"type\":\"begin\",\"mode\":\"read_write\"},"
                          "{\"type\":\"execute\",\"stmt\":{\"sql\":\"INSERT INTO kv VALUES (100, 'tx_v1')\"}}"
                          "]}", &r) == 0 && r.status == 200,
              "interactive turn 1 (BEGIN RW) on follower 1 forwarded and succeeded");
        CHECK(resp_header_val(&r, "X-MVCC-Forwarded", fwd_h, sizeof(fwd_h)) && strcmp(fwd_h, "1") == 0,
              "interactive turn 1 forwarded to leader");
        CHECK(extract_json_str(r.body, "baton", baton1, sizeof(baton1)) && strlen(baton1) == 64,
              "Raft mode emits 64-char v2 baton carrying node_id");
        CHECK(extract_json_str(r.body, "base_url", base_url, sizeof(base_url)) &&
              strcmp(base_url, cl.nodes[leader].http_url) == 0,
              "interactive baton response includes leader base_url sticky-routing hint");
        http_resp_free(&r);

        /* Turn 2: Send baton to FOLLOWER 2 (different follower AND different baton secret!) */
        char t2_body[512];
        snprintf(t2_body, sizeof(t2_body),
                 "{\"baton\":\"%s\",\"requests\":["
                 "{\"type\":\"execute\",\"stmt\":{\"sql\":\"UPDATE kv SET v='tx_v2' WHERE k=100\"}}"
                 "]}", baton1);
        CHECK(http_req_ex(cl.nodes[f2].http_port, "POST", "/v1/dbs/app/pipeline", "rw-secret", NULL,
                          t2_body, &r) == 0 && r.status == 200,
              "interactive turn 2 sent to follower 2 routed cleanly to baton owner (leader)");
        CHECK(resp_header_val(&r, "X-MVCC-Forwarded", fwd_h, sizeof(fwd_h)) && strcmp(fwd_h, "1") == 0,
              "interactive turn 2 transparently forwarded via v2 baton node_id");
        CHECK(extract_json_str(r.body, "baton", baton2, sizeof(baton2)) &&
              strlen(baton2) == 64 && strcmp(baton1, baton2) != 0,
              "turn 2 rotated 64-char v2 baton");
        http_resp_free(&r);

        /* Turn 3: COMMIT sent directly to leader (using base_url) */
        char t3_body[512];
        snprintf(t3_body, sizeof(t3_body),
                 "{\"baton\":\"%s\",\"requests\":[{\"type\":\"commit\"}]}", baton2);
        CHECK(http_req_ex(cl.nodes[leader].http_port, "POST", "/v1/dbs/app/pipeline", "rw-secret", NULL,
                          t3_body, &r) == 0 && r.status == 200 &&
              strstr(r.body, "\"baton\":null") != NULL,
              "interactive turn 3 COMMIT directly on leader succeeded");
        uint64_t tx_idx = 0;
        CHECK(extract_json_u64(r.body, "raft_index", &tx_idx) && tx_idx > 0,
              "COMMIT returns raft_index");
        http_resp_free(&r);

        /* Verify committed tx row via session RYW on follower 1 */
        char qbody[256];
        snprintf(qbody, sizeof(qbody),
                 "{\"sql\":\"SELECT v FROM kv WHERE k=100\",\"consistency\":\"session\",\"min_raft_index\":%" PRIu64 "}",
                 tx_idx);
        CHECK(http_req_ex(cl.nodes[f1].http_port, "POST", "/v1/dbs/app/execute", "ro-secret", NULL,
                          qbody, &r) == 0 && r.status == 200 &&
              strstr(r.body, "tx_v2") != NULL &&
              !resp_header_val(&r, "X-MVCC-Forwarded", fwd_h, sizeof(fwd_h)),
              "committed interactive tx visible locally on follower 1 via session RYW");
        http_resp_free(&r);

        /* Raw SQL BEGIN sent to follower with RW token -> speculative-RO forwards to leader! */
        char raw_baton[128] = {0};
        CHECK(http_req_ex(cl.nodes[f1].http_port, "POST", "/v1/dbs/app/pipeline", "rw-secret", NULL,
                          "{\"requests\":[{\"type\":\"execute\",\"stmt\":{\"sql\":\"BEGIN\"}}]}", &r) == 0 &&
              r.status == 200 &&
              resp_header_val(&r, "X-MVCC-Forwarded", fwd_h, sizeof(fwd_h)) && strcmp(fwd_h, "1") == 0 &&
              extract_json_str(r.body, "baton", raw_baton, sizeof(raw_baton)) && strlen(raw_baton) == 64,
              "raw SQL BEGIN on follower forwarded to leader and returned leader baton");
        http_resp_free(&r);

        snprintf(t3_body, sizeof(t3_body),
                 "{\"baton\":\"%s\",\"requests\":["
                 "{\"type\":\"execute\",\"stmt\":{\"sql\":\"INSERT INTO kv VALUES (101, 'raw_begin_ok')\"}},"
                 "{\"type\":\"commit\"}]}", raw_baton);
        CHECK(http_req_ex(cl.nodes[f2].http_port, "POST", "/v1/dbs/app/pipeline", "rw-secret", NULL,
                          t3_body, &r) == 0 && r.status == 200,
              "raw SQL BEGIN follow-up INSERT+COMMIT via follower 2 succeeded");
        http_resp_free(&r);

        /* Explicit BEGIN read_only on follower stays LOCAL (0 hops!) */
        char ro_baton[128] = {0};
        CHECK(http_req_ex(cl.nodes[f1].http_port, "POST", "/v1/dbs/app/pipeline", "rw-secret", NULL,
                          "{\"requests\":["
                          "{\"type\":\"begin\",\"mode\":\"read_only\"},"
                          "{\"type\":\"execute\",\"stmt\":{\"sql\":\"SELECT COUNT(*) FROM kv\"}}"
                          "]}", &r) == 0 && r.status == 200 &&
              !resp_header_val(&r, "X-MVCC-Forwarded", fwd_h, sizeof(fwd_h)) &&
              extract_json_str(r.body, "baton", ro_baton, sizeof(ro_baton)) && strlen(ro_baton) == 64,
              "explicit BEGIN read_only on follower stays local in 0 hops");
        http_resp_free(&r);

        snprintf(t3_body, sizeof(t3_body),
                 "{\"baton\":\"%s\",\"requests\":[{\"type\":\"commit\"}]}", ro_baton);
        CHECK(http_req_ex(cl.nodes[f1].http_port, "POST", "/v1/dbs/app/pipeline", "rw-secret", NULL,
                          t3_body, &r) == 0 && r.status == 200 &&
              !resp_header_val(&r, "X-MVCC-Forwarded", fwd_h, sizeof(fwd_h)),
              "local follower read_only interactive session closed locally");
        http_resp_free(&r);
    }

    /* ---------------------------------------------------------------------
     * [7/8] Multi-DB + Branching + Checkpoint S3 flush + Unmodified native S3 reads
     * --------------------------------------------------------------------- */
    printf("--- [7/8] Multi-DB, branching, S3 checkpoint flush & unmodified native s3:// read ---\n");
    {
        HttpResp r;
        char fwd_h[32] = {0};

        /* Create second DB 'analytics' through a FOLLOWER */
        CHECK(http_req_ex(cl.nodes[f2].http_port, "POST", "/v1/dbs/analytics/execute", "rw-secret", NULL,
                          "{\"sql\":\"CREATE TABLE events(id INTEGER PRIMARY KEY, n INTEGER); INSERT INTO events VALUES (1, 777)\"}",
                          &r) == 0 && r.status == 200 &&
              resp_header_val(&r, "X-MVCC-Forwarded", fwd_h, sizeof(fwd_h)),
              "second DB 'analytics' created & written via follower forwarding");
        uint64_t aidx = 0;
        CHECK(extract_json_u64(r.body, "raft_index", &aidx) && aidx > 0,
              "second DB write returned raft_index");
        http_resp_free(&r);

        /* Read second DB locally on FOLLOWER 1 via session RYW */
        char qbody[256];
        snprintf(qbody, sizeof(qbody),
                 "{\"sql\":\"SELECT n FROM events WHERE id=1\",\"consistency\":\"session\",\"min_raft_index\":%" PRIu64 "}",
                 aidx);
        CHECK(http_req_ex(cl.nodes[f1].http_port, "POST", "/v1/dbs/analytics/execute", "ro-secret", NULL,
                          qbody, &r) == 0 && r.status == 200 &&
              strstr(r.body, "\"777\"") != NULL &&
              !resp_header_val(&r, "X-MVCC-Forwarded", fwd_h, sizeof(fwd_h)),
              "second DB 'analytics' read locally on follower 1 via session RYW");
        http_resp_free(&r);

        /* Create branch 'staging' on DB 'app' via FOLLOWER */
        CHECK(http_req_ex(cl.nodes[f1].http_port, "POST", "/v1/dbs/app/branches", "rw-secret", NULL,
                          "{\"name\":\"staging\",\"from\":\"main\"}", &r) == 0 &&
              r.status == 201 &&
              resp_header_val(&r, "X-MVCC-Forwarded", fwd_h, sizeof(fwd_h)),
              "POST /branches on follower transparently forwarded to leader (201)");
        http_resp_free(&r);

        /* Write to branch 'staging' via follower */
        CHECK(http_req_ex(cl.nodes[f2].http_port, "POST", "/v1/dbs/app/execute?branch=staging",
                          "rw-secret", NULL,
                          "{\"sql\":\"INSERT INTO kv VALUES (200, 'only_in_staging')\"}", &r) == 0 &&
              r.status == 200,
              "write to branch 'staging' via follower succeeded");
        uint64_t bidx = 0;
        CHECK(extract_json_u64(r.body, "raft_index", &bidx) && bidx > 0, "branch write returned raft_index");
        http_resp_free(&r);

        /* Verify branch isolation on follower 1 locally */
        snprintf(qbody, sizeof(qbody),
                 "{\"sql\":\"SELECT COUNT(*) FROM kv\",\"consistency\":\"session\",\"min_raft_index\":%" PRIu64 "}",
                 bidx);
        CHECK(http_req_ex(cl.nodes[f1].http_port, "POST", "/v1/dbs/app/execute?branch=staging",
                          "ro-secret", NULL, qbody, &r) == 0 &&
              r.status == 200 && strstr(r.body, "\"5\"") != NULL &&
              !resp_header_val(&r, "X-MVCC-Forwarded", fwd_h, sizeof(fwd_h)),
              "follower 1 sees 5 rows on branch 'staging' locally");
        http_resp_free(&r);

        CHECK(http_req_ex(cl.nodes[f1].http_port, "POST", "/v1/dbs/app/execute", "ro-secret", NULL,
                          qbody, &r) == 0 &&
              r.status == 200 && strstr(r.body, "\"4\"") != NULL,
              "main branch isolated at 4 rows");
        http_resp_free(&r);

        /* Flush Raft -> S3 by calling admin /checkpoint on a FOLLOWER! */
        CHECK(http_req_ex(cl.nodes[f1].http_port, "POST", "/v1/dbs/app/checkpoint", "admin-secret",
                          NULL, NULL, &r) == 0 &&
              r.status == 200 && strstr(r.body, "\"s3_flushed_index\"") != NULL &&
              resp_header_val(&r, "X-MVCC-Forwarded", fwd_h, sizeof(fwd_h)),
              "admin POST /checkpoint on follower forwarded to leader and flushed to S3");
        http_resp_free(&r);

        /* Read BOTH DBs and branch 'staging' directly from S3 with unmodified sqlite3_open_v2! */
        char uri_app[512], uri_staging[512], uri_ana[512];
        snprintf(uri_app, sizeof(uri_app),
                 "s3://testbucket/cluster/app?endpoint=http://127.0.0.1:%u&region=us-east-1"
                 "&access_key=AKIA&secret_key=SECRET&path_style=1", (unsigned)s3.port);
        snprintf(uri_staging, sizeof(uri_staging), "%s&branch=staging", uri_app);
        snprintf(uri_ana, sizeof(uri_ana),
                 "s3://testbucket/cluster/analytics?endpoint=http://127.0.0.1:%u&region=us-east-1"
                 "&access_key=AKIA&secret_key=SECRET&path_style=1", (unsigned)s3.port);

        sqlite3 *ext_db = NULL;
        int64_t cnt = -1;
        CHECK(sqlite3_open_v2(uri_app, &ext_db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK &&
              sqlite3_query_i64(ext_db, "SELECT COUNT(*) FROM kv", &cnt) == SQLITE_OK && cnt == 4,
              "unmodified sqlite3_open_v2('s3://.../app') reads all 4 main rows natively");
        if (ext_db) { sqlite3_close(ext_db); ext_db = NULL; }

        cnt = -1;
        CHECK(sqlite3_open_v2(uri_staging, &ext_db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK &&
              sqlite3_query_i64(ext_db, "SELECT COUNT(*) FROM kv", &cnt) == SQLITE_OK && cnt == 5,
              "unmodified sqlite3_open_v2('s3://.../app&branch=staging') reads all 5 branch rows natively");
        if (ext_db) { sqlite3_close(ext_db); ext_db = NULL; }

        cnt = -1;
        CHECK(sqlite3_open_v2(uri_ana, &ext_db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK &&
              sqlite3_query_i64(ext_db, "SELECT n FROM events WHERE id=1", &cnt) == SQLITE_OK && cnt == 777,
              "unmodified sqlite3_open_v2('s3://.../analytics') reads second DB natively");
        if (ext_db) { sqlite3_close(ext_db); ext_db = NULL; }
    }

    /* ---------------------------------------------------------------------
     * [8/8] Partition fencing (ReadIndex / /readyz?role=leader), live failover & --raft-no-forward
     * --------------------------------------------------------------------- */
    printf("--- [8/8] Stale-leader fencing, live failover, recovery & --raft-no-forward ---\n");
    {
        int old_leader = leader;
        /* Partition old leader from the rest of the cluster! */
        raft_node_set_partitioned(cl.nodes[old_leader].core->raft, 1);

        int new_leader = cluster_wait_leader(&cl, old_leader, 5000);
        CHECK(new_leader >= 0 && new_leader != old_leader,
              "remaining 2 nodes elected a new leader while old leader partitioned");

        if (new_leader >= 0) {
            int rem_follower = cluster_find_follower(&cl, new_leader, old_leader);
            HttpResp r;

            /* Partitioned old leader's /readyz?role=leader MUST return 503 (ReadIndex fails!) */
            CHECK(http_req_ex(cl.nodes[old_leader].http_port, "GET", "/readyz?role=leader",
                              NULL, NULL, NULL, &r) == 0 && r.status == 503,
                  "partitioned stale leader /readyz?role=leader returns 503");
            http_resp_free(&r);

            /* Partitioned old leader MUST reject strong linearizable reads with 503 NOT_LEADER! */
            CHECK(http_req_ex(cl.nodes[old_leader].http_port, "POST", "/v1/dbs/app/execute",
                              "ro-secret", NULL,
                              "{\"sql\":\"SELECT COUNT(*) FROM kv\",\"consistency\":\"strong\"}", &r) == 0 &&
                  r.status == 503 && strstr(r.body, "\"NOT_LEADER\"") != NULL,
                  "partitioned stale leader rejects strong read with 503 NOT_LEADER");
            http_resp_free(&r);

            /* New leader's /readyz?role=leader returns 200 */
            CHECK(http_req_ex(cl.nodes[new_leader].http_port, "GET", "/readyz?role=leader",
                              NULL, NULL, NULL, &r) == 0 && r.status == 200,
                  "new leader /readyz?role=leader returns 200");
            http_resp_free(&r);

            /* Write via remaining follower -> transparently forwards to NEW leader! */
            char fwd_h[32] = {0}, lurl_h[128] = {0};
            CHECK(http_req_ex(cl.nodes[rem_follower].http_port, "POST", "/v1/dbs/app/execute",
                              "rw-secret", NULL,
                              "{\"sql\":\"INSERT INTO kv VALUES (300, 'after_failover')\"}", &r) == 0 &&
                  r.status == 200,
                  "write via follower after failover succeeded on new leader");
            CHECK(resp_header_val(&r, "X-MVCC-Forwarded", fwd_h, sizeof(fwd_h)) && strcmp(fwd_h, "1") == 0,
                  "post-failover write forwarded");
            CHECK(resp_header_val(&r, "X-MVCC-Leader-URL", lurl_h, sizeof(lurl_h)) &&
                  strcmp(lurl_h, cl.nodes[new_leader].http_url) == 0,
                  "post-failover X-MVCC-Leader-URL points to NEW leader");
            uint64_t fail_idx = 0;
            CHECK(extract_json_u64(r.body, "raft_index", &fail_idx) && fail_idx > 0,
                  "post-failover write returned raft_index");
            http_resp_free(&r);

            /* Heal partition: old leader rejoins as follower and catches up! */
            raft_node_set_partitioned(cl.nodes[old_leader].core->raft, 0);

            char qbody[256];
            snprintf(qbody, sizeof(qbody),
                     "{\"sql\":\"SELECT v FROM kv WHERE k=300\",\"consistency\":\"session\",\"min_raft_index\":%" PRIu64 "}",
                     fail_idx);
            CHECK(http_req_ex(cl.nodes[old_leader].http_port, "POST", "/v1/dbs/app/execute",
                              "ro-secret", NULL, qbody, &r) == 0 &&
                  r.status == 200 && strstr(r.body, "after_failover") != NULL,
                  "healed old leader caught up and serves post-failover row via session RYW");
            http_resp_free(&r);

            /* Restart healed follower with --raft-no-forward and verify default strict reject! */
            cluster_stop_node(&cl, old_leader);
            CHECK(cluster_start_node(&cl, old_leader, true, "no-fwd-secret") == 0,
                  "restarted follower with --raft-no-forward");
            /* Wait until it hears from leader */
            for (int w = 0; w < 80; w++) {
                if (raft_node_leader_id(cl.nodes[old_leader].core->raft) == cl.nodes[new_leader].node_id) break;
                sleep_ms(25);
            }
            CHECK(http_req_ex(cl.nodes[old_leader].http_port, "POST", "/v1/dbs/app/execute",
                              "rw-secret", NULL,
                              "{\"sql\":\"INSERT INTO kv VALUES (301, 'no_fwd')\"}", &r) == 0 &&
                  r.status == 503 && strstr(r.body, "\"NOT_LEADER\"") != NULL,
                  "--raft-no-forward follower rejects writes with 503 NOT_LEADER by default");
            http_resp_free(&r);

            /* Explicit X-MVCC-Routing: forward overrides --raft-no-forward! */
            CHECK(http_req_ex(cl.nodes[old_leader].http_port, "POST", "/v1/dbs/app/execute",
                              "rw-secret", "X-MVCC-Routing: forward\r\n",
                              "{\"sql\":\"INSERT INTO kv VALUES (302, 'override_fwd')\"}", &r) == 0 &&
                  r.status == 200 &&
                  resp_header_val(&r, "X-MVCC-Forwarded", fwd_h, sizeof(fwd_h)),
                  "X-MVCC-Routing: forward overrides --raft-no-forward per-request");
            http_resp_free(&r);

            /* Flush post-failover rows to S3 via new leader and verify native S3 count = 6! */
            CHECK(http_req_ex(cl.nodes[new_leader].http_port, "POST", "/v1/dbs/app/checkpoint",
                              "admin-secret", NULL, NULL, &r) == 0 && r.status == 200,
                  "new leader S3 checkpoint flush succeeded");
            http_resp_free(&r);

            char uri_app[512];
            snprintf(uri_app, sizeof(uri_app),
                     "s3://testbucket/cluster/app?endpoint=http://127.0.0.1:%u&region=us-east-1"
                     "&access_key=AKIA&secret_key=SECRET&path_style=1", (unsigned)s3.port);
            sqlite3 *ext_db = NULL;
            int64_t cnt = -1;
            CHECK(sqlite3_open_v2(uri_app, &ext_db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK &&
                  sqlite3_query_i64(ext_db, "SELECT COUNT(*) FROM kv", &cnt) == SQLITE_OK && cnt == 6,
                  "unmodified sqlite3_open_v2 reads all 6 rows (including post-failover writes) from S3");
            if (ext_db) sqlite3_close(ext_db);
        }
    }

cleanup:
    for (int i = 0; i < 3; i++) cluster_stop_node(&cl, i);
    s3_stop(&s3);
    rm_rf(cl.base_dir);

    printf("\nMulti-node daemon Raft E2E suite: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
