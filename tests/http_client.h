/*
 * tests/http_client.h — Minimal HTTP/1.1 client for the daemon tests and
 *                       perf_fuzz (TCP & Unix, keep-alive & fresh sockets).
 *
 * The including file defines the feature macros (_GNU_SOURCE or
 * _DARWIN_C_SOURCE) before its first #include.
 */

#ifndef TESTS_HTTP_CLIENT_H
#define TESTS_HTTP_CLIENT_H

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

typedef struct HttpResp {
    int   status;
    char *headers;
    char *body;
    size_t body_len;
} HttpResp;

static inline void http_resp_free(HttpResp *r) {
    if (!r) return;
    free(r->headers);
    free(r->body);
    memset(r, 0, sizeof(*r));
}

static inline int connect_tcp(uint16_t port) {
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
    /* Headers and body go out in separate writes: without this, Linux stalls every keep-alive
     * request for ~40 ms (Nagle waiting on a delayed ACK). */
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    return fd;
}

static inline int connect_unix(const char *path) {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_un sun;
    memset(&sun, 0, sizeof(sun));
    sun.sun_family = AF_UNIX;
    snprintf(sun.sun_path, sizeof(sun.sun_path), "%s", path);
    if (connect(fd, (struct sockaddr *)&sun, sizeof(sun)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static inline bool write_all(int fd, const void *buf, size_t n) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t sent = 0;
    while (sent < n) {
        ssize_t w = write(fd, p + sent, n - sent);
        if (w > 0) { sent += (size_t)w; continue; }
        if (w < 0 && errno == EINTR) continue;
        return false;
    }
    return true;
}

static inline int read_http_response(int fd, HttpResp *out) {
    memset(out, 0, sizeof(*out));
    size_t cap = 4096, len = 0;
    char *buf = (char *)malloc(cap);
    if (!buf) return -1;
    buf[0] = '\0';

    char *hdr_end = NULL;
    size_t content_len = 0;
    bool have_cl = false;

    for (;;) {
        if (!hdr_end) {
            hdr_end = strstr(buf, "\r\n\r\n");
            if (hdr_end) {
                size_t hlen = (size_t)(hdr_end - buf);
                out->headers = (char *)malloc(hlen + 1);
                memcpy(out->headers, buf, hlen);
                out->headers[hlen] = '\0';
                /* Parse status code */
                const char *sp = strchr(out->headers, ' ');
                out->status = sp ? atoi(sp + 1) : 0;
                /* Parse Content-Length */
                const char *cl = strstr(out->headers, "Content-Length:");
                if (!cl) cl = strstr(out->headers, "content-length:");
                if (cl) {
                    content_len = (size_t)strtoull(cl + 15, NULL, 10);
                    have_cl = true;
                }
                size_t body_start = hlen + 4;
                if (have_cl && len >= body_start + content_len) {
                    out->body = (char *)malloc(content_len + 1);
                    memcpy(out->body, buf + body_start, content_len);
                    out->body[content_len] = '\0';
                    out->body_len = content_len;
                    free(buf);
                    return 0;
                }
            }
        } else if (have_cl) {
            size_t body_start = (size_t)(hdr_end - buf) + 4;
            if (len >= body_start + content_len) {
                out->body = (char *)malloc(content_len + 1);
                memcpy(out->body, buf + body_start, content_len);
                out->body[content_len] = '\0';
                out->body_len = content_len;
                free(buf);
                return 0;
            }
        }

        if (len + 4096 >= cap) {
            cap *= 2;
            char *nb = (char *)realloc(buf, cap);
            if (!nb) { free(buf); return -1; }
            if (hdr_end) hdr_end = nb + (hdr_end - buf);
            buf = nb;
        }
        ssize_t r = read(fd, buf + len, cap - len - 1);
        if (r > 0) {
            len += (size_t)r;
            buf[len] = '\0';
            continue;
        }
        if (r < 0 && errno == EINTR) continue;
        /* EOF */
        if (hdr_end) {
            size_t body_start = (size_t)(hdr_end - buf) + 4;
            size_t blen = len > body_start ? len - body_start : 0;
            out->body = (char *)malloc(blen + 1);
            memcpy(out->body, buf + body_start, blen);
            out->body[blen] = '\0';
            out->body_len = blen;
            free(buf);
            return 0;
        }
        free(buf);
        return -1;
    }
}

static inline int http_req_fd(int fd, const char *method, const char *path,
                       const char *bearer, const char *body, bool keep_alive,
                       HttpResp *out) {
    memset(out, 0, sizeof(*out));
    size_t blen = body ? strlen(body) : 0;
    char req_hdr[2048];
    int hlen = snprintf(req_hdr, sizeof(req_hdr),
        "%s %s HTTP/1.1\r\n"
        "Host: 127.0.0.1\r\n"
        "%s%s%s"
        "Content-Type: application/json\r\n"
        "Content-Length: %zu\r\n"
        "Connection: %s\r\n"
        "\r\n",
        method, path,
        bearer ? "Authorization: Bearer " : "",
        bearer ? bearer : "",
        bearer ? "\r\n" : "",
        blen,
        keep_alive ? "keep-alive" : "close");
    if (hlen < 0) return -1;
    if (!write_all(fd, req_hdr, (size_t)hlen)) return -1;
    if (blen > 0 && !write_all(fd, body, blen)) return -1;
    return read_http_response(fd, out);
}

static inline int http_req(uint16_t port, const char *method, const char *path,
                    const char *bearer, const char *body, HttpResp *out) {
    memset(out, 0, sizeof(*out));
    int fd = connect_tcp(port);
    if (fd < 0) return -1;
    int rc = http_req_fd(fd, method, path, bearer, body, false, out);
    close(fd);
    return rc;
}

static inline int http_req_unix(const char *sock_path, const char *method, const char *path,
                         const char *bearer, const char *body, HttpResp *out) {
    memset(out, 0, sizeof(*out));
    int fd = connect_unix(sock_path);
    if (fd < 0) return -1;
    int rc = http_req_fd(fd, method, path, bearer, body, false, out);
    close(fd);
    return rc;
}

/* Extract JSON string field `"key":"value"` from response body */
static inline bool extract_json_str_field(const char *json, const char *key,
                                   char *out, size_t cap) {
    if (!json || !key) return false;
    char pat[128];
    snprintf(pat, sizeof(pat), "\"%s\":\"", key);
    const char *p = strstr(json, pat);
    if (!p) return false;
    p += strlen(pat);
    const char *q = strchr(p, '"');
    if (!q) return false;
    size_t len = (size_t)(q - p);
    if (len >= cap) return false;
    memcpy(out, p, len);
    out[len] = '\0';
    return true;
}

#endif /* TESTS_HTTP_CLIENT_H */
