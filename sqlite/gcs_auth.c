/*
 * gcs_auth.c — Native Google Cloud Storage OAuth2 Bearer token provider.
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

#include "gcs_auth.h"
#include "obj_http_internal.h"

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
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#define GCS_PROACTIVE_LEAD_NS          (300ULL  * 1000000000ULL)
#define GCS_PROACTIVE_ERR_COOLDOWN_NS  (2000ULL * 1000000ULL)
#define GCS_TOKEN_FILE_TTL_NS          (60ULL   * 1000000000ULL)
#define GCS_TOKEN_FILE_STAT_INTERVAL_NS (1000ULL * 1000000ULL)
#define GCS_ERR_COOLDOWN_NS            (250ULL  * 1000000ULL)
#define GCS_META_CONNECT_MS            1500
#define GCS_META_PROBE_MS              250
#define GCS_HTTP_IO_TIMEOUT_MS         5000
#define GCS_OAUTH_DEFAULT_URL          "https://oauth2.googleapis.com/token"
#define GCS_OAUTH_SCOPE                "https://www.googleapis.com/auth/devstorage.read_write"

/* =========================================================================
 * Helpers: Secure Zero, Time, Case-Insensitive Compare, Growable Buffer
 * ========================================================================= */

void gcs_secure_zero(void *ptr, size_t len) {
    obj_secure_zero(ptr, len);
}

static uint64_t gcs_mono_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int gcs_strcasecmp(const char *a, const char *b) {
    while (*a && *b) {
        int ca = tolower((unsigned char)*a++);
        int cb = tolower((unsigned char)*b++);
        if (ca != cb) return ca - cb;
    }
    return tolower((unsigned char)*a) - tolower((unsigned char)*b);
}

static int gcs_strncasecmp(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        int ca = tolower((unsigned char)a[i]);
        int cb = tolower((unsigned char)b[i]);
        if (ca != cb || ca == 0) return ca - cb;
    }
    return 0;
}

int gcs_auth_parse_mode(const char *s, GcsAuthMode *out_mode) {
    if (!out_mode) return -1;
    if (!s || !s[0] || gcs_strcasecmp(s, "auto") == 0) {
        *out_mode = GCS_AUTH_AUTO;
        return 0;
    }
    if (gcs_strcasecmp(s, "bearer") == 0)     { *out_mode = GCS_AUTH_BEARER;     return 0; }
    if (gcs_strcasecmp(s, "token_file") == 0) { *out_mode = GCS_AUTH_TOKEN_FILE; return 0; }
    if (gcs_strcasecmp(s, "metadata") == 0)   { *out_mode = GCS_AUTH_METADATA;   return 0; }
    if (gcs_strcasecmp(s, "adc") == 0)        { *out_mode = GCS_AUTH_ADC;        return 0; }
    if (gcs_strcasecmp(s, "hmac") == 0)       { *out_mode = GCS_AUTH_HMAC;       return 0; }
    if (gcs_strcasecmp(s, "none") == 0)       { *out_mode = GCS_AUTH_NONE;       return 0; }
    return -1;
}

typedef struct GcsBuf {
    uint8_t *data;
    size_t   len;
    size_t   cap;
} GcsBuf;

static void gcs_buf_init(GcsBuf *b) {
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
}

static void gcs_buf_free_zero(GcsBuf *b) {
    if (b->data) {
        gcs_secure_zero(b->data, b->cap);
        free(b->data);
    }
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
}

static int gcs_buf_reserve(GcsBuf *b, size_t need) {
    if (need <= b->cap) return 0;
    size_t nc = b->cap ? b->cap : 256;
    while (nc < need) {
        if (nc > (SIZE_MAX >> 1)) return -1;
        nc <<= 1;
    }
    uint8_t *nd = (uint8_t *)malloc(nc);
    if (!nd) return -1;
    if (b->data && b->len > 0) {
        memcpy(nd, b->data, b->len);
    }
    if (b->data) {
        gcs_secure_zero(b->data, b->cap);
        free(b->data);
    }
    b->data = nd;
    b->cap = nc;
    return 0;
}

static int gcs_buf_append(GcsBuf *b, const void *src, size_t n) {
    if (n > 16U * 1024U * 1024U) return -1;
    if (gcs_buf_reserve(b, b->len + n + 1) != 0) return -1;
    if (n > 0) memcpy(b->data + b->len, src, n);
    b->len += n;
    b->data[b->len] = '\0';
    return 0;
}

static int gcs_buf_append_str(GcsBuf *b, const char *s) {
    return gcs_buf_append(b, s, strlen(s));
}

static int gcs_buf_append_char(GcsBuf *b, char c) {
    return gcs_buf_append(b, &c, 1);
}

/* =========================================================================
 * Base64url & URL Form Encoding
 * ========================================================================= */

static int gcs_base64url_encode(const uint8_t *in, size_t in_len, GcsBuf *out) {
    static const char tbl[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    size_t i = 0;
    while (i + 3 <= in_len) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8) | (uint32_t)in[i + 2];
        char tmp[4] = {
            tbl[(v >> 18) & 0x3F],
            tbl[(v >> 12) & 0x3F],
            tbl[(v >> 6)  & 0x3F],
            tbl[v         & 0x3F]
        };
        if (gcs_buf_append(out, tmp, 4) != 0) return -1;
        i += 3;
    }
    size_t rem = in_len - i;
    if (rem == 1) {
        uint32_t v = (uint32_t)in[i] << 16;
        char tmp[2] = { tbl[(v >> 18) & 0x3F], tbl[(v >> 12) & 0x3F] };
        if (gcs_buf_append(out, tmp, 2) != 0) return -1;
    } else if (rem == 2) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8);
        char tmp[3] = {
            tbl[(v >> 18) & 0x3F],
            tbl[(v >> 12) & 0x3F],
            tbl[(v >> 6)  & 0x3F]
        };
        if (gcs_buf_append(out, tmp, 3) != 0) return -1;
    }
    return 0;
}

static int gcs_url_form_append(GcsBuf *out, const char *s) {
    static const char hex[] = "0123456789ABCDEF";
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        unsigned char c = *p;
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
            (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~') {
            if (gcs_buf_append_char(out, (char)c) != 0) return -1;
        } else {
            char enc[3] = { '%', hex[(c >> 4) & 0xF], hex[c & 0xF] };
            if (gcs_buf_append(out, enc, 3) != 0) return -1;
        }
    }
    return 0;
}

static int gcs_json_append_escaped(GcsBuf *out, const char *s) {
    static const char hex[] = "0123456789abcdef";
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        unsigned char c = *p;
        switch (c) {
        case '"':  if (gcs_buf_append(out, "\\\"", 2) != 0) return -1; break;
        case '\\': if (gcs_buf_append(out, "\\\\", 2) != 0) return -1; break;
        case '\b': if (gcs_buf_append(out, "\\b", 2)  != 0) return -1; break;
        case '\f': if (gcs_buf_append(out, "\\f", 2)  != 0) return -1; break;
        case '\n': if (gcs_buf_append(out, "\\n", 2)  != 0) return -1; break;
        case '\r': if (gcs_buf_append(out, "\\r", 2)  != 0) return -1; break;
        case '\t': if (gcs_buf_append(out, "\\t", 2)  != 0) return -1; break;
        default:
            if (c < 0x20U) {
                char esc[6] = { '\\', 'u', '0', '0', hex[(c >> 4) & 0xF], hex[c & 0xF] };
                if (gcs_buf_append(out, esc, 6) != 0) return -1;
            } else {
                if (gcs_buf_append_char(out, (char)c) != 0) return -1;
            }
            break;
        }
    }
    return 0;
}

/* =========================================================================
 * Minimal JSON Field Extractor (flat object string & integer values)
 * ========================================================================= */

static int gcs_hex_digit(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Parse a JSON string starting at `*pp` (which points to opening '"') into `out`.
 * Advances `*pp` past the closing '"'. Returns 0 on success, -1 on syntax error. */
static int gcs_json_parse_string(const char **pp, const char *end, GcsBuf *out) {
    const char *p = *pp;
    if (p >= end || *p != '"') return -1;
    p++;
    while (p < end) {
        char c = *p++;
        if (c == '"') {
            *pp = p;
            return 0;
        }
        if (c == '\\') {
            if (p >= end) return -1;
            char esc = *p++;
            switch (esc) {
            case '"':  if (gcs_buf_append_char(out, '"')  != 0) return -1; break;
            case '\\': if (gcs_buf_append_char(out, '\\') != 0) return -1; break;
            case '/':  if (gcs_buf_append_char(out, '/')  != 0) return -1; break;
            case 'b':  if (gcs_buf_append_char(out, '\b') != 0) return -1; break;
            case 'f':  if (gcs_buf_append_char(out, '\f') != 0) return -1; break;
            case 'n':  if (gcs_buf_append_char(out, '\n') != 0) return -1; break;
            case 'r':  if (gcs_buf_append_char(out, '\r') != 0) return -1; break;
            case 't':  if (gcs_buf_append_char(out, '\t') != 0) return -1; break;
            case 'u': {
                if (end - p < 4) return -1;
                int h0 = gcs_hex_digit(p[0]), h1 = gcs_hex_digit(p[1]),
                    h2 = gcs_hex_digit(p[2]), h3 = gcs_hex_digit(p[3]);
                if (h0 < 0 || h1 < 0 || h2 < 0 || h3 < 0) return -1;
                unsigned cp = (unsigned)((h0 << 12) | (h1 << 8) | (h2 << 4) | h3);
                p += 4;
                if (cp < 0x80) {
                    if (gcs_buf_append_char(out, (char)cp) != 0) return -1;
                } else if (cp < 0x800) {
                    uint8_t u[2] = { (uint8_t)(0xC0 | (cp >> 6)), (uint8_t)(0x80 | (cp & 0x3F)) };
                    if (gcs_buf_append(out, u, 2) != 0) return -1;
                } else {
                    uint8_t u[3] = {
                        (uint8_t)(0xE0 | (cp >> 12)),
                        (uint8_t)(0x80 | ((cp >> 6) & 0x3F)),
                        (uint8_t)(0x80 | (cp & 0x3F))
                    };
                    if (gcs_buf_append(out, u, 3) != 0) return -1;
                }
                break;
            }
            default:
                return -1;
            }
        } else {
            if (gcs_buf_append_char(out, c) != 0) return -1;
        }
    }
    return -1;
}

static void gcs_json_skip_ws(const char **pp, const char *end) {
    while (*pp < end && (**pp == ' ' || **pp == '\t' || **pp == '\r' || **pp == '\n')) {
        (*pp)++;
    }
}

static int gcs_json_skip_value(const char **pp, const char *end, int depth) {
    if (depth > 32) return -1;
    gcs_json_skip_ws(pp, end);
    if (*pp >= end) return -1;
    char c = **pp;
    if (c == '"') {
        GcsBuf tmp;
        gcs_buf_init(&tmp);
        int rc = gcs_json_parse_string(pp, end, &tmp);
        gcs_buf_free_zero(&tmp);
        return rc;
    }
    if (c == '{' || c == '[') {
        char close_ch = (c == '{') ? '}' : ']';
        (*pp)++;
        gcs_json_skip_ws(pp, end);
        if (*pp < end && **pp == close_ch) { (*pp)++; return 0; }
        for (;;) {
            if (c == '{') {
                gcs_json_skip_ws(pp, end);
                if (*pp >= end || **pp != '"') return -1;
                GcsBuf ktmp;
                gcs_buf_init(&ktmp);
                int krc = gcs_json_parse_string(pp, end, &ktmp);
                gcs_buf_free_zero(&ktmp);
                if (krc != 0) return -1;
                gcs_json_skip_ws(pp, end);
                if (*pp >= end || **pp != ':') return -1;
                (*pp)++;
            }
            if (gcs_json_skip_value(pp, end, depth + 1) != 0) return -1;
            gcs_json_skip_ws(pp, end);
            if (*pp >= end) return -1;
            if (**pp == ',') { (*pp)++; continue; }
            if (**pp == close_ch) { (*pp)++; return 0; }
            return -1;
        }
    }
    /* Number, true, false, null */
    while (*pp < end && **pp != ',' && **pp != '}' && **pp != ']' &&
           **pp != ' ' && **pp != '\t' && **pp != '\r' && **pp != '\n') {
        (*pp)++;
    }
    return 0;
}

/* Extract top-level JSON string field `key` into `out` (appends). Returns 0 if found, -1 otherwise. */
static int gcs_json_get_string(const char *json, size_t len, const char *key, GcsBuf *out) {
    const char *p = json;
    const char *end = json + len;
    gcs_json_skip_ws(&p, end);
    if (p >= end || *p != '{') return -1;
    p++;
    gcs_json_skip_ws(&p, end);
    if (p < end && *p == '}') return -1;

    while (p < end) {
        gcs_json_skip_ws(&p, end);
        if (p >= end || *p != '"') return -1;
        GcsBuf kbuf;
        gcs_buf_init(&kbuf);
        if (gcs_json_parse_string(&p, end, &kbuf) != 0) {
            gcs_buf_free_zero(&kbuf);
            return -1;
        }
        int match = (kbuf.data && strcmp((const char *)kbuf.data, key) == 0);
        gcs_buf_free_zero(&kbuf);

        gcs_json_skip_ws(&p, end);
        if (p >= end || *p != ':') return -1;
        p++;
        gcs_json_skip_ws(&p, end);

        if (match) {
            if (p >= end || *p != '"') return -1;
            return gcs_json_parse_string(&p, end, out);
        }
        if (gcs_json_skip_value(&p, end, 0) != 0) return -1;
        gcs_json_skip_ws(&p, end);
        if (p >= end) return -1;
        if (*p == ',') { p++; continue; }
        if (*p == '}') break;
        return -1;
    }
    return -1;
}

/* Extract top-level JSON unsigned integer field `key`. Returns 0 if found, -1 otherwise. */
static int gcs_json_get_u64(const char *json, size_t len, const char *key, uint64_t *out) {
    const char *p = json;
    const char *end = json + len;
    gcs_json_skip_ws(&p, end);
    if (p >= end || *p != '{') return -1;
    p++;
    gcs_json_skip_ws(&p, end);
    if (p < end && *p == '}') return -1;

    while (p < end) {
        gcs_json_skip_ws(&p, end);
        if (p >= end || *p != '"') return -1;
        GcsBuf kbuf;
        gcs_buf_init(&kbuf);
        if (gcs_json_parse_string(&p, end, &kbuf) != 0) {
            gcs_buf_free_zero(&kbuf);
            return -1;
        }
        int match = (kbuf.data && strcmp((const char *)kbuf.data, key) == 0);
        gcs_buf_free_zero(&kbuf);

        gcs_json_skip_ws(&p, end);
        if (p >= end || *p != ':') return -1;
        p++;
        gcs_json_skip_ws(&p, end);

        if (match) {
            if (p >= end || *p < '0' || *p > '9') return -1;
            uint64_t v = 0;
            while (p < end && *p >= '0' && *p <= '9') {
                uint64_t d = (uint64_t)(*p - '0');
                if (v > (UINT64_MAX - d) / 10ULL) return -1;
                v = v * 10ULL + d;
                p++;
            }
            *out = v;
            return 0;
        }
        if (gcs_json_skip_value(&p, end, 0) != 0) return -1;
        gcs_json_skip_ws(&p, end);
        if (p >= end) return -1;
        if (*p == ',') { p++; continue; }
        if (*p == '}') break;
        return -1;
    }
    return -1;
}

/* =========================================================================
 * Tiny POSIX HTTP/1.1 + Optional dlopen(libcurl) HTTPS Client for Auth Calls
 * ========================================================================= */

typedef struct GcsParsedUrl {
    int  is_https;
    char host[256];
    int  port;
    char path[1024];
} GcsParsedUrl;

static int gcs_parse_url(const char *url, GcsParsedUrl *out) {
    memset(out, 0, sizeof(*out));
    const char *p = url;
    if (gcs_strncasecmp(p, "https://", 8) == 0) {
        out->is_https = 1;
        out->port = 443;
        p += 8;
    } else if (gcs_strncasecmp(p, "http://", 7) == 0) {
        out->is_https = 0;
        out->port = 80;
        p += 7;
    } else {
        return -1;
    }

    const char *host_start = p;
    const char *host_end = NULL;
    if (*p == '[') {
        host_start = ++p;
        host_end = strchr(p, ']');
        if (!host_end) return -1;
        p = host_end + 1;
    } else {
        while (*p && *p != ':' && *p != '/') p++;
        host_end = p;
    }
    size_t hlen = (size_t)(host_end - host_start);
    if (hlen == 0 || hlen >= sizeof(out->host)) return -1;
    for (size_t i = 0; i < hlen; i++) {
        unsigned char ch = (unsigned char)host_start[i];
        if (ch < 0x21U || ch == 0x7FU) return -1;
    }
    memcpy(out->host, host_start, hlen);
    out->host[hlen] = '\0';

    if (*p == ':') {
        p++;
        long port = 0;
        if (!isdigit((unsigned char)*p)) return -1;
        while (isdigit((unsigned char)*p)) {
            port = port * 10 + (*p - '0');
            if (port > 65535) return -1;
            p++;
        }
        if (port <= 0) return -1;
        out->port = (int)port;
    }
    if (*p == '/') {
        size_t plen = strlen(p);
        if (plen >= sizeof(out->path)) return -1;
        for (size_t i = 0; i < plen; i++) {
            unsigned char ch = (unsigned char)p[i];
            if (ch < 0x21U || ch == 0x7FU) return -1;
        }
        memcpy(out->path, p, plen + 1);
    } else if (*p == '\0') {
        strcpy(out->path, "/");
    } else {
        return -1;
    }
    return 0;
}

static int gcs_set_nonblock(int fd) {
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl < 0) return -1;
    return fcntl(fd, F_SETFL, fl | O_NONBLOCK);
}

/* Poll `fd` for `events` until `deadline_ns`, aborting immediately if `stop_fd` becomes readable.
 * Returns 1 if `fd` is ready, 0 on timeout, -1 on error or cancellation. */
static int gcs_poll_until(int fd, short events, int stop_fd, uint64_t deadline_ns) {
    for (;;) {
        uint64_t now = gcs_mono_ns();
        if (now >= deadline_ns) return 0;
        uint64_t rem_ns = deadline_ns - now;
        int rem_ms = (int)((rem_ns + 999999ULL) / 1000000ULL);
        if (rem_ms < 1) rem_ms = 1;
        struct pollfd pfds[2];
        nfds_t nfds = 1;
        pfds[0].fd = fd;
        pfds[0].events = events;
        pfds[0].revents = 0;
        if (stop_fd >= 0) {
            pfds[1].fd = stop_fd;
            pfds[1].events = POLLIN;
            pfds[1].revents = 0;
            nfds = 2;
        }
        int prc = poll(pfds, nfds, rem_ms);
        if (prc < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (prc == 0) continue;
        if (stop_fd >= 0 && (pfds[1].revents & (POLLIN | POLLHUP | POLLERR))) {
            return -1;
        }
        if (pfds[0].revents != 0) return 1;
    }
}

static int gcs_http_posix_request(const GcsParsedUrl *u,
                                  const char *method,
                                  const char *extra_headers,
                                  const char *body, size_t body_len,
                                  int connect_timeout_ms,
                                  int stop_fd,
                                  const atomic_int *stop_flag,
                                  long *out_status,
                                  GcsBuf *out_body) {
    if (stop_flag && atomic_load_explicit(stop_flag, memory_order_acquire)) {
        return -1;
    }
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%d", u->port);

    struct addrinfo *res = NULL;
    if (getaddrinfo(u->host, port_str, &hints, &res) != 0 || !res) {
        return -1;
    }

    int fd = -1;
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        if (stop_flag && atomic_load_explicit(stop_flag, memory_order_acquire)) {
            break;
        }
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) continue;
        (void)fcntl(fd, F_SETFD, FD_CLOEXEC);
        if (gcs_set_nonblock(fd) != 0) { close(fd); fd = -1; continue; }
        int one = 1;
        (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
#if defined(SO_NOSIGPIPE)
        (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
        int rc = connect(fd, ai->ai_addr, ai->ai_addrlen);
        if (rc == 0) break;
        if (errno == EINPROGRESS) {
            uint64_t conn_deadline = gcs_mono_ns() + (uint64_t)connect_timeout_ms * 1000000ULL;
            int prc = gcs_poll_until(fd, POLLOUT, stop_fd, conn_deadline);
            if (prc > 0) {
                int so_err = 0;
                socklen_t slen = sizeof(so_err);
                if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) == 0 && so_err == 0) {
                    break;
                }
            } else if (prc < 0 && stop_flag &&
                       atomic_load_explicit(stop_flag, memory_order_acquire)) {
                close(fd);
                fd = -1;
                break;
            }
        }
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    if (fd < 0) return -1;

    GcsBuf req;
    gcs_buf_init(&req);
    int err = 0;
    err |= gcs_buf_append_str(&req, method);
    err |= gcs_buf_append_char(&req, ' ');
    err |= gcs_buf_append_str(&req, u->path);
    err |= gcs_buf_append_str(&req, " HTTP/1.1\r\nHost: ");
    if (strchr(u->host, ':')) {
        err |= gcs_buf_append_char(&req, '[');
        err |= gcs_buf_append_str(&req, u->host);
        err |= gcs_buf_append_char(&req, ']');
    } else {
        err |= gcs_buf_append_str(&req, u->host);
    }
    if (u->port != 80) {
        char pbuf[16];
        snprintf(pbuf, sizeof(pbuf), ":%d", u->port);
        err |= gcs_buf_append_str(&req, pbuf);
    }
    err |= gcs_buf_append_str(&req, "\r\nConnection: close\r\n");
    if (extra_headers && extra_headers[0]) {
        err |= gcs_buf_append_str(&req, extra_headers);
    }
    if (body && body_len > 0) {
        char clbuf[64];
        snprintf(clbuf, sizeof(clbuf), "Content-Length: %zu\r\n", body_len);
        err |= gcs_buf_append_str(&req, clbuf);
    }
    err |= gcs_buf_append_str(&req, "\r\n");
    if (body && body_len > 0) {
        err |= gcs_buf_append(&req, body, body_len);
    }
    if (err != 0) {
        gcs_buf_free_zero(&req);
        close(fd);
        return -1;
    }

    uint64_t deadline = gcs_mono_ns() + (uint64_t)GCS_HTTP_IO_TIMEOUT_MS * 1000000ULL;
    size_t sent = 0;
    while (sent < req.len) {
        int prc = gcs_poll_until(fd, POLLOUT, stop_fd, deadline);
        if (prc <= 0) {
            gcs_buf_free_zero(&req);
            close(fd);
            return -1;
        }
        int sflags = 0;
#if defined(MSG_NOSIGNAL)
        sflags |= MSG_NOSIGNAL;
#endif
        ssize_t n = send(fd, req.data + sent, req.len - sent, sflags);
        if (n > 0) sent += (size_t)n;
        else if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
        else { gcs_buf_free_zero(&req); close(fd); return -1; }
    }
    gcs_buf_free_zero(&req);

    S3HttpRespParser *parser = bedrock_s3_http_resp_new();
    if (!parser) {
        close(fd);
        return -1;
    }

    uint8_t rbuf[4096];
    size_t total_recv = 0;
    int done = 0;
    int parse_err = 0;
    for (;;) {
        int prc = gcs_poll_until(fd, POLLIN, stop_fd, deadline);
        if (prc <= 0) { parse_err = 1; break; }
        ssize_t n = recv(fd, rbuf, sizeof(rbuf), 0);
        if (n > 0) {
            total_recv += (size_t)n;
            if (total_recv > 256U * 1024U) {
                parse_err = 1;
                break;
            }
            int32_t frc = bedrock_s3_http_resp_feed(parser, rbuf, (uint64_t)n);
            if (frc > 0) {
                done = 1;
                break;
            }
            if (frc < 0) {
                parse_err = 1;
                break;
            }
        } else if (n == 0) {
            if (bedrock_s3_http_resp_eof_complete(parser)) {
                done = 1;
            } else {
                parse_err = 1;
            }
            break;
        } else {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            parse_err = 1;
            break;
        }
    }
    gcs_secure_zero(rbuf, sizeof(rbuf));
    close(fd);

    if (parse_err || !done) {
        bedrock_s3_http_resp_free(parser);
        return -1;
    }

    *out_status = (long)bedrock_s3_http_resp_status(parser);
    uint64_t blen = bedrock_s3_http_resp_body_len(parser);
    if (blen > 256U * 1024U) {
        bedrock_s3_http_resp_free(parser);
        return -1;
    }
    if (blen > 0) {
        if (gcs_buf_reserve(out_body, out_body->len + (size_t)blen + 1U) != 0) {
            bedrock_s3_http_resp_free(parser);
            return -1;
        }
        uint64_t copied = bedrock_s3_http_resp_copy_body(parser, out_body->data + out_body->len, blen);
        out_body->len += (size_t)copied;
        out_body->data[out_body->len] = '\0';
    }
    bedrock_s3_http_resp_free(parser);
    return 0;
}

static int gcs_dlsym_fn(void *h, const char *name, void *out, size_t sz) {
    void *sym = dlsym(h, name);
    if (!sym) return -1;
    memcpy(out, &sym, sz);
    return 0;
}

static size_t gcs_curl_easy_write_cb(char *ptr, size_t size, size_t nmemb, void *userdata) {
    GcsBuf *b = (GcsBuf *)userdata;
    size_t total = size * nmemb;
    if (b->len + total > 256U * 1024U) return 0;
    if (gcs_buf_append(b, ptr, total) != 0) return 0;
    return total;
}

static int gcs_curl_xferinfo_cb(void *clientp, int64_t dltotal, int64_t dlnow,
                                int64_t ultotal, int64_t ulnow) {
    (void)dltotal; (void)dlnow; (void)ultotal; (void)ulnow;
    const atomic_int *sf = (const atomic_int *)clientp;
    return (sf && atomic_load_explicit(sf, memory_order_acquire)) ? 1 : 0;
}

static int gcs_http_curl_request(const char *url,
                                 const char *method,
                                 const char *header1,
                                 const char *body, size_t body_len,
                                 long connect_timeout_ms,
                                 const atomic_int *stop_flag,
                                 long *out_status,
                                 GcsBuf *out_body) {
    if (stop_flag && atomic_load_explicit(stop_flag, memory_order_acquire)) {
        return -1;
    }
    const ObjCurlApi *curl = obj_curl_load();
    if (!curl || !curl->easy_perform) return -1;
    void *easy = curl->easy_init();
    if (!easy) return -1;

    void *hdrs = NULL;
    if (header1 && header1[0]) {
        void *nh = curl->slist_append(hdrs, header1);
        if (!nh) {
            curl->easy_cleanup(easy);
            return -1;
        }
        hdrs = nh;
    }
    if (strcmp(method, "POST") == 0) {
        void *nh = curl->slist_append(hdrs, "Expect:");
        if (!nh) {
            if (hdrs) curl->slist_free_all(hdrs);
            curl->easy_cleanup(easy);
            return -1;
        }
        hdrs = nh;
    }

    curl->easy_setopt(easy, OBJ_CURLOPT_URL, url);
    curl->easy_setopt(easy, OBJ_CURLOPT_WRITEFUNCTION, gcs_curl_easy_write_cb);
    curl->easy_setopt(easy, OBJ_CURLOPT_WRITEDATA, out_body);
    curl->easy_setopt(easy, OBJ_CURLOPT_NOSIGNAL, 1L);
    curl->easy_setopt(easy, OBJ_CURLOPT_CONNECTTIMEOUT_MS, connect_timeout_ms);
    curl->easy_setopt(easy, OBJ_CURLOPT_TIMEOUT, 15L);
    if (stop_flag) {
        curl->easy_setopt(easy, OBJ_CURLOPT_NOPROGRESS, 0L);
        curl->easy_setopt(easy, OBJ_CURLOPT_XFERINFOFUNCTION, gcs_curl_xferinfo_cb);
        curl->easy_setopt(easy, OBJ_CURLOPT_XFERINFODATA, (void *)stop_flag);
    }
    if (hdrs) {
        curl->easy_setopt(easy, OBJ_CURLOPT_HTTPHEADER, hdrs);
    }
    if (strcmp(method, "POST") == 0) {
        curl->easy_setopt(easy, OBJ_CURLOPT_POST, 1L);
        curl->easy_setopt(easy, OBJ_CURLOPT_POSTFIELDS, body ? body : "");
        curl->easy_setopt(easy, OBJ_CURLOPT_POSTFIELDSIZE, (long)body_len);
    }

    int rc = curl->easy_perform(easy);
    long code = 0;
    if (rc == 0) {
        curl->easy_getinfo(easy, OBJ_CURLINFO_RESPONSE_CODE, &code);
    }
    if (hdrs) curl->slist_free_all(hdrs);
    curl->easy_cleanup(easy);
    if (rc != 0) return -1;
    *out_status = code;
    return 0;
}

static int gcs_http_request(const char *url,
                            const char *method,
                            const char *single_header_no_crlf,
                            const char *body, size_t body_len,
                            int connect_timeout_ms,
                            int stop_fd,
                            const atomic_int *stop_flag,
                            long *out_status,
                            GcsBuf *out_body) {
    GcsParsedUrl pu;
    if (gcs_parse_url(url, &pu) != 0) return -1;
    if (!pu.is_https) {
        char hbuf[512];
        hbuf[0] = '\0';
        if (single_header_no_crlf && single_header_no_crlf[0]) {
            snprintf(hbuf, sizeof(hbuf), "%s\r\n", single_header_no_crlf);
        }
        return gcs_http_posix_request(&pu, method, hbuf, body, body_len,
                                      connect_timeout_ms, stop_fd, stop_flag,
                                      out_status, out_body);
    }
    return gcs_http_curl_request(url, method, single_header_no_crlf, body, body_len,
                                 (long)connect_timeout_ms, stop_flag, out_status, out_body);
}

/* =========================================================================
 * Optional dlopen(libcrypto) RSA-SHA256 Signer for Service Account JWTs
 * ========================================================================= */

typedef struct GcsCryptoApi {
    void *dl;
    int   loaded;
    void *(*BIO_new_mem_buf)(const void *buf, int len);
    int   (*BIO_free)(void *a);
    void *(*PEM_read_bio_PrivateKey)(void *bp, void **x,
                                     int (*cb)(char *, int, int, void *), void *u);
    void  (*EVP_PKEY_free)(void *pkey);
    void *(*EVP_MD_CTX_new)(void);
    void  (*EVP_MD_CTX_free)(void *ctx);
    const void *(*EVP_sha256)(void);
    int   (*EVP_DigestSignInit)(void *ctx, void **pctx, const void *type, void *e, void *pkey);
    int   (*EVP_DigestSignUpdate)(void *ctx, const void *d, size_t cnt);
    int   (*EVP_DigestSignFinal)(void *ctx, unsigned char *sigret, size_t *siglen);
} GcsCryptoApi;

static pthread_once_t g_gcs_crypto_once = PTHREAD_ONCE_INIT;
static GcsCryptoApi   g_gcs_crypto_api;

static void gcs_crypto_load_once(void) {
    memset(&g_gcs_crypto_api, 0, sizeof(g_gcs_crypto_api));
#if defined(__APPLE__)
    /* Never dlopen unversioned "libcrypto.dylib" on macOS: Apple's dyld aborts with SIGABRT. */
    const char *cands[] = {
        "/opt/homebrew/opt/openssl@3/lib/libcrypto.3.dylib",
        "/usr/local/opt/openssl@3/lib/libcrypto.3.dylib",
        "libcrypto.3.dylib",
        "/usr/lib/libcrypto.46.dylib",
        "/usr/lib/libcrypto.44.dylib",
        NULL
    };
#else
    const char *cands[] = { "libcrypto.so.3", "libcrypto.so.4", "libcrypto.so.1.1", "libcrypto.so", NULL };
#endif
    for (int i = 0; cands[i]; i++) {
        void *h = dlopen(cands[i], RTLD_LAZY | RTLD_LOCAL);
        if (!h) continue;

        GcsCryptoApi tmp;
        memset(&tmp, 0, sizeof(tmp));
        int err = 0;
        err |= gcs_dlsym_fn(h, "BIO_new_mem_buf", &tmp.BIO_new_mem_buf, sizeof(tmp.BIO_new_mem_buf));
        err |= gcs_dlsym_fn(h, "BIO_free", &tmp.BIO_free, sizeof(tmp.BIO_free));
        err |= gcs_dlsym_fn(h, "PEM_read_bio_PrivateKey", &tmp.PEM_read_bio_PrivateKey, sizeof(tmp.PEM_read_bio_PrivateKey));
        err |= gcs_dlsym_fn(h, "EVP_PKEY_free", &tmp.EVP_PKEY_free, sizeof(tmp.EVP_PKEY_free));
        err |= gcs_dlsym_fn(h, "EVP_MD_CTX_new", &tmp.EVP_MD_CTX_new, sizeof(tmp.EVP_MD_CTX_new));
        err |= gcs_dlsym_fn(h, "EVP_MD_CTX_free", &tmp.EVP_MD_CTX_free, sizeof(tmp.EVP_MD_CTX_free));
        err |= gcs_dlsym_fn(h, "EVP_sha256", &tmp.EVP_sha256, sizeof(tmp.EVP_sha256));
        err |= gcs_dlsym_fn(h, "EVP_DigestSignInit", &tmp.EVP_DigestSignInit, sizeof(tmp.EVP_DigestSignInit));
        /* OpenSSL 3 exports EVP_DigestSignUpdate; OpenSSL 1.1.1 & LibreSSL alias it to EVP_DigestUpdate. */
        if (gcs_dlsym_fn(h, "EVP_DigestSignUpdate", &tmp.EVP_DigestSignUpdate, sizeof(tmp.EVP_DigestSignUpdate)) != 0) {
            err |= gcs_dlsym_fn(h, "EVP_DigestUpdate", &tmp.EVP_DigestSignUpdate, sizeof(tmp.EVP_DigestSignUpdate));
        }
        err |= gcs_dlsym_fn(h, "EVP_DigestSignFinal", &tmp.EVP_DigestSignFinal, sizeof(tmp.EVP_DigestSignFinal));
        if (err == 0) {
            tmp.dl = h;
            tmp.loaded = 1;
            g_gcs_crypto_api = tmp;
            return;
        }
        dlclose(h);
    }
}

static int gcs_pem_no_pass_cb(char *buf, int size, int rwflag, void *u) {
    (void)buf; (void)size; (void)rwflag; (void)u;
    return 0;
}

static int gcs_rs256_sign(const char *pem_key, size_t pem_len,
                          const uint8_t *msg, size_t msg_len,
                          GcsBuf *sig_out) {
    pthread_once(&g_gcs_crypto_once, gcs_crypto_load_once);
    if (!g_gcs_crypto_api.loaded) return -1;

    void *bio = g_gcs_crypto_api.BIO_new_mem_buf(pem_key, (int)pem_len);
    if (!bio) return -1;
    void *pkey = g_gcs_crypto_api.PEM_read_bio_PrivateKey(bio, NULL, gcs_pem_no_pass_cb, NULL);
    g_gcs_crypto_api.BIO_free(bio);
    if (!pkey) return -1;

    void *mctx = g_gcs_crypto_api.EVP_MD_CTX_new();
    if (!mctx) {
        g_gcs_crypto_api.EVP_PKEY_free(pkey);
        return -1;
    }

    int ok = 0;
    size_t sig_len = 0;
    if (g_gcs_crypto_api.EVP_DigestSignInit(mctx, NULL, g_gcs_crypto_api.EVP_sha256(), NULL, pkey) == 1 &&
        g_gcs_crypto_api.EVP_DigestSignUpdate(mctx, msg, msg_len) == 1 &&
        g_gcs_crypto_api.EVP_DigestSignFinal(mctx, NULL, &sig_len) == 1 &&
        sig_len > 0 && sig_len <= 4096) {
        uint8_t *sig = (uint8_t *)malloc(sig_len);
        if (sig) {
            if (g_gcs_crypto_api.EVP_DigestSignFinal(mctx, sig, &sig_len) == 1) {
                if (gcs_buf_append(sig_out, sig, sig_len) == 0) {
                    ok = 1;
                }
            }
            gcs_secure_zero(sig, sig_len);
            free(sig);
        }
    }

    g_gcs_crypto_api.EVP_MD_CTX_free(mctx);
    g_gcs_crypto_api.EVP_PKEY_free(pkey);
    return ok ? 0 : -1;
}

/* =========================================================================
 * File Reading Helper
 * ========================================================================= */

static int gcs_read_entire_file(const char *path, size_t max_bytes, GcsBuf *out, struct stat *out_st) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0) {
        close(fd);
        return -1;
    }
    if (out_st) *out_st = st;
    if (!S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }
    uint8_t buf[4096];
    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n > 0) {
            if (out->len + (size_t)n > max_bytes) {
                gcs_secure_zero(buf, sizeof(buf));
                close(fd);
                return -1;
            }
            if (gcs_buf_append(out, buf, (size_t)n) != 0) {
                gcs_secure_zero(buf, sizeof(buf));
                close(fd);
                return -1;
            }
        } else if (n == 0) {
            break;
        } else {
            if (errno == EINTR) continue;
            gcs_secure_zero(buf, sizeof(buf));
            close(fd);
            return -1;
        }
    }
    gcs_secure_zero(buf, sizeof(buf));
    close(fd);
    return 0;
}

/* =========================================================================
 * ADC Credentials Parsed State
 * ========================================================================= */

typedef enum GcsAdcKind {
    GCS_ADC_NONE = 0,
    GCS_ADC_AUTHORIZED_USER = 1,
    GCS_ADC_SERVICE_ACCOUNT = 2
} GcsAdcKind;

typedef struct GcsAdcCreds {
    GcsAdcKind kind;
    char       token_uri[512];
    /* authorized_user */
    char      *client_id;
    char      *client_secret;
    char      *refresh_token;
    /* service_account */
    char      *client_email;
    char      *private_key;
    size_t     private_key_len;
} GcsAdcCreds;

static void gcs_adc_free(GcsAdcCreds *a) {
    if (a->client_id)     { gcs_secure_zero(a->client_id, strlen(a->client_id)); free(a->client_id); }
    if (a->client_secret) { gcs_secure_zero(a->client_secret, strlen(a->client_secret)); free(a->client_secret); }
    if (a->refresh_token) { gcs_secure_zero(a->refresh_token, strlen(a->refresh_token)); free(a->refresh_token); }
    if (a->client_email)  { gcs_secure_zero(a->client_email, strlen(a->client_email)); free(a->client_email); }
    if (a->private_key)   { gcs_secure_zero(a->private_key, a->private_key_len); free(a->private_key); }
    memset(a, 0, sizeof(*a));
}

static char *gcs_buf_steal_cstr(GcsBuf *b) {
    if (!b->data || b->len == 0) {
        gcs_buf_free_zero(b);
        return NULL;
    }
    char *s = (char *)malloc(b->len + 1);
    if (s) {
        memcpy(s, b->data, b->len);
        s[b->len] = '\0';
    }
    gcs_buf_free_zero(b);
    return s;
}

static int gcs_adc_load(const char *path, GcsAdcCreds *out) {
    memset(out, 0, sizeof(*out));
    if (!path || !path[0]) return -1;

    GcsBuf raw;
    gcs_buf_init(&raw);
    if (gcs_read_entire_file(path, 256U * 1024U, &raw, NULL) != 0 || !raw.data || raw.len == 0) {
        gcs_buf_free_zero(&raw);
        return -1;
    }

    const char *js = (const char *)raw.data;
    size_t jlen = raw.len;

    GcsBuf type_b, uri_b;
    gcs_buf_init(&type_b);
    gcs_buf_init(&uri_b);
    if (gcs_json_get_string(js, jlen, "type", &type_b) != 0 || !type_b.data) {
        gcs_buf_free_zero(&type_b);
        gcs_buf_free_zero(&raw);
        return -1;
    }

    if (gcs_json_get_string(js, jlen, "token_uri", &uri_b) == 0 && uri_b.data && uri_b.len > 0) {
        if (uri_b.len >= sizeof(out->token_uri) ||
            obj_str_has_ctrl((const char *)uri_b.data, uri_b.len)) {
            gcs_buf_free_zero(&uri_b);
            gcs_buf_free_zero(&type_b);
            gcs_buf_free_zero(&raw);
            return -1;
        }
        memcpy(out->token_uri, uri_b.data, uri_b.len + 1);
    } else {
        snprintf(out->token_uri, sizeof(out->token_uri), "%s", GCS_OAUTH_DEFAULT_URL);
    }
    gcs_buf_free_zero(&uri_b);

    {
        GcsParsedUrl pu_chk;
        if (gcs_parse_url(out->token_uri, &pu_chk) != 0) {
            gcs_buf_free_zero(&type_b);
            gcs_buf_free_zero(&raw);
            return -1;
        }
    }

    int ok = 0;
    if (strcmp((const char *)type_b.data, "authorized_user") == 0) {
        GcsBuf cid, csec, rtok;
        gcs_buf_init(&cid); gcs_buf_init(&csec); gcs_buf_init(&rtok);
        if (gcs_json_get_string(js, jlen, "client_id", &cid) == 0 &&
            gcs_json_get_string(js, jlen, "client_secret", &csec) == 0 &&
            gcs_json_get_string(js, jlen, "refresh_token", &rtok) == 0) {
            out->kind = GCS_ADC_AUTHORIZED_USER;
            out->client_id = gcs_buf_steal_cstr(&cid);
            out->client_secret = gcs_buf_steal_cstr(&csec);
            out->refresh_token = gcs_buf_steal_cstr(&rtok);
            ok = (out->client_id && out->client_secret && out->refresh_token);
        } else {
            gcs_buf_free_zero(&cid);
            gcs_buf_free_zero(&csec);
            gcs_buf_free_zero(&rtok);
        }
    } else if (strcmp((const char *)type_b.data, "service_account") == 0) {
        GcsBuf email, pkey;
        gcs_buf_init(&email); gcs_buf_init(&pkey);
        if (gcs_json_get_string(js, jlen, "client_email", &email) == 0 &&
            gcs_json_get_string(js, jlen, "private_key", &pkey) == 0 &&
            email.data && email.len > 0 &&
            !obj_str_has_ctrl((const char *)email.data, email.len)) {
            out->kind = GCS_ADC_SERVICE_ACCOUNT;
            out->client_email = gcs_buf_steal_cstr(&email);
            out->private_key_len = pkey.len;
            out->private_key = gcs_buf_steal_cstr(&pkey);
            ok = (out->client_email && out->private_key && out->private_key_len > 0);
        } else {
            gcs_buf_free_zero(&email);
            gcs_buf_free_zero(&pkey);
        }
    }

    gcs_buf_free_zero(&type_b);
    gcs_buf_free_zero(&raw);
    if (!ok) {
        gcs_adc_free(out);
        return -1;
    }
    return 0;
}

/* =========================================================================
 * Concrete Token Fetchers (run on helper thread or during init probe)
 * ========================================================================= */

static int gcs_parse_oauth_token_json(const char *json, size_t len,
                                      char *out_tok, size_t out_cap,
                                      size_t *out_len, uint64_t *out_expires_in) {
    GcsBuf tbuf;
    gcs_buf_init(&tbuf);
    if (gcs_json_get_string(json, len, "access_token", &tbuf) != 0 ||
        !tbuf.data || tbuf.len == 0 || tbuf.len >= out_cap ||
        obj_str_has_ctrl((const char *)tbuf.data, tbuf.len)) {
        gcs_buf_free_zero(&tbuf);
        return -1;
    }
    memcpy(out_tok, tbuf.data, tbuf.len);
    out_tok[tbuf.len] = '\0';
    *out_len = tbuf.len;
    gcs_buf_free_zero(&tbuf);

    uint64_t exp_in = 3600;
    (void)gcs_json_get_u64(json, len, "expires_in", &exp_in);
    if (exp_in == 0) exp_in = 60;
    *out_expires_in = exp_in;
    return 0;
}

static int gcs_fetch_metadata_token(const char *metadata_host,
                                    int connect_timeout_ms,
                                    int stop_fd,
                                    const atomic_int *stop_flag,
                                    char *out_tok, size_t out_cap,
                                    size_t *out_len, uint64_t *out_expires_in) {
    char url[512];
    const char *host = (metadata_host && metadata_host[0]) ? metadata_host : "metadata.google.internal";
    size_t hlen = strlen(host);
    while (hlen > 0 && host[hlen - 1] == '/') hlen--;
    if (hlen == 0) return -1;
    int un;
    if (gcs_strncasecmp(host, "http://", 7) == 0 || gcs_strncasecmp(host, "https://", 8) == 0) {
        un = snprintf(url, sizeof(url), "%.*s/computeMetadata/v1/instance/service-accounts/default/token",
                      (int)hlen, host);
    } else {
        un = snprintf(url, sizeof(url), "http://%.*s/computeMetadata/v1/instance/service-accounts/default/token",
                      (int)hlen, host);
    }
    if (un <= 0 || (size_t)un >= sizeof(url)) return -1;

    long status = 0;
    GcsBuf body;
    gcs_buf_init(&body);
    int rc = gcs_http_request(url, "GET", "Metadata-Flavor: Google", NULL, 0,
                              connect_timeout_ms, stop_fd, stop_flag, &status, &body);
    if (rc != 0 || status != 200 || !body.data || body.len == 0) {
        gcs_buf_free_zero(&body);
        return -1;
    }
    int prc = gcs_parse_oauth_token_json((const char *)body.data, body.len,
                                         out_tok, out_cap, out_len, out_expires_in);
    gcs_buf_free_zero(&body);
    return prc;
}

static int gcs_fetch_adc_token(const GcsAdcCreds *adc,
                               int stop_fd,
                               const atomic_int *stop_flag,
                               char *out_tok, size_t out_cap,
                               size_t *out_len, uint64_t *out_expires_in) {
    GcsBuf form;
    gcs_buf_init(&form);

    if (adc->kind == GCS_ADC_AUTHORIZED_USER) {
        int err = 0;
        err |= gcs_buf_append_str(&form, "grant_type=refresh_token&client_id=");
        err |= gcs_url_form_append(&form, adc->client_id);
        err |= gcs_buf_append_str(&form, "&client_secret=");
        err |= gcs_url_form_append(&form, adc->client_secret);
        err |= gcs_buf_append_str(&form, "&refresh_token=");
        err |= gcs_url_form_append(&form, adc->refresh_token);
        if (err != 0) {
            gcs_buf_free_zero(&form);
            return -1;
        }
    } else if (adc->kind == GCS_ADC_SERVICE_ACCOUNT) {
        static const char jwt_hdr[] = "{\"alg\":\"RS256\",\"typ\":\"JWT\"}";
        int64_t now_s = (int64_t)time(NULL);
        int64_t exp_s = now_s + 3600;
        char times_buf[96];
        int tn = snprintf(times_buf, sizeof(times_buf), "\",\"iat\":%lld,\"exp\":%lld}",
                          (long long)now_s, (long long)exp_s);
        if (tn <= 0 || (size_t)tn >= sizeof(times_buf)) {
            gcs_buf_free_zero(&form);
            return -1;
        }

        GcsBuf jwt_pay, signing_input, sig, jwt;
        gcs_buf_init(&jwt_pay);
        gcs_buf_init(&signing_input);
        gcs_buf_init(&sig);
        gcs_buf_init(&jwt);

        int err = 0;
        err |= gcs_buf_append_str(&jwt_pay, "{\"iss\":\"");
        err |= gcs_json_append_escaped(&jwt_pay, adc->client_email);
        err |= gcs_buf_append_str(&jwt_pay, "\",\"scope\":\"");
        err |= gcs_json_append_escaped(&jwt_pay, GCS_OAUTH_SCOPE);
        err |= gcs_buf_append_str(&jwt_pay, "\",\"aud\":\"");
        err |= gcs_json_append_escaped(&jwt_pay, adc->token_uri);
        err |= gcs_buf_append(&jwt_pay, times_buf, (size_t)tn);

        err |= gcs_base64url_encode((const uint8_t *)jwt_hdr, strlen(jwt_hdr), &signing_input);
        err |= gcs_buf_append_char(&signing_input, '.');
        if (err == 0) {
            err |= gcs_base64url_encode(jwt_pay.data, jwt_pay.len, &signing_input);
        }
        gcs_buf_free_zero(&jwt_pay);

        if (err != 0 || gcs_rs256_sign(adc->private_key, adc->private_key_len,
                                       signing_input.data, signing_input.len, &sig) != 0) {
            gcs_buf_free_zero(&signing_input);
            gcs_buf_free_zero(&sig);
            gcs_buf_free_zero(&jwt);
            gcs_buf_free_zero(&form);
            return -1;
        }

        err |= gcs_buf_append(&jwt, signing_input.data, signing_input.len);
        err |= gcs_buf_append_char(&jwt, '.');
        err |= gcs_base64url_encode(sig.data, sig.len, &jwt);
        gcs_buf_free_zero(&signing_input);
        gcs_buf_free_zero(&sig);
        if (err != 0) {
            gcs_buf_free_zero(&jwt);
            gcs_buf_free_zero(&form);
            return -1;
        }

        err |= gcs_buf_append_str(&form,
            "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion=");
        err |= gcs_url_form_append(&form, (const char *)jwt.data);
        gcs_buf_free_zero(&jwt);
        if (err != 0) {
            gcs_buf_free_zero(&form);
            return -1;
        }
    } else {
        gcs_buf_free_zero(&form);
        return -1;
    }

    long status = 0;
    GcsBuf body;
    gcs_buf_init(&body);
    int rc = gcs_http_request(adc->token_uri, "POST",
                              "Content-Type: application/x-www-form-urlencoded",
                              (const char *)form.data, form.len,
                              GCS_HTTP_IO_TIMEOUT_MS, stop_fd, stop_flag, &status, &body);
    gcs_buf_free_zero(&form);
    if (rc != 0 || status != 200 || !body.data || body.len == 0) {
        gcs_buf_free_zero(&body);
        return -1;
    }
    int prc = gcs_parse_oauth_token_json((const char *)body.data, body.len,
                                         out_tok, out_cap, out_len, out_expires_in);
    gcs_buf_free_zero(&body);
    return prc;
}

static int gcs_read_token_file(const char *path,
                               char *out_tok, size_t out_cap, size_t *out_len,
                               uint64_t *out_dev, uint64_t *out_ino,
                               int64_t *out_mtime_sec, int64_t *out_mtime_nsec,
                               int64_t *out_size) {
    GcsBuf raw;
    gcs_buf_init(&raw);
    struct stat st;
    if (gcs_read_entire_file(path, GCS_AUTH_MAX_TOKEN_LEN * 2U, &raw, &st) != 0 || !raw.data) {
        gcs_buf_free_zero(&raw);
        return -1;
    }
    size_t start = 0;
    size_t end = raw.len;
    while (start < end && (raw.data[start] == ' ' || raw.data[start] == '\t' ||
                           raw.data[start] == '\r' || raw.data[start] == '\n')) {
        start++;
    }
    while (end > start && (raw.data[end - 1] == ' ' || raw.data[end - 1] == '\t' ||
                           raw.data[end - 1] == '\r' || raw.data[end - 1] == '\n')) {
        end--;
    }
    size_t tlen = end - start;
    if (tlen == 0 || tlen >= out_cap ||
        obj_str_has_ctrl((const char *)(raw.data + start), tlen)) {
        gcs_buf_free_zero(&raw);
        return -1;
    }
    memcpy(out_tok, raw.data + start, tlen);
    out_tok[tlen] = '\0';
    *out_len = tlen;
    *out_dev = (uint64_t)st.st_dev;
    *out_ino = (uint64_t)st.st_ino;
#if defined(__APPLE__)
    *out_mtime_sec  = (int64_t)st.st_mtimespec.tv_sec;
    *out_mtime_nsec = (int64_t)st.st_mtimespec.tv_nsec;
#else
    *out_mtime_sec  = (int64_t)st.st_mtim.tv_sec;
    *out_mtime_nsec = (int64_t)st.st_mtim.tv_nsec;
#endif
    *out_size = (int64_t)st.st_size;
    gcs_buf_free_zero(&raw);
    return 0;
}

static int gcs_stat_token_file_changed(const char *path,
                                       uint64_t prev_dev, uint64_t prev_ino,
                                       int64_t prev_sec, int64_t prev_nsec, int64_t prev_size) {
    struct stat st;
    if (stat(path, &st) != 0) return 0;
#if defined(__APPLE__)
    int64_t cur_sec  = (int64_t)st.st_mtimespec.tv_sec;
    int64_t cur_nsec = (int64_t)st.st_mtimespec.tv_nsec;
#else
    int64_t cur_sec  = (int64_t)st.st_mtim.tv_sec;
    int64_t cur_nsec = (int64_t)st.st_mtim.tv_nsec;
#endif
    return ((uint64_t)st.st_dev != prev_dev || (uint64_t)st.st_ino != prev_ino ||
            cur_sec != prev_sec || cur_nsec != prev_nsec || (int64_t)st.st_size != prev_size);
}

/* =========================================================================
 * GcsAuthProvider Core & Dedicated Background Refresh Thread
 * ========================================================================= */

typedef struct GcsWakeNode {
    gcs_auth_wake_cb    cb;
    void               *ctx;
    struct GcsWakeNode *next;
} GcsWakeNode;

struct GcsAuthProvider {
    GcsAuthMode     resolved_mode;
    char            token_file[4096];
    char            metadata_host[256];
    GcsAdcCreds     adc;

    pthread_mutex_t mu;
    pthread_cond_t  cv;
    pthread_t       thread;
    int             thread_started;
    int             stop;
    int             stop_pipe[2];
    atomic_int      stop_flag;

    char            token[GCS_AUTH_MAX_TOKEN_LEN];
    size_t          token_len;
    uint64_t        token_gen;
    uint64_t        fetched_at_ns;
    uint64_t        expires_at_ns;       /* 0 = no fixed expiry (static bearer or token_file) */
    uint64_t        refresh_at_ns;       /* proactive refresh threshold */
    uint64_t        next_stat_ns;        /* next background stat check for token_file */

    uint64_t        file_dev;
    uint64_t        file_ino;
    int64_t         file_mtime_sec;
    int64_t         file_mtime_nsec;
    int64_t         file_size;

    int             refreshing;
    int             refresh_needed;
    uint64_t        active_failed_gen;
    uint64_t        failed_refresh_gen;
    int             last_err;
    uint64_t        last_err_at_ns;
    uint64_t        refresh_count;

    GcsWakeNode    *wakers;
};

static void gcs_waker_add_locked(GcsAuthProvider *p, gcs_auth_wake_cb cb, void *ctx) {
    if (!cb) return;
    for (GcsWakeNode *it = p->wakers; it; it = it->next) {
        if (it->cb == cb && it->ctx == ctx) return;
    }
    GcsWakeNode *n = (GcsWakeNode *)malloc(sizeof(GcsWakeNode));
    if (!n) return;
    n->cb = cb;
    n->ctx = ctx;
    n->next = p->wakers;
    p->wakers = n;
}

static GcsWakeNode *gcs_waker_steal_all_locked(GcsAuthProvider *p) {
    GcsWakeNode *list = p->wakers;
    p->wakers = NULL;
    return list;
}

static void gcs_waker_fire_and_free(GcsWakeNode *list) {
    while (list) {
        GcsWakeNode *nxt = list->next;
        if (list->cb) list->cb(list->ctx);
        free(list);
        list = nxt;
    }
}

static void gcs_waker_free_only(GcsWakeNode *list) {
    while (list) {
        GcsWakeNode *nxt = list->next;
        free(list);
        list = nxt;
    }
}

static void gcs_compute_expiry_ns(uint64_t now_ns, uint64_t expires_in_s,
                                  uint64_t *out_exp_ns, uint64_t *out_proactive_ns) {
    uint64_t ttl_ns = expires_in_s * 1000000000ULL;
    uint64_t lead_ns = (ttl_ns > 2ULL * GCS_PROACTIVE_LEAD_NS)
                       ? GCS_PROACTIVE_LEAD_NS
                       : (ttl_ns / 2ULL);
    *out_exp_ns = now_ns + ttl_ns;
    *out_proactive_ns = now_ns + ttl_ns - lead_ns;
}

static int gcs_perform_refresh_unlocked(GcsAuthProvider *p,
                                        char *new_tok, size_t cap, size_t *out_len,
                                        uint64_t *out_exp_in,
                                        uint64_t *out_dev, uint64_t *out_ino,
                                        int64_t *out_msec, int64_t *out_mnsec, int64_t *out_fsize) {
    *out_len = 0;
    *out_exp_in = 0;
    *out_dev = 0;
    *out_ino = 0;
    *out_msec = 0;
    *out_mnsec = 0;
    *out_fsize = 0;
    switch (p->resolved_mode) {
    case GCS_AUTH_TOKEN_FILE:
        return gcs_read_token_file(p->token_file, new_tok, cap, out_len,
                                   out_dev, out_ino, out_msec, out_mnsec, out_fsize);
    case GCS_AUTH_METADATA:
        return gcs_fetch_metadata_token(p->metadata_host, GCS_META_CONNECT_MS,
                                        p->stop_pipe[0], &p->stop_flag,
                                        new_tok, cap, out_len, out_exp_in);
    case GCS_AUTH_ADC:
        return gcs_fetch_adc_token(&p->adc, p->stop_pipe[0], &p->stop_flag,
                                   new_tok, cap, out_len, out_exp_in);
    default:
        return -1;
    }
}

static void *gcs_auth_helper_thread(void *arg) {
    GcsAuthProvider *p = (GcsAuthProvider *)arg;
    char new_tok[GCS_AUTH_MAX_TOKEN_LEN];

    for (;;) {
        pthread_mutex_lock(&p->mu);
        while (!p->stop && !p->refresh_needed) {
            pthread_cond_wait(&p->cv, &p->mu);
        }
        if (p->stop) {
            GcsWakeNode *w = gcs_waker_steal_all_locked(p);
            p->refreshing = 0;
            pthread_mutex_unlock(&p->mu);
            /* Never invoke callbacks after shutdown has started. */
            gcs_waker_free_only(w);
            break;
        }
        p->refresh_needed = 0;
        p->refreshing = 1;
        uint64_t req_failed_gen = p->active_failed_gen;
        int have_existing = (p->token_len > 0 && p->token_gen > 0);
        uint64_t prev_refresh_at = p->refresh_at_ns;
        uint64_t prev_dev = p->file_dev;
        uint64_t prev_ino = p->file_ino;
        int64_t prev_msec = p->file_mtime_sec;
        int64_t prev_mnsec = p->file_mtime_nsec;
        int64_t prev_fsize = p->file_size;
        pthread_mutex_unlock(&p->mu);

        /* For token_file background checks before the 60s TTL, stat off the reactor thread
         * first so unchanged files avoid unnecessary re-reads and token_gen churn. */
        if (p->resolved_mode == GCS_AUTH_TOKEN_FILE && req_failed_gen == 0 && have_existing) {
            uint64_t now_chk = gcs_mono_ns();
            if (now_chk < prev_refresh_at &&
                !gcs_stat_token_file_changed(p->token_file, prev_dev, prev_ino,
                                             prev_msec, prev_mnsec, prev_fsize)) {
                pthread_mutex_lock(&p->mu);
                if (p->stop) {
                    GcsWakeNode *w = gcs_waker_steal_all_locked(p);
                    p->refreshing = 0;
                    pthread_mutex_unlock(&p->mu);
                    gcs_waker_free_only(w);
                    break;
                }
                if (p->active_failed_gen == 0) {
                    p->next_stat_ns = now_chk + GCS_TOKEN_FILE_STAT_INTERVAL_NS;
                    p->refreshing = 0;
                    GcsWakeNode *w = gcs_waker_steal_all_locked(p);
                    pthread_cond_broadcast(&p->cv);
                    pthread_mutex_unlock(&p->mu);
                    gcs_waker_fire_and_free(w);
                    continue;
                }
                req_failed_gen = p->active_failed_gen;
                pthread_mutex_unlock(&p->mu);
            }
        }

        size_t new_len = 0;
        uint64_t exp_in = 0;
        uint64_t fdev = 0, fino = 0;
        int64_t msec = 0, mnsec = 0, fsize = 0;
        int rc = gcs_perform_refresh_unlocked(p, new_tok, sizeof(new_tok), &new_len,
                                              &exp_in, &fdev, &fino, &msec, &mnsec, &fsize);
        uint64_t now = gcs_mono_ns();

        pthread_mutex_lock(&p->mu);
        p->refresh_count++;
        if (rc == 0 && new_len > 0) {
            gcs_secure_zero(p->token, sizeof(p->token));
            memcpy(p->token, new_tok, new_len);
            p->token[new_len] = '\0';
            p->token_len = new_len;
            p->token_gen++;
            p->fetched_at_ns = now;
            p->last_err = 0;
            p->last_err_at_ns = 0;
            if (p->resolved_mode == GCS_AUTH_TOKEN_FILE) {
                p->file_dev        = fdev;
                p->file_ino        = fino;
                p->file_mtime_sec  = msec;
                p->file_mtime_nsec = mnsec;
                p->file_size       = fsize;
                p->expires_at_ns   = 0;
                p->refresh_at_ns   = now + GCS_TOKEN_FILE_TTL_NS;
                p->next_stat_ns    = now + GCS_TOKEN_FILE_STAT_INTERVAL_NS;
            } else {
                gcs_compute_expiry_ns(now, exp_in, &p->expires_at_ns, &p->refresh_at_ns);
            }
        } else {
            p->last_err = -1;
            p->last_err_at_ns = now;
            uint64_t eff_failed = req_failed_gen ? req_failed_gen : p->active_failed_gen;
            if (eff_failed > 0) {
                p->failed_refresh_gen = eff_failed;
                if (eff_failed == p->token_gen) {
                    gcs_secure_zero(p->token, sizeof(p->token));
                    p->token_len = 0;
                }
            }
        }
        p->active_failed_gen = 0;
        p->refreshing = 0;
        int stopping = p->stop;
        GcsWakeNode *w = gcs_waker_steal_all_locked(p);
        pthread_cond_broadcast(&p->cv);
        pthread_mutex_unlock(&p->mu);

        gcs_secure_zero(new_tok, sizeof(new_tok));
        if (stopping) {
            gcs_waker_free_only(w);
            break;
        }
        gcs_waker_fire_and_free(w);
    }

    gcs_secure_zero(new_tok, sizeof(new_tok));
    return NULL;
}

static int gcs_auth_ensure_thread_locked(GcsAuthProvider *p) {
    if (p->thread_started) return 0;
    if (pthread_create(&p->thread, NULL, gcs_auth_helper_thread, p) != 0) {
        return -1;
    }
    p->thread_started = 1;
    return 0;
}

GcsAuthProvider *gcs_auth_create(const GcsAuthConfig *cfg) {
    if (!cfg) return NULL;
    GcsAuthProvider *p = (GcsAuthProvider *)calloc(1, sizeof(GcsAuthProvider));
    if (!p) return NULL;
    p->stop_pipe[0] = -1;
    p->stop_pipe[1] = -1;
    atomic_init(&p->stop_flag, 0);

    if (pthread_mutex_init(&p->mu, NULL) != 0) {
        free(p);
        return NULL;
    }
    if (pthread_cond_init(&p->cv, NULL) != 0) {
        pthread_mutex_destroy(&p->mu);
        free(p);
        return NULL;
    }
    if (pipe(p->stop_pipe) != 0) {
        p->stop_pipe[0] = -1;
        p->stop_pipe[1] = -1;
        gcs_auth_destroy(p);
        return NULL;
    }
    (void)fcntl(p->stop_pipe[0], F_SETFD, FD_CLOEXEC);
    (void)fcntl(p->stop_pipe[1], F_SETFD, FD_CLOEXEC);
    (void)gcs_set_nonblock(p->stop_pipe[0]);
    (void)gcs_set_nonblock(p->stop_pipe[1]);

    snprintf(p->metadata_host, sizeof(p->metadata_host), "%s",
             cfg->metadata_host[0] ? cfg->metadata_host : "metadata.google.internal");

    GcsAuthMode mode = cfg->mode;
    if (mode == GCS_AUTH_AUTO) {
        if (cfg->bearer_token[0]) {
            mode = GCS_AUTH_BEARER;
        } else if (cfg->token_file[0]) {
            mode = GCS_AUTH_TOKEN_FILE;
        } else if (cfg->adc_is_explicit && cfg->adc_path[0]) {
            /* Explicit GOOGLE_APPLICATION_CREDENTIALS must load cleanly (fail fast on bad path/JSON). */
            if (gcs_adc_load(cfg->adc_path, &p->adc) != 0) {
                gcs_auth_destroy(p);
                return NULL;
            }
            mode = GCS_AUTH_ADC;
        } else if (cfg->hmac_from_uri && cfg->has_hmac) {
            /* Explicit access_key/secret_key in gs:// URI takes precedence over ambient ~/.config/gcloud. */
            mode = GCS_AUTH_HMAC;
        } else if (cfg->adc_path[0] && gcs_adc_load(cfg->adc_path, &p->adc) == 0) {
            mode = GCS_AUTH_ADC;
        } else if (cfg->metadata_host[0]) {
            /* Explicit GCE_METADATA_HOST configured */
            mode = GCS_AUTH_METADATA;
        } else if (cfg->has_hmac) {
            /* Probe GCE link-local IP directly (avoid blocking DNS on non-GCP hosts);
             * fall back to HMAC if unavailable. */
            char probe_tok[GCS_AUTH_MAX_TOKEN_LEN];
            size_t probe_len = 0;
            uint64_t exp_in = 0;
            if (gcs_fetch_metadata_token("169.254.169.254", GCS_META_PROBE_MS,
                                         -1, NULL,
                                         probe_tok, sizeof(probe_tok),
                                         &probe_len, &exp_in) == 0 && probe_len > 0) {
                uint64_t now = gcs_mono_ns();
                snprintf(p->metadata_host, sizeof(p->metadata_host), "%s", "169.254.169.254");
                memcpy(p->token, probe_tok, probe_len + 1);
                p->token_len = probe_len;
                p->token_gen = 1;
                p->fetched_at_ns = now;
                p->refresh_count = 1;
                gcs_compute_expiry_ns(now, exp_in, &p->expires_at_ns, &p->refresh_at_ns);
                gcs_secure_zero(probe_tok, sizeof(probe_tok));
                mode = GCS_AUTH_METADATA;
            } else {
                gcs_secure_zero(probe_tok, sizeof(probe_tok));
                mode = GCS_AUTH_HMAC;
            }
        } else {
            mode = GCS_AUTH_METADATA;
        }
    } else if (mode == GCS_AUTH_ADC) {
        if (!cfg->adc_path[0] || gcs_adc_load(cfg->adc_path, &p->adc) != 0) {
            gcs_auth_destroy(p);
            return NULL;
        }
    }

    p->resolved_mode = mode;

    if (mode == GCS_AUTH_BEARER) {
        size_t len = strlen(cfg->bearer_token);
        if (len == 0 || len >= sizeof(p->token) ||
            obj_str_has_ctrl(cfg->bearer_token, len)) {
            gcs_auth_destroy(p);
            return NULL;
        }
        memcpy(p->token, cfg->bearer_token, len + 1);
        p->token_len = len;
        p->token_gen = 1;
    } else if (mode == GCS_AUTH_TOKEN_FILE) {
        if (!cfg->token_file[0]) {
            gcs_auth_destroy(p);
            return NULL;
        }
        snprintf(p->token_file, sizeof(p->token_file), "%s", cfg->token_file);
    } else if (mode == GCS_AUTH_HMAC) {
        if (!cfg->has_hmac) {
            gcs_auth_destroy(p);
            return NULL;
        }
    }

    return p;
}

void gcs_auth_destroy(GcsAuthProvider *p) {
    if (!p) return;
    pthread_mutex_lock(&p->mu);
    p->stop = 1;
    atomic_store_explicit(&p->stop_flag, 1, memory_order_release);
    int started = p->thread_started;
    pthread_cond_broadcast(&p->cv);
    pthread_mutex_unlock(&p->mu);

    if (p->stop_pipe[1] >= 0) {
        uint8_t b = 1;
        ssize_t wr = write(p->stop_pipe[1], &b, 1);
        (void)wr;
    }

    if (started) {
        pthread_join(p->thread, NULL);
    }

    pthread_mutex_lock(&p->mu);
    GcsWakeNode *w = gcs_waker_steal_all_locked(p);
    pthread_mutex_unlock(&p->mu);
    /* Do not invoke callbacks during destroy; just free the nodes */
    while (w) {
        GcsWakeNode *nxt = w->next;
        free(w);
        w = nxt;
    }

    if (p->stop_pipe[0] >= 0) close(p->stop_pipe[0]);
    if (p->stop_pipe[1] >= 0) close(p->stop_pipe[1]);
    gcs_adc_free(&p->adc);
    gcs_secure_zero(p->token, sizeof(p->token));
    pthread_cond_destroy(&p->cv);
    pthread_mutex_destroy(&p->mu);
    free(p);
}

GcsAuthMode gcs_auth_resolved_mode(const GcsAuthProvider *p) {
    return p ? p->resolved_mode : GCS_AUTH_NONE;
}

int gcs_auth_uses_hmac(const GcsAuthProvider *p) {
    return p && p->resolved_mode == GCS_AUTH_HMAC;
}

int gcs_auth_is_none(const GcsAuthProvider *p) {
    return !p || p->resolved_mode == GCS_AUTH_NONE;
}

void gcs_auth_unregister_wake(GcsAuthProvider *p, gcs_auth_wake_cb wake_cb, void *wake_ctx) {
    if (!p || !wake_cb) return;
    pthread_mutex_lock(&p->mu);
    GcsWakeNode **pp = &p->wakers;
    while (*pp) {
        if ((*pp)->cb == wake_cb && (*pp)->ctx == wake_ctx) {
            GcsWakeNode *dead = *pp;
            *pp = dead->next;
            free(dead);
        } else {
            pp = &(*pp)->next;
        }
    }
    pthread_mutex_unlock(&p->mu);
}

int gcs_auth_try_get_token(GcsAuthProvider *p,
                           char *out_buf, size_t out_cap,
                           size_t *out_len, uint64_t *out_gen,
                           gcs_auth_wake_cb wake_cb, void *wake_ctx) {
    if (out_len) *out_len = 0;
    if (out_gen) *out_gen = 0;
    if (!p || !out_buf || out_cap == 0) return GCS_AUTH_ERR;
    if (p->resolved_mode == GCS_AUTH_NONE || p->resolved_mode == GCS_AUTH_HMAC) {
        out_buf[0] = '\0';
        return GCS_AUTH_OK;
    }

    uint64_t now = gcs_mono_ns();
    pthread_mutex_lock(&p->mu);

    if (p->resolved_mode == GCS_AUTH_BEARER) {
        if (p->token_len == 0 || p->token_len >= out_cap) {
            pthread_mutex_unlock(&p->mu);
            return GCS_AUTH_ERR;
        }
        memcpy(out_buf, p->token, p->token_len + 1);
        if (out_len) *out_len = p->token_len;
        if (out_gen) *out_gen = p->token_gen;
        pthread_mutex_unlock(&p->mu);
        return GCS_AUTH_OK;
    }

    int have_token = (p->token_len > 0 && p->token_gen > 0);
    int expired = 0;
    int need_proactive = 0;

    if (have_token) {
        if (p->resolved_mode == GCS_AUTH_TOKEN_FILE) {
            /* Never block the I/O reactor on stat(): kick a background stat/re-read on the
             * helper thread once per stat interval (1s) or 60s TTL; 401s trigger immediate reload. */
            if (now >= p->refresh_at_ns || now >= p->next_stat_ns) {
                need_proactive = 1;
            }
        } else {
            if (p->expires_at_ns > 0 && now >= p->expires_at_ns) {
                expired = 1;
            } else if (p->refresh_at_ns > 0 && now >= p->refresh_at_ns) {
                need_proactive = 1;
            }
        }
    }

    if (have_token && !expired) {
        if (p->token_len >= out_cap) {
            pthread_mutex_unlock(&p->mu);
            return GCS_AUTH_ERR;
        }
        memcpy(out_buf, p->token, p->token_len + 1);
        if (out_len) *out_len = p->token_len;
        if (out_gen) *out_gen = p->token_gen;

        if (need_proactive && !p->refreshing && !p->refresh_needed && !p->stop) {
            int in_cooldown = (p->last_err != 0 && p->last_err_at_ns > 0 &&
                               (now - p->last_err_at_ns) < GCS_PROACTIVE_ERR_COOLDOWN_NS);
            if (!in_cooldown && gcs_auth_ensure_thread_locked(p) == 0) {
                p->refresh_needed = 1;
                pthread_cond_signal(&p->cv);
            }
        }
        pthread_mutex_unlock(&p->mu);
        return GCS_AUTH_OK;
    }

    /* No valid token yet, or expired/changed: check if refresh is already running */
    if (p->refreshing || p->refresh_needed) {
        gcs_waker_add_locked(p, wake_cb, wake_ctx);
        pthread_mutex_unlock(&p->mu);
        return GCS_AUTH_PENDING;
    }

    /* Avoid tight retry loop immediately after a failed refresh attempt */
    if (p->last_err != 0 && p->last_err_at_ns > 0 && (now - p->last_err_at_ns) < GCS_ERR_COOLDOWN_NS) {
        pthread_mutex_unlock(&p->mu);
        return GCS_AUTH_ERR;
    }

    if (p->stop || gcs_auth_ensure_thread_locked(p) != 0) {
        pthread_mutex_unlock(&p->mu);
        return GCS_AUTH_ERR;
    }

    p->refreshing = 1;
    p->refresh_needed = 1;
    p->active_failed_gen = 0;
    gcs_waker_add_locked(p, wake_cb, wake_ctx);
    pthread_cond_signal(&p->cv);
    pthread_mutex_unlock(&p->mu);
    return GCS_AUTH_PENDING;
}

int gcs_auth_invalidate_and_refresh(GcsAuthProvider *p, uint64_t failed_gen,
                                    gcs_auth_wake_cb wake_cb, void *wake_ctx) {
    if (!p) return GCS_AUTH_ERR;
    if (p->resolved_mode == GCS_AUTH_BEARER ||
        p->resolved_mode == GCS_AUTH_NONE ||
        p->resolved_mode == GCS_AUTH_HMAC) {
        return GCS_AUTH_ERR;
    }

    pthread_mutex_lock(&p->mu);

    /* If another concurrent 401 already rotated the token, caller can retry immediately */
    if (p->token_gen > failed_gen && p->token_len > 0) {
        pthread_mutex_unlock(&p->mu);
        return GCS_AUTH_OK;
    }

    /* If a single-flight refresh is already in flight (including a proactive refresh),
     * invalidate the rejected generation immediately and coalesce onto it. */
    if (p->refreshing || p->refresh_needed) {
        if (failed_gen > 0 && failed_gen == p->token_gen) {
            gcs_secure_zero(p->token, sizeof(p->token));
            p->token_len = 0;
            if (p->active_failed_gen == 0) {
                p->active_failed_gen = failed_gen;
            }
        }
        gcs_waker_add_locked(p, wake_cb, wake_ctx);
        pthread_mutex_unlock(&p->mu);
        return GCS_AUTH_PENDING;
    }

    /* If a refresh for this exact failed_gen already failed recently, fail fast */
    if (p->last_err != 0 && failed_gen > 0 && p->failed_refresh_gen == failed_gen) {
        pthread_mutex_unlock(&p->mu);
        return GCS_AUTH_ERR;
    }

    if (p->stop || gcs_auth_ensure_thread_locked(p) != 0) {
        pthread_mutex_unlock(&p->mu);
        return GCS_AUTH_ERR;
    }

    /* First caller for this generation: invalidate rejected token and trigger single-flight refresh */
    gcs_secure_zero(p->token, sizeof(p->token));
    p->token_len = 0;
    p->refreshing = 1;
    p->refresh_needed = 1;
    p->active_failed_gen = failed_gen;
    gcs_waker_add_locked(p, wake_cb, wake_ctx);
    pthread_cond_signal(&p->cv);
    pthread_mutex_unlock(&p->mu);
    return GCS_AUTH_PENDING;
}

int gcs_auth_get_token_sync(GcsAuthProvider *p,
                            char *out_buf, size_t out_cap,
                            size_t *out_len, uint64_t *out_gen) {
    for (;;) {
        int rc = gcs_auth_try_get_token(p, out_buf, out_cap, out_len, out_gen, NULL, NULL);
        if (rc != GCS_AUTH_PENDING) return rc;
        pthread_mutex_lock(&p->mu);
        while (!p->stop && (p->refreshing || p->refresh_needed)) {
            pthread_cond_wait(&p->cv, &p->mu);
        }
        int stopped = p->stop;
        pthread_mutex_unlock(&p->mu);
        if (stopped) return GCS_AUTH_ERR;
    }
}

uint64_t gcs_auth_refresh_count(const GcsAuthProvider *p) {
    if (!p) return 0;
    GcsAuthProvider *mp = (GcsAuthProvider *)p;
    pthread_mutex_lock(&mp->mu);
    uint64_t n = mp->refresh_count;
    pthread_mutex_unlock(&mp->mu);
    return n;
}
