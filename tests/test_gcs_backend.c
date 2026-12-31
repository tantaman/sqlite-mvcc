/*
 * test_gcs_backend.c — Native Google Cloud Storage (`gs://`) XML API integration suite.
 *
 * Uses a strict loopback HTTP/1.1 Mock GCS XML API Server enforcing:
 *   - `x-goog-generation` (monotonic 64-bit integer) + `ETag`
 *   - `x-goog-if-generation-match: 0` (create-if-absent) & `<gen>` (CAS PUT)
 *   - Strict rejection of S3 `If-Match` / `If-None-Match: *` on PUTs & `x-amz-*` on Bearer auth
 *   - `If-None-Match: <etag>` → `304 Not Modified` on conditional GETs
 *   - `Accept-Encoding: identity` on Range GETs
 *   - `x-goog-user-project` Requester Pays header
 *   - `401 Unauthorized` token rotation & 16-thread single-flight refresh
 *   - `429 Too Many Requests` (`Retry-After: 1`) & `5xx` jittered backoff
 *   - Mock GCE metadata server (`GCE_METADATA_HOST`) & mock ADC OAuth endpoint
 *   - Both POSIX HTTP/1.1 reactor (`g_s3_http_ops`) and `libcurl` reactor (`KVIST_GCS_FORCE_CURL=1`)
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
#include "../sqlite/gcs_auth.h"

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
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

/* =========================================================================
 * Test Harness & Utility Helpers
 * ========================================================================= */

static int g_passed = 0;
static int g_failed = 0;

#define CHECK(cond, msg) do { \
    if (cond) { \
        g_passed++; \
    } else { \
        g_failed++; \
        fprintf(stderr, "  [FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
    } \
} while (0)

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

static int exec_sql(sqlite3 *db, const char *sql) {
    char *err = NULL;
    int rc = sqlite3_exec(db, sql, NULL, NULL, &err);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "    SQL error (%d): %s\n      SQL: %s\n", rc, err ? err : "", sql);
        sqlite3_free(err);
    }
    return rc;
}

static int query_i64(sqlite3 *db, const char *sql, int64_t *out) {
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
    return rc == SQLITE_DONE ? SQLITE_NOTFOUND : rc;
}

static int ci_eq_n(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (tolower((unsigned char)a[i]) != tolower((unsigned char)b[i])) return 0;
    }
    return 1;
}

static void sleep_ms(int ms) {
    struct timespec ts = { .tv_sec = ms / 1000, .tv_nsec = (long)(ms % 1000) * 1000000L };
    nanosleep(&ts, NULL);
}

/* Portable barrier (works on both Linux and macOS where pthread_barrier_t is absent) */
typedef struct TestBarrier {
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    unsigned        target;
    unsigned        count;
    unsigned        gen;
} TestBarrier;

static void test_barrier_init(TestBarrier *b, unsigned n) {
    pthread_mutex_init(&b->mu, NULL);
    pthread_cond_init(&b->cv, NULL);
    b->target = n;
    b->count = 0;
    b->gen = 0;
}

static void test_barrier_wait(TestBarrier *b) {
    pthread_mutex_lock(&b->mu);
    unsigned g = b->gen;
    if (++b->count >= b->target) {
        b->count = 0;
        b->gen++;
        pthread_cond_broadcast(&b->cv);
    } else {
        while (b->gen == g) pthread_cond_wait(&b->cv, &b->mu);
    }
    pthread_mutex_unlock(&b->mu);
}

static void test_barrier_destroy(TestBarrier *b) {
    pthread_cond_destroy(&b->cv);
    pthread_mutex_destroy(&b->mu);
}

/* =========================================================================
 * Strict Mock GCS XML API Server (Single-thread poll() or threaded per-conn)
 * ========================================================================= */

typedef struct MockGcsObj {
    char              *key;
    uint8_t           *data;
    size_t             len;
    uint64_t           generation;
    char               etag[64];
    struct MockGcsObj *next;
} MockGcsObj;

typedef struct MockGcsServer {
    int             listen_fd;
    int             port;
    int             wake_pipe[2];
    pthread_t       accept_thread;
    atomic_int      stop;

    pthread_mutex_t mu;
    MockGcsObj     *objs;
    uint64_t        next_gen;

    /* Configurable strict checks & fault injection */
    int             strict_gcs;           /* reject If-Match / If-None-Match:* on PUT & x-amz-* */
    int             allow_amz_headers;    /* 1 when testing HMAC fallback */
    char            expected_bearer[256]; /* if non-empty, require Authorization: Bearer <val> */
    char            expected_user_proj[128];
    int             inject_429_head_puts; /* number of 429 Retry-After:1 responses to inject on head PUT */
    int             inject_503_head_puts; /* number of 503 responses to inject on head PUT */
    int             inject_403_all;       /* return 403 on all requests */
    int             commit_then_status;   /* next head PUT is stored, then answered with this 5xx */
    int             omit_goog_gen;        /* if 1, omit x-goog-generation response header */

    /* Counters */
    uint64_t        total_reqs;
    uint64_t        create_if_absent_puts;
    uint64_t        seg_create_only_puts;
    uint64_t        gen_match_cas_puts;
    uint64_t        cas_412_count;
    uint64_t        not_modified_304_count;
    uint64_t        range_gets;
    uint64_t        range_gets_with_identity;
    uint64_t        range_bytes_sent;
    uint64_t        user_project_matches;
    uint64_t        delete_204_count;
    uint64_t        delete_404_count;
    uint64_t        auth_401_count;
    uint64_t        throttle_429_sent;
    uint64_t        throttle_503_sent;
    uint64_t        bad_if_match_puts;
    uint64_t        bad_inm_star_puts;
    uint64_t        unexpected_amz_headers;
    uint64_t        bearer_ok_count;
    uint64_t        goog4_auth_count;
    uint64_t        goog4_gen_signed_puts;

    /* Track worker threads cleanly for join */
    pthread_mutex_t thr_mu;
    pthread_t      *workers;
    int            *worker_fds;
    size_t          worker_count;
    size_t          worker_cap;
} MockGcsServer;

static uint64_t fnv64(const uint8_t *d, size_t n, uint64_t gen) {
    uint64_t h = 0xcbf29ce484222325ULL ^ gen;
    for (size_t i = 0; i < n; i++) {
        h ^= (uint64_t)d[i];
        h *= 0x100000001b3ULL;
    }
    return h;
}

static MockGcsObj *mock_find_obj_locked(MockGcsServer *srv, const char *key) {
    for (MockGcsObj *o = srv->objs; o; o = o->next) {
        if (strcmp(o->key, key) == 0) return o;
    }
    return NULL;
}

static int mock_send_all(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t sent = 0;
    while (sent < len) {
        int fl = 0;
#if defined(MSG_NOSIGNAL)
        fl |= MSG_NOSIGNAL;
#endif
        ssize_t n = send(fd, p + sent, len - sent, fl);
        if (n > 0) sent += (size_t)n;
        else if (n < 0 && errno == EINTR) continue;
        else return -1;
    }
    return 0;
}

static int mock_recv_exact(int fd, uint8_t *buf, size_t len, atomic_int *stop) {
    size_t got = 0;
    while (got < len) {
        if (atomic_load(stop)) return -1;
        struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
        int prc = poll(&pfd, 1, 200);
        if (prc == 0) continue;
        if (prc < 0) { if (errno == EINTR) continue; return -1; }
        ssize_t n = recv(fd, buf + got, len - got, 0);
        if (n > 0) got += (size_t)n;
        else if (n == 0) return -1;
        else if (errno == EINTR) continue;
        else return -1;
    }
    return 0;
}

typedef struct MockConnArg {
    MockGcsServer *srv;
    int            fd;
} MockConnArg;

static void *mock_gcs_conn_thread(void *arg) {
    MockConnArg *ca = (MockConnArg *)arg;
    MockGcsServer *srv = ca->srv;
    int fd = ca->fd;
    free(ca);

    uint8_t *hbuf = (uint8_t *)malloc(65536);
    if (!hbuf) { close(fd); return NULL; }
    size_t hlen = 0;

    while (!atomic_load(&srv->stop)) {
        /* Read until \r\n\r\n */
        char *hend = NULL;
        while (!hend && !atomic_load(&srv->stop)) {
            if (hlen >= 4) {
                for (size_t i = 0; i + 3 < hlen; i++) {
                    if (hbuf[i] == '\r' && hbuf[i+1] == '\n' &&
                        hbuf[i+2] == '\r' && hbuf[i+3] == '\n') {
                        hend = (char *)(hbuf + i);
                        break;
                    }
                }
                if (hend) break;
            }
            if (hlen >= 65535) goto done;
            struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
            int prc = poll(&pfd, 1, 100);
            if (prc == 0) continue;
            if (prc < 0) { if (errno == EINTR) continue; goto done; }
            ssize_t n = recv(fd, hbuf + hlen, 65535 - hlen, 0);
            if (n <= 0) {
                if (n < 0 && errno == EINTR) continue;
                goto done;
            }
            hlen += (size_t)n;
        }
        if (!hend) goto done;

        size_t hdr_bytes = (size_t)(hend - (char *)hbuf);
        size_t body_off = hdr_bytes + 4;

        /* Parse request line */
        char *line_end = strstr((char *)hbuf, "\r\n");
        if (!line_end || line_end > hend) goto done;
        char method[16] = "", path[1024] = "";
        {
            char rline[1200];
            size_t rl = (size_t)(line_end - (char *)hbuf);
            if (rl >= sizeof(rline)) goto done;
            memcpy(rline, hbuf, rl);
            rline[rl] = '\0';
            if (sscanf(rline, "%15s %1023s", method, path) != 2) goto done;
        }

        /* Parse headers */
        size_t content_length = 0;
        char auth_hdr[512] = "";
        char range_hdr[128] = "";
        char accept_enc[128] = "";
        char if_match[256] = "";
        char if_none_match[256] = "";
        char goog_if_gen[64] = "";
        char user_proj[128] = "";
        int has_goog_if_gen = 0;
        int has_goog_date = 0;
        int has_goog_sha256 = 0;
        int has_amz = 0;
        int conn_close = 0;

        char *cur = line_end + 2;
        while (cur < hend) {
            char *eol = strstr(cur, "\r\n");
            if (!eol || eol > hend) eol = hend;
            char *col = memchr(cur, ':', (size_t)(eol - cur));
            if (col) {
                size_t nlen = (size_t)(col - cur);
                char *val = col + 1;
                while (val < eol && (*val == ' ' || *val == '\t')) val++;
                char *ve = eol;
                while (ve > val && (ve[-1] == ' ' || ve[-1] == '\t')) ve--;
                size_t vlen = (size_t)(ve - val);

                if (nlen == 14 && ci_eq_n(cur, "Content-Length", 14)) {
                    content_length = (size_t)strtoull(val, NULL, 10);
                } else if (nlen == 13 && ci_eq_n(cur, "Authorization", 13)) {
                    size_t cp = vlen < sizeof(auth_hdr) - 1 ? vlen : sizeof(auth_hdr) - 1;
                    memcpy(auth_hdr, val, cp); auth_hdr[cp] = '\0';
                } else if (nlen == 5 && ci_eq_n(cur, "Range", 5)) {
                    size_t cp = vlen < sizeof(range_hdr) - 1 ? vlen : sizeof(range_hdr) - 1;
                    memcpy(range_hdr, val, cp); range_hdr[cp] = '\0';
                } else if (nlen == 15 && ci_eq_n(cur, "Accept-Encoding", 15)) {
                    size_t cp = vlen < sizeof(accept_enc) - 1 ? vlen : sizeof(accept_enc) - 1;
                    memcpy(accept_enc, val, cp); accept_enc[cp] = '\0';
                } else if (nlen == 8 && ci_eq_n(cur, "If-Match", 8)) {
                    size_t cp = vlen < sizeof(if_match) - 1 ? vlen : sizeof(if_match) - 1;
                    memcpy(if_match, val, cp); if_match[cp] = '\0';
                } else if (nlen == 13 && ci_eq_n(cur, "If-None-Match", 13)) {
                    size_t cp = vlen < sizeof(if_none_match) - 1 ? vlen : sizeof(if_none_match) - 1;
                    memcpy(if_none_match, val, cp); if_none_match[cp] = '\0';
                } else if (nlen == 26 && ci_eq_n(cur, "x-goog-if-generation-match", 26)) {
                    size_t cp = vlen < sizeof(goog_if_gen) - 1 ? vlen : sizeof(goog_if_gen) - 1;
                    memcpy(goog_if_gen, val, cp); goog_if_gen[cp] = '\0';
                    has_goog_if_gen = 1;
                } else if (nlen == 19 && ci_eq_n(cur, "x-goog-user-project", 19)) {
                    size_t cp = vlen < sizeof(user_proj) - 1 ? vlen : sizeof(user_proj) - 1;
                    memcpy(user_proj, val, cp); user_proj[cp] = '\0';
                } else if (nlen == 11 && ci_eq_n(cur, "x-goog-date", 11)) {
                    has_goog_date = 1;
                } else if (nlen == 21 && ci_eq_n(cur, "x-goog-content-sha256", 21)) {
                    has_goog_sha256 = 1;
                } else if (nlen >= 6 && ci_eq_n(cur, "x-amz-", 6)) {
                    has_amz = 1;
                } else if (nlen == 10 && ci_eq_n(cur, "Connection", 10)) {
                    if (vlen >= 5 && ci_eq_n(val, "close", 5)) conn_close = 1;
                }
            }
            cur = (eol < hend) ? (eol + 2) : hend;
        }

        /* Read request body */
        uint8_t *body = NULL;
        size_t already = hlen - body_off;
        if (content_length > 0) {
            body = (uint8_t *)malloc(content_length);
            if (!body) goto done;
            size_t take = already < content_length ? already : content_length;
            if (take > 0) memcpy(body, hbuf + body_off, take);
            if (already > content_length) {
                memmove(hbuf, hbuf + body_off + content_length, already - content_length);
                hlen = already - content_length;
            } else {
                hlen = 0;
            }
            if (take < content_length) {
                if (mock_recv_exact(fd, body + take, content_length - take, &srv->stop) != 0) {
                    free(body);
                    goto done;
                }
            }
        } else {
            if (already > 0) memmove(hbuf, hbuf + body_off, already);
            hlen = already;
        }

        /* Handle request under srv->mu */
        char resp_hdr[1024];
        uint8_t *resp_body = NULL;
        size_t resp_len = 0;

        pthread_mutex_lock(&srv->mu);
        srv->total_reqs++;

        if (srv->strict_gcs && !srv->allow_amz_headers && has_amz) {
            srv->unexpected_amz_headers++;
        }
        if (srv->expected_user_proj[0] && strcmp(user_proj, srv->expected_user_proj) == 0) {
            srv->user_project_matches++;
        }
        if (strncmp(auth_hdr, "GOOG4-HMAC-SHA256 ", 18) == 0 &&
            has_goog_date && has_goog_sha256 && !has_amz) {
            srv->goog4_auth_count++;
            if (has_goog_if_gen && strstr(auth_hdr, "x-goog-if-generation-match") != NULL) {
                srv->goog4_gen_signed_puts++;
            }
        }

        int status = 200;
        const char *reason = "OK";
        char resp_etag[64] = "";
        uint64_t resp_gen = 0;
        int send_retry_after = 0;

        /* Auth check */
        int auth_ok = 1;
        if (srv->expected_bearer[0]) {
            char want[300];
            snprintf(want, sizeof(want), "Bearer %s", srv->expected_bearer);
            if (strcmp(auth_hdr, want) != 0) {
                auth_ok = 0;
                srv->auth_401_count++;
            } else {
                srv->bearer_ok_count++;
            }
        }

        if (srv->inject_403_all) {
            status = 403; reason = "Forbidden";
        } else if (!auth_ok) {
            status = 401; reason = "Unauthorized";
        } else if (strcmp(method, "PUT") == 0) {
            int is_head = (strstr(path, "/meta/head") != NULL);
            int is_seg = (strstr(path, "/seg/") != NULL);

            if (srv->strict_gcs) {
                if (if_match[0]) {
                    srv->bad_if_match_puts++;
                    status = 400; reason = "Bad Request";
                } else if (strcmp(if_none_match, "*") == 0) {
                    srv->bad_inm_star_puts++;
                    status = 400; reason = "Bad Request";
                }
            }

            if (status == 200 && is_head && srv->inject_429_head_puts > 0) {
                srv->inject_429_head_puts--;
                srv->throttle_429_sent++;
                status = 429; reason = "Too Many Requests";
                send_retry_after = 1;
            } else if (status == 200 && is_head && srv->inject_503_head_puts > 0) {
                srv->inject_503_head_puts--;
                srv->throttle_503_sent++;
                status = 503; reason = "Service Unavailable";
            } else if (status == 200) {
                MockGcsObj *obj = mock_find_obj_locked(srv, path);
                int precond_ok = 1;
                if (has_goog_if_gen) {
                    uint64_t want_gen = strtoull(goog_if_gen, NULL, 10);
                    if (want_gen == 0) {
                        srv->create_if_absent_puts++;
                        if (is_seg) srv->seg_create_only_puts++;
                        if (obj != NULL) precond_ok = 0;
                    } else {
                        srv->gen_match_cas_puts++;
                        if (obj == NULL || obj->generation != want_gen) precond_ok = 0;
                    }
                }
                if (!precond_ok) {
                    srv->cas_412_count++;
                    status = 412; reason = "Precondition Failed";
                } else {
                    if (!obj) {
                        obj = (MockGcsObj *)calloc(1, sizeof(MockGcsObj));
                        obj->key = strdup(path);
                        obj->next = srv->objs;
                        srv->objs = obj;
                    }
                    free(obj->data);
                    obj->data = NULL;
                    obj->len = content_length;
                    if (content_length > 0) {
                        obj->data = (uint8_t *)malloc(content_length);
                        memcpy(obj->data, body, content_length);
                    }
                    obj->generation = ++srv->next_gen;
                    snprintf(obj->etag, sizeof(obj->etag), "\"%016llx\"",
                             (unsigned long long)fnv64(obj->data, obj->len, obj->generation));
                    resp_gen = obj->generation;
                    snprintf(resp_etag, sizeof(resp_etag), "%s", obj->etag);
                    if (is_head && srv->commit_then_status) {
                        status = srv->commit_then_status; reason = "Ambiguous";
                        srv->commit_then_status = 0;
                        resp_gen = 0;
                        resp_etag[0] = '\0';
                    }
                }
            }
        } else if (strcmp(method, "GET") == 0) {
            MockGcsObj *obj = mock_find_obj_locked(srv, path);
            if (!obj) {
                status = 404; reason = "Not Found";
            } else if (if_none_match[0] && strcmp(if_none_match, obj->etag) == 0) {
                srv->not_modified_304_count++;
                status = 304; reason = "Not Modified";
                resp_gen = obj->generation;
                snprintf(resp_etag, sizeof(resp_etag), "%s", obj->etag);
            } else if (range_hdr[0] && strncmp(range_hdr, "bytes=", 6) == 0) {
                srv->range_gets++;
                if (strstr(accept_enc, "identity") != NULL) {
                    srv->range_gets_with_identity++;
                }
                unsigned long long rs = 0, re = 0;
                if (sscanf(range_hdr + 6, "%llu-%llu", &rs, &re) == 2 && rs < obj->len) {
                    if (re >= obj->len) re = obj->len - 1;
                    size_t slice_len = (size_t)(re - rs + 1);
                    resp_body = (uint8_t *)malloc(slice_len);
                    memcpy(resp_body, obj->data + rs, slice_len);
                    resp_len = slice_len;
                    srv->range_bytes_sent += slice_len;
                    status = 206; reason = "Partial Content";
                    resp_gen = obj->generation;
                    snprintf(resp_etag, sizeof(resp_etag), "%s", obj->etag);
                } else {
                    status = 200; reason = "OK";
                    resp_gen = obj->generation;
                    snprintf(resp_etag, sizeof(resp_etag), "%s", obj->etag);
                }
            } else {
                status = 200; reason = "OK";
                if (obj->len > 0) {
                    resp_body = (uint8_t *)malloc(obj->len);
                    memcpy(resp_body, obj->data, obj->len);
                    resp_len = obj->len;
                }
                resp_gen = obj->generation;
                snprintf(resp_etag, sizeof(resp_etag), "%s", obj->etag);
            }
        } else if (strcmp(method, "DELETE") == 0) {
            MockGcsObj **pp = &srv->objs;
            int found = 0;
            while (*pp) {
                if (strcmp((*pp)->key, path) == 0) {
                    MockGcsObj *dead = *pp;
                    *pp = dead->next;
                    free(dead->key);
                    free(dead->data);
                    free(dead);
                    found = 1;
                    break;
                }
                pp = &(*pp)->next;
            }
            if (found) {
                srv->delete_204_count++;
                status = 204; reason = "No Content";
            } else {
                srv->delete_404_count++;
                status = 404; reason = "Not Found";
            }
        } else {
            status = 405; reason = "Method Not Allowed";
        }
        if (srv->omit_goog_gen) {
            resp_gen = 0;
        }
        pthread_mutex_unlock(&srv->mu);
        free(body);

        int hn = snprintf(resp_hdr, sizeof(resp_hdr),
                          "HTTP/1.1 %d %s\r\n"
                          "Connection: %s\r\n",
                          status, reason, conn_close ? "close" : "keep-alive");
        if (resp_gen > 0) {
            hn += snprintf(resp_hdr + hn, sizeof(resp_hdr) - (size_t)hn,
                           "x-goog-generation: %" PRIu64 "\r\n", resp_gen);
        }
        if (resp_etag[0]) {
            hn += snprintf(resp_hdr + hn, sizeof(resp_hdr) - (size_t)hn,
                           "ETag: %s\r\n", resp_etag);
        }
        if (send_retry_after) {
            hn += snprintf(resp_hdr + hn, sizeof(resp_hdr) - (size_t)hn,
                           "Retry-After: 1\r\n");
        }
        if (status != 204 && status != 304) {
            hn += snprintf(resp_hdr + hn, sizeof(resp_hdr) - (size_t)hn,
                           "Content-Length: %zu\r\n", resp_len);
        }
        hn += snprintf(resp_hdr + hn, sizeof(resp_hdr) - (size_t)hn, "\r\n");

        if (mock_send_all(fd, resp_hdr, (size_t)hn) != 0) {
            free(resp_body);
            goto done;
        }
        if (resp_body && resp_len > 0) {
            int srs = mock_send_all(fd, resp_body, resp_len);
            free(resp_body);
            if (srs != 0) goto done;
        } else {
            free(resp_body);
        }
        if (conn_close) break;
    }

done:
    free(hbuf);
    close(fd);
    return NULL;
}

static void *mock_gcs_accept_thread(void *arg) {
    MockGcsServer *srv = (MockGcsServer *)arg;
    while (!atomic_load(&srv->stop)) {
        struct pollfd pfds[2] = {
            { .fd = srv->wake_pipe[0], .events = POLLIN, .revents = 0 },
            { .fd = srv->listen_fd,    .events = POLLIN, .revents = 0 }
        };
        int prc = poll(pfds, 2, 100);
        if (prc <= 0) continue;
        if (pfds[0].revents & POLLIN) break;
        if (pfds[1].revents & POLLIN) {
            int cfd = accept(srv->listen_fd, NULL, NULL);
            if (cfd < 0) continue;
            int one = 1;
            (void)setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
            MockConnArg *ca = (MockConnArg *)malloc(sizeof(MockConnArg));
            ca->srv = srv;
            ca->fd = cfd;
            pthread_t th;
            if (pthread_create(&th, NULL, mock_gcs_conn_thread, ca) == 0) {
                pthread_mutex_lock(&srv->thr_mu);
                if (srv->worker_count == srv->worker_cap) {
                    size_t nc = srv->worker_cap ? srv->worker_cap * 2 : 32;
                    srv->workers = (pthread_t *)realloc(srv->workers, nc * sizeof(pthread_t));
                    srv->worker_fds = (int *)realloc(srv->worker_fds, nc * sizeof(int));
                    srv->worker_cap = nc;
                }
                srv->workers[srv->worker_count] = th;
                srv->worker_fds[srv->worker_count] = cfd;
                srv->worker_count++;
                pthread_mutex_unlock(&srv->thr_mu);
            } else {
                free(ca);
                close(cfd);
            }
        }
    }
    return NULL;
}

static int mock_gcs_start(MockGcsServer *srv) {
    memset(srv, 0, sizeof(*srv));
    srv->strict_gcs = 1;
    srv->next_gen = 1735430400000000ULL;
    atomic_init(&srv->stop, 0);
    pthread_mutex_init(&srv->mu, NULL);
    pthread_mutex_init(&srv->thr_mu, NULL);
    if (pipe(srv->wake_pipe) != 0) return -1;

    srv->listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (srv->listen_fd < 0) return -1;
    int one = 1;
    setsockopt(srv->listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(srv->listen_fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        listen(srv->listen_fd, 64) != 0) {
        close(srv->listen_fd);
        return -1;
    }
    socklen_t alen = sizeof(addr);
    getsockname(srv->listen_fd, (struct sockaddr *)&addr, &alen);
    srv->port = ntohs(addr.sin_port);

    if (pthread_create(&srv->accept_thread, NULL, mock_gcs_accept_thread, srv) != 0) {
        close(srv->listen_fd);
        return -1;
    }
    return 0;
}

static void mock_gcs_stop(MockGcsServer *srv) {
    atomic_store(&srv->stop, 1);
    uint8_t b = 1;
    ssize_t wr = write(srv->wake_pipe[1], &b, 1);
    (void)wr;
    pthread_join(srv->accept_thread, NULL);

    pthread_mutex_lock(&srv->thr_mu);
    size_t n = srv->worker_count;
    pthread_t *ws = srv->workers;
    int *fds = srv->worker_fds;
    srv->workers = NULL;
    srv->worker_fds = NULL;
    srv->worker_count = 0;
    pthread_mutex_unlock(&srv->thr_mu);

    for (size_t i = 0; i < n; i++) {
        (void)shutdown(fds[i], SHUT_RDWR);
    }
    for (size_t i = 0; i < n; i++) {
        pthread_join(ws[i], NULL);
    }
    free(ws);
    free(fds);

    close(srv->listen_fd);
    close(srv->wake_pipe[0]);
    close(srv->wake_pipe[1]);

    MockGcsObj *o = srv->objs;
    while (o) {
        MockGcsObj *nxt = o->next;
        free(o->key);
        free(o->data);
        free(o);
        o = nxt;
    }
    pthread_mutex_destroy(&srv->mu);
    pthread_mutex_destroy(&srv->thr_mu);
}

/* =========================================================================
 * Mock GCE Metadata & OAuth2 Token Server
 * ========================================================================= */

typedef struct MockAuthServer {
    int             listen_fd;
    int             port;
    int             wake_pipe[2];
    pthread_t       thread;
    atomic_int      stop;

    pthread_mutex_t mu;
    int             expires_in;
    int             delay_ms;           /* optional artificial delay to test single-flight coalescing */
    int             fail_after_fetches; /* if > 0, return 500 once meta_fetches >= fail_after_fetches */
    int             send_chunked;       /* if 1, respond with Transfer-Encoding: chunked */
    uint64_t        meta_fetches;
    uint64_t        oauth_fetches;
    char            token_prefix[64];
    int             last_meta_flavor_ok;
} MockAuthServer;

static void *mock_auth_thread(void *arg) {
    MockAuthServer *srv = (MockAuthServer *)arg;
    while (!atomic_load(&srv->stop)) {
        struct pollfd pfds[2] = {
            { .fd = srv->wake_pipe[0], .events = POLLIN, .revents = 0 },
            { .fd = srv->listen_fd,    .events = POLLIN, .revents = 0 }
        };
        int prc = poll(pfds, 2, 100);
        if (prc <= 0) continue;
        if (pfds[0].revents & POLLIN) break;
        if (!(pfds[1].revents & POLLIN)) continue;

        int cfd = accept(srv->listen_fd, NULL, NULL);
        if (cfd < 0) continue;

        char req[4096];
        ssize_t n = recv(cfd, req, sizeof(req) - 1, 0);
        if (n <= 0) { close(cfd); continue; }
        req[n] = '\0';

        int delay = 0;
        pthread_mutex_lock(&srv->mu);
        delay = srv->delay_ms;
        pthread_mutex_unlock(&srv->mu);
        while (delay > 0 && !atomic_load(&srv->stop)) {
            int step = delay > 20 ? 20 : delay;
            sleep_ms(step);
            delay -= step;
        }
        if (atomic_load(&srv->stop)) { close(cfd); break; }

        char body[256];
        int status = 200;
        const char *reason = "OK";

        int use_chunked = 0;
        pthread_mutex_lock(&srv->mu);
        use_chunked = srv->send_chunked;
        if (strstr(req, "/computeMetadata/v1/instance/service-accounts/default/token") != NULL) {
            int flavor_ok = (strstr(req, "Metadata-Flavor: Google") != NULL ||
                             strstr(req, "metadata-flavor: Google") != NULL);
            srv->last_meta_flavor_ok = flavor_ok;
            if (!flavor_ok) {
                status = 403; reason = "Forbidden";
                snprintf(body, sizeof(body), "{\"error\":\"missing flavor\"}");
            } else if (srv->fail_after_fetches > 0 &&
                       srv->meta_fetches >= (uint64_t)srv->fail_after_fetches) {
                srv->meta_fetches++;
                status = 500; reason = "Internal Server Error";
                snprintf(body, sizeof(body), "{\"error\":\"injected failure\"}");
            } else {
                srv->meta_fetches++;
                snprintf(body, sizeof(body),
                         "{\"access_token\":\"%s-%" PRIu64 "\",\"expires_in\":%d,\"token_type\":\"Bearer\"}",
                         srv->token_prefix, srv->meta_fetches, srv->expires_in);
            }
        } else if (strstr(req, "POST /token") != NULL) {
            srv->oauth_fetches++;
            snprintf(body, sizeof(body),
                     "{\"access_token\":\"%s-%" PRIu64 "\",\"expires_in\":%d,\"token_type\":\"Bearer\"}",
                     srv->token_prefix, srv->oauth_fetches, srv->expires_in);
        } else {
            status = 404; reason = "Not Found";
            snprintf(body, sizeof(body), "{}");
        }
        pthread_mutex_unlock(&srv->mu);

        char resp[768];
        int rn;
        if (use_chunked && status == 200) {
            size_t blen = strlen(body);
            size_t part1 = blen / 2;
            size_t part2 = blen - part1;
            rn = snprintf(resp, sizeof(resp),
                          "HTTP/1.1 %d %s\r\n"
                          "Content-Type: application/json\r\n"
                          "Transfer-Encoding: chunked\r\n"
                          "Connection: close\r\n\r\n"
                          "%zx\r\n%.*s\r\n%zx\r\n%.*s\r\n0\r\n\r\n",
                          status, reason,
                          part1, (int)part1, body,
                          part2, (int)part2, body + part1);
        } else {
            rn = snprintf(resp, sizeof(resp),
                          "HTTP/1.1 %d %s\r\n"
                          "Content-Type: application/json\r\n"
                          "Content-Length: %zu\r\n"
                          "Connection: close\r\n\r\n%s",
                          status, reason, strlen(body), body);
        }
        (void)mock_send_all(cfd, resp, (size_t)rn);
        close(cfd);
    }
    return NULL;
}

static int mock_auth_start(MockAuthServer *srv, const char *prefix, int expires_in) {
    memset(srv, 0, sizeof(*srv));
    snprintf(srv->token_prefix, sizeof(srv->token_prefix), "%s", prefix);
    srv->expires_in = expires_in;
    atomic_init(&srv->stop, 0);
    pthread_mutex_init(&srv->mu, NULL);
    if (pipe(srv->wake_pipe) != 0) return -1;

    srv->listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (srv->listen_fd < 0) return -1;
    int one = 1;
    setsockopt(srv->listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(srv->listen_fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        listen(srv->listen_fd, 32) != 0) {
        close(srv->listen_fd);
        return -1;
    }
    socklen_t alen = sizeof(addr);
    getsockname(srv->listen_fd, (struct sockaddr *)&addr, &alen);
    srv->port = ntohs(addr.sin_port);
    if (pthread_create(&srv->thread, NULL, mock_auth_thread, srv) != 0) {
        close(srv->listen_fd);
        return -1;
    }
    return 0;
}

static void mock_auth_stop(MockAuthServer *srv) {
    atomic_store(&srv->stop, 1);
    uint8_t b = 1;
    ssize_t wr = write(srv->wake_pipe[1], &b, 1);
    (void)wr;
    pthread_join(srv->thread, NULL);
    close(srv->listen_fd);
    close(srv->wake_pipe[0]);
    close(srv->wake_pipe[1]);
    pthread_mutex_destroy(&srv->mu);
}

/* =========================================================================
 * Test 1 & 2: Create-if-absent, strict x-goog-if-generation-match CAS,
 *             concurrent writers & segment create-only protection
 * ========================================================================= */

typedef struct WriterArg {
    char         uri[512];
    int          wid;
    int          iters;
    TestBarrier *bar;
    int          ok;
} WriterArg;

static void *concurrent_writer_fn(void *arg) {
    WriterArg *wa = (WriterArg *)arg;
    sqlite3 *db = NULL;
    if (sqlite3_open_v2(wa->uri, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL) != SQLITE_OK) {
        wa->ok = 0;
        return NULL;
    }
    if (wa->bar) test_barrier_wait(wa->bar);
    int ok = 1;
    for (int i = 0; i < wa->iters; i++) {
        char sql[256];
        snprintf(sql, sizeof(sql),
                 "INSERT INTO t_cas (id, wid, v) VALUES (%d, %d, %d);",
                 wa->wid * 1000 + i, wa->wid, i);
        int rc = SQLITE_BUSY;
        for (int tries = 0; tries < 100 && (((rc & 0xFF) == SQLITE_BUSY) || ((rc & 0xFF) == SQLITE_LOCKED)); tries++) {
            rc = sqlite3_exec(db, sql, NULL, NULL, NULL);
            if (((rc & 0xFF) == SQLITE_BUSY) || ((rc & 0xFF) == SQLITE_LOCKED)) sleep_ms(2);
        }
        if (rc != SQLITE_OK) {
            fprintf(stderr, "    writer %d iter %d failed rc=%d\n", wa->wid, i, rc);
            ok = 0;
            break;
        }
    }
    sqlite3_close(db);
    wa->ok = ok;
    return NULL;
}

static void run_test_cas_and_segments(const char *label, int force_curl) {
    printf("\n=== Test 1 & 2 (%s): Strict GCS CAS & Segment Collision Protection ===\n", label);
    setenv("KVIST_GCS_FORCE_CURL", force_curl ? "1" : "0", 1);

    MockGcsServer srv;
    CHECK(mock_gcs_start(&srv) == 0, "mock GCS started");
    snprintf(srv.expected_bearer, sizeof(srv.expected_bearer), "static-secret-tok");
    snprintf(srv.expected_user_proj, sizeof(srv.expected_user_proj), "billing-proj-42");

    char uri[512];
    snprintf(uri, sizeof(uri),
             "gs://test-bucket/cas-test?endpoint=http://127.0.0.1:%d&auth=bearer&bearer_token=static-secret-tok&user_project=billing-proj-42",
             srv.port);

    sqlite3 *init_db = NULL;
    CHECK(sqlite3_open_v2(uri, &init_db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL) == SQLITE_OK,
          "open gs:// DB");
    CHECK(exec_sql(init_db, "CREATE TABLE t_cas (id INTEGER PRIMARY KEY, wid INTEGER, v INTEGER);") == SQLITE_OK,
          "create table on gs://");
    sqlite3_close(init_db);

    TestBarrier wbar;
    test_barrier_init(&wbar, 4);
    WriterArg w[4];
    pthread_t th[4];
    for (int k = 0; k < 4; k++) {
        /* Distinct cache_mb gives each writer its own independent db_engine (simulating 4 remote nodes) */
        snprintf(w[k].uri, sizeof(w[k].uri), "%s&cache_mb=%d", uri, 32 + k);
        w[k].wid = k + 1;
        w[k].iters = 15;
        w[k].bar = &wbar;
        w[k].ok = 0;
        pthread_create(&th[k], NULL, concurrent_writer_fn, &w[k]);
    }
    for (int k = 0; k < 4; k++) pthread_join(th[k], NULL);
    test_barrier_destroy(&wbar);

    CHECK(w[0].ok && w[1].ok && w[2].ok && w[3].ok, "all 4 concurrent gs:// writers converged");

    /* Cold reopen and verify exact row count */
    sqlite3 *chk_db = NULL;
    CHECK(sqlite3_open_v2(uri, &chk_db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK, "cold reopen gs://");
    int64_t cnt = -1;
    CHECK(query_i64(chk_db, "SELECT COUNT(*) FROM t_cas;", &cnt) == SQLITE_OK && cnt == 60,
          "all 60 concurrent rows persisted");
    sqlite3_close(chk_db);

    pthread_mutex_lock(&srv.mu);
    CHECK(srv.bad_if_match_puts == 0, "zero S3 If-Match headers on GCS PUT");
    CHECK(srv.bad_inm_star_puts == 0, "zero S3 If-None-Match:* headers on GCS PUT");
    CHECK(srv.unexpected_amz_headers == 0, "zero x-amz-* headers on Bearer auth");
    CHECK(srv.create_if_absent_puts > 0, "x-goog-if-generation-match: 0 used on create");
    CHECK(srv.seg_create_only_puts > 0, "seg/*.cow PUTs send x-goog-if-generation-match: 0");
    CHECK(srv.gen_match_cas_puts > 0, "x-goog-if-generation-match: <gen> used on updates");
    CHECK(srv.cas_412_count > 0, "HTTP 412 CAS conflicts observed and automatically retried");
    CHECK(srv.user_project_matches == srv.total_reqs, "x-goog-user-project sent on every request");
    CHECK(srv.bearer_ok_count == srv.total_reqs, "Authorization: Bearer sent on every request");
    printf("  stats: reqs=%" PRIu64 " create0=%" PRIu64 " seg0=%" PRIu64 " cas=%" PRIu64 " 412=%" PRIu64 "\n",
           srv.total_reqs, srv.create_if_absent_puts, srv.seg_create_only_puts,
           srv.gen_match_cas_puts, srv.cas_412_count);
    pthread_mutex_unlock(&srv.mu);

    mock_gcs_stop(&srv);
}

/* =========================================================================
 * Test 3: Conditional Polling (304 Not Modified)
 * ========================================================================= */

static void run_test_conditional_304(const char *label, int force_curl) {
    printf("\n=== Test 3 (%s): Conditional GET Polling (304 Not Modified) ===\n", label);
    setenv("KVIST_GCS_FORCE_CURL", force_curl ? "1" : "0", 1);

    MockGcsServer srv;
    CHECK(mock_gcs_start(&srv) == 0, "mock GCS started");

    char uri[512];
    snprintf(uri, sizeof(uri),
             "gs://test-bucket/cond304?endpoint=http://127.0.0.1:%d&auth=none",
             srv.port);

    sqlite3 *db1 = NULL, *db2 = NULL;
    CHECK(sqlite3_open_v2(uri, &db1, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL) == SQLITE_OK, "open db1");
    CHECK(exec_sql(db1, "CREATE TABLE kv (k INTEGER PRIMARY KEY, v TEXT); INSERT INTO kv VALUES (1, 'hello');") == SQLITE_OK,
          "seed db1");

    CHECK(sqlite3_open_v2(uri, &db2, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK, "open db2");
    int64_t c0 = -1;
    CHECK(query_i64(db2, "SELECT COUNT(*) FROM kv;", &c0) == SQLITE_OK && c0 == 1, "db2 sees 1 row");

    /* Sync when remote is unchanged -> must hit HTTP 304 Not Modified via extracted ETag! */
    CHECK(exec_sql(db2, "PRAGMA sync_remote;") == SQLITE_OK, "PRAGMA sync_remote (unchanged)");
    CHECK(exec_sql(db2, "PRAGMA sync_remote;") == SQLITE_OK, "PRAGMA sync_remote #2 (unchanged)");

    pthread_mutex_lock(&srv.mu);
    uint64_t n304 = srv.not_modified_304_count;
    pthread_mutex_unlock(&srv.mu);
    CHECK(n304 >= 2, "If-None-Match extracted from g:<gen>;e:<etag> returned HTTP 304");

    /* Now write from db1 and sync db2 -> must pull new head! */
    CHECK(exec_sql(db1, "INSERT INTO kv VALUES (2, 'world');") == SQLITE_OK, "db1 writes row 2");
    CHECK(exec_sql(db2, "PRAGMA sync_remote;") == SQLITE_OK, "PRAGMA sync_remote (changed)");
    int64_t c1 = -1;
    CHECK(query_i64(db2, "SELECT COUNT(*) FROM kv;", &c1) == SQLITE_OK && c1 == 2, "db2 sees 2 rows after sync");

    sqlite3_close(db2);
    sqlite3_close(db1);
    mock_gcs_stop(&srv);
}

/* =========================================================================
 * Test 4: Cold Range GET (>10 MB) + Accept-Encoding: identity + cache_dir
 * ========================================================================= */

static void run_test_cold_range_and_cache(const char *label, int force_curl) {
    printf("\n=== Test 4 (%s): >10 MB Cold Range GET + Accept-Encoding: identity + cache_dir ===\n", label);
    setenv("KVIST_GCS_FORCE_CURL", force_curl ? "1" : "0", 1);

    MockGcsServer srv;
    CHECK(mock_gcs_start(&srv) == 0, "mock GCS started");

    char cache_dir[256];
    snprintf(cache_dir, sizeof(cache_dir), "/tmp/kvist_gcs_cache_%d_%d", (int)getpid(), force_curl);
    rm_rf(cache_dir);

    char uri[640];
    snprintf(uri, sizeof(uri),
             "gs://test-bucket/bigdb?endpoint=http://127.0.0.1:%d&auth=none&chunk_pages=16&cache_dir=%s&cache_mb=32",
             srv.port, cache_dir);

    /* Write >10 MB (2800 rows * ~4000-byte blob ≈ 11.2 MB) */
    char uri_nocache[512];
    snprintf(uri_nocache, sizeof(uri_nocache),
             "gs://test-bucket/bigdb?endpoint=http://127.0.0.1:%d&auth=none&chunk_pages=16",
             srv.port);
    sqlite3 *wdb = NULL;
    CHECK(sqlite3_open_v2(uri_nocache, &wdb, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL) == SQLITE_OK, "open writer");
    CHECK(exec_sql(wdb, "CREATE TABLE blobs (id INTEGER PRIMARY KEY, payload BLOB);") == SQLITE_OK, "create blobs");
    CHECK(exec_sql(wdb, "BEGIN;") == SQLITE_OK, "begin bulk");
    sqlite3_stmt *ins = NULL;
    CHECK(sqlite3_prepare_v2(wdb, "INSERT INTO blobs (id, payload) VALUES (?, ?);", -1, &ins, NULL) == SQLITE_OK, "prep ins");
    uint8_t blob[4000];
    for (size_t i = 0; i < sizeof(blob); i++) blob[i] = (uint8_t)((i * 31 + 7) & 0xFF);
    for (int id = 1; id <= 2800; id++) {
        blob[0] = (uint8_t)(id & 0xFF);
        blob[1] = (uint8_t)((id >> 8) & 0xFF);
        sqlite3_bind_int(ins, 1, id);
        sqlite3_bind_blob(ins, 2, blob, (int)sizeof(blob), SQLITE_TRANSIENT);
        int rc = sqlite3_step(ins);
        if (rc != SQLITE_DONE) { CHECK(0, "bulk insert step"); break; }
        sqlite3_reset(ins);
    }
    sqlite3_finalize(ins);
    CHECK(exec_sql(wdb, "COMMIT;") == SQLITE_OK, "commit >10MB DB");
    sqlite3_close(wdb);

    /* Reset Range GET counters before cold open */
    pthread_mutex_lock(&srv.mu);
    srv.range_gets = 0;
    srv.range_gets_with_identity = 0;
    srv.range_bytes_sent = 0;
    pthread_mutex_unlock(&srv.mu);

    /* Cold open with fresh cache_dir & point lookup */
    sqlite3 *rdb = NULL;
    CHECK(sqlite3_open_v2(uri, &rdb, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK, "cold open bigdb");
    int64_t plen = -1;
    CHECK(query_i64(rdb, "SELECT length(payload) FROM blobs WHERE id = 1400;", &plen) == SQLITE_OK && plen == 4000,
          "point lookup returned exact 4000-byte blob");
    sqlite3_close(rdb);

    pthread_mutex_lock(&srv.mu);
    uint64_t rg1 = srv.range_gets;
    uint64_t rg_id = srv.range_gets_with_identity;
    uint64_t rb1 = srv.range_bytes_sent;
    pthread_mutex_unlock(&srv.mu);

    printf("  cold point-lookup on >10MB DB: range_gets=%" PRIu64 " identity=%" PRIu64 " bytes_read=%" PRIu64 "\n",
           rg1, rg_id, rb1);
    CHECK(rg1 > 0, "cold open issued Range GETs");
    CHECK(rg_id == rg1, "every Range GET sent Accept-Encoding: identity");
    CHECK(rb1 < 512ULL * 1024ULL, "cold point-lookup read <5% of >10MB DB");

    /* Reopen with warm Tier-2 disk cache -> ZERO additional Range GETs! */
    sqlite3 *rdb2 = NULL;
    CHECK(sqlite3_open_v2(uri, &rdb2, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK, "warm cache reopen");
    int64_t plen2 = -1;
    CHECK(query_i64(rdb2, "SELECT length(payload) FROM blobs WHERE id = 1400;", &plen2) == SQLITE_OK && plen2 == 4000,
          "warm cache lookup succeeded");
    sqlite3_close(rdb2);

    pthread_mutex_lock(&srv.mu);
    uint64_t rg2 = srv.range_gets;
    pthread_mutex_unlock(&srv.mu);
    CHECK(rg2 == rg1, "Tier-2 disk cache served reopen with 0 new Range GETs");

    rm_rf(cache_dir);
    mock_gcs_stop(&srv);
}

/* =========================================================================
 * Test 5: Auth & Token Rotation (16-thread 401 Single-Flight, token_file,
 *         GCE_METADATA_HOST proactive refresh, ADC, STORAGE_EMULATOR_HOST)
 * ========================================================================= */

typedef struct Sf401Arg {
    GcsAuthProvider *auth;
    uint64_t         failed_gen;
    TestBarrier     *bar;
    int              ok;
    char             got_tok[128];
} Sf401Arg;

static void *sf_401_worker(void *arg) {
    Sf401Arg *a = (Sf401Arg *)arg;
    test_barrier_wait(a->bar);
    int rc = gcs_auth_invalidate_and_refresh(a->auth, a->failed_gen, NULL, NULL);
    if (rc == GCS_AUTH_ERR) { a->ok = 0; return NULL; }
    size_t tlen = 0;
    uint64_t tgen = 0;
    if (gcs_auth_get_token_sync(a->auth, a->got_tok, sizeof(a->got_tok), &tlen, &tgen) == GCS_AUTH_OK &&
        tgen > a->failed_gen) {
        a->ok = 1;
    } else {
        a->ok = 0;
    }
    return NULL;
}

typedef struct E2e401Arg {
    sqlite3     *db;
    TestBarrier *bar;
    int          id;
    int          ok;
} E2e401Arg;

static void *e2e_401_reader(void *arg) {
    E2e401Arg *a = (E2e401Arg *)arg;
    test_barrier_wait(a->bar);
    int rc1 = exec_sql(a->db, "PRAGMA sync_remote;");
    int64_t v = -1;
    int rc2 = query_i64(a->db, "SELECT v FROM t_rot WHERE id = 1;", &v);
    a->ok = (rc1 == SQLITE_OK && rc2 == SQLITE_OK && v == 99);
    return NULL;
}

static void run_test_auth_and_rotation(int force_curl) {
    printf("\n=== Test 5 (%s): Auth Chain, 16-Thread 401 Single-Flight & Metadata Refresh ===\n",
           force_curl ? "libcurl" : "http/1.1");
    setenv("KVIST_GCS_FORCE_CURL", force_curl ? "1" : "0", 1);

    /* 5a. Direct 16-thread single-flight 401 refresh assertion against delayed MockAuthServer */
    {
        MockAuthServer msrv;
        CHECK(mock_auth_start(&msrv, "meta-tok", 3600) == 0, "mock metadata server started");
        msrv.delay_ms = 40; /* ensure all 16 threads collide while refresh is in flight */

        GcsAuthConfig cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.mode = GCS_AUTH_METADATA;
        snprintf(cfg.metadata_host, sizeof(cfg.metadata_host), "127.0.0.1:%d", msrv.port);

        GcsAuthProvider *auth = gcs_auth_create(&cfg);
        CHECK(auth != NULL, "GcsAuthProvider created for metadata");

        char tok1[128] = "";
        size_t tlen = 0;
        uint64_t gen1 = 0;
        CHECK(gcs_auth_get_token_sync(auth, tok1, sizeof(tok1), &tlen, &gen1) == GCS_AUTH_OK,
              "initial metadata token fetch succeeded");
        CHECK(strcmp(tok1, "meta-tok-1") == 0 && gen1 == 1, "initial token is meta-tok-1 gen=1");
        pthread_mutex_lock(&msrv.mu);
        int flavor_ok = msrv.last_meta_flavor_ok;
        pthread_mutex_unlock(&msrv.mu);
        CHECK(flavor_ok == 1, "Metadata-Flavor: Google header sent");
        CHECK(gcs_auth_refresh_count(auth) == 1, "refresh_count == 1 after initial fetch");

        /* Launch 16 concurrent threads all reporting 401 for gen1 */
        TestBarrier bar;
        test_barrier_init(&bar, 16);
        Sf401Arg args[16];
        pthread_t ths[16];
        for (int i = 0; i < 16; i++) {
            memset(&args[i], 0, sizeof(args[i]));
            args[i].auth = auth;
            args[i].failed_gen = gen1;
            args[i].bar = &bar;
            pthread_create(&ths[i], NULL, sf_401_worker, &args[i]);
        }
        int all_ok = 1;
        for (int i = 0; i < 16; i++) {
            pthread_join(ths[i], NULL);
            if (!args[i].ok || strcmp(args[i].got_tok, "meta-tok-2") != 0) all_ok = 0;
        }
        test_barrier_destroy(&bar);

        pthread_mutex_lock(&msrv.mu);
        uint64_t mf = msrv.meta_fetches;
        pthread_mutex_unlock(&msrv.mu);
        CHECK(all_ok, "all 16 concurrent 401 callers received meta-tok-2");
        CHECK(mf == 2, "EXACTLY 1 refresh happened across 16 concurrent 401s (total fetches=2)");
        CHECK(gcs_auth_refresh_count(auth) == 2, "provider refresh_count == 2");

        gcs_auth_destroy(auth);
        mock_auth_stop(&msrv);
    }

    /* 5b. End-to-end 16-thread gs:// token_file rotation + 401 retry */
    {
        MockGcsServer srv;
        CHECK(mock_gcs_start(&srv) == 0, "mock GCS started for token_file test");
        snprintf(srv.expected_bearer, sizeof(srv.expected_bearer), "file-tok-v1");

        char tf_path[256];
        snprintf(tf_path, sizeof(tf_path), "/tmp/kvist_gcs_tok_%d_%d.txt", (int)getpid(), force_curl);
        FILE *fp = fopen(tf_path, "wb");
        CHECK(fp != NULL, "create token_file");
        fprintf(fp, "file-tok-v1\n");
        fclose(fp);

        char uri[512];
        snprintf(uri, sizeof(uri),
                 "gs://test-bucket/rot?endpoint=http://127.0.0.1:%d&auth=token_file&token_file=%s",
                 srv.port, tf_path);

        sqlite3 *wdb = NULL;
        CHECK(sqlite3_open_v2(uri, &wdb, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL) == SQLITE_OK, "open rot db");
        CHECK(exec_sql(wdb, "CREATE TABLE t_rot (id INTEGER PRIMARY KEY, v INTEGER); INSERT INTO t_rot VALUES (1, 99);") == SQLITE_OK,
              "seed rot db");

        /* Open 16 reader connections sharing the same S3SharedClient + GcsAuthProvider */
        sqlite3 *rdbs[16];
        for (int i = 0; i < 16; i++) {
            rdbs[i] = NULL;
            CHECK(sqlite3_open_v2(uri, &rdbs[i], SQLITE_OPEN_READONLY, NULL) == SQLITE_OK, "open rot reader");
        }

        /* Rotate server expected token AND token_file (write tmp + rename) */
        char tf_tmp[300];
        snprintf(tf_tmp, sizeof(tf_tmp), "%s.tmp", tf_path);
        fp = fopen(tf_tmp, "wb");
        CHECK(fp != NULL, "create rotated token_file tmp");
        if (fp) {
            fprintf(fp, "  file-tok-v2-rotated \r\n");
            fclose(fp);
        }
        rename(tf_tmp, tf_path);

        pthread_mutex_lock(&srv.mu);
        snprintf(srv.expected_bearer, sizeof(srv.expected_bearer), "file-tok-v2-rotated");
        pthread_mutex_unlock(&srv.mu);

        /* All 16 threads simultaneously sync & query -> transparently recover via token_file refresh */
        TestBarrier bar;
        test_barrier_init(&bar, 16);
        E2e401Arg rargs[16];
        pthread_t rths[16];
        for (int i = 0; i < 16; i++) {
            rargs[i].db = rdbs[i];
            rargs[i].bar = &bar;
            rargs[i].id = i;
            rargs[i].ok = 0;
            pthread_create(&rths[i], NULL, e2e_401_reader, &rargs[i]);
        }
        int all_ok = 1;
        for (int i = 0; i < 16; i++) {
            pthread_join(rths[i], NULL);
            if (!rargs[i].ok) all_ok = 0;
            sqlite3_close(rdbs[i]);
        }
        test_barrier_destroy(&bar);
        sqlite3_close(wdb);

        CHECK(all_ok, "all 16 concurrent gs:// readers succeeded across token_file rotation");
        unlink(tf_path);
        mock_gcs_stop(&srv);
    }

    /* 5c. GCE_METADATA_HOST proactive refresh before expiry + end-to-end gs:// */
    {
        MockAuthServer msrv;
        CHECK(mock_auth_start(&msrv, "gce-tok", 4) == 0, "mock metadata server (4s TTL) started");
        MockGcsServer srv;
        CHECK(mock_gcs_start(&srv) == 0, "mock GCS started for metadata test");
        snprintf(srv.expected_bearer, sizeof(srv.expected_bearer), "gce-tok-1");

        char mhost[64];
        snprintf(mhost, sizeof(mhost), "127.0.0.1:%d", msrv.port);
        setenv("GCE_METADATA_HOST", mhost, 1);

        char uri[512];
        snprintf(uri, sizeof(uri),
                 "gs://test-bucket/meta?endpoint=http://127.0.0.1:%d&auth=metadata",
                 srv.port);

        sqlite3 *db = NULL;
        CHECK(sqlite3_open_v2(uri, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL) == SQLITE_OK,
              "open gs:// with GCE_METADATA_HOST");
        CHECK(exec_sql(db, "CREATE TABLE m (id INTEGER PRIMARY KEY); INSERT INTO m VALUES (1);") == SQLITE_OK,
              "write with gce-tok-1");
        pthread_mutex_lock(&msrv.mu);
        uint64_t mf1 = msrv.meta_fetches;
        pthread_mutex_unlock(&msrv.mu);
        CHECK(mf1 == 1, "fetched gce-tok-1 once");

        /* Wait past 2.0s proactive lead time (half of 4s TTL) -> next request kicks proactive refresh! */
        sleep_ms(2150);
        CHECK(exec_sql(db, "INSERT INTO m VALUES (2);") == SQLITE_OK, "write triggers proactive refresh");
        /* Poll up to 500ms for background proactive refresh to complete */
        uint64_t mf2 = 0;
        for (int tries = 0; tries < 25; tries++) {
            sleep_ms(20);
            pthread_mutex_lock(&msrv.mu);
            mf2 = msrv.meta_fetches;
            pthread_mutex_unlock(&msrv.mu);
            if (mf2 >= 2) break;
        }
        /* Small grace for helper thread to store token under auth->mu */
        sleep_ms(50);
        CHECK(mf2 >= 2, "proactive background refresh fetched gce-tok-2 before expiry");

        /* Switch server to require the proactively refreshed token and verify write succeeds with ZERO 401s */
        pthread_mutex_lock(&srv.mu);
        snprintf(srv.expected_bearer, sizeof(srv.expected_bearer), "gce-tok-%" PRIu64, mf2);
        uint64_t pre_401 = srv.auth_401_count;
        pthread_mutex_unlock(&srv.mu);

        CHECK(exec_sql(db, "INSERT INTO m VALUES (3);") == SQLITE_OK, "write succeeded with proactively refreshed token");
        pthread_mutex_lock(&srv.mu);
        CHECK(srv.auth_401_count == pre_401, "proactive refresh avoided HTTP 401");
        pthread_mutex_unlock(&srv.mu);

        sqlite3_close(db);
        unsetenv("GCE_METADATA_HOST");
        mock_gcs_stop(&srv);
        mock_auth_stop(&msrv);
    }

    /* 5d. ADC authorized_user JSON + STORAGE_EMULATOR_HOST (no scheme) */
    {
        MockAuthServer osrv;
        CHECK(mock_auth_start(&osrv, "adc-tok", 3600) == 0, "mock OAuth server started");
        MockGcsServer srv;
        CHECK(mock_gcs_start(&srv) == 0, "mock GCS started for ADC test");
        snprintf(srv.expected_bearer, sizeof(srv.expected_bearer), "adc-tok-1");

        char adc_path[256];
        snprintf(adc_path, sizeof(adc_path), "/tmp/kvist_gcs_adc_%d_%d.json", (int)getpid(), force_curl);
        FILE *fp = fopen(adc_path, "wb");
        CHECK(fp != NULL, "create ADC JSON file");
        if (fp) {
            fprintf(fp,
                    "{\n"
                    "  \"type\": \"authorized_user\",\n"
                    "  \"client_id\": \"cid-123\",\n"
                    "  \"client_secret\": \"csec-456\",\n"
                    "  \"refresh_token\": \"rtok-789\",\n"
                    "  \"token_uri\": \"http://127.0.0.1:%d/token\"\n"
                    "}\n", osrv.port);
            fclose(fp);
        }

        char emu[64];
        snprintf(emu, sizeof(emu), "127.0.0.1:%d", srv.port);
        setenv("GOOGLE_APPLICATION_CREDENTIALS", adc_path, 1);
        setenv("STORAGE_EMULATOR_HOST", emu, 1);

        sqlite3 *db = NULL;
        CHECK(sqlite3_open_v2("gs://test-bucket/adc-db", &db,
                              SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL) == SQLITE_OK,
              "open gs:// via ADC + STORAGE_EMULATOR_HOST (auto-prepends http://)");
        CHECK(exec_sql(db, "CREATE TABLE a (x INTEGER); INSERT INTO a VALUES (42);") == SQLITE_OK,
              "ADC write succeeded");
        pthread_mutex_lock(&osrv.mu);
        uint64_t of1 = osrv.oauth_fetches;
        pthread_mutex_unlock(&osrv.mu);
        CHECK(of1 == 1, "ADC exchanged refresh_token once");
        sqlite3_close(db);

        unsetenv("GOOGLE_APPLICATION_CREDENTIALS");
        unsetenv("STORAGE_EMULATOR_HOST");
        unlink(adc_path);
        mock_gcs_stop(&srv);
        mock_auth_stop(&osrv);
    }

    /* 5e. ADC service_account RS256 JWT signing via dlopen(libcrypto) */
    {
        char pem_path[256];
        snprintf(pem_path, sizeof(pem_path), "/tmp/kvist_gcs_sa_%d_%d.pem", (int)getpid(), force_curl);
        char cmd[512];
        snprintf(cmd, sizeof(cmd),
                 "openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out %s 2>/dev/null",
                 pem_path);
        if (system(cmd) == 0) {
            FILE *pf = fopen(pem_path, "rb");
            char pem[4096];
            size_t plen = pf ? fread(pem, 1, sizeof(pem) - 1, pf) : 0;
            if (pf) fclose(pf);
            unlink(pem_path);
            pem[plen] = '\0';

            /* Escape newlines for JSON */
            char pem_esc[8192];
            size_t ei = 0;
            for (size_t i = 0; i < plen && ei + 2 < sizeof(pem_esc); i++) {
                if (pem[i] == '\n') { pem_esc[ei++] = '\\'; pem_esc[ei++] = 'n'; }
                else if (pem[i] == '\r') { /* skip */ }
                else pem_esc[ei++] = pem[i];
            }
            pem_esc[ei] = '\0';

            MockAuthServer osrv;
            CHECK(mock_auth_start(&osrv, "sa-jwt-tok", 3600) == 0, "mock OAuth server started for SA JWT");
            MockGcsServer srv;
            CHECK(mock_gcs_start(&srv) == 0, "mock GCS started for SA JWT");
            snprintf(srv.expected_bearer, sizeof(srv.expected_bearer), "sa-jwt-tok-1");

            char sa_path[256];
            snprintf(sa_path, sizeof(sa_path), "/tmp/kvist_gcs_sa_%d_%d.json", (int)getpid(), force_curl);
            FILE *fp = fopen(sa_path, "wb");
            CHECK(fp != NULL, "create SA JSON file");
            if (fp) {
                fprintf(fp,
                        "{\n"
                        "  \"type\": \"service_account\",\n"
                        "  \"client_email\": \"kvist-test@example.iam.gserviceaccount.com\",\n"
                        "  \"private_key\": \"%s\",\n"
                        "  \"token_uri\": \"http://127.0.0.1:%d/token\"\n"
                        "}\n", pem_esc, osrv.port);
                fclose(fp);
            }

            setenv("GOOGLE_APPLICATION_CREDENTIALS", sa_path, 1);
            char uri[512];
            snprintf(uri, sizeof(uri),
                     "gs://test-bucket/sa-db?endpoint=http://127.0.0.1:%d&auth=adc",
                     srv.port);
            sqlite3 *db = NULL;
            CHECK(sqlite3_open_v2(uri, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL) == SQLITE_OK,
                  "open gs:// via service_account RS256 JWT");
            CHECK(exec_sql(db, "CREATE TABLE sa (x INTEGER); INSERT INTO sa VALUES (7);") == SQLITE_OK,
                  "service_account RS256 JWT write succeeded");
            pthread_mutex_lock(&osrv.mu);
            uint64_t of2 = osrv.oauth_fetches;
            pthread_mutex_unlock(&osrv.mu);
            CHECK(of2 == 1, "service_account minted & exchanged RS256 JWT");
            sqlite3_close(db);

            unsetenv("GOOGLE_APPLICATION_CREDENTIALS");
            unlink(sa_path);
            mock_gcs_stop(&srv);
            mock_auth_stop(&osrv);
        }
    }

    /* 5f. Native GCS HMAC GOOG4-HMAC-SHA256 fallback (`auth=hmac`, zero x-amz-* headers!) */
    {
        MockGcsServer srv;
        CHECK(mock_gcs_start(&srv) == 0, "mock GCS started for HMAC test");
        /* Strict: reject ANY x-amz-* header on GCS! */
        srv.allow_amz_headers = 0;
        snprintf(srv.expected_user_proj, sizeof(srv.expected_user_proj), "hmac-proj-1");
        char uri[512];
        snprintf(uri, sizeof(uri),
                 "gs://test-bucket/hmac-db?endpoint=http://127.0.0.1:%d&auth=hmac&access_key=GOOG1TESTKEY&secret_key=testsecret123&user_project=hmac-proj-1",
                 srv.port);
        sqlite3 *db = NULL;
        CHECK(sqlite3_open_v2(uri, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL) == SQLITE_OK,
              "open gs:// with auth=hmac");
        CHECK(exec_sql(db, "CREATE TABLE hm (x INTEGER); INSERT INTO hm VALUES (5);") == SQLITE_OK,
              "gs:// auth=hmac write succeeded");
        sqlite3_close(db);
        pthread_mutex_lock(&srv.mu);
        CHECK(srv.unexpected_amz_headers == 0, "gs:// auth=hmac sent ZERO x-amz-* headers");
        CHECK(srv.goog4_auth_count == srv.total_reqs && srv.total_reqs > 0,
              "gs:// auth=hmac signed every request with GOOG4-HMAC-SHA256");
        CHECK(srv.goog4_gen_signed_puts > 0,
              "gs:// auth=hmac signed x-goog-if-generation-match in SignedHeaders");
        CHECK(srv.user_project_matches == srv.total_reqs,
              "gs:// auth=hmac sent x-goog-user-project on every request");
        CHECK(srv.bad_if_match_puts == 0 && srv.bad_inm_star_puts == 0 && srv.create_if_absent_puts > 0,
              "gs:// auth=hmac still used native x-goog-if-generation-match CAS");
        pthread_mutex_unlock(&srv.mu);
        mock_gcs_stop(&srv);
    }
}

/* =========================================================================
 * Test 6: 429 (Retry-After: 1) & 503 Throttling Resilience + 403 Fail-Fast
 * ========================================================================= */

static void run_test_429_and_503(const char *label, int force_curl) {
    printf("\n=== Test 6 (%s): 429 (Retry-After) & 503 Backoff + 403 Fail-Fast ===\n", label);
    setenv("KVIST_GCS_FORCE_CURL", force_curl ? "1" : "0", 1);

    MockGcsServer srv;
    CHECK(mock_gcs_start(&srv) == 0, "mock GCS started");

    char uri[512];
    snprintf(uri, sizeof(uri),
             "gs://test-bucket/throttle?endpoint=http://127.0.0.1:%d&auth=none",
             srv.port);

    sqlite3 *db = NULL;
    CHECK(sqlite3_open_v2(uri, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL) == SQLITE_OK, "open db");
    CHECK(exec_sql(db, "CREATE TABLE th (id INTEGER PRIMARY KEY, v INTEGER);") == SQLITE_OK, "create th");

    /* Inject 3 consecutive 429 Too Many Requests (Retry-After: 1) on meta/head PUT */
    pthread_mutex_lock(&srv.mu);
    srv.inject_429_head_puts = 3;
    pthread_mutex_unlock(&srv.mu);

    CHECK(exec_sql(db, "INSERT INTO th VALUES (1, 100);") == SQLITE_OK,
          "commit succeeded transparently after 3 consecutive 429s");

    pthread_mutex_lock(&srv.mu);
    CHECK(srv.throttle_429_sent == 3, "server actually injected 3 HTTP 429 responses");
    srv.inject_503_head_puts = 2;
    pthread_mutex_unlock(&srv.mu);

    CHECK(exec_sql(db, "INSERT INTO th VALUES (2, 200);") == SQLITE_OK,
          "commit succeeded transparently after 2 consecutive 503s");

    pthread_mutex_lock(&srv.mu);
    CHECK(srv.throttle_503_sent == 2, "server actually injected 2 HTTP 503 responses");
    /* Verify 403 fails fast with 1 attempt (no retry) */
    srv.inject_403_all = 1;
    uint64_t reqs_before_403 = srv.total_reqs;
    pthread_mutex_unlock(&srv.mu);

    int rc403 = sqlite3_exec(db, "INSERT INTO th VALUES (3, 300);", NULL, NULL, NULL);
    CHECK(rc403 != SQLITE_OK, "HTTP 403 returned error");
    pthread_mutex_lock(&srv.mu);
    uint64_t reqs_after_403 = srv.total_reqs;
    srv.inject_403_all = 0;
    pthread_mutex_unlock(&srv.mu);
    CHECK(reqs_after_403 - reqs_before_403 <= 2, "HTTP 403 failed fast without 6 retries");

    sqlite3_close(db);
    mock_gcs_stop(&srv);
}

/* =========================================================================
 * Test 7: Branching, Snapshots, Diff & GC Sweep over gs://
 * ========================================================================= */

static int count_diff_cb(void *ud, const db_diff_entry *e) {
    (void)e;
    int *cnt = (int *)ud;
    (*cnt)++;
    return 0;
}

static void run_test_branching_and_sweep(void) {
    printf("\n=== Test 7: Branching, Snapshots, Diff & GC Sweep over gs:// ===\n");
    setenv("KVIST_GCS_FORCE_CURL", "0", 1);

    MockGcsServer srv;
    CHECK(mock_gcs_start(&srv) == 0, "mock GCS started");

    char uri[512];
    snprintf(uri, sizeof(uri),
             "gs://test-bucket/brdb?endpoint=http://127.0.0.1:%d&auth=none",
             srv.port);

    db_engine *eng = NULL;
    CHECK(db_engine_open(uri, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, &eng) == DB_OK && eng != NULL,
          "db_engine_open gs://");

    /* Seed main via sqlite3 on same gs:// URI */
    sqlite3 *db = NULL;
    CHECK(sqlite3_open_v2(uri, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL) == SQLITE_OK, "open main");
    CHECK(exec_sql(db, "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT); INSERT INTO items VALUES (1, 'a');") == SQLITE_OK,
          "seed main");
    sqlite3_close(db);

    /* Create snapshot v1 and branch feat */
    CHECK(db_engine_snapshot_create(eng, "v1", NULL) == DB_OK, "create snapshot v1 on gs://");
    CHECK(db_engine_branch_create(eng, "feat", DB_REF_BRANCH, "main") == DB_OK, "create branch feat on gs://");

    /* Write on branch feat using gs://...?branch=feat */
    char feat_uri[560];
    snprintf(feat_uri, sizeof(feat_uri), "%s&branch=feat", uri);
    sqlite3 *fdb = NULL;
    CHECK(sqlite3_open_v2(feat_uri, &fdb, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL) == SQLITE_OK,
          "open gs:// branch=feat");
    CHECK(exec_sql(fdb, "INSERT INTO items VALUES (2, 'b'), (3, 'c');") == SQLITE_OK,
          "write rows on branch feat");
    sqlite3_close(fdb);

    /* Structural diff between snapshot v1 and branch feat */
    int diff_rows = 0;
    db_diff_stats dstats;
    memset(&dstats, 0, sizeof(dstats));
    CHECK(db_engine_diff(eng, DB_REF_SNAPSHOT, "v1", DB_REF_BRANCH, "feat", 0,
                         count_diff_cb, &diff_rows, &dstats) == DB_OK,
          "db_engine_diff v1 -> feat over gs://");
    CHECK(diff_rows >= 2, "diff reported new rows on feat");

    /* Delete branch & snapshot and run GC sweep */
    CHECK(db_engine_branch_delete(eng, "feat") == DB_OK, "delete branch feat");
    CHECK(db_engine_snapshot_delete(eng, "v1") == DB_OK, "delete snapshot v1");

    db_sweep_stats sstats;
    memset(&sstats, 0, sizeof(sstats));
    CHECK(db_engine_sweep_objects(eng, 0, &sstats) == DB_OK, "db_engine_sweep_objects over gs://");

    pthread_mutex_lock(&srv.mu);
    CHECK(srv.delete_204_count > 0, "GC sweep issued DELETEs on gs://");
    CHECK(srv.bad_if_match_puts == 0 && srv.bad_inm_star_puts == 0,
          "branching/registry/sweep strictly obeyed GCS XML API CAS");
    pthread_mutex_unlock(&srv.mu);

    db_engine_close(eng);
    mock_gcs_stop(&srv);
}

/* =========================================================================
 * Test 8: Ambiguous commits. The server stores meta/head and then answers 5xx.
 * A blind retry sees 412 from its own write; reporting that as a conflict makes
 * the engine delete segments the stored meta/head points at.
 * ========================================================================= */

static void run_test_ambiguous_commit(const char *label, int force_curl) {
    printf("\n=== Test 8 (%s): Stored-Then-5xx Commit Keeps Live Segments ===\n", label);
    setenv("KVIST_GCS_FORCE_CURL", force_curl ? "1" : "0", 1);
    static const int codes[] = { 408, 500, 502, 503, 504 };
    for (size_t k = 0; k < sizeof(codes) / sizeof(codes[0]); k++) {
        MockGcsServer srv;
        CHECK(mock_gcs_start(&srv) == 0, "mock GCS started");
        char uri[512];
        snprintf(uri, sizeof(uri), "gs://test-bucket/amb?endpoint=http://127.0.0.1:%d&auth=none", srv.port);
        sqlite3 *db = NULL;
        CHECK(sqlite3_open_v2(uri, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL) == SQLITE_OK, "open db");
        CHECK(exec_sql(db, "CREATE TABLE amb (id INTEGER PRIMARY KEY, b BLOB);") == SQLITE_OK, "create amb");
        CHECK(exec_sql(db, "BEGIN;") == SQLITE_OK, "begin");
        for (int i = 1; i <= 200; i++) {
            char sql[96];
            snprintf(sql, sizeof(sql), "INSERT INTO amb VALUES (%d, zeroblob(3000));", i);
            if (exec_sql(db, sql) != SQLITE_OK) { CHECK(0, "insert amb"); break; }
        }
        pthread_mutex_lock(&srv.mu);
        srv.commit_then_status = codes[k];
        pthread_mutex_unlock(&srv.mu);
        int rc = sqlite3_exec(db, "COMMIT;", NULL, NULL, NULL);
        CHECK(rc != SQLITE_OK, "ambiguous 5xx commit returned an error instead of claiming success");

        /* Same-handle GC & follow-up write must NOT delete the ambiguous landed segment! */
        (void)sqlite3_mvcc_gc_objects(db, NULL, 0, 0);
        int rc_next = sqlite3_exec(db, "INSERT INTO amb VALUES (201, zeroblob(3000));", NULL, NULL, NULL);
        CHECK(rc_next == SQLITE_OK, "follow-up write on same handle converged after ambiguous 5xx");
        sqlite3_close(db);

        pthread_mutex_lock(&srv.mu);
        int fired = (srv.commit_then_status == 0);
        pthread_mutex_unlock(&srv.mu);
        CHECK(fired, "5xx was injected after the store");

        sqlite3 *chk = NULL;
        int64_t n = -1, bytes = -1;
        int orc = sqlite3_open_v2(uri, &chk, SQLITE_OPEN_READONLY, NULL);
        int q1 = orc == SQLITE_OK ? query_i64(chk, "SELECT COUNT(*) FROM amb;", &n) : orc;
        int q2 = orc == SQLITE_OK ? query_i64(chk, "SELECT SUM(length(b)) FROM amb;", &bytes) : orc;
        printf("  HTTP %d after store: COMMIT rc=%d, cold reopen rows=%" PRId64 " bytes=%" PRId64 "\n",
               codes[k], rc, n, bytes);
        CHECK(q1 == SQLITE_OK && q2 == SQLITE_OK && n == 201 && bytes == 603000,
              "stored commit + follow-up write stay fully readable after an ambiguous 5xx");
        sqlite3_close(chk);
        mock_gcs_stop(&srv);
    }
}

/* =========================================================================
 * Test 9: Security & Edge Cases (CRLF rejection, path_style=0, missing gen,
 *         401 during failing proactive refresh, shutdown waker, chunked auth)
 * ========================================================================= */

static void test_count_wake_cb(void *ctx) {
    atomic_int *cnt = (atomic_int *)ctx;
    atomic_fetch_add(cnt, 1);
}

static void run_test_security_and_edge_cases(void) {
    printf("\n=== Test 9: Security & Edge-Case Regression Suite ===\n");
    setenv("KVIST_GCS_FORCE_CURL", "0", 1);

    /* 9a. CRLF header injection rejected in URI params, token_file, and metadata_host */
    {
        sqlite3 *db = NULL;
        int rc1 = sqlite3_open_v2(
            "gs://test-bucket/crlf1?endpoint=http://127.0.0.1:4443&auth=bearer&bearer_token=good%0d%0aX-Evil:%201",
            &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL);
        if (db) sqlite3_close(db);
        CHECK(rc1 != SQLITE_OK, "CRLF in bearer_token rejected at open");

        db = NULL;
        int rc2 = sqlite3_open_v2(
            "gs://test-bucket/crlf2?endpoint=http://127.0.0.1:4443&auth=none&user_project=proj%0d%0aX-Evil:%201",
            &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL);
        if (db) sqlite3_close(db);
        CHECK(rc2 != SQLITE_OK, "CRLF in user_project rejected at open");

        /* Embedded NUL (%00) must also be rejected rather than silently truncating */
        db = NULL;
        int rc3 = sqlite3_open_v2(
            "gs://test-bucket/nul1?endpoint=http://127.0.0.1:4443&auth=bearer&bearer_token=good%00evil",
            &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL);
        if (db) sqlite3_close(db);
        CHECK(rc3 != SQLITE_OK, "embedded NUL (%00) in bearer_token rejected at open");

        db = NULL;
        int rc4 = sqlite3_open_v2(
            "gs://test-bucket/nul2?endpoint=http://127.0.0.1:4443&auth=none&user_project=proj%00evil",
            &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL);
        if (db) sqlite3_close(db);
        CHECK(rc4 != SQLITE_OK, "embedded NUL (%00) in user_project rejected at open");

        db = NULL;
        int rc5 = sqlite3_open_v2(
            "gs://test-bucket/nul3?endpoint=http://127.0.0.1:4443&auth=token_file&token_file=/tmp/ok%00.txt",
            &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL);
        if (db) sqlite3_close(db);
        CHECK(rc5 != SQLITE_OK, "embedded NUL (%00) in token_file rejected at open");

        char tf[256];
        snprintf(tf, sizeof(tf), "/tmp/kvist_gcs_crlf_tf_%d.txt", (int)getpid());
        FILE *fp = fopen(tf, "wb");
        CHECK(fp != NULL, "create CRLF token_file");
        if (fp) {
            fprintf(fp, "tok1\r\nX-Evil: 1\n");
            fclose(fp);
        }

        GcsAuthConfig gcfg;
        memset(&gcfg, 0, sizeof(gcfg));
        gcfg.mode = GCS_AUTH_TOKEN_FILE;
        snprintf(gcfg.token_file, sizeof(gcfg.token_file), "%s", tf);
        GcsAuthProvider *p = gcs_auth_create(&gcfg);
        CHECK(p != NULL, "token_file provider created");
        char out[128];
        size_t olen = 0;
        uint64_t ogen = 0;
        CHECK(gcs_auth_get_token_sync(p, out, sizeof(out), &olen, &ogen) == GCS_AUTH_ERR,
              "internal CRLF in token_file rejected");
        gcs_auth_destroy(p);
        unlink(tf);

        memset(&gcfg, 0, sizeof(gcfg));
        gcfg.mode = GCS_AUTH_METADATA;
        snprintf(gcfg.metadata_host, sizeof(gcfg.metadata_host), "127.0.0.1:1234/bad\r\nX-Evil: 1");
        p = gcs_auth_create(&gcfg);
        CHECK(p != NULL, "metadata provider created");
        CHECK(gcs_auth_get_token_sync(p, out, sizeof(out), &olen, &ogen) == GCS_AUTH_ERR,
              "CRLF in metadata_host rejected");
        gcs_auth_destroy(p);
    }

    /* 9b. gs:// stays path-style even when endpoint= and path_style=0 are passed */
    {
        MockGcsServer srv;
        CHECK(mock_gcs_start(&srv) == 0, "mock GCS started for path_style=0 test");
        char uri[512];
        snprintf(uri, sizeof(uri),
                 "gs://test-bucket/ps0?endpoint=http://127.0.0.1:%d&auth=none&path_style=0",
                 srv.port);
        sqlite3 *db = NULL;
        CHECK(sqlite3_open_v2(uri, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL) == SQLITE_OK,
              "open gs:// with path_style=0");
        CHECK(exec_sql(db, "CREATE TABLE p (x INTEGER); INSERT INTO p VALUES (1);") == SQLITE_OK,
              "gs:// write with path_style=0 succeeded");
        sqlite3_close(db);

        pthread_mutex_lock(&srv.mu);
        int found_bucket_path = 0;
        for (MockGcsObj *o = srv.objs; o; o = o->next) {
            if (strncmp(o->key, "/test-bucket/ps0/", 17) == 0) {
                found_bucket_path = 1;
                break;
            }
        }
        pthread_mutex_unlock(&srv.mu);
        CHECK(found_bucket_path == 1, "gs:// preserved path-style /<bucket>/... despite path_style=0");
        mock_gcs_stop(&srv);
    }

    /* 9c. Missing x-goog-generation fails fast on CAS PUT (never falls back to If-Match) */
    {
        MockGcsServer srv;
        CHECK(mock_gcs_start(&srv) == 0, "mock GCS started for missing-gen test");
        char uri[512];
        snprintf(uri, sizeof(uri),
                 "gs://test-bucket/nogen?endpoint=http://127.0.0.1:%d&auth=none",
                 srv.port);
        sqlite3 *db = NULL;
        CHECK(sqlite3_open_v2(uri, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL) == SQLITE_OK,
              "open gs:// nogen db");
        CHECK(exec_sql(db, "CREATE TABLE ng (id INTEGER PRIMARY KEY);") == SQLITE_OK,
              "initial create-if-absent succeeded");
        /* Server omits x-goog-generation on the next response -> cached head token lacks g:<digits> */
        pthread_mutex_lock(&srv.mu);
        srv.omit_goog_gen = 1;
        pthread_mutex_unlock(&srv.mu);
        CHECK(exec_sql(db, "INSERT INTO ng VALUES (1);") == SQLITE_OK,
              "update with valid prior gen succeeded (server omitted x-goog-generation in response)");
        /* Next CAS PUT sees raw ETag without g:<digits> -> must fail fast without sending If-Match */
        int rc2 = sqlite3_exec(db, "INSERT INTO ng VALUES (2);", NULL, NULL, NULL);
        CHECK(rc2 != SQLITE_OK, "CAS PUT without valid x-goog-generation failed fast");
        sqlite3_close(db);

        pthread_mutex_lock(&srv.mu);
        CHECK(srv.bad_if_match_puts == 0, "zero unsafe If-Match fallback headers sent on GCS");
        pthread_mutex_unlock(&srv.mu);
        mock_gcs_stop(&srv);
    }

    /* 9d. 401 arriving during an in-flight failing proactive refresh invalidates rejected token */
    {
        MockAuthServer msrv;
        CHECK(mock_auth_start(&msrv, "proact-tok", 2) == 0, "mock auth server started for proactive-401 test");
        msrv.delay_ms = 120;
        msrv.fail_after_fetches = 1;

        GcsAuthConfig cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.mode = GCS_AUTH_METADATA;
        snprintf(cfg.metadata_host, sizeof(cfg.metadata_host), "127.0.0.1:%d", msrv.port);
        GcsAuthProvider *auth = gcs_auth_create(&cfg);
        CHECK(auth != NULL, "auth provider created");

        char tok[128] = "";
        size_t tlen = 0;
        uint64_t gen1 = 0;
        CHECK(gcs_auth_get_token_sync(auth, tok, sizeof(tok), &tlen, &gen1) == GCS_AUTH_OK && gen1 == 1,
              "initial token fetched (gen=1)");

        /* Wait past 1.0s proactive lead time (half of 2s TTL), then kick proactive refresh */
        sleep_ms(1100);
        char tok_dup[128] = "";
        uint64_t gen_dup = 0;
        CHECK(gcs_auth_try_get_token(auth, tok_dup, sizeof(tok_dup), &tlen, &gen_dup, NULL, NULL) == GCS_AUTH_OK,
              "try_get_token kicked proactive refresh");

        /* Immediately report 401 for gen1 while proactive refresh is still in flight */
        atomic_int woke = 0;
        int irc = gcs_auth_invalidate_and_refresh(auth, gen1, test_count_wake_cb, &woke);
        CHECK(irc == GCS_AUTH_PENDING, "401 coalesced onto in-flight proactive refresh");

        /* Wait for the failing proactive refresh to complete */
        for (int i = 0; i < 40 && atomic_load(&woke) == 0; i++) sleep_ms(20);
        CHECK(atomic_load(&woke) == 1, "coalesced 401 waiter woken when proactive refresh failed");

        /* Rejected token MUST NOT be reused! */
        int grc = gcs_auth_try_get_token(auth, tok_dup, sizeof(tok_dup), &tlen, &gen_dup, NULL, NULL);
        CHECK(grc == GCS_AUTH_ERR, "revoked token not reused after failing proactive refresh");

        gcs_auth_destroy(auth);
        mock_auth_stop(&msrv);
    }

    /* 9e. gcs_auth_destroy cancels in-flight HTTP quickly and never invokes pending wake callbacks */
    {
        MockAuthServer msrv;
        CHECK(mock_auth_start(&msrv, "stop-tok", 3600) == 0, "mock auth server started for shutdown-waker test");
        msrv.delay_ms = 2000;

        GcsAuthConfig cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.mode = GCS_AUTH_METADATA;
        snprintf(cfg.metadata_host, sizeof(cfg.metadata_host), "127.0.0.1:%d", msrv.port);
        GcsAuthProvider *auth = gcs_auth_create(&cfg);
        CHECK(auth != NULL, "auth provider created for shutdown test");

        atomic_int woke = 0;
        char tok[128] = "";
        size_t tlen = 0;
        uint64_t tgen = 0;
        CHECK(gcs_auth_try_get_token(auth, tok, sizeof(tok), &tlen, &tgen, test_count_wake_cb, &woke) == GCS_AUTH_PENDING,
              "initial fetch pending with wake callback registered");
        struct timespec t0, t1;
        clock_gettime(CLOCK_MONOTONIC, &t0);
        gcs_auth_destroy(auth);
        clock_gettime(CLOCK_MONOTONIC, &t1);
        int64_t elapsed_ms = (int64_t)(t1.tv_sec - t0.tv_sec) * 1000LL +
                             (int64_t)(t1.tv_nsec - t0.tv_nsec) / 1000000LL;
        CHECK(atomic_load(&woke) == 0, "gcs_auth_destroy did not invoke pending wake callback");
        CHECK(elapsed_ms < 800, "gcs_auth_destroy cancelled in-flight 2s auth fetch quickly");

        mock_auth_stop(&msrv);
    }

    /* 9f. Chunked Transfer-Encoding metadata response via verified Bedrock parser */
    {
        MockAuthServer msrv;
        CHECK(mock_auth_start(&msrv, "chunk-tok", 3600) == 0, "mock auth server started for chunked test");
        msrv.send_chunked = 1;

        GcsAuthConfig cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.mode = GCS_AUTH_METADATA;
        snprintf(cfg.metadata_host, sizeof(cfg.metadata_host), "127.0.0.1:%d", msrv.port);
        GcsAuthProvider *auth = gcs_auth_create(&cfg);
        CHECK(auth != NULL, "auth provider created for chunked test");

        char tok[128] = "";
        size_t tlen = 0;
        uint64_t tgen = 0;
        CHECK(gcs_auth_get_token_sync(auth, tok, sizeof(tok), &tlen, &tgen) == GCS_AUTH_OK &&
              strcmp(tok, "chunk-tok-1") == 0,
              "chunked metadata response decoded cleanly via verified Bedrock parser");
        gcs_auth_destroy(auth);
        mock_auth_stop(&msrv);
    }

    /* 9g. Proactive refresh failure respects cooldown (no unbounded refresh storm) */
    {
        MockAuthServer msrv;
        CHECK(mock_auth_start(&msrv, "cool-tok", 2) == 0, "mock auth server started for proactive cooldown test");
        msrv.fail_after_fetches = 1;

        GcsAuthConfig cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.mode = GCS_AUTH_METADATA;
        snprintf(cfg.metadata_host, sizeof(cfg.metadata_host), "127.0.0.1:%d", msrv.port);
        GcsAuthProvider *auth = gcs_auth_create(&cfg);
        CHECK(auth != NULL, "auth provider created for proactive cooldown test");

        char tok[128] = "";
        size_t tlen = 0;
        uint64_t tgen = 0;
        CHECK(gcs_auth_get_token_sync(auth, tok, sizeof(tok), &tlen, &tgen) == GCS_AUTH_OK && tgen == 1,
              "initial fetch succeeded before proactive cooldown test");

        /* Enter proactive window (>1.0s of 2s TTL), then hammer try_get_token 20 times over 200ms */
        sleep_ms(1100);
        for (int i = 0; i < 20; i++) {
            CHECK(gcs_auth_try_get_token(auth, tok, sizeof(tok), &tlen, &tgen, NULL, NULL) == GCS_AUTH_OK,
                  "try_get_token still serves valid token during failing proactive refresh");
            sleep_ms(10);
        }
        pthread_mutex_lock(&msrv.mu);
        uint64_t mf = msrv.meta_fetches;
        pthread_mutex_unlock(&msrv.mu);
        CHECK(mf == 2, "proactive refresh failure respected cooldown (only 1 failed attempt, not a storm)");

        gcs_auth_destroy(auth);
        mock_auth_stop(&msrv);
    }

    /* 9h. Trailing slash on GCE_METADATA_HOST does not produce double-slash URL */
    {
        MockAuthServer msrv;
        CHECK(mock_auth_start(&msrv, "slash-tok", 3600) == 0, "mock auth server started for trailing-slash test");
        GcsAuthConfig cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.mode = GCS_AUTH_METADATA;
        snprintf(cfg.metadata_host, sizeof(cfg.metadata_host), "http://127.0.0.1:%d///", msrv.port);
        GcsAuthProvider *auth = gcs_auth_create(&cfg);
        CHECK(auth != NULL, "auth provider created for trailing-slash metadata_host");

        char tok[128] = "";
        size_t tlen = 0;
        uint64_t tgen = 0;
        CHECK(gcs_auth_get_token_sync(auth, tok, sizeof(tok), &tlen, &tgen) == GCS_AUTH_OK &&
              strcmp(tok, "slash-tok-1") == 0,
              "GCE_METADATA_HOST with trailing slashes fetched token cleanly");
        gcs_auth_destroy(auth);
        mock_auth_stop(&msrv);
    }

    /* 9i. Atomic rename of token_file with identical mtime & size detected via st_ino */
    {
        char tf[256], tf_tmp[300];
        snprintf(tf, sizeof(tf), "/tmp/kvist_gcs_ino_%d.txt", (int)getpid());
        snprintf(tf_tmp, sizeof(tf_tmp), "%s.tmp", tf);

        FILE *fp = fopen(tf, "wb");
        CHECK(fp != NULL, "create st_ino token_file");
        if (fp) { fprintf(fp, "same-len-01\n"); fclose(fp); }
        struct stat st1;
        CHECK(stat(tf, &st1) == 0, "stat initial token_file");

        GcsAuthConfig cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.mode = GCS_AUTH_TOKEN_FILE;
        snprintf(cfg.token_file, sizeof(cfg.token_file), "%s", tf);
        GcsAuthProvider *auth = gcs_auth_create(&cfg);
        CHECK(auth != NULL, "token_file provider created for st_ino test");

        char tok[128] = "";
        size_t tlen = 0;
        uint64_t gen1 = 0, gen2 = 0;
        CHECK(gcs_auth_get_token_sync(auth, tok, sizeof(tok), &tlen, &gen1) == GCS_AUTH_OK &&
              strcmp(tok, "same-len-01") == 0,
              "initial token read for st_ino test");

        /* Atomic rename with exact same byte length AND preserved mtime -> only st_ino differs */
        fp = fopen(tf_tmp, "wb");
        CHECK(fp != NULL, "create rotated st_ino tmp");
        if (fp) { fprintf(fp, "same-len-02\n"); fclose(fp); }
        struct timespec times[2];
#if defined(__APPLE__)
        times[0] = st1.st_atimespec;
        times[1] = st1.st_mtimespec;
#else
        times[0] = st1.st_atim;
        times[1] = st1.st_mtim;
#endif
        (void)utimensat(AT_FDCWD, tf_tmp, times, 0);
        CHECK(rename(tf_tmp, tf) == 0, "atomic rename token_file");

        /* Wait past 1s background stat interval, then kick & observe background reload without 401 */
        sleep_ms(1050);
        int rotated = 0;
        for (int tries = 0; tries < 25; tries++) {
            if (gcs_auth_try_get_token(auth, tok, sizeof(tok), &tlen, &gen2, NULL, NULL) == GCS_AUTH_OK &&
                strcmp(tok, "same-len-02") == 0) {
                rotated = 1;
                break;
            }
            sleep_ms(20);
        }
        CHECK(rotated == 1 && gen2 > gen1,
              "token_file atomic rename with identical mtime & size detected via st_ino");

        gcs_auth_destroy(auth);
        unlink(tf);
    }

    /* 9j. Explicit GOOGLE_APPLICATION_CREDENTIALS fails fast on missing file;
     *     explicit URI HMAC takes precedence over ambient ~/.config/gcloud ADC */
    {
        GcsAuthConfig bad_adc;
        memset(&bad_adc, 0, sizeof(bad_adc));
        bad_adc.mode = GCS_AUTH_AUTO;
        bad_adc.adc_is_explicit = 1;
        snprintf(bad_adc.adc_path, sizeof(bad_adc.adc_path), "/tmp/kvist_nonexistent_adc_%d.json", (int)getpid());
        GcsAuthProvider *p_bad = gcs_auth_create(&bad_adc);
        CHECK(p_bad == NULL, "explicit GOOGLE_APPLICATION_CREDENTIALS missing file fails fast in auth=auto");
        if (p_bad) gcs_auth_destroy(p_bad);

        /* Valid ambient ADC file on disk, but explicit URI HMAC credentials must win in auth=auto */
        char amb_adc[256];
        snprintf(amb_adc, sizeof(amb_adc), "/tmp/kvist_ambient_adc_%d.json", (int)getpid());
        FILE *fp = fopen(amb_adc, "wb");
        CHECK(fp != NULL, "create ambient ADC file");
        if (fp) {
            fprintf(fp,
                    "{\"type\":\"authorized_user\",\"client_id\":\"c\",\"client_secret\":\"s\",\"refresh_token\":\"r\"}\n");
            fclose(fp);
        }
        GcsAuthConfig uri_hmac;
        memset(&uri_hmac, 0, sizeof(uri_hmac));
        uri_hmac.mode = GCS_AUTH_AUTO;
        uri_hmac.has_hmac = 1;
        uri_hmac.hmac_from_uri = 1;
        uri_hmac.adc_is_explicit = 0;
        snprintf(uri_hmac.adc_path, sizeof(uri_hmac.adc_path), "%s", amb_adc);
        GcsAuthProvider *p_hmac = gcs_auth_create(&uri_hmac);
        CHECK(p_hmac != NULL && gcs_auth_resolved_mode(p_hmac) == GCS_AUTH_HMAC,
              "explicit URI HMAC takes precedence over ambient gcloud ADC in auth=auto");
        gcs_auth_destroy(p_hmac);
        unlink(amb_adc);
    }
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    printf("Kvist Native Google Cloud Storage (gs://) Backend Test Suite\n");
    printf("=============================================================\n");

    /* Run core suite on POSIX HTTP/1.1 reactor (`g_s3_http_ops`) */
    run_test_cas_and_segments("http/1.1", 0);
    run_test_conditional_304("http/1.1", 0);
    run_test_cold_range_and_cache("http/1.1", 0);
    run_test_auth_and_rotation(0);
    run_test_429_and_503("http/1.1", 0);
    run_test_branching_and_sweep();
    run_test_ambiguous_commit("http/1.1", 0);
    run_test_security_and_edge_cases();

    /* Run full transport matrix on `libcurl` HTTP/2 reactor (`g_s3_curl_ops`) */
    run_test_cas_and_segments("libcurl", 1);
    run_test_conditional_304("libcurl", 1);
    run_test_cold_range_and_cache("libcurl", 1);
    run_test_auth_and_rotation(1);
    run_test_429_and_503("libcurl", 1);
    run_test_ambiguous_commit("libcurl", 1);

    unsetenv("KVIST_GCS_FORCE_CURL");

    printf("\n=============================================================\n");
    printf("GCS Backend Suite Summary: %d passed, %d failed\n", g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
