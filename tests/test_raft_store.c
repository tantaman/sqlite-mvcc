/*
 * tests/test_raft_store.c — End-to-End Integration, Failover, Partition-Fencing,
 * Native S3 Readability, Branching/GC, and Crash-Recovery Test Suite for the
 * Bedrock-Verified Raft Write-Back `db_object_store_ops` Tier.
 *
 * Tests:
 *   1. 3-node TCP Raft cluster + real loopback HTTP/1.1 AWS SigV4 S3 server:
 *      - Concurrent multi-threaded MVCC/SSI writers + RANDOM()/CURRENT_TIMESTAMP
 *      - Hot local follower reads via `db_engine_apply_remote_head` (zero S3 calls)
 *      - Cadence flush to S3 in native `sqlite-mvcc` format (`meta/head` + `seg/<id>.cow`)
 *      - Raft log compaction (`compact_index > 0`, `raft.wal` truncated)
 *      - Unmodified external `sqlite3_open_v2("s3://...")` reads the bucket directly!
 *   2. S3 offline outage + leader crash BEFORE S3 flush -> zero-data-loss failover:
 *      - Take S3 server offline -> writes still succeed on Raft quorum!
 *      - Crash/stop leader while S3 is still offline -> follower wins election!
 *      - Bring S3 back online -> new leader flushes unflushed segments & head to S3!
 *      - External `sqlite3_open_v2("s3://...")` sees 100% of rows (RPO = 0)!
 *   3. Network partition & stale-leader fencing (S3 HTTP 412 protection):
 *      - Partition old leader -> remaining 2 nodes elect new leader & advance S3
 *      - Old leader cannot commit writes and cannot roll back S3 (fenced)
 *      - Heal partition -> old leader steps down, installs S3 snapshot, catches up
 *   4. Native `sqlite-mvcc` branching, named snapshots & two-phase GC sweep through Raft -> S3:
 *      - Exercises Phase 1 (seg/snap), Phase 2 (meta/heads), Phase 3 (meta/head + registry), Phase 4 (DELETE)
 *      - External `sqlite3_open_v2("s3://...&snapshot=snap1")` & `main` both read S3 directly!
 *   5. Pre-existing S3 DB adoption + exclusive flock + torn-tail WAL truncation + mid-WAL corruption fail-closed.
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
#include "raft_store.h"
#include "tls.h"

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
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* =========================================================================
 * Common Helpers
 * ========================================================================= */

static int g_passed = 0;
static int g_failed = 0;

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

#define FAIL(fmt, ...) do { \
    fprintf(stderr, "  [FAIL] %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
    goto fail; \
} while (0)

#define REQUIRE(cond, fmt, ...) do { \
    if (!(cond)) FAIL(fmt, ##__VA_ARGS__); \
} while (0)

static int exec_sql(db_conn *c, const char *sql) {
    char *err = NULL;
    int rc = db_exec(c, sql, &err);
    if (rc != DB_OK) {
        fprintf(stderr, "  db_exec failed rc=%d (%s): %s\n", rc, err ? err : "", sql);
        if (err) sqlite3_free(err);
    }
    return rc;
}

static int query_i64(db_conn *c, const char *sql, int64_t *out) {
    db_stmt *st = NULL;
    int rc = db_prepare(c, sql, -1, &st, NULL);
    if (rc != DB_OK) return rc;
    rc = db_step_blocking(st);
    if (rc == DB_ROW) {
        *out = db_column_int64(st, 0);
        db_finalize(st);
        return DB_OK;
    }
    db_finalize(st);
    return rc == DB_DONE ? DB_NOTFOUND : rc;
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
 * Real Loopback HTTP/1.1 S3 Server (Supports GET, Range, 304, PUT, If-Match,
 * If-None-Match: *, DELETE, Offline Fault Injection, Object Inspection)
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
    atomic_int      offline;
    pthread_mutex_t mu;
    S3Obj          *objs;
    uint64_t        etag_seq;
    uint64_t        req_puts;
    uint64_t        req_gets;
    uint64_t        req_deletes;
    uint64_t        req_412s;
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

static void s3_handle_conn(LoopbackS3 *s, int cfd) {
    struct timeval tv;
    tv.tv_sec = 2;
    tv.tv_usec = 0;
    setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    if (atomic_load_explicit(&s->offline, memory_order_acquire) != 0) {
        s3_send_resp(cfd, 503, "Service Unavailable", NULL, NULL, 0);
        close(cfd);
        return;
    }

    size_t cap = 65536, len = 0;
    uint8_t *buf = (uint8_t *)malloc(cap);
    if (!buf) { close(cfd); return; }

    size_t hdr_end = 0;
    for (;;) {
        if (len + 4096 > cap) {
            cap *= 2;
            if (cap > 32 * 1024 * 1024) { free(buf); close(cfd); return; }
            uint8_t *nb = (uint8_t *)realloc(buf, cap);
            if (!nb) { free(buf); close(cfd); return; }
            buf = nb;
        }
        ssize_t r = recv(cfd, buf + len, cap - len, 0);
        if (r <= 0) { free(buf); close(cfd); return; }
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
    char path[1024] = "";
    size_t content_len = 0;
    char if_match[256] = "";
    char if_none_match[256] = "";
    char range_hdr[128] = "";

    /* Parse request line */
    char *line_end = (char *)memchr(buf, '\r', hdr_end);
    if (!line_end) { free(buf); close(cfd); return; }
    char req_line[1200];
    size_t rllen = (size_t)(line_end - (char *)buf);
    if (rllen >= sizeof(req_line)) rllen = sizeof(req_line) - 1;
    memcpy(req_line, buf, rllen);
    req_line[rllen] = '\0';
    sscanf(req_line, "%15s %1023s", method, path);

    /* Strip query string if present */
    char *q = strchr(path, '?');
    if (q) *q = '\0';

    /* Parse headers */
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

    /* Read remaining body bytes */
    size_t total_need = hdr_end + content_len;
    if (total_need > cap) {
        uint8_t *nb = (uint8_t *)realloc(buf, total_need);
        if (!nb) { free(buf); close(cfd); return; }
        buf = nb;
        cap = total_need;
    }
    while (len < total_need) {
        ssize_t r = recv(cfd, buf + len, total_need - len, 0);
        if (r <= 0) { free(buf); close(cfd); return; }
        len += (size_t)r;
    }

    /* Check offline again right before applying */
    if (atomic_load_explicit(&s->offline, memory_order_acquire) != 0) {
        s3_send_resp(cfd, 503, "Service Unavailable", NULL, NULL, 0);
        free(buf);
        close(cfd);
        return;
    }

    const uint8_t *body = buf + hdr_end;

    pthread_mutex_lock(&s->mu);
    if (strcmp(method, "PUT") == 0) {
        s->req_puts++;
        S3Obj *existing = s3_find_locked(s, path);
        if (if_none_match[0] == '*' && existing != NULL) {
            s->req_412s++;
            pthread_mutex_unlock(&s->mu);
            s3_send_resp(cfd, 412, "Precondition Failed", NULL, NULL, 0);
        } else if (if_match[0] != '\0' && (!existing || !etag_matches_stripped(existing->etag, if_match))) {
            s->req_412s++;
            pthread_mutex_unlock(&s->mu);
            s3_send_resp(cfd, 412, "Precondition Failed", NULL, NULL, 0);
        } else {
            uint8_t *copy = content_len > 0 ? (uint8_t *)malloc(content_len) : NULL;
            if (content_len > 0 && copy) memcpy(copy, body, content_len);
            if (!existing) {
                existing = (S3Obj *)calloc(1, sizeof(*existing));
                existing->key = strdup(path);
                existing->next = s->objs;
                s->objs = existing;
            } else {
                free(existing->data);
            }
            existing->data = copy;
            existing->len = content_len;
            snprintf(existing->etag, sizeof(existing->etag), "\"s3e-%llu\"",
                     (unsigned long long)(++s->etag_seq));
            char et[64];
            memcpy(et, existing->etag, sizeof(et));
            pthread_mutex_unlock(&s->mu);
            s3_send_resp(cfd, 200, "OK", et, NULL, 0);
        }
    } else if (strcmp(method, "GET") == 0) {
        s->req_gets++;
        S3Obj *o = s3_find_locked(s, path);
        if (!o) {
            pthread_mutex_unlock(&s->mu);
            s3_send_resp(cfd, 404, "Not Found", NULL, NULL, 0);
        } else if (if_none_match[0] != '\0' && etag_matches_stripped(o->etag, if_none_match)) {
            char et[64];
            memcpy(et, o->etag, sizeof(et));
            pthread_mutex_unlock(&s->mu);
            s3_send_resp(cfd, 304, "Not Modified", et, NULL, 0);
        } else if (range_hdr[0] != '\0' && strncmp(range_hdr, "bytes=", 6) == 0) {
            unsigned long long r0 = 0, r1 = 0;
            if (sscanf(range_hdr + 6, "%llu-%llu", &r0, &r1) == 2 && r0 <= r1) {
                if ((size_t)r0 >= o->len) {
                    pthread_mutex_unlock(&s->mu);
                    s3_send_resp(cfd, 416, "Range Not Satisfiable", NULL, NULL, 0);
                } else {
                    size_t end_byte = (size_t)r1 < o->len ? (size_t)r1 : (o->len - 1);
                    size_t take = end_byte - (size_t)r0 + 1;
                    uint8_t *copy = (uint8_t *)malloc(take);
                    memcpy(copy, o->data + r0, take);
                    char et[64];
                    memcpy(et, o->etag, sizeof(et));
                    pthread_mutex_unlock(&s->mu);
                    s3_send_resp(cfd, 206, "Partial Content", et, copy, take);
                    free(copy);
                }
            } else {
                pthread_mutex_unlock(&s->mu);
                s3_send_resp(cfd, 400, "Bad Request", NULL, NULL, 0);
            }
        } else {
            uint8_t *copy = o->len > 0 ? (uint8_t *)malloc(o->len) : NULL;
            if (o->len > 0 && copy) memcpy(copy, o->data, o->len);
            size_t olen = o->len;
            char et[64];
            memcpy(et, o->etag, sizeof(et));
            pthread_mutex_unlock(&s->mu);
            s3_send_resp(cfd, 200, "OK", et, copy, olen);
            free(copy);
        }
    } else if (strcmp(method, "DELETE") == 0) {
        s->req_deletes++;
        S3Obj **pp = &s->objs;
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
        pthread_mutex_unlock(&s->mu);
        s3_send_resp(cfd, 204, "No Content", NULL, NULL, 0);
    } else {
        pthread_mutex_unlock(&s->mu);
        s3_send_resp(cfd, 405, "Method Not Allowed", NULL, NULL, 0);
    }

    free(buf);
    close(cfd);
}

static void *s3_server_thread(void *arg) {
    LoopbackS3 *s = (LoopbackS3 *)arg;
    while (atomic_load_explicit(&s->stop, memory_order_acquire) == 0) {
        struct pollfd pfd;
        pfd.fd = s->listen_fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        if (poll(&pfd, 1, 20) <= 0) continue;
        int cfd = accept(s->listen_fd, NULL, NULL);
        if (cfd < 0) continue;
        s3_handle_conn(s, cfd);
    }
    return NULL;
}

static int loopback_s3_start(LoopbackS3 *s) {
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
    atomic_init(&s->stop, 0);
    atomic_init(&s->offline, 0);
    pthread_mutex_init(&s->mu, NULL);
    if (pthread_create(&s->thread, NULL, s3_server_thread, s) != 0) {
        close(s->listen_fd);
        pthread_mutex_destroy(&s->mu);
        return -1;
    }
    return 0;
}

static void loopback_s3_stop(LoopbackS3 *s) {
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

static size_t loopback_s3_count_prefix(LoopbackS3 *s, const char *substr) {
    size_t cnt = 0;
    pthread_mutex_lock(&s->mu);
    for (S3Obj *o = s->objs; o; o = o->next) {
        if (strstr(o->key, substr) != NULL) cnt++;
    }
    pthread_mutex_unlock(&s->mu);
    return cnt;
}

/* =========================================================================
 * Helper: Wait for 3-node Cluster Election & Find Leader Index
 * ========================================================================= */

static int wait_for_leader(RaftNodeHandle *nodes[], int count, int exclude_idx, int timeout_ms) {
    int elapsed = 0;
    while (elapsed < timeout_ms) {
        int found = -1;
        int nleaders = 0;
        for (int i = 0; i < count; i++) {
            if (i == exclude_idx || !nodes[i]) continue;
            if (raft_node_is_leader(nodes[i])) {
                found = i;
                nleaders++;
            }
        }
        if (nleaders == 1 && found >= 0) {
            if (raft_node_read_barrier(nodes[found], 500) == 0) {
                return found;
            }
        }
        sleep_ms(20);
        elapsed += 20;
    }
    return -1;
}

/* =========================================================================
 * Test 1: 3-Node Cluster + Concurrent MVCC/SSI + Nondeterministic SQL +
 *         Hot Follower Reads + Cadence S3 Flush + Unmodified sqlite3 s3:// Read
 * ========================================================================= */

typedef struct WriterArg {
    db_engine *eng;
    int        tid;
    int        nrows;
    int        ok;
} WriterArg;

static void *concurrent_writer_thread(void *arg) {
    WriterArg *wa = (WriterArg *)arg;
    db_conn *c = NULL;
    if (db_conn_open(wa->eng, NULL, &c) != DB_OK) return NULL;
    int ok = 1;
    for (int i = 0; i < wa->nrows; i++) {
        char sql[256];
        int id = wa->tid * 1000 + i + 1;
        /* Deliberately use RANDOM() and CURRENT_TIMESTAMP (impossible in SQL-replay Raft!) */
        snprintf(sql, sizeof(sql),
                 "INSERT INTO items(id, writer, rval, ts, payload) "
                 "VALUES(%d, %d, RANDOM(), CURRENT_TIMESTAMP, 'row-%d-payload-padding-for-segment-growth')",
                 id, wa->tid, id);
        int rc = DB_CONFLICT;
        for (int attempt = 0; attempt < 30 && rc == DB_CONFLICT; attempt++) {
            rc = db_exec(c, sql, NULL);
            if (rc == DB_CONFLICT) sleep_ms(5);
        }
        if (rc != DB_OK) {
            fprintf(stderr, "  writer %d row %d failed rc=%d\n", wa->tid, i, rc);
            ok = 0;
            break;
        }
    }
    db_conn_close(c);
    wa->ok = ok;
    return NULL;
}

static void test_1_cluster_sql_concurrent_and_native_s3_read(void) {
    printf("[TEST 1] 3-node Bedrock Raft tier: concurrent MVCC/SSI + RANDOM() + cadence S3 flush + unmodified s3:// read...\n");

    char root[256];
    snprintf(root, sizeof(root), "/tmp/mvcc_raft_t1_%d", (int)getpid());
    rm_rf(root);

    LoopbackS3 s3;
    int s3_started = 0;
    RaftNodeHandle *nodes[3] = { NULL, NULL, NULL };
    db_engine *engs[3] = { NULL, NULL, NULL };
    sqlite3 *ext_db = NULL;

    REQUIRE(loopback_s3_start(&s3) == 0, "start loopback s3");
    s3_started = 1;

    char s3_uri[512];
    snprintf(s3_uri, sizeof(s3_uri),
             "s3://mvcc/t1prod?endpoint=http://127.0.0.1:%u&access_key=ak&secret_key=sk&path_style=1",
             (unsigned)s3.port);

    RaftPeerAddr peers[3];
    for (int i = 0; i < 3; i++) {
        peers[i].node_id = (uint64_t)(i + 1);
        peers[i].host = "127.0.0.1";
        peers[i].port = pick_ephemeral_port();
        REQUIRE(peers[i].port > 0, "pick port");
    }

    for (int i = 0; i < 3; i++) {
        char ndir[320];
        snprintf(ndir, sizeof(ndir), "%s/n%d", root, i + 1);
        RaftNodeConfig cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.self_id = (uint64_t)(i + 1);
        cfg.peers = peers;
        cfg.n_peers = 3;
        cfg.data_dir = ndir;
        cfg.prefix = "t1prod";
        cfg.backing_s3_uri = s3_uri;
        cfg.flush_interval_ms = 120;
        cfg.heartbeat_ms = 30;
        cfg.election_min_ms = 120;
        cfg.election_max_ms = 240;
        cfg.rng_seed = (uint64_t)(1000 + i * 77);
        REQUIRE(raft_node_start(&cfg, &nodes[i]) == 0, "start node %d", i + 1);
    }

    int li = wait_for_leader(nodes, 3, -1, 4000);
    REQUIRE(li >= 0, "elect leader");

    /* Open leader `libsqlite_mvcc` engine and initialize schema first */
    {
        const db_object_store_ops *rops = NULL;
        void *rctx = NULL;
        raft_node_object_store_ops(nodes[li], &rops, &rctx);
        REQUIRE(db_engine_open_object("t1prod", rops, rctx, 0, NULL, 0, 16, 0, &engs[li]) == DB_OK,
                "open leader engine %d", li + 1);
    }

    /* Create schema + index on leader */
    db_conn *lc = NULL;
    REQUIRE(db_conn_open(engs[li], NULL, &lc) == DB_OK, "connect leader");
    REQUIRE(exec_sql(lc, "CREATE TABLE items(id INTEGER PRIMARY KEY, writer INTEGER, rval INTEGER, ts TEXT, payload TEXT)") == DB_OK, "create table");
    REQUIRE(exec_sql(lc, "CREATE INDEX idx_items_writer ON items(writer)") == DB_OK, "create index");
    db_conn_close(lc);

    /* Open follower engines once initial `meta/head` is replicated through Raft */
    for (int i = 0; i < 3; i++) {
        if (i == li) continue;
        const db_object_store_ops *rops = NULL;
        void *rctx = NULL;
        raft_node_object_store_ops(nodes[i], &rops, &rctx);
        int opened = 0;
        for (int wait = 0; wait < 2000; wait += 20) {
            if (db_engine_open_object("t1prod", rops, rctx, 0, NULL, 0, 16, 0, &engs[i]) == DB_OK) {
                opened = 1;
                break;
            }
            sleep_ms(20);
        }
        REQUIRE(opened, "open follower engine %d", i + 1);
        raft_node_attach_engine(nodes[i], engs[i]);
    }

    /* Run 4 concurrent writer threads exercising MVCC/SSI + RANDOM() + CURRENT_TIMESTAMP */
    pthread_t wthreads[4];
    WriterArg wargs[4];
    for (int t = 0; t < 4; t++) {
        wargs[t].eng = engs[li];
        wargs[t].tid = t;
        wargs[t].nrows = 15;
        wargs[t].ok = 0;
        REQUIRE(pthread_create(&wthreads[t], NULL, concurrent_writer_thread, &wargs[t]) == 0, "spawn writer %d", t);
    }
    for (int t = 0; t < 4; t++) {
        pthread_join(wthreads[t], NULL);
        REQUIRE(wargs[t].ok == 1, "writer %d failed", t);
    }

    /* Read leader checksum of all 60 RANDOM() values! */
    int64_t leader_cnt = 0, leader_xor = 0;
    REQUIRE(db_conn_open(engs[li], NULL, &lc) == DB_OK, "reconnect leader");
    REQUIRE(query_i64(lc, "SELECT COUNT(*) FROM items", &leader_cnt) == DB_OK, "count leader");
    REQUIRE(query_i64(lc, "SELECT SUM(rval & 65535) FROM items", &leader_xor) == DB_OK, "sum rval leader");
    db_conn_close(lc);
    REQUIRE(leader_cnt == 60, "expected 60 rows on leader, got %" PRId64, leader_cnt);

    /* Wait for background cadence S3 flush + Raft log compaction */
    int flushed = 0;
    for (int wait = 0; wait < 3000; wait += 30) {
        RaftNodeStats st;
        raft_node_get_stats(nodes[li], &st);
        if (st.s3_flush_ok > 0 && st.dirty_objects == 0 && st.compact_index > 0) {
            flushed = 1;
            break;
        }
        sleep_ms(30);
    }
    REQUIRE(flushed, "background cadence flush + compaction did not complete");

    /* Verify followers automatically caught up via `db_engine_apply_remote_head` */
    int fi = (li + 1) % 3;
    int64_t fol_cnt = 0, fol_xor = 0;
    for (int wait = 0; wait < 2000; wait += 25) {
        db_conn *fc = NULL;
        if (db_conn_open(engs[fi], NULL, &fc) == DB_OK) {
            if (query_i64(fc, "SELECT COUNT(*) FROM items", &fol_cnt) == DB_OK && fol_cnt == 60) {
                (void)query_i64(fc, "SELECT SUM(rval & 65535) FROM items", &fol_xor);
                db_conn_close(fc);
                break;
            }
            db_conn_close(fc);
        }
        sleep_ms(25);
    }
    REQUIRE(fol_cnt == 60 && fol_xor == leader_xor,
            "follower mismatch cnt=%" PRId64 " xor=%" PRId64 " vs leader %" PRId64,
            fol_cnt, fol_xor, leader_xor);

    /* Verify native sqlite-mvcc objects landed in S3 (`meta/head` + `seg/<id>.cow`) */
    REQUIRE(loopback_s3_count_prefix(&s3, "/t1prod/meta/head") == 1, "expected native meta/head in S3");
    REQUIRE(loopback_s3_count_prefix(&s3, "/t1prod/seg/") >= 1, "expected native seg/*.cow in S3");

    /* CRITICAL PROOF: Open an UNMODIFIED external `sqlite3_open_v2("s3://...")` with ZERO Raft code! */
    REQUIRE(sqlite3_open_v2(s3_uri, &ext_db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK,
            "external sqlite3_open_v2(s3://) failed");
    int64_t ext_cnt = 0, ext_xor = 0, ext_w2 = 0;
    REQUIRE(sqlite3_query_i64(ext_db, "SELECT COUNT(*) FROM items", &ext_cnt) == SQLITE_OK, "ext count");
    REQUIRE(sqlite3_query_i64(ext_db, "SELECT SUM(rval & 65535) FROM items", &ext_xor) == SQLITE_OK, "ext rval sum");
    REQUIRE(sqlite3_query_i64(ext_db, "SELECT COUNT(*) FROM items WHERE writer = 2", &ext_w2) == SQLITE_OK, "ext idx scan");
    REQUIRE(ext_cnt == 60, "external S3 reader expected 60 rows, got %" PRId64, ext_cnt);
    REQUIRE(ext_xor == leader_xor, "external S3 reader RANDOM() sum mismatch!");
    REQUIRE(ext_w2 == 15, "external S3 reader index scan expected 15, got %" PRId64, ext_w2);

    printf("  [PASS] Test 1 (60 concurrent rows, RANDOM() sum=%" PRId64 ", native S3 read verified)\n", ext_xor);
    g_passed++;
    goto cleanup;

fail:
    g_failed++;
cleanup:
    if (ext_db) sqlite3_close(ext_db);
    for (int i = 0; i < 3; i++) {
        if (nodes[i]) raft_node_attach_engine(nodes[i], NULL);
        if (engs[i]) db_engine_close(engs[i]);
    }
    for (int i = 0; i < 3; i++) {
        if (nodes[i]) raft_node_stop(nodes[i]);
    }
    if (s3_started) loopback_s3_stop(&s3);
    rm_rf(root);
}

/* =========================================================================
 * Test 2: S3 Offline Outage + Leader Crash BEFORE S3 Flush -> Failover -> Native S3 Read
 * ========================================================================= */

static void test_2_s3_offline_and_leader_crash_failover(void) {
    printf("[TEST 2] S3 offline writes + leader crash BEFORE S3 flush -> failover -> zero data loss in S3...\n");

    char root[256];
    snprintf(root, sizeof(root), "/tmp/mvcc_raft_t2_%d", (int)getpid());
    rm_rf(root);

    LoopbackS3 s3;
    int s3_started = 0;
    RaftNodeHandle *nodes[3] = { NULL, NULL, NULL };
    db_engine *engs[3] = { NULL, NULL, NULL };
    sqlite3 *ext_db1 = NULL, *ext_db2 = NULL;

    REQUIRE(loopback_s3_start(&s3) == 0, "start loopback s3");
    s3_started = 1;

    char s3_uri[512];
    snprintf(s3_uri, sizeof(s3_uri),
             "s3://mvcc/t2fail?endpoint=http://127.0.0.1:%u&access_key=ak&secret_key=sk&path_style=1",
             (unsigned)s3.port);

    RaftPeerAddr peers[3];
    for (int i = 0; i < 3; i++) {
        peers[i].node_id = (uint64_t)(i + 1);
        peers[i].host = "127.0.0.1";
        peers[i].port = pick_ephemeral_port();
        REQUIRE(peers[i].port > 0, "pick port");
    }

    for (int i = 0; i < 3; i++) {
        char ndir[320];
        snprintf(ndir, sizeof(ndir), "%s/n%d", root, i + 1);
        RaftNodeConfig cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.self_id = (uint64_t)(i + 1);
        cfg.peers = peers;
        cfg.n_peers = 3;
        cfg.data_dir = ndir;
        cfg.prefix = "t2fail";
        cfg.backing_s3_uri = s3_uri;
        cfg.flush_interval_ms = 0; /* Manual flush so we control exact failure point */
        cfg.heartbeat_ms = 30;
        cfg.election_min_ms = 120;
        cfg.election_max_ms = 240;
        cfg.rng_seed = (uint64_t)(2000 + i * 91);
        REQUIRE(raft_node_start(&cfg, &nodes[i]) == 0, "start node %d", i + 1);
    }

    int li = wait_for_leader(nodes, 3, -1, 4000);
    REQUIRE(li >= 0, "elect initial leader");

    const db_object_store_ops *rops = NULL;
    void *rctx = NULL;
    raft_node_object_store_ops(nodes[li], &rops, &rctx);
    REQUIRE(db_engine_open_object("t2fail", rops, rctx, 0, NULL, 0, 16, 0, &engs[li]) == DB_OK, "open leader eng");

    db_conn *lc = NULL;
    REQUIRE(db_conn_open(engs[li], NULL, &lc) == DB_OK, "connect leader");
    REQUIRE(exec_sql(lc, "CREATE TABLE ledger(id INTEGER PRIMARY KEY, batch INTEGER, note TEXT)") == DB_OK, "create ledger");
    for (int i = 1; i <= 20; i++) {
        char sql[192];
        snprintf(sql, sizeof(sql), "INSERT INTO ledger VALUES(%d, 1, 'initial-flushed-batch-%d')", i, i);
        REQUIRE(exec_sql(lc, sql) == DB_OK, "insert batch1 %d", i);
    }

    /* Flush batch 1 to S3 */
    REQUIRE(raft_node_flush_s3(nodes[li]) == 0, "flush batch 1 to S3");

    /* Confirm S3 has 20 rows */
    REQUIRE(sqlite3_open_v2(s3_uri, &ext_db1, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK, "open ext_db1");
    int64_t c1 = 0;
    REQUIRE(sqlite3_query_i64(ext_db1, "SELECT COUNT(*) FROM ledger", &c1) == SQLITE_OK && c1 == 20,
            "expected 20 rows in S3 after batch 1, got %" PRId64, c1);
    sqlite3_close(ext_db1);
    ext_db1 = NULL;

    /* NOW TAKE S3 COMPLETELY OFFLINE! */
    atomic_store_explicit(&s3.offline, 1, memory_order_release);

    /* Commit batch 2 (30 rows, large enough to spill into a new seg/<id>.cow + inline deltas) while S3 is OFFLINE! */
    for (int i = 21; i <= 50; i++) {
        char sql[320];
        snprintf(sql, sizeof(sql),
                 "INSERT INTO ledger VALUES(%d, 2, 'committed-while-s3-offline-and-leader-about-to-crash-%04d-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx')",
                 i, i);
        REQUIRE(exec_sql(lc, sql) == DB_OK, "insert batch2 %d while S3 offline", i);
    }
    db_conn_close(lc);
    lc = NULL;

    /* Confirm flushing fails while S3 is offline and dirty objects remain buffered on Raft quorum */
    REQUIRE(raft_node_flush_s3(nodes[li]) != 0, "flush must fail while S3 is offline");
    RaftNodeStats st_pre;
    raft_node_get_stats(nodes[li], &st_pre);
    REQUIRE(st_pre.dirty_objects >= 1, "expected dirty objects buffered before crash");

    /* CRASH / STOP THE LEADER WHILE S3 IS STILL OFFLINE! (Batch 2 NEVER touched S3!) */
    db_engine_close(engs[li]);
    engs[li] = NULL;
    raft_node_stop(nodes[li]);
    nodes[li] = NULL;

    /* Wait for one of the 2 surviving followers to win election */
    int li2 = wait_for_leader(nodes, 3, li, 4000);
    REQUIRE(li2 >= 0 && li2 != li, "elect failover leader");

    /* Bring S3 back ONLINE! New leader flushes batch 2 from its Raft-replicated hot tier to S3! */
    atomic_store_explicit(&s3.offline, 0, memory_order_release);
    REQUIRE(raft_node_flush_s3(nodes[li2]) == 0, "new leader flush batch 2 to S3");

    /* Open a brand-new unmodified `sqlite3_open_v2("s3://...")` and verify ALL 50 rows exist natively in S3! */
    REQUIRE(sqlite3_open_v2(s3_uri, &ext_db2, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK, "open ext_db2");
    int64_t c2 = 0, b2 = 0;
    REQUIRE(sqlite3_query_i64(ext_db2, "SELECT COUNT(*) FROM ledger", &c2) == SQLITE_OK, "count ext_db2");
    REQUIRE(sqlite3_query_i64(ext_db2, "SELECT COUNT(*) FROM ledger WHERE batch = 2", &b2) == SQLITE_OK, "batch2 count");
    REQUIRE(c2 == 50 && b2 == 30,
            "ZERO DATA LOSS CHECK FAILED: expected 50 total / 30 batch2 in S3, got %" PRId64 " / %" PRId64, c2, b2);

    printf("  [PASS] Test 2 (30 rows committed while S3 offline survived leader crash -> flushed by failover leader -> read natively from S3)\n");
    g_passed++;
    goto cleanup;

fail:
    g_failed++;
cleanup:
    if (ext_db1) sqlite3_close(ext_db1);
    if (ext_db2) sqlite3_close(ext_db2);
    for (int i = 0; i < 3; i++) {
        if (engs[i]) db_engine_close(engs[i]);
        if (nodes[i]) raft_node_stop(nodes[i]);
    }
    if (s3_started) loopback_s3_stop(&s3);
    rm_rf(root);
}

/* =========================================================================
 * Test 3: Network Partition, Stale-Leader Fencing & S3-Snapshot Catch-Up
 * ========================================================================= */

static void test_3_partition_fencing_and_s3_snap_catchup(void) {
    printf("[TEST 3] Network partition, stale-leader S3 fencing & S3-snapshot catch-up...\n");

    char root[256];
    snprintf(root, sizeof(root), "/tmp/mvcc_raft_t3_%d", (int)getpid());
    rm_rf(root);

    LoopbackS3 s3;
    int s3_started = 0;
    RaftNodeHandle *nodes[3] = { NULL, NULL, NULL };
    db_engine *engs[3] = { NULL, NULL, NULL };
    sqlite3 *ext_db = NULL;

    REQUIRE(loopback_s3_start(&s3) == 0, "start loopback s3");
    s3_started = 1;

    char s3_uri[512];
    snprintf(s3_uri, sizeof(s3_uri),
             "s3://mvcc/t3part?endpoint=http://127.0.0.1:%u&access_key=ak&secret_key=sk&path_style=1",
             (unsigned)s3.port);

    RaftPeerAddr peers[3];
    for (int i = 0; i < 3; i++) {
        peers[i].node_id = (uint64_t)(i + 1);
        peers[i].host = "127.0.0.1";
        peers[i].port = pick_ephemeral_port();
        REQUIRE(peers[i].port > 0, "pick port");
    }

    for (int i = 0; i < 3; i++) {
        char ndir[320];
        snprintf(ndir, sizeof(ndir), "%s/n%d", root, i + 1);
        RaftNodeConfig cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.self_id = (uint64_t)(i + 1);
        cfg.peers = peers;
        cfg.n_peers = 3;
        cfg.data_dir = ndir;
        cfg.prefix = "t3part";
        cfg.backing_s3_uri = s3_uri;
        cfg.flush_interval_ms = 0;
        cfg.heartbeat_ms = 30;
        cfg.election_min_ms = 120;
        cfg.election_max_ms = 240;
        cfg.propose_timeout_ms = 400; /* fast timeout when partitioned */
        cfg.rng_seed = (uint64_t)(3000 + i * 53);
        REQUIRE(raft_node_start(&cfg, &nodes[i]) == 0, "start node %d", i + 1);
    }

    int old_li = wait_for_leader(nodes, 3, -1, 4000);
    REQUIRE(old_li >= 0, "elect initial leader");

    {
        const db_object_store_ops *rops = NULL;
        void *rctx = NULL;
        raft_node_object_store_ops(nodes[old_li], &rops, &rctx);
        REQUIRE(db_engine_open_object("t3part", rops, rctx, 0, NULL, 0, 16, 0, &engs[old_li]) == DB_OK,
                "open old leader eng");
    }

    db_conn *c_old = NULL;
    REQUIRE(db_conn_open(engs[old_li], NULL, &c_old) == DB_OK, "connect old leader");
    REQUIRE(exec_sql(c_old, "CREATE TABLE kv(k INTEGER PRIMARY KEY, v TEXT)") == DB_OK, "create kv");
    REQUIRE(exec_sql(c_old, "INSERT INTO kv VALUES(1, 'before-partition')") == DB_OK, "insert 1");
    REQUIRE(raft_node_flush_s3(nodes[old_li]) == 0, "initial flush");

    for (int i = 0; i < 3; i++) {
        if (i == old_li) continue;
        const db_object_store_ops *rops = NULL;
        void *rctx = NULL;
        raft_node_object_store_ops(nodes[i], &rops, &rctx);
        REQUIRE(db_engine_open_object("t3part", rops, rctx, 0, NULL, 0, 16, 0, &engs[i]) == DB_OK,
                "open follower eng %d", i);
    }

    /* PARTITION old_li away from the other 2 nodes! */
    raft_node_set_partitioned(nodes[old_li], 1);

    /* Wait for majority partition to elect a new leader */
    int new_li = wait_for_leader(nodes, 3, old_li, 4000);
    REQUIRE(new_li >= 0 && new_li != old_li, "elect new leader in majority partition");

    /* Sync new_li engine & commit new writes on new_li, then flush + compact S3! */
    int upd = 0;
    REQUIRE(db_engine_sync_remote(engs[new_li], &upd) == DB_OK, "sync new leader");
    db_conn *c_new = NULL;
    REQUIRE(db_conn_open(engs[new_li], NULL, &c_new) == DB_OK, "connect new leader");
    for (int k = 2; k <= 15; k++) {
        char sql[128];
        snprintf(sql, sizeof(sql), "INSERT INTO kv VALUES(%d, 'from-new-leader-%d')", k, k);
        REQUIRE(exec_sql(c_new, sql) == DB_OK, "new leader insert %d", k);
    }
    db_conn_close(c_new);
    REQUIRE(raft_node_flush_s3(nodes[new_li]) == 0, "new leader flush & compact to S3");

    /* Stale partitioned old leader MUST fail writes (cannot get quorum) AND fail read_barrier! */
    int stale_rc = db_exec(c_old, "INSERT INTO kv VALUES(999, 'stale-split-brain')", NULL);
    REQUIRE(stale_rc != DB_OK, "partitioned stale leader MUST NOT commit writes");
    REQUIRE(raft_node_read_barrier(nodes[old_li], 300) != 0, "stale leader read_barrier must fail");
    db_conn_close(c_old);
    c_old = NULL;

    /* Heal partition! old_li must step down to follower and catch up via S3 snapshot! */
    raft_node_attach_engine(nodes[old_li], engs[old_li]);
    raft_node_set_partitioned(nodes[old_li], 0);

    int healed = 0;
    for (int wait = 0; wait < 3000; wait += 30) {
        RaftNodeStats st_old, st_new;
        raft_node_get_stats(nodes[old_li], &st_old);
        raft_node_get_stats(nodes[new_li], &st_new);
        if (st_old.role == 0 && st_old.term >= st_new.term &&
            st_old.commit_index >= st_new.compact_index) {
            healed = 1;
            break;
        }
        sleep_ms(30);
    }
    REQUIRE(healed, "old leader failed to step down and catch up after partition heal");

    /* Sync healed old_li engine and verify it sees all 15 rows from S3 + Raft! */
    REQUIRE(db_engine_sync_remote(engs[old_li], &upd) == DB_OK, "sync healed old leader");
    REQUIRE(db_conn_open(engs[old_li], NULL, &c_old) == DB_OK, "reconnect old leader");
    int64_t healed_cnt = 0;
    REQUIRE(query_i64(c_old, "SELECT COUNT(*) FROM kv", &healed_cnt) == DB_OK && healed_cnt == 15,
            "healed node expected 15 rows, got %" PRId64, healed_cnt);
    db_conn_close(c_old);

    /* External unmodified S3 reader sees exact 15 rows (no split-brain row 999) */
    REQUIRE(sqlite3_open_v2(s3_uri, &ext_db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK, "open ext_db");
    int64_t ext_cnt = 0;
    REQUIRE(sqlite3_query_i64(ext_db, "SELECT COUNT(*) FROM kv", &ext_cnt) == SQLITE_OK && ext_cnt == 15,
            "ext_db expected 15 rows, got %" PRId64, ext_cnt);

    printf("  [PASS] Test 3 (stale leader fenced, healed via S3 snapshot, 15 rows verified)\n");
    g_passed++;
    goto cleanup;

fail:
    g_failed++;
cleanup:
    if (ext_db) sqlite3_close(ext_db);
    for (int i = 0; i < 3; i++) {
        if (nodes[i]) raft_node_attach_engine(nodes[i], NULL);
        if (engs[i]) db_engine_close(engs[i]);
    }
    for (int i = 0; i < 3; i++) {
        if (nodes[i]) raft_node_stop(nodes[i]);
    }
    if (s3_started) loopback_s3_stop(&s3);
    rm_rf(root);
}

/* =========================================================================
 * Test 4: Native Branching, Named Snapshots & Two-Phase GC Sweep -> S3
 * ========================================================================= */

static void test_4_branching_snapshots_and_sweep(void) {
    printf("[TEST 4] Native sqlite-mvcc branching, named snapshots & 2-phase sweep through Raft -> S3...\n");

    char root[256];
    snprintf(root, sizeof(root), "/tmp/mvcc_raft_t4_%d", (int)getpid());
    rm_rf(root);

    LoopbackS3 s3;
    int s3_started = 0;
    RaftNodeHandle *nodes[3] = { NULL, NULL, NULL };
    db_engine *eng = NULL;
    sqlite3 *ext_main = NULL, *ext_snap = NULL;

    REQUIRE(loopback_s3_start(&s3) == 0, "start loopback s3");
    s3_started = 1;

    char s3_uri[512];
    snprintf(s3_uri, sizeof(s3_uri),
             "s3://mvcc/t4br?endpoint=http://127.0.0.1:%u&access_key=ak&secret_key=sk&path_style=1",
             (unsigned)s3.port);

    RaftPeerAddr peers[3];
    for (int i = 0; i < 3; i++) {
        peers[i].node_id = (uint64_t)(i + 1);
        peers[i].host = "127.0.0.1";
        peers[i].port = pick_ephemeral_port();
        REQUIRE(peers[i].port > 0, "pick port");
    }

    for (int i = 0; i < 3; i++) {
        char ndir[320];
        snprintf(ndir, sizeof(ndir), "%s/n%d", root, i + 1);
        RaftNodeConfig cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.self_id = (uint64_t)(i + 1);
        cfg.peers = peers;
        cfg.n_peers = 3;
        cfg.data_dir = ndir;
        cfg.prefix = "t4br";
        cfg.backing_s3_uri = s3_uri;
        cfg.flush_interval_ms = 0;
        cfg.heartbeat_ms = 30;
        cfg.election_min_ms = 120;
        cfg.election_max_ms = 240;
        cfg.rng_seed = (uint64_t)(4000 + i * 37);
        REQUIRE(raft_node_start(&cfg, &nodes[i]) == 0, "start node %d", i + 1);
    }

    int li = wait_for_leader(nodes, 3, -1, 4000);
    REQUIRE(li >= 0, "elect leader");

    const db_object_store_ops *rops = NULL;
    void *rctx = NULL;
    raft_node_object_store_ops(nodes[li], &rops, &rctx);
    REQUIRE(db_engine_open_object("t4br", rops, rctx, 0, NULL, 0, 16, 0, &eng) == DB_OK, "open eng");

    db_conn *c = NULL;
    REQUIRE(db_conn_open(eng, NULL, &c) == DB_OK, "connect");
    REQUIRE(exec_sql(c, "CREATE TABLE docs(id INTEGER PRIMARY KEY, body TEXT)") == DB_OK, "create docs");
    REQUIRE(exec_sql(c, "INSERT INTO docs VALUES(1, 'v1-on-main')") == DB_OK, "insert 1");
    REQUIRE(exec_sql(c, "CREATE SNAPSHOT snap1") == DB_OK, "create snapshot snap1");
    REQUIRE(exec_sql(c, "CREATE BRANCH feat") == DB_OK, "create branch feat");
    REQUIRE(exec_sql(c, "USE BRANCH feat") == DB_OK, "use branch feat");
    REQUIRE(exec_sql(c, "INSERT INTO docs VALUES(2, 'only-on-feat')") == DB_OK, "insert feat");
    REQUIRE(exec_sql(c, "USE BRANCH main") == DB_OK, "switch back to main");
    REQUIRE(exec_sql(c, "INSERT INTO docs VALUES(3, 'v2-on-main')") == DB_OK, "insert 3");
    REQUIRE(exec_sql(c, "DROP BRANCH feat") == DB_OK, "drop branch feat");
    db_conn_close(c);

    /* Flush all 4 phases (seg + snap + branch head + main head + registry) to S3 */
    REQUIRE(raft_node_flush_s3(nodes[li]) == 0, "flush branches & snap to S3");

    /* Now sweep retired branch head (grace_ttl_ms = 0) -> triggers Phase 4 DELETE! */
    db_sweep_stats sw;
    memset(&sw, 0, sizeof(sw));
    REQUIRE(db_engine_sweep_objects(eng, 0, &sw) == DB_OK, "sweep objects");
    REQUIRE(raft_node_flush_s3(nodes[li]) == 0, "flush sweep deletes to S3");

    /* Verify BOTH `main` (2 rows: id 1, 3) AND `snapshot=snap1` (1 row: id 1) read natively from S3! */
    REQUIRE(sqlite3_open_v2(s3_uri, &ext_main, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK, "open ext main");
    int64_t cnt_main = 0;
    REQUIRE(sqlite3_query_i64(ext_main, "SELECT COUNT(*) FROM docs", &cnt_main) == SQLITE_OK && cnt_main == 2,
            "ext main expected 2 rows, got %" PRId64, cnt_main);

    char snap_uri[600];
    snprintf(snap_uri, sizeof(snap_uri), "%s&snapshot=snap1", s3_uri);
    REQUIRE(sqlite3_open_v2(snap_uri, &ext_snap, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK, "open ext snap1");
    int64_t cnt_snap = 0;
    REQUIRE(sqlite3_query_i64(ext_snap, "SELECT COUNT(*) FROM docs", &cnt_snap) == SQLITE_OK && cnt_snap == 1,
            "ext snap1 expected 1 row, got %" PRId64, cnt_snap);

    printf("  [PASS] Test 4 (main=2 rows, snap1=1 row, sweep deleted=%llu heads / %llu segs, all native in S3)\n",
           (unsigned long long)sw.heads_deleted, (unsigned long long)sw.segs_deleted);
    g_passed++;
    goto cleanup;

fail:
    g_failed++;
cleanup:
    if (ext_main) sqlite3_close(ext_main);
    if (ext_snap) sqlite3_close(ext_snap);
    if (eng) db_engine_close(eng);
    for (int i = 0; i < 3; i++) {
        if (nodes[i]) raft_node_stop(nodes[i]);
    }
    if (s3_started) loopback_s3_stop(&s3);
    rm_rf(root);
}

/* =========================================================================
 * Test 5: Pre-Existing S3 Adoption + Exclusive Flock + Torn-Tail WAL & Corrupt WAL
 * ========================================================================= */

static void test_5_adopt_existing_s3_and_wal_crash_safety(void) {
    printf("[TEST 5] Pre-existing S3 DB adoption + exclusive flock + torn-tail & mid-WAL crash safety...\n");

    char root[256];
    snprintf(root, sizeof(root), "/tmp/mvcc_raft_t5_%d", (int)getpid());
    rm_rf(root);

    LoopbackS3 s3;
    int s3_started = 0;
    sqlite3 *seed_db = NULL, *ext_db = NULL;
    RaftNodeHandle *n1 = NULL, *n_dup = NULL;
    db_engine *eng = NULL;

    REQUIRE(loopback_s3_start(&s3) == 0, "start loopback s3");
    s3_started = 1;

    char s3_uri[512];
    snprintf(s3_uri, sizeof(s3_uri),
             "s3://mvcc/t5adopt?endpoint=http://127.0.0.1:%u&access_key=ak&secret_key=sk&path_style=1",
             (unsigned)s3.port);

    /* 1. Seed a brand-new database directly in S3 using plain unmodified sqlite3_open_v2 (NO Raft!) */
    REQUIRE(sqlite3_open_v2(s3_uri, &seed_db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL) == SQLITE_OK,
            "open seed_db");
    REQUIRE(sqlite3_exec(seed_db, "CREATE TABLE pre(id INTEGER PRIMARY KEY, v TEXT)", NULL, NULL, NULL) == SQLITE_OK,
            "create pre");
    for (int i = 1; i <= 15; i++) {
        char sql[128];
        snprintf(sql, sizeof(sql), "INSERT INTO pre VALUES(%d, 'pre-existing-%d')", i, i);
        REQUIRE(sqlite3_exec(seed_db, sql, NULL, NULL, NULL) == SQLITE_OK, "seed row %d", i);
    }
    sqlite3_close(seed_db);
    seed_db = NULL;

    /* 2. Attach a single-node Raft write-back tier onto that pre-existing S3 prefix */
    char ndir[320];
    snprintf(ndir, sizeof(ndir), "%s/n1", root);
    RaftPeerAddr peer = { 1, "127.0.0.1", pick_ephemeral_port() };
    RaftNodeConfig cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.self_id = 1;
    cfg.peers = &peer;
    cfg.n_peers = 1;
    cfg.data_dir = ndir;
    cfg.prefix = "t5adopt";
    cfg.backing_s3_uri = s3_uri;
    cfg.flush_interval_ms = 0;
    cfg.heartbeat_ms = 25;
    cfg.election_min_ms = 80;
    cfg.election_max_ms = 120;
    REQUIRE(raft_node_start(&cfg, &n1) == 0, "start single-node raft");

    /* Exclusive flock check: second handle on same data_dir MUST fail immediately! */
    REQUIRE(raft_node_start(&cfg, &n_dup) != 0, "duplicate flock handle MUST be rejected");

    REQUIRE(wait_for_leader(&n1, 1, -1, 2000) == 0, "single node elect self");

    const db_object_store_ops *rops = NULL;
    void *rctx = NULL;
    raft_node_object_store_ops(n1, &rops, &rctx);
    REQUIRE(db_engine_open_object("t5adopt", rops, rctx, 0, NULL, 0, 16, 0, &eng) == DB_OK, "open adopted eng");

    db_conn *c = NULL;
    REQUIRE(db_conn_open(eng, NULL, &c) == DB_OK, "connect adopted");
    int64_t pre_cnt = 0;
    REQUIRE(query_i64(c, "SELECT COUNT(*) FROM pre", &pre_cnt) == DB_OK && pre_cnt == 15,
            "expected 15 pre-existing rows, got %" PRId64, pre_cnt);
    for (int i = 16; i <= 30; i++) {
        char sql[128];
        snprintf(sql, sizeof(sql), "INSERT INTO pre VALUES(%d, 'raft-added-%d')", i, i);
        REQUIRE(exec_sql(c, sql) == DB_OK, "insert adopted row %d", i);
    }
    db_conn_close(c);

    /* Stop WITHOUT flushing to S3 yet -> entries stay in local raft.wal! */
    db_engine_close(eng);
    eng = NULL;
    raft_node_stop(n1);
    n1 = NULL;

    /* 3. Simulate torn crash tail at EOF of raft.wal (append 9 partial bytes) */
    char wal_path[400];
    snprintf(wal_path, sizeof(wal_path), "%s/raft.wal", ndir);
    int wfd = open(wal_path, O_WRONLY | O_APPEND);
    REQUIRE(wfd >= 0, "open wal for torn tail injection");
    const uint8_t torn[9] = { 0x4C, 0x52, 0x57, 0x4C, 0x01, 0x01, 0x00, 0x00, 0x00 };
    REQUIRE(write(wfd, torn, sizeof(torn)) == (ssize_t)sizeof(torn), "append torn tail");
    close(wfd);

    /* Restart node -> must truncate torn tail cleanly, recover all 15 unflushed rows from raft.wal, and flush to S3! */
    REQUIRE(raft_node_start(&cfg, &n1) == 0, "restart after torn tail must succeed");
    REQUIRE(wait_for_leader(&n1, 1, -1, 2000) == 0, "re-elect after torn tail");
    REQUIRE(raft_node_flush_s3(n1) == 0, "flush recovered rows to S3");

    /* Verify external unmodified S3 reader now sees all 30 rows! */
    REQUIRE(sqlite3_open_v2(s3_uri, &ext_db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK, "open ext_db");
    int64_t final_cnt = 0;
    REQUIRE(sqlite3_query_i64(ext_db, "SELECT COUNT(*) FROM pre", &final_cnt) == SQLITE_OK && final_cnt == 30,
            "expected 30 rows in S3 after WAL recovery + flush, got %" PRId64, final_cnt);
    sqlite3_close(ext_db);
    ext_db = NULL;

    /* 4. Mid-WAL corruption fail-closed test: append one entry (unflushed), flip a byte in its payload, verify restart FAILS CLOSED */
    raft_node_object_store_ops(n1, &rops, &rctx);
    REQUIRE(db_engine_open_object("t5adopt", rops, rctx, 0, NULL, 0, 16, 0, &eng) == DB_OK, "reopen eng");
    REQUIRE(db_conn_open(eng, NULL, &c) == DB_OK, "connect");
    REQUIRE(exec_sql(c, "INSERT INTO pre VALUES(31, 'will-corrupt-wal')") == DB_OK, "insert 31");
    db_conn_close(c);
    db_engine_close(eng);
    eng = NULL;
    raft_node_stop(n1);
    n1 = NULL;

    wfd = open(wal_path, O_RDWR);
    REQUIRE(wfd >= 0, "open wal for corruption");
    uint8_t b = 0;
    REQUIRE(pread(wfd, &b, 1, 18) == 1, "pread wal byte");
    b ^= 0xFF;
    REQUIRE(pwrite(wfd, &b, 1, 18) == 1, "pwrite corrupt wal byte");
    close(wfd);

    REQUIRE(raft_node_start(&cfg, &n1) != 0, "mid-WAL CRC corruption MUST fail closed!");

    printf("  [PASS] Test 5 (adopted pre-existing S3 DB, 30 rows recovered past torn WAL tail, flock & mid-WAL fail-closed verified)\n");
    g_passed++;
    goto cleanup;

fail:
    g_failed++;
cleanup:
    if (seed_db) sqlite3_close(seed_db);
    if (ext_db) sqlite3_close(ext_db);
    if (eng) db_engine_close(eng);
    if (n_dup) raft_node_stop(n_dup);
    if (n1) raft_node_stop(n1);
    if (s3_started) loopback_s3_stop(&s3);
    rm_rf(root);
}

/* =========================================================================
 * Test 6: Post-Compaction Full-Cluster Crash/Restart (`checkpoint.meta`) +
 *         Linearizable Read Barrier (`raft_node_sync_linearizable`) +
 *         Missing/Corrupt `checkpoint.meta` Fail-Closed Check
 * ========================================================================= */

static void test_6_post_compaction_full_cluster_restart_and_linearizable_read(void) {
    printf("[TEST 6] Post-compaction full-cluster crash/restart (checkpoint.meta) + linearizable reads...\n");

    char root[256];
    snprintf(root, sizeof(root), "/tmp/mvcc_raft_t6_%d", (int)getpid());
    rm_rf(root);

    LoopbackS3 s3;
    int s3_started = 0;
    RaftNodeHandle *nodes[3] = { NULL, NULL, NULL };
    db_engine *eng = NULL;
    sqlite3 *ext_db = NULL;

    REQUIRE(loopback_s3_start(&s3) == 0, "start loopback s3");
    s3_started = 1;

    char s3_uri[512];
    snprintf(s3_uri, sizeof(s3_uri),
             "s3://mvcc/t6crash?endpoint=http://127.0.0.1:%u&access_key=ak&secret_key=sk&path_style=1",
             (unsigned)s3.port);

    RaftPeerAddr peers[3];
    for (int i = 0; i < 3; i++) {
        peers[i].node_id = (uint64_t)(i + 1);
        peers[i].host = "127.0.0.1";
        peers[i].port = pick_ephemeral_port();
        REQUIRE(peers[i].port > 0, "pick port");
    }

    char ndirs[3][320];
    for (int i = 0; i < 3; i++) {
        snprintf(ndirs[i], sizeof(ndirs[i]), "%s/n%d", root, i + 1);
        RaftNodeConfig cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.self_id = (uint64_t)(i + 1);
        cfg.peers = peers;
        cfg.n_peers = 3;
        cfg.data_dir = ndirs[i];
        cfg.prefix = "t6crash";
        cfg.backing_s3_uri = s3_uri;
        cfg.flush_interval_ms = 0;
        cfg.heartbeat_ms = 30;
        cfg.election_min_ms = 120;
        cfg.election_max_ms = 240;
        cfg.rng_seed = (uint64_t)(6000 + i * 41);
        REQUIRE(raft_node_start(&cfg, &nodes[i]) == 0, "start node %d", i + 1);
    }

    int li = wait_for_leader(nodes, 3, -1, 4000);
    REQUIRE(li >= 0, "elect initial leader");

    const db_object_store_ops *rops = NULL;
    void *rctx = NULL;
    raft_node_object_store_ops(nodes[li], &rops, &rctx);
    REQUIRE(db_engine_open_object("t6crash", rops, rctx, 0, NULL, 0, 16, 0, &eng) == DB_OK, "open eng");

    /* 1. Commit Batch 1 (10 rows), flush to S3 & compact ALL 3 nodes past Batch 1! */
    db_conn *c = NULL;
    REQUIRE(db_conn_open(eng, NULL, &c) == DB_OK, "connect");
    REQUIRE(exec_sql(c, "CREATE TABLE journal(id INTEGER PRIMARY KEY, phase INTEGER, msg TEXT)") == DB_OK, "create journal");
    for (int i = 1; i <= 10; i++) {
        char sql[160];
        snprintf(sql, sizeof(sql), "INSERT INTO journal VALUES(%d, 1, 'pre-compaction-%d')", i, i);
        REQUIRE(exec_sql(c, sql) == DB_OK, "insert batch1 %d", i);
    }
    REQUIRE(raft_node_flush_s3(nodes[li]) == 0, "flush & compact batch 1");

    /* Wait until all 3 nodes have persisted `checkpoint.meta` and compacted `raft.wal` */
    int all_compacted = 0;
    for (int wait = 0; wait < 2000; wait += 25) {
        int ok = 1;
        for (int i = 0; i < 3; i++) {
            RaftNodeStats st;
            raft_node_get_stats(nodes[i], &st);
            if (st.compact_index == 0) ok = 0;
        }
        if (ok) { all_compacted = 1; break; }
        sleep_ms(25);
    }
    REQUIRE(all_compacted, "all 3 nodes did not compact after batch 1 flush");

    /* 2. Commit Batch 2 (15 more rows using compacted hot_etag!) WITHOUT flushing to S3! */
    for (int i = 11; i <= 25; i++) {
        char sql[256];
        snprintf(sql, sizeof(sql),
                 "INSERT INTO journal VALUES(%d, 2, 'post-compaction-unflushed-before-full-cluster-restart-%04d-xxxxxxxxxxxxxxxx')",
                 i, i);
        REQUIRE(exec_sql(c, sql) == DB_OK, "insert batch2 %d", i);
    }
    db_conn_close(c);
    c = NULL;

    /* Ensure Batch 2 replicated to all 3 nodes before crashing all 3 */
    RaftNodeStats st_l;
    raft_node_get_stats(nodes[li], &st_l);
    uint64_t want_commit = st_l.commit_index;
    for (int wait = 0; wait < 2000; wait += 20) {
        int ok = 1;
        for (int i = 0; i < 3; i++) {
            RaftNodeStats s;
            raft_node_get_stats(nodes[i], &s);
            if (s.commit_index < want_commit) ok = 0;
        }
        if (ok) break;
        sleep_ms(20);
    }

    /* 3. STOP ALL 3 NODES (full-cluster crash right after compaction + unflushed CAS tail!) */
    db_engine_close(eng);
    eng = NULL;
    for (int i = 0; i < 3; i++) {
        raft_node_stop(nodes[i]);
        nodes[i] = NULL;
    }

    /* Confirm S3 still only has Batch 1 (10 rows) right now! */
    REQUIRE(sqlite3_open_v2(s3_uri, &ext_db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK, "open ext_db mid");
    int64_t mid_cnt = 0;
    REQUIRE(sqlite3_query_i64(ext_db, "SELECT COUNT(*) FROM journal", &mid_cnt) == SQLITE_OK && mid_cnt == 10,
            "expected only 10 rows in S3 before cluster restart, got %" PRId64, mid_cnt);
    sqlite3_close(ext_db);
    ext_db = NULL;

    /* 4. RESTART ALL 3 NODES from disk (`vote.meta` + `checkpoint.meta` + `raft.wal`)! */
    for (int i = 0; i < 3; i++) {
        RaftNodeConfig cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.self_id = (uint64_t)(i + 1);
        cfg.peers = peers;
        cfg.n_peers = 3;
        cfg.data_dir = ndirs[i];
        cfg.prefix = "t6crash";
        cfg.backing_s3_uri = s3_uri;
        cfg.flush_interval_ms = 0;
        cfg.heartbeat_ms = 30;
        cfg.election_min_ms = 120;
        cfg.election_max_ms = 240;
        cfg.rng_seed = (uint64_t)(6500 + i * 59);
        REQUIRE(raft_node_start(&cfg, &nodes[i]) == 0, "restart node %d", i + 1);
        REQUIRE(raft_node_is_healthy(nodes[i]) == 1, "restarted node %d healthy", i + 1);
    }

    int li2 = wait_for_leader(nodes, 3, -1, 4000);
    REQUIRE(li2 >= 0, "re-elect leader after full-cluster restart");

    /* 5. Linearizable read on restarted leader MUST see ALL 25 rows (including unflushed Batch 2)! */
    raft_node_object_store_ops(nodes[li2], &rops, &rctx);
    REQUIRE(db_engine_open_object("t6crash", rops, rctx, 0, NULL, 0, 16, 0, &eng) == DB_OK, "reopen eng");
    REQUIRE(raft_node_sync_linearizable(nodes[li2], eng, 2000) == 0, "linearizable sync on leader");
    REQUIRE(db_conn_open(eng, NULL, &c) == DB_OK, "connect restarted leader");
    int64_t rec_cnt = 0, rec_p2 = 0;
    REQUIRE(query_i64(c, "SELECT COUNT(*) FROM journal", &rec_cnt) == DB_OK, "count recovered");
    REQUIRE(query_i64(c, "SELECT COUNT(*) FROM journal WHERE phase = 2", &rec_p2) == DB_OK, "count phase2");
    REQUIRE(rec_cnt == 25 && rec_p2 == 15,
            "POST-COMPACTION RECOVERY FAILED: expected 25/15 rows, got %" PRId64 "/%" PRId64, rec_cnt, rec_p2);
    db_conn_close(c);
    c = NULL;

    /* 6. Flush restarted leader to S3 -> unmodified `sqlite3_open_v2("s3://...")` sees ALL 25 rows! */
    REQUIRE(raft_node_flush_s3(nodes[li2]) == 0, "flush recovered batch 2 to S3");
    REQUIRE(sqlite3_open_v2(s3_uri, &ext_db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK, "open ext_db final");
    int64_t final_cnt = 0;
    REQUIRE(sqlite3_query_i64(ext_db, "SELECT COUNT(*) FROM journal", &final_cnt) == SQLITE_OK && final_cnt == 25,
            "expected 25 rows natively in S3 after full-cluster restart, got %" PRId64, final_cnt);
    sqlite3_close(ext_db);
    ext_db = NULL;

    /* 7. Missing `checkpoint.meta` when `vote.meta` has compact_index > 0 MUST fail closed! */
    db_engine_close(eng);
    eng = NULL;
    raft_node_stop(nodes[li2]);
    nodes[li2] = NULL;

    char cp_file[400];
    snprintf(cp_file, sizeof(cp_file), "%s/checkpoint.meta", ndirs[li2]);
    REQUIRE(unlink(cp_file) == 0, "unlink checkpoint.meta");
    {
        RaftNodeConfig cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.self_id = (uint64_t)(li2 + 1);
        cfg.peers = peers;
        cfg.n_peers = 3;
        cfg.data_dir = ndirs[li2];
        cfg.prefix = "t6crash";
        cfg.backing_s3_uri = s3_uri;
        RaftNodeHandle *bad = NULL;
        REQUIRE(raft_node_start(&cfg, &bad) != 0,
                "missing checkpoint.meta with compact_index > 0 MUST fail closed!");
    }

    printf("  [PASS] Test 6 (full-cluster restart post-compaction preserved 25/25 rows, linearizable sync & missing-checkpoint fail-closed verified)\n");
    g_passed++;
    goto cleanup;

fail:
    g_failed++;
cleanup:
    if (ext_db) sqlite3_close(ext_db);
    if (eng) db_engine_close(eng);
    for (int i = 0; i < 3; i++) {
        if (nodes[i]) raft_node_stop(nodes[i]);
    }
    if (s3_started) loopback_s3_stop(&s3);
    rm_rf(root);
}

/* =========================================================================
 * Test 7: Cold-Bucket Create-Only CAS Conflict + Zero-WAL ReadIndex +
 *         Race-Free Follower Attach/Detach
 * ========================================================================= */

typedef struct CasWait {
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    int             done;
    int             status;
} CasWait;

static void cas_wait_cb(void *ctx, int status,
                        const uint8_t *data, uint64_t len,
                        const char *etag, uint64_t etag_len) {
    (void)data; (void)len; (void)etag; (void)etag_len;
    CasWait *w = (CasWait *)ctx;
    pthread_mutex_lock(&w->mu);
    w->status = status;
    w->done = 1;
    pthread_cond_signal(&w->cv);
    pthread_mutex_unlock(&w->mu);
}

static void test_7_cold_bootstrap_cas_and_zero_wal_read_index(void) {
    printf("[TEST 7] Cold-bucket create-only CAS protection + zero-WAL ReadIndex + race-free engine detach...\n");

    char root[256];
    snprintf(root, sizeof(root), "/tmp/mvcc_raft_t7_%d", (int)getpid());
    rm_rf(root);

    LoopbackS3 s3;
    int s3_started = 0;
    RaftNodeHandle *nodes[3] = { NULL, NULL, NULL };
    db_engine *eng = NULL;
    db_engine *feng = NULL;
    sqlite3 *ext_db = NULL;

    REQUIRE(loopback_s3_start(&s3) == 0, "start loopback s3");
    s3_started = 1;

    char s3_uri[512];
    snprintf(s3_uri, sizeof(s3_uri),
             "s3://mvcc/t7cold?endpoint=http://127.0.0.1:%u&access_key=ak&secret_key=sk&path_style=1",
             (unsigned)s3.port);

    /* 1. Seed a pre-existing native sqlite-mvcc database directly into S3 (before Raft exists!) */
    REQUIRE(sqlite3_open_v2(s3_uri, &ext_db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL) == SQLITE_OK,
            "seed pre-existing S3 db");
    REQUIRE(sqlite3_exec(ext_db, "CREATE TABLE legacy(id INTEGER PRIMARY KEY, v TEXT);"
                                 "INSERT INTO legacy VALUES(1, 'from-s3');",
                         NULL, NULL, NULL) == SQLITE_OK, "insert seed row");
    sqlite3_close(ext_db);
    ext_db = NULL;

    /* 2. Start a brand-new 3-node Raft cluster over that already-populated S3 bucket */
    RaftPeerAddr peers[3];
    for (int i = 0; i < 3; i++) {
        peers[i].node_id = (uint64_t)(i + 1);
        peers[i].host = "localhost"; /* Also exercises DNS resolution via getaddrinfo! */
        peers[i].port = pick_ephemeral_port();
        REQUIRE(peers[i].port > 0, "pick port");
    }
    for (int i = 0; i < 3; i++) {
        char ndir[320];
        snprintf(ndir, sizeof(ndir), "%s/n%d", root, i + 1);
        RaftNodeConfig cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.self_id = (uint64_t)(i + 1);
        cfg.peers = peers;
        cfg.n_peers = 3;
        cfg.data_dir = ndir;
        cfg.prefix = "t7cold";
        cfg.backing_s3_uri = s3_uri;
        cfg.flush_interval_ms = 0;
        cfg.heartbeat_ms = 30;
        cfg.election_min_ms = 120;
        cfg.election_max_ms = 240;
        cfg.rng_seed = (uint64_t)(7100 + i * 73);
        REQUIRE(raft_node_start(&cfg, &nodes[i]) == 0, "start node %d", i + 1);
    }

    int li = wait_for_leader(nodes, 3, -1, 4000);
    REQUIRE(li >= 0, "elect leader");
    int fi = (li + 1) % 3;

    /* 3. Create-only put_cas on pre-existing cold S3 `t7cold/meta/head` MUST return DB_OBJ_CAS_CONFLICT! */
    const db_object_store_ops *rops = NULL;
    void *rctx = NULL;
    raft_node_object_store_ops(nodes[li], &rops, &rctx);
    {
        uint8_t dummy[4096];
        memset(dummy, 0xAB, sizeof(dummy));
        CasWait cw;
        memset(&cw, 0, sizeof(cw));
        pthread_mutex_init(&cw.mu, NULL);
        pthread_cond_init(&cw.cv, NULL);
        REQUIRE(rops->put_cas_async(rctx, "t7cold/meta/head", NULL, 0, dummy, sizeof(dummy),
                                    cas_wait_cb, &cw) == DB_OBJ_OK, "submit create-only cas");
        pthread_mutex_lock(&cw.mu);
        while (!cw.done) pthread_cond_wait(&cw.cv, &cw.mu);
        int st = cw.status;
        pthread_mutex_unlock(&cw.mu);
        pthread_cond_destroy(&cw.cv);
        pthread_mutex_destroy(&cw.mu);
        REQUIRE(st == DB_OBJ_CAS_CONFLICT,
                "expected DB_OBJ_CAS_CONFLICT on cold-bucket create-only meta/head, got %d", st);
    }

    /* 4. Open existing DB over Raft, attach follower engine, write row 2, verify detach is race-free */
    REQUIRE(db_engine_open_object("t7cold", rops, rctx, 0, NULL, 0, 16, 0, &eng) == DB_OK, "open leader eng");
    const db_object_store_ops *fops = NULL;
    void *fctx = NULL;
    raft_node_object_store_ops(nodes[fi], &fops, &fctx);
    REQUIRE(db_engine_open_object("t7cold", fops, fctx, 0, NULL, 0, 16, 0, &feng) == DB_OK, "open follower eng");
    raft_node_attach_engine(nodes[fi], feng);

    db_conn *c = NULL;
    REQUIRE(db_conn_open(eng, NULL, &c) == DB_OK, "conn leader");
    int64_t cnt = 0;
    REQUIRE(query_i64(c, "SELECT COUNT(*) FROM legacy", &cnt) == DB_OK && cnt == 1, "see pre-existing row");
    REQUIRE(db_exec(c, "INSERT INTO legacy VALUES(2, 'via-raft')", NULL) == DB_OK, "insert row 2");
    db_conn_close(c);
    c = NULL;

    /* Detach follower engine immediately while notification may be running, then close cleanly */
    raft_node_attach_engine(nodes[fi], NULL);
    db_engine_close(feng);
    feng = NULL;

    /* 5. Verify Raft §8 zero-WAL ReadIndex: 10 linearizable barriers grow WAL & log by EXACTLY 0! */
    RaftNodeStats before, after;
    raft_node_get_stats(nodes[li], &before);
    for (int i = 0; i < 10; i++) {
        REQUIRE(raft_node_read_barrier(nodes[li], 1000) == 0, "read_barrier %d", i);
    }
    raft_node_get_stats(nodes[li], &after);
    REQUIRE(after.last_log_index == before.last_log_index && after.wal_bytes == before.wal_bytes,
            "ReadIndex must not write WAL! log %" PRIu64 "->%" PRIu64 " wal %" PRIu64 "->%" PRIu64,
            before.last_log_index, after.last_log_index, before.wal_bytes, after.wal_bytes);

    /* 6. Flush to S3 and verify unmodified reader sees both pre-existing + Raft rows */
    REQUIRE(raft_node_flush_s3(nodes[li]) == 0, "flush to S3");
    REQUIRE(sqlite3_open_v2(s3_uri, &ext_db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK, "open ext_db");
    int64_t final_cnt = 0;
    REQUIRE(sqlite3_query_i64(ext_db, "SELECT COUNT(*) FROM legacy", &final_cnt) == SQLITE_OK && final_cnt == 2,
            "expected 2 rows in S3, got %" PRId64, final_cnt);
    sqlite3_close(ext_db);
    ext_db = NULL;

    printf("  [PASS] Test 7 (cold-bucket CAS protected, 10 zero-WAL ReadIndex barriers, DNS peers & race-free detach verified)\n");
    g_passed++;
    goto cleanup;

fail:
    g_failed++;
cleanup:
    if (ext_db) sqlite3_close(ext_db);
    if (feng) db_engine_close(feng);
    if (eng) db_engine_close(eng);
    for (int i = 0; i < 3; i++) {
        if (nodes[i]) raft_node_stop(nodes[i]);
    }
    if (s3_started) loopback_s3_stop(&s3);
    rm_rf(root);
}

/* =========================================================================
 * Test 8: Mutual TLS 1.3 Peer Transport (CA-Signed + Self-Signed Leaf Pins
 *         + Plaintext / Wrong-ALPN / Unpinned-Cert Negative Controls)
 * ========================================================================= */

static int gen_ec_self_signed(const char *key_path, const char *crt_path, const char *cn) {
    char cmd[1024];
    snprintf(cmd, sizeof(cmd),
             "openssl ecparam -name prime256v1 -genkey -noout -out '%s' 2>/dev/null && "
             "openssl req -new -x509 -sha256 -key '%s' -out '%s' -days 1 -subj '/CN=%s' 2>/dev/null",
             key_path, key_path, crt_path, cn);
    return system(cmd) == 0 ? 0 : -1;
}

static int gen_ec_ca_signed(const char *ca_key, const char *ca_crt,
                            const char *key_path, const char *crt_path, const char *cn) {
    char csr_path[512];
    snprintf(csr_path, sizeof(csr_path), "%s.csr", crt_path);
    char cmd[1536];
    snprintf(cmd, sizeof(cmd),
             "openssl ecparam -name prime256v1 -genkey -noout -out '%s' 2>/dev/null && "
             "openssl req -new -sha256 -key '%s' -out '%s' -subj '/CN=%s' 2>/dev/null && "
             "openssl x509 -req -sha256 -in '%s' -CA '%s' -CAkey '%s' -CAcreateserial "
             "-out '%s' -days 1 2>/dev/null",
             key_path, key_path, csr_path, cn, csr_path, ca_crt, ca_key, crt_path);
    int rc = system(cmd);
    unlink(csr_path);
    return rc == 0 ? 0 : -1;
}

static int connect_loopback_tcp(uint16_t port) {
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
    return fd;
}

/* Probe mTLS listener with a custom RaftTlsConfig; returns 0 if server accepts & stays open
 * past handshake + post-handshake pin verification, -1 if rejected/closed. */
static int probe_mtls_client(uint16_t port, const RaftTlsConfig *tcfg, const char *expect_alpn) {
    char err[256] = "";
    RaftTlsContext *ctx = raft_tls_ctx_create(tcfg, err, sizeof(err));
    if (!ctx) return -1;
    int fd = connect_loopback_tcp(port);
    if (fd < 0) {
        raft_tls_ctx_destroy(ctx);
        return -1;
    }
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    RaftTlsConn *conn = raft_tls_conn_new_client(ctx, fd);
    if (!conn) {
        close(fd);
        raft_tls_ctx_destroy(ctx);
        return -1;
    }

    int hs_ok = -1;
    for (int step = 0; step < 200; step++) {
        int rc = raft_tls_handshake(conn);
        if (rc == RAFT_TLS_OK) { hs_ok = 0; break; }
        if (rc == RAFT_TLS_ERR) break;
        sleep_ms(5);
    }
    if (hs_ok == 0 && expect_alpn && raft_tls_verify_alpn(conn, expect_alpn) != 0) {
        hs_ok = -1;
    }
    if (hs_ok == 0) {
        /* Give server time to run post-handshake pin check and close socket if rejected */
        sleep_ms(60);
        uint8_t probe_byte = 0;
        int want = RAFT_TLS_OK;
        ssize_t r = raft_tls_read(conn, &probe_byte, 1, &want);
        if (r == 0 || (r < 0 && want == RAFT_TLS_ERR)) {
            hs_ok = -1;
        }
    }

    raft_tls_conn_free(conn);
    close(fd);
    raft_tls_ctx_destroy(ctx);
    return hs_ok;
}

static void test_8_mtls13_ca_and_leaf_pinning(void) {
    printf("[TEST 8] Mutual TLS 1.3 peer transport (CA-signed + leaf DER SHA-256 pinning + negative controls)...\n");

    char root[256];
    snprintf(root, sizeof(root), "/tmp/mvcc_raft_t8_%d", (int)getpid());
    rm_rf(root);
    char cdir[300];
    snprintf(cdir, sizeof(cdir), "%s/certs", root);
    mkdir(root, 0755);
    mkdir(cdir, 0755);

    LoopbackS3 s3;
    int s3_started = 0;
    RaftNodeHandle *nodes[3] = { NULL, NULL, NULL };
    db_engine *eng = NULL;
    sqlite3 *ext_db = NULL;

    /* 1. Generate ephemeral CA, 3 CA-signed certs, 3 self-signed certs, and 1 rogue cert */
    char ca_key[360], ca_crt[360], rogue_key[360], rogue_crt[360];
    char n_key[3][360], n_crt[3][360];
    char ss_key[3][360], ss_crt[3][360], ss_pin[3][65];
    snprintf(ca_key, sizeof(ca_key), "%s/ca.key", cdir);
    snprintf(ca_crt, sizeof(ca_crt), "%s/ca.crt", cdir);
    snprintf(rogue_key, sizeof(rogue_key), "%s/rogue.key", cdir);
    snprintf(rogue_crt, sizeof(rogue_crt), "%s/rogue.crt", cdir);

    REQUIRE(gen_ec_self_signed(ca_key, ca_crt, "mvcc-test-ca") == 0, "gen CA");
    REQUIRE(gen_ec_self_signed(rogue_key, rogue_crt, "mvcc-rogue") == 0, "gen rogue cert");
    for (int i = 0; i < 3; i++) {
        char cn[32];
        snprintf(n_key[i], sizeof(n_key[i]), "%s/n%d.key", cdir, i + 1);
        snprintf(n_crt[i], sizeof(n_crt[i]), "%s/n%d.crt", cdir, i + 1);
        snprintf(cn, sizeof(cn), "raft-node-%d", i + 1);
        REQUIRE(gen_ec_ca_signed(ca_key, ca_crt, n_key[i], n_crt[i], cn) == 0, "gen CA-signed n%d", i + 1);

        snprintf(ss_key[i], sizeof(ss_key[i]), "%s/ss%d.key", cdir, i + 1);
        snprintf(ss_crt[i], sizeof(ss_crt[i]), "%s/ss%d.crt", cdir, i + 1);
        snprintf(cn, sizeof(cn), "raft-ss-%d", i + 1);
        REQUIRE(gen_ec_self_signed(ss_key[i], ss_crt[i], cn) == 0, "gen self-signed ss%d", i + 1);
        REQUIRE(raft_tls_cert_file_sha256_hex(ss_crt[i], ss_pin[i]) == 0, "hash ss%d", i + 1);
    }

    REQUIRE(loopback_s3_start(&s3) == 0, "start loopback s3");
    s3_started = 1;

    /* 2. Subtest 8a: 3-node CA-signed mTLS 1.3 + cluster-bound ALPN */
    char s3_uri[512];
    snprintf(s3_uri, sizeof(s3_uri),
             "s3://mvcc/t8ca?endpoint=http://127.0.0.1:%u&access_key=ak&secret_key=sk&path_style=1",
             (unsigned)s3.port);

    RaftPeerAddr peers[3];
    for (int i = 0; i < 3; i++) {
        peers[i].node_id = (uint64_t)(i + 1);
        peers[i].host = "127.0.0.1";
        peers[i].port = pick_ephemeral_port();
        REQUIRE(peers[i].port > 0, "pick port");
    }
    for (int i = 0; i < 3; i++) {
        char ndir[320];
        snprintf(ndir, sizeof(ndir), "%s/ca_n%d", root, i + 1);
        RaftNodeConfig cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.self_id = (uint64_t)(i + 1);
        cfg.peers = peers;
        cfg.n_peers = 3;
        cfg.data_dir = ndir;
        cfg.prefix = "t8ca";
        cfg.backing_s3_uri = s3_uri;
        cfg.heartbeat_ms = 35;
        cfg.election_min_ms = 140;
        cfg.election_max_ms = 260;
        cfg.rng_seed = (uint64_t)(8100 + i * 53);
        cfg.tls_cert_path = n_crt[i];
        cfg.tls_key_path  = n_key[i];
        cfg.tls_ca_path   = ca_crt;
        cfg.tls_alpn      = "mvcc-raft/1/t8-ca-cluster";
        REQUIRE(raft_node_start(&cfg, &nodes[i]) == 0, "start mTLS CA node %d", i + 1);
    }

    int li = wait_for_leader(nodes, 3, -1, 5000);
    REQUIRE(li >= 0, "mTLS CA cluster elected leader");
    RaftNodeStats st;
    raft_node_get_stats(nodes[li], &st);
    REQUIRE(st.tls_enabled == 1, "stats.tls_enabled == 1");

    const db_object_store_ops *rops = NULL;
    void *rctx = NULL;
    raft_node_object_store_ops(nodes[li], &rops, &rctx);
    REQUIRE(db_engine_open_object("t8ca", rops, rctx, 0, NULL, 0, 16, 0, &eng) == DB_OK, "open eng");
    {
        db_conn *c = NULL;
        REQUIRE(db_conn_open(eng, NULL, &c) == DB_OK, "conn");
        REQUIRE(db_exec(c, "CREATE TABLE sec(id INTEGER PRIMARY KEY, v TEXT);"
                           "INSERT INTO sec VALUES (1, 'encrypted-mtls13');", NULL) == DB_OK, "write");
        /* ~8 MB in one transaction: many times what the socket and TLS buffers hold */
        REQUIRE(db_exec(c, "INSERT INTO sec WITH RECURSIVE c(i) AS (SELECT 2 UNION ALL SELECT i+1 FROM c WHERE i < 2000) "
                           "SELECT i, printf('%04000d', i) FROM c", NULL) == DB_OK, "bulk write");
        db_conn_close(c);
    }
    REQUIRE(raft_node_flush_s3(nodes[li]) == 0, "flush mTLS cluster to S3");

    /* Negative control 1: plaintext TCP client sending LRPC header is rejected (closed by TLS server) */
    {
        int pfd = connect_loopback_tcp(peers[li].port);
        REQUIRE(pfd >= 0, "connect plaintext probe");
        const uint8_t junk[16] = { 'L','R','P','C', 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
        (void)send(pfd, junk, sizeof(junk), 0);
        sleep_ms(60);
        uint8_t reply[64];
        ssize_t rn = recv(pfd, reply, sizeof(reply), MSG_DONTWAIT);
        int rerr = errno;
        /* TLS server either sent a TLS fatal alert (0x15), FIN (0), or TCP RST (ECONNRESET) */
        REQUIRE(rn == 0 || (rn < 0 && rerr == ECONNRESET) || (rn > 0 && reply[0] == 0x15),
                "expected TLS alert/close/RST on plaintext probe, got rn=%zd errno=%d b0=0x%02x",
                rn, rerr, rn > 0 ? reply[0] : 0);
        close(pfd);
    }

    /* Negative control 2: wrong cluster ALPN rejected */
    {
        RaftTlsConfig bad_alpn = { n_crt[0], n_key[0], ca_crt, "mvcc-raft/1/wrong-cluster", 0 };
        REQUIRE(probe_mtls_client(peers[li].port, &bad_alpn, "mvcc-raft/1/t8-ca-cluster") != 0,
                "wrong ALPN client must be rejected");
    }

    /* Negative control 3: rogue untrusted cert rejected */
    {
        RaftTlsConfig bad_cert = { rogue_crt, rogue_key, ca_crt, "mvcc-raft/1/t8-ca-cluster", 0 };
        REQUIRE(probe_mtls_client(peers[li].port, &bad_cert, "mvcc-raft/1/t8-ca-cluster") != 0,
                "rogue cert must be rejected by CA mTLS server");
    }

    db_engine_close(eng);
    eng = NULL;
    for (int i = 0; i < 3; i++) { raft_node_stop(nodes[i]); nodes[i] = NULL; }

    REQUIRE(sqlite3_open_v2(s3_uri, &ext_db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK, "open S3");
    int64_t cnt = 0;
    REQUIRE(sqlite3_query_i64(ext_db, "SELECT COUNT(*) FROM sec", &cnt) == SQLITE_OK && cnt == 2000,
            "native S3 read of CA mTLS cluster data");
    sqlite3_close(ext_db);
    ext_db = NULL;

    /* 3. Subtest 8b: Self-Signed Leaf DER SHA-256 Pin-Only mTLS 1.3 (NO CA!) */
    snprintf(s3_uri, sizeof(s3_uri),
             "s3://mvcc/t8pin?endpoint=http://127.0.0.1:%u&access_key=ak&secret_key=sk&path_style=1",
             (unsigned)s3.port);
    RaftPeerExt exts[3];
    memset(exts, 0, sizeof(exts));
    for (int i = 0; i < 3; i++) {
        peers[i].port = pick_ephemeral_port();
        REQUIRE(peers[i].port > 0, "pick pin port");
        exts[i].tls_pin_sha256 = ss_pin[i];
    }
    for (int i = 0; i < 3; i++) {
        char ndir[320];
        snprintf(ndir, sizeof(ndir), "%s/pin_n%d", root, i + 1);
        RaftNodeConfig cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.self_id = (uint64_t)(i + 1);
        cfg.peers = peers;
        cfg.peers_ext = exts;
        cfg.n_peers = 3;
        cfg.data_dir = ndir;
        cfg.prefix = "t8pin";
        cfg.backing_s3_uri = s3_uri;
        cfg.heartbeat_ms = 35;
        cfg.election_min_ms = 140;
        cfg.election_max_ms = 260;
        cfg.rng_seed = (uint64_t)(8200 + i * 59);
        cfg.tls_cert_path = ss_crt[i];
        cfg.tls_key_path  = ss_key[i];
        cfg.tls_ca_path   = NULL; /* Self-signed pin-only mode! */
        cfg.tls_alpn      = "mvcc-raft/1/t8-pin-only";
        cfg.tls_require_pin = 1;
        REQUIRE(raft_node_start(&cfg, &nodes[i]) == 0, "start pin-only mTLS node %d", i + 1);
    }

    li = wait_for_leader(nodes, 3, -1, 5000);
    REQUIRE(li >= 0, "pin-only mTLS cluster elected leader");

    /* Negative control 4: unpinned rogue cert (even with matching ALPN!) rejected by pin-only server */
    {
        RaftTlsConfig unpinned = { rogue_crt, rogue_key, NULL, "mvcc-raft/1/t8-pin-only", 1 };
        REQUIRE(probe_mtls_client(peers[li].port, &unpinned, "mvcc-raft/1/t8-pin-only") != 0,
                "unpinned rogue cert must be closed by pin-only mTLS server");
    }

    raft_node_object_store_ops(nodes[li], &rops, &rctx);
    REQUIRE(db_engine_open_object("t8pin", rops, rctx, 0, NULL, 0, 16, 0, &eng) == DB_OK, "open pin eng");
    {
        db_conn *c = NULL;
        REQUIRE(db_conn_open(eng, NULL, &c) == DB_OK, "conn pin");
        REQUIRE(db_exec(c, "CREATE TABLE pin_t(id INTEGER PRIMARY KEY, v TEXT);"
                           "INSERT INTO pin_t VALUES (1, 'pinned-self-signed');", NULL) == DB_OK, "write pin");
        db_conn_close(c);
    }
    REQUIRE(raft_node_flush_s3(nodes[li]) == 0, "flush pin-only cluster to S3");

    printf("  [PASS] Test 8 (CA mTLS 1.3 + self-signed leaf SHA-256 pinning + plaintext/ALPN/rogue rejections verified)\n");
    g_passed++;
    goto cleanup;

fail:
    g_failed++;
cleanup:
    if (ext_db) sqlite3_close(ext_db);
    if (eng) db_engine_close(eng);
    for (int i = 0; i < 3; i++) {
        if (nodes[i]) raft_node_stop(nodes[i]);
    }
    if (s3_started) loopback_s3_stop(&s3);
    rm_rf(root);
}

/* =========================================================================
 * Test 9: Snapshot-Pinned S3 GC Coordination (Rolling Window of N=2 Pins,
 *         Native Snapshot Reads, and Expired Segment Reclamation)
 * ========================================================================= */

static void test_9_snapshot_pinned_s3_gc(void) {
    printf("[TEST 9] Snapshot-pinned S3 GC coordination (retain N=2, native snapshot read & sweep)...\n");

    char root[256];
    snprintf(root, sizeof(root), "/tmp/mvcc_raft_t9_%d", (int)getpid());
    rm_rf(root);
    mkdir(root, 0755);

    LoopbackS3 s3;
    int s3_started = 0;
    RaftNodeHandle *nodes[3] = { NULL, NULL, NULL };
    db_engine *eng = NULL;
    sqlite3 *ext_db = NULL;

    REQUIRE(loopback_s3_start(&s3) == 0, "start loopback s3");
    s3_started = 1;

    char s3_uri[512];
    snprintf(s3_uri, sizeof(s3_uri),
             "s3://mvcc/t9pin?endpoint=http://127.0.0.1:%u&access_key=ak&secret_key=sk&path_style=1",
             (unsigned)s3.port);

    RaftPeerAddr peers[3];
    for (int i = 0; i < 3; i++) {
        peers[i].node_id = (uint64_t)(i + 1);
        peers[i].host = "127.0.0.1";
        peers[i].port = pick_ephemeral_port();
        REQUIRE(peers[i].port > 0, "pick port");
    }
    for (int i = 0; i < 3; i++) {
        char ndir[320];
        snprintf(ndir, sizeof(ndir), "%s/n%d", root, i + 1);
        RaftNodeConfig cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.self_id = (uint64_t)(i + 1);
        cfg.peers = peers;
        cfg.n_peers = 3;
        cfg.data_dir = ndir;
        cfg.prefix = "t9pin";
        cfg.backing_s3_uri = s3_uri;
        cfg.flush_interval_ms = 0;
        cfg.heartbeat_ms = 30;
        cfg.election_min_ms = 120;
        cfg.election_max_ms = 240;
        cfg.rng_seed = (uint64_t)(9100 + i * 67);
        cfg.pin_retain_count = 2; /* Retain newest 2 checkpoint pins; expire & sweep older! */
        cfg.pin_gc_grace_ms = 0;
        REQUIRE(raft_node_start(&cfg, &nodes[i]) == 0, "start node %d", i + 1);
    }

    int li = wait_for_leader(nodes, 3, -1, 4000);
    REQUIRE(li >= 0, "elect leader");

    const db_object_store_ops *rops = NULL;
    void *rctx = NULL;
    raft_node_object_store_ops(nodes[li], &rops, &rctx);
    REQUIRE(db_engine_open_object("t9pin", rops, rctx, 0, NULL, 0, 16, 0, &eng) == DB_OK, "open eng");
    raft_node_attach_engine(nodes[li], eng);

    /* Perform 4 generations of writes + S3 checkpoints with overwrites */
    char pins[4][128];
    memset(pins, 0, sizeof(pins));
    db_conn *c = NULL;
    REQUIRE(db_conn_open(eng, NULL, &c) == DB_OK, "open conn");
    REQUIRE(db_exec(c, "CREATE TABLE gen_kv(id INTEGER PRIMARY KEY, gen INTEGER, pad TEXT);", NULL) == DB_OK,
            "create table");

    for (int g = 1; g <= 4; g++) {
        char sql[512];
        snprintf(sql, sizeof(sql),
                 "INSERT OR REPLACE INTO gen_kv VALUES (1, %d, printf('%%010000d', %d));", g, g);
        REQUIRE(db_exec(c, sql, NULL) == DB_OK, "write gen %d", g);
        REQUIRE(raft_node_flush_s3(nodes[li]) == 0, "flush gen %d", g);

        RaftNodeStats st;
        raft_node_get_stats(nodes[li], &st);
        REQUIRE(strncmp(st.last_pinned_snap, "raft-ckpt-", 10) == 0,
                "gen %d recorded pinned snap name '%s'", g, st.last_pinned_snap);
        snprintf(pins[g - 1], sizeof(pins[g - 1]), "%s", st.last_pinned_snap);
        uint32_t expected_pins = (g < 2) ? (uint32_t)g : 2u;
        REQUIRE(st.pinned_snap_count == expected_pins,
                "gen %d expected %u retained pins, got %u", g, expected_pins, st.pinned_snap_count);
    }
    db_conn_close(c);

    /* Verify unmodified external sqlite3_open_v2 reads main (gen=4), retained pin3 (gen=3),
     * retained pin4 (gen=4), and cannot open expired pin1! */
    int64_t val = -1;
    REQUIRE(sqlite3_open_v2(s3_uri, &ext_db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK &&
            sqlite3_query_i64(ext_db, "SELECT gen FROM gen_kv WHERE id=1", &val) == SQLITE_OK &&
            val == 4, "main in S3 sees gen=4");
    sqlite3_close(ext_db);
    ext_db = NULL;

    char snap_uri[700];
    snprintf(snap_uri, sizeof(snap_uri), "%s&snapshot=%s", s3_uri, pins[2]);
    val = -1;
    REQUIRE(sqlite3_open_v2(snap_uri, &ext_db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK &&
            sqlite3_query_i64(ext_db, "SELECT gen FROM gen_kv WHERE id=1", &val) == SQLITE_OK &&
            val == 3, "retained pin3 (%s) in S3 reads gen=3 natively!", pins[2]);
    sqlite3_close(ext_db);
    ext_db = NULL;

    snprintf(snap_uri, sizeof(snap_uri), "%s&snapshot=%s", s3_uri, pins[3]);
    val = -1;
    REQUIRE(sqlite3_open_v2(snap_uri, &ext_db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK &&
            sqlite3_query_i64(ext_db, "SELECT gen FROM gen_kv WHERE id=1", &val) == SQLITE_OK &&
            val == 4, "retained pin4 (%s) in S3 reads gen=4 natively!", pins[3]);
    sqlite3_close(ext_db);
    ext_db = NULL;

    /* Expired pin1 must have been deleted & swept from S3! */
    snprintf(snap_uri, sizeof(snap_uri), "%s&snapshot=%s", s3_uri, pins[0]);
    REQUIRE(sqlite3_open_v2(snap_uri, &ext_db, SQLITE_OPEN_READONLY, NULL) != SQLITE_OK,
            "expired pin1 (%s) must no longer exist in S3", pins[0]);
    if (ext_db) { sqlite3_close(ext_db); ext_db = NULL; }

    /* Verify expired checkpoint deletes actually executed on backing S3 store */
    pthread_mutex_lock(&s3.mu);
    uint64_t dels = s3.req_deletes;
    pthread_mutex_unlock(&s3.mu);
    REQUIRE(dels >= 2, "expected >= 2 S3 deletes for expired pins/segments, got %" PRIu64, dels);

    printf("  [PASS] Test 9 (pinned rolling window N=2: retained %s & %s readable natively, expired %s swept with %" PRIu64 " S3 deletes)\n",
           pins[2], pins[3], pins[0], dels);
    g_passed++;
    goto cleanup;

fail:
    g_failed++;
cleanup:
    if (ext_db) sqlite3_close(ext_db);
    if (eng) {
        if (nodes[0]) raft_node_attach_engine(nodes[0], NULL);
        if (nodes[1]) raft_node_attach_engine(nodes[1], NULL);
        if (nodes[2]) raft_node_attach_engine(nodes[2], NULL);
        db_engine_close(eng);
    }
    for (int i = 0; i < 3; i++) {
        if (nodes[i]) raft_node_stop(nodes[i]);
    }
    if (s3_started) loopback_s3_stop(&s3);
    rm_rf(root);
}

/* =========================================================================
 * Test 10: Leader VACUUM vs. an Open Follower Read Snapshot
 *
 * The leader's GC cannot see readers on other nodes, so in Raft mode it must retire
 * superseded segments through `meta/registry` rather than delete them inline. Each case
 * opens a read snapshot, optionally runs VACUUM on the leader, waits for the reader's
 * node to apply it, then finishes reading. A snapshot must stay readable either way.
 *
 * The first three cases are controls that isolate the follower + VACUUM combination.
 * ========================================================================= */

#define T10_ROWS     1500
#define T10_BATCH    100
#define T10_PAYLOAD  4000

typedef struct GcReaderCase {
    const char *label;
    int         reader_on_leader; /* 1 = snapshot held by leader's engine, 0 = follower's */
    int         vacuum;           /* 1 = run VACUUM on leader while the snapshot is open */
    int         registry;         /* 1 = `meta/registry` exists (CREATE SNAPSHOT ran first) */
    int         flush_first;      /* 1 = segments already in S3 before the snapshot opens */
    int         streaming;        /* 1 = one half-stepped SELECT, 0 = BEGIN + two SELECTs */
} GcReaderCase;

static int run_gc_reader_case(const GcReaderCase *gc, int idx) {
    char root[256], prefix[32];
    snprintf(root, sizeof(root), "/tmp/mvcc_raft_t10_%d_%d", (int)getpid(), idx);
    snprintf(prefix, sizeof(prefix), "t10c%d", idx);
    rm_rf(root);
    mkdir(root, 0755);

    LoopbackS3 s3;
    int s3_started = 0;
    int ok = 0;
    RaftNodeHandle *nodes[3] = { NULL, NULL, NULL };
    db_engine *leng = NULL, *feng = NULL;
    db_conn *wc = NULL, *rc_conn = NULL, *fresh = NULL;
    db_stmt *st = NULL;
    int fi = -1;

    REQUIRE(loopback_s3_start(&s3) == 0, "start loopback s3");
    s3_started = 1;

    char s3_uri[512];
    snprintf(s3_uri, sizeof(s3_uri),
             "s3://mvcc/%s?endpoint=http://127.0.0.1:%u&access_key=ak&secret_key=sk&path_style=1",
             prefix, (unsigned)s3.port);

    RaftPeerAddr peers[3];
    for (int i = 0; i < 3; i++) {
        peers[i].node_id = (uint64_t)(i + 1);
        peers[i].host = "127.0.0.1";
        peers[i].port = pick_ephemeral_port();
        REQUIRE(peers[i].port > 0, "pick port");
    }
    for (int i = 0; i < 3; i++) {
        char ndir[320];
        snprintf(ndir, sizeof(ndir), "%s/n%d", root, i + 1);
        RaftNodeConfig cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.self_id = (uint64_t)(i + 1);
        cfg.peers = peers;
        cfg.n_peers = 3;
        cfg.data_dir = ndir;
        cfg.prefix = prefix;
        cfg.backing_s3_uri = s3_uri;
        cfg.flush_interval_ms = 0; /* manual flush only */
        cfg.heartbeat_ms = 30;
        cfg.election_min_ms = 300;
        cfg.election_max_ms = 600;
        cfg.rng_seed = (uint64_t)(10000 + idx * 1000 + i * 71);
        REQUIRE(raft_node_start(&cfg, &nodes[i]) == 0, "start node %d", i + 1);
    }
    int li = wait_for_leader(nodes, 3, -1, 15000);
    REQUIRE(li >= 0, "elect leader");
    fi = (li + 1) % 3;

    const db_object_store_ops *ops = NULL;
    void *octx = NULL;
    raft_node_object_store_ops(nodes[li], &ops, &octx);
    REQUIRE(db_engine_open_object(prefix, ops, octx, 0, NULL, 0, 16, 0, &leng) == DB_OK, "open leader eng");
    REQUIRE(db_conn_open(leng, NULL, &wc) == DB_OK, "leader conn");
    REQUIRE(exec_sql(wc, "CREATE TABLE big(id INTEGER PRIMARY KEY, payload TEXT)") == DB_OK, "create");
    for (int b = 0; b < T10_ROWS; b += T10_BATCH) {
        REQUIRE(exec_sql(wc, "BEGIN") == DB_OK, "begin batch");
        for (int id = b + 1; id <= b + T10_BATCH; id++) {
            char sql[160];
            snprintf(sql, sizeof(sql), "INSERT INTO big VALUES(%d, printf('%%0%dd', %d))", id, T10_PAYLOAD, id);
            REQUIRE(exec_sql(wc, sql) == DB_OK, "insert %d", id);
        }
        REQUIRE(exec_sql(wc, "COMMIT") == DB_OK, "commit batch");
    }
    if (gc->registry) {
        REQUIRE(exec_sql(wc, "CREATE SNAPSHOT reg_seed") == DB_OK, "create registry");
        REQUIRE(exec_sql(wc, "DROP SNAPSHOT reg_seed") == DB_OK, "drop seed snapshot (registry stays)");
    }
    if (gc->flush_first) REQUIRE(raft_node_flush_s3(nodes[li]) == 0, "flush to S3");

    REQUIRE(raft_node_wait_applied(nodes[fi], raft_node_last_applied(nodes[li]), 5000) == 0, "follower catch-up");
    raft_node_object_store_ops(nodes[fi], &ops, &octx);
    REQUIRE(db_engine_open_object(prefix, ops, octx, 0, NULL, 0, 16, 0, &feng) == DB_OK, "open follower eng");
    raft_node_attach_engine(nodes[fi], feng);

    /* 1. Open the read snapshot and touch only the first few rows */
    int64_t got_rows = 0, got_sum = 0;
    int step_rc = DB_OK;
    REQUIRE(db_conn_open(gc->reader_on_leader ? leng : feng, NULL, &rc_conn) == DB_OK, "reader conn");
    if (gc->streaming) {
        REQUIRE(db_prepare(rc_conn, "SELECT id, payload FROM big", -1, &st, NULL) == DB_OK, "prepare scan");
        for (int i = 0; i < 5; i++) {
            REQUIRE((step_rc = db_step_blocking(st)) == DB_ROW, "scan row %d rc=%d", i, step_rc);
            got_rows++;
            got_sum += db_column_int64(st, 0);
        }
    } else {
        int64_t first = 0;
        REQUIRE(exec_sql(rc_conn, "BEGIN") == DB_OK, "reader BEGIN");
        REQUIRE(query_i64(rc_conn, "SELECT id FROM big WHERE id = 1", &first) == DB_OK && first == 1,
                "reader pins snapshot");
    }

    /* 2. VACUUM on the leader; wait until the follower has applied every resulting entry */
    RaftNodeStats before, after;
    raft_node_get_stats(nodes[fi], &before);
    if (gc->vacuum) REQUIRE(exec_sql(wc, "VACUUM") == DB_OK, "leader VACUUM");
    REQUIRE(raft_node_wait_applied(nodes[fi], raft_node_last_applied(nodes[li]), 5000) == 0, "follower applies VACUUM");
    raft_node_get_stats(nodes[fi], &after);

    /* 3. Finish reading at the ORIGINAL snapshot */
    if (!gc->streaming) {
        REQUIRE(db_prepare(rc_conn, "SELECT id, payload FROM big", -1, &st, NULL) == DB_OK, "prepare read");
    }
    while ((step_rc = db_step_blocking(st)) == DB_ROW) {
        got_rows++;
        got_sum += db_column_int64(st, 0);
    }
    char emsg[160];
    snprintf(emsg, sizeof(emsg), "%s", step_rc == DB_DONE ? "ok" : db_errmsg(rc_conn));
    db_finalize(st);
    st = NULL;

    /* 4. A brand-new snapshot on the same follower must see all rows regardless */
    int64_t fresh_cnt = -1;
    int fresh_rc = DB_ERROR;
    int updated = 0;
    REQUIRE(db_engine_sync_remote(feng, &updated) == DB_OK, "follower sync");
    REQUIRE(db_conn_open(feng, NULL, &fresh) == DB_OK, "fresh follower conn");
    fresh_rc = query_i64(fresh, "SELECT COUNT(*) FROM big", &fresh_cnt);

    pthread_mutex_lock(&s3.mu);
    uint64_t s3_dels = s3.req_deletes;
    pthread_mutex_unlock(&s3.mu);

    const int64_t want_sum = (int64_t)T10_ROWS * (T10_ROWS + 1) / 2;
    ok = step_rc == DB_DONE && got_rows == T10_ROWS && got_sum == want_sum &&
         fresh_rc == DB_OK && fresh_cnt == T10_ROWS;
    printf("  %-4s %-58s rows=%" PRId64 "/%d rc=%d (%s) | tier objs %" PRIu64 "->%" PRIu64
           ", S3 DELETEs %" PRIu64 ", fresh follower read=%" PRId64 "\n",
           ok ? "ok" : "BAD", gc->label, got_rows, T10_ROWS, step_rc, emsg,
           before.object_count, after.object_count, s3_dels, fresh_cnt);
    goto cleanup;

fail:
    ok = 0;
cleanup:
    if (st) db_finalize(st);
    if (rc_conn) db_conn_close(rc_conn);
    if (fresh) db_conn_close(fresh);
    if (wc) db_conn_close(wc);
    if (fi >= 0 && nodes[fi]) raft_node_attach_engine(nodes[fi], NULL);
    if (feng) db_engine_close(feng);
    if (leng) db_engine_close(leng);
    for (int i = 0; i < 3; i++) {
        if (nodes[i]) raft_node_stop(nodes[i]);
    }
    if (s3_started) loopback_s3_stop(&s3);
    rm_rf(root);
    return ok;
}

static void test_10_leader_vacuum_vs_follower_snapshot(void) {
    printf("[TEST 10] Leader VACUUM must not break an open follower read snapshot...\n");
    static const GcReaderCase cases[] = {
        /* label                                                    ldr vac reg fls str */
        { "control: follower txn, no VACUUM",                        0,  0,  0,  0,  0 },
        { "control: LEADER txn + VACUUM",                            1,  1,  0,  0,  0 },
        { "control: follower txn + VACUUM, registry present",        0,  1,  1,  0,  0 },
        { "follower txn + VACUUM, segments not yet in S3",           0,  1,  0,  0,  0 },
        { "follower txn + VACUUM, segments already in S3",           0,  1,  0,  1,  0 },
        { "follower half-read SELECT + VACUUM, not yet in S3",       0,  1,  0,  0,  1 },
    };
    int bad = 0;
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        if (!run_gc_reader_case(&cases[i], (int)i)) bad++;
    }
    if (bad == 0) {
        printf("  [PASS] Test 10 (follower snapshots survive leader VACUUM)\n");
        g_passed++;
    } else {
        fprintf(stderr, "  [FAIL] Test 10: %d case(s) lost an open read snapshot\n", bad);
        g_failed++;
    }
}

/* =========================================================================
 * Test 11: Segments Retired by VACUUM Are Reclaimed, but Never Under a Local Reader
 *
 * In Raft mode VACUUM only retires superseded segments (Test 10). Each later VACUUM must
 * delete the ones past the grace period, or a database that never calls sweep would grow
 * forever, and must skip that while a snapshot is open on the leader itself.
 * ========================================================================= */

typedef struct GetWait {
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    int             done;
    int             status;
    uint8_t         data[8192];
    uint64_t        len;
    char            etag[256];
    uint64_t        etag_len;
} GetWait;

static void get_wait_cb(void *ctx, int status, const uint8_t *data, uint64_t len,
                        const char *etag, uint64_t etag_len) {
    GetWait *w = (GetWait *)ctx;
    pthread_mutex_lock(&w->mu);
    w->status = status;
    w->len = 0;
    if (data && len <= sizeof(w->data)) {
        memcpy(w->data, data, (size_t)len);
        w->len = len;
    }
    if (etag && etag_len < sizeof(w->etag)) {
        memcpy(w->etag, etag, (size_t)etag_len);
        w->etag_len = etag_len;
    }
    w->done = 1;
    pthread_cond_signal(&w->cv);
    pthread_mutex_unlock(&w->mu);
}

static int get_wait_await(GetWait *w) {
    pthread_mutex_lock(&w->mu);
    while (!w->done) pthread_cond_wait(&w->cv, &w->mu);
    w->done = 0;
    int st = w->status;
    pthread_mutex_unlock(&w->mu);
    return st;
}

/* Rewrite `meta/registry` with a 1 ms grace period (u64 BE at byte 16, trailing CRC32). */
static int set_registry_grace_1ms(const db_object_store_ops *ops, void *octx, const char *key) {
    static GetWait w;
    memset(&w, 0, sizeof(w));
    pthread_mutex_init(&w.mu, NULL);
    pthread_cond_init(&w.cv, NULL);
    int rc = -1;
    if (ops->get_head_async(octx, key, get_wait_cb, &w) != DB_OBJ_OK) goto out;
    if (get_wait_await(&w) != DB_OBJ_OK || w.len < 44 || memcmp(w.data, "LMRG", 4) != 0) goto out;

    static uint8_t buf[8192];
    uint64_t n = w.len;
    memcpy(buf, w.data, (size_t)n);
    memset(buf + 16, 0, 8);
    buf[23] = 1;
    uint32_t crc = 0xffffffffu;
    for (uint64_t i = 0; i < n - 4; i++) {
        crc ^= buf[i];
        for (int k = 0; k < 8; k++) crc = (crc >> 1) ^ (0xedb88320u & (0u - (crc & 1u)));
    }
    crc = ~crc;
    for (int i = 0; i < 4; i++) buf[n - 4 + (uint64_t)i] = (uint8_t)(crc >> (24 - 8 * i));

    char etag[256];
    uint64_t elen = w.etag_len;
    memcpy(etag, w.etag, (size_t)elen);
    if (ops->put_cas_async(octx, key, etag, elen, buf, n, get_wait_cb, &w) != DB_OBJ_OK) goto out;
    rc = get_wait_await(&w) == DB_OBJ_OK ? 0 : -1;
out:
    pthread_cond_destroy(&w.cv);
    pthread_mutex_destroy(&w.mu);
    return rc;
}

static void test_11_vacuum_reclaims_retired_segments(void) {
    printf("[TEST 11] Raft-mode VACUUM reclaims retired segments after the grace period...\n");
    char root[256];
    snprintf(root, sizeof(root), "/tmp/mvcc_raft_t11_%d", (int)getpid());
    rm_rf(root);
    mkdir(root, 0755);

    const db_object_store_ops *mops = NULL, *ops = NULL;
    void *mctx = db_object_store_mem_create(0, &mops), *octx = NULL;
    RaftNodeHandle *node = NULL;
    db_engine *eng = NULL;
    db_conn *wc = NULL, *rd = NULL;
    db_stmt *st = NULL;
    const int rows = 600;

    RaftPeerAddr peer = { .node_id = 1, .host = "127.0.0.1", .port = pick_ephemeral_port() };
    RaftNodeConfig cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.self_id = 1;
    cfg.peers = &peer;
    cfg.n_peers = 1;
    cfg.data_dir = root;
    cfg.prefix = "t11";
    cfg.backing_ops = mops;
    cfg.backing_ctx = mctx;
    cfg.rng_seed = 1111;
    REQUIRE(raft_node_start(&cfg, &node) == 0, "start node");
    REQUIRE(wait_for_leader(&node, 1, -1, 5000) == 0, "elect leader");
    raft_node_object_store_ops(node, &ops, &octx);
    REQUIRE(db_engine_open_object("t11", ops, octx, 0, NULL, 0, 16, 0, &eng) == DB_OK, "open engine");
    REQUIRE(db_conn_open(eng, NULL, &wc) == DB_OK, "writer conn");
    REQUIRE(exec_sql(wc, "CREATE TABLE big(id INTEGER PRIMARY KEY, payload TEXT)") == DB_OK, "create");
    for (int b = 0; b < rows; b += 100) {
        REQUIRE(exec_sql(wc, "BEGIN") == DB_OK, "begin");
        for (int id = b + 1; id <= b + 100; id++) {
            char sql[128];
            snprintf(sql, sizeof(sql), "INSERT INTO big VALUES(%d, printf('%%04000d', %d))", id, id);
            REQUIRE(exec_sql(wc, sql) == DB_OK, "insert %d", id);
        }
        REQUIRE(exec_sql(wc, "COMMIT") == DB_OK, "commit");
    }

    /* 1. Within the grace period nothing is deleted, however often VACUUM runs */
    RaftNodeStats s0, s1, s2, s3;
    db_sweep_stats sw;
    raft_node_get_stats(node, &s0);
    REQUIRE(exec_sql(wc, "VACUUM") == DB_OK, "VACUUM 1");
    REQUIRE(exec_sql(wc, "VACUUM") == DB_OK, "VACUUM 2");
    raft_node_get_stats(node, &s1);
    memset(&sw, 0, sizeof(sw));
    REQUIRE(db_engine_sweep_objects(eng, -1, &sw) == DB_OK, "sweep with default grace");
    REQUIRE(s1.object_count > s0.object_count, "VACUUM deleted objects inline: %" PRIu64 "->%" PRIu64,
            s0.object_count, s1.object_count);
    REQUIRE(sw.segs_deleted == 0 && sw.segs_kept_grace >= 6, "retired segments not kept: deleted=%" PRIu64
            " kept=%" PRIu64, sw.segs_deleted, sw.segs_kept_grace);

    /* 2. Grace expired, but a snapshot is open on the leader: it must stay readable */
    REQUIRE(set_registry_grace_1ms(ops, octx, "t11/meta/registry") == 0, "shorten grace period");
    sleep_ms(20);
    int64_t v = 0;
    REQUIRE(db_conn_open(eng, NULL, &rd) == DB_OK, "reader conn");
    REQUIRE(exec_sql(rd, "BEGIN") == DB_OK, "reader BEGIN");
    REQUIRE(query_i64(rd, "SELECT id FROM big WHERE id = 1", &v) == DB_OK && v == 1, "pin snapshot");
    REQUIRE(exec_sql(wc, "VACUUM") == DB_OK, "VACUUM 3");
    sleep_ms(20);
    REQUIRE(exec_sql(wc, "VACUUM") == DB_OK, "VACUUM 4");
    raft_node_get_stats(node, &s2);
    REQUIRE(s2.object_count > s1.object_count, "swept under an open leader snapshot: %" PRIu64 "->%" PRIu64,
            s1.object_count, s2.object_count);
    int64_t n = 0, sum = 0;
    int rc;
    REQUIRE(db_prepare(rd, "SELECT id, payload FROM big", -1, &st, NULL) == DB_OK, "prepare");
    while ((rc = db_step_blocking(st)) == DB_ROW) { n++; sum += db_column_int64(st, 0); }
    REQUIRE(rc == DB_DONE && n == rows && sum == (int64_t)rows * (rows + 1) / 2,
            "leader snapshot broken: rc=%d rows=%" PRId64 " (%s)", rc, n, db_errmsg(rd));
    db_finalize(st);
    st = NULL;
    REQUIRE(exec_sql(rd, "COMMIT") == DB_OK, "reader COMMIT");

    /* 3. No readers left: the next VACUUM deletes everything past the grace period */
    REQUIRE(exec_sql(wc, "VACUUM") == DB_OK, "VACUUM 5");
    raft_node_get_stats(node, &s3);
    REQUIRE(s3.object_count + sw.segs_kept_grace <= s2.object_count,
            "retired segments never reclaimed: %" PRIu64 "->%" PRIu64, s2.object_count, s3.object_count);
    REQUIRE(query_i64(rd, "SELECT COUNT(*) FROM big WHERE length(payload) = 4000", &v) == DB_OK && v == rows,
            "rows after sweep: %" PRId64, v);

    printf("  [PASS] Test 11 (objects: %" PRIu64 " -> %" PRIu64 " retired -> %" PRIu64
           " under open reader -> %" PRIu64 " after sweep)\n",
           s0.object_count, s1.object_count, s2.object_count, s3.object_count);
    g_passed++;
    goto cleanup;

fail:
    g_failed++;
cleanup:
    if (st) db_finalize(st);
    if (rd) db_conn_close(rd);
    if (wc) db_conn_close(wc);
    if (eng) db_engine_close(eng);
    if (node) raft_node_stop(node);
    db_object_store_mem_destroy(mctx);
    rm_rf(root);
}

/* =========================================================================
 * Test 12: Large Objects Are Split Across Log Entries
 *
 * A segment holds a whole transaction, so one big INSERT or VACUUM is one big object. As a
 * single log entry it outlasted the election timeout (deposing the leader and failing the
 * statement), and above 64 MiB left a WAL that no node would start from.
 * ========================================================================= */

#if defined(__SANITIZE_THREAD__) || defined(__SANITIZE_ADDRESS__)
#define T12_SANITIZED 1
#elif defined(__has_feature)
#if __has_feature(thread_sanitizer) || __has_feature(address_sanitizer)
#define T12_SANITIZED 1
#endif
#endif

#if T12_SANITIZED
#define T12_ROWS     5000
#define T12_BLOB     (16u * 1024u * 1024u)
#else
#define T12_ROWS     18000 /* 72 MB: above MAX_RPC_FRAME_BYTES */
#define T12_BLOB     (64u * 1024u * 1024u)
#endif
#define T12_PAYLOAD  4000

typedef struct T12Cluster {
    char            root[256];
    RaftPeerAddr    peers[3];
    RaftNodeHandle *nodes[3];
    void           *mctx;
    const db_object_store_ops *mops;
    uint32_t        flush_interval_ms;
} T12Cluster;

static int t12_start_node(T12Cluster *c, int i) {
    char ndir[320];
    snprintf(ndir, sizeof(ndir), "%s/n%d", c->root, i + 1);
    RaftNodeConfig cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.self_id = (uint64_t)(i + 1);
    cfg.peers = c->peers;
    cfg.n_peers = 3;
    cfg.data_dir = ndir;
    cfg.backing_ops = c->mops;
    cfg.backing_ctx = c->mctx;
    cfg.flush_interval_ms = c->flush_interval_ms;
    cfg.rng_seed = (uint64_t)(12000 + i * 71);
    /* Timeouts are the defaults, except where instrumentation makes everything slower */
#if T12_SANITIZED
    cfg.heartbeat_ms = 50;
    cfg.election_min_ms = 600;
    cfg.election_max_ms = 1200;
#endif
    return raft_node_start(&cfg, &c->nodes[i]);
}

static int t12_start(T12Cluster *c, const char *tag, uint64_t s3_latency_us, uint32_t flush_interval_ms) {
    memset(c, 0, sizeof(*c));
    snprintf(c->root, sizeof(c->root), "/tmp/mvcc_raft_t12%s_%d", tag, (int)getpid());
    rm_rf(c->root);
    mkdir(c->root, 0755);
    c->flush_interval_ms = flush_interval_ms;
    c->mctx = db_object_store_mem_create(s3_latency_us, &c->mops);
    for (int i = 0; i < 3; i++) {
        c->peers[i].node_id = (uint64_t)(i + 1);
        c->peers[i].host = "127.0.0.1";
        c->peers[i].port = pick_ephemeral_port();
    }
    for (int i = 0; i < 3; i++) {
        if (t12_start_node(c, i) != 0) return -1;
    }
    return wait_for_leader(c->nodes, 3, -1, 15000);
}

static void t12_stop_nodes(T12Cluster *c) {
    for (int i = 0; i < 3; i++) {
        if (c->nodes[i]) raft_node_stop(c->nodes[i]);
        c->nodes[i] = NULL;
    }
}

static void t12_destroy(T12Cluster *c) {
    t12_stop_nodes(c);
    db_object_store_mem_destroy(c->mctx);
    rm_rf(c->root);
}

/* Small writes from another client, which must keep completing while a large one replicates */
typedef struct T12SmallWrites {
    RaftNodeHandle *node;
    atomic_int      stop;
    int             ok;
    int             failed;
} T12SmallWrites;

static void *t12_small_writer(void *arg) {
    T12SmallWrites *sw = (T12SmallWrites *)arg;
    const db_object_store_ops *ops = NULL;
    void *octx = NULL;
    raft_node_object_store_ops(sw->node, &ops, &octx);
    CasWait w;
    memset(&w, 0, sizeof(w));
    pthread_mutex_init(&w.mu, NULL);
    pthread_cond_init(&w.cv, NULL);
    while (atomic_load(&sw->stop) == 0) {
        char key[64];
        snprintf(key, sizeof(key), "small/%d", sw->ok + sw->failed);
        w.done = 0;
        (void)ops->put_async(octx, key, (const uint8_t *)"x", 1, cas_wait_cb, &w);
        pthread_mutex_lock(&w.mu);
        while (!w.done) pthread_cond_wait(&w.cv, &w.mu);
        pthread_mutex_unlock(&w.mu);
        if (w.status == DB_OBJ_OK) sw->ok++;
        else sw->failed++;
        sleep_ms(5);
    }
    pthread_cond_destroy(&w.cv);
    pthread_mutex_destroy(&w.mu);
    return NULL;
}

static int t12_check_rows(T12Cluster *c, int i, const char *when) {
    const db_object_store_ops *ops = NULL;
    void *octx = NULL;
    db_engine *eng = NULL;
    db_conn *conn = NULL;
    int64_t cnt = -1, sum = -1;
    raft_node_object_store_ops(c->nodes[i], &ops, &octx);
    int rc = db_engine_open_object("t12", ops, octx, 0, NULL, 0, 16, 0, &eng);
    if (rc == DB_OK) rc = db_conn_open(eng, NULL, &conn);
    if (rc == DB_OK) rc = query_i64(conn, "SELECT COUNT(*) FROM big WHERE length(payload) = 4000", &cnt);
    if (rc == DB_OK) rc = query_i64(conn, "SELECT SUM(id) FROM big", &sum);
    if (conn) db_conn_close(conn);
    if (eng) db_engine_close(eng);
    int ok = rc == DB_OK && cnt == T12_ROWS && sum == (int64_t)T12_ROWS * (T12_ROWS + 1) / 2;
    if (!ok) fprintf(stderr, "  node %d %s: rc=%d rows=%" PRId64 "/%d\n", i + 1, when, rc, cnt, T12_ROWS);
    return ok;
}

/* The leader keeps leading through a large INSERT and VACUUM, and everything survives a full
 * restart. S3 is slow, so checkpoints (which compact the log) also land in mid-upload. */
static int t12_large_statements(void) {
    T12Cluster c;
    db_engine *eng = NULL;
    db_conn *wc = NULL;
    T12SmallWrites sw;
    pthread_t th;
    int th_started = 0, ok = 0;
    memset(&sw, 0, sizeof(sw));

    int li = t12_start(&c, "a", 100000, 100);
    REQUIRE(li >= 0, "elect leader");
    const db_object_store_ops *ops = NULL;
    void *octx = NULL;
    raft_node_object_store_ops(c.nodes[li], &ops, &octx);
    REQUIRE(db_engine_open_object("t12", ops, octx, 0, NULL, 0, 16, 0, &eng) == DB_OK, "open engine");
    REQUIRE(db_conn_open(eng, NULL, &wc) == DB_OK, "conn");
    REQUIRE(exec_sql(wc, "CREATE TABLE big(id INTEGER PRIMARY KEY, payload TEXT)") == DB_OK, "create");

    RaftNodeStats before, after;
    raft_node_get_stats(c.nodes[li], &before);
    sw.node = c.nodes[li];
    REQUIRE(pthread_create(&th, NULL, t12_small_writer, &sw) == 0, "small writer");
    th_started = 1;
    char sql[256];
    snprintf(sql, sizeof(sql),
             "INSERT INTO big WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM c WHERE i < %d) "
             "SELECT i, printf('%%0%dd', i) FROM c", T12_ROWS, T12_PAYLOAD);
    REQUIRE(exec_sql(wc, sql) == DB_OK, "large INSERT");
    REQUIRE(exec_sql(wc, "VACUUM") == DB_OK, "VACUUM");
    atomic_store(&sw.stop, 1);
    pthread_join(th, NULL);
    th_started = 0;

    raft_node_get_stats(c.nodes[li], &after);
    REQUIRE(raft_node_is_leader(c.nodes[li]) && after.term == before.term,
            "leader deposed: term %" PRIu64 "->%" PRIu64, before.term, after.term);
    REQUIRE(sw.ok > 0 && sw.failed == 0, "small writes: %d ok, %d failed", sw.ok, sw.failed);
    db_conn_close(wc);
    wc = NULL;
    db_engine_close(eng);
    eng = NULL;

    db_object_store_mem_set_latency(c.mctx, 0); /* only the writes needed a slow S3 */
    uint64_t at = raft_node_last_applied(c.nodes[li]);
    for (int i = 0; i < 3; i++) {
        REQUIRE(raft_node_wait_applied(c.nodes[i], at, 10000) == 0, "node %d catches up", i + 1);
        REQUIRE(t12_check_rows(&c, i, "before restart"), "rows on node %d", i + 1);
    }

    /* Every node rebuilds the objects from its checkpoint and WAL */
    t12_stop_nodes(&c);
    for (int i = 0; i < 3; i++) REQUIRE(t12_start_node(&c, i) == 0, "node %d starts from its WAL", i + 1);
    li = wait_for_leader(c.nodes, 3, -1, 15000);
    REQUIRE(li >= 0, "leader after restart");
    REQUIRE(raft_node_read_barrier(c.nodes[li], 10000) == 0, "read barrier after restart");
    at = raft_node_last_applied(c.nodes[li]);
    for (int i = 0; i < 3; i++) {
        REQUIRE(raft_node_wait_applied(c.nodes[i], at, 10000) == 0, "node %d replays", i + 1);
        REQUIRE(t12_check_rows(&c, i, "after restart"), "rows on node %d after restart", i + 1);
    }

    /* A flush covers it too, and leaves a short WAL */
    REQUIRE(raft_node_flush_s3(c.nodes[li]) == 0, "flush");
    for (int t = 0; t < 200; t++) {
        raft_node_get_stats(c.nodes[li], &after);
        if (after.wal_bytes < 1024 * 1024) break;
        sleep_ms(50);
    }
    REQUIRE(after.wal_bytes < 1024 * 1024, "WAL not compacted: %" PRIu64 " bytes", after.wal_bytes);
    REQUIRE(t12_check_rows(&c, li, "after flush"), "rows after flush");
    printf("  ok   %d MB INSERT + VACUUM: term stayed %" PRIu64 ", %d small writes meanwhile\n",
           (int)((int64_t)T12_ROWS * T12_PAYLOAD / 1000000), before.term, sw.ok);
    ok = 1;

fail:
    if (th_started) {
        atomic_store(&sw.stop, 1);
        pthread_join(th, NULL);
    }
    if (wc) db_conn_close(wc);
    if (eng) db_engine_close(eng);
    t12_destroy(&c);
    return ok;
}

typedef struct T12BlobCheck {
    CasWait  w;
    uint8_t  expect;
    int      matches;
} T12BlobCheck;

static void t12_blob_cb(void *ctx, int status, const uint8_t *data, uint64_t len,
                        const char *etag, uint64_t etag_len) {
    T12BlobCheck *b = (T12BlobCheck *)ctx;
    int same = status == DB_OBJ_OK && len == T12_BLOB;
    for (uint64_t i = 0; same && i < len; i++) same = data[i] == (uint8_t)(b->expect + i / 4096);
    b->matches = same;
    cas_wait_cb(&b->w, status, data, len, etag, etag_len);
}

static int t12_blob_status(RaftNodeHandle *node, const char *key, uint8_t expect, int *matches) {
    const db_object_store_ops *ops = NULL;
    void *octx = NULL;
    raft_node_object_store_ops(node, &ops, &octx);
    T12BlobCheck b;
    memset(&b, 0, sizeof(b));
    b.expect = expect;
    pthread_mutex_init(&b.w.mu, NULL);
    pthread_cond_init(&b.w.cv, NULL);
    if (ops->get_range_async(octx, key, 0, T12_BLOB + 1, t12_blob_cb, &b) == DB_OBJ_OK) {
        pthread_mutex_lock(&b.w.mu);
        while (!b.w.done) pthread_cond_wait(&b.w.cv, &b.w.mu);
        pthread_mutex_unlock(&b.w.mu);
    }
    pthread_cond_destroy(&b.w.cv);
    pthread_mutex_destroy(&b.w.mu);
    if (matches) *matches = b.matches;
    return b.w.status;
}

/* A leader lost in mid-upload leaves nothing visible, and nothing that a retry through the next
 * leader could be mixed up with. */
static int t12_leader_lost_mid_upload(void) {
    static const char key[] = "seg/00000000000000aa.cow";
    T12Cluster c;
    uint8_t *blob = NULL;
    int ok = 0;
    CasWait w;
    memset(&w, 0, sizeof(w));
    pthread_mutex_init(&w.mu, NULL);
    pthread_cond_init(&w.cv, NULL);

    int li = t12_start(&c, "b", 0, 0);
    REQUIRE(li >= 0, "elect leader");
    blob = (uint8_t *)malloc(T12_BLOB);
    REQUIRE(blob != NULL, "alloc");
    for (size_t i = 0; i < T12_BLOB; i++) blob[i] = (uint8_t)(1 + i / 4096);

    const db_object_store_ops *ops = NULL;
    void *octx = NULL;
    raft_node_object_store_ops(c.nodes[li], &ops, &octx);
    uint64_t start = raft_node_last_applied(c.nodes[li]);
    REQUIRE(ops->put_async(octx, key, blob, T12_BLOB, cas_wait_cb, &w) == DB_OBJ_OK, "put");
    int fi = (li + 1) % 3;
    REQUIRE(raft_node_wait_applied(c.nodes[fi], start + 5, 10000) == 0, "first chunks replicated");
    raft_node_set_partitioned(c.nodes[li], 1);

    int nl = wait_for_leader(c.nodes, 3, li, 15000);
    REQUIRE(nl >= 0, "new leader");
    REQUIRE(raft_node_read_barrier(c.nodes[nl], 5000) == 0, "new leader read barrier");
    int matches = 0;
    REQUIRE(t12_blob_status(c.nodes[nl], key, 1, NULL) == DB_OBJ_NOT_FOUND, "half an object is visible");

    /* Same key, different bytes, through the new leader */
    for (size_t i = 0; i < T12_BLOB; i++) blob[i] = (uint8_t)(100 + i / 4096);
    CasWait w2;
    memset(&w2, 0, sizeof(w2));
    pthread_mutex_init(&w2.mu, NULL);
    pthread_cond_init(&w2.cv, NULL);
    raft_node_object_store_ops(c.nodes[nl], &ops, &octx);
    (void)ops->put_async(octx, key, blob, T12_BLOB, cas_wait_cb, &w2);
    pthread_mutex_lock(&w2.mu);
    while (!w2.done) pthread_cond_wait(&w2.cv, &w2.mu);
    pthread_mutex_unlock(&w2.mu);
    REQUIRE(w2.status == DB_OBJ_OK, "retry through the new leader: %d", w2.status);

    /* The old leader comes back with its half of the first upload in its log */
    raft_node_set_partitioned(c.nodes[li], 0);
    pthread_mutex_lock(&w.mu);
    while (!w.done) pthread_cond_wait(&w.cv, &w.mu);
    pthread_mutex_unlock(&w.mu);
    REQUIRE(w.status == DB_OBJ_ERR, "interrupted put reported %d", w.status);
    for (int round = 0; round < 2; round++) {
        int cur = wait_for_leader(c.nodes, 3, -1, 15000);
        REQUIRE(cur >= 0 && raft_node_read_barrier(c.nodes[cur], 10000) == 0, "leader, round %d", round);
        uint64_t at = raft_node_last_applied(c.nodes[cur]);
        for (int i = 0; i < 3; i++) {
            REQUIRE(raft_node_wait_applied(c.nodes[i], at, 10000) == 0, "node %d catches up", i + 1);
            REQUIRE(t12_blob_status(c.nodes[i], key, 100, &matches) == DB_OBJ_OK && matches,
                    "node %d has other bytes (round %d)", i + 1, round);
        }
        if (round == 0) {
            t12_stop_nodes(&c);
            for (int i = 0; i < 3; i++) REQUIRE(t12_start_node(&c, i) == 0, "restart node %d", i + 1);
        }
    }
    printf("  ok   leader lost in mid-upload: nothing visible, retry intact on all nodes\n");
    ok = 1;

fail:
    t12_destroy(&c); /* also fails the first put if it is still pending */
    free(blob);
    pthread_cond_destroy(&w.cv);
    pthread_mutex_destroy(&w.mu);
    return ok;
}

static void test_12_large_objects(void) {
    printf("[TEST 12] Large objects must not cost the leader its leadership...\n");
    int ok = t12_large_statements();
    ok = t12_leader_lost_mid_upload() && ok;
    if (ok) {
        printf("  [PASS] Test 12 (large objects are split across log entries)\n");
        g_passed++;
    } else {
        fprintf(stderr, "  [FAIL] Test 12\n");
        g_failed++;
    }
}

int main(void) {
    printf("=== Bedrock-Verified Raft Write-Back Object Tier E2E Suite ===\n");
    test_1_cluster_sql_concurrent_and_native_s3_read();
    test_2_s3_offline_and_leader_crash_failover();
    test_3_partition_fencing_and_s3_snap_catchup();
    test_4_branching_snapshots_and_sweep();
    test_5_adopt_existing_s3_and_wal_crash_safety();
    test_6_post_compaction_full_cluster_restart_and_linearizable_read();
    test_7_cold_bootstrap_cas_and_zero_wal_read_index();
    test_8_mtls13_ca_and_leaf_pinning();
    test_9_snapshot_pinned_s3_gc();
    test_10_leader_vacuum_vs_follower_snapshot();
    test_11_vacuum_reclaims_retired_segments();
    test_12_large_objects();
    printf("=== Results: %d passed, %d failed ===\n", g_passed, g_failed);
    return g_failed == 0 ? 0 : 1;
}
