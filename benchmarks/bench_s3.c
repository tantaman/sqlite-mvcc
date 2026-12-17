/*
 * bench_s3.c — Realistic Query-Mix, Readahead, Fiber-Multiplexing, and
 * 3-Tier Commit Benchmark over Real MinIO / S3 Object Storage.
 *
 * Usage:
 *   ./build/bench_s3 [--endpoint http://127.0.0.1:9000] [--bucket bench]
 *                    [--access-key minioadmin] [--secret-key minioadmin]
 *                    [--region us-east-1] [--rows 50000] [--rtt-ms 0]
 *                    [--mix-secs 2]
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

#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <netdb.h>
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

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

static void sleep_ms(uint64_t ms) {
    if (ms == 0) return;
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000);
    ts.tv_nsec = (long)((ms % 1000) * 1000000ULL);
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

static int cmp_double(const void *a, const void *b) {
    double da = *(const double *)a;
    double db = *(const double *)b;
    return (da < db) ? -1 : (da > db ? 1 : 0);
}

static uint64_t xorshift64(uint64_t *s) {
    uint64_t x = *s;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *s = x;
    return x;
}

/* =========================================================================
 * Optional Loopback TCP RTT Delay Proxy -> Real MinIO
 * Injects `rtt_ms` once per HTTP/1.1 request boundary on the client->MinIO
 * direction so keep-alive connections accurately simulate cloud S3 RTT!
 * ========================================================================= */

typedef struct RttProxy {
    char       target_host[256];
    int        target_port;
    uint64_t   rtt_ms;
    int        listen_fd;
    int        listen_port;
    atomic_int stop;
    pthread_t  accept_thr;
    int        started;
} RttProxy;

typedef struct ProxyConnArg {
    RttProxy *p;
    int       cfd;
} ProxyConnArg;

static int tcp_connect_host(const char *host, int port) {
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    char pstr[16];
    snprintf(pstr, sizeof(pstr), "%d", port);
    if (getaddrinfo(host, pstr, &hints, &res) != 0 || !res) return -1;
    int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (fd >= 0) {
        int one = 1;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        if (connect(fd, res->ai_addr, res->ai_addrlen) != 0) {
            close(fd);
            fd = -1;
        }
    }
    freeaddrinfo(res);
    return fd;
}

static int send_all(int fd, const uint8_t *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        int flags = 0;
#ifdef MSG_NOSIGNAL
        flags |= MSG_NOSIGNAL;
#endif
        ssize_t n = send(fd, buf + off, len - off, flags);
        if (n > 0) off += (size_t)n;
        else if (n < 0 && errno == EINTR) continue;
        else return -1;
    }
    return 0;
}

typedef struct ProxyPipeArg {
    int        src_fd;
    int        dst_fd;
    uint64_t   delay_ms;
    atomic_int *stop;
} ProxyPipeArg;

static void *proxy_s2c_thread(void *arg) {
    ProxyPipeArg *a = (ProxyPipeArg *)arg;
    uint8_t buf[32768];
    for (;;) {
        struct pollfd pfd = { .fd = a->src_fd, .events = POLLIN, .revents = 0 };
        int prc = poll(&pfd, 1, 200);
        if (prc < 0 && errno == EINTR) continue;
        if (atomic_load(a->stop)) break;
        if (prc == 0) continue;
        ssize_t n = recv(a->src_fd, buf, sizeof(buf), 0);
        if (n <= 0) break;
        if (send_all(a->dst_fd, buf, (size_t)n) != 0) break;
    }
    shutdown(a->dst_fd, SHUT_WR);
    return NULL;
}

static int looks_like_http_req_start(const uint8_t *buf, size_t n) {
    if (n < 4) return 0;
    return (memcmp(buf, "GET ", 4) == 0 ||
            memcmp(buf, "PUT ", 4) == 0 ||
            memcmp(buf, "HEAD", 4) == 0 ||
            memcmp(buf, "DELE", 4) == 0 ||
            memcmp(buf, "POST", 4) == 0);
}

static void *proxy_conn_thread(void *arg) {
    ProxyConnArg *ca = (ProxyConnArg *)arg;
    RttProxy *p = ca->p;
    int cfd = ca->cfd;
    free(ca);

    int one = 1;
    setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    int sfd = tcp_connect_host(p->target_host, p->target_port);
    if (sfd < 0) {
        close(cfd);
        return NULL;
    }

    ProxyPipeArg s2c = { .src_fd = sfd, .dst_fd = cfd, .delay_ms = 0, .stop = &p->stop };
    pthread_t rt;
    if (pthread_create(&rt, NULL, proxy_s2c_thread, &s2c) != 0) {
        close(sfd);
        close(cfd);
        return NULL;
    }

    uint8_t buf[32768];
    for (;;) {
        struct pollfd pfd = { .fd = cfd, .events = POLLIN, .revents = 0 };
        int prc = poll(&pfd, 1, 200);
        if (prc < 0 && errno == EINTR) continue;
        if (atomic_load(&p->stop)) break;
        if (prc == 0) continue;
        ssize_t n = recv(cfd, buf, sizeof(buf), 0);
        if (n <= 0) break;
        if (p->rtt_ms > 0 && looks_like_http_req_start(buf, (size_t)n)) {
            sleep_ms(p->rtt_ms);
        }
        if (send_all(sfd, buf, (size_t)n) != 0) break;
    }
    shutdown(sfd, SHUT_WR);
    pthread_join(rt, NULL);
    close(sfd);
    close(cfd);
    return NULL;
}

static void *proxy_accept_thread(void *arg) {
    RttProxy *p = (RttProxy *)arg;
    while (!atomic_load(&p->stop)) {
        struct pollfd pfd = { .fd = p->listen_fd, .events = POLLIN, .revents = 0 };
        int prc = poll(&pfd, 1, 100);
        if (prc <= 0) continue;
        int cfd = accept(p->listen_fd, NULL, NULL);
        if (cfd < 0) continue;
        ProxyConnArg *ca = (ProxyConnArg *)malloc(sizeof(ProxyConnArg));
        if (!ca) { close(cfd); continue; }
        ca->p = p;
        ca->cfd = cfd;
        pthread_t th;
        pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
        if (pthread_create(&th, &attr, proxy_conn_thread, ca) != 0) {
            close(cfd);
            free(ca);
        }
        pthread_attr_destroy(&attr);
    }
    return NULL;
}

static int parse_http_endpoint(const char *ep, char *host, size_t hcap, int *port) {
    const char *p = ep;
    if (strncmp(p, "http://", 7) == 0) p += 7;
    else return -1;
    const char *colon = strchr(p, ':');
    const char *slash = strchr(p, '/');
    const char *end = colon ? colon : (slash ? slash : p + strlen(p));
    size_t hlen = (size_t)(end - p);
    if (hlen == 0 || hlen >= hcap) return -1;
    memcpy(host, p, hlen);
    host[hlen] = '\0';
    *port = colon ? atoi(colon + 1) : 80;
    return (*port > 0 && *port <= 65535) ? 0 : -1;
}

static int rtt_proxy_start(RttProxy *p, const char *endpoint, uint64_t rtt_ms) {
    memset(p, 0, sizeof(*p));
    p->listen_fd = -1;
    p->rtt_ms = rtt_ms;
    if (parse_http_endpoint(endpoint, p->target_host, sizeof(p->target_host), &p->target_port) != 0) {
        return -1;
    }
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(fd, 128) != 0) {
        close(fd);
        return -1;
    }
    socklen_t alen = sizeof(addr);
    if (getsockname(fd, (struct sockaddr *)&addr, &alen) != 0) {
        close(fd);
        return -1;
    }
    p->listen_fd = fd;
    p->listen_port = ntohs(addr.sin_port);
    atomic_store(&p->stop, 0);
    if (pthread_create(&p->accept_thr, NULL, proxy_accept_thread, p) != 0) {
        close(fd);
        p->listen_fd = -1;
        return -1;
    }
    p->started = 1;
    return 0;
}

static void rtt_proxy_stop(RttProxy *p) {
    if (!p->started) return;
    atomic_store(&p->stop, 1);
    if (p->listen_fd >= 0) {
        shutdown(p->listen_fd, SHUT_RDWR);
        close(p->listen_fd);
        p->listen_fd = -1;
    }
    pthread_join(p->accept_thr, NULL);
    p->started = 0;
}

/* =========================================================================
 * SQL Helpers
 * ========================================================================= */

typedef struct BenchCfg {
    char     endpoint[512];
    char     bucket[128];
    char     prefix[128];
    char     access_key[128];
    char     secret_key[128];
    char     region[64];
    int      rows;
    int      accounts;
    uint64_t rtt_ms;
    int      mix_secs;
} BenchCfg;

static void build_uri(const BenchCfg *cfg, const char *subprefix, uint64_t chunk_pages,
                      const char *cache_dir, uint32_t linger_ms, uint32_t flush_ms,
                      uint32_t flush_max, char *out, size_t cap) {
    int n = snprintf(out, cap,
                     "s3://%s/%s_%s?endpoint=%s&access_key=%s&secret_key=%s&region=%s&path_style=1",
                     cfg->bucket, cfg->prefix, subprefix, cfg->endpoint,
                     cfg->access_key, cfg->secret_key, cfg->region);
    if (chunk_pages > 0 && n > 0 && (size_t)n < cap) {
        n += snprintf(out + n, cap - (size_t)n, "&chunk_pages=%" PRIu64, chunk_pages);
    }
    if (cache_dir && cache_dir[0] && n > 0 && (size_t)n < cap) {
        n += snprintf(out + n, cap - (size_t)n, "&cache_dir=%s&cache_mb=128", cache_dir);
    }
    if (linger_ms > 0 && n > 0 && (size_t)n < cap) {
        n += snprintf(out + n, cap - (size_t)n, "&linger_ms=%u", linger_ms);
    }
    if (flush_ms > 0 && n > 0 && (size_t)n < cap) {
        n += snprintf(out + n, cap - (size_t)n, "&flush_ms=%u&flush_max_commits=%u",
                      flush_ms, flush_max);
    }
}

static void must_exec(db_conn *c, const char *sql) {
    char *err = NULL;
    int rc = db_exec(c, sql, &err);
    if (rc != DB_OK) {
        fprintf(stderr, "FATAL SQL error (rc=%d): %s\nSQL: %s\n", rc, err ? err : db_errmsg(c), sql);
        if (err) sqlite3_free(err);
        exit(1);
    }
    if (err) sqlite3_free(err);
}

static void obj_stats_diff(const db_obj_stats *a, const db_obj_stats *b, db_obj_stats *d) {
    d->gets            = b->gets - a->gets;
    d->puts            = b->puts - a->puts;
    d->cas_puts        = b->cas_puts - a->cas_puts;
    d->cas_conflicts   = b->cas_conflicts - a->cas_conflicts;
    d->deletes         = b->deletes - a->deletes;
    d->disk_cache_hits = b->disk_cache_hits - a->disk_cache_hits;
    d->ring_cache_hits = b->ring_cache_hits - a->ring_cache_hits;
    d->coalesced_hits  = b->coalesced_hits - a->coalesced_hits;
    d->prefetches      = b->prefetches - a->prefetches;
    d->bytes_read      = b->bytes_read - a->bytes_read;
    d->bytes_written   = b->bytes_written - a->bytes_written;
    d->peak_in_flight  = b->peak_in_flight;
}

/* =========================================================================
 * Setup: Populate Realistic Relational Dataset onto MinIO
 * ========================================================================= */

static void setup_dataset(const BenchCfg *cfg) {
    char uri[1024];
    build_uri(cfg, "main", 16, NULL, 0, 0, 0, uri, sizeof(uri));

    db_engine *eng = NULL;
    db_conn *c = NULL;
    int rc = db_engine_open(uri, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_PRIVATECACHE, &eng);
    if (rc != DB_OK) {
        fprintf(stderr, "FATAL: db_engine_open(%s) failed rc=%d\n", uri, rc);
        exit(1);
    }
    if (db_conn_open(eng, NULL, &c) != DB_OK) { fprintf(stderr, "FATAL: conn_open\n"); exit(1); }

    double t0 = now_ms();
    must_exec(c, "CREATE TABLE accounts(id INTEGER PRIMARY KEY, name TEXT NOT NULL, balance INT NOT NULL, region INT NOT NULL)");
    must_exec(c, "CREATE TABLE orders(id INTEGER PRIMARY KEY, acct_id INT NOT NULL, category INT NOT NULL, amount INT NOT NULL, note TEXT NOT NULL)");

    /* Bulk-load accounts in 1 transaction */
    must_exec(c, "BEGIN");
    db_stmt *st = NULL;
    if (db_prepare(c, "INSERT INTO accounts VALUES(?1, ?2, ?3, ?4)", -1, &st, NULL) != DB_OK) exit(1);
    for (int i = 1; i <= cfg->accounts; i++) {
        char name[64];
        snprintf(name, sizeof(name), "acct_%06d_enterprise_customer", i);
        db_bind_int64(st, 1, i);
        db_bind_text(st, 2, name, -1);
        db_bind_int64(st, 3, 100000 + (i * 17) % 50000);
        db_bind_int64(st, 4, i % 10);
        if (db_step_blocking(st) != DB_DONE) { fprintf(stderr, "FATAL: insert acct %d\n", i); exit(1); }
        db_reset(st);
    }
    db_finalize(st);
    must_exec(c, "COMMIT");

    /* Bulk-load orders in batches of 10,000 rows so dataset spans several segments + realistic trees */
    if (db_prepare(c, "INSERT INTO orders VALUES(?1, ?2, ?3, ?4, ?5)", -1, &st, NULL) != DB_OK) exit(1);
    uint64_t rng = 0x123456789ABCDEFULL;
    const int BATCH = 10000;
    for (int start = 1; start <= cfg->rows; start += BATCH) {
        int end = start + BATCH - 1;
        if (end > cfg->rows) end = cfg->rows;
        must_exec(c, "BEGIN");
        for (int i = start; i <= end; i++) {
            uint64_t r = xorshift64(&rng);
            int acct = (int)(r % (uint64_t)cfg->accounts) + 1;
            int cat = (int)((r >> 16) % 50);
            int amt = (int)((r >> 32) % 10000) + 10;
            char note[220];
            snprintf(note, sizeof(note),
                     "order#%07d acct=%05d cat=%02d payload=0123456789abcdef0123456789abcdef"
                     "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                     i, acct, cat);
            db_bind_int64(st, 1, i);
            db_bind_int64(st, 2, acct);
            db_bind_int64(st, 3, cat);
            db_bind_int64(st, 4, amt);
            db_bind_text(st, 5, note, -1);
            if (db_step_blocking(st) != DB_DONE) { fprintf(stderr, "FATAL: insert order %d\n", i); exit(1); }
            db_reset(st);
        }
        must_exec(c, "COMMIT");
    }
    db_finalize(st);

    must_exec(c, "CREATE INDEX idx_orders_acct ON orders(acct_id)");
    must_exec(c, "CREATE INDEX idx_orders_cat ON orders(category, amount)");
    double dt = now_ms() - t0;

    db_obj_stats ost;
    db_engine_obj_stats(eng, &ost);
    printf("[Setup] Loaded %d accounts + %d orders + 2 indexes in %.1f ms | "
           "seg_puts=%" PRIu64 " cas_puts=%" PRIu64 " written=%.2f MiB\n",
           cfg->accounts, cfg->rows, dt, ost.puts, ost.cas_puts,
           (double)ost.bytes_written / (1024.0 * 1024.0));

    db_conn_close(c);
    db_engine_close(eng);
}

/* =========================================================================
 * Workload 1: Cold Scans & Readahead / Chunk-Size Sweep
 * ========================================================================= */

static void bench_scan_readahead_sweep(const BenchCfg *cfg) {
    printf("\n=== Workload 1: Cold Scans — Chunk Size & Readahead Sweep ===\n");
    static const uint64_t chunks[] = { 1, 4, 16, 64 };

    /* 1A: Full Table Aggregate Scan */
    printf("\n  [1A] Cold Full Table Aggregate Scan (SELECT COUNT(*), SUM(amount) FROM orders)\n");
    printf("  %8s | %9s | %11s | %6s | %9s | %9s | %9s | %10s\n",
           "ChunkKB", "Time(ms)", "Rows/sec", "GETs", "Prefetch", "RingHits", "Coalesced", "Read(MiB)");
    printf("  ---------+-----------+-------------+--------+-----------+-----------+-----------+-----------\n");

    for (size_t ci = 0; ci < sizeof(chunks) / sizeof(chunks[0]); ci++) {
        uint64_t cp = chunks[ci];
        char uri[1024];
        build_uri(cfg, "main", cp, NULL, 0, 0, 0, uri, sizeof(uri));
        db_engine *eng = NULL;
        db_conn *c = NULL;
        if (db_engine_open(uri, SQLITE_OPEN_READONLY | SQLITE_OPEN_PRIVATECACHE, &eng) != DB_OK) exit(1);
        if (db_conn_open(eng, NULL, &c) != DB_OK) exit(1);

        db_obj_stats s0, s1, sd;
        db_engine_obj_stats(eng, &s0);
        double t0 = now_ms();
        db_stmt *st = NULL;
        if (db_prepare(c, "SELECT COUNT(*), SUM(amount) FROM orders", -1, &st, NULL) != DB_OK) exit(1);
        if (db_step_blocking(st) != DB_ROW) exit(1);
        int64_t cnt = db_column_int64(st, 0);
        int64_t sum = db_column_int64(st, 1);
        (void)sum;
        db_finalize(st);
        double dt = now_ms() - t0;
        db_engine_obj_stats(eng, &s1);
        obj_stats_diff(&s0, &s1, &sd);
        if (cnt != cfg->rows) { fprintf(stderr, "FATAL count mismatch %" PRId64 "\n", cnt); exit(1); }

        printf("  %6" PRIu64 "KB | %9.1f | %11.0f | %6" PRIu64 " | %9" PRIu64 " | %9" PRIu64 " | %9" PRIu64 " | %10.2f\n",
               cp * 4, dt, (double)cnt / (dt / 1000.0), sd.gets, sd.prefetches,
               sd.ring_cache_hits, sd.coalesced_hits, (double)sd.bytes_read / (1024.0 * 1024.0));
        db_conn_close(c);
        db_engine_close(eng);
    }

    /* 1B: Mid-Table Volcano Pull Cursor Scan (exercises TxTableCursor + PrefetchBPage!) */
    int lo = cfg->rows / 5;
    int hi = (cfg->rows * 3) / 5;
    int span = hi - lo + 1;
    printf("\n  [1B] Cold Ordered Row-Streaming Cursor Scan (SELECT id, amount, note FROM orders WHERE id BETWEEN %d AND %d)\n",
           lo, hi);
    printf("  %8s | %9s | %11s | %6s | %9s | %9s | %9s | %10s\n",
           "ChunkKB", "Time(ms)", "Rows/sec", "GETs", "Prefetch", "RingHits", "Coalesced", "Read(MiB)");
    printf("  ---------+-----------+-------------+--------+-----------+-----------+-----------+-----------\n");

    for (size_t ci = 0; ci < sizeof(chunks) / sizeof(chunks[0]); ci++) {
        uint64_t cp = chunks[ci];
        char uri[1024];
        build_uri(cfg, "main", cp, NULL, 0, 0, 0, uri, sizeof(uri));
        db_engine *eng = NULL;
        db_conn *c = NULL;
        if (db_engine_open(uri, SQLITE_OPEN_READONLY | SQLITE_OPEN_PRIVATECACHE, &eng) != DB_OK) exit(1);
        if (db_conn_open(eng, NULL, &c) != DB_OK) exit(1);

        db_obj_stats s0, s1, sd;
        db_engine_obj_stats(eng, &s0);
        double t0 = now_ms();
        db_stmt *st = NULL;
        char sql[160];
        snprintf(sql, sizeof(sql), "SELECT id, amount, note FROM orders WHERE id BETWEEN %d AND %d", lo, hi);
        if (db_prepare(c, sql, -1, &st, NULL) != DB_OK) exit(1);
        int64_t seen = 0, tot_amt = 0;
        while (db_step_blocking(st) == DB_ROW) {
            tot_amt += db_column_int64(st, 1);
            seen++;
        }
        (void)tot_amt;
        db_finalize(st);
        double dt = now_ms() - t0;
        db_engine_obj_stats(eng, &s1);
        obj_stats_diff(&s0, &s1, &sd);
        if (seen != span) { fprintf(stderr, "FATAL 1B seen=%" PRId64 " want=%d\n", seen, span); exit(1); }

        printf("  %6" PRIu64 "KB | %9.1f | %11.0f | %6" PRIu64 " | %9" PRIu64 " | %9" PRIu64 " | %9" PRIu64 " | %10.2f\n",
               cp * 4, dt, (double)seen / (dt / 1000.0), sd.gets, sd.prefetches,
               sd.ring_cache_hits, sd.coalesced_hits, (double)sd.bytes_read / (1024.0 * 1024.0));
        db_conn_close(c);
        db_engine_close(eng);
    }

    /* 1C: Secondary-Index Range Scan (Covering COUNT + Non-Covering SUM) */
    printf("\n  [1C] Cold Secondary-Index Range Scan (SELECT COUNT(*) FROM orders WHERE acct_id BETWEEN 1000 AND 2000)\n");
    printf("  %8s | %9s | %11s | %6s | %9s | %9s | %9s | %10s\n",
           "ChunkKB", "Time(ms)", "MatchedRows", "GETs", "Prefetch", "RingHits", "Coalesced", "Read(MiB)");
    printf("  ---------+-----------+-------------+--------+-----------+-----------+-----------+-----------\n");

    for (size_t ci = 0; ci < sizeof(chunks) / sizeof(chunks[0]); ci++) {
        uint64_t cp = chunks[ci];
        char uri[1024];
        build_uri(cfg, "main", cp, NULL, 0, 0, 0, uri, sizeof(uri));
        db_engine *eng = NULL;
        db_conn *c = NULL;
        if (db_engine_open(uri, SQLITE_OPEN_READONLY | SQLITE_OPEN_PRIVATECACHE, &eng) != DB_OK) exit(1);
        if (db_conn_open(eng, NULL, &c) != DB_OK) exit(1);

        db_obj_stats s0, s1, sd;
        db_engine_obj_stats(eng, &s0);
        double t0 = now_ms();
        db_stmt *st = NULL;
        if (db_prepare(c, "SELECT COUNT(*) FROM orders WHERE acct_id BETWEEN 1000 AND 2000", -1, &st, NULL) != DB_OK) exit(1);
        if (db_step_blocking(st) != DB_ROW) exit(1);
        int64_t matched = db_column_int64(st, 0);
        db_finalize(st);
        double dt = now_ms() - t0;
        db_engine_obj_stats(eng, &s1);
        obj_stats_diff(&s0, &s1, &sd);

        printf("  %6" PRIu64 "KB | %9.1f | %11" PRId64 " | %6" PRIu64 " | %9" PRIu64 " | %9" PRIu64 " | %9" PRIu64 " | %10.2f\n",
               cp * 4, dt, matched, sd.gets, sd.prefetches,
               sd.ring_cache_hits, sd.coalesced_hits, (double)sd.bytes_read / (1024.0 * 1024.0));
        db_conn_close(c);
        db_engine_close(eng);
    }
}

/* =========================================================================
 * Workload 2: Cold Point Lookups & Joins — Sequential vs 1-Thread Fiber Mux
 * ========================================================================= */

static void run_mux_vs_seq(const BenchCfg *cfg, const char *label, const char *sql,
                           const int *keys, int n_queries, uint64_t chunk_pages) {
    char uri[1024];
    build_uri(cfg, "main", chunk_pages, NULL, 0, 0, 0, uri, sizeof(uri));

    /* Sequential blocking */
    db_engine *eng_seq = NULL;
    db_conn *c_seq = NULL;
    if (db_engine_open(uri, SQLITE_OPEN_READONLY | SQLITE_OPEN_PRIVATECACHE, &eng_seq) != DB_OK) exit(1);
    if (db_conn_open(eng_seq, NULL, &c_seq) != DB_OK) exit(1);
    db_obj_stats ss0, ss1, ssd;
    db_engine_obj_stats(eng_seq, &ss0);
    db_stmt *st_seq = NULL;
    if (db_prepare(c_seq, sql, -1, &st_seq, NULL) != DB_OK) exit(1);
    double ts0 = now_ms();
    int64_t seq_rows = 0;
    for (int i = 0; i < n_queries; i++) {
        db_bind_int64(st_seq, 1, keys[i]);
        while (db_step_blocking(st_seq) == DB_ROW) seq_rows++;
        db_reset(st_seq);
    }
    double seq_ms = now_ms() - ts0;
    db_finalize(st_seq);
    db_engine_obj_stats(eng_seq, &ss1);
    obj_stats_diff(&ss0, &ss1, &ssd);
    db_conn_close(c_seq);
    db_engine_close(eng_seq);

    /* 1-OS-thread async fiber multiplexing */
    db_engine *eng_mux = NULL;
    if (db_engine_open(uri, SQLITE_OPEN_READONLY | SQLITE_OPEN_PRIVATECACHE, &eng_mux) != DB_OK) exit(1);
    db_worker *w = db_worker_create_async(0, 0);
    db_conn **conns = (db_conn **)calloc((size_t)n_queries, sizeof(db_conn *));
    db_stmt **stmts = (db_stmt **)calloc((size_t)n_queries, sizeof(db_stmt *));
    int *finished = (int *)calloc((size_t)n_queries, sizeof(int));
    for (int i = 0; i < n_queries; i++) {
        if (db_conn_open(eng_mux, w, &conns[i]) != DB_OK) exit(1);
        if (db_prepare(conns[i], sql, -1, &stmts[i], NULL) != DB_OK) exit(1);
        db_bind_int64(stmts[i], 1, keys[i]);
    }

    db_obj_stats ms0, ms1, msd;
    db_engine_obj_stats(eng_mux, &ms0);
    double tm0 = now_ms();
    int done = 0;
    int64_t mux_rows = 0;
    for (int i = 0; i < n_queries; i++) {
        for (;;) {
            int rc = db_step(stmts[i]);
            if (rc == DB_WAIT_IO || rc == DB_YIELD) break;
            if (rc == DB_ROW) { mux_rows++; continue; }
            if (rc == DB_DONE) { finished[i] = 1; done++; break; }
            fprintf(stderr, "FATAL mux kickoff rc=%d\n", rc);
            exit(1);
        }
    }
    while (done < n_queries) {
        (void)db_worker_poll(w, 50);
        db_stmt *ready = NULL;
        while ((ready = db_worker_next_ready(w)) != NULL) {
            int idx = -1;
            for (int i = 0; i < n_queries; i++) {
                if (stmts[i] == ready) { idx = i; break; }
            }
            for (;;) {
                int rc = db_step(ready);
                if (rc == DB_WAIT_IO || rc == DB_YIELD) break;
                if (rc == DB_ROW) { mux_rows++; continue; }
                if (rc == DB_DONE) {
                    if (!finished[idx]) { finished[idx] = 1; done++; }
                    break;
                }
                fprintf(stderr, "FATAL mux step rc=%d\n", rc);
                exit(1);
            }
        }
    }
    double mux_ms = now_ms() - tm0;
    db_engine_obj_stats(eng_mux, &ms1);
    obj_stats_diff(&ms0, &ms1, &msd);
    uint64_t io_waits = db_worker_io_wait_count(w);
    if (mux_rows != seq_rows) {
        fprintf(stderr, "FATAL row count mismatch seq=%" PRId64 " mux=%" PRId64 "\n", seq_rows, mux_rows);
        exit(1);
    }

    printf("  %-30s | seq=%7.1f ms (%6.0f qps, GETs=%3" PRIu64 ") | "
           "mux-1T=%6.1f ms (%6.0f qps, GETs=%3" PRIu64 ", peak=%2" PRIu64 ", waits=%3" PRIu64 ") | speedup=%.2fx\n",
           label,
           seq_ms, (double)n_queries / (seq_ms / 1000.0), ssd.gets,
           mux_ms, (double)n_queries / (mux_ms / 1000.0), msd.gets,
           ms1.peak_in_flight, io_waits,
           seq_ms / (mux_ms > 0.01 ? mux_ms : 0.01));

    for (int i = 0; i < n_queries; i++) { db_finalize(stmts[i]); db_conn_close(conns[i]); }
    free(finished);
    free(stmts);
    free(conns);
    db_worker_destroy(w);
    db_engine_close(eng_mux);
}

static void bench_fiber_multiplexing(const BenchCfg *cfg) {
    printf("\n=== Workload 2: Cold Point Lookups & Indexed JOINs (Sequential vs 1-Thread Fiber Mux) ===\n");
    enum { N_PT = 64, N_JOIN = 32 };
    int pt_keys[N_PT];
    int join_keys[N_JOIN];
    for (int i = 0; i < N_PT; i++) {
        /* Well-spaced across the 50k table so lookups hit distinct leaves */
        pt_keys[i] = 100 + (i * (cfg->rows - 200)) / N_PT;
    }
    for (int i = 0; i < N_JOIN; i++) {
        join_keys[i] = 10 + (i * (cfg->accounts - 20)) / N_JOIN;
    }
    run_mux_vs_seq(cfg, "64 Cold Point Lookups (64KB)",
                   "SELECT amount, note FROM orders WHERE id = ?1", pt_keys, N_PT, 16);
    run_mux_vs_seq(cfg, "64 Cold Point Lookups (4KB)",
                   "SELECT amount, note FROM orders WHERE id = ?1", pt_keys, N_PT, 1);
    run_mux_vs_seq(cfg, "32 Cold Indexed JOINs (64KB)",
                   "SELECT a.name, COUNT(o.id), SUM(o.amount) FROM accounts a "
                   "JOIN orders o ON o.acct_id = a.id WHERE a.id = ?1",
                   join_keys, N_JOIN, 16);
}

/* =========================================================================
 * Workload 3: Mixed OLTP Query Mix (4 Readers + 4 Writers) Across 3 Tiers
 * ========================================================================= */

typedef struct MixArg {
    db_engine  *eng;
    int         is_writer;
    int         tid;
    int         max_order_id;
    int         max_acct_id;
    atomic_int *stop;
    uint64_t    ops;
    uint64_t    conflicts;
    double     *lats_ms;
    size_t      lats_cap;
    size_t      lats_len;
} MixArg;

static void record_lat(MixArg *a, double ms) {
    if (a->lats_len >= a->lats_cap) {
        size_t ncap = a->lats_cap ? a->lats_cap * 2 : 1024;
        double *nl = (double *)realloc(a->lats_ms, ncap * sizeof(double));
        if (!nl) return;
        a->lats_ms = nl;
        a->lats_cap = ncap;
    }
    a->lats_ms[a->lats_len++] = ms;
}

static void *mix_worker_thread(void *arg) {
    MixArg *a = (MixArg *)arg;
    db_conn *c = NULL;
    if (db_conn_open(a->eng, NULL, &c) != DB_OK) return NULL;
    uint64_t rng = 0x9E3779B97F4A7C15ULL ^ (uint64_t)(a->tid * 1009 + a->is_writer * 7919);

    if (!a->is_writer) {
        db_stmt *st_pt = NULL, *st_rng = NULL, *st_join = NULL;
        db_prepare(c, "SELECT amount, note FROM orders WHERE id = ?1", -1, &st_pt, NULL);
        db_prepare(c, "SELECT COUNT(*), SUM(amount) FROM orders WHERE id BETWEEN ?1 AND ?2", -1, &st_rng, NULL);
        db_prepare(c, "SELECT a.name, COUNT(o.id) FROM accounts a JOIN orders o ON o.acct_id = a.id WHERE a.id = ?1",
                   -1, &st_join, NULL);
        while (!atomic_load(a->stop)) {
            uint64_t r = xorshift64(&rng);
            int kind = (int)(r % 10);
            if (kind < 6) {
                /* 60% point lookups */
                int id = (int)((r >> 8) % (uint64_t)a->max_order_id) + 1;
                db_bind_int64(st_pt, 1, id);
                while (db_step_blocking(st_pt) == DB_ROW) {}
                db_reset(st_pt);
            } else if (kind < 9) {
                /* 30% small range scans (200 rows) */
                int lo = (int)((r >> 8) % (uint64_t)(a->max_order_id - 250)) + 1;
                db_bind_int64(st_rng, 1, lo);
                db_bind_int64(st_rng, 2, lo + 200);
                while (db_step_blocking(st_rng) == DB_ROW) {}
                db_reset(st_rng);
            } else {
                /* 10% indexed joins */
                int aid = (int)((r >> 8) % (uint64_t)a->max_acct_id) + 1;
                db_bind_int64(st_join, 1, aid);
                while (db_step_blocking(st_join) == DB_ROW) {}
                db_reset(st_join);
            }
            a->ops++;
        }
        db_finalize(st_pt);
        db_finalize(st_rng);
        db_finalize(st_join);
    } else {
        db_stmt *st_upd = NULL;
        db_prepare(c, "UPDATE accounts SET balance = balance + 1 WHERE id = ?1", -1, &st_upd, NULL);
        int stride = a->max_acct_id / 4;
        int base = a->tid * stride + 1;
        while (!atomic_load(a->stop)) {
            uint64_t r = xorshift64(&rng);
            int aid = base + (int)(r % (uint64_t)(stride > 1 ? stride : 1));
            double t0 = now_ms();
            db_bind_int64(st_upd, 1, aid);
            int rc = db_step_blocking(st_upd);
            double dt = now_ms() - t0;
            db_reset(st_upd);
            if (rc == DB_DONE) {
                a->ops++;
                record_lat(a, dt);
            } else if (rc == DB_CONFLICT) {
                a->conflicts++;
            }
        }
        db_finalize(st_upd);
    }

    db_conn_close(c);
    return NULL;
}

static void run_oltp_mix_mode(const BenchCfg *cfg, const char *mode_name, const char *subprefix,
                              uint32_t linger_ms, uint32_t flush_ms, uint32_t flush_max) {
    char uri[1024];
    build_uri(cfg, subprefix, 16, NULL, linger_ms, flush_ms, flush_max, uri, sizeof(uri));

    db_engine *eng = NULL;
    db_conn *c = NULL;
    if (db_engine_open(uri, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_PRIVATECACHE, &eng) != DB_OK) exit(1);
    if (db_conn_open(eng, NULL, &c) != DB_OK) exit(1);

    /* Seed smaller fast OLTP tables inside this mode's prefix so modes don't interfere */
    const int N_ACCT = 2000;
    const int N_ORD = 10000;
    must_exec(c, "CREATE TABLE accounts(id INTEGER PRIMARY KEY, name TEXT NOT NULL, balance INT NOT NULL)");
    must_exec(c, "CREATE TABLE orders(id INTEGER PRIMARY KEY, acct_id INT NOT NULL, amount INT NOT NULL, note TEXT NOT NULL)");
    must_exec(c, "BEGIN");
    db_stmt *st = NULL;
    db_prepare(c, "INSERT INTO accounts VALUES(?1, ?2, 10000)", -1, &st, NULL);
    for (int i = 1; i <= N_ACCT; i++) {
        char nm[32];
        snprintf(nm, sizeof(nm), "acct_%04d", i);
        db_bind_int64(st, 1, i);
        db_bind_text(st, 2, nm, -1);
        db_step_blocking(st);
        db_reset(st);
    }
    db_finalize(st);
    db_prepare(c, "INSERT INTO orders VALUES(?1, ?2, ?3, ?4)", -1, &st, NULL);
    for (int i = 1; i <= N_ORD; i++) {
        char note[96];
        snprintf(note, sizeof(note), "ord_%05d_payload_0123456789abcdef0123456789", i);
        db_bind_int64(st, 1, i);
        db_bind_int64(st, 2, (i % N_ACCT) + 1);
        db_bind_int64(st, 3, (i * 37) % 5000);
        db_bind_text(st, 4, note, -1);
        db_step_blocking(st);
        db_reset(st);
    }
    db_finalize(st);
    must_exec(c, "COMMIT");
    must_exec(c, "CREATE INDEX idx_ord_acct ON orders(acct_id)");
    db_conn_close(c);

    db_obj_stats o0, o1, od;
    db_stats d0, d1;
    db_engine_obj_stats(eng, &o0);
    db_engine_stats(eng, &d0);

    enum { N_R = 4, N_W = 4 };
    pthread_t ths[N_R + N_W];
    MixArg args[N_R + N_W];
    atomic_int stop = 0;
    double t0 = now_ms();
    for (int i = 0; i < N_R + N_W; i++) {
        memset(&args[i], 0, sizeof(args[i]));
        args[i].eng = eng;
        args[i].is_writer = (i >= N_R);
        args[i].tid = (i >= N_R) ? (i - N_R) : i;
        args[i].max_order_id = N_ORD;
        args[i].max_acct_id = N_ACCT;
        args[i].stop = &stop;
        pthread_create(&ths[i], NULL, mix_worker_thread, &args[i]);
    }
    sleep_ms((uint64_t)cfg->mix_secs * 1000ULL);
    atomic_store(&stop, 1);
    for (int i = 0; i < N_R + N_W; i++) pthread_join(ths[i], NULL);
    if (flush_ms > 0) db_engine_flush(eng);
    double dt_s = (now_ms() - t0) / 1000.0;

    db_engine_obj_stats(eng, &o1);
    db_engine_stats(eng, &d1);
    obj_stats_diff(&o0, &o1, &od);

    uint64_t r_ops = 0, w_ops = 0, w_conf = 0;
    size_t total_lats = 0;
    for (int i = 0; i < N_R; i++) r_ops += args[i].ops;
    for (int i = N_R; i < N_R + N_W; i++) {
        w_ops += args[i].ops;
        w_conf += args[i].conflicts;
        total_lats += args[i].lats_len;
    }
    (void)w_conf;
    double p50 = 0.0, p99 = 0.0;
    if (total_lats > 0) {
        double *all = (double *)malloc(total_lats * sizeof(double));
        size_t pos = 0;
        for (int i = N_R; i < N_R + N_W; i++) {
            if (args[i].lats_len > 0) {
                memcpy(all + pos, args[i].lats_ms, args[i].lats_len * sizeof(double));
                pos += args[i].lats_len;
            }
        }
        qsort(all, total_lats, sizeof(double), cmp_double);
        p50 = all[total_lats / 2];
        p99 = all[(total_lats * 99) / 100];
        free(all);
    }
    for (int i = 0; i < N_R + N_W; i++) free(args[i].lats_ms);

    uint64_t total_puts = od.puts + od.cas_puts;
    double puts_per_1k = w_ops > 0 ? (1000.0 * (double)total_puts / (double)w_ops) : 0.0;

    printf("  %-26s | %9.0f | %8.0f | %6.2f | %6.2f | %5" PRIu64 " | %6" PRIu64 " | %8.1f | %6" PRIu64 "\n",
           mode_name,
           (double)r_ops / dt_s,
           (double)w_ops / dt_s,
           p50, p99,
           od.puts, od.cas_puts,
           puts_per_1k,
           d1.group_commits - d0.group_commits);

    db_engine_close(eng);
}

static void bench_oltp_mix(const BenchCfg *cfg) {
    printf("\n=== Workload 3: Mixed OLTP Query Mix (4 Readers + 4 Writers, %ds each) ===\n", cfg->mix_secs);
    printf("  %-26s | %9s | %8s | %6s | %6s | %5s | %6s | %8s | %6s\n",
           "Commit Policy", "Read QPS", "WriteTPS", "p50ms", "p99ms", "SegPT", "CasPT", "PUTs/1kC", "GrpCmt");
    printf("  ---------------------------+-----------+----------+--------+--------+-------+--------+----------+-------\n");
    run_oltp_mix_mode(cfg, "Tier1+2 Durable (linger=0)", "mix1", 0, 0, 0);
    run_oltp_mix_mode(cfg, "Tier2 Durable (linger=5ms)", "mix2", 5, 0, 0);
    run_oltp_mix_mode(cfg, "Tier3 Deferred (flush=100)", "mix3", 0, 100, 500);
}

/* =========================================================================
 * Workload 4: Tier-2 Immutable Local Disk Cache Warmth (Cold Restart)
 * ========================================================================= */

static void bench_tier2_disk_cache(const BenchCfg *cfg) {
    printf("\n=== Workload 4: Tier-2 Local Disk Cache (Cold MinIO vs Cold Restart w/ Disk Cache) ===\n");
    char cache_dir[256];
    snprintf(cache_dir, sizeof(cache_dir), "/tmp/bench_s3_diskcache_%ld", (long)getpid());
    rm_rf(cache_dir);

    char uri[1024];
    build_uri(cfg, "main", 16, cache_dir, 0, 0, 0, uri, sizeof(uri));

    int lo = cfg->rows / 5;
    int hi = (cfg->rows * 3) / 5;
    char sql[160];
    snprintf(sql, sizeof(sql), "SELECT COUNT(*), SUM(amount) FROM orders WHERE id BETWEEN %d AND %d", lo, hi);

    for (int pass = 0; pass < 2; pass++) {
        db_engine *eng = NULL;
        db_conn *c = NULL;
        if (db_engine_open(uri, SQLITE_OPEN_READONLY | SQLITE_OPEN_PRIVATECACHE, &eng) != DB_OK) exit(1);
        if (db_conn_open(eng, NULL, &c) != DB_OK) exit(1);

        db_obj_stats s0, s1, sd;
        db_engine_obj_stats(eng, &s0);
        double t0 = now_ms();
        db_stmt *st = NULL;
        if (db_prepare(c, sql, -1, &st, NULL) != DB_OK) exit(1);
        if (db_step_blocking(st) != DB_ROW) exit(1);
        int64_t cnt = db_column_int64(st, 0);
        db_finalize(st);
        double dt = now_ms() - t0;
        db_engine_obj_stats(eng, &s1);
        obj_stats_diff(&s0, &s1, &sd);

        printf("  %-26s | time=%7.1f ms | rows=%" PRId64 " | s3_GETs=%4" PRIu64
               " | disk_hits=%4" PRIu64 " | ring_hits=%4" PRIu64 " | s3_read=%.2f MiB\n",
               pass == 0 ? "Pass 1 (Cold MinIO)" : "Pass 2 (Warm Tier-2 Disk)",
               dt, cnt, sd.gets, sd.disk_cache_hits, sd.ring_cache_hits,
               (double)sd.bytes_read / (1024.0 * 1024.0));

        db_conn_close(c);
        db_engine_close(eng);
    }

    rm_rf(cache_dir);
}

/* =========================================================================
 * Main
 * ========================================================================= */

int main(int argc, char **argv) {
    signal(SIGPIPE, SIG_IGN);

    BenchCfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    snprintf(cfg.endpoint, sizeof(cfg.endpoint), "http://127.0.0.1:9000");
    snprintf(cfg.bucket, sizeof(cfg.bucket), "bench");
    snprintf(cfg.prefix, sizeof(cfg.prefix), "run_%ld", (long)getpid());
    snprintf(cfg.access_key, sizeof(cfg.access_key), "minioadmin");
    snprintf(cfg.secret_key, sizeof(cfg.secret_key), "minioadmin");
    snprintf(cfg.region, sizeof(cfg.region), "us-east-1");
    cfg.rows = 50000;
    cfg.accounts = 5000;
    cfg.rtt_ms = 0;
    cfg.mix_secs = 2;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--endpoint") == 0 && i + 1 < argc) {
            snprintf(cfg.endpoint, sizeof(cfg.endpoint), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--bucket") == 0 && i + 1 < argc) {
            snprintf(cfg.bucket, sizeof(cfg.bucket), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--access-key") == 0 && i + 1 < argc) {
            snprintf(cfg.access_key, sizeof(cfg.access_key), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--secret-key") == 0 && i + 1 < argc) {
            snprintf(cfg.secret_key, sizeof(cfg.secret_key), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--region") == 0 && i + 1 < argc) {
            snprintf(cfg.region, sizeof(cfg.region), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--rows") == 0 && i + 1 < argc) {
            cfg.rows = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--rtt-ms") == 0 && i + 1 < argc) {
            cfg.rtt_ms = strtoull(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--mix-secs") == 0 && i + 1 < argc) {
            cfg.mix_secs = atoi(argv[++i]);
        }
    }

    char real_endpoint[512];
    snprintf(real_endpoint, sizeof(real_endpoint), "%s", cfg.endpoint);

    RttProxy proxy;
    memset(&proxy, 0, sizeof(proxy));
    if (cfg.rtt_ms > 0) {
        if (rtt_proxy_start(&proxy, real_endpoint, cfg.rtt_ms) != 0) {
            fprintf(stderr, "FATAL: failed to start RTT delay proxy to %s\n", real_endpoint);
            return 1;
        }
        snprintf(cfg.endpoint, sizeof(cfg.endpoint), "http://127.0.0.1:%d", proxy.listen_port);
    }

    printf("==================================================================================\n");
    printf("MVCC SQLite over Real MinIO S3 Benchmark\n");
    printf("  Target MinIO : %s (bucket=%s, prefix=%s)\n", real_endpoint, cfg.bucket, cfg.prefix);
    printf("  Added RTT    : %" PRIu64 " ms%s | Dataset: %d orders, %d accounts\n",
           cfg.rtt_ms, cfg.rtt_ms > 0 ? " (via TCP delay proxy -> MinIO)" : " (direct localhost MinIO)",
           cfg.rows, cfg.accounts);
    printf("==================================================================================\n");

    setup_dataset(&cfg);
    bench_scan_readahead_sweep(&cfg);
    bench_fiber_multiplexing(&cfg);
    bench_oltp_mix(&cfg);
    bench_tier2_disk_cache(&cfg);

    rtt_proxy_stop(&proxy);
    return 0;
}
