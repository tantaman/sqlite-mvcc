/*
 * tests/fuzz_daemon_raft.c — Randomized SQL Chaos & Failover Fuzzer for
 *                            3-Node Raft-Backed `sqlite-mvccd` Cluster.
 *
 * Spins up 3 real `DaemonCore` + `DaemonHttpServer` nodes talking over loopback
 * TCP (Raft RPC + HTTP/1.1 client/forward traffic) backed by a loopback HTTP/1.1
 * AWS SigV4 S3 server (`tests/s3_server.h`), and drives seeded randomized SQL
 * workloads through leader & followers while injecting live leader failovers,
 * restarts, and S3 checkpoints:
 *   - Multi-table relational schema (`accounts`, `orders`, `audit_log`)
 *   - Exact in-memory shadow oracle tracking every account balance, conservation
 *     sum, and committed sequence count
 *   - Randomized writes routed to leader OR followers (transparent forwarding),
 *     mixing single `/execute` statements and multi-statement `/pipeline` transactions
 *   - Randomized reads across leader & followers with `"consistency": "strong"`
 *     (Raft §8 ReadIndex linearizability) and `"consistency": "session"` (`min_raft_index`)
 *   - Mid-workload leader kills, elections, restarts & rejoin, plus `/checkpoint`
 *     followed by unmodified `sqlite3_open_v2("s3://...")` cold S3 parity verification!
 *
 * Usage:
 *   ./build/fuzz_daemon_raft [--seed N] [--waves W] [--ops-per-wave N] [--quick]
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
#include "http_client.h"
#include "s3_server.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define NUM_ACCOUNTS 8
#define INIT_BAL     1000
#define TOTAL_SUM    (NUM_ACCOUNTS * INIT_BAL)

typedef struct { uint64_t s; } Rng;

static uint64_t rng_next(Rng *r) {
    uint64_t x = r->s;
    if (x == 0) x = 0x9e3779b97f4a7c15ULL;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    r->s = x;
    return x * 2685821657736338717ULL;
}

static uint64_t rng_u(Rng *r, uint64_t bound) {
    return bound ? (rng_next(r) % bound) : 0;
}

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
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) { close(fd); return 0; }
    socklen_t slen = sizeof(addr);
    if (getsockname(fd, (struct sockaddr *)&addr, &slen) != 0) { close(fd); return 0; }
    uint16_t port = ntohs(addr.sin_port);
    close(fd);
    return port;
}

static int http_req_node(uint16_t port, const char *method, const char *path,
                         const char *token, const char *body, HttpResp *out) {
    memset(out, 0, sizeof(*out));
    int fd = connect_tcp(port);
    if (fd < 0) return -1;
    struct timeval tv = { .tv_sec = 8, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    size_t blen = body ? strlen(body) : 0;
    char req[4096];
    int rlen = snprintf(req, sizeof(req),
                        "%s %s HTTP/1.1\r\n"
                        "Host: 127.0.0.1:%u\r\n"
                        "Content-Type: application/json\r\n"
                        "Content-Length: %zu\r\n"
                        "Connection: close\r\n"
                        "%s%s%s"
                        "\r\n",
                        method, path, (unsigned)port, blen,
                        token ? "Authorization: Bearer " : "",
                        token ? token : "",
                        token ? "\r\n" : "");
    if (rlen <= 0 || !write_all(fd, req, (size_t)rlen) ||
        (blen > 0 && !write_all(fd, body, blen))) {
        close(fd);
        return -1;
    }
    int rc = read_http_response(fd, out);
    close(fd);
    return rc;
}

static bool resp_header_u64(const HttpResp *r, const char *name, uint64_t *out) {
    if (!r || !r->headers || !name) return false;
    size_t nlen = strlen(name);
    const char *p = r->headers;
    while (*p) {
        const char *eol = strstr(p, "\r\n");
        size_t llen = eol ? (size_t)(eol - p) : strlen(p);
        if (llen > nlen + 1 && ci_eq_n(p, name, nlen) && p[nlen] == ':') {
            const char *v = p + nlen + 1;
            while (*v == ' ' || *v == '\t') v++;
            if (isdigit((unsigned char)*v)) {
                *out = strtoull(v, NULL, 10);
                return true;
            }
        }
        if (!eol) break;
        p = eol + 2;
    }
    return false;
}

/* Parse the first N tagged integer values ("type":"integer","value":"<N>") from a JSON body */
static int extract_tagged_ints(const char *json, int64_t *out, int max_n) {
    if (!json) return 0;
    int count = 0;
    const char *p = json;
    while (count < max_n) {
        const char *m = strstr(p, "\"type\":\"integer\",\"value\":\"");
        if (!m) break;
        m += 26;
        char *end = NULL;
        int64_t v = strtoll(m, &end, 10);
        if (!end || end == m) break;
        out[count++] = v;
        p = end;
    }
    return count;
}

/* =========================================================================
 * 3-Node Raft Cluster Harness
 * ========================================================================= */

typedef struct {
    uint64_t          node_id;
    uint16_t          raft_port;
    uint16_t          http_port;
    char              raft_dir[256];
    char              http_url[128];
    DaemonCore       *core;
    DaemonHttpServer *srv;
    bool              running;
} FuzzNode;

typedef struct {
    char     base_dir[256];
    char     s3_uri[512];
    FuzzNode nodes[3];
} FuzzCluster;

static int node_start(FuzzCluster *cl, int idx) {
    FuzzNode *n = &cl->nodes[idx];
    DaemonConfig cfg;
    daemon_config_init_defaults(&cfg);
    cfg.storage_mode = DAEMON_STORAGE_S3_PREFIX;
    snprintf(cfg.s3_base_uri, sizeof(cfg.s3_base_uri), "%s", cl->s3_uri);
    snprintf(cfg.listen_addr, sizeof(cfg.listen_addr), "127.0.0.1:%u", (unsigned)n->http_port);
    cfg.num_workers = 2;
    cfg.quiet = true;
    snprintf(cfg.auth_token, sizeof(cfg.auth_token), "rw-fuzz");
    snprintf(cfg.ro_token, sizeof(cfg.ro_token), "ro-fuzz");
    snprintf(cfg.admin_token, sizeof(cfg.admin_token), "admin-fuzz");

    cfg.raft_enabled = true;
    cfg.raft_id = n->node_id;
    snprintf(cfg.raft_dir, sizeof(cfg.raft_dir), "%s", n->raft_dir);
    cfg.raft_peer_count = 3;
    for (int i = 0; i < 3; i++) {
        cfg.raft_peers[i].node_id = cl->nodes[i].node_id;
        snprintf(cfg.raft_peers[i].raft_host, sizeof(cfg.raft_peers[i].raft_host), "127.0.0.1");
        cfg.raft_peers[i].raft_port = cl->nodes[i].raft_port;
        snprintf(cfg.raft_peers[i].http_url, sizeof(cfg.raft_peers[i].http_url), "%s", cl->nodes[i].http_url);
    }
    cfg.raft_flush_ms = 0;
    cfg.raft_heartbeat_ms = 35;
    cfg.raft_election_min_ms = 140;
    cfg.raft_election_max_ms = 260;

    n->core = daemon_core_create(&cfg);
    if (!n->core) return -1;
    char err[256] = {0};
    n->srv = daemon_http_server_create(n->core, err, sizeof(err));
    if (!n->srv) {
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

static void node_stop(FuzzCluster *cl, int idx) {
    FuzzNode *n = &cl->nodes[idx];
    if (!n->running) return;
    daemon_http_server_stop(n->srv);
    daemon_http_server_destroy(n->srv);
    daemon_core_destroy(n->core);
    n->srv = NULL;
    n->core = NULL;
    n->running = false;
}

static int wait_for_leader(FuzzCluster *cl, int exclude_idx, int timeout_ms) {
    int waited = 0;
    while (waited < timeout_ms) {
        for (int i = 0; i < 3; i++) {
            if (i == exclude_idx) continue;
            if (cl->nodes[i].running && cl->nodes[i].core && cl->nodes[i].core->raft &&
                raft_node_is_leader(cl->nodes[i].core->raft)) {
                return i;
            }
        }
        sleep_ms(25);
        waited += 25;
    }
    return -1;
}

static int query_summary_on_node(uint16_t port, const char *consistency, uint64_t min_idx,
                                 int64_t *out_sum, int64_t *out_orders, int64_t *out_max_seq) {
    char body[512];
    if (strcmp(consistency, "session") == 0) {
        snprintf(body, sizeof(body),
                 "{\"sql\":\"SELECT SUM(bal), (SELECT COUNT(*) FROM orders), COALESCE((SELECT MAX(seq) FROM audit_log), 0) FROM accounts\","
                 "\"consistency\":\"session\",\"min_raft_index\":%" PRIu64 "}", min_idx);
    } else {
        snprintf(body, sizeof(body),
                 "{\"sql\":\"SELECT SUM(bal), (SELECT COUNT(*) FROM orders), COALESCE((SELECT MAX(seq) FROM audit_log), 0) FROM accounts\","
                 "\"consistency\":\"%s\"}", consistency);
    }
    HttpResp r;
    if (http_req_node(port, "POST", "/v1/dbs/fuzzdb/execute", "ro-fuzz", body, &r) != 0) {
        return -1;
    }
    int ok = -1;
    if (r.status == 200) {
        int64_t vals[4] = {0};
        if (extract_tagged_ints(r.body, vals, 4) >= 3) {
            *out_sum = vals[0];
            *out_orders = vals[1];
            *out_max_seq = vals[2];
            ok = 0;
        }
    }
    http_resp_free(&r);
    return ok;
}

static int query_balances_strong(uint16_t port, int64_t bals[NUM_ACCOUNTS]) {
    const char *body =
        "{\"sql\":\"SELECT bal FROM accounts ORDER BY id ASC\",\"consistency\":\"strong\"}";
    HttpResp r;
    if (http_req_node(port, "POST", "/v1/dbs/fuzzdb/execute", "ro-fuzz", body, &r) != 0) {
        return -1;
    }
    int ok = -1;
    if (r.status == 200) {
        if (extract_tagged_ints(r.body, bals, NUM_ACCOUNTS) == NUM_ACCOUNTS) ok = 0;
    }
    http_resp_free(&r);
    return ok;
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

int main(int argc, char **argv) {
    uint64_t seed = 0x2AF7F0222026ULL;
    int waves = 4;
    int ops_per_wave = 16;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--seed") == 0 && i + 1 < argc) {
            seed = strtoull(argv[++i], NULL, 0);
        } else if (strcmp(argv[i], "--waves") == 0 && i + 1 < argc) {
            waves = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--ops-per-wave") == 0 && i + 1 < argc) {
            ops_per_wave = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--quick") == 0) {
            waves = 3;
            ops_per_wave = 10;
        }
    }

    printf("=== Raft-Backed sqlite-mvccd SQL Chaos & Failover Fuzzer (seed=0x%" PRIx64 ", waves=%d, ops=%d) ===\n",
           seed, waves, ops_per_wave);

    Rng rng = { seed };
    HttpS3Server s3;
    memset(&s3, 0, sizeof(s3));
    if (s3_server_start(&s3) != 0) {
        fprintf(stderr, "FATAL: failed to start loopback S3 server\n");
        return 1;
    }

    FuzzCluster cl;
    memset(&cl, 0, sizeof(cl));
    snprintf(cl.base_dir, sizeof(cl.base_dir), "/tmp/fuzz_daemon_raft_%d", (int)getpid());
    rm_rf(cl.base_dir);
    mkdir(cl.base_dir, 0755);
    snprintf(cl.s3_uri, sizeof(cl.s3_uri),
             "s3://fuzzbucket/raftfuzz?endpoint=http://127.0.0.1:%d&region=us-east-1"
             "&access_key=AKIAEXAMPLE&secret_key=SECRETKEY&path_style=1",
             s3.port);

    for (int i = 0; i < 3; i++) {
        cl.nodes[i].node_id = (uint64_t)(i + 1);
        cl.nodes[i].raft_port = pick_ephemeral_port();
        cl.nodes[i].http_port = pick_ephemeral_port();
        snprintf(cl.nodes[i].raft_dir, sizeof(cl.nodes[i].raft_dir), "%s/n%d", cl.base_dir, i + 1);
        snprintf(cl.nodes[i].http_url, sizeof(cl.nodes[i].http_url), "http://127.0.0.1:%u",
                 (unsigned)cl.nodes[i].http_port);
    }

    int failures = 0;
    int committed_writes = 0;
    int forwarded_writes = 0;
    int strong_reads = 0;
    int session_reads = 0;
    int failovers = 0;

    for (int i = 0; i < 3; i++) {
        if (node_start(&cl, i) != 0) {
            fprintf(stderr, "FATAL: failed to start cluster node %d\n", i + 1);
            failures++;
            goto cleanup;
        }
    }

    int leader = wait_for_leader(&cl, -1, 6000);
    if (leader < 0) {
        fprintf(stderr, "FATAL: cluster failed to elect initial leader\n");
        failures++;
        goto cleanup;
    }

    /* Shadow ground-truth oracle */
    int64_t model_bal[NUM_ACCOUNTS];
    for (int a = 0; a < NUM_ACCOUNTS; a++) model_bal[a] = INIT_BAL;
    int64_t model_orders = 0;
    int64_t model_seq = 0;
    uint64_t last_raft_idx = 0;

    /* 1. Seed schema + initial balances via leader */
    {
        const char *init_body =
            "{\"requests\":["
            "{\"type\":\"begin\",\"mode\":\"read_write\"},"
            "{\"type\":\"execute\",\"stmt\":{\"sql\":\"CREATE TABLE accounts(id INTEGER PRIMARY KEY, bal INTEGER NOT NULL)\"}},"
            "{\"type\":\"execute\",\"stmt\":{\"sql\":\"CREATE TABLE orders(id INTEGER PRIMARY KEY, acct_id INTEGER NOT NULL, amt INTEGER NOT NULL, tag TEXT NOT NULL)\"}},"
            "{\"type\":\"execute\",\"stmt\":{\"sql\":\"CREATE INDEX idx_orders_acct ON orders(acct_id)\"}},"
            "{\"type\":\"execute\",\"stmt\":{\"sql\":\"CREATE TABLE audit_log(seq INTEGER PRIMARY KEY, src INTEGER, dst INTEGER, amt INTEGER)\"}},"
            "{\"type\":\"execute\",\"stmt\":{\"sql\":\"INSERT INTO accounts VALUES (1,1000),(2,1000),(3,1000),(4,1000),(5,1000),(6,1000),(7,1000),(8,1000)\"}},"
            "{\"type\":\"commit\"}"
            "]}";
        HttpResp r;
        if (http_req_node(cl.nodes[leader].http_port, "POST", "/v1/dbs/fuzzdb/pipeline",
                          "rw-fuzz", init_body, &r) != 0 || r.status != 200) {
            fprintf(stderr, "FATAL: seed schema failed (status=%d body=%s)\n",
                    r.status, r.body ? r.body : "");
            http_resp_free(&r);
            failures++;
            goto cleanup;
        }
        (void)resp_header_u64(&r, "X-MVCC-Raft-Index", &last_raft_idx);
        http_resp_free(&r);
    }

    /* 2. Run randomized SQL waves with leader + follower routing, strong/session reads & failovers */
    int next_order_id = 1;
    for (int wave = 0; wave < waves; wave++) {
        for (int op = 0; op < ops_per_wave; op++) {
            /* Pick any live node (leader or follower) to exercise transparent write forwarding! */
            int live[3], nlive = 0;
            for (int i = 0; i < 3; i++) if (cl.nodes[i].running) live[nlive++] = i;
            if (nlive == 0) { failures++; goto cleanup; }
            int target = live[rng_u(&rng, (uint64_t)nlive)];

            int src = (int)rng_u(&rng, NUM_ACCOUNTS);
            int dst = (src + 1 + (int)rng_u(&rng, NUM_ACCOUNTS - 1)) % NUM_ACCOUNTS;
            int64_t amt = 1 + (int64_t)rng_u(&rng, 75);
            int64_t next_seq = model_seq + 1;
            int oid = next_order_id++;
            bool add_order = (rng_u(&rng, 3) != 0);

            char body[1536];
            if (add_order) {
                snprintf(body, sizeof(body),
                         "{\"requests\":["
                         "{\"type\":\"begin\",\"mode\":\"read_write\"},"
                         "{\"type\":\"execute\",\"stmt\":{\"sql\":\"UPDATE accounts SET bal = bal - %" PRId64 " WHERE id = %d\"}},"
                         "{\"type\":\"execute\",\"stmt\":{\"sql\":\"UPDATE accounts SET bal = bal + %" PRId64 " WHERE id = %d\"}},"
                         "{\"type\":\"execute\",\"stmt\":{\"sql\":\"INSERT INTO orders VALUES (%d, %d, %" PRId64 ", 'w%d_o%d')\"}},"
                         "{\"type\":\"execute\",\"stmt\":{\"sql\":\"INSERT INTO audit_log VALUES (%" PRId64 ", %d, %d, %" PRId64 ")\"}},"
                         "{\"type\":\"commit\"}"
                         "]}",
                         amt, src + 1, amt, dst + 1, oid, dst + 1, amt, wave, op,
                         next_seq, src + 1, dst + 1, amt);
            } else {
                snprintf(body, sizeof(body),
                         "{\"requests\":["
                         "{\"type\":\"begin\",\"mode\":\"read_write\"},"
                         "{\"type\":\"execute\",\"stmt\":{\"sql\":\"UPDATE accounts SET bal = bal - %" PRId64 " WHERE id = %d\"}},"
                         "{\"type\":\"execute\",\"stmt\":{\"sql\":\"UPDATE accounts SET bal = bal + %" PRId64 " WHERE id = %d\"}},"
                         "{\"type\":\"execute\",\"stmt\":{\"sql\":\"INSERT INTO audit_log VALUES (%" PRId64 ", %d, %d, %" PRId64 ")\"}},"
                         "{\"type\":\"commit\"}"
                         "]}",
                         amt, src + 1, amt, dst + 1, next_seq, src + 1, dst + 1, amt);
            }

            HttpResp r;
            int rc = http_req_node(cl.nodes[target].http_port, "POST", "/v1/dbs/fuzzdb/pipeline",
                                   "rw-fuzz", body, &r);
            if (rc == 0 && r.status == 200) {
                model_bal[src] -= amt;
                model_bal[dst] += amt;
                if (add_order) model_orders++;
                model_seq = next_seq;
                committed_writes++;
                if (target != leader) forwarded_writes++;
                uint64_t ridx = 0;
                if (resp_header_u64(&r, "X-MVCC-Raft-Index", &ridx) && ridx > last_raft_idx) {
                    last_raft_idx = ridx;
                }
            } else {
                fprintf(stderr, "  FAIL [wave=%d op=%d target=n%d]: write failed rc=%d status=%d body=%s\n",
                        wave, op, target + 1, rc, r.status, r.body ? r.body : "");
                failures++;
            }
            http_resp_free(&r);

            /* Immediately verify linearizable strong read + session RYW read on another live node! */
            int reader = live[(op + 1) % nlive];
            int64_t rsum = 0, rord = 0, rseq = 0;
            if (query_summary_on_node(cl.nodes[reader].http_port, "strong", 0, &rsum, &rord, &rseq) != 0 ||
                rsum != TOTAL_SUM || rord != model_orders || rseq != model_seq) {
                fprintf(stderr, "  FAIL [strong read n%d wave=%d op=%d]: got (sum=%" PRId64 ", ord=%" PRId64 ", seq=%" PRId64 ") "
                                "exp (sum=%d, ord=%" PRId64 ", seq=%" PRId64 ")\n",
                        reader + 1, wave, op, rsum, rord, rseq, TOTAL_SUM, model_orders, model_seq);
                failures++;
            } else {
                strong_reads++;
            }

            if (last_raft_idx > 0) {
                int sess_reader = live[(op + 2) % nlive];
                if (query_summary_on_node(cl.nodes[sess_reader].http_port, "session", last_raft_idx,
                                          &rsum, &rord, &rseq) != 0 ||
                    rsum != TOTAL_SUM || rord != model_orders || rseq != model_seq) {
                    fprintf(stderr, "  FAIL [session RYW n%d idx=%" PRIu64 "]: got (sum=%" PRId64 ", ord=%" PRId64 ", seq=%" PRId64 ") "
                                    "exp (sum=%d, ord=%" PRId64 ", seq=%" PRId64 ")\n",
                            sess_reader + 1, last_raft_idx, rsum, rord, rseq, TOTAL_SUM, model_orders, model_seq);
                    failures++;
                } else {
                    session_reads++;
                }
            }
        }

        /* 3. Inject live leader kill -> failover -> verify zero write loss -> restart old leader! */
        if (wave + 1 < waves) {
            int killed = leader;
            node_stop(&cl, killed);
            int new_leader = wait_for_leader(&cl, killed, 6000);
            if (new_leader < 0) {
                fprintf(stderr, "  FAIL [wave=%d]: cluster failed to elect new leader after killing n%d\n",
                        wave, killed + 1);
                failures++;
                goto cleanup;
            }
            leader = new_leader;
            failovers++;

            /* Verify exact per-account balances on surviving nodes immediately after failover */
            int64_t got_bal[NUM_ACCOUNTS];
            if (query_balances_strong(cl.nodes[leader].http_port, got_bal) != 0 ||
                memcmp(got_bal, model_bal, sizeof(model_bal)) != 0) {
                fprintf(stderr, "  FAIL [post-failover wave=%d leader=n%d]: balance mismatch!\n", wave, leader + 1);
                failures++;
            }

            /* Perform a write while in 2-of-3 degraded quorum mode, then restart old leader */
            {
                int src = wave % NUM_ACCOUNTS;
                int dst = (wave + 3) % NUM_ACCOUNTS;
                int64_t next_seq = model_seq + 1;
                char body[1024];
                snprintf(body, sizeof(body),
                         "{\"requests\":["
                         "{\"type\":\"begin\",\"mode\":\"read_write\"},"
                         "{\"type\":\"execute\",\"stmt\":{\"sql\":\"UPDATE accounts SET bal = bal - 10 WHERE id = %d\"}},"
                         "{\"type\":\"execute\",\"stmt\":{\"sql\":\"UPDATE accounts SET bal = bal + 10 WHERE id = %d\"}},"
                         "{\"type\":\"execute\",\"stmt\":{\"sql\":\"INSERT INTO audit_log VALUES (%" PRId64 ", %d, %d, 10)\"}},"
                         "{\"type\":\"commit\"}"
                         "]}", src + 1, dst + 1, next_seq, src + 1, dst + 1);
                HttpResp r;
                if (http_req_node(cl.nodes[leader].http_port, "POST", "/v1/dbs/fuzzdb/pipeline",
                                  "rw-fuzz", body, &r) != 0 || r.status != 200) {
                    fprintf(stderr, "  FAIL [degraded-quorum write wave=%d]: status=%d\n", wave, r.status);
                    failures++;
                } else {
                    model_bal[src] -= 10;
                    model_bal[dst] += 10;
                    model_seq = next_seq;
                    committed_writes++;
                    uint64_t ridx = 0;
                    if (resp_header_u64(&r, "X-MVCC-Raft-Index", &ridx) && ridx > last_raft_idx) {
                        last_raft_idx = ridx;
                    }
                }
                http_resp_free(&r);
            }

            if (node_start(&cl, killed) != 0) {
                fprintf(stderr, "  FAIL [wave=%d]: failed to restart killed node n%d\n", wave, killed + 1);
                failures++;
                goto cleanup;
            }
            /* Wait briefly and verify rejoined node serves up-to-date strong read */
            int64_t rsum = 0, rord = 0, rseq = 0;
            bool caught_up = false;
            for (int tries = 0; tries < 40; tries++) {
                if (query_summary_on_node(cl.nodes[killed].http_port, "strong", 0, &rsum, &rord, &rseq) == 0 &&
                    rsum == TOTAL_SUM && rord == model_orders && rseq == model_seq) {
                    caught_up = true;
                    break;
                }
                sleep_ms(50);
            }
            if (!caught_up) {
                fprintf(stderr, "  FAIL [rejoin n%d wave=%d]: did not converge to (sum=%d, ord=%" PRId64 ", seq=%" PRId64 ")\n",
                        killed + 1, wave, TOTAL_SUM, model_orders, model_seq);
                failures++;
            }
        }
    }

    /* 4. Final checkpoint to S3 & verify cold unmodified `sqlite3_open_v2("s3://...")` parity! */
    {
        HttpResp r;
        if (http_req_node(cl.nodes[leader].http_port, "POST", "/v1/dbs/fuzzdb/checkpoint",
                          "admin-fuzz", NULL, &r) != 0 || r.status != 200) {
            fprintf(stderr, "  FAIL [final checkpoint]: status=%d body=%s\n", r.status, r.body ? r.body : "");
            failures++;
        }
        http_resp_free(&r);

        /* Verify exact balance parity across ALL 3 live nodes */
        for (int i = 0; i < 3; i++) {
            int64_t got_bal[NUM_ACCOUNTS];
            if (query_balances_strong(cl.nodes[i].http_port, got_bal) != 0 ||
                memcmp(got_bal, model_bal, sizeof(model_bal)) != 0) {
                fprintf(stderr, "  FAIL [final parity n%d]: balances differ from shadow oracle\n", i + 1);
                failures++;
            }
        }

        /* Cold-open directly from S3 using unmodified sqlite3_open_v2! */
        char db_uri[700];
        snprintf(db_uri, sizeof(db_uri),
                 "s3://fuzzbucket/raftfuzz/fuzzdb?endpoint=http://127.0.0.1:%d&region=us-east-1"
                 "&access_key=AKIAEXAMPLE&secret_key=SECRETKEY&path_style=1",
                 s3.port);
        sqlite3 *ext_db = NULL;
        if (sqlite3_open_v2(db_uri, &ext_db, SQLITE_OPEN_READONLY, NULL) != SQLITE_OK || !ext_db) {
            fprintf(stderr, "  FAIL [cold S3 open]: sqlite3_open_v2 failed\n");
            failures++;
        } else {
            int64_t ssum = 0, sord = 0, sseq = 0;
            if (sqlite3_query_i64(ext_db, "SELECT SUM(bal) FROM accounts", &ssum) != SQLITE_OK || ssum != TOTAL_SUM ||
                sqlite3_query_i64(ext_db, "SELECT COUNT(*) FROM orders", &sord) != SQLITE_OK || sord != model_orders ||
                sqlite3_query_i64(ext_db, "SELECT MAX(seq) FROM audit_log", &sseq) != SQLITE_OK || sseq != model_seq) {
                fprintf(stderr, "  FAIL [cold S3 parity]: got (sum=%" PRId64 ", ord=%" PRId64 ", seq=%" PRId64 ") "
                                "exp (sum=%d, ord=%" PRId64 ", seq=%" PRId64 ")\n",
                        ssum, sord, sseq, TOTAL_SUM, model_orders, model_seq);
                failures++;
            }
            for (int a = 0; a < NUM_ACCOUNTS; a++) {
                char q[96];
                snprintf(q, sizeof(q), "SELECT bal FROM accounts WHERE id = %d", a + 1);
                int64_t b = 0;
                if (sqlite3_query_i64(ext_db, q, &b) != SQLITE_OK || b != model_bal[a]) {
                    fprintf(stderr, "  FAIL [cold S3 acct %d]: got %" PRId64 " exp %" PRId64 "\n",
                            a + 1, b, model_bal[a]);
                    failures++;
                }
            }
            sqlite3_close(ext_db);
        }
    }

cleanup:
    for (int i = 0; i < 3; i++) node_stop(&cl, i);
    s3_server_stop(&s3);
    rm_rf(cl.base_dir);

    printf("Raft SQL failover fuzzer %s: commits=%d (forwarded=%d) strong_reads=%d session_reads=%d failovers=%d failures=%d\n",
           failures == 0 ? "PASSED" : "FAILED",
           committed_writes, forwarded_writes, strong_reads, session_reads, failovers, failures);
    return failures == 0 ? 0 : 1;
}
