/*
 * daemon/main.c — Standalone Remote MVCC SQLite Server Daemon (`sqlite-mvccd`).
 *
 * Hosts local-disk or S3/R2-backed MVCC SQLite databases over HTTP/1.1 with:
 *   - Protocol-agnostic session core + thread-per-core async fiber workers
 *   - Unified Hrana-style piggybacked interactive transactions via signed batons
 *   - Lossless tagged JSON value encoding (exact 64-bit ints + base64 blobs)
 *   - Multi-DB & persistent branch/snapshot/diff/sweep routing
 *   - MVCC guardrails (idle-txn TTL, stmt timeout, max_snapshot_lag, auth scopes)
 */

#define _POSIX_C_SOURCE 200809L
#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#endif

#include "core.h"
#include "exec_lane.h"
#include "http_server.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_sig_pipe[2] = { -1, -1 };

static void on_term_signal(int sig) {
    (void)sig;
    if (g_sig_pipe[1] >= 0) {
        uint8_t b = 1;
        ssize_t r = write(g_sig_pipe[1], &b, 1);
        (void)r;
    }
}

static void redact_uri_for_log(const char *uri, char *out, size_t cap) {
    if (!out || cap == 0) return;
    out[0] = '\0';
    if (!uri) return;
    const char *q = strchr(uri, '?');
    size_t len = q ? (size_t)(q - uri) : strlen(uri);
    const char *scheme = strstr(uri, "://");
    if (scheme && (size_t)(scheme - uri) < len) {
        const char *auth_start = scheme + 3;
        const char *slash = memchr(auth_start, '/', len - (size_t)(auth_start - uri));
        const char *auth_end = slash ? slash : (uri + len);
        const char *at = memchr(auth_start, '@', (size_t)(auth_end - auth_start));
        if (at) {
            size_t prefix_len = (size_t)(auth_start - uri);
            size_t tail_len = (size_t)((uri + len) - (at + 1));
            int n = snprintf(out, cap, "%.*s%.*s",
                             (int)prefix_len, uri, (int)tail_len, at + 1);
            if (n < 0) out[0] = '\0';
            return;
        }
    }
    if (len >= cap) len = cap - 1;
    memcpy(out, uri, len);
    out[len] = '\0';
}

static void print_usage(FILE *fp, const char *prog) {
    fprintf(fp,
        "Usage: %s [options] [db-path-or-s3-uri]\n\n"
        "Storage Modes (pick one):\n"
        "  --db <path|s3://...|gs://...|mem://...>  Serve a single DB (alias: 'default' + basename)\n"
        "  --data-dir <dir>                         Serve multiple local MVCC SQLite DBs (<dir>/<db>.db)\n"
        "  --s3 <s3://|gs://|mem://bucket/prefix>   Serve multiple object-backed DBs with full branching\n"
        "  --gcs <gs://bucket/prefix[?q]>           Alias for --s3 (native Google Cloud Storage)\n"
        "  --no-auto-create                         Do not auto-create missing DBs in --data-dir mode\n\n"
        "Object Storage Options:\n"
        "  --cache-dir <dir>               Tier-2 local disk cache directory for S3 segments\n"
        "  --cache-mb <N>                  Disk cache cap in MiB (default: 64)\n"
        "  --linger-ms <N>                 Durable group-commit batching window in ms (default: 0)\n"
        "  --flush-ms <N>                  Single-writer deferred flush interval in ms (default: 0)\n"
        "  --flush-max-commits <N>         Dirty commit count threshold for deferred flush\n"
        "  --sync-ms <N>                   Background conditional-GET poll interval in ms (default: 0)\n"
        "  --max-stale-ms <N|off>          Lazy freshness bound before reads/BEGIN (default: off)\n\n"
        "Network & Concurrency:\n"
        "  --listen <host:port>            TCP listen address (default: 127.0.0.1:8080; '' for unix-only)\n"
        "  --unix <path>                   Optional Unix domain socket path\n"
        "  --workers <N>                   Reactor + db_worker threads (default: CPU count)\n\n"
        "MVCC Guardrails & Limits:\n"
        "  --idle-tx-ms <N>                Auto-rollback idle interactive txns after N ms (default: 30000)\n"
        "  --stmt-timeout-ms <N>           Interrupt runaway statements after N ms (default: 30000)\n"
        "  --time-slice-us <N>             Let other databases' statements run after N us (default: 1000, 0 = never)\n"
        "  --max-snapshot-lag <N>          Abort txns older than N commits (default: 0 = unlimited)\n"
        "  --max-conns <N>                 Max concurrent client connections (default: 1024; raises soft RLIMIT_NOFILE)\n"
        "  --max-sessions <N>              Max concurrent interactive sessions (default: 1024)\n"
        "  --max-open-engines <N>          Max cached open DB/branch handles (default: 64)\n"
        "  --engine-idle-ms <N>            Close idle DB/branch handles after N ms (default: 300000)\n"
        "  --max-body-bytes <N>            Max HTTP request body bytes (default: 16777216)\n"
        "  --max-rows <N>                  Max rows returned per statement (default: 100000)\n"
        "  --max-response-bytes <N>        Max response JSON bytes (default: 33554432)\n"
        "  --checkpoint-interval-ms <N>    Periodic local checkpoint interval in ms (default: 0)\n"
        "  --sweep-interval-ms <N>         Periodic S3 branch-safe GC sweep interval in ms (default: 0)\n\n"
        "Auth & Routing:\n"
        "  --auth-token <tok>              Bearer token for RW/Admin (or env MVCC_AUTH_TOKEN)\n"
        "  --ro-token <tok>                Bearer token for read-only access (or env MVCC_RO_TOKEN)\n"
        "  --admin-token <tok>             Separate admin bearer token (or env MVCC_ADMIN_TOKEN)\n"
        "  --baton-secret <str>            HMAC secret for session batons (or env MVCC_BATON_SECRET)\n"
        "  --base-url <url>                Optional sticky-routing URL hint returned with batons\n\n"
        "Raft Multi-Node Cluster (with --s3 or --db s3://...):\n"
        "  --raft-id <N>                   Enable Raft mode with unique node ID (>= 1)\n"
        "  --raft-dir <dir>                Local durable Raft directory (vote.meta, raft.wal, raft.lock)\n"
        "  --raft-peers <spec>             Peers: id=host:port|http://url[|learner][|sha256:<hex>],...\n"
        "  --raft-flush-ms <N>             Leader cadence S3 flush interval in ms (default: 5000, 0=manual)\n"
        "  --raft-heartbeat-ms <N>         Raft leader heartbeat interval in ms (default: 40)\n"
        "  --raft-election-min-ms <N>      Raft min election timeout in ms (default: 150)\n"
        "  --raft-election-max-ms <N>      Raft max election timeout in ms (default: 300)\n"
        "  --raft-no-forward               Reject follower writes with 503 NOT_LEADER instead of forwarding\n"
        "  --raft-tls-cert <pem>           Enable Mutual TLS 1.3 for Raft RPCs using node cert PEM\n"
        "  --raft-tls-key <pem>            Private key PEM matching --raft-tls-cert\n"
        "  --raft-tls-ca <pem>             Optional CA bundle PEM (may combine with --raft-tls-require-pin)\n"
        "  --raft-tls-alpn <proto>         Optional cluster-bound ALPN (default: mvcc-raft/1/<prefix>)\n"
        "  --raft-tls-require-pin          Require exact peer leaf DER SHA-256 certificate pin match\n"
        "  --raft-pin-checkpoints <N>      Pin native raft-ckpt-* S3 snapshots and retain newest N (0=off)\n"
        "  --raft-pin-grace-ms <ms>        Grace window in ms when sweeping expired checkpoint pins\n\n"
        "Misc:\n"
        "  --auto-ivm                      Auto-enable background commit_notify IVM on open RW branches\n"
        "  --ivm-sub-idle-ttl-ms <N>       Default idle TTL in ms for live IVM subs (default: 90000, 0 = never; env MVCC_IVM_SUB_IDLE_TTL_MS)\n"
        "  -q, --quiet                     Suppress startup banner\n"
        "  -h, --help                      Show this help\n",
        prog);
}

static bool parse_u64_arg(const char *s, uint64_t *out) {
    if (!s || !*s) return false;
    char *end = NULL;
    errno = 0;
    unsigned long long v = strtoull(s, &end, 10);
    if (errno != 0 || !end || *end != '\0') return false;
    *out = (uint64_t)v;
    return true;
}

static void derive_baton_secret(const char *s, uint8_t out[32], size_t *out_len) {
    size_t len = strlen(s);
    memset(out, 0, 32);
    if (len == 0) {
        *out_len = 0;
    } else if (len <= 32) {
        memcpy(out, s, len);
        *out_len = len;
    } else {
        /* Hash longer secret via SHA-256 into a 32-byte signing key */
        daemon_br_sha256((const uint8_t *)s, (uint64_t)len, out, 32);
        *out_len = 32;
    }
}

static bool parse_raft_peers_arg(const char *spec, DaemonConfig *cfg) {
    if (!spec || !*spec) return false;
    cfg->raft_peer_count = 0;
    const char *p = spec;
    while (*p) {
        if (cfg->raft_peer_count >= DAEMON_MAX_RAFT_PEERS) return false;
        const char *comma = strchr(p, ',');
        size_t len = comma ? (size_t)(comma - p) : strlen(p);
        if (len == 0 || len >= 512) return false;
        char item[512];
        memcpy(item, p, len);
        item[len] = '\0';

        char *eq = strchr(item, '=');
        if (!eq) return false;
        *eq = '\0';
        uint64_t nid = 0;
        if (!parse_u64_arg(item, &nid) || nid == 0) return false;

        char *addr = eq + 1;
        char *parts[4] = { NULL, NULL, NULL, NULL };
        size_t nparts = 0;
        char *cur = addr;
        while (cur && nparts < 4) {
            parts[nparts++] = cur;
            char *bar = strchr(cur, '|');
            if (bar) {
                *bar = '\0';
                cur = bar + 1;
            } else {
                cur = NULL;
            }
        }
        if (cur != NULL) return false;
        char *http_url = (nparts >= 2) ? parts[1] : NULL;

        char host[256] = {0};
        uint64_t port_u64 = 0;
        if (addr[0] == '[') {
            char *rb = strchr(addr, ']');
            if (!rb || rb[1] != ':') return false;
            size_t hl = (size_t)(rb - (addr + 1));
            if (hl == 0 || hl >= sizeof(host)) return false;
            memcpy(host, addr + 1, hl);
            host[hl] = '\0';
            if (!parse_u64_arg(rb + 2, &port_u64) || port_u64 == 0 || port_u64 > 65535) return false;
        } else {
            char *colon = strrchr(addr, ':');
            if (!colon) return false;
            size_t hl = (size_t)(colon - addr);
            if (hl == 0 || hl >= sizeof(host)) return false;
            memcpy(host, addr, hl);
            host[hl] = '\0';
            if (!parse_u64_arg(colon + 1, &port_u64) || port_u64 == 0 || port_u64 > 65535) return false;
        }

        for (size_t k = 0; k < cfg->raft_peer_count; k++) {
            if (cfg->raft_peers[k].node_id == nid) return false;
        }
        DaemonRaftPeer *dst = &cfg->raft_peers[cfg->raft_peer_count++];
        memset(dst, 0, sizeof(*dst));
        dst->node_id = nid;
        snprintf(dst->raft_host, sizeof(dst->raft_host), "%s", host);
        dst->raft_port = (uint16_t)port_u64;
        if (http_url && *http_url) {
            snprintf(dst->http_url, sizeof(dst->http_url), "%s", http_url);
        }
        for (size_t pi = 2; pi < nparts; pi++) {
            const char *opt = parts[pi];
            if (!opt || !*opt) continue;
            if (strcmp(opt, "learner") == 0) {
                dst->is_learner = true;
            } else if (strcmp(opt, "voter") == 0) {
                dst->is_learner = false;
            } else {
                const char *hex = (strncmp(opt, "sha256:", 7) == 0) ? (opt + 7) : opt;
                if (strlen(hex) != 64) return false;
                for (size_t hi = 0; hi < 64; hi++) {
                    char ch = hex[hi];
                    bool ok = (ch >= '0' && ch <= '9') ||
                              (ch >= 'a' && ch <= 'f') ||
                              (ch >= 'A' && ch <= 'F');
                    if (!ok) return false;
                    dst->tls_pin[hi] = (ch >= 'A' && ch <= 'F') ? (char)(ch + 32) : ch;
                }
                dst->tls_pin[64] = '\0';
            }
        }

        if (!comma) break;
        p = comma + 1;
    }
    return cfg->raft_peer_count > 0;
}

static void raise_nofile_limit_for_conns(uint32_t max_conns, bool quiet) {
    if (max_conns == 0) return;
    struct rlimit rl;
    if (getrlimit(RLIMIT_NOFILE, &rl) != 0) return;

    uint64_t want = (uint64_t)max_conns + 1024ULL;
    if (rl.rlim_cur != RLIM_INFINITY && (uint64_t)rl.rlim_cur < want) {
        rlim_t target = (rlim_t)want;
        if (rl.rlim_max != RLIM_INFINITY && target > rl.rlim_max) {
            target = rl.rlim_max;
        }
        struct rlimit next = rl;
        next.rlim_cur = target;
        if (setrlimit(RLIMIT_NOFILE, &next) != 0 && target > 10240) {
            /* macOS kernels may clamp per-process open-file caps below huge requests; try 10240. */
            next.rlim_cur = 10240;
            (void)setrlimit(RLIMIT_NOFILE, &next);
        }
        (void)getrlimit(RLIMIT_NOFILE, &rl);
    }
    if (!quiet && rl.rlim_cur != RLIM_INFINITY &&
        (uint64_t)rl.rlim_cur < (uint64_t)max_conns + 64ULL) {
        fprintf(stderr,
                "Warning: RLIMIT_NOFILE soft limit (%" PRIu64 ") is below --max-conns (%u); "
                "raise `ulimit -n` for high-concurrency long-poll workloads\n",
                (uint64_t)rl.rlim_cur, (unsigned)max_conns);
    }
}

int main(int argc, char **argv) {
    DaemonConfig cfg;
    daemon_config_init_defaults(&cfg);

    /* Read optional secrets/settings from environment first (CLI flags override) */
    const char *env_tok = getenv("MVCC_AUTH_TOKEN");
    if (env_tok && *env_tok) snprintf(cfg.auth_token, sizeof(cfg.auth_token), "%s", env_tok);
    const char *env_ro = getenv("MVCC_RO_TOKEN");
    if (env_ro && *env_ro) snprintf(cfg.ro_token, sizeof(cfg.ro_token), "%s", env_ro);
    const char *env_adm = getenv("MVCC_ADMIN_TOKEN");
    if (env_adm && *env_adm) snprintf(cfg.admin_token, sizeof(cfg.admin_token), "%s", env_adm);
    const char *env_sec = getenv("MVCC_BATON_SECRET");
    if (env_sec && *env_sec) derive_baton_secret(env_sec, cfg.baton_secret, &cfg.baton_secret_len);
    const char *env_ivm_ttl = getenv("MVCC_IVM_SUB_IDLE_TTL_MS");
    if (env_ivm_ttl && *env_ivm_ttl) {
        uint64_t ttl_v = 0;
        if (parse_u64_arg(env_ivm_ttl, &ttl_v) && ttl_v <= (uint64_t)INT64_MAX) {
            daemon_exec_lane_set_ivm_sub_idle_ttl_ms_c((int64_t)ttl_v);
        }
    }

    int storage_specified = 0;

    for (int i = 1; i < argc; i++) {
        const char *arg = argv[i];
        if (strcmp(arg, "-h") == 0 || strcmp(arg, "--help") == 0) {
            print_usage(stdout, argv[0]);
            return 0;
        } else if (strcmp(arg, "--version") == 0) {
            printf("sqlite-mvccd (%s)\n", sqlite3_libversion());
            return 0;
        } else if (strcmp(arg, "-q") == 0 || strcmp(arg, "--quiet") == 0) {
            cfg.quiet = true;
        } else if (strcmp(arg, "--no-auto-create") == 0) {
            cfg.auto_create_dbs = false;
        } else if (strcmp(arg, "--db") == 0 && i + 1 < argc) {
            cfg.storage_mode = DAEMON_STORAGE_SINGLE_DB;
            snprintf(cfg.single_db_uri, sizeof(cfg.single_db_uri), "%s", argv[++i]);
            storage_specified++;
        } else if (strcmp(arg, "--data-dir") == 0 && i + 1 < argc) {
            cfg.storage_mode = DAEMON_STORAGE_DATA_DIR;
            snprintf(cfg.data_dir, sizeof(cfg.data_dir), "%s", argv[++i]);
            storage_specified++;
        } else if ((strcmp(arg, "--s3") == 0 || strcmp(arg, "--gcs") == 0) && i + 1 < argc) {
            cfg.storage_mode = DAEMON_STORAGE_S3_PREFIX;
            snprintf(cfg.s3_base_uri, sizeof(cfg.s3_base_uri), "%s", argv[++i]);
            storage_specified++;
        } else if (strcmp(arg, "--listen") == 0 && i + 1 < argc) {
            snprintf(cfg.listen_addr, sizeof(cfg.listen_addr), "%s", argv[++i]);
        } else if (strcmp(arg, "--unix") == 0 && i + 1 < argc) {
            snprintf(cfg.unix_path, sizeof(cfg.unix_path), "%s", argv[++i]);
        } else if (strcmp(arg, "--workers") == 0 && i + 1 < argc) {
            uint64_t v = 0;
            if (!parse_u64_arg(argv[++i], &v) || v == 0 || v > 64) {
                fprintf(stderr, "Error: --workers must be 1..64\n");
                return 2;
            }
            cfg.num_workers = (uint32_t)v;
        } else if (strcmp(arg, "--cache-dir") == 0 && i + 1 < argc) {
            snprintf(cfg.cache_dir, sizeof(cfg.cache_dir), "%s", argv[++i]);
        } else if (strcmp(arg, "--cache-mb") == 0 && i + 1 < argc) {
            if (!parse_u64_arg(argv[++i], &cfg.cache_mb)) {
                fprintf(stderr, "Error: invalid --cache-mb\n");
                return 2;
            }
        } else if (strcmp(arg, "--linger-ms") == 0 && i + 1 < argc) {
            uint64_t v = 0;
            if (!parse_u64_arg(argv[++i], &v)) { fprintf(stderr, "Error: invalid --linger-ms\n"); return 2; }
            cfg.linger_ms = (uint32_t)v;
        } else if (strcmp(arg, "--flush-ms") == 0 && i + 1 < argc) {
            uint64_t v = 0;
            if (!parse_u64_arg(argv[++i], &v)) { fprintf(stderr, "Error: invalid --flush-ms\n"); return 2; }
            cfg.flush_ms = (uint32_t)v;
        } else if (strcmp(arg, "--flush-max-commits") == 0 && i + 1 < argc) {
            uint64_t v = 0;
            if (!parse_u64_arg(argv[++i], &v)) { fprintf(stderr, "Error: invalid --flush-max-commits\n"); return 2; }
            cfg.flush_max_commits = (uint32_t)v;
        } else if (strcmp(arg, "--sync-ms") == 0 && i + 1 < argc) {
            uint64_t v = 0;
            if (!parse_u64_arg(argv[++i], &v)) { fprintf(stderr, "Error: invalid --sync-ms\n"); return 2; }
            cfg.sync_ms = (uint32_t)v;
        } else if (strcmp(arg, "--max-stale-ms") == 0 && i + 1 < argc) {
            const char *val = argv[++i];
            if (strcmp(val, "off") == 0) {
                cfg.max_stale_ms = DB_SYNC_STALE_DISABLED;
            } else {
                uint64_t v = 0;
                if (!parse_u64_arg(val, &v)) { fprintf(stderr, "Error: invalid --max-stale-ms\n"); return 2; }
                cfg.max_stale_ms = (uint32_t)v;
            }
        } else if (strcmp(arg, "--idle-tx-ms") == 0 && i + 1 < argc) {
            if (!parse_u64_arg(argv[++i], &cfg.idle_tx_ms)) { fprintf(stderr, "Error: invalid --idle-tx-ms\n"); return 2; }
        } else if (strcmp(arg, "--stmt-timeout-ms") == 0 && i + 1 < argc) {
            if (!parse_u64_arg(argv[++i], &cfg.stmt_timeout_ms)) { fprintf(stderr, "Error: invalid --stmt-timeout-ms\n"); return 2; }
        } else if (strcmp(arg, "--max-snapshot-lag") == 0 && i + 1 < argc) {
            if (!parse_u64_arg(argv[++i], &cfg.max_snapshot_lag)) { fprintf(stderr, "Error: invalid --max-snapshot-lag\n"); return 2; }
        } else if (strcmp(arg, "--max-conns") == 0 && i + 1 < argc) {
            uint64_t v = 0;
            if (!parse_u64_arg(argv[++i], &v)) { fprintf(stderr, "Error: invalid --max-conns\n"); return 2; }
            cfg.max_conns = (uint32_t)v;
        } else if (strcmp(arg, "--max-sessions") == 0 && i + 1 < argc) {
            uint64_t v = 0;
            if (!parse_u64_arg(argv[++i], &v)) { fprintf(stderr, "Error: invalid --max-sessions\n"); return 2; }
            cfg.max_sessions = (uint32_t)v;
        } else if (strcmp(arg, "--max-open-engines") == 0 && i + 1 < argc) {
            uint64_t v = 0;
            if (!parse_u64_arg(argv[++i], &v)) { fprintf(stderr, "Error: invalid --max-open-engines\n"); return 2; }
            cfg.max_open_engines = (uint32_t)v;
        } else if (strcmp(arg, "--engine-idle-ms") == 0 && i + 1 < argc) {
            if (!parse_u64_arg(argv[++i], &cfg.engine_idle_ms)) { fprintf(stderr, "Error: invalid --engine-idle-ms\n"); return 2; }
        } else if (strcmp(arg, "--max-body-bytes") == 0 && i + 1 < argc) {
            if (!parse_u64_arg(argv[++i], &cfg.max_body_bytes)) { fprintf(stderr, "Error: invalid --max-body-bytes\n"); return 2; }
        } else if (strcmp(arg, "--max-rows") == 0 && i + 1 < argc) {
            if (!parse_u64_arg(argv[++i], &cfg.max_rows_per_stmt)) { fprintf(stderr, "Error: invalid --max-rows\n"); return 2; }
        } else if (strcmp(arg, "--max-response-bytes") == 0 && i + 1 < argc) {
            if (!parse_u64_arg(argv[++i], &cfg.max_response_bytes)) { fprintf(stderr, "Error: invalid --max-response-bytes\n"); return 2; }
        } else if (strcmp(arg, "--checkpoint-interval-ms") == 0 && i + 1 < argc) {
            if (!parse_u64_arg(argv[++i], &cfg.checkpoint_interval_ms)) { fprintf(stderr, "Error: invalid --checkpoint-interval-ms\n"); return 2; }
        } else if (strcmp(arg, "--time-slice-us") == 0 && i + 1 < argc) {
            if (!parse_u64_arg(argv[++i], &cfg.time_slice_us)) { fprintf(stderr, "Error: invalid --time-slice-us\n"); return 2; }
        } else if (strcmp(arg, "--sweep-interval-ms") == 0 && i + 1 < argc) {
            if (!parse_u64_arg(argv[++i], &cfg.sweep_interval_ms)) { fprintf(stderr, "Error: invalid --sweep-interval-ms\n"); return 2; }
        } else if (strcmp(arg, "--auth-token") == 0 && i + 1 < argc) {
            snprintf(cfg.auth_token, sizeof(cfg.auth_token), "%s", argv[++i]);
        } else if (strcmp(arg, "--ro-token") == 0 && i + 1 < argc) {
            snprintf(cfg.ro_token, sizeof(cfg.ro_token), "%s", argv[++i]);
        } else if (strcmp(arg, "--admin-token") == 0 && i + 1 < argc) {
            snprintf(cfg.admin_token, sizeof(cfg.admin_token), "%s", argv[++i]);
        } else if (strcmp(arg, "--baton-secret") == 0 && i + 1 < argc) {
            derive_baton_secret(argv[++i], cfg.baton_secret, &cfg.baton_secret_len);
        } else if (strcmp(arg, "--base-url") == 0 && i + 1 < argc) {
            snprintf(cfg.base_url, sizeof(cfg.base_url), "%s", argv[++i]);
        } else if (strcmp(arg, "--raft-id") == 0 && i + 1 < argc) {
            uint64_t v = 0;
            if (!parse_u64_arg(argv[++i], &v) || v == 0) {
                fprintf(stderr, "Error: --raft-id must be >= 1\n");
                return 2;
            }
            cfg.raft_enabled = true;
            cfg.raft_id = v;
        } else if (strcmp(arg, "--raft-dir") == 0 && i + 1 < argc) {
            snprintf(cfg.raft_dir, sizeof(cfg.raft_dir), "%s", argv[++i]);
        } else if (strcmp(arg, "--raft-peers") == 0 && i + 1 < argc) {
            if (!parse_raft_peers_arg(argv[++i], &cfg)) {
                fprintf(stderr, "Error: invalid --raft-peers (expected id=host:port|http://url,...)\n");
                return 2;
            }
        } else if (strcmp(arg, "--raft-flush-ms") == 0 && i + 1 < argc) {
            uint64_t v = 0;
            if (!parse_u64_arg(argv[++i], &v)) { fprintf(stderr, "Error: invalid --raft-flush-ms\n"); return 2; }
            cfg.raft_flush_ms = (uint32_t)v;
        } else if (strcmp(arg, "--raft-heartbeat-ms") == 0 && i + 1 < argc) {
            uint64_t v = 0;
            if (!parse_u64_arg(argv[++i], &v)) { fprintf(stderr, "Error: invalid --raft-heartbeat-ms\n"); return 2; }
            cfg.raft_heartbeat_ms = (uint32_t)v;
        } else if (strcmp(arg, "--raft-election-min-ms") == 0 && i + 1 < argc) {
            uint64_t v = 0;
            if (!parse_u64_arg(argv[++i], &v)) { fprintf(stderr, "Error: invalid --raft-election-min-ms\n"); return 2; }
            cfg.raft_election_min_ms = (uint32_t)v;
        } else if (strcmp(arg, "--raft-election-max-ms") == 0 && i + 1 < argc) {
            uint64_t v = 0;
            if (!parse_u64_arg(argv[++i], &v)) { fprintf(stderr, "Error: invalid --raft-election-max-ms\n"); return 2; }
            cfg.raft_election_max_ms = (uint32_t)v;
        } else if (strcmp(arg, "--auto-ivm") == 0) {
            daemon_exec_lane_set_auto_ivm_default_c(1);
        } else if (strcmp(arg, "--ivm-sub-idle-ttl-ms") == 0 && i + 1 < argc) {
            uint64_t v = 0;
            if (!parse_u64_arg(argv[++i], &v) || v > (uint64_t)INT64_MAX) {
                fprintf(stderr, "Error: invalid --ivm-sub-idle-ttl-ms\n");
                return 2;
            }
            daemon_exec_lane_set_ivm_sub_idle_ttl_ms_c((int64_t)v);
        } else if (strcmp(arg, "--raft-no-forward") == 0) {
            cfg.raft_no_forward = true;
        } else if (strcmp(arg, "--raft-tls-cert") == 0 && i + 1 < argc) {
            snprintf(cfg.raft_tls_cert, sizeof(cfg.raft_tls_cert), "%s", argv[++i]);
        } else if (strcmp(arg, "--raft-tls-key") == 0 && i + 1 < argc) {
            snprintf(cfg.raft_tls_key, sizeof(cfg.raft_tls_key), "%s", argv[++i]);
        } else if (strcmp(arg, "--raft-tls-ca") == 0 && i + 1 < argc) {
            snprintf(cfg.raft_tls_ca, sizeof(cfg.raft_tls_ca), "%s", argv[++i]);
        } else if (strcmp(arg, "--raft-tls-alpn") == 0 && i + 1 < argc) {
            snprintf(cfg.raft_tls_alpn, sizeof(cfg.raft_tls_alpn), "%s", argv[++i]);
        } else if (strcmp(arg, "--raft-tls-require-pin") == 0) {
            cfg.raft_tls_require_pin = true;
        } else if (strcmp(arg, "--raft-pin-checkpoints") == 0 && i + 1 < argc) {
            uint64_t v = 0;
            if (!parse_u64_arg(argv[++i], &v) || v > 1024) {
                fprintf(stderr, "Error: invalid --raft-pin-checkpoints (0..1024)\n");
                return 2;
            }
            cfg.raft_pin_checkpoints = (uint32_t)v;
        } else if (strcmp(arg, "--raft-pin-grace-ms") == 0 && i + 1 < argc) {
            uint64_t v = 0;
            if (!parse_u64_arg(argv[++i], &v)) { fprintf(stderr, "Error: invalid --raft-pin-grace-ms\n"); return 2; }
            cfg.raft_pin_grace_ms = (int64_t)v;
        } else if (arg[0] != '-') {
            cfg.storage_mode = DAEMON_STORAGE_SINGLE_DB;
            snprintf(cfg.single_db_uri, sizeof(cfg.single_db_uri), "%s", arg);
            storage_specified++;
        } else {
            fprintf(stderr, "Error: unknown or incomplete option '%s'\n", arg);
            print_usage(stderr, argv[0]);
            return 2;
        }
    }

    if (storage_specified > 1) {
        fprintf(stderr, "Error: specify only one of --db, --data-dir, or --s3/--gcs\n");
        return 2;
    }
    if (storage_specified == 0) {
        cfg.storage_mode = DAEMON_STORAGE_SINGLE_DB;
        snprintf(cfg.single_db_uri, sizeof(cfg.single_db_uri), ":memory:");
    }
    if (cfg.storage_mode == DAEMON_STORAGE_DATA_DIR) {
        struct stat st;
        if (stat(cfg.data_dir, &st) != 0) {
            if (mkdir(cfg.data_dir, 0755) != 0) {
                fprintf(stderr, "Error: cannot create --data-dir '%s': %s\n",
                        cfg.data_dir, strerror(errno));
                return 1;
            }
        } else if (!S_ISDIR(st.st_mode)) {
            fprintf(stderr, "Error: --data-dir '%s' is not a directory\n", cfg.data_dir);
            return 1;
        }
    }
    if (cfg.storage_mode == DAEMON_STORAGE_S3_PREFIX) {
        if (strncmp(cfg.s3_base_uri, "s3://", 5) != 0 &&
            strncmp(cfg.s3_base_uri, "gs://", 5) != 0 &&
            strncmp(cfg.s3_base_uri, "mem://", 6) != 0) {
            fprintf(stderr, "Error: --s3/--gcs must start with s3://, gs://, or mem://\n");
            return 2;
        }
    }
    if (cfg.raft_enabled) {
        if (cfg.raft_dir[0] == '\0') {
            fprintf(stderr, "Error: --raft-id requires --raft-dir <dir>\n");
            return 2;
        }
        if (cfg.raft_peer_count == 0) {
            fprintf(stderr, "Error: --raft-id requires --raft-peers <spec>\n");
            return 2;
        }
        bool has_self = false;
        for (size_t k = 0; k < cfg.raft_peer_count; k++) {
            if (cfg.raft_peers[k].node_id == cfg.raft_id) {
                has_self = true;
                if (cfg.raft_peers[k].http_url[0] == '\0' && cfg.base_url[0] != '\0') {
                    snprintf(cfg.raft_peers[k].http_url, sizeof(cfg.raft_peers[k].http_url),
                             "%s", cfg.base_url);
                }
            }
        }
        if (!has_self) {
            fprintf(stderr, "Error: --raft-id %" PRIu64 " not present in --raft-peers\n", cfg.raft_id);
            return 2;
        }
        bool valid_s3 = (cfg.storage_mode == DAEMON_STORAGE_S3_PREFIX &&
                         strncmp(cfg.s3_base_uri, "s3://", 5) == 0) ||
                        (cfg.storage_mode == DAEMON_STORAGE_SINGLE_DB &&
                         strncmp(cfg.single_db_uri, "s3://", 5) == 0);
        if (!valid_s3) {
            fprintf(stderr, "Error: Raft mode requires --s3 s3://... or --db s3://... (gs:// is not supported)\n");
            return 2;
        }
    }

    raise_nofile_limit_for_conns(cfg.max_conns, cfg.quiet);

    if (pipe(g_sig_pipe) != 0) {
        perror("pipe");
        return 1;
    }
    fcntl(g_sig_pipe[0], F_SETFL, fcntl(g_sig_pipe[0], F_GETFL, 0) | O_NONBLOCK);
    fcntl(g_sig_pipe[1], F_SETFL, fcntl(g_sig_pipe[1], F_GETFL, 0) | O_NONBLOCK);

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_term_signal;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);

    DaemonCore *core = daemon_core_create(&cfg);
    if (!core) {
        fprintf(stderr, "Error: failed to initialize daemon core\n");
        return 1;
    }

    char err_buf[256] = {0};
    DaemonHttpServer *srv = daemon_http_server_create(core, err_buf, sizeof(err_buf));
    if (!srv) {
        fprintf(stderr, "Error: %s\n", err_buf[0] ? err_buf : "failed to start HTTP server");
        daemon_core_destroy(core);
        return 1;
    }
    if (daemon_http_server_start(srv) != 0) {
        fprintf(stderr, "Error: failed to spawn server threads\n");
        daemon_http_server_destroy(srv);
        daemon_core_destroy(core);
        return 1;
    }

    if (!cfg.quiet) {
        uint16_t port = daemon_http_server_bound_port(srv);
        bool auth_on = (cfg.auth_token[0] || cfg.ro_token[0] || cfg.admin_token[0]);
        fprintf(stderr, "sqlite-mvccd listening");
        if (cfg.listen_addr[0]) {
            fprintf(stderr, " on http://%s (port %u)", cfg.listen_addr, (unsigned)port);
        }
        if (cfg.unix_path[0]) {
            fprintf(stderr, " unix:%s", cfg.unix_path);
        }
        fprintf(stderr, " | workers=%u | mode=", cfg.num_workers);
        if (cfg.storage_mode == DAEMON_STORAGE_SINGLE_DB) {
            char safe_uri[512];
            redact_uri_for_log(cfg.single_db_uri, safe_uri, sizeof(safe_uri));
            fprintf(stderr, "db(%s, alias=%s)", safe_uri,
                    cfg.single_db_alias[0] ? cfg.single_db_alias : "default");
        } else if (cfg.storage_mode == DAEMON_STORAGE_DATA_DIR) {
            fprintf(stderr, "data-dir(%s)", cfg.data_dir);
        } else {
            char safe_uri[512];
            redact_uri_for_log(cfg.s3_base_uri, safe_uri, sizeof(safe_uri));
            fprintf(stderr, "%s(%s)",
                    strncmp(cfg.s3_base_uri, "gs://", 5) == 0 ? "gcs" : "s3",
                    safe_uri);
        }
        fprintf(stderr, " | auth=%s | idle_tx=%" PRIu64 "ms | stmt_timeout=%" PRIu64 "ms",
                auth_on ? "bearer" : "open-dev", cfg.idle_tx_ms, cfg.stmt_timeout_ms);
        if (cfg.raft_enabled) {
            fprintf(stderr, " | raft(id=%" PRIu64 ", peers=%zu, forward=%s, tls=%s, pins=%u, flush=%ums)",
                    cfg.raft_id, cfg.raft_peer_count,
                    cfg.raft_no_forward ? "off" : "on",
                    cfg.raft_tls_cert[0] ? "mtls1.3" : "off",
                    (unsigned)cfg.raft_pin_checkpoints,
                    (unsigned)cfg.raft_flush_ms);
        }
        fprintf(stderr, "\n");
        fflush(stderr);
    }

    /* Block main thread until SIGINT/SIGTERM arrives via self-pipe */
    struct pollfd pfd;
    pfd.fd = g_sig_pipe[0];
    pfd.events = POLLIN;
    while (poll(&pfd, 1, -1) < 0 && errno == EINTR) {}

    if (!cfg.quiet) {
        fprintf(stderr, "sqlite-mvccd shutting down gracefully (draining & flushing)...\n");
        fflush(stderr);
    }

    daemon_http_server_stop(srv);
    daemon_http_server_destroy(srv);
    daemon_core_destroy(core);
    close(g_sig_pipe[0]);
    close(g_sig_pipe[1]);
    return 0;
}
