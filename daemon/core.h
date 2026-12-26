/*
 * daemon/core.h — Thin C-ABI Wrapper over the Zero-Unsafe Bedrock Daemon Core
 *                 (`daemon/core.rkt` + `daemon/dispatch.rkt` + `daemon/server_bridge.rkt`)
 *                 with Optional Multi-Node Raft Write-Back Tier (`raft/`).
 */

#ifndef DAEMON_CORE_H
#define DAEMON_CORE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "../include/mvcc_sqlite.h"
#include "../build/daemon_core_br.h"
#include "../raft/raft_store.h"

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================================
 * Storage Modes, Dispatch Kinds, Protocol Constants & Metric IDs
 * (Must match `daemon/core.rkt`, `daemon/dispatch.rkt`, `daemon/http.rkt`,
 *  `daemon/json.rkt`, and `daemon/server_bridge.rkt`)
 * ========================================================================= */

typedef enum {
    DAEMON_STORAGE_SINGLE_DB = 0,
    DAEMON_STORAGE_DATA_DIR  = 1,
    DAEMON_STORAGE_S3_PREFIX = 2
} DaemonStorageMode;

#define DAEMON_DISPATCH_SYNC_RESP    0
#define DAEMON_DISPATCH_ASYNC_TASK   1
#define DAEMON_DISPATCH_FORWARD      2
#define DAEMON_DISPATCH_READY_LEADER 3
#define DAEMON_DISPATCH_RYW_WAIT     4
#define DAEMON_DISPATCH_STRONG_TASK  5
#define DAEMON_DISPATCH_EXEC_LANE    6

#define DAEMON_HTTP_UNKNOWN          0
#define DAEMON_HTTP_GET              1
#define DAEMON_HTTP_POST             2
#define DAEMON_HTTP_PUT              3
#define DAEMON_HTTP_DELETE           4
#define DAEMON_HTTP_HEAD             5
#define DAEMON_HTTP_OPTIONS          6
#define DAEMON_HTTP_PATCH            7

#define DAEMON_CONSISTENCY_DEFAULT   0
#define DAEMON_CONSISTENCY_EVENTUAL  1
#define DAEMON_CONSISTENCY_SESSION   2
#define DAEMON_CONSISTENCY_STRONG    3

#define DAEMON_ROUTING_DEFAULT       0
#define DAEMON_ROUTING_FORWARD       1
#define DAEMON_ROUTING_REJECT        2

#define DAEMON_MEMBER_ROLE_LEARNER   0
#define DAEMON_MEMBER_ROLE_VOTER     1
#define DAEMON_MEMBER_ROLE_DEMOTE    2

#define DAEMON_MAX_RAFT_PEERS        64

#define DAEMON_METRIC_REQUESTS_TOTAL        0
#define DAEMON_METRIC_REQUESTS_IN_FLIGHT    1
#define DAEMON_METRIC_ERRORS_TOTAL          2
#define DAEMON_METRIC_CONFLICTS_TOTAL       3
#define DAEMON_METRIC_SESSIONS_CREATED      4
#define DAEMON_METRIC_SESSIONS_ACTIVE       5
#define DAEMON_METRIC_SESSIONS_EXPIRED      6
#define DAEMON_METRIC_TIMEOUTS_TOTAL        7
#define DAEMON_METRIC_INTERRUPTS_TOTAL      8
#define DAEMON_METRIC_ENGINES_OPEN          9
#define DAEMON_METRIC_ENGINES_EVICTED       10
#define DAEMON_METRIC_BYTES_IN              11
#define DAEMON_METRIC_BYTES_OUT             12
#define DAEMON_METRIC_RAFT_FORWARDED_TOTAL  13
#define DAEMON_METRIC_RAFT_NOT_LEADER_TOTAL 14
#define DAEMON_METRIC_RAFT_RYW_WAITS_TOTAL  15

/* =========================================================================
 * Daemon Configuration (Populated by `daemon/main.c` & Tests)
 * ========================================================================= */

typedef struct DaemonRaftPeer {
    uint64_t node_id;
    char     raft_host[256];
    uint16_t raft_port;
    char     http_url[256];
    bool     is_learner;
    char     tls_pin[65];
} DaemonRaftPeer;

typedef struct DaemonConfig {
    DaemonStorageMode storage_mode;
    char     single_db_uri[1024];
    char     single_db_alias[65];   /* derived basename alias alongside "default" */
    char     data_dir[512];
    char     s3_base_uri[1024];     /* scheme://bucket/prefix[?query] */
    char     cache_dir[512];
    uint64_t cache_mb;
    uint32_t linger_ms;
    uint32_t flush_ms;
    uint32_t flush_max_commits;
    uint32_t sync_ms;
    uint32_t max_stale_ms;          /* DB_SYNC_STALE_DISABLED = off */
    bool     auto_create_dbs;       /* multi-DB: create on RW open */

    char     listen_addr[256];      /* e.g. "127.0.0.1:8080" */
    char     unix_path[512];        /* optional Unix socket path */
    uint32_t num_workers;

    /* MVCC & resource guardrails */
    uint64_t idle_tx_ms;
    uint64_t stmt_timeout_ms;
    uint64_t time_slice_us;         /* a statement pauses for others after this; 0 = never */
    uint64_t max_snapshot_lag;
    uint32_t max_conns;
    uint32_t max_sessions;
    uint32_t max_open_engines;
    uint64_t engine_idle_ms;
    uint64_t max_header_bytes;
    uint64_t max_body_bytes;
    uint64_t max_rows_per_stmt;
    uint64_t max_response_bytes;
    uint64_t checkpoint_interval_ms;
    uint64_t sweep_interval_ms;

    /* Auth & baton signing */
    char     auth_token[256];       /* RW (or Admin if admin_token empty) */
    char     ro_token[256];         /* RO only */
    char     admin_token[256];      /* Admin */
    uint8_t  baton_secret[32];
    size_t   baton_secret_len;
    char     base_url[256];         /* Optional sticky-routing hint */
    bool     quiet;

    /* Raft multi-node write-back cluster configuration */
    bool           raft_enabled;
    uint64_t       raft_id;
    char           raft_dir[512];
    DaemonRaftPeer raft_peers[DAEMON_MAX_RAFT_PEERS];
    size_t         raft_peer_count;
    uint32_t       raft_flush_ms;
    uint32_t       raft_heartbeat_ms;
    uint32_t       raft_election_min_ms;
    uint32_t       raft_election_max_ms;
    bool           raft_no_forward;
    /* Optional Mutual TLS 1.3 for Raft peer RPCs */
    char           raft_tls_cert[512];
    char           raft_tls_key[512];
    char           raft_tls_ca[512];
    char           raft_tls_alpn[128];
    bool           raft_tls_require_pin;
    /* Optional snapshot-pinned S3 GC coordination (0 = disabled) */
    uint32_t       raft_pin_checkpoints;
    int64_t        raft_pin_grace_ms;
    /* Optional programmatic backing store override (primarily for tests) */
    const db_object_store_ops *raft_backing_ops;
    void                      *raft_backing_ctx;
    int                        raft_take_backing_ownership;
} DaemonConfig;

void daemon_config_init_defaults(DaemonConfig *cfg);

/* =========================================================================
 * Core Handle (Wraps Bedrock `DaemonCoreHandle`, Per-Worker States & Raft)
 * ========================================================================= */

typedef struct DaemonCore {
    DaemonConfig        cfg;
    uint32_t            num_workers;
    DaemonCoreHandle   *br;
    DaemonWorkerState **workers;

    /* Optional Raft write-back tier (non-NULL when cfg.raft_enabled) */
    RaftNodeHandle     *raft;
    char                raft_base_prefix[512];
} DaemonCore;

uint64_t    daemon_now_ms(void);

DaemonCore *daemon_core_create(const DaemonConfig *cfg);
void        daemon_core_begin_shutdown(DaemonCore *core);
void        daemon_core_destroy(DaemonCore *core);

void        daemon_core_watchdog_tick(DaemonCore *core);
void        daemon_registry_maintenance_tick(DaemonCore *core);

/* Atomic Metric Helpers */
uint64_t    daemon_core_metric_get(const DaemonCore *core, int metric_id);
void        daemon_core_metric_add(DaemonCore *core, int metric_id, uint64_t delta);
void        daemon_core_metric_sub(DaemonCore *core, int metric_id, uint64_t delta);

/* Raft cluster topology helpers for HTTP server */
const char *daemon_raft_role_str(const DaemonCore *core);
bool        daemon_raft_peer_url(const DaemonCore *core, uint64_t node_id,
                                 char *out, size_t cap);
bool        daemon_raft_leader_url(const DaemonCore *core, char *out, size_t cap);

#ifdef __cplusplus
}
#endif

#endif /* DAEMON_CORE_H */
