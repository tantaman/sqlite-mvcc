/*
 * daemon/core.h — Protocol-Agnostic Session, Engine Registry, Worker Pool &
 *                 Execution Core for `sqlite-mvccd`.
 *
 * Completely independent of HTTP/TCP framing so future protocol frontends
 * (WebSockets, binary TCP, pgwire) can mount directly onto the same session
 * table, engine registry, MVCC guardrails, and async fiber worker pool.
 */

#ifndef DAEMON_CORE_H
#define DAEMON_CORE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdatomic.h>
#include <pthread.h>

#include "../include/mvcc_sqlite.h"
#include "../build/daemon_proto.h"
#include "../raft/raft_store.h"

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================================
 * Protocol Constants (Must match `daemon/http.rkt` and `daemon/json.rkt`)
 * ========================================================================= */

#define DAEMON_HTTP_UNKNOWN  0
#define DAEMON_HTTP_GET      1
#define DAEMON_HTTP_POST     2
#define DAEMON_HTTP_PUT      3
#define DAEMON_HTTP_DELETE   4
#define DAEMON_HTTP_HEAD     5
#define DAEMON_HTTP_OPTIONS  6

#define DAEMON_ROUTE_NOT_FOUND          0
#define DAEMON_ROUTE_BAD_REQUEST        1
#define DAEMON_ROUTE_METHOD_NOT_ALLOWED 2
#define DAEMON_ROUTE_HEALTHZ            10
#define DAEMON_ROUTE_READYZ             11
#define DAEMON_ROUTE_METRICS            12
#define DAEMON_ROUTE_DBS_LIST              13
#define DAEMON_ROUTE_CLUSTER               14
#define DAEMON_ROUTE_CLUSTER_MEMBERS       15
#define DAEMON_ROUTE_CLUSTER_MEMBER_DELETE 16
#define DAEMON_ROUTE_DB_PIPELINE           20
#define DAEMON_ROUTE_DB_EXECUTE         21
#define DAEMON_ROUTE_DB_STATS           22
#define DAEMON_ROUTE_DB_CHECKPOINT      23
#define DAEMON_ROUTE_DB_SYNC            24
#define DAEMON_ROUTE_DB_SWEEP           25
#define DAEMON_ROUTE_BRANCH_LIST        30
#define DAEMON_ROUTE_BRANCH_CREATE      31
#define DAEMON_ROUTE_BRANCH_DELETE      32
#define DAEMON_ROUTE_BRANCH_PROMOTE     33
#define DAEMON_ROUTE_BRANCH_RESET       34
#define DAEMON_ROUTE_SNAP_LIST          40
#define DAEMON_ROUTE_SNAP_CREATE        41
#define DAEMON_ROUTE_SNAP_DELETE        42
#define DAEMON_ROUTE_DB_DIFF            45
#define DAEMON_ROUTE_OPTIONS            50

#define DAEMON_VAL_NULL     0
#define DAEMON_VAL_INTEGER  1
#define DAEMON_VAL_FLOAT    2
#define DAEMON_VAL_TEXT     3
#define DAEMON_VAL_BLOB     4
#define DAEMON_VAL_BOOL     5
#define DAEMON_VAL_UUID     6
#define DAEMON_VAL_JSON     7
#define DAEMON_VAL_ARRAY    8

#define DAEMON_OP_BEGIN     1
#define DAEMON_OP_EXECUTE   2
#define DAEMON_OP_COMMIT    3
#define DAEMON_OP_ROLLBACK  4
#define DAEMON_OP_CLOSE     5

#define DAEMON_BATON_FLAG_READONLY 1

#define DAEMON_CONSISTENCY_DEFAULT  0
#define DAEMON_CONSISTENCY_EVENTUAL 1
#define DAEMON_CONSISTENCY_SESSION  2
#define DAEMON_CONSISTENCY_STRONG   3

#define DAEMON_ROUTING_DEFAULT      0
#define DAEMON_ROUTING_FORWARD      1
#define DAEMON_ROUTING_REJECT       2

#define DAEMON_MEMBER_ROLE_LEARNER  0
#define DAEMON_MEMBER_ROLE_VOTER    1
#define DAEMON_MEMBER_ROLE_DEMOTE   2

#define DAEMON_MAX_RAFT_PEERS       64

/* =========================================================================
 * Auth Roles & Storage Modes
 * ========================================================================= */

typedef enum {
    DAEMON_ROLE_NONE      = 0,
    DAEMON_ROLE_READONLY  = 1,
    DAEMON_ROLE_READWRITE = 2,
    DAEMON_ROLE_ADMIN     = 3
} DaemonRole;

typedef enum {
    DAEMON_STORAGE_SINGLE_DB = 0,
    DAEMON_STORAGE_DATA_DIR  = 1,
    DAEMON_STORAGE_S3_PREFIX = 2
} DaemonStorageMode;

/* =========================================================================
 * Growable Byte Buffer (for JSON / text response assembly)
 * ========================================================================= */

typedef struct DaemonBuf {
    char   *data;
    size_t  len;
    size_t  cap;
    size_t  limit;     /* 0 = unlimited */
    bool    overflow;
} DaemonBuf;

void daemon_buf_init(DaemonBuf *b, size_t initial_cap, size_t limit);
void daemon_buf_free(DaemonBuf *b);
bool daemon_buf_append(DaemonBuf *b, const void *src, size_t n);
bool daemon_buf_append_str(DaemonBuf *b, const char *s);
bool daemon_buf_append_char(DaemonBuf *b, char c);
bool daemon_buf_append_i64(DaemonBuf *b, int64_t v);
bool daemon_buf_append_u64(DaemonBuf *b, uint64_t v);
bool daemon_buf_append_json_str(DaemonBuf *b, const char *s, size_t n);
bool daemon_buf_append_json_cstr(DaemonBuf *b, const char *s);
bool daemon_buf_append_tagged_val(DaemonBuf *b, int kind, int64_t ival, double fval,
                                  const uint8_t *data, size_t dlen);

/* =========================================================================
 * Daemon Configuration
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
 * Atomic Daemon Metrics
 * ========================================================================= */

typedef struct DaemonMetrics {
    _Atomic uint64_t requests_total;
    _Atomic uint64_t requests_in_flight;
    _Atomic uint64_t errors_total;
    _Atomic uint64_t conflicts_total;
    _Atomic uint64_t sessions_created;
    _Atomic uint64_t sessions_active;
    _Atomic uint64_t sessions_expired;
    _Atomic uint64_t timeouts_total;
    _Atomic uint64_t interrupts_total;
    _Atomic uint64_t engines_open;
    _Atomic uint64_t engines_evicted;
    _Atomic uint64_t bytes_in;
    _Atomic uint64_t bytes_out;
    _Atomic uint64_t raft_forwarded_total;
    _Atomic uint64_t raft_not_leader_total;
    _Atomic uint64_t raft_ryw_waits_total;
} DaemonMetrics;

/* =========================================================================
 * Engine Registry Entry (Shared Thread-Safe `db_engine*` Handle)
 * ========================================================================= */

typedef struct EngineEntry {
    char        db_name[65];
    int         ref_kind;          /* DB_REF_BRANCH (0) or DB_REF_SNAPSHOT (1) */
    char        ref_name[129];     /* "main" or branch/snapshot name */
    char        resolved_uri[1536];
    char        raft_prefix[512];
    char        raft_head_key[576];
    db_engine  *engine;
    bool        is_object;
    bool        is_raft;
    bool        is_readonly;
    bool        closing;
    uint64_t    refcount;          /* active references (tasks + sessions) */
    uint64_t    active_sessions;   /* open interactive sessions pinned to this engine */
    uint64_t    last_used_ms;
    _Atomic uint64_t last_synced_raft_index;
    _Atomic uint64_t last_synced_term;
    struct EngineEntry *next;
} EngineEntry;

/* =========================================================================
 * Per-Worker Interactive Session Slot & Async Pipeline Task
 * ========================================================================= */

typedef struct DaemonCore   DaemonCore;
typedef struct DaemonWorker DaemonWorker;
typedef struct PipelineTask PipelineTask;

typedef struct SessionSlot {
    bool         in_use;
    bool         busy;
    uint8_t      flags;
    uint32_t     slot_id;
    uint64_t     generation;
    uint64_t     seq;
    uint32_t     db_hash;
    EngineEntry *engine_entry;
    db_conn     *conn;
    uint64_t     last_active_ms;
    char         db_name[65];
    int          ref_kind;
    char         ref_name[129];
} SessionSlot;

typedef void (*DaemonTaskDoneCb)(PipelineTask *task, void *cb_ctx);

struct PipelineTask {
    /* Request metadata */
    DaemonCore       *core;
    ParsedPipeline   *parsed;
    char              db_name[65];
    int               ref_kind;
    char              ref_name[129];
    bool              is_execute_shorthand;
    bool              readonly_enforced;
    bool              has_baton;
    BatonInfo         baton_info;
    int               consistency;
    uint64_t          min_raft_index;
    bool              follower_speculative_ro;
    bool              explicit_ro_begin;
    bool              strong_barrier_verified;
    bool              needs_leader_forward;
    bool              lost_leadership;

    /* Ownership & completion routing */
    uint16_t          target_worker_id;
    uint16_t          origin_worker_id;
    int               client_fd;        /* optional fd for mid-query RST watchdog (-1 if none) */
    DaemonTaskDoneCb  done_cb;
    void             *done_ctx;

    /* Execution state (touched only on target_worker_id) */
    EngineEntry      *engine_entry;
    SessionSlot      *session;          /* non-NULL if bound to interactive slot */
    db_conn          *conn;
    bool              owns_temp_conn;
    size_t            op_idx;
    size_t            op_count;
    db_stmt          *cur_stmt;
    int               cur_op_kind;      /* DAEMON_OP_EXECUTE, DAEMON_OP_BEGIN, or DAEMON_OP_COMMIT */
    int               cur_begin_mode;   /* DB_READ_ONLY or DB_READ_WRITE for async DAEMON_OP_BEGIN */
    bool              stmt_hdr_written;
    bool              stmt_rows_open;
    bool              stmt_want_rows;
    bool              stmt_truncated;
    uint64_t          stmt_rows;
    uint64_t          stmt_start_ms;
    char             *cur_sql_buf;
    const char       *cur_sql_tail;
    int               cur_op_has_result;
    bool              any_error;
    bool              any_conflict;
    bool              any_readonly;
    bool              any_timeout;
    bool              interrupted;
    bool              finished;

    /* Outgoing response payload */
    int               http_status;
    DaemonBuf         resp_json;
    char              out_baton[80];
    bool              has_out_baton;
    uint64_t          out_raft_index;

    /* Intrusive linked list for active_tasks on DaemonWorker */
    PipelineTask     *next_active;
    PipelineTask     *prev_active;
};

/* =========================================================================
 * Per-Core Worker State (Owns 1 `db_worker_create_async` + Session Table)
 * ========================================================================= */

typedef void (*DaemonWorkerWakeFn)(void *ctx);

struct DaemonWorker {
    DaemonCore         *core;
    uint16_t            worker_id;
    db_worker          *dbw;

    SessionSlot        *slots;
    uint32_t            slot_cap;
    uint64_t            next_generation;

    /* Active in-flight async tasks (may be waiting on DB_WAIT_IO or DB_YIELD) */
    PipelineTask       *active_head;
    PipelineTask       *active_tail;

    /* External wake hook registered by transport layer (e.g. write to wake_pipe) */
    DaemonWorkerWakeFn  wake_fn;
    void               *wake_ctx;

    /* Watchdog state for hard stmt_timeout_ms & mid-query RST interruption */
    pthread_mutex_t     watch_mu;
    sqlite3            *running_db;
    int                 running_fd;
    uint64_t            running_deadline_ms;
    bool                running_timed_out;
    bool                running_disconnected;
};

/* =========================================================================
 * Core Lifecycle, Auth, Registry, Session & Admin Operations
 * ========================================================================= */

struct DaemonCore {
    DaemonConfig        cfg;
    DaemonMetrics       metrics;
    uint64_t            start_time_ms;
    _Atomic int         shutting_down;

    pthread_mutex_t     reg_mu;
    EngineEntry        *engines_head;
    uint32_t            open_engine_count;

    DaemonWorker       *workers;
    uint32_t            num_workers;

    /* Optional Raft write-back tier (non-NULL when cfg.raft_enabled) */
    RaftNodeHandle     *raft;
    char                raft_base_prefix[512];
};

uint64_t daemon_now_ms(void);

DaemonCore *daemon_core_create(const DaemonConfig *cfg);
void        daemon_core_begin_shutdown(DaemonCore *core);
void        daemon_core_destroy(DaemonCore *core);

/* Auth */
DaemonRole  daemon_authenticate(const DaemonCore *core, const char *bearer, size_t len);

/* Registry */
int         daemon_registry_acquire(DaemonCore *core,
                                    const char *db_name,
                                    int ref_kind,
                                    const char *ref_name,
                                    bool readonly_req,
                                    EngineEntry **out_entry,
                                    int *out_http_status,
                                    char *err_buf, size_t err_cap);
void        daemon_registry_release(DaemonCore *core, EngineEntry *entry);
void        daemon_registry_evict_idle(DaemonCore *core);
void        daemon_registry_maintenance_tick(DaemonCore *core);

/* Worker setup, async pumping, timeouts & idle session reaping */
void        daemon_worker_set_wake_fn(DaemonWorker *w, DaemonWorkerWakeFn fn, void *ctx);
void        daemon_worker_start_task(DaemonWorker *w, PipelineTask *task);
void        daemon_worker_pump_ready(DaemonWorker *w);
void        daemon_worker_cancel_task(DaemonWorker *w, PipelineTask *task);
void        daemon_worker_housekeeping(DaemonWorker *w);
void        daemon_core_watchdog_tick(DaemonCore *core);
void        daemon_worker_drain_all(DaemonWorker *w);

/* Task allocation & cleanup */
PipelineTask *daemon_task_new(DaemonCore *core,
                              ParsedPipeline *parsed,
                              const char *db_name,
                              int ref_kind,
                              const char *ref_name,
                              bool is_execute_shorthand,
                              bool readonly_enforced,
                              bool has_baton,
                              const BatonInfo *baton_info,
                              uint16_t target_worker_id,
                              uint16_t origin_worker_id,
                              DaemonTaskDoneCb done_cb,
                              void *done_ctx);
void          daemon_task_free(PipelineTask *task);

/* Error JSON helper */
void          daemon_format_error_json(DaemonBuf *out, const char *code,
                                       int sqlite_code, const char *message);

/* Protocol-agnostic Admin / Ops / Branching / Metrics handlers */
int daemon_handle_list_dbs(DaemonCore *core, DaemonBuf *out);
int daemon_handle_db_stats(DaemonCore *core, const char *db_name, int ref_kind,
                           const char *ref_name, DaemonBuf *out);
int daemon_handle_checkpoint(DaemonCore *core, const char *db_name, int ref_kind,
                             const char *ref_name, DaemonBuf *out);
int daemon_handle_sync(DaemonCore *core, const char *db_name, int ref_kind,
                       const char *ref_name, DaemonBuf *out);
int daemon_handle_sweep(DaemonCore *core, const char *db_name, int has_grace_ms,
                        int64_t grace_ms, DaemonBuf *out);
int daemon_handle_branch_list(DaemonCore *core, const char *db_name, DaemonBuf *out);
int daemon_handle_branch_create(DaemonCore *core, const char *db_name,
                                const ParsedAdminReq *req, DaemonBuf *out);
int daemon_handle_branch_delete(DaemonCore *core, const char *db_name,
                                const char *branch_name, DaemonBuf *out);
int daemon_handle_branch_promote(DaemonCore *core, const char *db_name,
                                 const char *src_branch, const ParsedAdminReq *req,
                                 DaemonBuf *out);
int daemon_handle_branch_reset(DaemonCore *core, const char *db_name,
                               const char *target_branch, const ParsedAdminReq *req,
                               DaemonBuf *out);
int daemon_handle_snapshot_list(DaemonCore *core, const char *db_name, DaemonBuf *out);
int daemon_handle_snapshot_create(DaemonCore *core, const char *db_name,
                                  const ParsedAdminReq *req, DaemonBuf *out);
int daemon_handle_snapshot_delete(DaemonCore *core, const char *db_name,
                                  const char *snap_name, DaemonBuf *out);
int daemon_handle_diff(DaemonCore *core, const char *db_name,
                       int from_kind, const char *from_name,
                       int to_kind, const char *to_name,
                       int include_add_drop, DaemonBuf *out);
int daemon_handle_metrics_prometheus(DaemonCore *core, DaemonBuf *out);
int daemon_handle_cluster_info(DaemonCore *core, DaemonBuf *out);
int daemon_handle_cluster_member_upsert(DaemonCore *core,
                                        const ParsedMemberReq *req,
                                        DaemonBuf *out);
int daemon_handle_cluster_member_delete(DaemonCore *core,
                                        uint64_t node_id,
                                        DaemonBuf *out);

/* Raft cluster topology & routing helpers */
const char *daemon_raft_role_str(const DaemonCore *core);
bool        daemon_raft_peer_url(const DaemonCore *core, uint64_t node_id,
                                 char *out, size_t cap);
bool        daemon_raft_leader_url(const DaemonCore *core, char *out, size_t cap);
bool        daemon_raft_self_url(const DaemonCore *core, char *out, size_t cap);
void        daemon_format_not_leader_json(const DaemonCore *core, DaemonBuf *out,
                                          const char *message);

#ifdef __cplusplus
}
#endif

#endif /* DAEMON_CORE_H */
