/*
 * daemon/exec_lane.h — Generic Colocated Execution Lane C-ABI Bridge for `sqlite-mvccd`.
 *
 * Bridges `daemon/sqlite-client.rkt` + `libsqlite_mvcc` (`db_engine*` / `db_worker*` / `db_conn*`)
 * directly into any linked colocated execution lane plugin (`mvcc_exec_lane_*` symbols, or the
 * default standalone stub in `daemon/exec_lane_stub.c`) with zero intermediate JSON on the SQL path.
 */

#ifndef DAEMON_EXEC_LANE_H
#define DAEMON_EXEC_LANE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================================
 * Plugin C-ABI Contract (`mvcc_exec_lane_*` symbols)
 * ========================================================================= */

#define EXEC_LANE_VAL_NULL   0
#define EXEC_LANE_VAL_INT64  1
#define EXEC_LANE_VAL_DOUBLE 2
#define EXEC_LANE_VAL_TEXT   3

#define EXEC_LANE_IVM_MAX_WORKERS 8u

typedef struct ExecLaneSqlParam {
    int32_t        kind;
    int64_t        i64_val;
    double         f64_val;
    const uint8_t *text_ptr;
    size_t         text_len;
} ExecLaneSqlParam;

typedef struct ExecLaneResultSink {
    void *ctx;
    void (*set_cols)(void *ctx, size_t ncols);
    void (*set_col_name)(void *ctx, size_t col, const uint8_t *ptr, size_t len);
    int32_t (*begin_row)(void *ctx);
    int32_t (*push_cell)(void *ctx, size_t col, int32_t kind, int64_t i64_val,
                         double f64_val, const uint8_t *text_ptr, size_t text_len);
    void (*set_rows_affected)(void *ctx, uint64_t rows_affected);
    void (*set_error)(void *ctx, const uint8_t *code_ptr, size_t code_len,
                      const uint8_t *msg_ptr, size_t msg_len);
} ExecLaneResultSink;

typedef struct ExecLaneSqlVtable {
    int32_t (*begin)(void *ctx, int32_t read_write, const ExecLaneResultSink *sink);
    int32_t (*execute)(void *ctx, const uint8_t *sql_ptr, size_t sql_len,
                       const ExecLaneSqlParam *params_ptr, size_t params_len,
                       const ExecLaneResultSink *sink);
    int32_t (*commit)(void *ctx, const ExecLaneResultSink *sink);
    int32_t (*rollback)(void *ctx, const ExecLaneResultSink *sink);
    int32_t (*check_deadline)(void *ctx, const ExecLaneResultSink *sink);
    void (*set_timeout_ms)(void *ctx, uint64_t timeout_ms);
} ExecLaneSqlVtable;

typedef struct ExecLaneDiffEntry {
    int32_t        kind;
    uint32_t       table_id;
    int64_t        rowid;
    const uint8_t *name_ptr;
    size_t         name_len;
    const uint8_t *old_ptr;
    size_t         old_len;
    const uint8_t *new_ptr;
    size_t         new_len;
} ExecLaneDiffEntry;

typedef struct ExecLaneDiffStats {
    uint64_t entry_count;
    uint64_t subtrees_pruned;
    uint64_t pages_loaded;
} ExecLaneDiffStats;

typedef int32_t (*ExecLaneDiffCb)(void *cb_ctx, const ExecLaneDiffEntry *entry);

typedef struct ExecLaneAutoIvmStats {
    int32_t  enabled;
    uint64_t runs;
    uint64_t notify_count;
    uint64_t wakes_enqueued;
    uint64_t last_txid;
} ExecLaneAutoIvmStats;

typedef struct ExecLaneIvmVtable {
    ExecLaneSqlVtable rw;
    int32_t (*pin_current_root)(void *ctx, uint64_t *out_txid, uint64_t *out_lineage,
                                const ExecLaneResultSink *sink);
    int32_t (*get_prev_pin)(void *ctx, uint64_t *out_txid, uint64_t *out_lineage);
    int32_t (*commit_prev_pin)(void *ctx, int32_t pin_id);
    int32_t (*diff_pins)(void *ctx, int32_t pin_a, int32_t pin_b, int32_t flags,
                         ExecLaneDiffCb cb, void *cb_ctx, ExecLaneDiffStats *out_stats,
                         const ExecLaneResultSink *sink);
    int32_t (*exec_on_pin)(void *ctx, int32_t pin_id,
                           const uint8_t *sql_ptr, size_t sql_len,
                           const ExecLaneSqlParam *params_ptr, size_t params_len,
                           const ExecLaneResultSink *sink);
    void (*configure_auto_ivm)(void *ctx, int32_t mode, ExecLaneAutoIvmStats *out_stats);
    uint64_t (*engine_id)(void *ctx);
    void (*notify_sub_frames)(void *ctx);
    int32_t (*exec_on_pin_parallel)(void *ctx, uint32_t worker_slot, int32_t pin_id,
                                    const uint8_t *sql_ptr, size_t sql_len,
                                    const ExecLaneSqlParam *params_ptr, size_t params_len,
                                    const ExecLaneResultSink *sink);
} ExecLaneIvmVtable;

extern int32_t mvcc_exec_lane_is_enabled(void);
extern int32_t mvcc_exec_lane_set_manifest_dir(const uint8_t *dir_ptr, size_t dir_len);
extern int32_t mvcc_exec_lane_register_manifest(const uint8_t *json_ptr, size_t json_len,
                                                uint8_t **out_ptr, size_t *out_len);
extern int32_t mvcc_exec_lane_list_manifests(uint8_t **out_ptr, size_t *out_len);
extern int32_t mvcc_exec_lane_delete_manifest(const uint8_t *sha_ptr, size_t sha_len,
                                              uint8_t **out_ptr, size_t *out_len);
extern int32_t mvcc_exec_lane_req_is_tx(const uint8_t *req_ptr, size_t req_len);
extern int64_t mvcc_exec_lane_req_branch(const uint8_t *req_ptr, size_t req_len,
                                         uint8_t *dst, size_t cap);
extern int32_t mvcc_exec_lane_exec(const uint8_t *req_ptr, size_t req_len,
                                   int32_t readonly_token,
                                   const ExecLaneSqlVtable *vtable,
                                   void *sql_ctx,
                                   int32_t *out_exec_status,
                                   uint8_t **out_ptr, size_t *out_len);
extern int32_t mvcc_exec_lane_ivm_step(const uint8_t *req_ptr, size_t req_len,
                                       int32_t readonly_token,
                                       const ExecLaneIvmVtable *vtable,
                                       void *ivm_ctx,
                                       uint8_t **out_ptr, size_t *out_len);
extern int32_t mvcc_exec_lane_ivm_sub_register(const uint8_t *req_ptr, size_t req_len,
                                               int32_t readonly_token,
                                               const ExecLaneIvmVtable *vtable,
                                               void *ivm_ctx,
                                               uint8_t **out_ptr, size_t *out_len);
extern int32_t mvcc_exec_lane_ivm_sub_ready(const uint8_t *sub_id_ptr, size_t sub_id_len);
extern int32_t mvcc_exec_lane_ivm_sub_poll(const uint8_t *sub_id_ptr, size_t sub_id_len,
                                           uint8_t **out_ptr, size_t *out_len);
extern int32_t mvcc_exec_lane_ivm_sub_remove(const uint8_t *sub_id_ptr, size_t sub_id_len,
                                             uint8_t **out_ptr, size_t *out_len);
extern void mvcc_exec_lane_set_ivm_sub_idle_ttl_ms(int64_t ttl_ms);
extern void mvcc_exec_lane_evict_engine(uint64_t engine_id);
extern void mvcc_exec_lane_free_buf(uint8_t *ptr, size_t len);

/* =========================================================================
 * Daemon Bridge Functions Imported by `daemon/sqlite-client.rkt`
 * ========================================================================= */

int32_t daemon_exec_lane_is_enabled_c(void);

int32_t daemon_exec_lane_set_manifest_dir_c(const uint8_t *dir, uint64_t dlen);

int32_t daemon_exec_lane_register_manifest_c(const uint8_t *body, uint64_t blen,
                                             uint8_t **out_ptr, uint64_t *out_len);

int32_t daemon_exec_lane_list_manifests_c(uint8_t **out_ptr, uint64_t *out_len);

int32_t daemon_exec_lane_delete_manifest_c(const uint8_t *sha, uint64_t slen,
                                           uint8_t **out_ptr, uint64_t *out_len);

/* Returns 1 if `mode == "tx"`, 0 if `mode == "read"` (or stub), -1 on parse/invalid mode. */
int32_t daemon_exec_lane_req_is_tx_c(const uint8_t *body, uint64_t blen);

/* Extract optional JSON `"branch"` field: -2 invalid JSON/type, -1 absent/null, >=0 length. */
int64_t daemon_exec_lane_req_branch_c(const uint8_t *body, uint64_t blen,
                                      uint8_t *dst, uint64_t cap);

/* Execute `POST /v1/dbs/{db}/exec` directly against an acquired `db_engine*`. */
int32_t daemon_exec_lane_exec_c(uint8_t *eng_ptr,
                                const uint8_t *body, uint64_t blen,
                                int32_t readonly_token,
                                uint64_t stmt_timeout_ms,
                                uint64_t time_slice_us,
                                int32_t *out_exec_status,
                                uint8_t **out_ptr, uint64_t *out_len);

/* Execute `POST /v1/dbs/{db}/ivm/step` directly against an acquired `db_engine*`
 * using the Pinned-Root MVCC Diff C-API (`db_engine_pin_current_root`,
 * `db_engine_diff_pins`, `db_conn_open_pinned`). */
int32_t daemon_exec_lane_ivm_step_c(uint8_t *eng_ptr,
                                    const uint8_t *body, uint64_t blen,
                                    int32_t readonly_token,
                                    uint64_t stmt_timeout_ms,
                                    uint64_t time_slice_us,
                                    uint8_t **out_ptr, uint64_t *out_len);

/* Record `(db, branch)` identity on an engine's IVM slot and optionally auto-start
 * background `commit_notify` auto-IVM when `--auto-ivm` is enabled. */
void daemon_exec_lane_ivm_bind_c(uint8_t *eng_ptr,
                                 const uint8_t *db, uint64_t dlen,
                                 const uint8_t *branch, uint64_t blen,
                                 uint64_t stmt_timeout_ms,
                                 uint64_t time_slice_us,
                                 int32_t create_if_missing);

/* Configure whether open read-write branch engines automatically enable background IVM. */
void daemon_exec_lane_set_auto_ivm_default_c(int32_t enabled);

/* Configure default idle TTL (ms) for ephemeral live IVM subscribers (0 = never expire). */
void daemon_exec_lane_set_ivm_sub_idle_ttl_ms_c(int64_t ttl_ms);

/* Process-wide IVM wake event ring buffer & condition-variable waiter helpers. */
uint64_t daemon_exec_lane_ivm_events_seq_c(void);
void daemon_exec_lane_ivm_events_state_c(uint64_t *out_seq, uint64_t *out_poke);
size_t daemon_exec_lane_ivm_events_json_c(uint64_t after_seq, char *dst, size_t cap);
void daemon_exec_lane_ivm_events_wait_c(uint64_t seen_seq, uint64_t seen_poke, uint64_t timeout_ms);
void daemon_exec_lane_ivm_events_poke_c(void);
void daemon_exec_lane_ivm_events_shutdown_c(void);
void daemon_exec_lane_ivm_events_reset_c(void);

/* Live server-side IVM subscriber registry (`POST /v1/dbs/{db}/ivm/subs`, poll, remove). */
int32_t daemon_exec_lane_ivm_sub_register_c(uint8_t *eng_ptr,
                                            const uint8_t *body, uint64_t blen,
                                            int32_t readonly_token,
                                            uint64_t stmt_timeout_ms,
                                            uint64_t time_slice_us,
                                            uint8_t **out_ptr, uint64_t *out_len);
int32_t daemon_exec_lane_ivm_sub_ready_c(const uint8_t *sub_id, uint64_t slen);
int32_t daemon_exec_lane_ivm_sub_poll_c(const uint8_t *sub_id, uint64_t slen,
                                        uint8_t **out_ptr, uint64_t *out_len);
int32_t daemon_exec_lane_ivm_sub_remove_c(const uint8_t *sub_id, uint64_t slen,
                                          uint8_t **out_ptr, uint64_t *out_len);

void daemon_exec_lane_free_c(uint8_t *ptr, uint64_t len);

/* Synchronously evict all cached per-thread connections and prepared statements
 * bound to `eng_ptr`. Must be called right before `db_engine_close(eng_ptr)`. */
void daemon_exec_lane_evict_engine_c(uint8_t *eng_ptr);

/* Statement & connection cache diagnostics (for metrics / tests / benchmarks). */
typedef struct DaemonExecLaneCacheStats {
    uint64_t conn_hits;
    uint64_t conn_misses;
    uint64_t conn_evictions;
    uint64_t stmt_hits;
    uint64_t stmt_misses;
    uint64_t stmt_evictions;
    uint64_t stmt_stale_retries;
} DaemonExecLaneCacheStats;

void daemon_exec_lane_cache_stats_c(DaemonExecLaneCacheStats *out);
void daemon_exec_lane_cache_reset_stats_c(void);
void daemon_exec_lane_cache_set_enabled_c(int32_t enabled);

#ifdef __cplusplus
}
#endif

#endif /* DAEMON_EXEC_LANE_H */
