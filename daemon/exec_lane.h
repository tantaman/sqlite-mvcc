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
