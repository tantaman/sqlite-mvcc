/*
 * raft/raft_store.h — Public C11 API for the Bedrock-Verified Raft Write-Back
 * `db_object_store_ops` Tier for `sqlite-mvcc`.
 *
 * Architecture:
 *   - Sits directly underneath `sqlite-mvcc`'s `db_object_store_ops` vtable
 *     (`db_engine_open_object_ex`), requiring zero changes to `sqlite-mvcc`.
 *   - Replicates native `sqlite-mvcc` objects (`seg/<id>.cow`, `meta/head`,
 *     `meta/heads/<uid>`, `meta/snaps/<uid>`, `meta/registry`) through a zero-unsafe,
 *     Z3-verified `#lang bedrock` Raft state machine onto a quorum of local
 *     POSIX disks (`vote.meta`, `raft.wal`, exclusive `raft.lock`).
 *   - Flushes dirty objects to a backing object store (real S3/R2 HTTP/1.1
 *     with AWS SigV4 or any custom `db_object_store_ops`) on a configurable
 *     cadence in 100% native `sqlite-mvcc` format, then compacts the Raft log.
 *   - Any unmodified external `sqlite-mvcc` process can read the backing bucket
 *     directly via `s3://...` or `db_engine_open_object`.
 */

#ifndef MVCC_RAFT_STORE_H
#define MVCC_RAFT_STORE_H

#include "mvcc_sqlite.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct RaftNodeHandle RaftNodeHandle;

typedef struct RaftPeerAddr {
    uint64_t    node_id;
    const char *host;
    uint16_t    port;
} RaftPeerAddr;

typedef struct RaftNodeConfig {
    uint64_t                   self_id;
    const RaftPeerAddr        *peers;
    size_t                     n_peers;
    const char                *data_dir;               /* local dir for vote.meta, raft.wal, raft.lock */
    const char                *prefix;                 /* optional S3 key prefix (may be NULL/empty) */

    /* Backing cold/canonical object store:
     *   - Provide `(backing_ops, backing_ctx)` directly (e.g. `db_object_store_mem_create`
     *     or a custom fault-injectable/S3 store), OR
     *   - Leave `backing_ops == NULL` and set `backing_s3_uri` (e.g. "s3://bucket/prefix?endpoint=...")
     *     to use the built-in HTTP/1.1 + AWS SigV4 client backed by Bedrock crypto/HTTP. */
    const db_object_store_ops *backing_ops;
    void                      *backing_ctx;
    int                        take_backing_ownership;
    const char                *backing_s3_uri;

    /* Cadence S3 flush policy (leader only):
     *   - flush_interval_ms == 0 disables periodic timer (manual `raft_node_flush_s3` still works).
     *   - flush_dirty_ops / flush_dirty_bytes trigger an early flush when flush_interval_ms > 0. */
    uint32_t                   flush_interval_ms;
    uint32_t                   flush_dirty_ops;
    uint64_t                   flush_dirty_bytes;

    /* Raft timing (defaults: heartbeat=40ms, election=150..300ms, propose_timeout=5000ms) */
    uint32_t                   heartbeat_ms;
    uint32_t                   election_min_ms;
    uint32_t                   election_max_ms;
    uint32_t                   propose_timeout_ms;
    uint64_t                   rng_seed;
} RaftNodeConfig;

typedef struct RaftNodeStats {
    uint8_t  role;               /* 0=follower, 1=candidate, 2=leader */
    uint64_t term;
    uint64_t leader_id;
    uint64_t commit_index;
    uint64_t last_applied;
    uint64_t compact_index;
    uint64_t last_log_index;
    uint64_t log_len;
    uint64_t s3_flushed_index;
    uint64_t dirty_objects;
    uint64_t dirty_bytes;
    uint64_t object_count;
    uint64_t s3_flush_ok;
    uint64_t s3_flush_err;
    uint64_t s3_fenced_412;
    uint64_t wal_bytes;
} RaftNodeStats;

/* Start a Raft write-back node (recovers vote.meta + raft.wal from data_dir, acquires flock).
 * Returns 0 on success, -1 on error (e.g. corrupt WAL, busy flock, bind failure). */
int raft_node_start(const RaftNodeConfig *cfg, RaftNodeHandle **out);

/* Gracefully stop all threads, fail any unacked proposals, close sockets, and release flock. */
void raft_node_stop(RaftNodeHandle *node);

/* Obtain the `db_object_store_ops` vtable and context to pass to `db_engine_open_object(_ex)`
 * (always pass `take_ownership = 0` to `db_engine_open_object_ex`; stop the engine BEFORE
 * calling `raft_node_stop`). */
void raft_node_object_store_ops(RaftNodeHandle *node,
                                const db_object_store_ops **out_ops,
                                void **out_ctx);

/* Attach a local `db_engine*` (typically on followers/standbys) so committed `meta/head`
 * updates automatically advance the local engine via `db_engine_apply_remote_head`.
 * Pass `eng = NULL` to detach before closing the engine. */
void raft_node_attach_engine(RaftNodeHandle *node, db_engine *eng);

/* Multi-DB head & S3-snapshot notification callbacks (for `sqlite-mvccd` hosting multiple
 * DBs/branches on one Raft group). Passing NULL callbacks drains any in-flight invocation
 * before returning so teardown is race-free. */
typedef void (*raft_head_notify_fn)(void *ctx, const char *key,
                                    const uint8_t *head_bytes, uint64_t head_len,
                                    const char *etag, uint64_t etag_len);
typedef void (*raft_snap_notify_fn)(void *ctx);
void raft_node_set_notify_callbacks(RaftNodeHandle *node,
                                    raft_head_notify_fn on_head,
                                    raft_snap_notify_fn on_snap,
                                    void *ctx);

/* Wait until local `last_applied >= min_index` (for follower read-your-writes sessions).
 * Returns 0 once caught up, -1 on timeout, shutdown, or disk fault. */
int raft_node_wait_applied(RaftNodeHandle *node, uint64_t min_index, uint32_t timeout_ms);

/* Synchronously execute one 4-phase S3 flush + OP_S3_CHECKPOINT compaction pass on the leader.
 * Returns 0 on success (including when nothing is dirty), -1 if not leader or S3 error/fenced. */
int raft_node_flush_s3(RaftNodeHandle *node);

/* Linearizable leadership verification barrier (commits an OP_NOOP through Raft quorum).
 * Returns 0 if this node is the confirmed quorum leader, -1 otherwise or on timeout. */
int raft_node_read_barrier(RaftNodeHandle *node, uint32_t timeout_ms);

/* Linearizable read helper: confirms quorum leadership via `raft_node_read_barrier`,
 * then refreshes `eng` from the local hot `TierState` via `db_engine_sync_remote` (0 S3 calls).
 * Returns 0 if `eng` is guaranteed linearizably up-to-date on the leader, -1 otherwise. */
int raft_node_sync_linearizable(RaftNodeHandle *node, db_engine *eng, uint32_t timeout_ms);

/* Quick status accessors */
int      raft_node_is_leader(RaftNodeHandle *node);
int      raft_node_is_healthy(RaftNodeHandle *node);
uint64_t raft_node_leader_id(RaftNodeHandle *node);
uint64_t raft_node_term(RaftNodeHandle *node);
uint64_t raft_node_last_applied(RaftNodeHandle *node);
void     raft_node_get_stats(RaftNodeHandle *node, RaftNodeStats *out);

/* Fault-injection helper for testing network partitions and stale-leader fencing.
 * When `partitioned != 0`, this node drops all inbound and outbound peer RPC traffic. */
void raft_node_set_partitioned(RaftNodeHandle *node, int partitioned);

/* Standalone HTTP/1.1 + AWS SigV4 `db_object_store_ops` client backed by Bedrock's
 * Z3-verified `s3-crypto.rkt` & `s3-http.rkt` symbols already in `libsqlite_mvcc.a`.
 * Supports `s3://bucket/prefix?endpoint=http://host:port&region=...&access_key=...&secret_key=...`.
 * Returns opaque context (destroy via `(*out_ops)->destroy(ctx)`), or NULL on error. */
void *raft_s3_http_open_uri(const char *uri,
                            const db_object_store_ops **out_ops,
                            char *out_prefix,
                            size_t prefix_cap);

/* Optional fault-injection toggle on a `raft_s3_http_open_uri` client (1 = fail all S3 calls). */
void raft_s3_http_set_offline(void *s3_ctx, int offline);

#ifdef __cplusplus
}
#endif

#endif /* MVCC_RAFT_STORE_H */
