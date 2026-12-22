/*
 * s3_store.h — Optional async S3 / object-storage backend for lang-maker MVCC SQLite.
 *
 * Provides:
 *   1. Pluggable async object-store vtable (`db_object_store_ops`)
 *   2. Built-in simulated-latency async in-memory object store (for tests & benchmarks)
 *   3. Built-in real async S3 HTTP/1.1 + optional dlopen libcurl HTTPS client with AWS SigV4
 *   4. Engine-facing async handle, single-flight coalescer, chunk ring cache,
 *      Tier-2 immutable local disk cache, and global waiter registry.
 */

#ifndef SQLITE_S3_STORE_H
#define SQLITE_S3_STORE_H

#include <stdint.h>
#include <stddef.h>

/* Shared client diagnostics & WASM MissIo faulting-arm hooks */
uint64_t sqlite_obj_shared_client_count(void);
int32_t  sqlite_obj_has_misses(void);
void     sqlite_obj_clear_misses(void);

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================================
 * 1. Pluggable Object Store Vtable & Status Codes
 * ========================================================================= */

#ifndef DB_OBJ_OK
#define DB_OBJ_OK            0
#define DB_OBJ_ERR          -1
#define DB_OBJ_CAS_CONFLICT -2  /* HTTP 412 Precondition Failed / 409 */
#define DB_OBJ_NOT_FOUND    -3  /* HTTP 404 Not Found */
#define DB_OBJ_NOT_MODIFIED -4  /* HTTP 304 Not Modified (If-None-Match matched) */
#define DB_OBJ_MISS         -5  /* Cold-cache faulting arm (WASM MissIo round retry) */
#define DB_OBJ_PENDING    -100  /* async request submitted; wait on req_id */
#endif

#ifndef DB_SYNC_STALE_DISABLED
#define DB_SYNC_STALE_DISABLED 0xFFFFFFFFU
#endif

#ifndef DB_OBJECT_STORE_OPS_DEFINED
#define DB_OBJECT_STORE_OPS_DEFINED

typedef void (*db_obj_complete_cb)(void *cb_ctx, int status,
                                   const uint8_t *data, uint64_t len,
                                   const char *etag, uint64_t etag_len);

/* `db_object_store_ops.flags`: engines on other nodes may hold read snapshots that this engine
 * cannot see (e.g. Raft followers). GC and VACUUM then never delete superseded segments inline;
 * they retire them to `meta/registry`, and a sweep deletes them after its grace period. */
#define DB_OBJ_STORE_HAS_REMOTE_READERS 1u

/* Keys, ETags and input data are borrowed until the method returns.
 * Backends that access these buffers asynchronously must first copy them.
 * The completion callback and its context remain valid until completion. */
typedef struct db_object_store_ops {
    int (*get_range_async)(void *ctx, const char *key, uint64_t offset, uint64_t length,
                           db_obj_complete_cb cb, void *cb_ctx);
    int (*get_head_async)(void *ctx, const char *key,
                          db_obj_complete_cb cb, void *cb_ctx);
    int (*put_async)(void *ctx, const char *key, const uint8_t *data, uint64_t len,
                     db_obj_complete_cb cb, void *cb_ctx);
    /* if_match_etag == NULL or etag_len == 0 => If-None-Match: * (create-if-absent) */
    int (*put_cas_async)(void *ctx, const char *key,
                         const char *if_match_etag, uint64_t etag_len,
                         const uint8_t *data, uint64_t len,
                         db_obj_complete_cb cb, void *cb_ctx);
    int (*delete_async)(void *ctx, const char *key,
                        db_obj_complete_cb cb, void *cb_ctx);
    void (*destroy)(void *ctx);
    /* Optional: conditional GET with If-None-Match (returns DB_OBJ_NOT_MODIFIED on 304).
     * May be NULL; falls back to unconditional get_head_async. */
    int (*get_head_if_none_match_async)(void *ctx, const char *key,
                                        const char *if_none_match_etag, uint64_t etag_len,
                                        db_obj_complete_cb cb, void *cb_ctx);
    /* Optional: DB_OBJ_STORE_* bits describing the store (0 = none). */
    uint32_t flags;
} db_object_store_ops;

/* =========================================================================
 * 2. Built-in Async Simulated-Latency In-Memory Object Store
 * ========================================================================= */

typedef struct db_obj_mem_stats {
    uint64_t gets;
    uint64_t puts;
    uint64_t cas_puts;
    uint64_t cas_conflicts;
    uint64_t deletes;
    uint64_t bytes_read;
    uint64_t bytes_written;
    uint64_t active_in_flight;
    uint64_t peak_in_flight;
} db_obj_mem_stats;

#endif /* DB_OBJECT_STORE_OPS_DEFINED */

void *db_object_store_mem_create(uint64_t latency_us, const db_object_store_ops **out_ops);
void  db_object_store_mem_retain(void *mem_ctx);
void  db_object_store_mem_destroy(void *mem_ctx);
void  db_object_store_mem_set_latency(void *mem_ctx, uint64_t latency_us);
void  db_object_store_mem_inject_fail_next(void *mem_ctx, int64_t fail_after); /* -1 disables */
void  db_object_store_mem_get_stats(void *mem_ctx, db_obj_mem_stats *out);

/* =========================================================================
 * 3. Engine-Facing Async Handle, Single-Flight Coalescer, Tier-2 Disk Cache
 *    & Global Waiter Registry
 * ========================================================================= */

typedef void (*sqlite_obj_wake_cb)(void *ctx, uint64_t req_id, int64_t status);

int64_t sqlite_obj_open_uri(const uint8_t *uri, uint64_t uri_len);
int64_t sqlite_obj_open_custom(const uint8_t *prefix, uint64_t prefix_len,
                               const db_object_store_ops *ops, void *ops_ctx,
                               int32_t take_ownership,
                               const uint8_t *cache_dir, uint64_t cache_dir_len,
                               uint64_t cache_mb, uint64_t chunk_pages);
void    sqlite_obj_close(int64_t handle);

/* Single-flight chunked page read:
 * Key format for segments: "<prefix>/seg/<16-hex-seg-id>.cow" (or "seg/<16-hex>.cow" if prefix empty).
 * Key format for head manifest: "<prefix>/meta/head" (or "meta/head").
 *
 * begin_read_page:
 *   Checks recent completed-chunk ring & Tier-2 disk cache first.
 *   If immediate hit: copies 4096 bytes into out_buf (zero-padded if short),
 *                     sets *out_req_id = 0, returns 4096 (or actual <= 4096).
 *   If miss: joins or starts single-flight async Range GET for aligned chunk
 *            [chunk_start .. chunk_start + chunk_pages*4096 - 1].
 *            Sets *out_req_id = req_id (with waiter ref held!), returns DB_OBJ_PENDING (-100).
 *   On fatal error: sets *out_req_id = 0, returns DB_OBJ_ERR (-1).
 */
int64_t sqlite_obj_begin_read_page(int64_t handle, uint64_t seg_id, uint64_t page_idx,
                                   uint8_t *out_buf, uint64_t out_cap, uint64_t *out_req_id);

/* After SuspendWait(req_id) returns, call finish_read_page to copy the page and release the waiter ref.
 * Returns bytes copied (0..4096) on success, or negative error code (< 0). */
int64_t sqlite_obj_finish_read_page(int64_t handle, uint64_t req_id, uint64_t page_idx,
                                    uint8_t *out_buf, uint64_t out_cap);

/* Copy up to max_pages contiguous 4096-byte frames starting at start_page from the completed chunk.
 * Returns bytes copied (multiple of 4096) on success, or negative error code (< 0).
 * Does NOT release req_id (caller must still call sqlite_obj_finish_read_page). */
int64_t sqlite_obj_copy_window_from_req(int64_t handle, uint64_t req_id,
                                        uint64_t start_page, uint64_t max_pages,
                                        uint8_t *out_buf, uint64_t out_cap);

/* Fire-and-forget async prefetch into single-flight + chunk ring + Tier-2 cache. */
void    sqlite_obj_prefetch_page(int64_t handle, uint64_t seg_id, uint64_t page_idx);

/* Async segment PUT (also populates chunk ring / Tier-2 disk cache on success). */
int64_t sqlite_obj_begin_put_seg(int64_t handle, uint64_t seg_id,
                                 const uint8_t *data, uint64_t len, uint64_t *out_req_id);
int32_t sqlite_obj_finish_op(int64_t handle, uint64_t req_id);

/* Async head manifest GET (returns bytes + etag, or DB_OBJ_NOT_MODIFIED on 304). */
int64_t sqlite_obj_begin_get_head(int64_t handle, uint64_t *out_req_id);
int64_t sqlite_obj_begin_get_head_cond(int64_t handle,
                                       const uint8_t *if_none_match_etag,
                                       uint64_t etag_len,
                                       uint64_t *out_req_id);
int64_t sqlite_obj_finish_get_head(int64_t handle, uint64_t req_id,
                                   uint8_t *out_data, uint64_t dcap,
                                   uint8_t *out_etag, uint64_t ecap,
                                   uint64_t *out_etag_len);

/* Async conditional head manifest PUT (expected_etag_len == 0 => If-None-Match: *). */
int64_t sqlite_obj_begin_cas_head(int64_t handle,
                                  const uint8_t *expected_etag, uint64_t expected_etag_len,
                                  const uint8_t *data, uint64_t len, uint64_t *out_req_id);
/* Returns >= 0 (new etag len written to out_etag), DB_OBJ_CAS_CONFLICT (-2), or DB_OBJ_ERR (-1). */
int64_t sqlite_obj_finish_cas_head(int64_t handle, uint64_t req_id,
                                   uint8_t *out_etag, uint64_t ecap);

/* Async segment DELETE (for background GC). Finish via sqlite_obj_finish_op. */
int64_t sqlite_obj_begin_delete_seg(int64_t handle, uint64_t seg_id, uint64_t *out_req_id);

/* Deferred segment GC queue (stores segments skipped due to racing readers or transient DELETE errors) */
void     sqlite_obj_defer_gc_seg(int64_t handle, uint64_t seg_id, uint64_t retired_at);
uint64_t sqlite_obj_deferred_gc_count(int64_t handle);
/* 1 if the store sets DB_OBJ_STORE_HAS_REMOTE_READERS, else 0. */
int32_t  sqlite_obj_has_remote_readers(int64_t handle);
uint64_t sqlite_obj_take_deferred_gc_seg(int64_t handle, uint64_t max_retired_at);
uint64_t sqlite_obj_peek_deferred_gc_seg(int64_t handle, uint64_t idx, uint64_t *out_retired_at);

/* Per-handle CSPRNG segment-ID salt & single-chunk cache eviction (for corrupt disk-cache self-heal) */
uint64_t sqlite_obj_seg_salt(int64_t handle);
void     sqlite_obj_evict_page_cache(int64_t handle, uint64_t seg_id, uint64_t page_idx);

/* Global waiter registry & blocking fallback hook */
void    sqlite_obj_register_waiter(uint64_t req_id, sqlite_obj_wake_cb wake_cb, void *ctx);
int64_t sqlite_obj_wait_blocking(uint64_t req_id);
int32_t sqlite_obj_req_is_ready(uint64_t req_id);

/* Barrier waiter primitives (backed by the global sharded ObjReq registry) */
uint64_t sqlite_obj_barrier_create(void);
void     sqlite_obj_barrier_complete(uint64_t req_id, int64_t status);
void     sqlite_obj_barrier_release(uint64_t req_id);

/* Lazy-started async monotonic timer primitive (returns a barrier req_id) */
uint64_t sqlite_obj_timer_create(uint64_t delay_ms);

/* Portable background flusher thread helper (for opt-in periodic S3 flush) */
typedef void (*sqlite_obj_flush_fn)(void *ctx);
void *sqlite_obj_flusher_start(sqlite_obj_flush_fn fn, void *ctx, uint32_t interval_ms);
void  sqlite_obj_flusher_set_interval(void *flusher, uint32_t interval_ms);
void  sqlite_obj_flusher_wake(void *flusher);
void  sqlite_obj_flusher_stop(void *flusher);

/* Per-handle branch/snapshot ref metadata & dynamic head relative key routing */
int32_t  sqlite_obj_set_ref_info(int64_t handle, int32_t ref_kind,
                                 const uint8_t *ref_name, uint64_t ref_len);
int32_t  sqlite_obj_get_ref_info(int64_t handle, int32_t *out_ref_kind,
                                 uint8_t *out_name, uint64_t cap, uint64_t *out_len);
int32_t  sqlite_obj_set_head_rel_key(int64_t handle,
                                     const uint8_t *rel_key, uint64_t rel_len);

/* Generic <prefix>/<rel_key> meta object operations (for meta/registry, meta/heads/<name>, meta/snaps/<name>) */
int64_t  sqlite_obj_begin_get_meta(int64_t handle,
                                   const uint8_t *rel_key, uint64_t rel_len,
                                   uint64_t *out_req_id);
int64_t  sqlite_obj_peek_req_len(int64_t handle, uint64_t req_id);
int64_t  sqlite_obj_finish_get_meta(int64_t handle, uint64_t req_id,
                                    uint8_t *out_data, uint64_t dcap,
                                    uint8_t *out_etag, uint64_t ecap,
                                    uint64_t *out_etag_len);
int64_t  sqlite_obj_begin_cas_meta(int64_t handle,
                                   const uint8_t *rel_key, uint64_t rel_len,
                                   const uint8_t *expected_etag, uint64_t expected_etag_len,
                                   const uint8_t *data, uint64_t len,
                                   uint64_t *out_req_id);
int64_t  sqlite_obj_begin_delete_meta(int64_t handle,
                                      const uint8_t *rel_key, uint64_t rel_len,
                                      uint64_t *out_req_id);

/* Monotonic clock & UTC wall clock in milliseconds, plus CSPRNG non-zero u64 ID */
uint64_t sqlite_obj_mono_ms(void);
uint64_t sqlite_obj_wall_ms(void);
uint64_t sqlite_obj_rand_u64(void);

/* URI commit policy parser (linger_ms, flush_ms, flush_max_commits) */
void sqlite_obj_parse_uri_policy(const uint8_t *uri, uint64_t uri_len,
                                 uint32_t *out_linger_ms,
                                 uint32_t *out_flush_ms,
                                 uint32_t *out_flush_max_commits);

/* URI read-sync policy parser (sync_ms, max_stale_ms).
 * Sets *out_max_stale_ms = DB_SYNC_STALE_DISABLED if omitted or "off"/"none"/"disabled". */
void sqlite_obj_parse_uri_sync_policy(const uint8_t *uri, uint64_t uri_len,
                                      uint32_t *out_sync_ms,
                                      uint32_t *out_max_stale_ms);

/* Stats snapshot */
typedef struct sqlite_obj_stats_t {
    uint64_t gets;
    uint64_t puts;
    uint64_t cas_puts;
    uint64_t cas_conflicts;
    uint64_t deletes;
    uint64_t disk_cache_hits;
    uint64_t ring_cache_hits;
    uint64_t coalesced_hits;
    uint64_t prefetches;
    uint64_t bytes_read;
    uint64_t bytes_written;
    uint64_t peak_in_flight;
} sqlite_obj_stats_t;

void sqlite_obj_get_stats(int64_t handle, sqlite_obj_stats_t *out);
void sqlite_obj_get_stats_raw(int64_t handle,
                              uint64_t *gets, uint64_t *puts,
                              uint64_t *cas_puts, uint64_t *cas_conflicts,
                              uint64_t *deletes, uint64_t *disk_hits,
                              uint64_t *ring_hits, uint64_t *coalesced,
                              uint64_t *prefetches, uint64_t *bytes_read,
                              uint64_t *bytes_written, uint64_t *peak_in_flight);

/* Shared client diagnostics & WASM MissIo faulting-arm hooks */
uint64_t sqlite_obj_shared_client_count(void);
int32_t  sqlite_obj_has_misses(void);
void     sqlite_obj_clear_misses(void);

#ifdef __cplusplus
}
#endif

#endif /* SQLITE_S3_STORE_H */
