/*
 * sqlite/wasm/wasm_platform.h — Internal declarations shared between
 * wasm_platform.c and wasm_cli.c for freestanding wasm32 builds.
 *
 * Notice that all size/length arguments use uint64_t to match the exact
 * signatures imported by `sqlite/engine/platform.brk` and `sqlite/bytes.rkt`.
 */
#ifndef SQLITE_WASM_PLATFORM_H
#define SQLITE_WASM_PLATFORM_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdarg.h>

/* Host imports (provided by JS in browser/Worker or Node) */
__attribute__((import_module("env"), import_name("host_write")))
extern void host_write(int32_t stream, const uint8_t *buf, uint32_t len);

__attribute__((import_module("env"), import_name("host_unix_millis")))
extern int64_t host_unix_millis(void);

__attribute__((import_module("env"), import_name("host_local_offset_seconds")))
extern int64_t host_local_offset_seconds(int64_t unix_sec);

__attribute__((import_module("env"), import_name("host_io_exists")))
extern int32_t host_io_exists(const uint8_t *path, uint32_t path_len);

__attribute__((import_module("env"), import_name("host_io_open")))
extern int32_t host_io_open(const uint8_t *path, uint32_t path_len, int32_t read_only);

__attribute__((import_module("env"), import_name("host_io_close")))
extern int32_t host_io_close(int32_t fd);

__attribute__((import_module("env"), import_name("host_io_pread")))
extern int64_t host_io_pread(int32_t fd, uint8_t *buf, uint32_t len, int64_t off);

__attribute__((import_module("env"), import_name("host_io_pwrite")))
extern int64_t host_io_pwrite(int32_t fd, const uint8_t *buf, uint32_t len, int64_t off);

__attribute__((import_module("env"), import_name("host_io_sync")))
extern int32_t host_io_sync(int32_t fd);

__attribute__((import_module("env"), import_name("host_io_size")))
extern int64_t host_io_size(int32_t fd);

__attribute__((import_module("env"), import_name("host_io_truncate")))
extern int32_t host_io_truncate(int32_t fd, int64_t size);

/* Object-storage host imports (R2 / S3 over HTTP in browser Worker or Node) */
__attribute__((import_module("env"), import_name("host_obj_open")))
extern int32_t host_obj_open(const uint8_t *uri, uint32_t uri_len);

__attribute__((import_module("env"), import_name("host_obj_close")))
extern void host_obj_close(int32_t handle);

__attribute__((import_module("env"), import_name("host_obj_get_head")))
extern int32_t host_obj_get_head(int32_t handle,
                                 const uint8_t *inm_etag, uint32_t inm_len,
                                 uint8_t *out_data, uint32_t dcap,
                                 uint8_t *out_etag, uint32_t ecap,
                                 uint32_t *out_etag_len);

__attribute__((import_module("env"), import_name("host_obj_read_page")))
extern int32_t host_obj_read_page(int32_t handle, uint64_t seg_id, uint64_t page_idx,
                                  uint8_t *out_buf, uint32_t out_cap);

__attribute__((import_module("env"), import_name("host_obj_put_seg")))
extern int32_t host_obj_put_seg(int32_t handle, uint64_t seg_id,
                                const uint8_t *data, uint32_t len);

__attribute__((import_module("env"), import_name("host_obj_cas_head")))
extern int32_t host_obj_cas_head(int32_t handle,
                                 const uint8_t *exp_etag, uint32_t exp_len,
                                 const uint8_t *data, uint32_t len,
                                 uint8_t *out_etag, uint32_t ecap);

__attribute__((import_module("env"), import_name("host_obj_delete_seg")))
extern int32_t host_obj_delete_seg(int32_t handle, uint64_t seg_id);

__attribute__((import_module("env"), import_name("host_obj_set_head_rel_key")))
extern int32_t host_obj_set_head_rel_key(int32_t handle,
                                         const uint8_t *rel, uint32_t rel_len);

__attribute__((import_module("env"), import_name("host_obj_get_meta")))
extern int32_t host_obj_get_meta(int32_t handle,
                                 const uint8_t *rel, uint32_t rel_len,
                                 uint8_t *out_data, uint32_t dcap,
                                 uint8_t *out_etag, uint32_t ecap,
                                 uint32_t *out_etag_len);

__attribute__((import_module("env"), import_name("host_obj_cas_meta")))
extern int32_t host_obj_cas_meta(int32_t handle,
                                 const uint8_t *rel, uint32_t rel_len,
                                 const uint8_t *exp_etag, uint32_t exp_len,
                                 const uint8_t *data, uint32_t len,
                                 uint8_t *out_etag, uint32_t ecap);

__attribute__((import_module("env"), import_name("host_obj_delete_meta")))
extern int32_t host_obj_delete_meta(int32_t handle,
                                    const uint8_t *rel, uint32_t rel_len);

/* Cold-cache faulting arm status code for async Workers/DO R2 round drivers */
#define DB_OBJ_MISS          (-5)
#define WASM_MISS_KIND_HEAD    0
#define WASM_MISS_KIND_PAGE    1

uint32_t wasm_obj_miss_count(void);
int32_t  wasm_obj_miss_handle(uint32_t idx);
int32_t  wasm_obj_miss_kind(uint32_t idx);
uint64_t wasm_obj_miss_seg(uint32_t idx);
uint64_t wasm_obj_miss_page(uint32_t idx);
void     wasm_obj_clear_misses(void);
int32_t  sqlite_obj_has_misses(void);
void     sqlite_obj_clear_misses(void);

/* Freestanding allocator (backed by Bedrock's wasm32 memory.grow heap) */
void *malloc(uint64_t size);
void *calloc(uint64_t nmemb, uint64_t size);
void *realloc(void *ptr, uint64_t size);
void  free(void *ptr);
int32_t posix_memalign(void **memptr, uint64_t alignment, uint64_t size);

/* Freestanding string / memory / ctype helpers matching platform.brk */
void *memchr(const void *s, int32_t c, uint64_t n);
int32_t memcmp(const void *s1, const void *s2, uint64_t n);
void *memcpy(void *dst, const void *src, uint64_t n);
void *memmove(void *dst, const void *src, uint64_t n);
void *memset(void *dst, int32_t c, uint64_t n);

int32_t isalnum(int32_t c);
int32_t isalpha(int32_t c);
int32_t isdigit(int32_t c);
int32_t isspace(int32_t c);
int32_t isxdigit(int32_t c);
int32_t tolower(int32_t c);
int32_t toupper(int32_t c);

int32_t strcmp(const char *a, const char *b);
int32_t strcasecmp(const char *a, const char *b);
int32_t strncmp(const char *a, const char *b, uint64_t n);
int32_t strncasecmp(const char *a, const char *b, uint64_t n);
char *strcpy(char *dst, const char *src);
uint64_t strlen(const char *s);
uint64_t strnlen(const char *s, uint64_t maxlen);
char *strchr(const char *s, int32_t c);
char *strrchr(const char *s, int32_t c);
char *strstr(const char *haystack, const char *needle);
int64_t strtoll(const char *nptr, char **endptr, int32_t base);
uint64_t strtoull(const char *nptr, char **endptr, int32_t base);
double strtod(const char *nptr, char **endptr);
int32_t atoi(const char *s);

int32_t snprintf(char *buf, uint64_t len, const char *fmt, ...);
int32_t wasm_vsnprintf(char *buf, uint64_t len, const char *fmt, va_list ap);
char *wasm_strdup(const char *s);

/* Formatted output helpers to host stdout (1) / stderr (2) */
void wasm_out_bytes(int32_t stream, const char *s, uint32_t len);
void wasm_out_str(int32_t stream, const char *s);
void wasm_out_ch(int32_t stream, char c);
void wasm_printf(int32_t stream, const char *fmt, ...);

/* MVCC SQLite C API subset used by wasm_cli.c */
#define DB_OK                 0
#define DB_ERROR              1
#define DB_NOMEM              7
#define DB_READONLY           8
#define DB_CORRUPT           11
#define DB_NOTFOUND          12
#define DB_CANTOPEN          14
#define DB_CONSTRAINT        19
#define DB_MISUSE            21
#define DB_NOTADB            26
#define DB_ROW              100
#define DB_DONE             101
#define DB_CONFLICT         103
#define SQLITE_NULL           5
#define SQLITE_OPEN_READWRITE 0x00000002
#define SQLITE_OPEN_CREATE    0x00000004

/* Persistent object-storage branching, immutable snapshots, diff & sweep */
#define DB_REF_BRANCH                 0
#define DB_REF_SNAPSHOT               1

#define DB_PROMOTE_FAST_FORWARD       0
#define DB_PROMOTE_FORCE              1

#define DB_DIFF_DEFAULT               0
#define DB_DIFF_INCLUDE_ADD_DROP_ROWS 1

#define DB_DIFF_TABLE_ADD             1
#define DB_DIFF_TABLE_DROP            2
#define DB_DIFF_TABLE_SCHEMA          3
#define DB_DIFF_INDEX_ADD             4
#define DB_DIFF_INDEX_DROP            5
#define DB_DIFF_ROW_INSERT            6
#define DB_DIFF_ROW_DELETE            7
#define DB_DIFF_ROW_UPDATE            8

typedef struct db_engine db_engine;
typedef struct db_worker db_worker;
typedef struct db_conn   db_conn;
typedef struct db_stmt   db_stmt;

typedef struct db_stats {
    uint64_t commits;
    uint64_t group_commits;
    uint64_t conflicts;
    uint64_t commit_seq;
    uint64_t active_snapshots;
    uint64_t fsyncs;
    uint64_t checkpoints;
    uint64_t wal_bytes;
    uint64_t epoch_retired;
    uint64_t epoch_reclaimed;
    uint64_t max_snapshot_lag;
} db_stats;

typedef struct db_branch_info {
    const char *name;
    const char *parent;
    int32_t     parent_is_snapshot;
    uint64_t    fork_txid;
    uint64_t    created_at_ms;
} db_branch_info;

typedef struct db_snapshot_info {
    const char *name;
    const char *source_branch;
    uint64_t    txid;
    uint64_t    created_at_ms;
} db_snapshot_info;

typedef struct db_sweep_stats {
    uint64_t branches_scanned;
    uint64_t snapshots_scanned;
    uint64_t live_segs;
    uint64_t segs_deleted;
    uint64_t heads_deleted;
    uint64_t segs_kept_grace;
    uint64_t segs_dropped_live;
} db_sweep_stats;

/* Note: matches `sqlite/engine/storage.brk` where `old-len` and `new-len` are `u64`
 * (8 bytes on wasm32, unlike 32-bit `size_t`). */
typedef struct db_diff_entry {
    int32_t        kind;
    uint32_t       table_id;
    int64_t        rowid;
    const char    *name;
    const uint8_t *old_bytes;
    uint64_t       old_len;
    const uint8_t *new_bytes;
    uint64_t       new_len;
} db_diff_entry;

typedef struct db_diff_stats {
    uint64_t entry_count;
    uint64_t subtrees_pruned;
    uint64_t pages_loaded;
} db_diff_stats;

#if defined(__wasm32__)
_Static_assert(sizeof(db_branch_info) == 32, "db_branch_info wasm32 ABI mismatch");
_Static_assert(offsetof(db_branch_info, fork_txid) == 16, "db_branch_info.fork_txid offset mismatch");
_Static_assert(sizeof(db_snapshot_info) == 24, "db_snapshot_info wasm32 ABI mismatch");
_Static_assert(offsetof(db_snapshot_info, txid) == 8, "db_snapshot_info.txid offset mismatch");
_Static_assert(sizeof(db_sweep_stats) == 56, "db_sweep_stats wasm32 ABI mismatch");
_Static_assert(sizeof(db_diff_entry) == 48, "db_diff_entry wasm32 ABI mismatch");
_Static_assert(offsetof(db_diff_entry, old_len) == 24, "db_diff_entry.old_len offset mismatch");
_Static_assert(offsetof(db_diff_entry, new_bytes) == 32, "db_diff_entry.new_bytes offset mismatch");
_Static_assert(offsetof(db_diff_entry, new_len) == 40, "db_diff_entry.new_len offset mismatch");
_Static_assert(sizeof(db_diff_stats) == 24, "db_diff_stats wasm32 ABI mismatch");
#endif

typedef int32_t (*db_branch_list_cb)(void *user_data, const db_branch_info *info);
typedef int32_t (*db_snapshot_list_cb)(void *user_data, const db_snapshot_info *info);
typedef int32_t (*db_diff_cb)(void *user_data, const db_diff_entry *entry);

extern const char *sqlite3_libversion(void);
extern const char *sqlite3_errstr(int32_t rc);
extern int32_t db_engine_open(const char *path, int32_t flags, db_engine **out_engine);
extern int32_t db_engine_close(db_engine *engine);
extern int32_t db_engine_checkpoint(db_engine *engine, uint64_t *out_frames_written);
extern int32_t db_engine_sync_remote(db_engine *engine, int32_t *out_updated);
extern int64_t db_engine_gc_objects(db_engine *engine, int32_t compact, uint64_t min_keep_txid);
extern int32_t db_engine_branch_create(db_engine *engine, const char *new_name,
                                       int32_t src_ref_kind, const char *src_name);
extern int32_t db_engine_branch_delete(db_engine *engine, const char *name);
extern int32_t db_engine_branch_list(db_engine *engine, db_branch_list_cb cb, void *user_data);
extern int32_t db_engine_branch_reset(db_engine *engine, const char *target_branch,
                                      int32_t src_ref_kind, const char *src_name);
extern int32_t db_engine_branch_promote(db_engine *engine, const char *src_branch,
                                        const char *target_branch, int32_t flags);
extern int32_t db_engine_snapshot_create(db_engine *engine, const char *snap_name,
                                         const char *src_branch);
extern int32_t db_engine_snapshot_delete(db_engine *engine, const char *snap_name);
extern int32_t db_engine_snapshot_list(db_engine *engine, db_snapshot_list_cb cb, void *user_data);
extern int32_t db_engine_diff(db_engine *engine,
                              int32_t a_ref_kind, const char *a_name,
                              int32_t b_ref_kind, const char *b_name,
                              int32_t flags,
                              db_diff_cb cb, void *user_data,
                              db_diff_stats *out_stats);
extern int32_t db_engine_sweep_objects(db_engine *engine, int64_t grace_ttl_ms,
                                       db_sweep_stats *out_stats);
extern int32_t db_engine_stats(db_engine *engine, db_stats *out_stats);
extern void    db_engine_reclaim_epoch(void);
extern int32_t db_conn_open(db_engine *engine, db_worker *worker, db_conn **out_conn);
extern int32_t db_conn_close(db_conn *conn);
extern const char *db_errmsg(db_conn *conn);
extern int32_t db_prepare(db_conn *conn, const char *sql, int32_t n_bytes,
                          db_stmt **out_stmt, const char **pz_tail);
extern int32_t db_bind_text(db_stmt *stmt, int32_t idx, const char *val, int32_t n_bytes);
extern int32_t db_step_blocking(db_stmt *stmt);
extern int32_t db_finalize(db_stmt *stmt);
extern int32_t db_column_count(db_stmt *stmt);
extern const char *db_column_name(db_stmt *stmt, int32_t col);
extern int32_t db_column_type(db_stmt *stmt, int32_t col);
extern const char *db_column_text(db_stmt *stmt, int32_t col);

#endif /* SQLITE_WASM_PLATFORM_H */
