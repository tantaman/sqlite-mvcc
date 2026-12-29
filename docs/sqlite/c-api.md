# C API, PRAGMAs & Compatibility

MVCC SQLite exposes two C APIs from a single header, [`include/mvcc_sqlite.h`](../../include/mvcc_sqlite.h):

1. **The `sqlite3_*` API** (~150 functions) with SQLite-compatible names, signatures, result codes, and constants.
2. **The concurrency-first `db_*` API**, which makes the shared engine, per-thread worker, transaction mode, cooperative yields, and SSI conflicts explicit.

Link against `build/libsqlite_mvcc.a` or `build/libsqlite_mvcc.dylib` (`.so` on Linux):

```sh
cc -O2 -Iinclude app.c build/libsqlite_mvcc.a -lpthread -lm -o app
```

## The `sqlite3_*` C API

| Area | Functions |
|:--|:--|
| **Connections** | `sqlite3_open`, `sqlite3_open_v2` (`READONLY` / `READWRITE` / `CREATE` / `MEMORY` / `URI` / `SHAREDCACHE` / `PRIVATECACHE` flags), `sqlite3_close`, `sqlite3_close_v2`, `sqlite3_db_filename`, `sqlite3_db_readonly`, `sqlite3_db_config`, `sqlite3_limit`, `sqlite3_get_autocommit`, `sqlite3_txn_state`, `sqlite3_interrupt`, `sqlite3_is_interrupted`, `sqlite3_db_release_memory`, `sqlite3_db_cacheflush`, `sqlite3_file_control` |
| **Run SQL** | `sqlite3_exec` (with row callback), `sqlite3_complete` |
| **Prepare** | `sqlite3_prepare`, `sqlite3_prepare_v2`, `sqlite3_prepare_v3`, `sqlite3_sql`, `sqlite3_expanded_sql`, `sqlite3_stmt_readonly`, `sqlite3_stmt_isexplain`, `sqlite3_stmt_busy`, `sqlite3_stmt_status`, `sqlite3_next_stmt`, `sqlite3_db_handle` |
| **Bind** | `sqlite3_bind_null` / `int` / `int64` / `double` / `text` / `text64` / `blob` / `blob64` / `zeroblob` / `zeroblob64` / `value`, plus rich-type extensions `sqlite3_bind_bool` / `uuid` / `json` / `array_json`, `sqlite3_bind_parameter_count` / `index` / `name`, `sqlite3_clear_bindings`. Named (`:x`, `@x`, `$x`) and numbered (`?1`) parameters. |
| **Step** | `sqlite3_step` (returns `SQLITE_ROW` / `SQLITE_DONE`), `sqlite3_reset`, `sqlite3_finalize` |
| **Result columns** | `sqlite3_column_count`, `sqlite3_data_count`, `sqlite3_column_name`, `sqlite3_column_type`, `sqlite3_column_subtype`, `sqlite3_column_int` / `int64` / `double` / `text` / `blob` / `bytes` / `value`, `sqlite3_column_decltype`, `sqlite3_column_database_name` / `table_name` / `origin_name`, `sqlite3_column_text_span` (MVCC zero-copy extension) |
| **Errors & counters** | `sqlite3_errmsg`, `sqlite3_errcode`, `sqlite3_extended_errcode`, `sqlite3_extended_result_codes`, `sqlite3_errstr`, `sqlite3_error_offset`, `sqlite3_changes`, `sqlite3_changes64`, `sqlite3_total_changes`, `sqlite3_total_changes64`, `sqlite3_last_insert_rowid`, `sqlite3_set_last_insert_rowid` |
| **User functions & collations** | `sqlite3_create_function`, `sqlite3_create_function_v2` (scalar and aggregate), `sqlite3_create_collation`, `sqlite3_create_collation_v2`, all `sqlite3_value_*` and `sqlite3_result_*`, `sqlite3_user_data`, `sqlite3_context_db_handle`, `sqlite3_aggregate_context`, `sqlite3_get_auxdata` / `set_auxdata` |
| **Hooks** | `sqlite3_commit_hook`, `sqlite3_rollback_hook`, `sqlite3_update_hook`, `sqlite3_wal_hook`, `sqlite3_set_authorizer`, `sqlite3_trace`, `sqlite3_trace_v2`, `sqlite3_progress_handler` |
| **Busy handling** | `sqlite3_busy_handler`, `sqlite3_busy_timeout` (see [Conflict handling](concurrency.md#handling-a-conflict)) |
| **WAL & backup** | `sqlite3_wal_checkpoint`, `sqlite3_wal_checkpoint_v2`, `sqlite3_wal_autocheckpoint`, `sqlite3_backup_init` / `step` / `finish` / `remaining` / `pagecount` |
| **MVCC & object-storage extensions** | `sqlite3_mvcc_stats`, `sqlite3_mvcc_sync_remote`, `sqlite3_mvcc_head_etag`, `sqlite3_mvcc_set_head_etag`, `sqlite3_mvcc_head_snapshot`, `sqlite3_mvcc_apply_remote_head`, `sqlite3_mvcc_notify_etag`, `sqlite3_mvcc_gc_objects`, `sqlite3_mvcc_sweep_objects` (all schema-addressed; `zSchema = NULL` or `"main"` targets main, or an `ATTACH`ed alias) |
| **Library** | `sqlite3_initialize`, `sqlite3_shutdown`, `sqlite3_config`, `sqlite3_libversion`, `sqlite3_libversion_number`, `sqlite3_sourceid`, `sqlite3_threadsafe`, `sqlite3_compileoption_used` / `get`, `sqlite3_sleep`, `sqlite3_malloc` / `malloc64` / `realloc` / `realloc64` / `free`, `sqlite3_mprintf` / `snprintf` and `v` variants, `sqlite3_stricmp` / `strnicmp` |

### Semantics you can rely on

- **ABI constants:** Result codes, extended result codes, column types, and open flags match SQLite's numeric values.
- **Shared engine per path:** Opening the same path twice with `sqlite3_open` in one process returns two connections on **one shared engine**, allowing concurrent transactions on the same database. Pass `SQLITE_OPEN_PRIVATECACHE` to isolate an engine instance (useful for simulating multiple nodes against an `s3://` or `mem://` bucket).
- **Shutdown:** `sqlite3_shutdown()` frees the memory that the library keeps for the whole process, and the library can be used again afterwards. Call it before `dlclose`, from one thread, once every connection is closed. The tables and timer thread that object storage uses stay allocated, so `dlclose` is only safe when object storage was not used.
- **Threading mode:** `sqlite3_threadsafe()` returns **`2` (multi-thread)** (`THREADSAFE=2`). Multiple threads can use distinct `sqlite3*` connections on the same database concurrently, and `sqlite3_interrupt()` is cross-thread safe, but a single `sqlite3*` or `sqlite3_stmt*` handle must not be shared across threads without external locking.
- **Durability:** Default is `PRAGMA synchronous=NORMAL`, matching SQLite's `WAL + NORMAL` profile — corruption-proof under power loss via the anchored dual-meta protocol, auto-`fsync`ing every 256 written pages and on close, while power loss may roll back unsynced commits since the last barrier. Set `PRAGMA synchronous=FULL` to `fsync` every commit before `COMMIT` returns (plain `fsync` on macOS, matching SQLite with `fullfsync=OFF`), or `PRAGMA synchronous=EXTRA` / `PRAGMA fullfsync=ON` for `F_FULLFSYNC` on macOS.

## Supported `PRAGMA`s

| Category | `PRAGMA`s |
|:--|:--|
| **Schema introspection** | `table_info`, `table_xinfo`, `index_list`, `foreign_key_list`, `database_list` |
| **Storage & durability** | `journal_mode` (returns `mvcc-cow` or `memory`), `synchronous` (`OFF` / `NORMAL` / `FULL` / `EXTRA`; default `NORMAL`), `fullfsync`, `user_version`, `page_size` (4096), `encoding` (`UTF-8`), `cache_size`, `wal_checkpoint`, `shrink_memory`, `integrity_check`, `quick_check` |
| **Execution** | `busy_timeout`, `foreign_keys`, `defer_foreign_keys` |
| **MVCC & object-storage extensions** | `mvcc_stats`, `page_cache_stats`, `sync_remote`, `sync_ms`, `max_stale_ms`, `branches`, `snapshots`, `branch_sweep` |
| **Hybrid search extensions** | `fts_info`, `fts_optimize`, `vec_info`, `vec_compact`, `vec_rebuild` — see [Hybrid Search](hybrid-search.md) |

Schema-qualified forms such as `PRAGMA attached.sync_remote` or `PRAGMA attached.page_cache_stats` target an `ATTACH`ed database.

## File format

**The on-disk file format is specific to MVCC SQLite.** Format 5 uses 4 KiB pages with CRC32, dual alternating metadata slots, tagged references for leaf nodes and single-frame pages, and extended SQLite serial types `10`/`11` for first-class rich types (`BOOLEAN`, `UUID`, `JSON`/`JSONB`, `ENUM`, `ARRAY` — see [Rich Data Types & Extended `ALTER TABLE`](types-and-alter.md)). The multi-process shared-memory sidecar uses `MVCCSHM3` (24 KiB).

Opening a stock SQLite database fails immediately with `SQLITE_NOTADB` (`DB_NOTADB`, code 26) without modifying the file or touching `-shm`. To migrate an existing SQLite database, dump and replay SQL:

```sh
sqlite3 old.db .dump | ./bin/sqlite-mvcc new.db
```

Use the same engine build across processes opening the same local database file.

## The `db_*` API

For applications that manage their own threads, event loops, object storage, branching, or logical replication, the `db_*` API exposes the engine directly:

```c
db_engine *eng;   db_engine_open("app.db", 0, &eng);        /* thread-safe, share across threads */

/* per OS thread: */
db_worker *w = db_worker_create(0);                          /* 0 = default yield quantum (16) */
db_conn   *c;     db_conn_open(eng, w, &c);

for (;;) {                                                   /* optimistic retry loop */
    db_begin(c, DB_READ_WRITE);                              /* or DB_READ_ONLY */
    db_exec(c, "UPDATE rows SET n = n + 1 WHERE id = 7", NULL);
    int rc = db_commit(c);
    if (rc == DB_OK) break;
    if (rc != DB_CONFLICT) { /* real error: db_errmsg(c) */ break; }
    /* DB_CONFLICT: transaction is already rolled back; retry on a fresh snapshot */
}
```

| Area | Functions |
|:--|:--|
| **Engine** | `db_engine_open`, `db_engine_open_object`, `db_engine_open_object_ex`, `db_engine_close`, `db_engine_checkpoint`, `db_engine_set_max_snapshot_lag`, `db_engine_stats`, `db_engine_reclaim_epoch` |
| **Worker** (one per OS thread) | `db_worker_create(yield_quantum)`, `db_worker_create_async(yield_quantum, fiber_stack_bytes)`, `db_worker_set_time_slice`, `db_worker_set_wake_cb`, `db_worker_destroy`, `db_worker_tick`, `db_worker_run`, `db_worker_poll`, `db_worker_next_ready`, `db_worker_yield_count`, `db_worker_wait_count`, `db_worker_ready_count`, `db_worker_io_wait_count` |
| **Connection** | `db_conn_open(engine, worker, &conn)`, `db_conn_close`, `db_conn_sqlite3(conn)`, `db_begin(conn, DB_READ_ONLY \| DB_READ_WRITE)`, `db_commit`, `db_rollback`, `db_exec`, `db_errmsg`, `db_errcode`, `db_changes`, `db_last_insert_rowid` |
| **Statements** | `db_prepare`, `db_bind_null` / `int64` / `double` / `text` / `blob` / `bool` / `uuid` / `json` / `array_json`, `db_step`, `db_step_blocking`, `db_reset`, `db_finalize` |
| **Columns** | `db_column_count` / `name` / `type` / `subtype` (`DB_SUBTYPE_*`) / `int64` / `double` / `text` / `blob` / `bytes` / `bool` / `uuid`, and zero-copy `db_column_text_span` |
| **Object storage** | `db_engine_sync_remote`, `db_engine_flush`, `db_engine_set_commit_policy`, `db_engine_set_sync_policy`, `db_engine_head_etag`, `db_engine_notify_etag`, `db_engine_apply_remote_head`, `db_engine_set_commit_notify`, `db_engine_set_remote_sync_notify`, `db_engine_gc_objects`, `db_engine_obj_stats`, `db_engine_evict_cache` — see [Object Storage](object-storage.md) |
| **Branching & diff** | `db_engine_branch_create` / `delete` / `list` / `reset` / `promote`, `db_engine_snapshot_create` / `delete` / `list`, `db_engine_diff`, `db_engine_sweep_objects` — see [Branching, Snapshots & Diff](branching.md) |
| **Replication & CDC** | `db_repl_durable_lsn`, `db_repl_db_id`, `db_repl_slot_create` / `get` / `drop` / `advance`, `db_repl_prune`, `db_repl_snapshot_open` / `lsn` / `next_batch` / `close`, `db_repl_read`, `db_repl_batch_*`, `db_repl_decode`, `db_repl_apply`, `db_repl_applied_lsn` — see [Logical Replication & CDC](replication-cdc.md) |

### Key additions over `sqlite3_*`

- **`DB_CONFLICT` (103):** Dedicated return code from `db_commit` (and autocommit `db_step`). On conflict, the transaction is already cleaned up so a subsequent `db_rollback` is a safe no-op.
- **`db_stats` (`db_engine_stats`):** Exposes `commits`, `group_commits`, `conflicts`, `commit_seq`, `active_snapshots`, `fsyncs`, `checkpoints`, `wal_bytes`, `epoch_retired`, `epoch_reclaimed`, and `max_snapshot_lag`.
- **`db_engine_set_max_snapshot_lag(engine, n)`:** Aborts transactions whose snapshot falls more than `n` commits behind.
- **Cooperative stepping & async I/O:** `db_step` returns `DB_YIELD` (102) on quantum expiration, or when a time slice (`db_worker_set_time_slice`) is used up, and `DB_WAIT_IO` (104) on object-storage page misses when running on an async worker (`db_worker_create_async`). Use `db_step_blocking` if you do not need cooperative multiplexing. See [Concurrency & Transactions](concurrency.md#cooperative-stepping-and-async-fibers).
- **Zero-copy spans:** `db_column_text_span` and `sqlite3_column_text_span` return a direct `(ptr, len)` into the pinned B+Tree leaf page (valid until next `step`, `reset`, or `finalize`; not guaranteed NUL-terminated).
- **Interop handle:** `db_conn_sqlite3(conn)` returns the underlying `sqlite3*` handle (for registering authorizers, UDFs, or calling `sqlite3_interrupt`).

Return codes: `DB_OK` (0), `DB_ERROR` (1), `DB_ABORT` (4), `DB_NOMEM` (7), `DB_READONLY` (8), `DB_CORRUPT` (11), `DB_NOTFOUND` (12), `DB_CANTOPEN` (14), `DB_CONSTRAINT` (19), `DB_MISUSE` (21), `DB_NOTADB` (26), `DB_ROW` (100), `DB_DONE` (101), `DB_YIELD` (102), `DB_CONFLICT` (103), `DB_WAIT_IO` (104).

A complete multi-threaded example is in [`sqlite/examples/concurrent_writers.c`](../../sqlite/examples/concurrent_writers.c).

## The `sqlite-mvcc` CLI

```sh
./bin/sqlite-mvcc [OPTIONS] [FILENAME [SQL]]
```

- **Options:** `-header` / `--header`, `-noheader`, `-list`, `-csv`, `-box`, `-branch NAME` / `--branch NAME`, `-snapshot NAME` / `--snapshot NAME`, `-sync-ms N` / `--sync-ms N`, `-max-stale-ms N|off` / `--max-stale-ms N|off`, `-version` / `--version`.
- **REPL dot-commands:** `.tables`, `.schema [TABLE]`, `.headers on|off`, `.mode list|csv|box`, `.stats`, `.checkpoint`, `.sync`, `.branches`, `.branch ...`, `.snapshots`, `.snapshot ...`, `.diff <a|@snap> <b|@snap>`, `.sweep [grace_ms]`, `.help`, `.quit` / `.exit`.

## What is not supported

Check these gaps before adopting the engine:

**SQL**

- `FTS3/4/5`, `R*Tree`, and custom virtual tables (native full-text BM25 and vector search are built in via `CREATE INDEX ... USING fts(...)` / `USING vec_flat(...)` / `USING vec_ivf(...)`; see [Hybrid Search](hybrid-search.md))
- `INSTEAD OF` triggers on views (`CREATE [TEMP] VIEW` / `DROP VIEW` are supported)
- Statistics: `ANALYZE` is accepted as a no-op and there is no `sqlite_stat1` table (the planner estimates index ranges directly)
- Tables with more than 64 columns
- Most `WHERE` clauses on partial indexes: `CREATE [UNIQUE] INDEX ... WHERE` takes terms joined by `AND`, each `column IS [NOT] NULL` or `column <op> literal`. Terms that need a type conversion or a collation other than `BINARY` are refused
- Row values other than `(a, b, ...) <op> (x, y, ...)` with `=`, `<>`, `<`, `<=`, `>`, `>=`: no `IN`, `BETWEEN`, `IS`, or subqueries

**Behavioral differences**

- **Partial indexes** are kept up to date and enforce `UNIQUE`, but queries do not read them yet, so they do not make a `SELECT` faster. `INDEXED BY` one is ignored, and `ON CONFLICT (col)` matches one without repeating its `WHERE`.
- **CTEs:** CTE rows are materialized (`MATERIALIZED` / `NOT MATERIALIZED` hints are accepted). Unbounded recursive CTEs fail with `SQLITE_NOMEM` once materialized rows exceed 1 GiB (`CTE_MEM_LIMIT` in [`sqlite/sql-cte-exec.rkt`](../../sqlite/sql-cte-exec.rkt)).
- **Generated columns:** `[GENERATED ALWAYS] AS (expr) [VIRTUAL | STORED]` columns are computed on write (including `VIRTUAL`) and stored in the row; `PRAGMA table_info` hides them and `PRAGMA table_xinfo` reports `hidden=2` (`VIRTUAL`) or `hidden=3` (`STORED`).
- **`WITHOUT ROWID` tables:** Stored natively as a PK-clustered CoW `kbtree` (with no hidden rowid allocation), so concurrent disjoint-PK transactions commit without false SSI conflicts, range scans read contiguous leaves, and small commits fit in Tier-1 inline `meta/head` deltas. Secondary indexes store the encoded primary key suffix; FTS indexes, vector indexes, and custom collations on primary-key columns are not supported on `WITHOUT ROWID` tables.

**C API**

- Virtual-table API (`sqlite3_create_module`, `sqlite3_declare_vtab`)
- Incremental blob I/O (`sqlite3_blob_*`), `sqlite3_serialize` / `sqlite3_deserialize`
- Custom window-function registration (`sqlite3_create_window_function`); built-in SQL window functions work
- UTF-16 entry points (`sqlite3_open16`, `sqlite3_prepare16_v2`, …)
- VFS API (`sqlite3_vfs_*`), `sqlite3_status`, `sqlite3_db_status`, `sqlite3_test_control`, `sqlite3_unlock_notify`, `sqlite3_auto_extension`, `sqlite3_get_table`, `sqlite3_bind_pointer` / `sqlite3_result_pointer`

**Files**

- Reading or writing the stock SQLite file format (fails with `SQLITE_NOTADB` / `DB_NOTADB`).
