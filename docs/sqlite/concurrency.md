# Concurrency & Transactions

Unlike stock SQLite's single-writer lock, MVCC SQLite executes readers and writers concurrently against immutable copy-on-write snapshots and validates serializability at commit time.

## Snapshot reads and commit-time SSI validation

`BEGIN`, `BEGIN DEFERRED`, `BEGIN IMMEDIATE`, `BEGIN EXCLUSIVE`, and `BEGIN CONCURRENT` all acquire a copy-on-write snapshot immediately without taking an exclusive write lock.

Each read-write transaction records the keys, index lookups, and key ranges it reads and writes. At `COMMIT`, the coordinator validates the transaction against every commit published since its snapshot to detect:

- **Write-write conflicts** on overlapping rows
- **Stale reads & write skew** (Serializable Snapshot Isolation / SSI)
- **Phantom reads** across scanned ranges
- **Schema conflicts** (creating/dropping an index or altering a table invalidates pending writes to that table; each transaction retains its snapshot's catalog until commit or rollback)

Disjoint updates against the same original snapshot commit without blocking each other. If validation fails, `COMMIT` returns **`SQLITE_BUSY_SNAPSHOT`** (extended code `517`, or `DB_CONFLICT` = `103` in the `db_*` API) and none of the transaction's writes become visible.

## Handling a conflict

From [`sqlite/examples/concurrent_writers.c`](../../sqlite/examples/concurrent_writers.c):

```c
sqlite3_exec(a, "BEGIN", ...);
sqlite3_exec(b, "BEGIN", ...);                    /* both get a snapshot; nobody blocks */
sqlite3_exec(a, "UPDATE acct SET bal = bal + 10 WHERE id = 1", ...);
sqlite3_exec(b, "UPDATE acct SET bal = bal + 20 WHERE id = 1", ...);

sqlite3_exec(a, "COMMIT", ...);                   /* SQLITE_OK (0) */
int rc = sqlite3_exec(b, "COMMIT", ...);          /* SQLITE_BUSY_SNAPSHOT (517) */
sqlite3_exec(b, "ROLLBACK", ...);                 /* then retry B on a fresh snapshot */
```

Rules for callers:

1. **In `sqlite3_*`, roll back and retry the whole transaction.** A failed `COMMIT` leaves the transaction open; call `ROLLBACK`, then restart from `BEGIN` on a fresh snapshot. Do not retry only `COMMIT`.
2. **In `db_*`, `DB_CONFLICT` already rolls back.** After `db_commit()` returns `DB_CONFLICT`, the aborted transaction is cleaned up automatically (`db_rollback()` is a safe no-op returning `DB_OK`); loop and call `db_begin()` again.
3. **Autocommit statements retry via busy handlers.** A bare `UPDATE`/`INSERT`/`DELETE` outside `BEGIN` invokes your registered `sqlite3_busy_handler` (or `sqlite3_busy_timeout`) on conflict and re-executes on a fresh snapshot while the handler returns non-zero. Without a busy handler, it returns `SQLITE_BUSY_SNAPSHOT` immediately.
4. **Check extended result codes.** `SQLITE_BUSY_SNAPSHOT` (`517`) is returned directly from `sqlite3_exec` and `sqlite3_step` even without calling `sqlite3_extended_result_codes(db, 1)`. If existing code checks `rc == SQLITE_BUSY`, check `(rc & 0xff) == SQLITE_BUSY` as well.

## Read-only transactions

`BEGIN READONLY` (or `db_begin(conn, DB_READ_ONLY)`) pins an immutable snapshot and skips read-set tracking and commit validation completely. Writes inside it fail with `SQLITE_READONLY` (`DB_READONLY`).

Autocommit `SELECT` statements also execute wait-free against an epoch-pinned `(Shared DbRoot)` with zero global locks.

## Group commit and inline logical deltas

Write commits coalesce through a queue. A group-commit leader validates queued transactions sequentially against the advancing root and publishes a single copy-on-write root.

Any waiting writer can become the leader. A leader starts further batches for at most a millisecond and then lets a waiting writer take over, so its own caller is not kept waiting while others keep committing. On object storage, commits and other work that needs exclusive access, such as schema changes, take turns.

How long a commit waits for the disk depends on `PRAGMA synchronous`:

- **`PRAGMA synchronous=FULL` / `EXTRA`:** Every group commit syncs to disk (`fsync` / `F_FULLFSYNC`) before returning success to any waiting writer in the batch.
- **`PRAGMA synchronous=NORMAL` (default):** Returns once published to the checksummed metadata without per-commit `fsync`. The pager syncs periodically (every 256 written pages) and on close, keeping the last durable recovery point intact across power loss.

For small `NORMAL` commits, the checksummed metadata slot can store up to **1,960 bytes** of versioned row and index deltas inline. The in-memory root reflects those writes immediately, while other processes and newly opened connections replay the inline delta against the referenced tree root on load. This defers serializing modified B+Tree paths and recycling old pages until the delta buffer fills, DDL or `TRUNCATE` runs, or a transaction writes 16 or more table/index entries. The metadata also preserves the delta needed by the durable recovery point.

## Multi-process access

Separate OS processes can open the same local database file concurrently. Readers, writers, SSI conflict checks, and page-recycling horizons coordinate through the 24 KiB `MVCCSHM3` `-shm` sidecar file.

See [`tests/test_multiprocess.c`](../../tests/test_multiprocess.c) (4 readers + 2 writers across processes, cross-process write skew aborted with `SQLITE_BUSY_SNAPSHOT`, and clean recovery after `SIGKILL` of an active reader).

## Cooperative stepping and async fibers

When using the `db_*` API, each OS thread owns a `db_worker*` that can multiplex many `db_conn*` handles without blocking the thread:

- **Cooperative CPU yielding (`DB_YIELD`):** `db_worker_create(yield_quantum)` causes `db_step(stmt)` to yield after `yield_quantum` rows/VM steps (default 16), enqueueing the statement on the worker and returning `DB_YIELD` (`102`). Drive queued statements with `db_worker_tick(w)` or `db_worker_run(w, max_ticks)`.
- **Time slices (`DB_YIELD`):** `db_worker_set_time_slice(w, slice_us)` also pauses a statement that has run for `slice_us` microseconds without a row: in the middle of a sort, an aggregate, a write or a commit. It needs an async worker and a database on object storage. `0`, the default, never does this, and `1` pauses at every chance, for tests.
- **Async object-storage fibers (`DB_WAIT_IO`):** `db_worker_create_async(yield_quantum, fiber_stack_bytes)` (`0` = default 256 KiB stack per concurrent fiber) parks a statement's fiber on a cold S3/object-storage page miss and returns `DB_WAIT_IO` (`104`) so other queries proceed on the same thread. Wait for completions with `db_worker_poll(w, timeout_ms)`, integrate with an external `kqueue`/`epoll` loop via `db_worker_set_wake_cb(w, cb, user_data)`, and pop woken statements via `db_worker_next_ready(w)`.

Queue depths are available via `db_worker_wait_count`, `db_worker_ready_count`, `db_worker_io_wait_count`, and `db_worker_yield_count`. Use `db_step_blocking(stmt)` to drive yields and I/O waits transparently when multiplexing is not needed.

### What takes turns in the daemon

`sqlite-mvccd` runs every request of one worker thread on such a worker, so a statement that holds the thread holds up the other databases on it. How long that is depends on where the databases are.

**On object storage (`--s3`)** every statement takes turns. One that has run for a millisecond (`--time-slice-us`) pauses at its next chance, and the thread goes on with other requests. This is the longest wait of a small query on another database, on the same thread, while a statement works on 100,000 to 400,000 rows in memory:

| Statement | With time slices | Without |
|---|---|---|
| `count`, `sum` over one table | 2–3 ms | 48–60 ms |
| Window function over 60,000 rows | 3 ms | 77 ms |
| Recursive `WITH`, 400,000 rows | 4 ms | 62 ms |
| A subquery that runs for each row | 3 ms | 415 ms |
| Sort of 400,000 rows, 50,000 returned | 6 ms | 70 ms |
| `INSERT … SELECT` of 100,000 rows | 8 ms | 169 ms |
| `UPDATE` of 100,000 rows | 29 ms | 195 ms |

The statement itself takes about as long as before. What still holds the thread for some milliseconds is a single large step, such as moving a sort's rows to a larger buffer or handing a commit's segment to the storage.

- **While a statement is paused**, others can use the same database, but not the same connection. It keeps its snapshot, and a write lands as a whole or not at all.
- **`db_reset`, `db_finalize` and `sqlite3_interrupt`** stop a paused statement. A write that they stop is undone. A commit that has begun goes through.
- **Conflicts:** a write of many rows is refused with `DB_CONFLICT` if another transaction changes one of its rows before it commits. This was so with several worker threads, and time slices make it so with one. A table that gets an edit every few milliseconds can keep refusing an `UPDATE` of all its rows. Split such an `UPDATE` into ranges of rows.

**In local files (`--db`, `--data-dir`)** there are no time slices, so only the streaming executor yields. A commit there could not pause anyway: it holds a lock on which another commit blocks its whole thread. So do `VACUUM` and creating a table. A query, or a write before its commit, holds no such lock, so it could take turns, but does not yet. `sqlite3_stmt_status(stmt, SQLITE_STMTSTATUS_ENGINE, 0)` is `2` for a statement that it ran.

| Streams, and yields | Runs to its end first |
|---|---|
| Scans, index lookups, joins and `UNION ALL` | `INSERT`, `UPDATE` and `DELETE` of many rows |
| `ORDER BY` with a `LIMIT`, or in the order of an index | Any other `ORDER BY`, `UNION` without `ALL`, window functions |
| `GROUP BY`, `DISTINCT`, and aggregates over a join | `count`, `sum` and the like over one table without `GROUP BY` |
| `WITH`, `EXISTS`, `IN (SELECT …)` and scalar subqueries in the conditions of such a `SELECT` | A `WITH` table in `FROM`, a subquery among the result columns, and `SELECT` without `FROM`, such as `SELECT EXISTS (…)` |

A subquery that does not depend on the row, and the body of a `WITH`, are worked out once, before the first row and without yielding. An `EXISTS` that is tied to the row by one equality, such as `EXISTS (SELECT 1 FROM mine WHERE mine.brand = jobs.brand AND …)`, becomes a set of values that is worked out once, and each row is looked up in it. If a subquery cannot be done in either way, the general executor runs the whole statement. For an `ORDER BY` it sorts all rows even where an index has them in order.

`--stmt-timeout-ms` limits how long any statement may take.

## Snapshot lag and introspection

Long-running transactions pin old copy-on-write snapshots and delay page reclamation. Guard against runaway readers with:

```c
db_engine_set_max_snapshot_lag(engine, 1000);   /* abort txns > 1000 commits behind */
```

Inspect runtime counters via:

- `sqlite3_mvcc_stats(db, &commits, &conflicts, &commit_seq)` or `PRAGMA mvcc_stats`
- `db_engine_stats(engine, &stats)` (adds `group_commits`, `active_snapshots`, `fsyncs`, `checkpoints`, `wal_bytes`, `epoch_retired`, `epoch_reclaimed`, `max_snapshot_lag`)
- `PRAGMA page_cache_stats` (hits, misses, evictions, resident pages, capacity, pages written/recycled, fsyncs)
