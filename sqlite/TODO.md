# MVCC SQLite — Architecture Intent & Completed Milestones

> **Historical note:** This checklist tracks the initial MVCC implementation milestones (all completed). The engine has since moved from the WAL pager (`pager.rkt`) to the 4 KiB CoW page store (`cow-pager.rkt` / `cow-format.rkt`) and migrated the SQL engine runtime into zero-unsafe `#lang bedrock` (`sqlite/rt-*.rkt` + `sqlite/core_bridge.rkt`). For current architecture, APIs, benchmarks, and known limits, see [`sqlite/README.md`](README.md).

## Concurrency Intent

1. **Concurrent reads** — scale linearly across cores with zero locks, zero write contention, and zero SSI tracking overhead for read-only transactions.
2. **Concurrent read/write transactions** — readers see consistent immutable snapshots without blocking writers; writers validate per-key and per-range read sets (strict serializability / SSI) at commit time without blocking readers.
3. **Concurrent writes** — multiple transactions execute SQL, read snapshots, and buffer private write sets in parallel across threads; non-conflicting transactions batch-commit together with amortized `fsync`.
4. **Host-driven concurrency model** — the host process owns OS threads and I/O (matching `e2e-design.md` §Concurrency):
   - Connections created on **different host threads** run in parallel on those threads.
   - Multiple connections attached to the **same host thread** cooperatively multiplex via `Suspend` (`yield`) without OS thread switching.
   - **Breaking SQLite's C-API is acceptable** where needed to expose cooperative yielding (`YIELD`), explicit SSI conflicts (`CONFLICT`), and shared-engine / per-thread-worker handles cleanly.

### Target Threading Topology

```text
Host OS Thread 1 (DbWorker / Scheduler 1)   Host OS Thread 2 (DbWorker / Scheduler 2)
┌───────────────────────────────────────┐   ┌───────────────────────────────────────┐
│ Conn A ⇄ Conn B (co-op yield)         │   │ Conn C (runs straight through)        │
│  └─ reads own (Shared DbRoot) locally │   │  └─ reads own (Shared DbRoot) locally │
└──────────────────┬────────────────────┘   └──────────────────┬────────────────────┘
                   │ BEGIN: wait-free atomic load + epoch pin  │
                   ▼ (no actor hop, scales linearly w/ cores)  ▼
            [ Atomic Current DbRoot ] ◄── publishes ── [ DbCommitActor (MPSC mailbox) ]
                   ▲                                         │ drains batch, validates SSI,
                   └────── COMMIT: enqueue write-set ────────┘ 1 CoW DbRoot + 1 fsync
```

---

## Current Baseline

Already implemented in `sqlite/`:
- Audited owned heap byte buffer (`bytes.rkt`), dynamic `SqlVal` & SQL semantics (`value.rkt`)
- Z3 bounds-proven SQLite 3 binary record codec, varints, CRC32, dual headers & WAL frame format (`format.rkt`)
- Standalone crash-safe LMDB-style dual-header + WAL pager (`pager.rkt`)
- Multi-level order-8 CoW B+Tree (`btree.rkt`) and multi-table SSI MVCC engine (`mvcc.rkt`)
- Deterministic actor prototype (`actors.rkt`), SQL scalar/aggregate stdlib (`funcs.rkt`), and expression/plan rewriter (`rewrite.rkt`)
- Native C shims (`c_mem.c`) and Racket model shims with crash-injectable virtual disk (`model-shims.rkt`)

---

## Follow-Up Checklist

### P0 — Unblock True Parallel Reads & Multi-Threaded Runtime

- [x] **Make `Bytes` (and `(Shared DbRoot)`) sendable across actors**
  - Added audited `#:send` struct flag under `bedrock/unsafe` (`bedrock/ast.rkt`, `surface-parse.rkt`, `layout.rkt`, `checker/{elaborate,obligations}.rkt`, `compiler/{specialize,driver}.rkt` `'unsafe-send` audit section) and marked `Bytes` in `sqlite/bytes.rkt` `#:send`.
  - Allowed `AtomicU64` and `(AtomicPtr (Shared T))` in `type-is-sendable?`.
- [x] **Move reads & range scans out of `DbCommitActor` into `DbConnActor`**
  - Removed `snaps[64]` and the 64-byte `MsgBytes` truncation workaround from `sqlite/actors.rkt`.
  - `DbConnActor` holds its own `(Shared DbRoot)` and executes all point lookups and range scans locally with zero read RPCs to `DbCommitActor`; full unbounded `TxState` crosses actor boundaries directly.
- [x] **Wait-free `BEGIN` via atomic shared root pointer**
  - Published `DbEngine.root-ptr : (AtomicPtr (Shared DbRoot))` in `sqlite/mvcc.rkt` protected by `(with-epoch (let ([cur (epoch-load ...)]) (retain cur)))`, with `atomic-shared-swap!` + `epoch-retire` on root publish and lock-free `CatalogSnap` caching in `sqlite/c_api.c`.
- [x] **Fix epoch reclamation in `bedrock/compiler/c-runtime.rkt`**
  - Replaced single global `bedrock_epoch_pins` with cache-line-aligned 256-slot per-thread epoch tables + `pthread_key_t` thread-exit cleanup and monotonic `bedrock_global_epoch`.
  - Lowered `epoch-retire` with real `void (*drop_fn)(void*)` destructors (`(c-fn-ptr name)` -> synthesized `@__bedrock_drop_*` helpers in `bedrock/compiler/lower.rkt`), plus `bedrock_epoch_reclaim()` and `bedrock_epoch_stats()`, verified zero-leak under ASan and macOS `leaks`.
- [x] **Implement native actor runtime & `Suspend` lowering (`bedrock/compiler/lower.rkt` + runtime)**
  - Lowered `Suspend` (`yield`) to `bedrock_suspend_yield()` + thread-local `bedrock_set_yield_hook`, added Vyukov lock-free MPSC mailboxes (`bedrock_mpsc_*`) and host-driven `BedrockWorker` (`bedrock_worker_*`) in `bedrock/compiler/c-runtime.rkt` (zero-runtime preserved on Worked Examples 1 & 2), and wired cooperative `db_worker` / `DB_YIELD` + `SqlYieldVdbe` Suspend hooks in `sqlite/c_api.c`.
- [x] **Fix PRNG data race in `sqlite/c_mem.c`**
  - Replaced unsynchronized `static uint64_t g_prng_state` with `_Thread_local uint64_t g_prng_state` seeded atomically via splitmix64 (`0` TSan races).

### P1 — Concurrent R/W & Write Scalability + Correctness

- [x] **Group commit in `DbCommitActor` & native C coordinator**
  - Added stateful `CommitBatch` (`db-batch-begin`, `db-batch-try-apply!`, `db-batch-publish!`, `db-batch-publish-durable!`) in `sqlite/mvcc.rkt`, `CommitGroup2`/`CommitGroup3` in `sqlite/actors.rkt`, `pager-commit-group` in `sqlite/pager.rkt`, and leader-follower MPSC group-commit coordinator in `sqlite/c_api.c` (1 CoW `DbRoot` + 1 dual-header WAL flush per batch; up to 3.27x avg batch / 4.18x durable write throughput at 8 threads).
- [x] **Remove fixed transaction limits & fix range-overflow bug (`sqlite/mvcc.rkt`)**
  - Replaced `MAX_TABLES`, `MAX_WRITE_SET`, `MAX_READ_KEYS`, and `MAX_READ_RANGES` fixed arrays with unbounded recursive `(Box ...)` linked chunks (`TableChunk`, `WriteChunk`, `ReadKeyChunk`, `ReadRangeChunk`, `WalFrameChunk`) and dynamic growable `CatalogSnap` in `sqlite/c_api.c`. Fixed `tx-record-read-range!` overflow completely.
- [x] **Transactional DDL & schema epochs**
  - Added monotonic `table-epoch` on `TableSlot` and all transaction read/write entries so concurrent `DROP TABLE` + `CREATE TABLE` in the same slot reliably aborts stale transactions with `Conflict` / `DB_CONFLICT`.
- [x] **B+Tree scaling & secondary indexes (`sqlite/btree.rkt`, `sqlite/key-codec.rkt`, `sqlite/kbtree.rkt`)**
  - Scaled primary CoW B+Tree (`sqlite/btree.rkt`) from order `B = 8` to `B = 32` with Z3-proven binary search and full CoW delete underflow rebalancing (borrow, merge, root shrink; verified 600-row height 3 → height 1 on delete).
  - Added SQLite sort-order composite key codec (`sqlite/key-codec.rkt`) and order-16 `Bytes`-keyed CoW B+Tree (`sqlite/kbtree.rkt`) with `KTrack`/`KTrackRange` SSI tracking, wired into `sqlite/sql-engine.rkt` and linked into `sqlite/core_bridge.rkt`.
- [x] **Idle-transaction & snapshot-age policy**
  - Added configurable `max-snapshot-lag` (`db-engine-set-max-snapshot-lag!`, `tx-is-stale?`, `db_engine_set_max_snapshot_lag`) aborting stale transactions with `Conflict` / `DB_CONFLICT`.

### P2 — Durability & SQL Frontend

- [x] **Wire `sqlite/pager.rkt` into `DbCommitActor` + add checkpointing**
  - Wired WAL group-commit append/replay (`db-batch-publish-durable!`, `db-engine-replay-from-pager!`, `CommitGroup*` + `Checkpoint` in `sqlite/actors.rkt`) and crash-safe two-phase compacting checkpoint + WAL truncation (`pager-checkpoint-begin`/`write-frame`/`finish`, `PRAGMA wal_checkpoint`, `db_engine_checkpoint`, `.checkpoint` CLI command), verified against every mid-checkpoint write & torn-header failure point.
- [x] **Build remaining SQL engine layers**
  - SQL lexer & parser (`sqlite/grammar.rkt` `#lang db/grammar`), `sqlite_schema` / `sqlite_master` catalog queries, expression & plan rewriter (`sqlite/rewrite.rkt` `#lang db/rewrite`), and Z3-masked bytecode VM + cooperative `Suspend` VM (`sqlite/vm.rkt` `#lang db/vm` `SqlYieldVdbe` yielding every 16 opcodes via `bedrock_suspend_yield`).
- [x] **Design & export concurrency-first C API**
  - Exported in `include/mvcc_sqlite.h` and implemented in `sqlite/c_api.c` (preserving full `sqlite3_*` compatibility): `db_engine_open`/`close`/`checkpoint`/`set_max_snapshot_lag`/`stats`/`reclaim_epoch`, `db_worker_create`/`destroy`/`tick`/`run`/`yield_count`/`run_yield_vdbe`, `db_conn_open`/`close`, `db_begin` (`DB_READ_ONLY` | `DB_READ_WRITE`), `db_commit`/`rollback`/`exec`, and `db_prepare`/`bind_*`/`step` (`DB_ROW | DB_DONE | DB_YIELD | DB_CONFLICT | DB_ERROR`) + `db_step_blocking`.

### P3 — Verification & Benchmarks

- [x] **Deterministic concurrency & crash simulation suite (Racket)**
  - Added `tests/test-sqlite-sim.rkt` (157/157 checks passing): concurrent readers vs 50 commits, same/cross-table write skew, primary & secondary-index phantom ranges, 600-row delete-rebalance height collapse, exhaustive two-phase checkpoint crash sweep (clean I/O & 12-byte torn headers), and 15-seed `actor/sim.rkt` + `check-mvcc-serializable` strict serializability verification.
- [x] **Native multi-threaded stress suite (C + `pthreads`)**
  - Added `tests/bench_mvcc.c` & `tests/test-sqlite-concurrency.rkt` + `--sanitize=thread|address` in `bedrock/compiler/driver.rkt` and `make tsan` / `make asan` targets.
  - Verified 9/9 native multi-threaded stress tests with **0 TSan data races**, **0 ASan memory errors**, and **0 macOS `leaks` bytes leaked**.
  - Benchmarked wait-free read scaling (`1.57M -> 3.79M ops/sec` point lookups; `49.3K -> 171.5K ops/sec`, **3.48x** at 4 threads for 100-row range scans) and durable group-commit throughput (`12.6K -> 52.8K commits/sec`, **4.18x** throughput / **3.27x** avg batch at 8 threads).
