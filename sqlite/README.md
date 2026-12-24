# MVCC SQLite

A SQL database engine with the SQLite C API and **concurrent writers**, built on `#lang bedrock`.

Link it where you would link `libsqlite3`, call the same `sqlite3_open` / `sqlite3_prepare_v2` / `sqlite3_bind_*` / `sqlite3_step` functions, and get:

- **Snapshot reads.** Each transaction reads an immutable copy-on-write root. Writers publish new roots while readers continue without blocking.
- **Concurrent writers (SSI).** Transactions run concurrently. Commit validation checks the keys and ranges they accessed; disjoint commits succeed, conflicts return `SQLITE_BUSY_SNAPSHOT` (`DB_CONFLICT`).
- **Group commit & multi-process access.** Validated transactions share one `fsync` in `FULL` mode, small `NORMAL` commits batch in inline metadata deltas, and multiple OS processes share one database via `-shm`.
- **Object storage (S3 / R2).** Open `s3://` or `mem://` URIs directly for multi-node concurrent readers and writers using optimistic ETag CAS, Tier-2 disk caching, and async `DB_WAIT_IO` fibers.
- **Hybrid search (FTS/BM25 + CoW vector search).** Native `CREATE INDEX ... USING fts(...)` (BM25, Block-Max WAND, `'code'` tokenizer) and `USING vec_flat(...)` / `USING vec_ivf(...)` (SQ8 / 1-bit RaBitQ, SIMD kernels, Stage-2 `f32` rerank, cost-based pre-filter vs adaptive post-filter, `hybrid_rrf` fusion) with zero Format 5 break and zero shared-counter SSI contention.
- **Zero-copy branching, time-travel, diff & 3-way merge.** SQL-native `CREATE/USE/RESET/PROMOTE/MERGE BRANCH`, `AS OF BRANCH`/`SNAPSHOT`, `db_branches()`/`branch_diff()`/`branch_merge_preview()` TVFs, immutable snapshots, O(changed-pages) structural diff, and branch-safe two-phase GC sweep across `:memory:`, local disk, and S3/R2.
- **Full `ALTER TABLE` & first-class rich types.** Transactional `ALTER COLUMN TYPE ... USING`, `DROP COLUMN`, `SET`/`DROP DEFAULT` & `NOT NULL`, `ADD`/`DROP CONSTRAINT` & `PRIMARY KEY`, `SET`/`DROP STRICT`, plus native `BOOLEAN`, `UUID` (`uuidv4`/`uuidv7`), `JSON`/`JSONB`, `ENUM` (`CREATE/ALTER/DROP TYPE`), and `ARRAY` (`T[]`, `unnest`, `array_agg`).
- **Logical replication & structured CDC.** Storage-agnostic replication slots (`db_repl_*`) across NVMe, S3/R2, `:memory:`, and WASM with wait-free snapshot backfill, offline typed DDL/row decoding (all 15 DDL kinds + rich-type subtypes), and atomic idempotent `db_repl_apply`.
- **Remote daemon (`sqlite-mvccd`) & WebAssembly.** Serve local or S3/R2 databases over HTTP/1.1 with signed-baton interactive transactions and tagged JSON, or compile freestanding `wasm32` builds for browsers (OPFS / R2) and Node.

The native library is compiled from `#lang bedrock` by the Rust [`bedrockc`](../compiler/) compiler. Its zero-unsafe `#lang bedrock` modules (21,448 SQLite + 1,635 S3 + 1,870 daemon Z3 `QF_BV` proof obligations, `trapped: 0` at `--rlimit 500000`) check the storage core, streaming executor, SQL lexer/parser/DDL/planner/write/read/aggregate/window/CTE/integrity modules, SQL engine runtime (`rt-*.rkt`), record/index/replication codecs, FTS/vector indexes, S3 crypto/HTTP/cache/runtime (`s3-*.rkt`), and branching/diff. Audited C-ABI bridges (`core_bridge.rkt`, `rt-ffi.rkt`, `s3_bridge.rkt`; unsafe operations recorded in `build/sqlite_core.audit` and `build/s3_runtime.audit`) expose the `sqlite3_*` and `db_*` entry points alongside thin C adapters for varargs, sockets/TLS, and OS services.

> **Status: early/beta.** Passes 29,650 SQLite `sqllogictest` checks (matching stock SQLite) plus differential fuzzing, crash/power-loss torture, 2M-schedule concurrency simulation, and ASan/TSan suites in [`tests/`](../tests). It is **not** a drop-in replacement for SQLite yet: review [What is not supported](../docs/sqlite/c-api.md#what-is-not-supported) and [Benchmarks](../docs/sqlite/benchmarks.md) before adopting it.

## Documentation

Full documentation lives in [`docs/sqlite/`](../docs/sqlite/) (see [`docs/README.md`](../docs/README.md) for the repo-wide index):

| Guide | Covers |
|:--|:--|
| [C API, PRAGMAs & Compatibility](../docs/sqlite/c-api.md) | `sqlite3_*` coverage (~150 functions), `db_*` API, rich-type bind/subtype APIs, supported `PRAGMA`s, Format 5 file format, CLI options, and what is not supported |
| [Concurrency & Transactions](../docs/sqlite/concurrency.md) | SSI validation, conflict handling (`SQLITE_BUSY_SNAPSHOT` / `DB_CONFLICT`), group commit, inline deltas, multi-process `.shm`, `DB_YIELD` & `DB_WAIT_IO` fibers |
| [Hybrid Search (FTS/BM25 & Vector)](../docs/sqlite/hybrid-search.md) | `USING fts(...)` (BM25, Block-Max WAND, `'code'` tokenizer), `USING vec_flat` / `vec_ivf` (SQ8/RaBitQ), `hybrid_rrf`, cost-based pre-filter vs adaptive post-filter |
| [Rich Types & Extended `ALTER TABLE`](../docs/sqlite/types-and-alter.md) | Full transactional `ALTER TABLE`, `BOOLEAN`, `UUID` (`uuidv7`), `JSON`/`JSONB`, `ENUM`, `ARRAY` (`T[]`, `unnest`, `array_agg`), and Format 5 subtypes |
| [Object Storage (S3 / R2)](../docs/sqlite/object-storage.md) | `s3://` and `mem://` URIs, SigV4 / `libcurl`, commit tiers (`linger_ms`, `flush_ms`), multi-node CAS, freshness & zero-GET push fan-out, compaction/GC |
| [Branching, Time-Travel, Diff & 3-Way Merge](../docs/sqlite/branching.md) | SQL-native branching (`CREATE`/`USE`/`MERGE BRANCH`, `AS OF`, diff/preview TVFs), persistent object-storage branches, snapshots, O(changed-pages) diff, two-phase GC sweep |
| [Logical Replication & Structured CDC](../docs/sqlite/replication-cdc.md) | Storage-agnostic slots (`__mvcc_repl_*`), snapshot backfill, incremental batches, offline `db_repl_decode` (15 DDL kinds + subtypes), atomic idempotent `db_repl_apply` |
| [Remote Daemon (`sqlite-mvccd`)](../docs/sqlite/daemon.md) | Multi-core HTTP/1.1 server, piggybacked interactive transactions, tagged JSON values (incl. rich types), multi-DB & branch routing, auth roles, guardrails, Prometheus metrics |
| [WebAssembly & Browser Runtime](../docs/sqlite/wasm.md) | Freestanding `wasm32` builds (`sqlite_mvcc.wasm`), async `DB_OBJ_MISS` faulting, OPFS/R2 worker, and all 4 interactive web demos |
| [Benchmarks & Verification](../docs/sqlite/benchmarks.md) | Full `speedtest1` tables, multi-threaded concurrency bake-off, 50K hybrid search benchmarks, SQL differential fuzzing, deterministic simulations, and reproduction commands |

## Build

Requires Rust (`cargo` for `bedrockc`), Racket, Z3, and `clang` (see the [top-level README](../README.md#requirements)). Optimized PGO builds also use upstream `speedtest1.c` (see [Reproduce](../docs/sqlite/benchmarks.md#reproduce)).

```sh
make all                      # default build: libs, sqlite-mvcc CLI, and sqlite-mvccd daemon
make dev                      # fast -O1 development build
make pgo PGO_LTO=full         # optimized build: Full LTO + IR-level PGO + native CPU
make wasm                     # freestanding wasm32 build (requires llvm/lld wasm-ld)
```

`make all` produces `build/libsqlite_mvcc.a`, `build/libsqlite_mvcc.dylib` (`.so` on Linux), the CLI `build/sqlite-mvcc` (`./bin/sqlite-mvcc`), and the HTTP daemon `build/sqlite-mvccd` (`./bin/sqlite-mvccd`). The single public header is [`include/mvcc_sqlite.h`](../include/mvcc_sqlite.h):

```sh
cc -O2 -Iinclude app.c build/libsqlite_mvcc.a -lpthread -lm -o app
```

## Quick start

### Embedded C API

Standard SQLite code — only the `#include` changes ([`examples/quickstart.c`](examples/quickstart.c); multi-threaded concurrent writer example in [`examples/concurrent_writers.c`](examples/concurrent_writers.c)):

```c
#include "mvcc_sqlite.h"

sqlite3 *db;
sqlite3_open("app.db", &db);
sqlite3_exec(db, "CREATE TABLE kv (k TEXT PRIMARY KEY, v INTEGER)", NULL, NULL, NULL);

sqlite3_stmt *ins;
sqlite3_prepare_v2(db, "INSERT INTO kv VALUES (?1, ?2)", -1, &ins, NULL);
sqlite3_bind_text(ins, 1, "apples", -1, SQLITE_STATIC);
sqlite3_bind_int64(ins, 2, 10);
sqlite3_step(ins);                 /* SQLITE_DONE */
sqlite3_finalize(ins);

sqlite3_stmt *sel;
sqlite3_prepare_v2(db, "SELECT k, v FROM kv WHERE v >= ?1", -1, &sel, NULL);
sqlite3_bind_int(sel, 1, 5);
while (sqlite3_step(sel) == SQLITE_ROW)
    printf("%s = %lld\n", sqlite3_column_text(sel, 0), (long long)sqlite3_column_int64(sel, 1));
sqlite3_finalize(sel);
sqlite3_close(db);
```

### Interactive CLI

```sh
./bin/sqlite-mvcc app.db "SELECT * FROM kv;"
./bin/sqlite-mvcc app.db                            # REPL: .tables .schema .stats .checkpoint .sync .branches .diff
./bin/sqlite-mvcc "s3://my-bucket/app/prod"         # direct S3/R2 database
sqlite3 old.db .dump | ./bin/sqlite-mvcc new.db     # migrate from stock SQLite format
```

### Remote HTTP daemon

```sh
./bin/sqlite-mvccd --db app.db --listen 127.0.0.1:8080
./bin/sqlite-mvccd --s3 "s3://my-bucket/prod" --cache-dir /tmp/mvcc-cache --listen 127.0.0.1:8080
```

See the [Remote Daemon guide](../docs/sqlite/daemon.md) for HTTP pipeline/execute endpoints, signed-baton interactive transactions, branching routes, and authentication.

## Headline benchmarks

Compared against Homebrew SQLite 3.54.1 on Apple M5 Pro (`make pgo PGO_LTO=full` vs `-O2`, median of 5 runs at `speedtest1 --size 100` and multi-threaded `bakeoff.c`):

| Workload | SQLite 3.54.1 | MVCC SQLite | Ratio |
|:--|--:|--:|--:|
| `speedtest1` `main` (30 tests, `--size 100`) | 1609 ms | 813 ms | 1.98× faster |
| `speedtest1` `cte` (4 tests, `--size 100`) | 632 ms | 277 ms | 2.28× faster |
| `speedtest1` `fp` (6 tests, `--size 100`) | 961 ms | 401 ms | 2.40× faster |
| `speedtest1` `parsenumber` (4 tests, `--size 100`) | 32 ms | 7 ms | 4.57× faster |
| 4T point lookups (`bakeoff` 600c) | 1,243,074 /s | 29,726,256 /s | 23.91× |
| 4 readers + 1 writer (`bakeoff` 620, reads/s) | 321,106 /s | 29,476,318 /s | 91.80× |
| 4 readers + 1 writer (`bakeoff` 620, commits/s) | 40,216 /s | 161,724 /s | 4.02× |
| 8-thread disjoint writers (`bakeoff` 630c) | 123,077 /s | 206,318 /s | 1.68× |

See [Benchmarks & Verification](../docs/sqlite/benchmarks.md) for full per-workload tables, methodology, 30,000-workload SQL differential fuzzing results, 2M-schedule SSI verification, and reproduction steps.

## Key caveats

- **Custom file format:** Format 5 (4 KiB CRC32 CoW pages, `MVCCSHM3` sidecar) is incompatible with stock SQLite files (opening one fails immediately with `SQLITE_NOTADB` without modifying it).
- **Optimistic conflicts:** `BEGIN` does not take an exclusive lock; conflicting writers receive `SQLITE_BUSY_SNAPSHOT` (517) at `COMMIT` and must `ROLLBACK` and retry (or handle `DB_CONFLICT` in `db_*`).
- **Known limits:** No custom virtual tables (`R*Tree`, `sqlite3_create_module`; native `USING fts(...)` / `USING vec_*` search is built in), no `INSTEAD OF` view triggers, `ANALYZE` is a no-op, max 64 columns per table, no UTF-16 or incremental blob APIs. See the full list in [What is not supported](../docs/sqlite/c-api.md#what-is-not-supported).

## Files in this directory

| Path | Description |
|:--|:--|
| `rt-*.rkt` | Zero-unsafe `#lang bedrock` SQL runtime (`rt-types`, `rt-shared-db`, `rt-conn`, `rt-udf`, `rt-eval`, `rt-query`, `rt-dml-ddl`, `rt-admin`, `rt-stmt`) behind audited `rt-ffi.rkt` |
| `core_bridge.rkt` | Unified C-ABI export entrypoint (`sqlite3_*` / `db_*` / `db_repl_*`) over the `#lang bedrock` runtime and storage modules |
| `c_api.c`, `c_mem.c` | Thin C varargs shims and POSIX memory, thread, clock, and VFS/SHM adapters |
| `sql-lexer-safe.rkt`, `sql-parser-ast.rkt`, `sql-parser.rkt`, `sql-parser-ddl.rkt`, `sql-rename.rkt` | Zero-unsafe `#lang bedrock` SQL lexer, recursive-descent parser, DDL schema parser, and identifier rewrites |
| `sql-join.rkt`, `sql-join-scratch.rkt`, `sql-compile.rkt`, `sql-sets.rkt`, `sql-in.rkt`, `sql-range.rkt`, `sql-rows.rkt`, `sql-results.rkt`, `sql-result-columns.rkt`, `sql-queue.rkt`, `sql-order.rkt`, `sql-window.rkt` | Checked join ordering, packed scratch/CString owners, expression compiler, row sets, result rows, statement metadata, scan collectors, range/IN planning, recursive queues, sorting, and window frames |
| `sql-exec-cache.rkt`, `sql-scope.rkt`, `sql-repl-codec.rkt` | Checked execution caches (`EXISTS` fast plans, hoisted subqueries, scalar indexes), scope resolution, and 0-unsafe logical replication codecs, parsers, schema cache, and batch ownership |
| `sql-stream.rkt`, `sql-plan*.rkt`, `sql-write*.rkt`, `sql-aggregate*.rkt` | Checked streaming cursors, query planner, write/constraint/FK/trigger/returning pipeline, and streaming aggregates |
| `sql-text.rkt`, `sql-scalar.rkt`, `sql-buffer.rkt`, `sql-uri.rkt` | Checked matching, numeric ops, SQL text formatting, and file URI parsing |
| `mvcc.rkt`, `actors.rkt`, `log-index.rkt` | Snapshot isolation, SSI conflict tracking, group commit |
| `btree.rkt`, `kbtree.rkt`, `key-codec.rkt`, `sql-key-buffer.rkt` | Copy-on-write B+Trees for tables and secondary indexes |
| `fts.rkt`, `vec.rkt`, `vec-ivf.rkt` | Zero-unsafe CoW FTS/BM25 full-text index and CoW flat/IVF-SQ8/RaBitQ vector search |
| `cow-pager.rkt`, `cow-format.rkt`, `page-cache.rkt` | On-disk 4 KiB CoW pages, dual metadata slots, logical deltas, checkpoints, EBR Clock page cache |
| `s3-*.rkt`, `s3_bridge.rkt`, `s3_store.c`, `s3_store.h` | Zero-unsafe SigV4/HTTP/cache/`mem://`/registry/runtime modules (`s3-{crypto,http,cache,mem,registry,runtime}.rkt`) + separate `s3_bridge.rkt` + async S3 transport (POSIX HTTP/1.1, `dlopen` `libcurl` HTTPS) and Tier-2 disk cache |
| `storage-io.rkt` | Typed file, shared memory, object storage, and interruption bindings for native, Wasm, and Racket backends |
| `branch.rkt`, `branch-format.rkt` | Zero-unsafe persistent branches, immutable snapshots, O(changed-pages) structural CoW diff, and two-phase GC sweep |
| `repl-format.rkt` | Zero-unsafe logical replication & CDC wire codec (`LMRB` / `LMRT`, 16 KiB chunks, CRC32) |
| `format.rkt`, `crc32.rkt`, `crc32-tables.rkt`, `bytes.rkt`, `value.rkt` | SQLite 3 record/varint codec, 4-lane CRC32, `Bytes`, and `SqlVal` |
| `volcano.rkt`, `volcano-expr.rkt`, `aggregate.rkt`, `aggregate-scan.rkt` | Streaming Volcano query executor and streaming aggregates |
| `grammar.rkt`, `rewrite.rkt`, `vm.rkt`, `funcs.rkt`, `os-runtime.rkt` | Surface DSL grammar/rewriter/VM/functions and sealed OS effect boundary |
| `decimal*.rkt`, `ext.rkt`, `ext-*.rkt`, `sql_ext.h` | Exact decimal formatting/rounding, JSON/JSONB, dates, and formatting extensions |
| [`wasm/`](wasm/) | Freestanding `wasm32` platform bridge and multi-session browser/Node CLI shim |
| `cli.c`, `sql-engine.rkt`, `model-shims.rkt` | The `sqlite-mvcc` CLI and Racket reference model |
| [`examples/`](examples/) | `quickstart.c`, `concurrent_writers.c` |
| [`HYBRID_SEARCH_DESIGN.md`](HYBRID_SEARCH_DESIGN.md), [`PAGE_CACHE_DESIGN.md`](PAGE_CACHE_DESIGN.md), [`TODO.md`](TODO.md), [`FOLLOW_UPS.md`](FOLLOW_UPS.md) | Design specs and historical milestones |
