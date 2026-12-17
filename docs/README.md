# Documentation

Documentation hub for **MVCC SQLite** (`sqlite-mvcc` / `sqlite-mvccd`, presented on the web as **Kvist**) and the **`lang-maker` / `bedrockc`** language toolchain.

---

## MVCC SQLite (`sqlite-mvcc`)

Start with [`sqlite/README.md`](../sqlite/README.md) for an overview, build instructions, and quick start:

| Guide | Topics |
| :-- | :-- |
| [C API, PRAGMAs & Compatibility](sqlite/c-api.md) | `sqlite3_*` API coverage, `db_*` API, rich-type bind/subtype helpers, supported `PRAGMA`s, Format 5 on-disk format, CLI options, and what is not supported |
| [Concurrency & Transactions](sqlite/concurrency.md) | Snapshot reads, SSI commit validation, `SQLITE_BUSY_SNAPSHOT` / `DB_CONFLICT`, group commit, inline deltas, multi-process `.shm`, cooperative `DB_YIELD`, and async `DB_WAIT_IO` fibers |
| [Hybrid Search (FTS/BM25 & Vector)](sqlite/hybrid-search.md) | `USING fts(...)` (BM25, Block-Max WAND, `'code'` tokenizer), `USING vec_flat` / `vec_ivf` (SQ8 & 1-bit RaBitQ, SIMD, Stage-2 rerank), `hybrid_rrf`, cost-based pre-filter vs adaptive post-filter |
| [Rich Types & Extended `ALTER TABLE`](sqlite/types-and-alter.md) | Full transactional `ALTER TABLE` (`TYPE ... USING`, `DROP COLUMN`, constraints, `STRICT`) and first-class `BOOLEAN`, `UUID` (`uuidv7`), `JSON`/`JSONB`, `ENUM`, and `ARRAY` (`T[]`, `unnest`, `array_agg`) |
| [Object Storage (S3 / R2)](sqlite/object-storage.md) | `s3://` and `mem://` URIs, SigV4 / `libcurl`, commit tiers (`linger_ms`, `flush_ms`), multi-node ETag CAS, freshness & push fan-out, compaction/GC |
| [Branching, Time-Travel, Diff & 3-Way Merge](sqlite/branching.md) | SQL-native branching (`CREATE`/`USE`/`MERGE BRANCH`, `AS OF BRANCH`/`SNAPSHOT`, `branch_diff`/`branch_merge_preview` TVFs), persistent S3/R2 branches, snapshots, O(changed-pages) diff, two-phase GC sweep |
| [Logical Replication & Structured CDC](sqlite/replication-cdc.md) | Storage-agnostic slots (`__mvcc_repl_*`), snapshot backfill, incremental self-describing batches, offline `db_repl_decode` (15 DDL kinds + rich-type subtypes), atomic idempotent `db_repl_apply` |
| [Remote Daemon (`sqlite-mvccd`)](sqlite/daemon.md) | Multi-core HTTP/1.1 server, piggybacked interactive transactions (signed batons), tagged JSON values (incl. rich types), multi-DB & branch routing, auth roles, guardrails, Prometheus metrics |
| [WebAssembly & Browser Runtime](sqlite/wasm.md) | Freestanding `wasm32` builds (`sqlite_mvcc.wasm`), async `DB_OBJ_MISS` faulting, OPFS/R2 browser worker, guarded R2 proxy, and all 4 interactive web product sites |
| [Benchmarks & Verification](sqlite/benchmarks.md) | `speedtest1` results, multi-threaded concurrency bake-off, 50K hybrid search benchmarks, differential SQL fuzzing, deterministic simulations, and reproduction commands |

---

## Compiler, CodeDB & Design Notes

| Document | Description |
| :-- | :-- |
| [Top-Level README](../README.md) | `#lang bedrock`, `#lang bedrock/abi`, `#lang actor`, `db/*` DSLs, native Rust `bedrockc` compiler (`bin/lang-maker`), `lang-maker codedb`, proof cache, and full repo layout |
| [Remote Daemon Quick Start](../daemon/README.md) | Quick-start commands and source layout for `sqlite-mvccd` |
| [Benchmarks Harness](../benchmarks/README.md) | Harness details for `bakeoff`, upstream `speedtest1`, `sqllogictest`, `planner_bakeoff`, `wasm_bench.mjs`, and `bench_hybrid` |
| [Hybrid Search Design](../sqlite/HYBRID_SEARCH_DESIGN.md) | Storage layout and phased design for CoW FTS/BM25 + Block-Max WAND + IVF-SQ8/RaBitQ vector search |
| [Page Cache Design](../sqlite/PAGE_CACHE_DESIGN.md) | 4-way Clock EBR concurrent page cache design notes |
| [Compiler Follow-ups](follow-ups.md) | Agent eval findings and `#lang bedrock` speed/ergonomics follow-up tracker |
| [Original Gist](original-gist/) | Archived initial design notes for `lang-maker` |
