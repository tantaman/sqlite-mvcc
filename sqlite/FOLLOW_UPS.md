# SQLite Follow-Ups

## Effect System & Determinism Enforcement (`#lang db/func` + `#lang bedrock`)

- [x] **Flip `#:deterministic` from a denylist to an allowlist (`db/func/main.rkt`)**
  - Replaced `reject-nondet-effects!` denylist with strict allowlist `deterministic-allowed-effects` (`(seteq 'Corrupt)` — permitting only empty `#:effects ()` or pure deterministic abort `Corrupt`).
  - Statically rejects `Clock`, `Random`, `Locale`, `Env`, `DiskIO`, `Suspend`, and any other un-whitelisted capability effect on both `define-sql-fn` and `define-sql-agg` (verified in `tests/test-followups.rkt`).

- [x] **Close the `import-c` FFI determinism loophole (`sqlite/bytes.rkt`, `sqlite/funcs.rkt`, `sqlite/vm.rkt`, `sqlite/os-runtime.rkt`, `bedrock/`)**
  - Added optional `#:effects (E ...)` on `import-c` across `bedrock/{ast,surface-parse,checker/elaborate,checker/obligations,compiler/specialize}.rkt`, propagating into Bedrock's trusted effect checker (rejecting effectful C imports inside `#:deterministic` SQL functions and `Suspend`-annotated C imports inside `with-epoch`) and logging `[effects: ...]` in `--audit`.
  - Moved `sqlite_os_unixepoch`, `sqlite_os_random`, and all `Clock`/`Random` OS handlers (`sql-random-os`, `sql-unixepoch-os`, `call-sql-fn-*-os`, `vdbe-*-os`) exclusively into the top-level runtime boundary module `sqlite/os-runtime.rkt` (0 OS clock/random references remain in `sqlite/bytes.rkt`, `sqlite/funcs.rkt`, or `sqlite/vm.rkt`).

## Bedrock Ergonomics, Stdlib & Scale Friction

- [x] **Build safe generic heap containers (`Vec<T>`, `HashMap<K, V>`) and byte-string literal sugar**
  - Added audited `bedrock/unsafe` typed heap primitives (`ptr-alloc`, `ptr-free!`, `ptr-drop!`) with exact parity in both the Racket reference model and native LLVM.
  - Built `bedrock/std/vec.rkt` (safe generic `(Vec T)` with automatic element-wise `#:drop`, scoped slice/element borrows, `#:send`), `bedrock/std/hashmap.rkt` (0-`unsafe` generic open-addressing `(HashMap K V)` built on `Vec` with zero-clone rehash, verified on `GROUP BY` `AggBucket` and `(HashMap Bytes (Vec Bytes))` with 0 ASan errors and 0 `leaks` bytes), and `bedrock/std/bytes-sugar.rkt` (`bytes-lit`, `bytes-eq-lit?`, `bytes-eq-ci-lit?`, length-bucketed `bytes-match` / `bytes-match-ci`).
  - Refactored `sqlite/funcs.rkt` onto `bytes-lit` and `bytes-match-ci`, removing 135 net lines of manual decimal ASCII boilerplate.

- [x] **Reduce second-class borrow (`let-view`) nesting and cloning overhead**
  - Added hygienic chained borrow projection macro `with-view` / `with-view #:mut` in `bedrock/main.rkt` (auto-exported to all DSLs) supporting chained `base -> step1 step2 ...` paths and multi-binding sequential views, plus scoped borrow callbacks (`vec-with-ref`, `vec-with-mut`, `vec-with-slice`, `hashmap-with-ref`, `hashmap-with-mut`, `page-cache-with-slice`).
  - Refactored deep 4–6 level nested `let-view` ladders across `sqlite/mvcc.rkt` onto `with-view` / `with-view #:mut` (-54 net lines, 0 unsafe).

- [x] **Design the "bigger than RAM" concurrent page-cache / eviction boundary**
  - Authored `sqlite/PAGE_CACHE_DESIGN.md` detailing the zero-unsafe storage boundary, `PageId` ↔ `(Shared CachedPage)` / `BNodeRef`, wait-free 4-way set-associative hits under `with-epoch`, Clock eviction under `epoch-retire`, and two-tier RAM + epoch-gated on-disk free-page recycling.
  - Built and verified the audited `sqlite/page-cache.rkt` prototype (0 raw `unsafe` blocks — `#:send` markers only): passes 28/28 virtual-disk model checks (4× RAM capacity) and 4-reader + 1-writer/evictor 128-page (8× RAM capacity) native ARM64 stress under TSan (0 races), ASan (0 errors), and macOS `leaks` (0 leaks, 100% EBR reclamation).

- [x] **Track native concurrency runtime readiness & compile-time/proof scalability**
  - Native concurrency runtime (per-thread 256-slot EBR with destructors, `#:send`, MPSC mailboxes, `Suspend` yield hooks, `BedrockWorker`) completed and verified under TSan/ASan/`leaks`.
  - Added `lang-maker profile <entry.rkt> [--rlimit <N>]`, `--profile`, `--rlimit`, `BEDROCK_RLIMIT`, and `smt-stats` Tier-1/2/3 + Z3 timing telemetry in `bedrock/checker/smt.rkt` & `bedrock/compiler/driver.rkt`.
  - Used `--rlimit 500000` (10× tighter than default 5M) to diagnose and eliminate `bvadd` Z3 bottlenecks via `sub-slice` in `db/grammar/main.rkt`, Cone-of-Influence (COI) fact slicing + conjunctive goal decomposition, and sound Tier-1 unsigned arithmetic bound closure in `bedrock/checker/smt.rkt` — entire 15-module SQLite engine (1,668 obligations, 40,243 LLVM IR lines) now verifies with 0 trapped obligations at `rlimit=500,000` and 100.0% warm cache hit rate (~1.69s total).
