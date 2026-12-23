see https://kvistdb.org/


# lang-maker

A toolkit for defining languages that elaborate into one typed kernel (`#lang bedrock`), pass one trusted checker + Z3 `QF_BV` proof gate, run in a checked Racket reference model, and compile via **`bedrockc`** ([`compiler/`](compiler/) — a zero-dependency Rust compiler emitting Core IR + LLVM IR via `clang`) to standalone native object files or freestanding WebAssembly modules with C-ABI exports and no mandatory runtime. Alongside `#lang bedrock`, it includes `#lang bedrock/abi` for native imperative C-ABI modules with explicit pointers and manual ownership, `#lang actor` for native and simulated cooperative actors, and domain-specific languages under `db/`.

Built on this stack in this repository:

- **MVCC SQLite (`sqlite-mvcc` / `sqlite-mvccd`, web brand Kvist)** ([`sqlite/`](sqlite/README.md), [`docs/sqlite/`](docs/README.md#mvcc-sqlite-sqlite-mvcc), [`include/mvcc_sqlite.h`](include/mvcc_sqlite.h)) — Concurrent-writer SSI SQL engine with S3/R2 object storage, native hybrid search (BM25/WAND/code-aware FTS + CoW flat/IVF-SQ8/RaBitQ vectors), SQL-native zero-copy branching / `AS OF` time-travel / 3-way `MERGE BRANCH`, full transactional `ALTER TABLE` & rich types (`BOOLEAN`, `UUID`, `JSON`/`JSONB`, `ENUM`, `ARRAY`), storage-agnostic logical replication/CDC, HTTP/1.1 remote daemon, and freestanding `wasm32`.
- **CodeDB (`lang-maker codedb`)** ([`compiler/src/codedb.rs`](compiler/src/codedb.rs)) — Branchable, Z3-verified Bedrock codebase database backed by MVCC SQLite with code-aware hybrid search, semantic cross-branch diffs, and Z3-gated 3-way merges.

> **Status:** The language and compiler (`#lang bedrock`, `#lang bedrock/abi`, `#lang actor`, `bedrockc`, and the `db/*` DSLs) are **alpha**. MVCC SQLite is **early/beta**: extensively tested (12,825 SQLite + 1,495 daemon Z3 `QF_BV` obligations with 0 `unsafe` across audited safe modules, TSan/ASan/UBSan, crash/power-loss torture, 2M-schedule concurrency simulation, 29,650 `sqllogictest` checks, and E2E integration suites), with a custom Format 5 on-disk format and documented gaps—see [What is not supported](docs/sqlite/c-api.md#what-is-not-supported) before adopting it.

## Requirements

- **Rust / Cargo** (`rustc` / `cargo`) — required to build the native `bedrockc` compiler (`bin/lang-maker` auto-builds `compiler/target/release/bedrockc`).
- **Racket** (`racket` / `raco`, tested with v9.3) — used for expanding `#lang db/*` / `#lang actor` surface DSLs, running the Racket reference model, and executing `tests/run-all.rkt` / `bin/lang-maker test`. (Pure `#lang bedrock` and `#lang bedrock/abi` modules compile directly in `bedrockc` without invoking Racket.)
- **Z3** (`z3`, tested with 5.5.0; Ubuntu's 4.8.12 proves everything at the default rlimit but fails the `--rlimit 500000` profile check, and `pip install z3-solver` gives a current `z3`)
- **`clang`** (tested with Apple clang 21.0.0 on macOS and clang 18 on x86-64 Linux)
- **`sqlite3`**, for the differential tests
- **Linux only:** clang sanitizer runtimes for `make tsan` / `make asan` (Ubuntu: `libclang-rt-18-dev`), plus `libcurl4` at runtime for HTTPS S3/R2 endpoints
- **Optional, for `--target wasm32|wasm64` and `web/`:** a `clang` with the WebAssembly target and `wasm-ld` (`lld`), plus Node.js 22+ (and optional `wasm-opt` from Binaryen). On macOS, Apple clang has no `wasm-ld`: install Homebrew `llvm` and `lld` (the `Makefile` auto-detects `/opt/homebrew/opt/{lld,llvm}/bin`).

## Quick Start

### 1. Build & Run MVCC SQLite

```sh
# Builds build/libsqlite_mvcc.{a,dylib|so}, build/sqlite-mvcc, and build/sqlite-mvccd
make all

# Fast -O1 development build, or full LTO + IR-level PGO + native CPU build
make dev
make pgo PGO_LTO=full

# Optional full-stack ThreadSanitizer / AddressSanitizer libraries
make tsan
make asan

# Interactive or one-shot SQL CLI (local file, :memory:, or s3://... / mem://...)
./bin/sqlite-mvcc mydb.db "CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT); INSERT INTO t VALUES (1,'hello'); SELECT * FROM t;"
./bin/sqlite-mvcc mydb.db

# Standalone multi-core HTTP/1.1 daemon (local or S3/R2)
./bin/sqlite-mvccd --db mydb.db --listen 127.0.0.1:8080
```

Link a C program against either the concurrency-first `db_*` API or the standard `sqlite3_*` API (see [C API, PRAGMAs & Compatibility](docs/sqlite/c-api.md)):

```sh
clang -O2 -Iinclude app.c build/libsqlite_mvcc.dylib -Wl,-rpath,build -lpthread -o app   # macOS
clang -O2 -Iinclude app.c build/libsqlite_mvcc.so -Wl,-rpath,build -lpthread -o app      # Linux
```

### 2. Interactive Browser Product Sites & Demos (`web/`)

```sh
# Builds build/wasm/sqlite_mvcc.wasm and serves http://127.0.0.1:8080/
make web
```

Serves all four interactive pages (`/` Kvist man-page & SQL REPL, `/playground` full-screen REPL, `/agents` spatial branching & 3-way merge DAG, and `/codedb` CodeDB & Z3 Proof Studio). See [WebAssembly & Browser Runtime](docs/sqlite/wasm.md).

### 3. CodeDB (`lang-maker codedb`)

Index any `#lang bedrock` program (AST, interfaces vs. implementations, callgraph, effects, alpha-canonicalized Z3 proofs, `tokenizer='code'` FTS, and 32-dim vectors) into a branchable MVCC SQLite database:

```sh
./bin/lang-maker codedb init sqlite/core_bridge.rkt --db /tmp/code.db
./bin/lang-maker codedb search "kbtree scan range" --db /tmp/code.db
./bin/lang-maker codedb demo sqlite/core_bridge.rkt
./bin/lang-maker codedb --help
```

### 4. Run Test Suites

Runs M0–M3 worked examples, negative corpus, `#lang bedrock/abi`, surface ergonomics, stdlib (`#:align`, atomic `#:order`, `option`/`result`/`bytes`/`once` with 8-thread TSan/ASan), 4-way differential UB & runtime parity, effect specialization, object build cache, 3-way differential SQL testing, deterministic concurrency & crash simulation, native multi-threaded TSan/ASan/`leaks` stress tests, WebAssembly targets, portable SIMD, native actors, and daemon protocol suites:

```sh
racket -S . tests/run-all.rkt
racket -S . tests/run-all.rkt simd wasm daemon   # run matching suites only
```

Run only tests affected by recent changes, or a Bedrock module's own `define-test` blocks:

```sh
./bin/lang-maker test            # tests reachable from what changed since their last run
./bin/lang-maker test --dry-run  # which tests would run, and why
./bin/lang-maker test --all      # every test; --filter RX narrows it

./bin/lang-maker test my-module.rkt --mode native --checked --sanitize address
./bin/lang-maker test my-module.rkt --mode model --filter torn-header
```

Native C & WASM verification targets (see [`Makefile`](Makefile) for `_asan`/`_tsan`/`_ubsan` variants):

```sh
make test-fts test-vec test-vec-ivf test-hybrid-phase4 test-hybrid-torture
make test-branching test-code-branch-sql test-code-branch-torture
make test-alter-types test-replication test-s3 test-daemon-server
make test-wasm-sqlite
```

### 5. Build & Profile Individual Bedrock Programs (`bedrockc`)

`./bin/lang-maker` automatically builds and delegates to `compiler/target/release/bedrockc`:

```sh
./bin/lang-maker build experiments/packet/packet.rkt -o packet.o --emit-h packet.h --audit packet.audit
./bin/lang-maker build experiments/query/server.rkt -o query.o --emit-h query.h --audit query.audit
./bin/lang-maker profile sqlite/core_bridge.rkt --rlimit 500000
./bin/lang-maker check --target wasm32 experiments/query/server.rkt
```

Larger native builds split LLVM IR into parallel codegen units cached in `.bedrock-build-cache/` (`BEDROCK_BUILD_CACHE_DIR` overrides the location, `--no-cache` disables it, `-j <N>` sets parallelism). Additional `build` flags include `--dev` (`-O1`), `--whole-program`, `--external-runtime`, `--lto[=thin|full]`, `--pgo-generate[=<dir>]` / `--pgo-use <profdata>`, `--march <cpu>`, and `--sanitize=thread|address`.

### 6. Build for WebAssembly

```sh
# Freestanding wasm32 module (exports export-c functions, memory, __heap_base)
./bin/lang-maker build experiments/packet/packet.rkt -o packet.wasm --target wasm32

# Link extra C code into the module
./bin/lang-maker build experiments/query/server.rkt -o query.wasm --target wasm32 --extra-c tests/wasm/query-host.c

# Emit a wasm object to link yourself
./bin/lang-maker build sqlite/core_bridge.rkt -o core.o --target wasm32
```

- `--target` (`build`, `check`, `profile`) accepts `native` (default), `wasm32`, `wasm64`, or any clang target triple. Pointer-sized types and `sizeof` obligations are proven per target.
- Modules are freestanding (no `libc`; allocator grows linear memory directly; unresolved `import-c` symbols become `env` imports). From JS, `i64`/`u64` values are `BigInt`s; `wasm64` requires memory64 (`--experimental-wasm-memory64`). `--shared` and `--sanitize` are unsupported for wasm.

### 7. Proof Cache & Parallel Proving

- Proven obligations are cached one file per obligation in `.bedrock-proof-cache/` next to each module (override globally with `BEDROCK_PROOF_CACHE_DIR=/some/dir`, or back with a shared MVCC SQLite database via `BEDROCK_PROOF_DB`). Keys alpha-normalize local variables so renaming locals or unrelated edits never invalidate proofs.
- Obligations requiring Z3 run in parallel across isolated Z3 contexts (`BEDROCK_SMT_JOBS=N`, default CPU count capped at 8).

## Language Highlights (`#lang bedrock`)

- **Proof-gated safety with low-ceremony ergonomics:** Affine ownership, scoped borrows (`with-view`, user-defined `define-view`), safe mutable locals (`var` / `set!`), `while`, early `return`, labeled `loop` / `break` / `continue`, `min` / `max` / `clamp`, unannotated lambdas & automatic eta-expansion, and Tier-1 unsigned BV closure in `bedrockc` before invoking Z3 `QF_BV`.
- **Algebraic effects:** Resumable and payload-bearing `#:abort` effects, compile-time effect specialization, `import-c #:effects` FFI sealing, and freestanding `Clock`/`Random`/`Fs*` handlers in `bedrock/std/sys`.
- **Systems & concurrency control:** Static `.rodata` constant tables (`define-const`), explicit power-of-two `#:align N` on structs and fields (verified against C ABI `alignof`/`offsetof`), explicit atomic memory orderings (`#:order relaxed|acquire|release|acq-rel|seq-cst`), portable `Simd`, and 128-byte cache-line-isolated epoch-based reclamation (`with-epoch` / `epoch-load` / `epoch-retire`).
- **Standard library (`bedrock/std/`):** `vec`, 0-unsafe `hashmap`, `option`, `result`, `bytes`, `bytes-sugar`, `cstring`, `optional-box`, `once` (`OnceBox`), `sync`, and `sys`.

## Layout

- [`compiler/`](compiler/) — Native Rust **`bedrockc`** compiler (zero external Cargo deps): `#lang bedrock` 5-pass checker (`elaborate`, `ownership`, `effects`, `obligations`, `smt` + deterministic Z3 FFI), `specialize`, `core_ir` / `core_interp`, `lower`, parallel multi-CGU `llvm_emit`, freestanding/native `runtime`, `#lang bedrock/abi` codegen (`src/abi/`), disk proof & object caching, and `codedb` (`src/codedb.rs`).
- [`bedrock/`](bedrock/) — `#lang bedrock` & `#lang bedrock/abi` Racket language definitions, AST & cached macro expander (`expand-to-core.rkt`), `bedrock/unsafe` gate, Racket reference model & deterministic simulator (`bedrock/model/`), affected-test runner (`testing.rkt`, `test-runner.rkt`), and standard library (`bedrock/std/{vec,hashmap,option,result,bytes,bytes-sugar,cstring,optional-box,once,sync,sys}.rkt`).
- [`db/`](db/) & [`actor/`](actor/) — Surface language macro libraries (`db/packet`, `db/storage`, `db/query`, `db/format`, `db/grammar`, `db/vm`, `db/func`, `db/rewrite`, and `#lang actor` with native compilation and deterministic simulation via `actor/sim.rkt`).
- [`sqlite/`](sqlite/README.md) — Full MVCC SQLite engine ([`docs/sqlite/`](docs/README.md#mvcc-sqlite-sqlite-mvcc)): 70+ zero-unsafe `#lang bedrock` storage, CoW B+Tree (`btree`/`kbtree`), MVCC/SSI, streaming Volcano, SQL frontend/planner/write/aggregate/window/CTE/integrity, CoW FTS/BM25/WAND (`fts.rkt`), CoW vector (`vec.rkt`, `vec-ivf.rkt`), S3/R2 SigV4/HTTP/cache, branching/diff (`branch*.rkt`), logical replication (`repl-format.rkt`, `sql-repl-codec.rkt`), and rich-type/JSONB/decimal/date extensions, orchestrated by a thin `#lang bedrock/abi` layer in [`sqlite/engine/`](sqlite/engine/) plus freestanding `wasm32` shims in [`sqlite/wasm/`](sqlite/wasm/).
- [`daemon/`](daemon/README.md) — Standalone multi-core remote MVCC SQLite HTTP/1.1 daemon (`bin/sqlite-mvccd`, [`docs/sqlite/daemon.md`](docs/sqlite/daemon.md)).
- [`web/`](web/) — Four interactive product sites & browser WASM studios (`index.html`, `playground.html`, `agents.html`, `codedb.html`), local server (`serve.mjs`), and guarded Cloudflare R2 proxy (`r2-proxy/`; see [`docs/sqlite/wasm.md`](docs/sqlite/wasm.md)).
- [`docs/`](docs/README.md) — Full documentation hub under [`docs/sqlite/`](docs/sqlite/), plus [`docs/follow-ups.md`](docs/follow-ups.md) and [`docs/original-gist/`](docs/original-gist/).
- [`bin/`](bin/) — `lang-maker` compiler/codedb/test CLI, `sqlite-mvcc` SQL CLI launcher, and `sqlite-mvccd` daemon launcher.
- [`include/`](include/) & [`Makefile`](Makefile) — Public C header ([`include/mvcc_sqlite.h`](include/mvcc_sqlite.h)) and native/dev/PGO/LTO/TSan/ASan/UBSan/WASM build targets.
- [`tests/`](tests/) — End-to-end Racket, C, Node WASM, and driver suites covering compiler soundness, MVCC/SSI simulation, hybrid search, SQL branching/merge, `ALTER TABLE`/rich types, CDC, S3, and daemon.
- [`benchmarks/`](benchmarks/README.md) — SQLite head-to-head `bakeoff`, upstream `speedtest1`, `sqllogictest`, `planner_bakeoff`, `wasm_bench.mjs`, `bench_hybrid`, `levenshtein/`, and `devspeed/`.
- [`eval/`](eval/README.md) & [`experiments/`](experiments/README.md) — `lmeval` agent benchmark harness and original design-doc experiment sources.

## License

MIT — see [`LICENSE`](LICENSE).
