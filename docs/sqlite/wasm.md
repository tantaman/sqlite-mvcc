# WebAssembly & Browser Runtime

MVCC SQLite (`sqlite_mvcc.wasm`) compiles from `#lang bedrock` sources to freestanding **`wasm32`** binaries (no `libc` or Emscripten runtime required), with SIMD128 and bulk-memory support enabled.

## Prerequisites

- A `clang` with the WebAssembly target and `wasm-ld` (`lld`), plus Node.js for CLI tests and the local demo server.
  - On macOS, Apple Clang does not include `wasm-ld`: install Homebrew `llvm` and `lld` (the [`Makefile`](../../Makefile) auto-detects `/opt/homebrew/opt/lld/bin` and `/opt/homebrew/opt/llvm/bin`).
- Optional: `wasm-opt` (Binaryen) for post-link size optimization (`-Oz --converge`).

## Build Targets

| Command | Output | Description |
| :-- | :-- | :-- |
| `make wasm` | `build/wasm/sqlite_mvcc.wasm` | Size-optimized (`-Oz` + `wasm-opt`) MVCC SQLite CLI + C API module |
| `make wasm-lib` | `build/wasm/sqlite_mvcc_lib.wasm` | Size-optimized MVCC SQLite C API library without the CLI shim |
| `make wasm-bedrockc` | `build/wasm/bedrockc.wasm` | The Bedrock compiler itself, for the live checker on `web/bedrock.html` ([details](#bedrockc-in-the-browser-webbedrock-workerjs)) |
| `make wasm-fast` | `build/wasm-o3/sqlite_mvcc.wasm` | Speed-optimized (`-O3`) build |
| `make wasm-bench` | — | Runs `benchmarks/wasm_bench.mjs` comparing `-Oz` and `-O3` builds vs `@sqlite.org/sqlite-wasm` |
| `make test-wasm-sqlite` | — | Runs Node suites (`tests/wasm/sqlite-cli-test.mjs` and `tests/wasm/agents-demo-test.mjs`) |
| `make web` | — | Builds `sqlite_mvcc.wasm` and serves [`web/`](../../web) with Brotli/gzip at `http://127.0.0.1:8080/` |
| `make pages-site` | `build/site/` | Assembles the complete static site bundle (all 4 product/studio pages, workers, seed, OG images, `sqlite_mvcc.wasm`) |
| `make cf-deploy` | — | Builds `pages-site` and deploys via `cf deploy` |

## Exported WebAssembly Surface

### `sqlite_mvcc.wasm` & `sqlite_mvcc_lib.wasm`

Both modules export the core `sqlite3_*` C API (`sqlite3_open`, `sqlite3_open_v2`, `sqlite3_close`, `sqlite3_exec`, `sqlite3_prepare_v2` / `v3`, `sqlite3_bind_*`, `sqlite3_step`, `sqlite3_reset`, `sqlite3_finalize`, `sqlite3_column_*`, `sqlite3_malloc` / `realloc` / `free`, `sqlite3_mvcc_stats`, and the `sqlite3_mvcc_*` object-storage sync/ETag/head/GC/sweep helpers).

`sqlite_mvcc.wasm` additionally links [`sqlite/wasm/wasm_cli.c`](../../sqlite/wasm/wasm_cli.c), exporting a multi-session REPL interface:

- `wasm_cli_session_create`, `wasm_cli_session_select`, `wasm_cli_session_destroy`
- `wasm_cli_open`, `wasm_cli_close`, `wasm_cli_eval_line`, `wasm_cli_exec`, `wasm_cli_reset_buffer`, `wasm_cli_in_continuation`
- `wasm_cli_version`, `wasm_cli_db_path`, `wasm_cli_get_stats`
- `wasm_cli_set_max_rows`, `wasm_cli_set_max_col_width`, `wasm_cli_last_truncated` (UTF-8-safe box truncation & large-result guardrails)

The WASM REPL supports the native CLI dot-commands (`.tables`, `.schema`, `.headers`, `.mode`, `.stats`, `.checkpoint`, `.sync`, `.branches`, `.branch`, `.snapshots`, `.snapshot`, `.diff`, `.sweep`) plus `.gc [compact]` and `.open [PATH]`. Local OPFS files share a single `db_engine` across sessions, while `:memory:` and `s3://`/`mem://` sessions get independent engines so separate tabs behave as independent distributed nodes racing ETag CAS.

### Async Object-Store Faulting Arm (`DB_OBJ_MISS`)

Platform imports (randomness, freestanding `os_uuidv7_next`, wall clock, file I/O, and object-store bridge) live in [`sqlite/wasm/wasm_platform.c`](../../sqlite/wasm/wasm_platform.c) and [`sqlite/wasm/wasm_platform.h`](../../sqlite/wasm/wasm_platform.h).

For async JS/TS runtimes that cannot block a synchronous WASM import on `await` (such as Cloudflare Workers, Durable Objects, and browser workers), `wasm_platform.c` exports the faulting-arm helpers (`wasm_obj_miss_count`, `wasm_obj_miss_handle`, `wasm_obj_miss_kind`, `wasm_obj_miss_seg`, `wasm_obj_miss_page`, `wasm_obj_clear_misses`). Returning `DB_OBJ_MISS (-5)` from `host_obj_get_head` / `host_obj_read_page` unwinds the turn cleanly so the host can batch missing heads and 64 KiB chunks with `Promise.all` and replay (see [`tests/wasm/sqlite-r2-attach-test.mjs`](../../tests/wasm/sqlite-r2-attach-test.mjs)).

## Interactive Web Product Sites & Demos (`web/`)

`make web` serves the product pages and interactive playgrounds (hosted publicly at `kvistdb.org` under the **Kvist** product name):

| Page & Route | Description |
| :-- | :-- |
| [`web/index.html`](../../web/index.html) (`/`) | `kvist(3)` man-page site + embedded `sqlite_mvcc.wasm` CLI (local OPFS, 5.5 GiB R2 OSS dataset RO, live R2 RW CAS sandbox, hybrid search & branching chips) |
| [`web/bedrock.html`](../../web/bedrock.html) (`/bedrock`) | `bedrock(7)` man-page site for the language + live checker: `bedrockc.wasm` runs `check`, `test`, LLVM IR output and `audit` on the program in the editor |
| [`web/playground.html`](../../web/playground.html) (`/playground`) | Full-screen `sqlite_mvcc.wasm` SQL REPL with OPFS / R2 sources and session controls |
| [`web/agents.html`](../../web/agents.html) (`/agents`) | Spatial vertical DAG of live `sqlite_mvcc.wasm` CLI panes with zero-copy branching, snapshot history, and inline 3-way `MERGE BRANCH` conflict resolution |
| [`web/codedb.html`](../../web/codedb.html) (`/codedb`) | Branchable Codebase & Z3 Proof Studio over a real Bedrock AST seed (`codedb-seed.json`) with code-aware FTS + vector hybrid search, semantic diffs, and 3-way merge |

### `bedrockc` in the Browser (`web/bedrock-worker.js`)

`make wasm-bedrockc` compiles the Rust compiler itself for `wasm32-wasip1` (1,268 KiB Brotli; needs `rustup target add wasm32-wasip1`). [`web/bedrock-wasi.js`](../../web/bedrock-wasi.js) runs it over an in-memory filesystem, and also works in Node. This build differs from the native one in three ways:

- **Solver:** WebAssembly cannot load `libz3`, so [`compiler/src/bitblast.rs`](../../compiler/src/bitblast.rs) decides the obligations that the Tier-1 rules leave. Native builds never use it. `cargo test bitblast` compares its verdicts and counterexamples with Z3's.
- **Target:** it checks and emits LLVM IR for `wasm32` only, because it cannot run `clang`.
- **Macros:** modules that need Racket's expander (`#lang db/*`, procedural Racket macros) are rejected.

`make test-wasm-bedrock` runs every example on the page through it. A new `bedrock/std` module must be added to `STD_FILES` in `web/bedrock-worker.js`; the test fails until it is.

### Browser Storage Backends (`web/worker.js`)

[`web/worker.js`](../../web/worker.js) runs `sqlite_mvcc.wasm` inside a Dedicated Web Worker with three storage backends:

1. **OPFS (primary local persistence):** Synchronous `FileSystemSyncAccessHandle` mapped directly onto `sqlite_io_pread` / `pwrite` / `sync` / `size` / `truncate`, with cross-tab leader election (`navigator.locks` + `BroadcastChannel`).
2. **IndexedDB fallback:** Automatic virtual-filesystem fallback when OPFS synchronous handles are unavailable.
3. **HTTP / Cloudflare R2 object storage:** Reads `s3://` URIs via 64 KiB aligned HTTP `Range` GETs with an in-memory chunk cache (256 chunks / 16 MiB) and a per-query GET guardrail. Adding `?rw=1` enables read-write object-storage commits using conditional `If-Match` / `If-None-Match: *` CAS.

### Guarded Cloudflare R2 Proxy

[`web/r2-proxy/src/index.ts`](../../web/r2-proxy/src/index.ts) is a minimal Cloudflare Worker proxy for public browser sandboxes. It keeps R2 credentials off the client while enforcing:

- Prefix isolation (`rw/meta/head` and `rw/seg/<16-hex>.cow` only)
- Exact 4 KiB head writes with `If-Match` / `If-None-Match: *` CAS
- 512 KiB per-segment size cap
- `Range` GETs, `If-None-Match` / `304 Not Modified`, immutable segment caching, and CORS headers

Run locally:

```sh
make web
# Serves http://127.0.0.1:8080/ (override with HOST=... PORT=...)
```
