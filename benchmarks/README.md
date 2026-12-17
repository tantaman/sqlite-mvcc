# SQLite Bake-Off & Official `sqllogictest` Suite

Head-to-head correctness and performance harness comparing our Bedrock MVCC SQLite engine (`libsqlite_mvcc.a`) against system SQLite (`-lsqlite3`) through the exact same `sqlite3_*` C API.

## Build

```sh
make all bakeoff slt planner-bakeoff
```

This builds:
- `build/bakeoff_mvcc` & `build/bakeoff_sqlite3` from [bakeoff.c](bakeoff.c) (`speedtest1`, multi-threaded concurrency `600`–`630`, and counted-tree `700`–`750`).
- `build/speedtest1_mvcc` & `build/speedtest1_sqlite3` (`make speedtest1`) from SQLite's own **unmodified** `speedtest1.c`. [speedtest1_shim.c](speedtest1_shim.c) is linked into the MVCC build only; it supplies the few non-core functions `speedtest1` calls (clock VFS, `sqlite3_status`, `sqlite3_db_status`, `sqlite3_test_control`, `sqlite3_strglob`).
- `build/slt_mvcc` & `build/slt_sqlite3` from [slt_runner.c](slt_runner.c) (official SQLite `sqllogictest` runner with MD5 hash verification).
- `build/planner_mvcc` & `build/planner_sqlite3` from [planner_bakeoff.c](planner_bakeoff.c) (15-query planner bake-off `P01`–`P15` against SQLite with `ANALYZE`).

## Fetch Upstream `sqllogictest` & `speedtest1.c`

Upstream corpora are kept untracked under `benchmarks/upstream/` (`.gitignore`d):

```sh
mkdir -p benchmarks/upstream/slt
curl -fsSL https://raw.githubusercontent.com/sqlite/sqlite/master/test/speedtest1.c \
  -o benchmarks/upstream/speedtest1.c
for f in select1.test select2.test select3.test select4.test slt_lang_aggfunc.test; do
  curl -fsSL "https://raw.githubusercontent.com/cwida/sqllogictest/master/test/$f" \
    -o "benchmarks/upstream/slt/$f"
done
curl -fsSL https://raw.githubusercontent.com/cwida/sqllogictest/master/test/evidence/in1.test \
  -o benchmarks/upstream/slt/in1.test
curl -fsSL https://raw.githubusercontent.com/cwida/sqllogictest/master/test/index/between/10/slt_good_0.test \
  -o benchmarks/upstream/slt/index_between_10.test
curl -fsSL https://raw.githubusercontent.com/cwida/sqllogictest/master/test/index/orderby/10/slt_good_0.test \
  -o benchmarks/upstream/slt/index_orderby_10.test
```

## Pin the baseline

`make bakeoff speedtest1 slt planner-bakeoff` links the stock-SQLite binaries against the system `libsqlite3`. To compare against a specific install (the numbers in [`docs/sqlite/benchmarks.md`](../docs/sqlite/benchmarks.md) use Homebrew SQLite 3.54.1):

```sh
make all bakeoff speedtest1 slt planner-bakeoff SQLITE_PREFIX=$(brew --prefix sqlite)
```

## Run the whole comparison (medians, Markdown output)

```sh
python3 benchmarks/compare.py --verify -n 5
python3 benchmarks/compare.py speedtest1 --size 250 --verify -n 3
python3 benchmarks/compare.py concurrency
```

`--verify` compares upstream hashes in separate runs before timing each testset. The driver omits the values of floating-point results from the hash. Use the numeric regression tests for those. A failed process, mismatched workload list, incomplete output or concurrency error stops the comparison. Use `--build-dir` to select a build outside `build/`.

`speedtest1` testsets `main`, `cte`, `fp` and `parsenumber` run to the end on the MVCC engine. The others (`orm`, `json`, `star`, `app`, `trigger`, `orindex`, `rtree`) stop before the end; [`docs/sqlite/benchmarks.md`](../docs/sqlite/benchmarks.md#other-speedtest1-testsets) says where and why.

## Compare two MVCC revisions

Build both revisions with the same compiler, flags and copy of upstream `speedtest1.c`. For the SQL engine port, `bf4b8cd` is the last revision with the C implementation. Use a separate checkout or source archive for each build. Train each profile on its own source.

```sh
# In each checkout, choose the same build command.
make -j4 all speedtest1 volcano-bench bakeoff
# For a native release build, use this command instead.
make -j4 pgo PGO_LTO=full

# From the candidate checkout
python3 benchmarks/compare.py speedtest1 volcano -n 8 --size 100 --scale 100 \
  --baseline-build-dir ../baseline/build --build-dir build
python3 benchmarks/compare.py concurrency -n 5 --baseline-build-dir ../baseline/build
```

The runner alternates execution order and checks the upstream verification hashes in separate untimed runs. The Volcano suite compares the workload name, row count and order-sensitive checksum for V01 through V20 on every trial. Each trial includes a warm-up and seven timed executions per query. This suite requires two MVCC builds because stock SQLite can visit rows in a different order.

For two MVCC builds, a negative time change means the candidate ran faster. The summary adds the per-query medians. Inspect the individual rows as well, since faster cases can hide slower ones.

## Run

```sh
# 1. Official sqllogictest (29,650 checks across 8 suites)
./build/slt_sqlite3 --quiet benchmarks/upstream/slt/*.test
./build/slt_mvcc    --quiet benchmarks/upstream/slt/*.test

# 2. speedtest1 (:memory:) — 26 tests with exact checksum verification
./build/bakeoff_sqlite3 --mem --scale 100 --speedtest
./build/bakeoff_mvcc    --mem --scale 100 --speedtest

# 3. speedtest1 (file mode) + multi-threaded concurrency (600..630)
./build/bakeoff_sqlite3 --scale 100 --all
./build/bakeoff_mvcc    --scale 100 --all

# 4. Counted CoW B+Tree O(1)/O(log N) planner & execution bake-off (700..750, N=50k)
./build/bakeoff_sqlite3 --mem --counted
./build/bakeoff_mvcc    --mem --counted

# 5. Query planner head-to-head bake-off (P01..P15, SQLite runs ANALYZE)
./build/planner_sqlite3 --plans
./build/planner_mvcc    --plans
```

## WebAssembly Benchmark (`wasm_bench.mjs`)

Compare our freestanding `wasm32` builds (`build/wasm/sqlite_mvcc.wasm` at `-Oz` and `build/wasm-o3/sqlite_mvcc.wasm` at `-O3`, both exporting the CLI and `sqlite3_*` C API) against official `@sqlite.org/sqlite-wasm`:

```sh
# Fetch official @sqlite.org/sqlite-wasm into the gitignored upstream directory
npm install --no-audit --no-fund --prefix benchmarks/upstream/sqlite-wasm @sqlite.org/sqlite-wasm

# Build both -Oz (size) and -O3 (speed) wasm32 modules and run all suites (5 alternating trials)
make wasm-bench

# Or run selected suites directly:
node benchmarks/wasm_bench.mjs -n 5 --scale 400 size speedtest1-mem speedtest1-vfs sql volcano counted
```

Suites: `size` (raw/gzip/brotli, compile, cold init & initial memory), `speedtest1-mem` (26 C-API tests on `:memory:`), `speedtest1-vfs` (26 C-API tests on paged RAM-VFS), `sql` (16 pure-SQL CTE/FP/JSON/Window/HashJoin/VACUUM workloads), `volcano` (`V01`–`V20` streaming executor), and `counted` (`700`–`750` counted B+tree queries). All SQL suites verify matching checksums across engines.

## Hybrid Search Benchmark (`bench_hybrid.c`)

50K-scale benchmark comparing native CoW FTS/BM25 + Block-Max WAND + IVF-SQ8/RaBitQ vector search against brute-force and stock SQLite FTS5 across 5 suites (50K × 128D vectors, 10K × 768D vectors, 50K-doc FTS vs FTS5, multi-tenant pre-filter vs adaptive post-filter + 8-thread mixed readers/writers, and 5 ms RTT simulated S3/R2):

```sh
make bench-hybrid
./build/bench_hybrid --scale 50000
./build/bench_hybrid_fts5 --scale 50000
```
