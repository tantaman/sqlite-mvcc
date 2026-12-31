# Benchmarks & Verification

These measurements compare MVCC SQLite with Homebrew SQLite 3.54.1 on [single-threaded](#single-threaded-results) and [concurrent](#concurrency) workloads, alongside SQL differential fuzzing, deterministic concurrency simulations, and power-loss testing. See also [`benchmarks/README.md`](../../benchmarks/README.md) for harness details.

## Method

The runs used an Apple M5 Pro (15 cores, 24 GiB, Darwin 25.6) and Apple Clang 21. MVCC SQLite was built with `make pgo PGO_LTO=full`, which enables `-O3 -mcpu=native`, full link-time optimization, and profile-guided optimization trained on smaller workloads. The stock SQLite harness used `-O2`. Each engine used its default cache configuration, so memory use can differ.

Both builds used the same unmodified upstream `speedtest1.c` (SHA-256 `e071ce555da9f0de59645fceab9a599fcb83e5b09d06d5efc9d9e5c88c3f2c16`). The [MVCC shim](../../benchmarks/speedtest1_shim.c) supplies the clock VFS and other interfaces the driver needs. Each run starts with a fresh database file. With `--journal wal`, stock SQLite uses WAL (defaulting to `synchronous=FULL`) and MVCC SQLite uses its copy-on-write pager (defaulting to `synchronous=NORMAL`).

[`compare.py`](../../benchmarks/compare.py) alternates execution order. Each total sums the per-test medians, excluding maintenance tests 980 (`integrity_check`) and 990 (`ANALYZE`). The driver reports whole milliseconds.

## Single-threaded results

At size 100, MVCC SQLite ran faster than stock SQLite on 42 of the [44 timed `speedtest1` workloads](#individual-speedtest1-results), tied on one (summing the added column after updates: 260, 1 ms), and trailed by 1 ms on one (adding a column and querying it: 210, 2 ms vs 1 ms). The 30 main workloads include the `WITHOUT ROWID` tests.

Times are in milliseconds. Speedup is stock SQLite time divided by MVCC SQLite time. Each engine ran five times at size 100 and three times at sizes 25 and 250.

| Size | Testset | SQLite (ms) | MVCC SQLite (ms) | Speedup |
|--:|:--|--:|--:|--:|
| 25 | `main` | 268 | 169 | 1.59× |
| 25 | `cte` | 149 | 78 | 1.91× |
| 25 | `fp` | 210 | 65 | 3.23× |
| 25 | `parsenumber` | 8 | 2 | 4.00× |
| 100 | `main` | 1609 | 813 | 1.98× |
| 100 | `cte` | 632 | 277 | 2.28× |
| 100 | `fp` | 961 | 401 | 2.40× |
| 100 | `parsenumber` | 32 | 7 | 4.57× |
| 250 | `main` | 6437 | 3007 | 2.14× |
| 250 | `cte` | 2357 | 881 | 2.68× |
| 250 | `fp` | 3014 | 1480 | 2.04× |
| 250 | `parsenumber` | 78 | 19 | 4.11× |

Stock SQLite led on a few individual workloads at sizes 25 and 250. At size 25, indexed numeric `BETWEEN` queries (160) took 4 ms on MVCC SQLite vs 3 ms on SQLite. At size 250, the four-way join (310) took 821 ms on MVCC SQLite vs 595 ms on SQLite, and adding or querying the added column (210, 260) took 4 ms vs 3 ms each.

## Individual `speedtest1` results

Each row shows the median of five runs at `--size 100`. Totals sum the individual medians.

### Main workloads (`main`)

| Test | Workload | SQLite (ms) | MVCC SQLite (ms) | Speedup |
|--:|:--|--:|--:|--:|
| 100 | 50,000 inserts without an index | 16 | 10 | 1.60× |
| 110 | 50,000 ordered inserts with one index | 28 | 19 | 1.47× |
| 120 | 50,000 unordered inserts with one index | 30 | 20 | 1.50× |
| 130 | 25 numeric `BETWEEN` queries without an index | 20 | 7 | 2.86× |
| 140 | 10 `LIKE` queries without an index | 44 | 16 | 2.75× |
| 142 | 10 `ORDER BY` queries without an index | 63 | 45 | 1.40× |
| 145 | 10 `ORDER BY` queries with `LIMIT` and no index | 38 | 14 | 2.71× |
| 150 | Create five indexes | 65 | 46 | 1.41× |
| 160 | 10,000 indexed numeric `BETWEEN` queries | 20 | 17 | 1.18× |
| 161 | 10,000 numeric `BETWEEN` queries on a primary key | 20 | 16 | 1.25× |
| 170 | 10,000 indexed text `BETWEEN` queries | 58 | 35 | 1.66× |
| 180 | 50,000 inserts with three indexes | 74 | 39 | 1.90× |
| 190 | Delete and refill one table | 74 | 39 | 1.90× |
| 200 | `VACUUM` | 80 | 54 | 1.48× |
| 210 | Add a column and query it | 1 | 2 | 0.50× |
| 230 | 10,000 indexed numeric range updates | 29 | 23 | 1.26× |
| 240 | 50,000 single-row updates | 61 | 25 | 2.44× |
| 250 | Update all 50,000 rows in one statement | 7 | 5 | 1.40× |
| 260 | Sum the added column after updates | 1 | 1 | 1.00× |
| 270 | 10,000 indexed numeric range deletes | 99 | 45 | 2.20× |
| 280 | 50,000 single-row deletes | 95 | 39 | 2.44× |
| 290 | Refill two 50,000-row tables with `REPLACE` | 142 | 64 | 2.22× |
| 300 | Refill 50,000 rows using `(b&1)==(a&1)` | 60 | 45 | 1.33× |
| 310 | 10,000 four-way joins | 149 | 94 | 1.59× |
| 320 | Subquery in the result set | 97 | 5 | 19.40× |
| 400 | 70,000 `REPLACE` operations on an integer primary key | 36 | 15 | 2.40× |
| 410 | 70,000 lookups by integer primary key | 59 | 13 | 4.54× |
| 500 | 70,000 `REPLACE` operations on a text primary key (`WITHOUT ROWID`) | 48 | 29 | 1.66× |
| 510 | 70,000 lookups by text primary key (`WITHOUT ROWID`) | 72 | 26 | 2.77× |
| 520 | `SELECT DISTINCT` on the integer and text primary-key tables | 23 | 5 | 4.60× |
| | **Total for 30 tests** | **1609** | **813** | **1.98×** |

### Common table expressions (`cte`)

| Test | Workload | SQLite (ms) | MVCC SQLite (ms) | Speedup |
|--:|:--|--:|--:|--:|
| 100 | Sudoku with recursive `digits` | 118 | 66 | 1.79× |
| 200 | Sudoku with `VALUES` for `digits` | 119 | 65 | 1.83× |
| 300 | Mandelbrot set with spacing 0.05 | 277 | 94 | 2.95× |
| 400 | `EXCEPT` on two 1,000,000-row tables | 118 | 52 | 2.27× |
| | **Total for 4 tests** | **632** | **277** | **2.28×** |

### Floating point (`fp`)

| Test | Workload | SQLite (ms) | MVCC SQLite (ms) | Speedup |
|--:|:--|--:|--:|--:|
| 100 | Insert 1,000,000 floating-point values | 161 | 83 | 1.94× |
| 110 | 6 range queries | 121 | 64 | 1.89× |
| 120 | Create three indexes | 384 | 136 | 2.82× |
| 130 | 35 indexed range queries | 86 | 65 | 1.32× |
| 140 | 500,000 calls to `round()` | 55 | 22 | 2.50× |
| 150 | 2,000,000 calls to `printf()` | 154 | 31 | 4.97× |
| | **Total for 6 tests** | **961** | **401** | **2.40×** |

### Number parsing (`parsenumber`)

| Test | Workload | SQLite (ms) | MVCC SQLite (ms) | Speedup |
|--:|:--|--:|--:|--:|
| 100 | Parse 10,000 small integers | 7 | 1 | 7.00× |
| 110 | Parse 10,000 large integers | 8 | 2 | 4.00× |
| 200 | Parse 10,000 small real numbers | 8 | 2 | 4.00× |
| 210 | Parse 10,000 large real numbers | 9 | 2 | 4.50× |
| | **Total for 4 tests** | **32** | **7** | **4.57×** |

## Concurrency

[The concurrency tests](../../benchmarks/bakeoff.c) use a connection per thread, `synchronous=NORMAL`, and a 10-second busy timeout. Each row reports the median rate over five runs. The ratio is MVCC SQLite throughput divided by SQLite throughput. Test 620 checks the final sum against the number of commits. Test 630 issues 40 commits per writer, with a mutex around SQLite writes to avoid busy-handler backoff. MVCC SQLite uses its own group-commit queue. These short bursts do not measure steady-state sync latency.

| Test | Workload | SQLite (/s) | MVCC SQLite (/s) | Ratio |
|:--|:--|--:|--:|--:|
| 600a | 1T point lookups | 1,294,753 | 8,606,781 | 6.65× |
| 600b | 2T point lookups | 1,241,556 | 16,951,347 | 13.65× |
| 600c | 4T point lookups | 1,243,074 | 29,726,256 | 23.91× |
| 610a | 1T 100-row range scans | 409,963 | 955,768 | 2.33× |
| 610b | 2T 100-row range scans | 607,439 | 1,705,369 | 2.81× |
| 610c | 4T 100-row range scans | 584,865 | 2,984,110 | 5.10× |
| 620 | 4 readers and 1 writer, reads/s | 321,106 | 29,476,318 | 91.80× |
| 620 | 4 readers and 1 writer, writer commits/s | 40,216 | 161,724 | 4.02× |
| 630a | 1T disjoint writers | 139,373 | 227,273 | 1.63× |
| 630b | 4T disjoint writers | 118,871 | 170,576 | 1.43× |
| 630c | 8T disjoint writers | 123,077 | 206,318 | 1.68× |

## Checks and limitations

MVCC SQLite and stock SQLite returned matching upstream `--verify` hashes in separate untimed runs at all three sizes. The driver hashes the type of floating-point results but omits their values, and `parsenumber` contributes no result bytes. Separate tests cover numeric values, prepared statements, savepoints, concurrent DDL, and recovery. Both engines passed 29,650 SQL logic checks with two skips and produced matching checksums on all 32 in-memory workloads in [`bakeoff.c`](../../benchmarks/bakeoff.c).

## SQL parity and transaction tests

The [SQL comparison driver](../../tests/fuzz_diff.c) ran 30,000 seeded workloads against two stock SQLite reference builds. All 7,522,215 writes and savepoint operations matched both references, and every workload ended with identical table contents. The table counts **differences** in the remaining SELECT and feature checks.

| Reference | Different SELECTs out of 1,600,000 | Different feature checks out of 2,430,000 |
|:--|--:|--:|
| System SQLite 3.51.0 | 912 | 6 |
| Homebrew SQLite 3.54.1 | 5,396 | 695 |

Both stock SQLite versions differed from MVCC SQLite on 388 checks. On replay, switching SQLite 3.51.0's index choice changed 333 outcomes, including 281 integer overflows. Another 54 returned equal numbers with different storage classes, and one ordered tied rows differently. Version-specific differences included conversion of real numbers to text, empty `printf` results, and `NOT IN` with a nullable descending index. In 239 such `NOT IN` cases the subquery contained a NULL. SQLite 3.51.0 returned extra rows with the index, then agreed with MVCC SQLite and SQLite 3.54.1 on a table scan.

The [native scheduler](../../tests/test_native_sim.c) checked two million deterministic schedules of five clients. It validates each read against a ledger, checks the committed state from another connection, and searches for a serial order consistent with real time. The ten million transaction attempts included 6,103,071 commits, 3,096,487 conflicts, and 800,442 explicit rollbacks.

The [Racket SQL model](../../tests/test-sqlite-sim.rkt) passed 100,000 schedules of audits, transfers, and conditional inserts, with 941,507 commits and 258,493 conflicts. The [power-loss test](../../tests/test_power_loss.c) recovered a valid state in 1,000 trials each at `NORMAL` and `FULL`. These checks cover the sampled histories and SQL features. See [What is not supported](c-api.md#what-is-not-supported).

## Other `speedtest1` testsets

Earlier runs at `06f8d5e` identified these limits outside the four measured testsets (`MATERIALIZED` CTE hints, `STRICT` tables, `CREATE VIEW`, and star-join planning have since been implemented):

| Testset | Where it stopped at `06f8d5e` |
|:--|:--|
| `orm` | Creates a table with more than 64 columns |
| `json` | Used a `MATERIALIZED` CTE hint (now supported) |
| `app` | Created a `STRICT` table (now supported) |
| `orindex` | Writes statistics into `sqlite_stat1` |
| `trigger` | Created a view (now supported; stock SQLite 3.54.1 also stops on this testset, with `no such table: t1`) |
| `star` | Test 130 star join hit a Cartesian plan (planner now fixed) |
| `rtree` | Needs `R*Tree`, which neither build includes |

## Reproduce

Run from the repository root. The following commands use Homebrew SQLite; omit `SQLITE_PREFIX` to use the system library. Check the `speedtest1.c` hash against [Method](#method) if you fetch a newer copy.

```sh
mkdir -p benchmarks/upstream
curl -fsSL https://raw.githubusercontent.com/sqlite/sqlite/master/test/speedtest1.c \
  -o benchmarks/upstream/speedtest1.c
shasum -a 256 benchmarks/upstream/speedtest1.c

make pgo PGO_LTO=full SQLITE_PREFIX="$(brew --prefix sqlite)"
python3 benchmarks/compare.py --verify -n 5
python3 benchmarks/compare.py speedtest1 --verify --size 25 -n 3
python3 benchmarks/compare.py speedtest1 --verify --size 250 -n 3
```

For the default build, use `make all bakeoff speedtest1 SQLITE_PREFIX="$(brew --prefix sqlite)"` instead of `make pgo`. See [`benchmarks/README.md`](../../benchmarks/README.md) for fetching upstream `sqllogictest` files and additional options.

To check correctness after the optimized build:

```sh
make slt test-multiprocess LTO=full NATIVE=1 PGO=use SQLITE_PREFIX="$(brew --prefix sqlite)"
./build/slt_mvcc --quiet benchmarks/upstream/slt/*.test
./build/slt_sqlite3 --quiet benchmarks/upstream/slt/*.test
./build/test_multiprocess
```

For longer deterministic simulations and SQL differential comparisons:

```sh
make test-read-paths test-native-sim test-power-loss fuzz-diff LTO=full NATIVE=1 PGO=use
./build/test_read_paths
./build/test_native_sim 2000000 1
./build/test_power_loss 1000 336699
racket tests/test-sqlite-sim.rkt --seeds 100000
```

`fuzz_diff` uses the system SQLite library by default. Pass `--reference "$(brew --prefix sqlite)/lib/libsqlite3.dylib"` on macOS to compare against Homebrew SQLite (exits 1 on differences; use `--dump-round N` to print a single workload):

```sh
./build/fuzz_diff --only-diff --seed 0x77eda3 --diff-rounds 2500 --queries-per-round 32
./build/fuzz_diff --only-diff --seed 0x7a915e2 --diff-rounds 5000 --queries-per-round 64
```

`make fuzz-seeds` runs twelve seeds of 150 databases each, four at a time, and CI does the same on Linux x64. Set `FUZZ_SEEDS="8 9 10"` to try others.

When the engines disagree, the driver asks again before it reports a mismatch. It lists the difference as `excused` if SQLite gives our answer on plain copies of the tables, without indexes, constraints or its optimizer; if a sum agrees once rows with numbers beyond 1e15 are gone; or if a `UNION`, `INTERSECT` or `EXCEPT` differs only in `0` and `0.0`.

The 30,000 workloads used the first command with seeds `0x77eda3`, `0x20261212`, `0x93b536ac`, and `0x5ead54e1`, and the second with `0x7a915e2`, `0xcab22178`, `0x38a11ce`, and `0x4f8dd90a`.

`make fuzz-rings` sends the same workloads through `sqlite-mvccd`, a Raft cluster and the JavaScript client, and kills daemons while they run. See [Fuzzing in rings](fuzzing.md).

`perf_fuzz` generates queries too, but records their cost and how they behave with many readers. See [Performance fuzzing](perf-fuzzing.md).

## Hybrid Search Benchmarks & Feature Torture Suites

In addition to `speedtest1` and `bakeoff`, the repository includes dedicated benchmarks and adversarial torture suites for hybrid search, SQL branching/merge, and rich types/`ALTER TABLE`:

```sh
# 50K-scale Hybrid Search suite (IVF-SQ8/RaBitQ vs brute-force, 768D vectors,
# 50K-doc FTS/BM25 & Block-Max WAND vs stock SQLite FTS5, pre-filter vs adaptive post-filter,
# and 5 ms RTT simulated S3/R2 cold reads + branching)
make bench-hybrid
./build/bench_hybrid --scale 50000
./build/bench_hybrid_fts5 --scale 50000

# Feature & adversarial torture suites (all support _asan / _tsan / _ubsan)
make test-fts test-vec test-vec-ivf test-hybrid-phase4 test-hybrid-torture \
     test-code-branch-sql test-code-branch-torture test-alter-types
./build/test_hybrid_torture
./build/test_code_and_branch_torture
./build/test_alter_and_types
```

`tests/test_vec_ivf.c` verifies **1.000 Recall@10** on 1,000 × 64D clustered vectors with **0 SSI conflicts** across 4 concurrent writers. All safe `#lang bedrock` SQLite (21,448 obligations), S3 runtime (1,635 obligations), and daemon (1,870 obligations) modules pass Z3 `QF_BV` proof verification (`trapped: 0` at `--rlimit 500000`) with 0 `unsafe` / `import-c` occurrences in CI.
