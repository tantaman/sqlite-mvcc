# Benchmarks & Verification

These measurements compare MVCC SQLite with Homebrew SQLite 3.54.1 on [single-threaded](#single-threaded-results) and [concurrent](#concurrency) workloads, alongside SQL differential fuzzing, deterministic concurrency simulations, and power-loss testing. See also [`benchmarks/README.md`](../../benchmarks/README.md) for harness details.

## Method

The runs used an Apple M5 Pro (15 cores, 24 GiB, Darwin 25.6) and Apple Clang 21. MVCC SQLite was built with `make pgo PGO_LTO=full`, which enables `-O3 -mcpu=native`, full link-time optimization, and profile-guided optimization trained on smaller workloads. The stock SQLite harness used `-O2`. Each engine used its default cache configuration, so memory use can differ.

Both builds used the same unmodified upstream `speedtest1.c` (SHA-256 `e071ce555da9f0de59645fceab9a599fcb83e5b09d06d5efc9d9e5c88c3f2c16`). The [MVCC shim](../../benchmarks/speedtest1_shim.c) supplies the clock VFS and other interfaces the driver needs. Each run starts with a fresh database file. With `--journal wal`, stock SQLite uses WAL (defaulting to `synchronous=FULL`) and MVCC SQLite uses its copy-on-write pager (defaulting to `synchronous=NORMAL`).

[`compare.py`](../../benchmarks/compare.py) alternates execution order. Each total sums the per-test medians, excluding maintenance tests 980 (`integrity_check`) and 990 (`ANALYZE`). The driver reports whole milliseconds.

## Single-threaded results

At size 100, MVCC SQLite ran faster than stock SQLite on 41 of the [44 timed `speedtest1` workloads](#individual-speedtest1-results) and tied on the other three: adding a column and querying it (210, 1 ms), updating all 50,000 rows in one statement (250, 6 ms), and summing the added column after updates (260, 1 ms). The 30 main workloads include the `WITHOUT ROWID` tests.

Times are in milliseconds. Speedup is stock SQLite time divided by MVCC SQLite time. Each engine ran five times at size 100 and three times at sizes 25 and 250.

| Size | Testset | SQLite (ms) | MVCC SQLite (ms) | Speedup |
|--:|:--|--:|--:|--:|
| 25 | `main` | 259 | 196 | 1.32× |
| 25 | `cte` | 147 | 75 | 1.96× |
| 25 | `fp` | 205 | 66 | 3.11× |
| 25 | `parsenumber` | 7 | 3 | 2.33× |
| 100 | `main` | 1555 | 917 | 1.70× |
| 100 | `cte` | 617 | 282 | 2.19× |
| 100 | `fp` | 941 | 400 | 2.35× |
| 100 | `parsenumber` | 31 | 12 | 2.58× |
| 250 | `main` | 6347 | 3464 | 1.83× |
| 250 | `cte` | 2353 | 1041 | 2.26× |
| 250 | `fp` | 2986 | 1538 | 1.94× |
| 250 | `parsenumber` | 79 | 33 | 2.39× |

Stock SQLite led on some individual workloads at sizes 25 and 250. At size 25, indexed range deletes (270) took 15 ms on MVCC SQLite vs 8 ms on SQLite, single-row deletes (280) took 14 ms vs 8 ms, and three other workloads differed by 1 ms (230, 240, 310). At size 250, the four-way join (310) took 967 ms on MVCC SQLite vs 572 ms on SQLite, indexed floating-point range queries (`fp` 130) took 498 ms vs 489 ms, and querying the added column (260) took 4 ms vs 3 ms.

## Individual `speedtest1` results

Each row shows the median of five runs at `--size 100`. Totals sum the individual medians. The three 1.00× results are ties at the timer's 1 ms resolution.

### Main workloads (`main`)

| Test | Workload | SQLite (ms) | MVCC SQLite (ms) | Speedup |
|--:|:--|--:|--:|--:|
| 100 | 50,000 inserts without an index | 15 | 11 | 1.36× |
| 110 | 50,000 ordered inserts with one index | 28 | 19 | 1.47× |
| 120 | 50,000 unordered inserts with one index | 28 | 19 | 1.47× |
| 130 | 25 numeric `BETWEEN` queries without an index | 20 | 7 | 2.86× |
| 140 | 10 `LIKE` queries without an index | 42 | 18 | 2.33× |
| 142 | 10 `ORDER BY` queries without an index | 61 | 45 | 1.36× |
| 145 | 10 `ORDER BY` queries with `LIMIT` and no index | 37 | 35 | 1.06× |
| 150 | Create five indexes | 63 | 45 | 1.40× |
| 160 | 10,000 indexed numeric `BETWEEN` queries | 20 | 14 | 1.43× |
| 161 | 10,000 numeric `BETWEEN` queries on a primary key | 19 | 14 | 1.36× |
| 170 | 10,000 indexed text `BETWEEN` queries | 56 | 35 | 1.60× |
| 180 | 50,000 inserts with three indexes | 72 | 35 | 2.06× |
| 190 | Delete and refill one table | 72 | 35 | 2.06× |
| 200 | `VACUUM` | 79 | 61 | 1.30× |
| 210 | Add a column and query it | 1 | 1 | 1.00× |
| 230 | 10,000 indexed numeric range updates | 28 | 24 | 1.17× |
| 240 | 50,000 single-row updates | 58 | 27 | 2.15× |
| 250 | Update all 50,000 rows in one statement | 6 | 6 | 1.00× |
| 260 | Sum the added column after updates | 1 | 1 | 1.00× |
| 270 | 10,000 indexed numeric range deletes | 94 | 83 | 1.13× |
| 280 | 50,000 single-row deletes | 92 | 70 | 1.31× |
| 290 | Refill two 50,000-row tables with `REPLACE` | 138 | 56 | 2.46× |
| 300 | Refill 50,000 rows using `(b&1)==(a&1)` | 58 | 43 | 1.35× |
| 310 | 10,000 four-way joins | 142 | 112 | 1.27× |
| 320 | Subquery in the result set | 95 | 3 | 31.67× |
| 400 | 70,000 `REPLACE` operations on an integer primary key | 35 | 13 | 2.69× |
| 410 | 70,000 lookups by integer primary key | 57 | 14 | 4.07× |
| 500 | 70,000 `REPLACE` operations on a text primary key (`WITHOUT ROWID`) | 46 | 29 | 1.59× |
| 510 | 70,000 lookups by text primary key (`WITHOUT ROWID`) | 70 | 36 | 1.94× |
| 520 | `SELECT DISTINCT` on the integer and text primary-key tables | 22 | 6 | 3.67× |
| | **Total for 30 tests** | **1555** | **917** | **1.70×** |

### Common table expressions (`cte`)

| Test | Workload | SQLite (ms) | MVCC SQLite (ms) | Speedup |
|--:|:--|--:|--:|--:|
| 100 | Sudoku with recursive `digits` | 114 | 64 | 1.78× |
| 200 | Sudoku with `VALUES` for `digits` | 116 | 63 | 1.84× |
| 300 | Mandelbrot set with spacing 0.05 | 268 | 103 | 2.60× |
| 400 | `EXCEPT` on two 1,000,000-row tables | 119 | 52 | 2.29× |
| | **Total for 4 tests** | **617** | **282** | **2.19×** |

### Floating point (`fp`)

| Test | Workload | SQLite (ms) | MVCC SQLite (ms) | Speedup |
|--:|:--|--:|--:|--:|
| 100 | Insert 1,000,000 floating-point values | 155 | 83 | 1.87× |
| 110 | 6 range queries | 120 | 57 | 2.11× |
| 120 | Create three indexes | 377 | 142 | 2.65× |
| 130 | 35 indexed range queries | 84 | 65 | 1.29× |
| 140 | 500,000 calls to `round()` | 55 | 22 | 2.50× |
| 150 | 2,000,000 calls to `printf()` | 150 | 31 | 4.84× |
| | **Total for 6 tests** | **941** | **400** | **2.35×** |

### Number parsing (`parsenumber`)

| Test | Workload | SQLite (ms) | MVCC SQLite (ms) | Speedup |
|--:|:--|--:|--:|--:|
| 100 | Parse 10,000 small integers | 7 | 3 | 2.33× |
| 110 | Parse 10,000 large integers | 8 | 3 | 2.67× |
| 200 | Parse 10,000 small real numbers | 8 | 3 | 2.67× |
| 210 | Parse 10,000 large real numbers | 8 | 3 | 2.67× |
| | **Total for 4 tests** | **31** | **12** | **2.58×** |

## Concurrency

[The concurrency tests](../../benchmarks/bakeoff.c) use a connection per thread, `synchronous=NORMAL`, and a 10-second busy timeout. Each row reports the median rate over five runs. The ratio is MVCC SQLite throughput divided by SQLite throughput. Test 620 checks the final sum against the number of commits. Test 630 issues 40 commits per writer, with a mutex around SQLite writes to avoid busy-handler backoff. MVCC SQLite uses its own group-commit queue. These short bursts do not measure steady-state sync latency.

| Test | Workload | SQLite (/s) | MVCC SQLite (/s) | Ratio |
|:--|:--|--:|--:|--:|
| 600a | 1T point lookups | 1,304,324 | 8,217,562 | 6.30× |
| 600b | 2T point lookups | 1,223,341 | 6,698,851 | 5.48× |
| 600c | 4T point lookups | 1,266,018 | 7,620,970 | 6.02× |
| 610a | 1T 100-row range scans | 422,445 | 891,564 | 2.11× |
| 610b | 2T 100-row range scans | 614,931 | 1,274,472 | 2.07× |
| 610c | 4T 100-row range scans | 588,316 | 2,147,440 | 3.65× |
| 620 | 4 readers and 1 writer, reads/s | 318,303 | 12,152,910 | 38.18× |
| 620 | 4 readers and 1 writer, writer commits/s | 41,301 | 133,234 | 3.23× |
| 630a | 1T disjoint writers | 143,885 | 219,780 | 1.53× |
| 630b | 4T disjoint writers | 116,533 | 169,671 | 1.46× |
| 630c | 8T disjoint writers | 120,664 | 197,044 | 1.63× |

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
