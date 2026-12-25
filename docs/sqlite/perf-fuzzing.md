# Performance fuzzing

`perf_fuzz` generates random schemas and queries, checks the answers, and records what each query costs. It looks for:

- queries that get slower with the size of the table when SQLite's do not
- sorting and copying in memory that the query did not ask for, such as a CTE that is stored in full
- counters and locks shared by readers, which stop them from running side by side
- requests in the daemon that hold up other requests
- queries that wait too long for the storage when nothing is cached

It works in three rings. Each one runs what the ring inside it has already covered and adds one layer.

| Ring | What runs | Compared with |
|:--|:--|:--|
| `store` | The library, one connection, tables of 1,000, 4,000 and 16,000 rows | Stock SQLite on the same data |
| `threads` | The library, one connection per thread | One thread, and the same threads with a database each |
| `daemon` | `sqlite-mvccd` over HTTP | The library's own answers, one client, a database per client, and `/healthz`, which runs no SQL |

If a query is slow in `threads` but not in `store`, the cause is something the threads share. If it is slow in `daemon` but not in `threads`, the cause is in the daemon.

## Run it

```sh
make perf-fuzz-run                                      # every ring, then a report
make perf-fuzz-run PERF_FUZZ_SEED=2 PERF_FUZZ_CASES=600
```

`PERF_FUZZ_CASES` is the number of `store` cases. The other two rings run a tenth of that, because each of their cases takes a few seconds. Run nothing else on the machine at the same time.

To run part of it:

```sh
make perf-fuzz
./build/perf_fuzz store --seed 11 --cases 150 --out store.jsonl
./build/perf_fuzz threads daemon --seed 11 --out rings.jsonl
python3 tests/perf_fuzz/report.py store.jsonl rings.jsonl
```

`store` measures CPU time on one thread, so several seeds can run at once if there is a CPU for each. The other two rings need the whole machine.

`perf_fuzz` and `make perf-fuzz-run` fail if an answer was wrong, after printing the report. Slow queries do not make them fail.

## Choose the storage

Every ring can run on three kinds of storage. The default is `file`.

| `--storage` | Where the databases are | In the daemon |
|:--|:--|:--|
| `file` | Files in `--dir`, by default `$TMPDIR` or `/tmp` | `--data-dir` |
| `memory` | The engine's in-memory databases | `--db :memory:`, which is one database, so nothing is compared with a database per client |
| `object` | `s3://` databases on an S3 server that `perf_fuzz` starts, which answers each request after 5 ms | `--s3` |

Give one, a list, or `all`. With several, every case runs on each of them, with the same query and data, and the report puts their speeds side by side:

```sh
make perf-fuzz-run PERF_FUZZ_STORAGE=object
make perf-fuzz-run PERF_FUZZ_STORAGE=all PERF_FUZZ_CASES=100
./build/perf_fuzz threads --storage file,object --latency-ms 20
```

To test a local NVMe drive, point `--dir` at a directory on it. The report names the file system and the device, and gives the time of one durable commit. Under 0.1 ms is normal only for a drive with power-loss protection. Otherwise it means that the directory is on a RAM disk or on a virtual disk that does not wait for the hardware.

To use a real object store, give its URI. The keys come from `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`. The databases stay in the bucket, under a new `pf_…` prefix for each case or group of cases, so use a bucket you can empty:

```sh
make perf-fuzz-run PERF_FUZZ_STORAGE=object \
  PERF_FUZZ_ARGS='--object "s3://my-bucket/fuzz?endpoint=http://127.0.0.1:9000"'
```

The engine caches what it has read, so a query on object storage is as fast as on a file once it has run. For that reason the `store` ring also runs each query with nothing cached, and records how long it waits and how many reads it makes. It does this twice and keeps the run with fewer reads. Reading every table in full the same way is the yardstick.

Stock SQLite has no object storage. There it keeps its copy in a file.

## Read the report

The report groups findings by cause and gives one command to replay the worst case in each group. Add `-v` to see the cost at each table size, the query plan, and where the time goes:

```sh
./build/perf_fuzz store --seed 11 --case 50 -v
```

In the `store` ring a slow query is reduced to the smallest one that still has the problem before it is reported.

| Kind | Ring | Meaning |
|:--|:--|:--|
| `wrong-answer` | all | The rows differ from SQLite, from the first run, or from the library. For writes, the table does not add up to the commits that were acknowledged |
| `float-changed` | `daemon` | A `REAL` value arrives over HTTP with different digits |
| `error`, `crash` | all | The query fails here and works in SQLite, or the daemon did not stop cleanly |
| `growth` | `store` | The cost grows faster with the table than in SQLite, and is more than twice as high |
| `slow` | `store` | Same growth, more than 4 times the cost |
| `memory` | `store` | More than 1 MB and 8 times SQLite's peak heap, and growing with the table |
| `extra-sort` | `store` | Sorts where SQLite does not |
| `cold-reads` | `store` | With nothing cached, the query waits more than twice as long for the storage as reading every table would |
| `database-contention` | `threads`, `daemon` | Slows down with more clients on one database, but not with a database each |
| `process-contention` | `threads` | Slows down even with a database each, but not in separate processes |
| `daemon-contention` | `daemon` | Slows down with more clients, more than `/healthz` does |
| `writer-slows-readers`, `reader-stall` | `threads` | Readers lose speed next to a writer, more than if it wrote to another database, or their 99th percentile jumps |
| `false-conflict` | `threads`, `daemon` | Transactions conflict although no two touch the same row |
| `writers-slow-down` | `threads`, `daemon` | Several writers together commit less than one alone |
| `commit-stall` | `threads`, `daemon` | One commit takes more than 100 ms and 10 times the median, and it happens again in one of eight more runs |
| `head-of-line` | `daemon` | A long query holds up lookups from other clients |
| `daemon-overhead` | `daemon` | A request costs more than twice its SQL and its HTTP together |

For contention, the finding names the functions whose CPU time per operation grew the most. `(atomic)` marks time spent on an atomic instruction, which usually means a shared counter. Lock waits are listed with the function that took the lock.

Do not rely on `sqlite3_stmt_status` to find hidden scans and sorts. Only the streaming executor counts them. The materialized one, which runs most of the generated queries, reports 0. The report says how often that happened.

## Compare two builds

Keep the records from before a change and pass them as the base:

```sh
make perf-fuzz-run PERF_FUZZ_OUT=before.jsonl
# change something
make perf-fuzz-run PERF_FUZZ_OUT=after.jsonl PERF_FUZZ_BASE=before.jsonl
```

This matches cases by ring, seed, number and storage, and exits 1 if one got worse. Allocations, peak heap and rows scanned repeat exactly, so an increase of 20% is reported. CPU time has to grow by 60%, reads with nothing cached by 30%, and speed with many threads has to fall by 40%.

Replay a case with both builds before you act on a contention change. In two runs of the same 30 `threads` cases, one crossed the limit without any change to the engine. The two outer rings leave out queries that take too long, so a case near that limit can get another query in the second run. The report skips and counts those.

To compare two storages, or two drives, run the same seed on each and pass one run as the base. Between different storages only times are compared, because the counts differ.

## Limits

- The time per function comes from a sampling profiler on `SIGPROF`. It has code for ARM and macOS, but has only been run on x86-64 Linux.
- Contention findings near the threshold come and go. In two runs of the same 30 `threads` cases, 14 of 17 findings had the same kind. Two were close to the limit, and one changed between two kinds of contention.
- Four threads show that something is shared. How bad it gets on a large machine has to be measured there, with `--threads`.
- The S3 server that `perf_fuzz` starts runs on the same CPUs as the clients, and every request takes the same time. A real store has slower and faster requests, and limits their rate.
- The generator does not cover full-text and vector search, triggers, foreign keys, branches or several processes on one file.
- A sanitizer build works, but without the heap and lock numbers. The engine library itself has no ThreadSanitizer instrumentation, so races reported in its memory mean nothing.
- Checking against SQLite here is a side effect. [`fuzz_diff`](benchmarks.md#sql-parity-and-transaction-tests) covers far more SQL.
