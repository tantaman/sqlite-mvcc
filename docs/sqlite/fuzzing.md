# Fuzzing in rings

`fuzz_diff` generates random schemas, writes, transactions and queries, runs them on this engine and on stock SQLite, and compares the answers. The contract is always the same: do we match SQLite? So the same fuzzer runs in every ring, from the library outwards. A seed is the same workload in all of them.

| Ring | What runs | Options |
|:--|:--|:--|
| Library | `sqlite3_*` in the fuzzer's process | none |
| Daemon | `sqlite-mvccd` over HTTP | `--ring daemon` |
| Raft | Three daemons that replicate to each other, with consistency `strong` | `--ring daemon --ring-raft` |
| Client | Optional JavaScript client (when `tests/fuzz_ring_client.mjs` is present) on top of the daemon, or on Raft | `--ring client`, with `--ring-raft` for Raft |

Two options work in every ring but the library:

- `--ring-store disk|s3` says where the daemon keeps databases. `s3` is an S3 server that the fuzzer starts. Raft always uses it.
- `--ring-kill N` kills a daemon about once in N writes, and starts it again.

## Run it

```sh
make fuzz-rings                                      # every ring, three seeds
make fuzz-rings FUZZ_RINGS="raft-kill client" FUZZ_RING_SEEDS="8 9" FUZZ_RING_ROUNDS=50

make fuzz-rings-build
./build/fuzz_diff --only-diff --ring daemon --ring-kill 40 --seed 8 --diff-rounds 20
```

The fuzzer starts and stops the daemons itself. If it finds a difference, it keeps their files and logs and prints where they are.

## Two checks in every ring

1. **The answers match SQLite.** This is the check of `fuzz_diff` itself. It allows for rounding, because SQLite and this engine may add up a column in another order.
2. **The answers match the ring inside, bit for bit.** Each connection also runs every statement on a private copy in the library, and allows for nothing. That includes the bits of each REAL, column names, error messages, the number of changes, and whether a transaction is open. Some rows also go back as arguments, and must return unchanged.

The second check is needed because the first one hides small changes. The daemon once wrote a REAL with 15 digits, so `0.1+0.2` arrived as `0.3`. That is within what the first check allows.

## Kills

A kill falls while a statement runs, or between two. On Linux, a small library that is loaded into the daemon ([`fuzz_ring_fault.c`](../../tests/fuzz_ring_fault.c)) counts the daemon's writes, syncs and sends, and kills it just before one of them, or halfway through it. So kills fall between the writes of one commit, and between the commit and its answer. Elsewhere, the fuzzer waits for a short time and then kills it.

After a kill, the database must hold exactly what the library's copy held before the statement, or exactly what it held after. `PRAGMA integrity_check` must pass too. Then:

- If the statement took effect, the fuzzer goes on. If not, it is sent again.
- An open transaction is run again from its start, with the same answers. If another client committed in the meantime, it fails with `SQLITE_BUSY_SNAPSHOT`, as after a conflict.

The summary says where the kills fell. A run in which none fell before the commit took effect, or none after it, says little.

`SIGKILL` leaves what the kernel already has. `test_power_loss` covers lost power.

## Several clients

Most of `fuzz_diff` uses one connection at a time. The family `MULTI_CLIENT` ([`fuzz_clients.h`](../../tests/fuzz_clients.h)) lets 2 to 5 connections run transactions, savepoints and single statements on one database, step by step in an order that the seed fixes. `make fuzz-rings` runs it in every ring. To run it alone:

```sh
./build/fuzz_diff --only-clients --seed 8 --diff-rounds 100
./build/fuzz_diff --only-clients --seed 8 --diff-rounds 20 --ring daemon --ring-kill 40
./build/fuzz_diff --only-clients --seed 8 --dump-round 3      # every step of a round, with its result
```

Then the fuzzer runs the same transactions one after another on stock SQLite, and compares the answer of every statement and all tables at the end. The order is the one that [the engine promises](concurrency.md):

- A transaction that wrote and committed stands at its `COMMIT`.
- Every other transaction stands at its `BEGIN`, where the engine takes the snapshot: one that changed no row, was rolled back, or was refused.
- A statement outside a transaction stands where it ran.

A refused transaction runs on SQLite too, and is then rolled back. So what it saw must be right, and it must leave no trace. A query that a transaction repeats must give the same rows. A conflict is wrong if nobody else has committed a write since `BEGIN`.

If that order does not explain the answers, the report says whether another serial order would. It is a failure either way.

A failed statement counts as follows:

- **Refused:** `COMMIT` fails with `SQLITE_BUSY_SNAPSHOT`, whether or not the transaction is still open. The JavaScript client's `commit()` always ends it.
- **Lost:** Another statement fails with it, and the transaction is gone. This happens after a kill. The transaction had no effect, and is not compared.
- **No answer:** A Raft cluster can change its leader without a kill, so a commit may get no answer. This is only allowed where several threads send at once. The transaction must then have taken effect as a whole or not at all, before the next read.
- **Any other error:** SQLite must fail in the same way. The transaction goes on, or the client rolls it back.

Every fourth round also sends commits and single statements from several threads at once. Then any order is fine in which what ended first comes first, and the fuzzer looks for one that explains all answers and the tables afterwards. These rounds are not the same on every run, and have no copy in the library to compare with.

The summary counts commits, conflicts and lost transactions. A run with at least 200 commits and conflicts fails if no transaction met a conflict, if nearly all did, or if no commits overlapped.

## What a ring cannot show

These are not counted as differences:

- `ATTACH` (the daemon refuses it), branches through the C API, and incremental views always run in the library.
- The daemon runs a statement outside a transaction on a connection of its own, so the fuzzer sends `PRAGMA foreign_keys` along with each one.
- On Raft, a follower that is not asked for consistency `strong` may answer with old rows. The daemon rings always ask for it, and the client does by default. Nothing checks what a client opened with `consistency: "eventual"` reads.
- With the JavaScript client, the schedule of several clients differs from the other rings after the first conflict, because `commit()` ends the transaction.
- JavaScript has one kind of number, so INTEGER and REAL look the same. The client gives integers beyond 2^53 as strings and JSON as JavaScript values, keeps one of several columns that share a name, and does not say how many rows changed. Text that is not valid UTF-8 arrives with U+FFFD in it.
