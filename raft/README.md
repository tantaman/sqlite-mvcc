# Bedrock-Verified Raft Write-Back Object Tier (`raft/`)

Zero-unsafe, Z3-verified `#lang bedrock` Raft write-back tier sitting underneath `sqlite-mvcc`'s pluggable [`db_object_store_ops`](../include/mvcc_sqlite.h) vtable (`db_engine_open_object_ex`) and above S3/R2-compatible object storage.

## Design Philosophy

Rather than putting Raft *above* SQL (replaying raw SQL text and storing a custom JSON log in S3), this puts Raft **underneath `db_object_store_ops`**:

```text
Clients (full SQL, concurrent MVCC/SSI, RANDOM(), CURRENT_TIMESTAMP, branches, FTS, vectors)
   │
   ▼
Leader: libsqlite_mvcc  ──(db_object_store_ops)──▶  Bedrock Raft Write-Back Tier (local NVMe quorum)
                                                        │                │
                                     (followers apply   │                │ (4-phase cadence flush:
                                      meta/head + cache │                │  seg/*.cow, meta/snaps/*,
                                      seg/*.cow locally)▼                ▼  meta/heads/*, meta/head,
                                                  Hot Followers          │  meta/registry, DELETEs)
                                                                         ▼
                                                                S3 / R2 (100% native sqlite-mvcc format)
                                                                         ▲
                                                                         │ (direct Range GETs)
                                                             Unmodified sqlite-mvcc / WASM readers
```

### Properties
- **100% native `sqlite-mvcc` format in S3:** Writes immutable `seg/<16-hex>.cow` segments, `meta/head`, `meta/heads/<uid>`, `meta/snaps/<uid>`, and `meta/registry`. Any unmodified external `sqlite-mvcc` process (CLI, `sqlite-mvccd`, or browser WASM) can open `s3://bucket/prefix` directly with zero log replay.
- **Full `sqlite-mvcc` capabilities preserved:** Concurrent multi-threaded MVCC/SSI writers on the leader, nondeterministic SQL (`RANDOM()`, `CURRENT_TIMESTAMP`), persistent branches, named snapshots, and two-phase GC sweeps (`db_engine_sweep_objects`) all work unmodified.
- **Local-disk quorum durability + bucket-offline resilience:** Hot commits `fsync` to a Raft voter majority's local disks (`vote.meta` + `raft.wal`) without waiting on S3. Writes continue succeeding during S3 outages and survive leader crashes before the next S3 flush (RPO = 0 as long as a voter quorum survives).
- **Large commits do not cost the leader its leadership:** A segment holds a whole transaction, so one big `INSERT` or `VACUUM` is one big object. Objects over 1 MiB are split into 1 MiB log entries and reassembled on every node; the object becomes visible only with the final entry, so a leader lost midway leaves nothing behind and the statement fails cleanly. Heartbeats and small writes continue in between. Large writes replicate one at a time, an S3 flush waits for the one in progress, and each is held in memory on every node until flushed. Nodes running a version without this cannot read the new entries, so upgrade every node before writing objects over 1 MiB.
- **`VACUUM` keeps follower snapshots readable:** The leader cannot see snapshots open on other nodes, so `VACUUM` and `db_engine_gc_objects` never delete superseded segments inline here. They are retired to `meta/registry` and deleted by the first later `VACUUM`, GC, or `PRAGMA branch_sweep` after a 15-minute grace period (skipped by `VACUUM`/GC while the leader itself has a snapshot open). Until then both copies are stored. A follower read that stays open longer than the grace period can still fail with an I/O error.
- **Strict 4-phase S3 flush & HTTP 412 fencing:** Flushes immutable segments/snapshots first (`If-None-Match: *`), then branch heads, then `meta/head` & `meta/registry` (`If-Match: <s3_etag>`), and only then queued `DELETE`s. On `412`, verifies live Raft quorum leadership and inspects `LMCM` `txid` / `LMRG` `gen` so stale partitioned leaders can never roll back S3.
- **Bounded WAL & zero-replay compaction:** Once S3 acknowledges a flush and `OP_S3_CHECKPOINT` commits, clean immutable segments are evicted from RAM and `raft.wal` is compacted (persisting `vote.meta` first for snapshot-before-purge crash safety). If what remains is long, the rewrite runs in the background and the old file stays valid until it is replaced. Lagging followers catch up via lightweight `MSG_INSTALL_S3_SNAP` metadata and read older segments directly from S3 on demand.
- **Zero-unsafe `#lang bedrock` kernel:** All Raft consensus, WAL/vote/RPC binary codecs, CRC32 framing, manifest fencing inspectors, and write-back object tier state machine code have **0 unsafe blocks** under `build/raft_core.audit`.

## Files
- [`types.rkt`](types.rkt) — Protocol constants, log/action/flush structs, and Z3-verified key classifier (`seg/*.cow`, `meta/head`, `meta/heads/*`, `meta/snaps/*`, `meta/registry`).
- [`codec.rkt`](codec.rkt) — CRC32-protected binary codecs for `vote.meta` (`LRVT`), `raft.wal` (`LRWL`, crash torn-tail truncation + mid-WAL fail-closed corruption check), peer TCP RPC frames (`LRPC`), incremental `RpcFramer`, and `LMCM`/`LMRG` fencing inspectors.
- [`consensus.rkt`](consensus.rkt) — Pure, deterministic Raft state machine with §9.6 PreVote, randomized elections, leader §5.4.2 no-op, §8 zero-WAL ReadIndex barriers, fast log conflict backtracking, quorum commit, S3-snapshot compaction, and in-module 3-node deterministic simulation tests.
- [`tier.rkt`](tier.rkt) — SwissTable-backed write-back object tier separating cluster `hot_etag` from upstream `s3_etag`, building snapshot-pinned 4-phase S3 flush plans, TOCTOU-checked cold metadata caching, and evicting clean immutable segments on `OP_S3_CHECKPOINT`.
- [`bridge.rkt`](bridge.rkt) — Zero-unsafe C-ABI export bridge compiled via `--external-runtime --whole-program` into `build/raft_core.{o,h,audit}`.
- [`raft_store.h`](raft_store.h), [`runtime.c`](runtime.c), [`s3_http_client.c`](s3_http_client.c) — Thin C11 POSIX runtime (`flock`, `fsync` + dir `fsync` + atomic rename, DNS/IPv6 `kqueue`/`epoll` peer TCP transport, async callback dispatcher, race-free follower engine notifier, 4-phase S3 cadence flusher, and HTTP/1.1 + `dlopen` libcurl HTTPS/HTTP2 AWS SigV4 client reusing `libsqlite_mvcc.a`'s Bedrock S3 crypto/HTTP symbols).
- [`jepsen_s3.c`](jepsen_s3.c), [`jepsen_node.c`](jepsen_node.c), [`jepsen/core.clj`](jepsen/core.clj), [`jepsen/core.sh`](jepsen/core.sh), [`jepsen/pom.xml`](jepsen/pom.xml) — Multi-process Clojure `jepsen.core` harness running Knossos WGL linearizability (`cas`) and Elle strict-serializability (`elle`) against 3 real OS node processes + a loopback S3 server under partitions, `SIGKILL`, S3 outages, kill-while-S3-offline, total cluster disconnect/reconnect, full-cluster crash-restart, and post-run unmodified `build/sqlite-mvcc "s3://..."` verification.

## Build & Verify
```sh
# 1. Z3-verify & run pure Bedrock unit/simulation tests
./compiler/target/release/bedrockc test raft/types.rkt --mode native --checked
./compiler/target/release/bedrockc test raft/codec.rkt --mode native --checked
./compiler/target/release/bedrockc test raft/consensus.rkt --mode native --checked
./compiler/target/release/bedrockc test raft/tier.rkt --mode native --checked

# 2. Build library + end-to-end C test suite (default, ASan, and TSan)
make test-raft && ./build/test_raft_store
make test-raft-asan && ./build/test_raft_store_asan
make test-raft-tsan && ./build/test_raft_store_tsan

# 3. Build & run real Clojure Jepsen (Knossos WGL + Elle strict-serializable)
make raft-jepsen
mvn -f raft/jepsen/pom.xml dependency:build-classpath -Dmdep.outputFile=/tmp/jepsen.cp
CP_FILE=/tmp/jepsen.cp bash raft/jepsen/core.sh /tmp/jepsen-cas cas 5113
CP_FILE=/tmp/jepsen.cp bash raft/jepsen/core.sh /tmp/jepsen-elle elle 5113
```
