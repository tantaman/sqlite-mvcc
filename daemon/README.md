# `sqlite-mvccd` — Remote MVCC SQLite Daemon

Standalone multi-core HTTP/1.1 server binary hosting local-disk or S3/R2-backed MVCC SQLite databases with piggybacked interactive transactions (HMAC-SHA256 signed batons), lossless tagged JSON values, multi-DB routing, persistent branching/snapshots/diff/sweep, MVCC guardrails, and Prometheus metrics.

**Full reference:** [`docs/sqlite/daemon.md`](../docs/sqlite/daemon.md) (CLI flags, authentication roles, HTTP API & examples, Prometheus metrics, and tests).

## Quick start

```sh
make daemon

# Single local database (aliased as `default` and `app`)
./bin/sqlite-mvccd --db app.db --listen 127.0.0.1:8080

# Multi-DB local directory (<dir>/<db>.db)
./bin/sqlite-mvccd --data-dir /var/lib/mvcc --listen 127.0.0.1:8080 --auth-token "$MVCC_AUTH_TOKEN"

# Multi-DB S3/R2 object storage with full branching, snapshots, diff, and sweep
./build/sqlite-mvccd --s3 "s3://my-bucket/prod" --cache-dir /tmp/mvcc-cache --linger-ms 5 --listen 127.0.0.1:8080

# Multi-node Raft write-back cluster (commits to local Raft quorum WAL, flushes to native S3 on cadence)
PEERS="1=127.0.0.1:7001|http://127.0.0.1:8081,2=127.0.0.1:7002|http://127.0.0.1:8082,3=127.0.0.1:7003|http://127.0.0.1:8083"
./build/sqlite-mvccd --s3 "s3://my-bucket/prod" --raft-id 1 --raft-dir /var/lib/mvcc/n1 --raft-peers "$PEERS" --raft-flush-ms 5000 --listen 127.0.0.1:8081
```

## Raft multi-node routing & consistency

When started with `--raft-id`, `--raft-dir`, and `--raft-peers`:

- **Discovery & load-balancer probes:**
  - `GET /v1/cluster` returns `node_id`, `role`, `healthy`, `term`, `leader_id`, `leader_url`, `commit_index`, `last_applied`, `s3_flushed_index`, and the full `peers` list.
  - `GET /readyz?role=leader` returns `200` only on the confirmed quorum leader (via zero-WAL Raft §8 ReadIndex) and `503` on followers or partitioned leaders.
  - Every response includes `X-MVCC-Role`, `X-MVCC-Leader-URL`, and `X-MVCC-Raft-Index` (plus `X-MVCC-Forwarded: 1` when transparently proxied).
- **Write routing (default: transparent follower→leader forwarding, max 1 hop):**
  - Unclassified `/execute` and `/pipeline` requests hitting a follower execute speculatively under the read-only authorizer; pure `SELECT`s finish locally in 0 hops, while writes transparently forward to `leader_url` (preserving auth & incrementing `sqlite_mvccd_raft_forwarded_total`).
  - Pass `--raft-no-forward` (server default) or `X-MVCC-Routing: reject` (per request) to immediately reject follower writes with `503 NOT_LEADER` + `leader_url` + `Retry-After: 1`.
  - Multi-turn interactive sessions emit v2 64-char batons carrying `node_id` alongside `"base_url": "<leader_url>"`, so follow-up turns work both directly on the leader and through round-robin followers.
- **Read consistency (`"consistency"` JSON field or `X-MVCC-Consistency` header):**
  - `eventual` (default on followers): served locally in 0 hops from the follower's hot Raft `TierState`.
  - `session` + `"min_raft_index"` (or `X-MVCC-Min-Raft-Index` / `X-MVCC-Bookmark`): waits locally until `last_applied >= min_raft_index` (falling back to leader forward on timeout) for 0-hop read-your-writes.
  - `strong`: routed to the leader and verified via zero-WAL Raft §8 ReadIndex before reading.

## Files in this directory

- [`baton.rkt`](baton.rkt), [`http.rkt`](http.rkt), [`json.rkt`](json.rkt), [`bridge.rkt`](bridge.rkt) — Zero-unsafe, Z3-verified `#lang bedrock` HTTP/1.1 parser, strict route validator, tagged-value JSON codec, constant-time bearer auth, and HMAC-SHA256 session batons
- [`core.h`](core.h), [`core.c`](core.c) — Protocol-agnostic `db_engine*` registry, per-worker async fiber pools (`db_worker_create_async`), pinned interactive sessions, authorizers, and MVCC guardrails
- [`poller.h`](poller.h), [`http_server.h`](http_server.h), [`http_server.c`](http_server.c), [`main.c`](main.c) — Thread-per-core `kqueue`/`epoll` HTTP/1.1 reactor, TCP & Unix sockets, and CLI entrypoint
