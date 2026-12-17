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
./bin/sqlite-mvccd --s3 "s3://my-bucket/prod" --cache-dir /tmp/mvcc-cache --linger-ms 5 --listen 127.0.0.1:8080
```

## Files in this directory

- [`baton.rkt`](baton.rkt), [`http.rkt`](http.rkt), [`json.rkt`](json.rkt), [`bridge.rkt`](bridge.rkt) — Zero-unsafe, Z3-verified `#lang bedrock` HTTP/1.1 parser, strict route validator, tagged-value JSON codec, constant-time bearer auth, and HMAC-SHA256 session batons
- [`core.h`](core.h), [`core.c`](core.c) — Protocol-agnostic `db_engine*` registry, per-worker async fiber pools (`db_worker_create_async`), pinned interactive sessions, authorizers, and MVCC guardrails
- [`poller.h`](poller.h), [`http_server.h`](http_server.h), [`http_server.c`](http_server.c), [`main.c`](main.c) — Thread-per-core `kqueue`/`epoll` HTTP/1.1 reactor, TCP & Unix sockets, and CLI entrypoint
