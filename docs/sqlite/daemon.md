# Remote Daemon (`sqlite-mvccd`)

`sqlite-mvccd` is a standalone multi-core HTTP/1.1 server binary that hosts local-disk or S3/R2-backed MVCC SQLite databases with piggybacked interactive transactions, lossless tagged JSON values, multi-DB routing, persistent branching, MVCC guardrails, and Prometheus metrics.

## Architecture

- **Zero-unsafe Bedrock protocol layer** ([`daemon/baton.rkt`](../../daemon/baton.rkt), [`daemon/http.rkt`](../../daemon/http.rkt), [`daemon/json.rkt`](../../daemon/json.rkt), [`daemon/bridge.rkt`](../../daemon/bridge.rkt)): Z3-verified, zero-`unsafe` incremental HTTP/1.1 request parser (with RFC 9112 smuggling guards and chunked transfer-encoding), strict DB/branch/snapshot route validator, RFC 8259 JSON parser/encoder with tagged SQLite values and Base64 blobs, constant-time bearer auth, and HMAC-SHA256 signed session batons.
- **Protocol-agnostic session & engine core** ([`daemon/core.h`](../../daemon/core.h), [`daemon/core.c`](../../daemon/core.c)): Shared thread-safe `db_engine*` registry with lazy open and LRU eviction, per-worker `db_worker_create_async` fiber pools (`DB_WAIT_IO` / `DB_YIELD`), pinned interactive session slots with rotating baton sequences, SQL `ATTACH`/`DETACH` blocking and read-only authorizers, and MVCC guardrails (`idle_tx_ms`, `stmt_timeout_ms`, `max_snapshot_lag`, row/body/response limits).
- **Non-blocking HTTP/1.1 reactor** ([`daemon/poller.h`](../../daemon/poller.h), [`daemon/http_server.h`](../../daemon/http_server.h), [`daemon/http_server.c`](../../daemon/http_server.c), [`daemon/main.c`](../../daemon/main.c)): `kqueue` (macOS/BSD) / `epoll` (Linux) thread-per-core reactor with zero-hop Keep-Alive execution, cross-worker baton affinity routing, TCP and Unix domain sockets, mid-query client-disconnect interruption, and graceful `SIGTERM` drain & flush.

## Build & Run

`make all` builds `sqlite-mvccd` alongside the library and CLI, or build it directly with `make daemon`:

```sh
make daemon

# Single local database (aliased as `default` and `app`)
./bin/sqlite-mvccd --db app.db --listen 127.0.0.1:8080

# Multi-DB local directory (<dir>/<db>.db)
./bin/sqlite-mvccd --data-dir /var/lib/mvcc --listen 127.0.0.1:8080 --auth-token "$MVCC_AUTH_TOKEN"

# Multi-DB S3/R2 object storage with full branching, snapshots, diff, and sweep
./bin/sqlite-mvccd --s3 "s3://my-bucket/prod" --cache-dir /tmp/mvcc-cache --linger-ms 5 --listen 127.0.0.1:8080
```

## CLI options & environment variables

### Storage modes (pick one)

| Flag | Purpose |
|:--|:--|
| `--db <path\|s3://...\|mem://...>` | Serve a single database (exposed as `default` and its basename alias; also accepted as a positional argument) |
| `--data-dir <dir>` | Serve multiple local MVCC SQLite databases (`<dir>/<db>.db`) |
| `--s3 <s3://bucket/prefix[?q]>` | Serve multiple object-backed databases with full branching, snapshots, diff, and sweep |
| `--no-auto-create` | Do not auto-create missing databases on write in `--data-dir` mode |

### Object storage options

| Flag | Purpose | Default |
|:--|:--|:--|
| `--cache-dir <dir>` | Tier-2 local disk cache directory for S3 segments | Disabled |
| `--cache-mb <N>` | Disk cache cap in MiB | `64` |
| `--linger-ms <N>` | Durable group-commit batching window (ms) | `0` |
| `--flush-ms <N>` | Single-writer deferred flush interval (ms) | `0` |
| `--flush-max-commits <N>` | Dirty commit threshold for deferred flush | `0` (256 when `flush_ms > 0`) |
| `--sync-ms <N>` | Background conditional-GET poll interval (ms) | `0` |
| `--max-stale-ms <N\|off>` | Lazy freshness bound before reads/`BEGIN` | `off` |

### Network, workers & MVCC guardrails

| Flag | Purpose | Default |
|:--|:--|:--|
| `--listen <host:port>` | TCP listen address (`''` for Unix-socket-only) | `127.0.0.1:8080` |
| `--unix <path>` | Optional Unix domain socket path | Disabled |
| `--workers <N>` | Reactor + `db_worker` threads (`1..64`) | CPU count |
| `--time-slice-us <N>` | With `--s3`, a statement that has run for `N` µs lets others on its thread run (`0` = never). See [What takes turns](concurrency.md#what-takes-turns-in-the-daemon) | `1000` |
| `--idle-tx-ms <N>` | Auto-rollback idle interactive transactions after `N` ms | `30000` |
| `--stmt-timeout-ms <N>` | Interrupt runaway statements after `N` ms | `30000` |
| `--max-snapshot-lag <N>` | Abort transactions older than `N` commits (`0` = unlimited) | `0` |
| `--max-conns <N>` | Max concurrent client connections | `1024` |
| `--max-sessions <N>` | Max concurrent interactive sessions | `1024` |
| `--max-open-engines <N>` | Max cached open DB/branch handles (LRU evicted) | `64` |
| `--engine-idle-ms <N>` | Close idle DB/branch handles after `N` ms | `300000` |
| `--max-body-bytes <N>` | Max HTTP request body bytes | `16777216` (16 MiB) |
| `--max-rows <N>` | Max rows returned per statement | `100000` |
| `--max-response-bytes <N>` | Max response JSON bytes | `33554432` (32 MiB) |
| `--checkpoint-interval-ms <N>` | Periodic local checkpoint interval (ms) | `0` |
| `--sweep-interval-ms <N>` | Periodic S3 branch-safe GC sweep. `0` is off. Any other value sweeps every open database about every 5 s, whatever the value, and keeps idle ones open | `0` |

### Auth & routing

| Flag | Environment variable | Purpose |
|:--|:--|:--|
| `--auth-token <tok>` | `MVCC_AUTH_TOKEN` | Bearer token for Read-Write (also grants Admin if `--admin-token` is unset) |
| `--ro-token <tok>` | `MVCC_RO_TOKEN` | Bearer token for Read-Only access (enforces read-only authorizer) |
| `--admin-token <tok>` | `MVCC_ADMIN_TOKEN` | Separate bearer token for Admin operations |
| `--baton-secret <str>` | `MVCC_BATON_SECRET` | HMAC-SHA256 secret for signing session batons |
| `--base-url <url>` | — | Optional sticky-routing URL hint returned alongside batons |
| `-q`, `--quiet` | — | Suppress startup banner |

## Authentication & role scopes

`/healthz` and `/readyz` are always unauthenticated. When any of `--auth-token`, `--ro-token`, or `--admin-token` is set, every `/v1/...` and `/metrics` request requires `Authorization: Bearer <token>` (compared in constant time):

- **Read-Only (`--ro-token`):** `GET /metrics`, `GET /v1/dbs`, `GET /v1/dbs/{db}/stats`, `GET /v1/dbs/{db}/branches`, `GET /v1/dbs/{db}/snapshots`, `GET /v1/dbs/{db}/diff`, and read-only SQL via `/pipeline` or `/execute` (writes rejected by SQLite authorizer).
- **Read-Write (`--auth-token`):** Everything in Read-Only plus read-write SQL, `POST /v1/dbs/{db}/branches`, `POST /v1/dbs/{db}/snapshots`, and `POST /v1/dbs/{db}/sync`. (Also grants Admin when `--admin-token` is not configured.)
- **Admin (`--admin-token`):** Everything in Read-Write plus destructive/maintenance routes: `DELETE /v1/dbs/{db}/branches/{name}`, `POST /v1/dbs/{db}/branches/{name}/promote`, `POST /v1/dbs/{db}/branches/{name}/reset`, `DELETE /v1/dbs/{db}/snapshots/{name}`, `POST /v1/dbs/{db}/checkpoint`, and `POST /v1/dbs/{db}/sweep`.

## HTTP/1.1 API

### Tagged value encoding

To preserve exact 64-bit integers (beyond IEEE-754 `2^53`), every double, text with any bytes, and arbitrary binary blobs in JSON:

| SQLite / Rich Type | JSON Encoding |
| :-- | :-- |
| `NULL` | `{"type":"null"}` |
| `INTEGER` | `{"type":"integer","value":"9223372036854775807"}` |
| `REAL` | `{"type":"float","value":3.25}` |
| `REAL`, infinite | `{"type":"float","value":"Infinity"}` or `"-Infinity"` |
| `TEXT` / `ENUM` | `{"type":"text","value":"hello"}` |
| `TEXT` that is not valid UTF-8 | `{"type":"text","base64":"/w=="}` |
| `BLOB` | `{"type":"blob","base64":"AAEC/w=="}` |
| `BOOLEAN` | `{"type":"boolean","value":true}` |
| `UUID` | `{"type":"uuid","value":"550e8400-e29b-41d4-a716-446655440000"}` |
| `JSON` / `JSONB` | `{"type":"json","value":{"key":"val"}}` |
| `ARRAY` | `{"type":"array","value":[1,2,3]}` |

Arguments use the same encoding, so a value from an answer can be sent back as it is.

- **`REAL`:** The number reads back as exactly the same double. It has 15 significant digits, or 16 or 17 if it needs them: `0.1 + 0.2` is `0.30000000000000004`, not the `0.3` that `CAST(… AS TEXT)` gives. `-0.0` keeps its sign. SQLite has no NaN: it is `NULL`.
- **`TEXT`:** SQLite does not check that text is valid UTF-8, so `CAST(x'ff' AS TEXT)` and `char(0xD800)` have no JSON string. They come as `base64`. A NUL in valid text is `\u0000`.
- **`JSON` and `ARRAY`:** The value is the text that SQL has for it. A `REAL` inside has at most 15 digits, and a byte that is not valid UTF-8 becomes U+FFFD.
- **Everything else in an answer** (column names, declared types, error messages, SQL in a diff) also has U+FFFD for such a byte. An answer is always valid JSON.

### Data plane (`POST /v1/dbs/{db}/pipeline` and `/execute`)

Target a persistent branch or immutable snapshot with `?branch=<name>` or `?snapshot=<name>` (or `"branch"` / `"snapshot"` in the JSON body; defaults to `main`).

**Piggybacked interactive transaction over plain HTTP (no WebSockets):**

```sh
# Turn 1: begin + read/write in one HTTP round-trip -> returns signed rotating `baton`
curl -s http://127.0.0.1:8080/v1/dbs/default/pipeline -d '{
  "requests": [
    { "type": "begin", "mode": "read_write" },
    { "type": "execute", "stmt": {
        "sql": "SELECT bal FROM acct WHERE id = ?1",
        "args": [{ "type": "integer", "value": "1" }]
    }}
  ]
}'

# Turn 2: piggyback update + commit using the returned baton -> baton closes (`null`)
# Returns HTTP 409 (`CONFLICT`, sqlite_code 517) on SSI conflict so the client can retry.
curl -s http://127.0.0.1:8080/v1/dbs/default/pipeline -d '{
  "baton": "<baton-from-turn-1>",
  "requests": [
    { "type": "execute", "stmt": {
        "sql": "UPDATE acct SET bal = bal + 10 WHERE id = :id",
        "named_args": [{ "name": ":id", "value": { "type": "integer", "value": "1" } }]
    }},
    { "type": "commit" }
  ]
}'
```

Supported pipeline request types: `begin` (`"read_write"` | `"read_only"`), `execute`, `commit`, `rollback`, `close`.

Single-statement shorthand (`POST /v1/dbs/{db}/execute`) accepts `sql`, `args`, `named_args`, `baton`, `begin` (`"read_write"` | `"read_only"` | `true`), `commit`, `rollback`, `close`, and `want_rows`.

### Branch statements in SQL

`CREATE BRANCH`, `DROP SNAPSHOT` and [the others](branching.md#branch--snapshot-ddl) work in `/pipeline` and `/execute`, for the same roles as the routes below. `DROP`, `RESET` and `PROMOTE`, and `PRAGMA branch_sweep`, need Admin. `USE BRANCH` is `FORBIDDEN` for everyone: it would move all who share that database's engine, so each request names its branch with `?branch=`.

### Branching, snapshots, diff & ops plane

| Method & Path | Purpose | Role |
|:--|:--|:--|
| `GET /healthz`, `GET /readyz` | Liveness and readiness probes | Public |
| `GET /metrics` | Prometheus text exposition metrics | RO |
| `GET /v1/dbs` | List databases | RO |
| `GET /v1/dbs/{db}/stats` | MVCC + object-storage stats (`?branch=` / `?snapshot=`) | RO |
| `POST /v1/dbs/{db}/sync` | Pull latest remote `meta/head` on object-backed DB | RW |
| `POST /v1/dbs/{db}/checkpoint` | Checkpoint local DB or flush object-backed DB | Admin |
| `POST /v1/dbs/{db}/sweep` | Two-phase branch-safe GC sweep (`{"grace_ms": 0}` or `?grace_ms=0`) | Admin |
| `GET /v1/dbs/{db}/branches` | List branches | RO |
| `POST /v1/dbs/{db}/branches` | Create branch (`{"name":"feat","from":"main"}` or `"from_snapshot":"v1"`) | RW |
| `DELETE /v1/dbs/{db}/branches/{name}` | Delete branch (`409` if active sessions) | Admin |
| `POST /v1/dbs/{db}/branches/{name}/promote` | Promote onto `target` (`"main"` default; `"force":true` to overwrite diverged) | Admin |
| `POST /v1/dbs/{db}/branches/{name}/reset` | Reset branch to `from` branch or `from_snapshot` | Admin |
| `GET /v1/dbs/{db}/snapshots` | List immutable snapshots | RO |
| `POST /v1/dbs/{db}/snapshots` | Create snapshot (`{"name":"v1","from":"main"}`) | RW |
| `DELETE /v1/dbs/{db}/snapshots/{name}` | Delete snapshot | Admin |
| `GET /v1/dbs/{db}/diff?from=main&to=feat` | O(changed-pages) structural diff (`from_kind`/`to_kind`, `include_add_drop_rows=1`) | RO |

## Prometheus metrics (`/metrics`)

`GET /metrics` exposes atomic counters and gauges:

- `sqlite_mvccd_requests_total`, `sqlite_mvccd_requests_in_flight`
- `sqlite_mvccd_errors_total`, `sqlite_mvccd_conflicts_total`
- `sqlite_mvccd_sessions_created_total`, `sqlite_mvccd_sessions_active`, `sqlite_mvccd_sessions_expired_total`
- `sqlite_mvccd_timeouts_total`, `sqlite_mvccd_interrupts_total`
- `sqlite_mvccd_engines_open`, `sqlite_mvccd_engines_evicted_total`
- `sqlite_mvccd_bytes_in_total`, `sqlite_mvccd_bytes_out_total`

## Tests & fuzzing

```sh
# Zero-unsafe Bedrock protocol unit tests (Racket reference model)
racket -S . tests/run-all.rkt daemon-proto

# Native E2E, branching, guardrails & 8-thread concurrency stress tests
make test-daemon-server && ./build/test_daemon_server

# AddressSanitizer & ThreadSanitizer builds
make build/test_daemon_server_asan build/test_daemon_server_tsan
./build/test_daemon_server_asan
./build/test_daemon_server_tsan

# Random SQL through the daemon, compared with stock SQLite, while the daemon is killed (docs/sqlite/fuzzing.md)
make fuzz-rings

# Protocol libFuzzer target
make fuzz-daemon-libfuzzer && ./build/fuzz_daemon_proto
```
