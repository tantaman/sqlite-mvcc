# Object Storage (S3 / R2 / GCS)

MVCC SQLite databases can live directly in S3-compatible object storage (AWS S3, Cloudflare R2, MinIO) or **natively in Google Cloud Storage (`gs://`)** with **concurrent readers and writers across independent processes and machines** — no central coordinator or lock server required.

## Opening an object-backed database

Pass an `s3://`, `gs://`, or `mem://` URI directly to `sqlite3_open`, `sqlite3_open_v2`, `db_engine_open`, `sqlite-mvcc`, or `sqlite-mvccd` (no `SQLITE_OPEN_URI` flag required):

```c
sqlite3 *db;
sqlite3_open(
    "s3://my-bucket/app/prod"
    "?endpoint=http://127.0.0.1:9000"
    "&cache_dir=/tmp/mvcc-cache&cache_mb=256"
    "&max_stale_ms=100",
    &db
);
```

```sh
# S3/R2 (uses AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY / AWS_REGION / AWS_ENDPOINT_URL):
./bin/sqlite-mvcc "s3://my-bucket/app/prod" "SELECT count(*) FROM events;"
./bin/sqlite-mvcc --sync-ms 500 "s3://my-bucket/app/prod"

# Native Google Cloud Storage (uses OAuth2 Bearer / token_file / ADC / GCE metadata server):
./bin/sqlite-mvcc "gs://my-gcs-bucket/app/prod?cache_dir=/tmp/kvist&flush_ms=250" "SELECT count(*) FROM events;"
./bin/sqlite-mvccd --gcs "gs://my-gcs-bucket/prod" --cache-dir /tmp/mvcc-cache --listen 127.0.0.1:8080
```

- **Transport & signing:** `http://` endpoints use a built-in async HTTP/1.1 client; `https://` endpoints (including default AWS S3 `https://s3.<region>.amazonaws.com`) dynamically load `libcurl` via `dlopen` for `curl_multi` + HTTP/2 multiplexing with no compile-time `libcurl` dependency. AWS SigV4 signing, HTTP/1.1 & URI parsing, and chunk-cache state are implemented in zero-unsafe `#lang bedrock` modules ([`s3-crypto.rkt`](../../sqlite/s3-crypto.rkt), [`s3-http.rkt`](../../sqlite/s3-http.rkt), [`s3-cache.rkt`](../../sqlite/s3-cache.rkt)).
- **Credentials & defaults:** Query parameters override environment variables (`AWS_ENDPOINT_URL`, `AWS_REGION` / `AWS_DEFAULT_REGION` defaulting to `us-east-1`, `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`). Custom endpoints default to path-style requests (`path_style=1`); default AWS S3 uses virtual-hosted style (`path_style=0`).
- **Testing & custom backends:** `mem://bucket/prefix?latency_us=10000` uses a built-in simulated-latency async in-memory object store (`db_object_store_mem_*`). Programmatic callers can supply any async store via `db_object_store_ops` and `db_engine_open_object(...)` / `db_engine_open_object_ex(...)` in [`include/mvcc_sqlite.h`](../../include/mvcc_sqlite.h).

### URI parameters

| URI parameter | Purpose | Default |
|:--|:--|:--|
| `endpoint` | Custom S3 endpoint URL (`http://...` or `https://...`) | `AWS_ENDPOINT_URL`, else AWS S3 |
| `region`, `access_key`, `secret_key`, `session_token` | AWS SigV4 region and credentials | `AWS_*` env vars (`us-east-1`) |
| `path_style` | `1` for path-style URLs, `0` for virtual-hosted style | `1` with `endpoint`, `0` on AWS S3 |
| `branch` | Target a persistent branch (mutually exclusive with `snapshot`) | `main` |
| `snapshot` | Open an immutable named snapshot read-only | — |
| `cache_dir`, `cache_mb` | Optional Tier-2 immutable local disk cache directory and size cap (MiB) | Disabled (`64` MiB when `cache_dir` set) |
| `chunk_pages` | Aligned 4 KiB pages fetched per Range GET (max 256) | `16` (64 KiB) |
| `linger_ms` | Durable group-commit batching window (ms) | `0` |
| `flush_ms`, `flush_max_commits` | Opt-in single-writer deferred flush interval (ms) and dirty commit threshold | `0` (durable on `COMMIT`; `256` when `flush_ms > 0`) |
| `sync_ms` | Background conditional-GET (`If-None-Match` / 304) polling interval (ms) | `0` (disabled) |
| `max_stale_ms` | Lazy freshness bound checked before top-level reads and `BEGIN` (`0`, `N`, or `off`) | `off` in C API; `0` in CLI |
| `latency_us` | Simulated per-request latency in microseconds (`mem://` only) | `0` |
| `auth` | (`gs://`) Auth mode: `auto`, `bearer`, `token_file`, `metadata`, `adc`, `hmac`, `none` | `auto` |
| `bearer_token` | (`gs://`) Explicit OAuth2 Bearer access token | `GCS_ACCESS_TOKEN` / `GOOGLE_OAUTH_ACCESS_TOKEN` |
| `token_file` | (`gs://`) Path to rotating OAuth2 Bearer token file (auto re-read on mtime/size/60s/401) | `GCS_TOKEN_FILE` |
| `user_project` | (`gs://`) Sent as `x-goog-user-project` for Requester Pays / quota billing | `GCS_USER_PROJECT` / `GOOGLE_CLOUD_QUOTA_PROJECT` |

## Native Google Cloud Storage (`gs://`)

`gs://` speaks the **GCS XML API** (`https://storage.googleapis.com/<bucket>/<key>`, always path-style) natively without any Google Cloud C++ SDK or gRPC dependency. Raft mode does not support `gs://` yet.

- **Linearizable generation CAS:** Manifest updates (`meta/head`, `meta/registry`, `meta/heads/*`) and create-only immutable segments (`seg/*.cow`) use `x-goog-generation` and `x-goog-if-generation-match` (`0` for create-if-absent, `<generation>` for updates). Conditional polling (`PRAGMA sync_remote`, `sync_ms`) extracts the response `ETag` and sends `If-None-Match` for zero-body HTTP `304` hits. Range GETs send `Accept-Encoding: identity` to disable transparent gzip transcoding and guarantee exact byte offsets.
- **Authentication resolution (`auth=auto`):**
  1. Explicit Bearer token (`bearer_token=...` / `GCS_ACCESS_TOKEN` / `GOOGLE_OAUTH_ACCESS_TOKEN`)
  2. Rotating token file (`token_file=...` / `GCS_TOKEN_FILE`) — ideal for downscoped IAM Credential Access Boundary sidecars
  3. Explicit Application Default Credentials (`GOOGLE_APPLICATION_CREDENTIALS`, fails fast if unreadable/invalid), supporting both `authorized_user` (`refresh_token`) and `service_account` (RS256 JWT via `dlopen(libcrypto)`)
  4. Explicit URI HMAC keys (`access_key=...&secret_key=...`) using `GOOG4-HMAC-SHA256`
  5. Ambient gcloud ADC (`~/.config/gcloud/application_default_credentials.json`)
  6. GCE / Cloud Run / GKE metadata server (`GCE_METADATA_HOST` or `metadata.google.internal` with `Metadata-Flavor: Google`)
  7. Optional env GCS HMAC `GOOG4-HMAC-SHA256` fallback (`GCS_HMAC_KEY_ID` + `GCS_HMAC_SECRET`, `region=auto`, zero `x-amz-*` headers)
  8. `auth=none` for public buckets or local emulators
  OAuth2 refreshes run on a dedicated background helper thread (never blocking I/O reactors), proactively refresh 5 minutes before expiry, and coalesce concurrent HTTP `401` retries into a single refresh.
- **Compile-time toggle:** GCS support (`gcs_backend.c` + `gcs_auth.c`) is compiled in by default (`ENABLE_GCS=1`). Pass `ENABLE_GCS=0` (e.g., `make clean && make ENABLE_GCS=0 lib cli daemon`) to omit GCS object files and link a minimal S3-only build where `gs://` URIs fail cleanly at open time.
- **GCS 1-write/sec per-object tuning:** GCS throttles sustained >1 write/s per object name (`meta/head`) with HTTP `429`. Native `gs://` automatically retries `408`/`429`/`5xx` with full-jitter exponential backoff (base 50 ms, cap 5 s, up to 6 retries, honoring `Retry-After`). If a conditional write gets a `408` or `5xx` and its retry then gets `412`, the first attempt may have been stored: `COMMIT` returns `SQLITE_IOERR`, the outcome is unknown, and its segments are kept. For **single-writer** workloads (e.g., per-user containers), set `flush_ms=250`–`1000&flush_max_commits=256`; for **multi-writer** workloads, set `linger_ms=100` to batch commits smoothly under GCS's rate limit.
- **Local emulator testing (`fake-gcs-server`):** Point `STORAGE_EMULATOR_HOST=127.0.0.1:4443` with `?auth=none` (unless ADC/credentials are configured), or pass `endpoint=http://127.0.0.1:4443&auth=none`:
  ```sh
  ./bin/sqlite-mvcc "gs://my-bucket/dev?endpoint=http://127.0.0.1:4443&auth=none"
  ```

## Storage layout and commit tiers

Each database stores a 4 KiB CRC32-checksummed manifest at `<prefix>/meta/head` (plus optional branch/snapshot manifests and `<prefix>/meta/registry`; see [Branching, Snapshots & Diff](branching.md)) and immutable packed copy-on-write page segments at `<prefix>/seg/<16-hex-id>.cow` (written with create-only `If-None-Match: *` to prevent cross-branch ID collisions).

1. **Inline delta commits (default for small commits):** Up to 1,960 bytes of versioned row and index changes accumulate inside `meta/head`'s checksummed delta buffer. Small commits take **one conditional `PUT meta/head` and zero segment `PUT`s**, and are durable as soon as `COMMIT` returns. When the delta fills (or on DDL/large writes), dirty pages fold into one immutable segment `PUT` followed by one `meta/head` CAS `PUT`.
2. **Group commit (`linger_ms`):** Concurrent commits on a node coalesce into a single inline-delta or packed-segment publish. Setting `linger_ms` (via URI or `db_engine_set_commit_policy`) adds a short durable batching window (e.g., 5–20 ms) to trade a few milliseconds of latency for higher commit throughput.
3. **Deferred flush (`flush_ms`):** Opt-in mode for **single-writer** workloads (`flush_ms=0` by default). Commits validate and publish in RAM immediately, flushing segments and `meta/head` periodically, when `flush_max_commits` dirty commits accumulate, on `db_engine_flush()`, or on close. Transitioning `flush_ms` from `>0` to `0` synchronously flushes all dirty commits first.

## Concurrent writers across nodes

Multiple processes or machines can open the same `s3://` database and commit concurrently. Within one process, opening the same URI shares one engine by default; pass `SQLITE_OPEN_PRIVATECACHE` to open independent engine instances against the same bucket.

- Commits publish `meta/head` using optimistic ETag compare-and-swap (`If-Match: <etag>`, or `If-None-Match: *` when creating a new database) without holding an OS lock across network I/O.
- If another writer commits first and S3 returns HTTP 412 (`DB_OBJ_CAS_CONFLICT`), the engine deletes any uncommitted segment, fetches the winning `meta/head`, re-runs SSI validation against the new remote root, and automatically retries if the transactions are disjoint (up to 16 attempts).
- If SSI detects a real overlap or write skew against the winning commit, `COMMIT` returns `SQLITE_BUSY_SNAPSHOT` (`DB_CONFLICT` in the `db_*` API), just as on local disk.
- Keep `flush_ms=0` (durable mode, with optional `linger_ms`) whenever multiple nodes write to the same database; `flush_ms > 0` is for single-writer deployments.

## Concurrent readers, caching, and freshness

Readers execute against immutable snapshots and fetch immutable segment chunks via aligned Range GETs with:

- **Single-flight coalescing** (concurrent misses on the same chunk share one GET)
- **Lookahead sibling prefetch and sequential readahead**
- **In-memory chunk ring** + **optional Tier-2 local disk cache** (`cache_dir`, shared across branches of the same database)

Because snapshots are immutable, readers control their freshness vs. request-rate trade-off via URI parameters, `db_engine_set_sync_policy()`, `PRAGMA`, or CLI flags:

- **On-demand pull:** Call `db_engine_sync_remote(engine, &updated)` or `sqlite3_mvcc_sync_remote(db, zSchema, &updated)`, run `PRAGMA sync_remote`, or type `.sync` in the shell. Uses conditional `GET` (`If-None-Match` -> HTTP 304) when nothing changed.
- **Lazy staleness bound (`max_stale_ms`):** Checks freshness before top-level reads and `BEGIN`. Use `0` to sync on every read/`BEGIN`, `N` to refresh once `N` ms have elapsed, or `off` (`DB_SYNC_STALE_DISABLED`) to disable. Configurable at runtime via `PRAGMA max_stale_ms = N|OFF`.
- **Background polling (`sync_ms`):** Polls `meta/head` every `sync_ms` ms with conditional `If-None-Match` (HTTP 304 on unchanged head). Configurable via `PRAGMA sync_ms = N`.
- **Push and zero-GET fan-out:** Integrate with bucket notifications or your own pub/sub:
  - `db_engine_head_etag()` / `sqlite3_mvcc_head_etag()` query the local ETag; `db_engine_notify_etag()` / `sqlite3_mvcc_notify_etag()` compare a remote ETag and issue **zero GETs** if already current.
  - `db_engine_apply_remote_head()` / `sqlite3_mvcc_apply_remote_head()` verify and apply a pushed 4 KiB `meta/head` manifest + ETag directly with **zero `GET meta/head` calls**.
  - `sqlite3_mvcc_head_snapshot()` reads the current `(txid, head_bytes, etag)` bundle for fan-out relays.
  - `db_engine_set_commit_notify()` and `db_engine_set_remote_sync_notify()` register callbacks invoked with `(txid, etag, head_bytes)` outside internal locks after local durable publishes or remote advances.

## Async fiber multiplexing (`DB_WAIT_IO`)

Standard `sqlite3_*` calls and `db_step_blocking` wait transparently for object-storage I/O. To overlap many cold reads or concurrent queries on a single OS thread without blocking it, create an async worker (`db_worker_create_async`). See [Cooperative stepping and async fibers](concurrency.md#cooperative-stepping-and-async-fibers).

## Compaction, GC, stats, and tests

- **Single-branch compaction and segment GC:** `db_engine_gc_objects(engine, compact, min_keep_txid)` (or `sqlite3_mvcc_gc_objects`) compacts live trees when `compact != 0` and deletes superseded segment objects retired at or before `min_keep_txid`. Passing `0` uses the current `txid` when no local snapshots are active; in multi-node setups, pass an explicit `min_keep_txid` below any active remote reader's snapshot.
- **Multi-branch GC:** When persistent branches or immutable snapshots exist, use the two-phase grace-TTL sweep (`db_engine_sweep_objects` / `sqlite3_mvcc_sweep_objects`) instead so shared segments referenced by other branches or snapshots are never deleted prematurely. See [Branch-safe two-phase GC sweep](branching.md#branch-safe-two-phase-gc-sweep).
- **Introspection and cache control:** `db_engine_obj_stats(engine, &stats)` reports `gets`, `puts`, `cas_puts`, `cas_conflicts`, `deletes`, `disk_cache_hits`, `ring_cache_hits`, `coalesced_hits`, `prefetches`, `bytes_read`, `bytes_written`, and `peak_in_flight`. `db_engine_evict_cache(engine)` clears resident RAM caches.

### Tests

```sh
# Native S3 suite (fibers, coalescing, Tier-2 disk cache, ETag CAS + SSI, GC, SigV4 loopback)
make test-s3 && ./build/test_s3_backend

# Native GCS XML API suite (x-goog-if-generation-match CAS, 304, Range GETs, auth rotation, 429/503, branching/GC)
make test-gcs

# Statements that take turns on one thread: same results, and what stops them undoes them
make test-time-slice && ./build/test_time_slice

# Zero-unsafe Bedrock S3 crypto/HTTP/cache unit tests
racket -S . tests/run-all.rkt s3-proto sqlite-s3

# Object-store fuzzer & multi-node MinIO E2E
make fuzz-object && ./build/fuzz_object
node tests/e2e/run_minio_e2e.mjs
```
