# Replicated `sqlite-mvcc` with Rust (`mvcc-raft`)

Pure-Rust embeddable Raft cluster for `sqlite-mvcc` — zero Go, zero external sidecars. Supports **direct IPv4/IPv6 mutual TLS** and **in-process `iroh 1.6.0` QUIC + mTLS**.

> **Requirement:** Cluster mode (`Cluster::create`, `Cluster::ensure`, `Cluster::join`) is **only available when an object store is configured** (`object_store: Some(...)`). Without an object store, use single-node `libsqlite_mvcc` directly.

## Quick start (3 verbs: `create` / `ensure` / `join`)

Build the native library once from the repository root (`make lib`), then use `mvcc_raft` in Rust:

```rust
use mvcc_raft::{Cluster, ClusterOptions, Transport, provision};

// 1. Provision test keys once (private directory)
provision(&keys, 4)?;

let opts = |id| ClusterOptions {
    dir: root.join(format!("node-{id}")),
    object_store: Some(root.join("object-store")), // required for cluster mode
    keys: keys.clone(),
    id,
    transport: Transport::DirectIp, // or Transport::Iroh (in-process, no sidecar)
    endpoints: vec![
        "127.0.0.1:31001".into(), "127.0.0.1:31002".into(),
        "127.0.0.1:31003".into(), "127.0.0.1:31004".into(),
    ],
    iroh_ports: vec![],
};

// 2. Start voters (1..=3):
//    - Cluster::create(opts) fails if the volume already exists
//    - Cluster::ensure(opts) creates on first boot and reopens on restart
let db = Cluster::ensure(opts(1)).await?;

// 3. Add a learner (id >= 4) to an existing cluster:
let learner = Cluster::join(opts(4), &leader).await?;

// 4. Run normal deterministic SQL through Raft consensus:
leader.exec("ddl-1", "CREATE TABLE users(id INTEGER PRIMARY KEY, name TEXT)").await?;
leader.exec_batch("seed-1", &[
    "INSERT INTO users VALUES (1, 'tobi')",
    "INSERT INTO users VALUES (2, 'ada')",
]).await?;
let rows = leader.query("q-1", "SELECT id, name FROM users ORDER BY id").await?;

db.close().await?;
```

### What works & what doesn't

- **Deterministic SQL:** `CREATE TABLE`, `INSERT`, `UPDATE`, `DELETE`, `SELECT`, and atomic multi-statement `exec_batch` replicate through Raft into a private `libsqlite_mvcc` projection.
- **Guarded before Raft:** Nondeterministic or host-local SQL (`RANDOM()`, `CURRENT_TIMESTAMP`, `PRAGMA`, `ATTACH`, `VACUUM`) is rejected before logging so all replicas replay identically.
- **Idempotent retries:** Pass a stable command `id`; retrying the same `(id, sql)` returns the cached result without double-applying, while reusing `id` with different SQL returns a collision error.
- **Durability:** Atomic `fsync` + `rename` for `vote.json` and `snapshot.json`, `fsync`ed `raft.wal` (fail-closed on corrupt newline-terminated records), exclusive OS `flock` per volume, and snapshot-before-purge ordering.

## Optional CLI (printed-ID pairing, IPv4/IPv6 & iroh)

```sh
make -C raft all
export CLUSTER=$(mktemp -d "$HOME/mvcc-ip.XXXXXX")
build/raft-bucket "$CLUSTER/store.sock" &
for i in 1 2 3; do
  build/raft-node found "$CLUSTER/node$i" "$CLUSTER/store.sock" "$i" --ip "127.0.0.1:$((31000+i))" &
done
build/raft-node join "$CLUSTER/learner" 'ip:127.0.0.1:31001#1#<cert-sha256>#<cluster-sha256>' --ip 127.0.0.1:31004
build/raft-node approve "$CLUSTER/node1" '<learner-public-key>'
```

Use `--ip "[::1]:31001"` for IPv6, or omit `--ip` for in-process `iroh` (`<public-key>@<slot>`). Mixed-mode clusters are rejected.

## Verification

- `cd raft && cargo test` — in-process IPv4, IPv6, iroh, `Cluster::{create, ensure, join}` + SQL API, and WAL/snapshot/purge crash tests.
- `make -C raft test` / `make -C raft test-ip` — 6-process smokes (`join-test.mjs`) over iroh, IPv4, and IPv6.
- `make -C raft verify SPOCK=/path/to/spock` — 31 active Rust Spock models in `raft/verify/` (see `raft/verify/README.md`).
- Jepsen core (`cd raft`): `RAFT_TRANSPORT=ip bash jepsen/core.sh "$OUT/ip-cas" cas 5113` (and `elle`, plus `RAFT_TRANSPORT=iroh`).

### Prototype limitations

- Single-host loopback only; no live multi-host WAN tests, remote discovery, credential rotation/revocation, or authenticated admin HTTP.
- Destroying all voter disks before asynchronous archive upload loses the unarchived tail. Archive GC and bounded history/dedup retention remain future work.
