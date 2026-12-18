//! Pure-Rust embeddable Raft-backed `sqlite-mvcc` command store.
//!
//! Supports direct IPv4/IPv6 mutual TLS (`Transport::DirectIp`) and in-process
//! `iroh` QUIC + mutual TLS (`Transport::Iroh`) with zero Go and zero external
//! sidecar processes. Links `libsqlite_mvcc` natively via FFI into a private,
//! disposable SQL projection — no raw `sqlite3*` handle escapes this crate.

pub mod bucket;
pub mod cli;
pub mod enroll;
pub(crate) mod fsm;
pub mod identity;
pub mod native_mvcc;
pub(crate) mod sqlite_ffi;
pub(crate) mod storage;
pub(crate) mod transport;
pub mod types;

pub use identity::{Invitation, endpoint_ip, provision};
pub use types::{Command, NodeId, Op, SqlValue};

use crate::fsm::{NativeSmConfig, StateMachine};
use crate::identity::{nonce_hex, set_private_dir};
use crate::native_mvcc::{FixtureEndpoint, NativeMvccEngine};
use crate::storage::{DurableLogStore, VolumeLock, atomic_create, atomic_write};
use crate::transport::{ClusterNetworkFactory, NetworkState, Roster, TransportKind};
use crate::types::{Raft, sha256_bytes, sha256_hex};
use anyhow::{Context, Result, bail, ensure};
use openraft::{BasicNode, Config as RaftConfig, ServerState};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::sync::{Mutex, watch};
use tokio::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    DirectIp,
    Iroh,
}

impl Transport {
    fn tag(self) -> &'static str {
        match self {
            Transport::DirectIp => "ip",
            Transport::Iroh => "iroh",
        }
    }
}

/// High-level options for `Cluster::create`, `Cluster::ensure`, and `Cluster::join`.
/// Cluster mode is only available when `object_store` is configured.
#[derive(Debug, Clone)]
pub struct ClusterOptions {
    pub dir: PathBuf,
    /// Required object-store backing path/registry. Cluster mode is unavailable if `None`.
    pub object_store: Option<PathBuf>,
    pub keys: PathBuf,
    pub id: NodeId,
    pub transport: Transport,
    pub endpoints: Vec<String>,
    pub iroh_ports: Vec<u16>,
}

impl ClusterOptions {
    fn into_config(self) -> Result<Config> {
        let store = self
            .object_store
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| anyhow::anyhow!("cluster mode requires an object store"))?;
        Ok(Config {
            dir: self.dir,
            registry: store,
            keys: self.keys,
            id: self.id,
            transport: self.transport,
            endpoints: self.endpoints,
            iroh_ports: self.iroh_ports,
        })
    }
}

/// High-level entry points (`create`, `ensure`, `join`) for Raft-backed `sqlite-mvcc`.
/// Only available when an object store is configured.
pub struct Cluster;

impl Cluster {
    /// Create a fresh cluster member. Fails if `object_store` is missing or the volume already exists.
    pub async fn create(opts: ClusterOptions) -> Result<Node> {
        let cfg = opts.into_config()?;
        ensure!(
            !cfg.dir.join("identity").exists(),
            "cluster volume already exists; use Cluster::ensure to reopen"
        );
        Node::open(cfg).await
    }

    /// Create or reopen a cluster member idempotently. Requires `object_store`.
    pub async fn ensure(opts: ClusterOptions) -> Result<Node> {
        let cfg = opts.into_config()?;
        Node::open(cfg).await
    }

    /// Open a learner member (`id >= 4`) and join it to an existing cluster via `leader`.
    /// Requires `object_store`.
    pub async fn join(opts: ClusterOptions, leader: &Node) -> Result<Node> {
        let cfg = opts.into_config()?;
        ensure!(cfg.id >= 4, "join requires a learner ID (>= 4)");
        let id = cfg.id;
        let learner = Node::open(cfg).await?;
        leader.join(id).await?;
        Ok(learner)
    }
}

#[derive(Debug, Clone)]
pub struct Config {
    pub dir: PathBuf,
    pub registry: PathBuf,
    pub keys: PathBuf,
    pub id: NodeId,
    pub transport: Transport,
    /// For `DirectIp`, one canonical `IP:port` per member (indexed by `id - 1`).
    /// For `Iroh`, leave empty.
    pub endpoints: Vec<String>,
    /// Optional explicit localhost UDP ports for `Iroh` (indexed by `id - 1`).
    /// If empty, defaults to `25000 + id`.
    pub iroh_ports: Vec<u16>,
}

/// Exclusive owner of one Raft voter or learner volume.
/// Share `&Node` or `Arc<Node>` across tasks. No SQL handle escapes.
pub struct Node {
    pub(crate) raft: Raft,
    pub(crate) sm: StateMachine,
    pub(crate) net: NetworkState,
    pub(crate) count: usize,
    shutdown_tx: watch::Sender<bool>,
    server_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
    lock: Mutex<Option<VolumeLock>>,
    closed: AtomicBool,
    close_lock: Mutex<()>,
}

impl Node {
    /// Start or reopen a cluster member asynchronously.
    pub async fn open(cfg: Config) -> Result<Self> {
        Self::open_with_native(cfg, None, None).await
    }

    /// Start or reopen a cluster member backed by upstream's native object-store MVCC-root
    /// checkpoints (tiny ~250B Raft snapshot descriptors, legacy history snapshot path disabled).
    pub async fn open_native(
        cfg: Config,
        endpoint: FixtureEndpoint,
        prefix: String,
        compact_every: Option<u64>,
    ) -> Result<Self> {
        Self::open_with_native(cfg, Some((endpoint, prefix)), compact_every).await
    }

    async fn open_with_native(
        cfg: Config,
        native_bucket: Option<(FixtureEndpoint, String)>,
        compact_every: Option<u64>,
    ) -> Result<Self> {
        ensure!((1..=999).contains(&cfg.id), "invalid node ID");
        let count_str = fs::read_to_string(cfg.keys.join("count"))
            .context("read keys/count")?;
        let count: usize = count_str.trim().parse().context("parse keys/count")?;
        ensure!(
            (3..=999).contains(&count) && (cfg.id as usize) <= count,
            "invalid roster count"
        );

        match cfg.transport {
            Transport::DirectIp => {
                ensure!(
                    cfg.endpoints.len() == count,
                    "expected one endpoint per identity"
                );
                let mut seen = BTreeSet::new();
                for ep in &cfg.endpoints {
                    ensure!(endpoint_ip(ep) && seen.insert(ep.clone()), "invalid or duplicate endpoint: {ep}");
                }
            }
            Transport::Iroh => {
                ensure!(cfg.endpoints.is_empty(), "iroh cannot use direct endpoints");
                if !cfg.iroh_ports.is_empty() {
                    ensure!(cfg.iroh_ports.len() == count, "expected one iroh port per identity");
                }
            }
        }

        let pins_raw = fs::read(cfg.keys.join("quic.pins")).context("read quic.pins")?;
        let mut peer_certs = BTreeMap::new();
        let mut hashes = vec![sha256_hex(&pins_raw)];
        for i in 1..=(count as NodeId) {
            let cert = fs::read(cfg.keys.join(format!("{i}.crt")))?;
            hashes.push(sha256_hex(&cert));
            peer_certs.insert(i, cert);
        }
        let peer_quic = parse_quic_pins(&String::from_utf8(pins_raw)?)?;

        let binding_hash = sha256_hex(&serde_json::to_vec(&(hashes, &cfg.endpoints))?);
        let prefix = format!("embedded-v1:{}:{binding_hash}:", cfg.transport.tag());

        set_private_dir(&cfg.dir)?;
        set_private_dir(&cfg.registry)?;

        let id_path = cfg.dir.join("identity");
        let fresh = !id_path.exists();
        if fresh {
            let has_files = fs::read_dir(&cfg.dir)?.next().is_some();
            ensure!(!has_files, "refusing to bind a nonempty volume without its identity");
        }

        let genesis_path = cfg.registry.join("genesis");
        if fresh && cfg.id <= 3 {
            let _ = atomic_create(&genesis_path, format!("{prefix}{}", nonce_hex()).as_bytes());
        }
        let genesis = fs::read_to_string(&genesis_path).context("read registry genesis")?;
        ensure!(genesis.starts_with(&prefix), "different cluster configuration");

        let identity = format!("{genesis}:{}", cfg.id);
        let _ = atomic_create(&id_path, identity.as_bytes());
        ensure!(fs::read_to_string(&id_path)? == identity, "wrong volume");

        let own_cert = fs::read(cfg.keys.join(format!("{}.crt", cfg.id)))?;
        let own_key = fs::read(cfg.keys.join(format!("{}.key", cfg.id)))?;
        let own_quic_seed: [u8; 32] = fs::read(cfg.keys.join(format!("{}.quic", cfg.id)))?
            .as_slice()
            .try_into()?;

        let mut peer_endpoints = BTreeMap::new();
        for (idx, ep) in cfg.endpoints.iter().enumerate() {
            peer_endpoints.insert((idx + 1) as NodeId, ep.clone());
        }
        let mut peer_iroh_ports = BTreeMap::new();
        for (idx, &port) in cfg.iroh_ports.iter().enumerate() {
            peer_iroh_ports.insert((idx + 1) as NodeId, port);
        }

        let cluster_hash = sha256_bytes(genesis.as_bytes());
        let roster = Roster {
            own_id: cfg.id,
            own_cert,
            own_key,
            own_quic_seed,
            cluster: genesis.clone(),
            cluster_hash,
            peer_certs,
            peer_quic,
            peer_endpoints,
            peer_iroh_ports,
        };
        let kind = match cfg.transport {
            Transport::DirectIp => TransportKind::DirectIp {
                listen: cfg.endpoints[(cfg.id - 1) as usize].clone(),
            },
            Transport::Iroh => TransportKind::Iroh {
                bind_port: roster.iroh_port_for(cfg.id),
            },
        };
        let isolated = Arc::new(AtomicBool::new(false));
        let net = NetworkState::new(kind, roster, isolated);

        start_node(
            &cfg.dir,
            Some(&cfg.registry),
            &identity,
            cfg.id,
            count,
            net,
            0,
            false,
            compact_every.is_some(),
            native_bucket,
            compact_every,
        )
        .await
    }

    pub fn native_metrics(&self) -> Option<crate::native_mvcc::PeerStoreMetricsSnapshot> {
        self.sm.native_metrics()
    }

    pub fn native_dedup_stats(&self) -> Option<(u64, u64)> {
        self.sm.native_dedup_stats()
    }

    /// Trigger an explicit Raft snapshot on this node (useful for tests & checkpoint control).
    pub async fn trigger_snapshot(&self) -> Result<()> {
        self.raft
            .trigger()
            .snapshot()
            .await
            .map_err(|e| anyhow::anyhow!("trigger snapshot failed: {e}"))?;
        Ok(())
    }

    /// Routing hint only — not a linearizable read barrier.
    pub fn is_leader(&self) -> bool {
        !self.closed.load(Ordering::Relaxed)
            && self.raft.metrics().borrow().state == ServerState::Leader
    }

    pub fn applied_index(&self) -> u64 {
        self.sm.applied_index()
    }

    /// Add a preprovisioned peer strictly as a nonvoter learner. Call on the leader.
    pub async fn join(&self, id: NodeId) -> Result<()> {
        ensure!(!self.closed.load(Ordering::Relaxed), "cluster handle closed");
        ensure!(id >= 4 && (id as usize) <= self.count, "expected provisioned learner");
        let _ = self.raft.ensure_linearizable().await;
        let node = BasicNode {
            addr: format!("127.0.0.1:{}", 21000 + id),
        };
        for attempt in 0..20 {
            match self.raft.add_learner(id, node.clone(), true).await {
                Ok(_) => return Ok(()),
                Err(e) if attempt < 19 && e.to_string().contains("already undergoing a configuration change") => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                Err(e) => return Err(anyhow::anyhow!("add_learner failed: {e}")),
            }
        }
        bail!("add_learner timed out waiting for configuration stability")
    }

    /// Execute a validated, deterministic command through Raft consensus.
    /// In native MVCC mode, pure reads use OpenRaft's ReadIndex + applied barrier
    /// (`ensure_linearizable`) without growing the WAL or `_raft_dedup`.
    pub async fn apply(&self, cmd: Command) -> Result<String> {
        ensure!(!self.closed.load(Ordering::Relaxed), "cluster handle closed");
        cmd.validate().map_err(|e| anyhow::anyhow!(e))?;
        if self.sm.is_native() && NativeMvccEngine::is_pure_read_cmd(&cmd) {
            self.raft
                .ensure_linearizable()
                .await
                .map_err(|e| anyhow::anyhow!("read barrier failed: {e}"))?;
            return self.sm.eval_pure_read(&cmd);
        }
        let resp = self
            .raft
            .client_write(cmd)
            .await
            .map_err(|e| anyhow::anyhow!("raft apply failed: {e}"))?;
        Ok(resp.data)
    }

    /// Execute a single deterministic SQL statement (DDL or DML) through Raft consensus.
    pub async fn exec(&self, id: impl Into<String>, sql: impl Into<String>) -> Result<()> {
        let sql_str = sql.into();
        self.exec_batch(id, &[sql_str.as_str()]).await
    }

    /// Execute multiple deterministic SQL statements atomically in one Raft-replicated transaction.
    pub async fn exec_batch(&self, id: impl Into<String>, statements: &[&str]) -> Result<()> {
        ensure!(!statements.is_empty(), "empty sql batch");
        let ops = statements
            .iter()
            .map(|s| Op {
                f: "sql".into(),
                k: 0,
                v: 0,
                w: 0,
                sql: (*s).to_string(),
            })
            .collect();
        let reply = self
            .apply(Command {
                id: id.into(),
                ops,
            })
            .await?;
        if reply == "collision" {
            bail!("command id collision");
        }
        if let Some(msg) = reply.strip_prefix("err:") {
            bail!("sql error: {msg}");
        }
        Ok(())
    }

    /// Execute a linearizable (Raft-logged) SQL SELECT query and return typed rows.
    pub async fn query(
        &self,
        id: impl Into<String>,
        sql: impl Into<String>,
    ) -> Result<Vec<Vec<SqlValue>>> {
        let reply = self
            .apply(Command {
                id: id.into(),
                ops: vec![Op {
                    f: "sql".into(),
                    k: 0,
                    v: 0,
                    w: 0,
                    sql: sql.into(),
                }],
            })
            .await?;
        if reply == "collision" {
            bail!("command id collision");
        }
        if let Some(msg) = reply.strip_prefix("err:") {
            bail!("sql error: {msg}");
        }
        Ok(serde_json::from_str(&reply)?)
    }

    /// Idempotent shutdown: stops Raft, closes transport/iroh, and closes private projection.
    pub async fn close(&self) -> Result<()> {
        let _guard = self.close_lock.lock().await;
        if self.closed.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        let _ = self.shutdown_tx.send(true);
        let _ = self.raft.shutdown().await;
        self.net.iroh_conns.lock().unwrap().clear();
        let ep = self.net.iroh_endpoint.write().unwrap().take();
        if let Some(ep) = ep {
            ep.close().await;
        }
        if let Some(h) = self.server_task.lock().await.take() {
            let _ = h.await;
        }
        self.sm.close()?;
        *self.lock.lock().await = None;
        Ok(())
    }
}

pub(crate) fn parse_quic_pins(raw: &str) -> Result<BTreeMap<NodeId, [u8; 32]>> {
    let mut map = BTreeMap::new();
    for line in raw.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let (id_s, hex_s) = line
            .split_once(' ')
            .ok_or_else(|| anyhow::anyhow!("invalid quic.pins line"))?;
        let id: NodeId = id_s.parse()?;
        let bytes = hex::decode(hex_s)?;
        ensure!(bytes.len() == 32, "invalid quic pin length");
        map.insert(id, bytes.as_slice().try_into()?);
    }
    Ok(map)
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn start_node(
    dir: &Path,
    claim_dir: Option<&Path>,
    identity: &str,
    id: NodeId,
    count: usize,
    net: NetworkState,
    page: u32,
    faults: bool,
    compact: bool,
    native_bucket: Option<(FixtureEndpoint, String)>,
    compact_every: Option<u64>,
) -> Result<Node> {
    let fault_marker = if faults {
        Some(dir.join("crash-config"))
    } else {
        None
    };
    let (store, lock, mut has) = DurableLogStore::open(dir.to_path_buf(), fault_marker)?;

    // Learner identity marker so a newly opened learner that restarts before receiving
    // its first RPC reopens cleanly while erased voter disks still fail closed.
    let learner_marker = dir.join("learner.id");
    if !has && id > 3 && learner_marker.exists() {
        ensure!(
            fs::read_to_string(&learner_marker)? == identity,
            "wrong learner volume"
        );
        has = true;
    }

    if let Some(reg) = claim_dir {
        let claim_path = reg.join(format!("claimed-{id}"));
        if !has {
            if let Err(e) = atomic_create(&claim_path, identity.as_bytes()) {
                bail!("missing durable state or duplicate ID: {e}");
            }
            if id > 3 {
                atomic_write(&learner_marker, identity.as_bytes())?;
            }
        } else if identity.starts_with("embedded-v1:") {
            let claimed = fs::read_to_string(&claim_path)
                .context("missing member claim")?;
            ensure!(claimed == identity, "inconsistent member claim");
        }
    }

    let sm = if let Some((ep, prefix)) = native_bucket {
        StateMachine::new_native(
            dir.to_path_buf(),
            NativeSmConfig {
                own_id: id,
                prefix,
                endpoint: ep,
                cache_dir: dir.join("mvcc-cache"),
                log_store: store.clone(),
            },
        )?
    } else {
        StateMachine::new(dir.to_path_buf(), page)?
    };

    let snap_threshold = compact_every.unwrap_or(if compact { 25 } else { 5000 });
    let mut rcfg = RaftConfig {
        cluster_name: "mvcc-raft".into(),
        heartbeat_interval: 120,
        election_timeout_min: 300,
        election_timeout_max: 550,
        install_snapshot_timeout: 15_000,
        snapshot_policy: openraft::SnapshotPolicy::LogsSinceLast(snap_threshold),
        max_in_snapshot_log_to_keep: if compact || compact_every.is_some() { 5 } else { 1000 },
        ..Default::default()
    };
    rcfg.enable_heartbeat = true;
    let rcfg = Arc::new(rcfg.validate()?);

    let factory = ClusterNetworkFactory { state: net.clone() };
    let raft: Raft = openraft::Raft::new(id, rcfg, factory, store.clone(), sm.clone()).await?;

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (_bound, server_handle) = net.start_server(raft.clone(), shutdown_rx).await?;

    if !has && id <= 3 {
        let mut init_nodes = BTreeMap::new();
        for i in 1..=3u64 {
            init_nodes.insert(
                i,
                BasicNode {
                    addr: format!("127.0.0.1:{}", 21000 + i),
                },
            );
        }
        // Simultaneous bootstrap: all founders initialize with the identical {1,2,3}
        // configuration; OpenRaft safely ignores initialize() once logs exist.
        let _ = raft.initialize(init_nodes).await;
    }

    Ok(Node {
        raft,
        sm,
        net,
        count,
        shutdown_tx,
        server_task: Mutex::new(Some(server_handle)),
        lock: Mutex::new(Some(lock)),
        closed: AtomicBool::new(false),
        close_lock: Mutex::new(()),
    })
}
