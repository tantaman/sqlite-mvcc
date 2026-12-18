use crate::native_mvcc::{FixtureEndpoint, NativeCheckpoint, NativeMvccEngine};
use crate::sqlite_ffi::SqliteProjection;
use crate::storage::DurableLogStore;
use crate::types::{Command, Entry, LogId, NodeId, Record, Snapshot, SnapshotMeta, StoredMembership, TypeConfig};
use anyhow::Result;
use openraft::storage::{RaftSnapshotBuilder, RaftStateMachine};
use openraft::{EntryPayload, OptionalSend, StorageError, StorageIOError};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::io::Cursor;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone)]
struct DedupResult {
    body: String,
    reply: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SnapshotImage {
    last_applied: Option<LogId>,
    last_membership: StoredMembership,
    history: Vec<Record>,
}

#[derive(Clone)]
pub struct NativeSmConfig {
    pub own_id: NodeId,
    pub prefix: String,
    pub endpoint: FixtureEndpoint,
    pub cache_dir: PathBuf,
    pub log_store: DurableLogStore,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct NativeSnapshotFile {
    last_applied: Option<LogId>,
    last_membership: StoredMembership,
    checkpoint: Option<NativeCheckpoint>,
}

pub(crate) struct InnerState {
    dir: PathBuf,
    db: Option<SqliteProjection>,
    native_cfg: Option<NativeSmConfig>,
    native_engine: Option<NativeMvccEngine>,
    pub last_checkpoint: Option<NativeCheckpoint>,
    pinned_snaps: VecDeque<String>,
    pub last_applied: Option<LogId>,
    pub last_membership: StoredMembership,
    pub history: Vec<Record>,
    seen: HashMap<String, DedupResult>,
    snapshot_seq: u64,
}

impl InnerState {
    pub fn new(dir: PathBuf, page: u32) -> Result<Self> {
        let mut s = Self {
            db: Some(SqliteProjection::new(dir.clone(), page)?),
            dir,
            native_cfg: None,
            native_engine: None,
            last_checkpoint: None,
            pinned_snaps: VecDeque::new(),
            last_applied: None,
            last_membership: StoredMembership::default(),
            history: Vec::new(),
            seen: HashMap::new(),
            snapshot_seq: 0,
        };
        let snap_path = s.dir.join("snapshot.json");
        if snap_path.exists() {
            let bytes = std::fs::read(&snap_path)?;
            let img: SnapshotImage = serde_json::from_slice(&bytes)?;
            for rec in img.history {
                s.apply_record(rec)?;
            }
            s.last_applied = img.last_applied;
            s.last_membership = img.last_membership;
        }
        Ok(s)
    }

    pub fn new_native(dir: PathBuf, cfg: NativeSmConfig) -> Result<Self> {
        let snap_path = dir.join("snapshot.json");
        let purged_floor = cfg.log_store.last_purged_index();
        let (engine, last_applied, last_membership, last_checkpoint) = if snap_path.exists() {
            let bytes = std::fs::read(&snap_path)?;
            let file: NativeSnapshotFile = serde_json::from_slice(&bytes)?;
            let ckpt = file.checkpoint.clone().ok_or_else(|| {
                anyhow::anyhow!("corrupt native snapshot.json: missing checkpoint descriptor")
            })?;
            // Distinguish confirmed pin reclamation (absent from reachable bucket registry)
            // from bucket outage, permissions, or corruption: NEVER fall back to an empty
            // projection when a purged prefix exists!
            let pin_present = NativeMvccEngine::snapshot_exists_in_bucket(
                &cfg.endpoint,
                &cfg.prefix,
                &ckpt.snap_name,
            )?;
            if pin_present {
                let mut eng = NativeMvccEngine::open_follower_from_snapshot(
                    &cfg.prefix,
                    cfg.endpoint.clone(),
                    &cfg.cache_dir,
                    &ckpt.snap_name,
                )?;
                eng.verify_checkpoint_identity(&ckpt)?;
                anyhow::ensure!(
                    ckpt.applied_index >= purged_floor,
                    "local snapshot {} ({}) does not cover purged floor {}",
                    ckpt.snap_name,
                    ckpt.applied_index,
                    purged_floor
                );
                (eng, file.last_applied, file.last_membership, Some(ckpt))
            } else {
                // Confirmed GC reclamation of old local pin: require a validated covering
                // shared checkpoint (>= local applied_index AND >= purged_floor) or FAIL CLOSED.
                let latest = NativeMvccEngine::fetch_latest_checkpoint(&cfg.endpoint, &cfg.prefix)
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "old pin {} reclaimed and no covering raft-latest-ckpt available",
                            ckpt.snap_name
                        )
                    })?;
                anyhow::ensure!(
                    latest.applied_index >= ckpt.applied_index
                        && latest.applied_index >= purged_floor,
                    "latest shared checkpoint {} ({}) does not cover local ({}) / purged ({})",
                    latest.snap_name,
                    latest.applied_index,
                    ckpt.applied_index,
                    purged_floor
                );
                let mut eng = NativeMvccEngine::open_follower_from_snapshot(
                    &cfg.prefix,
                    cfg.endpoint.clone(),
                    &cfg.cache_dir,
                    &latest.snap_name,
                )?;
                eng.verify_checkpoint_identity(&latest)?;
                let lid = Some(LogId::new(
                    openraft::CommittedLeaderId::new(latest.applied_term, latest.leader_id),
                    latest.applied_index,
                ));
                let mem = latest.membership.clone();
                let updated = NativeSnapshotFile {
                    last_applied: lid,
                    last_membership: mem.clone(),
                    checkpoint: Some(latest.clone()),
                };
                crate::storage::atomic_write(&snap_path, &serde_json::to_vec(&updated)?)?;
                eprintln!(
                    "native reopen node={}: old pin {} confirmed reclaimed; recovered & persisted covering pin {} (applied={})",
                    cfg.own_id, ckpt.snap_name, latest.snap_name, latest.applied_index
                );
                (eng, lid, mem, Some(latest))
            }
        } else {
            anyhow::ensure!(
                purged_floor == 0,
                "refusing to start empty native projection with purged WAL floor {purged_floor}"
            );
            // Start EVERY fresh node with a read-only-shared ephemeral overlay (0 shared PUTs!)
            // until the elected leader publishes its first checkpoint.
            let eng = NativeMvccEngine::open_follower_ephemeral(
                &cfg.prefix,
                cfg.endpoint.clone(),
                &cfg.cache_dir,
            )?;
            (eng, None, StoredMembership::default(), None)
        };
        Ok(Self {
            dir,
            db: None,
            native_cfg: Some(cfg),
            native_engine: Some(engine),
            last_checkpoint,
            pinned_snaps: VecDeque::new(),
            last_applied,
            last_membership,
            history: Vec::new(),
            seen: HashMap::new(),
            snapshot_seq: 0,
        })
    }

    pub fn close(&mut self) -> Result<()> {
        if let Some(db) = &mut self.db {
            db.close()?;
        }
        self.native_engine = None;
        Ok(())
    }

    pub fn reset(&mut self) -> Result<()> {
        if let Some(db) = &mut self.db {
            db.reset()?;
        }
        self.seen.clear();
        self.history.clear();
        Ok(())
    }

    pub fn apply_record(&mut self, r: Record) -> Result<String> {
        let body = serde_json::to_string(&r.cmd.ops)?;
        if let Some(old) = self.seen.get(&r.cmd.id) {
            if old.body != body {
                return Ok("collision".into());
            }
            return Ok(old.reply.clone());
        }
        let db = self
            .db
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("legacy projection unavailable in native MVCC mode"))?;
        db.sql("BEGIN")?;
        let mut replies = Vec::with_capacity(r.cmd.ops.len());
        for op in &r.cmd.ops {
            let mut reply = "ok".to_string();
            let mut v = op.v;
            match op.f.as_str() {
                "list" => {
                    let rows = db
                        .sql(&format!("SELECT v FROM items WHERE k={} ORDER BY id", op.k))?;
                    reply = serde_json::to_string(&rows)?;
                }
                "append" => {
                    db.sql(&format!("INSERT INTO items(k,v) VALUES({},{})", op.k, v))?;
                }
                "read" | "cas" | "write" => {
                    if op.f != "write" {
                        let rows = db.sql(&format!("SELECT v FROM reg WHERE k={}", op.k))?;
                        let cur = rows.first().copied().unwrap_or(0);
                        if op.f == "read" {
                            reply = cur.to_string();
                            replies.push(reply);
                            continue;
                        }
                        if cur != v {
                            reply = "fail".into();
                            replies.push(reply);
                            continue;
                        }
                        v = op.w;
                    }
                    db.sql(&format!("INSERT OR REPLACE INTO reg VALUES({},{})", op.k, v))?;
                }
                "sql" => match db.sql_rows(&op.sql) {
                    Ok(rows) => reply = serde_json::to_string(&rows)?,
                    Err(e) => {
                        let _ = db.sql("ROLLBACK");
                        let err_reply = format!("err:{e}");
                        self.seen.insert(
                            r.cmd.id.clone(),
                            DedupResult {
                                body,
                                reply: err_reply.clone(),
                            },
                        );
                        self.history.push(r);
                        return Ok(err_reply);
                    }
                },
                other => anyhow::bail!("invalid command op {other}"),
            }
            replies.push(reply);
        }
        db.sql("COMMIT")?;
        let reply = replies.join(";");
        self.seen.insert(
            r.cmd.id.clone(),
            DedupResult {
                body,
                reply: reply.clone(),
            },
        );
        self.history.push(r);
        Ok(reply)
    }
}

#[derive(Clone)]
pub(crate) struct StateMachine {
    pub inner: Arc<Mutex<InnerState>>,
}

impl StateMachine {
    pub fn new(dir: PathBuf, page: u32) -> Result<Self> {
        Ok(Self {
            inner: Arc::new(Mutex::new(InnerState::new(dir, page)?)),
        })
    }

    pub fn new_native(dir: PathBuf, cfg: NativeSmConfig) -> Result<Self> {
        Ok(Self {
            inner: Arc::new(Mutex::new(InnerState::new_native(dir, cfg)?)),
        })
    }

    pub fn is_native(&self) -> bool {
        self.inner.lock().unwrap().native_cfg.is_some()
    }

    pub fn eval_pure_read(&self, cmd: &Command) -> Result<String> {
        let mut st = self.inner.lock().unwrap();
        let eng = st
            .native_engine
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("native engine not active"))?;
        eng.eval_pure_read(cmd)
    }

    pub fn native_metrics(&self) -> Option<crate::native_mvcc::PeerStoreMetricsSnapshot> {
        self.inner
            .lock()
            .unwrap()
            .native_engine
            .as_ref()
            .map(|e| e.metrics.snapshot())
    }

    pub fn native_dedup_stats(&self) -> Option<(u64, u64)> {
        self.inner
            .lock()
            .unwrap()
            .native_engine
            .as_mut()
            .and_then(|e| e.dedup_stats().ok())
    }

    pub fn close(&self) -> Result<()> {
        self.inner.lock().unwrap().close()
    }

    pub fn applied_index(&self) -> u64 {
        self.inner
            .lock()
            .unwrap()
            .last_applied
            .map(|l| l.index + 1)
            .unwrap_or(0)
    }

    pub fn history_snapshot(&self) -> Vec<Record> {
        self.inner.lock().unwrap().history.clone()
    }
}

fn io_err(e: impl std::fmt::Display) -> StorageError<NodeId> {
    StorageError::IO {
        source: StorageIOError::write(&std::io::Error::other(e.to_string())),
    }
}

impl RaftSnapshotBuilder<TypeConfig> for StateMachine {
    async fn build_snapshot(&mut self) -> Result<Snapshot, StorageError<NodeId>> {
        let mut st = self.inner.lock().unwrap();
        st.snapshot_seq += 1;
        let last_log_id = st.last_applied;
        let last_membership = st.last_membership.clone();
        let snap_id = format!(
            "snap-{}-{}",
            last_log_id.map(|l| l.index).unwrap_or(0),
            st.snapshot_seq
        );

        if let Some(cfg) = st.native_cfg.clone() {
            let log_id = last_log_id.ok_or_else(|| io_err("cannot snapshot before apply"))?;
            let is_leader = log_id.leader_id.node_id == cfg.own_id;
            let ckpt = if is_leader {
                // Promote overlay-backed follower to writable leader engine if needed,
                // replaying ONLY the Raft WAL suffix after the last shared checkpoint.
                let need_promote = st
                    .native_engine
                    .as_ref()
                    .is_none_or(|e| !e.writable_shared);
                if need_promote {
                    let mut new_eng = NativeMvccEngine::open_leader(
                        &cfg.prefix,
                        cfg.endpoint.clone(),
                        &cfg.cache_dir,
                        5000,
                    )
                    .map_err(io_err)?;
                    let base_idx = new_eng
                        .read_internal_meta()
                        .map(|(i, _, _)| i)
                        .unwrap_or(0);
                    if log_id.index > base_idx {
                        let suffix = cfg.log_store.entries_in_range(base_idx + 1, log_id.index);
                        let mut cur_mem = last_membership.clone();
                        for entry in suffix {
                            let mem_json = serde_json::to_string(&cur_mem).map_err(io_err)?;
                            match &entry.payload {
                                EntryPayload::Blank => {
                                    new_eng
                                        .apply_raft_entry(
                                            entry.log_id.index,
                                            entry.log_id.leader_id.term,
                                            entry.log_id.leader_id.node_id,
                                            &mem_json,
                                            None,
                                        )
                                        .map_err(io_err)?;
                                }
                                EntryPayload::Membership(m) => {
                                    cur_mem = StoredMembership::new(Some(entry.log_id), m.clone());
                                    let mj = serde_json::to_string(&cur_mem).map_err(io_err)?;
                                    new_eng
                                        .apply_raft_entry(
                                            entry.log_id.index,
                                            entry.log_id.leader_id.term,
                                            entry.log_id.leader_id.node_id,
                                            &mj,
                                            None,
                                        )
                                        .map_err(io_err)?;
                                }
                                EntryPayload::Normal(cmd) => {
                                    new_eng
                                        .apply_raft_entry(
                                            entry.log_id.index,
                                            entry.log_id.leader_id.term,
                                            entry.log_id.leader_id.node_id,
                                            &mem_json,
                                            Some(cmd),
                                        )
                                        .map_err(io_err)?;
                                }
                            }
                        }
                    }
                    st.native_engine = Some(new_eng);
                }

                // Monotonic term fence + flush + immutable upstream snapshot pin.
                // If the object store is temporarily unreachable/offline, defer checkpointing
                // without shutting down Raft (return last_checkpoint so WAL is NEVER purged
                // beyond a durable bucket checkpoint).
                let snap_name = format!(
                    "raft-ckpt-{}-{}-{}",
                    log_id.leader_id.term, log_id.index, st.snapshot_seq
                );
                let pub_res = NativeMvccEngine::check_and_advance_fence(
                    &cfg.endpoint,
                    &cfg.prefix,
                    log_id.leader_id.term,
                    cfg.own_id,
                    log_id.index,
                )
                .and_then(|()| {
                    let eng = st.native_engine.as_mut().unwrap();
                    eng.publish_checkpoint(&snap_name, last_membership.clone())
                });
                match pub_res {
                    Ok(ckpt) => {
                        st.last_checkpoint = Some(ckpt.clone());
                        let _ = NativeMvccEngine::store_latest_checkpoint(
                            &cfg.endpoint,
                            &cfg.prefix,
                            &ckpt,
                        );
                        // Rolling pin retention window: keep last 64 checkpoints pinned +
                        // 120s GC grace window so in-flight InstallSnapshot pins stay valid.
                        st.pinned_snaps.push_back(ckpt.snap_name.clone());
                        while st.pinned_snaps.len() > 64 {
                            if let Some(oldest) = st.pinned_snaps.pop_front() {
                                if oldest != ckpt.snap_name {
                                    if let Some(eng) = st.native_engine.as_ref() {
                                        let _ = eng.delete_snapshot_and_sweep(&oldest, 120_000);
                                    }
                                }
                            }
                        }
                        ckpt
                    }
                    Err(e) => {
                        eprintln!(
                            "native snapshot deferred node={} err={e}",
                            cfg.own_id
                        );
                        if let Some(prev) = st.last_checkpoint.clone() {
                            prev
                        } else {
                            return Ok(Snapshot {
                                meta: SnapshotMeta {
                                    last_log_id: None,
                                    last_membership,
                                    snapshot_id: snap_id,
                                },
                                snapshot: Box::new(Cursor::new(Vec::new())),
                            });
                        }
                    }
                }
            } else {
                // Follower: NEVER write DB pages to shared storage (0 shared PUTs).
                // Read the latest leader-published checkpoint descriptor if available,
                // or return a non-advancing snapshot so OpenRaft never purges uncheckpointed logs.
                let fetched = NativeMvccEngine::fetch_latest_checkpoint(&cfg.endpoint, &cfg.prefix)
                    .filter(|c| c.applied_index <= log_id.index);
                if let Some(c) = fetched {
                    st.last_checkpoint = Some(c.clone());
                    c
                } else if let Some(c) = st.last_checkpoint.clone() {
                    c
                } else {
                    return Ok(Snapshot {
                        meta: SnapshotMeta {
                            last_log_id: None,
                            last_membership,
                            snapshot_id: snap_id,
                        },
                        snapshot: Box::new(Cursor::new(Vec::new())),
                    });
                }
            };

            let desc_bytes = serde_json::to_vec(&ckpt).map_err(io_err)?;
            let file_img = NativeSnapshotFile {
                last_applied: Some(LogId::new(
                    openraft::CommittedLeaderId::new(ckpt.applied_term, ckpt.leader_id),
                    ckpt.applied_index,
                )),
                last_membership: ckpt.membership.clone(),
                checkpoint: Some(ckpt.clone()),
            };
            let file_bytes = serde_json::to_vec(&file_img).map_err(io_err)?;
            crate::storage::atomic_write(&st.dir.join("snapshot.json"), &file_bytes)
                .map_err(io_err)?;
            let _ = cfg.log_store.flush_deferred_purge();
            eprintln!(
                "native snapshot built node={} leader={} snap={} desc_bytes={} applied={}",
                cfg.own_id, is_leader, ckpt.snap_name, desc_bytes.len(), ckpt.applied_index
            );
            return Ok(Snapshot {
                meta: SnapshotMeta {
                    last_log_id: file_img.last_applied,
                    last_membership: ckpt.membership,
                    snapshot_id: snap_id,
                },
                snapshot: Box::new(Cursor::new(desc_bytes)),
            });
        }

        let img = SnapshotImage {
            last_applied: last_log_id,
            last_membership: last_membership.clone(),
            history: st.history.clone(),
        };
        let bytes = serde_json::to_vec(&img).map_err(io_err)?;
        crate::storage::atomic_write(&st.dir.join("snapshot.json"), &bytes).map_err(io_err)?;
        let snap_dir = st.dir.join("snapshots").join(&snap_id);
        let _ = std::fs::create_dir_all(&snap_dir);
        let _ = crate::storage::atomic_write(&snap_dir.join("state.bin"), &bytes);
        Ok(Snapshot {
            meta: SnapshotMeta {
                last_log_id,
                last_membership,
                snapshot_id: snap_id,
            },
            snapshot: Box::new(Cursor::new(bytes)),
        })
    }
}

impl RaftStateMachine<TypeConfig> for StateMachine {
    type SnapshotBuilder = Self;

    async fn applied_state(
        &mut self,
    ) -> Result<(Option<LogId>, StoredMembership), StorageError<NodeId>> {
        let st = self.inner.lock().unwrap();
        Ok((st.last_applied, st.last_membership.clone()))
    }

    async fn apply<I>(&mut self, entries: I) -> Result<Vec<String>, StorageError<NodeId>>
    where
        I: IntoIterator<Item = Entry> + OptionalSend,
        I::IntoIter: OptionalSend,
    {
        let mut st = self.inner.lock().unwrap();
        let mut out = Vec::new();
        let is_native = st.native_cfg.is_some();
        for entry in entries {
            st.last_applied = Some(entry.log_id);
            if is_native {
                match entry.payload {
                    EntryPayload::Blank => {
                        let mj = serde_json::to_string(&st.last_membership).map_err(io_err)?;
                        st.native_engine
                            .as_mut()
                            .unwrap()
                            .apply_raft_entry(
                                entry.log_id.index,
                                entry.log_id.leader_id.term,
                                entry.log_id.leader_id.node_id,
                                &mj,
                                None,
                            )
                            .map_err(io_err)?;
                        out.push(String::new());
                    }
                    EntryPayload::Membership(m) => {
                        st.last_membership = StoredMembership::new(Some(entry.log_id), m);
                        let mj = serde_json::to_string(&st.last_membership).map_err(io_err)?;
                        st.native_engine
                            .as_mut()
                            .unwrap()
                            .apply_raft_entry(
                                entry.log_id.index,
                                entry.log_id.leader_id.term,
                                entry.log_id.leader_id.node_id,
                                &mj,
                                None,
                            )
                            .map_err(io_err)?;
                        out.push(String::new());
                    }
                    EntryPayload::Normal(cmd) => {
                        let mj = serde_json::to_string(&st.last_membership).map_err(io_err)?;
                        let reply = st
                            .native_engine
                            .as_mut()
                            .unwrap()
                            .apply_raft_entry(
                                entry.log_id.index,
                                entry.log_id.leader_id.term,
                                entry.log_id.leader_id.node_id,
                                &mj,
                                Some(&cmd),
                            )
                            .map_err(io_err)?;
                        out.push(reply);
                    }
                }
                continue;
            }
            match entry.payload {
                EntryPayload::Blank => out.push(String::new()),
                EntryPayload::Membership(m) => {
                    st.last_membership = StoredMembership::new(Some(entry.log_id), m);
                    out.push(String::new());
                }
                EntryPayload::Normal(cmd) => {
                    let rec = Record {
                        index: entry.log_id.index,
                        term: entry.log_id.leader_id.term,
                        cmd,
                    };
                    let reply = st.apply_record(rec).map_err(io_err)?;
                    out.push(reply);
                }
            }
        }
        Ok(out)
    }

    async fn get_snapshot_builder(&mut self) -> Self::SnapshotBuilder {
        self.clone()
    }

    async fn begin_receiving_snapshot(
        &mut self,
    ) -> Result<Box<Cursor<Vec<u8>>>, StorageError<NodeId>> {
        Ok(Box::new(Cursor::new(Vec::new())))
    }

    async fn install_snapshot(
        &mut self,
        meta: &SnapshotMeta,
        snapshot: Box<Cursor<Vec<u8>>>,
    ) -> Result<(), StorageError<NodeId>> {
        let mut st = self.inner.lock().unwrap();
        if let Some(cfg) = st.native_cfg.clone() {
            // Native MVCC-root mode: accept ONLY exact NativeCheckpoint descriptors matching
            // OpenRaft's SnapshotMeta (full LogId: term, leader_id, index; cluster; membership).
            // NEVER silently substitute a newer root under an older SnapshotMeta.
            let raw = snapshot.get_ref();
            let ckpt: NativeCheckpoint = serde_json::from_slice(raw).map_err(io_err)?;
            let want_log_id = meta
                .last_log_id
                .ok_or_else(|| io_err("install_snapshot missing meta.last_log_id"))?;
            if ckpt.cluster != cfg.prefix
                || ckpt.applied_index != want_log_id.index
                || ckpt.applied_term != want_log_id.leader_id.term
                || ckpt.leader_id != want_log_id.leader_id.node_id
                || ckpt.membership != meta.last_membership
            {
                let msg = format!(
                    "install_snapshot descriptor/meta mismatch: desc=({}, {}, {}, {}) vs meta=({}, {}, {}, {})",
                    ckpt.cluster,
                    ckpt.applied_term,
                    ckpt.leader_id,
                    ckpt.applied_index,
                    cfg.prefix,
                    want_log_id.leader_id.term,
                    want_log_id.leader_id.node_id,
                    want_log_id.index
                );
                eprintln!("FATAL install_snapshot node={}: {msg}", cfg.own_id);
                return Err(io_err(msg));
            }
            let mut eng = NativeMvccEngine::open_follower_from_snapshot(
                &cfg.prefix,
                cfg.endpoint.clone(),
                &cfg.cache_dir,
                &ckpt.snap_name,
            )
            .map_err(|e| {
                eprintln!("FATAL install_snapshot open node={} snap={}: {e}", cfg.own_id, ckpt.snap_name);
                io_err(e)
            })?;
            eng.verify_checkpoint_identity(&ckpt).map_err(|e| {
                eprintln!("FATAL install_snapshot verify node={} snap={}: {e}", cfg.own_id, ckpt.snap_name);
                io_err(e)
            })?;
            let m = eng.metrics.snapshot();
            eprintln!(
                "native snapshot installed node={} snap={} desc_bytes={} applied={} shared_puts={} shared_gets={}",
                cfg.own_id,
                ckpt.snap_name,
                raw.len(),
                ckpt.applied_index,
                m.shared_puts + m.shared_cas_puts,
                m.shared_gets
            );
            st.native_engine = Some(eng);
            st.last_applied = meta.last_log_id;
            st.last_membership = meta.last_membership.clone();
            st.last_checkpoint = Some(ckpt.clone());
            let file_img = NativeSnapshotFile {
                last_applied: st.last_applied,
                last_membership: st.last_membership.clone(),
                checkpoint: Some(ckpt),
            };
            let bytes = serde_json::to_vec(&file_img).map_err(io_err)?;
            crate::storage::atomic_write(&st.dir.join("snapshot.json"), &bytes).map_err(io_err)?;
            let _ = cfg.log_store.flush_deferred_purge();
            return Ok(());
        }

        let img: SnapshotImage = serde_json::from_slice(snapshot.get_ref()).map_err(io_err)?;
        st.reset().map_err(io_err)?;
        for rec in img.history {
            st.apply_record(rec).map_err(io_err)?;
        }
        st.last_applied = meta.last_log_id;
        st.last_membership = meta.last_membership.clone();
        let persisted = SnapshotImage {
            last_applied: st.last_applied,
            last_membership: st.last_membership.clone(),
            history: st.history.clone(),
        };
        let bytes = serde_json::to_vec(&persisted).map_err(io_err)?;
        crate::storage::atomic_write(&st.dir.join("snapshot.json"), &bytes).map_err(io_err)?;
        Ok(())
    }

    async fn get_current_snapshot(&mut self) -> Result<Option<Snapshot>, StorageError<NodeId>> {
        let st = self.inner.lock().unwrap();
        if st.last_applied.is_none() {
            return Ok(None);
        }
        if st.native_cfg.is_some() {
            let Some(ckpt) = st.last_checkpoint.clone() else {
                return Ok(None);
            };
            let bytes = serde_json::to_vec(&ckpt).map_err(io_err)?;
            return Ok(Some(Snapshot {
                meta: SnapshotMeta {
                    last_log_id: Some(LogId::new(
                        openraft::CommittedLeaderId::new(ckpt.applied_term, ckpt.leader_id),
                        ckpt.applied_index,
                    )),
                    last_membership: ckpt.membership,
                    snapshot_id: format!("native-{}", ckpt.applied_index),
                },
                snapshot: Box::new(Cursor::new(bytes)),
            }));
        }
        let img = SnapshotImage {
            last_applied: st.last_applied,
            last_membership: st.last_membership.clone(),
            history: st.history.clone(),
        };
        let bytes = serde_json::to_vec(&img).map_err(io_err)?;
        Ok(Some(Snapshot {
            meta: SnapshotMeta {
                last_log_id: st.last_applied,
                last_membership: st.last_membership.clone(),
                snapshot_id: format!("current-{}", st.last_applied.map(|l| l.index).unwrap_or(0)),
            },
            snapshot: Box::new(Cursor::new(bytes)),
        }))
    }
}
