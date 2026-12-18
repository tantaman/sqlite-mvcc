use crate::sqlite_ffi::SqliteProjection;
use crate::types::{Entry, LogId, NodeId, Record, Snapshot, SnapshotMeta, StoredMembership, TypeConfig};
use anyhow::Result;
use openraft::storage::{RaftSnapshotBuilder, RaftStateMachine};
use openraft::{EntryPayload, OptionalSend, StorageError, StorageIOError};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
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

pub(crate) struct InnerState {
    dir: PathBuf,
    db: SqliteProjection,
    pub last_applied: Option<LogId>,
    pub last_membership: StoredMembership,
    pub history: Vec<Record>,
    seen: HashMap<String, DedupResult>,
    snapshot_seq: u64,
}

impl InnerState {
    pub fn new(dir: PathBuf, page: u32) -> Result<Self> {
        let mut s = Self {
            db: SqliteProjection::new(dir.clone(), page)?,
            dir,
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

    pub fn close(&mut self) -> Result<()> {
        self.db.close()
    }

    pub fn reset(&mut self) -> Result<()> {
        self.db.reset()?;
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
        self.db.sql("BEGIN")?;
        let mut replies = Vec::with_capacity(r.cmd.ops.len());
        for op in &r.cmd.ops {
            let mut reply = "ok".to_string();
            let mut v = op.v;
            match op.f.as_str() {
                "list" => {
                    let rows = self
                        .db
                        .sql(&format!("SELECT v FROM items WHERE k={} ORDER BY id", op.k))?;
                    reply = serde_json::to_string(&rows)?;
                }
                "append" => {
                    self.db
                        .sql(&format!("INSERT INTO items(k,v) VALUES({},{})", op.k, v))?;
                }
                "read" | "cas" | "write" => {
                    if op.f != "write" {
                        let rows = self.db.sql(&format!("SELECT v FROM reg WHERE k={}", op.k))?;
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
                    self.db
                        .sql(&format!("INSERT OR REPLACE INTO reg VALUES({},{})", op.k, v))?;
                }
                "sql" => match self.db.sql_rows(&op.sql) {
                    Ok(rows) => reply = serde_json::to_string(&rows)?,
                    Err(e) => {
                        let _ = self.db.sql("ROLLBACK");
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
        self.db.sql("COMMIT")?;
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
        for entry in entries {
            st.last_applied = Some(entry.log_id);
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
        let img: SnapshotImage = serde_json::from_slice(snapshot.get_ref()).map_err(io_err)?;
        let mut st = self.inner.lock().unwrap();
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
