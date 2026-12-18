use crate::types::{Entry, LogId, NodeId, TypeConfig, Vote};
use anyhow::{Context, Result, bail};
use openraft::storage::{LogFlushed, LogState, RaftLogReader, RaftLogStorage};
use openraft::{EntryPayload, ErrorSubject, ErrorVerb, StorageError, StorageIOError};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::ops::RangeBounds;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// Atomically write `data` to `path` via temp file + fsync + rename + dir fsync.
pub fn atomic_write(path: &Path, data: &[u8]) -> Result<()> {
    let dir = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("missing parent dir"))?;
    let nonce: u64 = rand::random();
    let tmp = dir.join(format!(".tmp-{nonce:016x}"));
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    sync_dir(dir)?;
    Ok(())
}

/// Create-only atomic file write (fails with `ErrorKind::AlreadyExists` if `path` exists).
pub fn atomic_create(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let dir = path
        .parent()
        .ok_or_else(|| std::io::Error::other("missing parent"))?;
    let nonce: u64 = rand::random();
    let tmp = dir.join(format!(".stage-{nonce:016x}"));
    let write_res = (|| -> std::io::Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    let link_res = fs::hard_link(&tmp, path);
    let _ = fs::remove_file(&tmp);
    link_res?;
    sync_dir(dir)
}

pub fn sync_dir(dir: &Path) -> std::io::Result<()> {
    let d = File::open(dir)?;
    d.sync_all()
}

/// Exclusive non-blocking OS flock guard preventing concurrent volume ownership.
pub(crate) struct VolumeLock {
    _file: File,
}

impl VolumeLock {
    pub fn acquire(dir: &Path) -> Result<Self> {
        let path = dir.join("raft.lock");
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .with_context(|| format!("open lock {}", path.display()))?;
        let rc = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc != 0 {
            bail!("volume already open by another handle: {}", dir.display());
        }
        Ok(Self { _file: f })
    }
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct MetaFile {
    last_purged: Option<LogId>,
    committed: Option<LogId>,
}

struct StoreInner {
    dir: PathBuf,
    vote: Option<Vote>,
    meta: MetaFile,
    logs: BTreeMap<u64, Entry>,
    fault_marker: Option<PathBuf>,
    /// Deferred logical purge watermark when `purge(log_id)` arrives before `snapshot.json`
    /// has durably landed on disk. Never blocks `RaftCore` and never drops WAL entries
    /// until `snapshot.json` covers `>= pending_purge.index`.
    pending_purge: Option<LogId>,
}

impl StoreInner {
    fn wal_path(&self) -> PathBuf {
        self.dir.join("raft.wal")
    }

    fn vote_path(&self) -> PathBuf {
        self.dir.join("vote.json")
    }

    fn meta_path(&self) -> PathBuf {
        self.dir.join("meta.json")
    }

    fn persist_meta(&self) -> Result<()> {
        let bytes = serde_json::to_vec(&self.meta)?;
        atomic_write(&self.meta_path(), &bytes)
    }

    fn rewrite_wal(&self) -> Result<()> {
        let mut buf = Vec::new();
        for entry in self.logs.values() {
            serde_json::to_writer(&mut buf, entry)?;
            buf.push(b'\n');
        }
        atomic_write(&self.wal_path(), &buf)
    }

    fn append_wal(&self, entries: &[Entry]) -> Result<()> {
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.wal_path())?;
        for entry in entries {
            let line = serde_json::to_string(entry)?;
            writeln!(f, "{line}")?;
        }
        f.sync_all()?;
        Ok(())
    }
}

#[derive(Clone)]
pub(crate) struct DurableLogStore {
    inner: Arc<Mutex<StoreInner>>,
}

impl DurableLogStore {
    pub fn open(dir: PathBuf, fault_marker: Option<PathBuf>) -> Result<(Self, VolumeLock, bool)> {
        fs::create_dir_all(&dir)?;
        let lock = VolumeLock::acquire(&dir)?;

        let vote_path = dir.join("vote.json");
        let vote: Option<Vote> = if vote_path.exists() {
            let b = fs::read(&vote_path)?;
            Some(serde_json::from_slice(&b)?)
        } else {
            None
        };

        let meta_path = dir.join("meta.json");
        let meta: MetaFile = if meta_path.exists() {
            let b = fs::read(&meta_path)?;
            serde_json::from_slice(&b)?
        } else {
            MetaFile::default()
        };

        let mut logs = BTreeMap::new();
        let purged_idx = meta.last_purged.map(|l| l.index);
        let wal_path = dir.join("raft.wal");
        if wal_path.exists() {
            let raw = fs::read(&wal_path)?;
            let mut offset = 0usize;
            let mut valid_len = 0usize;
            let mut truncated_tail = false;
            while offset < raw.len() {
                let slice = &raw[offset..];
                let (line_bytes, next_offset, has_newline) = match slice.iter().position(|&b| b == b'\n') {
                    Some(pos) => (&slice[..pos], offset + pos + 1, true),
                    None => (slice, raw.len(), false),
                };
                if !has_newline {
                    // Without the `\n` frame terminator, the final record never completed
                    // writing (even if its prefix happens to be valid JSON). Truncate back
                    // to the last complete `\n`-terminated record so a subsequent append
                    // can never concatenate onto an unterminated line.
                    truncated_tail = true;
                    break;
                }
                let line_str = std::str::from_utf8(line_bytes);
                let parsed = match line_str {
                    Ok(s) if s.trim().is_empty() => Ok(None),
                    Ok(s) => serde_json::from_str::<Entry>(s).map(Some),
                    Err(e) => Err(serde_json::Error::io(std::io::Error::other(e.to_string()))),
                };
                match parsed {
                    Ok(Some(e)) => {
                        if purged_idx.is_none_or(|p| e.log_id.index > p) {
                            logs.insert(e.log_id.index, e);
                        }
                        valid_len = next_offset;
                        offset = next_offset;
                    }
                    Ok(None) => {
                        valid_len = next_offset;
                        offset = next_offset;
                    }
                    Err(err) => {
                        // A newline-terminated record that fails to parse may be a previously
                        // synced entry whose local meta.committed lagged quorum commit:
                        // always fail closed rather than silently discarding it.
                        bail!("corrupt newline-terminated WAL record at byte {offset}: {err}");
                    }
                }
            }
            if truncated_tail {
                let last_idx = logs
                    .keys()
                    .next_back()
                    .copied()
                    .or(purged_idx)
                    .unwrap_or(0);
                if let Some(committed) = meta.committed {
                    if last_idx < committed.index {
                        bail!(
                            "WAL tail truncation below committed index: last={last_idx} < committed={}",
                            committed.index
                        );
                    }
                }
                let f = OpenOptions::new().write(true).open(&wal_path)?;
                f.set_len(valid_len as u64)?;
                f.sync_all()?;
                sync_dir(&dir)?;
            }
        }

        let has_existing = vote.is_some() || !logs.is_empty() || meta.last_purged.is_some();
        let inner = StoreInner {
            dir,
            vote,
            meta,
            logs,
            fault_marker,
            pending_purge: None,
        };
        Ok((
            Self {
                inner: Arc::new(Mutex::new(inner)),
            },
            lock,
            has_existing,
        ))
    }

    pub fn last_purged_index(&self) -> u64 {
        self.inner
            .lock()
            .unwrap()
            .meta
            .last_purged
            .map(|l| l.index)
            .unwrap_or(0)
    }

    pub fn entries_in_range(&self, start_incl: u64, end_incl: u64) -> Vec<Entry> {
        let st = self.inner.lock().unwrap();
        st.logs
            .range(start_incl..=end_incl)
            .map(|(_, v)| v.clone())
            .collect()
    }

    /// Physically advance `meta.json` (`last_purged`) and compact `raft.wal` if a deferred
    /// logical purge is pending and `snapshot.json` on disk now durably covers it.
    pub fn flush_deferred_purge(&self) -> Result<bool> {
        let mut st = self.inner.lock().unwrap();
        let Some(target) = st.pending_purge else {
            return Ok(false);
        };
        if !Self::snapshot_covers(&st.dir, target.index) {
            return Ok(false);
        }
        st.meta.last_purged = Some(target);
        st.persist_meta()?;
        let remaining = st.logs.split_off(&(target.index + 1));
        st.logs = remaining;
        st.rewrite_wal()?;
        st.pending_purge = None;
        Ok(true)
    }

    fn snapshot_covers(dir: &Path, index: u64) -> bool {
        #[derive(Deserialize)]
        struct SnapHeader {
            last_applied: Option<LogId>,
        }
        fs::read(dir.join("snapshot.json"))
            .ok()
            .and_then(|b| serde_json::from_slice::<SnapHeader>(&b).ok())
            .and_then(|h| h.last_applied)
            .is_some_and(|l| l.index >= index)
    }

    #[allow(dead_code)]
    pub fn last_log_index(&self) -> u64 {
        let st = self.inner.lock().unwrap();
        st.logs
            .keys()
            .next_back()
            .copied()
            .or_else(|| st.meta.last_purged.map(|l| l.index))
            .unwrap_or(0)
    }
}

fn store_io_err(subject: ErrorSubject<NodeId>, verb: ErrorVerb, e: impl std::fmt::Display) -> StorageError<NodeId> {
    StorageError::IO {
        source: StorageIOError::new(subject, verb, openraft::AnyError::error(e.to_string())),
    }
}

impl RaftLogReader<TypeConfig> for DurableLogStore {
    async fn try_get_log_entries<RB: RangeBounds<u64> + Clone + std::fmt::Debug + openraft::OptionalSend>(
        &mut self,
        range: RB,
    ) -> Result<Vec<Entry>, StorageError<NodeId>> {
        let st = self.inner.lock().unwrap();
        Ok(st.logs.range(range).map(|(_, v)| v.clone()).collect())
    }
}

impl RaftLogStorage<TypeConfig> for DurableLogStore {
    type LogReader = Self;

    async fn get_log_state(&mut self) -> Result<LogState<TypeConfig>, StorageError<NodeId>> {
        let st = self.inner.lock().unwrap();
        let last_log_id = st
            .logs
            .values()
            .next_back()
            .map(|e| e.log_id)
            .or(st.meta.last_purged);
        Ok(LogState {
            last_purged_log_id: st.meta.last_purged,
            last_log_id,
        })
    }

    async fn get_log_reader(&mut self) -> Self::LogReader {
        self.clone()
    }

    async fn save_vote(&mut self, vote: &Vote) -> Result<(), StorageError<NodeId>> {
        let mut st = self.inner.lock().unwrap();
        let bytes = serde_json::to_vec(vote)
            .map_err(|e| store_io_err(ErrorSubject::Vote, ErrorVerb::Write, e))?;
        atomic_write(&st.vote_path(), &bytes)
            .map_err(|e| store_io_err(ErrorSubject::Vote, ErrorVerb::Write, e))?;
        st.vote = Some(*vote);
        Ok(())
    }

    async fn read_vote(&mut self) -> Result<Option<Vote>, StorageError<NodeId>> {
        let st = self.inner.lock().unwrap();
        Ok(st.vote)
    }

    async fn save_committed(&mut self, committed: Option<LogId>) -> Result<(), StorageError<NodeId>> {
        let mut st = self.inner.lock().unwrap();
        st.meta.committed = committed;
        st.persist_meta()
            .map_err(|e| store_io_err(ErrorSubject::Logs, ErrorVerb::Write, e))?;
        Ok(())
    }

    async fn read_committed(&mut self) -> Result<Option<LogId>, StorageError<NodeId>> {
        let st = self.inner.lock().unwrap();
        Ok(st.meta.committed)
    }

    async fn append<I>(&mut self, entries: I, callback: LogFlushed<TypeConfig>) -> Result<(), StorageError<NodeId>>
    where
        I: IntoIterator<Item = Entry> + openraft::OptionalSend,
        I::IntoIter: openraft::OptionalSend,
    {
        let batch: Vec<Entry> = entries.into_iter().collect();
        let mut st = self.inner.lock().unwrap();
        let mut has_membership = false;
        let mut need_rewrite = false;
        for entry in &batch {
            if matches!(entry.payload, EntryPayload::Membership(_)) {
                has_membership = true;
            }
            if st.logs.contains_key(&entry.log_id.index) {
                need_rewrite = true;
            }
            st.logs.insert(entry.log_id.index, entry.clone());
        }
        let res = if need_rewrite {
            st.rewrite_wal()
        } else {
            st.append_wal(&batch)
        };
        if let Err(e) = res {
            let io_e = std::io::Error::other(e.to_string());
            callback.log_io_completed(Err(io_e));
            return Err(store_io_err(ErrorSubject::Logs, ErrorVerb::Write, e));
        }
        if has_membership {
            if let Some(marker) = &st.fault_marker {
                if fs::remove_file(marker).is_ok() {
                    eprintln!("jepsen: exiting after durable configuration persistence");
                    std::process::exit(86);
                }
            }
        }
        callback.log_io_completed(Ok(()));
        Ok(())
    }

    async fn truncate(&mut self, log_id: LogId) -> Result<(), StorageError<NodeId>> {
        let mut st = self.inner.lock().unwrap();
        st.logs.split_off(&log_id.index);
        st.rewrite_wal()
            .map_err(|e| store_io_err(ErrorSubject::Logs, ErrorVerb::Write, e))?;
        Ok(())
    }

    async fn purge(&mut self, log_id: LogId) -> Result<(), StorageError<NodeId>> {
        // Non-blocking deferred physical GC:
        // OpenRaft dispatches Command::PurgeLog (RaftCore) concurrently with InstallFullSnapshot
        // (SM worker). If durable snapshot.json does not yet cover `log_id.index`, record
        // `pending_purge` and return Ok(()) WITHOUT blocking RaftCore and WITHOUT dropping WAL
        // entries. Physical meta.json + WAL compaction executes only after snapshot.json lands.
        let mut st = self.inner.lock().unwrap();
        if !Self::snapshot_covers(&st.dir, log_id.index) {
            if st
                .pending_purge
                .is_none_or(|prev| log_id.index > prev.index)
            {
                st.pending_purge = Some(log_id);
            }
            return Ok(());
        }
        st.meta.last_purged = Some(log_id);
        st.pending_purge = None;
        // Persist last_purged in meta.json BEFORE rewriting raft.wal so a crash
        // between the two leaves extra old entries (ignored on open) rather than a log hole.
        st.persist_meta()
            .map_err(|e| store_io_err(ErrorSubject::Logs, ErrorVerb::Write, e))?;
        let remaining = st.logs.split_off(&(log_id.index + 1));
        st.logs = remaining;
        st.rewrite_wal()
            .map_err(|e| store_io_err(ErrorSubject::Logs, ErrorVerb::Write, e))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Command;
    use openraft::{CommittedLeaderId, EntryPayload, LeaderId};

    fn entry(idx: u64, term: u64) -> Entry {
        Entry {
            log_id: LogId::new(CommittedLeaderId::new(term, 1), idx),
            payload: EntryPayload::Normal(Command {
                id: format!("cmd-{idx}"),
                ops: vec![],
            }),
        }
    }

    #[tokio::test]
    async fn test_wal_torn_tail_and_mid_corruption_and_purge_order() {
        let n: u64 = rand::random();
        let dir = std::env::temp_dir().join(format!("mvcc-wal-test-{n:016x}"));
        fs::create_dir_all(&dir).unwrap();

        // 1. Write 3 entries (0, 1, 2), commit up to 1, save vote atomically.
        {
            let (mut store, _lock, has) = DurableLogStore::open(dir.clone(), None).unwrap();
            assert!(!has);
            let v = Vote::new_committed(2, 1);
            store.save_vote(&v).await.unwrap();
            assert_eq!(store.read_vote().await.unwrap(), Some(v));

            let mut f = OpenOptions::new().create(true).append(true).open(dir.join("raft.wal")).unwrap();
            for i in 0..=2 {
                writeln!(f, "{}", serde_json::to_string(&entry(i, 2)).unwrap()).unwrap();
            }
            f.sync_all().unwrap();
            store
                .save_committed(Some(LogId::new(CommittedLeaderId::new(2, 1), 1)))
                .await
                .unwrap();
        }

        // 2. Append a torn/incomplete trailing line (simulating crash before sync_all).
        {
            let mut f = OpenOptions::new().append(true).open(dir.join("raft.wal")).unwrap();
            f.write_all(b"{\"log_id\":{\"leader_id\":{\"term\":2").unwrap();
            f.sync_all().unwrap();
        }
        // Reopen must cleanly truncate the torn tail and preserve entries 0..=2 + vote.
        {
            let (mut store, _lock, has) = DurableLogStore::open(dir.clone(), None).unwrap();
            assert!(has);
            assert_eq!(store.read_vote().await.unwrap(), Some(Vote::new_committed(2, 1)));
            let got = store.try_get_log_entries(0..=5).await.unwrap();
            assert_eq!(got.len(), 3);
        }

        // 3. Crash between persist_meta(last_purged=1) and rewrite_wal: raft.wal still has 0..=2.
        {
            let meta = MetaFile {
                last_purged: Some(LogId::new(CommittedLeaderId::new(2, 1), 1)),
                committed: Some(LogId::new(CommittedLeaderId::new(2, 1), 1)),
            };
            atomic_write(&dir.join("meta.json"), &serde_json::to_vec(&meta).unwrap()).unwrap();
            let (mut store, _lock, _) = DurableLogStore::open(dir.clone(), None).unwrap();
            let state = store.get_log_state().await.unwrap();
            assert_eq!(state.last_purged_log_id.unwrap().index, 1);
            let got = store.try_get_log_entries(0..=5).await.unwrap();
            assert_eq!(got.len(), 1);
            assert_eq!(got[0].log_id.index, 2);
        }

        // 4. Corrupt a middle line (followed by a valid entry): must FAIL CLOSED.
        {
            let mut f = OpenOptions::new().write(true).truncate(true).open(dir.join("raft.wal")).unwrap();
            writeln!(f, "corrupt-middle-line").unwrap();
            writeln!(f, "{}", serde_json::to_string(&entry(2, 2)).unwrap()).unwrap();
            f.sync_all().unwrap();
            assert!(DurableLogStore::open(dir.clone(), None).is_err());
        }

        // 5. Truncate WAL below committed index (1): must FAIL CLOSED.
        {
            let meta = MetaFile {
                last_purged: None,
                committed: Some(LogId::new(CommittedLeaderId::new(2, 1), 2)),
            };
            atomic_write(&dir.join("meta.json"), &serde_json::to_vec(&meta).unwrap()).unwrap();
            let mut f = OpenOptions::new().write(true).truncate(true).open(dir.join("raft.wal")).unwrap();
            writeln!(f, "{}", serde_json::to_string(&entry(0, 2)).unwrap()).unwrap();
            f.write_all(b"{\"torn").unwrap();
            f.sync_all().unwrap();
            assert!(DurableLogStore::open(dir.clone(), None).is_err());
        }

        // 6. Corrupt newline-terminated final record (even when local meta.committed lags):
        // must FAIL CLOSED rather than silently discarding a previously synced entry.
        {
            let meta = MetaFile {
                last_purged: None,
                committed: Some(LogId::new(CommittedLeaderId::new(2, 1), 0)),
            };
            atomic_write(&dir.join("meta.json"), &serde_json::to_vec(&meta).unwrap()).unwrap();
            let mut f = OpenOptions::new().write(true).truncate(true).open(dir.join("raft.wal")).unwrap();
            writeln!(f, "{}", serde_json::to_string(&entry(0, 2)).unwrap()).unwrap();
            writeln!(f, "{{\"corrupt_synced_record\":true").unwrap(); // has trailing '\n'!
            f.sync_all().unwrap();
            assert!(DurableLogStore::open(dir.clone(), None).is_err());
        }

        // 7. Valid JSON missing final '\n' at EOF followed by append:
        // must truncate the unterminated tail on open so subsequent appends never concatenate.
        {
            let meta = MetaFile {
                last_purged: None,
                committed: Some(LogId::new(CommittedLeaderId::new(2, 1), 0)),
            };
            atomic_write(&dir.join("meta.json"), &serde_json::to_vec(&meta).unwrap()).unwrap();
            let mut f = OpenOptions::new().write(true).truncate(true).open(dir.join("raft.wal")).unwrap();
            writeln!(f, "{}", serde_json::to_string(&entry(0, 2)).unwrap()).unwrap();
            f.write_all(serde_json::to_string(&entry(1, 2)).unwrap().as_bytes()).unwrap(); // NO '\n'!
            f.sync_all().unwrap();

            {
                let (mut store, _lock, _) = DurableLogStore::open(dir.clone(), None).unwrap();
                let got = store.try_get_log_entries(0..=5).await.unwrap();
                assert_eq!(got.len(), 1);
                assert_eq!(got[0].log_id.index, 0);
                // Append entry 1 properly and verify reopen succeeds cleanly.
                store.inner.lock().unwrap().append_wal(&[entry(1, 2)]).unwrap();
            }
            let (mut store, _lock, _) = DurableLogStore::open(dir.clone(), None).unwrap();
            let got = store.try_get_log_entries(0..=5).await.unwrap();
            assert_eq!(got.len(), 2);
            assert_eq!(got[1].log_id.index, 1);
        }

        // 8. Deferred physical GC: purge() without a durable snapshot.json covering log_id.index
        // must NOT advance meta.json or drop WAL entries (non-blocking), and must physically compact
        // only after snapshot.json durably lands.
        {
            let _ = fs::remove_file(dir.join("snapshot.json"));
            let (mut store, _lock, _) = DurableLogStore::open(dir.clone(), None).unwrap();
            let target = LogId::new(CommittedLeaderId::new(2, 1), 1);
            // Missing snapshot.json -> deferred (non-blocking), WAL & meta untouched
            store.purge(target).await.unwrap();
            assert_eq!(store.get_log_state().await.unwrap().last_purged_log_id, None);
            assert_eq!(store.try_get_log_entries(0..=5).await.unwrap().len(), 2);
            assert!(!store.flush_deferred_purge().unwrap());

            // Stale snapshot.json (covers only 0 < 1) -> still deferred, WAL untouched
            let stale_snap = serde_json::json!({
                "last_applied": LogId::new(CommittedLeaderId::new(2, 1), 0),
                "last_membership": openraft::StoredMembership::<NodeId, openraft::BasicNode>::default(),
                "history": []
            });
            atomic_write(&dir.join("snapshot.json"), &serde_json::to_vec(&stale_snap).unwrap()).unwrap();
            assert!(!store.flush_deferred_purge().unwrap());
            assert_eq!(store.get_log_state().await.unwrap().last_purged_log_id, None);

            // Durable snapshot.json covering 1 -> flush_deferred_purge compacts meta + WAL!
            let good_snap = serde_json::json!({
                "last_applied": target,
                "last_membership": openraft::StoredMembership::<NodeId, openraft::BasicNode>::default(),
                "history": []
            });
            atomic_write(&dir.join("snapshot.json"), &serde_json::to_vec(&good_snap).unwrap()).unwrap();
            assert!(store.flush_deferred_purge().unwrap());
            assert_eq!(store.get_log_state().await.unwrap().last_purged_log_id, Some(target));
            assert_eq!(store.try_get_log_entries(0..=5).await.unwrap().len(), 0);
        }

        let _ = LeaderId::new(1, 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn test_deferred_purge_survives_aborted_install_and_restart() {
        let n: u64 = rand::random();
        let dir = std::env::temp_dir().join(format!("mvcc-defer-abort-{n:016x}"));
        fs::create_dir_all(&dir).unwrap();

        let target = LogId::new(CommittedLeaderId::new(2, 1), 1);
        {
            let mut f = OpenOptions::new().create(true).append(true).open(dir.join("raft.wal")).unwrap();
            writeln!(f, "{}", serde_json::to_string(&entry(0, 2)).unwrap()).unwrap();
            writeln!(f, "{}", serde_json::to_string(&entry(1, 2)).unwrap()).unwrap();
            f.sync_all().unwrap();
            let (mut store, _lock, _) = DurableLogStore::open(dir.clone(), None).unwrap();
            // Purge arrives while slow/aborted install_snapshot never writes snapshot.json:
            // returns immediately (zero blocking of RaftCore), WAL remains 100% intact.
            let t0 = std::time::Instant::now();
            store.purge(target).await.unwrap();
            assert!(t0.elapsed() < std::time::Duration::from_millis(50));
            assert_eq!(store.get_log_state().await.unwrap().last_purged_log_id, None);
            assert_eq!(store.try_get_log_entries(0..=5).await.unwrap().len(), 2);
        }
        // Crash & restart after aborted install -> WAL entries 0..=1 are still intact!
        let (mut reopened, _lock, _) = DurableLogStore::open(dir.clone(), None).unwrap();
        assert_eq!(reopened.get_log_state().await.unwrap().last_purged_log_id, None);
        assert_eq!(reopened.try_get_log_entries(0..=5).await.unwrap().len(), 2);
        let _ = fs::remove_dir_all(&dir);
    }
}
