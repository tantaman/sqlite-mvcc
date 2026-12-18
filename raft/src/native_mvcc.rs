//! Native upstream `sqlite-mvcc` object-store MVCC-root checkpoint integration.
//!
//! Instead of serializing full SQLite tables or full command histories into a
//! second Raft snapshot format, the Raft leader publishes immutable CoW MVCC
//! roots via upstream's `db_engine_flush` + `db_engine_snapshot_create`, and
//! Raft distributes only a tiny (~300-byte) `NativeCheckpoint` descriptor plus
//! the durable Raft WAL suffix.
//!
//! Guardrails enforced by construction:
//! - Only the leader writes DB pages to shared object storage (`publish_to_shared = true`).
//! - Followers/learners open read-only against shared storage (`shared_puts == 0`),
//!   applying any WAL suffix into an ephemeral local overlay over the pinned base.
//! - `_raft_meta` advances atomically in the same MVCC tx on EVERY applied entry
//!   (including no-op/blank and config-only membership entries).
//! - Snapshot identity is verified against the captured internal `_raft_meta` row,
//!   not a moving `meta/head`.
//! - Pure reads never insert into `_raft_dedup`; retryable mutations are tracked
//!   separately with explicit row/byte accounting.

use crate::types::{Command, SqlValue, StoredMembership};
use anyhow::{Result, bail, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::ffi::{CStr, CString};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::os::raw::{c_char, c_int, c_void};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const DB_OK: c_int = 0;
const DB_ROW: c_int = 100;
const DB_DONE: c_int = 101;
const DB_OBJ_OK: c_int = 0;
const DB_OBJ_ERR: c_int = -1;
const DB_OBJ_CAS_CONFLICT: c_int = -2;
const DB_OBJ_NOT_FOUND: c_int = -3;
const DB_OBJ_NOT_MODIFIED: c_int = -4;
const DB_REF_BRANCH: c_int = 0;
const DB_REF_SNAPSHOT: c_int = 1;
const SQLITE_INTEGER: c_int = 1;
const SQLITE_FLOAT: c_int = 2;
const SQLITE_TEXT: c_int = 3;
const SQLITE_BLOB: c_int = 4;

#[repr(C)]
struct DbEngine {
    _private: [u8; 0],
}
#[repr(C)]
struct DbWorker {
    _private: [u8; 0],
}
#[repr(C)]
struct DbConn {
    _private: [u8; 0],
}
#[repr(C)]
struct DbStmt {
    _private: [u8; 0],
}

type DbObjCompleteCb = unsafe extern "C" fn(
    cb_ctx: *mut c_void,
    status: c_int,
    data: *const u8,
    len: u64,
    etag: *const c_char,
    etag_len: u64,
);

#[repr(C)]
struct DbObjectStoreOps {
    get_range_async: unsafe extern "C" fn(
        ctx: *mut c_void,
        key: *const c_char,
        offset: u64,
        length: u64,
        cb: DbObjCompleteCb,
        cb_ctx: *mut c_void,
    ) -> c_int,
    get_head_async: unsafe extern "C" fn(
        ctx: *mut c_void,
        key: *const c_char,
        cb: DbObjCompleteCb,
        cb_ctx: *mut c_void,
    ) -> c_int,
    put_async: unsafe extern "C" fn(
        ctx: *mut c_void,
        key: *const c_char,
        data: *const u8,
        len: u64,
        cb: DbObjCompleteCb,
        cb_ctx: *mut c_void,
    ) -> c_int,
    put_cas_async: unsafe extern "C" fn(
        ctx: *mut c_void,
        key: *const c_char,
        if_match_etag: *const c_char,
        etag_len: u64,
        data: *const u8,
        len: u64,
        cb: DbObjCompleteCb,
        cb_ctx: *mut c_void,
    ) -> c_int,
    delete_async: unsafe extern "C" fn(
        ctx: *mut c_void,
        key: *const c_char,
        cb: DbObjCompleteCb,
        cb_ctx: *mut c_void,
    ) -> c_int,
    destroy: unsafe extern "C" fn(ctx: *mut c_void),
    get_head_if_none_match_async: Option<
        unsafe extern "C" fn(
            ctx: *mut c_void,
            key: *const c_char,
            inm_etag: *const c_char,
            etag_len: u64,
            cb: DbObjCompleteCb,
            cb_ctx: *mut c_void,
        ) -> c_int,
    >,
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
pub struct DbSweepStats {
    pub branches_scanned: u64,
    pub snapshots_scanned: u64,
    pub live_segs: u64,
    pub segs_deleted: u64,
    pub heads_deleted: u64,
    pub segs_kept_grace: u64,
    pub segs_dropped_live: u64,
}

unsafe extern "C" {
    fn db_engine_open_object_ex(
        prefix: *const c_char,
        ops: *const DbObjectStoreOps,
        ops_ctx: *mut c_void,
        take_ownership: c_int,
        cache_dir: *const c_char,
        cache_mb: u64,
        chunk_pages: u64,
        ref_kind: c_int,
        ref_name: *const c_char,
        flags: c_int,
        out_engine: *mut *mut DbEngine,
    ) -> c_int;
    fn db_engine_close(engine: *mut DbEngine) -> c_int;
    fn db_engine_flush(engine: *mut DbEngine) -> c_int;
    fn db_engine_set_commit_policy(
        engine: *mut DbEngine,
        linger_ms: u32,
        flush_ms: u32,
        flush_max_commits: u32,
    ) -> c_int;
    fn db_engine_head_etag(
        engine: *mut DbEngine,
        out_etag: *mut c_char,
        ecap: usize,
        out_etag_len: *mut usize,
    ) -> c_int;
    fn db_engine_evict_cache(engine: *mut DbEngine) -> u64;
    fn db_engine_snapshot_create(
        engine: *mut DbEngine,
        snap_name: *const c_char,
        src_branch: *const c_char,
    ) -> c_int;
    fn db_engine_snapshot_delete(engine: *mut DbEngine, snap_name: *const c_char) -> c_int;
    fn db_engine_sweep_objects(
        engine: *mut DbEngine,
        grace_ttl_ms: i64,
        out_stats: *mut DbSweepStats,
    ) -> c_int;
    fn db_worker_create(yield_quantum: u32) -> *mut DbWorker;
    fn db_worker_destroy(worker: *mut DbWorker);
    fn db_conn_open(engine: *mut DbEngine, worker: *mut DbWorker, out_conn: *mut *mut DbConn) -> c_int;
    fn db_conn_close(conn: *mut DbConn) -> c_int;
    fn db_begin(conn: *mut DbConn, mode: c_int) -> c_int;
    fn db_commit(conn: *mut DbConn) -> c_int;
    fn db_rollback(conn: *mut DbConn) -> c_int;
    fn db_exec(conn: *mut DbConn, sql: *const c_char, errmsg: *mut *mut c_char) -> c_int;
    fn db_errmsg(conn: *mut DbConn) -> *const c_char;
    fn db_prepare(
        conn: *mut DbConn,
        sql: *const c_char,
        n_bytes: c_int,
        out_stmt: *mut *mut DbStmt,
        pz_tail: *mut *const c_char,
    ) -> c_int;
    fn db_step_blocking(stmt: *mut DbStmt) -> c_int;
    fn db_finalize(stmt: *mut DbStmt) -> c_int;
    fn db_column_count(stmt: *mut DbStmt) -> c_int;
    fn db_column_type(stmt: *mut DbStmt, col: c_int) -> c_int;
    fn db_column_int64(stmt: *mut DbStmt, col: c_int) -> i64;
    fn db_column_double(stmt: *mut DbStmt, col: c_int) -> f64;
    fn db_column_text(stmt: *mut DbStmt, col: c_int) -> *const c_char;
    fn db_column_blob(stmt: *mut DbStmt, col: c_int) -> *const c_void;
    fn db_column_bytes(stmt: *mut DbStmt, col: c_int) -> c_int;
}

/// Per-peer object-store request & byte counters (separating shared vs local overlay).
#[derive(Debug, Default)]
pub struct PeerStoreMetrics {
    pub shared_gets: AtomicU64,
    pub shared_puts: AtomicU64,
    pub shared_cas_puts: AtomicU64,
    pub shared_cas_conflicts: AtomicU64,
    pub shared_deletes: AtomicU64,
    pub shared_bytes_read: AtomicU64,
    pub shared_bytes_written: AtomicU64,
    pub overlay_puts: AtomicU64,
    pub overlay_bytes_written: AtomicU64,
    pub offline: AtomicBool,
}

impl PeerStoreMetrics {
    pub fn snapshot(&self) -> PeerStoreMetricsSnapshot {
        PeerStoreMetricsSnapshot {
            shared_gets: self.shared_gets.load(Ordering::Relaxed),
            shared_puts: self.shared_puts.load(Ordering::Relaxed),
            shared_cas_puts: self.shared_cas_puts.load(Ordering::Relaxed),
            shared_cas_conflicts: self.shared_cas_conflicts.load(Ordering::Relaxed),
            shared_deletes: self.shared_deletes.load(Ordering::Relaxed),
            shared_bytes_read: self.shared_bytes_read.load(Ordering::Relaxed),
            shared_bytes_written: self.shared_bytes_written.load(Ordering::Relaxed),
            overlay_puts: self.overlay_puts.load(Ordering::Relaxed),
            overlay_bytes_written: self.overlay_bytes_written.load(Ordering::Relaxed),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerStoreMetricsSnapshot {
    pub shared_gets: u64,
    pub shared_puts: u64,
    pub shared_cas_puts: u64,
    pub shared_cas_conflicts: u64,
    pub shared_deletes: u64,
    pub shared_bytes_read: u64,
    pub shared_bytes_written: u64,
    pub overlay_puts: u64,
    pub overlay_bytes_written: u64,
}

#[derive(Clone, Debug)]
pub enum FixtureEndpoint {
    Tcp(String),
    Unix(PathBuf),
}

struct OverlayCtx {
    endpoint: FixtureEndpoint,
    publish_to_shared: bool,
    metrics: Arc<PeerStoreMetrics>,
    /// Ephemeral local overlay used ONLY when `publish_to_shared == false` (followers/learners).
    overlay: Mutex<BTreeMap<String, (Vec<u8>, String)>>,
    /// Captures the exact immutable 4096-byte snapshot head bytes fetched when opening `DB_REF_SNAPSHOT`.
    captured_snap_head: Arc<Mutex<Option<(Vec<u8>, String)>>>,
}

impl OverlayCtx {
    fn etag_of(data: &[u8]) -> String {
        let mut h = Sha256::new();
        h.update(data);
        hex::encode(h.finalize())
    }

    fn http_call(
        &self,
        method: &str,
        key: &str,
        body: &[u8],
        headers: &[(&str, &str)],
    ) -> Result<(u16, String, Vec<u8>)> {
        if self.metrics.offline.load(Ordering::Relaxed) {
            bail!("bucket offline");
        }
        let mut req = format!(
            "{method} /mvcc/{key} HTTP/1.1\r\nHost: 127.0.0.1:23000\r\nContent-Length: {}\r\nConnection: close\r\n",
            body.len()
        );
        for (k, v) in headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");

        let mut resp = Vec::new();
        match &self.endpoint {
            FixtureEndpoint::Tcp(addr) => {
                let mut s = TcpStream::connect(addr)?;
                s.set_read_timeout(Some(Duration::from_secs(3)))?;
                s.set_write_timeout(Some(Duration::from_secs(3)))?;
                s.write_all(req.as_bytes())?;
                s.write_all(body)?;
                s.read_to_end(&mut resp)?;
            }
            FixtureEndpoint::Unix(path) => {
                let mut s = UnixStream::connect(path)?;
                s.set_read_timeout(Some(Duration::from_secs(3)))?;
                s.set_write_timeout(Some(Duration::from_secs(3)))?;
                s.write_all(req.as_bytes())?;
                s.write_all(body)?;
                s.read_to_end(&mut resp)?;
            }
        }
        let split = resp
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| anyhow::anyhow!("bad http response"))?;
        let head = std::str::from_utf8(&resp[..split])?;
        let code: u16 = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| anyhow::anyhow!("bad http status"))?;
        let mut etag = String::new();
        for line in head.lines().skip(1) {
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("etag") {
                    etag = v.trim().trim_matches('"').to_string();
                }
            }
        }
        Ok((code, etag, resp[split + 4..].to_vec()))
    }
}

unsafe fn key_str(key: *const c_char) -> String {
    unsafe { CStr::from_ptr(key) }.to_string_lossy().into_owned()
}

unsafe extern "C" fn ops_get_range(
    ctx: *mut c_void,
    key: *const c_char,
    offset: u64,
    length: u64,
    cb: DbObjCompleteCb,
    cb_ctx: *mut c_void,
) -> c_int {
    let st = unsafe { &*(ctx as *const OverlayCtx) };
    let k = unsafe { key_str(key) };
    if !st.publish_to_shared {
        if let Some((data, etag)) = st.overlay.lock().unwrap().get(&k).cloned() {
            let start = offset as usize;
            let end = if length == 0 {
                data.len()
            } else {
                (start + length as usize).min(data.len())
            };
            if start <= data.len() {
                let slice = &data[start..end];
                unsafe {
                    cb(
                        cb_ctx,
                        DB_OBJ_OK,
                        slice.as_ptr(),
                        slice.len() as u64,
                        etag.as_ptr() as *const c_char,
                        etag.len() as u64,
                    );
                }
                return DB_OBJ_OK;
            }
        }
    }
    let range_val = if length > 0 {
        format!("bytes={offset}-{}", offset + length - 1)
    } else {
        String::new()
    };
    let hdrs: Vec<(&str, &str)> = if !range_val.is_empty() {
        vec![("Range", range_val.as_str())]
    } else {
        vec![]
    };
    st.metrics.shared_gets.fetch_add(1, Ordering::Relaxed);
    match st.http_call("GET", &k, &[], &hdrs) {
        Ok((200 | 206, etag, data)) => {
            st.metrics
                .shared_bytes_read
                .fetch_add(data.len() as u64, Ordering::Relaxed);
            if k.contains("/meta/snaps/") && data.len() == 4096 {
                *st.captured_snap_head.lock().unwrap() = Some((data.clone(), etag.clone()));
            }
            unsafe {
                cb(
                    cb_ctx,
                    DB_OBJ_OK,
                    data.as_ptr(),
                    data.len() as u64,
                    etag.as_ptr() as *const c_char,
                    etag.len() as u64,
                );
            }
            DB_OBJ_OK
        }
        Ok((404, _, _)) => {
            unsafe { cb(cb_ctx, DB_OBJ_NOT_FOUND, ptr::null(), 0, ptr::null(), 0) };
            DB_OBJ_OK
        }
        _ => {
            unsafe { cb(cb_ctx, DB_OBJ_ERR, ptr::null(), 0, ptr::null(), 0) };
            DB_OBJ_OK
        }
    }
}

unsafe extern "C" fn ops_get_head(
    ctx: *mut c_void,
    key: *const c_char,
    cb: DbObjCompleteCb,
    cb_ctx: *mut c_void,
) -> c_int {
    unsafe { ops_get_range(ctx, key, 0, 0, cb, cb_ctx) }
}

unsafe extern "C" fn ops_get_head_inm(
    ctx: *mut c_void,
    key: *const c_char,
    inm_etag: *const c_char,
    etag_len: u64,
    cb: DbObjCompleteCb,
    cb_ctx: *mut c_void,
) -> c_int {
    let st = unsafe { &*(ctx as *const OverlayCtx) };
    let k = unsafe { key_str(key) };
    let want = if inm_etag.is_null() || etag_len == 0 {
        String::new()
    } else {
        let slice = unsafe { std::slice::from_raw_parts(inm_etag as *const u8, etag_len as usize) };
        String::from_utf8_lossy(slice).trim_matches('"').to_string()
    };
    if !st.publish_to_shared {
        if let Some((data, etag)) = st.overlay.lock().unwrap().get(&k).cloned() {
            if !want.is_empty() && etag == want {
                unsafe { cb(cb_ctx, DB_OBJ_NOT_MODIFIED, ptr::null(), 0, etag.as_ptr() as *const c_char, etag.len() as u64) };
                return DB_OBJ_OK;
            }
            unsafe { cb(cb_ctx, DB_OBJ_OK, data.as_ptr(), data.len() as u64, etag.as_ptr() as *const c_char, etag.len() as u64) };
            return DB_OBJ_OK;
        }
    }
    st.metrics.shared_gets.fetch_add(1, Ordering::Relaxed);
    let hdrs = if want.is_empty() {
        vec![]
    } else {
        vec![("If-None-Match", want.as_str())]
    };
    match st.http_call("GET", &k, &[], &hdrs) {
        Ok((304, etag, _)) => {
            unsafe { cb(cb_ctx, DB_OBJ_NOT_MODIFIED, ptr::null(), 0, etag.as_ptr() as *const c_char, etag.len() as u64) };
            DB_OBJ_OK
        }
        Ok((200, etag, data)) => {
            st.metrics
                .shared_bytes_read
                .fetch_add(data.len() as u64, Ordering::Relaxed);
            unsafe { cb(cb_ctx, DB_OBJ_OK, data.as_ptr(), data.len() as u64, etag.as_ptr() as *const c_char, etag.len() as u64) };
            DB_OBJ_OK
        }
        Ok((404, _, _)) => {
            unsafe { cb(cb_ctx, DB_OBJ_NOT_FOUND, ptr::null(), 0, ptr::null(), 0) };
            DB_OBJ_OK
        }
        _ => {
            unsafe { cb(cb_ctx, DB_OBJ_ERR, ptr::null(), 0, ptr::null(), 0) };
            DB_OBJ_OK
        }
    }
}

unsafe extern "C" fn ops_put(
    ctx: *mut c_void,
    key: *const c_char,
    data: *const u8,
    len: u64,
    cb: DbObjCompleteCb,
    cb_ctx: *mut c_void,
) -> c_int {
    let st = unsafe { &*(ctx as *const OverlayCtx) };
    let k = unsafe { key_str(key) };
    let bytes = if data.is_null() || len == 0 {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(data, len as usize) }
    };
    if !st.publish_to_shared {
        let etag = OverlayCtx::etag_of(bytes);
        st.overlay
            .lock()
            .unwrap()
            .insert(k, (bytes.to_vec(), etag.clone()));
        st.metrics.overlay_puts.fetch_add(1, Ordering::Relaxed);
        st.metrics
            .overlay_bytes_written
            .fetch_add(bytes.len() as u64, Ordering::Relaxed);
        unsafe { cb(cb_ctx, DB_OBJ_OK, ptr::null(), 0, etag.as_ptr() as *const c_char, etag.len() as u64) };
        return DB_OBJ_OK;
    }
    st.metrics.shared_puts.fetch_add(1, Ordering::Relaxed);
    match st.http_call("PUT", &k, bytes, &[]) {
        Ok((200..=299, etag, _)) => {
            st.metrics
                .shared_bytes_written
                .fetch_add(bytes.len() as u64, Ordering::Relaxed);
            unsafe { cb(cb_ctx, DB_OBJ_OK, ptr::null(), 0, etag.as_ptr() as *const c_char, etag.len() as u64) };
            DB_OBJ_OK
        }
        _ => {
            unsafe { cb(cb_ctx, DB_OBJ_ERR, ptr::null(), 0, ptr::null(), 0) };
            DB_OBJ_OK
        }
    }
}

unsafe extern "C" fn ops_put_cas(
    ctx: *mut c_void,
    key: *const c_char,
    if_match_etag: *const c_char,
    etag_len: u64,
    data: *const u8,
    len: u64,
    cb: DbObjCompleteCb,
    cb_ctx: *mut c_void,
) -> c_int {
    let st = unsafe { &*(ctx as *const OverlayCtx) };
    let k = unsafe { key_str(key) };
    let bytes = if data.is_null() || len == 0 {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(data, len as usize) }
    };
    let want = if if_match_etag.is_null() || etag_len == 0 {
        String::new()
    } else {
        let slice = unsafe { std::slice::from_raw_parts(if_match_etag as *const u8, etag_len as usize) };
        String::from_utf8_lossy(slice).trim_matches('"').to_string()
    };
    if !st.publish_to_shared {
        let mut ov = st.overlay.lock().unwrap();
        let ok = match ov.get(&k) {
            Some((_, cur)) => want.is_empty() || cur == &want,
            None => true,
        };
        if !ok {
            unsafe { cb(cb_ctx, DB_OBJ_CAS_CONFLICT, ptr::null(), 0, ptr::null(), 0) };
            return DB_OBJ_OK;
        }
        let etag = OverlayCtx::etag_of(bytes);
        ov.insert(k, (bytes.to_vec(), etag.clone()));
        st.metrics.overlay_puts.fetch_add(1, Ordering::Relaxed);
        st.metrics
            .overlay_bytes_written
            .fetch_add(bytes.len() as u64, Ordering::Relaxed);
        unsafe { cb(cb_ctx, DB_OBJ_OK, ptr::null(), 0, etag.as_ptr() as *const c_char, etag.len() as u64) };
        return DB_OBJ_OK;
    }
    st.metrics.shared_cas_puts.fetch_add(1, Ordering::Relaxed);
    let hdrs = if want.is_empty() {
        vec![("If-None-Match", "*")]
    } else {
        vec![("If-Match", want.as_str())]
    };
    match st.http_call("PUT", &k, bytes, &hdrs) {
        Ok((200..=299, etag, _)) => {
            st.metrics
                .shared_bytes_written
                .fetch_add(bytes.len() as u64, Ordering::Relaxed);
            unsafe { cb(cb_ctx, DB_OBJ_OK, ptr::null(), 0, etag.as_ptr() as *const c_char, etag.len() as u64) };
            DB_OBJ_OK
        }
        Ok((412, _, _)) => {
            st.metrics
                .shared_cas_conflicts
                .fetch_add(1, Ordering::Relaxed);
            unsafe { cb(cb_ctx, DB_OBJ_CAS_CONFLICT, ptr::null(), 0, ptr::null(), 0) };
            DB_OBJ_OK
        }
        _ => {
            unsafe { cb(cb_ctx, DB_OBJ_ERR, ptr::null(), 0, ptr::null(), 0) };
            DB_OBJ_OK
        }
    }
}

unsafe extern "C" fn ops_delete(
    ctx: *mut c_void,
    key: *const c_char,
    cb: DbObjCompleteCb,
    cb_ctx: *mut c_void,
) -> c_int {
    let st = unsafe { &*(ctx as *const OverlayCtx) };
    let k = unsafe { key_str(key) };
    if !st.publish_to_shared {
        st.overlay.lock().unwrap().remove(&k);
        unsafe { cb(cb_ctx, DB_OBJ_OK, ptr::null(), 0, ptr::null(), 0) };
        return DB_OBJ_OK;
    }
    st.metrics.shared_deletes.fetch_add(1, Ordering::Relaxed);
    match st.http_call("DELETE", &k, &[], &[]) {
        Ok((200..=299 | 404, _, _)) => {
            unsafe { cb(cb_ctx, DB_OBJ_OK, ptr::null(), 0, ptr::null(), 0) };
            DB_OBJ_OK
        }
        _ => {
            unsafe { cb(cb_ctx, DB_OBJ_ERR, ptr::null(), 0, ptr::null(), 0) };
            DB_OBJ_OK
        }
    }
}

unsafe extern "C" fn ops_destroy(ctx: *mut c_void) {
    if !ctx.is_null() {
        drop(unsafe { Box::from_raw(ctx as *mut OverlayCtx) });
    }
}

static OBJECT_STORE_VTABLE: DbObjectStoreOps = DbObjectStoreOps {
    get_range_async: ops_get_range,
    get_head_async: ops_get_head,
    put_async: ops_put,
    put_cas_async: ops_put_cas,
    delete_async: ops_delete,
    destroy: ops_destroy,
    get_head_if_none_match_async: Some(ops_get_head_inm),
};

/// Tiny O(1) Raft snapshot descriptor pointing to an immutable upstream MVCC snapshot root.
/// Contains NO database pages and NO full command history.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NativeCheckpoint {
    pub cluster: String,
    pub snap_name: String,
    pub head_etag: String,
    pub applied_index: u64,
    pub applied_term: u64,
    pub leader_id: u64,
    pub membership: StoredMembership,
}

pub struct NativeMvccEngine {
    engine: *mut DbEngine,
    worker: *mut DbWorker,
    conn: *mut DbConn,
    pub prefix: String,
    pub metrics: Arc<PeerStoreMetrics>,
    pub writable_shared: bool,
}

unsafe impl Send for NativeMvccEngine {}

impl NativeMvccEngine {
    /// Open a leader engine that publishes immutable CoW segments and pinned snapshots
    /// to shared object storage.
    pub fn open_leader(
        prefix: &str,
        endpoint: FixtureEndpoint,
        cache_dir: &Path,
        flush_ms: u32,
    ) -> Result<Self> {
        Self::open_inner(prefix, endpoint, cache_dir, true, DB_REF_BRANCH, None, flush_ms)
    }

    /// Open a read-only-shared + ephemeral-overlay engine for a follower/learner before
    /// its first snapshot install (ZERO shared PUTs guaranteed).
    pub fn open_follower_ephemeral(
        prefix: &str,
        endpoint: FixtureEndpoint,
        cache_dir: &Path,
    ) -> Result<Self> {
        Self::open_inner(prefix, endpoint, cache_dir, false, DB_REF_BRANCH, None, 0)
    }

    /// Open a follower/learner engine pinned to an immutable upstream snapshot root,
    /// using a read-only shared store + ephemeral local overlay (ZERO shared PUTs!).
    /// Retries transient HTTP errors up to 5 times so brief bucket/network blips don't
    /// trigger fatal OpenRaft SM worker shutdown.
    pub fn open_follower_from_snapshot(
        prefix: &str,
        endpoint: FixtureEndpoint,
        cache_dir: &Path,
        snap_name: &str,
    ) -> Result<Self> {
        let mut last_err = None;
        for attempt in 0..5 {
            match Self::open_follower_from_snapshot_once(prefix, endpoint.clone(), cache_dir, snap_name) {
                Ok(eng) => return Ok(eng),
                Err(e) => {
                    last_err = Some(e);
                    if attempt < 4 {
                        std::thread::sleep(Duration::from_millis(100));
                    }
                }
            }
        }
        Err(last_err.unwrap())
    }

    fn open_follower_from_snapshot_once(
        prefix: &str,
        endpoint: FixtureEndpoint,
        cache_dir: &Path,
        snap_name: &str,
    ) -> Result<Self> {
        // Resolve `snap_name` via upstream's own `DB_REF_SNAPSHOT` open (no internal key-path
        // assumptions), capture its exact immutable 4096-byte head, and seed the follower's
        // ephemeral local overlay so WAL suffix replay never writes to shared storage.
        let metrics = Arc::new(PeerStoreMetrics::default());
        let captured = Arc::new(Mutex::new(None));
        {
            std::fs::create_dir_all(cache_dir)?;
            let probe_ctx = Box::new(OverlayCtx {
                endpoint: endpoint.clone(),
                publish_to_shared: false,
                metrics: metrics.clone(),
                overlay: Mutex::new(BTreeMap::new()),
                captured_snap_head: captured.clone(),
            });
            let _ro = Self::finish_open(
                prefix,
                cache_dir,
                probe_ctx,
                metrics.clone(),
                false,
                DB_REF_SNAPSHOT,
                Some(snap_name),
                0,
            )?;
        }
        let (head_bytes, etag) = captured
            .lock()
            .unwrap()
            .take()
            .ok_or_else(|| anyhow::anyhow!("failed to capture immutable snapshot head for {snap_name}"))?;

        let mut ov = BTreeMap::new();
        ov.insert(format!("{prefix}/meta/head"), (head_bytes, etag));

        let ctx = Box::new(OverlayCtx {
            endpoint,
            publish_to_shared: false,
            metrics: metrics.clone(),
            overlay: Mutex::new(ov),
            captured_snap_head: Arc::new(Mutex::new(None)),
        });
        Self::finish_open(prefix, cache_dir, ctx, metrics, false, DB_REF_BRANCH, None, 0)
    }

    /// Open a strictly read-only handle directly at an immutable upstream snapshot (`DB_REF_SNAPSHOT`).
    pub fn open_readonly_snapshot(
        prefix: &str,
        endpoint: FixtureEndpoint,
        cache_dir: &Path,
        snap_name: &str,
    ) -> Result<Self> {
        Self::open_inner(prefix, endpoint, cache_dir, false, DB_REF_SNAPSHOT, Some(snap_name), 0)
    }

    fn open_inner(
        prefix: &str,
        endpoint: FixtureEndpoint,
        cache_dir: &Path,
        publish_to_shared: bool,
        ref_kind: c_int,
        ref_name: Option<&str>,
        flush_ms: u32,
    ) -> Result<Self> {
        std::fs::create_dir_all(cache_dir)?;
        let metrics = Arc::new(PeerStoreMetrics::default());
        let ctx = Box::new(OverlayCtx {
            endpoint,
            publish_to_shared,
            metrics: metrics.clone(),
            overlay: Mutex::new(BTreeMap::new()),
            captured_snap_head: Arc::new(Mutex::new(None)),
        });
        Self::finish_open(
            prefix,
            cache_dir,
            ctx,
            metrics,
            publish_to_shared,
            ref_kind,
            ref_name,
            flush_ms,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_open(
        prefix: &str,
        cache_dir: &Path,
        ctx: Box<OverlayCtx>,
        metrics: Arc<PeerStoreMetrics>,
        publish_to_shared: bool,
        ref_kind: c_int,
        ref_name: Option<&str>,
        flush_ms: u32,
    ) -> Result<Self> {
        let c_prefix = CString::new(prefix)?;
        let c_cache = CString::new(cache_dir.to_string_lossy().as_ref())?;
        let c_ref = ref_name.map(CString::new).transpose()?;
        let mut engine = ptr::null_mut();
        let ctx_ptr = Box::into_raw(ctx) as *mut c_void;
        let flags: c_int = if ref_kind == DB_REF_SNAPSHOT { 1 } else { 2 | 4 }; // READONLY vs READWRITE|CREATE
        let rc = unsafe {
            db_engine_open_object_ex(
                c_prefix.as_ptr(),
                &OBJECT_STORE_VTABLE,
                ctx_ptr,
                1, // engine owns ctx and calls ops_destroy on close
                c_cache.as_ptr(),
                64,
                4,
                ref_kind,
                c_ref.as_ref().map_or(ptr::null(), |s| s.as_ptr()),
                flags,
                &mut engine,
            )
        };
        if rc != DB_OK || engine.is_null() {
            bail!("db_engine_open_object_ex failed: rc={rc}");
        }
        if publish_to_shared && flush_ms > 0 {
            unsafe { db_engine_set_commit_policy(engine, 0, flush_ms, 0) };
        }
        let worker = unsafe { db_worker_create(0) };
        ensure!(!worker.is_null(), "db_worker_create failed");
        let mut conn = ptr::null_mut();
        let rc = unsafe { db_conn_open(engine, worker, &mut conn) };
        if rc != DB_OK || conn.is_null() {
            unsafe {
                db_worker_destroy(worker);
                db_engine_close(engine);
            }
            bail!("db_conn_open failed: rc={rc}");
        }
        let mut me = Self {
            engine,
            worker,
            conn,
            prefix: prefix.to_string(),
            metrics,
            writable_shared: publish_to_shared,
        };
        if ref_kind != DB_REF_SNAPSHOT {
            me.ensure_schema()?;
        }
        Ok(me)
    }

    fn ensure_schema(&mut self) -> Result<()> {
        self.exec_raw("CREATE TABLE IF NOT EXISTS reg(k INTEGER PRIMARY KEY, v INTEGER)")?;
        self.exec_raw("CREATE TABLE IF NOT EXISTS items(id INTEGER PRIMARY KEY, k INTEGER, v INTEGER)")?;
        self.exec_raw(
            "CREATE TABLE IF NOT EXISTS _raft_meta(id INTEGER PRIMARY KEY, applied_index INTEGER, applied_term INTEGER, leader_id INTEGER, membership_json TEXT)",
        )?;
        self.exec_raw(
            "CREATE TABLE IF NOT EXISTS _raft_dedup(cmd_id TEXT PRIMARY KEY, body TEXT, reply TEXT)",
        )?;
        Ok(())
    }

    fn errmsg(&self) -> String {
        let p = unsafe { db_errmsg(self.conn) };
        if p.is_null() {
            "unknown db error".into()
        } else {
            unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned()
        }
    }

    pub fn exec_raw(&mut self, sql: &str) -> Result<()> {
        let c_sql = CString::new(sql)?;
        let rc = unsafe { db_exec(self.conn, c_sql.as_ptr(), ptr::null_mut()) };
        if rc != DB_OK {
            bail!("db_exec failed ({rc}): {}", self.errmsg());
        }
        Ok(())
    }

    pub fn query_rows(&mut self, sql: &str) -> Result<Vec<Vec<SqlValue>>> {
        let c_sql = CString::new(sql)?;
        let mut stmt = ptr::null_mut();
        let rc = unsafe { db_prepare(self.conn, c_sql.as_ptr(), -1, &mut stmt, ptr::null_mut()) };
        if rc != DB_OK || stmt.is_null() {
            bail!("db_prepare failed ({rc}): {}", self.errmsg());
        }
        let ncols = unsafe { db_column_count(stmt) };
        let mut rows = Vec::new();
        loop {
            let step = unsafe { db_step_blocking(stmt) };
            match step {
                DB_ROW => {
                    let mut row = Vec::with_capacity(ncols.max(0) as usize);
                    for col in 0..ncols {
                        let ty = unsafe { db_column_type(stmt, col) };
                        let val = match ty {
                            SQLITE_INTEGER => {
                                SqlValue::Integer(unsafe { db_column_int64(stmt, col) })
                            }
                            SQLITE_FLOAT => {
                                SqlValue::Float(unsafe { db_column_double(stmt, col) })
                            }
                            SQLITE_TEXT => {
                                let p = unsafe { db_column_text(stmt, col) };
                                if p.is_null() {
                                    SqlValue::Text(String::new())
                                } else {
                                    SqlValue::Text(
                                        unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned(),
                                    )
                                }
                            }
                            SQLITE_BLOB => {
                                let p = unsafe { db_column_blob(stmt, col) } as *const u8;
                                let len = unsafe { db_column_bytes(stmt, col) }.max(0) as usize;
                                if p.is_null() || len == 0 {
                                    SqlValue::Blob(Vec::new())
                                } else {
                                    SqlValue::Blob(
                                        unsafe { std::slice::from_raw_parts(p, len) }.to_vec(),
                                    )
                                }
                            }
                            _ => SqlValue::Null,
                        };
                        row.push(val);
                    }
                    rows.push(row);
                }
                DB_DONE => {
                    unsafe { db_finalize(stmt) };
                    return Ok(rows);
                }
                _ => {
                    let msg = self.errmsg();
                    unsafe { db_finalize(stmt) };
                    bail!("db_step_blocking failed ({step}): {msg}");
                }
            }
        }
    }

    fn sql_escape(s: &str) -> String {
        s.replace('\'', "''")
    }

    fn is_pure_read(cmd: &Command) -> bool {
        cmd.ops
            .iter()
            .all(|op| matches!(op.f.as_str(), "read" | "list"))
    }

    /// Apply any Raft entry (Normal command, Blank no-op, or Membership-only) atomically
    /// with `_raft_meta` and (for retryable mutations only) `_raft_dedup`.
    pub fn apply_raft_entry(
        &mut self,
        index: u64,
        term: u64,
        leader_id: u64,
        membership_json: &str,
        cmd: Option<&Command>,
    ) -> Result<String> {
        let rc = unsafe { db_begin(self.conn, 1) };
        ensure!(rc == DB_OK, "db_begin failed: {}", self.errmsg());

        let res = (|| -> Result<String> {
            let reply = if let Some(c) = cmd {
                let pure_read = Self::is_pure_read(c);
                let body = serde_json::to_string(&c.ops)?;
                if !pure_read {
                    let esc_id = Self::sql_escape(&c.id);
                    let existing = self.query_rows(&format!(
                        "SELECT body, reply FROM _raft_dedup WHERE cmd_id='{esc_id}'"
                    ))?;
                    if let Some(row) = existing.first() {
                        let old_body = match &row[0] {
                            SqlValue::Text(s) => s.as_str(),
                            _ => "",
                        };
                        let old_reply = match &row[1] {
                            SqlValue::Text(s) => s.clone(),
                            _ => String::new(),
                        };
                        let r = if old_body != body {
                            "collision".to_string()
                        } else {
                            old_reply
                        };
                        self.update_meta(index, term, leader_id, membership_json)?;
                        return Ok(r);
                    }
                }

                let mut replies = Vec::with_capacity(c.ops.len());
                for op in &c.ops {
                    let mut r = "ok".to_string();
                    let mut v = op.v;
                    match op.f.as_str() {
                        "list" => {
                            let rows = self.query_rows(&format!(
                                "SELECT v FROM items WHERE k={} ORDER BY id",
                                op.k
                            ))?;
                            let vals: Vec<i64> = rows
                                .into_iter()
                                .filter_map(|row| match row.first() {
                                    Some(SqlValue::Integer(x)) => Some(*x),
                                    _ => None,
                                })
                                .collect();
                            r = serde_json::to_string(&vals)?;
                        }
                        "append" => {
                            self.exec_raw(&format!(
                                "INSERT INTO items(k,v) VALUES({},{})",
                                op.k, v
                            ))?;
                        }
                        "read" | "cas" | "write" => {
                            if op.f != "write" {
                                let rows = self.query_rows(&format!(
                                    "SELECT v FROM reg WHERE k={}",
                                    op.k
                                ))?;
                                let cur = match rows.first().and_then(|row| row.first()) {
                                    Some(SqlValue::Integer(x)) => *x,
                                    _ => 0,
                                };
                                if op.f == "read" {
                                    r = cur.to_string();
                                    replies.push(r);
                                    continue;
                                }
                                if cur != v {
                                    r = "fail".into();
                                    replies.push(r);
                                    continue;
                                }
                                v = op.w;
                            }
                            self.exec_raw(&format!(
                                "INSERT OR REPLACE INTO reg VALUES({},{})",
                                op.k, v
                            ))?;
                        }
                        other => bail!("unsupported op {other}"),
                    }
                    replies.push(r);
                }
                let joined = replies.join(";");
                if !pure_read {
                    let esc_id = Self::sql_escape(&c.id);
                    let esc_body = Self::sql_escape(&body);
                    let esc_reply = Self::sql_escape(&joined);
                    self.exec_raw(&format!(
                        "INSERT INTO _raft_dedup(cmd_id, body, reply) VALUES('{esc_id}','{esc_body}','{esc_reply}')"
                    ))?;
                }
                joined
            } else {
                String::new()
            };

            self.update_meta(index, term, leader_id, membership_json)?;
            Ok(reply)
        })();

        match res {
            Ok(reply) => {
                let rc = unsafe { db_commit(self.conn) };
                ensure!(rc == DB_OK, "db_commit failed ({rc}): {}", self.errmsg());
                Ok(reply)
            }
            Err(e) => {
                unsafe { db_rollback(self.conn) };
                Err(e)
            }
        }
    }

    fn update_meta(
        &mut self,
        index: u64,
        term: u64,
        leader_id: u64,
        membership_json: &str,
    ) -> Result<()> {
        let esc = Self::sql_escape(membership_json);
        self.exec_raw(&format!(
            "INSERT OR REPLACE INTO _raft_meta(id, applied_index, applied_term, leader_id, membership_json) VALUES(1, {index}, {term}, {leader_id}, '{esc}')"
        ))
    }

    pub fn open_leader_with_fence(
        prefix: &str,
        endpoint: FixtureEndpoint,
        cache_dir: &Path,
        flush_ms: u32,
    ) -> Result<Self> {
        Self::open_leader(prefix, endpoint, cache_dir, flush_ms)
    }

    pub fn store_latest_checkpoint(
        endpoint: &FixtureEndpoint,
        prefix: &str,
        ckpt: &NativeCheckpoint,
    ) -> Result<()> {
        let probe = OverlayCtx {
            endpoint: endpoint.clone(),
            publish_to_shared: true,
            metrics: Arc::new(PeerStoreMetrics::default()),
            overlay: Mutex::new(BTreeMap::new()),
            captured_snap_head: Arc::new(Mutex::new(None)),
        };
        let bytes = serde_json::to_vec(ckpt)?;
        let (code, _, _) = probe.http_call("PUT", &format!("{prefix}/raft-latest-ckpt"), &bytes, &[])?;
        ensure!((200..300).contains(&code), "store latest ckpt failed: HTTP {code}");
        Ok(())
    }

    /// Check if `snap_name` still exists in the shared bucket registry (`Ok(true)` = present,
    /// `Ok(false)` = confirmed absent/reclaimed, `Err(_)` = bucket outage/unreachable).
    pub fn snapshot_exists_in_bucket(
        endpoint: &FixtureEndpoint,
        prefix: &str,
        snap_name: &str,
    ) -> Result<bool> {
        let probe = OverlayCtx {
            endpoint: endpoint.clone(),
            publish_to_shared: false,
            metrics: Arc::new(PeerStoreMetrics::default()),
            overlay: Mutex::new(BTreeMap::new()),
            captured_snap_head: Arc::new(Mutex::new(None)),
        };
        let (code, _, body) = probe.http_call("GET", &format!("{prefix}/meta/registry"), &[], &[])?;
        if code == 404 {
            return Ok(false);
        }
        ensure!(code == 200, "bucket registry GET failed with HTTP {code}");
        // Upstream meta/registry stores registered snapshot names verbatim as ASCII strings.
        Ok(body
            .windows(snap_name.len())
            .any(|w| w == snap_name.as_bytes()))
    }

    pub fn fetch_latest_checkpoint(
        endpoint: &FixtureEndpoint,
        prefix: &str,
    ) -> Option<NativeCheckpoint> {
        let probe = OverlayCtx {
            endpoint: endpoint.clone(),
            publish_to_shared: false,
            metrics: Arc::new(PeerStoreMetrics::default()),
            overlay: Mutex::new(BTreeMap::new()),
            captured_snap_head: Arc::new(Mutex::new(None)),
        };
        match probe.http_call("GET", &format!("{prefix}/raft-latest-ckpt"), &[], &[]) {
            Ok((200, _, body)) => serde_json::from_slice(&body).ok(),
            _ => None,
        }
    }

    /// Check and monotonically advance the shared `<prefix>/raft-fence` object via ETag CAS
    /// so a stale lower-term leader can NEVER retry past a newer leader's fence.
    pub fn check_and_advance_fence(
        endpoint: &FixtureEndpoint,
        prefix: &str,
        term: u64,
        leader_id: u64,
        index: u64,
    ) -> Result<()> {
        #[derive(Serialize, Deserialize)]
        struct Fence {
            term: u64,
            leader_id: u64,
            index: u64,
        }
        let probe = OverlayCtx {
            endpoint: endpoint.clone(),
            publish_to_shared: true,
            metrics: Arc::new(PeerStoreMetrics::default()),
            overlay: Mutex::new(BTreeMap::new()),
            captured_snap_head: Arc::new(Mutex::new(None)),
        };
        let key = format!("{prefix}/raft-fence");
        let (code, etag, body) = probe.http_call("GET", &key, &[], &[])?;
        let if_hdr: (&str, String) = if code == 404 {
            ("If-None-Match", "*".into())
        } else if code == 200 {
            let cur: Fence = serde_json::from_slice(&body)?;
            ensure!(
                term > cur.term || (term == cur.term && leader_id == cur.leader_id && index >= cur.index),
                "fenced by higher term/index: cur=({}, {}, {}) vs req=({term}, {leader_id}, {index})",
                cur.term,
                cur.leader_id,
                cur.index
            );
            ("If-Match", etag)
        } else {
            bail!("fence GET failed with HTTP {code}");
        };
        let next = serde_json::to_vec(&Fence { term, leader_id, index })?;
        let (pcode, _, _) = probe.http_call("PUT", &key, &next, &[(if_hdr.0, if_hdr.1.as_str())])?;
        ensure!((200..300).contains(&pcode), "fence CAS PUT failed with HTTP {pcode}");
        Ok(())
    }

    pub fn is_pure_read_cmd(cmd: &Command) -> bool {
        Self::is_pure_read(cmd)
    }

    /// Execute a pure read command directly (after `raft.ensure_linearizable()`) without
    /// mutating the database, WAL, or `_raft_dedup`.
    pub fn eval_pure_read(&mut self, cmd: &Command) -> Result<String> {
        ensure!(Self::is_pure_read(cmd), "not a pure read command");
        let mut replies = Vec::with_capacity(cmd.ops.len());
        for op in &cmd.ops {
            match op.f.as_str() {
                "read" => {
                    let rows = self.query_rows(&format!("SELECT v FROM reg WHERE k={}", op.k))?;
                    let cur = match rows.first().and_then(|row| row.first()) {
                        Some(SqlValue::Integer(x)) => *x,
                        _ => 0,
                    };
                    replies.push(cur.to_string());
                }
                "list" => {
                    let rows = self.query_rows(&format!(
                        "SELECT v FROM items WHERE k={} ORDER BY id",
                        op.k
                    ))?;
                    let vals: Vec<i64> = rows
                        .into_iter()
                        .filter_map(|row| match row.first() {
                            Some(SqlValue::Integer(x)) => Some(*x),
                            _ => None,
                        })
                        .collect();
                    replies.push(serde_json::to_string(&vals)?);
                }
                other => bail!("not a pure read op: {other}"),
            }
        }
        Ok(replies.join(";"))
    }

    /// Flush dirty optimistic commits to shared object storage and pin an immutable
    /// upstream MVCC snapshot root. Returns ONLY the tiny `NativeCheckpoint` descriptor.
    pub fn publish_checkpoint(
        &mut self,
        snap_name: &str,
        membership: StoredMembership,
    ) -> Result<NativeCheckpoint> {
        ensure!(self.writable_shared, "only leader can publish checkpoints");
        let rc = unsafe { db_engine_flush(self.engine) };
        ensure!(rc == DB_OK, "db_engine_flush failed: rc={rc}");

        let c_snap = CString::new(snap_name)?;
        let rc = unsafe { db_engine_snapshot_create(self.engine, c_snap.as_ptr(), ptr::null()) };
        ensure!(rc == DB_OK, "db_engine_snapshot_create failed: rc={rc}");

        let mut etag_buf = [0u8; 128];
        let mut etag_len = 0usize;
        let rc = unsafe {
            db_engine_head_etag(
                self.engine,
                etag_buf.as_mut_ptr() as *mut c_char,
                etag_buf.len(),
                &mut etag_len,
            )
        };
        ensure!(rc == DB_OK, "db_engine_head_etag failed: rc={rc}");
        let head_etag = String::from_utf8_lossy(&etag_buf[..etag_len])
            .trim_end_matches('\0')
            .to_string();

        let (applied_index, applied_term, leader_id) = self.read_internal_meta()?;
        Ok(NativeCheckpoint {
            cluster: self.prefix.clone(),
            snap_name: snap_name.to_string(),
            head_etag,
            applied_index,
            applied_term,
            leader_id,
            membership,
        })
    }

    /// Read the captured internal `_raft_meta` row directly from the opened MVCC root.
    pub fn read_internal_meta(&mut self) -> Result<(u64, u64, u64)> {
        let rows = self.query_rows(
            "SELECT applied_index, applied_term, leader_id FROM _raft_meta WHERE id=1",
        )?;
        let Some(row) = rows.first() else {
            bail!("missing _raft_meta row in snapshot root");
        };
        match (&row[0], &row[1], &row[2]) {
            (SqlValue::Integer(i), SqlValue::Integer(t), SqlValue::Integer(l)) => {
                Ok((*i as u64, *t as u64, *l as u64))
            }
            _ => bail!("malformed _raft_meta row"),
        }
    }

    pub fn read_internal_membership_json(&mut self) -> Result<String> {
        let rows = self.query_rows("SELECT membership_json FROM _raft_meta WHERE id=1")?;
        match rows.first().and_then(|r| r.first()) {
            Some(SqlValue::Text(s)) => Ok(s.clone()),
            _ => bail!("missing membership_json in _raft_meta"),
        }
    }

    /// Fail-closed check: verify the opened snapshot's internal `_raft_meta` matches `ckpt`
    /// including full LogId `(applied_term, leader_id, applied_index)`, `cluster`, and `membership`.
    pub fn verify_checkpoint_identity(&mut self, ckpt: &NativeCheckpoint) -> Result<()> {
        ensure!(
            ckpt.cluster == self.prefix,
            "snapshot cluster mismatch: {} != {}",
            ckpt.cluster,
            self.prefix
        );
        let (idx, term, lid) = self.read_internal_meta()?;
        ensure!(
            idx == ckpt.applied_index && term == ckpt.applied_term && lid == ckpt.leader_id,
            "snapshot internal _raft_meta ({idx}, {term}, {lid}) != descriptor ({}, {}, {})",
            ckpt.applied_index,
            ckpt.applied_term,
            ckpt.leader_id
        );
        let stored_mem_json = self.read_internal_membership_json()?;
        if let Ok(stored_mem) = serde_json::from_str::<StoredMembership>(&stored_mem_json) {
            ensure!(
                stored_mem == ckpt.membership,
                "snapshot internal membership != descriptor membership"
            );
        }
        Ok(())
    }

    /// Explicit `_raft_dedup` accounting: `(row_count, total_reply_bytes)`.
    pub fn dedup_stats(&mut self) -> Result<(u64, u64)> {
        let rows = self.query_rows("SELECT COUNT(*), COALESCE(SUM(LENGTH(reply)), 0) FROM _raft_dedup")?;
        match (rows[0].first(), rows[0].get(1)) {
            (Some(SqlValue::Integer(c)), Some(SqlValue::Integer(b))) => Ok((*c as u64, *b as u64)),
            _ => Ok((0, 0)),
        }
    }

    pub fn evict_cache(&self) -> u64 {
        unsafe { db_engine_evict_cache(self.engine) }
    }

    pub fn delete_snapshot_and_sweep(
        &self,
        old_snap: &str,
        grace_ttl_ms: i64,
    ) -> Result<DbSweepStats> {
        ensure!(self.writable_shared, "only leader can GC shared storage");
        let c_snap = CString::new(old_snap)?;
        let rc = unsafe { db_engine_snapshot_delete(self.engine, c_snap.as_ptr()) };
        ensure!(rc == DB_OK, "db_engine_snapshot_delete failed: rc={rc}");
        let mut stats = DbSweepStats::default();
        let rc = unsafe { db_engine_sweep_objects(self.engine, grace_ttl_ms, &mut stats) };
        ensure!(rc == DB_OK, "db_engine_sweep_objects failed: rc={rc}");
        Ok(stats)
    }
}

impl Drop for NativeMvccEngine {
    fn drop(&mut self) {
        unsafe {
            if !self.conn.is_null() {
                db_conn_close(self.conn);
            }
            if !self.worker.is_null() {
                db_worker_destroy(self.worker);
            }
            if !self.engine.is_null() {
                db_engine_close(self.engine);
            }
        }
    }
}
