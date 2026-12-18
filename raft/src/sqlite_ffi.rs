use crate::types::SqlValue;
use anyhow::{Result, bail, ensure};
use std::ffi::{CStr, CString};
use std::fs::{self, File};
use std::io::Read;
use std::os::raw::{c_char, c_int, c_void};
use std::path::PathBuf;
use std::ptr;

#[repr(C)]
struct Sqlite3 {
    _private: [u8; 0],
}

#[repr(C)]
struct Sqlite3Stmt {
    _private: [u8; 0],
}

const SQLITE_OK: c_int = 0;
const SQLITE_ROW: c_int = 100;
const SQLITE_DONE: c_int = 101;
const SQLITE_INTEGER: c_int = 1;
const SQLITE_FLOAT: c_int = 2;
const SQLITE_TEXT: c_int = 3;
const SQLITE_BLOB: c_int = 4;
const SQLITE_NULL: c_int = 5;

unsafe extern "C" {
    fn sqlite3_open(filename: *const c_char, pp_db: *mut *mut Sqlite3) -> c_int;
    fn sqlite3_close(db: *mut Sqlite3) -> c_int;
    fn sqlite3_prepare_v2(
        db: *mut Sqlite3,
        z_sql: *const c_char,
        n_byte: c_int,
        pp_stmt: *mut *mut Sqlite3Stmt,
        pz_tail: *mut *const c_char,
    ) -> c_int;
    fn sqlite3_step(stmt: *mut Sqlite3Stmt) -> c_int;
    fn sqlite3_column_count(stmt: *mut Sqlite3Stmt) -> c_int;
    fn sqlite3_column_type(stmt: *mut Sqlite3Stmt, i_col: c_int) -> c_int;
    fn sqlite3_column_int64(stmt: *mut Sqlite3Stmt, i_col: c_int) -> i64;
    fn sqlite3_column_double(stmt: *mut Sqlite3Stmt, i_col: c_int) -> f64;
    fn sqlite3_column_text(stmt: *mut Sqlite3Stmt, i_col: c_int) -> *const u8;
    fn sqlite3_column_blob(stmt: *mut Sqlite3Stmt, i_col: c_int) -> *const c_void;
    fn sqlite3_column_bytes(stmt: *mut Sqlite3Stmt, i_col: c_int) -> c_int;
    fn sqlite3_finalize(stmt: *mut Sqlite3Stmt) -> c_int;
    fn sqlite3_errmsg(db: *mut Sqlite3) -> *const c_char;
}

/// Private, disposable native `libsqlite_mvcc` projection.
/// Never exposes a raw `sqlite3*` pointer outside this crate.
pub(crate) struct SqliteProjection {
    db: *mut Sqlite3,
    dir: PathBuf,
    page: u32,
    _keep: Option<*mut c_void>,
}

// Safety: `SqliteProjection` is always owned inside a `Mutex` and never
// shared concurrently across threads without synchronization (matching
// `sqlite3_threadsafe() == 2`).
unsafe impl Send for SqliteProjection {}

impl SqliteProjection {
    pub fn new(dir: PathBuf, page: u32) -> Result<Self> {
        let mut s = Self {
            db: ptr::null_mut(),
            dir,
            page,
            _keep: None,
        };
        s.reset()?;
        Ok(s)
    }

    pub fn close(&mut self) -> Result<()> {
        if !self.db.is_null() {
            let rc = unsafe { sqlite3_close(self.db) };
            self.db = ptr::null_mut();
            ensure!(rc == SQLITE_OK, "sqlite3_close failed with rc={rc}");
        }
        Ok(())
    }

    pub fn reset(&mut self) -> Result<()> {
        self.close()?;
        let path_str = if self.page != 0 {
            let nonce: u64 = rand::random();
            let cache = self.dir.join(format!("projection-{nonce:016x}"));
            fs::create_dir_all(&cache)?;
            cache.join("state.db").to_string_lossy().into_owned()
        } else {
            ":memory:".to_string()
        };
        let c_path = CString::new(path_str.as_str())?;
        let mut db = ptr::null_mut();
        let rc = unsafe { sqlite3_open(c_path.as_ptr(), &mut db) };
        ensure!(rc == SQLITE_OK && !db.is_null(), "sqlite3_open failed: rc={rc}");
        self.db = db;

        if self.page != 0 {
            self.sql("PRAGMA synchronous=FULL")?;
        }
        self.sql("CREATE TABLE reg(k INTEGER PRIMARY KEY,v INTEGER)")?;
        if self.page != 0 {
            let mut f = File::open(&path_str)?;
            let mut hdr = [0u8; 8];
            f.read_exact(&mut hdr)?;
            let want = match self.page {
                4096 => 6u32,
                16384 => 16390u32,
                other => bail!("invalid page size {other}"),
            };
            let got = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
            ensure!(&hdr[..4] == b"LMCM" && got == want, "page format mismatch");
        }
        self.sql("CREATE TABLE items(id INTEGER PRIMARY KEY,k INTEGER,v INTEGER)")?;
        Ok(())
    }

    pub fn sql(&mut self, query: &str) -> Result<Vec<i64>> {
        ensure!(!self.db.is_null(), "projection closed");
        let c_sql = CString::new(query)?;
        let mut stmt = ptr::null_mut();
        let rc = unsafe { sqlite3_prepare_v2(self.db, c_sql.as_ptr(), -1, &mut stmt, ptr::null_mut()) };
        if rc != SQLITE_OK {
            bail!("sqlite3_prepare_v2 failed: {}", self.errmsg());
        }
        let mut out = Vec::new();
        loop {
            let step = unsafe { sqlite3_step(stmt) };
            match step {
                SQLITE_ROW => out.push(unsafe { sqlite3_column_int64(stmt, 0) }),
                SQLITE_DONE => {
                    unsafe { sqlite3_finalize(stmt) };
                    return Ok(out);
                }
                _ => {
                    let msg = self.errmsg();
                    unsafe { sqlite3_finalize(stmt) };
                    bail!("sqlite3_step failed: {msg}");
                }
            }
        }
    }

    pub fn sql_rows(&mut self, query: &str) -> Result<Vec<Vec<SqlValue>>> {
        ensure!(!self.db.is_null(), "projection closed");
        let c_sql = CString::new(query)?;
        let mut stmt = ptr::null_mut();
        let rc = unsafe {
            sqlite3_prepare_v2(self.db, c_sql.as_ptr(), -1, &mut stmt, ptr::null_mut())
        };
        if rc != SQLITE_OK {
            bail!("{}", self.errmsg());
        }
        let ncols = unsafe { sqlite3_column_count(stmt) };
        let mut rows = Vec::new();
        loop {
            let step = unsafe { sqlite3_step(stmt) };
            match step {
                SQLITE_ROW => {
                    let mut row = Vec::with_capacity(ncols.max(0) as usize);
                    for col in 0..ncols {
                        let ty = unsafe { sqlite3_column_type(stmt, col) };
                        let val = match ty {
                            SQLITE_INTEGER => {
                                SqlValue::Integer(unsafe { sqlite3_column_int64(stmt, col) })
                            }
                            SQLITE_FLOAT => {
                                SqlValue::Float(unsafe { sqlite3_column_double(stmt, col) })
                            }
                            SQLITE_TEXT => {
                                let p = unsafe { sqlite3_column_text(stmt, col) };
                                let len = unsafe { sqlite3_column_bytes(stmt, col) }.max(0) as usize;
                                if p.is_null() {
                                    SqlValue::Text(String::new())
                                } else {
                                    let slice = unsafe { std::slice::from_raw_parts(p, len) };
                                    SqlValue::Text(String::from_utf8_lossy(slice).into_owned())
                                }
                            }
                            SQLITE_BLOB => {
                                let p = unsafe { sqlite3_column_blob(stmt, col) } as *const u8;
                                let len = unsafe { sqlite3_column_bytes(stmt, col) }.max(0) as usize;
                                if p.is_null() || len == 0 {
                                    SqlValue::Blob(Vec::new())
                                } else {
                                    let slice = unsafe { std::slice::from_raw_parts(p, len) };
                                    SqlValue::Blob(slice.to_vec())
                                }
                            }
                            SQLITE_NULL | _ => SqlValue::Null,
                        };
                        row.push(val);
                    }
                    rows.push(row);
                }
                SQLITE_DONE => {
                    unsafe { sqlite3_finalize(stmt) };
                    return Ok(rows);
                }
                _ => {
                    let msg = self.errmsg();
                    unsafe { sqlite3_finalize(stmt) };
                    bail!("{msg}");
                }
            }
        }
    }

    fn errmsg(&self) -> String {
        unsafe {
            let p = sqlite3_errmsg(self.db);
            if p.is_null() {
                "unknown sqlite error".into()
            } else {
                CStr::from_ptr(p).to_string_lossy().into_owned()
            }
        }
    }
}

impl Drop for SqliteProjection {
    fn drop(&mut self) {
        let _ = self.close();
    }
}
