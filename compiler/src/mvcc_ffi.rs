//! Zero-crate dynamic FFI to `libsqlite_mvcc` (Kvist MVCC SQLite) via POSIX `dlopen`.
//!
//! Avoids any circular build-time dependency between `bedrockc` (which compiles
//! `libsqlite_mvcc`) and `libsqlite_mvcc` itself, while giving `bedrockc` native,
//! zero-hop access to local `.db`, `s3://`, `mem://`, and `:memory:` MVCC SQLite
//! databases with SQL branching, time-travel, code FTS, vector indexes, and 3-way merge.

use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_double, c_int, c_uchar, c_void};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

const RTLD_LAZY: c_int = 0x1;

pub const SQLITE_OK: c_int = 0;
pub const SQLITE_ROW: c_int = 100;
pub const SQLITE_DONE: c_int = 101;

pub const SQLITE_INTEGER: c_int = 1;
pub const SQLITE_FLOAT: c_int = 2;
pub const SQLITE_TEXT: c_int = 3;
pub const SQLITE_BLOB: c_int = 4;
#[allow(dead_code)]
pub const SQLITE_NULL: c_int = 5;

#[allow(dead_code)]
pub const SQLITE_OPEN_READONLY: c_int = 0x0000_0001;
pub const SQLITE_OPEN_READWRITE: c_int = 0x0000_0002;
pub const SQLITE_OPEN_CREATE: c_int = 0x0000_0004;
pub const SQLITE_OPEN_URI: c_int = 0x0000_0040;
#[allow(dead_code)]
pub const SQLITE_OPEN_PRIVATECACHE: c_int = 0x0004_0000;

extern "C" {
    fn dlopen(filename: *const c_char, flag: c_int) -> *mut c_void;
    fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
    fn dlerror() -> *const c_char;
}

type Sqlite3 = c_void;
type Sqlite3Stmt = c_void;
type DestructorFn = Option<unsafe extern "C" fn(*mut c_void)>;

fn sqlite_transient() -> DestructorFn {
    unsafe { std::mem::transmute::<isize, DestructorFn>(-1isize) }
}

#[allow(non_snake_case)]
struct MvccApi {
    sqlite3_open_v2: unsafe extern "C" fn(*const c_char, *mut *mut Sqlite3, c_int, *const c_char) -> c_int,
    sqlite3_close: unsafe extern "C" fn(*mut Sqlite3) -> c_int,
    sqlite3_exec: unsafe extern "C" fn(
        *mut Sqlite3,
        *const c_char,
        Option<unsafe extern "C" fn(*mut c_void, c_int, *mut *mut c_char, *mut *mut c_char) -> c_int>,
        *mut c_void,
        *mut *mut c_char,
    ) -> c_int,
    sqlite3_free: unsafe extern "C" fn(*mut c_void),
    sqlite3_prepare_v2: unsafe extern "C" fn(
        *mut Sqlite3,
        *const c_char,
        c_int,
        *mut *mut Sqlite3Stmt,
        *mut *const c_char,
    ) -> c_int,
    sqlite3_step: unsafe extern "C" fn(*mut Sqlite3Stmt) -> c_int,
    sqlite3_finalize: unsafe extern "C" fn(*mut Sqlite3Stmt) -> c_int,
    sqlite3_bind_null: unsafe extern "C" fn(*mut Sqlite3Stmt, c_int) -> c_int,
    sqlite3_bind_int64: unsafe extern "C" fn(*mut Sqlite3Stmt, c_int, i64) -> c_int,
    sqlite3_bind_double: unsafe extern "C" fn(*mut Sqlite3Stmt, c_int, c_double) -> c_int,
    sqlite3_bind_text: unsafe extern "C" fn(*mut Sqlite3Stmt, c_int, *const c_char, c_int, DestructorFn) -> c_int,
    sqlite3_bind_blob: unsafe extern "C" fn(*mut Sqlite3Stmt, c_int, *const c_void, c_int, DestructorFn) -> c_int,
    sqlite3_column_count: unsafe extern "C" fn(*mut Sqlite3Stmt) -> c_int,
    sqlite3_column_name: unsafe extern "C" fn(*mut Sqlite3Stmt, c_int) -> *const c_char,
    sqlite3_column_type: unsafe extern "C" fn(*mut Sqlite3Stmt, c_int) -> c_int,
    sqlite3_column_int64: unsafe extern "C" fn(*mut Sqlite3Stmt, c_int) -> i64,
    sqlite3_column_double: unsafe extern "C" fn(*mut Sqlite3Stmt, c_int) -> c_double,
    sqlite3_column_text: unsafe extern "C" fn(*mut Sqlite3Stmt, c_int) -> *const c_uchar,
    sqlite3_column_blob: unsafe extern "C" fn(*mut Sqlite3Stmt, c_int) -> *const c_void,
    sqlite3_column_bytes: unsafe extern "C" fn(*mut Sqlite3Stmt, c_int) -> c_int,
    sqlite3_errmsg: unsafe extern "C" fn(*mut Sqlite3) -> *const c_char,
    sqlite3_changes64: unsafe extern "C" fn(*mut Sqlite3) -> i64,
    #[allow(dead_code)]
    sqlite3_libversion: unsafe extern "C" fn() -> *const c_char,
    loaded_path: String,
}

unsafe impl Send for MvccApi {}
unsafe impl Sync for MvccApi {}

static MVCC_API: OnceLock<Result<MvccApi, String>> = OnceLock::new();

fn candidate_lib_paths() -> Vec<String> {
    let mut out = Vec::new();
    let lib_names: &[&str] = if cfg!(target_os = "macos") {
        &["libsqlite_mvcc.dylib", "libsqlite_mvcc.so"]
    } else {
        &["libsqlite_mvcc.so", "libsqlite_mvcc.dylib"]
    };

    if let Ok(p) = std::env::var("BEDROCK_MVCC_LIB") {
        let t = p.trim();
        if !t.is_empty() {
            out.push(t.to_string());
        }
    }

    let mut roots: Vec<PathBuf> = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        let mut cur = exe.parent().map(Path::to_path_buf);
        for _ in 0..6 {
            if let Some(d) = cur {
                roots.push(d.clone());
                cur = d.parent().map(Path::to_path_buf);
            } else {
                break;
            }
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        let mut cur = Some(cwd);
        for _ in 0..6 {
            if let Some(d) = cur {
                roots.push(d.clone());
                cur = d.parent().map(Path::to_path_buf);
            } else {
                break;
            }
        }
    }

    for r in &roots {
        for name in lib_names {
            let p = r.join("build").join(name);
            if p.is_file() {
                let s = p.to_string_lossy().to_string();
                if !out.contains(&s) {
                    out.push(s);
                }
            }
        }
    }

    for name in lib_names {
        out.push((*name).to_string());
    }
    out
}

unsafe fn load_sym<T>(handle: *mut c_void, name: &str) -> Result<T, String> {
    let c_name = CString::new(name).map_err(|_| format!("invalid symbol name: {}", name))?;
    let ptr = dlsym(handle, c_name.as_ptr());
    if ptr.is_null() {
        return Err(format!("missing symbol '{}' in libsqlite_mvcc", name));
    }
    Ok(std::mem::transmute_copy::<*mut c_void, T>(&ptr))
}

fn load_api() -> Result<&'static MvccApi, String> {
    MVCC_API
        .get_or_init(|| {
            let candidates = candidate_lib_paths();
            let mut last_err = String::from("libsqlite_mvcc not found");
            for path in &candidates {
                let Ok(cpath) = CString::new(path.as_str()) else {
                    continue;
                };
                let h = unsafe { dlopen(cpath.as_ptr(), RTLD_LAZY) };
                if h.is_null() {
                    let e = unsafe {
                        let ep = dlerror();
                        if ep.is_null() {
                            String::new()
                        } else {
                            CStr::from_ptr(ep).to_string_lossy().to_string()
                        }
                    };
                    if !e.is_empty() {
                        last_err = format!("{}: {}", path, e);
                    }
                    continue;
                }
                unsafe {
                    let api = MvccApi {
                        sqlite3_open_v2: load_sym(h, "sqlite3_open_v2")?,
                        sqlite3_close: load_sym(h, "sqlite3_close")?,
                        sqlite3_exec: load_sym(h, "sqlite3_exec")?,
                        sqlite3_free: load_sym(h, "sqlite3_free")?,
                        sqlite3_prepare_v2: load_sym(h, "sqlite3_prepare_v2")?,
                        sqlite3_step: load_sym(h, "sqlite3_step")?,
                        sqlite3_finalize: load_sym(h, "sqlite3_finalize")?,
                        sqlite3_bind_null: load_sym(h, "sqlite3_bind_null")?,
                        sqlite3_bind_int64: load_sym(h, "sqlite3_bind_int64")?,
                        sqlite3_bind_double: load_sym(h, "sqlite3_bind_double")?,
                        sqlite3_bind_text: load_sym(h, "sqlite3_bind_text")?,
                        sqlite3_bind_blob: load_sym(h, "sqlite3_bind_blob")?,
                        sqlite3_column_count: load_sym(h, "sqlite3_column_count")?,
                        sqlite3_column_name: load_sym(h, "sqlite3_column_name")?,
                        sqlite3_column_type: load_sym(h, "sqlite3_column_type")?,
                        sqlite3_column_int64: load_sym(h, "sqlite3_column_int64")?,
                        sqlite3_column_double: load_sym(h, "sqlite3_column_double")?,
                        sqlite3_column_text: load_sym(h, "sqlite3_column_text")?,
                        sqlite3_column_blob: load_sym(h, "sqlite3_column_blob")?,
                        sqlite3_column_bytes: load_sym(h, "sqlite3_column_bytes")?,
                        sqlite3_errmsg: load_sym(h, "sqlite3_errmsg")?,
                        sqlite3_changes64: load_sym(h, "sqlite3_changes64")?,
                        sqlite3_libversion: load_sym(h, "sqlite3_libversion")?,
                        loaded_path: path.clone(),
                    };
                    return Ok(api);
                }
            }
            Err(format!(
                "could not load libsqlite_mvcc (run `make all` or set BEDROCK_MVCC_LIB): {}",
                last_err
            ))
        })
        .as_ref()
        .map_err(|e| e.clone())
}

#[allow(dead_code)]
pub fn is_available() -> bool {
    load_api().is_ok()
}

#[allow(dead_code)]
pub fn loaded_lib_path() -> Option<&'static str> {
    load_api().ok().map(|a| a.loaded_path.as_str())
}

#[derive(Clone, Debug, PartialEq)]
pub enum SqlVal {
    Null,
    Int(i64),
    Float(f64),
    Text(String),
    Blob(Vec<u8>),
}

impl SqlVal {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            SqlVal::Text(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            SqlVal::Int(v) => Some(*v),
            _ => None,
        }
    }

    #[allow(dead_code)]
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            SqlVal::Float(v) => Some(*v),
            SqlVal::Int(v) => Some(*v as f64),
            _ => None,
        }
    }

    #[allow(dead_code)]
    pub fn as_blob(&self) -> Option<&[u8]> {
        match self {
            SqlVal::Blob(b) => Some(b.as_slice()),
            _ => None,
        }
    }

    pub fn display_str(&self) -> String {
        match self {
            SqlVal::Null => "NULL".to_string(),
            SqlVal::Int(v) => v.to_string(),
            SqlVal::Float(v) => {
                if v.fract() == 0.0 && v.abs() < 1e12 {
                    format!("{:.1}", v)
                } else {
                    format!("{:.3}", v)
                }
            }
            SqlVal::Text(s) => s.clone(),
            SqlVal::Blob(b) => format!("<{} bytes>", b.len()),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct QueryResult {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<SqlVal>>,
}

pub struct MvccDb {
    api: &'static MvccApi,
    db: *mut Sqlite3,
}

impl Drop for MvccDb {
    fn drop(&mut self) {
        if !self.db.is_null() {
            unsafe {
                (self.api.sqlite3_close)(self.db);
            }
            self.db = std::ptr::null_mut();
        }
    }
}

impl MvccDb {
    pub fn open(uri: &str) -> Result<Self, String> {
        Self::open_with_flags(
            uri,
            SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_URI,
        )
    }

    #[allow(dead_code)]
    pub fn open_private(uri: &str) -> Result<Self, String> {
        Self::open_with_flags(
            uri,
            SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_URI | SQLITE_OPEN_PRIVATECACHE,
        )
    }

    pub fn open_with_flags(uri: &str, flags: c_int) -> Result<Self, String> {
        let api = load_api()?;
        let c_uri = CString::new(uri).map_err(|_| "DB URI contains NUL byte".to_string())?;
        let mut db: *mut Sqlite3 = std::ptr::null_mut();
        let rc = unsafe { (api.sqlite3_open_v2)(c_uri.as_ptr(), &mut db, flags, std::ptr::null()) };
        if rc != SQLITE_OK || db.is_null() {
            let msg = if !db.is_null() {
                let s = unsafe {
                    let p = (api.sqlite3_errmsg)(db);
                    if p.is_null() {
                        format!("rc={}", rc)
                    } else {
                        CStr::from_ptr(p).to_string_lossy().to_string()
                    }
                };
                unsafe {
                    (api.sqlite3_close)(db);
                }
                s
            } else {
                format!("rc={}", rc)
            };
            return Err(format!("sqlite3_open_v2({}) failed: {}", uri, msg));
        }
        Ok(Self { api, db })
    }

    #[allow(dead_code)]
    pub fn libversion(&self) -> String {
        unsafe {
            let p = (self.api.sqlite3_libversion)();
            if p.is_null() {
                "unknown".to_string()
            } else {
                CStr::from_ptr(p).to_string_lossy().to_string()
            }
        }
    }

    fn last_errmsg(&self) -> String {
        unsafe {
            let p = (self.api.sqlite3_errmsg)(self.db);
            if p.is_null() {
                "unknown sqlite error".to_string()
            } else {
                CStr::from_ptr(p).to_string_lossy().to_string()
            }
        }
    }

    pub fn exec(&self, sql: &str) -> Result<(), String> {
        let c_sql = CString::new(sql).map_err(|_| "SQL contains NUL byte".to_string())?;
        let mut err_msg: *mut c_char = std::ptr::null_mut();
        let rc = unsafe {
            (self.api.sqlite3_exec)(
                self.db,
                c_sql.as_ptr(),
                None,
                std::ptr::null_mut(),
                &mut err_msg,
            )
        };
        if rc != SQLITE_OK {
            let msg = if !err_msg.is_null() {
                let s = unsafe { CStr::from_ptr(err_msg).to_string_lossy().to_string() };
                unsafe { (self.api.sqlite3_free)(err_msg as *mut c_void) };
                s
            } else {
                self.last_errmsg()
            };
            return Err(format!("SQL error (rc={}): {}", rc, msg));
        }
        Ok(())
    }

    fn bind_params(&self, stmt: *mut Sqlite3Stmt, params: &[SqlVal]) -> Result<(), String> {
        let transient = sqlite_transient();
        for (i, v) in params.iter().enumerate() {
            let idx = (i + 1) as c_int;
            let rc = unsafe {
                match v {
                    SqlVal::Null => (self.api.sqlite3_bind_null)(stmt, idx),
                    SqlVal::Int(n) => (self.api.sqlite3_bind_int64)(stmt, idx, *n),
                    SqlVal::Float(f) => (self.api.sqlite3_bind_double)(stmt, idx, *f),
                    SqlVal::Text(s) => (self.api.sqlite3_bind_text)(
                        stmt,
                        idx,
                        s.as_ptr() as *const c_char,
                        s.len() as c_int,
                        transient,
                    ),
                    SqlVal::Blob(b) => (self.api.sqlite3_bind_blob)(
                        stmt,
                        idx,
                        b.as_ptr() as *const c_void,
                        b.len() as c_int,
                        transient,
                    ),
                }
            };
            if rc != SQLITE_OK {
                return Err(format!(
                    "sqlite3_bind(idx={}) failed (rc={}): {}",
                    idx,
                    rc,
                    self.last_errmsg()
                ));
            }
        }
        Ok(())
    }

    pub fn query(&self, sql: &str, params: &[SqlVal]) -> Result<QueryResult, String> {
        let c_sql = CString::new(sql).map_err(|_| "SQL contains NUL byte".to_string())?;
        let mut stmt: *mut Sqlite3Stmt = std::ptr::null_mut();
        let rc = unsafe {
            (self.api.sqlite3_prepare_v2)(
                self.db,
                c_sql.as_ptr(),
                sql.len() as c_int,
                &mut stmt,
                std::ptr::null_mut(),
            )
        };
        if rc != SQLITE_OK || stmt.is_null() {
            return Err(format!(
                "SQL prepare error (rc={}): {}\n  SQL: {}",
                rc,
                self.last_errmsg(),
                sql
            ));
        }

        let res = (|| -> Result<QueryResult, String> {
            self.bind_params(stmt, params)?;
            let mut columns: Vec<String> = Vec::new();
            let mut rows = Vec::new();
            loop {
                let s_rc = unsafe { (self.api.sqlite3_step)(stmt) };
                if s_rc == SQLITE_ROW {
                    if columns.is_empty() {
                        let col_count = unsafe { (self.api.sqlite3_column_count)(stmt) };
                        columns = Vec::with_capacity(col_count.max(0) as usize);
                        for c in 0..col_count {
                            let name = unsafe {
                                let p = (self.api.sqlite3_column_name)(stmt, c);
                                if p.is_null() {
                                    format!("col{}", c)
                                } else {
                                    CStr::from_ptr(p).to_string_lossy().to_string()
                                }
                            };
                            columns.push(name);
                        }
                    }
                    let col_count = columns.len() as c_int;
                    let mut row = Vec::with_capacity(columns.len());
                    for c in 0..col_count {
                        let ty = unsafe { (self.api.sqlite3_column_type)(stmt, c) };
                        let val = match ty {
                            SQLITE_INTEGER => {
                                SqlVal::Int(unsafe { (self.api.sqlite3_column_int64)(stmt, c) })
                            }
                            SQLITE_FLOAT => {
                                SqlVal::Float(unsafe { (self.api.sqlite3_column_double)(stmt, c) })
                            }
                            SQLITE_TEXT => {
                                let p = unsafe { (self.api.sqlite3_column_text)(stmt, c) };
                                let n = unsafe { (self.api.sqlite3_column_bytes)(stmt, c) }.max(0)
                                    as usize;
                                if p.is_null() || n == 0 {
                                    SqlVal::Text(String::new())
                                } else {
                                    let slice = unsafe { std::slice::from_raw_parts(p, n) };
                                    SqlVal::Text(String::from_utf8_lossy(slice).to_string())
                                }
                            }
                            SQLITE_BLOB => {
                                let p = unsafe { (self.api.sqlite3_column_blob)(stmt, c) };
                                let n = unsafe { (self.api.sqlite3_column_bytes)(stmt, c) }.max(0)
                                    as usize;
                                if p.is_null() || n == 0 {
                                    SqlVal::Blob(Vec::new())
                                } else {
                                    let slice =
                                        unsafe { std::slice::from_raw_parts(p as *const u8, n) };
                                    SqlVal::Blob(slice.to_vec())
                                }
                            }
                            _ => SqlVal::Null,
                        };
                        row.push(val);
                    }
                    rows.push(row);
                } else if s_rc == SQLITE_DONE {
                    if columns.is_empty() {
                        let col_count = unsafe { (self.api.sqlite3_column_count)(stmt) };
                        columns = Vec::with_capacity(col_count.max(0) as usize);
                        for c in 0..col_count {
                            let name = unsafe {
                                let p = (self.api.sqlite3_column_name)(stmt, c);
                                if p.is_null() {
                                    format!("col{}", c)
                                } else {
                                    CStr::from_ptr(p).to_string_lossy().to_string()
                                }
                            };
                            columns.push(name);
                        }
                    }
                    break;
                } else {
                    return Err(format!(
                        "SQL step error (rc={}): {}\n  SQL: {}",
                        s_rc,
                        self.last_errmsg(),
                        sql
                    ));
                }
            }
            Ok(QueryResult { columns, rows })
        })();

        unsafe {
            (self.api.sqlite3_finalize)(stmt);
        }
        res
    }

    pub fn execute(&self, sql: &str, params: &[SqlVal]) -> Result<i64, String> {
        let _ = self.query(sql, params)?;
        Ok(unsafe { (self.api.sqlite3_changes64)(self.db) })
    }

    /// Execute a multi-statement SQL script and return the result of every statement that yields columns.
    pub fn exec_script(&self, sql: &str) -> Result<Vec<QueryResult>, String> {
        let bytes = sql.as_bytes();
        let mut results = Vec::new();
        let mut offset = 0usize;
        while offset < bytes.len() {
            // Skip leading whitespace and SQL comments
            while offset < bytes.len() {
                if bytes[offset].is_ascii_whitespace() {
                    offset += 1;
                } else if offset + 1 < bytes.len()
                    && bytes[offset] == b'-'
                    && bytes[offset + 1] == b'-'
                {
                    while offset < bytes.len() && bytes[offset] != b'\n' {
                        offset += 1;
                    }
                } else if offset + 1 < bytes.len()
                    && bytes[offset] == b'/'
                    && bytes[offset + 1] == b'*'
                {
                    offset += 2;
                    while offset + 1 < bytes.len()
                        && !(bytes[offset] == b'*' && bytes[offset + 1] == b'/')
                    {
                        offset += 1;
                    }
                    if offset + 1 < bytes.len() {
                        offset += 2;
                    }
                } else {
                    break;
                }
            }
            if offset >= bytes.len() {
                break;
            }
            let remaining = &sql[offset..];
            let mut stmt: *mut Sqlite3Stmt = std::ptr::null_mut();
            let mut tail: *const c_char = std::ptr::null();
            let rc = unsafe {
                (self.api.sqlite3_prepare_v2)(
                    self.db,
                    remaining.as_ptr() as *const c_char,
                    remaining.len() as c_int,
                    &mut stmt,
                    &mut tail,
                )
            };
            if rc != SQLITE_OK {
                return Err(format!(
                    "SQL error (rc={}): {}",
                    rc,
                    self.last_errmsg()
                ));
            }
            let consumed = if tail.is_null() {
                remaining.len()
            } else {
                let diff = (tail as usize).saturating_sub(remaining.as_ptr() as usize);
                diff.min(remaining.len()).max(1)
            };
            offset += consumed;
            if stmt.is_null() {
                continue;
            }
            let step_res = (|| -> Result<Option<QueryResult>, String> {
                let mut columns: Vec<String> = Vec::new();
                let mut rows = Vec::new();
                loop {
                    let s_rc = unsafe { (self.api.sqlite3_step)(stmt) };
                    if s_rc == SQLITE_ROW {
                        if columns.is_empty() {
                            let col_count = unsafe { (self.api.sqlite3_column_count)(stmt) };
                            columns = Vec::with_capacity(col_count.max(0) as usize);
                            for c in 0..col_count {
                                let name = unsafe {
                                    let p = (self.api.sqlite3_column_name)(stmt, c);
                                    if p.is_null() {
                                        format!("col{}", c)
                                    } else {
                                        CStr::from_ptr(p).to_string_lossy().to_string()
                                    }
                                };
                                columns.push(name);
                            }
                        }
                        let col_count = columns.len() as c_int;
                        let mut row = Vec::with_capacity(columns.len());
                        for c in 0..col_count {
                            let ty = unsafe { (self.api.sqlite3_column_type)(stmt, c) };
                            let val = match ty {
                                SQLITE_INTEGER => {
                                    SqlVal::Int(unsafe { (self.api.sqlite3_column_int64)(stmt, c) })
                                }
                                SQLITE_FLOAT => SqlVal::Float(unsafe {
                                    (self.api.sqlite3_column_double)(stmt, c)
                                }),
                                SQLITE_TEXT => {
                                    let p = unsafe { (self.api.sqlite3_column_text)(stmt, c) };
                                    let n = unsafe { (self.api.sqlite3_column_bytes)(stmt, c) }
                                        .max(0) as usize;
                                    if p.is_null() || n == 0 {
                                        SqlVal::Text(String::new())
                                    } else {
                                        let slice = unsafe { std::slice::from_raw_parts(p, n) };
                                        SqlVal::Text(String::from_utf8_lossy(slice).to_string())
                                    }
                                }
                                SQLITE_BLOB => {
                                    let p = unsafe { (self.api.sqlite3_column_blob)(stmt, c) };
                                    let n = unsafe { (self.api.sqlite3_column_bytes)(stmt, c) }
                                        .max(0) as usize;
                                    if p.is_null() || n == 0 {
                                        SqlVal::Blob(Vec::new())
                                    } else {
                                        let slice = unsafe {
                                            std::slice::from_raw_parts(p as *const u8, n)
                                        };
                                        SqlVal::Blob(slice.to_vec())
                                    }
                                }
                                _ => SqlVal::Null,
                            };
                            row.push(val);
                        }
                        rows.push(row);
                    } else if s_rc == SQLITE_DONE {
                        if columns.is_empty() {
                            let col_count = unsafe { (self.api.sqlite3_column_count)(stmt) };
                            columns = Vec::with_capacity(col_count.max(0) as usize);
                            for c in 0..col_count {
                                let name = unsafe {
                                    let p = (self.api.sqlite3_column_name)(stmt, c);
                                    if p.is_null() {
                                        format!("col{}", c)
                                    } else {
                                        CStr::from_ptr(p).to_string_lossy().to_string()
                                    }
                                };
                                columns.push(name);
                            }
                        }
                        break;
                    } else {
                        return Err(format!(
                            "SQL step error (rc={}): {}",
                            s_rc,
                            self.last_errmsg()
                        ));
                    }
                }
                if !columns.is_empty() {
                    Ok(Some(QueryResult { columns, rows }))
                } else {
                    Ok(None)
                }
            })();
            unsafe {
                (self.api.sqlite3_finalize)(stmt);
            }
            if let Some(qr) = step_res? {
                results.push(qr);
            }
        }
        Ok(results)
    }

    #[allow(dead_code)]
    pub fn query_i64(&self, sql: &str, params: &[SqlVal]) -> Result<i64, String> {
        let qr = self.query(sql, params)?;
        qr.rows
            .first()
            .and_then(|r| r.first())
            .and_then(|v| v.as_i64())
            .ok_or_else(|| format!("expected integer row from: {}", sql))
    }

    pub fn query_text(&self, sql: &str, params: &[SqlVal]) -> Result<Option<String>, String> {
        let qr = self.query(sql, params)?;
        Ok(qr
            .rows
            .first()
            .and_then(|r| r.first())
            .map(|v| v.display_str()))
    }
}

pub fn sql_quote_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

pub fn format_box_table(qr: &QueryResult, max_cell: usize) -> String {
    if qr.columns.is_empty() {
        return String::new();
    }
    let clip = |s: &str| -> String {
        let flat: String = s
            .chars()
            .map(|c| if c == '\n' || c == '\r' || c == '\t' { ' ' } else { c })
            .collect();
        let chars: Vec<char> = flat.chars().collect();
        if chars.len() > max_cell && max_cell >= 2 {
            let mut t: String = chars[..max_cell - 1].iter().collect();
            t.push('…');
            t
        } else {
            flat
        }
    };
    let cols: Vec<String> = qr.columns.iter().map(|c| clip(c)).collect();
    let body: Vec<Vec<String>> = qr
        .rows
        .iter()
        .map(|r| r.iter().map(|v| clip(&v.display_str())).collect())
        .collect();
    let mut widths: Vec<usize> = cols.iter().map(|c| c.chars().count().max(1)).collect();
    for r in &body {
        for (i, cell) in r.iter().enumerate() {
            if i < widths.len() {
                widths[i] = widths[i].max(cell.chars().count());
            }
        }
    }
    let pad = |s: &str, w: usize| -> String {
        let len = s.chars().count();
        if len >= w {
            s.to_string()
        } else {
            format!("{}{}", s, " ".repeat(w - len))
        }
    };
    let top = format!(
        "┌{}┐",
        widths
            .iter()
            .map(|w| "─".repeat(*w + 2))
            .collect::<Vec<_>>()
            .join("┬")
    );
    let mid = format!(
        "├{}┤",
        widths
            .iter()
            .map(|w| "─".repeat(*w + 2))
            .collect::<Vec<_>>()
            .join("┼")
    );
    let bot = format!(
        "└{}┘",
        widths
            .iter()
            .map(|w| "─".repeat(*w + 2))
            .collect::<Vec<_>>()
            .join("┴")
    );
    let hd = format!(
        "│ {} │",
        cols.iter()
            .enumerate()
            .map(|(i, c)| pad(c, widths[i]))
            .collect::<Vec<_>>()
            .join(" │ ")
    );
    let mut lines = Vec::with_capacity(body.len() + 4);
    lines.push(top);
    lines.push(hd);
    lines.push(mid);
    for r in &body {
        let line = format!(
            "│ {} │",
            widths
                .iter()
                .enumerate()
                .map(|(i, w)| pad(r.get(i).map(|s| s.as_str()).unwrap_or(""), *w))
                .collect::<Vec<_>>()
                .join(" │ ")
        );
        lines.push(line);
    }
    lines.push(bot);
    lines.join("\n")
}

pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub fn format_query_json(qr: &QueryResult) -> String {
    let mut out = String::from("[\n");
    for (ri, row) in qr.rows.iter().enumerate() {
        if ri > 0 {
            out.push_str(",\n");
        }
        out.push_str("  {");
        for (ci, col) in qr.columns.iter().enumerate() {
            if ci > 0 {
                out.push_str(", ");
            }
            out.push_str(&json_escape(col));
            out.push_str(": ");
            match row.get(ci).unwrap_or(&SqlVal::Null) {
                SqlVal::Null => out.push_str("null"),
                SqlVal::Int(n) => out.push_str(&n.to_string()),
                SqlVal::Float(f) => {
                    if f.is_finite() {
                        out.push_str(&format!("{}", f));
                    } else {
                        out.push_str("null");
                    }
                }
                SqlVal::Text(s) => out.push_str(&json_escape(s)),
                SqlVal::Blob(b) => out.push_str(&json_escape(&format!("<{} bytes>", b.len()))),
            }
        }
        out.push('}');
    }
    out.push_str("\n]");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mvcc_ffi_branch_fts_vec_merge_on_mem_object_store() {
        let db = MvccDb::open_private("mem://codedb-ffi-test/unit1").expect("open mem://");
        db.exec(
            "CREATE TABLE defs (id INTEGER PRIMARY KEY, qname TEXT UNIQUE, body TEXT, emb BLOB);
             CREATE INDEX idx_fts ON defs USING fts(qname, body) WITH (tokenizer='code');
             CREATE INDEX idx_vec ON defs USING vec_flat(emb) WITH (dims=4, metric='cosine');",
        )
        .expect("schema");

        let v1: Vec<u8> = [1.0f32, 0.0, 0.0, 0.0]
            .iter()
            .flat_map(|f| f.to_le_bytes())
            .collect();
        let v2: Vec<u8> = [0.0f32, 1.0, 0.0, 0.0]
            .iter()
            .flat_map(|f| f.to_le_bytes())
            .collect();
        db.execute(
            "INSERT INTO defs VALUES (?1, ?2, ?3, ?4)",
            &[
                SqlVal::Int(101),
                SqlVal::Text("mod.rkt::parseHeader".into()),
                SqlVal::Text("define-fn parseHeader slice-ref".into()),
                SqlVal::Blob(v1.clone()),
            ],
        )
        .expect("insert 1");
        db.execute(
            "INSERT INTO defs VALUES (?1, ?2, ?3, ?4)",
            &[
                SqlVal::Int(202),
                SqlVal::Text("mod.rkt::writeChecksum".into()),
                SqlVal::Text("define-fn writeChecksum crc32".into()),
                SqlVal::Blob(v2.clone()),
            ],
        )
        .expect("insert 2");

        db.exec("CREATE BRANCH agent_a; CREATE BRANCH agent_b;").expect("fork");
        db.exec("USE BRANCH agent_a;").expect("use a");
        db.execute(
            "UPDATE defs SET body = ?1 WHERE id = 101",
            &[SqlVal::Text("define-fn parseHeader fastPathV2".into())],
        )
        .expect("upd a");
        db.exec("USE BRANCH agent_b;").expect("use b");
        db.execute(
            "UPDATE defs SET body = ?1 WHERE id = 202",
            &[SqlVal::Text("define-fn writeChecksum simdCrc32".into())],
        )
        .expect("upd b");

        db.exec("USE BRANCH main;").expect("use main");
        let m1 = db.query("MERGE BRANCH agent_a INTO main", &[]).expect("merge a");
        assert_eq!(m1.rows[0][0].as_str(), Some("fast_forward"));
        let m2 = db.query("MERGE BRANCH agent_b INTO main", &[]).expect("merge b");
        assert_eq!(m2.rows[0][0].as_str(), Some("merged"));

        assert_eq!(
            db.query_i64(
                "SELECT id FROM defs WHERE fts_match('idx_fts', 'fastPathV2')",
                &[]
            )
            .expect("fts a"),
            101
        );
        assert_eq!(
            db.query_i64(
                "SELECT id FROM defs WHERE fts_match('idx_fts', 'simdCrc32')",
                &[]
            )
            .expect("fts b"),
            202
        );
        assert_eq!(
            db.query_i64(
                "SELECT id FROM defs WHERE vec_match('idx_vec', ?1, 1)",
                &[SqlVal::Blob(v2)]
            )
            .expect("vec"),
            202
        );
    }
}
