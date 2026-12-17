// Standalone Rust FFI driver modeling rusqlite's RAII Connection / Statement / Rows
// patterns directly against build/libsqlite_mvcc.dylib.

use std::ffi::{CStr, CString};
use std::marker::PhantomData;
use std::os::raw::{c_char, c_double, c_int, c_uchar, c_uint, c_void};
use std::path::Path;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;

// =========================================================================
// Raw SQLite 3 C ABI bindings (libsqlite3-sys subset)
// =========================================================================

#[repr(C)]
struct sqlite3 {
    _private: [u8; 0],
}
#[repr(C)]
struct sqlite3_stmt {
    _private: [u8; 0],
}
#[repr(C)]
struct sqlite3_value {
    _private: [u8; 0],
}
#[repr(C)]
struct sqlite3_context {
    _private: [u8; 0],
}

const SQLITE_OK: c_int = 0;
const SQLITE_BUSY: c_int = 5;
const SQLITE_ROW: c_int = 100;
const SQLITE_DONE: c_int = 101;

const SQLITE_INTEGER: c_int = 1;
const SQLITE_FLOAT: c_int = 2;
const SQLITE_TEXT: c_int = 3;
const SQLITE_BLOB: c_int = 4;
const SQLITE_NULL: c_int = 5;

const SQLITE_OPEN_READONLY: c_int = 0x0000_0001;
const SQLITE_OPEN_READWRITE: c_int = 0x0000_0002;
const SQLITE_OPEN_CREATE: c_int = 0x0000_0004;
const SQLITE_OPEN_NOMUTEX: c_int = 0x0000_8000;

const SQLITE_PREPARE_PERSISTENT: c_uint = 0x01;
const SQLITE_UTF8: c_int = 1;
const SQLITE_DETERMINISTIC: c_int = 0x800;

type DestructorFn = Option<unsafe extern "C" fn(*mut c_void)>;
type UdfScalarFn = Option<unsafe extern "C" fn(*mut sqlite3_context, c_int, *mut *mut sqlite3_value)>;
type UdfStepFn = Option<unsafe extern "C" fn(*mut sqlite3_context, c_int, *mut *mut sqlite3_value)>;
type UdfFinalFn = Option<unsafe extern "C" fn(*mut sqlite3_context)>;

fn sqlite_transient() -> DestructorFn {
    // SAFETY: SQLITE_TRANSIENT is the sentinel value (void(*)(void*))-1 defined by SQLite C API.
    unsafe { std::mem::transmute::<isize, DestructorFn>(-1isize) }
}

#[link(name = "sqlite_mvcc")]
extern "C" {
    fn sqlite3_initialize() -> c_int;
    fn sqlite3_open_v2(
        filename: *const c_char,
        pp_db: *mut *mut sqlite3,
        flags: c_int,
        z_vfs: *const c_char,
    ) -> c_int;
    fn sqlite3_close_v2(db: *mut sqlite3) -> c_int;
    fn sqlite3_busy_timeout(db: *mut sqlite3, ms: c_int) -> c_int;
    fn sqlite3_errmsg(db: *mut sqlite3) -> *const c_char;
    fn sqlite3_free(ptr: *mut c_void);

    fn sqlite3_exec(
        db: *mut sqlite3,
        sql: *const c_char,
        callback: Option<unsafe extern "C" fn(*mut c_void, c_int, *mut *mut c_char, *mut *mut c_char) -> c_int>,
        arg: *mut c_void,
        errmsg: *mut *mut c_char,
    ) -> c_int;

    fn sqlite3_prepare_v3(
        db: *mut sqlite3,
        z_sql: *const c_char,
        n_byte: c_int,
        prep_flags: c_uint,
        pp_stmt: *mut *mut sqlite3_stmt,
        pz_tail: *mut *const c_char,
    ) -> c_int;
    fn sqlite3_step(stmt: *mut sqlite3_stmt) -> c_int;
    fn sqlite3_reset(stmt: *mut sqlite3_stmt) -> c_int;
    fn sqlite3_finalize(stmt: *mut sqlite3_stmt) -> c_int;
    fn sqlite3_expanded_sql(stmt: *mut sqlite3_stmt) -> *mut c_char;

    fn sqlite3_bind_parameter_index(stmt: *mut sqlite3_stmt, z_name: *const c_char) -> c_int;
    fn sqlite3_bind_null(stmt: *mut sqlite3_stmt, idx: c_int) -> c_int;
    fn sqlite3_bind_int64(stmt: *mut sqlite3_stmt, idx: c_int, val: i64) -> c_int;
    fn sqlite3_bind_double(stmt: *mut sqlite3_stmt, idx: c_int, val: c_double) -> c_int;
    fn sqlite3_bind_text(
        stmt: *mut sqlite3_stmt,
        idx: c_int,
        val: *const c_char,
        n_bytes: c_int,
        destructor: DestructorFn,
    ) -> c_int;
    fn sqlite3_bind_blob(
        stmt: *mut sqlite3_stmt,
        idx: c_int,
        val: *const c_void,
        n_bytes: c_int,
        destructor: DestructorFn,
    ) -> c_int;

    fn sqlite3_column_count(stmt: *mut sqlite3_stmt) -> c_int;
    fn sqlite3_column_name(stmt: *mut sqlite3_stmt, i_col: c_int) -> *const c_char;
    fn sqlite3_column_decltype(stmt: *mut sqlite3_stmt, i_col: c_int) -> *const c_char;
    fn sqlite3_column_database_name(stmt: *mut sqlite3_stmt, i_col: c_int) -> *const c_char;
    fn sqlite3_column_table_name(stmt: *mut sqlite3_stmt, i_col: c_int) -> *const c_char;
    fn sqlite3_column_origin_name(stmt: *mut sqlite3_stmt, i_col: c_int) -> *const c_char;
    fn sqlite3_column_type(stmt: *mut sqlite3_stmt, i_col: c_int) -> c_int;
    fn sqlite3_column_int64(stmt: *mut sqlite3_stmt, i_col: c_int) -> i64;
    fn sqlite3_column_double(stmt: *mut sqlite3_stmt, i_col: c_int) -> c_double;
    fn sqlite3_column_text(stmt: *mut sqlite3_stmt, i_col: c_int) -> *const c_uchar;
    fn sqlite3_column_blob(stmt: *mut sqlite3_stmt, i_col: c_int) -> *const c_void;
    fn sqlite3_column_bytes(stmt: *mut sqlite3_stmt, i_col: c_int) -> c_int;

    fn sqlite3_create_function_v2(
        db: *mut sqlite3,
        z_name: *const c_char,
        n_arg: c_int,
        e_text_rep: c_int,
        p_app: *mut c_void,
        x_func: UdfScalarFn,
        x_step: UdfStepFn,
        x_final: UdfFinalFn,
        x_destroy: DestructorFn,
    ) -> c_int;
    fn sqlite3_user_data(ctx: *mut sqlite3_context) -> *mut c_void;
    fn sqlite3_value_int64(val: *mut sqlite3_value) -> i64;
    fn sqlite3_value_text(val: *mut sqlite3_value) -> *const c_uchar;
    fn sqlite3_value_bytes(val: *mut sqlite3_value) -> c_int;
    fn sqlite3_result_text(
        ctx: *mut sqlite3_context,
        z: *const c_char,
        n: c_int,
        destructor: DestructorFn,
    );
}

// =========================================================================
// Safe RAII Wrapper (rusqlite-style Connection / Statement / Rows)
// =========================================================================

#[derive(Debug)]
struct SqlError {
    code: c_int,
    message: String,
}

type SqlResult<T> = Result<T, SqlError>;

#[derive(Debug, PartialEq)]
enum Value {
    Null,
    Integer(i64),
    Real(f64),
    Text(String),
    Blob(Vec<u8>),
}

struct Connection {
    raw: *mut sqlite3,
}

impl Connection {
    fn open_with_flags(path: &str, flags: c_int) -> SqlResult<Self> {
        let c_path = CString::new(path).expect("path contains NUL");
        let mut raw: *mut sqlite3 = std::ptr::null_mut();
        let rc = unsafe { sqlite3_open_v2(c_path.as_ptr(), &mut raw, flags, std::ptr::null()) };
        if rc != SQLITE_OK || raw.is_null() {
            let msg = if !raw.is_null() {
                let s = unsafe { CStr::from_ptr(sqlite3_errmsg(raw)) }
                    .to_string_lossy()
                    .into_owned();
                unsafe { sqlite3_close_v2(raw) };
                s
            } else {
                format!("open_v2 failed with rc={rc}")
            };
            return Err(SqlError { code: rc, message: msg });
        }
        unsafe { sqlite3_busy_timeout(raw, 5000) };
        Ok(Self { raw })
    }

    fn open(path: &str) -> SqlResult<Self> {
        Self::open_with_flags(
            path,
            SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_NOMUTEX,
        )
    }

    fn last_error(&self, code: c_int) -> SqlError {
        let msg = unsafe { CStr::from_ptr(sqlite3_errmsg(self.raw)) }
            .to_string_lossy()
            .into_owned();
        SqlError { code, message: msg }
    }

    fn execute_batch(&self, sql: &str) -> SqlResult<()> {
        let c_sql = CString::new(sql).expect("sql contains NUL");
        let mut errmsg: *mut c_char = std::ptr::null_mut();
        let rc = unsafe {
            sqlite3_exec(self.raw, c_sql.as_ptr(), None, std::ptr::null_mut(), &mut errmsg)
        };
        if rc != SQLITE_OK {
            let msg = if !errmsg.is_null() {
                let s = unsafe { CStr::from_ptr(errmsg) }.to_string_lossy().into_owned();
                unsafe { sqlite3_free(errmsg as *mut c_void) };
                s
            } else {
                self.last_error(rc).message
            };
            return Err(SqlError { code: rc, message: msg });
        }
        Ok(())
    }

    fn prepare<'conn>(&'conn self, sql: &str) -> SqlResult<Statement<'conn>> {
        let mut stmt: *mut sqlite3_stmt = std::ptr::null_mut();
        let rc = unsafe {
            sqlite3_prepare_v3(
                self.raw,
                sql.as_ptr() as *const c_char,
                sql.len() as c_int,
                SQLITE_PREPARE_PERSISTENT,
                &mut stmt,
                std::ptr::null_mut(),
            )
        };
        if rc != SQLITE_OK || stmt.is_null() {
            return Err(self.last_error(rc));
        }
        Ok(Statement {
            conn: self,
            raw: stmt,
        })
    }

    fn register_scalar_udf(
        &self,
        name: &str,
        n_arg: c_int,
        user_data: *mut c_void,
        func: unsafe extern "C" fn(*mut sqlite3_context, c_int, *mut *mut sqlite3_value),
        destroy: DestructorFn,
    ) -> SqlResult<()> {
        let c_name = CString::new(name).expect("udf name contains NUL");
        let rc = unsafe {
            sqlite3_create_function_v2(
                self.raw,
                c_name.as_ptr(),
                n_arg,
                SQLITE_UTF8 | SQLITE_DETERMINISTIC,
                user_data,
                Some(func),
                None,
                None,
                destroy,
            )
        };
        if rc != SQLITE_OK {
            return Err(self.last_error(rc));
        }
        Ok(())
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            let rc = unsafe { sqlite3_close_v2(self.raw) };
            assert_eq!(rc, SQLITE_OK, "sqlite3_close_v2 failed");
            self.raw = std::ptr::null_mut();
        }
    }
}

struct Statement<'conn> {
    conn: &'conn Connection,
    raw: *mut sqlite3_stmt,
}

impl<'conn> Statement<'conn> {
    fn parameter_index(&self, name: &str) -> Option<c_int> {
        let c_name = CString::new(name).expect("param name contains NUL");
        let idx = unsafe { sqlite3_bind_parameter_index(self.raw, c_name.as_ptr()) };
        if idx > 0 { Some(idx) } else { None }
    }

    fn bind(&mut self, idx: c_int, val: &Value) -> SqlResult<()> {
        let rc = unsafe {
            match val {
                Value::Null => sqlite3_bind_null(self.raw, idx),
                Value::Integer(i) => sqlite3_bind_int64(self.raw, idx, *i),
                Value::Real(f) => sqlite3_bind_double(self.raw, idx, *f),
                Value::Text(s) => sqlite3_bind_text(
                    self.raw,
                    idx,
                    s.as_ptr() as *const c_char,
                    s.len() as c_int,
                    sqlite_transient(),
                ),
                Value::Blob(b) => sqlite3_bind_blob(
                    self.raw,
                    idx,
                    b.as_ptr() as *const c_void,
                    b.len() as c_int,
                    sqlite_transient(),
                ),
            }
        };
        if rc != SQLITE_OK {
            return Err(self.conn.last_error(rc));
        }
        Ok(())
    }

    fn expanded_sql(&self) -> Option<String> {
        let ptr = unsafe { sqlite3_expanded_sql(self.raw) };
        if ptr.is_null() {
            return None;
        }
        let s = unsafe { CStr::from_ptr(ptr) }.to_string_lossy().into_owned();
        unsafe { sqlite3_free(ptr as *mut c_void) };
        Some(s)
    }

    fn column_count(&self) -> c_int {
        unsafe { sqlite3_column_count(self.raw) }
    }

    fn column_str_meta(
        &self,
        col: c_int,
        f: unsafe extern "C" fn(*mut sqlite3_stmt, c_int) -> *const c_char,
    ) -> Option<String> {
        let ptr = unsafe { f(self.raw, col) };
        if ptr.is_null() {
            None
        } else {
            Some(unsafe { CStr::from_ptr(ptr) }.to_string_lossy().into_owned())
        }
    }

    fn column_name(&self, col: c_int) -> Option<String> {
        self.column_str_meta(col, sqlite3_column_name)
    }
    fn column_decltype(&self, col: c_int) -> Option<String> {
        self.column_str_meta(col, sqlite3_column_decltype)
    }
    fn column_origin_name(&self, col: c_int) -> Option<String> {
        self.column_str_meta(col, sqlite3_column_origin_name)
    }
    fn column_table_name(&self, col: c_int) -> Option<String> {
        self.column_str_meta(col, sqlite3_column_table_name)
    }
    fn column_database_name(&self, col: c_int) -> Option<String> {
        self.column_str_meta(col, sqlite3_column_database_name)
    }

    fn execute(&mut self, params: &[Value]) -> SqlResult<()> {
        unsafe { sqlite3_reset(self.raw) };
        for (i, v) in params.iter().enumerate() {
            self.bind((i + 1) as c_int, v)?;
        }
        let rc = unsafe { sqlite3_step(self.raw) };
        unsafe { sqlite3_reset(self.raw) };
        if rc == SQLITE_DONE || rc == SQLITE_ROW {
            Ok(())
        } else {
            Err(self.conn.last_error(rc))
        }
    }

    fn query<'stmt>(&'stmt mut self, params: &[Value]) -> SqlResult<Rows<'stmt, 'conn>> {
        unsafe { sqlite3_reset(self.raw) };
        for (i, v) in params.iter().enumerate() {
            self.bind((i + 1) as c_int, v)?;
        }
        Ok(Rows {
            stmt: self,
            finished: false,
            _marker: PhantomData,
        })
    }
}

impl<'conn> Drop for Statement<'conn> {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            unsafe { sqlite3_finalize(self.raw) };
            self.raw = std::ptr::null_mut();
        }
    }
}

struct Rows<'stmt, 'conn> {
    stmt: &'stmt mut Statement<'conn>,
    finished: bool,
    _marker: PhantomData<&'stmt ()>,
}

impl<'stmt, 'conn> Rows<'stmt, 'conn> {
    fn next_row(&mut self) -> SqlResult<Option<Vec<Value>>> {
        if self.finished {
            return Ok(None);
        }
        let rc = unsafe { sqlite3_step(self.stmt.raw) };
        if rc == SQLITE_DONE {
            self.finished = true;
            return Ok(None);
        }
        if rc != SQLITE_ROW {
            self.finished = true;
            return Err(self.stmt.conn.last_error(rc));
        }
        let ncols = self.stmt.column_count();
        let mut out = Vec::with_capacity(ncols as usize);
        for c in 0..ncols {
            let t = unsafe { sqlite3_column_type(self.stmt.raw, c) };
            let v = match t {
                SQLITE_NULL => Value::Null,
                SQLITE_INTEGER => Value::Integer(unsafe { sqlite3_column_int64(self.stmt.raw, c) }),
                SQLITE_FLOAT => Value::Real(unsafe { sqlite3_column_double(self.stmt.raw, c) }),
                SQLITE_TEXT => {
                    let ptr = unsafe { sqlite3_column_text(self.stmt.raw, c) };
                    let len = unsafe { sqlite3_column_bytes(self.stmt.raw, c) } as usize;
                    let bytes = if ptr.is_null() || len == 0 {
                        &[]
                    } else {
                        unsafe { std::slice::from_raw_parts(ptr, len) }
                    };
                    Value::Text(String::from_utf8(bytes.to_vec()).expect("valid utf-8"))
                }
                SQLITE_BLOB => {
                    let ptr = unsafe { sqlite3_column_blob(self.stmt.raw, c) } as *const u8;
                    let len = unsafe { sqlite3_column_bytes(self.stmt.raw, c) } as usize;
                    let bytes = if ptr.is_null() || len == 0 {
                        Vec::new()
                    } else {
                        unsafe { std::slice::from_raw_parts(ptr, len) }.to_vec()
                    };
                    Value::Blob(bytes)
                }
                other => panic!("unexpected SQLite column type {}", other),
            };
            out.push(v);
        }
        Ok(Some(out))
    }
}

impl<'stmt, 'conn> Drop for Rows<'stmt, 'conn> {
    fn drop(&mut self) {
        unsafe { sqlite3_reset(self.stmt.raw) };
    }
}

// =========================================================================
// Rust extern "C" Scalar UDF callback + Drop-safe Box destructor
// =========================================================================

struct UdfPrefixState {
    prefix: String,
    destroyed: Arc<AtomicUsize>,
}

unsafe extern "C" fn rust_udf_fmt(
    ctx: *mut sqlite3_context,
    argc: c_int,
    argv: *mut *mut sqlite3_value,
) {
    assert_eq!(argc, 2);
    let state = &*(sqlite3_user_data(ctx) as *const UdfPrefixState);
    let v0 = *argv.offset(0);
    let v1 = *argv.offset(1);
    let ptr = sqlite3_value_text(v0);
    let len = sqlite3_value_bytes(v0) as usize;
    let label = if ptr.is_null() || len == 0 {
        ""
    } else {
        std::str::from_utf8(std::slice::from_raw_parts(ptr, len)).unwrap_or("")
    };
    let num = sqlite3_value_int64(v1);
    let formatted = format!("{}:{}:{}", state.prefix, label, num * 2);
    sqlite3_result_text(
        ctx,
        formatted.as_ptr() as *const c_char,
        formatted.len() as c_int,
        sqlite_transient(),
    );
}

unsafe extern "C" fn rust_udf_destroy(ptr: *mut c_void) {
    if !ptr.is_null() {
        let boxed = Box::from_raw(ptr as *mut UdfPrefixState);
        boxed.destroyed.fetch_add(1, Ordering::SeqCst);
    }
}

fn cleanup_db_files(base: &str) {
    for suffix in ["", "-wal", "-shm", "-journal"] {
        let p = format!("{base}{suffix}");
        if Path::new(&p).exists() {
            let _ = std::fs::remove_file(&p);
        }
    }
}

fn main() {
    assert_eq!(unsafe { sqlite3_initialize() }, SQLITE_OK);

    let pid = std::process::id();
    let db_path = format!("/tmp/mvcc_drv_rust_{pid}.db");
    cleanup_db_files(&db_path);

    let udf_destroyed = Arc::new(AtomicUsize::new(0));

    {
        let conn = Connection::open(&db_path).expect("open db");
        conn.execute_batch(
            "CREATE TABLE accounts (
                acct_id INTEGER PRIMARY KEY,
                owner TEXT NOT NULL,
                balance REAL NOT NULL,
                token BLOB
            );
            CREATE TABLE ledger (
                seq INTEGER PRIMARY KEY,
                amount INTEGER NOT NULL
            );",
        )
        .expect("create schema");

        // 1. Named bind + SQLITE_TRANSIENT + expanded_sql + UPSERT/RETURNING
        let nul_tok = vec![0x00u8, 0xDE, 0xAD, 0x00, 0xBE, 0xEF];
        {
            let mut ins = conn
                .prepare(
                    "INSERT INTO accounts (acct_id, owner, balance, token)
                     VALUES (:id, :owner, :bal, :tok)
                     ON CONFLICT(acct_id) DO UPDATE SET
                         balance = accounts.balance + excluded.balance,
                         owner = excluded.owner
                     RETURNING acct_id, owner, balance, token;",
                )
                .expect("prepare upsert");

            let idx_id = ins.parameter_index(":id").expect(":id");
            let idx_owner = ins.parameter_index(":owner").expect(":owner");
            let idx_bal = ins.parameter_index(":bal").expect(":bal");
            let idx_tok = ins.parameter_index(":tok").expect(":tok");

            // Bind ephemeral Strings/Vecs to prove SQLITE_TRANSIENT copies immediately
            {
                let ephemeral_owner = String::from("Alice");
                ins.bind(idx_id, &Value::Integer(1)).unwrap();
                ins.bind(idx_owner, &Value::Text(ephemeral_owner)).unwrap();
                ins.bind(idx_bal, &Value::Real(100.25)).unwrap();
                ins.bind(idx_tok, &Value::Blob(nul_tok.clone())).unwrap();
            }

            let expanded = ins.expanded_sql().expect("expanded_sql");
            assert!(expanded.contains("'Alice'"), "expanded_sql missing bound text: {}", expanded);
            assert!(expanded.contains("X'00DEAD00BEEF'"), "expanded_sql missing hex blob: {}", expanded);

            let mut rows = Rows { stmt: &mut ins, finished: false, _marker: PhantomData };
            let r = rows.next_row().unwrap().expect("insert returning row");
            assert_eq!(r[0], Value::Integer(1));
            assert_eq!(r[1], Value::Text("Alice".to_string()));
            assert_eq!(r[2], Value::Real(100.25));
            assert_eq!(r[3], Value::Blob(nul_tok.clone()));
            assert!(rows.next_row().unwrap().is_none());
            drop(rows);

            // Second execution triggers UPSERT path
            ins.bind(idx_id, &Value::Integer(1)).unwrap();
            ins.bind(idx_owner, &Value::Text("Alice-Pro".to_string())).unwrap();
            ins.bind(idx_bal, &Value::Real(49.75)).unwrap();
            ins.bind(idx_tok, &Value::Blob(nul_tok.clone())).unwrap();
            let mut rows2 = Rows { stmt: &mut ins, finished: false, _marker: PhantomData };
            let r2 = rows2.next_row().unwrap().expect("upsert returning row");
            assert_eq!(r2[0], Value::Integer(1));
            assert_eq!(r2[1], Value::Text("Alice-Pro".to_string()));
            assert_eq!(r2[2], Value::Real(150.0));
        }

        // 2. Column metadata: decltype, origin_name, table_name, database_name
        {
            let mut sel = conn
                .prepare("SELECT acct_id AS uid, owner, balance FROM accounts WHERE acct_id = ?;")
                .expect("prepare meta query");
            assert_eq!(sel.column_name(0).as_deref(), Some("uid"));
            assert_eq!(sel.column_origin_name(0).as_deref(), Some("acct_id"));
            assert_eq!(sel.column_table_name(0).as_deref(), Some("accounts"));
            assert_eq!(sel.column_database_name(0).as_deref(), Some("main"));
            assert_eq!(sel.column_decltype(0).as_deref(), Some("INTEGER"));
            assert_eq!(sel.column_decltype(1).as_deref(), Some("TEXT"));
            assert_eq!(sel.column_decltype(2).as_deref(), Some("REAL"));

            let mut rows = sel.query(&[Value::Integer(1)]).unwrap();
            let row = rows.next_row().unwrap().expect("row");
            assert_eq!(row[1], Value::Text("Alice-Pro".to_string()));
        }

        // 3. Rust extern "C" scalar UDF with Box user_data + xDestroy
        let state = Box::new(UdfPrefixState {
            prefix: String::from("RS"),
            destroyed: Arc::clone(&udf_destroyed),
        });
        conn.register_scalar_udf(
            "rs_fmt",
            2,
            Box::into_raw(state) as *mut c_void,
            rust_udf_fmt,
            Some(rust_udf_destroy),
        )
        .expect("register rs_fmt");
        {
            let mut st = conn.prepare("SELECT rs_fmt(owner, acct_id + 20) FROM accounts;").unwrap();
            let mut rows = st.query(&[]).unwrap();
            let row = rows.next_row().unwrap().unwrap();
            assert_eq!(row[0], Value::Text("RS:Alice-Pro:42".to_string()));
        }

        // 4. Insert 600 rows, stream first 30 and drop early (RAII finalize), then verify full 600
        conn.execute_batch("BEGIN;").unwrap();
        {
            let mut ins = conn.prepare("INSERT INTO ledger (seq, amount) VALUES (?, ?);").unwrap();
            for i in 1..=600i64 {
                ins.execute(&[Value::Integer(i), Value::Integer(i * 10)]).unwrap();
            }
        }
        conn.execute_batch("COMMIT;").unwrap();

        {
            let mut scan = conn.prepare("SELECT seq, amount FROM ledger ORDER BY seq;").unwrap();
            let mut rows = scan.query(&[]).unwrap();
            let mut seen = 0i64;
            while let Some(r) = rows.next_row().unwrap() {
                seen += 1;
                assert_eq!(r[0], Value::Integer(seen));
                assert_eq!(r[1], Value::Integer(seen * 10));
                if seen == 30 {
                    break; // early drop of Rows + Statement!
                }
            }
            assert_eq!(seen, 30);
        }

        {
            let mut scan = conn.prepare("SELECT COUNT(*), SUM(amount) FROM ledger;").unwrap();
            let mut rows = scan.query(&[]).unwrap();
            let r = rows.next_row().unwrap().unwrap();
            assert_eq!(r[0], Value::Integer(600));
            assert_eq!(r[1], Value::Integer(600 * 601 / 2 * 10));
        }

        // 5. Multi-threaded concurrent writer + 3 reader connections on the same file DB
        let writer_done = Arc::new(AtomicUsize::new(0));
        let max_seen_seq = Arc::new(AtomicI64::new(600));
        let mut handles = Vec::new();

        // Writer thread: inserts rows 601..=660 in individual transactions
        {
            let path = db_path.clone();
            let done_flag = Arc::clone(&writer_done);
            handles.push(thread::spawn(move || {
                let wconn = Connection::open(&path).expect("writer open");
                let mut ins = wconn
                    .prepare("INSERT INTO ledger (seq, amount) VALUES (?, ?);")
                    .expect("writer prepare");
                for i in 601..=660i64 {
                    loop {
                        match ins.execute(&[Value::Integer(i), Value::Integer(i * 10)]) {
                            Ok(()) => break,
                            Err(e) if (e.code & 0xFF) == SQLITE_BUSY => {
                                thread::yield_now();
                                continue;
                            }
                            Err(e) => panic!("writer failed at {}: {:?}", i, e),
                        }
                    }
                }
                done_flag.store(1, Ordering::SeqCst);
            }));
        }

        // 3 concurrent reader threads
        for _tid in 0..3 {
            let path = db_path.clone();
            let done_flag = Arc::clone(&writer_done);
            let max_seen = Arc::clone(&max_seen_seq);
            handles.push(thread::spawn(move || {
                let rconn = Connection::open_with_flags(&path, SQLITE_OPEN_READONLY | SQLITE_OPEN_NOMUTEX)
                    .expect("reader open");
                let mut q = rconn
                    .prepare("SELECT COUNT(*), MAX(seq) FROM ledger;")
                    .expect("reader prepare");
                let mut prev_cnt = 600i64;
                let mut polls = 0usize;
                while done_flag.load(Ordering::SeqCst) == 0 || polls < 5 {
                    // Explicit read transaction pins a single MVCC snapshot across aggregates
                    rconn.execute_batch("BEGIN;").expect("reader begin");
                    let (cnt, mx) = {
                        let mut rows = q.query(&[]).expect("reader query");
                        let r = rows.next_row().expect("reader step").expect("reader row");
                        let cnt = match r[0] {
                            Value::Integer(n) => n,
                            _ => panic!("expected int count"),
                        };
                        let mx = match r[1] {
                            Value::Integer(n) => n,
                            _ => panic!("expected int max"),
                        };
                        (cnt, mx)
                    };
                    rconn.execute_batch("COMMIT;").expect("reader commit");
                    assert!(cnt >= prev_cnt, "snapshot count went backwards: {} < {}", cnt, prev_cnt);
                    assert_eq!(cnt, mx, "MVCC snapshot inconsistency: count={} != max={}", cnt, mx);
                    prev_cnt = cnt;
                    max_seen.fetch_max(mx, Ordering::SeqCst);
                    polls += 1;
                }
            }));
        }

        for h in handles {
            h.join().expect("thread panicked");
        }
        assert!(max_seen_seq.load(Ordering::SeqCst) >= 600);
    }

    // Connection dropped: xDestroy MUST have freed UdfPrefixState
    assert_eq!(udf_destroyed.load(Ordering::SeqCst), 1, "xDestroy not called on Connection::drop");

    // 6. Cold reopen verification
    {
        let conn2 = Connection::open(&db_path).expect("cold reopen");
        let mut q = conn2.prepare("SELECT COUNT(*), SUM(amount) FROM ledger;").unwrap();
        let mut rows = q.query(&[]).unwrap();
        let r = rows.next_row().unwrap().unwrap();
        assert_eq!(r[0], Value::Integer(660));
        assert_eq!(r[1], Value::Integer(660 * 661 / 2 * 10));

        let mut qa = conn2.prepare("SELECT owner, balance, token FROM accounts WHERE acct_id = 1;").unwrap();
        let mut ra = qa.query(&[]).unwrap();
        let row = ra.next_row().unwrap().unwrap();
        assert_eq!(row[0], Value::Text("Alice-Pro".to_string()));
        assert_eq!(row[1], Value::Real(150.0));
        assert_eq!(row[2], Value::Blob(vec![0x00, 0xDE, 0xAD, 0x00, 0xBE, 0xEF]));
    }

    cleanup_db_files(&db_path);
    println!("[PASS] Rust FFI RAII driver (all checks passed)");
}
