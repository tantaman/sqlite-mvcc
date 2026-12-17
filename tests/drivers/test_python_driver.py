#!/usr/bin/env python3
"""
Python ctypes DB-API 2.0-style driver integration test against build/libsqlite_mvcc.dylib.
Tests file persistence, CHECK/FK constraints, transactions/SAVEPOINTs, positional & named
parameters (:name, @name, $name), all 5 SQLite types including BLOB with embedded NULs,
scalar + aggregate UDFs with xDestroy via CFUNCTYPE, UPSERT + RETURNING, JSON1 ->/->>,
window functions, 600-row streaming cursor with early finalize, online sqlite3_backup_*,
and cold reopen.
"""

import ctypes
import glob
import math
import os
import sys

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
DYLIB_PATH = os.environ.get(
    "MVCC_SQLITE_DYLIB",
    os.path.join(REPO_ROOT, "build",
                 "libsqlite_mvcc.dylib" if sys.platform == "darwin" else "libsqlite_mvcc.so"),
)

# SQLite constants
SQLITE_OK = 0
SQLITE_CONSTRAINT = 19
SQLITE_ROW = 100
SQLITE_DONE = 101

SQLITE_INTEGER = 1
SQLITE_FLOAT = 2
SQLITE_TEXT = 3
SQLITE_BLOB = 4
SQLITE_NULL = 5

SQLITE_OPEN_READWRITE = 0x00000002
SQLITE_OPEN_CREATE = 0x00000004
SQLITE_UTF8 = 1
SQLITE_DETERMINISTIC = 0x800
SQLITE_TRANSIENT = ctypes.c_void_p(-1)

# C callback types
UDF_FUNC = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_int, ctypes.POINTER(ctypes.c_void_p))
UDF_FINAL = ctypes.CFUNCTYPE(None, ctypes.c_void_p)
UDF_DESTROY = ctypes.CFUNCTYPE(None, ctypes.c_void_p)


class DatabaseError(Exception):
    def __init__(self, code, msg):
        super().__init__(f"SQLite error {code}: {msg}")
        self.code = code


class IntegrityError(DatabaseError):
    pass


class OperationalError(DatabaseError):
    pass


def load_mvcc_lib(path):
    lib = ctypes.CDLL(path)

    lib.sqlite3_initialize.argtypes = []
    lib.sqlite3_initialize.restype = ctypes.c_int
    lib.sqlite3_libversion.argtypes = []
    lib.sqlite3_libversion.restype = ctypes.c_char_p
    lib.sqlite3_libversion_number.argtypes = []
    lib.sqlite3_libversion_number.restype = ctypes.c_int

    lib.sqlite3_open_v2.argtypes = [ctypes.c_char_p, ctypes.POINTER(ctypes.c_void_p), ctypes.c_int, ctypes.c_char_p]
    lib.sqlite3_open_v2.restype = ctypes.c_int
    lib.sqlite3_close_v2.argtypes = [ctypes.c_void_p]
    lib.sqlite3_close_v2.restype = ctypes.c_int
    lib.sqlite3_get_autocommit.argtypes = [ctypes.c_void_p]
    lib.sqlite3_get_autocommit.restype = ctypes.c_int
    lib.sqlite3_changes.argtypes = [ctypes.c_void_p]
    lib.sqlite3_changes.restype = ctypes.c_int
    lib.sqlite3_total_changes.argtypes = [ctypes.c_void_p]
    lib.sqlite3_total_changes.restype = ctypes.c_int
    lib.sqlite3_last_insert_rowid.argtypes = [ctypes.c_void_p]
    lib.sqlite3_last_insert_rowid.restype = ctypes.c_int64
    lib.sqlite3_errcode.argtypes = [ctypes.c_void_p]
    lib.sqlite3_errcode.restype = ctypes.c_int
    lib.sqlite3_extended_errcode.argtypes = [ctypes.c_void_p]
    lib.sqlite3_extended_errcode.restype = ctypes.c_int
    lib.sqlite3_errmsg.argtypes = [ctypes.c_void_p]
    lib.sqlite3_errmsg.restype = ctypes.c_char_p
    lib.sqlite3_free.argtypes = [ctypes.c_void_p]
    lib.sqlite3_free.restype = None

    lib.sqlite3_exec.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
    lib.sqlite3_exec.restype = ctypes.c_int

    lib.sqlite3_prepare_v2.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_char_p)]
    lib.sqlite3_prepare_v2.restype = ctypes.c_int
    lib.sqlite3_step.argtypes = [ctypes.c_void_p]
    lib.sqlite3_step.restype = ctypes.c_int
    lib.sqlite3_reset.argtypes = [ctypes.c_void_p]
    lib.sqlite3_reset.restype = ctypes.c_int
    lib.sqlite3_finalize.argtypes = [ctypes.c_void_p]
    lib.sqlite3_finalize.restype = ctypes.c_int
    lib.sqlite3_clear_bindings.argtypes = [ctypes.c_void_p]
    lib.sqlite3_clear_bindings.restype = ctypes.c_int
    lib.sqlite3_stmt_busy.argtypes = [ctypes.c_void_p]
    lib.sqlite3_stmt_busy.restype = ctypes.c_int

    lib.sqlite3_bind_parameter_count.argtypes = [ctypes.c_void_p]
    lib.sqlite3_bind_parameter_count.restype = ctypes.c_int
    lib.sqlite3_bind_parameter_index.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
    lib.sqlite3_bind_parameter_index.restype = ctypes.c_int
    lib.sqlite3_bind_parameter_name.argtypes = [ctypes.c_void_p, ctypes.c_int]
    lib.sqlite3_bind_parameter_name.restype = ctypes.c_char_p
    lib.sqlite3_bind_null.argtypes = [ctypes.c_void_p, ctypes.c_int]
    lib.sqlite3_bind_null.restype = ctypes.c_int
    lib.sqlite3_bind_int64.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int64]
    lib.sqlite3_bind_int64.restype = ctypes.c_int
    lib.sqlite3_bind_double.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_double]
    lib.sqlite3_bind_double.restype = ctypes.c_int
    lib.sqlite3_bind_text.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_void_p]
    lib.sqlite3_bind_text.restype = ctypes.c_int
    lib.sqlite3_bind_blob.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p]
    lib.sqlite3_bind_blob.restype = ctypes.c_int

    lib.sqlite3_column_count.argtypes = [ctypes.c_void_p]
    lib.sqlite3_column_count.restype = ctypes.c_int
    lib.sqlite3_data_count.argtypes = [ctypes.c_void_p]
    lib.sqlite3_data_count.restype = ctypes.c_int
    lib.sqlite3_column_name.argtypes = [ctypes.c_void_p, ctypes.c_int]
    lib.sqlite3_column_name.restype = ctypes.c_char_p
    lib.sqlite3_column_type.argtypes = [ctypes.c_void_p, ctypes.c_int]
    lib.sqlite3_column_type.restype = ctypes.c_int
    lib.sqlite3_column_int64.argtypes = [ctypes.c_void_p, ctypes.c_int]
    lib.sqlite3_column_int64.restype = ctypes.c_int64
    lib.sqlite3_column_double.argtypes = [ctypes.c_void_p, ctypes.c_int]
    lib.sqlite3_column_double.restype = ctypes.c_double
    lib.sqlite3_column_text.argtypes = [ctypes.c_void_p, ctypes.c_int]
    lib.sqlite3_column_text.restype = ctypes.c_void_p
    lib.sqlite3_column_blob.argtypes = [ctypes.c_void_p, ctypes.c_int]
    lib.sqlite3_column_blob.restype = ctypes.c_void_p
    lib.sqlite3_column_bytes.argtypes = [ctypes.c_void_p, ctypes.c_int]
    lib.sqlite3_column_bytes.restype = ctypes.c_int

    lib.sqlite3_create_function_v2.argtypes = [
        ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int, ctypes.c_int,
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
    ]
    lib.sqlite3_create_function_v2.restype = ctypes.c_int
    lib.sqlite3_value_type.argtypes = [ctypes.c_void_p]
    lib.sqlite3_value_type.restype = ctypes.c_int
    lib.sqlite3_value_int64.argtypes = [ctypes.c_void_p]
    lib.sqlite3_value_int64.restype = ctypes.c_int64
    lib.sqlite3_value_double.argtypes = [ctypes.c_void_p]
    lib.sqlite3_value_double.restype = ctypes.c_double
    lib.sqlite3_value_text.argtypes = [ctypes.c_void_p]
    lib.sqlite3_value_text.restype = ctypes.c_void_p
    lib.sqlite3_value_bytes.argtypes = [ctypes.c_void_p]
    lib.sqlite3_value_bytes.restype = ctypes.c_int
    lib.sqlite3_result_null.argtypes = [ctypes.c_void_p]
    lib.sqlite3_result_null.restype = None
    lib.sqlite3_result_int64.argtypes = [ctypes.c_void_p, ctypes.c_int64]
    lib.sqlite3_result_int64.restype = None
    lib.sqlite3_result_double.argtypes = [ctypes.c_void_p, ctypes.c_double]
    lib.sqlite3_result_double.restype = None
    lib.sqlite3_result_text.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int, ctypes.c_void_p]
    lib.sqlite3_result_text.restype = None
    lib.sqlite3_result_error.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int]
    lib.sqlite3_result_error.restype = None
    lib.sqlite3_aggregate_context.argtypes = [ctypes.c_void_p, ctypes.c_int]
    lib.sqlite3_aggregate_context.restype = ctypes.c_void_p
    lib.sqlite3_user_data.argtypes = [ctypes.c_void_p]
    lib.sqlite3_user_data.restype = ctypes.c_void_p

    lib.sqlite3_backup_init.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_void_p, ctypes.c_char_p]
    lib.sqlite3_backup_init.restype = ctypes.c_void_p
    lib.sqlite3_backup_step.argtypes = [ctypes.c_void_p, ctypes.c_int]
    lib.sqlite3_backup_step.restype = ctypes.c_int
    lib.sqlite3_backup_remaining.argtypes = [ctypes.c_void_p]
    lib.sqlite3_backup_remaining.restype = ctypes.c_int
    lib.sqlite3_backup_pagecount.argtypes = [ctypes.c_void_p]
    lib.sqlite3_backup_pagecount.restype = ctypes.c_int
    lib.sqlite3_backup_finish.argtypes = [ctypes.c_void_p]
    lib.sqlite3_backup_finish.restype = ctypes.c_int

    return lib


class Cursor:
    """DB-API 2.0-style cursor backed by a single sqlite3_stmt."""

    def __init__(self, conn):
        self._conn = conn
        self._lib = conn._lib
        self._stmt = None
        self.description = None
        self.rowcount = -1
        self.lastrowid = None
        self._done = False

    def _raise_err(self, rc):
        msg = self._lib.sqlite3_errmsg(self._conn._db).decode("utf-8", errors="replace")
        primary = rc & 0xFF
        if primary == SQLITE_CONSTRAINT:
            raise IntegrityError(rc, msg)
        raise OperationalError(rc, msg)

    def _finalize(self):
        if self._stmt is not None:
            self._lib.sqlite3_finalize(self._stmt)
            self._stmt = None
        self._done = False

    def _bind_value(self, idx, val):
        if val is None:
            rc = self._lib.sqlite3_bind_null(self._stmt, idx)
        elif isinstance(val, bool):
            rc = self._lib.sqlite3_bind_int64(self._stmt, idx, 1 if val else 0)
        elif isinstance(val, int):
            rc = self._lib.sqlite3_bind_int64(self._stmt, idx, val)
        elif isinstance(val, float):
            rc = self._lib.sqlite3_bind_double(self._stmt, idx, val)
        elif isinstance(val, str):
            b = val.encode("utf-8")
            rc = self._lib.sqlite3_bind_text(self._stmt, idx, b, len(b), SQLITE_TRANSIENT)
        elif isinstance(val, (bytes, bytearray, memoryview)):
            b = bytes(val)
            buf = ctypes.create_string_buffer(b, len(b)) if len(b) > 0 else ctypes.c_char_p(b"")
            rc = self._lib.sqlite3_bind_blob(self._stmt, idx, buf, len(b), SQLITE_TRANSIENT)
        else:
            raise TypeError(f"Unsupported bind parameter type: {type(val)}")
        if rc != SQLITE_OK:
            self._raise_err(rc)

    def execute(self, sql, params=None):
        self._finalize()
        stmt = ctypes.c_void_p()
        b_sql = sql.encode("utf-8")
        rc = self._lib.sqlite3_prepare_v2(self._conn._db, b_sql, len(b_sql), ctypes.byref(stmt), None)
        if rc != SQLITE_OK:
            self._raise_err(rc)
        if not stmt.value:
            self.description = None
            self.rowcount = -1
            self._done = True
            return self
        self._stmt = stmt

        if params is not None:
            if isinstance(params, dict):
                nparams = self._lib.sqlite3_bind_parameter_count(self._stmt)
                for i in range(1, nparams + 1):
                    pname_b = self._lib.sqlite3_bind_parameter_name(self._stmt, i)
                    if not pname_b:
                        raise OperationalError(1, f"Positional parameter at {i} used with dict params")
                    pname = pname_b.decode("utf-8")
                    if pname in params:
                        self._bind_value(i, params[pname])
                    elif pname[0] in (":", "@", "$") and pname[1:] in params:
                        self._bind_value(i, params[pname[1:]])
                    else:
                        raise KeyError(f"Missing named parameter: {pname}")
            else:
                for idx, val in enumerate(params, start=1):
                    self._bind_value(idx, val)

        ncols = self._lib.sqlite3_column_count(self._stmt)
        if ncols > 0:
            self.description = tuple(
                (
                    (self._lib.sqlite3_column_name(self._stmt, i) or b"").decode("utf-8"),
                    None, None, None, None, None, None,
                )
                for i in range(ncols)
            )
            self.rowcount = -1
            self._done = False
        else:
            # Non-returning statement: execute immediately like DB-API 2.0
            rc = self._lib.sqlite3_step(self._stmt)
            if rc != SQLITE_DONE:
                self._finalize()
                self._raise_err(rc)
            self.description = None
            self.rowcount = self._lib.sqlite3_changes(self._conn._db)
            self.lastrowid = self._lib.sqlite3_last_insert_rowid(self._conn._db)
            self._finalize()
            self._done = True
        return self

    def _read_row(self):
        ncols = self._lib.sqlite3_data_count(self._stmt)
        row = []
        for i in range(ncols):
            t = self._lib.sqlite3_column_type(self._stmt, i)
            if t == SQLITE_NULL:
                row.append(None)
            elif t == SQLITE_INTEGER:
                row.append(int(self._lib.sqlite3_column_int64(self._stmt, i)))
            elif t == SQLITE_FLOAT:
                row.append(float(self._lib.sqlite3_column_double(self._stmt, i)))
            elif t == SQLITE_TEXT:
                ptr = self._lib.sqlite3_column_text(self._stmt, i)
                nbytes = self._lib.sqlite3_column_bytes(self._stmt, i)
                raw = ctypes.string_at(ptr, nbytes) if (ptr and nbytes > 0) else b""
                row.append(raw.decode("utf-8"))
            elif t == SQLITE_BLOB:
                ptr = self._lib.sqlite3_column_blob(self._stmt, i)
                nbytes = self._lib.sqlite3_column_bytes(self._stmt, i)
                raw = ctypes.string_at(ptr, nbytes) if (ptr and nbytes > 0) else b""
                row.append(raw)
            else:
                raise OperationalError(1, f"Unknown column type {t}")
        return tuple(row)

    def fetchone(self):
        if self._stmt is None or self._done:
            return None
        rc = self._lib.sqlite3_step(self._stmt)
        if rc == SQLITE_ROW:
            return self._read_row()
        if rc == SQLITE_DONE:
            self._done = True
            self.lastrowid = self._lib.sqlite3_last_insert_rowid(self._conn._db)
            self._finalize()
            return None
        self._finalize()
        self._raise_err(rc)

    def fetchall(self):
        rows = []
        while True:
            r = self.fetchone()
            if r is None:
                break
            rows.append(r)
        return rows

    def close(self):
        self._finalize()

    def __del__(self):
        try:
            self._finalize()
        except Exception:
            pass


class Connection:
    def __init__(self, lib, path):
        self._lib = lib
        self._db = ctypes.c_void_p()
        self._callbacks = []  # keep CFUNCTYPE references alive
        rc = lib.sqlite3_open_v2(
            path.encode("utf-8"),
            ctypes.byref(self._db),
            SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE,
            None,
        )
        if rc != SQLITE_OK or not self._db.value:
            raise OperationalError(rc, f"sqlite3_open_v2 failed for {path}")

    def cursor(self):
        return Cursor(self)

    def execute(self, sql, params=None):
        return self.cursor().execute(sql, params)

    def executescript(self, sql):
        errmsg = ctypes.c_void_p()
        rc = self._lib.sqlite3_exec(self._db, sql.encode("utf-8"), None, None, ctypes.byref(errmsg))
        if rc != SQLITE_OK:
            msg = ctypes.string_at(errmsg).decode("utf-8", errors="replace") if errmsg.value else "exec error"
            if errmsg.value:
                self._lib.sqlite3_free(errmsg)
            if (rc & 0xFF) == SQLITE_CONSTRAINT:
                raise IntegrityError(rc, msg)
            raise OperationalError(rc, msg)

    @property
    def autocommit(self):
        return bool(self._lib.sqlite3_get_autocommit(self._db))

    @property
    def total_changes(self):
        return self._lib.sqlite3_total_changes(self._db)

    def create_scalar_function(self, name, narg, py_fn, on_destroy=None):
        lib = self._lib

        def _cb(ctx, argc, argv):
            try:
                args = []
                for i in range(argc):
                    v = argv[i]
                    t = lib.sqlite3_value_type(v)
                    if t == SQLITE_NULL:
                        args.append(None)
                    elif t == SQLITE_INTEGER:
                        args.append(int(lib.sqlite3_value_int64(v)))
                    elif t == SQLITE_FLOAT:
                        args.append(float(lib.sqlite3_value_double(v)))
                    elif t == SQLITE_TEXT:
                        ptr = lib.sqlite3_value_text(v)
                        nb = lib.sqlite3_value_bytes(v)
                        args.append(ctypes.string_at(ptr, nb).decode("utf-8") if (ptr and nb > 0) else "")
                    else:
                        args.append(None)
                res = py_fn(*args)
                if res is None:
                    lib.sqlite3_result_null(ctx)
                elif isinstance(res, int):
                    lib.sqlite3_result_int64(ctx, res)
                elif isinstance(res, float):
                    lib.sqlite3_result_double(ctx, res)
                elif isinstance(res, str):
                    b = res.encode("utf-8")
                    lib.sqlite3_result_text(ctx, b, len(b), SQLITE_TRANSIENT)
                else:
                    msg = f"unsupported return type {type(res)}".encode()
                    lib.sqlite3_result_error(ctx, msg, len(msg))
            except Exception as exc:
                msg = str(exc).encode("utf-8")
                lib.sqlite3_result_error(ctx, msg, len(msg))

        c_func = UDF_FUNC(_cb)
        c_destroy = UDF_DESTROY(lambda _ud: on_destroy()) if on_destroy else None
        self._callbacks.extend([c_func, c_destroy])
        rc = lib.sqlite3_create_function_v2(
            self._db,
            name.encode("utf-8"),
            narg,
            SQLITE_UTF8 | SQLITE_DETERMINISTIC,
            ctypes.c_void_p(0x1234),
            c_func,
            None,
            None,
            c_destroy if c_destroy else None,
        )
        if rc != SQLITE_OK:
            raise OperationalError(rc, f"create_function_v2({name}) failed")

    def create_sum_sq_aggregate(self, name):
        """Registers an aggregate UDF summing squares of non-null integer inputs."""
        lib = self._lib

        class AggState(ctypes.Structure):
            _fields_ = [("total", ctypes.c_int64), ("count", ctypes.c_int64)]

        def _step(ctx, argc, argv):
            p = lib.sqlite3_aggregate_context(ctx, ctypes.sizeof(AggState))
            if not p:
                return
            st = ctypes.cast(p, ctypes.POINTER(AggState)).contents
            if argc >= 1 and lib.sqlite3_value_type(argv[0]) != SQLITE_NULL:
                v = lib.sqlite3_value_int64(argv[0])
                st.total += v * v
                st.count += 1

        def _final(ctx):
            p = lib.sqlite3_aggregate_context(ctx, 0)
            if not p:
                lib.sqlite3_result_null(ctx)
                return
            st = ctypes.cast(p, ctypes.POINTER(AggState)).contents
            if st.count == 0:
                lib.sqlite3_result_null(ctx)
            else:
                lib.sqlite3_result_int64(ctx, st.total)

        c_step = UDF_FUNC(_step)
        c_final = UDF_FINAL(_final)
        self._callbacks.extend([c_step, c_final])
        rc = lib.sqlite3_create_function_v2(
            self._db,
            name.encode("utf-8"),
            1,
            SQLITE_UTF8,
            None,
            None,
            c_step,
            c_final,
            None,
        )
        if rc != SQLITE_OK:
            raise OperationalError(rc, f"create_function_v2 agg ({name}) failed")

    def backup_to(self, dest_conn, pages_per_step=2):
        lib = self._lib
        bk = lib.sqlite3_backup_init(dest_conn._db, b"main", self._db, b"main")
        if not bk:
            raise OperationalError(lib.sqlite3_errcode(dest_conn._db), lib.sqlite3_errmsg(dest_conn._db).decode())
        steps = 0
        pagecount = lib.sqlite3_backup_pagecount(bk)
        assert pagecount >= 2, f"expected pagecount >= 2, got {pagecount}"
        while True:
            rc = lib.sqlite3_backup_step(bk, pages_per_step)
            steps += 1
            if rc == SQLITE_DONE:
                assert lib.sqlite3_backup_remaining(bk) == 0
                break
            assert rc == SQLITE_OK, f"unexpected backup_step rc={rc}"
        fin_rc = lib.sqlite3_backup_finish(bk)
        assert fin_rc == SQLITE_OK, f"backup_finish failed rc={fin_rc}"
        return steps, pagecount

    def close(self):
        if self._db and self._db.value:
            rc = self._lib.sqlite3_close_v2(self._db)
            self._db = ctypes.c_void_p()
            assert rc == SQLITE_OK, f"sqlite3_close_v2 failed: {rc}"


def cleanup_db(base_path):
    for p in glob.glob(base_path + "*"):
        try:
            os.unlink(p)
        except OSError:
            pass


def run_tests():
    lib = load_mvcc_lib(DYLIB_PATH)
    assert lib.sqlite3_initialize() == SQLITE_OK
    assert lib.sqlite3_libversion_number() >= 3040000

    pid = os.getpid()
    db_path = f"/tmp/mvcc_drv_python_{pid}.db"
    bak_path = f"/tmp/mvcc_drv_python_bak_{pid}.db"
    cleanup_db(db_path)
    cleanup_db(bak_path)

    destroy_count = [0]

    try:
        conn = Connection(lib, db_path)

        # 1. Schema with CHECK & FOREIGN KEY
        conn.executescript("""
            PRAGMA foreign_keys = ON;
            CREATE TABLE orgs (
                id INTEGER PRIMARY KEY,
                name TEXT NOT NULL UNIQUE
            );
            CREATE TABLE items (
                id INTEGER PRIMARY KEY,
                org_id INTEGER NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
                title TEXT NOT NULL,
                price REAL NOT NULL CHECK(price >= 0.0),
                payload BLOB,
                meta TEXT
            );
            CREATE TABLE all_types (
                id INTEGER PRIMARY KEY,
                c_null TEXT,
                c_int INTEGER,
                c_float REAL,
                c_text TEXT,
                c_blob BLOB
            );
            CREATE TABLE stream_tbl (
                id INTEGER PRIMARY KEY,
                grp TEXT NOT NULL,
                val INTEGER NOT NULL
            );
        """)

        # Verify CHECK constraint
        conn.execute("INSERT INTO orgs (id, name) VALUES (?, ?);", (1, "Acme"))
        try:
            conn.execute("INSERT INTO items (id, org_id, title, price) VALUES (1, 1, 'bad', -5.0);")
            raise AssertionError("Expected CHECK constraint failure")
        except IntegrityError:
            pass

        # Verify FOREIGN KEY constraint
        try:
            conn.execute("INSERT INTO items (id, org_id, title, price) VALUES (2, 999, 'orphan', 10.0);")
            raise AssertionError("Expected FOREIGN KEY constraint failure")
        except IntegrityError:
            pass

        # 2. Transactions + SAVEPOINT + ROLLBACK TO + COMMIT
        assert conn.autocommit is True
        conn.execute("BEGIN;")
        assert conn.autocommit is False
        conn.execute("INSERT INTO orgs (id, name) VALUES (2, 'Beta');")
        conn.execute("SAVEPOINT sp1;")
        conn.execute("INSERT INTO orgs (id, name) VALUES (3, 'GammaTemp');")
        assert conn.execute("SELECT COUNT(*) FROM orgs;").fetchone() == (3,)
        conn.execute("ROLLBACK TO sp1;")
        conn.execute("RELEASE sp1;")
        conn.execute("COMMIT;")
        assert conn.autocommit is True
        assert conn.execute("SELECT id, name FROM orgs ORDER BY id;").fetchall() == [
            (1, "Acme"),
            (2, "Beta"),
        ]

        # 3. Positional (?) and named (:name, @name, $name) params + all 5 SQLite types (BLOB w/ NUL)
        nul_blob = b"\x00\x01hello\x00world\xfe\xff\x00"
        big_int = 9_007_199_254_740_993
        utf8_txt = "caf\u00e9-\u65e5\u672c\u8a9e-\U0001f680"

        # Positional bind with all 5 types
        conn.execute(
            "INSERT INTO all_types (id, c_null, c_int, c_float, c_text, c_blob) VALUES (?, ?, ?, ?, ?, ?);",
            (1, None, big_int, 3.1415926535, utf8_txt, nul_blob),
        )
        # Named binds mixing :name, @name, $name (including repeated :n)
        conn.execute(
            "INSERT INTO all_types (id, c_null, c_int, c_float, c_text, c_blob) "
            "VALUES (:id, :n, @iv, $fv, :txt, $blob);",
            {":id": 2, ":n": None, "@iv": -42, "$fv": -0.25, ":txt": "named-ok", "$blob": b"\x00\x00"},
        )
        rows = conn.execute("SELECT id, c_null, c_int, c_float, c_text, c_blob FROM all_types ORDER BY id;").fetchall()
        assert rows[0][0] == 1
        assert rows[0][1] is None
        assert rows[0][2] == big_int
        assert math.isclose(rows[0][3], 3.1415926535, rel_tol=1e-12)
        assert rows[0][4] == utf8_txt
        assert rows[0][5] == nul_blob and len(rows[0][5]) == len(nul_blob)
        assert rows[1] == (2, None, -42, -0.25, "named-ok", b"\x00\x00")

        # Verify parameter introspection directly
        st = ctypes.c_void_p()
        assert lib.sqlite3_prepare_v2(conn._db, b"SELECT :alpha, @beta, $gamma, :alpha;", -1, ctypes.byref(st), None) == SQLITE_OK
        assert lib.sqlite3_bind_parameter_count(st) == 3
        assert lib.sqlite3_bind_parameter_index(st, b":alpha") == 1
        assert lib.sqlite3_bind_parameter_index(st, b"@beta") == 2
        assert lib.sqlite3_bind_parameter_index(st, b"$gamma") == 3
        assert lib.sqlite3_bind_int64(st, 1, 7) == SQLITE_OK
        assert lib.sqlite3_clear_bindings(st) == SQLITE_OK
        assert lib.sqlite3_step(st) == SQLITE_ROW
        assert lib.sqlite3_column_type(st, 0) == SQLITE_NULL
        lib.sqlite3_finalize(st)

        # 4. Scalar & Aggregate UDFs via ctypes.CFUNCTYPE + xDestroy
        conn.create_scalar_function(
            "py_tag",
            2,
            lambda prefix, n: f"{prefix}#{n * 3}",
            on_destroy=lambda: destroy_count.__setitem__(0, destroy_count[0] + 1),
        )
        conn.create_sum_sq_aggregate("py_sum_sq")

        assert conn.execute("SELECT py_tag('item', 14);").fetchone() == ("item#42",)

        # 5. UPSERT + RETURNING + JSON1 -> / ->>
        r1 = conn.execute(
            "INSERT INTO items (id, org_id, title, price, payload, meta) "
            "VALUES (10, 1, 'Widget', 19.5, ?, ?) "
            "RETURNING id, title, meta ->> '$.tier', meta -> '$.flags';",
            (b"\x00bin\x00", '{"tier":"gold","flags":[1,2]}'),
        ).fetchone()
        assert r1 == (10, "Widget", "gold", "[1,2]"), f"Unexpected RETURNING row: {r1}"

        r2 = conn.execute(
            "INSERT INTO items (id, org_id, title, price, payload, meta) "
            "VALUES (10, 1, 'Widget Pro', 29.5, ?, ?) "
            "ON CONFLICT(id) DO UPDATE SET "
            "  title = excluded.title, "
            "  price = items.price + excluded.price, "
            "  meta = excluded.meta "
            "RETURNING id, title, price, meta ->> '$.tier';",
            (b"\x01\x02", '{"tier":"platinum","flags":[3]}'),
        ).fetchone()
        assert r2[0] == 10 and r2[1] == "Widget Pro" and math.isclose(r2[2], 49.0) and r2[3] == "platinum"

        # 6. Insert 600 rows for aggregate UDF, window functions, and streaming cursor
        conn.execute("BEGIN;")
        for i in range(1, 601):
            grp = ("A", "B", "C")[(i - 1) % 3]
            conn.execute("INSERT INTO stream_tbl (id, grp, val) VALUES (?, ?, ?);", (i, grp, i))
        conn.execute("COMMIT;")

        # Aggregate UDF over GROUP BY (first 9 rows: A={1,4,7}->66, B={2,5,8}->93, C={3,6,9}->126)
        agg_rows = conn.execute(
            "SELECT grp, py_sum_sq(val) FROM stream_tbl WHERE id <= 9 GROUP BY grp ORDER BY grp;"
        ).fetchall()
        assert agg_rows == [("A", 66), ("B", 93), ("C", 126)], f"Unexpected agg_rows: {agg_rows}"
        # Aggregate UDF over empty set -> NULL
        assert conn.execute("SELECT py_sum_sq(val) FROM stream_tbl WHERE id < 0;").fetchone() == (None,)

        # Window functions
        win_rows = conn.execute(
            "SELECT id, grp, val, "
            "  ROW_NUMBER() OVER (PARTITION BY grp ORDER BY id) AS rn, "
            "  SUM(val) OVER (PARTITION BY grp ORDER BY id) AS run_sum "
            "FROM stream_tbl WHERE id <= 6 ORDER BY grp, id;"
        ).fetchall()
        assert win_rows == [
            (1, "A", 1, 1, 1),
            (4, "A", 4, 2, 5),
            (2, "B", 2, 1, 2),
            (5, "B", 5, 2, 7),
            (3, "C", 3, 1, 3),
            (6, "C", 6, 2, 9),
        ], f"Unexpected window rows: {win_rows}"

        # Streaming cursor across 600 rows with early finalize
        cur = conn.execute("SELECT id, val FROM stream_tbl ORDER BY id;")
        partial = []
        for _ in range(25):
            r = cur.fetchone()
            assert r is not None
            partial.append(r)
        assert partial[0] == (1, 1) and partial[-1] == (25, 25)
        assert lib.sqlite3_stmt_busy(cur._stmt) == 1
        cur.close()  # early finalize!

        # Full 600-row scan still works cleanly after early finalize
        all_600 = conn.execute("SELECT id, val FROM stream_tbl ORDER BY id;").fetchall()
        assert len(all_600) == 600 and all_600[0] == (1, 1) and all_600[-1] == (600, 600)

        # 7. Online backup via sqlite3_backup_*
        bak_conn = Connection(lib, bak_path)
        steps, pages = conn.backup_to(bak_conn, pages_per_step=1)
        assert steps >= 2 and pages >= 2
        assert bak_conn.execute("SELECT COUNT(*), SUM(val) FROM stream_tbl;").fetchone() == (600, 600 * 601 // 2)
        assert bak_conn.execute("SELECT c_blob FROM all_types WHERE id = 1;").fetchone() == (nul_blob,)
        bak_conn.close()

        # 8. Close (triggers xDestroy) & cold reopen
        conn.close()
        assert destroy_count[0] == 1, f"Expected xDestroy called once on close, got {destroy_count[0]}"

        conn2 = Connection(lib, db_path)
        assert conn2.execute("SELECT COUNT(*), SUM(val) FROM stream_tbl;").fetchone() == (600, 180300)
        assert conn2.execute("SELECT c_int, c_text, c_blob FROM all_types WHERE id = 1;").fetchone() == (
            big_int, utf8_txt, nul_blob
        )
        assert conn2.execute("SELECT title, price, meta ->> '$.tier' FROM items WHERE id = 10;").fetchone() == (
            "Widget Pro", 49.0, "platinum"
        )
        conn2.close()

        # Cold reopen of backup file as well
        bak_reopen = Connection(lib, bak_path)
        assert bak_reopen.execute("SELECT COUNT(*) FROM stream_tbl;").fetchone() == (600,)
        bak_reopen.close()

        print("[PASS] Python ctypes DB-API 2.0 driver (all checks passed)")
    finally:
        cleanup_db(db_path)
        cleanup_db(bak_path)


if __name__ == "__main__":
    run_tests()
