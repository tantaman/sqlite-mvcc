#!/usr/bin/env python3
"""
Comprehensive Symbol & Runtime Behavior Audit for build/libsqlite_mvcc.dylib.
Compares exported sqlite3_* symbols against real CPython _sqlite3, Rust rusqlite,
Go mattn/go-sqlite3, and Node better-sqlite3 requirements, AND runs side-by-side
runtime behavior probes against system libsqlite3.dylib.
"""

import ctypes
import ctypes.util
import os
import subprocess
import sys
import tempfile

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
IS_MACOS = sys.platform == "darwin"
MVCC_DYLIB = os.environ.get(
    "MVCC_SQLITE_DYLIB",
    os.path.join(REPO_ROOT, "build", "libsqlite_mvcc.dylib" if IS_MACOS else "libsqlite_mvcc.so"),
)
# The reference: macOS ships /usr/lib/libsqlite3.dylib; elsewhere use the system soname.
SYS_SQLITE = os.environ.get(
    "SYSTEM_SQLITE_LIB",
    "/usr/lib/libsqlite3.dylib" if IS_MACOS else (ctypes.util.find_library("sqlite3") or "libsqlite3.so.0"),
)

# Result codes
SQLITE_OK = 0
SQLITE_ERROR = 1
SQLITE_BUSY = 5
SQLITE_READONLY = 8
SQLITE_CANTOPEN = 14
SQLITE_CONSTRAINT = 19
SQLITE_MISUSE = 21
SQLITE_RANGE = 25
SQLITE_ROW = 100
SQLITE_DONE = 101

# Open flags
SQLITE_OPEN_READONLY = 0x00000001
SQLITE_OPEN_READWRITE = 0x00000002
SQLITE_OPEN_CREATE = 0x00000004
SQLITE_OPEN_URI = 0x00000040
SQLITE_OPEN_MEMORY = 0x00000080
SQLITE_OPEN_NOMUTEX = 0x00008000
SQLITE_OPEN_FULLMUTEX = 0x00010000

SQLITE_UTF8 = 1
SQLITE_TRANSIENT = ctypes.c_void_p(-1)

# Driver symbol matrices (core = required at link/dlopen time; ext = common features)
DRIVER_SYMBOLS = {
    "CPython _sqlite3 (3.9-3.13)": {
        "core": [
            "sqlite3_open_v2", "sqlite3_close_v2", "sqlite3_prepare_v2", "sqlite3_step",
            "sqlite3_reset", "sqlite3_finalize", "sqlite3_bind_blob", "sqlite3_bind_double",
            "sqlite3_bind_int64", "sqlite3_bind_null", "sqlite3_bind_text",
            "sqlite3_bind_parameter_count", "sqlite3_bind_parameter_name",
            "sqlite3_column_blob", "sqlite3_column_bytes", "sqlite3_column_count",
            "sqlite3_column_decltype", "sqlite3_column_double", "sqlite3_column_int64",
            "sqlite3_column_name", "sqlite3_column_text", "sqlite3_column_type",
            "sqlite3_data_count", "sqlite3_changes", "sqlite3_total_changes",
            "sqlite3_last_insert_rowid", "sqlite3_errcode", "sqlite3_extended_errcode",
            "sqlite3_errmsg", "sqlite3_errstr", "sqlite3_get_autocommit",
            "sqlite3_busy_timeout", "sqlite3_interrupt", "sqlite3_complete",
            "sqlite3_libversion", "sqlite3_libversion_number", "sqlite3_threadsafe",
            "sqlite3_create_function_v2", "sqlite3_create_collation",
            "sqlite3_aggregate_context", "sqlite3_user_data",
            "sqlite3_value_blob", "sqlite3_value_bytes", "sqlite3_value_double",
            "sqlite3_value_int64", "sqlite3_value_text", "sqlite3_value_type",
            "sqlite3_result_blob", "sqlite3_result_double", "sqlite3_result_error",
            "sqlite3_result_int64", "sqlite3_result_null", "sqlite3_result_text",
            "sqlite3_backup_init", "sqlite3_backup_step", "sqlite3_backup_finish",
            "sqlite3_backup_remaining", "sqlite3_backup_pagecount",
            "sqlite3_progress_handler", "sqlite3_set_authorizer", "sqlite3_trace",
            "sqlite3_sleep", "sqlite3_enable_shared_cache",
            "sqlite3_limit", "sqlite3_db_config", "sqlite3_stmt_readonly",
            "sqlite3_stmt_busy", "sqlite3_error_offset",
        ],
        "ext": [
            "sqlite3_trace_v2", "sqlite3_create_window_function",
            "sqlite3_blob_open", "sqlite3_blob_read", "sqlite3_blob_write",
            "sqlite3_blob_bytes", "sqlite3_blob_close",
            "sqlite3_serialize", "sqlite3_deserialize",
            "sqlite3_enable_load_extension", "sqlite3_load_extension",
            "sqlite3_config", "sqlite3_free",
        ],
    },
    "Rust rusqlite / libsqlite3-sys": {
        "core": [
            "sqlite3_open_v2", "sqlite3_close", "sqlite3_close_v2",
            "sqlite3_prepare_v2", "sqlite3_prepare_v3", "sqlite3_step",
            "sqlite3_reset", "sqlite3_finalize",
            "sqlite3_bind_null", "sqlite3_bind_int", "sqlite3_bind_int64",
            "sqlite3_bind_double", "sqlite3_bind_text", "sqlite3_bind_blob",
            "sqlite3_bind_zeroblob", "sqlite3_bind_value",
            "sqlite3_bind_parameter_count", "sqlite3_bind_parameter_index",
            "sqlite3_bind_parameter_name", "sqlite3_clear_bindings",
            "sqlite3_column_count", "sqlite3_data_count", "sqlite3_column_name",
            "sqlite3_column_decltype", "sqlite3_column_type",
            "sqlite3_column_int64", "sqlite3_column_double", "sqlite3_column_text",
            "sqlite3_column_blob", "sqlite3_column_bytes", "sqlite3_column_value",
            "sqlite3_changes", "sqlite3_changes64", "sqlite3_total_changes",
            "sqlite3_total_changes64", "sqlite3_last_insert_rowid",
            "sqlite3_errcode", "sqlite3_extended_errcode", "sqlite3_extended_result_codes",
            "sqlite3_errmsg", "sqlite3_errstr", "sqlite3_error_offset",
            "sqlite3_get_autocommit", "sqlite3_db_readonly", "sqlite3_db_filename",
            "sqlite3_db_config", "sqlite3_limit", "sqlite3_stmt_readonly",
            "sqlite3_stmt_busy", "sqlite3_stmt_status", "sqlite3_stmt_isexplain",
            "sqlite3_sql", "sqlite3_expanded_sql", "sqlite3_db_handle", "sqlite3_next_stmt",
            "sqlite3_busy_handler", "sqlite3_busy_timeout",
            "sqlite3_interrupt", "sqlite3_is_interrupted",
            "sqlite3_exec", "sqlite3_free", "sqlite3_malloc64",
            "sqlite3_libversion", "sqlite3_libversion_number", "sqlite3_sourceid",
            "sqlite3_threadsafe", "sqlite3_initialize", "sqlite3_shutdown",
            "sqlite3_db_mutex", "sqlite3_mutex_enter", "sqlite3_mutex_leave",
            "sqlite3_txn_state", "sqlite3_db_release_memory", "sqlite3_db_cacheflush",
            "sqlite3_compileoption_used", "sqlite3_compileoption_get",
        ],
        "ext": [
            "sqlite3_create_function_v2", "sqlite3_create_window_function",
            "sqlite3_create_collation_v2",
            "sqlite3_backup_init", "sqlite3_backup_step", "sqlite3_backup_finish",
            "sqlite3_backup_remaining", "sqlite3_backup_pagecount",
            "sqlite3_blob_open", "sqlite3_blob_read", "sqlite3_blob_write",
            "sqlite3_blob_bytes", "sqlite3_blob_close", "sqlite3_blob_reopen",
            "sqlite3_update_hook", "sqlite3_commit_hook", "sqlite3_rollback_hook",
            "sqlite3_trace_v2", "sqlite3_progress_handler", "sqlite3_set_authorizer",
            "sqlite3_wal_checkpoint_v2", "sqlite3_wal_hook", "sqlite3_wal_autocheckpoint",
            "sqlite3_table_column_metadata", "sqlite3_column_database_name",
            "sqlite3_column_table_name", "sqlite3_column_origin_name",
            "sqlite3_enable_load_extension", "sqlite3_load_extension",
            "sqlite3_serialize", "sqlite3_deserialize",
            "sqlite3_config", "sqlite3_stricmp", "sqlite3_strnicmp",
            "sqlite3_create_module_v2", "sqlite3_declare_vtab",
            "sqlite3_value_frombind", "sqlite3_value_subtype", "sqlite3_result_subtype",
            "sqlite3_bind_pointer", "sqlite3_value_pointer", "sqlite3_result_pointer",
            "sqlite3_normalized_sql", "sqlite3_set_last_insert_rowid",
        ],
    },
    "Go mattn/go-sqlite3": {
        "core": [
            "sqlite3_open_v2", "sqlite3_close_v2", "sqlite3_prepare_v2",
            "sqlite3_step", "sqlite3_reset", "sqlite3_finalize",
            "sqlite3_bind_null", "sqlite3_bind_int64", "sqlite3_bind_double",
            "sqlite3_bind_text", "sqlite3_bind_blob", "sqlite3_bind_parameter_count",
            "sqlite3_bind_parameter_index", "sqlite3_bind_parameter_name",
            "sqlite3_column_count", "sqlite3_column_name", "sqlite3_column_decltype",
            "sqlite3_column_type", "sqlite3_column_int64", "sqlite3_column_double",
            "sqlite3_column_text", "sqlite3_column_blob", "sqlite3_column_bytes",
            "sqlite3_changes", "sqlite3_last_insert_rowid",
            "sqlite3_errcode", "sqlite3_extended_errcode", "sqlite3_extended_result_codes",
            "sqlite3_errmsg", "sqlite3_errstr", "sqlite3_get_autocommit",
            "sqlite3_busy_timeout", "sqlite3_interrupt",
            "sqlite3_libversion", "sqlite3_libversion_number", "sqlite3_sourceid",
            "sqlite3_threadsafe", "sqlite3_free",
            "sqlite3_create_function_v2", "sqlite3_create_collation_v2",
            "sqlite3_aggregate_context", "sqlite3_user_data",
            "sqlite3_value_type", "sqlite3_value_int64", "sqlite3_value_double",
            "sqlite3_value_text", "sqlite3_value_blob", "sqlite3_value_bytes",
            "sqlite3_result_null", "sqlite3_result_int64", "sqlite3_result_double",
            "sqlite3_result_text", "sqlite3_result_blob", "sqlite3_result_error",
            "sqlite3_update_hook", "sqlite3_commit_hook", "sqlite3_rollback_hook",
            "sqlite3_set_authorizer", "sqlite3_limit", "sqlite3_db_filename",
            "sqlite3_db_mutex", "sqlite3_mutex_enter", "sqlite3_mutex_leave",
            "sqlite3_backup_init", "sqlite3_backup_step", "sqlite3_backup_finish",
            "sqlite3_backup_remaining", "sqlite3_backup_pagecount",
            "sqlite3_file_control", "sqlite3_stmt_readonly",
        ],
        "ext": [
            "sqlite3_enable_load_extension", "sqlite3_load_extension",
            "sqlite3_serialize", "sqlite3_deserialize",
            "sqlite3_wal_checkpoint_v2", "sqlite3_db_config", "sqlite3_db_readonly",
            "sqlite3_compileoption_used", "sqlite3_compileoption_get",
            "sqlite3_stricmp", "sqlite3_strnicmp", "sqlite3_sleep",
            "sqlite3_table_column_metadata", "sqlite3_column_origin_name",
        ],
    },
    "Node better-sqlite3": {
        "core": [
            "sqlite3_open_v2", "sqlite3_close", "sqlite3_prepare_v3",
            "sqlite3_step", "sqlite3_reset", "sqlite3_finalize",
            "sqlite3_bind_null", "sqlite3_bind_int", "sqlite3_bind_int64",
            "sqlite3_bind_double", "sqlite3_bind_text", "sqlite3_bind_blob",
            "sqlite3_bind_parameter_count", "sqlite3_bind_parameter_index",
            "sqlite3_bind_parameter_name", "sqlite3_clear_bindings",
            "sqlite3_column_count", "sqlite3_column_name", "sqlite3_column_decltype",
            "sqlite3_column_database_name", "sqlite3_column_table_name",
            "sqlite3_column_origin_name", "sqlite3_column_type",
            "sqlite3_column_int64", "sqlite3_column_double", "sqlite3_column_text",
            "sqlite3_column_blob", "sqlite3_column_bytes",
            "sqlite3_changes", "sqlite3_changes64", "sqlite3_last_insert_rowid",
            "sqlite3_errcode", "sqlite3_extended_errcode", "sqlite3_extended_result_codes",
            "sqlite3_errmsg", "sqlite3_get_autocommit", "sqlite3_db_readonly",
            "sqlite3_db_filename", "sqlite3_db_config", "sqlite3_limit",
            "sqlite3_stmt_readonly", "sqlite3_stmt_busy", "sqlite3_busy_timeout",
            "sqlite3_db_handle", "sqlite3_next_stmt", "sqlite3_sql", "sqlite3_expanded_sql",
            "sqlite3_free", "sqlite3_malloc", "sqlite3_malloc64",
            "sqlite3_create_function_v2", "sqlite3_create_window_function",
            "sqlite3_aggregate_context", "sqlite3_user_data", "sqlite3_context_db_handle",
            "sqlite3_value_type", "sqlite3_value_int64", "sqlite3_value_double",
            "sqlite3_value_text", "sqlite3_value_blob", "sqlite3_value_bytes",
            "sqlite3_result_null", "sqlite3_result_int64", "sqlite3_result_double",
            "sqlite3_result_text", "sqlite3_result_blob", "sqlite3_result_error",
            "sqlite3_result_error_code", "sqlite3_result_error_nomem",
            "sqlite3_result_error_toobig",
            "sqlite3_backup_init", "sqlite3_backup_step", "sqlite3_backup_finish",
            "sqlite3_backup_remaining", "sqlite3_backup_pagecount",
            "sqlite3_enable_load_extension", "sqlite3_load_extension",
            "sqlite3_trace_v2", "sqlite3_serialize", "sqlite3_deserialize",
            "sqlite3_create_module_v2", "sqlite3_declare_vtab", "sqlite3_vtab_on_conflict",
            "sqlite3_db_release_memory", "sqlite3_sleep",
        ],
        "ext": [
            "sqlite3_table_column_metadata", "sqlite3_wal_checkpoint_v2",
            "sqlite3_compileoption_used", "sqlite3_compileoption_get",
            "sqlite3_stricmp", "sqlite3_strnicmp", "sqlite3_complete",
            "sqlite3_result_text64", "sqlite3_result_blob64",
        ],
    },
}


def get_exported_symbols(dylib_path):
    # Exported definitions: Mach-O external symbols, or the ELF dynamic symbol table.
    nm_args = ["nm", "-gU"] if IS_MACOS else ["nm", "-D", "--defined-only"]
    out = subprocess.check_output(nm_args + [dylib_path], text=True)
    syms = set()
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[1] in ("T", "D", "S"):
            name = parts[2]
            if name.startswith("_"):
                name = name[1:]
            if name.startswith("sqlite3_"):
                syms.add(name)
    return syms


def setup_lib(path):
    lib = ctypes.CDLL(path)
    lib.sqlite3_libversion.restype = ctypes.c_char_p
    lib.sqlite3_libversion_number.restype = ctypes.c_int
    lib.sqlite3_sourceid.restype = ctypes.c_char_p
    lib.sqlite3_threadsafe.restype = ctypes.c_int
    lib.sqlite3_initialize.restype = ctypes.c_int
    lib.sqlite3_shutdown.restype = ctypes.c_int
    lib.sqlite3_open_v2.argtypes = [ctypes.c_char_p, ctypes.POINTER(ctypes.c_void_p), ctypes.c_int, ctypes.c_char_p]
    lib.sqlite3_open_v2.restype = ctypes.c_int
    lib.sqlite3_close.argtypes = [ctypes.c_void_p]
    lib.sqlite3_close.restype = ctypes.c_int
    lib.sqlite3_close_v2.argtypes = [ctypes.c_void_p]
    lib.sqlite3_close_v2.restype = ctypes.c_int
    lib.sqlite3_exec.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_char_p)]
    lib.sqlite3_exec.restype = ctypes.c_int
    lib.sqlite3_prepare_v2.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_char_p)]
    lib.sqlite3_prepare_v2.restype = ctypes.c_int
    lib.sqlite3_step.argtypes = [ctypes.c_void_p]
    lib.sqlite3_step.restype = ctypes.c_int
    lib.sqlite3_reset.argtypes = [ctypes.c_void_p]
    lib.sqlite3_reset.restype = ctypes.c_int
    lib.sqlite3_finalize.argtypes = [ctypes.c_void_p]
    lib.sqlite3_finalize.restype = ctypes.c_int
    lib.sqlite3_stmt_readonly.argtypes = [ctypes.c_void_p]
    lib.sqlite3_stmt_readonly.restype = ctypes.c_int
    lib.sqlite3_stmt_busy.argtypes = [ctypes.c_void_p]
    lib.sqlite3_stmt_busy.restype = ctypes.c_int
    lib.sqlite3_column_count.argtypes = [ctypes.c_void_p]
    lib.sqlite3_column_count.restype = ctypes.c_int
    lib.sqlite3_data_count.argtypes = [ctypes.c_void_p]
    lib.sqlite3_data_count.restype = ctypes.c_int
    lib.sqlite3_column_name.argtypes = [ctypes.c_void_p, ctypes.c_int]
    lib.sqlite3_column_name.restype = ctypes.c_char_p
    lib.sqlite3_column_decltype.argtypes = [ctypes.c_void_p, ctypes.c_int]
    lib.sqlite3_column_decltype.restype = ctypes.c_char_p
    lib.sqlite3_column_origin_name.argtypes = [ctypes.c_void_p, ctypes.c_int]
    lib.sqlite3_column_origin_name.restype = ctypes.c_char_p
    lib.sqlite3_column_type.argtypes = [ctypes.c_void_p, ctypes.c_int]
    lib.sqlite3_column_type.restype = ctypes.c_int
    lib.sqlite3_column_int64.argtypes = [ctypes.c_void_p, ctypes.c_int]
    lib.sqlite3_column_int64.restype = ctypes.c_int64
    lib.sqlite3_column_text.argtypes = [ctypes.c_void_p, ctypes.c_int]
    lib.sqlite3_column_text.restype = ctypes.c_char_p
    lib.sqlite3_bind_parameter_count.argtypes = [ctypes.c_void_p]
    lib.sqlite3_bind_parameter_count.restype = ctypes.c_int
    lib.sqlite3_bind_parameter_index.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
    lib.sqlite3_bind_parameter_index.restype = ctypes.c_int
    lib.sqlite3_bind_parameter_name.argtypes = [ctypes.c_void_p, ctypes.c_int]
    lib.sqlite3_bind_parameter_name.restype = ctypes.c_char_p
    lib.sqlite3_bind_int.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int]
    lib.sqlite3_bind_int.restype = ctypes.c_int
    lib.sqlite3_clear_bindings.argtypes = [ctypes.c_void_p]
    lib.sqlite3_clear_bindings.restype = ctypes.c_int
    lib.sqlite3_db_filename.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
    lib.sqlite3_db_filename.restype = ctypes.c_char_p
    lib.sqlite3_db_readonly.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
    lib.sqlite3_db_readonly.restype = ctypes.c_int
    lib.sqlite3_get_autocommit.argtypes = [ctypes.c_void_p]
    lib.sqlite3_get_autocommit.restype = ctypes.c_int
    lib.sqlite3_changes.argtypes = [ctypes.c_void_p]
    lib.sqlite3_changes.restype = ctypes.c_int
    lib.sqlite3_total_changes.argtypes = [ctypes.c_void_p]
    lib.sqlite3_total_changes.restype = ctypes.c_int
    lib.sqlite3_limit.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int]
    lib.sqlite3_limit.restype = ctypes.c_int
    lib.sqlite3_errcode.argtypes = [ctypes.c_void_p]
    lib.sqlite3_errcode.restype = ctypes.c_int
    lib.sqlite3_extended_errcode.argtypes = [ctypes.c_void_p]
    lib.sqlite3_extended_errcode.restype = ctypes.c_int
    lib.sqlite3_extended_result_codes.argtypes = [ctypes.c_void_p, ctypes.c_int]
    lib.sqlite3_extended_result_codes.restype = ctypes.c_int
    lib.sqlite3_errmsg.argtypes = [ctypes.c_void_p]
    lib.sqlite3_errmsg.restype = ctypes.c_char_p
    lib.sqlite3_errstr.argtypes = [ctypes.c_int]
    lib.sqlite3_errstr.restype = ctypes.c_char_p
    lib.sqlite3_wal_checkpoint_v2.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int, ctypes.POINTER(ctypes.c_int), ctypes.POINTER(ctypes.c_int)]
    lib.sqlite3_wal_checkpoint_v2.restype = ctypes.c_int
    lib.sqlite3_create_function_v2.argtypes = [
        ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int, ctypes.c_int,
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
    ]
    lib.sqlite3_create_function_v2.restype = ctypes.c_int
    lib.sqlite3_aggregate_context.argtypes = [ctypes.c_void_p, ctypes.c_int]
    lib.sqlite3_aggregate_context.restype = ctypes.c_void_p
    lib.sqlite3_result_int64.argtypes = [ctypes.c_void_p, ctypes.c_int64]
    lib.sqlite3_result_int64.restype = None
    lib.sqlite3_free.argtypes = [ctypes.c_void_p]
    lib.sqlite3_free.restype = None
    if hasattr(lib, "sqlite3_error_offset"):
        lib.sqlite3_error_offset.argtypes = [ctypes.c_void_p]
        lib.sqlite3_error_offset.restype = ctypes.c_int
    return lib


def probe_db_config_c(tmpdir):
    """Run a tiny C probe for variadic sqlite3_db_config (correct arm64 ABI)."""
    c_src = os.path.join(tmpdir, "probe_dbconfig.c")
    with open(c_src, "w") as f:
        f.write(r'''
#include <stdio.h>
#include <dlfcn.h>
typedef struct sqlite3 sqlite3;
typedef int (*open_fn)(const char*, sqlite3**, int, const char*);
typedef int (*close_fn)(sqlite3*);
typedef int (*cfg_fn)(sqlite3*, int, ...);
int main(int argc, char **argv) {
    void *h = dlopen(argv[1], RTLD_NOW);
    open_fn op = (open_fn)dlsym(h, "sqlite3_open_v2");
    close_fn cl = (close_fn)dlsym(h, "sqlite3_close");
    cfg_fn cfg = (cfg_fn)dlsym(h, "sqlite3_db_config");
    sqlite3 *db = NULL;
    op(":memory:", &db, 6, NULL);
    int out_fk = -1, out_def_set = -1, out_def_get = -1, out_dqs = -1;
    int r_fk = cfg(db, 1002, 1, &out_fk);
    int r_def1 = cfg(db, 1010, 1, &out_def_set);
    int r_def2 = cfg(db, 1010, -1, &out_def_get);
    int r_dqs = cfg(db, 1014, 0, &out_dqs);
    int r_main = cfg(db, 1000, "main");
    printf("fkey=(%d,%d) def_set=(%d,%d) def_get=(%d,%d) dqs=(%d,%d) maindbname=%d\n",
           r_fk, out_fk, r_def1, out_def_set, r_def2, out_def_get, r_dqs, out_dqs, r_main);
    cl(db);
    dlclose(h);
    return 0;
}
''')
    bin_path = os.path.join(tmpdir, "probe_dbconfig")
    subprocess.check_call(["clang", "-O2", c_src, "-o", bin_path])
    mvcc_out = subprocess.check_output([bin_path, MVCC_DYLIB], text=True).strip()
    sys_out = subprocess.check_output([bin_path, SYS_SQLITE], text=True).strip()
    return mvcc_out, sys_out


def probe_behaviors(name, lib, tmpdir):
    results = {}

    # 1. Version / lifecycle / threadsafe
    ver = lib.sqlite3_libversion().decode()
    try:
        tuple(int(x) for x in ver.split("."))
        ver_ok = True
    except ValueError:
        ver_ok = False
    results["libversion"] = (ver, lib.sqlite3_libversion_number(), ver_ok)
    results["threadsafe"] = lib.sqlite3_threadsafe()

    # 2. open_v2 flags: READONLY on nonexistent file
    nonexist_ro = os.path.join(tmpdir, f"{name}_nonexist_ro.db").encode()
    db = ctypes.c_void_p()
    rc = lib.sqlite3_open_v2(nonexist_ro, ctypes.byref(db), SQLITE_OPEN_READONLY, None)
    file_created = os.path.exists(nonexist_ro)
    ppdb_nonnull = bool(db.value)
    if db.value:
        lib.sqlite3_close(db)
    results["open_ro_nonexistent"] = {"rc": rc, "file_created": file_created, "ppdb_nonnull": ppdb_nonnull}

    # 3. open_v2 flags: READWRITE without CREATE on nonexistent file
    nonexist_rw = os.path.join(tmpdir, f"{name}_nonexist_rw.db").encode()
    db = ctypes.c_void_p()
    rc = lib.sqlite3_open_v2(nonexist_rw, ctypes.byref(db), SQLITE_OPEN_READWRITE, None)
    file_created = os.path.exists(nonexist_rw)
    if db.value:
        lib.sqlite3_close(db)
    results["open_rw_nocreate_nonexistent"] = {"rc": rc, "file_created": file_created}

    # 4. open_v2 invalid flags (0 and READONLY|CREATE)
    bad_path = os.path.join(tmpdir, f"{name}_badflags.db").encode()
    db = ctypes.c_void_p()
    rc0 = lib.sqlite3_open_v2(bad_path, ctypes.byref(db), 0, None)
    if db.value:
        lib.sqlite3_close(db)
    db = ctypes.c_void_p()
    rc_roc = lib.sqlite3_open_v2(bad_path, ctypes.byref(db), SQLITE_OPEN_READONLY | SQLITE_OPEN_CREATE, None)
    if db.value:
        lib.sqlite3_close(db)
    results["open_invalid_flags"] = {"rc_zero": rc0, "rc_ro_create": rc_roc}

    # 5. URI filename: file:<path>?mode=ro and file::memory:?cache=shared (run inside isolated subdir!)
    uri_base = os.path.join(tmpdir, f"{name}_uri_real.db")
    db = ctypes.c_void_p()
    assert lib.sqlite3_open_v2(uri_base.encode(), ctypes.byref(db), SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, None) == SQLITE_OK
    lib.sqlite3_exec(db, b"CREATE TABLE u(x INT); INSERT INTO u VALUES (7);", None, None, None)
    lib.sqlite3_close(db)

    uri_ro = f"file:{uri_base}?mode=ro".encode()
    db = ctypes.c_void_p()
    rc_uri_ro = lib.sqlite3_open_v2(uri_ro, ctypes.byref(db), SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_URI, None)
    ro_status = lib.sqlite3_db_readonly(db, b"main") if db.value else -99
    if db.value:
        lib.sqlite3_close(db)
    results["open_uri_mode_ro"] = {"rc": rc_uri_ro, "db_readonly": ro_status}

    uri_subdir = os.path.join(tmpdir, f"{name}_uri_cwd")
    os.makedirs(uri_subdir, exist_ok=True)
    orig_cwd = os.getcwd()
    try:
        os.chdir(uri_subdir)
        uri_mem = b"file::memory:?cache=shared"
        db1, db2 = ctypes.c_void_p(), ctypes.c_void_p()
        rc_m1 = lib.sqlite3_open_v2(uri_mem, ctypes.byref(db1), SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_URI, None)
        rc_m2 = lib.sqlite3_open_v2(uri_mem, ctypes.byref(db2), SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_URI, None)
        shared_ok = False
        if rc_m1 == SQLITE_OK and rc_m2 == SQLITE_OK:
            lib.sqlite3_exec(db1, b"CREATE TABLE sm(v INT); INSERT INTO sm VALUES (42);", None, None, None)
            st = ctypes.c_void_p()
            if lib.sqlite3_prepare_v2(db2, b"SELECT v FROM sm;", -1, ctypes.byref(st), None) == SQLITE_OK and st.value:
                if lib.sqlite3_step(st) == SQLITE_ROW and lib.sqlite3_column_int64(st, 0) == 42:
                    shared_ok = True
                lib.sqlite3_finalize(st)
        if db1.value:
            lib.sqlite3_close(db1)
        if db2.value:
            lib.sqlite3_close(db2)
        disk_files = sorted(os.listdir(uri_subdir))
    finally:
        os.chdir(orig_cwd)
    results["open_uri_shared_mem"] = {"rc1": rc_m1, "rc2": rc_m2, "shared_visible": shared_ok, "created_disk_files": bool(disk_files)}

    # Open normal DB for remaining probes
    main_path = os.path.join(tmpdir, f"{name}_main.db").encode()
    db = ctypes.c_void_p()
    assert lib.sqlite3_open_v2(main_path, ctypes.byref(db), SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_NOMUTEX, None) == SQLITE_OK
    lib.sqlite3_exec(db, b"CREATE TABLE t(id INTEGER PRIMARY KEY, name TEXT NOT NULL, val REAL);", None, None, None)
    lib.sqlite3_exec(db, b"INSERT INTO t VALUES (1, 'a', 1.5), (2, 'b', 2.5);", None, None, None)

    # 6. sqlite3_stmt_readonly across SQL kinds
    ro_cases = {}
    for label, sql in [
        ("SELECT", b"SELECT * FROM t;"),
        ("INSERT", b"INSERT INTO t VALUES (99, 'z', 9.9);"),
        ("BEGIN", b"BEGIN;"),
        ("COMMIT", b"COMMIT;"),
        ("ROLLBACK", b"ROLLBACK;"),
        ("SAVEPOINT", b"SAVEPOINT sp1;"),
        ("PRAGMA_get", b"PRAGMA foreign_keys;"),
        ("PRAGMA_set", b"PRAGMA foreign_keys = ON;"),
        ("EXPLAIN", b"EXPLAIN SELECT 1;"),
    ]:
        st = ctypes.c_void_p()
        rc = lib.sqlite3_prepare_v2(db, sql, -1, ctypes.byref(st), None)
        if rc == SQLITE_OK and st.value:
            ro_cases[label] = lib.sqlite3_stmt_readonly(st)
            lib.sqlite3_finalize(st)
        else:
            ro_cases[label] = f"ERR({rc})"
    results["stmt_readonly"] = ro_cases

    # 7. column_count & column_name BEFORE step on SELECT, PRAGMA, EXPLAIN
    col_pre = {}
    for label, sql in [
        ("SELECT", b"SELECT id, name FROM t;"),
        ("PRAGMA_table_info", b"PRAGMA table_info(t);"),
        ("PRAGMA_journal_mode", b"PRAGMA journal_mode;"),
        ("EXPLAIN", b"EXPLAIN SELECT * FROM t;"),
        ("EXPLAIN_QP", b"EXPLAIN QUERY PLAN SELECT * FROM t;"),
        ("INSERT_RET", b"INSERT INTO t VALUES (3, 'c', 3.5) RETURNING id, name;"),
    ]:
        st = ctypes.c_void_p()
        rc = lib.sqlite3_prepare_v2(db, sql, -1, ctypes.byref(st), None)
        if rc == SQLITE_OK and st.value:
            cnt = lib.sqlite3_column_count(st)
            nm0 = lib.sqlite3_column_name(st, 0)
            dc_before = lib.sqlite3_data_count(st)
            col_pre[label] = (cnt, nm0.decode() if nm0 else None, dc_before)
            lib.sqlite3_finalize(st)
        else:
            col_pre[label] = f"ERR({rc})"
    results["column_meta_before_step"] = col_pre

    # 8. Bind parameters: ?, ?3, :a, @b, $c, repeated :a
    st = ctypes.c_void_p()
    lib.sqlite3_prepare_v2(db, b"SELECT ?, ?3, :a, @b, $c, :a;", -1, ctypes.byref(st), None)
    pcount = lib.sqlite3_bind_parameter_count(st)
    pnames = [lib.sqlite3_bind_parameter_name(st, i) for i in range(1, pcount + 1)]
    pnames = [p.decode() if p else None for p in pnames]
    pidx = {k: lib.sqlite3_bind_parameter_index(st, k.encode()) for k in [":a", "@b", "$c", "?3", ":missing"]}
    lib.sqlite3_finalize(st)
    results["bind_params"] = {"count": pcount, "names": pnames, "indices": pidx}

    # 9. sqlite3_reset return code after step error (PK violation)
    st = ctypes.c_void_p()
    lib.sqlite3_prepare_v2(db, b"INSERT INTO t VALUES (1, 'dup', 0.0);", -1, ctypes.byref(st), None)
    rc_step = lib.sqlite3_step(st)
    rc_reset = lib.sqlite3_reset(st)
    lib.sqlite3_finalize(st)
    results["reset_after_step_err"] = {"step_rc": rc_step, "reset_rc": rc_reset}

    # 10. sqlite3_changes after SELECT (should NOT reset to 0!)
    lib.sqlite3_exec(db, b"INSERT INTO t VALUES (10, 'ten', 10.0);", None, None, None)
    ch_after_ins = lib.sqlite3_changes(db)
    tot_after_ins = lib.sqlite3_total_changes(db)
    lib.sqlite3_exec(db, b"SELECT * FROM t;", None, None, None)
    ch_after_sel = lib.sqlite3_changes(db)
    results["changes_after_select"] = {"after_ins": ch_after_ins, "after_sel": ch_after_sel, "total": tot_after_ins}

    # 11. Aggregate UDF on empty table (xStep never called, xFinal called once)
    STEP_CB = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_int, ctypes.POINTER(ctypes.c_void_p))
    FINAL_CB = ctypes.CFUNCTYPE(None, ctypes.c_void_p)
    agg_calls = {"step": 0, "final": 0, "ctx_was_null": None}

    @STEP_CB
    def on_step(ctx, argc, argv):
        agg_calls["step"] += 1
        lib.sqlite3_aggregate_context(ctx, 8)

    @FINAL_CB
    def on_final(ctx):
        agg_calls["final"] += 1
        p = lib.sqlite3_aggregate_context(ctx, 0)
        agg_calls["ctx_was_null"] = (p is None)
        lib.sqlite3_result_int64(ctx, 777)

    lib.sqlite3_create_function_v2(db, b"empty_agg", 1, SQLITE_UTF8, None, None, on_step, on_final, None)
    lib.sqlite3_exec(db, b"CREATE TABLE empty_tbl(x INT);", None, None, None)
    st = ctypes.c_void_p()
    lib.sqlite3_prepare_v2(db, b"SELECT empty_agg(x) FROM empty_tbl;", -1, ctypes.byref(st), None)
    empty_agg_val = None
    if lib.sqlite3_step(st) == SQLITE_ROW:
        empty_agg_val = lib.sqlite3_column_int64(st, 0)
    lib.sqlite3_finalize(st)
    results["agg_udf_empty_table"] = {"val": empty_agg_val, **agg_calls}

    # 12. sqlite3_close with unfinalized statement
    st_leak = ctypes.c_void_p()
    lib.sqlite3_prepare_v2(db, b"SELECT 1;", -1, ctypes.byref(st_leak), None)
    rc_close_busy = lib.sqlite3_close(db)
    if rc_close_busy == SQLITE_BUSY:
        lib.sqlite3_finalize(st_leak)
        rc_close_after = lib.sqlite3_close(db)
    else:
        lib.sqlite3_finalize(st_leak)
        rc_close_after = None
    results["close_with_unfinalized_stmt"] = {"close_rc": rc_close_busy, "close_after_finalize": rc_close_after}

    # 13. Misc: error_offset, mem db_filename, unknown db_readonly, stmt_busy
    db2 = ctypes.c_void_p()
    lib.sqlite3_open_v2(b":memory:", ctypes.byref(db2), SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, None)
    st = ctypes.c_void_p()
    lib.sqlite3_prepare_v2(db2, b"SELECT 1 FROMM t;", -1, ctypes.byref(st), None)
    err_off = lib.sqlite3_error_offset(db2) if hasattr(lib, "sqlite3_error_offset") else "MISSING"
    mem_fname = lib.sqlite3_db_filename(db2, b"main")
    unk_ro = lib.sqlite3_db_readonly(db2, b"nonexistent_schema")
    # stmt_busy lifecycle
    st2 = ctypes.c_void_p()
    lib.sqlite3_prepare_v2(db2, b"SELECT 1 UNION ALL SELECT 2;", -1, ctypes.byref(st2), None)
    b0 = lib.sqlite3_stmt_busy(st2)
    lib.sqlite3_step(st2)
    b1 = lib.sqlite3_stmt_busy(st2)
    lib.sqlite3_reset(st2)
    b2 = lib.sqlite3_stmt_busy(st2)
    lib.sqlite3_finalize(st2)
    lib.sqlite3_close(db2)
    results["misc"] = {
        "error_offset_syntax": err_off,
        "mem_db_filename": mem_fname.decode() if mem_fname is not None else None,
        "unknown_db_readonly": unk_ro,
        "stmt_busy_seq": (b0, b1, b2),
    }

    return results


def main():
    mvcc_syms = get_exported_symbols(MVCC_DYLIB)
    print(f"=== Exported sqlite3_* symbols in libsqlite_mvcc.dylib: {len(mvcc_syms)} ===\n")

    print("=== Driver Symbol Coverage Audit ===")
    all_missing_core = {}
    for driver, buckets in DRIVER_SYMBOLS.items():
        mc = [s for s in buckets["core"] if s not in mvcc_syms]
        me = [s for s in buckets["ext"] if s not in mvcc_syms]
        present_core = len(buckets["core"]) - len(mc)
        present_ext = len(buckets["ext"]) - len(me)
        print(f"\n[{driver}]")
        print(f"  Core: {present_core}/{len(buckets['core'])} present | Missing ({len(mc)}): {', '.join(mc) if mc else 'NONE'}")
        print(f"  Ext : {present_ext}/{len(buckets['ext'])} present | Missing ({len(me)}): {', '.join(me) if me else 'NONE'}")
        for s in mc:
            all_missing_core.setdefault(s, []).append(driver)

    print("\n=== Side-by-Side Behavioral Probes (MVCC vs System libsqlite3) ===")
    mvcc_lib = setup_lib(MVCC_DYLIB)
    sys_lib = setup_lib(SYS_SQLITE)

    with tempfile.TemporaryDirectory(prefix="mvcc_drv_audit_") as tmpdir:
        mvcc_res = probe_behaviors("mvcc", mvcc_lib, tmpdir)
        sys_res = probe_behaviors("sys", sys_lib, tmpdir)
        mvcc_cfg, sys_cfg = probe_db_config_c(tmpdir)
        mvcc_res["db_config_variadic_c"] = mvcc_cfg
        sys_res["db_config_variadic_c"] = sys_cfg

    for key in sys_res:
        m = mvcc_res[key]
        s = sys_res[key]
        status = "MATCH" if m == s else "DIFF "
        print(f"  [{status}] {key}:")
        if m == s:
            print(f"         both = {m}")
        else:
            print(f"         mvcc = {m}")
            print(f"         sys  = {s}")


if __name__ == "__main__":
    main()
