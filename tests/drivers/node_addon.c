/*
 * node_addon.c — Synchronous Node-API (N-API) native bridge for libsqlite_mvcc.dylib,
 * modeling better-sqlite3's synchronous execution, statement binding, streaming iteration,
 * column introspection, and JS scalar UDF callback semantics.
 */

#define NAPI_VERSION 8
#include <node_api.h>

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "mvcc_sqlite.h"

typedef struct {
    sqlite3 *db;
    napi_env env;
} NodeDb;

typedef struct {
    NodeDb *owner;
    sqlite3_stmt *stmt;
} NodeStmt;

typedef struct {
    napi_env env;
    napi_ref fn_ref;
} NodeUdfCtx;

static void throw_sqlite_err(napi_env env, sqlite3 *db, int rc, const char *fallback) {
    char buf[512];
    const char *msg = db ? sqlite3_errmsg(db) : fallback;
    snprintf(buf, sizeof(buf), "SQLite error %d: %s", rc, msg ? msg : "unknown error");
    napi_throw_error(env, "SQLITE_ERROR", buf);
}

static char *dup_napi_utf8(napi_env env, napi_value val, size_t *out_len) {
    size_t len = 0;
    if (napi_get_value_string_utf8(env, val, NULL, 0, &len) != napi_ok) return NULL;
    char *s = (char *)malloc(len + 1);
    if (!s) return NULL;
    size_t copied = 0;
    if (napi_get_value_string_utf8(env, val, s, len + 1, &copied) != napi_ok) {
        free(s);
        return NULL;
    }
    s[copied] = '\0';
    if (out_len) *out_len = copied;
    return s;
}

/* =========================================================================
 * Value Conversions: JS <-> SQLite
 * ========================================================================= */

static int bind_js_value(napi_env env, sqlite3_stmt *stmt, int idx, napi_value val) {
    napi_valuetype vt;
    if (napi_typeof(env, val, &vt) != napi_ok) return SQLITE_ERROR;

    if (vt == napi_null || vt == napi_undefined) {
        return sqlite3_bind_null(stmt, idx);
    }
    if (vt == napi_boolean) {
        bool b = false;
        napi_get_value_bool(env, val, &b);
        return sqlite3_bind_int(stmt, idx, b ? 1 : 0);
    }
    if (vt == napi_bigint) {
        int64_t iv = 0;
        bool lossless = false;
        napi_get_value_bigint_int64(env, val, &iv, &lossless);
        return sqlite3_bind_int64(stmt, idx, (sqlite3_int64)iv);
    }
    if (vt == napi_number) {
        double d = 0.0;
        napi_get_value_double(env, val, &d);
        /* Bind exact safe integers as int64 so INTEGER columns stay INTEGER */
        int64_t iv = (int64_t)d;
        if ((double)iv == d && d >= -9007199254740991.0 && d <= 9007199254740991.0) {
            return sqlite3_bind_int64(stmt, idx, (sqlite3_int64)iv);
        }
        return sqlite3_bind_double(stmt, idx, d);
    }
    if (vt == napi_string) {
        size_t len = 0;
        char *s = dup_napi_utf8(env, val, &len);
        if (!s) return SQLITE_NOMEM;
        int rc = sqlite3_bind_text(stmt, idx, s, (int)len, SQLITE_TRANSIENT);
        free(s);
        return rc;
    }
    bool is_buf = false;
    if (napi_is_buffer(env, val, &is_buf) == napi_ok && is_buf) {
        void *data = NULL;
        size_t len = 0;
        napi_get_buffer_info(env, val, &data, &len);
        return sqlite3_bind_blob(stmt, idx, data ? data : "", (int)len, SQLITE_TRANSIENT);
    }
    bool is_ta = false;
    if (napi_is_typedarray(env, val, &is_ta) == napi_ok && is_ta) {
        napi_typedarray_type tt;
        size_t len = 0;
        void *data = NULL;
        napi_value ab;
        size_t off = 0;
        if (napi_get_typedarray_info(env, val, &tt, &len, &data, &ab, &off) == napi_ok) {
            return sqlite3_bind_blob(stmt, idx, data ? data : "", (int)len, SQLITE_TRANSIENT);
        }
    }
    return SQLITE_MISUSE;
}

static bool bind_params(napi_env env, NodeStmt *ns, napi_value params_val) {
    sqlite3_clear_bindings(ns->stmt);
    if (!params_val) return true;

    napi_valuetype vt;
    if (napi_typeof(env, params_val, &vt) != napi_ok) return false;
    if (vt == napi_undefined || vt == napi_null) return true;

    bool is_arr = false;
    napi_is_array(env, params_val, &is_arr);
    if (is_arr) {
        uint32_t len = 0;
        napi_get_array_length(env, params_val, &len);
        for (uint32_t i = 0; i < len; i++) {
            napi_value elem;
            napi_get_element(env, params_val, i, &elem);
            int rc = bind_js_value(env, ns->stmt, (int)(i + 1), elem);
            if (rc != SQLITE_OK) {
                throw_sqlite_err(env, ns->owner->db, rc, "bind positional failed");
                return false;
            }
        }
        return true;
    }

    if (vt == napi_object) {
        int nparams = sqlite3_bind_parameter_count(ns->stmt);
        for (int i = 1; i <= nparams; i++) {
            const char *pname = sqlite3_bind_parameter_name(ns->stmt, i);
            if (!pname) continue;
            bool has = false;
            napi_value key_val = NULL;
            napi_create_string_utf8(env, pname, NAPI_AUTO_LENGTH, &key_val);
            napi_has_property(env, params_val, key_val, &has);
            if (!has && (pname[0] == ':' || pname[0] == '@' || pname[0] == '$')) {
                napi_create_string_utf8(env, pname + 1, NAPI_AUTO_LENGTH, &key_val);
                napi_has_property(env, params_val, key_val, &has);
            }
            if (has) {
                napi_value v = NULL;
                napi_get_property(env, params_val, key_val, &v);
                int rc = bind_js_value(env, ns->stmt, i, v);
                if (rc != SQLITE_OK) {
                    throw_sqlite_err(env, ns->owner->db, rc, "bind named failed");
                    return false;
                }
            }
        }
        return true;
    }
    return true;
}

static napi_value column_to_js(napi_env env, sqlite3_stmt *stmt, int col) {
    napi_value out = NULL;
    int t = sqlite3_column_type(stmt, col);
    switch (t) {
        case SQLITE_NULL:
            napi_get_null(env, &out);
            return out;
        case SQLITE_INTEGER: {
            sqlite3_int64 iv = sqlite3_column_int64(stmt, col);
            napi_create_int64(env, (int64_t)iv, &out);
            return out;
        }
        case SQLITE_FLOAT: {
            double dv = sqlite3_column_double(stmt, col);
            napi_create_double(env, dv, &out);
            return out;
        }
        case SQLITE_TEXT: {
            const unsigned char *txt = sqlite3_column_text(stmt, col);
            int nb = sqlite3_column_bytes(stmt, col);
            napi_create_string_utf8(env, txt ? (const char *)txt : "", (size_t)(nb > 0 ? nb : 0), &out);
            return out;
        }
        case SQLITE_BLOB: {
            const void *blob = sqlite3_column_blob(stmt, col);
            int nb = sqlite3_column_bytes(stmt, col);
            void *copy = NULL;
            napi_create_buffer_copy(env, (size_t)(nb > 0 ? nb : 0), blob ? blob : "", &copy, &out);
            return out;
        }
        default:
            napi_get_null(env, &out);
            return out;
    }
}

static napi_value row_to_js_object(napi_env env, sqlite3_stmt *stmt) {
    napi_value obj = NULL;
    napi_create_object(env, &obj);
    int ncols = sqlite3_data_count(stmt);
    for (int i = 0; i < ncols; i++) {
        const char *name = sqlite3_column_name(stmt, i);
        napi_value v = column_to_js(env, stmt, i);
        napi_set_named_property(env, obj, name ? name : "", v);
    }
    return obj;
}

/* =========================================================================
 * JS Scalar UDF Trampoline (`sqlite3_create_function_v2`)
 * ========================================================================= */

static napi_value sqlite_value_to_js(napi_env env, sqlite3_value *val) {
    napi_value out = NULL;
    int t = sqlite3_value_type(val);
    switch (t) {
        case SQLITE_NULL:
            napi_get_null(env, &out);
            return out;
        case SQLITE_INTEGER:
            napi_create_int64(env, (int64_t)sqlite3_value_int64(val), &out);
            return out;
        case SQLITE_FLOAT:
            napi_create_double(env, sqlite3_value_double(val), &out);
            return out;
        case SQLITE_TEXT: {
            const unsigned char *s = sqlite3_value_text(val);
            int nb = sqlite3_value_bytes(val);
            napi_create_string_utf8(env, s ? (const char *)s : "", (size_t)(nb > 0 ? nb : 0), &out);
            return out;
        }
        case SQLITE_BLOB: {
            const void *p = sqlite3_value_blob(val);
            int nb = sqlite3_value_bytes(val);
            void *copy = NULL;
            napi_create_buffer_copy(env, (size_t)(nb > 0 ? nb : 0), p ? p : "", &copy, &out);
            return out;
        }
        default:
            napi_get_null(env, &out);
            return out;
    }
}

static void js_udf_trampoline(sqlite3_context *ctx, int argc, sqlite3_value **argv) {
    NodeUdfCtx *uc = (NodeUdfCtx *)sqlite3_user_data(ctx);
    if (!uc || !uc->env || !uc->fn_ref) {
        sqlite3_result_error(ctx, "invalid JS UDF context", -1);
        return;
    }
    napi_env env = uc->env;
    napi_handle_scope scope = NULL;
    if (napi_open_handle_scope(env, &scope) != napi_ok) {
        sqlite3_result_error(ctx, "failed to open napi handle scope", -1);
        return;
    }

    napi_value fn = NULL;
    napi_value undef = NULL;
    napi_get_reference_value(env, uc->fn_ref, &fn);
    napi_get_undefined(env, &undef);

    napi_value stack_args[16];
    napi_value *js_args = (argc <= 16) ? stack_args : (napi_value *)malloc((size_t)argc * sizeof(napi_value));
    for (int i = 0; i < argc; i++) {
        js_args[i] = sqlite_value_to_js(env, argv[i]);
    }

    napi_value res = NULL;
    napi_status st = napi_call_function(env, undef, fn, (size_t)argc, js_args, &res);
    if (js_args != stack_args) free(js_args);

    if (st != napi_ok) {
        bool is_exc = false;
        napi_is_exception_pending(env, &is_exc);
        if (is_exc) {
            napi_value exc = NULL;
            napi_get_and_clear_last_exception(env, &exc);
            napi_value str_val = NULL;
            if (napi_coerce_to_string(env, exc, &str_val) == napi_ok) {
                size_t elen = 0;
                char *emsg = dup_napi_utf8(env, str_val, &elen);
                if (emsg) {
                    sqlite3_result_error(ctx, emsg, (int)elen);
                    free(emsg);
                } else {
                    sqlite3_result_error(ctx, "JS UDF threw exception", -1);
                }
            } else {
                sqlite3_result_error(ctx, "JS UDF threw exception", -1);
            }
        } else {
            sqlite3_result_error(ctx, "JS UDF call failed", -1);
        }
        napi_close_handle_scope(env, scope);
        return;
    }

    napi_valuetype rt;
    napi_typeof(env, res, &rt);
    if (rt == napi_null || rt == napi_undefined) {
        sqlite3_result_null(ctx);
    } else if (rt == napi_boolean) {
        bool b = false;
        napi_get_value_bool(env, res, &b);
        sqlite3_result_int(ctx, b ? 1 : 0);
    } else if (rt == napi_bigint) {
        int64_t iv = 0;
        bool lossless = false;
        napi_get_value_bigint_int64(env, res, &iv, &lossless);
        sqlite3_result_int64(ctx, (sqlite3_int64)iv);
    } else if (rt == napi_number) {
        double d = 0.0;
        napi_get_value_double(env, res, &d);
        int64_t iv = (int64_t)d;
        if ((double)iv == d && d >= -9007199254740991.0 && d <= 9007199254740991.0) {
            sqlite3_result_int64(ctx, (sqlite3_int64)iv);
        } else {
            sqlite3_result_double(ctx, d);
        }
    } else if (rt == napi_string) {
        size_t len = 0;
        char *s = dup_napi_utf8(env, res, &len);
        if (s) {
            sqlite3_result_text(ctx, s, (int)len, SQLITE_TRANSIENT);
            free(s);
        } else {
            sqlite3_result_error_nomem(ctx);
        }
    } else {
        bool is_buf = false;
        if (napi_is_buffer(env, res, &is_buf) == napi_ok && is_buf) {
            void *data = NULL;
            size_t len = 0;
            napi_get_buffer_info(env, res, &data, &len);
            sqlite3_result_blob(ctx, data ? data : "", (int)len, SQLITE_TRANSIENT);
        } else {
            sqlite3_result_error(ctx, "unsupported JS UDF return type", -1);
        }
    }
    napi_close_handle_scope(env, scope);
}

static void js_udf_destroy(void *ptr) {
    NodeUdfCtx *uc = (NodeUdfCtx *)ptr;
    if (!uc) return;
    if (uc->env && uc->fn_ref) {
        napi_delete_reference(uc->env, uc->fn_ref);
    }
    free(uc);
}

/* =========================================================================
 * Finalizers
 * ========================================================================= */

static void db_finalizer(napi_env env, void *data, void *hint) {
    (void)env;
    (void)hint;
    NodeDb *ndb = (NodeDb *)data;
    if (!ndb) return;
    if (ndb->db) {
        sqlite3_close_v2(ndb->db);
        ndb->db = NULL;
    }
    free(ndb);
}

static void stmt_finalizer(napi_env env, void *data, void *hint) {
    (void)env;
    (void)hint;
    NodeStmt *ns = (NodeStmt *)data;
    if (!ns) return;
    if (ns->stmt) {
        sqlite3_finalize(ns->stmt);
        ns->stmt = NULL;
    }
    free(ns);
}

/* =========================================================================
 * Exported N-API Functions
 * ========================================================================= */

static napi_value fn_open(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value args[1];
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    if (argc < 1) {
        napi_throw_type_error(env, NULL, "open(path) requires a filename string");
        return NULL;
    }
    char *path = dup_napi_utf8(env, args[0], NULL);
    if (!path) {
        napi_throw_type_error(env, NULL, "path must be a string");
        return NULL;
    }
    sqlite3 *db = NULL;
    int rc = sqlite3_open_v2(path, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_NOMUTEX, NULL);
    free(path);
    if (rc != SQLITE_OK || !db) {
        throw_sqlite_err(env, db, rc, "sqlite3_open_v2 failed");
        if (db) sqlite3_close_v2(db);
        return NULL;
    }
    sqlite3_busy_timeout(db, 5000);

    NodeDb *ndb = (NodeDb *)calloc(1, sizeof(NodeDb));
    ndb->db = db;
    ndb->env = env;

    napi_value ext = NULL;
    napi_create_external(env, ndb, db_finalizer, NULL, &ext);
    return ext;
}

static napi_value fn_close(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value args[1];
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    NodeDb *ndb = NULL;
    napi_get_value_external(env, args[0], (void **)&ndb);
    if (ndb && ndb->db) {
        int rc = sqlite3_close_v2(ndb->db);
        ndb->db = NULL;
        if (rc != SQLITE_OK) {
            throw_sqlite_err(env, NULL, rc, "sqlite3_close_v2 failed");
            return NULL;
        }
    }
    napi_value undef = NULL;
    napi_get_undefined(env, &undef);
    return undef;
}

static napi_value fn_in_transaction(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value args[1];
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    NodeDb *ndb = NULL;
    napi_get_value_external(env, args[0], (void **)&ndb);
    bool in_tx = (ndb && ndb->db) ? (sqlite3_get_autocommit(ndb->db) == 0) : false;
    napi_value out = NULL;
    napi_get_boolean(env, in_tx, &out);
    return out;
}

static napi_value fn_exec(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value args[2];
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    NodeDb *ndb = NULL;
    napi_get_value_external(env, args[0], (void **)&ndb);
    if (!ndb || !ndb->db) {
        napi_throw_error(env, NULL, "database is closed");
        return NULL;
    }
    char *sql = dup_napi_utf8(env, args[1], NULL);
    if (!sql) {
        napi_throw_type_error(env, NULL, "sql must be a string");
        return NULL;
    }
    char *errmsg = NULL;
    int rc = sqlite3_exec(ndb->db, sql, NULL, NULL, &errmsg);
    free(sql);
    if (rc != SQLITE_OK) {
        if (errmsg) {
            napi_throw_error(env, "SQLITE_ERROR", errmsg);
            sqlite3_free(errmsg);
        } else {
            throw_sqlite_err(env, ndb->db, rc, "sqlite3_exec failed");
        }
        return NULL;
    }
    napi_value undef = NULL;
    napi_get_undefined(env, &undef);
    return undef;
}

static napi_value fn_prepare(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value args[2];
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    NodeDb *ndb = NULL;
    napi_get_value_external(env, args[0], (void **)&ndb);
    if (!ndb || !ndb->db) {
        napi_throw_error(env, NULL, "database is closed");
        return NULL;
    }
    size_t len = 0;
    char *sql = dup_napi_utf8(env, args[1], &len);
    if (!sql) {
        napi_throw_type_error(env, NULL, "sql must be a string");
        return NULL;
    }
    sqlite3_stmt *stmt = NULL;
    const char *tail = NULL;
    int rc = sqlite3_prepare_v3(ndb->db, sql, (int)len, SQLITE_PREPARE_PERSISTENT, &stmt, &tail);
    free(sql);
    if (rc != SQLITE_OK || !stmt) {
        throw_sqlite_err(env, ndb->db, rc, "sqlite3_prepare_v3 failed");
        return NULL;
    }
    NodeStmt *ns = (NodeStmt *)calloc(1, sizeof(NodeStmt));
    ns->owner = ndb;
    ns->stmt = stmt;
    napi_value ext = NULL;
    napi_create_external(env, ns, stmt_finalizer, NULL, &ext);
    return ext;
}

static napi_value fn_stmt_finalize(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value args[1];
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    NodeStmt *ns = NULL;
    napi_get_value_external(env, args[0], (void **)&ns);
    if (ns && ns->stmt) {
        sqlite3_finalize(ns->stmt);
        ns->stmt = NULL;
    }
    napi_value undef = NULL;
    napi_get_undefined(env, &undef);
    return undef;
}

static void set_opt_str_prop(napi_env env, napi_value obj, const char *key, const char *val) {
    napi_value v = NULL;
    if (val) napi_create_string_utf8(env, val, NAPI_AUTO_LENGTH, &v);
    else napi_get_null(env, &v);
    napi_set_named_property(env, obj, key, v);
}

static napi_value fn_stmt_columns(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value args[1];
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    NodeStmt *ns = NULL;
    napi_get_value_external(env, args[0], (void **)&ns);
    if (!ns || !ns->stmt) {
        napi_throw_error(env, NULL, "statement is finalized");
        return NULL;
    }
    int ncols = sqlite3_column_count(ns->stmt);
    napi_value arr = NULL;
    napi_create_array_with_length(env, (size_t)ncols, &arr);
    for (int i = 0; i < ncols; i++) {
        napi_value meta = NULL;
        napi_create_object(env, &meta);
        set_opt_str_prop(env, meta, "name", sqlite3_column_name(ns->stmt, i));
        set_opt_str_prop(env, meta, "column", sqlite3_column_origin_name(ns->stmt, i));
        set_opt_str_prop(env, meta, "table", sqlite3_column_table_name(ns->stmt, i));
        set_opt_str_prop(env, meta, "database", sqlite3_column_database_name(ns->stmt, i));
        set_opt_str_prop(env, meta, "type", sqlite3_column_decltype(ns->stmt, i));
        napi_set_element(env, arr, (uint32_t)i, meta);
    }
    return arr;
}

static napi_value fn_stmt_run(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value args[2];
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    NodeStmt *ns = NULL;
    napi_get_value_external(env, args[0], (void **)&ns);
    if (!ns || !ns->stmt || !ns->owner || !ns->owner->db) {
        napi_throw_error(env, NULL, "statement or database is closed");
        return NULL;
    }
    sqlite3_reset(ns->stmt);
    if (argc >= 2 && !bind_params(env, ns, args[1])) return NULL;

    int rc = sqlite3_step(ns->stmt);
    while (rc == SQLITE_ROW) rc = sqlite3_step(ns->stmt);
    sqlite3_reset(ns->stmt);
    if (rc != SQLITE_DONE) {
        throw_sqlite_err(env, ns->owner->db, rc, "sqlite3_step failed");
        return NULL;
    }
    napi_value out = NULL;
    napi_create_object(env, &out);
    napi_value ch = NULL, rid = NULL;
    napi_create_int64(env, (int64_t)sqlite3_changes64(ns->owner->db), &ch);
    napi_create_int64(env, (int64_t)sqlite3_last_insert_rowid(ns->owner->db), &rid);
    napi_set_named_property(env, out, "changes", ch);
    napi_set_named_property(env, out, "lastInsertRowid", rid);
    return out;
}

static napi_value fn_stmt_get(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value args[2];
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    NodeStmt *ns = NULL;
    napi_get_value_external(env, args[0], (void **)&ns);
    if (!ns || !ns->stmt || !ns->owner || !ns->owner->db) {
        napi_throw_error(env, NULL, "statement or database is closed");
        return NULL;
    }
    sqlite3_reset(ns->stmt);
    if (argc >= 2 && !bind_params(env, ns, args[1])) return NULL;

    int rc = sqlite3_step(ns->stmt);
    if (rc == SQLITE_ROW) {
        napi_value row = row_to_js_object(env, ns->stmt);
        sqlite3_reset(ns->stmt);
        return row;
    }
    sqlite3_reset(ns->stmt);
    if (rc == SQLITE_DONE) {
        napi_value undef = NULL;
        napi_get_undefined(env, &undef);
        return undef;
    }
    throw_sqlite_err(env, ns->owner->db, rc, "sqlite3_step failed");
    return NULL;
}

static napi_value fn_stmt_all(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value args[2];
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    NodeStmt *ns = NULL;
    napi_get_value_external(env, args[0], (void **)&ns);
    if (!ns || !ns->stmt || !ns->owner || !ns->owner->db) {
        napi_throw_error(env, NULL, "statement or database is closed");
        return NULL;
    }
    sqlite3_reset(ns->stmt);
    if (argc >= 2 && !bind_params(env, ns, args[1])) return NULL;

    napi_value arr = NULL;
    napi_create_array(env, &arr);
    uint32_t idx = 0;
    int rc;
    while ((rc = sqlite3_step(ns->stmt)) == SQLITE_ROW) {
        napi_value row = row_to_js_object(env, ns->stmt);
        napi_set_element(env, arr, idx++, row);
    }
    sqlite3_reset(ns->stmt);
    if (rc != SQLITE_DONE) {
        throw_sqlite_err(env, ns->owner->db, rc, "sqlite3_step failed");
        return NULL;
    }
    return arr;
}

static napi_value fn_stmt_iter_begin(napi_env env, napi_callback_info info) {
    size_t argc = 2;
    napi_value args[2];
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    NodeStmt *ns = NULL;
    napi_get_value_external(env, args[0], (void **)&ns);
    if (!ns || !ns->stmt || !ns->owner || !ns->owner->db) {
        napi_throw_error(env, NULL, "statement or database is closed");
        return NULL;
    }
    sqlite3_reset(ns->stmt);
    if (argc >= 2 && !bind_params(env, ns, args[1])) return NULL;
    napi_value undef = NULL;
    napi_get_undefined(env, &undef);
    return undef;
}

static napi_value fn_stmt_iter_next(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value args[1];
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    NodeStmt *ns = NULL;
    napi_get_value_external(env, args[0], (void **)&ns);
    if (!ns || !ns->stmt || !ns->owner || !ns->owner->db) {
        napi_throw_error(env, NULL, "statement or database is closed");
        return NULL;
    }
    int rc = sqlite3_step(ns->stmt);
    napi_value out = NULL;
    napi_create_object(env, &out);
    if (rc == SQLITE_ROW) {
        napi_value done_v = NULL;
        napi_get_boolean(env, false, &done_v);
        napi_set_named_property(env, out, "done", done_v);
        napi_set_named_property(env, out, "value", row_to_js_object(env, ns->stmt));
        return out;
    }
    sqlite3_reset(ns->stmt);
    if (rc == SQLITE_DONE) {
        napi_value done_v = NULL;
        napi_get_boolean(env, true, &done_v);
        napi_set_named_property(env, out, "done", done_v);
        return out;
    }
    throw_sqlite_err(env, ns->owner->db, rc, "sqlite3_step failed during iterate");
    return NULL;
}

static napi_value fn_stmt_iter_close(napi_env env, napi_callback_info info) {
    size_t argc = 1;
    napi_value args[1];
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    NodeStmt *ns = NULL;
    napi_get_value_external(env, args[0], (void **)&ns);
    if (ns && ns->stmt) {
        sqlite3_reset(ns->stmt);
    }
    napi_value undef = NULL;
    napi_get_undefined(env, &undef);
    return undef;
}

static napi_value fn_register_function(napi_env env, napi_callback_info info) {
    size_t argc = 4;
    napi_value args[4];
    napi_get_cb_info(env, info, &argc, args, NULL, NULL);
    if (argc < 4) {
        napi_throw_type_error(env, NULL, "registerFunction(db, name, nArg, fn)");
        return NULL;
    }
    NodeDb *ndb = NULL;
    napi_get_value_external(env, args[0], (void **)&ndb);
    if (!ndb || !ndb->db) {
        napi_throw_error(env, NULL, "database is closed");
        return NULL;
    }
    char *name = dup_napi_utf8(env, args[1], NULL);
    int32_t n_arg = -1;
    napi_get_value_int32(env, args[2], &n_arg);

    NodeUdfCtx *uc = (NodeUdfCtx *)calloc(1, sizeof(NodeUdfCtx));
    uc->env = env;
    napi_create_reference(env, args[3], 1, &uc->fn_ref);

    int rc = sqlite3_create_function_v2(
        ndb->db, name, (int)n_arg, SQLITE_UTF8 | SQLITE_DETERMINISTIC,
        uc, js_udf_trampoline, NULL, NULL, js_udf_destroy
    );
    free(name);
    if (rc != SQLITE_OK) {
        throw_sqlite_err(env, ndb->db, rc, "sqlite3_create_function_v2 failed");
        return NULL;
    }
    napi_value undef = NULL;
    napi_get_undefined(env, &undef);
    return undef;
}

static napi_value init_addon(napi_env env, napi_value exports) {
    sqlite3_initialize();
    napi_property_descriptor props[] = {
        { "open",             NULL, fn_open,              NULL, NULL, NULL, napi_default, NULL },
        { "close",            NULL, fn_close,             NULL, NULL, NULL, napi_default, NULL },
        { "inTransaction",    NULL, fn_in_transaction,    NULL, NULL, NULL, napi_default, NULL },
        { "exec",             NULL, fn_exec,              NULL, NULL, NULL, napi_default, NULL },
        { "prepare",          NULL, fn_prepare,           NULL, NULL, NULL, napi_default, NULL },
        { "stmtFinalize",     NULL, fn_stmt_finalize,     NULL, NULL, NULL, napi_default, NULL },
        { "stmtColumns",      NULL, fn_stmt_columns,      NULL, NULL, NULL, napi_default, NULL },
        { "stmtRun",          NULL, fn_stmt_run,          NULL, NULL, NULL, napi_default, NULL },
        { "stmtGet",          NULL, fn_stmt_get,          NULL, NULL, NULL, napi_default, NULL },
        { "stmtAll",          NULL, fn_stmt_all,          NULL, NULL, NULL, napi_default, NULL },
        { "stmtIterBegin",    NULL, fn_stmt_iter_begin,   NULL, NULL, NULL, napi_default, NULL },
        { "stmtIterNext",     NULL, fn_stmt_iter_next,    NULL, NULL, NULL, napi_default, NULL },
        { "stmtIterClose",    NULL, fn_stmt_iter_close,   NULL, NULL, NULL, napi_default, NULL },
        { "registerFunction", NULL, fn_register_function, NULL, NULL, NULL, napi_default, NULL },
    };
    napi_define_properties(env, exports, sizeof(props) / sizeof(props[0]), props);
    return exports;
}

NAPI_MODULE(NODE_GYP_MODULE_NAME, init_addon)
