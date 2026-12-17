#define _POSIX_C_SOURCE 200809L

#include "../sqlite/sql_ext.h"

#include <errno.h>
#include <float.h>
#include <math.h>
#include <pthread.h>
#include <sqlite3.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ============================================================================
 * Differential Test Harness vs System SQLite 3.51.0
 * ============================================================================ */

static int g_total = 0;
static int g_pass  = 0;
static int g_fail  = 0;

static ExtVal v_null(void) {
    ExtVal v = { EXT_NULL, 0, 0.0, NULL, 0, EXT_SUBTYPE_NONE };
    return v;
}

static ExtVal v_int(int64_t x) {
    ExtVal v = { EXT_INT, x, 0.0, NULL, 0, EXT_SUBTYPE_NONE };
    return v;
}

static ExtVal v_real(double x) {
    ExtVal v = { EXT_REAL, 0, x, NULL, 0, EXT_SUBTYPE_NONE };
    return v;
}

static ExtVal v_text(const char *s) {
    ExtVal v = { EXT_TEXT, 0, 0.0, (char *)s, s ? strlen(s) : 0, EXT_SUBTYPE_NONE };
    return v;
}

static ExtVal v_text_len(const char *s, size_t len) {
    ExtVal v = { EXT_TEXT, 0, 0.0, (char *)s, len, EXT_SUBTYPE_NONE };
    return v;
}

static ExtVal v_blob(const void *p, size_t len) {
    ExtVal v = { EXT_BLOB, 0, 0.0, (char *)p, len, EXT_SUBTYPE_NONE };
    return v;
}

static void print_val(const ExtVal *v) {
    switch (v->type) {
        case EXT_NULL: printf("NULL"); break;
        case EXT_INT:  printf("INT(%lld)", (long long)v->i); break;
        case EXT_REAL: printf("REAL(%.17g)", v->r); break;
        case EXT_TEXT:
            printf("TEXT(%zu,\"", v->len);
            for (size_t i = 0; i < v->len; i++) {
                unsigned char c = (unsigned char)v->s[i];
                if (c >= 0x20 && c < 0x7f) putchar((int)c);
                else printf("\\x%02x", c);
            }
            printf("\")");
            break;
        case EXT_BLOB: printf("BLOB(%zu)", v->len); break;
    }
}

/* Bind ExtVal array into a prepared SQLite statement (1-indexed parameters). */
static int bind_args(sqlite3_stmt *stmt, const ExtVal *args, int n_args) {
    for (int i = 0; i < n_args; i++) {
        int rc = SQLITE_OK;
        switch (args[i].type) {
            case EXT_NULL:
                rc = sqlite3_bind_null(stmt, i + 1);
                break;
            case EXT_INT:
                rc = sqlite3_bind_int64(stmt, i + 1, args[i].i);
                break;
            case EXT_REAL:
                rc = sqlite3_bind_double(stmt, i + 1, args[i].r);
                break;
            case EXT_TEXT:
                rc = sqlite3_bind_text(stmt, i + 1, args[i].s ? args[i].s : "",
                                       (int)args[i].len, SQLITE_TRANSIENT);
                break;
            case EXT_BLOB:
                rc = sqlite3_bind_blob(stmt, i + 1, args[i].s ? args[i].s : "",
                                       (int)args[i].len, SQLITE_TRANSIENT);
                break;
        }
        if (rc != SQLITE_OK) return -1;
    }
    return 0;
}

/* Evaluate an SQL expression with bound parameters on real SQLite 3.51.0.
 * Returns 0 on success (result in *ref_out), -1 on SQLite runtime error. */
static int eval_sqlite_ref(sqlite3 *db, const char *sql,
                           const ExtVal *args, int n_args, ExtVal *ref_out) {
    memset(ref_out, 0, sizeof(*ref_out));
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return -1;
    }
    if (bind_args(stmt, args, n_args) != 0) {
        sqlite3_finalize(stmt);
        return -1;
    }
    int rc = sqlite3_step(stmt);
    if (rc != SQLITE_ROW) {
        sqlite3_finalize(stmt);
        return -1;
    }
    int ctype = sqlite3_column_type(stmt, 0);
    switch (ctype) {
        case SQLITE_NULL:
            ref_out->type = EXT_NULL;
            break;
        case SQLITE_INTEGER:
            ref_out->type = EXT_INT;
            ref_out->i = sqlite3_column_int64(stmt, 0);
            break;
        case SQLITE_FLOAT:
            ref_out->type = EXT_REAL;
            ref_out->r = sqlite3_column_double(stmt, 0);
            break;
        case SQLITE_TEXT: {
            const unsigned char *txt = sqlite3_column_text(stmt, 0);
            int n = sqlite3_column_bytes(stmt, 0);
            ref_out->type = EXT_TEXT;
            ref_out->len = (size_t)n;
            ref_out->s = (char *)malloc((size_t)n + 1);
            if (n > 0 && txt) memcpy(ref_out->s, txt, (size_t)n);
            ref_out->s[n] = '\0';
            break;
        }
        case SQLITE_BLOB: {
            const void *b = sqlite3_column_blob(stmt, 0);
            int n = sqlite3_column_bytes(stmt, 0);
            ref_out->type = EXT_BLOB;
            ref_out->len = (size_t)n;
            ref_out->s = (char *)malloc((size_t)n + 1);
            if (n > 0 && b) memcpy(ref_out->s, b, (size_t)n);
            ref_out->s[n] = '\0';
            break;
        }
    }
    sqlite3_finalize(stmt);
    return 0;
}

static int vals_equal(const ExtVal *a, const ExtVal *b, double real_tol) {
    if (a->type != b->type) return 0;
    switch (a->type) {
        case EXT_NULL:
            return 1;
        case EXT_INT:
            return a->i == b->i;
        case EXT_REAL:
            if (isinf(a->r) && isinf(b->r)) return (a->r < 0) == (b->r < 0);
            if (isnan(a->r) && isnan(b->r)) return 1;
            return fabs(a->r - b->r) <= real_tol * (1.0 + fabs(b->r));
        case EXT_TEXT:
        case EXT_BLOB:
            if (a->len != b->len) return 0;
            if (a->len == 0) return 1;
            return memcmp(a->s, b->s, a->len) == 0;
    }
    return 0;
}

/* Build `SELECT fn(?1, ?2, ...)` and compare sql_ext_call against SQLite 3.51.0. */
static void diff_fn(sqlite3 *db, const char *label, const char *fn,
                    const ExtVal *args, int n_args) {
    g_total++;
    char sql[512];
    size_t pos = (size_t)snprintf(sql, sizeof(sql), "SELECT %s(", fn);
    for (int i = 0; i < n_args; i++) {
        pos += (size_t)snprintf(sql + pos, sizeof(sql) - pos, "%s?%d",
                                i > 0 ? "," : "", i + 1);
    }
    snprintf(sql + pos, sizeof(sql) - pos, ")");

    ExtVal ref_out;
    int ref_rc = eval_sqlite_ref(db, sql, args, n_args, &ref_out);

    ExtVal got_out;
    char errbuf[256] = {0};
    int got_rc = sql_ext_call(fn, args, n_args, &got_out, errbuf, sizeof(errbuf));

    int ok = 0;
    if (ref_rc != 0 && got_rc != 0) {
        ok = (errbuf[0] != '\0');
    } else if (ref_rc == 0 && got_rc == 0) {
        ok = vals_equal(&got_out, &ref_out, 1e-9);
    }

    if (ok) {
        g_pass++;
    } else {
        g_fail++;
        printf("FAIL [%s] %s: ", label, fn);
        if (ref_rc != 0) printf("ref=ERROR");
        else { printf("ref="); print_val(&ref_out); }
        printf(" vs ");
        if (got_rc != 0) printf("got=ERROR(\"%s\")", errbuf);
        else { printf("got="); print_val(&got_out); }
        printf("\n");
    }

    ext_val_free(&ref_out);
    ext_val_free(&got_out);
}

/* Record one comparison of `got` (or its error) against a fixed golden value. */
static void expect_val(const char *label, const char *what, int got_rc,
                       const ExtVal *got, const char *errbuf, const ExtVal *exp) {
    g_total++;
    if (got_rc == 0 && vals_equal(got, exp, 1e-9)) {
        g_pass++;
        return;
    }
    g_fail++;
    printf("FAIL [%s] %s: expected=", label, what);
    print_val(exp);
    printf(" vs ");
    if (got_rc != 0) printf("got=ERROR(\"%s\")", errbuf);
    else { printf("got="); print_val(got); }
    printf("\n");
}

static void expect_fn(const char *label, const char *fn, const ExtVal *args,
                      int n_args, ExtVal expected) {
    ExtVal got_out;
    char errbuf[256] = {0};
    int got_rc = sql_ext_call(fn, args, n_args, &got_out, errbuf, sizeof(errbuf));
    expect_val(label, fn, got_rc, &got_out, errbuf, &expected);
    ext_val_free(&got_out);
}

/* Compare with the selected reference output if the system SQLite release
 * predates the behavior under test (for example 3.45.1 on Ubuntu 24.04). */
static void diff_fn_or_expect(sqlite3 *db, const char *label, const char *fn,
                              const ExtVal *args, int n_args,
                              int min_sqlite_ver, ExtVal expected) {
    if (sqlite3_libversion_number() >= min_sqlite_ver)
        diff_fn(db, label, fn, args, n_args);
    else
        expect_fn(label, fn, args, n_args, expected);
}

static void diff_fn_or_expect_text(sqlite3 *db, const char *label, const char *fn,
                                   const ExtVal *args, int n_args,
                                   int min_sqlite_ver, const char *expected_text) {
    diff_fn_or_expect(db, label, fn, args, n_args, min_sqlite_ver, v_text(expected_text));
}

/* Compare sql_ext_json_arrow AND sql_ext_call("json_arrow"/"json_arrow2") vs SQLite `->`/`->>`. */
static void diff_arrow(sqlite3 *db, const char *label,
                       ExtVal lhs, ExtVal rhs, int unquote) {
    g_total++;
    const char *sql = unquote ? "SELECT ?1 ->> ?2" : "SELECT ?1 -> ?2";
    ExtVal args[2] = { lhs, rhs };

    ExtVal ref_out;
    int ref_rc = eval_sqlite_ref(db, sql, args, 2, &ref_out);

    ExtVal got_out;
    char errbuf[256] = {0};
    int got_rc = sql_ext_json_arrow(&lhs, &rhs, unquote, &got_out, errbuf, sizeof(errbuf));

    ExtVal got_wrap;
    char errbuf2[256] = {0};
    int got_rc2 = sql_ext_call(unquote ? "json_arrow2" : "json_arrow",
                               args, 2, &got_wrap, errbuf2, sizeof(errbuf2));

    int ok = 0;
    if (ref_rc != 0 && got_rc != 0 && got_rc2 != 0) {
        ok = (errbuf[0] != '\0' && errbuf2[0] != '\0');
    } else if (ref_rc == 0 && got_rc == 0 && got_rc2 == 0) {
        ok = vals_equal(&got_out, &ref_out, 1e-9) && vals_equal(&got_wrap, &ref_out, 1e-9);
    }

    if (ok) {
        g_pass++;
    } else {
        g_fail++;
        printf("FAIL [%s] %s: ", label, unquote ? "->>" : "->");
        if (ref_rc != 0) printf("ref=ERROR");
        else { printf("ref="); print_val(&ref_out); }
        printf(" vs ");
        if (got_rc != 0) printf("got=ERROR(\"%s\")", errbuf);
        else { printf("got="); print_val(&got_out); }
        printf("\n");
    }

    ext_val_free(&ref_out);
    ext_val_free(&got_out);
    ext_val_free(&got_wrap);
}

/* diff_arrow when system SQLite is >= min_sqlite_ver; otherwise check both
 * entry points against the SQLite 3.51.0 golden value. */
static void diff_arrow_or_expect(sqlite3 *db, const char *label,
                                 ExtVal lhs, ExtVal rhs, int unquote,
                                 int min_sqlite_ver, ExtVal expected) {
    if (sqlite3_libversion_number() >= min_sqlite_ver) {
        diff_arrow(db, label, lhs, rhs, unquote);
        return;
    }
    const char *op = unquote ? "->>" : "->";
    ExtVal args[2] = { lhs, rhs };
    ExtVal got_out;
    char errbuf[256] = {0};
    int got_rc = sql_ext_json_arrow(&lhs, &rhs, unquote, &got_out, errbuf, sizeof(errbuf));
    expect_val(label, op, got_rc, &got_out, errbuf, &expected);
    ext_val_free(&got_out);
    ExtVal got_wrap;
    char errbuf2[256] = {0};
    int got_rc2 = sql_ext_call(unquote ? "json_arrow2" : "json_arrow",
                               args, 2, &got_wrap, errbuf2, sizeof(errbuf2));
    expect_val(label, unquote ? "json_arrow2" : "json_arrow", got_rc2, &got_wrap, errbuf2, &expected);
    ext_val_free(&got_wrap);
}

static void check_cond(const char *label, int cond) {
    g_total++;
    if (cond) {
        g_pass++;
    } else {
        g_fail++;
        printf("FAIL [%s]\n", label);
    }
}

/* ============================================================================
 * Test Groups
 * ============================================================================ */

static void test_dispatcher(void) {
    const char *known[] = {
        "date", "DATE", "Date", "time", "datetime", "julianday", "unixepoch", "strftime",
        "json", "JSON", "json_valid", "json_type", "json_extract",
        "json_arrow", "json_arrow2", "json_object", "json_array",
        "json_array_length", "json_set", "json_insert", "json_replace",
        "json_remove", "json_quote", "json_patch",
        "printf", "PRINTF", "format", "FORMAT"
    };
    for (size_t i = 0; i < sizeof(known) / sizeof(known[0]); i++) {
        check_cond(known[i], sql_ext_is_func(known[i]) == 1);
    }
    check_cond("unknown_func", sql_ext_is_func("no_such_ext_func") == 0);
    check_cond("null_func_name", sql_ext_is_func(NULL) == 0);

    ExtVal out;
    char err[128] = {0};
    int rc = sql_ext_call("unknown_fn", NULL, 0, &out, err, sizeof(err));
    check_cond("call_unknown_errors", rc == -1 && err[0] != '\0' && out.type == EXT_NULL);

    /* Cached handles cross the native ABI. Callers can discard results
     * and supply either a short diagnostic buffer or none at all. */
    const void *fn = sql_ext_find("JsOn_ExTrAcT");
    check_cond("lookup_case_fold", fn && fn == sql_ext_find("json_extract"));
    check_cond("lookup_unknown", !sql_ext_find("jsOn-extract"));
    char bytes[] = {'[', '4', '2', ']'};
    ExtVal args[] = {v_text_len(bytes, sizeof(bytes)), v_text("$[0]")};
    rc = sql_ext_call_found(fn, args, 2, &out, NULL, 0);
    check_cond("call_found_no_terminator", rc == 0 && out.type == EXT_INT && out.i == 42);
    ext_val_free(&out);
    rc = sql_ext_call_found(fn, NULL, 1, &out, err, 2);
    check_cond("call_found_bad_args", rc == -1 && err[0] && !err[1] && out.type == EXT_NULL);
    rc = sql_ext_call("json", args, 1, NULL, NULL, 0);
    check_cond("call_discard_result", rc == 0);
    rc = sql_ext_call("json", args, 1, &out, NULL, 0);
    check_cond("call_owned_result", rc == 0 && out.type == EXT_TEXT
               && out.s != bytes && out.s[out.len] == '\0' && out.len == sizeof(bytes));
    ext_val_free(&out);
    ext_val_free(&out);
    check_cond("free_resets_result", out.type == EXT_NULL && !out.s && !out.len && !out.subtype);
    ext_val_free(NULL);
    out = v_int(99);
    check_cond("numeric_decline_preserves_result",
               !sql_ext_printf_numeric(fn, "%.2f", 4, 1.25, &out)
               && out.type == EXT_INT && out.i == 99);

    /* The empty text result must remain independently freeable even when
       the caller reuses an input descriptor as the output. */
    char fmt[] = {'%', '*', '.', '*', 's'};
    ExtVal fmt_arg = v_text_len(fmt, sizeof(fmt));
    rc = sql_ext_call("format", &fmt_arg, 1, &fmt_arg, NULL, 64);
    check_cond("missing_width_precision_and_value", rc == 0 && fmt_arg.type == EXT_TEXT
               && fmt_arg.len == 0 && fmt_arg.s && fmt_arg.s[0] == '\0' && fmt_arg.s != fmt);
    ext_val_free(&fmt_arg);
    rc = sql_ext_call("json", args, 1, NULL, NULL, 64);
    check_cond("null_error_and_result", rc == 0);
    ExtVal paths[] = {v_text("[1]"), v_text("$"), v_text("bad path")};
    rc = sql_ext_call("json_remove", paths, 3, &out, NULL, 64);
    check_cond("removed_root_still_checks_paths", rc == -1 && out.type == EXT_NULL);
    paths[1] = v_null();
    rc = sql_ext_call("json_remove", paths, 3, &out, err, sizeof(err));
    check_cond("null_remove_path_cancels", rc == 0 && out.type == EXT_NULL && !err[0]);

    char text[] = {'"', 'a', '\\', 'u', '0', '0', '0', '0', 'b', '"'};
    ExtVal doc = v_text_len(text, sizeof(text)), path = v_text("$");
    rc = sql_ext_json_arrow(&doc, &path, 1, &out, err, sizeof(err));
    memset(text, 'x', sizeof(text));
    check_cond("arrow_owns_decoded_text", rc == 0 && out.type == EXT_TEXT
               && out.len == 3 && out.s && !memcmp(out.s, "a\0b", 4));
    ext_val_free(&out);
}

static void test_datetime(sqlite3 *db) {
    /* Basic parsing & formats */
    { ExtVal a[] = { v_text("2024-06-15") };
      diff_fn(db, "date_basic", "date", a, 1);
      diff_fn(db, "datetime_from_date", "datetime", a, 1);
      diff_fn(db, "time_from_date", "time", a, 1);
      diff_fn(db, "jd_from_date", "julianday", a, 1);
      diff_fn(db, "unix_from_date", "unixepoch", a, 1); }

    { ExtVal a[] = { v_text("2024-06-15 13:45:59") };
      diff_fn(db, "date_full", "date", a, 1);
      diff_fn(db, "time_full", "time", a, 1);
      diff_fn(db, "datetime_full", "datetime", a, 1);
      diff_fn(db, "jd_full", "julianday", a, 1);
      diff_fn(db, "unix_full", "unixepoch", a, 1); }

    { ExtVal a[] = { v_text("2024-06-15T13:45:59.789Z") };
      diff_fn(db, "iso_T_Z_dt", "datetime", a, 1);
      diff_fn(db, "iso_T_Z_jd", "julianday", a, 1); }

    { ExtVal a[] = { v_text("2024-06-15T13:45:59.789Z"), v_text("subsec") };
      diff_fn(db, "iso_subsec_dt", "datetime", a, 2);
      diff_fn(db, "iso_subsec_time", "time", a, 2);
      diff_fn(db, "iso_subsec_unix", "unixepoch", a, 2);
      diff_fn(db, "iso_subsec_date", "date", a, 2); }

    { ExtVal a[] = { v_text("2024-01-01 01:02:03.456"), v_text("subsecond") };
      diff_fn(db, "subsecond_alias", "time", a, 2); }

    { ExtVal a[] = { v_text("2024-01-01T12:00:00+02:30") };
      diff_fn(db, "tz_plus", "datetime", a, 1); }

    { ExtVal a[] = { v_text("2024-01-01T12:00:00-05:00") };
      diff_fn(db, "tz_minus", "datetime", a, 1); }

    { ExtVal a[] = { v_text("2024-01-01 08:30") };
      diff_fn(db, "date_hhmm", "datetime", a, 1); }

    { ExtVal a[] = { v_text("12:34:56.789"), v_text("subsec") };
      diff_fn(db, "time_only_dt", "datetime", a, 2);
      diff_fn(db, "time_only_jd", "julianday", a, 2); }

    { ExtVal a[] = { v_text("09:15") };
      diff_fn(db, "time_only_hhmm", "datetime", a, 1); }

    /* Rounding / clamping sub-millisecond fractional seconds */
    { ExtVal a[] = { v_text("2024-01-01 23:59:59.9999"), v_text("subsec") };
      /* SQLite < 3.49.0 rounds up to "23:59:60.000" */
      diff_fn_or_expect_text(db, "ms_clamp_9999", "datetime", a, 2, 3049000,
                             "2024-01-01 23:59:59.999"); }
    { ExtVal a[] = { v_text("2024-01-01 00:00:00.5004"), v_text("subsec") };
      diff_fn(db, "ms_round_down", "datetime", a, 2); }
    { ExtVal a[] = { v_text("2024-01-01 00:00:00.5006"), v_text("subsec") };
      diff_fn(db, "ms_round_up", "datetime", a, 2); }

    /* Julian day & Unix epoch & auto */
    { ExtVal a[] = { v_real(2451545.0) };
      diff_fn(db, "jd_num_j2000", "datetime", a, 1); }
    { ExtVal a[] = { v_text("2451545.0") };
      diff_fn(db, "jd_str_j2000", "datetime", a, 1); }
    { ExtVal a[] = { v_int(2451545), v_text("julianday") };
      diff_fn(db, "jd_modifier", "datetime", a, 2); }
    { ExtVal a[] = { v_int(1704067200), v_text("unixepoch") };
      diff_fn(db, "unixepoch_int", "datetime", a, 2); }
    { ExtVal a[] = { v_text("1704067200"), v_text("unixepoch"), v_text("+1 day") };
      diff_fn(db, "unixepoch_str_plus_day", "datetime", a, 3); }
    { ExtVal a[] = { v_real(1704067200.5), v_text("unixepoch"), v_text("subsec") };
      diff_fn(db, "unixepoch_frac", "datetime", a, 3); }
    { ExtVal a[] = { v_text("1704067200"), v_text("+1 day"), v_text("unixepoch") };
      diff_fn(db, "unixepoch_late_invalid", "datetime", a, 3); }

    /* 'auto' boundary cases */
    { ExtVal a[] = { v_real(2460311.0), v_text("auto") };
      diff_fn(db, "auto_jd", "datetime", a, 2); }
    { ExtVal a[] = { v_int(1704067200), v_text("auto") };
      diff_fn(db, "auto_unix", "datetime", a, 2); }
    { ExtVal a[] = { v_real(0.0), v_text("auto") };
      diff_fn(db, "auto_zero", "datetime", a, 2); }
    { ExtVal a[] = { v_real(-0.5), v_text("auto") };
      diff_fn(db, "auto_neg_half", "datetime", a, 2); }
    { ExtVal a[] = { v_real(5373484.499), v_text("auto") };
      diff_fn(db, "auto_max_jd", "datetime", a, 2); }
    { ExtVal a[] = { v_real(5373484.5), v_text("auto") };
      diff_fn(db, "auto_min_unix_hi", "datetime", a, 2); }
    { ExtVal a[] = {v_real(253402300799.5), v_text("auto")};
      diff_fn(db, "auto_after_last_second", "unixepoch", a, 2); }
    { ExtVal a[] = {v_real(253402300799.5), v_text("unixepoch"), v_text("subsecond")};
      diff_fn(db, "explicit_epoch_last_second", "unixepoch", a, 3); }
    /* Some C builds multiply and then round again while adding the
     * offset. Preserve the fraction before rounding to milliseconds. */
    { ExtVal a[] = {v_real(179556784542.05347), v_text("unixepoch"), v_text("subsec")};
      expect_fn("epoch_round_once", "datetime", a, 3, v_text("7659-12-05 12:35:42.053")); }
    { ExtVal a[] = {v_real(-0.25), v_text("UNIXEPOCH"), v_text("SuBsEc")};
      diff_fn(db, "epoch_fractional", "unixepoch", a, 3);
      diff_fn(db, "epoch_floor", "unixepoch", a, 2);
      diff_fn(db, "epoch_julian", "julianday", a, 2); }
    { ExtVal a[] = {v_int(2451545), v_text("julianday")};
      diff_fn(db, "julian_epoch", "unixepoch", a, 2); }
    { ExtVal a[] = {v_text("2024-01-01 01:02:03.456"), v_text("subsecond")};
      diff_fn(db, "epoch_iso_fraction", "unixepoch", a, 2); }

    /* Arithmetic modifiers: rollover, floor, ceiling, fractional, plural */
    { ExtVal a[] = { v_text("2024-01-31"), v_text("+1 month") };
      diff_fn(db, "month_rollover_leap", "date", a, 2); }
    { ExtVal a[] = { v_text("2023-01-31"), v_text("+1 month") };
      diff_fn(db, "month_rollover_nonleap", "date", a, 2); }
    { ExtVal a[] = { v_text("2024-01-31"), v_text("+1 month"), v_text("floor") };
      diff_fn_or_expect_text(db, "month_floor", "date", a, 3, 3046000, "2024-02-29"); }
    { ExtVal a[] = { v_text("2024-01-31"), v_text("+1 month"), v_text("ceiling") };
      diff_fn_or_expect_text(db, "month_ceiling", "date", a, 3, 3046000, "2024-03-02"); }
    { ExtVal a[] = { v_text("2024-02-29"), v_text("+1 year") };
      diff_fn(db, "year_leap_rollover", "date", a, 2); }
    { ExtVal a[] = { v_text("2024-02-29"), v_text("+1 year"), v_text("floor") };
      diff_fn_or_expect_text(db, "year_leap_floor", "date", a, 3, 3046000, "2025-02-28"); }
    { ExtVal a[] = { v_text("2024-03-31"), v_text("-1 month") };
      diff_fn(db, "neg_month_rollover", "date", a, 2); }
    { ExtVal a[] = { v_text("2024-01-01"), v_text("+1.5 months") };
      diff_fn(db, "frac_months", "datetime", a, 2); }
    { ExtVal a[] = { v_text("2024-01-01"), v_text("+1.5 years") };
      diff_fn(db, "frac_years", "datetime", a, 2); }
    { ExtVal a[] = { v_text("2024-01-01 00:00:00"),
                     v_text("+1 year"), v_text("+2 years"),
                     v_text("+1 month"), v_text("+2 months"),
                     v_text("+1 day"), v_text("+2 days"),
                     v_text("+1 hour"), v_text("+2 hours"),
                     v_text("+1 minute"), v_text("+2 minutes"),
                     v_text("+1 second"), v_text("+2 seconds") };
      diff_fn(db, "all_units_chained", "datetime", a, 13); }
    { ExtVal a[] = { v_text("2024-01-01 00:00:00"), v_text("-0001-02-03 04:05:06") };
      diff_fn(db, "timeshift_neg_full", "datetime", a, 2); }
    { ExtVal a[] = { v_text("2024-01-01 00:00:00"), v_text("+01:30:45.500"), v_text("subsec") };
      diff_fn(db, "timeshift_hms", "datetime", a, 3); }

    /* Start of year/month/day & weekday */
    { ExtVal a[] = { v_text("2024-06-15 14:30:45"), v_text("start of year") };
      diff_fn(db, "start_of_year", "datetime", a, 2); }
    { ExtVal a[] = { v_text("2024-06-15 14:30:45"), v_text("START OF MONTH") };
      diff_fn(db, "start_of_month_upper", "datetime", a, 2); }
    { ExtVal a[] = { v_text("2024-06-15 14:30:45"), v_text("start of day") };
      diff_fn(db, "start_of_day", "datetime", a, 2); }
    { ExtVal a[] = { v_text("2024-01-01"), v_text("weekday 0") };
      diff_fn(db, "weekday_0", "date", a, 2); }
    { ExtVal a[] = { v_text("2024-01-01"), v_text("weekday 1") };
      diff_fn(db, "weekday_1", "date", a, 2); }
    { ExtVal a[] = { v_text("2024-01-01"), v_text("weekday 6") };
      diff_fn(db, "weekday_6", "date", a, 2); }

    /* localtime & utc */
    { ExtVal a[] = { v_text("2024-06-15 12:00:00"), v_text("localtime") };
      diff_fn(db, "localtime_summer", "datetime", a, 2); }
    { ExtVal a[] = { v_text("2024-01-15 12:00:00"), v_text("localtime") };
      diff_fn(db, "localtime_winter", "datetime", a, 2); }
    { ExtVal a[] = { v_text("2024-06-15 12:00:00"), v_text("localtime"), v_text("utc") };
      diff_fn(db, "localtime_utc_rt", "datetime", a, 3); }
    { ExtVal a[] = { v_text("2024-01-15 12:00:00"), v_text("utc") };
      diff_fn(db, "utc_winter", "datetime", a, 2); }
    { ExtVal a[] = { v_text("2024-01-15 12:00:00Z"), v_text("utc"), v_text("utc") };
      diff_fn_or_expect_text(db, "utc_idempotent", "datetime", a, 3, 3051000, "2024-01-15 12:00:00"); }

    /* Exercise the canonical ISO numeric path, its validation fallback,
     * signed years, modifier ordering and optional fractional seconds. */
    const char *iso[] = {"2024-06-15T13:45:59.789", "2024-06-15 13:45:59", "2024-06-15",
                         "2024-06-15 13:45:60.999", "2024-06-15 13:45:59.1x2",
                         "2024-06-15 13:45:59+15:00", "-0001-12-31", "2024-12-31 24:00:00"};
    for (size_t i = 0; i < sizeof(iso) / sizeof(iso[0]); ++i) {
        ExtVal a[] = {v_text(iso[i])};
        diff_fn(db, "iso_unix", "unixepoch", a, 1);
        diff_fn(db, "iso_julian", "julianday", a, 1);
    }
    { ExtVal a[] = {v_text("2024-01-31 23:00:00-03:00"), v_text("start of month")};
      diff_fn(db, "start_month_offset", "datetime", a, 2); }
    { ExtVal a[] = {v_text("2024-01-01"), v_text("auto"), v_text("+1e2 days")};
      diff_fn(db, "auto_calendar", "date", a, 3); }
    { ExtVal a[] = {v_int(1704067200), v_text("subsec"), v_text("unixepoch")};
      diff_fn(db, "unix_after_subsec", "datetime", a, 3); }
    { ExtVal a[] = {v_text("%s"), v_text("1969-12-31 23:59:59.123"), v_text("subsec")};
      diff_fn(db, "negative_subsec", "strftime", a, 3); }
    { ExtVal a[] = {v_text("%J"), v_text("21:36:38.999999")};
      /* Before SQLite 3.54 the last digit can double-round at this boundary. */
      diff_fn_or_expect_text(db, "strftime_julian_rounding", "strftime", a, 2,
                             3054000, "2451545.400451377"); }
    /* Current SQLite normalizes 24:00 to the next midnight. Earlier
     * versions could leave 24 in the displayed hour and accept 24:01. */
    { ExtVal a[] = {v_text("2024-12-31 24:00:00.000")};
      diff_fn_or_expect_text(db, "midnight_24", "datetime", a, 1,
                             3054000, "2025-01-01 00:00:00"); }
    { ExtVal a[] = {v_text("2024-02-29 24:00"), v_text("start of month")};
      diff_fn_or_expect_text(db, "midnight_month", "date", a, 2,
                             3054000, "2024-03-01"); }
    { ExtVal a[] = {v_text("24:01")};
      diff_fn_or_expect(db, "past_24_minutes", "time", a, 1, 3054000, v_null()); }
    { ExtVal a[] = {v_text("24:00:00.00001")};
      diff_fn_or_expect(db, "past_24_fraction", "time", a, 1, 3054000, v_null()); }
    { ExtVal a[] = {v_text("2024-01-31"), v_text("+1 month"), v_text("ceiling"), v_text("floor")};
      diff_fn_or_expect_text(db, "ceiling_clears_overflow", "date", a, 4, 3046000, "2024-03-02"); }
    { ExtVal a[] = {v_text("2024-01-31"), v_text("+1.5 months"), v_text("floor")};
      diff_fn_or_expect_text(db, "fractional_month_floor", "date", a, 3, 3046000, "2024-03-15"); }
    /* Modifiers can temporarily leave the Julian range. A failed
     * decomposition is different from a valid intermediate calculation. */
    { ExtVal a[] = {v_int(0), v_text("start of year"), v_text("+1 year")};
      diff_fn(db, "year_before_julian_zero", "datetime", a, 3); }
    { ExtVal a[] = {v_text("9999-12-31"), v_text("+1 day"), v_text("-2 days")};
      diff_fn(db, "day_after_julian_max", "datetime", a, 3); }
    { ExtVal a[] = {v_text("-1000.12"), v_text("ceiling"), v_text("start of month"), v_text("localtime")};
      diff_fn_or_expect(db, "failed_calendar", "datetime", a, 4, 3046000, v_null()); }
    { ExtVal a[] = {v_text("12:30+14:00"), v_text("start of day")};
      diff_fn(db, "clock_start_of_day", "datetime", a, 2); }
    { ExtVal a[] = {v_text("1970-06-31"), v_text("utc"), v_text("floor"), v_text("localtime")};
      diff_fn_or_expect_text(db, "utc_clears_overflow", "datetime", a, 4,
                             3046000, "1970-07-01 00:00:00"); }

    /* Pre-1970 unixepoch floor division & year bounds */
    { ExtVal a[] = { v_text("1969-12-31 23:59:59.500") };
      diff_fn(db, "unix_pre1970_floor", "unixepoch", a, 1); }
    { ExtVal a[] = { v_text("1969-12-31 23:59:59.500"), v_text("subsec") };
      diff_fn(db, "unix_pre1970_subsec", "unixepoch", a, 2); }
    { ExtVal a[] = { v_text("0000-01-01"), v_text("-1 day") };
      diff_fn(db, "year_neg1", "date", a, 2); }
    { ExtVal a[] = { v_text("9999-12-31") };
      diff_fn(db, "year_9999", "date", a, 1); }
    { ExtVal a[] = { v_text("9999-12-31"), v_text("+1 day") };
      diff_fn(db, "year_10000_null", "date", a, 2); }

    /* strftime comprehensive */
    { ExtVal a[] = { v_text("%Y|%m|%d|%e|%H|%k|%I|%l|%M|%S|%f|%j|%w|%u|%W|%U|%V|%G|%g|%s|%J|%F|%T|%R|%p|%P|%%"),
                     v_text("2024-01-05 00:05:09.123") };
      diff_fn_or_expect_text(db, "strftime_all_am", "strftime", a, 2, 3046000,
                             "2024|01|05| 5|00| 0|12|12|05|09|09.123|005|5|5|01|00|01|2024|24|1704413109|2460314.503577813|2024-01-05|00:05:09|00:05|AM|am|%"); }
    { ExtVal a[] = { v_text("%H|%k|%I|%l|%p|%P|%T|%R"), v_text("2024-01-05 15:05:09") };
      diff_fn_or_expect_text(db, "strftime_pm", "strftime", a, 2, 3044000, "15|15|03| 3|PM|pm|15:05:09|15:05"); }
    { ExtVal a[] = { v_text("%H|%k|%I|%l|%p|%P"), v_text("2024-01-05 12:00:00") };
      diff_fn_or_expect_text(db, "strftime_noon", "strftime", a, 2, 3044000, "12|12|12|12|PM|pm"); }
    { ExtVal a[] = { v_text("%G|%g|%V|%U|%W|%w|%u|%j"), v_text("2023-01-01") };
      diff_fn_or_expect_text(db, "strftime_iso_2023", "strftime", a, 2, 3046000, "2022|22|52|01|00|0|7|001"); }
    { ExtVal a[] = { v_text("%G|%g|%V|%U|%W|%w|%u|%j"), v_text("2020-12-31") };
      diff_fn_or_expect_text(db, "strftime_iso_2020", "strftime", a, 2, 3046000, "2020|20|53|52|52|4|4|366"); }
    { ExtVal a[] = { v_text("%G|%g|%V|%U|%W|%w|%u|%j"), v_text("2026-12-31") };
      diff_fn_or_expect_text(db, "strftime_iso_2026", "strftime", a, 2, 3046000, "2026|26|53|52|52|4|4|365"); }
    { ExtVal a[] = { v_text("%s|%T|%f"), v_text("2024-01-01 00:00:00.500"), v_text("subsec") };
      diff_fn(db, "strftime_s_subsec", "strftime", a, 3); }
    { ExtVal a[] = { v_text("%Q"), v_text("2024-01-01") };
      diff_fn(db, "strftime_unknown_spec", "strftime", a, 2); }
    { ExtVal a[] = { v_text("abc%"), v_text("2024-01-01") };
      diff_fn(db, "strftime_trailing_pct", "strftime", a, 2); }

    /* NULL & invalid timestrings/modifiers -> NULL */
    { ExtVal a[] = { v_null() };
      diff_fn(db, "date_null", "date", a, 1);
      diff_fn(db, "strftime_null_fmt", "strftime", a, 1); }
    { ExtVal a[] = { v_text("not-a-date") };
      diff_fn(db, "date_invalid", "date", a, 1); }
    { ExtVal a[] = { v_text("2024-13-01") };
      diff_fn(db, "date_month13", "date", a, 1); }
    { ExtVal a[] = { v_text("2024-01-01"), v_text("bogus") };
      diff_fn(db, "date_bogus_mod", "date", a, 2); }
    { ExtVal a[] = { v_text("2024-01-01"), v_text("weekday 7") };
      diff_fn(db, "date_wd7", "date", a, 2); }
    { ExtVal a[] = { v_text("2024-01-01"), v_null() };
      diff_fn(db, "date_null_mod", "date", a, 2); }

    /* 'now' & 0-arg calls (compare within 2s of SQLite) */
    {
        ExtVal ref_now, got_now;
        char err[128] = {0};
        eval_sqlite_ref(db, "SELECT unixepoch('now')", NULL, 0, &ref_now);
        int rc = sql_ext_call("unixepoch", NULL, 0, &got_now, err, sizeof(err));
        check_cond("unixepoch_0arg_now", rc == 0 && got_now.type == EXT_INT
                   && llabs(got_now.i - ref_now.i) <= 2);
        ext_val_free(&ref_now);
        ext_val_free(&got_now);

        ExtVal now_arg[] = { v_text("now") };
        ExtVal got_dt;
        rc = sql_ext_call("datetime", now_arg, 1, &got_dt, err, sizeof(err));
        check_cond("datetime_now_len", rc == 0 && got_dt.type == EXT_TEXT && got_dt.len == 19);
        ext_val_free(&got_dt);
    }
}

static void test_json1(sqlite3 *db) {
    /* json() minify & errors */
    { ExtVal a[] = { v_text(" { \"a\" : 1 , \"b\" : [ true , false , null , \"hi\\n\" ] } ") };
      diff_fn(db, "json_minify", "json", a, 1); }
    { ExtVal a[] = { v_text("\t\r\n[1.00, 1e2, -0, \"\\u0041\\uD83D\\uDE00\"]\n") };
      diff_fn(db, "json_preserve_raw", "json", a, 1); }
    { ExtVal a[] = { v_int(42) };
      diff_fn(db, "json_int", "json", a, 1); }
    { ExtVal a[] = { v_null() };
      diff_fn(db, "json_null", "json", a, 1); }
    { ExtVal a[] = { v_text("{bad json") };
      diff_fn(db, "json_malformed_err", "json", a, 1); }
    { ExtVal a[] = { v_text("[1,,2]") };
      diff_fn(db, "json_double_comma_err", "json", a, 1); }

    /* json_valid() strict RFC 8259 */
    const char *valid_cases[] = {
        "null", "true", "false", "0", "-0", "42", "-3.14e+10",
        "\"\"", "\"hello\\n\\t\\u0041\\uD83D\\uDE00\"", "[]", "{}",
        " { \"a\" : [ 1 , 2 , { \"b\" : true } ] } "
    };
    for (size_t i = 0; i < sizeof(valid_cases) / sizeof(valid_cases[0]); i++) {
        ExtVal a[] = { v_text(valid_cases[i]) };
        diff_fn(db, "json_valid_true", "json_valid", a, 1);
    }
    const char *invalid_cases[] = {
        "", "   ", "{a:1}", "{'a':1}", "{\"a\":1,}", "[1,2,]",
        "01", "-01", "+1", ".5", "1.", "1e", "1e+",
        "NaN", "Infinity", "-Infinity", "True", "NULL",
        "\"unterminated", "\"bad\\x20esc\"", "\"raw\nnewline\"",
        "[1 2]", "{\"a\" 1}", "{} {}", "]", "}"
    };
    for (size_t i = 0; i < sizeof(invalid_cases) / sizeof(invalid_cases[0]); i++) {
        ExtVal a[] = { v_text(invalid_cases[i]) };
        diff_fn(db, "json_valid_false", "json_valid", a, 1);
    }
    { ExtVal a[] = { v_null() };
      diff_fn(db, "json_valid_null", "json_valid", a, 1); }
    { ExtVal a[] = { v_int(123) };
      diff_fn(db, "json_valid_int", "json_valid", a, 1); }
    { ExtVal a[] = { v_text("{\"a\":1}"), v_int(1) };
      diff_fn(db, "json_valid_flags1", "json_valid", a, 2); }
    { ExtVal a[] = { v_text("{\"a\":1}"), v_int(0) };
      diff_fn(db, "json_valid_flags0_err", "json_valid", a, 2); }
    { ExtVal a[] = { v_text("{\"a\":1}"), v_null() };
      diff_fn(db, "json_valid_flags_null", "json_valid", a, 2); }

    /* json_type() */
    const char *type_inputs[] = {
        "null", "true", "false", "42", "9223372036854775808",
        "3.14", "1.0", "1e5", "\"abc\"", "[]", "{}"
    };
    for (size_t i = 0; i < sizeof(type_inputs) / sizeof(type_inputs[0]); i++) {
        ExtVal a[] = { v_text(type_inputs[i]) };
        diff_fn(db, "json_type_root", "json_type", a, 1);
    }
    { ExtVal a[] = { v_text("{\"a\":[10,true,null]}"), v_text("$.a[1]") };
      diff_fn(db, "json_type_path", "json_type", a, 2); }
    { ExtVal a[] = { v_text("{\"a\":1}"), v_text("$.missing") };
      diff_fn(db, "json_type_missing", "json_type", a, 2); }
    { ExtVal a[] = { v_text("{\"a\":1}"), v_null() };
      diff_fn(db, "json_type_null_path", "json_type", a, 2); }
    { ExtVal a[] = { v_text("{\"a\":1}"), v_text("badpath") };
      diff_fn(db, "json_type_badpath_err", "json_type", a, 2); }

    /* json_extract() */
    const char *doc = "{\"n\":null,\"t\":true,\"f\":false,\"i\":42,\"big\":9223372036854775807,"
                      "\"ovf\":9223372036854775808,\"r\":3.14,\"s\":\"A\\u00e9\\u4e2d\\uD83D\\uDE00\","
                      "\"arr\":[10,20,30],\"obj\":{\"k\":\"v\"},\"a.b\":7,\"q\\\"k\":8}";
    const char *paths[] = {
        "$.n", "$.t", "$.f", "$.i", "$.big", "$.ovf", "$.r", "$.s",
        "$.arr", "$.arr[0]", "$.arr[#-1]", "$.arr[#-3]", "$.arr[#-4]", "$.arr[9]",
        "$.obj", "$.obj.k", "$.\"a.b\"", "$.missing", "$"
    };
    for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
        ExtVal a[] = { v_text(doc), v_text(paths[i]) };
        diff_fn(db, "json_extract_single", "json_extract", a, 2);
    }
    /* Escaped '"' inside a quoted path key: SQLite < 3.47.0 returns NULL */
    { ExtVal a[] = { v_text(doc), v_text("$.\"q\\\"k\"") };
      diff_fn_or_expect(db, "json_extract_escaped_key", "json_extract", a, 2, 3047000, v_int(8)); }
    { ExtVal a[] = { v_text(doc), v_text("$.i"), v_text("$.s"), v_text("$.n"), v_text("$.missing") };
      diff_fn(db, "json_extract_multi", "json_extract", a, 5); }
    { ExtVal a[] = { v_text(doc) };
      diff_fn(db, "json_extract_1arg", "json_extract", a, 1); }
    { ExtVal a[] = { v_text(doc), v_text("$.i"), v_null() };
      diff_fn(db, "json_extract_null_path", "json_extract", a, 3); }
    { ExtVal a[] = {v_text("{\"\\u0061\":[-9223372036854775808, -9223372036854775809]}"),
                    v_text("$.a[0]")};
      diff_fn(db, "json_escaped_key_int_min", "json_extract", a, 2);
      a[1] = v_text("$.a[1]");
      diff_fn(db, "json_escaped_key_int_underflow", "json_extract", a, 2); }

    /* -> and ->> operators */
    diff_arrow(db, "arrow_str_bare", v_text(doc), v_text("s"), 0);
    diff_arrow(db, "arrow2_str_bare", v_text(doc), v_text("s"), 1);
    diff_arrow(db, "arrow_str_path", v_text(doc), v_text("$.s"), 0);
    diff_arrow(db, "arrow2_str_path", v_text(doc), v_text("$.s"), 1);
    diff_arrow(db, "arrow_null_val", v_text(doc), v_text("n"), 0);
    diff_arrow(db, "arrow2_null_val", v_text(doc), v_text("n"), 1);
    diff_arrow(db, "arrow_bool_val", v_text(doc), v_text("t"), 0);
    diff_arrow(db, "arrow2_bool_val", v_text(doc), v_text("t"), 1);
    diff_arrow(db, "arrow_dotted_bare", v_text(doc), v_text("a.b"), 0);
    diff_arrow(db, "arrow2_dotted_bare", v_text(doc), v_text("a.b"), 1);
    diff_arrow(db, "arrow_arr_pos", v_text("[10,20,30]"), v_int(1), 0);
    diff_arrow(db, "arrow2_arr_pos", v_text("[10,20,30]"), v_int(1), 1);
    /* Negative array index on the right of ->/->>: needs SQLite >= 3.47.0 */
    diff_arrow_or_expect(db, "arrow_arr_neg", v_text("[10,20,30]"), v_int(-1), 0,
                         3047000, v_text("30"));
    diff_arrow_or_expect(db, "arrow2_arr_neg", v_text("[10,20,30]"), v_int(-1), 1,
                         3047000, v_int(30));
    /* A text RHS is always an object label (never an array index): SQLite >= 3.46.0 */
    diff_arrow_or_expect(db, "arrow_arr_str_key", v_text("[10,20,30]"), v_text("0"), 0,
                         3046000, v_null());
    diff_arrow(db, "arrow_obj_int_key", v_text("{\"0\":\"zero\"}"), v_int(0), 0);
    diff_arrow_or_expect(db, "arrow_obj_str_key", v_text("{\"0\":\"zero\"}"), v_text("0"), 0,
                         3046000, v_text("\"zero\""));
    diff_arrow_or_expect(db, "arrow2_obj_str_key", v_text("{\"0\":\"zero\"}"), v_text("0"), 1,
                         3046000, v_text("zero"));
    diff_arrow(db, "arrow_missing", v_text(doc), v_text("nope"), 0);
    diff_arrow(db, "arrow_null_lhs", v_null(), v_text("a"), 0);
    diff_arrow(db, "arrow_null_rhs", v_text(doc), v_null(), 0);
    diff_arrow(db, "arrow_bad_path_err", v_text(doc), v_text("$bad"), 0);
    diff_arrow(db, "arrow_bad_json_err", v_text("{bad"), v_text("a"), 0);

    /* json_array & json_object & json_array_length & json_quote */
    { diff_fn(db, "json_array_empty", "json_array", NULL, 0); }
    { ExtVal a[] = { v_int(1), v_real(2.5), v_text("hi\n\"\\"), v_null(), v_text("[1,2]") };
      diff_fn(db, "json_array_mixed", "json_array", a, 5); }
    { const char b[] = { 1, 2, 3 };
      ExtVal a[] = { v_blob(b, 3) };
      diff_fn(db, "json_array_blob_err", "json_array", a, 1); }

    { diff_fn(db, "json_object_empty", "json_object", NULL, 0); }
    { ExtVal a[] = { v_text("a"), v_int(1), v_text("b"), v_text("hi"), v_text("c"), v_null() };
      diff_fn(db, "json_object_mixed", "json_object", a, 6); }
    { ExtVal a[] = { v_text("a") };
      diff_fn(db, "json_object_odd_err", "json_object", a, 1); }
    { ExtVal a[] = { v_null(), v_int(1) };
      diff_fn(db, "json_object_null_key_err", "json_object", a, 2); }
    { ExtVal a[] = { v_int(1), v_text("x") };
      diff_fn(db, "json_object_int_key_err", "json_object", a, 2); }

    { ExtVal a[] = { v_text("[1,2,3]") };
      diff_fn(db, "json_alen_arr", "json_array_length", a, 1); }
    { ExtVal a[] = { v_text("{\"a\":[10,20]}"), v_text("$.a") };
      diff_fn(db, "json_alen_path", "json_array_length", a, 2); }
    { ExtVal a[] = { v_text("{\"a\":1}") };
      diff_fn(db, "json_alen_obj", "json_array_length", a, 1); }
    { ExtVal a[] = { v_text("{\"a\":1}"), v_text("$.missing") };
      diff_fn(db, "json_alen_missing", "json_array_length", a, 2); }
    { ExtVal a[] = { v_null() };
      diff_fn(db, "json_alen_null", "json_array_length", a, 1); }

    { ExtVal a[] = { v_null() }; diff_fn(db, "json_quote_null", "json_quote", a, 1); }
    { ExtVal a[] = { v_int(-42) }; diff_fn(db, "json_quote_int", "json_quote", a, 1); }
    { ExtVal a[] = { v_real(1.0) }; diff_fn(db, "json_quote_real_1", "json_quote", a, 1); }
    { ExtVal a[] = { v_real(INFINITY) }; diff_fn(db, "json_quote_inf", "json_quote", a, 1); }
    { ExtVal a[] = { v_real(-INFINITY) }; diff_fn(db, "json_quote_neginf", "json_quote", a, 1); }
    { const char ctrl[] = { 0x01, '\b', '\t', '\n', '\f', '\r', 0x1f, '"', '\\', '/' };
      ExtVal a[] = { v_text_len(ctrl, sizeof(ctrl)) };
      diff_fn(db, "json_quote_escapes", "json_quote", a, 1); }

    /* json_set / json_insert / json_replace / json_remove */
    { ExtVal a[] = { v_text("{\"a\":1}"), v_text("$.a"), v_int(2), v_text("$.b"), v_int(3) };
      diff_fn(db, "json_set_upd_ins", "json_set", a, 5);
      diff_fn(db, "json_insert_upd_ins", "json_insert", a, 5);
      diff_fn(db, "json_replace_upd_ins", "json_replace", a, 5); }
    { ExtVal a[] = { v_text("[1,2]"), v_text("$[#]"), v_int(3), v_text("$[0]"), v_int(9) };
      diff_fn(db, "json_set_arr", "json_set", a, 5);
      diff_fn(db, "json_insert_arr", "json_insert", a, 5);
      diff_fn(db, "json_replace_arr", "json_replace", a, 5); }
    { ExtVal a[] = { v_text("[1,2]"), v_text("$[#-1]"), v_int(99) };
      diff_fn(db, "json_set_from_end", "json_set", a, 3); }
    { ExtVal a[] = { v_text("{\"a\":1}"), v_text("$.b.c"), v_int(42) };
      diff_fn(db, "json_set_nested_obj", "json_set", a, 3);
      diff_fn(db, "json_insert_nested_obj", "json_insert", a, 3);
      diff_fn(db, "json_replace_nested_obj", "json_replace", a, 3); }
    { ExtVal a[] = { v_text("{\"a\":1}"), v_text("$.b[0]"), v_int(42) };
      diff_fn(db, "json_set_nested_arr0", "json_set", a, 3); }
    { ExtVal a[] = { v_text("{\"a\":1}"), v_text("$.b[1]"), v_int(42) };
      diff_fn(db, "json_set_nested_arr1_noop", "json_set", a, 3); }
    { ExtVal a[] = { v_text("{\"a\":1}"), v_text("$.b[#]"), v_int(42) };
      diff_fn(db, "json_set_nested_arr_append", "json_set", a, 3); }
    { ExtVal a[] = { v_text("{\"a\":null}"), v_text("$.a"), v_int(1) };
      diff_fn(db, "json_set_over_null", "json_set", a, 3);
      diff_fn(db, "json_insert_over_null", "json_insert", a, 3);
      diff_fn(db, "json_replace_over_null", "json_replace", a, 3); }
    { ExtVal a[] = { v_text("{\"a\":1}"), v_text("$"), v_int(99) };
      diff_fn(db, "json_set_root", "json_set", a, 3);
      diff_fn(db, "json_insert_root", "json_insert", a, 3);
      diff_fn(db, "json_replace_root", "json_replace", a, 3); }
    { ExtVal a[] = { v_text("{\"a\":1}"), v_null(), v_int(2) };
      diff_fn(db, "json_set_null_path", "json_set", a, 3); }
    { ExtVal a[] = { v_text("{\"a\":1,\"b\":2,\"c\":3}"), v_text("$.b"), v_text("$.z") };
      diff_fn(db, "json_remove_obj", "json_remove", a, 3); }
    { ExtVal a[] = { v_text("[10,20,30,40]"), v_text("$[1]"), v_text("$[1]") };
      diff_fn(db, "json_remove_arr_seq", "json_remove", a, 3); }
    { ExtVal a[] = { v_text("[10,20,30]"), v_text("$[#-1]") };
      diff_fn(db, "json_remove_from_end", "json_remove", a, 2); }
    { ExtVal a[] = {v_text("{}"), v_text("$.a[0].b"), v_int(7), v_text("$.a[#].c"),
                    v_text("tail"), v_text("$.a[0].b"), v_int(9)};
      diff_fn(db, "json_revisit_created_paths", "json_set", a, 7); }
    { ExtVal a[] = { v_text("{\"a\":1}"), v_text("$") };
      diff_fn(db, "json_remove_root", "json_remove", a, 2); }
    { ExtVal a[] = { v_text("{\"a\":1}"), v_null() };
      diff_fn(db, "json_remove_null_path", "json_remove", a, 2); }

    /* json_patch() — RFC 7396 Appendix A test vectors */
    struct { const char *t; const char *p; } rfc7396[] = {
        { "{\"a\":\"b\"}",                   "{\"a\":\"c\"}" },
        { "{\"a\":\"b\"}",                   "{\"b\":\"c\"}" },
        { "{\"a\":\"b\"}",                   "{\"a\":null}" },
        { "{\"a\":\"b\",\"b\":\"c\"}",       "{\"a\":null}" },
        { "{\"a\":[\"b\"]}",                 "{\"a\":\"c\"}" },
        { "{\"a\":\"c\"}",                   "{\"a\":[\"b\"]}" },
        { "{\"a\":{\"b\":\"c\"}}",           "{\"a\":{\"b\":\"d\",\"c\":null}}" },
        { "{\"a\":[{\"b\":\"c\"}]}",         "{\"a\":[1]}" },
        { "[\"a\",\"b\"]",                   "[\"c\",\"d\"]" },
        { "{\"a\":\"b\"}",                   "[\"c\"]" },
        { "{\"a\":\"foo\"}",                 "null" },
        { "{\"a\":\"foo\"}",                 "\"bar\"" },
        { "{\"e\":null}",                    "{\"a\":1}" },
        { "[1,2]",                           "{\"a\":\"b\",\"c\":null}" },
        { "{}",                              "{\"a\":{\"bb\":{\"ccc\":null}}}" },
    };
    for (size_t i = 0; i < sizeof(rfc7396) / sizeof(rfc7396[0]); i++) {
        ExtVal a[] = { v_text(rfc7396[i].t), v_text(rfc7396[i].p) };
        diff_fn(db, "json_patch_rfc7396", "json_patch", a, 2);
    }
    { ExtVal a[] = { v_null(), v_text("{\"a\":1}") };
      diff_fn(db, "json_patch_null_lhs", "json_patch", a, 2); }
    { ExtVal a[] = { v_text("{\"a\":1}"), v_null() };
      diff_fn(db, "json_patch_null_rhs", "json_patch", a, 2); }

    /* Deep nesting safety (> 256 levels must NOT stack-overflow or leak) */
    {
        const size_t depth = 600;
        char *deep = (char *)malloc(depth * 2 + 2);
        memset(deep, '[', depth);
        memset(deep + depth, ']', depth);
        deep[depth * 2] = '\0';

        ExtVal a[] = { v_text(deep) };
        ExtVal out;
        char err[128] = {0};

        int rc_valid = sql_ext_call("json_valid", a, 1, &out, err, sizeof(err));
        check_cond("deep_nest_json_valid_0", rc_valid == 0 && out.type == EXT_INT && out.i == 0);
        ext_val_free(&out);

        int rc_json = sql_ext_call("json", a, 1, &out, err, sizeof(err));
        check_cond("deep_nest_json_err", rc_json == -1 && err[0] != '\0');
        ext_val_free(&out);

        free(deep);
    }

    /* JSON1 'J' subtype propagation across nested JSON functions */
    {
        char err[128] = {0};
        ExtVal inner, outer, ref_out;

        /* json_object('a', json_array(1, 2)) -> {"a":[1,2]} */
        ExtVal a1[] = { v_int(1), v_int(2) };
        check_cond("subtype_json_array_rc", sql_ext_call("json_array", a1, 2, &inner, err, sizeof(err)) == 0);
        check_cond("subtype_json_array_J", inner.subtype == EXT_SUBTYPE_JSON);
        ExtVal a2[] = { v_text("a"), inner };
        check_cond("subtype_nested_obj_rc", sql_ext_call("json_object", a2, 2, &outer, err, sizeof(err)) == 0);
        check_cond("subtype_nested_obj_J", outer.subtype == EXT_SUBTYPE_JSON);
        eval_sqlite_ref(db, "SELECT json_object('a', json_array(1, 2))", NULL, 0, &ref_out);
        check_cond("subtype_nested_obj_match", vals_equal(&outer, &ref_out, 1e-9));
        ext_val_free(&inner); ext_val_free(&outer); ext_val_free(&ref_out);

        /* json_set('{}', '$.x', json('{"z":true}')) -> {"x":{"z":true}} */
        ExtVal jarg[] = { v_text("{\"z\":true}") };
        check_cond("subtype_json_rc", sql_ext_call("json", jarg, 1, &inner, err, sizeof(err)) == 0);
        check_cond("subtype_json_J", inner.subtype == EXT_SUBTYPE_JSON);
        ExtVal sargs[] = { v_text("{}"), v_text("$.x"), inner };
        check_cond("subtype_json_set_rc", sql_ext_call("json_set", sargs, 3, &outer, err, sizeof(err)) == 0);
        check_cond("subtype_json_set_J", outer.subtype == EXT_SUBTYPE_JSON);
        eval_sqlite_ref(db, "SELECT json_set('{}', '$.x', json('{\"z\":true}'))", NULL, 0, &ref_out);
        check_cond("subtype_json_set_match", vals_equal(&outer, &ref_out, 1e-9));
        ext_val_free(&inner); ext_val_free(&outer); ext_val_free(&ref_out);

        /* json_quote(json('[1,2]')) -> [1,2] (NOT "[1,2]") */
        ExtVal qin[] = { v_text("[1,2]") };
        check_cond("subtype_quote_in_rc", sql_ext_call("json", qin, 1, &inner, err, sizeof(err)) == 0);
        ExtVal qarg[] = { inner };
        check_cond("subtype_json_quote_rc", sql_ext_call("json_quote", qarg, 1, &outer, err, sizeof(err)) == 0);
        check_cond("subtype_json_quote_J", outer.subtype == EXT_SUBTYPE_JSON);
        eval_sqlite_ref(db, "SELECT json_quote(json('[1,2]'))", NULL, 0, &ref_out);
        check_cond("subtype_json_quote_match", vals_equal(&outer, &ref_out, 1e-9));
        ext_val_free(&inner); ext_val_free(&outer); ext_val_free(&ref_out);

        /* json_array('{"a":[1,2]}' -> '$.a') vs ->> */
        ExtVal docv = v_text("{\"a\":[1,2]}");
        ExtVal pv = v_text("$.a");
        check_cond("subtype_arrow_rc", sql_ext_json_arrow(&docv, &pv, 0, &inner, err, sizeof(err)) == 0);
        check_cond("subtype_arrow_J", inner.subtype == EXT_SUBTYPE_JSON);
        ExtVal arr_a[] = { inner };
        check_cond("subtype_arr_arrow_rc", sql_ext_call("json_array", arr_a, 1, &outer, err, sizeof(err)) == 0);
        eval_sqlite_ref(db, "SELECT json_array('{\"a\":[1,2]}' -> '$.a')", NULL, 0, &ref_out);
        check_cond("subtype_arr_arrow_match", vals_equal(&outer, &ref_out, 1e-9));
        ext_val_free(&inner); ext_val_free(&outer); ext_val_free(&ref_out);

        check_cond("subtype_arrow2_rc", sql_ext_json_arrow(&docv, &pv, 1, &inner, err, sizeof(err)) == 0);
        check_cond("subtype_arrow2_none", inner.subtype == EXT_SUBTYPE_NONE);
        ExtVal arr_a2[] = { inner };
        check_cond("subtype_arr_arrow2_rc", sql_ext_call("json_array", arr_a2, 1, &outer, err, sizeof(err)) == 0);
        eval_sqlite_ref(db, "SELECT json_array('{\"a\":[1,2]}' ->> '$.a')", NULL, 0, &ref_out);
        check_cond("subtype_arr_arrow2_match", vals_equal(&outer, &ref_out, 1e-9));
        ext_val_free(&inner); ext_val_free(&outer); ext_val_free(&ref_out);

        /* json_remove, json_patch, json_insert, json_replace preserve 'J' subtype */
        ExtVal rem_a[] = { v_text("[1,2,3]"), v_text("$[0]") };
        check_cond("subtype_rem_rc", sql_ext_call("json_remove", rem_a, 2, &inner, err, sizeof(err)) == 0);
        check_cond("subtype_rem_J", inner.subtype == EXT_SUBTYPE_JSON);
        ext_val_free(&inner);

        ExtVal pat_a[] = { v_text("{\"a\":1}"), v_text("{\"b\":2}") };
        check_cond("subtype_patch_rc", sql_ext_call("json_patch", pat_a, 2, &inner, err, sizeof(err)) == 0);
        check_cond("subtype_patch_J", inner.subtype == EXT_SUBTYPE_JSON);
        ext_val_free(&inner);

        ExtVal ins_a[] = { v_text("{}"), v_text("$.a"), v_int(1) };
        check_cond("subtype_insert_rc", sql_ext_call("json_insert", ins_a, 3, &inner, err, sizeof(err)) == 0);
        check_cond("subtype_insert_J", inner.subtype == EXT_SUBTYPE_JSON);
        ext_val_free(&inner);

        ExtVal rep_a[] = { v_text("{\"a\":1}"), v_text("$.a"), v_int(2) };
        check_cond("subtype_replace_rc", sql_ext_call("json_replace", rep_a, 3, &inner, err, sizeof(err)) == 0);
        check_cond("subtype_replace_J", inner.subtype == EXT_SUBTYPE_JSON);
        ext_val_free(&inner);
    }
}

/* The engine targets SQLite 3.51's NULL for a printf that emits nothing:
 * an empty format or an unknown conversion before any output. Later
 * versions, including 3.54.1, can return empty TEXT instead. */
static void expect_printf_null(sqlite3 *db, const char *label, const ExtVal *args, int n_args) {
    if (sqlite3_libversion_number() < 3052000)
        diff_fn(db, label, "printf", args, n_args);
    else
        expect_fn(label, "printf", args, n_args, v_null());
}

/* A conversion that yields zero bytes still counts as output: upstream
 * SQLite (checked 3.45.1 through 3.55.0) returns empty TEXT. The system
 * library on macOS returns NULL here, so do not diff against it. */
static void expect_printf_empty(const char *label, const ExtVal *args, int n_args) {
    expect_fn(label, "printf", args, n_args, v_text(""));
}

static void test_printf(sqlite3 *db) {
    /* Integers */
    { ExtVal a[] = { v_text("%d %i %u %x %X %o"),
                     v_int(-42), v_int(42), v_int(-1), v_int(255), v_int(255), v_int(255) };
      diff_fn(db, "pf_ints", "printf", a, 7); }
    { ExtVal a[] = { v_text("%d|%d|%u|%x|%X|%o"),
                     v_int(INT64_MIN), v_int(INT64_MAX), v_int(0), v_int(-1), v_int(-1), v_int(-1) };
      diff_fn(db, "pf_int64_bounds", "printf", a, 7); }
    { ExtVal a[] = { v_text("|%5d|%-5d|%05d|%+5d|% 5d|%#x|%#X|%#o|%#08x|"),
                     v_int(42), v_int(42), v_int(42), v_int(42), v_int(42),
                     v_int(42), v_int(42), v_int(42), v_int(42) };
      diff_fn(db, "pf_int_flags", "printf", a, 10); }
    { ExtVal a[] = { v_text("|%5.3d|%05.3d|%-5.3d|%-05d|%.0d|%.0x|%#x|%#o|%#.5o|"),
                     v_int(42), v_int(42), v_int(42), v_int(42),
                     v_int(0), v_int(0), v_int(0), v_int(0), v_int(8) };
      diff_fn(db, "pf_int_prec_edge", "printf", a, 10); }
    { ExtVal a[] = { v_text("%,d|%,d|%,12d|%,.2f"),
                     v_int(1234567), v_int(-1234567), v_int(1234567), v_real(1234567.89) };
      diff_fn(db, "pf_comma", "printf", a, 5); }

    /* Floating point */
    { ExtVal a[] = { v_text("|%f|%e|%E|%g|%G|%.2f|%#g|%#.0f|%#.0e|%+f|% f|"),
                     v_real(3.14159), v_real(3.14159), v_real(3.14159),
                     v_real(100.0), v_real(0.00001), v_real(-0.0),
                     v_real(100.0), v_real(5.0), v_real(5.0), v_real(5.0), v_real(5.0) };
      diff_fn(db, "pf_floats", "printf", a, 12); }
    { ExtVal a[] = { v_text("|%f|%e|%g|%+f|%f|"),
                     v_real(INFINITY), v_real(INFINITY), v_real(INFINITY),
                     v_real(INFINITY), v_real(-INFINITY) };
      diff_fn(db, "pf_inf", "printf", a, 6); }
    { ExtVal a[] = { v_text("%.300f"), v_real(1.25) };
      diff_fn(db, "pf_long_prec", "printf", a, 2); }

    /* Strings, chars, UTF-8 */
    { ExtVal a[] = { v_text("|%s|%5s|%-5s|%.3s|%5.3s|%!5s|%!.2s|"),
                     v_text("hello"), v_text("hi"), v_text("hi"), v_text("hello"),
                     v_text("hello"), v_text("\xc3\xa9\xc3\xa9"), v_text("\xc3\xa9\xc3\xa9\xc3\xa9") };
      diff_fn(db, "pf_strings", "printf", a, 8); }
    { ExtVal a[] = { v_text("|%c|%5c|%-5c|%.3c|%5.3c|%c|%c|%c|"),
                     v_text("A"), v_text("A"), v_text("A"), v_text("A"),
                     v_text("A"), v_int(65), v_text("\xc3\xa9"), v_text("\xf0\x9f\x98\x80") };
      diff_fn(db, "pf_chars", "printf", a, 9); }
    { ExtVal a[] = { v_text("[%c]"), v_null() };
      diff_fn(db, "pf_char_null_nulbyte", "printf", a, 2); }
    { ExtVal a[] = { v_text("[%c]"), v_text("") };
      diff_fn(db, "pf_char_empty_nulbyte", "printf", a, 2); }

    /* SQL quoting %q, %Q, %w */
    { ExtVal a[] = { v_text("|%q|%Q|%w|"),
                     v_text("it's a \"test\""), v_text("it's a \"test\""), v_text("it's a \"test\"") };
      diff_fn(db, "pf_sql_quotes", "printf", a, 4); }
    { ExtVal a[] = { v_text("|%q|%Q|%w|"), v_null(), v_null(), v_null() };
      diff_fn(db, "pf_sql_quotes_null", "printf", a, 4); }
    { ExtVal a[] = { v_text("|%Q|%Q|%Q|%.4q|%.4Q|%.4w|%10Q|%-10Q|"),
                     v_int(42), v_real(3.5), v_text(""),
                     v_text("a'b'c"), v_text("a'b'c"), v_text("a\"b\"c"),
                     v_text("a'b"), v_text("a'b") };
      diff_fn(db, "pf_sql_quotes_prec_width", "printf", a, 9); }

    /* Dynamic width/precision '*', missing args, NULL format, format() alias */
    { ExtVal a[] = { v_text("|%*d|%*d|%.*d|%.*f|%*.*s|%%|%10%|%-10%|"),
                     v_int(6), v_int(42), v_int(-6), v_int(42),
                     v_int(-3), v_int(42), v_int(-2), v_real(3.14159),
                     v_int(6), v_int(3), v_text("hello") };
      diff_fn(db, "pf_star_and_pct", "printf", a, 12); }
    { ExtVal a[] = { v_text("[%d][%f][%s][%q][%Q][%w]") };
      diff_fn(db, "pf_missing_args", "printf", a, 1); }
    { ExtVal a[] = { v_text("|%#08x|%#8x|%#-8x|%#08o|%#8o|%+05d|% 05d|%05d|"),
                     v_int(42), v_int(42), v_int(42), v_int(42),
                     v_int(42), v_int(42), v_int(42), v_int(-42) };
      diff_fn(db, "pf_alt_zero_flags", "printf", a, 9); }
    { ExtVal a[] = { v_text("[%z]abc") };
      diff_fn(db, "pf_z_spec", "printf", a, 1); }
    { ExtVal a[] = { v_text("[%y]abc") };
      diff_fn(db, "pf_unknown_y_spec", "printf", a, 1); }
    { ExtVal a[] = { v_text("abc%") };
      diff_fn(db, "pf_trailing_pct", "printf", a, 1); }
    { ExtVal a[] = { v_text("[%z][%]") };
      diff_fn(db, "pf_unknown_spec", "printf", a, 1); }
    { ExtVal a[] = { v_null(), v_int(1) };
      diff_fn(db, "pf_null_fmt", "printf", a, 2); }
    { diff_fn(db, "pf_zero_args", "printf", NULL, 0); }
    { ExtVal a[] = { v_text("%d %s %.2f"), v_int(7), v_text("ok"), v_real(3.14159) };
      diff_fn(db, "format_alias", "format", a, 4); }
    { ExtVal a[] = { v_text("%d|%d|%d|%f|%f"),
                     v_text("123"), v_text("3.9"), v_text("abc"),
                     v_text("3.5"), v_text("0x10") };
      diff_fn(db, "pf_text_coercion", "printf", a, 6); }

    /* SQLite 16-sig-digit float formatting (%f, %e, %g) on huge doubles & high precisions */
    /* SQLite < 3.46.0 prints all digits of the double instead of 16-17 significant ones */
    { ExtVal a[] = { v_text("%.0f"), v_int(INT64_MAX) };
      diff_fn_or_expect_text(db, "pf_i64max_0f", "printf", a, 2, 3046000, "9223372036854776000"); }
    { ExtVal a[] = { v_text("%.0f"), v_int(INT64_MIN) };
      diff_fn_or_expect_text(db, "pf_i64min_0f", "printf", a, 2, 3046000, "-9223372036854776000"); }
    { ExtVal a[] = { v_text("%f"), v_int(INT64_MAX) };
      diff_fn(db, "pf_i64max_f", "printf", a, 2); }
    { ExtVal a[] = { v_text("%,.2f"), v_int(INT64_MAX) };
      diff_fn(db, "pf_i64max_comma_2f", "printf", a, 2); }
    { ExtVal a[] = { v_text("%.3f"), v_real(1e100) };
      diff_fn(db, "pf_1e100_3f", "printf", a, 2); }
    { ExtVal a[] = { v_text("%#.0f"), v_real(1e20) };
      diff_fn(db, "pf_1e20_alt_0f", "printf", a, 2); }
    { ExtVal a[] = { v_text("%.2f"), v_real(1234567890123456789.0) };
      diff_fn(db, "pf_1e18_2f", "printf", a, 2); }
    { ExtVal a[] = { v_text("%.20f"), v_real(0.1) };
      diff_fn(db, "pf_0p1_20f", "printf", a, 2); }
    { ExtVal a[] = { v_text("%.20f"), v_real(1.0 / 3.0) };
      diff_fn(db, "pf_third_20f", "printf", a, 2); }
    { ExtVal a[] = { v_text("%.20e"), v_real(1.0 / 3.0) };
      diff_fn(db, "pf_third_20e", "printf", a, 2); }
    { ExtVal a[] = { v_text("%.20g"), v_real(1.0 / 3.0) };
      diff_fn(db, "pf_third_20g", "printf", a, 2); }
    { ExtVal a[] = { v_text("%#.20g"), v_real(1.5) };
      diff_fn(db, "pf_1p5_alt_20g", "printf", a, 2); }
    { ExtVal a[] = { v_text("%.20f"), v_real(0.00000012345678901234567) };
      diff_fn(db, "pf_tiny_20f", "printf", a, 2); }
    { ExtVal a[] = { v_text("%.0f"), v_real(9007199254740992.0) };
      diff_fn(db, "pf_2p53_0f", "printf", a, 2); }
    { ExtVal a[] = { v_text("%.0f"), v_real(1e-20) };
      diff_fn(db, "pf_1em20_0f", "printf", a, 2); }
    /* A conversion that yields no bytes gives ''. Only a format that emits
     * nothing (empty, or an invalid conversion before any output) is NULL.
     * '%c' of '' writes one NUL byte. */
    { ExtVal a[] = { v_text("%q"), v_text("") };
      expect_printf_empty("pf_empty_q", a, 2); }
    { ExtVal a[] = { v_text("%Q"), v_text("") };
      diff_fn(db, "pf_empty_Q", "printf", a, 2); }
    { ExtVal a[] = { v_text("%w"), v_text("") };
      expect_printf_empty("pf_empty_w", a, 2); }
    { ExtVal a[] = { v_text("%s"), v_text("") };
      expect_printf_empty("pf_empty_s", a, 2); }
    { ExtVal a[] = { v_text("%s%s"), v_text(""), v_text("") };
      expect_printf_empty("pf_empty_s_s", a, 3); }
    { ExtVal a[] = { v_text("%s") };
      expect_printf_empty("pf_s_noarg", a, 1); }
    { ExtVal a[] = { v_text("%.0s"), v_text("abc") };
      expect_printf_empty("pf_prec0_s", a, 2); }
    { ExtVal a[] = { v_text("%c"), v_text("") };
      diff_fn(db, "pf_empty_c", "printf", a, 2); }
    { ExtVal a[] = { v_text("%n") };
      expect_printf_empty("pf_n", a, 1); }
    { ExtVal a[] = { v_text("a%5nb") };
      diff_fn(db, "pf_n_continues", "printf", a, 1); }
    { ExtVal a[] = { v_text("%n%s"), v_text("x") };
      diff_fn(db, "pf_n_no_arg", "printf", a, 2); }
    { ExtVal a[] = { v_text("%z"), v_text("abc") };
      diff_fn(db, "pf_z_arg", "printf", a, 2); }
    { ExtVal a[] = { v_text("%z") };
      expect_printf_empty("pf_z_noarg", a, 1); }
    { ExtVal a[] = { v_text("%y") };
      expect_printf_null(db, "pf_invalid_null", a, 1); }
    { ExtVal a[] = { v_text("a%y") };
      diff_fn(db, "pf_lit_then_invalid", "printf", a, 1); }
    { ExtVal a[] = { v_text("%5") };
      expect_printf_null(db, "pf_truncated_spec_null", a, 1); }
    { ExtVal a[] = { v_text("") };
      expect_printf_null(db, "pf_empty_fmt_null", a, 1); }
}

/* Thread-safety stress test across 4 concurrent pthreads */
static void *thread_worker(void *arg) {
    int id = *(int *)arg;
    for (int iter = 0; iter < 200; iter++) {
        ExtVal out;
        char err[128] = {0};

        ExtVal dt_args[] = { v_text("2024-06-15 12:00:00"), v_text("localtime"), v_text("utc") };
        if (sql_ext_call("datetime", dt_args, 3, &out, err, sizeof(err)) != 0
            || out.type != EXT_TEXT || strcmp(out.s, "2024-06-15 12:00:00") != 0) {
            ext_val_free(&out);
            return (void *)(intptr_t)1;
        }
        ext_val_free(&out);

        ExtVal j_args[] = { v_text("{\"a\":1,\"b\":[10,20]}"), v_text("$.b[#]"), v_int(id * 1000 + iter) };
        if (sql_ext_call("json_set", j_args, 3, &out, err, sizeof(err)) != 0
            || out.type != EXT_TEXT) {
            ext_val_free(&out);
            return (void *)(intptr_t)2;
        }
        ext_val_free(&out);

        ExtVal p_args[] = { v_text("t=%d iter=%04d q=%Q"), v_int(id), v_int(iter), v_text("o'k") };
        if (sql_ext_call("printf", p_args, 4, &out, err, sizeof(err)) != 0
            || out.type != EXT_TEXT) {
            ext_val_free(&out);
            return (void *)(intptr_t)3;
        }
        ext_val_free(&out);
    }
    return NULL;
}

static void test_thread_safety(void) {
    pthread_t th[4];
    int ids[4] = { 0, 1, 2, 3 };
    for (int i = 0; i < 4; i++) {
        pthread_create(&th[i], NULL, thread_worker, &ids[i]);
    }
    int all_ok = 1;
    for (int i = 0; i < 4; i++) {
        void *res = NULL;
        pthread_join(th[i], &res);
        if (res != NULL) all_ok = 0;
    }
    check_cond("thread_safety_4x200", all_ok);
}

static void test_decimal_input(void) {
    /* Sample each scale with both small and full-width significands. Every
     * successful shortcut has to match libc exactly, including the low bit. */
    uint64_t state = UINT64_C(682830491302);
    int ok = 1;
    for (int e = -345; e <= 310 && ok; ++e) {
        for (int i = 0; i < 64; ++i) {
            state = state * UINT64_C(6364136223846793005) + 1;
            uint64_t m = state >> i;
            double got;
            if (!sql_ext_decimal_to_double(m, e, &got)) continue;
            char input[64];
            snprintf(input, sizeof(input), "%llue%d", (unsigned long long)m, e);
            double expected = strtod(input, NULL);
            if (memcmp(&got, &expected, sizeof(double))) {
                fprintf(stderr, "decimal %s gave %a, expected %a\n", input, got, expected);
                ok = 0;
                break;
            }
        }
    }
    check_cond("decimal_to_double", ok);
}

static int check_decimal_format(const char *fmt, double d, int compare_sqlite) {
    const void *fn = sql_ext_find("printf");
    ExtVal args[2] = {v_text(fmt), v_real(d)};
    ExtVal text, numeric;
    char err[80];
    if (sql_ext_call_found(fn, args, 2, &text, err, sizeof(err)) || text.type != EXT_TEXT) return 0;
    int ok = 1;
    if (compare_sqlite) {
        char *ref = sqlite3_mprintf(fmt, d);
        ok = ref && !strcmp(ref, text.s);
        if (!ok) fprintf(stderr, "format %s %a: %s, SQLite %s\n", fmt, d, text.s, ref ? ref : "NULL");
        sqlite3_free(ref);
    }
    if (ok && sql_ext_printf_numeric(fn, fmt, strlen(fmt), d, &numeric)) {
        char *end;
        errno = 0;
        int64_t integer = strtoll(text.s, &end, 10);
        if (!errno && end == text.s + text.len) {
            ok = numeric.type == EXT_INT && integer == numeric.i;
        } else {
            double real = strtod(text.s, NULL);
            ok = numeric.type == EXT_REAL && !memcmp(&real, &numeric.r, sizeof(real));
        }
        if (!ok) fprintf(stderr, "numeric %s %a disagrees with parsing %s\n", fmt, d, text.s);
    }
    ext_val_free(&text);
    return ok;
}

static void test_decimal_output(sqlite3 *db) {
    /* SQLite's decimal conversion changed after 3.51. Exercise the same
     * modern results even on machines with an older system SQLite. */
    static const struct { const char *fmt; double d; const char *want; } cases[] = {
        {"%.0f", 2.5, "3"}, {"%.2f", -0.125, "-0.13"},
        {"%.0f", 0x1.3ffffffffffffp+1, "2"}, {"%.0f", 0x1.4000000000001p+1, "3"},
        {"%.20f", 0x1.e1b089a027527p-8, "0.00735000000000000200"},
        {"%.16g", 0x1.e1b089a027527p-8, "0.007350000000000001"},
        {"%.17g", 1e16, "10000000000000000"},
        {"%!.17g", 0.1, "0.1"}, {"%!.17g", 0x1.921fb54442d18p+1, "3.1415926535897931"},
        {"%!.26g", 0.1, "0.1000000000000000056"},
        {"%!.0e", 2.5, "3.0e+00"}, {"%!.0f", 0.125, "0.0"},
        {"%+-08.2f", 1.125, "+1.13   "}, {"%0-8.3f", 1.125, "1.125   "},
        {"%!#.1g", 1.25, "1."}, {"%!#.0E", 1.25, "1.0E+00"},
        {"%#.2f", -0.00001, "0.00"}, {"%0g", INFINITY, "9e+999"},
        {"%!.17g", 0x1p-1074, "4.9406564584124654e-324"}
    };
    for (size_t i = 0; i < sizeof(cases)/sizeof(*cases); ++i) {
        ExtVal args[] = {v_text(cases[i].fmt), v_real(cases[i].d)};
        diff_fn_or_expect_text(db, "decimal_boundary", "printf", args, 2, 3054000, cases[i].want);
    }
    static const char *formats[] = {
        "%g", "%e", "%!g", "%.20f", "%.0f", "%.2f", "%.16g", "%.17g", "%!.17g", "%!.20g",
        "%!f", "%!e", "%#g", "%#f", "%+g", "%010f", "%#.0f", "%#.3g", "%.15e", "%!.15f",
        "%!.0e", "%!.0f", "%.24e", "%!.26g", "%!.26f", "%.6f", "%.15g", "%.15f", "%.2e",
        "%.1g", "%.2g", "%G", "%.12E", "%,.2f", "%-+16.4g",
        "%!-012.2g", "%0-8.3f", "%!#.1g", "%!#.0E"
    };
    static const double edges[] = {0, -0.0, 0.5, -0.5, 1.125, -1.625, 1.005, 1e-4, 1e6,
                                   0x1p-1074, DBL_MIN, DBL_MAX, INFINITY, -INFINITY};
    int ok = 1;
    int modern = sqlite3_libversion_number() >= 3054000;
    uint64_t state = UINT64_C(195721);
    for (size_t i = 0; i < sizeof(formats)/sizeof(*formats) && ok; ++i) {
        for (size_t j = 0; j < sizeof(edges)/sizeof(*edges) && ok; ++j)
            ok = check_decimal_format(formats[i], edges[j], modern);
        for (int j = 0; j < 512 && ok; ++j) {
            state = state * UINT64_C(6364136223846793005) + 1;
            double d;
            memcpy(&d, &state, sizeof(d));
            if (isfinite(d)) {
                char libc[64], got[64];
                snprintf(libc, sizeof(libc), "%.15g", d);
                sql_ext_fmt_g15(got, sizeof(got), d);
                ok = !strcmp(libc, got) && check_decimal_format(formats[i], d, modern);
            }
            double threshold = (j + 0.5) * pow(10.0, (int)(state % 25) - 12);
            ok = ok && check_decimal_format(formats[i], threshold, modern) &&
                 check_decimal_format(formats[i], nextafter(threshold, 0), modern) &&
                 check_decimal_format(formats[i], nextafter(threshold, INFINITY), modern);
        }
    }
    check_cond("printf text and numeric agreement", ok);
}

int main(void) {
    printf("Testing sql_ext against System SQLite %s\n", sqlite3_libversion());
    sqlite3 *db = NULL;
    if (sqlite3_open(":memory:", &db) != SQLITE_OK) {
        fprintf(stderr, "Failed to open in-memory SQLite DB\n");
        return 1;
    }

    test_dispatcher();
    test_datetime(db);
    test_json1(db);
    test_printf(db);
    test_decimal_input();
    test_decimal_output(db);
    test_thread_safety();

    sqlite3_close(db);

    printf("Results: %d/%d passed (%d failed)\n", g_pass, g_total, g_fail);
    return g_fail == 0 ? 0 : 1;
}
