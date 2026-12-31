/*
 * fuzz_diff.c — High-Speed Differential SQLancer-Style Fuzzer & Adversarial
 * Parser/Executor Fuzz Harness for Lang-maker MVCC SQLite.
 *
 * Links directly against `build/libsqlite_mvcc.a` (or `build/asan/libsqlite_mvcc.a`)
 * and dynamically loads real System SQLite (`/usr/lib/libsqlite3.dylib`) via
 * `dlopen(..., RTLD_LAZY | RTLD_LOCAL)` so both engines execute in-process
 * with zero symbol collision.
 *
 * With --ring, the same workload goes through sqlite-mvccd or its JavaScript
 * client instead of straight into the library (see fuzz_ring.h).
 *
 * Build (release):
 *   clang -O2 -std=c11 -Wall -Wextra -Iinclude tests/fuzz_diff.c tests/fuzz_ring.c \
 *       build/libsqlite_mvcc.a -lpthread -lm -o /tmp/fuzz_diff
 *
 * Build (ASan):
 *   clang -O2 -g -fno-omit-frame-pointer -fsanitize=address -std=c11 \
 *       -Wall -Wextra -Iinclude tests/fuzz_diff.c tests/fuzz_ring.c \
 *       build/asan/libsqlite_mvcc.a -lpthread -lm -o /tmp/fuzz_diff_asan
 */

#define _POSIX_C_SOURCE 200809L

#include <ctype.h>
#include <dlfcn.h>
#include <inttypes.h>
#include <limits.h>
#include <math.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "mvcc_sqlite.h"
#include "fuzz_common.h"
#include "fuzz_ring.h"

static char g_tmp_mvcc_path[256];
static char g_tmp_sys_path[256];

static void unlink_db_files(const char *path) {
    if (!path || !path[0]) return;
    unlink(path);
    char aux[300];
    snprintf(aux, sizeof(aux), "%s.shm", path);
    unlink(aux);
    snprintf(aux, sizeof(aux), "%s-shm", path);
    unlink(aux);
    snprintf(aux, sizeof(aux), "%s-wal", path);
    unlink(aux);
    snprintf(aux, sizeof(aux), "%s-journal", path);
    unlink(aux);
}

static void cleanup_temp_files(void) {
    unlink_db_files(g_tmp_mvcc_path);
    unlink_db_files(g_tmp_sys_path);
    g_tmp_mvcc_path[0] = '\0';
    g_tmp_sys_path[0] = '\0';
}

/* =========================================================================
 * ASan Crash Context Reporting
 * ========================================================================= */

static struct {
    const char *phase;
    uint64_t seed;
    int round;
    int iter;
    int cat;
    char sql[4096];
    int sql_len;
} g_ctx;

static void ctx_set(const char *phase, uint64_t seed, int round, int iter, int cat,
                    const char *sql, int sql_len) {
    g_ctx.phase = phase;
    g_ctx.seed = seed;
    g_ctx.round = round;
    g_ctx.iter = iter;
    g_ctx.cat = cat;
    if (sql && sql_len > 0) {
        int copy_len = sql_len < (int)sizeof(g_ctx.sql) - 1 ? sql_len : (int)sizeof(g_ctx.sql) - 1;
        memcpy(g_ctx.sql, sql, (size_t)copy_len);
        g_ctx.sql[copy_len] = '\0';
        g_ctx.sql_len = sql_len;
    } else {
        g_ctx.sql[0] = '\0';
        g_ctx.sql_len = 0;
    }
}

#if defined(__SANITIZE_ADDRESS__)
#define FUZZ_HAS_ASAN 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define FUZZ_HAS_ASAN 1
#endif
#endif

#ifdef FUZZ_HAS_ASAN
void __asan_on_error(void);
void __asan_on_error(void) {
    fprintf(stderr,
            "\n=== FUZZ ASAN CRASH CONTEXT ===\n"
            "seed=0x%016" PRIx64 " phase=%s round=%d iter=%d cat=%d sql_len=%d\n"
            "SQL: ",
            g_ctx.seed, g_ctx.phase ? g_ctx.phase : "none",
            g_ctx.round, g_ctx.iter, g_ctx.cat, g_ctx.sql_len);
    int lim = g_ctx.sql_len < 1024 ? g_ctx.sql_len : 1024;
    if (lim > (int)sizeof(g_ctx.sql) - 1) lim = (int)sizeof(g_ctx.sql) - 1;
    for (int i = 0; i < lim; i++) {
        unsigned char ch = (unsigned char)g_ctx.sql[i];
        if (ch >= 32 && ch < 127) {
            fputc((int)ch, stderr);
        } else {
            fprintf(stderr, "\\x%02x", (unsigned)ch);
        }
    }
    fprintf(stderr, "\n===============================\n");
    fflush(stderr);
}
#endif

/* =========================================================================
 * System SQLite Dynamic Loader (zero symbol collision via dlopen RTLD_LOCAL)
 * ========================================================================= */

typedef struct sys_sqlite3 sys_sqlite3;
typedef struct sys_sqlite3_stmt sys_sqlite3_stmt;

typedef struct {
    void *handle;
    int (*open)(const char *, sys_sqlite3 **);
    int (*close)(sys_sqlite3 *);
    int (*exec)(sys_sqlite3 *, const char *,
                int (*)(void *, int, char **, char **), void *, char **);
    void (*free_mem)(void *);
    int (*prepare_v2)(sys_sqlite3 *, const char *, int,
                      sys_sqlite3_stmt **, const char **);
    int (*step)(sys_sqlite3_stmt *);
    int (*reset)(sys_sqlite3_stmt *);
    int (*finalize)(sys_sqlite3_stmt *);
    int (*column_count)(sys_sqlite3_stmt *);
    int (*column_type)(sys_sqlite3_stmt *, int);
    int64_t (*column_int64)(sys_sqlite3_stmt *, int);
    double (*column_double)(sys_sqlite3_stmt *, int);
    const unsigned char *(*column_text)(sys_sqlite3_stmt *, int);
    const void *(*column_blob)(sys_sqlite3_stmt *, int);
    int (*column_bytes)(sys_sqlite3_stmt *, int);
    const char *(*errmsg)(sys_sqlite3 *);
    int (*changes)(sys_sqlite3 *);
    const char *(*libversion)(void);
    int (*libversion_number)(void);
    int (*shutdown)(void);
    int (*test_control)(int, ...); /* NULL if the library does not export it */
} SysSqlite;

#define LOAD_SYS_SYM(sys, field, name) \
    load_sym((sys)->handle, (name), &(sys)->field, sizeof((sys)->field))

static bool sys_sqlite_load(SysSqlite *sys, const char *reference) {
    memset(sys, 0, sizeof(*sys));
    const char *sys_lib = NULL;
    sys->handle = open_reference_sqlite(reference, &sys_lib);
    if (!sys->handle) return false;
    bool ok = true;
    ok &= LOAD_SYS_SYM(sys, open, "sqlite3_open");
    ok &= LOAD_SYS_SYM(sys, close, "sqlite3_close");
    ok &= LOAD_SYS_SYM(sys, exec, "sqlite3_exec");
    ok &= LOAD_SYS_SYM(sys, free_mem, "sqlite3_free");
    ok &= LOAD_SYS_SYM(sys, prepare_v2, "sqlite3_prepare_v2");
    ok &= LOAD_SYS_SYM(sys, step, "sqlite3_step");
    ok &= LOAD_SYS_SYM(sys, reset, "sqlite3_reset");
    ok &= LOAD_SYS_SYM(sys, finalize, "sqlite3_finalize");
    ok &= LOAD_SYS_SYM(sys, column_count, "sqlite3_column_count");
    ok &= LOAD_SYS_SYM(sys, column_type, "sqlite3_column_type");
    ok &= LOAD_SYS_SYM(sys, column_int64, "sqlite3_column_int64");
    ok &= LOAD_SYS_SYM(sys, column_double, "sqlite3_column_double");
    ok &= LOAD_SYS_SYM(sys, column_text, "sqlite3_column_text");
    ok &= LOAD_SYS_SYM(sys, column_blob, "sqlite3_column_blob");
    ok &= LOAD_SYS_SYM(sys, column_bytes, "sqlite3_column_bytes");
    ok &= LOAD_SYS_SYM(sys, errmsg, "sqlite3_errmsg");
    ok &= LOAD_SYS_SYM(sys, changes, "sqlite3_changes");
    ok &= LOAD_SYS_SYM(sys, libversion, "sqlite3_libversion");
    ok &= LOAD_SYS_SYM(sys, libversion_number, "sqlite3_libversion_number");
    ok &= LOAD_SYS_SYM(sys, shutdown, "sqlite3_shutdown");
    if (!ok) {
        dlclose(sys->handle);
        sys->handle = NULL;
        return false;
    }
    void *test_control = dlsym(sys->handle, "sqlite3_test_control");
    if (test_control) memcpy(&sys->test_control, &test_control, sizeof(test_control));
    /* Sanity check: verify dlopen resolved distinct symbols from libsqlite_mvcc.a */
    void *mvcc_open_addr = NULL;
    void *sys_open_addr = NULL;
    int (*mvcc_open_fn)(const char *, sqlite3 **) = sqlite3_open;
    memcpy(&mvcc_open_addr, &mvcc_open_fn, sizeof(void *));
    memcpy(&sys_open_addr, &sys->open, sizeof(void *));
    if (mvcc_open_addr == sys_open_addr) {
        fprintf(stderr, "FATAL: symbol collision between libsqlite_mvcc and %s!\n", sys_lib);
        dlclose(sys->handle);
        sys->handle = NULL;
        return false;
    }
    return true;
}

static void sys_sqlite_unload(SysSqlite *sys) {
    if (sys->handle) {
        sys->shutdown();
        dlclose(sys->handle);
        sys->handle = NULL;
    }
}

/* =========================================================================
 * Unified Query Result & Comparison Engine
 * ========================================================================= */

#define MAX_DIFF_ROWS 25000

typedef struct {
    int type;
    int64_t i64;
    double f64;
    char *bytes;
    int len;
} Cell;

typedef struct {
    int ncols;
    Cell *cells;
} Row;

typedef struct {
    int rc;
    bool is_constraint;
    char *errmsg;
    int ncols;
    Row *rows;
    size_t nrows;
    size_t cap;
    bool truncated;
} QueryResult;

static void qr_init(QueryResult *qr) {
    memset(qr, 0, sizeof(*qr));
}

static void qr_free(QueryResult *qr) {
    if (qr->rows) {
        for (size_t i = 0; i < qr->nrows; i++) {
            for (int c = 0; c < qr->rows[i].ncols; c++) {
                free(qr->rows[i].cells[c].bytes);
            }
            free(qr->rows[i].cells);
        }
        free(qr->rows);
    }
    free(qr->errmsg);
    memset(qr, 0, sizeof(*qr));
}

static Row *qr_push_row(QueryResult *qr, int ncols) {
    if (qr->nrows >= qr->cap) {
        size_t nc = qr->cap ? qr->cap * 2 : 16;
        Row *nr = (Row *)realloc(qr->rows, nc * sizeof(Row));
        if (!nr) abort();
        qr->rows = nr;
        qr->cap = nc;
    }
    Row *r = &qr->rows[qr->nrows++];
    r->ncols = ncols;
    r->cells = ncols > 0 ? (Cell *)calloc((size_t)ncols, sizeof(Cell)) : NULL;
    return r;
}

static char *xstrdup_safe(const char *s) {
    if (!s) return NULL;
    size_t n = strlen(s);
    char *p = (char *)malloc(n + 1);
    if (!p) abort();
    memcpy(p, s, n + 1);
    return p;
}

static void run_mvcc_query(sqlite3 *db, const char *sql, QueryResult *out) {
    qr_init(out);
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db, sql, -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        out->rc = rc;
        out->is_constraint = ((rc & 0xFF) == SQLITE_CONSTRAINT);
        out->errmsg = xstrdup_safe(sqlite3_errmsg(db));
        if (stmt) sqlite3_finalize(stmt);
        return;
    }
    if (!stmt) {
        out->rc = SQLITE_OK;
        return;
    }
    out->ncols = sqlite3_column_count(stmt);
    while (true) {
        rc = sqlite3_step(stmt);
        if (rc == SQLITE_ROW) {
            if (out->ncols == 0) out->ncols = sqlite3_column_count(stmt);
            if (out->nrows >= MAX_DIFF_ROWS) {
                out->truncated = true;
                break;
            }
            Row *r = qr_push_row(out, out->ncols);
            for (int c = 0; c < out->ncols; c++) {
                int t = sqlite3_column_type(stmt, c);
                r->cells[c].type = t;
                if (t == SQLITE_INTEGER) {
                    r->cells[c].i64 = sqlite3_column_int64(stmt, c);
                } else if (t == SQLITE_FLOAT) {
                    r->cells[c].f64 = sqlite3_column_double(stmt, c);
                } else if (t == SQLITE_TEXT) {
                    const unsigned char *txt = sqlite3_column_text(stmt, c);
                    int n = sqlite3_column_bytes(stmt, c);
                    if (n < 0) n = 0;
                    r->cells[c].bytes = (char *)malloc((size_t)n + 1);
                    if (!r->cells[c].bytes) abort();
                    if (txt && n > 0) memcpy(r->cells[c].bytes, txt, (size_t)n);
                    r->cells[c].bytes[n] = '\0';
                    r->cells[c].len = n;
                } else if (t == SQLITE_BLOB) {
                    const void *bl = sqlite3_column_blob(stmt, c);
                    int n = sqlite3_column_bytes(stmt, c);
                    if (n < 0) n = 0;
                    r->cells[c].bytes = (char *)malloc((size_t)n + 1);
                    if (!r->cells[c].bytes) abort();
                    if (bl && n > 0) memcpy(r->cells[c].bytes, bl, (size_t)n);
                    r->cells[c].bytes[n] = '\0';
                    r->cells[c].len = n;
                }
            }
        } else if (rc == SQLITE_DONE) {
            if (out->ncols == 0) out->ncols = sqlite3_column_count(stmt);
            out->rc = SQLITE_OK;
            break;
        } else {
            out->rc = rc;
            out->is_constraint = ((rc & 0xFF) == SQLITE_CONSTRAINT);
            out->errmsg = xstrdup_safe(sqlite3_errmsg(db));
            break;
        }
    }
    int frc = sqlite3_finalize(stmt);
    if (out->rc == SQLITE_OK && frc != SQLITE_OK && !out->truncated) {
        out->rc = frc;
        out->is_constraint = ((frc & 0xFF) == SQLITE_CONSTRAINT);
        out->errmsg = xstrdup_safe(sqlite3_errmsg(db));
    }
}

static void run_sys_query(SysSqlite *sys, sys_sqlite3 *db, const char *sql, QueryResult *out) {
    qr_init(out);
    sys_sqlite3_stmt *stmt = NULL;
    int rc = sys->prepare_v2(db, sql, -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        out->rc = rc;
        out->is_constraint = ((rc & 0xFF) == SQLITE_CONSTRAINT);
        out->errmsg = xstrdup_safe(sys->errmsg(db));
        if (stmt) sys->finalize(stmt);
        return;
    }
    if (!stmt) {
        out->rc = SQLITE_OK;
        return;
    }
    out->ncols = sys->column_count(stmt);
    while (true) {
        rc = sys->step(stmt);
        if (rc == SQLITE_ROW) {
            if (out->nrows >= MAX_DIFF_ROWS) {
                out->truncated = true;
                break;
            }
            Row *r = qr_push_row(out, out->ncols);
            for (int c = 0; c < out->ncols; c++) {
                int t = sys->column_type(stmt, c);
                r->cells[c].type = t;
                if (t == SQLITE_INTEGER) {
                    r->cells[c].i64 = sys->column_int64(stmt, c);
                } else if (t == SQLITE_FLOAT) {
                    r->cells[c].f64 = sys->column_double(stmt, c);
                } else if (t == SQLITE_TEXT) {
                    const unsigned char *txt = sys->column_text(stmt, c);
                    int n = sys->column_bytes(stmt, c);
                    if (n < 0) n = 0;
                    r->cells[c].bytes = (char *)malloc((size_t)n + 1);
                    if (!r->cells[c].bytes) abort();
                    if (txt && n > 0) memcpy(r->cells[c].bytes, txt, (size_t)n);
                    r->cells[c].bytes[n] = '\0';
                    r->cells[c].len = n;
                } else if (t == SQLITE_BLOB) {
                    const void *bl = sys->column_blob(stmt, c);
                    int n = sys->column_bytes(stmt, c);
                    if (n < 0) n = 0;
                    r->cells[c].bytes = (char *)malloc((size_t)n + 1);
                    if (!r->cells[c].bytes) abort();
                    if (bl && n > 0) memcpy(r->cells[c].bytes, bl, (size_t)n);
                    r->cells[c].bytes[n] = '\0';
                    r->cells[c].len = n;
                }
            }
        } else if (rc == SQLITE_DONE) {
            out->rc = SQLITE_OK;
            break;
        } else {
            out->rc = rc;
            out->is_constraint = ((rc & 0xFF) == SQLITE_CONSTRAINT);
            out->errmsg = xstrdup_safe(sys->errmsg(db));
            break;
        }
    }
    int frc = sys->finalize(stmt);
    if (out->rc == SQLITE_OK && frc != SQLITE_OK && !out->truncated) {
        out->rc = frc;
        out->is_constraint = ((frc & 0xFF) == SQLITE_CONSTRAINT);
        out->errmsg = xstrdup_safe(sys->errmsg(db));
    }
}

static bool floats_equal(double a, double b) {
    if (isnan(a) && isnan(b)) return true;
    if (isnan(a) || isnan(b)) return false;
    if (isinf(a) && isinf(b)) return (a > 0) == (b > 0);
    if (isinf(a) || isinf(b)) return false;
    if (a == b) return a != 0 || signbit(a) == signbit(b); /* SQL cannot tell -0.0 from 0.0, but the C API can */
    double diff = fabs(a - b);
    double scale = fmax(1.0, fmax(fabs(a), fabs(b)));
    return diff <= 1e-11 * scale;
}

static bool cells_equal(const Cell *a, const Cell *b, bool *type_diff) {
    if (a->type != b->type) {
        if (type_diff) *type_diff = true;
        return false;
    }
    switch (a->type) {
    case SQLITE_NULL:
        return true;
    case SQLITE_INTEGER:
        return a->i64 == b->i64;
    case SQLITE_FLOAT:
        return floats_equal(a->f64, b->f64);
    case SQLITE_TEXT:
    case SQLITE_BLOB:
        if (a->len != b->len) return false;
        if (a->len == 0) return true;
        return memcmp(a->bytes, b->bytes, (size_t)a->len) == 0;
    default:
        return false;
    }
}

static int cell_canon_cmp(const Cell *a, const Cell *b) {
    if (a->type != b->type) return (a->type < b->type) ? -1 : 1;
    switch (a->type) {
    case SQLITE_NULL:
        return 0;
    case SQLITE_INTEGER:
        return (a->i64 < b->i64) ? -1 : (a->i64 > b->i64 ? 1 : 0);
    case SQLITE_FLOAT: {
        double da = (a->f64 == 0.0) ? 0.0 : a->f64;
        double db = (b->f64 == 0.0) ? 0.0 : b->f64;
        if (isnan(da) && isnan(db)) return 0;
        if (isnan(da)) return -1;
        if (isnan(db)) return 1;
        if (floats_equal(da, db)) return 0;
        return (da < db) ? -1 : 1;
    }
    case SQLITE_TEXT:
    case SQLITE_BLOB: {
        int mn = a->len < b->len ? a->len : b->len;
        if (mn > 0) {
            int r = memcmp(a->bytes, b->bytes, (size_t)mn);
            if (r != 0) return r;
        }
        return (a->len < b->len) ? -1 : (a->len > b->len ? 1 : 0);
    }
    default:
        return 0;
    }
}

static int row_canon_cmp(const void *pa, const void *pb) {
    const Row *a = (const Row *)pa;
    const Row *b = (const Row *)pb;
    int mn = a->ncols < b->ncols ? a->ncols : b->ncols;
    for (int i = 0; i < mn; i++) {
        int c = cell_canon_cmp(&a->cells[i], &b->cells[i]);
        if (c != 0) return c;
    }
    return (a->ncols < b->ncols) ? -1 : (a->ncols > b->ncols ? 1 : 0);
}

static bool rows_equal(const Row *a, const Row *b, bool *type_diff) {
    if (a->ncols != b->ncols) return false;
    for (int c = 0; c < a->ncols; c++) {
        if (!cells_equal(&a->cells[c], &b->cells[c], type_diff)) return false;
    }
    return true;
}

static void format_cell(StrBuf *sb, const Cell *c) {
    switch (c->type) {
    case SQLITE_NULL:
        sb_append(sb, "NULL");
        break;
    case SQLITE_INTEGER:
        sb_printf(sb, "INT(%" PRId64 ")", c->i64);
        break;
    case SQLITE_FLOAT:
        sb_printf(sb, "FLT(%.17g)", c->f64);
        break;
    case SQLITE_TEXT:
        sb_append(sb, "TXT('");
        for (int i = 0; i < c->len && i < 64; i++) {
            unsigned char ch = (unsigned char)c->bytes[i];
            if (ch >= 32 && ch < 127) sb_append_ch(sb, (char)ch);
            else sb_printf(sb, "\\x%02x", (unsigned)ch);
        }
        if (c->len > 64) sb_append(sb, "...");
        sb_append(sb, "')");
        break;
    case SQLITE_BLOB:
        sb_printf(sb, "BLOB(%d)", c->len);
        break;
    default:
        sb_printf(sb, "TYPE%d", c->type);
        break;
    }
}

static void format_row(StrBuf *sb, const Row *r) {
    sb_append_ch(sb, '[');
    for (int c = 0; c < r->ncols; c++) {
        if (c > 0) sb_append(sb, ", ");
        format_cell(sb, &r->cells[c]);
    }
    sb_append_ch(sb, ']');
}

typedef enum {
    CMP_MATCH = 0,
    CMP_MVCC_ERR_SYS_OK,
    CMP_MVCC_OK_SYS_ERR,
    CMP_COL_COUNT,
    CMP_ROW_COUNT,
    CMP_ORDER_MISMATCH,
    CMP_TYPE_MISMATCH,
    CMP_VALUE_MISMATCH,
    CMP_COUNT
} CmpKind;

static const char *cmp_kind_name(CmpKind k) {
    switch (k) {
    case CMP_MATCH:          return "MATCH";
    case CMP_MVCC_ERR_SYS_OK:return "MVCC_ERR_SYS_OK";
    case CMP_MVCC_OK_SYS_ERR:return "MVCC_OK_SYS_ERR";
    case CMP_COL_COUNT:      return "COL_COUNT_MISMATCH";
    case CMP_ROW_COUNT:      return "ROW_COUNT_MISMATCH";
    case CMP_ORDER_MISMATCH: return "ORDER_MISMATCH";
    case CMP_TYPE_MISMATCH:  return "TYPE_MISMATCH";
    case CMP_VALUE_MISMATCH: return "VALUE_MISMATCH";
    default:                 return "UNKNOWN";
    }
}

/*
 * Compare QueryResult from MVCC vs System SQLite.
 * - ordered: exact row-by-row order must match.
 * - order_key_cols > 0 (when ordered == false): the first `order_key_cols`
 *   columns must match row-by-row in order (validating ORDER BY key sequence
 *   even when ties exist), while full rows must match as a multiset.
 */
static CmpKind compare_results(QueryResult *mvcc, QueryResult *sys,
                               bool ordered, int order_key_cols,
                               size_t *out_diff_row) {
    *out_diff_row = 0;
    bool mvcc_ok = (mvcc->rc == SQLITE_OK);
    bool sys_ok = (sys->rc == SQLITE_OK);
    if (!mvcc_ok && sys_ok) return CMP_MVCC_ERR_SYS_OK;
    if (mvcc_ok && !sys_ok) return CMP_MVCC_OK_SYS_ERR;
    if (!mvcc_ok && !sys_ok) return CMP_MATCH;

    if (mvcc->truncated && sys->truncated) return CMP_MATCH;
    if (mvcc->ncols != sys->ncols) return CMP_COL_COUNT;
    if (mvcc->nrows != sys->nrows) return CMP_ROW_COUNT;
    if (mvcc->nrows == 0) return CMP_MATCH;

    if (ordered) {
        bool exact_ok = true;
        bool type_diff = false;
        size_t first_bad = 0;
        for (size_t i = 0; i < mvcc->nrows; i++) {
            if (!rows_equal(&mvcc->rows[i], &sys->rows[i], &type_diff)) {
                exact_ok = false;
                first_bad = i;
                break;
            }
        }
        if (exact_ok) return CMP_MATCH;

        /* Distinguish pure ordering bug from data/type bug by sorting copies */
        Row *mc = (Row *)malloc(mvcc->nrows * sizeof(Row));
        Row *sc = (Row *)malloc(sys->nrows * sizeof(Row));
        if (!mc || !sc) abort();
        memcpy(mc, mvcc->rows, mvcc->nrows * sizeof(Row));
        memcpy(sc, sys->rows, sys->nrows * sizeof(Row));
        qsort(mc, mvcc->nrows, sizeof(Row), row_canon_cmp);
        qsort(sc, sys->nrows, sizeof(Row), row_canon_cmp);
        bool multiset_ok = true;
        bool sorted_type_diff = false;
        for (size_t i = 0; i < mvcc->nrows; i++) {
            if (!rows_equal(&mc[i], &sc[i], &sorted_type_diff)) {
                multiset_ok = false;
                break;
            }
        }
        free(mc);
        free(sc);
        if (multiset_ok) {
            *out_diff_row = first_bad;
            return CMP_ORDER_MISMATCH;
        }
        *out_diff_row = first_bad;
        return (sorted_type_diff || type_diff) ? CMP_TYPE_MISMATCH : CMP_VALUE_MISMATCH;
    }

    /* Check ORDER BY prefix columns before sorting if requested */
    bool key_order_bad = false;
    size_t key_bad_row = 0;
    if (order_key_cols > 0 && order_key_cols <= mvcc->ncols) {
        for (size_t i = 0; i < mvcc->nrows; i++) {
            for (int c = 0; c < order_key_cols; c++) {
                if (!cells_equal(&mvcc->rows[i].cells[c], &sys->rows[i].cells[c], NULL)) {
                    key_order_bad = true;
                    key_bad_row = i;
                    break;
                }
            }
            if (key_order_bad) break;
        }
    }

    /* Sort copies so original order is preserved if we report ORDER_MISMATCH */
    Row *mc = (Row *)malloc(mvcc->nrows * sizeof(Row));
    Row *sc = (Row *)malloc(sys->nrows * sizeof(Row));
    if (!mc || !sc) abort();
    memcpy(mc, mvcc->rows, mvcc->nrows * sizeof(Row));
    memcpy(sc, sys->rows, sys->nrows * sizeof(Row));
    qsort(mc, mvcc->nrows, sizeof(Row), row_canon_cmp);
    qsort(sc, sys->nrows, sizeof(Row), row_canon_cmp);

    bool type_diff = false;
    for (size_t i = 0; i < mvcc->nrows; i++) {
        if (!rows_equal(&mc[i], &sc[i], &type_diff)) {
            /* Install sorted order so caller prints the exact differing multiset row */
            memcpy(mvcc->rows, mc, mvcc->nrows * sizeof(Row));
            memcpy(sys->rows, sc, sys->nrows * sizeof(Row));
            free(mc);
            free(sc);
            *out_diff_row = i;
            return type_diff ? CMP_TYPE_MISMATCH : CMP_VALUE_MISMATCH;
        }
    }
    free(mc);
    free(sc);
    if (key_order_bad) {
        *out_diff_row = key_bad_row;
        return CMP_ORDER_MISMATCH;
    }
    return CMP_MATCH;
}

/* =========================================================================
 * Configuration
 * ========================================================================= */

typedef struct {
    uint64_t seed;
    int parser_iters;
    int diff_rounds;
    int queries_per_round;
    bool only_parser;
    bool only_diff;
    bool only_ivm;
    bool only_clients;
    int max_print;
    int start_iter;
    int start_round;
    int dump_round;
    uint32_t skip_cat_mask;
    bool verbose;
    bool object_store;
} Config;

/* =========================================================================
 * MODE 1: Adversarial Parser & Executor Fuzzer
 * ========================================================================= */

static const char *const PARSER_SEED_SQL[] = {
    "CREATE TABLE t1 (id INTEGER PRIMARY KEY, a INTEGER, b TEXT, c REAL, d BLOB)",
    "CREATE TABLE t2 (k TEXT PRIMARY KEY, x INTEGER UNIQUE, y TEXT COLLATE NOCASE, z NUMERIC DEFAULT 0)",
    "CREATE INDEX idx_t1_a ON t1(a)",
    "CREATE INDEX idx_t1_bc ON t1(b, c DESC)",
    "CREATE INDEX idx_t2_xy ON t2(x, y)",
    "INSERT INTO t1 VALUES (1, 0, 'a', 0.5, X'DEADBEEF')",
    "INSERT INTO t1 VALUES (2, -1, 'A', -0.0, X'')",
    "INSERT INTO t1 VALUES (3, NULL, NULL, NULL, NULL)",
    "INSERT INTO t1 VALUES (4, 9223372036854775807, 'foo%bar', 1e100, X'000102')",
    "INSERT INTO t1 VALUES (5, -9223372036854775807 - 1, '', 1.0, X'FF')",
    "INSERT INTO t1 VALUES (6, 42, '10', 2.5, NULL)",
    "INSERT INTO t1 VALUES (7, 42, '2', -1.5, NULL)",
    "INSERT INTO t1 VALUES (8, 100, 'a ', 0.0, NULL)",
    "INSERT INTO t2 VALUES ('k1', 1, 'abc', 10)",
    "INSERT INTO t2 VALUES ('k2', 42, 'ABC', 0.5)",
    "INSERT INTO t2 VALUES ('k3', NULL, 'foo%bar', NULL)",
    "INSERT INTO t2 VALUES ('k4', -1, '', '10')",
    "INSERT INTO t2 VALUES ('k5', 0, 'xyz', -100)"
};

static const char *const VALID_SQL_TEMPLATES[] = {
    "SELECT id, a, b, c FROM t1 WHERE a > 0 AND b LIKE '%a%' ORDER BY c DESC, id ASC LIMIT 5 OFFSET 1",
    "SELECT t1.id, t2.k, t2.y FROM t1 LEFT JOIN t2 ON t1.a = t2.x WHERE t1.b IS NOT NULL",
    "SELECT b, COUNT(*), SUM(a), AVG(c), MIN(id), MAX(a) FROM t1 GROUP BY b HAVING COUNT(*) >= 1",
    "SELECT DISTINCT a FROM t1 WHERE a IN (1, 2, 42, NULL) OR b BETWEEN 'a' AND 'z'",
    "SELECT id FROM t1 WHERE EXISTS (SELECT 1 FROM t2 WHERE t2.x = t1.a)",
    "SELECT id, (SELECT MAX(x) FROM t2 WHERE t2.x <= t1.a) FROM t1",
    "SELECT a, b FROM t1 UNION SELECT x, y FROM t2 ORDER BY 1 DESC LIMIT 10",
    "SELECT a FROM t1 INTERSECT SELECT x FROM t2 EXCEPT SELECT 0",
    "WITH cte(p, q) AS (SELECT id, a FROM t1 WHERE a IS NOT NULL) SELECT p, q FROM cte ORDER BY p",
    "WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM r WHERE n < 10) SELECT SUM(n) FROM r",
    "SELECT CASE WHEN a IS NULL THEN 'n' WHEN a > 10 THEN 'hi' ELSE 'lo' END, COALESCE(b, 'x'), TYPEOF(c) FROM t1",
    "SELECT CAST(b AS INTEGER), ABS(a), LENGTH(b), LOWER(b), UPPER(b), SUBSTR(b, 1, 2), TRIM(b) FROM t1",
    "SELECT id FROM t1 INDEXED BY idx_t1_a WHERE a = 42",
    "SELECT id FROM t1 NOT INDEXED WHERE b = 'a'",
    "INSERT OR IGNORE INTO t1(id, a, b, c) VALUES (99, 7, 'z', 3.14)",
    "INSERT OR REPLACE INTO t2(k, x, y, z) VALUES ('k9', 99, 'hi', 1)",
    "UPDATE t1 SET a = a + 1, b = COALESCE(b, 'x') WHERE id = 99",
    "DELETE FROM t1 WHERE id = 99",
    "BEGIN; SAVEPOINT s1; INSERT INTO t1(id, a) VALUES (101, 1); ROLLBACK TO s1; RELEASE s1; COMMIT",
    "CREATE TABLE IF NOT EXISTS tmp_f (p INTEGER PRIMARY KEY, q TEXT UNIQUE DEFAULT 'x')",
    "CREATE INDEX IF NOT EXISTS idx_tmp_q ON tmp_f(q DESC)",
    "DROP TABLE IF EXISTS tmp_f",
    "PRAGMA table_info(t1)",
    "PRAGMA mvcc_stats",
    "EXPLAIN QUERY PLAN SELECT * FROM t1 JOIN t2 ON t1.a = t2.x WHERE t1.b = 'a'",
    "SELECT NULLIF(a, 0), IFNULL(c, -1.0), QUOTE(b), HEX(d), ZEROBLOB(4) FROM t1",
    "SELECT a + 1, a - 1, a * 2, a / 3, a % 2, b || '_x' FROM t1 WHERE a IS NOT NULL",
    "SELECT * FROM (SELECT id, a FROM t1 WHERE id > 2) AS s WHERE s.a IS NOT NULL",
    "INSERT INTO t1(id, a, b, c) VALUES (99, 7, 'z', 3.14) ON CONFLICT(id) DO UPDATE SET a = excluded.a + 1 WHERE excluded.a > 0 RETURNING id, a, b",
    "INSERT INTO t1(id, a, b) VALUES (99, 7, 'z') ON CONFLICT DO NOTHING RETURNING *",
    "UPDATE t1 SET a = a + 1 WHERE id = 99 RETURNING id, a",
    "DELETE FROM t1 WHERE id = 99 RETURNING id, b",
    "SELECT id, ROW_NUMBER() OVER (PARTITION BY b ORDER BY a DESC, id ASC), SUM(a) OVER (PARTITION BY b ORDER BY id ROWS BETWEEN 1 PRECEDING AND 1 FOLLOWING) FROM t1",
    "SELECT id, LAG(a, 1, -1) OVER (ORDER BY id), LEAD(b, 2, 'end') OVER (ORDER BY id), FIRST_VALUE(c) OVER (PARTITION BY b ORDER BY id) FROM t1",
    "CREATE TEMP TABLE IF NOT EXISTS tmp_p (id INTEGER PRIMARY KEY, v INT CHECK (v >= 0))",
    "SELECT json_extract('{\"a\":[1,2,{\"b\":\"x\"}]}', '$.a[2].b'), '{\"k\":42}' -> '$.k', '{\"k\":\"hi\"}' ->> '$.k'",
    "SELECT datetime('2024-06-15 12:34:56', '+3 days', 'start of month'), strftime('%Y-%m-%d %H:%M:%S', '2024-06-15 12:34:56', 'weekday 1')",
    "SELECT printf('%05d|%.2f|%s|%q|%Q|%x|%%', 42, 3.14159, 'hi', 'a''b', 'a''b', 255)"
};

static const char *const SQL_TOKENS[] = {
    "SELECT", "FROM", "WHERE", "AND", "OR", "NOT", "IN", "IS", "NULL", "BETWEEN",
    "LIKE", "ESCAPE", "GLOB", "CASE", "WHEN", "THEN", "ELSE", "END", "CAST", "AS",
    "JOIN", "LEFT", "INNER", "CROSS", "NATURAL", "ON", "USING", "GROUP", "BY",
    "HAVING", "ORDER", "ASC", "DESC", "NULLS", "FIRST", "LAST", "LIMIT", "OFFSET",
    "DISTINCT", "ALL", "UNION", "INTERSECT", "EXCEPT", "WITH", "RECURSIVE",
    "EXISTS", "INDEXED", "COLLATE", "NOCASE", "BINARY", "INSERT", "INTO", "VALUES",
    "REPLACE", "IGNORE", "UPDATE", "SET", "DELETE", "CREATE", "TABLE", "INDEX",
    "DROP", "ALTER", "ADD", "COLUMN", "PRIMARY", "KEY", "UNIQUE", "DEFAULT",
    "BEGIN", "COMMIT", "ROLLBACK", "SAVEPOINT", "RELEASE", "TO", "PRAGMA", "EXPLAIN",
    "QUERY", "PLAN", "t1", "t2", "id", "a", "b", "c", "d", "k", "x", "y", "z",
    "COUNT", "SUM", "TOTAL", "AVG", "MIN", "MAX", "ABS", "LENGTH", "SUBSTR",
    "COALESCE", "IFNULL", "NULLIF", "TYPEOF", "TRIM", "LOWER", "UPPER", "ZEROBLOB",
    "INTEGER", "REAL", "TEXT", "BLOB", "NUMERIC",
    "CONFLICT", "DO", "NOTHING", "EXCLUDED", "RETURNING", "OVER", "PARTITION",
    "ROWS", "RANGE", "GROUPS", "UNBOUNDED", "PRECEDING", "FOLLOWING", "CURRENT",
    "ROW", "FILTER", "WINDOW", "TRIGGER", "BEFORE", "AFTER", "INSTEAD", "OF",
    "FOR", "EACH", "NEW", "OLD", "RAISE", "ABORT", "FAIL", "CHECK", "FOREIGN",
    "REFERENCES", "CASCADE", "RESTRICT", "ACTION", "ATTACH", "DETACH", "DATABASE",
    "TEMP", "TEMPORARY", "VACUUM", "INTO", "->", "->>",
    "ROW_NUMBER", "RANK", "DENSE_RANK", "LAG", "LEAD", "FIRST_VALUE",
    "JSON", "JSON_EXTRACT", "JSON_SET", "JSON_PATCH", "STRFTIME", "DATETIME", "PRINTF", "FORMAT",
    "(", ")", ",", ";", ".", "*", "+", "-", "/", "%", "||", "=", "!=", "<>",
    "<", "<=", ">", ">=", "<<", ">>", "&", "|", "~", "?", ":p1",
    "0", "1", "-1", "9223372036854775807", "-9223372036854775808", "1e999",
    "'abc'", "''", "'%a%'", "X'00FF'", "X'ZZ'"
};

static sqlite3 *parser_open_live_db(void) {
    sqlite3 *db = NULL;
    if (sqlite3_open(":memory:", &db) != SQLITE_OK || !db) {
        fprintf(stderr, "Failed to open MVCC :memory: DB for parser fuzzer\n");
        abort();
    }
    size_t n = sizeof(PARSER_SEED_SQL) / sizeof(PARSER_SEED_SQL[0]);
    for (size_t i = 0; i < n; i++) {
        char *err = NULL;
        int rc = sqlite3_exec(db, PARSER_SEED_SQL[i], NULL, NULL, &err);
        if (err) sqlite3_free(err);
        if (rc != SQLITE_OK) {
            fprintf(stderr, "Parser seed SQL failed (%d): %s\n", rc, PARSER_SEED_SQL[i]);
            abort();
        }
    }
    return db;
}

static void gen_parser_input(Rng *r, int cat, StrBuf *out, int *out_nbyte, bool *out_do_bind) {
    sb_reset(out);
    *out_nbyte = -1;
    *out_do_bind = false;

    switch (cat) {
    case 0: {
        /* Deeply nested expressions & recursion bombs */
        static const int depths[] = {16, 50, 120, 200, 500, 1000, 2000};
        int d = depths[rng_u64(r, sizeof(depths) / sizeof(depths[0]))];
        int sub = (int)rng_u64(r, 9);
        if (sub == 0) {
            int pd = rng_prob(r, 1, 15) ? 25000 : d;
            sb_append(out, "SELECT ");
            for (int i = 0; i < pd; i++) sb_append_ch(out, '(');
            sb_append(out, "1");
            for (int i = 0; i < pd; i++) sb_append_ch(out, ')');
        } else if (sub == 1) {
            sb_append(out, "SELECT ");
            for (int i = 0; i < d; i++) sb_append(out, "NOT ");
            sb_append(out, "1");
        } else if (sub == 2) {
            const char *op = rng_prob(r, 1, 3) ? "- " : (rng_prob(r, 1, 2) ? "+ " : "~ ");
            sb_append(out, "SELECT ");
            for (int i = 0; i < d; i++) sb_append(out, op);
            sb_append(out, "1");
        } else if (sub == 3) {
            int cd = d > 400 ? 400 : d;
            sb_append(out, "SELECT ");
            for (int i = 0; i < cd; i++) sb_append(out, "CASE WHEN 1 THEN ");
            sb_append(out, "42");
            for (int i = 0; i < cd; i++) sb_append(out, " ELSE 0 END");
        } else if (sub == 4) {
            sb_append(out, "SELECT CASE ");
            for (int i = 0; i < d; i++) sb_printf(out, "WHEN a = %d THEN %d ", i, i);
            sb_append(out, "ELSE -1 END FROM t1");
        } else if (sub == 5) {
            int sd = d > 60 ? 60 : d;
            sb_append(out, "SELECT ");
            for (int i = 0; i < sd; i++) sb_append(out, "(SELECT ");
            sb_append(out, "1");
            for (int i = 0; i < sd; i++) sb_append_ch(out, ')');
        } else if (sub == 6) {
            const char *op = rng_prob(r, 1, 3) ? " + " : (rng_prob(r, 1, 2) ? " AND " : " OR ");
            sb_append(out, "SELECT 1");
            for (int i = 0; i < d; i++) sb_printf(out, "%s%d", op, i & 7);
        } else if (sub == 7) {
            int cd = d > 250 ? 250 : d;
            sb_append(out, "SELECT ");
            for (int i = 0; i < cd; i++) sb_append(out, "COALESCE(NULL, ");
            sb_append(out, "7");
            for (int i = 0; i < cd; i++) sb_append_ch(out, ')');
        } else {
            sb_append(out, "SELECT a FROM t1 WHERE a IN (");
            for (int i = 0; i < d; i++) {
                if (i > 0) sb_append_ch(out, ',');
                sb_printf(out, "%d", i);
            }
            sb_append_ch(out, ')');
        }
        break;
    }

    case 1: {
        /* Extreme arithmetic, overflow, div-by-zero, weird numeric literals */
        static const char *const arith_cases[] = {
            "SELECT 9999999999999999999999999999999999999999",
            "SELECT -9999999999999999999999999999999999999999",
            "SELECT -9223372036854775808",
            "SELECT 9223372036854775807",
            "SELECT 9223372036854775808",
            "SELECT -9223372036854775809",
            "SELECT -(-9223372036854775808)",
            "SELECT ABS(-9223372036854775808)",
            "SELECT (-9223372036854775807 - 1) / -1",
            "SELECT (-9223372036854775807 - 1) % -1",
            "SELECT -9223372036854775808 / -1",
            "SELECT -9223372036854775808 % -1",
            "SELECT 1 / 0, 1 % 0, 0 / 0, 1.0 / 0.0, 0.0 / 0.0, -1.0 / 0.0",
            "SELECT 1e999, -1e999, 1e-999, 1e308 * 10.0, 1e308 - 1e308, 1e999 - 1e999",
            "SELECT 9223372036854775807 + 1, (-9223372036854775807 - 1) - 1",
            "SELECT 9223372036854775807 * 9223372036854775807",
            "SELECT 1 << 64, 1 << -1, 1 << 999999, -1 >> 64, -1 >> -1",
            "SELECT (-9223372036854775807 - 1) << 1, (-9223372036854775807 - 1) >> 63",
            "SELECT a / 0, a % 0, a / -1, a * 9223372036854775807, a + a FROM t1",
            "SELECT SUM(a), TOTAL(a), AVG(a) FROM t1",
            "SELECT 0x, 0xGGGG, 0xFFFFFFFFFFFFFFFFF, 0x7FFFFFFFFFFFFFFF",
            "SELECT 1e, 1e+, 1e-, 1..2, .e5, 1.2.3, 0x1p999, .",
            "SELECT ~(-9223372036854775807 - 1), ~9223372036854775807"
        };
        const char *q = arith_cases[rng_u64(r, sizeof(arith_cases) / sizeof(arith_cases[0]))];
        sb_append(out, q);
        break;
    }

    case 2: {
        /* Lexer torture: unclosed quotes/comments, invalid blobs, embedded NUL, giant ids */
        int sub = (int)rng_u64(r, 12);
        if (sub == 0) {
            static const char *const unclosed[] = {
                "SELECT 'unclosed string",
                "SELECT \"unclosed ident",
                "SELECT `unclosed backtick",
                "SELECT [unclosed bracket",
                "SELECT /* unclosed comment",
                "SELECT /* nested /* comment */ still open",
                "SELECT 1 -- trailing comment no newline",
                "SELECT ''''''",
                "SELECT \"\"\"\"\"\"",
                "",
                "   \t\r\n   ",
                ";;;;;;"
            };
            sb_append(out, unclosed[rng_u64(r, sizeof(unclosed) / sizeof(unclosed[0]))]);
        } else if (sub == 1) {
            static const char *const blobs[] = {
                "SELECT X'ZZ'", "SELECT X'1'", "SELECT X'123'", "SELECT X''",
                "SELECT x'GG'", "SELECT X'", "SELECT X'00GG'", "SELECT X'DEADBEEF'"
            };
            sb_append(out, blobs[rng_u64(r, sizeof(blobs) / sizeof(blobs[0]))]);
        } else if (sub == 2) {
            /* Embedded NUL bytes with explicit nByte */
            sb_append(out, "SELECT 'abc");
            sb_append_ch(out, '\0');
            sb_append(out, "def' FROM t1 WHERE a = ");
            sb_append_ch(out, '\0');
            sb_append(out, "1");
            *out_nbyte = (int)out->len;
        } else if (sub == 3) {
            /* NUL inside comment and between tokens */
            sb_append(out, "SELECT /* ");
            sb_append_ch(out, '\0');
            sb_append(out, " */ 1 + 2");
            sb_append_ch(out, '\0');
            sb_append(out, " + 3");
            *out_nbyte = (int)out->len;
        } else if (sub == 4) {
            /* Giant identifier */
            int n = rng_int(r, 256, 8192);
            sb_append(out, "SELECT 1 AS ");
            for (int i = 0; i < n; i++) sb_append_ch(out, (char)('a' + (i % 26)));
        } else if (sub == 5) {
            /* Giant string literal */
            int n = rng_int(r, 512, 16384);
            sb_append(out, "SELECT '");
            for (int i = 0; i < n; i++) sb_append_ch(out, (char)('A' + (i % 26)));
            sb_append_ch(out, '\'');
        } else if (sub == 6) {
            /* Giant hex blob */
            int n = rng_int(r, 128, 4096);
            sb_append(out, "SELECT X'");
            static const char hex[] = "0123456789ABCDEF";
            for (int i = 0; i < n * 2; i++) sb_append_ch(out, hex[i & 15]);
            sb_append_ch(out, '\'');
        } else if (sub == 7) {
            /* Explicit small / zero / truncated nByte */
            const char *t = VALID_SQL_TEMPLATES[rng_u64(r, sizeof(VALID_SQL_TEMPLATES) / sizeof(VALID_SQL_TEMPLATES[0]))];
            sb_append(out, t);
            *out_nbyte = rng_int(r, 0, (int)out->len);
        } else if (sub == 8) {
            /* High-bit invalid UTF-8 bytes */
            sb_append(out, "SELECT '");
            int n = rng_int(r, 4, 64);
            for (int i = 0; i < n; i++) sb_append_ch(out, (char)(0x80 + rng_int(r, 0, 127)));
            sb_append(out, "'");
            *out_nbyte = (int)out->len;
        } else if (sub == 9) {
            /* Multi-statement string */
            sb_append(out, "SELECT 1; SELECT 2 FROM t1; SELECT 3;");
        } else if (sub == 10) {
            /* Lots of escaped single quotes */
            sb_append(out, "SELECT '");
            int n = rng_int(r, 10, 500);
            for (int i = 0; i < n; i++) sb_append(out, "''");
            sb_append_ch(out, '\'');
        } else {
            /* Strange punctuation soup */
            int n = rng_int(r, 1, 200);
            static const char punct[] = "()[]{}.,;:'\"`!@#$%^&*-+=<>/?|\\~ \t\n";
            for (int i = 0; i < n; i++) {
                sb_append_ch(out, punct[rng_u64(r, sizeof(punct) - 1)]);
            }
        }
        break;
    }

    case 3: {
        /* Mutated valid SQL: deletion, duplication, bit-flip, truncation, splice */
        size_t nt = sizeof(VALID_SQL_TEMPLATES) / sizeof(VALID_SQL_TEMPLATES[0]);
        const char *base = VALID_SQL_TEMPLATES[rng_u64(r, nt)];
        sb_append(out, base);
        int nmut = rng_int(r, 1, 4);
        for (int m = 0; m < nmut && out->len > 0; m++) {
            int op = (int)rng_u64(r, 6);
            if (op == 0 && out->len > 1) {
                /* Truncate */
                size_t cut = rng_u64(r, out->len);
                out->len = cut;
                out->data[cut] = '\0';
            } else if (op == 1) {
                /* Bit-flip */
                size_t pos = rng_u64(r, out->len);
                out->data[pos] ^= (char)(1u << rng_u64(r, 8));
                *out_nbyte = (int)out->len;
            } else if (op == 2 && out->len > 2) {
                /* Delete random span */
                size_t p1 = rng_u64(r, out->len);
                size_t del = 1 + rng_u64(r, (out->len - p1 > 16 ? 16 : out->len - p1));
                memmove(out->data + p1, out->data + p1 + del, out->len - (p1 + del) + 1);
                out->len -= del;
            } else if (op == 3) {
                /* Duplicate random span */
                size_t p1 = rng_u64(r, out->len);
                size_t span = 1 + rng_u64(r, (out->len - p1 > 20 ? 20 : out->len - p1));
                char tmp[32];
                if (span > sizeof(tmp)) span = sizeof(tmp);
                memcpy(tmp, out->data + p1, span);
                size_t dst = rng_u64(r, out->len + 1);
                sb_reserve(out, span);
                memmove(out->data + dst + span, out->data + dst, out->len - dst + 1);
                memcpy(out->data + dst, tmp, span);
                out->len += span;
            } else if (op == 4) {
                /* Splice token from SQL_TOKENS */
                const char *tok = SQL_TOKENS[rng_u64(r, sizeof(SQL_TOKENS) / sizeof(SQL_TOKENS[0]))];
                size_t tlen = strlen(tok);
                size_t dst = rng_u64(r, out->len + 1);
                sb_reserve(out, tlen + 2);
                memmove(out->data + dst + tlen + 2, out->data + dst, out->len - dst + 1);
                out->data[dst] = ' ';
                memcpy(out->data + dst + 1, tok, tlen);
                out->data[dst + 1 + tlen] = ' ';
                out->len += tlen + 2;
            } else {
                /* Splice tail from another valid template */
                const char *other = VALID_SQL_TEMPLATES[rng_u64(r, nt)];
                size_t olen = strlen(other);
                size_t p1 = rng_u64(r, out->len);
                size_t p2 = rng_u64(r, olen);
                out->len = p1;
                out->data[p1] = '\0';
                sb_append(out, other + p2);
            }
        }
        if (*out_nbyte >= 0) *out_nbyte = (int)out->len;
        break;
    }

    case 4: {
        /* Malformed DDL, ALTER, PRAGMA & Transactions */
        static const char *const ddl_cases[] = {
            "CREATE TABLE",
            "CREATE TABLE ()",
            "CREATE TABLE bad1 ()",
            "CREATE TABLE bad2 (a INT, a TEXT)",
            "CREATE TABLE bad3 (a INT PRIMARY KEY, b INT PRIMARY KEY)",
            "CREATE TABLE bad4 (a INT DEFAULT (1/0))",
            "CREATE TABLE bad5 (a INT DEFAULT 'x' NOT NULL UNIQUE PRIMARY KEY)",
            "CREATE INDEX ON t1()",
            "CREATE INDEX idx_bad ON nonexistent(a)",
            "CREATE INDEX idx_bad2 ON t1(nonexistent_col)",
            "CREATE UNIQUE INDEX idx_dup ON t1(a)",
            "DROP TABLE sqlite_master",
            "DROP TABLE nonexistent",
            "DROP INDEX nonexistent",
            "ALTER TABLE t1 ADD COLUMN",
            "ALTER TABLE nonexistent ADD COLUMN z INT",
            "ALTER TABLE t1 RENAME TO",
            "PRAGMA",
            "PRAGMA = 1",
            "PRAGMA table_info()",
            "PRAGMA table_info(t1)",
            "PRAGMA table_info(nonexistent)",
            "PRAGMA table_info('t1')",
            "PRAGMA cache_size = -99999999999999",
            "PRAGMA cache_size = 0",
            "PRAGMA cache_size = 'abc'",
            "PRAGMA journal_mode = wal",
            "PRAGMA journal_mode = invalid_mode",
            "PRAGMA shrink_memory",
            "PRAGMA mvcc_stats",
            "PRAGMA page_cache_stats",
            "PRAGMA wal_checkpoint(TRUNCATE)",
            "PRAGMA wal_checkpoint(PASSIVE)",
            "PRAGMA nonexistent_pragma(1, 2, 3)",
            "SAVEPOINT",
            "SAVEPOINT ''",
            "SAVEPOINT sp_a",
            "RELEASE sp_a",
            "RELEASE nonexistent_sp",
            "ROLLBACK TO nonexistent_sp",
            "ROLLBACK TO sp_a",
            "BEGIN CONCURRENT",
            "BEGIN READONLY",
            "BEGIN IMMEDIATE",
            "BEGIN EXCLUSIVE",
            "COMMIT",
            "ROLLBACK",
            "EXPLAIN SELECT * FROM t1",
            "EXPLAIN QUERY PLAN SELECT * FROM t1 WHERE a = 1"
        };
        sb_append(out, ddl_cases[rng_u64(r, sizeof(ddl_cases) / sizeof(ddl_cases[0]))]);
        break;
    }

    case 5: {
        /* WITH [RECURSIVE] adversarial queries */
        static const char *const cte_cases[] = {
            "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < 25) SELECT COUNT(*), MAX(x) FROM c",
            "WITH RECURSIVE c(x) AS (SELECT 1 UNION SELECT (x + 1) % 7 FROM c) SELECT * FROM c",
            "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c) SELECT * FROM c LIMIT 10",
            "WITH RECURSIVE c(x, y) AS (SELECT 1 UNION ALL SELECT x + 1, x + 2, x + 3 FROM c WHERE x < 5) SELECT * FROM c",
            "WITH RECURSIVE c(x, y, z) AS (SELECT 1, 2 UNION ALL SELECT x + 1 FROM c WHERE x < 5) SELECT * FROM c",
            "WITH RECURSIVE c(x) AS (SELECT 1 INTERSECT SELECT x + 1 FROM c) SELECT * FROM c",
            "WITH RECURSIVE c(x) AS (SELECT 1 EXCEPT SELECT x + 1 FROM c) SELECT * FROM c",
            "WITH RECURSIVE c(x) AS (SELECT * FROM c) SELECT * FROM c",
            "WITH c AS (SELECT * FROM c) SELECT * FROM c",
            "WITH c(a, b, c) AS (SELECT 1) SELECT * FROM c",
            "WITH c AS (SELECT 1), c AS (SELECT 2) SELECT * FROM c",
            "WITH c1 AS (SELECT id, a FROM t1), c2 AS (SELECT id FROM c1 WHERE a > 0) SELECT * FROM c1 JOIN c2 ON c1.id = c2.id",
            "WITH c AS () SELECT * FROM c",
            "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < 3) SELECT * FROM c JOIN c AS c2 ON c.x = c2.x",
            "WITH RECURSIVE c(x) AS (SELECT a FROM t1 UNION ALL SELECT x + 1 FROM c WHERE x < 50) SELECT COUNT(*) FROM c"
        };
        /* Also occasionally test completely unbounded WITH RECURSIVE (without LIMIT) */
        if (rng_prob(r, 1, 25)) {
            sb_append(out, "WITH RECURSIVE inf(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM inf) SELECT COUNT(*) FROM inf");
        } else {
            sb_append(out, cte_cases[rng_u64(r, sizeof(cte_cases) / sizeof(cte_cases[0]))]);
        }
        break;
    }

    case 6: {
        /* Adversarial ORDER BY, GROUP BY, HAVING, LIMIT, OFFSET, JOIN */
        static const char *const clause_cases[] = {
            "SELECT * FROM t1 ORDER BY 0",
            "SELECT * FROM t1 ORDER BY -1",
            "SELECT * FROM t1 ORDER BY 9999",
            "SELECT * FROM t1 ORDER BY 9223372036854775807",
            "SELECT * FROM t1 ORDER BY a NULLS FIRST, b NULLS LAST",
            "SELECT * FROM t1 ORDER BY b COLLATE nonexistent",
            "SELECT * FROM t1 GROUP BY 0",
            "SELECT * FROM t1 GROUP BY 9999",
            "SELECT a FROM t1 HAVING a > 1",
            "SELECT SUM(COUNT(*)) FROM t1",
            "SELECT COUNT(DISTINCT a), SUM(DISTINCT a) FROM t1",
            "SELECT * FROM t1 LIMIT -1",
            "SELECT * FROM t1 LIMIT -9223372036854775808",
            "SELECT * FROM t1 LIMIT 9223372036854775807",
            "SELECT * FROM t1 LIMIT 1 OFFSET 9223372036854775807",
            "SELECT * FROM t1 LIMIT -9223372036854775808 OFFSET 9223372036854775807",
            "SELECT * FROM t1 LIMIT -9223372036854775808 OFFSET -9223372036854775808",
            "SELECT * FROM t1 LIMIT 'abc' OFFSET NULL",
            "SELECT * FROM t1 LIMIT 0 OFFSET 0",
            "SELECT * FROM t1 LIMIT 1, 2",
            "SELECT * FROM t1 NATURAL JOIN t2",
            "SELECT * FROM t1 JOIN t2 USING (nonexistent)",
            "SELECT * FROM t1 LEFT JOIN t2 ON",
            "SELECT * FROM t1 CROSS JOIN t2 JOIN t1 AS t1b ON t1.id = t1b.id",
            "SELECT * FROM t1 INDEXED BY nonexistent WHERE a = 1",
            "SELECT * FROM t1 INDEXED BY idx_t2_xy WHERE a = 1",
            "SELECT * FROM t1 NOT INDEXED WHERE a = 1",
            "SELECT a FROM t1 UNION SELECT x, y FROM t2",
            "SELECT a, b FROM t1 UNION SELECT x FROM t2",
            "SELECT a, b FROM t1 UNION ALL SELECT x FROM t2",
            "SELECT a, b FROM t1 INTERSECT SELECT x FROM t2",
            "SELECT a, b FROM t1 EXCEPT SELECT x FROM t2",
            "SELECT * FROM t1 WHERE (a, b) = (1, 'a')",
            "SELECT * FROM t1 WHERE a IN (SELECT x, y FROM t2)",
            "SELECT (SELECT x, y FROM t2) FROM t1",
            "SELECT a, ROW_NUMBER() OVER (ORDER BY a) FROM t1",
            "CREATE VIEW v1 AS SELECT * FROM t1",
            "DROP VIEW IF EXISTS v1",
            "INSERT INTO t1 VALUES (999, 1)",
            "INSERT INTO t1 VALUES (999, 1, 2, 3, 4, 5, 6, 7)",
            "INSERT INTO t1(id, a) VALUES (999, 1) ON CONFLICT(id) DO UPDATE SET a = excluded.a",
            "DELETE FROM t1 WHERE id = 999 RETURNING *",
            "VACUUM",
            "ANALYZE",
            "REINDEX"
        };
        sb_append(out, clause_cases[rng_u64(r, sizeof(clause_cases) / sizeof(clause_cases[0]))]);
        break;
    }

    case 7: {
        /* Pathological LIKE, CAST, and built-in function edge cases */
        static const char *const func_cases[] = {
            "SELECT 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaab' LIKE '%a%a%a%a%a%a%a%a%a%a%a%a%b'",
            "SELECT 'aaaaaaaaaaaaaaaaaaaaaaaaaaaa' LIKE '%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%b'",
            "SELECT b LIKE '%%%%%%%%%%%%%%%%%%%%%%' FROM t1",
            "SELECT 'abc' LIKE 'a%c' ESCAPE ''",
            "SELECT 'abc' LIKE 'a%c' ESCAPE 'ab'",
            "SELECT 'abc' LIKE 'a%c' ESCAPE NULL",
            "SELECT 'a%c' LIKE 'a%%c' ESCAPE '%'",
            "SELECT 'abc' LIKE NULL, NULL LIKE '%'",
            "SELECT CAST('999999999999999999999999999' AS INTEGER)",
            "SELECT CAST('1e999' AS REAL), CAST('-1e999' AS REAL)",
            "SELECT CAST(NULL AS BLOB), CAST(X'004100' AS TEXT), CAST(1.5 AS INTEGER)",
            "SELECT CAST(1 AS UNKNOWN_TYPE), CAST(1 AS ), CAST( AS INT)",
            "SELECT ABS(), ABS(1, 2), ABS('abc'), ABS(NULL)",
            "SELECT SUBSTR(), SUBSTR('abc', -9223372036854775807 - 1, 9223372036854775807)",
            "SELECT SUBSTR('abc', 1, -9223372036854775807 - 1), SUBSTR('abc', 0, 2), SUBSTR('abc', -100, 5)",
            "SELECT ZEROBLOB(-1), ZEROBLOB(0), ZEROBLOB(999999999999)",
            "SELECT REPLACE('aaa', '', 'b'), REPLACE('aaaa', 'a', 'aaaaaaaa'), REPLACE(NULL, 'a', 'b')",
            "SELECT INSTR('abc', ''), INSTR('', ''), TRIM('abc', ''), LTRIM(NULL), RTRIM(123)",
            "SELECT HEX(NULL), HEX(123), QUOTE(NULL), QUOTE('a''b'), TYPEOF(NULL)",
            "SELECT COALESCE(), IFNULL(1), NULLIF(1), MIN(), MAX()",
            "SELECT CONCAT(), CONCAT(1, NULL, 'a'), CONCAT_WS(',', 1, NULL, 'b'), CONCAT_WS()",
            "SELECT IF(1, 2, 3), IF(1, 2), LENGTH(X'000102'), LENGTH(NULL), LOWER(123), UPPER(NULL)",
            "SELECT UNKNOWN_FUNC(1, 2, 3) FROM t1"
        };
        sb_append(out, func_cases[rng_u64(r, sizeof(func_cases) / sizeof(func_cases[0]))]);
        break;
    }

    case 8: {
        /* Pure random token soup & raw random bytes */
        if (rng_prob(r, 2, 3)) {
            int ntok = rng_int(r, 1, 35);
            size_t nt = sizeof(SQL_TOKENS) / sizeof(SQL_TOKENS[0]);
            for (int i = 0; i < ntok; i++) {
                if (i > 0) sb_append_ch(out, ' ');
                sb_append(out, SQL_TOKENS[rng_u64(r, nt)]);
            }
        } else {
            int n = rng_int(r, 0, 200);
            for (int i = 0; i < n; i++) {
                sb_append_ch(out, (char)(rng_next(r) & 0xFF));
            }
            *out_nbyte = n;
        }
        break;
    }

    case 9: {
        /* Prepared statement bind & reset stress (cat 9) */
        static const char *const bind_queries[] = {
            "SELECT id, a, b FROM t1 WHERE a = ? OR b = ?2 OR c > :cval",
            "SELECT ?1 + ?2, ?3 || ?1, COALESCE(?1, ?2, ?3)",
            "SELECT * FROM t1 WHERE a BETWEEN ? AND ? AND b LIKE ?",
            "INSERT OR IGNORE INTO t1(id, a, b, c, d) VALUES (?1, ?2, ?3, ?4, ?5)",
            "SELECT * FROM t1 WHERE a IN (?1, ?2, ?3) LIMIT ?4 OFFSET ?5",
            "SELECT ?999, :missing, @at, $dollar"
        };
        sb_append(out, bind_queries[rng_u64(r, sizeof(bind_queries) / sizeof(bind_queries[0]))]);
        *out_do_bind = true;
        break;
    }

    case 10: {
        /* Adversarial UPSERT (ON CONFLICT ... DO UPDATE/NOTHING), RETURNING & Window Functions */
        if (rng_prob(r, 1, 4)) {
            /* Dynamically generated multi-window query with tricky frames & nesting */
            static const char *const wfns[] = {
                "ROW_NUMBER()", "RANK()", "DENSE_RANK()",
                "LAG(a, 1, -1)", "LAG(b, 0, '')", "LAG(a, -2, 0)", "LAG(c, 999999, 0.0)",
                "LEAD(a, 1, 0)", "LEAD(b, 2, 'x')", "FIRST_VALUE(a)", "FIRST_VALUE(b)",
                "SUM(a)", "COUNT(*)", "COUNT(b)", "AVG(c)", "MIN(b)", "MAX(a)"
            };
            static const char *const bounds[] = {
                "UNBOUNDED PRECEDING", "CURRENT ROW", "UNBOUNDED FOLLOWING",
                "0 PRECEDING", "1 PRECEDING", "2 PRECEDING", "999999 PRECEDING", "-1 PRECEDING",
                "0 FOLLOWING", "1 FOLLOWING", "2 FOLLOWING", "999999 FOLLOWING", "-1 FOLLOWING"
            };
            sb_append(out, "SELECT id");
            int nw = rng_int(r, 1, 4);
            for (int w = 0; w < nw; w++) {
                sb_printf(out, ", %s OVER (", wfns[rng_u64(r, sizeof(wfns) / sizeof(wfns[0]))]);
                if (rng_prob(r, 2, 3)) {
                    sb_printf(out, "PARTITION BY %s ", rng_prob(r, 1, 2) ? "b" : "a, c");
                }
                if (rng_prob(r, 3, 4)) {
                    sb_printf(out, "ORDER BY %s %s ",
                              rng_prob(r, 1, 2) ? "a" : "c, id",
                              rng_prob(r, 1, 2) ? "DESC" : "ASC");
                }
                if (rng_prob(r, 2, 3)) {
                    const char *mode = rng_prob(r, 3, 4) ? "ROWS" : (rng_prob(r, 1, 2) ? "RANGE" : "GROUPS");
                    const char *b1 = bounds[rng_u64(r, sizeof(bounds) / sizeof(bounds[0]))];
                    const char *b2 = bounds[rng_u64(r, sizeof(bounds) / sizeof(bounds[0]))];
                    sb_printf(out, "%s BETWEEN %s AND %s", mode, b1, b2);
                }
                sb_append_ch(out, ')');
            }
            sb_append(out, " FROM t1 ORDER BY id");
        } else {
            static const char *const uw_cases[] = {
                /* Malformed / nested ON CONFLICT */
                "INSERT INTO t1 VALUES (1, 2, 'x', 1.0, NULL) ON CONFLICT",
                "INSERT INTO t1 VALUES (1, 2, 'x', 1.0, NULL) ON CONFLICT () DO NOTHING",
                "INSERT INTO t1 VALUES (1, 2, 'x', 1.0, NULL) ON CONFLICT (nonexistent) DO NOTHING",
                "INSERT INTO t1 VALUES (1, 2, 'x', 1.0, NULL) ON CONFLICT (id) DO",
                "INSERT INTO t1 VALUES (1, 2, 'x', 1.0, NULL) ON CONFLICT (id) DO UPDATE",
                "INSERT INTO t1 VALUES (1, 2, 'x', 1.0, NULL) ON CONFLICT (id) DO UPDATE SET",
                "INSERT INTO t1 VALUES (1, 2, 'x', 1.0, NULL) ON CONFLICT (id) DO UPDATE SET a = excluded.nonexistent",
                "INSERT INTO t1 VALUES (1, 2, 'x', 1.0, NULL) ON CONFLICT (id) DO UPDATE SET nonexistent = 1",
                "INSERT INTO t1 VALUES (1, 2, 'x', 1.0, NULL) ON CONFLICT (id) DO UPDATE SET a = excluded.a WHERE",
                "INSERT INTO t1 VALUES (1, 2, 'x', 1.0, NULL) ON CONFLICT (id) DO UPDATE SET a = t1.a + excluded.a WHERE t1.a < excluded.a ON CONFLICT DO NOTHING",
                "INSERT INTO t1(id, a, b) VALUES (901, 1, 'a'), (901, 2, 'b'), (901, 3, 'c') ON CONFLICT(id) DO UPDATE SET a = COALESCE(t1.a, 0) + excluded.a RETURNING id, a, b",
                "INSERT INTO t1(id, a) SELECT id, a FROM t1 WHERE id <= 3 ON CONFLICT(id) DO UPDATE SET a = excluded.a + 1 RETURNING *",
                "INSERT INTO t1(id, a) VALUES (902, 1) ON CONFLICT(id) WHERE a > 0 DO UPDATE SET a = excluded.a RETURNING id, a",
                "INSERT INTO t2(k, x, y) VALUES ('k1', 42, 'z') ON CONFLICT(k) DO UPDATE SET x = excluded.x, y = excluded.y RETURNING k, x, y",
                "INSERT INTO t2(k, x, y) VALUES ('k99', 42, 'z') ON CONFLICT(x) DO UPDATE SET y = excluded.y || '_u' WHERE t2.x = excluded.x RETURNING *",
                "UPDATE t1 SET a = 1 ON CONFLICT DO NOTHING",
                /* Malformed / nested RETURNING */
                "INSERT INTO t1(id, a) VALUES (903, 1) RETURNING",
                "INSERT INTO t1(id, a) VALUES (903, 1) RETURNING ,",
                "INSERT INTO t1(id, a) VALUES (903, 1) RETURNING *, nonexistent",
                "INSERT INTO t1(id, a) VALUES (903, 1) RETURNING COUNT(*)",
                "INSERT INTO t1(id, a) VALUES (903, 1) RETURNING (SELECT MAX(a) FROM t1)",
                "INSERT INTO t1(id, a) VALUES (903, 1) RETURNING ROW_NUMBER() OVER (ORDER BY id)",
                "INSERT OR REPLACE INTO t1(id, a, b) VALUES (903, 7, 'r') RETURNING id, a + 10 AS a2, b || '!'",
                "UPDATE t1 SET a = COALESCE(a, 0) + 1 WHERE id = 903 RETURNING *, id * 2",
                "UPDATE t1 SET a = 1 WHERE 0 RETURNING",
                "DELETE FROM t1 WHERE id >= 900 RETURNING *, b || '_del'",
                "DELETE FROM t1 WHERE id = 903 RETURNING a ORDER BY a",
                "SELECT * FROM t1 RETURNING *",
                /* Malformed / nested Window syntax */
                "SELECT ROW_NUMBER() OVER () FROM t1",
                "SELECT ROW_NUMBER() OVER FROM t1",
                "SELECT ROW_NUMBER() OVER (PARTITION BY) FROM t1",
                "SELECT ROW_NUMBER() OVER (ORDER BY) FROM t1",
                "SELECT ROW_NUMBER() OVER (PARTITION BY b ORDER BY a DESC ROWS BETWEEN UNBOUNDED PRECEDING AND UNBOUNDED FOLLOWING) FROM t1",
                "SELECT SUM(a) OVER (ORDER BY id ROWS BETWEEN UNBOUNDED FOLLOWING AND UNBOUNDED PRECEDING) FROM t1",
                "SELECT SUM(a) OVER (ORDER BY id ROWS BETWEEN -1 PRECEDING AND 1 FOLLOWING) FROM t1",
                "SELECT SUM(a) OVER (ORDER BY id ROWS BETWEEN 999999999999 PRECEDING AND 999999999999 FOLLOWING) FROM t1",
                "SELECT SUM(a) OVER (ORDER BY id ROWS BETWEEN CURRENT ROW AND 1 PRECEDING) FROM t1",
                "SELECT SUM(a) OVER (ORDER BY id ROWS BETWEEN 2 FOLLOWING AND 1 FOLLOWING) FROM t1",
                "SELECT SUM(a) OVER (ORDER BY id ROWS UNBOUNDED PRECEDING) FROM t1",
                "SELECT SUM(a) OVER (ORDER BY id ROWS 5 PRECEDING) FROM t1",
                "SELECT SUM(a) OVER (ORDER BY id ROWS CURRENT ROW) FROM t1",
                "SELECT SUM(a) OVER (ORDER BY id ROWS BETWEEN) FROM t1",
                "SELECT LAG() OVER (ORDER BY id), LEAD() OVER (ORDER BY id), FIRST_VALUE() OVER (ORDER BY id) FROM t1",
                "SELECT ROW_NUMBER(1) OVER (ORDER BY id), RANK(1) OVER (ORDER BY id), DENSE_RANK(1) OVER (ORDER BY id) FROM t1",
                "SELECT SUM(SUM(a) OVER (ORDER BY id)) OVER (ORDER BY id) FROM t1",
                "SELECT id FROM t1 WHERE ROW_NUMBER() OVER (ORDER BY id) = 1",
                "SELECT id FROM t1 GROUP BY ROW_NUMBER() OVER (ORDER BY id)",
                "SELECT b, COUNT(*), RANK() OVER (ORDER BY COUNT(*) DESC) FROM t1 GROUP BY b",
                "SELECT a, SUM(a) OVER w FROM t1 WINDOW w AS (PARTITION BY b ORDER BY id)",
                "SELECT a, SUM(a) OVER unknown_win FROM t1",
                "SELECT ROW_NUMBER() FROM t1"
            };
            sb_append(out, uw_cases[rng_u64(r, sizeof(uw_cases) / sizeof(uw_cases[0]))]);
        }
        break;
    }

    case 11: {
        /* Adversarial Triggers, CHECK, FOREIGN KEY, ATTACH/DETACH, TEMP tables, VACUUM */
        static const char *const ddl2_cases[] = {
            /* Triggers */
            "CREATE TRIGGER",
            "CREATE TRIGGER trg_bad1",
            "CREATE TRIGGER trg_bad2 BEFORE",
            "CREATE TRIGGER trg_bad3 BEFORE INSERT ON t1 BEGIN END",
            "CREATE TRIGGER trg_bad4 AFTER INSERT ON t1 BEGIN SELECT 1;",
            "CREATE TRIGGER trg_bad5 BEFORE INSERT ON nonexistent BEGIN SELECT 1; END",
            "CREATE TRIGGER trg_bad6 INSTEAD OF INSERT ON t1 BEGIN SELECT 1; END",
            "CREATE TRIGGER trg_bad7 AFTER INSERT ON t1 BEGIN SELECT OLD.a; END",
            "CREATE TRIGGER trg_bad8 AFTER DELETE ON t1 BEGIN SELECT NEW.a; END",
            "CREATE TRIGGER trg_bad9 AFTER INSERT ON t1 BEGIN SELECT RAISE(BOGUS, 'x'); END",
            "CREATE TRIGGER trg_bad10 AFTER INSERT ON t1 WHEN BEGIN SELECT 1; END",
            "CREATE TRIGGER IF NOT EXISTS trg_p1 AFTER INSERT ON t1 WHEN NEW.id > 500 BEGIN INSERT OR IGNORE INTO t2(k, x) VALUES ('tk'||NEW.id, NEW.a); END",
            "CREATE TRIGGER IF NOT EXISTS trg_p2 BEFORE UPDATE OF a, b ON t1 WHEN NEW.a < -1000 BEGIN SELECT RAISE(ABORT, 'too small'); END",
            "CREATE TRIGGER IF NOT EXISTS trg_p3 BEFORE DELETE ON t1 WHEN OLD.id = 99999 BEGIN SELECT RAISE(IGNORE); END",
            "CREATE TRIGGER IF NOT EXISTS trg_p4 AFTER INSERT ON t1 FOR EACH ROW WHEN NEW.id = 88888 BEGIN SELECT RAISE(ROLLBACK, 'rb'); END",
            "CREATE TRIGGER IF NOT EXISTS trg_p5 AFTER INSERT ON t1 WHEN NEW.id = 77777 BEGIN SELECT RAISE(FAIL, 'fl'); END",
            "CREATE TEMP TRIGGER IF NOT EXISTS trg_tmp AFTER INSERT ON t1 WHEN NEW.id = 66666 BEGIN SELECT 1; END",
            "DROP TRIGGER IF EXISTS trg_p1",
            "DROP TRIGGER IF EXISTS trg_p2",
            "DROP TRIGGER IF EXISTS trg_p3",
            "DROP TRIGGER IF EXISTS trg_tmp",
            "DROP TRIGGER nonexistent_trg",
            "DROP TRIGGER",
            /* CHECK constraints */
            "CREATE TABLE chk_bad1 (a INT CHECK ())",
            "CREATE TABLE chk_bad2 (a INT CHECK (nonexistent > 0))",
            "CREATE TABLE chk_bad3 (a INT CHECK (1 / 0))",
            "CREATE TABLE chk_bad4 (a INT CHECK (a IN (SELECT id FROM t1)))",
            "CREATE TABLE IF NOT EXISTS chk_ok (id INTEGER PRIMARY KEY, a INT CHECK (a >= 0 AND a <= 100), b TEXT CHECK (LENGTH(b) < 20), CHECK (a != 13))",
            "INSERT OR IGNORE INTO chk_ok VALUES (1, 50, 'ok')",
            "INSERT INTO chk_ok VALUES (2, -5, 'bad')",
            "INSERT INTO chk_ok VALUES (3, 13, 'bad13')",
            "DROP TABLE IF EXISTS chk_ok",
            /* FOREIGN KEY constraints */
            "PRAGMA foreign_keys = ON",
            "PRAGMA foreign_keys = OFF",
            "PRAGMA foreign_keys = 1",
            "PRAGMA foreign_keys = invalid_val",
            "PRAGMA foreign_keys",
            "PRAGMA foreign_key_check",
            "PRAGMA foreign_key_list(t1)",
            "CREATE TABLE fk_bad1 (id INT PRIMARY KEY, pid INT REFERENCES)",
            "CREATE TABLE fk_bad2 (id INT PRIMARY KEY, pid INT REFERENCES t1(id) ON DELETE)",
            "CREATE TABLE fk_bad3 (id INT PRIMARY KEY, pid INT REFERENCES t1(id) ON DELETE BOGUS)",
            "CREATE TABLE fk_bad4 (id INT PRIMARY KEY, a INT, b INT, FOREIGN KEY (a, b) REFERENCES t1(id))",
            "CREATE TABLE IF NOT EXISTS fk_ok (id INTEGER PRIMARY KEY, pid INT REFERENCES t1(id) ON DELETE CASCADE ON UPDATE SET NULL)",
            "CREATE TABLE IF NOT EXISTS fk_res (id INTEGER PRIMARY KEY, pid INT, FOREIGN KEY(pid) REFERENCES t1(id) ON DELETE RESTRICT ON UPDATE NO ACTION)",
            "CREATE TABLE IF NOT EXISTS fk_self (id INTEGER PRIMARY KEY, pid INT REFERENCES fk_self(id) ON DELETE CASCADE)",
            "INSERT OR IGNORE INTO fk_ok VALUES (1, 1)",
            "INSERT INTO fk_ok VALUES (2, 999999)",
            "DROP TABLE IF EXISTS fk_ok",
            "DROP TABLE IF EXISTS fk_res",
            "DROP TABLE IF EXISTS fk_self",
            /* ATTACH / DETACH (memory-only or guaranteed-nonexistent dir so zero stray disk files) */
            "ATTACH DATABASE ':memory:' AS aux1",
            "ATTACH ':memory:' AS aux2",
            "ATTACH ':memory:' AS main",
            "ATTACH ':memory:' AS temp",
            "ATTACH ':memory:' AS ''",
            "ATTACH '/nonexistent_fuzz_dir_xyz/bad.db' AS bad_aux",
            "ATTACH DATABASE",
            "ATTACH",
            "CREATE TABLE IF NOT EXISTS aux1.at1 (id INTEGER PRIMARY KEY, v TEXT)",
            "INSERT OR REPLACE INTO aux1.at1 VALUES (1, 'hi')",
            "SELECT * FROM aux1.at1 JOIN main.t1 ON aux1.at1.id = main.t1.id",
            "DETACH DATABASE aux1",
            "DETACH aux2",
            "DETACH main",
            "DETACH temp",
            "DETACH nonexistent_db",
            "DETACH",
            /* TEMP / TEMPORARY tables */
            "CREATE TEMP TABLE IF NOT EXISTS tmp_p1 (id INTEGER PRIMARY KEY, a INT CHECK (a >= 0))",
            "CREATE TEMPORARY TABLE IF NOT EXISTS t1 (id INTEGER PRIMARY KEY, shadow TEXT)",
            "INSERT OR REPLACE INTO temp.t1 VALUES (1, 'shadow_val')",
            "SELECT * FROM temp.t1",
            "SELECT * FROM main.t1 LIMIT 3",
            "DROP TABLE IF EXISTS temp.t1",
            "DROP TABLE IF EXISTS temp.tmp_p1",
            /* VACUUM */
            "VACUUM",
            "VACUUM main",
            "VACUUM temp",
            "VACUUM bogus_schema",
            "VACUUM INTO ''",
            "VACUUM INTO '/nonexistent_fuzz_dir_xyz/vac.db'"
        };
        sb_append(out, ddl2_cases[rng_u64(r, sizeof(ddl2_cases) / sizeof(ddl2_cases[0]))]);
        break;
    }

    case 12: {
        /* Adversarial JSON1 (json_extract / -> / ->> / deep nesting) & Date/Time (strftime / modifiers) */
        int sub = (int)rng_u64(r, 5);
        if (sub == 0) {
            /* Deeply nested JSON array / object recursion bomb */
            int d = rng_int(r, 40, 600);
            bool obj = rng_prob(r, 1, 2);
            static const char *const jfns[] = {"json", "json_valid", "json_type", "json_extract", "json_patch"};
            int fi = (int)rng_u64(r, 5);
            sb_printf(out, "SELECT %s('", jfns[fi]);
            if (obj) {
                for (int i = 0; i < d; i++) sb_append(out, "{\"a\":");
                sb_append(out, "1");
                for (int i = 0; i < d; i++) sb_append_ch(out, '}');
            } else {
                for (int i = 0; i < d; i++) sb_append_ch(out, '[');
                sb_append(out, "1");
                for (int i = 0; i < d; i++) sb_append_ch(out, ']');
            }
            if (fi == 3) sb_append(out, "', '$.a.a.a')");
            else if (fi == 4) sb_append(out, "', '{\"a\":2}')");
            else sb_append(out, "')");
        } else if (sub == 1) {
            /* Long chain of date/time modifiers */
            static const char *const dtfns[] = {"date", "time", "datetime", "julianday", "unixepoch", "strftime"};
            int fi = (int)rng_u64(r, 6);
            static const char *const mods[] = {
                "'+1 day'", "'-2 days'", "'+9999999999 years'", "'-999999999999 days'",
                "'+1e100 seconds'", "'start of month'", "'start of year'", "'start of day'",
                "'start of bogus'", "'weekday 0'", "'weekday 6'", "'weekday 99'", "'weekday -1'",
                "'subsec'", "'auto'", "'unixepoch'", "'julianday'", "'bogus'", "NULL", "''"
            };
            if (fi == 5) {
                sb_append(out, "SELECT strftime('%Y-%m-%d %H:%M:%f %J %s %% %99Y %Q %', '2024-02-29 23:59:59'");
            } else {
                sb_printf(out, "SELECT %s('2024-02-29 23:59:59'", dtfns[fi]);
            }
            int nm = rng_int(r, 1, 20);
            for (int i = 0; i < nm; i++) {
                sb_printf(out, ", %s", mods[rng_u64(r, sizeof(mods) / sizeof(mods[0]))]);
            }
            sb_append_ch(out, ')');
        } else if (sub == 2) {
            /* Adversarial JSON1 syntax, operators -> / ->>, malformed docs & paths */
            static const char *const json_cases[] = {
                "SELECT json('{a:1}'), json('{\"a\":}'), json('[1,2,]'), json('\"unclosed')",
                "SELECT json('{\"a\":\"\\uZZZZ\"}'), json('{\"a\":\"\\uD800\"}'), json('1e99999'), json('{\"a\":NaN}')",
                "SELECT json_valid(NULL), json_valid(''), json_valid('   '), json_valid(123), json_valid(X'7B7D')",
                "SELECT '{\"a\":[1,2,3]}' -> '$.a[9999999999]', '{\"a\":[1,2,3]}' ->> '$.a[-1]'",
                "SELECT '{\"a\":[1,2,3]}' -> '$.a[#-999]', '{\"a\":[1,2,3]}' -> '$.a[#-0]'",
                "SELECT '{\"a\":{\"b\":{\"c\":1}}}' -> 'a' -> 'b' ->> 'c'",
                "SELECT '{\"a\":1}' -> NULL, NULL -> '$.a', '{\"a\":1}' ->> '', '{\"a\":1}' -> 'badpath'",
                "SELECT 'notjson' -> '$.a', 'notjson' ->> '$.a', X'7B2261223A317D' -> '$.a'",
                "SELECT '{\"a\":1}' -> '$.a' + 1, '{\"a\":\"x\"}' ->> '$.a' || 'y', 1 + '{\"a\":2}' -> '$.a'",
                "SELECT json_extract('{\"a\":1}', '$.a', '$.b', '$[0]', 'bad')",
                "SELECT json_extract(), json_extract('{\"a\":1}'), json_extract(NULL, '$')",
                "SELECT json_set('{\"a\":1}', '$.b[999999]', 2)",
                "SELECT json_set('{\"a\":1}', '$.a'), json_insert('{\"a\":1}', '$.a'), json_replace('{\"a\":1}')",
                "SELECT json_remove('{\"a\":1}', '$'), json_remove('{\"a\":1}', 'bad'), json_remove()",
                "SELECT json_object('a'), json_object('a', 1, 'b'), json_object(NULL, 1), json_object(123, 456)",
                "SELECT json_array(), json_array(NULL, 1, 1e308, 'a\"b\nc', X'0102')",
                "SELECT json_array_length('[1,2]', '$.bad'), json_array_length('notjson'), json_type('{\"a\":1}', 'bad')",
                "SELECT json_patch('{\"a\":1}', 'notjson'), json_patch('{\"a\":1}', NULL), json_quote(X'0102'), json_quote()",
                "SELECT b -> '$.a', b ->> '$.b', json_valid(b), json_type(b) FROM t1",
                "SELECT '{\"a\":1}' -> -> '$.a'",
                "SELECT '{\"a\":1}' ->>",
                "SELECT -> '$.a'"
            };
            sb_append(out, json_cases[rng_u64(r, sizeof(json_cases) / sizeof(json_cases[0]))]);
        } else if (sub == 3) {
            /* Adversarial Date/Time edge timestamps & strftime formats */
            static const char *const dt_cases[] = {
                "SELECT date(), time(), datetime(), julianday(), unixepoch(), strftime()",
                "SELECT strftime('%Y'), strftime(NULL, '2024-01-01'), strftime('', '2024-01-01')",
                "SELECT strftime('%Y-%m-%d %H:%M:%f %J %s %w %W %u %U %j %d %e %k %l %p %P %F %T %R %I %G %g %V %% % %99Y %z %Q %n', '2024-02-29 23:59:59.999')",
                "SELECT datetime('0000-01-01 00:00:00'), datetime('9999-12-31 23:59:59.999')",
                "SELECT datetime('2024-02-30'), datetime('2024-13-45 99:99:99'), datetime('not-a-date')",
                "SELECT datetime(-999999999999, 'unixepoch'), datetime(99999999999999, 'unixepoch')",
                "SELECT datetime(1e300), datetime(-1e300), julianday(NULL), unixepoch(''), date(X'32303234')",
                "SELECT datetime('2024-01-01', '+9999999999 years'), datetime('2024-01-01', '-999999999999 days')",
                "SELECT strftime('%Y-%m-%d', b), julianday(c), unixepoch(a) FROM t1"
            };
            sb_append(out, dt_cases[rng_u64(r, sizeof(dt_cases) / sizeof(dt_cases[0]))]);
        } else {
            /* Embedded NUL inside JSON & strftime arguments */
            sb_append(out, "SELECT json_valid('{\"a\":\"x");
            sb_append_ch(out, '\0');
            sb_append(out, "y\"}'), strftime('%Y");
            sb_append_ch(out, '\0');
            sb_append(out, "%m', '2024-01-01')");
            *out_nbyte = (int)out->len;
        }
        break;
    }

    default: {
        /* Adversarial printf / format torture (cat 13) */
        if (rng_prob(r, 1, 2)) {
            static const char *const pf_cases[] = {
                "SELECT printf('%999999s', 'x')",
                "SELECT printf('%999999999d', 1)",
                "SELECT printf('%-999999s', 'x')",
                "SELECT printf('%.999999f', 1.5)",
                "SELECT printf('%999999.999999g', 1.5)",
                "SELECT printf('%n', 1)",
                "SELECT printf('%s%n%d', 'a', 1, 2)",
                "SELECT printf('%*.*d', 10, 5, 42)",
                "SELECT printf('%*.*d', -10, -5, 42)",
                "SELECT printf('%*.*d', 999999999, 999999999, 42)",
                "SELECT printf('%*.*d', -2147483648, -2147483648, 42)",
                "SELECT printf('%*.*s', 999999999, 10, 'abc')",
                "SELECT printf('%*.*f', 20, 5, 1e308)",
                "SELECT printf('%*d')",
                "SELECT printf('%d %s %f %x %q %Q')",
                "SELECT printf('%d %d %d', 1)",
                "SELECT printf('%1$d %2$s %1$x', 42, 'hi')",
                "SELECT printf('%999$d', 1)",
                "SELECT printf('%0$d', 1)",
                "SELECT printf()",
                "SELECT format()",
                "SELECT printf(NULL, 1, 2)",
                "SELECT printf('', 1, 2)",
                "SELECT printf('%')",
                "SELECT printf('%%%')",
                "SELECT printf('%!c', 'a')",
                "SELECT printf('%c', 0), printf('%c', -1), printf('%c', 999999999), printf('%c', 'abc')",
                "SELECT printf('%q', NULL), printf('%Q', NULL), printf('%w', 'a\"b''c'), printf('%Q', 'a''b''c')",
                "SELECT printf('%d %u %o %x %X', -9223372036854775807 - 1, -1, -1, -1, 9223372036854775807)",
                "SELECT printf('%f %e %E %g %G', 1e308, -1e308, 1e-308, 1e999, -1e999)",
                "SELECT printf('%#x %+010d %,d %!s', 255, 42, 1234567890, 'hi')",
                "SELECT printf('%00000000000000000000000d', 42)",
                "SELECT format('%d|%s|%.3f|%q|%Q|%x', a, b, c, b, b, a) FROM t1"
            };
            sb_append(out, pf_cases[rng_u64(r, sizeof(pf_cases) / sizeof(pf_cases[0]))]);
        } else {
            /* Randomly assembled adversarial printf / format call */
            static const char *const flags[] = {"", "-", "+", " ", "#", "0", ",", "!", "-0+#"};
            static const char *const widths[] = {"", "0", "1", "8", "50", "999999", "999999999", "*"};
            static const char *const precs[] = {"", ".0", ".3", ".50", ".999999", ".*"};
            static const char *const specs[] = {"d", "i", "u", "o", "x", "X", "f", "e", "E", "g", "G", "s", "z", "q", "Q", "w", "c", "p", "n", "%"};
            static const char *const argvals[] = {
                "0", "-1", "42", "9223372036854775807", "(-9223372036854775807 - 1)",
                "1e308", "-0.0", "3.14159", "NULL", "''", "'abc'", "'it''s'", "X'00FF'", "999999999", "-2147483648"
            };
            sb_printf(out, "SELECT %s('", rng_prob(r, 2, 3) ? "printf" : "format");
            int nspec = rng_int(r, 1, 6);
            for (int i = 0; i < nspec; i++) {
                if (i > 0) sb_append_ch(out, '|');
                sb_append_ch(out, '%');
                sb_append(out, flags[rng_u64(r, sizeof(flags) / sizeof(flags[0]))]);
                sb_append(out, widths[rng_u64(r, sizeof(widths) / sizeof(widths[0]))]);
                sb_append(out, precs[rng_u64(r, sizeof(precs) / sizeof(precs[0]))]);
                sb_append(out, specs[rng_u64(r, sizeof(specs) / sizeof(specs[0]))]);
            }
            sb_append_ch(out, '\'');
            int nargs = rng_int(r, 0, 6);
            for (int i = 0; i < nargs; i++) {
                sb_printf(out, ", %s", argvals[rng_u64(r, sizeof(argvals) / sizeof(argvals[0]))]);
            }
            sb_append_ch(out, ')');
        }
        break;
    }
    }
}

static void exec_parser_stmt(sqlite3 *db, Rng *r, const char *sql, int nbyte, bool do_bind) {
    const char *p = sql;
    int remaining = (nbyte >= 0) ? nbyte : (int)strlen(sql);
    int stmts_run = 0;

    while (stmts_run < 6) {
        sqlite3_stmt *stmt = NULL;
        const char *tail = NULL;
        int pass_len = (nbyte >= 0) ? remaining : -1;
        int rc = sqlite3_prepare_v2(db, p, pass_len, &stmt, &tail);
        if (rc == SQLITE_OK && stmt != NULL) {
            if (do_bind) {
                int np = sqlite3_bind_parameter_count(stmt);
                /* Also poke out-of-range bind indices safely */
                (void)sqlite3_bind_null(stmt, 0);
                (void)sqlite3_bind_int(stmt, -1, 42);
                (void)sqlite3_bind_int(stmt, np + 5, 42);
                for (int b = 1; b <= np && b <= 10; b++) {
                    int kind = (int)rng_u64(r, 6);
                    if (kind == 0) {
                        sqlite3_bind_null(stmt, b);
                    } else if (kind == 1) {
                        static const int64_t ivs[] = {0, -1, 1, 42, INT64_MAX, INT64_MIN};
                        sqlite3_bind_int64(stmt, b, ivs[rng_u64(r, 6)]);
                    } else if (kind == 2) {
                        static const double fvs[] = {0.0, -0.0, 0.5, 1e100, -1e100};
                        sqlite3_bind_double(stmt, b, fvs[rng_u64(r, 5)]);
                    } else if (kind == 3) {
                        static const char embedded[] = "a\0b%c";
                        sqlite3_bind_text(stmt, b, embedded, 5, SQLITE_TRANSIENT);
                    } else if (kind == 4) {
                        sqlite3_bind_text(stmt, b, "foo%bar", -1, SQLITE_STATIC);
                    } else {
                        static const uint8_t bl[] = {0x00, 0xDE, 0xAD, 0xBE, 0xEF};
                        sqlite3_bind_blob(stmt, b, bl, (int)sizeof(bl), SQLITE_TRANSIENT);
                    }
                }
            }

            int ncols = sqlite3_column_count(stmt);
            int steps = 0;
            while (steps < 250) {
                int src = sqlite3_step(stmt);
                if (src == SQLITE_ROW) {
                    for (int c = 0; c < ncols; c++) {
                        (void)sqlite3_column_name(stmt, c);
                        int ct = sqlite3_column_type(stmt, c);
                        if (ct == SQLITE_INTEGER) {
                            (void)sqlite3_column_int64(stmt, c);
                        } else if (ct == SQLITE_FLOAT) {
                            (void)sqlite3_column_double(stmt, c);
                        } else if (ct == SQLITE_TEXT) {
                            (void)sqlite3_column_text(stmt, c);
                            (void)sqlite3_column_bytes(stmt, c);
                        } else if (ct == SQLITE_BLOB) {
                            (void)sqlite3_column_blob(stmt, c);
                            (void)sqlite3_column_bytes(stmt, c);
                        }
                    }
                    steps++;
                } else {
                    break;
                }
            }

            if (do_bind && rng_prob(r, 1, 2)) {
                (void)sqlite3_reset(stmt);
                (void)sqlite3_clear_bindings(stmt);
                (void)sqlite3_step(stmt);
            }
        }
        if (stmt) sqlite3_finalize(stmt);

        stmts_run++;
        if (rc != SQLITE_OK || !tail || tail <= p) break;
        if (nbyte >= 0) {
            int consumed = (int)(tail - p);
            if (consumed >= remaining) break;
            remaining -= consumed;
            p = tail;
        } else {
            if (*tail == '\0') break;
            p = tail;
        }
    }
}

#define NUM_PARSER_CATS 14

static void run_parser_fuzzer(const Config *cfg) {
    printf("=== Mode 1: Adversarial Parser & Executor Fuzzer (%d iters, %d cats, seed=0x%016" PRIx64 ") ===\n",
           cfg->parser_iters, NUM_PARSER_CATS, cfg->seed);
    fflush(stdout);

    double t0 = now_sec();
    Rng rng;
    rng_seed(&rng, cfg->seed ^ 0x504152534552ULL);

    sqlite3 *db = parser_open_live_db();
    StrBuf sql;
    sb_init(&sql);

    int cat_counts[NUM_PARSER_CATS];
    memset(cat_counts, 0, sizeof(cat_counts));
    int executed = 0;

    for (int i = 0; i < cfg->parser_iters; i++) {
        /* Periodically recycle the live DB to exercise full teardown + fresh state */
        if (i > 0 && (i % 2000) == 0) {
            sqlite3_close(db);
            db = parser_open_live_db();
        }
        /* Periodically clear any dangling transaction opened by mutated DDL/TXN */
        if ((i % 32) == 31) {
            char *err = NULL;
            (void)sqlite3_exec(db, "ROLLBACK", NULL, NULL, &err);
            if (err) sqlite3_free(err);
        }

        int cat = (int)(rng_u64(&rng, NUM_PARSER_CATS));
        int nbyte = -1;
        bool do_bind = false;
        gen_parser_input(&rng, cat, &sql, &nbyte, &do_bind);

        if (i < cfg->start_iter) continue;
        if (cfg->skip_cat_mask & (1u << (unsigned)cat)) continue;

        int eff_len = (nbyte >= 0) ? nbyte : (int)sql.len;
        ctx_set("parser", cfg->seed, 0, i, cat, sql.data ? sql.data : "", eff_len);

        if (cfg->verbose) {
            printf("[parser iter=%d cat=%d len=%d] %.*s\n",
                   i, cat, eff_len, eff_len < 120 ? eff_len : 120, sql.data ? sql.data : "");
            fflush(stdout);
        }

        exec_parser_stmt(db, &rng, sql.data ? sql.data : "", nbyte, do_bind);
        cat_counts[cat]++;
        executed++;
    }

    ctx_set("parser_done", cfg->seed, 0, cfg->parser_iters, 0, "", 0);
    sqlite3_close(db);
    sb_free(&sql);

    double dt = now_sec() - t0;
    printf("Parser fuzz PASS: %d/%d iterations completed with 0 crashes in %.2fs (%.0f iters/s)\n",
           executed, cfg->parser_iters, dt, dt > 0 ? (double)executed / dt : 0.0);
    printf("  Category breakdown: nest=%d arith=%d lex=%d mut=%d ddl=%d cte=%d clause=%d func=%d rand=%d bind=%d "
           "upsert_win=%d trig_fk=%d json_dt=%d printf=%d\n",
           cat_counts[0], cat_counts[1], cat_counts[2], cat_counts[3], cat_counts[4],
           cat_counts[5], cat_counts[6], cat_counts[7], cat_counts[8], cat_counts[9],
           cat_counts[10], cat_counts[11], cat_counts[12], cat_counts[13]);
    fflush(stdout);
}

/* =========================================================================
 * MODE 2: Differential SQLancer-Style Random Workload Generator
 * ========================================================================= */

typedef enum {
    COL_INTEGER = 0,
    COL_REAL,
    COL_TEXT,
    COL_NUMERIC
} ColType;

typedef enum {
    COLL_DEFAULT = 0,
    COLL_BINARY,
    COLL_NOCASE
} ColCollation;

typedef struct {
    char name[16];
    ColType type;
    bool is_pk;
    bool is_unique;
    bool not_null;
    bool has_default;
    ColCollation coll;
    char default_sql[32];
} ColDef;

#define MAX_COLS 6
#define MAX_TABLES 4
#define MAX_INDEXES 8

typedef struct {
    char name[24];
    int table_idx;
    int ncols;
    int col_idx[3];
    bool desc[3];
    bool is_unique;
} IdxDef;

typedef struct {
    char name[16];
    int ncols;
    ColDef cols[MAX_COLS];
    int next_pk;
    bool without_rowid;
    int npk_cols;
    int pk_col[2];
    bool pk_desc[2];
} TableDef;

typedef struct {
    int ntables;
    TableDef tables[MAX_TABLES];
    int nindexes;
    IdxDef indexes[MAX_INDEXES];
} Schema;

static const char *col_type_sql(ColType t) {
    switch (t) {
    case COL_INTEGER: return "INTEGER";
    case COL_REAL:    return "REAL";
    case COL_TEXT:    return "TEXT";
    case COL_NUMERIC: return "NUMERIC";
    default:          return "INTEGER";
    }
}

/* Emit a tricky edge-case SQL literal */
static void emit_edge_literal(Rng *r, StrBuf *sb, ColType hint, bool allow_null, bool allow_mixed) {
    if (allow_null && rng_prob(r, 1, 6)) {
        sb_append(sb, "NULL");
        return;
    }

    /* Occasionally cross-type to test SQLite dynamic typing & affinity conversion */
    ColType pick = hint;
    if (allow_mixed && rng_prob(r, 1, 5)) {
        pick = (ColType)rng_u64(r, 4);
    }

    if (pick == COL_INTEGER || (pick == COL_NUMERIC && rng_prob(r, 1, 2))) {
        static const char *const ints[] = {
            "0", "-1", "1", "2", "3", "5", "10", "42", "100",
            "9223372036854775807",
            "(-9223372036854775807 - 1)",
            "9007199254740993", /* (1<<53) + 1 */
            "9007199254740994"  /* (1<<53) + 2 */
        };
        if (rng_prob(r, 3, 5)) {
            sb_printf(sb, "%d", rng_int(r, -5, 15));
        } else {
            sb_append(sb, ints[rng_u64(r, sizeof(ints) / sizeof(ints[0]))]);
        }
    } else if (pick == COL_REAL || pick == COL_NUMERIC) {
        static const char *const reals[] = {
            "-0.0", "0.0", "0.5", "-0.5", "1.0", "2.0", "10.0", "42.5",
            "1e100", "-1e100", "1e-5", "0", "1", "-1"
        };
        sb_append(sb, reals[rng_u64(r, sizeof(reals) / sizeof(reals[0]))]);
    } else {
        static const char *const texts[] = {
            "''", "'a'", "'A'", "'a '", "'b'", "'B'", "'0'", "'1'",
            "'10'", "'2'", "'-1'", "'0.5'", "'foo%bar'", "'foo_bar'",
            "'abc'", "'ABC'", "'ab'", "'xyz'"
        };
        sb_append(sb, texts[rng_u64(r, sizeof(texts) / sizeof(texts[0]))]);
    }
}

static void emit_safe_pk_val(Rng *r, StrBuf *sb, const TableDef *t, int seq_id) {
    if (t->cols[0].type == COL_INTEGER) {
        if (seq_id == 1 && rng_prob(r, 1, 3)) {
            sb_append(sb, "(-9223372036854775807 - 1)");
        } else if (seq_id == 2 && rng_prob(r, 1, 3)) {
            sb_append(sb, "9223372036854775807");
        } else if (seq_id == 3 && rng_prob(r, 1, 3)) {
            sb_append(sb, "9007199254740993");
        } else if (seq_id == 4 && rng_prob(r, 1, 3)) {
            sb_append(sb, "9007199254740994");
        } else {
            sb_printf(sb, "%d", seq_id);
        }
    } else {
        static const char *const special_pks[] = {
            "", "a", "b", "0", "2", "10", "a ", "foo%bar", "abc"
        };
        if (seq_id >= 1 && seq_id <= (int)(sizeof(special_pks) / sizeof(special_pks[0]))) {
            sb_printf(sb, "'%s'", special_pks[seq_id - 1]);
        } else {
            sb_printf(sb, "'k%03d'", seq_id);
        }
    }
}

static void emit_like_pattern(Rng *r, StrBuf *sb) {
    static const char *const pats[] = {
        "'a%'", "'A%'", "'%a%'", "'%b%'", "'_b%'", "'foo%'", "'%bar'",
        "'foo_bar'", "'1%'", "'%'", "'_'", "''", "'abc'", "'ABC'", "'%0%'"
    };
    sb_append(sb, pats[rng_u64(r, sizeof(pats) / sizeof(pats[0]))]);
}

/* Emit a column expression, wrapping in LOWER() when NOCASE tie-breaking would be non-deterministic */
static void emit_det_col(StrBuf *sb, const char *alias, const ColDef *col) {
    if (col->coll == COLL_NOCASE) {
        sb_printf(sb, "LOWER(%s%s%s)", alias ? alias : "", alias ? "." : "", col->name);
    } else {
        sb_printf(sb, "%s%s%s", alias ? alias : "", alias ? "." : "", col->name);
    }
}

static void emit_col_ref(StrBuf *sb, const char *alias, const ColDef *col) {
    sb_printf(sb, "%s%s%s", alias ? alias : "", alias ? "." : "", col->name);
}

static void gen_schema(Rng *r, Schema *sc) {
    memset(sc, 0, sizeof(*sc));
    sc->ntables = rng_int(r, 2, 4);

    for (int ti = 0; ti < sc->ntables; ti++) {
        TableDef *t = &sc->tables[ti];
        snprintf(t->name, sizeof(t->name), "t%d", ti);
        t->ncols = rng_int(r, 4, 6);
        t->next_pk = 1;

        /* Col 0: Primary Key (INTEGER or TEXT) */
        ColDef *pk = &t->cols[0];
        snprintf(pk->name, sizeof(pk->name), "id");
        pk->is_pk = true;
        pk->not_null = true;
        pk->is_unique = true;
        if (ti == 0 || rng_prob(r, 2, 3)) {
            pk->type = COL_INTEGER;
            pk->coll = COLL_DEFAULT;
        } else {
            pk->type = COL_TEXT;
            pk->coll = rng_prob(r, 1, 3) ? COLL_NOCASE : COLL_BINARY;
        }

        /* Randomly make ~50% of tables clustered WITHOUT ROWID (boost ti==1 so most rounds include one) */
        t->without_rowid = (ti == 1) ? rng_prob(r, 2, 3) : rng_prob(r, 1, 2);
        if (t->without_rowid) {
            t->npk_cols = rng_prob(r, 1, 2) ? 2 : 1;
            if (t->npk_cols == 1) {
                t->pk_col[0] = 0;
                t->pk_desc[0] = rng_prob(r, 1, 2);
            } else {
                /* Either (id, c1) or (c1, id): c1 leading exercises multi-row clustered prefix scans
                 * while id remains unique per row for deterministic ORDER BY tie-breaking. */
                if (rng_prob(r, 1, 2)) {
                    t->pk_col[0] = 1; t->pk_col[1] = 0;
                } else {
                    t->pk_col[0] = 0; t->pk_col[1] = 1;
                }
                t->pk_desc[0] = rng_prob(r, 1, 2);
                t->pk_desc[1] = rng_prob(r, 1, 2);
            }
        } else {
            t->npk_cols = 1;
            t->pk_col[0] = 0;
            t->pk_desc[0] = false;
        }

        int unique_cnt = 0;
        for (int ci = 1; ci < t->ncols; ci++) {
            ColDef *c = &t->cols[ci];
            snprintf(c->name, sizeof(c->name), "c%d", ci);
            /* Ensure diverse column types across the table */
            if (ci == 1) {
                c->type = (t->without_rowid && t->npk_cols == 2 && rng_prob(r, 1, 3))
                          ? COL_TEXT : COL_INTEGER;
            }
            else if (ci == 2) c->type = COL_TEXT;
            else if (ci == 3) c->type = rng_prob(r, 1, 2) ? COL_REAL : COL_NUMERIC;
            else c->type = (ColType)rng_u64(r, 4);

            c->is_pk = (t->without_rowid && t->npk_cols == 2 && ci == 1);
            c->not_null = c->is_pk ? true : rng_prob(r, 1, 4);
            c->is_unique = (!c->is_pk && unique_cnt == 0 && ci >= 3 && rng_prob(r, 1, 5));
            if (c->is_unique) unique_cnt++;

            if (c->type == COL_TEXT) {
                int cp = (int)rng_u64(r, 3);
                c->coll = (cp == 0) ? COLL_NOCASE : (cp == 1 ? COLL_BINARY : COLL_DEFAULT);
            } else {
                c->coll = COLL_DEFAULT;
            }

            c->has_default = rng_prob(r, 1, 3);
            if (c->has_default) {
                if (c->type == COL_INTEGER) {
                    snprintf(c->default_sql, sizeof(c->default_sql), "%d", rng_int(r, -1, 10));
                } else if (c->type == COL_REAL || c->type == COL_NUMERIC) {
                    snprintf(c->default_sql, sizeof(c->default_sql), "%s",
                             rng_prob(r, 1, 2) ? "0.5" : "0.0");
                } else {
                    snprintf(c->default_sql, sizeof(c->default_sql), "%s",
                             rng_prob(r, 1, 2) ? "'def'" : "''");
                }
            }
        }
    }

    /* Generate 2..6 secondary indexes */
    sc->nindexes = rng_int(r, 2, 6);
    for (int ii = 0; ii < sc->nindexes; ii++) {
        IdxDef *idx = &sc->indexes[ii];
        snprintf(idx->name, sizeof(idx->name), "idx_%d", ii);
        idx->table_idx = ii < sc->ntables ? ii : (int)rng_u64(r, (uint64_t)sc->ntables);
        const TableDef *t = &sc->tables[idx->table_idx];
        idx->ncols = rng_prob(r, 1, 2) ? 1 : rng_int(r, 2, 3);
        if (idx->ncols > t->ncols - 1) idx->ncols = t->ncols - 1;
        idx->is_unique = false; /* Keep secondary indexes non-unique so random seeding populates richly */
        for (int k = 0; k < idx->ncols; k++) {
            /* On WITHOUT ROWID tables, allow secondary indexes to overlap PK columns (covers PK-suffix decoding) */
            int min_col = (t->without_rowid && k > 0 && rng_prob(r, 1, 3)) ? 0 : 1;
            int col = rng_int(r, min_col, t->ncols - 1);
            /* Avoid duplicate col in same composite index */
            for (int tries = 0; tries < 8; tries++) {
                bool dup = false;
                for (int prev = 0; prev < k; prev++) {
                    if (idx->col_idx[prev] == col) { dup = true; break; }
                }
                if (!dup) break;
                col = (col + 1) % t->ncols;
                if (!t->without_rowid && col == 0) col = 1;
            }
            idx->col_idx[k] = col;
            idx->desc[k] = rng_prob(r, 1, 3);
        }
    }
}

static void emit_create_table_sql(const TableDef *t, StrBuf *sb) {
    sb_reset(sb);
    sb_printf(sb, "CREATE TABLE %s (", t->name);
    for (int ci = 0; ci < t->ncols; ci++) {
        const ColDef *c = &t->cols[ci];
        if (ci > 0) sb_append(sb, ", ");
        sb_printf(sb, "%s %s", c->name, col_type_sql(c->type));
        if (!t->without_rowid && c->is_pk) {
            sb_append(sb, " PRIMARY KEY");
        } else {
            if (c->not_null) sb_append(sb, " NOT NULL");
            if (!c->is_pk && c->is_unique) sb_append(sb, " UNIQUE");
            if (c->has_default) sb_printf(sb, " DEFAULT %s", c->default_sql);
        }
        if (c->coll == COLL_NOCASE) sb_append(sb, " COLLATE NOCASE");
        else if (c->coll == COLL_BINARY) sb_append(sb, " COLLATE BINARY");
    }
    if (t->without_rowid) {
        sb_append(sb, ", PRIMARY KEY (");
        for (int k = 0; k < t->npk_cols; k++) {
            if (k > 0) sb_append(sb, ", ");
            sb_printf(sb, "%s %s", t->cols[t->pk_col[k]].name, t->pk_desc[k] ? "DESC" : "ASC");
        }
        sb_append(sb, ")) WITHOUT ROWID");
    } else {
        sb_append_ch(sb, ')');
    }
}

static void emit_create_index_sql(const Schema *sc, const IdxDef *idx, StrBuf *sb) {
    sb_reset(sb);
    const TableDef *t = &sc->tables[idx->table_idx];
    sb_printf(sb, "CREATE %sINDEX %s ON %s(",
              idx->is_unique ? "UNIQUE " : "", idx->name, t->name);
    for (int k = 0; k < idx->ncols; k++) {
        if (k > 0) sb_append(sb, ", ");
        sb_printf(sb, "%s %s", t->cols[idx->col_idx[k]].name, idx->desc[k] ? "DESC" : "ASC");
    }
    sb_append_ch(sb, ')');
}

/* =========================================================================
 * Predicate & Scalar Expression Builders for Differential Queries
 * ========================================================================= */

static void emit_atom_pred(Rng *r, StrBuf *sb, const TableDef *t, const char *alias) {
    int ci = rng_int(r, 0, t->ncols - 1);
    const ColDef *c = &t->cols[ci];
    int kind = (int)rng_u64(r, 12);

    if (kind <= 4) {
        /* Comparison against literal or another column */
        static const char *const ops[] = {"=", "!=", "<", "<=", ">", ">="};
        const char *op = ops[rng_u64(r, 6)];
        emit_col_ref(sb, alias, c);
        sb_printf(sb, " %s ", op);
        if (rng_prob(r, 1, 5)) {
            int ci2 = rng_int(r, 0, t->ncols - 1);
            emit_col_ref(sb, alias, &t->cols[ci2]);
        } else {
            emit_edge_literal(r, sb, c->type, true, true);
        }
    } else if (kind == 5) {
        /* IS NULL / IS NOT NULL */
        emit_col_ref(sb, alias, c);
        sb_append(sb, rng_prob(r, 1, 2) ? " IS NULL" : " IS NOT NULL");
    } else if (kind == 6) {
        /* IS / IS NOT (NULL-safe equality) */
        emit_col_ref(sb, alias, c);
        sb_append(sb, rng_prob(r, 1, 2) ? " IS " : " IS NOT ");
        emit_edge_literal(r, sb, c->type, true, true);
    } else if (kind == 7) {
        /* BETWEEN / NOT BETWEEN */
        emit_col_ref(sb, alias, c);
        sb_append(sb, rng_prob(r, 1, 4) ? " NOT BETWEEN " : " BETWEEN ");
        emit_edge_literal(r, sb, c->type, false, false);
        sb_append(sb, " AND ");
        emit_edge_literal(r, sb, c->type, false, false);
    } else if (kind == 8) {
        /* IN / NOT IN list (including occasional NULL or empty list) */
        emit_col_ref(sb, alias, c);
        sb_append(sb, rng_prob(r, 1, 3) ? " NOT IN (" : " IN (");
        int n = rng_prob(r, 1, 10) ? 0 : rng_int(r, 1, 5);
        for (int i = 0; i < n; i++) {
            if (i > 0) sb_append(sb, ", ");
            emit_edge_literal(r, sb, c->type, true, true);
        }
        sb_append_ch(sb, ')');
    } else if (kind == 9) {
        /* LIKE / NOT LIKE */
        emit_col_ref(sb, alias, c);
        sb_append(sb, rng_prob(r, 1, 4) ? " NOT LIKE " : " LIKE ");
        emit_like_pattern(r, sb);
    } else if (kind == 10) {
        /* Negated atom */
        sb_append(sb, "NOT (");
        emit_col_ref(sb, alias, c);
        static const char *const ops[] = {"=", "<", ">="};
        sb_printf(sb, " %s ", ops[rng_u64(r, 3)]);
        emit_edge_literal(r, sb, c->type, true, false);
        sb_append_ch(sb, ')');
    } else {
        /* Equality on an indexed column (high-value planner target) */
        int ci_hi = rng_int(r, 1, t->ncols - 1);
        emit_col_ref(sb, alias, &t->cols[ci_hi]);
        sb_append(sb, " = ");
        emit_edge_literal(r, sb, t->cols[ci_hi].type, false, true);
    }
}

static void emit_where_pred(Rng *r, StrBuf *sb, const TableDef *t, const char *alias, int depth) {
    if (depth <= 0 || rng_prob(r, 2, 5)) {
        emit_atom_pred(r, sb, t, alias);
        return;
    }
    bool use_or = rng_prob(r, 2, 5);
    sb_append_ch(sb, '(');
    emit_where_pred(r, sb, t, alias, depth - 1);
    sb_append(sb, use_or ? " OR " : " AND ");
    emit_where_pred(r, sb, t, alias, depth - 1);
    sb_append_ch(sb, ')');
}

static void emit_scalar_expr(Rng *r, StrBuf *sb, const TableDef *t, const char *alias) {
    int c1 = rng_int(r, 0, t->ncols - 1);
    int c2 = rng_int(r, 0, t->ncols - 1);
    int kind = (int)rng_u64(r, 16);

    switch (kind) {
    case 0:
        emit_col_ref(sb, alias, &t->cols[c1]);
        sb_append(sb, " + ");
        emit_col_ref(sb, alias, &t->cols[c2]);
        break;
    case 1:
        emit_col_ref(sb, alias, &t->cols[c1]);
        sb_append(sb, " - ");
        emit_col_ref(sb, alias, &t->cols[c2]);
        break;
    case 2:
        emit_col_ref(sb, alias, &t->cols[c1]);
        sb_append(sb, " * ");
        sb_printf(sb, "%d", rng_int(r, -3, 5));
        break;
    case 3:
        emit_col_ref(sb, alias, &t->cols[c1]);
        sb_append(sb, rng_prob(r, 1, 2) ? " / " : " % ");
        if (rng_prob(r, 1, 3)) {
            emit_col_ref(sb, alias, &t->cols[c2]);
        } else {
            sb_printf(sb, "%d", rng_int(r, -2, 4)); /* includes 0 and -1! */
        }
        break;
    case 4:
        emit_col_ref(sb, alias, &t->cols[c1]);
        sb_append(sb, " || '-' || ");
        emit_col_ref(sb, alias, &t->cols[c2]);
        break;
    case 5:
        sb_append(sb, "CASE WHEN ");
        emit_atom_pred(r, sb, t, alias);
        sb_append(sb, " THEN ");
        emit_edge_literal(r, sb, COL_INTEGER, true, false);
        sb_append(sb, " WHEN ");
        emit_atom_pred(r, sb, t, alias);
        sb_append(sb, " THEN ");
        emit_edge_literal(r, sb, COL_TEXT, true, false);
        sb_append(sb, " ELSE ");
        emit_col_ref(sb, alias, &t->cols[c1]);
        sb_append(sb, " END");
        break;
    case 6:
        sb_append(sb, "COALESCE(");
        emit_col_ref(sb, alias, &t->cols[c1]);
        sb_append(sb, ", ");
        emit_col_ref(sb, alias, &t->cols[c2]);
        sb_append(sb, ", 'fallback')");
        break;
    case 7:
        sb_append(sb, "IFNULL(");
        emit_col_ref(sb, alias, &t->cols[c1]);
        sb_append(sb, ", ");
        emit_edge_literal(r, sb, t->cols[c1].type, false, false);
        sb_append_ch(sb, ')');
        break;
    case 8:
        sb_append(sb, "NULLIF(");
        emit_col_ref(sb, alias, &t->cols[c1]);
        sb_append(sb, ", ");
        if (rng_prob(r, 1, 2)) emit_col_ref(sb, alias, &t->cols[c2]);
        else emit_edge_literal(r, sb, t->cols[c1].type, true, true);
        sb_append_ch(sb, ')');
        break;
    case 9:
        sb_append(sb, "ABS(");
        /* Avoid INT64_MIN error on ABS inside arbitrary queries unless intentional?
         * Actually testing ABS(c) directly catches overflow handling differences too! */
        emit_col_ref(sb, alias, &t->cols[c1]);
        sb_append_ch(sb, ')');
        break;
    case 10:
        sb_append(sb, "LENGTH(");
        emit_col_ref(sb, alias, &t->cols[c1]);
        sb_append_ch(sb, ')');
        break;
    case 11:
        sb_append(sb, rng_prob(r, 1, 2) ? "LOWER(" : "UPPER(");
        emit_col_ref(sb, alias, &t->cols[c1]);
        sb_append_ch(sb, ')');
        break;
    case 12:
        sb_append(sb, "SUBSTR(");
        emit_col_ref(sb, alias, &t->cols[c1]);
        sb_printf(sb, ", %d, %d)", rng_int(r, -2, 3), rng_int(r, 0, 4));
        break;
    case 13:
        sb_append(sb, rng_prob(r, 1, 2) ? "TRIM(" : "TRIM(");
        emit_col_ref(sb, alias, &t->cols[c1]);
        if (rng_prob(r, 1, 2)) sb_append(sb, ", 'aA ')");
        else sb_append_ch(sb, ')');
        break;
    case 14:
        sb_append(sb, "TYPEOF(");
        emit_col_ref(sb, alias, &t->cols[c1]);
        sb_append_ch(sb, ')');
        break;
    default: {
        static const char *const cast_types[] = {"INTEGER", "REAL", "TEXT", "NUMERIC"};
        sb_append(sb, "CAST(");
        emit_col_ref(sb, alias, &t->cols[c1]);
        sb_printf(sb, " AS %s)", cast_types[rng_u64(r, 4)]);
        break;
    }
    }
}

/* =========================================================================
 * Differential DML + Savepoint / Transaction Workload
 * ========================================================================= */

#define NUM_DIFF_FAMILIES 22

enum {
    FAM_SINGLE_WHERE_ORD  = 0,
    FAM_AGG_GROUP_HAVING  = 1,
    FAM_JOIN_2_3_WAY      = 2,
    FAM_SUBQUERY_EXISTS   = 3,
    FAM_COMPOUND_CTE      = 4,
    FAM_SCALAR_EXPR_CAST  = 5,
    FAM_UPSERT_RETURNING  = 6,
    FAM_WINDOW_FUNCS      = 7,
    FAM_CHECK_FK_TRIGGERS = 8,
    FAM_TX_DDL            = 9,
    FAM_SQL_EXT           = 10,
    FAM_STREAM_VACUUM     = 11,
    FAM_STRICT_EXPR_IDX   = 12,
    FAM_WITHOUT_ROWID_GEN = 13,
    FAM_ATTACH_MULTI_DB   = 14,
    FAM_OBJ_STORE_BRANCH  = 15,
    FAM_BARE_EXTREME      = 16,
    FAM_INDEXED_RESIDUAL  = 17,
    FAM_ALIAS_SCOPE       = 18,
    FAM_ROW_RULES         = 19,
    FAM_IVM_DELTA_MVCC    = 20,
    FAM_CLIENTS           = 21
};

typedef struct {
    int total_dml;
    int dml_ok;
    int dml_err_mismatch;
    int dml_constraint_mismatch;
    int dml_changes_mismatch;
    int post_dml_state_mismatch;
    int clean_rounds;
    int diverged_rounds;
    int total_queries;
    int matched_queries;
    int clean_round_queries;
    int clean_round_matched;
    int total_feature_checks;
    int matched_feature_checks;
    int family_total[NUM_DIFF_FAMILIES];
    int family_fail[NUM_DIFF_FAMILIES];
    int family_printed[NUM_DIFF_FAMILIES];
    int kind_counts[CMP_COUNT];
    int dml_printed;
    int query_printed;
    int excused;
} DiffStats;

static const char *const FAMILY_NAMES[NUM_DIFF_FAMILIES] = {
    "SINGLE_WHERE_ORD",
    "AGG_GROUP_HAVING",
    "JOIN_2_3_WAY",
    "SUBQUERY_EXISTS_IN",
    "COMPOUND_CTE",
    "SCALAR_EXPR_CAST",
    "UPSERT_RETURNING",
    "WINDOW_FUNCS",
    "CHECK_FK_TRIGGERS",
    "TX_DDL",
    "SQL_EXT_JSON_DT_PRINTF",
    "STREAM_CURSOR_VACUUM",
    "STRICT_AND_EXPR_IDX",
    "WITHOUT_ROWID_GENERATED",
    "ATTACH_MULTI_DB_TX",
    "OBJ_STORE_BRANCH_PARITY",
    "BARE_COLUMN_MIN_MAX",
    "INDEXED_RESIDUAL",
    "ALIAS_FILTER_OUTER_AGG",
    "ROW_RULES_CTE_EXISTS",
    "IVM_DELTA_MVCC",
    "MULTI_CLIENT"
};

static bool exec_dml_both(sqlite3 *mvcc_db, SysSqlite *sys, sys_sqlite3 *sys_db,
                          const char *sql, StrBuf *replay,
                          DiffStats *stats, const Config *cfg, int round,
                          bool check_changes) {
    sb_append(replay, sql);
    sb_append(replay, ";\n");
    stats->total_dml++;

    ctx_set("diff_dml", cfg->seed, round, stats->total_dml, 0, sql, (int)strlen(sql));

    QueryResult rm, rs;
    run_mvcc_query(mvcc_db, sql, &rm);
    run_sys_query(sys, sys_db, sql, &rs);

    bool mok = (rm.rc == SQLITE_OK);
    bool sok = (rs.rc == SQLITE_OK);
    bool mismatch = false;

    if (mok != sok) {
        stats->dml_err_mismatch++;
        mismatch = true;
        if (stats->dml_printed < cfg->max_print) {
            stats->dml_printed++;
            printf("\n[DML MISMATCH #%d] round=%d DML_ERR_MISMATCH\n"
                   "  SQL:  %s\n"
                   "  MVCC: rc=%d (%s)\n"
                   "  SYS:  rc=%d (%s)\n",
                   stats->dml_printed, round, sql,
                   rm.rc, rm.errmsg ? rm.errmsg : "ok",
                   rs.rc, rs.errmsg ? rs.errmsg : "ok");
        }
    } else if (!mok && !sok) {
        if (rm.is_constraint != rs.is_constraint) {
            stats->dml_constraint_mismatch++;
            mismatch = true;
            if (stats->dml_printed < cfg->max_print) {
                stats->dml_printed++;
                printf("\n[DML MISMATCH #%d] round=%d DML_CONSTRAINT_MISMATCH\n"
                       "  SQL:  %s\n"
                       "  MVCC: rc=%d (%s)\n"
                       "  SYS:  rc=%d (%s)\n",
                       stats->dml_printed, round, sql,
                       rm.rc, rm.errmsg ? rm.errmsg : "",
                       rs.rc, rs.errmsg ? rs.errmsg : "");
            }
        } else {
            stats->dml_ok++;
        }
    } else {
        /* Both succeeded */
        int mc = sqlite3_changes(mvcc_db);
        int sc = sys->changes(sys_db);
        if (check_changes && mc != sc) {
            stats->dml_changes_mismatch++;
            mismatch = true;
            if (stats->dml_printed < cfg->max_print) {
                stats->dml_printed++;
                printf("\n[DML MISMATCH #%d] round=%d DML_CHANGES_MISMATCH\n"
                       "  SQL:  %s\n"
                       "  MVCC changes=%d vs SYS changes=%d\n",
                       stats->dml_printed, round, sql, mc, sc);
            }
        } else {
            stats->dml_ok++;
        }
    }

    qr_free(&rm);
    qr_free(&rs);
    return !mismatch;
}

static void gen_dml_stmt(Rng *r, Schema *sc, StrBuf *sb) {
    sb_reset(sb);
    int ti = (int)rng_u64(r, (uint64_t)sc->ntables);
    TableDef *t = &sc->tables[ti];
    int op = (int)rng_u64(r, 10);

    if (op <= 3) {
        /* INSERT / INSERT OR IGNORE / INSERT OR REPLACE */
        const char *mode = "";
        if (op == 1) mode = "OR IGNORE ";
        else if (op == 2) mode = "OR REPLACE ";

        /* For 2-column WITHOUT ROWID PKs, keep `id` unique across rows so ORDER BY ..., id ASC
         * tie-breaking in differential query families stays 100% deterministic. Single-column
         * WITHOUT ROWID PKs still exercise PK collision + INSERT OR IGNORE / OR REPLACE here. */
        bool collide_pk = !(t->without_rowid && t->npk_cols == 2) &&
                          (op >= 1 || rng_prob(r, 1, 3)) && t->next_pk > 3;
        bool omit_defaults = rng_prob(r, 1, 3);

        if (omit_defaults) {
            sb_printf(sb, "INSERT %sINTO %s (%s", mode, t->name, t->cols[0].name);
            int included[MAX_COLS];
            included[0] = 1;
            for (int ci = 1; ci < t->ncols; ci++) {
                included[ci] = (!t->cols[ci].has_default || rng_prob(r, 1, 2)) ? 1 : 0;
                if (included[ci]) sb_printf(sb, ", %s", t->cols[ci].name);
            }
            sb_append(sb, ") VALUES (");
            int pk_id = collide_pk ? rng_int(r, 1, t->next_pk - 1) : t->next_pk++;
            emit_safe_pk_val(r, sb, t, pk_id);
            for (int ci = 1; ci < t->ncols; ci++) {
                if (!included[ci]) continue;
                sb_append(sb, ", ");
                emit_edge_literal(r, sb, t->cols[ci].type, !t->cols[ci].not_null || rng_prob(r, 1, 8), true);
            }
            sb_append_ch(sb, ')');
        } else {
            sb_printf(sb, "INSERT %sINTO %s VALUES (", mode, t->name);
            int pk_id = collide_pk ? rng_int(r, 1, t->next_pk - 1) : t->next_pk++;
            emit_safe_pk_val(r, sb, t, pk_id);
            for (int ci = 1; ci < t->ncols; ci++) {
                sb_append(sb, ", ");
                emit_edge_literal(r, sb, t->cols[ci].type, !t->cols[ci].not_null || rng_prob(r, 1, 8), true);
            }
            sb_append_ch(sb, ')');
        }
    } else if (op <= 6) {
        /* UPDATE ... WHERE ... */
        int ci = rng_int(r, 1, t->ncols - 1);
        /* Avoid multi-row UPDATE setting a UNIQUE column to a single constant if multiple rows match */
        if (t->cols[ci].is_unique && t->ncols > 2) ci = 1;
        sb_printf(sb, "UPDATE %s SET %s = ", t->name, t->cols[ci].name);
        if (t->cols[ci].type == COL_INTEGER && rng_prob(r, 1, 3)) {
            sb_printf(sb, "COALESCE(%s, 0) + %d", t->cols[ci].name, rng_int(r, -2, 3));
        } else {
            emit_edge_literal(r, sb, t->cols[ci].type, !t->cols[ci].not_null, true);
        }
        if (rng_prob(r, 1, 3) && t->ncols > 2) {
            int ci2 = 1 + (ci % (t->ncols - 1));
            if (ci2 != ci && !t->cols[ci2].is_unique) {
                sb_printf(sb, ", %s = ", t->cols[ci2].name);
                emit_edge_literal(r, sb, t->cols[ci2].type, !t->cols[ci2].not_null, true);
            }
        }
        sb_append(sb, " WHERE ");
        emit_where_pred(r, sb, t, NULL, 1);
    } else {
        /* DELETE FROM ... WHERE ... */
        sb_printf(sb, "DELETE FROM %s WHERE ", t->name);
        if (rng_prob(r, 1, 3) && t->next_pk > 2) {
            sb_printf(sb, "%s = ", t->cols[0].name);
            emit_safe_pk_val(r, sb, t, rng_int(r, 1, t->next_pk - 1));
        } else {
            emit_where_pred(r, sb, t, NULL, 1);
        }
    }
}

/* =========================================================================
 * Differential Query Families (A..F)
 * ========================================================================= */

typedef struct {
    int family;
    bool ordered;
    int order_key_cols; /* when !ordered, verify first K cols match in order */
} QueryMeta;

static void gen_query_single_table(Rng *r, const Schema *sc, StrBuf *sb, QueryMeta *meta) {
    meta->family = 0;
    meta->ordered = false;
    meta->order_key_cols = 0;

    int ti = (int)rng_u64(r, (uint64_t)sc->ntables);
    const TableDef *t = &sc->tables[ti];

    bool use_distinct = rng_prob(r, 1, 4);
    bool use_order = rng_prob(r, 3, 4);
    bool use_limit = use_order && rng_prob(r, 1, 2);

    /* Find an index belonging to this table for optional INDEXED BY */
    int tbl_idx = -1;
    for (int i = 0; i < sc->nindexes; i++) {
        if (sc->indexes[i].table_idx == ti) {
            tbl_idx = i;
            if (rng_prob(r, 1, 2)) break;
        }
    }

    int ord_col = rng_int(r, 0, t->ncols - 1);
    bool ord_desc = rng_prob(r, 1, 2);
    bool single_col_order = use_order && !use_limit && rng_prob(r, 1, 2);
    int n_sel_cols = 0;

    sb_append(sb, use_distinct ? "SELECT DISTINCT " : "SELECT ");
    if (single_col_order) {
        /* Put ORDER BY column first so we can verify exact key order even with ties! */
        emit_det_col(sb, NULL, &t->cols[ord_col]);
        n_sel_cols = 1;
        if (!use_distinct) {
            sb_printf(sb, ", %s", t->cols[0].name);
            int c_extra = rng_int(r, 1, t->ncols - 1);
            sb_printf(sb, ", %s", t->cols[c_extra].name);
            n_sel_cols = 3;
        }
        /* For NOCASE columns, LOWER(col) is order-preserving under NOCASE */
        meta->order_key_cols = 1;
    } else if (use_distinct) {
        int c1 = rng_int(r, 1, t->ncols - 1);
        int c2 = rng_int(r, 1, t->ncols - 1);
        emit_det_col(sb, NULL, &t->cols[c1]);
        n_sel_cols = 1;
        if (c2 != c1) {
            sb_append(sb, ", ");
            emit_det_col(sb, NULL, &t->cols[c2]);
            n_sel_cols = 2;
        }
    } else {
        for (int ci = 0; ci < t->ncols; ci++) {
            if (ci > 0) sb_append(sb, ", ");
            sb_append(sb, t->cols[ci].name);
        }
        n_sel_cols = t->ncols;
    }

    sb_printf(sb, " FROM %s", t->name);
    if (tbl_idx >= 0 && rng_prob(r, 1, 6)) {
        sb_printf(sb, " INDEXED BY %s", sc->indexes[tbl_idx].name);
    } else if (rng_prob(r, 1, 8)) {
        sb_append(sb, " NOT INDEXED");
    }

    if (rng_prob(r, 5, 6)) {
        sb_append(sb, " WHERE ");
        emit_where_pred(r, sb, t, NULL, rng_int(r, 1, 2));
    }

    if (use_order) {
        if (single_col_order && !use_distinct) {
            sb_printf(sb, " ORDER BY %s %s", t->cols[ord_col].name, ord_desc ? "DESC" : "ASC");
        } else if (use_distinct) {
            sb_printf(sb, " ORDER BY 1 %s", ord_desc ? "DESC" : "ASC");
            if (n_sel_cols >= 2) {
                sb_append(sb, ", 2 ASC");
            }
            meta->ordered = true;
        } else {
            /* Deterministic PK tie-breaker so LIMIT/OFFSET is 100% deterministic */
            if (ord_col == 0) {
                sb_printf(sb, " ORDER BY %s %s", t->cols[0].name, ord_desc ? "DESC" : "ASC");
            } else {
                int ord_col2 = rng_int(r, 1, t->ncols - 1);
                if (ord_col2 != ord_col && rng_prob(r, 1, 2)) {
                    sb_printf(sb, " ORDER BY %s %s, %s %s, %s ASC",
                              t->cols[ord_col].name, ord_desc ? "DESC" : "ASC",
                              t->cols[ord_col2].name, rng_prob(r, 1, 2) ? "DESC" : "ASC",
                              t->cols[0].name);
                } else {
                    sb_printf(sb, " ORDER BY %s %s, %s ASC",
                              t->cols[ord_col].name, ord_desc ? "DESC" : "ASC",
                              t->cols[0].name);
                }
            }
            meta->ordered = true;
        }

        if (use_limit) {
            static const int lims[] = {0, 1, 3, 5, 10, 25, 200};
            static const int offs[] = {0, 0, 1, 2, 5, 500};
            int lim = lims[rng_u64(r, sizeof(lims) / sizeof(lims[0]))];
            int off = offs[rng_u64(r, sizeof(offs) / sizeof(offs[0]))];
            sb_printf(sb, " LIMIT %d", lim);
            if (off > 0 || rng_prob(r, 1, 3)) sb_printf(sb, " OFFSET %d", off);
        }
    }
}

static void gen_query_aggregate(Rng *r, const Schema *sc, StrBuf *sb, QueryMeta *meta) {
    meta->family = 1;
    meta->ordered = false;
    meta->order_key_cols = 0;

    int ti = (int)rng_u64(r, (uint64_t)sc->ntables);
    const TableDef *t = &sc->tables[ti];
    int agg_c1 = rng_int(r, 1, t->ncols - 1);
    int agg_c2 = rng_int(r, 1, t->ncols - 1);

    bool use_group = rng_prob(r, 2, 3);
    if (!use_group) {
        /* Global aggregate (always 1 deterministic row) */
        sb_printf(sb, "SELECT COUNT(*), COUNT(%s), SUM(%s), TOTAL(%s), AVG(%s), ",
                  t->cols[agg_c1].name, t->cols[agg_c1].name,
                  t->cols[agg_c1].name, t->cols[agg_c1].name);
        if (t->cols[agg_c2].coll == COLL_NOCASE) {
            sb_printf(sb, "LOWER(MIN(%s)), LOWER(MAX(%s))",
                      t->cols[agg_c2].name, t->cols[agg_c2].name);
        } else {
            sb_printf(sb, "MIN(%s), MAX(%s)",
                      t->cols[agg_c2].name, t->cols[agg_c2].name);
        }
        if (rng_prob(r, 1, 3)) {
            sb_printf(sb, ", COUNT(DISTINCT %s)", t->cols[agg_c1].name);
        }
        sb_printf(sb, " FROM %s", t->name);
        if (rng_prob(r, 3, 4)) {
            sb_append(sb, " WHERE ");
            emit_where_pred(r, sb, t, NULL, 1);
        }
        meta->ordered = true;
    } else {
        int g1 = rng_int(r, 1, t->ncols - 1);
        bool two_g = (t->ncols >= 4) && rng_prob(r, 1, 3);
        int g2 = 1 + (g1 % (t->ncols - 1));

        sb_append(sb, "SELECT ");
        emit_det_col(sb, NULL, &t->cols[g1]);
        if (two_g && g2 != g1) {
            sb_append(sb, ", ");
            emit_det_col(sb, NULL, &t->cols[g2]);
        } else {
            two_g = false;
        }

        sb_printf(sb, ", COUNT(*), COUNT(%s), SUM(%s), TOTAL(%s), AVG(%s), ",
                  t->cols[agg_c1].name, t->cols[agg_c1].name,
                  t->cols[agg_c1].name, t->cols[agg_c1].name);
        if (t->cols[agg_c2].coll == COLL_NOCASE) {
            sb_printf(sb, "LOWER(MIN(%s)), LOWER(MAX(%s))",
                      t->cols[agg_c2].name, t->cols[agg_c2].name);
        } else {
            sb_printf(sb, "MIN(%s), MAX(%s)",
                      t->cols[agg_c2].name, t->cols[agg_c2].name);
        }

        sb_printf(sb, " FROM %s", t->name);
        if (rng_prob(r, 2, 3)) {
            sb_append(sb, " WHERE ");
            emit_where_pred(r, sb, t, NULL, 1);
        }
        sb_printf(sb, " GROUP BY %s", t->cols[g1].name);
        if (two_g) sb_printf(sb, ", %s", t->cols[g2].name);

        if (rng_prob(r, 1, 2)) {
            int hk = (int)rng_u64(r, 4);
            if (hk == 0) {
                sb_printf(sb, " HAVING COUNT(*) >= %d", rng_int(r, 1, 4));
            } else if (hk == 1) {
                sb_printf(sb, " HAVING SUM(%s) IS NOT NULL AND COUNT(*) > 0", t->cols[agg_c1].name);
            } else if (hk == 2) {
                sb_printf(sb, " HAVING AVG(%s) >= 0 OR COUNT(%s) = 0",
                          t->cols[agg_c1].name, t->cols[agg_c1].name);
            } else {
                sb_printf(sb, " HAVING MIN(%s) <= MAX(%s)", t->cols[agg_c2].name, t->cols[agg_c2].name);
            }
        }

        if (rng_prob(r, 2, 3)) {
            /* Order deterministically by group columns so LIMIT is safe */
            sb_printf(sb, " ORDER BY 1 %s", rng_prob(r, 1, 2) ? "DESC" : "ASC");
            if (two_g) sb_append(sb, ", 2 ASC");
            meta->ordered = true;
            if (rng_prob(r, 1, 2)) {
                sb_printf(sb, " LIMIT %d OFFSET %d", rng_int(r, 0, 12), rng_int(r, 0, 3));
            }
        }
    }
}

static void gen_query_join(Rng *r, const Schema *sc, StrBuf *sb, QueryMeta *meta) {
    meta->family = 2;
    meta->ordered = false;
    meta->order_key_cols = 0;

    bool three_way = (sc->ntables >= 2) && rng_prob(r, 2, 5);
    int t0i = (int)rng_u64(r, (uint64_t)sc->ntables);
    int t1i = (int)rng_u64(r, (uint64_t)sc->ntables);
    int t2i = (int)rng_u64(r, (uint64_t)sc->ntables);
    const TableDef *t0 = &sc->tables[t0i];
    const TableDef *t1 = &sc->tables[t1i];
    const TableDef *t2 = &sc->tables[t2i];

    bool left1 = rng_prob(r, 1, 2);
    bool left2 = three_way && rng_prob(r, 1, 2);
    bool agg_join = rng_prob(r, 1, 4);

    if (agg_join) {
        sb_printf(sb, "SELECT COUNT(*), COUNT(b.%s), SUM(a.%s), TOTAL(b.%s)",
                  t1->cols[0].name, t0->cols[1].name, t1->cols[1].name);
        if (three_way) sb_printf(sb, ", COUNT(c.%s)", t2->cols[0].name);
        meta->ordered = true;
    } else {
        sb_printf(sb, "SELECT a.%s, a.%s, b.%s, b.%s",
                  t0->cols[0].name, t0->cols[1].name,
                  t1->cols[0].name, t1->cols[1].name);
        if (three_way) {
            sb_printf(sb, ", c.%s, c.%s", t2->cols[0].name, t2->cols[1].name);
        }
    }

    int j1_a = rng_prob(r, 1, 2) ? 1 : rng_int(r, 0, t0->ncols - 1);
    int j1_b = rng_prob(r, 1, 2) ? 0 : rng_int(r, 1, t1->ncols - 1);
    sb_printf(sb, " FROM %s AS a %s JOIN %s AS b ON a.%s = b.%s",
              t0->name, left1 ? "LEFT" : "INNER", t1->name,
              t0->cols[j1_a].name, t1->cols[j1_b].name);

    /* Extra ON predicate (especially tests LEFT JOIN ON vs WHERE semantics!) */
    if (rng_prob(r, 1, 2)) {
        sb_append(sb, " AND ");
        if (rng_prob(r, 1, 2)) {
            int c_a = rng_int(r, 1, t0->ncols - 1);
            int c_b = rng_int(r, 1, t1->ncols - 1);
            sb_printf(sb, "a.%s %s b.%s", t0->cols[c_a].name,
                      rng_prob(r, 1, 2) ? "<=" : "!=", t1->cols[c_b].name);
        } else {
            emit_atom_pred(r, sb, t1, "b");
        }
    }

    if (three_way) {
        int j2_src = rng_prob(r, 1, 2) ? 0 : 1; /* join c to a or b */
        const TableDef *src_t = (j2_src == 0) ? t0 : t1;
        const char *src_al = (j2_src == 0) ? "a" : "b";
        int j2_s = rng_int(r, 0, src_t->ncols - 1);
        int j2_c = rng_prob(r, 1, 2) ? 0 : rng_int(r, 1, t2->ncols - 1);
        sb_printf(sb, " %s JOIN %s AS c ON %s.%s = c.%s",
                  left2 ? "LEFT" : "INNER", t2->name,
                  src_al, src_t->cols[j2_s].name, t2->cols[j2_c].name);
        if (rng_prob(r, 1, 3)) {
            sb_append(sb, " AND ");
            emit_atom_pred(r, sb, t2, "c");
        }
    }

    if (rng_prob(r, 3, 4)) {
        sb_append(sb, " WHERE ");
        if (left1 && rng_prob(r, 1, 3)) {
            /* Anti-join or RHS filter on LEFT JOIN */
            sb_printf(sb, "b.%s IS NULL", t1->cols[0].name);
        } else {
            emit_where_pred(r, sb, t0, "a", 1);
            if (rng_prob(r, 1, 3)) {
                sb_append(sb, " AND ");
                emit_atom_pred(r, sb, t1, "b");
            }
        }
    }

    if (!agg_join && rng_prob(r, 2, 3)) {
        sb_printf(sb, " ORDER BY a.%s %s, b.%s ASC",
                  t0->cols[0].name, rng_prob(r, 1, 2) ? "DESC" : "ASC",
                  t1->cols[0].name);
        if (three_way) sb_printf(sb, ", c.%s ASC", t2->cols[0].name);
        meta->ordered = true;
        if (rng_prob(r, 1, 2)) {
            sb_printf(sb, " LIMIT %d OFFSET %d", rng_int(r, 0, 20), rng_int(r, 0, 4));
        }
    }
}

static void gen_query_subquery(Rng *r, const Schema *sc, StrBuf *sb, QueryMeta *meta) {
    meta->family = 3;
    meta->ordered = false;
    meta->order_key_cols = 0;

    int t0i = (int)rng_u64(r, (uint64_t)sc->ntables);
    int t1i = (int)rng_u64(r, (uint64_t)sc->ntables);
    const TableDef *t0 = &sc->tables[t0i];
    const TableDef *t1 = &sc->tables[t1i];

    int kind = (int)rng_u64(r, 5);
    if (kind == 0) {
        /* Correlated EXISTS / NOT EXISTS */
        int ca = rng_int(r, 0, t0->ncols - 1);
        int cb = rng_int(r, 0, t1->ncols - 1);
        sb_printf(sb, "SELECT a.%s, a.%s FROM %s AS a WHERE %sEXISTS ("
                      "SELECT 1 FROM %s AS b WHERE b.%s = a.%s",
                  t0->cols[0].name, t0->cols[1].name, t0->name,
                  rng_prob(r, 1, 2) ? "NOT " : "",
                  t1->name, t1->cols[cb].name, t0->cols[ca].name);
        if (rng_prob(r, 1, 2)) {
            sb_append(sb, " AND ");
            emit_atom_pred(r, sb, t1, "b");
        }
        sb_append_ch(sb, ')');
        if (rng_prob(r, 1, 2)) {
            sb_append(sb, " AND ");
            emit_atom_pred(r, sb, t0, "a");
        }
    } else if (kind == 1) {
        /* Uncorrelated IN / NOT IN (SELECT ...) */
        int ca = rng_int(r, 0, t0->ncols - 1);
        int cb = rng_int(r, 0, t1->ncols - 1);
        sb_printf(sb, "SELECT a.%s, a.%s FROM %s AS a WHERE a.%s %sIN ("
                      "SELECT b.%s FROM %s AS b",
                  t0->cols[0].name, t0->cols[1].name, t0->name,
                  t0->cols[ca].name, rng_prob(r, 1, 2) ? "NOT " : "",
                  t1->cols[cb].name, t1->name);
        if (rng_prob(r, 2, 3)) {
            sb_append(sb, " WHERE ");
            emit_where_pred(r, sb, t1, "b", 1);
        }
        sb_append_ch(sb, ')');
    } else if (kind == 2) {
        /* Correlated scalar subquery in SELECT list */
        int ca = rng_int(r, 0, t0->ncols - 1);
        int cb = rng_int(r, 0, t1->ncols - 1);
        int aggc = rng_int(r, 1, t1->ncols - 1);
        static const char *const aggs[] = {"COUNT(*)", "MIN", "MAX", "SUM", "TOTAL"};
        int ak = (int)rng_u64(r, 5);
        sb_printf(sb, "SELECT a.%s, (SELECT ", t0->cols[0].name);
        if (ak == 0) {
            sb_append(sb, "COUNT(*)");
        } else if (t1->cols[aggc].coll == COLL_NOCASE && (ak == 1 || ak == 2)) {
            sb_printf(sb, "LOWER(%s(b.%s))", aggs[ak], t1->cols[aggc].name);
        } else {
            sb_printf(sb, "%s(b.%s)", aggs[ak], t1->cols[aggc].name);
        }
        sb_printf(sb, " FROM %s AS b WHERE b.%s = a.%s) FROM %s AS a",
                  t1->name, t1->cols[cb].name, t0->cols[ca].name, t0->name);
        if (rng_prob(r, 1, 2)) {
            sb_append(sb, " WHERE ");
            emit_atom_pred(r, sb, t0, "a");
        }
    } else if (kind == 3) {
        /* Uncorrelated scalar subquery in WHERE (including empty subquery -> NULL) */
        int ca = rng_int(r, 1, t0->ncols - 1);
        int cb = rng_int(r, 1, t1->ncols - 1);
        static const char *const ops[] = {"=", "<", "<=", ">", ">=", "IS", "IS NOT"};
        const char *op = ops[rng_u64(r, 7)];
        static const char *const aggs[] = {"MIN", "MAX", "AVG", "COUNT"};
        const char *agg = aggs[rng_u64(r, 4)];
        sb_printf(sb, "SELECT a.%s, a.%s FROM %s AS a WHERE a.%s %s (SELECT %s(b.%s) FROM %s AS b WHERE ",
                  t0->cols[0].name, t0->cols[ca].name, t0->name,
                  t0->cols[ca].name, op, agg, t1->cols[cb].name, t1->name);
        if (rng_prob(r, 1, 6)) sb_append(sb, "0"); /* empty subquery */
        else emit_atom_pred(r, sb, t1, "b");
        sb_append_ch(sb, ')');
    } else {
        /* Derived table (subquery in FROM) */
        sb_printf(sb, "SELECT sub.k, sub.v FROM (SELECT %s AS k, %s AS v FROM %s WHERE ",
                  t0->cols[0].name, t0->cols[1].name, t0->name);
        emit_where_pred(r, sb, t0, NULL, 1);
        sb_printf(sb, ") AS sub WHERE sub.v IS NOT NULL OR sub.k IS NOT NULL");
    }

    if (rng_prob(r, 1, 2)) {
        sb_append(sb, " ORDER BY 1 ASC");
        meta->ordered = true;
        if (rng_prob(r, 1, 2)) {
            sb_printf(sb, " LIMIT %d OFFSET %d", rng_int(r, 0, 15), rng_int(r, 0, 3));
        }
    }
}

static void gen_query_compound_cte(Rng *r, const Schema *sc, StrBuf *sb, QueryMeta *meta) {
    meta->family = 4;
    meta->ordered = false;
    meta->order_key_cols = 0;

    int t0i = (int)rng_u64(r, (uint64_t)sc->ntables);
    int t1i = (int)rng_u64(r, (uint64_t)sc->ntables);
    const TableDef *t0 = &sc->tables[t0i];
    const TableDef *t1 = &sc->tables[t1i];

    if (rng_prob(r, 3, 5)) {
        /* Compound query: UNION / UNION ALL / INTERSECT / EXCEPT */
        static const char *const ops[] = {"UNION", "UNION ALL", "INTERSECT", "EXCEPT"};
        const char *op = ops[rng_u64(r, 4)];
        int c0a = rng_int(r, 1, t0->ncols - 1);
        int c0b = rng_int(r, 1, t0->ncols - 1);
        int c1a = rng_int(r, 1, t1->ncols - 1);
        int c1b = rng_int(r, 1, t1->ncols - 1);

        sb_append(sb, "SELECT ");
        emit_det_col(sb, NULL, &t0->cols[c0a]);
        sb_append(sb, ", ");
        emit_det_col(sb, NULL, &t0->cols[c0b]);
        sb_printf(sb, " FROM %s", t0->name);
        if (rng_prob(r, 2, 3)) {
            sb_append(sb, " WHERE ");
            emit_atom_pred(r, sb, t0, NULL);
        }

        sb_printf(sb, " %s SELECT ", op);
        emit_det_col(sb, NULL, &t1->cols[c1a]);
        sb_append(sb, ", ");
        emit_det_col(sb, NULL, &t1->cols[c1b]);
        sb_printf(sb, " FROM %s", t1->name);
        if (rng_prob(r, 2, 3)) {
            sb_append(sb, " WHERE ");
            emit_atom_pred(r, sb, t1, NULL);
        }

        /* Occasionally chain a 3rd branch */
        if (rng_prob(r, 1, 3)) {
            const char *op2 = ops[rng_u64(r, 4)];
            sb_printf(sb, " %s SELECT ", op2);
            emit_det_col(sb, NULL, &t0->cols[c0a]);
            sb_append(sb, ", ");
            emit_det_col(sb, NULL, &t0->cols[c0b]);
            sb_printf(sb, " FROM %s WHERE ", t0->name);
            emit_atom_pred(r, sb, t0, NULL);
        }

        if (rng_prob(r, 2, 3)) {
            sb_printf(sb, " ORDER BY 1 %s, 2 ASC", rng_prob(r, 1, 2) ? "DESC" : "ASC");
            meta->ordered = true;
            if (rng_prob(r, 1, 2)) {
                sb_printf(sb, " LIMIT %d OFFSET %d", rng_int(r, 0, 15), rng_int(r, 0, 3));
            }
        }
    } else {
        /* Non-recursive WITH CTEs (single, self-joined, or chained) */
        int sub = (int)rng_u64(r, 3);
        if (sub == 0) {
            sb_printf(sb, "WITH cte1(k, v1, v2) AS (SELECT %s, %s, %s FROM %s WHERE ",
                      t0->cols[0].name, t0->cols[1].name, t0->cols[2].name, t0->name);
            emit_where_pred(r, sb, t0, NULL, 1);
            sb_append(sb, ") SELECT k, v1, LOWER(v2) FROM cte1 WHERE v1 IS NOT NULL OR k IS NOT NULL ORDER BY k ASC");
            meta->ordered = true;
        } else if (sub == 1) {
            /* Chained CTEs + JOIN */
            sb_printf(sb, "WITH c1 AS (SELECT %s AS id, %s AS x FROM %s WHERE ",
                      t0->cols[0].name, t0->cols[1].name, t0->name);
            emit_atom_pred(r, sb, t0, NULL);
            sb_printf(sb, "), c2 AS (SELECT c1.id AS id1, b.%s AS id2, c1.x FROM c1 LEFT JOIN %s AS b ON c1.x = b.%s) "
                          "SELECT id1, id2, x FROM c2 ORDER BY id1 ASC, id2 ASC",
                      t1->cols[0].name, t1->name, t1->cols[1].name);
            meta->ordered = true;
        } else {
            /* CTE referenced twice (self-join) */
            sb_printf(sb, "WITH base(k, v) AS (SELECT %s, %s FROM %s WHERE ",
                      t0->cols[0].name, t0->cols[1].name, t0->name);
            emit_atom_pred(r, sb, t0, NULL);
            sb_append(sb, ") SELECT a.k, b.k, a.v FROM base AS a JOIN base AS b ON a.v = b.v ORDER BY a.k ASC, b.k ASC LIMIT 25");
            meta->ordered = true;
        }
    }
}

static void gen_query_expressions(Rng *r, const Schema *sc, StrBuf *sb, QueryMeta *meta) {
    meta->family = 5;
    meta->ordered = true;
    meta->order_key_cols = 0;

    int ti = (int)rng_u64(r, (uint64_t)sc->ntables);
    const TableDef *t = &sc->tables[ti];

    sb_printf(sb, "SELECT %s", t->cols[0].name);
    int nexpr = rng_int(r, 2, 4);
    for (int i = 0; i < nexpr; i++) {
        sb_append(sb, ", ");
        emit_scalar_expr(r, sb, t, NULL);
    }
    sb_printf(sb, " FROM %s", t->name);
    if (rng_prob(r, 2, 3)) {
        sb_append(sb, " WHERE ");
        if (rng_prob(r, 1, 2)) {
            emit_scalar_expr(r, sb, t, NULL);
            sb_append(sb, rng_prob(r, 1, 2) ? " IS NOT NULL" : " IS NULL");
        } else {
            emit_where_pred(r, sb, t, NULL, 1);
        }
    }
    sb_printf(sb, " ORDER BY %s ASC", t->cols[0].name);
}

static void gen_diff_query(Rng *r, const Schema *sc, int q_idx, StrBuf *sb, QueryMeta *meta) {
    sb_reset(sb);
    /* Ensure balanced coverage across all 6 families */
    int fam;
    if (q_idx < 12) {
        fam = q_idx % 6;
    } else {
        int roll = (int)rng_u64(r, 100);
        if (roll < 20) fam = 0;
        else if (roll < 36) fam = 1;
        else if (roll < 56) fam = 2;
        else if (roll < 72) fam = 3;
        else if (roll < 86) fam = 4;
        else fam = 5;
    }
    switch (fam) {
    case 0: gen_query_single_table(r, sc, sb, meta); break;
    case 1: gen_query_aggregate(r, sc, sb, meta);    break;
    case 2: gen_query_join(r, sc, sb, meta);         break;
    case 3: gen_query_subquery(r, sc, sb, meta);     break;
    case 4: gen_query_compound_cte(r, sc, sb, meta); break;
    default: gen_query_expressions(r, sc, sb, meta); break;
    }
}

static void print_diff_details(const QueryResult *rm, const QueryResult *rs,
                               CmpKind kind, size_t diff_row) {
    if (kind == CMP_MVCC_ERR_SYS_OK) {
        printf("  MVCC ERROR (rc=%d): %s\n", rm->rc, rm->errmsg ? rm->errmsg : "");
        printf("  SYS  OK    (rows=%zu, cols=%d)\n", rs->nrows, rs->ncols);
        return;
    }
    if (kind == CMP_MVCC_OK_SYS_ERR) {
        printf("  MVCC OK    (rows=%zu, cols=%d)\n", rm->nrows, rm->ncols);
        printf("  SYS  ERROR (rc=%d): %s\n", rs->rc, rs->errmsg ? rs->errmsg : "");
        return;
    }
    printf("  MVCC rows=%zu cols=%d | SYS rows=%zu cols=%d\n",
           rm->nrows, rm->ncols, rs->nrows, rs->ncols);
    StrBuf mb, sb;
    sb_init(&mb);
    sb_init(&sb);
    if (kind == CMP_ROW_COUNT) {
        size_t lim_m = rm->nrows < 3 ? rm->nrows : 3;
        size_t lim_s = rs->nrows < 3 ? rs->nrows : 3;
        for (size_t i = 0; i < lim_m; i++) {
            sb_reset(&mb);
            format_row(&mb, &rm->rows[i]);
            printf("  MVCC[%zu]: %s\n", i, mb.data);
        }
        for (size_t i = 0; i < lim_s; i++) {
            sb_reset(&sb);
            format_row(&sb, &rs->rows[i]);
            printf("  SYS [%zu]: %s\n", i, sb.data);
        }
    } else if (diff_row < rm->nrows && diff_row < rs->nrows) {
        format_row(&mb, &rm->rows[diff_row]);
        format_row(&sb, &rs->rows[diff_row]);
        printf("  First diff at row %zu:\n", diff_row);
        printf("    MVCC: %s\n", mb.data);
        printf("    SYS : %s\n", sb.data);
    }
    sb_free(&mb);
    sb_free(&sb);
}

static bool verify_table_states_match(sqlite3 *mvcc_db, SysSqlite *sys, sys_sqlite3 *sys_db,
                                      const Schema *sc, int round, DiffStats *stats,
                                      const Config *cfg) {
    StrBuf q;
    sb_init(&q);
    bool all_ok = true;
    for (int ti = 0; ti < sc->ntables; ti++) {
        const TableDef *t = &sc->tables[ti];
        sb_reset(&q);
        sb_append(&q, "SELECT ");
        for (int ci = 0; ci < t->ncols; ci++) {
            if (ci > 0) sb_append(&q, ", ");
            sb_append(&q, t->cols[ci].name);
        }
        sb_printf(&q, " FROM %s ORDER BY %s ASC", t->name, t->cols[0].name);
        if (t->without_rowid && t->npk_cols == 2) {
            sb_printf(&q, ", %s ASC", t->cols[1].name);
        }
        QueryResult rm, rs;
        run_mvcc_query(mvcc_db, q.data, &rm);
        run_sys_query(sys, sys_db, q.data, &rs);
        size_t drow = 0;
        CmpKind k = compare_results(&rm, &rs, true, 0, &drow);
        if (k != CMP_MATCH) {
            all_ok = false;
            stats->post_dml_state_mismatch++;
            if (stats->dml_printed < cfg->max_print) {
                stats->dml_printed++;
                printf("\n[DML MISMATCH #%d] round=%d POST_DML_TABLE_STATE (%s) table=%s\n"
                       "  SQL: %s\n",
                       stats->dml_printed, round, cmp_kind_name(k), sc->tables[ti].name, q.data);
                print_diff_details(&rm, &rs, k, drow);
            }
        }
        qr_free(&rm);
        qr_free(&rs);
    }
    sb_free(&q);
    return all_ok;
}

/* =========================================================================
 * Wave 2A/2B Differential Families (6..11)
 *   6: UPSERT_RETURNING
 *   7: WINDOW_FUNCS
 *   8: CHECK_FK_TRIGGERS
 *   9: TX_DDL
 *  10: SQL_EXT_JSON_DT_PRINTF
 *  11: STREAM_CURSOR_VACUUM
 * ========================================================================= */

static void record_feature_result(DiffStats *stats, const Config *cfg, int round,
                                  int fam, const char *label, const char *sql,
                                  const char *extra_ctx,
                                  const QueryResult *rm, const QueryResult *rs,
                                  CmpKind kind, size_t diff_row) {
    stats->total_feature_checks++;
    stats->family_total[fam]++;
    stats->kind_counts[kind]++;
    if (kind == CMP_MATCH) {
        stats->matched_feature_checks++;
        return;
    }
    stats->family_fail[fam]++;
    int fam_cap = cfg->max_print;
    if (fam_cap < 1) fam_cap = 1;
    if (stats->family_printed[fam] < fam_cap) {
        stats->family_printed[fam]++;
        printf("\n[FEATURE MISMATCH %s #%d] round=%d (%s) kind=%s\n",
               FAMILY_NAMES[fam], stats->family_printed[fam], round,
               label ? label : "", cmp_kind_name(kind));
        if (extra_ctx && extra_ctx[0]) {
            printf("  CONTEXT:\n");
            const char *p = extra_ctx;
            while (*p) {
                const char *nl = strchr(p, '\n');
                if (!nl) {
                    printf("    %s\n", p);
                    break;
                }
                printf("    %.*s\n", (int)(nl - p), p);
                p = nl + 1;
            }
        }
        if (sql && sql[0]) printf("  SQL: %s\n", sql);
        if (rm && rs) print_diff_details(rm, rs, kind, diff_row);
        fflush(stdout);
    }
}

/* Helper: step a statement up to max_rows (-1 = all), capturing into QueryResult */
static void step_mvcc_n(sqlite3 *db, sqlite3_stmt *stmt, int max_rows, QueryResult *out) {
    qr_init(out);
    out->ncols = sqlite3_column_count(stmt);
    int stepped = 0;
    while (max_rows < 0 || stepped < max_rows) {
        int rc = sqlite3_step(stmt);
        if (rc == SQLITE_ROW) {
            if (out->ncols == 0) out->ncols = sqlite3_column_count(stmt);
            Row *r = qr_push_row(out, out->ncols);
            for (int c = 0; c < out->ncols; c++) {
                int t = sqlite3_column_type(stmt, c);
                r->cells[c].type = t;
                if (t == SQLITE_INTEGER) {
                    r->cells[c].i64 = sqlite3_column_int64(stmt, c);
                } else if (t == SQLITE_FLOAT) {
                    r->cells[c].f64 = sqlite3_column_double(stmt, c);
                } else if (t == SQLITE_TEXT) {
                    const unsigned char *txt = sqlite3_column_text(stmt, c);
                    int n = sqlite3_column_bytes(stmt, c);
                    if (n < 0) n = 0;
                    r->cells[c].bytes = (char *)malloc((size_t)n + 1);
                    if (!r->cells[c].bytes) abort();
                    if (txt && n > 0) memcpy(r->cells[c].bytes, txt, (size_t)n);
                    r->cells[c].bytes[n] = '\0';
                    r->cells[c].len = n;
                } else if (t == SQLITE_BLOB) {
                    const void *bl = sqlite3_column_blob(stmt, c);
                    int n = sqlite3_column_bytes(stmt, c);
                    if (n < 0) n = 0;
                    r->cells[c].bytes = (char *)malloc((size_t)n + 1);
                    if (!r->cells[c].bytes) abort();
                    if (bl && n > 0) memcpy(r->cells[c].bytes, bl, (size_t)n);
                    r->cells[c].bytes[n] = '\0';
                    r->cells[c].len = n;
                }
            }
            stepped++;
        } else if (rc == SQLITE_DONE) {
            out->rc = SQLITE_OK;
            return;
        } else {
            out->rc = rc;
            out->is_constraint = ((rc & 0xFF) == SQLITE_CONSTRAINT);
            out->errmsg = xstrdup_safe(sqlite3_errmsg(db));
            return;
        }
    }
    out->rc = SQLITE_OK;
}

static void step_sys_n(SysSqlite *sys, sys_sqlite3 *db, sys_sqlite3_stmt *stmt,
                       int max_rows, QueryResult *out) {
    qr_init(out);
    out->ncols = sys->column_count(stmt);
    int stepped = 0;
    while (max_rows < 0 || stepped < max_rows) {
        int rc = sys->step(stmt);
        if (rc == SQLITE_ROW) {
            Row *r = qr_push_row(out, out->ncols);
            for (int c = 0; c < out->ncols; c++) {
                int t = sys->column_type(stmt, c);
                r->cells[c].type = t;
                if (t == SQLITE_INTEGER) {
                    r->cells[c].i64 = sys->column_int64(stmt, c);
                } else if (t == SQLITE_FLOAT) {
                    r->cells[c].f64 = sys->column_double(stmt, c);
                } else if (t == SQLITE_TEXT) {
                    const unsigned char *txt = sys->column_text(stmt, c);
                    int n = sys->column_bytes(stmt, c);
                    if (n < 0) n = 0;
                    r->cells[c].bytes = (char *)malloc((size_t)n + 1);
                    if (!r->cells[c].bytes) abort();
                    if (txt && n > 0) memcpy(r->cells[c].bytes, txt, (size_t)n);
                    r->cells[c].bytes[n] = '\0';
                    r->cells[c].len = n;
                } else if (t == SQLITE_BLOB) {
                    const void *bl = sys->column_blob(stmt, c);
                    int n = sys->column_bytes(stmt, c);
                    if (n < 0) n = 0;
                    r->cells[c].bytes = (char *)malloc((size_t)n + 1);
                    if (!r->cells[c].bytes) abort();
                    if (bl && n > 0) memcpy(r->cells[c].bytes, bl, (size_t)n);
                    r->cells[c].bytes[n] = '\0';
                    r->cells[c].len = n;
                }
            }
            stepped++;
        } else if (rc == SQLITE_DONE) {
            out->rc = SQLITE_OK;
            return;
        } else {
            out->rc = rc;
            out->is_constraint = ((rc & 0xFF) == SQLITE_CONSTRAINT);
            out->errmsg = xstrdup_safe(sys->errmsg(db));
            return;
        }
    }
    out->rc = SQLITE_OK;
}

/* Helper: run one SQL statement on both DBs for setup (returns true if both OK) */
static bool exec_both_setup(sqlite3 *mvcc_db, SysSqlite *sys, sys_sqlite3 *sys_db,
                            const char *sql, StrBuf *log) {
    if (log) {
        sb_append(log, sql);
        sb_append(log, ";\n");
    }
    QueryResult rm, rs;
    run_mvcc_query(mvcc_db, sql, &rm);
    run_sys_query(sys, sys_db, sql, &rs);
    bool ok = (rm.rc == SQLITE_OK && rs.rc == SQLITE_OK);
    qr_free(&rm);
    qr_free(&rs);
    return ok;
}

/* --- Family 6: UPSERT_RETURNING --- */
static void run_diff_upsert_returning(Rng *r, SysSqlite *sys, int round,
                                      DiffStats *stats, const Config *cfg) {
    sqlite3 *mvcc_db = NULL;
    sys_sqlite3 *sys_db = NULL;
    char wr_obj_uri[256] = {0};
    if (cfg->object_store) {
        snprintf(wr_obj_uri, sizeof(wr_obj_uri), "mem://fuzz_wr_%016" PRIx64 "_%d/db", cfg->seed, round);
        if (sqlite3_open_v2(wr_obj_uri, &mvcc_db,
                            SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL) != SQLITE_OK || !mvcc_db) abort();
    } else {
        if (sqlite3_open(":memory:", &mvcc_db) != SQLITE_OK || !mvcc_db) abort();
    }
    if (sys->open(":memory:", &sys_db) != SQLITE_OK || !sys_db) abort();

    StrBuf sql, log;
    sb_init(&sql);
    sb_init(&log);

    bool nocase_k = rng_prob(r, 1, 3);
    sb_printf(&sql,
              "CREATE TABLE u ("
              "id INTEGER PRIMARY KEY, "
              "k TEXT UNIQUE%s, "
              "v INTEGER DEFAULT 0, "
              "tag TEXT DEFAULT 'init', "
              "score REAL DEFAULT 1.0)",
              nocase_k ? " COLLATE NOCASE" : "");
    bool ok = exec_both_setup(mvcc_db, sys, sys_db, sql.data, &log);
    if (ok && rng_prob(r, 2, 3)) {
        ok = exec_both_setup(mvcc_db, sys, sys_db, "CREATE INDEX idx_u_v ON u(v)", &log);
    }

    int next_id = 1;
    int init_rows = rng_int(r, 8, 14);
    static const char *const tags[] = {"'alpha'", "'beta'", "'gamma'", "'delta'", "NULL"};
    for (int i = 0; i < init_rows && ok; i++) {
        int id = next_id++;
        sb_reset(&sql);
        sb_printf(&sql, "INSERT INTO u(id, k, v, tag, score) VALUES (%d, 'k%d', ", id, id);
        if (rng_prob(r, 1, 5)) sb_append(&sql, "NULL");
        else sb_printf(&sql, "%d", rng_int(r, -10, 30));
        sb_printf(&sql, ", %s, %.1f)", tags[rng_u64(r, 5)], (double)rng_int(r, -5, 20) * 0.5);
        ok = exec_both_setup(mvcc_db, sys, sys_db, sql.data, &log);
    }

    if (!ok) {
        QueryResult rm, rs;
        qr_init(&rm); qr_init(&rs);
        record_feature_result(stats, cfg, round, FAM_UPSERT_RETURNING, "setup_failed",
                              sql.data, log.data, &rm, &rs, CMP_MVCC_ERR_SYS_OK, 0);
        sb_free(&sql); sb_free(&log);
        sqlite3_close(mvcc_db); sys->close(sys_db);
        return;
    }

    int n_ops = 16;
    for (int op = 0; op < n_ops; op++) {
        sb_reset(&sql);
        int kind = (op < 12) ? op : (int)rng_u64(r, 12);
        int id_pick = rng_prob(r, 2, 3) ? rng_int(r, 1, next_id - 1) : next_id++;
        int k_pick = rng_prob(r, 1, 2) ? id_pick : (rng_prob(r, 1, 2) ? rng_int(r, 1, next_id - 1) : next_id + 100 + op);
        int v_val = rng_int(r, -5, 40);
        bool v_null = rng_prob(r, 1, 6);
        const char *tag_s = tags[rng_u64(r, 5)];
        double sc_val = (double)rng_int(r, -4, 25) * 0.5;
        bool use_ret = (op % 2 == 0) || rng_prob(r, 3, 4);
        const char *k_case = (nocase_k && rng_prob(r, 1, 2)) ? "K" : "k";

        if (kind == 0) {
            /* ON CONFLICT(id) DO NOTHING [RETURNING] */
            sb_printf(&sql, "INSERT INTO u(id, k, v, tag, score) VALUES (%d, '%s%d', ", id_pick, k_case, k_pick);
            if (v_null) sb_append(&sql, "NULL"); else sb_printf(&sql, "%d", v_val);
            sb_printf(&sql, ", %s, %.1f) ON CONFLICT(id) DO NOTHING", tag_s, sc_val);
            if (use_ret) sb_append(&sql, " RETURNING id, k, v, tag, score");
        } else if (kind == 1) {
            /* ON CONFLICT(id) DO UPDATE SET ... = excluded.* [WHERE ...] [RETURNING] */
            sb_printf(&sql, "INSERT INTO u(id, k, v, tag, score) VALUES (%d, '%s%d', ", id_pick, k_case, k_pick);
            if (v_null) sb_append(&sql, "NULL"); else sb_printf(&sql, "%d", v_val);
            sb_printf(&sql, ", %s, %.1f) ON CONFLICT(id) DO UPDATE SET "
                            "v = COALESCE(u.v, 0) + COALESCE(excluded.v, 1), "
                            "tag = COALESCE(excluded.tag, u.tag), "
                            "score = excluded.score + 0.5", tag_s, sc_val);
            if (rng_prob(r, 1, 2)) {
                sb_append(&sql, " WHERE u.v IS NULL OR u.v < excluded.v OR excluded.v IS NULL");
            }
            if (use_ret) sb_append(&sql, " RETURNING id, k, v, tag, score, COALESCE(v, 0) * 2");
        } else if (kind == 2) {
            /* ON CONFLICT(k) DO NOTHING [RETURNING] */
            int new_id = next_id++;
            int clash_k = rng_int(r, 1, init_rows);
            sb_printf(&sql, "INSERT INTO u(id, k, v, tag, score) VALUES (%d, '%s%d', %d, %s, %.1f) "
                            "ON CONFLICT(k) DO NOTHING", new_id, k_case, clash_k, v_val, tag_s, sc_val);
            if (use_ret) sb_append(&sql, " RETURNING *");
        } else if (kind == 3) {
            /* ON CONFLICT(k) DO UPDATE SET ... [WHERE ...] [RETURNING] */
            int new_id = next_id++;
            int clash_k = rng_int(r, 1, init_rows);
            sb_printf(&sql, "INSERT INTO u(id, k, v, tag, score) VALUES (%d, '%s%d', ", new_id, k_case, clash_k);
            if (v_null) sb_append(&sql, "NULL"); else sb_printf(&sql, "%d", v_val);
            sb_printf(&sql, ", %s, %.1f) ON CONFLICT(k) DO UPDATE SET "
                            "v = COALESCE(excluded.v, -1) + 10, score = excluded.score", tag_s, sc_val);
            if (rng_prob(r, 1, 2)) {
                sb_append(&sql, " WHERE excluded.score >= 0.0");
            }
            if (use_ret) sb_append(&sql, " RETURNING id, k, v, tag, score");
        } else if (kind == 4) {
            /* Omitted target: ON CONFLICT DO NOTHING [RETURNING] */
            sb_printf(&sql, "INSERT INTO u(id, k, v, tag, score) VALUES (%d, '%s%d', %d, %s, %.1f) "
                            "ON CONFLICT DO NOTHING", id_pick, k_case, k_pick, v_val, tag_s, sc_val);
            if (use_ret) sb_append(&sql, " RETURNING id, k, v");
        } else if (kind == 5) {
            /* Multi-row INSERT with intra-batch conflict + ON CONFLICT(id) DO UPDATE + RETURNING */
            int id1 = rng_int(r, 1, next_id - 1);
            int id2 = next_id++;
            sb_printf(&sql,
                      "INSERT INTO u(id, k, v, tag, score) VALUES "
                      "(%d, 'm_%d_a', %d, 'm1', 1.5), "
                      "(%d, 'm_%d_b', %d, 'm2', 2.5), "
                      "(%d, 'm_%d_c', %d, 'm3', 3.5) "
                      "ON CONFLICT(id) DO UPDATE SET v = COALESCE(u.v, 0) + excluded.v, tag = excluded.tag "
                      "RETURNING id, k, v, tag",
                      id1, op, rng_int(r, 1, 10),
                      id2, op, rng_int(r, 1, 10),
                      id2, op, rng_int(r, 1, 10));
        } else if (kind == 6) {
            /* Plain INSERT ... RETURNING (single or multi-row) */
            int id1 = next_id++;
            int id2 = next_id++;
            sb_printf(&sql,
                      "INSERT INTO u(id, k, v, tag, score) VALUES "
                      "(%d, 'ins_%d_1', %d, %s, %.1f), (%d, 'ins_%d_2', NULL, 'plain', 0.0) "
                      "RETURNING id, k, v, tag, score",
                      id1, op, v_val, tag_s, sc_val, id2, op);
        } else if (kind == 7) {
            /* UPDATE ... RETURNING (including occasional 0-row WHERE) */
            if (rng_prob(r, 1, 6)) {
                sb_append(&sql, "UPDATE u SET v = 999 WHERE 0 RETURNING id, k, v, tag");
            } else {
                int thr = rng_int(r, -5, 25);
                sb_printf(&sql,
                          "UPDATE u SET v = COALESCE(v, 0) + %d, tag = COALESCE(tag, 'none') || '_u' "
                          "WHERE v <= %d OR v IS NULL RETURNING id, k, v, tag, score",
                          rng_int(r, -3, 7), thr);
            }
        } else if (kind == 8) {
            /* DELETE ... RETURNING (including occasional 0-row WHERE) */
            if (rng_prob(r, 1, 6)) {
                sb_append(&sql, "DELETE FROM u WHERE 0 RETURNING id, k, v");
            } else if (rng_prob(r, 1, 2)) {
                sb_printf(&sql, "DELETE FROM u WHERE id = %d RETURNING id, k, v, tag, score",
                          rng_int(r, 1, next_id - 1));
            } else {
                sb_printf(&sql, "DELETE FROM u WHERE v > %d AND tag IS NOT NULL RETURNING id, k, v, tag",
                          rng_int(r, 10, 35));
            }
        } else if (kind == 9) {
            /* INSERT ... SELECT ... ON CONFLICT(id) DO UPDATE ... RETURNING */
            int lim = rng_int(r, 1, 4);
            sb_printf(&sql,
                      "INSERT INTO u(id, k, v, tag, score) "
                      "SELECT id, 'sel_' || id || '_%d', COALESCE(v, 0) + 5, 'from_sel', score + 1.0 "
                      "FROM u WHERE 1 ORDER BY id ASC LIMIT %d "
                      "ON CONFLICT(id) DO UPDATE SET v = excluded.v, tag = excluded.tag "
                      "RETURNING id, k, v, tag",
                      op, lim);
        } else if (kind == 10) {
            /* ON CONFLICT(id) DO UPDATE WHERE 0 RETURNING -> suppressed update must return 0 rows! */
            int ex_id = rng_int(r, 1, init_rows);
            sb_printf(&sql,
                      "INSERT INTO u(id, k, v, tag, score) VALUES (%d, 'w0_%d', 123, 'w0', 9.0) "
                      "ON CONFLICT(id) DO UPDATE SET v = excluded.v WHERE 0 RETURNING id, k, v, tag",
                      ex_id, op);
        } else {
            /* ON CONFLICT(id) DO UPDATE attempting to set k to another row's UNIQUE k -> constraint error! */
            int id_a = 1;
            int id_b = (init_rows >= 2) ? 2 : 1;
            sb_printf(&sql,
                      "INSERT INTO u(id, k, v, tag, score) VALUES (%d, 'k%d', 77, 'clash', 1.0) "
                      "ON CONFLICT(id) DO UPDATE SET k = excluded.k, v = excluded.v RETURNING id, k, v",
                      id_a, id_b);
        }

        ctx_set("diff_upsert", cfg->seed, round, op, FAM_UPSERT_RETURNING, sql.data, (int)sql.len);
        sb_append(&log, sql.data);
        sb_append(&log, ";\n");

        QueryResult rm, rs;
        run_mvcc_query(mvcc_db, sql.data, &rm);
        run_sys_query(sys, sys_db, sql.data, &rs);

        size_t drow = 0;
        CmpKind ck = compare_results(&rm, &rs, false, 0, &drow);
        if (ck == CMP_MATCH && rm.rc != SQLITE_OK && rm.is_constraint != rs.is_constraint) {
            ck = CMP_VALUE_MISMATCH;
        }
        if (ck != CMP_MATCH) {
            record_feature_result(stats, cfg, round, FAM_UPSERT_RETURNING, "op_or_returning",
                                  sql.data, log.data, &rm, &rs, ck, drow);
            qr_free(&rm);
            qr_free(&rs);
            break;
        }
        qr_free(&rm);
        qr_free(&rs);

        /* Verify post-op table state matches exactly */
        const char *chk_sql = "SELECT id, k, v, tag, score FROM u ORDER BY id ASC";
        run_mvcc_query(mvcc_db, chk_sql, &rm);
        run_sys_query(sys, sys_db, chk_sql, &rs);
        drow = 0;
        ck = compare_results(&rm, &rs, true, 0, &drow);
        record_feature_result(stats, cfg, round, FAM_UPSERT_RETURNING,
                              ck == CMP_MATCH ? "ok" : "post_op_table_state",
                              sql.data, ck == CMP_MATCH ? "" : log.data, &rm, &rs, ck, drow);
        qr_free(&rm);
        qr_free(&rs);
        if (ck != CMP_MATCH) break;
    }

    sb_free(&sql);
    sb_free(&log);
    sqlite3_close(mvcc_db);
    sys->close(sys_db);
}

/* --- Family 7: WINDOW_FUNCS --- */
static void gen_query_window(Rng *r, const Schema *sc, StrBuf *sb, QueryMeta *meta) {
    meta->family = FAM_WINDOW_FUNCS;
    meta->ordered = true;
    meta->order_key_cols = 0;

    int ti = (int)rng_u64(r, (uint64_t)sc->ntables);
    const TableDef *t = &sc->tables[ti];
    int p_col = rng_int(r, 1, t->ncols - 1);
    int o_col = rng_int(r, 1, t->ncols - 1);
    int v_col = 1; /* INTEGER column for safe numeric windows, occasionally varied */
    if (rng_prob(r, 1, 3)) v_col = rng_int(r, 1, t->ncols - 1);
    bool use_part = rng_prob(r, 3, 4);
    const char *o_dir = rng_prob(r, 1, 2) ? "DESC" : "ASC";

    static const char *const valid_frames[] = {
        "ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW",
        "ROWS BETWEEN UNBOUNDED PRECEDING AND UNBOUNDED FOLLOWING",
        "ROWS BETWEEN CURRENT ROW AND UNBOUNDED FOLLOWING",
        "ROWS BETWEEN CURRENT ROW AND CURRENT ROW",
        "ROWS BETWEEN 1 PRECEDING AND 1 FOLLOWING",
        "ROWS BETWEEN 2 PRECEDING AND CURRENT ROW",
        "ROWS BETWEEN CURRENT ROW AND 2 FOLLOWING",
        "ROWS BETWEEN 2 PRECEDING AND 1 PRECEDING",
        "ROWS BETWEEN 1 FOLLOWING AND 2 FOLLOWING",
        "ROWS BETWEEN 3 PRECEDING AND 1 FOLLOWING"
    };
    const char *frame = valid_frames[rng_u64(r, sizeof(valid_frames) / sizeof(valid_frames[0]))];

    int sub = (int)rng_u64(r, 7);
    if (sub == 6) {
        /* Single isolated window function per query for crisp differential signal */
        int fn_pick = (int)rng_u64(r, 10);
        sb_printf(sb, "SELECT %s, ", t->cols[0].name);
        if (fn_pick == 0) sb_append(sb, "ROW_NUMBER()");
        else if (fn_pick == 1) sb_append(sb, "RANK()");
        else if (fn_pick == 2) sb_append(sb, "DENSE_RANK()");
        else if (fn_pick == 3) sb_printf(sb, "LAG(%s, %d, -7)", t->cols[1].name, rng_int(r, 1, 3));
        else if (fn_pick == 4) sb_printf(sb, "LEAD(%s, %d, -7)", t->cols[1].name, rng_int(r, 1, 3));
        else if (fn_pick == 5) sb_printf(sb, "FIRST_VALUE(%s)", t->cols[1].name);
        else if (fn_pick == 6) sb_printf(sb, "SUM(CASE WHEN %s BETWEEN -1000000 AND 1000000 THEN %s ELSE 0 END)", t->cols[1].name, t->cols[1].name);
        else if (fn_pick == 7) sb_append(sb, "COUNT(*)");
        else if (fn_pick == 8) sb_printf(sb, "AVG(CASE WHEN %s BETWEEN -1000000 AND 1000000 THEN %s ELSE NULL END)", t->cols[1].name, t->cols[1].name);
        else sb_printf(sb, "%s(%s)", rng_prob(r, 1, 2) ? "MIN" : "MAX", t->cols[1].name);

        sb_append(sb, " OVER (");
        if (use_part) sb_printf(sb, "PARTITION BY %s ", t->cols[p_col].name);
        if (fn_pick == 1 || fn_pick == 2) {
            sb_printf(sb, "ORDER BY %s %s", t->cols[o_col].name, o_dir);
        } else {
            sb_printf(sb, "ORDER BY %s %s, %s ASC", t->cols[o_col].name, o_dir, t->cols[0].name);
            if (fn_pick >= 5 && rng_prob(r, 2, 3)) {
                sb_printf(sb, " %s", frame);
            }
        }
        sb_printf(sb, ") FROM %s ORDER BY %s ASC", t->name, t->cols[0].name);
    } else if (sub == 0) {
        /* Ranking & Navigation: ROW_NUMBER, RANK, DENSE_RANK, LAG, LEAD, FIRST_VALUE */
        int k_lag = rng_int(r, 1, 3);
        int k_lead = rng_int(r, 1, 3);
        sb_printf(sb, "SELECT %s", t->cols[0].name);
        /* ROW_NUMBER with deterministic tie-breaker */
        sb_append(sb, ", ROW_NUMBER() OVER (");
        if (use_part) sb_printf(sb, "PARTITION BY %s ", t->cols[p_col].name);
        sb_printf(sb, "ORDER BY %s %s, %s ASC)", t->cols[o_col].name, o_dir, t->cols[0].name);
        /* RANK & DENSE_RANK WITHOUT PK tie-breaker so peer ties are genuinely tested! */
        sb_append(sb, ", RANK() OVER (");
        if (use_part) sb_printf(sb, "PARTITION BY %s ", t->cols[p_col].name);
        sb_printf(sb, "ORDER BY %s %s)", t->cols[o_col].name, o_dir);
        sb_append(sb, ", DENSE_RANK() OVER (");
        if (use_part) sb_printf(sb, "PARTITION BY %s ", t->cols[p_col].name);
        sb_printf(sb, "ORDER BY %s %s)", t->cols[o_col].name, o_dir);
        /* LAG & LEAD with deterministic tie-breaker */
        sb_printf(sb, ", LAG(%s, %d, -99) OVER (", t->cols[v_col].name, k_lag);
        if (use_part) sb_printf(sb, "PARTITION BY %s ", t->cols[p_col].name);
        sb_printf(sb, "ORDER BY %s %s, %s ASC)", t->cols[o_col].name, o_dir, t->cols[0].name);
        sb_printf(sb, ", LEAD(%s, %d, 'end') OVER (", t->cols[2].name, k_lead);
        if (use_part) sb_printf(sb, "PARTITION BY %s ", t->cols[p_col].name);
        sb_printf(sb, "ORDER BY %s %s, %s ASC)", t->cols[o_col].name, o_dir, t->cols[0].name);
        /* FIRST_VALUE with deterministic tie-breaker */
        sb_printf(sb, ", FIRST_VALUE(%s) OVER (", t->cols[v_col].name);
        if (use_part) sb_printf(sb, "PARTITION BY %s ", t->cols[p_col].name);
        sb_printf(sb, "ORDER BY %s %s, %s ASC)", t->cols[o_col].name, o_dir, t->cols[0].name);

        sb_printf(sb, " FROM %s", t->name);
        if (rng_prob(r, 1, 2)) {
            sb_append(sb, " WHERE ");
            emit_atom_pred(r, sb, t, NULL);
        }
        sb_printf(sb, " ORDER BY %s ASC", t->cols[0].name);
    } else if (sub == 1) {
        /* Aggregate Windows with ROWS BETWEEN frames */
        /* Use small-range expression or column to avoid spurious INT64 overflow masking window bugs */
        sb_printf(sb, "SELECT %s", t->cols[0].name);
        /* SUM, COUNT(*), COUNT(col), AVG, MIN, MAX, FIRST_VALUE over explicit ROWS frame */
        const char *val_expr = (t->cols[v_col].type == COL_INTEGER) ? t->cols[v_col].name : t->cols[1].name;
        const char *mm_col = t->cols[2].name;
        bool mm_nocase = (t->cols[2].coll == COLL_NOCASE);

        sb_printf(sb, ", SUM(CASE WHEN %s BETWEEN -1000000 AND 1000000 THEN %s ELSE 0 END) OVER (",
                  val_expr, val_expr);
        if (use_part) sb_printf(sb, "PARTITION BY %s ", t->cols[p_col].name);
        sb_printf(sb, "ORDER BY %s %s, %s ASC %s)", t->cols[o_col].name, o_dir, t->cols[0].name, frame);

        sb_append(sb, ", COUNT(*) OVER (");
        if (use_part) sb_printf(sb, "PARTITION BY %s ", t->cols[p_col].name);
        sb_printf(sb, "ORDER BY %s %s, %s ASC %s)", t->cols[o_col].name, o_dir, t->cols[0].name, frame);

        sb_printf(sb, ", COUNT(%s) OVER (", t->cols[v_col].name);
        if (use_part) sb_printf(sb, "PARTITION BY %s ", t->cols[p_col].name);
        sb_printf(sb, "ORDER BY %s %s, %s ASC %s)", t->cols[o_col].name, o_dir, t->cols[0].name, frame);

        sb_printf(sb, ", AVG(CASE WHEN %s BETWEEN -1000000 AND 1000000 THEN %s ELSE NULL END) OVER (",
                  val_expr, val_expr);
        if (use_part) sb_printf(sb, "PARTITION BY %s ", t->cols[p_col].name);
        sb_printf(sb, "ORDER BY %s %s, %s ASC %s)", t->cols[o_col].name, o_dir, t->cols[0].name, frame);

        if (mm_nocase) {
            sb_printf(sb, ", LOWER(MIN(%s) OVER (", mm_col);
        } else {
            sb_printf(sb, ", MIN(%s) OVER (", mm_col);
        }
        if (use_part) sb_printf(sb, "PARTITION BY %s ", t->cols[p_col].name);
        sb_printf(sb, "ORDER BY %s %s, %s ASC %s)%s", t->cols[o_col].name, o_dir, t->cols[0].name, frame,
                  mm_nocase ? ")" : "");

        if (mm_nocase) {
            sb_printf(sb, ", LOWER(MAX(%s) OVER (", mm_col);
        } else {
            sb_printf(sb, ", MAX(%s) OVER (", mm_col);
        }
        if (use_part) sb_printf(sb, "PARTITION BY %s ", t->cols[p_col].name);
        sb_printf(sb, "ORDER BY %s %s, %s ASC %s)%s", t->cols[o_col].name, o_dir, t->cols[0].name, frame,
                  mm_nocase ? ")" : "");

        sb_printf(sb, ", FIRST_VALUE(%s) OVER (", t->cols[1].name);
        if (use_part) sb_printf(sb, "PARTITION BY %s ", t->cols[p_col].name);
        sb_printf(sb, "ORDER BY %s %s, %s ASC %s)", t->cols[o_col].name, o_dir, t->cols[0].name, frame);

        sb_printf(sb, " FROM %s ORDER BY %s ASC", t->name, t->cols[0].name);
    } else if (sub == 2) {
        /* Default peer-group RANGE frame (no ROWS clause), whole partition OVER(PARTITION BY), and whole table OVER() */
        sb_printf(sb, "SELECT %s", t->cols[0].name);
        sb_printf(sb, ", SUM(CASE WHEN %s BETWEEN -1000000 AND 1000000 THEN %s ELSE 0 END) OVER (PARTITION BY %s ORDER BY %s %s)",
                  t->cols[1].name, t->cols[1].name, t->cols[p_col].name, t->cols[o_col].name, o_dir);
        sb_printf(sb, ", COUNT(*) OVER (PARTITION BY %s ORDER BY %s %s)",
                  t->cols[p_col].name, t->cols[o_col].name, o_dir);
        sb_printf(sb, ", COUNT(*) OVER (PARTITION BY %s)", t->cols[p_col].name);
        sb_append(sb, ", COUNT(*) OVER ()");
        sb_printf(sb, ", AVG(CASE WHEN %s BETWEEN -1000000 AND 1000000 THEN %s ELSE NULL END) OVER (PARTITION BY %s)",
                  t->cols[1].name, t->cols[1].name, t->cols[p_col].name);
        sb_printf(sb, " FROM %s ORDER BY %s ASC", t->name, t->cols[0].name);
    } else if (sub == 3) {
        /* Multiple distinct OVER specs + expressions over window functions */
        int p2 = 1 + (p_col % (t->ncols - 1));
        sb_printf(sb, "SELECT %s", t->cols[0].name);
        sb_printf(sb, ", ROW_NUMBER() OVER (PARTITION BY %s ORDER BY %s ASC, %s ASC)",
                  t->cols[p_col].name, t->cols[1].name, t->cols[0].name);
        sb_printf(sb, ", ROW_NUMBER() OVER (PARTITION BY %s ORDER BY %s DESC, %s DESC)",
                  t->cols[p2].name, t->cols[2].name, t->cols[0].name);
        sb_printf(sb, ", COALESCE(LAG(%s, 1) OVER (ORDER BY %s ASC), 0) + COALESCE(LEAD(%s, 1) OVER (ORDER BY %s ASC), 0)",
                  t->cols[1].name, t->cols[0].name, t->cols[1].name, t->cols[0].name);
        sb_printf(sb, " FROM %s ORDER BY %s ASC", t->name, t->cols[0].name);
    } else if (sub == 4) {
        /* Window functions combined with GROUP BY */
        sb_append(sb, "SELECT ");
        emit_det_col(sb, NULL, &t->cols[p_col]);
        sb_append(sb, ", COUNT(*), RANK() OVER (ORDER BY COUNT(*) DESC)");
        sb_append(sb, ", DENSE_RANK() OVER (ORDER BY COUNT(*) ASC)");
        sb_append(sb, ", SUM(COUNT(*)) OVER (ORDER BY ");
        emit_det_col(sb, NULL, &t->cols[p_col]);
        sb_append(sb, " ASC ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW)");
        sb_printf(sb, " FROM %s GROUP BY %s ORDER BY 1 ASC", t->name, t->cols[p_col].name);
    } else {
        /* WHERE (including occasional empty 0-row input) + Window + ORDER BY + LIMIT/OFFSET */
        sb_printf(sb, "SELECT %s, ROW_NUMBER() OVER (ORDER BY %s %s, %s ASC), "
                      "LAG(%s, 2, -1) OVER (ORDER BY %s %s, %s ASC), "
                      "COUNT(*) OVER (ORDER BY %s %s, %s ASC %s) FROM %s WHERE ",
                  t->cols[0].name,
                  t->cols[o_col].name, o_dir, t->cols[0].name,
                  t->cols[1].name, t->cols[o_col].name, o_dir, t->cols[0].name,
                  t->cols[o_col].name, o_dir, t->cols[0].name, frame,
                  t->name);
        if (rng_prob(r, 1, 5)) sb_append(sb, "0");
        else emit_where_pred(r, sb, t, NULL, 1);
        sb_printf(sb, " ORDER BY %s ASC LIMIT %d OFFSET %d",
                  t->cols[0].name, rng_int(r, 0, 20), rng_int(r, 0, 5));
    }
}

/* --- Family 8: CHECK_FK_TRIGGERS --- */
static bool verify_cft_tables(sqlite3 *mvcc_db, SysSqlite *sys, sys_sqlite3 *sys_db,
                              int round, DiffStats *stats, const Config *cfg,
                              const char *last_sql, const char *log) {
    static const char *const checks[] = {
        "SELECT id, code, val FROM parent ORDER BY id ASC",
        "SELECT id, pid, qty FROM child_cas ORDER BY id ASC",
        "SELECT id, pid, note FROM child_null ORDER BY id ASC",
        "SELECT id, pid, tag FROM child_res ORDER BY id ASC",
        "SELECT ev, old_id, new_id, old_val, new_val FROM audit"
    };
    static const char *const labels[] = {
        "state_parent", "state_child_cas", "state_child_null", "state_child_res", "state_audit"
    };
    for (int i = 0; i < 5; i++) {
        bool ordered = (i < 4); /* audit compared as multiset so trigger scan order is irrelevant */
        QueryResult rm, rs;
        run_mvcc_query(mvcc_db, checks[i], &rm);
        run_sys_query(sys, sys_db, checks[i], &rs);
        size_t drow = 0;
        CmpKind ck = compare_results(&rm, &rs, ordered, 0, &drow);
        if (ck != CMP_MATCH) {
            record_feature_result(stats, cfg, round, FAM_CHECK_FK_TRIGGERS, labels[i],
                                  last_sql, log, &rm, &rs, ck, drow);
            qr_free(&rm);
            qr_free(&rs);
            return false;
        }
        qr_free(&rm);
        qr_free(&rs);
    }
    return true;
}

static void run_diff_check_fk_triggers(Rng *r, SysSqlite *sys, int round,
                                       DiffStats *stats, const Config *cfg) {
    sqlite3 *mvcc_db = NULL;
    sys_sqlite3 *sys_db = NULL;
    char wr_obj_uri[256] = {0};
    if (cfg->object_store) {
        snprintf(wr_obj_uri, sizeof(wr_obj_uri), "mem://fuzz_wr_%016" PRIx64 "_%d/db", cfg->seed, round);
        if (sqlite3_open_v2(wr_obj_uri, &mvcc_db,
                            SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL) != SQLITE_OK || !mvcc_db) abort();
    } else {
        if (sqlite3_open(":memory:", &mvcc_db) != SQLITE_OK || !mvcc_db) abort();
    }
    if (sys->open(":memory:", &sys_db) != SQLITE_OK || !sys_db) abort();

    StrBuf sql, log;
    sb_init(&sql);
    sb_init(&log);

    bool ok = true;
    ok &= exec_both_setup(mvcc_db, sys, sys_db, "PRAGMA foreign_keys = ON", &log);
    ok &= exec_both_setup(mvcc_db, sys, sys_db,
        "CREATE TABLE parent ("
        "id INTEGER PRIMARY KEY, "
        "code TEXT UNIQUE NOT NULL CHECK (LENGTH(code) > 0), "
        "val INTEGER CHECK (val >= -100 AND val <= 1000))", &log);
    ok &= exec_both_setup(mvcc_db, sys, sys_db,
        "CREATE TABLE child_cas ("
        "id INTEGER PRIMARY KEY, "
        "pid INTEGER REFERENCES parent(id) ON DELETE CASCADE ON UPDATE CASCADE, "
        "qty INTEGER CHECK (qty > 0))", &log);
    ok &= exec_both_setup(mvcc_db, sys, sys_db,
        "CREATE TABLE child_null ("
        "id INTEGER PRIMARY KEY, "
        "pid INTEGER REFERENCES parent(id) ON DELETE SET NULL ON UPDATE SET NULL, "
        "note TEXT CHECK (note IS NULL OR LENGTH(note) <= 12))", &log);
    ok &= exec_both_setup(mvcc_db, sys, sys_db,
        "CREATE TABLE child_res ("
        "id INTEGER PRIMARY KEY, "
        "pid INTEGER REFERENCES parent(id) ON DELETE RESTRICT, "
        "tag TEXT)", &log);
    ok &= exec_both_setup(mvcc_db, sys, sys_db,
        "CREATE TABLE audit ("
        "seq INTEGER PRIMARY KEY, ev TEXT, old_id INTEGER, new_id INTEGER, old_val INTEGER, new_val INTEGER)", &log);

    /* Triggers using NEW.* and OLD.* */
    ok &= exec_both_setup(mvcc_db, sys, sys_db,
        "CREATE TRIGGER trg_p_ins AFTER INSERT ON parent "
        "BEGIN INSERT INTO audit(ev, old_id, new_id, old_val, new_val) "
        "VALUES ('P_INS', NULL, NEW.id, NULL, NEW.val); END", &log);
    ok &= exec_both_setup(mvcc_db, sys, sys_db,
        "CREATE TRIGGER trg_p_upd AFTER UPDATE ON parent "
        "BEGIN INSERT INTO audit(ev, old_id, new_id, old_val, new_val) "
        "VALUES ('P_UPD', OLD.id, NEW.id, OLD.val, NEW.val); END", &log);
    ok &= exec_both_setup(mvcc_db, sys, sys_db,
        "CREATE TRIGGER trg_p_bdel BEFORE DELETE ON parent "
        "BEGIN INSERT INTO audit(ev, old_id, new_id, old_val, new_val) "
        "VALUES ('P_BDEL', OLD.id, NULL, OLD.val, NULL); END", &log);

    if (rng_prob(r, 1, 2)) {
        ok &= exec_both_setup(mvcc_db, sys, sys_db,
            "CREATE TRIGGER trg_p_abort BEFORE UPDATE ON parent WHEN NEW.val = 777 "
            "BEGIN SELECT RAISE(ABORT, 'lucky777'); END", &log);
        ok &= exec_both_setup(mvcc_db, sys, sys_db,
            "CREATE TRIGGER trg_p_ignore BEFORE DELETE ON parent WHEN OLD.val = 888 "
            "BEGIN SELECT RAISE(IGNORE); END", &log);
    }
    if (rng_prob(r, 1, 2)) {
        ok &= exec_both_setup(mvcc_db, sys, sys_db,
            "CREATE TRIGGER trg_c_ins AFTER INSERT ON child_cas "
            "BEGIN INSERT INTO audit(ev, old_id, new_id, old_val, new_val) "
            "VALUES ('C_INS', NULL, NEW.id, NULL, NEW.pid); END", &log);
        ok &= exec_both_setup(mvcc_db, sys, sys_db,
            "CREATE TRIGGER trg_c_bdel BEFORE DELETE ON child_cas "
            "BEGIN INSERT INTO audit(ev, old_id, new_id, old_val, new_val) "
            "VALUES ('C_BDEL', OLD.id, NULL, OLD.pid, NULL); END", &log);
    }

    /* Seed initial valid parents (1..6) and children */
    int next_pid = 1;
    int next_cid = 1;
    for (int i = 0; i < 6 && ok; i++) {
        int id = next_pid++;
        int v = (i == 5) ? 888 : rng_int(r, -20, 200);
        sb_reset(&sql);
        sb_printf(&sql, "INSERT INTO parent VALUES (%d, 'p%d', %d)", id, id, v);
        ok &= exec_both_setup(mvcc_db, sys, sys_db, sql.data, &log);
    }
    for (int i = 1; i <= 5 && ok; i++) {
        sb_reset(&sql);
        sb_printf(&sql, "INSERT INTO child_cas VALUES (%d, %d, %d)", next_cid++, i, rng_int(r, 1, 50));
        ok &= exec_both_setup(mvcc_db, sys, sys_db, sql.data, &log);
        sb_reset(&sql);
        sb_printf(&sql, "INSERT INTO child_null VALUES (%d, %d, 'n%d')", next_cid++, i, i);
        ok &= exec_both_setup(mvcc_db, sys, sys_db, sql.data, &log);
    }
    /* Restrict child references parent 1 and 2 */
    if (ok) {
        sb_reset(&sql);
        sb_printf(&sql, "INSERT INTO child_res VALUES (%d, 1, 'lock1'), (%d, 2, 'lock2')", next_cid, next_cid + 1);
        next_cid += 2;
        ok &= exec_both_setup(mvcc_db, sys, sys_db, sql.data, &log);
    }

    if (!ok) {
        QueryResult rm, rs;
        qr_init(&rm); qr_init(&rs);
        record_feature_result(stats, cfg, round, FAM_CHECK_FK_TRIGGERS, "setup_failed",
                              sql.data, log.data, &rm, &rs, CMP_MVCC_ERR_SYS_OK, 0);
        sb_free(&sql); sb_free(&log);
        sqlite3_close(mvcc_db); sys->close(sys_db);
        return;
    }

    int n_ops = 16;
    for (int op = 0; op < n_ops; op++) {
        sb_reset(&sql);
        int kind = (op < 10) ? op : (int)rng_u64(r, 11);

        if (kind == 0) {
            /* Valid or CHECK-violating INSERT into parent (including NULL val, empty code, out-of-range val) */
            int id = next_pid++;
            int sub = (int)rng_u64(r, 4);
            if (sub == 0) sb_printf(&sql, "INSERT INTO parent VALUES (%d, 'p%d', %d)", id, id, rng_int(r, -50, 500));
            else if (sub == 1) sb_printf(&sql, "INSERT INTO parent VALUES (%d, '', 10)", id); /* CHECK fail */
            else if (sub == 2) sb_printf(&sql, "INSERT INTO parent VALUES (%d, 'p%d', %d)", id, id, rng_prob(r, 1, 2) ? -500 : 5000); /* CHECK fail */
            else sb_printf(&sql, "INSERT INTO parent VALUES (%d, 'p%d', NULL)", id, id); /* NULL passes CHECK! */
        } else if (kind == 1) {
            /* INSERT into child_cas: valid, FK violation, CHECK violation, or NULL pid/qty */
            int cid = next_cid++;
            int sub = (int)rng_u64(r, 5);
            if (sub == 0) sb_printf(&sql, "INSERT INTO child_cas VALUES (%d, %d, %d)", cid, rng_int(r, 1, next_pid - 1), rng_int(r, 1, 20));
            else if (sub == 1) sb_printf(&sql, "INSERT INTO child_cas VALUES (%d, 9999, 5)", cid); /* FK fail */
            else if (sub == 2) sb_printf(&sql, "INSERT INTO child_cas VALUES (%d, %d, 0)", cid, rng_int(r, 1, next_pid - 1)); /* CHECK fail */
            else if (sub == 3) sb_printf(&sql, "INSERT INTO child_cas VALUES (%d, NULL, 5)", cid); /* NULL FK OK */
            else sb_printf(&sql, "INSERT INTO child_cas VALUES (%d, %d, NULL)", cid, rng_int(r, 1, next_pid - 1)); /* NULL CHECK OK */
        } else if (kind == 2) {
            /* INSERT into child_null: valid, FK fail, CHECK note too long, or NULL */
            int cid = next_cid++;
            int sub = (int)rng_u64(r, 4);
            if (sub == 0) sb_printf(&sql, "INSERT INTO child_null VALUES (%d, %d, 'short')", cid, rng_int(r, 1, next_pid - 1));
            else if (sub == 1) sb_printf(&sql, "INSERT INTO child_null VALUES (%d, 8888, 'badfk')", cid);
            else if (sub == 2) sb_printf(&sql, "INSERT INTO child_null VALUES (%d, %d, 'this_note_is_way_too_long')", cid, rng_int(r, 1, next_pid - 1));
            else sb_printf(&sql, "INSERT INTO child_null VALUES (%d, NULL, NULL)", cid);
        } else if (kind == 3) {
            /* UPDATE parent val (valid, CHECK fail, or 777 trigger RAISE(ABORT)) */
            int sub = (int)rng_u64(r, 4);
            int target = rng_int(r, 1, next_pid - 1);
            if (sub == 0) sb_printf(&sql, "UPDATE parent SET val = COALESCE(val, 0) + %d WHERE id = %d", rng_int(r, -10, 50), target);
            else if (sub == 1) sb_printf(&sql, "UPDATE parent SET val = 2000 WHERE id = %d", target); /* CHECK fail */
            else if (sub == 2) sb_printf(&sql, "UPDATE parent SET val = 777 WHERE id = %d", target); /* Trigger ABORT */
            else sb_printf(&sql, "UPDATE parent SET val = COALESCE(val, 0) + 1 WHERE val < 300"); /* Multi-row update */
        } else if (kind == 4) {
            /* UPDATE parent.id -> tests ON UPDATE CASCADE + ON UPDATE SET NULL + RESTRICT! */
            int old_id = rng_int(r, 1, next_pid - 1);
            int new_id = next_pid++;
            sb_printf(&sql, "UPDATE parent SET id = %d WHERE id = %d", new_id, old_id);
        } else if (kind == 5) {
            /* DELETE parent 1 or 2 (referenced by child_res -> ON DELETE RESTRICT + audit rollback!) */
            sb_printf(&sql, "DELETE FROM parent WHERE id = %d", rng_prob(r, 1, 2) ? 1 : 2);
        } else if (kind == 6) {
            /* DELETE parent 3..6 (CASCADE on child_cas, SET NULL on child_null, or RAISE(IGNORE) on val=888!) */
            sb_printf(&sql, "DELETE FROM parent WHERE id = %d", rng_int(r, 3, next_pid - 1));
        } else if (kind == 7) {
            /* DELETE from child_res, then try deleting that parent next time */
            sb_printf(&sql, "DELETE FROM child_res WHERE pid = %d", rng_prob(r, 1, 2) ? 1 : 2);
        } else if (kind == 8) {
            /* UPDATE child_cas.pid to invalid FK or valid parent */
            int target_pid = rng_prob(r, 1, 2) ? 9999 : rng_int(r, 1, next_pid - 1);
            sb_printf(&sql, "UPDATE child_cas SET pid = %d WHERE id = (SELECT MIN(id) FROM child_cas)", target_pid);
        } else if (kind == 9) {
            /* UPDATE child_cas.qty to invalid CHECK */
            sb_append(&sql, "UPDATE child_cas SET qty = -5 WHERE id = (SELECT MIN(id) FROM child_cas)");
        } else {
            /* Transactional rollback of parent/child/audit changes */
            int new_id = next_pid++;
            bool inner_ok = exec_both_setup(mvcc_db, sys, sys_db, "BEGIN", &log);
            sb_printf(&sql, "INSERT INTO parent VALUES (%d, 'rb_%d', 42)", new_id, op);
            if (inner_ok) inner_ok = exec_both_setup(mvcc_db, sys, sys_db, sql.data, &log);
            sb_reset(&sql);
            sb_printf(&sql, "INSERT INTO child_cas VALUES (%d, %d, 7)", next_cid++, new_id);
            if (inner_ok) inner_ok = exec_both_setup(mvcc_db, sys, sys_db, sql.data, &log);
            sb_reset(&sql);
            sb_append(&sql, "ROLLBACK");
        }

        ctx_set("diff_cft", cfg->seed, round, op, FAM_CHECK_FK_TRIGGERS, sql.data, (int)sql.len);
        sb_append(&log, sql.data);
        sb_append(&log, ";\n");

        QueryResult rm, rs;
        run_mvcc_query(mvcc_db, sql.data, &rm);
        run_sys_query(sys, sys_db, sql.data, &rs);

        size_t drow = 0;
        CmpKind ck = compare_results(&rm, &rs, false, 0, &drow);
        if (ck == CMP_MATCH && rm.rc != SQLITE_OK && rm.is_constraint != rs.is_constraint) {
            ck = CMP_VALUE_MISMATCH;
        }
        if (ck != CMP_MATCH) {
            record_feature_result(stats, cfg, round, FAM_CHECK_FK_TRIGGERS, "op_rc",
                                  sql.data, log.data, &rm, &rs, ck, drow);
            qr_free(&rm);
            qr_free(&rs);
            break;
        }
        qr_free(&rm);
        qr_free(&rs);

        if (!verify_cft_tables(mvcc_db, sys, sys_db, round, stats, cfg, sql.data, log.data)) {
            break;
        }
        /* Record clean match for this op */
        record_feature_result(stats, cfg, round, FAM_CHECK_FK_TRIGGERS, "ok",
                              sql.data, "", NULL, NULL, CMP_MATCH, 0);
    }

    sb_free(&sql);
    sb_free(&log);
    sqlite3_close(mvcc_db);
    sys->close(sys_db);
}

/* --- Family 9: TX_DDL --- */
static bool tx_ddl_exec_seq(sqlite3 *mvcc_db, SysSqlite *sys, sys_sqlite3 *sys_db,
                            const char *const *stmts, int nstmts,
                            const char *const *verify_tbls, int nverify,
                            const char *absent_tbl,
                            const char *label, int round, DiffStats *stats, const Config *cfg) {
    StrBuf log, q;
    sb_init(&log);
    sb_init(&q);

    for (int i = 0; i < nstmts; i++) {
        sb_append(&log, stmts[i]);
        sb_append(&log, ";\n");
        ctx_set("diff_tx_ddl", cfg->seed, round, i, FAM_TX_DDL, stmts[i], (int)strlen(stmts[i]));
        QueryResult rm, rs;
        run_mvcc_query(mvcc_db, stmts[i], &rm);
        run_sys_query(sys, sys_db, stmts[i], &rs);
        size_t drow = 0;
        CmpKind ck = compare_results(&rm, &rs, true, 0, &drow);
        if (ck != CMP_MATCH) {
            record_feature_result(stats, cfg, round, FAM_TX_DDL, label,
                                  stmts[i], log.data, &rm, &rs, ck, drow);
            qr_free(&rm); qr_free(&rs);
            sb_free(&log); sb_free(&q);
            return false;
        }
        qr_free(&rm); qr_free(&rs);
    }

    /* 1. Compare sqlite_master objects (tables, indexes, triggers) */
    const char *sm_sql =
        "SELECT type, name FROM sqlite_master "
        "WHERE type IN ('table', 'index', 'trigger') AND name NOT LIKE 'sqlite_%' "
        "ORDER BY type ASC, name ASC";
    QueryResult rm, rs;
    run_mvcc_query(mvcc_db, sm_sql, &rm);
    run_sys_query(sys, sys_db, sm_sql, &rs);
    size_t drow = 0;
    CmpKind ck = compare_results(&rm, &rs, true, 0, &drow);
    if (ck != CMP_MATCH) {
        record_feature_result(stats, cfg, round, FAM_TX_DDL, label,
                              sm_sql, log.data, &rm, &rs, ck, drow);
        qr_free(&rm); qr_free(&rs);
        sb_free(&log); sb_free(&q);
        return false;
    }
    qr_free(&rm); qr_free(&rs);

    /* 2. Verify absent table really does not exist (SELECT fails on both!) */
    if (absent_tbl) {
        sb_reset(&q);
        sb_printf(&q, "SELECT * FROM %s", absent_tbl);
        run_mvcc_query(mvcc_db, q.data, &rm);
        run_sys_query(sys, sys_db, q.data, &rs);
        ck = compare_results(&rm, &rs, true, 0, &drow);
        if (ck != CMP_MATCH || rm.rc == SQLITE_OK) {
            record_feature_result(stats, cfg, round, FAM_TX_DDL, label,
                                  q.data, log.data, &rm, &rs,
                                  ck != CMP_MATCH ? ck : CMP_MVCC_OK_SYS_ERR, drow);
            qr_free(&rm); qr_free(&rs);
            sb_free(&log); sb_free(&q);
            return false;
        }
        qr_free(&rm); qr_free(&rs);
    }

    /* 3. Verify surviving tables have exact matching contents */
    for (int t = 0; t < nverify; t++) {
        sb_reset(&q);
        sb_printf(&q, "SELECT * FROM %s ORDER BY 1 ASC", verify_tbls[t]);
        run_mvcc_query(mvcc_db, q.data, &rm);
        run_sys_query(sys, sys_db, q.data, &rs);
        ck = compare_results(&rm, &rs, true, 0, &drow);
        if (ck != CMP_MATCH) {
            record_feature_result(stats, cfg, round, FAM_TX_DDL, label,
                                  q.data, log.data, &rm, &rs, ck, drow);
            qr_free(&rm); qr_free(&rs);
            sb_free(&log); sb_free(&q);
            return false;
        }
        qr_free(&rm); qr_free(&rs);
    }

    record_feature_result(stats, cfg, round, FAM_TX_DDL, label, "", "", NULL, NULL, CMP_MATCH, 0);
    sb_free(&log);
    sb_free(&q);
    return true;
}

static void run_diff_tx_ddl(Rng *r, SysSqlite *sys, int round,
                            DiffStats *stats, const Config *cfg) {
    /* Run 6 randomized transactional DDL scenarios on fresh paired DBs */
    for (int sc = 0; sc < 6; sc++) {
        sqlite3 *mvcc_db = NULL;
        sys_sqlite3 *sys_db = NULL;
        if (sqlite3_open(":memory:", &mvcc_db) != SQLITE_OK || !mvcc_db) abort();
        if (sys->open(":memory:", &sys_db) != SQLITE_OK || !sys_db) abort();

        int v1 = rng_int(r, 1, 50);
        int v2 = rng_int(r, 51, 100);
        char s_ins1[128], s_ins2[128], s_ins3[128];
        snprintf(s_ins1, sizeof(s_ins1), "INSERT INTO d1 VALUES (1, %d, 'a'), (2, %d, 'b')", v1, v2);
        snprintf(s_ins2, sizeof(s_ins2), "INSERT INTO d1 VALUES (3, %d, 'c')", v1 + v2);
        snprintf(s_ins3, sizeof(s_ins3), "INSERT INTO d2 VALUES (10, %d)", v1 * 2);

        if (sc == 0) {
            /* BEGIN; CREATE TABLE; INSERT; CREATE INDEX; ROLLBACK -> absent! */
            const char *stmts[] = {
                "BEGIN",
                "CREATE TABLE d1 (id INTEGER PRIMARY KEY, x INTEGER, y TEXT)",
                s_ins1,
                "CREATE INDEX idx_d1_x ON d1(x)",
                "ROLLBACK"
            };
            tx_ddl_exec_seq(mvcc_db, sys, sys_db, stmts, 5, NULL, 0, "d1",
                            "begin_create_idx_rollback", round, stats, cfg);
        } else if (sc == 1) {
            /* BEGIN; CREATE TABLE; INSERT; SAVEPOINT sp1; DROP TABLE; ROLLBACK TO sp1; RELEASE sp1; COMMIT */
            const char *stmts[] = {
                "BEGIN",
                "CREATE TABLE d1 (id INTEGER PRIMARY KEY, x INTEGER, y TEXT)",
                s_ins1,
                "CREATE INDEX idx_d1_x ON d1(x)",
                "SAVEPOINT sp1",
                "DROP TABLE d1",
                "ROLLBACK TO sp1",
                "RELEASE sp1",
                "COMMIT"
            };
            const char *vt[] = {"d1"};
            tx_ddl_exec_seq(mvcc_db, sys, sys_db, stmts, 9, vt, 1, NULL,
                            "sp_drop_rollback_to_commit", round, stats, cfg);
        } else if (sc == 2) {
            /* Pre-committed table + index, then BEGIN; DROP TABLE; ROLLBACK (or SAVEPOINT rollback) */
            bool use_sp = rng_prob(r, 1, 2);
            const char *vt[] = {"d1"};
            if (!use_sp) {
                const char *stmts[] = {
                    "CREATE TABLE d1 (id INTEGER PRIMARY KEY, x INTEGER, y TEXT)",
                    "CREATE INDEX idx_d1_x ON d1(x)",
                    s_ins1,
                    "BEGIN",
                    "DROP TABLE d1",
                    "CREATE TABLE d2 (id INTEGER PRIMARY KEY, z INT)",
                    s_ins3,
                    "ROLLBACK"
                };
                tx_ddl_exec_seq(mvcc_db, sys, sys_db, stmts, 8, vt, 1, "d2",
                                "drop_existing_rollback", round, stats, cfg);
            } else {
                const char *stmts[] = {
                    "CREATE TABLE d1 (id INTEGER PRIMARY KEY, x INTEGER, y TEXT)",
                    "CREATE INDEX idx_d1_x ON d1(x)",
                    s_ins1,
                    "BEGIN",
                    "SAVEPOINT sp1",
                    "DROP TABLE d1",
                    "ROLLBACK TO sp1",
                    "RELEASE sp1",
                    s_ins2,
                    "COMMIT"
                };
                tx_ddl_exec_seq(mvcc_db, sys, sys_db, stmts, 10, vt, 1, NULL,
                                "drop_existing_sp_restore", round, stats, cfg);
            }
        } else if (sc == 3) {
            /* Nested savepoints s1 -> s2 with CREATE/DROP/INDEX + partial/full rollback */
            bool rb_s1 = rng_prob(r, 1, 2);
            if (rb_s1) {
                const char *stmts[] = {
                    "BEGIN",
                    "CREATE TABLE d1 (id INTEGER PRIMARY KEY, x INTEGER, y TEXT)",
                    s_ins1,
                    "SAVEPOINT s1",
                    "CREATE TABLE d2 (id INTEGER PRIMARY KEY, z INTEGER)",
                    s_ins3,
                    "SAVEPOINT s2",
                    "DROP TABLE d1",
                    "CREATE INDEX idx_d2_z ON d2(z)",
                    "ROLLBACK TO s2",
                    "RELEASE s2",
                    "ROLLBACK TO s1",
                    "RELEASE s1",
                    "COMMIT"
                };
                const char *vt[] = {"d1"};
                tx_ddl_exec_seq(mvcc_db, sys, sys_db, stmts, 14, vt, 1, "d2",
                                "nested_sp_rb_s2_and_s1", round, stats, cfg);
            } else {
                const char *stmts[] = {
                    "BEGIN",
                    "CREATE TABLE d1 (id INTEGER PRIMARY KEY, x INTEGER, y TEXT)",
                    s_ins1,
                    "SAVEPOINT s1",
                    "CREATE TABLE d2 (id INTEGER PRIMARY KEY, z INTEGER)",
                    s_ins3,
                    "SAVEPOINT s2",
                    "DROP TABLE d1",
                    "ROLLBACK TO s2",
                    "RELEASE s2",
                    s_ins2,
                    "RELEASE s1",
                    "COMMIT"
                };
                const char *vt[] = {"d1", "d2"};
                tx_ddl_exec_seq(mvcc_db, sys, sys_db, stmts, 13, vt, 2, NULL,
                                "nested_sp_rb_s2_commit_both", round, stats, cfg);
            }
        } else if (sc == 4) {
            /* CREATE INDEX / DROP INDEX / ALTER TABLE ADD COLUMN inside tx & savepoint */
            bool do_commit = rng_prob(r, 1, 2);
            const char *vt[] = {"d1"};
            if (do_commit) {
                const char *stmts[] = {
                    "CREATE TABLE d1 (id INTEGER PRIMARY KEY, x INTEGER, y TEXT)",
                    "CREATE INDEX idx_d1_x ON d1(x)",
                    s_ins1,
                    "BEGIN",
                    "SAVEPOINT sp_alt",
                    "DROP INDEX idx_d1_x",
                    "ALTER TABLE d1 ADD COLUMN w TEXT DEFAULT 'defw'",
                    "ROLLBACK TO sp_alt",
                    "RELEASE sp_alt",
                    s_ins2,
                    "COMMIT"
                };
                tx_ddl_exec_seq(mvcc_db, sys, sys_db, stmts, 11, vt, 1, NULL,
                                "sp_drop_idx_alter_rollback", round, stats, cfg);
            } else {
                const char *stmts[] = {
                    "CREATE TABLE d1 (id INTEGER PRIMARY KEY, x INTEGER, y TEXT)",
                    s_ins1,
                    "BEGIN",
                    "ALTER TABLE d1 ADD COLUMN w INTEGER DEFAULT 9",
                    "CREATE INDEX idx_d1_w ON d1(w)",
                    "ROLLBACK"
                };
                tx_ddl_exec_seq(mvcc_db, sys, sys_db, stmts, 6, vt, 1, NULL,
                                "alter_add_col_rollback", round, stats, cfg);
            }
        } else {
            /* Transactional CREATE TRIGGER / DROP TRIGGER + post-tx INSERT verification */
            bool keep_trg = rng_prob(r, 1, 2);
            const char *vt[] = {"d1", "tlog"};
            if (!keep_trg) {
                const char *stmts[] = {
                    "CREATE TABLE d1 (id INTEGER PRIMARY KEY, x INTEGER, y TEXT)",
                    "CREATE TABLE tlog (id INTEGER PRIMARY KEY, val INTEGER)",
                    "BEGIN",
                    "CREATE TRIGGER trg_d1 AFTER INSERT ON d1 BEGIN INSERT INTO tlog(val) VALUES (NEW.x); END",
                    s_ins1,
                    "ROLLBACK",
                    s_ins2 /* trigger must NOT fire after rollback! */
                };
                tx_ddl_exec_seq(mvcc_db, sys, sys_db, stmts, 7, vt, 2, NULL,
                                "tx_trigger_create_rollback", round, stats, cfg);
            } else {
                const char *stmts[] = {
                    "CREATE TABLE d1 (id INTEGER PRIMARY KEY, x INTEGER, y TEXT)",
                    "CREATE TABLE tlog (id INTEGER PRIMARY KEY, val INTEGER)",
                    "CREATE TRIGGER trg_d1 AFTER INSERT ON d1 BEGIN INSERT INTO tlog(val) VALUES (NEW.x); END",
                    "BEGIN",
                    "SAVEPOINT sp_t",
                    "DROP TRIGGER trg_d1",
                    "ROLLBACK TO sp_t",
                    "RELEASE sp_t",
                    "COMMIT",
                    s_ins1 /* restored trigger MUST fire! */
                };
                tx_ddl_exec_seq(mvcc_db, sys, sys_db, stmts, 10, vt, 2, NULL,
                                "tx_trigger_drop_sp_restore", round, stats, cfg);
            }
        }

        sqlite3_close(mvcc_db);
        sys->close(sys_db);
    }
}

/* --- Family 10: SQL_EXT_JSON_DT_PRINTF --- */
static void emit_rand_json_doc(Rng *r, StrBuf *sb) {
    int kind = (int)rng_u64(r, 6);
    if (kind <= 2) {
        /* Rich nested object */
        static const char *const strs[] = {"\"hi\"", "\"a\\\"b\"", "\"\"", "\"xyz\"", "\"123\""};
        static const char *const bvals[] = {"true", "false", "null", "0", "-7", "3.5"};
        sb_printf(sb, "{\"a\":%d,\"b\":%s,\"c\":%s,\"arr\":[%d,%s,%s],\"nested\":{\"x\":%d,\"y\":%s}}",
                  rng_int(r, -20, 100),
                  strs[rng_u64(r, 5)],
                  bvals[rng_u64(r, 6)],
                  rng_int(r, 0, 10),
                  strs[rng_u64(r, 5)],
                  bvals[rng_u64(r, 6)],
                  rng_int(r, -5, 50),
                  bvals[rng_u64(r, 6)]);
    } else if (kind == 3) {
        /* Top-level array */
        sb_printf(sb, "[%d, \"%s\", %s, {\"k\":%d}, [1, 2]]",
                  rng_int(r, -10, 10),
                  rng_prob(r, 1, 2) ? "elem" : "e2",
                  rng_prob(r, 1, 2) ? "true" : "null",
                  rng_int(r, 1, 9));
    } else if (kind == 4) {
        /* Empty or primitive JSON */
        static const char *const prims[] = {"{}", "[]", "null", "true", "false", "42", "-3.25", "\"hello\""};
        sb_append(sb, prims[rng_u64(r, sizeof(prims) / sizeof(prims[0]))]);
    } else {
        /* Whitespace-padded JSON */
        sb_printf(sb, "  { \"a\" : %d , \"nested\" : { \"x\" : %d } }  ",
                  rng_int(r, 0, 20), rng_int(r, 0, 20));
    }
}

static void emit_sql_quoted(StrBuf *sb, const char *s) {
    sb_append_ch(sb, '\'');
    for (const char *p = s; *p; p++) {
        if (*p == '\'') sb_append(sb, "''");
        else sb_append_ch(sb, *p);
    }
    sb_append_ch(sb, '\'');
}

static void gen_query_sql_ext(Rng *r, const Schema *sc, int idx, StrBuf *sb, QueryMeta *meta) {
    meta->family = FAM_SQL_EXT;
    meta->ordered = true;
    meta->order_key_cols = 0;

    int sub_area = idx % 3; /* 0 = Date/Time, 1 = JSON1, 2 = printf/format */
    if (sub_area == 0) {
        /* Deterministic Date/Time (NEVER 'now', 'localtime', or 'utc'!) */
        static const char *const ts_pool[] = {
            "'2024-02-29 23:59:59'",
            "'2023-02-28 12:30:45.123'",
            "'2000-01-01 00:00:00'",
            "'1970-01-01 00:00:00'",
            "'1969-12-31 23:59:59'",
            "'2024-12-31 18:15:00'",
            "'2024-01-31 06:00:00'",
            "'2025-03-01'",
            "'12:34:56'",
            "2460476.5",
            "NULL",
            "'not-a-timestamp'"
        };
        static const char *const unix_pool[] = {"0", "1717200000", "-86400", "946684800", "1709251199"};
        static const char *const mods[] = {
            "'+1 day'", "'-1 day'", "'+3 days'", "'-15 days'",
            "'+2 hours'", "'-5 hours'", "'+30 minutes'", "'-45 seconds'",
            "'+0.5 days'", "'+1 month'", "'-1 month'", "'+1 year'", "'-4 years'",
            "'start of month'", "'start of year'", "'start of day'",
            "'weekday 0'", "'weekday 1'", "'weekday 5'", "'weekday 6'", "'subsec'"
        };
        static const char *const fmts[] = {
            "'%Y-%m-%d'", "'%H:%M:%S'", "'%Y-%m-%d %H:%M:%f'",
            "'%Y-%m-%d %H:%M:%S'", "'%w|%W|%j|%d|%m|%Y'", "'%s'", "'%J'", "'%%|%Y-%m'"
        };
        static const char *const dt_fns[] = {"date", "time", "datetime", "julianday", "unixepoch", "strftime"};

        sb_append(sb, "SELECT ");
        int nexpr = rng_int(r, 1, 3);
        for (int e = 0; e < nexpr; e++) {
            if (e > 0) sb_append(sb, ", ");
            int fi = (int)rng_u64(r, 6);
            bool use_unix = rng_prob(r, 1, 5);
            if (fi == 5) {
                sb_printf(sb, "strftime(%s, ", fmts[rng_u64(r, sizeof(fmts) / sizeof(fmts[0]))]);
            } else {
                sb_printf(sb, "%s(", dt_fns[fi]);
            }
            if (use_unix) {
                sb_printf(sb, "%s, 'unixepoch'", unix_pool[rng_u64(r, sizeof(unix_pool) / sizeof(unix_pool[0]))]);
            } else {
                sb_append(sb, ts_pool[rng_u64(r, sizeof(ts_pool) / sizeof(ts_pool[0]))]);
            }
            int nm = rng_int(r, 0, 3);
            for (int m = 0; m < nm; m++) {
                sb_printf(sb, ", %s", mods[rng_u64(r, sizeof(mods) / sizeof(mods[0]))]);
            }
            sb_append_ch(sb, ')');
        }
    } else if (sub_area == 1) {
        /* JSON1: json, json_valid, json_type, json_extract, ->, ->>, json_object,
         * json_array, json_array_length, json_set, json_insert, json_replace,
         * json_remove, json_quote, json_patch */
        StrBuf d1, d2;
        sb_init(&d1);
        sb_init(&d2);
        emit_rand_json_doc(r, &d1);
        emit_rand_json_doc(r, &d2);

        static const char *const paths[] = {
            "'$'", "'$.a'", "'$.b'", "'$.c'", "'$.arr'", "'$.arr[0]'",
            "'$.arr[2]'", "'$.arr[#-1]'", "'$.nested'", "'$.nested.x'",
            "'$.nested.y'", "'$.missing'", "'$[0]'", "'$[3].k'"
        };
        static const char *const short_paths[] = {"'a'", "'b'", "'c'", "'arr'", "'nested'", "'missing'", "0", "1"};
        static const char *const jvals[] = {"0", "-7", "42", "3.5", "'hello'", "'a\"b'", "NULL", "json('[1,2]')", "json('{\"z\":true}')"};

        int jk = (int)rng_u64(r, 12);
        const char *p1 = paths[rng_u64(r, sizeof(paths) / sizeof(paths[0]))];
        const char *p2 = paths[rng_u64(r, sizeof(paths) / sizeof(paths[0]))];
        const char *v1 = jvals[rng_u64(r, sizeof(jvals) / sizeof(jvals[0]))];
        const char *v2 = jvals[rng_u64(r, sizeof(jvals) / sizeof(jvals[0]))];

        sb_append(sb, "SELECT ");
        if (jk == 0) {
            sb_append(sb, "json("); emit_sql_quoted(sb, d1.data);
            sb_append(sb, "), json_valid("); emit_sql_quoted(sb, d1.data);
            sb_append(sb, "), json_valid('{bad'), json_type("); emit_sql_quoted(sb, d1.data);
            sb_printf(sb, "), json_type("); emit_sql_quoted(sb, d1.data);
            sb_printf(sb, ", %s)", p1);
        } else if (jk == 1) {
            sb_append(sb, "json_extract("); emit_sql_quoted(sb, d1.data);
            sb_printf(sb, ", %s), json_extract(", p1); emit_sql_quoted(sb, d1.data);
            sb_printf(sb, ", %s, %s)", p1, p2);
        } else if (jk == 2) {
            /* -> and ->> operators with both $ paths and shorthand keys/indices */
            const char *sp = short_paths[rng_u64(r, sizeof(short_paths) / sizeof(short_paths[0]))];
            emit_sql_quoted(sb, d1.data); sb_printf(sb, " -> %s, ", p1);
            emit_sql_quoted(sb, d1.data); sb_printf(sb, " ->> %s, ", p1);
            emit_sql_quoted(sb, d1.data); sb_printf(sb, " -> %s, ", sp);
            emit_sql_quoted(sb, d1.data); sb_printf(sb, " ->> %s", sp);
        } else if (jk == 3) {
            /* Chained -> / ->> */
            sb_append(sb, "("); emit_sql_quoted(sb, d1.data);
            sb_append(sb, " -> '$.nested') -> '$.x', (");
            emit_sql_quoted(sb, d1.data);
            sb_append(sb, " -> 'nested') ->> 'y'");
        } else if (jk == 4) {
            sb_printf(sb, "json_object('k1', %s, 'k2', %s, 'k3', json_array(%s, %s))", v1, v2, v1, v2);
        } else if (jk == 5) {
            sb_append(sb, "json_array_length("); emit_sql_quoted(sb, d1.data);
            sb_append(sb, "), json_array_length("); emit_sql_quoted(sb, d1.data);
            sb_append(sb, ", '$.arr')");
        } else if (jk == 6) {
            sb_append(sb, "json_set("); emit_sql_quoted(sb, d1.data);
            sb_printf(sb, ", %s, %s, '$.newk', %s)", p1, v1, v2);
        } else if (jk == 7) {
            sb_append(sb, "json_insert("); emit_sql_quoted(sb, d1.data);
            sb_printf(sb, ", %s, %s, '$.ins', %s)", p1, v1, v2);
        } else if (jk == 8) {
            sb_append(sb, "json_replace("); emit_sql_quoted(sb, d1.data);
            sb_printf(sb, ", %s, %s, '$.missing', %s)", p1, v1, v2);
        } else if (jk == 9) {
            sb_append(sb, "json_remove("); emit_sql_quoted(sb, d1.data);
            sb_printf(sb, ", %s, %s)", p1, p2);
        } else if (jk == 10) {
            sb_printf(sb, "json_quote(%s), json_quote(%s), json_quote(NULL), json_quote('a\"b\\c')", v1, v2);
        } else {
            sb_append(sb, "json_patch("); emit_sql_quoted(sb, d1.data);
            sb_append(sb, ", "); emit_sql_quoted(sb, d2.data);
            sb_append(sb, "), json_patch('{\"a\":1,\"b\":2,\"c\":{\"x\":1,\"y\":2}}', '{\"b\":null,\"c\":{\"y\":null,\"z\":3}}')");
        }

        sb_free(&d1);
        sb_free(&d2);
    } else {
        /* printf / format */
        const char *fn = rng_prob(r, 2, 3) ? "printf" : "format";
        if (rng_prob(r, 1, 4) && sc->ntables > 0) {
            /* Table-backed printf over randomized rows */
            const TableDef *t = &sc->tables[0];
            sb_printf(sb,
                      "SELECT %s, %s('%%05d|%%.3f|%%s|%%q|%%Q|%%x|%%%%', %s, %s, %s, %s, %s, %s) "
                      "FROM %s ORDER BY %s ASC",
                      t->cols[0].name, fn,
                      t->cols[1].name, t->cols[3].name, t->cols[2].name,
                      t->cols[2].name, t->cols[2].name, t->cols[1].name,
                      t->name, t->cols[0].name);
        } else {
            static const char *const specs[] = {
                "%d", "%i", "%+d", "% d", "%05d", "%-6d", "%,d",
                "%u", "%o", "%#o", "%x", "%#x", "%X", "%#X",
                "%.3f", "%08.2f", "%.0f", "%e", "%.2e", "%g", "%G",
                "%s", "%8s", "%-8s", "%.3s", "%5.2s",
                "%q", "%Q", "%w", "%c", "%%"
            };
            static const char *const vals[] = {
                "0", "-1", "1", "42", "-42", "1234567",
                "9223372036854775807", "(-9223372036854775807 - 1)",
                "0.0", "-0.0", "3.14159265", "-123.456",
                "NULL", "''", "'hello'", "'it''s \"quoted\"'", "'abc'"
            };
            /* Wrap in brackets to avoid macOS Apple libsqlite3's non-upstream
             * NULL-on-zero-byte-conversion quirk (see tests/test_sql_ext.c). */
            sb_printf(sb, "SELECT %s('[", fn);
            int nspec = rng_int(r, 1, 5);
            bool is_star[24];
            memset(is_star, 0, sizeof(is_star));
            int need_args = 0;
            for (int i = 0; i < nspec && need_args < 20; i++) {
                if (i > 0) sb_append_ch(sb, '|');
                if (rng_prob(r, 1, 10)) {
                    sb_append(sb, "%*.*s");
                    is_star[need_args] = true;
                    is_star[need_args + 1] = true;
                    need_args += 3;
                } else {
                    const char *sp = specs[rng_u64(r, sizeof(specs) / sizeof(specs[0]))];
                    sb_append(sb, sp);
                    if (strcmp(sp, "%%") != 0) need_args++;
                }
            }
            sb_append(sb, "]'");
            /* Usually exact arg count, occasionally fewer (missing args) or extra */
            int nargs = need_args;
            if (rng_prob(r, 1, 6) && nargs > 0) nargs--;
            else if (rng_prob(r, 1, 8)) nargs++;
            for (int i = 0; i < nargs; i++) {
                if (i < 24 && is_star[i]) {
                    sb_printf(sb, ", %d", rng_int(r, -8, 12));
                } else {
                    sb_printf(sb, ", %s", vals[rng_u64(r, sizeof(vals) / sizeof(vals[0]))]);
                }
            }
            sb_append_ch(sb, ')');
        }
    }
}

/* --- Family 11: STREAM_CURSOR_VACUUM (file-backed DB, 500..800 rows > 256 chunk) --- */
static void run_diff_stream_cursor_vacuum(Rng *r, SysSqlite *sys, int round,
                                          DiffStats *stats, const Config *cfg) {
    snprintf(g_tmp_mvcc_path, sizeof(g_tmp_mvcc_path),
             "/tmp/mvcc_fuzz_m_%d_%08x_%d.db",
             (int)getpid(), (unsigned)(cfg->seed & 0xFFFFFFFFu), round);
    snprintf(g_tmp_sys_path, sizeof(g_tmp_sys_path),
             "/tmp/mvcc_fuzz_s_%d_%08x_%d.db",
             (int)getpid(), (unsigned)(cfg->seed & 0xFFFFFFFFu), round);
    unlink_db_files(g_tmp_mvcc_path);
    unlink_db_files(g_tmp_sys_path);

    sqlite3 *mvcc_db = NULL;
    sys_sqlite3 *sys_db = NULL;
    if (sqlite3_open(g_tmp_mvcc_path, &mvcc_db) != SQLITE_OK || !mvcc_db) abort();
    if (sys->open(g_tmp_sys_path, &sys_db) != SQLITE_OK || !sys_db) abort();

    StrBuf sql;
    sb_init(&sql);

    bool ok = true;
    ok &= exec_both_setup(mvcc_db, sys, sys_db,
        "CREATE TABLE stream_t (id INTEGER PRIMARY KEY, k INTEGER, grp TEXT, val REAL, pad TEXT)", NULL);
    ok &= exec_both_setup(mvcc_db, sys, sys_db,
        "CREATE INDEX idx_stream_k ON stream_t(k)", NULL);
    ok &= exec_both_setup(mvcc_db, sys, sys_db,
        "CREATE INDEX idx_stream_gk ON stream_t(grp, k DESC)", NULL);
    ok &= exec_both_setup(mvcc_db, sys, sys_db, "BEGIN", NULL);

    int nrows = rng_int(r, 500, 800);
    static const char *const grps[] = {"'g0'", "'g1'", "'g2'", "'g3'", "'g4'", "NULL"};
    for (int i = 1; i <= nrows && ok; i++) {
        int kv = rng_int(r, -200, 200);
        const char *gv = grps[rng_u64(r, 6)];
        sb_reset(&sql);
        sb_printf(&sql, "INSERT INTO stream_t VALUES (%d, ", i);
        if (rng_prob(r, 1, 15)) sb_append(&sql, "NULL"); else sb_printf(&sql, "%d", kv);
        sb_printf(&sql, ", %s, ", gv);
        if (rng_prob(r, 1, 10)) sb_append(&sql, "NULL"); else sb_printf(&sql, "%.2f", (double)rng_int(r, -500, 500) * 0.25);
        sb_printf(&sql, ", 'payload_%04d_abcdefghijklmnopqrstuvwxyz_0123456789')", i);
        ok &= exec_both_setup(mvcc_db, sys, sys_db, sql.data, NULL);
    }
    if (ok) ok &= exec_both_setup(mvcc_db, sys, sys_db, "COMMIT", NULL);

    if (!ok) {
        QueryResult rm, rs;
        qr_init(&rm); qr_init(&rs);
        record_feature_result(stats, cfg, round, FAM_STREAM_VACUUM, "setup_failed",
                              sql.data, "", &rm, &rs, CMP_MVCC_ERR_SYS_OK, 0);
        sb_free(&sql);
        sqlite3_close(mvcc_db);
        sys->close(sys_db);
        cleanup_temp_files();
        return;
    }

    /* Check 1: Full streaming sqlite3_step scan (unconstrained full scan > 256 rows!) */
    {
        const char *q1 = "SELECT id, k, grp, val, pad FROM stream_t";
        ctx_set("diff_stream_full", cfg->seed, round, 1, FAM_STREAM_VACUUM, q1, (int)strlen(q1));
        QueryResult rm, rs;
        run_mvcc_query(mvcc_db, q1, &rm);
        run_sys_query(sys, sys_db, q1, &rs);
        size_t drow = 0;
        CmpKind ck = compare_results(&rm, &rs, false, 0, &drow);
        record_feature_result(stats, cfg, round, FAM_STREAM_VACUUM, "full_stream_scan", q1, "", &rm, &rs, ck, drow);
        qr_free(&rm); qr_free(&rs);
    }

    /* Check 2: ORDER BY DESC streaming scan */
    {
        const char *q2 = rng_prob(r, 1, 2)
            ? "SELECT id, k, grp, val, pad FROM stream_t ORDER BY id DESC"
            : "SELECT id, k, grp, val, pad FROM stream_t ORDER BY k DESC, id DESC";
        ctx_set("diff_stream_desc", cfg->seed, round, 2, FAM_STREAM_VACUUM, q2, (int)strlen(q2));
        QueryResult rm, rs;
        run_mvcc_query(mvcc_db, q2, &rm);
        run_sys_query(sys, sys_db, q2, &rs);
        size_t drow = 0;
        CmpKind ck = compare_results(&rm, &rs, true, 0, &drow);
        record_feature_result(stats, cfg, round, FAM_STREAM_VACUUM, "order_by_desc_stream", q2, "", &rm, &rs, ck, drow);
        qr_free(&rm); qr_free(&rs);
    }

    /* Check 3: WHERE filter streaming scan (with chunk-straddling OFFSET/LIMIT on half the rounds) */
    {
        int thr = rng_int(r, -100, 50);
        sb_reset(&sql);
        sb_printf(&sql, "SELECT id, k, grp, val FROM stream_t WHERE (k >= %d OR k IS NULL) AND (grp IN ('g0', 'g1', 'g2') OR val < 0.0) ORDER BY id ASC", thr);
        if (rng_prob(r, 1, 2)) {
            sb_printf(&sql, " LIMIT %d OFFSET %d", rng_int(r, 100, 350), rng_int(r, 200, 270));
        }
        ctx_set("diff_stream_where", cfg->seed, round, 3, FAM_STREAM_VACUUM, sql.data, (int)sql.len);
        QueryResult rm, rs;
        run_mvcc_query(mvcc_db, sql.data, &rm);
        run_sys_query(sys, sys_db, sql.data, &rs);
        size_t drow = 0;
        CmpKind ck = compare_results(&rm, &rs, true, 0, &drow);
        record_feature_result(stats, cfg, round, FAM_STREAM_VACUUM, "where_filter_stream", sql.data, "", &rm, &rs, ck, drow);
        qr_free(&rm); qr_free(&rs);
    }

    /* Check 4: Mid-stream sqlite3_reset + full re-scan across chunk boundaries */
    {
        static const int stop_pts[] = {17, 255, 256, 257, 300, 410};
        int stop_at = stop_pts[rng_u64(r, sizeof(stop_pts) / sizeof(stop_pts[0]))];
        const char *q4 = rng_prob(r, 1, 2)
            ? "SELECT id, k, grp, val FROM stream_t ORDER BY id ASC"
            : "SELECT id, k, grp, val FROM stream_t ORDER BY k DESC, id ASC";
        ctx_set("diff_stream_reset", cfg->seed, round, 4, FAM_STREAM_VACUUM, q4, (int)strlen(q4));

        sqlite3_stmt *ms = NULL;
        sys_sqlite3_stmt *ss = NULL;
        int mrc = sqlite3_prepare_v2(mvcc_db, q4, -1, &ms, NULL);
        int src = sys->prepare_v2(sys_db, q4, -1, &ss, NULL);
        if (mrc != SQLITE_OK || src != SQLITE_OK || !ms || !ss) {
            QueryResult rm, rs;
            qr_init(&rm); qr_init(&rs);
            rm.rc = mrc; rs.rc = src;
            record_feature_result(stats, cfg, round, FAM_STREAM_VACUUM, "mid_reset_prepare",
                                  q4, "", &rm, &rs, mrc != SQLITE_OK ? CMP_MVCC_ERR_SYS_OK : CMP_MVCC_OK_SYS_ERR, 0);
        } else {
            QueryResult rm1, rs1, rm2, rs2;
            step_mvcc_n(mvcc_db, ms, stop_at, &rm1);
            step_sys_n(sys, sys_db, ss, stop_at, &rs1);
            size_t drow = 0;
            CmpKind ck1 = compare_results(&rm1, &rs1, true, 0, &drow);

            int rrc_m = sqlite3_reset(ms);
            int rrc_s = sys->reset(ss);

            step_mvcc_n(mvcc_db, ms, -1, &rm2);
            step_sys_n(sys, sys_db, ss, -1, &rs2);
            if (rrc_m != SQLITE_OK && rm2.rc == SQLITE_OK) rm2.rc = rrc_m;
            if (rrc_s != SQLITE_OK && rs2.rc == SQLITE_OK) rs2.rc = rrc_s;
            size_t drow2 = 0;
            CmpKind ck2 = compare_results(&rm2, &rs2, true, 0, &drow2);

            if (ck1 != CMP_MATCH) {
                record_feature_result(stats, cfg, round, FAM_STREAM_VACUUM, "mid_reset_prefix", q4, "", &rm1, &rs1, ck1, drow);
            } else {
                record_feature_result(stats, cfg, round, FAM_STREAM_VACUUM, "mid_reset_rescan", q4, "", &rm2, &rs2, ck2, drow2);
            }
            qr_free(&rm1); qr_free(&rs1);
            qr_free(&rm2); qr_free(&rs2);
        }
        if (ms) sqlite3_finalize(ms);
        if (ss) sys->finalize(ss);
    }

    /* Check 5: Early sqlite3_finalize at row 17 + post-finalize health check */
    {
        const char *q5 = "SELECT id, k, grp, val, pad FROM stream_t WHERE id > 5 ORDER BY id ASC";
        ctx_set("diff_stream_early_fin", cfg->seed, round, 5, FAM_STREAM_VACUUM, q5, (int)strlen(q5));

        sqlite3_stmt *ms = NULL;
        sys_sqlite3_stmt *ss = NULL;
        int mrc = sqlite3_prepare_v2(mvcc_db, q5, -1, &ms, NULL);
        int src = sys->prepare_v2(sys_db, q5, -1, &ss, NULL);
        if (mrc != SQLITE_OK || src != SQLITE_OK || !ms || !ss) {
            QueryResult rm, rs;
            qr_init(&rm); qr_init(&rs);
            rm.rc = mrc; rs.rc = src;
            record_feature_result(stats, cfg, round, FAM_STREAM_VACUUM, "early_finalize_prepare",
                                  q5, "", &rm, &rs, mrc != SQLITE_OK ? CMP_MVCC_ERR_SYS_OK : CMP_MVCC_OK_SYS_ERR, 0);
            if (ms) sqlite3_finalize(ms);
            if (ss) sys->finalize(ss);
        } else {
            QueryResult rm, rs;
            step_mvcc_n(mvcc_db, ms, 17, &rm);
            step_sys_n(sys, sys_db, ss, 17, &rs);
            sqlite3_finalize(ms);
            sys->finalize(ss);
            size_t drow = 0;
            CmpKind ck = compare_results(&rm, &rs, true, 0, &drow);
            if (ck != CMP_MATCH) {
                record_feature_result(stats, cfg, round, FAM_STREAM_VACUUM, "early_finalize_17", q5, "", &rm, &rs, ck, drow);
                qr_free(&rm); qr_free(&rs);
            } else {
                qr_free(&rm); qr_free(&rs);
                /* Verify DB still healthy after early finalize */
                const char *q5b = "SELECT COUNT(*), SUM(k) FROM stream_t";
                run_mvcc_query(mvcc_db, q5b, &rm);
                run_sys_query(sys, sys_db, q5b, &rs);
                ck = compare_results(&rm, &rs, true, 0, &drow);
                record_feature_result(stats, cfg, round, FAM_STREAM_VACUUM, "early_finalize_17_post", q5b, "", &rm, &rs, ck, drow);
                qr_free(&rm); qr_free(&rs);
            }
        }
    }

    /* Checks 6 & 7: DELETE 50..80% of rows + VACUUM + cold reopen + full & indexed comparison */
    {
        int mod_keep = rng_int(r, 3, 5);
        sb_reset(&sql);
        sb_printf(&sql, "DELETE FROM stream_t WHERE (id %% %d) != 0", mod_keep);
        ctx_set("diff_vacuum_del", cfg->seed, round, 6, FAM_STREAM_VACUUM, sql.data, (int)sql.len);

        QueryResult rm, rs;
        run_mvcc_query(mvcc_db, sql.data, &rm);
        run_sys_query(sys, sys_db, sql.data, &rs);
        size_t drow = 0;
        CmpKind ck = compare_results(&rm, &rs, true, 0, &drow);
        if (ck != CMP_MATCH) {
            record_feature_result(stats, cfg, round, FAM_STREAM_VACUUM, "pre_vacuum_delete", sql.data, "", &rm, &rs, ck, drow);
            qr_free(&rm); qr_free(&rs);
        } else {
            qr_free(&rm); qr_free(&rs);
            ctx_set("diff_vacuum", cfg->seed, round, 6, FAM_STREAM_VACUUM, "VACUUM", 6);
            run_mvcc_query(mvcc_db, "VACUUM", &rm);
            run_sys_query(sys, sys_db, "VACUUM", &rs);
            ck = compare_results(&rm, &rs, true, 0, &drow);
            if (ck != CMP_MATCH) {
                record_feature_result(stats, cfg, round, FAM_STREAM_VACUUM, "vacuum_exec", "VACUUM", "", &rm, &rs, ck, drow);
                qr_free(&rm); qr_free(&rs);
            } else {
                qr_free(&rm); qr_free(&rs);
                /* Close and COLD REOPEN both file-backed DBs */
                sqlite3_close(mvcc_db); mvcc_db = NULL;
                sys->close(sys_db);     sys_db = NULL;

                int om = sqlite3_open(g_tmp_mvcc_path, &mvcc_db);
                int os = sys->open(g_tmp_sys_path, &sys_db);
                if (om != SQLITE_OK || os != SQLITE_OK || !mvcc_db || !sys_db) {
                    qr_init(&rm); qr_init(&rs);
                    rm.rc = om; rs.rc = os;
                    record_feature_result(stats, cfg, round, FAM_STREAM_VACUUM, "vacuum_reopen",
                                          "sqlite3_open(reopen)", "", &rm, &rs,
                                          om != SQLITE_OK ? CMP_MVCC_ERR_SYS_OK : CMP_MVCC_OK_SYS_ERR, 0);
                } else {
                    /* Check 6: exact table contents post-VACUUM & cold reopen */
                    const char *q6 = "SELECT id, k, grp, val, pad FROM stream_t ORDER BY id ASC";
                    ctx_set("diff_vacuum_reopen_tbl", cfg->seed, round, 6, FAM_STREAM_VACUUM, q6, (int)strlen(q6));
                    run_mvcc_query(mvcc_db, q6, &rm);
                    run_sys_query(sys, sys_db, q6, &rs);
                    ck = compare_results(&rm, &rs, true, 0, &drow);
                    record_feature_result(stats, cfg, round, FAM_STREAM_VACUUM, "vacuum_reopen_table", q6, "", &rm, &rs, ck, drow);
                    qr_free(&rm); qr_free(&rs);

                    /* Check 7: indexed query & schema intact post-VACUUM & cold reopen */
                    const char *q7 = "SELECT id, k, grp FROM stream_t WHERE k >= 0 ORDER BY k DESC, id ASC";
                    ctx_set("diff_vacuum_reopen_idx", cfg->seed, round, 7, FAM_STREAM_VACUUM, q7, (int)strlen(q7));
                    run_mvcc_query(mvcc_db, q7, &rm);
                    run_sys_query(sys, sys_db, q7, &rs);
                    ck = compare_results(&rm, &rs, true, 0, &drow);
                    if (ck == CMP_MATCH) {
                        qr_free(&rm); qr_free(&rs);
                        const char *q7b = "SELECT type, name FROM sqlite_master WHERE type IN ('table','index') AND name NOT LIKE 'sqlite_%' ORDER BY type, name";
                        run_mvcc_query(mvcc_db, q7b, &rm);
                        run_sys_query(sys, sys_db, q7b, &rs);
                        ck = compare_results(&rm, &rs, true, 0, &drow);
                        record_feature_result(stats, cfg, round, FAM_STREAM_VACUUM, "vacuum_reopen_schema_idx", q7b, "", &rm, &rs, ck, drow);
                    } else {
                        record_feature_result(stats, cfg, round, FAM_STREAM_VACUUM, "vacuum_reopen_idx", q7, "", &rm, &rs, ck, drow);
                    }
                    qr_free(&rm); qr_free(&rs);
                }
            }
        }
    }

    sb_free(&sql);
    if (mvcc_db) sqlite3_close(mvcc_db);
    if (sys_db) sys->close(sys_db);
    cleanup_temp_files();
}

/* Helper: execute SQL on both MVCC and system SQLite, compare results/errors, record under fam */
static bool diff_feature_exec_cmp(sqlite3 *mvcc_db, SysSqlite *sys, sys_sqlite3 *sys_db,
                                  int round, int fam, const char *label,
                                  const char *sql, const char *ctx_log,
                                  bool ordered, bool check_constraint_kind,
                                  DiffStats *stats, const Config *cfg) {
    QueryResult rm, rs;
    run_mvcc_query(mvcc_db, sql, &rm);
    run_sys_query(sys, sys_db, sql, &rs);
    size_t drow = 0;
    CmpKind ck = compare_results(&rm, &rs, ordered, 0, &drow);
    if (ck == CMP_MATCH && check_constraint_kind && rm.rc != SQLITE_OK &&
        rm.is_constraint != rs.is_constraint) {
        ck = CMP_VALUE_MISMATCH;
    }
    record_feature_result(stats, cfg, round, fam, label, sql,
                          ck == CMP_MATCH ? "" : (ctx_log ? ctx_log : ""),
                          &rm, &rs, ck, drow);
    qr_free(&rm);
    qr_free(&rs);
    return ck == CMP_MATCH;
}

/* --- Family 12: STRICT_AND_EXPR_IDX ---
 * Tests STRICT tables (INT, INTEGER, REAL, TEXT, BLOB, ANY), type coercion &
 * SQLITE_CONSTRAINT_DATATYPE error parity, secondary indexes on generated
 * expressions (lower(t), a+5, a*2) & COLLATE NOCASE, and sound affine index
 * rewrites on PK, STRICT INT/INTEGER indexes, and non-STRICT tables with
 * '10abc'-style text values.
 * Note: DDL expression/partial indexes (`CREATE INDEX ON t(expr)` / `WHERE`)
 * are not implemented in sqlite-mvcc's index schema parser, so indexed
 * expressions are materialized via GENERATED columns + secondary indexes. */
static void run_diff_strict_and_expr_idx(Rng *r, SysSqlite *sys, int round,
                                         DiffStats *stats, const Config *cfg) {
    bool has_strict = (sys->libversion_number() >= 3037000);
    bool has_gen = (sys->libversion_number() >= 3031000);

    sqlite3 *mvcc_db = NULL;
    sys_sqlite3 *sys_db = NULL;
    char wr_obj_uri[256] = {0};
    if (cfg->object_store) {
        snprintf(wr_obj_uri, sizeof(wr_obj_uri), "mem://fuzz_wr_%016" PRIx64 "_%d/db", cfg->seed, round);
        if (sqlite3_open_v2(wr_obj_uri, &mvcc_db,
                            SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL) != SQLITE_OK || !mvcc_db) abort();
    } else {
        if (sqlite3_open(":memory:", &mvcc_db) != SQLITE_OK || !mvcc_db) abort();
    }
    if (sys->open(":memory:", &sys_db) != SQLITE_OK || !sys_db) abort();

    StrBuf sql, log;
    sb_init(&sql);
    sb_init(&log);

    bool ok = true;

    if (has_strict) {
        /* Verify STRICT DDL validation error parity */
        const char *bad_ddl1 = "CREATE TABLE bad_strict_type (id INT, x VARCHAR) STRICT";
        const char *bad_ddl2 = "CREATE TABLE bad_strict_missing (id INT, x) STRICT";
        ctx_set("diff_strict_ddl", cfg->seed, round, 0, FAM_STRICT_EXPR_IDX, bad_ddl1, (int)strlen(bad_ddl1));
        diff_feature_exec_cmp(mvcc_db, sys, sys_db, round, FAM_STRICT_EXPR_IDX,
                              "strict_bad_type", bad_ddl1, "", true, false, stats, cfg);
        ctx_set("diff_strict_ddl", cfg->seed, round, 1, FAM_STRICT_EXPR_IDX, bad_ddl2, (int)strlen(bad_ddl2));
        diff_feature_exec_cmp(mvcc_db, sys, sys_db, round, FAM_STRICT_EXPR_IDX,
                              "strict_missing_type", bad_ddl2, "", true, false, stats, cfg);

        if (has_gen) {
            ok &= exec_both_setup(mvcc_db, sys, sys_db,
                "CREATE TABLE ts ("
                "id INTEGER PRIMARY KEY, "
                "a INT, "
                "b INTEGER, "
                "r REAL, "
                "t TEXT, "
                "bl BLOB, "
                "x ANY, "
                "low_t TEXT GENERATED ALWAYS AS (lower(t)) VIRTUAL, "
                "a_plus5 INT GENERATED ALWAYS AS (a + 5) STORED, "
                "a_times2 INT GENERATED ALWAYS AS (a * 2) VIRTUAL"
                ") STRICT", &log);
        } else {
            ok &= exec_both_setup(mvcc_db, sys, sys_db,
                "CREATE TABLE ts ("
                "id INTEGER PRIMARY KEY, a INT, b INTEGER, r REAL, t TEXT, bl BLOB, x ANY"
                ") STRICT", &log);
        }
        ok &= exec_both_setup(mvcc_db, sys, sys_db, "CREATE INDEX idx_ts_a ON ts(a)", &log);
        ok &= exec_both_setup(mvcc_db, sys, sys_db, "CREATE INDEX idx_ts_b ON ts(b DESC)", &log);
        ok &= exec_both_setup(mvcc_db, sys, sys_db, "CREATE INDEX idx_ts_tnc ON ts(t COLLATE NOCASE)", &log);
        if (has_gen) {
            ok &= exec_both_setup(mvcc_db, sys, sys_db, "CREATE INDEX idx_ts_low ON ts(low_t)", &log);
            ok &= exec_both_setup(mvcc_db, sys, sys_db, "CREATE INDEX idx_ts_ap5 ON ts(a_plus5)", &log);
            ok &= exec_both_setup(mvcc_db, sys, sys_db, "CREATE INDEX idx_ts_am2 ON ts(a_times2)", &log);
        }
    }

    if (has_gen) {
        ok &= exec_both_setup(mvcc_db, sys, sys_db,
            "CREATE TABLE tn ("
            "id INTEGER PRIMARY KEY, "
            "a INTEGER, "
            "t TEXT, "
            "low_t TEXT GENERATED ALWAYS AS (lower(t)) VIRTUAL, "
            "a_plus5 INTEGER GENERATED ALWAYS AS (a + 5) STORED, "
            "a_times2 INTEGER GENERATED ALWAYS AS (a * 2) VIRTUAL"
            ")", &log);
    } else {
        ok &= exec_both_setup(mvcc_db, sys, sys_db,
            "CREATE TABLE tn (id INTEGER PRIMARY KEY, a INTEGER, t TEXT)", &log);
    }
    ok &= exec_both_setup(mvcc_db, sys, sys_db, "CREATE INDEX idx_tn_a ON tn(a)", &log);
    ok &= exec_both_setup(mvcc_db, sys, sys_db, "CREATE INDEX idx_tn_tnc ON tn(t COLLATE NOCASE)", &log);
    if (has_gen) {
        ok &= exec_both_setup(mvcc_db, sys, sys_db, "CREATE INDEX idx_tn_low ON tn(low_t)", &log);
        ok &= exec_both_setup(mvcc_db, sys, sys_db, "CREATE INDEX idx_tn_ap5 ON tn(a_plus5)", &log);
        ok &= exec_both_setup(mvcc_db, sys, sys_db, "CREATE INDEX idx_tn_am2 ON tn(a_times2)", &log);
    }

    static const char *const ts_texts[] = {"'Alpha'", "'ALPHA'", "'beta'", "'Beta'", "'Gamma'", "''", "NULL"};
    static const char *const ts_blobs[] = {"X'0102'", "X''", "X'DEADBEEF'", "X'FF00'", "NULL"};
    static const char *const ts_anys[]  = {"42", "3.25", "'any_txt'", "X'CAFE'", "NULL", "-7"};

    int next_ts_id = 1;
    int ts_rows = rng_int(r, 16, 24);
    for (int i = 0; has_strict && i < ts_rows && ok; i++) {
        int id = next_ts_id++;
        int av = (i < 4) ? (i * 5 + 5) : rng_int(r, -25, 45);
        int bv = rng_int(r, -20, 60);
        sb_reset(&sql);
        sb_printf(&sql, "INSERT INTO ts(id, a, b, r, t, bl, x) VALUES (%d, ", id);
        if (i == 2 || rng_prob(r, 1, 8)) {
            sb_append(&sql, "NULL");
        } else if (rng_prob(r, 1, 5)) {
            sb_printf(&sql, "'%d'", av); /* coercible INT text */
        } else if (rng_prob(r, 1, 6)) {
            sb_printf(&sql, "%d.0", av); /* coercible exact-int float */
        } else {
            sb_printf(&sql, "%d", av);
        }
        sb_append(&sql, ", ");
        if (rng_prob(r, 1, 8)) sb_append(&sql, "NULL");
        else if (rng_prob(r, 1, 5)) sb_printf(&sql, "'%d'", bv);
        else sb_printf(&sql, "%d", bv);
        sb_append(&sql, ", ");
        if (rng_prob(r, 1, 8)) sb_append(&sql, "NULL");
        else if (rng_prob(r, 1, 4)) sb_printf(&sql, "%d", rng_int(r, -10, 10)); /* INT -> REAL */
        else if (rng_prob(r, 1, 4)) sb_printf(&sql, "'%.2f'", (double)rng_int(r, -20, 20) * 0.25);
        else sb_printf(&sql, "%.2f", (double)rng_int(r, -40, 40) * 0.25);
        sb_append(&sql, ", ");
        if (rng_prob(r, 1, 5)) sb_printf(&sql, "%d", rng_int(r, 0, 999)); /* INT -> TEXT */
        else sb_append(&sql, ts_texts[rng_u64(r, 7)]);
        sb_printf(&sql, ", %s, %s)",
                  ts_blobs[rng_u64(r, 5)],
                  ts_anys[rng_u64(r, 6)]);
        ok &= exec_both_setup(mvcc_db, sys, sys_db, sql.data, &log);
    }

    /* Seed non-STRICT table tn including '10abc'-style text values in INTEGER column */
    static const char *const tn_tricky[] = {"'10abc'", "'20xyz'", "'-5foo'", "'0bar'", "''", "10.5", "NULL"};
    int next_tn_id = 1;
    for (int i = 0; i < 7 && ok; i++) {
        int id = next_tn_id++;
        sb_reset(&sql);
        sb_printf(&sql, "INSERT INTO tn(id, a, t) VALUES (%d, %s, %s)",
                  id, tn_tricky[i], ts_texts[i % 7]);
        ok &= exec_both_setup(mvcc_db, sys, sys_db, sql.data, &log);
    }
    int tn_extra = rng_int(r, 12, 18);
    for (int i = 0; i < tn_extra && ok; i++) {
        int id = next_tn_id++;
        int av = (i == 0) ? 10 : ((i == 1) ? 20 : ((i == 2) ? -5 : rng_int(r, -25, 45)));
        sb_reset(&sql);
        sb_printf(&sql, "INSERT INTO tn(id, a, t) VALUES (%d, %d, %s)",
                  id, av, ts_texts[rng_u64(r, 7)]);
        ok &= exec_both_setup(mvcc_db, sys, sys_db, sql.data, &log);
    }

    if (!ok) {
        QueryResult rm, rs;
        qr_init(&rm); qr_init(&rs);
        record_feature_result(stats, cfg, round, FAM_STRICT_EXPR_IDX, "setup_failed",
                              sql.data, log.data, &rm, &rs, CMP_MVCC_ERR_SYS_OK, 0);
        sb_free(&sql); sb_free(&log);
        sqlite3_close(mvcc_db); sys->close(sys_db);
        return;
    }

    /* Valid & type-mismatch INSERT / UPDATE / DELETE ops checking error & constraint parity */
    if (has_strict) {
        for (int op = 0; op < 12; op++) {
            sb_reset(&sql);
            int target_id = rng_int(r, 1, next_ts_id - 1);
            if (op == 0) {
                sb_printf(&sql, "INSERT INTO ts(id, a, b, r, t, bl, x) VALUES (%d, '10abc', 1, 1.0, 'ok', X'01', 1)", next_ts_id++);
            } else if (op == 1) {
                sb_printf(&sql, "INSERT INTO ts(id, a, b, r, t, bl, x) VALUES (%d, 1, 1.5, 1.0, 'ok', X'01', 1)", next_ts_id++);
            } else if (op == 2) {
                sb_printf(&sql, "INSERT INTO ts(id, a, b, r, t, bl, x) VALUES (%d, 1, 2, 'not_real', 'ok', X'01', 1)", next_ts_id++);
            } else if (op == 3) {
                sb_printf(&sql, "INSERT INTO ts(id, a, b, r, t, bl, x) VALUES (%d, 1, 2, 1.0, X'CAFE', X'01', 1)", next_ts_id++);
            } else if (op == 4) {
                sb_printf(&sql, "INSERT INTO ts(id, a, b, r, t, bl, x) VALUES (%d, 1, 2, 1.0, 'ok', %s, 1)",
                          next_ts_id++, rng_prob(r, 1, 2) ? "'not_blob'" : "77");
            } else if (op == 5) {
                sb_printf(&sql, "INSERT INTO ts(id, a) VALUES ('bad_pk', 5)");
            } else if (op == 6) {
                /* Valid coerced INSERT */
                sb_printf(&sql, "INSERT INTO ts(id, a, b, r, t, bl, x) VALUES (%d, '%d', %d.0, %d, %d, X'ABCD', 'coerced')",
                          next_ts_id++, rng_int(r, -10, 30), rng_int(r, -10, 30),
                          rng_int(r, -5, 15), rng_int(r, 10, 99));
            } else if (op == 7) {
                /* Type-mismatch UPDATE on STRICT INT */
                sb_printf(&sql, "UPDATE ts SET a = '10abc' WHERE id = %d", target_id);
            } else if (op == 8) {
                /* Type-mismatch UPDATE on STRICT BLOB */
                sb_printf(&sql, "UPDATE ts SET bl = 'nope' WHERE id = %d", target_id);
            } else if (op == 9) {
                /* Type-mismatch UPDATE on STRICT REAL / INTEGER */
                if (rng_prob(r, 1, 2))
                    sb_printf(&sql, "UPDATE ts SET r = 'bad_real' WHERE id = %d", target_id);
                else
                    sb_printf(&sql, "UPDATE ts SET b = 2.75 WHERE id = %d", target_id);
            } else if (op == 10) {
                /* Valid UPDATE exercising generated & secondary index maintenance */
                sb_printf(&sql, "UPDATE ts SET a = COALESCE(a, 0) + %d, b = COALESCE(b, 0) - %d, t = %s WHERE id = %d",
                          rng_int(r, 1, 5), rng_int(r, 1, 4), ts_texts[rng_u64(r, 7)], target_id);
            } else {
                /* Valid DELETE exercising index cleanup */
                sb_printf(&sql, "DELETE FROM ts WHERE id = %d", target_id);
            }
            sb_append(&log, sql.data);
            sb_append(&log, ";\n");
            ctx_set("diff_strict_dml", cfg->seed, round, op, FAM_STRICT_EXPR_IDX, sql.data, (int)sql.len);
            if (!diff_feature_exec_cmp(mvcc_db, sys, sys_db, round, FAM_STRICT_EXPR_IDX,
                                       "strict_dml", sql.data, log.data, true, true, stats, cfg)) {
                break;
            }
        }
    }

    /* Update/insert another '15abc'-style text value in non-STRICT tn */
    {
        sb_reset(&sql);
        sb_printf(&sql, "INSERT INTO tn(id, a, t) VALUES (%d, '15abc', 'Mixed')", next_tn_id++);
        sb_append(&log, sql.data); sb_append(&log, ";\n");
        diff_feature_exec_cmp(mvcc_db, sys, sys_db, round, FAM_STRICT_EXPR_IDX,
                              "nonstrict_dml", sql.data, log.data, true, true, stats, cfg);
    }

    /* Differential SELECT parity: STRICT typeof/values, PK affine, STRICT INT affine,
     * indexed generated expressions, COLLATE NOCASE, and non-STRICT '10abc' affine parity */
    int k_eq = rng_int(r, 5, 25);
    int k_hi = rng_int(r, 40, 80);
    int lo_b = rng_int(r, -10, 15);
    int hi_b = lo_b + rng_int(r, 10, 35);
    static const char *const lower_targets[] = {"'alpha'", "'beta'", "'gamma'", "''"};
    static const char *const upper_targets[] = {"'ALPHA'", "'BETA'", "'GAMMA'"};
    const char *lt = lower_targets[rng_u64(r, 4)];
    const char *ut = upper_targets[rng_u64(r, 3)];

    if (has_strict) {
        const char *q_full = has_gen
            ? "SELECT id, typeof(a), a, typeof(b), b, typeof(r), r, typeof(t), t, typeof(bl), hex(bl), typeof(x), quote(x), low_t, a_plus5, a_times2 FROM ts ORDER BY id ASC"
            : "SELECT id, typeof(a), a, typeof(b), b, typeof(r), r, typeof(t), t, typeof(bl), hex(bl), typeof(x), quote(x) FROM ts ORDER BY id ASC";
        diff_feature_exec_cmp(mvcc_db, sys, sys_db, round, FAM_STRICT_EXPR_IDX,
                              "strict_full_types", q_full, log.data, true, false, stats, cfg);

        /* PK affine queries + overflow edge */
        sb_reset(&sql);
        sb_printf(&sql, "SELECT id, a FROM ts WHERE 5 + id = %d ORDER BY id ASC", rng_int(r, 6, 20));
        diff_feature_exec_cmp(mvcc_db, sys, sys_db, round, FAM_STRICT_EXPR_IDX,
                              "pk_affine_eq", sql.data, log.data, true, false, stats, cfg);

        sb_reset(&sql);
        sb_printf(&sql, "SELECT id, a FROM ts WHERE %d - id BETWEEN 1 AND 10 ORDER BY id ASC", rng_int(r, 12, 24));
        diff_feature_exec_cmp(mvcc_db, sys, sys_db, round, FAM_STRICT_EXPR_IDX,
                              "pk_affine_between", sql.data, log.data, true, false, stats, cfg);

        diff_feature_exec_cmp(mvcc_db, sys, sys_db, round, FAM_STRICT_EXPR_IDX,
                              "pk_affine_overflow",
                              "SELECT COUNT(*) FROM ts WHERE id + 100 = -9223372036854775808",
                              log.data, true, false, stats, cfg);

        /* STRICT INT / STRICT INTEGER DESC affine queries + overflow edge */
        sb_reset(&sql);
        sb_printf(&sql, "SELECT id, a FROM ts WHERE 5 + a = %d ORDER BY id ASC", k_eq);
        diff_feature_exec_cmp(mvcc_db, sys, sys_db, round, FAM_STRICT_EXPR_IDX,
                              "strict_affine_eq", sql.data, log.data, true, false, stats, cfg);

        sb_reset(&sql);
        sb_printf(&sql, "SELECT id, a FROM ts WHERE a - 5 <= %d ORDER BY a ASC, id ASC", k_eq);
        diff_feature_exec_cmp(mvcc_db, sys, sys_db, round, FAM_STRICT_EXPR_IDX,
                              "strict_affine_le", sql.data, log.data, true, false, stats, cfg);

        sb_reset(&sql);
        sb_printf(&sql, "SELECT id, a FROM ts WHERE %d - a >= %d ORDER BY id ASC", k_hi, lo_b + 20);
        diff_feature_exec_cmp(mvcc_db, sys, sys_db, round, FAM_STRICT_EXPR_IDX,
                              "strict_affine_rev_ge", sql.data, log.data, true, false, stats, cfg);

        sb_reset(&sql);
        sb_printf(&sql, "SELECT id, a FROM ts WHERE a + 5 BETWEEN %d AND %d ORDER BY id ASC", lo_b, hi_b);
        diff_feature_exec_cmp(mvcc_db, sys, sys_db, round, FAM_STRICT_EXPR_IDX,
                              "strict_affine_between", sql.data, log.data, true, false, stats, cfg);

        sb_reset(&sql);
        sb_printf(&sql, "SELECT id, b FROM ts WHERE %d - b BETWEEN %d AND %d ORDER BY b DESC, id ASC", k_hi, lo_b, hi_b);
        diff_feature_exec_cmp(mvcc_db, sys, sys_db, round, FAM_STRICT_EXPR_IDX,
                              "strict_desc_affine_between", sql.data, log.data, true, false, stats, cfg);

        diff_feature_exec_cmp(mvcc_db, sys, sys_db, round, FAM_STRICT_EXPR_IDX,
                              "strict_affine_overflow",
                              "SELECT COUNT(*) FROM ts WHERE a - 100 = 9223372036854775807",
                              log.data, true, false, stats, cfg);

        /* Indexed generated expression & COLLATE NOCASE queries on STRICT table */
        sb_reset(&sql);
        sb_printf(&sql, "SELECT id, t FROM ts WHERE lower(t) = %s ORDER BY id ASC", lt);
        diff_feature_exec_cmp(mvcc_db, sys, sys_db, round, FAM_STRICT_EXPR_IDX,
                              "strict_lower_t", sql.data, log.data, true, false, stats, cfg);

        sb_reset(&sql);
        sb_printf(&sql, "SELECT id, t FROM ts WHERE t = %s COLLATE NOCASE ORDER BY id ASC", ut);
        diff_feature_exec_cmp(mvcc_db, sys, sys_db, round, FAM_STRICT_EXPR_IDX,
                              "strict_collate_nocase", sql.data, log.data, true, false, stats, cfg);

        if (has_gen) {
            sb_reset(&sql);
            sb_printf(&sql, "SELECT id, t, low_t FROM ts WHERE low_t = %s ORDER BY id ASC", lt);
            diff_feature_exec_cmp(mvcc_db, sys, sys_db, round, FAM_STRICT_EXPR_IDX,
                                  "strict_idx_low_t", sql.data, log.data, true, false, stats, cfg);

            sb_reset(&sql);
            sb_printf(&sql, "SELECT id, a, a_plus5, a_times2 FROM ts WHERE a > 0 AND a_plus5 >= %d ORDER BY a_plus5 ASC, id ASC", lo_b);
            diff_feature_exec_cmp(mvcc_db, sys, sys_db, round, FAM_STRICT_EXPR_IDX,
                                  "strict_idx_ap5_filtered", sql.data, log.data, true, false, stats, cfg);

            sb_reset(&sql);
            sb_printf(&sql, "SELECT id, a, a_times2 FROM ts WHERE a_times2 BETWEEN %d AND %d ORDER BY a_times2 DESC, id ASC", lo_b * 2, hi_b * 2);
            diff_feature_exec_cmp(mvcc_db, sys, sys_db, round, FAM_STRICT_EXPR_IDX,
                                  "strict_idx_am2_between", sql.data, log.data, true, false, stats, cfg);
        }
    }

    /* Non-STRICT affine queries MUST match '10abc', '20xyz', '-5foo', '' identically to SQLite! */
    const char *tn_queries[] = {
        "SELECT id, a, typeof(a) FROM tn WHERE 5 + a = 15 ORDER BY id ASC",
        "SELECT id, a, typeof(a) FROM tn WHERE a + 5 = 25 ORDER BY id ASC",
        "SELECT id, a, typeof(a) FROM tn WHERE a - 5 = 5 ORDER BY id ASC",
        "SELECT id, a, typeof(a) FROM tn WHERE 100 - a = 90 ORDER BY id ASC",
        "SELECT id, a, typeof(a) FROM tn WHERE a + 5 BETWEEN 0 AND 30 ORDER BY id ASC",
        "SELECT id, a, typeof(a) FROM tn WHERE 100 - a >= 80 ORDER BY id ASC",
        "SELECT id, a, typeof(a) FROM tn WHERE a * 2 = 20 ORDER BY id ASC"
    };
    for (size_t qi = 0; qi < sizeof(tn_queries) / sizeof(tn_queries[0]); qi++) {
        ctx_set("diff_nonstrict_aff", cfg->seed, round, (int)qi, FAM_STRICT_EXPR_IDX,
                tn_queries[qi], (int)strlen(tn_queries[qi]));
        diff_feature_exec_cmp(mvcc_db, sys, sys_db, round, FAM_STRICT_EXPR_IDX,
                              "nonstrict_affine_10abc", tn_queries[qi], log.data,
                              true, false, stats, cfg);
    }

    if (has_gen) {
        diff_feature_exec_cmp(mvcc_db, sys, sys_db, round, FAM_STRICT_EXPR_IDX,
                              "nonstrict_idx_ap5",
                              "SELECT id, a, a_plus5, a_times2 FROM tn WHERE a > 0 AND a_plus5 >= 10 ORDER BY id ASC",
                              log.data, true, false, stats, cfg);
        sb_reset(&sql);
        sb_printf(&sql, "SELECT id, t, low_t FROM tn WHERE low_t = %s ORDER BY id ASC", lt);
        diff_feature_exec_cmp(mvcc_db, sys, sys_db, round, FAM_STRICT_EXPR_IDX,
                              "nonstrict_idx_low_t", sql.data, log.data, true, false, stats, cfg);
    }

    sb_free(&sql);
    sb_free(&log);
    sqlite3_close(mvcc_db);
    sys->close(sys_db);
}

/* --- Family 13: WITHOUT_ROWID_GENERATED ---
 * Tests WITHOUT ROWID tables (composite PK, optional STRICT + COLLATE NOCASE,
 * secondary indexes, UPSERT, UPDATE including PK update, DELETE, ORDER BY) and
 * GENERATED ALWAYS AS (...) STORED & VIRTUAL columns (chained deps, indexes on
 * generated columns, error parity on direct write, ALTER TABLE ADD VIRTUAL). */
static void run_diff_without_rowid_generated(Rng *r, SysSqlite *sys, int round,
                                             DiffStats *stats, const Config *cfg) {
    bool has_strict = (sys->libversion_number() >= 3037000);
    bool has_gen = (sys->libversion_number() >= 3031000);

    sqlite3 *mvcc_db = NULL;
    sys_sqlite3 *sys_db = NULL;
    char wr_obj_uri[256] = {0};
    if (cfg->object_store) {
        snprintf(wr_obj_uri, sizeof(wr_obj_uri), "mem://fuzz_wr_%016" PRIx64 "_%d/db", cfg->seed, round);
        if (sqlite3_open_v2(wr_obj_uri, &mvcc_db,
                            SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL) != SQLITE_OK || !mvcc_db) abort();
    } else {
        if (sqlite3_open(":memory:", &mvcc_db) != SQLITE_OK || !mvcc_db) abort();
    }
    if (sys->open(":memory:", &sys_db) != SQLITE_OK || !sys_db) abort();

    StrBuf sql, log;
    sb_init(&sql);
    sb_init(&log);

    bool nocase_pk = rng_prob(r, 1, 3);
    bool desc_k2 = rng_prob(r, 1, 2);
    bool strict_wr = has_strict && rng_prob(r, 1, 2);

    sb_printf(&sql,
              "CREATE TABLE wr ("
              "k1 TEXT%s, "
              "k2 INTEGER, "
              "grp TEXT, "
              "val INT DEFAULT 0, "
              "score REAL DEFAULT 1.0, "
              "PRIMARY KEY (k1, k2 %s)"
              ") %sWITHOUT ROWID",
              nocase_pk ? " COLLATE NOCASE" : "",
              desc_k2 ? "DESC" : "ASC",
              strict_wr ? "STRICT, " : "");
    bool ok = exec_both_setup(mvcc_db, sys, sys_db, sql.data, &log);
    ok &= exec_both_setup(mvcc_db, sys, sys_db, "CREATE INDEX idx_wr_grp ON wr(grp)", &log);
    ok &= exec_both_setup(mvcc_db, sys, sys_db, "CREATE INDEX idx_wr_val ON wr(val DESC, grp ASC)", &log);

    if (has_gen) {
        ok &= exec_both_setup(mvcc_db, sys, sys_db,
            "CREATE TABLE gc ("
            "id INTEGER PRIMARY KEY, "
            "a INTEGER, "
            "b INTEGER, "
            "tag TEXT, "
            "s INTEGER GENERATED ALWAYS AS (COALESCE(a, 0) + COALESCE(b, 0)) STORED, "
            "v INTEGER GENERATED ALWAYS AS (s * 2 + 1) VIRTUAL, "
            "label TEXT GENERATED ALWAYS AS (COALESCE(lower(tag), 'none') || ':' || COALESCE(s, 0)) VIRTUAL"
            ")", &log);
        ok &= exec_both_setup(mvcc_db, sys, sys_db, "CREATE INDEX idx_gc_s ON gc(s)", &log);
        ok &= exec_both_setup(mvcc_db, sys, sys_db, "CREATE INDEX idx_gc_v ON gc(v DESC)", &log);
        ok &= exec_both_setup(mvcc_db, sys, sys_db, "CREATE INDEX idx_gc_lbl ON gc(label)", &log);
    }

    static const char *const wr_keys[] = {"'alpha'", "'beta'", "'gamma'", "'delta'", "'eps'"};
    static const char *const wr_grps[] = {"'g0'", "'g1'", "'g2'", "'g3'", "NULL"};
    static const char *const gc_tags[] = {"'Hi'", "'BYE'", "'Mid'", "'Alpha'", "NULL"};

    int wr_init = rng_int(r, 14, 22);
    for (int i = 0; i < wr_init && ok; i++) {
        const char *k1 = wr_keys[i % 5];
        int k2 = (i / 5) * 10 + rng_int(r, 0, 4);
        sb_reset(&sql);
        sb_printf(&sql, "INSERT OR IGNORE INTO wr VALUES (%s, %d, %s, ",
                  k1, k2, wr_grps[rng_u64(r, 5)]);
        if (rng_prob(r, 1, 6)) sb_append(&sql, "NULL");
        else sb_printf(&sql, "%d", rng_int(r, -10, 25));
        sb_printf(&sql, ", %.1f)", (double)rng_int(r, -4, 20) * 0.5);
        ok &= exec_both_setup(mvcc_db, sys, sys_db, sql.data, &log);
    }

    int next_gc_id = 1;
    int gc_init = rng_int(r, 14, 22);
    for (int i = 0; has_gen && i < gc_init && ok; i++) {
        int id = next_gc_id++;
        sb_reset(&sql);
        sb_printf(&sql, "INSERT INTO gc VALUES (%d, ", id);
        if (rng_prob(r, 1, 6)) sb_append(&sql, "NULL"); else sb_printf(&sql, "%d", rng_int(r, -15, 25));
        sb_append(&sql, ", ");
        if (rng_prob(r, 1, 6)) sb_append(&sql, "NULL"); else sb_printf(&sql, "%d", rng_int(r, -10, 20));
        sb_printf(&sql, ", %s)", gc_tags[rng_u64(r, 5)]);
        ok &= exec_both_setup(mvcc_db, sys, sys_db, sql.data, &log);
    }

    if (!ok) {
        QueryResult rm, rs;
        qr_init(&rm); qr_init(&rs);
        record_feature_result(stats, cfg, round, FAM_WITHOUT_ROWID_GEN, "setup_failed",
                              sql.data, log.data, &rm, &rs, CMP_MVCC_ERR_SYS_OK, 0);
        sb_free(&sql); sb_free(&log);
        sqlite3_close(mvcc_db); sys->close(sys_db);
        return;
    }

    /* Error parity checks for WITHOUT ROWID & GENERATED columns */
    diff_feature_exec_cmp(mvcc_db, sys, sys_db, round, FAM_WITHOUT_ROWID_GEN,
                          "wr_null_pk_err",
                          "INSERT INTO wr VALUES (NULL, 1, 'g0', 5, 1.0)",
                          log.data, true, true, stats, cfg);
    diff_feature_exec_cmp(mvcc_db, sys, sys_db, round, FAM_WITHOUT_ROWID_GEN,
                          "wr_no_rowid_err",
                          "SELECT rowid FROM wr",
                          log.data, true, false, stats, cfg);
    if (has_gen) {
        diff_feature_exec_cmp(mvcc_db, sys, sys_db, round, FAM_WITHOUT_ROWID_GEN,
                              "gc_insert_gen_err",
                              "INSERT INTO gc(id, a, b, s) VALUES (9999, 1, 2, 3)",
                              log.data, true, false, stats, cfg);
        diff_feature_exec_cmp(mvcc_db, sys, sys_db, round, FAM_WITHOUT_ROWID_GEN,
                              "gc_update_gen_err",
                              "UPDATE gc SET v = 0 WHERE id = 1",
                              log.data, true, false, stats, cfg);
    }

    /* 10 randomized DML ops on WITHOUT ROWID table wr */
    for (int op = 0; op < 10; op++) {
        sb_reset(&sql);
        const char *k1 = (nocase_pk && rng_prob(r, 1, 2)) ? "'ALPHA'" : wr_keys[rng_u64(r, 5)];
        int k2 = rng_int(r, 0, 35);
        int val = rng_int(r, -10, 30);
        const char *grp = wr_grps[rng_u64(r, 5)];
        double sc = (double)rng_int(r, -4, 20) * 0.5;
        int kind = (op < 6) ? op : (int)rng_u64(r, 6);

        if (kind == 0) {
            /* UPSERT ON CONFLICT(k1, k2) DO UPDATE ... RETURNING */
            sb_printf(&sql,
                      "INSERT INTO wr VALUES (%s, %d, %s, %d, %.1f) "
                      "ON CONFLICT(k1, k2) DO UPDATE SET "
                      "val = COALESCE(wr.val, 0) + excluded.val, "
                      "grp = COALESCE(excluded.grp, wr.grp), "
                      "score = excluded.score + 0.5 "
                      "RETURNING lower(k1), k2, grp, val, score",
                      k1, k2, grp, val, sc);
        } else if (kind == 1) {
            /* UPSERT ON CONFLICT(k1, k2) DO NOTHING RETURNING * */
            sb_printf(&sql,
                      "INSERT INTO wr VALUES (%s, %d, %s, %d, %.1f) "
                      "ON CONFLICT(k1, k2) DO NOTHING RETURNING lower(k1), k2, grp, val",
                      k1, k2, grp, val, sc);
        } else if (kind == 2) {
            /* INSERT OR REPLACE */
            sb_printf(&sql, "INSERT OR REPLACE INTO wr VALUES (%s, %d, %s, %d, %.1f)",
                      k1, k2, grp, val, sc);
        } else if (kind == 3) {
            /* UPDATE non-PK indexed columns */
            sb_printf(&sql, "UPDATE wr SET val = COALESCE(val, 0) + %d, grp = %s WHERE grp = %s OR val < %d",
                      rng_int(r, -3, 6), wr_grps[rng_u64(r, 5)], wr_grps[rng_u64(r, 4)], rng_int(r, -5, 5));
        } else if (kind == 4) {
            /* PK update on WITHOUT ROWID (moves clustered key + rewrites secondary indexes) */
            sb_printf(&sql, "UPDATE wr SET k2 = k2 + 100, val = COALESCE(val, 0) + 1 WHERE k1 = %s AND k2 = (SELECT MIN(k2) FROM wr WHERE k1 = %s)",
                      wr_keys[rng_u64(r, 5)], wr_keys[rng_u64(r, 5)]);
        } else {
            /* DELETE by composite PK or secondary index */
            if (rng_prob(r, 1, 2))
                sb_printf(&sql, "DELETE FROM wr WHERE k1 = %s AND k2 <= %d", k1, rng_int(r, 5, 25));
            else
                sb_printf(&sql, "DELETE FROM wr WHERE grp = %s AND val > %d", wr_grps[rng_u64(r, 4)], rng_int(r, 5, 20));
        }

        sb_append(&log, sql.data); sb_append(&log, ";\n");
        ctx_set("diff_wr_dml", cfg->seed, round, op, FAM_WITHOUT_ROWID_GEN, sql.data, (int)sql.len);
        if (!diff_feature_exec_cmp(mvcc_db, sys, sys_db, round, FAM_WITHOUT_ROWID_GEN,
                                   "wr_dml", sql.data, log.data, false, true, stats, cfg)) {
            break;
        }
    }

    /* 8 randomized DML ops + optional ALTER ADD VIRTUAL on GENERATED table gc */
    bool added_w = false;
    if (has_gen) {
        for (int op = 0; op < 8; op++) {
            sb_reset(&sql);
            if (op == 4 && rng_prob(r, 2, 3)) {
                sb_append(&sql, "ALTER TABLE gc ADD COLUMN w INTEGER GENERATED ALWAYS AS (v - COALESCE(a, 0)) VIRTUAL");
                added_w = true;
            } else if (op % 4 == 0) {
                int id = next_gc_id++;
                sb_printf(&sql, "INSERT INTO gc(id, a, b, tag) VALUES (%d, %d, %d, %s) RETURNING id, a, b, s, v, label",
                          id, rng_int(r, -12, 25), rng_int(r, -12, 25), gc_tags[rng_u64(r, 5)]);
            } else if (op % 4 == 1) {
                int id = rng_int(r, 1, next_gc_id - 1);
                sb_printf(&sql,
                          "INSERT INTO gc(id, a, b, tag) VALUES (%d, %d, %d, %s) "
                          "ON CONFLICT(id) DO UPDATE SET a = excluded.a, b = COALESCE(gc.b, 0) + excluded.b, tag = excluded.tag "
                          "RETURNING id, a, b, s, v, label",
                          id, rng_int(r, -10, 20), rng_int(r, -5, 15), gc_tags[rng_u64(r, 5)]);
            } else if (op % 4 == 2) {
                sb_printf(&sql, "UPDATE gc SET a = COALESCE(a, 0) + %d, tag = %s WHERE s <= %d",
                          rng_int(r, -4, 8), gc_tags[rng_u64(r, 5)], rng_int(r, -5, 15));
            } else {
                sb_printf(&sql, "DELETE FROM gc WHERE v >= %d", rng_int(r, 35, 70));
            }
            sb_append(&log, sql.data); sb_append(&log, ";\n");
            ctx_set("diff_gc_dml", cfg->seed, round, op, FAM_WITHOUT_ROWID_GEN, sql.data, (int)sql.len);
            if (!diff_feature_exec_cmp(mvcc_db, sys, sys_db, round, FAM_WITHOUT_ROWID_GEN,
                                       "gc_dml", sql.data, log.data, false, true, stats, cfg)) {
                break;
            }
        }
    }

    /* Cold reopen on object-store mode before SELECT parity, plus PRAGMA integrity_check */
    if (cfg->object_store) {
        sqlite3_close(mvcc_db);
        mvcc_db = NULL;
        if (sqlite3_open_v2(wr_obj_uri, &mvcc_db,
                            SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL) != SQLITE_OK || !mvcc_db) abort();
    }
    diff_feature_exec_cmp(mvcc_db, sys, sys_db, round, FAM_WITHOUT_ROWID_GEN,
                          "wr_integrity_check", "PRAGMA integrity_check",
                          log.data, true, false, stats, cfg);

    /* Differential SELECT parity on WITHOUT ROWID table wr */
    diff_feature_exec_cmp(mvcc_db, sys, sys_db, round, FAM_WITHOUT_ROWID_GEN,
                          "wr_order_pk",
                          "SELECT lower(k1), k2, grp, val, score FROM wr ORDER BY lower(k1) ASC, k2 DESC",
                          log.data, true, false, stats, cfg);
    diff_feature_exec_cmp(mvcc_db, sys, sys_db, round, FAM_WITHOUT_ROWID_GEN,
                          "wr_order_rev",
                          "SELECT lower(k1), k2, grp, val FROM wr ORDER BY lower(k1) DESC, k2 ASC",
                          log.data, true, false, stats, cfg);
    {
        sb_reset(&sql);
        sb_printf(&sql, "SELECT lower(k1), k2, grp, val FROM wr WHERE k1 = %s AND k2 >= %d ORDER BY k2 DESC",
                  wr_keys[rng_u64(r, 5)], rng_int(r, 0, 15));
        diff_feature_exec_cmp(mvcc_db, sys, sys_db, round, FAM_WITHOUT_ROWID_GEN,
                              "wr_pk_prefix_range", sql.data, log.data, true, false, stats, cfg);

        sb_reset(&sql);
        sb_printf(&sql, "SELECT lower(k1), k2, grp, val FROM wr WHERE grp = %s ORDER BY val DESC, lower(k1) ASC, k2 DESC",
                  wr_grps[rng_u64(r, 4)]);
        diff_feature_exec_cmp(mvcc_db, sys, sys_db, round, FAM_WITHOUT_ROWID_GEN,
                              "wr_sec_idx_grp", sql.data, log.data, true, false, stats, cfg);

        diff_feature_exec_cmp(mvcc_db, sys, sys_db, round, FAM_WITHOUT_ROWID_GEN,
                              "wr_group_by",
                              "SELECT grp, COUNT(*), SUM(val), MIN(k2), MAX(k2) FROM wr GROUP BY grp ORDER BY 1 ASC",
                              log.data, true, false, stats, cfg);
    }

    /* Differential SELECT parity on GENERATED table gc & cross-table JOIN */
    if (has_gen) {
        const char *gc_full = added_w
            ? "SELECT id, a, b, tag, s, v, label, w FROM gc ORDER BY id ASC"
            : "SELECT id, a, b, tag, s, v, label FROM gc ORDER BY id ASC";
        diff_feature_exec_cmp(mvcc_db, sys, sys_db, round, FAM_WITHOUT_ROWID_GEN,
                              "gc_full_scan", gc_full, log.data, true, false, stats, cfg);

        sb_reset(&sql);
        sb_printf(&sql, "SELECT id, s, v, label FROM gc WHERE v >= %d ORDER BY v DESC, id ASC", rng_int(r, -5, 25));
        diff_feature_exec_cmp(mvcc_db, sys, sys_db, round, FAM_WITHOUT_ROWID_GEN,
                              "gc_idx_virtual", sql.data, log.data, true, false, stats, cfg);

        sb_reset(&sql);
        sb_printf(&sql, "SELECT id, s, v FROM gc WHERE s BETWEEN %d AND %d ORDER BY s ASC, id ASC",
                  rng_int(r, -15, 5), rng_int(r, 10, 35));
        diff_feature_exec_cmp(mvcc_db, sys, sys_db, round, FAM_WITHOUT_ROWID_GEN,
                              "gc_idx_stored", sql.data, log.data, true, false, stats, cfg);

        diff_feature_exec_cmp(mvcc_db, sys, sys_db, round, FAM_WITHOUT_ROWID_GEN,
                              "gc_idx_label",
                              "SELECT id, label FROM gc WHERE label >= 'a' AND label <= 'z' ORDER BY label ASC, id ASC",
                              log.data, true, false, stats, cfg);

        diff_feature_exec_cmp(mvcc_db, sys, sys_db, round, FAM_WITHOUT_ROWID_GEN,
                              "wr_join_gc",
                              "SELECT lower(wr.k1), wr.k2, gc.id, gc.s, gc.v "
                              "FROM wr JOIN gc ON wr.val = gc.s "
                              "ORDER BY lower(wr.k1) ASC, wr.k2 ASC, gc.id ASC",
                              log.data, true, false, stats, cfg);
    }

    sb_free(&sql);
    sb_free(&log);
    sqlite3_close(mvcc_db);
    sys->close(sys_db);
}

/* --- Family 14: ATTACH_MULTI_DB_TX ---
 * Tests ATTACH DATABASE ':memory:' AS aux_diff, tables & indexes in main and
 * aux_diff, atomic multi-DB BEGIN/INSERT/UPDATE/SAVEPOINT/ROLLBACK TO/COMMIT/
 * ROLLBACK, transactional aux DDL, cross-DB TEMP trigger rollback, cross-DB
 * JOIN/subquery parity, and DETACH DATABASE aux_diff. */
static void run_diff_attach_multi_db_tx(Rng *r, SysSqlite *sys, int round,
                                        DiffStats *stats, const Config *cfg) {
    sqlite3 *mvcc_db = NULL;
    sys_sqlite3 *sys_db = NULL;
    char wr_obj_uri[256] = {0};
    if (cfg->object_store) {
        snprintf(wr_obj_uri, sizeof(wr_obj_uri), "mem://fuzz_wr_%016" PRIx64 "_%d/db", cfg->seed, round);
        if (sqlite3_open_v2(wr_obj_uri, &mvcc_db,
                            SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL) != SQLITE_OK || !mvcc_db) abort();
    } else {
        if (sqlite3_open(":memory:", &mvcc_db) != SQLITE_OK || !mvcc_db) abort();
    }
    if (sys->open(":memory:", &sys_db) != SQLITE_OK || !sys_db) abort();

    StrBuf sql, log;
    sb_init(&sql);
    sb_init(&log);

    bool ok = true;
    ok &= diff_feature_exec_cmp(mvcc_db, sys, sys_db, round, FAM_ATTACH_MULTI_DB,
                                "attach_aux", "ATTACH DATABASE ':memory:' AS aux_diff",
                                "", true, false, stats, cfg);
    sb_append(&log, "ATTACH DATABASE ':memory:' AS aux_diff;\n");

    if (ok) {
        ok &= exec_both_setup(mvcc_db, sys, sys_db,
            "CREATE TABLE main.m_acct ("
            "id INTEGER PRIMARY KEY, "
            "code TEXT UNIQUE NOT NULL, "
            "bal INTEGER NOT NULL CHECK (bal >= -500), "
            "grp TEXT)", &log);
        ok &= exec_both_setup(mvcc_db, sys, sys_db,
            "CREATE INDEX main.idx_m_grp ON m_acct(grp)", &log);
        ok &= exec_both_setup(mvcc_db, sys, sys_db,
            "CREATE TABLE aux_diff.a_led ("
            "id INTEGER PRIMARY KEY, "
            "mid INTEGER, "
            "delta INTEGER NOT NULL, "
            "note TEXT)", &log);
        ok &= exec_both_setup(mvcc_db, sys, sys_db,
            "CREATE INDEX aux_diff.idx_a_mid ON a_led(mid)", &log);
    }

    bool use_cross_trig = rng_prob(r, 1, 2);
    if (ok && use_cross_trig) {
        ok &= exec_both_setup(mvcc_db, sys, sys_db,
            "CREATE TEMP TRIGGER tr_m_ins AFTER INSERT ON m_acct "
            "BEGIN INSERT INTO a_led(mid, delta, note) VALUES (NEW.id, NEW.bal, 'trig_ins'); END",
            &log);
    }

    int next_mid = 1;
    static const char *const grps[] = {"'g0'", "'g1'", "'g2'", "NULL"};
    for (int i = 0; i < 6 && ok; i++) {
        int id = next_mid++;
        int bal = rng_int(r, 50, 300);
        sb_reset(&sql);
        sb_printf(&sql, "INSERT INTO main.m_acct VALUES (%d, 'c%d', %d, %s)",
                  id, id, bal, grps[rng_u64(r, 4)]);
        ok &= exec_both_setup(mvcc_db, sys, sys_db, sql.data, &log);
        sb_reset(&sql);
        sb_printf(&sql, "INSERT INTO aux_diff.a_led(mid, delta, note) VALUES (%d, %d, 'seed_%d')",
                  id, rng_int(r, -25, 50), id);
        ok &= exec_both_setup(mvcc_db, sys, sys_db, sql.data, &log);
    }

    if (!ok) {
        QueryResult rm, rs;
        qr_init(&rm); qr_init(&rs);
        record_feature_result(stats, cfg, round, FAM_ATTACH_MULTI_DB, "setup_failed",
                              sql.data, log.data, &rm, &rs, CMP_MVCC_ERR_SYS_OK, 0);
        sb_free(&sql); sb_free(&log);
        sqlite3_close(mvcc_db); sys->close(sys_db);
        return;
    }

    /* Scenario 1: Atomic multi-DB BEGIN / INSERT / UPDATE / COMMIT */
    {
        int tid = rng_int(r, 1, next_mid - 1);
        int nid = next_mid++;
        int dlt = rng_int(r, 10, 80);
        char s1[160], s2[160], s3[160];
        snprintf(s1, sizeof(s1), "UPDATE main.m_acct SET bal = bal + %d WHERE id = %d", dlt, tid);
        snprintf(s2, sizeof(s2), "INSERT INTO aux_diff.a_led(mid, delta, note) VALUES (%d, %d, 'commit_upd')", tid, dlt);
        snprintf(s3, sizeof(s3), "INSERT INTO main.m_acct VALUES (%d, 'c%d', %d, 'g1')", nid, nid, dlt * 2);
        const char *seq[] = {"BEGIN", s1, s2, s3, "COMMIT"};
        for (size_t i = 0; i < 5 && ok; i++) {
            sb_append(&log, seq[i]); sb_append(&log, ";\n");
            ok &= diff_feature_exec_cmp(mvcc_db, sys, sys_db, round, FAM_ATTACH_MULTI_DB,
                                        "multi_commit", seq[i], log.data, true, true, stats, cfg);
        }
    }

    /* Scenario 2: Atomic multi-DB BEGIN / INSERT / UPDATE / DELETE / ROLLBACK */
    if (ok) {
        int tid = rng_int(r, 1, next_mid - 1);
        int nid = next_mid++;
        char s1[160], s2[160], s3[160];
        snprintf(s1, sizeof(s1), "UPDATE main.m_acct SET bal = bal - 40 WHERE id = %d", tid);
        snprintf(s2, sizeof(s2), "INSERT INTO aux_diff.a_led(mid, delta, note) VALUES (%d, -40, 'rb_row')", tid);
        snprintf(s3, sizeof(s3), "INSERT INTO main.m_acct VALUES (%d, 'rb_%d', 123, 'g2')", nid, nid);
        const char *seq[] = {
            "BEGIN", s1, s2, s3,
            "DELETE FROM aux_diff.a_led WHERE id = (SELECT MIN(id) FROM aux_diff.a_led)",
            "ROLLBACK"
        };
        for (size_t i = 0; i < 6 && ok; i++) {
            sb_append(&log, seq[i]); sb_append(&log, ";\n");
            ok &= diff_feature_exec_cmp(mvcc_db, sys, sys_db, round, FAM_ATTACH_MULTI_DB,
                                        "multi_rollback", seq[i], log.data, true, true, stats, cfg);
        }
    }

    /* Scenario 3: Multi-DB nested SAVEPOINT sp1 / sp2 + ROLLBACK TO + COMMIT */
    if (ok) {
        int t1 = rng_int(r, 1, 3);
        int t2 = rng_int(r, 4, 6);
        bool rb_sp1 = rng_prob(r, 1, 2);
        char s1[160], s2[160], s3[160], s4[160], s5[160], s6[160];
        snprintf(s1, sizeof(s1), "UPDATE main.m_acct SET bal = bal + 15 WHERE id = %d", t1);
        snprintf(s2, sizeof(s2), "INSERT INTO aux_diff.a_led(mid, delta, note) VALUES (%d, 15, 'outer_tx')", t1);
        snprintf(s3, sizeof(s3), "UPDATE main.m_acct SET bal = bal + 33 WHERE id = %d", t2);
        snprintf(s4, sizeof(s4), "INSERT INTO aux_diff.a_led(mid, delta, note) VALUES (%d, 33, 'sp1_row')", t2);
        snprintf(s5, sizeof(s5), "UPDATE main.m_acct SET bal = bal + 77 WHERE id = %d", t1);
        snprintf(s6, sizeof(s6), "INSERT INTO aux_diff.a_led(mid, delta, note) VALUES (%d, 77, 'sp2_row')", t1);
        const char *seq_rb1[] = {
            "BEGIN", s1, s2, "SAVEPOINT sp1", s3, s4, "SAVEPOINT sp2", s5, s6,
            "ROLLBACK TO sp2", "RELEASE sp2", "ROLLBACK TO sp1", "RELEASE sp1", "COMMIT"
        };
        const char *seq_keep1[] = {
            "BEGIN", s1, s2, "SAVEPOINT sp1", s3, s4, "SAVEPOINT sp2", s5, s6,
            "ROLLBACK TO sp2", "RELEASE sp2", "RELEASE sp1", "COMMIT"
        };
        const char *const *seq = rb_sp1 ? seq_rb1 : seq_keep1;
        size_t nseq = rb_sp1 ? 14 : 13;
        for (size_t i = 0; i < nseq && ok; i++) {
            sb_append(&log, seq[i]); sb_append(&log, ";\n");
            ok &= diff_feature_exec_cmp(mvcc_db, sys, sys_db, round, FAM_ATTACH_MULTI_DB,
                                        "multi_savepoint", seq[i], log.data, true, true, stats, cfg);
        }
    }

    /* Scenario 4: Multi-DB transactional DDL on aux_diff with SAVEPOINT + ROLLBACK/COMMIT */
    if (ok) {
        bool keep_ddl = rng_prob(r, 1, 2);
        const char *seq[] = {
            "BEGIN",
            "CREATE TABLE aux_diff.tx_aux (k INTEGER PRIMARY KEY, v TEXT)",
            "INSERT INTO aux_diff.tx_aux VALUES (1, 'one'), (2, 'two')",
            "SAVEPOINT sp_ddl",
            "DROP TABLE aux_diff.tx_aux",
            "ROLLBACK TO sp_ddl",
            "RELEASE sp_ddl",
            keep_ddl ? "COMMIT" : "ROLLBACK"
        };
        for (size_t i = 0; i < 8 && ok; i++) {
            sb_append(&log, seq[i]); sb_append(&log, ";\n");
            ok &= diff_feature_exec_cmp(mvcc_db, sys, sys_db, round, FAM_ATTACH_MULTI_DB,
                                        "multi_aux_ddl", seq[i], log.data, true, true, stats, cfg);
        }
        if (ok) {
            diff_feature_exec_cmp(mvcc_db, sys, sys_db, round, FAM_ATTACH_MULTI_DB,
                                  "aux_master_check",
                                  "SELECT type, name FROM aux_diff.sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name",
                                  log.data, true, false, stats, cfg);
        }
    }

    /* Scenario 5: Statement-level rollback on CHECK constraint error inside multi-DB tx */
    if (ok) {
        int bad_id = next_mid++;
        char s_aux[160], s_bad[160];
        snprintf(s_aux, sizeof(s_aux), "INSERT INTO aux_diff.a_led(mid, delta, note) VALUES (1, 9, 'keep_before_err')");
        snprintf(s_bad, sizeof(s_bad), "INSERT INTO main.m_acct VALUES (%d, 'bad_%d', -999, 'g0')", bad_id, bad_id);
        const char *seq[] = {"BEGIN", s_aux, s_bad, "COMMIT"};
        for (size_t i = 0; i < 4 && ok; i++) {
            sb_append(&log, seq[i]); sb_append(&log, ";\n");
            ok &= diff_feature_exec_cmp(mvcc_db, sys, sys_db, round, FAM_ATTACH_MULTI_DB,
                                        "multi_stmt_err_rb", seq[i], log.data, true, true, stats, cfg);
        }
    }

    /* Cross-DB JOIN & subquery queries */
    if (ok) {
        static const char *const cross_qs[] = {
            ("SELECT m.id, m.code, m.bal, a.id, a.delta, a.note "
             "FROM main.m_acct AS m INNER JOIN aux_diff.a_led AS a ON m.id = a.mid "
             "ORDER BY m.id ASC, a.id ASC"),
            ("SELECT m.id, m.bal, COUNT(a.id), COALESCE(SUM(a.delta), 0) "
             "FROM main.m_acct AS m LEFT JOIN aux_diff.a_led AS a ON m.id = a.mid "
             "GROUP BY m.id ORDER BY m.id ASC"),
            ("SELECT id, code, bal FROM main.m_acct "
             "WHERE id IN (SELECT mid FROM aux_diff.a_led WHERE delta > 0) "
             "ORDER BY id ASC"),
            ("SELECT m.id, m.bal + COALESCE((SELECT SUM(a.delta) FROM aux_diff.a_led AS a WHERE a.mid = m.id), 0) "
             "FROM main.m_acct AS m ORDER BY m.id ASC")
        };
        for (size_t i = 0; i < sizeof(cross_qs) / sizeof(cross_qs[0]); i++) {
            ctx_set("diff_attach_join", cfg->seed, round, (int)i, FAM_ATTACH_MULTI_DB,
                    cross_qs[i], (int)strlen(cross_qs[i]));
            diff_feature_exec_cmp(mvcc_db, sys, sys_db, round, FAM_ATTACH_MULTI_DB,
                                  "cross_db_join", cross_qs[i], log.data, true, false, stats, cfg);
        }
    }

    /* DETACH DATABASE aux_diff + post-DETACH parity */
    if (ok) {
        sb_append(&log, "DETACH DATABASE aux_diff;\n");
        ok &= diff_feature_exec_cmp(mvcc_db, sys, sys_db, round, FAM_ATTACH_MULTI_DB,
                                    "detach_aux", "DETACH DATABASE aux_diff",
                                    log.data, true, false, stats, cfg);
        if (ok) {
            diff_feature_exec_cmp(mvcc_db, sys, sys_db, round, FAM_ATTACH_MULTI_DB,
                                  "post_detach_absent", "SELECT * FROM aux_diff.a_led",
                                  log.data, true, false, stats, cfg);
            diff_feature_exec_cmp(mvcc_db, sys, sys_db, round, FAM_ATTACH_MULTI_DB,
                                  "post_detach_main",
                                  "SELECT id, code, bal, grp FROM main.m_acct ORDER BY id ASC",
                                  log.data, true, false, stats, cfg);
        }
    }

    sb_free(&sql);
    sb_free(&log);
    sqlite3_close(mvcc_db);
    sys->close(sys_db);
}

/* --- Family 15: OBJ_STORE_BRANCH_PARITY ---
 * Runs randomized DDL + DML + queries on a unique mem:// object-storage URI
 * alongside reference system SQLite DBs for main, branch `feat`, and snapshot
 * `s0`, exercising inline-delta + multi-row bulk commits, compaction, cold
 * reopen of all 3 refs, differential SELECT parity, and branch/snapshot sweep. */
static bool obj_seed_all(sqlite3 *mvcc_main, SysSqlite *sys,
                         sys_sqlite3 *ref_main, sys_sqlite3 *ref_feat, sys_sqlite3 *ref_snap,
                         const char *sql, StrBuf *log) {
    if (log) {
        sb_append(log, sql);
        sb_append(log, ";\n");
    }
    QueryResult rm, r1, r2, r3;
    run_mvcc_query(mvcc_main, sql, &rm);
    run_sys_query(sys, ref_main, sql, &r1);
    run_sys_query(sys, ref_feat, sql, &r2);
    run_sys_query(sys, ref_snap, sql, &r3);
    bool ok = (rm.rc == SQLITE_OK && r1.rc == SQLITE_OK && r2.rc == SQLITE_OK && r3.rc == SQLITE_OK);
    qr_free(&rm); qr_free(&r1); qr_free(&r2); qr_free(&r3);
    return ok;
}

static bool obj_run_branch_workload(Rng *r, sqlite3 *mvcc_db, SysSqlite *sys, sys_sqlite3 *ref_db,
                                    const char *tag, int id_base, int next_tag_base,
                                    int round, DiffStats *stats, const Config *cfg, StrBuf *log) {
    static const char *const grps[] = {"'g0'", "'g1'", "'g2'", "'g3'", "NULL"};
    StrBuf sql;
    sb_init(&sql);
    bool ok = true;

    /* 1. Single-row inline-delta autocommit DML */
    int nid = id_base;
    int tid = next_tag_base;
    for (int i = 0; i < 6 && ok; i++) {
        sb_reset(&sql);
        if (i == 0 || i == 1) {
            sb_printf(&sql, "INSERT INTO items VALUES (%d, %d, %s, %.2f, '%s_inline_%d')",
                      nid++, rng_int(r, -50, 100), grps[rng_u64(r, 5)],
                      (double)rng_int(r, -40, 40) * 0.25, tag, i);
        } else if (i == 2) {
            sb_printf(&sql, "UPDATE items SET k = COALESCE(k, 0) + %d, note = '%s_upd_%d' WHERE id = %d",
                      rng_int(r, -10, 20), tag, i, rng_int(r, 1, 25));
        } else if (i == 3) {
            sb_printf(&sql, "DELETE FROM items WHERE id = %d", rng_int(r, 1, 25));
        } else if (i == 4) {
            sb_printf(&sql, "INSERT OR REPLACE INTO items VALUES (%d, %d, %s, %.2f, '%s_repl_%d')",
                      rng_int(r, 1, 30), rng_int(r, -30, 80), grps[rng_u64(r, 4)],
                      (double)rng_int(r, -20, 60) * 0.5, tag, i);
        } else {
            sb_printf(&sql, "INSERT INTO tags VALUES (%d, %d, '%s_t_%d')",
                      tid++, rng_int(r, 1, 30), tag, i);
        }
        sb_append(log, sql.data); sb_append(log, ";\n");
        ctx_set("diff_obj_inline", cfg->seed, round, i, FAM_OBJ_STORE_BRANCH, sql.data, (int)sql.len);
        ok &= diff_feature_exec_cmp(mvcc_db, sys, ref_db, round, FAM_OBJ_STORE_BRANCH,
                                    tag, sql.data, log->data, true, true, stats, cfg);
    }

    /* 2. Multi-row bulk transaction (flushes CoW segments to object storage) */
    if (ok) {
        ok &= exec_both_setup(mvcc_db, sys, ref_db, "BEGIN", log);
        int bulk_n = rng_int(r, 25, 40);
        for (int i = 0; i < bulk_n && ok; i++) {
            sb_reset(&sql);
            int roll = (int)rng_u64(r, 10);
            if (roll < 6) {
                sb_printf(&sql, "INSERT INTO items VALUES (%d, ", nid++);
                if (rng_prob(r, 1, 10)) sb_append(&sql, "NULL"); else sb_printf(&sql, "%d", rng_int(r, -80, 120));
                sb_printf(&sql, ", %s, %.2f, '%s_bulk_%03d_payload_0123456789')",
                          grps[rng_u64(r, 5)], (double)rng_int(r, -100, 100) * 0.25, tag, i);
            } else if (roll < 8) {
                sb_printf(&sql, "UPDATE items SET k = COALESCE(k, 0) + %d, grp = %s WHERE id = %d",
                          rng_int(r, -5, 15), grps[rng_u64(r, 5)], rng_int(r, 1, 30));
            } else {
                sb_printf(&sql, "DELETE FROM items WHERE id = %d", rng_int(r, 1, 30));
            }
            ok &= exec_both_setup(mvcc_db, sys, ref_db, sql.data, log);
        }
        for (int i = 0; i < 8 && ok; i++) {
            sb_reset(&sql);
            sb_printf(&sql, "INSERT INTO tags VALUES (%d, %d, '%s_bt_%d')",
                      tid++, rng_prob(r, 1, 2) ? rng_int(r, 1, 30) : rng_int(r, id_base, nid - 1), tag, i);
            ok &= exec_both_setup(mvcc_db, sys, ref_db, sql.data, log);
        }
        if (ok) {
            ok &= diff_feature_exec_cmp(mvcc_db, sys, ref_db, round, FAM_OBJ_STORE_BRANCH,
                                        "bulk_commit", "COMMIT", log->data, true, false, stats, cfg);
        }
    }

    /* 3. Additional single-row inline-delta commits on top of flushed CoW segments */
    for (int i = 0; i < 4 && ok; i++) {
        sb_reset(&sql);
        if (i < 2) {
            sb_printf(&sql, "INSERT INTO items VALUES (%d, %d, %s, 7.5, '%s_tail_%d')",
                      nid++, rng_int(r, -20, 60), grps[rng_u64(r, 4)], tag, i);
        } else if (i == 2) {
            sb_printf(&sql, "UPDATE items SET note = '%s_tail_upd' WHERE id = %d", tag, id_base);
        } else {
            sb_printf(&sql, "DELETE FROM tags WHERE id = %d", rng_int(r, 1, 15));
        }
        sb_append(log, sql.data); sb_append(log, ";\n");
        ok &= diff_feature_exec_cmp(mvcc_db, sys, ref_db, round, FAM_OBJ_STORE_BRANCH,
                                    "post_bulk_inline", sql.data, log->data, true, true, stats, cfg);
    }

    sb_free(&sql);
    return ok;
}

static void obj_compare_ref_queries(Rng *r, sqlite3 *mvcc_db, SysSqlite *sys, sys_sqlite3 *ref_db,
                                    const char *ref_label, int round, DiffStats *stats,
                                    const Config *cfg, const char *log_data) {
    StrBuf sql;
    sb_init(&sql);
    int k_thr = rng_int(r, -30, 30);
    int k_hi = rng_int(r, 10, 90);
    static const char *const grps[] = {"'g0'", "'g1'", "'g2'", "'g3'"};
    const char *grp = grps[rng_u64(r, 4)];

    diff_feature_exec_cmp(mvcc_db, sys, ref_db, round, FAM_OBJ_STORE_BRANCH,
                          ref_label,
                          "SELECT id, k, grp, val, note FROM items ORDER BY id ASC",
                          log_data, true, false, stats, cfg);

    sb_reset(&sql);
    sb_printf(&sql, "SELECT id, k, grp, val FROM items WHERE k >= %d ORDER BY k DESC, id ASC", k_thr);
    diff_feature_exec_cmp(mvcc_db, sys, ref_db, round, FAM_OBJ_STORE_BRANCH,
                          ref_label, sql.data, log_data, true, false, stats, cfg);

    sb_reset(&sql);
    sb_printf(&sql, "SELECT id, k, grp FROM items WHERE grp = %s AND k <= %d ORDER BY k DESC, id ASC", grp, k_hi);
    diff_feature_exec_cmp(mvcc_db, sys, ref_db, round, FAM_OBJ_STORE_BRANCH,
                          ref_label, sql.data, log_data, true, false, stats, cfg);

    diff_feature_exec_cmp(mvcc_db, sys, ref_db, round, FAM_OBJ_STORE_BRANCH,
                          ref_label,
                          "SELECT grp, COUNT(*), SUM(k), TOTAL(val), MIN(id), MAX(k) FROM items GROUP BY grp ORDER BY 1 ASC",
                          log_data, true, false, stats, cfg);

    diff_feature_exec_cmp(mvcc_db, sys, ref_db, round, FAM_OBJ_STORE_BRANCH,
                          ref_label,
                          "SELECT i.id, i.k, COUNT(t.id), COALESCE(MIN(t.label), '') "
                          "FROM items AS i LEFT JOIN tags AS t ON i.id = t.item_id "
                          "WHERE i.k IS NOT NULL GROUP BY i.id ORDER BY i.id ASC",
                          log_data, true, false, stats, cfg);

    diff_feature_exec_cmp(mvcc_db, sys, ref_db, round, FAM_OBJ_STORE_BRANCH,
                          ref_label,
                          "SELECT i.id, i.grp, t.id, t.label "
                          "FROM items AS i INNER JOIN tags AS t ON i.id = t.item_id "
                          "ORDER BY i.id ASC, t.id ASC",
                          log_data, true, false, stats, cfg);

    sb_free(&sql);
}

static void run_diff_obj_store_branch_parity(Rng *r, SysSqlite *sys, int round,
                                             DiffStats *stats, const Config *cfg) {
    char base_uri[256], feat_uri[256], snap_uri[256];
    snprintf(base_uri, sizeof(base_uri), "mem://fuzz_diff_%016" PRIx64 "_%d/db", cfg->seed, round);
    snprintf(feat_uri, sizeof(feat_uri), "%s?branch=feat", base_uri);
    snprintf(snap_uri, sizeof(snap_uri), "%s?snapshot=s0", base_uri);

    db_engine *eng_main = NULL, *eng_feat = NULL, *eng_snap = NULL;
    db_conn *c_main = NULL, *c_feat = NULL, *c_snap = NULL;
    sys_sqlite3 *ref_main = NULL, *ref_feat = NULL, *ref_snap = NULL;

    StrBuf sql, log;
    sb_init(&sql);
    sb_init(&log);

    if (db_engine_open(base_uri, 0, &eng_main) != DB_OK || !eng_main ||
        db_conn_open(eng_main, NULL, &c_main) != DB_OK || !c_main) {
        QueryResult rm, rs;
        qr_init(&rm); qr_init(&rs);
        rm.rc = SQLITE_CANTOPEN;
        record_feature_result(stats, cfg, round, FAM_OBJ_STORE_BRANCH, "open_main_failed",
                              base_uri, "", &rm, &rs, CMP_MVCC_ERR_SYS_OK, 0);
        goto cleanup;
    }
    if (sys->open(":memory:", &ref_main) != SQLITE_OK || !ref_main ||
        sys->open(":memory:", &ref_feat) != SQLITE_OK || !ref_feat ||
        sys->open(":memory:", &ref_snap) != SQLITE_OK || !ref_snap) {
        abort();
    }

    sqlite3 *mvcc_main = db_conn_sqlite3(c_main);
    bool wr_items = rng_prob(r, 1, 2);
    bool wr_items_desc = wr_items && rng_prob(r, 1, 2);
    bool wr_tags = rng_prob(r, 1, 2);
    bool ok = true;
    ok &= obj_seed_all(mvcc_main, sys, ref_main, ref_feat, ref_snap,
        wr_items
            ? (wr_items_desc
                ? "CREATE TABLE items (id INTEGER, k INTEGER, grp TEXT, val REAL, note TEXT, PRIMARY KEY (id DESC)) WITHOUT ROWID"
                : "CREATE TABLE items (id INTEGER PRIMARY KEY, k INTEGER, grp TEXT, val REAL, note TEXT) WITHOUT ROWID")
            : "CREATE TABLE items (id INTEGER PRIMARY KEY, k INTEGER, grp TEXT, val REAL, note TEXT)", &log);
    ok &= obj_seed_all(mvcc_main, sys, ref_main, ref_feat, ref_snap,
        "CREATE INDEX idx_items_k ON items(k)", &log);
    ok &= obj_seed_all(mvcc_main, sys, ref_main, ref_feat, ref_snap,
        "CREATE INDEX idx_items_gn ON items(grp, k DESC)", &log);
    ok &= obj_seed_all(mvcc_main, sys, ref_main, ref_feat, ref_snap,
        wr_tags
            ? "CREATE TABLE tags (id INTEGER, item_id INTEGER NOT NULL, label TEXT, PRIMARY KEY (item_id, id DESC)) WITHOUT ROWID"
            : "CREATE TABLE tags (id INTEGER PRIMARY KEY, item_id INTEGER, label TEXT)", &log);
    ok &= obj_seed_all(mvcc_main, sys, ref_main, ref_feat, ref_snap,
        "CREATE INDEX idx_tags_iid ON tags(item_id)", &log);

    /* Bulk seed initial rows into main (and all 3 reference DBs) */
    static const char *const grps[] = {"'g0'", "'g1'", "'g2'", "'g3'", "NULL"};
    int n_seed = rng_int(r, 30, 50);
    if (ok) ok &= obj_seed_all(mvcc_main, sys, ref_main, ref_feat, ref_snap, "BEGIN", &log);
    for (int i = 1; i <= n_seed && ok; i++) {
        sb_reset(&sql);
        sb_printf(&sql, "INSERT INTO items VALUES (%d, ", i);
        if (rng_prob(r, 1, 10)) sb_append(&sql, "NULL"); else sb_printf(&sql, "%d", rng_int(r, -50, 100));
        sb_printf(&sql, ", %s, %.2f, 'seed_%03d_abcdefghij')",
                  grps[rng_u64(r, 5)], (double)rng_int(r, -60, 60) * 0.25, i);
        ok &= obj_seed_all(mvcc_main, sys, ref_main, ref_feat, ref_snap, sql.data, &log);
    }
    int n_tags = rng_int(r, 15, 25);
    for (int i = 1; i <= n_tags && ok; i++) {
        sb_reset(&sql);
        sb_printf(&sql, "INSERT INTO tags VALUES (%d, %d, 'tag_%02d')", i, rng_int(r, 1, n_seed), i);
        ok &= obj_seed_all(mvcc_main, sys, ref_main, ref_feat, ref_snap, sql.data, &log);
    }
    if (ok) ok &= obj_seed_all(mvcc_main, sys, ref_main, ref_feat, ref_snap, "COMMIT", &log);

    /* Add 3 single-row inline-delta commits BEFORE forking feat / snap s0 */
    for (int i = 0; i < 3 && ok; i++) {
        sb_reset(&sql);
        sb_printf(&sql, "INSERT INTO items VALUES (%d, %d, %s, 1.25, 'pre_fork_delta_%d')",
                  100 + i, rng_int(r, -10, 40), grps[rng_u64(r, 4)], i);
        ok &= obj_seed_all(mvcc_main, sys, ref_main, ref_feat, ref_snap, sql.data, &log);
    }

    if (!ok) {
        QueryResult rm, rs;
        qr_init(&rm); qr_init(&rs);
        record_feature_result(stats, cfg, round, FAM_OBJ_STORE_BRANCH, "seed_failed",
                              sql.data, log.data, &rm, &rs, CMP_MVCC_ERR_SYS_OK, 0);
        goto cleanup;
    }

    /* Fork branch `feat` and create immutable snapshot `s0` */
    if (db_engine_branch_create(eng_main, "feat", DB_REF_BRANCH, "main") != DB_OK) {
        QueryResult rm, rs;
        qr_init(&rm); qr_init(&rs);
        rm.rc = SQLITE_ERROR;
        record_feature_result(stats, cfg, round, FAM_OBJ_STORE_BRANCH, "branch_create_failed",
                              feat_uri, log.data, &rm, &rs, CMP_MVCC_ERR_SYS_OK, 0);
        goto cleanup;
    }
    if (db_engine_snapshot_create(eng_main, "s0", "main") != DB_OK) {
        QueryResult rm, rs;
        qr_init(&rm); qr_init(&rs);
        rm.rc = SQLITE_ERROR;
        record_feature_result(stats, cfg, round, FAM_OBJ_STORE_BRANCH, "snapshot_create_failed",
                              snap_uri, log.data, &rm, &rs, CMP_MVCC_ERR_SYS_OK, 0);
        goto cleanup;
    }

    if (db_engine_open(feat_uri, 0, &eng_feat) != DB_OK || !eng_feat ||
        db_conn_open(eng_feat, NULL, &c_feat) != DB_OK || !c_feat) {
        QueryResult rm, rs;
        qr_init(&rm); qr_init(&rs);
        rm.rc = SQLITE_CANTOPEN;
        record_feature_result(stats, cfg, round, FAM_OBJ_STORE_BRANCH, "open_feat_failed",
                              feat_uri, log.data, &rm, &rs, CMP_MVCC_ERR_SYS_OK, 0);
        goto cleanup;
    }

    /* Execute divergent randomized DML on main and feat */
    ok &= obj_run_branch_workload(r, mvcc_main, sys, ref_main, "main", 200, 200,
                                  round, stats, cfg, &log);
    if (ok) {
        ok &= obj_run_branch_workload(r, db_conn_sqlite3(c_feat), sys, ref_feat, "feat", 400, 400,
                                      round, stats, cfg, &log);
    }

    /* Optional branch-local DDL on `feat` */
    bool created_feat_only = false;
    if (ok && rng_prob(r, 1, 2)) {
        created_feat_only = true;
        sqlite3 *mvcc_feat = db_conn_sqlite3(c_feat);
        ok &= exec_both_setup(mvcc_feat, sys, ref_feat,
            "CREATE TABLE feat_only (id INTEGER PRIMARY KEY, x INTEGER, tag TEXT)", &log);
        ok &= exec_both_setup(mvcc_feat, sys, ref_feat,
            "CREATE INDEX idx_fo_x ON feat_only(x)", &log);
        for (int i = 1; i <= 8 && ok; i++) {
            sb_reset(&sql);
            sb_printf(&sql, "INSERT INTO feat_only VALUES (%d, %d, 'fo_%d')",
                      i, rng_int(r, -20, 50), i);
            ok &= exec_both_setup(mvcc_feat, sys, ref_feat, sql.data, &log);
        }
    }

    if (!ok) goto cleanup;

    /* Run compaction on both main and feat */
    int64_t gc_main = db_engine_gc_objects(eng_main, 1, 0);
    int64_t gc_feat = db_engine_gc_objects(eng_feat, 1, 0);
    if (gc_main < 0 || gc_feat < 0) {
        QueryResult rm, rs;
        qr_init(&rm); qr_init(&rs);
        rm.rc = SQLITE_ERROR;
        record_feature_result(stats, cfg, round, FAM_OBJ_STORE_BRANCH, "gc_compact_failed",
                              "db_engine_gc_objects(eng, 1, 0)", log.data, &rm, &rs,
                              CMP_MVCC_ERR_SYS_OK, 0);
        goto cleanup;
    }

    /* Close and COLD-REOPEN main, ?branch=feat, and ?snapshot=s0 */
    db_conn_close(c_feat); c_feat = NULL;
    db_engine_close(eng_feat); eng_feat = NULL;
    db_conn_close(c_main); c_main = NULL;
    db_engine_close(eng_main); eng_main = NULL;

    if (db_engine_open(base_uri, 0, &eng_main) != DB_OK || !eng_main ||
        db_conn_open(eng_main, NULL, &c_main) != DB_OK || !c_main ||
        db_engine_open(feat_uri, 0, &eng_feat) != DB_OK || !eng_feat ||
        db_conn_open(eng_feat, NULL, &c_feat) != DB_OK || !c_feat ||
        db_engine_open(snap_uri, 0, &eng_snap) != DB_OK || !eng_snap ||
        db_conn_open(eng_snap, NULL, &c_snap) != DB_OK || !c_snap) {
        QueryResult rm, rs;
        qr_init(&rm); qr_init(&rs);
        rm.rc = SQLITE_CANTOPEN;
        record_feature_result(stats, cfg, round, FAM_OBJ_STORE_BRANCH, "cold_reopen_failed",
                              base_uri, log.data, &rm, &rs, CMP_MVCC_ERR_SYS_OK, 0);
        goto cleanup;
    }

    /* Verify snapshot @s0 rejects writes with SQLITE_READONLY */
    {
        QueryResult rm_ro, rs_ro;
        qr_init(&rs_ro);
        run_mvcc_query(db_conn_sqlite3(c_snap), "INSERT INTO items VALUES (9999, 1, 'g0', 0.0, 'ro')", &rm_ro);
        rs_ro.rc = SQLITE_READONLY;
        CmpKind ck_ro = (rm_ro.rc == SQLITE_READONLY) ? CMP_MATCH : CMP_MVCC_OK_SYS_ERR;
        record_feature_result(stats, cfg, round, FAM_OBJ_STORE_BRANCH, "snap_readonly",
                              "INSERT INTO items (...) on ?snapshot=s0", log.data,
                              &rm_ro, &rs_ro, ck_ro, 0);
        qr_free(&rm_ro);
    }

    /* Differential SELECT parity across all 3 cold-reopened refs: main, feat, @s0 */
    obj_compare_ref_queries(r, db_conn_sqlite3(c_main), sys, ref_main, "reopen_main",
                            round, stats, cfg, log.data);
    obj_compare_ref_queries(r, db_conn_sqlite3(c_feat), sys, ref_feat, "reopen_feat",
                            round, stats, cfg, log.data);
    obj_compare_ref_queries(r, db_conn_sqlite3(c_snap), sys, ref_snap, "reopen_snap_s0",
                            round, stats, cfg, log.data);

    if (created_feat_only) {
        diff_feature_exec_cmp(db_conn_sqlite3(c_feat), sys, ref_feat, round, FAM_OBJ_STORE_BRANCH,
                              "reopen_feat_ddl",
                              "SELECT id, x, tag FROM feat_only WHERE x >= -10 ORDER BY x DESC, id ASC",
                              log.data, true, false, stats, cfg);
        /* feat_only must NOT exist on main or @s0 */
        diff_feature_exec_cmp(db_conn_sqlite3(c_main), sys, ref_main, round, FAM_OBJ_STORE_BRANCH,
                              "reopen_main_no_feat_ddl",
                              "SELECT COUNT(*) FROM feat_only",
                              log.data, true, false, stats, cfg);
        diff_feature_exec_cmp(db_conn_sqlite3(c_snap), sys, ref_snap, round, FAM_OBJ_STORE_BRANCH,
                              "reopen_snap_no_feat_ddl",
                              "SELECT COUNT(*) FROM feat_only",
                              log.data, true, false, stats, cfg);
    }

    /* Close feat & s0, delete both refs, sweep objects with grace=0, verify main intact */
    db_conn_close(c_snap); c_snap = NULL;
    db_engine_close(eng_snap); eng_snap = NULL;
    db_conn_close(c_feat); c_feat = NULL;
    db_engine_close(eng_feat); eng_feat = NULL;

    db_sweep_stats ss;
    memset(&ss, 0, sizeof(ss));
    if (db_engine_branch_delete(eng_main, "feat") != DB_OK ||
        db_engine_snapshot_delete(eng_main, "s0") != DB_OK ||
        db_engine_sweep_objects(eng_main, 0, &ss) != DB_OK) {
        QueryResult rm, rs;
        qr_init(&rm); qr_init(&rs);
        rm.rc = SQLITE_ERROR;
        record_feature_result(stats, cfg, round, FAM_OBJ_STORE_BRANCH, "delete_sweep_failed",
                              "branch_delete + snapshot_delete + sweep_objects(0)",
                              log.data, &rm, &rs, CMP_MVCC_ERR_SYS_OK, 0);
        goto cleanup;
    }

    /* Post-sweep sanity check on main */
    diff_feature_exec_cmp(db_conn_sqlite3(c_main), sys, ref_main, round, FAM_OBJ_STORE_BRANCH,
                          "post_sweep_main",
                          "SELECT COUNT(*), SUM(k), TOTAL(val) FROM items",
                          log.data, true, false, stats, cfg);

cleanup:
    sb_free(&sql);
    sb_free(&log);
    if (c_snap) db_conn_close(c_snap);
    if (eng_snap) db_engine_close(eng_snap);
    if (c_feat) db_conn_close(c_feat);
    if (eng_feat) db_engine_close(eng_feat);
    if (c_main) db_conn_close(c_main);
    if (eng_main) db_engine_close(eng_main);
    if (ref_main) sys->close(ref_main);
    if (ref_feat) sys->close(ref_feat);
    if (ref_snap) sys->close(ref_snap);
}

/* =========================================================================
 * Query shapes that hid wrong answers until 2026-12: they need columns the
 * families above never combine.
 * ========================================================================= */

/* A random column that leads an index or the primary key of `ti`. */
static int pick_indexed_col(Rng *r, const Schema *sc, int ti) {
    int cols[MAX_INDEXES + 1], n = 0;
    const TableDef *t = &sc->tables[ti];
    cols[n++] = t->without_rowid ? t->pk_col[0] : 0;
    for (int i = 0; i < sc->nindexes; i++) {
        if (sc->indexes[i].table_idx == ti) cols[n++] = sc->indexes[i].col_idx[0];
    }
    return cols[rng_u64(r, (uint64_t)n)];
}

/* Columns beside a single MIN or MAX come from the row that holds it. `id`
 * is unique, so that row is too. */
static void gen_query_bare_extreme(Rng *r, const Schema *sc, StrBuf *sb, QueryMeta *meta) {
    meta->family = FAM_BARE_EXTREME;
    meta->ordered = true;
    meta->order_key_cols = 0;

    const TableDef *t = &sc->tables[rng_u64(r, (uint64_t)sc->ntables)];
    const char *id = t->cols[0].name;
    const char *agg = rng_prob(r, 1, 2) ? "MIN" : "MAX";
    bool group = rng_prob(r, 3, 4);
    bool filter = group && rng_prob(r, 1, 3);
    const char *g = t->cols[rng_int(r, 1, t->ncols - 1)].name;

    StrBuf ext;
    sb_init(&ext);
    sb_printf(&ext, "%s(%s)", agg, id);
    if (filter) {
        sb_append(&ext, " FILTER (WHERE ");
        emit_atom_pred(r, &ext, t, NULL);
        sb_append_ch(&ext, ')');
    }
    sb_append(sb, "SELECT ");
    if (group) sb_printf(sb, "%s, ", g);
    sb_printf(sb, "%s, %s, %s", ext.data, t->cols[rng_int(r, 1, t->ncols - 1)].name,
              t->cols[rng_int(r, 1, t->ncols - 1)].name);
    if (rng_prob(r, 1, 3)) sb_append(sb, ", COUNT(*)");
    sb_printf(sb, " FROM %s", t->name);
    if (rng_prob(r, 1, 2)) {
        sb_append(sb, " WHERE ");
        emit_where_pred(r, sb, t, NULL, 1);
    }
    if (group) {
        sb_printf(sb, " GROUP BY %s", g);
        /* A group with no extreme takes its columns from an arbitrary row. */
        if (filter) sb_printf(sb, " HAVING %s IS NOT NULL", ext.data);
        else if (rng_prob(r, 1, 4)) sb_printf(sb, " HAVING COUNT(*) >= %d", rng_int(r, 1, 3));
        sb_printf(sb, " ORDER BY 1 %s", rng_prob(r, 1, 2) ? "DESC" : "ASC");
        if (rng_prob(r, 1, 3)) sb_printf(sb, " LIMIT %d OFFSET %d", rng_int(r, 0, 12), rng_int(r, 0, 3));
    }
    sb_free(&ext);
}

/* An index answers one term and the others are checked on the rows it finds. */
static void gen_query_indexed_residual(Rng *r, const Schema *sc, StrBuf *sb, QueryMeta *meta) {
    meta->family = FAM_INDEXED_RESIDUAL;
    meta->ordered = false;
    meta->order_key_cols = 0;

    int ti = (int)rng_u64(r, (uint64_t)sc->ntables);
    const TableDef *t = &sc->tables[ti];
    const ColDef *key = &t->cols[pick_indexed_col(r, sc, ti)];

    if (rng_prob(r, 1, 2)) {
        sb_printf(sb, "SELECT %s, %s FROM %s WHERE ", t->cols[0].name,
                  t->cols[rng_int(r, 1, t->ncols - 1)].name, t->name);
        if (rng_prob(r, 2, 3)) {
            sb_printf(sb, "%s IN (", key->name);
            int n = rng_int(r, 2, 7);
            for (int i = 0; i < n; i++) {
                if (i > 0) sb_append(sb, ", ");
                emit_edge_literal(r, sb, key->type, true, true);
            }
            sb_append_ch(sb, ')');
        } else {
            sb_printf(sb, "(%s = ", key->name);
            emit_edge_literal(r, sb, key->type, false, true);
            sb_printf(sb, " OR %s = ", key->name);
            emit_edge_literal(r, sb, key->type, false, true);
            sb_append_ch(sb, ')');
        }
        for (int i = rng_int(r, 1, 2); i > 0; i--) {
            sb_append(sb, " AND ");
            emit_atom_pred(r, sb, t, NULL);
        }
    } else {
        static const char *const ops[] = {"=", "=", "=", "<", ">=", "<>"};
        const TableDef *o = &sc->tables[rng_u64(r, (uint64_t)sc->ntables)];
        StrBuf corr, lit;
        sb_init(&corr);
        sb_init(&lit);
        sb_printf(&corr, "b.%s %s a.%s", t->cols[rng_int(r, 0, t->ncols - 1)].name,
                  ops[rng_u64(r, 6)], o->cols[rng_int(r, 0, o->ncols - 1)].name);
        sb_printf(&lit, "b.%s = ", key->name);
        emit_edge_literal(r, &lit, key->type, false, true);
        bool first = rng_prob(r, 1, 2);
        sb_printf(sb, "SELECT a.%s, a.%s FROM %s AS a WHERE %sEXISTS (SELECT 1 FROM %s AS b WHERE %s AND %s",
                  o->cols[0].name, o->cols[1].name, o->name, rng_prob(r, 1, 3) ? "NOT " : "",
                  t->name, first ? corr.data : lit.data, first ? lit.data : corr.data);
        if (rng_prob(r, 1, 4)) {
            sb_append(sb, " AND ");
            emit_atom_pred(r, sb, t, "b");
        }
        sb_append_ch(sb, ')');
        sb_free(&corr);
        sb_free(&lit);
    }
    if (rng_prob(r, 1, 2)) {
        sb_printf(sb, " ORDER BY 1 %s", rng_prob(r, 1, 2) ? "DESC" : "ASC");
        meta->ordered = true;
        if (rng_prob(r, 1, 2)) sb_printf(sb, " LIMIT %d OFFSET %d", rng_int(r, 0, 15), rng_int(r, 0, 3));
    }
}

/* Result aliases in every clause that can see them, FILTER, and aggregates
 * inside a subquery that belong to the query around it. */
static void gen_query_alias_scope(Rng *r, const Schema *sc, StrBuf *sb, QueryMeta *meta) {
    meta->family = FAM_ALIAS_SCOPE;
    meta->ordered = true;
    meta->order_key_cols = 0;

    const TableDef *t = &sc->tables[rng_u64(r, (uint64_t)sc->ntables)];
    const TableDef *u = &sc->tables[rng_u64(r, (uint64_t)sc->ntables)];
    const ColDef *g = &t->cols[rng_int(r, 1, t->ncols - 1)];
    const ColDef *cd = &t->cols[rng_int(r, 0, t->ncols - 1)];
    const char *c = cd->name;
    const char *uc = u->cols[rng_int(r, 0, u->ncols - 1)].name;
    static const char *const ops[] = {"=", "<", ">=", "<>"};
    const char *op = ops[rng_u64(r, 4)];

    int kind = (int)rng_u64(r, 6);
    if (kind == 1) {
        /* A row alias inside a correlated subquery */
        sb_printf(sb, "SELECT a.%s AS k, a.%s AS x FROM %s AS a WHERE %sEXISTS "
                      "(SELECT 1 FROM %s AS b WHERE b.%s %s x) ORDER BY k",
                  t->cols[0].name, c, t->name, rng_prob(r, 1, 2) ? "NOT " : "", u->name, uc, op);
        return;
    }
    if (kind == 0) {
        /* An alias as the grouping key */
        sb_append(sb, "SELECT ");
        if (rng_prob(r, 1, 2)) sb_printf(sb, "TYPEOF(a.%s)", g->name);
        else emit_det_col(sb, "a", g);
        sb_printf(sb, " AS x, COUNT(*) AS n FROM %s AS a GROUP BY x", t->name);
        if (rng_prob(r, 1, 2)) sb_printf(sb, " HAVING n >= %d", rng_int(r, 1, 4));
        sb_append(sb, " ORDER BY x");
        return;
    }
    sb_append(sb, "SELECT ");
    emit_det_col(sb, "a", g);
    sb_append(sb, " AS x, ");
    if (kind == 2) {
        /* Two filtered aggregates and an unfiltered one share the rows */
        static const char *const fns[] = {"COUNT", "MIN", "MAX"};
        for (int i = 0; i < 2; i++) {
            sb_printf(sb, "%s(%s(a.%s) FILTER (WHERE ",
                      cd->coll == COLL_NOCASE ? "LOWER" : "", fns[rng_u64(r, 3)], c);
            emit_atom_pred(r, sb, t, "a");
            sb_append(sb, ")), COUNT(*) FILTER (WHERE ");
            emit_atom_pred(r, sb, t, "a");
            sb_append(sb, "), ");
        }
        sb_append(sb, "COUNT(*)");
    } else if (kind == 3) {
        /* The inner query has no aggregate of its own */
        sb_printf(sb, "(SELECT COUNT(a.%s) FROM %s AS b LIMIT 1), "
                      "(SELECT COUNT(b.%s) FROM %s AS b WHERE b.%s %s COUNT(a.%s))",
                  c, u->name, uc, u->name, uc, op, c);
    } else {
        sb_append(sb, "COUNT(*) AS n");
    }
    sb_printf(sb, " FROM %s AS a", t->name);
    if (rng_prob(r, 1, 3)) {
        sb_append(sb, " WHERE ");
        emit_atom_pred(r, sb, t, "a");
    }
    sb_printf(sb, " GROUP BY a.%s", g->name);
    if (kind == 4) {
        sb_printf(sb, " HAVING %sEXISTS (SELECT 1 FROM %s AS b WHERE b.%s %s n)",
                  rng_prob(r, 1, 2) ? "NOT " : "", u->name, uc, op);
    }
    if (kind == 5) {
        sb_printf(sb, " ORDER BY (SELECT COUNT(*) FROM %s AS b WHERE b.%s %s n), x", u->name, uc, op);
    } else {
        sb_append(sb, " ORDER BY x");
    }
}

/* What a row rule can read: a table, or a common table of the statement. */
typedef struct {
    char name[24];
    char cols[MAX_COLS][16];
    int ncols;
    const TableDef *table; /* NULL for a common table */
} RuleSource;

static const char *rule_col(Rng *r, const RuleSource *s) {
    return s->cols[rng_u64(r, (uint64_t)s->ncols)];
}

/* A subquery over `src` that names the row outside by `outer`. */
static void emit_rule_exists(Rng *r, StrBuf *sb, const RuleSource *srcs, int nsrc, const char *outer,
                             const TableDef *ot, int depth) {
    const RuleSource *s = &srcs[rng_u64(r, (uint64_t)nsrc)];
    char alias[8];
    snprintf(alias, sizeof(alias), "s%d", depth);
    bool named = rng_prob(r, 1, 2);
    const char *q = named ? alias : s->name;
    static const char *const ops[] = {"=", "=", "=", "=", "=", "==", "IS", "<", ">=", "<>"};
    static const char *const colls[] = {"", "", "", "", "", "", " COLLATE NOCASE", " COLLATE BINARY"};

    sb_printf(sb, "%sEXISTS (SELECT %s FROM %s", rng_prob(r, 1, 3) ? "NOT " : "",
              rng_prob(r, 3, 4) ? "1" : "*", s->name);
    if (named) sb_printf(sb, " AS %s", alias);
    sb_append(sb, " WHERE ");
    if (rng_prob(r, 1, 3)) {
        if (s->table) emit_atom_pred(r, sb, s->table, q);
        else sb_printf(sb, "%s.%s %s", q, rule_col(r, s), rng_prob(r, 1, 3) ? "IS NULL" : "IS NOT NULL");
        sb_append(sb, " AND ");
    }
    int form = (int)rng_u64(r, 12);
    const char *in = rule_col(r, s), *oc = ot->cols[rng_int(r, 0, ot->ncols - 1)].name;
    const char *op = ops[rng_u64(r, 10)], *coll = colls[rng_u64(r, 8)];
    if (form == 0) {
        /* No link to the row outside */
        sb_printf(sb, "%s.%s IS NOT NULL", q, in);
    } else if (form == 1 && !ot->without_rowid) {
        sb_printf(sb, "%s.%s = %s.rowid", q, in, outer);
    } else if (form == 2 && s->table && !s->table->without_rowid) {
        sb_printf(sb, "%s.rowid = %s.%s", q, outer, oc);
    } else if (form == 3) {
        /* One side is not a plain column */
        if (rng_prob(r, 1, 2)) sb_printf(sb, "%s.%s = +%s.%s", q, in, outer, oc);
        else sb_printf(sb, "LOWER(%s.%s) = %s.%s", q, in, outer, oc);
    } else if (form == 4) {
        /* Two links */
        sb_printf(sb, "%s.%s = %s.%s AND %s.%s = %s.%s", q, in, outer, oc, q, rule_col(r, s), outer,
                  ot->cols[rng_int(r, 0, ot->ncols - 1)].name);
    } else if (rng_prob(r, 1, 2)) {
        sb_printf(sb, "%s.%s %s %s.%s%s", q, in, op, outer, oc, coll);
    } else {
        sb_printf(sb, "%s.%s %s %s.%s%s", outer, oc, op, q, in, coll);
    }
    if (s->table && depth < 2 && rng_prob(r, 1, 4)) {
        sb_append(sb, " AND ");
        emit_rule_exists(r, sb, srcs, nsrc, q, s->table, depth + 1);
    }
    sb_append_ch(sb, ')');
}

static void emit_rule(Rng *r, StrBuf *sb, const RuleSource *srcs, int nsrc, const char *outer,
                      const TableDef *ot, int depth) {
    if (depth > 0 && rng_prob(r, 1, 2)) {
        sb_append(sb, rng_prob(r, 1, 6) ? "NOT (" : "(");
        emit_rule(r, sb, srcs, nsrc, outer, ot, depth - 1);
        sb_append(sb, rng_prob(r, 1, 2) ? " OR " : " AND ");
        emit_rule(r, sb, srcs, nsrc, outer, ot, depth - 1);
        sb_append_ch(sb, ')');
        return;
    }
    const RuleSource *s = &srcs[rng_u64(r, (uint64_t)nsrc)];
    const char *oc = ot->cols[rng_int(r, 0, ot->ncols - 1)].name;
    int kind = (int)rng_u64(r, 10);
    if (kind < 6) {
        emit_rule_exists(r, sb, srcs, nsrc, outer, ot, 0);
    } else if (kind == 6) {
        sb_printf(sb, "%s.%s %sIN (SELECT %s FROM %s)", outer, oc, rng_prob(r, 1, 3) ? "NOT " : "",
                  rule_col(r, s), s->name);
    } else if (kind == 7) {
        sb_printf(sb, "%s.%s %s (SELECT MIN(%s) FROM %s)", outer, oc, rng_prob(r, 1, 2) ? "=" : ">=",
                  rule_col(r, s), s->name);
    } else {
        emit_atom_pred(r, sb, ot, outer);
    }
}

/* Row rules as an application generates them: common tables that say who
 * may see what, and EXISTS over them in WHERE and ON. */
static void gen_query_row_rules(Rng *r, const Schema *sc, StrBuf *sb, QueryMeta *meta) {
    meta->family = FAM_ROW_RULES;
    meta->ordered = true;
    meta->order_key_cols = 0;

    RuleSource srcs[MAX_TABLES + 3];
    int nsrc = 0;
    for (int i = 0; i < sc->ntables; i++) {
        RuleSource *s = &srcs[nsrc++];
        s->table = &sc->tables[i];
        s->ncols = s->table->ncols;
        snprintf(s->name, sizeof(s->name), "%s", s->table->name);
        for (int c = 0; c < s->ncols; c++) memcpy(s->cols[c], s->table->cols[c].name, sizeof(s->cols[c]));
    }
    int nctes = rng_int(r, 0, 3);
    for (int i = 0; i < nctes; i++) {
        const TableDef *t = &sc->tables[rng_u64(r, (uint64_t)sc->ntables)];
        const char *k = t->cols[rng_int(r, 0, t->ncols - 1)].name;
        const char *v = t->cols[rng_int(r, 0, t->ncols - 1)].name;
        bool last_is_cte = nsrc > sc->ntables;
        sb_append(sb, i > 0 ? ", " : rng_prob(r, 1, 2) ? "WITH RECURSIVE " : "WITH ");
        int kind = (int)rng_u64(r, 6);
        RuleSource *s = &srcs[nsrc];
        s->table = NULL;
        s->ncols = 2;
        snprintf(s->name, sizeof(s->name), "c%d", i);
        memcpy(s->cols[0], "k", 2);
        memcpy(s->cols[1], "v", 2);
        if (kind == 1 && last_is_cte) {
            const char *prev = srcs[nsrc - 1].name;
            sb_printf(sb, "c%d(k, v) AS (SELECT p.v, x.%s FROM %s AS p JOIN %s AS x ON x.%s = p.k)",
                      i, v, prev, t->name, k);
        } else if (kind == 2) {
            sb_printf(sb, "c%d AS (SELECT '' || %s AS k, %s AS v FROM %s)", i, k, v, t->name);
        } else {
            sb_printf(sb, "c%d%s AS (SELECT %s%s, %s%s FROM %s", i, kind == 3 ? "(k, v)" : "",
                      k, kind == 3 ? "" : " AS k", v, kind == 3 ? "" : " AS v", t->name);
            if (rng_prob(r, 1, 2)) {
                sb_append(sb, " WHERE ");
                emit_atom_pred(r, sb, t, NULL);
            }
            sb_append_ch(sb, ')');
        }
        nsrc++;
    }
    /* Rules mostly read the common tables. */
    const RuleSource *from = srcs;
    int nfrom = nsrc;
    if (nsrc > sc->ntables && rng_prob(r, 2, 3)) {
        from = &srcs[sc->ntables];
        nfrom = nsrc - sc->ntables;
    }

    bool two = rng_prob(r, 1, 6), join = !two && rng_prob(r, 1, 3), count = !two && rng_prob(r, 1, 8);
    for (int b = 0; b <= (two ? 1 : 0); b++) {
        const TableDef *t = &sc->tables[rng_u64(r, (uint64_t)sc->ntables)];
        const TableDef *u = &sc->tables[rng_u64(r, (uint64_t)sc->ntables)];
        const ColDef *c = &t->cols[rng_int(r, 1, t->ncols - 1)];
        if (nctes > 0 || b > 0) sb_append_ch(sb, ' ');
        if (b > 0) sb_append(sb, "UNION ALL ");
        if (count) sb_append(sb, "SELECT COUNT(*)");
        else sb_printf(sb, "SELECT a.%s AS k, a.%s AS v", t->cols[0].name, c->name);
        if (join && !count) sb_printf(sb, ", b.%s AS w", u->cols[0].name);
        sb_printf(sb, " FROM %s AS a", t->name);
        if (join) {
            sb_printf(sb, " %sJOIN %s AS b ON a.%s = b.%s", rng_prob(r, 1, 2) ? "LEFT " : "", u->name,
                      c->name, u->cols[rng_prob(r, 1, 2) ? 0 : rng_int(r, 0, u->ncols - 1)].name);
            if (rng_prob(r, 1, 2)) {
                sb_append(sb, " AND ");
                emit_rule(r, sb, from, nfrom, "b", u, 0);
            }
        }
        sb_append(sb, " WHERE ");
        emit_rule(r, sb, from, nfrom, "a", t, 2);
        if (!two && !count && rng_prob(r, 3, 4)) {
            if (rng_prob(r, 1, 2)) {
                sb_printf(sb, " ORDER BY a.%s %s, a.%s DESC", c->name, rng_prob(r, 1, 2) ? "DESC" : "ASC",
                          t->cols[0].name);
            } else {
                sb_printf(sb, " ORDER BY a.%s%s", t->cols[0].name, rng_prob(r, 1, 2) ? " DESC" : "");
            }
            if (join) sb_printf(sb, ", b.%s", u->cols[0].name);
            if (rng_prob(r, 2, 3)) {
                sb_printf(sb, " LIMIT %d", rng_int(r, 0, 20));
                if (rng_prob(r, 1, 4)) sb_printf(sb, " OFFSET %d", rng_int(r, 0, 4));
            }
        } else if (!count) {
            meta->ordered = false;
        }
    }
}

/* Runs `sql` on the reference with every table hidden behind a plain TEMP
 * copy: no index, key or constraint, and rows inserted in order of id.
 * `optimize` leaves the query optimizer on. A query that reads a rowid needs
 * one of the last two kinds of copy. */
typedef enum {
    COPY_NEW_ROWIDS,
    COPY_ROWIDS,          /* the rowids of the original rows, which then set the order */
    COPY_ROWIDS_AS_COLUMN /* the same as an ordinary column, so that SQLite compares instead of looking up */
} CopyRowids;

static void run_sys_plain_copy(SysSqlite *sys, sys_sqlite3 *db, const Schema *sc, bool desc, bool optimize,
                               CopyRowids rowids, const char *sql, QueryResult *out) {
    StrBuf q;
    sb_init(&q);
    sb_append(&q, "SAVEPOINT plain;");
    for (int ti = 0; ti < sc->ntables; ti++) {
        const TableDef *t = &sc->tables[ti];
        sb_printf(&q, "CREATE TEMP TABLE %s(", t->name);
        for (int ci = 0; ci < t->ncols; ci++) {
            const ColDef *c = &t->cols[ci];
            sb_printf(&q, "%s%s %s%s", ci ? ", " : "", c->name, col_type_sql(c->type),
                      c->coll == COLL_NOCASE ? " COLLATE NOCASE" : "");
        }
        CopyRowids kind = t->without_rowid ? COPY_NEW_ROWIDS : rowids;
        /* The real rowid cannot be named once columns have all of its names. */
        if (kind == COPY_ROWIDS_AS_COLUMN) sb_append(&q, ", rowid INTEGER, _rowid_ INTEGER, oid INTEGER");
        const char *into = kind == COPY_NEW_ROWIDS ? "" : kind == COPY_ROWIDS ? "rowid, " : "rowid, _rowid_, oid, ";
        const char *from = kind == COPY_NEW_ROWIDS ? "" : kind == COPY_ROWIDS ? "rowid, " : "rowid, rowid, rowid, ";
        sb_printf(&q, ");INSERT INTO temp.%s(%s", t->name, into);
        for (int ci = 0; ci < t->ncols; ci++) sb_printf(&q, "%s%s", ci ? ", " : "", t->cols[ci].name);
        sb_printf(&q, ") SELECT %s* FROM main.%s ORDER BY %s %s;",
                  from, t->name, t->cols[0].name, desc ? "DESC" : "ASC");
    }
    bool ok = sys->exec(db, q.data, NULL, NULL, NULL) == SQLITE_OK;

    /* The copies have no index to name. Strip every INDEXED BY clause. */
    sb_reset(&q);
    const char *p = sql;
    for (;;) {
        const char *hint = strstr(p, " INDEXED BY ");
        if (!hint) {
            sb_append(&q, p);
            break;
        }
        sb_append_mem(&q, p, (size_t)(hint - p));
        p = hint + strlen(" INDEXED BY ");
        while (*p && (isalnum((unsigned char)*p) || *p == '_')) p++;
    }
    enum { TESTCTRL_OPTIMIZATIONS = 15 };
    if (!optimize && sys->test_control) sys->test_control(TESTCTRL_OPTIMIZATIONS, db, ~0);
    run_sys_query(sys, db, ok ? q.data : "SELECT plain_copy_failed", out);
    if (!optimize && sys->test_control) sys->test_control(TESTCTRL_OPTIMIZATIONS, db, 0);
    if (sys->exec(db, "ROLLBACK TO plain; RELEASE plain", NULL, NULL, NULL) != SQLITE_OK) {
        fprintf(stderr, "reference could not drop its plain copies: %s\n", sys->errmsg(db));
        abort();
    }
    sb_free(&q);
}

#define PRINTF_ROUNDS_VERSION 3046001

/* By 3.46.1 SQLite no longer prints digits that a double does not hold, so the
 * ends of the integer range differ under %.0f. Ours prints as it does now. */
static void round_int64_ends(QueryResult *qr) {
    static const char from[] = "9223372036854775808", to[] = "9223372036854776000";
    for (size_t i = 0; i < qr->nrows; i++) {
        for (int c = 0; c < qr->ncols; c++) {
            Cell *cell = &qr->rows[i].cells[c];
            if (cell->type != SQLITE_TEXT) continue;
            for (int at = 0; at + (int)sizeof(from) - 1 <= cell->len; at++) {
                if (memcmp(cell->bytes + at, from, sizeof(from) - 1) == 0)
                    memcpy(cell->bytes + at, to, sizeof(to) - 1);
            }
        }
    }
}

/* True if the results have the same shape and only REAL cells differ. */
static bool only_reals_differ(const QueryResult *a, const QueryResult *b) {
    if (a->nrows != b->nrows || a->ncols != b->ncols) return false;
    for (size_t i = 0; i < a->nrows; i++) {
        for (int c = 0; c < a->ncols; c++) {
            const Cell *x = &a->rows[i].cells[c], *y = &b->rows[i].cells[c];
            if (!cells_equal(x, y, NULL) && (x->type != SQLITE_FLOAT || y->type != SQLITE_FLOAT)) return false;
        }
    }
    return true;
}

/* Whether the engines agree once the rows with numbers beyond 1e15 are gone.
 * With them, the order of the rows decides what a sum rounds to and whether
 * it overflows. */
static bool match_without_huge(sqlite3 *mvcc_db, SysSqlite *sys, sys_sqlite3 *sys_db,
                               const Schema *sc, const char *sql, const QueryMeta *meta) {
    StrBuf q;
    sb_init(&q);
    sb_append(&q, "SAVEPOINT huge;");
    for (int ti = 0; ti < sc->ntables; ti++) {
        const TableDef *t = &sc->tables[ti];
        sb_printf(&q, "DELETE FROM %s WHERE 0", t->name);
        for (int ci = 0; ci < t->ncols; ci++) {
            sb_printf(&q, " OR %s + 0.0 NOT BETWEEN -1e15 AND 1e15", t->cols[ci].name);
        }
        sb_append_ch(&q, ';');
    }
    static const char undo[] = "ROLLBACK TO huge; RELEASE huge";
    bool same = false;
    bool ok = sqlite3_exec(mvcc_db, q.data, NULL, NULL, NULL) == SQLITE_OK;
    ok = sys->exec(sys_db, q.data, NULL, NULL, NULL) == SQLITE_OK && ok;
    if (ok) {
        QueryResult rm, rs;
        size_t at = 0;
        run_mvcc_query(mvcc_db, sql, &rm);
        run_sys_query(sys, sys_db, sql, &rs);
        same = rm.rc == SQLITE_OK && rs.rc == SQLITE_OK &&
               compare_results(&rm, &rs, meta->ordered, meta->order_key_cols, &at) == CMP_MATCH;
        qr_free(&rm);
        qr_free(&rs);
    }
    if (sqlite3_exec(mvcc_db, undo, NULL, NULL, NULL) != SQLITE_OK ||
        sys->exec(sys_db, undo, NULL, NULL, NULL) != SQLITE_OK) {
        fprintf(stderr, "could not restore the rows with huge numbers\n");
        abort();
    }
    sb_free(&q);
    return same;
}

/* Rewrites whole REAL values as INTEGER. */
static void integers_for_whole_reals(QueryResult *qr) {
    for (size_t i = 0; i < qr->nrows; i++) {
        for (int c = 0; c < qr->ncols; c++) {
            Cell *cell = &qr->rows[i].cells[c];
            if (cell->type == SQLITE_FLOAT && fabs(cell->f64) < 1e15 && cell->f64 == floor(cell->f64)) {
                cell->type = SQLITE_INTEGER;
                cell->i64 = (int64_t)cell->f64;
            }
        }
    }
}

/* Whether the engines agree after `normalize`. Works on fresh results, so
 * that a report still shows the real ones. */
static bool match_normalized(sqlite3 *mvcc_db, SysSqlite *sys, sys_sqlite3 *sys_db,
                             const char *sql, const QueryMeta *meta, void (*normalize)(QueryResult *)) {
    QueryResult rm, rs;
    size_t at = 0;
    run_mvcc_query(mvcc_db, sql, &rm);
    run_sys_query(sys, sys_db, sql, &rs);
    normalize(&rm);
    normalize(&rs);
    bool same = rm.rc == SQLITE_OK && rs.rc == SQLITE_OK &&
                compare_results(&rm, &rs, meta->ordered, meta->order_key_cols, &at) == CMP_MATCH;
    qr_free(&rm);
    qr_free(&rs);
    return same;
}

static bool sql_has_word_ci(const char *sql, const char *word) {
    size_t wlen = strlen(word);
    for (const char *p = sql; *p; p++) {
        bool left = (p == sql) || !(isalnum((unsigned char)p[-1]) || p[-1] == '_');
        if (!left) continue;
        size_t i = 0;
        while (i < wlen && tolower((unsigned char)p[i]) == tolower((unsigned char)word[i])) i++;
        if (i == wlen && !(isalnum((unsigned char)p[wlen]) || p[wlen] == '_')) return true;
    }
    return false;
}

static bool has_dedup_compound(const char *sql) {
    if (strstr(sql, "INTERSECT") || strstr(sql, "EXCEPT")) return true;
    for (const char *p = strstr(sql, "UNION"); p; p = strstr(p + 5, "UNION")) {
        if (strncmp(p + 5, " ALL", 4) != 0) return true;
    }
    return false;
}

/* Why a mismatch says nothing about our engine, or NULL if it may be a bug.
 * Each reason is checked by asking again, never assumed from the query. */
static const char *excuse_mismatch(sqlite3 *mvcc_db, SysSqlite *sys, sys_sqlite3 *sys_db,
                                   const Schema *sc, const char *sql, const QueryMeta *meta,
                                   CmpKind kind, QueryResult *rm, QueryResult *rs) {
    size_t at = 0;
    if (meta->family == FAM_SQL_EXT) {
        return sys->libversion_number() < PRINTF_ROUNDS_VERSION &&
                       match_normalized(mvcc_db, sys, sys_db, sql, meta, round_int64_ends)
                   ? "printf digits of an older SQLite" : NULL;
    }
    /* An index, a constraint or the optimizer can change SQLite's answer,
     * through a bug or a free choice between equal values. Skip when the
     * engines disagree on the error, since plain copies have no constraint. */
    bool uses_rowid = sql_has_word_ci(sql, "rowid") || sql_has_word_ci(sql, "_rowid_") ||
                      sql_has_word_ci(sql, "oid");
    if (rm->rc == SQLITE_OK && rs->rc == SQLITE_OK) {
        for (int i = 0; i < (uses_rowid ? 8 : 4); i++) {
            /* SQLite 3.45 looks up a REAL rowid of -2^63 and does not find it, though the two are equal. */
            CopyRowids rowids = !uses_rowid ? COPY_NEW_ROWIDS : i < 4 ? COPY_ROWIDS : COPY_ROWIDS_AS_COLUMN;
            QueryResult plain;
            run_sys_plain_copy(sys, sys_db, sc, i & 1, i & 2, rowids, sql, &plain);
            bool same = plain.rc == SQLITE_OK &&
                        compare_results(rm, &plain, meta->ordered, meta->order_key_cols, &at) == CMP_MATCH;
            qr_free(&plain);
            if (same) return "SQLite agrees on plain tables";
        }
    }
    const char *error = kind == CMP_MVCC_ERR_SYS_OK ? rm->errmsg : kind == CMP_MVCC_OK_SYS_ERR ? rs->errmsg : NULL;
    bool sums = strstr(sql, "SUM(") || strstr(sql, "TOTAL(") || strstr(sql, "AVG(");
    if (sums && (error ? strcmp(error, "integer overflow") == 0 : only_reals_differ(rm, rs)) &&
        match_without_huge(mvcc_db, sys, sys_db, sc, sql, meta)) {
        return "sum of huge numbers";
    }
    /* UNION (without ALL), INTERSECT and EXCEPT keep either of 0 and 0.0. */
    if (meta->family == FAM_COMPOUND_CTE && has_dedup_compound(sql) &&
        match_normalized(mvcc_db, sys, sys_db, sql, meta, integers_for_whole_reals)) {
        return "0 and 0.0 are equal";
    }
    return NULL;
}

static CmpKind compare_query(sqlite3 *mvcc_db, SysSqlite *sys, sys_sqlite3 *sys_db, const Schema *sc,
                             const char *sql, const QueryMeta *meta, DiffStats *stats,
                             const Config *cfg, int round,
                             QueryResult *rm, QueryResult *rs, size_t *diff_row) {
    CmpKind kind = compare_results(rm, rs, meta->ordered, meta->order_key_cols, diff_row);
    if (kind == CMP_MATCH) return kind;
    const char *excuse = excuse_mismatch(mvcc_db, sys, sys_db, sc, sql, meta, kind, rm, rs);
    if (!excuse) return kind;
    stats->excused++;
    if (stats->excused <= cfg->max_print) {
        printf("[excused: %s] round=%d family=%s kind=%s\n  SQL: %s\n",
               excuse, round, FAMILY_NAMES[meta->family], cmp_kind_name(kind), sql);
    }
    return CMP_MATCH;
}

/* =========================================================================
 * IVM Delta-over-MVCC Differential Oracle (`query(S_0) + changes == fresh_query(S_k) == Stock SQLite`)
 *
 * Exercises `db_engine_pin_current_root`, `db_engine_diff_pins`, `db_conn_open_pinned`,
 * and `db_tx_diff_watched` across `:memory:`, POSIX CoW, and `mem://` object storage
 * on randomized schemas (rowid, TEXT PK, composite WITHOUT ROWID, nullable/mixed types):
 *   1. Diff completeness & zero phantom diffs (exact CoW B+Tree diff vs full scan)
 *   2. Single-table filter + projection (PK-probe delta)
 *   3. 2-way equijoin (dual-root join delta with affected-pair dedup)
 *   4. Correlated EXISTS semi-join (dual-root reverse_pk on pin_prev & pin_curr)
 *   5. GROUP BY aggregates (COUNT, safe SUM, MIN, MAX — keyed group delta)
 *   6. Global O(1) arithmetic aggregate (COUNT, safe SUM)
 *   7. In-commit `db_tx_diff_watched` filtering + ROLLBACK zero-diff verification
 * ========================================================================= */

static void run_db_conn_query(db_conn *conn, const char *sql, QueryResult *out) {
    qr_init(out);
    db_stmt *stmt = NULL;
    int rc = db_prepare(conn, sql, -1, &stmt, NULL);
    if (rc != DB_OK) {
        int ec = db_errcode(conn);
        out->rc = ec ? ec : rc;
        out->is_constraint = ((out->rc & 0xFF) == SQLITE_CONSTRAINT);
        out->errmsg = xstrdup_safe(db_errmsg(conn));
        if (stmt) db_finalize(stmt);
        return;
    }
    if (!stmt) {
        out->rc = SQLITE_OK;
        return;
    }
    out->ncols = db_column_count(stmt);
    for (;;) {
        rc = db_step_blocking(stmt);
        if (rc == DB_ROW) {
            if (out->ncols == 0) out->ncols = db_column_count(stmt);
            if (out->nrows >= MAX_DIFF_ROWS) {
                out->truncated = true;
                break;
            }
            Row *r = qr_push_row(out, out->ncols);
            for (int c = 0; c < out->ncols; c++) {
                int t = db_column_type(stmt, c);
                r->cells[c].type = t;
                if (t == SQLITE_INTEGER) {
                    r->cells[c].i64 = db_column_int64(stmt, c);
                } else if (t == SQLITE_FLOAT) {
                    r->cells[c].f64 = db_column_double(stmt, c);
                } else if (t == SQLITE_TEXT) {
                    const char *txt = db_column_text(stmt, c);
                    int n = db_column_bytes(stmt, c);
                    if (n < 0) n = 0;
                    r->cells[c].bytes = (char *)malloc((size_t)n + 1);
                    if (!r->cells[c].bytes) abort();
                    if (txt && n > 0) memcpy(r->cells[c].bytes, txt, (size_t)n);
                    r->cells[c].bytes[n] = '\0';
                    r->cells[c].len = n;
                } else if (t == SQLITE_BLOB) {
                    const void *bl = db_column_blob(stmt, c);
                    int n = db_column_bytes(stmt, c);
                    if (n < 0) n = 0;
                    r->cells[c].bytes = (char *)malloc((size_t)n + 1);
                    if (!r->cells[c].bytes) abort();
                    if (bl && n > 0) memcpy(r->cells[c].bytes, bl, (size_t)n);
                    r->cells[c].bytes[n] = '\0';
                    r->cells[c].len = n;
                }
            }
        } else if (rc == DB_DONE) {
            out->rc = SQLITE_OK;
            break;
        } else {
            int ec = db_errcode(conn);
            out->rc = ec ? ec : rc;
            out->is_constraint = ((out->rc & 0xFF) == SQLITE_CONSTRAINT);
            out->errmsg = xstrdup_safe(db_errmsg(conn));
            break;
        }
    }
    int frc = db_finalize(stmt);
    if (out->rc == SQLITE_OK && frc != DB_OK && !out->truncated) {
        int ec = db_errcode(conn);
        out->rc = ec ? ec : frc;
        out->is_constraint = ((out->rc & 0xFF) == SQLITE_CONSTRAINT);
        out->errmsg = xstrdup_safe(db_errmsg(conn));
    }
}

static size_t ivm_read_varint(const uint8_t *buf, size_t len, uint64_t *out) {
    if (len == 0) return 0;
    uint64_t v = 0;
    for (size_t i = 0; i < 8 && i < len; i++) {
        uint8_t b = buf[i];
        v = (v << 7) | (uint64_t)(b & 0x7fu);
        if ((b & 0x80u) == 0) {
            *out = v;
            return i + 1;
        }
    }
    if (len < 9) return 0;
    v = (v << 8) | (uint64_t)buf[8];
    *out = v;
    return 9;
}

static void ivm_cell_free(Cell *c) {
    free(c->bytes);
    memset(c, 0, sizeof(*c));
}

static void ivm_cell_copy(Cell *dst, const Cell *src) {
    *dst = *src;
    if (src->bytes) {
        dst->bytes = (char *)malloc((size_t)src->len + 1);
        if (!dst->bytes) abort();
        if (src->len > 0) memcpy(dst->bytes, src->bytes, (size_t)src->len);
        dst->bytes[src->len] = '\0';
    }
}

static void ivm_row_free(Row *r) {
    if (r->cells) {
        for (int c = 0; c < r->ncols; c++) ivm_cell_free(&r->cells[c]);
        free(r->cells);
    }
    memset(r, 0, sizeof(*r));
}

static void ivm_row_copy(Row *dst, const Row *src) {
    dst->ncols = src->ncols;
    dst->cells = src->ncols > 0 ? (Cell *)calloc((size_t)src->ncols, sizeof(Cell)) : NULL;
    for (int c = 0; c < src->ncols; c++) {
        ivm_cell_copy(&dst->cells[c], &src->cells[c]);
    }
}

static bool ivm_decode_sqlite_record(const uint8_t *buf, size_t len, int64_t rowid,
                                     const TableDef *t, Row *out) {
    memset(out, 0, sizeof(*out));
    if (!buf || len == 0) return false;
    uint64_t hdr_len_u64 = 0;
    size_t hdr_pos = ivm_read_varint(buf, len, &hdr_len_u64);
    if (hdr_pos == 0 || hdr_len_u64 < hdr_pos || hdr_len_u64 > len) return false;
    size_t hdr_len = (size_t)hdr_len_u64;

    uint64_t stypes[32];
    int nst = 0;
    while (hdr_pos < hdr_len && nst < 32) {
        uint64_t st = 0;
        size_t n = ivm_read_varint(buf + hdr_pos, hdr_len - hdr_pos, &st);
        if (n == 0) return false;
        hdr_pos += n;
        stypes[nst++] = st;
    }

    out->ncols = nst;
    out->cells = nst > 0 ? (Cell *)calloc((size_t)nst, sizeof(Cell)) : NULL;
    size_t bpos = hdr_len;
    for (int i = 0; i < nst; i++) {
        uint64_t st = stypes[i];
        Cell *c = &out->cells[i];
        if (st == 0) {
            c->type = SQLITE_NULL;
        } else if (st == 1) {
            if (bpos + 1 > len) { ivm_row_free(out); return false; }
            c->type = SQLITE_INTEGER;
            c->i64 = (int64_t)(int8_t)buf[bpos++];
        } else if (st == 2) {
            if (bpos + 2 > len) { ivm_row_free(out); return false; }
            uint16_t u = ((uint16_t)buf[bpos] << 8) | (uint16_t)buf[bpos + 1];
            bpos += 2;
            c->type = SQLITE_INTEGER;
            c->i64 = (int64_t)(int16_t)u;
        } else if (st == 3) {
            if (bpos + 3 > len) { ivm_row_free(out); return false; }
            uint32_t u = ((uint32_t)buf[bpos] << 16) | ((uint32_t)buf[bpos + 1] << 8) | (uint32_t)buf[bpos + 2];
            if (u & 0x800000u) u |= 0xFF000000u;
            bpos += 3;
            c->type = SQLITE_INTEGER;
            c->i64 = (int64_t)(int32_t)u;
        } else if (st == 4) {
            if (bpos + 4 > len) { ivm_row_free(out); return false; }
            uint32_t u = ((uint32_t)buf[bpos] << 24) | ((uint32_t)buf[bpos + 1] << 16) |
                         ((uint32_t)buf[bpos + 2] << 8) | (uint32_t)buf[bpos + 3];
            bpos += 4;
            c->type = SQLITE_INTEGER;
            c->i64 = (int64_t)(int32_t)u;
        } else if (st == 5) {
            if (bpos + 6 > len) { ivm_row_free(out); return false; }
            uint64_t u = ((uint64_t)buf[bpos] << 40) | ((uint64_t)buf[bpos + 1] << 32) |
                         ((uint64_t)buf[bpos + 2] << 24) | ((uint64_t)buf[bpos + 3] << 16) |
                         ((uint64_t)buf[bpos + 4] << 8) | (uint64_t)buf[bpos + 5];
            if (u & (1ULL << 47)) u |= 0xFFFF000000000000ULL;
            bpos += 6;
            c->type = SQLITE_INTEGER;
            c->i64 = (int64_t)u;
        } else if (st == 6) {
            if (bpos + 8 > len) { ivm_row_free(out); return false; }
            uint64_t u = 0;
            for (int k = 0; k < 8; k++) u = (u << 8) | (uint64_t)buf[bpos++];
            c->type = SQLITE_INTEGER;
            c->i64 = (int64_t)u;
        } else if (st == 7) {
            if (bpos + 8 > len) { ivm_row_free(out); return false; }
            uint64_t u = 0;
            for (int k = 0; k < 8; k++) u = (u << 8) | (uint64_t)buf[bpos++];
            double d = 0.0;
            memcpy(&d, &u, sizeof(d));
            c->type = SQLITE_FLOAT;
            c->f64 = d;
        } else if (st == 8) {
            c->type = SQLITE_INTEGER;
            c->i64 = 0;
        } else if (st == 9) {
            c->type = SQLITE_INTEGER;
            c->i64 = 1;
        } else if (st >= 12) {
            bool is_text = (st & 1u) != 0;
            size_t slen = (size_t)((st - (is_text ? 13u : 12u)) / 2u);
            if (bpos + slen > len) { ivm_row_free(out); return false; }
            c->type = is_text ? SQLITE_TEXT : SQLITE_BLOB;
            c->len = (int)slen;
            c->bytes = (char *)malloc(slen + 1);
            if (!c->bytes) abort();
            if (slen > 0) memcpy(c->bytes, buf + bpos, slen);
            c->bytes[slen] = '\0';
            bpos += slen;
        } else {
            ivm_row_free(out);
            return false;
        }
    }

    /* SQLite stores NULL in the record slot of an INTEGER PRIMARY KEY rowid alias. */
    if (t && !t->without_rowid && t->cols[0].type == COL_INTEGER &&
        out->ncols > 0 && out->cells[0].type == SQLITE_NULL) {
        out->cells[0].type = SQLITE_INTEGER;
        out->cells[0].i64 = rowid;
    }
    return true;
}

static void ivm_emit_cell_literal(StrBuf *sb, const Cell *c) {
    switch (c->type) {
    case SQLITE_NULL:
        sb_append(sb, "NULL");
        break;
    case SQLITE_INTEGER:
        if (c->i64 == INT64_MIN) {
            sb_append(sb, "(-9223372036854775807 - 1)");
        } else {
            sb_printf(sb, "%" PRId64, c->i64);
        }
        break;
    case SQLITE_FLOAT: {
        char buf[64];
        snprintf(buf, sizeof(buf), "%.17g", c->f64);
        sb_append(sb, buf);
        if (!strchr(buf, '.') && !strchr(buf, 'e') && !strchr(buf, 'E')) {
            sb_append(sb, ".0");
        }
        break;
    }
    case SQLITE_TEXT:
        sb_append_ch(sb, '\'');
        for (int i = 0; i < c->len; i++) {
            if (c->bytes[i] == '\'') sb_append(sb, "''");
            else sb_append_ch(sb, c->bytes[i]);
        }
        sb_append_ch(sb, '\'');
        break;
    case SQLITE_BLOB: {
        static const char hex[] = "0123456789ABCDEF";
        sb_append(sb, "X'");
        for (int i = 0; i < c->len; i++) {
            unsigned char b = (unsigned char)c->bytes[i];
            sb_append_ch(sb, hex[b >> 4]);
            sb_append_ch(sb, hex[b & 0xF]);
        }
        sb_append_ch(sb, '\'');
        break;
    }
    default:
        sb_append(sb, "NULL");
        break;
    }
}

typedef struct {
    int kind;
    int table_idx;
    int64_t rowid;
    bool has_old;
    bool has_new;
    Row old_row;
    Row new_row;
} IvmDecodedDiff;

typedef struct {
    const Schema *sc;
    IvmDecodedDiff *items;
    size_t count;
    size_t cap;
    int decode_errors;
} IvmDiffCollector;

static void ivm_collector_free(IvmDiffCollector *c) {
    for (size_t i = 0; i < c->count; i++) {
        if (c->items[i].has_old) ivm_row_free(&c->items[i].old_row);
        if (c->items[i].has_new) ivm_row_free(&c->items[i].new_row);
    }
    free(c->items);
    memset(c, 0, sizeof(*c));
}

static int ivm_diff_collect_cb(void *ud, const db_diff_entry *e) {
    IvmDiffCollector *col = (IvmDiffCollector *)ud;
    if (!e || !e->name) return 0;
    if (e->kind != DB_DIFF_ROW_INSERT && e->kind != DB_DIFF_ROW_DELETE && e->kind != DB_DIFF_ROW_UPDATE) {
        return 0;
    }
    int tidx = -1;
    for (int i = 0; i < col->sc->ntables; i++) {
        if (strcmp(col->sc->tables[i].name, e->name) == 0) {
            tidx = i;
            break;
        }
    }
    if (tidx < 0) return 0;
    if (col->count >= col->cap) {
        size_t ncap = col->cap ? col->cap * 2 : 32;
        IvmDecodedDiff *ni = (IvmDecodedDiff *)realloc(col->items, ncap * sizeof(IvmDecodedDiff));
        if (!ni) abort();
        col->items = ni;
        col->cap = ncap;
    }
    IvmDecodedDiff *d = &col->items[col->count++];
    memset(d, 0, sizeof(*d));
    d->kind = e->kind;
    d->table_idx = tidx;
    d->rowid = e->rowid;
    const TableDef *t = &col->sc->tables[tidx];
    if (e->old_bytes && e->old_len > 0) {
        if (ivm_decode_sqlite_record(e->old_bytes, e->old_len, e->rowid, t, &d->old_row)) {
            d->has_old = true;
        } else {
            col->decode_errors++;
        }
    }
    if (e->new_bytes && e->new_len > 0) {
        if (ivm_decode_sqlite_record(e->new_bytes, e->new_len, e->rowid, t, &d->new_row)) {
            d->has_new = true;
        } else {
            col->decode_errors++;
        }
    }
    return 0;
}

static void ivm_extract_pk_row(const TableDef *t, const Row *full_row, Row *pk_out) {
    pk_out->ncols = t->npk_cols;
    pk_out->cells = (Cell *)calloc((size_t)t->npk_cols, sizeof(Cell));
    if (!pk_out->cells) abort();
    for (int k = 0; k < t->npk_cols; k++) {
        int ci = t->pk_col[k];
        if (ci < full_row->ncols) {
            ivm_cell_copy(&pk_out->cells[k], &full_row->cells[ci]);
        } else {
            pk_out->cells[k].type = SQLITE_NULL;
        }
    }
}

static void ivm_emit_pk_where(StrBuf *sb, const TableDef *t, const char *alias, const Row *pk_row) {
    for (int k = 0; k < t->npk_cols; k++) {
        if (k > 0) sb_append(sb, " AND ");
        if (alias && alias[0]) sb_printf(sb, "%s.", alias);
        sb_printf(sb, "%s IS ", t->cols[t->pk_col[k]].name);
        ivm_emit_cell_literal(sb, &pk_row->cells[k]);
    }
}

static void ivm_emit_pk_select(StrBuf *sb, const TableDef *t, const char *alias) {
    for (int k = 0; k < t->npk_cols; k++) {
        if (k > 0) sb_append(sb, ", ");
        if (alias && alias[0]) sb_printf(sb, "%s.", alias);
        sb_append(sb, t->cols[t->pk_col[k]].name);
    }
}

/* Deduplicated RowSet for collecting unique touched PKs / (a_pk, b_pk) pairs / group keys. */
typedef struct {
    Row *rows;
    size_t count;
    size_t cap;
} IvmKeySet;

static void ivm_keyset_free(IvmKeySet *ks) {
    for (size_t i = 0; i < ks->count; i++) ivm_row_free(&ks->rows[i]);
    free(ks->rows);
    memset(ks, 0, sizeof(*ks));
}

static bool ivm_pk_rows_equal(const TableDef *t, const Row *a, const Row *b) {
    if (a->ncols != b->ncols) return false;
    for (int c = 0; c < a->ncols; c++) {
        const Cell *ca = &a->cells[c];
        const Cell *cb = &b->cells[c];
        bool use_nc = (t && c < t->npk_cols && t->cols[t->pk_col[c]].coll == COLL_NOCASE);
        if (use_nc && ca->type == SQLITE_TEXT && cb->type == SQLITE_TEXT) {
            if (ca->len != cb->len) return false;
            for (int j = 0; j < ca->len; j++) {
                if (tolower((unsigned char)ca->bytes[j]) != tolower((unsigned char)cb->bytes[j])) return false;
            }
        } else if (!cells_equal(ca, cb, NULL)) {
            return false;
        }
    }
    return true;
}

static void ivm_keyset_add(IvmKeySet *ks, const Row *r, const TableDef *nocase_tbl, int nocase_col) {
    for (size_t i = 0; i < ks->count; i++) {
        bool eq = (ks->rows[i].ncols == r->ncols);
        for (int c = 0; eq && c < r->ncols; c++) {
            const Cell *a = &ks->rows[i].cells[c];
            const Cell *b = &r->cells[c];
            bool use_nc = false;
            if (nocase_tbl) {
                int col_i = (nocase_col >= 0) ? nocase_col : nocase_tbl->pk_col[c];
                if (col_i >= 0 && col_i < nocase_tbl->ncols && nocase_tbl->cols[col_i].coll == COLL_NOCASE) {
                    use_nc = true;
                }
            }
            if (use_nc && a->type == SQLITE_TEXT && b->type == SQLITE_TEXT) {
                if (a->len != b->len) { eq = false; break; }
                for (int j = 0; j < a->len; j++) {
                    if (tolower((unsigned char)a->bytes[j]) != tolower((unsigned char)b->bytes[j])) {
                        eq = false; break;
                    }
                }
            } else {
                if (!cells_equal(a, b, NULL)) eq = false;
            }
        }
        if (eq) return;
    }
    if (ks->count >= ks->cap) {
        size_t ncap = ks->cap ? ks->cap * 2 : 16;
        Row *nr = (Row *)realloc(ks->rows, ncap * sizeof(Row));
        if (!nr) abort();
        ks->rows = nr;
        ks->cap = ncap;
    }
    ivm_row_copy(&ks->rows[ks->count++], r);
}

static bool ivm_multiset_retract(QueryResult *view, const QueryResult *to_del) {
    for (size_t i = 0; i < to_del->nrows; i++) {
        bool found = false;
        for (size_t j = 0; j < view->nrows; j++) {
            if (rows_equal(&view->rows[j], &to_del->rows[i], NULL)) {
                ivm_row_free(&view->rows[j]);
                if (j + 1 < view->nrows) {
                    view->rows[j] = view->rows[view->nrows - 1];
                }
                view->nrows--;
                found = true;
                break;
            }
        }
        if (!found) return false;
    }
    return true;
}

static void ivm_multiset_insert(QueryResult *view, const QueryResult *to_add) {
    if (view->ncols == 0 && to_add->ncols > 0) view->ncols = to_add->ncols;
    for (size_t i = 0; i < to_add->nrows; i++) {
        if (view->nrows >= view->cap) {
            size_t nc = view->cap ? view->cap * 2 : 16;
            Row *nr = (Row *)realloc(view->rows, nc * sizeof(Row));
            if (!nr) abort();
            view->rows = nr;
            view->cap = nc;
        }
        ivm_row_copy(&view->rows[view->nrows++], &to_add->rows[i]);
    }
}

static bool ivm_exec_both(db_conn *conn, SysSqlite *sys, sys_sqlite3 *sys_db, const char *sql) {
    QueryResult rm, rs;
    run_db_conn_query(conn, sql, &rm);
    run_sys_query(sys, sys_db, sql, &rs);
    bool mok = (rm.rc == SQLITE_OK);
    bool sok = (rs.rc == SQLITE_OK);
    qr_free(&rm);
    qr_free(&rs);
    return mok == sok;
}

typedef struct {
    int total;
    int saw_t0;
    int saw_other;
} TxWatchAcc;

static int ivm_tx_watch_cb(void *ud, const db_diff_entry *e) {
    TxWatchAcc *a = (TxWatchAcc *)ud;
    if (!e || !e->name) return 0;
    if (e->kind != DB_DIFF_ROW_INSERT && e->kind != DB_DIFF_ROW_DELETE && e->kind != DB_DIFF_ROW_UPDATE) {
        return 0;
    }
    a->total++;
    if (strcmp(e->name, "t0") == 0) a->saw_t0++;
    else a->saw_other++;
    return 0;
}

/* SQLite ORDER BY storage-class comparator: NULL < INTEGER/REAL < TEXT < BLOB. */
static int ivm_sqlite_type_rank(int t) {
    switch (t) {
    case SQLITE_NULL:    return 0;
    case SQLITE_INTEGER:
    case SQLITE_FLOAT:   return 1;
    case SQLITE_TEXT:    return 2;
    case SQLITE_BLOB:    return 3;
    default:             return 4;
    }
}

static int ivm_sqlite_cell_cmp(const Cell *a, const Cell *b) {
    int ra = ivm_sqlite_type_rank(a->type);
    int rb = ivm_sqlite_type_rank(b->type);
    if (ra != rb) return (ra < rb) ? -1 : 1;
    if (a->type == SQLITE_INTEGER && b->type == SQLITE_FLOAT) {
        double da = (double)a->i64;
        if (da < b->f64) return -1;
        if (da > b->f64) return 1;
        return 0;
    }
    if (a->type == SQLITE_FLOAT && b->type == SQLITE_INTEGER) {
        double db = (double)b->i64;
        if (a->f64 < db) return -1;
        if (a->f64 > db) return 1;
        return 0;
    }
    return cell_canon_cmp(a, b);
}

/* Comparator for Top-K rows in `ORDER BY g_expr DESC, pk0 ASC [, pk1 ASC]` (last col is g_expr,
 * first npk_cols are PK columns — matches View 5 projection!). */
static int ivm_topk_row_cmp(const Row *a, const Row *b, const TableDef *ta) {
    int gcol = ta->npk_cols;
    /* Column `gcol` is DESC (SQLite sort order: NULL < INT/REAL < TEXT < BLOB). */
    int c = ivm_sqlite_cell_cmp(&a->cells[gcol], &b->cells[gcol]);
    if (c != 0) return -c; /* DESC */
    for (int k = 0; k < ta->npk_cols; k++) {
        c = ivm_sqlite_cell_cmp(&a->cells[k], &b->cells[k]);
        if (c != 0) return c; /* ASC */
    }
    return 0;
}

static void ivm_topk_sort(QueryResult *qr, const TableDef *ta) {
    for (size_t i = 1; i < qr->nrows; i++) {
        Row key = qr->rows[i];
        size_t j = i;
        while (j > 0 && ivm_topk_row_cmp(&qr->rows[j - 1], &key, ta) > 0) {
            qr->rows[j] = qr->rows[j - 1];
            j--;
        }
        qr->rows[j] = key;
    }
}

/* Emit strict lexicographic keyset seek predicate strictly AFTER `cutoff` row in `ORDER BY g_expr DESC, pk ASC`.
 * Uses unary `+` to strip column affinity so SQLite compares raw storage classes identically to ORDER BY. */
static void ivm_emit_topk_seek_after(StrBuf *sb, const TableDef *ta, const char *g_expr, const Row *cutoff) {
    int gcol = ta->npk_cols;
    const Cell *gc = &cutoff->cells[gcol];
    /* Note: in SQLite DESC order, non-NULLs come first, NULLs last.
     * - If cutoff g is NULL: only rows with g IS NULL and pk > cutoff.pk come after.
     * - If cutoff g is non-NULL: rows with (+g < cutoff.g) OR (g IS NULL) OR (+g = cutoff.g AND +pk > cutoff.pk) come after! */
    if (gc->type == SQLITE_NULL) {
        sb_printf(sb, "(%s IS NULL AND (", g_expr);
    } else {
        sb_printf(sb, "(((+%s) < ", g_expr);
        ivm_emit_cell_literal(sb, gc);
        sb_printf(sb, ") OR (%s IS NULL) OR ((+%s) = ", g_expr, g_expr);
        ivm_emit_cell_literal(sb, gc);
        sb_append(sb, " AND (");
    }
    if (ta->npk_cols == 1) {
        sb_printf(sb, "(+a.%s) > ", ta->cols[ta->pk_col[0]].name);
        ivm_emit_cell_literal(sb, &cutoff->cells[0]);
    } else {
        sb_printf(sb, "((+a.%s) > ", ta->cols[ta->pk_col[0]].name);
        ivm_emit_cell_literal(sb, &cutoff->cells[0]);
        sb_printf(sb, ") OR ((+a.%s) = ", ta->cols[ta->pk_col[0]].name);
        ivm_emit_cell_literal(sb, &cutoff->cells[0]);
        sb_printf(sb, " AND (+a.%s) > ", ta->cols[ta->pk_col[1]].name);
        ivm_emit_cell_literal(sb, &cutoff->cells[1]);
        sb_append_ch(sb, ')');
    }
    sb_append(sb, gc->type == SQLITE_NULL ? "))" : ")))");
}

static void run_diff_ivm_delta_mvcc(Rng *rng, SysSqlite *sys, int round,
                                    DiffStats *stats, const Config *cfg) {
    Schema sc;
    gen_schema(rng, &sc);
    if (sc.ntables < 2) return;

    const char *backend_names[3] = { ":memory:", "posix_cow", "mem_obj" };
    int backend_kind = round % 3;
    char uri[256];
    char posix_path[256];
    posix_path[0] = '\0';
    if (backend_kind == 0) {
        snprintf(uri, sizeof(uri), ":memory:");
    } else if (backend_kind == 1) {
        snprintf(posix_path, sizeof(posix_path), "/tmp/fuzz_ivm_r%d_%ld.db", round, (long)getpid());
        unlink_db_files(posix_path);
        snprintf(uri, sizeof(uri), "%s", posix_path);
    } else {
        snprintf(uri, sizeof(uri), "mem://fuzz_ivm_%016" PRIx64 "_%d/db", cfg->seed, round);
    }

    db_engine *eng = NULL;
    db_worker *wrk = NULL;
    db_conn *conn = NULL;
    sys_sqlite3 *sys_db = NULL;

    if (db_engine_open(uri, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, &eng) != DB_OK || !eng) {
        fprintf(stderr, "IVM fuzz: db_engine_open(%s) failed on round %d\n", uri, round);
        abort();
    }
    wrk = db_worker_create(0);
    if (!wrk || db_conn_open(eng, wrk, &conn) != DB_OK || !conn) {
        fprintf(stderr, "IVM fuzz: db_conn_open failed on round %d\n", round);
        abort();
    }
    if (sys->open(":memory:", &sys_db) != SQLITE_OK || !sys_db) {
        fprintf(stderr, "IVM fuzz: sys open failed on round %d\n", round);
        abort();
    }

    StrBuf sql, pred_a, pred_b, q_view[6], ctx_buf;
    sb_init(&sql);
    sb_init(&pred_a);
    sb_init(&pred_b);
    sb_init(&ctx_buf);
    for (int v = 0; v < 6; v++) sb_init(&q_view[v]);

    /* 1. Apply schema & seed rows per table (every 5th round seeds 150..200 rows to force
     *    multi-level B+Tree splits & verify CoW subtree pruning in `db_engine_diff_pins`!) */
    bool big_tree_round = (round % 5 == 0);
    bool setup_ok = true;
    for (int ti = 0; ti < sc.ntables; ti++) {
        emit_create_table_sql(&sc.tables[ti], &sql);
        sb_append(&ctx_buf, sql.data);
        sb_append(&ctx_buf, ";\n");
        if (!ivm_exec_both(conn, sys, sys_db, sql.data)) setup_ok = false;
    }
    for (int ii = 0; ii < sc.nindexes; ii++) {
        emit_create_index_sql(&sc, &sc.indexes[ii], &sql);
        if (!ivm_exec_both(conn, sys, sys_db, sql.data)) setup_ok = false;
    }
    for (int ti = 0; ti < sc.ntables && setup_ok; ti++) {
        TableDef *t = &sc.tables[ti];
        int nrows = (big_tree_round && ti == 0) ? rng_int(rng, 150, 200) : rng_int(rng, 18, 36);
        (void)ivm_exec_both(conn, sys, sys_db, "BEGIN");
        for (int r = 0; r < nrows; r++) {
            sb_reset(&sql);
            sb_printf(&sql, "INSERT INTO %s VALUES (", t->name);
            emit_safe_pk_val(rng, &sql, t, t->next_pk++);
            for (int ci = 1; ci < t->ncols; ci++) {
                sb_append(&sql, ", ");
                emit_edge_literal(rng, &sql, t->cols[ci].type, !t->cols[ci].not_null, true);
            }
            sb_append_ch(&sql, ')');
            (void)ivm_exec_both(conn, sys, sys_db, sql.data);
        }
        (void)ivm_exec_both(conn, sys, sys_db, "COMMIT");
    }

    if (!setup_ok) {
        goto cleanup;
    }

    /* 2. Build 5 randomized IVM views over t0 & t1 */
    const TableDef *ta = &sc.tables[0];
    const TableDef *tb = &sc.tables[1];

    sb_reset(&pred_a);
    emit_where_pred(rng, &pred_a, ta, "a", 1);
    sb_reset(&pred_b);
    emit_where_pred(rng, &pred_b, tb, "b", 1);

    /* View 0: Single-table filter + projection */
    sb_reset(&q_view[0]);
    sb_append(&q_view[0], "SELECT ");
    ivm_emit_pk_select(&q_view[0], ta, "a");
    sb_printf(&q_view[0], ", a.c1, a.c2, COALESCE(a.c3, 'nil') FROM %s AS a WHERE (%s)",
              ta->name, pred_a.data);

    /* View 1: 2-way equijoin t0 JOIN t1 ON a.c1 = b.c1 */
    sb_reset(&q_view[1]);
    sb_append(&q_view[1], "SELECT ");
    ivm_emit_pk_select(&q_view[1], ta, "a");
    sb_append(&q_view[1], ", ");
    ivm_emit_pk_select(&q_view[1], tb, "b");
    sb_printf(&q_view[1], ", a.c1, b.c2 FROM %s AS a JOIN %s AS b ON a.c1 = b.c1 WHERE (%s) AND (%s)",
              ta->name, tb->name, pred_a.data, pred_b.data);

    /* View 2: Correlated EXISTS semi-join */
    sb_reset(&q_view[2]);
    sb_append(&q_view[2], "SELECT ");
    ivm_emit_pk_select(&q_view[2], ta, "a");
    sb_printf(&q_view[2], ", a.c1, a.c2 FROM %s AS a WHERE (%s) AND EXISTS "
              "(SELECT 1 FROM %s AS b WHERE b.c1 = a.c1 AND (%s))",
              ta->name, pred_a.data, tb->name, pred_b.data);

    /* View 3: GROUP BY aggregates (COUNT, safe SUM, MIN, MAX) on t0.c1 */
    bool g_nocase = (ta->cols[1].coll == COLL_NOCASE);
    const char *g_expr = g_nocase ? "LOWER(a.c1)" : "a.c1";
    sb_reset(&q_view[3]);
    sb_printf(&q_view[3],
              "SELECT %s, COUNT(*), "
              "SUM(CASE WHEN TYPEOF(a.c1) = 'integer' AND a.c1 BETWEEN -1000000000 AND 1000000000 THEN a.c1 ELSE 0 END), "
              "MIN(a.id), MAX(a.id) "
              "FROM %s AS a WHERE (%s) GROUP BY %s",
              g_expr, ta->name, pred_a.data, g_expr);

    /* View 4: Global O(1) arithmetic aggregate (COUNT, safe SUM) on t0 */
    sb_reset(&q_view[4]);
    sb_printf(&q_view[4],
              "SELECT COUNT(*), COALESCE(SUM(CASE WHEN TYPEOF(a.c1) = 'integer' AND a.c1 BETWEEN -1000000000 AND 1000000000 THEN a.c1 ELSE 0 END), 0) "
              "FROM %s AS a WHERE (%s)",
              ta->name, pred_a.data);

    /* View 5: Tier-3 Invalidation (`ORDER BY ... LIMIT 5` with deterministic PK tie-breaker) */
    sb_reset(&q_view[5]);
    sb_append(&q_view[5], "SELECT ");
    ivm_emit_pk_select(&q_view[5], ta, "a");
    sb_printf(&q_view[5], ", %s FROM %s AS a WHERE (%s) ORDER BY %s DESC, ",
              g_expr, ta->name, pred_a.data, g_expr);
    ivm_emit_pk_select(&q_view[5], ta, "a");
    sb_append(&q_view[5], " ASC LIMIT 5");

    /* 3. Pin initial root S_0 and hydrate all 6 incremental views */
    db_root_pin *pin_prev = NULL;
    if (db_engine_pin_current_root(eng, &pin_prev) != DB_OK || !pin_prev) {
        fprintf(stderr, "IVM fuzz: pin S_0 failed\n");
        abort();
    }
    db_conn *conn_init = NULL;
    if (db_conn_open_pinned(eng, wrk, pin_prev, &conn_init) != DB_OK || !conn_init) {
        fprintf(stderr, "IVM fuzz: open_pinned S_0 failed\n");
        abort();
    }

    QueryResult v_inc[6];
    for (int v = 0; v < 6; v++) {
        run_db_conn_query(conn_init, q_view[v].data, &v_inc[v]);
    }
    db_conn_close(conn_init);
    conn_init = NULL;

    /* 4. Run 5 randomized mutation waves per round */
    const int n_waves = 5;
    for (int wave = 0; wave < n_waves; wave++) {
        int n_ops = rng_int(rng, 2, 5);
        bool do_tx_watch = (wave % 2 == 0);
        bool do_rollback = do_tx_watch && rng_prob(rng, 1, 3);

        if (do_tx_watch) {
            (void)ivm_exec_both(conn, sys, sys_db, "BEGIN");
        }
        for (int op = 0; op < n_ops; op++) {
            /* Inject explicit coalescing bursts (insert+delete or insert+update) 25% of the time */
            if (op == 0 && rng_prob(rng, 1, 4)) {
                int tmp_pk = sc.tables[0].next_pk++;
                StrBuf pk_lit;
                sb_init(&pk_lit);
                emit_safe_pk_val(rng, &pk_lit, &sc.tables[0], tmp_pk);
                sb_reset(&sql);
                sb_printf(&sql, "INSERT OR IGNORE INTO t0 VALUES (%s", pk_lit.data);
                for (int ci = 1; ci < sc.tables[0].ncols; ci++) {
                    sb_append(&sql, ", ");
                    emit_edge_literal(rng, &sql, sc.tables[0].cols[ci].type, !sc.tables[0].cols[ci].not_null, true);
                }
                sb_append_ch(&sql, ')');
                (void)ivm_exec_both(conn, sys, sys_db, sql.data);
                sb_reset(&sql);
                if (rng_prob(rng, 1, 2)) {
                    sb_printf(&sql, "DELETE FROM t0 WHERE id IS %s", pk_lit.data);
                } else {
                    sb_printf(&sql, "UPDATE t0 SET c1 = %d WHERE id IS %s", rng_int(rng, -3, 10), pk_lit.data);
                }
                (void)ivm_exec_both(conn, sys, sys_db, sql.data);
                sb_free(&pk_lit);
                continue;
            }
            if (do_tx_watch && op == 1 && rng_prob(rng, 1, 2)) {
                (void)ivm_exec_both(conn, sys, sys_db, "SAVEPOINT ivm_sp");
                gen_dml_stmt(rng, &sc, &sql);
                (void)ivm_exec_both(conn, sys, sys_db, sql.data);
                (void)ivm_exec_both(conn, sys, sys_db, "ROLLBACK TO ivm_sp");
                (void)ivm_exec_both(conn, sys, sys_db, "RELEASE ivm_sp");
                continue;
            }
            gen_dml_stmt(rng, &sc, &sql);
            (void)ivm_exec_both(conn, sys, sys_db, sql.data);
        }

        if (do_tx_watch) {
            /* Exercise `db_tx_diff_watched` filtering strictly to `t0` before COMMIT/ROLLBACK */
            const char *watched[1] = { "t0" };
            TxWatchAcc tw = { 0, 0, 0 };
            db_diff_stats tw_st;
            memset(&tw_st, 0, sizeof(tw_st));
            int wrc = db_tx_diff_watched(conn, watched, 1, ivm_tx_watch_cb, &tw, &tw_st);
            bool watch_ok = (wrc == DB_OK && tw.saw_other == 0);
            QueryResult dummy_ok = {0}, dummy_bad = {0};
            dummy_ok.rc = SQLITE_OK;
            dummy_bad.rc = watch_ok ? SQLITE_OK : SQLITE_ERROR;
            if (!watch_ok) dummy_bad.errmsg = xstrdup_safe("db_tx_diff_watched failed or leaked unwatched table");
            record_feature_result(stats, cfg, round, FAM_IVM_DELTA_MVCC,
                                  "tx_diff_watched", "db_tx_diff_watched(t0)", ctx_buf.data,
                                  &dummy_bad, &dummy_ok, watch_ok ? CMP_MATCH : CMP_MVCC_ERR_SYS_OK, 0);
            qr_free(&dummy_bad);

            if (do_rollback) {
                (void)ivm_exec_both(conn, sys, sys_db, "ROLLBACK");
            } else {
                (void)ivm_exec_both(conn, sys, sys_db, "COMMIT");
            }
        }

        /* Pin S_k, compute CoW B+Tree diff S_{k-1} -> S_k, open pinned snapshots */
        db_root_pin *pin_curr = NULL;
        if (db_engine_pin_current_root(eng, &pin_curr) != DB_OK || !pin_curr) {
            fprintf(stderr, "IVM fuzz: pin S_k failed\n");
            abort();
        }
        IvmDiffCollector col;
        memset(&col, 0, sizeof(col));
        col.sc = &sc;
        db_diff_stats dst;
        memset(&dst, 0, sizeof(dst));
        int drc = db_engine_diff_pins(eng, pin_prev, pin_curr, DB_DIFF_DEFAULT,
                                      ivm_diff_collect_cb, &col, &dst);

        if (drc != DB_OK || col.decode_errors > 0 || (do_rollback && dst.entry_count != 0)) {
            QueryResult rbad = {0}, rok = {0};
            rbad.rc = SQLITE_ERROR;
            char em[256];
            snprintf(em, sizeof(em), "diff_pins rc=%d decode_err=%d entries=%" PRIu64 " rollback=%d backend=%s",
                     drc, col.decode_errors, dst.entry_count, do_rollback ? 1 : 0, backend_names[backend_kind]);
            rbad.errmsg = xstrdup_safe(em);
            rok.rc = SQLITE_OK;
            record_feature_result(stats, cfg, round, FAM_IVM_DELTA_MVCC,
                                  "diff_pins", em, ctx_buf.data, &rbad, &rok, CMP_MVCC_ERR_SYS_OK, 0);
            qr_free(&rbad);
            ivm_collector_free(&col);
            db_root_pin_release(pin_prev);
            pin_prev = pin_curr;
            continue;
        }

        db_conn *conn_prev = NULL, *conn_curr = NULL;
        if (db_conn_open_pinned(eng, wrk, pin_prev, &conn_prev) != DB_OK ||
            db_conn_open_pinned(eng, wrk, pin_curr, &conn_curr) != DB_OK) {
            fprintf(stderr, "IVM fuzz: open_pinned prev/curr failed\n");
            abort();
        }

        /* Collect unique touched PKs per table (0..ntables-1) and touched group keys for t0 */
        IvmKeySet touched_pks[MAX_TABLES];
        memset(touched_pks, 0, sizeof(touched_pks));
        IvmKeySet touched_groups;
        memset(&touched_groups, 0, sizeof(touched_groups));
        IvmKeySet touched_tb_c1;
        memset(&touched_tb_c1, 0, sizeof(touched_tb_c1));

        for (size_t i = 0; i < col.count; i++) {
            const IvmDecodedDiff *d = &col.items[i];
            const TableDef *t = &sc.tables[d->table_idx];
            if (d->has_old) {
                Row pk;
                ivm_extract_pk_row(t, &d->old_row, &pk);
                ivm_keyset_add(&touched_pks[d->table_idx], &pk, t, -1);
                ivm_row_free(&pk);
                if (d->table_idx == 0 && d->old_row.ncols > 1) {
                    Row gk = { .ncols = 1, .cells = &d->old_row.cells[1] };
                    ivm_keyset_add(&touched_groups, &gk, ta, 1);
                }
                if (d->table_idx == 1 && d->old_row.ncols > 1 && d->old_row.cells[1].type != SQLITE_NULL) {
                    Row jk = { .ncols = 1, .cells = &d->old_row.cells[1] };
                    ivm_keyset_add(&touched_tb_c1, &jk, tb, 1);
                }
            }
            if (d->has_new) {
                Row pk;
                ivm_extract_pk_row(t, &d->new_row, &pk);
                ivm_keyset_add(&touched_pks[d->table_idx], &pk, t, -1);
                ivm_row_free(&pk);
                if (d->table_idx == 0 && d->new_row.ncols > 1) {
                    Row gk = { .ncols = 1, .cells = &d->new_row.cells[1] };
                    ivm_keyset_add(&touched_groups, &gk, ta, 1);
                }
                if (d->table_idx == 1 && d->new_row.ncols > 1 && d->new_row.cells[1].type != SQLITE_NULL) {
                    Row jk = { .ncols = 1, .cells = &d->new_row.cells[1] };
                    ivm_keyset_add(&touched_tb_c1, &jk, tb, 1);
                }
            }
        }

        /* ---- Check 0: Diff Completeness across EVERY table in schema (rowid & WITHOUT ROWID!) ---- */
        bool diff_complete = true;
        for (int ti = 0; ti < sc.ntables && diff_complete; ti++) {
            const TableDef *t = &sc.tables[ti];
            sb_reset(&sql);
            sb_printf(&sql, "SELECT * FROM %s", t->name);
            QueryResult rp, rc;
            run_db_conn_query(conn_prev, sql.data, &rp);
            run_db_conn_query(conn_curr, sql.data, &rc);
            /* Every row present in rp that is absent or modified in rc (and vice versa) MUST be in touched_pks[ti]! */
            for (int side = 0; side < 2 && diff_complete; side++) {
                const QueryResult *src = (side == 0) ? &rp : &rc;
                const QueryResult *oth = (side == 0) ? &rc : &rp;
                for (size_t i = 0; i < src->nrows && diff_complete; i++) {
                    bool exact_in_oth = false;
                    for (size_t j = 0; j < oth->nrows; j++) {
                        if (rows_equal(&src->rows[i], &oth->rows[j], NULL)) {
                            exact_in_oth = true;
                            break;
                        }
                    }
                    if (!exact_in_oth) {
                        Row pk;
                        ivm_extract_pk_row(t, &src->rows[i], &pk);
                        bool in_diff = false;
                        for (size_t k = 0; k < touched_pks[ti].count; k++) {
                            if (ivm_pk_rows_equal(t, &touched_pks[ti].rows[k], &pk)) {
                                in_diff = true;
                                break;
                            }
                        }
                        if (!in_diff) {
                            StrBuf rmsg;
                            sb_init(&rmsg);
                            sb_printf(&rmsg, "missed %s %s pk=", t->name, side == 0 ? "prev" : "curr");
                            format_row(&rmsg, &pk);
                            sb_append(&rmsg, " row=");
                            format_row(&rmsg, &src->rows[i]);
                            fprintf(stderr, "  [IVM DIFF MISS] round=%d wave=%d %s (touched=%zu)\n",
                                    round, wave, rmsg.data, touched_pks[ti].count);
                            sb_free(&rmsg);
                            diff_complete = false;
                        }
                        ivm_row_free(&pk);
                    }
                }
            }
            qr_free(&rp);
            qr_free(&rc);
        }
        if (!diff_complete) {
            QueryResult rbad = {0}, rok = {0};
            rbad.rc = SQLITE_ERROR;
            rbad.errmsg = xstrdup_safe("db_engine_diff_pins missed a changed row between pin_prev and pin_curr");
            rok.rc = SQLITE_OK;
            record_feature_result(stats, cfg, round, FAM_IVM_DELTA_MVCC,
                                  "diff_completeness", "SELECT * FROM t*", ctx_buf.data,
                                  &rbad, &rok, CMP_MVCC_ERR_SYS_OK, 0);
            qr_free(&rbad);
        }

        /* ---- Incremental Update View 0: Single-table filter + projection ---- */
        bool retract_ok[6] = { true, true, true, true, true, true };
        for (size_t i = 0; i < touched_pks[0].count; i++) {
            sb_reset(&sql);
            sb_printf(&sql, "%s AND (", q_view[0].data);
            ivm_emit_pk_where(&sql, ta, "a", &touched_pks[0].rows[i]);
            sb_append_ch(&sql, ')');
            QueryResult old_r, new_r;
            run_db_conn_query(conn_prev, sql.data, &old_r);
            run_db_conn_query(conn_curr, sql.data, &new_r);
            if (!ivm_multiset_retract(&v_inc[0], &old_r)) retract_ok[0] = false;
            ivm_multiset_insert(&v_inc[0], &new_r);
            qr_free(&old_r);
            qr_free(&new_r);
        }

        /* ---- Incremental Update View 1: 2-way equijoin (dual-root affected-pair dedup) ---- */
        IvmKeySet affected_pairs;
        memset(&affected_pairs, 0, sizeof(affected_pairs));
        for (size_t i = 0; i < touched_pks[0].count; i++) {
            sb_reset(&sql);
            sb_append(&sql, "SELECT ");
            ivm_emit_pk_select(&sql, ta, "a");
            sb_append(&sql, ", ");
            ivm_emit_pk_select(&sql, tb, "b");
            sb_printf(&sql, " FROM %s AS a JOIN %s AS b ON a.c1 = b.c1 WHERE (", ta->name, tb->name);
            ivm_emit_pk_where(&sql, ta, "a", &touched_pks[0].rows[i]);
            sb_append_ch(&sql, ')');
            for (int side = 0; side < 2; side++) {
                QueryResult pr;
                run_db_conn_query(side == 0 ? conn_prev : conn_curr, sql.data, &pr);
                for (size_t k = 0; k < pr.nrows; k++) ivm_keyset_add(&affected_pairs, &pr.rows[k], NULL, -1);
                qr_free(&pr);
            }
        }
        for (size_t i = 0; i < touched_pks[1].count; i++) {
            sb_reset(&sql);
            sb_append(&sql, "SELECT ");
            ivm_emit_pk_select(&sql, ta, "a");
            sb_append(&sql, ", ");
            ivm_emit_pk_select(&sql, tb, "b");
            sb_printf(&sql, " FROM %s AS a JOIN %s AS b ON a.c1 = b.c1 WHERE (", ta->name, tb->name);
            ivm_emit_pk_where(&sql, tb, "b", &touched_pks[1].rows[i]);
            sb_append_ch(&sql, ')');
            for (int side = 0; side < 2; side++) {
                QueryResult pr;
                run_db_conn_query(side == 0 ? conn_prev : conn_curr, sql.data, &pr);
                for (size_t k = 0; k < pr.nrows; k++) ivm_keyset_add(&affected_pairs, &pr.rows[k], NULL, -1);
                qr_free(&pr);
            }
        }
        for (size_t i = 0; i < affected_pairs.count; i++) {
            Row a_pk = { .ncols = ta->npk_cols, .cells = affected_pairs.rows[i].cells };
            Row b_pk = { .ncols = tb->npk_cols, .cells = affected_pairs.rows[i].cells + ta->npk_cols };
            sb_reset(&sql);
            sb_printf(&sql, "%s AND (", q_view[1].data);
            ivm_emit_pk_where(&sql, ta, "a", &a_pk);
            sb_append(sql.data ? &sql : &sql, ") AND (");
            ivm_emit_pk_where(&sql, tb, "b", &b_pk);
            sb_append_ch(&sql, ')');
            QueryResult old_r, new_r;
            run_db_conn_query(conn_prev, sql.data, &old_r);
            run_db_conn_query(conn_curr, sql.data, &new_r);
            if (!ivm_multiset_retract(&v_inc[1], &old_r)) retract_ok[1] = false;
            ivm_multiset_insert(&v_inc[1], &new_r);
            qr_free(&old_r);
            qr_free(&new_r);
        }
        ivm_keyset_free(&affected_pairs);

        /* ---- Incremental Update View 2: Correlated EXISTS semi-join (dual-root reverse_pk) ---- */
        IvmKeySet affected_semi;
        memset(&affected_semi, 0, sizeof(affected_semi));
        for (size_t i = 0; i < touched_pks[0].count; i++) {
            ivm_keyset_add(&affected_semi, &touched_pks[0].rows[i], ta, -1);
        }
        for (size_t i = 0; i < touched_tb_c1.count; i++) {
            sb_reset(&sql);
            sb_append(&sql, "SELECT ");
            ivm_emit_pk_select(&sql, ta, "a");
            /* Respect SQLite cross-affinity equality (`b.c1 = a.c1` uses NUMERIC affinity when
             * b.c1 is INTEGER/REAL/NUMERIC and a.c1 is TEXT, e.g. '2.0' == 2!). */
            sb_printf(&sql, " FROM %s AS a WHERE (a.c1 = ", ta->name);
            ivm_emit_cell_literal(&sql, &touched_tb_c1.rows[i].cells[0]);
            if (tb->cols[1].type != COL_TEXT && ta->cols[1].type == COL_TEXT) {
                sb_append(&sql, " OR CAST(a.c1 AS NUMERIC) = ");
                ivm_emit_cell_literal(&sql, &touched_tb_c1.rows[i].cells[0]);
            }
            sb_append_ch(&sql, ')');
            for (int side = 0; side < 2; side++) {
                QueryResult rr;
                run_db_conn_query(side == 0 ? conn_prev : conn_curr, sql.data, &rr);
                for (size_t k = 0; k < rr.nrows; k++) ivm_keyset_add(&affected_semi, &rr.rows[k], ta, -1);
                qr_free(&rr);
            }
        }
        for (size_t i = 0; i < affected_semi.count; i++) {
            sb_reset(&sql);
            sb_printf(&sql, "%s AND (", q_view[2].data);
            ivm_emit_pk_where(&sql, ta, "a", &affected_semi.rows[i]);
            sb_append_ch(&sql, ')');
            QueryResult old_r, new_r;
            run_db_conn_query(conn_prev, sql.data, &old_r);
            run_db_conn_query(conn_curr, sql.data, &new_r);
            if (!ivm_multiset_retract(&v_inc[2], &old_r)) retract_ok[2] = false;
            ivm_multiset_insert(&v_inc[2], &new_r);
            qr_free(&old_r);
            qr_free(&new_r);
        }
        ivm_keyset_free(&affected_semi);

        /* ---- Incremental Update View 3: GROUP BY aggregates (keyed group delta) ---- */
        for (size_t i = 0; i < touched_groups.count; i++) {
            sb_reset(&sql);
            sb_printf(&sql,
                      "SELECT %s, COUNT(*), "
                      "SUM(CASE WHEN TYPEOF(a.c1) = 'integer' AND a.c1 BETWEEN -1000000000 AND 1000000000 THEN a.c1 ELSE 0 END), "
                      "MIN(a.id), MAX(a.id) "
                      "FROM %s AS a WHERE (%s) AND (%s IS %s",
                      g_expr, ta->name, pred_a.data, g_expr, g_nocase ? "LOWER(" : "");
            ivm_emit_cell_literal(&sql, &touched_groups.rows[i].cells[0]);
            if (g_nocase) sb_append_ch(&sql, ')');
            sb_printf(&sql, ") GROUP BY %s", g_expr);
            QueryResult old_r, new_r;
            run_db_conn_query(conn_prev, sql.data, &old_r);
            run_db_conn_query(conn_curr, sql.data, &new_r);
            if (!ivm_multiset_retract(&v_inc[3], &old_r)) retract_ok[3] = false;
            ivm_multiset_insert(&v_inc[3], &new_r);
            qr_free(&old_r);
            qr_free(&new_r);
        }

        /* ---- Incremental Update View 4: Global O(1) arithmetic aggregate ---- */
        if (v_inc[4].nrows == 1 && v_inc[4].ncols == 2) {
            int64_t d_cnt = 0, d_sum = 0;
            for (size_t i = 0; i < touched_pks[0].count; i++) {
                sb_reset(&sql);
                sb_printf(&sql,
                          "SELECT COUNT(*), COALESCE(SUM(CASE WHEN TYPEOF(a.c1) = 'integer' AND a.c1 BETWEEN -1000000000 AND 1000000000 THEN a.c1 ELSE 0 END), 0) "
                          "FROM %s AS a WHERE (%s) AND (",
                          ta->name, pred_a.data);
                ivm_emit_pk_where(&sql, ta, "a", &touched_pks[0].rows[i]);
                sb_append_ch(&sql, ')');
                QueryResult old_r, new_r;
                run_db_conn_query(conn_prev, sql.data, &old_r);
                run_db_conn_query(conn_curr, sql.data, &new_r);
                if (old_r.nrows == 1) {
                    d_cnt -= old_r.rows[0].cells[0].i64;
                    d_sum -= old_r.rows[0].cells[1].i64;
                }
                if (new_r.nrows == 1) {
                    d_cnt += new_r.rows[0].cells[0].i64;
                    d_sum += new_r.rows[0].cells[1].i64;
                }
                qr_free(&old_r);
                qr_free(&new_r);
            }
            v_inc[4].rows[0].cells[0].i64 += d_cnt;
            v_inc[4].rows[0].cells[1].i64 += d_sum;
        }

        /* ---- Incremental Update View 5: Yi et al. Top-K Cutoff + LIMIT 1 Keyset Refill ---- */
        if (touched_pks[0].count > 0) {
            /* Only use keyset cutoff/refill when c1 is numeric/integer-clean (mixed-type SQLite
             * comparisons between INT/REAL/TEXT are still exercised cleanly via fallback if mixed). */
            bool has_mixed_g = false;
            bool pk_nocase = false;
            for (int k = 0; k < ta->npk_cols; k++) {
                if (ta->cols[ta->pk_col[k]].coll == COLL_NOCASE) pk_nocase = true;
            }
            for (size_t i = 0; i < v_inc[5].nrows; i++) {
                int t = v_inc[5].rows[i].cells[ta->npk_cols].type;
                if (t == SQLITE_FLOAT) has_mixed_g = true;
            }
            if (has_mixed_g || pk_nocase) {
                qr_free(&v_inc[5]);
                run_db_conn_query(conn_curr, q_view[5].data, &v_inc[5]);
            } else {
                const size_t K = 5;
                bool had_full = (v_inc[5].nrows == K);
                Row old_cutoff = {0};
                if (had_full) ivm_row_copy(&old_cutoff, &v_inc[5].rows[K - 1]);

                /* Probe ONLY touched PKs on conn_curr and update v_inc[5] in memory. */
                for (size_t i = 0; i < touched_pks[0].count; i++) {
                    /* Remove existing entry with this PK if present in window. */
                    for (size_t j = 0; j < v_inc[5].nrows; j++) {
                        Row wpk = { .ncols = ta->npk_cols, .cells = v_inc[5].rows[j].cells };
                        if (ivm_pk_rows_equal(ta, &wpk, &touched_pks[0].rows[i])) {
                            ivm_row_free(&v_inc[5].rows[j]);
                            if (j + 1 < v_inc[5].nrows) v_inc[5].rows[j] = v_inc[5].rows[v_inc[5].nrows - 1];
                            v_inc[5].nrows--;
                            break;
                        }
                    }
                    sb_reset(&sql);
                    sb_append(&sql, "SELECT ");
                    ivm_emit_pk_select(&sql, ta, "a");
                    sb_printf(&sql, ", %s FROM %s AS a WHERE (%s) AND (", g_expr, ta->name, pred_a.data);
                    ivm_emit_pk_where(&sql, ta, "a", &touched_pks[0].rows[i]);
                    sb_append_ch(&sql, ')');
                    QueryResult nr;
                    run_db_conn_query(conn_curr, sql.data, &nr);
                    if (nr.nrows == 1 && nr.rows[0].cells[ta->npk_cols].type == SQLITE_FLOAT) {
                        has_mixed_g = true;
                    }
                    ivm_multiset_insert(&v_inc[5], &nr);
                    qr_free(&nr);
                }

                if (has_mixed_g) {
                    qr_free(&v_inc[5]);
                    run_db_conn_query(conn_curr, q_view[5].data, &v_inc[5]);
                } else {
                    ivm_topk_sort(&v_inc[5], ta);
                    if (!had_full) {
                        while (v_inc[5].nrows > K) {
                            ivm_row_free(&v_inc[5].rows[--v_inc[5].nrows]);
                        }
                    } else {
                        /* Count guaranteed prefix rows <= old_cutoff */
                        size_t gpref = 0;
                        while (gpref < v_inc[5].nrows &&
                               ivm_topk_row_cmp(&v_inc[5].rows[gpref], &old_cutoff, ta) <= 0) {
                            gpref++;
                        }
                        if (gpref >= K) {
                            while (v_inc[5].nrows > K) {
                                ivm_row_free(&v_inc[5].rows[--v_inc[5].nrows]);
                            }
                        } else {
                            /* Drop rows > old_cutoff (refill from conn_curr will pull exact winners > old_cutoff!) */
                            while (v_inc[5].nrows > gpref) {
                                ivm_row_free(&v_inc[5].rows[--v_inc[5].nrows]);
                            }
                            size_t deficit = K - gpref;
                            Row cursor;
                            ivm_row_copy(&cursor, &old_cutoff);
                            for (size_t r = 0; r < deficit; r++) {
                                sb_reset(&sql);
                                sb_append(&sql, "SELECT ");
                                ivm_emit_pk_select(&sql, ta, "a");
                                sb_printf(&sql, ", %s FROM %s AS a WHERE (%s) AND ", g_expr, ta->name, pred_a.data);
                                ivm_emit_topk_seek_after(&sql, ta, g_expr, &cursor);
                                sb_printf(&sql, " ORDER BY %s DESC, ", g_expr);
                                ivm_emit_pk_select(&sql, ta, "a");
                                sb_append(&sql, " ASC LIMIT 1");
                                QueryResult rr;
                                run_db_conn_query(conn_curr, sql.data, &rr);
                                if (rr.nrows == 0) {
                                    qr_free(&rr);
                                    break;
                                }
                                ivm_row_free(&cursor);
                                ivm_row_copy(&cursor, &rr.rows[0]);
                                ivm_multiset_insert(&v_inc[5], &rr);
                                qr_free(&rr);
                            }
                            ivm_row_free(&cursor);
                            ivm_topk_sort(&v_inc[5], ta);
                            while (v_inc[5].nrows > K) {
                                ivm_row_free(&v_inc[5].rows[--v_inc[5].nrows]);
                            }
                        }
                    }
                }
                if (had_full) ivm_row_free(&old_cutoff);
            }
        }

        /* ---- Oracle Check: V_inc[v] == fresh_query(conn_curr) == fresh_query(sys_db) ---- */
        static const char *const vnames[6] = {
            "ivm_filter_proj", "ivm_equijoin_2way", "ivm_exists_semijoin",
            "ivm_group_by_agg", "ivm_global_o1_agg", "ivm_tier3_top_limit"
        };
        for (int v = 0; v < 6; v++) {
            QueryResult fresh_mvcc, fresh_sys;
            run_db_conn_query(conn_curr, q_view[v].data, &fresh_mvcc);
            run_sys_query(sys, sys_db, q_view[v].data, &fresh_sys);

            bool ordered = (v == 5);
            size_t drow = 0;
            CmpKind k1 = retract_ok[v]
                ? compare_results(&v_inc[v], &fresh_mvcc, ordered, 0, &drow)
                : CMP_ROW_COUNT;
            CmpKind k2 = (k1 == CMP_MATCH)
                ? compare_results(&v_inc[v], &fresh_sys, ordered, 0, &drow)
                : k1;

            char lbl[64];
            snprintf(lbl, sizeof(lbl), "%s/%s/w%d%s",
                     vnames[v], backend_names[backend_kind], wave,
                     retract_ok[v] ? "" : "(retract_miss)");
            record_feature_result(stats, cfg, round, FAM_IVM_DELTA_MVCC,
                                  lbl, q_view[v].data,
                                  k2 == CMP_MATCH ? "" : ctx_buf.data,
                                  &v_inc[v], k1 != CMP_MATCH ? &fresh_mvcc : &fresh_sys,
                                  k2, drow);
            qr_free(&fresh_mvcc);
            qr_free(&fresh_sys);
        }

        for (int ti = 0; ti < sc.ntables; ti++) ivm_keyset_free(&touched_pks[ti]);
        ivm_keyset_free(&touched_groups);
        ivm_keyset_free(&touched_tb_c1);
        ivm_collector_free(&col);
        db_conn_close(conn_prev);
        db_conn_close(conn_curr);
        db_root_pin_release(pin_prev);
        pin_prev = pin_curr;
    }

    for (int v = 0; v < 6; v++) qr_free(&v_inc[v]);
    db_root_pin_release(pin_prev);

cleanup:
    sb_free(&sql);
    sb_free(&pred_a);
    sb_free(&pred_b);
    sb_free(&ctx_buf);
    for (int v = 0; v < 6; v++) sb_free(&q_view[v]);
    db_conn_close(conn);
    db_worker_destroy(wrk);
    db_engine_close(eng);
    sys->close(sys_db);
    if (posix_path[0]) unlink_db_files(posix_path);
}

#include "fuzz_clients.h"

static int run_diff_fuzzer(const Config *cfg, SysSqlite *sys) {
    printf("=== Mode 2: Differential SQLancer-Style Fuzzer (%d rounds x %d queries = %d queries, seed=0x%016" PRIx64 "%s) ===\n",
           cfg->diff_rounds, cfg->queries_per_round,
           cfg->diff_rounds * cfg->queries_per_round, cfg->seed,
           cfg->object_store ? ", backend=mem:// object-store" : "");
    fflush(stdout);

    double t0 = now_sec();
    DiffStats stats;
    memset(&stats, 0, sizeof(stats));

    StrBuf sql, replay, schema_summary;
    sb_init(&sql);
    sb_init(&replay);
    sb_init(&schema_summary);

    for (int round = 0; round < cfg->diff_rounds; round++) {
        Rng rng;
        rng_seed(&rng, cfg->seed ^ (0xD1FF000000000000ULL + (uint64_t)round * 0x9E3779B97F4A7C15ULL));

        if (round < cfg->start_round) continue;
        if (cfg->dump_round >= 0 && round != cfg->dump_round) continue;
        ring_round(round);

        if (cfg->only_ivm) {
            run_diff_ivm_delta_mvcc(&rng, sys, round, &stats, cfg);
            continue;
        }
        if (cfg->only_clients) {
            run_diff_clients(sys, round, &stats, cfg);
            continue;
        }

        sqlite3 *mvcc_db = NULL;
        sys_sqlite3 *sys_db = NULL;
        char obj_uri[256];
        obj_uri[0] = '\0';
        if (cfg->object_store) {
            snprintf(obj_uri, sizeof(obj_uri), "mem://fuzz_diff_mode2_%016" PRIx64 "_%d/db",
                     cfg->seed, round);
            if (sqlite3_open_v2(obj_uri, &mvcc_db,
                                SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL) != SQLITE_OK || !mvcc_db) {
                fprintf(stderr, "MVCC sqlite3_open_v2(%s) failed on round %d\n", obj_uri, round);
                abort();
            }
        } else {
            if (sqlite3_open(":memory:", &mvcc_db) != SQLITE_OK || !mvcc_db) {
                fprintf(stderr, "MVCC sqlite3_open failed on round %d\n", round);
                abort();
            }
        }
        if (sys->open(":memory:", &sys_db) != SQLITE_OK || !sys_db) {
            fprintf(stderr, "SYS sqlite3_open failed on round %d\n", round);
            abort();
        }

        sb_reset(&replay);
        sb_reset(&schema_summary);

        /* 1. Generate and apply randomized schema */
        Schema sc;
        gen_schema(&rng, &sc);

        bool round_schema_ok = true;
        for (int ti = 0; ti < sc.ntables; ti++) {
            emit_create_table_sql(&sc.tables[ti], &sql);
            sb_append(&schema_summary, sql.data);
            sb_append(&schema_summary, ";\n");
            if (!exec_dml_both(mvcc_db, sys, sys_db, sql.data, &replay, &stats, cfg, round, false)) {
                round_schema_ok = false;
            }
        }
        for (int ii = 0; ii < sc.nindexes; ii++) {
            emit_create_index_sql(&sc, &sc.indexes[ii], &sql);
            sb_append(&schema_summary, sql.data);
            sb_append(&schema_summary, ";\n");
            if (!exec_dml_both(mvcc_db, sys, sys_db, sql.data, &replay, &stats, cfg, round, false)) {
                round_schema_ok = false;
            }
        }

        if (!round_schema_ok) {
            if (cfg->dump_round == round) {
                printf("--- FULL REPLAY ROUND %d ---\n%s", round, replay.data);
            }
            sqlite3_close(mvcc_db);
            sys->close(sys_db);
            continue;
        }

        /* 2. Seed 20..120 rows per table */
        for (int ti = 0; ti < sc.ntables; ti++) {
            TableDef *t = &sc.tables[ti];
            int nrows = rng_int(&rng, 20, 120);
            for (int row = 0; row < nrows; row++) {
                sb_reset(&sql);
                sb_printf(&sql, "INSERT INTO %s VALUES (", t->name);
                emit_safe_pk_val(&rng, &sql, t, t->next_pk++);
                for (int ci = 1; ci < t->ncols; ci++) {
                    sb_append(&sql, ", ");
                    emit_edge_literal(&rng, &sql, t->cols[ci].type, !t->cols[ci].not_null, true);
                }
                sb_append_ch(&sql, ')');
                exec_dml_both(mvcc_db, sys, sys_db, sql.data, &replay, &stats, cfg, round, true);
            }
        }

        /* 3. Execute 15..30 randomized DML + Savepoint/Transaction operations */
        int n_dml_ops = rng_int(&rng, 15, 30);
        int op_i = 0;
        bool did_mid_obj_reopen = false;
        while (op_i < n_dml_ops) {
            if (cfg->object_store && !did_mid_obj_reopen && op_i >= n_dml_ops / 2 &&
                sqlite3_get_autocommit(mvcc_db) != 0) {
                did_mid_obj_reopen = true;
                sqlite3_close(mvcc_db);
                mvcc_db = NULL;
                if (sqlite3_open_v2(obj_uri, &mvcc_db,
                                    SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL) != SQLITE_OK || !mvcc_db) {
                    fprintf(stderr, "MVCC mid-round cold reopen(%s) failed on round %d\n", obj_uri, round);
                    abort();
                }
            }
            if (rng_prob(&rng, 1, 5) && op_i + 4 <= n_dml_ops) {
                /* Transaction + Savepoint sequence */
                exec_dml_both(mvcc_db, sys, sys_db, "BEGIN", &replay, &stats, cfg, round, false);
                gen_dml_stmt(&rng, &sc, &sql);
                exec_dml_both(mvcc_db, sys, sys_db, sql.data, &replay, &stats, cfg, round, true);
                exec_dml_both(mvcc_db, sys, sys_db, "SAVEPOINT s1", &replay, &stats, cfg, round, false);
                int sub_dml = rng_int(&rng, 1, 2);
                for (int k = 0; k < sub_dml; k++) {
                    gen_dml_stmt(&rng, &sc, &sql);
                    exec_dml_both(mvcc_db, sys, sys_db, sql.data, &replay, &stats, cfg, round, true);
                }
                int sp_branch = (int)rng_u64(&rng, 3);
                if (sp_branch == 0) {
                    exec_dml_both(mvcc_db, sys, sys_db, "ROLLBACK TO s1", &replay, &stats, cfg, round, false);
                    gen_dml_stmt(&rng, &sc, &sql);
                    exec_dml_both(mvcc_db, sys, sys_db, sql.data, &replay, &stats, cfg, round, true);
                    exec_dml_both(mvcc_db, sys, sys_db, "RELEASE s1", &replay, &stats, cfg, round, false);
                    exec_dml_both(mvcc_db, sys, sys_db, "COMMIT", &replay, &stats, cfg, round, false);
                } else if (sp_branch == 1) {
                    exec_dml_both(mvcc_db, sys, sys_db, "SAVEPOINT s2", &replay, &stats, cfg, round, false);
                    gen_dml_stmt(&rng, &sc, &sql);
                    exec_dml_both(mvcc_db, sys, sys_db, sql.data, &replay, &stats, cfg, round, true);
                    exec_dml_both(mvcc_db, sys, sys_db, "ROLLBACK TO s2", &replay, &stats, cfg, round, false);
                    exec_dml_both(mvcc_db, sys, sys_db, "RELEASE s2", &replay, &stats, cfg, round, false);
                    exec_dml_both(mvcc_db, sys, sys_db, "RELEASE s1", &replay, &stats, cfg, round, false);
                    exec_dml_both(mvcc_db, sys, sys_db, "COMMIT", &replay, &stats, cfg, round, false);
                } else {
                    exec_dml_both(mvcc_db, sys, sys_db, "RELEASE s1", &replay, &stats, cfg, round, false);
                    exec_dml_both(mvcc_db, sys, sys_db, "ROLLBACK", &replay, &stats, cfg, round, false);
                }
                op_i += 4;
            } else {
                gen_dml_stmt(&rng, &sc, &sql);
                exec_dml_both(mvcc_db, sys, sys_db, sql.data, &replay, &stats, cfg, round, true);
                op_i++;
            }
        }

        /* Verify both DBs have identical table contents after all DML & savepoints */
        bool state_clean = verify_table_states_match(mvcc_db, sys, sys_db, &sc, round, &stats, cfg);
        if (cfg->object_store) {
            /* Cold-reopen mem:// object-storage DB before SELECT / window / sql-ext queries */
            sqlite3_close(mvcc_db);
            mvcc_db = NULL;
            if (sqlite3_open_v2(obj_uri, &mvcc_db,
                                SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL) != SQLITE_OK || !mvcc_db) {
                fprintf(stderr, "MVCC post-DML cold reopen(%s) failed on round %d\n", obj_uri, round);
                abort();
            }
            bool reopen_clean = verify_table_states_match(mvcc_db, sys, sys_db, &sc, round, &stats, cfg);
            state_clean = state_clean && reopen_clean;
        }
        if (state_clean) stats.clean_rounds++;
        else stats.diverged_rounds++;

        if (cfg->dump_round == round) {
            printf("--- FULL REPLAY ROUND %d (state_clean=%d) ---\n%s",
                   round, state_clean ? 1 : 0, replay.data);
        }

        /* 4. Run Q randomized SELECT queries */
        for (int q = 0; q < cfg->queries_per_round; q++) {
            QueryMeta meta;
            gen_diff_query(&rng, &sc, q, &sql, &meta);
            ctx_set("diff_select", cfg->seed, round, q, meta.family, sql.data, (int)sql.len);

            QueryResult rm, rs;
            run_mvcc_query(mvcc_db, sql.data, &rm);
            run_sys_query(sys, sys_db, sql.data, &rs);

            size_t diff_row = 0;
            CmpKind kind = compare_query(mvcc_db, sys, sys_db, &sc, sql.data, &meta, &stats, cfg, round, &rm, &rs, &diff_row);

            stats.total_queries++;
            if (state_clean) stats.clean_round_queries++;
            stats.family_total[meta.family]++;
            stats.kind_counts[kind]++;

            if (kind == CMP_MATCH) {
                stats.matched_queries++;
                if (state_clean) stats.clean_round_matched++;
            } else {
                stats.family_fail[meta.family]++;
                if (stats.query_printed < cfg->max_print) {
                    stats.query_printed++;
                    printf("\n[QUERY MISMATCH #%d] round=%d(%s) query=%d family=%s kind=%s (ordered=%d)\n",
                           stats.query_printed, round, state_clean ? "clean" : "post-dml-diff",
                           q, FAMILY_NAMES[meta.family],
                           cmp_kind_name(kind), meta.ordered ? 1 : 0);
                    printf("  SCHEMA:\n");
                    const char *p = schema_summary.data;
                    while (p && *p) {
                        const char *nl = strchr(p, '\n');
                        if (!nl) {
                            printf("    %s\n", p);
                            break;
                        }
                        printf("    %.*s\n", (int)(nl - p), p);
                        p = nl + 1;
                    }
                    printf("  SQL: %s\n", sql.data);
                    print_diff_details(&rm, &rs, kind, diff_row);
                    fflush(stdout);
                }
            }

            qr_free(&rm);
            qr_free(&rs);
        }

        /* 5. Wave 2A/2B read-only families on the round's randomized schema */
        /* 5a. WINDOW_FUNCS (12 randomized deterministic window queries per round) */
        for (int w = 0; w < 12; w++) {
            QueryMeta meta;
            sb_reset(&sql);
            gen_query_window(&rng, &sc, &sql, &meta);
            ctx_set("diff_window", cfg->seed, round, w, FAM_WINDOW_FUNCS, sql.data, (int)sql.len);

            QueryResult rm, rs;
            run_mvcc_query(mvcc_db, sql.data, &rm);
            run_sys_query(sys, sys_db, sql.data, &rs);
            size_t diff_row = 0;
            CmpKind kind = compare_query(mvcc_db, sys, sys_db, &sc, sql.data, &meta, &stats, cfg, round, &rm, &rs, &diff_row);
            record_feature_result(&stats, cfg, round, FAM_WINDOW_FUNCS,
                                  state_clean ? "clean" : "post-dml-diff",
                                  sql.data, kind == CMP_MATCH ? "" : schema_summary.data,
                                  &rm, &rs, kind, diff_row);
            qr_free(&rm);
            qr_free(&rs);
        }

        /* 5b. SQL_EXT_JSON_DT_PRINTF (24 randomized Date/Time, JSON1 & printf/format queries per round) */
        for (int e = 0; e < 24; e++) {
            QueryMeta meta;
            sb_reset(&sql);
            gen_query_sql_ext(&rng, &sc, e, &sql, &meta);
            ctx_set("diff_sql_ext", cfg->seed, round, e, FAM_SQL_EXT, sql.data, (int)sql.len);

            QueryResult rm, rs;
            run_mvcc_query(mvcc_db, sql.data, &rm);
            run_sys_query(sys, sys_db, sql.data, &rs);
            size_t diff_row = 0;
            CmpKind kind = compare_query(mvcc_db, sys, sys_db, &sc, sql.data, &meta, &stats, cfg, round, &rm, &rs, &diff_row);
            static const char *const sub_lbls[3] = {"datetime", "json1", "printf"};
            record_feature_result(&stats, cfg, round, FAM_SQL_EXT,
                                  sub_lbls[e % 3], sql.data,
                                  kind == CMP_MATCH ? "" : schema_summary.data,
                                  &rm, &rs, kind, diff_row);
            qr_free(&rm);
            qr_free(&rs);
        }

        /* 5c. Their own generator, so that a seed keeps replaying the queries above. */
        Rng shapes;
        rng_seed(&shapes, cfg->seed ^ (0x5A9E000000000000ULL + (uint64_t)round * 0x9E3779B97F4A7C15ULL));
        for (int e = 0; e < 36; e++) {
            QueryMeta meta;
            sb_reset(&sql);
            if (e % 3 == 0) gen_query_bare_extreme(&shapes, &sc, &sql, &meta);
            else if (e % 3 == 1) gen_query_indexed_residual(&shapes, &sc, &sql, &meta);
            else gen_query_alias_scope(&shapes, &sc, &sql, &meta);
            ctx_set("diff_shapes", cfg->seed, round, e, meta.family, sql.data, (int)sql.len);

            QueryResult rm, rs;
            run_mvcc_query(mvcc_db, sql.data, &rm);
            run_sys_query(sys, sys_db, sql.data, &rs);
            size_t diff_row = 0;
            CmpKind kind = compare_query(mvcc_db, sys, sys_db, &sc, sql.data, &meta, &stats, cfg, round, &rm, &rs, &diff_row);
            record_feature_result(&stats, cfg, round, meta.family,
                                  state_clean ? "clean" : "post-dml-diff",
                                  sql.data, kind == CMP_MATCH ? "" : schema_summary.data,
                                  &rm, &rs, kind, diff_row);
            qr_free(&rm);
            qr_free(&rs);
        }

        /* 5d. ROW_RULES */
        rng_seed(&shapes, cfg->seed ^ (0x20DE000000000000ULL + (uint64_t)round * 0x9E3779B97F4A7C15ULL));
        for (int e = 0; e < 40; e++) {
            QueryMeta meta;
            sb_reset(&sql);
            gen_query_row_rules(&shapes, &sc, &sql, &meta);
            ctx_set("diff_rules", cfg->seed, round, e, meta.family, sql.data, (int)sql.len);

            QueryResult rm, rs;
            run_mvcc_query(mvcc_db, sql.data, &rm);
            run_sys_query(sys, sys_db, sql.data, &rs);
            size_t diff_row = 0;
            CmpKind kind = compare_query(mvcc_db, sys, sys_db, &sc, sql.data, &meta, &stats, cfg, round, &rm, &rs, &diff_row);
            record_feature_result(&stats, cfg, round, meta.family,
                                  state_clean ? "clean" : "post-dml-diff",
                                  sql.data, kind == CMP_MATCH ? "" : schema_summary.data,
                                  &rm, &rs, kind, diff_row);
            qr_free(&rm);
            qr_free(&rs);
        }

        sqlite3_close(mvcc_db);
        sys->close(sys_db);

        /* 6. Wave 2A/2B & Wave 3 isolated stateful differential families per round */
        run_diff_upsert_returning(&rng, sys, round, &stats, cfg);
        run_diff_check_fk_triggers(&rng, sys, round, &stats, cfg);
        run_diff_tx_ddl(&rng, sys, round, &stats, cfg);
        run_diff_stream_cursor_vacuum(&rng, sys, round, &stats, cfg);
        run_diff_strict_and_expr_idx(&rng, sys, round, &stats, cfg);
        run_diff_without_rowid_generated(&rng, sys, round, &stats, cfg);
        /* The daemon refuses ATTACH, and the other two call the library's own API. */
        ring_bypass(true);
        run_diff_attach_multi_db_tx(&rng, sys, round, &stats, cfg);
        run_diff_obj_store_branch_parity(&rng, sys, round, &stats, cfg);
        run_diff_ivm_delta_mvcc(&rng, sys, round, &stats, cfg);
        ring_bypass(false);
        run_diff_clients(sys, round, &stats, cfg);
    }

    sb_free(&sql);
    sb_free(&replay);
    sb_free(&schema_summary);

    double dt = now_sec() - t0;
    int total_q_fail = stats.total_queries - stats.matched_queries;
    int total_f_fail = stats.total_feature_checks - stats.matched_feature_checks;
    int total_dml_fail = stats.dml_err_mismatch + stats.dml_constraint_mismatch +
                         stats.dml_changes_mismatch + stats.post_dml_state_mismatch;

    printf("\n====================================================================\n");
    printf("Differential Fuzzer Summary (%.2fs):\n", dt);
    printf("  Rounds              : %d clean post-DML, %d diverged post-DML\n",
           stats.clean_rounds, stats.diverged_rounds);
    printf("  DML & Savepoint ops : %d total | %d matched | err_diff=%d constraint_diff=%d changes_diff=%d post_state_diff=%d\n",
           stats.total_dml, stats.dml_ok, stats.dml_err_mismatch,
           stats.dml_constraint_mismatch, stats.dml_changes_mismatch, stats.post_dml_state_mismatch);
    printf("  SELECT queries (all): %d/%d matched (%d mismatches)\n",
           stats.matched_queries, stats.total_queries, total_q_fail);
    printf("  SELECT (clean rnds) : %d/%d matched (%d mismatches)\n",
           stats.clean_round_matched, stats.clean_round_queries,
           stats.clean_round_queries - stats.clean_round_matched);
    printf("  Wave 2A/2B features : %d/%d matched (%d mismatches)\n",
           stats.matched_feature_checks, stats.total_feature_checks, total_f_fail);
    printf("  Excused             : %d differences that are SQLite's plan or rounding\n", stats.excused);
    printf("  By query / feature family:\n");
    for (int f = 0; f < NUM_DIFF_FAMILIES; f++) {
        printf("    %-24s : %4d/%-4d matched (%d fail)\n",
               FAMILY_NAMES[f], stats.family_total[f] - stats.family_fail[f],
               stats.family_total[f], stats.family_fail[f]);
    }
    bool clients_ok = cl_print_summary();
    if (total_q_fail > 0 || total_f_fail > 0) {
        printf("  By mismatch kind:\n");
        for (int k = 1; k < CMP_COUNT; k++) {
            if (stats.kind_counts[k] > 0) {
                printf("    %-24s : %d\n", cmp_kind_name((CmpKind)k), stats.kind_counts[k]);
            }
        }
    }
    printf("====================================================================\n");
    fflush(stdout);

    return (total_q_fail > 0 || total_f_fail > 0 || total_dml_fail > 0 || !clients_ok) ? 1 : 0;
}

/* =========================================================================
 * CLI Entry Point
 * ========================================================================= */

static void print_usage(const char *prog) {
    printf("Usage: %s [options]\n"
           "  --seed <u64>              Deterministic PRNG seed (default 0xC0FFEE1234567890)\n"
           "  --parser-iters <N>        Mode 1 parser fuzz iterations (default 20000)\n"
           "  --diff-rounds <R>         Mode 2 differential rounds (default 30)\n"
           "  --queries-per-round <Q>   Mode 2 queries per round (default 80)\n"
           "  --only-parser             Run Mode 1 only\n"
           "  --only-diff               Run Mode 2 only\n"
           "  --only-ivm                Run Delta-over-MVCC IVM differential oracle only\n"
           "  --only-clients            Run several clients on one database only, checked by serial order\n"
           "  --object-store            Run Mode 2 main DB on mem:// object storage with cold reopen\n"
           "  --reference <path>        Compare SQL results with this SQLite library\n"
           "  --max-print <M>           Max detailed mismatches to print (default 25)\n"
           "  --start-iter <N>          Skip parser iters < N (preserves PRNG)\n"
           "  --start-round <R>         Skip diff rounds < R (preserves PRNG)\n"
           "  --dump-round <R>          Run only round R and dump full SQL replay\n"
           "  --skip-cat <mask>         Bitmask of parser categories to skip\n"
           "  --verbose                 Verbose parser trace\n"
           "%s",
           prog, RING_USAGE);
}

int main(int argc, char **argv) {
    atexit(cleanup_temp_files);

    Config cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.seed = 0xC0FFEE1234567890ULL;
    cfg.parser_iters = 20000;
    cfg.diff_rounds = 30;
    cfg.queries_per_round = 80;
    cfg.max_print = 25;
    cfg.dump_round = -1;
    const char *reference = NULL;
    RingOptions ring = { .kind = RING_LIBRARY };

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--seed") == 0 && i + 1 < argc) {
            cfg.seed = strtoull(argv[++i], NULL, 0);
        } else if (strcmp(argv[i], "--parser-iters") == 0 && i + 1 < argc) {
            cfg.parser_iters = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--diff-rounds") == 0 && i + 1 < argc) {
            cfg.diff_rounds = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--queries-per-round") == 0 && i + 1 < argc) {
            cfg.queries_per_round = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--only-parser") == 0) {
            cfg.only_parser = true;
        } else if (strcmp(argv[i], "--only-diff") == 0) {
            cfg.only_diff = true;
        } else if (strcmp(argv[i], "--only-ivm") == 0) {
            cfg.only_diff = true;
            cfg.only_ivm = true;
        } else if (strcmp(argv[i], "--only-clients") == 0) {
            cfg.only_diff = true;
            cfg.only_clients = true;
        } else if (strcmp(argv[i], "--object-store") == 0) {
            cfg.object_store = true;
        } else if (strcmp(argv[i], "--reference") == 0 && i + 1 < argc) {
            reference = argv[++i];
        } else if (strcmp(argv[i], "--max-print") == 0 && i + 1 < argc) {
            cfg.max_print = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--start-iter") == 0 && i + 1 < argc) {
            cfg.start_iter = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--start-round") == 0 && i + 1 < argc) {
            cfg.start_round = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--dump-round") == 0 && i + 1 < argc) {
            cfg.dump_round = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--skip-cat") == 0 && i + 1 < argc) {
            cfg.skip_cat_mask = (uint32_t)strtoul(argv[++i], NULL, 0);
        } else if (strcmp(argv[i], "--verbose") == 0) {
            cfg.verbose = true;
        } else if (ring_option(&ring, argc, argv, &i)) {
            /* read */
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_usage(argv[0]);
            return 0;
        } else {
            fprintf(stderr, "Unknown argument: %s\n", argv[i]);
            print_usage(argv[0]);
            return 2;
        }
    }

    if (cfg.only_parser && cfg.only_diff) {
        fprintf(stderr, "Cannot specify both --only-parser and --only-diff\n");
        return 2;
    }
    if (ring.kind != RING_LIBRARY && (!cfg.only_diff || cfg.object_store)) {
        fprintf(stderr, "--ring needs --only-diff, and --ring-store s3 in place of --object-store\n");
        return 2;
    }
    if (ring.kind == RING_LIBRARY && (ring.s3 || ring.kill_every)) {
        fprintf(stderr, "--ring-store, --ring-raft and --ring-kill need --ring daemon or --ring client\n");
        return 2;
    }
    ring.program = argv[0];
    ring.seed = cfg.seed;
    ring.max_print = cfg.max_print;

    printf("MVCC-Bedrock version: %s\n", sqlite3_libversion());

    SysSqlite sys;
    memset(&sys, 0, sizeof(sys));
    if (!cfg.only_parser) {
        if (!sys_sqlite_load(&sys, reference)) {
            return 2;
        }
        printf("Reference SQLite version: %s (%s)\n", sys.libversion(),
               reference ? reference : "system library");
    }
    fflush(stdout);

    int rc = 0;
    if (!cfg.only_diff) {
        run_parser_fuzzer(&cfg);
    }
    if (!cfg.only_parser) {
        ring_start(&ring);
        rc = run_diff_fuzzer(&cfg, &sys);
        if (ring_finish() > 0) rc = 1;
        sys_sqlite_unload(&sys);
    }
    return rc;
}
