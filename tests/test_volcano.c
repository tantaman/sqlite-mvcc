/*
 * tests/test_volcano.c — Comprehensive Volcano Pull-Based Streaming Engine Test Suite
 *
 * Verifies Volcano pull-based execution, adaptive batching, early-exit bounds,
 * bounded memory (`SQLITE_STMTSTATUS_STREAM_PEAK` / `STREAM_ROWS`), scan-step
 * discipline (`SQLITE_STMTSTATUS_FULLSCAN_STEP`), TopK sorting
 * (`SQLITE_STMTSTATUS_SORT`), transactional MVCC/SSI semantics, CoW page-cache
 * eviction, cooperative `db_worker` / `DB_YIELD` multiplexing, live
 * `sqlite3_interrupt`, and cell-by-cell relational parity against a
 * self-contained pure-C SQLite oracle.
 *
 * Suites:
 *   Suite 1: Single-Table Pull & Early-Exit Scan Parity (50,000 rows: 1A..1G)
 *   Suite 2: Streaming Joins (PK_INLJ, IDX_INLJ, CROSS, 3-way, LEFT + NULLs +
 *            post-join WHERE, NATURAL, USING, HashJoin, early break: 2A..2G)
 *   Suite 3: UNION ALL Lazy Branch Streaming (3A..3E)
 *   Suite 4: Unindexed ORDER BY ... LIMIT K [OFFSET M] (TopKNode: 4A..4D)
 *   Suite 5: Dirty TX, Savepoints, SSI Phantom Conflicts, Frozen Snapshots &
 *            Borrowed Cursor Teardown on db_commit/db_rollback (5A..5E)
 *   Suite 6: On-Disk CoW Database & Page-Cache Eviction + Cold Reopen Parity
 *   Suite 7: sqlite3_interrupt & Cooperative db_worker / DB_YIELD Mid-Filter
 *            and Mid-Join Interleaving (7A..7C)
 *   Suite 8: Self-Contained C Oracle Differential Parity & Statement Reuse (8A..8D)
 *   Suite 9: Filtered Ordered Scans, Outer-Order Joins & Streaming DISTINCT (9A..9C)
 *   Suite 10: WITH and Subqueries in Conditions (10A..10C)
 */

#define _POSIX_C_SOURCE 200809L

#include <inttypes.h>
#include <math.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "mvcc_sqlite.h"

/* =========================================================================
 * Harness Helpers, Diagnostics & Cleanup Utilities
 * ========================================================================= */

static int g_suites_passed = 0;
static int g_suites_failed = 0;
static int g_checks_passed = 0;
static int g_checks_failed = 0;

#define FAILF(fmt, ...) do {                                                \
    fprintf(stderr, "    [FAIL] %s:%d (%s): " fmt "\n",                     \
            __FILE__, __LINE__, __func__, ##__VA_ARGS__);                   \
    g_checks_failed++;                                                      \
    ok = 0;                                                                 \
    goto cleanup;                                                           \
} while (0)

#define CHECKF(cond, fmt, ...) do {                                         \
    if (!(cond)) {                                                          \
        FAILF(fmt, ##__VA_ARGS__);                                          \
    }                                                                       \
    g_checks_passed++;                                                      \
} while (0)

#define CHECK(cond, msg) CHECKF((cond), "%s", (msg))

static void sleep_ms(int ms) {
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (long)(ms % 1000) * 1000000L;
    nanosleep(&ts, NULL);
}

static void unlink_db_files(const char *path) {
    if (!path || !path[0]) return;
    (void)unlink(path);
    char side[512];
    snprintf(side, sizeof(side), "%s.shm", path);
    (void)unlink(side);
    snprintf(side, sizeof(side), "%s-shm", path);
    (void)unlink(side);
    snprintf(side, sizeof(side), "%s-wal", path);
    (void)unlink(side);
}

static const char *db_rc_name(int rc) {
    switch (rc) {
        case DB_OK:         return "DB_OK";
        case DB_ERROR:      return "DB_ERROR";
        case DB_NOMEM:      return "DB_NOMEM";
        case DB_READONLY:   return "DB_READONLY";
        case DB_CORRUPT:    return "DB_CORRUPT";
        case DB_CANTOPEN:   return "DB_CANTOPEN";
        case DB_CONSTRAINT: return "DB_CONSTRAINT";
        case DB_MISUSE:     return "DB_MISUSE";
        case DB_ROW:        return "DB_ROW";
        case DB_DONE:       return "DB_DONE";
        case DB_YIELD:      return "DB_YIELD";
        case DB_CONFLICT:   return "DB_CONFLICT";
        default:            return "DB_OTHER";
    }
}

static int exec_sql_db(sqlite3 *db, const char *sql) {
    char *err = NULL;
    int rc = sqlite3_exec(db, sql, NULL, NULL, &err);
    if (err) {
        if (rc != SQLITE_OK) {
            fprintf(stderr, "    [SQL ERR] rc=%d errmsg=\"%s\" sql=\"%.120s\"\n",
                    rc, err, sql);
        }
        sqlite3_free(err);
    }
    return rc;
}

static int exec_sql_conn(db_conn *conn, const char *sql) {
    char *err = NULL;
    int rc = db_exec(conn, sql, &err);
    if (err) {
        if (rc != DB_OK) {
            fprintf(stderr, "    [CONN SQL ERR] rc=%d (%s) errmsg=\"%s\" sql=\"%.120s\"\n",
                    rc, db_rc_name(rc), err, sql);
        }
        sqlite3_free(err);
    }
    return rc;
}

static int query_i64_db(sqlite3 *db, const char *sql, int64_t *out) {
    sqlite3_stmt *st = NULL;
    int rc = sqlite3_prepare_v2(db, sql, -1, &st, NULL);
    if (rc != SQLITE_OK) return rc;
    rc = sqlite3_step(st);
    if (rc == SQLITE_ROW) {
        *out = sqlite3_column_int64(st, 0);
        sqlite3_finalize(st);
        return SQLITE_OK;
    }
    sqlite3_finalize(st);
    return (rc == SQLITE_DONE) ? SQLITE_ERROR : rc;
}

static int query_text_db(sqlite3 *db, const char *sql, char *buf, size_t cap) {
    if (cap > 0) buf[0] = '\0';
    sqlite3_stmt *st = NULL;
    int rc = sqlite3_prepare_v2(db, sql, -1, &st, NULL);
    if (rc != SQLITE_OK) return rc;
    rc = sqlite3_step(st);
    if (rc == SQLITE_ROW) {
        const unsigned char *t = sqlite3_column_text(st, 0);
        if (t && cap > 0) snprintf(buf, cap, "%s", (const char *)t);
        sqlite3_finalize(st);
        return SQLITE_OK;
    }
    sqlite3_finalize(st);
    return (rc == SQLITE_DONE) ? SQLITE_ERROR : rc;
}

/* =========================================================================
 * Self-Contained Pure-C SQLite Value & Relational Oracle Framework
 * ========================================================================= */

typedef struct {
    int type;       /* SQLITE_INTEGER..SQLITE_NULL */
    int64_t i;
    double f;
    uint8_t *s;     /* owned NUL-terminated buffer for TEXT/BLOB */
    int len;
} OVal;

typedef struct {
    OVal *cols;
    size_t orig_idx;
} ORow;

typedef struct {
    int ncols;
    char **col_names;
    size_t nrows;
    size_t cap;
    ORow *rows;
} OTable;

typedef struct {
    int col_idx;     /* column index in OTable */
    int desc;        /* 0 = ASC, 1 = DESC */
    int nulls_order; /* 0 = SQLite default, 1 = NULLS FIRST, 2 = NULLS LAST */
} OOrderSpec;

typedef struct {
    int fullscan_step;
    int sort_count;
    int stream_peak;
    int max_step_buf;
    int step_rc;     /* final rc (SQLITE_DONE on normal completion) */
} StmtMetrics;

static char *v_strdup(const char *s) {
    if (!s) return NULL;
    size_t n = strlen(s);
    char *r = (char *)malloc(n + 1);
    if (!r) abort();
    memcpy(r, s, n + 1);
    return r;
}

static OVal oval_null(void) {
    OVal v;
    memset(&v, 0, sizeof(v));
    v.type = SQLITE_NULL;
    return v;
}

static OVal oval_int(int64_t x) {
    OVal v;
    memset(&v, 0, sizeof(v));
    v.type = SQLITE_INTEGER;
    v.i = x;
    return v;
}

static OVal oval_float(double d) {
    OVal v;
    memset(&v, 0, sizeof(v));
    v.type = SQLITE_FLOAT;
    v.f = d;
    return v;
}

static OVal oval_text_len(const char *s, int len) {
    OVal v;
    memset(&v, 0, sizeof(v));
    v.type = SQLITE_TEXT;
    v.len = len;
    v.s = (uint8_t *)malloc((size_t)len + 1);
    if (!v.s) abort();
    if (len > 0 && s) memcpy(v.s, s, (size_t)len);
    v.s[len] = '\0';
    return v;
}

static OVal oval_text(const char *s) {
    if (!s) return oval_null();
    return oval_text_len(s, (int)strlen(s));
}

static OVal oval_blob(const void *p, int len) {
    OVal v;
    memset(&v, 0, sizeof(v));
    v.type = SQLITE_BLOB;
    v.len = len;
    v.s = (uint8_t *)malloc((size_t)len + 1);
    if (!v.s) abort();
    if (len > 0 && p) memcpy(v.s, p, (size_t)len);
    v.s[len] = '\0';
    return v;
}

static OVal oval_clone(const OVal *v) {
    if (!v) return oval_null();
    if (v->type == SQLITE_TEXT) return oval_text_len((const char *)v->s, v->len);
    if (v->type == SQLITE_BLOB) return oval_blob(v->s, v->len);
    OVal r = *v;
    r.s = NULL;
    return r;
}

static void oval_free(OVal *v) {
    if (!v) return;
    free(v->s);
    v->s = NULL;
    v->len = 0;
    v->type = SQLITE_NULL;
}

static int oval_equal_strict(const OVal *a, const OVal *b) {
    if (a->type != b->type) return 0;
    switch (a->type) {
        case SQLITE_NULL:
            return 1;
        case SQLITE_INTEGER:
            return a->i == b->i;
        case SQLITE_FLOAT:
            if (isnan(a->f) && isnan(b->f)) return 1;
            return fabs(a->f - b->f) <= 1e-12;
        case SQLITE_TEXT:
        case SQLITE_BLOB:
            if (a->len != b->len) return 0;
            if (a->len == 0) return 1;
            return memcmp(a->s, b->s, (size_t)a->len) == 0;
        default:
            return 0;
    }
}

/* Exact SQLite storage-class ordering: NULL < (INT/REAL numeric) < TEXT < BLOB */
static int oval_cmp_i64_f64(int64_t i, double r) {
    if (r < -9223372036854775808.0) return 1;
    if (r >= 9223372036854775808.0) return -1;
    double di = (double)i;
    if (di < r) return -1;
    if (di > r) return 1;
    int64_t ri = (int64_t)r;
    return (i < ri) ? -1 : (i > ri ? 1 : 0);
}

static int oval_cmp_sqlite(const OVal *a, const OVal *b) {
    int ta = a->type, tb = b->type;
    if (ta == SQLITE_NULL && tb == SQLITE_NULL) return 0;
    if (ta == SQLITE_NULL) return -1;
    if (tb == SQLITE_NULL) return 1;

    if (ta == SQLITE_INTEGER && tb == SQLITE_INTEGER) {
        return (a->i < b->i) ? -1 : (a->i > b->i ? 1 : 0);
    }
    if (ta == SQLITE_FLOAT && tb == SQLITE_FLOAT) {
        return (a->f < b->f) ? -1 : (a->f > b->f ? 1 : 0);
    }
    if (ta == SQLITE_INTEGER && tb == SQLITE_FLOAT) {
        return oval_cmp_i64_f64(a->i, b->f);
    }
    if (ta == SQLITE_FLOAT && tb == SQLITE_INTEGER) {
        return -oval_cmp_i64_f64(b->i, a->f);
    }
    if (ta == SQLITE_TEXT && tb == SQLITE_TEXT) {
        int mn = a->len < b->len ? a->len : b->len;
        int r = (mn > 0) ? memcmp(a->s, b->s, (size_t)mn) : 0;
        if (r != 0) return r < 0 ? -1 : 1;
        return (a->len < b->len) ? -1 : (a->len > b->len ? 1 : 0);
    }
    if (ta == SQLITE_BLOB && tb == SQLITE_BLOB) {
        int mn = a->len < b->len ? a->len : b->len;
        int r = (mn > 0) ? memcmp(a->s, b->s, (size_t)mn) : 0;
        if (r != 0) return r < 0 ? -1 : 1;
        return (a->len < b->len) ? -1 : (a->len > b->len ? 1 : 0);
    }

    static const int rank[6] = { 0, 1, 1, 2, 3, 0 };
    int ra = (ta >= 0 && ta <= 5) ? rank[ta] : 0;
    int rb = (tb >= 0 && tb <= 5) ? rank[tb] : 0;
    return (ra < rb) ? -1 : (ra > rb ? 1 : 0);
}

static void oval_format(const OVal *v, char *buf, size_t cap) {
    switch (v->type) {
        case SQLITE_NULL:
            snprintf(buf, cap, "NULL");
            break;
        case SQLITE_INTEGER:
            snprintf(buf, cap, "INT(%" PRId64 ")", v->i);
            break;
        case SQLITE_FLOAT:
            snprintf(buf, cap, "REAL(%.12g)", v->f);
            break;
        case SQLITE_TEXT:
            snprintf(buf, cap, "TEXT(\"%.*s\",len=%d)",
                     v->len > 32 ? 32 : v->len,
                     v->s ? (const char *)v->s : "", v->len);
            break;
        case SQLITE_BLOB:
            snprintf(buf, cap, "BLOB(len=%d,b0=0x%02x)",
                     v->len, (v->len > 0 && v->s) ? v->s[0] : 0u);
            break;
        default:
            snprintf(buf, cap, "TYPE(%d)", v->type);
            break;
    }
}

static void otable_init(OTable *t, int ncols, const char *const *names) {
    memset(t, 0, sizeof(*t));
    t->ncols = ncols;
    if (ncols > 0) {
        t->col_names = (char **)calloc((size_t)ncols, sizeof(char *));
        if (!t->col_names) abort();
        for (int i = 0; i < ncols; i++) {
            t->col_names[i] = (names && names[i]) ? v_strdup(names[i]) : NULL;
        }
    }
}

static void otable_free(OTable *t) {
    if (!t) return;
    if (t->rows) {
        for (size_t r = 0; r < t->nrows; r++) {
            for (int c = 0; c < t->ncols; c++) {
                oval_free(&t->rows[r].cols[c]);
            }
            free(t->rows[r].cols);
        }
        free(t->rows);
    }
    if (t->col_names) {
        for (int c = 0; c < t->ncols; c++) free(t->col_names[c]);
        free(t->col_names);
    }
    memset(t, 0, sizeof(*t));
}

static void otable_push_take(OTable *t, const OVal *vals) {
    if (t->nrows >= t->cap) {
        size_t ncap = t->cap ? t->cap * 2 : 32;
        t->rows = (ORow *)realloc(t->rows, ncap * sizeof(ORow));
        if (!t->rows) abort();
        t->cap = ncap;
    }
    OVal *row_cols = (OVal *)calloc((size_t)(t->ncols > 0 ? t->ncols : 1), sizeof(OVal));
    if (!row_cols) abort();
    for (int c = 0; c < t->ncols; c++) {
        row_cols[c] = vals[c];
    }
    t->rows[t->nrows].cols = row_cols;
    t->rows[t->nrows].orig_idx = t->nrows;
    t->nrows++;
}

static void otable_clone_fresh(const OTable *src, OTable *dst) {
    otable_free(dst);
    const char *names[64];
    int nc = src->ncols > 64 ? 64 : src->ncols;
    for (int c = 0; c < nc; c++) names[c] = src->col_names[c];
    otable_init(dst, nc, names);
    OVal tmp[64];
    for (size_t r = 0; r < src->nrows; r++) {
        for (int c = 0; c < nc; c++) tmp[c] = oval_clone(&src->rows[r].cols[c]);
        otable_push_take(dst, tmp);
    }
}

static int orow_cmp_spec(const ORow *a, const ORow *b, const OOrderSpec *specs, int nspecs) {
    for (int i = 0; i < nspecs; i++) {
        const OVal *va = &a->cols[specs[i].col_idx];
        const OVal *vb = &b->cols[specs[i].col_idx];
        int na = (va->type == SQLITE_NULL);
        int nb = (vb->type == SQLITE_NULL);
        if (na != nb) {
            if (specs[i].nulls_order == 1) return na ? -1 : 1;
            if (specs[i].nulls_order == 2) return na ? 1 : -1;
            int r = na ? -1 : 1;
            return specs[i].desc ? -r : r;
        }
        int c = oval_cmp_sqlite(va, vb);
        if (c != 0) return specs[i].desc ? -c : c;
    }
    return (a->orig_idx < b->orig_idx) ? -1 : (a->orig_idx > b->orig_idx ? 1 : 0);
}

static void otable_sort_stable(OTable *t, const OOrderSpec *specs, int nspecs) {
    if (t->nrows <= 1 || nspecs <= 0) return;
    ORow *tmp = (ORow *)malloc(t->nrows * sizeof(ORow));
    if (!tmp) abort();
    ORow *src = t->rows;
    ORow *dst = tmp;
    for (size_t width = 1; width < t->nrows; width *= 2) {
        for (size_t left = 0; left < t->nrows; left += 2 * width) {
            size_t mid = left + width;
            if (mid > t->nrows) mid = t->nrows;
            size_t right = left + 2 * width;
            if (right > t->nrows) right = t->nrows;
            size_t i = left, j = mid, k = left;
            while (i < mid && j < right) {
                if (orow_cmp_spec(&src[i], &src[j], specs, nspecs) <= 0) dst[k++] = src[i++];
                else dst[k++] = src[j++];
            }
            while (i < mid) dst[k++] = src[i++];
            while (j < right) dst[k++] = src[j++];
        }
        ORow *sw = src;
        src = dst;
        dst = sw;
    }
    if (src != t->rows) memcpy(t->rows, src, t->nrows * sizeof(ORow));
    free(tmp);
}

static void otable_slice_project(const OTable *src, size_t offset, size_t limit,
                                 const int *proj_cols, int nproj,
                                 const char *const *proj_names, OTable *dst) {
    otable_init(dst, nproj, proj_names);
    if (offset >= src->nrows || limit == 0) return;
    size_t end = offset + limit;
    if (end < offset || end > src->nrows) end = src->nrows;
    OVal tmp[32];
    for (size_t r = offset; r < end; r++) {
        for (int c = 0; c < nproj; c++) {
            tmp[c] = oval_clone(&src->rows[r].cols[proj_cols[c]]);
        }
        otable_push_take(dst, tmp);
    }
}

/* Step an already-prepared statement to completion and capture every cell & metric. */
static int capture_stmt(sqlite3_stmt *st, OTable *out, StmtMetrics *m) {
    memset(m, 0, sizeof(*m));
    memset(out, 0, sizeof(*out));
    int initialized = 0;
    int ncols = 0;
    int rc = SQLITE_OK;
    OVal row_vals[64];

    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        if (!initialized) {
            ncols = sqlite3_column_count(st);
            if (ncols > 64) ncols = 64;
            const char *names[64];
            for (int c = 0; c < ncols; c++) {
                names[c] = sqlite3_column_name(st, c);
            }
            otable_init(out, ncols, names);
            initialized = 1;
        }
        int cur_buf = sqlite3_stmt_status(st, SQLITE_STMTSTATUS_STREAM_ROWS, 0);
        if (cur_buf > m->max_step_buf) m->max_step_buf = cur_buf;
        for (int c = 0; c < ncols; c++) {
            int t = sqlite3_column_type(st, c);
            switch (t) {
                case SQLITE_NULL:
                    row_vals[c] = oval_null();
                    break;
                case SQLITE_INTEGER:
                    row_vals[c] = oval_int(sqlite3_column_int64(st, c));
                    break;
                case SQLITE_FLOAT:
                    row_vals[c] = oval_float(sqlite3_column_double(st, c));
                    break;
                case SQLITE_TEXT: {
                    const unsigned char *txt = sqlite3_column_text(st, c);
                    int n = sqlite3_column_bytes(st, c);
                    row_vals[c] = oval_text_len((const char *)txt, n);
                    break;
                }
                case SQLITE_BLOB: {
                    const void *bp = sqlite3_column_blob(st, c);
                    int n = sqlite3_column_bytes(st, c);
                    row_vals[c] = oval_blob(bp, n);
                    break;
                }
                default:
                    row_vals[c] = oval_null();
                    break;
            }
        }
        otable_push_take(out, row_vals);
    }
    if (!initialized) {
        ncols = sqlite3_column_count(st);
        if (ncols > 64) ncols = 64;
        const char *names[64];
        for (int c = 0; c < ncols; c++) {
            names[c] = sqlite3_column_name(st, c);
        }
        otable_init(out, ncols, names);
    }
    m->step_rc = rc;
    m->fullscan_step = sqlite3_stmt_status(st, SQLITE_STMTSTATUS_FULLSCAN_STEP, 0);
    m->sort_count    = sqlite3_stmt_status(st, SQLITE_STMTSTATUS_SORT, 0);
    m->stream_peak   = sqlite3_stmt_status(st, SQLITE_STMTSTATUS_STREAM_PEAK, 0);
    return rc;
}

static int run_query_capture(sqlite3 *db, const char *sql, OTable *out, StmtMetrics *m) {
    sqlite3_stmt *st = NULL;
    int rc = sqlite3_prepare_v2(db, sql, -1, &st, NULL);
    if (rc != SQLITE_OK) {
        memset(out, 0, sizeof(*out));
        memset(m, 0, sizeof(*m));
        m->step_rc = rc;
        return rc;
    }
    rc = capture_stmt(st, out, m);
    sqlite3_finalize(st);
    return rc;
}

static int otable_compare(const OTable *actual, const OTable *expected,
                          bool check_names, const char *label) {
    if (actual->ncols != expected->ncols) {
        fprintf(stderr, "    [DIFF] %s: ncols actual=%d expected=%d\n",
                label, actual->ncols, expected->ncols);
        return 0;
    }
    if (check_names) {
        for (int c = 0; c < actual->ncols; c++) {
            const char *an = actual->col_names[c] ? actual->col_names[c] : "(null)";
            const char *en = expected->col_names[c] ? expected->col_names[c] : "(null)";
            if (strcmp(an, en) != 0) {
                fprintf(stderr, "    [DIFF] %s: col[%d] name actual=\"%s\" expected=\"%s\"\n",
                        label, c, an, en);
                return 0;
            }
        }
    }
    if (actual->nrows != expected->nrows) {
        fprintf(stderr, "    [DIFF] %s: nrows actual=%zu expected=%zu\n",
                label, actual->nrows, expected->nrows);
        return 0;
    }
    for (size_t r = 0; r < actual->nrows; r++) {
        for (int c = 0; c < actual->ncols; c++) {
            const OVal *av = &actual->rows[r].cols[c];
            const OVal *ev = &expected->rows[r].cols[c];
            if (!oval_equal_strict(av, ev)) {
                char ab[96], eb[96];
                oval_format(av, ab, sizeof(ab));
                oval_format(ev, eb, sizeof(eb));
                fprintf(stderr, "    [DIFF] %s: row %zu col %d (%s): actual=%s expected=%s\n",
                        label, r, c,
                        actual->col_names[c] ? actual->col_names[c] : "?",
                        ab, eb);
                return 0;
            }
        }
    }
    return 1;
}

/* =========================================================================
 * Suite 1: Single-Table Pull & Early-Exit Scan Parity (50,000 rows)
 * ========================================================================= */

static int64_t big_expected_k(int64_t id) {
    if (id >= 100 && id <= 119) return 10;       /* 20 extra rows w/ k=10 (21 total w/ id=10) */
    if (id >= 20000 && id <= 20199) return 20000; /* 200 rows w/ k=20000 */
    return id;
}

static void big_expected_tag(int64_t id, char *buf, size_t cap) {
    if (id == 10 || id == 20 || id == 30 || id == 40 || id == 50) {
        snprintf(buf, cap, "hit");
    } else {
        snprintf(buf, cap, "m_%05" PRId64, id);
    }
}

static int s1a_limit1(sqlite3 *db) {
    int ok = 1;
    OTable act; memset(&act, 0, sizeof(act));
    StmtMetrics m;
    CHECK(run_query_capture(db, "SELECT id, k FROM big LIMIT 1;", &act, &m) == SQLITE_DONE,
          "1A step done");
    CHECKF(act.nrows == 1 && act.ncols == 2, "1A nrows=%zu ncols=%d", act.nrows, act.ncols);
    CHECK(strcmp(act.col_names[0], "id") == 0 && strcmp(act.col_names[1], "k") == 0,
          "1A column names id, k");
    CHECKF(act.rows[0].cols[0].type == SQLITE_INTEGER && act.rows[0].cols[0].i == 1 &&
           act.rows[0].cols[1].type == SQLITE_INTEGER && act.rows[0].cols[1].i == 1,
           "1A exact row (1,1), got (%" PRId64 ", %" PRId64 ")",
           act.rows[0].cols[0].i, act.rows[0].cols[1].i);
    CHECKF(m.fullscan_step == 1,
           "1A FULLSCAN_STEP expected 1 (not 256/50000), got %d", m.fullscan_step);
    CHECKF(m.stream_peak <= 32,
           "1A STREAM_PEAK expected <= 32, got %d", m.stream_peak);
    printf("    [PASS] 1A: LIMIT 1 pull (fullscan_step=%d==1, stream_peak=%d<=32)\n",
           m.fullscan_step, m.stream_peak);
cleanup:
    otable_free(&act);
    return ok;
}

static int s1b_early_finalize(sqlite3 *db) {
    int ok = 1;
    sqlite3_stmt *st = NULL;
    CHECK(sqlite3_prepare_v2(db, "SELECT id, k FROM big;", -1, &st, NULL) == SQLITE_OK,
          "1B prepare");
    for (int64_t i = 1; i <= 5; i++) {
        CHECKF(sqlite3_step(st) == SQLITE_ROW, "1B step row %" PRId64, i);
        CHECKF(sqlite3_column_type(st, 0) == SQLITE_INTEGER &&
               sqlite3_column_int64(st, 0) == i &&
               sqlite3_column_type(st, 1) == SQLITE_INTEGER &&
               sqlite3_column_int64(st, 1) == big_expected_k(i),
               "1B row %" PRId64 " exact match", i);
    }
    int fs = sqlite3_stmt_status(st, SQLITE_STMTSTATUS_FULLSCAN_STEP, 0);
    int pk = sqlite3_stmt_status(st, SQLITE_STMTSTATUS_STREAM_PEAK, 0);
    sqlite3_finalize(st); st = NULL;
    CHECKF(fs >= 5 && fs <= 16,
           "1B adaptive batching FULLSCAN_STEP expected in [5, 16], got %d", fs);
    CHECKF(pk <= 32, "1B STREAM_PEAK expected <= 32, got %d", pk);
    printf("    [PASS] 1B: 5-row early finalize (fullscan_step=%d in [5,16], stream_peak=%d<=32)\n",
           fs, pk);
cleanup:
    if (st) sqlite3_finalize(st);
    return ok;
}

static int s1c_selective_filter(sqlite3 *db) {
    int ok = 1;
    OTable act; memset(&act, 0, sizeof(act));
    StmtMetrics m;
    CHECK(run_query_capture(db, "SELECT id, k FROM big WHERE tag = 'hit' LIMIT 5;", &act, &m) == SQLITE_DONE,
          "1C step done");
    CHECKF(act.nrows == 5, "1C expected 5 rows, got %zu", act.nrows);
    for (size_t r = 0; r < 5; r++) {
        int64_t exp_id = (int64_t)(r + 1) * 10;
        CHECKF(act.rows[r].cols[0].type == SQLITE_INTEGER && act.rows[r].cols[0].i == exp_id &&
               act.rows[r].cols[1].type == SQLITE_INTEGER && act.rows[r].cols[1].i == exp_id,
               "1C row %zu expected (%" PRId64 ", %" PRId64 "), got (%" PRId64 ", %" PRId64 ")",
               r, exp_id, exp_id, act.rows[r].cols[0].i, act.rows[r].cols[1].i);
    }
    CHECKF(m.fullscan_step >= 50 && m.fullscan_step <= 100,
           "1C selective filter FULLSCAN_STEP expected in [50, 100], got %d", m.fullscan_step);
    CHECKF(m.stream_peak <= 32, "1C STREAM_PEAK expected <= 32, got %d", m.stream_peak);
    printf("    [PASS] 1C: Selective unindexed filter + LIMIT 5 (fullscan_step=%d<=100, stream_peak=%d)\n",
           m.fullscan_step, m.stream_peak);
cleanup:
    otable_free(&act);
    return ok;
}

static int s1d_in_list_limit(sqlite3 *db) {
    int ok = 1;
    OTable act; memset(&act, 0, sizeof(act));
    static const int64_t ipk_set[16] = {
        5, 100, 500, 1000, 5000, 10000, 15000, 20000,
        25000, 30000, 35000, 40000, 45000, 49000, 49500, 49999
    };
    StmtMetrics m1;
    CHECK(run_query_capture(db,
        "SELECT id, k FROM big WHERE id IN "
        "(5,100,500,1000,5000,10000,15000,20000,25000,30000,35000,40000,45000,49000,49500,49999) "
        "LIMIT 3;", &act, &m1) == SQLITE_DONE, "1D IPK IN step done");
    CHECKF(act.nrows == 3, "1D IPK IN expected 3 rows, got %zu", act.nrows);
    int64_t seen_ids[3] = {0, 0, 0};
    for (size_t r = 0; r < 3; r++) {
        int64_t rid = act.rows[r].cols[0].i;
        int64_t rk  = act.rows[r].cols[1].i;
        int in_set = 0;
        for (int j = 0; j < 16; j++) if (ipk_set[j] == rid) in_set = 1;
        CHECKF(act.rows[r].cols[0].type == SQLITE_INTEGER && in_set && rk == big_expected_k(rid),
               "1D IPK IN invalid row (%" PRId64 ", %" PRId64 ")", rid, rk);
        for (size_t p = 0; p < r; p++) CHECKF(seen_ids[p] != rid, "1D IPK IN duplicate id %" PRId64, rid);
        seen_ids[r] = rid;
    }
    CHECKF(m1.fullscan_step >= 3 && m1.fullscan_step <= 20,
           "1D IPK IN FULLSCAN_STEP expected in [3, 20], got %d", m1.fullscan_step);
    otable_free(&act);

    static const int64_t idx_set[6] = { 10, 20000, 30000, 40000, 45000, 48000 };
    StmtMetrics m2;
    CHECK(run_query_capture(db,
        "SELECT id, k FROM big WHERE k IN (10, 20000, 30000, 40000, 45000, 48000) LIMIT 3;",
        &act, &m2) == SQLITE_DONE, "1D IDX IN step done");
    CHECKF(act.nrows == 3, "1D IDX IN expected 3 rows, got %zu", act.nrows);
    for (size_t r = 0; r < 3; r++) {
        int64_t rid = act.rows[r].cols[0].i;
        int64_t rk  = act.rows[r].cols[1].i;
        int in_set = 0;
        for (int j = 0; j < 6; j++) if (idx_set[j] == rk) in_set = 1;
        CHECKF(act.rows[r].cols[0].type == SQLITE_INTEGER && in_set && rk == big_expected_k(rid),
               "1D IDX IN invalid row (%" PRId64 ", %" PRId64 ")", rid, rk);
        for (size_t p = 0; p < r; p++) CHECKF(seen_ids[p] != rid, "1D IDX IN duplicate id %" PRId64, rid);
        seen_ids[r] = rid;
    }
    CHECKF(m2.fullscan_step >= 3 && m2.fullscan_step <= 20,
           "1D IDX IN FULLSCAN_STEP expected in [3, 20], got %d", m2.fullscan_step);
    printf("    [PASS] 1D: IN (...) + LIMIT 3 (IPK step=%d<=20, IDX step=%d<=20)\n",
           m1.fullscan_step, m2.fullscan_step);
cleanup:
    otable_free(&act);
    return ok;
}

static int s1e_or_union_limit(sqlite3 *db) {
    int ok = 1;
    OTable act; memset(&act, 0, sizeof(act));
    StmtMetrics m1;
    CHECK(run_query_capture(db,
        "SELECT id FROM big WHERE k = 10 OR k = 20000 LIMIT 3;", &act, &m1) == SQLITE_DONE,
        "1E OR step done");
    CHECKF(act.nrows == 3, "1E OR expected 3 rows, got %zu", act.nrows);
    int64_t seen[5] = {0};
    for (size_t r = 0; r < 3; r++) {
        int64_t rid = act.rows[r].cols[0].i;
        int64_t rk = big_expected_k(rid);
        CHECKF(act.rows[r].cols[0].type == SQLITE_INTEGER && (rk == 10 || rk == 20000),
               "1E OR invalid id=%" PRId64 " (k=%" PRId64 ")", rid, rk);
        for (size_t p = 0; p < r; p++) CHECKF(seen[p] != rid, "1E OR duplicate id %" PRId64, rid);
        seen[r] = rid;
    }
    CHECKF(m1.fullscan_step >= 3 && m1.fullscan_step <= 32,
           "1E OR FULLSCAN_STEP expected in [3, 32] (branch 2 skipped!), got %d", m1.fullscan_step);
    otable_free(&act);

    /* Overlapping branches: (id BETWEEN 100 AND 101) overlaps k = 10 -> MUST deduplicate! */
    StmtMetrics m2;
    CHECK(run_query_capture(db,
        "SELECT id FROM big WHERE (id >= 100 AND id <= 101) OR k = 10 LIMIT 5;",
        &act, &m2) == SQLITE_DONE, "1E overlapping OR step done");
    CHECKF(act.nrows == 5, "1E overlapping OR expected 5 deduplicated rows, got %zu", act.nrows);
    for (size_t r = 0; r < 5; r++) {
        int64_t rid = act.rows[r].cols[0].i;
        CHECKF((rid >= 100 && rid <= 101) || big_expected_k(rid) == 10,
               "1E overlapping OR invalid id=%" PRId64, rid);
        for (size_t p = 0; p < r; p++) {
            CHECKF(seen[p] != rid, "1E overlapping OR returned duplicate id=%" PRId64, rid);
        }
        seen[r] = rid;
    }
    CHECKF(m2.fullscan_step >= 5 && m2.fullscan_step <= 32,
           "1E overlapping OR FULLSCAN_STEP expected in [5, 32], got %d", m2.fullscan_step);
    printf("    [PASS] 1E: OR union + LIMIT + dedup (step=%d<=32, overlap_step=%d<=32)\n",
           m1.fullscan_step, m2.fullscan_step);
cleanup:
    otable_free(&act);
    return ok;
}

static int s1f_index_offset_jump(sqlite3 *db) {
    int ok = 1;
    OTable act; memset(&act, 0, sizeof(act));
    StmtMetrics mc;
    CHECK(run_query_capture(db,
        "SELECT k, id FROM big ORDER BY k DESC LIMIT 10 OFFSET 10000;",
        &act, &mc) == SQLITE_DONE, "1F covering step done");
    CHECKF(act.nrows == 10 && act.ncols == 2, "1F covering expected 10 rows, got %zu", act.nrows);
    for (size_t r = 0; r < 10; r++) {
        int64_t exp = 40000 - (int64_t)r;
        CHECKF(act.rows[r].cols[0].i == exp && act.rows[r].cols[1].i == exp,
               "1F covering row %zu expected (%" PRId64 ", %" PRId64 "), got (%" PRId64 ", %" PRId64 ")",
               r, exp, exp, act.rows[r].cols[0].i, act.rows[r].cols[1].i);
    }
    CHECKF(mc.fullscan_step >= 10 && mc.fullscan_step <= 32,
           "1F covering FULLSCAN_STEP expected in [10, 32] (O(log N) rank jump), got %d",
           mc.fullscan_step);
    otable_free(&act);

    StmtMetrics mn;
    CHECK(run_query_capture(db,
        "SELECT id, k, tag FROM big ORDER BY k DESC LIMIT 10 OFFSET 10000;",
        &act, &mn) == SQLITE_DONE, "1F non-covering step done");
    CHECKF(act.nrows == 10 && act.ncols == 3, "1F non-covering expected 10 rows, got %zu", act.nrows);
    for (size_t r = 0; r < 10; r++) {
        int64_t exp = 40000 - (int64_t)r;
        char exp_tag[24];
        big_expected_tag(exp, exp_tag, sizeof(exp_tag));
        CHECKF(act.rows[r].cols[0].i == exp && act.rows[r].cols[1].i == exp &&
               act.rows[r].cols[2].type == SQLITE_TEXT &&
               strcmp((const char *)act.rows[r].cols[2].s, exp_tag) == 0,
               "1F non-covering row %zu mismatch (expected id=%" PRId64 " tag=%s)",
               r, exp, exp_tag);
    }
    CHECKF(mn.fullscan_step >= 10 && mn.fullscan_step <= 32,
           "1F non-covering FULLSCAN_STEP expected in [10, 32], got %d", mn.fullscan_step);
    printf("    [PASS] 1F: ORDER BY k DESC LIMIT 10 OFFSET 10000 (covering=%d<=32, non-covering=%d<=32)\n",
           mc.fullscan_step, mn.fullscan_step);
cleanup:
    otable_free(&act);
    return ok;
}

static int s1g_full_scan_asc_desc(sqlite3 *db, int64_t expected_sum_id, int64_t expected_sum_k) {
    int ok = 1;
    sqlite3_stmt *st = NULL;

    /* ASC */
    CHECK(sqlite3_prepare_v2(db, "SELECT id, k FROM big ORDER BY id ASC;", -1, &st, NULL) == SQLITE_OK,
          "1G ASC prepare");
    int64_t cnt = 0, sum_id = 0, sum_k = 0;
    int rc;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        int cur_buf = sqlite3_stmt_status(st, SQLITE_STMTSTATUS_STREAM_ROWS, 0);
        CHECKF(cur_buf <= 64, "1G ASC STREAM_ROWS=%d > 64", cur_buf);
        cnt++;
        int64_t id = sqlite3_column_int64(st, 0);
        int64_t k  = sqlite3_column_int64(st, 1);
        CHECKF(id == cnt && k == big_expected_k(id),
               "1G ASC row %" PRId64 " mismatch: got (%" PRId64 ", %" PRId64 ")", cnt, id, k);
        sum_id += id;
        sum_k  += k;
    }
    CHECKF(rc == SQLITE_DONE, "1G ASC final rc=%d", rc);
    int fs_asc = sqlite3_stmt_status(st, SQLITE_STMTSTATUS_FULLSCAN_STEP, 0);
    int pk_asc = sqlite3_stmt_status(st, SQLITE_STMTSTATUS_STREAM_PEAK, 0);
    sqlite3_finalize(st); st = NULL;
    CHECKF(cnt == 50000 && sum_id == expected_sum_id && sum_k == expected_sum_k,
           "1G ASC checksum mismatch: cnt=%" PRId64 " sum_id=%" PRId64 " sum_k=%" PRId64,
           cnt, sum_id, sum_k);
    CHECKF(fs_asc == 50000, "1G ASC FULLSCAN_STEP expected 50000, got %d", fs_asc);
    CHECKF(pk_asc <= 64, "1G ASC STREAM_PEAK expected <= 64, got %d", pk_asc);

    /* DESC */
    CHECK(sqlite3_prepare_v2(db, "SELECT id, k FROM big ORDER BY id DESC;", -1, &st, NULL) == SQLITE_OK,
          "1G DESC prepare");
    cnt = 0; sum_id = 0; sum_k = 0;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        int cur_buf = sqlite3_stmt_status(st, SQLITE_STMTSTATUS_STREAM_ROWS, 0);
        CHECKF(cur_buf <= 64, "1G DESC STREAM_ROWS=%d > 64", cur_buf);
        int64_t exp_id = 50000 - cnt;
        cnt++;
        int64_t id = sqlite3_column_int64(st, 0);
        int64_t k  = sqlite3_column_int64(st, 1);
        CHECKF(id == exp_id && k == big_expected_k(id),
               "1G DESC row %" PRId64 " mismatch: got (%" PRId64 ", %" PRId64 ")", cnt, id, k);
        sum_id += id;
        sum_k  += k;
    }
    CHECKF(rc == SQLITE_DONE, "1G DESC final rc=%d", rc);
    int fs_desc = sqlite3_stmt_status(st, SQLITE_STMTSTATUS_FULLSCAN_STEP, 0);
    int pk_desc = sqlite3_stmt_status(st, SQLITE_STMTSTATUS_STREAM_PEAK, 0);
    sqlite3_finalize(st); st = NULL;
    CHECKF(cnt == 50000 && sum_id == expected_sum_id && sum_k == expected_sum_k,
           "1G DESC checksum mismatch");
    CHECKF(fs_desc == 50000, "1G DESC FULLSCAN_STEP expected 50000, got %d", fs_desc);
    CHECKF(pk_desc <= 64, "1G DESC STREAM_PEAK expected <= 64, got %d", pk_desc);
    printf("    [PASS] 1G: Full 50k ASC/DESC scan (ASC step=%d peak=%d, DESC step=%d peak=%d)\n",
           fs_asc, pk_asc, fs_desc, pk_desc);
cleanup:
    if (st) sqlite3_finalize(st);
    return ok;
}

static int suite_1_single_table_pull(void) {
    int ok = 1;
    sqlite3 *db = NULL;
    sqlite3_stmt *st = NULL;

    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK, "open :memory:");
    CHECK(exec_sql_db(db,
        "CREATE TABLE big (id INTEGER PRIMARY KEY, k INT, tag TEXT);"
        "CREATE INDEX idx_big_k ON big(k);") == SQLITE_OK, "create big + idx_big_k");

    CHECK(exec_sql_db(db, "BEGIN;") == SQLITE_OK, "begin seed big");
    CHECK(sqlite3_prepare_v2(db, "INSERT INTO big VALUES (?1, ?2, ?3);", -1, &st, NULL) == SQLITE_OK,
          "prepare big insert");
    int64_t expected_sum_id = 0, expected_sum_k = 0;
    for (int64_t id = 1; id <= 50000; id++) {
        int64_t k = big_expected_k(id);
        char tag[24];
        big_expected_tag(id, tag, sizeof(tag));
        expected_sum_id += id;
        expected_sum_k  += k;
        sqlite3_bind_int64(st, 1, id);
        sqlite3_bind_int64(st, 2, k);
        sqlite3_bind_text(st, 3, tag, -1, SQLITE_TRANSIENT);
        CHECK(sqlite3_step(st) == SQLITE_DONE, "insert big row");
        sqlite3_reset(st);
    }
    sqlite3_finalize(st); st = NULL;
    CHECK(exec_sql_db(db, "COMMIT;") == SQLITE_OK, "commit 50k big");

    if (!s1a_limit1(db)) ok = 0;
    if (!s1b_early_finalize(db)) ok = 0;
    if (!s1c_selective_filter(db)) ok = 0;
    if (!s1d_in_list_limit(db)) ok = 0;
    if (!s1e_or_union_limit(db)) ok = 0;
    if (!s1f_index_offset_jump(db)) ok = 0;
    if (!s1g_full_scan_asc_desc(db, expected_sum_id, expected_sum_k)) ok = 0;

cleanup:
    if (st) sqlite3_finalize(st);
    if (db) sqlite3_close(db);
    return ok;
}

/* =========================================================================
 * Suite 2: Streaming Joins (INNER, LEFT, CROSS, NATURAL, USING, HashJoin)
 * ========================================================================= */

static int64_t s2_order_cust(int64_t oid) {
    if (oid % 5 == 0) return 99999; /* unmatched customer for LEFT JOIN testing */
    return ((oid - 1) % 1500) + 1;  /* customers 1..1500 have orders; 1501..2000 have none */
}

static int64_t s2_cust_tier(int64_t cid) {
    return ((cid - 1) % 10) + 1;
}

static int s2a_pk_inlj_and_cross(sqlite3 *db) {
    int ok = 1;
    OTable act; memset(&act, 0, sizeof(act));
    StmtMetrics m1, m2, m3;

    CHECK(run_query_capture(db,
        "SELECT o.id, o.cust_id, o.amt, c.id, c.name "
        "FROM orders o JOIN customers c ON o.cust_id = c.id LIMIT 5;",
        &act, &m1) == SQLITE_DONE, "2A join done");
    CHECKF(act.nrows == 5 && act.ncols == 5, "2A expected 5x5, got %zux%d", act.nrows, act.ncols);
    int64_t seen[5] = {0};
    for (size_t r = 0; r < 5; r++) {
        int64_t oid = act.rows[r].cols[0].i;
        int64_t oc  = act.rows[r].cols[1].i;
        int64_t amt = act.rows[r].cols[2].i;
        int64_t cid = act.rows[r].cols[3].i;
        char exp_nm[32]; snprintf(exp_nm, sizeof(exp_nm), "cust_%04" PRId64, cid);
        CHECKF(oid >= 1 && oid <= 10000 && oc == s2_order_cust(oid) &&
               oc == cid && cid >= 1 && cid <= 1500 && amt == oid * 10 &&
               act.rows[r].cols[4].type == SQLITE_TEXT &&
               strcmp((const char *)act.rows[r].cols[4].s, exp_nm) == 0,
               "2A row %zu mismatch: oid=%" PRId64 " oc=%" PRId64 " cid=%" PRId64, r, oid, oc, cid);
        for (size_t p = 0; p < r; p++) CHECKF(seen[p] != oid, "2A duplicate oid=%" PRId64, oid);
        seen[r] = oid;
    }
    CHECKF(m1.fullscan_step >= 5 && m1.fullscan_step <= 64,
           "2A FULLSCAN_STEP expected in [5, 64], got %d", m1.fullscan_step);
    CHECKF(m1.stream_peak <= 64, "2A STREAM_PEAK expected <= 64, got %d", m1.stream_peak);
    otable_free(&act);

    /* Selective orders range guarantees orders outer -> PK_INLJ on customers.id */
    CHECK(run_query_capture(db,
        "SELECT o.id, o.cust_id, c.name "
        "FROM orders o JOIN customers c ON o.cust_id = c.id WHERE o.id <= 50 LIMIT 5;",
        &act, &m2) == SQLITE_DONE, "2A forced PK_INLJ done");
    CHECKF(act.nrows == 5, "2A forced PK_INLJ expected 5 rows, got %zu", act.nrows);
    for (size_t r = 0; r < 5; r++) {
        int64_t oid = act.rows[r].cols[0].i;
        int64_t cid = act.rows[r].cols[1].i;
        CHECKF(oid >= 1 && oid <= 50 && cid == s2_order_cust(oid) && cid <= 1500,
               "2A forced PK_INLJ row %zu invalid", r);
    }
    CHECKF(m2.fullscan_step >= 5 && m2.fullscan_step <= 64,
           "2A forced PK_INLJ step=%d not in [5, 64]", m2.fullscan_step);
    CHECKF(m2.stream_peak <= 64, "2A forced PK_INLJ peak=%d > 64", m2.stream_peak);
    otable_free(&act);

    /* CROSS JOIN streaming with LIMIT 10 */
    CHECK(run_query_capture(db,
        "SELECT o.id, t.id, t.label FROM orders o CROSS JOIN tiers t LIMIT 10;",
        &act, &m3) == SQLITE_DONE, "2A CROSS JOIN done");
    CHECKF(act.nrows == 10, "2A CROSS JOIN expected 10 rows, got %zu", act.nrows);
    for (size_t r = 0; r < 10; r++) {
        int64_t oid = act.rows[r].cols[0].i;
        int64_t tid = act.rows[r].cols[1].i;
        char elbl[32]; snprintf(elbl, sizeof(elbl), "tier_%" PRId64, tid);
        CHECKF(oid >= 1 && oid <= 10000 && tid >= 1 && tid <= 10 &&
               act.rows[r].cols[2].type == SQLITE_TEXT &&
               strcmp((const char *)act.rows[r].cols[2].s, elbl) == 0,
               "2A CROSS JOIN row %zu invalid", r);
    }
    CHECKF(m3.fullscan_step >= 10 && m3.fullscan_step <= 64,
           "2A CROSS JOIN step=%d not in [10, 64]", m3.fullscan_step);
    CHECKF(m3.stream_peak <= 64, "2A CROSS JOIN peak=%d > 64", m3.stream_peak);
    printf("    [PASS] 2A: PK_INLJ + CROSS JOIN (step=%d/%d/%d<=64, peak=%d/%d/%d<=64)\n",
           m1.fullscan_step, m2.fullscan_step, m3.fullscan_step,
           m1.stream_peak, m2.stream_peak, m3.stream_peak);
cleanup:
    otable_free(&act);
    return ok;
}

static int s2b_idx_inlj(sqlite3 *db) {
    int ok = 1;
    OTable act; memset(&act, 0, sizeof(act));
    StmtMetrics m;
    CHECK(run_query_capture(db,
        "SELECT c.id, c.tier, o.id, o.amt "
        "FROM customers c JOIN orders o ON c.id = o.cust_id "
        "WHERE c.tier = 1 LIMIT 5;", &act, &m) == SQLITE_DONE, "2B IDX_INLJ done");
    CHECKF(act.nrows == 5, "2B expected 5 rows, got %zu", act.nrows);
    int64_t seen[5] = {0};
    for (size_t r = 0; r < 5; r++) {
        int64_t cid  = act.rows[r].cols[0].i;
        int64_t tier = act.rows[r].cols[1].i;
        int64_t oid  = act.rows[r].cols[2].i;
        int64_t amt  = act.rows[r].cols[3].i;
        CHECKF(tier == 1 && s2_cust_tier(cid) == 1 &&
               s2_order_cust(oid) == cid && amt == oid * 10,
               "2B row %zu mismatch: cid=%" PRId64 " tier=%" PRId64 " oid=%" PRId64, r, cid, tier, oid);
        for (size_t p = 0; p < r; p++) CHECKF(seen[p] != oid, "2B dup oid");
        seen[r] = oid;
    }
    CHECKF(m.fullscan_step >= 5 && m.fullscan_step <= 128,
           "2B FULLSCAN_STEP expected in [5, 128], got %d", m.fullscan_step);
    CHECKF(m.stream_peak <= 64, "2B STREAM_PEAK expected <= 64, got %d", m.stream_peak);
    printf("    [PASS] 2B: IDX_INLJ (step=%d<=128, peak=%d<=64)\n", m.fullscan_step, m.stream_peak);
cleanup:
    otable_free(&act);
    return ok;
}

static int s2c_three_way_join(sqlite3 *db) {
    int ok = 1;
    OTable act; memset(&act, 0, sizeof(act));
    StmtMetrics m;
    CHECK(run_query_capture(db,
        "SELECT o.id, c.id, t.id, t.label "
        "FROM orders o "
        "JOIN customers c ON o.cust_id = c.id "
        "JOIN tiers t ON c.tier = t.id "
        "LIMIT 10;", &act, &m) == SQLITE_DONE, "2C 3-way join done");
    CHECKF(act.nrows == 10, "2C expected 10 rows, got %zu", act.nrows);
    int64_t seen[10] = {0};
    for (size_t r = 0; r < 10; r++) {
        int64_t oid = act.rows[r].cols[0].i;
        int64_t cid = act.rows[r].cols[1].i;
        int64_t tid = act.rows[r].cols[2].i;
        char elbl[32]; snprintf(elbl, sizeof(elbl), "tier_%" PRId64, tid);
        CHECKF(oid >= 1 && oid <= 10000 && s2_order_cust(oid) == cid &&
               s2_cust_tier(cid) == tid &&
               act.rows[r].cols[3].type == SQLITE_TEXT &&
               strcmp((const char *)act.rows[r].cols[3].s, elbl) == 0,
               "2C row %zu mismatch", r);
        for (size_t p = 0; p < r; p++) CHECKF(seen[p] != oid, "2C dup oid");
        seen[r] = oid;
    }
    CHECKF(m.fullscan_step >= 10 && m.fullscan_step <= 256,
           "2C FULLSCAN_STEP expected in [10, 256], got %d", m.fullscan_step);
    CHECKF(m.stream_peak <= 64, "2C STREAM_PEAK expected <= 64, got %d", m.stream_peak);
    printf("    [PASS] 2C: 3-way join LIMIT 10 (step=%d<=256, peak=%d<=64)\n",
           m.fullscan_step, m.stream_peak);
cleanup:
    otable_free(&act);
    return ok;
}

static int s2d_left_join(sqlite3 *db) {
    int ok = 1;
    OTable act; memset(&act, 0, sizeof(act));
    StmtMetrics m1, m2, m3;

    /* 2D-1: orders LEFT JOIN customers LIMIT 10 (rows 5 & 10 unmatched -> NULL) */
    CHECK(run_query_capture(db,
        "SELECT o.id, o.cust_id, c.id, c.name "
        "FROM orders o LEFT JOIN customers c ON o.cust_id = c.id LIMIT 10;",
        &act, &m1) == SQLITE_DONE, "2D-1 LEFT JOIN done");
    CHECKF(act.nrows == 10, "2D-1 expected 10 rows, got %zu", act.nrows);
    int null_rows = 0, matched_rows = 0;
    for (size_t r = 0; r < 10; r++) {
        int64_t oid = act.rows[r].cols[0].i;
        int64_t oc  = act.rows[r].cols[1].i;
        CHECKF(oid == (int64_t)(r + 1) && oc == s2_order_cust(oid),
               "2D-1 row %zu expected oid=%zu", r, r + 1);
        if (oid % 5 == 0) {
            CHECKF(act.rows[r].cols[2].type == SQLITE_NULL &&
                   act.rows[r].cols[3].type == SQLITE_NULL,
                   "2D-1 row %zu (oid=%" PRId64 ") MUST be NULL-padded", r, oid);
            null_rows++;
        } else {
            char exp_nm[32]; snprintf(exp_nm, sizeof(exp_nm), "cust_%04" PRId64, oc);
            CHECKF(act.rows[r].cols[2].type == SQLITE_INTEGER &&
                   act.rows[r].cols[2].i == oc &&
                   act.rows[r].cols[3].type == SQLITE_TEXT &&
                   strcmp((const char *)act.rows[r].cols[3].s, exp_nm) == 0,
                   "2D-1 row %zu matched cust mismatch", r);
            matched_rows++;
        }
    }
    CHECK(null_rows == 2 && matched_rows == 8, "2D-1 2 NULL + 8 matched");
    CHECKF(m1.fullscan_step >= 10 && m1.fullscan_step <= 128,
           "2D-1 FULLSCAN_STEP=%d not in [10, 128]", m1.fullscan_step);
    CHECKF(m1.stream_peak <= 64, "2D-1 STREAM_PEAK=%d > 64", m1.stream_peak);
    otable_free(&act);

    /* 2D-2: LEFT JOIN + post-join WHERE c.id IS NULL + LIMIT 10 */
    CHECK(run_query_capture(db,
        "SELECT o.id, o.cust_id, c.id, c.name "
        "FROM orders o LEFT JOIN customers c ON o.cust_id = c.id "
        "WHERE c.id IS NULL LIMIT 10;", &act, &m2) == SQLITE_DONE, "2D-2 anti-join done");
    CHECKF(act.nrows == 10, "2D-2 expected 10 unmatched rows, got %zu", act.nrows);
    for (size_t r = 0; r < 10; r++) {
        int64_t exp_oid = (int64_t)(r + 1) * 5;
        CHECKF(act.rows[r].cols[0].i == exp_oid &&
               act.rows[r].cols[1].i == 99999 &&
               act.rows[r].cols[2].type == SQLITE_NULL &&
               act.rows[r].cols[3].type == SQLITE_NULL,
               "2D-2 row %zu expected oid=%" PRId64 " with NULL right cols", r, exp_oid);
    }
    CHECKF(m2.fullscan_step >= 50 && m2.fullscan_step <= 256,
           "2D-2 LEFT JOIN + WHERE early stop FULLSCAN_STEP=%d (expected in [50, 256] << 10000)",
           m2.fullscan_step);
    CHECKF(m2.stream_peak <= 64, "2D-2 STREAM_PEAK=%d > 64", m2.stream_peak);
    otable_free(&act);

    /* 2D-3: 1-to-many LEFT JOIN with both 6 matched (cid=1499) + 4 NULL-padded (cid=1500..1503) */
    CHECK(run_query_capture(db,
        "SELECT c.id, o.id, o.amt "
        "FROM customers c LEFT JOIN orders o ON c.id = o.cust_id "
        "WHERE c.id >= 1499 LIMIT 10;", &act, &m3) == SQLITE_DONE, "2D-3 mixed LEFT JOIN done");
    CHECKF(act.nrows == 10, "2D-3 expected 10 rows, got %zu", act.nrows);
    int saw_null = 0, saw_match = 0;
    for (size_t r = 0; r < 10; r++) {
        int64_t cid = act.rows[r].cols[0].i;
        if (cid == 1499) {
            int64_t oid = act.rows[r].cols[1].i;
            CHECKF(act.rows[r].cols[1].type == SQLITE_INTEGER &&
                   s2_order_cust(oid) == 1499 &&
                   act.rows[r].cols[2].i == oid * 10,
                   "2D-3 cid=1499 matched order mismatch");
            saw_match++;
        } else {
            CHECKF(cid >= 1500 &&
                   act.rows[r].cols[1].type == SQLITE_NULL &&
                   act.rows[r].cols[2].type == SQLITE_NULL,
                   "2D-3 cid=%" PRId64 " expected NULL order", cid);
            saw_null++;
        }
    }
    CHECKF(saw_match == 6 && saw_null == 4,
           "2D-3 expected 6 matched + 4 NULL, got %d + %d", saw_match, saw_null);
    CHECKF(m3.fullscan_step >= 5 && m3.fullscan_step <= 256,
           "2D-3 FULLSCAN_STEP=%d not in [5, 256]", m3.fullscan_step);
    printf("    [PASS] 2D: LEFT JOIN + NULL padding + post-join WHERE (steps=%d/%d/%d, peaks=%d/%d)\n",
           m1.fullscan_step, m2.fullscan_step, m3.fullscan_step, m1.stream_peak, m2.stream_peak);
cleanup:
    otable_free(&act);
    return ok;
}

static int s2e_natural_and_using(sqlite3 *db) {
    int ok = 1;
    OTable act, exp;
    memset(&act, 0, sizeof(act));
    memset(&exp, 0, sizeof(exp));
    const char *c3[3] = { "id", "lval", "rval" };
    StmtMetrics mn, mu, mnl, m2c, mstr;

    otable_init(&exp, 3, c3);
    for (int i = 1; i <= 10; i++) {
        char lb[16], rb[16];
        snprintf(lb, sizeof(lb), "L_%d", i);
        snprintf(rb, sizeof(rb), "R_%d", i);
        OVal row[3] = { oval_int(i), oval_text(lb), oval_text(rb) };
        otable_push_take(&exp, row);
    }

    CHECK(run_query_capture(db,
        "SELECT * FROM u_left NATURAL JOIN u_right ORDER BY id LIMIT 10;",
        &act, &mn) == SQLITE_DONE, "2E NATURAL JOIN done");
    CHECK(otable_compare(&act, &exp, true, "2E NATURAL JOIN *"), "2E NATURAL JOIN exact parity");
    otable_free(&act);

    CHECK(run_query_capture(db,
        "SELECT * FROM u_left JOIN u_right USING (id) ORDER BY id LIMIT 10;",
        &act, &mu) == SQLITE_DONE, "2E USING(id) done");
    CHECK(otable_compare(&act, &exp, true, "2E USING(id) *"), "2E USING(id) exact parity");
    otable_free(&act);
    otable_free(&exp);

    /* NATURAL LEFT JOIN across matched (298..300) and NULL-padded (301..302) */
    otable_init(&exp, 3, c3);
    for (int i = 298; i <= 302; i++) {
        char lb[16], rb[16];
        snprintf(lb, sizeof(lb), "L_%d", i);
        snprintf(rb, sizeof(rb), "R_%d", i);
        OVal row[3] = { oval_int(i), oval_text(lb), (i <= 300) ? oval_text(rb) : oval_null() };
        otable_push_take(&exp, row);
    }
    CHECK(run_query_capture(db,
        "SELECT * FROM u_left NATURAL LEFT JOIN u_right WHERE id >= 298 ORDER BY id LIMIT 5;",
        &act, &mnl) == SQLITE_DONE, "2E NATURAL LEFT JOIN done");
    CHECK(otable_compare(&act, &exp, true, "2E NATURAL LEFT JOIN"), "2E NATURAL LEFT JOIN parity");
    otable_free(&act);
    otable_free(&exp);

    /* 2-column NATURAL JOIN (both id AND shared_k omitted from right!) */
    const char *c4[4] = { "id", "shared_k", "lval", "rval" };
    otable_init(&exp, 4, c4);
    for (int i = 146; i <= 150; i++) {
        char lb[16], rb[16];
        snprintf(lb, sizeof(lb), "NL_%d", i);
        snprintf(rb, sizeof(rb), "NR_%d", i);
        OVal row[4] = { oval_int(i), oval_int(i % 50), oval_text(lb), oval_text(rb) };
        otable_push_take(&exp, row);
    }
    CHECK(run_query_capture(db,
        "SELECT * FROM nat_l NATURAL JOIN nat_r WHERE id >= 146 ORDER BY id;",
        &act, &m2c) == SQLITE_DONE, "2E 2-col NATURAL JOIN done");
    CHECK(otable_compare(&act, &exp, true, "2E 2-col NATURAL JOIN"),
          "2E 2-col NATURAL JOIN exact parity");
    otable_free(&act);
    otable_free(&exp);

    /* Streaming NATURAL JOIN without ORDER BY */
    CHECK(run_query_capture(db,
        "SELECT * FROM u_left NATURAL JOIN u_right LIMIT 5;",
        &act, &mstr) == SQLITE_DONE, "2E streaming NATURAL JOIN done");
    CHECKF(act.nrows == 5 && act.ncols == 3 &&
           strcmp(act.col_names[0], "id") == 0 &&
           strcmp(act.col_names[1], "lval") == 0 &&
           strcmp(act.col_names[2], "rval") == 0,
           "2E streaming NATURAL JOIN schema/count mismatch (nrows=%zu ncols=%d)",
           act.nrows, act.ncols);
    CHECKF(mstr.fullscan_step >= 5 && mstr.fullscan_step <= 64,
           "2E streaming NATURAL JOIN step=%d not in [5, 64]", mstr.fullscan_step);
    printf("    [PASS] 2E: NATURAL JOIN & USING(id) (deduped cols & names exact, stream_step=%d<=64)\n",
           mstr.fullscan_step);
cleanup:
    otable_free(&act);
    otable_free(&exp);
    return ok;
}

static int s2f_hash_join(sqlite3 *db) {
    int ok = 1;
    OTable act; memset(&act, 0, sizeof(act));
    StmtMetrics m;
    CHECK(run_query_capture(db,
        "SELECT a.id, a.val, a.aval, b.id, b.bval "
        "FROM hj_a a JOIN hj_b b ON a.val = b.val LIMIT 5;",
        &act, &m) == SQLITE_DONE, "2F HashJoin done");
    CHECKF(act.nrows == 5 && act.ncols == 5, "2F expected 5 rows, got %zu", act.nrows);
    int64_t seen_a[5] = {0};
    for (size_t r = 0; r < 5; r++) {
        int64_t aid  = act.rows[r].cols[0].i;
        int64_t aval = act.rows[r].cols[1].i;
        int64_t bid  = act.rows[r].cols[3].i;
        char ea[32], eb[32];
        snprintf(ea, sizeof(ea), "A_%05" PRId64, aid);
        snprintf(eb, sizeof(eb), "B_%03" PRId64, bid);
        CHECKF(aid >= 1 && aid <= 10000 && aval == ((aid - 1) % 500) + 1 &&
               bid == aval &&
               act.rows[r].cols[2].type == SQLITE_TEXT &&
               strcmp((const char *)act.rows[r].cols[2].s, ea) == 0 &&
               act.rows[r].cols[4].type == SQLITE_TEXT &&
               strcmp((const char *)act.rows[r].cols[4].s, eb) == 0,
               "2F row %zu mismatch: aid=%" PRId64 " aval=%" PRId64 " bid=%" PRId64,
               r, aid, aval, bid);
        for (size_t p = 0; p < r; p++) CHECKF(seen_a[p] != aid, "2F dup aid");
        seen_a[r] = aid;
    }
    CHECKF(m.fullscan_step >= 5 && m.fullscan_step < 2000,
           "2F HashJoin probe side MUST stop early: step=%d (expected in [5, 2000) << 10500)",
           m.fullscan_step);

    int64_t hj_cnt = 0, hj_sum = 0;
    CHECK(query_i64_db(db,
        "SELECT COUNT(*) FROM hj_a a JOIN hj_b b ON a.val = b.val WHERE a.id <= 1000;",
        &hj_cnt) == SQLITE_OK && hj_cnt == 1000, "2F HashJoin subset count == 1000");
    CHECK(query_i64_db(db,
        "SELECT SUM(a.val) FROM hj_a a JOIN hj_b b ON a.val = b.val WHERE a.id <= 1000;",
        &hj_sum) == SQLITE_OK && hj_sum == 250500, "2F HashJoin subset sum == 250500");
    printf("    [PASS] 2F: Unindexed HashJoin LIMIT 5 (step=%d < 2000 << 10500, peak=%d)\n",
           m.fullscan_step, m.stream_peak);
cleanup:
    otable_free(&act);
    return ok;
}

static int s2g_early_client_break(sqlite3 *db) {
    int ok = 1;
    sqlite3_stmt *st = NULL;
    CHECK(sqlite3_prepare_v2(db,
        "SELECT o.id, c.id, o.amt FROM orders o JOIN customers c ON o.cust_id = c.id;",
        -1, &st, NULL) == SQLITE_OK, "2G prepare large join");
    for (int i = 0; i < 3; i++) {
        CHECKF(sqlite3_step(st) == SQLITE_ROW, "2G step row %d", i);
        int64_t oid = sqlite3_column_int64(st, 0);
        int64_t cid = sqlite3_column_int64(st, 1);
        int64_t amt = sqlite3_column_int64(st, 2);
        CHECKF(s2_order_cust(oid) == cid && amt == oid * 10, "2G row %d mismatch", i);
    }
    int fs = sqlite3_stmt_status(st, SQLITE_STMTSTATUS_FULLSCAN_STEP, 0);
    int pk = sqlite3_stmt_status(st, SQLITE_STMTSTATUS_STREAM_PEAK, 0);
    sqlite3_finalize(st); st = NULL;
    CHECKF(fs >= 3 && fs <= 128, "2G early client break FULLSCAN_STEP=%d not in [3, 128]", fs);
    CHECKF(pk <= 64, "2G early client break STREAM_PEAK=%d > 64", pk);
    printf("    [PASS] 2G: Early client break on large join (step=%d<=128, peak=%d<=64, 0 leaks)\n",
           fs, pk);
cleanup:
    if (st) sqlite3_finalize(st);
    return ok;
}

static int suite_2_streaming_joins(void) {
    int ok = 1;
    sqlite3 *db = NULL;
    sqlite3_stmt *st = NULL;

    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK, "open :memory:");
    CHECK(exec_sql_db(db,
        "CREATE TABLE tiers (id INTEGER PRIMARY KEY, label TEXT);"
        "CREATE TABLE customers (id INTEGER PRIMARY KEY, tier INT, name TEXT);"
        "CREATE INDEX idx_cust_tier ON customers(tier);"
        "CREATE TABLE orders (id INTEGER PRIMARY KEY, cust_id INT, amt INT, note TEXT);"
        "CREATE INDEX idx_ord_cust ON orders(cust_id);"
        "CREATE TABLE u_left (id INTEGER PRIMARY KEY, lval TEXT);"
        "CREATE TABLE u_right (id INTEGER PRIMARY KEY, rval TEXT);"
        "CREATE TABLE nat_l (id INTEGER PRIMARY KEY, shared_k INT, lval TEXT);"
        "CREATE TABLE nat_r (id INTEGER PRIMARY KEY, shared_k INT, rval TEXT);"
        "CREATE TABLE hj_a (id INTEGER PRIMARY KEY, val INT, aval TEXT);"
        "CREATE TABLE hj_b (id INTEGER PRIMARY KEY, val INT, bval TEXT);") == SQLITE_OK,
        "create Suite 2 tables");

    CHECK(exec_sql_db(db, "BEGIN;") == SQLITE_OK, "begin seed s2");
    CHECK(sqlite3_prepare_v2(db, "INSERT INTO tiers VALUES (?1, ?2);", -1, &st, NULL) == SQLITE_OK, "prep tiers");
    for (int i = 1; i <= 10; i++) {
        char lbl[32]; snprintf(lbl, sizeof(lbl), "tier_%d", i);
        sqlite3_bind_int(st, 1, i);
        sqlite3_bind_text(st, 2, lbl, -1, SQLITE_TRANSIENT);
        CHECK(sqlite3_step(st) == SQLITE_DONE, "ins tier");
        sqlite3_reset(st);
    }
    sqlite3_finalize(st); st = NULL;

    CHECK(sqlite3_prepare_v2(db, "INSERT INTO customers VALUES (?1, ?2, ?3);", -1, &st, NULL) == SQLITE_OK, "prep cust");
    for (int64_t cid = 1; cid <= 2000; cid++) {
        char nm[32]; snprintf(nm, sizeof(nm), "cust_%04" PRId64, cid);
        sqlite3_bind_int64(st, 1, cid);
        sqlite3_bind_int64(st, 2, s2_cust_tier(cid));
        sqlite3_bind_text(st, 3, nm, -1, SQLITE_TRANSIENT);
        CHECK(sqlite3_step(st) == SQLITE_DONE, "ins cust");
        sqlite3_reset(st);
    }
    sqlite3_finalize(st); st = NULL;

    CHECK(sqlite3_prepare_v2(db, "INSERT INTO orders VALUES (?1, ?2, ?3, ?4);", -1, &st, NULL) == SQLITE_OK, "prep ord");
    for (int64_t oid = 1; oid <= 10000; oid++) {
        char note[32]; snprintf(note, sizeof(note), "ord_%05" PRId64, oid);
        sqlite3_bind_int64(st, 1, oid);
        sqlite3_bind_int64(st, 2, s2_order_cust(oid));
        sqlite3_bind_int64(st, 3, oid * 10);
        sqlite3_bind_text(st, 4, note, -1, SQLITE_TRANSIENT);
        CHECK(sqlite3_step(st) == SQLITE_DONE, "ins ord");
        sqlite3_reset(st);
    }
    sqlite3_finalize(st); st = NULL;

    CHECK(sqlite3_prepare_v2(db, "INSERT INTO u_left VALUES (?1, ?2);", -1, &st, NULL) == SQLITE_OK, "prep u_left");
    for (int i = 1; i <= 500; i++) {
        char s[32]; snprintf(s, sizeof(s), "L_%d", i);
        sqlite3_bind_int(st, 1, i);
        sqlite3_bind_text(st, 2, s, -1, SQLITE_TRANSIENT);
        CHECK(sqlite3_step(st) == SQLITE_DONE, "ins u_left");
        sqlite3_reset(st);
    }
    sqlite3_finalize(st); st = NULL;

    CHECK(sqlite3_prepare_v2(db, "INSERT INTO u_right VALUES (?1, ?2);", -1, &st, NULL) == SQLITE_OK, "prep u_right");
    for (int i = 1; i <= 300; i++) {
        char s[32]; snprintf(s, sizeof(s), "R_%d", i);
        sqlite3_bind_int(st, 1, i);
        sqlite3_bind_text(st, 2, s, -1, SQLITE_TRANSIENT);
        CHECK(sqlite3_step(st) == SQLITE_DONE, "ins u_right");
        sqlite3_reset(st);
    }
    sqlite3_finalize(st); st = NULL;

    CHECK(sqlite3_prepare_v2(db, "INSERT INTO nat_l VALUES (?1, ?2, ?3);", -1, &st, NULL) == SQLITE_OK, "prep nat_l");
    for (int i = 1; i <= 200; i++) {
        char s[32]; snprintf(s, sizeof(s), "NL_%d", i);
        sqlite3_bind_int(st, 1, i);
        sqlite3_bind_int(st, 2, i % 50);
        sqlite3_bind_text(st, 3, s, -1, SQLITE_TRANSIENT);
        CHECK(sqlite3_step(st) == SQLITE_DONE, "ins nat_l");
        sqlite3_reset(st);
    }
    sqlite3_finalize(st); st = NULL;

    CHECK(sqlite3_prepare_v2(db, "INSERT INTO nat_r VALUES (?1, ?2, ?3);", -1, &st, NULL) == SQLITE_OK, "prep nat_r");
    for (int i = 1; i <= 200; i++) {
        char s[32]; snprintf(s, sizeof(s), "NR_%d", i);
        sqlite3_bind_int(st, 1, i);
        sqlite3_bind_int(st, 2, (i <= 150) ? (i % 50) : 999);
        sqlite3_bind_text(st, 3, s, -1, SQLITE_TRANSIENT);
        CHECK(sqlite3_step(st) == SQLITE_DONE, "ins nat_r");
        sqlite3_reset(st);
    }
    sqlite3_finalize(st); st = NULL;

    CHECK(sqlite3_prepare_v2(db, "INSERT INTO hj_a VALUES (?1, ?2, ?3);", -1, &st, NULL) == SQLITE_OK, "prep hj_a");
    for (int i = 1; i <= 10000; i++) {
        char s[32]; snprintf(s, sizeof(s), "A_%05d", i);
        sqlite3_bind_int(st, 1, i);
        sqlite3_bind_int(st, 2, ((i - 1) % 500) + 1);
        sqlite3_bind_text(st, 3, s, -1, SQLITE_TRANSIENT);
        CHECK(sqlite3_step(st) == SQLITE_DONE, "ins hj_a");
        sqlite3_reset(st);
    }
    sqlite3_finalize(st); st = NULL;

    CHECK(sqlite3_prepare_v2(db, "INSERT INTO hj_b VALUES (?1, ?2, ?3);", -1, &st, NULL) == SQLITE_OK, "prep hj_b");
    for (int i = 1; i <= 500; i++) {
        char s[32]; snprintf(s, sizeof(s), "B_%03d", i);
        sqlite3_bind_int(st, 1, i);
        sqlite3_bind_int(st, 2, i);
        sqlite3_bind_text(st, 3, s, -1, SQLITE_TRANSIENT);
        CHECK(sqlite3_step(st) == SQLITE_DONE, "ins hj_b");
        sqlite3_reset(st);
    }
    sqlite3_finalize(st); st = NULL;
    CHECK(exec_sql_db(db, "COMMIT;") == SQLITE_OK, "commit seed s2");

    if (!s2a_pk_inlj_and_cross(db)) ok = 0;
    if (!s2b_idx_inlj(db)) ok = 0;
    if (!s2c_three_way_join(db)) ok = 0;
    if (!s2d_left_join(db)) ok = 0;
    if (!s2e_natural_and_using(db)) ok = 0;
    if (!s2f_hash_join(db)) ok = 0;
    if (!s2g_early_client_break(db)) ok = 0;

cleanup:
    if (st) sqlite3_finalize(st);
    if (db) sqlite3_close(db);
    return ok;
}

/* =========================================================================
 * Suite 3: UNION ALL Lazy Branch Streaming
 * ========================================================================= */

static int s3a_branch1_only(sqlite3 *db) {
    int ok = 1;
    OTable act, exp; memset(&act, 0, sizeof(act)); memset(&exp, 0, sizeof(exp));
    const char *c1[1] = { "id" };
    otable_init(&exp, 1, c1);
    for (int i = 1; i <= 5; i++) { OVal r[1] = { oval_int(i) }; otable_push_take(&exp, r); }
    StmtMetrics m;
    CHECK(run_query_capture(db, "SELECT id FROM t1 UNION ALL SELECT id FROM t2 LIMIT 5;", &act, &m) == SQLITE_DONE,
          "3A done");
    CHECK(otable_compare(&act, &exp, true, "3A UNION ALL LIMIT 5"), "3A exact rows 1..5");
    CHECKF(m.fullscan_step >= 5 && m.fullscan_step <= 32,
           "3A FULLSCAN_STEP expected in [5, 32] (t2 never scanned!), got %d", m.fullscan_step);
    CHECKF(m.stream_peak <= 64, "3A STREAM_PEAK expected <= 64, got %d", m.stream_peak);
    printf("    [PASS] 3A: t1 UNION ALL t2 LIMIT 5 (step=%d<=32, peak=%d<=64)\n",
           m.fullscan_step, m.stream_peak);
cleanup:
    otable_free(&act);
    otable_free(&exp);
    return ok;
}

static int s3b_cross_branch(sqlite3 *db) {
    int ok = 1;
    OTable act, exp; memset(&act, 0, sizeof(act)); memset(&exp, 0, sizeof(exp));
    const char *c1[1] = { "id" };
    otable_init(&exp, 1, c1);
    const int64_t expected_ids[5] = { 1, 2, 3, 10001, 10002 };
    for (int i = 0; i < 5; i++) { OVal r[1] = { oval_int(expected_ids[i]) }; otable_push_take(&exp, r); }
    StmtMetrics m;
    CHECK(run_query_capture(db,
        "SELECT id FROM t1 WHERE id <= 3 UNION ALL SELECT id FROM t2 LIMIT 5;", &act, &m) == SQLITE_DONE,
        "3B done");
    CHECK(otable_compare(&act, &exp, true, "3B UNION ALL cross-branch"), "3B exact 3+2 rows");
    CHECKF(m.fullscan_step >= 5 && m.fullscan_step <= 32,
           "3B FULLSCAN_STEP expected in [5, 32], got %d", m.fullscan_step);
    CHECKF(m.stream_peak <= 64, "3B STREAM_PEAK expected <= 64, got %d", m.stream_peak);
    printf("    [PASS] 3B: Cross-branch UNION ALL LIMIT 5 (step=%d<=32, peak=%d<=64)\n",
           m.fullscan_step, m.stream_peak);
cleanup:
    otable_free(&act);
    otable_free(&exp);
    return ok;
}

static int s3c_offset_across_branch(sqlite3 *db) {
    int ok = 1;
    OTable act, exp; memset(&act, 0, sizeof(act)); memset(&exp, 0, sizeof(exp));
    const char *c1[1] = { "id" };
    otable_init(&exp, 1, c1);
    const int64_t expected_ids[4] = { 3, 10001, 10002, 10003 };
    for (int i = 0; i < 4; i++) { OVal r[1] = { oval_int(expected_ids[i]) }; otable_push_take(&exp, r); }
    StmtMetrics m;
    CHECK(run_query_capture(db,
        "SELECT id FROM t1 WHERE id <= 3 UNION ALL SELECT id FROM t2 LIMIT 4 OFFSET 2;", &act, &m) == SQLITE_DONE,
        "3C done");
    CHECK(otable_compare(&act, &exp, true, "3C UNION ALL LIMIT 4 OFFSET 2"), "3C exact offset");
    CHECKF(m.fullscan_step >= 6 && m.fullscan_step <= 32,
           "3C FULLSCAN_STEP expected in [6, 32], got %d", m.fullscan_step);
    printf("    [PASS] 3C: UNION ALL LIMIT 4 OFFSET 2 across branch boundary (step=%d<=32)\n",
           m.fullscan_step);
cleanup:
    otable_free(&act);
    otable_free(&exp);
    return ok;
}

static int s3d_three_branch_groupby(sqlite3 *db) {
    int ok = 1;
    OTable act; memset(&act, 0, sizeof(act));
    StmtMetrics m;
    CHECK(run_query_capture(db,
        "SELECT id AS a, v AS b FROM t1 WHERE id <= 3 "
        "UNION ALL "
        "SELECT grp, COUNT(*) FROM t1 WHERE id <= 100 GROUP BY grp "
        "UNION ALL "
        "SELECT id, v FROM t2 WHERE id <= 10002;",
        &act, &m) == SQLITE_DONE, "3D 3-branch UNION ALL done");
    CHECKF(act.nrows == 10 && act.ncols == 2,
           "3D expected 10 rows x 2 cols, got %zu x %d", act.nrows, act.ncols);
    CHECK(strcmp(act.col_names[0], "a") == 0 && strcmp(act.col_names[1], "b") == 0,
          "3D column names inherited from leftmost branch");
    for (int r = 0; r < 3; r++) {
        CHECKF(act.rows[r].cols[0].i == r + 1 && act.rows[r].cols[1].i == r + 1,
               "3D branch 1 row %d mismatch", r);
    }
    int grp_seen[6] = {0};
    for (int r = 3; r < 8; r++) {
        int64_t g = act.rows[r].cols[0].i;
        int64_t c = act.rows[r].cols[1].i;
        CHECKF(g >= 1 && g <= 5 && c == 20 && !grp_seen[g],
               "3D branch 2 row %d invalid (grp=%" PRId64 " cnt=%" PRId64 ")", r, g, c);
        grp_seen[g] = 1;
    }
    CHECKF(act.rows[8].cols[0].i == 10001 && act.rows[8].cols[1].i == 10001 &&
           act.rows[9].cols[0].i == 10002 && act.rows[9].cols[1].i == 10002,
           "3D branch 3 rows mismatch");
    printf("    [PASS] 3D: 3-branch UNION ALL (streaming + GROUP BY + streaming = 10 exact rows)\n");
cleanup:
    otable_free(&act);
    return ok;
}

static int s3e_col_mismatch(sqlite3 *db) {
    int ok = 1;
    sqlite3_stmt *st = NULL;
    int rc1 = sqlite3_prepare_v2(db, "SELECT id FROM t1 UNION ALL SELECT id, v FROM t2;", -1, &st, NULL);
    if (rc1 == SQLITE_OK) { rc1 = sqlite3_step(st); sqlite3_finalize(st); st = NULL; }
    CHECKF(rc1 == SQLITE_ERROR, "3E 2-branch col mismatch expected SQLITE_ERROR, got %d", rc1);

    int rc2 = sqlite3_prepare_v2(db,
        "SELECT id FROM t1 UNION ALL SELECT id FROM t2 UNION ALL SELECT id, grp, v FROM t1;",
        -1, &st, NULL);
    if (rc2 == SQLITE_OK) { rc2 = sqlite3_step(st); sqlite3_finalize(st); st = NULL; }
    CHECKF(rc2 == SQLITE_ERROR, "3E 3-branch col mismatch expected SQLITE_ERROR, got %d", rc2);
    printf("    [PASS] 3E: Mismatched UNION ALL column count returns SQLITE_ERROR cleanly\n");
cleanup:
    if (st) sqlite3_finalize(st);
    return ok;
}

static int suite_3_union_all_streaming(void) {
    int ok = 1;
    sqlite3 *db = NULL;
    sqlite3_stmt *st = NULL;

    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK, "open :memory:");
    CHECK(exec_sql_db(db,
        "CREATE TABLE t1 (id INTEGER PRIMARY KEY, grp INT, v INT);"
        "CREATE TABLE t2 (id INTEGER PRIMARY KEY, grp INT, v INT);") == SQLITE_OK,
        "create t1, t2");

    CHECK(exec_sql_db(db, "BEGIN;") == SQLITE_OK, "begin seed s3");
    CHECK(sqlite3_prepare_v2(db, "INSERT INTO t1 VALUES (?1, ?2, ?3);", -1, &st, NULL) == SQLITE_OK, "prep t1");
    for (int i = 1; i <= 5000; i++) {
        sqlite3_bind_int(st, 1, i);
        sqlite3_bind_int(st, 2, ((i - 1) % 5) + 1);
        sqlite3_bind_int(st, 3, i);
        CHECK(sqlite3_step(st) == SQLITE_DONE, "ins t1");
        sqlite3_reset(st);
    }
    sqlite3_finalize(st); st = NULL;

    CHECK(sqlite3_prepare_v2(db, "INSERT INTO t2 VALUES (?1, ?2, ?3);", -1, &st, NULL) == SQLITE_OK, "prep t2");
    for (int i = 10001; i <= 15000; i++) {
        sqlite3_bind_int(st, 1, i);
        sqlite3_bind_int(st, 2, ((i - 10001) % 5) + 1);
        sqlite3_bind_int(st, 3, i);
        CHECK(sqlite3_step(st) == SQLITE_DONE, "ins t2");
        sqlite3_reset(st);
    }
    sqlite3_finalize(st); st = NULL;
    CHECK(exec_sql_db(db, "COMMIT;") == SQLITE_OK, "commit seed s3");

    if (!s3a_branch1_only(db)) ok = 0;
    if (!s3b_cross_branch(db)) ok = 0;
    if (!s3c_offset_across_branch(db)) ok = 0;
    if (!s3d_three_branch_groupby(db)) ok = 0;
    if (!s3e_col_mismatch(db)) ok = 0;

cleanup:
    if (st) sqlite3_finalize(st);
    if (db) sqlite3_close(db);
    return ok;
}

/* =========================================================================
 * Suite 4: Unindexed ORDER BY ... LIMIT K [OFFSET M] (TopKNode)
 * ========================================================================= */

static int64_t s4_score_for_id(int64_t id, int *is_null) {
    if (id == 500 || id == 5000 || id == 15000) {
        *is_null = 1;
        return 0;
    }
    *is_null = 0;
    if (id == 100 || id == 7000 || id == 18000) return 999999;   /* 3 tied maxima */
    if (id == 200 || id == 8000 || id == 19000) return -999999;  /* 3 tied minima */
    return (int64_t)(((uint64_t)id * 2654435761ULL) % 500000ULL) - 250000LL;
}

static int s4a_desc_limit_offset(sqlite3 *db, const OTable *oracle_all) {
    int ok = 1;
    OTable work, exp, act;
    memset(&work, 0, sizeof(work)); memset(&exp, 0, sizeof(exp)); memset(&act, 0, sizeof(act));

    otable_clone_fresh(oracle_all, &work);
    OOrderSpec sp[1] = { { 1, 1, 0 } };
    otable_sort_stable(&work, sp, 1);
    const int pcols[2] = { 0, 1 };
    const char *pnames[2] = { "id", "score" };
    otable_slice_project(&work, 5, 10, pcols, 2, pnames, &exp);

    StmtMetrics m;
    CHECK(run_query_capture(db,
        "SELECT id, score FROM scores ORDER BY score DESC LIMIT 10 OFFSET 5;",
        &act, &m) == SQLITE_DONE, "4A done");
    CHECK(otable_compare(&act, &exp, true, "4A ORDER BY score DESC LIMIT 10 OFFSET 5"),
          "4A exact top-K rows");
    CHECKF(m.stream_peak <= 32,
           "4A STREAM_PEAK expected <= 32 (O(K+M), not 20000!), got %d", m.stream_peak);
    CHECKF(m.sort_count >= 1,
           "4A SQLITE_STMTSTATUS_SORT expected >= 1, got %d", m.sort_count);
    printf("    [PASS] 4A: TopK DESC LIMIT 10 OFFSET 5 (stream_peak=%d<=32, sort=%d>=1)\n",
           m.stream_peak, m.sort_count);
cleanup:
    otable_free(&work);
    otable_free(&exp);
    otable_free(&act);
    return ok;
}

static int s4b_unprojected_orderby(sqlite3 *db, const OTable *oracle_all) {
    int ok = 1;
    OTable work, exp, act;
    memset(&work, 0, sizeof(work)); memset(&exp, 0, sizeof(exp)); memset(&act, 0, sizeof(act));
    const int pcols[1] = { 0 };
    const char *pnames[1] = { "id" };

    otable_clone_fresh(oracle_all, &work);
    OOrderSpec sp1[1] = { { 1, 0, 0 } }; /* ASC default (NULLS FIRST) */
    otable_sort_stable(&work, sp1, 1);
    otable_slice_project(&work, 0, 5, pcols, 1, pnames, &exp);

    StmtMetrics m1;
    CHECK(run_query_capture(db,
        "SELECT id FROM scores ORDER BY score ASC LIMIT 5;", &act, &m1) == SQLITE_DONE, "4B-1 done");
    CHECK(otable_compare(&act, &exp, true, "4B unprojected ORDER BY score ASC"),
          "4B-1 exact unprojected ASC + NULLS FIRST + tie stability");
    CHECKF(m1.stream_peak <= 32, "4B-1 STREAM_PEAK=%d > 32", m1.stream_peak);
    CHECKF(m1.sort_count >= 1, "4B-1 SORT=%d < 1", m1.sort_count);
    otable_free(&act);
    otable_free(&exp);

    otable_clone_fresh(oracle_all, &work);
    OOrderSpec sp2[1] = { { 1, 0, 2 } }; /* ASC NULLS LAST */
    otable_sort_stable(&work, sp2, 1);
    otable_slice_project(&work, 0, 5, pcols, 1, pnames, &exp);

    StmtMetrics m2;
    CHECK(run_query_capture(db,
        "SELECT id FROM scores ORDER BY score ASC NULLS LAST LIMIT 5;", &act, &m2) == SQLITE_DONE, "4B-2 done");
    CHECK(otable_compare(&act, &exp, true, "4B unprojected ASC NULLS LAST"),
          "4B-2 exact unprojected ASC NULLS LAST");
    CHECKF(m2.stream_peak <= 32, "4B-2 STREAM_PEAK=%d > 32", m2.stream_peak);
    CHECKF(m2.sort_count >= 1, "4B-2 SORT=%d < 1", m2.sort_count);
    printf("    [PASS] 4B: Unprojected ORDER BY ASC / ASC NULLS LAST (peak=%d/%d<=32, sort=%d/%d)\n",
           m1.stream_peak, m2.stream_peak, m1.sort_count, m2.sort_count);
cleanup:
    otable_free(&work);
    otable_free(&exp);
    otable_free(&act);
    return ok;
}

static int s4c_alias_positional_nulls(sqlite3 *db, const OTable *oracle_all) {
    int ok = 1;
    OTable work, exp, act;
    memset(&work, 0, sizeof(work)); memset(&exp, 0, sizeof(exp)); memset(&act, 0, sizeof(act));
    const int pcols1[2] = { 0, 2 };
    const char *pnames1[2] = { "id", "dbl" };
    const int pcols2[2] = { 0, 1 };
    const char *pnames2[2] = { "id", "score" };

    /* Alias ORDER BY dbl DESC LIMIT 5 */
    otable_clone_fresh(oracle_all, &work);
    OOrderSpec sp1[1] = { { 2, 1, 0 } };
    otable_sort_stable(&work, sp1, 1);
    otable_slice_project(&work, 0, 5, pcols1, 2, pnames1, &exp);
    StmtMetrics m1;
    CHECK(run_query_capture(db,
        "SELECT id, score * 2 AS dbl FROM scores ORDER BY dbl DESC LIMIT 5;", &act, &m1) == SQLITE_DONE, "4C-1");
    CHECK(otable_compare(&act, &exp, true, "4C-1 ORDER BY alias dbl DESC"), "4C-1 exact alias TopK");
    CHECKF(m1.stream_peak <= 32 && m1.sort_count >= 1, "4C-1 peak=%d sort=%d", m1.stream_peak, m1.sort_count);
    otable_free(&act); otable_free(&exp);

    /* Positional ORDER BY 2 DESC NULLS LAST LIMIT 5 */
    otable_clone_fresh(oracle_all, &work);
    OOrderSpec sp2[1] = { { 1, 1, 2 } };
    otable_sort_stable(&work, sp2, 1);
    otable_slice_project(&work, 0, 5, pcols2, 2, pnames2, &exp);
    StmtMetrics m2;
    CHECK(run_query_capture(db,
        "SELECT id, score FROM scores ORDER BY 2 DESC NULLS LAST LIMIT 5;", &act, &m2) == SQLITE_DONE, "4C-2");
    CHECK(otable_compare(&act, &exp, true, "4C-2 ORDER BY 2 DESC NULLS LAST"), "4C-2 exact");
    CHECKF(m2.stream_peak <= 32 && m2.sort_count >= 1, "4C-2 peak=%d sort=%d", m2.stream_peak, m2.sort_count);
    otable_free(&act); otable_free(&exp);

    /* Positional ORDER BY 2 DESC NULLS FIRST LIMIT 5 */
    otable_clone_fresh(oracle_all, &work);
    OOrderSpec sp3[1] = { { 1, 1, 1 } };
    otable_sort_stable(&work, sp3, 1);
    otable_slice_project(&work, 0, 5, pcols2, 2, pnames2, &exp);
    StmtMetrics m3;
    CHECK(run_query_capture(db,
        "SELECT id, score FROM scores ORDER BY 2 DESC NULLS FIRST LIMIT 5;", &act, &m3) == SQLITE_DONE, "4C-3");
    CHECK(otable_compare(&act, &exp, true, "4C-3 ORDER BY 2 DESC NULLS FIRST"), "4C-3 exact");
    CHECKF(m3.stream_peak <= 32 && m3.sort_count >= 1, "4C-3 peak=%d sort=%d", m3.stream_peak, m3.sort_count);
    otable_free(&act); otable_free(&exp);

    /* Positional ORDER BY 2 ASC NULLS LAST LIMIT 5 */
    otable_clone_fresh(oracle_all, &work);
    OOrderSpec sp4[1] = { { 1, 0, 2 } };
    otable_sort_stable(&work, sp4, 1);
    otable_slice_project(&work, 0, 5, pcols2, 2, pnames2, &exp);
    StmtMetrics m4;
    CHECK(run_query_capture(db,
        "SELECT id, score FROM scores ORDER BY 2 ASC NULLS LAST LIMIT 5;", &act, &m4) == SQLITE_DONE, "4C-4");
    CHECK(otable_compare(&act, &exp, true, "4C-4 ORDER BY 2 ASC NULLS LAST"), "4C-4 exact");
    CHECKF(m4.stream_peak <= 32 && m4.sort_count >= 1, "4C-4 peak=%d sort=%d", m4.stream_peak, m4.sort_count);
    printf("    [PASS] 4C: Alias & positional ORDER BY (NULLS FIRST/LAST & tie stability exact, peaks<=32)\n");
cleanup:
    otable_free(&work);
    otable_free(&exp);
    otable_free(&act);
    return ok;
}

static int s4d_join_topk(sqlite3 *db, const OTable *oracle_all) {
    int ok = 1;
    OTable work, exp, act;
    memset(&work, 0, sizeof(work)); memset(&exp, 0, sizeof(exp)); memset(&act, 0, sizeof(act));

    otable_clone_fresh(oracle_all, &work);
    OOrderSpec sp[2] = { { 1, 1, 2 }, { 0, 0, 0 } };
    otable_sort_stable(&work, sp, 2);
    const int pcols[3] = { 0, 1, 3 };
    const char *pnames[3] = { "id", "score", "gname" };
    otable_slice_project(&work, 0, 10, pcols, 3, pnames, &exp);

    StmtMetrics m1;
    CHECK(run_query_capture(db,
        "SELECT s.id, s.score, g.gname "
        "FROM scores s JOIN s_groups g ON s.grp = g.id "
        "ORDER BY s.score DESC NULLS LAST, s.id ASC LIMIT 10;",
        &act, &m1) == SQLITE_DONE, "4D-1 join+TopK done");
    CHECK(otable_compare(&act, &exp, true, "4D-1 Join + TopK multi-key"), "4D-1 exact");
    CHECKF(m1.stream_peak <= 32 && m1.sort_count >= 1, "4D-1 peak=%d sort=%d", m1.stream_peak, m1.sort_count);
    otable_free(&act);

    StmtMetrics m2;
    CHECK(run_query_capture(db,
        "SELECT s.id, s.score, g.gname "
        "FROM scores s JOIN s_groups g ON s.grp = g.id "
        "ORDER BY s.score DESC LIMIT 10;",
        &act, &m2) == SQLITE_DONE, "4D-2 join+TopK single-key done");
    CHECKF(act.nrows == 10 && act.ncols == 3, "4D-2 expected 10 rows");
    for (size_t r = 0; r < 10; r++) {
        int64_t sid = act.rows[r].cols[0].i;
        int is_null = 0;
        int64_t escore = s4_score_for_id(sid, &is_null);
        char egn[32]; snprintf(egn, sizeof(egn), "grp_%03" PRId64, ((sid - 1) % 100) + 1);
        CHECKF(!is_null && act.rows[r].cols[1].type == SQLITE_INTEGER &&
               act.rows[r].cols[1].i == escore &&
               act.rows[r].cols[1].i == exp.rows[r].cols[1].i &&
               act.rows[r].cols[2].type == SQLITE_TEXT &&
               strcmp((const char *)act.rows[r].cols[2].s, egn) == 0,
               "4D-2 row %zu score/group mismatch", r);
    }
    CHECKF(m2.stream_peak <= 32 && m2.sort_count >= 1, "4D-2 peak=%d sort=%d", m2.stream_peak, m2.sort_count);
    printf("    [PASS] 4D: Join + TopK LIMIT 10 (peak=%d/%d<=32, sort=%d/%d)\n",
           m1.stream_peak, m2.stream_peak, m1.sort_count, m2.sort_count);
cleanup:
    otable_free(&work);
    otable_free(&exp);
    otable_free(&act);
    return ok;
}

static int suite_4_topk(void) {
    int ok = 1;
    sqlite3 *db = NULL;
    sqlite3_stmt *st = NULL;
    OTable oracle_all; memset(&oracle_all, 0, sizeof(oracle_all));

    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK, "open :memory:");
    CHECK(exec_sql_db(db,
        "CREATE TABLE s_groups (id INTEGER PRIMARY KEY, gname TEXT);"
        "CREATE TABLE scores (id INTEGER PRIMARY KEY, score INT, grp INT, label TEXT);") == SQLITE_OK,
        "create scores & s_groups");

    CHECK(exec_sql_db(db, "BEGIN;") == SQLITE_OK, "begin seed s4");
    CHECK(sqlite3_prepare_v2(db, "INSERT INTO s_groups VALUES (?1, ?2);", -1, &st, NULL) == SQLITE_OK,
          "prep s_groups");
    for (int g = 1; g <= 100; g++) {
        char gn[32]; snprintf(gn, sizeof(gn), "grp_%03d", g);
        sqlite3_bind_int(st, 1, g);
        sqlite3_bind_text(st, 2, gn, -1, SQLITE_TRANSIENT);
        CHECK(sqlite3_step(st) == SQLITE_DONE, "ins s_groups");
        sqlite3_reset(st);
    }
    sqlite3_finalize(st); st = NULL;

    const char *all_names[4] = { "id", "score", "dbl", "gname" };
    otable_init(&oracle_all, 4, all_names);

    CHECK(sqlite3_prepare_v2(db, "INSERT INTO scores VALUES (?1, ?2, ?3, ?4);", -1, &st, NULL) == SQLITE_OK,
          "prep scores");
    for (int64_t id = 1; id <= 20000; id++) {
        int is_null = 0;
        int64_t sc = s4_score_for_id(id, &is_null);
        int64_t grp = ((id - 1) % 100) + 1;
        char lbl[32], gn[32];
        snprintf(lbl, sizeof(lbl), "s_%05" PRId64, id);
        snprintf(gn, sizeof(gn), "grp_%03" PRId64, grp);

        sqlite3_bind_int64(st, 1, id);
        if (is_null) sqlite3_bind_null(st, 2);
        else sqlite3_bind_int64(st, 2, sc);
        sqlite3_bind_int64(st, 3, grp);
        sqlite3_bind_text(st, 4, lbl, -1, SQLITE_TRANSIENT);
        CHECK(sqlite3_step(st) == SQLITE_DONE, "ins score");
        sqlite3_reset(st);

        OVal orow[4] = {
            oval_int(id),
            is_null ? oval_null() : oval_int(sc),
            is_null ? oval_null() : oval_int(sc * 2),
            oval_text(gn)
        };
        otable_push_take(&oracle_all, orow);
    }
    sqlite3_finalize(st); st = NULL;
    CHECK(exec_sql_db(db, "COMMIT;") == SQLITE_OK, "commit 20k scores");

    if (!s4a_desc_limit_offset(db, &oracle_all)) ok = 0;
    if (!s4b_unprojected_orderby(db, &oracle_all)) ok = 0;
    if (!s4c_alias_positional_nulls(db, &oracle_all)) ok = 0;
    if (!s4d_join_topk(db, &oracle_all)) ok = 0;

cleanup:
    otable_free(&oracle_all);
    if (st) sqlite3_finalize(st);
    if (db) sqlite3_close(db);
    return ok;
}

/* =========================================================================
 * Suite 5: Dirty Transactions, Savepoints, SSI Conflicts & Frozen Snapshots
 * ========================================================================= */

static int s5a_dirty_tx_and_savepoint(sqlite3 *c1) {
    int ok = 1;
    int in_tx = 0;
    OTable act, exp, dirty_oracle;
    memset(&act, 0, sizeof(act)); memset(&exp, 0, sizeof(exp)); memset(&dirty_oracle, 0, sizeof(dirty_oracle));

    CHECK(exec_sql_db(c1,
        "BEGIN;"
        "INSERT INTO d_main VALUES (0, 0, 'new_min'), (2001, 20010, 'new_max1'), (2002, 20020, 'new_max2');"
        "UPDATE d_main SET k = k + 5, val = 'upd_' || id WHERE id IN (1, 64, 65, 500, 1000, 1999);"
        "DELETE FROM d_main WHERE id IN (2, 32, 33, 128, 256, 512, 1024, 2000);") == SQLITE_OK,
        "5A dirty mutations");
    in_tx = 1;

    CHECK(exec_sql_db(c1,
        "SAVEPOINT sp_volc;"
        "INSERT INTO d_main VALUES (3000, 30000, 'temp_sp');"
        "DELETE FROM d_main WHERE id = 10;") == SQLITE_OK, "5A savepoint mutations");

    int64_t has_3000 = 0, has_10 = 0;
    CHECK(query_i64_db(c1, "SELECT COUNT(*) FROM d_main WHERE id = 3000;", &has_3000) == SQLITE_OK && has_3000 == 1,
          "5A savepoint sees id=3000");
    CHECK(query_i64_db(c1, "SELECT COUNT(*) FROM d_main WHERE id = 10;", &has_10) == SQLITE_OK && has_10 == 0,
          "5A savepoint hides deleted id=10");

    CHECK(exec_sql_db(c1, "ROLLBACK TO sp_volc; RELEASE sp_volc;") == SQLITE_OK, "5A rollback to savepoint");

    const char *dcols[3] = { "id", "k", "val" };
    otable_init(&dirty_oracle, 3, dcols);
    for (int id = 0; id <= 2002; id++) {
        if (id == 2 || id == 32 || id == 33 || id == 128 ||
            id == 256 || id == 512 || id == 1024 || id == 2000) continue;
        int64_t k = (int64_t)id * 10;
        char vb[32];
        if (id == 0) snprintf(vb, sizeof(vb), "new_min");
        else if (id == 2001) snprintf(vb, sizeof(vb), "new_max1");
        else if (id == 2002) snprintf(vb, sizeof(vb), "new_max2");
        else if (id == 1 || id == 64 || id == 65 || id == 500 || id == 1000 || id == 1999) {
            k += 5;
            snprintf(vb, sizeof(vb), "upd_%d", id);
        } else {
            snprintf(vb, sizeof(vb), "v_%04d", id);
        }
        OVal row[3] = { oval_int(id), oval_int(k), oval_text(vb) };
        otable_push_take(&dirty_oracle, row);
    }

    StmtMetrics m;
    CHECK(run_query_capture(c1, "SELECT id, k, val FROM d_main ORDER BY id ASC;", &act, &m) == SQLITE_DONE,
          "5A ASC done");
    CHECK(otable_compare(&act, &dirty_oracle, true, "5A dirty ASC scan"), "5A dirty ASC exact");
    otable_free(&act);

    OOrderSpec sp_desc[1] = { { 0, 1, 0 } };
    otable_sort_stable(&dirty_oracle, sp_desc, 1);
    CHECK(run_query_capture(c1, "SELECT id, k, val FROM d_main ORDER BY id DESC;", &act, &m) == SQLITE_DONE,
          "5A DESC done");
    CHECK(otable_compare(&act, &dirty_oracle, true, "5A dirty DESC scan"), "5A dirty DESC exact");
    otable_free(&act);

    OOrderSpec sp_k_asc[1] = { { 1, 0, 0 } };
    otable_sort_stable(&dirty_oracle, sp_k_asc, 1);
    const int ik_cols[2] = { 0, 1 };
    const char *ik_names[2] = { "id", "k" };
    otable_slice_project(&dirty_oracle, 0, dirty_oracle.nrows, ik_cols, 2, ik_names, &exp);
    CHECK(run_query_capture(c1, "SELECT id, k FROM d_main ORDER BY k ASC;", &act, &m) == SQLITE_DONE,
          "5A idx ASC done");
    CHECK(otable_compare(&act, &exp, true, "5A dirty idx ASC"), "5A dirty idx ASC exact");
    otable_free(&act); otable_free(&exp);

    OOrderSpec sp_k_desc[1] = { { 1, 1, 0 } };
    otable_sort_stable(&dirty_oracle, sp_k_desc, 1);
    otable_slice_project(&dirty_oracle, 0, 20, ik_cols, 2, ik_names, &exp);
    CHECK(run_query_capture(c1, "SELECT id, k FROM d_main ORDER BY k DESC LIMIT 20;", &act, &m) == SQLITE_DONE,
          "5A idx DESC LIMIT 20 done");
    CHECK(otable_compare(&act, &exp, true, "5A dirty idx DESC LIMIT 20"), "5A dirty idx DESC exact");
    otable_free(&act); otable_free(&exp);

    OOrderSpec sp_id_asc[1] = { { 0, 0, 0 } };
    otable_sort_stable(&dirty_oracle, sp_id_asc, 1);
    const char *jnames[3] = { "id", "val", "label" };
    otable_init(&exp, 3, jnames);
    for (size_t r = 0; r < dirty_oracle.nrows; r++) {
        int64_t id = dirty_oracle.rows[r].cols[0].i;
        if (id < 1 || id > 100) continue;
        char rl[32]; snprintf(rl, sizeof(rl), "r_%04" PRId64, id);
        OVal row[3] = { oval_int(id), oval_clone(&dirty_oracle.rows[r].cols[2]), oval_text(rl) };
        otable_push_take(&exp, row);
    }
    CHECK(run_query_capture(c1,
        "SELECT m.id, m.val, r.label FROM d_main m JOIN d_ref r ON m.id = r.id "
        "WHERE m.id <= 100 ORDER BY m.id;", &act, &m) == SQLITE_DONE, "5A dirty join done");
    CHECK(otable_compare(&act, &exp, true, "5A dirty join"), "5A dirty join exact");
    otable_free(&act); otable_free(&exp);

    const char *unames[2] = { "id", "k" };
    otable_init(&exp, 2, unames);
    const int64_t u_id[10] = { 0, 1, 3, 4, 5, 5001, 5002, 5003, 5004, 5005 };
    const int64_t u_k[10]  = { 0, 15, 30, 40, 50, 50010, 50020, 50030, 50040, 50050 };
    for (int i = 0; i < 10; i++) { OVal r[2] = { oval_int(u_id[i]), oval_int(u_k[i]) }; otable_push_take(&exp, r); }
    CHECK(run_query_capture(c1,
        "SELECT id, k FROM d_main WHERE id <= 5 UNION ALL SELECT id, k FROM d_extra LIMIT 10;",
        &act, &m) == SQLITE_DONE, "5A dirty UNION ALL done");
    CHECK(otable_compare(&act, &exp, true, "5A dirty UNION ALL"), "5A dirty UNION ALL exact");

    CHECK(exec_sql_db(c1, "ROLLBACK;") == SQLITE_OK, "5A rollback");
    in_tx = 0;
    int64_t cnt_after = 0;
    CHECK(query_i64_db(c1, "SELECT COUNT(*) FROM d_main;", &cnt_after) == SQLITE_OK && cnt_after == 2000,
          "5A rollback restores exact 2000 rows");
    printf("    [PASS] 5A: Dirty TX + leaf-boundary deletes + SAVEPOINT (ASC/DESC/idx/join/UNION ALL exact)\n");
cleanup:
    if (in_tx) (void)exec_sql_db(c1, "ROLLBACK;");
    otable_free(&act);
    otable_free(&exp);
    otable_free(&dirty_oracle);
    return ok;
}

static int s5b_truncate_in_tx(sqlite3 *c1) {
    int ok = 1;
    int in_tx = 0;
    OTable act, exp; memset(&act, 0, sizeof(act)); memset(&exp, 0, sizeof(exp));

    CHECK(exec_sql_db(c1,
        "BEGIN;"
        "DELETE FROM d_main;"
        "INSERT INTO d_main VALUES (10, 100, 'fresh_a'), (20, 200, 'fresh_b'), (30, 300, 'fresh_c');") == SQLITE_OK,
        "5B truncate + insert 3");
    in_tx = 1;

    const char *c3[3] = { "id", "k", "val" };
    otable_init(&exp, 3, c3);
    OVal r0[3] = { oval_int(10), oval_int(100), oval_text("fresh_a") };
    OVal r1[3] = { oval_int(20), oval_int(200), oval_text("fresh_b") };
    OVal r2[3] = { oval_int(30), oval_int(300), oval_text("fresh_c") };
    otable_push_take(&exp, r0); otable_push_take(&exp, r1); otable_push_take(&exp, r2);

    StmtMetrics m;
    CHECK(run_query_capture(c1, "SELECT id, k, val FROM d_main ORDER BY id ASC;", &act, &m) == SQLITE_DONE, "5B ASC");
    CHECK(otable_compare(&act, &exp, true, "5B truncate ASC"), "5B sees only 3 new rows ASC");
    otable_free(&act);

    OOrderSpec sp_desc[1] = { { 0, 1, 0 } };
    otable_sort_stable(&exp, sp_desc, 1);
    CHECK(run_query_capture(c1, "SELECT id, k, val FROM d_main ORDER BY id DESC;", &act, &m) == SQLITE_DONE, "5B DESC");
    CHECK(otable_compare(&act, &exp, true, "5B truncate DESC"), "5B sees only 3 new rows DESC");
    otable_free(&act);

    OOrderSpec sp_asc[1] = { { 1, 0, 0 } };
    otable_sort_stable(&exp, sp_asc, 1);
    CHECK(run_query_capture(c1, "SELECT id, k, val FROM d_main ORDER BY k ASC;", &act, &m) == SQLITE_DONE, "5B idx");
    CHECK(otable_compare(&act, &exp, true, "5B truncate idx"), "5B idx sees only 3 new rows");

    CHECK(exec_sql_db(c1, "ROLLBACK;") == SQLITE_OK, "5B rollback");
    in_tx = 0;
    printf("    [PASS] 5B: Truncate (DELETE FROM t) + 3 inserts in BEGIN (ASC/DESC/idx exact)\n");
cleanup:
    if (in_tx) (void)exec_sql_db(c1, "ROLLBACK;");
    otable_free(&act);
    otable_free(&exp);
    return ok;
}

static int s5c_ssi_phantom_streaming(sqlite3 *c1, sqlite3 *c2) {
    int ok = 1;
    int c1_tx = 0;
    sqlite3_stmt *st = NULL;
    db_engine *eng = NULL;
    db_worker *w = NULL;
    db_conn *dc1 = NULL, *dc2 = NULL;
    db_stmt *ds1 = NULL;

    /* Part 1: sqlite3 C API -> SQLITE_BUSY_SNAPSHOT */
    sqlite3_extended_result_codes(c1, 1);
    CHECK(exec_sql_db(c1, "BEGIN;") == SQLITE_OK, "5C c1 begin");
    c1_tx = 1;
    CHECK(sqlite3_prepare_v2(c1,
        "SELECT id FROM t_ssi WHERE id BETWEEN 100 AND 200 LIMIT 5;", -1, &st, NULL) == SQLITE_OK,
        "5C c1 prep range LIMIT 5");
    for (int i = 0; i < 5; i++) {
        CHECKF(sqlite3_step(st) == SQLITE_ROW && sqlite3_column_int64(st, 0) == 100 + i,
               "5C c1 step row %d", i);
    }
    CHECK(sqlite3_step(st) == SQLITE_DONE, "5C c1 done");
    sqlite3_finalize(st); st = NULL;

    CHECK(exec_sql_db(c2, "BEGIN; INSERT INTO t_ssi VALUES (150, 999); COMMIT;") == SQLITE_OK,
          "5C c2 phantom insert + commit");
    CHECK(exec_sql_db(c1, "UPDATE t_other SET v = 20 WHERE id = 1;") == SQLITE_OK,
          "5C c1 update t_other");
    int rc_ssi = sqlite3_exec(c1, "COMMIT;", NULL, NULL, NULL);
    CHECKF(rc_ssi == SQLITE_BUSY_SNAPSHOT &&
           sqlite3_extended_errcode(c1) == SQLITE_BUSY_SNAPSHOT,
           "5C expected SQLITE_BUSY_SNAPSHOT (%d), got rc=%d ext=%d",
           SQLITE_BUSY_SNAPSHOT, rc_ssi, sqlite3_extended_errcode(c1));
    CHECK(exec_sql_db(c1, "ROLLBACK;") == SQLITE_OK, "5C c1 rollback");
    c1_tx = 0;
    sqlite3_extended_result_codes(c1, 0);

    int64_t other_v = 0;
    CHECK(query_i64_db(c2, "SELECT v FROM t_other WHERE id = 1;", &other_v) == SQLITE_OK &&
          other_v == 10, "5C aborted t_other update must remain 10");

    /* Part 2: db_engine / db_conn API -> DB_CONFLICT */
    CHECK(db_engine_open(":memory:",
        SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_MEMORY, &eng) == DB_OK, "5C-db engine");
    w = db_worker_create(1000000U);
    CHECK(w != NULL, "5C-db worker");
    CHECK(db_conn_open(eng, w, &dc1) == DB_OK, "5C-db dc1");
    CHECK(db_conn_open(eng, w, &dc2) == DB_OK, "5C-db dc2");
    CHECK(exec_sql_conn(dc1,
        "CREATE TABLE t (id INTEGER PRIMARY KEY, v INT);"
        "CREATE TABLE u (id INTEGER PRIMARY KEY, v INT);"
        "INSERT INTO u VALUES (1, 10);") == DB_OK, "5C-db schema");
    CHECK(db_begin(dc1, DB_READ_WRITE) == DB_OK, "5C-db seed begin");
    CHECK(db_prepare(dc1, "INSERT INTO t VALUES (?, ?)", -1, &ds1, NULL) == DB_OK, "5C-db prep ins");
    for (int i = 1; i <= 500; i++) {
        if (i == 150) continue;
        db_bind_int64(ds1, 1, i);
        db_bind_int64(ds1, 2, i);
        CHECK(db_step_blocking(ds1) == DB_DONE, "5C-db ins");
        db_reset(ds1);
    }
    db_finalize(ds1); ds1 = NULL;
    CHECK(db_commit(dc1) == DB_OK, "5C-db seed commit");

    CHECK(db_begin(dc1, DB_READ_WRITE) == DB_OK, "5C-db dc1 begin");
    CHECK(db_prepare(dc1, "SELECT id FROM t WHERE id BETWEEN 100 AND 200 LIMIT 5", -1, &ds1, NULL) == DB_OK,
          "5C-db dc1 prep");
    for (int i = 0; i < 5; i++) {
        CHECK(db_step_blocking(ds1) == DB_ROW && db_column_int64(ds1, 0) == 100 + i, "5C-db dc1 step");
    }
    CHECK(db_step_blocking(ds1) == DB_DONE, "5C-db dc1 done");
    db_finalize(ds1); ds1 = NULL;

    CHECK(db_begin(dc2, DB_READ_WRITE) == DB_OK, "5C-db dc2 begin");
    CHECK(exec_sql_conn(dc2, "INSERT INTO t VALUES (150, 999)") == DB_OK, "5C-db dc2 phantom");
    CHECK(db_commit(dc2) == DB_OK, "5C-db dc2 commit");

    CHECK(exec_sql_conn(dc1, "UPDATE u SET v = 99 WHERE id = 1") == DB_OK, "5C-db dc1 upd u");
    int rc_db_ssi = db_commit(dc1);
    CHECKF(rc_db_ssi == DB_CONFLICT, "5C-db expected DB_CONFLICT (%d), got %d (%s)",
           DB_CONFLICT, rc_db_ssi, db_rc_name(rc_db_ssi));
    CHECK(db_rollback(dc1) == DB_OK, "5C-db dc1 rollback safe no-op");
    printf("    [PASS] 5C: SSI phantom conflict on streaming BETWEEN..LIMIT 5 (SQLITE_BUSY_SNAPSHOT & DB_CONFLICT)\n");
cleanup:
    if (st) sqlite3_finalize(st);
    if (c1_tx) { (void)exec_sql_db(c1, "ROLLBACK;"); sqlite3_extended_result_codes(c1, 0); }
    if (ds1) db_finalize(ds1);
    if (dc2) db_conn_close(dc2);
    if (dc1) db_conn_close(dc1);
    if (w)   db_worker_destroy(w);
    if (eng) db_engine_close(eng);
    db_engine_reclaim_epoch();
    return ok;
}

static int s5d_frozen_snapshots(sqlite3 *c1, sqlite3 *c2) {
    int ok = 1;
    sqlite3_stmt *st = NULL;

    /* Streaming join parked at row 5 while c2 commits mutations to BOTH tables */
    CHECK(sqlite3_prepare_v2(c1,
        "SELECT o.id, o.cid, o.amt, c.name FROM snap_o o JOIN snap_c c ON o.cid = c.id;",
        -1, &st, NULL) == SQLITE_OK, "5D prep join snapshot");
    int64_t total_rows = 0;
    for (int i = 0; i < 5; i++) {
        CHECK(sqlite3_step(st) == SQLITE_ROW, "5D pre-mut join step");
        int64_t oid = sqlite3_column_int64(st, 0);
        int64_t cid = sqlite3_column_int64(st, 1);
        int64_t amt = sqlite3_column_int64(st, 2);
        const char *nm = (const char *)sqlite3_column_text(st, 3);
        char enm[32]; snprintf(enm, sizeof(enm), "orig_%03" PRId64, cid);
        CHECKF(amt == oid * 10 && nm && strcmp(nm, enm) == 0, "5D pre-mut join row mismatch");
        total_rows++;
    }

    CHECK(exec_sql_db(c2,
        "BEGIN;"
        "UPDATE snap_o SET amt = amt + 999999 WHERE id > 50;"
        "UPDATE snap_c SET name = 'MUTATED';"
        "COMMIT;") == SQLITE_OK, "5D concurrent commit");

    int rc;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        int64_t oid = sqlite3_column_int64(st, 0);
        int64_t cid = sqlite3_column_int64(st, 1);
        int64_t amt = sqlite3_column_int64(st, 2);
        const char *nm = (const char *)sqlite3_column_text(st, 3);
        char enm[32]; snprintf(enm, sizeof(enm), "orig_%03" PRId64, cid);
        CHECKF(amt == oid * 10 && nm && strcmp(nm, enm) == 0,
               "5D frozen join snapshot leaked mutation on oid=%" PRId64 " amt=%" PRId64 " nm=%s",
               oid, amt, nm ? nm : "(null)");
        total_rows++;
    }
    CHECKF(rc == SQLITE_DONE && total_rows == 2000,
           "5D frozen join expected 2000 rows, got %" PRId64 " rc=%d", total_rows, rc);
    sqlite3_finalize(st); st = NULL;

    char nmbuf[64];
    CHECK(query_text_db(c1, "SELECT name FROM snap_c WHERE id = 1;", nmbuf, sizeof(nmbuf)) == SQLITE_OK &&
          strcmp(nmbuf, "MUTATED") == 0, "5D fresh query sees MUTATED");

    /* Single-table scan frozen snapshot */
    CHECK(sqlite3_prepare_v2(c1, "SELECT id, amt FROM snap_o ORDER BY id;", -1, &st, NULL) == SQLITE_OK,
          "5D prep scan snapshot");
    total_rows = 0;
    for (int i = 1; i <= 5; i++) {
        CHECK(sqlite3_step(st) == SQLITE_ROW && sqlite3_column_int64(st, 0) == i, "5D scan pre-mut");
        total_rows++;
    }
    CHECK(exec_sql_db(c2, "UPDATE snap_o SET amt = -1 WHERE id BETWEEN 100 AND 200;") == SQLITE_OK,
          "5D concurrent scan mutation");
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        CHECKF(sqlite3_column_int64(st, 1) != -1, "5D frozen scan saw post-open mutation!");
        total_rows++;
    }
    CHECKF(rc == SQLITE_DONE && total_rows == 2000, "5D frozen scan total=%" PRId64, total_rows);
    sqlite3_finalize(st); st = NULL;
    printf("    [PASS] 5D: Frozen MVCC snapshot isolation on streaming join (2000 rows) & scan\n");
cleanup:
    if (st) sqlite3_finalize(st);
    return ok;
}

static int s5e_borrowed_cursor_teardown(sqlite3 *c1) {
    int ok = 1;
    sqlite3_stmt *st_open = NULL;
    db_engine *eng = NULL;
    db_worker *w = NULL;
    db_conn *dc1 = NULL;
    db_stmt *ds1 = NULL, *ds2 = NULL, *ds3 = NULL;

    CHECK(db_engine_open(":memory:",
        SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_MEMORY, &eng) == DB_OK, "5E engine");
    w = db_worker_create(1000000U);
    CHECK(w != NULL, "5E worker");
    CHECK(db_conn_open(eng, w, &dc1) == DB_OK, "5E dc1");

    CHECK(exec_sql_conn(dc1,
        "CREATE TABLE bo (id INTEGER PRIMARY KEY, cid INT, amt INT);"
        "CREATE TABLE bc (id INTEGER PRIMARY KEY, name TEXT);"
        "CREATE TABLE bx (id INTEGER PRIMARY KEY, amt INT);") == DB_OK, "5E schema");
    CHECK(db_begin(dc1, DB_READ_WRITE) == DB_OK, "5E seed begin");
    CHECK(db_prepare(dc1, "INSERT INTO bc VALUES (?, ?)", -1, &ds1, NULL) == DB_OK, "5E prep bc");
    for (int i = 1; i <= 100; i++) {
        char nm[32]; snprintf(nm, sizeof(nm), "c_%d", i);
        db_bind_int64(ds1, 1, i); db_bind_text(ds1, 2, nm, -1);
        CHECK(db_step_blocking(ds1) == DB_DONE, "5E ins bc");
        db_reset(ds1);
    }
    db_finalize(ds1); ds1 = NULL;
    CHECK(db_prepare(dc1, "INSERT INTO bo VALUES (?, ?, ?)", -1, &ds1, NULL) == DB_OK, "5E prep bo");
    for (int i = 1; i <= 1000; i++) {
        db_bind_int64(ds1, 1, i); db_bind_int64(ds1, 2, ((i - 1) % 100) + 1); db_bind_int64(ds1, 3, i * 2);
        CHECK(db_step_blocking(ds1) == DB_DONE, "5E ins bo");
        db_reset(ds1);
    }
    db_finalize(ds1); ds1 = NULL;
    CHECK(db_prepare(dc1, "INSERT INTO bx VALUES (?, ?)", -1, &ds1, NULL) == DB_OK, "5E prep bx");
    for (int i = 1; i <= 1000; i++) {
        db_bind_int64(ds1, 1, i); db_bind_int64(ds1, 2, i);
        CHECK(db_step_blocking(ds1) == DB_DONE, "5E ins bx");
        db_reset(ds1);
    }
    db_finalize(ds1); ds1 = NULL;
    CHECK(db_commit(dc1) == DB_OK, "5E seed commit");

    /* Case 1: db_commit while borrowed scan, join & UNION ALL statements are OPEN!
     * Drain each statement completely past any buffered chunk so any dangling tx pointer
     * is guaranteed to be caught under ASan! */
    CHECK(db_begin(dc1, DB_READ_WRITE) == DB_OK, "5E commit-open begin");
    CHECK(db_prepare(dc1, "SELECT id, amt FROM bo", -1, &ds1, NULL) == DB_OK, "5E ds1 scan");
    CHECK(db_prepare(dc1, "SELECT o.id, c.name FROM bo o JOIN bc c ON o.cid = c.id", -1, &ds2, NULL) == DB_OK, "5E ds2 join");
    CHECK(db_prepare(dc1, "SELECT id, amt FROM bo UNION ALL SELECT id, amt FROM bx", -1, &ds3, NULL) == DB_OK, "5E ds3 union");

    for (int i = 0; i < 3; i++) {
        CHECK(db_step_blocking(ds1) == DB_ROW, "5E ds1 open step");
        CHECK(db_step_blocking(ds2) == DB_ROW, "5E ds2 open step");
        CHECK(db_step_blocking(ds3) == DB_ROW, "5E ds3 open step");
    }
    CHECK(db_commit(dc1) == DB_OK, "5E db_commit with open borrowed cursors");

    for (int g = 0; g < 3000 && db_step_blocking(ds1) == DB_ROW; g++) {}
    for (int g = 0; g < 3000 && db_step_blocking(ds2) == DB_ROW; g++) {}
    for (int g = 0; g < 3000 && db_step_blocking(ds3) == DB_ROW; g++) {}
    CHECK(db_finalize(ds1) == DB_OK, "5E finalize ds1 after commit"); ds1 = NULL;
    CHECK(db_finalize(ds2) == DB_OK, "5E finalize ds2 after commit"); ds2 = NULL;
    CHECK(db_finalize(ds3) == DB_OK, "5E finalize ds3 after commit"); ds3 = NULL;

    /* Case 2: db_rollback while borrowed scan, join & UNION ALL statements are OPEN */
    CHECK(db_begin(dc1, DB_READ_WRITE) == DB_OK, "5E rollback-open begin");
    CHECK(exec_sql_conn(dc1, "INSERT INTO bo VALUES (9999, 1, 9999)") == DB_OK, "5E dirty insert");
    CHECK(db_prepare(dc1, "SELECT id, amt FROM bo", -1, &ds1, NULL) == DB_OK, "5E rb ds1");
    CHECK(db_prepare(dc1, "SELECT o.id, c.name FROM bo o JOIN bc c ON o.cid = c.id", -1, &ds2, NULL) == DB_OK, "5E rb ds2");
    CHECK(db_prepare(dc1, "SELECT id, amt FROM bo UNION ALL SELECT id, amt FROM bx", -1, &ds3, NULL) == DB_OK, "5E rb ds3");

    for (int i = 0; i < 2; i++) {
        CHECK(db_step_blocking(ds1) == DB_ROW, "5E rb ds1 step");
        CHECK(db_step_blocking(ds2) == DB_ROW, "5E rb ds2 step");
        CHECK(db_step_blocking(ds3) == DB_ROW, "5E rb ds3 step");
    }
    CHECK(db_rollback(dc1) == DB_OK, "5E db_rollback with open borrowed cursors");
    for (int g = 0; g < 3000 && db_step_blocking(ds1) == DB_ROW; g++) {}
    for (int g = 0; g < 3000 && db_step_blocking(ds2) == DB_ROW; g++) {}
    for (int g = 0; g < 3000 && db_step_blocking(ds3) == DB_ROW; g++) {}
    CHECK(db_finalize(ds1) == DB_OK, "5E finalize ds1 after rollback"); ds1 = NULL;
    CHECK(db_finalize(ds2) == DB_OK, "5E finalize ds2 after rollback"); ds2 = NULL;
    CHECK(db_finalize(ds3) == DB_OK, "5E finalize ds3 after rollback"); ds3 = NULL;

    /* Case 3: SQLite SQL ROLLBACK with open borrowed sqlite3_stmt join cursor */
    CHECK(exec_sql_db(c1, "BEGIN;") == SQLITE_OK, "5E sqlite3 begin");
    CHECK(sqlite3_prepare_v2(c1,
        "SELECT o.id, c.name FROM snap_o o JOIN snap_c c ON o.cid = c.id;",
        -1, &st_open, NULL) == SQLITE_OK, "5E prep st_open");
    CHECK(sqlite3_step(st_open) == SQLITE_ROW, "5E step st_open");
    CHECK(exec_sql_db(c1, "ROLLBACK;") == SQLITE_OK, "5E sqlite3 rollback with open join cursor");
    for (int g = 0; g < 3000 && sqlite3_step(st_open) == SQLITE_ROW; g++) {}
    sqlite3_finalize(st_open); st_open = NULL;

    printf("    [PASS] 5E: db_commit/db_rollback/SQL ROLLBACK with open borrowed cursors drained (0 UAF/leaks)\n");
cleanup:
    if (st_open) sqlite3_finalize(st_open);
    if (ds3) db_finalize(ds3);
    if (ds2) db_finalize(ds2);
    if (ds1) db_finalize(ds1);
    if (dc1) db_conn_close(dc1);
    if (w)   db_worker_destroy(w);
    if (eng) db_engine_close(eng);
    db_engine_reclaim_epoch();
    return ok;
}

static int suite_5_tx_ssi_snapshots(void) {
    int ok = 1;
    char path[256];
    snprintf(path, sizeof(path), "/tmp/test_volcano_s5_%ld.db", (long)getpid());
    unlink_db_files(path);

    sqlite3 *c1 = NULL, *c2 = NULL;
    sqlite3_stmt *st = NULL;

    CHECK(sqlite3_open(path, &c1) == SQLITE_OK, "open c1");
    CHECK(sqlite3_open(path, &c2) == SQLITE_OK, "open c2");

    CHECK(exec_sql_db(c1,
        "CREATE TABLE d_main (id INTEGER PRIMARY KEY, k INT, val TEXT);"
        "CREATE INDEX idx_dmain_k ON d_main(k);"
        "CREATE TABLE d_ref (id INTEGER PRIMARY KEY, label TEXT);"
        "CREATE TABLE d_extra (id INTEGER PRIMARY KEY, k INT);"
        "CREATE TABLE t_ssi (id INTEGER PRIMARY KEY, v INT);"
        "CREATE TABLE t_other (id INTEGER PRIMARY KEY, v INT);"
        "CREATE TABLE snap_c (id INTEGER PRIMARY KEY, name TEXT);"
        "CREATE TABLE snap_o (id INTEGER PRIMARY KEY, cid INT, amt INT);"
        "CREATE INDEX idx_snapo_cid ON snap_o(cid);") == SQLITE_OK, "create s5 schema");

    CHECK(exec_sql_db(c1, "BEGIN;") == SQLITE_OK, "begin seed s5");
    CHECK(sqlite3_prepare_v2(c1, "INSERT INTO d_main VALUES (?1, ?2, ?3);", -1, &st, NULL) == SQLITE_OK, "prep d_main");
    for (int i = 1; i <= 2000; i++) {
        char vb[32]; snprintf(vb, sizeof(vb), "v_%04d", i);
        sqlite3_bind_int(st, 1, i); sqlite3_bind_int(st, 2, i * 10);
        sqlite3_bind_text(st, 3, vb, -1, SQLITE_TRANSIENT);
        CHECK(sqlite3_step(st) == SQLITE_DONE, "ins d_main");
        sqlite3_reset(st);
    }
    sqlite3_finalize(st); st = NULL;

    CHECK(sqlite3_prepare_v2(c1, "INSERT INTO d_ref VALUES (?1, ?2);", -1, &st, NULL) == SQLITE_OK, "prep d_ref");
    for (int i = 1; i <= 2002; i++) {
        char lb[32]; snprintf(lb, sizeof(lb), "r_%04d", i);
        sqlite3_bind_int(st, 1, i); sqlite3_bind_text(st, 2, lb, -1, SQLITE_TRANSIENT);
        CHECK(sqlite3_step(st) == SQLITE_DONE, "ins d_ref");
        sqlite3_reset(st);
    }
    sqlite3_finalize(st); st = NULL;

    CHECK(sqlite3_prepare_v2(c1, "INSERT INTO d_extra VALUES (?1, ?2);", -1, &st, NULL) == SQLITE_OK, "prep d_extra");
    for (int i = 5001; i <= 5100; i++) {
        sqlite3_bind_int(st, 1, i); sqlite3_bind_int(st, 2, i * 10);
        CHECK(sqlite3_step(st) == SQLITE_DONE, "ins d_extra");
        sqlite3_reset(st);
    }
    sqlite3_finalize(st); st = NULL;

    CHECK(sqlite3_prepare_v2(c1, "INSERT INTO t_ssi VALUES (?1, ?2);", -1, &st, NULL) == SQLITE_OK, "prep t_ssi");
    for (int i = 1; i <= 500; i++) {
        if (i == 150) continue;
        sqlite3_bind_int(st, 1, i); sqlite3_bind_int(st, 2, i);
        CHECK(sqlite3_step(st) == SQLITE_DONE, "ins t_ssi");
        sqlite3_reset(st);
    }
    sqlite3_finalize(st); st = NULL;
    CHECK(exec_sql_db(c1, "INSERT INTO t_other VALUES (1, 10);") == SQLITE_OK, "seed t_other");

    CHECK(sqlite3_prepare_v2(c1, "INSERT INTO snap_c VALUES (?1, ?2);", -1, &st, NULL) == SQLITE_OK, "prep snap_c");
    for (int i = 1; i <= 500; i++) {
        char nm[32]; snprintf(nm, sizeof(nm), "orig_%03d", i);
        sqlite3_bind_int(st, 1, i); sqlite3_bind_text(st, 2, nm, -1, SQLITE_TRANSIENT);
        CHECK(sqlite3_step(st) == SQLITE_DONE, "ins snap_c");
        sqlite3_reset(st);
    }
    sqlite3_finalize(st); st = NULL;

    CHECK(sqlite3_prepare_v2(c1, "INSERT INTO snap_o VALUES (?1, ?2, ?3);", -1, &st, NULL) == SQLITE_OK, "prep snap_o");
    for (int i = 1; i <= 2000; i++) {
        sqlite3_bind_int(st, 1, i);
        sqlite3_bind_int(st, 2, ((i - 1) % 500) + 1);
        sqlite3_bind_int(st, 3, i * 10);
        CHECK(sqlite3_step(st) == SQLITE_DONE, "ins snap_o");
        sqlite3_reset(st);
    }
    sqlite3_finalize(st); st = NULL;
    CHECK(exec_sql_db(c1, "COMMIT;") == SQLITE_OK, "commit seed s5");

    if (!s5a_dirty_tx_and_savepoint(c1)) ok = 0;
    if (!s5b_truncate_in_tx(c1)) ok = 0;
    if (!s5c_ssi_phantom_streaming(c1, c2)) ok = 0;
    if (!s5d_frozen_snapshots(c1, c2)) ok = 0;
    if (!s5e_borrowed_cursor_teardown(c1)) ok = 0;

cleanup:
    if (st) sqlite3_finalize(st);
    if (c2) sqlite3_close(c2);
    if (c1) sqlite3_close(c1);
    unlink_db_files(path);
    return ok;
}

/* =========================================================================
 * Suite 6: On-Disk CoW Database & Page-Cache Eviction + Cold Reopen
 * ========================================================================= */

static void make_cow_pad(int64_t id, char *buf, size_t cap) {
    int n = snprintf(buf, cap, "row_%05" PRId64 "_chk_%08" PRIx64 "_",
                     id, (uint64_t)(id * 2654435761ULL) & 0xFFFFFFFFULL);
    if (n < 0) n = 0;
    while ((size_t)n + 1 < cap && n < 180) {
        buf[n] = (char)('a' + ((id + n) % 26));
        n++;
    }
    buf[n] = '\0';
}

static int verify_cow_queries(sqlite3 *db, const char *phase, int check_eviction) {
    int ok = 1;
    sqlite3_stmt *st = NULL;
    OTable act; memset(&act, 0, sizeof(act));

    CHECK(exec_sql_db(db, "PRAGMA cache_size = 16;") == SQLITE_OK, "set small cache_size=16");
    CHECK(exec_sql_db(db, "PRAGMA shrink_memory;") == SQLITE_OK, "evict cache before scans");

    /* 1. Full IPK ASC scan */
    {
        CHECK(sqlite3_prepare_v2(db, "SELECT id, k, pad FROM cow_a ORDER BY id ASC;", -1, &st, NULL) == SQLITE_OK,
              "cow ASC prep");
        int64_t cnt = 0;
        int rc;
        while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
            cnt++;
            int64_t id = sqlite3_column_int64(st, 0);
            int64_t k  = sqlite3_column_int64(st, 1);
            const char *pad = (const char *)sqlite3_column_text(st, 2);
            char epad[200]; make_cow_pad(id, epad, sizeof(epad));
            CHECKF(id == cnt && k == 4001 - id && pad && strcmp(pad, epad) == 0,
                   "%s cow ASC mismatch at row %" PRId64, phase, cnt);
        }
        CHECKF(rc == SQLITE_DONE && cnt == 4000, "%s cow ASC count=%" PRId64, phase, cnt);
        int fs = sqlite3_stmt_status(st, SQLITE_STMTSTATUS_FULLSCAN_STEP, 0);
        int pk = sqlite3_stmt_status(st, SQLITE_STMTSTATUS_STREAM_PEAK, 0);
        sqlite3_finalize(st); st = NULL;
        CHECKF(fs == 4000, "%s cow ASC step=%d != 4000", phase, fs);
        CHECKF(pk <= 64, "%s cow ASC peak=%d > 64", phase, pk);
    }

    /* 2. Full IPK DESC scan */
    {
        CHECK(sqlite3_prepare_v2(db, "SELECT id, k FROM cow_a ORDER BY id DESC;", -1, &st, NULL) == SQLITE_OK,
              "cow DESC prep");
        int64_t cnt = 0;
        int rc;
        while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
            int64_t exp_id = 4000 - cnt;
            cnt++;
            CHECKF(sqlite3_column_int64(st, 0) == exp_id &&
                   sqlite3_column_int64(st, 1) == 4001 - exp_id,
                   "%s cow DESC mismatch at row %" PRId64, phase, cnt);
        }
        CHECKF(rc == SQLITE_DONE && cnt == 4000, "%s cow DESC count=%" PRId64, phase, cnt);
        int fs = sqlite3_stmt_status(st, SQLITE_STMTSTATUS_FULLSCAN_STEP, 0);
        int pk = sqlite3_stmt_status(st, SQLITE_STMTSTATUS_STREAM_PEAK, 0);
        sqlite3_finalize(st); st = NULL;
        CHECKF(fs == 4000 && pk <= 64, "%s cow DESC step=%d peak=%d", phase, fs, pk);
    }

    /* 3. Non-covering secondary index scan with OFFSET+LIMIT */
    {
        StmtMetrics m;
        CHECK(run_query_capture(db,
            "SELECT id, k, pad FROM cow_a ORDER BY k ASC LIMIT 10 OFFSET 1500;",
            &act, &m) == SQLITE_DONE, "cow idx ASC done");
        CHECKF(act.nrows == 10, "%s cow idx ASC nrows=%zu", phase, act.nrows);
        for (size_t r = 0; r < 10; r++) {
            int64_t ek = 1501 + (int64_t)r;
            int64_t eid = 4001 - ek;
            char epad[200]; make_cow_pad(eid, epad, sizeof(epad));
            CHECKF(act.rows[r].cols[0].i == eid && act.rows[r].cols[1].i == ek &&
                   act.rows[r].cols[2].type == SQLITE_TEXT &&
                   strcmp((const char *)act.rows[r].cols[2].s, epad) == 0,
                   "%s cow idx ASC row %zu mismatch", phase, r);
        }
        CHECKF(m.fullscan_step >= 10 && m.fullscan_step <= 32,
               "%s cow idx ASC step=%d not in [10, 32]", phase, m.fullscan_step);
        otable_free(&act);
    }

    /* 4. Covering secondary index DESC scan with OFFSET+LIMIT */
    {
        StmtMetrics m;
        CHECK(run_query_capture(db,
            "SELECT id, k FROM cow_a ORDER BY k DESC LIMIT 10 OFFSET 1500;",
            &act, &m) == SQLITE_DONE, "cow idx DESC done");
        CHECKF(act.nrows == 10, "%s cow idx DESC nrows=%zu", phase, act.nrows);
        for (size_t r = 0; r < 10; r++) {
            int64_t ek = 2500 - (int64_t)r;
            int64_t eid = 4001 - ek;
            CHECKF(act.rows[r].cols[0].i == eid && act.rows[r].cols[1].i == ek,
                   "%s cow idx DESC row %zu mismatch", phase, r);
        }
        CHECKF(m.fullscan_step >= 10 && m.fullscan_step <= 32,
               "%s cow idx DESC step=%d not in [10, 32]", phase, m.fullscan_step);
        otable_free(&act);
    }

    /* 5. Streaming Join with LIMIT across multi-page CoW tables */
    {
        StmtMetrics m;
        CHECK(run_query_capture(db,
            "SELECT b.id, a.id, a.k, a.pad, b.info "
            "FROM cow_b b JOIN cow_a a ON b.a_k = a.k LIMIT 15;",
            &act, &m) == SQLITE_DONE, "cow join LIMIT 15 done");
        CHECKF(act.nrows == 15, "%s cow join nrows=%zu", phase, act.nrows);
        for (size_t r = 0; r < 15; r++) {
            int64_t bid = act.rows[r].cols[0].i;
            int64_t aid = act.rows[r].cols[1].i;
            int64_t ak  = act.rows[r].cols[2].i;
            char epad[200]; make_cow_pad(aid, epad, sizeof(epad));
            CHECKF(bid >= 1 && bid <= 1000 && ak == bid * 4 && aid == 4001 - ak &&
                   act.rows[r].cols[3].type == SQLITE_TEXT &&
                   strcmp((const char *)act.rows[r].cols[3].s, epad) == 0,
                   "%s cow join row %zu mismatch", phase, r);
        }
        CHECKF(m.fullscan_step >= 15 && m.fullscan_step <= 128 && m.stream_peak <= 64,
               "%s cow join metrics step=%d (exp [15,128]) peak=%d (exp <=64)",
               phase, m.fullscan_step, m.stream_peak);
        otable_free(&act);
    }

    /* 6. Streaming UNION ALL with LIMIT across multi-page CoW tables */
    {
        StmtMetrics m;
        CHECK(run_query_capture(db,
            "SELECT id, k FROM cow_a WHERE id <= 4 UNION ALL SELECT id, a_k FROM cow_b LIMIT 10;",
            &act, &m) == SQLITE_DONE, "cow UNION ALL done");
        CHECKF(act.nrows == 10, "%s cow UNION ALL nrows=%zu", phase, act.nrows);
        for (size_t r = 0; r < 4; r++) {
            int64_t id = (int64_t)(r + 1);
            CHECKF(act.rows[r].cols[0].i == id && act.rows[r].cols[1].i == 4001 - id,
                   "%s cow UNION ALL branch 1 row %zu mismatch", phase, r);
        }
        for (size_t r = 4; r < 10; r++) {
            int64_t bid = (int64_t)(r - 3);
            CHECKF(act.rows[r].cols[0].i == bid && act.rows[r].cols[1].i == bid * 4,
                   "%s cow UNION ALL branch 2 row %zu mismatch", phase, r);
        }
        CHECKF(m.fullscan_step >= 10 && m.fullscan_step <= 32,
               "%s cow UNION ALL step=%d not in [10, 32]", phase, m.fullscan_step);
        otable_free(&act);
    }

    /* 7. Verify actual page-cache misses & evictions happened */
    if (check_eviction) {
        CHECK(sqlite3_prepare_v2(db, "PRAGMA page_cache_stats;", -1, &st, NULL) == SQLITE_OK,
              "prep page_cache_stats");
        CHECK(sqlite3_step(st) == SQLITE_ROW, "step page_cache_stats");
        int64_t hits   = sqlite3_column_int64(st, 0);
        int64_t misses = sqlite3_column_int64(st, 1);
        int64_t evict  = sqlite3_column_int64(st, 2);
        int64_t cap    = sqlite3_column_int64(st, 4);
        sqlite3_finalize(st); st = NULL;
        CHECKF(misses > 0 && evict > 0,
               "%s expected real CoW page-cache eviction (misses=%" PRId64 ", evict=%" PRId64 ", cap=%" PRId64 ")",
               phase, misses, evict, cap);
        printf("    [PASS] 6 (%s): CoW multi-page ASC/DESC/idx/join/UNION ALL (hits=%" PRId64
               ", misses=%" PRId64 ", evictions=%" PRId64 ", cap=%" PRId64 ")\n",
               phase, hits, misses, evict, cap);
    }

cleanup:
    otable_free(&act);
    if (st) sqlite3_finalize(st);
    return ok;
}

static int suite_6_ondisk_cow_eviction(void) {
    int ok = 1;
    char path[256];
    snprintf(path, sizeof(path), "/tmp/test_volcano_cow_%ld.db", (long)getpid());
    unlink_db_files(path);

    sqlite3 *db = NULL;
    sqlite3_stmt *st = NULL;

    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "open on-disk CoW db");
    char jmode[64];
    CHECK(query_text_db(db, "PRAGMA journal_mode;", jmode, sizeof(jmode)) == SQLITE_OK &&
          strcmp(jmode, "mvcc-cow") == 0, "journal_mode == mvcc-cow");

    CHECK(exec_sql_db(db,
        "CREATE TABLE cow_a (id INTEGER PRIMARY KEY, k INT, pad TEXT);"
        "CREATE INDEX idx_cowa_k ON cow_a(k);"
        "CREATE TABLE cow_b (id INTEGER PRIMARY KEY, a_k INT, info TEXT);"
        "CREATE INDEX idx_cowb_ak ON cow_b(a_k);") == SQLITE_OK, "create cow tables");

    CHECK(exec_sql_db(db, "BEGIN;") == SQLITE_OK, "begin seed cow");
    CHECK(sqlite3_prepare_v2(db, "INSERT INTO cow_a VALUES (?1, ?2, ?3);", -1, &st, NULL) == SQLITE_OK,
          "prep cow_a");
    for (int64_t id = 1; id <= 4000; id++) {
        char pad[200]; make_cow_pad(id, pad, sizeof(pad));
        sqlite3_bind_int64(st, 1, id);
        sqlite3_bind_int64(st, 2, 4001 - id);
        sqlite3_bind_text(st, 3, pad, -1, SQLITE_TRANSIENT);
        CHECK(sqlite3_step(st) == SQLITE_DONE, "ins cow_a");
        sqlite3_reset(st);
    }
    sqlite3_finalize(st); st = NULL;

    CHECK(sqlite3_prepare_v2(db, "INSERT INTO cow_b VALUES (?1, ?2, ?3);", -1, &st, NULL) == SQLITE_OK,
          "prep cow_b");
    for (int64_t id = 1; id <= 1000; id++) {
        char info[200]; make_cow_pad(id + 10000, info, sizeof(info));
        sqlite3_bind_int64(st, 1, id);
        sqlite3_bind_int64(st, 2, id * 4);
        sqlite3_bind_text(st, 3, info, -1, SQLITE_TRANSIENT);
        CHECK(sqlite3_step(st) == SQLITE_DONE, "ins cow_b");
        sqlite3_reset(st);
    }
    sqlite3_finalize(st); st = NULL;
    CHECK(exec_sql_db(db, "COMMIT;") == SQLITE_OK, "commit cow seed");

    if (!verify_cow_queries(db, "live-evict", 1)) ok = 0;

    sqlite3_close(db); db = NULL;

    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "cold reopen on-disk CoW db");
    if (!verify_cow_queries(db, "cold-reopen", 1)) ok = 0;

cleanup:
    if (st) sqlite3_finalize(st);
    if (db) sqlite3_close(db);
    unlink_db_files(path);
    return ok;
}

/* =========================================================================
 * Suite 7: sqlite3_interrupt & Cooperative db_worker / DB_YIELD
 * ========================================================================= */

typedef struct {
    sqlite3 *db;
    _Atomic int *stepped;
    int threshold;
} InterruptWorkerArg;

static void *interrupt_worker_fn(void *arg) {
    InterruptWorkerArg *a = (InterruptWorkerArg *)arg;
    while (atomic_load_explicit(a->stepped, memory_order_acquire) < a->threshold) {
        sleep_ms(1);
    }
    sqlite3_interrupt(a->db);
    return NULL;
}

static int s7a_interrupt(void) {
    int ok = 1;
    sqlite3 *db = NULL;
    sqlite3_stmt *st = NULL;

    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK, "7A open :memory:");
    CHECK(exec_sql_db(db,
        "CREATE TABLE ij_b (id INTEGER PRIMARY KEY, v INT);"
        "CREATE TABLE ij_a (id INTEGER PRIMARY KEY, bid INT, v INT);"
        "CREATE TABLE if_t (id INTEGER PRIMARY KEY, tag TEXT, v INT);") == SQLITE_OK, "7A schema");

    CHECK(exec_sql_db(db, "BEGIN;") == SQLITE_OK, "7A seed begin");
    CHECK(sqlite3_prepare_v2(db, "INSERT INTO ij_b VALUES (?1, ?2);", -1, &st, NULL) == SQLITE_OK, "prep ij_b");
    for (int i = 1; i <= 1000; i++) {
        sqlite3_bind_int(st, 1, i); sqlite3_bind_int(st, 2, i * 3);
        CHECK(sqlite3_step(st) == SQLITE_DONE, "ins ij_b");
        sqlite3_reset(st);
    }
    sqlite3_finalize(st); st = NULL;

    CHECK(sqlite3_prepare_v2(db, "INSERT INTO ij_a VALUES (?1, ?2, ?3);", -1, &st, NULL) == SQLITE_OK, "prep ij_a");
    for (int i = 1; i <= 20000; i++) {
        sqlite3_bind_int(st, 1, i); sqlite3_bind_int(st, 2, ((i - 1) % 1000) + 1); sqlite3_bind_int(st, 3, i);
        CHECK(sqlite3_step(st) == SQLITE_DONE, "ins ij_a");
        sqlite3_reset(st);
    }
    sqlite3_finalize(st); st = NULL;

    CHECK(sqlite3_prepare_v2(db, "INSERT INTO if_t VALUES (?1, ?2, ?3);", -1, &st, NULL) == SQLITE_OK, "prep if_t");
    for (int i = 1; i <= 30000; i++) {
        sqlite3_bind_int(st, 1, i);
        sqlite3_bind_text(st, 2, (i % 10 == 0) ? "match" : "skip", -1, SQLITE_STATIC);
        sqlite3_bind_int(st, 3, i);
        CHECK(sqlite3_step(st) == SQLITE_DONE, "ins if_t");
        sqlite3_reset(st);
    }
    sqlite3_finalize(st); st = NULL;
    CHECK(exec_sql_db(db, "COMMIT;") == SQLITE_OK, "7A seed commit");

    /* 7A-1: Interrupt streaming join */
    _Atomic int stepped = 0;
    InterruptWorkerArg ia = { db, &stepped, 100 };
    pthread_t th;
    CHECK(pthread_create(&th, NULL, interrupt_worker_fn, &ia) == 0, "7A spawn join interrupter");

    CHECK(sqlite3_prepare_v2(db,
        "SELECT a.id, b.v FROM ij_a a JOIN ij_b b ON a.bid = b.id;", -1, &st, NULL) == SQLITE_OK,
        "7A prep join");
    int rc = SQLITE_OK, rows_j = 0;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        rows_j++;
        atomic_store_explicit(&stepped, rows_j, memory_order_release);
        if (rows_j >= 100 && (rows_j % 16) == 0) sleep_ms(1);
    }
    pthread_join(th, NULL);
    CHECKF(rc == SQLITE_INTERRUPT, "7A join expected SQLITE_INTERRUPT, got %d", rc);
    CHECKF(rows_j >= 100 && rows_j < 20000, "7A join aborted early at row %d/20000", rows_j);
    sqlite3_finalize(st); st = NULL;
    CHECK(sqlite3_is_interrupted(db) == 0, "7A join interrupt flag cleared after finalize");
    int64_t check_cnt = 0;
    CHECK(query_i64_db(db, "SELECT COUNT(*) FROM ij_a;", &check_cnt) == SQLITE_OK && check_cnt == 20000,
          "7A subsequent query succeeds after join interrupt");

    /* 7A-2: Interrupt filtered scan */
    atomic_store(&stepped, 0);
    ia.threshold = 50;
    CHECK(pthread_create(&th, NULL, interrupt_worker_fn, &ia) == 0, "7A spawn filter interrupter");

    CHECK(sqlite3_prepare_v2(db, "SELECT id, v FROM if_t WHERE tag = 'match';", -1, &st, NULL) == SQLITE_OK,
          "7A prep filtered scan");
    int rows_f = 0;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        rows_f++;
        atomic_store_explicit(&stepped, rows_f, memory_order_release);
        if (rows_f >= 50 && (rows_f % 8) == 0) sleep_ms(1);
    }
    pthread_join(th, NULL);
    CHECKF(rc == SQLITE_INTERRUPT, "7A filter expected SQLITE_INTERRUPT, got %d", rc);
    CHECKF(rows_f >= 50 && rows_f < 3000, "7A filter aborted early at row %d/3000", rows_f);
    sqlite3_finalize(st); st = NULL;
    CHECK(sqlite3_is_interrupted(db) == 0, "7A filter interrupt flag cleared after finalize");
    CHECK(query_i64_db(db, "SELECT COUNT(*) FROM if_t WHERE tag = 'match';", &check_cnt) == SQLITE_OK &&
          check_cnt == 3000, "7A subsequent query succeeds after filter interrupt");
    printf("    [PASS] 7A: sqlite3_interrupt (join stopped at %d/20000, filter stopped at %d/3000, clean recovery)\n",
           rows_j, rows_f);
cleanup:
    if (st) sqlite3_finalize(st);
    if (db) sqlite3_close(db);
    return ok;
}

static int s7b_yield_mid_filter(void) {
    int ok = 1;
    db_engine *eng = NULL;
    db_worker *w = NULL;
    db_conn *c1 = NULL, *c2 = NULL;
    db_stmt *s1 = NULL, *s2 = NULL;
    int tx1 = 0, tx2 = 0;

    CHECK(db_engine_open(":memory:",
        SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_MEMORY, &eng) == DB_OK, "7B engine");
    w = db_worker_create(32);
    CHECK(w != NULL, "7B db_worker_create(32)");
    CHECK(db_conn_open(eng, w, &c1) == DB_OK, "7B open c1");
    CHECK(db_conn_open(eng, w, &c2) == DB_OK, "7B open c2");

    CHECK(exec_sql_conn(c1,
        "CREATE TABLE haystack (id INTEGER PRIMARY KEY, tag TEXT, payload INT);"
        "CREATE TABLE fast (id INTEGER PRIMARY KEY, v INT);") == DB_OK, "7B schema");

    CHECK(db_begin(c1, DB_READ_WRITE) == DB_OK, "7B seed begin");
    CHECK(db_prepare(c1, "INSERT INTO haystack VALUES (?, ?, ?)", -1, &s1, NULL) == DB_OK, "7B prep hay");
    for (int i = 1; i <= 10000; i++) {
        db_bind_int64(s1, 1, i);
        if (i == 9500) {
            db_bind_text(s1, 2, "needle", 6);
            db_bind_int64(s1, 3, 950000);
        } else {
            db_bind_text(s1, 2, "hay", 3);
            db_bind_int64(s1, 3, i);
        }
        CHECK(db_step_blocking(s1) == DB_DONE, "7B ins hay");
        db_reset(s1);
    }
    db_finalize(s1); s1 = NULL;

    CHECK(db_prepare(c1, "INSERT INTO fast VALUES (?, ?)", -1, &s1, NULL) == DB_OK, "7B prep fast");
    for (int i = 1; i <= 50; i++) {
        db_bind_int64(s1, 1, i); db_bind_int64(s1, 2, i * 10);
        CHECK(db_step_blocking(s1) == DB_DONE, "7B ins fast");
        db_reset(s1);
    }
    db_finalize(s1); s1 = NULL;
    CHECK(db_commit(c1) == DB_OK, "7B seed commit");

    CHECK(db_begin(c1, DB_READ_ONLY) == DB_OK, "7B c1 ro begin"); tx1 = 1;
    CHECK(db_begin(c2, DB_READ_ONLY) == DB_OK, "7B c2 ro begin"); tx2 = 1;
    CHECK(db_prepare(c1, "SELECT id, payload FROM haystack WHERE tag = 'needle'", -1, &s1, NULL) == DB_OK,
          "7B prep s1 needle");
    CHECK(db_prepare(c2, "SELECT id, v FROM fast ORDER BY id", -1, &s2, NULL) == DB_OK,
          "7B prep s2 fast");

    int done1 = 0, done2 = 0;
    int c1_found = 0, c1_rows = 0;
    int64_t found_id = 0, found_payload = 0;
    uint64_t c1_yields_before_match = 0, c1_total_yields = 0;
    int c2_rows = 0, c2_done_before_c1_match = 0;
    int64_t c2_sum = 0;
    int guard = 0;

    while ((!done1 || !done2) && guard < 200000) {
        guard++;
        if (!done1) {
            for (;;) {
                int rc = db_step(s1);
                if (rc == DB_YIELD) {
                    if (!c1_found) c1_yields_before_match++;
                    c1_total_yields++;
                    break;
                } else if (rc == DB_ROW) {
                    c1_rows++;
                    found_id = db_column_int64(s1, 0);
                    found_payload = db_column_int64(s1, 1);
                    c1_found = 1;
                } else if (rc == DB_DONE) {
                    done1 = 1;
                    break;
                } else {
                    FAILF("7B s1 unexpected rc=%d (%s)", rc, db_rc_name(rc));
                }
            }
        }
        if (!done2) {
            for (;;) {
                int rc = db_step(s2);
                if (rc == DB_ROW) {
                    c2_rows++;
                    c2_sum += db_column_int64(s2, 1);
                } else if (rc == DB_YIELD) {
                    break;
                } else if (rc == DB_DONE) {
                    done2 = 1;
                    if (!c1_found) c2_done_before_c1_match = 1;
                    break;
                } else {
                    FAILF("7B s2 unexpected rc=%d (%s)", rc, db_rc_name(rc));
                }
            }
        }
        (void)db_worker_run(w, 0);
    }

    CHECKF(done1 && done2, "7B cooperative loop did not finish (done1=%d done2=%d)", done1, done2);
    CHECKF(c1_rows == 1 && found_id == 9500 && found_payload == 950000,
           "7B c1 expected exact (9500, 950000), got rows=%d (%" PRId64 ", %" PRId64 ")",
           c1_rows, found_id, found_payload);
    CHECKF(c1_yields_before_match >= 10,
           "7B c1 MUST return DB_YIELD multiple times BEFORE producing row #9500, got %" PRIu64,
           c1_yields_before_match);
    CHECKF(c2_done_before_c1_match == 1,
           "7B c2 MUST interleave and complete while c1 is still scanning non-matching rows!");
    CHECKF(c2_rows == 50 && c2_sum == 12750,
           "7B c2 expected 50 rows sum=12750, got %d sum=%" PRId64, c2_rows, c2_sum);

    db_finalize(s2); s2 = NULL;
    db_finalize(s1); s1 = NULL;
    CHECK(db_commit(c2) == DB_OK, "7B c2 commit"); tx2 = 0;
    CHECK(db_commit(c1) == DB_OK, "7B c1 commit"); tx1 = 0;
    printf("    [PASS] 7B: db_worker(32) mid-filter DB_YIELD (%" PRIu64 " yields before #9500, %" PRIu64 " total, c2 finished early)\n",
           c1_yields_before_match, c1_total_yields);
cleanup:
    if (s2) db_finalize(s2);
    if (s1) db_finalize(s1);
    if (tx2 && c2) (void)db_rollback(c2);
    if (tx1 && c1) (void)db_rollback(c1);
    if (c2) db_conn_close(c2);
    if (c1) db_conn_close(c1);
    if (w)  db_worker_destroy(w);
    if (eng) db_engine_close(eng);
    db_engine_reclaim_epoch();
    return ok;
}

static int s7c_yield_mid_join(void) {
    int ok = 1;
    db_engine *eng = NULL;
    db_worker *w = NULL;
    db_conn *c1 = NULL, *c2 = NULL;
    db_stmt *s1 = NULL, *s2 = NULL;
    int tx1 = 0, tx2 = 0;

    CHECK(db_engine_open(":memory:",
        SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_MEMORY, &eng) == DB_OK, "7C engine");
    w = db_worker_create(4);
    CHECK(w != NULL, "7C db_worker_create(4)");
    CHECK(db_conn_open(eng, w, &c1) == DB_OK, "7C open c1");
    CHECK(db_conn_open(eng, w, &c2) == DB_OK, "7C open c2");

    CHECK(exec_sql_conn(c1,
        "CREATE TABLE j_cust (id INTEGER PRIMARY KEY, mult INT);"
        "CREATE TABLE j_ord (id INTEGER PRIMARY KEY, cid INT, amt INT);") == DB_OK, "7C schema");
    CHECK(db_begin(c1, DB_READ_WRITE) == DB_OK, "7C seed begin");
    CHECK(db_prepare(c1, "INSERT INTO j_cust VALUES (?, ?)", -1, &s1, NULL) == DB_OK, "7C prep jc");
    for (int i = 1; i <= 40; i++) {
        db_bind_int64(s1, 1, i); db_bind_int64(s1, 2, (i % 5) + 1);
        CHECK(db_step_blocking(s1) == DB_DONE, "7C ins jc");
        db_reset(s1);
    }
    db_finalize(s1); s1 = NULL;

    int64_t expected_sum = 0;
    CHECK(db_prepare(c1, "INSERT INTO j_ord VALUES (?, ?, ?)", -1, &s1, NULL) == DB_OK, "7C prep jo");
    for (int i = 1; i <= 200; i++) {
        int64_t cid = ((i - 1) % 40) + 1;
        int64_t amt = (int64_t)i * 5;
        int64_t mult = (cid % 5) + 1;
        expected_sum += amt * mult;
        db_bind_int64(s1, 1, i); db_bind_int64(s1, 2, cid); db_bind_int64(s1, 3, amt);
        CHECK(db_step_blocking(s1) == DB_DONE, "7C ins jo");
        db_reset(s1);
    }
    db_finalize(s1); s1 = NULL;
    CHECK(db_commit(c1) == DB_OK, "7C seed commit");

    CHECK(db_begin(c1, DB_READ_ONLY) == DB_OK, "7C c1 ro begin"); tx1 = 1;
    CHECK(db_begin(c2, DB_READ_ONLY) == DB_OK, "7C c2 ro begin"); tx2 = 1;
    CHECK(db_prepare(c1, "SELECT o.id, o.amt * c.mult FROM j_ord o JOIN j_cust c ON o.cid = c.id",
                     -1, &s1, NULL) == DB_OK, "7C prep s1");
    CHECK(db_prepare(c2, "SELECT o.id, o.amt * c.mult FROM j_ord o JOIN j_cust c ON o.cid = c.id",
                     -1, &s2, NULL) == DB_OK, "7C prep s2");

    int done1 = 0, done2 = 0, rows1 = 0, rows2 = 0, interleaved = 0, guard = 0;
    int64_t sum1 = 0, sum2 = 0;
    uint64_t yields1 = 0, yields2 = 0;

    while ((!done1 || !done2) && guard < 100000) {
        guard++;
        if (!done1) {
            for (;;) {
                int rc = db_step(s1);
                if (rc == DB_ROW) { rows1++; sum1 += db_column_int64(s1, 1); }
                else if (rc == DB_YIELD) { yields1++; break; }
                else if (rc == DB_DONE) { done1 = 1; break; }
                else FAILF("7C s1 unexpected rc=%d (%s)", rc, db_rc_name(rc));
            }
        }
        if (!done2) {
            for (;;) {
                int rc = db_step(s2);
                if (rc == DB_ROW) {
                    rows2++;
                    if (!done1 && rows1 > 0) interleaved = 1;
                    sum2 += db_column_int64(s2, 1);
                } else if (rc == DB_YIELD) { yields2++; break; }
                else if (rc == DB_DONE) { done2 = 1; break; }
                else FAILF("7C s2 unexpected rc=%d (%s)", rc, db_rc_name(rc));
            }
        }
        (void)db_worker_run(w, 0);
    }

    CHECKF(done1 && done2, "7C joins did not finish");
    CHECKF(rows1 == 200 && rows2 == 200 && sum1 == expected_sum && sum2 == expected_sum,
           "7C join sums mismatch: (%d,%" PRId64 ") (%d,%" PRId64 ") expected (200,%" PRId64 ")",
           rows1, sum1, rows2, sum2, expected_sum);
    CHECKF(yields1 >= 5 && yields2 >= 5,
           "7C expected >= 5 DB_YIELD per join, got %" PRIu64 "/%" PRIu64, yields1, yields2);
    CHECKF(interleaved == 1, "7C streaming joins did not cooperatively interleave!");
    uint64_t wy = db_worker_yield_count(w);
    CHECKF(wy >= 10, "7C worker yield count expected >= 10, got %" PRIu64, wy);

    db_finalize(s2); s2 = NULL;
    db_finalize(s1); s1 = NULL;
    CHECK(db_commit(c2) == DB_OK, "7C c2 commit"); tx2 = 0;
    CHECK(db_commit(c1) == DB_OK, "7C c1 commit"); tx1 = 0;
    printf("    [PASS] 7C: db_worker(4) mid-join DB_YIELD (yields=%" PRIu64 "/%" PRIu64
           ", interleaved=1, sum=%" PRId64 ")\n", yields1, yields2, sum1);
cleanup:
    if (s2) db_finalize(s2);
    if (s1) db_finalize(s1);
    if (tx2 && c2) (void)db_rollback(c2);
    if (tx1 && c1) (void)db_rollback(c1);
    if (c2) db_conn_close(c2);
    if (c1) db_conn_close(c1);
    if (w)  db_worker_destroy(w);
    if (eng) db_engine_close(eng);
    db_engine_reclaim_epoch();
    return ok;
}

static int suite_7_interrupt_and_yield(void) {
    int ok = 1;
    if (!s7a_interrupt()) ok = 0;
    if (!s7b_yield_mid_filter()) ok = 0;
    if (!s7c_yield_mid_join()) ok = 0;
    return ok;
}

/* =========================================================================
 * Suite 8: Self-Contained C Oracle Differential Parity & Statement Reuse
 * ========================================================================= */

static int s8a_mixed_types(sqlite3 *db, const OTable *mix_oracle) {
    int ok = 1;
    OTable work, exp, act;
    memset(&work, 0, sizeof(work)); memset(&exp, 0, sizeof(exp)); memset(&act, 0, sizeof(act));
    const char *mnames[4] = { "id", "k", "grp", "payload" };
    const int p4[4] = { 0, 1, 2, 3 };

    otable_clone_fresh(mix_oracle, &work);
    OOrderSpec sp_asc[2] = { { 1, 0, 0 }, { 0, 0, 0 } };
    otable_sort_stable(&work, sp_asc, 2);
    otable_slice_project(&work, 70, 30, p4, 4, mnames, &exp);

    StmtMetrics m1;
    CHECK(run_query_capture(db,
        "SELECT id, k, grp, payload FROM diff_mix NOT INDEXED ORDER BY k ASC, id ASC LIMIT 30 OFFSET 70;",
        &act, &m1) == SQLITE_DONE, "8A-1 mixed TopK ASC done");
    CHECK(otable_compare(&act, &exp, true, "8A-1 mixed-type TopK ASC"), "8A-1 exact");
    otable_free(&act); otable_free(&exp);

    OOrderSpec sp_desc[2] = { { 1, 1, 2 }, { 0, 0, 0 } };
    otable_sort_stable(&work, sp_desc, 2);
    otable_slice_project(&work, 150, 35, p4, 4, mnames, &exp);

    StmtMetrics m2;
    CHECK(run_query_capture(db,
        "SELECT id, k, grp, payload FROM diff_mix NOT INDEXED ORDER BY k DESC NULLS LAST, id ASC LIMIT 35 OFFSET 150;",
        &act, &m2) == SQLITE_DONE, "8A-2 mixed TopK DESC done");
    CHECK(otable_compare(&act, &exp, true, "8A-2 mixed-type TopK DESC"), "8A-2 exact");
    otable_free(&act); otable_free(&exp);

    OOrderSpec sp_idx[2] = { { 1, 0, 0 }, { 0, 0, 0 } };
    otable_sort_stable(&work, sp_idx, 2);
    const int p2[2] = { 0, 1 };
    const char *p2n[2] = { "id", "k" };
    otable_slice_project(&work, 0, 400, p2, 2, p2n, &exp);

    StmtMetrics m3;
    CHECK(run_query_capture(db, "SELECT id, k FROM diff_mix ORDER BY k ASC, id ASC;", &act, &m3) == SQLITE_DONE,
          "8A-3 idx mixed scan done");
    CHECK(otable_compare(&act, &exp, true, "8A-3 mixed-type index scan full 400 rows"), "8A-3 exact");
    printf("    [PASS] 8A: Mixed-type differential parity (NULL < INT/REAL < TEXT < BLOB + embedded-NUL BLOBs)\n");
cleanup:
    otable_free(&work);
    otable_free(&exp);
    otable_free(&act);
    return ok;
}

static int s8b_mixed_left_join(sqlite3 *db, const OTable *mix_oracle) {
    int ok = 1;
    OTable exp, act;
    memset(&exp, 0, sizeof(exp)); memset(&act, 0, sizeof(act));
    const char *jnames[4] = { "mid", "k", "grp", "gname" };
    otable_init(&exp, 4, jnames);
    for (size_t r = 0; r < 40; r++) {
        int64_t id = mix_oracle->rows[r].cols[0].i;
        int64_t grp = mix_oracle->rows[r].cols[2].i;
        char gn[16]; snprintf(gn, sizeof(gn), "G%02" PRId64, grp);
        OVal row[4] = {
            oval_int(id),
            oval_clone(&mix_oracle->rows[r].cols[1]),
            oval_int(grp),
            (grp <= 10) ? oval_text(gn) : oval_null()
        };
        otable_push_take(&exp, row);
    }
    StmtMetrics m;
    CHECK(run_query_capture(db,
        "SELECT m.id AS mid, m.k, m.grp, g.gname "
        "FROM diff_mix m LEFT JOIN diff_grp g ON m.grp = g.id "
        "ORDER BY m.id LIMIT 40;", &act, &m) == SQLITE_DONE, "8B LEFT JOIN done");
    CHECK(otable_compare(&act, &exp, true, "8B mixed-type LEFT JOIN 40 rows"), "8B exact");
    printf("    [PASS] 8B: Mixed-type LEFT JOIN cell-by-cell oracle parity (40 rows, NULLs & types exact)\n");
cleanup:
    otable_free(&exp);
    otable_free(&act);
    return ok;
}

static int s8c_edge_cases(sqlite3 *db, const OTable *mix_oracle) {
    int ok = 1;
    OTable exp, act;
    memset(&exp, 0, sizeof(exp)); memset(&act, 0, sizeof(act));
    StmtMetrics m;
    const char *c2[2] = { "id", "k" };
    otable_init(&exp, 2, c2);

    CHECK(run_query_capture(db, "SELECT id, k FROM diff_mix LIMIT 0;", &act, &m) == SQLITE_DONE, "8C LIMIT 0 scan");
    CHECK(otable_compare(&act, &exp, true, "8C scan LIMIT 0"), "8C scan LIMIT 0 exact");
    otable_free(&act);

    CHECK(run_query_capture(db,
        "SELECT m.id, m.k FROM diff_mix m JOIN diff_grp g ON m.grp = g.id LIMIT 0;", &act, &m) == SQLITE_DONE,
        "8C join LIMIT 0");
    CHECK(otable_compare(&act, &exp, true, "8C join LIMIT 0"), "8C join LIMIT 0 exact");
    otable_free(&act);

    CHECK(run_query_capture(db,
        "SELECT id, k FROM diff_mix UNION ALL SELECT id, k FROM diff_empty LIMIT 0;", &act, &m) == SQLITE_DONE,
        "8C UNION ALL LIMIT 0");
    CHECK(otable_compare(&act, &exp, true, "8C UNION ALL LIMIT 0"), "8C UNION ALL LIMIT 0 exact");
    otable_free(&act);

    CHECK(run_query_capture(db,
        "SELECT id, k FROM diff_mix NOT INDEXED ORDER BY k DESC LIMIT 0;", &act, &m) == SQLITE_DONE,
        "8C TopK LIMIT 0");
    CHECK(otable_compare(&act, &exp, true, "8C TopK LIMIT 0"), "8C TopK LIMIT 0 exact");
    otable_free(&act);

    CHECK(run_query_capture(db,
        "SELECT id, k FROM diff_mix NOT INDEXED ORDER BY k ASC LIMIT 10 OFFSET 500;", &act, &m) == SQLITE_DONE,
        "8C OFFSET > N");
    CHECK(otable_compare(&act, &exp, true, "8C TopK OFFSET > N"), "8C TopK OFFSET > N exact");
    otable_free(&act);

    CHECK(run_query_capture(db, "SELECT id, k FROM diff_empty;", &act, &m) == SQLITE_DONE, "8C empty scan");
    CHECK(otable_compare(&act, &exp, true, "8C empty scan"), "8C empty scan exact");
    otable_free(&act);

    CHECK(run_query_capture(db,
        "SELECT e.id, e.k FROM diff_empty e LEFT JOIN diff_grp g ON e.grp = g.id;", &act, &m) == SQLITE_DONE,
        "8C empty LEFT JOIN");
    CHECK(otable_compare(&act, &exp, true, "8C empty LEFT JOIN"), "8C empty LEFT JOIN exact");
    otable_free(&act);

    CHECK(run_query_capture(db,
        "SELECT id, k FROM diff_empty UNION ALL SELECT id, k FROM diff_empty;", &act, &m) == SQLITE_DONE,
        "8C empty UNION ALL");
    CHECK(otable_compare(&act, &exp, true, "8C empty UNION ALL"), "8C empty UNION ALL exact");
    otable_free(&act); otable_free(&exp);

    const char *un2[2] = { "eid", "ek" };
    otable_init(&exp, 2, un2);
    for (size_t r = 0; r < 3; r++) {
        OVal row[2] = { oval_clone(&mix_oracle->rows[r].cols[0]), oval_clone(&mix_oracle->rows[r].cols[1]) };
        otable_push_take(&exp, row);
    }
    CHECK(run_query_capture(db,
        "SELECT id AS eid, k AS ek FROM diff_empty UNION ALL SELECT id, k FROM diff_mix LIMIT 3;",
        &act, &m) == SQLITE_DONE, "8C empty+nonempty UNION ALL");
    CHECK(otable_compare(&act, &exp, true, "8C empty+nonempty UNION ALL"), "8C empty+nonempty exact");
    otable_free(&act); otable_free(&exp);

    const char *ln2[2] = { "id", "ek" };
    otable_init(&exp, 2, ln2);
    for (int i = 1; i <= 5; i++) { OVal r[2] = { oval_int(i), oval_null() }; otable_push_take(&exp, r); }
    CHECK(run_query_capture(db,
        "SELECT m.id, e.k AS ek FROM diff_mix m LEFT JOIN diff_empty e ON m.id = e.id ORDER BY m.id LIMIT 5;",
        &act, &m) == SQLITE_DONE, "8C nonempty LEFT JOIN empty");
    CHECK(otable_compare(&act, &exp, true, "8C nonempty LEFT JOIN empty"), "8C all-NULL LEFT JOIN exact");
    otable_free(&act); otable_free(&exp);

    const char *in1[1] = { "id" };
    otable_init(&exp, 1, in1);
    OVal r_in0[1] = { oval_int(2) };
    OVal r_in1[1] = { oval_int(5) };
    otable_push_take(&exp, r_in0); otable_push_take(&exp, r_in1);
    CHECK(run_query_capture(db,
        "SELECT id FROM diff_mix WHERE id IN (5, NULL, 2, 2, 99999) ORDER BY id LIMIT 3;",
        &act, &m) == SQLITE_DONE, "8C IN with NULL/dups");
    CHECK(otable_compare(&act, &exp, true, "8C IN with NULL/dups/missing"), "8C IN parity");
    printf("    [PASS] 8C: Boundary edge cases (LIMIT 0, OFFSET>N, empty tables, IN w/ NULL/dups exact)\n");
cleanup:
    otable_free(&exp);
    otable_free(&act);
    return ok;
}

static int s8d_reset_rebind_reuse(sqlite3 *db) {
    int ok = 1;
    sqlite3_stmt *st = NULL;

    /* 1. Reusable filtered scan */
    CHECK(sqlite3_prepare_v2(db,
        "SELECT id, grp FROM diff_mix WHERE grp = ?1 ORDER BY id LIMIT ?2;", -1, &st, NULL) == SQLITE_OK,
        "8D prep reusable scan");
    for (int run = 1; run <= 3; run++) {
        int target_grp = run * 3, lim = run + 2;
        sqlite3_bind_int(st, 1, target_grp); sqlite3_bind_int(st, 2, lim);
        int got = 0, rc; int64_t prev_id = 0;
        while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
            int64_t id = sqlite3_column_int64(st, 0), g = sqlite3_column_int64(st, 1);
            CHECKF(g == target_grp && id > prev_id, "8D scan run %d mismatch", run);
            prev_id = id; got++;
        }
        CHECKF(rc == SQLITE_DONE && got == lim, "8D scan run %d got=%d exp=%d", run, got, lim);
        CHECK(sqlite3_reset(st) == SQLITE_OK, "8D scan reset");
    }
    sqlite3_finalize(st); st = NULL;

    /* 2. Reusable streaming join (with early reset mid-stream on run 2!) */
    CHECK(sqlite3_prepare_v2(db,
        "SELECT m.id, g.gname FROM diff_mix m JOIN diff_grp g ON m.grp = g.id WHERE m.id >= ?1 LIMIT ?2;",
        -1, &st, NULL) == SQLITE_OK, "8D prep reusable join");
    for (int run = 1; run <= 3; run++) {
        sqlite3_bind_int(st, 1, run * 50); sqlite3_bind_int(st, 2, 10);
        int take = (run == 2) ? 3 : 10;
        for (int i = 0; i < take; i++) {
            CHECKF(sqlite3_step(st) == SQLITE_ROW, "8D join run %d step %d", run, i);
            CHECKF(sqlite3_column_int64(st, 0) >= run * 50, "8D join run %d id", run);
        }
        if (take == 10) CHECK(sqlite3_step(st) == SQLITE_DONE, "8D join done");
        CHECK(sqlite3_reset(st) == SQLITE_OK, "8D join reset");
    }
    sqlite3_finalize(st); st = NULL;

    /* 3. Reusable UNION ALL */
    CHECK(sqlite3_prepare_v2(db,
        "SELECT id FROM diff_mix WHERE id <= ?1 UNION ALL SELECT id FROM diff_grp LIMIT ?2;",
        -1, &st, NULL) == SQLITE_OK, "8D prep reusable UNION ALL");
    for (int run = 1; run <= 3; run++) {
        sqlite3_bind_int(st, 1, run); sqlite3_bind_int(st, 2, run + 3);
        int cnt = 0, rc;
        while ((rc = sqlite3_step(st)) == SQLITE_ROW) cnt++;
        CHECKF(rc == SQLITE_DONE && cnt == run + 3, "8D UNION ALL run %d cnt=%d", run, cnt);
        CHECK(sqlite3_reset(st) == SQLITE_OK, "8D UNION ALL reset");
    }
    sqlite3_finalize(st); st = NULL;

    /* 4. Reusable TopK */
    CHECK(sqlite3_prepare_v2(db,
        "SELECT id, grp FROM diff_mix NOT INDEXED WHERE id >= ?1 ORDER BY grp DESC, id ASC LIMIT ?2;",
        -1, &st, NULL) == SQLITE_OK, "8D prep reusable TopK");
    for (int run = 1; run <= 3; run++) {
        sqlite3_bind_int(st, 1, run * 100); sqlite3_bind_int(st, 2, 5);
        int cnt = 0, rc; int64_t prev_grp = 999999;
        while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
            int64_t id = sqlite3_column_int64(st, 0), g = sqlite3_column_int64(st, 1);
            CHECKF(id >= run * 100 && g <= prev_grp, "8D TopK run %d order mismatch", run);
            prev_grp = g; cnt++;
        }
        CHECKF(rc == SQLITE_DONE && cnt == 5, "8D TopK run %d cnt=%d", run, cnt);
        CHECK(sqlite3_reset(st) == SQLITE_OK, "8D TopK reset");
    }
    sqlite3_finalize(st); st = NULL;
    printf("    [PASS] 8D: sqlite3_reset + re-bind + early-reset reuse (Scan/Join/UNION ALL/TopK, 0 leaks)\n");
cleanup:
    if (st) sqlite3_finalize(st);
    return ok;
}

static int suite_8_oracle_differential_parity(void) {
    int ok = 1;
    sqlite3 *db = NULL;
    sqlite3_stmt *st = NULL;
    OTable mix_oracle; memset(&mix_oracle, 0, sizeof(mix_oracle));

    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK, "open :memory:");
    CHECK(exec_sql_db(db,
        "CREATE TABLE diff_mix (id INTEGER PRIMARY KEY, k BLOB, grp INT, payload BLOB);"
        "CREATE INDEX idx_diff_k ON diff_mix(k);"
        "CREATE TABLE diff_grp (id INTEGER PRIMARY KEY, gname TEXT);"
        "CREATE TABLE diff_empty (id INTEGER PRIMARY KEY, k BLOB, grp INT, payload BLOB);") == SQLITE_OK,
        "create diff tables");

    CHECK(exec_sql_db(db, "BEGIN;") == SQLITE_OK, "begin seed s8");
    CHECK(sqlite3_prepare_v2(db, "INSERT INTO diff_grp VALUES (?1, ?2);", -1, &st, NULL) == SQLITE_OK, "prep diff_grp");
    for (int g = 1; g <= 10; g++) {
        char gn[16]; snprintf(gn, sizeof(gn), "G%02d", g);
        sqlite3_bind_int(st, 1, g); sqlite3_bind_text(st, 2, gn, -1, SQLITE_TRANSIENT);
        CHECK(sqlite3_step(st) == SQLITE_DONE, "ins diff_grp");
        sqlite3_reset(st);
    }
    sqlite3_finalize(st); st = NULL;

    const char *mnames[4] = { "id", "k", "grp", "payload" };
    otable_init(&mix_oracle, 4, mnames);

    CHECK(sqlite3_prepare_v2(db, "INSERT INTO diff_mix VALUES (?1, ?2, ?3, ?4);", -1, &st, NULL) == SQLITE_OK,
          "prep diff_mix");
    for (int i = 1; i <= 400; i++) {
        int grp = (i % 12) + 1;
        uint8_t pblob[5] = { (uint8_t)(i & 0xFF), 0x00, (uint8_t)((i >> 8) & 0xFF), 0x5A, (uint8_t)(i % 7) };
        OVal kv;
        sqlite3_bind_int(st, 1, i);
        switch (i % 5) {
            case 0:
                sqlite3_bind_null(st, 2);
                kv = oval_null();
                break;
            case 1: {
                int64_t iv = ((i * 37) % 80) - 40;
                sqlite3_bind_int64(st, 2, iv);
                kv = oval_int(iv);
                break;
            }
            case 2: {
                double fv = (double)(((i * 19) % 40) - 20) + 0.5;
                sqlite3_bind_double(st, 2, fv);
                kv = oval_float(fv);
                break;
            }
            case 3: {
                char tb[24]; snprintf(tb, sizeof(tb), "txt_%02d", (i * 13) % 30);
                sqlite3_bind_text(st, 2, tb, -1, SQLITE_TRANSIENT);
                kv = oval_text(tb);
                break;
            }
            default: {
                uint8_t kb[3] = { (uint8_t)((i * 7) % 20), 0x00, (uint8_t)(i % 11) };
                sqlite3_bind_blob(st, 2, kb, 3, SQLITE_TRANSIENT);
                kv = oval_blob(kb, 3);
                break;
            }
        }
        sqlite3_bind_int(st, 3, grp);
        sqlite3_bind_blob(st, 4, pblob, 5, SQLITE_TRANSIENT);
        CHECK(sqlite3_step(st) == SQLITE_DONE, "ins diff_mix");
        sqlite3_reset(st);

        OVal orow[4] = { oval_int(i), kv, oval_int(grp), oval_blob(pblob, 5) };
        otable_push_take(&mix_oracle, orow);
    }
    sqlite3_finalize(st); st = NULL;
    CHECK(exec_sql_db(db, "COMMIT;") == SQLITE_OK, "commit seed s8");

    if (!s8a_mixed_types(db, &mix_oracle)) ok = 0;
    if (!s8b_mixed_left_join(db, &mix_oracle)) ok = 0;
    if (!s8c_edge_cases(db, &mix_oracle)) ok = 0;
    if (!s8d_reset_rebind_reuse(db)) ok = 0;

cleanup:
    otable_free(&mix_oracle);
    if (st) sqlite3_finalize(st);
    if (db) sqlite3_close(db);
    return ok;
}

/* =========================================================================
 * Suite 9: Filtered Ordered Scans, Outer-Order Joins & Streaming DISTINCT
 * ========================================================================= */

static int64_t s9_big_grp(int64_t id) {
    return (id - 1) % 10; /* 0..9: 5,000 rows per group in 50k table */
}

static int s9_big_is_hit(int64_t id) {
    if (id == 10 || id == 20 || id == 30 || id == 40 || id == 50) return 1;
    if (id >= 1000 && id <= 40000 && (id % 1000) == 0) return 1;
    if (id == 49955 || id == 49965 || id == 49975 || id == 49985 || id == 49995) return 1;
    return 0;
}

static int s9_big_is_tail(int64_t id) {
    return (id == 49950 || id == 49960 || id == 49970 || id == 49980 || id == 49990);
}

static int s9_big_is_hit_g7(int64_t id) {
    /* All have (id - 1) % 10 == 7 -> grp == 7 */
    return (id == 49918 || id == 49938 || id == 49958 || id == 49978 || id == 49998);
}

static void s9_big_tag(int64_t id, char *buf, size_t cap) {
    if (s9_big_is_hit(id)) {
        snprintf(buf, cap, "hit");
    } else if (s9_big_is_tail(id)) {
        snprintf(buf, cap, "tail");
    } else if (s9_big_is_hit_g7(id)) {
        snprintf(buf, cap, "hit_g7");
    } else {
        /* 47 base tags + hit + tail + hit_g7 = 50 distinct tags across 50k rows */
        snprintf(buf, cap, "t_%02d", (int)((id - 1) % 47));
    }
}

static int s9_big_valid_tag(const char *s) {
    if (!s) return 0;
    if (strcmp(s, "hit") == 0 || strcmp(s, "tail") == 0 || strcmp(s, "hit_g7") == 0) return 1;
    if (strlen(s) == 4 && s[0] == 't' && s[1] == '_' &&
        s[2] >= '0' && s[2] <= '4' && s[3] >= '0' && s[3] <= '9') {
        int v = (s[2] - '0') * 10 + (s[3] - '0');
        return v >= 0 && v < 47;
    }
    return 0;
}

static int64_t s9_big_nval(int64_t id, int *is_null) {
    if (id % 25 == 0) {
        *is_null = 1;
        return 0;
    }
    *is_null = 0;
    /* gcd(73, 200) == 1 -> all 192 non-NULL nval values in id <= 200 are strictly unique */
    if (id <= 200) return (id * 73) % 200;
    return (id * 73) % 50000;
}

static int64_t s9_order_cust(int64_t oid) {
    /* Every 3rd order (oid % 3 == 2) has cust_id in 2001..2500 (> 1500 and unmatched in customers 1..2000).
     * oid == 10000 has 10000 % 3 == 1 (matched!), so DESC INNER JOIN starts right at 10000. */
    if (oid % 3 == 2) return 2000 + ((oid - 1) % 500) + 1;
    return ((oid - 1) % 1500) + 1;
}

static int64_t s9_cust_tier(int64_t cid) {
    return ((cid - 1) % 10) + 1;
}

static int s9_nat_r_has(int64_t id) {
    return (id >= 1 && id <= 2000 && (id % 200) != 100);
}

static int s9_is_abc_ci(const char *s) {
    return s && (strcmp(s, "Abc") == 0 || strcmp(s, "abc") == 0 || strcmp(s, "ABC") == 0);
}

static int s9a_ordered_filtered_scans(sqlite3 *db) {
    int ok = 1;
    OTable act, exp, work;
    memset(&act, 0, sizeof(act));
    memset(&exp, 0, sizeof(exp));
    memset(&work, 0, sizeof(work));
    sqlite3_stmt *st = NULL;
    StmtMetrics m1, m2, m3, m4, m5, m6, m7;

    /* 9A-1: Filtered PK ASC + LIMIT 5 (hits at 10, 20, 30, 40, 50) */
    {
        const char *c3[3] = { "id", "k", "tag" };
        otable_init(&exp, 3, c3);
        for (int i = 1; i <= 5; i++) {
            int64_t id = (int64_t)i * 10;
            OVal row[3] = { oval_int(id), oval_int(id), oval_text("hit") };
            otable_push_take(&exp, row);
        }
        CHECK(run_query_capture(db,
            "SELECT id, k, tag FROM s9_big WHERE tag = 'hit' ORDER BY id ASC LIMIT 5;",
            &act, &m1) == SQLITE_DONE, "9A-1 done");
        CHECK(otable_compare(&act, &exp, true, "9A-1 WHERE tag='hit' ORDER BY id ASC LIMIT 5"),
              "9A-1 exact 5 ascending rows");
        CHECKF(m1.fullscan_step >= 50 && m1.fullscan_step <= 100,
               "9A-1 FULLSCAN_STEP expected in [50, 100] (not 50000!), got %d", m1.fullscan_step);
        CHECKF(m1.stream_peak <= 32, "9A-1 STREAM_PEAK expected <= 32, got %d", m1.stream_peak);
        CHECKF(m1.sort_count == 0, "9A-1 SQLITE_STMTSTATUS_SORT expected 0, got %d", m1.sort_count);
        otable_free(&act);
        otable_free(&exp);
    }

    /* 9A-2: Filtered PK DESC + LIMIT 5 (hits at 49990, 49980, 49970, 49960, 49950) */
    {
        const char *c3[3] = { "id", "k", "tag" };
        otable_init(&exp, 3, c3);
        for (int i = 0; i < 5; i++) {
            int64_t id = 49990 - (int64_t)i * 10;
            OVal row[3] = { oval_int(id), oval_int(id), oval_text("tail") };
            otable_push_take(&exp, row);
        }
        CHECK(run_query_capture(db,
            "SELECT id, k, tag FROM s9_big WHERE tag = 'tail' ORDER BY id DESC LIMIT 5;",
            &act, &m2) == SQLITE_DONE, "9A-2 done");
        CHECK(otable_compare(&act, &exp, true, "9A-2 WHERE tag='tail' ORDER BY id DESC LIMIT 5"),
              "9A-2 exact 5 descending rows");
        CHECKF(m2.fullscan_step >= 50 && m2.fullscan_step <= 100,
               "9A-2 FULLSCAN_STEP expected in [50, 100], got %d", m2.fullscan_step);
        CHECKF(m2.stream_peak <= 32, "9A-2 STREAM_PEAK expected <= 32, got %d", m2.stream_peak);
        CHECKF(m2.sort_count == 0, "9A-2 SORT expected 0, got %d", m2.sort_count);
        otable_free(&act);
        otable_free(&exp);
    }

    /* 9A-3a: Filtered PK DESC with NO LIMIT (all 50 hits across 50k rows, full drain) */
    {
        const char *c3[3] = { "id", "k", "tag" };
        otable_init(&exp, 3, c3);
        for (int64_t id = 50000; id >= 1; id--) {
            if (!s9_big_is_hit(id)) continue;
            OVal row[3] = { oval_int(id), oval_int(id), oval_text("hit") };
            otable_push_take(&exp, row);
        }
        CHECKF(exp.nrows == 50, "9A-3a oracle expected 50 hits, got %zu", exp.nrows);
        CHECK(run_query_capture(db,
            "SELECT id, k, tag FROM s9_big WHERE tag = 'hit' ORDER BY id DESC;",
            &act, &m3) == SQLITE_DONE, "9A-3a full drain done");
        CHECK(otable_compare(&act, &exp, true, "9A-3a WHERE tag='hit' ORDER BY id DESC (no LIMIT)"),
              "9A-3a exact 50 descending rows");
        CHECKF(m3.stream_peak <= 32, "9A-3a STREAM_PEAK expected <= 32, got %d", m3.stream_peak);
        CHECKF(m3.sort_count == 0, "9A-3a SORT expected 0, got %d", m3.sort_count);
        otable_free(&act);
        otable_free(&exp);
    }

    /* 9A-3b: Filtered PK DESC with NO LIMIT + early client break after 3 rows */
    int fs_eb = 0, pk_eb = 0, sr_eb = 0;
    {
        static const int64_t exp_ids[3] = { 49995, 49985, 49975 };
        CHECK(sqlite3_prepare_v2(db,
            "SELECT id, k, tag FROM s9_big WHERE tag = 'hit' ORDER BY id DESC;",
            -1, &st, NULL) == SQLITE_OK, "9A-3b prepare");
        for (int i = 0; i < 3; i++) {
            CHECKF(sqlite3_step(st) == SQLITE_ROW, "9A-3b step row %d", i);
            int64_t id = sqlite3_column_int64(st, 0);
            int64_t k  = sqlite3_column_int64(st, 1);
            const char *tg = (const char *)sqlite3_column_text(st, 2);
            CHECKF(id == exp_ids[i] && k == exp_ids[i] && tg && strcmp(tg, "hit") == 0,
                   "9A-3b row %d expected (%" PRId64 ", %" PRId64 ", 'hit'), got (%" PRId64 ", %" PRId64 ", '%s')",
                   i, exp_ids[i], exp_ids[i], id, k, tg ? tg : "(null)");
        }
        fs_eb = sqlite3_stmt_status(st, SQLITE_STMTSTATUS_FULLSCAN_STEP, 0);
        pk_eb = sqlite3_stmt_status(st, SQLITE_STMTSTATUS_STREAM_PEAK, 0);
        sr_eb = sqlite3_stmt_status(st, SQLITE_STMTSTATUS_SORT, 0);
        sqlite3_finalize(st); st = NULL;
        CHECKF(fs_eb >= 26 && fs_eb <= 100,
               "9A-3b early-break FULLSCAN_STEP expected in [26, 100], got %d", fs_eb);
        CHECKF(pk_eb <= 32, "9A-3b early-break STREAM_PEAK expected <= 32, got %d", pk_eb);
        CHECKF(sr_eb == 0, "9A-3b early-break SORT expected 0, got %d", sr_eb);
    }

    /* 9A-4a: Secondary index order (idx_s9_k) with residual filter */
    {
        const char *c3[3] = { "id", "k", "tag" };
        otable_init(&exp, 3, c3);
        for (int i = 0; i < 5; i++) {
            int64_t id = 49990 - (int64_t)i * 10;
            OVal row[3] = { oval_int(id), oval_int(id), oval_text("tail") };
            otable_push_take(&exp, row);
        }
        CHECK(run_query_capture(db,
            "SELECT id, k, tag FROM s9_big WHERE tag = 'tail' ORDER BY k DESC LIMIT 5;",
            &act, &m4) == SQLITE_DONE, "9A-4a done");
        CHECK(otable_compare(&act, &exp, true, "9A-4a WHERE tag='tail' ORDER BY k DESC LIMIT 5"),
              "9A-4a exact secondary-index rows");
        CHECKF(m4.fullscan_step >= 50 && m4.fullscan_step <= 200,
               "9A-4a FULLSCAN_STEP expected in [50, 200], got %d", m4.fullscan_step);
        CHECKF(m4.stream_peak <= 32, "9A-4a STREAM_PEAK expected <= 32, got %d", m4.stream_peak);
        CHECKF(m4.sort_count == 0, "9A-4a SORT expected 0, got %d", m4.sort_count);
        otable_free(&act);
        otable_free(&exp);
    }

    /* 9A-4b: Composite index prefix + suffix order (idx_s9_grp_k ON s9_big(grp, k DESC)) */
    {
        const char *c4[4] = { "id", "grp", "k", "tag" };
        static const int64_t g7_ids[3] = { 49998, 49978, 49958 };
        otable_init(&exp, 4, c4);
        for (int i = 0; i < 3; i++) {
            OVal row[4] = { oval_int(g7_ids[i]), oval_int(7), oval_int(g7_ids[i]), oval_text("hit_g7") };
            otable_push_take(&exp, row);
        }
        CHECK(run_query_capture(db,
            "SELECT id, grp, k, tag FROM s9_big WHERE grp = 7 AND tag = 'hit_g7' ORDER BY k DESC LIMIT 3;",
            &act, &m5) == SQLITE_DONE, "9A-4b done");
        CHECK(otable_compare(&act, &exp, true, "9A-4b composite idx_s9_grp_k + residual filter"),
              "9A-4b exact composite-index rows");
        CHECKF(m5.fullscan_step >= 5 && m5.fullscan_step <= 200,
               "9A-4b FULLSCAN_STEP expected in [5, 200], got %d", m5.fullscan_step);
        CHECKF(m5.stream_peak <= 32, "9A-4b STREAM_PEAK expected <= 32, got %d", m5.stream_peak);
        CHECKF(m5.sort_count == 0, "9A-4b SORT expected 0, got %d", m5.sort_count);
        otable_free(&act);
        otable_free(&exp);
    }

    /* 9A-5: Negative safety check — ASC NULLS LAST on indexed nullable nval MUST NOT elide sort! */
    {
        const char *c2[2] = { "id", "nval" };
        const int p2[2] = { 0, 1 };
        otable_init(&work, 2, c2);
        for (int64_t id = 1; id <= 200; id++) {
            int is_null = 0;
            int64_t nv = s9_big_nval(id, &is_null);
            OVal row[2] = { oval_int(id), is_null ? oval_null() : oval_int(nv) };
            otable_push_take(&work, row);
        }
        OOrderSpec sp_nl[2] = { { 1, 0, 2 }, { 0, 0, 0 } }; /* nval ASC NULLS LAST, id ASC */
        otable_sort_stable(&work, sp_nl, 2);

        /* First 10 rows must ALL be non-NULL (NULLs must NOT appear first!) */
        otable_slice_project(&work, 0, 10, p2, 2, c2, &exp);
        CHECK(run_query_capture(db,
            "SELECT id, nval FROM s9_big WHERE id <= 200 ORDER BY nval ASC NULLS LAST LIMIT 10;",
            &act, &m6) == SQLITE_DONE, "9A-5a done");
        CHECK(otable_compare(&act, &exp, true, "9A-5a ORDER BY nval ASC NULLS LAST LIMIT 10"),
              "9A-5a exact C-oracle parity (no NULLs first)");
        for (size_t r = 0; r < act.nrows; r++) {
            CHECKF(act.rows[r].cols[1].type == SQLITE_INTEGER,
                   "9A-5a row %zu leaked NULL at front under NULLS LAST!", r);
        }
        CHECKF(m6.sort_count >= 1,
               "9A-5a ASC NULLS LAST on indexed nval MUST NOT elide sort (sort=%d)", m6.sort_count);
        CHECKF(m6.stream_peak <= 32, "9A-5a STREAM_PEAK expected <= 32, got %d", m6.stream_peak);
        otable_free(&act);
        otable_free(&exp);

        /* Last 10 rows (OFFSET 190) must place the 8 NULL rows at the very end! */
        otable_slice_project(&work, 190, 10, p2, 2, c2, &exp);
        CHECK(run_query_capture(db,
            "SELECT id, nval FROM s9_big WHERE id <= 200 ORDER BY nval ASC NULLS LAST, id ASC LIMIT 10 OFFSET 190;",
            &act, &m7) == SQLITE_DONE, "9A-5b done");
        CHECK(otable_compare(&act, &exp, true, "9A-5b ORDER BY nval ASC NULLS LAST tail NULLs"),
              "9A-5b exact C-oracle parity (8 NULLs at end)");
        CHECKF(m7.sort_count >= 1, "9A-5b SORT expected >= 1, got %d", m7.sort_count);
        otable_free(&act);
        otable_free(&exp);
        otable_free(&work);
    }

    printf("    [PASS] 9A: Filtered ordered scans (PK ASC=%d DESC=%d break=%d, idx=%d comp=%d, sort=0; NULLS LAST sort=%d>=1)\n",
           m1.fullscan_step, m2.fullscan_step, fs_eb, m4.fullscan_step, m5.fullscan_step, m6.sort_count);
cleanup:
    if (st) sqlite3_finalize(st);
    otable_free(&act);
    otable_free(&exp);
    otable_free(&work);
    return ok;
}

static int s9b_ordered_joins(sqlite3 *db) {
    int ok = 1;
    OTable act, exp, work;
    memset(&act, 0, sizeof(act));
    memset(&exp, 0, sizeof(exp));
    memset(&work, 0, sizeof(work));
    sqlite3_stmt *st = NULL;
    StmtMetrics m1, m2, m4a, m4b, m5, m6, m7, m8;

    /* 9B-1: INNER JOIN + ORDER BY o.id ASC LIMIT 5 */
    {
        const char *c3[3] = { "id", "cust_id", "name" };
        otable_init(&exp, 3, c3);
        for (int64_t oid = 1; oid <= 10000 && exp.nrows < 5; oid++) {
            int64_t cid = s9_order_cust(oid);
            if (cid > 2000) continue;
            char nm[32]; snprintf(nm, sizeof(nm), "cust_%04" PRId64, cid);
            OVal row[3] = { oval_int(oid), oval_int(cid), oval_text(nm) };
            otable_push_take(&exp, row);
        }
        CHECK(run_query_capture(db,
            "SELECT o.id, o.cust_id, c.name FROM orders o JOIN customers c ON o.cust_id = c.id "
            "ORDER BY o.id ASC LIMIT 5;", &act, &m1) == SQLITE_DONE, "9B-1 done");
        CHECK(otable_compare(&act, &exp, true, "9B-1 join ORDER BY o.id ASC LIMIT 5"),
              "9B-1 exact 5 ascending rows");
        CHECKF(m1.fullscan_step >= 5 && m1.fullscan_step <= 64,
               "9B-1 FULLSCAN_STEP expected in [5, 64], got %d", m1.fullscan_step);
        CHECKF(m1.stream_peak <= 32, "9B-1 STREAM_PEAK expected <= 32, got %d", m1.stream_peak);
        CHECKF(m1.sort_count == 0, "9B-1 SORT expected 0, got %d", m1.sort_count);
        otable_free(&act);
        otable_free(&exp);
    }

    /* 9B-2: INNER JOIN + ORDER BY o.id DESC LIMIT 5 (starting from 10000 down!) */
    {
        const char *c3[3] = { "id", "cust_id", "name" };
        otable_init(&exp, 3, c3);
        for (int64_t oid = 10000; oid >= 1 && exp.nrows < 5; oid--) {
            int64_t cid = s9_order_cust(oid);
            if (cid > 2000) continue;
            char nm[32]; snprintf(nm, sizeof(nm), "cust_%04" PRId64, cid);
            OVal row[3] = { oval_int(oid), oval_int(cid), oval_text(nm) };
            otable_push_take(&exp, row);
        }
        CHECKF(exp.nrows == 5 && exp.rows[0].cols[0].i == 10000, "9B-2 oracle starts at 10000");
        CHECK(run_query_capture(db,
            "SELECT o.id, o.cust_id, c.name FROM orders o JOIN customers c ON o.cust_id = c.id "
            "ORDER BY o.id DESC LIMIT 5;", &act, &m2) == SQLITE_DONE, "9B-2 done");
        CHECK(otable_compare(&act, &exp, true, "9B-2 join ORDER BY o.id DESC LIMIT 5"),
              "9B-2 exact 5 descending rows from 10000");
        CHECKF(m2.fullscan_step >= 5 && m2.fullscan_step <= 64,
               "9B-2 FULLSCAN_STEP expected in [5, 64], got %d", m2.fullscan_step);
        CHECKF(m2.stream_peak <= 32, "9B-2 STREAM_PEAK expected <= 32, got %d", m2.stream_peak);
        CHECKF(m2.sort_count == 0, "9B-2 SORT expected 0, got %d", m2.sort_count);
        otable_free(&act);
        otable_free(&exp);
    }

    /* 9B-3: NO LIMIT + early client break after 4 rows on ORDER BY o.id DESC */
    int fs_eb = 0, pk_eb = 0, sr_eb = 0;
    {
        static const int64_t exp_oids[4] = { 10000, 9999, 9997, 9996 };
        CHECK(sqlite3_prepare_v2(db,
            "SELECT o.id, c.name FROM orders o JOIN customers c ON o.cust_id = c.id ORDER BY o.id DESC;",
            -1, &st, NULL) == SQLITE_OK, "9B-3 prepare");
        for (int i = 0; i < 4; i++) {
            CHECKF(sqlite3_step(st) == SQLITE_ROW, "9B-3 step row %d", i);
            int64_t oid = sqlite3_column_int64(st, 0);
            const char *nm = (const char *)sqlite3_column_text(st, 1);
            int64_t ecid = s9_order_cust(exp_oids[i]);
            char enm[32]; snprintf(enm, sizeof(enm), "cust_%04" PRId64, ecid);
            CHECKF(oid == exp_oids[i] && nm && strcmp(nm, enm) == 0,
                   "9B-3 row %d expected (%" PRId64 ", %s), got (%" PRId64 ", %s)",
                   i, exp_oids[i], enm, oid, nm ? nm : "(null)");
        }
        fs_eb = sqlite3_stmt_status(st, SQLITE_STMTSTATUS_FULLSCAN_STEP, 0);
        pk_eb = sqlite3_stmt_status(st, SQLITE_STMTSTATUS_STREAM_PEAK, 0);
        sr_eb = sqlite3_stmt_status(st, SQLITE_STMTSTATUS_SORT, 0);
        sqlite3_finalize(st); st = NULL;
        CHECKF(fs_eb >= 4 && fs_eb <= 64, "9B-3 early-break FULLSCAN_STEP=%d not in [4, 64]", fs_eb);
        CHECKF(pk_eb <= 32, "9B-3 early-break STREAM_PEAK=%d > 32", pk_eb);
        CHECKF(sr_eb == 0, "9B-3 early-break SORT=%d != 0", sr_eb);
    }

    /* 9B-4a: Alias ORDER BY oid DESC LIMIT 5 */
    {
        const char *c2[2] = { "oid", "name" };
        otable_init(&exp, 2, c2);
        for (int64_t oid = 10000; oid >= 1 && exp.nrows < 5; oid--) {
            int64_t cid = s9_order_cust(oid);
            if (cid > 2000) continue;
            char nm[32]; snprintf(nm, sizeof(nm), "cust_%04" PRId64, cid);
            OVal row[2] = { oval_int(oid), oval_text(nm) };
            otable_push_take(&exp, row);
        }
        CHECK(run_query_capture(db,
            "SELECT o.id AS oid, c.name FROM orders o JOIN customers c ON o.cust_id = c.id "
            "ORDER BY oid DESC LIMIT 5;", &act, &m4a) == SQLITE_DONE, "9B-4a done");
        CHECK(otable_compare(&act, &exp, true, "9B-4a alias ORDER BY oid DESC LIMIT 5"),
              "9B-4a exact alias rows");
        CHECKF(m4a.fullscan_step >= 5 && m4a.fullscan_step <= 64,
               "9B-4a FULLSCAN_STEP=%d not in [5, 64]", m4a.fullscan_step);
        CHECKF(m4a.stream_peak <= 32, "9B-4a STREAM_PEAK=%d > 32", m4a.stream_peak);
        CHECKF(m4a.sort_count == 0, "9B-4a SORT=%d != 0", m4a.sort_count);
        otable_free(&act);
        otable_free(&exp);
    }

    /* 9B-4b: Positional ORDER BY 1 ASC LIMIT 5 */
    {
        const char *c2[2] = { "id", "name" };
        otable_init(&exp, 2, c2);
        for (int64_t oid = 1; oid <= 10000 && exp.nrows < 5; oid++) {
            int64_t cid = s9_order_cust(oid);
            if (cid > 2000) continue;
            char nm[32]; snprintf(nm, sizeof(nm), "cust_%04" PRId64, cid);
            OVal row[2] = { oval_int(oid), oval_text(nm) };
            otable_push_take(&exp, row);
        }
        CHECK(run_query_capture(db,
            "SELECT o.id, c.name FROM orders o JOIN customers c ON o.cust_id = c.id "
            "ORDER BY 1 ASC LIMIT 5;", &act, &m4b) == SQLITE_DONE, "9B-4b done");
        CHECK(otable_compare(&act, &exp, true, "9B-4b positional ORDER BY 1 ASC LIMIT 5"),
              "9B-4b exact positional rows");
        CHECKF(m4b.fullscan_step >= 5 && m4b.fullscan_step <= 64,
               "9B-4b FULLSCAN_STEP=%d not in [5, 64]", m4b.fullscan_step);
        CHECKF(m4b.stream_peak <= 32, "9B-4b STREAM_PEAK=%d > 32", m4b.stream_peak);
        CHECKF(m4b.sort_count == 0, "9B-4b SORT=%d != 0", m4b.sort_count);
        otable_free(&act);
        otable_free(&exp);
    }

    /* 9B-5: 3-way join + ORDER BY o.id DESC LIMIT 5 */
    {
        const char *c4[4] = { "id", "cid", "tid", "label" };
        otable_init(&exp, 4, c4);
        for (int64_t oid = 10000; oid >= 1 && exp.nrows < 5; oid--) {
            int64_t cid = s9_order_cust(oid);
            if (cid > 2000) continue;
            int64_t tid = s9_cust_tier(cid);
            char lbl[32]; snprintf(lbl, sizeof(lbl), "tier_%" PRId64, tid);
            OVal row[4] = { oval_int(oid), oval_int(cid), oval_int(tid), oval_text(lbl) };
            otable_push_take(&exp, row);
        }
        CHECK(run_query_capture(db,
            "SELECT o.id, c.id AS cid, t.id AS tid, t.label "
            "FROM orders o "
            "JOIN customers c ON o.cust_id = c.id "
            "JOIN tiers t ON c.tier = t.id "
            "ORDER BY o.id DESC LIMIT 5;", &act, &m5) == SQLITE_DONE, "9B-5 done");
        CHECK(otable_compare(&act, &exp, true, "9B-5 3-way join ORDER BY o.id DESC LIMIT 5"),
              "9B-5 exact 3-way rows");
        CHECKF(m5.fullscan_step >= 5 && m5.fullscan_step <= 128,
               "9B-5 FULLSCAN_STEP=%d not in [5, 128]", m5.fullscan_step);
        CHECKF(m5.stream_peak <= 32, "9B-5 STREAM_PEAK=%d > 32", m5.stream_peak);
        CHECKF(m5.sort_count == 0, "9B-5 SORT=%d != 0", m5.sort_count);
        otable_free(&act);
        otable_free(&exp);
    }

    /* 9B-6: LEFT JOIN + ORDER BY outer PK DESC LIMIT 10 (with unmatched cust_id > 1500 NULLs) */
    {
        const char *c2[2] = { "id", "name" };
        otable_init(&exp, 2, c2);
        int exp_nulls = 0, exp_matched = 0;
        for (int64_t oid = 10000; oid > 9990; oid--) {
            int64_t cid = s9_order_cust(oid);
            if (cid > 2000) {
                OVal row[2] = { oval_int(oid), oval_null() };
                otable_push_take(&exp, row);
                exp_nulls++;
            } else {
                char nm[32]; snprintf(nm, sizeof(nm), "cust_%04" PRId64, cid);
                OVal row[2] = { oval_int(oid), oval_text(nm) };
                otable_push_take(&exp, row);
                exp_matched++;
            }
        }
        CHECK(exp_nulls == 3 && exp_matched == 7, "9B-6 oracle has 3 NULL + 7 matched rows");
        CHECK(run_query_capture(db,
            "SELECT o.id, c.name FROM orders o LEFT JOIN customers c ON o.cust_id = c.id "
            "ORDER BY o.id DESC LIMIT 10;", &act, &m6) == SQLITE_DONE, "9B-6 done");
        CHECK(otable_compare(&act, &exp, true, "9B-6 LEFT JOIN ORDER BY o.id DESC LIMIT 10"),
              "9B-6 exact 10 rows with NULL padding");
        CHECKF(m6.fullscan_step >= 10 && m6.fullscan_step <= 64,
               "9B-6 FULLSCAN_STEP=%d not in [10, 64]", m6.fullscan_step);
        CHECKF(m6.stream_peak <= 32, "9B-6 STREAM_PEAK=%d > 32", m6.stream_peak);
        CHECKF(m6.sort_count == 0, "9B-6 SORT=%d != 0", m6.sort_count);
        otable_free(&act);
        otable_free(&exp);
    }

    /* 9B-7: NATURAL JOIN + ORDER BY id DESC LIMIT 5 (deduped columns!) */
    {
        const char *c3[3] = { "id", "lval", "rval" };
        otable_init(&exp, 3, c3);
        for (int64_t id = 2000; id >= 1 && exp.nrows < 5; id--) {
            if (!s9_nat_r_has(id)) continue;
            char lb[24], rb[24];
            snprintf(lb, sizeof(lb), "NL_%04" PRId64, id);
            snprintf(rb, sizeof(rb), "NR_%04" PRId64, id);
            OVal row[3] = { oval_int(id), oval_text(lb), oval_text(rb) };
            otable_push_take(&exp, row);
        }
        CHECK(run_query_capture(db,
            "SELECT * FROM s9_nat_l NATURAL JOIN s9_nat_r ORDER BY id DESC LIMIT 5;",
            &act, &m7) == SQLITE_DONE, "9B-7 done");
        CHECK(otable_compare(&act, &exp, true, "9B-7 NATURAL JOIN ORDER BY id DESC LIMIT 5"),
              "9B-7 exact 5 rows & deduped column names");
        CHECKF(m7.fullscan_step >= 5 && m7.fullscan_step <= 64,
               "9B-7 FULLSCAN_STEP=%d not in [5, 64]", m7.fullscan_step);
        CHECKF(m7.stream_peak <= 32, "9B-7 STREAM_PEAK=%d > 32", m7.stream_peak);
        CHECKF(m7.sort_count == 0, "9B-7 SORT=%d != 0", m7.sort_count);
        otable_free(&act);
        otable_free(&exp);
    }

    /* 9B-8: Multi-table ORDER BY (c.tier DESC, o.id ASC LIMIT 10) -> TopKNode, SORT >= 1 */
    {
        const char *c4[4] = { "id", "cust_id", "tier", "name" };
        const int p4[4] = { 0, 1, 2, 3 };
        otable_init(&work, 4, c4);
        for (int64_t oid = 1; oid <= 10000; oid++) {
            int64_t cid = s9_order_cust(oid);
            if (cid > 2000) continue;
            int64_t tier = s9_cust_tier(cid);
            char nm[32]; snprintf(nm, sizeof(nm), "cust_%04" PRId64, cid);
            OVal row[4] = { oval_int(oid), oval_int(cid), oval_int(tier), oval_text(nm) };
            otable_push_take(&work, row);
        }
        OOrderSpec sp[2] = { { 2, 1, 0 }, { 0, 0, 0 } };
        otable_sort_stable(&work, sp, 2);
        otable_slice_project(&work, 0, 10, p4, 4, c4, &exp);

        CHECK(run_query_capture(db,
            "SELECT o.id, o.cust_id, c.tier, c.name "
            "FROM orders o JOIN customers c ON o.cust_id = c.id "
            "ORDER BY c.tier DESC, o.id ASC LIMIT 10;", &act, &m8) == SQLITE_DONE, "9B-8 done");
        CHECK(otable_compare(&act, &exp, true, "9B-8 multi-table ORDER BY c.tier DESC, o.id ASC LIMIT 10"),
              "9B-8 exact C-oracle parity");
        CHECKF(m8.sort_count >= 1, "9B-8 multi-table ORDER BY SORT expected >= 1, got %d", m8.sort_count);
        CHECKF(m8.stream_peak <= 32, "9B-8 STREAM_PEAK expected <= 32, got %d", m8.stream_peak);
        otable_free(&act);
        otable_free(&exp);
        otable_free(&work);
    }

    printf("    [PASS] 9B: Ordered joins (ASC=%d DESC=%d break=%d alias=%d pos=%d 3way=%d LEFT=%d NAT=%d sort=0; multi-tbl sort=%d>=1)\n",
           m1.fullscan_step, m2.fullscan_step, fs_eb, m4a.fullscan_step,
           m4b.fullscan_step, m5.fullscan_step, m6.fullscan_step, m7.fullscan_step, m8.sort_count);
cleanup:
    if (st) sqlite3_finalize(st);
    otable_free(&act);
    otable_free(&exp);
    otable_free(&work);
    return ok;
}

static int s9c_cooperative_yield_distinct_join(void) {
    int ok = 1;
    db_engine *eng = NULL;
    db_worker *w = NULL;
    db_conn *c1 = NULL, *c2 = NULL;
    db_stmt *s1 = NULL, *s2 = NULL;
    int tx1 = 0, tx2 = 0;

    CHECK(db_engine_open(":memory:",
        SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_MEMORY, &eng) == DB_OK, "9C-coop engine");
    w = db_worker_create(4);
    CHECK(w != NULL, "9C-coop db_worker_create(4)");
    CHECK(db_conn_open(eng, w, &c1) == DB_OK, "9C-coop open c1");
    CHECK(db_conn_open(eng, w, &c2) == DB_OK, "9C-coop open c2");

    CHECK(exec_sql_conn(c1,
        "CREATE TABLE yd_items (id INTEGER PRIMARY KEY, grp INT, tag TEXT);"
        "CREATE TABLE yd_cust (id INTEGER PRIMARY KEY, name TEXT);"
        "CREATE TABLE yd_ord (id INTEGER PRIMARY KEY, cid INT, amt INT);") == DB_OK, "9C-coop schema");

    CHECK(db_begin(c1, DB_READ_WRITE) == DB_OK, "9C-coop seed begin");
    CHECK(db_prepare(c1, "INSERT INTO yd_items VALUES (?, ?, ?)", -1, &s1, NULL) == DB_OK, "9C-coop prep items");
    for (int i = 1; i <= 2000; i++) {
        /* 10 groups 0..9, each 200 contiguous rows -> DISTINCT LIMIT 5 scans 801 rows with many DB_YIELDs */
        char tg[16]; snprintf(tg, sizeof(tg), "g_%d", (i - 1) / 200);
        db_bind_int64(s1, 1, i);
        db_bind_int64(s1, 2, (i - 1) / 200);
        db_bind_text(s1, 3, tg, -1);
        CHECK(db_step_blocking(s1) == DB_DONE, "9C-coop ins items");
        db_reset(s1);
    }
    db_finalize(s1); s1 = NULL;

    CHECK(db_prepare(c1, "INSERT INTO yd_cust VALUES (?, ?)", -1, &s1, NULL) == DB_OK, "9C-coop prep cust");
    for (int i = 1; i <= 100; i++) {
        char nm[24]; snprintf(nm, sizeof(nm), "ycust_%03d", i);
        db_bind_int64(s1, 1, i);
        db_bind_text(s1, 2, nm, -1);
        CHECK(db_step_blocking(s1) == DB_DONE, "9C-coop ins cust");
        db_reset(s1);
    }
    db_finalize(s1); s1 = NULL;

    CHECK(db_prepare(c1, "INSERT INTO yd_ord VALUES (?, ?, ?)", -1, &s1, NULL) == DB_OK, "9C-coop prep ord");
    for (int i = 1; i <= 500; i++) {
        db_bind_int64(s1, 1, i);
        db_bind_int64(s1, 2, ((i - 1) % 100) + 1);
        db_bind_int64(s1, 3, i * 3);
        CHECK(db_step_blocking(s1) == DB_DONE, "9C-coop ins ord");
        db_reset(s1);
    }
    db_finalize(s1); s1 = NULL;
    CHECK(db_commit(c1) == DB_OK, "9C-coop seed commit");

    CHECK(db_begin(c1, DB_READ_ONLY) == DB_OK, "9C-coop c1 ro begin"); tx1 = 1;
    CHECK(db_begin(c2, DB_READ_ONLY) == DB_OK, "9C-coop c2 ro begin"); tx2 = 1;
    CHECK(db_prepare(c1, "SELECT DISTINCT grp FROM yd_items LIMIT 5", -1, &s1, NULL) == DB_OK,
          "9C-coop prep s1 distinct");
    CHECK(db_prepare(c2,
        "SELECT o.id, c.name FROM yd_ord o JOIN yd_cust c ON o.cid = c.id ORDER BY o.id DESC LIMIT 50",
        -1, &s2, NULL) == DB_OK, "9C-coop prep s2 ordered join");

    int done1 = 0, done2 = 0, rows1 = 0, rows2 = 0, interleaved = 0, guard = 0;
    int64_t seen_grp[5] = { -1, -1, -1, -1, -1 };
    uint64_t yields1 = 0, yields2 = 0;

    while ((!done1 || !done2) && guard < 200000) {
        guard++;
        if (!done1) {
            for (;;) {
                int rc = db_step(s1);
                if (rc == DB_ROW) {
                    int64_t g = db_column_int64(s1, 0);
                    CHECKF(rows1 < 5 && g == rows1,
                           "9C-coop s1 row %d expected grp=%d, got %" PRId64, rows1, rows1, g);
                    seen_grp[rows1++] = g;
                } else if (rc == DB_YIELD) {
                    yields1++;
                    break;
                } else if (rc == DB_DONE) {
                    done1 = 1;
                    break;
                } else {
                    FAILF("9C-coop s1 unexpected rc=%d (%s)", rc, db_rc_name(rc));
                }
            }
        }
        if (!done2) {
            for (;;) {
                int rc = db_step(s2);
                if (rc == DB_ROW) {
                    int64_t exp_oid = 500 - (int64_t)rows2;
                    int64_t oid = db_column_int64(s2, 0);
                    const char *nm = db_column_text(s2, 1);
                    char enm[24]; snprintf(enm, sizeof(enm), "ycust_%03" PRId64, ((exp_oid - 1) % 100) + 1);
                    CHECKF(oid == exp_oid && nm && strcmp(nm, enm) == 0,
                           "9C-coop s2 row %d expected (%" PRId64 ", %s), got (%" PRId64 ", %s)",
                           rows2, exp_oid, enm, oid, nm ? nm : "(null)");
                    rows2++;
                    if (!done1 && rows1 > 0) interleaved = 1;
                } else if (rc == DB_YIELD) {
                    yields2++;
                    break;
                } else if (rc == DB_DONE) {
                    done2 = 1;
                    break;
                } else {
                    FAILF("9C-coop s2 unexpected rc=%d (%s)", rc, db_rc_name(rc));
                }
            }
        }
        (void)db_worker_run(w, 0);
    }

    CHECKF(done1 && done2, "9C-coop queries did not finish (done1=%d done2=%d)", done1, done2);
    CHECKF(rows1 == 5 && seen_grp[4] == 4, "9C-coop s1 expected 5 distinct groups 0..4, got %d", rows1);
    CHECKF(rows2 == 50, "9C-coop s2 expected 50 descending join rows, got %d", rows2);
    CHECKF(yields1 >= 5 && yields2 >= 5,
           "9C-coop expected >= 5 DB_YIELD per query, got %" PRIu64 "/%" PRIu64, yields1, yields2);
    CHECKF(interleaved == 1, "9C-coop DISTINCT and ordered-join did not cooperatively interleave!");
    CHECKF(db_worker_yield_count(w) >= 10,
           "9C-coop worker yield count expected >= 10, got %" PRIu64, db_worker_yield_count(w));

    /* Reset both statements after DB_YIELD completion, step partially, and finalize early (0 leaks!) */
    CHECK(db_reset(s1) == DB_OK, "9C-coop reset s1");
    CHECK(db_reset(s2) == DB_OK, "9C-coop reset s2");
    int r1_again = 0, r2_again = 0, guard2 = 0;
    while (r1_again < 2 && guard2 < 100000) {
        guard2++;
        int rc = db_step(s1);
        if (rc == DB_ROW) { CHECKF(db_column_int64(s1, 0) == r1_again, "9C-coop rerun s1"); r1_again++; }
        else if (rc == DB_YIELD) (void)db_worker_run(w, 0);
        else FAILF("9C-coop rerun s1 rc=%d", rc);
    }
    CHECKF(r1_again == 2, "9C-coop rerun s1 got %d rows", r1_again);
    guard2 = 0;
    while (r2_again < 3 && guard2 < 100000) {
        guard2++;
        int rc = db_step(s2);
        if (rc == DB_ROW) { CHECKF(db_column_int64(s2, 0) == 500 - r2_again, "9C-coop rerun s2"); r2_again++; }
        else if (rc == DB_YIELD) (void)db_worker_run(w, 0);
        else FAILF("9C-coop rerun s2 rc=%d", rc);
    }
    CHECKF(r2_again == 3, "9C-coop rerun s2 got %d rows", r2_again);

    db_finalize(s2); s2 = NULL;
    db_finalize(s1); s1 = NULL;
    CHECK(db_commit(c2) == DB_OK, "9C-coop c2 commit"); tx2 = 0;
    CHECK(db_commit(c1) == DB_OK, "9C-coop c1 commit"); tx1 = 0;
    printf("    [PASS] 9C-coop: db_worker(4) DB_YIELD DISTINCT + ordered join (yields=%" PRIu64 "/%" PRIu64
           ", interleaved=1, reset/early-finalize 0 leaks)\n", yields1, yields2);
cleanup:
    if (s2) db_finalize(s2);
    if (s1) db_finalize(s1);
    if (tx2 && c2) (void)db_rollback(c2);
    if (tx1 && c1) (void)db_rollback(c1);
    if (c2) db_conn_close(c2);
    if (c1) db_conn_close(c1);
    if (w)  db_worker_destroy(w);
    if (eng) db_engine_close(eng);
    db_engine_reclaim_epoch();
    return ok;
}

static int s9c_streaming_distinct(sqlite3 *db) {
    int ok = 1;
    OTable act, exp, work;
    memset(&act, 0, sizeof(act));
    memset(&exp, 0, sizeof(exp));
    memset(&work, 0, sizeof(work));
    sqlite3_stmt *st = NULL;
    StmtMetrics m1, m2, m3, m4, m5, m_misc;

    /* 9C-1: Unindexed SELECT DISTINCT tag FROM s9_big LIMIT 5 (early stop << 50,000!) */
    {
        CHECK(run_query_capture(db,
            "SELECT DISTINCT tag FROM s9_big LIMIT 5;", &act, &m1) == SQLITE_DONE, "9C-1 done");
        CHECKF(act.nrows == 5 && act.ncols == 1 && strcmp(act.col_names[0], "tag") == 0,
               "9C-1 expected 5x1 col 'tag', got %zux%d", act.nrows, act.ncols);
        for (size_t r = 0; r < 5; r++) {
            CHECKF(act.rows[r].cols[0].type == SQLITE_TEXT &&
                   s9_big_valid_tag((const char *)act.rows[r].cols[0].s),
                   "9C-1 row %zu invalid tag", r);
            for (size_t p = 0; p < r; p++) {
                CHECKF(!oval_equal_strict(&act.rows[r].cols[0], &act.rows[p].cols[0]),
                       "9C-1 duplicate tag \"%s\" at rows %zu and %zu",
                       (const char *)act.rows[r].cols[0].s, p, r);
            }
        }
        CHECKF(m1.fullscan_step >= 5 && m1.fullscan_step <= 100,
               "9C-1 FULLSCAN_STEP expected in [5, 100] (not 50000!), got %d", m1.fullscan_step);
        CHECKF(m1.stream_peak <= 32, "9C-1 STREAM_PEAK expected <= 32, got %d", m1.stream_peak);
        otable_free(&act);
    }

    /* 9C-2: Filtered SELECT DISTINCT grp FROM s9_big WHERE id >= 1000 LIMIT 5 */
    {
        CHECK(run_query_capture(db,
            "SELECT DISTINCT grp FROM s9_big WHERE id >= 1000 LIMIT 5;",
            &act, &m2) == SQLITE_DONE, "9C-2 done");
        CHECKF(act.nrows == 5 && act.ncols == 1 && strcmp(act.col_names[0], "grp") == 0,
               "9C-2 expected 5x1 col 'grp', got %zux%d", act.nrows, act.ncols);
        int64_t seen[5] = { -1, -1, -1, -1, -1 };
        for (size_t r = 0; r < 5; r++) {
            CHECKF(act.rows[r].cols[0].type == SQLITE_INTEGER &&
                   act.rows[r].cols[0].i >= 0 && act.rows[r].cols[0].i <= 9,
                   "9C-2 row %zu invalid grp", r);
            int64_t g = act.rows[r].cols[0].i;
            for (size_t p = 0; p < r; p++) CHECKF(seen[p] != g, "9C-2 duplicate grp %" PRId64, g);
            seen[r] = g;
        }
        CHECKF(m2.fullscan_step >= 5 && m2.fullscan_step <= 100,
               "9C-2 FULLSCAN_STEP expected in [5, 100], got %d", m2.fullscan_step);
        CHECKF(m2.stream_peak <= 32, "9C-2 STREAM_PEAK expected <= 32, got %d", m2.stream_peak);
        otable_free(&act);
    }

    /* 9C-3: Indexed SELECT DISTINCT grp FROM s9_big ORDER BY grp LIMIT 5 */
    {
        const char *c1[1] = { "grp" };
        otable_init(&exp, 1, c1);
        for (int64_t g = 0; g < 5; g++) {
            OVal row[1] = { oval_int(g) };
            otable_push_take(&exp, row);
        }
        CHECK(run_query_capture(db,
            "SELECT DISTINCT grp FROM s9_big ORDER BY grp LIMIT 5;",
            &act, &m3) == SQLITE_DONE, "9C-3 done");
        CHECK(otable_compare(&act, &exp, true, "9C-3 indexed DISTINCT grp ORDER BY grp LIMIT 5"),
              "9C-3 exact 0..4 in order");
        CHECKF(m3.stream_peak <= 32, "9C-3 STREAM_PEAK expected <= 32, got %d", m3.stream_peak);
        CHECKF(m3.sort_count == 0, "9C-3 SORT expected 0, got %d", m3.sort_count);
        otable_free(&act);
        otable_free(&exp);
    }

    /* 9C-4: Ordered DISTINCT with OFFSET & LIMIT */
    {
        const char *c1[1] = { "grp" };
        int present[10] = { 0 };
        for (int64_t id = 1; id <= 500; id++) present[s9_big_grp(id)] = 1;
        otable_init(&work, 1, c1);
        for (int g = 9; g >= 0; g--) {
            if (present[g]) {
                OVal row[1] = { oval_int(g) };
                otable_push_take(&work, row);
            }
        }
        const int p1[1] = { 0 };
        otable_slice_project(&work, 2, 3, p1, 1, c1, &exp); /* 7, 6, 5 */
        CHECK(run_query_capture(db,
            "SELECT DISTINCT grp FROM s9_big WHERE id <= 500 ORDER BY grp DESC LIMIT 3 OFFSET 2;",
            &act, &m4) == SQLITE_DONE, "9C-4 done");
        CHECK(otable_compare(&act, &exp, true, "9C-4 ordered DISTINCT OFFSET 2 LIMIT 3"),
              "9C-4 exact oracle parity (7, 6, 5)");
        CHECKF(m4.sort_count == 0, "9C-4 SORT expected 0, got %d", m4.sort_count);
        CHECKF(m4.stream_peak <= 32, "9C-4 STREAM_PEAK expected <= 32, got %d", m4.stream_peak);
        otable_free(&act);
        otable_free(&exp);
        otable_free(&work);
    }

    /* 9C-5: Join + DISTINCT + LIMIT 5 */
    {
        CHECK(run_query_capture(db,
            "SELECT DISTINCT c.tier FROM orders o JOIN customers c ON o.cust_id = c.id LIMIT 5;",
            &act, &m5) == SQLITE_DONE, "9C-5 done");
        CHECKF(act.nrows == 5 && act.ncols == 1 && strcmp(act.col_names[0], "tier") == 0,
               "9C-5 expected 5x1 col 'tier', got %zux%d", act.nrows, act.ncols);
        int64_t seen[5] = { 0 };
        for (size_t r = 0; r < 5; r++) {
            CHECKF(act.rows[r].cols[0].type == SQLITE_INTEGER &&
                   act.rows[r].cols[0].i >= 1 && act.rows[r].cols[0].i <= 10,
                   "9C-5 row %zu invalid tier", r);
            int64_t t = act.rows[r].cols[0].i;
            for (size_t p = 0; p < r; p++) CHECKF(seen[p] != t, "9C-5 duplicate tier %" PRId64, t);
            seen[r] = t;
        }
        CHECKF(m5.fullscan_step >= 5 && m5.fullscan_step <= 256,
               "9C-5 FULLSCAN_STEP expected in [5, 256] (<< 10000!), got %d", m5.fullscan_step);
        CHECKF(m5.stream_peak <= 32, "9C-5 STREAM_PEAK expected <= 32, got %d", m5.stream_peak);
        otable_free(&act);
    }

    /* 9C-6: Collation (COLLATE NOCASE), NULL, and INT/REAL equivalence in DISTINCT */
    {
        /* Confirm raw table preserves distinct SQLITE_INTEGER (1) and SQLITE_FLOAT (1.0) storage classes */
        CHECK(run_query_capture(db,
            "SELECT id, num FROM dist_edge WHERE id <= 2 ORDER BY id;",
            &act, &m_misc) == SQLITE_DONE, "9C-6 storage class check");
        CHECKF(act.nrows == 2 &&
               act.rows[0].cols[1].type == SQLITE_INTEGER && act.rows[0].cols[1].i == 1 &&
               act.rows[1].cols[1].type == SQLITE_FLOAT && fabs(act.rows[1].cols[1].f - 1.0) <= 1e-12,
               "9C-6 dist_edge must store INT(1) and REAL(1.0) distinctly before DISTINCT");
        otable_free(&act);

        /* SELECT DISTINCT t FROM dist_edge -> exactly 2 rows ('Abc' + NULL) */
        CHECK(run_query_capture(db,
            "SELECT DISTINCT t FROM dist_edge;", &act, &m_misc) == SQLITE_DONE, "9C-6a done");
        CHECKF(act.nrows == 2 && act.ncols == 1,
               "9C-6a expected 2 distinct NOCASE+NULL rows, got %zu", act.nrows);
        int has_abc = 0, has_null = 0;
        for (size_t r = 0; r < act.nrows; r++) {
            if (act.rows[r].cols[0].type == SQLITE_NULL) {
                has_null++;
            } else if (act.rows[r].cols[0].type == SQLITE_TEXT &&
                       s9_is_abc_ci((const char *)act.rows[r].cols[0].s)) {
                has_abc++;
            } else {
                FAILF("9C-6a unexpected value at row %zu", r);
            }
        }
        CHECKF(has_abc == 1 && has_null == 1,
               "9C-6a expected 1 'Abc' + 1 NULL, got abc=%d null=%d", has_abc, has_null);
        otable_free(&act);

        /* SELECT DISTINCT num FROM dist_edge -> exactly 3 rows (1, 2, NULL — 1 & 1.0 deduplicated!) */
        CHECK(run_query_capture(db,
            "SELECT DISTINCT num FROM dist_edge;", &act, &m_misc) == SQLITE_DONE, "9C-6b done");
        CHECKF(act.nrows == 3 && act.ncols == 1,
               "9C-6b expected 3 distinct INT/REAL/NULL rows, got %zu", act.nrows);
        int has_1 = 0, has_2 = 0, has_n = 0;
        for (size_t r = 0; r < act.nrows; r++) {
            const OVal *v = &act.rows[r].cols[0];
            if (v->type == SQLITE_NULL) {
                has_n++;
            } else if ((v->type == SQLITE_INTEGER && v->i == 1) ||
                       (v->type == SQLITE_FLOAT && fabs(v->f - 1.0) <= 1e-12)) {
                has_1++;
            } else if (v->type == SQLITE_INTEGER && v->i == 2) {
                has_2++;
            } else {
                FAILF("9C-6b unexpected num at row %zu (type=%d)", r, v->type);
            }
        }
        CHECKF(has_1 == 1 && has_2 == 1 && has_n == 1,
               "9C-6b expected 1x(1/1.0) + 1x(2) + 1x(NULL), got %d/%d/%d", has_1, has_2, has_n);
        otable_free(&act);

        /* Multi-column DISTINCT combining COLLATE NOCASE + INT/REAL + NULL */
        CHECK(run_query_capture(db,
            "SELECT DISTINCT t, num FROM dist_edge;", &act, &m_misc) == SQLITE_DONE, "9C-6c done");
        CHECKF(act.nrows == 3 && act.ncols == 2,
               "9C-6c expected 3 distinct (t, num) pairs, got %zu", act.nrows);
        int p_abc1 = 0, p_abc2 = 0, p_nn = 0;
        for (size_t r = 0; r < act.nrows; r++) {
            const OVal *vt = &act.rows[r].cols[0];
            const OVal *vn = &act.rows[r].cols[1];
            if (vt->type == SQLITE_NULL && vn->type == SQLITE_NULL) {
                p_nn++;
            } else if (vt->type == SQLITE_TEXT && s9_is_abc_ci((const char *)vt->s) &&
                       ((vn->type == SQLITE_INTEGER && vn->i == 1) ||
                        (vn->type == SQLITE_FLOAT && fabs(vn->f - 1.0) <= 1e-12))) {
                p_abc1++;
            } else if (vt->type == SQLITE_TEXT && s9_is_abc_ci((const char *)vt->s) &&
                       vn->type == SQLITE_INTEGER && vn->i == 2) {
                p_abc2++;
            } else {
                FAILF("9C-6c unexpected (t, num) pair at row %zu", r);
            }
        }
        CHECKF(p_abc1 == 1 && p_abc2 == 1 && p_nn == 1,
               "9C-6c expected 1 each of (abc,1)/(abc,2)/(NULL,NULL), got %d/%d/%d",
               p_abc1, p_abc2, p_nn);
        otable_free(&act);
    }

    /* 9C-7: DISTINCT + unindexed ORDER BY ... LIMIT K AND DISTINCT + ORDER BY unprojected column */
    {
        const char *c1[1] = { "tag" };
        const int p1[1] = { 0 };
        otable_init(&work, 1, c1);
        /* Distinct tags in s9_small: NULL + "st_00".."st_24" */
        {
            OVal rn[1] = { oval_null() };
            otable_push_take(&work, rn);
        }
        for (int i = 0; i < 25; i++) {
            char tb[16]; snprintf(tb, sizeof(tb), "st_%02d", i);
            OVal rt[1] = { oval_text(tb) };
            otable_push_take(&work, rt);
        }

        /* Unindexed ORDER BY tag DESC LIMIT 5 -> st_24..st_20 */
        OOrderSpec sp_desc[1] = { { 0, 1, 0 } };
        otable_sort_stable(&work, sp_desc, 1);
        otable_slice_project(&work, 0, 5, p1, 1, c1, &exp);
        CHECK(run_query_capture(db,
            "SELECT DISTINCT tag FROM s9_small ORDER BY tag DESC LIMIT 5;",
            &act, &m_misc) == SQLITE_DONE, "9C-7a done");
        CHECK(otable_compare(&act, &exp, true, "9C-7a DISTINCT + unindexed ORDER BY tag DESC LIMIT 5"),
              "9C-7a exact top-5 descending distinct tags");
        otable_free(&act);
        otable_free(&exp);

        /* Unindexed ORDER BY tag ASC LIMIT 5 -> NULL, st_00..st_03 */
        OOrderSpec sp_asc[1] = { { 0, 0, 0 } };
        otable_sort_stable(&work, sp_asc, 1);
        otable_slice_project(&work, 0, 5, p1, 1, c1, &exp);
        CHECK(run_query_capture(db,
            "SELECT DISTINCT tag FROM s9_small ORDER BY tag ASC LIMIT 5;",
            &act, &m_misc) == SQLITE_DONE, "9C-7b done");
        CHECK(otable_compare(&act, &exp, true, "9C-7b DISTINCT + unindexed ORDER BY tag ASC LIMIT 5"),
              "9C-7b exact top-5 ascending distinct tags w/ NULL");
        otable_free(&act);
        otable_free(&exp);
        otable_free(&work);

        /* DISTINCT + ORDER BY unprojected column (grp = (id - 1) / 10 -> strictly monotonic with id!) */
        const char *cg[1] = { "grp" };
        otable_init(&exp, 1, cg);
        for (int64_t g = 19; g >= 15; g--) {
            OVal row[1] = { oval_int(g) };
            otable_push_take(&exp, row);
        }
        CHECK(run_query_capture(db,
            "SELECT DISTINCT grp FROM s9_small ORDER BY id DESC LIMIT 5;",
            &act, &m_misc) == SQLITE_DONE, "9C-7c done");
        CHECK(otable_compare(&act, &exp, true, "9C-7c DISTINCT + ORDER BY unprojected id DESC LIMIT 5"),
              "9C-7c exact 19..15 with unprojected ORDER BY");
        otable_free(&act);
        otable_free(&exp);
    }

    /* 9C-8: sqlite3_reset + re-bind + early-reset reuse on DISTINCT, ordered-join & ordered-filter */
    {
        /* Reusable filtered DISTINCT */
        CHECK(sqlite3_prepare_v2(db,
            "SELECT DISTINCT grp FROM s9_big WHERE id >= ?1 LIMIT ?2;",
            -1, &st, NULL) == SQLITE_OK, "9C-8 prep reusable DISTINCT");
        for (int run = 1; run <= 3; run++) {
            int start_id = run * 500;
            int lim = (run == 2) ? 5 : (run + 2);
            int take = (run == 2) ? 2 : lim; /* early reset mid-stream on run 2! */
            sqlite3_bind_int(st, 1, start_id);
            sqlite3_bind_int(st, 2, lim);
            int64_t seen[10];
            int got = 0;
            for (int i = 0; i < take; i++) {
                CHECKF(sqlite3_step(st) == SQLITE_ROW, "9C-8 DISTINCT run %d step %d", run, i);
                int64_t g = sqlite3_column_int64(st, 0);
                CHECKF(g >= 0 && g <= 9, "9C-8 DISTINCT run %d invalid grp %" PRId64, run, g);
                for (int p = 0; p < got; p++) CHECKF(seen[p] != g, "9C-8 DISTINCT run %d dup grp", run);
                seen[got++] = g;
            }
            if (take == lim) CHECK(sqlite3_step(st) == SQLITE_DONE, "9C-8 DISTINCT run done");
            CHECK(sqlite3_reset(st) == SQLITE_OK, "9C-8 DISTINCT reset");
        }
        sqlite3_finalize(st); st = NULL;

        /* Reusable ordered DISTINCT with OFFSET + LIMIT */
        CHECK(sqlite3_prepare_v2(db,
            "SELECT DISTINCT grp FROM s9_big WHERE id <= ?1 ORDER BY grp DESC LIMIT ?2 OFFSET ?3;",
            -1, &st, NULL) == SQLITE_OK, "9C-8 prep reusable ordered DISTINCT");
        for (int run = 1; run <= 3; run++) {
            int off = run;
            int lim = 3;
            int take = (run == 2) ? 1 : lim; /* early reset on run 2! */
            sqlite3_bind_int(st, 1, 500);
            sqlite3_bind_int(st, 2, lim);
            sqlite3_bind_int(st, 3, off);
            for (int i = 0; i < take; i++) {
                CHECKF(sqlite3_step(st) == SQLITE_ROW, "9C-8 ord DISTINCT run %d step %d", run, i);
                int64_t exp_g = 9 - off - i;
                CHECKF(sqlite3_column_int64(st, 0) == exp_g,
                       "9C-8 ord DISTINCT run %d step %d expected %" PRId64, run, i, exp_g);
            }
            if (take == lim) CHECK(sqlite3_step(st) == SQLITE_DONE, "9C-8 ord DISTINCT done");
            CHECK(sqlite3_reset(st) == SQLITE_OK, "9C-8 ord DISTINCT reset");
        }
        sqlite3_finalize(st); st = NULL;

        /* Reusable ordered join (Gap 2) */
        CHECK(sqlite3_prepare_v2(db,
            "SELECT o.id, c.name FROM orders o JOIN customers c ON o.cust_id = c.id "
            "WHERE o.id <= ?1 ORDER BY o.id DESC LIMIT ?2;",
            -1, &st, NULL) == SQLITE_OK, "9C-8 prep reusable ordered join");
        for (int run = 1; run <= 3; run++) {
            int64_t hi = (int64_t)run * 3000;
            int lim = 4;
            int take = (run == 2) ? 2 : lim; /* early reset on run 2! */
            sqlite3_bind_int64(st, 1, hi);
            sqlite3_bind_int(st, 2, lim);
            int64_t prev_oid = hi + 1;
            for (int i = 0; i < take; i++) {
                CHECKF(sqlite3_step(st) == SQLITE_ROW, "9C-8 ord join run %d step %d", run, i);
                int64_t oid = sqlite3_column_int64(st, 0);
                int64_t ecid = s9_order_cust(oid);
                const char *nm = (const char *)sqlite3_column_text(st, 1);
                char enm[32]; snprintf(enm, sizeof(enm), "cust_%04" PRId64, ecid);
                CHECKF(oid <= hi && oid < prev_oid && ecid <= 2000 && nm && strcmp(nm, enm) == 0,
                       "9C-8 ord join run %d step %d mismatch (oid=%" PRId64 ")", run, i, oid);
                prev_oid = oid;
            }
            if (take == lim) CHECK(sqlite3_step(st) == SQLITE_DONE, "9C-8 ord join done");
            CHECKF(sqlite3_stmt_status(st, SQLITE_STMTSTATUS_SORT, 0) == 0,
                   "9C-8 ord join run %d SORT != 0", run);
            CHECK(sqlite3_reset(st) == SQLITE_OK, "9C-8 ord join reset");
        }
        sqlite3_finalize(st); st = NULL;

        /* Reusable filtered ordered scan (Gap 1) */
        CHECK(sqlite3_prepare_v2(db,
            "SELECT id, tag FROM s9_big WHERE tag = ?1 ORDER BY id DESC LIMIT ?2;",
            -1, &st, NULL) == SQLITE_OK, "9C-8 prep reusable ordered filter");
        static const char *const tags[3] = { "tail", "hit", "hit_g7" };
        static const int64_t first_ids[3] = { 49990, 49995, 49998 };
        for (int run = 0; run < 3; run++) {
            int lim = 3;
            int take = (run == 1) ? 2 : lim;
            sqlite3_bind_text(st, 1, tags[run], -1, SQLITE_STATIC);
            sqlite3_bind_int(st, 2, lim);
            int64_t prev_id = 50001;
            for (int i = 0; i < take; i++) {
                CHECKF(sqlite3_step(st) == SQLITE_ROW, "9C-8 ord filter run %d step %d", run, i);
                int64_t id = sqlite3_column_int64(st, 0);
                const char *tg = (const char *)sqlite3_column_text(st, 1);
                CHECKF(id < prev_id && (i > 0 || id == first_ids[run]) && tg && strcmp(tg, tags[run]) == 0,
                       "9C-8 ord filter run %d step %d mismatch", run, i);
                prev_id = id;
            }
            if (take == lim) CHECK(sqlite3_step(st) == SQLITE_DONE, "9C-8 ord filter done");
            CHECKF(sqlite3_stmt_status(st, SQLITE_STMTSTATUS_SORT, 0) == 0,
                   "9C-8 ord filter run %d SORT != 0", run);
            CHECK(sqlite3_reset(st) == SQLITE_OK, "9C-8 ord filter reset");
        }
        sqlite3_finalize(st); st = NULL;
    }

    printf("    [PASS] 9C: Streaming DISTINCT (unidx=%d filt=%d idx_sort=0 off_sort=0 join=%d, NOCASE/NULL/INT=REAL, TopK/unproj, reuse)\n",
           m1.fullscan_step, m2.fullscan_step, m5.fullscan_step);

    if (!s9c_cooperative_yield_distinct_join()) ok = 0;

cleanup:
    if (st) sqlite3_finalize(st);
    otable_free(&act);
    otable_free(&exp);
    otable_free(&work);
    return ok;
}

static int s9d_zero_copy_pinned_leaf_spans(sqlite3 *db) {
    int ok = 1;
    sqlite3_stmt *st = NULL;
    CHECK(exec_sql_db(db, "CREATE TABLE s9_zc (id INTEGER PRIMARY KEY, t1 TEXT, t2 TEXT, b BLOB);") == SQLITE_OK,
          "create s9_zc");
    CHECK(exec_sql_db(db, "BEGIN;") == SQLITE_OK, "begin s9_zc");
    CHECK(sqlite3_prepare_v2(db, "INSERT INTO s9_zc VALUES (?1, ?2, ?3, ?4);", -1, &st, NULL) == SQLITE_OK,
          "prep ins s9_zc");
    char big[600];
    memset(big, 'Z', sizeof(big) - 1);
    big[sizeof(big) - 1] = '\0';
    for (int i = 1; i <= 40; i++) {
        char a[64];
        snprintf(a, sizeof(a), "row_%03d_alpha", i);
        uint8_t blob[6] = { (uint8_t)'B', 0x00, (uint8_t)i, 0x00, (uint8_t)(i ^ 0x5A), 0xFF };
        sqlite3_bind_int(st, 1, i);
        if (i == 5) {
            sqlite3_bind_text(st, 2, "", 0, SQLITE_STATIC);
            sqlite3_bind_null(st, 3);
            sqlite3_bind_blob(st, 4, "", 0, SQLITE_STATIC);
        } else if (i == 10) {
            sqlite3_bind_text(st, 2, big, (int)(sizeof(big) - 1), SQLITE_STATIC);
            sqlite3_bind_text(st, 3, big, (int)(sizeof(big) - 1), SQLITE_STATIC);
            sqlite3_bind_blob(st, 4, blob, sizeof(blob), SQLITE_TRANSIENT);
        } else {
            sqlite3_bind_text(st, 2, a, -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(st, 3, a, -1, SQLITE_TRANSIENT);
            sqlite3_bind_blob(st, 4, blob, sizeof(blob), SQLITE_TRANSIENT);
        }
        CHECK(sqlite3_step(st) == SQLITE_DONE, "ins s9_zc row");
        sqlite3_reset(st);
    }
    sqlite3_finalize(st); st = NULL;
    CHECK(exec_sql_db(db, "COMMIT;") == SQLITE_OK, "commit s9_zc");

    /* 1. Verify true 0-copy pinned leaf pointers via sqlite3_column_text_span + sqlite3_column_blob */
    CHECK(sqlite3_prepare_v2(db, "SELECT id, t1, t2, b FROM s9_zc;", -1, &st, NULL) == SQLITE_OK,
          "prep zc scan");
    const char *prev_t1 = NULL;
    int contiguous_pairs = 0;
    int rows = 0;
    while (sqlite3_step(st) == SQLITE_ROW) {
        rows++;
        int id = sqlite3_column_int(st, 0);
        const char *p1 = NULL, *p2 = NULL, *pb = NULL, *pid = NULL;
        size_t l1 = 0, l2 = 0, lb = 0, lid = 0;
        int h1 = sqlite3_column_text_span(st, 1, &p1, &l1);
        int h2 = sqlite3_column_text_span(st, 2, &p2, &l2);
        int hb = sqlite3_column_text_span(st, 3, &pb, &lb);
        int hid = sqlite3_column_text_span(st, 0, &pid, &lid);
        CHECK(hid == 1 && pid != NULL && lid >= 1, "zc int->span fallback");
        const void *blob_p = sqlite3_column_blob(st, 3);
        int blob_n = sqlite3_column_bytes(st, 3);
        if (id == 5) {
            CHECK(h1 == 1 && l1 == 0, "zc empty text span");
            CHECK(h2 == 0 && p2 == NULL && l2 == 0, "zc null span");
            CHECK(hb == 1 && lb == 0 && blob_n == 0, "zc empty blob");
        } else {
            CHECK(h1 == 1 && p1 != NULL && l1 > 0, "zc non-empty t1 span");
            CHECK(h2 == 1 && p2 != NULL && l2 == l1, "zc non-empty t2 span");
            CHECK(hb == 1 && pb == (const char *)blob_p && lb == 6 && blob_n == 6,
                  "zc blob span matches sqlite3_column_blob pointer");
            CHECK((uint8_t)pb[0] == 'B' && (uint8_t)pb[1] == 0 && (uint8_t)pb[2] == (uint8_t)id &&
                  (uint8_t)pb[3] == 0 && (uint8_t)pb[5] == 0xFF, "zc embedded-NUL blob bytes exact");
            /* Inside a pinned B+Tree leaf, t1 and t2 are packed right next to each other! */
            CHECK((uintptr_t)p2 > (uintptr_t)p1 && (uintptr_t)p2 - (uintptr_t)p1 == l1,
                  "zc t1 & t2 contiguous inside pinned BLeaf.payload");
            if (prev_t1 && (uintptr_t)p1 > (uintptr_t)prev_t1 &&
                (uintptr_t)p1 - (uintptr_t)prev_t1 < 2048) {
                contiguous_pairs++;
            }
            prev_t1 = p1;
        }
        /* Now verify lazy NUL-termination AND cross-column pointer stability of sqlite3_column_text */
        const unsigned char *nt1 = sqlite3_column_text(st, 1);
        const unsigned char *nt2 = sqlite3_column_text(st, 2);
        if (id != 5) {
            CHECK(nt1 != NULL && nt1[l1] == '\0' && strlen((const char *)nt1) == l1,
                  "zc sqlite3_column_text t1 NUL-terminated");
            CHECK(nt2 != NULL && nt2[l2] == '\0' && strlen((const char *)nt2) == l2,
                  "zc sqlite3_column_text t2 NUL-terminated");
            /* Verify nt1 remained valid & equal to nt2 after materializing nt2! */
            CHECK(memcmp(nt1, nt2, l1) == 0, "zc nt1 pointer-stable after reading nt2");
            /* Also verify sqlite3_column_value yields a valid NUL-terminated value */
            sqlite3_value *sv = sqlite3_column_value(st, 1);
            CHECK(sv != NULL && sqlite3_value_bytes(sv) == (int)l1 &&
                  memcmp(sqlite3_value_text(sv), nt1, l1 + 1) == 0,
                  "zc sqlite3_column_value NUL-safe");
        }
    }
    CHECK(rows == 40, "zc scanned all 40 rows");
    CHECK(contiguous_pairs >= 20, "zc consecutive rows share contiguous pinned BLeaf.payload");
    sqlite3_finalize(st); st = NULL;

    /* 2. Verify db_column_text_span on db_stmt * */
    db_engine *eng = NULL;
    db_conn *conn = NULL;
    db_stmt *dst = NULL;
    CHECK(db_engine_open(":memory:", 0, &eng) == DB_OK, "zc db_engine_open");
    CHECK(db_conn_open(eng, NULL, &conn) == DB_OK, "zc db_conn_open");
    CHECK(db_exec(conn, "CREATE TABLE z (id INTEGER PRIMARY KEY, s TEXT); INSERT INTO z VALUES (1,'hello'),(2,'world');", NULL) == DB_OK,
          "zc db_exec seed");
    CHECK(db_prepare(conn, "SELECT s FROM z WHERE id >= 1;", -1, &dst, NULL) == DB_OK, "zc db_prepare");
    const char *sp = NULL; size_t sl = 0;
    CHECK(db_step_blocking(dst) == DB_ROW, "zc db_step 1");
    CHECK(db_column_text_span(dst, 0, &sp, &sl) == 1 && sl == 5 && memcmp(sp, "hello", 5) == 0,
          "zc db_column_text_span row 1");
    const char *sp1 = sp;
    CHECK(db_step_blocking(dst) == DB_ROW, "zc db_step 2");
    CHECK(db_column_text_span(dst, 0, &sp, &sl) == 1 && sl == 5 && memcmp(sp, "world", 5) == 0,
          "zc db_column_text_span row 2");
    CHECK((uintptr_t)sp > (uintptr_t)sp1 && (uintptr_t)sp - (uintptr_t)sp1 < 64,
          "zc db_column_text_span row 1 & 2 share pinned BLeaf.payload");
    CHECK(db_step_blocking(dst) == DB_DONE, "zc db_step done");
    db_finalize(dst);
    db_conn_close(conn);
    db_engine_close(eng);

    printf("    [PASS] 9D: 0-copy pinned BLeaf spans (contiguous=%d/38, NUL-stable dual TEXT, embedded-NUL BLOB, db_column_text_span)\n",
           contiguous_pairs);
cleanup:
    if (st) sqlite3_finalize(st);
    return ok;
}

static int s9_distinct_keys(sqlite3 *db) {
    int ok = 1;
    sqlite3_stmt *st = NULL;
    /* Exercise both ends of the small-key bitmap, signed overflow in
     * the range test, numeric equality across storage classes and reset. */
    static const int64_t keys[] = {-1025, -1024, -1, 0, 1023, 1024, INT64_MAX};
    CHECK(exec_sql_db(db, "CREATE TABLE s9_keys(v);"
                         "INSERT INTO s9_keys VALUES (-1025),(-1024),(-1),(0.0),(1023),"
                         "(1024),(9223372036854775807),('0'),(NULL),"
                         "(-1025),(-1024.0),(-1),(0),(1023),(1024),"
                         "(9223372036854775807),('0'),(NULL);") == SQLITE_OK, "seed distinct keys");
    CHECK(sqlite3_prepare_v2(db, "SELECT DISTINCT v FROM s9_keys WHERE rowid>0",
                             -1, &st, NULL) == SQLITE_OK, "prepare distinct keys");
    for (int pass = 0; pass < 2; ++pass) {
        int seen[9] = {0}, rc;
        while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
            int type = sqlite3_column_type(st, 0);
            int slot = -1;
            if (type == SQLITE_NULL) slot = 8;
            else if (type == SQLITE_TEXT) {
                CHECK(sqlite3_column_bytes(st, 0) == 1 && sqlite3_column_text(st, 0)[0] == '0',
                      "text zero stays distinct");
                slot = 7;
            } else {
                int64_t value = sqlite3_column_int64(st, 0);
                for (int i = 0; i < 7; ++i) if (value == keys[i]) slot = i;
            }
            CHECK(slot >= 0 && !seen[slot], "each distinct key occurs once");
            seen[slot] = 1;
        }
        CHECK(rc == SQLITE_DONE, "distinct keys completed");
        CHECK(sqlite3_stmt_status(st, SQLITE_STMTSTATUS_ENGINE, 0) == 2, "stream distinct keys");
        for (int i = 0; i < 9; ++i) CHECK(seen[i], "all distinct keys present");
        CHECK(sqlite3_reset(st) == SQLITE_OK, "reset distinct keys");
    }
cleanup:
    if (st) sqlite3_finalize(st);
    return ok;
}

static int s9_numeric_projection(sqlite3 *db) {
    int ok = 1;
    sqlite3_stmt *st = NULL;
    /* Change the storage class of the same input between pulls. The
     * integer primary key deliberately occupies the middle column. */
    CHECK(exec_sql_db(db, "CREATE TABLE s9_num(a, id INTEGER PRIMARY KEY, b);"
                          "INSERT INTO s9_num VALUES (7,1,3),(1.25,2,0),('4',3,2),"
                          "(NULL,4,2),(9223372036854775807,5,1);") == SQLITE_OK, "seed numeric rows");
    CHECK(sqlite3_prepare_v2(db, "SELECT id,a*2+b,a/b,b-a FROM s9_num ORDER BY id",
                             -1, &st, NULL) == SQLITE_OK, "prepare numeric projections");
    CHECK(sqlite3_data_count(st) == 0 && sqlite3_column_type(st, 0) == SQLITE_NULL,
          "no result cells before stepping");
    CHECK(sqlite3_step(st) == SQLITE_ROW && sqlite3_column_type(st, 1) == SQLITE_INTEGER &&
          sqlite3_column_int64(st, 1) == 17 && sqlite3_column_int64(st, 2) == 2 &&
          sqlite3_column_int64(st, 3) == -4, "integer arithmetic");
    CHECK(sqlite3_stmt_status(st, SQLITE_STMTSTATUS_ENGINE, 0) == 2, "stream numeric projections");
    CHECK(sqlite3_data_count(st) == 4 && sqlite3_column_type(st, -1) == SQLITE_NULL &&
          sqlite3_column_type(st, 4) == SQLITE_NULL, "visible row and column bounds");
    CHECK(sqlite3_step(st) == SQLITE_ROW && sqlite3_column_type(st, 1) == SQLITE_FLOAT &&
          sqlite3_column_double(st, 1) == 2.5 && sqlite3_column_type(st, 2) == SQLITE_NULL &&
          sqlite3_column_double(st, 3) == -1.25, "mixed arithmetic and division by zero");
    CHECK(sqlite3_step(st) == SQLITE_ROW && sqlite3_column_int64(st, 1) == 10 &&
          sqlite3_column_int64(st, 2) == 2, "numeric text fallback");
    CHECK(sqlite3_step(st) == SQLITE_ROW && sqlite3_column_type(st, 1) == SQLITE_NULL &&
          sqlite3_column_type(st, 2) == SQLITE_NULL, "NULL propagation");
    CHECK(sqlite3_step(st) == SQLITE_ROW && sqlite3_column_type(st, 1) == SQLITE_FLOAT &&
          sqlite3_column_double(st, 1) == 0x1p64 && sqlite3_column_int64(st, 2) == INT64_MAX,
          "overflow promotion and exact integer division");
    CHECK(sqlite3_step(st) == SQLITE_DONE, "end numeric projections");
    CHECK(sqlite3_data_count(st) == 0 && sqlite3_column_text(st, 1) == NULL,
          "no cells after exhaustion");
    CHECK(sqlite3_reset(st) == SQLITE_OK && sqlite3_step(st) == SQLITE_ROW &&
          sqlite3_reset(st) == SQLITE_OK && sqlite3_column_type(st, 1) == SQLITE_NULL,
          "early reset hides the current row");
    sqlite3_finalize(st); st = NULL;

    CHECK(exec_sql_db(db, "ALTER TABLE s9_num ADD COLUMN label TEXT;"
                          "INSERT INTO s9_num VALUES (8,6,1,'ok');") == SQLITE_OK, "extend numeric rows");
    CHECK(sqlite3_prepare_v2(db, "SELECT id,label FROM s9_num WHERE label IS NULL ORDER BY id",
                             -1, &st, NULL) == SQLITE_OK, "prepare sparse scan");
    for (int id = 1; id <= 5; ++id) {
        CHECK(sqlite3_step(st) == SQLITE_ROW && sqlite3_column_int(st, 0) == id &&
              sqlite3_column_type(st, 1) == SQLITE_NULL, "missing trailing column and rowid alias");
    }
    CHECK(sqlite3_stmt_status(st, SQLITE_STMTSTATUS_ENGINE, 0) == 2, "stream sparse scan");
    CHECK(sqlite3_step(st) == SQLITE_DONE, "sparse scan excludes present value");
    sqlite3_finalize(st); st = NULL;

    /* Read the new row first. A missing column in an older record must
     * overwrite the preceding payload, even for a reordered projection. */
    CHECK(sqlite3_prepare_v2(db, "SELECT label,b,id AS k,b FROM s9_num ORDER BY id DESC",
                             -1, &st, NULL) == SQLITE_OK, "prepare reordered projection");
    for (int id = 6; id >= 1; --id) {
        CHECK(sqlite3_step(st) == SQLITE_ROW && sqlite3_column_int(st, 2) == id &&
              sqlite3_column_int(st, 1) == sqlite3_column_int(st, 3), "reordered and repeated columns");
        CHECK(id == 6 ? sqlite3_column_bytes(st, 0) == 2 : sqlite3_column_type(st, 0) == SQLITE_NULL,
              "missing projected column clears the previous value");
    }
    CHECK(sqlite3_stmt_status(st, SQLITE_STMTSTATUS_ENGINE, 0) == 2, "stream reordered projection");
    CHECK(sqlite3_step(st) == SQLITE_DONE, "reordered projection done");
    sqlite3_finalize(st); st = NULL;

    CHECK(sqlite3_prepare_v2(db, "SELECT * FROM s9_num ORDER BY id DESC", -1, &st, NULL) == SQLITE_OK,
          "prepare identity projection");
    CHECK(sqlite3_step(st) == SQLITE_ROW && sqlite3_column_int(st, 1) == 6 &&
          sqlite3_column_type(st, 3) == SQLITE_TEXT && sqlite3_column_bytes(st, 3) == 2 &&
          !memcmp(sqlite3_column_text(st, 3), "ok", 2), "identity projection borrows current record");
    CHECK(sqlite3_stmt_status(st, SQLITE_STMTSTATUS_ENGINE, 0) == 2, "stream identity projection");
    CHECK(sqlite3_step(st) == SQLITE_ROW && sqlite3_column_int(st, 1) == 5 &&
          sqlite3_column_int64(st, 0) == INT64_MAX && sqlite3_column_type(st, 3) == SQLITE_NULL,
          "identity projection of old record");
    sqlite3_finalize(st); st = NULL;

    CHECK(exec_sql_db(db, "UPDATE s9_num SET label='aBcdefghijkLmnOpQrs' WHERE id=6") == SQLITE_OK,
          "seed long text");
    CHECK(sqlite3_prepare_v2(db, "SELECT upper(label),lower(label),lower(upper(label)) "
                             "FROM s9_num ORDER BY id DESC", -1, &st, NULL) == SQLITE_OK,
          "prepare text projections");
    CHECK(sqlite3_step(st) == SQLITE_ROW && sqlite3_stmt_status(st, SQLITE_STMTSTATUS_ENGINE, 0) == 2,
          "stream text projections");
    for (int i = 0; i < 3; ++i) {
        const char *expected = i ? "abcdefghijklmnopqrs" : "ABCDEFGHIJKLMNOPQRS";
        CHECK(sqlite3_column_bytes(st, i) == 19 &&
              !strcmp((const char *)sqlite3_column_text(st, i), expected), "case conversion and terminator");
    }
    CHECK(sqlite3_step(st) == SQLITE_ROW && sqlite3_column_type(st, 0) == SQLITE_NULL,
          "NULL propagates after scratch reuse");
cleanup:
    if (st) sqlite3_finalize(st);
    return ok;
}

static int s9e_streaming_aggregates(sqlite3 *db) {
    int ok = 1;
    sqlite3_stmt *st = NULL;
    db_engine *eng = NULL;
    db_worker *w = NULL;
    db_conn *dc = NULL;
    db_stmt *ds = NULL;

    /* 1. Single-table GROUP BY + HAVING + ORDER BY alias DESC LIMIT K OFFSET M (NTopK -> NAgg -> NTableScan) */
    {
        CHECK(sqlite3_prepare_v2(db,
            "SELECT grp % 5 AS bkt, COUNT(*) AS cnt, COUNT(nval), SUM(nval), TOTAL(nval), AVG(nval), MIN(tag), MAX(tag) "
            "FROM s9_big WHERE id <= 500 GROUP BY grp % 5 HAVING COUNT(*) > 0 ORDER BY cnt DESC, bkt ASC LIMIT 3 OFFSET 1;",
            -1, &st, NULL) == SQLITE_OK, "9E prep single-tbl group by");
        int rows = 0;
        int64_t prev_cnt = INT64_MAX;
        while (sqlite3_step(st) == SQLITE_ROW) {
            if (rows == 0) {
                CHECK(sqlite3_stmt_status(st, SQLITE_STMTSTATUS_ENGINE, 0) == 2, "9E single-tbl group by ENG=2");
            }
            int64_t cnt = sqlite3_column_int64(st, 1);
            int64_t cnv = sqlite3_column_int64(st, 2);
            double tot = sqlite3_column_double(st, 4);
            double avg = sqlite3_column_double(st, 5);
            const char *mn = (const char *)sqlite3_column_text(st, 6);
            const char *mx = (const char *)sqlite3_column_text(st, 7);
            CHECK(cnt <= prev_cnt && cnt > 0 && cnv > 0 && cnv <= cnt, "9E counts valid");
            CHECK(tot > 0.0 && avg > 0.0 && mn && mx && strcmp(mn, mx) <= 0, "9E sum/avg/min/max valid");
            prev_cnt = cnt;
            rows++;
        }
        CHECK(rows == 3, "9E single-tbl LIMIT 3 OFFSET 1 got 3 rows");
        /* Reuse via sqlite3_reset */
        CHECK(sqlite3_reset(st) == SQLITE_OK, "9E reset reuse");
        int rows2 = 0;
        while (sqlite3_step(st) == SQLITE_ROW) rows2++;
        CHECK(rows2 == 3, "9E reset reuse got 3 rows");
        sqlite3_finalize(st); st = NULL;
    }

    /* 2. Multi-table JOIN + GROUP BY streaming in O(G) memory (10 tiers out of 10,000 orders!) */
    {
        CHECK(sqlite3_prepare_v2(db,
            "SELECT c.tier, COUNT(*), SUM(o.amt) AS total_amt "
            "FROM orders o JOIN customers c ON o.cust_id = c.id "
            "GROUP BY c.tier HAVING SUM(o.amt) > 0 ORDER BY total_amt DESC LIMIT 10;",
            -1, &st, NULL) == SQLITE_OK, "9E prep join+group by");
        int rows = 0;
        int64_t grand_cnt = 0;
        int64_t grand_sum = 0;
        int64_t prev_sum = INT64_MAX;
        while (sqlite3_step(st) == SQLITE_ROW) {
            if (rows == 0) {
                CHECK(sqlite3_stmt_status(st, SQLITE_STMTSTATUS_ENGINE, 0) == 2, "9E join+group by ENG=2");
            }
            int64_t cnt = sqlite3_column_int64(st, 1);
            int64_t sm  = sqlite3_column_int64(st, 2);
            CHECK(sm <= prev_sum, "9E join+group by DESC order");
            prev_sum = sm;
            grand_cnt += cnt;
            grand_sum += sm;
            rows++;
        }
        int peak = sqlite3_stmt_status(st, SQLITE_STMTSTATUS_STREAM_PEAK, 0);
        sqlite3_finalize(st); st = NULL;
        int64_t exp_cnt = 0, exp_sum = 0;
        for (int64_t oid = 1; oid <= 10000; oid++) {
            if (s9_order_cust(oid) <= 2000) { exp_cnt++; exp_sum += oid * 10; }
        }
        CHECK(rows == 10, "9E join+group by 10 tiers");
        CHECKF(grand_cnt == exp_cnt, "9E join+group by grand_cnt=%" PRId64 " != %" PRId64, grand_cnt, exp_cnt);
        CHECKF(grand_sum == exp_sum, "9E join+group by grand_sum=%" PRId64 " != %" PRId64, grand_sum, exp_sum);
        CHECKF(peak <= 64, "9E join+group by O(G) peak=%d > 64", peak);
    }

    /* 3. NOCASE GROUP BY + empty-input ungrouped HAVING + bare rep column */
    {
        CHECK(sqlite3_prepare_v2(db,
            "SELECT t, COUNT(*), SUM(num) FROM dist_edge WHERE id >= 1 GROUP BY t HAVING COUNT(*) >= 1;",
            -1, &st, NULL) == SQLITE_OK, "9E prep nocase group by");
        int rows = 0;
        int saw_null = 0, saw_abc = 0;
        while (sqlite3_step(st) == SQLITE_ROW) {
            if (rows == 0) {
                CHECK(sqlite3_stmt_status(st, SQLITE_STMTSTATUS_ENGINE, 0) == 2, "9E nocase group by ENG=2");
            }
            if (sqlite3_column_type(st, 0) == SQLITE_NULL) {
                CHECK(sqlite3_column_int64(st, 1) == 2 && sqlite3_column_type(st, 2) == SQLITE_NULL,
                      "9E NULL group count=2 sum=NULL");
                saw_null = 1;
            } else {
                const char *s = (const char *)sqlite3_column_text(st, 0);
                CHECK(s && strcmp(s, "Abc") == 0 && sqlite3_column_int64(st, 1) == 3 &&
                      sqlite3_column_type(st, 2) == SQLITE_FLOAT && sqlite3_column_double(st, 2) == 4.0,
                      "9E NOCASE Abc group count=3 sum=4.0");
                saw_abc = 1;
            }
            rows++;
        }
        sqlite3_finalize(st); st = NULL;
        CHECK(rows == 2 && saw_null && saw_abc, "9E NOCASE group by exact 2 groups");

        /* Empty-input ungrouped with HAVING (both pass and reject) */
        CHECK(sqlite3_prepare_v2(db,
            "SELECT COUNT(*), SUM(id), TOTAL(id), tag FROM s9_small WHERE id < 0 HAVING COUNT(*) = 0;",
            -1, &st, NULL) == SQLITE_OK, "9E empty ungrouped pass");
        CHECK(sqlite3_step(st) == SQLITE_ROW, "9E empty ungrouped emits 1 row");
        CHECK(sqlite3_stmt_status(st, SQLITE_STMTSTATUS_ENGINE, 0) == 2, "9E empty ungrouped ENG=2");
        CHECK(sqlite3_column_int64(st, 0) == 0 && sqlite3_column_type(st, 1) == SQLITE_NULL &&
              sqlite3_column_double(st, 2) == 0.0 && sqlite3_column_type(st, 3) == SQLITE_NULL,
              "9E empty ungrouped values (0, NULL, 0.0, NULL)");
        CHECK(sqlite3_step(st) == SQLITE_DONE, "9E empty ungrouped done");
        sqlite3_finalize(st); st = NULL;

        CHECK(sqlite3_prepare_v2(db,
            "SELECT COUNT(*) FROM s9_small WHERE id < 0 HAVING COUNT(*) > 0;",
            -1, &st, NULL) == SQLITE_OK, "9E empty ungrouped reject");
        CHECK(sqlite3_step(st) == SQLITE_DONE, "9E empty ungrouped HAVING rejects");
        sqlite3_finalize(st); st = NULL;
    }

    /* 4. SUM() exact i64 overflow -> SQLITE_ERROR "integer overflow" vs float promotion */
    {
        CHECK(exec_sql_db(db,
            "CREATE TABLE agg_ovf (g INT, v NUMERIC);"
            "INSERT INTO agg_ovf VALUES (1, 9223372036854775807), (1, 1), (2, 9223372036854775807), (2, 1.5);") == SQLITE_OK,
            "9E seed agg_ovf");
        CHECK(sqlite3_prepare_v2(db,
            "SELECT g, SUM(v) FROM agg_ovf WHERE g = 1 GROUP BY g;", -1, &st, NULL) == SQLITE_OK,
            "9E prep ovf err");
        CHECK(sqlite3_step(st) == SQLITE_ERROR, "9E SUM overflow returns SQLITE_ERROR");
        CHECK(sqlite3_stmt_status(st, SQLITE_STMTSTATUS_ENGINE, 0) == 2, "9E SUM overflow ENG=2");
        CHECK(strstr(sqlite3_errmsg(db), "integer overflow") != NULL, "9E SUM overflow errmsg");
        sqlite3_finalize(st); st = NULL;

        CHECK(sqlite3_prepare_v2(db,
            "SELECT g, SUM(v) FROM agg_ovf WHERE g = 2 GROUP BY g;", -1, &st, NULL) == SQLITE_OK,
            "9E prep ovf float");
        CHECK(sqlite3_step(st) == SQLITE_ROW, "9E SUM float promotion succeeds");
        CHECK(sqlite3_stmt_status(st, SQLITE_STMTSTATUS_ENGINE, 0) == 2, "9E SUM float promotion ENG=2");
        CHECK(sqlite3_column_type(st, 1) == SQLITE_FLOAT && sqlite3_column_double(st, 1) > 9e18,
              "9E SUM float promotion value");
        CHECK(sqlite3_step(st) == SQLITE_DONE, "9E SUM float promotion done");
        sqlite3_finalize(st); st = NULL;
    }

    /* 5. UNION ALL with GROUP BY branch streaming natively + cooperative DB_YIELD mid-aggregate build */
    {
        CHECK(sqlite3_prepare_v2(db,
            "SELECT grp, COUNT(*) FROM s9_small WHERE grp < 3 GROUP BY grp "
            "UNION ALL "
            "SELECT grp, COUNT(*) FROM s9_small WHERE grp >= 18 GROUP BY grp;",
            -1, &st, NULL) == SQLITE_OK, "9E prep union all group by");
        int rows = 0;
        int64_t total_c = 0;
        while (sqlite3_step(st) == SQLITE_ROW) {
            if (rows == 0) {
                CHECK(sqlite3_stmt_status(st, SQLITE_STMTSTATUS_ENGINE, 0) == 2, "9E union all group by ENG=2");
            }
            total_c += sqlite3_column_int64(st, 1);
            rows++;
        }
        sqlite3_finalize(st); st = NULL;
        CHECK(rows == 5 && total_c == 50, "9E union all group by 5 groups / 50 rows");

        /* Cooperative db_worker(32) DB_YIELD mid-aggregate build */
        CHECK(db_engine_open(":memory:", 0, &eng) == DB_OK, "9E coop eng");
        w = db_worker_create(32);
        CHECK(w != NULL, "9E coop worker");
        CHECK(db_conn_open(eng, w, &dc) == DB_OK, "9E coop conn");
        CHECK(db_exec(dc, "CREATE TABLE ca (id INTEGER PRIMARY KEY, g INT, v INT);", NULL) == DB_OK, "9E coop tbl");
        CHECK(db_begin(dc, DB_READ_WRITE) == DB_OK, "9E coop begin");
        CHECK(db_prepare(dc, "INSERT INTO ca VALUES (?1, ?2, ?3);", -1, &ds, NULL) == DB_OK, "9E coop ins");
        for (int i = 1; i <= 400; i++) {
            db_bind_int64(ds, 1, i);
            db_bind_int64(ds, 2, i % 8);
            db_bind_int64(ds, 3, i);
            CHECK(db_step_blocking(ds) == DB_DONE, "9E coop ins row");
            db_reset(ds);
        }
        db_finalize(ds); ds = NULL;
        CHECK(db_commit(dc) == DB_OK, "9E coop commit");

        CHECK(db_prepare(dc, "SELECT g, COUNT(*), SUM(v) FROM ca GROUP BY g HAVING COUNT(*) = 50;", -1, &ds, NULL) == DB_OK,
              "9E coop agg prep");
        int yields = 0, arows = 0;
        int64_t asum = 0;
        for (;;) {
            int rc = db_step(ds);
            if (rc == DB_YIELD) { yields++; continue; }
            if (rc == DB_ROW) { arows++; asum += db_column_int64(ds, 2); continue; }
            CHECK(rc == DB_DONE, "9E coop agg done");
            break;
        }
        CHECKF(yields >= 8, "9E coop agg yielded %d >= 8 times mid-build", yields);
        CHECK(arows == 8 && asum == 400LL * 401LL / 2LL, "9E coop agg exact 8 groups & sum=80200");
        db_finalize(ds); ds = NULL;
        db_conn_close(dc); dc = NULL;
        db_worker_destroy(w); w = NULL;
        db_engine_close(eng); eng = NULL;

        printf("    [PASS] 9E: Bedrock NAgg streaming aggregates (ENG=2, join+GROUP BY peak<=64, NOCASE/empty/overflow/UNION ALL, DB_YIELD=%d)\n",
               yields);
    }

cleanup:
    if (st) sqlite3_finalize(st);
    if (ds) db_finalize(ds);
    if (dc) db_conn_close(dc);
    if (w) db_worker_destroy(w);
    if (eng) db_engine_close(eng);
    return ok;
}

static int suite_9_ordered_filter_join_distinct(void) {
    int ok = 1;
    sqlite3 *db = NULL;
    sqlite3_stmt *st = NULL;

    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK, "open :memory:");
    CHECK(exec_sql_db(db,
        "CREATE TABLE s9_big (id INTEGER PRIMARY KEY, k INT, grp INT, tag TEXT, nval INT);"
        "CREATE INDEX idx_s9_k ON s9_big(k);"
        "CREATE INDEX idx_s9_grp_k ON s9_big(grp, k DESC);"
        "CREATE INDEX idx_s9_nval ON s9_big(nval);"
        "CREATE TABLE tiers (id INTEGER PRIMARY KEY, label TEXT);"
        "CREATE TABLE customers (id INTEGER PRIMARY KEY, tier INT, name TEXT);"
        "CREATE INDEX idx_cust_tier ON customers(tier);"
        "CREATE TABLE orders (id INTEGER PRIMARY KEY, cust_id INT, amt INT, note TEXT);"
        "CREATE INDEX idx_ord_cust ON orders(cust_id);"
        "CREATE TABLE s9_nat_l (id INTEGER PRIMARY KEY, lval TEXT);"
        "CREATE TABLE s9_nat_r (id INTEGER PRIMARY KEY, rval TEXT);"
        "CREATE TABLE dist_edge (id INTEGER PRIMARY KEY, t TEXT COLLATE NOCASE, num BLOB);"
        "CREATE TABLE s9_small (id INTEGER PRIMARY KEY, grp INT, tag TEXT);") == SQLITE_OK,
        "create Suite 9 schema");

    CHECK(exec_sql_db(db, "BEGIN;") == SQLITE_OK, "begin seed s9");

    /* Seed s9_big (50,000 rows) */
    CHECK(sqlite3_prepare_v2(db, "INSERT INTO s9_big VALUES (?1, ?2, ?3, ?4, ?5);", -1, &st, NULL) == SQLITE_OK,
          "prep s9_big");
    for (int64_t id = 1; id <= 50000; id++) {
        char tag[24];
        s9_big_tag(id, tag, sizeof(tag));
        int is_null = 0;
        int64_t nv = s9_big_nval(id, &is_null);
        sqlite3_bind_int64(st, 1, id);
        sqlite3_bind_int64(st, 2, id);
        sqlite3_bind_int64(st, 3, s9_big_grp(id));
        sqlite3_bind_text(st, 4, tag, -1, SQLITE_TRANSIENT);
        if (is_null) sqlite3_bind_null(st, 5);
        else sqlite3_bind_int64(st, 5, nv);
        CHECK(sqlite3_step(st) == SQLITE_DONE, "ins s9_big");
        sqlite3_reset(st);
    }
    sqlite3_finalize(st); st = NULL;

    /* Seed tiers (10 rows), customers (2,000 rows), orders (10,000 rows) */
    CHECK(sqlite3_prepare_v2(db, "INSERT INTO tiers VALUES (?1, ?2);", -1, &st, NULL) == SQLITE_OK,
          "prep tiers");
    for (int i = 1; i <= 10; i++) {
        char lbl[32]; snprintf(lbl, sizeof(lbl), "tier_%d", i);
        sqlite3_bind_int(st, 1, i);
        sqlite3_bind_text(st, 2, lbl, -1, SQLITE_TRANSIENT);
        CHECK(sqlite3_step(st) == SQLITE_DONE, "ins tiers");
        sqlite3_reset(st);
    }
    sqlite3_finalize(st); st = NULL;

    CHECK(sqlite3_prepare_v2(db, "INSERT INTO customers VALUES (?1, ?2, ?3);", -1, &st, NULL) == SQLITE_OK,
          "prep customers");
    for (int64_t cid = 1; cid <= 2000; cid++) {
        char nm[32]; snprintf(nm, sizeof(nm), "cust_%04" PRId64, cid);
        sqlite3_bind_int64(st, 1, cid);
        sqlite3_bind_int64(st, 2, s9_cust_tier(cid));
        sqlite3_bind_text(st, 3, nm, -1, SQLITE_TRANSIENT);
        CHECK(sqlite3_step(st) == SQLITE_DONE, "ins customers");
        sqlite3_reset(st);
    }
    sqlite3_finalize(st); st = NULL;

    CHECK(sqlite3_prepare_v2(db, "INSERT INTO orders VALUES (?1, ?2, ?3, ?4);", -1, &st, NULL) == SQLITE_OK,
          "prep orders");
    for (int64_t oid = 1; oid <= 10000; oid++) {
        char note[32]; snprintf(note, sizeof(note), "ord_%05" PRId64, oid);
        sqlite3_bind_int64(st, 1, oid);
        sqlite3_bind_int64(st, 2, s9_order_cust(oid));
        sqlite3_bind_int64(st, 3, oid * 10);
        sqlite3_bind_text(st, 4, note, -1, SQLITE_TRANSIENT);
        CHECK(sqlite3_step(st) == SQLITE_DONE, "ins orders");
        sqlite3_reset(st);
    }
    sqlite3_finalize(st); st = NULL;

    /* Seed s9_nat_l (2,000 rows) & s9_nat_r (1,990 rows) */
    CHECK(sqlite3_prepare_v2(db, "INSERT INTO s9_nat_l VALUES (?1, ?2);", -1, &st, NULL) == SQLITE_OK,
          "prep s9_nat_l");
    for (int64_t id = 1; id <= 2000; id++) {
        char lb[24]; snprintf(lb, sizeof(lb), "NL_%04" PRId64, id);
        sqlite3_bind_int64(st, 1, id);
        sqlite3_bind_text(st, 2, lb, -1, SQLITE_TRANSIENT);
        CHECK(sqlite3_step(st) == SQLITE_DONE, "ins s9_nat_l");
        sqlite3_reset(st);
    }
    sqlite3_finalize(st); st = NULL;

    CHECK(sqlite3_prepare_v2(db, "INSERT INTO s9_nat_r VALUES (?1, ?2);", -1, &st, NULL) == SQLITE_OK,
          "prep s9_nat_r");
    for (int64_t id = 1; id <= 2000; id++) {
        if (!s9_nat_r_has(id)) continue;
        char rb[24]; snprintf(rb, sizeof(rb), "NR_%04" PRId64, id);
        sqlite3_bind_int64(st, 1, id);
        sqlite3_bind_text(st, 2, rb, -1, SQLITE_TRANSIENT);
        CHECK(sqlite3_step(st) == SQLITE_DONE, "ins s9_nat_r");
        sqlite3_reset(st);
    }
    sqlite3_finalize(st); st = NULL;

    /* Seed dist_edge: ('Abc',1), ('abc',1.0), ('ABC',2), (NULL,NULL), (NULL,NULL) */
    CHECK(sqlite3_prepare_v2(db, "INSERT INTO dist_edge VALUES (?1, ?2, ?3);", -1, &st, NULL) == SQLITE_OK,
          "prep dist_edge");
    {
        sqlite3_bind_int(st, 1, 1); sqlite3_bind_text(st, 2, "Abc", -1, SQLITE_STATIC); sqlite3_bind_int(st, 3, 1);
        CHECK(sqlite3_step(st) == SQLITE_DONE, "ins dist_edge 1"); sqlite3_reset(st);

        sqlite3_bind_int(st, 1, 2); sqlite3_bind_text(st, 2, "abc", -1, SQLITE_STATIC); sqlite3_bind_double(st, 3, 1.0);
        CHECK(sqlite3_step(st) == SQLITE_DONE, "ins dist_edge 2"); sqlite3_reset(st);

        sqlite3_bind_int(st, 1, 3); sqlite3_bind_text(st, 2, "ABC", -1, SQLITE_STATIC); sqlite3_bind_int(st, 3, 2);
        CHECK(sqlite3_step(st) == SQLITE_DONE, "ins dist_edge 3"); sqlite3_reset(st);

        sqlite3_bind_int(st, 1, 4); sqlite3_bind_null(st, 2); sqlite3_bind_null(st, 3);
        CHECK(sqlite3_step(st) == SQLITE_DONE, "ins dist_edge 4"); sqlite3_reset(st);

        sqlite3_bind_int(st, 1, 5); sqlite3_bind_null(st, 2); sqlite3_bind_null(st, 3);
        CHECK(sqlite3_step(st) == SQLITE_DONE, "ins dist_edge 5"); sqlite3_reset(st);
    }
    sqlite3_finalize(st); st = NULL;

    /* Seed s9_small (200 rows: grp=(id-1)/10 monotonic w/ id, 25 scattered unindexed tags + 1 NULL) */
    CHECK(sqlite3_prepare_v2(db, "INSERT INTO s9_small VALUES (?1, ?2, ?3);", -1, &st, NULL) == SQLITE_OK,
          "prep s9_small");
    for (int id = 1; id <= 200; id++) {
        sqlite3_bind_int(st, 1, id);
        sqlite3_bind_int(st, 2, (id - 1) / 10);
        if (id == 200) {
            sqlite3_bind_null(st, 3);
        } else {
            char tb[16]; snprintf(tb, sizeof(tb), "st_%02d", (id * 7) % 25);
            sqlite3_bind_text(st, 3, tb, -1, SQLITE_TRANSIENT);
        }
        CHECK(sqlite3_step(st) == SQLITE_DONE, "ins s9_small");
        sqlite3_reset(st);
    }
    sqlite3_finalize(st); st = NULL;

    CHECK(exec_sql_db(db, "COMMIT;") == SQLITE_OK, "commit seed s9");

    if (!s9a_ordered_filtered_scans(db)) ok = 0;
    if (!s9b_ordered_joins(db)) ok = 0;
    if (!s9c_streaming_distinct(db)) ok = 0;
    if (!s9d_zero_copy_pinned_leaf_spans(db)) ok = 0;
    if (!s9_distinct_keys(db)) ok = 0;
    if (!s9_numeric_projection(db)) ok = 0;
    if (!s9e_streaming_aggregates(db)) ok = 0;

cleanup:
    if (st) sqlite3_finalize(st);
    if (db) sqlite3_close(db);
    return ok;
}

/* =========================================================================
 * Suite 10: WITH and Subqueries in Conditions
 * ========================================================================= */

/* What `r` holds: x may see a and b; y may see c, b (through c) and NULL. */
#define RULE "WITH RECURSIVE r(u, g) AS (SELECT u, g FROM m UNION SELECT r.u, e.c FROM e, r WHERE r.g = e.p) "
#define OVERFLOW "abs(-9223372036854775807 - 1)"

typedef struct {
    const char *name;
    const char *sql;
    int streams;
    const char *want; /* the first column of every row, or the error */
} RuleCase;

static void rule_rows(sqlite3 *db, sqlite3_stmt *st, char *got, size_t cap) {
    size_t n = 0;
    int rc;
    got[0] = '\0';
    while ((rc = sqlite3_step(st)) == SQLITE_ROW && n + 32 < cap) {
        const char *v = (const char *)sqlite3_column_text(st, 0);
        n += (size_t)snprintf(got + n, cap - n, "%s%s", n ? "," : "", v ? v : "NULL");
    }
    if (rc != SQLITE_DONE) snprintf(got, cap, "error: %s", sqlite3_errmsg(db));
}

static int s10a_shapes(sqlite3 *db) {
    static const RuleCase cases[] = {
        { "EXISTS over a common table", RULE "SELECT id FROM t WHERE EXISTS (SELECT 1 FROM r WHERE u = 'x' AND g = t.g) ORDER BY id LIMIT 9", 1, "1,2,4" },
        { "a common table of a common table", RULE ", q AS (SELECT g FROM r WHERE u = 'y') SELECT id FROM t WHERE EXISTS (SELECT 1 FROM q WHERE t.g = q.g)", 1, "2,5" },
        { "NOT EXISTS keeps NULL", RULE "SELECT id FROM t WHERE NOT EXISTS (SELECT 1 FROM r WHERE u = 'x' AND g = t.g) ORDER BY id LIMIT 9", 1, "3,5" },
        { "OR", RULE "SELECT id FROM t WHERE n = 50 OR EXISTS (SELECT 1 FROM r WHERE u = 'x' AND g = t.g) ORDER BY id LIMIT 9", 1, "1,2,4,5" },
        { "no link to the row", RULE "SELECT id FROM t WHERE EXISTS (SELECT 1 FROM r WHERE u = 'z') OR id = 2 ORDER BY id LIMIT 9", 1, "2" },
        { "IN", RULE "SELECT id FROM t WHERE g IN (SELECT g FROM r WHERE u = 'y') ORDER BY id LIMIT 9", 1, "2,5" },
        { "NOT IN with a NULL", RULE "SELECT id FROM t WHERE g NOT IN (SELECT g FROM r WHERE u = 'y') ORDER BY id LIMIT 9", 1, "" },
        { "a single value", RULE "SELECT id FROM t WHERE g = (SELECT MIN(g) FROM r WHERE u = 'x') ORDER BY id LIMIT 9", 1, "1,4" },
        { "EXISTS over a table", "SELECT id FROM t WHERE EXISTS (SELECT 1 FROM m WHERE m.u = 'x' AND m.g = t.g) ORDER BY n DESC LIMIT 2", 1, "4,2" },
        { "the row's own rowid", "SELECT id FROM t WHERE EXISTS (SELECT 1 FROM t AS b WHERE b.n = t.rowid * 10 AND b.g = 'a') ORDER BY id LIMIT 9", 1, "1,4" },
        { "the inner rowid", "SELECT id FROM t WHERE EXISTS (SELECT 1 FROM m WHERE m.rowid = t.id AND m.u = 'y') ORDER BY id LIMIT 9", 1, "3,4" },
        { "the outer column's collation", "SELECT id FROM nc WHERE EXISTS (SELECT 1 FROM m WHERE nc.g = m.g)", 1, "1" },
        { "the inner column's collation", "SELECT id FROM nc WHERE EXISTS (SELECT 1 FROM m WHERE m.g = nc.g)", 1, "" },
        { "text equal to a number", "SELECT id FROM t WHERE EXISTS (SELECT 1 FROM nc WHERE nc.num = t.n)", 1, "1" },
        { "in ON of a LEFT JOIN", RULE "SELECT t.id || ':' || coalesce(b.id, '-') FROM t LEFT JOIN t AS b ON b.id = t.id AND EXISTS (SELECT 1 FROM r WHERE u = 'x' AND g = b.g) ORDER BY t.id LIMIT 9", 1, "1:1,2:2,3:-,4:4,5:-" },
        { "in WHERE of a join", RULE "SELECT t.id FROM t JOIN nc ON nc.id = t.id WHERE EXISTS (SELECT 1 FROM r WHERE u = 'x' AND g = t.g)", 1, "1,2" },
        { "UNION ALL", RULE "SELECT id FROM t WHERE EXISTS (SELECT 1 FROM r WHERE u = 'x' AND g = t.g) UNION ALL SELECT n FROM t WHERE EXISTS (SELECT 1 FROM r WHERE u = 'y' AND g = t.g)", 1, "1,2,4,20,50" },
        { "a common table that nothing reads", "WITH z AS (SELECT " OVERFLOW ") SELECT id FROM t ORDER BY id LIMIT 2", 1, "1,2" },
        /* These run in the general executor, which must not change the answer. */
        { "a link through another table", RULE "SELECT id FROM t WHERE EXISTS (SELECT 1 FROM r WHERE u = 'x' AND g = (SELECT b.g FROM t AS b WHERE b.id = t.id)) ORDER BY id LIMIT 9", 0, "1,2,4" },
        { "a common table as the source", RULE "SELECT g FROM r WHERE u = 'x' ORDER BY g LIMIT 9", 0, "a,b" },
        { "an outer rowid two levels up", "SELECT id FROM t WHERE EXISTS (SELECT 1 FROM t AS b WHERE b.id <= t.rowid AND EXISTS (SELECT 1 FROM m WHERE m.g = b.g AND m.u = 'y')) ORDER BY id LIMIT 9", 0, "5" },
        { "an error that no row meets", RULE "SELECT id FROM t WHERE n > 0 OR EXISTS (SELECT 1 FROM r WHERE g = t.g AND " OVERFLOW " = 1) ORDER BY id LIMIT 9", 0, "1,2,3,4,5" },
        { "an error that a row meets", RULE "SELECT id FROM t WHERE n > 10 OR EXISTS (SELECT 1 FROM r WHERE g = t.g AND " OVERFLOW " = 1) ORDER BY id LIMIT 9", 0, "error: integer overflow" },
    };
    int ok = 1;
    sqlite3_stmt *st = NULL;
    size_t count = sizeof(cases) / sizeof(cases[0]);
    for (size_t i = 0; i < count; i++) {
        char got[256];
        CHECKF(sqlite3_prepare_v2(db, cases[i].sql, -1, &st, NULL) == SQLITE_OK, "10A prepare %s: %s",
               cases[i].name, sqlite3_errmsg(db));
        for (int run = 0; run < 2; run++) {
            rule_rows(db, st, got, sizeof(got));
            CHECKF(strcmp(got, cases[i].want) == 0, "10A %s, run %d: got \"%s\", want \"%s\"", cases[i].name,
                   run, got, cases[i].want);
            int engine = sqlite3_stmt_status(st, SQLITE_STMTSTATUS_ENGINE, 0);
            CHECKF((engine == 2) == cases[i].streams, "10A %s: engine %d", cases[i].name, engine);
            sqlite3_reset(st);
        }
        sqlite3_finalize(st);
        st = NULL;
    }
    printf("    [PASS] 10A: %zu shapes: rows, and which executor ran them\n", count);
cleanup:
    if (st) sqlite3_finalize(st);
    return ok;
}

/* The values of a subquery belong to one run of the statement. */
static int s10b_rebind(sqlite3 *db) {
    static const struct { const char *user, *change, *want; } runs[] = {
        { "x", NULL, "5,4,2,1" },
        { "y", NULL, "5,2" },
        { "nobody", NULL, "" },
        { "y", "INSERT INTO m VALUES ('y', 'a')", "5,4,2,1" },
        { "y", "DELETE FROM m WHERE u = 'y'", "" },
        { "x", "INSERT INTO t VALUES (6, 'b', 5)", "4,2,1,6" },
    };
    int ok = 1;
    sqlite3_stmt *st = NULL;
    CHECK(exec_sql_db(db, "INSERT INTO e VALUES ('b', 'c')") == SQLITE_OK, "10B let x see c");
    CHECK(sqlite3_prepare_v2(db, RULE "SELECT id FROM t INDEXED BY t_n WHERE EXISTS (SELECT 1 FROM r WHERE u = ?1 AND g = t.g)"
                             " ORDER BY n DESC, id DESC LIMIT ?2", -1, &st, NULL) == SQLITE_OK, "10B prepare");
    for (size_t i = 0; i < sizeof(runs) / sizeof(runs[0]); i++) {
        char got[256];
        if (i == 5) CHECK(exec_sql_db(db, "DELETE FROM e WHERE p = 'b'") == SQLITE_OK, "10B hide c from x");
        if (runs[i].change) CHECKF(exec_sql_db(db, runs[i].change) == SQLITE_OK, "10B change %zu", i);
        sqlite3_bind_text(st, 1, runs[i].user, -1, SQLITE_STATIC);
        sqlite3_bind_int(st, 2, 9);
        rule_rows(db, st, got, sizeof(got));
        CHECKF(strcmp(got, runs[i].want) == 0, "10B run %zu: got \"%s\", want \"%s\"", i, got, runs[i].want);
        CHECKF(sqlite3_stmt_status(st, SQLITE_STMTSTATUS_ENGINE, 0) == 2, "10B run %zu streams", i);
        CHECKF(sqlite3_stmt_status(st, SQLITE_STMTSTATUS_SORT, 1) == 0, "10B run %zu follows the index", i);
        sqlite3_reset(st);
    }
    printf("    [PASS] 10B: new parameters and changed rows between runs, in index order\n");
cleanup:
    if (st) sqlite3_finalize(st);
    return ok;
}

/* A scan that tests every row against a rule still lets others run. */
static int s10c_yields(void) {
    int ok = 1;
    db_engine *eng = NULL;
    db_worker *w = NULL;
    db_conn *c = NULL;
    db_stmt *st = NULL;
    int in_tx = 0;

    CHECK(db_engine_open(":memory:", SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_MEMORY, &eng) == DB_OK,
          "10C engine");
    w = db_worker_create(32);
    CHECK(w != NULL, "10C worker");
    CHECK(db_conn_open(eng, w, &c) == DB_OK, "10C connection");
    CHECK(exec_sql_conn(c,
        "CREATE TABLE job (id INTEGER PRIMARY KEY, brand TEXT);"
        "CREATE TABLE sees (u TEXT, brand TEXT);"
        "INSERT INTO sees VALUES ('x', 'b7'), ('y', 'b1');"
        "INSERT INTO job WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 5000)"
        " SELECT i, CASE WHEN i = 4900 THEN 'b7' ELSE 'b1' END FROM n;") == DB_OK, "10C rows");
    CHECK(db_begin(c, DB_READ_ONLY) == DB_OK, "10C begin"); in_tx = 1;
    CHECK(db_prepare(c, "WITH may(u, b) AS (SELECT u, brand FROM sees) SELECT id FROM job"
                        " WHERE EXISTS (SELECT 1 FROM may WHERE u = 'x' AND b = job.brand) ORDER BY id LIMIT 50",
                     -1, &st, NULL) == DB_OK, "10C prepare");
    int rc, rows = 0, yields = 0;
    int64_t id = 0;
    while ((rc = db_step(st)) == DB_YIELD || rc == DB_ROW) {
        if (rc == DB_YIELD) {
            yields++;
            (void)db_worker_run(w, 0);
        } else {
            rows++;
            id = db_column_int64(st, 0);
        }
    }
    CHECKF(rc == DB_DONE && rows == 1 && id == 4900, "10C rc=%d rows=%d id=%" PRId64, rc, rows, id);
    CHECKF(yields >= 100, "10C must yield while it scans, got %d", yields);
    printf("    [PASS] 10C: a scan under a rule yields (%d times in 5,000 rows)\n", yields);
cleanup:
    if (st) db_finalize(st);
    if (in_tx) (void)db_commit(c);
    if (c) db_conn_close(c);
    if (w) db_worker_destroy(w);
    if (eng) db_engine_close(eng);
    db_engine_reclaim_epoch();
    return ok;
}

static int s10d_large_cte_exists_and_in_affinity(sqlite3 *db) {
    int ok = 1;
    sqlite3_stmt *st = NULL;

    /* Correlated EXISTS over a >4096-row CTE must not truncate or drop rows > 4096 */
    CHECK(exec_sql_db(db,
        "CREATE TABLE probe_v(x INTEGER PRIMARY KEY);"
        "INSERT INTO probe_v VALUES (1), (4096), (4097), (5000), (5001);") == SQLITE_OK, "10D probe_v");
    CHECK(sqlite3_prepare_v2(db,
        "WITH RECURSIVE big(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM big WHERE n < 5000) "
        "SELECT count(*) FROM probe_v v "
        "WHERE EXISTS (SELECT 1 FROM big WHERE big.n = v.x)", -1, &st, NULL) == SQLITE_OK,
        "10D prep >4096-row CTE EXISTS");
    CHECK(sqlite3_step(st) == SQLITE_ROW && sqlite3_column_int64(st, 0) == 4,
          "10D >4096-row CTE EXISTS must match 1, 4096, 4097, 5000 (4 rows)");
    sqlite3_finalize(st); st = NULL;

    /* IN (SELECT ...) affinity & collation parity across hoisted, lazy-cached, and correlated paths (SQLite 3.51.0) */
    CHECK(exec_sql_db(db,
        "CREATE TABLE in_t(id INTEGER PRIMARY KEY, txt TEXT, num INTEGER);"
        "INSERT INTO in_t VALUES (1, '10', 10), (2, '10.0', 20), (3, 'abc', 30);"
        "CREATE TABLE in_rhs(id INTEGER PRIMARY KEY, s_nc TEXT COLLATE NOCASE, s_txt TEXT, n_int INTEGER);"
        "INSERT INTO in_rhs VALUES (1, 'ABC', '10', 10);") == SQLITE_OK, "10D in_t/in_rhs");

    /* LHS TEXT column ('10','10.0') IN (SELECT INTEGER column (10)) -> RHS INTEGER affinity matches BOTH '10' and '10.0' */
    int64_t cnt = -1;
    CHECK(query_i64_db(db, "SELECT count(*) FROM in_t WHERE txt IN (SELECT n_int FROM in_rhs);", &cnt) == SQLITE_OK
          && cnt == 2, "10D txt_col IN (SELECT int_col) -> 2 ('10' and '10.0')");
    /* LHS INTEGER expression (AFF_NONE) IN (SELECT TEXT expression AFF_NONE) -> no conversion -> 0 */
    CHECK(query_i64_db(db, "SELECT count(*) FROM in_t WHERE (num + 0) IN (SELECT s_txt || '' FROM in_rhs);", &cnt) == SQLITE_OK
          && cnt == 0, "10D (num+0) IN (SELECT text_expr) -> 0");
    /* LHS INTEGER expression (AFF_NONE) IN (SELECT TEXT column '10') -> RHS TEXT affinity converts 10 -> '10' -> 1 */
    CHECK(query_i64_db(db, "SELECT count(*) FROM in_t WHERE (num + 0) IN (SELECT s_txt FROM in_rhs);", &cnt) == SQLITE_OK
          && cnt == 1, "10D (num+0) IN (SELECT text_col '10') -> 1");
    /* LHS BINARY TEXT column ('abc') IN (SELECT NOCASE 'ABC') -> LHS strength 1 beats RHS -> 0 */
    CHECK(query_i64_db(db, "SELECT count(*) FROM in_t WHERE txt IN (SELECT s_nc FROM in_rhs);", &cnt) == SQLITE_OK
          && cnt == 0, "10D txt IN (SELECT nocase 'ABC') -> 0");
    /* LHS expression (strength 0) IN (SELECT NOCASE 'ABC') -> RHS NOCASE applies across hoisted & lazy-cached -> 1 */
    CHECK(query_i64_db(db, "SELECT count(*) FROM in_t WHERE (txt || '') IN (SELECT s_nc FROM in_rhs);", &cnt) == SQLITE_OK
          && cnt == 1, "10D (txt||'') IN (SELECT nocase 'ABC') -> 1");
    CHECK(query_i64_db(db, "SELECT count(*) FROM in_t WHERE CASE WHEN id > 0 THEN (txt || '') IN (SELECT s_nc FROM in_rhs) ELSE 0 END;", &cnt) == SQLITE_OK
          && cnt == 1, "10D lazy-cached (txt||'') IN (SELECT nocase 'ABC') -> 1");
    /* LHS has explicit COLLATE NOCASE -> applies -> 1 */
    CHECK(query_i64_db(db, "SELECT count(*) FROM in_t WHERE txt COLLATE NOCASE IN (SELECT s_nc FROM in_rhs);", &cnt) == SQLITE_OK
          && cnt == 1, "10D txt COLLATE NOCASE IN (SELECT nocase 'ABC') -> 1");

    printf("    [PASS] 10D: >4096-row CTE correlated EXISTS & IN (SELECT ...) affinity/collation parity\n");
cleanup:
    if (st) sqlite3_finalize(st);
    return ok;
}

static int suite_10_with_and_subqueries(void) {
    int ok = 1;
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK, "10 open");
    CHECK(exec_sql_db(db,
        "CREATE TABLE t (id INTEGER PRIMARY KEY, g TEXT, n INT);"
        "CREATE INDEX t_n ON t(n DESC, id DESC);"
        "INSERT INTO t VALUES (1, 'a', 10), (2, 'b', 20), (3, NULL, 30), (4, 'a', 40), (5, 'c', 50);"
        "CREATE TABLE m (u TEXT, g TEXT);"
        "INSERT INTO m VALUES ('x', 'a'), ('x', 'b'), ('y', 'c'), ('y', NULL);"
        "CREATE TABLE e (p TEXT, c TEXT);"
        "INSERT INTO e VALUES ('c', 'b');"
        "CREATE TABLE nc (id INTEGER PRIMARY KEY, g TEXT COLLATE NOCASE, num TEXT);"
        "INSERT INTO nc VALUES (1, 'A', '10'), (2, 'Z', '10.0x');") == SQLITE_OK, "10 schema");
    if (!s10a_shapes(db)) ok = 0;
    if (!s10b_rebind(db)) ok = 0;
    if (!s10c_yields()) ok = 0;
    if (!s10d_large_cte_exists_and_in_affinity(db)) ok = 0;
cleanup:
    if (db) sqlite3_close(db);
    return ok;
}

/* =========================================================================
 * Main Entrypoint
 * ========================================================================= */

typedef struct {
    int id;
    const char *name;
    int (*fn)(void);
} SuiteEntry;

int main(int argc, char **argv) {
    static const SuiteEntry suites[10] = {
        { 1, "Suite 1: Single-Table Pull & Early-Exit Scan Parity (50k rows)", suite_1_single_table_pull },
        { 2, "Suite 2: Streaming Joins (PK_INLJ/IDX_INLJ/CROSS/LEFT/NATURAL/USING/HashJoin)", suite_2_streaming_joins },
        { 3, "Suite 3: UNION ALL Lazy Branch Streaming", suite_3_union_all_streaming },
        { 4, "Suite 4: Unindexed ORDER BY ... LIMIT K [OFFSET M] (TopKNode)", suite_4_topk },
        { 5, "Suite 5: Dirty TX, Savepoints, SSI Conflicts & Frozen Snapshots", suite_5_tx_ssi_snapshots },
        { 6, "Suite 6: On-Disk CoW Database & Page-Cache Eviction + Reopen", suite_6_ondisk_cow_eviction },
        { 7, "Suite 7: sqlite3_interrupt & Cooperative db_worker / DB_YIELD", suite_7_interrupt_and_yield },
        { 8, "Suite 8: Self-Contained C Oracle Differential Parity & Reuse", suite_8_oracle_differential_parity },
        { 9, "Suite 9: Filtered Ordered Scans, Outer-Order Joins & Streaming DISTINCT", suite_9_ordered_filter_join_distinct },
        { 10, "Suite 10: WITH and Subqueries in Conditions", suite_10_with_and_subqueries }
    };

    int run_mask[11] = { 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1 };
    if (argc > 1) {
        for (int i = 1; i <= 10; i++) run_mask[i] = 0;
        for (int a = 1; a < argc; a++) {
            if (strcmp(argv[a], "--suite") == 0 && a + 1 < argc) {
                int sid = atoi(argv[++a]);
                if (sid >= 1 && sid <= 10) run_mask[sid] = 1;
            } else {
                int sid = atoi(argv[a]);
                if (sid >= 1 && sid <= 10) run_mask[sid] = 1;
            }
        }
    }

    printf("=== MVCC-Bedrock SQLite Volcano Streaming Engine Test Suite ===\n");
    int total_run = 0;
    for (int i = 0; i < 10; i++) {
        if (!run_mask[suites[i].id]) continue;
        total_run++;
        printf("\n[%d/10] %s\n", suites[i].id, suites[i].name);
        if (suites[i].fn()) {
            g_suites_passed++;
            printf("  ==> PASS: %s\n", suites[i].name);
        } else {
            g_suites_failed++;
            printf("  ==> FAIL: %s\n", suites[i].name);
        }
    }

    printf("\nVolcano Suite Summary: %d/%d suites passed, %d failed (%d checks passed, %d failed)\n",
           g_suites_passed, total_run, g_suites_failed, g_checks_passed, g_checks_failed);
    return (g_suites_failed == 0 && g_checks_failed == 0 && g_suites_passed == total_run) ? 0 : 1;
}
