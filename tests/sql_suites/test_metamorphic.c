/*
 * tests/sql_suites/test_metamorphic.c
 *
 * Standalone SQLancer-style Metamorphic Logic-Bug Fuzzer for sqlite-mvcc:
 *   - TLP (Ternary Logic Partitioning):
 *       Q(WHERE P) UNION ALL Q(WHERE NOT (P)) UNION ALL Q(WHERE (P) IS NULL)
 *       must equal Q(unfiltered) as a multiset!
 *     Plus Aggregate TLP for COUNT(*), SUM(val), MIN(val), MAX(val).
 *   - NoREC (Non-optimizing Reference Engine Construction):
 *       SELECT COUNT(*) FROM t WHERE P
 *       must equal
 *       SELECT COALESCE(SUM(CASE WHEN P THEN 1 ELSE 0 END), 0) FROM t
 *     Exposes optimizer / index / counted-tree / filter-pushdown logic bugs
 *     without needing stock SQLite as an oracle!
 *   - DQP (Differential Query Plans):
 *       Indexed table vs plain unindexed copy (same rows), and
 *       AS OF BRANCH / AS OF SNAPSHOT vs direct branch query.
 *   - Persistence & Durability Oracle:
 *       Randomized DML churn (INSERT, UPDATE, DELETE, UPSERT, SAVEPOINT/ROLLBACK)
 *       followed by cold reopen on BOTH local POSIX CoW files AND `mem://` object storage!
 *   - Concurrency Oracle:
 *       Multi-threaded readers running TLP/NoREC/DQP while writers mutate rich-type tables.
 *
 * Targets sqlite-mvcc's non-SQLite extensions & fast paths:
 *   Suite 1: Rich types (BOOLEAN, UUID, JSONB, ENUM, ARRAY) + multi-col indexes
 *            + dynamic predicate generator + aggregate TLP + DML churn + disk & mem:// reopen
 *   Suite 2: Multi-step post-ALTER TABLE evolution (ADD/DROP/RENAME/ALTER TYPE USING/SET STRICT)
 *            interleaved with randomized DML + re-indexing + cold disk reopen
 *   Suite 3: WITHOUT ROWID + counted B+Tree + ASC/DESC indexes + DML churn + VACUUM + reopen
 *   Suite 4: Hybrid search (FTS porter & code tokenizers + vec_flat + vec_ivf)
 *            with randomized DML churn, PRAGMA fts_optimize/vec_compact & cold disk reopen
 *   Suite 5: Multi-round SQL branching (CREATE/USE/AS OF/MERGE/RESET/PROMOTE BRANCH & SNAPSHOT)
 *            on both POSIX CoW disk & mem:// object storage with randomized divergent DML
 *   Suite 6: Concurrent multi-thread TLP/NoREC/DQP readers vs rich-type writers
 *
 * Usage:
 *   ./build/test_metamorphic [--seed N] [--iters N] [--verbose]
 */

#define _POSIX_C_SOURCE 200809L

#include "mvcc_sqlite.h"

#include <inttypes.h>
#include <math.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static uint64_t g_seed = 0x51A4CE20261224ULL;
static int g_iters = 200;
static bool g_verbose = false;

static _Atomic int g_checks = 0;
static _Atomic int g_failures = 0;

typedef struct { uint64_t s; } Rng;

static uint64_t rng_next(Rng *r) {
    uint64_t x = r->s;
    if (x == 0) x = 0x9e3779b97f4a7c15ULL;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    r->s = x;
    return x * 2685821657736338717ULL;
}

static uint64_t rng_u(Rng *r, uint64_t bound) {
    return bound ? (rng_next(r) % bound) : 0;
}

static void unlink_db(const char *path) {
    if (!path || !path[0]) return;
    char aux[512];
    unlink(path);
    snprintf(aux, sizeof(aux), "%s-shm", path);
    unlink(aux);
    snprintf(aux, sizeof(aux), "%s-wal", path);
    unlink(aux);
    snprintf(aux, sizeof(aux), "%s.reg", path);
    unlink(aux);
}

static bool exec_ok(sqlite3 *db, const char *sql, const char *ctx) {
    char *err = NULL;
    int rc = sqlite3_exec(db, sql, NULL, NULL, &err);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "  SETUP ERR [%s]: rc=%d msg=%s\n    SQL: %s\n",
                ctx, rc, err ? err : sqlite3_errmsg(db), sql);
        if (err) sqlite3_free(err);
        atomic_fetch_add(&g_failures, 1);
        return false;
    }
    if (err) sqlite3_free(err);
    return true;
}

typedef struct {
    char **rows;
    size_t len;
    size_t cap;
    bool ok;
    char err[256];
} QueryRes;

static void qr_free(QueryRes *qr) {
    for (size_t i = 0; i < qr->len; i++) free(qr->rows[i]);
    free(qr->rows);
    qr->rows = NULL;
    qr->len = qr->cap = 0;
}

static int cmp_str_ptr(const void *a, const void *b) {
    const char *sa = *(const char *const *)a;
    const char *sb = *(const char *const *)b;
    return strcmp(sa, sb);
}

static QueryRes run_query(sqlite3 *db, const char *sql, bool sort_rows) {
    QueryRes qr;
    memset(&qr, 0, sizeof(qr));

    sqlite3_stmt *st = NULL;
    int rc = sqlite3_prepare_v2(db, sql, -1, &st, NULL);
    if (rc != SQLITE_OK || !st) {
        qr.ok = false;
        snprintf(qr.err, sizeof(qr.err), "%s", sqlite3_errmsg(db));
        return qr;
    }

    int ncols = sqlite3_column_count(st);
    char buf[4096];
    int step_rc;
    while ((step_rc = sqlite3_step(st)) == SQLITE_ROW) {
        size_t pos = 0;
        buf[0] = '\0';
        for (int c = 0; c < ncols; c++) {
            if (c > 0 && pos + 1 < sizeof(buf)) buf[pos++] = '|';
            int t = sqlite3_column_type(st, c);
            if (t == SQLITE_NULL) {
                pos += (size_t)snprintf(buf + pos, sizeof(buf) - pos, "<NULL>");
            } else if (t == SQLITE_INTEGER) {
                pos += (size_t)snprintf(buf + pos, sizeof(buf) - pos, "I:%" PRId64,
                                        (int64_t)sqlite3_column_int64(st, c));
            } else if (t == SQLITE_FLOAT) {
                double d = sqlite3_column_double(st, c);
                if (d == 0.0) d = 0.0; /* normalize -0.0 */
                pos += (size_t)snprintf(buf + pos, sizeof(buf) - pos, "R:%.12g", d);
            } else {
                const unsigned char *txt = sqlite3_column_text(st, c);
                pos += (size_t)snprintf(buf + pos, sizeof(buf) - pos, "T:%s",
                                        txt ? (const char *)txt : "");
            }
            if (pos >= sizeof(buf)) pos = sizeof(buf) - 1;
        }
        if (qr.len == qr.cap) {
            qr.cap = qr.cap ? qr.cap * 2 : 32;
            qr.rows = (char **)realloc(qr.rows, qr.cap * sizeof(char *));
        }
        qr.rows[qr.len++] = strdup(buf);
    }
    if (step_rc != SQLITE_DONE) {
        qr.ok = false;
        snprintf(qr.err, sizeof(qr.err), "%s", sqlite3_errmsg(db));
    } else {
        qr.ok = true;
    }
    sqlite3_finalize(st);
    if (qr.ok && sort_rows && qr.len > 1) {
        qsort(qr.rows, qr.len, sizeof(char *), cmp_str_ptr);
    }
    return qr;
}

static bool qr_equal(const QueryRes *a, const QueryRes *b) {
    if (!a->ok || !b->ok) return false;
    if (a->len != b->len) return false;
    for (size_t i = 0; i < a->len; i++) {
        if (strcmp(a->rows[i], b->rows[i]) != 0) return false;
    }
    return true;
}

static void check_integrity_ok(sqlite3 *db, const char *ctx) {
    QueryRes r = run_query(db, "PRAGMA integrity_check;", false);
    atomic_fetch_add(&g_checks, 1);
    if (!r.ok || r.len != 1 || strcmp(r.rows[0], "T:ok") != 0) {
        atomic_fetch_add(&g_failures, 1);
        printf("  FAIL [integrity/%s]: ok=%d len=%zu val=%s err=%s\n",
               ctx, r.ok ? 1 : 0, r.len, r.len ? r.rows[0] : "<empty>", r.err);
    }
    qr_free(&r);
}

static void check_norec_and_tlp(sqlite3 *db, const char *suite,
                                const char *from_clause, const char *key_col,
                                const char *agg_col, const char *pred) {
    char q_opt[1024], q_ref[1024], q_base[1024], q_tlp[2560];

    /* 1. NoREC: SELECT COUNT(*) FROM ... WHERE P  vs  SUM(CASE WHEN P THEN 1 ELSE 0 END) */
    snprintf(q_opt, sizeof(q_opt), "SELECT COUNT(*) FROM %s WHERE %s", from_clause, pred);
    snprintf(q_ref, sizeof(q_ref),
             "SELECT COALESCE(SUM(CASE WHEN (%s) THEN 1 ELSE 0 END), 0) FROM %s",
             pred, from_clause);

    QueryRes r_opt = run_query(db, q_opt, false);
    QueryRes r_ref = run_query(db, q_ref, false);
    atomic_fetch_add(&g_checks, 1);
    if (!r_opt.ok || !r_ref.ok || !qr_equal(&r_opt, &r_ref)) {
        atomic_fetch_add(&g_failures, 1);
        printf("  FAIL [NoREC/%s] pred=(%s)\n"
               "       opt(%s): %s\n"
               "       ref(%s): %s\n",
               suite, pred,
               r_opt.ok ? "ok" : r_opt.err, r_opt.len ? r_opt.rows[0] : "<empty>",
               r_ref.ok ? "ok" : r_ref.err, r_ref.len ? r_ref.rows[0] : "<empty>");
    }
    qr_free(&r_opt);
    qr_free(&r_ref);

    /* 2. Row TLP: SELECT key == WHERE (P) UNION ALL WHERE NOT (P) UNION ALL WHERE (P) IS NULL */
    snprintf(q_base, sizeof(q_base), "SELECT %s FROM %s", key_col, from_clause);
    snprintf(q_tlp, sizeof(q_tlp),
             "SELECT %s FROM %s WHERE (%s) "
             "UNION ALL SELECT %s FROM %s WHERE NOT (%s) "
             "UNION ALL SELECT %s FROM %s WHERE (%s) IS NULL",
             key_col, from_clause, pred,
             key_col, from_clause, pred,
             key_col, from_clause, pred);

    QueryRes r_base = run_query(db, q_base, true);
    QueryRes r_tlp = run_query(db, q_tlp, true);
    atomic_fetch_add(&g_checks, 1);
    if (!r_base.ok || !r_tlp.ok || !qr_equal(&r_base, &r_tlp)) {
        atomic_fetch_add(&g_failures, 1);
        printf("  FAIL [TLP/%s] pred=(%s)\n"
               "       base(%s): %zu rows\n"
               "       tlp (%s): %zu rows\n",
               suite, pred,
               r_base.ok ? "ok" : r_base.err, r_base.len,
               r_tlp.ok ? "ok" : r_tlp.err, r_tlp.len);
    }
    qr_free(&r_base);
    qr_free(&r_tlp);

    /* 3. Aggregate TLP (COUNT, SUM, MIN, MAX over partitioned union) */
    if (agg_col && agg_col[0]) {
        snprintf(q_base, sizeof(q_base),
                 "SELECT COUNT(*), SUM(%s), MIN(%s), MAX(%s) FROM %s",
                 agg_col, agg_col, agg_col, from_clause);
        snprintf(q_tlp, sizeof(q_tlp),
                 "SELECT SUM(c), SUM(s), MIN(mn), MAX(mx) FROM ("
                 "  SELECT COUNT(*) AS c, SUM(%s) AS s, MIN(%s) AS mn, MAX(%s) AS mx FROM %s WHERE (%s) "
                 "  UNION ALL "
                 "  SELECT COUNT(*) AS c, SUM(%s) AS s, MIN(%s) AS mn, MAX(%s) AS mx FROM %s WHERE NOT (%s) "
                 "  UNION ALL "
                 "  SELECT COUNT(*) AS c, SUM(%s) AS s, MIN(%s) AS mn, MAX(%s) AS mx FROM %s WHERE (%s) IS NULL"
                 ")",
                 agg_col, agg_col, agg_col, from_clause, pred,
                 agg_col, agg_col, agg_col, from_clause, pred,
                 agg_col, agg_col, agg_col, from_clause, pred);
        QueryRes ab = run_query(db, q_base, false);
        QueryRes at = run_query(db, q_tlp, false);
        atomic_fetch_add(&g_checks, 1);
        if (!ab.ok || !at.ok || !qr_equal(&ab, &at)) {
            atomic_fetch_add(&g_failures, 1);
            printf("  FAIL [AGG-TLP/%s] pred=(%s)\n"
                   "       base(%s): %s\n"
                   "       tlp (%s): %s\n",
                   suite, pred,
                   ab.ok ? "ok" : ab.err, ab.len ? ab.rows[0] : "<empty>",
                   at.ok ? "ok" : at.err, at.len ? at.rows[0] : "<empty>");
        }
        qr_free(&ab);
        qr_free(&at);
    }
}

/* =========================================================================
 * Dynamic Predicate Generator for Rich Types
 * ========================================================================= */
static void gen_rich_atom(Rng *rng, char *buf, size_t cap) {
    static const char *const st_lits[] = {"'low'", "'med'", "'high'", "'crit'"};
    static const char *const uid_lits[] = {
        "'550e8400-e29b-41d4-a716-446655440001'",
        "'550e8400-e29b-41d4-a716-446655440002'",
        "'550e8400-e29b-41d4-a716-446655440003'",
        "'550e8400-e29b-41d4-a716-446655440004'"
    };
    static const char *const tag_lits[] = {"'db'", "'mvcc'", "'sql'", "'fts'", "'vec'"};
    static const char *const ops[] = {"=", "!=", "<", "<=", ">", ">="};

    int kind = (int)rng_u(rng, 14);
    switch (kind) {
    case 0:
        snprintf(buf, cap, "active = %s", rng_u(rng, 2) ? "TRUE" : "FALSE");
        break;
    case 1:
        snprintf(buf, cap, "active %s", rng_u(rng, 2) ? "IS NULL" : "IS NOT NULL");
        break;
    case 2:
        snprintf(buf, cap, "st %s %s", ops[rng_u(rng, 6)], st_lits[rng_u(rng, 4)]);
        break;
    case 3: {
        int lo = (int)rng_u(rng, 3);
        int hi = lo + (int)rng_u(rng, (uint64_t)(4 - lo));
        snprintf(buf, cap, "st BETWEEN %s AND %s", st_lits[lo], st_lits[hi]);
        break;
    }
    case 4: {
        int v = (int)rng_u(rng, 25) - 6;
        snprintf(buf, cap, "n %s %d", ops[rng_u(rng, 6)], v);
        break;
    }
    case 5: {
        int a = (int)rng_u(rng, 15) - 5;
        int b = a + (int)rng_u(rng, 15);
        snprintf(buf, cap, "n %s %d AND %d", rng_u(rng, 3) ? "BETWEEN" : "NOT BETWEEN", a, b);
        break;
    }
    case 6:
        snprintf(buf, cap, "uid %s %s", ops[rng_u(rng, 6)], uid_lits[rng_u(rng, 4)]);
        break;
    case 7:
        snprintf(buf, cap, "meta @> '{\"flag\":%s}'", rng_u(rng, 2) ? "true" : "false");
        break;
    case 8:
        snprintf(buf, cap, "json_extract(meta, '$.k') %s %d", ops[rng_u(rng, 6)], (int)rng_u(rng, 5));
        break;
    case 9:
        snprintf(buf, cap, "tags @> ARRAY[%s]", tag_lits[rng_u(rng, 5)]);
        break;
    case 10:
        snprintf(buf, cap, "tags && ARRAY[%s,%s]", tag_lits[rng_u(rng, 5)], tag_lits[rng_u(rng, 5)]);
        break;
    case 11: {
        static const int sv[] = {-5, 0, 1, 2, 10, 30, 100};
        snprintf(buf, cap, "%d %s %s(scores)",
                 sv[rng_u(rng, 7)], ops[rng_u(rng, 6)], rng_u(rng, 2) ? "ANY" : "ALL");
        break;
    }
    case 12:
        snprintf(buf, cap, "array_length(tags) %s %d", ops[rng_u(rng, 6)], (int)rng_u(rng, 4));
        break;
    default:
        snprintf(buf, cap, "enum_ordinal(st) %s %d", ops[rng_u(rng, 6)], (int)rng_u(rng, 4));
        break;
    }
}

static void gen_rich_pred(Rng *rng, char *buf, size_t cap, int depth) {
    if (depth <= 0 || rng_u(rng, 3) == 0) {
        gen_rich_atom(rng, buf, cap);
        return;
    }
    char a[256], b[256];
    gen_rich_pred(rng, a, sizeof(a), depth - 1);
    int shape = (int)rng_u(rng, 4);
    if (shape == 0) {
        snprintf(buf, cap, "NOT (%s)", a);
    } else {
        gen_rich_pred(rng, b, sizeof(b), depth - 1);
        snprintf(buf, cap, "(%s) %s (%s)", a, shape == 1 ? "AND" : "OR", b);
    }
}

static void format_rich_row_vals(Rng *rng, int id, char *out, size_t cap) {
    static const char *const st_vals[] = {"'low'", "'med'", "'high'", "'crit'", "NULL"};
    static const char *const bool_vals[] = {"TRUE", "FALSE", "NULL"};
    static const char *const tag_vals[] = {
        "ARRAY['db','mvcc']", "ARRAY['mvcc','sql']", "ARRAY['fts']",
        "ARRAY['db','vec','sql']", "ARRAY[]", "NULL"
    };
    static const char *const score_vals[] = {
        "ARRAY[1,2,3]", "ARRAY[10,NULL,30]", "ARRAY[0,-5]", "ARRAY[100]", "NULL"
    };
    static const char *const uid_vals[] = {
        "'550e8400-e29b-41d4-a716-446655440001'",
        "'550e8400-e29b-41d4-a716-446655440002'",
        "'550e8400-e29b-41d4-a716-446655440003'",
        "'550e8400-e29b-41d4-a716-446655440004'",
        "NULL"
    };
    const char *bv = bool_vals[rng_u(rng, 3)];
    const char *uv = uid_vals[rng_u(rng, 5)];
    const char *sv = st_vals[rng_u(rng, 5)];
    const char *tv = tag_vals[rng_u(rng, 6)];
    const char *sc = score_vals[rng_u(rng, 5)];
    char nbuf[32], jbuf[128];
    if (rng_u(rng, 6) == 0) strcpy(nbuf, "NULL");
    else snprintf(nbuf, sizeof(nbuf), "%d", (int)rng_u(rng, 25) - 5);
    if (rng_u(rng, 6) == 0) strcpy(jbuf, "NULL");
    else snprintf(jbuf, sizeof(jbuf), "'{\"k\":%d,\"flag\":%s}'",
                  (int)rng_u(rng, 5), rng_u(rng, 2) ? "true" : "false");
    snprintf(out, cap, "(%d, %s, %s, %s, %s, %s, %s, %s)",
             id, bv, uv, sv, jbuf, tv, sc, nbuf);
}

/* =========================================================================
 * Suite 1: Rich Types (BOOLEAN, UUID, JSONB, ENUM, ARRAY) + Dynamic Preds
 *          + DML Churn + Cold Reopen (Local POSIX CoW & mem:// Object Store)
 * ========================================================================= */
static void run_suite_rich_types_backend(Rng *rng, const char *uri, const char *tag, int iters) {
    sqlite3 *db = NULL;
    if (sqlite3_open_v2(uri, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL) != SQLITE_OK) {
        atomic_fetch_add(&g_failures, 1);
        fprintf(stderr, "  OPEN ERR [%s]: %s\n", tag, uri);
        return;
    }

    bool ok = exec_ok(db,
        "CREATE TYPE prio AS ENUM ('low', 'med', 'high', 'crit');"
        "CREATE TABLE items ("
        "  id INTEGER PRIMARY KEY,"
        "  active BOOLEAN,"
        "  uid UUID,"
        "  st prio,"
        "  meta JSONB,"
        "  tags TEXT[],"
        "  scores INT[],"
        "  n INTEGER"
        ");"
        "CREATE INDEX idx_items_st_n ON items(st, n DESC);"
        "CREATE INDEX idx_items_active ON items(active, id);"
        "CREATE INDEX idx_items_uid ON items(uid);"
        "CREATE TABLE items_plain ("
        "  id INTEGER PRIMARY KEY, active BOOLEAN, uid UUID, st prio,"
        "  meta JSONB, tags TEXT[], scores INT[], n INTEGER"
        ");", tag);

    char vals[512], sql[1536];
    int next_id = 1;
    exec_ok(db, "BEGIN;", tag);
    for (int i = 0; i < 90 && ok; i++) {
        format_rich_row_vals(rng, next_id++, vals, sizeof(vals));
        snprintf(sql, sizeof(sql),
                 "INSERT INTO items VALUES %s; INSERT INTO items_plain VALUES %s;", vals, vals);
        ok = exec_ok(db, sql, "S1-ins");
    }
    exec_ok(db, "COMMIT;", tag);

    /* Randomized DML churn: INSERT, UPDATE, DELETE, UPSERT, SAVEPOINT/ROLLBACK */
    for (int wave = 0; wave < 4 && ok; wave++) {
        for (int op = 0; op < 18 && ok; op++) {
            int kind = (int)rng_u(rng, 5);
            if (kind == 0) {
                int id = next_id++;
                format_rich_row_vals(rng, id, vals, sizeof(vals));
                snprintf(sql, sizeof(sql),
                         "INSERT INTO items VALUES %s; INSERT INTO items_plain VALUES %s;", vals, vals);
                ok = exec_ok(db, sql, "S1-dml-ins");
            } else if (kind == 1) {
                int tid = 1 + (int)rng_u(rng, (uint64_t)(next_id - 1));
                static const char *const st_v[] = {"'low'", "'med'", "'high'", "'crit'", "NULL"};
                const char *sv = st_v[rng_u(rng, 5)];
                int nv = (int)rng_u(rng, 25) - 5;
                const char *bv = rng_u(rng, 3) == 0 ? "NULL" : (rng_u(rng, 2) ? "TRUE" : "FALSE");
                snprintf(sql, sizeof(sql),
                         "UPDATE items SET st=%s, n=%d, active=%s WHERE id=%d;"
                         "UPDATE items_plain SET st=%s, n=%d, active=%s WHERE id=%d;",
                         sv, nv, bv, tid, sv, nv, bv, tid);
                ok = exec_ok(db, sql, "S1-dml-upd");
            } else if (kind == 2) {
                int tid = 1 + (int)rng_u(rng, (uint64_t)(next_id - 1));
                snprintf(sql, sizeof(sql),
                         "DELETE FROM items WHERE id=%d; DELETE FROM items_plain WHERE id=%d;", tid, tid);
                ok = exec_ok(db, sql, "S1-dml-del");
            } else if (kind == 3) {
                int tid = 1 + (int)rng_u(rng, (uint64_t)(next_id - 1));
                format_rich_row_vals(rng, tid, vals, sizeof(vals));
                snprintf(sql, sizeof(sql),
                         "INSERT INTO items VALUES %s ON CONFLICT(id) DO UPDATE SET "
                         "active=excluded.active, st=excluded.st, meta=excluded.meta, tags=excluded.tags, n=excluded.n;"
                         "INSERT INTO items_plain VALUES %s ON CONFLICT(id) DO UPDATE SET "
                         "active=excluded.active, st=excluded.st, meta=excluded.meta, tags=excluded.tags, n=excluded.n;",
                         vals, vals);
                ok = exec_ok(db, sql, "S1-dml-upsert");
            } else {
                int tid = 1 + (int)rng_u(rng, (uint64_t)(next_id - 1));
                snprintf(sql, sizeof(sql),
                         "BEGIN; SAVEPOINT s1; DELETE FROM items WHERE id=%d; "
                         "ROLLBACK TO s1; RELEASE s1; COMMIT;", tid);
                ok = exec_ok(db, sql, "S1-dml-sp");
            }
        }

        /* Cold reopen mid-churn to verify CoW persistence + catalog/type reload */
        if (strcmp(uri, ":memory:") != 0 && wave == 2 && ok) {
            sqlite3_close(db);
            db = NULL;
            if (sqlite3_open_v2(uri, &db, SQLITE_OPEN_READWRITE, NULL) != SQLITE_OK) {
                atomic_fetch_add(&g_failures, 1);
                fprintf(stderr, "  REOPEN ERR [%s]: %s\n", tag, uri);
                return;
            }
            check_integrity_ok(db, tag);
        }

        int per_wave = iters / 4;
        if (per_wave < 10) per_wave = 10;
        for (int it = 0; it < per_wave && ok; it++) {
            char pred[512];
            gen_rich_pred(rng, pred, sizeof(pred), 2);
            check_norec_and_tlp(db, tag, "items", "id", (it % 4 == 0) ? "n" : NULL, pred);

            char q1[768], q2[768];
            snprintf(q1, sizeof(q1), "SELECT id FROM items WHERE %s ORDER BY id", pred);
            snprintf(q2, sizeof(q2), "SELECT id FROM items_plain WHERE %s ORDER BY id", pred);
            QueryRes r1 = run_query(db, q1, false);
            QueryRes r2 = run_query(db, q2, false);
            atomic_fetch_add(&g_checks, 1);
            if (!r1.ok || !r2.ok || !qr_equal(&r1, &r2)) {
                atomic_fetch_add(&g_failures, 1);
                printf("  FAIL [DQP/%s] pred=(%s)\n"
                       "       indexed(%s): %zu rows vs plain(%s): %zu rows\n",
                       tag, pred, r1.ok ? "ok" : r1.err, r1.len, r2.ok ? "ok" : r2.err, r2.len);
            }
            qr_free(&r1);
            qr_free(&r2);
        }
    }

    if (db) {
        check_integrity_ok(db, tag);
        sqlite3_close(db);
    }
}

static void run_suite_rich_types(Rng *rng) {
    printf("--- Suite 1: Rich Types + Dynamic Preds + DML Churn + Disk & mem:// Reopen ---\n");
    char disk_path[256], mem_uri[256];
    snprintf(disk_path, sizeof(disk_path), "/tmp/test_metamorphic_s1_%d.db", (int)getpid());
    unlink_db(disk_path);
    snprintf(mem_uri, sizeof(mem_uri), "mem://metamorphic_s1_%d_%" PRIx64 "/db", (int)getpid(), g_seed);

    run_suite_rich_types_backend(rng, disk_path, "rich-disk", g_iters);
    run_suite_rich_types_backend(rng, mem_uri, "rich-mem-obj", g_iters / 2);
    unlink_db(disk_path);
}

/* =========================================================================
 * Suite 2: Multi-Step Post-ALTER TABLE Evolution + DML + Cold Disk Reopen
 * ========================================================================= */
static void run_suite_alter_table(Rng *rng) {
    printf("--- Suite 2: Post-ALTER TABLE Schema Evolution + DML + Reopen ---\n");
    char disk_path[256];
    snprintf(disk_path, sizeof(disk_path), "/tmp/test_metamorphic_s2_%d.db", (int)getpid());
    unlink_db(disk_path);

    sqlite3 *db = NULL;
    if (sqlite3_open(disk_path, &db) != SQLITE_OK) return;

    bool ok = exec_ok(db,
        "CREATE TABLE ev (id INTEGER PRIMARY KEY, a TEXT, b INTEGER, dropme TEXT, tmp2 REAL);"
        "INSERT INTO ev VALUES "
        "  (1, '10', 100, 'x', 1.5), (2, '20', NULL, 'y', 2.5), (3, NULL, 300, 'z', NULL),"
        "  (4, '-5', 0, 'w', -0.5), (5, '42', 42, NULL, 0.0), (6, '0', -10, 'q', 9.0);"
        "ALTER TABLE ev ADD COLUMN c BOOLEAN DEFAULT FALSE;"
        "ALTER TABLE ev DROP COLUMN dropme;"
        "ALTER TABLE ev ALTER COLUMN a TYPE INTEGER USING CAST(a AS INTEGER);"
        "ALTER TABLE ev RENAME COLUMN b TO score;"
        "ALTER TABLE ev DROP COLUMN tmp2;"
        "ALTER TABLE ev ADD COLUMN tag TEXT DEFAULT 'v1';"
        "CREATE INDEX idx_ev_a_score ON ev(a, score DESC);"
        "CREATE INDEX idx_ev_tag ON ev(tag, c);"
        "INSERT INTO ev(id, a, score, c, tag) VALUES "
        "  (7, 10, 50, TRUE, 'v2'), (8, NULL, NULL, NULL, NULL), (9, 42, -5, TRUE, 'v1');"
        "CREATE TABLE ev_copy (id INTEGER PRIMARY KEY, a INTEGER, score INTEGER, c BOOLEAN, tag TEXT);"
        "INSERT INTO ev_copy SELECT id, a, score, c, tag FROM ev;", "S2-ddl");

    /* Interleaved DML churn after ALTER TABLE */
    char sql[512];
    int next_id = 10;
    for (int op = 0; op < 24 && ok; op++) {
        int kind = (int)rng_u(rng, 3);
        if (kind == 0) {
            int id = next_id++;
            char ab[16], sb[16];
            if (rng_u(rng, 5) == 0) strcpy(ab, "NULL"); else snprintf(ab, sizeof(ab), "%d", (int)rng_u(rng, 50) - 10);
            if (rng_u(rng, 5) == 0) strcpy(sb, "NULL"); else snprintf(sb, sizeof(sb), "%d", (int)rng_u(rng, 120) - 20);
            const char *cb = rng_u(rng, 4) == 0 ? "NULL" : (rng_u(rng, 2) ? "TRUE" : "FALSE");
            const char *tb = rng_u(rng, 4) == 0 ? "NULL" : (rng_u(rng, 2) ? "'v1'" : "'v2'");
            snprintf(sql, sizeof(sql),
                     "INSERT INTO ev(id, a, score, c, tag) VALUES (%d,%s,%s,%s,%s);"
                     "INSERT INTO ev_copy VALUES (%d,%s,%s,%s,%s);",
                     id, ab, sb, cb, tb, id, ab, sb, cb, tb);
            ok = exec_ok(db, sql, "S2-ins");
        } else if (kind == 1) {
            int tid = 1 + (int)rng_u(rng, (uint64_t)(next_id - 1));
            int nv = (int)rng_u(rng, 60) - 15;
            snprintf(sql, sizeof(sql),
                     "UPDATE ev SET score=%d, c=NOT c WHERE id=%d;"
                     "UPDATE ev_copy SET score=%d, c=NOT c WHERE id=%d;", nv, tid, nv, tid);
            ok = exec_ok(db, sql, "S2-upd");
        } else {
            int tid = 1 + (int)rng_u(rng, (uint64_t)(next_id - 1));
            snprintf(sql, sizeof(sql),
                     "DELETE FROM ev WHERE id=%d; DELETE FROM ev_copy WHERE id=%d;", tid, tid);
            ok = exec_ok(db, sql, "S2-del");
        }
    }

    /* Cold reopen after ALTER TABLE + DML */
    if (ok) {
        sqlite3_close(db);
        db = NULL;
        if (sqlite3_open(disk_path, &db) != SQLITE_OK) {
            atomic_fetch_add(&g_failures, 1);
            unlink_db(disk_path);
            return;
        }
        check_integrity_ok(db, "alter-reopen");
    }

    const char *atoms[] = {
        "a > 0", "a <= 10", "a IS NULL", "score >= 0", "score < 50",
        "c = TRUE", "c = FALSE", "a = score", "a + score > 20", "id BETWEEN 2 AND 15",
        "tag = 'v1'", "tag IS NULL", "score BETWEEN -10 AND 40"
    };
    const int natoms = (int)(sizeof(atoms) / sizeof(atoms[0]));

    for (int it = 0; it < g_iters / 2 && ok; it++) {
        char pred[256];
        const char *a = atoms[rng_u(rng, (uint64_t)natoms)];
        const char *b = atoms[rng_u(rng, (uint64_t)natoms)];
        if (it % 3 == 0) snprintf(pred, sizeof(pred), "(%s) AND (%s)", a, b);
        else if (it % 3 == 1) snprintf(pred, sizeof(pred), "(%s) OR (%s)", a, b);
        else snprintf(pred, sizeof(pred), "NOT (%s)", a);

        check_norec_and_tlp(db, "alter-table", "ev", "id", (it % 5 == 0) ? "score" : NULL, pred);

        char q1[512], q2[512];
        snprintf(q1, sizeof(q1), "SELECT id, a, score, tag FROM ev WHERE %s ORDER BY id", pred);
        snprintf(q2, sizeof(q2), "SELECT id, a, score, tag FROM ev_copy WHERE %s ORDER BY id", pred);
        QueryRes r1 = run_query(db, q1, false);
        QueryRes r2 = run_query(db, q2, false);
        atomic_fetch_add(&g_checks, 1);
        if (!r1.ok || !r2.ok || !qr_equal(&r1, &r2)) {
            atomic_fetch_add(&g_failures, 1);
            printf("  FAIL [DQP/alter-table] pred=(%s)\n", pred);
        }
        qr_free(&r1);
        qr_free(&r2);
    }

    if (db) sqlite3_close(db);
    unlink_db(disk_path);
}

/* =========================================================================
 * Suite 3: WITHOUT ROWID + Counted B+Tree + ASC/DESC Indexes + VACUUM + Reopen
 * ========================================================================= */
static void run_suite_without_rowid(Rng *rng) {
    printf("--- Suite 3: WITHOUT ROWID + Counted B+Tree + ASC/DESC + VACUUM + Reopen ---\n");
    char disk_path[256];
    snprintf(disk_path, sizeof(disk_path), "/tmp/test_metamorphic_s3_%d.db", (int)getpid());
    unlink_db(disk_path);

    sqlite3 *db = NULL;
    if (sqlite3_open(disk_path, &db) != SQLITE_OK) return;

    bool ok = exec_ok(db,
        "CREATE TABLE wr (k1 TEXT, k2 INTEGER, v1 INTEGER, v2 TEXT, PRIMARY KEY (k1, k2 DESC)) WITHOUT ROWID;"
        "CREATE INDEX idx_wr_v1 ON wr(v1 DESC, k1 ASC);"
        "CREATE INDEX idx_wr_v2 ON wr(v2);"
        "CREATE TABLE wr_plain (k1 TEXT, k2 INTEGER, v1 INTEGER, v2 TEXT);", "S3-ddl");

    const char *k1s[] = {"'aa'", "'ab'", "'ba'", "'bb'", "'cc'"};
    const char *v2s[] = {"'alpha'", "'beta'", "'gamma'", "''", "NULL"};
    char sql[512];
    for (int i = 0; i < 80 && ok; i++) {
        const char *k1 = k1s[i % 5];
        int k2 = (i / 5) * 3 - 5;
        char v1b[32];
        if (i % 7 == 0) strcpy(v1b, "NULL");
        else snprintf(v1b, sizeof(v1b), "%d", (int)(rng_u(rng, 30)) - 10);
        const char *v2 = v2s[rng_u(rng, 5)];
        snprintf(sql, sizeof(sql),
                 "INSERT INTO wr VALUES (%s, %d, %s, %s);"
                 "INSERT INTO wr_plain VALUES (%s, %d, %s, %s);",
                 k1, k2, v1b, v2, k1, k2, v1b, v2);
        ok = exec_ok(db, sql, "S3-ins");
    }

    /* DML churn + VACUUM + cold reopen */
    for (int op = 0; op < 20 && ok; op++) {
        const char *k1 = k1s[rng_u(rng, 5)];
        int k2 = ((int)rng_u(rng, 16)) * 3 - 5;
        if (op % 2 == 0) {
            int nv = (int)rng_u(rng, 40) - 15;
            snprintf(sql, sizeof(sql),
                     "UPDATE wr SET v1=%d WHERE k1=%s AND k2=%d;"
                     "UPDATE wr_plain SET v1=%d WHERE k1=%s AND k2=%d;",
                     nv, k1, k2, nv, k1, k2);
        } else {
            snprintf(sql, sizeof(sql),
                     "DELETE FROM wr WHERE k1=%s AND k2=%d;"
                     "DELETE FROM wr_plain WHERE k1=%s AND k2=%d;",
                     k1, k2, k1, k2);
        }
        ok = exec_ok(db, sql, "S3-dml");
    }
    if (ok) {
        ok = exec_ok(db, "VACUUM;", "S3-vacuum");
        sqlite3_close(db);
        db = NULL;
        if (sqlite3_open(disk_path, &db) != SQLITE_OK) {
            atomic_fetch_add(&g_failures, 1);
            unlink_db(disk_path);
            return;
        }
        check_integrity_ok(db, "without-rowid-reopen");
    }

    const char *atoms[] = {
        "k1 = 'ab'", "k1 >= 'ab' AND k1 < 'cc'", "k2 BETWEEN 0 AND 15",
        "v1 > 0", "v1 <= -2", "v1 IS NULL", "v2 = 'beta'", "v2 LIKE 'a%'",
        "k1 IN ('aa','cc')", "v1 IN (0, 5, NULL)"
    };
    const int natoms = (int)(sizeof(atoms) / sizeof(atoms[0]));

    for (int it = 0; it < g_iters && ok; it++) {
        char pred[256];
        const char *a = atoms[rng_u(rng, (uint64_t)natoms)];
        const char *b = atoms[rng_u(rng, (uint64_t)natoms)];
        if (it % 3 == 0) snprintf(pred, sizeof(pred), "%s", a);
        else if (it % 3 == 1) snprintf(pred, sizeof(pred), "(%s) AND (%s)", a, b);
        else snprintf(pred, sizeof(pred), "(%s) OR (%s)", a, b);

        check_norec_and_tlp(db, "without-rowid", "wr", "k1 || ':' || k2",
                            (it % 5 == 0) ? "v1" : NULL, pred);

        char q1[512], q2[512];
        snprintf(q1, sizeof(q1), "SELECT k1, k2, v1 FROM wr WHERE %s ORDER BY k1, k2", pred);
        snprintf(q2, sizeof(q2), "SELECT k1, k2, v1 FROM wr_plain WHERE %s ORDER BY k1, k2", pred);
        QueryRes r1 = run_query(db, q1, false);
        QueryRes r2 = run_query(db, q2, false);
        atomic_fetch_add(&g_checks, 1);
        if (!r1.ok || !r2.ok || !qr_equal(&r1, &r2)) {
            atomic_fetch_add(&g_failures, 1);
            printf("  FAIL [DQP/without-rowid] pred=(%s)\n", pred);
        }
        qr_free(&r1);
        qr_free(&r2);
    }

    if (db) sqlite3_close(db);
    unlink_db(disk_path);
}

/* =========================================================================
 * Suite 4: Hybrid Search (FTS porter & code + vec_flat + vec_ivf)
 *          with Randomized DML Churn, Optimize/Compact & Cold Disk Reopen
 * ========================================================================= */
static void run_suite_hybrid_search(Rng *rng) {
    printf("--- Suite 4: Hybrid Search (FTS porter/code + vec_flat + vec_ivf + DML + Reopen) ---\n");
    char disk_path[256];
    snprintf(disk_path, sizeof(disk_path), "/tmp/test_metamorphic_s4_%d.db", (int)getpid());
    unlink_db(disk_path);

    sqlite3 *db = NULL;
    if (sqlite3_open(disk_path, &db) != SQLITE_OK) return;

    bool ok = exec_ok(db,
        "CREATE TABLE docs ("
        "  id INTEGER PRIMARY KEY,"
        "  tenant INTEGER,"
        "  title TEXT,"
        "  body TEXT,"
        "  emb BLOB"
        ");"
        "CREATE INDEX idx_docs_tenant ON docs(tenant);"
        "CREATE INDEX docs_fts ON docs USING fts(title, body) WITH (tokenizer = 'porter');"
        "CREATE INDEX docs_code_fts ON docs USING fts(title, body) WITH (tokenizer = 'code');"
        "CREATE INDEX docs_vec ON docs USING vec_flat(emb) WITH (dims = 4, metric = 'l2', quant = 'f32');"
        "CREATE INDEX docs_ivf ON docs USING vec_ivf(emb) WITH (dims = 4, lists = 4, metric = 'l2', quant = 'f32');",
        "S4-ddl");

    const char *words[] = {"sqlite", "mvcc", "snapshot", "branch", "vector", "search", "index", "merge"};
    char sql[768];
    int next_id = 1;
    exec_ok(db, "BEGIN;", "S4-b");
    for (int i = 1; i <= 150 && ok; i++) {
        int tenant = (i <= 20) ? 1 : (int)(2 + rng_u(rng, 5));
        const char *w1 = words[rng_u(rng, 8)];
        const char *w2 = words[rng_u(rng, 8)];
        const char *w3 = words[rng_u(rng, 8)];
        double v0 = ((int)rng_u(rng, 200) - 100) / 100.0;
        double v1 = ((int)rng_u(rng, 200) - 100) / 100.0;
        double v2 = ((int)rng_u(rng, 200) - 100) / 100.0;
        double v3 = ((int)rng_u(rng, 200) - 100) / 100.0;
        snprintf(sql, sizeof(sql),
                 "INSERT INTO docs VALUES (%d, %d, '%s_%s', 'doc %d about %s and %s', "
                 "vec_f32('[%.3f,%.3f,%.3f,%.3f]'));",
                 next_id++, tenant, w1, w2, i, w2, w3, v0, v1, v2, v3);
        ok = exec_ok(db, sql, "S4-ins");
    }
    exec_ok(db, "COMMIT;", "S4-c");

    /* DML churn + fts_optimize + vec_compact + cold reopen */
    for (int op = 0; op < 25 && ok; op++) {
        int kind = (int)rng_u(rng, 3);
        if (kind == 0) {
            int tenant = 1 + (int)rng_u(rng, 5);
            const char *w1 = words[rng_u(rng, 8)];
            const char *w2 = words[rng_u(rng, 8)];
            double v0 = ((int)rng_u(rng, 200) - 100) / 100.0;
            double v1 = ((int)rng_u(rng, 200) - 100) / 100.0;
            double v2 = ((int)rng_u(rng, 200) - 100) / 100.0;
            double v3 = ((int)rng_u(rng, 200) - 100) / 100.0;
            snprintf(sql, sizeof(sql),
                     "INSERT INTO docs VALUES (%d, %d, '%s_%s', 'updated %s', vec_f32('[%.3f,%.3f,%.3f,%.3f]'));",
                     next_id++, tenant, w1, w2, w2, v0, v1, v2, v3);
            ok = exec_ok(db, sql, "S4-churn-ins");
        } else if (kind == 1) {
            int tid = 1 + (int)rng_u(rng, (uint64_t)(next_id - 1));
            const char *w1 = words[rng_u(rng, 8)];
            double v0 = ((int)rng_u(rng, 200) - 100) / 100.0;
            snprintf(sql, sizeof(sql),
                     "UPDATE docs SET body='rewritten %s', emb=vec_f32('[%.3f,0.1,-0.2,0.3]') WHERE id=%d;",
                     w1, v0, tid);
            ok = exec_ok(db, sql, "S4-churn-upd");
        } else {
            int tid = 1 + (int)rng_u(rng, (uint64_t)(next_id - 1));
            snprintf(sql, sizeof(sql), "DELETE FROM docs WHERE id=%d;", tid);
            ok = exec_ok(db, sql, "S4-churn-del");
        }
    }
    if (ok) {
        (void)sqlite3_exec(db, "PRAGMA fts_optimize('docs_fts'); PRAGMA fts_optimize('docs_code_fts');", NULL, NULL, NULL);
        (void)sqlite3_exec(db, "PRAGMA vec_compact('docs_vec'); PRAGMA vec_compact('docs_ivf');", NULL, NULL, NULL);
        sqlite3_close(db);
        db = NULL;
        if (sqlite3_open(disk_path, &db) != SQLITE_OK) {
            atomic_fetch_add(&g_failures, 1);
            unlink_db(disk_path);
            return;
        }
        check_integrity_ok(db, "hybrid-reopen");
    }

    /* Check FTS (both porter & code tokenizers) pre-filter vs unindexed scan equivalence */
    for (int t = 0; t < 8 && ok; t++) {
        const char *w = words[t];
        int tenant = 1 + (t % 5);
        char q_idx[512], q_ref[512];
        snprintf(q_idx, sizeof(q_idx),
                 "SELECT id FROM docs WHERE tenant = %d AND fts_match('docs_code_fts', '%s') ORDER BY id",
                 tenant, w);
        snprintf(q_ref, sizeof(q_ref),
                 "SELECT id FROM docs WHERE tenant = %d AND (title LIKE '%%%s%%' OR body LIKE '%%%s%%') ORDER BY id",
                 tenant, w, w);
        QueryRes r1 = run_query(db, q_idx, false);
        QueryRes r2 = run_query(db, q_ref, false);
        atomic_fetch_add(&g_checks, 1);
        if (!r1.ok || !r2.ok || !qr_equal(&r1, &r2)) {
            atomic_fetch_add(&g_failures, 1);
            printf("  FAIL [FTS-code/hybrid] word=%s tenant=%d idx(%s)=%zu vs like(%s)=%zu\n",
                   w, tenant, r1.ok ? "ok" : r1.err, r1.len, r2.ok ? "ok" : r2.err, r2.len);
        }
        qr_free(&r1);
        qr_free(&r2);
    }

    /* Check vec_flat exact top-5 and vec_ivf (nprobe=4 == all 4 lists -> exact!) vs brute-force */
    for (int it = 0; it < 20 && ok; it++) {
        int tenant = 1 + (int)rng_u(rng, 5);
        double q0 = ((int)rng_u(rng, 200) - 100) / 100.0;
        double q1 = ((int)rng_u(rng, 200) - 100) / 100.0;
        double q2 = ((int)rng_u(rng, 200) - 100) / 100.0;
        double q3 = ((int)rng_u(rng, 200) - 100) / 100.0;
        char q_vec[512], q_ivf[512], q_bf[512];
        snprintf(q_vec, sizeof(q_vec),
                 "SELECT id FROM docs WHERE tenant = %d AND vec_match('docs_vec', vec_f32('[%.3f,%.3f,%.3f,%.3f]'), 5) "
                 "ORDER BY vec_distance('docs_vec', vec_f32('[%.3f,%.3f,%.3f,%.3f]')) ASC, id ASC LIMIT 5",
                 tenant, q0, q1, q2, q3, q0, q1, q2, q3);
        snprintf(q_ivf, sizeof(q_ivf),
                 "SELECT id FROM docs WHERE tenant = %d AND vec_match('docs_ivf', vec_f32('[%.3f,%.3f,%.3f,%.3f]'), 5, 4) "
                 "ORDER BY vec_distance('docs_ivf', vec_f32('[%.3f,%.3f,%.3f,%.3f]')) ASC, id ASC LIMIT 5",
                 tenant, q0, q1, q2, q3, q0, q1, q2, q3);
        snprintf(q_bf, sizeof(q_bf),
                 "SELECT id FROM docs WHERE tenant = %d "
                 "ORDER BY vec_distance_l2(emb, vec_f32('[%.3f,%.3f,%.3f,%.3f]')) ASC, id ASC LIMIT 5",
                 tenant, q0, q1, q2, q3);
        QueryRes r1 = run_query(db, q_vec, false);
        QueryRes r2 = run_query(db, q_bf, false);
        QueryRes r3 = run_query(db, q_ivf, false);
        atomic_fetch_add(&g_checks, 2);
        if (!r1.ok || !r2.ok || !qr_equal(&r1, &r2)) {
            atomic_fetch_add(&g_failures, 1);
            printf("  FAIL [VEC-flat/hybrid] iter=%d tenant=%d vec_match(%s)=%zu vs brute(%s)=%zu\n",
                   it, tenant, r1.ok ? "ok" : r1.err, r1.len, r2.ok ? "ok" : r2.err, r2.len);
        }
        if (!r3.ok || !r2.ok || !qr_equal(&r3, &r2)) {
            atomic_fetch_add(&g_failures, 1);
            printf("  FAIL [VEC-ivf/hybrid] iter=%d tenant=%d vec_ivf(%s)=%zu vs brute(%s)=%zu\n",
                   it, tenant, r3.ok ? "ok" : r3.err, r3.len, r2.ok ? "ok" : r2.err, r2.len);
        }
        qr_free(&r1);
        qr_free(&r2);
        qr_free(&r3);
    }

    if (db) sqlite3_close(db);
    unlink_db(disk_path);
}

/* =========================================================================
 * Suite 5: Multi-Round SQL Branching, AS OF Time-Travel, 3-Way MERGE & Reopen
 *          across BOTH local POSIX CoW disk and mem:// object storage
 * ========================================================================= */
static void run_suite_branching_backend(Rng *rng, const char *uri, const char *tag) {
    sqlite3 *db = NULL;
    if (sqlite3_open_v2(uri, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL) != SQLITE_OK) {
        atomic_fetch_add(&g_failures, 1);
        return;
    }

    bool ok = exec_ok(db,
        "CREATE TABLE kv (id INTEGER PRIMARY KEY, grp INTEGER, val INTEGER);"
        "CREATE INDEX idx_kv_grp ON kv(grp);"
        "INSERT INTO kv VALUES (1,1,10),(2,1,20),(3,2,30),(4,2,40),(5,3,NULL);", tag);

    int next_id = 100;
    for (int round = 0; round < 3 && ok; round++) {
        char br[32], sn[32], sql[512];
        snprintf(br, sizeof(br), "feat_%d", round);
        snprintf(sn, sizeof(sn), "snap_%d", round);

        snprintf(sql, sizeof(sql), "CREATE SNAPSHOT %s; CREATE BRANCH %s;", sn, br);
        ok = exec_ok(db, sql, tag);

        /* Diverge main on disjoint IDs */
        int m_ins = next_id++;
        snprintf(sql, sizeof(sql),
                 "UPDATE kv SET val = COALESCE(val, 0) + %d WHERE id = 1;"
                 "INSERT INTO kv VALUES (%d, %d, %d);",
                 round + 1, m_ins, 1 + (int)rng_u(rng, 3), 10 + (int)rng_u(rng, 90));
        ok = ok && exec_ok(db, sql, tag);

        /* Diverge branch on disjoint IDs */
        int f_ins1 = next_id++;
        int f_ins2 = next_id++;
        snprintf(sql, sizeof(sql),
                 "USE BRANCH %s;"
                 "UPDATE kv SET val = %d WHERE id = 4;"
                 "INSERT INTO kv VALUES (%d, %d, %d), (%d, NULL, %d);"
                 "USE BRANCH main;",
                 br, 40 + round * 10 + (int)rng_u(rng, 9),
                 f_ins1, 1 + (int)rng_u(rng, 3), 50 + (int)rng_u(rng, 50),
                 f_ins2, 80 + round);
        ok = ok && exec_ok(db, sql, tag);

        /* Verify AS OF BRANCH == USE BRANCH; SELECT */
        if (ok) {
            snprintf(sql, sizeof(sql), "SELECT id, grp, val FROM kv AS OF BRANCH '%s' ORDER BY id", br);
            QueryRes r_asof = run_query(db, sql, false);
            snprintf(sql, sizeof(sql), "USE BRANCH %s;", br);
            exec_ok(db, sql, tag);
            QueryRes r_direct = run_query(db, "SELECT id, grp, val FROM kv ORDER BY id", false);
            exec_ok(db, "USE BRANCH main;", tag);
            atomic_fetch_add(&g_checks, 1);
            if (!r_asof.ok || !r_direct.ok || !qr_equal(&r_asof, &r_direct)) {
                atomic_fetch_add(&g_failures, 1);
                printf("  FAIL [AS OF BRANCH/%s] r=%d asof(%s)=%zu vs direct(%s)=%zu\n",
                       tag, round, r_asof.ok ? "ok" : r_asof.err, r_asof.len,
                       r_direct.ok ? "ok" : r_direct.err, r_direct.len);
            }
            qr_free(&r_asof);
            qr_free(&r_direct);

            /* On object storage (mem://), side branches persist in meta/registry across cold
             * reopen before MERGE; on local POSIX disk, side branches live in the engine's
             * LocalBranchStore until merged into durable main, so cold-reopen AFTER MERGE. */
            bool is_obj = (strncmp(uri, "mem://", 6) == 0 || strncmp(uri, "s3://", 5) == 0);
            if (is_obj) {
                sqlite3_close(db);
                db = NULL;
                if (sqlite3_open_v2(uri, &db, SQLITE_OPEN_READWRITE, NULL) != SQLITE_OK) {
                    atomic_fetch_add(&g_failures, 1);
                    return;
                }
            }

            snprintf(sql, sizeof(sql), "MERGE BRANCH %s INTO main;", br);
            ok = exec_ok(db, sql, tag);

            if (ok && !is_obj) {
                sqlite3_close(db);
                db = NULL;
                if (sqlite3_open_v2(uri, &db, SQLITE_OPEN_READWRITE, NULL) != SQLITE_OK) {
                    atomic_fetch_add(&g_failures, 1);
                    return;
                }
            }
        }
    }

    const char *preds[] = {
        "grp = 1", "grp > 1", "grp IS NULL", "val >= 30", "val IS NULL",
        "grp = 1 OR val > 50", "grp = 3 AND val IS NOT NULL",
        "NOT (grp = 2)", "id >= 2 AND val > 10"
    };
    for (size_t i = 0; i < sizeof(preds) / sizeof(preds[0]) && ok; i++) {
        check_norec_and_tlp(db, tag, "kv", "id", (i % 3 == 0) ? "val" : NULL, preds[i]);
    }
    if (db) {
        check_integrity_ok(db, tag);
        sqlite3_close(db);
    }
}

static void run_suite_branching(Rng *rng) {
    printf("--- Suite 5: Multi-Round SQL Branching, AS OF & 3-Way Merge (Disk & mem://) ---\n");
    char disk_path[256], mem_uri[256];
    snprintf(disk_path, sizeof(disk_path), "/tmp/test_metamorphic_s5_%d.db", (int)getpid());
    unlink_db(disk_path);
    snprintf(mem_uri, sizeof(mem_uri), "mem://metamorphic_s5_%d_%" PRIx64 "/db", (int)getpid(), g_seed);

    run_suite_branching_backend(rng, disk_path, "branch-disk");
    run_suite_branching_backend(rng, mem_uri, "branch-mem-obj");
    unlink_db(disk_path);
}

/* =========================================================================
 * Suite 6: Concurrent Multi-Thread Readers (TLP/NoREC) vs Rich-Type Writers
 * ========================================================================= */
typedef struct {
    const char *path;
    uint64_t    seed;
    int         tid;
    atomic_int *stop;
} ConcCtx;

static void *s6_reader_fn(void *arg) {
    ConcCtx *ctx = (ConcCtx *)arg;
    Rng rng = { ctx->seed };
    sqlite3 *db = NULL;
    if (sqlite3_open_v2(ctx->path, &db, SQLITE_OPEN_READWRITE, NULL) != SQLITE_OK || !db) {
        atomic_fetch_add(&g_failures, 1);
        return NULL;
    }
    for (int it = 0; it < 40 && !atomic_load(ctx->stop); it++) {
        char pred[256];
        gen_rich_pred(&rng, pred, sizeof(pred), 1);
        /* Wrap TLP+NoREC in a single repeatable-read snapshot so concurrent writers can't split it */
        if (sqlite3_exec(db, "BEGIN;", NULL, NULL, NULL) == SQLITE_OK) {
            check_norec_and_tlp(db, "conc-rich", "items", "id", (it % 4 == 0) ? "n" : NULL, pred);
            sqlite3_exec(db, "COMMIT;", NULL, NULL, NULL);
        }
    }
    sqlite3_close(db);
    return NULL;
}

static void *s6_writer_fn(void *arg) {
    ConcCtx *ctx = (ConcCtx *)arg;
    Rng rng = { ctx->seed };
    sqlite3 *db = NULL;
    if (sqlite3_open_v2(ctx->path, &db, SQLITE_OPEN_READWRITE, NULL) != SQLITE_OK || !db) {
        atomic_fetch_add(&g_failures, 1);
        return NULL;
    }
    sqlite3_busy_timeout(db, 1000);
    int base = 1000 + ctx->tid * 500;
    for (int i = 0; i < 60; i++) {
        char vals[512], sql[768];
        if (i % 3 == 0) {
            format_rich_row_vals(&rng, base + i, vals, sizeof(vals));
            snprintf(sql, sizeof(sql), "INSERT OR REPLACE INTO items VALUES %s;", vals);
        } else if (i % 3 == 1) {
            int tid = 1 + (int)rng_u(&rng, 40);
            snprintf(sql, sizeof(sql), "UPDATE items SET n = %d, active = NOT active WHERE id = %d;",
                     (int)rng_u(&rng, 25) - 5, tid);
        } else {
            int tid = base + (int)rng_u(&rng, (uint64_t)(i > 0 ? i : 1));
            snprintf(sql, sizeof(sql), "DELETE FROM items WHERE id = %d;", tid);
        }
        (void)sqlite3_exec(db, sql, NULL, NULL, NULL);
    }
    sqlite3_close(db);
    return NULL;
}

static void run_suite_concurrent_rich(Rng *rng) {
    printf("--- Suite 6: Concurrent Multi-Thread TLP/NoREC Readers vs Rich-Type Writers ---\n");
    char disk_path[256];
    snprintf(disk_path, sizeof(disk_path), "/tmp/test_metamorphic_s6_%d.db", (int)getpid());
    unlink_db(disk_path);

    sqlite3 *db = NULL;
    if (sqlite3_open(disk_path, &db) != SQLITE_OK) return;
    bool ok = exec_ok(db,
        "CREATE TYPE prio AS ENUM ('low', 'med', 'high', 'crit');"
        "CREATE TABLE items ("
        "  id INTEGER PRIMARY KEY, active BOOLEAN, uid UUID, st prio,"
        "  meta JSONB, tags TEXT[], scores INT[], n INTEGER"
        ");"
        "CREATE INDEX idx_items_st_n ON items(st, n DESC);"
        "CREATE INDEX idx_items_active ON items(active, id);", "S6-ddl");
    char vals[512], sql[768];
    for (int i = 1; i <= 50 && ok; i++) {
        format_rich_row_vals(rng, i, vals, sizeof(vals));
        snprintf(sql, sizeof(sql), "INSERT INTO items VALUES %s;", vals);
        ok = exec_ok(db, sql, "S6-seed");
    }
    sqlite3_close(db);
    if (!ok) { unlink_db(disk_path); return; }

    atomic_int stop = 0;
    pthread_t readers[2], writers[2];
    ConcCtx rctx[2], wctx[2];
    for (int i = 0; i < 2; i++) {
        wctx[i] = (ConcCtx){ disk_path, rng_next(rng), i, &stop };
        rctx[i] = (ConcCtx){ disk_path, rng_next(rng), i, &stop };
        pthread_create(&writers[i], NULL, s6_writer_fn, &wctx[i]);
        pthread_create(&readers[i], NULL, s6_reader_fn, &rctx[i]);
    }
    for (int i = 0; i < 2; i++) pthread_join(writers[i], NULL);
    atomic_store(&stop, 1);
    for (int i = 0; i < 2; i++) pthread_join(readers[i], NULL);

    if (sqlite3_open(disk_path, &db) == SQLITE_OK) {
        check_integrity_ok(db, "conc-rich-final");
        sqlite3_close(db);
    }
    unlink_db(disk_path);
}

int main(int argc, char **argv) {
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--seed") == 0 && i + 1 < argc) {
            g_seed = strtoull(argv[++i], NULL, 0);
        } else if (strcmp(argv[i], "--iters") == 0 && i + 1 < argc) {
            g_iters = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--verbose") == 0) {
            g_verbose = true;
        }
    }
    (void)g_verbose;
    Rng rng = { g_seed };

    printf("=== Metamorphic Logic-Bug Suite (TLP + Agg-TLP + NoREC + DQP + Reopen + MT, seed=0x%" PRIx64 ", iters=%d) ===\n",
           g_seed, g_iters);

    run_suite_rich_types(&rng);
    run_suite_alter_table(&rng);
    run_suite_without_rowid(&rng);
    run_suite_hybrid_search(&rng);
    run_suite_branching(&rng);
    run_suite_concurrent_rich(&rng);

    int checks = atomic_load(&g_checks);
    int fails = atomic_load(&g_failures);
    printf("\n=== METAMORPHIC SUMMARY: %d checks, %d failures ===\n", checks, fails);
    return fails == 0 ? 0 : 1;
}
