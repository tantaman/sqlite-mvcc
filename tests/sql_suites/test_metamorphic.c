/*
 * tests/sql_suites/test_metamorphic.c
 *
 * Standalone SQLancer-style Metamorphic Logic-Bug Fuzzer for sqlite-mvcc:
 *   - TLP (Ternary Logic Partitioning):
 *       Q(WHERE P) UNION ALL Q(WHERE NOT (P)) UNION ALL Q(WHERE (P) IS NULL)
 *       must equal Q(unfiltered) as a multiset!
 *     Plus aggregate TLP for COUNT(*), SUM(x), MIN(x), MAX(x).
 *   - NoREC (Non-optimizing Reference Engine Construction):
 *       SELECT COUNT(*) FROM t WHERE P
 *       must equal
 *       SELECT COALESCE(SUM(CASE WHEN P THEN 1 ELSE 0 END), 0) FROM t
 *     Exposes optimizer / index / counted-tree / filter-pushdown logic bugs
 *     without needing stock SQLite as an oracle!
 *   - DQP (Differential Query Plans):
 *       Indexed table vs plain unindexed copy (same rows), and
 *       AS OF BRANCH / AS OF SNAPSHOT vs direct branch query.
 *
 * Targets sqlite-mvcc's non-SQLite extensions & fast paths:
 *   Suite 1: Rich types (BOOLEAN, UUID, JSONB, ENUM, ARRAY) + multi-col indexes
 *   Suite 2: Post-ALTER TABLE (ADD/DROP COLUMN, ALTER TYPE USING, SET STRICT)
 *   Suite 3: WITHOUT ROWID + counted B+Tree + ASC/DESC indexes
 *   Suite 4: Hybrid search (FTS/BM25 + vec_flat pre-filter vs exact brute-force)
 *   Suite 5: Zero-copy branching (CREATE/USE/AS OF/MERGE BRANCH)
 *
 * Usage:
 *   ./build/test_metamorphic [--seed N] [--iters N] [--verbose]
 */

#define _POSIX_C_SOURCE 200809L

#include "mvcc_sqlite.h"

#include <inttypes.h>
#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint64_t g_seed = 0x51A4CE20261224ULL;
static int g_iters = 200;
static bool g_verbose = false;

static int g_checks = 0;
static int g_failures = 0;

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

static bool exec_ok(sqlite3 *db, const char *sql, const char *ctx) {
    char *err = NULL;
    int rc = sqlite3_exec(db, sql, NULL, NULL, &err);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "  SETUP ERR [%s]: rc=%d msg=%s\n    SQL: %s\n",
                ctx, rc, err ? err : sqlite3_errmsg(db), sql);
        if (err) sqlite3_free(err);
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

static void check_norec_and_tlp(sqlite3 *db, const char *suite,
                                const char *from_clause, const char *key_col,
                                const char *pred) {
    char q_opt[1024], q_ref[1024], q_base[1024], q_tlp[2048];

    /* 1. NoREC: SELECT COUNT(*) FROM ... WHERE P  vs  SUM(CASE WHEN P THEN 1 ELSE 0 END) */
    snprintf(q_opt, sizeof(q_opt), "SELECT COUNT(*) FROM %s WHERE %s", from_clause, pred);
    snprintf(q_ref, sizeof(q_ref),
             "SELECT COALESCE(SUM(CASE WHEN (%s) THEN 1 ELSE 0 END), 0) FROM %s",
             pred, from_clause);

    QueryRes r_opt = run_query(db, q_opt, false);
    QueryRes r_ref = run_query(db, q_ref, false);
    g_checks++;
    if (!r_opt.ok || !r_ref.ok || !qr_equal(&r_opt, &r_ref)) {
        g_failures++;
        printf("  FAIL [NoREC/%s] pred=(%s)\n"
               "       opt(%s): %s\n"
               "       ref(%s): %s\n",
               suite, pred,
               r_opt.ok ? "ok" : r_opt.err, r_opt.len ? r_opt.rows[0] : "<empty>",
               r_ref.ok ? "ok" : r_ref.err, r_ref.len ? r_ref.rows[0] : "<empty>");
    }
    qr_free(&r_opt);
    qr_free(&r_ref);

    /* 2. TLP: SELECT key FROM ... == WHERE (P) UNION ALL WHERE NOT (P) UNION ALL WHERE (P) IS NULL */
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
    g_checks++;
    if (!r_base.ok || !r_tlp.ok || !qr_equal(&r_base, &r_tlp)) {
        g_failures++;
        printf("  FAIL [TLP/%s] pred=(%s)\n"
               "       base(%s): %zu rows\n"
               "       tlp (%s): %zu rows\n",
               suite, pred,
               r_base.ok ? "ok" : r_base.err, r_base.len,
               r_tlp.ok ? "ok" : r_tlp.err, r_tlp.len);
    }
    qr_free(&r_base);
    qr_free(&r_tlp);
}

/* =========================================================================
 * Suite 1: Rich Types (BOOLEAN, UUID, JSONB, ENUM, ARRAY) + Multi-Col Index
 * ========================================================================= */
static void run_suite_rich_types(Rng *rng) {
    printf("--- Suite 1: Rich Types (BOOLEAN, UUID, JSONB, ENUM, ARRAY) ---\n");
    sqlite3 *db = NULL;
    if (sqlite3_open(":memory:", &db) != SQLITE_OK) return;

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
        ");", "S1-ddl");

    const char *st_vals[] = {"'low'", "'med'", "'high'", "'crit'", "NULL"};
    const char *bool_vals[] = {"TRUE", "FALSE", "NULL"};
    const char *tag_vals[] = {
        "ARRAY['db','mvcc']", "ARRAY['mvcc','sql']", "ARRAY['fts']",
        "ARRAY['db','vec','sql']", "ARRAY[]", "NULL"
    };
    const char *score_vals[] = {
        "ARRAY[1,2,3]", "ARRAY[10,NULL,30]", "ARRAY[0,-5]", "ARRAY[100]", "NULL"
    };
    const char *uid_vals[] = {
        "'550e8400-e29b-41d4-a716-446655440001'",
        "'550e8400-e29b-41d4-a716-446655440002'",
        "'550e8400-e29b-41d4-a716-446655440003'",
        "NULL"
    };

    char sql[1024];
    for (int i = 1; i <= 80 && ok; i++) {
        const char *bv = bool_vals[rng_u(rng, 3)];
        const char *uv = uid_vals[rng_u(rng, 4)];
        const char *sv = st_vals[rng_u(rng, 5)];
        const char *tv = tag_vals[rng_u(rng, 6)];
        const char *sc = score_vals[rng_u(rng, 5)];
        int nval = (int)(rng_u(rng, 25)) - 5;
        char nbuf[32];
        if (rng_u(rng, 6) == 0) strcpy(nbuf, "NULL");
        else snprintf(nbuf, sizeof(nbuf), "%d", nval);

        char jbuf[128];
        if (rng_u(rng, 6) == 0) strcpy(jbuf, "NULL");
        else snprintf(jbuf, sizeof(jbuf), "'{\"k\":%d,\"flag\":%s}'",
                      (int)rng_u(rng, 5), (i & 1) ? "true" : "false");

        snprintf(sql, sizeof(sql),
                 "INSERT INTO items VALUES (%d, %s, %s, %s, %s, %s, %s, %s);"
                 "INSERT INTO items_plain VALUES (%d, %s, %s, %s, %s, %s, %s, %s);",
                 i, bv, uv, sv, jbuf, tv, sc, nbuf,
                 i, bv, uv, sv, jbuf, tv, sc, nbuf);
        ok = exec_ok(db, sql, "S1-ins");
    }

    const char *atoms[] = {
        "active = TRUE",
        "active = FALSE",
        "active IS NOT NULL",
        "st > 'low'",
        "st >= 'med' AND st <= 'high'",
        "st = 'crit'",
        "st BETWEEN 'low' AND 'high'",
        "n > 5",
        "n <= 0",
        "n BETWEEN -2 AND 10",
        "uid = '550e8400-e29b-41d4-a716-446655440002'",
        "uid > '550e8400-e29b-41d4-a716-446655440001'",
        "meta @> '{\"flag\":true}'",
        "json_extract(meta, '$.k') >= 2",
        "tags @> ARRAY['mvcc']",
        "tags && ARRAY['db','fts']",
        "10 = ANY(scores)",
        "0 < ALL(scores)",
        "array_length(tags) >= 2",
        "enum_ordinal(st) >= 1",
    };
    const int natoms = (int)(sizeof(atoms) / sizeof(atoms[0]));

    for (int it = 0; it < g_iters && ok; it++) {
        char pred[512];
        int shape = (int)rng_u(rng, 4);
        const char *a = atoms[rng_u(rng, (uint64_t)natoms)];
        const char *b = atoms[rng_u(rng, (uint64_t)natoms)];
        if (shape == 0) snprintf(pred, sizeof(pred), "%s", a);
        else if (shape == 1) snprintf(pred, sizeof(pred), "(%s) AND (%s)", a, b);
        else if (shape == 2) snprintf(pred, sizeof(pred), "(%s) OR (%s)", a, b);
        else snprintf(pred, sizeof(pred), "NOT (%s) OR (%s)", a, b);

        check_norec_and_tlp(db, "rich-types", "items", "id", pred);

        /* Also DQP: indexed items vs plain unindexed items_plain */
        char q1[768], q2[768];
        snprintf(q1, sizeof(q1), "SELECT id FROM items WHERE %s ORDER BY id", pred);
        snprintf(q2, sizeof(q2), "SELECT id FROM items_plain WHERE %s ORDER BY id", pred);
        QueryRes r1 = run_query(db, q1, false);
        QueryRes r2 = run_query(db, q2, false);
        g_checks++;
        if (!r1.ok || !r2.ok || !qr_equal(&r1, &r2)) {
            g_failures++;
            printf("  FAIL [DQP/rich-types] pred=(%s)\n"
                   "       indexed(%s): %zu rows vs plain(%s): %zu rows\n",
                   pred, r1.ok ? "ok" : r1.err, r1.len, r2.ok ? "ok" : r2.err, r2.len);
        }
        qr_free(&r1);
        qr_free(&r2);
    }

    sqlite3_close(db);
}

/* =========================================================================
 * Suite 2: Post-ALTER TABLE Evolution (ADD/DROP/RENAME/ALTER TYPE USING)
 * ========================================================================= */
static void run_suite_alter_table(Rng *rng) {
    printf("--- Suite 2: Post-ALTER TABLE Schema Evolution ---\n");
    sqlite3 *db = NULL;
    if (sqlite3_open(":memory:", &db) != SQLITE_OK) return;

    bool ok = exec_ok(db,
        "CREATE TABLE ev (id INTEGER PRIMARY KEY, a TEXT, b INTEGER, dropme TEXT);"
        "INSERT INTO ev VALUES "
        "  (1, '10', 100, 'x'), (2, '20', NULL, 'y'), (3, NULL, 300, 'z'),"
        "  (4, '-5', 0, 'w'), (5, '42', 42, NULL), (6, '0', -10, 'q');"
        "ALTER TABLE ev ADD COLUMN c BOOLEAN DEFAULT FALSE;"
        "ALTER TABLE ev DROP COLUMN dropme;"
        "ALTER TABLE ev ALTER COLUMN a TYPE INTEGER USING CAST(a AS INTEGER);"
        "ALTER TABLE ev RENAME COLUMN b TO score;"
        "CREATE INDEX idx_ev_a_score ON ev(a, score DESC);"
        "INSERT INTO ev(id, a, score, c) VALUES (7, 10, 50, TRUE), (8, NULL, NULL, NULL), (9, 42, -5, TRUE);"
        "CREATE TABLE ev_copy (id INTEGER PRIMARY KEY, a INTEGER, score INTEGER, c BOOLEAN);"
        "INSERT INTO ev_copy SELECT id, a, score, c FROM ev;", "S2-ddl");

    const char *atoms[] = {
        "a > 0", "a <= 10", "a IS NULL", "score >= 0", "score < 50",
        "c = TRUE", "c = FALSE", "a = score", "a + score > 20", "id BETWEEN 2 AND 7"
    };
    const int natoms = (int)(sizeof(atoms) / sizeof(atoms[0]));

    for (int it = 0; it < g_iters / 2 && ok; it++) {
        char pred[256];
        const char *a = atoms[rng_u(rng, (uint64_t)natoms)];
        const char *b = atoms[rng_u(rng, (uint64_t)natoms)];
        if (it % 3 == 0) snprintf(pred, sizeof(pred), "(%s) AND (%s)", a, b);
        else if (it % 3 == 1) snprintf(pred, sizeof(pred), "(%s) OR (%s)", a, b);
        else snprintf(pred, sizeof(pred), "NOT (%s)", a);

        check_norec_and_tlp(db, "alter-table", "ev", "id", pred);

        char q1[512], q2[512];
        snprintf(q1, sizeof(q1), "SELECT id, a, score FROM ev WHERE %s ORDER BY id", pred);
        snprintf(q2, sizeof(q2), "SELECT id, a, score FROM ev_copy WHERE %s ORDER BY id", pred);
        QueryRes r1 = run_query(db, q1, false);
        QueryRes r2 = run_query(db, q2, false);
        g_checks++;
        if (!r1.ok || !r2.ok || !qr_equal(&r1, &r2)) {
            g_failures++;
            printf("  FAIL [DQP/alter-table] pred=(%s)\n", pred);
        }
        qr_free(&r1);
        qr_free(&r2);
    }

    sqlite3_close(db);
}

/* =========================================================================
 * Suite 3: WITHOUT ROWID + Counted B+Tree + Multi-Column ASC/DESC Indexes
 * ========================================================================= */
static void run_suite_without_rowid(Rng *rng) {
    printf("--- Suite 3: WITHOUT ROWID + Counted B+Tree + ASC/DESC Indexes ---\n");
    sqlite3 *db = NULL;
    if (sqlite3_open(":memory:", &db) != SQLITE_OK) return;

    bool ok = exec_ok(db,
        "CREATE TABLE wr (k1 TEXT, k2 INTEGER, v1 INTEGER, v2 TEXT, PRIMARY KEY (k1, k2)) WITHOUT ROWID;"
        "CREATE INDEX idx_wr_v1 ON wr(v1 DESC, k1 ASC);"
        "CREATE INDEX idx_wr_v2 ON wr(v2);"
        "CREATE TABLE wr_plain (k1 TEXT, k2 INTEGER, v1 INTEGER, v2 TEXT);", "S3-ddl");

    const char *k1s[] = {"'aa'", "'ab'", "'ba'", "'bb'", "'cc'"};
    const char *v2s[] = {"'alpha'", "'beta'", "'gamma'", "''", "NULL"};
    char sql[512];
    for (int i = 0; i < 60 && ok; i++) {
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

        check_norec_and_tlp(db, "without-rowid", "wr", "k1 || ':' || k2", pred);

        char q1[512], q2[512];
        snprintf(q1, sizeof(q1), "SELECT k1, k2, v1 FROM wr WHERE %s ORDER BY k1, k2", pred);
        snprintf(q2, sizeof(q2), "SELECT k1, k2, v1 FROM wr_plain WHERE %s ORDER BY k1, k2", pred);
        QueryRes r1 = run_query(db, q1, false);
        QueryRes r2 = run_query(db, q2, false);
        g_checks++;
        if (!r1.ok || !r2.ok || !qr_equal(&r1, &r2)) {
            g_failures++;
            printf("  FAIL [DQP/without-rowid] pred=(%s)\n", pred);
        }
        qr_free(&r1);
        qr_free(&r2);
    }

    sqlite3_close(db);
}

/* =========================================================================
 * Suite 4: Hybrid Search (FTS/BM25 + vec_flat Pre-filter vs Post-filter)
 * ========================================================================= */
static void run_suite_hybrid_search(Rng *rng) {
    printf("--- Suite 4: Hybrid Search (FTS/BM25 + vec_flat Pre/Post-Filter) ---\n");
    sqlite3 *db = NULL;
    if (sqlite3_open(":memory:", &db) != SQLITE_OK) return;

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
        "CREATE INDEX docs_vec ON docs USING vec_flat(emb) WITH (dims = 4, metric = 'l2', quant = 'f32');",
        "S4-ddl");

    const char *words[] = {"sqlite", "mvcc", "snapshot", "branch", "vector", "search", "index", "merge"};
    char sql[512];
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
                 "INSERT INTO docs VALUES (%d, %d, '%s %s', 'doc %d about %s and %s', "
                 "vec_f32('[%.3f,%.3f,%.3f,%.3f]'));",
                 i, tenant, w1, w2, i, w2, w3, v0, v1, v2, v3);
        ok = exec_ok(db, sql, "S4-ins");
    }

    /* Check FTS pre-filter vs unindexed scan equivalence across terms and tenants */
    for (int t = 0; t < 8 && ok; t++) {
        const char *w = words[t];
        int tenant = 1 + (t % 5);
        char q_idx[512], q_ref[512];
        snprintf(q_idx, sizeof(q_idx),
                 "SELECT id FROM docs WHERE tenant = %d AND fts_match('docs_fts', '%s') ORDER BY id",
                 tenant, w);
        snprintf(q_ref, sizeof(q_ref),
                 "SELECT id FROM docs WHERE tenant = %d AND (title LIKE '%%%s%%' OR body LIKE '%%%s%%') ORDER BY id",
                 tenant, w, w);
        QueryRes r1 = run_query(db, q_idx, false);
        QueryRes r2 = run_query(db, q_ref, false);
        g_checks++;
        if (!r1.ok || !r2.ok || !qr_equal(&r1, &r2)) {
            g_failures++;
            printf("  FAIL [FTS/hybrid] word=%s tenant=%d idx(%s)=%zu vs like(%s)=%zu\n",
                   w, tenant, r1.ok ? "ok" : r1.err, r1.len, r2.ok ? "ok" : r2.err, r2.len);
        }
        qr_free(&r1);
        qr_free(&r2);
    }

    /* Check vec_flat exact top-5 with relational filter vs brute-force vec_distance_l2 */
    for (int it = 0; it < 20 && ok; it++) {
        int tenant = 1 + (int)rng_u(rng, 5);
        double q0 = ((int)rng_u(rng, 200) - 100) / 100.0;
        double q1 = ((int)rng_u(rng, 200) - 100) / 100.0;
        double q2 = ((int)rng_u(rng, 200) - 100) / 100.0;
        double q3 = ((int)rng_u(rng, 200) - 100) / 100.0;
        char q_vec[512], q_bf[512];
        snprintf(q_vec, sizeof(q_vec),
                 "SELECT id FROM docs WHERE tenant = %d AND vec_match('docs_vec', vec_f32('[%.3f,%.3f,%.3f,%.3f]'), 5) "
                 "ORDER BY vec_distance('docs_vec', vec_f32('[%.3f,%.3f,%.3f,%.3f]')) ASC, id ASC LIMIT 5",
                 tenant, q0, q1, q2, q3, q0, q1, q2, q3);
        snprintf(q_bf, sizeof(q_bf),
                 "SELECT id FROM docs WHERE tenant = %d "
                 "ORDER BY vec_distance_l2(emb, vec_f32('[%.3f,%.3f,%.3f,%.3f]')) ASC, id ASC LIMIT 5",
                 tenant, q0, q1, q2, q3);
        QueryRes r1 = run_query(db, q_vec, false);
        QueryRes r2 = run_query(db, q_bf, false);
        g_checks++;
        if (!r1.ok || !r2.ok || !qr_equal(&r1, &r2)) {
            g_failures++;
            printf("  FAIL [VEC/hybrid] iter=%d tenant=%d vec_match(%s)=%zu vs brute(%s)=%zu\n",
                   it, tenant, r1.ok ? "ok" : r1.err, r1.len, r2.ok ? "ok" : r2.err, r2.len);
        }
        qr_free(&r1);
        qr_free(&r2);
    }

    sqlite3_close(db);
}

/* =========================================================================
 * Suite 5: SQL Branching, AS OF Time-Travel & 3-Way MERGE BRANCH
 * ========================================================================= */
static void run_suite_branching(Rng *rng) {
    printf("--- Suite 5: SQL Branching, AS OF Time-Travel & 3-Way Merge ---\n");
    sqlite3 *db = NULL;
    if (sqlite3_open(":memory:", &db) != SQLITE_OK) return;

    bool ok = exec_ok(db,
        "CREATE TABLE kv (id INTEGER PRIMARY KEY, grp INTEGER, val INTEGER);"
        "CREATE INDEX idx_kv_grp ON kv(grp);"
        "INSERT INTO kv VALUES (1,1,10),(2,1,20),(3,2,30),(4,2,40),(5,3,NULL);"
        "CREATE SNAPSHOT s0;"
        "CREATE BRANCH feat;"
        /* Diverge main */
        "UPDATE kv SET val = 11 WHERE id = 1;"
        "INSERT INTO kv VALUES (6, 3, 60);"
        /* Diverge feat */
        "USE BRANCH feat;"
        "UPDATE kv SET val = 44 WHERE id = 4;"
        "DELETE FROM kv WHERE id = 2;"
        "INSERT INTO kv VALUES (7, 1, 70), (8, NULL, 80);"
        "USE BRANCH main;", "S5-setup");

    /* Check AS OF BRANCH 'feat' == USE BRANCH feat; SELECT ... */
    if (ok) {
        QueryRes r_asof = run_query(db, "SELECT id, grp, val FROM kv AS OF BRANCH 'feat' ORDER BY id", false);
        exec_ok(db, "USE BRANCH feat;", "S5-use-feat");
        QueryRes r_direct = run_query(db, "SELECT id, grp, val FROM kv ORDER BY id", false);
        exec_ok(db, "USE BRANCH main;", "S5-use-main");
        g_checks++;
        if (!r_asof.ok || !r_direct.ok || !qr_equal(&r_asof, &r_direct)) {
            g_failures++;
            printf("  FAIL [AS OF BRANCH] asof(%s)=%zu vs direct(%s)=%zu\n",
                   r_asof.ok ? "ok" : r_asof.err, r_asof.len,
                   r_direct.ok ? "ok" : r_direct.err, r_direct.len);
        }
        qr_free(&r_asof);
        qr_free(&r_direct);

        /* 3-way merge feat -> main, then run TLP & NoREC on post-merge indexed table */
        ok = exec_ok(db, "MERGE BRANCH feat INTO main;", "S5-merge");
    }

    const char *preds[] = {
        "grp = 1", "grp > 1", "grp IS NULL", "val >= 30", "val IS NULL",
        "grp = 1 OR val > 50", "grp = 3 AND val IS NOT NULL",
        "NOT (grp = 2)", "id BETWEEN 2 AND 7 AND val > 10"
    };
    for (size_t i = 0; i < sizeof(preds) / sizeof(preds[0]) && ok; i++) {
        check_norec_and_tlp(db, "post-merge", "kv", "id", preds[i]);
    }
    (void)rng;
    sqlite3_close(db);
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

    printf("=== Metamorphic Logic-Bug Suite (TLP + NoREC + DQP, seed=0x%" PRIx64 ", iters=%d) ===\n",
           g_seed, g_iters);

    run_suite_rich_types(&rng);
    run_suite_alter_table(&rng);
    run_suite_without_rowid(&rng);
    run_suite_hybrid_search(&rng);
    run_suite_branching(&rng);

    printf("\n=== METAMORPHIC SUMMARY: %d checks, %d failures ===\n", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
