/*
 * Adversarial Differential & Torture Test Suite for Hybrid Search (FTS + Vector + IVF + WAND + Planner)
 *
 * Suites:
 *   1. Randomized 500-step differential DML/UPSERT/REPLACE/Savepoint/Compact/Optimize/VACUUM/Backup oracle
 *   2. Complex SQL & schema: JOIN / LEFT JOIN / Self-Join / CTE / View / Subquery / Triggers / WITHOUT ROWID / ALTER TABLE
 *   3. Degenerate & adversarial inputs: empty/tiny tables, NaN/Inf/zero vectors, malformed FTS syntax, Unicode, bad limits
 *   4. Concurrent maintenance stress (TSan): live readers + writers racing PRAGMA vec_compact & PRAGMA fts_optimize
 *   5. Real fork() + SIGKILL mid-commit & mid-maintenance crash recovery on FTS + IVF-SQ8
 */

#include "mvcc_sqlite.h"

#include <math.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg)                                                           \
    do {                                                                           \
        if (!(cond)) {                                                             \
            fprintf(stderr, "  FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg));    \
            g_fail++;                                                              \
            return;                                                                \
        }                                                                          \
    } while (0)

#define EXEC_OK(db, sql)                                                           \
    do {                                                                           \
        char *_err = NULL;                                                         \
        int _rc = sqlite3_exec((db), (sql), NULL, NULL, &_err);                    \
        if (_rc != SQLITE_OK) {                                                    \
            fprintf(stderr, "  FAIL [%s:%d]: SQL error (%d): %s\n    SQL: %s\n",   \
                    __FILE__, __LINE__, _rc, _err ? _err : sqlite3_errmsg(db),     \
                    (sql));                                                        \
            sqlite3_free(_err);                                                    \
            g_fail++;                                                              \
            return;                                                                \
        }                                                                          \
    } while (0)

static uint64_t xorshift64(uint64_t *st) {
    uint64_t x = *st;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *st = x;
    return x;
}

static float rand_unit(uint64_t *st) {
    return (float)((double)(xorshift64(st) & 0xFFFFFF) / (double)0x800000 - 1.0);
}

static void normalize_f32(float *v, int dims) {
    double s = 0.0;
    for (int i = 0; i < dims; i++) s += (double)v[i] * (double)v[i];
    double inv = (s > 1e-18) ? (1.0 / sqrt(s)) : 0.0;
    for (int i = 0; i < dims; i++) v[i] = (float)((double)v[i] * inv);
}

static double cosine_dist_f32(const float *a, const float *b, int dims) {
    double dot = 0.0, na = 0.0, nb = 0.0;
    for (int i = 0; i < dims; i++) {
        dot += (double)a[i] * (double)b[i];
        na += (double)a[i] * (double)a[i];
        nb += (double)b[i] * (double)b[i];
    }
    if (na <= 0.0 || nb <= 0.0) return 1.0;
    return 1.0 - dot / (sqrt(na) * sqrt(nb));
}

static int check_integrity(sqlite3 *db) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, "PRAGMA integrity_check;", -1, &st, NULL) != SQLITE_OK) return 0;
    int ok = 0;
    if (sqlite3_step(st) == SQLITE_ROW) {
        const char *s = (const char *)sqlite3_column_text(st, 0);
        if (s && strcmp(s, "ok") == 0) ok = 1;
    }
    sqlite3_finalize(st);
    return ok;
}

/* ============================================================================
 * Suite 1: Randomized 500-Step Differential Oracle
 * ============================================================================ */
#define MODEL_SLOTS 320
#define MODEL_DIMS  16

typedef struct {
    int alive;
    int64_t id;
    int tenant;
    int title_null;
    int body_null;
    int emb_null;
    char title[96];
    char body[160];
    float emb[MODEL_DIMS];
} ModelRow;

typedef struct {
    int64_t id;
    double dist;
} IdDist;

static int cmp_id_dist(const void *a, const void *b) {
    const IdDist *x = (const IdDist *)a, *y = (const IdDist *)b;
    if (x->dist < y->dist) return -1;
    if (x->dist > y->dist) return 1;
    return (x->id < y->id) ? -1 : (x->id > y->id ? 1 : 0);
}

static const char *TORTURE_WORDS[] = {
    "alpha", "beta", "gamma", "delta", "snapshot", "mvcc", "vector", "branch",
    "quartz", "nebula", "cosmos", "photon"
};

static int64_t slot_to_id(int slot) {
    /* Mix negative, zero, small positive, and large sparse rowids! */
    if (slot < 20) return (int64_t)slot - 25;         /* -25..-6 */
    if (slot < 280) return (int64_t)(slot - 20);      /* 0..259 */
    return 1000000LL + (int64_t)(slot - 280) * 7919LL; /* sparse large rowids */
}

static void gen_model_row(ModelRow *r, int slot, uint64_t *rng) {
    r->alive = 1;
    r->id = slot_to_id(slot);
    r->tenant = (int)(xorshift64(rng) % 12); /* 12 tenants, ~10-25 rows each */
    r->title_null = ((xorshift64(rng) % 15) == 0);
    r->body_null  = ((xorshift64(rng) % 15) == 0);
    r->emb_null   = ((xorshift64(rng) % 10) == 0);
    if (!r->title_null) {
        const char *w0 = TORTURE_WORDS[xorshift64(rng) % 12];
        const char *w1 = TORTURE_WORDS[xorshift64(rng) % 12];
        snprintf(r->title, sizeof(r->title), "%s %s", w0, w1);
    } else {
        r->title[0] = '\0';
    }
    if (!r->body_null) {
        const char *w0 = ((xorshift64(rng) % 100) < 70) ? "alpha" : TORTURE_WORDS[xorshift64(rng) % 12];
        const char *w1 = ((xorshift64(rng) % 100) < 55) ? "beta"  : TORTURE_WORDS[xorshift64(rng) % 12];
        const char *w2 = TORTURE_WORDS[xorshift64(rng) % 12];
        const char *w3 = TORTURE_WORDS[xorshift64(rng) % 12];
        int rep = (int)(xorshift64(rng) % 4);
        snprintf(r->body, sizeof(r->body), "%s %s %s %s%s%s",
                 w0, w1, w2, w3,
                 rep >= 2 ? " alpha" : "",
                 rep >= 3 ? " alpha beta" : "");
    } else {
        r->body[0] = '\0';
    }
    if (!r->emb_null) {
        for (int d = 0; d < MODEL_DIMS; d++) r->emb[d] = rand_unit(rng);
        normalize_f32(r->emb, MODEL_DIMS);
    } else {
        memset(r->emb, 0, sizeof(r->emb));
    }
}

static int model_has_fts_tokens(const ModelRow *r) {
    if (!r->alive) return 0;
    return (!r->title_null && r->title[0] != '\0') || (!r->body_null && r->body[0] != '\0');
}

static int apply_upsert_row(sqlite3 *db, const ModelRow *r, int mode) {
    const char *sql =
        (mode == 0) ? "INSERT OR REPLACE INTO docs VALUES (?1, ?2, ?3, ?4, ?5);"
      : (mode == 1) ? "INSERT INTO docs VALUES (?1, ?2, ?3, ?4, ?5) "
                      "ON CONFLICT(id) DO UPDATE SET tenant=excluded.tenant, title=excluded.title, "
                      "body=excluded.body, emb=excluded.emb;"
                    : "UPDATE docs SET tenant=?2, title=?3, body=?4, emb=?5 WHERE id=?1;";
    sqlite3_stmt *st = NULL;
    int rc = sqlite3_prepare_v2(db, sql, -1, &st, NULL);
    if (rc != SQLITE_OK) return rc;
    sqlite3_bind_int64(st, 1, r->id);
    sqlite3_bind_int(st, 2, r->tenant);
    if (r->title_null) sqlite3_bind_null(st, 3); else sqlite3_bind_text(st, 3, r->title, -1, SQLITE_STATIC);
    if (r->body_null)  sqlite3_bind_null(st, 4); else sqlite3_bind_text(st, 4, r->body, -1, SQLITE_STATIC);
    if (r->emb_null)   sqlite3_bind_null(st, 5); else sqlite3_bind_blob(st, 5, r->emb, MODEL_DIMS * (int)sizeof(float), SQLITE_STATIC);
    rc = sqlite3_step(st);
    sqlite3_finalize(st);
    return (rc == SQLITE_DONE) ? SQLITE_OK : rc;
}

static int verify_oracle(sqlite3 *db, const ModelRow *model, uint64_t *rng, const char *ctx) {
    /* 1. Count live rows, non-empty FTS docs, and non-NULL embeddings */
    int64_t exp_rows = 0, exp_fts = 0, exp_vecs = 0;
    for (int i = 0; i < MODEL_SLOTS; i++) {
        if (!model[i].alive) continue;
        exp_rows++;
        if (model_has_fts_tokens(&model[i])) exp_fts++;
        if (!model[i].emb_null) exp_vecs++;
    }

    sqlite3_stmt *st = NULL;
    int64_t got_rows = -1;
    if (sqlite3_prepare_v2(db, "SELECT COUNT(*) FROM docs;", -1, &st, NULL) != SQLITE_OK) return 0;
    if (sqlite3_step(st) == SQLITE_ROW) got_rows = sqlite3_column_int64(st, 0);
    sqlite3_finalize(st);
    if (got_rows != exp_rows) {
        fprintf(stderr, "  ORACLE MISMATCH [%s]: table rows=%lld != expected=%lld\n",
                ctx, (long long)got_rows, (long long)exp_rows);
        return 0;
    }

    /* PRAGMA fts_info doc count */
    int64_t got_fts = -1;
    if (sqlite3_prepare_v2(db, "PRAGMA fts_info('docs_fts');", -1, &st, NULL) != SQLITE_OK) return 0;
    if (sqlite3_step(st) == SQLITE_ROW) got_fts = sqlite3_column_int64(st, 2);
    sqlite3_finalize(st);
    if (got_fts != exp_fts) {
        fprintf(stderr, "  ORACLE MISMATCH [%s]: fts_info docs=%lld != expected=%lld\n",
                ctx, (long long)got_fts, (long long)exp_fts);
        return 0;
    }

    /* PRAGMA vec_info total indexed vectors (clustered + delta) for both flat and ivf */
    const char *vidxs[2] = { "docs_flat", "docs_ivf" };
    for (int vi = 0; vi < 2; vi++) {
        char psql[128];
        snprintf(psql, sizeof(psql), "PRAGMA vec_info('%s');", vidxs[vi]);
        int64_t clus = -1, delt = -1;
        if (sqlite3_prepare_v2(db, psql, -1, &st, NULL) != SQLITE_OK) return 0;
        if (sqlite3_step(st) == SQLITE_ROW) {
            clus = sqlite3_column_int64(st, 8);
            delt = sqlite3_column_int64(st, 9);
        }
        sqlite3_finalize(st);
        if (clus + delt != exp_vecs) {
            fprintf(stderr, "  ORACLE MISMATCH [%s]: vec_info(%s) clus=%lld + delt=%lld != expected=%lld\n",
                    ctx, vidxs[vi], (long long)clus, (long long)delt, (long long)exp_vecs);
            return 0;
        }
    }

    /* 2. Vector exact parity for both `docs_flat` and `docs_ivf (nprobe=8 == lists)` vs C brute-force */
    float qvec[MODEL_DIMS];
    for (int d = 0; d < MODEL_DIMS; d++) qvec[d] = rand_unit(rng);
    normalize_f32(qvec, MODEL_DIMS);

    IdDist gt[MODEL_SLOTS];
    int ngt = 0;
    for (int i = 0; i < MODEL_SLOTS; i++) {
        if (model[i].alive && !model[i].emb_null) {
            gt[ngt].id = model[i].id;
            gt[ngt].dist = cosine_dist_f32(qvec, model[i].emb, MODEL_DIMS);
            ngt++;
        }
    }
    qsort(gt, (size_t)ngt, sizeof(IdDist), cmp_id_dist);
    int k_exp = ngt < 10 ? ngt : 10;

    for (int vi = 0; vi < 2; vi++) {
        char qsql[256];
        if (vi == 0) {
            snprintf(qsql, sizeof(qsql),
                "SELECT id, vec_distance('docs_flat', ?1, 10) FROM docs "
                "WHERE vec_match('docs_flat', ?1, 10) ORDER BY vec_distance('docs_flat', ?1, 10) ASC, id ASC;");
        } else {
            /* Exhaustive nprobe=64 guarantees IVF scans every cluster + delta tier -> exact top-10! */
            snprintf(qsql, sizeof(qsql),
                "SELECT id, vec_distance('docs_ivf', ?1, 10, 64) FROM docs "
                "WHERE vec_match('docs_ivf', ?1, 10, 64) ORDER BY vec_distance('docs_ivf', ?1, 10, 64) ASC, id ASC;");
        }
        if (sqlite3_prepare_v2(db, qsql, -1, &st, NULL) != SQLITE_OK) return 0;
        sqlite3_bind_blob(st, 1, qvec, MODEL_DIMS * (int)sizeof(float), SQLITE_STATIC);
        int got_k = 0;
        while (sqlite3_step(st) == SQLITE_ROW) {
            int64_t id = sqlite3_column_int64(st, 0);
            double dist = sqlite3_column_double(st, 1);
            /* Verify exact distance against the model row and that it's alive (no ghost resurrection!) */
            int found_slot = -1;
            for (int s = 0; s < MODEL_SLOTS; s++) {
                if (model[s].alive && model[s].id == id) { found_slot = s; break; }
            }
            if (found_slot < 0 || model[found_slot].emb_null) {
                fprintf(stderr, "  ORACLE MISMATCH [%s]: %s returned dead/NULL id=%lld!\n",
                        ctx, vidxs[vi], (long long)id);
                sqlite3_finalize(st);
                return 0;
            }
            double exact_d = cosine_dist_f32(qvec, model[found_slot].emb, MODEL_DIMS);
            if (fabs(dist - exact_d) > 1e-4) {
                fprintf(stderr, "  ORACLE MISMATCH [%s]: %s id=%lld dist=%.6f != exact=%.6f\n",
                        ctx, vidxs[vi], (long long)id, dist, exact_d);
                sqlite3_finalize(st);
                return 0;
            }
            got_k++;
        }
        sqlite3_finalize(st);
        if (got_k != k_exp) {
            fprintf(stderr, "  ORACLE MISMATCH [%s]: %s returned %d rows != expected %d\n",
                    ctx, vidxs[vi], got_k, k_exp);
            return 0;
        }
    }

    /* 3. Relational pre-filter exact top-5 parity for a random tenant */
    int target_t = (int)(xorshift64(rng) % 12);
    IdDist tgt[MODEL_SLOTS];
    int ntgt = 0;
    for (int i = 0; i < MODEL_SLOTS; i++) {
        if (model[i].alive && !model[i].emb_null && model[i].tenant == target_t) {
            tgt[ntgt].id = model[i].id;
            tgt[ntgt].dist = cosine_dist_f32(qvec, model[i].emb, MODEL_DIMS);
            ntgt++;
        }
    }
    qsort(tgt, (size_t)ntgt, sizeof(IdDist), cmp_id_dist);
    int tk_exp = ntgt < 5 ? ntgt : 5;
    if (sqlite3_prepare_v2(db,
        "SELECT id, vec_distance('docs_ivf', ?1, 5) FROM docs "
        "WHERE tenant = ?2 AND vec_match('docs_ivf', ?1, 5) "
        "ORDER BY vec_distance('docs_ivf', ?1, 5) ASC, id ASC;",
        -1, &st, NULL) != SQLITE_OK) return 0;
    sqlite3_bind_blob(st, 1, qvec, MODEL_DIMS * (int)sizeof(float), SQLITE_STATIC);
    sqlite3_bind_int(st, 2, target_t);
    int tk_got = 0;
    while (sqlite3_step(st) == SQLITE_ROW) {
        int64_t id = sqlite3_column_int64(st, 0);
        double dist = sqlite3_column_double(st, 1);
        if (tk_got >= tk_exp || id != tgt[tk_got].id || fabs(dist - tgt[tk_got].dist) > 1e-4) {
            fprintf(stderr, "  ORACLE MISMATCH [%s]: pre-filter tenant=%d rank=%d got=(%lld,%.5f) exp=(%lld,%.5f)\n",
                    ctx, target_t, tk_got, (long long)id, dist,
                    tk_got < tk_exp ? (long long)tgt[tk_got].id : -1LL,
                    tk_got < tk_exp ? tgt[tk_got].dist : -1.0);
            sqlite3_finalize(st);
            return 0;
        }
        tk_got++;
    }
    sqlite3_finalize(st);
    if (tk_got != tk_exp) {
        fprintf(stderr, "  ORACLE MISMATCH [%s]: pre-filter tenant=%d count=%d != expected=%d\n",
                ctx, target_t, tk_got, tk_exp);
        return 0;
    }

    /* 4. FTS Block-Max WAND exact parity vs full scan for both single-term and multi-term OR */
    const char *fqs[2] = { "alpha", "alpha OR beta" };
    for (int qi = 0; qi < 2; qi++) {
        char sf[256], sw[256];
        snprintf(sf, sizeof(sf),
            "SELECT id, fts_bm25('docs_fts', '%s') AS sc FROM docs "
            "WHERE docs_fts MATCH '%s' ORDER BY sc DESC, id ASC LIMIT 5;",
            fqs[qi], fqs[qi]);
        snprintf(sw, sizeof(sw),
            "SELECT id, fts_bm25('docs_fts', '%s') AS sc FROM docs "
            "WHERE fts_match('docs_fts', '%s', 5) ORDER BY sc DESC, id ASC;",
            fqs[qi], fqs[qi]);
        int64_t fid[5], wid[5];
        double fsc[5], wsc[5];
        int fn = 0, wn = 0;
        if (sqlite3_prepare_v2(db, sf, -1, &st, NULL) != SQLITE_OK) return 0;
        while (sqlite3_step(st) == SQLITE_ROW && fn < 5) {
            fid[fn] = sqlite3_column_int64(st, 0);
            fsc[fn] = sqlite3_column_double(st, 1);
            fn++;
        }
        sqlite3_finalize(st);
        if (sqlite3_prepare_v2(db, sw, -1, &st, NULL) != SQLITE_OK) return 0;
        while (sqlite3_step(st) == SQLITE_ROW && wn < 5) {
            wid[wn] = sqlite3_column_int64(st, 0);
            wsc[wn] = sqlite3_column_double(st, 1);
            wn++;
        }
        sqlite3_finalize(st);
        if (fn != wn) {
            fprintf(stderr, "  ORACLE MISMATCH [%s]: FTS(%s) full=%d != wand=%d\n", ctx, fqs[qi], fn, wn);
            return 0;
        }
        for (int k = 0; k < fn; k++) {
            if (fid[k] != wid[k] || fabs(fsc[k] - wsc[k]) > 1e-11) {
                fprintf(stderr, "  ORACLE MISMATCH [%s]: FTS(%s) k=%d full=(%lld,%.9f) wand=(%lld,%.9f)\n",
                        ctx, fqs[qi], k, (long long)fid[k], fsc[k], (long long)wid[k], wsc[k]);
                return 0;
            }
        }
    }

    if (!check_integrity(db)) {
        fprintf(stderr, "  ORACLE MISMATCH [%s]: PRAGMA integrity_check failed!\n", ctx);
        return 0;
    }
    return 1;
}

static void test_suite1_differential_oracle(void) {
    printf("Suite 1: Randomized 500-step differential oracle (DML/UPSERT/Savepoint/Compact/Optimize/VACUUM/Backup)...\n");
    char path[256], bak_path[256];
    snprintf(path, sizeof(path), "/tmp/test_hybrid_torture_s1_%d.db", (int)getpid());
    snprintf(bak_path, sizeof(bak_path), "/tmp/test_hybrid_torture_s1_bak_%d.db", (int)getpid());
    unlink(path);
    unlink(bak_path);

    sqlite3 *db = NULL;
    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "open db");
    EXEC_OK(db, "CREATE TABLE docs (id INTEGER PRIMARY KEY, tenant INTEGER NOT NULL, title TEXT, body TEXT, emb BLOB);");
    EXEC_OK(db, "CREATE INDEX idx_tenant ON docs(tenant);");

    ModelRow model[MODEL_SLOTS];
    memset(model, 0, sizeof(model));
    uint64_t rng = 0x7777123456789ABCULL;

    /* Seed 180 initial rows so auto-WAND (>= 128) and IVF (lists=8) both train immediately */
    EXEC_OK(db, "BEGIN;");
    for (int i = 0; i < 180; i++) {
        gen_model_row(&model[i], i, &rng);
        CHECK(apply_upsert_row(db, &model[i], 0) == SQLITE_OK, "seed row");
    }
    EXEC_OK(db, "COMMIT;");

    EXEC_OK(db, "CREATE INDEX docs_fts  ON docs USING fts(title, body) WITH (stemmer='porter', weights='2.0,1.0');");
    EXEC_OK(db, "CREATE INDEX docs_flat ON docs USING vec_flat(emb) WITH (dims=16, metric='cosine', quant='sq8');");
    EXEC_OK(db, "CREATE INDEX docs_ivf  ON docs USING vec_ivf(emb) WITH (dims=16, metric='cosine', quant='sq8', lists=8, nprobe=8);");
    CHECK(verify_oracle(db, model, &rng, "initial"), "initial oracle");

    ModelRow snap[MODEL_SLOTS];
    for (int step = 1; step <= 500; step++) {
        uint64_t op = xorshift64(&rng) % 100;
        if (op < 25) {
            /* INSERT OR REPLACE random slot */
            int s = (int)(xorshift64(&rng) % MODEL_SLOTS);
            gen_model_row(&model[s], s, &rng);
            CHECK(apply_upsert_row(db, &model[s], 0) == SQLITE_OK, "replace");
        } else if (op < 45) {
            /* UPSERT (ON CONFLICT DO UPDATE) */
            int s = (int)(xorshift64(&rng) % MODEL_SLOTS);
            gen_model_row(&model[s], s, &rng);
            CHECK(apply_upsert_row(db, &model[s], 1) == SQLITE_OK, "upsert");
        } else if (op < 65) {
            /* UPDATE alive slot */
            int s = (int)(xorshift64(&rng) % MODEL_SLOTS);
            if (model[s].alive) {
                gen_model_row(&model[s], s, &rng);
                CHECK(apply_upsert_row(db, &model[s], 2) == SQLITE_OK, "update");
            }
        } else if (op < 82) {
            /* DELETE random slot */
            int s = (int)(xorshift64(&rng) % MODEL_SLOTS);
            char dsql[128];
            snprintf(dsql, sizeof(dsql), "DELETE FROM docs WHERE id = %lld;", (long long)slot_to_id(s));
            EXEC_OK(db, dsql);
            model[s].alive = 0;
        } else if (op < 90) {
            /* Transactional SAVEPOINT + ROLLBACK TO + COMMIT */
            memcpy(snap, model, sizeof(model));
            EXEC_OK(db, "BEGIN;");
            int s1 = (int)(xorshift64(&rng) % MODEL_SLOTS);
            gen_model_row(&model[s1], s1, &rng);
            CHECK(apply_upsert_row(db, &model[s1], 1) == SQLITE_OK, "tx pre-sp upsert");
            EXEC_OK(db, "SAVEPOINT sp1;");
            for (int j = 0; j < 4; j++) {
                int s2 = (int)(xorshift64(&rng) % MODEL_SLOTS);
                ModelRow tmp;
                gen_model_row(&tmp, s2, &rng);
                if (j & 1) {
                    CHECK(apply_upsert_row(db, &tmp, 0) == SQLITE_OK, "sp replace");
                } else {
                    char dsql[128];
                    snprintf(dsql, sizeof(dsql), "DELETE FROM docs WHERE id = %lld;", (long long)slot_to_id(s2));
                    EXEC_OK(db, dsql);
                }
            }
            EXEC_OK(db, "ROLLBACK TO sp1;");
            EXEC_OK(db, "RELEASE sp1;");
            if (xorshift64(&rng) & 1) {
                EXEC_OK(db, "COMMIT;");
            } else {
                EXEC_OK(db, "ROLLBACK;");
                memcpy(model, snap, sizeof(model));
            }
        } else if (op < 94) {
            EXEC_OK(db, "PRAGMA vec_compact('docs_ivf');");
        } else if (op < 98) {
            EXEC_OK(db, "PRAGMA fts_optimize('docs_fts');");
        } else {
            EXEC_OK(db, "VACUUM;");
        }

        if ((step % 50) == 0) {
            char tag[64];
            snprintf(tag, sizeof(tag), "step=%d", step);
            CHECK(verify_oracle(db, model, &rng, tag), "periodic oracle check");
        }
    }

    /* Online backup + cold disk reopen oracle check! */
    sqlite3 *bak = NULL;
    CHECK(sqlite3_open(bak_path, &bak) == SQLITE_OK, "open backup dest");
    sqlite3_backup *bk = sqlite3_backup_init(bak, "main", db, "main");
    CHECK(bk != NULL, "backup init");
    CHECK(sqlite3_backup_step(bk, -1) == SQLITE_DONE, "backup step");
    CHECK(sqlite3_backup_finish(bk) == SQLITE_OK, "backup finish");
    sqlite3_close(bak);
    sqlite3_close(db);

    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "reopen primary");
    CHECK(verify_oracle(db, model, &rng, "reopen-primary"), "reopen primary oracle");
    sqlite3_close(db);

    CHECK(sqlite3_open(bak_path, &bak) == SQLITE_OK, "reopen backup");
    CHECK(verify_oracle(bak, model, &rng, "reopen-backup"), "reopen backup oracle");
    sqlite3_close(bak);

    unlink(path);
    unlink(bak_path);
    g_pass++;
    printf("  PASS (500 random steps + UPSERT + SAVEPOINT + VACUUM + compact + optimize + backup + reopen = 100%% parity)\n");
}

/* ============================================================================
 * Suite 2: Complex SQL & Schema Interactions
 * ============================================================================ */
static void test_suite2_complex_sql_and_schema(void) {
    printf("Suite 2: Complex SQL & schema (JOIN/LEFT/Self-Join, CTE, View, Subquery, Triggers, WITHOUT ROWID, ALTER)...\n");
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK, "open :memory:");

    EXEC_OK(db, "CREATE TABLE tenants (id INTEGER PRIMARY KEY, plan TEXT NOT NULL);");
    EXEC_OK(db, "INSERT INTO tenants VALUES (1, 'free'), (2, 'pro'), (3, 'enterprise');");
    EXEC_OK(db, "CREATE TABLE docs (id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL, title TEXT, emb BLOB);");
    EXEC_OK(db, "INSERT INTO docs VALUES "
                "  (1, 1, 'snapshot mvcc free',       vec_f32('[1,0,0,0]')),"
                "  (2, 2, 'snapshot hybrid pro',      vec_f32('[0.9,0.4,0,0]')),"
                "  (3, 2, 'vector rabitq pro',        vec_f32('[0.1,0.99,0,0]')),"
                "  (4, 3, 'branching cow enterprise', vec_f32('[0.8,0.6,0,0]'));");
    EXEC_OK(db, "CREATE INDEX docs_fts ON docs USING fts(title);");
    EXEC_OK(db, "CREATE INDEX docs_ivf ON docs USING vec_ivf(emb) WITH (dims=4, metric='cosine', quant='sq8', lists=2, nprobe=2);");

    /* 2a. Multi-table INNER JOIN with vec_match + fts_match */
    sqlite3_stmt *st = NULL;
    CHECK(sqlite3_prepare_v2(db,
        "SELECT d.id, t.plan, vec_distance('docs_ivf', vec_f32('[1,0,0,0]'), 4) "
        "FROM docs d JOIN tenants t ON d.tenant_id = t.id "
        "WHERE t.plan = 'pro' AND vec_match('docs_ivf', vec_f32('[1,0,0,0]'), 4) "
        "ORDER BY vec_distance('docs_ivf', vec_f32('[1,0,0,0]'), 4) ASC;",
        -1, &st, NULL) == SQLITE_OK, "prep inner join vec");
    int64_t jids[4]; int jn = 0;
    while (sqlite3_step(st) == SQLITE_ROW && jn < 4) jids[jn++] = sqlite3_column_int64(st, 0);
    sqlite3_finalize(st);
    CHECK(jn == 2 && jids[0] == 2 && jids[1] == 3, "INNER JOIN + vec_match returns pro docs in distance order");

    /* 2b. LEFT JOIN with fts_match */
    CHECK(sqlite3_prepare_v2(db,
        "SELECT d.id, t.plan FROM docs d LEFT JOIN tenants t ON d.tenant_id = t.id "
        "WHERE d.id > 0 AND docs_fts MATCH 'snapshot' ORDER BY d.id;",
        -1, &st, NULL) == SQLITE_OK, "prep left join fts");
    int ln = 0; int64_t lids[4];
    while (sqlite3_step(st) == SQLITE_ROW && ln < 4) lids[ln++] = sqlite3_column_int64(st, 0);
    sqlite3_finalize(st);
    CHECK(ln == 2 && lids[0] == 1 && lids[1] == 2, "LEFT JOIN + fts_match returns docs 1 and 2");

    /* 2c. Self-join with vec_match (must not crash or mis-push to wrong side!) */
    CHECK(sqlite3_prepare_v2(db,
        "SELECT a.id, b.id FROM docs a JOIN docs b ON a.tenant_id = b.tenant_id "
        "WHERE a.id < b.id AND vec_match('docs_ivf', a.id, vec_f32('[1,0,0,0]'), 4);",
        -1, &st, NULL) == SQLITE_OK, "prep self-join");
    int sn = 0;
    while (sqlite3_step(st) == SQLITE_ROW) sn++;
    sqlite3_finalize(st);
    CHECK(sn == 1, "self-join with explicit rowid vec_match returns pair (2,3)");

    /* 2d. CTE + VIEW + Subquery */
    EXEC_OK(db, "CREATE VIEW v_hybrid AS "
                "SELECT id, title, hybrid_rrf(fts_rank('docs_fts', 'snapshot'), vec_rank('docs_ivf', vec_f32('[1,0,0,0]'), 3), 60) AS rrf "
                "FROM docs WHERE docs_fts MATCH 'snapshot' OR vec_match('docs_ivf', vec_f32('[1,0,0,0]'), 3);");
    CHECK(sqlite3_prepare_v2(db,
        "WITH ranked AS (SELECT id, rrf FROM v_hybrid WHERE rrf > 0) "
        "SELECT id FROM ranked ORDER BY rrf DESC LIMIT 2;",
        -1, &st, NULL) == SQLITE_OK, "prep cte+view");
    int vn = 0; int64_t vids[4];
    while (sqlite3_step(st) == SQLITE_ROW && vn < 4) vids[vn++] = sqlite3_column_int64(st, 0);
    sqlite3_finalize(st);
    CHECK(vn == 2 && vids[0] == 1 && vids[1] == 2, "CTE + VIEW over Hybrid RRF returns docs 1, 2");

    /* 2e. Trigger automatically maintaining a mirror FTS + Vector table! */
    EXEC_OK(db, "CREATE TABLE audit_docs (id INTEGER PRIMARY KEY, note TEXT, emb BLOB);");
    EXEC_OK(db, "CREATE INDEX audit_fts ON audit_docs USING fts(note);");
    EXEC_OK(db, "CREATE INDEX audit_vec ON audit_docs USING vec_flat(emb) WITH (dims=4, metric='cosine', quant='f32');");
    EXEC_OK(db, "CREATE TRIGGER tr_ins AFTER INSERT ON docs BEGIN "
                "  INSERT INTO audit_docs VALUES (NEW.id, NEW.title, NEW.emb); "
                "END;");
    EXEC_OK(db, "INSERT INTO docs VALUES (5, 3, 'triggered nebula entry', vec_f32('[0,0,1,0]'));");
    CHECK(sqlite3_prepare_v2(db,
        "SELECT id FROM audit_docs WHERE audit_fts MATCH 'nebula' AND vec_match('audit_vec', vec_f32('[0,0,1,0]'), 1);",
        -1, &st, NULL) == SQLITE_OK, "prep trigger check");
    CHECK(sqlite3_step(st) == SQLITE_ROW && sqlite3_column_int64(st, 0) == 5,
          "trigger-populated FTS + vector mirror indexes row 5");
    sqlite3_finalize(st);

    /* 2f. Clustered WITHOUT ROWID rejects FTS/vector indexes; non-IPK TEXT PRIMARY KEY supports FTS + vec_ivf */
    EXEC_OK(db, "CREATE TABLE kv_wr (k TEXT PRIMARY KEY, body TEXT, emb BLOB) WITHOUT ROWID;");
    {
        char *err = NULL;
        int rc = sqlite3_exec(db, "CREATE INDEX kv_wr_fts ON kv_wr USING fts(body);", NULL, NULL, &err);
        CHECK(rc != SQLITE_OK && err &&
              strstr(err, "FTS/vector indexes are not supported on WITHOUT ROWID tables") != NULL,
              "WITHOUT ROWID rejects FTS index");
        sqlite3_free(err);
        err = NULL;
        rc = sqlite3_exec(db,
            "CREATE INDEX kv_wr_vec ON kv_wr USING vec_ivf(emb) WITH (dims=4, metric='cosine', quant='sq8', lists=2, nprobe=2);",
            NULL, NULL, &err);
        CHECK(rc != SQLITE_OK && err &&
              strstr(err, "FTS/vector indexes are not supported on WITHOUT ROWID tables") != NULL,
              "WITHOUT ROWID rejects vector index");
        sqlite3_free(err);
    }
    EXEC_OK(db, "CREATE TABLE kv (k TEXT PRIMARY KEY, body TEXT, emb BLOB);");
    EXEC_OK(db, "INSERT INTO kv VALUES ('a', 'snapshot mvcc', vec_f32('[1,0,0,0]')), "
                "('b', 'vector search', vec_f32('[0,1,0,0]'));");
    EXEC_OK(db, "CREATE INDEX kv_fts ON kv USING fts(body);");
    EXEC_OK(db, "CREATE INDEX kv_vec ON kv USING vec_ivf(emb) WITH (dims=4, metric='cosine', quant='sq8', lists=2, nprobe=2);");
    CHECK(sqlite3_prepare_v2(db,
        "SELECT k FROM kv WHERE kv_fts MATCH 'snapshot' OR vec_match('kv_vec', vec_f32('[0,1,0,0]'), 1) ORDER BY k;",
        -1, &st, NULL) == SQLITE_OK, "prep text-pk hybrid");
    int kvn = 0;
    while (sqlite3_step(st) == SQLITE_ROW) kvn++;
    sqlite3_finalize(st);
    CHECK(kvn == 2, "TEXT PRIMARY KEY FTS + IVF hybrid query returns both rows");
    EXEC_OK(db, "UPDATE kv SET body = 'updated kv text', emb = vec_f32('[0,0,1,0]') WHERE k = 'a';");
    EXEC_OK(db, "DELETE FROM kv WHERE k = 'b';");
    CHECK(sqlite3_prepare_v2(db,
        "SELECT k FROM kv WHERE kv_fts MATCH 'updated' AND vec_match('kv_vec', vec_f32('[0,0,1,0]'), 1);",
        -1, &st, NULL) == SQLITE_OK, "prep text-pk post-dml");
    CHECK(sqlite3_step(st) == SQLITE_ROW, "TEXT PRIMARY KEY UPDATE/DELETE maintains FTS + IVF cleanly");
    sqlite3_finalize(st);

    /* 2g. ALTER TABLE RENAME COLUMN & RENAME TABLE on indexed FTS + IVF table */
    EXEC_OK(db, "CREATE TABLE alt_tbl (id INTEGER PRIMARY KEY, txt TEXT, v BLOB);");
    EXEC_OK(db, "INSERT INTO alt_tbl VALUES (1, 'hello mvcc', vec_f32('[1,0,0,0]')), (2, 'world vec', vec_f32('[0,1,0,0]'));");
    EXEC_OK(db, "CREATE INDEX alt_fts ON alt_tbl USING fts(txt);");
    EXEC_OK(db, "CREATE INDEX alt_vec ON alt_tbl USING vec_ivf(v) WITH (dims=4, metric='cosine', quant='sq8', lists=2, nprobe=2);");
    EXEC_OK(db, "ALTER TABLE alt_tbl RENAME COLUMN txt TO body_txt;");
    EXEC_OK(db, "ALTER TABLE alt_tbl RENAME COLUMN v TO emb_vec;");
    EXEC_OK(db, "ALTER TABLE alt_tbl RENAME TO alt_tbl2;");
    EXEC_OK(db, "INSERT INTO alt_tbl2 VALUES (3, 'renamed table mvcc', vec_f32('[0,0,1,0]'));");
    CHECK(sqlite3_prepare_v2(db,
        "SELECT id FROM alt_tbl2 WHERE alt_fts MATCH 'mvcc' ORDER BY id;",
        -1, &st, NULL) == SQLITE_OK, "prep post-rename fts");
    int rn = 0; int64_t rids[4];
    while (sqlite3_step(st) == SQLITE_ROW && rn < 4) rids[rn++] = sqlite3_column_int64(st, 0);
    sqlite3_finalize(st);
    CHECK(rn == 2 && rids[0] == 1 && rids[1] == 3, "ALTER TABLE RENAME COLUMN + TABLE preserves FTS index");
    CHECK(sqlite3_prepare_v2(db,
        "SELECT id FROM alt_tbl2 WHERE vec_match('alt_vec', vec_f32('[0,0,1,0]'), 1);",
        -1, &st, NULL) == SQLITE_OK, "prep post-rename vec");
    CHECK(sqlite3_step(st) == SQLITE_ROW && sqlite3_column_int64(st, 0) == 3,
          "ALTER TABLE RENAME COLUMN + TABLE preserves IVF index");
    sqlite3_finalize(st);

    CHECK(check_integrity(db), "integrity ok");
    sqlite3_close(db);
    g_pass++;
    printf("  PASS (JOIN/LEFT/Self-Join, CTE, View, Triggers, WITHOUT ROWID, ALTER TABLE RENAME)\n");
}

/* ============================================================================
 * Suite 3: Degenerate & Adversarial Inputs
 * ============================================================================ */
static void test_suite3_degenerate_and_adversarial(void) {
    printf("Suite 3: Degenerate & adversarial inputs (empty/tiny, NaN/Inf/zero vecs, malformed FTS, Unicode)...\n");
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK, "open :memory:");

    /* 3a. Empty table + lists > nrows */
    EXEC_OK(db, "CREATE TABLE edge (id INTEGER PRIMARY KEY, txt TEXT, emb BLOB);");
    EXEC_OK(db, "CREATE INDEX edge_fts ON edge USING fts(txt);");
    EXEC_OK(db, "CREATE INDEX edge_ivf ON edge USING vec_ivf(emb) WITH (dims=4, metric='cosine', quant='sq8', lists=16, nprobe=4);");
    EXEC_OK(db, "PRAGMA vec_compact('edge_ivf');");
    EXEC_OK(db, "PRAGMA fts_optimize('edge_fts');");
    sqlite3_stmt *st = NULL;
    CHECK(sqlite3_prepare_v2(db, "SELECT id FROM edge WHERE edge_fts MATCH 'hello' OR vec_match('edge_ivf', vec_f32('[1,0,0,0]'), 5);", -1, &st, NULL) == SQLITE_OK, "empty hybrid");
    CHECK(sqlite3_step(st) == SQLITE_DONE, "empty table returns 0 rows");
    sqlite3_finalize(st);

    /* 3b. 1-row and 3-row tables with lists=16 (> nrows) */
    EXEC_OK(db, "INSERT INTO edge VALUES (1, 'solo row', vec_f32('[1,0,0,0]'));");
    EXEC_OK(db, "PRAGMA vec_compact('edge_ivf');");
    CHECK(sqlite3_prepare_v2(db, "SELECT id FROM edge WHERE vec_match('edge_ivf', vec_f32('[1,0,0,0]'), 5);", -1, &st, NULL) == SQLITE_OK, "1-row ivf");
    CHECK(sqlite3_step(st) == SQLITE_ROW && sqlite3_column_int64(st, 0) == 1, "1-row IVF with lists=16 finds row 1");
    sqlite3_finalize(st);

    /* 3c. Degenerate IEEE-754 float vectors: zero, subnormal, huge, NaN, +Inf, -Inf */
    float v_zero[4] = { 0.0f, 0.0f, 0.0f, 0.0f };
    float v_sub[4]  = { 1e-38f, -1e-38f, 1e-40f, 0.0f };
    float v_huge[4] = { 1e30f, -1e30f, 1e29f, 0.0f };
    float v_nan[4]  = { NAN, 1.0f, 0.0f, 0.0f };
    float v_inf[4]  = { INFINITY, -INFINITY, 0.0f, 1.0f };
    const float *bad_vecs[5] = { v_zero, v_sub, v_huge, v_nan, v_inf };
    const char *quants[4] = { "f32", "f16", "sq8", "bit" };
    for (int qi = 0; qi < 4; qi++) {
        EXEC_OK(db, "DROP TABLE IF EXISTS badv;");
        EXEC_OK(db, "CREATE TABLE badv (id INTEGER PRIMARY KEY, emb BLOB);");
        sqlite3_stmt *ins = NULL;
        CHECK(sqlite3_prepare_v2(db, "INSERT INTO badv VALUES (?1, ?2);", -1, &ins, NULL) == SQLITE_OK, "prep badv");
        for (int i = 0; i < 5; i++) {
            sqlite3_reset(ins);
            sqlite3_bind_int(ins, 1, i + 1);
            sqlite3_bind_blob(ins, 2, bad_vecs[i], 16, SQLITE_STATIC);
            CHECK(sqlite3_step(ins) == SQLITE_DONE, "insert badv");
        }
        float v_good[4] = { 1.0f, 0.0f, 0.0f, 0.0f };
        sqlite3_reset(ins);
        sqlite3_bind_int(ins, 1, 6);
        sqlite3_bind_blob(ins, 2, v_good, 16, SQLITE_STATIC);
        CHECK(sqlite3_step(ins) == SQLITE_DONE, "insert good");
        sqlite3_finalize(ins);

        char ddl[256];
        snprintf(ddl, sizeof(ddl),
            "CREATE INDEX badv_ivf ON badv USING vec_ivf(emb) WITH (dims=4, metric='cosine', quant='%s', lists=2, nprobe=2);",
            quants[qi]);
        EXEC_OK(db, ddl);
        /* Query with good vector AND with zero/NaN/Inf vectors — must never crash or trap! */
        CHECK(sqlite3_prepare_v2(db, "SELECT id, vec_distance('badv_ivf', ?1, 3) FROM badv WHERE vec_match('badv_ivf', ?1, 3);", -1, &st, NULL) == SQLITE_OK, "prep q badv");
        sqlite3_bind_blob(st, 1, v_good, 16, SQLITE_STATIC);
        int saw6 = 0;
        while (sqlite3_step(st) == SQLITE_ROW) {
            if (sqlite3_column_int64(st, 0) == 6) saw6 = 1;
        }
        CHECK(saw6, "good vector still found alongside degenerate vectors");
        for (int bi = 0; bi < 5; bi++) {
            sqlite3_reset(st);
            sqlite3_bind_blob(st, 1, bad_vecs[bi], 16, SQLITE_STATIC);
            while (sqlite3_step(st) == SQLITE_ROW) {}
        }
        sqlite3_finalize(st);
    }

    /* 3d. Adversarial & malformed FTS queries + long tokens + Unicode + edge limits */
    EXEC_OK(db, "DROP TABLE IF EXISTS fedge;");
    EXEC_OK(db, "CREATE TABLE fedge (id INTEGER PRIMARY KEY, txt TEXT);");
    char long_tok[600];
    memset(long_tok, 'a', 550);
    long_tok[550] = ' ';
    strcpy(long_tok + 551, "café 日本語 🚀 snapshot");
    sqlite3_stmt *ins = NULL;
    CHECK(sqlite3_prepare_v2(db, "INSERT INTO fedge VALUES (1, ?1), (2, NULL), (3, ''), (4, '   !!! --- ');", -1, &ins, NULL) == SQLITE_OK, "prep fedge");
    sqlite3_bind_text(ins, 1, long_tok, -1, SQLITE_STATIC);
    CHECK(sqlite3_step(ins) == SQLITE_DONE, "insert fedge");
    sqlite3_finalize(ins);
    EXEC_OK(db, "CREATE INDEX fedge_fts ON fedge USING fts(txt);");

    const char *evil_queries[] = {
        "", "   ", "NOT", "AND", "OR", "AND OR NOT",
        "((((((((((((((((((((((((((((((((((((((((a",
        "))))))))))",
        "\"unterminated phrase",
        "\"\"",
        "nosuchcol:snapshot",
        ":snapshot",
        "***",
        "a*",
        "café",
        "日本語",
        "🚀",
        "snapshot NOT snapshot",
        "snapshot OR OR OR AND NOT (())",
    };
    for (size_t i = 0; i < sizeof(evil_queries) / sizeof(evil_queries[0]); i++) {
        CHECK(sqlite3_prepare_v2(db, "SELECT id, fts_bm25('fedge_fts', ?1), fts_snippet(txt, ?1) FROM fedge WHERE fts_match('fedge_fts', ?1, 5);", -1, &st, NULL) == SQLITE_OK, "prep evil fts");
        sqlite3_bind_text(st, 1, evil_queries[i], -1, SQLITE_STATIC);
        while (sqlite3_step(st) == SQLITE_ROW) {}
        sqlite3_finalize(st);
    }

    /* Edge limits & invalid args: must return 0 rows or SQLITE_ERROR cleanly (never crash!) */
    CHECK(sqlite3_prepare_v2(db, "SELECT id FROM fedge WHERE fts_match('fedge_fts', 'snapshot', 0);", -1, &st, NULL) == SQLITE_OK, "lim=0");
    CHECK(sqlite3_step(st) == SQLITE_DONE, "fts_match limit=0 returns 0 rows");
    sqlite3_finalize(st);
    CHECK(sqlite3_prepare_v2(db, "SELECT id FROM fedge WHERE fts_match('fedge_fts', 'snapshot', -5);", -1, &st, NULL) == SQLITE_OK, "lim=-5");
    CHECK(sqlite3_step(st) == SQLITE_DONE, "fts_match limit=-5 returns 0 rows");
    sqlite3_finalize(st);
    CHECK(sqlite3_prepare_v2(db, "SELECT id FROM fedge WHERE fts_match('fedge_fts', NULL, 5);", -1, &st, NULL) == SQLITE_OK, "q=NULL");
    CHECK(sqlite3_step(st) == SQLITE_DONE, "fts_match q=NULL returns 0 rows");
    sqlite3_finalize(st);
    CHECK(sqlite3_prepare_v2(db, "SELECT id FROM edge WHERE vec_match('edge_ivf', vec_f32('[1,0,0,0]'), 0);", -1, &st, NULL) == SQLITE_OK, "k=0");
    CHECK(sqlite3_step(st) == SQLITE_DONE, "vec_match k=0 returns 0 rows");
    sqlite3_finalize(st);
    CHECK(sqlite3_prepare_v2(db, "SELECT id FROM edge WHERE vec_match('edge_ivf', vec_f32('[1,0,0,0]'), -3);", -1, &st, NULL) == SQLITE_OK, "k=-3");
    CHECK(sqlite3_step(st) == SQLITE_DONE, "vec_match k=-3 returns 0 rows");
    sqlite3_finalize(st);
    CHECK(sqlite3_prepare_v2(db, "SELECT id FROM edge WHERE vec_match('edge_ivf', NULL, 5);", -1, &st, NULL) == SQLITE_OK, "vq=NULL");
    CHECK(sqlite3_step(st) == SQLITE_DONE, "vec_match q=NULL returns 0 rows");
    sqlite3_finalize(st);

    /* Custom BM25 k1/b bounds (including out-of-range b=2.0, k1=-1.0) */
    CHECK(sqlite3_prepare_v2(db, "SELECT fts_bm25('fedge_fts', 'snapshot', 0.0, 0.0), fts_bm25('fedge_fts', 'snapshot', 1.2, 1.0), fts_bm25('fedge_fts', 'snapshot', -1.0, 2.0) FROM fedge WHERE id = 1;", -1, &st, NULL) == SQLITE_OK, "custom bm25");
    CHECK(sqlite3_step(st) == SQLITE_ROW, "custom bm25 row");
    sqlite3_finalize(st);

    CHECK(check_integrity(db), "integrity ok");
    sqlite3_close(db);
    g_pass++;
    printf("  PASS (empty/tiny IVF, zero/subnormal/huge/NaN/Inf vecs, 19 adversarial FTS queries, Unicode, edge limits)\n");
}

/* ============================================================================
 * Suite 4: Concurrent Maintenance Stress (Readers + Writers + vec_compact + fts_optimize)
 * ============================================================================ */
typedef struct {
    const char *path;
    int role; /* 0=reader, 1=writer, 2=vec_compact, 3=fts_optimize */
    int tid;
    atomic_int *stop;
    int64_t ok_ops;
    int64_t retries;
    int64_t fatal_errs;
} ConcMaintArg;

static void *conc_maint_worker(void *arg) {
    ConcMaintArg *a = (ConcMaintArg *)arg;
    sqlite3 *db = NULL;
    if (sqlite3_open(a->path, &db) != SQLITE_OK) { a->fatal_errs++; return NULL; }
    sqlite3_busy_timeout(db, 200);
    uint64_t rng = 0x55AA0000ULL + (uint64_t)a->tid * 31337ULL;
    float qvec[16];
    for (int d = 0; d < 16; d++) qvec[d] = rand_unit(&rng);
    normalize_f32(qvec, 16);

    int seq = 0;
    while (!atomic_load(a->stop)) {
        if (a->role == 0) {
            /* Reader: alternate Hybrid RRF, pre-filter, and PRAGMA *_info */
            const char *sql =
                ((seq & 3) == 0)
                    ? "SELECT id, hybrid_rrf(fts_rank('docs_fts', 'common'), vec_rank('docs_ivf', ?1, 5), 60) AS rrf "
                      "FROM docs WHERE fts_match('docs_fts', 'common', 5) OR vec_match('docs_ivf', ?1, 5) ORDER BY rrf DESC LIMIT 5;"
                : ((seq & 3) == 1)
                    ? "SELECT id FROM docs WHERE tenant = 3 AND vec_match('docs_ivf', ?1, 5);"
                : ((seq & 3) == 2)
                    ? "PRAGMA vec_info('docs_ivf');"
                    : "PRAGMA fts_info('docs_fts');";
            sqlite3_stmt *st = NULL;
            int rc = sqlite3_prepare_v2(db, sql, -1, &st, NULL);
            if (rc != SQLITE_OK) { a->fatal_errs++; break; }
            if ((seq & 3) < 2) sqlite3_bind_blob(st, 1, qvec, 64, SQLITE_STATIC);
            while ((rc = sqlite3_step(st)) == SQLITE_ROW) {}
            sqlite3_finalize(st);
            if (rc == SQLITE_DONE) a->ok_ops++;
            else if (rc == SQLITE_BUSY || rc == SQLITE_BUSY_SNAPSHOT || rc == SQLITE_LOCKED) a->retries++;
            else { a->fatal_errs++; fprintf(stderr, "  reader fatal rc=%d: %s\n", rc, sqlite3_errmsg(db)); break; }
            seq++;
        } else if (a->role == 1) {
            /* Writer: INSERT, UPDATE, and DELETE on disjoint ID partition */
            int64_t base = 5000 + (int64_t)a->tid * 5000;
            int64_t id = base + (seq % 200);
            float v[16];
            for (int d = 0; d < 16; d++) v[d] = rand_unit(&rng);
            normalize_f32(v, 16);
            sqlite3_stmt *st = NULL;
            int rc;
            if ((seq % 5) == 4) {
                rc = sqlite3_prepare_v2(db, "DELETE FROM docs WHERE id = ?1;", -1, &st, NULL);
                if (rc == SQLITE_OK) { sqlite3_bind_int64(st, 1, id); rc = sqlite3_step(st); sqlite3_finalize(st); }
            } else {
                rc = sqlite3_prepare_v2(db,
                    "INSERT INTO docs VALUES (?1, ?2, ?3, ?4) "
                    "ON CONFLICT(id) DO UPDATE SET tenant=excluded.tenant, body=excluded.body, emb=excluded.emb;",
                    -1, &st, NULL);
                if (rc == SQLITE_OK) {
                    char body[96];
                    snprintf(body, sizeof(body), "common alpha writer%d seq%d", a->tid, seq);
                    sqlite3_bind_int64(st, 1, id);
                    sqlite3_bind_int(st, 2, seq % 8);
                    sqlite3_bind_text(st, 3, body, -1, SQLITE_TRANSIENT);
                    sqlite3_bind_blob(st, 4, v, 64, SQLITE_STATIC);
                    rc = sqlite3_step(st);
                    sqlite3_finalize(st);
                }
            }
            if (rc == SQLITE_DONE) a->ok_ops++;
            else if (rc == SQLITE_BUSY || rc == SQLITE_BUSY_SNAPSHOT || rc == SQLITE_LOCKED) a->retries++;
            else { a->fatal_errs++; fprintf(stderr, "  writer fatal rc=%d: %s\n", rc, sqlite3_errmsg(db)); break; }
            seq++;
        } else if (a->role == 2) {
            /* Maintenance: PRAGMA vec_compact */
            char *err = NULL;
            int rc = sqlite3_exec(db, "PRAGMA vec_compact('docs_ivf');", NULL, NULL, &err);
            sqlite3_free(err);
            if (rc == SQLITE_OK) a->ok_ops++;
            else if (rc == SQLITE_BUSY || rc == SQLITE_BUSY_SNAPSHOT || rc == SQLITE_LOCKED) a->retries++;
            else { a->fatal_errs++; fprintf(stderr, "  vec_compact fatal rc=%d\n", rc); break; }
            struct timespec ts = { 0, 15000000 }; /* 15ms */
            nanosleep(&ts, NULL);
        } else {
            /* Maintenance: PRAGMA fts_optimize */
            char *err = NULL;
            int rc = sqlite3_exec(db, "PRAGMA fts_optimize('docs_fts');", NULL, NULL, &err);
            sqlite3_free(err);
            if (rc == SQLITE_OK) a->ok_ops++;
            else if (rc == SQLITE_BUSY || rc == SQLITE_BUSY_SNAPSHOT || rc == SQLITE_LOCKED) a->retries++;
            else { a->fatal_errs++; fprintf(stderr, "  fts_optimize fatal rc=%d\n", rc); break; }
            struct timespec ts = { 0, 15000000 }; /* 15ms */
            nanosleep(&ts, NULL);
        }
    }
    sqlite3_close(db);
    return NULL;
}

static void test_suite4_concurrent_maintenance(void) {
    printf("Suite 4: Concurrent maintenance stress (2 readers + 2 writers + vec_compact + fts_optimize)...\n");
    char path[256];
    snprintf(path, sizeof(path), "/tmp/test_hybrid_torture_s4_%d.db", (int)getpid());
    unlink(path);

    sqlite3 *db = NULL;
    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "open s4 db");
    EXEC_OK(db, "CREATE TABLE docs (id INTEGER PRIMARY KEY, tenant INTEGER NOT NULL, body TEXT NOT NULL, emb BLOB NOT NULL);");
    EXEC_OK(db, "CREATE INDEX idx_tenant ON docs(tenant);");
    uint64_t rng = 0x112233445566ULL;
    EXEC_OK(db, "BEGIN;");
    sqlite3_stmt *ins = NULL;
    CHECK(sqlite3_prepare_v2(db, "INSERT INTO docs VALUES (?1, ?2, ?3, ?4);", -1, &ins, NULL) == SQLITE_OK, "prep seed");
    for (int i = 1; i <= 300; i++) {
        float v[16];
        for (int d = 0; d < 16; d++) v[d] = rand_unit(&rng);
        normalize_f32(v, 16);
        sqlite3_reset(ins);
        sqlite3_bind_int(ins, 1, i);
        sqlite3_bind_int(ins, 2, i % 8);
        sqlite3_bind_text(ins, 3, (i >= 295) ? "common common common alpha" : "common alpha filler padding text", -1, SQLITE_STATIC);
        sqlite3_bind_blob(ins, 4, v, 64, SQLITE_STATIC);
        CHECK(sqlite3_step(ins) == SQLITE_DONE, "seed row");
    }
    sqlite3_finalize(ins);
    EXEC_OK(db, "COMMIT;");
    EXEC_OK(db, "CREATE INDEX docs_fts ON docs USING fts(body);");
    EXEC_OK(db, "CREATE INDEX docs_ivf ON docs USING vec_ivf(emb) WITH (dims=16, metric='cosine', quant='sq8', lists=8, nprobe=4);");

    atomic_int stop = 0;
    pthread_t th[6];
    ConcMaintArg args[6];
    int roles[6] = { 0, 0, 1, 1, 2, 3 };
    for (int t = 0; t < 6; t++) {
        args[t].path = path;
        args[t].role = roles[t];
        args[t].tid = t;
        args[t].stop = &stop;
        args[t].ok_ops = 0;
        args[t].retries = 0;
        args[t].fatal_errs = 0;
        CHECK(pthread_create(&th[t], NULL, conc_maint_worker, &args[t]) == 0, "spawn worker");
    }
    struct timespec sl = { 1, 200000000 }; /* 1.2s */
    nanosleep(&sl, NULL);
    atomic_store(&stop, 1);

    int64_t r_ok = 0, w_ok = 0, vc_ok = 0, fo_ok = 0, tot_err = 0;
    for (int t = 0; t < 6; t++) {
        pthread_join(th[t], NULL);
        if (roles[t] == 0) r_ok += args[t].ok_ops;
        else if (roles[t] == 1) w_ok += args[t].ok_ops;
        else if (roles[t] == 2) vc_ok += args[t].ok_ops;
        else fo_ok += args[t].ok_ops;
        tot_err += args[t].fatal_errs;
    }
    CHECK(tot_err == 0, "0 fatal errors during concurrent maintenance");
    CHECK(r_ok > 0 && w_ok > 0 && vc_ok > 0 && fo_ok > 0, "all 4 roles completed real work");

    /* Verify exact row count parity across table, fts_info, and vec_info after concurrent storm! */
    sqlite3_stmt *st = NULL;
    int64_t n_tbl = -1, n_fts = -1, n_vec = -1;
    CHECK(sqlite3_prepare_v2(db, "SELECT COUNT(*) FROM docs;", -1, &st, NULL) == SQLITE_OK, "cnt");
    if (sqlite3_step(st) == SQLITE_ROW) n_tbl = sqlite3_column_int64(st, 0);
    sqlite3_finalize(st);
    CHECK(sqlite3_prepare_v2(db, "PRAGMA fts_info('docs_fts');", -1, &st, NULL) == SQLITE_OK, "fts_info");
    if (sqlite3_step(st) == SQLITE_ROW) n_fts = sqlite3_column_int64(st, 2);
    sqlite3_finalize(st);
    CHECK(sqlite3_prepare_v2(db, "PRAGMA vec_info('docs_ivf');", -1, &st, NULL) == SQLITE_OK, "vec_info");
    if (sqlite3_step(st) == SQLITE_ROW) n_vec = sqlite3_column_int64(st, 8) + sqlite3_column_int64(st, 9);
    sqlite3_finalize(st);
    CHECK(n_tbl == n_fts && n_tbl == n_vec, "exact row/FTS/IVF count parity after concurrent maintenance");
    CHECK(check_integrity(db), "integrity ok after concurrent maintenance");

    sqlite3_close(db);
    unlink(path);
    g_pass++;
    printf("  PASS (reads=%lld, writes=%lld, vec_compact=%lld, fts_optimize=%lld, rows=fts=ivf=%lld, 0 errors)\n",
           (long long)r_ok, (long long)w_ok, (long long)vc_ok, (long long)fo_ok, (long long)n_tbl);
}

/* ============================================================================
 * Suite 5: Real fork() + SIGKILL Mid-Commit & Mid-Compact Crash Recovery
 * ============================================================================ */
static void test_suite5_sigkill_crash_recovery(void) {
#if defined(__SANITIZE_THREAD__) || defined(__SANITIZE_ADDRESS__)
    printf("Suite 5: Skipped under sanitizer (fork()+SIGKILL tested in native build).\n");
    g_pass++;
    return;
#else
    printf("Suite 5: Real fork() + SIGKILL mid-commit & mid-compact crash recovery (10 cycles)...\n");
    char path[256];
    snprintf(path, sizeof(path), "/tmp/test_hybrid_torture_s5_%d.db", (int)getpid());
    unlink(path);

    sqlite3 *db = NULL;
    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "open s5 db");
    EXEC_OK(db, "CREATE TABLE docs (id INTEGER PRIMARY KEY, body TEXT NOT NULL, emb BLOB NOT NULL);");
    uint64_t rng = 0x998877665544ULL;
    EXEC_OK(db, "BEGIN;");
    sqlite3_stmt *ins = NULL;
    CHECK(sqlite3_prepare_v2(db, "INSERT INTO docs VALUES (?1, ?2, ?3);", -1, &ins, NULL) == SQLITE_OK, "prep seed");
    for (int i = 1; i <= 200; i++) {
        float v[16];
        for (int d = 0; d < 16; d++) v[d] = rand_unit(&rng);
        normalize_f32(v, 16);
        sqlite3_reset(ins);
        sqlite3_bind_int(ins, 1, i);
        sqlite3_bind_text(ins, 2, "common alpha baseline doc text", -1, SQLITE_STATIC);
        sqlite3_bind_blob(ins, 3, v, 64, SQLITE_STATIC);
        CHECK(sqlite3_step(ins) == SQLITE_DONE, "seed");
    }
    sqlite3_finalize(ins);
    EXEC_OK(db, "COMMIT;");
    EXEC_OK(db, "CREATE INDEX docs_fts ON docs USING fts(body);");
    EXEC_OK(db, "CREATE INDEX docs_ivf ON docs USING vec_ivf(emb) WITH (dims=16, metric='cosine', quant='sq8', lists=8, nprobe=4);");
    sqlite3_close(db);

    int64_t max_seen = 200;
    for (int cyc = 0; cyc < 10; cyc++) {
        pid_t pid = fork();
        CHECK(pid >= 0, "fork");
        if (pid == 0) {
            sqlite3 *cdb = NULL;
            if (sqlite3_open(path, &cdb) != SQLITE_OK) _exit(1);
            uint64_t crng = 0xABCD0000ULL + (uint64_t)cyc * 777ULL;
            sqlite3_stmt *ci = NULL;
            sqlite3_prepare_v2(cdb, "INSERT OR REPLACE INTO docs VALUES (?1, ?2, ?3);", -1, &ci, NULL);
            for (int b = 0; b < 50; b++) {
                sqlite3_exec(cdb, "BEGIN;", NULL, NULL, NULL);
                for (int j = 0; j < 5; j++) {
                    int64_t id = 1000 + (int64_t)cyc * 1000 + b * 5 + j;
                    float v[16];
                    for (int d = 0; d < 16; d++) v[d] = rand_unit(&crng);
                    normalize_f32(v, 16);
                    sqlite3_reset(ci);
                    sqlite3_bind_int64(ci, 1, id);
                    sqlite3_bind_text(ci, 2, "common alpha crash batch row", -1, SQLITE_STATIC);
                    sqlite3_bind_blob(ci, 3, v, 64, SQLITE_STATIC);
                    sqlite3_step(ci);
                }
                sqlite3_exec(cdb, "COMMIT;", NULL, NULL, NULL);
                if ((b % 4) == 2) sqlite3_exec(cdb, "PRAGMA vec_compact('docs_ivf');", NULL, NULL, NULL);
                if ((b % 4) == 3) sqlite3_exec(cdb, "PRAGMA fts_optimize('docs_fts');", NULL, NULL, NULL);
            }
            sqlite3_finalize(ci);
            sqlite3_close(cdb);
            _exit(0);
        }
        /* Kill child mid-flight after 3..18 ms */
        struct timespec sl = { 0, (long)(3000000 + (cyc * 1500000)) };
        nanosleep(&sl, NULL);
        kill(pid, SIGKILL);
        int status = 0;
        waitpid(pid, &status, 0);

        /* Reopen and verify atomic consistency across table, FTS, and IVF! */
        CHECK(sqlite3_open(path, &db) == SQLITE_OK, "reopen after SIGKILL");
        CHECK(check_integrity(db), "integrity ok after SIGKILL");
        sqlite3_stmt *st = NULL;
        int64_t n_tbl = -1, n_fts = -1, n_vec = -1;
        CHECK(sqlite3_prepare_v2(db, "SELECT COUNT(*) FROM docs;", -1, &st, NULL) == SQLITE_OK, "cnt");
        if (sqlite3_step(st) == SQLITE_ROW) n_tbl = sqlite3_column_int64(st, 0);
        sqlite3_finalize(st);
        CHECK(sqlite3_prepare_v2(db, "PRAGMA fts_info('docs_fts');", -1, &st, NULL) == SQLITE_OK, "fts_info");
        if (sqlite3_step(st) == SQLITE_ROW) n_fts = sqlite3_column_int64(st, 2);
        sqlite3_finalize(st);
        CHECK(sqlite3_prepare_v2(db, "PRAGMA vec_info('docs_ivf');", -1, &st, NULL) == SQLITE_OK, "vec_info");
        if (sqlite3_step(st) == SQLITE_ROW) n_vec = sqlite3_column_int64(st, 8) + sqlite3_column_int64(st, 9);
        sqlite3_finalize(st);
        CHECK(n_tbl >= max_seen && ((n_tbl - 200) % 5) == 0, "monotonic atomic 5-row batches after SIGKILL");
        CHECK(n_tbl == n_fts && n_tbl == n_vec, "exact table == FTS == IVF count atomicity after SIGKILL");
        max_seen = n_tbl;
        sqlite3_close(db);
    }

    unlink(path);
    g_pass++;
    printf("  PASS (10 SIGKILL cycles, final atomic count=%lld, table==FTS==IVF 100%% intact)\n",
           (long long)max_seen);
#endif
}

int main(void) {
    printf("=== Hybrid Search Adversarial Differential & Torture Suite ===\n");
    test_suite1_differential_oracle();
    test_suite2_complex_sql_and_schema();
    test_suite3_degenerate_and_adversarial();
    test_suite4_concurrent_maintenance();
    test_suite5_sigkill_crash_recovery();
    printf("\nTorture Summary: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
