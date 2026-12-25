/*
 * Ring 1: one connection to the embedded engine, next to stock SQLite.
 *
 * Each query runs at three sizes in both engines. The answers must match, and
 * the cost must not grow faster than SQLite's. Comparing growth rather than
 * time is what separates a missing optimization from a constant factor.
 *
 * The query then runs once more at the largest size with nothing cached. It
 * should not wait longer for the storage than reading every table would.
 */

#include "pf.h"

enum { CASES_PER_SCHEMA = 30, SCALES = 3 };

static struct {
    Schema schema;
    sqlite3 *db[2][SCALES];      /* [engine][scale] */
    char ref_path[SCALES][300];
    Cold full[SCALES];           /* reading every table with empty caches */
} g_db;

static const Api *engine(int e) { return e ? &g_ref : &g_mvcc; }

static const char *db_name(int scale) {
    static const char *const NAME[SCALES] = { "small", "medium", "large" };
    return NAME[scale];
}

static void open_dbs(int schema_id) {
    Rng r;
    rng_seed(&r, pf_seed(0, schema_id));
    pf_gen_schema(&r, &g_db.schema);
    for (int s = 0; s < SCALES; s++) {
        pf_db_create(db_name(s), &g_db.schema, g_opt.scale[s]);
        if (pf_db_open(db_name(s), &g_db.db[0][s]) != SQLITE_OK) { fprintf(stderr, "cannot open %s\n", db_name(s)); exit(2); }
        if (pf_storage() != ST_MEMORY)
            g_db.full[s] = pf_measure_cold(db_name(s), "SELECT (SELECT sum(length(s)) FROM t0) + "
                                           "(SELECT sum(length(s)) FROM t1) + (SELECT sum(length(s)) FROM t2)", NULL, 0, 6e7);
        if (!g_ref.open) continue;
        /* SQLite has no object storage, so there it reads a file. */
        char *path = g_db.ref_path[s];
        if (pf_storage() == ST_MEMORY) snprintf(path, 300, ":memory:");
        else snprintf(path, 300, "%s/pf_sqlite_%d_%d.db", g_opt.dir, (int)getpid(), s);
        pf_unlink_db(path);
        if (g_ref.open(path, &g_db.db[1][s]) != SQLITE_OK) { fprintf(stderr, "SQLite cannot open %s\n", path); exit(2); }
        pf_load(&g_ref, g_db.db[1][s], &g_db.schema, g_opt.scale[s]);
    }
}

static void close_dbs(void) {
    for (int s = 0; s < SCALES; s++) {
        sqlite3_close(g_db.db[0][s]);
        if (!g_ref.open) continue;
        g_ref.close(g_db.db[1][s]);
        pf_unlink_db(g_db.ref_path[s]);
    }
}

/* ---- Judging ------------------------------------------------------------ */

typedef struct {
    const char *kind;      /* NULL if nothing is wrong */
    double score;
    int hi;                /* largest scale that ran, -1 if none */
    Cost cost[2][SCALES];
    double growth[2];      /* exponent: 0 constant, 1 linear, 2 quadratic */
    double ratio;          /* our CPU time over SQLite's at scale hi */
    bool silent;           /* the cost grows but the engine's counters stay 0 */
    bool has_cold;         /* `cold` is filled in */
    bool from_cold;        /* and is what `kind` is about */
    Cold cold;             /* at scale hi */
    char detail[400];
} Verdict;

static double growth(double lo, double hi, int s) {
    if (lo < 1) lo = 1;
    if (hi < 1) hi = 1;
    return log(hi / lo) / log((double)g_opt.scale[s] / (double)g_opt.scale[s - 1]);
}

static bool same_answer(const Query *q, const Digest *a, const Digest *b) {
    int level = pf_check_level(q);
    if (a->rows != b->rows) return false;
    if (level >= CHECK_SET && a->set != b->set) return false;
    return level < CHECK_SEQUENCE || a->seq == b->seq;
}

/* Runs `q` at scales lo..top and says what is wrong with its CPU time, memory
 * or answer, if anything. */
static Verdict judge_warm(const Query *q, int lo, int top) {
    const double limit_us = 1.5e6, floor_us = 200;
    Verdict v = { .hi = -1 };
    StrBuf sb;
    sb_init(&sb);
    Param params[MAX_PARAMS];
    char check[120] = "";
    if (q->form == FORM_WRITE)
        snprintf(check, sizeof check, "SELECT count(*), sum(id), sum(k), sum(g), sum(v) FROM t%d",
                 pf_write_table(q));
    int engines = g_ref.open ? 2 : 1;

    for (int s = lo; s <= top && !v.kind; s++) {
        if (s > lo) {
            /* Leave out a size that would not finish even at quadratic growth. */
            double step = (double)g_opt.scale[s] / (double)g_opt.scale[s - 1];
            double worst = v.cost[0][s - 1].cpu_us;
            if (engines == 2 && v.cost[1][s - 1].cpu_us > worst) worst = v.cost[1][s - 1].cpu_us;
            if (worst * step * step > limit_us) break;
        }
        int n = pf_render(q, g_opt.scale[s], &sb, params);
        for (int e = 0; e < engines; e++)
            v.cost[e][s] = pf_measure(engine(e), g_db.db[e][s], sb.data, params, n,
                                      check[0] ? check : NULL, limit_us);
        const Cost *us = &v.cost[0][s], *ref = &v.cost[1][s];
        v.hi = s;
        if (engines == 2 && ref->rc != SQLITE_DONE) {
            /* Not a query SQLite accepts, or too slow there. Nothing to compare. */
            v.hi = -1;
            break;
        }
        if (us->rc != SQLITE_DONE) {
            v.kind = us->interrupted ? "timeout" : "error";
            v.score = us->interrupted && engines == 2 ? us->cpu_us / fmax(ref->cpu_us, 1) : 1;
            snprintf(v.detail, sizeof v.detail, "%s", us->err);
        } else if (engines == 2 && !same_answer(q, &us->digest, &ref->digest)) {
            v.kind = "wrong-answer";
            v.score = 1;
            snprintf(v.detail, sizeof v.detail, "%llu rows, SQLite has %llu",
                     (unsigned long long)us->digest.rows, (unsigned long long)ref->digest.rows);
        }
    }
    sb_free(&sb);
    if (v.kind || v.hi <= lo) return v;

    int h = v.hi;
    const Cost *us = &v.cost[0][h], *us0 = &v.cost[0][h - 1];
    const Cost *ref = &v.cost[1][h], *ref0 = &v.cost[1][h - 1];
    v.growth[0] = growth(us0->cpu_us, us->cpu_us, h);
    v.growth[1] = engines == 2 ? growth(ref0->cpu_us, ref->cpu_us, h) : 1;
    v.ratio = engines == 2 ? us->cpu_us / fmax(ref->cpu_us, 1) : 1;
    v.silent = us->cpu_us > floor_us && v.growth[0] > 0.5 && !us->scan && !us->sort;
    if (us->cpu_us < floor_us) return v;

    double mem = growth((double)us0->peak_bytes, (double)us->peak_bytes, h);
    if (v.growth[0] > v.growth[1] + 0.35 && v.growth[0] > 0.5 && (engines == 1 || v.ratio > 2)) {
        v.kind = "growth";
        v.score = v.ratio;
    } else if (v.ratio > 4) {
        v.kind = "slow";
        v.score = v.ratio;
    } else if (engines == 2 && ref->peak_bytes >= 0 && us->peak_bytes > 1024 * 1024 && mem > 0.5 &&
               us->peak_bytes > 8 * ref->peak_bytes) {
        v.kind = "memory";
        v.score = (double)us->peak_bytes / fmax((double)ref->peak_bytes, 1);
    } else if (engines == 2 && us->sort > ref->sort && v.ratio > 1.5) {
        v.kind = "extra-sort";
        v.score = v.ratio;
    }
    if (v.kind) {
        int n = engines == 2
            ? snprintf(v.detail, sizeof v.detail,
                       "%.0f us at %lld rows, SQLite %.0f us. Grows as n^%.1f, SQLite n^%.1f",
                       us->cpu_us, (long long)g_opt.scale[h], ref->cpu_us, v.growth[0], v.growth[1])
            : snprintf(v.detail, sizeof v.detail, "%.0f us at %lld rows. Grows as n^%.1f",
                       us->cpu_us, (long long)g_opt.scale[h], v.growth[0]);
        if (n > 0 && (size_t)n < sizeof v.detail && us->peak_bytes >= 0) {
            if (engines == 2 && ref->peak_bytes >= 0) /* not counted for the slowest queries */
                snprintf(v.detail + n, sizeof v.detail - (size_t)n, ". Peak heap %lld KB, SQLite %lld KB",
                         (long long)us->peak_bytes / 1024, (long long)ref->peak_bytes / 1024);
            else if (engines == 1)
                snprintf(v.detail + n, sizeof v.detail - (size_t)n, ". Peak heap %lld KB",
                         (long long)us->peak_bytes / 1024);
        }
    }
    return v;
}

/* Runs `q` once more with nothing cached and replaces what `v` says is wrong.
 * Many queries that wait too long are slow as well, so the two are separate. */
static void judge_cold(const Query *q, Verdict *v) {
    v->kind = NULL;
    if (pf_storage() == ST_MEMORY || q->form == FORM_WRITE || v->hi < 0 || v->cost[0][v->hi].rc != SQLITE_DONE) return;
    StrBuf sb;
    sb_init(&sb);
    Param params[MAX_PARAMS];
    int n = pf_render(q, g_opt.scale[v->hi], &sb, params);
    const Cold *full = &g_db.full[v->hi], *c = &v->cold;
    const Digest *warm = &v->cost[0][v->hi].digest;
    /* A few queries read more in one run than in the next, so the lower count is kept. */
    for (int i = 0; i < 2 && (i == 0 || (c->rc == SQLITE_DONE && same_answer(q, &c->digest, warm))); i++) {
        Cold run = pf_measure_cold(db_name(v->hi), sb.data, params, n, 2e7);
        bool less = run.use.reads >= 0 && c->use.reads >= 0 ? run.use.reads < c->use.reads : run.wait_us < c->wait_us;
        if (i == 0 || run.rc != SQLITE_DONE || !same_answer(q, &run.digest, warm) || less)
            v->cold = run;
    }
    v->has_cold = true;
    sb_free(&sb);
    if (c->rc == SQLITE_DONE && !same_answer(q, &c->digest, warm)) {
        v->kind = "wrong-answer";
        v->score = 1;
        snprintf(v->detail, sizeof v->detail, "%llu rows with nothing cached, %llu after that",
                 (unsigned long long)c->digest.rows, (unsigned long long)warm->rows);
    } else if (c->rc != SQLITE_DONE && c->rc != SQLITE_INTERRUPT) {
        v->kind = "error";
        v->score = 1;
        snprintf(v->detail, sizeof v->detail, "code %d with nothing cached", c->rc);
    } else if (c->wait_us > 2 * full->wait_us && c->wait_us > 2000) {
        v->kind = "cold-reads";
        v->score = c->wait_us / fmax(full->wait_us, 1);
        if (c->use.reads >= 0 && full->use.reads >= 0)
            snprintf(v->detail, sizeof v->detail,
                     "With nothing cached it waits %.1f ms for %lld reads (%lld KB). Reading all tables in full waits "
                     "%.1f ms for %lld reads (%lld KB)", c->wait_us / 1000, (long long)c->use.reads,
                     (long long)c->use.bytes_read / 1024, full->wait_us / 1000, (long long)full->use.reads,
                     (long long)full->use.bytes_read / 1024);
        else
            snprintf(v->detail, sizeof v->detail,
                     "With nothing cached it waits %.1f ms. Reading all tables in full waits %.1f ms",
                     c->wait_us / 1000, full->wait_us / 1000);
    }
    v->from_cold = v->kind;
}

static Verdict judge(const Query *q, int lo, int top, bool cold) {
    Verdict v = judge_warm(q, lo, top);
    if (cold) judge_cold(q, &v);
    return v;
}

/* Strips clauses for as long as the same problem remains. */
static Verdict reduce(Query *q, Verdict v) {
    const bool cold = v.from_cold;
    int hi = v.hi, top = v.hi;
    /* An expensive query shows the same problem at a smaller size. */
    if (top == SCALES - 1 && v.cost[0][top].cpu_us > 20000) {
        Verdict smaller = judge(q, top - 2, top - 1, cold);
        if (smaller.kind && !strcmp(smaller.kind, v.kind)) { v = smaller; top--; }
    }
    int lo = top > 0 ? top - 1 : 0;
    Query next;
    bool changed;
    for (int i = 0, tries = 0; tries < 60 && pf_simplify(q, i, &next, &changed); ) {
        if (!changed) { i++; continue; }
        tries++;
        Verdict w = judge(&next, lo, top, cold);
        /* Stay on the same problem: a milder one can hide behind it. */
        if (w.kind && !strcmp(w.kind, v.kind) && w.score > v.score / 4) {
            *q = next;
            v = w;
        } else {
            i++;
        }
    }
    if (top == hi) return v;
    Verdict full = judge(q, hi - 1, hi, cold);
    return full.kind && !strcmp(full.kind, v.kind) ? full : v;
}

/* Everything about one query, for --case with -v. */
static void explain(const Query *q, const Verdict *v, const char *warm_kind) {
    StrBuf sb, eqp;
    sb_init(&sb);
    sb_init(&eqp);
    Param params[MAX_PARAMS];
    int hi = v->hi < 0 ? 0 : v->hi;
    pf_schema_sql(&g_db.schema, &sb);
    printf("%s", sb.data);
    int n = pf_render(q, g_opt.scale[hi], &sb, params);
    printf("\n%s\n", sb.data);
    for (int i = 0; i < n; i++) {
        if (params[i].type == SQLITE_INTEGER) printf("  ?%d = %lld\n", i + 1, (long long)params[i].i);
        else if (params[i].type == SQLITE_FLOAT) printf("  ?%d = %.1f\n", i + 1, params[i].d);
        else printf("  ?%d = '%s'\n", i + 1, params[i].s);
    }
    for (int e = 0; e < (g_ref.open ? 2 : 1); e++) {
        const Api *api = engine(e);
        printf("\n%s\n", api->name);
        sb_reset(&eqp);
        sb_printf(&eqp, "EXPLAIN QUERY PLAN %s", sb.data);
        sqlite3_stmt *st = NULL;
        if (api->prepare(g_db.db[e][hi], eqp.data, -1, &st, NULL) == SQLITE_OK) {
            pf_bind(api, st, params, n);
            while (api->step(st) == SQLITE_ROW) printf("  plan: %s\n", api->column_text(st, 3));
        }
        api->finalize(st);
        for (int s = 0; s <= v->hi; s++) {
            const Cost *c = &v->cost[e][s];
            if (!c->rc) continue;
            printf("  %7lld rows: %9.0f us, first row %9.0f us, %llu rows out, scan %lld, sort %lld, "
                   "peak heap %lld KB, %lld allocations, %lld locks%s%s\n",
                   (long long)g_opt.scale[s], c->cpu_us, c->first_row_us, (unsigned long long)c->digest.rows,
                   (long long)c->scan, (long long)c->sort, (long long)c->peak_bytes / 1024,
                   (long long)c->allocs, (long long)c->locks, c->err[0] ? ", " : "", c->err);
        }
    }
    if (v->has_cold) {
        if (v->cold.use.reads >= 0 && g_db.full[hi].use.reads >= 0)
            printf("\n%s, nothing cached\n  %7lld rows: %9.0f us, of which %.0f waiting for %lld reads (%lld KB). All tables: "
                   "%.0f waiting for %lld reads (%lld KB)\n", pf_storage_name(), (long long)g_opt.scale[hi], v->cold.wall_us,
                   v->cold.wait_us, (long long)v->cold.use.reads, (long long)v->cold.use.bytes_read / 1024,
                   g_db.full[hi].wait_us, (long long)g_db.full[hi].use.reads, (long long)g_db.full[hi].use.bytes_read / 1024);
        else
            printf("\n%s, nothing cached\n  %7lld rows: %9.0f us, of which %.0f waiting. All tables: %.0f waiting\n",
                   pf_storage_name(), (long long)g_opt.scale[hi], v->cold.wall_us, v->cold.wait_us,
                   g_db.full[hi].wait_us);
    }
    printf("\n%s%s%s\n\n", warm_kind ? warm_kind : "", warm_kind && v->kind ? ", " : "",
           v->kind ? v->kind : warm_kind ? "" : "nothing unusual");
    sb_free(&sb);
    sb_free(&eqp);
}

/* ---- Records ------------------------------------------------------------ */

static void put_costs(Json *j, const char *key, const Cost *c, int hi) {
    StrBuf sb;
    sb_init(&sb);
    for (int s = 0; s <= hi; s++)
        sb_printf(&sb, "%s{\"cpu_us\":%.1f,\"first_us\":%.1f,\"rows\":%llu,\"scan\":%lld,\"sort\":%lld,"
                       "\"buffered\":%lld,\"engine\":%d,\"allocs\":%lld,\"alloc_bytes\":%lld,"
                       "\"peak_bytes\":%lld,\"locks\":%lld}", s ? "," : "[",
                  c[s].cpu_us, c[s].first_row_us, (unsigned long long)c[s].digest.rows,
                  (long long)c[s].scan, (long long)c[s].sort, (long long)c[s].stream_peak, c[s].engine,
                  (long long)c[s].allocs, (long long)c[s].alloc_bytes, (long long)c[s].peak_bytes,
                  (long long)c[s].locks);
    sb_append(&sb, "]");
    json_raw(j, key, sb.data);
    sb_free(&sb);
}

static void record(int id, const Query *q, const Verdict *v, const Verdict *cold) {
    StrBuf sql;
    sb_init(&sql);
    Param params[MAX_PARAMS];
    char shape[400];
    pf_render(q, g_opt.scale[v->hi < 0 ? 0 : v->hi], &sql, params);
    pf_shape(q, &g_db.schema, shape, sizeof shape);
    Json j;
    json_begin(&j, "store");
    json_int(&j, "case", id);
    json_str(&j, "shape", shape);
    json_str(&j, "sql", sql.data);
    if (v->hi >= 0) {
        put_costs(&j, "mvcc", v->cost[0], v->hi);
        if (g_ref.open) put_costs(&j, "sqlite", v->cost[1], v->hi);
        json_num(&j, "growth", v->growth[0]);
        json_num(&j, "growth_sqlite", v->growth[1]);
        json_num(&j, "ratio", v->ratio);
        json_int(&j, "silent", v->silent);
    }
    if (cold->has_cold) {
        const Cold *c[2] = { &cold->cold, &g_db.full[v->hi] };
        for (int i = 0; i < 2; i++) {
            char b[200];
            snprintf(b, sizeof b, "{\"wall_us\":%.0f,\"wait_us\":%.0f,\"reads\":%lld,\"bytes\":%lld}", c[i]->wall_us,
                     c[i]->wait_us, (long long)c[i]->use.reads, (long long)c[i]->use.bytes_read);
            json_raw(&j, i ? "cold_all_tables" : "cold", b);
        }
    }
    if (v->kind || cold->kind) json_str(&j, "kind", v->kind ? v->kind : cold->kind);
    json_end(&j);
    sb_free(&sql);
}

/* Runs a slow query for a moment under the profiler. The engine's own counters
 * miss work that some executors do, but a sort shows up in a profile. */
static void name_hot_functions(const Query *q, const Verdict *v, char *out, size_t cap) {
    static HotSpot spot[PF_SPOTS];
    StrBuf sql;
    sb_init(&sql);
    Param params[MAX_PARAMS];
    int n = pf_render(q, g_opt.scale[v->hi], &sql, params), nspots = 0;
    double start = pf_wall_us(), sort = 0;
    pf_profile_begin();
    do {
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(g_db.db[0][v->hi], sql.data, -1, &st, NULL) == SQLITE_OK) {
            pf_bind(&g_mvcc, st, params, n);
            while (sqlite3_step(st) == SQLITE_ROW) {}
        }
        sqlite3_finalize(st);
    } while (pf_wall_us() - start < 2e5);
    int samples = pf_profile_end(spot, PF_SPOTS, &nspots);
    sb_free(&sql);
    size_t used = strlen(out);
    if (samples < 30) return;
    for (int i = 0; i < nspots; i++) if (strstr(spot[i].name, "sort")) sort += spot[i].share;
    for (int i = 0; i < 3 && i < nspots && used < cap; i++)
        used += (size_t)snprintf(out + used, cap - used, "%s %s %.0f%%", i ? "," : ". Time goes to", spot[i].name,
                                 spot[i].share * 100);
    if (sort > 0.1 && !v->cost[0][v->hi].sort && used < cap)
        snprintf(out + used, cap - used, ". Sorts for %.0f%% of the time, which SQLITE_STMTSTATUS_SORT does not show",
                 sort * 100);
}

static int g_silent, g_skipped;

static void report(int id, const Query *q, Verdict v) {
    if (!v.kind) return;
    /* Timing is noisy, so a slow case has to be slow twice. */
    Verdict again = judge(q, v.hi > 0 ? v.hi - 1 : 0, v.hi, v.from_cold);
    if (!again.kind || strcmp(again.kind, v.kind)) return;
    Query small = *q;
    v = reduce(&small, again);
    StrBuf sql;
    sb_init(&sql);
    Param params[MAX_PARAMS];
    char shape[400], clauses[200], detail[1000];
    small.bind = small.bind && v.kind && !strcmp(v.kind, "wrong-answer");
    pf_render(&small, g_opt.scale[v.hi < 0 ? 0 : v.hi], &sql, params);
    pf_shape(&small, &g_db.schema, shape, sizeof shape);
    pf_clauses(&small, clauses, sizeof clauses);
    snprintf(detail, sizeof detail, "%s", v.detail);
    if (small.form != FORM_WRITE && !v.from_cold && v.cost[0][v.hi].rc == SQLITE_DONE)
        name_hot_functions(&small, &v, detail, sizeof detail);
    pf_finding(&(Finding){ .ring = "store", .id = id, .kind = v.kind, .score = v.score,
                           .wrong = !strcmp(v.kind, "wrong-answer"), .shape = shape, .sql = sql.data,
                           .detail = detail, .cause = clauses });
    sb_free(&sql);
    if (g_opt.verbose) explain(&small, &v, NULL);
}

static bool run_case(int id) {
    Rng r;
    rng_seed(&r, pf_seed(1, id));
    Query q;
    pf_gen_query(&r, &g_db.schema, &q);
    Verdict v = judge(&q, 0, SCALES - 1, false), cold = v;
    judge_cold(&q, &cold);
    record(id, &q, &v, &cold);
    if (g_opt.verbose) explain(&q, &cold, v.kind);
    if (v.hi < 0) { g_skipped++; return true; }
    g_silent += v.silent;
    report(id, &q, v);
    report(id, &q, cold);
    return true;
}

void ring_store(void) {
    int done = pf_run_cases(g_opt.cases, CASES_PER_SCHEMA, open_dbs, run_case, close_dbs);
    printf("store: %d cases, %d not comparable, %d grew with the data while the engine counted no "
           "scan and no sort\n", done, g_skipped, g_silent);
}
