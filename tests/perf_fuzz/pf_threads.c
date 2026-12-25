/*
 * Ring 2: many connections to the embedded engine.
 *
 * Snapshot readers should not slow each other down, writers of different rows
 * should not conflict, and a writer should not stall readers. When a case
 * scales badly, the same work is repeated where less is shared:
 *
 *   one database for all threads
 *   one database per thread        shares only what belongs to the process
 *   one process per database       shares only the machine
 *
 * The step at which it starts to scale says where the shared state lives. The
 * case is then run again under the profiler and the lock tracker to name it.
 */

#include "pf.h"

#include <sys/wait.h>

enum { MAX_T = 64, VARIANTS = 32, CASES_PER_SCHEMA = 10, FIXED_CASES = 9 };
enum { READ_PREPARED, READ_REPREPARE, READ_TXN };
enum { WRITE_BY_ID, WRITE_INDEXED, WRITE_INSERT, WRITE_INSERT_AUTO, WRITE_TXN, WRITE_KINDS };

typedef struct {
    char name[440];
    bool reads, writes;    /* both: one writer next to readers */
    int read_mode, write_kind;
    bool full_sync;
    char sql[8192];
    int nparams;
    Param param[VARIANTS][MAX_PARAMS];
    Digest expect[VARIANTS];
    int check_level;
} Work;

static Schema g_schema;
static const char SHARED_DB[] = "shared";
static int g_first_private;    /* database of client 0 when each has its own */
static int64_t g_scale;
static int g_run;              /* counts timed runs, so that inserted ids do not repeat */

/* ---- One thread --------------------------------------------------------- */

enum { SHARED, PRIVATE, WRITER_ELSEWHERE };
enum { DB, STMT, GET };    /* Client.state */

static bool writes(const Client *c) {
    const Work *w = c->work;
    return w->writes && (c->background || !w->reads);
}

static sqlite3_stmt *must_prepare(Client *c, sqlite3 *db, const char *sql) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK && !c->err[0])
        snprintf(c->err, sizeof c->err, "%s", sqlite3_errmsg(db));
    return st;
}

static int read_op(Client *c, int variant, bool check) {
    const Work *w = c->work;
    sqlite3 *db = c->state[DB];
    sqlite3_stmt *st = w->read_mode == READ_REPREPARE ? must_prepare(c, db, w->sql) : c->state[STMT];
    if (!st) return OP_FAILED;
    pf_bind(&g_mvcc, st, w->param[variant], w->nparams);
    Digest d = { 0 };
    int rc;
    if (check) rc = pf_drain(&g_mvcc, st, &d);
    else while ((rc = sqlite3_step(st)) == SQLITE_ROW) {}
    if (rc != SQLITE_DONE && !c->err[0]) snprintf(c->err, sizeof c->err, "%s", sqlite3_errmsg(db));
    const Digest *e = &w->expect[variant];
    if (check && (d.rows != e->rows || (w->check_level >= CHECK_SET && d.set != e->set))) c->wrong++;
    if (w->read_mode == READ_REPREPARE) sqlite3_finalize(st);
    else sqlite3_reset(st);
    return rc == SQLITE_DONE ? OP_OK : OP_FAILED;
}

/* Writes one row that no other thread touches. Returns the SQLite code. */
static int write_row(Client *c, int64_t n) {
    const Work *w = c->work;
    sqlite3 *db = c->state[DB];
    sqlite3_stmt *st = c->state[STMT], *get = c->state[GET];
    int64_t rows = pf_rows(0, g_scale), slots = rows / c->threads;
    int64_t id = 1 + c->index + c->threads * (n * 7919 % slots);
    int kind = w->write_kind, rc;
    if (kind == WRITE_INSERT) id = g_run * 100000000LL + 1 + c->index + c->threads * n;
    if (kind == WRITE_TXN) {
        if ((rc = sqlite3_exec(db, "BEGIN", NULL, NULL, NULL)) != SQLITE_OK) return rc;
        sqlite3_bind_int64(get, 1, id);
        while (sqlite3_step(get) == SQLITE_ROW) {}
        sqlite3_reset(get);
    }
    if (kind == WRITE_INSERT_AUTO) sqlite3_bind_null(st, 1);
    else sqlite3_bind_int64(st, 1, id);
    if (kind == WRITE_INDEXED) sqlite3_bind_int64(st, 2, n % 20);
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {}
    int reset = sqlite3_reset(st);
    if (rc == SQLITE_DONE) rc = reset;
    if (kind == WRITE_TXN) {
        if (rc == SQLITE_OK) rc = sqlite3_exec(db, "COMMIT", NULL, NULL, NULL);
        if (rc != SQLITE_OK) sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
    }
    return rc;
}

static void private_db(int i, char *out, size_t cap) { snprintf(out, cap, "private%d", i); }

static bool client_open(Client *c) {
    static const char *const WRITE_SQL[WRITE_KINDS] = {
        "UPDATE t0 SET v = v + 1 WHERE id = ?1",
        "UPDATE t0 SET g = ?2, v = v + 1 WHERE id = ?1",
        "INSERT INTO t0 VALUES(?1, 0, 1, 1, 1, 's', 1.0, NULL)",
        "INSERT INTO t0 VALUES(?1, 0, 1, 1, 1, 's', 1.0, NULL)",
        "UPDATE t0 SET v = v + 1 WHERE id = ?1",
    };
    const Work *w = c->work;
    bool elsewhere = c->layout == PRIVATE || (c->layout == WRITER_ELSEWHERE && c->background);
    char name[24];
    if (elsewhere) private_db(g_first_private + c->index, name, sizeof name);
    else snprintf(name, sizeof name, "%s", SHARED_DB);
    sqlite3 *db = NULL;
    if (pf_db_open(name, &db) != SQLITE_OK) {
        snprintf(c->err, sizeof c->err, "cannot open database %s", name);
        sqlite3_close(db);
        return false;
    }
    c->state[DB] = db;
    if (w->full_sync) sqlite3_exec(db, "PRAGMA synchronous=FULL", NULL, NULL, NULL);
    c->state[STMT] = must_prepare(c, db, writes(c) ? WRITE_SQL[w->write_kind] : w->sql);
    if (writes(c)) c->state[GET] = must_prepare(c, db, "SELECT v FROM t0 WHERE id = ?1");
    else for (int i = 0; i < 4; i++) read_op(c, i, false); /* warm up */
    return true;
}

static int client_op(Client *c, int64_t n) {
    const Work *w = c->work;
    sqlite3 *db = c->state[DB];
    if (writes(c)) {
        int rc = write_row(c, n);
        if (rc == SQLITE_OK) return OP_OK;
        if ((rc & 0xff) == SQLITE_BUSY) return OP_RETRY;
        snprintf(c->err, sizeof c->err, "%s", sqlite3_errmsg(db));
        return OP_FAILED;
    }
    int variant = (int)((n * 5 + c->index) % VARIANTS);
    if (w->read_mode == READ_TXN && n % 4 == 0) sqlite3_exec(db, "BEGIN", NULL, NULL, NULL);
    /* A writer changes the answers, so only check when there is none. */
    int got = read_op(c, variant, n % 16 == 0 && !w->writes);
    if (w->read_mode == READ_TXN && n % 4 == 3) sqlite3_exec(db, "COMMIT", NULL, NULL, NULL);
    return got;
}

static void client_close(Client *c) {
    sqlite3 *db = c->state[DB];
    sqlite3_finalize(c->state[STMT]);
    sqlite3_finalize(c->state[GET]);
    if (!sqlite3_get_autocommit(db)) sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
    sqlite3_close(db);
}

/* ---- One timed run ------------------------------------------------------ */

/* `background` threads write next to the readers, and are included in
 * `threads`. */
static Run run_threads(const Work *w, int threads, int background, int layout, double seconds) {
    g_run++;
    Load l = { .threads = threads, .background = background, .seconds = seconds, .layout = layout, .work = w,
               .open = client_open, .op = client_op, .close = client_close };
    db_engine *e = pf_storage() == ST_OBJECT && layout == SHARED ? pf_db_engine(SHARED_DB, false) : NULL;
    if (!e) return pf_run_load(&l);
    StorageUse before = pf_storage_use(e);
    Run r = pf_run_load(&l);
    StorageUse after = pf_storage_use(e);
    db_engine_close(e);
    r.use = (StorageUse){ after.reads - before.reads, after.bytes_read - before.bytes_read, after.writes - before.writes };
    return r;
}

/* The same work in one process per database. Returns operations per second. */
static double run_processes(const Work *w, int procs, double seconds) {
    int fd[2];
    pid_t child[MAX_T];
    if (pipe(fd) != 0) return 0;
    fflush(NULL);
    for (int i = 0; i < procs; i++) {
        child[i] = fork();
        if (child[i] == 0) {
            pf_storage_after_fork();
            /* Client i of a private-database run, alone in its process. */
            g_first_private = i;
            double rate = run_threads(w, 1, 0, PRIVATE, seconds).rate;
            ssize_t n = write(fd[1], &rate, sizeof rate);
            _exit(n == (ssize_t)sizeof rate ? 0 : 1);
        }
    }
    close(fd[1]);
    double total = 0, rate;
    while (read(fd[0], &rate, sizeof rate) == (ssize_t)sizeof rate) total += rate;
    close(fd[0]);
    for (int i = 0; i < procs; i++) waitpid(child[i], NULL, 0);
    return total;
}

/* Runs the slow case again under the profiler and the lock tracker. */
static void name_culprit(const Work *w, int alone, int threads, int background, int layout, StrBuf *out, char *cause) {
    static HotSpot h1[PF_SPOTS], hn[PF_SPOTS];
    int n1, nn;
    double slice = pf_slice(w->writes), sec = slice * 2;
    pf_profile_begin();
    Run a = run_threads(w, alone, 0, layout, sec);
    int s1 = pf_profile_end(h1, PF_SPOTS, &n1);
    pf_profile_begin();
    Run b = run_threads(w, threads, background, layout, sec);
    int sn = pf_profile_end(hn, PF_SPOTS, &nn);
    if (s1 > 50 && sn > 50) pf_explain_growth(h1, n1, a.cpu_per_op, hn, nn, b.cpu_per_op, out, cause);
    LockSite site[6];
    pf_locks_begin();
    b = run_threads(w, threads, background, layout, slice);
    int n = pf_locks_end(site, 6);
    pf_explain_locks(site, n, b.seconds, threads, b.ops + b.background_ops, out);
}

/* ---- Cases -------------------------------------------------------------- */

/* Writers leave rows behind, so every case gets new databases. */
static void open_databases(int case_id) {
    int schema_id = case_id / CASES_PER_SCHEMA;
    Rng r;
    rng_seed(&r, pf_seed(0, schema_id));
    pf_gen_schema(&r, &g_schema);
    if (!schema_id) g_schema.without_rowid[0] = false; /* fixed cases need automatic ids */
    g_scale = g_opt.scale[1];
    for (int i = -1; i < g_opt.max_threads; i++) {
        char name[24];
        private_db(i, name, sizeof name);
        pf_db_create(i < 0 ? SHARED_DB : name, &g_schema, g_scale);
    }
}

/* Fills in the SQL, the parameters and the expected answers for try `n`.
 * Returns false if one execution takes too long to count many of them. */
static bool prepare_reads(Rng *r, Work *w, Query *q, int n) {
    sqlite3 *db = NULL;
    if (pf_db_open(SHARED_DB, &db) != SQLITE_OK) return false;
    StrBuf sb;
    sb_init(&sb);
    bool ok = true, fast = true;
    w->check_level = pf_check_level(q);
    for (int i = 0; i < VARIANTS && ok; i++) {
        if (i) pf_vary(r, q);
        w->nparams = pf_render(q, g_scale, &sb, w->param[i]);
        if (i == 0) snprintf(w->sql, sizeof w->sql, "%s", sb.data);
        ok = sb.len < sizeof w->sql && !strcmp(w->sql, sb.data);
        if (!ok) break;
        sqlite3_stmt *st = NULL;
        double t0 = pf_thread_cpu_us();
        ok = sqlite3_prepare_v2(db, w->sql, -1, &st, NULL) == SQLITE_OK;
        if (ok) {
            pf_bind(&g_mvcc, st, w->param[i], w->nparams);
            w->expect[i] = (Digest){ 0 };
            ok = pf_drain(&g_mvcc, st, &w->expect[i]) == SQLITE_DONE;
        }
        sqlite3_finalize(st);
        /* On the storages after the first, the choice is already made. */
        if (pf_thread_cpu_us() - t0 > 3000) fast = false;
        if (!fast && !pf_pick(n, false)) break;
    }
    sb_free(&sb);
    sqlite3_close(db);
    return ok && pf_pick(n, fast);
}

static void fixed_read(Work *w, const char *sql, int col_domain) {
    snprintf(w->sql, sizeof w->sql, "%s", sql);
    w->nparams = 1;
    w->check_level = CHECK_SET;
    sqlite3 *db = NULL;
    sqlite3_stmt *st = NULL;
    pf_db_open(SHARED_DB, &db);
    sqlite3_prepare_v2(db, w->sql, -1, &st, NULL);
    int64_t range = col_domain == C_H ? g_scale / 20 : g_scale;
    for (int i = 0; i < VARIANTS; i++) {
        w->param[i][0] = (Param){ .type = SQLITE_INTEGER, .i = 1 + i * 7919LL % range };
        w->expect[i] = (Digest){ 0 };
        pf_bind(&g_mvcc, st, w->param[i], 1);
        pf_drain(&g_mvcc, st, &w->expect[i]);
        sqlite3_reset(st);
    }
    sqlite3_finalize(st);
    sqlite3_close(db);
}

/* The first cases are always the same, so that every run covers the basics. */
static bool make_work(int id, Work *w) {
    static const char *const MODE[] = { "prepared", "prepared each time", "in a transaction" };
    static const char *const WRITE[] = { "update by id", "update an indexed column", "insert",
                                         "insert, automatic id", "read then update in a transaction" };
    static const char POINT[] = "SELECT k, s FROM t0 WHERE id = ?1";
    memset(w, 0, sizeof *w);
    Rng r;
    rng_seed(&r, pf_seed(2, id));
    char shape[400] = "point lookup";
    w->reads = true;
    switch (id) {
    case 0: fixed_read(w, POINT, C_ID); break;
    case 1: fixed_read(w, "SELECT id, k, s FROM t0 WHERE h = ?1", C_H);
            snprintf(shape, sizeof shape, "20 rows by h"); break;
    case 2: fixed_read(w, "SELECT sum(k) FROM t0 WHERE id BETWEEN ?1 AND ?1 + 99", C_ID);
            snprintf(shape, sizeof shape, "100-row range"); break;
    case 3: fixed_read(w, POINT, C_ID); w->read_mode = READ_REPREPARE; break;
    case 4: fixed_read(w, POINT, C_ID); w->read_mode = READ_TXN; break;
    case 5: fixed_read(w, POINT, C_ID); w->writes = true; break;
    case 6: w->reads = false; w->writes = true; w->write_kind = WRITE_BY_ID; break;
    case 7: w->reads = false; w->writes = true; w->write_kind = WRITE_INSERT_AUTO; break;
    case 8: w->reads = false; w->writes = true; w->write_kind = WRITE_TXN; break;
    default: {
        int what = rng_int(&r, 0, 9);
        w->reads = what < 8;
        w->writes = what >= 6;
        w->write_kind = rng_int(&r, 0, WRITE_KINDS - 1);
        if (w->write_kind == WRITE_INSERT_AUTO && g_schema.without_rowid[0]) w->write_kind = WRITE_INSERT;
        w->full_sync = w->writes && rng_prob(&r, 1, 4);
        w->read_mode = rng_int(&r, 0, 2);
        if (!w->reads) break;
        Query q;
        int tries = 0;
        do {
            if (++tries > 40) return false;
            pf_seed_try(&r, 4, id, tries);
            do pf_gen_query(&r, &g_schema, &q); while (q.form != FORM_SELECT);
            q.bind = true;
        } while (!prepare_reads(&r, w, &q, tries));
        pf_shape(&q, &g_schema, shape, sizeof shape);
    }
    }
    if (w->reads && w->writes)
        snprintf(w->name, sizeof w->name, "%s, %s, next to a writer: %s%s", shape, MODE[w->read_mode],
                 WRITE[w->write_kind], w->full_sync ? ", synchronous=FULL" : "");
    else if (w->reads) snprintf(w->name, sizeof w->name, "%s, %s", shape, MODE[w->read_mode]);
    else snprintf(w->name, sizeof w->name, "writers of different rows: %s%s", WRITE[w->write_kind],
                  w->full_sync ? ", synchronous=FULL" : "");
    return true;
}

static double total_v(void) {
    sqlite3 *db = NULL;
    sqlite3_stmt *st = NULL;
    double v = 0;
    pf_db_open(SHARED_DB, &db);
    if (sqlite3_prepare_v2(db, "SELECT sum(v) FROM t0", -1, &st, NULL) == SQLITE_OK &&
        sqlite3_step(st) == SQLITE_ROW) v = sqlite3_column_double(st, 0);
    sqlite3_finalize(st);
    sqlite3_close(db);
    return v;
}

static bool commit_stalls_again(const Work *w) {
    for (int i = 0; i < STALL_TRIES; i++) {
        Run r = run_threads(w, g_opt.max_threads, 0, SHARED, pf_slice(true));
        if (pf_commit_stalled(&r)) return true;
    }
    return false;
}

static bool run_case(int id) {
    static Work work;
    const Work *w = &work;
    if (!make_work(id, &work)) return false;
    const int T = g_opt.max_threads;
    const double sec = pf_slice(w->writes);
    const bool mixed = w->reads && w->writes;
    const char *kind = NULL;
    double score = 0;
    bool wrong = false;
    char cause[120] = "";
    int layout = SHARED;
    StrBuf detail;
    sb_init(&detail);
    Json j;
    json_begin(&j, "threads");
    json_int(&j, "case", id);
    json_str(&j, "shape", w->name);
    json_str(&j, "sql", w->sql);

    /* With a writer, the baseline is the same readers without it. */
    int alone_threads = mixed ? T - 1 : 1, background = mixed ? 1 : 0;
    Run alone = run_threads(w, alone_threads, 0, SHARED, sec);
    double before = w->writes ? total_v() : 0;
    Run all = run_threads(w, T, background, SHARED, sec);
    double added = w->writes ? total_v() - before : 0;
    int64_t written = !w->writes ? 0 : mixed ? all.background_ops : all.ops;
    pf_put_run(&j, "alone", &alone);
    pf_put_run(&j, "together", &all);

    if (alone.err[0] || all.err[0]) {
        kind = "error"; score = 1;
        sb_append(&detail, alone.err[0] ? alone.err : all.err);
    } else if (alone.wrong + all.wrong) {
        kind = "wrong-answer"; score = 1; wrong = true;
        sb_printf(&detail, "%lld checked answers differ from the first run", (long long)(alone.wrong + all.wrong));
    } else if (w->writes && added != (double)written) {
        /* Every write adds exactly 1 to v. */
        kind = "wrong-answer"; score = 1; wrong = true;
        sb_printf(&detail, "%lld writes committed but sum(v) moved by %.1f", (long long)written, added);
    } else if (mixed) {
        Run apart = run_threads(w, T, 1, WRITER_ELSEWHERE, sec);
        pf_put_run(&j, "writer_elsewhere", &apart);
        double keep = all.rate / fmax(alone.rate, 1), control = apart.rate / fmax(alone.rate, 1);
        json_num(&j, "readers_keep", keep);
        if (keep < 0.65 && keep < control * 0.75) {
            kind = "writer-slows-readers"; score = control / fmax(keep, 0.001);
            sb_printf(&detail, "Readers keep %.0f%% of their speed next to a writer, %.0f%% if it writes to "
                               "another database. ", keep * 100, control * 100);
        } else if (all.p99 > 20 * alone.p99 && all.p99 > 1000) {
            kind = "reader-stall"; score = all.p99 / fmax(alone.p99, 1);
            sb_printf(&detail, "Reader p99 goes from %.0f to %.0f us next to a writer. ", alone.p99, all.p99);
        }
    } else if (w->writes) {
        double conflicts = (double)all.retries / fmax((double)(all.ops + all.retries), 1);
        json_num(&j, "conflict_rate", conflicts);
        if (conflicts > 0.01) {
            kind = "false-conflict"; score = 1 + conflicts * 10;
            sb_printf(&detail, "%.1f%% of commits conflict although no two threads touch the same row. ", conflicts * 100);
        } else if (pf_commit_stalled(&all) && commit_stalls_again(w)) {
            kind = "commit-stall"; score = all.max / fmax(all.p50, 1);
            pf_describe_stall(&all, &detail);
        } else if (all.rate < alone.rate * 0.8) {
            kind = "writers-slow-down"; score = alone.rate / fmax(all.rate, 1);
            sb_printf(&detail, "%.0f commits/s with one writer, %.0f with %d. ", alone.rate, all.rate, T);
        }
    } else {
        Run apart = run_threads(w, T, 0, PRIVATE, sec);
        pf_put_run(&j, "private", &apart);
        double eff = all.rate / (T * alone.rate), eff_private = apart.rate / (T * alone.rate);
        json_num(&j, "efficiency", eff);
        json_num(&j, "efficiency_private", eff_private);
        if (eff < 0.7) {
            double ceiling = 1;
            if (eff_private < 0.75) {
                /* A process is compared with itself: one, then many. */
                ceiling = run_processes(w, T, sec) / fmax(T * run_processes(w, 1, sec), 1);
                json_num(&j, "efficiency_processes", ceiling);
            }
            if (eff_private < 0.75 && ceiling > eff_private + 0.15) { kind = "process-contention"; layout = PRIVATE; }
            else if (eff < eff_private * 0.85) kind = "database-contention";
            if (kind) {
                score = fmin(ceiling, 1) / fmax(eff, 0.001);
                sb_printf(&detail, "%d threads reach %.1fx the speed of one, %.1fx with a database each",
                          T, eff * T, eff_private * T);
                if (eff_private < 0.75) sb_printf(&detail, ", %.1fx in separate processes", ceiling * T);
                sb_printf(&detail, ". CPU per operation %.2f to %.2f us. ", alone.cpu_per_op, all.cpu_per_op);
            }
        }
    }
    /* A stalled commit waits, so a comparison of CPU time says nothing about it. */
    if (kind && !wrong && strcmp(kind, "error") && strcmp(kind, "commit-stall"))
        name_culprit(w, alone_threads, T, background, layout, &detail, cause);
    if (kind) json_str(&j, "kind", kind);
    json_end(&j);
    if (g_opt.verbose)
        printf("#%d %s\n    alone %.0f/s, together %.0f/s and %.0f/s in the background, p99 %.1f to %.1f us, "
               "busy %.0f%%, %.2f storage writes per operation alone and %.2f together\n", id, w->name, alone.rate,
               all.rate, all.background_rate, alone.p99, all.p99, all.busy * 100,
               (double)alone.use.writes / fmax((double)alone.ops, 1),
               (double)all.use.writes / fmax((double)(all.ops + all.background_ops), 1));
    if (kind) pf_finding(&(Finding){ .ring = "threads", .id = id, .kind = kind, .score = score, .wrong = wrong,
                                     .shape = w->name, .sql = w->sql, .detail = detail.data ? detail.data : "",
                                     .cause = cause[0] ? cause : w->name });
    sb_free(&detail);
    return true;
}

void ring_threads(void) {
    if (g_opt.max_threads > MAX_T) g_opt.max_threads = MAX_T;
    if (g_opt.max_threads < 2) { printf("threads: needs at least two CPUs\n"); return; }
    int cases = g_opt.cases / 10 < FIXED_CASES ? FIXED_CASES : g_opt.cases / 10;
    if (g_opt.only_case >= cases) cases = g_opt.only_case + 1;
    int done = pf_run_cases(cases, 1, open_databases, run_case, NULL);
    printf("threads: %d cases with up to %d threads\n", done, g_opt.max_threads);
}
