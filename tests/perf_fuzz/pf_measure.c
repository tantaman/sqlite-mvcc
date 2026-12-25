/* Engine adapters, result digests, and the cost of one statement. */

#include "pf.h"

#include <pthread.h>
#include <sys/resource.h>

Api g_mvcc = {
    "mvcc", true,
    sqlite3_open, sqlite3_close, sqlite3_exec, sqlite3_prepare_v2, sqlite3_step,
    sqlite3_reset, sqlite3_finalize, sqlite3_bind_int64, sqlite3_bind_double,
    sqlite3_bind_text, sqlite3_bind_null, sqlite3_column_count, sqlite3_column_type,
    sqlite3_column_int64, sqlite3_column_double, sqlite3_column_text, sqlite3_column_bytes,
    sqlite3_errmsg, sqlite3_changes, sqlite3_stmt_status, sqlite3_busy_timeout, sqlite3_interrupt,
};

Api g_ref;

static void *watchdog_main(void *arg);

void pf_engines_init(void) {
    pthread_t th;
    if (pthread_create(&th, NULL, watchdog_main, NULL) == 0) pthread_detach(th);

    const char *name = NULL;
    void *h = open_reference_sqlite(g_opt.reference, &name);
    if (!h) {
        fprintf(stderr, "No stock SQLite to compare with. Results are not checked and only "
                        "growth is judged.\n");
        return;
    }
    Api a = { .name = "sqlite" };
    bool ok = true;
#define LOAD(field, sym) ok &= load_sym(h, sym, &a.field, sizeof(a.field))
    LOAD(open, "sqlite3_open");                 LOAD(close, "sqlite3_close");
    LOAD(exec, "sqlite3_exec");                 LOAD(prepare, "sqlite3_prepare_v2");
    LOAD(step, "sqlite3_step");                 LOAD(reset, "sqlite3_reset");
    LOAD(finalize, "sqlite3_finalize");         LOAD(bind_int64, "sqlite3_bind_int64");
    LOAD(bind_double, "sqlite3_bind_double");   LOAD(bind_text, "sqlite3_bind_text");
    LOAD(bind_null, "sqlite3_bind_null");       LOAD(column_count, "sqlite3_column_count");
    LOAD(column_type, "sqlite3_column_type");   LOAD(column_int64, "sqlite3_column_int64");
    LOAD(column_double, "sqlite3_column_double"); LOAD(column_text, "sqlite3_column_text");
    LOAD(column_bytes, "sqlite3_column_bytes"); LOAD(errmsg, "sqlite3_errmsg");
    LOAD(changes, "sqlite3_changes");           LOAD(stmt_status, "sqlite3_stmt_status");
    LOAD(busy_timeout, "sqlite3_busy_timeout"); LOAD(interrupt, "sqlite3_interrupt");
#undef LOAD
    if (!ok || a.open == g_mvcc.open) {
        fprintf(stderr, "%s cannot be used as the reference.\n", name);
        exit(2);
    }
    g_ref = a;
}

/* ---- Digests ------------------------------------------------------------ */

static void mix(uint64_t *h, const void *p, size_t n) {
    const uint8_t *b = p;
    for (size_t i = 0; i < n; i++) *h = (*h ^ b[i]) * 0x100000001b3ULL;
}

void digest_i64(uint64_t *row, int64_t v) { mix(row, "i", 1); mix(row, &v, sizeof v); }

void digest_f64(uint64_t *row, double v) {
    /* Averages are sums divided in either engine's order, so keep 12 digits. */
    char b[40];
    int n = snprintf(b, sizeof b, "f%.12g", v);
    mix(row, b, (size_t)n);
}

void digest_text(uint64_t *row, const char *s, size_t n) {
    mix(row, "t", 1); mix(row, &n, sizeof n); mix(row, s, n);
}

void digest_null(uint64_t *row) { mix(row, "n", 1); }

void digest_end_row(Digest *d, uint64_t row) {
    d->rows++;
    d->set += row;
    d->seq = (d->seq ^ row) * 0x9E3779B97F4A7C15ULL;
}

int pf_drain(const Api *api, sqlite3_stmt *st, Digest *out) {
    int rc, nc = api->column_count(st);
    while ((rc = api->step(st)) == SQLITE_ROW) {
        uint64_t row = DIGEST_ROW_INIT;
        for (int c = 0; c < nc; c++) {
            switch (api->column_type(st, c)) {
            case SQLITE_INTEGER: digest_i64(&row, api->column_int64(st, c)); break;
            case SQLITE_FLOAT:   digest_f64(&row, api->column_double(st, c)); break;
            case SQLITE_NULL:    digest_null(&row); break;
            default: {
                const char *s = (const char *)api->column_text(st, c);
                digest_text(&row, s ? s : "", (size_t)api->column_bytes(st, c));
            }
            }
        }
        digest_end_row(out, row);
    }
    return rc;
}

void pf_bind(const Api *api, sqlite3_stmt *st, const Param *params, int nparams) {
    for (int i = 0; i < nparams; i++) {
        const Param *p = &params[i];
        if (p->type == SQLITE_INTEGER) api->bind_int64(st, i + 1, p->i);
        else if (p->type == SQLITE_FLOAT) api->bind_double(st, i + 1, p->d);
        else api->bind_text(st, i + 1, p->s, -1, SQLITE_TRANSIENT);
    }
}

void pf_must(const Api *api, sqlite3 *db, const char *sql) {
    if (api->exec(db, sql, NULL, NULL, NULL) != SQLITE_OK) {
        fprintf(stderr, "%s: %s\n  in: %.400s\n", api->name, api->errmsg(db), sql);
        exit(2);
    }
}

void pf_unlink_db(const char *path) {
    static const char *const suffix[] = { "", ".shm", "-shm", "-wal", "-journal" };
    char p[600];
    for (size_t i = 0; i < sizeof suffix / sizeof *suffix; i++) {
        snprintf(p, sizeof p, "%s%s", path, suffix[i]);
        unlink(p);
    }
}

/* ---- Clocks ------------------------------------------------------------- */

static double clock_us(clockid_t id) {
    struct timespec ts;
    clock_gettime(id, &ts);
    return (double)ts.tv_sec * 1e6 + (double)ts.tv_nsec * 1e-3;
}

double pf_thread_cpu_us(void) { return clock_us(CLOCK_THREAD_CPUTIME_ID); }
double pf_process_cpu_us(void) { return clock_us(CLOCK_PROCESS_CPUTIME_ID); }
double pf_wall_us(void) { return clock_us(CLOCK_MONOTONIC); }

int64_t pf_voluntary_switches(void) {
    struct rusage ru;
    getrusage(RUSAGE_SELF, &ru);
    return ru.ru_nvcsw;
}

/* ---- Statement time limit ----------------------------------------------- */

static struct {
    pthread_mutex_t mu;
    const Api *api;
    sqlite3 *db;
    double deadline;       /* pf_wall_us */
    bool fired;
} g_dog = { .mu = PTHREAD_MUTEX_INITIALIZER };

static void *watchdog_main(void *arg) {
    (void)arg;
    for (;;) {
        struct timespec ts = { 0, 5000000 };
        nanosleep(&ts, NULL);
        pthread_mutex_lock(&g_dog.mu);
        if (g_dog.db && pf_wall_us() > g_dog.deadline) {
            g_dog.fired = true;
            g_dog.api->interrupt(g_dog.db);
        }
        pthread_mutex_unlock(&g_dog.mu);
    }
    return NULL;
}

static void watchdog_arm(const Api *api, sqlite3 *db, double limit_us) {
    pthread_mutex_lock(&g_dog.mu);
    g_dog.api = api;
    g_dog.db = db;
    g_dog.fired = false;
    g_dog.deadline = pf_wall_us() + limit_us;
    pthread_mutex_unlock(&g_dog.mu);
}

static bool watchdog_disarm(void) {
    pthread_mutex_lock(&g_dog.mu);
    bool fired = g_dog.fired;
    g_dog.db = NULL;
    pthread_mutex_unlock(&g_dog.mu);
    return fired;
}

/* ---- Measurement -------------------------------------------------------- */

typedef struct {
    const Api *api;
    sqlite3 *db;
    const char *sql, *check_sql;
    const Param *params;
    int nparams;
} Job;

/* One run. Hashing rows would hide small costs, so only the first run does it. */
static bool run_once(const Job *j, Cost *c, bool digest, double *cpu, double *first) {
    const Api *api = j->api;
    sqlite3_stmt *st = NULL;
    if (j->check_sql) pf_must(api, j->db, "BEGIN");
    double t0 = pf_thread_cpu_us();
    int rc = api->prepare(j->db, j->sql, -1, &st, NULL);
    if (rc == SQLITE_OK && st) {
        pf_bind(api, st, j->params, j->nparams);
        if (digest) {
            rc = pf_drain(api, st, &c->digest);
        } else {
            rc = api->step(st);
            *first = pf_thread_cpu_us() - t0;
            while (rc == SQLITE_ROW) rc = api->step(st);
        }
    }
    *cpu = pf_thread_cpu_us() - t0;
    c->rc = rc;
    bool ok = rc == SQLITE_DONE;
    if (!ok) snprintf(c->err, sizeof c->err, "%s", api->errmsg(j->db));
    if (st) {
        c->scan = api->stmt_status(st, SQLITE_STMTSTATUS_FULLSCAN_STEP, 0);
        c->sort = api->stmt_status(st, SQLITE_STMTSTATUS_SORT, 0);
        if (api->is_mvcc) {
            c->stream_peak = api->stmt_status(st, SQLITE_STMTSTATUS_STREAM_PEAK, 0);
            c->engine = api->stmt_status(st, SQLITE_STMTSTATUS_ENGINE, 0);
        }
        api->finalize(st);
    }
    if (j->check_sql) {
        if (ok && digest) {
            sqlite3_stmt *check = NULL;
            if (api->prepare(j->db, j->check_sql, -1, &check, NULL) == SQLITE_OK)
                pf_drain(api, check, &c->digest);
            api->finalize(check);
        }
        pf_must(api, j->db, "ROLLBACK");
    }
    return ok;
}

Cold pf_measure_cold(const char *name, const char *sql, const Param *params, int nparams, double limit_us) {
    Cold c = { .rc = SQLITE_ERROR };
    db_engine *e = pf_db_engine(name, true);
    db_conn *conn = NULL;
    if (e && db_conn_open(e, NULL, &conn) == SQLITE_OK) {
        sqlite3 *db = db_conn_sqlite3(conn);
        sqlite3_stmt *st = NULL;
        watchdog_arm(&g_mvcc, db, limit_us);
        StorageUse before = pf_storage_use(e);
        double t0 = pf_wall_us(), cpu = pf_thread_cpu_us();
        if ((c.rc = sqlite3_prepare_v2(db, sql, -1, &st, NULL)) == SQLITE_OK) {
            pf_bind(&g_mvcc, st, params, nparams);
            c.rc = pf_drain(&g_mvcc, st, &c.digest);
        }
        c.wall_us = pf_wall_us() - t0;
        c.wait_us = fmax(c.wall_us - (pf_thread_cpu_us() - cpu), 0);
        StorageUse after = pf_storage_use(e);
        c.use = before.reads < 0 || after.reads < 0
            ? (StorageUse){ -1, -1, -1 }
            : (StorageUse){ after.reads - before.reads, after.bytes_read - before.bytes_read,
                            after.writes - before.writes };
        sqlite3_finalize(st);
        if (watchdog_disarm()) c.rc = SQLITE_INTERRUPT;
        db_conn_close(conn);
    }
    if (e) db_engine_close(e);
    return c;
}

Cost pf_measure(const Api *api, sqlite3 *db, const char *sql, const Param *params, int nparams,
                const char *check_sql, double limit_us) {
    enum { MAX_REPS = 5 };
    const double enough_us = 4000;
    Job j = { api, db, sql, check_sql, params, nparams };
    Cost c = { .allocs = -1, .alloc_bytes = -1, .peak_bytes = -1, .locks = -1 };
    double cpu, first = 0;
    watchdog_arm(api, db, limit_us);

    /* The first run fills caches and gives the answer. The second counts the
     * heap and locks. The rest are timed with nothing else switched on. */
    bool ok = run_once(&j, &c, true, &cpu, &first);
    c.cpu_us = cpu;
    c.first_row_us = cpu;
    if (ok && cpu < limit_us / 4) {
        int64_t locks = pf_locks_taken();
        pf_heap_begin();
        ok = run_once(&j, &c, false, &cpu, &first);
        HeapUse h = pf_heap_end();
        if (pf_heap_supported()) {
            c.allocs = h.allocs;
            c.alloc_bytes = h.bytes;
            c.peak_bytes = h.peak;
        }
        if (pf_locks_supported()) c.locks = pf_locks_taken() - locks;
        double spent = 0;
        for (int i = 0; ok && i < MAX_REPS && spent < enough_us; i++) {
            ok = run_once(&j, &c, false, &cpu, &first);
            spent += cpu;
            if (ok && cpu < c.cpu_us) {
                c.cpu_us = cpu;
                c.first_row_us = first;
            }
        }
    }
    c.interrupted = watchdog_disarm();
    return c;
}
