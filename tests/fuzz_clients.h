/*
 * fuzz_clients.h: several clients on ONE database, checked against stock
 * SQLite by serial order. Included by fuzz_diff.c, whose generators, loader
 * and comparison it uses.
 *
 * It calls the engine through sqlite3_* only, so it runs wherever fuzz_diff.c
 * runs: on the library, or on a daemon behind an adapter for these calls.
 *
 * What a round does:
 *   1. Creates a random schema with a few rows and opens 2 to 5 connections.
 *   2. One thread interleaves them step by step: transactions with SELECTs, DML
 *      and savepoints, and statements outside of a transaction. The seed fixes
 *      the schedule. Every statement is recorded with its complete result.
 *   3. Runs the transactions one after another on stock SQLite and compares
 *      every recorded result, and all tables at the end.
 *
 * The order for step 3:
 *   - A transaction that wrote and committed stands at its COMMIT. The engine
 *     refuses a COMMIT if something that the transaction read has changed since
 *     its snapshot, so its reads must also be true at that moment.
 *   - Every other transaction stands at its BEGIN, because the engine takes the
 *     snapshot there and not at the first statement as SQLite does
 *     (docs/sqlite/concurrency.md). It is not validated, so its reads need not
 *     be true later. This holds for a transaction that only read, for one whose
 *     writes changed no row, and for one that was rolled back or refused with a
 *     conflict. The last two are run on SQLite too and then rolled back: what
 *     they saw must be right although they left no trace.
 *   - A statement outside of a transaction stands where it ran. A SELECT that is
 *     read in several steps stands at its first step.
 *
 * If this order does not explain the results, the harness looks for another one
 * in which a transaction that ended before another began still comes first. It
 * reports such a run under its own label. That run is serializable, but it still
 * fails, because the engine promises the order above: a stale read that COMMIT
 * let through often shows up in this way.
 *
 * An error SQLITE_BUSY or SQLITE_BUSY_SNAPSHOT is a conflict. As an application
 * would, a client rolls back and sometimes tries the whole transaction again.
 * A COMMIT may also end the transaction when it fails, as some clients do. That
 * is a refusal like any other. If another statement returns such an error and the
 * connection has no transaction any more, the transaction is lost (its daemon was
 * killed, for example). It had no effect and is left out.
 *
 * Every fourth round also runs overlapping commits: the clients send COMMIT and
 * single statements from threads at the same time. Then any order that respects
 * real time is fine, and the harness looks for one that explains all results.
 * Threads make this part differ from run to run. In a cluster a commit may get no
 * answer here. Then it took effect or did not, whatever explains the rest.
 */

#ifndef FUZZ_CLIENTS_H
#define FUZZ_CLIENTS_H

#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>

#define CL_MAX_CLIENTS 5
#define CL_MAX_PLAN 16
#define CL_SEARCH_BUDGET 3000

typedef enum {
    CL_BEGIN,       /* BEGIN, or a SAVEPOINT outside of a transaction */
    CL_COMMIT,      /* COMMIT, or the RELEASE of that savepoint */
    CL_ROLLBACK,
    CL_SAVEPOINT,
    CL_ROLLBACK_TO,
    CL_RELEASE,
    CL_DML,
    CL_QUERY,
    CL_FETCH        /* more rows of an earlier CL_QUERY, which holds the result */
} ClKind;

typedef struct {
    int client;
    int tx;
    ClKind kind;
    char *sql;
    QueryMeta meta;  /* of a CL_QUERY */
    QueryResult res;
    int changes;     /* of a CL_DML that worked */
} ClStep;

typedef enum {
    CL_OPEN,
    CL_COMMITTED,
    CL_ROLLED_BACK,
    CL_REFUSED,      /* conflict at COMMIT, or one after which the client rolled back */
    CL_LOST,         /* conflict at another statement, and the transaction was gone at once */
    CL_UNKNOWN       /* no answer to what would have committed it, until cl_search_order decides */
} ClOutcome;

typedef struct {
    int client;
    bool single;      /* one statement outside of a transaction */
    bool tried_dml;
    bool wrote;
    ClOutcome outcome;
    int first, last;  /* steps */
    int at;           /* the step where it stands in the serial order */
    int64_t from, to; /* when it began and ended: step numbers, or nanoseconds with threads */
} ClTx;

typedef struct {
    ClKind kind;
    char *sql;
    QueryMeta meta;
    int repeat_of;   /* the planned query that this one repeats, or -1 */
    int version;     /* of the own writes that a query sees */
} ClPlanned;

typedef struct {
    sqlite3 *db;
    ClPlanned plan[CL_MAX_PLAN];
    int ran_as[CL_MAX_PLAN];   /* the step of each planned statement */
    int nplan, pos;
    const char *begin_sql, *commit_sql;
    int tx;                    /* index of the open transaction, or -1 */
    bool will_roll_back;
    bool refused;              /* COMMIT failed with a conflict, the transaction is still open */
    int retries_left;
    bool retry;                /* run the same plan again */
    bool savepoint_wrote[3];   /* ClTx.wrote at SAVEPOINT s1 and s2 */
    sqlite3_stmt *cursor;      /* a SELECT that is not read to its end */
    int cursor_step;
} ClClient;

/* How the clients of a round get in each other's way. */
typedef enum {
    CL_HOT,          /* a few rows of one or two tables */
    CL_OWN_TABLES,   /* each client mostly on its own table */
    CL_OWN_KEYS,     /* the same tables, mostly different rows */
    CL_MIXED         /* each transaction picks one of the above */
} ClContention;

typedef struct {
    const Config *cfg;
    SysSqlite *sys;
    DiffStats *stats;
    int round;
    Rng rng;
    Schema sc;
    ClContention contention;
    int hot_keys;
    unsigned hot_tables;       /* bit set */
    int hot_from[MAX_TABLES];  /* the first hot key of each table */
    int new_from[MAX_TABLES];  /* one INSERT at most uses a key from here on, see cl_emit_insert */
    bool overlap;              /* a round of overlapping commits */
    bool interrupted;          /* its setup got no answer */
    char uri[300];
    int open_flags;            /* for sqlite3_open_v2, or 0 for sqlite3_open */
    int nclients;
    ClClient clients[CL_MAX_CLIENTS];
    ClStep *steps;
    int nsteps, cap_steps;
    ClTx *txs;
    int ntxs, cap_txs;
    int last_dml_commit;       /* the last step that may have changed the database */
    bool failed;

    StrBuf setup;              /* the schema and the first rows, as a script */
    sys_sqlite3 *ref;          /* stock SQLite */
    char **done;               /* what changed `ref` since the setup */
    int ndone, cap_done;
    sqlite3 *alone;            /* our engine with one client, which follows `done` */
    int alone_at;
} ClRun;

static struct {
    int rounds, statements, compared;
    int transactions, commits, overlapped, read_only, rollbacks, conflicts, conflicts_midway, lost, unknown;
    int singles, retries, repeats, cursors;
    int bursts, burst_commits, burst_conflicts, burst_reordered;
    int other_order, no_order, gave_up;
} g_clients;

static bool cl_is_conflict(int rc) {
    return (rc & 0xFF) == SQLITE_BUSY;
}

/* Only in a round of overlapping commits, see fuzz_ring.h. */
static bool cl_no_answer(const QueryResult *r) {
    return r->rc != SQLITE_OK && r->errmsg && strcmp(r->errmsg, RING_NO_ANSWER) == 0;
}

/* Whether a statement did not run, or nobody knows. */
static bool cl_has_no_result(const QueryResult *r) {
    return cl_is_conflict(r->rc) || cl_no_answer(r);
}

/* =========================================================================
 * Recorded steps and transactions
 * ========================================================================= */

static int cl_add_step(ClRun *run, int client, int tx, ClKind kind, const char *sql, const QueryMeta *meta) {
    if (run->nsteps == run->cap_steps) {
        run->cap_steps = run->cap_steps ? run->cap_steps * 2 : 256;
        run->steps = (ClStep *)realloc(run->steps, (size_t)run->cap_steps * sizeof(ClStep));
        if (!run->steps) abort();
    }
    ClStep *st = &run->steps[run->nsteps];
    memset(st, 0, sizeof(*st));
    st->client = client;
    st->tx = tx;
    st->kind = kind;
    st->sql = xstrdup_safe(sql);
    if (meta) st->meta = *meta;
    run->txs[tx].last = run->nsteps;
    return run->nsteps++;
}

static int cl_add_tx(ClRun *run, int client, bool single) {
    if (run->ntxs == run->cap_txs) {
        run->cap_txs = run->cap_txs ? run->cap_txs * 2 : 64;
        run->txs = (ClTx *)realloc(run->txs, (size_t)run->cap_txs * sizeof(ClTx));
        if (!run->txs) abort();
    }
    ClTx *tx = &run->txs[run->ntxs];
    memset(tx, 0, sizeof(*tx));
    tx->client = client;
    tx->single = single;
    tx->first = tx->last = run->nsteps;
    return run->ntxs++;
}

/* Notes what a finished statement means for its transaction. */
static void cl_note_result(ClRun *run, int step) {
    const ClStep *st = &run->steps[step];
    ClTx *tx = &run->txs[st->tx];
    g_clients.statements++;
    if (st->kind != CL_DML) return;
    tx->tried_dml = true;
    if (st->res.rc == SQLITE_OK && st->changes > 0) tx->wrote = true;
}

static void cl_end_tx(ClRun *run, int t, ClOutcome outcome) {
    ClTx *tx = &run->txs[t];
    tx->outcome = outcome;
    bool writer = outcome == CL_COMMITTED && tx->wrote;
    tx->at = writer ? tx->last : tx->first;
    tx->from = tx->first;
    tx->to = tx->last;
    if (tx->single) {
        g_clients.singles++;
    } else {
        g_clients.transactions++;
        if (outcome == CL_LOST) g_clients.lost++;
        else if (outcome == CL_REFUSED) g_clients.conflicts++;
        else if (outcome == CL_ROLLED_BACK) g_clients.rollbacks++;
        else if (outcome == CL_UNKNOWN) g_clients.unknown++;
        else if (!writer) g_clients.read_only++;
        else g_clients.commits++;
        if (writer && run->last_dml_commit > tx->first) g_clients.overlapped++;
    }
    if ((outcome == CL_COMMITTED || outcome == CL_UNKNOWN) && tx->tried_dml) run->last_dml_commit = tx->last;
}

static void cl_describe_result(StrBuf *sb, const ClStep *st) {
    const QueryResult *r = &st->res;
    if (cl_is_conflict(r->rc)) {
        sb_printf(sb, "CONFLICT rc=%d (%s)", r->rc, r->errmsg ? r->errmsg : "");
    } else if (r->rc != SQLITE_OK) {
        sb_printf(sb, "error rc=%d (%s)", r->rc, r->errmsg ? r->errmsg : "");
    } else if (st->kind == CL_DML) {
        sb_printf(sb, "ok changes=%d", st->changes);
    } else if (st->kind != CL_QUERY) {
        sb_append(sb, "ok");
    }
    if (r->rc != SQLITE_OK || r->ncols == 0) return;
    sb_printf(sb, "%s%zu row%s", st->kind == CL_DML ? ", " : "", r->nrows, r->nrows == 1 ? "" : "s");
    for (size_t i = 0; i < r->nrows && i < 3; i++) {
        sb_append_ch(sb, ' ');
        format_row(sb, &r->rows[i]);
    }
    if (r->nrows > 3) sb_append(sb, " ...");
}

/* One numbered line for each step, such as `  12 c2 tx7: UPDATE ...  -> ok changes=1`. */
static void cl_describe_schedule(const ClRun *run, StrBuf *sb) {
    sb_append(sb, "schedule (step, client, transaction):\n");
    for (int i = 0; i < run->nsteps; i++) {
        const ClStep *st = &run->steps[i];
        sb_printf(sb, "%4d c%d tx%d: %s  -> ", i, st->client, st->tx, st->sql);
        cl_describe_result(sb, st);
        sb_append_ch(sb, '\n');
    }
}

static void cl_describe_order(const ClRun *run, const int *order, int n, StrBuf *sb) {
    static const char *const how[] = {" open", "", " rolled back", " refused", " lost", " without an answer"};
    for (int i = 0; i < n; i++) {
        const ClTx *tx = &run->txs[order[i]];
        sb_printf(sb, "%s%stx%d (c%d%s, step %d)", i ? ", " : "  ", i && i % 6 == 0 ? "\n  " : "",
                  order[i], tx->client, how[tx->outcome], tx->at);
    }
    sb_append_ch(sb, '\n');
}

/* Reports a failure of `step` with all that is needed to replay it. */
static void cl_report(ClRun *run, const char *label, int step, const char *note, CmpKind kind,
                      const QueryResult *rm, const QueryResult *rs, size_t at) {
    run->failed = true;
    StrBuf ctx;
    sb_init(&ctx);
    if (step >= 0) {
        const ClStep *st = &run->steps[step];
        sb_printf(&ctx, "at step %d, c%d tx%d\n", step, st->client, st->tx);
    }
    if (note) sb_append(&ctx, note);
    sb_printf(&ctx, "replay: --only-clients --seed 0x%016" PRIx64 " --dump-round %d%s\n",
              run->cfg->seed, run->round, run->cfg->object_store ? " --object-store" : "");
    for (int ti = 0; ti < run->sc.ntables; ti++) {
        StrBuf sql;
        sb_init(&sql);
        emit_create_table_sql(&run->sc.tables[ti], &sql);
        sb_printf(&ctx, "%s;\n", sql.data);
        sb_free(&sql);
    }
    for (int ii = 0; ii < run->sc.nindexes; ii++) {
        StrBuf sql;
        sb_init(&sql);
        emit_create_index_sql(&run->sc, &run->sc.indexes[ii], &sql);
        sb_printf(&ctx, "%s;\n", sql.data);
        sb_free(&sql);
    }
    cl_describe_schedule(run, &ctx);
    record_feature_result(run->stats, run->cfg, run->round, FAM_CLIENTS, label,
                          step >= 0 ? run->steps[step].sql : "", ctx.data, rm, rs, kind, at);
    sb_free(&ctx);
}

/* =========================================================================
 * Statements
 * ========================================================================= */

/* The tables in `mask`, with their indexes, as a schema of their own. */
static void cl_schema_view(const Schema *sc, unsigned mask, Schema *view, int from[MAX_TABLES]) {
    memset(view, 0, sizeof(*view));
    int to[MAX_TABLES];
    for (int ti = 0; ti < sc->ntables; ti++) {
        to[ti] = -1;
        if (!(mask & (1u << ti))) continue;
        to[ti] = view->ntables;
        from[view->ntables] = ti;
        view->tables[view->ntables++] = sc->tables[ti];
    }
    for (int ii = 0; ii < sc->nindexes; ii++) {
        if (to[sc->indexes[ii].table_idx] < 0) continue;
        view->indexes[view->nindexes] = sc->indexes[ii];
        view->indexes[view->nindexes++].table_idx = to[sc->indexes[ii].table_idx];
    }
}

static unsigned cl_pick_tables(ClRun *run, int client, ClContention how) {
    if (how == CL_HOT) return run->hot_tables;
    if (how == CL_OWN_TABLES && !rng_prob(&run->rng, 1, 10)) return 1u << (client % run->sc.ntables);
    return (1u << run->sc.ntables) - 1;
}

static TableDef *cl_pick_table(ClRun *run, unsigned mask) {
    for (;;) {
        int ti = (int)rng_u64(&run->rng, (uint64_t)run->sc.ntables);
        if (mask & (1u << ti)) return &run->sc.tables[ti];
    }
}

/* The number of a row that this client may want, which need not exist. */
static int cl_pick_key(ClRun *run, const TableDef *t, int client, ClContention how) {
    if (how == CL_HOT) return run->hot_from[t - run->sc.tables] + rng_int(&run->rng, 0, run->hot_keys - 1);
    if (how == CL_OWN_TABLES) return rng_int(&run->rng, 1, t->next_pk);
    return rng_int(&run->rng, 0, t->next_pk / run->nclients) * run->nclients + client + 1;
}

/* A value for a column. Half of them come from a few values, so that a client
 * often writes what another one looks for. */
static void cl_emit_value(Rng *r, StrBuf *sb, const ColDef *c, bool allow_null) {
    static const char *const texts[] = {"'a'", "'b'", "'ab'"};
    if (rng_prob(r, 1, 2)) {
        emit_edge_literal(r, sb, c->type, allow_null, true);
    } else if (c->type == COL_TEXT) {
        sb_append(sb, texts[rng_u64(r, 3)]);
    } else {
        sb_printf(sb, "%d", rng_int(r, 0, 2));
    }
}

/* Whether `id` alone is no key: then an INSERT could repeat an id, and an ORDER BY
 * id in the queries would leave SQLite a choice. */
static bool cl_id_may_repeat(const TableDef *t) {
    return t->without_rowid && t->npk_cols == 2;
}

/* Inserts row `key`. If it may exist where `id` is no key, the statement looks
 * first. Two clients that do this at once write different keys, so only the
 * validation of what they read keeps the id unique. A new row does not look, so
 * no other INSERT may ever use its id. */
static void cl_emit_insert(ClRun *run, StrBuf *sb, const char *verb, const TableDef *t, int key, bool is_new) {
    Rng *r = &run->rng;
    bool look = !is_new && cl_id_may_repeat(t);
    int new_from = run->new_from[t - run->sc.tables];
    if (look && key >= new_from) key = rng_int(r, 1, new_from - 1);
    StrBuf id;
    sb_init(&id);
    emit_safe_pk_val(r, &id, t, key);
    sb_printf(sb, "%s INTO %s %s%s", verb, t->name, look ? "SELECT " : "VALUES (", id.data);
    for (int ci = 1; ci < t->ncols; ci++) {
        sb_append(sb, ", ");
        cl_emit_value(r, sb, &t->cols[ci], !t->cols[ci].not_null);
    }
    if (look) sb_printf(sb, " WHERE NOT EXISTS (SELECT 1 FROM %s WHERE id = %s", t->name, id.data);
    sb_append_ch(sb, ')');
    sb_free(&id);
}

static void cl_emit_key_pred(ClRun *run, StrBuf *sb, const TableDef *t, int client, ClContention how) {
    sb_append(sb, "id = ");
    emit_safe_pk_val(&run->rng, sb, t, cl_pick_key(run, t, client, how));
}

/* A SELECT that reads few rows, so that validation has something precise to track. */
static void cl_gen_narrow_query(ClRun *run, int client, ClContention how, StrBuf *sb, QueryMeta *meta) {
    Rng *r = &run->rng;
    unsigned mask = cl_pick_tables(run, client, how);
    const TableDef *t = cl_pick_table(run, mask);
    const TableDef *u = cl_pick_table(run, mask);
    int ci = rng_int(r, 1, t->ncols - 1);
    const char *col = t->cols[ci].name;
    meta->family = FAM_CLIENTS;
    meta->ordered = true;
    meta->order_key_cols = 0;
    switch (rng_u64(r, 11)) {
    case 0:
    case 1:
        sb_printf(sb, "SELECT * FROM %s WHERE ", t->name);
        cl_emit_key_pred(run, sb, t, client, how);
        break;
    case 9:
        sb_printf(sb, "SELECT a.id, b.id FROM %s AS a JOIN %s AS b ON b.id = a.id ORDER BY 1, 2", t->name, u->name);
        break;
    case 2:
        sb_printf(sb, "SELECT id, %s FROM %s WHERE id IN (", col, t->name);
        for (int i = 0; i < 3; i++) {
            if (i) sb_append(sb, ", ");
            emit_safe_pk_val(r, sb, t, cl_pick_key(run, t, client, how));
        }
        sb_append(sb, ") ORDER BY id");
        break;
    case 3:
        sb_printf(sb, "SELECT id, %s FROM %s WHERE id BETWEEN ", col, t->name);
        emit_safe_pk_val(r, sb, t, cl_pick_key(run, t, client, how));
        sb_append(sb, " AND ");
        emit_safe_pk_val(r, sb, t, cl_pick_key(run, t, client, how) + rng_int(r, 0, 3));
        sb_append(sb, " ORDER BY id");
        break;
    case 4:
        sb_printf(sb, "SELECT COUNT(*) FROM %s WHERE %s = ", t->name, col);
        cl_emit_value(r, sb, &t->cols[ci], false);
        break;
    case 5:
        sb_printf(sb, "SELECT id FROM %s WHERE %s %s ", t->name, col, rng_prob(r, 1, 2) ? "=" : ">");
        cl_emit_value(r, sb, &t->cols[ci], false);
        sb_printf(sb, " ORDER BY id LIMIT %d", rng_int(r, 1, 2));
        break;
    case 6:
        sb_printf(sb, "SELECT id, %s FROM %s WHERE %s = ", col, t->name, col);
        cl_emit_value(r, sb, &t->cols[ci], false);
        sb_append(sb, " ORDER BY id");
        break;
    case 7:
        sb_printf(sb, "SELECT EXISTS (SELECT 1 FROM %s WHERE ", t->name);
        cl_emit_key_pred(run, sb, t, client, how);
        sb_append_ch(sb, ')');
        break;
    case 8:
        sb_printf(sb, "SELECT id, %s FROM %s ORDER BY id %s LIMIT 1", col, t->name, rng_prob(r, 1, 2) ? "DESC" : "ASC");
        break;
    default:
        sb_printf(sb, "SELECT a.id, b.id, b.c1 FROM %s AS a LEFT JOIN %s AS b ON b.id = a.%s WHERE a.",
                  t->name, u->name, col);
        cl_emit_key_pred(run, sb, t, client, how);
        sb_append(sb, " ORDER BY 1, 2");
        break;
    }
}

/* A write of few rows. Some decide by what other rows hold. */
static void cl_gen_narrow_dml(ClRun *run, int client, ClContention how, StrBuf *sb) {
    Rng *r = &run->rng;
    unsigned mask = cl_pick_tables(run, client, how);
    TableDef *t = cl_pick_table(run, mask);
    const TableDef *u = cl_pick_table(run, mask);
    int ci = rng_int(r, 1, t->ncols - 1);
    const ColDef *c = &t->cols[ci];
    switch (rng_u64(r, 10)) {
    case 0:
    case 1:
        sb_printf(sb, "UPDATE %s SET %s = ", t->name, c->name);
        cl_emit_value(r, sb, c, !c->not_null);
        sb_append(sb, " WHERE ");
        cl_emit_key_pred(run, sb, t, client, how);
        break;
    case 2:
    case 3:
        sb_printf(sb, "UPDATE %s SET c1 = COALESCE(c1, 0) + %d WHERE ", t->name, rng_int(r, 1, 3));
        cl_emit_key_pred(run, sb, t, client, how);
        break;
    case 4:
        sb_printf(sb, "UPDATE %s SET c1 = (SELECT COUNT(*) FROM %s AS b WHERE ", t->name, u->name);
        emit_atom_pred(r, sb, u, "b");
        sb_append(sb, ") WHERE ");
        cl_emit_key_pred(run, sb, t, client, how);
        break;
    case 5:
        sb_printf(sb, "DELETE FROM %s WHERE ", t->name);
        cl_emit_key_pred(run, sb, t, client, how);
        break;
    case 6:
        sb_printf(sb, "DELETE FROM %s WHERE id IN (SELECT b.%s FROM %s AS b WHERE b.",
                  t->name, rng_prob(r, 1, 2) ? "id" : "c1", u->name);
        cl_emit_key_pred(run, sb, u, client, how);
        sb_append_ch(sb, ')');
        break;
    case 7:
        cl_emit_insert(run, sb, "INSERT", t, t->next_pk++, true);
        break;
    default: {
        static const char *const verbs[] = {"INSERT", "INSERT OR IGNORE", "INSERT OR REPLACE"};
        bool upsert = !cl_id_may_repeat(t) && rng_prob(r, 1, 3);
        cl_emit_insert(run, sb, upsert ? "INSERT" : verbs[rng_u64(r, 3)], t, cl_pick_key(run, t, client, how), false);
        if (upsert) sb_printf(sb, " ON CONFLICT(id) DO UPDATE SET %s = excluded.%s", c->name, c->name);
        break;
    }
    }
}

static void cl_gen_query(ClRun *run, int client, ClContention how, StrBuf *sb, QueryMeta *meta) {
    Rng *r = &run->rng;
    sb_reset(sb);
    if (!rng_prob(r, how == CL_OWN_KEYS ? 1 : 2, 6)) {
        cl_gen_narrow_query(run, client, how, sb, meta);
        return;
    }
    Schema view;
    int from[MAX_TABLES];
    cl_schema_view(&run->sc, cl_pick_tables(run, client, how), &view, from);
    switch (rng_u64(r, 10)) {
    case 0:  gen_query_bare_extreme(r, &view, sb, meta); break;
    case 1:  gen_query_indexed_residual(r, &view, sb, meta); break;
    case 2:  gen_query_row_rules(r, &view, sb, meta); break;
    default: gen_diff_query(r, &view, INT_MAX, sb, meta); break;
    }
}

static void cl_gen_dml(ClRun *run, int client, ClContention how, StrBuf *sb) {
    Rng *r = &run->rng;
    sb_reset(sb);
    if (!rng_prob(r, how == CL_OWN_KEYS ? 1 : 3, 12)) {
        cl_gen_narrow_dml(run, client, how, sb);
    } else {
        Schema view;
        int from[MAX_TABLES];
        cl_schema_view(&run->sc, cl_pick_tables(run, client, how), &view, from);
        gen_dml_stmt(r, &view, sb);
        for (int ti = 0; ti < view.ntables; ti++) run->sc.tables[from[ti]].next_pk = view.tables[ti].next_pk;
    }
    if (rng_prob(r, 1, 6)) sb_append(sb, " RETURNING id, c1");
}

static ClContention cl_pick_contention(ClRun *run) {
    return run->contention == CL_MIXED ? (ClContention)rng_u64(&run->rng, 3) : run->contention;
}

static void cl_clear_plan(ClClient *c) {
    for (int i = 0; i < c->nplan; i++) free(c->plan[i].sql);
    c->nplan = 0;
}

static ClPlanned *cl_plan_add(ClClient *c, ClKind kind, const char *sql) {
    ClPlanned *p = &c->plan[c->nplan++];
    memset(p, 0, sizeof(*p));
    p->kind = kind;
    p->sql = xstrdup_safe(sql);
    p->repeat_of = -1;
    return p;
}

/* Plans the next transaction of a client, all but its BEGIN and its end. */
static void cl_plan_tx(ClRun *run, int client) {
    Rng *r = &run->rng;
    ClClient *c = &run->clients[client];
    cl_clear_plan(c);
    ClContention how = cl_pick_contention(run);
    bool read_only = rng_prob(r, 1, 5);
    int want = rng_int(r, 1, 6);
    int depth = 0, ndml = 0;
    int version = 0, next_version = 1, saved_version[3] = {0, 0, 0};
    StrBuf sql;
    sb_init(&sql);
    for (int i = 0; i < want || (!read_only && ndml == 0); i++) {
        int roll = (int)rng_u64(r, 100);
        if (i >= want) roll = 99;
        int again = -1;
        for (int k = 0; k < c->nplan; k++) {
            if (c->plan[k].kind == CL_QUERY && c->plan[k].version == version) again = k;
        }
        sb_reset(&sql);
        if (roll < 12 && !read_only && depth < 2) {
            depth++;
            saved_version[depth] = version;
            sb_printf(&sql, "SAVEPOINT s%d", depth);
            cl_plan_add(c, CL_SAVEPOINT, sql.data);
        } else if (roll < 28 && depth > 0) {
            bool undo = rng_prob(r, 2, 3);
            sb_printf(&sql, "%s s%d", undo ? "ROLLBACK TO" : "RELEASE", depth);
            cl_plan_add(c, undo ? CL_ROLLBACK_TO : CL_RELEASE, sql.data);
            if (undo) version = saved_version[depth];
            else depth--;
        } else if (roll < 42 && again >= 0) {
            ClPlanned *p = cl_plan_add(c, CL_QUERY, c->plan[again].sql);
            p->meta = c->plan[again].meta;
            p->version = version;
            p->repeat_of = again;
        } else if (roll < 62 || read_only) {
            QueryMeta meta;
            cl_gen_query(run, client, how, &sql, &meta);
            ClPlanned *p = cl_plan_add(c, CL_QUERY, sql.data);
            p->meta = meta;
            p->version = version;
        } else {
            cl_gen_dml(run, client, how, &sql);
            cl_plan_add(c, CL_DML, sql.data);
            version = next_version++;
            ndml++;
        }
    }
    sb_free(&sql);

    static const char *const begins[] = {"BEGIN", "BEGIN", "BEGIN DEFERRED", "BEGIN IMMEDIATE", "BEGIN EXCLUSIVE"};
    c->begin_sql = begins[rng_u64(r, 5)];
    c->commit_sql = rng_prob(r, 1, 6) ? "END" : "COMMIT";
    if (rng_prob(r, 1, 8)) {
        c->begin_sql = "SAVEPOINT outermost";
        c->commit_sql = "RELEASE outermost";
    }
    c->will_roll_back = rng_prob(r, 1, 8);
    c->retries_left = rng_int(r, 0, 2);
}

/* =========================================================================
 * Clients
 * ========================================================================= */

static sqlite3 *cl_open(ClRun *run) {
    sqlite3 *db = NULL;
    int rc = run->open_flags ? sqlite3_open_v2(run->uri, &db, run->open_flags, NULL) : sqlite3_open(run->uri, &db);
    if (rc != SQLITE_OK || !db) {
        fprintf(stderr, "could not open %s in round %d: rc=%d\n", run->uri, run->round, rc);
        abort();
    }
    return db;
}

static void cl_set_ctx(ClRun *run, int client, const char *sql) {
    ctx_set("clients", run->cfg->seed, run->round, run->nsteps, client, sql, (int)strlen(sql));
}

static int cl_run_step(ClRun *run, int client, int tx, ClKind kind, const char *sql, const QueryMeta *meta) {
    ClClient *c = &run->clients[client];
    cl_set_ctx(run, client, sql);
    int step = cl_add_step(run, client, tx, kind, sql, meta);
    run_mvcc_query(c->db, sql, &run->steps[step].res);
    if (kind == CL_DML) run->steps[step].changes = sqlite3_changes(c->db);
    cl_note_result(run, step);
    return step;
}

/* The connection must agree on whether it is in a transaction. */
static void cl_check_open(ClRun *run, int client, int step) {
    bool open = sqlite3_get_autocommit(run->clients[client].db) == 0;
    if (open == (run->clients[client].tx >= 0)) return;
    cl_report(run, "transaction state", step,
              open ? "a transaction is still open\n" : "the transaction is gone\n", CMP_VALUE_MISMATCH, NULL, NULL, 0);
}

static void cl_client_done(ClRun *run, int client, ClOutcome outcome) {
    ClClient *c = &run->clients[client];
    cl_end_tx(run, c->tx, outcome);
    c->tx = -1;
    c->refused = false;
    c->retry = (outcome == CL_REFUSED || outcome == CL_LOST) && c->retries_left > 0;
    if (c->retry) c->retries_left--;
}

/* Handles a conflict at any statement of an open transaction. */
static void cl_on_conflict(ClRun *run, int client, int step) {
    ClClient *c = &run->clients[client];
    const ClTx *tx = &run->txs[c->tx];
    if (sqlite3_get_autocommit(c->db) != 0) {
        cl_client_done(run, client, run->steps[step].kind == CL_COMMIT ? CL_REFUSED : CL_LOST);
        return;
    }
    c->refused = true;
    if (run->steps[step].kind != CL_COMMIT) g_clients.conflicts_midway++;
    if (run->last_dml_commit < tx->first) {
        cl_report(run, "conflict with nobody", step, "no other client committed a write since BEGIN\n",
                  CMP_VALUE_MISMATCH, NULL, NULL, 0);
    }
}

static void cl_roll_back(ClRun *run, int client, ClOutcome outcome) {
    int step = cl_run_step(run, client, run->clients[client].tx, CL_ROLLBACK, "ROLLBACK", NULL);
    int rc = run->steps[step].res.rc;
    bool gone = sqlite3_get_autocommit(run->clients[client].db) != 0;
    cl_client_done(run, client, outcome);
    if (rc != SQLITE_OK && !(cl_has_no_result(&run->steps[step].res) && gone)) {
        cl_report(run, "ROLLBACK failed", step, NULL, CMP_MVCC_ERR_SYS_OK, NULL, NULL, 0);
    }
    cl_check_open(run, client, step);
}

static void cl_commit(ClRun *run, int client) {
    ClClient *c = &run->clients[client];
    int step = cl_run_step(run, client, c->tx, CL_COMMIT, c->commit_sql, NULL);
    int rc = run->steps[step].res.rc;
    if (cl_is_conflict(rc)) {
        cl_on_conflict(run, client, step);
    } else if (rc == SQLITE_OK) {
        cl_client_done(run, client, CL_COMMITTED);
        cl_check_open(run, client, step);
    } else {
        cl_report(run, "COMMIT failed, but not with a conflict", step, NULL, CMP_MVCC_ERR_SYS_OK, NULL, NULL, 0);
        cl_roll_back(run, client, CL_ROLLED_BACK);
    }
}

static void cl_begin(ClRun *run, int client) {
    ClClient *c = &run->clients[client];
    if (c->retry) g_clients.retries++;
    c->retry = false;
    c->refused = false;
    c->pos = 0;
    c->tx = cl_add_tx(run, client, false);
    int step = cl_run_step(run, client, c->tx, CL_BEGIN, c->begin_sql, NULL);
    int rc = run->steps[step].res.rc;
    if (rc != SQLITE_OK) {
        cl_client_done(run, client, CL_LOST);
        if (!cl_is_conflict(rc)) cl_report(run, "BEGIN failed", step, NULL, CMP_MVCC_ERR_SYS_OK, NULL, NULL, 0);
    }
    cl_check_open(run, client, step);
}

/* A copy with its own array of rows, since compare_results may sort it. */
static QueryResult cl_borrow_result(const QueryResult *r) {
    QueryResult copy = *r;
    copy.rows = NULL;
    if (r->nrows > 0) {
        copy.rows = (Row *)malloc(r->nrows * sizeof(Row));
        if (!copy.rows) abort();
        memcpy(copy.rows, r->rows, r->nrows * sizeof(Row));
    }
    return copy;
}

static void cl_check_repeat(ClRun *run, int first, int again) {
    const ClStep *a = &run->steps[first], *b = &run->steps[again];
    if (cl_has_no_result(&a->res) || cl_has_no_result(&b->res)) return;
    QueryResult x = cl_borrow_result(&a->res), y = cl_borrow_result(&b->res);
    size_t at = 0;
    CmpKind kind = compare_results(&y, &x, a->meta.ordered, a->meta.order_key_cols, &at);
    g_clients.repeats++;
    if (kind != CMP_MATCH) {
        StrBuf note;
        sb_init(&note);
        sb_printf(&note, "it repeats step %d of the same transaction, whose result is shown as SYS\n", first);
        cl_report(run, "a repeated read changed", again, note.data, kind, &y, &x, at);
        sb_free(&note);
    }
    free(x.rows);
    free(y.rows);
}

/* What a client does after a statement inside of its transaction. */
static void cl_after_statement(ClRun *run, int client, int step) {
    ClClient *c = &run->clients[client];
    const ClStep *st = &run->steps[step];
    if (cl_has_no_result(&st->res)) {
        cl_on_conflict(run, client, step);
        return;
    }
    if (st->res.rc != SQLITE_OK && st->kind != CL_DML && st->kind != CL_QUERY) {
        cl_report(run, "a savepoint statement failed", step, NULL, CMP_MVCC_ERR_SYS_OK, NULL, NULL, 0);
    }
    /* A failed write leaves the transaction open. Some applications go on. */
    if (st->res.rc != SQLITE_OK && rng_prob(&run->rng, 1, 4)) {
        c->will_roll_back = true;
        c->pos = c->nplan;
    }
    cl_check_open(run, client, step);
}

/* Ends a transaction of a single statement. */
static void cl_after_single(ClRun *run, int client, int step) {
    cl_end_tx(run, run->steps[step].tx, cl_is_conflict(run->steps[step].res.rc) ? CL_LOST : CL_COMMITTED);
    cl_check_open(run, client, step);
}

/* Reads some more rows of an open SELECT. Returns whether it is done. */
static bool cl_pull(ClRun *run, int client, int max_rows) {
    ClClient *c = &run->clients[client];
    ClStep *st = &run->steps[c->cursor_step];
    QueryResult part;
    if (st->res.nrows + (size_t)max_rows > MAX_DIFF_ROWS) max_rows = (int)(MAX_DIFF_ROWS - st->res.nrows);
    bool full = max_rows == 0;
    if (full) max_rows = 1;
    step_mvcc_n(c->db, c->cursor, max_rows, &part);
    bool done = part.rc != SQLITE_OK || part.nrows < (size_t)max_rows;
    if (full && !done) {
        st->res.truncated = true;
        done = true;
    } else {
        for (size_t i = 0; i < part.nrows; i++) {
            Row *row = qr_push_row(&st->res, 0);
            *row = part.rows[i];
        }
        part.nrows = 0;
    }
    st->res.ncols = part.ncols;
    st->res.rc = part.rc;
    st->res.is_constraint = part.is_constraint;
    st->res.errmsg = part.errmsg;
    part.errmsg = NULL;
    qr_free(&part);
    if (done) {
        sqlite3_finalize(c->cursor);
        c->cursor = NULL;
        cl_note_result(run, c->cursor_step);
    }
    return done;
}

/* Starts a SELECT. Often reads only its first rows, so that other clients commit
 * before the rest. Returns whether it is done. */
static bool cl_start_query(ClRun *run, int client, int tx, const char *sql, const QueryMeta *meta, int *step) {
    ClClient *c = &run->clients[client];
    if (!rng_prob(&run->rng, 1, 4)) {
        *step = cl_run_step(run, client, tx, CL_QUERY, sql, meta);
        return true;
    }
    cl_set_ctx(run, client, sql);
    if (sqlite3_prepare_v2(c->db, sql, -1, &c->cursor, NULL) != SQLITE_OK || !c->cursor) {
        sqlite3_finalize(c->cursor);
        c->cursor = NULL;
        *step = cl_run_step(run, client, tx, CL_QUERY, sql, meta); /* for the error */
        return true;
    }
    *step = c->cursor_step = cl_add_step(run, client, tx, CL_QUERY, sql, meta);
    g_clients.cursors++;
    return cl_pull(run, client, rng_int(&run->rng, 1, 3));
}

static void cl_query_done(ClRun *run, int client, int step) {
    ClClient *c = &run->clients[client];
    if (c->tx < 0) {
        cl_after_single(run, client, step);
        return;
    }
    if (c->pos > 0 && c->pos <= c->nplan && c->ran_as[c->pos - 1] == step && c->plan[c->pos - 1].repeat_of >= 0) {
        cl_check_repeat(run, c->ran_as[c->plan[c->pos - 1].repeat_of], step);
    }
    cl_after_statement(run, client, step);
}

static void cl_fetch(ClRun *run, int client) {
    ClClient *c = &run->clients[client];
    int first = c->cursor_step, tx = run->steps[first].tx;
    char sql[64];
    snprintf(sql, sizeof(sql), "(more rows of step %d)", first);
    int step = cl_add_step(run, client, tx, CL_FETCH, sql, NULL);
    if (cl_pull(run, client, rng_prob(&run->rng, 1, 3) ? 2 : MAX_DIFF_ROWS)) {
        run->steps[step].res.rc = run->steps[first].res.rc;
        cl_query_done(run, client, first);
    }
}

/* One statement outside of a transaction. */
static void cl_single(ClRun *run, int client) {
    ClContention how = cl_pick_contention(run);
    int tx = cl_add_tx(run, client, true), step;
    StrBuf sql;
    sb_init(&sql);
    if (rng_prob(&run->rng, 1, 2)) {
        cl_gen_dml(run, client, how, &sql);
        step = cl_run_step(run, client, tx, CL_DML, sql.data, NULL);
        cl_after_single(run, client, step);
    } else {
        QueryMeta meta;
        cl_gen_query(run, client, how, &sql, &meta);
        if (cl_start_query(run, client, tx, sql.data, &meta, &step)) cl_query_done(run, client, step);
    }
    sb_free(&sql);
}

/* The next planned statement. */
static void cl_next_statement(ClRun *run, int client) {
    ClClient *c = &run->clients[client];
    const ClPlanned *p = &c->plan[c->pos];
    ClTx *tx = &run->txs[c->tx];
    int step;
    if (p->kind == CL_QUERY) {
        bool done = cl_start_query(run, client, c->tx, p->sql, &p->meta, &step);
        c->ran_as[c->pos++] = step;
        if (done) cl_query_done(run, client, step);
        return;
    }
    step = cl_run_step(run, client, c->tx, p->kind, p->sql, NULL);
    c->ran_as[c->pos++] = step;
    if (run->steps[step].res.rc == SQLITE_OK) {
        int sp = p->sql[strlen(p->sql) - 1] - '0';
        if (p->kind == CL_SAVEPOINT) c->savepoint_wrote[sp] = tx->wrote;
        if (p->kind == CL_ROLLBACK_TO) tx->wrote = c->savepoint_wrote[sp];
    }
    cl_after_statement(run, client, step);
}

/* After a conflict at COMMIT the transaction is still open, and only ROLLBACK
 * makes sense. Whatever else a client tries must not break anything. */
static void cl_after_refusal(ClRun *run, int client) {
    ClClient *c = &run->clients[client];
    int what = (int)rng_u64(&run->rng, 8);
    if (what == 0) {
        cl_commit(run, client);
    } else if (what == 1) {
        StrBuf sql;
        QueryMeta meta;
        sb_init(&sql);
        cl_gen_query(run, client, cl_pick_contention(run), &sql, &meta);
        int step = cl_run_step(run, client, c->tx, CL_QUERY, sql.data, &meta);
        if (cl_is_conflict(run->steps[step].res.rc)) cl_on_conflict(run, client, step);
        sb_free(&sql);
    } else {
        cl_roll_back(run, client, CL_REFUSED);
    }
}

/* Lets one client take one step. `finish` starts nothing new. */
static void cl_advance(ClRun *run, int client, bool finish) {
    ClClient *c = &run->clients[client];
    if (c->cursor) {
        cl_fetch(run, client);
    } else if (c->tx < 0) {
        if (finish) return;
        if (!c->retry && rng_prob(&run->rng, 1, 4)) {
            cl_single(run, client);
        } else {
            if (!c->retry) cl_plan_tx(run, client);
            cl_begin(run, client);
        }
    } else if (c->refused) {
        cl_after_refusal(run, client);
    } else if (c->pos < c->nplan) {
        cl_next_statement(run, client);
    } else if (c->will_roll_back) {
        cl_roll_back(run, client, CL_ROLLED_BACK);
    } else {
        cl_commit(run, client);
    }
}

static bool cl_busy(const ClClient *c) {
    return c->tx >= 0 || c->cursor;
}

/* =========================================================================
 * Serial replay on stock SQLite
 * ========================================================================= */

static void cl_exec_reference(ClRun *run, const char *sql) {
    if (run->sys->exec(run->ref, sql, NULL, NULL, NULL) != SQLITE_OK) {
        fprintf(stderr, "the reference failed on `%s`: %s\n", sql, run->sys->errmsg(run->ref));
        abort();
    }
}

static void cl_note_done(ClRun *run, const char *sql) {
    if (run->ndone == run->cap_done) {
        run->cap_done = run->cap_done ? run->cap_done * 2 : 256;
        run->done = (char **)realloc(run->done, (size_t)run->cap_done * sizeof(char *));
        if (!run->done) abort();
    }
    run->done[run->ndone++] = xstrdup_safe(sql);
}

static void cl_control_reference(ClRun *run, const char *sql) {
    cl_exec_reference(run, sql);
    cl_note_done(run, sql);
}

static void cl_close_replay(ClRun *run) {
    if (run->ref) run->sys->close(run->ref);
    if (run->alone) sqlite3_close(run->alone);
    run->ref = NULL;
    run->alone = NULL;
    run->alone_at = 0;
    for (int i = 0; i < run->ndone; i++) free(run->done[i]);
    run->ndone = 0;
}

static void cl_open_reference(ClRun *run) {
    if (run->sys->open(":memory:", &run->ref) != SQLITE_OK || !run->ref) {
        fprintf(stderr, "SYS sqlite3_open failed on round %d\n", run->round);
        abort();
    }
}

/* Takes the reference back to the state before the first step. */
static void cl_restart_replay(ClRun *run) {
    cl_close_replay(run);
    cl_open_reference(run);
    cl_exec_reference(run, run->setup.data);
}

/* Our engine with a single client, in the state of the reference after its first
 * `upto` changes. The reasons that excuse a difference ask both engines again,
 * and the clients' own database has long moved on when they do. */
static sqlite3 *cl_engine_alone(ClRun *run, int upto) {
    if (!run->alone) {
        if (sqlite3_open(":memory:", &run->alone) != SQLITE_OK || !run->alone ||
            sqlite3_exec(run->alone, run->setup.data, NULL, NULL, NULL) != SQLITE_OK) {
            fprintf(stderr, "could not set up the engine with one client in round %d\n", run->round);
            abort();
        }
    }
    while (run->alone_at < upto) sqlite3_exec(run->alone, run->done[run->alone_at++], NULL, NULL, NULL);
    return run->alone;
}

typedef struct {
    int step;
    const char *label;   /* NULL if all is well */
    CmpKind kind;
    size_t at;
    QueryResult rm, rs;  /* rm borrows its cells from the recorded step */
} ClDiff;

static void cl_free_diff(ClDiff *d) {
    if (d->label) {
        free(d->rm.rows);
        qr_free(&d->rs);
    }
    memset(d, 0, sizeof(*d));
}

/* Compares a write, by the rules of exec_dml_both. */
static const char *cl_compare_dml(QueryResult *rm, int changes_m, QueryResult *rs, int changes_s,
                                  CmpKind *kind, size_t *at) {
    *kind = compare_results(rm, rs, false, 0, at);
    if ((rm->rc == SQLITE_OK) != (rs->rc == SQLITE_OK)) return "a write failed on one side";
    if (*kind != CMP_MATCH) return "RETURNING";
    *kind = CMP_VALUE_MISMATCH;
    if (rm->rc != SQLITE_OK) return rm->is_constraint == rs->is_constraint ? NULL : "class of error";
    return changes_m == changes_s ? NULL : "changes()";
}

/* Runs a recorded step on the reference and compares the results. Returns
 * whether they agree. If not and `diff` is given, says there what differs. */
static bool cl_replay_step(ClRun *run, int step, ClDiff *diff) {
    const ClStep *st = &run->steps[step];
    if (cl_is_conflict(st->res.rc)) return true; /* it had no effect and no result */
    if (cl_no_answer(&st->res)) {
        if (st->kind == CL_DML) {
            run->sys->exec(run->ref, st->sql, NULL, NULL, NULL);
            cl_note_done(run, st->sql);
        }
        return true;
    }
    if (st->kind == CL_SAVEPOINT || st->kind == CL_ROLLBACK_TO || st->kind == CL_RELEASE) {
        cl_control_reference(run, st->sql);
        return true;
    }
    if (st->kind != CL_DML && st->kind != CL_QUERY) return true;

    QueryResult rm = cl_borrow_result(&st->res), rs;
    size_t at = 0;
    CmpKind kind;
    const char *label = NULL;
    run_sys_query(run->sys, run->ref, st->sql, &rs);
    if (st->kind == CL_DML) {
        int changes = run->sys->changes(run->ref);
        cl_note_done(run, st->sql);
        label = cl_compare_dml(&rm, st->changes, &rs, changes, &kind, &at);
    } else {
        kind = compare_results(&rm, &rs, st->meta.ordered, st->meta.order_key_cols, &at);
        if (kind != CMP_MATCH) {
            /* compare_query looks for an excuse, and counts it only if we ask for the details. */
            DiffStats scratch;
            Config quiet = *run->cfg;
            quiet.max_print = 0;
            memset(&scratch, 0, sizeof(scratch));
            kind = compare_query(cl_engine_alone(run, run->ndone), run->sys, run->ref, &run->sc, st->sql, &st->meta,
                                 diff ? run->stats : &scratch, diff ? run->cfg : &quiet, run->round, &rm, &rs, &at);
        }
        if (kind != CMP_MATCH) label = "a query";
    }
    if (label && diff) {
        cl_free_diff(diff);
        *diff = (ClDiff){step, label, kind, at, rm, rs};
        return false;
    }
    free(rm.rows);
    qr_free(&rs);
    return !label;
}

/* Runs a transaction on the reference. A savepoint stands in for BEGIN, which
 * SQLite does not nest and the search below needs nested. */
static bool cl_replay_tx(ClRun *run, int t, ClDiff *diff) {
    const ClTx *tx = &run->txs[t];
    bool ok = true;
    if (!tx->single) cl_control_reference(run, "SAVEPOINT client");
    for (int s = tx->first; ok && s <= tx->last; s++) {
        if (run->steps[s].tx == t) ok = cl_replay_step(run, s, diff);
    }
    if (!tx->single && ok) {
        if (tx->outcome != CL_COMMITTED) cl_control_reference(run, "ROLLBACK TO client");
        cl_control_reference(run, "RELEASE client");
    }
    return ok;
}

/* The transactions to replay, in the order that the engine promises. */
static int *cl_serial_order(const ClRun *run, int *n) {
    int *order = (int *)malloc((size_t)(run->ntxs + 1) * sizeof(int));
    if (!order) abort();
    *n = 0;
    for (int s = 0; s < run->nsteps; s++) {
        int t = run->steps[s].tx;
        if (run->txs[t].at == s && run->txs[t].outcome != CL_LOST) order[(*n)++] = t;
    }
    return order;
}

typedef struct {
    ClRun *run;
    const int *txs;   /* the first choice comes first */
    int n;
    bool *placed;
    int *order;       /* the order found */
    int budget;       /* transactions that may still be replayed */
    bool done;
} ClSearch;

static bool cl_try_place(ClSearch *s, int depth, int i);

/* Looks for an order that explains all results and in which a transaction that
 * ended before another began comes first. On success the reference holds the
 * final state, inside one savepoint `level` for each transaction. */
static bool cl_search_order(ClSearch *s, int depth) {
    ClRun *run = s->run;
    if (depth == s->n) return true;
    for (int i = 0; i < s->n; i++) {
        ClTx *tx = &run->txs[s->txs[i]];
        bool may = !s->placed[i];
        for (int j = 0; may && j < s->n; j++) {
            if (!s->placed[j] && j != i && run->txs[s->txs[j]].to < tx->from) may = false;
        }
        if (!may) continue;
        bool unknown = tx->outcome == CL_UNKNOWN;
        if (unknown) tx->outcome = CL_COMMITTED;
        bool fits = cl_try_place(s, depth, i);
        if (s->done) return true;
        if (unknown) {
            tx->outcome = CL_REFUSED;
            cl_try_place(s, depth, i);
            if (s->done) return true;
            tx->outcome = CL_UNKNOWN;
        }
        if (s->budget <= 0) return false;
        /* Without an effect, no other place can serve the rest better than this one. */
        if (fits && !unknown && !(tx->outcome == CL_COMMITTED && tx->wrote)) return false;
    }
    return false;
}

/* Puts transaction `i` at `depth` and looks for a place for the rest. Returns
 * whether its own results fit there. */
static bool cl_try_place(ClSearch *s, int depth, int i) {
    ClRun *run = s->run;
    const ClTx *tx = &run->txs[s->txs[i]];
    if (s->budget-- <= 0) return false;
    cl_control_reference(run, "SAVEPOINT level");
    /* A single statement that took no effect has nothing to replay. */
    bool fits = (tx->single && tx->outcome == CL_REFUSED) || cl_replay_tx(run, s->txs[i], NULL);
    if (fits) {
        s->placed[i] = true;
        s->order[depth] = s->txs[i];
        s->done = cl_search_order(s, depth + 1);
        if (s->done) return true;
        s->placed[i] = false;
    }
    cl_control_reference(run, "ROLLBACK TO level");
    cl_control_reference(run, "RELEASE level");
    return fits;
}

/* `order` gets the order found. `gave_up` tells a failed search from an unfinished one. */
static bool cl_find_order(ClRun *run, const int *txs, int n, int *order, bool *gave_up) {
    ClSearch s = {run, txs, n, (bool *)calloc((size_t)n + 1, sizeof(bool)), order, CL_SEARCH_BUDGET, false};
    if (!s.placed) abort();
    bool found = cl_search_order(&s, 0);
    if (found) {
        for (int i = 0; i < n; i++) cl_control_reference(run, "RELEASE level");
    }
    *gave_up = !found && s.budget <= 0;
    free(s.placed);
    return found;
}

/* Whether our engine answers like SQLite when one client runs the same. */
static bool cl_alone_agrees(ClRun *run, ClDiff *d) {
    const ClStep *st = &run->steps[d->step];
    bool dml = st->kind == CL_DML;
    sqlite3 *alone = cl_engine_alone(run, run->ndone - (dml ? 1 : 0));
    QueryResult rm, rs = cl_borrow_result(&d->rs);
    size_t at = 0;
    CmpKind kind;
    run_mvcc_query(alone, st->sql, &rm);
    if (dml) run->alone_at++;
    bool same = dml ? cl_compare_dml(&rm, sqlite3_changes(alone), &rs, run->sys->changes(run->ref), &kind, &at) == NULL
                    : compare_results(&rm, &rs, st->meta.ordered, st->meta.order_key_cols, &at) == CMP_MATCH;
    qr_free(&rm);
    free(rs.rows);
    return same;
}

/* Explains as much as it can about a round whose serial order does not hold. */
static void cl_explain(ClRun *run, const int *order, int n, int bad, ClDiff *d) {
    int t = order[bad];
    const ClTx *tx = &run->txs[t];
    StrBuf note;
    sb_init(&note);
    sb_append(&note, cl_alone_agrees(run, d)
                         ? "our engine with one client gives SQLite's answer here\n"
                         : "our engine with one client does not give SQLite's answer either: not about concurrency\n");
    if (tx->at != tx->first) {
        cl_restart_replay(run);
        for (int i = 0; i < bad && run->txs[order[i]].at < tx->first; i++) cl_replay_tx(run, order[i], NULL);
        sb_append(&note, cl_replay_tx(run, t, NULL)
                             ? "its results are right for its snapshot, so COMMIT should have refused it\n"
                             : "its results are not even right for its snapshot\n");
    }
    int *other = (int *)malloc((size_t)(n + 1) * sizeof(int));
    if (!other) abort();
    bool gave_up = false;
    cl_restart_replay(run);
    bool found = cl_find_order(run, order, n, other, &gave_up);
    if (found) {
        g_clients.other_order++;
        sb_append(&note, "serializable all the same, in this order:\n");
        cl_describe_order(run, other, n, &note);
    } else if (gave_up) {
        g_clients.gave_up++;
        sb_append(&note, "gave up the search for another serial order\n");
    } else {
        g_clients.no_order++;
        sb_append(&note, "NOT SERIALIZABLE: no serial order that respects real time explains the results\n");
    }
    sb_append(&note, "serial order that should hold:\n");
    cl_describe_order(run, order, n, &note);
    StrBuf label;
    sb_init(&label);
    sb_printf(&label, "%s: %s", found ? "serializable, but not in commit order" : "not in commit order", d->label);
    cl_report(run, label.data, d->step, note.data, d->kind, &d->rm, &d->rs, d->at);
    sb_free(&label);
    sb_free(&note);
    free(other);
}

static void cl_count_compared(ClRun *run, int from_step) {
    for (int s = from_step; s < run->nsteps; s++) {
        const ClStep *st = &run->steps[s];
        if ((st->kind != CL_DML && st->kind != CL_QUERY) || cl_has_no_result(&st->res) ||
            run->txs[st->tx].outcome == CL_LOST) continue;
        g_clients.compared++;
        record_feature_result(run->stats, run->cfg, run->round, FAM_CLIENTS, NULL, NULL, NULL, NULL, NULL, CMP_MATCH, 0);
    }
}

/* Opens the database anew and compares all tables, and some queries that may
 * use an index. */
static void cl_check_final_state(ClRun *run) {
    sqlite3 *db = cl_open(run);
    bool same = verify_table_states_match(db, run->sys, run->ref, &run->sc, run->round, run->stats, run->cfg);
    if (!same) cl_report(run, "tables at the end", -1, NULL, CMP_VALUE_MISMATCH, NULL, NULL, 0);
    StrBuf sql;
    sb_init(&sql);
    for (int q = 0; same && q < 8; q++) {
        QueryMeta meta;
        if (q == 0) {
            meta = (QueryMeta){FAM_CLIENTS, true, 0};
            sb_append(&sql, "PRAGMA integrity_check");
        } else {
            gen_diff_query(&run->rng, &run->sc, q, &sql, &meta);
        }
        cl_set_ctx(run, 0, sql.data);
        QueryResult rm, rs;
        size_t at = 0;
        run_mvcc_query(db, sql.data, &rm);
        for (int tries = 0; cl_no_answer(&rm) && tries < 20; tries++) { /* a WITH, which is not sent again by itself */
            qr_free(&rm);
            run_mvcc_query(db, sql.data, &rm);
        }
        run_sys_query(run->sys, run->ref, sql.data, &rs);
        CmpKind kind = compare_query(db, run->sys, run->ref, &run->sc, sql.data, &meta, run->stats, run->cfg,
                                     run->round, &rm, &rs, &at);
        if (kind == CMP_MATCH) {
            record_feature_result(run->stats, run->cfg, run->round, FAM_CLIENTS, NULL, NULL, NULL, NULL, NULL, kind, 0);
        } else {
            StrBuf note;
            sb_init(&note);
            sb_printf(&note, "all clients are gone and the tables are right, but not the answer to\n%s\n", sql.data);
            cl_report(run, "a query at the end", -1, note.data, kind, &rm, &rs, at);
            sb_free(&note);
        }
        qr_free(&rm);
        qr_free(&rs);
    }
    sb_free(&sql);
    sqlite3_close(db);
}

/* =========================================================================
 * Overlapping commits
 * ========================================================================= */

#define CL_MAX_BURST 4

typedef struct {
    sqlite3 *db;
    atomic_int *ready;
    atomic_bool *go;
    int n;
    ClStep step[CL_MAX_BURST];             /* what to run; the first may end a transaction */
    int64_t from[CL_MAX_BURST], to[CL_MAX_BURST];
} ClThread;

static int64_t cl_now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
}

static void *cl_thread_main(void *arg) {
    ClThread *th = (ClThread *)arg;
    atomic_fetch_add(th->ready, 1);
    while (!atomic_load(th->go)) sched_yield();
    for (int i = 0; i < th->n; i++) {
        ClStep *st = &th->step[i];
        th->from[i] = cl_now_ns();
        run_mvcc_query(th->db, st->sql, &st->res);
        th->to[i] = cl_now_ns();
        if (st->kind == CL_DML) st->changes = sqlite3_changes(th->db);
        if (st->kind == CL_COMMIT && st->res.rc != SQLITE_OK) {
            /* The next statement must not land in the transaction that failed. */
            if (sqlite3_get_autocommit(th->db) == 0) sqlite3_exec(th->db, "ROLLBACK", NULL, NULL, NULL);
        }
    }
    return NULL;
}

/* Reads all tables after a burst, so that its order must also explain what the
 * statements wrote and not only what they answered. */
static void cl_read_tables(ClRun *run) {
    StrBuf sql;
    sb_init(&sql);
    for (int ti = 0; ti < run->sc.ntables; ti++) {
        const TableDef *t = &run->sc.tables[ti];
        QueryMeta meta = {FAM_CLIENTS, true, 0};
        sb_reset(&sql);
        sb_printf(&sql, "SELECT * FROM %s ORDER BY id%s", t->name, cl_id_may_repeat(t) ? ", c1" : "");
        int client = (int)rng_u64(&run->rng, (uint64_t)run->nclients);
        int t_read = cl_add_tx(run, client, true);
        int64_t from = cl_now_ns();
        int step = cl_run_step(run, client, t_read, CL_QUERY, sql.data, &meta);
        cl_after_single(run, client, step);
        run->txs[t_read].from = from;
        run->txs[t_read].to = cl_now_ns();
    }
    sb_free(&sql);
}

/* Every client opens a transaction or not and runs it up to its end, one step at
 * a time. Then all send what is left at the same moment. */
static void cl_burst(ClRun *run) {
    Rng *r = &run->rng;
    int first_tx = run->ntxs, first_step = run->nsteps;
    int64_t began[CL_MAX_CLIENTS];
    for (int i = 0; i < run->nclients; i++) {
        run->clients[i].retry = false;
        if (rng_prob(r, 1, 4)) continue;
        cl_plan_tx(run, i);
        began[i] = cl_now_ns();
        cl_begin(run, i);
    }
    for (;;) {
        int waiting[CL_MAX_CLIENTS], n = 0;
        for (int i = 0; i < run->nclients; i++) {
            const ClClient *c = &run->clients[i];
            if (c->cursor || (c->tx >= 0 && !c->refused && c->pos < c->nplan)) waiting[n++] = i;
        }
        if (n == 0) break;
        cl_advance(run, waiting[rng_u64(r, (uint64_t)n)], true);
    }

    ClThread threads[CL_MAX_CLIENTS];
    pthread_t ids[CL_MAX_CLIENTS];
    atomic_int ready;
    atomic_bool go;
    atomic_init(&ready, 0);
    atomic_init(&go, false);
    memset(threads, 0, sizeof(threads));
    StrBuf sql;
    sb_init(&sql);
    for (int i = 0; i < run->nclients; i++) {
        ClClient *c = &run->clients[i];
        ClThread *th = &threads[i];
        th->db = c->db;
        th->ready = &ready;
        th->go = &go;
        if (c->tx >= 0) {
            ClStep *st = &th->step[th->n++];
            bool undo = c->will_roll_back || c->refused;
            st->kind = undo ? CL_ROLLBACK : CL_COMMIT;
            st->sql = xstrdup_safe(undo ? "ROLLBACK" : c->commit_sql);
        }
        for (int k = rng_int(r, c->tx >= 0 ? 0 : 1, 2); k > 0; k--) {
            ClStep *st = &th->step[th->n++];
            if (rng_prob(r, 2, 3)) {
                st->kind = CL_DML;
                cl_gen_dml(run, i, cl_pick_contention(run), &sql);
            } else {
                st->kind = CL_QUERY;
                cl_gen_query(run, i, cl_pick_contention(run), &sql, &st->meta);
            }
            st->sql = xstrdup_safe(sql.data);
        }
    }
    sb_free(&sql);
    cl_set_ctx(run, 0, "(statements of several threads)");
    for (int i = 0; i < run->nclients; i++) {
        if (pthread_create(&ids[i], NULL, cl_thread_main, &threads[i]) != 0) abort();
    }
    while (atomic_load(&ready) < run->nclients) sched_yield();
    atomic_store(&go, true);
    for (int i = 0; i < run->nclients; i++) pthread_join(ids[i], NULL);

    /* Record what the threads did. */
    int burst_step = run->nsteps;
    int64_t after = cl_now_ns();
    g_clients.bursts++;
    for (int i = 0; i < run->nclients; i++) {
        ClClient *c = &run->clients[i];
        ClThread *th = &threads[i];
        for (int k = 0; k < th->n; k++) {
            ClStep *st = &th->step[k];
            bool ends_tx = st->kind == CL_COMMIT || st->kind == CL_ROLLBACK;
            int t = ends_tx ? c->tx : cl_add_tx(run, i, true);
            int step = cl_add_step(run, i, t, st->kind, st->sql, &st->meta);
            run->steps[step].res = st->res;
            run->steps[step].changes = st->changes;
            free(st->sql);
            cl_note_result(run, step);
            int rc = run->steps[step].res.rc;
            bool unknown = cl_no_answer(&run->steps[step].res);
            ClOutcome outcome = unknown ? CL_UNKNOWN : !cl_is_conflict(rc) ? CL_COMMITTED : ends_tx ? CL_REFUSED : CL_LOST;
            if (st->kind == CL_ROLLBACK) outcome = c->refused ? CL_REFUSED : CL_ROLLED_BACK;
            if (ends_tx && rc != SQLITE_OK && !cl_is_conflict(rc) && !unknown) {
                outcome = CL_LOST;
                cl_report(run, "COMMIT failed, but not with a conflict", step, NULL, CMP_MVCC_ERR_SYS_OK, NULL, NULL, 0);
            }
            if (cl_is_conflict(rc)) g_clients.burst_conflicts++;
            else if (outcome == CL_COMMITTED && run->txs[t].wrote) g_clients.burst_commits++;
            cl_end_tx(run, t, outcome);
            run->txs[t].from = ends_tx ? began[i] : th->from[k];
            run->txs[t].to = outcome == CL_UNKNOWN ? after : th->to[k]; /* the next leader may still commit it */
            if (ends_tx) c->tx = -1;
        }
        c->refused = false;
        c->retry = false;
        cl_check_open(run, i, run->nsteps - 1);
    }

    cl_read_tables(run);

    /* Transactions that were lost before the threads ran are not in the way. */
    int *todo = (int *)malloc((size_t)(run->ntxs - first_tx + 1) * sizeof(int));
    int *order = (int *)malloc((size_t)(run->ntxs - first_tx + 1) * sizeof(int));
    if (!todo || !order) abort();
    int n = 0;
    for (int pass = 0; pass < 2; pass++) {
        /* What changed nothing is cheapest to place first. */
        for (int t = first_tx; t < run->ntxs; t++) {
            const ClTx *tx = &run->txs[t];
            bool writer = (tx->outcome == CL_COMMITTED && tx->wrote) || tx->outcome == CL_UNKNOWN;
            if (tx->outcome != CL_LOST && writer == (pass == 1)) todo[n++] = t;
        }
    }
    bool gave_up = false;
    if (cl_find_order(run, todo, n, order, &gave_up)) {
        int last_writer = -1;
        bool reordered = false;
        for (int i = 0; i < n; i++) {
            if (!run->txs[order[i]].wrote || run->txs[order[i]].outcome != CL_COMMITTED) continue;
            if (order[i] < last_writer) reordered = true;
            last_writer = order[i];
        }
        if (reordered) g_clients.burst_reordered++;
        cl_count_compared(run, first_step);
    } else {
        StrBuf note;
        sb_init(&note);
        sb_printf(&note, "steps %d and later of this burst ran at the same time\n%s", burst_step,
                  gave_up ? "gave up the search for a serial order\n"
                          : "NOT SERIALIZABLE: no serial order that respects real time explains the results\n");
        if (gave_up) g_clients.gave_up++;
        else g_clients.no_order++;
        cl_report(run, "overlapping commits", burst_step, note.data, CMP_VALUE_MISMATCH, NULL, NULL, 0);
        sb_free(&note);
    }
    free(todo);
    free(order);
}

/* =========================================================================
 * Rounds
 * ========================================================================= */

/* Runs a statement of the setup on both sides. Without an answer in a round of
 * overlapping commits, the round starts again with another database. */
static bool cl_set_up_with(ClRun *run, sqlite3 *db, const char *sql, bool check_changes) {
    if (!run->overlap) {
        return exec_dml_both(db, run->sys, run->ref, sql, &run->setup, run->stats, run->cfg, run->round, check_changes);
    }
    if (run->interrupted) return false;
    QueryResult r;
    run_mvcc_query(db, sql, &r);
    run->interrupted = cl_has_no_result(&r);
    qr_free(&r);
    sb_printf(&run->setup, "%s;\n", sql);
    run->sys->exec(run->ref, sql, NULL, NULL, NULL);
    return !run->interrupted;
}

/* Creates the database with a random schema and its first rows on both sides. */
static bool cl_set_up(ClRun *run) {
    Rng *r = &run->rng;
    gen_schema(r, &run->sc);
    run->nclients = rng_int(r, 2, CL_MAX_CLIENTS);
    run->contention = (ClContention)rng_u64(r, 4);
    run->hot_keys = rng_int(r, 3, 10);
    run->hot_tables = 1u << rng_u64(r, (uint64_t)run->sc.ntables);
    if (rng_prob(r, 1, 2)) run->hot_tables |= 1u << rng_u64(r, (uint64_t)run->sc.ntables);
    run->last_dml_commit = -1;

    sqlite3 *db = cl_open(run);
    cl_open_reference(run);
    StrBuf sql;
    sb_init(&sql);
    bool ok = true;
    for (int ti = 0; ti < run->sc.ntables; ti++) {
        emit_create_table_sql(&run->sc.tables[ti], &sql);
        ok &= cl_set_up_with(run, db, sql.data, false);
    }
    for (int ii = 0; ii < run->sc.nindexes; ii++) {
        emit_create_index_sql(&run->sc, &run->sc.indexes[ii], &sql);
        ok &= cl_set_up_with(run, db, sql.data, false);
    }
    ok &= cl_set_up_with(run, db, "BEGIN", false);
    for (int ti = 0; ti < run->sc.ntables; ti++) {
        TableDef *t = &run->sc.tables[ti];
        /* A read of an empty table must count as a read too. */
        for (int rows = rng_prob(r, 1, 5) ? 0 : rng_int(r, 4, 24); rows > 0; rows--) {
            sb_reset(&sql);
            cl_emit_insert(run, &sql, "INSERT OR IGNORE", t, t->next_pk++, true);
            ok &= cl_set_up_with(run, db, sql.data, true);
        }
        /* Some ids that no row has: clients read them, insert them and delete them. */
        t->next_pk += rng_int(r, 1, 8);
        run->new_from[ti] = t->next_pk;
        run->hot_from[ti] = rng_prob(r, 1, 2) && t->next_pk > run->hot_keys ? t->next_pk - run->hot_keys : 1;
    }
    ok &= cl_set_up_with(run, db, "COMMIT", false);
    sb_free(&sql);
    sqlite3_close(db);
    for (int i = 0; i < run->nclients; i++) {
        run->clients[i].db = cl_open(run);
        run->clients[i].tx = -1;
    }
    return ok;
}

static void cl_close_clients(ClRun *run) {
    for (int i = 0; i < run->nclients; i++) {
        ClClient *c = &run->clients[i];
        if (c->cursor) sqlite3_finalize(c->cursor);
        if (c->db) sqlite3_close(c->db);
        c->cursor = NULL;
        c->db = NULL;
        cl_clear_plan(c);
    }
}

/* A new run. The Rng is its own, so that no other family's workload changes. */
static void cl_new_run(ClRun *run, SysSqlite *sys, int round, DiffStats *stats, const Config *cfg, uint64_t salt) {
    memset(run, 0, sizeof(*run));
    run->cfg = cfg;
    run->sys = sys;
    run->stats = stats;
    run->round = round;
    sb_init(&run->setup);
    rng_seed(&run->rng, cfg->seed ^ (salt + (uint64_t)round * 0x9E3779B97F4A7C15ULL));
    if (cfg->object_store && rng_prob(&run->rng, 2, 3)) {
        snprintf(run->uri, sizeof(run->uri), "mem://fuzz_clients_%016" PRIx64 "_%d_%x/db",
                 cfg->seed, round, (unsigned)(salt >> 48));
        run->open_flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE;
        return;
    }
    const char *dir = getenv("TMPDIR");
    snprintf(g_tmp_mvcc_path, sizeof(g_tmp_mvcc_path), "%s/fuzz_clients_r%d_%ld.db",
             dir && dir[0] && strlen(dir) < 180 ? dir : "/tmp", round, (long)getpid());
    unlink_db_files(g_tmp_mvcc_path);
    snprintf(run->uri, sizeof(run->uri), "%s", g_tmp_mvcc_path);
    /* Then every client has an engine of its own, and the engines meet at the file. */
    if (rng_prob(&run->rng, 1, 3)) {
        run->open_flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_PRIVATECACHE;
    }
}

static void cl_free_run(ClRun *run) {
    cl_close_clients(run);
    cl_close_replay(run);
    free(run->done);
    for (int i = 0; i < run->nsteps; i++) {
        free(run->steps[i].sql);
        qr_free(&run->steps[i].res);
    }
    free(run->steps);
    free(run->txs);
    sb_free(&run->setup);
    if (g_tmp_mvcc_path[0]) unlink_db_files(g_tmp_mvcc_path);
    g_tmp_mvcc_path[0] = '\0';
}

static void cl_dump(const ClRun *run, const char *title, const int *order, int n) {
    if (run->cfg->dump_round != run->round) return;
    StrBuf sb;
    sb_init(&sb);
    cl_describe_schedule(run, &sb);
    if (order) {
        sb_append(&sb, "serial order:\n");
        cl_describe_order(run, order, n, &sb);
    }
    printf("--- %s, ROUND %d (%d clients, %s%s) ---\n%s%s", title, run->round, run->nclients, run->uri,
           run->open_flags & SQLITE_OPEN_PRIVATECACHE ? ", one engine each" : "", run->setup.data, sb.data);
    sb_free(&sb);
}

/* One thread interleaves the clients. */
static void cl_scheduled_round(SysSqlite *sys, int round, DiffStats *stats, const Config *cfg) {
    ClRun *run = (ClRun *)malloc(sizeof(ClRun));
    if (!run) abort();
    cl_new_run(run, sys, round, stats, cfg, 0xC11E000000000000ULL);
    bool ok = cl_set_up(run);
    int budget = rng_int(&run->rng, 80, 240);
    int client = 0;
    while (ok && !run->failed) {
        bool finish = run->nsteps >= budget;
        /* Mostly another client, sometimes the same one again. */
        if (!rng_prob(&run->rng, 1, 4)) client = (int)rng_u64(&run->rng, (uint64_t)run->nclients);
        if (finish) {
            int left = 0;
            for (int i = 0; i < run->nclients; i++) left += cl_busy(&run->clients[i]);
            if (left == 0) break;
        }
        cl_advance(run, client, finish);
    }
    cl_close_clients(run);

    int n = 0;
    int *order = cl_serial_order(run, &n);
    cl_dump(run, "CLIENTS", order, n);
    if (ok && !run->failed) {
        ClDiff diff;
        memset(&diff, 0, sizeof(diff));
        int bad = 0;
        while (bad < n && cl_replay_tx(run, order[bad], &diff)) bad++;
        if (bad < n) {
            cl_explain(run, order, n, bad, &diff);
        } else {
            cl_count_compared(run, 0);
            cl_check_final_state(run);
        }
        cl_free_diff(&diff);
    }
    free(order);
    cl_free_run(run);
    free(run);
}

/* Threads send the commits at the same time. */
static void cl_overlap_round(SysSqlite *sys, int round, DiffStats *stats, const Config *cfg) {
    ClRun *run = (ClRun *)malloc(sizeof(ClRun));
    if (!run) abort();
    bool ok = false;
    for (int tries = 0; tries < 20; tries++) {
        ring_begin_overlap();
        cl_new_run(run, sys, round, stats, cfg, 0x0E1A000000000000ULL);
        run->overlap = true;
        ok = cl_set_up(run);
        if (!run->interrupted) break;
        QueryResult r;
        run_mvcc_query(run->clients[0].db, "SELECT 1", &r); /* waits for an answer */
        qr_free(&r);
        cl_close_clients(run);
        cl_free_run(run);
        ring_end_overlap();
    }
    if (run->interrupted) {
        fprintf(stderr, "could not set up overlapping commits in round %d: no answer\n", round);
        abort();
    }
    for (int b = rng_int(&run->rng, 6, 14); ok && b > 0 && !run->failed; b--) cl_burst(run);
    cl_close_clients(run);
    cl_dump(run, "OVERLAPPING COMMITS", NULL, 0);
    if (ok && !run->failed) cl_check_final_state(run);
    cl_free_run(run);
    free(run);
    ring_end_overlap();
}

static void run_diff_clients(SysSqlite *sys, int round, DiffStats *stats, const Config *cfg) {
    g_clients.rounds++;
    cl_scheduled_round(sys, round, stats, cfg);
    if (round % 4 == 3) cl_overlap_round(sys, round, stats, cfg);
}

/* Prints the counts. Returns false if the run proves too little: a check of
 * concurrency needs both conflicts and commits that overlapped. */
static bool cl_print_summary(void) {
    if (g_clients.rounds == 0) return true;
    int tries = g_clients.commits + g_clients.conflicts;
    printf("  Clients             : %d rounds, %d statements (%d compared), %d outside of a transaction\n",
           g_clients.rounds, g_clients.statements, g_clients.compared, g_clients.singles);
    printf("    transactions      : %d = %d commits (%d overlapped another) + %d conflicts + %d rollbacks"
           " + %d without a write + %d lost + %d without an answer\n",
           g_clients.transactions, g_clients.commits, g_clients.overlapped, g_clients.conflicts,
           g_clients.rollbacks, g_clients.read_only, g_clients.lost, g_clients.unknown);
    printf("    also              : %d retries, %d repeated reads, %d queries read in steps, %d conflicts before COMMIT\n",
           g_clients.retries, g_clients.repeats, g_clients.cursors, g_clients.conflicts_midway);
    printf("    overlapping       : %d bursts, %d commits, %d conflicts, %d bursts took effect in another order than listed\n",
           g_clients.bursts, g_clients.burst_commits, g_clients.burst_conflicts, g_clients.burst_reordered);
    printf("    serial order      : %d broken, %d serializable but not in commit order, %d searches given up\n",
           g_clients.no_order, g_clients.other_order, g_clients.gave_up);
    const char *weak = g_clients.conflicts == 0 ? "no transaction met a conflict"
                     : g_clients.overlapped == 0 ? "no commit overlapped another"
                     : g_clients.conflicts > tries / 10 * 9 ? "nearly every transaction met a conflict" : NULL;
    if (!weak || g_clients.rounds == 1) return true; /* a single round is a replay */
    bool enough = tries >= 200;
    printf("  *** %s: the clients prove little: %s (%d tries) ***\n", enough ? "FAILED" : "WARNING", weak, tries);
    return !enough;
}

#endif /* FUZZ_CLIENTS_H */
