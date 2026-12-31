/*
 * Ring 3: the same work through sqlite-mvccd over HTTP.
 *
 * The daemon runs in a child process of the fuzzer, built from the same
 * sources as the real binary. That keeps its CPU time apart from the clients'
 * and lets the profiler and the lock tracker look inside it.
 *
 * What the daemon adds is judged against two baselines: the embedded engine
 * running the same statement, and /healthz, which is a request that runs no
 * SQL. Answers are compared with the embedded engine value by value.
 */

#include "pf.h"

#include <signal.h>
#include <sys/stat.h>
#include <sys/wait.h>

#include "../../daemon/http_server.h"
#include "../http_client.h"

enum { MAX_CLIENTS = 32, VARIANTS = 16, CASES_PER_SCHEMA = 10, FIXED_CASES = 8 };

static Schema g_schema;
static int64_t g_scale;

/* ---- The daemon --------------------------------------------------------- */

typedef struct {
    pid_t pid;
    uint16_t port;
    int to, from;
    bool crashed;              /* it did not stop by itself, now or before */
} Server;

/* Commands to the child, one byte each. */
enum { CMD_CPU = 'c', CMD_PROFILE = 'p', CMD_PROFILE_END = 'P', CMD_LOCKS = 'l', CMD_LOCKS_END = 'L',
       CMD_STORAGE = 's', CMD_STOP = 'q' };

typedef struct { int samples, n; HotSpot spot[PF_SPOTS]; } ProfileReply;
typedef struct { int n; LockSite site[8]; } LocksReply;

static bool read_all(int fd, void *buf, size_t n) {
    for (size_t got = 0; got < n;) {
        ssize_t r = read(fd, (char *)buf + got, n - got);
        if (r <= 0) return false;
        got += (size_t)r;
    }
    return true;
}

static void db_name(int i, char *out, size_t cap) { snprintf(out, cap, "d%d", i); }

/* Memory databases have no name in the daemon, so it can serve only one. */
static int databases(void) { return pf_storage() == ST_MEMORY ? 1 : g_opt.max_threads; }

/* Requests of the daemon's own engines, which these names find because this
 * runs in the daemon's process. */
static StorageUse all_storage_use(void) {
    StorageUse sum = { 0 };
    for (int i = 0; i < databases() && pf_storage() == ST_OBJECT; i++) {
        char name[24];
        db_name(i, name, sizeof name);
        db_engine *e = pf_db_engine(name, false);
        StorageUse u = pf_storage_use(e);
        if (e) db_engine_close(e);
        sum.reads += u.reads;
        sum.writes += u.writes;
    }
    return sum;
}

static void server_main(int from, int to) {
    static DaemonConfig cfg;
    static ProfileReply prof;
    static LocksReply locks;
    signal(SIGPIPE, SIG_IGN);
    daemon_config_init_defaults(&cfg);
    if (pf_storage() == ST_MEMORY) {
        cfg.storage_mode = DAEMON_STORAGE_SINGLE_DB;
        snprintf(cfg.single_db_uri, sizeof cfg.single_db_uri, ":memory:");
        db_name(0, cfg.single_db_alias, sizeof cfg.single_db_alias);
    } else if (pf_storage() == ST_OBJECT) {
        cfg.storage_mode = DAEMON_STORAGE_S3_PREFIX;
        pf_storage_base(cfg.s3_base_uri, sizeof cfg.s3_base_uri);
    } else {
        cfg.storage_mode = DAEMON_STORAGE_DATA_DIR;
        pf_storage_base(cfg.data_dir, sizeof cfg.data_dir);
    }
    snprintf(cfg.listen_addr, sizeof cfg.listen_addr, "127.0.0.1:0");
    cfg.num_workers = (uint32_t)g_opt.max_threads;
    cfg.quiet = true;
    char err[256] = "";
    DaemonCore *core = daemon_core_create(&cfg);
    DaemonHttpServer *srv = core ? daemon_http_server_create(core, err, sizeof err) : NULL;
    uint16_t port = srv && daemon_http_server_start(srv) == 0 ? daemon_http_server_bound_port(srv) : 0;
    if (!port) fprintf(stderr, "daemon did not start: %s\n", err);
    write_all(to, &port, sizeof port);
    char cmd = CMD_STOP;
    while (port && read_all(from, &cmd, 1) && cmd != CMD_STOP) {
        double cpu = 0;
        StorageUse use;
        switch (cmd) {
        case CMD_STORAGE: use = all_storage_use(); write_all(to, &use, sizeof use); break;
        case CMD_CPU: cpu = pf_process_cpu_us(); write_all(to, &cpu, sizeof cpu); break;
        case CMD_PROFILE: pf_profile_begin(); write_all(to, &cpu, sizeof cpu); break;
        case CMD_LOCKS: pf_locks_begin(); write_all(to, &cpu, sizeof cpu); break;
        case CMD_PROFILE_END:
            prof.samples = pf_profile_end(prof.spot, PF_SPOTS, &prof.n);
            write_all(to, &prof, sizeof prof);
            break;
        case CMD_LOCKS_END:
            locks.n = pf_locks_end(locks.site, 8);
            write_all(to, &locks, sizeof locks);
            break;
        }
    }
    if (srv) { daemon_http_server_stop(srv); daemon_http_server_destroy(srv); }
    if (core) daemon_core_destroy(core);
    _exit(0);
}

static void fill_over_http(uint16_t port);

static bool server_start(Server *s) {
    int down[2], up[2];
    if (pipe(down) != 0 || pipe(up) != 0) return false;
    fflush(NULL);
    s->pid = fork();
    if (s->pid == 0) {
        pf_storage_after_fork();
        close(down[1]); close(up[0]);
        server_main(down[0], up[1]);
    }
    close(down[0]); close(up[1]);
    s->to = down[1];
    s->from = up[0];
    s->port = 0;
    if (s->pid <= 0 || !read_all(s->from, &s->port, sizeof s->port) || !s->port) return false;
    if (pf_storage() == ST_MEMORY) fill_over_http(s->port);
    return true;
}

static bool server_ask(const Server *s, char cmd, void *reply, size_t n) {
    return write_all(s->to, &cmd, 1) && read_all(s->from, reply, n);
}

static double server_cpu_us(const Server *s) {
    double us = 0;
    server_ask(s, CMD_CPU, &us, sizeof us);
    return us;
}

static void server_stop(Server *s) {
    char cmd = CMD_STOP;
    int status = 0;
    write_all(s->to, &cmd, 1);
    close(s->to);
    for (int i = 0; i < 1000; i++) {
        if (waitpid(s->pid, &status, WNOHANG) == s->pid) {
            close(s->from);
            s->crashed |= !WIFEXITED(status) || WEXITSTATUS(status) != 0;
            return;
        }
        usleep(10000);
    }
    kill(s->pid, SIGKILL);
    waitpid(s->pid, &status, 0);
    close(s->from);
    s->crashed = true;
}

/* ---- Requests and answers ----------------------------------------------- */

static void sql_body(const char *sql, const Param *p, int n, StrBuf *out) {
    sb_append(out, "{\"sql\":");
    json_quote(out, sql);
    sb_append(out, ",\"args\":[");
    for (int i = 0; i < n; i++) {
        if (i) sb_append(out, ",");
        if (p[i].type == SQLITE_INTEGER) sb_printf(out, "{\"type\":\"integer\",\"value\":\"%lld\"}", (long long)p[i].i);
        else if (p[i].type == SQLITE_FLOAT && isinf(p[i].d)) sb_printf(out, "{\"type\":\"float\",\"value\":\"%sInfinity\"}", p[i].d < 0 ? "-" : "");
        else if (p[i].type == SQLITE_FLOAT) sb_printf(out, "{\"type\":\"float\",\"value\":%.17g}", p[i].d);
        else if (p[i].type == SQLITE_TEXT) { sb_append(out, "{\"type\":\"text\",\"value\":"); json_quote(out, p[i].s); sb_append(out, "}"); }
        else sb_append(out, "{\"type\":\"null\"}");
    }
    sb_append(out, "]}");
}

/* A complete request, so that sending it is one write. */
static char *request(const char *method, const char *path, const char *body) {
    StrBuf sb;
    sb_init(&sb);
    sb_printf(&sb, "%s %s HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n"
                   "Content-Length: %zu\r\n\r\n", method, path, strlen(body));
    sb_append(&sb, body);
    return sb.data;
}

static bool exchange(int fd, const char *req, HttpResp *r) {
    memset(r, 0, sizeof *r);
    return fd >= 0 && write_all(fd, req, strlen(req)) && read_http_response(fd, r) == 0;
}

/* Rows as text that two equal answers share exactly: "i1;f0x1.8p+1;t3:abc;n;" */
static bool embedded_rows(sqlite3 *db, const char *sql, const Param *p, int n, StrBuf *out, int64_t *values) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) { sqlite3_finalize(st); return false; }
    pf_bind(&g_mvcc, st, p, n);
    int rc, cols = sqlite3_column_count(st);
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        for (int c = 0; c < cols; c++, ++*values) {
            switch (sqlite3_column_type(st, c)) {
            case SQLITE_INTEGER: sb_printf(out, "i%lld;", (long long)sqlite3_column_int64(st, c)); break;
            case SQLITE_FLOAT: sb_printf(out, "f%a;", sqlite3_column_double(st, c)); break;
            case SQLITE_NULL: sb_append(out, "n;"); break;
            default: sb_printf(out, "t%d:%s;", sqlite3_column_bytes(st, c), (const char *)sqlite3_column_text(st, c));
            }
        }
        sb_append(out, "\n");
    }
    sqlite3_finalize(st);
    return rc == SQLITE_DONE;
}

static bool skip(const char **p, const char *lit) {
    size_t n = strlen(lit);
    if (strncmp(*p, lit, n)) return false;
    *p += n;
    return true;
}

/* Adds what the base64 at *p says, and leaves *p after it. */
static void sb_append_base64(StrBuf *out, const char **p) {
    static const char DIGITS[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    uint32_t bits = 0;
    int n = 0;
    for (const char *d; **p && (d = strchr(DIGITS, **p)); ++*p) {
        bits = bits << 6 | (uint32_t)(d - DIGITS);
        if ((n += 6) >= 8) sb_append_ch(out, (char)(bits >> (n -= 8)));
    }
    while (**p == '=') ++*p;
}

/* The same text from a response body. Knows only the layout the daemon writes. */
static bool http_rows(const char *body, StrBuf *out) {
    const char *p = strstr(body, "\"rows\":[");
    if (!p) return false;
    for (p += 8; skip(&p, "["); skip(&p, ",")) {
        while (!skip(&p, "]")) {
            char *end = NULL;
            if (skip(&p, "{\"type\":\"null\"}")) sb_append(out, "n;");
            else if (skip(&p, "{\"type\":\"integer\",\"value\":\"")) {
                sb_printf(out, "i%lld;", strtoll(p, &end, 10));
                p = end;
                if (!skip(&p, "\"}")) return false;
            } else if (skip(&p, "{\"type\":\"float\",\"value\":")) {
                bool quoted = skip(&p, "\"");    /* an infinity */
                sb_printf(out, "f%a;", strtod(p, &end));
                p = end;
                if (!skip(&p, quoted ? "\"}" : "}")) return false;
            } else if (skip(&p, "{\"type\":\"text\",\"base64\":\"")) {    /* not UTF-8 */
                StrBuf t;
                sb_init(&t);
                sb_append_base64(&t, &p);
                sb_printf(out, "t%zu:%s;", t.len, t.data ? t.data : "");
                sb_free(&t);
                if (!skip(&p, "\"}")) return false;
            } else if (skip(&p, "{\"type\":\"text\",\"value\":\"")) {
                StrBuf t;
                sb_init(&t);
                bool ok = true;
                for (; *p && *p != '"'; p++) {
                    if (*p != '\\') sb_append_ch(&t, *p);
                    else if (!*++p) { ok = false; break; }
                    else if (*p == 'u') {
                        unsigned u = 0;
                        if (strlen(p + 1) < 4 || sscanf(p + 1, "%4x", &u) != 1) { ok = false; break; }
                        sb_append_ch(&t, (char)u);
                        p += 4;
                    } else sb_append_ch(&t, *p == 'n' ? '\n' : *p == 't' ? '\t' : *p == 'r' ? '\r' : *p == 'b' ? '\b' : *p == 'f' ? '\f' : *p);
                }
                if (!ok) { sb_free(&t); return false; }
                sb_printf(out, "t%zu:%s;", t.len, t.data ? t.data : "");
                sb_free(&t);
                if (!skip(&p, "\"}")) return false;
            } else return false;
            skip(&p, ",");
        }
        sb_append(out, "\n");
    }
    return *p == ']';
}

/* Runs one statement on database 0 and adds its rows to `rows`. */
static void ask(int fd, const char *sql, StrBuf *rows) {
    StrBuf body;
    HttpResp r = { 0 };
    sb_init(&body);
    sql_body(sql, NULL, 0, &body);
    char *req = request("POST", "/v1/dbs/d0/execute", body.data);
    if (!exchange(fd, req, &r) || r.status != 200 || (rows && !http_rows(r.body, rows))) {
        fprintf(stderr, "HTTP %d: %.300s\n  in: %.300s\n", r.status, r.body ? r.body : "", sql);
        exit(2);
    }
    http_resp_free(&r);
    free(req);
    sb_free(&body);
}

/* Copies database 0 into a daemon that keeps it in memory. */
static void fill_over_http(uint16_t port) {
    enum { ROWS = 500 };
    StrBuf sb;
    sqlite3 *db = NULL;
    int fd = connect_tcp(port);
    sb_init(&sb);
    pf_schema_sql(&g_schema, &sb);
    for (char *sql = sb.data, *end; (end = strchr(sql, ';')); sql = end + 1) { *end = '\0'; ask(fd, sql, NULL); }
    pf_db_open("d0", &db);
    for (int t = 0; t < NTABLES; t++) {
        char all[60];
        sqlite3_stmt *st = NULL;
        snprintf(all, sizeof all, "SELECT * FROM t%d", t);
        if (sqlite3_prepare_v2(db, all, -1, &st, NULL) != SQLITE_OK) { fprintf(stderr, "%s\n", sqlite3_errmsg(db)); exit(2); }
        sb_reset(&sb);
        for (int n = 0; sqlite3_step(st) == SQLITE_ROW; ) {
            if (n) sb_append(&sb, ",(");
            else sb_printf(&sb, "INSERT INTO t%d VALUES(", t);
            for (int c = 0; c < NCOLS; c++) {
                const char *v = (const char *)sqlite3_column_text(st, c), *quote = c == C_S ? "'" : "";
                sb_printf(&sb, "%s%s%s%s", c ? "," : "", quote, v ? v : "NULL", quote);
            }
            sb_append(&sb, ")");
            if (++n == ROWS) { ask(fd, sb.data, NULL); sb_reset(&sb); n = 0; }
        }
        if (sb.len) ask(fd, sb.data, NULL);
        sqlite3_finalize(st);
    }
    if (g_schema.analyze) ask(fd, "ANALYZE", NULL);
    sqlite3_close(db);
    sb_free(&sb);
    close(fd);
}

/* ---- Work and clients --------------------------------------------------- */

enum { READ, UPDATE, INTERACTIVE };

typedef struct {
    char name[440];
    int kind;
    int heavy;                   /* one more client runs HEAVY[heavy - 1] in a loop */
    bool reconnect;              /* a new connection for every request */
    char sql[8192];
    int nparams;
    Param param[VARIANTS][MAX_PARAMS];
    char *req[MAX_CLIENTS][VARIANTS];  /* by database */
    char *expect[VARIANTS];      /* response body */
    char *health, *heavy_req;
    uint16_t port;
} Work;

/* Each takes a tenth of a second or so, in different parts of the engine. */
enum { NHEAVY = 5 };
static const struct { const char *name, *sql; } HEAVY[NHEAVY] = {
    { "join", "SELECT count(*) FROM t0 a, t2 b WHERE a.v < b.v" },
    { "recursive CTE", "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < 200000) SELECT max(x) FROM c" },
    { "sort", "SELECT a.s FROM t0 a, t2 b WHERE a.g = b.g ORDER BY a.v * b.v, a.id LIMIT 1" },
    { "join to a CTE", "WITH c AS (SELECT id, v FROM t0) SELECT count(*) FROM t2 a JOIN c ON c.v < a.v" },
    { "correlated subquery", "SELECT sum((SELECT count(*) FROM t2 b WHERE b.v < a.v)) FROM t0 a" },
};

enum { SAME_DB, OWN_DB, HEALTH };

static bool client_open(Client *c) {
    const Work *w = c->work;
    int fd = connect_tcp(w->port);
    c->state[0] = (void *)(intptr_t)fd;
    return fd >= 0;
}

static void client_close(Client *c) { close((int)(intptr_t)c->state[0]); }

/* Sends one request and checks the status. Returns the body, or NULL. */
static char *client_ask(Client *c, const char *req, int *status) {
    const Work *w = c->work;
    HttpResp r = { 0 };
    if (w->reconnect) { client_close(c); client_open(c); }
    if (!exchange((int)(intptr_t)c->state[0], req, &r)) {
        http_resp_free(&r);
        snprintf(c->err, sizeof c->err, "the daemon closed the connection");
        *status = 0;
        return NULL;
    }
    *status = r.status;
    if (r.status != 200 && r.status != 409)
        snprintf(c->err, sizeof c->err, "HTTP %d %.150s", r.status, r.body ? r.body : "");
    free(r.headers);
    return r.body;
}

static int client_op(Client *c, int64_t n) {
    const Work *w = c->work;
    int status;
    char *body;
    if (c->background) {
        free(client_ask(c, w->heavy_req, &status));
        return status == 200 ? OP_OK : OP_FAILED;
    }
    if (c->layout == HEALTH) {
        free(client_ask(c, w->health, &status));
        return status == 200 ? OP_OK : OP_FAILED;
    }
    if (w->kind == READ) {
        int v = (int)((n * 5 + c->index) % VARIANTS);
        body = client_ask(c, w->req[c->layout == OWN_DB ? c->index : 0][v], &status);
        if (body && strcmp(body, w->expect[v])) c->wrong++;
        free(body);
        return status == 200 ? OP_OK : OP_FAILED;
    }
    /* Writes one row that no other client touches. */
    int64_t slots = pf_rows(0, g_scale) / c->threads;
    long long id = 1 + c->index + c->threads * (n * 7919 % slots);
    char path[64], msg[600], baton[200] = "";
    snprintf(path, sizeof path, "/v1/dbs/d%d/pipeline", c->layout == OWN_DB ? c->index : 0);
    if (w->kind == INTERACTIVE) {
        snprintf(msg, sizeof msg, "{\"requests\":[{\"type\":\"begin\",\"mode\":\"read_write\"},{\"type\":\"execute\","
                 "\"stmt\":{\"sql\":\"SELECT v FROM t0 WHERE id = ?1\",\"args\":[{\"type\":\"integer\",\"value\":\"%lld\"}]}}]}", id);
        char *req = request("POST", path, msg);
        body = client_ask(c, req, &status);
        free(req);
        if (status == 200 && !extract_json_str_field(body, "baton", baton, sizeof baton)) {
            snprintf(c->err, sizeof c->err, "no baton in %.150s", body ? body : "");
            free(body);
            return OP_FAILED;
        }
        free(body);
        if (status != 200) return status == 409 ? OP_RETRY : OP_FAILED;
    }
    snprintf(msg, sizeof msg, "{%s%s%s\"requests\":[{\"type\":\"execute\",\"stmt\":{\"sql\":"
             "\"UPDATE t0 SET v = v + 1 WHERE id = ?1\",\"args\":[{\"type\":\"integer\",\"value\":\"%lld\"}]}}%s]}",
             baton[0] ? "\"baton\":\"" : "", baton, baton[0] ? "\"," : "", id, baton[0] ? ",{\"type\":\"commit\"}" : "");
    char *req = request("POST", path, msg);
    free(client_ask(c, req, &status));
    free(req);
    return status == 200 ? OP_OK : status == 409 ? OP_RETRY : OP_FAILED;
}

typedef struct {
    Run run;
    double server_us;          /* daemon CPU per request */
} Measured;

static Measured measure(const Server *s, const Work *w, int threads, int background, int layout, double seconds) {
    Load l = { .threads = threads, .background = background, .seconds = seconds, .layout = layout, .work = w,
               .every_latency = true, .open = client_open, .op = client_op, .close = client_close };
    StorageUse before = { 0 }, after = { 0 };
    server_ask(s, CMD_STORAGE, &before, sizeof before);
    double cpu = server_cpu_us(s);
    Measured m = { .run = pf_run_load(&l) };
    m.server_us = (server_cpu_us(s) - cpu) / fmax((double)(m.run.ops + m.run.background_ops), 1);
    server_ask(s, CMD_STORAGE, &after, sizeof after);
    m.run.use = (StorageUse){ .reads = after.reads - before.reads, .writes = after.writes - before.writes };
    return m;
}

static void put(Json *j, const char *key, const Measured *m) {
    char k[64];
    pf_put_run(j, key, &m->run);
    snprintf(k, sizeof k, "%s_server_us", key);
    json_num(j, k, m->server_us);
}

/* Runs the slow case again with the profiler and the lock tracker on in the
 * daemon. Without `alone` there is nothing to compare with, so the functions
 * that use the most CPU are named instead. */
static void name_culprit(const Server *s, const Work *w, int alone, int threads, int background, int layout,
                         StrBuf *out, char *cause) {
    static ProfileReply p1, pn;
    static LocksReply locks;
    double ack, slice = pf_slice(w->kind != READ), sec = slice * 2;
    Measured a = { 0 }, b;
    if (alone) {
        server_ask(s, CMD_PROFILE, &ack, sizeof ack);
        a = measure(s, w, alone, 0, layout, sec);
        server_ask(s, CMD_PROFILE_END, &p1, sizeof p1);
    }
    server_ask(s, CMD_PROFILE, &ack, sizeof ack);
    b = measure(s, w, threads, background, layout, sec);
    server_ask(s, CMD_PROFILE_END, &pn, sizeof pn);
    if (alone && p1.samples > 50 && pn.samples > 50)
        pf_explain_growth(p1.spot, p1.n, a.server_us, pn.spot, pn.n, b.server_us, out, cause);
    if (!alone && pn.samples > 50) {
        sb_append(out, "Most daemon CPU in:");
        for (int i = 0; i < pn.n && i < 4 && pn.spot[i].share > 0.05; i++)
            sb_printf(out, "%s %s %.0f%%", i ? "," : "", pn.spot[i].name, pn.spot[i].share * 100);
        sb_append(out, ". ");
    }
    if (threads < 2) return;
    server_ask(s, CMD_LOCKS, &ack, sizeof ack);
    b = measure(s, w, threads, background, layout, slice);
    server_ask(s, CMD_LOCKS_END, &locks, sizeof locks);
    pf_explain_locks(locks.site, locks.n, b.run.seconds, g_opt.max_threads, b.run.ops + b.run.background_ops, out);
}

/* ---- Cases -------------------------------------------------------------- */

static void open_databases(int case_id) {
    Rng r;
    rng_seed(&r, pf_seed(0, case_id / CASES_PER_SCHEMA));
    pf_gen_schema(&r, &g_schema);
    g_scale = g_opt.scale[1];
    for (int i = 0; i < databases(); i++) {
        char name[24];
        db_name(i, name, sizeof name);
        pf_db_create(name, &g_schema, g_scale);
    }
}

static void fixed_read(Work *w, const char *name, const char *sql, bool param) {
    snprintf(w->name, sizeof w->name, "%s", name);
    snprintf(w->sql, sizeof w->sql, "%s", sql);
    w->nparams = param;
    for (int i = 0; i < VARIANTS; i++)
        w->param[i][0] = (Param){ .type = SQLITE_INTEGER, .i = 1 + i * 7919LL % g_scale };
}

/* The first cases are always the same, so that every run covers the basics. */
static bool make_work(int id, Work *w) {
    static const char POINT[] = "SELECT k, s FROM t0 WHERE id = ?1";
    memset(w, 0, sizeof *w);
    Rng r;
    rng_seed(&r, pf_seed(3, id));
    switch (id) {
    case 0: fixed_read(w, "point lookup", POINT, true); return true;
    case 1: fixed_read(w, "100 rows by primary key", "SELECT * FROM t0 WHERE id >= ?1 LIMIT 100", true); return true;
    case 2: fixed_read(w, "whole table", "SELECT * FROM t0", false); return true;
    case 3: fixed_read(w, "point lookup, new connection each time", POINT, true); w->reconnect = true; return true;
    case 4: w->heavy = 1; break;
    case 5: fixed_read(w, "clients update different rows", "", false); w->kind = UPDATE; return true;
    case 6: fixed_read(w, "clients read then update different rows in a transaction", "", false);
            w->kind = INTERACTIVE; return true;
    case 7: fixed_read(w, "averages", "SELECT g, avg(k) / 3, sum(v) / 7 FROM t0 GROUP BY g", false); return true;
    }
    if (id >= FIXED_CASES && rng_prob(&r, 1, 6)) w->heavy = 1 + id % NHEAVY;
    if (w->heavy) {
        char name[100];
        snprintf(name, sizeof name, "point lookup next to a heavy query: %s", HEAVY[w->heavy - 1].name);
        fixed_read(w, name, POINT, true);
        return true;
    }
    /* A generated read that takes at most a few milliseconds. */
    char shape[400];
    sqlite3 *db = NULL;
    StrBuf sb;
    Query q;
    bool ok = false;
    if (pf_db_open("d0", &db) != SQLITE_OK) return false;
    sb_init(&sb);
    for (int tries = 0; !ok && tries < 40; tries++) {
        pf_seed_try(&r, 5, id, tries);
        do pf_gen_query(&r, &g_schema, &q); while (q.form != FORM_SELECT);
        q.bind = true;
        pf_shape(&q, &g_schema, shape, sizeof shape);
        for (int i = 0; i < VARIANTS; i++) {
            if (i) pf_vary(&r, &q);
            w->nparams = pf_render(&q, g_scale, &sb, w->param[i]);
            if (i == 0) snprintf(w->sql, sizeof w->sql, "%s", sb.data);
        }
        Cost c = pf_measure(&g_mvcc, db, w->sql, w->param[0], w->nparams, NULL, 20000);
        ok = pf_pick(tries, c.rc == SQLITE_DONE && c.cpu_us < 5000 && sb.len < sizeof w->sql);
    }
    sb_free(&sb);
    sqlite3_close(db);
    w->reconnect = rng_prob(&r, 1, 8);
    snprintf(w->name, sizeof w->name, "%s%s", shape, w->reconnect ? ", new connection each time" : "");
    return ok;
}

/* Gets every answer once and compares it with the embedded engine. */
static bool check_answers(Work *w, int64_t *values, const char **kind, StrBuf *detail) {
    sqlite3 *db = NULL;
    if (pf_db_open("d0", &db) != SQLITE_OK) {
        *kind = "error";
        sb_append(detail, "cannot open database d0");
        return false;
    }
    int fd = connect_tcp(w->port);
    for (int v = 0; v < VARIANTS; v++) {
        StrBuf want, got;
        HttpResp r = { 0 };
        int64_t nvalues = 0;
        sb_init(&want); sb_init(&got);
        sb_append(&want, ""); sb_append(&got, "");
        bool ok = embedded_rows(db, w->sql, w->param[v], w->nparams, &want, &nvalues);
        *values += nvalues;
        bool answered = exchange(fd, w->req[0][v], &r);
        if (*kind) {}    /* one report per case is enough */
        else if (!answered) { *kind = "error"; sb_append(detail, "no answer"); }
        else if ((r.status == 200) != ok) { *kind = "wrong-answer"; sb_printf(detail, "HTTP %d, embedded %s: %.200s", r.status, ok ? "succeeds" : "fails", r.body ? r.body : ""); }
        else if (!ok) {}
        else if (!http_rows(r.body, &got)) { *kind = "wrong-answer"; sb_printf(detail, "cannot read %.200s", r.body ? r.body : ""); }
        else if (strcmp(want.data, got.data)) {
            /* Show the first value that differs. */
            size_t i = 0, start = 0;
            for (; want.data[i] && want.data[i] == got.data[i]; i++)
                if (want.data[i] == ';' || want.data[i] == '\n') start = i + 1;
            const char *a = want.data + start, *b = got.data + start;
            if (*a == 'f' && *b == 'f') {
                *kind = "float-changed";
                sb_printf(detail, "The engine returns %.17g, the daemon %.17g.", strtod(a + 1, NULL), strtod(b + 1, NULL));
            } else {
                *kind = "wrong-answer";
                sb_printf(detail, "The engine returns %.*s, the daemon %.*s.", (int)strcspn(a, ";\n"), a, (int)strcspn(b, ";\n"), b);
            }
        }
        w->expect[v] = r.body;
        free(r.headers);
        sb_free(&want); sb_free(&got);
    }
    if (fd >= 0) close(fd);
    sqlite3_close(db);
    *values /= VARIANTS;
    return true;
}

/* What the writers added up to, read from the storage while no daemon runs, so
 * that only durable commits count. A memory database has to be asked instead. */
static double durable_total(Server *s, Work *w) {
    static const char TOTAL[] = "SELECT sum(v) FROM t0";
    double v = 0;
    if (pf_storage() == ST_MEMORY) {
        StrBuf rows;
        sb_init(&rows);
        int fd = connect_tcp(s->port);
        ask(fd, TOTAL, &rows);
        close(fd);
        sscanf(rows.data, "f%la", &v);
        sb_free(&rows);
        return v;
    }
    sqlite3 *db = NULL;
    sqlite3_stmt *st = NULL;
    server_stop(s);
    pf_db_open("d0", &db);
    if (sqlite3_prepare_v2(db, TOTAL, -1, &st, NULL) == SQLITE_OK && sqlite3_step(st) == SQLITE_ROW)
        v = sqlite3_column_double(st, 0);
    sqlite3_finalize(st);
    sqlite3_close(db);
    if (!server_start(s)) { fprintf(stderr, "the daemon did not start again\n"); exit(2); }
    w->port = s->port;
    return v;
}

static bool commit_stalls_again(const Server *s, const Work *w, double *committed) {
    for (int i = 0; i < STALL_TRIES; i++) {
        Run r = measure(s, w, g_opt.max_threads, 0, SAME_DB, pf_slice(true)).run;
        *committed += (double)r.ops;
        if (pf_commit_stalled(&r)) return true;
    }
    return false;
}

static void describe_reach(StrBuf *out, double reach, double own_database, double ceiling, const Measured *alone,
                           const Measured *all) {
    sb_printf(out, "%d clients reach %.1fx the speed of one, ", all->run.threads, reach);
    if (own_database > 0) sb_printf(out, "%.1fx with a database each, ", own_database);
    sb_printf(out, "%.1fx for /healthz. Daemon CPU per request %.1f to %.1f us. ", ceiling, alone->server_us, all->server_us);
}

static void measure_case(int id, Work *w, double embedded_us) {
    const int T = g_opt.max_threads;
    const double sec = pf_slice(w->kind != READ);
    const char *kind = NULL;
    double score = 1;
    bool wrong = false;
    char cause[120] = "";
    int64_t values = 0;
    StrBuf detail, sb;
    sb_init(&detail);
    Server s = { 0 };
    if (!server_start(&s)) { fprintf(stderr, "the daemon did not start\n"); exit(2); }
    w->port = s.port;
    w->health = request("GET", "/healthz", "");
    sb_init(&sb);
    sql_body(HEAVY[w->heavy ? w->heavy - 1 : 0].sql, NULL, 0, &sb);
    w->heavy_req = request("POST", "/v1/dbs/d0/execute", sb.data);
    sb_free(&sb);
    for (int d = 0; d < T && w->kind == READ; d++)
        for (int v = 0; v < VARIANTS; v++) {
            char path[64];
            snprintf(path, sizeof path, "/v1/dbs/d%d/execute", d);
            sb_init(&sb);
            sql_body(w->sql, w->param[v], w->nparams, &sb);
            w->req[d][v] = request("POST", path, sb.data);
            sb_free(&sb);
        }

    Json j;
    json_begin(&j, "daemon");
    json_int(&j, "case", id);
    json_str(&j, "shape", w->name);
    json_str(&j, "sql", w->sql);
    if (w->kind == READ) {
        check_answers(w, &values, &kind, &detail);
        if (kind) {
            wrong = strcmp(kind, "error") != 0;
            pf_finding(&(Finding){ .ring = "daemon", .id = id, .kind = kind, .score = score, .wrong = wrong,
                                   .shape = w->name, .sql = w->sql, .detail = detail.data,
                                   .cause = strcmp(kind, "float-changed") ? w->name : "REAL values over HTTP" });
            sb_free(&detail);
            sb_init(&detail);
        }
    }
    bool usable = !kind || !strcmp(kind, "float-changed");
    if (usable) wrong = false;    /* that one is reported, and what follows is another matter */
    kind = NULL;

    /* The heavy case has two clients per worker, so some have to share the
     * worker that is busy. */
    int alone_threads = w->heavy ? 2 * T : 1, background = w->heavy ? 1 : 0, threads = w->heavy ? 2 * T + 1 : T;
    Measured health = { 0 }, alone = { 0 }, all = { 0 };
    int culprit_alone = alone_threads, own = databases() > 1 ? OWN_DB : SAME_DB;
    double before = 0;
    if (usable) {
        measure(&s, w, T, 0, own, sec / 4);       /* warm up every database */
        health = measure(&s, w, 1, 0, HEALTH, sec);
        alone = measure(&s, w, alone_threads, 0, SAME_DB, sec);
        put(&j, "health", &health);
        put(&j, "alone", &alone);
    }
    if (usable && w->kind != READ) {
        before = durable_total(&s, w);    /* only what follows is counted */
    }
    if (usable) { all = measure(&s, w, threads, background, SAME_DB, sec); put(&j, "together", &all); }

    double committed = (double)all.run.ops;
    if (usable && (alone.run.err[0] || all.run.err[0])) {
        kind = "error";
        sb_append(&detail, alone.run.err[0] ? alone.run.err : all.run.err);
    } else if (usable && alone.run.wrong + all.run.wrong) {
        kind = "wrong-answer"; wrong = true;
        sb_printf(&detail, "%lld answers differ from the first one", (long long)(alone.run.wrong + all.run.wrong));
    } else if (usable && w->kind == READ && !w->heavy) {
        Measured health_all = measure(&s, w, T, 0, HEALTH, sec), apart = { 0 };
        put(&j, "health_together", &health_all);
        if (own == OWN_DB) { apart = measure(&s, w, T, 0, OWN_DB, sec); put(&j, "own_database", &apart); }
        json_num(&j, "embedded_us", embedded_us);
        json_int(&j, "values", values);
        /* The clients use the same CPUs, so /healthz gives the ceiling. */
        double ceiling = health_all.run.rate / fmax(health.run.rate, 1), reach = all.run.rate / fmax(alone.run.rate, 1),
               reach_apart = own == OWN_DB ? apart.run.rate / fmax(alone.run.rate, 1) : fmin(ceiling, T);
        if (alone.server_us > 2 * (embedded_us + health.server_us)) {
            /* A busy moment on the machine looks the same, so it has to happen twice. */
            Measured health2 = measure(&s, w, 1, 0, HEALTH, sec), alone2 = measure(&s, w, 1, 0, SAME_DB, sec);
            health.server_us = fmax(health.server_us, health2.server_us);
            alone.server_us = fmin(alone.server_us, alone2.server_us);
        }
        double expected = fmax(embedded_us + health.server_us, 1), per_value = (alone.server_us - expected) / fmax((double)values, 1);
        json_num(&j, "reach", reach);
        json_num(&j, "reach_own_database", reach_apart);
        json_num(&j, "reach_health", ceiling);
        json_num(&j, "server_vs_expected", alone.server_us / expected);
        if (reach < 0.65 * fmin(ceiling, reach_apart) && all.server_us > 1.3 * alone.server_us) {
            kind = "database-contention"; score = fmin(ceiling, reach_apart) / fmax(reach, 0.001);
            describe_reach(&detail, reach, own == OWN_DB ? reach_apart : 0, ceiling, &alone, &all);
        } else if (reach < 0.65 * ceiling && all.server_us > 1.5 * alone.server_us) {
            kind = "daemon-contention"; score = ceiling / fmax(reach, 0.001);
            describe_reach(&detail, reach, own == OWN_DB ? reach_apart : 0, ceiling, &alone, &all);
        } else if (alone.server_us > 2 * expected && (per_value > 0.3 || values < 100) && alone.server_us > expected + 150) {
            kind = "daemon-overhead"; score = alone.server_us / expected;
            culprit_alone = 0; threads = 1;
            sb_printf(&detail, "%.0f us of daemon CPU per request for %.0f us of SQL and %.0f us of HTTP (%lld values). ",
                      alone.server_us, embedded_us, health.server_us, (long long)values);
        }
    } else if (usable && w->heavy) {
        double heavy_ms = all.run.background_rate > 0 ? 1000 / all.run.background_rate : 0;
        json_num(&j, "heavy_ms", heavy_ms);
        if (all.run.slowest_client_us > 5 * alone.run.slowest_client_us && all.run.slowest_client_us > 5000) {
            kind = "head-of-line"; score = all.run.slowest_client_us / fmax(alone.run.slowest_client_us, 1);
            sb_printf(&detail, "While one client runs a query of %.0f ms, the slowest of %d other clients waits %.0f ms for a "
                               "lookup, up from %.2f ms (median of all clients: %.2f ms). ", heavy_ms, all.run.threads,
                      all.run.slowest_client_us / 1000, alone.run.slowest_client_us / 1000, all.run.p50 / 1000);
        }
    } else if (usable) {
        double conflicts = (double)all.run.retries / fmax((double)(all.run.ops + all.run.retries), 1);
        json_num(&j, "conflict_rate", conflicts);
        if (conflicts > 0.01) {
            kind = "false-conflict"; score = 1 + conflicts * 10;
            sb_printf(&detail, "%.1f%% of commits conflict although no two clients touch the same row. ", conflicts * 100);
        } else if (pf_commit_stalled(&all.run) && commit_stalls_again(&s, w, &committed)) {
            kind = "commit-stall"; score = all.run.max / fmax(all.run.p50, 1);
            pf_describe_stall(&all.run, &detail);
        } else if (all.run.rate < alone.run.rate) {
            kind = "writers-slow-down"; score = alone.run.rate / fmax(all.run.rate, 1);
            sb_printf(&detail, "%.0f commits/s with one client, %.0f with %d. ", alone.run.rate, all.run.rate, T);
        }
    }
    if (kind && !wrong && strcmp(kind, "error") && strcmp(kind, "head-of-line")) {
        if (w->kind != READ) {
            /* The culprit runs write too, so check the total first. */
            double moved = durable_total(&s, w) - before;
            if (moved != committed) { kind = "wrong-answer"; wrong = true; sb_printf(&detail, "%.0f commits acknowledged but sum(v) moved by %.1f. ", committed, moved); }
        }
        /* A stalled commit waits, so a comparison of CPU time says nothing about it. */
        if (strcmp(kind, "commit-stall")) name_culprit(&s, w, culprit_alone, threads, background, SAME_DB, &detail, cause);
    }
    if (usable && w->kind != READ && !kind) {
        double moved = durable_total(&s, w) - before;
        if (moved != committed) {
            kind = "wrong-answer"; wrong = true;
            sb_printf(&detail, "%.0f commits acknowledged but sum(v) moved by %.1f. ", committed, moved);
        }
    }
    server_stop(&s);
    if (s.crashed && !wrong) { kind = "crash"; wrong = true; sb_append(&detail, "The daemon did not stop cleanly."); }
    if (kind) json_str(&j, "kind", kind);
    json_end(&j);
    if (g_opt.verbose)
        printf("#%d %s\n    /healthz %.0f/s, one client %.0f/s, together %.0f/s; daemon CPU %.1f, %.1f and %.1f us per request; "
               "p99 %.0f to %.0f us; embedded %.1f us, %lld values; %.0f heavy queries/s\n", id, w->name, health.run.rate,
               alone.run.rate, all.run.rate, health.server_us, alone.server_us, all.server_us, alone.run.p99, all.run.p99,
               embedded_us, (long long)values, all.run.background_rate);
    if (kind) pf_finding(&(Finding){ .ring = "daemon", .id = id, .kind = kind, .score = score, .wrong = wrong,
                                     .shape = w->name, .sql = w->heavy ? HEAVY[w->heavy - 1].sql : w->sql,
                                     .detail = detail.data ? detail.data : "", .cause = cause[0] ? cause : w->name });
    sb_free(&detail);
    for (int d = 0; d < T; d++) for (int v = 0; v < VARIANTS; v++) free(w->req[d][v]);
    for (int v = 0; v < VARIANTS; v++) free(w->expect[v]);
    free(w->health);
    free(w->heavy_req);
}

static bool run_case(int id) {
    static Work w;
    if (!make_work(id, &w)) return false;
    double embedded = 0;
    if (w.kind == READ) {
        sqlite3 *db = NULL;
        pf_db_open("d0", &db);
        for (int v = 0; v < VARIANTS; v++)
            embedded += pf_measure(&g_mvcc, db, w.sql, w.param[v], w.nparams, NULL, 1e6).cpu_us / VARIANTS;
        sqlite3_close(db);
    }
    measure_case(id, &w, embedded);
    return true;
}

void ring_daemon(void) {
    if (g_opt.max_threads > MAX_CLIENTS) g_opt.max_threads = MAX_CLIENTS;
    if (g_opt.max_threads < 2) { printf("daemon: needs at least two CPUs\n"); return; }
    signal(SIGPIPE, SIG_IGN);
    int cases = g_opt.cases / 10 < FIXED_CASES ? FIXED_CASES : g_opt.cases / 10;
    if (g_opt.only_case >= cases) cases = g_opt.only_case + 1;
    int done = pf_run_cases(cases, 1, open_databases, run_case, NULL);
    printf("daemon: %d cases with up to %d clients\n", done, g_opt.max_threads);
}
