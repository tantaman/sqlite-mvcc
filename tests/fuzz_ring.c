/*
 * fuzz_ring.c: sqlite3_* for the rings around the library (see fuzz_ring.h).
 *
 * A ring runs each statement twice: on the daemon, and on a private copy of the
 * database in the library, which is the ring inside it. fuzz_diff.c compares the
 * answer with stock SQLite, and allows for rounding there. This file compares it
 * with the library, and allows for nothing: each REAL must have the same bits.
 *
 * The copy also makes it possible to kill a daemon at any moment. Afterwards the
 * daemon's database must hold what the copy held just before the statement that
 * was running, or just after it. Which of the two decides whether the statement
 * is sent again. So the fuzzer never sees the kill, except that a transaction is
 * lost (SQLITE_BUSY_SNAPSHOT) if another client committed since it began. An open
 * transaction that nobody interfered with is run again from its first statement.
 *
 * What a ring cannot show is not counted as a difference:
 *   - The daemon gives a statement outside a transaction a connection of its own,
 *     so PRAGMA foreign_keys goes along with each one.
 *   - The JavaScript client has one kind of number, gives integers beyond 2^53 as
 *     strings, decodes JSON, keeps one of the columns that share a name, and has no
 *     changes().
 */

#if defined(__APPLE__)
#define _DARWIN_C_SOURCE
#else
#define _GNU_SOURCE
#endif

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <ftw.h>
#include <inttypes.h>
#include <limits.h>
#include <math.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <strings.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
#if defined(__linux__)
#include <sys/prctl.h>
#endif

#define FUZZ_RING_IMPLEMENTATION
#include "fuzz_ring.h"

#include "fuzz_common.h"
#include "fuzz_ring_fault.h"
#include "http_client.h"
#include "s3_server.h"

enum {
    MAX_NODES = 3,
    ECHO_EVERY = 16,        /* rows go back as arguments after one query in this many */
    READ_KILLS = 8,         /* kills are this much rarer on statements that commit nothing */
    GIVE_UP_SEC = 60,       /* how long a daemon may be unavailable after a kill */
    START_SEC = 20
};

const char RING_USAGE[] =
    "  --ring <name>             library (default), daemon (sqlite-mvccd over HTTP), or client\n"
    "                            (the JavaScript client on top of that)\n"
    "  --ring-store <disk|s3>    Where the daemon keeps databases (default disk; s3 is a local server)\n"
    "  --ring-raft               Three daemons in a Raft cluster, on s3\n"
    "  --ring-kill <N>           SIGKILL a daemon about once in N writes, mostly while it runs one\n"
    "  --ring-bin <path>         sqlite-mvccd (default: next to this program)\n";

bool ring_option(RingOptions *opt, int argc, char **argv, int *i) {
    const char *arg = argv[*i], *value = *i + 1 < argc ? argv[*i + 1] : NULL;
    if (!strcmp(arg, "--ring-raft")) { opt->raft = opt->s3 = true; return true; }
    if (strncmp(arg, "--ring", 6) || !value) return false;
    if (!strcmp(arg, "--ring")) {
        if (!strcmp(value, "library")) opt->kind = RING_LIBRARY;
        else if (!strcmp(value, "daemon")) opt->kind = RING_DAEMON;
        else if (!strcmp(value, "client")) opt->kind = RING_CLIENT;
        else return false;
    } else if (!strcmp(arg, "--ring-store")) {
        if (strcmp(value, "disk") && strcmp(value, "s3")) return false;
        opt->s3 = !strcmp(value, "s3");
    } else if (!strcmp(arg, "--ring-kill")) {
        opt->kill_every = atoi(value);
        if (opt->kill_every < 1) return false;
    } else if (!strcmp(arg, "--ring-bin")) {
        opt->bin = value;
    } else return false;
    ++*i;
    return true;
}

/* ---- State --------------------------------------------------------------- */

typedef struct {
    int type;
    unsigned subtype;       /* DB_SUBTYPE_*: how the daemon tags the value */
    int64_t i;
    double d;
    char *bytes;
    int n;
} Cell;

typedef struct {
    int rc;                 /* as sqlite3_step gives it */
    char *message;          /* when rc is an error */
    int ncols, nrows;
    char **names;
    Cell *cells;            /* nrows * ncols */
    int changes;
    bool open;              /* a transaction is open afterwards */
} Result;

/* What became of a statement that was sent. */
typedef enum {
    ANSWERED,
    LOST,                   /* it did not run: the daemon no longer has the transaction */
    UNAVAILABLE             /* it may have run */
} Sent;

/* One database, which several connections may have open. */
typedef struct RingFile {
    struct RingFile *next;
    char *path;             /* what the fuzzer opened, NULL for :memory: */
    char *uri;              /* what the copy opens */
    char name[48];          /* on the daemon */
    int open;               /* connections */
    uint64_t commits;       /* statements and transactions that may have changed it */
    bool overlap;           /* no copy */
} RingFile;

typedef struct { char *sql; Result lib; } Logged;

#define DB_MAGIC UINT64_C(0x52494e472d64622e)
#define STMT_MAGIC UINT64_C(0x52494e472d73716c)

typedef struct RingDb {
    uint64_t magic;
    struct RingDb *next;
    RingFile *file;
    sqlite3 *lib;           /* the copy; NULL in a round of overlapping clients */
    int fd, node;           /* socket to a daemon, or to the JavaScript client */
    int starts;             /* of the daemon when the socket was opened */
    char *baton;            /* the daemon's open transaction */
    bool open;
    bool foreign_keys;
    bool raw;               /* client: this goes through pipeline(), whose answers have all the types */
    Logged *log;            /* the statements of the open transaction */
    int nlog, log_cap;
    uint64_t began_at;      /* file->commits when it began */
    int rc;
    char *message;
    int changes;
} RingDb;

typedef struct {
    uint64_t magic;
    RingDb *db;
    char *sql;
    bool ran;
    int row;
    Result r;
} RingStmt;

typedef struct { pid_t pid; int port, raft_port, starts; FaultPlan *fault; } Node;

static struct {
    RingOptions opt;
    bool on, bypass, overlap;
    Node node[MAX_NODES];
    int nodes;
    pid_t bridge;
    int bridge_port;
    char dir[256];
    HttpS3Server s3;
    Rng rng;
    RingFile *files;
    RingDb *dbs;
    int nfiles;
    int round;
    int strike;             /* node to kill while the next request runs, or -1 */
    double delay_us;        /* without a fault library: how long after sending it, adjusted to straddle the commit */
    char fault_lib[PATH_MAX];   /* or empty */
    long commit_calls;      /* how many calls the last commit took */
    pthread_mutex_t mu;     /* overlapping clients */
    int printed;
    atomic_int differences;
    atomic_long requests, compared, echoed;
    long kills_idle, kills_running, kills_answered, kills_applied, kills_undone, kills_reading;
    long replayed, lost, shared_names;
} g = { .strike = -1, .mu = PTHREAD_MUTEX_INITIALIZER };

static void die(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    fflush(stdout);
    fprintf(stderr, "ring: ");
    vfprintf(stderr, fmt, ap);
    fprintf(stderr, "\nring: its files are in %s\n", g.dir);
    va_end(ap);
    g.differences++;
    exit(2);
}

static void *must(void *p) {
    if (!p) { fprintf(stderr, "ring: out of memory\n"); abort(); }
    return p;
}

static char *copy_bytes(const void *p, size_t n) {
    char *s = must(malloc(n + 1));
    if (n) memcpy(s, p, n);
    s[n] = '\0';
    return s;
}

static char *copy_text(const char *s) { return copy_bytes(s, strlen(s)); }

static RingDb *ring_db(sqlite3 *p) {
    uint64_t magic = 0;
    if (g.on && p) memcpy(&magic, p, sizeof magic);
    return magic == DB_MAGIC ? (RingDb *)p : NULL;
}

static RingStmt *ring_stmt(sqlite3_stmt *p) {
    uint64_t magic = 0;
    if (g.on && p) memcpy(&magic, p, sizeof magic);
    return magic == STMT_MAGIC ? (RingStmt *)p : NULL;
}

/* ---- Results ------------------------------------------------------------- */

static void result_free(Result *r) {
    for (int i = 0; i < r->nrows * r->ncols; i++) free(r->cells[i].bytes);
    for (int i = 0; r->names && i < r->ncols; i++) free(r->names[i]);
    free(r->cells);
    free(r->names);
    free(r->message);
    memset(r, 0, sizeof *r);
}

static Result result_copy(const Result *r) {
    Result c = *r;
    size_t n = (size_t)r->nrows * (size_t)r->ncols;
    c.message = r->message ? copy_text(r->message) : NULL;
    c.names = r->names ? must(calloc((size_t)r->ncols + 1, sizeof *c.names)) : NULL;
    for (int i = 0; c.names && i < r->ncols; i++) c.names[i] = copy_text(r->names[i]);
    c.cells = must(calloc(n + 1, sizeof *c.cells));
    for (size_t i = 0; i < n; i++) {
        c.cells[i] = r->cells[i];
        if (r->cells[i].bytes) c.cells[i].bytes = copy_bytes(r->cells[i].bytes, (size_t)r->cells[i].n);
    }
    return c;
}

/* The cells of a new row. */
static Cell *result_row(Result *r, size_t *cap) {
    size_t used = (size_t)r->nrows * (size_t)r->ncols, need = used + (size_t)r->ncols + 1;
    if (need > *cap) {
        *cap = need * 2;
        r->cells = must(realloc(r->cells, *cap * sizeof *r->cells));
    }
    memset(r->cells + used, 0, (need - used) * sizeof *r->cells);
    r->nrows++;
    return r->cells + used;
}

static uint64_t bits_of(double d) { uint64_t u; memcpy(&u, &d, sizeof u); return u; }

static bool cell_same(const Cell *a, const Cell *b) {
    if (a->type != b->type || a->subtype != b->subtype) return false;
    if (a->type == SQLITE_INTEGER) return a->i == b->i;
    if (a->type == SQLITE_FLOAT) return bits_of(a->d) == bits_of(b->d);
    if (a->type == SQLITE_NULL) return true;
    return a->n == b->n && (a->n == 0 || !memcmp(a->bytes, b->bytes, (size_t)a->n));
}

static void put_cell(StrBuf *b, const Cell *c) {
    if (c->subtype) sb_printf(b, "(subtype %c) ", (char)c->subtype);
    switch (c->type) {
    case SQLITE_NULL: sb_append(b, "NULL"); return;
    case SQLITE_INTEGER: sb_printf(b, "%" PRId64, c->i); return;
    case SQLITE_FLOAT: sb_printf(b, "REAL %.17g (%016" PRIx64 ")", c->d, bits_of(c->d)); return;
    }
    bool plain = c->type == SQLITE_TEXT;
    for (int i = 0; i < c->n && plain; i++) plain = (unsigned char)c->bytes[i] >= 32 && (unsigned char)c->bytes[i] < 127;
    if (plain) { sb_printf(b, "'%.*s'", c->n, c->bytes); return; }
    sb_append(b, c->type == SQLITE_TEXT ? "TEXT x'" : "x'");
    for (int i = 0; i < c->n; i++) sb_printf(b, "%02x", (unsigned char)c->bytes[i]);
    sb_append(b, "'");
}

static void put_result(StrBuf *b, const Result *r) {
    if (r->rc != SQLITE_OK) sb_printf(b, "error %d: %s", r->rc, r->message ? r->message : "");
    else sb_printf(b, "%d rows of %d columns, changes=%d", r->nrows, r->ncols, r->changes);
    sb_printf(b, ", transaction %s", r->open ? "open" : "closed");
}

/* ---- The library --------------------------------------------------------- */

static void read_cell(sqlite3_stmt *s, int c, Cell *out) {
    out->type = sqlite3_column_type(s, c);
    out->subtype = sqlite3_column_subtype(s, c);
    if (out->subtype == DB_SUBTYPE_ENUM || out->type == SQLITE_NULL) out->subtype = DB_SUBTYPE_NONE;  /* plain text to the daemon */
    if (out->type == SQLITE_INTEGER) out->i = sqlite3_column_int64(s, c);
    else if (out->type == SQLITE_FLOAT) out->d = sqlite3_column_double(s, c);
    else if (out->type != SQLITE_NULL) {
        const void *p = out->type == SQLITE_TEXT ? (const void *)sqlite3_column_text(s, c) : sqlite3_column_blob(s, c);
        out->n = sqlite3_column_bytes(s, c);
        out->bytes = copy_bytes(p, (size_t)out->n);
    }
}

static void lib_run(sqlite3 *db, const char *sql, Result *r) {
    memset(r, 0, sizeof *r);
    sqlite3_stmt *s = NULL;
    size_t cap = 0;
    int rc = sqlite3_prepare_v2(db, sql, -1, &s, NULL);
    if (rc == SQLITE_OK && s) {
        r->ncols = sqlite3_column_count(s);
        r->names = must(calloc((size_t)r->ncols + 1, sizeof *r->names));
        for (int c = 0; c < r->ncols; c++) {
            const char *name = sqlite3_column_name(s, c);
            r->names[c] = copy_text(name ? name : "");
        }
        while ((rc = sqlite3_step(s)) == SQLITE_ROW) {
            Cell *row = result_row(r, &cap);
            for (int c = 0; c < r->ncols; c++) read_cell(s, c, &row[c]);
        }
        if (rc == SQLITE_DONE) rc = SQLITE_OK;
    }
    char *message = rc != SQLITE_OK ? copy_text(sqlite3_errmsg(db)) : NULL;
    if (rc != SQLITE_OK) result_free(r);
    sqlite3_finalize(s);
    r->rc = rc;
    r->message = message;
    r->changes = sqlite3_changes(db);
    r->open = !sqlite3_get_autocommit(db);
}

/* ---- JSON ---------------------------------------------------------------- */

typedef struct {
    char kind;              /* { [ " # t f n */
    const char *at;         /* its text */
    int len;
    int next;               /* the node after it and all it holds */
} JNode;

typedef struct { const char *p, *end; JNode *n; int len, cap; bool bad; } Json;

/* The length of the UTF-8 character at p, or 0 if it is not one. */
static int utf8_len(const unsigned char *p, const unsigned char *end) {
    if (p[0] < 0x80) return 1;
    int n = p[0] >= 0xC2 && p[0] < 0xE0 ? 2 : (p[0] & 0xF0) == 0xE0 ? 3 : p[0] >= 0xF0 && p[0] < 0xF5 ? 4 : 0;
    if (!n || end - p < n) return 0;
    for (int i = 1; i < n; i++) if ((p[i] & 0xC0) != 0x80) return 0;
    if ((p[0] == 0xE0 && p[1] < 0xA0) || (p[0] == 0xED && p[1] > 0x9F) ||
        (p[0] == 0xF0 && p[1] < 0x90) || (p[0] == 0xF4 && p[1] > 0x8F)) return 0;
    return n;
}

static bool is_utf8(const char *s, int n) {
    const unsigned char *p = (const unsigned char *)s, *end = p + n;
    for (int k; p < end; p += k) if (!(k = utf8_len(p, end))) return false;
    return true;
}

static void json_space(Json *j) { while (j->p < j->end && strchr(" \t\r\n", *j->p) && *j->p) j->p++; }

static void json_node(Json *j, int depth) {
    json_space(j);
    if (j->bad || j->p >= j->end || depth > 60) { j->bad = true; return; }
    if (j->len == j->cap) {
        j->cap = j->cap ? j->cap * 2 : 256;
        j->n = must(realloc(j->n, (size_t)j->cap * sizeof *j->n));
    }
    int me = j->len++;
    const char *start = j->p;
    char c = *j->p, kind = c;
    if (c == '{' || c == '[') {
        char close = c == '{' ? '}' : ']';
        j->p++;
        json_space(j);
        for (bool first = true; !j->bad && j->p < j->end && *j->p != close; first = false) {
            if (!first) {
                if (*j->p != ',') { j->bad = true; break; }
                j->p++;
            }
            json_node(j, depth + 1);
            json_space(j);
            if (c == '{') {
                if (j->p >= j->end || *j->p != ':') { j->bad = true; break; }
                j->p++;
                json_node(j, depth + 1);
                json_space(j);
            }
        }
        if (j->p >= j->end) j->bad = true;
        else j->p++;
    } else if (c == '"') {
        for (j->p++; j->p < j->end && *j->p != '"';) {
            if ((unsigned char)*j->p < 32) { j->bad = true; return; }
            if (*j->p == '\\') { j->p += 2; continue; }
            int k = utf8_len((const unsigned char *)j->p, (const unsigned char *)j->end);
            if (!k) { j->bad = true; return; }
            j->p += k;
        }
        if (j->p >= j->end) j->bad = true;
        else j->p++;
    } else {
        while (j->p < j->end && !strchr(",]} \t\r\n", *j->p)) j->p++;
        size_t n = (size_t)(j->p - start);
        if (!((n == 4 && !memcmp(start, "true", 4)) || (n == 4 && !memcmp(start, "null", 4)) ||
              (n == 5 && !memcmp(start, "false", 5)))) {
            kind = '#';
            char *stop = NULL;
            if ((*start != '-' && !isdigit((unsigned char)*start)) || (strtod(start, &stop), stop != j->p)) j->bad = true;
        }
    }
    j->n[me] = (JNode){ kind, start, (int)(j->p - start), j->len };
}

/* False if it is not valid JSON in valid UTF-8. The text must end with a NUL and outlive the nodes. */
static bool json_parse(Json *j, const char *text, size_t len) {
    memset(j, 0, sizeof *j);
    j->p = text;
    j->end = text + len;
    json_node(j, 0);
    json_space(j);
    return !j->bad && j->p == j->end;
}

/* The member `key` of the object `at`, or -1. */
static int json_get(const Json *j, int at, const char *key) {
    if (at < 0 || j->n[at].kind != '{') return -1;
    size_t len = strlen(key);
    for (int i = at + 1; i < j->n[at].next; i = j->n[i + 1].next) {
        if ((size_t)j->n[i].len == len + 2 && !memcmp(j->n[i].at + 1, key, len)) return i + 1;
    }
    return -1;
}

static unsigned hex4(const char *p) {
    char t[5] = { p[0], p[1], p[2], p[3], 0 };
    return (unsigned)strtoul(t, NULL, 16);
}

/* The string in a node. *n gets its length, which may count NULs. */
static char *json_text(const Json *j, int at, int *n) {
    StrBuf b;
    sb_init(&b);
    sb_append_mem(&b, "", 0);
    if (at >= 0 && j->n[at].kind == '"') {
        const char *p = j->n[at].at + 1, *end = j->n[at].at + j->n[at].len - 1;
        while (p < end) {
            if (*p != '\\') { sb_append_ch(&b, *p++); continue; }
            char c = p[1];
            p += 2;
            if (c != 'u') {
                const char *from = "nrtbf", *to = "\n\r\t\b\f", *hit = strchr(from, c);
                sb_append_ch(&b, hit ? to[hit - from] : c);
                continue;
            }
            unsigned u = hex4(p);
            p += 4;
            if (u >= 0xD800 && u < 0xDC00 && end - p >= 6 && p[0] == '\\' && p[1] == 'u') {
                u = 0x10000 + ((u - 0xD800) << 10) + (hex4(p + 2) - 0xDC00);
                p += 6;
            }
            if (u < 0x80) sb_append_ch(&b, (char)u);
            else {
                int more = u < 0x800 ? 1 : u < 0x10000 ? 2 : 3;
                sb_append_ch(&b, (char)((0xF00 >> more) | (u >> (6 * more))));
                while (more-- > 0) sb_append_ch(&b, (char)(0x80 | ((u >> (6 * more)) & 63)));
            }
        }
    }
    if (n) *n = (int)b.len;
    return b.data;
}

static bool json_is(const Json *j, int at, const char *text) {
    size_t len = strlen(text);
    return at >= 0 && j->n[at].kind == '"' && (size_t)j->n[at].len == len + 2 && !memcmp(j->n[at].at + 1, text, len);
}

static void json_quote(StrBuf *b, const char *s) {
    sb_append_ch(b, '"');
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (c < 32) { sb_printf(b, "\\u%04x", c); continue; }
        if (c == '"' || c == '\\') sb_append_ch(b, '\\');
        sb_append_ch(b, (char)c);
    }
    sb_append_ch(b, '"');
}

static const char BASE64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static void put_base64(StrBuf *b, const char *bytes, int n) {
    const unsigned char *p = (const unsigned char *)bytes;
    for (int i = 0; i < n; i += 3) {
        unsigned v = (unsigned)p[i] << 16 | (i + 1 < n ? (unsigned)p[i + 1] << 8 : 0) | (i + 2 < n ? p[i + 2] : 0);
        char t[4] = { BASE64[v >> 18], BASE64[v >> 12 & 63], i + 1 < n ? BASE64[v >> 6 & 63] : '=', i + 2 < n ? BASE64[v & 63] : '=' };
        sb_append_mem(b, t, 4);
    }
}

static char *from_base64(const char *s, int *n) {
    char *out = must(malloc(strlen(s) + 1));
    unsigned acc = 0;
    int bits = 0;
    *n = 0;
    for (const char *hit; *s && (hit = strchr(BASE64, *s)); s++) {
        acc = acc << 6 | (unsigned)(hit - BASE64);
        bits += 6;
        if (bits >= 8) { bits -= 8; out[(*n)++] = (char)(acc >> bits); }
    }
    out[*n] = '\0';
    return out;
}

/* ---- Differences --------------------------------------------------------- */

static void difference(const RingDb *db, const char *sql, const char *what, const char *ring, const char *lib) {
    g.differences++;
    pthread_mutex_lock(&g.mu);
    if (g.printed++ < g.opt.max_print) {
        printf("\n[RING DIFFERENCE #%d] round=%d database=%s: %s\n  SQL: %s\n", g.printed, g.round, db->file->name, what, sql);
        if (ring) printf("  %-8s %.3000s\n", g.opt.kind == RING_CLIENT ? "client:" : "daemon:", ring);
        if (lib) printf("  library: %.3000s\n", lib);
        fflush(stdout);
    }
    pthread_mutex_unlock(&g.mu);
}

static bool starts_with(const char *sql, const char *word) {
    while (isspace((unsigned char)*sql)) sql++;
    size_t n = strlen(word);
    return !strncasecmp(sql, word, n) && !isalnum((unsigned char)sql[n]) && sql[n] != '_';
}

static bool counts_changes(const char *sql) {
    return starts_with(sql, "INSERT") || starts_with(sql, "UPDATE") || starts_with(sql, "DELETE") || starts_with(sql, "REPLACE");
}

/* Whether a statement may change the database, by itself or by ending a transaction. */
static bool may_write(const char *sql) {
    static const char *const reads[] = { "SELECT", "VALUES", "EXPLAIN", "PRAGMA", "BEGIN", "SAVEPOINT", "ROLLBACK" };
    for (size_t i = 0; i < sizeof reads / sizeof *reads; i++) if (starts_with(sql, reads[i])) return false;
    return true;
}

/* Bit for bit. Reports the first difference. */
static bool same_as_library(RingDb *db, const char *sql, const Result *ring, const Result *lib) {
    g.compared++;
    StrBuf a, b;
    sb_init(&a);
    sb_init(&b);
    const char *what = NULL;
    bool ok = ring->rc == SQLITE_OK;
    if ((ring->rc & 0xff) != (lib->rc & 0xff) || (!ok && strcmp(ring->message, lib->message))) what = "another outcome";
    else if (ring->open != lib->open) what = "a transaction is open in only one of them";
    else if (ok && (ring->nrows != lib->nrows || ring->ncols != lib->ncols)) what = "another number of rows or columns";
    else if (ok && counts_changes(sql) && ring->changes != lib->changes) what = "another number of changes";
    if (what) {
        put_result(&a, ring);
        put_result(&b, lib);
    }
    for (int i = 0; !what && ok && i < lib->ncols; i++) {
        if (!strcmp(ring->names[i], lib->names[i])) continue;
        what = "another column name";
        sb_append(&a, ring->names[i]);
        sb_append(&b, lib->names[i]);
    }
    for (int i = 0; !what && ok && i < lib->nrows * lib->ncols; i++) {
        if (cell_same(&ring->cells[i], &lib->cells[i])) continue;
        what = "another value";
        sb_printf(&a, "row %d, column %d: ", i / lib->ncols, i % lib->ncols);
        sb_append(&b, a.data);
        put_cell(&a, &ring->cells[i]);
        put_cell(&b, &lib->cells[i]);
    }
    if (what) difference(db, sql, what, a.data, b.data);
    sb_free(&a);
    sb_free(&b);
    return !what;
}

/* ---- Processes ----------------------------------------------------------- */

static int free_port(void) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in sa = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t len = sizeof sa;
    if (fd < 0 || bind(fd, (struct sockaddr *)&sa, sizeof sa) || getsockname(fd, (struct sockaddr *)&sa, &len)) die("no free port");
    close(fd);
    return ntohs(sa.sin_port);
}

/* `fault` is the file with the daemon's FaultPlan, or NULL. */
static pid_t spawn(char *const argv[], const char *log, const char *fault) {
    fflush(NULL);
    pid_t pid = fork();
    if (pid < 0) die("fork: %s", strerror(errno));
    if (pid) return pid;
#if defined(__linux__)
    prctl(PR_SET_PDEATHSIG, SIGKILL);
#endif
    int out = open(log, O_WRONLY | O_CREAT | O_APPEND, 0600), in = open("/dev/null", O_RDONLY);
    dup2(in, 0);
    dup2(out, 1);
    dup2(out, 2);
    for (int fd = 3; fd < 1024; fd++) close(fd);
    if (fault) { setenv(FAULT_FILE_ENV, fault, 1); setenv("LD_PRELOAD", g.fault_lib, 1); }
    execvp(argv[0], argv);
    fprintf(stderr, "%s: %s\n", argv[0], strerror(errno));
    _exit(127);
}

static void set_timeout(int fd, int sec) {
    struct timeval tv = { .tv_sec = sec };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
}

/* The status of a GET, or 0 if there is no answer. */
static int http_get(int port, const char *path) {
    int fd = connect_tcp((uint16_t)port), status = 0;
    if (fd < 0) return 0;
    set_timeout(fd, 5);
    char req[200];
    int n = snprintf(req, sizeof req, "GET %s HTTP/1.1\r\nHost: ring\r\nConnection: close\r\n\r\n", path);
    HttpResp r;
    if (write_all(fd, req, (size_t)n) && read_http_response(fd, &r) == 0) { status = r.status; http_resp_free(&r); }
    close(fd);
    return status;
}

/* Ends the run if a process ended that nobody killed. */
static void must_run(pid_t pid, const char *what) {
    int status = 0;
    if (waitpid(pid, &status, WNOHANG) != pid) return;
    if (WIFSIGNALED(status)) die("%s died of signal %d by itself", what, WTERMSIG(status));
    die("%s exited with status %d by itself", what, WEXITSTATUS(status));
}

static void node_start(int i) {
    Node *n = &g.node[i];
    char listen[40], dir[320], log[320], id[8], peers[400], s3[200];
    snprintf(listen, sizeof listen, "127.0.0.1:%d", n->port);
    snprintf(dir, sizeof dir, "%s/node%d", g.dir, i);
    snprintf(log, sizeof log, "%s/node%d.log", g.dir, i);
    snprintf(id, sizeof id, "%d", i + 1);
    snprintf(s3, sizeof s3, "s3://ring/db?endpoint=http://127.0.0.1:%d&access_key=AKIAEXAMPLE&secret_key=ring", g.s3.port);
    mkdir(dir, 0700);
    char *argv[40];
    int c = 0;
#define ARG(x) (argv[c++] = (char *)(uintptr_t)(x))
    ARG(g.opt.bin); ARG("-q"); ARG("--listen"); ARG(listen); ARG("--workers"); ARG("2");
    /* The same secret after a restart: a baton from before it must still be refused. */
    ARG("--baton-secret"); ARG("ring"); ARG("--idle-tx-ms"); ARG("600000");
    if (g.opt.s3) { ARG("--s3"); ARG(s3); } else { ARG("--data-dir"); ARG(dir); }
    if (g.opt.raft) {
        size_t len = 0;
        for (int k = 0; k < g.nodes; k++) {
            len += (size_t)snprintf(peers + len, sizeof peers - len, "%s%d=127.0.0.1:%d|http://127.0.0.1:%d",
                                    k ? "," : "", k + 1, g.node[k].raft_port, g.node[k].port);
        }
        ARG("--raft-id"); ARG(id); ARG("--raft-dir"); ARG(dir); ARG("--raft-peers"); ARG(peers);
        ARG("--raft-flush-ms"); ARG("200");
    }
#undef ARG
    argv[c] = NULL;
    n->starts++;
    char plan[320];
    snprintf(plan, sizeof plan, "%s/node%d.fault", g.dir, i);
    if (g.fault_lib[0] && !n->fault) {
        int fd = open(plan, O_RDWR | O_CREAT, 0600);
        void *p = MAP_FAILED;
        if (fd >= 0 && !ftruncate(fd, sizeof *n->fault)) p = mmap(NULL, sizeof *n->fault, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        if (p == MAP_FAILED) die("%s: %s", plan, strerror(errno));
        close(fd);
        n->fault = p;
    }
    if (n->fault) atomic_store(&n->fault->kill_at, 0);
    n->pid = spawn(argv, log, n->fault ? plan : NULL);
    double until = now_sec() + START_SEC;
    while (http_get(n->port, "/healthz") != 200) {
        must_run(n->pid, "sqlite-mvccd");
        if (now_sec() > until) die("sqlite-mvccd did not start within %d seconds", START_SEC);
        usleep(2000);
    }
}

/* The node that leads, or -1 while there is none. */
static int leader(void) {
    if (!g.opt.raft) return 0;
    for (int i = 0; i < g.nodes; i++) if (http_get(g.node[i].port, "/readyz?role=leader") == 200) return i;
    return -1;
}

static void wait_for_leader(void) {
    double until = now_sec() + GIVE_UP_SEC;
    while (leader() < 0) {
        for (int i = 0; i < g.nodes; i++) must_run(g.node[i].pid, "sqlite-mvccd");
        if (now_sec() > until) die("the cluster had no leader for %d seconds", GIVE_UP_SEC);
        usleep(10000);
    }
}

/* SIGKILL, then a new process on the same files. */
static void strike(int i) {
    kill(g.node[i].pid, SIGKILL);
    waitpid(g.node[i].pid, NULL, 0);
    if (g.opt.s3 && !g.opt.raft) {
        /* What the dead daemon had already sent still arrives. */
        for (int quiet = 0; quiet < 3; usleep(1000)) quiet = atomic_load(&g.s3.open_conns) ? 0 : quiet + 1;
    }
    node_start(i);
}

static void bridge_start(void) {
    char script[400], port[12], log[320];
    snprintf(script, sizeof script, "%s", __FILE__);
    char *slash = strrchr(script, '/');
    snprintf(slash ? slash + 1 : script, 40, "fuzz_ring_client.mjs");
    snprintf(log, sizeof log, "%s/client.log", g.dir);
    g.bridge_port = free_port();
    snprintf(port, sizeof port, "%d", g.bridge_port);
    char *argv[] = { "node", script, port, NULL };
    g.bridge = spawn(argv, log, NULL);
    double until = now_sec() + START_SEC;
    for (int fd; (fd = connect_tcp((uint16_t)g.bridge_port)) < 0 || close(fd); usleep(5000)) {
        must_run(g.bridge, "the JavaScript client");
        if (now_sec() > until) die("the JavaScript client did not start within %d seconds", START_SEC);
    }
}

static int remove_entry(const char *path, const struct stat *st, int flag, struct FTW *ftw) {
    (void)st; (void)flag; (void)ftw;
    return remove(path);
}

static void stop_all(void) {
    if (!g.on) return;
    g.on = false;
    for (int i = 0; i < g.nodes; i++) {
        if (g.node[i].pid <= 0) continue;
        kill(g.node[i].pid, SIGKILL);
        waitpid(g.node[i].pid, NULL, 0);
    }
    if (g.bridge > 0) { kill(g.bridge, SIGKILL); waitpid(g.bridge, NULL, 0); }
    if (g.opt.s3) s3_server_stop(&g.s3);
    if (g.differences) printf("The ring's files are in %s\n", g.dir);
    else nftw(g.dir, remove_entry, 16, FTW_DEPTH | FTW_PHYS);
}

/* ---- Sending ------------------------------------------------------------- */

/* Waits until the daemon has killed itself, or has answered without getting that far. */
static void wait_for_fault(const Node *n, int fd) {
    double until = now_sec() + 5;
    siginfo_t end = { 0 };
    while (now_sec() < until) {
        if (waitid(P_PID, (id_t)n->pid, &end, WEXITED | WNOHANG | WNOWAIT) == 0 && end.si_pid == n->pid) return;
        struct pollfd p = { .fd = fd, .events = POLLIN };
        char byte;
        if (poll(&p, 1, 1) > 0 && recv(fd, &byte, 1, MSG_PEEK) > 0) return;
    }
}

/* Sends a request on the connection's socket. If a kill is due, it falls while the request runs. */
static bool send_now(RingDb *db, const StrBuf *b) {
    g.requests++;
    if (g.strike < 0) return write_all(db->fd, b->data, b->len);
    int target = g.strike;
    Node *n = &g.node[target];
    g.strike = -1;
    if (n->fault) {
        long in = 1 + (long)rng_u64(&g.rng, (uint64_t)g.commit_calls + 1);
        atomic_store(&n->fault->cut_percent, rng_prob(&g.rng, 1, 2) ? 0 : (int)rng_u64(&g.rng, 100));
        atomic_store(&n->fault->kill_at, atomic_load(&n->fault->calls) + in);
    }
    bool sent = write_all(db->fd, b->data, b->len);
    if (n->fault) wait_for_fault(n, db->fd);
    else {
        double until = now_sec() + g.delay_us * (0.25 + 1.5 * (double)rng_u64(&g.rng, 1000) / 1000) * 1e-6;
        while (now_sec() < until) { }
    }
    strike(target);
    return sent;
}

static void hang_up(RingDb *db) {
    if (db->fd >= 0) close(db->fd);
    db->fd = -1;
}

/* One line to the JavaScript client, and its answer. */
static bool ask_bridge(RingDb *db, const StrBuf *line, StrBuf *answer) {
    if (db->fd < 0) {
        db->fd = connect_tcp((uint16_t)g.bridge_port);
        if (db->fd < 0) { must_run(g.bridge, "the JavaScript client"); die("cannot reach the JavaScript client"); }
        set_timeout(db->fd, 2 * GIVE_UP_SEC);
    }
    if (!send_now(db, line)) die("the JavaScript client hung up");
    sb_reset(answer);
    for (;;) {
        char buf[65536];
        ssize_t n = read(db->fd, buf, sizeof buf);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) { must_run(g.bridge, "the JavaScript client"); die("the JavaScript client gave no answer to %.500s", line->data); }
        sb_append_mem(answer, buf, (size_t)n);
        if (buf[n - 1] == '\n') return true;
    }
}

/* POSTs a pipeline. False if no answer came. */
static bool ask_daemon(RingDb *db, const StrBuf *body, StrBuf *answer) {
    if (db->starts != g.node[db->node].starts) hang_up(db);
    if (db->fd < 0) {
        db->starts = g.node[db->node].starts;
        db->fd = connect_tcp((uint16_t)g.node[db->node].port);
        if (db->fd < 0) {
            must_run(g.node[db->node].pid, "sqlite-mvccd");
            db->node = (db->node + 1) % g.nodes;
            return false;
        }
        set_timeout(db->fd, GIVE_UP_SEC);
    }
    StrBuf req;
    sb_init(&req);
    sb_printf(&req, "POST /v1/dbs/%s/pipeline HTTP/1.1\r\nHost: ring\r\nContent-Type: application/json\r\n%sContent-Length: %zu\r\n\r\n",
              db->file->name, g.opt.raft ? "X-MVCC-Consistency: strong\r\n" : "", body->len);
    sb_append_mem(&req, body->data, body->len);
    HttpResp r = { 0 };
    bool ok = send_now(db, &req) && read_http_response(db->fd, &r) == 0;
    const char *length = ok ? strcasestr(r.headers, "Content-Length:") : NULL;
    ok = length && strtoull(length + 15, NULL, 10) == r.body_len;   /* or it was cut off */
    sb_free(&req);
    if (!ok) {
        http_resp_free(&r);
        hang_up(db); must_run(g.node[db->node].pid, "sqlite-mvccd"); return false; }
    sb_reset(answer);
    sb_append_mem(answer, r.body, r.body_len);
    http_resp_free(&r);
    return true;
}

/* ---- Answers ------------------------------------------------------------- */

static bool one_of(const Json *j, int at, const char *const *codes) {
    for (; *codes; codes++) if (json_is(j, at, *codes)) return true;
    return false;
}

static Sent sent_of(const Json *j, int code) {
    static const char *const lost[] = { "SESSION_EXPIRED", "INVALID_BATON", "TX_LOST", NULL };
    static const char *const away[] = { "NOT_LEADER", "SHUTTING_DOWN", "COMMIT_UNKNOWN", "UNREACHABLE", "BROKE_OFF", "NO_ANSWER", NULL };
    return one_of(j, code, lost) ? LOST : one_of(j, code, away) ? UNAVAILABLE : ANSWERED;
}

static void tagged_cell(const Json *j, int at, Cell *c) {
    int type = json_get(j, at, "type"), value = json_get(j, at, "value"), base64 = json_get(j, at, "base64");
    c->type = SQLITE_NULL;
    if (json_is(j, type, "null")) return;
    if (json_is(j, type, "integer")) { c->type = SQLITE_INTEGER; c->i = strtoll(j->n[value].at + 1, NULL, 10); return; }
    if (json_is(j, type, "boolean")) {
        c->type = SQLITE_INTEGER;
        c->subtype = DB_SUBTYPE_BOOL;
        c->i = j->n[value].kind == 't';
        return;
    }
    if (json_is(j, type, "float")) {
        c->type = SQLITE_FLOAT;
        c->d = json_is(j, value, "Infinity") ? HUGE_VAL : json_is(j, value, "-Infinity") ? -HUGE_VAL : strtod(j->n[value].at, NULL);
        return;
    }
    c->type = json_is(j, type, "blob") ? SQLITE_BLOB : SQLITE_TEXT;
    if (base64 >= 0) {
        char *s = json_text(j, base64, NULL);
        c->bytes = from_base64(s, &c->n);
        free(s);
    } else if (json_is(j, type, "text") || json_is(j, type, "uuid")) {
        if (json_is(j, type, "uuid")) c->subtype = DB_SUBTYPE_UUID;
        c->bytes = json_text(j, value, &c->n);
    } else if (json_is(j, type, "json") || json_is(j, type, "array")) {
        c->subtype = json_is(j, type, "json") ? DB_SUBTYPE_JSON : DB_SUBTYPE_ARRAY;
        c->bytes = copy_bytes(j->n[value].at, (size_t)(c->n = j->n[value].len));
    } else die("a value of an unknown type: %.*s", j->n[at].len, j->n[at].at);
}

static void read_error(const Json *j, int error, Result *r) {
    int code = json_get(j, error, "sqlite_code");
    r->rc = code >= 0 ? atoi(j->n[code].at) : SQLITE_ERROR;
    r->message = json_text(j, json_get(j, error, "message"), NULL);
}

/* The answer to a pipeline whose last request was the statement. */
static Sent read_pipeline(RingDb *db, const Json *j, int at, Result *r) {
    int results = json_get(j, at, "results"), error = json_get(j, at, "error"), baton = json_get(j, at, "baton");
    free(db->baton);
    db->baton = baton >= 0 && j->n[baton].kind == '"' ? json_text(j, baton, NULL) : NULL;
    r->open = db->baton != NULL;
    int last = -1;
    for (int i = results + 1; results >= 0 && i < j->n[results].next; i = j->n[i].next) last = i;
    if (error < 0 || j->n[error].kind != '{') error = json_get(j, last, "error");
    if (error >= 0) {
        read_error(j, error, r);
        return sent_of(j, json_get(j, error, "code"));
    }
    int cols = json_get(j, last, "cols"), rows = json_get(j, last, "rows"), changes = json_get(j, last, "affected_row_count");
    if (cols < 0 || rows < 0 || changes < 0) die("an answer that is no result: %.500s", j->n[at].at);
    r->changes = atoi(j->n[changes].at);
    for (int i = cols + 1; i < j->n[cols].next; i = j->n[i].next) r->ncols++;
    r->names = must(calloc((size_t)r->ncols + 1, sizeof *r->names));
    for (int i = cols + 1, c = 0; i < j->n[cols].next; i = j->n[i].next) r->names[c++] = json_text(j, json_get(j, i, "name"), NULL);
    size_t cap = 0;
    for (int row = rows + 1; row < j->n[rows].next; row = j->n[row].next) {
        Cell *cells = result_row(r, &cap);
        int c = 0;
        for (int i = row + 1; i < j->n[row].next; i = j->n[i].next, c++) {
            if (c < r->ncols) tagged_cell(j, i, &cells[c]);
        }
        if (c != r->ncols) die("a row with %d values for %d columns: %.500s", c, r->ncols, j->n[row].at);
    }
    return ANSWERED;
}

/* `args` is a JSON list of tagged values, or NULL. */
static void put_pipeline(const RingDb *db, const char *sql, const char *args, StrBuf *b) {
    sb_append(b, "{");
    if (db->baton) { sb_append(b, "\"baton\":"); json_quote(b, db->baton); sb_append(b, ","); }
    sb_append(b, "\"requests\":[");
    if (db->foreign_keys && !db->baton) sb_append(b, "{\"type\":\"execute\",\"stmt\":{\"sql\":\"PRAGMA foreign_keys=ON\"}},");
    sb_append(b, "{\"type\":\"execute\",\"stmt\":{\"sql\":");
    json_quote(b, sql);
    if (args) sb_printf(b, ",\"args\":%s", args);
    sb_append(b, "}}]}");
}

static Sent send_daemon(RingDb *db, const char *sql, const char *args, Result *r) {
    memset(r, 0, sizeof *r);
    StrBuf body, answer;
    sb_init(&body);
    sb_init(&answer);
    put_pipeline(db, sql, args, &body);
    Sent sent = UNAVAILABLE;
    Json j = { 0 };
    if (ask_daemon(db, &body, &answer)) {
        if (json_parse(&j, answer.data, answer.len)) sent = read_pipeline(db, &j, 0, r);
        else {
            difference(db, sql, "the answer is not valid JSON", answer.data, NULL);
            sent = ANSWERED;
            r->rc = SQLITE_ERROR;
            r->message = copy_text("the answer is not valid JSON");
        }
    }
    free(j.n);
    sb_free(&body);
    sb_free(&answer);
    return sent;
}

/* ---- The JavaScript client ----------------------------------------------- */

/* fuzz_ring_client.mjs gives a value as ["n", bits], ["s", text], ["b", hex], ["z"], ["true"],
 * ["false"], or ["j", text] for what the client made of JSON. */

/* Whether the client made of a JSON column what JavaScript makes of its text. */
static bool js_same_json(RingDb *db, const Json *j, int at, const Cell *want) {
    StrBuf line, answer;
    sb_init(&line);
    sb_init(&answer);
    sb_append(&line, "{\"op\":\"json\",\"text\":");
    json_quote(&line, want->bytes);
    sb_append(&line, "}\n");
    ask_bridge(db, &line, &answer);
    bool same = answer.len == (size_t)j->n[at].len + 1 && !memcmp(answer.data, j->n[at].at, answer.len - 1);
    sb_free(&line);
    sb_free(&answer);
    return same;
}

static bool js_same(RingDb *db, const Json *j, int at, const Cell *want, StrBuf *got) {
    int tag = at + 1, value = j->n[tag].next;
    sb_append_mem(got, j->n[at].at, (size_t)(j->n[at].len < 200 ? j->n[at].len : 200));
    if (want->subtype == DB_SUBTYPE_JSON || want->subtype == DB_SUBTYPE_ARRAY) return js_same_json(db, j, at, want);
    if (want->subtype == DB_SUBTYPE_BOOL) return json_is(j, tag, want->i ? "true" : "false");
    if (want->type == SQLITE_NULL) return json_is(j, tag, "z");
    if (want->type == SQLITE_INTEGER || want->type == SQLITE_FLOAT) {
        double d = want->type == SQLITE_FLOAT ? want->d : (double)want->i;
        char text[32];
        if (want->type == SQLITE_INTEGER && (want->i > 9007199254740991 || want->i < -9007199254740991)) {
            snprintf(text, sizeof text, "%" PRId64, want->i);
            return json_is(j, tag, "s") && json_is(j, value, text);
        }
        snprintf(text, sizeof text, "%016" PRIx64, bits_of(d));
        return json_is(j, tag, "n") && json_is(j, value, text);
    }
    if (!json_is(j, tag, want->type == SQLITE_TEXT ? "s" : "b")) return false;
    int n = 0;
    char *s = json_text(j, value, &n);
    bool same;
    if (want->type == SQLITE_BLOB) {
        same = n == 2 * want->n;
        for (int i = 0; same && i < want->n; i++) {
            char hex[3];
            snprintf(hex, sizeof hex, "%02x", (unsigned char)want->bytes[i]);
            same = !memcmp(s + 2 * i, hex, 2);
        }
    } else if (is_utf8(want->bytes, want->n)) {
        same = n == want->n && !memcmp(s, want->bytes, (size_t)n);
    } else {
        same = strstr(s, "\xEF\xBF\xBD") != NULL;   /* a JavaScript string cannot hold it */
    }
    free(s);
    return same;
}

/* Compares an answer of the JavaScript client with the library's, as far as the client can show it. */
static bool client_same(RingDb *db, const char *sql, const Json *j, const Result *lib) {
    g.compared++;
    StrBuf got, want;
    sb_init(&got);
    sb_init(&want);
    const char *what = NULL;
    int error = json_get(j, 0, "error"), rows = json_get(j, 0, "rows"), row = rows + 1, nrows = 0;
    if ((error >= 0) != (lib->rc != SQLITE_OK)) what = "another outcome";
    if (error >= 0 && !what) {
        char *message = json_text(j, json_get(j, error, "message"), NULL);
        bool conflict = json_is(j, json_get(j, error, "code"), "CONFLICT");
        if (strcmp(message, lib->message) || conflict != ((lib->rc & 0xff) == SQLITE_BUSY)) what = "another outcome";
        free(message);
    }
    for (int i = rows + 1; rows >= 0 && i < j->n[rows].next; i = j->n[i].next) nrows++;
    if (!what && nrows != lib->nrows) what = "another number of rows";
    if (what) {
        sb_append_mem(&got, j->n[0].at, (size_t)j->n[0].len);
        put_result(&want, lib);
    }
    for (int r = 0; !what && r < lib->nrows; r++, row = j->n[row].next) {
        for (int c = 0; !what && c < lib->ncols; c++) {
            bool hidden = false;
            for (int k = c + 1; k < lib->ncols; k++) hidden |= !strcmp(lib->names[c], lib->names[k]);
            if (hidden) { g.shared_names += r == 0; continue; }
            int cell = -1;      /* the row is a list of [name, value] */
            for (int i = row + 1; cell < 0 && i < j->n[row].next; i = j->n[i].next) {
                char *name = json_text(j, i + 1, NULL);
                if (!strcmp(name, lib->names[c])) cell = j->n[i + 1].next;
                free(name);
            }
            sb_reset(&got);
            sb_printf(&got, "row %d, column %s: ", r, lib->names[c]);
            sb_reset(&want);
            sb_append(&want, got.data);
            put_cell(&want, &lib->cells[r * lib->ncols + c]);
            if (cell < 0) { what = "a column is missing"; sb_append(&got, "missing"); }
            else if (!js_same(db, j, cell, &lib->cells[r * lib->ncols + c], &got)) what = "another value";
        }
    }
    if (what) difference(db, sql, what, got.data, want.data);
    sb_free(&got);
    sb_free(&want);
    return !what;
}

typedef struct { StrBuf text; Json j; bool raw; } ClientAnswer;

static void client_answer_free(ClientAnswer *a) {
    sb_free(&a->text);
    free(a->j.n);
    memset(a, 0, sizeof *a);
}

static Sent send_client(RingDb *db, const char *sql, Result *r, ClientAnswer *a) {
    memset(r, 0, sizeof *r);
    memset(a, 0, sizeof *a);
    if (!db->open) db->raw = !db->lib || db->foreign_keys || starts_with(sql, "SAVEPOINT");
    a->raw = db->raw;
    const char *op = "query";
    if (db->open) {
        bool back = starts_with(sql, "ROLLBACK") && !strcasestr(sql, " TO ");
        op = starts_with(sql, "COMMIT") || starts_with(sql, "END") ? "commit" : back ? "rollback" : "run";
    } else if (starts_with(sql, "BEGIN")) op = "begin";
    StrBuf line;
    sb_init(&line);
    sb_printf(&line, "{\"port\":%d,\"db\":\"%s\",\"op\":\"%s\",\"sql\":", g.node[db->node].port, db->file->name, a->raw ? "pipeline" : op);
    json_quote(&line, sql);
    if (a->raw) { sb_append(&line, ",\"body\":"); put_pipeline(db, sql, NULL, &line); }
    sb_append(&line, "}\n");
    ask_bridge(db, &line, &a->text);
    sb_free(&line);
    if (!json_parse(&a->j, a->text.data, a->text.len)) die("the JavaScript client answered with %.500s", a->text.data);
    int error = json_get(&a->j, 0, "error"), answer = json_get(&a->j, 0, "answer"), open = json_get(&a->j, 0, "open");
    if (answer >= 0) return read_pipeline(db, &a->j, answer, r);
    r->open = open >= 0 && a->j.n[open].kind == 't';
    if (error < 0) return ANSWERED;
    read_error(&a->j, error, r);
    return sent_of(&a->j, json_get(&a->j, error, "code"));
}

/* ---- One statement ------------------------------------------------------- */

/* Sends a statement. Only a statement that was ANSWERED has a result, for check() to compare. */
static Sent send_once(RingDb *db, const char *sql, Result *r, ClientAnswer *a) {
    memset(a, 0, sizeof *a);
    Sent sent = g.opt.kind == RING_CLIENT ? send_client(db, sql, r, a) : send_daemon(db, sql, NULL, r);
    if (sent == ANSWERED) { db->open = r->open; return sent; }
    db->open = false;
    free(db->baton);
    db->baton = NULL;
    if (g.nodes > 1) { hang_up(db); db->node = (db->node + 1) % g.nodes; }
    return sent;
}

/* Compares an answer with the library's. *r becomes what the fuzzer gets to see. */
static bool check(RingDb *db, const char *sql, Result *r, ClientAnswer *a, const Result *lib) {
    if (g.opt.kind != RING_CLIENT || a->raw) return same_as_library(db, sql, r, lib);
    bool same = client_same(db, sql, &a->j, lib);
    if (same && r->open != lib->open) {
        difference(db, sql, "a transaction is open in only one of them", r->open ? "open" : "closed", lib->open ? "open" : "closed");
        same = false;
    }
    result_free(r);
    *r = result_copy(lib);
    return same;
}

static void log_clear(RingDb *db) {
    for (int i = 0; i < db->nlog; i++) { free(db->log[i].sql); result_free(&db->log[i].lib); }
    db->nlog = 0;
}

static void log_drop_last(RingDb *db) {
    Logged *last = &db->log[--db->nlog];
    free(last->sql);
    result_free(&last->lib);
}

static void log_add(RingDb *db, const char *sql, const Result *lib) {
    if (db->nlog == db->log_cap) {
        db->log_cap = db->log_cap ? db->log_cap * 2 : 8;
        db->log = must(realloc(db->log, (size_t)db->log_cap * sizeof *db->log));
    }
    db->log[db->nlog++] = (Logged){ copy_text(sql), result_copy(lib) };
}

static void pause_until(double until, const char *sql) {
    if (now_sec() > until) die("the daemon was unavailable for %d seconds, for %.500s", GIVE_UP_SEC, sql);
    if (g.opt.raft) usleep(10000);
}

/* Runs the open transaction again from its start. */
static void replay(RingDb *db) {
    double until = now_sec() + GIVE_UP_SEC;
    g.replayed++;
    for (int i = 0; i < db->nlog;) {
        Result r;
        ClientAnswer a;
        Sent sent = send_once(db, db->log[i].sql, &r, &a);
        if (sent == ANSWERED) { check(db, db->log[i].sql, &r, &a, &db->log[i].lib); i++; }
        else { i = 0; pause_until(until, db->log[0].sql); }
        result_free(&r);
        client_answer_free(&a);
    }
}

/* ---- Whole databases ----------------------------------------------------- */

/* Runs a query on the committed state: on the library's `db`, or on the daemon. */
static void read_state(RingFile *file, sqlite3 *db, const char *sql, Result *r) {
    if (db) { lib_run(db, sql, r); return; }
    static RingDb reader = { .fd = -1 };
    double until = now_sec() + GIVE_UP_SEC;
    hang_up(&reader);
    reader.file = file;
    reader.node %= g.nodes;
    while (send_daemon(&reader, sql, NULL, r) != ANSWERED) {
        result_free(r);
        reader.node = (reader.node + 1) % g.nodes;
        hang_up(&reader);
        pause_until(until, sql);
    }
}

static void put_rows(StrBuf *out, const Result *r) {
    if (r->rc != SQLITE_OK) sb_printf(out, "error %d: %s\n", r->rc, r->message);
    for (int i = 0; i < r->nrows; i++) {
        for (int c = 0; c < r->ncols; c++) { put_cell(out, &r->cells[i * r->ncols + c]); sb_append_ch(out, c + 1 < r->ncols ? '|' : '\n'); }
    }
}

/* All a database holds, as text. */
static void put_state(RingFile *file, sqlite3 *db, StrBuf *out) {
    Result tables, r;
    sb_reset(out);
    sb_append(out, "");
    read_state(file, db, "SELECT type, name, tbl_name, sql FROM sqlite_schema ORDER BY type, name", &tables);
    put_rows(out, &tables);
    for (int i = 0; i < tables.nrows; i++) {
        const Cell *row = &tables.cells[i * tables.ncols];
        if (strcmp(row[0].bytes, "table")) continue;
        StrBuf q;
        sb_init(&q);
        sb_append(&q, "SELECT * FROM \"");
        for (const char *p = row[1].bytes; *p; p++) { if (*p == '"') sb_append_ch(&q, '"'); sb_append_ch(&q, *p); }
        sb_append(&q, "\"");
        sb_printf(out, "-- %s\n", row[1].bytes);
        read_state(file, db, q.data, &r);
        put_rows(out, &r);
        result_free(&r);
        sb_free(&q);
    }
    result_free(&tables);
}

/* What the library has committed, whether or not `db` is in a transaction. */
static void put_library_state(RingDb *db, StrBuf *out) {
    sqlite3 *other = NULL;
    if (sqlite3_open_v2(db->file->uri, &other, SQLITE_OPEN_READWRITE | SQLITE_OPEN_URI, NULL) != SQLITE_OK) {
        die("cannot open %s again: %s", db->file->uri, other ? sqlite3_errmsg(other) : "");
    }
    put_state(db->file, other, out);
    sqlite3_close(other);
}

/* From the first line that differs. */
static const char *tail_from(const char *a, const char *b) {
    const char *line = a;
    for (; *a && *a == *b; a++, b++) if (*a == '\n') line = a + 1;
    return line;
}

static void check_integrity(RingDb *db, const char *sql) {
    Result r;
    StrBuf b;
    sb_init(&b);
    sb_append(&b, "");
    read_state(db->file, NULL, "PRAGMA integrity_check", &r);
    put_rows(&b, &r);
    if (strcmp(b.data, "'ok'\n")) difference(db, sql, "a killed daemon left a damaged database", b.data, NULL);
    result_free(&r);
    sb_free(&b);
}

/* After a kill, every database must hold what was committed. */
static void check_all(const char *sql) {
    StrBuf ring, lib;
    sb_init(&ring);
    sb_init(&lib);
    for (RingFile *f = g.files; f; f = f->next) {
        RingDb *db = g.dbs;
        while (db && db->file != f) db = db->next;
        if (!db) continue;
        put_state(f, NULL, &ring);
        put_library_state(db, &lib);
        if (strcmp(ring.data, lib.data)) {
            difference(db, sql, "a killed daemon did not keep what it had committed",
                       tail_from(ring.data, lib.data), tail_from(lib.data, ring.data));
        }
        check_integrity(db, sql);
    }
    sb_free(&ring);
    sb_free(&lib);
}

/* ---- Kills --------------------------------------------------------------- */

typedef enum { NO_KILL, KILL_BEFORE, KILL_DURING } Kill;

static Kill plan_kill(const char *sql, bool in_transaction) {
    if (!g.opt.kill_every) return NO_KILL;
    /* Without a copy, nobody could say what a killed daemon must hold. */
    for (const RingFile *f = g.files; f; f = f->next) if (f->overlap && f->open) return NO_KILL;
    bool ends = starts_with(sql, "COMMIT") || starts_with(sql, "END") || starts_with(sql, "RELEASE");
    bool writes = in_transaction ? ends : may_write(sql);
    if (rng_u64(&g.rng, (uint64_t)g.opt.kill_every * (writes ? 1 : READ_KILLS))) return NO_KILL;
    if (rng_prob(&g.rng, 1, writes ? 4 : 2)) return KILL_BEFORE;
    return KILL_DURING;
}

/* A follower that is killed while its leader works for it leaves a statement running that nobody
 * waits for, so a kill during a statement goes to the leader. */
static int pick_node(Kill k) {
    int lead = g.opt.raft ? leader() : 0;
    if (k == KILL_BEFORE && rng_prob(&g.rng, 1, 2)) return (int)rng_u64(&g.rng, (uint64_t)g.nodes);
    return lead < 0 ? 0 : lead;
}

/* Learns from where a kill fell, so that the next ones fall on both sides of the commit. */
static void aim(bool committed) {
    g.delay_us *= committed ? 0.85 : 1.15;
    if (g.delay_us < 5) g.delay_us = 5;
    if (g.delay_us > 200000) g.delay_us = 200000;
}

/* ---- run ----------------------------------------------------------------- */

/* The transaction is gone, as if it had met a conflict. */
static void give_up(RingDb *db, Result *out) {
    Result r;
    lib_run(db->lib, "ROLLBACK", &r);
    result_free(&r);
    log_clear(db);
    g.lost++;
    db->open = false;
    memset(out, 0, sizeof *out);
    out->rc = SQLITE_BUSY_SNAPSHOT;
    out->message = copy_text("the daemon was killed, and the transaction with it");
}

/* Finds out what became of a statement that got no answer, and gets it done. False if its transaction is lost. */
static bool settle(RingDb *db, const char *sql, bool was_open, Result *out, Result *lib, bool killed) {
    ClientAnswer a;
    bool kept = true;
    StrBuf before, after, ring;
    sb_init(&before);
    sb_init(&after);
    sb_init(&ring);
    if (!killed && !g.opt.raft) difference(db, sql, "no answer, though nothing was killed", NULL, NULL);
    if (g.opt.raft) wait_for_leader();
    put_library_state(db, &before);
    lib_run(db->lib, sql, lib);
    if (lib->open) {
        if (was_open && db->file->commits != db->began_at) {
            result_free(lib);
            give_up(db, out);
            kept = false;
            goto done;
        }
        if (!was_open) db->began_at = db->file->commits;
        log_add(db, sql, lib);
        replay(db);
        log_drop_last(db);      /* run() adds it */
        *out = result_copy(lib);
        g.kills_reading += killed;
        goto done;
    }
    put_library_state(db, &after);
    put_state(db->file, NULL, &ring);
    bool changed = strcmp(before.data, after.data) != 0;
    bool applied = changed && !strcmp(ring.data, after.data);
    if (!applied && strcmp(ring.data, before.data)) {
        difference(db, sql, "a killed daemon holds neither the state before the statement nor the one after it",
                   tail_from(ring.data, after.data), tail_from(after.data, ring.data));
    }
    if (killed && changed) { aim(applied); g.kills_applied += applied; g.kills_undone += !applied; }
    else g.kills_reading += killed;
    if (applied || (was_open && (!changed || lib->rc != SQLITE_OK))) { *out = result_copy(lib); goto done; }
    /* It did not happen. */
    double until = now_sec() + GIVE_UP_SEC;
    for (;; pause_until(until, sql)) {
        if (was_open) replay(db);
        Sent sent = send_once(db, sql, out, &a);
        if (sent == ANSWERED) break;
        result_free(out);
        client_answer_free(&a);
    }
    check(db, sql, out, &a, lib);
    client_answer_free(&a);
done:
    sb_free(&before);
    sb_free(&after);
    sb_free(&ring);
    return kept;
}

static void put_arg(StrBuf *b, const Cell *c) {
    if (c->type == SQLITE_NULL) sb_append(b, "{\"type\":\"null\"}");
    else if (c->subtype == DB_SUBTYPE_BOOL) sb_printf(b, "{\"type\":\"boolean\",\"value\":%s}", c->i ? "true" : "false");
    else if (c->subtype == DB_SUBTYPE_JSON || c->subtype == DB_SUBTYPE_ARRAY) {
        sb_printf(b, "{\"type\":\"%s\",\"value\":%s}", c->subtype == DB_SUBTYPE_JSON ? "json" : "array", c->bytes);
    } else if (c->subtype == DB_SUBTYPE_UUID) {
        sb_append(b, "{\"type\":\"uuid\",\"value\":");
        json_quote(b, c->bytes);
        sb_append(b, "}");
    }
    else if (c->type == SQLITE_INTEGER) sb_printf(b, "{\"type\":\"integer\",\"value\":\"%" PRId64 "\"}", c->i);
    else if (c->type == SQLITE_FLOAT && isinf(c->d)) sb_printf(b, "{\"type\":\"float\",\"value\":\"%sInfinity\"}", c->d < 0 ? "-" : "");
    else if (c->type == SQLITE_FLOAT) sb_printf(b, "{\"type\":\"float\",\"value\":%.17g}", c->d);
    else {
        sb_printf(b, "{\"type\":\"%s\",\"base64\":\"", c->type == SQLITE_TEXT ? "text" : "blob");
        put_base64(b, c->bytes, c->n);
        sb_append(b, "\"}");
    }
}

/* Sends a row that came back as arguments. The same values must return. */
static void echo(RingDb *db, const char *sql, const Result *lib) {
    if (!lib->nrows || !lib->ncols || lib->open || !rng_prob(&g.rng, 1, ECHO_EVERY)) return;
    int row = (int)rng_u64(&g.rng, (uint64_t)lib->nrows);
    StrBuf args, q, line, text;
    sb_init(&args);
    sb_init(&q);
    sb_init(&line);
    sb_init(&text);
    if (g.opt.kind == RING_CLIENT) {
        if (db->foreign_keys) goto done;
        sb_printf(&line, "{\"op\":\"echo\",\"row\":%d}\n", row);
        ask_bridge(db, &line, &text);
        if (strcmp(text.data, "{}\n")) difference(db, sql, "a row of this query changed when it went back as arguments", text.data, NULL);
        else g.echoed++;
        goto done;
    }
    Result sent = { .ncols = lib->ncols, .nrows = 1, .cells = &lib->cells[row * lib->ncols] }, r;
    sb_append(&args, "[");
    sb_append(&q, "SELECT ");
    for (int c = 0; c < lib->ncols; c++) {
        if (c) { sb_append(&args, ","); sb_append(&q, ","); }
        put_arg(&args, &sent.cells[c]);
        sb_printf(&q, "?%d", c + 1);
    }
    sb_append(&args, "]");
    if (send_daemon(db, q.data, args.data, &r) == ANSWERED) {
        bool same = r.rc == SQLITE_OK && r.nrows == 1 && r.ncols == lib->ncols;
        for (int c = 0; same && c < lib->ncols; c++) same = cell_same(&r.cells[c], &sent.cells[c]);
        if (same) g.echoed++;
        else {
            if (r.rc != SQLITE_OK) put_result(&line, &r);
            else put_rows(&line, &r);
            put_rows(&text, &sent);
            difference(db, sql, "a row of this query changed when it went back as arguments", line.data, text.data);
        }
    }
    result_free(&r);
done:
    sb_free(&args);
    sb_free(&q);
    sb_free(&line);
    sb_free(&text);
}

/* A statement of clients that run at the same time: nothing to compare it with. No kill falls here, but
 * a cluster can lose its leader without one. What outside a transaction only reads is then sent again. */
static void run_overlap(RingDb *db, const char *sql, Result *out) {
    bool again = !db->open && !may_write(sql);
    double until = now_sec() + GIVE_UP_SEC;
    for (;;) {
        ClientAnswer a;
        Sent sent = send_once(db, sql, out, &a);
        client_answer_free(&a);
        if (sent == ANSWERED) return;
        result_free(out);
        memset(out, 0, sizeof *out);
        if (!again) {
            out->rc = sent == LOST ? SQLITE_BUSY_SNAPSHOT : SQLITE_IOERR;
            out->message = copy_text(sent == LOST ? "the leader is gone, and the transaction with it" : RING_NO_ANSWER);
            return;
        }
        pause_until(until, sql);
    }
}

/* For sqlite3_errmsg and sqlite3_changes. */
static void remember(RingDb *db, const char *sql, const Result *r) {
    db->rc = r->rc;
    free(db->message);
    db->message = r->message ? copy_text(r->message) : NULL;
    if (counts_changes(sql)) db->changes = r->changes;
}

static long g_calls[MAX_NODES];

/* Learns how many calls a commit takes, for the next kill to pick one of them. */
static void count_calls(bool committed) {
    long most = 0;
    for (int i = 0; i < g.nodes; i++) {
        long now = g.node[i].fault ? atomic_load(&g.node[i].fault->calls) : 0;
        if (now - g_calls[i] > most) most = now - g_calls[i];
        g_calls[i] = now;
    }
    if (committed) g.commit_calls = most > 100 ? 100 : most;
}

/* COMMIT leaves its transaction open if it is refused. The client's commit() ends it. */
static void end_refused(RingDb *db, Result *lib) {
    Result r;
    lib_run(db->lib, "ROLLBACK", &r);
    result_free(&r);
    lib->open = false;
}

static void run(RingDb *db, const char *sql, Result *out) {
    if (starts_with(sql, "PRAGMA") && strcasestr(sql, "foreign_keys") && strchr(sql, '=')) {
        db->foreign_keys = strcasestr(sql, "ON") || strchr(sql, '1');
    }
    if (!db->lib) { run_overlap(db, sql, out); remember(db, sql, out); return; }
    bool was_open = !sqlite3_get_autocommit(db->lib);
    Kill plan = plan_kill(sql, was_open);
    if (plan == KILL_BEFORE) {
        strike(pick_node(plan));
        g.kills_idle++;
        if (g.opt.raft) wait_for_leader();
        check_all(sql);
    }
    Result lib;
    ClientAnswer a;
    Sent sent;
    if (plan == KILL_DURING) { g.strike = pick_node(plan); g.kills_running++; }
    else count_calls(false);
    for (;;) {
        sent = send_once(db, sql, out, &a);
        g.strike = -1;
        if (sent != LOST) break;
        result_free(out);
        client_answer_free(&a);
        if (!was_open) die("a transaction was lost that nobody had begun, by %.500s", sql);
        if (db->file->commits != db->began_at) { give_up(db, out); goto store; }
        replay(db);
    }
    if (sent == UNAVAILABLE) {
        result_free(out);
        if (!settle(db, sql, was_open, out, &lib, plan != NO_KILL)) goto store;
    } else {
        lib_run(db->lib, sql, &lib);
        if (lib.open && lib.rc == SQLITE_BUSY_SNAPSHOT && g.opt.kind == RING_CLIENT && !db->raw) end_refused(db, &lib);
        if (plan == NO_KILL) count_calls(!lib.open && may_write(sql) && lib.rc == SQLITE_OK);
        bool same = check(db, sql, out, &a, &lib);
        if (plan == KILL_DURING) { g.kills_answered++; if (may_write(sql)) aim(true); }
        if (same && lib.rc == SQLITE_OK) echo(db, sql, &lib);
    }
    if (lib.open) {
        if (!was_open) db->began_at = db->file->commits;
        log_add(db, sql, &lib);
    } else {
        log_clear(db);
        if (lib.rc == SQLITE_OK && may_write(sql)) db->file->commits++;
    }
    result_free(&lib);
    if (plan == KILL_DURING) check_all(sql);
store:
    client_answer_free(&a);
    remember(db, sql, out);
}

/* ---- Start and finish ---------------------------------------------------- */

/* A file in the directory of this program. */
static void next_to(const char *program, const char *name, char *out, size_t cap) {
    const char *slash = strrchr(program, '/');
    snprintf(out, cap, "%.*s%s", slash ? (int)(slash + 1 - program) : 0, program, name);
}

void ring_start(const RingOptions *opt) {
    static char bin[512];
    g.opt = *opt;
    if (opt->kind == RING_LIBRARY) return;
    if (!opt->bin) { next_to(opt->program, "sqlite-mvccd", bin, sizeof bin); g.opt.bin = bin; }
#if defined(__linux__)
    if (opt->kill_every) {
        char lib[400];
        next_to(opt->program, "fuzz_ring_fault.so", lib, sizeof lib);
        if (!realpath(lib, g.fault_lib)) { fprintf(stderr, "ring: %s: %s\n", lib, strerror(errno)); exit(2); }
    }
#endif
    signal(SIGPIPE, SIG_IGN);
    const char *tmp = getenv("TMPDIR");
    snprintf(g.dir, sizeof g.dir, "%s/fuzz_ring.XXXXXX", tmp && *tmp ? tmp : "/tmp");
    if (!mkdtemp(g.dir)) { perror(g.dir); exit(2); }
    g.on = true;
    atexit(stop_all);
    g.nodes = opt->raft ? MAX_NODES : 1;
    g.delay_us = 300;
    g.commit_calls = 4;
    rng_seed(&g.rng, opt->seed ^ 0x52494E47ULL);
    if (opt->s3 && s3_server_start(&g.s3)) die("the S3 server did not start");
    for (int i = 0; i < g.nodes; i++) { g.node[i].port = free_port(); g.node[i].raft_port = free_port(); }
    for (int i = 0; i < g.nodes; i++) node_start(i);
    if (opt->raft) wait_for_leader();
    if (opt->kind == RING_CLIENT) bridge_start();
}

void ring_round(int round) { g.round = round; }
void ring_bypass(bool on) { g.bypass = on; }
void ring_begin_overlap(void) { g.overlap = true; }

void ring_end_overlap(void) {
    g.overlap = false;
    for (RingFile *f = g.files; f; f = f->next) if (f->overlap && f->path) f->path[0] = '\0';
}

int ring_finish(void) {
    if (!g.on) return 0;
    printf("Ring: %s, databases on %s%s\n", g.opt.kind == RING_CLIENT ? "JavaScript client and daemon" : "daemon",
           g.opt.s3 ? "S3" : "disk", g.opt.raft ? ", three Raft nodes" : "");
    printf("  %ld requests, %ld answers compared bit for bit with the library, %d differences\n",
           (long)g.requests, (long)g.compared, (int)g.differences);
    printf("  %ld rows went back as arguments and returned the same\n", (long)g.echoed);
    if (g.opt.kind == RING_CLIENT) printf("  %ld columns hidden by another of the same name\n", g.shared_names);
    if (g.opt.kill_every) {
        printf("  %ld kills between statements, %ld during one: %ld before it took effect, %ld after it did but before the answer,\n"
               "  %ld after the answer, %ld where it had nothing to commit\n",
               g.kills_idle, g.kills_running, g.kills_undone, g.kills_applied, g.kills_answered, g.kills_reading);
        printf("  %ld transactions run again, %ld lost to another client\n", g.replayed, g.lost);
    }
    printf("====================================================================\n");
    int differences = g.differences;
    stop_all();
    return differences;
}

/* ---- sqlite3_* ----------------------------------------------------------- */

int ring_open_v2(const char *name, sqlite3 **out, int flags, const char *vfs) {
    if (!g.on || g.bypass) return sqlite3_open_v2(name, out, flags, vfs);
    RingFile *f = NULL;
    if (strcmp(name, ":memory:")) for (f = g.files; f && !(f->path && !strcmp(f->path, name)); f = f->next) { }
    if (f && !f->open && !f->overlap && access(name, F_OK)) { f->path[0] = '\0'; f = NULL; }    /* it was deleted */
    if (!f) {
        f = must(calloc(1, sizeof *f));
        snprintf(f->name, sizeof f->name, "f%d", g.nfiles++);
        f->path = strcmp(name, ":memory:") ? copy_text(name) : NULL;
        f->overlap = g.overlap && f->path;
        char shared[120];
        snprintf(shared, sizeof shared, "file:%s?mode=memory&cache=shared", f->name);
        f->uri = copy_text(f->path ? name : shared);
        f->next = g.files;
        g.files = f;
    }
    sqlite3 *lib = NULL;
    if (!f->overlap) {
        int rc = sqlite3_open_v2(f->uri, &lib, flags | SQLITE_OPEN_URI, vfs);
        if (rc != SQLITE_OK) { *out = lib; return rc; }
    }
    RingDb *db = must(calloc(1, sizeof *db));
    db->magic = DB_MAGIC;
    db->file = f;
    db->lib = lib;
    db->fd = -1;
    db->node = g.nodes > 1 ? (int)rng_u64(&g.rng, (uint64_t)g.nodes) : 0;
    db->next = g.dbs;
    g.dbs = db;
    f->open++;
    *out = (sqlite3 *)db;
    return SQLITE_OK;
}

int ring_open(const char *name, sqlite3 **out) {
    if (!g.on || g.bypass) return sqlite3_open(name, out);
    return ring_open_v2(name, out, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL);
}

int ring_close(sqlite3 *p) {
    RingDb *db = ring_db(p);
    if (!db) return sqlite3_close(p);
    if (db->open) {
        Result r;
        ClientAnswer a;
        send_once(db, "ROLLBACK", &r, &a);
        result_free(&r);
        client_answer_free(&a);
    }
    hang_up(db);
    RingDb **at = &g.dbs;
    while (*at != db) at = &(*at)->next;
    *at = db->next;
    db->file->open--;
    if (db->lib) sqlite3_close(db->lib);
    log_clear(db);
    free(db->log);
    free(db->baton);
    free(db->message);
    db->magic = 0;
    free(db);
    return SQLITE_OK;
}

int ring_exec(sqlite3 *p, const char *sql, int (*row)(void *, int, char **, char **), void *arg, char **err) {
    RingDb *db = ring_db(p);
    if (!db) return sqlite3_exec(p, sql, row, arg, err);
    if (row) die("sqlite3_exec with a callback is not supported in a ring");
    if (err) *err = NULL;
    while (isspace((unsigned char)*sql)) sql++;
    do {
        /* The library says where the statement ends. It can once the ones before it have run. */
        const char *end = sql + strlen(sql);
        sqlite3_stmt *s = NULL;
        if (db->lib && sqlite3_prepare_v2(db->lib, sql, -1, &s, &end) != SQLITE_OK) end = sql + strlen(sql);
        sqlite3_finalize(s);
        char *one = copy_bytes(sql, (size_t)(end - sql));
        Result r;
        run(db, one, &r);
        result_free(&r);
        free(one);
        for (sql = end; isspace((unsigned char)*sql) || *sql == ';'; sql++) { }
    } while (*sql && db->rc == SQLITE_OK);
    return db->rc;
}

/* The daemon has no prepare, so an error of the SQL comes from the first step. */
int ring_prepare_v2(sqlite3 *p, const char *sql, int n, sqlite3_stmt **out, const char **tail) {
    RingDb *db = ring_db(p);
    if (!db) return sqlite3_prepare_v2(p, sql, n, out, tail);
    RingStmt *s = must(calloc(1, sizeof *s));
    size_t len = n < 0 ? strlen(sql) : strnlen(sql, (size_t)n);
    s->magic = STMT_MAGIC;
    s->db = db;
    s->sql = copy_bytes(sql, len);
    s->row = -1;
    if (tail) *tail = sql + len;
    *out = (sqlite3_stmt *)s;
    return SQLITE_OK;
}

static void run_stmt(RingStmt *s) {
    if (!s->ran) run(s->db, s->sql, &s->r);
    s->ran = true;
}

int ring_step(sqlite3_stmt *p) {
    RingStmt *s = ring_stmt(p);
    if (!s) return sqlite3_step(p);
    run_stmt(s);
    if (s->r.rc != SQLITE_OK) return s->r.rc;
    if (s->row < s->r.nrows) s->row++;
    return s->row < s->r.nrows ? SQLITE_ROW : SQLITE_DONE;
}

int ring_reset(sqlite3_stmt *p) {
    RingStmt *s = ring_stmt(p);
    if (!s) return sqlite3_reset(p);
    int rc = s->r.rc;
    result_free(&s->r);
    s->ran = false;
    s->row = -1;
    return rc;
}

int ring_finalize(sqlite3_stmt *p) {
    RingStmt *s = ring_stmt(p);
    if (!s) return sqlite3_finalize(p);
    int rc = ring_reset(p);
    s->magic = 0;
    free(s->sql);
    free(s);
    return rc;
}

static const Cell NO_CELL = { .type = SQLITE_NULL };

static const Cell *cell_at(const RingStmt *s, int col) {
    bool there = s->row >= 0 && s->row < s->r.nrows && col >= 0 && col < s->r.ncols;
    return there ? &s->r.cells[s->row * s->r.ncols + col] : &NO_CELL;
}

/* Only the answer says how many columns there are, so this runs the statement. */
int ring_column_count(sqlite3_stmt *p) {
    RingStmt *s = ring_stmt(p);
    if (!s) return sqlite3_column_count(p);
    run_stmt(s);
    return s->r.ncols;
}

const char *ring_column_name(sqlite3_stmt *p, int col) {
    RingStmt *s = ring_stmt(p);
    if (!s) return sqlite3_column_name(p, col);
    return s->r.names && col >= 0 && col < s->r.ncols ? s->r.names[col] : NULL;
}

int ring_column_type(sqlite3_stmt *p, int col) {
    RingStmt *s = ring_stmt(p);
    return s ? cell_at(s, col)->type : sqlite3_column_type(p, col);
}

sqlite3_int64 ring_column_int64(sqlite3_stmt *p, int col) {
    RingStmt *s = ring_stmt(p);
    return s ? cell_at(s, col)->i : sqlite3_column_int64(p, col);
}

double ring_column_double(sqlite3_stmt *p, int col) {
    RingStmt *s = ring_stmt(p);
    return s ? cell_at(s, col)->d : sqlite3_column_double(p, col);
}

const unsigned char *ring_column_text(sqlite3_stmt *p, int col) {
    RingStmt *s = ring_stmt(p);
    return s ? (const unsigned char *)cell_at(s, col)->bytes : sqlite3_column_text(p, col);
}

const void *ring_column_blob(sqlite3_stmt *p, int col) {
    RingStmt *s = ring_stmt(p);
    return s ? cell_at(s, col)->bytes : sqlite3_column_blob(p, col);
}

int ring_column_bytes(sqlite3_stmt *p, int col) {
    RingStmt *s = ring_stmt(p);
    return s ? cell_at(s, col)->n : sqlite3_column_bytes(p, col);
}

const char *ring_errmsg(sqlite3 *p) {
    RingDb *db = ring_db(p);
    return db ? (db->message ? db->message : "not an error") : sqlite3_errmsg(p);
}

int ring_errcode(sqlite3 *p) {
    RingDb *db = ring_db(p);
    return db ? db->rc & 0xff : sqlite3_errcode(p);
}

int ring_extended_errcode(sqlite3 *p) {
    RingDb *db = ring_db(p);
    return db ? db->rc : sqlite3_extended_errcode(p);
}

int ring_changes(sqlite3 *p) {
    RingDb *db = ring_db(p);
    return db ? db->changes : sqlite3_changes(p);
}

int ring_get_autocommit(sqlite3 *p) {
    RingDb *db = ring_db(p);
    if (!db) return sqlite3_get_autocommit(p);
    return db->lib ? sqlite3_get_autocommit(db->lib) : !db->open;
}
