/*
 * perf_fuzz: seeded fuzzing that records what each case costs, in three rings.
 *
 *   store    one connection to the embedded engine, next to stock SQLite
 *   threads  many connections to the embedded engine
 *   daemon   the same work through sqlite-mvccd over HTTP
 *
 * Each case runs on every storage that --storage names (pf_storage.c).
 *
 * Every ring draws its schema and queries from pf_workload.c, so a case found
 * in one ring can be replayed in the others with the same --seed and --case.
 * See docs/sqlite/perf-fuzzing.md.
 */

#ifndef PF_H
#define PF_H

/* Include this file first: it asks the C library for the clocks, signals and
 * symbol lookup that the rings use. */
#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#else
#define _GNU_SOURCE
#endif

#include <math.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <unistd.h>

#include "../fuzz_common.h"
#include "mvcc_sqlite.h"

/* The sanitizers replace malloc and pthread_mutex_lock too, so a build with one
 * goes without the heap and lock numbers. */
#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
#define PF_SANITIZED 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer) || __has_feature(thread_sanitizer)
#define PF_SANITIZED 1
#endif
#endif
#ifndef PF_SANITIZED
#define PF_SANITIZED 0
#endif

/* ---- Options ------------------------------------------------------------ */

typedef enum { ST_FILE, ST_MEMORY, ST_OBJECT, NSTORAGE } Storage;

typedef struct {
    uint64_t seed;
    int cases;             /* per ring */
    int only_case;         /* -1 = all */
    double max_seconds;    /* per ring, 0 = no limit */
    int64_t scale[3];      /* rows in t0, smallest first */
    int max_threads;
    double slice_sec;      /* length of one timed run in the threads and daemon rings */
    const char *reference; /* stock SQLite library, NULL = system */
    const char *dir;       /* scratch directory for database files */
    Storage storage[NSTORAGE];
    int nstorage;
    double latency_ms;     /* of our own S3 server */
    const char *object;    /* s3:// URI to use instead of it */
    FILE *out;             /* JSONL records */
    bool verbose;
} Options;

extern Options g_opt;

/* ---- Records (pf_main.c) ------------------------------------------------ */

typedef struct { StrBuf sb; bool first; } Json;
void json_begin(Json *j, const char *type);
void json_str(Json *j, const char *key, const char *v);
void json_int(Json *j, const char *key, int64_t v);
void json_num(Json *j, const char *key, double v);
void json_raw(Json *j, const char *key, const char *v);
void json_end(Json *j);                       /* writes the line */
void json_quote(StrBuf *sb, const char *v);   /* a JSON string */

/* Seed for item `n` of a numbered stream, so one case can be replayed alone. */
uint64_t pf_seed(int stream, int n);

/* The threads and daemon rings generate queries until one is fast enough. That
 * depends on the storage, so the first one decides and the others follow.
 * Returns whether to use try `n` of this case, given if it was fast enough. */
bool pf_pick(int n, bool fast);
/* A generator for that try alone. */
void pf_seed_try(Rng *r, int stream, int id, int n);

/* Runs a ring's cases on every storage and returns how many there were. The
 * databases that `open` makes for a group serve `per_group` cases. `close` may
 * be NULL. */
int pf_run_cases(int cases, int per_group, void (*open)(int group), bool (*run)(int id), void (*close)(void));

typedef struct {
    const char *ring;
    int id;                /* case */
    const char *kind;
    double score;          /* how many times worse than expected */
    bool wrong;            /* a wrong answer, which fails the run */
    const char *shape, *sql, *detail;
    const char *cause;     /* findings of one kind and cause are one group */
} Finding;

/* Records a finding, and prints the first of each group. */
void pf_finding(const Finding *f);

/* ---- Storage (pf_storage.c) --------------------------------------------- */

bool pf_storage_parse(const char *list);      /* fills in g_opt.storage */
/* Starts what the storages need and records how fast they are. */
void pf_storage_init(Json *meta);

/* What follows works on one storage, from _begin to _end. _end deletes the
 * databases, except on a server that --object names. */
void pf_storage_begin(Storage s);
void pf_storage_end(void);
void pf_storage_after_fork(void);
Storage pf_storage(void);
const char *pf_storage_name(void);

/* The rings fork. The engine's S3 client does not survive that, so no s3://
 * database may be open at that moment. */
enum { PF_URI = 1600 };
int pf_db_open(const char *name, sqlite3 **db);
void pf_db_uri(const char *name, char *out, size_t cap);
void pf_storage_base(char *out, size_t cap);  /* the directory or prefix that holds them all */

/* The engine behind a database, for db_engine_close. With `cold`, nothing is
 * cached in it or, for a file, by the operating system. */
db_engine *pf_db_engine(const char *name, bool cold);

typedef struct { int64_t reads, bytes_read, writes; } StorageUse;
/* Requests so far: of this engine on object storage, else read and write calls
 * of this thread. -1 if unknown. */
StorageUse pf_storage_use(db_engine *e);

/* ---- Engines ------------------------------------------------------------ */

/* The part of the SQLite C API the rings use. Both engines share the
 * signatures, so one runner drives either. */
typedef struct {
    const char *name;
    bool is_mvcc;
    int (*open)(const char *, sqlite3 **);
    int (*close)(sqlite3 *);
    int (*exec)(sqlite3 *, const char *, int (*)(void *, int, char **, char **), void *, char **);
    int (*prepare)(sqlite3 *, const char *, int, sqlite3_stmt **, const char **);
    int (*step)(sqlite3_stmt *);
    int (*reset)(sqlite3_stmt *);
    int (*finalize)(sqlite3_stmt *);
    int (*bind_int64)(sqlite3_stmt *, int, sqlite3_int64);
    int (*bind_double)(sqlite3_stmt *, int, double);
    int (*bind_text)(sqlite3_stmt *, int, const char *, int, void (*)(void *));
    int (*bind_null)(sqlite3_stmt *, int);
    int (*column_count)(sqlite3_stmt *);
    int (*column_type)(sqlite3_stmt *, int);
    sqlite3_int64 (*column_int64)(sqlite3_stmt *, int);
    double (*column_double)(sqlite3_stmt *, int);
    const unsigned char *(*column_text)(sqlite3_stmt *, int);
    int (*column_bytes)(sqlite3_stmt *, int);
    const char *(*errmsg)(sqlite3 *);
    int (*changes)(sqlite3 *);
    int (*stmt_status)(sqlite3_stmt *, int, int);
    int (*busy_timeout)(sqlite3 *, int);
    void (*interrupt)(sqlite3 *);
} Api;

extern Api g_mvcc;
extern Api g_ref;       /* stock SQLite; g_ref.open is NULL if it is not available */

void pf_engines_init(void);

/* ---- Results and cost of one statement ---------------------------------- */

typedef struct {
    uint64_t rows;
    uint64_t seq;          /* depends on row order */
    uint64_t set;          /* does not */
} Digest;

void digest_i64(uint64_t *row, int64_t v);
void digest_f64(uint64_t *row, double v);
void digest_text(uint64_t *row, const char *s, size_t n);
void digest_null(uint64_t *row);
void digest_end_row(Digest *d, uint64_t row);
#define DIGEST_ROW_INIT 0xcbf29ce484222325ULL

typedef struct {
    int rc;                /* SQLITE_DONE on success */
    bool interrupted;
    char err[160];
    Digest digest;
    double cpu_us;         /* prepare and run, smallest of the repetitions */
    double first_row_us;   /* until the first row, same repetition */
    /* Work the engine reports about itself (sqlite3_stmt_status). */
    int64_t scan, sort, stream_peak;
    int engine;            /* 0 materialized, 2 streaming (this engine only) */
    /* Work seen from outside, so it does not depend on those counters. */
    int64_t allocs, alloc_bytes, peak_bytes; /* -1 when heap tracking is unavailable */
    int64_t locks;         /* mutex acquisitions, -1 if unavailable */
} Cost;

typedef struct { int type; int64_t i; double d; char s[24]; } Param; /* type: SQLITE_* */

/* Runs `sql` several times and keeps the fastest. Interrupted after `limit_us`.
 * A write passes `check_sql`, which reads back what it changed: each run then
 * gets its own transaction, which is rolled back. */
Cost pf_measure(const Api *api, sqlite3 *db, const char *sql, const Param *params, int nparams,
                const char *check_sql, double limit_us);

/* One run with empty caches. */
typedef struct {
    int rc;
    Digest digest;
    double wall_us, wait_us;   /* wait: not on a CPU, so waiting for the storage */
    StorageUse use;
} Cold;
Cold pf_measure_cold(const char *name, const char *sql, const Param *params, int nparams, double limit_us);

/* Runs a prepared statement to the end. Returns the last sqlite3_step code. */
int pf_drain(const Api *api, sqlite3_stmt *st, Digest *out);
void pf_bind(const Api *api, sqlite3_stmt *st, const Param *params, int nparams);
/* Runs SQL that must work, or exits with the error. */
void pf_must(const Api *api, sqlite3 *db, const char *sql);
void pf_unlink_db(const char *path);

double pf_thread_cpu_us(void);
double pf_process_cpu_us(void);
double pf_wall_us(void);
/* All threads of the process: how often one had to stop and wait. */
int64_t pf_voluntary_switches(void);

/* ---- Heap and lock tracking (pf_track.c) -------------------------------- */

typedef struct { int64_t allocs, bytes, peak; } HeapUse;
bool pf_heap_supported(void);
void pf_heap_begin(void);           /* this thread */
HeapUse pf_heap_end(void);

typedef struct {
    void *lock;
    void *caller;          /* return address of the acquisition */
    int64_t acquired, contended;
    double wait_us;
    int threads;           /* distinct threads that acquired it */
} LockSite;

bool pf_locks_supported(void);
int64_t pf_locks_taken(void);       /* by this thread, since it started */
void pf_locks_begin(void);          /* all threads */
int pf_locks_end(LockSite *out, int cap); /* most wait first */

/* ---- Sampling profiler (pf_profile.c) ----------------------------------- */

typedef struct { char name[120]; double share; bool atomic; } HotSpot;

/* Samples every thread of the process by CPU time. */
void pf_profile_begin(void);
/* Functions with the most samples. `atomic` means that most of the function's
 * samples sit right after a locked instruction, which is what a cache line
 * fought over by several cores looks like. Returns the number of samples. */
int pf_profile_end(HotSpot *out, int cap, int *nout);
void pf_symbol_name(void *addr, char *out, size_t cap);

/* ---- Many clients at once (pf_load.c) ------------------------------------ */

typedef struct {
    int index, threads;
    bool background;
    int layout;            /* from Load, for the ring's own use */
    const void *work;      /* same */
    void *state[4];        /* the ring's connection and statements */
    int64_t wrong;         /* answers that were not as expected */
    char err[200];         /* stops the client */
} Client;

enum { OP_OK, OP_RETRY, OP_FAILED };

typedef struct {
    int threads;           /* in total */
    int background;        /* of those, how many do the other kind of work */
    double seconds;
    bool every_latency;    /* time each operation, not one in 8 */
    int layout;
    const void *work;
    bool (*open)(Client *);
    int (*op)(Client *, int64_t n);
    void (*close)(Client *);
} Load;

typedef struct {
    int threads;           /* without the background ones, like all latencies */
    double rate, background_rate;    /* operations per second, all threads together */
    double cpu_per_op, busy;         /* microseconds, share of the time on a CPU */
    double waits_per_op;             /* times a thread stopped to wait */
    double p50, p99, max;
    double slowest_client_us;        /* half of its time went into requests this slow */
    int64_t ops, background_ops, retries, wrong;
    double seconds;
    StorageUse use;                  /* of all clients. Zero except on object storage */
    char err[200];
} Run;

Run pf_run_load(const Load *l);
void pf_put_run(Json *j, const char *key, const Run *r);

/* Length of one timed run. A commit to object storage takes milliseconds, so a
 * short run would hold too few of them. */
double pf_slice(bool writes);

/* One commit waited far longer than the others. It has to happen in two runs,
 * because a busy moment on the machine looks the same. */
bool pf_commit_stalled(const Run *r);
enum { STALL_TRIES = 8 };    /* a stall comes and goes, so it gets this many runs to happen again */
void pf_describe_stall(const Run *r, StrBuf *out);

enum { PF_SPOTS = 200 };
/* Names the functions that use more CPU per operation with many threads than
 * with few, given a profile and the CPU per operation of each. `cause` gets
 * the one that most likely explains it. */
void pf_explain_growth(const HotSpot *alone, int nalone, double cpu_alone, const HotSpot *together,
                       int ntogether, double cpu_together, StrBuf *out, char cause[120]);
/* Names the locks that threads spend a noticeable share of their time waiting for. */
void pf_explain_locks(const LockSite *site, int n, double seconds, int threads, int64_t ops, StrBuf *out);

/* ---- Workload (pf_workload.c) ------------------------------------------- */

enum { C_ID, C_K, C_G, C_H, C_R, C_S, C_V, C_N, NCOLS };
enum { NTABLES = 3 };

typedef struct {
    bool without_rowid[NTABLES];
    int nindexes;
    struct { int table, ncols, col[3]; bool desc[3]; } index[12];
    bool skewed;           /* 4 of 5 rows share one value of g */
    bool index_first;      /* create the indexes before loading */
    bool analyze;
} Schema;

int64_t pf_rows(int table, int64_t scale);
void pf_gen_schema(Rng *r, Schema *sc);
void pf_schema_sql(const Schema *sc, StrBuf *sb);
void pf_load(const Api *api, sqlite3 *db, const Schema *sc, int64_t scale);
void pf_db_create(const char *name, const Schema *sc, int64_t scale);  /* pf_storage.c */

enum { MAX_SELS = 6, MAX_SRC = 4, MAX_PRED = 4, MAX_OUT = 5, MAX_PARAMS = 24 };

typedef struct {
    uint8_t kind;          /* SRC_* */
    int8_t ref;            /* table, or index into Query.sel */
    uint8_t join;          /* JOIN_* */
    int8_t left_src, left_col, right_col;
} Src;

typedef struct {
    uint8_t kind;          /* P_* */
    int8_t src, col, col2, table;
    double frac, frac2;
} Pred;

typedef struct { int8_t src, col; uint8_t agg; } Out;

typedef struct {
    int nsrc; Src src[MAX_SRC];
    int npred; Pred pred[MAX_PRED];
    int nout; Out out[MAX_OUT];
    bool grouped, distinct;
    int norder; struct { int8_t out; bool desc; } order[2];
    int limit, offset;
    uint8_t hint;          /* CTE only: 0, 1 MATERIALIZED, 2 NOT MATERIALIZED */
    uint8_t setop;         /* SET_*, the right side is this query with other constants */
} Sel;

typedef struct {
    uint8_t form;          /* FORM_* */
    uint8_t variant;
    int nsel, root;
    Sel sel[MAX_SELS];
    double frac;           /* constant for the fixed forms */
    bool bind;             /* constants as ?N parameters */
} Query;

enum { FORM_SELECT, FORM_RECURSIVE, FORM_WRITE };

void pf_gen_query(Rng *r, const Schema *sc, Query *q);
/* SQL text for a given scale. Returns the number of parameters. */
int pf_render(const Query *q, int64_t scale, StrBuf *sb, Param *params);
/* Draws new constants. Only those that are parameters change, so the SQL text
 * of a `bind` query stays the same. */
void pf_vary(Rng *r, Query *q);
/* How much of the answer the SQL pins down. */
enum { CHECK_COUNT, CHECK_SET, CHECK_SEQUENCE };
int pf_check_level(const Query *q);
/* The query's structure without names or constants, for grouping findings:
 * "select order:k limit <- cte group:g". Marks columns that have an index. */
void pf_shape(const Query *q, const Schema *sc, char *out, size_t cap);
/* The kinds of clause a query uses: "join, order by, limit". */
void pf_clauses(const Query *q, char *out, size_t cap);
/* The i-th way to make a query simpler. False when there are no more; *changed
 * is false if this one does not apply. */
bool pf_simplify(const Query *q, int i, Query *out, bool *changed);
/* Table a write query changes. */
int pf_write_table(const Query *q);

/* ---- Rings -------------------------------------------------------------- */

void ring_store(void);
void ring_threads(void);
void ring_daemon(void);

#endif /* PF_H */
