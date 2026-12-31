/*
 * fuzz_ring.h: runs fuzz_diff.c in rings around the library.
 *
 *   library   sqlite3_* in this process
 *   daemon    the same calls, over HTTP to sqlite-mvccd
 *   client    the same calls, through the JavaScript client to sqlite-mvccd
 *
 * The generators, the seeds and the comparison with stock SQLite are the same
 * in every ring. This header renames the sqlite3_* calls that follow it, so a
 * fuzzer that includes it needs no other change. fuzz_ring.c says what the
 * calls do, and what a ring checks on top.
 */

#ifndef FUZZ_RING_H
#define FUZZ_RING_H

#include <stdbool.h>
#include <stdint.h>

#include "mvcc_sqlite.h"

typedef enum { RING_LIBRARY = 0, RING_DAEMON, RING_CLIENT } RingKind;

typedef struct {
    RingKind kind;
    bool s3;            /* the daemon keeps databases on an S3 server started here, not on disk */
    bool raft;          /* three daemons in a Raft cluster; needs s3 */
    int kill_every;     /* kill a daemon about once in this many writes; 0 is never */
    uint64_t seed;      /* decides where the kills go */
    const char *program;    /* argv[0]: what the ring runs is next to it */
    const char *bin;    /* sqlite-mvccd, if it is elsewhere */
    int max_print;
} RingOptions;

/* Reads one command line option of a ring at argv[*i]. False if it is not one. */
bool ring_option(RingOptions *opt, int argc, char **argv, int *i);
extern const char RING_USAGE[];

/* Starts what the ring needs. Exits with status 2 if it cannot. */
void ring_start(const RingOptions *opt);
/* Prints what the ring did and stops it. Returns how many differences it found. */
int ring_finish(void);

/* Says which round it is, for the reports. */
void ring_round(int round);

/* While on, databases open in the library: for what the daemon refuses by design. */
void ring_bypass(bool on);

/* Around a round whose clients run at the same time on several threads. Which of
 * them wins is then up to the ring, so there is no copy to compare it with, and
 * none that tells what became of a statement without an answer. That happens in
 * a cluster that changes its leader. Such a statement fails with SQLITE_IOERR and
 * this message, and no transaction is open afterwards. */
#define RING_OVERLAP 1
#define RING_NO_ANSWER "no answer: it may have taken effect"
void ring_begin_overlap(void);
void ring_end_overlap(void);

int ring_open(const char *name, sqlite3 **out);
int ring_open_v2(const char *name, sqlite3 **out, int flags, const char *vfs);
int ring_close(sqlite3 *db);
int ring_exec(sqlite3 *db, const char *sql, int (*row)(void *, int, char **, char **), void *arg, char **err);
int ring_prepare_v2(sqlite3 *db, const char *sql, int n, sqlite3_stmt **out, const char **tail);
int ring_step(sqlite3_stmt *stmt);
int ring_reset(sqlite3_stmt *stmt);
int ring_finalize(sqlite3_stmt *stmt);
int ring_column_count(sqlite3_stmt *stmt);
const char *ring_column_name(sqlite3_stmt *stmt, int col);
int ring_column_type(sqlite3_stmt *stmt, int col);
sqlite3_int64 ring_column_int64(sqlite3_stmt *stmt, int col);
double ring_column_double(sqlite3_stmt *stmt, int col);
const unsigned char *ring_column_text(sqlite3_stmt *stmt, int col);
const void *ring_column_blob(sqlite3_stmt *stmt, int col);
int ring_column_bytes(sqlite3_stmt *stmt, int col);
const char *ring_errmsg(sqlite3 *db);
int ring_errcode(sqlite3 *db);
int ring_extended_errcode(sqlite3 *db);
int ring_changes(sqlite3 *db);
int ring_get_autocommit(sqlite3 *db);

#ifndef FUZZ_RING_IMPLEMENTATION
#define sqlite3_open ring_open
#define sqlite3_open_v2 ring_open_v2
#define sqlite3_close ring_close
#define sqlite3_exec ring_exec
#define sqlite3_prepare_v2 ring_prepare_v2
#define sqlite3_step ring_step
#define sqlite3_reset ring_reset
#define sqlite3_finalize ring_finalize
#define sqlite3_column_count ring_column_count
#define sqlite3_column_name ring_column_name
#define sqlite3_column_type ring_column_type
#define sqlite3_column_int64 ring_column_int64
#define sqlite3_column_double ring_column_double
#define sqlite3_column_text ring_column_text
#define sqlite3_column_blob ring_column_blob
#define sqlite3_column_bytes ring_column_bytes
#define sqlite3_errmsg ring_errmsg
#define sqlite3_errcode ring_errcode
#define sqlite3_extended_errcode ring_extended_errcode
#define sqlite3_changes ring_changes
#define sqlite3_get_autocommit ring_get_autocommit
#endif

#endif /* FUZZ_RING_H */
