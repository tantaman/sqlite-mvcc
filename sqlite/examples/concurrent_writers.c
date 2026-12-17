/* concurrent_writers.c — optimistic concurrent writers.
 *
 *   cc -O2 -I../../include concurrent_writers.c ../../build/libsqlite_mvcc.a -lpthread -lm -o concurrent_writers
 *   ./concurrent_writers
 *
 * Part 1 (sqlite3_* API): two connections update the same row. Both transactions
 *   run at the same time; the second COMMIT loses and returns SQLITE_BUSY_SNAPSHOT.
 * Part 2 (db_* API): N OS threads share one engine, each runs read-modify-write
 *   transactions against its own row plus a shared counter, retrying on DB_CONFLICT.
 */
#include <inttypes.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include "mvcc_sqlite.h"

/* ---------------------------------------------------------------- part 1 */
static void part1(void) {
    unlink("conflict.db");
    sqlite3 *a, *b;
    sqlite3_open("conflict.db", &a);
    sqlite3_open("conflict.db", &b);
    sqlite3_exec(a, "CREATE TABLE acct (id INTEGER PRIMARY KEY, bal INTEGER);"
                    "INSERT INTO acct VALUES (1, 100);", NULL, NULL, NULL);

    sqlite3_exec(a, "BEGIN", NULL, NULL, NULL);
    sqlite3_exec(b, "BEGIN", NULL, NULL, NULL);          /* both take a snapshot; nobody blocks */
    sqlite3_exec(a, "UPDATE acct SET bal = bal + 10 WHERE id = 1", NULL, NULL, NULL);
    sqlite3_exec(b, "UPDATE acct SET bal = bal + 20 WHERE id = 1", NULL, NULL, NULL);

    printf("A COMMIT -> %d (SQLITE_OK=%d)\n", sqlite3_exec(a, "COMMIT", NULL, NULL, NULL), SQLITE_OK);
    int rc = sqlite3_exec(b, "COMMIT", NULL, NULL, NULL);
    printf("B COMMIT -> %d (SQLITE_BUSY_SNAPSHOT=%d): %s\n", rc, SQLITE_BUSY_SNAPSHOT, sqlite3_errmsg(b));
    sqlite3_exec(b, "ROLLBACK", NULL, NULL, NULL);

    /* retry on a fresh snapshot */
    sqlite3_exec(b, "BEGIN; UPDATE acct SET bal = bal + 20 WHERE id = 1; COMMIT", NULL, NULL, NULL);

    sqlite3_stmt *s;
    sqlite3_prepare_v2(b, "SELECT bal FROM acct WHERE id = 1", -1, &s, NULL);
    sqlite3_step(s);
    printf("final balance = %d (expect 130)\n", sqlite3_column_int(s, 0));
    sqlite3_finalize(s);
    sqlite3_close(a); sqlite3_close(b);
}

/* ---------------------------------------------------------------- part 2 */
#define NTHREADS 4
#define TXNS     200

typedef struct { db_engine *eng; int id; uint64_t retries; } Arg;

static void *writer(void *p) {
    Arg *a = p;
    db_worker *w = db_worker_create(0);       /* one worker per OS thread */
    db_conn *c;
    db_conn_open(a->eng, w, &c);

    char sql[128];
    for (int i = 0; i < TXNS; i++) {
        for (;;) {                             /* optimistic retry loop */
            db_begin(c, DB_READ_WRITE);
            snprintf(sql, sizeof sql, "UPDATE rows SET n = n + 1 WHERE id = %d", a->id);
            db_exec(c, sql, NULL);
            int rc = db_commit(c);
            if (rc == DB_OK) break;
            if (rc != DB_CONFLICT) { fprintf(stderr, "commit: %d %s\n", rc, db_errmsg(c)); exit(1); }
            a->retries++;                      /* aborted tx is already cleaned up */
        }
    }
    db_conn_close(c);
    db_worker_destroy(w);
    return NULL;
}

static void part2(void) {
    unlink("threads.db");
    db_engine *eng;
    if (db_engine_open("threads.db", 0, &eng) != DB_OK) { fprintf(stderr, "open failed\n"); exit(1); }

    db_worker *w = db_worker_create(0);
    db_conn *c;
    db_conn_open(eng, w, &c);
    db_exec(c, "CREATE TABLE rows (id INTEGER PRIMARY KEY, n INTEGER)", NULL);
    for (int i = 0; i < NTHREADS; i++) {
        char sql[96]; snprintf(sql, sizeof sql, "INSERT INTO rows VALUES (%d, 0)", i);
        db_exec(c, sql, NULL);
    }

    pthread_t th[NTHREADS]; Arg args[NTHREADS];
    for (int i = 0; i < NTHREADS; i++) { args[i] = (Arg){eng, i, 0}; pthread_create(&th[i], NULL, writer, &args[i]); }
    for (int i = 0; i < NTHREADS; i++) pthread_join(th[i], NULL);

    db_stmt *s;
    db_prepare(c, "SELECT SUM(n) FROM rows", -1, &s, NULL);
    db_step_blocking(s);
    printf("sum = %" PRId64 " (expect %d)\n", db_column_int64(s, 0), NTHREADS * TXNS);
    db_finalize(s);

    db_stats st; db_engine_stats(eng, &st);
    printf("commits=%" PRIu64 " group_commits=%" PRIu64 " fsyncs=%" PRIu64 " conflicts=%" PRIu64 "\n",
           st.commits, st.group_commits, st.fsyncs, st.conflicts);

    db_conn_close(c); db_worker_destroy(w); db_engine_close(eng);
}

int main(void) { part1(); part2(); return 0; }
