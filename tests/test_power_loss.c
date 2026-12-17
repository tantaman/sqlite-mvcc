/*
 * test_power_loss.c — simulated power loss against the CoW commit protocol.
 *
 * The C I/O layer (sqlite/c_mem.c) can record every unsynced write and later undo a random
 * subset of them, some torn, as a disk may after a power failure. Each trial runs a random
 * workload (inserts, updates, deletes, values spanning several pages, a secondary index,
 * multi-statement transactions, the odd VACUUM) under PRAGMA synchronous=NORMAL or FULL,
 * cuts the power at a random point (optionally inside a commit, by failing one of its writes
 * or syncs), reopens the file and checks:
 *   - the table equals the state after some commit (never a mix of commits);
 *   - that commit is no older than the last one known durable (FULL: every commit that
 *     returned SQLITE_OK; NORMAL: the last commit after which no write was left unsynced);
 *   - the secondary index agrees with the table;
 *   - the database accepts and keeps new commits after recovery.
 *
 * Usage: test_power_loss [trials-per-mode] [seed]
 */
#include <sqlite3.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

void    sqlite_io_sim_enable(int32_t on);
int64_t sqlite_io_sim_pending(void);
int64_t sqlite_io_sim_power_loss(uint64_t seed, uint32_t drop_pct);
void    sqlite_io_inject_fail_after(int64_t n);

#define MAXK 600

typedef struct {
    int      live;
    int64_t  b;
    uint32_t clen;
    uint32_t cseed;
} Row;

static uint64_t rng_state;
static int g_at_last, g_older, g_failed_commit_kept;
static uint64_t rnd(void) {
    rng_state ^= rng_state << 13;
    rng_state ^= rng_state >> 7;
    rng_state ^= rng_state << 17;
    return rng_state;
}

static void make_text(char *out, uint32_t len, uint32_t seed) {
    uint32_t x = seed * 2654435761u + 1;
    for (uint32_t i = 0; i < len; i++) {
        x = x * 1103515245u + 12345u;
        out[i] = (char)('a' + (x >> 16) % 26);
    }
    out[len] = '\0';
}

static uint64_t fnv(uint64_t h, const void *p, size_t n) {
    const unsigned char *s = (const unsigned char *)p;
    for (size_t i = 0; i < n; i++) { h ^= s[i]; h *= 1099511628211ULL; }
    return h;
}

static uint64_t model_hash(const Row *m) {
    static char buf[10000];
    uint64_t h = 1469598103934665603ULL;
    for (int a = 0; a < MAXK; a++) {
        if (!m[a].live) continue;
        make_text(buf, m[a].clen, m[a].cseed);
        h = fnv(h, &a, sizeof a);
        h = fnv(h, &m[a].b, sizeof m[a].b);
        h = fnv(h, buf, m[a].clen);
    }
    return h;
}

#define NO_TABLE_HASH 1ULL /* the state before CREATE TABLE */

/* Hash of the table as stored, NO_TABLE_HASH if it does not exist, or 0 on any other error.
 * Also checks the index against the table. */
static uint64_t db_hash(sqlite3 *db, int *index_ok) {
    sqlite3_stmt *st = NULL;
    uint64_t h = 1469598103934665603ULL;
    int64_t sum_a = 0, sum_b = 0, n = 0;
    *index_ok = 0;
    if (sqlite3_prepare_v2(db, "SELECT a, b, c FROM t ORDER BY a", -1, &st, NULL) != SQLITE_OK) {
        if (strstr(sqlite3_errmsg(db), "no such table")) { *index_ok = 1; return NO_TABLE_HASH; }
        return 0;
    }
    int rc;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
        int a = sqlite3_column_int(st, 0);
        int64_t b = sqlite3_column_int64(st, 1);
        const char *c = (const char *)sqlite3_column_text(st, 2);
        int clen = sqlite3_column_bytes(st, 2);
        h = fnv(h, &a, sizeof a);
        h = fnv(h, &b, sizeof b);
        h = fnv(h, c ? c : "", (size_t)clen);
        sum_a += a; sum_b += b; n++;
    }
    if (rc != SQLITE_DONE) {
        int missing = n == 0 && strstr(sqlite3_errmsg(db), "no such table") != NULL;
        sqlite3_finalize(st);
        if (missing) { *index_ok = 1; return NO_TABLE_HASH; }
        return 0;
    }
    sqlite3_finalize(st);
    /* Through the index: every b >= 0, so this range covers all rows. */
    if (sqlite3_prepare_v2(db, "SELECT count(*), total(a), total(b) FROM t WHERE b >= 0", -1, &st, NULL) != SQLITE_OK) return 0;
    if (sqlite3_step(st) == SQLITE_ROW) {
        *index_ok = sqlite3_column_int64(st, 0) == n &&
                    (int64_t)sqlite3_column_double(st, 1) == sum_a &&
                    (int64_t)sqlite3_column_double(st, 2) == sum_b;
    }
    sqlite3_finalize(st);
    return h;
}

static int exec(sqlite3 *db, const char *sql) {
    return sqlite3_exec(db, sql, NULL, NULL, NULL);
}

/* One random write statement against the model; returns the sqlite rc. The model changes when
 * the statement succeeds, or always with `force` (an autocommit statement whose commit fails
 * part-way may still have reached the disk). */
static int random_op(sqlite3 *db, Row *m, int commit_no, int force) {
    static char text[10000];
    int a = (int)(rnd() % MAXK);
    int kind = (int)(rnd() % 10);
    sqlite3_stmt *st = NULL;
    int rc;
    if (kind < 5 || !m[a].live) {
        uint32_t clen = (rnd() % 8 == 0) ? (uint32_t)(3000 + rnd() % 6000) : (uint32_t)(rnd() % 120);
        uint32_t cseed = (uint32_t)rnd();
        make_text(text, clen, cseed);
        rc = sqlite3_prepare_v2(db, "INSERT OR REPLACE INTO t(a, b, c) VALUES(?1, ?2, ?3)", -1, &st, NULL);
        if (rc != SQLITE_OK) return rc;
        sqlite3_bind_int(st, 1, a);
        sqlite3_bind_int64(st, 2, commit_no);
        sqlite3_bind_text(st, 3, text, (int)clen, SQLITE_STATIC);
        rc = sqlite3_step(st);
        sqlite3_finalize(st);
        if (rc == SQLITE_DONE || force) { m[a].live = 1; m[a].b = commit_no; m[a].clen = clen; m[a].cseed = cseed; }
    } else if (kind < 8) {
        rc = sqlite3_prepare_v2(db, "UPDATE t SET b = ?2 WHERE a = ?1", -1, &st, NULL);
        if (rc != SQLITE_OK) return rc;
        sqlite3_bind_int(st, 1, a);
        sqlite3_bind_int64(st, 2, commit_no);
        rc = sqlite3_step(st);
        sqlite3_finalize(st);
        if (rc == SQLITE_DONE || force) m[a].b = commit_no;
    } else {
        rc = sqlite3_prepare_v2(db, "DELETE FROM t WHERE a = ?1", -1, &st, NULL);
        if (rc != SQLITE_OK) return rc;
        sqlite3_bind_int(st, 1, a);
        rc = sqlite3_step(st);
        sqlite3_finalize(st);
        if (rc == SQLITE_DONE || force) m[a].live = 0;
    }
    return rc == SQLITE_DONE ? SQLITE_OK : rc;
}

static int trial(const char *path, int full, int t, uint64_t seed) {
    char shm[600];
    snprintf(shm, sizeof shm, "%s-shm", path);
    unlink(path);
    unlink(shm);
    rng_state = seed * 0x9E3779B97F4A7C15ULL + (uint64_t)t * 7919 + (uint64_t)full + 1;

    static Row model[MAXK], cand[MAXK];
    static uint64_t states[4000];
    memset(model, 0, sizeof model);
    int nstates = 0, durable_min = 0, maybe_extra = 0;

    sqlite_io_sim_enable(1);
    sqlite3 *db = NULL;
    if (sqlite3_open(path, &db) != SQLITE_OK) { printf("open failed\n"); return 1; }
    exec(db, full ? "PRAGMA synchronous=FULL" : "PRAGMA synchronous=NORMAL");
    states[nstates++] = NO_TABLE_HASH; /* the new, empty file is synced when created */
    if (exec(db, "CREATE TABLE t(a INTEGER PRIMARY KEY, b INTEGER, c TEXT); CREATE INDEX tb ON t(b);") != SQLITE_OK) {
        printf("schema failed: %s\n", sqlite3_errmsg(db));
        return 1;
    }
    states[nstates++] = model_hash(model);
    if (sqlite_io_sim_pending() == 0) durable_min = nstates - 1;

    int ncommits = 1 + (int)(rnd() % 300);
    int fail_last = (rnd() % 3) == 0;
    for (int c = 1; c <= ncommits; c++) {
        int last = (c == ncommits);
        memcpy(cand, model, sizeof model);
        if (last && fail_last) sqlite_io_inject_fail_after((int64_t)(rnd() % 12));
        int rc = SQLITE_OK;
        int nops = (rnd() % 4 == 0) ? 2 + (int)(rnd() % 20) : 1;
        if (rnd() % 150 == 0 && !last) {
            rc = exec(db, "VACUUM");
        } else if (nops == 1) {
            rc = random_op(db, cand, c, last && fail_last);
        } else {
            rc = exec(db, "BEGIN");
            for (int i = 0; i < nops && rc == SQLITE_OK; i++) rc = random_op(db, cand, c, 0);
            if (rc == SQLITE_OK) rc = exec(db, "COMMIT");
            if (rc != SQLITE_OK) exec(db, "ROLLBACK");
        }
        if (last && fail_last) sqlite_io_inject_fail_after(-1);
        if (rc == SQLITE_OK) {
            memcpy(model, cand, sizeof model);
            states[nstates++] = model_hash(model);
            if (full || sqlite_io_sim_pending() == 0) durable_min = nstates - 1;
        } else if (last && fail_last) {
            /* A commit that failed part-way may or may not survive. */
            states[nstates] = model_hash(cand);
            maybe_extra = 1;
        } else {
            printf("  trial %d: unexpected error at commit %d: %s\n", t, c, sqlite3_errmsg(db));
            return 1;
        }
    }

    uint32_t drop_pcts[4] = { 10, 50, 90, 100 };
    uint32_t drop = drop_pcts[rnd() % 4];
    if (getenv("PL_DROP")) drop = (uint32_t)atoi(getenv("PL_DROP")); /* e.g. 0: a process crash */
    (void)sqlite_io_sim_power_loss(rnd(), drop);
    sqlite3_close(db); /* the handle is abandoned: nothing it does may count */
    sqlite_io_sim_enable(0);

    db = NULL;
    if (sqlite3_open(path, &db) != SQLITE_OK) {
        printf("  trial %d (%s): reopen failed: %s\n", t, full ? "FULL" : "NORMAL", db ? sqlite3_errmsg(db) : "?");
        return 1;
    }
    int index_ok = 0;
    uint64_t h = db_hash(db, &index_ok);
    int match = -1;
    for (int i = nstates - 1 + maybe_extra; i >= 0; i--) {
        if (states[i] == h) { match = i; break; }
    }
    int ok = 1;
    if (match == nstates) g_failed_commit_kept++;
    else if (match == nstates - 1) g_at_last++;
    else if (match >= 0) g_older++;
    if (h == 0) { printf("  trial %d (%s): table unreadable after recovery: %s\n", t, full ? "FULL" : "NORMAL", sqlite3_errmsg(db)); ok = 0; }
    else if (match < 0) { printf("  trial %d (%s): recovered table matches no committed state (%d commits)\n", t, full ? "FULL" : "NORMAL", nstates - 1); ok = 0; }
    else if (match < durable_min) { printf("  trial %d (%s): lost durable commits: recovered state %d < durable %d\n", t, full ? "FULL" : "NORMAL", match, durable_min); ok = 0; }
    else if (match == 0) { /* lost the unsynced schema: a valid NORMAL outcome, nothing more to check */
        sqlite3_close(db); unlink(path); unlink(shm); return 0; }
    else if (!index_ok) { printf("  trial %d (%s): index disagrees with table after recovery\n", t, full ? "FULL" : "NORMAL"); ok = 0; }

    /* The recovered database must accept new commits and keep them across a reopen. */
    if (ok) {
        int extra_ok = exec(db, "INSERT OR REPLACE INTO t(a, b, c) VALUES(100000, 7, 'after-recovery')") == SQLITE_OK &&
                       exec(db, "UPDATE t SET b = b + 1 WHERE a < 50") == SQLITE_OK;
        int ok2 = 0;
        uint64_t h2 = db_hash(db, &ok2);
        sqlite3_close(db);
        db = NULL;
        sqlite3_open(path, &db);
        int ok3 = 0;
        uint64_t h3 = db_hash(db, &ok3);
        if (!extra_ok || !ok2 || !ok3 || h2 == 0 || h2 != h3) {
            printf("  trial %d (%s): commits after recovery failed or were not kept (%d %d %d)\n",
                   t, full ? "FULL" : "NORMAL", extra_ok, ok2, ok3);
            ok = 0;
        }
    }
    sqlite3_close(db);
    if (!getenv("PL_PATH")) {
        unlink(path);
        unlink(shm);
    }
    return ok ? 0 : 1;
}

int main(int argc, char **argv) {
    int trials = argc > 1 ? atoi(argv[1]) : 60;
    uint64_t seed = argc > 2 ? strtoull(argv[2], NULL, 10) : 12345;
    /* PL_ONLY=<mode>:<trial> runs one trial and keeps its file (mode 0 = NORMAL, 1 = FULL). */
    const char *only = getenv("PL_ONLY");
    if (only) {
        int om = atoi(only), ot = atoi(strchr(only, ':') ? strchr(only, ':') + 1 : "0");
        const char *keep = getenv("PL_PATH");
        int r = trial(keep ? keep : "/tmp/power_loss_one.db", om, ot, seed);
        printf("trial %d mode %d: %s\n", ot, om, r ? "FAIL" : "ok");
        return r;
    }
    char path[512];
    const char *tmp = getenv("TMPDIR");
    snprintf(path, sizeof path, "%s/power_loss_%d.db", tmp && tmp[0] ? tmp : "/tmp", (int)getpid());
    int fails = 0;
    for (int full = 0; full <= 1; full++) {
        int f = 0;
        for (int t = 0; t < trials; t++) f += trial(path, full, t, seed);
        printf("%s %s: %d/%d trials recovered to a valid state "
               "(at the last commit %d, at an older one %d, kept a commit that reported an error %d)\n",
               f ? "[FAIL]" : "[PASS]", full ? "synchronous=FULL  " : "synchronous=NORMAL",
               trials - f, trials, g_at_last, g_older, g_failed_commit_kept);
        g_at_last = g_older = g_failed_commit_kept = 0;
        fails += f;
    }
    return fails ? 1 : 0;
}
