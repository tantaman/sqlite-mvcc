/* Deterministic SQL scheduling against the native MVCC engine.
 * Run test_native_sim [number-of-seeds [first-seed]]. Each seed starts fresh.
 * The scheduler interleaves SQL operations, independent of wall-clock time.
 */
#include "mvcc_sqlite.h"
#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { ACCOUNTS = 8, CLIENTS = 5 };
enum Step { BEGIN_TX, READ_SOURCE, READ_DEST, READ_RANGE, DEBIT, CREDIT,
            UNDO_TRANSFER, REREAD, FINISH };
typedef struct { int bal[ACCOUNTS]; } Ledger;
typedef struct {
    Ledger before;
    int start, end;
    enum Step step;
    int from, to, amount, audit, range, low, undo, abort;
} Tx;

static uint64_t seed, random_state;
static uint64_t commits, conflicts, rollbacks, undos, audits, ranges;
static int tick, client;

#define CHECK(x) do { if (!(x)) { \
    fprintf(stderr, "seed=%" PRIu64 " step=%d client=%d line=%d: %s\n", \
            seed, tick, client, __LINE__, #x); \
    exit(1); \
} } while (0)

/* SplitMix64 gives the same sequence on every host. */
static unsigned pick(unsigned n) {
    uint64_t z = (random_state += UINT64_C(0x9e3779b97f4a7c15));
    z = (z ^ (z >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94d049bb133111eb);
    return (unsigned)((z ^ (z >> 31)) % n);
}

static void run(sqlite3 *db, const char *sql) {
    int rc = sqlite3_exec(db, sql, NULL, NULL, NULL);
    if (rc != SQLITE_OK) fprintf(stderr, "%s: %s\n", sql, sqlite3_errmsg(db));
    CHECK(rc == SQLITE_OK);
}

/* Validate every row and every gap in a point, index range or full scan.
 * The key order is explicit so no two query plans must visit ties alike. */
static void read_rows(sqlite3 *db, const Ledger *state, int point, int low) {
    char sql[128];
    if (point >= 0)
        snprintf(sql, sizeof sql, "SELECT id,bal FROM account WHERE id=%d", point);
    else if (low >= 0)
        snprintf(sql, sizeof sql, "SELECT id,bal FROM account WHERE bal BETWEEN %d AND %d ORDER BY id",
                 low, low + 2);
    else
        strcpy(sql, "SELECT id,bal FROM account ORDER BY id");
    sqlite3_stmt *s = NULL;
    CHECK(sqlite3_prepare_v2(db, sql, -1, &s, NULL) == SQLITE_OK);
    for (int i = 0; i < ACCOUNTS; ++i) {
        int v = state->bal[i];
        if (point >= 0 && i != point) continue;
        if (low >= 0 && (v < low || v > low + 2)) continue;
        CHECK(sqlite3_step(s) == SQLITE_ROW);
        CHECK(sqlite3_column_type(s, 0) == SQLITE_INTEGER && sqlite3_column_int64(s, 0) == i);
        CHECK(sqlite3_column_type(s, 1) == SQLITE_INTEGER && sqlite3_column_int64(s, 1) == v);
    }
    CHECK(sqlite3_step(s) == SQLITE_DONE);
    CHECK(sqlite3_finalize(s) == SQLITE_OK);
}

static void update(sqlite3 *db, int id, int delta) {
    char sql[96];
    snprintf(sql, sizeof sql, "UPDATE account SET bal=bal+(%d) WHERE id=%d", delta, id);
    run(db, sql);
    CHECK(sqlite3_changes(db) == 1);
}

static void apply(Ledger *state, const Tx *t) {
    if (!t->audit && !t->undo) {
        state->bal[t->from] -= t->amount;
        state->bal[t->to] += t->amount;
    }
}

/* The SQL reads were checked against before. A possible serial predecessor
 * must yield those same reads, including absence from an indexed range. */
static int reads_match(const Tx *t, const Ledger *state) {
    for (int i = 0; i < ACCOUNTS; ++i) {
        int a = state->bal[i], b = t->before.bal[i];
        if (a == b) continue;
        if (t->audit || i == t->from || i == t->to) return 0;
        if (t->range && ((a >= t->low && a <= t->low + 2) ||
                         (b >= t->low && b <= t->low + 2))) return 0;
    }
    return 1;
}

/* At most 5! serial orders. A transaction that finished before another
 * started must come first. Conflicted and aborted transactions are absent. */
static int serializable(const Tx *tx, unsigned pending, Ledger state, const Ledger *final) {
    if (!pending) return memcmp(state.bal, final->bal, sizeof state.bal) == 0;
    for (int i = 0; i < CLIENTS; ++i) {
        unsigned bit = 1u << i;
        if (!(pending & bit) || !reads_match(&tx[i], &state)) continue;
        int blocked = 0;
        for (int j = 0; j < CLIENTS; ++j)
            if ((pending & (1u << j)) && tx[j].end < tx[i].start) blocked = 1;
        if (blocked) continue;
        Ledger next = state;
        apply(&next, &tx[i]);
        if (serializable(tx, pending ^ bit, next, final)) return 1;
    }
    return 0;
}

static void check_verifier(void) {
    Ledger initial = {{100, 100, 100, 100}};
    Tx tx[CLIENTS] = {
        {.before = initial, .start = 1, .end = 4, .from = 0, .to = 1, .amount = 1},
        {.before = initial, .start = 2, .end = 5, .from = 2, .to = 3, .amount = 1}
    };
    Ledger final = initial;
    apply(&final, &tx[0]);
    apply(&final, &tx[1]);
    CHECK(serializable(tx, 3, initial, &final));
    CHECK(!serializable(tx, 3, initial, &initial));

    /* Both transfers move a balance into a range each saw empty. Neither
     * can be second. A single range read can precede the other transfer
     * unless their invocation and completion times forbid that order. */
    tx[0].range = tx[1].range = 1;
    tx[0].low = tx[1].low = 101;
    CHECK(!serializable(tx, 3, initial, &final));
    tx[0].range = 0;
    CHECK(serializable(tx, 3, initial, &final));
    tx[1].start = 5;
    tx[1].end = 6;
    CHECK(!serializable(tx, 3, initial, &final));
}

static void trial(void) {
    random_state = seed;
    tick = 0;
    sqlite3 *db[CLIENTS + 1];
    int flags = SQLITE_OPEN_MEMORY | SQLITE_OPEN_SHAREDCACHE | SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE;
    for (client = 0; client <= CLIENTS; ++client) {
        CHECK(sqlite3_open_v2("native-sim", &db[client], flags, NULL) == SQLITE_OK);
        CHECK(sqlite3_extended_result_codes(db[client], 1) == SQLITE_OK);
    }
    sqlite3 *observer = db[CLIENTS];
    Ledger initial, committed;
    run(observer, "CREATE TABLE account(id INTEGER PRIMARY KEY, bal INTEGER);"
                  "CREATE INDEX by_bal ON account(bal); BEGIN");
    for (int i = 0; i < ACCOUNTS; ++i) {
        char sql[80];
        initial.bal[i] = 97 + (int)pick(7);
        snprintf(sql, sizeof sql, "INSERT INTO account VALUES(%d,%d)", i, initial.bal[i]);
        run(observer, sql);
    }
    run(observer, "COMMIT");
    committed = initial;
    Tx tx[CLIENTS] = {0};
    int ready[CLIENTS], nready = CLIENTS;
    unsigned accepted = 0;
    for (int i = 0; i < CLIENTS; ++i) {
        ready[i] = i;
        Tx *t = &tx[i];
        t->from = pick(ACCOUNTS);
        t->to = (t->from + 1 + pick(ACCOUNTS - 1)) % ACCOUNTS;
        t->amount = 1 + pick(5);
        t->audit = pick(5) == 0;
        t->range = !t->audit && pick(2);
        t->low = 94 + pick(12);
        t->undo = !t->audit && pick(6) == 0;
        t->abort = !t->audit && pick(10) == 0;
    }
    while (nready) {
        int slot = pick(nready);
        client = ready[slot];
        sqlite3 *c = db[client];
        Tx *t = &tx[client];
        ++tick;
        switch (t->step++) {
        case BEGIN_TX:
            t->start = tick;
            t->before = committed;
            run(c, "BEGIN");
            break;
        case READ_SOURCE:
            read_rows(c, &t->before, t->audit ? -1 : t->from, -1);
            if (t->audit) t->step = REREAD;
            break;
        case READ_DEST:
            read_rows(c, &t->before, t->to, -1);
            if (!t->range) t->step = DEBIT;
            break;
        case READ_RANGE:
            ++ranges;
            read_rows(c, &t->before, -1, t->low);
            break;
        case DEBIT:
            if (t->undo) run(c, "SAVEPOINT s");
            update(c, t->from, -t->amount);
            break;
        case CREDIT:
            update(c, t->to, t->amount);
            if (!t->undo) t->step = REREAD;
            break;
        case UNDO_TRANSFER:
            ++undos;
            run(c, "ROLLBACK TO s; RELEASE s");
            break;
        case REREAD: {
            Ledger local = t->before;
            apply(&local, t);
            if (t->audit) ++audits;
            read_rows(c, &local, t->audit ? -1 : t->from, -1);
            if (!t->audit) read_rows(c, &local, t->to, -1);
            break;
        }
        case FINISH:
            t->end = tick;
            if (t->abort) {
                run(c, "ROLLBACK");
                ++rollbacks;
            } else {
                int rc = sqlite3_exec(c, "COMMIT", NULL, NULL, NULL);
                if (rc == SQLITE_BUSY_SNAPSHOT) {
                    CHECK(!t->audit);
                    ++conflicts;
                    run(c, "ROLLBACK");
                } else {
                    CHECK(rc == SQLITE_OK);
                    ++commits;
                    accepted |= 1u << client;
                    apply(&committed, t);
                    CHECK(serializable(tx, accepted, initial, &committed));
                }
            }
            CHECK(sqlite3_get_autocommit(c));
            read_rows(observer, &committed, -1, -1);
            ready[slot] = ready[--nready];
            break;
        }
    }
    for (client = 0; client <= CLIENTS; ++client)
        CHECK(sqlite3_close(db[client]) == SQLITE_OK);
}

static int number(const char *text, uint64_t *out) {
    char *end;
    errno = 0;
    *out = strtoull(text, &end, 0);
    return text[0] >= '0' && text[0] <= '9' && !*end && !errno;
}

int main(int argc, char **argv) {
    uint64_t count = 1000, first = 1;
    if (argc > 3 || (argc > 1 && !number(argv[1], &count)) ||
        (argc > 2 && !number(argv[2], &first)) || !count ||
        count > UINT64_MAX / CLIENTS || first > UINT64_MAX - (count - 1)) {
        fprintf(stderr, "usage: %s [number-of-seeds [first-seed]]\n", argv[0]);
        return 2;
    }
    check_verifier();
    for (uint64_t i = 0; i < count; ++i) {
        seed = first + i;
        trial();
    }
    CHECK(commits + rollbacks + conflicts == count * CLIENTS);
    printf("first=%" PRIu64 " seeds=%" PRIu64 " commits=%" PRIu64
           " conflicts=%" PRIu64 " rollbacks=%" PRIu64 " audits=%" PRIu64
           " range_reads=%" PRIu64 " savepoint_undos=%" PRIu64 "\n",
           first, count, commits, conflicts, rollbacks, audits, ranges, undos);
    return 0;
}
