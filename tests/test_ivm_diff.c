/*
 * tests/test_ivm_diff.c — Phase I2 verification of the Delta-over-MVCC
 * Pinned-Root Diff & Snapshot Read C-API (`include/mvcc_sqlite.h`):
 *   - db_engine_pin_current_root / db_root_pin_txid / db_root_pin_lineage / db_root_pin_release
 *   - db_engine_diff_pins (O(changed-pages) CoW B+Tree diff + multi-tx coalescing + subtree pruning)
 *   - db_conn_open_pinned (time-travel SQL reads on pinned DbRoot even after newer commits / pin release)
 *   - db_tx_diff_watched (in-commit base_root vs work_root diff filtered by watched table names)
 *
 * Tested on BOTH `:memory:` AND on-disk POSIX CoW files!
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "mvcc_sqlite.h"

#define CHECK(cond, msg, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " msg "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        exit(1); \
    } \
} while (0)

typedef struct {
    int inserts;
    int deletes;
    int updates;
    int other;
    int saw_orders;
    int saw_notes;
    int saw_old_and_new_on_update;
} diff_acc;

static int collect_diff_cb(void *ud, const db_diff_entry *e) {
    diff_acc *a = (diff_acc *)ud;
    if (e->name) {
        if (strcmp(e->name, "orders") == 0) a->saw_orders++;
        if (strcmp(e->name, "notes") == 0) a->saw_notes++;
    }
    switch (e->kind) {
        case DB_DIFF_ROW_INSERT:
            CHECK(e->old_bytes == NULL && e->old_len == 0, "INSERT must have empty old_bytes");
            CHECK(e->new_bytes != NULL && e->new_len > 0, "INSERT must have non-empty new_bytes");
            a->inserts++;
            break;
        case DB_DIFF_ROW_DELETE:
            CHECK(e->old_bytes != NULL && e->old_len > 0, "DELETE must have non-empty old_bytes");
            CHECK(e->new_bytes == NULL && e->new_len == 0, "DELETE must have empty new_bytes");
            a->deletes++;
            break;
        case DB_DIFF_ROW_UPDATE:
            CHECK(e->old_bytes != NULL && e->old_len > 0, "UPDATE must have old_bytes");
            CHECK(e->new_bytes != NULL && e->new_len > 0, "UPDATE must have new_bytes");
            a->updates++;
            a->saw_old_and_new_on_update++;
            break;
        default:
            a->other++;
            break;
    }
    return 0;
}

static int64_t query_int64(db_conn *conn, const char *sql) {
    db_stmt *st = NULL;
    CHECK(db_prepare(conn, sql, -1, &st, NULL) == DB_OK, "prepare failed: %s (%s)", sql, db_errmsg(conn));
    int rc = db_step_blocking(st);
    CHECK(rc == DB_ROW, "expected DB_ROW for %s, got %d", sql, rc);
    int64_t v = db_column_int64(st, 0);
    db_finalize(st);
    return v;
}

static void run_suite(const char *label, const char *uri) {
    printf("Testing pinned-root MVCC diff API on %s (%s)...\n", label, uri);

    db_engine *eng = NULL;
    db_worker *wrk = NULL;
    db_conn *conn = NULL;
    CHECK(db_engine_open(uri, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, &eng) == DB_OK, "engine open");
    wrk = db_worker_create(0);
    CHECK(wrk != NULL, "worker create");
    CHECK(db_conn_open(eng, wrk, &conn) == DB_OK, "conn open");

    char *err = NULL;
    CHECK(db_exec(conn,
        "CREATE TABLE orders (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, status TEXT NOT NULL, amount INTEGER NOT NULL);"
        "CREATE TABLE notes (id TEXT PRIMARY KEY, body TEXT NOT NULL);"
        "INSERT INTO orders VALUES ('o1', 'u1', 'open', 100), ('o2', 'u1', 'open', 200), ('o3', 'u2', 'closed', 50);"
        "INSERT INTO notes VALUES ('n1', 'hello');",
        &err) == DB_OK, "setup DDL/seed: %s", err ? err : "");

    /* 1. Pin root p0 */
    db_root_pin *p0 = NULL;
    CHECK(db_engine_pin_current_root(eng, &p0) == DB_OK && p0 != NULL, "pin p0");
    uint64_t tx0 = db_root_pin_txid(p0);
    uint64_t lin0 = db_root_pin_lineage(p0);
    CHECK(tx0 > 0, "tx0 > 0");

    /* Same-pin diff short-circuits cleanly with 0 entries */
    diff_acc same = {0};
    db_diff_stats st_same = {0};
    CHECK(db_engine_diff_pins(eng, p0, p0, DB_DIFF_DEFAULT, collect_diff_cb, &same, &st_same) == DB_OK, "same diff");
    CHECK(st_same.entry_count == 0 && same.inserts == 0 && same.updates == 0 && same.deletes == 0, "same pin 0 entries");

    /* 2. Apply multiple commits:
     *    - Insert o4 (net INSERT)
     *    - Update o1 amount 100->150, then 150->175 (coalesced single UPDATE!)
     *    - Delete o2 (net DELETE)
     *    - Insert o_temp then Delete o_temp across 2 txs (coalesced to ZERO!)
     *    - Insert n2 into notes
     */
    CHECK(db_exec(conn, "INSERT INTO orders VALUES ('o4', 'u2', 'open', 300);", &err) == DB_OK, "ins o4");
    CHECK(db_exec(conn, "UPDATE orders SET amount = 150 WHERE id = 'o1';", &err) == DB_OK, "upd o1 #1");
    CHECK(db_exec(conn, "UPDATE orders SET amount = 175 WHERE id = 'o1';", &err) == DB_OK, "upd o1 #2");
    CHECK(db_exec(conn, "DELETE FROM orders WHERE id = 'o2';", &err) == DB_OK, "del o2");
    CHECK(db_exec(conn, "INSERT INTO orders VALUES ('o_tmp', 'u9', 'open', 999);", &err) == DB_OK, "ins tmp");
    CHECK(db_exec(conn, "DELETE FROM orders WHERE id = 'o_tmp';", &err) == DB_OK, "del tmp");
    CHECK(db_exec(conn, "INSERT INTO notes VALUES ('n2', 'world');", &err) == DB_OK, "ins n2");

    /* 3. Pin root p1 & verify coalesced diff p0 -> p1 */
    db_root_pin *p1 = NULL;
    CHECK(db_engine_pin_current_root(eng, &p1) == DB_OK && p1 != NULL, "pin p1");
    CHECK(db_root_pin_txid(p1) > tx0, "tx1 > tx0");
    CHECK(db_root_pin_lineage(p1) == lin0, "same lineage across normal commits");

    diff_acc acc = {0};
    db_diff_stats stats = {0};
    CHECK(db_engine_diff_pins(eng, p0, p1, DB_DIFF_DEFAULT, collect_diff_cb, &acc, &stats) == DB_OK, "diff p0->p1");
    /* orders: +o4 (ins), ~o1 (upd), -o2 (del), o_tmp cancelled! notes: +n2 (ins) */
    CHECK(acc.inserts == 2, "expected 2 inserts (o4, n2), got %d", acc.inserts);
    CHECK(acc.updates == 1, "expected 1 coalesced update (o1), got %d", acc.updates);
    CHECK(acc.deletes == 1, "expected 1 delete (o2), got %d", acc.deletes);
    CHECK(acc.saw_orders == 3 && acc.saw_notes == 1, "expected 3 orders + 1 notes, got %d/%d", acc.saw_orders, acc.saw_notes);
    CHECK(acc.saw_old_and_new_on_update == 1, "update carried both old & new bytes");

    /* 4. Open pinned read-only connection on p0 and release p0 early! */
    db_conn *conn_p0 = NULL;
    CHECK(db_conn_open_pinned(eng, wrk, p0, &conn_p0) == DB_OK && conn_p0 != NULL, "open pinned p0");
    db_root_pin_release(p0);
    p0 = NULL;

    /* conn_p0 must STILL see the exact old snapshot (sum = 100+200+50 = 350, 3 orders)
     * while live conn sees the new state (sum = 175+50+300 = 525, 3 orders)! */
    int64_t sum_p0 = query_int64(conn_p0, "SELECT SUM(amount) FROM orders");
    int64_t sum_live = query_int64(conn, "SELECT SUM(amount) FROM orders");
    CHECK(sum_p0 == 350, "pinned p0 sum expected 350, got %lld", (long long)sum_p0);
    CHECK(sum_live == 525, "live sum expected 525, got %lld", (long long)sum_live);
    CHECK(db_conn_close(conn_p0) == DB_OK, "close conn_p0");

    /* 5. Test db_tx_diff_watched inside an open RW transaction before db_commit */
    CHECK(db_begin(conn, DB_READ_WRITE) == DB_OK, "begin rw tx");
    CHECK(db_exec(conn, "INSERT INTO orders VALUES ('o5', 'u1', 'open', 400);", &err) == DB_OK, "tx ins o5");
    CHECK(db_exec(conn, "UPDATE orders SET amount = 425 WHERE id = 'o5';", &err) == DB_OK, "tx upd o5");
    CHECK(db_exec(conn, "INSERT INTO orders VALUES ('o6', 'u1', 'open', 10);", &err) == DB_OK, "tx ins o6");
    CHECK(db_exec(conn, "DELETE FROM orders WHERE id = 'o6';", &err) == DB_OK, "tx del o6");
    CHECK(db_exec(conn, "UPDATE orders SET status = 'closed' WHERE id = 'o4';", &err) == DB_OK, "tx upd o4");
    CHECK(db_exec(conn, "INSERT INTO notes VALUES ('n3', 'unwatched');", &err) == DB_OK, "tx ins n3");

    const char *watched[] = { "orders" };
    diff_acc tx_acc = {0};
    db_diff_stats tx_st = {0};
    CHECK(db_tx_diff_watched(conn, watched, 1, collect_diff_cb, &tx_acc, &tx_st) == DB_OK, "db_tx_diff_watched");
    /* Filtered to 'orders': +o5 (ins+upd coalesced to 1 INSERT!), ~o4 (1 UPDATE), o6 cancelled, n3 skipped! */
    CHECK(tx_acc.inserts == 1, "tx watched expected 1 insert (o5), got %d", tx_acc.inserts);
    CHECK(tx_acc.updates == 1, "tx watched expected 1 update (o4), got %d", tx_acc.updates);
    CHECK(tx_acc.deletes == 0, "tx watched expected 0 deletes, got %d", tx_acc.deletes);
    CHECK(tx_acc.saw_notes == 0, "unwatched 'notes' must be skipped");
    CHECK(db_commit(conn) == DB_OK, "commit rw tx");

    /* Verify committed state */
    int64_t sum_after = query_int64(conn, "SELECT SUM(amount) FROM orders");
    CHECK(sum_after == 525 + 425, "expected sum 950 after commit, got %lld", (long long)sum_after);

    db_root_pin_release(p1);
    CHECK(db_conn_close(conn) == DB_OK, "close conn");
    db_worker_destroy(wrk);
    CHECK(db_engine_close(eng) == DB_OK, "close engine");
    printf("  PASS %s!\n", label);
}

int main(void) {
    run_suite(":memory:", ":memory:");

    char tmp_path[256];
    snprintf(tmp_path, sizeof(tmp_path), "/tmp/test_ivm_diff_%d.db", (int)getpid());
    unlink(tmp_path);
    char shm_path[272];
    snprintf(shm_path, sizeof(shm_path), "%s.shm", tmp_path);
    unlink(shm_path);
    char wal_path[272];
    snprintf(wal_path, sizeof(wal_path), "%s-wal", tmp_path);
    unlink(wal_path);

    run_suite("POSIX CoW", tmp_path);

    unlink(tmp_path);
    unlink(shm_path);
    unlink(wal_path);
    printf("ALL test_ivm_diff checks passed!\n");
    return 0;
}
