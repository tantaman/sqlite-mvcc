/*
 * test_branching.c — Comprehensive test suite for persistent object-storage
 * branches, immutable snapshots, monotonic reset/promote, O(changed-pages)
 * structural CoW diff, branch-safe two-phase GC sweep, Tier-2 cache sharing,
 * and concurrent multi-branch writers.
 */

#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <inttypes.h>
#include <string.h>
#include <pthread.h>
#include <unistd.h>
#include <sys/stat.h>
#include <dirent.h>

#include "mvcc_sqlite.h"

static int g_failures = 0;

#define REQUIRE(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_failures++; \
        return 1; \
    } \
} while (0)

static int conn_exec_ok(db_conn *c, const char *sql) {
    int rc = db_exec(c, sql, NULL);
    if (rc != DB_OK) {
        fprintf(stderr, "  SQL error (%d): %s  [sql=%s]\n", rc, db_errmsg(c) ? db_errmsg(c) : "?", sql);
        return 0;
    }
    return 1;
}

static int conn_query_i64(db_conn *c, const char *sql, int64_t *out) {
    db_stmt *st = NULL;
    if (db_prepare(c, sql, -1, &st, NULL) != DB_OK || !st) return 0;
    int rc = db_step_blocking(st);
    int ok = 0;
    if (rc == DB_ROW) {
        *out = db_column_int64(st, 0);
        ok = 1;
    }
    db_finalize(st);
    return ok;
}

static int conn_query_text(db_conn *c, const char *sql, char *buf, size_t cap) {
    db_stmt *st = NULL;
    if (db_prepare(c, sql, -1, &st, NULL) != DB_OK || !st) return 0;
    int rc = db_step_blocking(st);
    int ok = 0;
    if (rc == DB_ROW) {
        const char *s = db_column_text(st, 0);
        if (s) {
            snprintf(buf, cap, "%s", s);
            ok = 1;
        }
    }
    db_finalize(st);
    return ok;
}

static void rm_rf_dir(const char *dir) {
    DIR *d = opendir(dir);
    if (!d) return;
    struct dirent *ent;
    char path[1024];
    while ((ent = readdir(d)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) continue;
        snprintf(path, sizeof(path), "%s/%s", dir, ent->d_name);
        unlink(path);
    }
    closedir(d);
    rmdir(dir);
}

typedef struct BranchListAcc {
    int count;
    char names[32][64];
    char parents[32][64];
    int pis[32];
    uint64_t fork_txids[32];
} BranchListAcc;

static int branch_list_cb(void *ud, const db_branch_info *info) {
    BranchListAcc *acc = (BranchListAcc *)ud;
    if (acc->count < 32) {
        snprintf(acc->names[acc->count], 64, "%s", info->name ? info->name : "");
        snprintf(acc->parents[acc->count], 64, "%s", info->parent ? info->parent : "");
        acc->pis[acc->count] = info->parent_is_snapshot;
        acc->fork_txids[acc->count] = info->fork_txid;
        acc->count++;
    }
    return 0;
}

typedef struct SnapListAcc {
    int count;
    char names[32][64];
    char srcs[32][64];
    uint64_t txids[32];
} SnapListAcc;

static int snap_list_cb(void *ud, const db_snapshot_info *info) {
    SnapListAcc *acc = (SnapListAcc *)ud;
    if (acc->count < 32) {
        snprintf(acc->names[acc->count], 64, "%s", info->name ? info->name : "");
        snprintf(acc->srcs[acc->count], 64, "%s", info->source_branch ? info->source_branch : "");
        acc->txids[acc->count] = info->txid;
        acc->count++;
    }
    return 0;
}

typedef struct DiffAcc {
    int table_adds;
    int table_drops;
    int table_schemas;
    int index_adds;
    int index_drops;
    int row_inserts;
    int row_deletes;
    int row_updates;
    int64_t sum_insert_rowids;
    int64_t sum_delete_rowids;
    int64_t sum_update_rowids;
} DiffAcc;

static int diff_acc_cb(void *ud, const db_diff_entry *e) {
    DiffAcc *a = (DiffAcc *)ud;
    switch (e->kind) {
        case DB_DIFF_TABLE_ADD:    a->table_adds++; break;
        case DB_DIFF_TABLE_DROP:   a->table_drops++; break;
        case DB_DIFF_TABLE_SCHEMA: a->table_schemas++; break;
        case DB_DIFF_INDEX_ADD:    a->index_adds++; break;
        case DB_DIFF_INDEX_DROP:   a->index_drops++; break;
        case DB_DIFF_ROW_INSERT:   a->row_inserts++; a->sum_insert_rowids += e->rowid; break;
        case DB_DIFF_ROW_DELETE:   a->row_deletes++; a->sum_delete_rowids += e->rowid; break;
        case DB_DIFF_ROW_UPDATE:   a->row_updates++; a->sum_update_rowids += e->rowid; break;
        default: break;
    }
    return 0;
}

/* =========================================================================
 * Test 1: Branch lifecycle, URI routing, typo safety, independent R/W,
 *         PRAGMA branches, delete + recreate with same name
 * ========================================================================= */
static int test_1_branch_lifecycle(void) {
    printf("[Test 1] Branch lifecycle, URI routing, typo safety & delete+recreate...\n");
    const char *base_uri = "mem://br_t1/app";
    const char *exp_uri  = "mem://br_t1/app?branch=exp";
    const char *bad_uri  = "mem://br_t1/app?branch=does_not_exist";
    const char *both_uri = "mem://br_t1/app?branch=exp&snapshot=v1";

    db_engine *eng_main = NULL, *eng_exp = NULL, *eng_bad = NULL;
    db_conn *c_main = NULL, *c_exp = NULL;

    REQUIRE(db_engine_open(base_uri, 0, &eng_main) == DB_OK, "open main failed");
    REQUIRE(db_conn_open(eng_main, NULL, &c_main) == DB_OK, "conn main failed");
    REQUIRE(conn_exec_ok(c_main, "CREATE TABLE kv (id INTEGER PRIMARY KEY, v TEXT)"), "create table");
    REQUIRE(conn_exec_ok(c_main, "CREATE INDEX idx_kv_v ON kv(v)"), "create idx");
    REQUIRE(conn_exec_ok(c_main, "INSERT INTO kv VALUES (1, 'one'), (2, 'two'), (3, 'three')"), "seed");

    /* Opening a nonexistent branch or conflicting branch+snapshot URI must fail cleanly */
    REQUIRE(db_engine_open(bad_uri, 0, &eng_bad) != DB_OK && eng_bad == NULL,
            "expected opening nonexistent branch to fail");
    REQUIRE(db_engine_open(both_uri, 0, &eng_bad) != DB_OK && eng_bad == NULL,
            "expected opening branch+snapshot together to fail");

    /* Invalid branch names must be rejected */
    REQUIRE(db_engine_branch_create(eng_main, "main", DB_REF_BRANCH, "main") == DB_MISUSE,
            "creating 'main' should fail with DB_MISUSE");
    REQUIRE(db_engine_branch_create(eng_main, "../evil", DB_REF_BRANCH, "main") == DB_MISUSE,
            "path traversal branch name should fail");
    REQUIRE(db_engine_branch_create(eng_main, "a/b", DB_REF_BRANCH, "main") == DB_MISUSE,
            "slash in branch name should fail");
    REQUIRE(db_engine_branch_delete(eng_main, "main") == DB_MISUSE,
            "deleting 'main' should fail");

    /* O(1) fork branch "exp" from "main" */
    db_obj_stats os0, os1;
    REQUIRE(db_engine_obj_stats(eng_main, &os0) == DB_OK, "obj_stats 0");
    REQUIRE(db_engine_branch_create(eng_main, "exp", DB_REF_BRANCH, NULL) == DB_OK, "create exp failed");
    REQUIRE(db_engine_obj_stats(eng_main, &os1) == DB_OK, "obj_stats 1");
    REQUIRE(os1.puts == os0.puts, "expected 0 data segment PUTs on O(1) fork, got +%" PRIu64, os1.puts - os0.puts);

    /* Duplicate create must fail with DB_CONSTRAINT */
    REQUIRE(db_engine_branch_create(eng_main, "exp", DB_REF_BRANCH, "main") == DB_CONSTRAINT,
            "duplicate branch create should return DB_CONSTRAINT");

    /* Open "exp" via URI and verify inherited rows + independent divergence */
    REQUIRE(db_engine_open(exp_uri, 0, &eng_exp) == DB_OK, "open exp failed");
    REQUIRE(db_conn_open(eng_exp, NULL, &c_exp) == DB_OK, "conn exp failed");

    int64_t cnt = 0;
    REQUIRE(conn_query_i64(c_exp, "SELECT COUNT(*) FROM kv", &cnt) && cnt == 3,
            "exp expected 3 inherited rows, got %" PRId64, cnt);

    /* Mutate both branches independently, including DDL on exp */
    REQUIRE(conn_exec_ok(c_main, "INSERT INTO kv VALUES (4, 'main_four')"), "main insert");
    REQUIRE(conn_exec_ok(c_main, "UPDATE kv SET v = 'main_one' WHERE id = 1"), "main update");

    REQUIRE(conn_exec_ok(c_exp, "INSERT INTO kv VALUES (4, 'exp_four'), (5, 'exp_five')"), "exp insert");
    REQUIRE(conn_exec_ok(c_exp, "DELETE FROM kv WHERE id = 2"), "exp delete");
    REQUIRE(conn_exec_ok(c_exp, "CREATE TABLE extra (k INTEGER PRIMARY KEY, n INT)"), "exp ddl");
    REQUIRE(conn_exec_ok(c_exp, "INSERT INTO extra VALUES (10, 100)"), "exp extra insert");

    /* Verify strict isolation */
    char txt[64] = {0};
    REQUIRE(conn_query_i64(c_main, "SELECT COUNT(*) FROM kv", &cnt) && cnt == 4, "main count=4");
    REQUIRE(conn_query_text(c_main, "SELECT v FROM kv WHERE id = 4", txt, sizeof(txt)) &&
            strcmp(txt, "main_four") == 0, "main id=4");
    REQUIRE(conn_query_i64(c_exp, "SELECT COUNT(*) FROM kv", &cnt) && cnt == 4, "exp count=4");
    REQUIRE(conn_query_text(c_exp, "SELECT v FROM kv WHERE id = 4", txt, sizeof(txt)) &&
            strcmp(txt, "exp_four") == 0, "exp id=4");
    REQUIRE(conn_query_i64(c_exp, "SELECT n FROM extra WHERE k = 10", &cnt) && cnt == 100, "exp extra=100");

    /* Verify branch_list API and PRAGMA branches */
    BranchListAcc bl;
    memset(&bl, 0, sizeof(bl));
    REQUIRE(db_engine_branch_list(eng_main, branch_list_cb, &bl) == DB_OK, "branch_list failed");
    REQUIRE(bl.count == 2 && strcmp(bl.names[0], "main") == 0 && strcmp(bl.names[1], "exp") == 0,
            "expected [main, exp], got count=%d", bl.count);
    REQUIRE(strcmp(bl.parents[1], "main") == 0 && bl.pis[1] == 0 && bl.fork_txids[1] > 0,
            "unexpected exp lineage parent=%s pis=%d tx=%" PRIu64, bl.parents[1], bl.pis[1], bl.fork_txids[1]);

    db_stmt *pst = NULL;
    REQUIRE(db_prepare(c_main, "PRAGMA branches", -1, &pst, NULL) == DB_OK, "PRAGMA branches prepare");
    int pr_rows = 0;
    while (db_step_blocking(pst) == DB_ROW) pr_rows++;
    db_finalize(pst);
    REQUIRE(pr_rows == 2, "PRAGMA branches expected 2 rows, got %d", pr_rows);

    /* Close, delete "exp", verify open fails, then recreate "exp" cleanly from new "main" */
    db_conn_close(c_exp);
    db_engine_close(eng_exp);
    eng_exp = NULL; c_exp = NULL;

    REQUIRE(db_engine_branch_delete(eng_main, "exp") == DB_OK, "delete exp failed");
    REQUIRE(db_engine_open(exp_uri, 0, &eng_bad) != DB_OK, "deleted exp must not open");

    REQUIRE(db_engine_branch_create(eng_main, "exp", DB_REF_BRANCH, "main") == DB_OK,
            "recreate exp with same name failed");
    REQUIRE(db_engine_open(exp_uri, 0, &eng_exp) == DB_OK, "reopen recreated exp failed");
    REQUIRE(db_conn_open(eng_exp, NULL, &c_exp) == DB_OK, "conn recreated exp failed");
    REQUIRE(conn_query_text(c_exp, "SELECT v FROM kv WHERE id = 4", txt, sizeof(txt)) &&
            strcmp(txt, "main_four") == 0,
            "recreated exp should inherit new main state, got %s", txt);

    db_conn_close(c_exp);
    db_engine_close(eng_exp);
    db_conn_close(c_main);
    db_engine_close(eng_main);
    printf("  PASS Test 1\n");
    return 0;
}

/* =========================================================================
 * Test 2: Immutable snapshots, read-only enforcement, fork from snapshot
 * ========================================================================= */
static int test_2_snapshots(void) {
    printf("[Test 2] Immutable snapshots, read-only enforcement & fork from snapshot...\n");
    const char *base_uri = "mem://br_t2/app";
    const char *snap_uri = "mem://br_t2/app?snapshot=v1";
    const char *fix_uri  = "mem://br_t2/app?branch=hotfix";

    db_engine *eng = NULL, *eng_snap = NULL, *eng_fix = NULL;
    db_conn *c = NULL, *c_snap = NULL, *c_fix = NULL;

    REQUIRE(db_engine_open(base_uri, 0, &eng) == DB_OK, "open main");
    REQUIRE(db_conn_open(eng, NULL, &c) == DB_OK, "conn main");
    REQUIRE(conn_exec_ok(c, "CREATE TABLE docs (id INTEGER PRIMARY KEY, body TEXT)"), "create docs");
    REQUIRE(conn_exec_ok(c, "INSERT INTO docs VALUES (1, 'alpha'), (2, 'beta')"), "seed docs");

    REQUIRE(db_engine_snapshot_create(eng, "v1", NULL) == DB_OK, "create snapshot v1");
    REQUIRE(db_engine_snapshot_create(eng, "v1", "main") == DB_CONSTRAINT, "duplicate snapshot must fail");

    /* Heavily mutate main after snapshot */
    REQUIRE(conn_exec_ok(c, "UPDATE docs SET body = 'MUTATED' WHERE id = 1"), "mutate 1");
    REQUIRE(conn_exec_ok(c, "DELETE FROM docs WHERE id = 2"), "delete 2");
    REQUIRE(conn_exec_ok(c, "INSERT INTO docs VALUES (3, 'gamma')"), "insert 3");

    /* Open snapshot read-only via URI */
    REQUIRE(db_engine_open(snap_uri, 0, &eng_snap) == DB_OK, "open snapshot v1");
    REQUIRE(db_conn_open(eng_snap, NULL, &c_snap) == DB_OK, "conn snapshot v1");

    char txt[64] = {0};
    int64_t cnt = 0;
    REQUIRE(conn_query_i64(c_snap, "SELECT COUNT(*) FROM docs", &cnt) && cnt == 2,
            "snapshot v1 expected 2 rows, got %" PRId64, cnt);
    REQUIRE(conn_query_text(c_snap, "SELECT body FROM docs WHERE id = 1", txt, sizeof(txt)) &&
            strcmp(txt, "alpha") == 0, "snapshot v1 id=1 expected alpha, got %s", txt);

    /* Writes on snapshot must fail with DB_READONLY */
    int wrc = db_exec(c_snap, "INSERT INTO docs VALUES (99, 'nope')", NULL);
    REQUIRE(wrc == DB_READONLY, "expected DB_READONLY writing to snapshot, got %d", wrc);

    /* Verify snapshot list & PRAGMA snapshots */
    SnapListAcc sl;
    memset(&sl, 0, sizeof(sl));
    REQUIRE(db_engine_snapshot_list(eng, snap_list_cb, &sl) == DB_OK, "snapshot_list");
    REQUIRE(sl.count == 1 && strcmp(sl.names[0], "v1") == 0 && strcmp(sl.srcs[0], "main") == 0,
            "unexpected snapshot list count=%d", sl.count);

    db_stmt *pst = NULL;
    REQUIRE(db_prepare(c, "PRAGMA snapshots", -1, &pst, NULL) == DB_OK, "PRAGMA snapshots prepare");
    int pr_rows = 0;
    while (db_step_blocking(pst) == DB_ROW) pr_rows++;
    db_finalize(pst);
    REQUIRE(pr_rows == 1, "PRAGMA snapshots expected 1 row, got %d", pr_rows);

    /* Fork writable branch "hotfix" from snapshot "v1" */
    REQUIRE(db_engine_branch_create(eng, "hotfix", DB_REF_SNAPSHOT, "v1") == DB_OK,
            "fork hotfix from snapshot v1");
    REQUIRE(db_engine_open(fix_uri, 0, &eng_fix) == DB_OK, "open hotfix");
    REQUIRE(db_conn_open(eng_fix, NULL, &c_fix) == DB_OK, "conn hotfix");
    REQUIRE(conn_query_text(c_fix, "SELECT body FROM docs WHERE id = 1", txt, sizeof(txt)) &&
            strcmp(txt, "alpha") == 0, "hotfix should inherit v1 alpha");
    REQUIRE(conn_exec_ok(c_fix, "INSERT INTO docs VALUES (10, 'patched')"), "write to hotfix");
    REQUIRE(conn_query_i64(c_fix, "SELECT COUNT(*) FROM docs", &cnt) && cnt == 3, "hotfix count=3");

    /* Snapshot v1 remains completely unchanged */
    REQUIRE(conn_query_i64(c_snap, "SELECT COUNT(*) FROM docs", &cnt) && cnt == 2, "snap still 2");

    /* Delete snapshot v1; hotfix continues working cleanly */
    db_conn_close(c_snap);
    db_engine_close(eng_snap);
    REQUIRE(db_engine_snapshot_delete(eng, "v1") == DB_OK, "delete snapshot v1");
    db_engine *eng_gone = NULL;
    REQUIRE(db_engine_open(snap_uri, 0, &eng_gone) != DB_OK, "deleted snapshot must not open");
    REQUIRE(conn_query_text(c_fix, "SELECT body FROM docs WHERE id = 10", txt, sizeof(txt)) &&
            strcmp(txt, "patched") == 0, "hotfix intact after snap delete");

    db_conn_close(c_fix);
    db_engine_close(eng_fix);
    db_conn_close(c);
    db_engine_close(eng);
    printf("  PASS Test 2\n");
    return 0;
}

/* =========================================================================
 * Test 3: Inline Tier-1 delta fork & 10-hop deep branch chain
 * ========================================================================= */
static int test_3_inline_delta_and_deep_chain(void) {
    printf("[Test 3] Inline delta fork & 10-hop deep branch chain...\n");
    const char *base_uri = "mem://br_t3/app";
    db_engine *eng = NULL;
    db_conn *c = NULL;
    REQUIRE(db_engine_open(base_uri, 0, &eng) == DB_OK, "open main");
    REQUIRE(db_conn_open(eng, NULL, &c) == DB_OK, "conn main");
    REQUIRE(conn_exec_ok(c, "CREATE TABLE chain (id INTEGER PRIMARY KEY, hop TEXT)"), "create chain");
    /* Small inserts sit inside meta/head.delta (Tier-1 inline delta) */
    REQUIRE(conn_exec_ok(c, "INSERT INTO chain VALUES (0, 'main')"), "insert 0");
    REQUIRE(conn_exec_ok(c, "INSERT INTO chain VALUES (100, 'delta1')"), "insert 100");

    /* Chain 10 branches deep, each adding one row via inline delta */
    char prev_name[32] = "main";
    for (int hop = 1; hop <= 10; hop++) {
        char bname[32], buri[128], sql[128];
        snprintf(bname, sizeof(bname), "hop_%d", hop);
        REQUIRE(db_engine_branch_create(eng, bname, DB_REF_BRANCH, prev_name) == DB_OK,
                "fork %s from %s", bname, prev_name);
        snprintf(buri, sizeof(buri), "mem://br_t3/app?branch=%s", bname);
        db_engine *eb = NULL;
        db_conn *cb = NULL;
        REQUIRE(db_engine_open(buri, 0, &eb) == DB_OK, "open %s", bname);
        REQUIRE(db_conn_open(eb, NULL, &cb) == DB_OK, "conn %s", bname);
        snprintf(sql, sizeof(sql), "INSERT INTO chain VALUES (%d, '%s')", hop, bname);
        REQUIRE(conn_exec_ok(cb, sql), "insert hop %d", hop);
        int64_t cnt = 0;
        REQUIRE(conn_query_i64(cb, "SELECT COUNT(*) FROM chain", &cnt) && cnt == hop + 2,
                "%s expected %d rows, got %" PRId64, bname, hop + 2, cnt);
        db_conn_close(cb);
        db_engine_close(eb);
        snprintf(prev_name, sizeof(prev_name), "%s", bname);
    }

    /* Main still has only 2 rows */
    int64_t mcnt = 0;
    REQUIRE(conn_query_i64(c, "SELECT COUNT(*) FROM chain", &mcnt) && mcnt == 2,
            "main expected 2 rows, got %" PRId64, mcnt);
    db_conn_close(c);
    db_engine_close(eng);
    printf("  PASS Test 3\n");
    return 0;
}

/* =========================================================================
 * Test 4: Monotonic reset & promote (fast-forward, diverged DB_CONFLICT,
 *         force promote, remote reader sync & SSI fencing across backward reset)
 * ========================================================================= */
static int test_4_reset_promote_and_ssi_fencing(void) {
    printf("[Test 4] Monotonic reset & promote, remote sync & SSI fencing...\n");
    const char *main_uri = "mem://br_t4/app";
    const char *feat_uri = "mem://br_t4/app?branch=feat";
    const char *div_uri  = "mem://br_t4/app?branch=div";

    db_engine *eng_main = NULL, *eng_reader = NULL, *eng_passive = NULL, *eng_feat = NULL, *eng_div = NULL;
    db_conn *c_main = NULL, *c_reader = NULL, *c_passive = NULL, *c_feat = NULL, *c_div = NULL;

    REQUIRE(db_engine_open(main_uri, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_PRIVATECACHE, &eng_main) == DB_OK, "open main");
    REQUIRE(db_conn_open(eng_main, NULL, &c_main) == DB_OK, "conn main");
    REQUIRE(conn_exec_ok(c_main, "CREATE TABLE acct (id INTEGER PRIMARY KEY, bal INT)"), "create acct");
    REQUIRE(conn_exec_ok(c_main, "INSERT INTO acct VALUES (1, 100), (2, 200)"), "seed acct");

    /* Pin snapshot at early txid before many writes */
    REQUIRE(db_engine_snapshot_create(eng_main, "s0", "main") == DB_OK, "snap s0");

    /* Open independent remote reader on main */
    REQUIRE(db_engine_open(main_uri, SQLITE_OPEN_READWRITE | SQLITE_OPEN_PRIVATECACHE, &eng_reader) == DB_OK, "open reader");
    REQUIRE(db_conn_open(eng_reader, NULL, &c_reader) == DB_OK, "conn reader");

    /* Fork "feat" from main, commit data + DDL on feat (main untouched -> fast-forward eligible!) */
    REQUIRE(db_engine_branch_create(eng_main, "feat", DB_REF_BRANCH, "main") == DB_OK, "fork feat");
    REQUIRE(db_engine_open(feat_uri, 0, &eng_feat) == DB_OK, "open feat");
    REQUIRE(db_conn_open(eng_feat, NULL, &c_feat) == DB_OK, "conn feat");
    REQUIRE(conn_exec_ok(c_feat, "UPDATE acct SET bal = 500 WHERE id = 1"), "feat update");
    REQUIRE(conn_exec_ok(c_feat, "CREATE TABLE audit (id INTEGER PRIMARY KEY, msg TEXT)"), "feat ddl");
    REQUIRE(conn_exec_ok(c_feat, "INSERT INTO audit VALUES (1, 'promoted')"), "feat audit");

    /* Fast-forward promote feat -> main MUST succeed */
    REQUIRE(db_engine_branch_promote(eng_feat, "feat", "main", DB_PROMOTE_FAST_FORWARD) == DB_OK,
            "fast-forward promote failed");

    /* Remote reader on main MUST see promoted data + DDL via sync_remote */
    int updated = 0;
    REQUIRE(db_engine_sync_remote(eng_reader, &updated) == DB_OK && updated == 1,
            "remote reader did not advance after promote");
    int64_t bal = 0;
    char msg[64] = {0};
    REQUIRE(conn_query_i64(c_reader, "SELECT bal FROM acct WHERE id = 1", &bal) && bal == 500,
            "reader expected bal=500, got %" PRId64, bal);
    REQUIRE(conn_query_text(c_reader, "SELECT msg FROM audit WHERE id = 1", msg, sizeof(msg)) &&
            strcmp(msg, "promoted") == 0, "reader expected audit='promoted'");

    /* Fork "div" from main, then advance BOTH main and div (diverged!) */
    REQUIRE(db_engine_sync_remote(eng_main, &updated) == DB_OK, "sync main");
    REQUIRE(db_engine_branch_create(eng_main, "div", DB_REF_BRANCH, "main") == DB_OK, "fork div");
    REQUIRE(db_engine_open(div_uri, 0, &eng_div) == DB_OK, "open div");
    REQUIRE(db_conn_open(eng_div, NULL, &c_div) == DB_OK, "conn div");

    for (int i = 0; i < 15; i++) {
        REQUIRE(conn_exec_ok(c_main, "UPDATE acct SET bal = bal + 1 WHERE id = 2"), "advance main");
    }
    REQUIRE(conn_exec_ok(c_div, "UPDATE acct SET bal = 999 WHERE id = 1"), "advance div");

    /* Fast-forward promote of diverged branch MUST fail with DB_CONFLICT */
    REQUIRE(db_engine_branch_promote(eng_div, "div", "main", DB_PROMOTE_FAST_FORWARD) == DB_CONFLICT,
            "expected DB_CONFLICT on diverged fast-forward promote");

    /* Force promote MUST succeed even though div.txid < main.txid! */
    REQUIRE(db_engine_branch_promote(eng_div, "div", "main", DB_PROMOTE_FORCE) == DB_OK,
            "force promote failed");
    REQUIRE(db_engine_sync_remote(eng_reader, &updated) == DB_OK && updated == 1,
            "remote reader did not advance after force promote (monotonic txid broken!)");
    REQUIRE(conn_query_i64(c_reader, "SELECT bal FROM acct WHERE id = 1", &bal) && bal == 999,
            "reader expected bal=999 after force promote, got %" PRId64, bal);

    /* Open a passive remote reader at the force-promoted state BEFORE resetting to s0 */
    REQUIRE(db_engine_open(main_uri, SQLITE_OPEN_READONLY | SQLITE_OPEN_PRIVATECACHE, &eng_passive) == DB_OK, "open passive reader");
    REQUIRE(db_conn_open(eng_passive, NULL, &c_passive) == DB_OK, "conn passive reader");
    REQUIRE(conn_query_i64(c_passive, "SELECT bal FROM acct WHERE id = 1", &bal) && bal == 999,
            "passive reader expected bal=999 before reset, got %" PRId64, bal);

    /* SSI fencing across backward reset to s0 (where s0.txid << main.txid):
     * Start an in-flight RW transaction on eng_reader BEFORE resetting main to @s0,
     * then try to COMMIT it after the reset — bumped table-epoch MUST fence it with DB_CONFLICT! */
    REQUIRE(db_begin(c_reader, DB_READ_WRITE) == DB_OK, "begin in-flight tx");
    REQUIRE(conn_exec_ok(c_reader, "UPDATE acct SET bal = 777 WHERE id = 2"), "stage stale write");

    REQUIRE(db_engine_branch_reset(eng_main, "main", DB_REF_SNAPSHOT, "s0") == DB_OK,
            "reset main to snapshot s0 failed");

    int crc = db_commit(c_reader);
    REQUIRE(crc == DB_CONFLICT,
            "expected in-flight tx across reset to abort with DB_CONFLICT, got %d", crc);

    /* Passive remote reader syncs cleanly to s0's state (bal=100, 200) despite s0.txid < prior main.txid! */
    REQUIRE(db_engine_sync_remote(eng_passive, &updated) == DB_OK && updated == 1,
            "passive remote reader did not sync after backward reset to s0");
    REQUIRE(conn_query_i64(c_passive, "SELECT bal FROM acct WHERE id = 1", &bal) && bal == 100,
            "passive expected bal=100 after reset to s0, got %" PRId64, bal);
    REQUIRE(conn_query_i64(c_passive, "SELECT bal FROM acct WHERE id = 2", &bal) && bal == 200,
            "passive expected bal=200 after reset to s0, got %" PRId64, bal);

    /* eng_reader also sees s0's state cleanly (already synced during commit conflict) */
    REQUIRE(db_engine_sync_remote(eng_reader, &updated) == DB_OK, "sync reader after conflict");
    REQUIRE(conn_query_i64(c_reader, "SELECT bal FROM acct WHERE id = 1", &bal) && bal == 100,
            "expected bal=100 after reset to s0, got %" PRId64, bal);
    REQUIRE(conn_query_i64(c_reader, "SELECT bal FROM acct WHERE id = 2", &bal) && bal == 200,
            "expected bal=200 after reset to s0, got %" PRId64, bal);

    db_conn_close(c_div); db_engine_close(eng_div);
    db_conn_close(c_feat); db_engine_close(eng_feat);
    db_conn_close(c_passive); db_engine_close(eng_passive);
    db_conn_close(c_reader); db_engine_close(eng_reader);
    db_conn_close(c_main); db_engine_close(eng_main);
    printf("  PASS Test 4\n");
    return 0;
}

/* =========================================================================
 * Test 5: O(changed-pages) structural CoW diff (subtree pruning, inline
 *         delta visibility, schema/index diffs, height-change alignment)
 * ========================================================================= */
static int test_5_structural_diff(void) {
    printf("[Test 5] Structural CoW diff (O(changed-pages) pruning, deltas, height change)...\n");
    const char *main_uri = "mem://br_t5/app";
    const char *diff_uri = "mem://br_t5/app?branch=diff_br";
    const char *tall_uri = "mem://br_t5/app?branch=tall_br";

    db_engine *eng_main = NULL, *eng_diff = NULL, *eng_tall = NULL;
    db_conn *c_main = NULL, *c_diff = NULL, *c_tall = NULL;

    REQUIRE(db_engine_open(main_uri, 0, &eng_main) == DB_OK, "open main");
    REQUIRE(db_conn_open(eng_main, NULL, &c_main) == DB_OK, "conn main");
    REQUIRE(conn_exec_ok(c_main, "CREATE TABLE big (id INTEGER PRIMARY KEY, val TEXT)"), "create big");
    REQUIRE(conn_exec_ok(c_main, "CREATE TABLE doomed (id INTEGER PRIMARY KEY, x INT)"), "create doomed");

    /* Seed 1,200 rows (~25+ leaves, multi-level B+Tree) in one transaction */
    REQUIRE(db_begin(c_main, DB_READ_WRITE) == DB_OK, "begin bulk");
    for (int i = 1; i <= 1200; i++) {
        char sql[128];
        snprintf(sql, sizeof(sql), "INSERT INTO big VALUES (%d, 'payload_row_%05d_abcdefghij')", i, i);
        REQUIRE(conn_exec_ok(c_main, sql), "bulk insert %d", i);
    }
    REQUIRE(conn_exec_ok(c_main, "INSERT INTO doomed VALUES (1, 10), (2, 20)"), "seed doomed");
    REQUIRE(db_commit(c_main) == DB_OK, "commit bulk");

    REQUIRE(db_engine_snapshot_create(eng_main, "base", "main") == DB_OK, "snap base");
    REQUIRE(db_engine_branch_create(eng_main, "diff_br", DB_REF_SNAPSHOT, "base") == DB_OK, "fork diff_br");
    REQUIRE(db_engine_open(diff_uri, 0, &eng_diff) == DB_OK, "open diff_br");
    REQUIRE(db_conn_open(eng_diff, NULL, &c_diff) == DB_OK, "conn diff_br");

    /* Apply targeted changes: 5 inserts, 3 real updates + 1 no-op update, 4 deletes, DDL */
    REQUIRE(conn_exec_ok(c_diff, "INSERT INTO big VALUES (2001, 'n1'), (2002, 'n2'), (2003, 'n3'), (2004, 'n4'), (2005, 'n5')"), "5 inserts");
    REQUIRE(conn_exec_ok(c_diff, "UPDATE big SET val = 'changed_10' WHERE id = 10"), "upd 10");
    REQUIRE(conn_exec_ok(c_diff, "UPDATE big SET val = 'changed_600' WHERE id = 600"), "upd 600");
    REQUIRE(conn_exec_ok(c_diff, "UPDATE big SET val = 'changed_1190' WHERE id = 1190"), "upd 1190");
    /* No-op update: change then restore exact original value */
    REQUIRE(conn_exec_ok(c_diff, "UPDATE big SET val = 'temp' WHERE id = 500"), "noop 1");
    REQUIRE(conn_exec_ok(c_diff, "UPDATE big SET val = 'payload_row_00500_abcdefghij' WHERE id = 500"), "noop 2");
    REQUIRE(conn_exec_ok(c_diff, "DELETE FROM big WHERE id IN (5, 50, 700, 1100)"), "4 deletes");
    REQUIRE(conn_exec_ok(c_diff, "DROP TABLE doomed"), "drop doomed");
    REQUIRE(conn_exec_ok(c_diff, "CREATE TABLE added (id INTEGER PRIMARY KEY, v TEXT)"), "add table");
    REQUIRE(conn_exec_ok(c_diff, "CREATE INDEX idx_added_v ON added(v)"), "add index");
    REQUIRE(conn_exec_ok(c_diff, "INSERT INTO added VALUES (1, 'hi'), (2, 'there')"), "added rows");

    DiffAcc acc;
    db_diff_stats ds;
    memset(&acc, 0, sizeof(acc));
    REQUIRE(db_engine_diff(eng_main, DB_REF_SNAPSHOT, "base", DB_REF_BRANCH, "diff_br",
                           DB_DIFF_DEFAULT, diff_acc_cb, &acc, &ds) == DB_OK, "diff failed");

    printf("    [INFO] Test 5a (1200-row tree diff): entries=%" PRIu64 " subtrees_pruned=%" PRIu64 " pages_loaded=%" PRIu64 "\n",
           ds.entry_count, ds.subtrees_pruned, ds.pages_loaded);

    REQUIRE(acc.row_inserts == 5, "expected 5 row inserts, got %d", acc.row_inserts);
    REQUIRE(acc.row_updates == 3, "expected 3 row updates (no-op excluded), got %d", acc.row_updates);
    REQUIRE(acc.row_deletes == 4, "expected 4 row deletes, got %d", acc.row_deletes);
    REQUIRE(acc.sum_insert_rowids == 2001+2002+2003+2004+2005, "insert rowid sum mismatch");
    REQUIRE(acc.sum_update_rowids == 10+600+1190, "update rowid sum mismatch");
    REQUIRE(acc.sum_delete_rowids == 5+50+700+1100, "delete rowid sum mismatch");
    REQUIRE(acc.table_adds == 1 && acc.table_drops == 1 && acc.index_adds == 1,
            "schema diff mismatch: add=%d drop=%d idx_add=%d", acc.table_adds, acc.table_drops, acc.index_adds);
    /* Verify O(changed-pages) pruning: unchanged subtrees were skipped! */
    REQUIRE(ds.subtrees_pruned >= 10,
            "expected >= 10 unchanged subtrees pruned on 1200-row tree, got %" PRIu64, ds.subtrees_pruned);

    /* Test 5b: Diff including Tier-1 inline-delta-only branch */
    REQUIRE(db_engine_branch_create(eng_main, "delta_br", DB_REF_SNAPSHOT, "base") == DB_OK, "fork delta_br");
    db_engine *eng_delta = NULL;
    db_conn *c_delta = NULL;
    REQUIRE(db_engine_open("mem://br_t5/app?branch=delta_br", 0, &eng_delta) == DB_OK, "open delta_br");
    REQUIRE(db_conn_open(eng_delta, NULL, &c_delta) == DB_OK, "conn delta_br");
    REQUIRE(conn_exec_ok(c_delta, "INSERT INTO big VALUES (9999, 'inline_only')"), "inline insert");
    memset(&acc, 0, sizeof(acc));
    REQUIRE(db_engine_diff(eng_main, DB_REF_SNAPSHOT, "base", DB_REF_BRANCH, "delta_br",
                           DB_DIFF_DEFAULT, diff_acc_cb, &acc, &ds) == DB_OK, "inline diff failed");
    REQUIRE(acc.row_inserts == 1 && acc.sum_insert_rowids == 9999 && acc.row_updates == 0 && acc.row_deletes == 0,
            "inline delta diff expected 1 insert (9999), got ins=%d upd=%d del=%d",
            acc.row_inserts, acc.row_updates, acc.row_deletes);
    REQUIRE(ds.subtrees_pruned >= 15, "inline diff expected heavy pruning, got %" PRIu64, ds.subtrees_pruned);
    db_conn_close(c_delta); db_engine_close(eng_delta);

    /* Test 5c: Diff across tree-height growth (insert 2,500 rows at high end) */
    REQUIRE(db_engine_branch_create(eng_main, "tall_br", DB_REF_SNAPSHOT, "base") == DB_OK, "fork tall_br");
    REQUIRE(db_engine_open(tall_uri, 0, &eng_tall) == DB_OK, "open tall_br");
    REQUIRE(db_conn_open(eng_tall, NULL, &c_tall) == DB_OK, "conn tall_br");
    REQUIRE(db_begin(c_tall, DB_READ_WRITE) == DB_OK, "begin tall bulk");
    for (int i = 5001; i <= 7500; i++) {
        char sql[128];
        snprintf(sql, sizeof(sql), "INSERT INTO big VALUES (%d, 'tall_row_%05d_padding_xyz')", i, i);
        REQUIRE(conn_exec_ok(c_tall, sql), "tall insert %d", i);
    }
    REQUIRE(db_commit(c_tall) == DB_OK, "commit tall bulk");

    memset(&acc, 0, sizeof(acc));
    REQUIRE(db_engine_diff(eng_main, DB_REF_SNAPSHOT, "base", DB_REF_BRANCH, "tall_br",
                           DB_DIFF_DEFAULT, diff_acc_cb, &acc, &ds) == DB_OK, "tall diff failed");
    printf("    [INFO] Test 5c (height-growth diff): inserts=%d updates=%d deletes=%d pruned=%" PRIu64 "\n",
           acc.row_inserts, acc.row_updates, acc.row_deletes, ds.subtrees_pruned);
    REQUIRE(acc.row_inserts == 2500 && acc.row_updates == 0 && acc.row_deletes == 0,
            "height-growth diff mismatch: ins=%d upd=%d del=%d", acc.row_inserts, acc.row_updates, acc.row_deletes);
    REQUIRE(ds.subtrees_pruned > 0, "expected shared low-key subtrees pruned across height growth");

    db_conn_close(c_tall); db_engine_close(eng_tall);
    db_conn_close(c_diff); db_engine_close(eng_diff);
    db_conn_close(c_main); db_engine_close(eng_main);
    printf("  PASS Test 5\n");
    return 0;
}

/* =========================================================================
 * Test 6: Branch-safe compaction + two-phase grace-TTL sweep
 * ========================================================================= */
static int test_6_branch_safe_compact_and_sweep(void) {
    printf("[Test 6] Branch-safe compaction & two-phase grace-TTL sweep...\n");
    const db_object_store_ops *ops = NULL;
    void *mem = db_object_store_mem_create(0, &ops);
    REQUIRE(mem != NULL && ops != NULL, "mem create");

    db_engine *eng_main = NULL, *eng_pin = NULL, *eng_snap = NULL;
    db_conn *c_main = NULL, *c_pin = NULL, *c_snap = NULL;

    REQUIRE(db_engine_open_object("gc_br", ops, mem, 0, NULL, 0, 16, 0, &eng_main) == DB_OK, "open main");
    REQUIRE(db_conn_open(eng_main, NULL, &c_main) == DB_OK, "conn main");
    REQUIRE(conn_exec_ok(c_main, "CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)"), "create t");

    /* Write multiple segments on main */
    for (int round = 0; round < 6; round++) {
        REQUIRE(db_begin(c_main, DB_READ_WRITE) == DB_OK, "begin round");
        for (int i = 1; i <= 50; i++) {
            char sql[256];
            snprintf(sql, sizeof(sql),
                     "INSERT OR REPLACE INTO t VALUES (%d, 'round_%d_item_%03d_0123456789abcdef0123456789abcdef')",
                     i, round, i);
            REQUIRE(conn_exec_ok(c_main, sql), "upsert");
        }
        REQUIRE(db_commit(c_main) == DB_OK, "commit round");
    }

    /* Pin both a branch and a snapshot at round 5 */
    REQUIRE(db_engine_branch_create(eng_main, "pinned", DB_REF_BRANCH, "main") == DB_OK, "fork pinned");
    REQUIRE(db_engine_snapshot_create(eng_main, "snap_r5", "main") == DB_OK, "snap snap_r5");

    /* Overwrite main heavily and run compaction TWICE on main */
    for (int round = 6; round < 10; round++) {
        REQUIRE(db_begin(c_main, DB_READ_WRITE) == DB_OK, "begin main post");
        for (int i = 1; i <= 50; i++) {
            char sql[256];
            snprintf(sql, sizeof(sql),
                     "INSERT OR REPLACE INTO t VALUES (%d, 'new_main_%d_item_%03d_zzzzzzzzzzzzzzzzzzzzzzzzzz')",
                     i, round, i);
            REQUIRE(conn_exec_ok(c_main, sql), "upsert post");
        }
        REQUIRE(db_commit(c_main) == DB_OK, "commit post");
        /* Compaction on a branched DB MUST NOT delete segments inline! */
        db_obj_mem_stats ms0, ms1;
        db_object_store_mem_get_stats(mem, &ms0);
        int64_t inline_del = db_engine_gc_objects(eng_main, /*compact=*/1, 0);
        db_object_store_mem_get_stats(mem, &ms1);
        REQUIRE(inline_del == 0 && ms1.deletes == ms0.deletes,
                "expected 0 inline deletes when registry exists, got ret=%" PRId64 " del=+%" PRIu64,
                inline_del, ms1.deletes - ms0.deletes);
    }

    /* Sweep with long grace_ttl_ms (1 hour):
     * - Shared segments referenced by pinned/snap_r5 are dropped from retired queue (NOT deleted!)
     * - Unshared main segments are kept in grace window (NOT deleted!) */
    db_sweep_stats ss;
    REQUIRE(db_engine_sweep_objects(eng_main, 3600000LL, &ss) == DB_OK, "sweep with long grace");
    printf("    [INFO] Test 6a (long grace): branches=%" PRIu64 " snaps=%" PRIu64 " live=%" PRIu64
           " del=%" PRIu64 " kept_grace=%" PRIu64 " dropped_live=%" PRIu64 "\n",
           ss.branches_scanned, ss.snapshots_scanned, ss.live_segs,
           ss.segs_deleted, ss.segs_kept_grace, ss.segs_dropped_live);
    REQUIRE(ss.branches_scanned == 2 && ss.snapshots_scanned == 1,
            "expected 2 branches + 1 snap scanned");
    REQUIRE(ss.segs_deleted == 0 && ss.heads_deleted == 0, "long grace must delete 0 objects");
    REQUIRE(ss.segs_dropped_live > 0 && ss.segs_kept_grace > 0,
            "expected both dropped_live > 0 and kept_grace > 0");

    /* Sweep with grace_ttl_ms=0: unshared main segments ARE deleted, while pinned/snap_r5 stay 100% intact! */
    REQUIRE(db_engine_sweep_objects(eng_main, 0, &ss) == DB_OK, "sweep grace=0");
    printf("    [INFO] Test 6b (grace=0 while pinned): segs_deleted=%" PRIu64 " live=%" PRIu64 "\n",
           ss.segs_deleted, ss.live_segs);
    REQUIRE(ss.segs_deleted > 0, "expected unshared main segments to be swept");

    /* Cold-open BOTH pinned branch & snap_r5 and verify PRAGMA integrity_check + round_5 data! */
    REQUIRE(db_engine_open_object_ex("gc_br", ops, mem, 0, NULL, 0, 16, DB_REF_BRANCH, "pinned", 0, &eng_pin) == DB_OK,
            "open pinned after sweep");
    REQUIRE(db_conn_open(eng_pin, NULL, &c_pin) == DB_OK, "conn pinned");
    REQUIRE(db_engine_open_object_ex("gc_br", ops, mem, 0, NULL, 0, 16, DB_REF_SNAPSHOT, "snap_r5", 0, &eng_snap) == DB_OK,
            "open snap_r5 after sweep");
    REQUIRE(db_conn_open(eng_snap, NULL, &c_snap) == DB_OK, "conn snap_r5");

    char txt[128] = {0}, ic[64] = {0};
    REQUIRE(conn_query_text(c_pin, "SELECT v FROM t WHERE id = 1", txt, sizeof(txt)) &&
            strncmp(txt, "round_5_", 8) == 0, "pinned data corrupted: %s", txt);
    REQUIRE(conn_query_text(c_pin, "PRAGMA integrity_check", ic, sizeof(ic)) &&
            strcmp(ic, "ok") == 0, "pinned integrity_check failed: %s", ic);
    REQUIRE(conn_query_text(c_snap, "SELECT v FROM t WHERE id = 1", txt, sizeof(txt)) &&
            strncmp(txt, "round_5_", 8) == 0, "snap_r5 data corrupted: %s", txt);
    REQUIRE(conn_query_text(c_snap, "PRAGMA integrity_check", ic, sizeof(ic)) &&
            strcmp(ic, "ok") == 0, "snap_r5 integrity_check failed: %s", ic);

    db_conn_close(c_snap); db_engine_close(eng_snap);
    db_conn_close(c_pin); db_engine_close(eng_pin);

    /* Now delete pinned branch & snap_r5 and sweep with grace=0 -> old segments & heads are deleted! */
    REQUIRE(db_engine_branch_delete(eng_main, "pinned") == DB_OK, "delete pinned");
    REQUIRE(db_engine_snapshot_delete(eng_main, "snap_r5") == DB_OK, "delete snap_r5");
    REQUIRE(db_engine_sweep_objects(eng_main, 0, &ss) == DB_OK, "final sweep");
    printf("    [INFO] Test 6c (post-delete sweep): segs_deleted=%" PRIu64 " heads_deleted=%" PRIu64 " live=%" PRIu64 "\n",
           ss.segs_deleted, ss.heads_deleted, ss.live_segs);
    REQUIRE(ss.heads_deleted == 2, "expected 2 retired heads deleted, got %" PRIu64, ss.heads_deleted);
    REQUIRE(ss.segs_deleted > 0, "expected pinned segments deleted after branch+snap delete");

    /* Verify main itself is still 100% intact after full sweep */
    REQUIRE(conn_query_text(c_main, "SELECT v FROM t WHERE id = 1", txt, sizeof(txt)) &&
            strncmp(txt, "new_main_9_", 11) == 0, "main data corrupted: %s", txt);
    REQUIRE(conn_query_text(c_main, "PRAGMA integrity_check", ic, sizeof(ic)) &&
            strcmp(ic, "ok") == 0, "main integrity_check failed: %s", ic);

    db_conn_close(c_main);
    db_engine_close(eng_main);
    db_object_store_mem_destroy(mem);
    printf("  PASS Test 6\n");
    return 0;
}

/* =========================================================================
 * Test 7: Tier-2 NVMe disk cache sharing across branches + concurrent
 *         multi-branch writers (zero cross-branch CAS conflicts!)
 * ========================================================================= */
typedef struct BranchWorkerArg {
    const char *uri;
    int         worker_id;
    int         ok;
} BranchWorkerArg;

static void *branch_writer_thread(void *arg) {
    BranchWorkerArg *a = (BranchWorkerArg *)arg;
    db_engine *eng = NULL;
    db_conn *c = NULL;
    if (db_engine_open(a->uri, 0, &eng) != DB_OK) return NULL;
    if (db_conn_open(eng, NULL, &c) != DB_OK) { db_engine_close(eng); return NULL; }
    int ok = 1;
    for (int i = 0; i < 40; i++) {
        char sql[128];
        snprintf(sql, sizeof(sql), "INSERT INTO shared_tbl VALUES (%d, 'w%d_%d')",
                 10000 + a->worker_id * 1000 + i, a->worker_id, i);
        if (!conn_exec_ok(c, sql)) { ok = 0; break; }
    }
    db_obj_stats os;
    if (ok && db_engine_obj_stats(eng, &os) == DB_OK) {
        if (os.cas_conflicts != 0) ok = 0;
    }
    db_conn_close(c);
    db_engine_close(eng);
    a->ok = ok;
    return NULL;
}

static int test_7_cache_sharing_and_concurrent_branches(void) {
    printf("[Test 7] Tier-2 disk cache sharing & 4-thread concurrent branch writers...\n");
    char cache_dir[256];
    snprintf(cache_dir, sizeof(cache_dir), "/tmp/mvcc_br_cache_%d", (int)getpid());
    rm_rf_dir(cache_dir);

    char main_uri[512], b1_uri[512];
    snprintf(main_uri, sizeof(main_uri), "mem://br_t7/app?cache_dir=%s&cache_mb=32", cache_dir);
    snprintf(b1_uri, sizeof(b1_uri), "mem://br_t7/app?branch=cached_br&cache_dir=%s&cache_mb=32", cache_dir);

    db_engine *eng_main = NULL, *eng_b1 = NULL;
    db_conn *c_main = NULL, *c_b1 = NULL;

    REQUIRE(db_engine_open(main_uri, 0, &eng_main) == DB_OK, "open main with cache_dir");
    REQUIRE(db_conn_open(eng_main, NULL, &c_main) == DB_OK, "conn main");
    REQUIRE(conn_exec_ok(c_main, "CREATE TABLE shared_tbl (id INTEGER PRIMARY KEY, v TEXT)"), "create shared_tbl");
    REQUIRE(db_begin(c_main, DB_READ_WRITE) == DB_OK, "begin seed");
    for (int i = 1; i <= 300; i++) {
        char sql[128];
        snprintf(sql, sizeof(sql), "INSERT INTO shared_tbl VALUES (%d, 'shared_payload_%04d_xxxxxxxxxxxx')", i, i);
        REQUIRE(conn_exec_ok(c_main, sql), "seed %d", i);
    }
    REQUIRE(db_commit(c_main) == DB_OK, "commit seed");

    REQUIRE(db_engine_branch_create(eng_main, "cached_br", DB_REF_BRANCH, "main") == DB_OK, "fork cached_br");
    REQUIRE(db_engine_open(b1_uri, 0, &eng_b1) == DB_OK, "open cached_br");
    REQUIRE(db_conn_open(eng_b1, NULL, &c_b1) == DB_OK, "conn cached_br");

    int64_t cnt = 0;
    REQUIRE(conn_query_i64(c_b1, "SELECT COUNT(*) FROM shared_tbl", &cnt) && cnt == 300,
            "cached_br expected 300 rows, got %" PRId64, cnt);
    db_obj_stats os;
    REQUIRE(db_engine_obj_stats(eng_b1, &os) == DB_OK, "obj_stats cached_br");
    printf("    [INFO] Test 7a (shared Tier-2 cache): disk_cache_hits=%" PRIu64 " gets=%" PRIu64 "\n",
           os.disk_cache_hits, os.gets);
    REQUIRE(os.disk_cache_hits > 0, "expected cached_br to hit Tier-2 disk cache populated by main");

    db_conn_close(c_b1);
    db_engine_close(eng_b1);

    /* Test 7b: 4 concurrent threads writing to 4 separate branches -> 0 CAS conflicts! */
    char uris[4][256];
    BranchWorkerArg args[4];
    pthread_t th[4];
    for (int w = 0; w < 4; w++) {
        char bn[32];
        snprintf(bn, sizeof(bn), "w_branch_%d", w);
        REQUIRE(db_engine_branch_create(eng_main, bn, DB_REF_BRANCH, "main") == DB_OK, "fork %s", bn);
        snprintf(uris[w], sizeof(uris[w]), "mem://br_t7/app?branch=%s", bn);
        args[w].uri = uris[w];
        args[w].worker_id = w;
        args[w].ok = 0;
        REQUIRE(pthread_create(&th[w], NULL, branch_writer_thread, &args[w]) == 0, "pthread_create %d", w);
    }
    for (int w = 0; w < 4; w++) {
        pthread_join(th[w], NULL);
        REQUIRE(args[w].ok == 1, "branch worker %d failed or saw CAS conflict", w);
    }
    /* Verify each branch has exact 340 rows while main stays at 300 */
    for (int w = 0; w < 4; w++) {
        db_engine *ew = NULL;
        db_conn *cw = NULL;
        REQUIRE(db_engine_open(uris[w], 0, &ew) == DB_OK, "reopen %s", uris[w]);
        REQUIRE(db_conn_open(ew, NULL, &cw) == DB_OK, "conn %s", uris[w]);
        REQUIRE(conn_query_i64(cw, "SELECT COUNT(*) FROM shared_tbl", &cnt) && cnt == 340,
                "branch %d expected 340 rows, got %" PRId64, w, cnt);
        db_conn_close(cw);
        db_engine_close(ew);
    }
    REQUIRE(conn_query_i64(c_main, "SELECT COUNT(*) FROM shared_tbl", &cnt) && cnt == 300,
            "main expected 300 rows, got %" PRId64, cnt);

    db_conn_close(c_main);
    db_engine_close(eng_main);
    rm_rf_dir(cache_dir);
    printf("  PASS Test 7\n");
    return 0;
}

/* =========================================================================
 * Test 8: Clustered WITHOUT ROWID Structural CoW KBTree Diff & AS OF
 * ========================================================================= */
static int test_8_without_rowid_structural_diff(void) {
    printf("[Test 8] Clustered WITHOUT ROWID CoW KBTree diff (O(changed-pages) pruning, deltas, AS OF)...\n");
    const char *main_uri = "mem://br_t8/app";
    const char *diff_uri = "mem://br_t8/app?branch=wr_diff";
    const char *delta_uri = "mem://br_t8/app?branch=wr_delta";

    db_engine *eng_main = NULL, *eng_diff = NULL, *eng_delta = NULL;
    db_conn *c_main = NULL, *c_diff = NULL, *c_delta = NULL;

    REQUIRE(db_engine_open(main_uri, 0, &eng_main) == DB_OK, "t8: open main");
    REQUIRE(db_conn_open(eng_main, NULL, &c_main) == DB_OK, "t8: conn main");
    REQUIRE(conn_exec_ok(c_main,
        "CREATE TABLE wr_big(org TEXT, id INT, val TEXT, PRIMARY KEY(org, id)) WITHOUT ROWID;"
        "CREATE INDEX idx_wr_val ON wr_big(val);"), "t8: create wr_big");

    REQUIRE(db_begin(c_main, DB_READ_WRITE) == DB_OK, "t8: begin seed");
    for (int i = 1; i <= 1200; i++) {
        char sql[160];
        snprintf(sql, sizeof(sql),
                 "INSERT INTO wr_big VALUES('org_%02d', %d, 'wr_payload_%05d_abcdefghij')",
                 i % 20, i, i);
        REQUIRE(conn_exec_ok(c_main, sql), "t8: seed %d", i);
    }
    REQUIRE(db_commit(c_main) == DB_OK, "t8: commit seed");

    REQUIRE(db_engine_snapshot_create(eng_main, "wr_base", "main") == DB_OK, "t8: snap wr_base");
    REQUIRE(db_engine_branch_create(eng_main, "wr_diff", DB_REF_SNAPSHOT, "wr_base") == DB_OK, "t8: fork wr_diff");
    REQUIRE(db_engine_open(diff_uri, 0, &eng_diff) == DB_OK, "t8: open wr_diff");
    REQUIRE(db_conn_open(eng_diff, NULL, &c_diff) == DB_OK, "t8: conn wr_diff");

    /* 5 inserts, 3 real updates + 1 no-op update, 4 deletes */
    REQUIRE(conn_exec_ok(c_diff,
        "INSERT INTO wr_big VALUES('org_99', 1, 'n1'), ('org_99', 2, 'n2'), ('org_99', 3, 'n3'), "
        "('org_99', 4, 'n4'), ('org_99', 5, 'n5');"), "t8: 5 inserts");
    REQUIRE(conn_exec_ok(c_diff, "UPDATE wr_big SET val='chg_10' WHERE org='org_10' AND id=10"), "t8: upd 10");
    REQUIRE(conn_exec_ok(c_diff, "UPDATE wr_big SET val='chg_600' WHERE org='org_00' AND id=600"), "t8: upd 600");
    REQUIRE(conn_exec_ok(c_diff, "UPDATE wr_big SET val='chg_1190' WHERE org='org_10' AND id=1190"), "t8: upd 1190");
    REQUIRE(conn_exec_ok(c_diff, "UPDATE wr_big SET val='tmp' WHERE org='org_00' AND id=500"), "t8: noop 1");
    REQUIRE(conn_exec_ok(c_diff, "UPDATE wr_big SET val='wr_payload_00500_abcdefghij' WHERE org='org_00' AND id=500"), "t8: noop 2");
    REQUIRE(conn_exec_ok(c_diff, "DELETE FROM wr_big WHERE (org='org_05' AND id=5) OR (org='org_10' AND id=50) "
                                 "OR (org='org_00' AND id=700) OR (org='org_00' AND id=1100)"), "t8: 4 deletes");

    DiffAcc acc;
    db_diff_stats ds;
    memset(&acc, 0, sizeof(acc));
    REQUIRE(db_engine_diff(eng_main, DB_REF_SNAPSHOT, "wr_base", DB_REF_BRANCH, "wr_diff",
                           DB_DIFF_DEFAULT, diff_acc_cb, &acc, &ds) == DB_OK, "t8: diff failed");
    printf("    [INFO] Test 8a (1200-row WITHOUT ROWID diff): entries=%" PRIu64 " subtrees_pruned=%" PRIu64 " pages_loaded=%" PRIu64 "\n",
           ds.entry_count, ds.subtrees_pruned, ds.pages_loaded);
    REQUIRE(acc.row_inserts == 5, "t8: expected 5 inserts, got %d", acc.row_inserts);
    REQUIRE(acc.row_updates == 3, "t8: expected 3 updates (no-op excluded), got %d", acc.row_updates);
    REQUIRE(acc.row_deletes == 4, "t8: expected 4 deletes, got %d", acc.row_deletes);
    REQUIRE(ds.subtrees_pruned >= 10, "t8: expected >= 10 unchanged KBTree subtrees pruned, got %" PRIu64, ds.subtrees_pruned);

    /* Tier-1 inline-delta-only branch diff on WITHOUT ROWID */
    REQUIRE(db_engine_branch_create(eng_main, "wr_delta", DB_REF_SNAPSHOT, "wr_base") == DB_OK, "t8: fork wr_delta");
    REQUIRE(db_engine_open(delta_uri, 0, &eng_delta) == DB_OK, "t8: open wr_delta");
    REQUIRE(db_conn_open(eng_delta, NULL, &c_delta) == DB_OK, "t8: conn wr_delta");
    REQUIRE(conn_exec_ok(c_delta, "INSERT INTO wr_big VALUES('zzz', 9999, 'inline_wr')"), "t8: inline insert");
    memset(&acc, 0, sizeof(acc));
    REQUIRE(db_engine_diff(eng_main, DB_REF_SNAPSHOT, "wr_base", DB_REF_BRANCH, "wr_delta",
                           DB_DIFF_DEFAULT, diff_acc_cb, &acc, &ds) == DB_OK, "t8: inline diff");
    REQUIRE(acc.row_inserts == 1 && acc.row_updates == 0 && acc.row_deletes == 0,
            "t8: inline diff mismatch ins=%d upd=%d del=%d", acc.row_inserts, acc.row_updates, acc.row_deletes);
    printf("    [INFO] Test 8b (inline delta WITHOUT ROWID diff): entries=%" PRIu64 " subtrees_pruned=%" PRIu64 " pages_loaded=%" PRIu64 "\n",
           ds.entry_count, ds.subtrees_pruned, ds.pages_loaded);
    REQUIRE(ds.subtrees_pruned >= 5 && ds.pages_loaded <= 6,
            "t8: inline diff expected heavy pruning, got pruned=%" PRIu64 " loaded=%" PRIu64,
            ds.subtrees_pruned, ds.pages_loaded);

    /* AS OF SNAPSHOT time-travel on clustered WITHOUT ROWID */
    int64_t cnt_cur = -1, cnt_old = -1;
    REQUIRE(conn_query_i64(c_diff, "SELECT COUNT(*) FROM wr_big", &cnt_cur) && cnt_cur == 1201,
            "t8: current wr_diff count expected 1201, got %" PRId64, cnt_cur);
    REQUIRE(conn_query_i64(c_diff, "SELECT COUNT(*) FROM wr_big AS OF SNAPSHOT 'wr_base'", &cnt_old) && cnt_old == 1200,
            "t8: AS OF wr_base count expected 1200, got %" PRId64, cnt_old);

    db_conn_close(c_delta); db_engine_close(eng_delta);
    db_conn_close(c_diff); db_engine_close(eng_diff);
    db_conn_close(c_main); db_engine_close(eng_main);
    printf("  PASS Test 8\n");
    return 0;
}

/* =========================================================================
 * Test 9: USE / RESET / PROMOTE / MERGE BRANCH vs a transaction another connection
 *         already has open, on :memory:, a local file and object storage.
 *
 * A write transaction may only commit onto a root that descends from its snapshot. Each case
 * opens one on `c2`, replaces the root from `c1`, and requires the commit to fail with
 * DB_CONFLICT and leave nothing behind, then requires the retry to succeed.
 * (tests/test_multiprocess.c Test 8 covers a transaction open in another process.)
 * ========================================================================= */
#define T9_FILE "/tmp/br_t9.db"

typedef struct T9Op {
    const char *sql;
    int main_writes;     /* commits on main between the fork and the open transaction */
    int64_t bal1_after;  /* acct[1].bal once `sql` has run */
} T9Op;

static const T9Op T9_OPS[] = {
    { "RESET BRANCH main TO SNAPSHOT s0",   3, 100 },  /* back to a lower commit number */
    { "USE BRANCH b",                       3, 500 },
    { "PROMOTE BRANCH b TO main FORCE",     3, 500 },
    { "PROMOTE BRANCH b TO main",           0, 500 },
    { "MERGE BRANCH b INTO main",           0, 500 },  /* fast-forward, so a promote */
};
#define T9_NOPS (int)(sizeof(T9_OPS) / sizeof(T9_OPS[0]))

static void t9_unlink_file(void) {
    unlink(T9_FILE);
    unlink(T9_FILE "-shm");
}

/* backend: 0 = :memory:, 1 = local file, 2 = object storage (a fresh database each time). */
static const char *t9_uri(int backend, char *buf, size_t cap) {
    static int seq = 0;
    if (backend == 0) return ":memory:";
    if (backend == 1) { t9_unlink_file(); return T9_FILE; }
    snprintf(buf, cap, "mem://br_t9_%d/app", seq++);
    return buf;
}

/* main: acct = (1,100),(2,200) at snapshot s0; branch b has acct[1] = 500; main then moves
 * acct[1] to 999 when `main_writes` > 0. */
static int t9_seed(db_conn *c, int main_writes) {
    if (!conn_exec_ok(c, "CREATE TABLE acct (id INTEGER PRIMARY KEY, bal INT)")) return 0;
    if (!conn_exec_ok(c, "CREATE INDEX acct_bal ON acct(bal)")) return 0;
    if (!conn_exec_ok(c, "INSERT INTO acct VALUES (1, 100), (2, 200)")) return 0;
    if (!conn_exec_ok(c, "CREATE SNAPSHOT s0")) return 0;
    if (!conn_exec_ok(c, "CREATE BRANCH b")) return 0;
    if (!conn_exec_ok(c, "USE BRANCH b")) return 0;
    if (!conn_exec_ok(c, "UPDATE acct SET bal = 500 WHERE id = 1")) return 0;
    if (!conn_exec_ok(c, "USE BRANCH main")) return 0;
    for (int i = 0; i < main_writes; i++) {
        if (!conn_exec_ok(c, "UPDATE acct SET bal = 999 WHERE id = 1")) return 0;
    }
    return 1;
}

static int t9_open(int backend, int main_writes, db_engine **eng, db_conn **c1, db_conn **c2) {
    char ub[64];
    const char *uri = t9_uri(backend, ub, sizeof(ub));
    if (db_engine_open(uri, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, eng) != DB_OK) return 0;
    if (db_conn_open(*eng, NULL, c1) != DB_OK || db_conn_open(*eng, NULL, c2) != DB_OK) return 0;
    return t9_seed(*c1, main_writes);
}

static int test_9_branch_ops_fence_open_transactions(void) {
    printf("[Test 9] Branch switch/reset/promote/merge fence other connections' open transactions...\n");
    static const char *BACKENDS[] = { ":memory:", "file", "mem://" };
    /* Writes a value read from another row, writes blind, and stages DDL only. */
    static const char *WRITES[] = {
        "UPDATE acct SET bal = (SELECT bal FROM acct WHERE id = 1) WHERE id = 2",
        "INSERT INTO acct VALUES (3, 300)",
        "CREATE TABLE extra (x INT)",
    };
    const char *q1 = "SELECT bal FROM acct WHERE id = 1";
    const char *q2 = "SELECT bal FROM acct WHERE id = 2";
    const char *qn = "SELECT (SELECT count(*) FROM acct) * 10 + "
                     "(SELECT count(*) FROM sqlite_master WHERE name = 'extra')";
    int64_t v = 0;

    for (int be = 0; be < 3; be++) {
        for (int oi = 0; oi < T9_NOPS; oi++) {
            const T9Op *op = &T9_OPS[oi];
            for (int w = 0; w < 3; w++) {
                db_engine *eng = NULL;
                db_conn *c1 = NULL, *c2 = NULL;
                REQUIRE(t9_open(be, op->main_writes, &eng, &c1, &c2), "[%s] setup", BACKENDS[be]);

                REQUIRE(db_begin(c2, DB_READ_WRITE) == DB_OK, "begin");
                REQUIRE(conn_exec_ok(c2, WRITES[w]), "stage write %d", w);
                REQUIRE(conn_exec_ok(c1, op->sql), "[%s] %s", BACKENDS[be], op->sql);
                int rc = db_commit(c2);
                REQUIRE(rc == DB_CONFLICT, "[%s] write %d open across `%s`: expected DB_CONFLICT, got %d",
                        BACKENDS[be], w, op->sql, rc);

                REQUIRE(conn_query_i64(c1, q1, &v) && v == op->bal1_after,
                        "[%s] %s: acct[1] = %" PRId64, BACKENDS[be], op->sql, v);
                REQUIRE(conn_query_i64(c1, q2, &v) && v == 200,
                        "[%s] %s: acct[2] = %" PRId64, BACKENDS[be], op->sql, v);
                REQUIRE(conn_query_i64(c1, qn, &v) && v == 20,
                        "[%s] %s: aborted write %d left rows or tables (%" PRId64 ")",
                        BACKENDS[be], op->sql, w, v);

                /* The retry runs against the new root and commits. */
                REQUIRE(db_begin(c2, DB_READ_WRITE) == DB_OK, "begin retry");
                REQUIRE(conn_exec_ok(c2, WRITES[w]), "retry write %d", w);
                rc = db_commit(c2);
                REQUIRE(rc == DB_OK, "[%s] retry after `%s`: got %d", BACKENDS[be], op->sql, rc);
                REQUIRE(conn_query_i64(c1, q2, &v) && v == (w == 0 ? op->bal1_after : 200),
                        "[%s] %s: acct[2] after retry = %" PRId64, BACKENDS[be], op->sql, v);

                db_conn_close(c2); db_conn_close(c1); db_engine_close(eng);
            }
        }

        /* A reader keeps its snapshot across a switch, and a switch does not disturb
         * transactions that begin after it. */
        db_engine *eng = NULL;
        db_conn *c1 = NULL, *c2 = NULL;
        REQUIRE(t9_open(be, 3, &eng, &c1, &c2), "[%s] setup", BACKENDS[be]);
        REQUIRE(db_begin(c2, DB_READ_ONLY) == DB_OK, "begin reader");
        REQUIRE(conn_query_i64(c2, q1, &v) && v == 999, "reader before switch: %" PRId64, v);
        REQUIRE(conn_exec_ok(c1, "USE BRANCH b"), "use b");
        REQUIRE(conn_query_i64(c2, q1, &v) && v == 999, "reader after switch: %" PRId64, v);
        REQUIRE(db_commit(c2) == DB_OK, "[%s] reader commit", BACKENDS[be]);

        REQUIRE(db_begin(c2, DB_READ_WRITE) == DB_OK, "begin on b");
        REQUIRE(conn_exec_ok(c2, WRITES[0]), "write on b");
        REQUIRE(conn_exec_ok(c1, WRITES[1]), "disjoint write on b");
        REQUIRE(db_commit(c2) == DB_OK, "[%s] disjoint transactions on b", BACKENDS[be]);
        REQUIRE(conn_query_i64(c1, q2, &v) && v == 500, "b acct[2] = %" PRId64, v);
        REQUIRE(conn_exec_ok(c1, "USE BRANCH main"), "use main");
        REQUIRE(conn_query_i64(c1, q2, &v) && v == 200, "main acct[2] = %" PRId64, v);
        REQUIRE(conn_query_i64(c1, "SELECT count(*) FROM acct", &v) && v == 2, "main rows = %" PRId64, v);
        db_conn_close(c2); db_conn_close(c1); db_engine_close(eng);
    }

    t9_unlink_file();
    printf("  PASS Test 9\n");
    return 0;
}

/* =========================================================================
 * Test 10: A USE BRANCH that fails while loading the target leaves the engine on its
 *          old branch, including the head object its next commit is written to.
 * ========================================================================= */
typedef struct T10Store {
    void *mem;
    const db_object_store_ops *ops;
    int fail_segments;
    int injected;
} T10Store;

static int t10_get_range(void *ctx, const char *key, uint64_t off, uint64_t len,
                         db_obj_complete_cb cb, void *cb_ctx) {
    T10Store *s = (T10Store *)ctx;
    if (s->fail_segments && strstr(key, "seg")) { s->injected++; return -1; }
    return s->ops->get_range_async(s->mem, key, off, len, cb, cb_ctx);
}
static int t10_get_head(void *ctx, const char *key, db_obj_complete_cb cb, void *cb_ctx) {
    T10Store *s = (T10Store *)ctx;
    return s->ops->get_head_async(s->mem, key, cb, cb_ctx);
}
static int t10_put(void *ctx, const char *key, const uint8_t *data, uint64_t len,
                   db_obj_complete_cb cb, void *cb_ctx) {
    T10Store *s = (T10Store *)ctx;
    return s->ops->put_async(s->mem, key, data, len, cb, cb_ctx);
}
static int t10_put_cas(void *ctx, const char *key, const char *etag, uint64_t etag_len,
                       const uint8_t *data, uint64_t len, db_obj_complete_cb cb, void *cb_ctx) {
    T10Store *s = (T10Store *)ctx;
    return s->ops->put_cas_async(s->mem, key, etag, etag_len, data, len, cb, cb_ctx);
}
static int t10_delete(void *ctx, const char *key, db_obj_complete_cb cb, void *cb_ctx) {
    T10Store *s = (T10Store *)ctx;
    return s->ops->delete_async(s->mem, key, cb, cb_ctx);
}

static int test_10_failed_switch_stays_on_old_branch(void) {
    printf("[Test 10] USE BRANCH that fails to load leaves the engine on its old branch...\n");
    static const db_object_store_ops FAULTY = {
        .get_range_async = t10_get_range, .get_head_async = t10_get_head, .put_async = t10_put,
        .put_cas_async = t10_put_cas, .delete_async = t10_delete,
    };
    T10Store store = { 0 };
    store.mem = db_object_store_mem_create(0, &store.ops);
    REQUIRE(store.mem != NULL, "mem store");

    db_engine *em = NULL, *eb = NULL;
    db_conn *c1 = NULL, *c2 = NULL, *cb = NULL;
    REQUIRE(db_engine_open_object_ex("br_t10", &FAULTY, &store, 0, NULL, 0, 4, DB_REF_BRANCH, "main",
                                     SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, &em) == DB_OK, "open main");
    REQUIRE(db_conn_open(em, NULL, &c1) == DB_OK && db_conn_open(em, NULL, &c2) == DB_OK, "conns main");
    REQUIRE(conn_exec_ok(c1, "CREATE TABLE acct (id INTEGER PRIMARY KEY, bal INT, pad TEXT)"), "create");
    REQUIRE(conn_exec_ok(c1, "INSERT INTO acct VALUES (1, 100, ''), (2, 200, '')"), "seed");
    REQUIRE(conn_exec_ok(c1, "CREATE BRANCH b"), "fork b");

    /* Grow b past an inline delta from another engine, so switching to it must fetch a segment. */
    REQUIRE(db_engine_open_object_ex("br_t10", &FAULTY, &store, 0, NULL, 0, 4, DB_REF_BRANCH, "b",
                                     SQLITE_OPEN_READWRITE, &eb) == DB_OK, "open b");
    REQUIRE(db_conn_open(eb, NULL, &cb) == DB_OK, "conn b");
    REQUIRE(conn_exec_ok(cb, "WITH RECURSIVE n(i) AS (SELECT 10 UNION ALL SELECT i + 1 FROM n WHERE i < 409) "
                             "INSERT INTO acct SELECT i, i, 'padding-padding-padding-' || i FROM n"), "grow b");

    REQUIRE(db_begin(c2, DB_READ_WRITE) == DB_OK, "begin on main");
    REQUIRE(conn_exec_ok(c2, "INSERT INTO acct VALUES (3, 300, '')"), "stage on main");

    store.fail_segments = 1;
    REQUIRE(db_exec(c1, "USE BRANCH b", NULL) != DB_OK && store.injected > 0,
            "switch must fail on the injected segment error (injected=%d)", store.injected);
    store.fail_segments = 0;

    char cur[64] = {0};
    int64_t v = 0;
    REQUIRE(conn_query_text(c1, "SELECT name FROM db_branches() WHERE is_current = 1", cur, sizeof(cur)) &&
            strcmp(cur, "main") == 0, "current branch after failed switch: %s", cur);
    int rc = db_commit(c2);
    REQUIRE(rc == DB_OK, "the engine never left main, so this commit is valid: got %d", rc);
    REQUIRE(conn_query_i64(c1, "SELECT count(*) FROM acct", &v) && v == 3, "main rows: %" PRId64, v);
    REQUIRE(db_engine_sync_remote(eb, NULL) == DB_OK, "sync b");
    REQUIRE(conn_query_i64(cb, "SELECT count(*) FROM acct WHERE id = 3", &v) && v == 0,
            "main's commit was written to b");

    REQUIRE(conn_exec_ok(c1, "USE BRANCH b"), "switch once the store recovers");
    REQUIRE(conn_query_i64(c1, "SELECT count(*) FROM acct", &v) && v == 402, "b rows: %" PRId64, v);
    REQUIRE(conn_exec_ok(c1, "USE BRANCH main"), "switch back");
    REQUIRE(conn_query_i64(c1, "SELECT count(*) FROM acct", &v) && v == 3, "main rows: %" PRId64, v);

    db_conn_close(cb); db_engine_close(eb);
    db_conn_close(c2); db_conn_close(c1); db_engine_close(em);
    db_object_store_mem_destroy(store.mem);
    printf("  PASS Test 10\n");
    return 0;
}

/* =========================================================================
 * Test 11: Sync-vs-switch lineage race and Tier-3 deferred-flush branch ops
 *
 * (a) `db_engine_sync_remote` racing with `USE BRANCH b` during `GET meta/head`
 *     must not overwrite `b` with `main`'s head once the GET completes.
 * (b) On a Tier-3 deferred-flush engine (`flush_ms > 0`), SQL `RESET`/`PROMOTE`
 *     and `USE BRANCH` must flush dirty RAM commits, install the new root under
 *     a fresh lineage, and fence open write transactions.
 * ========================================================================= */
typedef struct T11Store {
    void *mem;
    const db_object_store_ops *ops;
    int arm_switch;
    int fired;
    db_conn *c_switch;
} T11Store;

static int t11_get_range(void *ctx, const char *key, uint64_t off, uint64_t len,
                         db_obj_complete_cb cb, void *cb_ctx) {
    T11Store *s = (T11Store *)ctx;
    return s->ops->get_range_async(s->mem, key, off, len, cb, cb_ctx);
}
static int t11_get_head(void *ctx, const char *key, db_obj_complete_cb cb, void *cb_ctx) {
    T11Store *s = (T11Store *)ctx;
    if (s->arm_switch && strcmp(key, "br_t11/meta/head") == 0) {
        s->arm_switch = 0;
        s->fired = 1;
        if (db_exec(s->c_switch, "USE BRANCH b", NULL) != DB_OK) return -1;
    }
    return s->ops->get_head_async(s->mem, key, cb, cb_ctx);
}
static int t11_put(void *ctx, const char *key, const uint8_t *data, uint64_t len,
                   db_obj_complete_cb cb, void *cb_ctx) {
    T11Store *s = (T11Store *)ctx;
    return s->ops->put_async(s->mem, key, data, len, cb, cb_ctx);
}
static int t11_put_cas(void *ctx, const char *key, const char *etag, uint64_t etag_len,
                       const uint8_t *data, uint64_t len, db_obj_complete_cb cb, void *cb_ctx) {
    T11Store *s = (T11Store *)ctx;
    return s->ops->put_cas_async(s->mem, key, etag, etag_len, data, len, cb, cb_ctx);
}
static int t11_delete(void *ctx, const char *key, db_obj_complete_cb cb, void *cb_ctx) {
    T11Store *s = (T11Store *)ctx;
    return s->ops->delete_async(s->mem, key, cb, cb_ctx);
}

static int test_11_sync_race_and_deferred_flush_fencing(void) {
    printf("[Test 11] Remote sync vs USE BRANCH race and Tier-3 deferred-flush fencing...\n");
    /* (a) USE BRANCH completing mid-GET during db_engine_sync_remote */
    static const db_object_store_ops HOOKED = {
        .get_range_async = t11_get_range, .get_head_async = t11_get_head, .put_async = t11_put,
        .put_cas_async = t11_put_cas, .delete_async = t11_delete,
    };
    T11Store store = { 0 };
    store.mem = db_object_store_mem_create(0, &store.ops);
    REQUIRE(store.mem != NULL, "mem store");

    db_engine *e1 = NULL, *e2 = NULL;
    db_conn *c1 = NULL, *c2 = NULL;
    REQUIRE(db_engine_open_object_ex("br_t11", &HOOKED, &store, 0, NULL, 0, 4, DB_REF_BRANCH, "main",
                                     SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, &e1) == DB_OK, "open e1");
    REQUIRE(db_conn_open(e1, NULL, &c1) == DB_OK, "conn c1");
    REQUIRE(conn_exec_ok(c1, "CREATE TABLE acct (id INTEGER PRIMARY KEY, bal INT)"), "create");
    REQUIRE(conn_exec_ok(c1, "INSERT INTO acct VALUES (1, 100)"), "seed");
    REQUIRE(conn_exec_ok(c1, "CREATE BRANCH b"), "fork b");

    REQUIRE(db_engine_open_object_ex("br_t11", &HOOKED, &store, 0, NULL, 0, 4, DB_REF_BRANCH, "main",
                                     SQLITE_OPEN_READWRITE, &e2) == DB_OK, "open e2");
    REQUIRE(db_conn_open(e2, NULL, &c2) == DB_OK, "conn c2");
    REQUIRE(conn_exec_ok(c2, "UPDATE acct SET bal = 999 WHERE id = 1"), "advance main 1");
    REQUIRE(conn_exec_ok(c2, "UPDATE acct SET bal = 999 WHERE id = 1"), "advance main 2");

    store.c_switch = c1;
    store.arm_switch = 1;
    int updated = 0;
    REQUIRE(db_engine_sync_remote(e1, &updated) == DB_OK && store.fired == 1,
            "sync_remote with mid-GET switch");
    REQUIRE(updated == 0, "stale main head must not apply over switched branch b (updated=%d)", updated);

    char cur[64] = {0};
    int64_t v = 0;
    REQUIRE(conn_query_text(c1, "SELECT name FROM db_branches() WHERE is_current = 1", cur, sizeof(cur)) &&
            strcmp(cur, "b") == 0, "current branch must remain b: %s", cur);
    REQUIRE(conn_query_i64(c1, "SELECT bal FROM acct WHERE id = 1", &v) && v == 100,
            "branch b root was clobbered by main: bal=%" PRId64, v);
    REQUIRE(conn_exec_ok(c1, "USE BRANCH main"), "switch back to main");
    REQUIRE(conn_query_i64(c1, "SELECT bal FROM acct WHERE id = 1", &v) && v == 999,
            "main bal=%" PRId64, v);

    db_conn_close(c2); db_engine_close(e2);
    db_conn_close(c1); db_engine_close(e1);
    db_object_store_mem_destroy(store.mem);

    /* (b) Tier-3 deferred flush (flush_ms=5000): RESET/PROMOTE/USE must flush and fence. */
    db_engine *ed = NULL;
    db_conn *d1 = NULL, *d2 = NULL;
    REQUIRE(db_engine_open("mem://br_t11_def/app?flush_ms=5000",
                           SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, &ed) == DB_OK, "open deferred");
    REQUIRE(db_conn_open(ed, NULL, &d1) == DB_OK && db_conn_open(ed, NULL, &d2) == DB_OK, "conns deferred");
    REQUIRE(conn_exec_ok(d1, "CREATE TABLE acct (id INTEGER PRIMARY KEY, bal INT)"), "create def");
    REQUIRE(conn_exec_ok(d1, "INSERT INTO acct VALUES (1, 100), (2, 200)"), "seed def");
    REQUIRE(db_engine_flush(ed) == DB_OK, "flush seed");
    REQUIRE(conn_exec_ok(d1, "CREATE SNAPSHOT s0"), "snap s0");
    REQUIRE(conn_exec_ok(d1, "CREATE BRANCH b"), "branch b");

    /* Unflushed deferred write on main, then open tx on d2, then RESET BRANCH main. */
    REQUIRE(conn_exec_ok(d1, "UPDATE acct SET bal = 999 WHERE id = 1"), "deferred update main");
    REQUIRE(db_begin(d2, DB_READ_WRITE) == DB_OK, "begin d2");
    REQUIRE(conn_exec_ok(d2, "UPDATE acct SET bal = (SELECT bal FROM acct WHERE id = 1) WHERE id = 2"),
            "stage d2");
    REQUIRE(conn_exec_ok(d1, "RESET BRANCH main TO SNAPSHOT s0"), "reset main");
    int rc = db_commit(d2);
    REQUIRE(rc == DB_CONFLICT, "deferred-flush RESET must fence open writer: got %d", rc);
    REQUIRE(conn_query_i64(d1, "SELECT bal FROM acct WHERE id = 1", &v) && v == 100,
            "main[1] after reset: %" PRId64, v);
    REQUIRE(conn_query_i64(d1, "SELECT bal FROM acct WHERE id = 2", &v) && v == 200,
            "main[2] after reset: %" PRId64, v);

    /* Deferred write on main, then USE BRANCH b must persist main's write before switching. */
    REQUIRE(conn_exec_ok(d1, "UPDATE acct SET bal = 777 WHERE id = 1"), "deferred update before switch");
    REQUIRE(conn_exec_ok(d1, "USE BRANCH b"), "switch to b");
    REQUIRE(conn_query_i64(d1, "SELECT bal FROM acct WHERE id = 1", &v) && v == 100,
            "b[1]=%" PRId64, v);
    REQUIRE(conn_exec_ok(d1, "USE BRANCH main"), "switch back to main");
    REQUIRE(conn_query_i64(d1, "SELECT bal FROM acct WHERE id = 1", &v) && v == 777,
            "main's deferred write lost across USE BRANCH: bal=%" PRId64, v);

    db_conn_close(d2); db_conn_close(d1); db_engine_close(ed);
    printf("  PASS Test 11\n");
    return 0;
}

int main(void) {
    printf("=== MVCC SQLite Object-Storage Persistent Branching Test Suite ===\n");
    if (test_1_branch_lifecycle() != 0) return 1;
    if (test_2_snapshots() != 0) return 1;
    if (test_3_inline_delta_and_deep_chain() != 0) return 1;
    if (test_4_reset_promote_and_ssi_fencing() != 0) return 1;
    if (test_5_structural_diff() != 0) return 1;
    if (test_6_branch_safe_compact_and_sweep() != 0) return 1;
    if (test_7_cache_sharing_and_concurrent_branches() != 0) return 1;
    if (test_8_without_rowid_structural_diff() != 0) return 1;
    if (test_9_branch_ops_fence_open_transactions() != 0) return 1;
    if (test_10_failed_switch_stays_on_old_branch() != 0) return 1;
    if (test_11_sync_race_and_deferred_flush_fencing() != 0) return 1;
    printf("\nALL 11 BRANCHING TESTS PASSED (failures=%d)!\n", g_failures);
    return g_failures == 0 ? 0 : 1;
}
