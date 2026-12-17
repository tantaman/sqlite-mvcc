/*
 * Adversarial & Crash Torture Suite for:
 *   - Feature #1: 0-Unsafe Code-Aware FTS Tokenizer (`tokenizer='code'`)
 *   - Feature #2: Universal SQL-Native Branching, AS OF, Diff/Preview TVFs & 3-Way MERGE
 *
 * Suites:
 *   1. Multi-round repeated merges, delete/update conflict matrix & non-main targets (:memory:, POSIX disk, mem://)
 *   2. Schema evolution (ALTER TABLE RENAME/ADD COLUMN), VIEWs, TRIGGERs & WITHOUT ROWID across AS OF / MERGE / DROP
 *   3. Transaction, Read-Only (POSIX SQLITE_OPEN_READONLY & mem://?snapshot=), self-merge & PROMOTE safety guards
 *   4. POSIX disk heavy churn + VACUUM + snapshot pinning + RESET BRANCH + cross-connection sync
 *   5. Multi-threaded concurrent stress (AS OF + branch_diff + db_branches readers vs main writers + branch lifecycle)
 *   6. Real fork() + SIGKILL crash recovery during POSIX disk branching, 3-way MERGE & PROMOTE (10 cycles)
 *   7. Adversarial tokenizer='code' fuzzing & 300-step randomized differential WAND-vs-brute-force oracle
 */

#include "mvcc_sqlite.h"

#include <math.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#if defined(__has_feature)
#  if __has_feature(address_sanitizer) || __has_feature(thread_sanitizer)
#    define IN_SANITIZER 1
#  endif
#endif
#if defined(__SANITIZE_ADDRESS__) || defined(__SANITIZE_THREAD__)
#  ifndef IN_SANITIZER
#    define IN_SANITIZER 1
#  endif
#endif

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg)                                                            \
    do {                                                                            \
        if (!(cond)) {                                                              \
            fprintf(stderr, "  FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg));     \
            g_fail++;                                                               \
            return;                                                                 \
        }                                                                           \
    } while (0)

#define EXEC_OK(db, sql)                                                            \
    do {                                                                            \
        char *_err = NULL;                                                          \
        int _rc = sqlite3_exec((db), (sql), NULL, NULL, &_err);                     \
        if (_rc != SQLITE_OK) {                                                     \
            fprintf(stderr, "  FAIL [%s:%d]: SQL error (%d): %s\n    SQL: %s\n",    \
                    __FILE__, __LINE__, _rc, _err ? _err : sqlite3_errmsg(db),      \
                    (sql));                                                         \
            sqlite3_free(_err);                                                     \
            g_fail++;                                                               \
            return;                                                                 \
        }                                                                           \
    } while (0)

static uint64_t xorshift64(uint64_t *st) {
    uint64_t x = *st;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *st = x;
    return x;
}

static int64_t query_i64(sqlite3 *db, const char *sql) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) {
        fprintf(stderr, "  prepare err: %s\n    SQL: %s\n", sqlite3_errmsg(db), sql);
        return -999999;
    }
    int64_t v = -888888;
    if (sqlite3_step(st) == SQLITE_ROW) v = sqlite3_column_int64(st, 0);
    sqlite3_finalize(st);
    return v;
}

static int query_text(sqlite3 *db, const char *sql, char *buf, size_t cap) {
    buf[0] = '\0';
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) {
        fprintf(stderr, "  prepare err: %s\n    SQL: %s\n", sqlite3_errmsg(db), sql);
        return 0;
    }
    int ok = 0;
    if (sqlite3_step(st) == SQLITE_ROW) {
        const unsigned char *t = sqlite3_column_text(st, 0);
        if (t) {
            snprintf(buf, cap, "%s", (const char *)t);
            ok = 1;
        }
    }
    sqlite3_finalize(st);
    return ok;
}

static int check_integrity(sqlite3 *db) {
    char buf[128] = {0};
    return query_text(db, "PRAGMA integrity_check", buf, sizeof(buf)) && strcmp(buf, "ok") == 0;
}

static void unlink_db_files(const char *path) {
    char aux[300];
    unlink(path);
    snprintf(aux, sizeof(aux), "%s-shm", path);
    unlink(aux);
    snprintf(aux, sizeof(aux), "%s-wal", path);
    unlink(aux);
    snprintf(aux, sizeof(aux), "%s.reg", path);
    unlink(aux);
}

/* ============================================================================
 * Suite 1: Repeated Multi-Round Merges, Conflict Matrix & Non-Main Targets
 *          (runs across :memory:, POSIX disk, and mem:// object storage)
 * ============================================================================ */
static void run_suite1_backend(const char *label, const char *uri) {
    printf("  [Suite 1 / %s] ...\n", label);
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(uri, &db) == SQLITE_OK, "open db");

    EXEC_OK(db, "CREATE TABLE docs (id INTEGER PRIMARY KEY, slug TEXT UNIQUE, code TEXT)");
    EXEC_OK(db, "CREATE INDEX idx_code ON docs USING fts(code) WITH (tokenizer='code')");
    EXEC_OK(db, "INSERT INTO docs VALUES "
                "(1, 's1', 'initAlpha_v1'),"
                "(2, 's2', 'initBeta_v1'),"
                "(3, 's3', 'initGamma_v1'),"
                "(4, 's4', 'initDelta_v1'),"
                "(5, 's5', 'initEpsilon_v1')");

    /* --- Round 1: Diverged 3-way merge + convergent delete --- */
    EXEC_OK(db, "CREATE BRANCH exp");
    EXEC_OK(db, "INSERT INTO docs VALUES (10, 'm10', 'parseMainV1')");
    EXEC_OK(db, "UPDATE docs SET code = 'mainUpdTwo' WHERE id = 2");
    EXEC_OK(db, "DELETE FROM docs WHERE id = 5");

    EXEC_OK(db, "USE BRANCH exp");
    EXEC_OK(db, "INSERT INTO docs VALUES (20, 'e20', 'parseExpV1')");
    EXEC_OK(db, "INSERT INTO docs VALUES (21, 'e21', 'camelCaseWorker')");
    EXEC_OK(db, "DELETE FROM docs WHERE id = 5"); /* convergent delete */

    EXEC_OK(db, "USE BRANCH main");
    CHECK(query_i64(db, "SELECT COUNT(*) FROM branch_merge_preview('exp') WHERE status = 'conflict'") == 0,
          "round 1 preview 0 conflicts");
    CHECK(query_i64(db, "SELECT COUNT(*) FROM branch_merge_preview('exp') WHERE status = 'convergent' AND rowid = 5") == 1,
          "round 1 preview convergent delete row 5");

    {
        char st[64] = {0};
        CHECK(query_text(db, "MERGE BRANCH exp INTO main", st, sizeof(st)) && strcmp(st, "merged") == 0,
              "round 1 merge == merged");
    }
    CHECK(query_i64(db, "SELECT COUNT(*) FROM docs") == 7, "round 1 total 7 rows");
    CHECK(query_i64(db, "SELECT id FROM docs WHERE fts_match('idx_code', 'parseMainV1')") == 10,
          "round 1 main row 10 in FTS");
    CHECK(query_i64(db, "SELECT id FROM docs WHERE fts_match('idx_code', 'camel')") == 21,
          "round 1 merged row 21 in code FTS");

    /* --- Immediate re-merge must be up_to_date (0 ops) --- */
    {
        char st[64] = {0};
        CHECK(query_text(db, "MERGE BRANCH exp INTO main", st, sizeof(st)) && strcmp(st, "up_to_date") == 0,
              "immediate re-merge == up_to_date");
    }

    /* --- Round 2: Repeated merge from SAME branch `exp` after more edits on BOTH sides! --- */
    EXEC_OK(db, "INSERT INTO docs VALUES (11, 'm11', 'secondMainRow')");
    EXEC_OK(db, "USE BRANCH exp");
    EXEC_OK(db, "INSERT INTO docs VALUES (22, 'e22', 'secondExpRow')");
    EXEC_OK(db, "UPDATE docs SET code = 'parseExpV2' WHERE id = 20");
    EXEC_OK(db, "USE BRANCH main");

    /* Preview MUST NOT propose deleting main-only rows 10 or 11 (exact 2 ops: insert 22 + update 20)! */
    CHECK(query_i64(db, "SELECT COUNT(*) FROM branch_merge_preview('exp') WHERE status = 'conflict'") == 0,
          "round 2 preview 0 conflicts");
    CHECK(query_i64(db, "SELECT COUNT(*) FROM branch_merge_preview('exp') WHERE theirs_row IS NULL") == 0,
          "round 2 preview has ZERO spurious deletes of main-only rows!");
    CHECK(query_i64(db, "SELECT COUNT(*) FROM branch_merge_preview('exp')") == 2,
          "round 2 preview has exact 2 changes (insert 22 + update 20)");

    {
        char st[64] = {0};
        CHECK(query_text(db, "MERGE BRANCH exp INTO main", st, sizeof(st)) && strcmp(st, "merged") == 0,
              "round 2 repeated merge == merged");
    }
    CHECK(query_i64(db, "SELECT COUNT(*) FROM docs") == 9, "round 2 total 9 rows (main rows 10,11 preserved!)");
    CHECK(query_i64(db, "SELECT COUNT(*) FROM docs WHERE id IN (10, 11, 20, 21, 22)") == 5,
          "all round 1 & round 2 rows present");
    CHECK(query_i64(db, "SELECT id FROM docs WHERE fts_match('idx_code', 'parseExpV2')") == 20,
          "round 2 updated row 20 searchable in FTS");
    CHECK(query_i64(db, "SELECT COUNT(*) FROM docs WHERE fts_match('idx_code', 'parseExpV1')") == 0,
          "round 2 stale FTS token parseExpV1 removed");

    /* --- Round 3: Full Delete/Update Conflict Matrix (OURS vs THEIRS) --- */
    EXEC_OK(db, "CREATE BRANCH cmat_o");
    EXEC_OK(db, "CREATE BRANCH cmat_t");

    /* Apply identical 'theirs' edits on both sibling branches */
    const char *cbr[2] = {"cmat_o", "cmat_t"};
    for (int i = 0; i < 2; i++) {
        char sql[128];
        snprintf(sql, sizeof(sql), "USE BRANCH %s", cbr[i]);
        EXEC_OK(db, sql);
        EXEC_OK(db, "DELETE FROM docs WHERE id = 1");                        /* vs ours UPDATE */
        EXEC_OK(db, "UPDATE docs SET code = 'theirsUpdThree' WHERE id = 3"); /* vs ours DELETE */
        EXEC_OK(db, "UPDATE docs SET code = 'theirsUpdFour' WHERE id = 4");  /* vs ours UPDATE */
    }

    /* Diverge main (ours) */
    EXEC_OK(db, "USE BRANCH main");
    EXEC_OK(db, "UPDATE docs SET code = 'oursUpdOne' WHERE id = 1");
    EXEC_OK(db, "DELETE FROM docs WHERE id = 3");
    EXEC_OK(db, "UPDATE docs SET code = 'oursUpdFour' WHERE id = 4");
    EXEC_OK(db, "CREATE SNAPSHOT before_cmat");

    CHECK(query_i64(db, "SELECT COUNT(*) FROM branch_merge_preview('cmat_o') WHERE status = 'conflict'") == 3,
          "conflict matrix detects all 3 conflicts (upd/del, del/upd, upd/upd)");

    /* ABORT must fail cleanly and leave main unchanged */
    {
        int rc = sqlite3_exec(db, "MERGE BRANCH cmat_o ON CONFLICT ABORT", NULL, NULL, NULL);
        CHECK(rc == SQLITE_CONSTRAINT, "conflict matrix ABORT returns SQLITE_CONSTRAINT");
        CHECK(query_i64(db, "SELECT COUNT(*) FROM docs WHERE id = 1") == 1, "ABORT preserved row 1");
        CHECK(query_i64(db, "SELECT COUNT(*) FROM docs WHERE id = 3") == 0, "ABORT kept row 3 deleted");
    }

    /* OURS wins: id=1 stays 'oursUpdOne', id=3 stays deleted, id=4 stays 'oursUpdFour' */
    EXEC_OK(db, "MERGE BRANCH cmat_o ON CONFLICT OURS");
    CHECK(query_i64(db, "SELECT id FROM docs WHERE fts_match('idx_code', 'oursUpdOne')") == 1,
          "OURS kept row 1 in FTS");
    CHECK(query_i64(db, "SELECT COUNT(*) FROM docs WHERE id = 3") == 0,
          "OURS kept row 3 deleted");
    CHECK(query_i64(db, "SELECT id FROM docs WHERE fts_match('idx_code', 'oursUpdFour')") == 4,
          "OURS kept row 4 in FTS");

    /* Reset main back to pre-merge state and test THEIRS wins on sibling cmat_t */
    EXEC_OK(db, "RESET BRANCH main TO SNAPSHOT before_cmat");
    EXEC_OK(db, "MERGE BRANCH cmat_t ON CONFLICT THEIRS");
    CHECK(query_i64(db, "SELECT COUNT(*) FROM docs WHERE id = 1") == 0,
          "THEIRS deleted row 1");
    CHECK(query_i64(db, "SELECT COUNT(*) FROM docs WHERE fts_match('idx_code', 'oursUpdOne')") == 0,
          "THEIRS cleaned deleted row 1 from FTS!");
    CHECK(query_i64(db, "SELECT id FROM docs WHERE fts_match('idx_code', 'theirsUpdThree')") == 3,
          "THEIRS re-inserted row 3 into table + FTS!");
    CHECK(query_i64(db, "SELECT id FROM docs WHERE fts_match('idx_code', 'theirsUpdFour')") == 4,
          "THEIRS overwrote row 4 in table + FTS!");
    CHECK(query_i64(db, "SELECT COUNT(*) FROM docs WHERE fts_match('idx_code', 'oursUpdFour')") == 0,
          "THEIRS removed old oursUpdFour FTS token!");

    /* --- Table dropped on ours vs row inserted on theirs --- */
    EXEC_OK(db, "CREATE TABLE ephem (id INTEGER PRIMARY KEY, x TEXT)");
    EXEC_OK(db, "INSERT INTO ephem VALUES (1, 'seed')");
    EXEC_OK(db, "CREATE BRANCH br_drop");
    EXEC_OK(db, "DROP TABLE ephem");
    EXEC_OK(db, "USE BRANCH br_drop");
    EXEC_OK(db, "INSERT INTO ephem VALUES (2, 'orphan')");
    EXEC_OK(db, "USE BRANCH main");
    CHECK(query_i64(db, "SELECT COUNT(*) FROM branch_merge_preview('br_drop') "
                        "WHERE status = 'conflict' AND ours_row IS NULL") == 1,
          "preview flags ours-dropped table row insert as conflict with ours_row NULL");
    CHECK(sqlite3_exec(db, "MERGE BRANCH br_drop ON CONFLICT ABORT", NULL, NULL, NULL) == SQLITE_CONSTRAINT,
          "ours-dropped table merge conflict aborts");

    /* --- Non-main target merge: release <- hotfix --- */
    EXEC_OK(db, "CREATE BRANCH release");
    EXEC_OK(db, "CREATE BRANCH hotfix FROM release");
    EXEC_OK(db, "USE BRANCH release");
    EXEC_OK(db, "INSERT INTO docs VALUES (100, 'rel100', 'releaseCommit')");
    EXEC_OK(db, "USE BRANCH hotfix");
    EXEC_OK(db, "INSERT INTO docs VALUES (101, 'hf101', 'hotfixPatch')");
    EXEC_OK(db, "USE BRANCH release");
    {
        char st[64] = {0};
        CHECK(query_text(db, "MERGE BRANCH hotfix INTO release", st, sizeof(st)) && strcmp(st, "merged") == 0,
              "non-main target MERGE hotfix INTO release");
    }
    CHECK(query_i64(db, "SELECT COUNT(*) FROM docs WHERE id IN (100, 101)") == 2,
          "release has both 100 and 101");
    EXEC_OK(db, "USE BRANCH main");
    CHECK(query_i64(db, "SELECT COUNT(*) FROM docs WHERE id IN (100, 101)") == 0,
          "main untouched by release<-hotfix merge");

    CHECK(check_integrity(db), "integrity_check ok");
    sqlite3_close(db);
}

static void test_suite1_repeated_merge_and_conflicts(void) {
    printf("Suite 1: Multi-round repeated merges, conflict matrix & non-main targets...\n");
    int before_fail = g_fail;

    run_suite1_backend(":memory:", ":memory:");

    char path[256];
    snprintf(path, sizeof(path), "/tmp/test_cb_torture_s1_%d.db", (int)getpid());
    unlink_db_files(path);
    run_suite1_backend("POSIX disk", path);
    unlink_db_files(path);

    char mem_uri[256];
    snprintf(mem_uri, sizeof(mem_uri), "mem://cb_torture_s1_%d/app", (int)getpid());
    run_suite1_backend("mem:// object", mem_uri);

    if (g_fail == before_fail) {
        g_pass++;
        printf("  PASS Suite 1 (all 3 backends verified)\n");
    }
}

/* ============================================================================
 * Suite 2: Schema Evolution (ALTER TABLE), VIEWs, TRIGGERs & WITHOUT ROWID
 * ============================================================================ */
static void test_suite2_schema_views_triggers_without_rowid(void) {
    printf("Suite 2: ALTER TABLE, VIEWs, TRIGGERs & WITHOUT ROWID across AS OF & MERGE...\n");
    char path[256];
    snprintf(path, sizeof(path), "/tmp/test_cb_torture_s2_%d.db", (int)getpid());
    unlink_db_files(path);

    sqlite3 *db = NULL;
    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "open s2 db");

    EXEC_OK(db, "CREATE TABLE items (id INTEGER PRIMARY KEY, label TEXT, qty INT)");
    EXEC_OK(db, "CREATE TABLE audit (id INTEGER PRIMARY KEY AUTOINCREMENT, msg TEXT)");
    EXEC_OK(db, "INSERT INTO items VALUES (1, 'one', 10), (2, 'two', 20)");

    EXEC_OK(db, "CREATE BRANCH schema_br");

    /* Diverge main with a disjoint row under the old schema */
    EXEC_OK(db, "INSERT INTO items VALUES (3, 'main_item', 30)");

    /* Evolve schema + add VIEW + TRIGGER + WITHOUT ROWID table on schema_br */
    EXEC_OK(db, "USE BRANCH schema_br");
    EXEC_OK(db, "ALTER TABLE items RENAME COLUMN label TO title");
    EXEC_OK(db, "ALTER TABLE items ADD COLUMN tag TEXT DEFAULT 'v2'");
    EXEC_OK(db, "INSERT INTO items VALUES (4, 'branch_item', 40, 'custom')");
    EXEC_OK(db, "CREATE VIEW v_big_items AS SELECT id, title, tag FROM items WHERE qty >= 30");
    EXEC_OK(db, "CREATE TRIGGER tr_items_audit AFTER INSERT ON items BEGIN "
                "INSERT INTO audit(msg) VALUES (NEW.title); END");
    EXEC_OK(db, "CREATE TABLE kv_wr (k TEXT PRIMARY KEY, v INT) WITHOUT ROWID");
    EXEC_OK(db, "INSERT INTO kv_wr VALUES ('alpha', 1), ('beta', 2)");

    /* Switch back to main and verify AS OF BRANCH reads schema_br cleanly */
    EXEC_OK(db, "USE BRANCH main");
    CHECK(query_i64(db, "SELECT COUNT(*) FROM items AS OF BRANCH schema_br") == 3,
          "AS OF schema_br sees 3 items");
    CHECK(query_i64(db, "SELECT v FROM kv_wr AS OF BRANCH schema_br WHERE k = 'beta'") == 2,
          "AS OF schema_br reads WITHOUT ROWID table");
    CHECK(query_i64(db, "SELECT COUNT(*) FROM branch_diff('main', 'schema_br')") >= 4,
          "branch_diff reports schema + row changes");

    /* 3-way merge schema_br into main! */
    {
        char st[64] = {0};
        CHECK(query_text(db, "MERGE BRANCH schema_br INTO main", st, sizeof(st)) && strcmp(st, "merged") == 0,
              "schema_br 3-way merge succeeded");
    }

    /* Check renamed column + added default column on pre-existing main row 3 AND merged row 4 */
    char tbuf[64] = {0}, gbuf[64] = {0};
    CHECK(query_text(db, "SELECT title FROM items WHERE id = 3", tbuf, sizeof(tbuf)) &&
          strcmp(tbuf, "main_item") == 0, "renamed column title works on main row 3");
    CHECK(query_text(db, "SELECT tag FROM items WHERE id = 3", gbuf, sizeof(gbuf)) &&
          strcmp(gbuf, "v2") == 0, "added column default 'v2' synthesized on main row 3");
    CHECK(query_text(db, "SELECT tag FROM items WHERE id = 4", gbuf, sizeof(gbuf)) &&
          strcmp(gbuf, "custom") == 0, "merged row 4 kept tag='custom'");

    /* Check VIEW works on merged data (id=3 and id=4 both have qty >= 30) */
    CHECK(query_i64(db, "SELECT COUNT(*) FROM v_big_items") == 2,
          "merged VIEW v_big_items sees 2 rows");

    /* Check TRIGGER did NOT double-fire during merge, and DOES fire on new post-merge INSERT! */
    CHECK(query_i64(db, "SELECT COUNT(*) FROM audit") == 0,
          "trigger did NOT double-fire during merge");
    EXEC_OK(db, "INSERT INTO items VALUES (5, 'post_merge', 50, 'live')");
    CHECK(query_i64(db, "SELECT COUNT(*) FROM audit WHERE msg = 'post_merge'") == 1,
          "merged TRIGGER fires on subsequent INSERT");

    /* Check WITHOUT ROWID table merged cleanly with working PK lookups */
    CHECK(query_i64(db, "SELECT v FROM kv_wr WHERE k = 'beta'") == 2,
          "merged WITHOUT ROWID table readable via PK");
    CHECK(sqlite3_exec(db, "INSERT INTO kv_wr VALUES ('alpha', 99)", NULL, NULL, NULL) != SQLITE_OK,
          "merged WITHOUT ROWID PK uniqueness enforced");

    /* Now test DROP VIEW / DROP TRIGGER / DROP TABLE (WITHOUT ROWID autoindex) via 3-way merge! */
    EXEC_OK(db, "CREATE BRANCH drop_br");
    EXEC_OK(db, "INSERT INTO items VALUES (6, 'keep_main', 5, 'k')");
    EXEC_OK(db, "USE BRANCH drop_br");
    EXEC_OK(db, "DROP VIEW v_big_items");
    EXEC_OK(db, "DROP TRIGGER tr_items_audit");
    EXEC_OK(db, "DROP TABLE kv_wr");
    EXEC_OK(db, "USE BRANCH main");
    EXEC_OK(db, "MERGE BRANCH drop_br INTO main");

    CHECK(sqlite3_exec(db, "SELECT * FROM v_big_items", NULL, NULL, NULL) != SQLITE_OK,
          "DROP VIEW merged cleanly");
    CHECK(sqlite3_exec(db, "SELECT * FROM kv_wr", NULL, NULL, NULL) != SQLITE_OK,
          "DROP TABLE (WITHOUT ROWID) merged cleanly");
    int64_t audit_before = query_i64(db, "SELECT COUNT(*) FROM audit");
    EXEC_OK(db, "INSERT INTO items VALUES (7, 'after_drop_trig', 1, 'z')");
    CHECK(query_i64(db, "SELECT COUNT(*) FROM audit") == audit_before,
          "DROP TRIGGER merged cleanly (trigger no longer fires)");

    CHECK(check_integrity(db), "s2 integrity before reopen");
    sqlite3_close(db);

    /* Cold reopen from POSIX disk and re-verify everything survived */
    sqlite3 *db2 = NULL;
    CHECK(sqlite3_open(path, &db2) == SQLITE_OK, "cold reopen s2");
    CHECK(query_i64(db2, "SELECT COUNT(*) FROM items") == 7, "7 items persisted after reopen");
    CHECK(query_text(db2, "SELECT tag FROM items WHERE id = 3", gbuf, sizeof(gbuf)) &&
          strcmp(gbuf, "v2") == 0, "ALTER TABLE schema persisted after reopen");
    CHECK(check_integrity(db2), "s2 integrity after reopen");
    sqlite3_close(db2);
    unlink_db_files(path);

    g_pass++;
    printf("  PASS Suite 2\n");
}

/* ============================================================================
 * Suite 3: Transaction, Read-Only, Self-Merge & PROMOTE Safety Guards
 * ============================================================================ */
static void test_suite3_guards_and_readonly(void) {
    printf("Suite 3: Transaction, Read-Only, self-merge & PROMOTE guards...\n");
    char path[256];
    snprintf(path, sizeof(path), "/tmp/test_cb_torture_s3_%d.db", (int)getpid());
    unlink_db_files(path);

    sqlite3 *db = NULL;
    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "open s3 db");
    EXEC_OK(db, "CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)");
    EXEC_OK(db, "INSERT INTO t VALUES (1, 'base')");
    EXEC_OK(db, "CREATE SNAPSHOT s0");
    EXEC_OK(db, "CREATE BRANCH exp");
    EXEC_OK(db, "USE BRANCH exp");
    EXEC_OK(db, "INSERT INTO t VALUES (2, 'exp')");
    EXEC_OK(db, "USE BRANCH main");

    /* 3a. Active transaction guards: USE / RESET / PROMOTE / MERGE must fail and keep tx intact! */
    EXEC_OK(db, "BEGIN");
    EXEC_OK(db, "INSERT INTO t VALUES (10, 'in_tx')");
    CHECK(sqlite3_exec(db, "USE BRANCH exp", NULL, NULL, NULL) == SQLITE_ERROR,
          "USE BRANCH inside tx returns SQLITE_ERROR");
    CHECK(sqlite3_exec(db, "RESET BRANCH main TO SNAPSHOT s0", NULL, NULL, NULL) == SQLITE_ERROR,
          "RESET BRANCH inside tx returns SQLITE_ERROR");
    CHECK(sqlite3_exec(db, "PROMOTE BRANCH exp", NULL, NULL, NULL) == SQLITE_ERROR,
          "PROMOTE BRANCH inside tx returns SQLITE_ERROR");
    CHECK(sqlite3_exec(db, "MERGE BRANCH exp", NULL, NULL, NULL) == SQLITE_ERROR,
          "MERGE BRANCH inside tx returns SQLITE_ERROR");
    EXEC_OK(db, "COMMIT");
    CHECK(query_i64(db, "SELECT COUNT(*) FROM t WHERE id = 10") == 1,
          "tx remained intact after rejected branch statements");

    /* 3b. Active branch DROP, self-merge, wrong-target merge */
    CHECK(sqlite3_exec(db, "DROP BRANCH main", NULL, NULL, NULL) == SQLITE_MISUSE,
          "cannot DROP reserved branch main");
    EXEC_OK(db, "USE BRANCH exp");
    CHECK(sqlite3_exec(db, "DROP BRANCH exp", NULL, NULL, NULL) == SQLITE_CONSTRAINT,
          "cannot DROP currently active branch exp");
    CHECK(sqlite3_exec(db, "MERGE BRANCH exp INTO main", NULL, NULL, NULL) == SQLITE_ERROR,
          "cannot MERGE INTO main while active branch is exp");
    EXEC_OK(db, "USE BRANCH main");
    CHECK(sqlite3_exec(db, "MERGE BRANCH main INTO main", NULL, NULL, NULL) == SQLITE_ERROR,
          "cannot self-merge main into main");

    /* 3c. PROMOTE without FORCE on diverged main must fail with SQLITE_CONSTRAINT; FORCE succeeds! */
    CHECK(sqlite3_exec(db, "PROMOTE BRANCH exp", NULL, NULL, NULL) == SQLITE_CONSTRAINT,
          "PROMOTE without FORCE fails when main diverged");
    EXEC_OK(db, "PROMOTE BRANCH exp FORCE");
    CHECK(query_i64(db, "SELECT COUNT(*) FROM t WHERE id = 2") == 1 &&
          query_i64(db, "SELECT COUNT(*) FROM t WHERE id = 10") == 0,
          "PROMOTE FORCE replaced main with exp");

    /* 3d. POSIX disk opened with SQLITE_OPEN_READONLY (both shared with active session & cold reopen!) */
    sqlite3 *ro = NULL;
    CHECK(sqlite3_open_v2(path, &ro, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK, "open posix RO (shared)");
    CHECK(query_i64(ro, "SELECT COUNT(*) FROM t AS OF SNAPSHOT s0") == 1, "RO AS OF SNAPSHOT works");
    CHECK(query_i64(ro, "SELECT COUNT(*) FROM db_branches()") == 2, "RO db_branches works");
    CHECK(query_i64(ro, "SELECT COUNT(*) FROM branch_diff('@s0', 'main')") == 1, "RO branch_diff works");
    CHECK(sqlite3_exec(ro, "CREATE BRANCH ro_b", NULL, NULL, NULL) == SQLITE_READONLY,
          "POSIX RO rejects CREATE BRANCH");
    CHECK(sqlite3_exec(ro, "USE BRANCH exp", NULL, NULL, NULL) == SQLITE_READONLY,
          "POSIX RO rejects USE BRANCH");
    CHECK(sqlite3_exec(ro, "DROP BRANCH exp", NULL, NULL, NULL) == SQLITE_READONLY,
          "POSIX RO rejects DROP BRANCH");
    CHECK(sqlite3_exec(ro, "MERGE BRANCH exp", NULL, NULL, NULL) == SQLITE_READONLY,
          "POSIX RO rejects MERGE BRANCH");
    CHECK(sqlite3_exec(ro, "PRAGMA branch_sweep", NULL, NULL, NULL) == SQLITE_READONLY,
          "POSIX RO rejects PRAGMA branch_sweep");
    sqlite3_close(ro);
    sqlite3_close(db);

    /* Cold standalone POSIX RO reopen (fresh engine, sdb.is-readonly == true) */
    CHECK(sqlite3_open_v2(path, &ro, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK, "open posix RO (cold)");
    CHECK(query_i64(ro, "SELECT COUNT(*) FROM t") == 2, "cold POSIX RO reads 2 rows");
    CHECK(query_i64(ro, "SELECT COUNT(*) FROM db_branches()") == 1, "cold POSIX RO db_branches works");
    CHECK(sqlite3_exec(ro, "CREATE BRANCH ro_b2", NULL, NULL, NULL) == SQLITE_READONLY,
          "cold POSIX RO rejects CREATE BRANCH");
    CHECK(sqlite3_exec(ro, "PRAGMA branch_sweep", NULL, NULL, NULL) == SQLITE_READONLY,
          "cold POSIX RO rejects PRAGMA branch_sweep");
    sqlite3_close(ro);
    unlink_db_files(path);

    /* 3e. mem:// object DB opened pinned to ?snapshot=s0 (read-only CowPager!) */
    char mem_base[256], mem_snap[300];
    snprintf(mem_base, sizeof(mem_base), "mem://cb_torture_s3_%d/app", (int)getpid());
    snprintf(mem_snap, sizeof(mem_snap), "%s?snapshot=s0", mem_base);
    CHECK(sqlite3_open(mem_base, &db) == SQLITE_OK, "open mem:// rw");
    EXEC_OK(db, "CREATE TABLE kv (id INTEGER PRIMARY KEY, v TEXT)");
    EXEC_OK(db, "INSERT INTO kv VALUES (1, 'v1')");
    EXEC_OK(db, "CREATE SNAPSHOT s0");
    EXEC_OK(db, "CREATE BRANCH w1");
    EXEC_OK(db, "INSERT INTO kv VALUES (2, 'v2')");
    sqlite3_close(db);

    sqlite3 *sro = NULL;
    CHECK(sqlite3_open(mem_snap, &sro) == SQLITE_OK, "open mem://?snapshot=s0");
    CHECK(query_i64(sro, "SELECT COUNT(*) FROM kv") == 1, "snapshot URI reads 1 row");
    CHECK(query_i64(sro, "SELECT COUNT(*) FROM db_branches()") == 2, "snapshot URI db_branches works");
    CHECK(sqlite3_exec(sro, "USE BRANCH w1", NULL, NULL, NULL) == SQLITE_READONLY,
          "snapshot URI rejects USE BRANCH with SQLITE_READONLY");
    CHECK(sqlite3_exec(sro, "CREATE BRANCH bad", NULL, NULL, NULL) == SQLITE_READONLY,
          "snapshot URI rejects CREATE BRANCH with SQLITE_READONLY");
    CHECK(sqlite3_exec(sro, "MERGE BRANCH w1", NULL, NULL, NULL) == SQLITE_READONLY,
          "snapshot URI rejects MERGE BRANCH with SQLITE_READONLY");
    CHECK(sqlite3_exec(sro, "PRAGMA branch_sweep", NULL, NULL, NULL) == SQLITE_READONLY,
          "snapshot URI rejects PRAGMA branch_sweep with SQLITE_READONLY");
    sqlite3_close(sro);

    g_pass++;
    printf("  PASS Suite 3\n");
}

/* ============================================================================
 * Suite 4: POSIX Disk Heavy Churn + VACUUM + Snapshot Pin + RESET + Multi-Conn
 * ============================================================================ */
static void test_suite4_posix_vacuum_reset_and_multiconn(void) {
    printf("Suite 4: POSIX disk 150-commit churn + VACUUM + RESET + cross-connection sync...\n");
    char path[256];
    snprintf(path, sizeof(path), "/tmp/test_cb_torture_s4_%d.db", (int)getpid());
    unlink_db_files(path);

    sqlite3 *db = NULL;
    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "open s4 db");
    EXEC_OK(db, "CREATE TABLE pages (id INTEGER PRIMARY KEY, payload TEXT)");

    /* Seed 50 rows with ~900-byte payloads to span multiple B-tree pages */
    EXEC_OK(db, "BEGIN");
    sqlite3_stmt *ins = NULL;
    CHECK(sqlite3_prepare_v2(db, "INSERT INTO pages VALUES (?1, ?2)", -1, &ins, NULL) == SQLITE_OK, "prep seed");
    char pay[960];
    for (int i = 1; i <= 50; i++) {
        memset(pay, 'A' + (i % 26), 900);
        snprintf(pay, 32, "ORIG_%04d_", i);
        pay[31] = '_';
        pay[900] = '\0';
        sqlite3_reset(ins);
        sqlite3_bind_int(ins, 1, i);
        sqlite3_bind_text(ins, 2, pay, -1, SQLITE_TRANSIENT);
        CHECK(sqlite3_step(ins) == SQLITE_DONE, "seed row");
    }
    sqlite3_finalize(ins);
    EXEC_OK(db, "COMMIT");

    EXEC_OK(db, "CREATE SNAPSHOT s0");

    /* Run 150 heavy overwrite/delete/reinsert commits + 2 VACUUMs to stress page freelist! */
    for (int c = 0; c < 150; c++) {
        char sql[128];
        if ((c % 3) == 0) {
            snprintf(sql, sizeof(sql),
                     "UPDATE pages SET payload = 'CHURN_%d_' || hex(zeroblob(400)) WHERE id = %d",
                     c, (c % 50) + 1);
            EXEC_OK(db, sql);
        } else if ((c % 3) == 1) {
            snprintf(sql, sizeof(sql), "DELETE FROM pages WHERE id = %d", (c % 25) + 1);
            EXEC_OK(db, sql);
        } else {
            snprintf(sql, sizeof(sql),
                     "INSERT OR REPLACE INTO pages VALUES (%d, 'REINS_%d_' || hex(zeroblob(400)))",
                     (c % 25) + 1, c);
            EXEC_OK(db, sql);
        }
        if (c == 60) {
            /* VACUUM MUST refuse with SQLITE_BUSY while snapshot s0 holds a .shm reader pin! */
            CHECK(sqlite3_exec(db, "VACUUM", NULL, NULL, NULL) == SQLITE_BUSY,
                  "VACUUM refused while snapshot s0 is pinned");
        }
    }

    /* Snapshot s0 MUST still read all 50 exact original rows intact! */
    CHECK(query_i64(db, "SELECT COUNT(*) FROM pages AS OF SNAPSHOT s0") == 50,
          "snapshot s0 retained all 50 rows after 150 heavy churn commits");
    CHECK(query_i64(db, "SELECT COUNT(*) FROM pages AS OF SNAPSHOT s0 WHERE payload LIKE 'ORIG_%'") == 50,
          "snapshot s0 payloads 100% uncorrupted");

    /* RESET BRANCH main TO SNAPSHOT s0, drop s0, verify VACUUM succeeds once unpinned! */
    EXEC_OK(db, "RESET BRANCH main TO SNAPSHOT s0");
    CHECK(query_i64(db, "SELECT COUNT(*) FROM pages WHERE payload LIKE 'ORIG_%'") == 50,
          "RESET restored exact 50 original rows");
    EXEC_OK(db, "DROP SNAPSHOT s0");
    EXEC_OK(db, "VACUUM");

    for (int i = 51; i <= 100; i++) {
        char sql[128];
        snprintf(sql, sizeof(sql), "INSERT INTO pages VALUES (%d, 'POST_RESET_%d')", i, i);
        EXEC_OK(db, sql);
    }
    CHECK(check_integrity(db), "s4 integrity before reopen");
    sqlite3_close(db);

    /* Cold reopen + true cross-process POSIX disk sync test! */
    sqlite3 *connA = NULL;
    CHECK(sqlite3_open(path, &connA) == SQLITE_OK, "reopen connA");
    CHECK(query_i64(connA, "SELECT COUNT(*) FROM pages") == 100, "100 rows persisted");
    CHECK(check_integrity(connA), "s4 integrity after reopen");

    /* Conn A switches to a scratch branch and writes 9001; a separate OS process commits 8001 to main
     * on disk; when Conn A runs USE BRANCH main, it MUST sync from disk and immediately see 8001! */
    EXEC_OK(connA, "CREATE BRANCH scratch");
    EXEC_OK(connA, "USE BRANCH scratch");
    EXEC_OK(connA, "INSERT INTO pages VALUES (9001, 'scratch_only')");

#ifndef IN_SANITIZER
    {
        pid_t pid = fork();
        CHECK(pid >= 0, "fork writer process");
        if (pid == 0) {
            /* Exec ./build/sqlite-mvcc to guarantee a 100% independent OS process! */
            execl("./build/sqlite-mvcc", "./build/sqlite-mvcc", path,
                  "INSERT INTO pages VALUES (8001, 'from_proc_b');", (char *)NULL);
            _exit(127);
        }
        int status = 0;
        waitpid(pid, &status, 0);
        CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0, "external process committed 8001 to main");
    }
    EXEC_OK(connA, "USE BRANCH main");
    CHECK(query_i64(connA, "SELECT COUNT(*) FROM pages WHERE id = 8001") == 1,
          "connA switching back to main sees external process's disk commit!");
    CHECK(query_i64(connA, "SELECT COUNT(*) FROM pages WHERE id = 9001") == 0,
          "connA on main does not see scratch-only row");
#else
    EXEC_OK(connA, "USE BRANCH main");
    CHECK(query_i64(connA, "SELECT COUNT(*) FROM pages WHERE id = 9001") == 0,
          "connA on main does not see scratch-only row");
#endif

    CHECK(check_integrity(connA), "s4 connA final integrity");
    sqlite3_close(connA);
    unlink_db_files(path);

    g_pass++;
    printf("  PASS Suite 4\n");
}

/* ============================================================================
 * Suite 5: Multi-Threaded Concurrent Stress (TSan + ASan + Native)
 * ============================================================================ */
typedef struct {
    const char *path;
    int tid;
    int role; /* 0 = AS OF / TVF reader, 1 = main writer, 2 = branch lifecycle */
    int iters;
    _Atomic int *errors;
    _Atomic int *writes_done;
} ConcArg;

static void *conc_branch_worker(void *vp) {
    ConcArg *a = (ConcArg *)vp;
    sqlite3 *db = NULL;
    if (sqlite3_open(a->path, &db) != SQLITE_OK) {
        atomic_fetch_add(a->errors, 1);
        return NULL;
    }
    sqlite3_busy_timeout(db, 5000);

    for (int i = 0; i < a->iters; i++) {
        if (a->role == 0) {
            /* Reader: verify invariant counts on snapshot s0 (40) & frozen_br (50) + TVFs */
            int64_t n_snap = query_i64(db, "SELECT COUNT(*) FROM kv AS OF SNAPSHOT s0");
            int64_t n_br = query_i64(db, "SELECT COUNT(*) FROM kv AS OF BRANCH frozen_br");
            int64_t n_diff = query_i64(db, "SELECT COUNT(*) FROM branch_diff('main', 'frozen_br')");
            int64_t n_list = query_i64(db, "SELECT COUNT(*) FROM db_branches()");
            if (n_snap != 40 || n_br != 50 || n_diff < 10 || n_list < 2) {
                fprintf(stderr, "  [T%d iter %d] reader mismatch: snap=%lld br=%lld diff=%lld list=%lld\n",
                        a->tid, i, (long long)n_snap, (long long)n_br, (long long)n_diff, (long long)n_list);
                atomic_fetch_add(a->errors, 1);
                break;
            }
        } else if (a->role == 1) {
            /* Main writer: disjoint inserts + updates */
            int id = 10000 + a->tid * 1000 + i;
            char sql[160];
            snprintf(sql, sizeof(sql), "INSERT INTO kv VALUES (%d, 'w%d_%d')", id, a->tid, i);
            int rc = SQLITE_BUSY;
            for (int r = 0; r < 40 && (rc == SQLITE_BUSY || rc == SQLITE_LOCKED); r++) {
                rc = sqlite3_exec(db, sql, NULL, NULL, NULL);
                if (rc == SQLITE_BUSY || rc == SQLITE_LOCKED) usleep(1000);
            }
            if (rc != SQLITE_OK) {
                fprintf(stderr, "  [T%d iter %d] writer insert err %d: %s\n",
                        a->tid, i, rc, sqlite3_errmsg(db));
                atomic_fetch_add(a->errors, 1);
                break;
            }
            atomic_fetch_add(a->writes_done, 1);
        } else {
            /* Ephemeral branch creator & dropper (without switching active branch) */
            char csql[128], dsql[128];
            snprintf(csql, sizeof(csql), "CREATE BRANCH tmp_%d_%d", a->tid, i);
            snprintf(dsql, sizeof(dsql), "DROP BRANCH tmp_%d_%d", a->tid, i);
            int rc = sqlite3_exec(db, csql, NULL, NULL, NULL);
            if (rc != SQLITE_OK) {
                fprintf(stderr, "  [T%d iter %d] CREATE BRANCH err %d: %s\n",
                        a->tid, i, rc, sqlite3_errmsg(db));
                atomic_fetch_add(a->errors, 1);
                break;
            }
            rc = sqlite3_exec(db, dsql, NULL, NULL, NULL);
            if (rc != SQLITE_OK) {
                fprintf(stderr, "  [T%d iter %d] DROP BRANCH err %d: %s\n",
                        a->tid, i, rc, sqlite3_errmsg(db));
                atomic_fetch_add(a->errors, 1);
                break;
            }
        }
    }

    sqlite3_close(db);
    return NULL;
}

static void test_suite5_concurrent_stress(void) {
    printf("Suite 5: Multi-threaded concurrent stress (AS OF / TVF readers + writers + branch churn)...\n");
    char path[256];
    snprintf(path, sizeof(path), "/tmp/test_cb_torture_s5_%d.db", (int)getpid());
    unlink_db_files(path);

    sqlite3 *db = NULL;
    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "open s5 db");
    EXEC_OK(db, "CREATE TABLE kv (id INTEGER PRIMARY KEY, val TEXT)");
    EXEC_OK(db, "BEGIN");
    for (int i = 1; i <= 40; i++) {
        char sql[96];
        snprintf(sql, sizeof(sql), "INSERT INTO kv VALUES (%d, 'base_%d')", i, i);
        EXEC_OK(db, sql);
    }
    EXEC_OK(db, "COMMIT");
    EXEC_OK(db, "CREATE SNAPSHOT s0");
    EXEC_OK(db, "CREATE BRANCH frozen_br");
    EXEC_OK(db, "USE BRANCH frozen_br");
    for (int i = 41; i <= 50; i++) {
        char sql[96];
        snprintf(sql, sizeof(sql), "INSERT INTO kv VALUES (%d, 'frozen_%d')", i, i);
        EXEC_OK(db, sql);
    }
    EXEC_OK(db, "USE BRANCH main");

    _Atomic int errors = 0;
    _Atomic int writes_done = 0;
    pthread_t th[5];
    ConcArg args[5] = {
        {path, 0, 0, 50, &errors, &writes_done},
        {path, 1, 0, 50, &errors, &writes_done},
        {path, 2, 1, 40, &errors, &writes_done},
        {path, 3, 1, 40, &errors, &writes_done},
        {path, 4, 2, 30, &errors, &writes_done},
    };
    for (int t = 0; t < 5; t++) {
        CHECK(pthread_create(&th[t], NULL, conc_branch_worker, &args[t]) == 0, "pthread_create");
    }
    for (int t = 0; t < 5; t++) pthread_join(th[t], NULL);

    CHECK(atomic_load(&errors) == 0, "0 concurrent errors across all 5 threads");
    int expected = 40 + atomic_load(&writes_done);
    CHECK(query_i64(db, "SELECT COUNT(*) FROM kv") == expected, "main row count matches exact committed writes");
    CHECK(query_i64(db, "SELECT COUNT(*) FROM kv AS OF SNAPSHOT s0") == 40, "s0 still exact 40");
    CHECK(query_i64(db, "SELECT COUNT(*) FROM kv AS OF BRANCH frozen_br") == 50, "frozen_br still exact 50");
    CHECK(check_integrity(db), "s5 integrity ok");
    sqlite3_close(db);
    unlink_db_files(path);

    g_pass++;
    printf("  PASS Suite 5 (5 threads, %d concurrent writes, 0 errors)\n", atomic_load(&writes_done));
}

/* ============================================================================
 * Suite 6: Real fork() + SIGKILL Crash Recovery During Branching & 3-Way Merge
 * ============================================================================ */
static void test_suite6_sigkill_branch_merge_recovery(void) {
#ifdef IN_SANITIZER
    printf("Suite 6: Skipped under sanitizer (fork()+SIGKILL tested in native build).\n");
    g_pass++;
    return;
#else
    printf("Suite 6: Real fork() + SIGKILL crash recovery during POSIX branching/merge/promote (10 cycles)...\n");
    char path[256];
    snprintf(path, sizeof(path), "/tmp/test_cb_torture_s6_%d.db", (int)getpid());
    unlink_db_files(path);

    sqlite3 *db = NULL;
    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "open s6 db");
    EXEC_OK(db, "CREATE TABLE repo (id INTEGER PRIMARY KEY, path TEXT, code TEXT)");
    EXEC_OK(db, "CREATE INDEX idx_code ON repo USING fts(path, code) WITH (tokenizer='code')");
    EXEC_OK(db, "BEGIN");
    for (int i = 1; i <= 50; i++) {
        char sql[256];
        snprintf(sql, sizeof(sql),
                 "INSERT INTO repo VALUES (%d, 'src/mod_%d.rs', 'pub fn initHandler%d_v1() { kbtree_scan(); }')",
                 i, i, i);
        EXEC_OK(db, sql);
    }
    EXEC_OK(db, "COMMIT");
    sqlite3_close(db);

    /* Hold a live .shm-pinned snapshot in parent across all 10 child SIGKILL cycles! */
    sqlite3 *pin_db = NULL;
    CHECK(sqlite3_open(path, &pin_db) == SQLITE_OK, "open parent pin_db");
    EXEC_OK(pin_db, "CREATE SNAPSHOT base_snap");

    int64_t final_rows = 50;
    for (int cyc = 0; cyc < 10; cyc++) {
        pid_t pid = fork();
        CHECK(pid >= 0, "fork");
        if (pid == 0) {
            sqlite3 *cdb = NULL;
            if (sqlite3_open_v2(path, &cdb,
                                SQLITE_OPEN_READWRITE | SQLITE_OPEN_PRIVATECACHE, NULL) != SQLITE_OK)
                _exit(1);
            sqlite3_exec(cdb, "USE BRANCH main", NULL, NULL, NULL);
            for (int iter = 0; iter < 40; iter++) {
                char bname[64], sql[256];
                snprintf(bname, sizeof(bname), "w_%d_%d", cyc, iter);
                snprintf(sql, sizeof(sql), "CREATE BRANCH IF NOT EXISTS %s", bname);
                sqlite3_exec(cdb, sql, NULL, NULL, NULL);

                snprintf(sql, sizeof(sql), "USE BRANCH %s", bname);
                if (sqlite3_exec(cdb, sql, NULL, NULL, NULL) == SQLITE_OK) {
                    sqlite3_exec(cdb, "BEGIN", NULL, NULL, NULL);
                    for (int j = 0; j < 4; j++) {
                        int id = 1000 + cyc * 1000 + iter * 10 + j;
                        snprintf(sql, sizeof(sql),
                                 "INSERT OR REPLACE INTO repo VALUES (%d, 'src/worker_%d.rs', "
                                 "'fn parseHTTPRequest_%d() { std::vec::Vec::new(); }')",
                                 id, id, id);
                        sqlite3_exec(cdb, sql, NULL, NULL, NULL);
                    }
                    sqlite3_exec(cdb, "COMMIT", NULL, NULL, NULL);
                }

                sqlite3_exec(cdb, "USE BRANCH main", NULL, NULL, NULL);
                {
                    int mid = 50000 + cyc * 1000 + iter;
                    snprintf(sql, sizeof(sql),
                             "INSERT OR REPLACE INTO repo VALUES (%d, 'src/main_%d.c', 'int main_commit_%d(void);')",
                             mid, mid, mid);
                    sqlite3_exec(cdb, sql, NULL, NULL, NULL);
                }
                snprintf(sql, sizeof(sql), "MERGE BRANCH %s INTO main", bname);
                sqlite3_exec(cdb, sql, NULL, NULL, NULL);
                snprintf(sql, sizeof(sql), "DROP BRANCH IF EXISTS %s", bname);
                sqlite3_exec(cdb, sql, NULL, NULL, NULL);

                if ((iter % 5) == 4) {
                    char pname[64];
                    snprintf(pname, sizeof(pname), "p_%d_%d", cyc, iter);
                    snprintf(sql, sizeof(sql), "CREATE BRANCH IF NOT EXISTS %s", pname);
                    sqlite3_exec(cdb, sql, NULL, NULL, NULL);
                    snprintf(sql, sizeof(sql), "USE BRANCH %s", pname);
                    if (sqlite3_exec(cdb, sql, NULL, NULL, NULL) == SQLITE_OK) {
                        int pid_row = 90000 + cyc * 1000 + iter;
                        snprintf(sql, sizeof(sql),
                                 "INSERT OR REPLACE INTO repo VALUES (%d, 'src/promo_%d.rs', 'fn fastPromote_%d() {}')",
                                 pid_row, pid_row, pid_row);
                        sqlite3_exec(cdb, sql, NULL, NULL, NULL);
                    }
                    sqlite3_exec(cdb, "USE BRANCH main", NULL, NULL, NULL);
                    snprintf(sql, sizeof(sql), "PROMOTE BRANCH %s FORCE", pname);
                    sqlite3_exec(cdb, sql, NULL, NULL, NULL);
                    snprintf(sql, sizeof(sql), "DROP BRANCH IF EXISTS %s", pname);
                    sqlite3_exec(cdb, sql, NULL, NULL, NULL);
                }
            }
            sqlite3_close(cdb);
            _exit(0);
        }

        struct timespec sl = { 0, (long)(5000000 + cyc * 2500000) };
        nanosleep(&sl, NULL);
        kill(pid, SIGKILL);
        int status = 0;
        waitpid(pid, &status, 0);

        CHECK(sqlite3_open_v2(path, &db,
                              SQLITE_OPEN_READWRITE | SQLITE_OPEN_PRIVATECACHE, NULL) == SQLITE_OK,
              "cold reopen after SIGKILL");
        CHECK(check_integrity(db), "integrity_check ok after SIGKILL");

        int64_t n_tbl = query_i64(db, "SELECT COUNT(*) FROM repo");
        int64_t n_fts = -1;
        sqlite3_stmt *st = NULL;
        CHECK(sqlite3_prepare_v2(db, "PRAGMA fts_info('idx_code')", -1, &st, NULL) == SQLITE_OK, "prep fts_info");
        if (sqlite3_step(st) == SQLITE_ROW) n_fts = sqlite3_column_int64(st, 2);
        sqlite3_finalize(st);

        CHECK(n_tbl >= final_rows && n_tbl == n_fts, "monotonic exact table == code-FTS parity after SIGKILL");
        CHECK(query_i64(db, "SELECT COUNT(*) FROM repo WHERE id BETWEEN 1 AND 50") == 50,
              "all 50 baseline rows intact after SIGKILL");
        CHECK(query_i64(pin_db, "SELECT COUNT(*) FROM repo AS OF SNAPSHOT base_snap") == 50,
              "parent .shm-pinned base_snap survived child SIGKILL intact");
        CHECK(query_i64(db, "SELECT COUNT(*) FROM db_branches()") >= 1, "main branch intact after SIGKILL");
        final_rows = n_tbl;
        sqlite3_close(db);
    }

    sqlite3_close(pin_db);

    unlink_db_files(path);
    g_pass++;
    printf("  PASS Suite 6 (10 SIGKILL cycles, final rows=%lld, table==code-FTS 100%% intact)\n",
           (long long)final_rows);
#endif
}

/* ============================================================================
 * Suite 7: Adversarial tokenizer='code' Fuzzing & WAND-vs-Brute-Force Oracle
 * ============================================================================ */
typedef struct {
    int64_t rowid;
    double score;
} HitRow;

static int fetch_hits(sqlite3 *db, const char *sql, HitRow *out, int cap) {
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) return -1;
    int n = 0;
    while (sqlite3_step(st) == SQLITE_ROW && n < cap) {
        out[n].rowid = sqlite3_column_int64(st, 0);
        out[n].score = sqlite3_column_double(st, 1);
        n++;
    }
    sqlite3_finalize(st);
    return n;
}

static void test_suite7_code_fts_fuzz_and_wand_oracle(void) {
    printf("Suite 7: Adversarial tokenizer='code' fuzzing & 300-step WAND-vs-brute-force oracle...\n");
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK, "open s7 db");

    /* Part A: Edge-case identifiers & adversarial queries */
    char toks[1024] = {0};
    CHECK(query_text(db,
                     "SELECT fts_tokens("
                     "'very_long_namespace_prefix_alpha_beta_gamma_delta_epsilon_zeta_parseHTTPRequestHandlerV2_end_suffix "
                     "MAX_BUFFER_SIZE HTTP2_TLS13_CIPHER XMLHttpRequest getURLForID iOSApp v2_3_alpha4beta _____', "
                     "'code')",
                     toks, sizeof(toks)),
          "fts_tokens on long/acronym/mixed identifiers");
    CHECK(strstr(toks, "xml") != NULL && strstr(toks, "http") != NULL && strstr(toks, "request") != NULL,
          "XMLHttpRequest split into xml + http + request");
    CHECK(strstr(toks, "get") != NULL && strstr(toks, "url") != NULL &&
          strstr(toks, "for") != NULL && strstr(toks, "id") != NULL,
          "getURLForID split cleanly");
    CHECK(strstr(toks, "max_buffer_size") != NULL && strstr(toks, "buffer") != NULL,
          "ALL_CAPS_SNAKE emits full + parts");
    CHECK(strstr(toks, "http2") != NULL && strstr(toks, "tls13") != NULL && strstr(toks, "cipher") != NULL,
          "HTTP2_TLS13_CIPHER split cleanly");
    CHECK(strstr(toks, "_____") == NULL, "pure underscores skipped");

    EXEC_OK(db, "CREATE TABLE code_docs (id INTEGER PRIMARY KEY, path TEXT, code TEXT)");
    EXEC_OK(db, "CREATE INDEX idx_code ON code_docs USING fts(path, code) WITH (tokenizer='code')");

    /* Unicode + emoji + code doc */
    EXEC_OK(db, "INSERT INTO code_docs VALUES (1, 'src/unicode_🚀.rs', "
                "'// 日本語コメント 🚀\npub fn parse_utf8_v1() -> std::vec::Vec<u8> { XMLHttpRequest::send(); }')");
    CHECK(query_i64(db, "SELECT id FROM code_docs WHERE fts_match('idx_code', 'parse_utf8_v1')") == 1,
          "UTF-8 mixed doc indexed cleanly");
    CHECK(query_i64(db, "SELECT id FROM code_docs WHERE fts_match('idx_code', 'std::vec::Vec')") == 1,
          "Rust :: path query matches");

    /* Adversarial query fuzzing (both unlimited & WAND top-K): must never crash/leak! */
    const char *adv_queries[] = {
        "std::vec::Vec", "a:::b", ":leading", "trailing:", "path:vec", "path:unicode",
        "", "   ", "((()))", "NOT", "AND OR", "parse*", "*bad", "\"http request\"",
        "path:src AND code:xml", "xml -nonexistent", "a/b/c.rs", "foo->bar",
        "x::y::z::w", "_____", "HTTP2_TLS13_CIPHER", "getURLForID"
    };
    int n_adv = (int)(sizeof(adv_queries) / sizeof(adv_queries[0]));
    for (int i = 0; i < n_adv; i++) {
        sqlite3_stmt *st = NULL;
        for (int mode = 0; mode < 2; mode++) {
            const char *qsql = (mode == 0)
                ? "SELECT id FROM code_docs WHERE fts_match('idx_code', ?1)"
                : "SELECT id FROM code_docs WHERE fts_match('idx_code', ?1, 5)";
            if (sqlite3_prepare_v2(db, qsql, -1, &st, NULL) == SQLITE_OK) {
                sqlite3_bind_text(st, 1, adv_queries[i], -1, SQLITE_STATIC);
                while (sqlite3_step(st) == SQLITE_ROW) { /* drain */ }
                sqlite3_finalize(st);
            }
        }
    }

    /* Part B: 300-step randomized differential WAND-vs-brute-force oracle on tokenizer='code'! */
    EXEC_OK(db, "DELETE FROM code_docs");
    const char *vocab[] = {
        "parseHTTPRequest_v2", "kbtree_scan_range", "std::vec::Vec", "XMLHttpRequest",
        "wal_flush_frames", "dispatchHTTP2Stream", "verifyJWT_token", "getURLForID",
        "MAX_BUFFER_SIZE", "HTTP2_TLS13_CIPHER", "mvcc_branch_merge", "btreeNodeSplit",
        "sqlite_pager_sync", "encodeVarint64", "decodeRecordHeader", "asyncTcpListener",
        "cow_segment_gc", "ftsCodeEmitIdent", "wandBlockMaxSkip", "ivfQuantizeSQ8"
    };
    const int n_vocab = (int)(sizeof(vocab) / sizeof(vocab[0]));
    uint64_t rng = 0xCAFEBABE12345678ULL;

    /* Seed 180 code docs so postings span multiple 128-doc WAND blocks */
    EXEC_OK(db, "BEGIN");
    sqlite3_stmt *ins = NULL;
    CHECK(sqlite3_prepare_v2(db, "INSERT OR REPLACE INTO code_docs VALUES (?1, ?2, ?3)", -1, &ins, NULL) == SQLITE_OK,
          "prep corpus insert");
    for (int id = 1; id <= 180; id++) {
        char pbuf[64], cbuf[320];
        snprintf(pbuf, sizeof(pbuf), "src/pkg_%d/%s.rs", id % 12, vocab[xorshift64(&rng) % n_vocab]);
        int ntoks = 3 + (int)(xorshift64(&rng) % 5);
        cbuf[0] = '\0';
        for (int t = 0; t < ntoks; t++) {
            if (t > 0) strcat(cbuf, " ");
            strcat(cbuf, vocab[xorshift64(&rng) % n_vocab]);
        }
        sqlite3_reset(ins);
        sqlite3_bind_int(ins, 1, id);
        sqlite3_bind_text(ins, 2, pbuf, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(ins, 3, cbuf, -1, SQLITE_TRANSIENT);
        CHECK(sqlite3_step(ins) == SQLITE_DONE, "seed corpus row");
    }
    EXEC_OK(db, "COMMIT");

    const char *oracle_queries[] = {
        "http request",
        "kbtree scan range",
        "parse v2",
        "std::vec::Vec",
        "mvcc branch merge",
        "jwt token verify"
    };
    const int n_oq = (int)(sizeof(oracle_queries) / sizeof(oracle_queries[0]));

    int oracle_checks = 0;
    for (int step = 0; step < 300; step++) {
        int op = (int)(xorshift64(&rng) % 100);
        int use_sp = (op >= 78 && op < 92);
        if (use_sp) EXEC_OK(db, "SAVEPOINT sp_code");

        int id = 1 + (int)(xorshift64(&rng) % 210);
        if (op < 55 || use_sp) {
            /* INSERT OR REPLACE / UPDATE */
            char pbuf[64], cbuf[320];
            snprintf(pbuf, sizeof(pbuf), "src/pkg_%d/%s.rs", id % 12, vocab[xorshift64(&rng) % n_vocab]);
            int ntoks = 2 + (int)(xorshift64(&rng) % 6);
            cbuf[0] = '\0';
            for (int t = 0; t < ntoks; t++) {
                if (t > 0) strcat(cbuf, " ");
                strcat(cbuf, vocab[xorshift64(&rng) % n_vocab]);
            }
            sqlite3_reset(ins);
            sqlite3_bind_int(ins, 1, id);
            sqlite3_bind_text(ins, 2, pbuf, -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(ins, 3, cbuf, -1, SQLITE_TRANSIENT);
            CHECK(sqlite3_step(ins) == SQLITE_DONE, "step upsert");
        } else if (op < 78) {
            /* DELETE */
            char dsql[64];
            snprintf(dsql, sizeof(dsql), "DELETE FROM code_docs WHERE id = %d", id);
            EXEC_OK(db, dsql);
        } else {
            /* Optimize postings & WAND blocks */
            EXEC_OK(db, "PRAGMA fts_optimize('idx_code')");
        }

        if (use_sp) {
            if ((xorshift64(&rng) & 1) == 0) {
                EXEC_OK(db, "ROLLBACK TO sp_code");
            }
            EXEC_OK(db, "RELEASE sp_code");
        }

        if ((step % 15) == 14) {
            for (int q = 0; q < n_oq; q++) {
                char sql_wand[320], sql_brute[320];
                snprintf(sql_wand, sizeof(sql_wand),
                         "SELECT id, fts_bm25('idx_code', '%s') AS s FROM code_docs "
                         "WHERE fts_match('idx_code', '%s', 10) ORDER BY s DESC, id ASC",
                         oracle_queries[q], oracle_queries[q]);
                snprintf(sql_brute, sizeof(sql_brute),
                         "SELECT id, fts_bm25('idx_code', '%s') AS s FROM code_docs "
                         "WHERE fts_match('idx_code', '%s') ORDER BY s DESC, id ASC LIMIT 10",
                         oracle_queries[q], oracle_queries[q]);

                HitRow wh[16], bh[16];
                int nw = fetch_hits(db, sql_wand, wh, 16);
                int nb = fetch_hits(db, sql_brute, bh, 16);
                if (nw < 0 || nb < 0 || nw != nb) {
                    fprintf(stderr, "  FAIL [step %d q='%s']: WAND count=%d != brute count=%d\n",
                            step, oracle_queries[q], nw, nb);
                    g_fail++;
                    sqlite3_finalize(ins);
                    sqlite3_close(db);
                    return;
                }
                for (int k = 0; k < nw; k++) {
                    if (fabs(wh[k].score - bh[k].score) > 1e-6) {
                        fprintf(stderr, "  FAIL [step %d q='%s' k=%d]: WAND (id=%lld,%.6f) != brute (id=%lld,%.6f)\n",
                                step, oracle_queries[q], k,
                                (long long)wh[k].rowid, wh[k].score,
                                (long long)bh[k].rowid, bh[k].score);
                        g_fail++;
                        sqlite3_finalize(ins);
                        sqlite3_close(db);
                        return;
                    }
                }
                oracle_checks++;
            }
        }
    }
    sqlite3_finalize(ins);

    int64_t n_tbl = query_i64(db, "SELECT COUNT(*) FROM code_docs");
    int64_t n_fts = -1;
    sqlite3_stmt *st = NULL;
    CHECK(sqlite3_prepare_v2(db, "PRAGMA fts_info('idx_code')", -1, &st, NULL) == SQLITE_OK, "prep fts_info");
    if (sqlite3_step(st) == SQLITE_ROW) n_fts = sqlite3_column_int64(st, 2);
    sqlite3_finalize(st);
    CHECK(n_tbl == n_fts, "exact table == code-FTS doc count after 300 randomized steps");
    CHECK(check_integrity(db), "s7 integrity ok");
    sqlite3_close(db);

    g_pass++;
    printf("  PASS Suite 7 (%d WAND-vs-brute-force oracle checks, 100%% exact BM25 parity)\n",
           oracle_checks);
}

int main(void) {
    printf("=== Code-Aware FTS & SQL Branching Adversarial Torture Suite ===\n");
    test_suite1_repeated_merge_and_conflicts();
    test_suite2_schema_views_triggers_without_rowid();
    test_suite3_guards_and_readonly();
    test_suite4_posix_vacuum_reset_and_multiconn();
    test_suite5_concurrent_stress();
    test_suite6_sigkill_branch_merge_recovery();
    test_suite7_code_fts_fuzz_and_wand_oracle();
    printf("\nTorture Summary: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
