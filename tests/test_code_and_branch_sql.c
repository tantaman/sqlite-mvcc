#include "mvcc_sqlite.h"

#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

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

static void check_integrity(sqlite3 *db, const char *ctx) {
    char buf[128] = {0};
    if (!query_text(db, "PRAGMA integrity_check", buf, sizeof(buf)) || strcmp(buf, "ok") != 0) {
        fprintf(stderr, "  FAIL integrity_check (%s): got '%s'\n", ctx, buf);
        g_fail++;
    }
}

/* =========================================================================
 * Test 1: 0-Unsafe Code-Aware FTS Tokenizer (`tokenizer='code'`) + WAND + Hybrid
 * ========================================================================= */
static void test_1_code_fts_and_hybrid(void) {
    printf("[Test 1] Code-aware FTS tokenizer (camelCase/snake_case/::/WAND/Hybrid)...\n");
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK, "open memory");

    EXEC_OK(db, "CREATE TABLE repo (id INTEGER PRIMARY KEY, path TEXT, code TEXT, emb BLOB)");
    EXEC_OK(db, "CREATE INDEX idx_code ON repo USING fts(path, code) WITH (tokenizer='code')");
    EXEC_OK(db, "CREATE INDEX idx_emb ON repo USING vec_ivf(emb) "
                "WITH (dims=4, metric='cosine', lists=4, quant='sq8')");

    /* Verify PRAGMA fts_info reports 'code' */
    {
        sqlite3_stmt *st = NULL;
        CHECK(sqlite3_prepare_v2(db, "PRAGMA fts_info('idx_code')", -1, &st, NULL) == SQLITE_OK,
              "prepare fts_info");
        CHECK(sqlite3_step(st) == SQLITE_ROW, "step fts_info");
        const char *tok = (const char *)sqlite3_column_text(st, 1);
        CHECK(tok && strcmp(tok, "code") == 0, "fts_info tokenizer should be 'code'");
        sqlite3_finalize(st);
    }

    /* Check fts_tokens(..., 'code') splitting semantics */
    char toks[256] = {0};
    CHECK(query_text(db, "SELECT fts_tokens('parseHTTPRequest_v2 kbtree_scan_range ___ std::vec::Vec', 'code')",
                     toks, sizeof(toks)),
          "fts_tokens code");
    CHECK(strstr(toks, "parsehttprequest_v2") != NULL, "full compound ident emitted");
    CHECK(strstr(toks, "parse") != NULL && strstr(toks, "http") != NULL &&
          strstr(toks, "request") != NULL && strstr(toks, "v2") != NULL,
          "camelCase + acronym + snake sub-tokens emitted");
    CHECK(strstr(toks, "kbtree_scan_range") != NULL && strstr(toks, "kbtree") != NULL &&
          strstr(toks, "scan") != NULL && strstr(toks, "range") != NULL,
          "snake_case full + sub-tokens emitted");
    CHECK(strstr(toks, "___") == NULL, "pure underscores skipped");

    /* Insert representative code documents + 240 background docs for WAND block-skipping */
    EXEC_OK(db, "BEGIN");
    EXEC_OK(db, "INSERT INTO repo VALUES "
                "(1, 'sqlite/engine/vec.brk', 'define-fn parseHTTPRequest_v2 kbtree_scan_range std::vec::Vec indexing', vec_f32('[1.0, 0.0, 0.0, 0.0]')),"
                "(2, 'sqlite/fts.rkt', 'fts_code_emit_ident camelCase PascalCase index v2Beta', vec_f32('[0.0, 1.0, 0.0, 0.0]')),"
                "(3, 'src/net/http_router.rs', 'async fn dispatchHTTP2Stream() -> Result<u32> { parse_headers() }', vec_f32('[0.9, 0.1, 0.0, 0.0]')),"
                "(4, 'src/storage/wal_writer.c', 'int wal_flush_frames(uint64_t lsn) { fsync_page(); }', vec_f32('[0.0, 0.0, 1.0, 0.0]'))");
    for (int i = 5; i <= 240; i++) {
        char sql[512];
        snprintf(sql, sizeof(sql),
                 "INSERT INTO repo VALUES (%d, 'pkg/mod_%d/util_%d.c', "
                 "'static void helper_fn_%d(int arg) { computeValue_%d(arg); }', "
                 "vec_f32('[%.3f, %.3f, %.3f, %.3f]'))",
                 i, i % 10, i, i, i,
                 (double)(i % 5) * 0.1, (double)((i + 1) % 5) * 0.1,
                 (double)((i + 2) % 5) * 0.1, 0.5);
        EXEC_OK(db, sql);
    }
    EXEC_OK(db, "COMMIT");

    /* Exact compound identifier, sub-token, acronym, C++/Rust ::, no Porter stemming, digit->alpha */
    CHECK(query_i64(db, "SELECT id FROM repo WHERE fts_match('idx_code', 'parseHTTPRequest_v2')") == 1,
          "exact compound ident match");
    CHECK(query_i64(db, "SELECT id FROM repo WHERE fts_match('idx_code', 'http request')") == 1,
          "sub-token acronym match");
    CHECK(query_i64(db, "SELECT id FROM repo WHERE fts_match('idx_code', '\"http request\"')") == 1,
          "phrase match on sub-tokens");
    CHECK(query_i64(db, "SELECT id FROM repo WHERE fts_match('idx_code', 'kbtree_scan_range')") == 1,
          "exact snake_case match");
    CHECK(query_i64(db, "SELECT id FROM repo WHERE fts_match('idx_code', 'std::vec::Vec')") == 1,
          "C++/Rust :: should NOT trigger col:term");
    CHECK(query_i64(db, "SELECT COUNT(*) FROM repo WHERE fts_match('idx_code', 'indexing')") == 1,
          "zero Porter stemming: indexing != index");
    CHECK(query_i64(db, "SELECT id FROM repo WHERE fts_match('idx_code', 'beta')") == 2,
          "digit->alpha split (v2Beta -> beta)");
    CHECK(query_i64(db, "SELECT id FROM repo WHERE fts_match('idx_code', 'path:vec')") == 1,
          "column filter path:vec still works");

    /* Highlight & snippet in code mode */
    char hl[256] = {0};
    CHECK(query_text(db, "SELECT fts_highlight('fn parseHTTPRequest_v2()', 'http', '[', ']', 'code')",
                     hl, sizeof(hl)),
          "fts_highlight code");
    CHECK(strstr(hl, "[parseHTTPRequest_v2]") != NULL, "highlight wraps matching code ident");

    /* Optimize WAND blocks + verify exact parity on OR / single-term queries */
    EXEC_OK(db, "PRAGMA fts_optimize('idx_code')");
    CHECK(query_i64(db, "SELECT COUNT(*) FROM repo WHERE fts_match('idx_code', 'parseHTTPRequest_v2 OR dispatchHTTP2Stream', 10)") == 2,
          "WAND OR query on code tokens");
    CHECK(query_i64(db, "SELECT id FROM repo WHERE fts_match('idx_code', 'wal_flush_frames', 5) ORDER BY fts_bm25('idx_code', 'wal_flush_frames') DESC LIMIT 1") == 4,
          "WAND single-term code query");

    /* Hybrid Code Search (Code FTS + IVF-SQ8 Vector RRF) */
    EXEC_OK(db, "PRAGMA vec_compact('idx_emb')");
    int64_t top_hybrid = query_i64(
        db,
        "WITH f AS (SELECT id, 1.0/(60 + ROW_NUMBER() OVER (ORDER BY fts_bm25('idx_code', 'http') DESC)) AS s "
        "           FROM repo WHERE fts_match('idx_code', 'http', 10)), "
        "     v AS (SELECT id, 1.0/(60 + ROW_NUMBER() OVER (ORDER BY vec_distance('idx_emb', vec_f32('[0.95, 0.05, 0.0, 0.0]')) ASC)) AS s "
        "           FROM repo WHERE vec_match('idx_emb', vec_f32('[0.95, 0.05, 0.0, 0.0]'), 10)), "
        "     u AS (SELECT id, s FROM f UNION ALL SELECT id, s FROM v) "
        "SELECT id FROM u GROUP BY id ORDER BY SUM(s) DESC LIMIT 1");
    CHECK(top_hybrid == 1 || top_hybrid == 3, "hybrid code+vec RRF ranks HTTP docs #1");

    check_integrity(db, "test_1");
    sqlite3_close(db);
    g_pass++;
    printf("  PASS Test 1\n");
}

/* =========================================================================
 * Test 2: SQL Branching, Snapshots, AS OF Time-Travel & Diff TVFs (:memory:)
 * ========================================================================= */
static void test_2_sql_branching_asof_and_diff_memory(void) {
    printf("[Test 2] SQL branching, AS OF time-travel, cross-branch JOIN & diff TVFs (:memory:)...\n");
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK, "open memory");

    EXEC_OK(db, "CREATE TABLE docs (id INTEGER PRIMARY KEY, title TEXT, score INT)");
    EXEC_OK(db, "INSERT INTO docs VALUES (1, 'alpha', 10), (2, 'beta', 20)");

    EXEC_OK(db, "CREATE SNAPSHOT v1");
    EXEC_OK(db, "CREATE SNAPSHOT IF NOT EXISTS v1");
    EXEC_OK(db, "CREATE BRANCH 'exp-1' FROM SNAPSHOT v1");
    EXEC_OK(db, "CREATE BRANCH IF NOT EXISTS 'exp-1'");
    EXEC_OK(db, "CREATE BRANCH exp2");

    CHECK(query_i64(db, "SELECT COUNT(*) FROM db_branches()") == 3, "3 branches (main, exp-1, exp2)");
    CHECK(query_i64(db, "SELECT COUNT(*) FROM db_snapshots()") == 1, "1 snapshot (v1)");
    char cur[64] = {0};
    CHECK(query_text(db, "SELECT name FROM db_branches() WHERE is_current = 1", cur, sizeof(cur)) &&
          strcmp(cur, "main") == 0, "current branch is main");

    /* Switch to exp-1 and mutate */
    EXEC_OK(db, "USE BRANCH 'exp-1'");
    CHECK(query_text(db, "SELECT name FROM db_branches() WHERE is_current = 1", cur, sizeof(cur)) &&
          strcmp(cur, "exp-1") == 0, "current branch is exp-1");
    EXEC_OK(db, "UPDATE docs SET title = 'alpha_exp', score = 99 WHERE id = 1");
    EXEC_OK(db, "INSERT INTO docs VALUES (3, 'gamma_exp', 30)");
    EXEC_OK(db, "DELETE FROM docs WHERE id = 2");

    /* Switch back to main: main must still see original rows */
    EXEC_OK(db, "USE BRANCH main");
    CHECK(query_i64(db, "SELECT COUNT(*) FROM docs") == 2, "main still has 2 rows");
    CHECK(query_i64(db, "SELECT score FROM docs WHERE id = 1") == 10, "main row 1 untouched");

    /* AS OF BRANCH & AS OF SNAPSHOT queries */
    CHECK(query_i64(db, "SELECT COUNT(*) FROM docs AS OF BRANCH 'exp-1'") == 2, "exp-1 has 2 rows");
    CHECK(query_i64(db, "SELECT score FROM docs AS OF BRANCH 'exp-1' WHERE id = 1") == 99, "as-of row 1");
    CHECK(query_i64(db, "SELECT score FROM docs AS OF BRANCH 'exp-1' ORDER BY id DESC LIMIT 1") == 30,
          "as-of ORDER BY");
    CHECK(query_i64(db, "SELECT COUNT(*) FROM docs AS OF SNAPSHOT v1") == 2, "as-of snapshot v1");

    /* Cross-branch JOIN */
    CHECK(query_i64(db, "SELECT e.score - m.score FROM docs m "
                        "JOIN docs AS OF BRANCH 'exp-1' e ON m.id = e.id WHERE m.id = 1") == 89,
          "cross-branch JOIN delta == 89");

    /* branch_diff() with decoded JSON old_row & new_row */
    CHECK(query_i64(db, "SELECT COUNT(*) FROM branch_diff('main', 'exp-1')") == 3,
          "diff has 3 changes (update 1, delete 2, insert 3)");
    CHECK(query_i64(db, "SELECT COUNT(*) FROM branch_diff('@v1', 'exp-1') WHERE kind = 'insert'") == 1,
          "diff from @snapshot works with WHERE");
    char jbuf[256] = {0};
    CHECK(query_text(db, "SELECT new_row FROM branch_diff('main', 'exp-1') WHERE kind = 'update' AND rowid = 1",
                     jbuf, sizeof(jbuf)),
          "diff JSON new_row");
    CHECK(strstr(jbuf, "\"title\":\"alpha_exp\"") != NULL && strstr(jbuf, "\"score\":99") != NULL,
          "diff JSON contains updated columns");

    /* RESET BRANCH & DROP BRANCH/SNAPSHOT */
    EXEC_OK(db, "RESET BRANCH 'exp-1' TO SNAPSHOT v1");
    CHECK(query_i64(db, "SELECT COUNT(*) FROM branch_diff('@v1', 'exp-1')") == 0,
          "reset to v1 makes diff empty");
    EXEC_OK(db, "DROP BRANCH 'exp-1'");
    EXEC_OK(db, "DROP BRANCH IF EXISTS 'exp-1'");
    EXEC_OK(db, "DROP BRANCH exp2");
    EXEC_OK(db, "DROP SNAPSHOT v1");
    EXEC_OK(db, "DROP SNAPSHOT IF EXISTS v1");
    CHECK(query_i64(db, "SELECT COUNT(*) FROM db_branches()") == 1, "only main remains");

    /* Verify non-reserved keywords still work as table/column names! */
    EXEC_OK(db, "CREATE TABLE branch (snapshot INT, merge TEXT, force INT, ours INT, theirs INT)");
    EXEC_OK(db, "INSERT INTO branch VALUES (1, 'ok', 2, 3, 4)");
    CHECK(query_i64(db, "SELECT snapshot + force + ours + theirs FROM branch AS of") == 10,
          "contextual keywords & AS of alias remain 100% unreserved");

    check_integrity(db, "test_2");
    sqlite3_close(db);
    g_pass++;
    printf("  PASS Test 2\n");
}

/* =========================================================================
 * Test 3: Row-Level 3-Way MERGE BRANCH (FF, Disjoint+Indexes, Convergent,
 *         Conflicts ABORT/OURS/THEIRS, UNIQUE Violation Rollback, DDL Merge)
 * ========================================================================= */
static void test_3_three_way_merge_comprehensive(void) {
    printf("[Test 3] 3-way MERGE BRANCH (FF, disjoint+FTS/IVF, convergent, conflicts, UNIQUE, DDL)...\n");
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK, "open memory");

    EXEC_OK(db, "CREATE TABLE items (id INTEGER PRIMARY KEY, email TEXT UNIQUE, body TEXT, emb BLOB)");
    EXEC_OK(db, "CREATE INDEX idx_body ON items USING fts(body) WITH (tokenizer='code')");
    EXEC_OK(db, "CREATE INDEX idx_emb ON items USING vec_ivf(emb) WITH (dims=4, metric='cosine', lists=2, quant='sq8')");
    EXEC_OK(db, "INSERT INTO items VALUES "
                "(1, 'a@ex.com', 'parseInit_v1', vec_f32('[1,0,0,0]')),"
                "(2, 'b@ex.com', 'scanBase_v1',  vec_f32('[0,1,0,0]'))");

    /* 3a. Fast-forward merge */
    EXEC_OK(db, "CREATE BRANCH ff_br");
    EXEC_OK(db, "USE BRANCH ff_br");
    EXEC_OK(db, "INSERT INTO items VALUES (3, 'c@ex.com', 'fastForwardToken', vec_f32('[0,0,1,0]'))");
    EXEC_OK(db, "USE BRANCH main");
    {
        char st_buf[64] = {0};
        CHECK(query_text(db, "MERGE BRANCH ff_br", st_buf, sizeof(st_buf)) &&
              strcmp(st_buf, "fast_forward") == 0, "fast-forward status");
    }
    CHECK(query_i64(db, "SELECT id FROM items WHERE fts_match('idx_body', 'fastForwardToken')") == 3,
          "FF merged FTS hit");
    EXEC_OK(db, "DROP BRANCH ff_br");

    /* 3b. Diverged disjoint 3-way merge + convergent edit + DDL + full FTS/IVF/UNIQUE sync! */
    EXEC_OK(db, "CREATE BRANCH feat");
    /* Edit main (ours) */
    EXEC_OK(db, "UPDATE items SET body = 'mainUpdatedSymbol' WHERE id = 1");
    EXEC_OK(db, "INSERT INTO items VALUES (10, 'main10@ex.com', 'mainOnlyRow', vec_f32('[1,1,0,0]'))");
    EXEC_OK(db, "UPDATE items SET body = 'convergent_same' WHERE id = 2");

    /* Edit feat (theirs) */
    EXEC_OK(db, "USE BRANCH feat");
    EXEC_OK(db, "INSERT INTO items VALUES (20, 'feat20@ex.com', 'verifyJWT_token', vec_f32('[0,0,0,1]'))");
    EXEC_OK(db, "UPDATE items SET body = 'convergent_same' WHERE id = 2");
    EXEC_OK(db, "CREATE TABLE audit_log (id INTEGER PRIMARY KEY, msg TEXT)");
    EXEC_OK(db, "CREATE INDEX idx_audit_msg ON audit_log(msg)");
    EXEC_OK(db, "INSERT INTO audit_log VALUES (1, 'feat_created')");
    EXEC_OK(db, "USE BRANCH main");

    /* Preview must report 0 conflicts and 1 convergent */
    CHECK(query_i64(db, "SELECT COUNT(*) FROM branch_merge_preview('feat') WHERE status = 'conflict'") == 0,
          "preview 0 conflicts");
    CHECK(query_i64(db, "SELECT COUNT(*) FROM branch_merge_preview('feat') WHERE status = 'convergent'") == 1,
          "preview 1 convergent");

    /* Merge! */
    {
        char st_buf[64] = {0};
        CHECK(query_text(db, "MERGE BRANCH feat INTO main", st_buf, sizeof(st_buf)) &&
              strcmp(st_buf, "merged") == 0, "3-way merge status == merged");
    }
    /* Verify BOTH main's and feat's rows + FTS code index + vec_ivf index + DDL table! */
    CHECK(query_i64(db, "SELECT COUNT(*) FROM items") == 5, "5 total rows after 3-way merge");
    CHECK(query_i64(db, "SELECT id FROM items WHERE fts_match('idx_body', 'jwt')") == 20,
          "merged row 20 searchable in code FTS index on main!");
    CHECK(query_i64(db, "SELECT id FROM items WHERE fts_match('idx_body', 'mainUpdatedSymbol')") == 1,
          "main row 1 still searchable in code FTS index!");
    CHECK(query_i64(db, "SELECT id FROM items WHERE vec_match('idx_emb', vec_f32('[0,0,0,1]'), 1)") == 20,
          "merged row 20 searchable in vec_ivf index on main!");
    CHECK(query_i64(db, "SELECT COUNT(*) FROM audit_log WHERE msg = 'feat_created'") == 1,
          "merged DDL table + row + index present on main!");
    check_integrity(db, "test_3b");
    EXEC_OK(db, "DROP BRANCH feat");

    /* 3c. True row conflict: preview -> ABORT (rollback) -> OURS -> THEIRS */
    EXEC_OK(db, "CREATE BRANCH c1");
    EXEC_OK(db, "UPDATE items SET body = 'ours_val' WHERE id = 1");
    EXEC_OK(db, "USE BRANCH c1");
    EXEC_OK(db, "UPDATE items SET body = 'theirs_val' WHERE id = 1");
    EXEC_OK(db, "INSERT INTO items VALUES (30, 'c30@ex.com', 'clean_c30', vec_f32('[0.5,0.5,0,0]'))");
    EXEC_OK(db, "USE BRANCH main");

    CHECK(query_i64(db, "SELECT COUNT(*) FROM branch_merge_preview('c1') WHERE status = 'conflict' AND rowid = 1") == 1,
          "preview detects conflict on rowid 1");

    /* Default ON CONFLICT ABORT must fail with SQLITE_CONSTRAINT and apply ZERO rows (row 30 absent!) */
    {
        int rc = sqlite3_exec(db, "MERGE BRANCH c1", NULL, NULL, NULL);
        CHECK(rc == SQLITE_CONSTRAINT, "default MERGE ABORT returns SQLITE_CONSTRAINT");
        CHECK(query_i64(db, "SELECT COUNT(*) FROM items WHERE id = 30") == 0,
              "ABORT rolled back completely (row 30 not inserted)");
    }

    /* Fork c2 to test ON CONFLICT THEIRS separately */
    EXEC_OK(db, "CREATE BRANCH c2 FROM c1");
    /* ON CONFLICT OURS: keeps 'ours_val' on id=1, applies clean row 30! */
    EXEC_OK(db, "MERGE BRANCH c1 ON CONFLICT OURS");
    {
        char b[64] = {0};
        CHECK(query_text(db, "SELECT body FROM items WHERE id = 1", b, sizeof(b)) &&
              strcmp(b, "ours_val") == 0, "ON CONFLICT OURS kept main's value");
    }
    CHECK(query_i64(db, "SELECT COUNT(*) FROM items WHERE id = 30") == 1,
          "ON CONFLICT OURS applied non-conflicting row 30");

    /* Now create a conflict branch c3 and merge ON CONFLICT THEIRS */
    EXEC_OK(db, "CREATE BRANCH c3");
    EXEC_OK(db, "UPDATE items SET body = 'main_before_theirs' WHERE id = 1");
    EXEC_OK(db, "USE BRANCH c3");
    EXEC_OK(db, "UPDATE items SET body = 'theirs_wins_token' WHERE id = 1");
    EXEC_OK(db, "USE BRANCH main");
    EXEC_OK(db, "MERGE BRANCH c3 ON CONFLICT THEIRS");
    CHECK(query_i64(db, "SELECT id FROM items WHERE fts_match('idx_body', 'theirs_wins_token')") == 1,
          "ON CONFLICT THEIRS overwrote row 1 and updated FTS index!");
    CHECK(query_i64(db, "SELECT COUNT(*) FROM items WHERE fts_match('idx_body', 'main_before_theirs')") == 0,
          "old FTS token removed on THEIRS overwrite");

    /* 3d. Cross-branch UNIQUE violation on different rowids -> atomic rollback! */
    EXEC_OK(db, "CREATE BRANCH u_br");
    EXEC_OK(db, "INSERT INTO items VALUES (100, 'dup@ex.com', 'main_dup', vec_f32('[1,0,0,0]'))");
    EXEC_OK(db, "USE BRANCH u_br");
    EXEC_OK(db, "INSERT INTO items VALUES (101, 'dup@ex.com', 'branch_dup', vec_f32('[0,1,0,0]'))");
    EXEC_OK(db, "INSERT INTO items VALUES (102, 'ok102@ex.com', 'clean_102', vec_f32('[0,0,1,0]'))");
    EXEC_OK(db, "USE BRANCH main");
    {
        int rc = sqlite3_exec(db, "MERGE BRANCH u_br", NULL, NULL, NULL);
        CHECK(rc == SQLITE_CONSTRAINT_UNIQUE || rc == SQLITE_CONSTRAINT,
              "cross-branch UNIQUE violation rejected");
        CHECK(query_i64(db, "SELECT COUNT(*) FROM items WHERE id = 102") == 0,
              "UNIQUE violation rolled back entire merge transaction!");
    }

    check_integrity(db, "test_3_final");
    sqlite3_close(db);
    g_pass++;
    printf("  PASS Test 3\n");
}

/* =========================================================================
 * Test 4: 4-Agent Parallel Swarm Merge on POSIX Disk + Durable Cold Reopen
 * ========================================================================= */
static void test_4_posix_disk_swarm_and_persistence(void) {
    printf("[Test 4] 4-agent swarm branching & 3-way merge on POSIX disk + cold reopen...\n");
    char path[128];
    snprintf(path, sizeof(path), "/tmp/test_code_branch_%d.db", (int)getpid());
    char shm[140];
    snprintf(shm, sizeof(shm), "%s-shm", path);
    unlink(path);
    unlink(shm);

    sqlite3 *db = NULL;
    CHECK(sqlite3_open(path, &db) == SQLITE_OK, "open posix db");

    EXEC_OK(db, "CREATE TABLE files (id INTEGER PRIMARY KEY, path TEXT, src TEXT, emb BLOB)");
    EXEC_OK(db, "CREATE INDEX idx_src ON files USING fts(path, src) WITH (tokenizer='code')");
    EXEC_OK(db, "CREATE INDEX idx_vec ON files USING vec_flat(emb) WITH (dims=4, metric='cosine')");
    EXEC_OK(db, "INSERT INTO files VALUES (1, 'main.c', 'int main(void) { return 0; }', vec_f32('[1,0,0,0]'))");

    /* Fork 4 agent branches on POSIX disk */
    const char *agents[4] = {"agent-1", "agent-2", "agent-3", "agent-4"};
    for (int a = 0; a < 4; a++) {
        char sql[128];
        snprintf(sql, sizeof(sql), "CREATE BRANCH '%s'", agents[a]);
        EXEC_OK(db, sql);
    }

    /* Each agent edits disjoint rows on its own scratch branch (main stays clean on disk!) */
    for (int a = 0; a < 4; a++) {
        char sql[256];
        snprintf(sql, sizeof(sql), "USE BRANCH '%s'", agents[a]);
        EXEC_OK(db, sql);
        snprintf(sql, sizeof(sql),
                 "INSERT INTO files VALUES (%d, 'src/agent_%d.rs', 'pub fn handleAgent%dTask_v1() {}', "
                 "vec_f32('[%.1f, %.1f, %.1f, %.1f]'))",
                 10 + a, a + 1, a + 1,
                 a == 0 ? 1.0 : 0.0, a == 1 ? 1.0 : 0.0, a == 2 ? 1.0 : 0.0, a == 3 ? 1.0 : 0.0);
        EXEC_OK(db, sql);
    }

    EXEC_OK(db, "USE BRANCH main");
    CHECK(query_i64(db, "SELECT COUNT(*) FROM files") == 1, "main untouched while 4 agents worked");

    /* Main also gets a concurrent commit! */
    EXEC_OK(db, "INSERT INTO files VALUES (2, 'README.md', 'architectureOverview', vec_f32('[0.5,0.5,0.5,0.5]'))");

    /* Sequentially 3-way merge all 4 agents into main (durably persisted to POSIX disk!) */
    for (int a = 0; a < 4; a++) {
        char sql[128];
        snprintf(sql, sizeof(sql), "MERGE BRANCH '%s' INTO main", agents[a]);
        EXEC_OK(db, sql);
    }
    CHECK(query_i64(db, "SELECT COUNT(*) FROM files") == 6, "6 rows after merging all 4 agents");
    check_integrity(db, "test_4_before_reopen");
    sqlite3_close(db);

    /* Cold reopen from POSIX disk and verify ALL merged rows + code FTS + vec_flat survived! */
    sqlite3 *db2 = NULL;
    CHECK(sqlite3_open(path, &db2) == SQLITE_OK, "reopen posix db");
    CHECK(query_i64(db2, "SELECT COUNT(*) FROM files") == 6, "6 rows persisted on disk");
    CHECK(query_i64(db2, "SELECT id FROM files WHERE fts_match('idx_src', 'agent3')") == 12,
          "agent-3 camelCase symbol searchable after cold reopen");
    CHECK(query_i64(db2, "SELECT id FROM files WHERE fts_match('idx_src', 'handleAgent4Task_v1')") == 13,
          "agent-4 exact ident searchable after cold reopen");
    CHECK(query_i64(db2, "SELECT id FROM files WHERE vec_match('idx_vec', vec_f32('[0,0,0,1]'), 1)") == 13,
          "agent-4 vector searchable after cold reopen");
    check_integrity(db2, "test_4_after_reopen");
    sqlite3_close(db2);

    unlink(path);
    unlink(shm);
    g_pass++;
    printf("  PASS Test 4\n");
}

/* =========================================================================
 * Test 5: Object Storage (mem://) SQL Branching, 3-Way Merge & TTL Expiry
 * ========================================================================= */
static void test_5_object_storage_sql_branching_and_ttl(void) {
    printf("[Test 5] Object-storage (mem://) SQL branching, 3-way merge & TTL expiry sweep...\n");
    char uri[128];
    snprintf(uri, sizeof(uri), "mem://sql_br_ttl_%d", (int)getpid());

    sqlite3 *db = NULL;
    CHECK(sqlite3_open(uri, &db) == SQLITE_OK, "open mem:// object db");

    EXEC_OK(db, "CREATE TABLE kv (k INTEGER PRIMARY KEY, v TEXT)");
    EXEC_OK(db, "INSERT INTO kv VALUES (1, 'root_v1'), (2, 'root_v2')");
    EXEC_OK(db, "CREATE SNAPSHOT s0");
    EXEC_OK(db, "CREATE BRANCH worker");
    EXEC_OK(db, "CREATE BRANCH scratch EXPIRES IN 1 SECOND");

    CHECK(query_i64(db, "SELECT COUNT(*) FROM db_branches()") == 3, "3 branches on mem://");
    CHECK(query_i64(db, "SELECT expires_at_ms FROM db_branches() WHERE name = 'scratch'") > 0,
          "scratch has expires_at_ms > 0");

    /* Diverge main and worker */
    EXEC_OK(db, "INSERT INTO kv VALUES (10, 'main_10')");
    EXEC_OK(db, "USE BRANCH worker");
    EXEC_OK(db, "INSERT INTO kv VALUES (20, 'worker_20')");
    EXEC_OK(db, "USE BRANCH main");

    /* AS OF BRANCH & AS OF SNAPSHOT on object storage */
    CHECK(query_i64(db, "SELECT COUNT(*) FROM kv AS OF SNAPSHOT s0") == 2, "mem:// AS OF SNAPSHOT");
    CHECK(query_i64(db, "SELECT COUNT(*) FROM kv AS OF BRANCH worker") == 3, "mem:// AS OF BRANCH");

    /* 3-way merge on object storage (uses persisted meta/snaps/<base-uid>!) */
    {
        char st_buf[64] = {0};
        CHECK(query_text(db, "MERGE BRANCH worker", st_buf, sizeof(st_buf)) &&
              strcmp(st_buf, "merged") == 0, "mem:// 3-way merge succeeded");
    }
    CHECK(query_i64(db, "SELECT COUNT(*) FROM kv") == 4, "4 rows after mem:// 3-way merge");

    /* Wait > 1s and run PRAGMA branch_sweep(0) -> expired 'scratch' branch auto-reaped! */
    usleep(1150000);
    EXEC_OK(db, "PRAGMA branch_sweep(0)");
    CHECK(query_i64(db, "SELECT COUNT(*) FROM db_branches() WHERE name = 'scratch'") == 0,
          "expired scratch branch auto-reaped by sweep!");
    CHECK(query_i64(db, "SELECT COUNT(*) FROM db_branches() WHERE name = 'worker'") == 1,
          "non-expiring worker branch preserved");

    /* Cold reopen on second handle to verify durable v2 registry & merged data */
    sqlite3 *db2 = NULL;
    CHECK(sqlite3_open(uri, &db2) == SQLITE_OK, "cold reopen mem://");
    CHECK(query_i64(db2, "SELECT COUNT(*) FROM kv") == 4, "merged 4 rows persisted in mem://");
    CHECK(query_i64(db2, "SELECT COUNT(*) FROM db_branches()") == 2, "main + worker persisted in v2 registry");
    CHECK(query_i64(db2, "SELECT COUNT(*) FROM db_snapshots()") == 1, "snapshot s0 persisted");
    check_integrity(db2, "test_5_reopen");

    sqlite3_close(db2);
    sqlite3_close(db);
    g_pass++;
    printf("  PASS Test 5\n");
}

static void expect_error(sqlite3 *db, const char *sql, const char *text) {
    char *err = NULL;
    int rc = sqlite3_exec(db, sql, NULL, NULL, &err);
    CHECK(rc != SQLITE_OK && err && strstr(err, text), sql);
    sqlite3_free(err);
}

static void test_6_quoted_names_and_errors(void) {
    printf("[Test 6] Merge drops of names with quotes; branch error messages...\n");
    sqlite3 *db = NULL;
    CHECK(sqlite3_open(":memory:", &db) == SQLITE_OK, "open memory");
    EXEC_OK(db, "CREATE TABLE \"a\"\"b\"(x); CREATE TABLE keep(x);"
                "CREATE INDEX \"i\"\"x\" ON keep(x); CREATE VIEW \"v\"\"w\" AS SELECT 1;"
                "CREATE BRANCH q; USE BRANCH q;"
                "DROP TABLE \"a\"\"b\"; DROP INDEX \"i\"\"x\"; DROP VIEW \"v\"\"w\";"
                "USE BRANCH main; INSERT INTO keep VALUES(1)");
    char st_buf[64] = {0};
    CHECK(query_text(db, "MERGE BRANCH q", st_buf, sizeof(st_buf)) &&
          strcmp(st_buf, "merged") == 0, "merge drops quoted names");
    CHECK(query_i64(db, "SELECT count(*) FROM sqlite_master") == 1, "only keep remains");

    expect_error(db, "CREATE BRANCH main", "invalid branch or snapshot name");
    expect_error(db, "CREATE BRANCH q", "already exists");
    expect_error(db, "DROP BRANCH missing", "not found");
    EXEC_OK(db, "USE BRANCH q");
    expect_error(db, "DROP BRANCH q", "currently active");
    sqlite3_close(db);
    g_pass++;
    printf("  PASS Test 6\n");
}

int main(void) {
    printf("=== Code-Aware FTS + SQL-Native Branching / AS OF / 3-Way Merge Suite ===\n");
    test_1_code_fts_and_hybrid();
    test_2_sql_branching_asof_and_diff_memory();
    test_3_three_way_merge_comprehensive();
    test_4_posix_disk_swarm_and_persistence();
    test_5_object_storage_sql_branching_and_ttl();
    test_6_quoted_names_and_errors();
    printf("\nSummary: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
