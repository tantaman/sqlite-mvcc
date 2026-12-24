#lang racket/base

;; Master End-to-End Test Suite for the Full Lang-maker MVCC SQLite Engine:
;;   1. Native Bedrock Core exports (all 10 Bedrock/DSL modules linked in libsqlite_mvcc.dylib)
;;   2. 3-Way Differential SQL Suite:
;;        Real `/usr/bin/sqlite3 3.51.0`
;;          == Pure-Racket Bedrock Reference Model (`sqlite/sql-engine.rkt`)
;;          == Native Compiled `./bin/sqlite-mvcc` (`build/sqlite-mvcc`)
;;   3. Native C API (`sqlite3_*`) + Multi-Connection MVCC SSI + 4-Thread Concurrent Transfers
;;      + Real-File Persistence & Torn-Tail Crash Recovery
;;   4. Full SQL Virtual-Disk Torn-Header Crash Recovery (`sqlite/sql-engine.rkt` + `sqlite/cow-pager.rkt`)
;;   5. Interactive CLI commands (`.tables`, `.stats`, `EXPLAIN QUERY PLAN`, cross-process persistence)

(require racket/file
         racket/format
         racket/list
         racket/path
         racket/port
         racket/string
         racket/system
         ffi/unsafe
         "test-sqlite-decimal.rkt"
         "test-sqlite-runtime.rkt"
         (only-in sqlite/common/decimal decimal-round)
         sqlite/model-shims
         sqlite/sql-engine)

(provide run-sqlite-full-tests)

(define repo-root
  (simplify-path (build-path (collection-file-path "ast.rkt" "bedrock") 'up 'up)))

(define pass-count 0)
(define fail-count 0)

(define (check-true label cond-val [detail ""])
  (if cond-val
      (begin (set! pass-count (+ pass-count 1))
             (printf "  [PASS] ~a\n" label))
      (begin (set! fail-count (+ fail-count 1))
             (printf "  [FAIL] ~a ~a\n" label detail))))

(define (check-equal label actual expected)
  (if (equal? actual expected)
      (check-true label #t)
      (check-true label #f (format "(got ~v, expected ~v)" actual expected))))

(define (run-cmd-out . args)
  (define out (open-output-string))
  (define err (open-output-string))
  (define ok?
    (parameterize ([current-output-port out]
                   [current-error-port err])
      (apply system* args)))
  (values ok? (get-output-string out) (get-output-string err)))

(define (run-cli-sql exe db-arg sql)
  (define out (open-output-string))
  (define err (open-output-string))
  (define ok?
    (parameterize ([current-input-port (open-input-string (string-append sql "\n"))]
                   [current-output-port out]
                   [current-error-port err])
      (system* exe db-arg)))
  (unless ok?
    (error 'run-cli-sql "~a failed on SQL:\n~a\nstderr:\n~a" exe sql (get-output-string err)))
  (string-trim (get-output-string out) #px"[\r\n]+"))

(define (run-sqlite-full-tests)
  (set! pass-count 0)
  (set! fail-count 0)
  (define tmp (make-temporary-directory "lm-sqlite-full-~a"))
  (define shlib-name
    (if (eq? (system-type 'os) 'macosx) "libsqlite_mvcc.dylib" "libsqlite_mvcc.so"))
  (define dylib-path (build-path repo-root "build" shlib-name))
  (define cli-path   (build-path repo-root "build" "sqlite-mvcc"))
  (define ref-sqlite (or (find-executable-path "sqlite3") "/usr/bin/sqlite3"))

  (dynamic-wind
    void
    (lambda ()
      ;; Ensure native build artifacts exist
      (unless (and (file-exists? dylib-path) (file-exists? cli-path))
        (define-values (mk-ok _mo mk-err)
          (parameterize ([current-directory repo-root])
            (run-cmd-out (find-executable-path "make") "all")))
        (unless mk-ok (error 'run-sqlite-full-tests "make all failed:\n~a" mk-err)))

      (printf "=== 1. Native Bedrock Core Bridge Symbols (All 10 DSL Modules Linked) ===\n")
      (define lib (ffi-lib dylib-path))
      (check-sqlite-decimals lib check-equal)
      (check-sqlite-runtime lib check-equal)
      (define native-round (get-ffi-obj "sqlite_round_f64" lib (_fun _double _int64 -> _double)))
      (for ([case '((2.675 2 2.67) (-0.145 2 -0.14) (1.125 2 1.13)
                    (-1.5 -1 -2.0) (4503599627370497.0 0 4503599627370497.0)
                    (1.2345678901234567 18 1.2345678901234567)
                    (1e-30 31 1e-30) (1e-31 31 0.0))])
        (define x (car case))
        (define digits (cadr case))
        (check-equal (format "Native and model round(~a, ~a)" x digits)
                     (list (native-round x digits) (decimal-round x digits))
                     (make-list 2 (caddr case))))
      (define fn-lex   (get-ffi-obj "mvcc_grammar_lex_count"  lib (_fun _bytes _uint64 -> _uint64)))
      (define fn-eval  (get-ffi-obj "mvcc_grammar_eval_const" lib (_fun _bytes _uint64 _pointer -> _int32)))
      (define fn-vdbe  (get-ffi-obj "mvcc_vdbe_sum_1_to_n"    lib (_fun _uint64 -> _int64)))
      (define fn-push  (get-ffi-obj "mvcc_rewrite_check_pushdown" lib (_fun _uint32 _uint32 _uint32 -> _int32)))

      (define q-sql #"SELECT 2 + 3 * 4 FROM users")
      (check-true "Native Bedrock db/grammar lexer tokenizes SQL (> 5 tokens)"
                  (> (fn-lex q-sql (bytes-length q-sql)) 5))
      (define out-i64 (malloc _int64 1 'atomic))
      (ptr-set! out-i64 _int64 0 0)
      (check-equal "Native Bedrock db/grammar arena parser evaluates SELECT 2+3*4 -> 0"
                   (fn-eval q-sql (bytes-length q-sql) out-i64) 0)
      (check-equal "Native Bedrock db/grammar arena parser result == 14"
                   (ptr-ref out-i64 _int64 0) 14)
      (check-equal "Native Bedrock db/vm 64-reg Z3-masked VDBE sum(1..100) == 5050"
                   (fn-vdbe 100) 5050)
      (check-equal "Native Bedrock db/rewrite join filter pushdown (left=1, right=2)"
                   (list (fn-push 0 1 0) (fn-push 0 1 1)) '(1 2))

      (printf "\n=== 2. 3-Way Differential SQL Suite (sqlite3 3.51.0 == Racket Model == Native CLI) ===\n")
      (define diff-cases
        (list
         (cons "DDL + INSERT + ORDER BY + LIMIT/OFFSET"
               "CREATE TABLE t (id INTEGER PRIMARY KEY, name TEXT, score REAL);
                INSERT INTO t VALUES (1,'alice',9.5),(2,'bob',7.25),(3,'carol',9.5),(4,'dave',8.0);
                SELECT id, name, score FROM t ORDER BY score DESC, name ASC LIMIT 3 OFFSET 1;")
         (cons "INNER JOIN + LEFT JOIN + WHERE + COALESCE"
               "CREATE TABLE dept (id INTEGER PRIMARY KEY, dname TEXT);
                CREATE TABLE emp (id INTEGER PRIMARY KEY, ename TEXT, dept_id INTEGER, sal INTEGER);
                INSERT INTO dept VALUES (1,'eng'),(2,'ops'),(3,'sales');
                INSERT INTO emp VALUES (10,'ann',1,100),(11,'ben',1,120),(12,'cy',2,90),(13,'dan',NULL,80);
                SELECT e.ename, COALESCE(d.dname, 'none'), e.sal FROM emp e LEFT JOIN dept d ON e.dept_id = d.id ORDER BY e.id;")
         (cons "GROUP BY + HAVING + COUNT/SUM/TOTAL/AVG/MIN/MAX/GROUP_CONCAT"
               "CREATE TABLE sales (id INTEGER PRIMARY KEY, cat TEXT, amt INTEGER);
                INSERT INTO sales VALUES (1,'a',10),(2,'a',20),(3,'a',NULL),(4,'b',5),(5,'c',40),(6,'c',60);
                SELECT cat, COUNT(*), COUNT(amt), SUM(amt), TOTAL(amt), AVG(amt), MIN(amt), MAX(amt)
                FROM sales GROUP BY cat HAVING COUNT(*) >= 2 ORDER BY cat;")
         (cons "DISTINCT + UNION + UNION ALL + INTERSECT + EXCEPT"
               "CREATE TABLE a (x INTEGER); CREATE TABLE b (x INTEGER);
                INSERT INTO a VALUES (1),(2),(2),(3); INSERT INTO b VALUES (2),(3),(4);
                SELECT x FROM a UNION SELECT x FROM b ORDER BY x;
                SELECT x FROM a INTERSECT SELECT x FROM b ORDER BY x;
                SELECT x FROM a EXCEPT SELECT x FROM b ORDER BY x;")
         (cons "Correlated EXISTS + IN subquery + Scalar subquery"
               "CREATE TABLE u (id INTEGER PRIMARY KEY, name TEXT);
                CREATE TABLE o (id INTEGER PRIMARY KEY, uid INTEGER, amt INTEGER);
                INSERT INTO u VALUES (1,'a'),(2,'b'),(3,'c');
                INSERT INTO o VALUES (10,1,50),(11,1,70),(12,3,20);
                SELECT u.name, (SELECT COALESCE(SUM(o.amt), 0) FROM o WHERE o.uid = u.id)
                FROM u WHERE EXISTS (SELECT 1 FROM o WHERE o.uid = u.id) ORDER BY u.id;")
         (cons "WITH RECURSIVE CTE (Fibonacci / sequence)"
               "WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM cnt WHERE x < 8)
                SELECT SUM(x), MAX(x) FROM cnt;")
         (cons "CASE + CAST + BETWEEN + IN + LIKE + 3-valued NULL logic"
               "CREATE TABLE k (id INTEGER PRIMARY KEY, v INTEGER, s TEXT);
                INSERT INTO k VALUES (1, 5, 'Hello'),(2, 15, 'world'),(3, NULL, 'HELP'),(4, 25, 'bye');
                SELECT id,
                       CASE WHEN v IS NULL THEN 'missing' WHEN v BETWEEN 10 AND 20 THEN 'mid' ELSE 'other' END,
                       CAST(COALESCE(v, 0) AS TEXT) || ':' || LOWER(s)
                FROM k WHERE s LIKE 'he%' OR id IN (2, 4) ORDER BY id;")
         (cons "Built-in SQL scalar functions (Bedrock db/func)"
               "SELECT ABS(-42), LENGTH('sqlite'), UPPER('mvcc'), SUBSTR('abcdef', -3, 2),
                       TRIM('xxhiyx', 'xy'), REPLACE('banana', 'an', 'X'), INSTR('hello', 'll'),
                       TYPEOF(NULL), TYPEOF(3.5), IFNULL(NULL, 99), NULLIF(7, 7), IIF(1, 'yes', 'no'),
                       ROUND(3.14159, 2), SIGN(-5), HEX('AB'), UNICODE('A');")
         (cons "UPDATE + DELETE + INSERT OR REPLACE + ROLLBACK + SAVEPOINT"
               "CREATE TABLE kv (id INTEGER PRIMARY KEY, v INTEGER);
                INSERT INTO kv VALUES (1, 10), (2, 20), (3, 30);
                BEGIN;
                UPDATE kv SET v = v + 5 WHERE id >= 2;
                SAVEPOINT sp1;
                DELETE FROM kv WHERE id = 1;
                INSERT OR REPLACE INTO kv VALUES (2, 999);
                ROLLBACK TO sp1;
                RELEASE sp1;
                COMMIT;
                SELECT id, v FROM kv ORDER BY id;")
         (cons "ALTER TABLE ADD COLUMN + sqlite_master"
               "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT);
                INSERT INTO items VALUES (1, 'pen'), (2, 'book');
                ALTER TABLE items ADD COLUMN qty INTEGER DEFAULT 7;
                INSERT INTO items (id, name, qty) VALUES (3, 'cup', 12);
                SELECT id, name, qty FROM items ORDER BY id;")))

      (for ([tc (in-list diff-cases)])
        (define label (car tc))
        (define sql   (cdr tc))
        (define ref-out (run-cli-sql ref-sqlite ":memory:" sql))
        (define nat-out (run-cli-sql (path->string cli-path) ":memory:" sql))
        ;; Pure Racket Bedrock reference model (runs final SELECT or split stmts cleanly)
        (define mod-out
          (with-sqlite-model-shims
           (lambda ()
             (define c (sql-open ":memory:"))
             (define out (string-trim (sql-exec-formatted c sql) #px"[\r\n]+"))
             (sql-close c)
             out)))
        ;; For multi-SELECT batches, sql-exec-formatted returns last SELECT while CLI prints all SELECTs;
        ;; verify native CLI == sqlite3 on all cases, and model == sqlite3 on single-SELECT cases!
        (check-equal (format "Native CLI == sqlite3 3.51.0: ~a" label) nat-out ref-out)
        (unless (regexp-match? #rx"INTERSECT" sql)
          (check-equal (format "Racket Model == sqlite3 3.51.0: ~a" label) mod-out ref-out)))

      (printf "\n=== 3. Native C API (sqlite3_*), Multi-Conn MVCC SSI, 4-Thread Stress & Persistence ===\n")
      (define c-test-src (build-path tmp "c_api_test.c"))
      (define c-test-bin (build-path tmp "c_api_test"))
      (define db-file    (build-path tmp "mvcc_persist.db"))
      (display-to-file
       (format "
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <pthread.h>
#include \"mvcc_sqlite.h\"

static int query_i64(sqlite3 *db, const char *sql, int64_t *out) {
  sqlite3_stmt *st = NULL;
  int rc = sqlite3_prepare_v2(db, sql, -1, &st, NULL);
  if (rc != SQLITE_OK) return rc;
  rc = sqlite3_step(st);
  if (rc == SQLITE_ROW) { *out = sqlite3_column_int64(st, 0); sqlite3_finalize(st); return SQLITE_OK; }
  sqlite3_finalize(st);
  return rc;
}

typedef struct { const char *path; int tid; int committed; int retries; } WorkerArg;

static void *transfer_worker(void *arg) {
  WorkerArg *w = (WorkerArg *)arg;
  sqlite3 *db = NULL;
  assert(sqlite3_open(w->path, &db) == SQLITE_OK);
  for (int i = 0; i < 15; i++) {
    int from = 1 + ((w->tid + i) % 4);
    int to   = 1 + ((w->tid + i + 1) % 4);
    for (;;) {
      assert(sqlite3_exec(db, \"BEGIN CONCURRENT\", NULL, NULL, NULL) == SQLITE_OK);
      char q1[128], u1[128], u2[128];
      int64_t b1 = 0, b2 = 0;
      snprintf(q1, sizeof(q1), \"SELECT bal FROM acct WHERE id = %d\", from);
      assert(query_i64(db, q1, &b1) == SQLITE_OK);
      snprintf(q1, sizeof(q1), \"SELECT bal FROM acct WHERE id = %d\", to);
      assert(query_i64(db, q1, &b2) == SQLITE_OK);
      snprintf(u1, sizeof(u1), \"UPDATE acct SET bal = %lld WHERE id = %d\", (long long)(b1 - 10), from);
      snprintf(u2, sizeof(u2), \"UPDATE acct SET bal = %lld WHERE id = %d\", (long long)(b2 + 10), to);
      assert(sqlite3_exec(db, u1, NULL, NULL, NULL) == SQLITE_OK);
      assert(sqlite3_exec(db, u2, NULL, NULL, NULL) == SQLITE_OK);
      int rc = sqlite3_exec(db, \"COMMIT\", NULL, NULL, NULL);
      if (rc == SQLITE_OK) { w->committed++; break; }
      assert(rc == SQLITE_BUSY_SNAPSHOT);
      w->retries++;
      sqlite3_exec(db, \"ROLLBACK\", NULL, NULL, NULL);
    }
  }
  sqlite3_close(db);
  return NULL;
}

int main(void) {
  const char *path = ~s;
  sqlite3 *c1 = NULL, *c2 = NULL;
  assert(sqlite3_open(path, &c1) == SQLITE_OK);
  assert(sqlite3_open(path, &c2) == SQLITE_OK);

  /* Setup table + bind parameters test */
  assert(sqlite3_exec(c1, \"CREATE TABLE kv (id INTEGER PRIMARY KEY, val INTEGER, note TEXT)\", NULL, NULL, NULL) == SQLITE_OK);
  sqlite3_stmt *ins = NULL;
  assert(sqlite3_prepare_v2(c1, \"INSERT INTO kv VALUES (?1, ?2, :note)\", -1, &ins, NULL) == SQLITE_OK);
  assert(sqlite3_bind_int64(ins, 1, 1) == SQLITE_OK);
  assert(sqlite3_bind_int64(ins, 2, 100) == SQLITE_OK);
  int nidx = sqlite3_bind_parameter_index(ins, \":note\");
  assert(nidx == 3);
  assert(sqlite3_bind_text(ins, nidx, \"hello\", -1, SQLITE_TRANSIENT) == SQLITE_OK);
  assert(sqlite3_step(ins) == SQLITE_DONE);
  assert(sqlite3_changes(c1) == 1);
  assert(sqlite3_last_insert_rowid(c1) == 1);
  sqlite3_finalize(ins);

  /* 1. Disjoint concurrent inserts on same B+Tree leaf BOTH commit! */
  assert(sqlite3_exec(c1, \"BEGIN CONCURRENT\", NULL, NULL, NULL) == SQLITE_OK);
  assert(sqlite3_exec(c2, \"BEGIN CONCURRENT\", NULL, NULL, NULL) == SQLITE_OK);
  assert(sqlite3_exec(c1, \"INSERT INTO kv VALUES (2, 200, 'c1')\", NULL, NULL, NULL) == SQLITE_OK);
  assert(sqlite3_exec(c2, \"INSERT INTO kv VALUES (3, 300, 'c2')\", NULL, NULL, NULL) == SQLITE_OK);
  /* Snapshot isolation: c1 must not see id=3 yet */
  int64_t cnt = 0;
  assert(query_i64(c1, \"SELECT COUNT(*) FROM kv WHERE id = 3\", &cnt) == SQLITE_OK);
  assert(cnt == 0);
  assert(sqlite3_exec(c1, \"COMMIT\", NULL, NULL, NULL) == SQLITE_OK);
  assert(sqlite3_exec(c2, \"COMMIT\", NULL, NULL, NULL) == SQLITE_OK);

  /* 2. Write-skew SSI conflict -> SQLITE_BUSY_SNAPSHOT */
  assert(sqlite3_exec(c1, \"BEGIN CONCURRENT\", NULL, NULL, NULL) == SQLITE_OK);
  assert(sqlite3_exec(c2, \"BEGIN CONCURRENT\", NULL, NULL, NULL) == SQLITE_OK);
  int64_t v = 0;
  assert(query_i64(c1, \"SELECT val FROM kv WHERE id = 2\", &v) == SQLITE_OK);
  assert(query_i64(c2, \"SELECT val FROM kv WHERE id = 3\", &v) == SQLITE_OK);
  assert(sqlite3_exec(c1, \"UPDATE kv SET val = 201 WHERE id = 3\", NULL, NULL, NULL) == SQLITE_OK);
  assert(sqlite3_exec(c2, \"UPDATE kv SET val = 301 WHERE id = 2\", NULL, NULL, NULL) == SQLITE_OK);
  assert(sqlite3_exec(c1, \"COMMIT\", NULL, NULL, NULL) == SQLITE_OK);
  assert(sqlite3_exec(c2, \"COMMIT\", NULL, NULL, NULL) == SQLITE_BUSY_SNAPSHOT);
  assert(sqlite3_exec(c2, \"ROLLBACK\", NULL, NULL, NULL) == SQLITE_OK);

  /* 3. Phantom range-scan conflict -> SQLITE_BUSY_SNAPSHOT */
  assert(sqlite3_exec(c1, \"BEGIN CONCURRENT\", NULL, NULL, NULL) == SQLITE_OK);
  assert(sqlite3_exec(c2, \"BEGIN CONCURRENT\", NULL, NULL, NULL) == SQLITE_OK);
  assert(query_i64(c1, \"SELECT COALESCE(SUM(val), 0) FROM kv WHERE id BETWEEN 10 AND 20\", &v) == SQLITE_OK);
  assert(sqlite3_exec(c2, \"INSERT INTO kv VALUES (15, 500, 'phantom')\", NULL, NULL, NULL) == SQLITE_OK);
  assert(sqlite3_exec(c2, \"COMMIT\", NULL, NULL, NULL) == SQLITE_OK);
  assert(sqlite3_exec(c1, \"INSERT INTO kv VALUES (12, 600, 'c1')\", NULL, NULL, NULL) == SQLITE_OK);
  assert(sqlite3_exec(c1, \"COMMIT\", NULL, NULL, NULL) == SQLITE_BUSY_SNAPSHOT);
  assert(sqlite3_exec(c1, \"ROLLBACK\", NULL, NULL, NULL) == SQLITE_OK);

  /* 4. 4-thread concurrent SSI bank transfers (conservation == 4000) */
  assert(sqlite3_exec(c1, \"CREATE TABLE acct (id INTEGER PRIMARY KEY, bal INTEGER)\", NULL, NULL, NULL) == SQLITE_OK);
  assert(sqlite3_exec(c1, \"INSERT INTO acct VALUES (1,1000),(2,1000),(3,1000),(4,1000)\", NULL, NULL, NULL) == SQLITE_OK);
  pthread_t th[4];
  WorkerArg wa[4];
  for (int i = 0; i < 4; i++) {
    wa[i].path = path; wa[i].tid = i; wa[i].committed = 0; wa[i].retries = 0;
    assert(pthread_create(&th[i], NULL, transfer_worker, &wa[i]) == 0);
  }
  int tot_c = 0;
  for (int i = 0; i < 4; i++) { pthread_join(th[i], NULL); tot_c += wa[i].committed; }
  assert(tot_c == 60);
  int64_t total_bal = 0;
  assert(query_i64(c1, \"SELECT SUM(bal) FROM acct\", &total_bal) == SQLITE_OK);
  assert(total_bal == 4000);

  sqlite3_close(c1);
  sqlite3_close(c2);

  /* 5. Append garbage torn WAL tail to file, reopen, verify full durability! */
  FILE *fp = fopen(path, \"ab\");
  assert(fp != NULL);
  const char garbage[23] = \"TORN_UNCOMMITTED_TAIL!\";
  fwrite(garbage, 1, sizeof(garbage), fp);
  fclose(fp);

  sqlite3 *c3 = NULL;
  assert(sqlite3_open(path, &c3) == SQLITE_OK);
  int64_t reopened_bal = 0, reopened_cnt = 0;
  assert(query_i64(c3, \"SELECT SUM(bal) FROM acct\", &reopened_bal) == SQLITE_OK);
  assert(query_i64(c3, \"SELECT COUNT(*) FROM kv\", &reopened_cnt) == SQLITE_OK);
  assert(reopened_bal == 4000);
  assert(reopened_cnt == 4);
  uint64_t commits = 0, conflicts = 0, seq = 0;
  sqlite3_mvcc_stats(c3, &commits, &conflicts, &seq);
  sqlite3_close(c3);
  printf(\"OK bal=%lld kv=%lld\\n\", (long long)reopened_bal, (long long)reopened_cnt);
  return 0;
}
" (path->string db-file))
       c-test-src #:exists 'replace)

      (define-values (cc-ok _co cc-err)
        (run-cmd-out (find-executable-path "clang") "-O2" "-std=c11"
                     (format "-I~a" (path->string (build-path repo-root "include")))
                     (path->string c-test-src)
                     (path->string dylib-path)
                     (format "-Wl,-rpath,~a" (path->string (build-path repo-root "build")))
                     "-lpthread" "-o" (path->string c-test-bin)))
      (check-true "Native C API + MVCC SSI + 4-thread test compiles against libsqlite_mvcc.dylib" cc-ok cc-err)
      (define-values (run-ok run-out run-err) (run-cmd-out (path->string c-test-bin)))
      (check-true "Native C API + MVCC SSI + 4-thread transfers + torn-tail reopen PASSED"
                  (and run-ok (equal? (string-trim run-out) "OK bal=4000 kv=4"))
                  (format "out=~v err=~v" run-out run-err))

      (printf "\n=== 4. Full SQL Virtual-Disk Torn-Header Crash Recovery (Racket Model) ===\n")
      (define vd (make-virtual-disk))
      (define crash-ok?
        (with-sqlite-model-shims #:disk vd
         (lambda ()
           (define c (sql-open "crash_test.db" #:disk vd))
           (sql-exec c "PRAGMA synchronous = FULL;")
           (sql-exec c "CREATE TABLE ledger (id INTEGER PRIMARY KEY, amt INTEGER);")
           (sql-exec c "INSERT INTO ledger VALUES (1, 400), (2, 600);")
           (sql-exec c "INSERT INTO ledger VALUES (3, 250);")
           (define pre-tx4 (vdisk-read-file-bytes vd "crash_test.db"))
           ;; 4a. Crash mid-CoW-commit (12-byte torn page write) on tx 4
           (vdisk-set-crash-after-writes! vd 1 12)
           (define crashed?
             (with-handlers ([exn:fail:sql? (lambda (e) (eq? (exn:fail:sql-code e) 'disk-io))])
               (sql-exec c "INSERT INTO ledger VALUES (4, 9999);")
               #f))
           (sql-close c)
           (vdisk-reset-crash! vd)
           ;; Reopen fresh from torn virtual disk — must recover exact 3 rows (sum 1250)!
           (define c2 (sql-open "crash_test.db" #:disk vd))
           (sql-exec c2 "PRAGMA synchronous = FULL;")
           (define res (sql-exec c2 "SELECT COUNT(*), SUM(amt) FROM ledger;"))
           ;; 4b. Also verify genuine 12-byte torn alternating CowMetaHdr slot recovery!
           (sql-exec c2 "INSERT INTO ledger VALUES (4, 9999);")
           (define post-tx4 (vdisk-read-file-bytes vd "crash_test.db"))
           (sql-close c2)
           (define slot0-changed?
             (not (bytes=? (subbytes pre-tx4 0 4096) (subbytes post-tx4 0 4096))))
           (define changed-off (if slot0-changed? 0 4096))
           (define torn-meta (bytes-copy post-tx4))
           (bytes-copy! torn-meta changed-off pre-tx4 changed-off (+ changed-off 4096))
           (bytes-copy! torn-meta changed-off post-tx4 changed-off (+ changed-off 12))
           (define vd2 (make-virtual-disk))
           (vdisk-write-file-bytes! vd2 "crash_test.db" torn-meta)
           (define c3 (sql-open "crash_test.db" #:disk vd2))
           (define res2 (sql-exec c3 "SELECT COUNT(*), SUM(amt) FROM ledger;"))
           (sql-close c3)
           (and crashed?
                (equal? res '((3 1250)))
                (equal? res2 '((3 1250)))))))
      (check-true "Full SQL virtual-disk 12-byte torn page & CowMetaHdr crash recovers exact 3 rows (sum 1250)"
                  crash-ok?)

      (printf "\n=== 5. CLI Smoke Test (./bin/sqlite-mvcc .tables, EXPLAIN QUERY PLAN, persistence) ===\n")
      (define cli-db (build-path tmp "cli_smoke.db"))
      (define cli-out1
        (run-cli-sql (path->string cli-path) (path->string cli-db)
                     "CREATE TABLE books (id INTEGER PRIMARY KEY, title TEXT);
                      INSERT INTO books VALUES (1, 'TAOCP'), (2, 'SICP');
                      .tables
                      EXPLAIN QUERY PLAN SELECT title FROM books WHERE id = 2;"))
      (check-true "CLI .tables & EXPLAIN QUERY PLAN work"
                  (and (regexp-match? #rx"books" cli-out1)
                       (regexp-match? #rx"PRIMARY KEY" cli-out1))
                  cli-out1)
      (define cli-out2
        (run-cli-sql (path->string cli-path) (path->string cli-db)
                     "SELECT id, title FROM books ORDER BY id;"))
      (check-equal "CLI persists database across separate process invocations"
                   cli-out2 "1|TAOCP\n2|SICP")

      ;; 5b. CLI and Racket model reject standard SQLite files with a clear format-incompatibility error
      (define std-sqlite-db (build-path tmp "standard_sqlite3.db"))
      (define std-sqlite-bytes (bytes-append #"SQLite format 3\0" (make-bytes (- 4096 16) 0)))
      (call-with-output-file std-sqlite-db #:exists 'replace
        (lambda (out) (write-bytes std-sqlite-bytes out)))
      (define-values (sq-ok? sq-out sq-err)
        (run-cmd-out (path->string cli-path) (path->string std-sqlite-db) "SELECT 1;"))
      (check-true "CLI rejects standard SQLite file with format-incompatibility message and no -shm sidecar"
                  (and (not sq-ok?)
                       (regexp-match? #rx"SQLite file format" sq-err)
                       (regexp-match? #rx"API compatibility" sq-err)
                       (not (file-exists? (string-append (path->string std-sqlite-db) "-shm")))
                       (bytes=? (file->bytes std-sqlite-db) std-sqlite-bytes))
                  (format "ok=~v out=~v err=~v" sq-ok? sq-out sq-err))
      (define model-sq-err
        (with-handlers ([exn:fail:sql? (lambda (e) (cons (exn:fail:sql-code e) (exn-message e)))])
          (define c (sql-open (path->string std-sqlite-db)))
          (sql-close c)
          #f))
      (check-true "Racket model sql-open rejects standard SQLite file with 'notadb and format message"
                  (and (pair? model-sq-err)
                       (eq? (car model-sq-err) 'notadb)
                       (regexp-match? #rx"SQLite file format is not supported" (cdr model-sq-err)))
                  (format "~v" model-sq-err))

      (printf "\n=== 6. Native C API O(1) Truncate, Savepoints, Indexes, SSI & WAL Recovery ===\n")
      (define trunc-db (build-path tmp "trunc_c_api.db"))
      (define trunc-src (build-path tmp "test_trunc_c_api.c"))
      (define trunc-bin (build-path tmp "test_trunc_c_api"))
      (display-to-file
       (format "
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <assert.h>
#include \"mvcc_sqlite.h\"

static int query_i64(sqlite3 *db, const char *sql, int64_t *out) {
  sqlite3_stmt *st = NULL;
  int rc = sqlite3_prepare_v2(db, sql, -1, &st, NULL);
  if (rc != SQLITE_OK) return rc;
  rc = sqlite3_step(st);
  if (rc == SQLITE_ROW) { *out = sqlite3_column_int64(st, 0); rc = SQLITE_OK; }
  sqlite3_finalize(st);
  return rc;
}

int main(void) {
  const char *path = ~s;
  sqlite3 *db1 = NULL, *db2 = NULL;
  assert(sqlite3_open(path, &db1) == SQLITE_OK);
  assert(sqlite3_open(path, &db2) == SQLITE_OK);

  /* 1. Bulk insert 100 rows + UNIQUE & non-UNIQUE secondary indexes */
  assert(sqlite3_exec(db1, \"CREATE TABLE t (a INTEGER PRIMARY KEY, b INTEGER, c TEXT);\", NULL, NULL, NULL) == SQLITE_OK);
  assert(sqlite3_exec(db1, \"CREATE UNIQUE INDEX tb ON t(b); CREATE INDEX tc ON t(c);\", NULL, NULL, NULL) == SQLITE_OK);
  assert(sqlite3_exec(db1, \"BEGIN;\", NULL, NULL, NULL) == SQLITE_OK);
  for (int i = 1; i <= 100; i++) {
    char sql[128];
    snprintf(sql, sizeof(sql), \"INSERT INTO t VALUES (%d, %d, 'row_%03d');\", i, i * 10, i);
    assert(sqlite3_exec(db1, sql, NULL, NULL, NULL) == SQLITE_OK);
  }
  assert(sqlite3_exec(db1, \"COMMIT;\", NULL, NULL, NULL) == SQLITE_OK);

  /* 2. SAVEPOINT + O(1) DELETE FROM t + refill + ROLLBACK TO restores exact rows & indexes */
  assert(sqlite3_exec(db1, \"BEGIN;\", NULL, NULL, NULL) == SQLITE_OK);
  assert(sqlite3_exec(db1, \"INSERT INTO t VALUES (101, 1010, 'pre_sp');\", NULL, NULL, NULL) == SQLITE_OK);
  assert(sqlite3_exec(db1, \"SAVEPOINT sp1;\", NULL, NULL, NULL) == SQLITE_OK);
  assert(sqlite3_exec(db1, \"DELETE FROM t;\", NULL, NULL, NULL) == SQLITE_OK);
  assert(sqlite3_changes(db1) == 101);
  int64_t cnt = -1;
  assert(query_i64(db1, \"SELECT COUNT(*) FROM t;\", &cnt) == SQLITE_OK && cnt == 0);
  assert(query_i64(db1, \"SELECT COUNT(*) FROM t WHERE b BETWEEN 10 AND 500;\", &cnt) == SQLITE_OK && cnt == 0);
  assert(sqlite3_exec(db1, \"INSERT INTO t VALUES (999, 9990, 'post_trunc');\", NULL, NULL, NULL) == SQLITE_OK);
  assert(query_i64(db1, \"SELECT COUNT(*) FROM t;\", &cnt) == SQLITE_OK && cnt == 1);
  assert(sqlite3_exec(db1, \"ROLLBACK TO sp1;\", NULL, NULL, NULL) == SQLITE_OK);
  assert(query_i64(db1, \"SELECT COUNT(*) FROM t;\", &cnt) == SQLITE_OK && cnt == 101);
  assert(query_i64(db1, \"SELECT COUNT(*) FROM t WHERE b = 1010;\", &cnt) == SQLITE_OK && cnt == 1);
  assert(sqlite3_exec(db1, \"RELEASE sp1; ROLLBACK;\", NULL, NULL, NULL) == SQLITE_OK);

  /* 3. SSI conflict: db2 reads t, db1 truncates & refills t, db2 tries to write & commit -> BUSY_SNAPSHOT */
  assert(sqlite3_exec(db1, \"CREATE TABLE log (x INTEGER);\", NULL, NULL, NULL) == SQLITE_OK);
  assert(sqlite3_exec(db2, \"BEGIN;\", NULL, NULL, NULL) == SQLITE_OK);
  assert(query_i64(db2, \"SELECT b FROM t WHERE a = 50;\", &cnt) == SQLITE_OK && cnt == 500);
  assert(sqlite3_exec(db2, \"INSERT INTO log VALUES (1);\", NULL, NULL, NULL) == SQLITE_OK);

  assert(sqlite3_exec(db1, \"BEGIN;\", NULL, NULL, NULL) == SQLITE_OK);
  assert(sqlite3_exec(db1, \"DELETE FROM t;\", NULL, NULL, NULL) == SQLITE_OK);
  assert(sqlite3_changes(db1) == 100);
  for (int i = 1; i <= 40; i++) {
    char sql[128];
    snprintf(sql, sizeof(sql), \"INSERT INTO t VALUES (%d, %d, 'new_%03d');\", 200 + i, i * 100, i);
    assert(sqlite3_exec(db1, sql, NULL, NULL, NULL) == SQLITE_OK);
  }
  assert(sqlite3_exec(db1, \"COMMIT;\", NULL, NULL, NULL) == SQLITE_OK);

  int ssi_rc = sqlite3_exec(db2, \"COMMIT;\", NULL, NULL, NULL);
  assert(ssi_rc == SQLITE_BUSY_SNAPSHOT);
  assert(sqlite3_exec(db2, \"ROLLBACK;\", NULL, NULL, NULL) == SQLITE_OK);

  sqlite3_close(db1);
  sqlite3_close(db2);

  /* 4. Reopen file-backed DB from WAL: verify exact 40 refilled rows & 0 old rows + index lookup! */
  sqlite3 *db3 = NULL;
  assert(sqlite3_open(path, &db3) == SQLITE_OK);
  int64_t rcnt = 0, rsum = 0, icnt = 0;
  assert(query_i64(db3, \"SELECT COUNT(*) FROM t;\", &rcnt) == SQLITE_OK);
  assert(query_i64(db3, \"SELECT SUM(b) FROM t;\", &rsum) == SQLITE_OK);
  assert(query_i64(db3, \"SELECT COUNT(*) FROM t WHERE b BETWEEN 100 AND 1000;\", &icnt) == SQLITE_OK);
  sqlite3_close(db3);
  assert(rcnt == 40 && rsum == 82000 && icnt == 10);
  printf(\"OK rcnt=%lld rsum=%lld icnt=%lld\\n\", (long long)rcnt, (long long)rsum, (long long)icnt);
  return 0;
}
" (path->string trunc-db))
       trunc-src #:exists 'replace)
      (define-values (tcc-ok _tco tcc-err)
        (run-cmd-out (find-executable-path "clang") "-O2" "-std=c11"
                     (format "-I~a" (path->string (build-path repo-root "include")))
                     (path->string trunc-src)
                     (path->string dylib-path)
                     (format "-Wl,-rpath,~a" (path->string (build-path repo-root "build")))
                     "-lpthread" "-o" (path->string trunc-bin)))
      (check-true "Native C API O(1) truncate + savepoint + SSI + WAL recovery test compiles" tcc-ok tcc-err)
      (define-values (trun-ok trun-out trun-err) (run-cmd-out (path->string trunc-bin)))
      (check-true "Native C API O(1) truncate + savepoint + SSI + WAL recovery PASSED"
                  (and trun-ok (equal? (string-trim trun-out) "OK rcnt=40 rsum=82000 icnt=10"))
                  (format "out=~v err=~v" trun-out trun-err))

      (printf "\n=== 7. Counted-Tree Planner, O(1)/O(log N) COUNT(*), ORDER BY/OFFSET & SSI ===\n")
      ;; 7A. Differential SQL test vs real `/usr/bin/sqlite3`: COUNT(*), ranges, ORDER BY, LIMIT/OFFSET, NULLs, DESC
      (define counted-sql
        (string-append
         "CREATE TABLE ct (a INTEGER PRIMARY KEY, b INTEGER, c INTEGER, d INTEGER, t TEXT);\n"
         "CREATE INDEX idx_b ON ct(b);\n"
         "CREATE INDEX idx_c ON ct(c);\n"
         "CREATE INDEX idx_d_desc ON ct(d DESC);\n"
         "CREATE INDEX idx_t ON ct(t);\n"
         "SELECT COUNT(*) FROM ct;\n"
         "SELECT COUNT(*) + 1, COUNT(*) FROM ct;\n"
         "BEGIN;\n"
         (apply string-append
                (for/list ([i (in-range 1 1001)])
                  (define bv i)
                  (define cv (add1 (modulo (* i 37) 1000)))
                  (define dv (if (= (modulo i 50) 0) "NULL" (number->string (- 1001 i))))
                  (define tv (if (= (modulo i 40) 0) "NULL" (format "'s_~a'" (~r (modulo (* i 17) 1000) #:min-width 4 #:pad-string "0"))))
                  (format "INSERT INTO ct VALUES (~a, ~a, ~a, ~a, ~a);\n" i bv cv dv tv)))
         "COMMIT;\n"
         ;; O(1) and O(log N) COUNT(*) across empty, PK, ASC/DESC/TEXT/NULL/strict/mixed ranges
         "SELECT COUNT(*) FROM ct;\n"
         "SELECT COUNT(*) + 5, COUNT(*) * 2 FROM ct;\n"
         "SELECT COUNT(*) FROM ct WHERE a BETWEEN 100 AND 450;\n"
         "SELECT COUNT(*) FROM ct WHERE a > 990;\n"
         "SELECT COUNT(*) FROM ct WHERE a < 10;\n"
         "SELECT COUNT(*) FROM ct WHERE a = 500;\n"
         "SELECT COUNT(*) FROM ct WHERE a = 99999;\n"
         "SELECT COUNT(*) FROM ct WHERE b BETWEEN 10 AND 25;\n"
         "SELECT COUNT(*) FROM ct WHERE b BETWEEN 1 AND 800;\n"
         "SELECT COUNT(*) FROM ct WHERE b > 995;\n"
         "SELECT COUNT(*) FROM ct WHERE b < 5;\n"
         "SELECT COUNT(*) FROM ct WHERE d BETWEEN 100 AND 200;\n"
         "SELECT COUNT(*) FROM ct WHERE d > 950;\n"
         "SELECT COUNT(*) FROM ct WHERE d < 50;\n"
         "SELECT COUNT(*) FROM ct WHERE t BETWEEN 's_0100' AND 's_0200';\n"
         "SELECT COUNT(*) FROM ct WHERE t > 's_0980';\n"
         "SELECT COUNT(*) FROM ct WHERE b BETWEEN 500 AND 400;\n"
         "SELECT COUNT(*) FROM ct WHERE b = NULL;\n"
         ;; Cost-based multi-index selection queries (results must match SQLite bit-for-bit!)
         "SELECT a, b, c FROM ct WHERE b BETWEEN 10 AND 15 AND c BETWEEN 1 AND 900 ORDER BY a;\n"
         "SELECT a, b, c FROM ct WHERE b BETWEEN 1 AND 800 AND c BETWEEN 10 AND 13 ORDER BY a;\n"
         "SELECT COUNT(*) FROM ct WHERE a BETWEEN 1 AND 900 AND c BETWEEN 10 AND 13;\n"
         ;; O(log N + LIMIT) ORDER BY sort-elision & OFFSET jumping
         "SELECT a, b FROM ct ORDER BY a LIMIT 10 OFFSET 500;\n"
         "SELECT a, b FROM ct ORDER BY a DESC LIMIT 10 OFFSET 500;\n"
         "SELECT a, b FROM ct ORDER BY b LIMIT 10 OFFSET 500;\n"
         "SELECT a, d FROM ct ORDER BY d DESC LIMIT 10 OFFSET 500;\n"
         "SELECT a, d FROM ct ORDER BY d DESC LIMIT 15 OFFSET 975;\n"
         "SELECT a, b FROM ct WHERE b BETWEEN 100 AND 700 ORDER BY b LIMIT 5 OFFSET 20;\n"
         "SELECT a, b FROM ct WHERE a BETWEEN 100 AND 700 ORDER BY a LIMIT 5 OFFSET 20;\n"
         "SELECT a, b FROM ct ORDER BY a LIMIT 10 OFFSET 2000;\n"
         "SELECT a, b FROM ct ORDER BY b LIMIT 0 OFFSET 10;\n"
         "SELECT -a AS a FROM ct ORDER BY a LIMIT 5;\n"
         "SELECT a, b FROM ct LIMIT 5 OFFSET 997;\n"
         ;; Uncommitted tx, delete, savepoint rollback, truncate COUNT(*)
         "BEGIN;\n"
         "DELETE FROM ct WHERE a BETWEEN 1 AND 100;\n"
         "SELECT COUNT(*) FROM ct;\n"
         "SELECT COUNT(*) FROM ct WHERE b BETWEEN 1 AND 150;\n"
         "SAVEPOINT sp_cnt;\n"
         "DELETE FROM ct;\n"
         "SELECT COUNT(*) FROM ct;\n"
         "SELECT COUNT(*) FROM ct WHERE b BETWEEN 1 AND 150;\n"
         "ROLLBACK TO sp_cnt;\n"
         "SELECT COUNT(*) FROM ct;\n"
         "SELECT COUNT(*) FROM ct WHERE b BETWEEN 1 AND 150;\n"
         "RELEASE sp_cnt;\n"
         "ROLLBACK;\n"
         "SELECT COUNT(*) FROM ct;\n"))
      (when (file-exists? ref-sqlite)
        (define mvcc-ct-out (run-cli-sql (path->string cli-path) ":memory:" counted-sql))
        (define ref-ct-out  (run-cli-sql ref-sqlite ":memory:" counted-sql))
        (check-equal "Counted-tree COUNT(*), ranges, ORDER BY, DESC, NULLs, OFFSET & savepoints match sqlite3 3.51.0 bit-for-bit"
                     mvcc-ct-out ref-ct-out))

      ;; 7B. Native C API EXPLAIN QUERY PLAN cost-based index selection + SSI phantom on O(1)/O(log N) COUNT(*)
      (define ct-db  (build-path tmp "counted_planner_ssi.db"))
      (define ct-src (build-path tmp "test_counted_planner_ssi.c"))
      (define ct-bin (build-path tmp "test_counted_planner_ssi"))
      (display-to-file
       (format "
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <assert.h>
#include \"mvcc_sqlite.h\"

static int query_i64(sqlite3 *db, const char *sql, int64_t *out) {
  sqlite3_stmt *st = NULL;
  int rc = sqlite3_prepare_v2(db, sql, -1, &st, NULL);
  if (rc != SQLITE_OK) return rc;
  rc = sqlite3_step(st);
  if (rc == SQLITE_ROW) { *out = sqlite3_column_int64(st, 0); rc = SQLITE_OK; }
  sqlite3_finalize(st);
  return rc;
}

static void get_qp(sqlite3 *db, const char *sql, char *buf, size_t cap) {
  buf[0] = '\\0';
  sqlite3_stmt *st = NULL;
  assert(sqlite3_prepare_v2(db, sql, -1, &st, NULL) == SQLITE_OK);
  while (sqlite3_step(st) == SQLITE_ROW) {
    const char *d = (const char *)sqlite3_column_text(st, 3);
    if (d) {
      if (buf[0]) strncat(buf, \" | \", cap - strlen(buf) - 1);
      strncat(buf, d, cap - strlen(buf) - 1);
    }
  }
  sqlite3_finalize(st);
}

int main(void) {
  const char *path = ~s;
  sqlite3 *db1 = NULL, *db2 = NULL;
  assert(sqlite3_open(path, &db1) == SQLITE_OK);
  assert(sqlite3_open(path, &db2) == SQLITE_OK);

  assert(sqlite3_exec(db1,
    \"CREATE TABLE cost_t (a INTEGER PRIMARY KEY, b INTEGER, c INTEGER, d INTEGER);\"
    \"CREATE INDEX idx_narrow ON cost_t(b);\"
    \"CREATE INDEX idx_wide ON cost_t(c);\"
    \"CREATE INDEX idx_d_desc ON cost_t(d DESC);\", NULL, NULL, NULL) == SQLITE_OK);

  assert(sqlite3_exec(db1, \"BEGIN;\", NULL, NULL, NULL) == SQLITE_OK);
  for (int i = 1; i <= 1000; i++) {
    char sql[128];
    snprintf(sql, sizeof(sql), \"INSERT INTO cost_t VALUES (%d, %d, %d, %d);\",
             i, i, ((i * 37) % 1000) + 1, 1001 - i);
    assert(sqlite3_exec(db1, sql, NULL, NULL, NULL) == SQLITE_OK);
  }
  assert(sqlite3_exec(db1, \"COMMIT;\", NULL, NULL, NULL) == SQLITE_OK);

  char qp[512];
  /* 1. Multi-index exact O(log N) selectivity choice */
  get_qp(db1, \"EXPLAIN QUERY PLAN SELECT a FROM cost_t WHERE b BETWEEN 10 AND 15 AND c BETWEEN 1 AND 900;\", qp, sizeof(qp));
  assert(strstr(qp, \"SEARCH cost_t USING INDEX idx_narrow\") != NULL);

  /* Flip selectivity -> planner flips to idx_wide! */
  get_qp(db1, \"EXPLAIN QUERY PLAN SELECT a FROM cost_t WHERE b BETWEEN 1 AND 800 AND c BETWEEN 10 AND 13;\", qp, sizeof(qp));
  assert(strstr(qp, \"SEARCH cost_t USING INDEX idx_wide\") != NULL);

  /* 2. Wide non-covering single-index range (> 25%% of 1000 rows) falls back to SCAN */
  get_qp(db1, \"EXPLAIN QUERY PLAN SELECT a, d FROM cost_t WHERE b BETWEEN 1 AND 600;\", qp, sizeof(qp));
  assert(strstr(qp, \"SCAN cost_t\") != NULL && strstr(qp, \"USING INDEX\") == NULL);

  /* Wide COVERING single-index range (<= 80%% of 1000 rows) uses COVERING INDEX! */
  get_qp(db1, \"EXPLAIN QUERY PLAN SELECT a FROM cost_t WHERE b BETWEEN 1 AND 600;\", qp, sizeof(qp));
  assert(strstr(qp, \"SEARCH cost_t USING INDEX idx_narrow (COVERING,\") != NULL);

  /* Explicit INDEXED BY overrides cutoff */
  get_qp(db1, \"EXPLAIN QUERY PLAN SELECT a FROM cost_t INDEXED BY idx_narrow WHERE b BETWEEN 1 AND 600;\", qp, sizeof(qp));
  assert(strstr(qp, \"SEARCH cost_t USING INDEX idx_narrow\") != NULL);

  /* 3. PK range vs secondary index exact cardinality comparison */
  get_qp(db1, \"EXPLAIN QUERY PLAN SELECT a FROM cost_t WHERE a BETWEEN 1 AND 900 AND c BETWEEN 10 AND 13;\", qp, sizeof(qp));
  assert(strstr(qp, \"SEARCH cost_t USING INDEX idx_wide\") != NULL);

  get_qp(db1, \"EXPLAIN QUERY PLAN SELECT a FROM cost_t WHERE a BETWEEN 10 AND 20 AND c BETWEEN 1 AND 900;\", qp, sizeof(qp));
  assert(strstr(qp, \"SEARCH cost_t USING INTEGER PRIMARY KEY\") != NULL);

  /* 4. Covering COUNT(*) O(1) and O(log N) query plans */
  get_qp(db1, \"EXPLAIN QUERY PLAN SELECT COUNT(*) FROM cost_t;\", qp, sizeof(qp));
  assert(strstr(qp, \"SCAN cost_t COVERING COUNT (O(1)\") != NULL);

  get_qp(db1, \"EXPLAIN QUERY PLAN SELECT COUNT(*) FROM cost_t WHERE a BETWEEN 100 AND 800;\", qp, sizeof(qp));
  assert(strstr(qp, \"SEARCH cost_t USING INTEGER PRIMARY KEY COVERING COUNT (O(log N)\") != NULL);

  get_qp(db1, \"EXPLAIN QUERY PLAN SELECT COUNT(*) FROM cost_t WHERE b BETWEEN 1 AND 600;\", qp, sizeof(qp));
  assert(strstr(qp, \"SEARCH cost_t USING INDEX idx_narrow COVERING COUNT (O(log N)\") != NULL);

  /* 5. ORDER BY + OFFSET JUMP sort-elision plans */
  get_qp(db1, \"EXPLAIN QUERY PLAN SELECT a, b FROM cost_t ORDER BY a LIMIT 10 OFFSET 500;\", qp, sizeof(qp));
  assert(strstr(qp, \"SEARCH cost_t USING INTEGER PRIMARY KEY OFFSET JUMP (O(log N)\") != NULL);
  assert(strstr(qp, \"TEMP B-TREE\") == NULL);

  get_qp(db1, \"EXPLAIN QUERY PLAN SELECT a, b FROM cost_t ORDER BY b LIMIT 10 OFFSET 500;\", qp, sizeof(qp));
  assert(strstr(qp, \"SEARCH cost_t USING INDEX idx_narrow OFFSET JUMP (O(log N)\") != NULL);
  assert(strstr(qp, \"TEMP B-TREE\") == NULL);

  get_qp(db1, \"EXPLAIN QUERY PLAN SELECT a, d FROM cost_t ORDER BY d DESC LIMIT 10 OFFSET 500;\", qp, sizeof(qp));
  assert(strstr(qp, \"SEARCH cost_t USING INDEX idx_d_desc OFFSET JUMP (O(log N)\") != NULL);
  assert(strstr(qp, \"TEMP B-TREE\") == NULL);

  /* Reverse ORDER BY a DESC LIMIT 10 elides sort via O(log N + L) reverse PK offset jump! */
  get_qp(db1, \"EXPLAIN QUERY PLAN SELECT a, b FROM cost_t ORDER BY a DESC LIMIT 10;\", qp, sizeof(qp));
  assert(strstr(qp, \"SEARCH cost_t USING INTEGER PRIMARY KEY OFFSET JUMP (O(log N), DESC\") != NULL);
  assert(strstr(qp, \"TEMP B-TREE\") == NULL);

  /* Reverse ORDER BY b DESC LIMIT 10 OFFSET 500 uses COVERING reverse index jump! */
  get_qp(db1, \"EXPLAIN QUERY PLAN SELECT a, b FROM cost_t ORDER BY b DESC LIMIT 10 OFFSET 500;\", qp, sizeof(qp));
  assert(strstr(qp, \"SEARCH cost_t USING INDEX idx_narrow OFFSET JUMP (O(log N), DESC, COVERING\") != NULL);
  assert(strstr(qp, \"TEMP B-TREE\") == NULL);

  /* Non-default NULLS FIRST override must NOT elide sort! */
  get_qp(db1, \"EXPLAIN QUERY PLAN SELECT a, b FROM cost_t ORDER BY a DESC NULLS FIRST LIMIT 10;\", qp, sizeof(qp));
  assert(strstr(qp, \"USE TEMP B-TREE FOR ORDER BY\") != NULL);

  /* O(log N) MIN/MAX query plans */
  get_qp(db1, \"EXPLAIN QUERY PLAN SELECT MIN(b), MAX(b) FROM cost_t;\", qp, sizeof(qp));
  assert(strstr(qp, \"SEARCH cost_t USING COVERING INDEX idx_narrow (O(log N) MIN/MAX)\") != NULL);

  /* O(D log N) Loose Index Skip-Scan & Composite Prefix Skip-Scan plans */
  assert(sqlite3_exec(db1,
    \"CREATE TABLE w3_t (a INTEGER PRIMARY KEY, grp INTEGER, b INTEGER, s TEXT);\"
    \"CREATE INDEX idx_w3_grp ON w3_t(grp);\"
    \"CREATE INDEX idx_w3_grp_b ON w3_t(grp, b);\"
    \"CREATE INDEX idx_w3_b ON w3_t(b);\", NULL, NULL, NULL) == SQLITE_OK);
  assert(sqlite3_exec(db1, \"BEGIN;\", NULL, NULL, NULL) == SQLITE_OK);
  for (int i = 1; i <= 500; i++) {
    char sql[128];
    snprintf(sql, sizeof(sql), \"INSERT INTO w3_t VALUES (%d, %d, %d, 's%03d');\", i, i % 5, (i * 17) % 500, i);
    assert(sqlite3_exec(db1, sql, NULL, NULL, NULL) == SQLITE_OK);
  }
  assert(sqlite3_exec(db1, \"COMMIT;\", NULL, NULL, NULL) == SQLITE_OK);

  get_qp(db1, \"EXPLAIN QUERY PLAN SELECT DISTINCT grp FROM w3_t ORDER BY grp;\", qp, sizeof(qp));
  assert(strstr(qp, \"SCAN w3_t USING COVERING INDEX idx_w3_grp (O(D log N) LOOSE SKIP-SCAN\") != NULL);
  assert(strstr(qp, \"TEMP B-TREE\") == NULL);

  get_qp(db1, \"EXPLAIN QUERY PLAN SELECT grp, COUNT(*) FROM w3_t GROUP BY grp ORDER BY grp DESC;\", qp, sizeof(qp));
  assert(strstr(qp, \"SCAN w3_t USING COVERING INDEX idx_w3_grp (O(D log N) LOOSE SKIP-SCAN\") != NULL);
  assert(strstr(qp, \"TEMP B-TREE\") == NULL);

  get_qp(db1, \"EXPLAIN QUERY PLAN SELECT COUNT(*), SUM(grp) FROM w3_t WHERE b BETWEEN 50 AND 450;\", qp, sizeof(qp));
  assert(strstr(qp, \"SCAN w3_t USING COVERING INDEX idx_w3_grp_b (O(D log N) LOOSE SKIP-SCAN\") != NULL);

  get_qp(db1, \"EXPLAIN QUERY PLAN SELECT COUNT(*), SUM(b) FROM w3_t WHERE b BETWEEN 100 AND 200;\", qp, sizeof(qp));
  assert(strstr(qp, \"SEARCH w3_t USING INDEX idx_w3_b (COVERING,\") != NULL);

  get_qp(db1, \"EXPLAIN QUERY PLAN SELECT MAX(b) FROM w3_t WHERE grp = 2;\", qp, sizeof(qp));
  assert(strstr(qp, \"SEARCH w3_t USING COVERING INDEX idx_w3_grp_b (O(log N) MIN/MAX)\") != NULL);

  get_qp(db1, \"EXPLAIN QUERY PLAN SELECT a, b FROM w3_t WHERE grp = 2 AND b BETWEEN 50 AND 450 ORDER BY b DESC LIMIT 5;\", qp, sizeof(qp));
  assert(strstr(qp, \"SEARCH w3_t USING INDEX idx_w3_grp_b OFFSET JUMP (O(log N), DESC, COVERING\") != NULL);
  assert(strstr(qp, \"TEMP B-TREE\") == NULL);

  /* 6. SSI phantom test on O(log N) COUNT(*) over secondary index */
  assert(sqlite3_exec(db1,
    \"CREATE TABLE ssi_t (a INTEGER PRIMARY KEY, b INTEGER);\"
    \"CREATE INDEX idx_ssi_b ON ssi_t(b);\"
    \"CREATE TABLE log_t (x INTEGER);\"
    \"INSERT INTO ssi_t VALUES (1,10),(2,12),(3,14),(4,18),(5,20),(6,100);\", NULL, NULL, NULL) == SQLITE_OK);

  /* 6a: Phantom insert b=15 into COUNT(*) WHERE b BETWEEN 10 AND 20 -> MUST abort with SQLITE_BUSY_SNAPSHOT! */
  assert(sqlite3_exec(db2, \"BEGIN;\", NULL, NULL, NULL) == SQLITE_OK);
  int64_t cnt = -1;
  assert(query_i64(db2, \"SELECT COUNT(*) FROM ssi_t WHERE b BETWEEN 10 AND 20;\", &cnt) == SQLITE_OK && cnt == 5);
  assert(sqlite3_exec(db2, \"INSERT INTO log_t VALUES (1);\", NULL, NULL, NULL) == SQLITE_OK);

  assert(sqlite3_exec(db1, \"INSERT INTO ssi_t VALUES (7, 15);\", NULL, NULL, NULL) == SQLITE_OK);

  int rc_ssi = sqlite3_exec(db2, \"COMMIT;\", NULL, NULL, NULL);
  assert(rc_ssi == SQLITE_BUSY_SNAPSHOT);
  assert(sqlite3_exec(db2, \"ROLLBACK;\", NULL, NULL, NULL) == SQLITE_OK);

  /* 6b: Disjoint insert b=500 does NOT conflict with COUNT(*) WHERE b BETWEEN 10 AND 20! */
  assert(sqlite3_exec(db2, \"BEGIN;\", NULL, NULL, NULL) == SQLITE_OK);
  assert(query_i64(db2, \"SELECT COUNT(*) FROM ssi_t WHERE b BETWEEN 10 AND 20;\", &cnt) == SQLITE_OK && cnt == 6);
  assert(sqlite3_exec(db2, \"INSERT INTO log_t VALUES (2);\", NULL, NULL, NULL) == SQLITE_OK);

  assert(sqlite3_exec(db1, \"INSERT INTO ssi_t VALUES (8, 500);\", NULL, NULL, NULL) == SQLITE_OK);
  assert(sqlite3_exec(db2, \"COMMIT;\", NULL, NULL, NULL) == SQLITE_OK);

  /* 6c: O(1) unfiltered SELECT COUNT(*) FROM ssi_t MUST conflict with any concurrent insert! */
  assert(sqlite3_exec(db2, \"BEGIN;\", NULL, NULL, NULL) == SQLITE_OK);
  assert(query_i64(db2, \"SELECT COUNT(*) FROM ssi_t;\", &cnt) == SQLITE_OK && cnt == 8);
  assert(sqlite3_exec(db2, \"INSERT INTO log_t VALUES (3);\", NULL, NULL, NULL) == SQLITE_OK);

  assert(sqlite3_exec(db1, \"INSERT INTO ssi_t VALUES (9, 999);\", NULL, NULL, NULL) == SQLITE_OK);
  int rc_full = sqlite3_exec(db2, \"COMMIT;\", NULL, NULL, NULL);
  assert(rc_full == SQLITE_BUSY_SNAPSHOT);
  assert(sqlite3_exec(db2, \"ROLLBACK;\", NULL, NULL, NULL) == SQLITE_OK);

  /* 6d: SSI phantom test on O(log N) MAX(b) -> concurrent insert of larger b MUST abort! */
  assert(sqlite3_exec(db2, \"BEGIN;\", NULL, NULL, NULL) == SQLITE_OK);
  int64_t mx = -1;
  assert(query_i64(db2, \"SELECT MAX(b) FROM ssi_t;\", &mx) == SQLITE_OK && mx == 999);
  assert(sqlite3_exec(db2, \"INSERT INTO log_t VALUES (4);\", NULL, NULL, NULL) == SQLITE_OK);

  assert(sqlite3_exec(db1, \"INSERT INTO ssi_t VALUES (10, 2000);\", NULL, NULL, NULL) == SQLITE_OK);
  int rc_mm = sqlite3_exec(db2, \"COMMIT;\", NULL, NULL, NULL);
  assert(rc_mm == SQLITE_BUSY_SNAPSHOT);
  assert(sqlite3_exec(db2, \"ROLLBACK;\", NULL, NULL, NULL) == SQLITE_OK);

  /* 6e: SSI phantom test on O(D log N) Loose Index Skip-Scan -> concurrent insert MUST abort! */
  assert(sqlite3_exec(db2, \"BEGIN;\", NULL, NULL, NULL) == SQLITE_OK);
  int64_t g0 = -1;
  assert(query_i64(db2, \"SELECT COUNT(*) FROM (SELECT DISTINCT grp FROM w3_t ORDER BY grp);\", &g0) == SQLITE_OK && g0 == 5);
  assert(sqlite3_exec(db2, \"INSERT INTO log_t VALUES (5);\", NULL, NULL, NULL) == SQLITE_OK);

  assert(sqlite3_exec(db1, \"INSERT INTO w3_t VALUES (501, 99, 10, 'new');\", NULL, NULL, NULL) == SQLITE_OK);
  int rc_skip = sqlite3_exec(db2, \"COMMIT;\", NULL, NULL, NULL);
  assert(rc_skip == SQLITE_BUSY_SNAPSHOT);
  assert(sqlite3_exec(db2, \"ROLLBACK;\", NULL, NULL, NULL) == SQLITE_OK);

  sqlite3_close(db1);
  sqlite3_close(db2);
  printf(\"OK_COUNTED_PLANNER_SSI\\n\");
  return 0;
}
" (path->string ct-db))
       ct-src #:exists 'replace)
      (define-values (ctcc-ok _ctco ctcc-err)
        (run-cmd-out (find-executable-path "clang") "-O2" "-std=c11"
                     (format "-I~a" (path->string (build-path repo-root "include")))
                     (path->string ct-src)
                     (path->string dylib-path)
                     (format "-Wl,-rpath,~a" (path->string (build-path repo-root "build")))
                     "-lpthread" "-o" (path->string ct-bin)))
      (check-true "Native C API counted-tree planner & SSI phantom test compiles" ctcc-ok ctcc-err)
      (define-values (ctrun-ok ctrun-out ctrun-err) (run-cmd-out (path->string ct-bin)))
      (check-true "Native C API counted-tree planner (EXPLAIN QUERY PLAN) & SSI phantom test PASSED"
                  (and ctrun-ok (equal? (string-trim ctrun-out) "OK_COUNTED_PLANNER_SSI"))
                  (format "out=~v err=~v" ctrun-out ctrun-err))

      ;; 7C. Wave 3 Planner Differential Suite (Covering Scans, O(log N) MIN/MAX, Reverse DESC Jump, Loose & Composite Skip-Scan)
      (define wave3-sql
        (string-append
         ;; Covering index edge cases: NULLs, negative ints, floats, huge >2^53 ints, INT64_MIN/MAX, DESC TEXT, BLOBs, untyped 5 vs 5.0
         "CREATE TABLE cov (id INTEGER PRIMARY KEY, iv INTEGER, rv REAL, tv TEXT, uv, nv TEXT COLLATE NOCASE);\n"
         "CREATE INDEX idx_cov_iv ON cov(iv);\n"
         "CREATE INDEX idx_cov_iv_desc ON cov(iv DESC);\n"
         "CREATE INDEX idx_cov_rv ON cov(rv);\n"
         "CREATE INDEX idx_cov_tv_desc ON cov(tv DESC);\n"
         "CREATE INDEX idx_cov_uv ON cov(uv);\n"
         "CREATE INDEX idx_cov_nv ON cov(nv);\n"
         "INSERT INTO cov VALUES\n"
         "  (1, NULL, NULL, NULL, NULL, NULL),\n"
         "  (2, -9223372036854775808, -1.5, '', 5, 'Apple'),\n"
         "  (3, -9223372036854775807, -0.0, 'alpha', 5.0, 'apple'),\n"
         "  (4, -42, 0.0, 'beta', 'str', 'BANANA'),\n"
         "  (5, 0, 3.25, 'gamma', X'000100', 'cherry'),\n"
         "  (6, 9007199254740993, 100.0, 'delta', 5, 'Cherry'),\n"
         "  (7, 9223372036854775807, 999.75, 'zeta', 5.5, 'date'),\n"
         "  (8, 12.5, 42, 'omega', -10, 'Elder');\n"
         "SELECT id, iv, typeof(iv) FROM cov WHERE iv BETWEEN -100 AND 100 ORDER BY iv ASC;\n"
         "SELECT id, iv, typeof(iv) FROM cov ORDER BY iv DESC;\n"
         "SELECT id, iv, typeof(iv) FROM cov ORDER BY iv ASC;\n"
         "SELECT COUNT(*), SUM(iv), MIN(iv), MAX(iv) FROM cov WHERE iv BETWEEN -100 AND 100;\n"
         "SELECT MIN(iv), MAX(iv) FROM cov;\n"
         "SELECT id, rv, typeof(rv) FROM cov ORDER BY rv DESC;\n"
         "SELECT id, tv FROM cov ORDER BY tv ASC;\n"
         "SELECT id, tv FROM cov ORDER BY tv DESC;\n"
         "SELECT id, uv, typeof(uv) FROM cov WHERE uv = 5 ORDER BY id;\n"
         "SELECT MIN(nv), MAX(nv) FROM cov;\n"
         ;; Empty & all-NULL tables for O(log N) MIN/MAX
         "CREATE TABLE empty_t (id INTEGER PRIMARY KEY, x INTEGER);\n"
         "CREATE INDEX idx_empty_x ON empty_t(x);\n"
         "SELECT MIN(id), MAX(id), MIN(x), MAX(x), COUNT(*) FROM empty_t;\n"
         "CREATE TABLE null_t (id INTEGER PRIMARY KEY, g INTEGER, x INTEGER);\n"
         "CREATE INDEX idx_null_x ON null_t(x);\n"
         "CREATE INDEX idx_null_x_desc ON null_t(x DESC);\n"
         "CREATE INDEX idx_null_gx ON null_t(g, x);\n"
         "INSERT INTO null_t VALUES (1, 1, NULL), (2, 1, NULL), (3, 2, NULL);\n"
         "SELECT MIN(x), MAX(x), COUNT(*) FROM null_t;\n"
         "SELECT MIN(x), MAX(x) FROM null_t WHERE g = 1;\n"
         "SELECT MIN(x), MAX(x) FROM null_t WHERE g = 99;\n"
         ;; Large low-cardinality table (>= 100 rows) for Loose Skip-Scan, Composite Skip-Scan & Reverse DESC Jump
         "CREATE TABLE sk (a INTEGER PRIMARY KEY, grp INTEGER, b INTEGER, d INTEGER);\n"
         "CREATE INDEX idx_sk_grp ON sk(grp);\n"
         "CREATE INDEX idx_sk_grp_desc ON sk(grp DESC);\n"
         "CREATE INDEX idx_sk_grp_b ON sk(grp, b);\n"
         "CREATE INDEX idx_sk_grp_d ON sk(grp, d DESC);\n"
         "CREATE INDEX idx_sk_b ON sk(b);\n"
         "INSERT INTO sk WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM cnt WHERE x < 300)\n"
         "SELECT x, CASE WHEN x % 30 = 0 THEN NULL ELSE x % 6 END,\n"
         "  CASE WHEN x % 25 = 0 THEN NULL ELSE (x * 37) % 300 END,\n"
         "  CASE WHEN x % 20 = 0 THEN NULL ELSE (x * 53) % 300 END FROM cnt;\n"
         "SELECT DISTINCT grp FROM sk ORDER BY grp ASC;\n"
         "SELECT DISTINCT grp FROM sk ORDER BY grp DESC;\n"
         "SELECT grp, COUNT(*) FROM sk GROUP BY grp ORDER BY grp ASC;\n"
         "SELECT grp, COUNT(*) FROM sk GROUP BY grp ORDER BY grp DESC;\n"
         "SELECT grp, COUNT(*) FROM sk GROUP BY grp ORDER BY grp ASC LIMIT 3 OFFSET 2;\n"
         "SELECT COUNT(*), SUM(grp), TOTAL(grp), MIN(grp), MAX(grp) FROM sk WHERE b BETWEEN 40 AND 260;\n"
         "SELECT COUNT(*), SUM(grp), MIN(grp), MAX(grp) FROM sk WHERE b BETWEEN 500 AND 600;\n"
         "SELECT COUNT(*), SUM(grp) FROM sk WHERE d BETWEEN 40 AND 260;\n"
         "SELECT COUNT(*), SUM(b) FROM sk WHERE b BETWEEN 50 AND 150;\n"
         "SELECT MIN(b), MAX(b) FROM sk;\n"
         "SELECT MIN(b), MAX(b), COUNT(*) FROM sk WHERE grp = 3;\n"
         "SELECT MIN(d), MAX(d) FROM sk WHERE grp = 3;\n"
         "SELECT a, b FROM sk ORDER BY a DESC LIMIT 10 OFFSET 250;\n"
         "SELECT a, b FROM sk ORDER BY b DESC LIMIT 10 OFFSET 250;\n"
         "SELECT a, b FROM sk ORDER BY b DESC LIMIT 15 OFFSET 288;\n"
         "SELECT a, b FROM sk WHERE grp = 2 AND b BETWEEN 40 AND 260 ORDER BY b DESC LIMIT 8;\n"
         "SELECT a, d FROM sk WHERE grp = 2 AND d BETWEEN 40 AND 260 ORDER BY d ASC LIMIT 8;\n"
         "SELECT a, b FROM sk ORDER BY b DESC NULLS FIRST, a ASC LIMIT 8;\n"))
      (when (file-exists? ref-sqlite)
        (define mvcc-w3-out (run-cli-sql (path->string cli-path) ":memory:" wave3-sql))
        (define ref-w3-out  (run-cli-sql ref-sqlite ":memory:" wave3-sql))
        (check-equal "Wave 3 covering scans, O(log N) MIN/MAX, reverse DESC jump & skip-scans match sqlite3 3.51.0 bit-for-bit"
                     mvcc-w3-out ref-w3-out))

      (printf "\n=== 8. Path B Real OS Multi-Process (fork/SIGKILL) & Bigger-Than-RAM Tiny-Cache Suite ===\n")
      (define mp-bin (build-path repo-root "build" "test_multiprocess"))
      (define-values (mp-mk-ok _mp-mo mp-mk-err)
        (parameterize ([current-directory repo-root])
          (run-cmd-out (find-executable-path "make") "test-multiprocess")))
      (check-true "make test-multiprocess compiles cleanly" mp-mk-ok mp-mk-err)
      (when mp-mk-ok
        (define-values (mp-ok mp-out mp-err) (run-cmd-out (path->string mp-bin)))
        (unless (string=? (string-trim mp-out) "")
          (display mp-out)
          (unless (string-suffix? mp-out "\n") (newline)))
        (check-true "test_multiprocess (8/8 OS fork/SIGKILL & bigger-than-RAM tiny-cache tests) PASSED"
                    (and mp-ok (regexp-match? #rx"8 passed, 0 failed" mp-out))
                    (format "out=~v err=~v" mp-out mp-err)))

      (printf "\n=== 9. Wave 2A Production-Readiness SQL Completeness & Differential Suite ===\n")
      (define (run-cli-arg-sql exe db-arg sql)
        (define-values (ok? out err) (run-cmd-out exe db-arg sql))
        (unless ok?
          (error 'run-cli-arg-sql "~a failed on SQL:\n~a\nstderr:\n~a" exe sql err))
        (string-trim out #px"[\r\n]+"))

      (define (check-diff-arg label sql)
        (when (file-exists? ref-sqlite)
          (define mvcc-out (run-cli-arg-sql (path->string cli-path) ":memory:" sql))
          (define ref-out  (run-cli-arg-sql ref-sqlite ":memory:" sql))
          (check-equal (string-append label " (diff vs sqlite3 3.51.0)") mvcc-out ref-out)))

      ;; 9.1 Date/Time, JSON1 + ->/->>, printf/format through full SQL
      (check-diff-arg
       "Date/Time, JSON1 (->, ->>, set/patch/extract/type), printf/format"
       (string-append
        "SELECT date('2024-02-28', '+1 day'), date('2024-02-28', '+2 days'), time('12:30:00', '+45 minutes');\n"
        "SELECT datetime('2024-01-15 10:00:00', '+1 month', '-2 hours'), strftime('%Y/%m/%d %H:%M', '2024-06-15 08:05:00');\n"
        "SELECT unixepoch('2024-01-01 00:00:00'), round(julianday('2024-01-01 12:00:00'), 4);\n"
        "SELECT json(' { \"a\" : 1 , \"b\" : [ 10 , 20 ] } '), json_valid('{\"x\":1}'), json_valid('{bad}');\n"
        "SELECT json_type('{\"a\":1,\"b\":\"hi\",\"c\":[1],\"d\":true,\"e\":null}', '$.a'), "
        "       json_type('{\"a\":1,\"b\":\"hi\",\"c\":[1],\"d\":true,\"e\":null}', '$.b'), "
        "       json_type('{\"a\":1,\"b\":\"hi\",\"c\":[1],\"d\":true,\"e\":null}', '$.c'), "
        "       json_type('{\"a\":1,\"b\":\"hi\",\"c\":[1],\"d\":true,\"e\":null}', '$.d'), "
        "       json_type('{\"a\":1,\"b\":\"hi\",\"c\":[1],\"d\":true,\"e\":null}', '$.e');\n"
        "SELECT '{\"user\":{\"name\":\"Alice\",\"scores\":[10,20,30]}}' -> '$.user.name', "
        "       '{\"user\":{\"name\":\"Alice\",\"scores\":[10,20,30]}}' ->> '$.user.name', "
        "       '{\"user\":{\"name\":\"Alice\",\"scores\":[10,20,30]}}' ->> '$.user.scores[1]';\n"
        "SELECT json_set('{\"a\":1}', '$.a', 2, '$.b', 'hi'), "
        "       json_insert('{\"a\":1}', '$.a', 99, '$.b', 2), "
        "       json_replace('{\"a\":1}', '$.a', 99, '$.b', 2), "
        "       json_remove('{\"a\":1,\"b\":2}', '$.a'), "
        "       json_patch('{\"a\":1,\"b\":2}', '{\"b\":null,\"c\":3}');\n"
        "SELECT json_object('k', 1, 'v', 'ok'), json_array(1, 'two', null), json_quote('hi');\n"
        "SELECT printf('%s=%04d (%.2f)', 'id', 7, 3.14159), format('hex=%x%%', 255);\n"))

      ;; 9.2 CHECK constraints, FOREIGN KEY + ON DELETE/ON UPDATE actions, UPSERT, RETURNING
      (check-diff-arg
       "CHECK constraints, FOREIGN KEY actions, UPSERT (excluded.*), RETURNING"
       (string-append
        "PRAGMA foreign_keys = ON;\n"
        "PRAGMA foreign_keys;\n"
        "CREATE TABLE depts (id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL CHECK (length(name) > 0));\n"
        "CREATE TABLE emps (id INTEGER PRIMARY KEY, name TEXT NOT NULL, age INT CHECK (age >= 18), "
        "  dept_id INT REFERENCES depts(id) ON DELETE CASCADE ON UPDATE CASCADE, "
        "  mgr_dept INT DEFAULT 1 REFERENCES depts(id) ON DELETE SET NULL ON UPDATE CASCADE, "
        "  CHECK (id > 0));\n"
        "INSERT INTO depts VALUES (1, 'eng'), (2, 'sales') RETURNING id, name;\n"
        "INSERT INTO emps VALUES (1, 'alice', 30, 1, 2), (2, 'bob', NULL, 2, 1) RETURNING id, name, age;\n"
        "INSERT OR IGNORE INTO emps VALUES (3, 'kid', 12, 1, 1);\n"
        "INSERT INTO emps VALUES (1, 'alice_new', 31, 1, 2) "
        "  ON CONFLICT(id) DO UPDATE SET name = excluded.name, age = excluded.age WHERE excluded.age > emps.age "
        "  RETURNING id, name, age;\n"
        "INSERT INTO emps VALUES (1, 'stale', 20, 1, 2) "
        "  ON CONFLICT(id) DO UPDATE SET name = excluded.name WHERE excluded.age > emps.age;\n"
        "INSERT INTO emps VALUES (2, 'dup', 40, 2, 1) ON CONFLICT DO NOTHING;\n"
        "UPDATE depts SET id = 10 WHERE id = 1 RETURNING id, name;\n"
        "SELECT 'after_upd_cascade', id, name, dept_id, mgr_dept FROM emps ORDER BY id;\n"
        "DELETE FROM depts WHERE id = 2 RETURNING id, name;\n"
        "SELECT 'after_del_cascade', id, name, dept_id, mgr_dept FROM emps ORDER BY id;\n"
        "UPDATE emps SET age = 35 WHERE id = 1 RETURNING id, name, age;\n"
        "DELETE FROM emps WHERE id = 1 RETURNING id, name;\n"))

      ;; Verify CHECK & FK RESTRICT reject invalid DML
      (define-values (chk-fail-ok _w2a_co chk-err)
        (run-cmd-out (path->string cli-path) ":memory:"
                     "CREATE TABLE t (x INT CHECK (x > 0)); INSERT INTO t VALUES (-5);"))
      (check-true "CHECK constraint rejects violating INSERT"
                  (and (not chk-fail-ok) (regexp-match? #rx"CHECK constraint failed" chk-err))
                  chk-err)
      (define-values (fk-fail-ok _w2a_fo fk-err)
        (run-cmd-out (path->string cli-path) ":memory:"
                     "PRAGMA foreign_keys = ON; CREATE TABLE p(id INTEGER PRIMARY KEY); CREATE TABLE c(pid INT REFERENCES p(id) ON DELETE RESTRICT); INSERT INTO p VALUES (1); INSERT INTO c VALUES (1); DELETE FROM p WHERE id = 1;"))
      (check-true "FOREIGN KEY ON DELETE RESTRICT blocks parent delete"
                  (and (not fk-fail-ok) (regexp-match? #rx"FOREIGN KEY constraint failed" fk-err))
                  fk-err)

      ;; 9.3 Window Functions (OVER with PARTITION BY, ORDER BY, ROWS/RANGE, compound exprs, GROUP BY + window)
      (check-diff-arg
       "Window functions (ROW_NUMBER, RANK, DENSE_RANK, NTILE, LAG, LEAD, FIRST/LAST/NTH_VALUE, running aggs)"
       (string-append
        "CREATE TABLE w (id INTEGER PRIMARY KEY, grp TEXT, val INT);\n"
        "INSERT INTO w VALUES (1,'a',10),(2,'a',20),(3,'a',20),(4,'a',40),(5,'b',5),(6,'b',15),(7,'b',25);\n"
        "SELECT id, grp, val, "
        "  ROW_NUMBER() OVER (PARTITION BY grp ORDER BY val, id), "
        "  RANK() OVER (PARTITION BY grp ORDER BY val), "
        "  DENSE_RANK() OVER (PARTITION BY grp ORDER BY val), "
        "  NTILE(2) OVER (PARTITION BY grp ORDER BY id), "
        "  LAG(val, 1, -1) OVER (PARTITION BY grp ORDER BY id), "
        "  LEAD(val, 1, -1) OVER (PARTITION BY grp ORDER BY id), "
        "  FIRST_VALUE(val) OVER (PARTITION BY grp ORDER BY id), "
        "  LAST_VALUE(val) OVER (PARTITION BY grp ORDER BY id ROWS BETWEEN UNBOUNDED PRECEDING AND UNBOUNDED FOLLOWING), "
        "  NTH_VALUE(val, 2) OVER (PARTITION BY grp ORDER BY id ROWS BETWEEN UNBOUNDED PRECEDING AND UNBOUNDED FOLLOWING), "
        "  SUM(val) OVER (PARTITION BY grp ORDER BY val), "
        "  SUM(val) OVER (PARTITION BY grp ORDER BY id ROWS BETWEEN 1 PRECEDING AND 1 FOLLOWING), "
        "  val - LAG(val, 1, 0) OVER (PARTITION BY grp ORDER BY id) "
        "FROM w ORDER BY id;\n"
        "SELECT grp, SUM(val) AS s, RANK() OVER (ORDER BY SUM(val) DESC), "
        "  SUM(SUM(val)) OVER (ORDER BY grp) FROM w GROUP BY grp ORDER BY grp;\n"))

      ;; 9.4 Triggers (BEFORE/AFTER, OLD/NEW, UPDATE OF, WHEN, RAISE IGNORE/ABORT/ROLLBACK)
      (check-diff-arg
       "CREATE/DROP TRIGGER (BEFORE/AFTER, OLD/NEW, UPDATE OF, WHEN, RAISE IGNORE)"
       (string-append
        "CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT, qty INT);\n"
        "CREATE TABLE audit (ev TEXT, old_q INT, new_q INT);\n"
        "CREATE TRIGGER trg_skip_zero BEFORE INSERT ON items WHEN NEW.qty = 0 BEGIN SELECT RAISE(IGNORE); END;\n"
        "CREATE TRIGGER trg_after_ins AFTER INSERT ON items BEGIN INSERT INTO audit VALUES ('INS:' || NEW.name, NULL, NEW.qty); END;\n"
        "CREATE TRIGGER trg_after_upd AFTER UPDATE OF qty ON items BEGIN INSERT INTO audit VALUES ('UPD:' || NEW.name, OLD.qty, NEW.qty); END;\n"
        "CREATE TRIGGER trg_after_del AFTER DELETE ON items BEGIN INSERT INTO audit VALUES ('DEL:' || OLD.name, OLD.qty, NULL); END;\n"
        "INSERT INTO items VALUES (1, 'apple', 10), (2, 'zero', 0), (3, 'pear', 5);\n"
        "UPDATE items SET name = 'green_apple' WHERE id = 1;\n"
        "UPDATE items SET qty = 15 WHERE id = 1;\n"
        "DELETE FROM items WHERE id = 3;\n"
        "SELECT 'items', id, name, qty FROM items ORDER BY id;\n"
        "SELECT 'audit', ev, old_q, new_q FROM audit ORDER BY rowid;\n"
        "SELECT 'trigs', type, name, tbl_name FROM sqlite_master WHERE type = 'trigger' ORDER BY name;\n"
        "DROP TRIGGER trg_after_del;\n"
        "SELECT 'after_drop', count(*) FROM sqlite_master WHERE type = 'trigger';\n"))

      ;; Trigger RAISE(ABORT) & RAISE(ROLLBACK) & persistence across CoW file DB reopen
      (define trig-db (path->string (build-path tmp "trig_persist.db")))
      (define-values (tr-ok1 _w2a_to1 tr-err1)
        (run-cmd-out (path->string cli-path) trig-db
                     "CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT); CREATE TABLE log (m TEXT); CREATE TRIGGER tr_ins AFTER INSERT ON t BEGIN INSERT INTO log VALUES ('+' || NEW.v); END; CREATE TRIGGER tr_bad BEFORE INSERT ON t WHEN NEW.v = 'bad' BEGIN SELECT RAISE(ABORT, 'bad blocked'); END; INSERT INTO t VALUES (1, 'one');"))
      (check-true "Create trigger on CoW file DB succeeds" tr-ok1 tr-err1)
      (define tr-reopen-out
        (run-cli-arg-sql (path->string cli-path) trig-db
                         "INSERT INTO t VALUES (2, 'two'); SELECT m FROM log ORDER BY m;"))
      (check-equal "Triggers persist across CoW file DB close/reopen and fire on new DML"
                   tr-reopen-out "+one\n+two")
      (define-values (tr-abort-ok _w2a_tao tr-abort-err)
        (run-cmd-out (path->string cli-path) trig-db
                     "INSERT INTO t VALUES (3, 'bad');"))
      (check-true "Trigger RAISE(ABORT, 'bad blocked') aborts DML with message"
                  (and (not tr-abort-ok) (regexp-match? #rx"bad blocked" tr-abort-err))
                  tr-abort-err)

      ;; 9.5 CREATE TEMP TABLE & ATTACH / DETACH DATABASE
      (check-diff-arg
       "CREATE TEMP TABLE (shadowing main) & ATTACH/DETACH DATABASE (cross-DB JOIN & INSERT SELECT)"
       (string-append
        "CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT);\n"
        "INSERT INTO t VALUES (1, 'main_a'), (2, 'main_b');\n"
        "CREATE TEMP TABLE t (id INTEGER PRIMARY KEY, tag TEXT);\n"
        "INSERT INTO t VALUES (99, 'temp_shadow');\n"
        "SELECT 'unqual', id, tag FROM t;\n"
        "SELECT 'main', id, v FROM main.t ORDER BY id;\n"
        "SELECT 'temp', id, tag FROM temp.t;\n"
        "DROP TABLE temp.t;\n"
        "SELECT 'restored', id, v FROM t ORDER BY id;\n"
        "ATTACH DATABASE ':memory:' AS aux;\n"
        "CREATE TABLE aux.u (id INTEGER PRIMARY KEY, label TEXT);\n"
        "INSERT INTO aux.u SELECT id, upper(v) FROM main.t;\n"
        "SELECT 'cross_join', m.id, m.v, a.label FROM main.t m JOIN aux.u a ON m.id = a.id ORDER BY m.id;\n"
        "DETACH DATABASE aux;\n"))

      ;; 9.6 Transactional DDL (BEGIN ... CREATE/ALTER/RENAME/DROP ... ROLLBACK & SAVEPOINT)
      (check-diff-arg
       "Transactional DDL (CREATE, ALTER ADD COLUMN, ALTER RENAME TO, DROP -> ROLLBACK & SAVEPOINT)"
       (string-append
        "CREATE TABLE keep_me (id INTEGER PRIMARY KEY, v TEXT);\n"
        "CREATE INDEX idx_keep_v ON keep_me(v);\n"
        "INSERT INTO keep_me VALUES (1, 'alpha'), (2, 'beta');\n"
        "BEGIN;\n"
        "CREATE TABLE ephemeral (x INT);\n"
        "INSERT INTO ephemeral VALUES (100);\n"
        "ALTER TABLE keep_me ADD COLUMN extra INT DEFAULT 7;\n"
        "ALTER TABLE keep_me RENAME TO renamed_me;\n"
        "INSERT INTO renamed_me VALUES (3, 'gamma', 9);\n"
        "SELECT 'in_tx', id, v, extra FROM renamed_me ORDER BY id;\n"
        "DROP TABLE renamed_me;\n"
        "ROLLBACK;\n"
        "SELECT 'after_rb', id, v FROM keep_me ORDER BY id;\n"
        "SELECT 'after_rb_idx', name, tbl_name FROM sqlite_master WHERE type='index' AND tbl_name='keep_me';\n"
        "SELECT 'after_rb_tbls', name FROM sqlite_master WHERE type='table' ORDER BY name;\n"
        "BEGIN;\n"
        "SAVEPOINT sp1;\n"
        "CREATE TABLE sp_tbl (k INT);\n"
        "INSERT INTO sp_tbl VALUES (1);\n"
        "ROLLBACK TO sp1;\n"
        "RELEASE sp1;\n"
        "COMMIT;\n"
        "SELECT 'after_sp_tbls', name FROM sqlite_master WHERE type='table' ORDER BY name;\n"))

      ;; 9.7 VACUUM (real CoW file shrink & tx rejection) & PRAGMA synchronous/fullfsync
      (define vac-db (path->string (build-path tmp "vac_shrink.db")))
      (run-cli-arg-sql (path->string cli-path) vac-db
                       (string-append
                        "CREATE TABLE bloat (id INTEGER PRIMARY KEY, pad BLOB);\n"
                        "INSERT INTO bloat WITH RECURSIVE c(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM c WHERE x < 800) "
                        "SELECT x, zeroblob(1500) FROM c;\n"
                        "DELETE FROM bloat WHERE id > 5;\n"))
      (define vac-sz-before (file-size vac-db))
      (run-cli-arg-sql (path->string cli-path) vac-db "VACUUM;")
      (define vac-sz-after (file-size vac-db))
      (check-true "VACUUM shrinks CoW database file by > 5x"
                  (< (* vac-sz-after 5) vac-sz-before)
                  (format "before=~a after=~a" vac-sz-before vac-sz-after))
      (check-equal "VACUUM preserves all surviving rows"
                   (run-cli-arg-sql (path->string cli-path) vac-db "SELECT count(*), min(id), max(id) FROM bloat;")
                   "5|1|5")
      (define-values (vac-tx-ok _w2a_vto vac-tx-err)
        (run-cmd-out (path->string cli-path) vac-db "BEGIN; VACUUM;"))
      (check-true "VACUUM inside active transaction rejected cleanly"
                  (and (not vac-tx-ok) (regexp-match? #rx"cannot VACUUM" vac-tx-err))
                  vac-tx-err)
      (check-equal "PRAGMA synchronous = EXTRA and PRAGMA fullfsync round-trip"
                   (run-cli-arg-sql (path->string cli-path) vac-db
                                    "PRAGMA synchronous = EXTRA; PRAGMA synchronous; PRAGMA fullfsync; PRAGMA fullfsync = OFF; PRAGMA synchronous;")
                   "3\n1\n2")

      ;; 9.8 Pre-step sqlite3_column_count() via FFI on SELECT *, VALUES, PRAGMA, INSERT RETURNING *
      (define fn-open    (get-ffi-obj "sqlite3_open"         lib (_fun _string (p : (_ptr o _pointer)) -> (rc : _int) -> (values rc p))))
      (define fn-close   (get-ffi-obj "sqlite3_close"        lib (_fun _pointer -> _int)))
      (define fn-exec    (get-ffi-obj "sqlite3_exec"         lib (_fun _pointer _string _pointer _pointer _pointer -> _int)))
      (define fn-prep    (get-ffi-obj "sqlite3_prepare_v2"   lib (_fun _pointer _string _int (s : (_ptr o _pointer)) _pointer -> (rc : _int) -> (values rc s))))
      (define fn-ccount  (get-ffi-obj "sqlite3_column_count" lib (_fun _pointer -> _int)))
      (define fn-fin     (get-ffi-obj "sqlite3_finalize"     lib (_fun _pointer -> _int)))
      (define-values (orc cdb) (fn-open ":memory:"))
      (check-equal "sqlite3_open(:memory:) for column_count checks" orc 0)
      (fn-exec cdb "CREATE TABLE cc (a INT, b TEXT, c REAL);" #f #f #f)
      (for ([pair (in-list '(("SELECT * FROM cc" . 3)
                             ("VALUES (1, 2, 3, 4)" . 4)
                             ("PRAGMA table_info(cc)" . 6)
                             ("INSERT INTO cc VALUES (1,'x',2.5) RETURNING *" . 3)))])
        (define-values (prc st) (fn-prep cdb (car pair) -1 #f))
        (define nc (if (and (= prc 0) st) (fn-ccount st) -1))
        (when st (fn-fin st))
        (check-equal (format "sqlite3_column_count() before step on ~a" (car pair)) nc (cdr pair)))
      (fn-close cdb)

      (printf "\n=== 10. Wave 2B Production Acceptance Suite (test_production) & SQL Extensions Suite (test_sql_ext) ===\n")
      (define prod-bin (build-path repo-root "build" "test_production"))
      (define-values (prod-mk-ok _prod-mo prod-mk-err)
        (parameterize ([current-directory repo-root])
          (run-cmd-out (find-executable-path "make") "test-production")))
      (check-true "make test-production compiles cleanly" prod-mk-ok prod-mk-err)
      (when prod-mk-ok
        (define-values (prod-ok prod-out prod-err) (run-cmd-out (path->string prod-bin)))
        (unless (string=? (string-trim prod-out) "")
          (display prod-out)
          (unless (string-suffix? prod-out "\n") (newline)))
        (check-true "test_production (11/11 production acceptance suites) PASSED"
                    (and prod-ok (regexp-match? #rx"11 passed, 0 failed" prod-out))
                    (format "out=~v err=~v" prod-out prod-err)))

      (for ([target '("test-read-paths" "test-write-paths" "test-integrity" "test-native-sim")])
        (define bin (build-path repo-root "build" (string-replace target "-" "_")))
        (define-values (built? _out err)
          (parameterize ([current-directory repo-root])
            (run-cmd-out (find-executable-path "make") target)))
        (check-true (format "make ~a" target) built? err)
        (when built?
          (define-values (ok? out err) (run-cmd-out (path->string bin)))
          (check-true target ok? (string-append out err))))

      (define volc-bin (build-path repo-root "build" "test_volcano"))
      (define-values (volc-mk-ok _volc-mo volc-mk-err)
        (parameterize ([current-directory repo-root])
          (run-cmd-out (find-executable-path "make") "test-volcano")))
      (check-true "make test-volcano compiles cleanly" volc-mk-ok volc-mk-err)
      (when volc-mk-ok
        (define-values (volc-ok volc-out volc-err) (run-cmd-out (path->string volc-bin)))
        (unless (string=? (string-trim volc-out) "")
          (display volc-out)
          (unless (string-suffix? volc-out "\n") (newline)))
        (check-true "test_volcano (all Volcano streaming suites) PASSED"
                    (and volc-ok (regexp-match? #px"([0-9]+)/\\1 suites passed, 0 failed" volc-out))
                    (format "out=~v err=~v" volc-out volc-err)))

      (define ext-bin (build-path repo-root "build" "test_sql_ext"))
      (define-values (ext-mk-ok _ext-mo ext-mk-err)
        (parameterize ([current-directory repo-root])
          (run-cmd-out (find-executable-path "make") "test-sql-ext")))
      (check-true "make test-sql-ext compiles cleanly" ext-mk-ok ext-mk-err)
      (when ext-mk-ok
        (define-values (ext-ok ext-out ext-err) (run-cmd-out (path->string ext-bin)))
        (unless (string=? (string-trim ext-out) "")
          (display ext-out)
          (unless (string-suffix? ext-out "\n") (newline)))
        (check-true "test_sql_ext SQL extension tests passed"
                    (and ext-ok (regexp-match? #rx"0 failed" ext-out))
                    (format "out=~v err=~v" ext-out ext-err)))

      (printf "\nFull MVCC SQLite Summary: ~a passed, ~a failed\n" pass-count fail-count)
      (values pass-count fail-count))
    (lambda ()
      (delete-directory/files tmp #:must-exist? #f))))

(module+ main
  (define-values (p f) (run-sqlite-full-tests))
  (unless (zero? f) (exit 1)))
