#lang racket/base

;; Deterministic Concurrency, Secondary-Index SSI, B+Tree Rebalance & Crash-Recovery
;; Simulation Suite (`tests/test-sqlite-sim.rkt`).
;;
;; Covers P2/P3 verification requirements from `sqlite/TODO.md`:
;;   1. Multi-connection concurrent SQL read/write SSI simulation:
;;      - Concurrent snapshot readers across 50 committed writes (0 read conflicts)
;;      - Same-table & cross-table write-skew detection (`BEGIN CONCURRENT` -> 'conflict)
;;      - Primary-key phantom range insert detection (`BETWEEN 10 AND 20` -> 'conflict, disjoint commits)
;;      - Secondary-index `CREATE [UNIQUE] INDEX` CoW `kbtree` lookups (`EXPLAIN QUERY PLAN`
;;        confirming `USING INDEX` vs `USING INTEGER PRIMARY KEY` vs `SCAN`), `UNIQUE` enforcement,
;;        secondary-index SSI phantom conflict detection, `kbtree-verify-invariants`, and differential
;;        parity against `/usr/bin/sqlite3 3.51.0`
;;      - Delete-rebalance verification: insert 300 & 1500 SQL rows (height 2 & 3 B+Trees), delete
;;        down to 10 rows, verify `btree-height == 1`, `btree-leaf-count == 1`, and
;;        `btree-verify-invariants == #t` on the underlying Bedrock `DbEngine` table tree
;;        (plus secondary-index `kbtree` rebalance invariants!)
;;   2. Exhaustive SQL-level crash-recovery simulation over `make-virtual-disk`:
;;      - Normal commit 12-byte torn `CowMetaHdr` crash -> exact recovery to previous tx
;;      - Mid-CoW-page 12-byte torn write -> uncommitted pages ignored, exact recovery
;;      - Pre-meta-flip crash after dirty pages written -> uncommitted pages ignored
;;      - Compaction & file truncation (`PRAGMA wal_checkpoint;` + `sql-checkpoint`):
;;        40 UPDATEs on 5 rows -> CoW vacuum & file shrinkage -> reopen & exact verification
;;      - Exhaustive crash DURING two-phase CoW vacuum (`PRAGMA wal_checkpoint;`) at every write
;;        (both clean I/O error AND 12-byte torn partial write), plus explicit 12-byte torn
;;        meta-slot overlays at EVERY phase transition -> fresh reopen recovers exact dataset!
;;      - Post-checkpoint writes (INSERT/UPDATE/DELETE) + reopen verification
;;   3. Deterministic Strict Serializability Verification (`actor/sim.rkt` + `check-mvcc-serializable`):
;;      - Cooperative multi-connection SQL execution driven by `actor/sim.rkt` (`sim-spawn!` / `sim-suspend!`)
;;      - 15 deterministic seeds by default (--seeds N) interleaving read-only audits, point-transfers, and
;;        range-scan conditional inserts -> EVERY seed passes strict `check-mvcc-serializable`
;;        with exact invariant conservation!

(require racket/bytes
         racket/format
         racket/list
         racket/match
         racket/port
         racket/string
         racket/system
         actor/sim
         sqlite/storage/btree
         sqlite/storage/kbtree
         sqlite/model-shims
         sqlite/sql-engine
         bedrock/testing)

(provide run-sqlite-sim-tests)

;; ============================================================================
;; Test Harness Helpers
;; ============================================================================

(define (expect-sql-code label expected-code thunk)
  (define got
    (with-handlers ([exn:fail:sql? (lambda (e) (exn:fail:sql-code e))])
      (thunk)
      'no-error))
  (check-equal label got expected-code))

(define (run-ref-sqlite3 sql)
  (define ref-sqlite (or (find-executable-path "sqlite3") "/usr/bin/sqlite3"))
  (define out (open-output-string))
  (define err (open-output-string))
  (define ok?
    (parameterize ([current-input-port (open-input-string (string-append sql "\n"))]
                   [current-output-port out]
                   [current-error-port err])
      (system* ref-sqlite ":memory:")))
  (unless ok?
    (error 'run-ref-sqlite3 "sqlite3 failed on:\n~a\nstderr:\n~a" sql (get-output-string err)))
  (string-trim (get-output-string out) #px"[\r\n]+"))

;; Deterministic LCG PRNG (reproducible across Racket versions & platforms)
(define (make-lcg seed)
  (define st (box (bitwise-and #xFFFFFFFF (+ (* seed 1103515245) 12345))))
  (lambda (bound)
    (define nxt (bitwise-and #x7FFFFFFF (+ (* (unbox st) 1103515245) 12345)))
    (set-box! st nxt)
    (if (<= bound 0) nxt (modulo (arithmetic-shift nxt -8) bound))))

;; ============================================================================
;; 1. Multi-Connection Concurrent SQL Read/Write SSI Simulation
;; ============================================================================

(define (test-concurrent-readers-vs-50-writes!)
  (printf "=== 1A. Concurrent Snapshot Readers vs 50 Committed Writes ===\n")
  (define c-writer (sql-open ":memory:"))
  (define c-r1 (sql-connect c-writer))
  (define c-r2 (sql-connect c-writer))
  (define c-r3 (sql-connect c-writer))

  (sql-exec c-writer "CREATE TABLE kv (id INTEGER PRIMARY KEY, val INTEGER);")
  (sql-exec c-writer "INSERT INTO kv VALUES (1, 100), (2, 200), (3, 300);")

  ;; Reader 1 pins snapshot at initial state (sum = 600)
  (sql-exec c-r1 "BEGIN;")
  (check-equal "Reader 1 sees initial snapshot sum = 600"
               (sql-exec c-r1 "SELECT SUM(val) FROM kv;") '((600)))

  ;; Writer commits 20 updates (+10 each = +200 -> sum = 800)
  (for ([i (in-range 20)])
    (define k (+ 1 (modulo i 3)))
    (sql-exec c-writer (format "UPDATE kv SET val = val + 10 WHERE id = ~a;" k)))

  ;; Reader 2 pins snapshot at mid-stream state (sum = 800)
  (sql-exec c-r2 "BEGIN;")
  (check-equal "Reader 2 sees mid-stream snapshot sum = 800"
               (sql-exec c-r2 "SELECT SUM(val) FROM kv;") '((800)))

  ;; Writer commits 30 more writes (20 updates +10 each, 10 inserts of 50 each -> +200 + 500 = 1500)
  (for ([i (in-range 20)])
    (define k (+ 1 (modulo i 3)))
    (sql-exec c-writer (format "UPDATE kv SET val = val + 10 WHERE id = ~a;" k)))
  (for ([i (in-range 10)])
    (sql-exec c-writer (format "INSERT INTO kv VALUES (~a, 50);" (+ 100 i))))

  ;; Reader 3 pins snapshot at final state (sum = 1500, count = 13)
  (sql-exec c-r3 "BEGIN;")

  ;; Verify all 3 old & new readers still observe their exact immutable snapshots!
  (check-equal "Reader 1 STILL sees exact snapshot (count=3, sum=600) after 50 writes"
               (sql-exec c-r1 "SELECT COUNT(*), SUM(val) FROM kv;") '((3 600)))
  (check-equal "Reader 2 STILL sees exact snapshot (count=3, sum=800) after 50 writes"
               (sql-exec c-r2 "SELECT COUNT(*), SUM(val) FROM kv;") '((3 800)))
  (check-equal "Reader 3 sees exact final state (count=13, sum=1500)"
               (sql-exec c-r3 "SELECT COUNT(*), SUM(val) FROM kv;") '((13 1500)))

  ;; All 3 readers commit cleanly with ZERO conflicts!
  (sql-exec c-r1 "COMMIT;")
  (sql-exec c-r2 "COMMIT;")
  (sql-exec c-r3 "COMMIT;")
  (define st (sql-db-stats c-writer))
  (check-equal "Zero read conflicts across 50 concurrent writes" (hash-ref st 'conflicts) 0)
  (check-true "Total commits >= 51" (>= (hash-ref st 'commits) 51))

  (sql-close c-r1)
  (sql-close c-r2)
  (sql-close c-r3)
  (sql-close c-writer))

(define (test-write-skew-and-phantoms!)
  (printf "\n=== 1B. Write-Skew (Same-Table & Cross-Table) & Phantom Range SSI ===\n")
  (define c1 (sql-open ":memory:"))
  (define c2 (sql-connect c1))

  ;; 1. Same-table two-row write skew (classic on-call doctors anomaly)
  (sql-exec c1 "CREATE TABLE doctors (id INTEGER PRIMARY KEY, on_call INTEGER);")
  (sql-exec c1 "INSERT INTO doctors VALUES (1, 1), (2, 1);")
  (sql-exec c1 "BEGIN CONCURRENT;")
  (sql-exec c2 "BEGIN CONCURRENT;")
  (check-equal "Same-table write-skew: c1 reads doc 2 on_call"
               (sql-exec c1 "SELECT on_call FROM doctors WHERE id = 2;") '((1)))
  (check-equal "Same-table write-skew: c2 reads doc 1 on_call"
               (sql-exec c2 "SELECT on_call FROM doctors WHERE id = 1;") '((1)))
  (sql-exec c1 "UPDATE doctors SET on_call = 0 WHERE id = 1;")
  (sql-exec c2 "UPDATE doctors SET on_call = 0 WHERE id = 2;")
  (sql-exec c1 "COMMIT;")
  (expect-sql-code "Same-table write-skew: c2 COMMIT aborted with 'conflict"
                   'conflict
                   (lambda () (sql-exec c2 "COMMIT;")))
  (check-equal "Same-table write-skew invariant preserved (1 doctor still on call)"
               (sql-exec c1 "SELECT SUM(on_call) FROM doctors;") '((1)))

  ;; 2. Cross-table write skew across two SQL tables (acct_a & acct_b)
  (sql-exec c1 "CREATE TABLE acct_a (id INTEGER PRIMARY KEY, bal INTEGER);")
  (sql-exec c1 "CREATE TABLE acct_b (id INTEGER PRIMARY KEY, bal INTEGER);")
  (sql-exec c1 "INSERT INTO acct_a VALUES (1, 100);")
  (sql-exec c1 "INSERT INTO acct_b VALUES (1, 100);")
  (sql-exec c1 "BEGIN CONCURRENT;")
  (sql-exec c2 "BEGIN CONCURRENT;")
  ;; Each checks the OTHER table has >= 100 before withdrawing 100 from its own table!
  (check-equal "Cross-table write-skew: c1 checks acct_b"
               (sql-exec c1 "SELECT bal FROM acct_b WHERE id = 1;") '((100)))
  (check-equal "Cross-table write-skew: c2 checks acct_a"
               (sql-exec c2 "SELECT bal FROM acct_a WHERE id = 1;") '((100)))
  (sql-exec c1 "UPDATE acct_a SET bal = 0 WHERE id = 1;")
  (sql-exec c2 "UPDATE acct_b SET bal = 0 WHERE id = 1;")
  (sql-exec c1 "COMMIT;")
  (expect-sql-code "Cross-table write-skew: c2 COMMIT aborted with 'conflict"
                   'conflict
                   (lambda () (sql-exec c2 "COMMIT;")))
  (check-equal "Cross-table write-skew invariant preserved (acct_a + acct_b == 100)"
               (sql-exec c1 "SELECT (SELECT bal FROM acct_a WHERE id=1) + (SELECT bal FROM acct_b WHERE id=1);")
               '((100)))

  ;; 3. Phantom range insert (`WHERE id BETWEEN 10 AND 20` -> 'conflict; id = 50 commits cleanly)
  (sql-exec c1 "CREATE TABLE events (id INTEGER PRIMARY KEY, amt INTEGER);")
  (sql-exec c1 "INSERT INTO events VALUES (1, 10), (12, 100), (30, 50);")

  ;; 3a. Conflicting phantom inside [10, 20]
  (sql-exec c1 "BEGIN CONCURRENT;")
  (sql-exec c2 "BEGIN CONCURRENT;")
  (check-equal "Phantom test: c1 scans id BETWEEN 10 AND 20"
               (sql-exec c1 "SELECT COUNT(*), SUM(amt) FROM events WHERE id BETWEEN 10 AND 20;")
               '((1 100)))
  (sql-exec c2 "INSERT INTO events VALUES (15, 250);")
  (sql-exec c2 "COMMIT;")
  (sql-exec c1 "INSERT INTO events VALUES (18, 300);")
  (expect-sql-code "Phantom range insert inside [10, 20] triggers 'conflict"
                   'conflict
                   (lambda () (sql-exec c1 "COMMIT;")))

  ;; 3b. Disjoint insert at id = 50 (outside [10, 20]) commits cleanly!
  (sql-exec c1 "BEGIN CONCURRENT;")
  (sql-exec c2 "BEGIN CONCURRENT;")
  (check-equal "Disjoint range test: c1 scans id BETWEEN 10 AND 20"
               (sql-exec c1 "SELECT COUNT(*) FROM events WHERE id BETWEEN 10 AND 20;")
               '((2)))
  (sql-exec c2 "INSERT INTO events VALUES (50, 999);")
  (sql-exec c2 "COMMIT;")
  (sql-exec c1 "INSERT INTO events VALUES (19, 350);")
  (sql-exec c1 "COMMIT;")
  (check-equal "Disjoint id=50 and id=19 BOTH committed cleanly"
               (sql-exec c1 "SELECT id, amt FROM events WHERE id IN (19, 50) ORDER BY id;")
               '((19 350) (50 999)))

  (sql-close c2)
  (sql-close c1))

(define (test-secondary-indexes-and-ssi!)
  (printf "\n=== 1C. Secondary-Index CoW kbtree, EXPLAIN QUERY PLAN, UNIQUE, SSI & sqlite3 Diff ===\n")
  (define c1 (sql-open ":memory:"))
  (define c2 (sql-connect c1))

  (sql-exec c1 "CREATE TABLE products (id INTEGER PRIMARY KEY, sku TEXT, price REAL, category TEXT);")
  (sql-exec c1 "CREATE UNIQUE INDEX idx_sku ON products (sku);")
  (sql-exec c1 "CREATE INDEX idx_price ON products (price);")
  (sql-exec c1 "CREATE INDEX idx_cat_desc ON products (category, price DESC);")

  (sql-exec c1 "INSERT INTO products VALUES
                  (1, 'SKU-01', 9.5,  'books'),
                  (2, 'SKU-02', 15.0, 'books'),
                  (3, 'SKU-03', 22.5, 'toys'),
                  (4, 'SKU-04', 18.0, 'books'),
                  (5, 'SKU-05', 45.0, 'tech'),
                  (6, NULL,     12.0, 'toys'),
                  (7, NULL,     25.0, 'tech');")

  ;; 1. Verify EXPLAIN QUERY PLAN reports USING INDEX vs INTEGER PRIMARY KEY vs SCAN!
  (define qp-idx-eq (sql-exec-formatted c1 "EXPLAIN QUERY PLAN SELECT id, sku FROM products WHERE sku = 'SKU-03';"))
  (check-true "EXPLAIN QUERY PLAN uses idx_sku for sku = 'SKU-03'"
              (regexp-match? #rx"SEARCH products USING INDEX idx_sku" qp-idx-eq)
              qp-idx-eq)
  (define qp-idx-rng (sql-exec-formatted c1 "EXPLAIN QUERY PLAN SELECT id, price FROM products WHERE price BETWEEN 10.0 AND 25.0;"))
  (check-true "EXPLAIN QUERY PLAN uses idx_price for price BETWEEN 10.0 AND 25.0"
              (regexp-match? #rx"SEARCH products USING INDEX idx_price" qp-idx-rng)
              qp-idx-rng)
  (define qp-pk (sql-exec-formatted c1 "EXPLAIN QUERY PLAN SELECT sku FROM products WHERE id = 2;"))
  (check-true "EXPLAIN QUERY PLAN uses INTEGER PRIMARY KEY for id = 2"
              (regexp-match? #rx"SEARCH products USING INTEGER PRIMARY KEY" qp-pk)
              qp-pk)
  (define qp-scan (sql-exec-formatted c1 "EXPLAIN QUERY PLAN SELECT id FROM products WHERE sku LIKE '%03%';"))
  (check-true "EXPLAIN QUERY PLAN reports SCAN products for non-indexable LIKE"
              (regexp-match? #rx"SCAN products" qp-scan)
              qp-scan)

  ;; 2. Verify point lookup, range scan, and composite index queries return exact rows
  (check-equal "Secondary UNIQUE index point lookup sku = 'SKU-04'"
               (sql-exec c1 "SELECT id, price FROM products WHERE sku = 'SKU-04';")
               '((4 18.0)))
  (check-equal "Secondary index range scan price BETWEEN 12.0 AND 22.5"
               (sql-exec c1 "SELECT id, price FROM products WHERE price BETWEEN 12.0 AND 22.5 ORDER BY price, id;")
               '((6 12.0) (2 15.0) (4 18.0) (3 22.5)))
  (check-equal "Composite index lookup category = 'books' AND price = 18.0"
               (sql-exec c1 "SELECT id, sku FROM products WHERE category = 'books' AND price = 18.0;")
               '((4 "SKU-04")))

  ;; 3. Verify UNIQUE constraint enforcement (duplicate rejected, NULLs allowed, OR REPLACE cleans old key!)
  (expect-sql-code "Duplicate UNIQUE INDEX sku raises 'constraint"
                   'constraint
                   (lambda () (sql-exec c1 "INSERT INTO products VALUES (8, 'SKU-02', 99.0, 'books');")))
  (sql-exec c1 "INSERT OR IGNORE INTO products VALUES (8, 'SKU-02', 99.0, 'books');")
  (check-equal "INSERT OR IGNORE kept original row 2 for 'SKU-02'"
               (sql-exec c1 "SELECT id, price FROM products WHERE sku = 'SKU-02';")
               '((2 15.0)))
  (sql-exec c1 "INSERT OR REPLACE INTO products VALUES (2, 'SKU-02', 16.5, 'books');")
  (check-equal "INSERT OR REPLACE updated both primary row & idx_price kbtree"
               (sql-exec c1 "SELECT id, price FROM products WHERE price = 15.0;")
               '())
  (check-equal "INSERT OR REPLACE new price visible via idx_price"
               (sql-exec c1 "SELECT id, sku FROM products WHERE price = 16.5;")
               '((2 "SKU-02")))

  ;; 4. Concurrent UNIQUE INDEX insert SSI conflict!
  (sql-exec c1 "BEGIN CONCURRENT;")
  (sql-exec c2 "BEGIN CONCURRENT;")
  (sql-exec c1 "INSERT INTO products VALUES (20, 'SKU-RACE', 30.0, 'tech');")
  (sql-exec c2 "INSERT INTO products VALUES (21, 'SKU-RACE', 31.0, 'tech');")
  (sql-exec c1 "COMMIT;")
  (expect-sql-code "Concurrent duplicate UNIQUE INDEX insert triggers SSI 'conflict"
                   'conflict
                   (lambda () (sql-exec c2 "COMMIT;")))
  (check-equal "Only winning tx's UNIQUE key committed"
               (sql-exec c1 "SELECT id, price FROM products WHERE sku = 'SKU-RACE';")
               '((20 30.0)))

  ;; 5. Secondary-index range scan phantom SSI conflict (and disjoint non-conflict!)
  (sql-exec c1 "BEGIN CONCURRENT;")
  (sql-exec c2 "BEGIN CONCURRENT;")
  (check-equal "Secondary-index SSI: c1 scans price BETWEEN 100.0 AND 200.0"
               (sql-exec c1 "SELECT COUNT(*) FROM products WHERE price BETWEEN 100.0 AND 200.0;")
               '((0)))
  (sql-exec c2 "INSERT INTO products VALUES (30, 'SKU-30', 150.0, 'pro');")
  (sql-exec c2 "COMMIT;")
  (sql-exec c1 "INSERT INTO products VALUES (31, 'SKU-31', 120.0, 'pro');")
  (expect-sql-code "Secondary-index phantom insert inside [100, 200] triggers 'conflict"
                   'conflict
                   (lambda () (sql-exec c1 "COMMIT;")))

  ;; Disjoint secondary-index range: c2 inserts price=500.0 (outside [100, 200]) -> c1 commits!
  (sql-exec c1 "BEGIN CONCURRENT;")
  (sql-exec c2 "BEGIN CONCURRENT;")
  (check-equal "Disjoint secondary-index SSI: c1 scans price BETWEEN 100.0 AND 200.0"
               (sql-exec c1 "SELECT COUNT(*) FROM products WHERE price BETWEEN 100.0 AND 200.0;")
               '((1)))
  (sql-exec c2 "INSERT INTO products VALUES (32, 'SKU-32', 500.0, 'pro');")
  (sql-exec c2 "COMMIT;")
  (sql-exec c1 "INSERT INTO products VALUES (33, 'SKU-33', 125.0, 'pro');")
  (sql-exec c1 "COMMIT;")
  (check-equal "Disjoint secondary-index range insert committed cleanly"
               (sql-exec c1 "SELECT id, price FROM products WHERE price BETWEEN 100.0 AND 200.0 ORDER BY price;")
               '((33 125.0) (30 150.0)))

  ;; 6. Verify Bedrock kbtree structural invariants on ALL 3 secondary indexes!
  (with-sqlite-model-shims
   (lambda ()
     (check-true "kbtree-verify-invariants holds on idx_sku"
                 (kbtree-verify-invariants (sql-index-kbtree c1 "idx_sku")))
     (check-true "kbtree-verify-invariants holds on idx_price"
                 (kbtree-verify-invariants (sql-index-kbtree c1 "idx_price")))
     (check-true "kbtree-verify-invariants holds on idx_cat_desc"
                 (kbtree-verify-invariants (sql-index-kbtree c1 "idx_cat_desc")))
     (define live-cnt (caar (sql-exec c1 "SELECT COUNT(*) FROM products;")))
     (check-equal (format "idx_price kbtree-count matches live table row count (~a)" live-cnt)
                  (kbtree-count (sql-index-kbtree c1 "idx_price")) live-cnt)))

  ;; 7. Differential comparison against `/usr/bin/sqlite3 3.51.0` for secondary-index scans!
  (define diff-sql
    "CREATE TABLE items (id INTEGER PRIMARY KEY, code TEXT, score REAL, grp TEXT);
     CREATE UNIQUE INDEX idx_code ON items (code);
     CREATE INDEX idx_score_desc ON items (score DESC);
     CREATE INDEX idx_grp_score ON items (grp, score);
     INSERT INTO items VALUES
       (1, 'A1', 10.5, 'x'), (2, 'A2', 20.0, 'x'), (3, 'B1', 15.0, 'y'),
       (4, 'B2', 20,   'y'), (5, 'C1', 5.25, 'x'), (6, NULL, 18.5, 'z'),
       (7, 'D1', 30.0, 'z'), (8, 'E1', NULL, 'x'), (9, 'F1', 15.0, 'x');
     UPDATE items SET score = 17.5 WHERE code = 'B1';
     DELETE FROM items WHERE code = 'C1';
     SELECT id, code, score, grp FROM items WHERE score BETWEEN 15 AND 20 ORDER BY score DESC, id ASC;")
  (define ref-out (run-ref-sqlite3 diff-sql))
  (define c-diff (sql-open ":memory:"))
  (define mod-out (string-trim (sql-exec-formatted c-diff diff-sql) #px"[\r\n]+"))
  (check-equal "Secondary-index range scan + UPDATE + DELETE matches /usr/bin/sqlite3 3.51.0"
               mod-out ref-out)
  ;; Also test DESC index open-ended range (`score > 15.0`) vs sqlite3!
  (define diff-sql-2
    "CREATE TABLE t (id INTEGER PRIMARY KEY, v INTEGER, s TEXT);
     CREATE INDEX iv ON t (v DESC);
     CREATE INDEX is_idx ON t (s);
     INSERT INTO t VALUES (1, -5, 'beta'), (2, 0, 'alpha'), (3, 10, 'gamma'),
                          (4, 15, 'beta'), (5, 20, 'delta'), (6, NULL, 'alpha');
     SELECT id, v, s FROM t WHERE v > 0 AND v <= 20 ORDER BY v DESC, id ASC;")
  (define c-diff2 (sql-open ":memory:"))
  (check-equal "DESC secondary-index half-open range scan matches /usr/bin/sqlite3 3.51.0"
               (string-trim (sql-exec-formatted c-diff2 diff-sql-2) #px"[\r\n]+")
               (run-ref-sqlite3 diff-sql-2))

  (sql-close c-diff2)
  (sql-close c-diff)
  (sql-close c2)
  (sql-close c1))

(define (test-btree-delete-rebalance!)
  (printf "\n=== 1D. Bedrock B+Tree & Secondary kbtree Delete-Rebalance Invariant Verification ===\n")
  (define c (sql-open ":memory:"))
  (sql-exec c "CREATE TABLE rebal (id INTEGER PRIMARY KEY, v INTEGER, tag TEXT);")
  (sql-exec c "CREATE INDEX idx_tag ON rebal (tag);")

  ;; Phase 1: Insert 300 SQL rows (in batches of 50) -> height >= 2 for the primary B+Tree and the kbtree.
  (for ([batch (in-range 6)])
    (define start (+ (* batch 50) 1))
    (define vals
      (string-join
       (for/list ([k (in-range start (+ start 50))])
         (format "(~a, ~a, 'tag-~a')" k (* k 10) (~r k #:min-width 4 #:pad-string "0")))
       ", "))
    (sql-exec c (format "INSERT INTO rebal VALUES ~a;" vals)))

  (with-sqlite-model-shims
   (lambda ()
     (define bt300 (sql-table-btree c "rebal"))
     (define kt300 (sql-index-kbtree c "idx_tag"))
     (check-equal "300 SQL rows: primary btree-count == 300" (btree-count bt300) 300)
     (check-true "300 SQL rows: primary btree-height >= 2" (>= (btree-height bt300) 2)
                 (format "height=~a" (btree-height bt300)))
     (check-true "300 SQL rows: primary btree-verify-invariants == #t" (btree-verify-invariants bt300))
     (check-equal "300 SQL rows: secondary idx_tag kbtree-count == 300" (kbtree-count kt300) 300)
     (check-true "300 SQL rows: secondary idx_tag kbtree-height >= 2" (>= (kbtree-height kt300) 2)
                 (format "height=~a" (kbtree-height kt300)))
     (check-true "300 SQL rows: secondary idx_tag kbtree-verify-invariants == #t" (kbtree-verify-invariants kt300))))

  ;; Phase 2: Insert 1200 MORE rows (total 1500 rows) -> the primary B+Tree reaches height 3.
  ;; Appends split full 64-row leaves in half, so ~47 leaves of ~32 rows need 2 internal levels.
  (for ([batch (in-range 6 30)])
    (define start (+ (* batch 50) 1))
    (define vals
      (string-join
       (for/list ([k (in-range start (+ start 50))])
         (format "(~a, ~a, 'tag-~a')" k (* k 10) (~r k #:min-width 4 #:pad-string "0")))
       ", "))
    (sql-exec c (format "INSERT INTO rebal VALUES ~a;" vals)))

  (with-sqlite-model-shims
   (lambda ()
     (define bt1500 (sql-table-btree c "rebal"))
     (check-equal "1500 SQL rows: primary btree-count == 1500" (btree-count bt1500) 1500)
     (check-equal "1500 SQL rows: primary btree-height == 3" (btree-height bt1500) 3)
     (check-true "1500 SQL rows: primary btree-verify-invariants == #t" (btree-verify-invariants bt1500))))

  ;; Phase 3: Delete 1490 rows (in batches of 50) leaving 10 rows -> height collapses 3 -> 1!
  (for ([start (in-range 11 1501 50)])
    (sql-exec c (format "DELETE FROM rebal WHERE id BETWEEN ~a AND ~a;" start (+ start 49))))

  (check-equal "After deleting 1490/1500 rows: SQL confirms 10 rows (id 1..10)"
               (sql-exec c "SELECT COUNT(*), MIN(id), MAX(id), SUM(v) FROM rebal;")
               '((10 1 10 550)))
  (with-sqlite-model-shims
   (lambda ()
     (define bt10 (sql-table-btree c "rebal"))
     (define kt10 (sql-index-kbtree c "idx_tag"))
     (check-equal "After deleting 1490/1500 rows: primary btree-count == 10" (btree-count bt10) 10)
     (check-equal "After deleting 1490/1500 rows: primary btree-height collapsed to 1" (btree-height bt10) 1)
     (check-equal "After deleting 1490/1500 rows: primary btree-leaf-count == 1" (btree-leaf-count bt10) 1)
     (check-true "After deleting 1490/1500 rows: primary btree-verify-invariants == #t" (btree-verify-invariants bt10))
     (check-equal "After deleting 1490/1500 rows: secondary idx_tag kbtree-count == 10" (kbtree-count kt10) 10)
     (check-equal "After deleting 1490/1500 rows: secondary idx_tag kbtree-height collapsed to 1" (kbtree-height kt10) 1)
     (check-equal "After deleting 1490/1500 rows: secondary idx_tag kbtree-leaf-count == 1" (kbtree-leaf-count kt10) 1)
     (check-true "After deleting 1490/1500 rows: secondary idx_tag kbtree-verify-invariants == #t" (kbtree-verify-invariants kt10))))

  (sql-close c))

;; ============================================================================
;; 2. Exhaustive SQL-Level Crash-Recovery Simulation over `make-virtual-disk`
;; ============================================================================

;; Construct a torn write of `torn-len` bytes at `offset` by overlaying the first
;; `torn-len` bytes from `after-bytes` onto `before-bytes`.
(define (make-torn-overlay before-bytes after-bytes offset torn-len)
  (define out (make-bytes (max (bytes-length before-bytes) (+ offset torn-len)) 0))
  (bytes-copy! out 0 before-bytes 0 (bytes-length before-bytes))
  (bytes-copy! out offset after-bytes offset (+ offset (min torn-len (- (bytes-length after-bytes) offset))))
  out)

(define (test-normal-commit-crashes!)
  (printf "\n=== 2A. Normal Commit Torn-Meta & Mid-CoW-Page Crash Recovery ===\n")

  ;; 1. Genuine 12-byte torn CowMetaHdr in alternating 4 KiB meta slot
  (define vd1 (make-virtual-disk))
  (define c1 (sql-open "torn_hdr.db" #:disk vd1))
  (sql-exec c1 "CREATE TABLE ledger (id INTEGER PRIMARY KEY, amt INTEGER);")
  (sql-exec c1 "INSERT INTO ledger VALUES (1, 400), (2, 600);")
  (sql-exec c1 "INSERT INTO ledger VALUES (3, 250);")
  (define pre-tx4 (vdisk-read-file-bytes vd1 "torn_hdr.db"))
  ;; Commit tx 4 normally, then tear whichever 4 KiB meta slot (0 or 4096) changed to 12 bytes!
  (sql-exec c1 "INSERT INTO ledger VALUES (4, 9999);")
  (define post-tx4 (vdisk-read-file-bytes vd1 "torn_hdr.db"))
  (sql-close c1)
  (define slot0-changed? (not (bytes=? (subbytes pre-tx4 0 4096) (subbytes post-tx4 0 4096))))
  (define changed-off (if slot0-changed? 0 4096))
  ;; Keep all of post-tx4's newly written CoW pages, but only 12 bytes of the new meta slot!
  (define torn-hdr-disk (bytes-copy post-tx4))
  (bytes-copy! torn-hdr-disk changed-off pre-tx4 changed-off (+ changed-off 4096))
  (bytes-copy! torn-hdr-disk changed-off post-tx4 changed-off (+ changed-off 12))
  (define vd1-rec (make-virtual-disk))
  (vdisk-write-file-bytes! vd1-rec "torn_hdr.db" torn-hdr-disk)
  (define c1-rec (sql-open "torn_hdr.db" #:disk vd1-rec))
  (check-equal "12-byte torn CowMetaHdr recovers exact pre-crash tx 3 (count=3, sum=1250)"
               (sql-exec c1-rec "SELECT COUNT(*), SUM(amt) FROM ledger;")
               '((3 1250)))
  (sql-close c1-rec)

  ;; 2. Mid-CoW-page 12-byte torn write during INSERT (`write-limit = 0`, `partial-len = 12`)
  (define vd2 (make-virtual-disk))
  (define c2 (sql-open "torn_cow.db" #:disk vd2))
  (sql-exec c2 "CREATE TABLE ledger (id INTEGER PRIMARY KEY, amt INTEGER);")
  (sql-exec c2 "INSERT INTO ledger VALUES (1, 100), (2, 200);")
  (sql-exec c2 "INSERT INTO ledger VALUES (3, 300);")
  (vdisk-set-crash-after-writes! vd2 0 12)
  (expect-sql-code "Mid-CoW-page 12-byte torn write raises 'disk-io"
                   'disk-io
                   (lambda () (sql-exec c2 "INSERT INTO ledger VALUES (4, 7777);")))
  (sql-close c2)
  (vdisk-reset-crash! vd2)
  (define c2-rec (sql-open "torn_cow.db" #:disk vd2))
  (check-equal "Mid-CoW-page 12-byte torn page ignored, recovers exact 3 rows (sum=600)"
               (sql-exec c2-rec "SELECT COUNT(*), SUM(amt) FROM ledger;")
               '((3 600)))
  (sql-close c2-rec)

  ;; 3. Crash after dirty data/catalog CoW pages written, right before meta flip (`write-limit = 2`)
  (define vd3 (make-virtual-disk))
  (define c3 (sql-open "pre_hdr_flip.db" #:disk vd3))
  (sql-exec c3 "PRAGMA synchronous = FULL;")
  (sql-exec c3 "CREATE TABLE ledger (id INTEGER PRIMARY KEY, amt INTEGER);")
  (sql-exec c3 "INSERT INTO ledger VALUES (1, 111), (2, 222);")
  (vdisk-set-crash-after-writes! vd3 2 #f)
  (expect-sql-code "Pre-meta-flip crash after dirty CoW pages raises 'disk-io"
                   'disk-io
                   (lambda () (sql-exec c3 "INSERT INTO ledger VALUES (3, 8888);")))
  (sql-close c3)
  (vdisk-reset-crash! vd3)
  (define c3-rec (sql-open "pre_hdr_flip.db" #:disk vd3))
  (check-equal "Uncommitted CoW pages before meta flip ignored, recovers exact 2 rows (sum=333)"
               (sql-exec c3-rec "SELECT COUNT(*), SUM(amt) FROM ledger;")
               '((2 333)))
  (sql-close c3-rec))

(define (test-checkpoint-compaction-and-truncation!)
  (printf "\n=== 2B. CoW Compaction & File Truncation (40 UPDATEs on 5 Rows) ===\n")
  (define vd (make-virtual-disk))
  (define db-path "ckpt_compact.db")
  (define c (sql-open db-path #:disk vd))

  (sql-exec c "CREATE TABLE accounts (id INTEGER PRIMARY KEY, bal INTEGER, label TEXT);")
  (sql-exec c "CREATE INDEX idx_bal ON accounts (bal);")
  (sql-exec c "INSERT INTO accounts VALUES
                 (1, 100, 'a'), (2, 200, 'b'), (3, 300, 'c'), (4, 400, 'd'), (5, 500, 'e');")

  ;; Run 40 UPDATE statements cycling across the 5 rows
  (for ([step (in-range 1 41)])
    (define k (+ 1 (modulo (- step 1) 5)))
    (sql-exec c (format "UPDATE accounts SET bal = bal + 5, label = 'v~a-step-~a' WHERE id = ~a;"
                        k step k)))

  (define expected-rows (sql-exec c "SELECT id, bal, label FROM accounts ORDER BY id;"))
  (define expected-sum  (sql-exec c "SELECT COUNT(*), SUM(bal) FROM accounts;"))
  (check-equal "40 UPDATEs (+5 each = +200) yield exact sum = 1700 on 5 rows"
               expected-sum '((5 1700)))

  (define stats-before (sql-db-stats c))
  (define wal-before (hash-ref stats-before 'wal-bytes))
  (define file-before (bytes-length (vdisk-read-file-bytes vd db-path)))
  (define fsyncs-before (hash-ref stats-before 'fsyncs))

  ;; Run SQL `PRAGMA wal_checkpoint;` (2-phase CoW vacuum + truncate)
  (define pragma-res (sql-exec c "PRAGMA wal_checkpoint;"))
  (check-true "PRAGMA wal_checkpoint returns (0 frames frames) with busy == 0"
              (and (= (length pragma-res) 1)
                   (= (first (car pragma-res)) 0)
                   (> (second (car pragma-res)) 0)
                   (= (second (car pragma-res)) (third (car pragma-res))))
              (format "got ~v" pragma-res))

  (define stats-after (sql-db-stats c))
  (define wal-after (hash-ref stats-after 'wal-bytes))
  (define file-after (bytes-length (vdisk-read-file-bytes vd db-path)))
  (define fsyncs-after (hash-ref stats-after 'fsyncs))

  (check-true (format "CoW dirty-bytes counter reset on checkpoint (~a B -> ~a B)" wal-before wal-after)
              (and (> wal-before 0) (= wal-after 0)))
  (check-true (format "Virtual-disk file compacted & truncated via sqlite_io_truncate (~a B -> ~a B)" file-before file-after)
              (< file-after file-before))
  (check-equal "sql-db-stats 'checkpoints incremented to 1" (hash-ref stats-after 'checkpoints) 1)
  (check-true "sql-db-stats 'fsyncs incremented by checkpoint" (> fsyncs-after fsyncs-before))
  (check-true "sql-db-stats exposes 'group-commits key" (hash-has-key? stats-after 'group-commits))

  ;; Close and reopen fresh from virtual disk — verify exact 5 final rows & rebuilt secondary index!
  (sql-close c)
  (define c2 (sql-open db-path #:disk vd))
  (check-equal "Reopened DB after PRAGMA wal_checkpoint recovers exact 5 final rows"
               (sql-exec c2 "SELECT id, bal, label FROM accounts ORDER BY id;")
               expected-rows)
  (define qp (sql-exec-formatted c2 "EXPLAIN QUERY PLAN SELECT id FROM accounts WHERE bal = 340;"))
  (check-true "Secondary index idx_bal survives checkpoint & reopen (EXPLAIN USING INDEX)"
              (regexp-match? #rx"SEARCH accounts USING INDEX idx_bal" qp)
              qp)
  (check-equal "Secondary index lookup after checkpoint reopen returns exact row"
               (sql-exec c2 "SELECT id, bal FROM accounts WHERE bal = 340;")
               '((3 340)))

  ;; Test programmatic `(sql-checkpoint c2)` + post-checkpoint writes + reopen!
  (sql-exec c2 "INSERT INTO accounts VALUES (6, 600, 'post-ckpt');")
  (sql-exec c2 "UPDATE accounts SET bal = bal + 100 WHERE id = 1;")
  (sql-exec c2 "DELETE FROM accounts WHERE id = 5;")
  (define compacted-bytes (sql-checkpoint c2))
  (check-true "Programmatic (sql-checkpoint c2) returns positive compacted byte length"
              (> compacted-bytes 0))
  (check-equal "sql-db-stats 'checkpoints == 1 on reopened DB after programmatic checkpoint"
               (hash-ref (sql-db-stats c2) 'checkpoints) 1)
  (sql-close c2)

  (define c3 (sql-open db-path #:disk vd))
  (check-equal "Post-checkpoint INSERT/UPDATE/DELETE persist cleanly across reopen"
               (sql-exec c3 "SELECT COUNT(*), SUM(bal) FROM accounts;")
               '((5 1860)))
  (sql-close c3))

(define (test-exhaustive-mid-checkpoint-crashes!)
  (printf "\n=== 2C. Exhaustive Crash During Two-Phase CoW PRAGMA wal_checkpoint (Every Write, Clean & 12B Torn) ===\n")
  ;; Build a rich golden pre-checkpoint disk image (DDL + DROP TABLE + secondary index + updates + deletes)
  (define master-vd (make-virtual-disk))
  (define db-path "ckpt_crash.db")
  (define cm (sql-open db-path #:disk master-vd))
  (sql-exec cm "CREATE TABLE scratch_drop (id INTEGER PRIMARY KEY, x INTEGER);")
  (sql-exec cm "INSERT INTO scratch_drop VALUES (1, 999);")
  (sql-exec cm "CREATE TABLE metrics (id INTEGER PRIMARY KEY, val INTEGER, grp TEXT);")
  (sql-exec cm "CREATE INDEX idx_grp ON metrics (grp);")
  (sql-exec cm "DROP TABLE scratch_drop;")
  (sql-exec cm "INSERT INTO metrics VALUES
                  (1, 10, 'a'), (2, 20, 'b'), (3, 30, 'a'), (4, 40, 'c'),
                  (5, 50, 'b'), (6, 60, 'a'), (7, 70, 'c'), (8, 80, 'b'),
                  (9, 90, 'a'), (10, 100, 'c');")
  ;; 20 updates + 2 deletes to create freelist/retired pages before compaction
  (for ([i (in-range 1 21)])
    (define k (+ 1 (modulo i 8)))
    (sql-exec cm (format "UPDATE metrics SET val = val + 3 WHERE id = ~a;" k)))
  (sql-exec cm "DELETE FROM metrics WHERE id IN (9, 10);")
  (define expected-agg  (sql-exec cm "SELECT COUNT(*), SUM(val) FROM metrics;"))
  (define expected-rows (sql-exec cm "SELECT id, val, grp FROM metrics ORDER BY id;"))
  (define expected-grpa (sql-exec cm "SELECT id, val FROM metrics WHERE grp = 'a' ORDER BY id;"))
  (sql-close cm)
  (define base-disk-bytes (vdisk-read-file-bytes master-vd db-path))

  ;; Dynamically probe how many writes 2-phase CoW vacuum performs and record clean post-crash images
  ;; so we sweep EVERY write 0..N and catch EVERY meta-slot transition (Phase 1, 2A, 2B)!
  (define clean-images (make-hash))
  (define min-complete-wlimit
    (let loop ([w 0])
      (define vd (make-virtual-disk))
      (vdisk-write-file-bytes! vd db-path base-disk-bytes)
      (define c (sql-open db-path #:disk vd))
      (vdisk-set-crash-after-writes! vd w #f)
      (define outcome
        (with-handlers ([exn:fail:sql? (lambda (e) (exn:fail:sql-code e))])
          (sql-exec c "PRAGMA wal_checkpoint;")
          'completed))
      (sql-close c)
      (hash-set! clean-images w (vdisk-read-file-bytes vd db-path))
      (cond
        [(eq? outcome 'completed) w]
        [(>= w 64) w]
        [else (loop (+ w 1))])))
  (check-true (format "2-phase CoW vacuum performs multiple durable writes (complete at write=~a)" min-complete-wlimit)
              (and (>= min-complete-wlimit 4) (< min-complete-wlimit 64)))

  ;; Sweep writes 0..min-complete-wlimit under BOTH clean I/O error (#f) AND 12-byte torn partial write (12)!
  (for* ([partial-len (in-list '(#f 12))]
         [wlimit      (in-range (+ min-complete-wlimit 1))])
    (define mode-str (if partial-len (format "~aB-torn" partial-len) "clean-io-err"))
    (define vd (make-virtual-disk))
    (vdisk-write-file-bytes! vd db-path base-disk-bytes)
    (define c (sql-open db-path #:disk vd))
    (vdisk-set-crash-after-writes! vd wlimit partial-len)
    (define outcome
      (with-handlers ([exn:fail:sql? (lambda (e) (exn:fail:sql-code e))])
        (sql-exec c "PRAGMA wal_checkpoint;")
        'completed))
    (sql-close c)
    (vdisk-reset-crash! vd)

    (if (< wlimit min-complete-wlimit)
        (check-equal (format "Mid-checkpoint crash (write=~a, ~a) raises 'disk-io" wlimit mode-str)
                     outcome 'disk-io)
        (check-equal (format "Checkpoint completes cleanly at write=~a (~a)" wlimit mode-str)
                     outcome 'completed))

    ;; Reopen fresh from the crashed virtual disk and assert 100% exact dataset recovery!
    (define c-rec (sql-open db-path #:disk vd))
    (check-equal (format "Reopen after checkpoint crash (write=~a, ~a) recovers exact COUNT/SUM" wlimit mode-str)
                 (sql-exec c-rec "SELECT COUNT(*), SUM(val) FROM metrics;")
                 expected-agg)
    (check-equal (format "Reopen after checkpoint crash (write=~a, ~a) recovers exact rows" wlimit mode-str)
                 (sql-exec c-rec "SELECT id, val, grp FROM metrics ORDER BY id;")
                 expected-rows)
    (check-equal (format "Reopen after checkpoint crash (write=~a, ~a) secondary index grp='a' exact" wlimit mode-str)
                 (sql-exec c-rec "SELECT id, val FROM metrics WHERE grp = 'a' ORDER BY id;")
                 expected-grpa)

    ;; Commit MORE SQL INSERT/UPDATE/DELETE after recovery, close, reopen, and verify persistence!
    (sql-exec c-rec "INSERT INTO metrics VALUES (100, 1000, 'post');")
    (sql-exec c-rec "UPDATE metrics SET val = val + 1 WHERE id = 1;")
    (sql-exec c-rec "DELETE FROM metrics WHERE id = 2;")
    (define post-agg (sql-exec c-rec "SELECT COUNT(*), SUM(val) FROM metrics;"))
    (sql-close c-rec)

    (define c-post (sql-open db-path #:disk vd))
    (check-equal (format "Post-recovery writes persist across reopen (write=~a, ~a)" wlimit mode-str)
                 (sql-exec c-post "SELECT COUNT(*), SUM(val) FROM metrics;")
                 post-agg)
    (sql-close c-post))

  ;; Explicit 12-byte torn CowMetaHdr overlays at EVERY meta-slot transition (Phase 1, Phase 2A, Phase 2B)!
  (define meta-flips 0)
  (for ([w (in-range min-complete-wlimit)])
    (define prev-b (hash-ref clean-images w))
    (define next-b (hash-ref clean-images (+ w 1)))
    (define s0-diff? (not (bytes=? (subbytes prev-b 0 4096) (subbytes next-b 0 4096))))
    (define s1-diff? (not (bytes=? (subbytes prev-b 4096 8192) (subbytes next-b 4096 8192))))
    (when (or s0-diff? s1-diff?)
      (set! meta-flips (+ meta-flips 1))
      (define slot-off (if s0-diff? 0 4096))
      ;; Keep all of next-b's new data pages, but tear the flipped 4 KiB CowMetaHdr slot to 12 bytes!
      (define torn-disk (bytes-copy next-b))
      (bytes-copy! torn-disk slot-off prev-b slot-off (+ slot-off 4096))
      (bytes-copy! torn-disk slot-off next-b slot-off (+ slot-off 12))
      (define vd-torn (make-virtual-disk))
      (vdisk-write-file-bytes! vd-torn db-path torn-disk)
      (define c-torn (sql-open db-path #:disk vd-torn))
      (check-equal (format "Explicit 12-byte torn CowMetaHdr at vacuum flip #~a (slot off=~a) recovers exact data"
                           meta-flips slot-off)
                   (sql-exec c-torn "SELECT COUNT(*), SUM(val) FROM metrics;")
                   expected-agg)
      (sql-close c-torn)))
  (check-true (format "Verified explicit 12-byte torn CowMetaHdr on all 3 vacuum meta flips (got ~a)" meta-flips)
              (>= meta-flips 3)))

;; ============================================================================
;; 3. Deterministic Strict Serializability Verification (`actor/sim.rkt` + `check-mvcc-serializable`)
;; ============================================================================

;; Run one deterministic interleaved multi-connection SQL simulation under `seed`,
;; driving concurrent SQL connections cooperatively via `actor/sim.rkt` (`sim-spawn!` / `sim-suspend!`)
;; and recording every committed transaction as a `tx-record` for `check-mvcc-serializable`.
(define (run-sql-serializability-seed seed)
  (define rng (make-lcg seed))
  (define root-conn (sql-open ":memory:"))
  (sql-exec root-conn "CREATE TABLE accts (id INTEGER PRIMARY KEY, bal INTEGER);")
  (sql-exec root-conn "INSERT INTO accts VALUES (1, 100), (2, 100), (3, 100), (4, 100);")
  (sql-exec root-conn "CREATE TABLE items (id INTEGER PRIMARY KEY, val INTEGER);")
  (sql-exec root-conn "CREATE INDEX idx_val ON items (val);")

  ;; Initial state map for `check-mvcc-serializable`:
  ;;   '(acct . 1..4) -> 100
  ;;   '(item . 10..20) -> 0 (absent)
  (define init-state
    (for/fold ([h (hash)]) ([k (in-range 1 5)])
      (hash-set h (cons 'acct k) 100)))

  (define clock 0)
  (define (tick!)
    (set! clock (+ clock 1))
    clock)

  (define committed-records-rev '())
  (define total-conflicts 0)
  (define snapshot-invariant-ok? #t)

  ;; Build a workload of 12 transactions across 4 concurrent SQL connections (3 txns each):
  ;; mix of read-only audits, point-transfers, and range-scan conditional inserts!
  (define num-workers 4)
  (define txns-per-worker 3)
  (define worker-conns (for/vector ([_ (in-range num-workers)]) (sql-connect root-conn)))
  ;; Pre-generate deterministic transaction specs for each worker
  (define worker-specs
    (for/vector ([w (in-range num-workers)])
      (for/list ([j (in-range txns-per-worker)])
        (define tid (+ (* w txns-per-worker) j 1))
        (define kind (rng 3)) ; 0 = read-only audit, 1 = point-transfer, 2 = range-insert
        (cond
          [(= kind 0)
           (list 'ro tid)]
          [(= kind 1)
           (define from (+ 1 (rng 4)))
           (define to (+ 1 (modulo (+ from (rng 3)) 4)))
           (define amt (+ 1 (* 5 (+ 1 (rng 4)))))
           (list 'transfer tid from to amt)]
          [else
           (define lo (+ 10 (rng 6))) ; 10..15
           (define hi (+ lo 3))       ; range of 4 slots in 10..18
           (define val (+ 10 (* tid 7)))
           (list 'range-ins tid lo hi val)]))))

  ;; Execute all 4 concurrent SQL connections inside `actor/sim.rkt` using its built-in
  ;; deterministic random-interleaving cooperative scheduler (`#:policy 'random`)!
  (define sim (make-actor-sim #:seed seed #:policy 'random))
  (with-actor-sim sim
    (lambda ()
      (define worker-desc
        (br:actor-desc
         'SqlWorker
         '(wid)
         (hasheq
          'go
          (lambda (st)
            (define wid (br:field-ref st 'wid))
            (define conn (vector-ref worker-conns wid))
            (for ([spec (in-list (vector-ref worker-specs wid))])
              (match spec
                ;; 1. Read-Only Audit Transaction
                [(list 'ro tid)
                 (define st-t (tick!))
                 (sql-exec conn "BEGIN;")
                 (sim-suspend!)
                 (define rows (sql-exec conn "SELECT id, bal FROM accts ORDER BY id;"))
                 (define reads
                   (for/list ([r (in-list rows)])
                     (cons (cons 'acct (car r)) (cadr r))))
                 (define sum-bal (apply + (map cadr rows)))
                 (unless (= sum-bal 400)
                   (set! snapshot-invariant-ok? #f))
                 (sim-suspend!)
                 (define ct-t (tick!))
                 (sql-exec conn "COMMIT;")
                 (set! committed-records-rev
                       (cons (tx-record tid reads '() st-t ct-t) committed-records-rev))]

                ;; 2. Point-Transfer Transaction (2 point reads + 2 updates)
                [(list 'transfer tid from to amt)
                 (define st-t (tick!))
                 (sql-exec conn "BEGIN CONCURRENT;")
                 (sim-suspend!)
                 (define b1 (caar (sql-exec conn (format "SELECT bal FROM accts WHERE id = ~a;" from))))
                 (sim-suspend!)
                 (define b2 (caar (sql-exec conn (format "SELECT bal FROM accts WHERE id = ~a;" to))))
                 (sim-suspend!)
                 (define nb1 (- b1 amt))
                 (define nb2 (+ b2 amt))
                 (sql-exec conn (format "UPDATE accts SET bal = ~a WHERE id = ~a;" nb1 from))
                 (sql-exec conn (format "UPDATE accts SET bal = ~a WHERE id = ~a;" nb2 to))
                 (sim-suspend!)
                 (define reads (list (cons (cons 'acct from) b1) (cons (cons 'acct to) b2)))
                 (define writes (list (cons (cons 'acct from) nb1) (cons (cons 'acct to) nb2)))
                 (with-handlers ([exn:fail:sql?
                                  (lambda (e)
                                    (if (eq? (exn:fail:sql-code e) 'conflict)
                                        (set! total-conflicts (+ total-conflicts 1))
                                        (raise e)))])
                   (define ct-t (tick!))
                   (sql-exec conn "COMMIT;")
                   (set! committed-records-rev
                         (cons (tx-record tid reads writes st-t ct-t) committed-records-rev)))]

                ;; 3. Range-Scan + Conditional Range-Insert Transaction
                [(list 'range-ins tid lo hi val)
                 (define st-t (tick!))
                 (sql-exec conn "BEGIN CONCURRENT;")
                 (sim-suspend!)
                 (define rows (sql-exec conn (format "SELECT id, val FROM items WHERE id BETWEEN ~a AND ~a ORDER BY id;" lo hi)))
                 (define row-map (for/hash ([r (in-list rows)]) (values (car r) (cadr r))))
                 ;; Record every slot k in [lo..hi] as observed value (0 = absent) so phantoms fail serializability!
                 (define reads
                   (for/list ([k (in-range lo (+ hi 1))])
                     (cons (cons 'item k) (hash-ref row-map k 0))))
                 (sim-suspend!)
                 (define free-id
                   (for/first ([k (in-range lo (+ hi 1))] #:unless (hash-has-key? row-map k)) k))
                 (define writes
                   (cond
                     [free-id
                      (sql-exec conn (format "INSERT INTO items VALUES (~a, ~a);" free-id val))
                      (list (cons (cons 'item free-id) val))]
                     [else '()]))
                 (sim-suspend!)
                 (with-handlers ([exn:fail:sql?
                                  (lambda (e)
                                    (if (eq? (exn:fail:sql-code e) 'conflict)
                                        (set! total-conflicts (+ total-conflicts 1))
                                        (raise e)))])
                   (define ct-t (tick!))
                   (sql-exec conn "COMMIT;")
                   (set! committed-records-rev
                         (cons (tx-record tid reads writes st-t ct-t) committed-records-rev)))]))
            (void)))))

      (define pids
        (for/list ([w (in-range num-workers)])
          (sim-spawn! sim worker-desc (list w))))
      (for ([pid (in-list pids)])
        (sim-send! sim pid 'go))
      (sim-run-all! sim)))

  (define final-sum (caar (sql-exec root-conn "SELECT SUM(bal) FROM accts;")))
  (define committed (reverse committed-records-rev))
  (define-values (ser-ok? ser-detail)
    (check-mvcc-serializable committed init-state #:strict? #t #:default-val 0))

  ;; Clean up all connections
  (for ([c (in-vector worker-conns)]) (sql-close c))
  (sql-close root-conn)

  (values ser-ok? ser-detail snapshot-invariant-ok? (= final-sum 400) (length committed) total-conflicts))

(define simulation-seeds (make-parameter 15))

(define (test-deterministic-serializability!)
  (define count (simulation-seeds))
  (printf "\n=== 3. Deterministic Strict Serializability Verification (actor/sim, ~a seeds) ===\n" count)
  ;; First, negative control: verify `check-mvcc-serializable` catches an actual write-skew history!
  (define bad-history
    (list (tx-record 'T1 (list (cons 'a 1)) (list (cons 'b 0)) 1 3)
          (tx-record 'T2 (list (cons 'b 1)) (list (cons 'a 0)) 2 4)))
  (define-values (neg-ok? neg-reason)
    (check-mvcc-serializable bad-history (hash 'a 1 'b 1) #:strict? #t))
  (check-true "Negative control: check-mvcc-serializable rejects synthetic write-skew history"
              (and (not neg-ok?) (regexp-match? #rx"write skew" neg-reason))
              (format "ok=~v reason=~v" neg-ok? neg-reason))

  (define total-committed 0)
  (define total-conflicts 0)
  (for ([seed (in-range 1 (add1 count))])
    (define-values (ser-ok? detail snap-ok? sum-ok? n-comm n-conf)
      (run-sql-serializability-seed (* seed 7919)))
    (set! total-committed (+ total-committed n-comm))
    (set! total-conflicts (+ total-conflicts n-conf))
    (check-true (format "Seed ~a: strict serializability + conservation == 400 (committed=~a, conflicts=~a)"
                        seed n-comm n-conf)
                (and ser-ok? snap-ok? sum-ok? (> n-comm 0) (= (+ n-comm n-conf) 12))
                (format "ser=~v snap=~v sum=~v detail=~v" ser-ok? snap-ok? sum-ok? detail)))
  (printf "Across ~a seeds, ~a committed and ~a conflicted.\n" count total-committed total-conflicts)
  (check-true "Workload exercises both commits and conflicts"
              (and (> total-committed (* 4 count)) (> total-conflicts 0))))

;; ============================================================================
;; Suite Entrypoint
;; ============================================================================

(define-test "concurrent readers vs 50 writes" (test-concurrent-readers-vs-50-writes!))
(define-test "write skew and phantoms" (test-write-skew-and-phantoms!))
(define-test "secondary indexes and SSI" (test-secondary-indexes-and-ssi!))
(define-test "btree delete rebalance" (test-btree-delete-rebalance!))
(define-test "normal commit crashes" (test-normal-commit-crashes!))
(define-test "checkpoint compaction and truncation" (test-checkpoint-compaction-and-truncation!))
(define-test "exhaustive mid-checkpoint crashes" (test-exhaustive-mid-checkpoint-crashes!))
(define-test "deterministic serializability" (test-deterministic-serializability!))

(define (run-sqlite-sim-tests)
  (define-values (pass-count fail-count) (run-this-module-tests))
  (printf "\nDeterministic Concurrency & Crash Simulation Summary: ~a passed, ~a failed\n"
          pass-count fail-count)
  (values pass-count fail-count))

(module+ main
  (require racket/cmdline)
  (command-line
   #:once-each
   [("--seeds") n "Number of deterministic SQL schedules (default 15)"
    (define count (string->number n))
    (unless (exact-positive-integer? count)
      (raise-user-error 'test-sqlite-sim "--seeds expects a positive integer"))
    (simulation-seeds count)])
  (define-values (p f) (run-sqlite-sim-tests))
  (unless (zero? f) (exit 1)))

(module+ test
  (test-main))
