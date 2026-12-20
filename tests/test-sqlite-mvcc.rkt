#lang racket/base

;; Comprehensive Unit Tests for Upgraded `sqlite/mvcc.rkt` & `sqlite/kbtree.rkt`:
;;   1. `kbtree-first-in-range` O(log N) boundary, leaf-crossing & empty-range tests
;;   2. O(1) bulk write-log (5,000 writes in 1 tx) + O(delta) `tx-rollback-to!`
;;      including dirty overwrite/delete restoration & nested savepoints
;;   3. Incremental per-table CoW scan overlay consistency across interleaved DML,
;;      multi-table clean/dirty paths, and rollback invalidation
;;   4. First-class MVCC CoW `kbtree` secondary indexes: DDL, wait-free epoch reads,
;;      transactional overlays, index rollback, index-only commit, snapshot isolation,
;;      SSI range phantom conflicts, WW conflicts, epoch invalidation, and drop-table cascade
;;   5. Group commit `CommitBatch` with secondary index writes & CoW persistence

(require racket/bytes
         racket/format
         racket/list
         racket/match
         bedrock/model/runtime
         (only-in bedrock/std/sys FsPread)
         bedrock/std/vec
         sqlite/common/bytes
         sqlite/storage/storage-io
         sqlite/format/value
         sqlite/format/key-codec
         sqlite/format/format
         sqlite/format/cow-format
         sqlite/storage/cow-pager
         sqlite/storage/btree
         sqlite/storage/kbtree
         sqlite/format/log-index
         sqlite/storage/mvcc
         sqlite/model-shims
         bedrock/testing)

(provide run-sqlite-mvcc-tests)


(define (str->b s)
  (racket-bytes->sqlite-model-bytes (string->bytes/utf-8 s)))

(define (b->str b)
  (bytes->string/utf-8 (sqlite-model-bytes->racket-bytes b)))

(define (opt-bytes->str ob)
  (if (and (br:union? ob) (eq? (br:union-tag ob) 'SomeBytes))
      (b->str (vector-ref (br:union-values ob) 0))
      #f))

(define (kopt->pair ko)
  (if (and (br:union? ko) (eq? (br:union-tag ko) 'KSomeEntry))
      (let ([vs (br:union-values ko)])
        (cons (vector-ref vs 0) (b->str (vector-ref vs 1))))
      #f))

(define (tx-get-str tx tid k)
  (br:handle
   (lambda () (opt-bytes->str (tx-get tx tid k)))
   (list (cons TableNotFound (lambda () 'not-found)))))

(define (tx-get-span-str tx tid k)
  (define got #f)
  (define found
    (br:handle
     (lambda ()
       (tx-get-span tx tid k))
     (list (cons TableNotFound (lambda () 'not-found))
           (cons EmitValSpan
                 (lambda (buf off len)
                   (define raw (sqlite-model-bytes->racket-bytes buf))
                   (set! got (bytes->string/utf-8 (subbytes raw off (+ off len)))))))))
  (cond
    [(eq? found 'not-found) 'not-found]
    [found got]
    [else #f]))

(define (tx-span-source tx tid k)
  (br:handle
   (lambda () (tx-get-span-source tx tid k))
   (list (cons TableNotFound (lambda () 'not-found))
         (cons EmitValSpan (lambda (_buf _off _len) (void))))))

(define (tx-scan-pairs tx tid lo hi)
  (define out '())
  (br:handle
   (lambda () (tx-scan-range tx tid lo hi))
   (list (cons TableNotFound (lambda () (set! out 'not-found)))
         (cons EmitKv
               (lambda (k v)
                 (set! out (cons (cons k (b->str v)) out))))))
  (if (eq? out 'not-found) 'not-found (reverse out)))

(define (tx-scan-span-pairs tx tid lo hi)
  (define out '())
  (br:handle
   (lambda () (tx-scan-range-span tx tid lo hi))
   (list (cons TableNotFound (lambda () (set! out 'not-found)))
         (cons EmitKvSpan
               (lambda (k buf off len)
                 (define raw (sqlite-model-bytes->racket-bytes buf))
                 (set! out (cons (cons k (bytes->string/utf-8 (subbytes raw off (+ off len)))) out))))))
  (if (eq? out 'not-found) 'not-found (reverse out)))

(define (tx-idx-scan-pairs tx iid lo hi)
  (define out '())
  (br:handle
   (lambda () (tx-idx-scan-range tx iid (str->b lo) (str->b hi)))
   (list (cons TableNotFound (lambda () (set! out 'not-found)))
         (cons KEmitKv
               (lambda (k rid _v)
                 (set! out (cons (cons (b->str k) rid) out))))))
  (if (eq? out 'not-found) 'not-found (reverse out)))

(define (eng-idx-scan-fast-pairs eng iid lo hi)
  (define out '())
  (br:handle
   (lambda () (db-engine-idx-scan-range-fast eng iid (str->b lo) (str->b hi)))
   (list (cons TableNotFound (lambda () (set! out 'not-found)))
         (cons KEmitKv
               (lambda (k rid _v)
                 (set! out (cons (cons (b->str k) rid) out))))))
  (if (eq? out 'not-found) 'not-found (reverse out)))

(define (commit-status eng tx)
  (br:handle
   (lambda () (cons 'ok (db-engine-commit eng tx)))
   (list (cons Conflict (lambda () 'conflict)))))

;; ============================================================================
;; 1. kbtree-first-in-range Tests
;; ============================================================================

(define (test-kbtree-first-in-range!)
  (printf "\n=== 1. kbtree-first-in-range O(log N) Tests ===\n")
  (define t0 (kbtree-empty))
  (check-equal "Empty kbtree returns #f (KNoEntry)"
               (kopt->pair (kbtree-first-in-range t0 (str->b "a") (str->b "z")))
               #f)

  ;; Insert 200 even keys: "k0000", "k0002", ..., "k0398" -> height >= 2 (order 16)
  (define tree
    (for/fold ([tr t0]) ([i (in-range 200)])
      (define n (* i 2))
      (define ks (~a "k" (~r n #:min-width 4 #:pad-string "0")))
      (kbtree-put tr (str->b ks) (+ n 1000) (bytes-empty) 1)))

  (check-true "200-key kbtree has height >= 2" (>= (kbtree-height tree) 2))
  (check-equal "Exact lo match returns first key & rowid"
               (kopt->pair (kbtree-first-in-range tree (str->b "k0000") (str->b "k0398")))
               (cons 1000 "k0000"))
  (check-equal "lo between keys returns next key across leaf boundaries"
               (kopt->pair (kbtree-first-in-range tree (str->b "k0015") (str->b "k0030")))
               (cons 1016 "k0016"))
  (check-equal "Cross-leaf lower bound (just past leaf end) finds first key of next leaf"
               (kopt->pair (kbtree-first-in-range tree (str->b "k0127") (str->b "k0200")))
               (cons 1128 "k0128"))
  (check-equal "Empty gap range between adjacent keys returns #f"
               (kopt->pair (kbtree-first-in-range tree (str->b "k0015") (str->b "k0015")))
               #f)
  (check-equal "lo > max key returns #f"
               (kopt->pair (kbtree-first-in-range tree (str->b "k0399") (str->b "k9999")))
               #f)
  (check-equal "hi < min key returns #f"
               (kopt->pair (kbtree-first-in-range tree (str->b "a") (str->b "j")))
               #f)
  (check-equal "Inverted range lo > hi returns #f"
               (kopt->pair (kbtree-first-in-range tree (str->b "k0100") (str->b "k0050")))
               #f))

;; ============================================================================
;; 2. 5,000 Bulk Writes in 1 Tx + O(delta) Rollback-to Watermark
;; ============================================================================

(define (test-log-index!)
  ;; Deliberately collide even the full hash, and wrap the probe chain at
  ;; the end of the array. Equality still comes from the owning log.
  (define index (br:make-mut (log-index-new)))
  (define (hash-for i) (if (even? i) #xffffffffffffffff 0))
  (define (matches i) (lambda (p) (= (modulo p 100) i)))
  (define (lookup i) (log-index-find index (hash-for i) (matches i)))
  (for ([i (in-range 65)])
    (unless (= -1 (log-index-set! index (hash-for i) i #t (matches i)))
      (error 'test-log-index! "unexpected shadow")))
  (check-equal "wrapped collision chains survive growth" (map lookup (range 65)) (range 65))
  (check-equal "dedup returns original position" (log-index-set! index 0 101 #f (matches 1)) 1)
  (check-equal "dedup retains first entry" (lookup 1) 1)
  (check-equal "overwrite returns prior position" (log-index-set! index 0 101 #t (matches 1)) 1)
  (check-equal "lookup returns new position" (lookup 1) 101)
  (log-index-undo! index 0 101 1)
  (for ([i (in-range 0 65 3)]) (log-index-undo! index (hash-for i) i -1))
  (check-equal "closing holes preserves later colliding keys" (map lookup (range 65))
               (for/list ([i (in-range 65)]) (if (zero? (modulo i 3)) -1 i)))
  (br:drop! index))

(define (test-bulk-key-order!)
  (define eng (br:make-mut (db-engine-new)))
  (define tid (db-engine-create-table eng (str->b "mixed") (str->b "id INT")))
  (define iid (db-engine-create-index eng tid (str->b "by_text")))
  (define tx (br:make-mut (tx-begin eng #f)))
  ;; Permute both signs and the limits of the rowid space. Several hundred
  ;; keys share the first eight bytes, and zero padding hides some lengths.
  (define entries
    (for/list ([i (in-range 1031)])
      (define j (modulo (* i 349) 1031))
      (define id (case j
                   [(0) (- (expt 2 63))]
                   [(1) (sub1 (expt 2 63))]
                   [else (- j 516)]))
      (define key (cond [(< j 8) (string-append "a" (make-string j #\nul))]
                        [(even? j) (format "long-prefix-~a" j)]
                        [else (format "b~a" j)]))
      (tx-put tx tid id (str->b key))
      (tx-idx-put tx iid (str->b key) id)
      (cons id key)))
  (define primary (sort entries < #:key car))
  (define secondary
    (for/list ([p (in-list (sort entries string<? #:key cdr))]) (cons (cdr p) (car p))))
  (define (check-order t)
    (check-equal "signed rowids and values" (tx-scan-pairs t tid (- (expt 2 63)) (sub1 (expt 2 63))) primary)
    (check-equal "full keys and rowids" (tx-idx-scan-pairs t iid "" "z") secondary))
  (check-order tx)
  (check-true "mixed bulk load commits" (pair? (commit-status eng tx)))
  (check-order (br:make-mut (tx-begin eng #t))))

(define (test-max-key-overlay!)
  (define eng (br:make-mut (db-engine-new)))
  (define a (db-engine-create-table eng (str->b "a") (str->b "n INT")))
  (define b (db-engine-create-table eng (str->b "b") (str->b "n INT")))
  (define tx (br:make-mut (tx-begin eng #f)))
  (define (edge tid)
    (br:handle
     (lambda ()
       (define r (tx-table-max-key tx tid))
       (and (br:field-ref r 'has) (br:field-ref r 'key)))
     (list (cons TableNotFound (lambda () 'missing)))))
  (check-equal "Empty edge" (edge a) #f)
  (tx-put tx a -10 (str->b "first"))
  (check-equal "Negative edge" (edge a) -10)
  (tx-put tx b 100 (str->b "other"))
  (tx-put tx a -5 (str->b "second"))
  (check-equal "Alternating tables" (list (edge b) (edge a) (edge b)) '(100 -5 100))
  (define mark (tx-write-count tx))
  (tx-put tx a (sub1 (expt 2 63)) (str->b "max"))
  (check-equal "Largest signed key" (edge a) (sub1 (expt 2 63)))
  (tx-delete tx a (sub1 (expt 2 63)))
  (check-equal "Deleting maximum restores previous edge" (edge a) -5)
  (tx-put tx a 70 (str->b "transient"))
  (check-equal "Edge before savepoint rollback" (edge a) 70)
  (tx-rollback-to! tx mark 0)
  (tx-put tx a -8 (str->b "replacement log position"))
  (check-equal "Reused log offset after rollback" (edge a) -5)
  (define before-trunc (tx-write-count tx))
  (tx-truncate-table! tx a)
  (check-equal "Truncated edge" (edge a) #f)
  (tx-put tx a 1 (str->b "after truncate"))
  (check-equal "New edge after truncate" (edge a) 1)
  (tx-rollback-to-with-trunc! tx before-trunc 0 0)
  (check-equal "Restore truncated edge" (edge a) -5)
  (check-equal "DROP invalidates edge" (tx-stage-drop-table! tx (str->b "a")) #t)
  (check-equal "Dropped table missing" (edge a) 'missing)
  (tx-ddl-rollback-to! eng tx 0)
  (check-equal "Restore dropped edge" (edge a) -5)
  (tx-put tx a 10 (str->b "new edge"))
  (check-equal "Advance after DDL rollback" (edge a) 10)
  (check-equal "One tracked range per table" (br:field-ref tx 'read-range-count) 2)
  (define other (br:make-mut (tx-begin eng #f)))
  (tx-put other a 300 (str->b "phantom"))
  (check-true "Concurrent higher row committed" (pair? (commit-status eng other)))
  (check-equal "Cached maximum retains SSI dependency" (commit-status eng tx) 'conflict))

(define (test-dense-writes!)
  (define eng (br:make-mut (db-engine-new)))
  (define a (db-engine-create-table eng (str->b "a") (str->b "x")))
  (define b (db-engine-create-table eng (str->b "b") (str->b "x")))
  (define tx (br:make-mut (tx-begin eng #f)))
  (define (read k) (tx-get-str tx a k))
  (for ([k (in-range -2 4)]) (tx-put tx a k (str->b (number->string k))))
  (check-true "sequential log uses offsets" (br:field-ref tx 'dense-writes))
  (check-equal "offsets across zero with misses on either side"
               (map read '(-3 -2 0 3 4)) '(#f "-2" "0" "3" #f))
  (check-equal "same key in a different table" (tx-get-str tx b 1) #f)
  (tx-rollback-to! tx 3 0)
  (tx-delete tx a 1)
  (check-equal "dense rollback then delete" (map read '(0 1 2)) '("0" #f #f))
  (tx-truncate-table! tx a)
  (tx-put tx a 2 (str->b "after"))
  (check-equal "truncate splits the visible sequence" (map read '(0 1 2)) '(#f #f "after"))
  (tx-put tx b 3 (str->b "other"))
  (check-equal "table change forces indexing" (br:field-ref tx 'dense-writes) #f)
  (check-equal "first indexed access" (tx-get-str tx b 3) "other")
  (tx-rollback-to-with-trunc! tx 3 0 0)
  (check-equal "undo through transition and truncate" (map read '(-2 0 1 2)) '("-2" "0" #f #f))
  (tx-put tx a -2 (str->b "replacement"))
  (check-equal "overwrite after undo" (read -2) "replacement")
  (define lo (- (expt 2 63)))
  (define hi (sub1 (expt 2 63)))
  (define limits (br:make-mut (tx-begin eng #f)))
  (tx-put limits a (sub1 hi) (str->b "first"))
  (tx-put limits a hi (str->b "last"))
  (check-equal "INT64_MIN is outside the run" (tx-get-str limits a lo) #f)
  (tx-put limits a lo (str->b "low"))
  (check-equal "no signed wraparound" (br:field-ref limits 'dense-writes) #f)
  (check-equal "both endpoints after promotion"
               (map (lambda (k) (tx-get-str limits a k)) (list lo hi)) '("low" "last")))

(define (test-bulk-writes-and-rollback!)
  (printf "\n=== 2. 5,000 Bulk Writes in 1 Tx + O(delta) Rollback-to Watermark ===\n")
  (define eng (br:make-mut (db-engine-new)))
  (define tid (db-engine-create-table eng (str->b "bulk") (str->b "id INT")))
  (check-equal "Created bulk table at tid=0" tid 0)

  (define tx (br:make-mut (tx-begin eng #f)))
  (define t0-ms (current-inexact-milliseconds))
  (for ([i (in-range 5000)])
    (tx-put tx tid i (str->b (format "v~a-orig" i))))
  (define dt-ms (- (current-inexact-milliseconds) t0-ms))
  (printf "  [INFO] 5,000 bulk tx-put in Racket model took ~a ms\n" (real->decimal-string dt-ms 1))

  (check-equal "tx-write-count == 5000" (tx-write-count tx) 5000)
  (check-equal "O(1) tx-get(0)"    (tx-get-str tx tid 0)    "v0-orig")
  (check-equal "O(1) tx-get(2500)" (tx-get-str tx tid 2500) "v2500-orig")
  (check-equal "O(1) tx-get(4999)" (tx-get-str tx tid 4999) "v4999-orig")
  (check-equal "O(1) tx-get-span(42)" (tx-get-span-str tx tid 42) "v42-orig")
  (check-equal "Private span source" (tx-span-source tx tid 42) 2)

  ;; Savepoint watermark 1
  (define mark1 (tx-write-count tx))
  ;; Overwrite existing dirty key 42 multiple times, delete key 100, add keys 5000..5049
  (tx-put tx tid 42 (str->b "v42-upd1"))
  (tx-delete tx tid 42)
  (tx-put tx tid 42 (str->b "v42-reborn"))
  (tx-delete tx tid 100)
  (for ([i (in-range 5000 5050)])
    (tx-put tx tid i (str->b (format "extra-~a" i))))

  (check-equal "After overwrites + deletes + 50 inserts, key 42 == v42-reborn"
               (tx-get-str tx tid 42) "v42-reborn")
  (check-equal "After delete, key 100 == #f" (tx-get-str tx tid 100) #f)
  (check-equal "Deleted span is absent" (tx-span-source tx tid 100) 0)
  (check-equal "Replacement span payload" (tx-get-span-str tx tid 42) "v42-reborn")
  (check-equal "After extra insert, key 5025 == extra-5025"
               (tx-get-str tx tid 5025) "extra-5025")

  ;; Nested watermark 2
  (define mark2 (tx-write-count tx))
  (tx-put tx tid 42 (str->b "v42-nested"))
  (tx-put tx tid 6000 (str->b "nested-6000"))
  (check-equal "Nested overwrite visible: key 42 == v42-nested"
               (tx-get-str tx tid 42) "v42-nested")

  ;; Rollback to mark2
  (tx-rollback-to! tx mark2 0)
  (check-equal "Rollback to mark2 restores key 42 -> v42-reborn"
               (tx-get-str tx tid 42) "v42-reborn")
  (check-equal "Rollback to mark2 removes key 6000"
               (tx-get-str tx tid 6000) #f)
  (check-equal "Rollback to mark2 preserves key 5025"
               (tx-get-str tx tid 5025) "extra-5025")
  (check-equal "Rollback to mark2 restores write-count == mark2"
               (tx-write-count tx) mark2)

  ;; No-op rollback to mark2 again
  (tx-rollback-to! tx mark2 0)
  (check-equal "Idempotent no-op rollback keeps key 42 == v42-reborn"
               (tx-get-str tx tid 42) "v42-reborn")

  ;; Rollback all the way to mark1 (restoring original dirty writes!)
  (tx-rollback-to! tx mark1 0)
  (check-equal "Rollback to mark1 restores write-count == 5000" (tx-write-count tx) 5000)
  (check-equal "Rollback to mark1 restores dirty key 42 -> v42-orig"
               (tx-get-str tx tid 42) "v42-orig")
  (check-equal "Rollback to mark1 restores deleted dirty key 100 -> v100-orig"
               (tx-get-str tx tid 100) "v100-orig")
  (check-equal "Restored span is private" (tx-span-source tx tid 100) 2)
  (check-equal "Restored span payload" (tx-get-span-str tx tid 100) "v100-orig")
  (check-equal "Rollback to mark1 removes extra key 5000" (tx-get-str tx tid 5000) #f)
  (check-equal "Rollback to mark1 removes extra key 5049" (tx-get-str tx tid 5049) #f)

  ;; Commit and verify all 5,000 rows committed cleanly!
  (define cstat (commit-status eng tx))
  (check-true "Commit of 5,000 bulk writes succeeds" (and (pair? cstat) (eq? (car cstat) 'ok)))
  (define ro (br:make-mut (tx-begin eng #t)))
  (check-equal "Committed key 0 visible"    (tx-get-str ro tid 0)    "v0-orig")
  (check-equal "Committed key 42 visible"   (tx-get-str ro tid 42)   "v42-orig")
  (check-equal "Committed span source" (tx-span-source ro tid 42) 1)
  (check-equal "Absent span source" (tx-span-source ro tid 5000) 0)
  (check-equal "Committed key 100 visible"  (tx-get-str ro tid 100)  "v100-orig")
  (check-equal "Committed key 4999 visible" (tx-get-str ro tid 4999) "v4999-orig")
  (check-equal "Rolled-back key 5000 NOT committed" (tx-get-str ro tid 5000) #f))

;; ============================================================================
;; 3. Interleaved Scan + Write Incremental Overlay Consistency
;; ============================================================================

(define (test-incremental-overlay!)
  (printf "\n=== 3. Interleaved Scan + Write Incremental Overlay Consistency ===\n")
  (define eng (br:make-mut (db-engine-new)))
  (define t0 (db-engine-create-table eng (str->b "t0") (str->b "s0")))
  (define t1 (db-engine-create-table eng (str->b "t1") (str->b "s1")))

  ;; Seed baseline rows [1..10] in both tables
  (define seed (br:make-mut (tx-begin eng #f)))
  (for ([k (in-range 1 11)])
    (tx-put seed t0 k (str->b (format "base0-~a" k)))
    (tx-put seed t1 k (str->b (format "base1-~a" k))))
  (commit-status eng seed)

  ;; Maintain reference hash for t0 while interleaving writes, updates, deletes & scans
  (define ref (make-hash))
  (for ([k (in-range 1 11)]) (hash-set! ref k (format "base0-~a" k)))
  (define (ref-range lo hi)
    (sort (for/list ([(k v) (in-hash ref)] #:when (and (>= k lo) (<= k hi))) (cons k v))
          < #:key car))

  (define tx (br:make-mut (tx-begin eng #f)))
  ;; Dirty t0 while keeping t1 clean
  (tx-put tx t0 5 (str->b "mod-5"))
  (hash-set! ref 5 "mod-5")
  (check-equal "Clean table t1 scan unaffected while t0 is dirty"
               (tx-scan-span-pairs tx t1 1 5)
               '((1 . "base1-1") (2 . "base1-2") (3 . "base1-3") (4 . "base1-4") (5 . "base1-5")))

  ;; 30 interleaved rounds of put/overwrite/delete + scan-range & scan-range-span
  (define all-match? #t)
  (for ([step (in-range 30)])
    (define k-add (+ 11 step))
    (define k-upd (+ 1 (modulo step 10)))
    (define k-del (+ 1 (modulo (* step 3) 10)))
    (tx-put tx t0 k-add (str->b (format "add-~a" step)))
    (hash-set! ref k-add (format "add-~a" step))
    (tx-put tx t0 k-upd (str->b (format "upd-~a-~a" k-upd step)))
    (hash-set! ref k-upd (format "upd-~a-~a" k-upd step))
    (tx-delete tx t0 k-del)
    (hash-remove! ref k-del)
    (define expected (ref-range 1 50))
    (define got1 (tx-scan-pairs tx t0 1 50))
    (define got2 (tx-scan-span-pairs tx t0 1 50))
    (unless (and (equal? got1 expected) (equal? got2 expected))
      (set! all-match? #f)))
  (check-true "30 interleaved DML + scan-range/scan-range-span rounds match reference exactly" all-match?)

  ;; Verify rollback invalidates cached overlay cleanly
  (define pre-ref (ref-range 1 100))
  (define mark (tx-write-count tx))
  (tx-put tx t0 99 (str->b "temp-99"))
  (tx-delete tx t0 15)
  (check-true "Temp write visible in overlay scan before rollback"
              (member '(99 . "temp-99") (tx-scan-span-pairs tx t0 1 100)))
  (tx-rollback-to! tx mark 0)
  (check-equal "After rollback, overlay scan matches exact pre-watermark state"
               (tx-scan-span-pairs tx t0 1 100)
               pre-ref))

;; ============================================================================
;; 4. MVCC CoW Secondary Index (`kbtree`) Lifecycle, Rollback, Snapshots & SSI
;; ============================================================================

(define (test-unique-probe!)
  (define eng (br:make-mut (db-engine-new)))
  (define tid (db-engine-create-table eng (str->b "keys") (str->b "k TEXT")))
  (define iid (db-engine-create-index eng tid (str->b "key_index")))
  (define iid2 (db-engine-create-index eng tid (str->b "other_index")))
  (define (key p r)
    (racket-bytes->sqlite-model-bytes
     (bytes-append p (integer->integer-bytes r 8 #f #t))))
  (define (probe tx ix p)
    (define lo (racket-bytes->sqlite-model-bytes p))
    (define hi (racket-bytes->sqlite-model-bytes (bytes-append p (make-bytes 9 255))))
    (define entry (tx-idx-unique-probe tx ix lo hi))
    (and (eq? 'KSomeEntry (br:union-tag entry))
         (vector-ref (br:union-values entry) 0)))
  (define tx (br:make-mut (tx-begin eng #f)))
  (tx-idx-put tx iid (key #"a" 6) 6)
  (tx-idx-put tx iid2 (key #"a" 7) 7)
  (check-equal "initial prefix backfill is per-index"
               (list (probe tx iid #"a") (probe tx iid2 #"a")) '(6 7))
  (define mark (tx-idx-write-count tx))
  (tx-idx-delete tx iid (key #"a" 6))
  (check-equal "delete shadows private hit" (probe tx iid #"a") #f)
  (tx-idx-put tx iid (key #"a" 8) 8)
  (check-equal "replacement found by prefix" (probe tx iid #"a") 8)
  (tx-idx-put tx iid (key #"a" 3) 3)
  (check-equal "ambiguous prefix returns first live key" (probe tx iid #"a") 3)
  (tx-idx-delete tx iid (key #"a" 3))
  (check-equal "deleting one of two candidates" (probe tx iid #"a") 8)
  (tx-rollback-to! tx 0 mark)
  (tx-idx-put tx iid (key #"b" 9) 9)
  (check-equal "rollback and log position reuse"
               (list (probe tx iid #"a") (probe tx iid #"b")) '(6 9))
  (tx-truncate-table! tx tid)
  (check-equal "truncate hides candidates" (probe tx iid #"a") #f)
  (tx-idx-put tx iid (key #"a" 5) 5)
  (check-equal "post-truncate hit" (probe tx iid #"a") 5)
  (tx-rollback-to-with-trunc! tx 0 mark 0)
  (check-equal "restore before truncate" (probe tx iid #"a") 6)
  (check-true "commit after rollback" (pair? (commit-status eng tx)))
  (define reader (br:make-mut (tx-begin eng #f)))
  (tx-idx-delete reader iid (key #"a" 6))
  (tx-idx-put reader iid (key #"a" 1) 1)
  (check-equal "private replacement of committed prefix" (probe reader iid #"a") 1)
  (tx-idx-put reader iid (key #"p" 4) 4)
  (check-equal "private hit also reads snapshot range" (probe reader iid #"p") 4)
  (define concurrent (br:make-mut (tx-begin eng #f)))
  (tx-idx-put concurrent iid (key #"p" 2) 2)
  (check-true "concurrent writer committed" (pair? (commit-status eng concurrent)))
  (check-equal "private hit protects against a different rowid with same prefix"
               (commit-status eng reader) 'conflict)
  (define staged (br:make-mut (tx-begin eng #f)))
  (define fresh (tx-stage-create-index! eng staged tid (str->b "new_index") (str->b "")))
  (check-equal "absent prefix in private index" (probe staged fresh #"u") #f)
  (tx-idx-put staged fresh (key #"u" 1) 1)
  (check-equal "private index still enforces uniqueness" (probe staged fresh #"u") 1)
  (check-equal "private index needs no public range" (tx-idx-read-range-count staged) 0)
  (check-equal "existing index still checked" (probe staged iid #"u") #f)
  (check-equal "existing range protected during DDL" (tx-idx-read-range-count staged) 1)
  (tx-rollback-to! staged 0 0)
  (tx-ddl-rollback-to! eng staged 0)
  (tx-idx-put staged iid2 (key #"v" 2) 2)
  (define late (br:make-mut (tx-begin eng #f)))
  (tx-idx-put late iid (key #"u" 3) 3)
  (check-true "interleaved insert committed" (pair? (commit-status eng late)))
  (check-equal "existing range protects even after DDL rollback"
               (commit-status eng staged) 'conflict))

(define (test-mvcc-secondary-indexes!)
  (printf "\n=== 4. MVCC CoW Secondary Indexes: DDL, Rollback, Fast Reads, Isolation & SSI ===\n")
  (define eng (br:make-mut (db-engine-new)))
  (define tid (db-engine-create-table eng (str->b "items") (str->b "id INT, code TEXT")))
  (define iid (db-engine-create-index eng tid (str->b "idx_code")))
  (check-equal "db-engine-create-index allocates id=0" iid 0)
  (check-equal "Duplicate create-index returns -1"
               (db-engine-create-index eng tid (str->b "idx_code")) -1)
  (check-equal "db-engine-find-index locates idx_code"
               (db-engine-find-index eng (str->b "idx_code")) iid)
  (check-equal "db-engine-index-count == 1" (db-engine-index-count eng) 1)

  ;; Index writes + rollback + index-only commit (write-count == 0, idx-write-count > 0!)
  (define tx1 (br:make-mut (tx-begin eng #f)))
  (tx-idx-put tx1 iid (str->b "a01") 101)
  (tx-idx-put tx1 iid (str->b "b02") 102)
  (tx-idx-put tx1 iid (str->b "c03") 103)
  (define imark (tx-idx-write-count tx1))
  (tx-idx-put tx1 iid (str->b "b02") 999)
  (tx-idx-delete tx1 iid (str->b "c03"))
  (tx-idx-put tx1 iid (str->b "d04") 104)

  (check-equal "Dirty index overlay scan sees overwrite + delete + insert"
               (tx-idx-scan-pairs tx1 iid "a00" "z99")
               '(("a01" . 101) ("b02" . 999) ("d04" . 104)))
  (check-equal "Dirty index first-in-range sees overwritten b02 -> 999"
               (kopt->pair (tx-idx-first-in-range tx1 iid (str->b "b00") (str->b "c99")))
               (cons 999 "b02"))

  ;; Roll back index writes to imark
  (tx-rollback-to! tx1 0 imark)
  (check-equal "After index rollback, idx-write-count restored" (tx-idx-write-count tx1) imark)
  (check-equal "After index rollback, scan restores b02=102 and c03=103, removes d04"
               (tx-idx-scan-pairs tx1 iid "a00" "z99")
               '(("a01" . 101) ("b02" . 102) ("c03" . 103)))
  (check-equal "After index rollback, first-in-range sees b02 -> 102"
               (kopt->pair (tx-idx-first-in-range tx1 iid (str->b "b00") (str->b "c99")))
               (cons 102 "b02"))

  ;; Index-only commit MUST NOT short-circuit!
  (check-equal "tx1 has 0 primary writes" (tx-write-count tx1) 0)
  (define pre-seq (db-engine-commit-seq eng))
  (define c1 (commit-status eng tx1))
  (check-true "Index-only tx commits and advances commit-seq"
              (and (pair? c1) (eq? (car c1) 'ok) (> (db-engine-commit-seq eng) pre-seq)))

  ;; Wait-free epoch-scoped index reads
  (check-equal "Wait-free db-engine-idx-scan-range-fast returns committed index entries"
               (eng-idx-scan-fast-pairs eng iid "a00" "z99")
               '(("a01" . 101) ("b02" . 102) ("c03" . 103)))
  (check-equal "Wait-free db-engine-idx-first-in-range-fast returns b02 -> 102"
               (kopt->pair (db-engine-idx-first-in-range-fast eng iid (str->b "b00") (str->b "z99")))
               (cons 102 "b02"))

  ;; Snapshot isolation across concurrent snapshots
  (define snap-old (br:make-mut (tx-begin eng #t)))
  (define tx2 (br:make-mut (tx-begin eng #f)))
  (tx-put tx2 tid 200 (str->b "row-200"))
  (tx-idx-put tx2 iid (str->b "m50") 200)
  (check-true "tx2 commits primary + index atomically" (pair? (commit-status eng tx2)))
  (check-equal "Old snapshot does NOT see m50"
               (tx-idx-scan-pairs snap-old iid "a00" "z99")
               '(("a01" . 101) ("b02" . 102) ("c03" . 103)))
  (check-equal "Fast epoch read sees newly committed m50"
               (eng-idx-scan-fast-pairs eng iid "m00" "m99")
               '(("m50" . 200)))

  ;; SSI Case A: Concurrent phantom insert into scanned index range -> Conflict!
  (define ssi1 (br:make-mut (tx-begin eng #f)))
  (define ssi2 (br:make-mut (tx-begin eng #f)))
  (check-equal "ssi1 scans empty index range [p00, p99]"
               (tx-idx-scan-pairs ssi1 iid "p00" "p99") '())
  (tx-idx-put ssi2 iid (str->b "p42") 300)
  (check-true "ssi2 commits phantom insert p42" (pair? (commit-status eng ssi2)))
  (tx-put ssi1 tid 301 (str->b "depends-on-empty-p"))
  (check-equal "ssi1 aborts with Conflict due to concurrent index range phantom"
               (commit-status eng ssi1) 'conflict)

  ;; SSI Case B: Concurrent insert into range checked by tx-idx-first-in-range -> Conflict!
  (define fi1 (br:make-mut (tx-begin eng #f)))
  (define fi2 (br:make-mut (tx-begin eng #f)))
  (check-equal "fi1 checks first-in-range [q00, q99] -> #f"
               (kopt->pair (tx-idx-first-in-range fi1 iid (str->b "q00") (str->b "q99"))) #f)
  (tx-idx-put fi2 iid (str->b "q10") 400)
  (check-true "fi2 commits q10" (pair? (commit-status eng fi2)))
  (tx-put fi1 tid 401 (str->b "depends-on-q"))
  (check-equal "fi1 aborts with Conflict after first-in-range phantom insert"
               (commit-status eng fi1) 'conflict)

  ;; SSI Case C: Disjoint index range commits cleanly!
  (define dj1 (br:make-mut (tx-begin eng #f)))
  (define dj2 (br:make-mut (tx-begin eng #f)))
  (check-equal "dj1 scans [r00, r99]" (tx-idx-scan-pairs dj1 iid "r00" "r99") '())
  (tx-idx-put dj2 iid (str->b "s10") 500)
  (check-true "dj2 commits disjoint key s10" (pair? (commit-status eng dj2)))
  (tx-put dj1 tid 501 (str->b "disjoint-ok"))
  (check-true "dj1 commits cleanly with disjoint index write" (pair? (commit-status eng dj1)))

  ;; SSI Case D: Concurrent WW conflict on identical secondary index key
  (define ww1 (br:make-mut (tx-begin eng #f)))
  (define ww2 (br:make-mut (tx-begin eng #f)))
  (tx-idx-put ww1 iid (str->b "uniq-key") 601)
  (tx-idx-put ww2 iid (str->b "uniq-key") 602)
  (check-true "ww1 commits uniq-key" (pair? (commit-status eng ww1)))
  (check-equal "ww2 aborts with Conflict on same secondary index key"
               (commit-status eng ww2) 'conflict)

  ;; SSI Case E: Index clear bumps epoch -> concurrent tx conflicts!
  (define cl1 (br:make-mut (tx-begin eng #f)))
  (tx-idx-put cl1 iid (str->b "after-clear") 700)
  (check-true "db-engine-index-clear! succeeds" (db-engine-index-clear! eng iid))
  (check-equal "Cleared index is empty via fast scan"
               (eng-idx-scan-fast-pairs eng iid "a00" "z99") '())
  (check-equal "cl1 aborts with Conflict due to index-epoch mismatch after clear"
               (commit-status eng cl1) 'conflict)

  ;; Drop table cascades to its indexes!
  (check-true "db-engine-drop-table drops items" (db-engine-drop-table eng (str->b "items")))
  (check-equal "Dropped table's index is automatically deactivated"
               (db-engine-find-index eng (str->b "idx_code")) -1)
  (check-equal "db-engine-index-count == 0 after table drop" (db-engine-index-count eng) 0))

;; ============================================================================
;; 5. Group Commit `CommitBatch` with O(1) Vec WAL Frames & Indexes
;; ============================================================================

(define (test-group-commit-batch!)
  (printf "\n=== 5. Group Commit CommitBatch (O(1) WAL Vec + Secondary Indexes) ===\n")
  (define eng (br:make-mut (db-engine-new)))
  (define tid (db-engine-create-table eng (str->b "acct") (str->b "id INT")))
  (define iid (db-engine-create-index eng tid (str->b "idx_acct")))

  (define tx-a (br:make-mut (tx-begin eng #f)))
  (define tx-b (br:make-mut (tx-begin eng #f)))
  (define tx-c (br:make-mut (tx-begin eng #f)))

  ;; tx-a writes key 1 twice (so 1 inactive + 1 active write) + index write
  (tx-put tx-a tid 1 (str->b "v1-dead"))
  (tx-put tx-a tid 1 (str->b "v1-live"))
  (tx-idx-put tx-a iid (str->b "k1") 1)

  ;; tx-b writes disjoint key 2 + index write
  (tx-put tx-b tid 2 (str->b "v2-live"))
  (tx-idx-put tx-b iid (str->b "k2") 2)

  ;; tx-c conflicts with tx-a on key 1!
  (tx-put tx-c tid 1 (str->b "v1-conflict"))

  (define batch (br:make-mut (db-batch-begin eng)))
  (check-true "Batch applies tx-a" (db-batch-try-apply! eng batch tx-a))
  (check-true "Batch applies disjoint tx-b" (db-batch-try-apply! eng batch tx-b))
  (check-true "Batch rejects conflicting tx-c" (not (db-batch-try-apply! eng batch tx-c)))
  (check-equal "Batch applied-count == 2 and dirty-count == 2"
               (list (br:field-ref batch 'applied-count)
                     (br:field-ref batch 'dirty-count)
                     (br:field-ref batch 'conflict-count))
               '(2 2 1))
  (define nv (db-batch-publish! eng (br:read-val batch)))
  (check-true "Batch publish advances commit-seq" (> nv 0))

  (define ro (br:make-mut (tx-begin eng #t)))
  (check-equal "Batch committed key 1 == v1-live" (tx-get-str ro tid 1) "v1-live")
  (check-equal "Batch committed key 2 == v2-live" (tx-get-str ro tid 2) "v2-live")
  (check-equal "Batch committed both secondary index entries"
               (eng-idx-scan-fast-pairs eng iid "k0" "k9")
               '(("k1" . 1) ("k2" . 2))))

;; ============================================================================
;; 6. Bottom-Up `btree-from-sorted` Bulk Loader Invariant & Correctness Tests
;; ============================================================================

(define (test-btree-from-sorted!)
  (printf "\n=== 6. btree-from-sorted Bottom-Up Bulk Loader Tests ===\n")
  (define sizes '(0 1 7 8 15 16 17 31 32 33 47 48 49 64 100 256 2500))
  (define all-inv-ok #t)
  (define all-cnt-ok #t)
  (define all-lookup-ok #t)
  (for ([n (in-list sizes)])
    (define v (br:make-mut (vec-new)))
    (for ([i (in-range n)])
      (vec-push! v (BBulkEntry (* i 3) (str->b (format "row_~a" i)))))
    (define tr (btree-from-sorted v 7))
    (unless (btree-verify-invariants tr)
      (set! all-inv-ok #f))
    (unless (= (btree-count tr) n)
      (set! all-cnt-ok #f))
    (when (> n 0)
      (define first-v (opt-bytes->str (btree-get-untracked tr 0)))
      (define mid-i (quotient n 2))
      (define mid-v (opt-bytes->str (btree-get-untracked tr (* mid-i 3))))
      (define last-i (- n 1))
      (define last-v (opt-bytes->str (btree-get-untracked tr (* last-i 3))))
      (define miss-v (opt-bytes->str (btree-get-untracked tr 1)))
      (unless (and (equal? first-v "row_0")
                   (equal? mid-v (format "row_~a" mid-i))
                   (equal? last-v (format "row_~a" last-i))
                   (not miss-v))
        (set! all-lookup-ok #f))))
  (check-true "btree-from-sorted satisfies btree-verify-invariants across all 17 boundary sizes (0..2500)"
              all-inv-ok)
  (check-true "btree-from-sorted exact btree-count across all 17 sizes" all-cnt-ok)
  (check-true "btree-from-sorted exact point lookups & misses across all 17 sizes" all-lookup-ok)

  ;; Verify subsequent CoW put & delete on a bulk-loaded tree preserve all invariants!
  (define v2 (br:make-mut (vec-new)))
  (for ([i (in-range 100)])
    (vec-push! v2 (BBulkEntry (* i 2) (str->b (format "v~a" i)))))
  (define t-bulk (btree-from-sorted v2 1))
  (define t-mod
    (for/fold ([tr t-bulk]) ([i (in-range 0 60)])
      (btree-delete (btree-put tr (+ (* i 2) 1) (str->b (format "ins~a" i)) 2) (* i 2) 3)))
  (check-true "Bulk-loaded btree stays invariant-valid after 60 CoW puts + 60 CoW deletes"
              (btree-verify-invariants t-mod))
  (check-equal "Bulk-loaded + mutated btree exact count == 100" (btree-count t-mod) 100))

;; ============================================================================
;; 7. Packed `KLeafNode` / `KInternalNode` Arenas & `kbtree-from-sorted` Tests
;; ============================================================================

(define (kbtree-scan-span-pairs tr lo hi)
  (define out '())
  (br:handle
   (lambda () (kbtree-scan-range-span-untracked tr (str->b lo) (str->b hi)))
   (list (cons KEmitKeySpan
               (lambda (kbuf koff klen rid)
                 (define raw (sqlite-model-bytes->racket-bytes kbuf))
                 (define ks (bytes->string/utf-8 (subbytes raw koff (+ koff klen))))
                 (set! out (cons (cons ks rid) out))))))
  (reverse out))

(define (test-kbtree-packed-and-from-sorted!)
  (printf "\n=== 7. Packed KLeafNode/KInternalNode & kbtree-from-sorted Tests ===\n")
  (define sizes '(0 1 7 8 15 16 17 23 24 25 48 100 256 2500))
  (define all-inv-ok #t)
  (define all-cnt-ok #t)
  (define all-lookup-ok #t)
  (for ([n (in-list sizes)])
    (define v (br:make-mut (vec-new)))
    (for ([i (in-range n)])
      ;; Long common prefix exercises LCP prefix stripping + inline 8B windows + key-tags!
      (define ks (format "tenant_alpha_idx_~a" (~r i #:min-width 5 #:pad-string "0")))
      (vec-push! v (KBulkEntry (str->b ks) (+ i 100) (str->b (format "p~a" i)))))
    (define kt (kbtree-from-sorted v 9))
    (unless (kbtree-verify-invariants kt)
      (set! all-inv-ok #f))
    (unless (= (kbtree-count kt) n)
      (set! all-cnt-ok #f))
    (when (> n 0)
      (define k0 (format "tenant_alpha_idx_~a" (~r 0 #:min-width 5 #:pad-string "0")))
      (define km (format "tenant_alpha_idx_~a" (~r (quotient n 2) #:min-width 5 #:pad-string "0")))
      (define kl (format "tenant_alpha_idx_~a" (~r (- n 1) #:min-width 5 #:pad-string "0")))
      (define r0 (kopt->pair (kbtree-get-untracked kt (str->b k0))))
      (define rm (kopt->pair (kbtree-get-untracked kt (str->b km))))
      (define rl (kopt->pair (kbtree-get-untracked kt (str->b kl))))
      (define miss (kopt->pair (kbtree-get-untracked kt (str->b "tenant_alpha_idx_99999"))))
      (unless (and (equal? r0 (cons 100 "p0"))
                   (equal? rm (cons (+ (quotient n 2) 100) (format "p~a" (quotient n 2))))
                   (equal? rl (cons (+ (- n 1) 100) (format "p~a" (- n 1))))
                   (not miss))
        (set! all-lookup-ok #f))))
  (check-true "kbtree-from-sorted satisfies kbtree-verify-invariants across all 14 boundary sizes (0..2500)"
              all-inv-ok)
  (check-true "kbtree-from-sorted exact kbtree-count across all 14 sizes" all-cnt-ok)
  (check-true "kbtree-from-sorted exact point lookups & misses across all 14 sizes" all-lookup-ok)

  ;; Verify zero-copy `kbtree-scan-range-span` + packed CoW overwrite, split, borrow, merge, root collapse!
  (define v-small (br:make-mut (vec-new)))
  (for ([i (in-range 60)])
    (define ks (format "shared_pfx_~a" (~r i #:min-width 4 #:pad-string "0")))
    (vec-push! v-small (KBulkEntry (str->b ks) i (bytes-empty))))
  (define kt0 (kbtree-from-sorted v-small 1))
  (check-true "Bulk-loaded kbtree computes LCP prefix-len > 0"
              (> (kbtree-max-leaf-prefix-len kt0) 0))
  (check-equal "Zero-copy kbtree-scan-range-span returns exact subrange"
               (kbtree-scan-span-pairs kt0 "shared_pfx_0014" "shared_pfx_0018")
               '(("shared_pfx_0014" . 14)
                 ("shared_pfx_0015" . 15)
                 ("shared_pfx_0016" . 16)
                 ("shared_pfx_0017" . 17)
                 ("shared_pfx_0018" . 18)))

  ;; Exercise embedded NUL bytes + empty key + overwrite + full delete down to 0
  (define kt-nul
    (let* ([t (kbtree-empty)]
           [t (kbtree-put t (racket-bytes->sqlite-model-bytes #"") 1 (bytes-empty) 1)]
           [t (kbtree-put t (racket-bytes->sqlite-model-bytes #"a") 2 (bytes-empty) 1)]
           [t (kbtree-put t (racket-bytes->sqlite-model-bytes #"a\0") 3 (bytes-empty) 1)]
           [t (kbtree-put t (racket-bytes->sqlite-model-bytes #"a\0\0") 4 (bytes-empty) 1)]
           [t (kbtree-put t (racket-bytes->sqlite-model-bytes #"a\0") 30 (bytes-empty) 2)])
      t))
  (check-true "Packed KLeafNode handles empty key & embedded NUL bytes cleanly"
              (and (kbtree-verify-invariants kt-nul)
                   (= (kbtree-count kt-nul) 4)
                   (equal? (kopt->pair (kbtree-get-untracked kt-nul (racket-bytes->sqlite-model-bytes #"a\0")))
                           (cons 30 ""))))

  ;; Delete 59 of 60 entries from bulk-loaded kt0 -> exercises borrow, merge, and root collapse!
  (define kt-shrunk
    (for/fold ([tr kt0]) ([i (in-range 59)])
      (define ks (format "shared_pfx_~a" (~r i #:min-width 4 #:pad-string "0")))
      (kbtree-delete tr (str->b ks) 2)))
  (check-true "Deleting 59/60 keys from packed kbtree preserves invariants & collapses to height 1"
              (and (kbtree-verify-invariants kt-shrunk)
                   (= (kbtree-count kt-shrunk) 1)
                   (= (kbtree-height kt-shrunk) 1))))

;; ============================================================================
;; 8. O(1) `tx-truncate-table!`, Bulk Commit, Savepoint Rollback, SSI & WAL Replay
;; ============================================================================

(define (test-tx-truncate-and-bulk-commit!)
  (printf "\n=== 8. O(1) tx-truncate-table!, Bulk Commit, Savepoints, SSI & WAL Replay ===\n")
  (define eng (br:make-mut (db-engine-new)))
  (define tid (db-engine-create-table eng (str->b "t1") (str->b "a INT, b INT")))
  (define iid (db-engine-create-index eng tid (str->b "idx_t1_b")))

  ;; 1. Bulk-load 120 rows + 120 index entries in unordered key order onto EMPTY trees!
  (define tx0 (br:make-mut (tx-begin eng #f)))
  (for ([i (in-range 120)])
    (define k (modulo (* i 37) 120))
    (tx-put tx0 tid k (str->b (format "orig_~a" k)))
    (tx-idx-put tx0 iid (str->b (format "b_~a" (~r k #:min-width 4 #:pad-string "0"))) k))
  (define c0 (commit-status eng tx0))
  (check-true "Bulk-load commit onto empty table & index succeeds" (and (pair? c0) (eq? (car c0) 'ok)))

  (define ro0 (br:make-mut (tx-begin eng #t)))
  (check-equal "Bulk-loaded table has exact 120 rows" (tx-table-count ro0 tid) 120)
  (check-equal "Bulk-loaded point lookup works" (tx-get-str ro0 tid 42) "orig_42")
  (check-equal "Bulk-loaded index count == 120"
               (length (eng-idx-scan-fast-pairs eng iid "b_0000" "b_9999")) 120)

  ;; 2. Truncate + read-after-truncate + refill 80 rows in SAME tx + commit!
  (define tx1 (br:make-mut (tx-begin eng #f)))
  (tx-truncate-table! tx1 tid)
  (check-equal "Same-tx table count immediately after truncate == 0" (tx-table-count tx1 tid) 0)
  (check-equal "Same-tx point lookup after truncate == #f" (tx-get-str tx1 tid 42) #f)
  (check-equal "Same-tx span lookup after truncate == #f" (tx-get-span-str tx1 tid 42) #f)
  (check-equal "Same-tx range scan after truncate == '()" (tx-scan-pairs tx1 tid 0 200) '())
  (check-equal "Same-tx index scan after truncate == '()" (tx-idx-scan-pairs tx1 iid "b_0000" "b_9999") '())
  (check-equal "Same-tx index first-in-range after truncate == #f"
               (kopt->pair (tx-idx-first-in-range tx1 iid (str->b "b_0000") (str->b "b_9999"))) #f)

  ;; Refill 80 new rows in the same tx
  (for ([i (in-range 80)])
    (tx-put tx1 tid (+ 1000 i) (str->b (format "new_~a" i)))
    (tx-idx-put tx1 iid (str->b (format "n_~a" (~r i #:min-width 4 #:pad-string "0"))) (+ 1000 i)))
  (check-equal "Same-tx count after truncate + refill == 80" (tx-table-count tx1 tid) 80)
  (check-equal "Same-tx sees new row 1005" (tx-get-str tx1 tid 1005) "new_5")
  (check-equal "Same-tx still hides old row 42" (tx-get-str tx1 tid 42) #f)
  (define c1 (commit-status eng tx1))
  (check-true "Truncate + bulk-refill commit succeeds" (and (pair? c1) (eq? (car c1) 'ok)))

  (define ro1 (br:make-mut (tx-begin eng #t)))
  (check-equal "Committed table has exact 80 refilled rows" (tx-table-count ro1 tid) 80)
  (check-equal "Old row 42 is gone after commit" (tx-get-str ro1 tid 42) #f)
  (check-equal "New row 1079 is visible after commit" (tx-get-str ro1 tid 1079) "new_79")
  (check-equal "Committed index has exact 80 new entries (0 old)"
               (length (eng-idx-scan-fast-pairs eng iid "a" "z")) 80)

  ;; 3. Savepoint rollback across truncate!
  (define tx-sp (br:make-mut (tx-begin eng #f)))
  (tx-put tx-sp tid 5000 (str->b "pre_sp"))
  (define dmark (tx-write-count tx-sp))
  (define imark (tx-idx-write-count tx-sp))
  (define tmark (tx-trunc-count tx-sp))
  (tx-truncate-table! tx-sp tid)
  (tx-put tx-sp tid 6000 (str->b "post_trunc"))
  (check-equal "Before rollback-to: pre_sp is hidden, post_trunc visible"
               (list (tx-get-str tx-sp tid 5000) (tx-get-str tx-sp tid 6000) (tx-table-count tx-sp tid))
               (list #f "post_trunc" 1))
  (tx-rollback-to-with-trunc! tx-sp dmark imark tmark)
  (check-equal "After rollback-to: pre_sp AND all 80 snapshot rows restored!"
               (list (tx-get-str tx-sp tid 5000)
                     (tx-get-str tx-sp tid 6000)
                     (tx-get-str tx-sp tid 1005)
                     (tx-table-count tx-sp tid))
               (list "pre_sp" #f "new_5" 81))

  ;; 4. SSI soundness: reader vs truncator AND concurrent inserter vs truncator!
  (define tid2 (db-engine-create-table eng (str->b "t2") (str->b "x INT")))
  (define tx-r (br:make-mut (tx-begin eng #f)))
  (define tx-tr (br:make-mut (tx-begin eng #f)))
  ;; Reader reads key 1005 from t1, then writes t2
  (check-equal "SSI reader sees 1005" (tx-get-str tx-r tid 1005) "new_5")
  (tx-put tx-r tid2 1 (str->b "from_reader"))
  ;; Truncator truncates t1 to EMPTY and commits!
  (tx-truncate-table! tx-tr tid)
  (define ctr (commit-status eng tx-tr))
  (check-true "SSI truncator commits cleanly" (and (pair? ctr) (eq? (car ctr) 'ok)))
  ;; Reader MUST conflict because 1005 was deleted by truncate (max-ver preserved on empty tree!)
  (check-equal "SSI reader conflicts with concurrent empty-tree truncate!"
               (commit-status eng tx-r) 'conflict)

  ;; Concurrent writer inserts row -> truncator started earlier MUST conflict!
  (define tx-tr2 (br:make-mut (tx-begin eng #f)))
  (define tx-ins (br:make-mut (tx-begin eng #f)))
  (tx-put tx-ins tid 777 (str->b "concurrent_ins"))
  (check-true "Concurrent inserter commits" (pair? (commit-status eng tx-ins)))
  (tx-truncate-table! tx-tr2 tid)
  (check-equal "Truncator started before concurrent insert conflicts on commit!"
               (commit-status eng tx-tr2) 'conflict)

  ;; 5. Durable CoW page-store persistence for truncate + refill via virtual disk & reopen!
  (define vd (make-virtual-disk))
  (define cow-trunc-ok?
    (with-sqlite-model-shims #:disk vd
     (lambda ()
       (define e1 (br:make-mut (db-engine-open-cow (str->b "trunc_cow.db") 16)))
       (define t (db-engine-create-table e1 (str->b "items") (str->b "k INT")))
       ;; Insert 30 rows durably via CoW group-commit batch
       (define ta (br:make-mut (tx-begin e1 #f)))
       (for ([i (in-range 30)])
         (tx-put ta t i (str->b (format "old_~a" i))))
       (define ba (br:make-mut (db-batch-begin-cow e1)))
       (db-batch-try-apply! e1 ba ta)
       (db-batch-publish-cow! e1 (br:read-val ba))
       (br:drop! ta)

       ;; Truncate + refill 10 rows durably!
       (define tb (br:make-mut (tx-begin e1 #f)))
       (tx-truncate-table! tb t)
       (for ([i (in-range 10)])
         (tx-put tb t (+ 200 i) (str->b (format "refill_~a" i))))
       (define bb (br:make-mut (db-batch-begin-cow e1)))
       (db-batch-try-apply! e1 bb tb)
       (db-batch-publish-cow! e1 (br:read-val bb))
       (br:drop! tb)
       (br:drop! e1)

       ;; Reopen from virtual disk onto brand new CoW DbEngine!
       (define e2 (br:make-mut (db-engine-open-cow (str->b "trunc_cow.db") 16)))
       (define r2 (br:make-mut (tx-begin e2 #t)))
       (define ok?
         (and (= (tx-table-count r2 t) 10)
              (not (tx-get-str r2 t 0))
              (not (tx-get-str r2 t 29))
              (equal? (tx-get-str r2 t 200) "refill_0")
              (equal? (tx-get-str r2 t 209) "refill_9")))
       (br:drop! r2)
       (br:drop! e2)
       ok?)))
  (check-true "Durable CoW page store persists truncate+refill identically across reopen"
              cow-trunc-ok?))

;; ============================================================================
;; 9. Counted-Tree MVCC Primitives: O(1)/O(log N) Counts, Offset Scans & SSI
;; ============================================================================

(define (eng-nth-pair eng tid k)
  (define got #f)
  (define res
    (br:handle
     (lambda () (db-engine-table-nth-span-fast eng tid k))
     (list (cons TableNotFound (lambda () 'not-found))
           (cons EmitKvSpan
                 (lambda (key buf off len)
                   (define raw (sqlite-model-bytes->racket-bytes buf))
                   (set! got (cons key (bytes->string/utf-8 (subbytes raw off (+ off len))))))))))
  (cond
    [(eq? res 'not-found) 'not-found]
    [res got]
    [else #f]))

(define (eng-offset-scan-pairs eng tid lo hi offset limit)
  (define out '())
  (define cnt
    (br:handle
     (lambda () (db-engine-table-scan-range-offset-span-fast eng tid lo hi offset limit))
     (list (cons TableNotFound (lambda () 'not-found))
           (cons EmitKvSpan
                 (lambda (k buf off len)
                   (define raw (sqlite-model-bytes->racket-bytes buf))
                   (set! out (cons (cons k (bytes->string/utf-8 (subbytes raw off (+ off len)))) out)))))))
  (if (eq? cnt 'not-found) 'not-found (cons cnt (reverse out))))

(define (eng-idx-offset-rows-pairs eng iid tid lo hi offset limit)
  (define out '())
  (define cnt
    (br:handle
     (lambda () (db-engine-idx-scan-rows-offset-span-fast eng iid tid (str->b lo) (str->b hi) offset limit))
     (list (cons TableNotFound (lambda () 'not-found))
           (cons EmitKvSpan
                 (lambda (k buf off len)
                   (define kk (br:read-val k))
                   (define oo (br:read-val off))
                   (define ll (br:read-val len))
                   (define raw (sqlite-model-bytes->racket-bytes (br:read-val buf)))
                   (set! out (cons (cons kk (bytes->string/utf-8 (subbytes raw oo (+ oo ll)))) out)))))))
  (if (eq? cnt 'not-found) 'not-found (cons cnt (reverse out))))

(define (tx-offset-scan-pairs tx tid lo hi offset limit)
  (define out '())
  (define cnt
    (br:handle
     (lambda () (tx-table-scan-range-offset-span tx tid lo hi offset limit))
     (list (cons TableNotFound (lambda () 'not-found))
           (cons EmitKvSpan
                 (lambda (k buf off len)
                   (define kk (br:read-val k))
                   (define oo (br:read-val off))
                   (define ll (br:read-val len))
                   (define raw (sqlite-model-bytes->racket-bytes (br:read-val buf)))
                   (set! out (cons (cons kk (bytes->string/utf-8 (subbytes raw oo (+ oo ll)))) out)))))))
  (if (eq? cnt 'not-found) 'not-found (cons cnt (reverse out))))

(define (tx-idx-offset-rows-pairs tx iid tid lo hi offset limit)
  (define out '())
  (define cnt
    (br:handle
     (lambda () (tx-idx-scan-rows-offset-span tx iid tid (str->b lo) (str->b hi) offset limit))
     (list (cons TableNotFound (lambda () 'not-found))
           (cons EmitKvSpan
                 (lambda (k buf off len)
                   (define kk (br:read-val k))
                   (define oo (br:read-val off))
                   (define ll (br:read-val len))
                   (define raw (sqlite-model-bytes->racket-bytes (br:read-val buf)))
                   (set! out (cons (cons kk (bytes->string/utf-8 (subbytes raw oo (+ oo ll)))) out)))))))
  (if (eq? cnt 'not-found) 'not-found (cons cnt (reverse out))))

(define (test-counted-mvcc-and-ssi!)
  (printf "\n=== 9. Counted-Tree MVCC Primitives, Untracked Estimators, Offset Scans & SSI ===\n")
  (define eng (br:make-mut (db-engine-new)))
  (define tid (db-engine-create-table eng (str->b "items") (str->b "a INT, b TEXT")))
  (define tid2 (db-engine-create-table eng (str->b "audit") (str->b "x INT")))
  (define iid (db-engine-create-index eng tid (str->b "idx_items_b")))

  ;; Empty checks + TableNotFound (-1)
  (check-equal "Empty table db-engine-table-count-fast == 0" (db-engine-table-count-fast eng tid) 0)
  (check-equal "Missing table db-engine-table-count-fast == -1" (db-engine-table-count-fast eng 99) -1)
  (check-equal "Empty index db-engine-idx-count-fast == 0" (db-engine-idx-count-fast eng iid) 0)
  (check-equal "Missing index db-engine-idx-count-fast == -1" (db-engine-idx-count-fast eng 99) -1)
  (check-equal "Missing table nth-span-fast raises TableNotFound" (eng-nth-pair eng 99 0) 'not-found)

  ;; Populate 150 rows: key = 10..1500 step 10, idx key = "k_0001".."k_0150" (in reverse key order for index!)
  (define tx0 (br:make-mut (tx-begin eng #f)))
  (for ([i (in-range 1 151)])
    (define pk (* i 10))
    (define ik (format "k_~a" (~r (- 151 i) #:min-width 4 #:pad-string "0")))
    (tx-put tx0 tid pk (str->b (format "v_~a" i)))
    (tx-idx-put tx0 iid (str->b ik) pk))
  (check-true "Seed 150 counted rows commits" (pair? (commit-status eng tx0)))

  ;; 1. Wait-free epoch fast counts & nth
  (check-equal "db-engine-table-count-fast == 150" (db-engine-table-count-fast eng tid) 150)
  (check-equal "db-engine-table-range-count-fast [100, 500] == 41"
               (db-engine-table-range-count-fast eng tid 100 500) 41)
  (check-equal "db-engine-table-range-count-fast inverted [500, 100] == 0"
               (db-engine-table-range-count-fast eng tid 500 100) 0)
  (check-equal "db-engine-idx-count-fast == 150" (db-engine-idx-count-fast eng iid) 150)
  (check-equal "db-engine-idx-range-count-fast [k_0010, k_0035] == 26"
               (db-engine-idx-range-count-fast eng iid (str->b "k_0010") (str->b "k_0035")) 26)
  (check-equal "db-engine-table-nth-span-fast k=0" (eng-nth-pair eng tid 0) (cons 10 "v_1"))
  (check-equal "db-engine-table-nth-span-fast k=74" (eng-nth-pair eng tid 74) (cons 750 "v_75"))
  (check-equal "db-engine-table-nth-span-fast k=149" (eng-nth-pair eng tid 149) (cons 1500 "v_150"))
  (check-equal "db-engine-table-nth-span-fast k=150 (oob)" (eng-nth-pair eng tid 150) #f)

  ;; 2. Wait-free epoch offset scans (PK and secondary index -> base row)
  (check-equal "db-engine-table-scan-range-offset-span-fast [100, 500] off=35 lim=3"
               (eng-offset-scan-pairs eng tid 100 500 35 3)
               (cons 3 (list (cons 450 "v_45") (cons 460 "v_46") (cons 470 "v_47"))))
  (check-equal "db-engine-table-scan-range-offset-span-fast off past end -> 0"
               (eng-offset-scan-pairs eng tid 100 500 100 5)
               (cons 0 '()))
  ;; k_0010 -> i=141 (pk=1410, v_141), k_0011 -> i=140 (pk=1400, v_140), ...
  ;; In [k_0010, k_0035], offset 5 is k_0015 -> i=136 (pk=1360, v_136), k_0016 -> pk=1350, k_0017 -> pk=1340
  (check-equal "db-engine-idx-scan-rows-offset-span-fast [k_0010, k_0035] off=5 lim=3"
               (eng-idx-offset-rows-pairs eng iid tid "k_0010" "k_0035" 5 3)
               (cons 3 (list (cons 1360 "v_136") (cons 1350 "v_135") (cons 1340 "v_134"))))

  ;; 3. Untracked estimators NEVER trigger spurious SSI conflicts!
  (define tx-est (br:make-mut (tx-begin eng #f)))
  (define tx-w1  (br:make-mut (tx-begin eng #f)))
  (check-equal "tx-table-count-est == 150" (tx-table-count-est tx-est tid) 150)
  (check-equal "tx-table-range-count-est [100, 500] == 41" (tx-table-range-count-est tx-est tid 100 500) 41)
  (check-equal "tx-idx-range-count-est [k_0010, k_0035] == 26"
               (tx-idx-range-count-est tx-est iid (str->b "k_0010") (str->b "k_0035")) 26)
  (check-equal "Untracked est probes recorded 0 table read-ranges and 0 idx read-ranges"
               (list (tx-read-range-count tx-est) (tx-idx-read-range-count tx-est))
               (list 0 0))
  ;; Concurrent writer inserts into BOTH probed ranges and commits
  (tx-put tx-w1 tid 255 (str->b "phantom_est"))
  (tx-idx-put tx-w1 iid (str->b "k_0015a") 255)
  (check-true "Concurrent writer commits phantom into est-probed ranges" (pair? (commit-status eng tx-w1)))
  ;; tx-est writes unrelated table tid2 and commits -> MUST SUCCEED (zero spurious conflict!)
  (tx-put tx-est tid2 1 (str->b "ok_no_spurious"))
  (check-true "Untracked planner est probes do NOT trigger spurious SSI conflict!"
              (pair? (commit-status eng tx-est)))

  ;; 4. SSI-tracked tx-table-count-tracked catches concurrent insert!
  (define tx-c1 (br:make-mut (tx-begin eng #f)))
  (define tx-w2 (br:make-mut (tx-begin eng #f)))
  (check-equal "tx-table-count-tracked sees 151" (tx-table-count-tracked tx-c1 tid) 151)
  (tx-put tx-c1 tid2 2 (str->b "from_c1"))
  (tx-put tx-w2 tid 9999 (str->b "new_row"))
  (check-true "Concurrent inserter commits row 9999" (pair? (commit-status eng tx-w2)))
  (check-equal "tx-table-count-tracked aborts with SSI Conflict on concurrent insert!"
               (commit-status eng tx-c1) 'conflict)

  ;; 5. SSI-tracked tx-table-range-count: phantom inside range conflicts, disjoint outside succeeds!
  (define tx-r1 (br:make-mut (tx-begin eng #f)))
  (define tx-r2 (br:make-mut (tx-begin eng #f)))
  (define tx-w3 (br:make-mut (tx-begin eng #f)))
  (check-equal "tx-table-range-count [100, 200] == 11" (tx-table-range-count tx-r1 tid 100 200) 11)
  (check-equal "tx-table-range-count [600, 700] == 11" (tx-table-range-count tx-r2 tid 600 700) 11)
  (tx-put tx-r1 tid2 3 (str->b "r1"))
  (tx-put tx-r2 tid2 4 (str->b "r2"))
  ;; Insert 155 (inside [100, 200], outside [600, 700])
  (tx-put tx-w3 tid 155 (str->b "phantom_155"))
  (check-true "Concurrent writer commits key 155" (pair? (commit-status eng tx-w3)))
  (check-equal "tx-table-range-count [100, 200] conflicts on phantom 155!"
               (commit-status eng tx-r1) 'conflict)
  (check-true "tx-table-range-count [600, 700] succeeds (155 is disjoint)!"
              (pair? (commit-status eng tx-r2)))

  ;; 6. SSI-tracked tx-idx-range-count: phantom inside index range conflicts, disjoint succeeds!
  (define tx-ir1 (br:make-mut (tx-begin eng #f)))
  (define tx-ir2 (br:make-mut (tx-begin eng #f)))
  (define tx-w4  (br:make-mut (tx-begin eng #f)))
  (check-equal "tx-idx-range-count [k_0010, k_0020] == 12" ; 11 original + k_0015a
               (tx-idx-range-count tx-ir1 iid (str->b "k_0010") (str->b "k_0020")) 12)
  (check-equal "tx-idx-range-count [k_0080, k_0090] == 11"
               (tx-idx-range-count tx-ir2 iid (str->b "k_0080") (str->b "k_0090")) 11)
  (tx-put tx-ir1 tid2 5 (str->b "ir1"))
  (tx-put tx-ir2 tid2 6 (str->b "ir2"))
  (tx-idx-put tx-w4 iid (str->b "k_0012z") 125)
  (check-true "Concurrent writer commits index phantom k_0012z" (pair? (commit-status eng tx-w4)))
  (check-equal "tx-idx-range-count [k_0010, k_0020] conflicts on k_0012z!"
               (commit-status eng tx-ir1) 'conflict)
  (check-true "tx-idx-range-count [k_0080, k_0090] succeeds (k_0012z is disjoint)!"
              (pair? (commit-status eng tx-ir2)))

  ;; 7. Transactional offset-span scans over dirty overlay + SSI phantom before offset!
  (define tx-off (br:make-mut (tx-begin eng #f)))
  (define tx-w5  (br:make-mut (tx-begin eng #f)))
  (tx-put tx-off tid 315 (str->b "dirty_315"))
  (tx-idx-put tx-off iid (str->b "k_0052a") 315)
  ;; Dirty table overlay count & offset scan see uncommitted row 315
  (check-equal "Dirty tx-table-range-count [300, 330] sees uncommitted 315"
               (tx-table-range-count tx-off tid 300 330) 5)
  (check-equal "Dirty tx-table-scan-range-offset-span [300, 330] off=1 lim=2 sees 310 & dirty_315"
               (tx-offset-scan-pairs tx-off tid 300 330 1 2)
               (cons 2 (list (cons 310 "v_31") (cons 315 "dirty_315"))))
  (check-equal "Dirty tx-idx-scan-rows-offset-span [k_0050, k_0055] off=2 lim=2 sees k_0052 & k_0052a"
               (tx-idx-offset-rows-pairs tx-off iid tid "k_0050" "k_0055" 2 2)
               (cons 2 (list (cons 990 "v_99") (cons 315 "dirty_315"))))
  ;; Concurrent writer inserts key 305 (BEFORE offset=1 in [300, 330]) -> tx-off MUST conflict!
  (tx-put tx-w5 tid 305 (str->b "shift_offset"))
  (check-true "Concurrent writer commits row 305 shifting offset" (pair? (commit-status eng tx-w5)))
  (check-equal "tx-table-scan-range-offset-span conflicts on phantom inserted before offset!"
               (commit-status eng tx-off) 'conflict))

;; ============================================================================
;; 10. Wave 1 Planner Primitives: key-first-col-len, Desc Offset Scans,
;;     Range-Edge Lookups, Covering Index-Only Key Scans & Live 16-Quantile Sampler
;; ============================================================================

(define (encode-col-plus-suffix val coll desc? #:col2 [col2 #f] #:rowid [rid 42])
  (define out (br:make-mut (bytes-with-cap 48)))
  (key-encode-val! out val coll desc?)
  (define col0-len (bytes-len (br:read-val out)))
  (when col2
    (key-encode-val! out col2 0 #f))
  (key-encode-rowid-suffix! out rid)
  (values (br:read-val out) col0-len))

(define (test-key-first-col-len!)
  (printf "\n=== 10a. key-first-col-len (NULL, Exact/Inexact NUM, TEXT w/ NULs, BLOB, ASC & DESC) ===\n")
  ;; Empty bytes
  (check-equal "Empty bytes ASC -> 0" (key-first-col-len (bytes-empty) #f) 0)
  (check-equal "Empty bytes DESC -> 0" (key-first-col-len (bytes-empty) #t) 0)

  (define cases
    (list
     (list "NULL"           (SqlNull)                                        1)
     (list "Exact Int 0"    (SqlInt 0)                                      10)
     (list "Exact Int -42"  (SqlInt -42)                                    10)
     (list "Real 3.14159"   (SqlReal 3.14159)                               10)
     (list "Huge i64 MAX"   (SqlInt 9223372036854775807)                    18)
     (list "Huge i64 2^53+1" (SqlInt 9007199254740993)                      18)
     (list "Huge i64 MIN+1" (SqlInt -9223372036854775807)                   18)
     (list "Empty TEXT"     (SqlText (str->b ""))                            3)
     (list "ASCII TEXT"     (SqlText (str->b "hello"))                       8)
     (list "TEXT w/ NULs"   (SqlText (racket-bytes->sqlite-model-bytes #"a\0b\0\0c")) 12)
     (list "BLOB w/ NUL/FF" (SqlBlob (racket-bytes->sqlite-model-bytes #"\0\377\0\1")) 9)))

  (for ([c (in-list cases)])
    (define label (first c))
    (define val   (second c))
    (define exp-l (third c))
    (for ([desc? (in-list '(#f #t))])
      (define dir (if desc? "DESC" "ASC"))
      ;; Single col + 2nd col + rowid suffix
      (define-values (k1 exact-l1)
        (encode-col-plus-suffix val 0 desc? #:col2 (SqlText (str->b "extra")) #:rowid 9999))
      (check-equal (format "key-first-col-len ~a (~a, composite+rowid)" label dir)
                   (key-first-col-len k1 desc?) exp-l)
      (check-equal (format "key-first-col-len ~a (~a) matches exact encoded col0 len" label dir)
                   (key-first-col-len k1 desc?) exact-l1)
      ;; Single col alone (no suffix)
      (define solo (br:make-mut (bytes-with-cap 32)))
      (key-encode-val! solo val 0 desc?)
      (check-equal (format "key-first-col-len ~a (~a, solo)" label dir)
                   (key-first-col-len (br:read-val solo) desc?) exp-l)))

  ;; Truncated / malformed inputs safely return (bytes-len key)
  (check-equal "Truncated NUM (5 bytes) returns 5"
               (key-first-col-len (racket-bytes->sqlite-model-bytes #"\x10\x01\x02\x03\x04") #f) 5)
  (check-equal "Truncated inexact NUM (12 bytes) returns 12"
               (key-first-col-len (racket-bytes->sqlite-model-bytes #"\x10\x01\x02\x03\x04\x05\x06\x07\x08\x7f\xaa\xbb") #f) 12)
  (check-equal "Unterminated TEXT (4 bytes) returns 4"
               (key-first-col-len (racket-bytes->sqlite-model-bytes #"\x20abc") #f) 4)
  (check-equal "Unknown tag returns full length"
               (key-first-col-len (str->b "raw_key_99") #f) 10))

(define (btree-desc-offset-pairs tr lo hi offset limit)
  (define out '())
  (define cnt
    (br:handle
     (lambda () (btree-scan-range-offset-desc-span-untracked tr lo hi offset limit))
     (list (cons EmitKvSpan
                 (lambda (k buf off len)
                   (define raw (sqlite-model-bytes->racket-bytes (br:read-val buf)))
                   (define oo (br:read-val off))
                   (define ll (br:read-val len))
                   (set! out (cons (cons (br:read-val k)
                                         (bytes->string/utf-8 (subbytes raw oo (+ oo ll))))
                                   out)))))))
  (cons cnt (reverse out)))

(define (btree-edge-pair tr lo hi want-last)
  (define got #f)
  (define found
    (br:handle
     (lambda () (btree-range-edge-span-untracked tr lo hi want-last))
     (list (cons EmitKvSpan
                 (lambda (k buf off len)
                   (define raw (sqlite-model-bytes->racket-bytes (br:read-val buf)))
                   (define oo (br:read-val off))
                   (define ll (br:read-val len))
                   (set! got (cons (br:read-val k)
                                   (bytes->string/utf-8 (subbytes raw oo (+ oo ll))))))))))
  (if found got #f))

(define (kbtree-desc-offset-pairs tr lo hi offset limit)
  (define out '())
  (define cnt
    (br:handle
     (lambda () (kbtree-scan-range-offset-desc-span tr (str->b lo) (str->b hi) offset limit))
     (list (cons KEmitKeySpan
                 (lambda (kbuf koff klen rid)
                   (define raw (sqlite-model-bytes->racket-bytes (br:read-val kbuf)))
                   (define oo (br:read-val koff))
                   (define ll (br:read-val klen))
                   (set! out (cons (cons (br:read-val rid)
                                         (bytes->string/utf-8 (subbytes raw oo (+ oo ll))))
                                   out)))))))
  (cons cnt (reverse out)))

(define (kbtree-edge-pair tr lo hi want-last)
  (define got #f)
  (define found
    (br:handle
     (lambda () (kbtree-range-edge-span tr (str->b lo) (str->b hi) want-last))
     (list (cons KEmitKeySpan
                 (lambda (kbuf koff klen rid)
                   (define raw (sqlite-model-bytes->racket-bytes (br:read-val kbuf)))
                   (define oo (br:read-val koff))
                   (define ll (br:read-val klen))
                   (set! got (cons (br:read-val rid)
                                   (bytes->string/utf-8 (subbytes raw oo (+ oo ll))))))))))
  (if found got #f))

(define (eng-desc-offset-pairs eng tid lo hi offset limit)
  (define out '())
  (define cnt
    (br:handle
     (lambda () (db-engine-table-scan-range-offset-desc-span-fast eng tid lo hi offset limit))
     (list (cons TableNotFound (lambda () 'not-found))
           (cons EmitKvSpan
                 (lambda (k buf off len)
                   (define raw (sqlite-model-bytes->racket-bytes (br:read-val buf)))
                   (define oo (br:read-val off))
                   (define ll (br:read-val len))
                   (set! out (cons (cons (br:read-val k)
                                         (bytes->string/utf-8 (subbytes raw oo (+ oo ll))))
                                   out)))))))
  (if (eq? cnt 'not-found) 'not-found (cons cnt (reverse out))))

(define (tx-desc-offset-pairs tx tid lo hi offset limit)
  (define out '())
  (define cnt
    (br:handle
     (lambda () (tx-table-scan-range-offset-desc-span tx tid lo hi offset limit))
     (list (cons TableNotFound (lambda () 'not-found))
           (cons EmitKvSpan
                 (lambda (k buf off len)
                   (define raw (sqlite-model-bytes->racket-bytes (br:read-val buf)))
                   (define oo (br:read-val off))
                   (define ll (br:read-val len))
                   (set! out (cons (cons (br:read-val k)
                                         (bytes->string/utf-8 (subbytes raw oo (+ oo ll))))
                                   out)))))))
  (if (eq? cnt 'not-found) 'not-found (cons cnt (reverse out))))

(define (eng-idx-desc-offset-rows-pairs eng iid tid lo hi offset limit)
  (define out '())
  (define cnt
    (br:handle
     (lambda () (db-engine-idx-scan-rows-offset-desc-span-fast eng iid tid (str->b lo) (str->b hi) offset limit))
     (list (cons TableNotFound (lambda () 'not-found))
           (cons EmitKvSpan
                 (lambda (k buf off len)
                   (define raw (sqlite-model-bytes->racket-bytes (br:read-val buf)))
                   (define oo (br:read-val off))
                   (define ll (br:read-val len))
                   (set! out (cons (cons (br:read-val k)
                                         (bytes->string/utf-8 (subbytes raw oo (+ oo ll))))
                                   out)))))))
  (if (eq? cnt 'not-found) 'not-found (cons cnt (reverse out))))

(define (tx-idx-desc-offset-rows-pairs tx iid tid lo hi offset limit)
  (define out '())
  (define cnt
    (br:handle
     (lambda () (tx-idx-scan-rows-offset-desc-span tx iid tid (str->b lo) (str->b hi) offset limit))
     (list (cons TableNotFound (lambda () 'not-found))
           (cons EmitKvSpan
                 (lambda (k buf off len)
                   (define raw (sqlite-model-bytes->racket-bytes (br:read-val buf)))
                   (define oo (br:read-val off))
                   (define ll (br:read-val len))
                   (set! out (cons (cons (br:read-val k)
                                         (bytes->string/utf-8 (subbytes raw oo (+ oo ll))))
                                   out)))))))
  (if (eq? cnt 'not-found) 'not-found (cons cnt (reverse out))))

(define (eng-idx-keys-offset-pairs eng iid lo hi offset limit desc?)
  (define out '())
  (define cnt
    (br:handle
     (lambda () (db-engine-idx-scan-keys-offset-span-fast eng iid (str->b lo) (str->b hi) offset limit desc?))
     (list (cons TableNotFound (lambda () 'not-found))
           (cons KEmitKeySpan
                 (lambda (kbuf koff klen rid)
                   (define raw (sqlite-model-bytes->racket-bytes (br:read-val kbuf)))
                   (define oo (br:read-val koff))
                   (define ll (br:read-val klen))
                   (set! out (cons (cons (br:read-val rid)
                                         (bytes->string/utf-8 (subbytes raw oo (+ oo ll))))
                                   out)))))))
  (if (eq? cnt 'not-found) 'not-found (cons cnt (reverse out))))

(define (tx-idx-keys-offset-pairs tx iid lo hi offset limit desc?)
  (define out '())
  (define cnt
    (br:handle
     (lambda () (tx-idx-scan-keys-offset-span tx iid (str->b lo) (str->b hi) offset limit desc?))
     (list (cons TableNotFound (lambda () 'not-found))
           (cons KEmitKeySpan
                 (lambda (kbuf koff klen rid)
                   (define raw (sqlite-model-bytes->racket-bytes (br:read-val kbuf)))
                   (define oo (br:read-val koff))
                   (define ll (br:read-val klen))
                   (set! out (cons (cons (br:read-val rid)
                                         (bytes->string/utf-8 (subbytes raw oo (+ oo ll))))
                                   out)))))))
  (if (eq? cnt 'not-found) 'not-found (cons cnt (reverse out))))

(define (eng-table-edge-pair eng tid lo hi want-last)
  (define got #f)
  (define res
    (br:handle
     (lambda () (db-engine-table-range-edge-span-fast eng tid lo hi want-last))
     (list (cons TableNotFound (lambda () 'not-found))
           (cons EmitKvSpan
                 (lambda (k buf off len)
                   (define raw (sqlite-model-bytes->racket-bytes (br:read-val buf)))
                   (define oo (br:read-val off))
                   (define ll (br:read-val len))
                   (set! got (cons (br:read-val k)
                                   (bytes->string/utf-8 (subbytes raw oo (+ oo ll))))))))))
  (cond
    [(eq? res 'not-found) 'not-found]
    [res got]
    [else #f]))

(define (tx-table-edge-pair tx tid lo hi want-last)
  (define got #f)
  (define res
    (br:handle
     (lambda () (tx-table-range-edge-span tx tid lo hi want-last))
     (list (cons TableNotFound (lambda () 'not-found))
           (cons EmitKvSpan
                 (lambda (k buf off len)
                   (define raw (sqlite-model-bytes->racket-bytes (br:read-val buf)))
                   (define oo (br:read-val off))
                   (define ll (br:read-val len))
                   (set! got (cons (br:read-val k)
                                   (bytes->string/utf-8 (subbytes raw oo (+ oo ll))))))))))
  (cond
    [(eq? res 'not-found) 'not-found]
    [res got]
    [else #f]))

(define (eng-idx-edge-pair eng iid lo hi want-last)
  (define got #f)
  (define res
    (br:handle
     (lambda () (db-engine-idx-range-edge-span-fast eng iid (str->b lo) (str->b hi) want-last))
     (list (cons TableNotFound (lambda () 'not-found))
           (cons KEmitKeySpan
                 (lambda (kbuf koff klen rid)
                   (define raw (sqlite-model-bytes->racket-bytes (br:read-val kbuf)))
                   (define oo (br:read-val koff))
                   (define ll (br:read-val klen))
                   (set! got (cons (br:read-val rid)
                                   (bytes->string/utf-8 (subbytes raw oo (+ oo ll))))))))))
  (cond
    [(eq? res 'not-found) 'not-found]
    [res got]
    [else #f]))

(define (tx-idx-edge-pair tx iid lo hi want-last)
  (define got #f)
  (define res
    (br:handle
     (lambda () (tx-idx-range-edge-span tx iid (str->b lo) (str->b hi) want-last))
     (list (cons TableNotFound (lambda () 'not-found))
           (cons KEmitKeySpan
                 (lambda (kbuf koff klen rid)
                   (define raw (sqlite-model-bytes->racket-bytes (br:read-val kbuf)))
                   (define oo (br:read-val koff))
                   (define ll (br:read-val klen))
                   (set! got (cons (br:read-val rid)
                                   (bytes->string/utf-8 (subbytes raw oo (+ oo ll))))))))))
  (cond
    [(eq? res 'not-found) 'not-found]
    [res got]
    [else #f]))

(define (test-desc-offset-and-range-edge!)
  (printf "\n=== 10b. Reverse Rank-Slice, Range-Edge & Covering Index-Only Scans (BTree, KBTree, MVCC, SSI) ===\n")

  ;; 1. Direct BTree (height >= 3: 600 keys = 10..6000 step 10)
  (define bvec (br:make-mut (vec-with-cap 600)))
  (for ([i (in-range 1 601)])
    (vec-push! bvec (BBulkEntry (* i 10) (str->b (format "r_~a" i)))))
  (define bt (btree-from-sorted (br:read-val bvec) 1))
  (check-true "BTree 600 keys is multi-level (height >= 2)" (>= (btree-height bt) 2))

  (check-equal "BTree desc on empty tree == 0"
               (btree-desc-offset-pairs (btree-empty) 0 1000 0 10) (cons 0 '()))
  (check-equal "BTree desc inverted range == 0"
               (btree-desc-offset-pairs bt 500 100 0 10) (cons 0 '()))
  (check-equal "BTree desc empty subrange [101, 109] == 0"
               (btree-desc-offset-pairs bt 101 109 0 10) (cons 0 '()))
  (check-equal "BTree desc limit=0 == 0"
               (btree-desc-offset-pairs bt 100 5500 0 0) (cons 0 '()))
  (check-equal "BTree desc offset>=range == 0"
               (btree-desc-offset-pairs bt 100 500 41 5) (cons 0 '()))
  (check-equal "BTree desc limit=1 off=0 returns MAX in range"
               (btree-desc-offset-pairs bt 105 555 0 1) (cons 1 (list (cons 550 "r_55"))))
  ;; Multi-subtree descending offset: [100, 5500] has 541 entries (100..5500);
  ;; offset 250 skips 5500 down to 3010 -> emits 3000, 2990, 2980, 2970, 2960!
  (check-equal "BTree desc multi-subtree [100, 5500] off=250 lim=5"
               (btree-desc-offset-pairs bt 100 5500 250 5)
               (cons 5 (list (cons 3000 "r_300") (cons 2990 "r_299") (cons 2980 "r_298")
                             (cons 2970 "r_297") (cons 2960 "r_296"))))
  ;; Partial tail near bottom of range
  (check-equal "BTree desc partial tail [100, 5500] off=538 lim=10"
               (btree-desc-offset-pairs bt 100 5500 538 10)
               (cons 3 (list (cons 120 "r_12") (cons 110 "r_11") (cons 100 "r_10"))))
  ;; Full small range [100, 140]
  (check-equal "BTree desc full range [100, 140] off=0 lim=100"
               (btree-desc-offset-pairs bt 100 140 0 100)
               (cons 5 (list (cons 140 "r_14") (cons 130 "r_13") (cons 120 "r_12")
                             (cons 110 "r_11") (cons 100 "r_10"))))

  ;; Direct BTree range-edge
  (check-equal "BTree edge empty tree -> #f" (btree-edge-pair (btree-empty) 0 100 #f) #f)
  (check-equal "BTree edge inverted -> #f" (btree-edge-pair bt 500 100 #t) #f)
  (check-equal "BTree edge empty subrange -> #f" (btree-edge-pair bt 101 109 #f) #f)
  (check-equal "BTree edge MIN in [105, 555] == 110" (btree-edge-pair bt 105 555 #f) (cons 110 "r_11"))
  (check-equal "BTree edge MAX in [105, 555] == 550" (btree-edge-pair bt 105 555 #t) (cons 550 "r_55"))
  (check-equal "BTree edge single [300, 300] MIN == MAX == 300"
               (list (btree-edge-pair bt 300 300 #f) (btree-edge-pair bt 300 300 #t))
               (list (cons 300 "r_30") (cons 300 "r_30")))

  ;; 2. Direct KBTree (height >= 3: 2000 keys = "k_0001" .. "k_2000" in 32 leaves of up to 64
  ;;    entries under 2 internal nodes -> height 3!)
  (define kvec (br:make-mut (vec-with-cap 2000)))
  (for ([i (in-range 1 2001)])
    (vec-push! kvec (KBulkEntry (str->b (format "k_~a" (~r i #:min-width 4 #:pad-string "0")))
                                (* i 10)
                                (bytes-empty))))
  (define kt (kbtree-from-sorted (br:read-val kvec) 1))
  (check-true "KBTree 2000 keys has height == 3" (= (kbtree-height kt) 3))

  (check-equal "KBTree desc empty tree == 0"
               (kbtree-desc-offset-pairs (kbtree-empty) "a" "z" 0 10) (cons 0 '()))
  (check-equal "KBTree desc inverted range == 0"
               (kbtree-desc-offset-pairs kt "k_0200" "k_0100" 0 10) (cons 0 '()))
  (check-equal "KBTree desc empty subrange == 0"
               (kbtree-desc-offset-pairs kt "k_0100a" "k_0100z" 0 10) (cons 0 '()))
  (check-equal "KBTree desc limit=0 == 0"
               (kbtree-desc-offset-pairs kt "k_0001" "k_0400" 0 0) (cons 0 '()))
  (check-equal "KBTree desc offset>=range == 0"
               (kbtree-desc-offset-pairs kt "k_0010" "k_0020" 11 5) (cons 0 '()))
  (check-equal "KBTree desc limit=1 off=0 returns MAX"
               (kbtree-desc-offset-pairs kt "k_0010" "k_0350" 0 1)
               (cons 1 (list (cons 3500 "k_0350"))))
  ;; Multi-subtree skip across 3-level KBTree: [k_0010, k_0350] has 341 entries;
  ;; offset 180 skips k_0350 down to k_0171 -> emits k_0170, k_0169, k_0168, k_0167!
  (check-equal "KBTree desc multi-subtree [k_0010, k_0350] off=180 lim=4"
               (kbtree-desc-offset-pairs kt "k_0010" "k_0350" 180 4)
               (cons 4 (list (cons 1700 "k_0170") (cons 1690 "k_0169")
                             (cons 1680 "k_0168") (cons 1670 "k_0167"))))
  ;; Partial tail
  (check-equal "KBTree desc partial tail [k_0010, k_0350] off=339 lim=10"
               (kbtree-desc-offset-pairs kt "k_0010" "k_0350" 339 10)
               (cons 2 (list (cons 110 "k_0011") (cons 100 "k_0010"))))
  ;; Full small range
  (check-equal "KBTree desc full range [k_0010, k_0013] off=0 lim=50"
               (kbtree-desc-offset-pairs kt "k_0010" "k_0013" 0 50)
               (cons 4 (list (cons 130 "k_0013") (cons 120 "k_0012")
                             (cons 110 "k_0011") (cons 100 "k_0010"))))

  ;; Direct KBTree range-edge (MIN / next-key-ge & MAX)
  (check-equal "KBTree edge empty tree -> #f" (kbtree-edge-pair (kbtree-empty) "a" "z" #f) #f)
  (check-equal "KBTree edge inverted -> #f" (kbtree-edge-pair kt "k_0200" "k_0100" #t) #f)
  (check-equal "KBTree edge empty subrange -> #f" (kbtree-edge-pair kt "k_0100a" "k_0100z" #f) #f)
  (check-equal "KBTree edge next-key-ge [k_0100a, k_0250a] MIN == k_0101"
               (kbtree-edge-pair kt "k_0100a" "k_0250a" #f) (cons 1010 "k_0101"))
  (check-equal "KBTree edge [k_0100a, k_0250a] MAX == k_0250"
               (kbtree-edge-pair kt "k_0100a" "k_0250a" #t) (cons 2500 "k_0250"))

  ;; 3. MVCC db-engine & tx descending offset scans, covering index-only scans, range edges & SSI!
  (define eng (br:make-mut (db-engine-new)))
  (define tid (db-engine-create-table eng (str->b "t") (str->b "a INT, b TEXT")))
  (define tid2 (db-engine-create-table eng (str->b "other") (str->b "x INT")))
  (define iid (db-engine-create-index eng tid (str->b "idx_t_b")))

  (define tx0 (br:make-mut (tx-begin eng #f)))
  (for ([i (in-range 1 121)])
    (define pk (* i 10))
    (define ik (format "k_~a" (~r (- 121 i) #:min-width 4 #:pad-string "0")))
    (tx-put tx0 tid pk (str->b (format "val_~a" i)))
    (tx-idx-put tx0 iid (str->b ik) pk))
  (check-true "Seed 120 rows for Wave 1 MVCC tests" (pair? (commit-status eng tx0)))

  ;; Engine wait-free descending scans
  (check-equal "db-engine-table-scan-range-offset-desc-span-fast [100, 500] off=2 lim=3"
               (eng-desc-offset-pairs eng tid 100 500 2 3)
               (cons 3 (list (cons 480 "val_48") (cons 470 "val_47") (cons 460 "val_46"))))
  (check-equal "db-engine-table-scan-range-offset-desc-span-fast missing table -> not-found"
               (eng-desc-offset-pairs eng 99 0 100 0 5) 'not-found)
  ;; Index keys are reversed wrt PK: k_0010 -> pk=1110, k_0030 -> pk=910.
  ;; Descending from k_0030 with off=2: k_0028 (pk=930), k_0027 (pk=940), k_0026 (pk=950)!
  (check-equal "db-engine-idx-scan-rows-offset-desc-span-fast [k_0010, k_0030] off=2 lim=3"
               (eng-idx-desc-offset-rows-pairs eng iid tid "k_0010" "k_0030" 2 3)
               (cons 3 (list (cons 930 "val_93") (cons 940 "val_94") (cons 950 "val_95"))))

  ;; Engine covering index-only key scans (ASC & DESC)
  (check-equal "db-engine-idx-scan-keys-offset-span-fast ASC [k_0010, k_0030] off=2 lim=3"
               (eng-idx-keys-offset-pairs eng iid "k_0010" "k_0030" 2 3 #f)
               (cons 3 (list (cons 1090 "k_0012") (cons 1080 "k_0013") (cons 1070 "k_0014"))))
  (check-equal "db-engine-idx-scan-keys-offset-span-fast DESC [k_0010, k_0030] off=2 lim=3"
               (eng-idx-keys-offset-pairs eng iid "k_0010" "k_0030" 2 3 #t)
               (cons 3 (list (cons 930 "k_0028") (cons 940 "k_0027") (cons 950 "k_0026"))))

  ;; Engine wait-free range-edge lookups
  (check-equal "db-engine-table-range-edge-span-fast MIN [105, 505]"
               (eng-table-edge-pair eng tid 105 505 #f) (cons 110 "val_11"))
  (check-equal "db-engine-table-range-edge-span-fast MAX [105, 505]"
               (eng-table-edge-pair eng tid 105 505 #t) (cons 500 "val_50"))
  (check-equal "db-engine-idx-range-edge-span-fast MIN [k_0010a, k_0030a]"
               (eng-idx-edge-pair eng iid "k_0010a" "k_0030a" #f) (cons 1100 "k_0011"))
  (check-equal "db-engine-idx-range-edge-span-fast MAX [k_0010a, k_0030a]"
               (eng-idx-edge-pair eng iid "k_0010a" "k_0030a" #t) (cons 910 "k_0030"))

  ;; Transactional dirty-overlay descending scans, covering key scans & range edges
  (define tx-d (br:make-mut (tx-begin eng #f)))
  (tx-put tx-d tid 495 (str->b "dirty_495"))
  (tx-idx-put tx-d iid (str->b "k_0029a") 495)
  (check-equal "Dirty tx-table-scan-range-offset-desc-span sees 495"
               (tx-desc-offset-pairs tx-d tid 100 500 0 3)
               (cons 3 (list (cons 500 "val_50") (cons 495 "dirty_495") (cons 490 "val_49"))))
  (check-equal "Dirty tx-idx-scan-rows-offset-desc-span sees k_0029a -> dirty_495"
               (tx-idx-desc-offset-rows-pairs tx-d iid tid "k_0010" "k_0030" 0 3)
               (cons 3 (list (cons 910 "val_91") (cons 495 "dirty_495") (cons 920 "val_92"))))
  (check-equal "Dirty tx-idx-scan-keys-offset-span ASC sees k_0029a"
               (tx-idx-keys-offset-pairs tx-d iid "k_0029" "k_0030" 0 3 #f)
               (cons 3 (list (cons 920 "k_0029") (cons 495 "k_0029a") (cons 910 "k_0030"))))
  (check-equal "Dirty tx-idx-scan-keys-offset-span DESC sees k_0029a"
               (tx-idx-keys-offset-pairs tx-d iid "k_0029" "k_0030" 0 3 #t)
               (cons 3 (list (cons 910 "k_0030") (cons 495 "k_0029a") (cons 920 "k_0029"))))
  (check-equal "Dirty tx-table-range-edge-span MAX [491, 499] == 495"
               (tx-table-edge-pair tx-d tid 491 499 #t) (cons 495 "dirty_495"))
  (check-equal "Dirty tx-idx-range-edge-span MIN [k_0029a, k_0030] == k_0029a"
               (tx-idx-edge-pair tx-d iid "k_0029a" "k_0030" #f) (cons 495 "k_0029a"))

  ;; SSI conflict check on tx-table-range-edge-span: phantom inside [100, 200] conflicts, outside succeeds!
  (define tx-e1 (br:make-mut (tx-begin eng #f)))
  (define tx-e2 (br:make-mut (tx-begin eng #f)))
  (define tx-ew (br:make-mut (tx-begin eng #f)))
  (check-equal "SSI tx-table-range-edge-span MIN [100, 200] == 100"
               (tx-table-edge-pair tx-e1 tid 100 200 #f) (cons 100 "val_10"))
  (check-equal "SSI tx-table-range-edge-span MAX [800, 900] == 900"
               (tx-table-edge-pair tx-e2 tid 800 900 #t) (cons 900 "val_90"))
  (tx-put tx-e1 tid2 1 (str->b "e1"))
  (tx-put tx-e2 tid2 2 (str->b "e2"))
  (tx-put tx-ew tid 105 (str->b "phantom_105"))
  (check-true "Concurrent writer commits key 105" (pair? (commit-status eng tx-ew)))
  (check-equal "SSI tx-table-range-edge-span [100, 200] conflicts on phantom 105!"
               (commit-status eng tx-e1) 'conflict)
  (check-true "SSI tx-table-range-edge-span [800, 900] succeeds (105 disjoint)!"
              (pair? (commit-status eng tx-e2)))

  ;; SSI conflict check on tx-idx-range-edge-span & tx-idx-scan-keys-offset-span!
  (define tx-ie1 (br:make-mut (tx-begin eng #f)))
  (define tx-ie2 (br:make-mut (tx-begin eng #f)))
  (define tx-ik1 (br:make-mut (tx-begin eng #f)))
  (define tx-iw  (br:make-mut (tx-begin eng #f)))
  (check-equal "SSI tx-idx-range-edge-span MAX [k_0040, k_0050] == k_0050"
               (tx-idx-edge-pair tx-ie1 iid "k_0040" "k_0050" #t) (cons 710 "k_0050"))
  (check-equal "SSI tx-idx-range-edge-span MIN [k_0090, k_0100] == k_0090"
               (tx-idx-edge-pair tx-ie2 iid "k_0090" "k_0100" #f) (cons 310 "k_0090"))
  (check-equal "SSI tx-idx-scan-keys-offset-span DESC [k_0040, k_0050] off=1 lim=2"
               (tx-idx-keys-offset-pairs tx-ik1 iid "k_0040" "k_0050" 1 2 #t)
               (cons 2 (list (cons 720 "k_0049") (cons 730 "k_0048"))))
  (tx-put tx-ie1 tid2 3 (str->b "ie1"))
  (tx-put tx-ie2 tid2 4 (str->b "ie2"))
  (tx-put tx-ik1 tid2 5 (str->b "ik1"))
  (tx-idx-put tx-iw iid (str->b "k_0045z") 755)
  (check-true "Concurrent writer commits index key k_0045z" (pair? (commit-status eng tx-iw)))
  (check-equal "SSI tx-idx-range-edge-span [k_0040, k_0050] conflicts on k_0045z!"
               (commit-status eng tx-ie1) 'conflict)
  (check-equal "SSI tx-idx-scan-keys-offset-span [k_0040, k_0050] conflicts on k_0045z!"
               (commit-status eng tx-ik1) 'conflict)
  (check-true "SSI tx-idx-range-edge-span [k_0090, k_0100] succeeds (k_0045z disjoint)!"
              (pair? (commit-status eng tx-ie2))))

(define (stats->list st)
  (list (br:field-ref st 'valid)
        (br:field-ref st 'total-rows)
        (br:field-ref st 'est-ndv)
        (br:field-ref st 'avg-fanout-x100)
        (br:field-ref st 'max-sample-mult)))

(define (test-idx-sample-stats!)
  (printf "\n=== 10c. Live 16-Quantile Index NDV / Fanout / Skew Sampler (Unique, Uniform, Skewed, Untracked) ===\n")
  (define eng (br:make-mut (db-engine-new)))
  (define tid (db-engine-create-table eng (str->b "metrics") (str->b "a INT, g INT, s TEXT")))
  (define tid2 (db-engine-create-table eng (str->b "side") (str->b "x INT")))
  (define iid-uniq-asc  (db-engine-create-index eng tid (str->b "idx_uniq_asc")))
  (define iid-uniq-desc (db-engine-create-index eng tid (str->b "idx_uniq_desc")))
  (define iid-grp20     (db-engine-create-index eng tid (str->b "idx_grp20")))
  (define iid-grp20-dsc (db-engine-create-index eng tid (str->b "idx_grp20_desc")))
  (define iid-skew      (db-engine-create-index eng tid (str->b "idx_skew")))
  (define iid-small     (db-engine-create-index eng tid (str->b "idx_small")))

  ;; Empty & missing index
  (check-equal "Empty index sample stats == (#t 0 0 100 0)"
               (stats->list (db-engine-idx-sample-stats eng iid-uniq-asc #f))
               (list #t 0 0 100 0))
  (check-equal "Missing index sample stats valid == #f"
               (br:field-ref (db-engine-idx-sample-stats eng 99 #f) 'valid)
               #f)

  ;; Seed distributions in one transaction:
  ;;   - small: 10 rows (2 groups of 5) -> exact NDV=2, fanout=500, max-mult=5
  ;;   - uniq-asc & uniq-desc: 400 unique SqlInt keys -> NDV=400, fanout=100, max-mult=1
  ;;   - grp20 & grp20-desc: 400 rows across 20 equal groups of 20 -> NDV=20, fanout=2000, max-mult=20
  ;;   - skew: 500 rows = 400 in group "HOT" + 100 unique "u_000".."u_099" -> max-mult=400, NDV near 101!
  (define tx0 (br:make-mut (tx-begin eng #f)))
  (for ([i (in-range 10)])
    (define-values (ks _l) (encode-col-plus-suffix (SqlInt (quotient i 5)) 0 #f #:rowid (+ i 1)))
    (tx-idx-put tx0 iid-small ks (+ i 1)))
  (for ([i (in-range 400)])
    (define rid (+ i 1))
    (define-values (ku-a _l1) (encode-col-plus-suffix (SqlInt i) 0 #f #:rowid rid))
    (define-values (ku-d _l2) (encode-col-plus-suffix (SqlInt i) 0 #t #:rowid rid))
    (define-values (kg-a _l3) (encode-col-plus-suffix (SqlInt (modulo i 20)) 0 #f #:rowid rid))
    (define-values (kg-d _l4) (encode-col-plus-suffix (SqlInt (modulo i 20)) 0 #t #:rowid rid))
    (tx-idx-put tx0 iid-uniq-asc ku-a rid)
    (tx-idx-put tx0 iid-uniq-desc ku-d rid)
    (tx-idx-put tx0 iid-grp20 kg-a rid)
    (tx-idx-put tx0 iid-grp20-dsc kg-d rid))
  (for ([i (in-range 500)])
    (define rid (+ i 1))
    (define txt (if (< i 400) "HOT" (format "u_~a" (~r (- i 400) #:min-width 3 #:pad-string "0"))))
    (define-values (ksk _l) (encode-col-plus-suffix (SqlText (str->b txt)) 0 #f #:rowid rid))
    (tx-idx-put tx0 iid-skew ksk rid))
  (check-true "Seed sampling distributions commits" (pair? (commit-status eng tx0)))

  ;; Verify exact stats on small, unique (ASC & DESC), and 20-group uniform (ASC & DESC)
  (check-equal "Small index (<16 rows, 2 groups of 5): exact (#t 10 2 500 5)"
               (stats->list (db-engine-idx-sample-stats eng iid-small #f))
               (list #t 10 2 500 5))
  (check-equal "Unique ASC (N=400): exact (#t 400 400 100 1)"
               (stats->list (db-engine-idx-sample-stats eng iid-uniq-asc #f))
               (list #t 400 400 100 1))
  (check-equal "Unique DESC (N=400): exact (#t 400 400 100 1)"
               (stats->list (db-engine-idx-sample-stats eng iid-uniq-desc #t))
               (list #t 400 400 100 1))
  (check-equal "20-group Uniform ASC (N=400, 20x20): exact (#t 400 20 2000 20)"
               (stats->list (db-engine-idx-sample-stats eng iid-grp20 #f))
               (list #t 400 20 2000 20))
  (check-equal "20-group Uniform DESC (N=400, 20x20): exact (#t 400 20 2000 20)"
               (stats->list (db-engine-idx-sample-stats eng iid-grp20-dsc #t))
               (list #t 400 20 2000 20))

  ;; Verify skewed distribution detects heavy skew (max-mult == 400) and accurate unbiased NDV (~101)
  (define st-skew (db-engine-idx-sample-stats eng iid-skew #f))
  (define skew-ndv (br:field-ref st-skew 'est-ndv))
  (define skew-max (br:field-ref st-skew 'max-sample-mult))
  (check-true (format "Skewed (400 HOT + 100 unique): total=500, max-mult=400, est-ndv=~a near 101" skew-ndv)
              (and (br:field-ref st-skew 'valid)
                   (= (br:field-ref st-skew 'total-rows) 500)
                   (= skew-max 400)
                   (>= skew-ndv 60)
                   (<= skew-ndv 160)))

  ;; Verify tx-idx-sample-stats is UNTRACKED (adds 0 SSI read ranges & triggers 0 spurious conflicts)
  (define tx-s (br:make-mut (tx-begin eng #f)))
  (define tx-w (br:make-mut (tx-begin eng #f)))
  (check-equal "tx-idx-sample-stats on clean grp20 matches engine"
               (stats->list (tx-idx-sample-stats tx-s iid-grp20 #f))
               (list #t 400 20 2000 20))
  (check-equal "tx-idx-sample-stats records 0 idx-read-ranges!"
               (tx-idx-read-range-count tx-s) 0)
  ;; Concurrent writer mutates iid-grp20 and commits
  (define-values (knew _ln) (encode-col-plus-suffix (SqlInt 0) 0 #f #:rowid 9999))
  (tx-idx-put tx-w iid-grp20 knew 9999)
  (check-true "Concurrent writer commits to sampled index" (pair? (commit-status eng tx-w)))
  ;; tx-s writes unrelated table tid2 and commits -> MUST SUCCEED (zero spurious conflict!)
  (tx-put tx-s tid2 1 (str->b "no_spurious_lock"))
  (check-true "tx-idx-sample-stats does NOT trigger spurious SSI conflict!"
              (pair? (commit-status eng tx-s)))

  ;; Verify tx-idx-sample-stats sees uncommitted overlay writes
  (define tx-ov (br:make-mut (tx-begin eng #f)))
  (for ([i (in-range 5)])
    (define-values (kd _ld) (encode-col-plus-suffix (SqlInt 99) 0 #f #:rowid (+ 100 i)))
    (tx-idx-put tx-ov iid-small kd (+ 100 i)))
  (check-equal "Dirty tx-idx-sample-stats sees new group (15 rows, 3 groups of 5)"
               (stats->list (tx-idx-sample-stats tx-ov iid-small #f))
               (list #t 15 3 500 5)))

;; ============================================================================
;; 11. Wave 2B: Path B CoW Pager Integration (Bigger-than-RAM Tiny Cache,
;;     2-Process Concurrent MVCC + Page Recycling + Cross-Process SSI + Crash Recovery)
;; ============================================================================

(define (commit-cow-status eng tx)
  (br:handle
   (lambda () (cons 'ok (db-engine-commit-cow eng tx)))
   (list (cons Conflict (lambda () 'conflict))
         (cons DiskIO   (lambda () 'disk-io)))))

(define (open-cow-status path cache-sets)
  (br:handle
   (lambda () (cons 'ok (db-engine-open-cow (str->b path) cache-sets)))
   (list (cons DiskIO       (lambda () 'disk-io))
         (cons Corrupt      (lambda () 'corrupt))
         (cons SqliteFormat (lambda () 'sqlite-format)))))

(define (test-cow-bigger-than-ram!)
  (printf "\n=== 11a. Path B CoW Engine: Tiny 16-Slot (64 KiB) Cache, 1,020 Rows, >6 KiB Overflow, Evict & Reopen ===\n")
  (define vd (make-virtual-disk))
  (with-sqlite-model-shims #:disk vd
    (lambda ()
      (define path "cow_big.db")
      ;; 4 sets * 4 ways = 16 resident 4 KiB slots = 64 KiB total cache!
      (define eng (br:make-mut (db-engine-open-cow (str->b path) 4)))
      (db-engine-set-sync-mode! eng 2) ; test FULL per-commit fsync accounting
      (check-true "db-engine-is-cow? is #t" (db-engine-is-cow? eng))
      (define st0 (db-engine-cow-stats eng))
      (check-true "CowEngineStats valid == #t" (br:field-ref st0 'valid))
      (check-equal "CowEngineStats capacity == 16 slots (4 sets * 4 ways)"
                   (br:field-ref st0 'capacity) 16)

      ;; Create table + 2 secondary indexes (persisted durably to CoW catalog!)
      (define tid   (db-engine-create-table eng (str->b "big") (str->b "id INT, grp INT, payload TEXT")))
      (define iid-k (db-engine-create-index eng tid (str->b "idx_grp")))
      (define iid-s (db-engine-create-index eng tid (str->b "idx_str")))
      (check-true "CoW create-table returns valid tid >= 0" (>= tid 0))
      (check-true "CoW create-index returns valid iids >= 0" (and (>= iid-k 0) (>= iid-s 0)))

      ;; Bulk-insert 1,020 rows including 20 large >6 KiB overflow payloads (7,000 bytes each = 140+ KiB!)
      (define tx0 (br:make-mut (tx-begin eng #f)))
      (define (expected-val i)
        (if (= (modulo i 51) 0)
            (let ([prefix (format "OVF_~a:" (~r i #:min-width 4 #:pad-string "0"))])
              (string-append prefix (make-string (- 7000 (string-length prefix))
                                                 (integer->char (+ 65 (modulo i 26))))))
            (format "row_~a" (~r i #:min-width 4 #:pad-string "0"))))
      (for ([i (in-range 1 1021)])
        (tx-put tx0 tid i (str->b (expected-val i)))
        (define-values (kg _lg) (encode-col-plus-suffix (SqlInt (modulo i 20)) 0 #f #:rowid i))
        (tx-idx-put tx0 iid-k kg i)
        (tx-idx-put tx0 iid-s (str->b (format "k_~a" (~r i #:min-width 4 #:pad-string "0"))) i))
      (define c0 (commit-cow-status eng tx0))
      (br:drop! tx0)
      (check-true "Bulk-insert 1,020 rows + 2 indexes + 20x 7 KiB overflow commits" (pair? c0))

      (define st1 (db-engine-cow-stats eng))
      (check-true (format "Pages written (~a) >> 16-slot cache capacity" (br:field-ref st1 'pages-written))
                  (> (br:field-ref st1 'pages-written) 40))
      ;; synchronous=FULL: one fsync per commit, after its meta write.
      (check-true "Fsyncs >= 5 (init + 3 DDL + 1 commit)" (>= (br:field-ref st1 'fsyncs) 5))

      ;; Evict every single cached page and verify resident drops to 0
      (define evicted (db-engine-cow-evict-all! eng))
      (check-true "cow-evict-all! evicted > 0 pages" (> evicted 0))
      (check-equal "Resident slots == 0 after evict-all!"
                   (br:field-ref (db-engine-cow-stats eng) 'resident) 0)

      ;; Close engine and REOPEN completely cold from virtual disk with tiny 4-set (16-slot) cache!
      (br:drop! eng)
      (define eng2 (br:make-mut (db-engine-open-cow (str->b path) 4)))
      (check-equal "Reopen finds table big" (db-engine-find-table eng2 (str->b "big")) tid)
      (check-equal "Reopen finds index idx_grp" (db-engine-find-index eng2 (str->b "idx_grp")) iid-k)
      (check-equal "Reopen finds index idx_str" (db-engine-find-index eng2 (str->b "idx_str")) iid-s)
      (check-equal "Reopen COUNT(*) fast == 1020" (db-engine-table-count-fast eng2 tid) 1020)
      (check-equal "Reopen idx COUNT fast == 1020" (db-engine-idx-count-fast eng2 iid-s) 1020)

      ;; Verify EVERY SINGLE ONE of the 1,020 rows (including all 20 x 7,000-byte overflow rows!)
      (define all-rows-ok
        (for/and ([i (in-range 1 1021)])
          (equal? (opt-bytes->str (db-engine-get-untracked eng2 tid i))
                  (expected-val i))))
      (check-true "All 1,020 rows (incl. 7 KiB overflow payloads) verified byte-for-byte after cold reopen"
                  all-rows-ok)

      ;; Verify cache actually thrashed & stayed bounded at <= 16 slots!
      (define st2 (db-engine-cow-stats eng2))
      (check-true (format "Cold reopen caused cache misses (~a) > 16 and evictions (~a) > 0"
                          (br:field-ref st2 'misses) (br:field-ref st2 'evictions))
                  (and (> (br:field-ref st2 'misses) 16)
                       (> (br:field-ref st2 'evictions) 0)
                       (<= (br:field-ref st2 'resident) 16)))

      ;; Evict again, then verify range-count / rank, offset-desc, tx-idx-scan-rows-offset-desc & sample-stats!
      (db-engine-cow-evict-all! eng2)
      (check-equal "CoW table-range-count-fast [200, 350] == 151"
                   (db-engine-table-range-count-fast eng2 tid 200 350) 151)
      (check-equal "CoW idx-range-count-fast [k_0200, k_0350] == 151"
                   (db-engine-idx-range-count-fast eng2 iid-s (str->b "k_0200") (str->b "k_0350")) 151)
      (check-equal "CoW table-scan-range-offset-desc [100, 900] off=100 lim=4"
                   (eng-desc-offset-pairs eng2 tid 100 900 100 4)
                   (cons 4 (list (cons 800 (expected-val 800))
                                 (cons 799 (expected-val 799))
                                 (cons 798 (expected-val 798))
                                 (cons 797 (expected-val 797)))))
      ;; Note: 51*15 = 765 is an overflow row; check descending scan directly over an overflow row too!
      (check-equal "CoW table-scan-range-offset-desc over 7 KiB overflow row 765"
                   (eng-desc-offset-pairs eng2 tid 764 766 1 1)
                   (cons 1 (list (cons 765 (expected-val 765)))))

      ;; Transactional COUNT(*), descending secondary index -> row scan, and live 16-quantile sample-stats!
      (define tx-r (br:make-mut (tx-begin eng2 #t)))
      (check-equal "CoW tx-table-count == 1020" (tx-table-count tx-r tid) 1020)
      (check-equal "CoW tx-idx-scan-rows-offset-desc [k_0100, k_0500] off=50 lim=3"
                   (tx-idx-desc-offset-rows-pairs tx-r iid-s tid "k_0100" "k_0500" 50 3)
                   (cons 3 (list (cons 450 (expected-val 450))
                                 (cons 449 (expected-val 449))
                                 (cons 448 (expected-val 448)))))
      ;; 1,020 rows across 20 equal groups of 51 -> exact NDV=20, fanout=5100, max-mult=51!
      (check-equal "CoW db-engine-idx-sample-stats (1020 rows, 20x51 groups)"
                   (stats->list (db-engine-idx-sample-stats eng2 iid-k #f))
                   (list #t 1020 20 5100 51))
      (check-equal "CoW tx-idx-sample-stats matches engine"
                   (stats->list (tx-idx-sample-stats tx-r iid-k #f))
                   (list #t 1020 20 5100 51))
      (br:drop! tx-r)
      (br:drop! eng2))))

(define (test-cow-two-process-mvcc-and-ssi!)
  (printf "\n=== 11b. Path B Simulated 2-Process MVCC: Cross-Process Sync, Reader Pinning, Recycling, SSI Write-Skew & Group Commit ===\n")
  (define vd (make-virtual-disk))
  (with-sqlite-model-shims #:disk vd
    (lambda ()
      (define path "shared_mp.db")
      ;; Two separate DbEngine instances (simulating 2 OS processes) on the SAME path + shared `.shm`!
      (define eng-a (br:make-mut (db-engine-open-cow (str->b path) 4)))
      (define eng-b (br:make-mut (db-engine-open-cow (str->b path) 4)))
      (db-engine-set-sync-mode! eng-a 2) ; FULL: immediate recycling & 1-fsync group-commit check

      ;; Process A creates table + inserts v1 rows
      (define tid (db-engine-create-table eng-a (str->b "acct") (str->b "id INT, bal TEXT")))
      (define tx-init (br:make-mut (tx-begin eng-a #f)))
      (tx-put tx-init tid 1 (str->b "v1_100"))
      (tx-put tx-init tid 2 (str->b "v1_200"))
      (tx-put tx-init tid 3 (str->b "v1_300"))
      (define c1 (commit-cow-status eng-a tx-init))
      (br:drop! tx-init)
      (check-true "Process A commits v1" (pair? c1))

      ;; Process B calls sync -> returns #t (picked up Process A's commit), second sync returns #f (fast path!)
      (check-equal "Process B db-engine-sync-cow! detects Process A commit"
                   (db-engine-sync-cow! eng-b) #t)
      (check-equal "Process B second sync-cow! is wait-free no-op (#f)"
                   (db-engine-sync-cow! eng-b) #f)
      (check-equal "Process B sees table acct" (db-engine-find-table eng-b (str->b "acct")) tid)
      (check-equal "Process B reads v1 k=1" (opt-bytes->str (db-engine-get-untracked eng-b tid 1)) "v1_100")

      ;; Process B pins long-lived read snapshot T_snap at v1
      (define t-snap (br:make-mut (tx-begin eng-b #t)))
      (check-equal "T_snap reads v1 k=1 == v1_100" (tx-get-span-str t-snap tid 1) "v1_100")

      ;; Process A overwrites k=1 across v2, v3, v4 while T_snap holds v1 pinned in `.shm`!
      (for ([v (in-list '("v2_100" "v3_100" "v4_100"))])
        (define tw (br:make-mut (tx-begin eng-a #f)))
        (tx-put tw tid 1 (str->b v))
        (define cr (commit-cow-status eng-a tw))
        (br:drop! tw)
        (check-true (format "Process A commits ~a while T_snap active" v) (pair? cr)))

      ;; Evict ALL cached pages on Process B -> T_snap MUST re-read v1 pages from disk!
      (db-engine-cow-evict-all! eng-b)
      (check-equal "T_snap STILL reads v1 k=1 == v1_100 from disk (0 recycled live pages!)"
                   (tx-get-span-str t-snap tid 1) "v1_100")
      (check-equal "T_snap STILL reads v1 k=2 == v1_200 from disk"
                   (tx-get-span-str t-snap tid 2) "v1_200")
      (check-equal "T_snap STILL reads v1 k=3 == v1_300 from disk"
                   (tx-get-span-str t-snap tid 3) "v1_300")

      (define rec-while-pinned (br:field-ref (db-engine-cow-stats eng-a) 'pages-recycled))
      ;; Drop T_snap -> unpins `.shm` reader slot!
      (br:drop! t-snap)

      ;; Process A commits v5 and v6 -> retired v1..v4 pages MUST now be recycled!
      (for ([v (in-list '("v5_100" "v6_100"))])
        (define tw (br:make-mut (tx-begin eng-a #f)))
        (tx-put tw tid 1 (str->b v))
        (define cr (commit-cow-status eng-a tw))
        (br:drop! tw)
        (check-true (format "Process A commits ~a after T_snap unpinned" v) (pair? cr)))

      (define rec-after-unpin (br:field-ref (db-engine-cow-stats eng-a) 'pages-recycled))
      (check-true (format "Pages recycled after T_snap unpinned (~a -> ~a) > 0!"
                          rec-while-pinned rec-after-unpin)
                  (and (> rec-after-unpin 0) (> rec-after-unpin rec-while-pinned)))

      ;; Process B syncs and sees v6_100
      (check-equal "Process B syncs to v6" (db-engine-sync-cow! eng-b) #t)
      (check-equal "Process B reads v6_100" (opt-bytes->str (db-engine-get-untracked eng-b tid 1)) "v6_100")

      ;; Cross-Process SSI Write-Skew: Process A & Process B both start at v6, read each other's key, write disjoint keys!
      (define ta (br:make-mut (tx-begin eng-a #f)))
      (define tb (br:make-mut (tx-begin eng-b #f)))
      (check-equal "Cross-proc SSI: Process A reads k=1" (tx-get-span-str ta tid 1) "v6_100")
      (check-equal "Cross-proc SSI: Process B reads k=2" (tx-get-span-str tb tid 2) "v1_200")
      (tx-put ta tid 2 (str->b "skew_from_a"))
      (tx-put tb tid 1 (str->b "skew_from_b"))
      (check-true "Cross-proc SSI: Process A commits first" (pair? (commit-cow-status eng-a ta)))
      (check-equal "Cross-proc SSI: Process B MUST abort with Conflict on write-skew!"
                   (commit-cow-status eng-b tb) 'conflict)
      (br:drop! ta)
      (br:drop! tb)

      ;; Path B CoW Group Commit (`db-batch-begin-cow` / `db-batch-try-apply!` / `db-batch-publish-cow!`):
      ;; 3 disjoint transactions coalesced into ONE commit: one fsync (synchronous=FULL).
      (define fsyncs-before (br:field-ref (db-engine-cow-stats eng-a) 'fsyncs))
      (define tg1 (br:make-mut (tx-begin eng-a #f)))
      (define tg2 (br:make-mut (tx-begin eng-a #f)))
      (define tg3 (br:make-mut (tx-begin eng-a #f)))
      (tx-put tg1 tid 10 (str->b "grp_10"))
      (tx-put tg2 tid 11 (str->b "grp_11"))
      (tx-put tg3 tid 12 (str->b "grp_12"))
      (define batch (br:make-mut (db-batch-begin-cow eng-a)))
      (check-true "CoW batch apply tx1" (db-batch-try-apply! eng-a batch tg1))
      (check-true "CoW batch apply tx2" (db-batch-try-apply! eng-a batch tg2))
      (check-true "CoW batch apply tx3" (db-batch-try-apply! eng-a batch tg3))
      (define pub-ver (db-batch-publish-cow! eng-a (br:read-val batch)))
      (br:drop! tg1)
      (br:drop! tg2)
      (br:drop! tg3)
      (define fsyncs-after (br:field-ref (db-engine-cow-stats eng-a) 'fsyncs))
      (check-true "CoW group commit published valid version" (> pub-ver 0))
      (check-equal "CoW group commit coalesced 3 txns into ONE fsync (delta == 1)"
                   (- fsyncs-after fsyncs-before) 1)
      ;; Process B syncs and sees all 3 group-committed rows!
      (check-equal "Process B syncs CoW group commit" (db-engine-sync-cow! eng-b) #t)
      (check-equal "Process B reads grp_10, grp_11, grp_12"
                   (list (opt-bytes->str (db-engine-get-untracked eng-b tid 10))
                         (opt-bytes->str (db-engine-get-untracked eng-b tid 11))
                         (opt-bytes->str (db-engine-get-untracked eng-b tid 12)))
                   (list "grp_10" "grp_11" "grp_12"))

      (br:drop! eng-a)
      (br:drop! eng-b))))

(define (test-cow-retry-another-writer!)
  (define vd (make-virtual-disk))
  (with-sqlite-model-shims #:disk vd
    (lambda ()
      (define (open-db)
        (define e (br:make-mut (db-engine-open-cow (str->b "retry.db") 32)))
        (db-engine-set-sync-mode! e 2) ; FULL: disable inline delta so leaf + catalog are separate writes
        e)
      (define a (open-db))
      (define tid (db-engine-create-table a (str->b "kv") (str->b "v TEXT")))
      (define b (open-db))
      (define (write! db v)
        (define tx (br:make-mut (tx-begin db #f)))
        (tx-put tx tid 1 (str->b v))
        (define result (commit-cow-status db tx))
        (br:drop! tx)
        result)
      ;; The data frame is on disk and in A's cache, but the catalog write
      ;; fails. B can now commit a different record with the same pid AND txid.
      (vdisk-set-crash-after-writes! vd 1)
      (check-equal "first writer fails after its leaf" (write! a "aborted") 'disk-io)
      (vdisk-reset-crash! vd)
      (check-true "second writer commits" (pair? (write! b "committed")))
      (check-true "first writer refreshes its snapshot" (db-engine-sync-cow! a))
      (check-equal "failed leaf is never visible in a later snapshot"
                   (opt-bytes->str (db-engine-get-untracked a tid 1)) "committed")
      (br:drop! b)
      (br:drop! a))))

(define (test-cow-crash-recovery!)
  (printf "\n=== 11c. Path B Torn-Write Dual-Meta Crash Recovery & Mid-Commit Fault Injection ===\n")
  (define vd (make-virtual-disk))
  (with-sqlite-model-shims #:disk vd
    (lambda ()
      (define path "crash_cow.db")
      (define eng (br:make-mut (db-engine-open-cow (str->b path) 4)))
      (db-engine-set-sync-mode! eng 2) ; FULL: alternate durable meta slots 0 <-> 1 per commit
      (define tid (db-engine-create-table eng (str->b "kv") (str->b "k INT, v TEXT")))

      ;; Commit v1 (table-create was txid=1 -> slot 1; commit v1 is txid=2 -> slot 0!)
      (define t1 (br:make-mut (tx-begin eng #f)))
      (tx-put t1 tid 1 (str->b "intact_v1"))
      (define c1 (commit-cow-status eng t1))
      (br:drop! t1)
      (check-true "Crash test: commit v1" (pair? c1))

      ;; Commit v2 (txid=3 -> slot 1!)
      (define t2 (br:make-mut (tx-begin eng #f)))
      (tx-put t2 tid 1 (str->b "newer_v2"))
      (tx-put t2 tid 2 (str->b "only_in_v2"))
      (define c2 (commit-cow-status eng t2))
      (br:drop! t2)
      (check-true "Crash test: commit v2" (pair? c2))
      ;; Drop as after a crash: a clean close would copy v2, self-anchored, into slot 0 (so a
      ;; corrupt slot 1 would lose nothing); with writes failing it leaves v1 there.
      (vdisk-set-crash-after-writes! vd 0)
      (br:drop! eng)
      (vdisk-reset-crash! vd)

      ;; Corrupt meta slot 1 (bytes [4096..8191]) to simulate torn meta write during v2!
      (define raw (vdisk-read-file-bytes vd path))
      (check-true "File size >= 8192 bytes" (>= (bytes-length raw) 8192))
      (define corrupted (bytes-copy raw))
      (bytes-copy! corrupted 4096 (make-bytes 64 #xDE))
      (vdisk-write-file-bytes! vd path corrupted)

      ;; Reopen MUST fall back cleanly to intact meta slot 0 (v1)!
      (define eng-rec (br:make-mut (db-engine-open-cow (str->b path) 4)))
      (db-engine-set-sync-mode! eng-rec 2) ; FULL: multi-write commit for 1-write fault injection
      (check-equal "Torn slot 1 recovery falls back to v1: k=1 == intact_v1"
                   (opt-bytes->str (db-engine-get-untracked eng-rec tid 1)) "intact_v1")
      (check-equal "Torn slot 1 recovery excludes uncommitted v2 row: k=2 == #f"
                   (opt-bytes->str (db-engine-get-untracked eng-rec tid 2)) #f)

      ;; Mid-commit crash fault injection: abort after 1 write -> DiskIO, writer lock released,
      ;; prior state intact, and subsequent commit succeeds cleanly!
      (vdisk-set-crash-after-writes! vd 1)
      (define t-crash (br:make-mut (tx-begin eng-rec #f)))
      (tx-put t-crash tid 1 (str->b "torn_mid_commit"))
      (check-equal "Mid-commit crash aborts with DiskIO"
                   (commit-cow-status eng-rec t-crash) 'disk-io)
      (br:drop! t-crash)
      (vdisk-reset-crash! vd)

      ;; Subsequent commit after crash MUST NOT deadlock (writer lock auto-dropped!) and persists!
      (define t-after (br:make-mut (tx-begin eng-rec #f)))
      (check-equal "State after failed mid-commit still intact_v1"
                   (tx-get-span-str t-after tid 1) "intact_v1")
      (tx-put t-after tid 3 (str->b "after_recovery"))
      (check-true "Commit after crash recovery succeeds (no writer-lock leak!)"
                  (pair? (commit-cow-status eng-rec t-after)))
      (br:drop! t-after)
      (br:drop! eng-rec)

      ;; Reopen verifies post-crash commit survived durably
      (define eng-fin (br:make-mut (db-engine-open-cow (str->b path) 4)))
      (check-equal "Post-crash commit persisted: k=1 == intact_v1, k=3 == after_recovery"
                   (list (opt-bytes->str (db-engine-get-untracked eng-fin tid 1))
                         (opt-bytes->str (db-engine-get-untracked eng-fin tid 3)))
                   (list "intact_v1" "after_recovery"))
      (br:drop! eng-fin)

      ;; Corrupt BOTH meta slots -> open MUST abort with Corrupt!
      (define raw2 (vdisk-read-file-bytes vd path))
      (define both-bad (bytes-copy raw2))
      (bytes-copy! both-bad 0 (make-bytes 64 #xAD))
      (bytes-copy! both-bad 4096 (make-bytes 64 #xAD))
      (vdisk-write-file-bytes! vd path both-bad)
      (check-equal "Corrupting BOTH dual-meta slots aborts with Corrupt"
                   (open-cow-status path 4) 'corrupt))))

;; ============================================================================
;; 12. Wave 1A: Crash-Safe 2-Phase In-Place `VACUUM` + `ENOSPC` Fault Injection
;;     + Configurable `PRAGMA synchronous` (`OFF`/`NORMAL`/`FULL`/`EXTRA`)
;; ============================================================================

(define (test-stream-merge!)
  ;; Blend overwrites, deletions, new keys and unchanged overflow entries.
  ;; The version check also catches accidentally stamping every row on rebuild.
  (define (key i) (str->b (~r i #:min-width 5 #:pad-string "0")))
  (define (old i) (if (zero? (modulo i 127)) (make-string 4217 #\v) (format "old~a" i)))
  (define (new i) (if (zero? (modulo i 89)) (make-string 5011 #\w) (format "new~a" i)))
  (define (seed? i) (and (< i 4096) (even? i)))
  (define (change? i) (not (= (modulo i 3) 0)))
  (define (delete? i) (zero? (modulo i 5)))
  (define (saved? i) (if (change? i) (not (delete? i)) (seed? i)))
  (define seed-b (br:make-mut (vec-new)))
  (define seed-k (br:make-mut (vec-new)))
  (define ws (br:make-mut (vec-new)))
  (define iws (br:make-mut (vec-new)))
  (define dels (br:make-mut (vec-new)))
  (define arena (br:make-mut (bytes-empty)))
  (for ([i (in-range 4129)])
    (when (seed? i)
      (vec-push! seed-b (BBulkEntry i (str->b (old i))))
      (vec-push! seed-k (KBulkEntry (key i) i (str->b (old i)))))
    (when (change? i)
      (define off (bytes-len arena))
      (unless (delete? i) (bytes-append! arena (str->b (new i))))
      (vec-push! ws (BPackedItem i off (if (delete? i) (BMERGE_DELETE_LEN) (- (bytes-len arena) off))))
      (define k (key i))
      (vec-push! iws (KPackedItem (bytes-window-u64 k 0) (bytes-len arena) (bytes-len k) (- i)))
      (bytes-append! arena k)
      (vec-push! dels (if (delete? i) 1 0))))
  (define bt (btree-from-sorted seed-b 3))
  (define kt (kbtree-from-sorted seed-k 3))
  (define b (btree-merge-rebuild-paged bt arena ws 1 7))
  (define k (kbtree-merge-rebuild-paged kt arena iws dels 1 7))
  (define n (for/sum ([i (in-range 4129)] #:when (saved? i)) 1))
  (check-true "mixed rebuild yields two valid trees"
              (and (btree-verify-invariants b) (kbtree-verify-invariants k)))
  (check-equal "merged and original cardinalities"
               (list (btree-count b) (kbtree-count k) (btree-count bt) (kbtree-count kt))
               (list n n 2048 2048))
  (check-true "mixed rebuild preserves values, rowids, versions and the old snapshot"
              (for/and ([i (in-range 4129)])
                (define changed (and (change? i) (or (seed? i) (saved? i))))
                (and (equal? (opt-bytes->str (btree-get-untracked b i))
                             (and (saved? i) (if (change? i) (new i) (old i))))
                     (equal? (kopt->pair (kbtree-get-untracked k (key i)))
                             (and (saved? i) (if (change? i) (cons (- i) "") (cons i (old i)))))
                     (equal? (opt-bytes->str (btree-get-untracked bt i)) (and (seed? i) (old i)))
                     (equal? (kopt->pair (kbtree-get-untracked kt (key i))) (and (seed? i) (cons i (old i))))
                     (eq? changed (btree-key-modified-since? bt b 3 i))
                     (eq? changed (kbtree-key-modified-since? kt k 3 (key i)))))))

(define (test-cow-read-ahead!)
  (define vd (make-virtual-disk))
  (with-sqlite-model-shims #:disk vd
    (lambda ()
      (define path "read_ahead.db")
      (define cp (br:make-mut (cow-pager-open (str->b path) 32)))
      (define alloc (br:make-mut (cow-alloc-begin cp 0 0)))
      (for ([pid (in-range 2 12)])
        (define leaf (btree-put (btree-empty) 1 (str->b (number->string pid)) 1))
        (br:handle (lambda () (btree-flush-dirty leaf 1))
                   (list (cons StoreBPage
                               (lambda (pt payload)
                                 (cow-pager-stage-node! cp alloc pt 1 payload))))))
      (cow-pager-drain! cp alloc)
      (cow-pager-publish-meta! cp (CowMetaHdr 1 0 0 0 0 0 12 1 1 1 0 (bytes-empty)))
      (define reads '())
      (define short? #f)
      (define (cold!)
        (cow-pager-evict-all! cp)
        (set! reads '()))
      (define (read! pid [ver 1])
        (define ref (cow-node-ref pid (COW_PT_BLEAF) #t))
        (br:handle
         (lambda ()
           (define leaf (cow-pager-load-bnode-io cp ref ver))
           (opt-bytes->str (btree-get-untracked leaf 1)))
         (list (cons Corrupt (lambda () 'corrupt))
               (cons FsPread
                     (lambda (fd buf raw-n raw-off)
                       (define n (br:read-val raw-n))
                       (define off (br:read-val raw-off))
                       (set! reads (cons (list (quotient off 4096) (quotient n 4096)) reads))
                       (if (and short? (> n 4096)) 4096 (sqlite_io_pread fd buf n off)))))))
      (cold!)
      (define before (cow-pager-cache-misses cp))
      (check-equal "all single-frame nodes round-trip through borrowed slices"
                   (map read! (range 2 12)) (map number->string (range 2 12)))
      (check-equal "sequential windows stop at the published high water mark"
                   (reverse reads) '((2 1) (3 7) (10 2)))
      (check-equal "each cold page counts once" (- (cow-pager-cache-misses cp) before) 10)
      (cold!)
      (set! short? #t)
      (check-equal "short speculative pread retries only the requested page" (map read! '(2 3)) '("2" "3"))
      (check-equal "retry starts at the original offset" (reverse reads) '((2 1) (3 7) (3 1)))
      (set! short? #f)
      (cold!)
      (define clean (vdisk-read-file-bytes vd path))
      (define bad (bytes-copy clean))
      (define at (+ (* 4 4096) 80))
      (bytes-copy! bad at (bytes (bitwise-xor 1 (bytes-ref bad at))))
      (vdisk-write-file-bytes! vd path bad)
      (check-equal "an unrequested corrupt frame does not poison an intact neighbor"
                   (map read! '(2 3 4)) '("2" "3" corrupt))
      (check-equal "prefetched frames are verified before decode" (reverse reads) '((2 1) (3 7)))
      (vdisk-write-file-bytes! vd path clean)
      (check-equal "the failed frame is not retained" (read! 4) "4")
      (cold!)
      (check-equal "prime a second sequential window" (map read! '(2 3)) '("2" "3"))
      (check-equal "a new version cannot use a cached window" (read! 4 2) 'corrupt)
      (check-equal "a version miss consults disk" (car reads) '(4 1))
      (check-equal "resize to 16 pages" (cow-pager-set-cache-sets! cp 4) 16)
      (set! reads '())
      (check-equal "tiny caches read single frames" (map read! '(2 3 4)) '("2" "3" "4"))
      (check-equal "tiny caches have no speculative reads" (reverse reads) '((2 1) (3 1) (4 1)))
      (br:drop! alloc)
      (br:drop! cp))))

(define (test-cow-node-references!)
  (define vd (make-virtual-disk))
  (with-sqlite-model-shims #:disk vd
    (lambda ()
      (define cp (br:make-mut (cow-pager-open (str->b "node_ref.db") 4)))
      (define alloc (br:make-mut (cow-alloc-begin cp 0 0)))
      (for ([size '(8 9000)] [start '(2 3)])
        (define row (make-string size #\x))
        (define leaf (btree-put (btree-empty) 42 (str->b row) 1))
        (define root
          (br:handle (lambda () (btree-flush-dirty leaf 1))
                     (list (cons StoreBPage
                                 (lambda (pt payload)
                                   (cow-pager-stage-node! cp alloc pt 1 payload))))))
        (define ref (btree-disk-pid root))
        (check-true "leaf reference" (cow-node-leaf? ref))
        (check-equal "single-frame bit matches the encoded size" (cow-node-single? ref) (= size 8))
        (check-equal "reference round-trips to a physical page number" (cow-node-pid ref) start)
        (define (load-ref r)
          (br:handle (lambda () (cow-pager-load-bnode cp r 1))
                     (list (cons Corrupt (lambda () 'corrupt)))))
        (check-equal "node lookup verifies the leaf bit"
                     (load-ref (cow-node-ref start (COW_PT_BINTERNAL) (= size 8))) 'corrupt)
        (check-equal "node lookup verifies the overflow bit"
                     (load-ref (cow-node-ref start (COW_PT_BLEAF) (not (= size 8)))) 'corrupt)
        (check-equal "valid reference after failed probes"
                     (opt-bytes->str (btree-get-untracked (load-ref ref) 42)) row)
        (define retired '())
        (br:handle (lambda () (btree-retire-all! root))
                   (list (cons RetireBPage (lambda (r) (set! retired (cons r retired))))
                         (cons LoadBNode (lambda (_p _t) (error "unnecessary leaf read")))))
        (check-equal "retire a leaf without reading its contents" retired (list ref)))
      (br:drop! alloc)
      (br:drop! cp))))

(define (test-cow-recycled-chain!)
  (define vd (make-virtual-disk))
  (with-sqlite-model-shims #:disk vd
    (lambda ()
      (define path (str->b "recycled_chain.db"))
      (define a (br:make-mut (cow-pager-open path 4)))
      (define b (br:make-mut (cow-pager-open path 4)))
      (define (write! pager seq ids)
        (define pages (br:make-mut (vec-new)))
        (for ([p (in-list ids)]) (vec-push! pages p))
        (cow-pager-write-chain-at! pager pages (COW_PT_BLEAF) seq
                                   (str->b (make-string (* 4064 (length ids)) #\a)))
        (br:drop! pages))
      (define (retire!)
        (define pages (br:make-mut (vec-new)))
        (cow-pager-collect-chain-pids! a 2 pages)
        (define result
          (for/fold ([ids '()]) ([_ (in-range (vec-len pages))])
            (cons (vector-ref (br:union-values (vec-pop! pages)) 0) ids)))
        (br:drop! pages)
        result)
      ;; A caches a chain. Later B reuses the head, a middle frame, and
      ;; the old tail. Page 4 is now a different live node.
      (write! a 1 '(2 3 4))
      (write! b 6 '(4))
      (write! b 6 '(2 3 5))
      (check-equal "retirement never follows stale links to a recycled tail"
                   (retire!) '(2 3 5))
      (write! b 10 '(2 7))
      (check-equal "retirement observes a recycled head in another process"
                   (retire!) '(2 7))
      ;; A torn chain cannot authorize recycling another node, even if the
      ;; other frame has a valid CRC. Exercise both type and version checks.
      (write! b 11 '(2 8))
      (write! b 11 '(8))
      (check-equal "stop before an unexpected leaf" (retire!) '(2))
      (write! b 12 '(2 9))
      (write! b 13 '(6 9))
      (check-equal "stop before another chain's overflow frame" (retire!) '(2))
      (br:drop! b)
      (br:drop! a))))

(define (test-cow-bulk-reuse!)
  (define vd (make-virtual-disk))
  (with-sqlite-model-shims #:disk vd
    (lambda ()
      (define path "bulk_reuse.db")
      (define cp (br:make-mut (cow-pager-open (str->b path) 4)))
      (define (place! pid pt data)
        (define ids (br:make-mut (vec-new)))
        (vec-push! ids pid)
        (cow-pager-write-chain-at! cp ids pt 1 data)
        (br:drop! ids))
      (define free (br:make-mut (vec-new)))
      (for ([pid (append (range 2 12) '(14 15 17))])
        (vec-push! free (CowFreedPage pid 0)))
      ;; Pages 12, 13 and 16 are not free. Leave a live frame in a gap.
      (place! 12 (COW_PT_BLEAF) (str->b "protected"))
      (place! 18 (COW_PT_FREELIST) (cow-freelist-encode free))
      (cow-pager-publish-meta! cp (CowMetaHdr 1 0 0 0 18 1 19 1 1 1 0 (bytes-empty)))
      (define alloc (br:make-mut (cow-alloc-begin cp 1 0)))
      (define (stage! data) (cow-pager-stage-chain! cp alloc (COW_PT_KBLEAF) 2 data))
      (for ([pid (in-range 2 10)])
        (check-equal "reuse in retirement order" (stage! (str->b "single")) pid))
      ;; One overflow chain spans three disjoint reusable runs, then appends.
      (define big (racket-bytes->sqlite-model-bytes
                   (apply bytes-append (for/list ([i (in-range 9)]) (make-bytes 4064 i)))))
      (check-equal "bulk chain starts on a recycled page" (stage! big) 10)
      (check-equal "all reusable frames consumed" (br:field-ref alloc 'recycled-count) 13)
      (check-equal "only four new frames allocated" (br:field-ref alloc 'next-pid) 23)
      (vdisk-set-crash-after-writes! vd 0 (+ 4096 15))
      (check-equal "partial final run reports PageDiskIO"
                   (br:handle (lambda () (cow-pager-drain! cp alloc))
                              (list (cons PageDiskIO (lambda () 'short)))) 'short)
      (vdisk-reset-crash! vd)
      (cow-pager-drain! cp alloc)
      (cow-pager-evict-all! cp)
      (check-equal "a gap was not overwritten"
                   (b->str (cow-pager-read-chain cp 12 1 (COW_PT_BLEAF))) "protected")
      (check-true "a cold read follows the real links across gaps and the append boundary"
                  (bytes-eq big (cow-pager-read-chain cp 10 2 (COW_PT_KBLEAF))))
      (br:drop! free)
      (br:drop! alloc)
      (br:drop! cp))))

(define (test-cow-relocation-batches!)
  (define vd (make-virtual-disk))
  (with-sqlite-model-shims #:disk vd
    (lambda ()
      (define path "relocate.db")
      (define cp (br:make-mut (cow-pager-open (str->b path) 4)))
      (define initial (cow-pager-pages-written cp)) ; new file initializes two metadata slots
      (define (writes) (- (cow-pager-pages-written cp) initial))
      (define a (br:make-mut (cow-alloc-sequential 2 68)))
      (define big (apply bytes-append (for/list ([i (in-range 64)]) (make-bytes 4064 i))))
      (define data (racket-bytes->sqlite-model-bytes (bytes-append big #"extra")))
      (define (try-io f)
        (br:handle f (list (cons PageDiskIO (lambda () 'io-failure)))))
      (define (stage b) (cow-pager-stage-chain! cp a (COW_PT_CATALOG) 1 b))
      (check-equal "overflow chain starts at page 2" (stage data) 2)
      (check-equal "automatic drain writes exactly 64 pages" (writes) 64)
      (check-equal "next chain shares the tail buffer" (stage (str->b "tail")) 67)
      (check-equal "guard stops relocation at the first live page"
                   (try-io (lambda () (stage data))) 'io-failure)
      (check-equal "guard leaves the allocation intact" (br:field-ref a 'next-pid) 68)
      (vdisk-set-crash-after-writes! vd 0 (+ 4096 13))
      (check-equal "short write after a full frame aborts the drain"
                   (try-io (lambda () (cow-pager-drain! cp a))) 'io-failure)
      (check-equal "failed batch is excluded from the write count" (writes) 64)
      (vdisk-reset-crash! vd)
      (cow-pager-drain! cp a)
      (cow-pager-drain! cp a)
      (check-equal "retry writes each buffered frame once" (writes) 66)
      (check-equal "no writes beyond the reserved interval" (bytes-length (vdisk-read-file-bytes vd path)) (* 68 4096))
      (check-true "all 65 frame checksums, payloads and links survive a batch boundary"
                  (bytes-eq data (cow-pager-read-chain cp 2 1 (COW_PT_CATALOG))))
      (check-equal "final independent frame has a separate checksum"
                   (b->str (cow-pager-read-chain cp 67 1 (COW_PT_CATALOG))) "tail")
      (br:drop! a)
      (br:drop! cp))))

(define (test-cow-vacuum-and-shrink!)
  (printf "\n=== 12a. Crash-Safe 2-Phase In-Place VACUUM (800 -> 50 rows, File Shrink, BUSY Guard & Dual-Meta Safety) ===\n")
  ;; :memory: engine VACUUM is a clean 0 no-op
  (define mem-eng (br:make-mut (db-engine-new)))
  (check-equal ":memory: db-engine-vacuum! returns 0" (db-engine-vacuum! mem-eng) 0)
  (br:drop! mem-eng)

  (define vd (make-virtual-disk))
  (with-sqlite-model-shims #:disk vd
    (lambda ()
      (define path "vacuum_shrink.db")
      (define eng (br:make-mut (db-engine-open-cow (str->b path) 4)))
      (define tid   (db-engine-create-table eng (str->b "records") (str->b "id INT, grp INT, code TEXT")))
      (define iid-g (db-engine-create-index eng tid (str->b "idx_rec_grp")))
      (define iid-c (db-engine-create-index eng tid (str->b "idx_rec_code")))
      (check-true "VACUUM setup: created table + 2 secondary indexes"
                  (and (>= tid 0) (>= iid-g 0) (>= iid-c 0)))

      ;; Helper for deterministic row value (includes >4 KiB overflow rows to exercise multi-page chains!)
      (define (row-val i)
        (if (= (modulo i 25) 0)
            (let ([pfx (format "BIG_~a:" (~r i #:min-width 4 #:pad-string "0"))])
              (string-append pfx (make-string (- 5200 (string-length pfx))
                                              (integer->char (+ 65 (modulo i 26))))))
            (format "payload_row_~a_padding_data_0123456789abcdef" (~r i #:min-width 4 #:pad-string "0"))))
      (define (code-key i)
        (format "code_~a" (~r i #:min-width 4 #:pad-string "0")))
      (define (grp-key i)
        (define-values (k _l) (encode-col-plus-suffix (SqlInt (modulo i 10)) 0 #f #:rowid i))
        k)

      ;; Insert 800 rows + 2 secondary indexes (in 2 commits so pages are fragmented across commits)
      (for ([batch (in-list (list (cons 1 401) (cons 401 801)))])
        (define tx (br:make-mut (tx-begin eng #f)))
        (for ([i (in-range (car batch) (cdr batch))])
          (tx-put tx tid i (str->b (row-val i)))
          (tx-idx-put tx iid-g (grp-key i) i)
          (tx-idx-put tx iid-c (str->b (code-key i)) i))
        (define cr (commit-cow-status eng tx))
        (br:drop! tx)
        (check-true (format "Seed rows ~a..~a commits" (car batch) (- (cdr batch) 1)) (pair? cr)))

      (check-equal "Before delete: COUNT(*) == 800" (db-engine-table-count-fast eng tid) 800)
      (check-equal "Before delete: idx_rec_grp count == 800" (db-engine-idx-count-fast eng iid-g) 800)
      (check-equal "Before delete: idx_rec_code count == 800" (db-engine-idx-count-fast eng iid-c) 800)

      (define file-size-before (bytes-length (vdisk-read-file-bytes vd path)))
      (check-true (format "file_size_before (~a bytes) > 200 KiB" file-size-before)
                  (> file-size-before (* 200 1024)))

      ;; Delete 750 rows (keys 51..800), leaving only rows 1..50!
      (define tx-del (br:make-mut (tx-begin eng #f)))
      (for ([i (in-range 51 801)])
        (tx-delete tx-del tid i)
        (tx-idx-delete tx-del iid-g (grp-key i))
        (tx-idx-delete tx-del iid-c (str->b (code-key i))))
      (define cd (commit-cow-status eng tx-del))
      (br:drop! tx-del)
      (check-true "Delete 750 rows + 2 index entries commits" (pair? cd))
      (check-equal "After delete: COUNT(*) == 50" (db-engine-table-count-fast eng tid) 50)

      ;; Active local reader snapshot MUST cause db-engine-vacuum! to return 1 (SQLITE_BUSY)!
      (define tx-busy (br:make-mut (tx-begin eng #t)))
      (check-equal "VACUUM returns 1 (SQLITE_BUSY) while local reader snapshot is active"
                   (db-engine-vacuum! eng) 1)
      (check-equal "Active reader still reads intact row 25 after BUSY vacuum"
                   (tx-get-span-str tx-busy tid 25) (row-val 25))
      (br:drop! tx-busy)

      ;; Active simulated cross-process reader snapshot MUST also cause BUSY!
      (define eng-peer (br:make-mut (db-engine-open-cow (str->b path) 4)))
      (define tx-peer (br:make-mut (tx-begin eng-peer #t)))
      (check-equal "VACUUM returns 1 (SQLITE_BUSY) while cross-process reader snapshot is active"
                   (db-engine-vacuum! eng) 1)
      (br:drop! tx-peer)
      (br:drop! eng-peer)

      ;; Now NO readers are open -> run 2-phase in-place VACUUM!
      (check-equal "db-engine-vacuum! succeeds (returns 0)" (db-engine-vacuum! eng) 0)
      (define file-size-after (bytes-length (vdisk-read-file-bytes vd path)))
      (check-true (format "VACUUM shrank file >3x: ~a -> ~a bytes" file-size-before file-size-after)
                  (< file-size-after (quotient file-size-before 3)))

      ;; Evict all caches & verify all 50 remaining rows, both indexes, and deleted absences!
      (db-engine-cow-evict-all! eng)
      (check-equal "Post-VACUUM (evicted) COUNT(*) == 50" (db-engine-table-count-fast eng tid) 50)
      (check-equal "Post-VACUUM (evicted) idx_rec_grp count == 50" (db-engine-idx-count-fast eng iid-g) 50)
      (check-equal "Post-VACUUM (evicted) idx_rec_code count == 50" (db-engine-idx-count-fast eng iid-c) 50)
      (define live-ok
        (and (for/and ([i (in-range 1 51)])
               (equal? (opt-bytes->str (db-engine-get-untracked eng tid i)) (row-val i)))
             (for/and ([i (in-range 51 801 25)])
               (not (opt-bytes->str (db-engine-get-untracked eng tid i))))
             (= (length (eng-idx-scan-fast-pairs eng iid-c "code_0001" "code_0800")) 50)))
      (check-true "Post-VACUUM live reads verify all 50 rows (incl. overflow rows 25 & 50) + both indexes"
                  live-ok)

      ;; Close & cold reopen from compacted file!
      (br:drop! eng)
      (define eng2 (br:make-mut (db-engine-open-cow (str->b path) 4)))
      (check-equal "Cold reopen COUNT(*) == 50" (db-engine-table-count-fast eng2 tid) 50)
      (check-equal "Cold reopen idx_rec_grp count == 50" (db-engine-idx-count-fast eng2 iid-g) 50)
      (check-equal "Cold reopen idx_rec_code count == 50" (db-engine-idx-count-fast eng2 iid-c) 50)
      (define reopen-ok
        (and (for/and ([i (in-range 1 51)])
               (equal? (opt-bytes->str (db-engine-get-untracked eng2 tid i)) (row-val i)))
             (equal? (eng-idx-scan-fast-pairs eng2 iid-c "code_0001" "code_0005")
                     '(("code_0001" . 1) ("code_0002" . 2) ("code_0003" . 3)
                       ("code_0004" . 4) ("code_0005" . 5)))
             (equal? (stats->list (db-engine-idx-sample-stats eng2 iid-g #f))
                     (list #t 50 10 500 5))))
      (check-true "Cold reopen verifies all 50 rows, code index range, and 10x5 group index stats"
                  reopen-ok)
      (br:drop! eng2)

      ;; Verify BOTH dual-meta slots (slot 0 AND slot 1) independently recover the compacted DB!
      (define clean-bytes (vdisk-read-file-bytes vd path))
      (for ([corrupt-slot (in-list '(0 1))])
        (define bad (bytes-copy clean-bytes))
        (bytes-copy! bad (* corrupt-slot 4096) (make-bytes 64 #xCC))
        (vdisk-write-file-bytes! vd path bad)
        (define eng-s (br:make-mut (db-engine-open-cow (str->b path) 4)))
        (define slot-ok
          (and (= (db-engine-table-count-fast eng-s tid) 50)
               (equal? (opt-bytes->str (db-engine-get-untracked eng-s tid 1)) (row-val 1))
               (equal? (opt-bytes->str (db-engine-get-untracked eng-s tid 25)) (row-val 25))
               (equal? (opt-bytes->str (db-engine-get-untracked eng-s tid 50)) (row-val 50))))
        (br:drop! eng-s)
        (check-true (format "Post-VACUUM dual-meta safety: corrupting slot ~a recovers all 50 rows from other slot!"
                            corrupt-slot)
                    slot-ok))
      ;; Restore clean compacted file and verify post-VACUUM commit works cleanly!
      (vdisk-write-file-bytes! vd path clean-bytes)
      (define eng3 (br:make-mut (db-engine-open-cow (str->b path) 4)))
      (define tx-post (br:make-mut (tx-begin eng3 #f)))
      (tx-put tx-post tid 999 (str->b "post_vacuum_row"))
      (check-true "Commit after VACUUM succeeds cleanly" (pair? (commit-cow-status eng3 tx-post)))
      (br:drop! tx-post)
      (check-equal "Post-VACUUM committed row readable"
                   (opt-bytes->str (db-engine-get-untracked eng3 tid 999)) "post_vacuum_row")
      (br:drop! eng3))))

(define (test-cow-enospc-fault-injection!)
  (printf "\n=== 12b. Deterministic ENOSPC / DiskIO Fault Injection (k = 0, 1, 2, 5 during Commits & VACUUM) ===\n")
  (define vd (make-virtual-disk))
  (with-sqlite-model-shims #:disk vd
    (lambda ()
      (define path "enospc_fault.db")
      (define eng (br:make-mut (db-engine-open-cow (str->b path) 4)))
      (define tid (db-engine-create-table eng (str->b "docs") (str->b "id INT, body TEXT")))
      (define iid (db-engine-create-index eng tid (str->b "idx_docs")))

      ;; Seed 200 baseline rows
      (define tx0 (br:make-mut (tx-begin eng #f)))
      (for ([i (in-range 1 201)])
        (tx-put tx0 tid i (str->b (format "base_~a" i)))
        (tx-idx-put tx0 iid (str->b (format "d_~a" (~r i #:min-width 4 #:pad-string "0"))) i))
      (check-true "ENOSPC seed 200 rows commits" (pair? (commit-cow-status eng tx0)))
      (br:drop! tx0)

      (define expected-cnt 200)
      ;; 1. Fault-inject during multi-page commits at k = 0, 1, 2, 5
      (for ([k (in-list '(0 1 2 5))])
        (define base-k (* (+ k 1) 1000))
        (define tx-fail (br:make-mut (tx-begin eng #f)))
        ;; Insert 160 rows (>= 7 page writes before meta flip -> k=0,1,2,5 all fail before meta!)
        (for ([j (in-range 160)])
          (define rk (+ base-k j))
          (tx-put tx-fail tid rk (str->b (format "uncommitted_~a_~a" k j)))
          (tx-idx-put tx-fail iid (str->b (format "u_~a_~a" k (~r j #:min-width 4 #:pad-string "0"))) rk))
        (sqlite_io_inject_fail_after k)
        (define res (commit-cow-status eng tx-fail))
        (sqlite_io_inject_fail_after -1)
        (br:drop! tx-fail)
        (check-equal (format "Commit with sqlite_io_inject_fail_after(~a) aborts gracefully with DiskIO" k)
                     res 'disk-io)

        ;; Verify pre-failure DB 100% intact on LIVE read!
        (check-equal (format "Live COUNT(*) unchanged (~a) after ENOSPC k=~a" expected-cnt k)
                     (db-engine-table-count-fast eng tid) expected-cnt)
        (check-equal (format "Live read excludes aborted key ~a after ENOSPC k=~a" base-k k)
                     (opt-bytes->str (db-engine-get-untracked eng tid base-k)) #f)
        (check-equal (format "Live read preserves baseline row 42 after ENOSPC k=~a" k)
                     (opt-bytes->str (db-engine-get-untracked eng tid 42)) "base_42")

        ;; Close & cold reopen -> verify pre-failure DB 100% intact on DISK!
        (br:drop! eng)
        (set! eng (br:make-mut (db-engine-open-cow (str->b path) 4)))
        (check-equal (format "Cold reopen COUNT(*) unchanged (~a) after ENOSPC k=~a" expected-cnt k)
                     (db-engine-table-count-fast eng tid) expected-cnt)
        (check-equal (format "Cold reopen excludes aborted key ~a after ENOSPC k=~a" base-k k)
                     (opt-bytes->str (db-engine-get-untracked eng tid base-k)) #f)

        ;; Next commit succeeds once fault injection is disabled (proves WRITER_LOCK was released!)
        (define ok-key (+ 9000 k))
        (define tx-ok (br:make-mut (tx-begin eng #f)))
        (tx-put tx-ok tid ok-key (str->b (format "after_enospc_~a" k)))
        (tx-idx-put tx-ok iid (str->b (format "z_~a" k)) ok-key)
        (define cr-ok (commit-cow-status eng tx-ok))
        (br:drop! tx-ok)
        (set! expected-cnt (+ expected-cnt 1))
        (check-true (format "Next commit succeeds after ENOSPC k=~a cleared (writer lock released!)" k)
                    (pair? cr-ok))
        (check-equal (format "Post-recovery committed row ~a readable" ok-key)
                     (opt-bytes->str (db-engine-get-untracked eng tid ok-key))
                     (format "after_enospc_~a" k)))

      ;; 2. Fault-inject during VACUUM at k = 0, 1, 2, 5 (and deeper k = 12 hitting Phase 2!)
      (define tx-trim (br:make-mut (tx-begin eng #f)))
      (for ([i (in-range 101 201)])
        (tx-delete tx-trim tid i)
        (tx-idx-delete tx-trim iid (str->b (format "d_~a" (~r i #:min-width 4 #:pad-string "0")))))
      (check-true "Trim 100 rows before ENOSPC-during-VACUUM commits"
                  (pair? (commit-cow-status eng tx-trim)))
      (br:drop! tx-trim)
      (set! expected-cnt (- expected-cnt 100))

      (for ([k (in-list '(0 1 2 5 12))])
        (sqlite_io_inject_fail_after k)
        (define vrc (db-engine-vacuum! eng))
        (sqlite_io_inject_fail_after -1)
        (check-equal (format "VACUUM with sqlite_io_inject_fail_after(~a) fails gracefully with -1" k)
                     vrc -1)

        ;; Verify DB 100% intact on LIVE read!
        (define live-intact
          (and (= (db-engine-table-count-fast eng tid) expected-cnt)
               (= (db-engine-idx-count-fast eng iid) expected-cnt)
               (for/and ([i (in-range 1 101)])
                 (equal? (opt-bytes->str (db-engine-get-untracked eng tid i))
                         (format "base_~a" i)))))
        (check-true (format "Live DB 100% intact after failed VACUUM k=~a" k) live-intact)

        ;; Verify DB 100% intact on COLD REOPEN!
        (br:drop! eng)
        (set! eng (br:make-mut (db-engine-open-cow (str->b path) 4)))
        (define reopen-intact
          (and (= (db-engine-table-count-fast eng tid) expected-cnt)
               (= (db-engine-idx-count-fast eng iid) expected-cnt)
               (equal? (opt-bytes->str (db-engine-get-untracked eng tid 1)) "base_1")
               (equal? (opt-bytes->str (db-engine-get-untracked eng tid 100)) "base_100")
               (not (opt-bytes->str (db-engine-get-untracked eng tid 150)))))
        (check-true (format "Cold reopen DB 100% intact after failed VACUUM k=~a" k) reopen-intact)

        ;; Verify writer lock released & next commit succeeds cleanly!
        (define rk (+ 19000 k))
        (define tx-next (br:make-mut (tx-begin eng #f)))
        (tx-put tx-next tid rk (str->b (format "post_vac_fail_~a" k)))
        (tx-idx-put tx-next iid (str->b (format "zv_~a" (~r k #:min-width 2 #:pad-string "0"))) rk)
        (define crn (commit-cow-status eng tx-next))
        (br:drop! tx-next)
        (set! expected-cnt (+ expected-cnt 1))
        (check-true (format "Next commit succeeds after failed VACUUM k=~a" k) (pair? crn)))

      ;; Finally, with fault injection disabled, VACUUM completes cleanly!
      (check-equal "Final VACUUM succeeds cleanly once fault injection is disabled"
                   (db-engine-vacuum! eng) 0)
      (check-equal "Final COUNT(*) matches expected after recovery + VACUUM"
                   (db-engine-table-count-fast eng tid) expected-cnt)
      (br:drop! eng))))

(define (test-cow-sync-modes-and-fullfsync!)
  (printf "\n=== 12c. Configurable Sync Modes (0=OFF, 1=NORMAL, 2=FULL, 3=EXTRA/F_FULLFSYNC) ===\n")
  (define mem-eng (br:make-mut (db-engine-new)))
  (check-equal ":memory: default sync mode == 0" (db-engine-get-sync-mode mem-eng) 0)
  (db-engine-set-sync-mode! mem-eng 3)
  (check-equal ":memory: set-sync-mode is safe no-op" (db-engine-get-sync-mode mem-eng) 0)
  (br:drop! mem-eng)

  (define vd (make-virtual-disk))
  (with-sqlite-model-shims #:disk vd
    (lambda ()
      (define path "sync_modes.db")
      (define eng (br:make-mut (db-engine-open-cow (str->b path) 4)))
      (check-equal "Default CowPager sync mode == 1 (NORMAL)" (db-engine-get-sync-mode eng) 1)
      (define tid (db-engine-create-table eng (str->b "s") (str->b "k INT, v TEXT")))

      ;; Mode 0 (OFF): 0 fsyncs performed per commit
      (db-engine-set-sync-mode! eng 0)
      (check-equal "Sync mode set to 0 (OFF)" (db-engine-get-sync-mode eng) 0)
      (define f0 (br:field-ref (db-engine-cow-stats eng) 'fsyncs))
      (define t0 (br:make-mut (tx-begin eng #f)))
      (tx-put t0 tid 1 (str->b "m0"))
      (check-true "Commit in sync mode 0 (OFF) succeeds" (pair? (commit-cow-status eng t0)))
      (br:drop! t0)
      (check-equal "Sync mode 0 (OFF) performs 0 fsyncs"
                   (- (br:field-ref (db-engine-cow-stats eng) 'fsyncs) f0) 0)

      ;; Mode 1 (NORMAL: no fsync until `COW_NORMAL_SYNC_PAGES` pages are unsynced), Mode 2
      ;; (FULL: one fsync after the meta write), Mode 3 (EXTRA/F_FULLFSYNC), clamping (>3 -> 3)
      (for ([spec (in-list '((1 1 2 "m1" 0) (2 2 3 "m2" 1) (3 3 4 "m3" 1) (99 3 5 "m99" 1)))])
        (define req-mode (first spec))
        (define exp-mode (second spec))
        (define key (third spec))
        (define val (fourth spec))
        (define exp-fsyncs (fifth spec))
        (db-engine-set-sync-mode! eng req-mode)
        (check-equal (format "Set sync mode ~a -> stored ~a" req-mode exp-mode)
                     (db-engine-get-sync-mode eng) exp-mode)
        (define fb (br:field-ref (db-engine-cow-stats eng) 'fsyncs))
        (define tx (br:make-mut (tx-begin eng #f)))
        (tx-put tx tid key (str->b val))
        (check-true (format "Commit in sync mode ~a succeeds" exp-mode)
                    (pair? (commit-cow-status eng tx)))
        (br:drop! tx)
        (check-equal (format "Sync mode ~a performs ~a fsync(s) per commit" exp-mode exp-fsyncs)
                     (- (br:field-ref (db-engine-cow-stats eng) 'fsyncs) fb) exp-fsyncs))

      ;; Close and cold reopen: all 5 rows across all sync modes survived durably
      (br:drop! eng)
      (define eng2 (br:make-mut (db-engine-open-cow (str->b path) 4)))
      (check-equal "Cold reopen sync mode resets to default 1 (NORMAL)"
                   (db-engine-get-sync-mode eng2) 1)
      (check-equal "All 5 rows written across sync modes 0..3 persisted intact"
                   (for/list ([k (in-range 1 6)])
                     (opt-bytes->str (db-engine-get-untracked eng2 tid k)))
                   '("m0" "m1" "m2" "m3" "m99"))
      (br:drop! eng2))))

;; ============================================================================
;; 13. Wave 2A: Live B-Tree / Index Page Error Propagation & Crash-Atomic Staged DDL
;; ============================================================================

(define (find-cow-page-by-type raw-bytes page-type)
  (define npages (quotient (bytes-length raw-bytes) 4096))
  (let loop ([pid 2])
    (cond
      [(>= pid npages) #f]
      [else
       (define off (* pid 4096))
       (define magic
         (bitwise-ior (arithmetic-shift (bytes-ref raw-bytes off) 24)
                      (arithmetic-shift (bytes-ref raw-bytes (+ off 1)) 16)
                      (arithmetic-shift (bytes-ref raw-bytes (+ off 2)) 8)
                      (bytes-ref raw-bytes (+ off 3))))
       (define pt (bytes-ref raw-bytes (+ off 4)))
       (if (and (= magic #x4C4D4350) (= pt page-type))
           pid
           (loop (+ pid 1)))])))

(define (test-cow-page-err-propagation!)
  (printf "\n=== 13a. Live B-Tree & Index Page CRC32 / DiskIO Error Propagation ===\n")
  ;; 1. Latch semantics: first non-zero error wins, take resets to 0, set(0) clears
  (sqlite_io_set_page_err 0)
  (check-equal "Page error latch starts at 0" (sqlite_io_peek_page_err) 0)
  (sqlite_io_set_page_err 1)
  (sqlite_io_set_page_err 2)
  (check-equal "First error (1=Corrupt) preserved over subsequent (2=DiskIO)"
               (sqlite_io_peek_page_err) 1)
  (check-equal "sqlite_io_take_page_err returns 1 and resets to 0"
               (list (sqlite_io_take_page_err) (sqlite_io_peek_page_err))
               (list 1 0))
  (sqlite_io_set_page_err 2)
  (sqlite_io_set_page_err 0)
  (check-equal "sqlite_io_set_page_err(0) explicitly clears latch"
               (sqlite_io_peek_page_err) 0)

  ;; 2. Bit-flip on live B-Tree data page & live KB-Tree secondary index page
  (define vd (make-virtual-disk))
  (with-sqlite-model-shims #:disk vd
    (lambda ()
      (define path "corrupt_page_err.db")
      (define eng (br:make-mut (db-engine-open-cow (str->b path) 4)))
      (define tid (db-engine-create-table eng (str->b "items") (str->b "id INT, k TEXT")))
      (define iid (db-engine-create-index eng tid (str->b "idx_items_k")))

      (define tx0 (br:make-mut (tx-begin eng #f)))
      (for ([i (in-range 1 31)])
        (tx-put tx0 tid i (str->b (format "payload_row_~a" i)))
        (tx-idx-put tx0 iid (str->b (format "key_~a" (~r i #:min-width 3 #:pad-string "0"))) i))
      (check-true "Seed 30 rows + index commits cleanly" (pair? (commit-cow-status eng tx0)))
      (br:drop! tx0)
      ;; As a close would (the model never runs the pager's close): a self-anchored meta, so
      ;; open trusts it and a damaged page shows as corruption, not as a lost commit.
      (check-true "Checkpoint before close" (db-engine-checkpoint-cow! eng))
      (br:drop! eng)

      (define clean-bytes (vdisk-read-file-bytes vd path))
      (define bleaf-pid (find-cow-page-by-type clean-bytes 1)) ; COW_PT_BLEAF = 1
      (define kbleaf-pid (find-cow-page-by-type clean-bytes 3)) ; COW_PT_KBLEAF = 3
      (check-true "Located live BLEAF page >= 2" (and bleaf-pid (>= bleaf-pid 2)))
      (check-true "Located live KBLEAF page >= 2" (and kbleaf-pid (>= kbleaf-pid 2)))

      ;; Flip 1 bit in live BLEAF page -> reading table MUST latch Corrupt (1) and NOT cache corrupt page
      (define bad-bt (bytes-copy clean-bytes))
      (define bt-off (+ (* bleaf-pid 4096) 100))
      (bytes-copy! bad-bt bt-off (bytes (bitwise-xor (bytes-ref bad-bt bt-off) 1)))
      (vdisk-write-file-bytes! vd path bad-bt)

      (define eng-bt (br:make-mut (db-engine-open-cow (str->b path) 4)))
      (sqlite_io_set_page_err 0)
      (define _v1 (db-engine-get-untracked eng-bt tid 15))
      (check-equal "Corrupted BLEAF read latches page err == 1 (Corrupt)"
                   (sqlite_io_take_page_err) 1)
      ;; Second read without cache eviction MUST STILL detect Corrupt (proving corrupt page wasn't cached!)
      (define _v2 (db-engine-get-untracked eng-bt tid 15))
      (check-equal "Second read on corrupted BLEAF still latches 1 (not cached in PageCache/NodeCache!)"
                   (sqlite_io_take_page_err) 1)
      (br:drop! eng-bt)

      ;; Restore clean DB, flip 1 bit in live KBLEAF page -> indexed scan MUST latch Corrupt (1)
      (define bad-kb (bytes-copy clean-bytes))
      (define kb-off (+ (* kbleaf-pid 4096) 100))
      (bytes-copy! bad-kb kb-off (bytes (bitwise-xor (bytes-ref bad-kb kb-off) 1)))
      (vdisk-write-file-bytes! vd path bad-kb)

      (define eng-kb (br:make-mut (db-engine-open-cow (str->b path) 4)))
      (sqlite_io_set_page_err 0)
      (define _iv1 (eng-idx-scan-fast-pairs eng-kb iid "key_000" "key_999"))
      (check-equal "Corrupted KBLEAF index scan latches page err == 1 (Corrupt)"
                   (sqlite_io_take_page_err) 1)
      (define _iv2 (eng-idx-scan-fast-pairs eng-kb iid "key_000" "key_999"))
      (check-equal "Second scan on corrupted KBLEAF still latches 1 (not cached!)"
                   (sqlite_io_take_page_err) 1)
      (br:drop! eng-kb))))

(define (test-staged-tx-ddl!)
  (printf "\n=== 13b. Crash-Atomic Transactional DDL Staged Inside TxState ===\n")
  (define vd (make-virtual-disk))
  (with-sqlite-model-shims #:disk vd
    (lambda ()
      (define path "staged_tx_ddl.db")
      (define eng (br:make-mut (db-engine-open-cow (str->b path) 4)))
      ;; Seed baseline table `precious` with index `idx_precious` and 3 rows
      (define ptid (db-engine-create-table eng (str->b "precious") (str->b "CREATE TABLE precious(id INT, v INT)")))
      (define piid (db-engine-create-index-with-sql eng ptid (str->b "idx_precious")
                                                    (str->b "CREATE INDEX idx_precious ON precious(v)")))
      (define tx-seed (br:make-mut (tx-begin eng #f)))
      (tx-put tx-seed ptid 1 (str->b "p100"))
      (tx-put tx-seed ptid 2 (str->b "p200"))
      (tx-put tx-seed ptid 3 (str->b "p300"))
      (tx-idx-put tx-seed piid (str->b "v100") 1)
      (tx-idx-put tx-seed piid (str->b "v200") 2)
      (tx-idx-put tx-seed piid (str->b "v300") 3)
      (check-true "Seed precious commits" (pair? (commit-cow-status eng tx-seed)))
      (br:drop! tx-seed)

      ;; 1. Uncommitted CREATE TABLE + INSERT + CREATE INDEX leaves disk & concurrent readers untouched!
      (define seq-before (db-engine-commit-seq eng))
      (define fsyncs-before (br:field-ref (db-engine-cow-stats eng) 'fsyncs))
      (define tx-uncomm (br:make-mut (tx-begin eng #f)))
      (define utid (tx-stage-create-table! eng tx-uncomm (str->b "uncommitted_tbl")
                                           (str->b "CREATE TABLE uncommitted_tbl(id INT, x INT)")))
      (check-true "Staged CREATE TABLE returns valid tid >= 0" (>= utid 0))
      (check-equal "tx-find-table sees uncommitted_tbl inside tx"
                   (tx-find-table tx-uncomm (str->b "uncommitted_tbl")) utid)
      (check-equal "Engine does NOT see uncommitted_tbl before COMMIT"
                   (db-engine-find-table eng (str->b "uncommitted_tbl")) -1)
      (define uiid (tx-stage-create-index! eng tx-uncomm utid (str->b "idx_uncommitted")
                                           (str->b "CREATE INDEX idx_uncommitted ON uncommitted_tbl(x)")))
      (check-true "Staged CREATE INDEX returns valid iid >= 0" (>= uiid 0))
      (check-equal "tx-find-index sees idx_uncommitted inside tx"
                   (tx-find-index tx-uncomm (str->b "idx_uncommitted")) uiid)
      (check-equal "Engine does NOT see idx_uncommitted before COMMIT"
                   (db-engine-find-index eng (str->b "idx_uncommitted")) -1)
      (tx-put tx-uncomm utid 1 (str->b "row_42"))
      (tx-idx-put tx-uncomm uiid (str->b "x042") 1)
      (check-equal "Inside tx: tx-get reads staged table's uncommitted row"
                   (tx-get-span-str tx-uncomm utid 1) "row_42")
      (check-equal "Zero disk commits / fsyncs during staged DDL"
                   (list (db-engine-commit-seq eng)
                         (br:field-ref (db-engine-cow-stats eng) 'fsyncs))
                   (list seq-before fsyncs-before))
      ;; Drop without committing (simulates ROLLBACK or SIGKILL before COMMIT!)
      (br:drop! tx-uncomm)
      ;; Cold reopen confirms zero leaked table or index!
      (br:drop! eng)
      (set! eng (br:make-mut (db-engine-open-cow (str->b path) 4)))
      (check-equal "Cold reopen after uncommitted CREATE: uncommitted_tbl absent"
                   (db-engine-find-table eng (str->b "uncommitted_tbl")) -1)
      (check-equal "Cold reopen after uncommitted CREATE: idx_uncommitted absent"
                   (db-engine-find-index eng (str->b "idx_uncommitted")) -1)

      ;; 2. Uncommitted DROP TABLE `precious` preserves `precious` on engine, concurrent readers & disk!
      (define tx-reader (br:make-mut (tx-begin eng #t)))
      (define tx-drop (br:make-mut (tx-begin eng #f)))
      (check-equal "Staged DROP TABLE precious succeeds inside tx"
                   (tx-stage-drop-table! tx-drop (str->b "precious")) #t)
      (check-equal "Inside tx-drop: precious is gone"
                   (tx-find-table tx-drop (str->b "precious")) -1)
      (check-equal "Inside tx-drop: dependent idx_precious is gone"
                   (tx-find-index tx-drop (str->b "idx_precious")) -1)
      (check-equal "Concurrent reader STILL sees precious row 2"
                   (tx-get-span-str tx-reader ptid 2) "p200")
      (check-equal "Engine STILL sees precious & idx_precious"
                   (list (db-engine-find-table eng (str->b "precious"))
                         (db-engine-find-index eng (str->b "idx_precious")))
                   (list ptid piid))
      (br:drop! tx-drop)
      (br:drop! tx-reader)
      ;; Cold reopen confirms `precious` 100% intact!
      (br:drop! eng)
      (set! eng (br:make-mut (db-engine-open-cow (str->b path) 4)))
      (check-equal "Cold reopen after uncommitted DROP: precious & all 3 rows intact!"
                   (list (db-engine-find-table eng (str->b "precious"))
                         (db-engine-find-index eng (str->b "idx_precious"))
                         (opt-bytes->str (db-engine-get-untracked eng ptid 1))
                         (opt-bytes->str (db-engine-get-untracked eng ptid 3)))
                   (list ptid piid "p100" "p300"))

      ;; 3. Savepoint & rollback (`tx-ddl-savepoint` + `tx-ddl-rollback-to!`)
      (define tx-sp (br:make-mut (tx-begin eng #f)))
      (define sp0 (tx-ddl-savepoint tx-sp))
      (check-equal "Initial tx-ddl-savepoint == 0" sp0 0)
      (define t1id (tx-stage-create-table! eng tx-sp (str->b "sp_t1") (str->b "schema_t1_v1")))
      (define sp1 (tx-ddl-savepoint tx-sp))
      (check-equal "Savepoint after 1 DDL op == 1" sp1 1)
      (define _t2id (tx-stage-create-table! eng tx-sp (str->b "sp_t2") (str->b "schema_t2")))
      (check-equal "Stage drop precious after sp1" (tx-stage-drop-table! tx-sp (str->b "precious")) #t)
      (check-equal "Stage update schema on sp_t1 after sp1"
                   (tx-stage-update-schema! tx-sp t1id (str->b "schema_t1_v2")) #t)
      (check-equal "Savepoint after 4 DDL ops == 4" (tx-ddl-savepoint tx-sp) 4)
      ;; Roll back to sp1: sp_t2 gone, precious restored, sp_t1 still present!
      (tx-ddl-rollback-to! eng tx-sp sp1)
      (check-equal "After rollback to sp1: ddl-savepoint == 1" (tx-ddl-savepoint tx-sp) 1)
      (check-equal "After rollback to sp1: sp_t1 present, sp_t2 gone, precious restored"
                   (list (tx-find-table tx-sp (str->b "sp_t1"))
                         (tx-find-table tx-sp (str->b "sp_t2"))
                         (tx-find-table tx-sp (str->b "precious")))
                   (list t1id -1 ptid))
      ;; Roll back all the way to sp0
      (tx-ddl-rollback-to! eng tx-sp sp0)
      (check-equal "After rollback to sp0: sp_t1 gone, precious present"
                   (list (tx-ddl-savepoint tx-sp)
                         (tx-find-table tx-sp (str->b "sp_t1"))
                         (tx-find-table tx-sp (str->b "precious")))
                   (list 0 -1 ptid))
      (br:drop! tx-sp)

      ;; 4. Atomic Commit of CREATE TABLE + UPDATE SCHEMA + INSERT + CREATE INDEX in 1 dual-meta flip!
      (db-engine-set-sync-mode! eng 2) ; FULL: verify exact 1-fsync atomic dual-meta commit
      (define seq-pre (db-engine-commit-seq eng))
      (define fsyncs-pre (br:field-ref (db-engine-cow-stats eng) 'fsyncs))
      (define ep-pre (db-engine-schema-epoch eng))
      (define tx-atom (br:make-mut (tx-begin eng #f)))
      (define atid (tx-stage-create-table! eng tx-atom (str->b "atomic_tbl") (str->b "v1_schema")))
      (check-equal "Stage update schema on atomic_tbl"
                   (tx-stage-update-schema! tx-atom atid (str->b "v2_schema_final")) #t)
      (define aiid (tx-stage-create-index! eng tx-atom atid (str->b "idx_atomic")
                                           (str->b "CREATE INDEX idx_atomic ON atomic_tbl(k)")))
      (for ([k (in-range 1 21)])
        (tx-put tx-atom atid k (str->b (format "atom_val_~a" k)))
        (tx-idx-put tx-atom aiid (str->b (format "ak_~a" (~r k #:min-width 3 #:pad-string "0"))) k))
      (define c-atom (commit-cow-status eng tx-atom))
      (br:drop! tx-atom)
      (check-true "Atomic DDL+DML+Index commit succeeds" (pair? c-atom))
      (check-equal "Committed in EXACTLY 1 commit-seq increment & 1 fsync (1 dual-meta flip!)"
                   (list (- (db-engine-commit-seq eng) seq-pre)
                         (- (br:field-ref (db-engine-cow-stats eng) 'fsyncs) fsyncs-pre))
                   (list 1 1))
      (check-true "Schema epoch strictly increased on staged DDL commit"
                  (> (db-engine-schema-epoch eng) ep-pre))
      ;; Cold reopen verifies table, updated schema, all 20 rows, and all 20 index entries!
      (br:drop! eng)
      (set! eng (br:make-mut (db-engine-open-cow (str->b path) 4)))
      (check-equal "Cold reopen: atomic_tbl, idx_atomic & updated schema persisted atomically"
                   (list (db-engine-find-table eng (str->b "atomic_tbl"))
                         (db-engine-find-index eng (str->b "idx_atomic"))
                         (opt-bytes->str (db-engine-get-table-schema eng atid))
                         (db-engine-table-count-fast eng atid)
                         (db-engine-idx-count-fast eng aiid)
                         (opt-bytes->str (db-engine-get-untracked eng atid 1))
                         (opt-bytes->str (db-engine-get-untracked eng atid 20)))
                   (list atid aiid "v2_schema_final" 20 20 "atom_val_1" "atom_val_20"))

      ;; 5. Concurrent commit MUST conflict with a staged DDL transaction!
      (define tx-ddl-c (br:make-mut (tx-begin eng #f)))
      (define tx-conc  (br:make-mut (tx-begin eng #f)))
      (define _ctid (tx-stage-create-table! eng tx-ddl-c (str->b "conflict_tbl") (str->b "c")))
      (tx-put tx-conc ptid 4 (str->b "p400"))
      (check-true "Concurrent DML tx commits first" (pair? (commit-cow-status eng tx-conc)))
      (br:drop! tx-conc)
      (check-equal "Staged DDL tx aborts with Conflict after concurrent commit"
                   (commit-cow-status eng tx-ddl-c) 'conflict)
      (br:drop! tx-ddl-c)
      (check-equal "Conflicted DDL table not visible in engine"
                   (db-engine-find-table eng (str->b "conflict_tbl")) -1)

      ;; 6. Same-tx CREATE + INSERT + DROP + CREATE same name + INSERT (zero slot-reuse aliasing!)
      (define tx-re (br:make-mut (tx-begin eng #f)))
      (define d1 (tx-stage-create-table! eng tx-re (str->b "dup_tbl") (str->b "old_dup")))
      (tx-put tx-re d1 1 (str->b "ghost_from_dropped"))
      (check-equal "Drop dup_tbl in same tx" (tx-stage-drop-table! tx-re (str->b "dup_tbl")) #t)
      (define d2 (tx-stage-create-table! eng tx-re (str->b "dup_tbl") (str->b "new_dup")))
      (check-true "Recreated dup_tbl gets distinct slot id (no write aliasing!)" (not (= d1 d2)))
      (tx-put tx-re d2 2 (str->b "fresh_row"))
      (check-true "Same-tx drop+recreate commits cleanly" (pair? (commit-cow-status eng tx-re)))
      (br:drop! tx-re)
      (br:drop! eng)
      (set! eng (br:make-mut (db-engine-open-cow (str->b path) 4)))
      (define fd2 (db-engine-find-table eng (str->b "dup_tbl")))
      (check-equal "Cold reopen sees ONLY recreated dup_tbl row 2 (no ghost row 1!)"
                   (list fd2
                         (opt-bytes->str (db-engine-get-table-schema eng fd2))
                         (opt-bytes->str (db-engine-get-untracked eng fd2 1))
                         (opt-bytes->str (db-engine-get-untracked eng fd2 2)))
                   (list d2 "new_dup" #f "fresh_row"))

      ;; 7. Group Commit (`CommitBatch`) with staged DDL + DROP TABLE commit + cold reopen
      (define tx-bd (br:make-mut (tx-begin eng #f)))
      (define tx-b2 (br:make-mut (tx-begin eng #f)))
      (check-equal "Stage DROP TABLE precious for CommitBatch"
                   (tx-stage-drop-table! tx-bd (str->b "precious")) #t)
      (tx-put tx-b2 atid 99 (str->b "second_in_batch"))
      (define batch (br:make-mut (db-batch-begin-cow eng)))
      (check-equal "CommitBatch accepts staged DDL tx into empty batch"
                   (db-batch-try-apply! eng batch tx-bd) #t)
      (check-equal "CommitBatch rejects second tx after DDL tx in same batch"
                   (db-batch-try-apply! eng batch tx-b2) #f)
      (define bver (db-batch-publish-cow-mut! eng batch))
      (br:drop! batch)
      (br:drop! tx-bd)
      (br:drop! tx-b2)
      (check-true "CommitBatch with staged DROP TABLE published durably" (> bver 0))
      (br:drop! eng)
      (set! eng (br:make-mut (db-engine-open-cow (str->b path) 4)))
      (check-equal "Cold reopen confirms staged DROP TABLE precious + idx_precious persisted!"
                   (list (db-engine-find-table eng (str->b "precious"))
                         (db-engine-find-index eng (str->b "idx_precious"))
                         (db-engine-table-count-fast eng atid))
                   (list -1 -1 20))
      (br:drop! eng))))

;; Each test installs its own C-import model implementations, so any test can
;; run alone (bin/lang-maker test runs only the affected ones).
(define (with-sqlite-model thunk)
  (parameterize ([current-c-import-impls (make-sqlite-c-imports)])
    (thunk)))

(define-test "kbtree-first-in-range" (with-sqlite-model test-kbtree-first-in-range!))
(define-test "dense writes" (with-sqlite-model test-dense-writes!))
(define-test "bulk writes and rollback-to" (with-sqlite-model test-bulk-writes-and-rollback!))
(define-test "generated rowid overlay" (with-sqlite-model test-max-key-overlay!))
(define-test "bulk key order" (with-sqlite-model test-bulk-key-order!))
(define-test "streaming versioned merges" (with-sqlite-model test-stream-merge!))
(define-test "transaction log collisions" (with-sqlite-model test-log-index!))
(define-test "incremental scan overlay" (with-sqlite-model test-incremental-overlay!))
(define-test "MVCC secondary indexes" (with-sqlite-model test-mvcc-secondary-indexes!))
(define-test "unique prefix probe" (with-sqlite-model test-unique-probe!))
(define-test "group commit batch" (with-sqlite-model test-group-commit-batch!))
(define-test "btree-from-sorted" (with-sqlite-model test-btree-from-sorted!))
(define-test "packed kbtree and kbtree-from-sorted" (with-sqlite-model test-kbtree-packed-and-from-sorted!))
(define-test "truncate, bulk commit, savepoints, WAL replay" (with-sqlite-model test-tx-truncate-and-bulk-commit!))
(define-test "counted-tree MVCC primitives and SSI" (with-sqlite-model test-counted-mvcc-and-ssi!))
(define-test "key-first-col-len" (with-sqlite-model test-key-first-col-len!))
(define-test "reverse rank slices, range edges, covering scans" (with-sqlite-model test-desc-offset-and-range-edge!))
(define-test "index sample stats" (with-sqlite-model test-idx-sample-stats!))
(define (test-cow-commit-deltas!)
  (define disk (make-virtual-disk))
  (with-sqlite-model-shims #:disk disk
    (lambda ()
      (define (open-db) (br:make-mut (db-engine-open-cow (str->b "delta.db") 4)))
      (define (pages db) (br:field-ref (db-engine-cow-stats db) 'pages-written))
      (define a (open-db))
      (define b (open-db))
      (define tid (db-engine-create-table a (str->b "t") (str->b "id INT, v TEXT")))
      (define iid (db-engine-create-index a tid (str->b "text")))
      (define seed (br:make-mut (tx-begin a #f)))
      (for ([k (in-range 256)])
        (tx-put seed tid k (str->b (format "v~a" k)))
        (tx-idx-put seed iid (str->b (format "v~a" k)) k))
      (check-true "seed a multi-page table and index" (pair? (commit-cow-status a seed)))
      (br:drop! seed)
      (db-engine-set-sync-mode! a 1)
      (db-engine-set-sync-mode! b 1)
      (define oldest (br:make-mut (tx-begin b #t)))
      (define stale (br:make-mut (tx-begin b #f)))
      (check-equal "SSI reads the pre-delta value" (tx-get-str stale tid 11) "v11")
      (define before (pages a))
      (define ver (db-engine-commit-seq a))
      (define first (br:make-mut (tx-begin a #f)))
      (define second (br:make-mut (tx-begin a #f)))
      (tx-put first tid 11 (str->b "intermediate"))
      (tx-put first tid 11 (str->b "x11"))
      (tx-idx-delete first iid (str->b "v11"))
      (tx-idx-put first iid (str->b "x11") 11)
      (tx-delete second tid 152)
      (tx-idx-delete second iid (str->b "v152"))
      (tx-put second tid -7 (str->b "x0"))
      (tx-idx-put second iid (str->b "x0") -7)
      (define batch (br:make-mut (db-batch-begin-cow a)))
      (check-true "accept first delta" (db-batch-try-apply! a batch first))
      (check-true "accept second delta" (db-batch-try-apply! a batch second))
      (check-equal "publish both versions" (db-batch-publish-cow-mut! a batch) (+ ver 2))
      (for-each br:drop! (list batch first second))
      (check-equal "group writes a single meta page" (- (pages a) before) 1)
      (check-true "remote process reloads the group" (db-engine-sync-cow! b))
      (check-equal "replayed delete" (opt-bytes->str (db-engine-get-untracked b tid 152)) #f)
      (check-equal "replayed update" (opt-bytes->str (db-engine-get-untracked b tid 11)) "x11")
      (check-equal "replayed index changes" (eng-idx-scan-fast-pairs b iid "x" "z")
                   '(("x0" . -7) ("x11" . 11)))
      (tx-put stale tid 17 (str->b "should conflict"))
      (check-equal "remote replay preserves SSI" (commit-cow-status b stale) 'conflict)
      (br:drop! stale)

      ;; A failed delta must be absent from the next successful extension.
      (define failed (br:make-mut (tx-begin b #f)))
      (tx-put failed tid 20 (str->b "aborted"))
      (sqlite_io_inject_fail_after 0)
      (define result (commit-cow-status b failed))
      (sqlite_io_inject_fail_after -1)
      (check-equal "failed delta" result 'disk-io)
      (br:drop! failed)
      (define next (br:make-mut (tx-begin b #f)))
      (tx-put next tid 42 (str->b "x42"))
      (tx-idx-delete next iid (str->b "v42"))
      (tx-idx-put next iid (str->b "x42") 42)
      (check-true "another writer extends the recovered log" (pair? (commit-cow-status b next)))
      (br:drop! next)
      (br:drop! b)
      (define c (open-db))
      (check-equal "cold replay keeps only committed mutations"
                   (for/list ([k '(11 20 42 152 -7)]) (opt-bytes->str (db-engine-get-untracked c tid k)))
                   '("x11" "v20" "x42" #f "x0"))
      (db-engine-set-sync-mode! c 1)
      (define big (br:make-mut (tx-begin c #f)))
      (tx-put big tid 900 (str->b (make-string 7000 #\y)))
      (check-true "overflow flushes all deferred paths" (pair? (commit-cow-status c big)))
      (br:drop! big)
      (check-true "overflow writes data pages" (> (pages c) 1))
      (db-engine-cow-evict-all! c)
      (check-equal "pinned snapshot still uses the old paths"
                   (for/list ([k '(11 42 152 -7)]) (tx-get-str oldest tid k))
                   '("v11" "v42" "v152" #f))
      (br:drop! oldest)
      (br:drop! c)
      (br:drop! a)
      (define d (open-db))
      (check-equal "full flush survives reopen" (db-engine-table-count-fast d tid) 257)
      (check-equal "materialized secondary index" (eng-idx-scan-fast-pairs d iid "x" "z")
                   '(("x0" . -7) ("x11" . 11) ("x42" . 42)))
      (br:drop! d))))

(define-test "CoW commit deltas" (with-sqlite-model test-cow-commit-deltas!))

(define (test-cow-meta-deltas!)
  (define a (make-string (COW_DELTA_CAP) #\a))
  (define b (make-string (COW_DELTA_CAP) #\b))
  (define anchor (CowMetaHdr 17 16 2 11 4 11 10 1 2 3 17 (str->b a)))
  (define current (CowMetaHdr 21 20 7 19 9 19 11 4 5 6 17 (str->b b)))
  (define encoded (cow-meta-encode-anchored current anchor))
  (check-equal "full delta and anchor still fit in one page" (bytes-len encoded) 4096)
  (check-equal "current delta" (b->str (br:field-ref (cow-meta-decode encoded) 'delta)) b)
  (check-equal "independent durable anchor" (b->str (br:field-ref (cow-meta-decode-anchor encoded) 'delta)) a)
  (check-equal "self-anchored checkpoint retains the delta"
               (b->str (br:field-ref (cow-meta-decode-anchor (cow-meta-encode current)) 'delta)) b)
  (for ([pos '(168 170 172 2131 2132 4091)])
    (define torn (bytes-copy (sqlite-model-bytes->racket-bytes encoded)))
    (bytes-copy! torn pos (bytes (bitwise-xor 1 (bytes-ref torn pos))))
    (check-true (format "meta checksum covers delta byte ~a" pos)
                (not (cow-meta-valid? (racket-bytes->sqlite-model-bytes torn))))))

(define-test "CoW delta framing" (with-sqlite-model test-cow-meta-deltas!))
(define-test "CoW bigger-than-RAM tiny cache" (with-sqlite-model test-cow-bigger-than-ram!))
(define-test "CoW two-process MVCC and SSI" (with-sqlite-model test-cow-two-process-mvcc-and-ssi!))
(define-test "CoW crash recovery" (with-sqlite-model test-cow-crash-recovery!))
(define-test "CoW aborted frame reuse" (with-sqlite-model test-cow-retry-another-writer!))
(define-test "CoW recycled chain retirement" (with-sqlite-model test-cow-recycled-chain!))
(define-test "CoW node references" (with-sqlite-model test-cow-node-references!))
(define-test "CoW read-ahead" (with-sqlite-model test-cow-read-ahead!))
(define-test "CoW relocation batches" (with-sqlite-model test-cow-relocation-batches!))
(define-test "CoW bulk reuse" (with-sqlite-model test-cow-bulk-reuse!))
(define-test "CoW VACUUM and shrink" (with-sqlite-model test-cow-vacuum-and-shrink!))
(define-test "CoW ENOSPC fault injection" (with-sqlite-model test-cow-enospc-fault-injection!))
(define-test "CoW sync modes and fullfsync" (with-sqlite-model test-cow-sync-modes-and-fullfsync!))
(define-test "CoW page error propagation" (with-sqlite-model test-cow-page-err-propagation!))
(define (test-cow-rejects-sqlite-format!)
  (define vd (make-virtual-disk))
  (with-sqlite-model-shims #:disk vd
    (lambda ()
      (define sq3 (bytes-append #"SQLite format 3\0" (make-bytes (- 4096 16) 0)))
      (vdisk-write-file-bytes! vd "legacy3.db" sq3)
      (check-equal "CoW open rejects standard SQLite 3 file with SqliteFormat"
                   (open-cow-status "legacy3.db" 4) 'sqlite-format)
      (check-equal "SQLite 3 file bytes remain unmodified"
                   (vdisk-read-file-bytes vd "legacy3.db") sq3)
      (define sq2 (bytes-append #"** This file contains an SQLite 2.1 database **\0" (make-bytes 64 0)))
      (vdisk-write-file-bytes! vd "legacy2.db" sq2)
      (check-equal "CoW open rejects standard SQLite 2.1 file with SqliteFormat"
                   (open-cow-status "legacy2.db" 4) 'sqlite-format)
      (define junk (make-bytes 4096 #xAB))
      (vdisk-write-file-bytes! vd "junk.db" junk)
      (check-equal "Non-SQLite corrupt file still raises Corrupt"
                   (open-cow-status "junk.db" 4) 'corrupt))))

(define-test "CoW rejects standard SQLite files" (with-sqlite-model test-cow-rejects-sqlite-format!))
(define-test "staged transactional DDL" (with-sqlite-model test-staged-tx-ddl!))

;; ============================================================================
;; Main Entrypoint
;; ============================================================================

(define (run-sqlite-mvcc-tests)
  (define-values (pass-count fail-count) (run-this-module-tests))
  (printf "\nMVCC & Secondary Index Unit Suite Summary: ~a passed, ~a failed\n"
          pass-count fail-count)
  (values pass-count fail-count))

(module+ main
  (define-values (_p f) (run-sqlite-mvcc-tests))
  (unless (zero? f) (exit 1)))

(module+ test
  (test-main))
