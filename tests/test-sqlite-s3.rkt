#lang racket/base

;; Pure Racket Model & Audit Verification Suite for Optional S3 / Object-Storage CoW SQLite.
;;
;; Exercises:
;;   1. Zero `bedrock/unsafe` / `import-c` audit checks on `bedrock/std/sys.rkt`,
;;      `sqlite/cow-format.rkt`, `sqlite/cow-pager.rkt`, `sqlite/btree.rkt`, `sqlite/mvcc.rkt`.
;;   2. Object-storage `db-engine-open-object-uri`, CRUD, multi-commit CoW persistence,
;;      and cold reopen over `mem://` via `sqlite/model-shims.rkt`.
;;   3. Multi-node optimistic ETag CAS conflict (HTTP 412) reload + SSI re-validation:
;;      - Disjoint concurrent writes on two independent engines both commit via 412 retry.
;;      - Conflicting concurrent writes abort the loser with `Conflict`.
;;   4. Compaction & snapshot-safe segment GC (`db-engine-gc-objects!`):
;;      - Active snapshot preserves old segments during compaction.
;;      - Releasing snapshot allows follow-up GC to delete retired segments cleanly.
;;   5. Cooperative `br:run-fibers` multi-query interleaving over `SuspendWait`:
;;      - Multiple concurrent cold queries fault on `SuspendWait`, yield to each other
;;        on the same thread, and interleave completion cleanly!

(require (rename-in racket/base [bytes-set! rkt-bytes-set!])
         racket/file
         racket/format
         racket/list
         racket/path
         racket/runtime-path
         bedrock/ast
         bedrock/compiler/driver
         bedrock/model/runtime
         "../sqlite/model-shims.rkt"
         "../sqlite/common/bytes.rkt"
         "../sqlite/format/cow-format.rkt"
         "../sqlite/storage/cow-pager.rkt"
         "../sqlite/storage/mvcc.rkt")

(provide run-sqlite-s3-tests)

(define-runtime-path repo-root "..")

(define (make-test-tracker)
  (define passed 0)
  (define failed 0)
  (define (check-true name cond [detail ""])
    (if cond
        (begin
          (set! passed (+ passed 1))
          (printf "  [PASS] ~a\n" name))
        (begin
          (set! failed (+ failed 1))
          (printf "  [FAIL] ~a~a\n" name (if (equal? detail "") "" (format " (~a)" detail))))))
  (define (check-equal name got want)
    (check-true name (equal? got want) (format "got=~v want=~v" got want)))
  (values check-true check-equal (lambda () (values passed failed))))

(define (str->br-bytes s)
  (define bs (string->bytes/utf-8 s))
  (define n (bytes-length bs))
  (define b (bytes-with-cap n))
  (for ([i (in-range n)])
    (bytes-push! b (bytes-ref bs i)))
  b)

(define (br-bytes->string b)
  (define n (bytes-len b))
  (define out (make-bytes n))
  (for ([i (in-range n)])
    (rkt-bytes-set! out i (bytes-get b i)))
  (bytes->string/utf-8 out))

(define (run-sqlite-s3-tests)
  (define-values (check-true check-equal get-counts) (make-test-tracker))

  (printf "\n=== 1. Zero-Unsafe Storage Audit Checks ===\n")
  (for ([rel (in-list '(("bedrock" "std" "sys.rkt")
                        ("sqlite" "common" "bytes.rkt")
                        ("sqlite" "format" "cow-format.rkt")
                        ("sqlite" "format" "branch-format.rkt")
                        ("sqlite" "storage" "cow-pager.rkt")
                        ("sqlite" "storage" "btree.rkt")
                        ("sqlite" "storage" "mvcc.rkt")
                        ("sqlite" "storage" "branch.rkt")))])
    (define p (path->string (apply build-path repo-root rel)))
    (define-values (art _deps) (load-module-artifacts p))
    (check-true (format "~a has ZERO unsafe/import-c audit entries" (string-join-path rel))
                (null? (k-module-artifact-audits art))
                (format "audits=~v" (k-module-artifact-audits art))))

  (printf "\n=== 2. Object-Storage Model CRUD, Cold Reopen & Multi-Commit CoW ===\n")
  (with-sqlite-model-shims
    (lambda ()
      (define uri (str->br-bytes "mem://model-bucket/crud-db"))
      (define eng (db-engine-open-object-uri uri 4))
      (check-true "opened engine reports is-cow? and is-object?"
                  (and (db-engine-is-cow? eng) (db-engine-is-object? eng)))
      (define tid (db-engine-create-table eng (str->br-bytes "items") (str->br-bytes "CREATE TABLE items(k,v)")))
      (check-true "create-table succeeded over object store" (>= tid 0))

      ;; Commit 1: insert 40 rows across multiple leaves
      (define tx1 (tx-begin eng #f))
      (for ([k (in-range 1 41)])
        (tx-put tx1 tid k (str->br-bytes (format "val-~a" k))))
      (define v1 (db-engine-commit eng tx1))
      (check-true "commit 1 advanced commit-seq" (> v1 0))

      ;; Commit 2: update 5 rows & delete 3 rows
      (define tx2 (tx-begin eng #f))
      (for ([k (in-list '(1 10 20 30 40))])
        (tx-put tx2 tid k (str->br-bytes (format "updated-~a" k))))
      (for ([k (in-list '(2 15 25))])
        (tx-delete tx2 tid k))
      (define v2 (db-engine-commit eng tx2))
      (check-true "commit 2 advanced commit-seq" (> v2 v1))

      ;; Reopen fresh cold engine against same mem:// URI (0 RAM cache)
      (define eng2 (db-engine-open-object-uri uri 4))
      (check-equal "reopened engine matches commit-seq" (db-engine-commit-seq eng2) v2)
      (check-equal "reopened table row count matches (40 - 3 = 37)"
                   (db-engine-table-count-fast eng2 tid) 37)

      (define r10 (db-engine-get-untracked eng2 tid 10))
      (check-true "updated row 10 persisted through cold reopen"
                  (and (br:union? r10)
                       (eq? (br:union-tag r10) 'SomeBytes)
                       (equal? (br-bytes->string (vector-ref (br:union-values r10) 0)) "updated-10")))
      (define r15 (db-engine-get-untracked eng2 tid 15))
      (check-true "deleted row 15 absent after cold reopen"
                  (and (br:union? r15) (eq? (br:union-tag r15) 'NoBytes)))
      (define r33 (db-engine-get-untracked eng2 tid 33))
      (check-true "untouched row 33 persisted through cold reopen"
                  (and (br:union? r33)
                       (eq? (br:union-tag r33) 'SomeBytes)
                       (equal? (br-bytes->string (vector-ref (br:union-values r33) 0)) "val-33")))))

  (printf "\n=== 3. Multi-Node Optimistic CAS (412) & SSI Conflict Resolution ===\n")
  (with-sqlite-model-shims
    (lambda ()
      (define uri (str->br-bytes "mem://model-bucket/cas-db"))
      (define engA (db-engine-open-object-uri uri 4))
      (define tid (db-engine-create-table engA (str->br-bytes "kv") (str->br-bytes "CREATE TABLE kv(k,v)")))
      (define t0 (tx-begin engA #f))
      (tx-put t0 tid 1 (str->br-bytes "a0"))
      (tx-put t0 tid 2 (str->br-bytes "b0"))
      (tx-put t0 tid 3 (str->br-bytes "c0"))
      (db-engine-commit engA t0)

      ;; Open independent Node B at same commit
      (define engB (db-engine-open-object-uri uri 4))
      (check-equal "Node B sees initial commit-seq" (db-engine-commit-seq engB) (db-engine-commit-seq engA))

      ;; 3a: Disjoint writes -> Node B hits 412 CAS conflict, reloads remote, revalidates SSI, succeeds!
      (define txA1 (tx-begin engA #f))
      (tx-put txA1 tid 1 (str->br-bytes "a1-from-A"))
      (define vA1 (db-engine-commit engA txA1))

      (define txB1 (tx-begin engB #f))
      (tx-put txB1 tid 2 (str->br-bytes "b1-from-B"))
      (define vB1 (db-engine-commit engB txB1))
      (check-true "disjoint Node B commit succeeded past Node A via 412 CAS retry" (> vB1 vA1))

      (define stB (db-engine-cow-obj-stats engB))
      (check-true "Node B recorded >= 1 CAS conflict"
                  (>= (br:field-ref stB 'cas-conflicts) 1))

      ;; Sync Node A and verify both nodes see both updates
      (check-true "Node A sync-remote pulled Node B commit" (db-engine-sync-remote! engA))
      (define a-sees-2 (db-engine-get-untracked engA tid 2))
      (define b-sees-1 (db-engine-get-untracked engB tid 1))
      (check-true "Node A sees Node B's write on key 2"
                  (and (br:union? a-sees-2)
                       (eq? (br:union-tag a-sees-2) 'SomeBytes)
                       (equal? (br-bytes->string (vector-ref (br:union-values a-sees-2) 0)) "b1-from-B")))
      (check-true "Node B sees Node A's write on key 1"
                  (and (br:union? b-sees-1)
                       (eq? (br:union-tag b-sees-1) 'SomeBytes)
                       (equal? (br-bytes->string (vector-ref (br:union-values b-sees-1) 0)) "a1-from-A")))

      ;; 3b: Conflicting writes (SSI read+write overlap) -> loser MUST abort with Conflict!
      (define txA2 (tx-begin engA #f))
      (define txB2 (tx-begin engB #f))
      (tx-get txA2 tid 3)
      (tx-get txB2 tid 3)
      (tx-put txA2 tid 3 (str->br-bytes "c-from-A"))
      (tx-put txB2 tid 3 (str->br-bytes "c-from-B"))
      (db-engine-commit engA txA2)
      (define b-aborted?
        (with-handlers ([br:abort? (lambda (e) (eq? (cdr (br:abort-key e)) 'Conflict))])
          (db-engine-commit engB txB2)
          #f))
      (check-true "conflicting Node B write aborted with SSI Conflict after 412 reload" b-aborted?)))

  (printf "\n=== 4. Compaction & Snapshot-Safe Segment GC ===\n")
  (with-sqlite-model-shims
    (lambda ()
      (define uri (str->br-bytes "mem://model-bucket/gc-db"))
      (define eng (db-engine-open-object-uri uri 4))
      (define tid (db-engine-create-table eng (str->br-bytes "t") (str->br-bytes "CREATE TABLE t(k,v)")))
      (define pad (make-string 2100 #\X))
      ;; Like `mvcc_tx_free`, drop each transaction once done with it: a
      ;; live transaction holds an object-store reader pin that blocks GC.
      (for ([i (in-range 1 11)])
        (define tx (tx-begin eng #f))
        (tx-put tx tid 1 (str->br-bytes (format "rev-~a-~a" i pad)))
        (db-engine-commit eng tx)
        (br:drop! tx))

      ;; Pin an active snapshot (rev-10)
      (db-engine-inc-active-snapshots! eng)
      (define snap-tx (tx-begin eng #t))

      ;; Write rev-11 (large payload -> segment)
      (define tx11 (tx-begin eng #f))
      (tx-put tx11 tid 1 (str->br-bytes (format "rev-11-~a" pad)))
      (db-engine-commit eng tx11)
      (br:drop! tx11)

      ;; Compact while active snapshot exists -> 0 segments deleted!
      (define del-while-pinned (db-engine-gc-objects! eng #t 0))
      (check-equal "GC deletes 0 segments while active snapshot is pinned" del-while-pinned 0)

      ;; Also perform a small inline-delta commit (rev-12) before sweep-only GC to verify
      ;; sweep-only GC folds pending inline deltas without losing them!
      (define tx12 (tx-begin eng #f))
      (tx-put tx12 tid 2 (str->br-bytes "delta-before-sweep"))
      (db-engine-commit eng tx12)
      (br:drop! tx12)

      ;; Evict RAM cache and verify pinned snapshot STILL reads rev-10!
      (db-engine-cow-evict-all! eng)
      (define snap-v (tx-get snap-tx tid 1))
      (check-true "pinned snapshot still reads rev-10 from cold object store after compaction"
                  (and (br:union? snap-v)
                       (eq? (br:union-tag snap-v) 'SomeBytes)
                       (equal? (br-bytes->string (vector-ref (br:union-values snap-v) 0))
                               (format "rev-10-~a" pad))))

      ;; Release active snapshot and run sweep GC -> old segments deleted!
      (br:drop! snap-tx)
      (db-engine-dec-active-snapshots! eng)
      (define del-after (db-engine-gc-objects! eng #f 0))
      (check-true "GC deletes retired segments after snapshot release" (>= del-after 10)
                  (format "del-after=~a" del-after))
      (define st (db-engine-cow-obj-stats eng))
      (check-true "object stats recorded >= 10 segment deletes"
                  (>= (br:field-ref st 'deletes) 10)
                  (format "deletes=~a" (br:field-ref st 'deletes)))

      ;; Cold reopen verifies BOTH compacted row 1 and pre-sweep inline-delta row 2 are intact!
      (define eng2 (db-engine-open-object-uri uri 4))
      (define v-final (db-engine-get-untracked eng2 tid 1))
      (define v-delta (db-engine-get-untracked eng2 tid 2))
      (check-true "reopened compacted database reads rev-11 cleanly"
                  (and (br:union? v-final)
                       (eq? (br:union-tag v-final) 'SomeBytes)
                       (equal? (br-bytes->string (vector-ref (br:union-values v-final) 0))
                               (format "rev-11-~a" pad))))
      (check-true "reopened database preserved inline delta across sweep-only GC"
                  (and (br:union? v-delta)
                       (eq? (br:union-tag v-delta) 'SomeBytes)
                       (equal? (br-bytes->string (vector-ref (br:union-values v-delta) 0))
                               "delta-before-sweep")))))

  (printf "\n=== 5. Cooperative `br:run-fibers` Multi-Query Interleaving on SuspendWait ===\n")
  (with-sqlite-model-shims
    (lambda ()
      (define uri (str->br-bytes "mem://model-bucket/fiber-db"))
      (define eng (db-engine-open-object-uri uri 4))
      (define tid (db-engine-create-table eng (str->br-bytes "big") (str->br-bytes "CREATE TABLE big(k,v)")))
      (define txw (tx-begin eng #f))
      (for ([k (in-range 1 301)])
        (tx-put txw tid k (str->br-bytes (format "row-payload-~a-padding-0123456789" k))))
      (db-engine-commit eng txw)

      ;; Cold engine with empty RAM cache so every fiber faults on SuspendWait!
      (define cold-eng (db-engine-open-object-uri uri 4))
      (db-engine-cow-evict-all! cold-eng)

      (define target-keys '(5 55 105 155 205 255 295 123))
      (define max-pending 0)
      (define total-wakes 0)

      (define thunks
        (for/list ([k (in-list target-keys)])
          (lambda ()
            (define opt (db-engine-get-untracked cold-eng tid k))
            (and (br:union? opt)
                 (eq? (br:union-tag opt) 'SomeBytes)
                 (br-bytes->string (vector-ref (br:union-values opt) 0))))))

      (define results
        (br:run-fibers
         thunks
         (lambda (pending-tokens)
           (when (> (length pending-tokens) max-pending)
             (set! max-pending (length pending-tokens)))
           ;; Wake all pending tokens together (simulating overlapping async completions)
           (set! total-wakes (+ total-wakes (length pending-tokens)))
           (for/list ([tok (in-list pending-tokens)]) (cons tok 0)))))

      (define expected
        (for/list ([k (in-list target-keys)])
          (format "row-payload-~a-padding-0123456789" k)))
      (check-equal "all 8 interleaved fiber queries returned exact rows" results expected)
      (check-true "multiple queries suspended concurrently on SuspendWait (max_pending >= 4)"
                  (>= max-pending 4)
                  (format "max_pending=~a total_wakes=~a" max-pending total-wakes))))

  (printf "\n=== 6. Tier 1: Inline meta/head Delta 1-PUT Commits & Auto-Fold ===\n")
  (with-sqlite-model-shims
    (lambda ()
      (define uri (str->br-bytes "mem://model-bucket/delta-db"))
      (define eng (db-engine-open-object-uri uri 4))
      (define tid (db-engine-create-table eng (str->br-bytes "d") (str->br-bytes "CREATE TABLE d(k,v)")))
      (define st0 (db-engine-cow-obj-stats eng))
      (define puts0 (br:field-ref st0 'puts))
      (define cas0  (br:field-ref st0 'cas-puts))

      ;; 15 small single-row commits MUST fit in 1960B inline delta -> 0 segment PUTs!
      (for ([k (in-range 1 16)])
        (define tx (tx-begin eng #f))
        (tx-put tx tid k (str->br-bytes (format "small-~a" k)))
        (db-engine-commit eng tx))

      (define st1 (db-engine-cow-obj-stats eng))
      (check-equal "15 small commits emitted ZERO segment PUTs" (br:field-ref st1 'puts) puts0)
      (check-equal "15 small commits emitted exactly 15 CAS PUTs" (br:field-ref st1 'cas-puts) (+ cas0 15))

      ;; Cold reopen replays inline meta/head delta cleanly
      (define eng-re1 (db-engine-open-object-uri uri 4))
      (define all-small-ok?
        (for/and ([k (in-range 1 16)])
          (define v (db-engine-get-untracked eng-re1 tid k))
          (and (br:union? v) (eq? (br:union-tag v) 'SomeBytes)
               (equal? (br-bytes->string (vector-ref (br:union-values v) 0))
                       (format "small-~a" k)))))
      (check-true "cold reopen replayed all 15 inline-delta rows" all-small-ok?)

      ;; Write 60 more rows (~40 bytes each > 1960B cap) -> auto-folds into segment(s)!
      (for ([k (in-range 16 76)])
        (define tx (tx-begin eng #f))
        (tx-put tx tid k (str->br-bytes (format "fold-payload-row-~a-0123456789abcdef" k)))
        (db-engine-commit eng tx))

      (define st2 (db-engine-cow-obj-stats eng))
      (check-true "exceeding COW_DELTA_CAP auto-folded into segment PUTs"
                  (> (br:field-ref st2 'puts) puts0)
                  (format "puts0=~a puts2=~a" puts0 (br:field-ref st2 'puts)))

      (define eng-re2 (db-engine-open-object-uri uri 4))
      (define all-75-ok?
        (for/and ([k (in-range 1 76)])
          (define v (db-engine-get-untracked eng-re2 tid k))
          (define want (if (<= k 15)
                           (format "small-~a" k)
                           (format "fold-payload-row-~a-0123456789abcdef" k)))
          (and (br:union? v) (eq? (br:union-tag v) 'SomeBytes)
               (equal? (br-bytes->string (vector-ref (br:union-values v) 0)) want))))
      (check-true "cold reopen reads all 75 rows cleanly after auto-fold" all-75-ok?)))

  (printf "\n=== 7. Tier 3: Deferred RAM Commits & Coalesced Dirty Flush ===\n")
  (with-sqlite-model-shims
    (lambda ()
      (define uri (str->br-bytes "mem://model-bucket/deferred-db"))
      (define eng (db-engine-open-object-uri uri 4))
      (define tid (db-engine-create-table eng (str->br-bytes "hot") (str->br-bytes "CREATE TABLE hot(k,v)")))
      (define st0 (db-engine-cow-obj-stats eng))
      (define puts0 (br:field-ref st0 'puts))
      (define cas0  (br:field-ref st0 'cas-puts))

      ;; 25 deferred RAM commits updating keys 1..5 five times each -> ZERO S3 PUTs!
      (for ([rev (in-range 1 6)])
        (for ([k (in-range 1 6)])
          (define tx (tx-begin eng #f))
          (tx-put tx tid k (str->br-bytes (format "k~a-rev~a" k rev)))
          (db-engine-commit-object-deferred eng tx)))

      (define st1 (db-engine-cow-obj-stats eng))
      (check-equal "25 deferred commits issued 0 segment PUTs before flush" (br:field-ref st1 'puts) puts0)
      (check-equal "25 deferred commits issued 0 CAS PUTs before flush" (br:field-ref st1 'cas-puts) cas0)
      (check-true "commit-seq leads cow-flushed-txid before flush"
                  (> (db-engine-commit-seq eng) (db-engine-cow-flushed-txid eng)))

      ;; Single flush collapses all 25 commits into 1 segment PUT + 1 CAS PUT!
      (define frc1 (db-engine-flush-object-dirty! eng))
      (check-equal "first dirty flush returned 1 (flushed)" frc1 1)
      (define st2 (db-engine-cow-obj-stats eng))
      (check-equal "flush emitted exactly 1 packed segment PUT" (br:field-ref st2 'puts) (+ puts0 1))
      (check-equal "flush emitted exactly 1 CAS PUT" (br:field-ref st2 'cas-puts) (+ cas0 1))
      (check-equal "commit-seq matches cow-flushed-txid after flush"
                   (db-engine-commit-seq eng) (db-engine-cow-flushed-txid eng))
      (check-equal "second flush is clean no-op (returns 0)" (db-engine-flush-object-dirty! eng) 0)

      ;; Cold reopen reads final revision 5 for all 5 hot keys
      (define eng2 (db-engine-open-object-uri uri 4))
      (define hot-ok?
        (for/and ([k (in-range 1 6)])
          (define v (db-engine-get-untracked eng2 tid k))
          (and (br:union? v) (eq? (br:union-tag v) 'SomeBytes)
               (equal? (br-bytes->string (vector-ref (br:union-values v) 0))
                       (format "k~a-rev5" k)))))
      (check-true "cold reopen reads final coalesced state after deferred flush" hot-ok?)))

  (printf "\n=== 8. Conditional GET (HTTP 304), ETag Normalization & Push Head Ingest ===\n")
  (with-sqlite-model-shims
    (lambda ()
      (define uri (str->br-bytes "mem://model-bucket/sync-push-db"))
      (define engA (db-engine-open-object-uri uri 4))
      (define tid (db-engine-create-table engA (str->br-bytes "items") (str->br-bytes "CREATE TABLE items(k,v)")))
      (define t0 (tx-begin engA #f))
      (tx-put t0 tid 1 (str->br-bytes "v0"))
      (db-engine-commit engA t0)

      (define engB (db-engine-open-object-uri uri 4))
      ;; Warm catalog + row 1 on engB
      (define b0 (db-engine-get-untracked engB tid 1))
      (check-true "engB reads initial row 1"
                  (and (br:union? b0) (eq? (br:union-tag b0) 'SomeBytes)
                       (equal? (br-bytes->string (vector-ref (br:union-values b0) 0)) "v0")))

      ;; 8a: Conditional sync when unchanged -> HTTP 304 (rc == 0) with 0 extra bytes_read!
      (define stB0 (db-engine-cow-obj-stats engB))
      (define getsB0 (br:field-ref stB0 'gets))
      (define bytesB0 (br:field-ref stB0 'bytes-read))
      (define sync-rc0 (db-engine-sync-remote-ex! engB))
      (define stB1 (db-engine-cow-obj-stats engB))
      (check-equal "conditional sync on unchanged head returns 0 (304)" sync-rc0 0)
      (check-equal "conditional 304 incremented gets by 1" (br:field-ref stB1 'gets) (+ getsB0 1))
      (check-equal "conditional 304 downloaded 0 body bytes" (br:field-ref stB1 'bytes-read) bytesB0)

      ;; 8b: ETag export & quote-normalized matching
      (define expA (db-engine-head-export engA #t))
      (check-true "head-export valid on object engine" (br:field-ref expA 'valid))
      (define etA-str (br-bytes->string (br:field-ref expA 'etag)))
      (check-true "etag-matches? matches exact ETag"
                  (db-engine-etag-matches? engB (str->br-bytes etA-str)))
      (check-true "etag-matches? matches double-quoted ETag"
                  (db-engine-etag-matches? engB (str->br-bytes (format "\"~a\"" etA-str))))
      (check-true "etag-matches? rejects mismatched ETag"
                  (not (db-engine-etag-matches? engB (str->br-bytes "other-etag"))))
      (check-true "etag-matches? rejects empty ETag"
                  (not (db-engine-etag-matches? engB (str->br-bytes ""))))

      ;; 8c: Writer Tier-1 inline-delta commit pushed directly to engB via apply-remote-head! (0 GETs!)
      (define t1 (tx-begin engA #f))
      (tx-put t1 tid 2 (str->br-bytes "pushed-inline-2"))
      (db-engine-commit engA t1)

      (define expA1 (db-engine-head-export engA #t))
      (define head1 (br:field-ref expA1 'head-bytes))
      (define etag1 (br:field-ref expA1 'etag))
      (check-equal "exported head-bytes length is 4096" (bytes-len head1) 4096)
      (check-true "engB detects new ETag differs" (not (db-engine-etag-matches? engB etag1)))

      (define stB-pre (db-engine-cow-obj-stats engB))
      (define gets-pre (br:field-ref stB-pre 'gets))
      (define apply-rc1 (db-engine-apply-remote-head! engB head1 etag1))
      (define stB-post (db-engine-cow-obj-stats engB))
      (check-equal "apply-remote-head! returned 1 (advanced)" apply-rc1 1)
      (check-equal "apply-remote-head! for Tier-1 delta issued 0 object GETs"
                   (br:field-ref stB-post 'gets) gets-pre)
      (check-true "engB now matches pushed ETag" (db-engine-etag-matches? engB etag1))
      (define b2 (db-engine-get-untracked engB tid 2))
      (check-true "engB reads pushed inline-delta row 2"
                  (and (br:union? b2) (eq? (br:union-tag b2) 'SomeBytes)
                       (equal? (br-bytes->string (vector-ref (br:union-values b2) 0)) "pushed-inline-2")))

      ;; 8d: Idempotent re-apply & corrupt manifest rejection
      (check-equal "duplicate apply-remote-head! returns 0 (no-op)"
                   (db-engine-apply-remote-head! engB head1 etag1) 0)
      (check-equal "short head-bytes rejected with -2 (Corrupt)"
                   (db-engine-apply-remote-head! engB (str->br-bytes "short") etag1) -2)
      (define bad-head (bytes-zeroed 4096))
      (check-equal "zeroed/invalid CRC32 head-bytes rejected with -2 (Corrupt)"
                   (db-engine-apply-remote-head! engB bad-head (str->br-bytes "bad-etag")) -2)))

  (define-values (p f) (get-counts))
  (printf "\nSQLite S3 Model Suite Summary: ~a passed, ~a failed\n" p f)
  (values p f))

(define (string-join-path parts)
  (apply string-append (add-between parts "/")))

(module+ main
  (define-values (p f) (run-sqlite-s3-tests))
  (unless (zero? f) (exit 1)))
