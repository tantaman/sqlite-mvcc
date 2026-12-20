#lang bedrock

;; ORDER BY, direct LIMIT/OFFSET, and EXPLAIN use the same decision.
;; Index keys and predicate ordinals live only while the consumer binds
;; the scan. A streaming filter copies its remaining expression handles.
(require bedrock/std/vec bedrock/std/optional-box bedrock/std/cstring
         "../common/bytes.rkt" "../sql-core/sql-tree.rkt" "../sql-core/sql-range.rkt" "../sql-core/sql-key-buffer.rkt"
         "sql-plan-predicate.rkt" "sql-plan-order.rkt" "sql-plan-index.rkt" "sql-plan-scan.rkt"
         (only-in "sql-plan-source.rkt" SourceOuterType)
         (only-in "../sql-core/sql-plan-expr.rkt" SqlProjected PlanHoisted sql-expression-mask! sql-unhoisted?)
         (only-in "../sql-core/sql-table.rkt" SqlTable)
         (only-in "../sql-core/sql-index.rkt" SqlIndexes sql-index-at sql-table-clustered-idx)
         (only-in "../sql-rows/sql-schema.rkt" sql-schema-covers?)
         (only-in "../sql-core/sql-plan.rkt" SqlPlanLimits sql-plan-limits!))

(provide SqlOrderRequest SqlOrderedPlan OrderedLimits OrderedEmit
         sql-ordered-candidate? sql-projection-mask sql-ordered!)

(define-struct SqlOrderRequest #:layout c
  [mask : u64] [limit : u64] [offset : u64]
  [direct : bool] [materialize : bool] [explain : bool]
  [limited : bool] [forced : bool] [disabled : bool])

(define-struct SqlOrderedPlan #:layout c
  [lo : i64] [hi : i64] [rows : i64] [estimate : i64] [mask : u64] [limit : u64] [offset : u64]
  [slot : i32] [reverse : bool] [covering : bool] [empty : bool] [complete : bool]
  [clustered-idx : i32] [is-clustered-pk : bool])

(define-effect (OrderedLimits [limit : (Mut i64)] [offset : (Mut i64)]) -> bool #:call)
(define-effect (OrderedEmit [path : (Ref SqlOrderedPlan)] [low : (Ref SqlIndexKey)]
                            [high : (Ref SqlIndexKey)] [ids : (Ref (Slice i32 n))] [n : u64]) -> i32 #:call)

(define-fn (simple? [slot : (Ref (OptionalBox SqlExpr))] [projection : bool]) -> bool
  (let-view ([(xs count) (optional-box-view slot)])
    (if (= count 0) (not projection)
        (let-view ([e (slice-at xs 0)])
          (let ([facts (field e facts)])
            (not (or (field facts subquery)
                     (and projection (or (field facts aggregate) (field facts window))))))))))

(define-fn (sql-ordered-candidate? [core : (Ref SqlCore)] [order : i32]
                                   [limit : (Ref (OptionalBox SqlExpr))]
                                   [offset : (Ref (OptionalBox SqlExpr))]) -> bool
  (when (or (field core is-values) (field core distinct) (< order 0) (> order 16)
            (and (= order 0) (box-empty? limit) (box-empty? offset))) (return #f))
  (with-view ([from core -> from] [groups core -> group-by] [having core -> having-expr]
              [items core -> items] [where core -> where-expr])
    (and (box-empty? having) (let-view ([(xs n) (boxed-slice-view from)]) (= n 1))
         (let-view ([(xs n) (boxed-slice-view groups)]) (= n 0))
         (simple? where #f) (simple? limit #f) (simple? offset #f)
         (let-view ([(xs n) (boxed-slice-view items)])
           (and (> n 0)
                (loop ([i : u64 0])
                  (or (>= i n)
                      (let-view ([it (slice-at xs i)] [e (field it expr)])
                        (and (or (field it is-star) (simple? e #t)) (recur (+! i 1)))))))))))

(define-fn (sql-projection-mask [tm : (Ref SqlTable)] [label : (Ref CString)]
                                [projs : (Ref (Slice SqlProjected n))] [n : u64]) -> u64
  #:effects (PlanHoisted)
  (var [mask : u64 0])
  (for-index ([i n])
    (let-view ([proj (slice-at projs i)] [slot (field proj expr)])
      (unless (let-view ([(xs count) (optional-box-view slot)])
                (or (= count 0) (let-view ([e (slice-at xs 0)]) (sql-expression-mask! tm label e mask))))
        (return #xffffffffffffffff))))
  mask)

(define-fn (add-columns! [path : (Mut SqlOrderedPlan)] [p : (Ref SqlPredicates)]
                         [tm : (Ref SqlTable)] [ordinal : i32]) -> Unit
  #:effects (PlanHoisted)
  (let ([mask (field path mask)])
    (unless (= mask #xffffffffffffffff)
      (set-field! path mask (bitor mask (sql-predicate-mask p tm ordinal))))))

;; A full traversal that fetches table rows is expensive without LIMIT.
;; Retain the sort if a selective range would read under 1/8 of the table.
;; An empty alternative proves that no index traversal is needed at all.
(define-fn (full-guard [p : (Ref SqlPredicates)] [tm : (Ref SqlTable)] [ready : i32]
                       [baseline : (Ref SqlIndexChoice)] [rows : i64]) -> i32
  #:effects (PredicateId PrimaryInteger PrimaryRows TableRows)
  (when (>= (field baseline slot) 0)
    (when (field baseline empty) (return 2))
    (when (sql-order-selective? (field (field baseline cost) rows) rows) (return 0)))
  (when (> ready 0)
    (let ([pk (sql-pk-new #t)] [none (array-repeat #f 1)])
      (let-view #:mut ([xs (array-slice none)] [covered (sub-slice xs 0 0)])
        (sql-index-primary! p tm (box-empty #:types (SqlExpr)) ready -1 #t pk covered 0))
      (when (field pk empty-range) (return 2))
      (when (and (or (field pk is-point) (field pk has-lo) (field pk has-hi))
                 (sql-order-selective? (field pk est-rows) (field pk table-rows)))
        (return 0))))
  1)

(define-fn (ordered-index! [p : (Ref SqlPredicates)] [tm : (Ref SqlTable)]
                           [indexes : (Ref SqlIndexes)] [order : (Ref SqlScanOrder)]
                           [req : (Ref SqlOrderRequest)] [name : (Ref (Slice u8 n))] [n : u64]
                           [total : u64] [ready : i32] [estimate : bool] [path : (Mut SqlOrderedPlan)]
                           [low : (Mut SqlIndexKey)] [high : (Mut SqlIndexKey)]) -> i32
  #:effects (PredicateId PlanHoisted SourceOuterType BoundValue PrimaryInteger PrimaryRows
             TableRows ReadIndexSample IndexRows)
  (when (field req disabled) (return 0))
  (let* ([direct (field req direct)] [limited (field req limited)] [forced (field req forced)]
         [skip (and direct (> (field order count) 0) (not estimate))]
         [rows (if (and (> ready 0) (not skip)) (perform TableRows) 0)]
         [q (SqlIndexSearch ready rows (field req mask) #t forced #t skip)]
         [best (SqlIndexOrder 0 0 #f #f #f #f)] [choice (sql-index-none)]
         [rc (sql-scan-ranges! p indexes tm order q name n direct limited choice best low high)])
    (when (< rc 0) (return -1))
    (when (> rc 0)
      (let* ([cost (field choice cost)]
             [sl (field choice slot)]
             [cpk (sql-index-at indexes sl (lambda (im) (field im is-clustered-pk)) #f)])
        (set-field! path slot sl)
        (set-field! path estimate (field cost rows))
        (set-field! path rows rows)
        (set-field! path empty (field choice empty))
        (set-field! path complete (and (field cost complete) (= (zext u64 ready) total)))
        (set-field! path is-clustered-pk cpk)
        (set-field! path covering (if cpk #f (field best covering)))
        (set-field! path reverse (field best reverse))
        (unless (or (field path empty) (field path complete) cpk)
          (for-index ([i total]) (add-columns! path p tm (trunc i32 i)))
          (let ([mask (field path mask)])
            (set-field! path covering
              (sql-index-at indexes (field path slot) (lambda (im) (sql-schema-covers? tm im mask)) #f))))
        (return 1)))
    (when (and direct (> total 0)) (return 0))
    (for-index ([i total]) (add-columns! path p tm (trunc i32 i)))
    (let ([slot (sql-scan-full-index! indexes tm order (field path mask) (not direct) forced name n best)])
      (when (< slot 0) (return 0))
      (let ([cpk (sql-index-at indexes slot (lambda (im) (field im is-clustered-pk)) #f)])
        (when (and (not limited) (> total 0) (or cpk (not (field best covering))) (not forced))
          (let ([use (full-guard p tm ready choice rows)])
            (when (= use 0) (return 0))
            (when (= use 2)
              (set-field! path empty #t)
              (set-field! path offset 0)
              (return 1))))
        (index-key-truncate! low 0)
        (index-key-truncate! high 0)
        (unless (index-key-ff9! high) (return -1))
        (set-field! path slot slot)
        (set-field! path estimate (field path rows))
        (set-field! path is-clustered-pk cpk)
        (set-field! path covering (if cpk #f (field best covering)))
        (set-field! path reverse (field best reverse))
        1))))

;; Direct execution jumps straight to the OFFSET and cannot evaluate a
;; residual. The streaming planner can put a filter above a primary scan.
(define-fn (choose! [p : (Ref SqlPredicates)] [tm : (Ref SqlTable)] [indexes : (Ref SqlIndexes)]
                    [order : (Ref SqlScanOrder)] [req : (Ref SqlOrderRequest)]
                    [name : (Ref (Slice u8 n))] [n : u64] [total : u64] [ready : i32]
                    [covered : (Mut (Slice bool m))] [m : u64] [path : (Mut SqlOrderedPlan)]
                    [low : (Mut SqlIndexKey)] [high : (Mut SqlIndexKey)]) -> i32
  #:effects (PredicateId PlanHoisted SourceOuterType BoundValue PrimaryInteger PrimaryRows
             TableRows ReadIndexSample IndexRows)
  (let* ([direct (field req direct)] [count (field order count)]
         [estimate (or (field req explain) (and (field req materialize) (= count 0)))]
         [primary (and (not (field req forced))
                       (or (field order primary) (and direct (= count 0) (field req limited))))])
    (when (or primary estimate)
      (let ([pk (sql-pk-new #t)])
        (unless (and direct (not estimate) (= ready 0))
          (sql-index-primary! p tm (box-empty #:types (SqlExpr)) ready -1 #t pk covered m))
        (set-field! path rows (field pk table-rows))
        (when (and primary (or (not direct) (field pk all-covered)))
          (set-field! path lo (if (field pk is-point) (field pk point-key) (field pk lo)))
          (set-field! path hi (if (field pk is-point) (field pk point-key) (field pk hi)))
          (set-field! path estimate (field pk est-rows))
          (set-field! path empty (field pk empty-range))
          (set-field! path reverse (and (= count 1) (array-ref (field order desc) 0)))
          (return 1))))
    (ordered-index! p tm indexes order req name n total ready estimate path low high)))

;; A subquery that has not been hoisted must wait until the row exists.
;; Keep both partitions stable and reuse the temporary flags for coverage.
(define-fn (partition! [terms : (Ref (Slice (OptionalBox SqlExpr) n))] [n : u64]
                       [ids : (Mut (Slice i32 n))] [flags : (Mut (Slice bool n))]) -> i32
  #:effects (PlanHoisted)
  (var [ready : u64 0])
  (for-index ([i n])
    (let ([blocked (let-view ([slot (slice-at terms i)] [(xs m) (optional-box-view slot)])
                     (and (> m 0) (let-view ([e (slice-at xs 0)]) (sql-unhoisted? e))))])
      (slice-set! flags i blocked)
      (unless blocked
        (let ([k ready])
          (when (>= k n) (return -1))
          (slice-set! ids k (trunc i32 i))
          (set! ready (+! k 1))))))
  (var [end : u64 ready])
  (for-index ([i n])
    (when (slice-ref flags i)
      (let ([k end])
        (when (>= k n) (return -1))
        (slice-set! ids k (trunc i32 i))
        (set! end (+! k 1)))))
  (if (= end n) (trunc i32 ready) -1))

;; A partial secondary range rechecks every original term in syntax
;; order. For a primary range, omit the exact bounds and append blocked
;; terms after the other residuals. Only an unfiltered scan can skip rows.
(define-fn (residuals! [p : (Ref SqlPredicates)] [tm : (Ref SqlTable)]
                       [path : (Mut SqlOrderedPlan)] [ids : (Mut (Slice i32 n))]
                       [covered : (Ref (Slice bool n))] [n : u64] [ready : u64]) -> u64
  #:effects (PlanHoisted)
  (when (field path empty) (return 0))
  (var [count : u64 0])
  (let ([slot (field path slot)])
    (if (>= slot 0)
        (unless (field path complete)
          (for-index ([i n]) (slice-set! ids i (trunc i32 i)))
          (set! count n))
        (for-index ([i n])
          (when (or (>= i ready) (not (slice-ref covered i)))
            (let ([j count] [id (slice-ref ids i)])
              (when (>= j n) (return #xffffffffffffffff))
              (slice-set! ids j id)
              (add-columns! path p tm id)
              (set! count (+! j 1)))))))
  (when (> count 0) (set-field! path offset 0))
  count)

(define-fn (direct! [p : (Ref SqlPredicates)] [tm : (Ref SqlTable)] [indexes : (Ref SqlIndexes)]
                    [order : (Ref SqlScanOrder)] [req : (Ref SqlOrderRequest)]
                    [name : (Ref (Slice u8 n))] [n : u64] [total : u64]
                    [path : (Mut SqlOrderedPlan)] [low : (Mut SqlIndexKey)] [high : (Mut SqlIndexKey)]) -> i32
  #:effects (PlanHoisted SourceOuterType BoundValue PrimaryInteger PrimaryRows TableRows
             ReadIndexSample IndexRows OrderedLimits OrderedEmit)
  (let ([flags (array-repeat #f 1)] [ids (array-repeat (trunc i32 0) 1)])
    (let-view #:mut ([all (array-slice flags)] [none (sub-slice all 0 0)])
      (let ([rc (handle (choose! p tm indexes order req name n total (trunc i32 total) none 0 path low high)
                  [(PredicateId pred) pred])])
        (when (<= rc 0) (return rc))))
    (when (field req materialize)
      (var [lim : i64 -1])
      (var [off : i64 0])
      (unless (perform OrderedLimits lim off) (return -1))
      (let ([limits (SqlPlanLimits 0 0 #f #f)])
        (sql-plan-limits! lim off limits)
        (set-field! path limit (field limits limit))
        (set-field! path offset (field limits offset))
        (when (and (>= (field path slot) 0) (> total 0) (= (field order count) 0)
                   (not (field req forced))
                   (not (field path is-clustered-pk))
                   (sql-order-prefer-table? (field path rows) (field path estimate) (field path covering)
                                            (field path offset) (field path limit)))
          (return 0))))
    (let-view ([all (array-slice ids)] [none (sub-slice all 0 0)])
      (perform OrderedEmit path low high none 0))))

(define-fn (stream! [p : (Ref SqlPredicates)] [tm : (Ref SqlTable)] [indexes : (Ref SqlIndexes)]
                    [order : (Ref SqlScanOrder)] [req : (Ref SqlOrderRequest)]
                    [name : (Ref (Slice u8 n))] [n : u64]
                    [terms : (Ref (Slice (OptionalBox SqlExpr) m))] [m : u64]
                    [path : (Mut SqlOrderedPlan)] [low : (Mut SqlIndexKey)] [high : (Mut SqlIndexKey)]) -> i32
  #:effects (PlanHoisted SourceOuterType BoundValue PrimaryInteger PrimaryRows TableRows
             ReadIndexSample IndexRows OrderedEmit)
  (with-arena (a)
    (let ([ordinals (arena-alloc-slice a m (trunc i32 0))] [bits (arena-alloc-slice a m #f)])
      (let-view #:mut ([ids (in-deref ordinals)] [covered (in-deref bits)])
        (let ([ready (partition! terms m ids covered)])
          (when (< ready 0) (return 0))
          (let ([rc (handle (choose! p tm indexes order req name n m ready covered m path low high)
                      [(PredicateId pred)
                       (let ([i (zext u64 pred)]) (if (< i m) (slice-ref ids i) -1))])])
            (when (<= rc 0) (return rc)))
          (let ([k (residuals! p tm path ids covered m (zext u64 ready))])
            (when (> k m) (return 0))
            (let-view ([rest (sub-slice ids 0 k)]) (perform OrderedEmit path low high rest k))))))))

(define-fn (sql-ordered! [p : (Ref SqlPredicates)] [tm : (Ref SqlTable)] [indexes : (Ref SqlIndexes)]
                         [order : (Ref SqlScanOrder)] [req : (Ref SqlOrderRequest)]
                         [name : (Ref (Slice u8 n))] [n : u64]) -> i32
  #:effects (PlanHoisted SourceOuterType BoundValue PrimaryInteger PrimaryRows TableRows
             ReadIndexSample IndexRows OrderedLimits OrderedEmit)
  (when (or (< (field order count) 0) (> (field order count) 16)
            (and (not (field req direct)) (= (field order count) 0))) (return 0))
  (let* ([cid (if (!= (field (field tm layout) without-rowid) 0)
                  (sql-table-clustered-idx indexes tm) -1)]
         [path (SqlOrderedPlan -9223372036854775808 9223372036854775807 0 0 (field req mask)
                               (field req limit) (field req offset) -1 #f #f #f #f cid #f)]
         [low (SqlIndexKey (array-repeat (trunc u8 0) 256) (bytes-empty) 0)]
         [high (SqlIndexKey (array-repeat (trunc u8 0) 256) (bytes-empty) 0)])
    (let-view ([slots (field p terms)] [(terms m) (boxed-slice-view slots)])
      (cond [(> m #x7fffffff) 0]
            [(field req direct) (direct! p tm indexes order req name n m path low high)]
            [else (stream! p tm indexes order req name n terms m path low high)]))))
