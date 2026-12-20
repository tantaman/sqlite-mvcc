#lang bedrock

;; A streaming join uses an ordered scan when every following operator
;; can preserve its order. Otherwise a bounded heap can sort the output.
;; The catalog adapter binds expressions and constructs the selected scan.
(require "../sql-core/sql-join.rkt" "sql-plan-graph.rkt" (only-in "../sql-core/sql-plan.rkt" SqlPlanLimits)
         (only-in "../grammar/sql-parser-ast.rkt" JOIN_LEFT))

(provide SqlJoinInput SqlJoinShape JoinRange sql-join-shape! sql-join-open!
         JoinProjection JoinOrder JoinScan JoinProjected)

(define-struct SqlJoinInput #:layout c
  [kind : i32] [base : bool] [merged : bool] [not-indexed : bool]
  [width : i32] [on-count : i32])

;; WHERE ordinals precede any filters that a later ON clause pushes to
;; this scan. Its ON expressions are a separate range in the syntax list.
(define-struct JoinRange #:layout c
  [start : u64] [count : u64] [on-start : u64] [on-count : u64])

(define-struct SqlJoinShape #:layout c
  [bases : u64] [allowed : u64] [nullable : u64]
  [outer : bool] [merged : bool] [ordered : bool] [distinct : bool])

;; Decide before evaluating any derived table. An outer chain is fixed
;; in FROM order. A reorderable chain can start with any base table.
;; Merged columns in NATURAL and USING need both inputs fully decoded.
(define-fn (sql-join-shape! [inputs : (Ref (Slice SqlJoinInput n))] [n : u64]
                           [outer : bool] [ordered : bool] [distinct : bool] [topk : bool]
                           [out : (Mut SqlJoinShape)]) -> bool
  (when (or (< n 2) (> n 64)) (return #f))
  (var [bases : u64 0])
  (var [nullable : u64 0])
  (var [merged : bool #f])
  (for-index ([i n])
    (let* ([src (slice-ref inputs i)] [bit (shl (zext u64 1) i)])
      (when (field src base) (set! bases (bitor bases bit)))
      (when (> i 0)
        (when (= (field src kind) JOIN_LEFT) (set! nullable (bitor nullable bit)))
        (when (field src merged) (set! merged #t)))))
  (when (and (not outer) (or merged (!= nullable 0))) (return #f))
  (mut-set! out (SqlJoinShape bases (if outer bases #xffffffffffffffff) nullable
                              outer merged ordered distinct))
  (or (not ordered) topk (!= (if outer (bitand bases 1) bases) 0)))

(define-effect (JoinProjection [merged : bool]) -> i32 #:call)
(define-effect (JoinOrder [source : i32] [ids : (Ref (Slice i32 n))] [n : u64]) -> i32 #:call)
(define-effect (JoinScan [source : i32] [ordered : bool]
                         [ids : (Ref (Slice i32 n))] [n : u64]) -> i32 #:call)
(define-effect (JoinProjected) -> bool #:call)

;; Checking an index prefix may itself fail while evaluating a predicate.
;; Stop at the first candidate, preserving the order of the original FROM.
(define-fn (order-driver [shape : (Ref SqlJoinShape)] [ranges : (Ref (Slice JoinRange n))] [n : u64]
                         [ids : (Ref (Slice i32 m))] [m : u64]) -> i32
  #:requires (<= n 64)
  #:effects (JoinOrder)
  (let ([limit (if (field shape outer) 1 n)])
    (for-index ([i limit])
      (when (and (< i n) (!= (bitand (field shape bases) (shl (zext u64 1) i)) 0))
        (let* ([r (slice-ref ranges i)] [start (field r start)] [count (field r count)])
          (when (or (> start m) (> count (- m start))) (return -2))
          (let-view ([terms (sub-slice ids start count)])
            (let ([rc (perform JoinOrder (trunc i32 i) terms count)])
              (when (< rc 0) (return -2))
              (when (= rc 1) (return (trunc i32 i)))))))))
  -1)

(define-fn (open-scan [src : i32] [ordered : bool]
                      [ranges : (Ref (Slice JoinRange n))] [n : u64]
                      [ids : (Ref (Slice i32 m))] [m : u64]) -> i32
  #:effects (JoinScan)
  (let ([i (zext u64 src)])
    (when (>= i n) (return 0))
    (let* ([r (slice-ref ranges i)] [start (field r start)] [count (field r count)])
      (when (or (> start m) (> count (- m start))) (return 0))
      (let-view ([terms (sub-slice ids start count)])
        (perform JoinScan src ordered terms count)))))

;; Preserve the cost plan until opening the ordered scan succeeds.
(define-fn (ordered-join! [graph : (Ref SqlJoinGraph)] [shape : (Ref SqlJoinShape)]
                         [limits : (Ref SqlPlanLimits)] [empty : bool]
                         [sources : (Ref (Slice SqlJoinSource n))] [n : u64]
                         [ranges : (Ref (Slice JoinRange n))] [ids : (Ref (Slice i32 m))] [m : u64]
                         [out : (Mut (Slice SqlJoinPlanStep n))]) -> i32
  #:requires (and (>= n 2) (<= n 64))
  #:effects (JoinProjection JoinOrder JoinScan JoinProjected)
  (let ([rc (perform JoinProjection (field shape merged))])
    (when (<= rc 0) (return rc)))
  (let ([src (order-driver shape ranges n ids m)])
    (when (< src -1) (return -1))
    (when (>= src 0)
      (when empty (return 2))
      (let ([scratch (array-repeat (SqlJoinPlanStep 0 SCAN -1 -1 -1 0.0) 64)]
            [fixed (field shape outer)])
        (let-view #:mut ([all (array-slice scratch)] [alt (sub-slice all 0 n)])
          (when (or fixed
                    (sql-join-alternative! graph sources n src #t (field limits active)
                                           (field limits offset) (field limits limit) alt))
            (let ([rc (open-scan src #t ranges n ids m)])
              (when (< rc 0) (return -1))
              (when (= rc 1)
                (unless fixed (slice-copy! out 0 alt 0 n))
                (return 2))))))))
  (if (and (field limits topk) (or (not (field shape distinct)) (perform JoinProjected))) 1 0))

;; Return -1 on an evaluation error, 0 to use the materializing engine,
;; 1 for a regular scan or 2 for a scan satisfying ORDER BY.
(define-fn (sql-join-open! [shape : (Ref SqlJoinShape)] [limits : (Ref SqlPlanLimits)]
                          [empty : bool] [sources : (Ref (Slice SqlJoinSource n))] [n : u64]
                          [terms : (Ref (Slice SqlJoinPredicate np))] [np : u64]
                          [ranges : (Ref (Slice JoinRange n))] [ids : (Ref (Slice i32 m))] [m : u64]
                          [out : (Mut (Slice SqlJoinPlanStep n))]) -> i32
  #:effects (JoinKey JoinProjection JoinOrder JoinScan JoinProjected)
  (when (or (< n 2) (> n 64) (> np #x7fffffff)) (return 0))
  (let ([graph (sql-join-graph)] [fixed (field shape outer)] [ordered (field shape ordered)])
    (unless (or fixed empty (sql-join-solve! graph #t sources n terms np out)) (return 0))
    (when ordered
      (let ([rc (ordered-join! graph shape limits empty sources n ranges ids m out)])
        (when (!= rc 1) (return rc))))
    (when empty (return 1))
    (unless fixed
      (ignore (sql-join-alternative! graph sources n -1 ordered (field limits active)
                                     (field limits offset) (field limits limit) out)))
    (open-scan (if fixed 0 (field (slice-ref out 0) tbl-idx)) #f ranges n ids m)))
