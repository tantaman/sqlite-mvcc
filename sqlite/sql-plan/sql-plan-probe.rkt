#lang bedrock

;; IN searches own a deduplicated set of primary keys or secondary
;; intervals. Costing, streaming and SSI all use this exact set. An
;; empty set proves the predicate false. A zero count in the current
;; snapshot still needs to be registered as a read.
(require bedrock/std/vec bedrock/std/optional-box
         "../common/bytes.rkt" "../sql-core/sql-in.rkt" "../sql-core/sql-range.rkt" "../sql-core/sql-index.rkt" "sql-plan-predicate.rkt" "sql-plan-terms.rkt"
         (only-in "../sql-core/sql-plan.rkt" SqlPlan sql-plan-probes!)
         (only-in "../sql-rows/sql-schema.rkt" sql-schema-plan!)
         (only-in "sql-plan-index.rkt" sql-usable-index? TableRows ReadIndexSample IndexRows)
         (only-in "../sql-core/sql-plan-expr.rkt" PlanHoisted ScanTerm sql-column? sql-column-index)
         (only-in "sql-plan-source.rkt" SourceOuterType)
         (only-in "../grammar/sql-parser-ast.rkt" EXPR_IN_LIST EXPR_IN_SUBQ EXPR_COLLATE AFF_NONE AFF_BLOB COLL_BINARY)
         (only-in "../sql-core/sql-tree.rkt" SqlExpr)
         (only-in "../runtime/sql-rows.rkt" SqlCollate)
         (only-in "../sql-core/sql-stats.rkt" sql-stats-estimate)
         (only-in "../sql-core/sql-table.rkt" SqlTable)
         (only-in "../runtime/volcano-expr.rkt" BvCell bv-cell-null bv-aff-is-num?)
         (only-in "../storage/mvcc.rkt" IdxSampleStats))

(provide InListPlan SqlProbeFacts ProbeInfo ProbeImport
         sql-probe-plan sql-probe-move! sql-probe-search! sql-compile-probes!)

(define-struct InListPlan #:layout c
  [cost : SqlProbeCost] [table-rows : i64] [slot : i32] [engine-id : i32]
  [conj-idx : i32] [empty-result : bool] [probes : (OptionalBox SqlProbes)])

;; The statement owns hoisted subqueries. Fetch facts and import values
;; separately so no borrow of a cache entry outlives a scalar invocation.
(define-struct SqlProbeFacts #:layout c
  [built-aff : u8] [built-coll : u8] [lhs-norm-aff : u8] [eff-coll : u8])
(define-effect (ProbeInfo [e : (Ref SqlExpr)] [facts : (Mut SqlProbeFacts)]) -> u64 #:call)
(define-effect (ProbeImport [e : (Ref SqlExpr)] [probes : (Mut SqlProbes)] [aff : u8]) -> bool #:call)

(define-fn (sql-probe-plan [rows : i64]) -> InListPlan
  (InListPlan (SqlProbeCost -1 0 0 #f #f) rows -1 -1 -1 #f (box-empty #:types (SqlProbes))))

(define-fn (sql-probe-move! [dst : (Mut InListPlan)] [src : (Mut InListPlan)]) -> Unit
  (mut-set! dst (InListPlan (field src cost) (field src table-rows) (field src slot)
                            (field src engine-id) (field src conj-idx) (field src empty-result)
                            (replace-field! src probes (box-empty #:types (SqlProbes)))))
  (mut-set! src (sql-probe-plan 0)))

(define-fn (unsatisfiable! [plan : (Mut InListPlan)] [pred : i32]) -> Unit
  (let ([rows (field plan table-rows)])
    (mut-set! plan (sql-probe-plan rows))
    (set-field! plan empty-result #t)
    (set-field! plan conj-idx pred)))

(define-fn (stable-list? [p : (Ref SqlPredicates)] [tm : (Ref SqlTable)] [e : (Ref SqlExpr)]) -> bool
  #:effects (PlanHoisted SourceOuterType)
  (let-view ([args (field e args)] [(items n) (boxed-slice-view args)])
    (loop ([i : u64 0])
      (or (>= i n)
          (and (let-view ([slot (slice-at items i)] [(xs m) (optional-box-view slot)])
                 (and (> m 0) (let-view ([x (slice-at xs 0)]) (sql-stable-bound? p tm x))))
               (recur (+! i 1)))))))

(define-fn (push-value! [probes : (Mut SqlProbes)] [v : BvCell] [slab : (Ref Bytes)]) -> bool
  (let ([off (field v off)] [len (field v len)])
    (let-view ([(s n) (bytes-slice slab)])
      (and (<= off n) (<= len (- n off))
           (let-view ([part (sub-slice s off len)])
             (sql-probes-add! probes (field v tag) (field v ival) (field v fval) part len AFF_BLOB)
             #t)))))

(define-fn (list-value! [p : (Ref SqlPredicates)] [tm : (Ref SqlTable)] [x : (Ref SqlExpr)]
                        [key : (Ref SqlBoundColumn)] [pk : bool]
                        [slab : (Mut Bytes)] [value : (Mut BvCell)]) -> i32
  #:effects (PlanHoisted SourceOuterType BoundValue)
  (when pk (return (sql-bound-scalar! p x AFF_BLOB slab value)))
  (when (or (= (field x kind) EXPR_COLLATE)
            (!= (field (sql-scan-operand p x) affinity) AFF_NONE)) (return 0))
  (let ([aff (sql-constant-affinity p tm x key)])
    (if (< aff 0) 0 (sql-bound-scalar! p x (trunc u8 aff) slab value))))

;; Positive means usable, zero retains the residual instead, and a
;; negative result propagates the evaluator's statement error.
(define-fn (literal-list! [p : (Ref SqlPredicates)] [tm : (Ref SqlTable)] [e : (Ref SqlExpr)]
                          [ci : i32] [probes : (Mut SqlProbes)]) -> i32
  #:effects (PlanHoisted SourceOuterType BoundValue)
  (let ([slab (bytes-empty)] [key (SqlBoundColumn ci (field probes coll) #t #f 0)])
    (let-view ([args (field e args)] [(items n) (boxed-slice-view args)])
      (loop ([i : u64 0])
        (if (>= i n) 1
            (let ([value (bv-cell-null)])
              (bytes-clear! slab)
              (let ([rc (let-view ([slot (slice-at items i)] [(xs m) (optional-box-view slot)])
                          (if (= m 0) 0
                              (let-view ([x (slice-at xs 0)])
                                (list-value! p tm x key (field probes pk) slab value))))])
                (cond [(< rc -1) -1]
                      [(or (= rc 0) (and (> rc 0) (not (push-value! probes value slab)))) 0]
                      [else (recur (+! i 1))]))))))))

(define-fn (fill! [p : (Ref SqlPredicates)] [tm : (Ref SqlTable)] [e : (Ref SqlExpr)]
                  [facts : (Ref SqlProbeFacts)] [ci : i32] [probes : (Mut SqlProbes)]) -> i32
  #:effects (PlanHoisted SourceOuterType BoundValue ProbeImport)
  (when (= (field e kind) EXPR_IN_LIST) (return (literal-list! p tm e ci probes)))
  (when (field probes pk) (return (if (perform ProbeImport e probes AFF_NONE) 1 0)))
  (let* ([col (sql-scan-column p tm ci)] [aff (field col affinity)] [coll (field probes coll)])
    (when (or (= (field col strength) 0) (!= (field col collation) coll)
              (!= (field facts lhs-norm-aff) AFF_BLOB) (!= (field facts eff-coll) coll))
      (return 0))
    (let ([convert (and (bv-aff-is-num? aff)
                        (or (!= (field facts built-aff) aff) (!= (field facts built-coll) coll)))])
      (if (perform ProbeImport e probes (if convert aff AFF_BLOB)) 1 0))))

(define-fn (estimate [im : (Ref SqlIndex)] [probes : (Ref SqlProbes)] [n : i32] [rows : i64]) -> i64
  #:effects (ReadIndexSample IndexRows)
  (when (and (field im is-unique) (= (field im ncols) 1) (<= (* (zext i64 n) 4) rows))
    (return (zext i64 n)))
  (let ([sample (IdxSampleStats #f 0 0 0 0)])
    (when (perform ReadIndexSample im sample)
      (let ([count (sql-stats-estimate sample rows n 1)])
        (when (> count 0) (return count)))))
  (let ([hi (bytes-empty)] [count (zext u64 n)])
    (loop ([i : u64 0] [sum : i64 0]) #:invariant (>= sum 0)
      (if (>= i count) sum
          (let* ([len (sql-probe-bounds! probes i hi)] [lo (bytes-sub-copy hi 0 len)]
                 [k (perform IndexRows (field im engine-idx-id) lo hi)])
            (if (or (= len 0) (< k 0) (> k (- 9223372036854775807 sum))) -1
                (recur (+! i 1) (+! sum k))))))))

(define-fn (consider! [out : (Mut InListPlan)] [pred : i32] [slot : i32] [id : i32]
                       [probes : SqlProbes] [cost : SqlProbeCost] [forced : bool]) -> Unit
  (let ([rows (field out table-rows)])
    (when (with-view ([best out -> cost]) (sql-probe-better? best cost rows forced))
      (mut-set! out (InListPlan cost rows slot id pred #f (box-present probes))))))

(define-fn (primary! [p : (Ref SqlPredicates)] [tm : (Ref SqlTable)] [e : (Ref SqlExpr)]
                     [facts : (Ref SqlProbeFacts)] [pred : i32] [raw : u64] [out : (Mut InListPlan)]) -> bool
  #:effects (PlanHoisted SourceOuterType BoundValue ProbeImport SqlCollate)
  (let* ([probes (sql-probes-new #t COLL_BINARY #f raw)] [rc (fill! p tm e facts -1 probes)])
    (when (<= rc 0) (return (= rc 0)))
    (let ([n (sql-probes-finish! probes)])
      (cond [(= n 0) (unsatisfiable! out pred)]
            [(> n 0) (consider! out pred -1 -1 probes (SqlProbeCost (zext i64 n) n 1 #t #t) #f)])
      #t)))

(define-fn (secondary! [p : (Ref SqlPredicates)] [tm : (Ref SqlTable)] [e : (Ref SqlExpr)]
                       [facts : (Ref SqlProbeFacts)] [pred : i32] [raw : u64] [ci : i32]
                       [im : (Ref SqlIndex)] [slot : i32] [forced : bool] [out : (Mut InListPlan)]) -> bool
  #:effects (PlanHoisted SourceOuterType BoundValue ProbeImport ReadIndexSample IndexRows SqlCollate)
  (unless (and (sql-usable-index? tm im) (= (array-ref (field im col-idxs) 0) ci)) (return #t))
  (let* ([coll (array-ref (field im colls) 0)] [desc (array-ref (field im desc) 0)]
         [probes (sql-probes-new #f coll desc raw)] [rc (fill! p tm e facts ci probes)])
    (when (<= rc 0) (return (= rc 0)))
    (let ([n (sql-probes-finish! probes)])
      (cond [(= n 0) (unsatisfiable! out pred)]
            [(> n 0)
             (let* ([rows (estimate im probes n (field out table-rows))]
                    [cost (SqlProbeCost rows n (field im ncols) #f (field im is-unique))])
               (consider! out pred slot (field im engine-idx-id) probes cost forced))])
      #t)))

(define-fn (indexes! [p : (Ref SqlPredicates)] [tm : (Ref SqlTable)] [indexes : (Ref SqlIndexes)]
                     [e : (Ref SqlExpr)] [facts : (Ref SqlProbeFacts)] [pred : i32] [raw : u64]
                     [ci : i32] [forced : bool] [wanted : i32] [out : (Mut InListPlan)]) -> bool
  #:effects (PlanHoisted SourceOuterType BoundValue ProbeImport ReadIndexSample IndexRows SqlCollate)
  (when (or (< ci 0) (sql-rich-column? tm ci)) (return #t))
  (let-view ([entries (field indexes entries)] [(refs count) (vec-slice entries)])
    (let ([end (if forced 1 count)])
      (loop ([i : u64 0])
        (let ([k (if forced (zext u64 wanted) i)])
          (or (>= i end) (>= k count) (> k #x7fffffff) (field out empty-result)
              (and (let-view ([ref (slice-at refs k)] [im (shared-deref ref)])
                     (secondary! p tm e facts pred raw ci im (trunc i32 k) forced out))
                   (recur (+! i 1)))))))))

(define-fn (term! [p : (Ref SqlPredicates)] [tm : (Ref SqlTable)] [indexes : (Ref SqlIndexes)]
                  [e : (Ref SqlExpr)] [pred : i32] [disabled : bool] [forced : bool] [wanted : i32]
                  [out : (Mut InListPlan)]) -> bool
  #:effects (PlanHoisted SourceOuterType BoundValue ProbeInfo ProbeImport ReadIndexSample IndexRows SqlCollate)
  (let ([kind (field e kind)])
    (when (or (field e negated) (and (!= kind EXPR_IN_LIST) (!= kind EXPR_IN_SUBQ))) (return #t))
    (let* ([facts (SqlProbeFacts 0 0 0 0)]
           [raw (if (= kind EXPR_IN_LIST)
                    (let-view ([args (field e args)] [(items n) (boxed-slice-view args)]) n)
                    (perform ProbeInfo e facts))])
      (when (= raw 0) (unsatisfiable! out pred) (return #t))
      (when (> raw 256) (return #t))
      (let-view ([a (field e a)] [(xs m) (optional-box-view a)] [label (field p label)])
        (or (= m 0)
            (let-view ([x (slice-at xs 0)])
              (cond
                [(and (not forced) (sql-primary-column? tm label x)
                      (or (= kind EXPR_IN_SUBQ) (stable-list? p tm e)))
                 (primary! p tm e facts pred raw out)]
                [(or disabled (not (sql-column? x))) #t]
                [else (indexes! p tm indexes e facts pred raw (sql-column-index tm label x)
                                forced wanted out)])))))))

(define-fn (sql-probe-search! [p : (Ref SqlPredicates)] [tm : (Ref SqlTable)] [indexes : (Ref SqlIndexes)]
                             [branch : (Ref (OptionalBox SqlExpr))] [disabled : bool] [forced : bool]
                             [name : (Ref (Slice u8 n))] [n : u64] [out : (Mut InListPlan)]) -> bool
  #:effects (PlanHoisted SourceOuterType BoundValue ProbeInfo ProbeImport ReadIndexSample IndexRows
             SqlCollate TableRows)
  (let* ([count (if (box-empty? branch)
                    (let-view ([slots (field p terms)] [(terms m) (boxed-slice-view slots)]) m)
                    32)]
         [rows (if (> count 0) (perform TableRows) 0)] [wanted (if forced (sql-index-find indexes name n) -1)])
    (mut-set! out (sql-probe-plan rows))
    (let ([rc (handle (sql-visit-predicates p branch count)
                [(PredicateId i) i]
                [(ScanTerm id slot)
                 (let ([ok (let-view ([(xs m) (optional-box-view slot)])
                             (or (= m 0)
                                 (let-view ([e (slice-at xs 0)])
                                   (term! p tm indexes e id disabled forced wanted out))))])
                   (cond [(not ok) -1] [(field out empty-result) 2] [else 1]))])])
      (when (<= rc 0) (mut-set! out (sql-probe-plan rows)))
      (>= rc 0))))

(define-fn (sql-compile-probes! [plan : (Mut SqlPlan)] [tm : (Ref SqlTable)] [indexes : (Ref SqlIndexes)]
                               [choice : (Ref InListPlan)] [branch : bool] [mask : u64]) -> bool
  (let-view ([owner (field choice probes)] [(xs n) (optional-box-view owner)])
    (and (> n 0)
         (let-view ([keys (slice-at xs 0)])
           (and (or (field keys pk)
                    (sql-index-at indexes (field choice slot)
                      (lambda (im)
                        (and (= (field im engine-idx-id) (field choice engine-id))
                             (sql-usable-index? tm im) (sql-schema-plan! plan tm im)))
                      #f))
                (sql-plan-probes! plan keys branch mask))))))
