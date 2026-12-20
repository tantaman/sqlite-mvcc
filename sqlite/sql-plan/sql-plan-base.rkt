#lang bedrock

;; A base-table access path owns its bounds and candidate probes until
;; the consumer returns. Streaming operators copy the bounds or take the
;; winning probe set. Every other candidate is released with this frame.
(require bedrock/std/optional-box bedrock/std/vec
         "../common/bytes.rkt" "../sql-core/sql-range.rkt" "../sql-core/sql-key-buffer.rkt" "sql-plan-predicate.rkt"
         "sql-plan-index.rkt" "sql-plan-probe.rkt" "sql-plan-or.rkt"
         (only-in "../sql-core/sql-tree.rkt" SqlExpr)
         (only-in "../sql-core/sql-table.rkt" SqlTable)
         (only-in "../sql-core/sql-index.rkt" SqlIndexes sql-index-at sql-table-clustered-idx)
         (only-in "../sql-rows/sql-schema.rkt" sql-schema-covers?)
         (only-in "../sql-core/sql-plan-expr.rkt" PlanHoisted sql-unhoisted?)
         (only-in "sql-plan-source.rkt" SourceOuterType)
         (only-in "../runtime/sql-rows.rkt" SqlCollate)
         (only-in "../sql-core/sql-join.rkt" SqlJoinSource SqlJoinAccess sql-join-estimate!)
         (only-in "../sql-core/sql-aggregate-scan.rkt" SqlCountPlan sql-count-plan! sql-count-index!))

(provide SqlBaseRequest SqlBasePlan BaseEmit sql-base! SCAN_MODE_COUNT)

(define-const SCAN_MODE_COUNT : i32 7)

;; A join may supply a row count it has already obtained. Other callers
;; pass -1, requesting a single count shared by all alternatives.
(define-struct SqlBaseRequest #:layout c
  [rows : i64] [mask : u64] [offset : u64] [table : u32]
  [forced : bool] [disabled : bool] [projected : bool]
  [estimate : bool] [explain : bool] [count : bool])

(define-struct SqlBasePlan #:layout c
  [lo : SqlIndexKey] [hi : SqlIndexKey] [pk : PkRange] [idx : SqlIndexChoice]
  [inp : InListPlan] [orp : OrUnionPlan] [count : SqlCountPlan] [source : SqlJoinSource]
  [mask : u64] [where-mask : u64] [offset : u64] [table : u32] [iid : i32]
  [mode : i32] [covering : bool] [blocked : bool]
  [clustered-idx : i32] [is-clustered-pk : bool])

(define-effect (BaseEmit [path : (Mut SqlBasePlan)]
                         [ids : (Ref (Slice i32 n))] [n : u64]) -> Unit #:call)

(define-fn (bind-index! [p : (Ref SqlPredicates)] [tm : (Ref SqlTable)] [indexes : (Ref SqlIndexes)]
                        [req : (Ref SqlBaseRequest)] [name : (Ref (Slice u8 n))] [n : u64]
                        [total : i32] [plan : (Mut SqlBasePlan)]) -> bool
  #:effects (PlanHoisted SourceOuterType BoundValue ReadIndexSample IndexRows)
  (let* ([wide (or (field req estimate) (field req count))]
         [rows (field (field plan pk) table-rows)]
         [q (SqlIndexSearch total rows (field req mask) wide (field req forced)
                            (and (field req projected) (not wide)) #f)])
    (unless (with-view #:mut ([idx plan -> idx] [lo plan -> lo] [hi plan -> hi])
              (handle (sql-index-choice! p indexes tm (box-empty #:types (SqlExpr)) q name n idx lo hi)
                [(PredicateId i) i]))
      (return #f))
    (let ([slot (field (field plan idx) slot)])
      (when (< slot 0) (return #t))
      (let ([id (sql-index-at indexes slot (lambda (im) (field im engine-idx-id)) -1)])
        (set-field! plan iid id)
        (>= id 0)))))

;; A covered COUNT reads the counted tree directly. A partial match
;; retains its already encoded bounds if it can drive an ordinary scan.
(define-fn (count! [p : (Ref SqlPredicates)] [tm : (Ref SqlTable)] [indexes : (Ref SqlIndexes)]
                   [req : (Ref SqlBaseRequest)] [name : (Ref (Slice u8 n))] [n : u64]
                   [total : i32] [plan : (Mut SqlBasePlan)]) -> bool
  #:effects (PlanHoisted SourceOuterType BoundValue ReadIndexSample IndexRows)
  (let ([pk (field plan pk)] [c (SqlCountPlan 0 0 0 0 #f #f #f #f -1)])
    (when (sql-count-plan! c (field req table) pk total (field req disabled))
      (unless (bind-index! p tm indexes req name n total plan) (return #f))
      (let* ([idx (field plan idx)] [cost (field idx cost)] [id (field plan iid)])
        (when (and (sql-count-index! c (if (< id 0) 0 (trunc u32 id)) (>= id 0)
                                     (field cost complete) (field idx empty) (field req forced)
                                     (field cost rows) (field pk table-rows))
                   (not (field cost clustered)))
          (set-field! plan idx (sql-index-none))
          (set-field! plan iid -1))))
    (set-field! c clustered-idx (field plan clustered-idx))
    (set-field! plan count c)
    (when (or (field c full) (field c primary) (field c secondary) (field c empty))
      (set-field! plan mode SCAN_MODE_COUNT))
    #t))

(define-fn (alternatives! [p : (Ref SqlPredicates)] [tm : (Ref SqlTable)] [indexes : (Ref SqlIndexes)]
                          [req : (Ref SqlBaseRequest)] [name : (Ref (Slice u8 n))] [n : u64]
                          [kinds : (Ref SqlScanKinds)] [total : i32] [plan : (Mut SqlBasePlan)]) -> bool
  #:effects (PlanHoisted SourceOuterType BoundValue PrimaryInteger PrimaryRows
             ReadIndexSample IndexRows ProbeInfo ProbeImport SqlCollate)
  (let* ([pk (field plan pk)] [rows (field pk table-rows)]
         [disabled (field req disabled)] [forced (field req forced)])
    (when (field req count)
      (unless (count! p tm indexes req name n total plan) (return #f))
      (when (or (= (field plan mode) SCAN_MODE_COUNT) (field req explain)) (return #t)))
    (when (or (= total 0) (field pk empty-range) (field pk is-point)) (return #t))
    (when (and (field kinds comparison) (not disabled) (not (field req count)))
      (unless (bind-index! p tm indexes req name n total plan) (return #f)))
    (when (field (field plan idx) empty) (return #t))
    (when (field kinds probes)
      (unless (with-view #:mut ([inp plan -> inp])
                (handle (sql-probe-search! p tm indexes (box-empty #:types (SqlExpr))
                                           disabled forced name n inp)
                  [(TableRows) rows]))
        (return #f)))
    (or disabled forced (not (field kinds disjunction))
        (with-view ([inp plan -> inp]) (field inp empty-result))
        (with-view #:mut ([orp plan -> orp])
          (handle (sql-or-search! p tm indexes orp) [(TableRows) rows])))))

;; A wide secondary range may improve join selectivity estimates even
;; when reading the whole table is cheaper. Preserve all the alternatives
;; through costing so an observed empty range can be tracked in SSI.
(define-fn (choose! [plan : (Mut SqlBasePlan)] [req : (Ref SqlBaseRequest)] [total : i32]) -> Unit
  (let* ([pk (field plan pk)] [idx (field plan idx)] [cost (field idx cost)]
         [pc (with-view ([inp plan -> inp]) (field inp cost))]
         [branches (with-view ([orp plan -> orp]) (field orp n-branches))]
         [unioned (with-view ([paths plan -> orp paths]) (not (box-empty? paths)))]
         [probed (with-view ([keys plan -> inp probes]) (not (box-empty? keys)))]
         [unions (if unioned (with-view ([orp plan -> orp]) (field orp total-est)) -1)]
         [empty (or (field idx empty) (with-view ([inp plan -> inp]) (field inp empty-result)))]
         [forced (field req forced)])
    (if (field req estimate)
        (let* ([access (SqlJoinAccess (field pk est-rows) (field cost rows) (field pc rows) unions
                                      (field pc keys) branches (field pk is-point)
                                      (or (field pk has-lo) (field pk has-hi)) (field pk all-covered)
                                      (>= (field idx slot) 0) (field cost complete) forced probed
                                      (field pc pk) unioned
                                      (with-view ([orp plan -> orp]) (field orp all-branches-covered))
                                      (or empty (field pk empty-range)))]
               [source (SqlJoinSource 0 0 0.0 #f)]
               [present (sql-join-estimate! source (field pk table-rows) total access)])
          (set-field! plan source source)
          (set-field! plan mode (if present SCAN_MODE_FULL SCAN_MODE_EMPTY)))
        (set-field! plan mode
          (sql-scan-mode pk empty forced (field cost rows)
                         (or (field cost covering) (field cost clustered))
                         (field pc rows) (field pc pk) (field pc keys) unions branches))))
  (set-field! plan is-clustered-pk
    (and (= (field plan mode) SCAN_MODE_SEC_IDX)
         (>= (field plan iid) 0)
         (= (field plan iid) (field plan clustered-idx)))))

;; Keep the residual order stable. A partially covered secondary range
;; rechecks the whole expression, so its final covering mask can differ
;; from the mask that was used to compare candidate costs.
(define-fn (residuals! [p : (Ref SqlPredicates)] [tm : (Ref SqlTable)] [indexes : (Ref SqlIndexes)]
                       [req : (Ref SqlBaseRequest)] [plan : (Mut SqlBasePlan)]
                       [terms : (Ref (Slice (OptionalBox SqlExpr) m))] [m : u64]
                       [covered : (Mut (Slice bool m))] [ids : (Mut (Slice i32 m))]) -> u64
  #:effects (PlanHoisted)
  (let* ([mode (field plan mode)] [idx (field plan idx)] [slot (field idx slot)])
    (when (or (= mode SCAN_MODE_EMPTY) (= mode SCAN_MODE_COUNT) (field req explain) (field req estimate))
      (return 0))
    (with-view ([inp plan -> inp] [orp plan -> orp])
      (sql-scan-coverage! covered m mode (field (field idx cost) complete)
                          (field inp conj-idx) (field orp conj-idx) (field orp all-branches-covered)))
    (var [count : u64 0])
    (var [mask : u64 0])
    (for-index ([i m])
      (unless (slice-ref covered i)
        (let ([k count] [id (trunc i32 i)])
          (when (>= k m) (return #xffffffffffffffff))
          (slice-set! ids k id)
          (set! count (+! k 1))
          (when (field req projected)
            (unless (= mask #xffffffffffffffff)
              (set! mask (bitor mask (sql-predicate-mask p tm id))))
            ;; A successful mask walk already established that all
            ;; subqueries it visited have been hoisted.
            (when (and (= mask #xffffffffffffffff) (not (field plan blocked))
                       (let-view ([slot (slice-at terms i)] [(xs n) (optional-box-view slot)])
                         (and (> n 0) (let-view ([e (slice-at xs 0)]) (sql-unhoisted? e)))))
              (set-field! plan blocked #t))))))
    (set-field! plan where-mask mask)
    (let ([all (bitor (field req mask) mask)])
      (set-field! plan mask all)
      (when (and (= mode SCAN_MODE_SEC_IDX) (field req projected))
        (set-field! plan covering
          (sql-index-at indexes slot (lambda (im) (sql-schema-covers? tm im all)) #f))))
    count))

(define-fn (bind! [p : (Ref SqlPredicates)] [tm : (Ref SqlTable)] [indexes : (Ref SqlIndexes)]
                  [req : (Ref SqlBaseRequest)] [name : (Ref (Slice u8 n))] [n : u64]
                  [terms : (Ref (Slice (OptionalBox SqlExpr) m))] [m : u64]
                  [covered : (Mut (Slice bool m))] [ids : (Mut (Slice i32 m))]) -> bool
  #:effects (PlanHoisted SourceOuterType BoundValue PrimaryInteger PrimaryRows TableRows
             ReadIndexSample IndexRows ProbeInfo ProbeImport SqlCollate BaseEmit)
  (let* ([kinds (SqlScanKinds #f #f #f)] [total (trunc i32 m)]
         [cid (if (!= (field (field tm layout) without-rowid) 0)
                  (sql-table-clustered-idx indexes tm) -1)]
         [plan (SqlBasePlan (SqlIndexKey (array-repeat (trunc u8 0) 256) (bytes-empty) 0)
                            (SqlIndexKey (array-repeat (trunc u8 0) 256) (bytes-empty) 0)
                            (sql-pk-new #t) (sql-index-none) (sql-probe-plan 0) (sql-or-plan 0)
                            (SqlCountPlan 0 0 0 0 #f #f #f #f cid) (SqlJoinSource 0 0 0.0 #f)
                            (field req mask) 0 (field req offset) (field req table) -1
                            SCAN_MODE_FULL #f #f cid #f)])
    (sql-index-kinds! terms m kinds)
    (with-view #:mut ([pk plan -> pk])
      (handle (sql-index-primary! p tm (box-empty #:types (SqlExpr)) total (field req rows)
                                  (field kinds comparison) pk covered m)
        [(PredicateId i) i]))
    (unless (alternatives! p tm indexes req name n kinds total plan) (return #f))
    (unless (= (field plan mode) SCAN_MODE_COUNT)
      (when (and (field req count) (field req explain)) (return #t))
      (choose! plan req total))
    (let ([k (residuals! p tm indexes req plan terms m covered ids)])
      (when (> k m) (return #f))
      ;; Skip an offset only on a single contiguous, unfiltered scan.
      (when (or (> k 0) (= (field plan mode) SCAN_MODE_PK_POINT)
                (= (field plan mode) SCAN_MODE_IN_LIST) (= (field plan mode) SCAN_MODE_OR_UNION))
        (set-field! plan offset 0))
      (let-view ([rest (sub-slice ids 0 k)]) (perform BaseEmit plan rest k)))
    #t))

(define-fn (sql-base! [p : (Ref SqlPredicates)] [tm : (Ref SqlTable)] [indexes : (Ref SqlIndexes)]
                      [req : (Ref SqlBaseRequest)] [name : (Ref (Slice u8 n))] [n : u64]) -> bool
  #:effects (PlanHoisted SourceOuterType BoundValue PrimaryInteger PrimaryRows TableRows
             ReadIndexSample IndexRows ProbeInfo ProbeImport SqlCollate BaseEmit)
  (let-view ([slots (field p terms)] [(terms m) (boxed-slice-view slots)])
    (cond
      [(> m #x7fffffff) #f]
      [(<= m 64)
       (let ([flags (array-repeat #f 64)] [ordinals (array-repeat (trunc i32 0) 64)])
         (let-view #:mut ([f (array-slice flags)] [all (array-slice ordinals)]
                          [covered (sub-slice f 0 m)] [ids (sub-slice all 0 m)])
           (bind! p tm indexes req name n terms m covered ids)))]
      [else
       (with-arena (a)
         (let ([flags (arena-alloc-slice a m #f)] [ordinals (arena-alloc-slice a m (trunc i32 0))])
           (let-view #:mut ([covered (in-deref flags)] [ids (in-deref ordinals)])
             (bind! p tm indexes req name n terms m covered ids))))])))
