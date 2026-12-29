#lang bedrock

;; 0-Unsafe, Z3-Verified Streaming Aggregate Planners, Skip-Scans, Fast Extrema,
;; Cached Range-Agg Rebind, CTE Cross-Product Aggregates & Direct Single-Table Planner
;; (`sqlite/sql-agg-exec.rkt`).
;;
;; Migrated from `sqlite/engine/aggregate.brk` and `sqlite/engine/direct.brk`.

(require bedrock/std/vec
         bedrock/std/cstring
         bedrock/std/optional-box
         bedrock/std/bytes-sugar
         "../common/bytes.rkt"
         (only-in "../storage/btree.rkt" EmitKvSpan)
         "../storage/mvcc.rkt"
         "../runtime/funcs.rkt"
         "../runtime/aggregate-scan.rkt"
         "../common/sql-text.rkt"
         "../common/sql-cell.rkt"
         "../sql-core/sql-results.rkt"
         "../sql-core/sql-result-columns.rkt"
         "../sql-core/sql-table.rkt"
         "../sql-core/sql-index.rkt"
         "../sql-core/sql-collation.rkt"
         "../sql-core/sql-functions.rkt"
         "../sql-core/sql-scope.rkt"
         "../sql-plan/sql-cte-plan.rkt"
         "../sql-plan/sql-plan-base.rkt"
         "../sql-rows/sql-schema.rkt"
         "../sql-rows/sql-bind.rkt"
         "../sql-core/sql-stats.rkt"
         "../sql-core/sql-range.rkt"
         "../sql-core/sql-key-buffer.rkt"
         (only-in "../sql-rows/sql-write-index.rkt" sql-index-bounds!)
         "../runtime/sql-rows.rkt"
         "../grammar/sql-parser-ast.rkt"
         "../sql-core/sql-tree.rkt"
         "../sql-core/sql-plan-expr.rkt"
         "../sql-core/sql-aggregate.rkt"
         "../sql-core/sql-aggregate-plan.rkt"
         "../sql-core/sql-aggregate-scan.rkt"
         "../sql-core/sql-aggregate-product.rkt"
         "../sql-core/sql-aggregate-expressions.rkt"
         (only-in "../grammar/sql-lexer-safe.rkt"
                  TOK_AND TOK_CONCAT TOK_PLUS TOK_MINUS TOK_STAR TOK_SLASH TOK_PERCENT
                  TOK_EQ TOK_NE TOK_LT TOK_LE TOK_GT TOK_GE)
         (only-in "../sql-core/sql-in.rkt" SqlNumbers sql-numbers-new sql-numbers-add!)
         (only-in "sql-exists.rkt" ex-flip-cmp-op ex-is-cmp-op?))

(provide SqlLoosePlanOut
         SqlDirectPlanOut
         AggSetError AggIndexStats AggBindIndexBounds AggAnalyzeCountIdx
         AggPrepareBound AggImportMembers AggBoundLeaf AggCheckUdfMatch AggIdxScanBlocks
         AggHasUdf AggOuterHasCol AggResolveColFast AggDetectSearch
         AggRunSkip AggRunCountedSkip AggRunRecords AggRunRange AggRunKeys
         AggRunTableReduction AggRunProduct AggRecordConjunct
         AggBaseCount AggBaseFallback AggCteFallback
         sql-agg-plan-loose-skip!
         sql-agg-exec-loose-skip!
         sql-agg-plan-fast-minmax!
         sql-agg-plan-composite-prefix-skip!
         sql-agg-is-pure-count-star?
         sql-agg-remember-range!
         sql-agg-rebind-range!
         sql-agg-plan-filter!
         sql-agg-build-reduction!
         sql-agg-bind-direct!
         sql-agg-scan-index-fast!
         sql-agg-scan-table-fast!
         sql-agg-scan-rows-fast!
         sql-agg-cross-arg-ok?
         sql-agg-exists-cte-expr-ok?
         sql-agg-plan-formats!
         sql-agg-bind-product!
         sql-agg-scan-product!
         sql-direct-scalar-local-key?
         sql-direct-plan-single-table!
         sql-agg-extrema-error!
         sql-agg-loose-eligible?
         sql-agg-streaming-eligible?
         sql-agg-streaming-analyze!
         sql-agg-bind-base-direct!
         sql-agg-exec-base-scan!
         sql-agg-cte-product-eligible?
         sql-agg-cte-product-exec!)

;; ============================================================================
;; Result Structs & Effects
;; ============================================================================

(define-struct SqlLoosePlanOut #:layout c
  [found          : bool]
  [slot           : i32]
  [col-ci         : i32]
  [reverse-output : bool]
  [est-ndv        : u64]
  [est-total      : u64]
  [projection     : SqlLooseProjection])

(define-struct SqlDirectPlanOut #:layout c
  [ok            : bool]
  [need-scope-id : bool]
  [proj-mask     : u64]
  [direct-col    : (Array i32 32)])

(define-const AGG_ERR_ERROR     : i32 1)
(define-const AGG_ERR_INTERRUPT : i32 9)
(define-const AGG_ERR_CORRUPT   : i32 11)
(define-const AGG_MAX_EXPR_DEPTH : i32 1000)

;; Bridge effects (handled in `sqlite/core_bridge.rkt`)
(define-effect (AggSetError [code : i32] [msg : (Ref (Slice u8 n))] [n : u64]) -> Unit #:call)
(define-effect (AggIndexStats [im : (Ref SqlIndex)] [out : (Mut IdxSampleStats)]) -> bool #:call)
;; Returns: 1 on bound, 0 on unusable, <0 on error
(define-effect (AggBindIndexBounds [im : (Ref SqlIndex)] [skip-c0 : bool]
                                   [target-k : i32] [want-max : bool]
                                   [lo : (Mut Bytes)] [hi : (Mut Bytes)]
                                   [out-last : (Mut bool)] [out-empty : (Mut bool)]
                                   [out-complete : (Mut bool)]) -> i32 #:call)
;; Returns: 1 on ok (out-empty or out-iid/lo/hi set), 0 on not usable, -1 on E.err
(define-effect (AggAnalyzeCountIdx [out-empty : (Mut bool)] [out-iid : (Mut u32)]
                                   [out-lo : (Mut Bytes)] [out-hi : (Mut Bytes)]) -> i32 #:call)
(define-effect (AggPrepareBound [ci : i32] [coll : u8] [expr : (Ref SqlExpr)]
                                [out : (Mut SqlResultCell)]) -> i32 #:call)
;; Copy the members of a subquery that was evaluated before the scan. False
;; if it was not, for example because it is correlated.
(define-effect (AggImportMembers [e : (Ref SqlExpr)] [out : (Mut SqlNumbers)]) -> bool #:call)
(define-effect (AggBoundLeaf [expr : (Ref SqlExpr)] [out : (Mut SqlResultCell)]) -> bool #:call)
(define-effect (AggCheckUdfMatch [e : (Ref SqlExpr)] [out-id : (Mut u32)] [out-custom-len : (Mut bool)]) -> Unit #:call)
(define-effect (AggIdxScanBlocks [iid : u32] [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                                 [agg : (Mut ScanAggregate)] [accs : (Mut SqlAggregates)]
                                 [direct : (Ref (Slice i32 nd))] [nd : u64]) -> i64 #:call)
(define-effect (AggHasUdf [name : (Ref (Slice u8 n))] [n : u64] [argc : i32] [is-agg : bool]) -> bool #:call)
(define-effect (AggOuterHasCol [has-tbl : bool] [tbl : (Ref (Slice u8 tl))] [tl : u64]
                               [col : (Ref (Slice u8 cl))] [cl : u64]) -> bool #:call)
;; Resolves `e` in `CrossAggCtx.scope`; returns >0 and sets out-depth / out-col on success.
(define-effect (AggResolveColFast [e : (Ref SqlExpr)] [out-depth : (Mut i32)] [out-col : (Mut i32)]) -> i32 #:call)
(define-effect (AggDetectSearch [e : (Ref SqlExpr)]) -> bool #:call)
(define-effect (AggRunSkip [s : (Mut SqlSkip)]) -> i32 #:call)
(define-effect (AggRunCountedSkip [s : (Mut SqlSkip)] [accs : (Mut SqlAggregates)]) -> i32 #:call)
(define-effect (AggRunRecords [tid : u32] [lo : i64] [hi : i64] [accs : (Mut SqlAggregates)]
                              [filter : (Ref SqlAggFilter)]) -> i32 #:call)
(define-effect (AggRunRange [iid : u32] [tid : u32] [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                            [accs : (Mut SqlAggregates)]) -> i32 #:call)
(define-effect (AggRunKeys [iid : u32] [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                           [accs : (Mut SqlAggregates)]) -> i32 #:call)
(define-effect (AggRunTableReduction [tid : u32] [lo : i64] [hi : i64]
                                     [agg : (Mut ScanAggregate)]) -> i64 #:call)
(define-effect (AggRunProduct [p : (Mut SqlProduct)] [accs : (Mut SqlAggregates)]) -> i32 #:call)
(define-effect (AggRecordConjunct [e : (Ref SqlExpr)]) -> bool #:call)
(define-effect (AggBaseCount [path : (Ref SqlBasePlan)]) -> i64 #:call)
;; Fallback for base-scan aggregate modes requiring arbitrary expression evaluation.
;; mode: 0 = read-base-scan, 1 = idx rows scan, 2 = table range scan.
;; Returns SQLITE_OK (0) or error code.
(define-effect (AggBaseFallback [mode : i32] [accs : (Mut SqlAggregates)]
                                [filter : (Ref SqlAggFilter)]
                                [direct : (Ref (Slice i32 na))] [na : u64]) -> i32 #:call)
(define-effect (AggCteFallback [accs : (Mut SqlAggregates)] [fmt-col : i32]) -> i32 #:call)

;; ============================================================================
;; Local Helpers (0 unsafe)
;; ============================================================================

(define-fn (ae-cstr-len [b : (Ref Bytes)]) -> u64
  (let-view ([(s n) (bytes-slice b)])
    (loop ([i : u64 0]) #:invariant (<= i n)
      (if (and (< i n) (!= (slice-ref s i) 0)) (recur (+! i 1)) i))))

(define-fn (ae-bytes-eq-exact? [a : (Ref Bytes)] [b : (Ref Bytes)]) -> bool
  (let ([la (ae-cstr-len a)] [lb (ae-cstr-len b)])
    (when (!= la lb) (return #f))
    (let-view ([(sa na) (bytes-slice a)] [(sb nb) (bytes-slice b)])
      (let ([k (min la (min na nb))])
        (loop ([i : u64 0]) #:invariant (<= i k)
          (if (>= i k)
              #t
              (if (= (slice-ref sa i) (slice-ref sb i))
                  (recur (+! i 1))
                  #f)))))))

(define-fn (ae-bytes-eq-cstr-ci? [b : (Ref Bytes)] [cs : (Ref CString)]) -> bool
  (when (cstring-null? cs) (return #f))
  (let ([lb (ae-cstr-len b)])
    (let-view ([(bs bn) (bytes-slice b)] [(xs xn) (cstring-view cs)])
      (and (= lb xn) (<= lb bn)
           (let-view ([sub (sub-slice bs 0 lb)])
             (= (slice-cmp-nocase sub xs lb) 0))))))

(define-fn (ae-cstr-eq-lit-ci? [cs : (Ref CString)] [lit : (Ref Bytes)]) -> bool
  (when (cstring-null? cs) (return #f))
  (let-view ([(xs xn) (cstring-view cs)] [(ls ln) (bytes-slice lit)])
    (and (= xn ln) (= (slice-cmp-nocase xs ls xn) 0))))

(define-fn (ae-err-b! [code : i32] [msg : (Ref Bytes)]) -> Unit
  #:effects (AggSetError)
  (let-view ([(s n) (bytes-slice msg)])
    (perform AggSetError code s n)))

(define-fn (ae-scan-error! [rc : i32]) -> Unit
  #:effects (AggSetError)
  (ae-err-b! rc
    (cond
      [(= rc AGG_ERR_CORRUPT)   (bytes-lit "corrupt record")]
      [(= rc AGG_ERR_INTERRUPT) (bytes-lit "interrupted")]
      [else                     (bytes-lit "aggregate scan error")])))

(define-fn (ae-skip-error! [rc : i32] [composite : bool]) -> Unit
  #:effects (AggSetError)
  (cond
    [(= rc -2)  (ae-err-b! AGG_ERR_CORRUPT (bytes-lit "corrupt index key"))]
    [(= rc -3)  (ae-err-b! AGG_ERR_CORRUPT (bytes-lit "non-monotonic skip key"))]
    [(= rc -4)  (ae-err-b! AGG_ERR_ERROR   (bytes-lit "index range count error"))]
    [(= rc -5)  (ae-err-b! AGG_ERR_ERROR   (bytes-lit "table lookup error"))]
    [(= rc -11) (ae-err-b! AGG_ERR_CORRUPT (bytes-lit "table lookup error"))]
    [else (ae-err-b! AGG_ERR_ERROR
            (if composite (bytes-lit "composite skip-scan error")
                          (bytes-lit "index skip-scan error")))]))

;; The builtin aggregate that a fast path may compute, or 0. No fast path
;; applies a FILTER.
(define-fn (ae-expr-agg-id [e : (Ref SqlExpr)]) -> u32 #:inline always
  (if (and (= (field e kind) EXPR_FUNC) (not (sql-filtered? e)) (not (cstring-null? (field e col))))
      (field (field e facts) aggregate-id)
      0))

(define-fn (ae-expr-inner-col [e : (Ref SqlExpr)] [tm : (Ref SqlTable)] [lbl : (Ref CString)]) -> i32
  (when (or (!= (field e kind) EXPR_COL) (cstring-null? (field e col))) (return -1))
  (when (and (not (cstring-null? (field e tbl))) (not (sql-name=? (field e tbl) lbl)))
    (return -1))
  (let-view ([(s n) (cstring-view (field e col))])
    (let ([ci (sql-table-column tm s n)])
      (if (and (>= ci 0) (< ci 64)) ci -1))))

(define-fn (ae-from-label [fi : (Ref SqlFrom)] [tm : (Ref SqlTable)]) -> Bytes
  (if (not (cstring-null? (field fi alias)))
      (let-view ([(s n) (cstring-view (field fi alias))]) (bytes-from-slice s n))
      (with-view ([nm tm -> name])
        (let ([nl (ae-cstr-len nm)])
          (let-view ([(s n) (bytes-slice nm)])
            (let ([tk (min nl n)])
              (let-view ([sub (sub-slice s 0 tk)]) (bytes-from-slice sub tk))))))))

(define-fn (ae-table-col-aff [tm : (Ref SqlTable)] [ci : i32]) -> u8
  (when (< ci 0) (return AFF_NONE))
  (with-view ([cols tm -> cols])
    (let-view ([(cs cn) (vec-slice cols)])
      (let ([u (zext u64 ci)])
        (if (< u cn)
            (let-view ([cm (slice-at cs u)]) (field cm affinity))
            AFF_NONE)))))

(define-fn (ae-table-col-rich? [tm : (Ref SqlTable)] [ci : i32]) -> bool
  (when (< ci 0) (return #f))
  (with-view ([cols tm -> cols])
    (let-view ([(cs cn) (vec-slice cols)])
      (let ([u (zext u64 ci)])
        (if (< u cn)
            (let-view ([cm (slice-at cs u)]) (!= (field cm rich-type) RICH_NONE))
            #f)))))

(define-fn (ae-table-col-has-default? [tm : (Ref SqlTable)] [ci : i32]) -> bool
  (when (< ci 0) (return #f))
  (with-view ([cols tm -> cols])
    (let-view ([(cs cn) (vec-slice cols)])
      (let ([u (zext u64 ci)])
        (if (< u cn)
            (let-view ([cm (slice-at cs u)]) (field cm has-default))
            #f)))))

(define-fn (ae-table-col-rich-type [tm : (Ref SqlTable)] [ci : i32]) -> u8
  (when (< ci 0) (return RICH_NONE))
  (with-view ([cols tm -> cols])
    (let-view ([(cs cn) (vec-slice cols)])
      (let ([u (zext u64 ci)])
        (if (< u cn)
            (let-view ([cm (slice-at cs u)]) (field cm rich-type))
            RICH_NONE)))))

(define-fn (ae-skip-candidate [tm : (Ref SqlTable)] [im : (Ref SqlIndex)] [slot : i32]
                              [ndv : u64] [total : u64] [empty : bool]) -> SqlSkipIndex
  (let ([ci (array-ref (field im col-idxs) 0)])
    (SqlSkipIndex slot (trunc u32 (field im engine-idx-id)) ci (field im ncols) ndv total
                  (ae-table-col-aff tm ci) (array-ref (field im desc) 0)
                  (sql-schema-lossless? tm im 0) empty)))

(define-fn (ae-skip-init [tm : (Ref SqlTable)] [tid : u32] [im : (Ref SqlIndex)] [ci : i32]
                         [need-count : bool] [need-value : bool]) -> SqlSkip
  (let* ([ncols (field (field tm layout) ncols)]
         [ipk   (field (field tm layout) int-pk-col)]
         [col   (SqlColumn tid ncols ipk ci)]
         [spec  (SqlSkipSpec col (trunc u32 (field im engine-idx-id))
                             (array-ref (field im desc) 0) (sql-schema-lossless? tm im 0)
                             (ae-table-col-aff tm ci) need-count need-value)])
    (var [s : SqlSkip (sql-skip-new spec)])
    (when (and need-value (>= ci 0))
      (with-view ([cols tm -> cols])
        (let-view ([(cs cn) (vec-slice cols)])
          (let ([u (zext u64 ci)])
            (when (< u cn)
              (let-view ([cm (slice-at cs u)])
                (when (field cm has-default)
                  (with-view ([dv cm -> default-val])
                    (let-view ([(ds dn) (sql-cell-bytes dv)])
                      (sql-skip-default! s (field dv tag) (field dv subtype)
                                         (field dv i) (field dv f) ds dn))))))))))
    s))

(define-fn (ae-item-name [it : (Ref SqlItem)]) -> Bytes
  (let-view ([(es en) (optional-box-view (field it expr))])
    (when (> en 0)
      (let ([name (let-view ([e (slice-at es 0)]) (sql-expression-name e (field it alias)))])
        (let-view ([(s n) (cstring-view name)])
          (return (bytes-from-slice s n))))))
  (bytes-lit "column"))

;; ============================================================================
;; 1. Loose Index Skip-Scan Planner & Executor
;; ============================================================================

(define-fn (ae-resolve-loose-col [tm : (Ref SqlTable)] [lbl : (Ref CString)]
                                 [e : (Ref SqlExpr)]) -> i32
  (when (or (!= (field e kind) EXPR_COL) (cstring-null? (field e col))) (return -1))
  (when (and (not (cstring-null? (field e tbl))) (not (sql-name=? (field e tbl) lbl)))
    (return -1))
  (let-view ([(s n) (cstring-view (field e col))])
    (sql-table-column tm s n)))

(define-fn (sql-agg-plan-loose-skip! [c : (Ref SqlCore)]
                                     [ob : (Ref (Slice SqlTerm nob))] [nob : u64]
                                     [tm : (Ref SqlTable)] [lbl : (Ref CString)]
                                     [indexes : (Ref SqlIndexes)] [colls : (Ref SqlCollations)]
                                     [out : (Mut SqlLoosePlanOut)]) -> bool
  #:effects (AggIndexStats)
  (set-field! out found #f)
  (set-field! out slot -1)
  (set-field! out col-ci -1)
  (set-field! out reverse-output #f)
  (set-field! out est-ndv 0)
  (set-field! out est-total 0)
  (when (or (field c is-values)
            (not (box-empty? (field c where-expr)))
            (not (box-empty? (field c having-expr)))
            (> nob 1))
    (return #f))
  (let-view ([(fs fn) (boxed-slice-view (field c from))]
             [(its nit) (boxed-slice-view (field c items))]
             [(gbs ngb) (boxed-slice-view (field c group-by))])
    (when (or (!= fn 1) (= nit 0) (> nit 16)) (return #f))
    (let ([is-dist (and (field c distinct) (= ngb 0) (= nit 1))]
          [is-grp  (and (not (field c distinct)) (= ngb 1))]
          [ncols   (field (field tm layout) ncols)]
          [ipk     (field (field tm layout) int-pk-col)])
      (when (or (and (not is-dist) (not is-grp)) (<= ncols 0) (> ncols 64))
        (return #f))
      (let-view ([fi (slice-at fs 0)])
        (when (or (not (box-empty? (field fi subq)))
                  (cstring-null? (field fi table-name))
                  (field fi is-tvf)
                  (!= (field fi as-of-kind) 0)
                  (field fi not-indexed))
          (return #f))
        (var [col-ci : i32 -1])
        (var [proj : SqlLooseProjection (SqlLooseProjection 0 0 0)])
        (if is-dist
            (let-view ([it0 (slice-at its 0)])
              (when (field it0 is-star) (return #f))
              (let-view ([(es en) (optional-box-view (field it0 expr))])
                (when (= en 0) (return #f))
                (let-view ([e0 (slice-at es 0)])
                  (let ([ci (ae-resolve-loose-col tm lbl e0)])
                    (when (or (< ci 0) (= ci ipk)) (return #f))
                    (unless (sql-loose-item! proj #t 0 #f #f) (return #f))
                    (set! col-ci ci)))))
            ;; GROUP BY 1-column
            (begin
              (when (= ngb 0) (return #f))
              (let-view ([gb0 (slice-at gbs 0)])
              (let-view ([(gs gn) (optional-box-view gb0)])
                (when (= gn 0) (return #f))
                (let-view ([ge0 (slice-at gs 0)])
                  ;; Determine which item (or ge0 itself) supplies the GROUP BY column
                  (var [use-item : i32 -1])
                  (if (and (= (field ge0 kind) EXPR_LIT) (= (field (field ge0 lit) tag) SQLITE_INTEGER))
                      (let ([ord (field (field ge0 lit) i)])
                        (when (or (< ord 1) (> ord (sext i64 (trunc i32 nit)))) (return #f))
                        (let ([iu (zext u64 (- ord 1))])
                          (when (>= iu nit) (return #f))
                          (let-view ([it (slice-at its iu)])
                            (when (or (field it is-star) (box-empty? (field it expr))) (return #f))
                            (set! use-item (trunc i32 iu)))))
                      (begin
                        (when (or (!= (field ge0 kind) EXPR_COL) (cstring-null? (field ge0 col)))
                          (return #f))
                        (when (cstring-null? (field ge0 tbl))
                          ;; Check output alias shadow
                          (for-index ([p nit])
                            (when (< use-item 0)
                              (let-view ([it (slice-at its p)])
                                (when (sql-name=? (field it alias) (field ge0 col))
                                  (when (or (field it is-star) (box-empty? (field it expr))) (return #f))
                                  (let-view ([(ies ien) (optional-box-view (field it expr))])
                                    (when (= ien 0) (return #f))
                                    (let-view ([ie (slice-at ies 0)])
                                      (when (!= (field ie kind) EXPR_COL) (return #f))))
                                  (set! use-item (trunc i32 p)))))))))
                  (let ([ci (if (>= use-item 0)
                                (let ([iu (zext u64 use-item)])
                                  (if (< iu nit)
                                      (let-view ([it (slice-at its iu)])
                                        (let-view ([(ies ien) (optional-box-view (field it expr))])
                                          (if (> ien 0)
                                              (let-view ([ie (slice-at ies 0)]) (ae-resolve-loose-col tm lbl ie))
                                              -1)))
                                      -1))
                                (ae-resolve-loose-col tm lbl ge0))])
                    (when (or (< ci 0) (= ci ipk)) (return #f))
                    (set! col-ci ci)
                    (for-index ([i nit])
                      (let-view ([it (slice-at its i)])
                        (when (field it is-star) (return #f))
                        (let-view ([(ies ien) (optional-box-view (field it expr))])
                          (when (= ien 0) (return #f))
                          (let-view ([e (slice-at ies 0)])
                            (let ([is-col (= (ae-resolve-loose-col tm lbl e) ci)])
                              (unless (sql-loose-item! proj is-col (ae-expr-agg-id e)
                                                       (field e distinct) (= (field e kind) EXPR_LIT))
                                (return #f)))))))))))))
        (let ([ci col-ci])
          (when (!= (sql-column-collation colls tm ci) COLL_BINARY) (return #f))
          (var [want-desc : bool #f])
          (when (= nob 1)
            (let-view ([o0 (slice-at ob 0)])
              (when (or (box-empty? (field o0 expr)) (!= (field o0 nulls-order) 0)) (return #f))
              (let-view ([(oes oen) (optional-box-view (field o0 expr))])
                (when (= oen 0) (return #f))
                (let-view ([oe0 (slice-at oes 0)])
                  (if (and (= (field oe0 kind) EXPR_LIT) (= (field (field oe0 lit) tag) SQLITE_INTEGER))
                      (unless (sql-loose-column? proj (field (field oe0 lit) i)) (return #f))
                      (begin
                        ;; Handle optional single COLLATE wrapper
                        (when (and (= (field oe0 kind) EXPR_COLLATE)
                                   (!= (field oe0 collation) COLL_BINARY))
                          (return #f))
                        (let-view ([oe (uncollated oe0 #t)])
                          (when (or (!= (field oe kind) EXPR_COL) (cstring-null? (field oe col)))
                            (return #f))
                          (if (cstring-null? (field oe tbl))
                              (begin
                                (var [alias-hit : bool #f])
                                (for-index ([p nit])
                                  (when (not alias-hit)
                                    (let-view ([it (slice-at its p)])
                                      (let ([hit (if (not (cstring-null? (field it alias)))
                                                     (sql-name=? (field it alias) (field oe col))
                                                     (let-view ([(ies ien) (optional-box-view (field it expr))])
                                                       (and (> ien 0)
                                                            (let-view ([ie (slice-at ies 0)])
                                                              (and (= (field ie kind) EXPR_COL)
                                                                   (sql-name=? (field ie col) (field oe col)))))))])
                                        (when hit
                                          (unless (sql-loose-column? proj (+ (sext i64 (trunc i32 p)) 1))
                                            (return #f))
                                          (set! alias-hit #t))))))
                                (when (and (not alias-hit) (!= (ae-resolve-loose-col tm lbl oe) ci))
                                  (return #f)))
                              (when (!= (ae-resolve-loose-col tm lbl oe) ci)
                                (return #f))))))
                  (set! want-desc (field o0 desc))))))
          ;; Pick best B-tree index leading with `ci` (BINARY)
          (var [best : SqlSkipIndex (SqlSkipIndex -1 0 0 0 0 0 0 #f #f #f)])
          (let ([has-ib (not (cstring-null? (field fi indexed-by)))])
            (with-view ([ies indexes -> entries])
              (let-view ([(ixs nix) (vec-slice ies)])
                (for-index ([ii nix])
                  (let-view ([sh (slice-at ixs ii)] [im (shared-deref sh)])
                    (when (and (= (field im index-kind) IDX_KIND_BTREE) (not (field im is-partial))
                               (>= (field im engine-idx-id) 0)
                               (>= (field im ncols) 1)
                               (= (array-ref (field im col-idxs) 0) ci)
                               (= (array-ref (field im colls) 0) COLL_BINARY))
                      (let ([tbl-ok (with-view ([itl im -> tbl-lower] [tml tm -> lower-name])
                                      (ae-bytes-eq-exact? itl tml))]
                            [ib-ok  (or (not has-ib)
                                        (with-view ([inm im -> name])
                                          (ae-bytes-eq-cstr-ci? inm (field fi indexed-by))))])
                        (when (and tbl-ok ib-ok)
                          (var [st : IdxSampleStats (IdxSampleStats #f 0 0 100 0)])
                          (when (perform AggIndexStats im st)
                            (let ([cand (ae-skip-candidate tm im (trunc i32 ii)
                                          (field st est-ndv) (field st total-rows) #f)])
                              (sql-loose-index! best cand (= nob 1) want-desc)))))))))))
          (when (< (field best slot) 0) (return #f))
          (set-field! out found #t)
          (set-field! out slot (field best slot))
          (set-field! out col-ci ci)
          (set-field! out reverse-output (and (= nob 1) (!= want-desc (field best desc))))
          (set-field! out est-ndv (field best ndv))
          (set-field! out est-total (field best total))
          (set-field! out projection proj)
          #t)))))

;; Execute loose index skip-scan directly on `eng` (or `tx`), populating `out-cols` and `out-rows`.
;; Returns: 0 on OK, non-zero on error (error already reported via `AggSetError`).
(define-fn (sql-agg-exec-loose-skip! [c : (Ref SqlCore)] [tm : (Ref SqlTable)] [tid : u32]
                                     [im : (Ref SqlIndex)] [colls : (Ref SqlCollations)]
                                     [plan : (Ref SqlLoosePlanOut)]
                                     [out-cols : (Mut SqlResultColumns)]
                                     [out-rows : (Mut SqlResultRows)]) -> i32
  #:effects (AggSetError AggRunSkip)
  (let* ([proj  (field plan projection)]
         [ci    (field plan col-ci)]
         [ncols (zext u64 (field proj width))])
    (var [s : SqlSkip
           (ae-skip-init tm tid im ci (!= (field proj counts) 0) (!= (field proj columns) 0))])
    (sql-columns-init! out-cols ncols)
    (let ([col-aff  (ae-table-col-aff tm ci)]
          [col-coll (sql-column-collation colls tm ci)]
          [emp      (bytes-empty)])
      (let-view ([(its nit) (boxed-slice-view (field c items))])
        (with-view #:mut ([cvals out-cols -> values])
          (let-view #:mut ([(cs cn) (boxed-slice-mut-view cvals)])
            (for-index ([i ncols])
              (when (< i nit)
                (let-view ([it (slice-at its i)])
                  (let ([nm (ae-item-name it)]
                        [is-col (sql-loose-column? proj (+ (sext i64 (trunc i32 i)) 1))])
                    (let-view ([(ns nn) (bytes-slice nm)] [(es en) (bytes-slice emp)])
                      (ignore (sql-column-set! cs cn i es en #f ns nn #t
                                (if is-col col-aff AFF_NONE)
                                (if is-col col-coll COLL_BINARY) #f #f))))
                  (let-view ([(ies ien) (optional-box-view (field it expr))])
                    (when (> ien 0)
                      (let-view ([e (slice-at ies 0)])
                        (when (= (field e kind) EXPR_LIT)
                          (with-view ([v e -> lit])
                            (let-view ([(ds dn) (sql-cell-bytes v)])
                              (ignore (sql-skip-literal! s i (field v tag) (field v subtype)
                                                         (field v i) (field v f) ds dn)))))))))))))))
    (let ([rc (perform AggRunSkip s)])
      (when (!= rc 0)
        (ae-skip-error! rc #f)
        (return rc))
      (ignore (sql-skip-rows! s proj (field plan reverse-output) out-rows))
      0)))

;; ============================================================================
;; 2. Fast MIN/MAX + COUNT Extrema & Composite Prefix Skip-Agg Planners
;; ============================================================================

(define-fn (ae-plan-one-minmax [tm : (Ref SqlTable)] [im : (Ref SqlIndex)]
                               [n-preds : i32] [target-ci : i32] [target-coll : u8]
                               [want-max : bool] [slot : i32]
                               [items : (Mut SqlExtrema)] [a : u64]) -> i32
  #:effects (AggBindIndexBounds)
  (let ([nc (field im ncols)])
    (when (or (< (field im engine-idx-id) 0) (<= nc 0) (> nc 16) (> n-preds 64)) (return 0))
    (var [target-k : i32 -1])
    (let ([ncu (zext u64 nc)])
      (for-index ([k ncu])
        (when (and (< target-k 0) (= (array-ref (field im col-idxs) k) target-ci))
          (set! target-k (trunc i32 k))))
      (let ([tk target-k])
        (when (or (< tk 0) (>= tk 16)) (return 0))
        (when (!= (array-ref (field im colls) (zext u64 tk)) target-coll) (return 0))
        (var [lo : Bytes (bytes-empty)])
        (var [hi : Bytes (bytes-empty)])
        (var [is-last : bool #f])
        (var [is-empty : bool #f])
        (var [is-complete : bool #f])
        (let ([rc (perform AggBindIndexBounds im #f tk want-max lo hi is-last is-empty is-complete)])
          (when (<= rc 0) (return rc))
          (let ([info (SqlExtremeInfo (trunc u32 (field im engine-idx-id)) slot target-ci tk
                                      (ae-table-col-aff tm target-ci)
                                      (sql-schema-lossless? tm im tk) is-last is-empty)])
            (with-view ([desc im -> desc array-slice])
              (let-view ([dsub (sub-slice desc 0 ncu)])
                (sql-extrema-index! items a info dsub ncu lo hi)))))))))

;; Plans fast MIN/MAX/COUNT probes for `agg-nodes[0..n-aggs)`. Returns 1 if all covered, 0 else.
(define-fn (sql-agg-plan-fast-minmax! [tm : (Ref SqlTable)] [fi : (Ref SqlFrom)]
                                      [lbl : (Ref CString)] [indexes : (Ref SqlIndexes)]
                                      [colls : (Ref SqlCollations)]
                                      [agg-nodes : (Ref (Slice (OptionalBox SqlExpr) na))] [na : u64]
                                      [n-conj : i32] [pkr : (Ref PkRange)]
                                      [items : (Mut SqlExtrema)]) -> i32
  #:effects (AggBindIndexBounds AggAnalyzeCountIdx)
  (when (or (= na 0) (> na 32)) (return 0))
  (let ([ipk (field (field tm layout) int-pk-col)]
        [has-ib (not (cstring-null? (field fi indexed-by)))]
        [pk-lo (if (field pkr is-point) (field pkr point-key) (field pkr lo))]
        [pk-hi (if (field pkr is-point) (field pkr point-key) (field pkr hi))])
    (for-index ([a na])
      (let-view ([slot-e (slice-at agg-nodes a)])
        (let-view ([(as an) (optional-box-view slot-e)])
          (when (= an 0) (return 0))
          (let-view ([agg (slice-at as 0)])
            (let ([aid (ae-expr-agg-id agg)])
              (if (= aid (AGG_COUNT_STAR))
                  (if (or (= n-conj 0) (field pkr all-covered))
                      (sql-extrema-table! items #t (field pkr empty-range) #f pk-lo pk-hi)
                      (begin
                        (when (or (field pkr is-point) (field fi not-indexed)) (return 0))
                        (var [c-emp : bool #f])
                        (var [c-iid : u32 0])
                        (var [c-lo : Bytes (bytes-empty)])
                        (var [c-hi : Bytes (bytes-empty)])
                        (let ([crc (perform AggAnalyzeCountIdx c-emp c-iid c-lo c-hi)])
                          (when (<= crc 0) (return 0))
                          (if c-emp
                              (sql-extrema-table! items #t #t #f 0 0)
                              (let-view ([(ls ln) (bytes-slice c-lo)] [(hs hn) (bytes-slice c-hi)])
                                (sql-extrema-count! items c-iid ls ln hs hn))))))
                  ;; MIN(col) or MAX(col)
                  (let-view ([(args argc) (boxed-slice-view (field agg args))])
                    (when (!= argc 1) (return 0))
                    (let-view ([arg0 (slice-at args 0)])
                      (let-view ([(c0s c0n) (optional-box-view arg0)])
                        (when (= c0n 0) (return 0))
                        (let-view ([ce (slice-at c0s 0)])
                          (when (or (!= (field ce kind) EXPR_COL) (cstring-null? (field ce col)))
                            (return 0))
                          (when (and (not (cstring-null? (field ce tbl)))
                                     (not (sql-name=? (field ce tbl) lbl)))
                            (return 0))
                          (var [is-pk : bool #f])
                          (var [ci : i32 -1])
                          (var [coll : u8 COLL_BINARY])
                          (let ([cidx (let-view ([(cs cn) (cstring-view (field ce col))])
                                        (sql-table-column tm cs cn))])
                            (if (>= cidx 0)
                                (begin
                                  (set! ci cidx)
                                  (set! is-pk (and (>= ipk 0) (= cidx ipk)))
                                  (set! coll (sql-column-collation colls tm cidx)))
                                (if (and (= (field (field tm layout) without-rowid) 0)
                                         (sql-rowid-name? ce))
                                    (begin (set! is-pk #t) (set! ci ipk) (set! coll COLL_BINARY))
                                    (return 0))))
                          (let ([want-max (= aid (AGG_MAX))] [c-ci ci] [c-coll coll])
                            (if (and is-pk (not has-ib) (= c-coll COLL_BINARY)
                                     (or (= n-conj 0) (field pkr all-covered)))
                                (sql-extrema-table! items #f (field pkr empty-range) want-max pk-lo pk-hi)
                                (begin
                                  (when (or (field fi not-indexed) (< c-ci 0)) (return 0))
                                  (var [found-idx : bool #f])
                                  (var [done-idx : bool #f])
                                  (with-view ([ies indexes -> entries])
                                    (let-view ([(ixs nix) (vec-slice ies)])
                                      (for-index ([ii nix])
                                        (when (not done-idx)
                                          (let-view ([sh (slice-at ixs ii)] [im (shared-deref sh)])
                                            (when (and (= (field im index-kind) IDX_KIND_BTREE) (not (field im is-partial))
                                                       (>= (field im engine-idx-id) 0)
                                                       (> (field im ncols) 0))
                                              (let ([tbl-ok (with-view ([itl im -> tbl-lower] [tml tm -> lower-name])
                                                              (ae-bytes-eq-exact? itl tml))]
                                                    [ib-ok  (or (not has-ib)
                                                                (with-view ([inm im -> name])
                                                                  (ae-bytes-eq-cstr-ci? inm (field fi indexed-by))))])
                                                (when (and tbl-ok ib-ok)
                                                  (let ([r (ae-plan-one-minmax tm im n-conj c-ci c-coll want-max
                                                             (trunc i32 ii) items a)])
                                                    (when (< r 0) (return 0))
                                                    (when (> r 0) (set! found-idx #t))
                                                    (when (= r 2) (set! done-idx #t)))))))))))
                                  (when (not found-idx) (return 0))
                                  (with-view ([tcols tm -> cols])
                                    (let-view ([(tcs tcn) (vec-slice tcols)])
                                      (let ([u (zext u64 c-ci)])
                                        (when (< u tcn)
                                          (let-view ([cm (slice-at tcs u)])
                                            (when (field cm has-default)
                                              (with-view ([dv cm -> default-val])
                                                (let-view ([(ds dn) (sql-cell-bytes dv)])
                                                  (sql-extrema-default! items a (field dv tag) (field dv subtype)
                                                                        (field dv i) (field dv f) ds dn))))))))))))))))))))))
    1))

;; Plan a composite prefix skip-scan for an aggregate over a table.
;; Returns `(OptionalBox SqlSkip)` (empty if none); sets `out-best`.
(define-fn (sql-agg-plan-composite-prefix-skip! [tm : (Ref SqlTable)] [tid : u32]
                                                [fi : (Ref SqlFrom)]
                                                [indexes : (Ref SqlIndexes)] [colls : (Ref SqlCollations)]
                                                [specs : (Ref (Slice SqlAggSpec na))]
                                                [direct : (Ref (Slice i32 na))] [na : u64]
                                                [n-conj : i32] [best-est-rows : i64]
                                                [out-best : (Mut SqlSkipIndex)]) -> (OptionalBox SqlSkip)
  #:effects (AggIndexStats AggBindIndexBounds)
  (when (or (field fi not-indexed) (<= n-conj 0) (> n-conj 64) (= na 0))
    (return (box-empty #:types (SqlSkip))))
  (let ([need-c0 (sql-prefix-column specs direct na)]
        [has-ib  (not (cstring-null? (field fi indexed-by)))])
    (when (< need-c0 -1) (return (box-empty #:types (SqlSkip))))
    (var [s-opt : (OptionalBox SqlSkip) (box-empty #:types (SqlSkip))])
    (with-view ([ies indexes -> entries])
      (let-view ([(ixs nix) (vec-slice ies)])
        (for-index ([ii nix])
          (let-view ([sh (slice-at ixs ii)] [im (shared-deref sh)])
            (when (and (= (field im index-kind) IDX_KIND_BTREE) (not (field im is-partial))
                       (>= (field im engine-idx-id) 0)
                       (>= (field im ncols) 2))
              (let ([tbl-ok (with-view ([itl im -> tbl-lower] [tml tm -> lower-name])
                              (ae-bytes-eq-exact? itl tml))]
                    [ib-ok  (or (not has-ib)
                                (with-view ([inm im -> name])
                                  (ae-bytes-eq-cstr-ci? inm (field fi indexed-by))))]
                    [c0 (array-ref (field im col-idxs) 0)]
                    [c1 (array-ref (field im col-idxs) 1)])
                (when (and tbl-ok ib-ok (>= c0 0) (>= c1 0) (!= c0 c1)
                           (or (< need-c0 0)
                               (and (= c0 need-c0)
                                    (= (sql-column-collation colls tm c0) (array-ref (field im colls) 0)))))
                  (var [st : IdxSampleStats (IdxSampleStats #f 0 0 100 0)])
                  (when (and (perform AggIndexStats im st)
                             (sql-stats-skip? st #t best-est-rows))
                    (var [c1-lo : Bytes (bytes-empty)])
                    (var [c1-hi : Bytes (bytes-empty)])
                    (var [is-last : bool #f])
                    (var [is-empty : bool #f])
                    (var [is-complete : bool #f])
                    (let ([rc (perform AggBindIndexBounds im #t -1 #f c1-lo c1-hi is-last is-empty is-complete)])
                      (when (< rc 0) (return (box-empty #:types (SqlSkip))))
                      (when (> rc 0)
                        (when (box-empty? s-opt)
                          (set! s-opt (box-present (ae-skip-init tm tid im c0 #t (>= need-c0 0)))))
                        (let ([cand (ae-skip-candidate tm im (trunc i32 ii)
                                      (field st est-ndv) (field st total-rows) is-empty)])
                          (let-view #:mut ([(ss sn) (optional-box-mut-view s-opt)])
                            (when (> sn 0)
                              (let-view #:mut ([s (slice-at ss 0)])
                                (sql-skip-index! s cand c1-lo c1-hi)))))))))))))))
    (let-view ([(ss sn) (optional-box-view s-opt)])
      (when (> sn 0)
        (let-view ([s (slice-at ss 0)])
          (mut-set! out-best (field s best)))))
    s-opt))

;; ============================================================================
;; 3. Pure COUNT(*) Select Detector
;; ============================================================================

(define-fn (sql-agg-is-pure-count-star? [c : (Ref SqlCore)] [tm : (Ref SqlTable)]
                                        [lbl : (Ref CString)]) -> i32
  (when (or (field c distinct)
            (not (box-empty? (field c having-expr))))
    (return 0))
  (let-view ([(fs fn) (boxed-slice-view (field c from))]
             [(gbs ngb) (boxed-slice-view (field c group-by))]
             [(its nit) (boxed-slice-view (field c items))])
    (when (or (!= fn 1) (!= ngb 0) (= nit 0) (> nit 32)) (return 0))
    (let-view ([(ws wn) (optional-box-view (field c where-expr))])
      (when (> wn 0)
        (let-view ([we (slice-at ws 0)])
          (when (field (field we facts) subquery) (return 0)))))
    (var [specs : (Array SqlAggSpec 32) (array-repeat (SqlAggSpec 0 COLL_BINARY #f) 32)])
    (var [n-aggs : u64 0])
    (for-index ([i nit])
      (let-view ([it (slice-at its i)])
        (when (field it is-star) (return 0))
        (let-view ([(es en) (optional-box-view (field it expr))])
          (when (= en 0) (return 0))
          (let-view ([e (slice-at es 0)])
            (when (or (field (field e facts) subquery)
                      (sql-bare-aggregate-column? e tm lbl))
              (return 0))
            (let ([ok (handle (sql-collect-fixed! e)
                        [(RecordAggregate node)
                         (let ([slot n-aggs])
                           (if (< slot 32)
                               (begin
                                 (array-set! specs slot
                                   (SqlAggSpec (ae-expr-agg-id node) COLL_BINARY (field node distinct)))
                                 (set! n-aggs (+! slot 1))
                                 #t)
                               #f))])])
              (when (not ok) (return 0)))))))
    (let ([na (min n-aggs 32)])
      (when (= na 0) (return 0))
      (let ([cls (let-view ([sp (array-slice specs)])
                   (let-view ([sub (sub-slice sp 0 na)])
                     (sql-aggs-class sub na)))])
        (if (= cls 1) (trunc i32 na) 0)))))

;; ============================================================================
;; 4. Cached BETWEEN Range-Agg Remember & Rebind
;; ============================================================================

(define-fn (ae-simple-bound-slot? [slot : (Ref (OptionalBox SqlExpr))]) -> bool
  (let-view ([(es en) (optional-box-view slot)])
    (when (= en 0) (return #f))
    (let-view ([v (slice-at es 0)])
      (let ([k (field v kind)])
        (when (or (= k EXPR_PARAM) (= k EXPR_LIT)) (return #t))
        (and (= k EXPR_BIN) (= (field v op) TOK_CONCAT)
             (let-view ([(as an) (optional-box-view (field v a))]
                        [(bs bn) (optional-box-view (field v b))])
               (and (> an 0) (> bn 0)
                    (let-view ([ea (slice-at as 0)] [eb (slice-at bs 0)])
                      (and (or (= (field ea kind) EXPR_PARAM) (= (field ea kind) EXPR_LIT))
                           (or (= (field eb kind) EXPR_PARAM) (= (field eb kind) EXPR_LIT)))))))))))

(define-fn (sql-agg-remember-range! [c : (Mut SqlCore)] [tm : (Ref SqlTable)] [tid : i32]
                                    [lbl : (Ref CString)] [cached-gen : u64]
                                    [slot : i32] [idx-col0 : i32] [idx-coll0 : u8]
                                    [specs : (Ref (Slice SqlAggSpec na))]
                                    [direct : (Ref (Slice i32 na))] [na : u64]
                                    [all-items-direct-nodes : bool]) -> Unit
  (let ([ncols (field (field tm layout) ncols)]
        [ipk   (field (field tm layout) int-pk-col)]
        [worid (!= (field (field tm layout) without-rowid) 0)]
        [nit   (with-view ([its c -> items]) (boxed-slice-len its))])
    (when (or (!= nit na) (not all-items-direct-nodes)) (return))
    (when (and (= slot -2) (or (< ipk 0) worid)) (return))
    (when (and (>= slot 0) (> idx-coll0 COLL_RTRIM)) (return))
    (let ([pred-ok (with-view ([wbox c -> where-expr])
                     (let-view ([(ws wn) (optional-box-view wbox)])
                       (if (= wn 0)
                           #f
                           (let-view ([p (slice-at ws 0)])
                             (and (= (field p kind) EXPR_BETWEEN)
                                  (not (field p negated))
                                  (let-view ([(as an) (optional-box-view (field p a))])
                                    (and (> an 0)
                                         (let-view ([pa (slice-at as 0)])
                                           (let ([ci (ae-expr-inner-col pa tm lbl)])
                                             (if (= slot -2) (= ci ipk) (= ci idx-col0))))))
                                  (ae-simple-bound-slot? (field p b))
                                  (ae-simple-bound-slot? (field p c)))))))])
      (when (not pred-ok) (return))
      (when (not (sql-aggs-direct-safe? specs direct na ncols)) (return))
      (set-field! c range-agg
        (box-present (sql-range-agg-new cached-gen tid slot ncols ipk specs direct na))))))

(define-fn (ae-range-prepare-bound! [p : (Mut RangeAggPlan)] [tm : (Ref SqlTable)]) -> Unit
  (when (sql-range-agg-prepare! p)
    (with-view #:mut ([accs p -> accs])
      (sql-bind-aggregate! accs tm))))

;; Rebind and execute a cached `RangeAggPlan` on `c`.
;; Returns: 1 if handled (check `out-err`), 0 to fall back to general planning.
(define-fn (sql-agg-rebind-range! [c : (Mut SqlCore)] [tm : (Ref SqlTable)] [tid : i32]
                                  [indexes : (Ref SqlIndexes)] [cached-gen : u64]
                                  [has-udfs : bool]
                                  [out-cols : (Mut SqlResultColumns)]
                                  [out-rows : (Mut SqlResultRows)]
                                  [out-err : (Mut i32)]) -> i32
  #:effects (AggSetError AggBoundLeaf AggBindIndexBounds AggCheckUdfMatch
             AggRunRecords AggRunRange SqlFinalize)
  (mut-set! out-err 0)
  (let ([nit (with-view ([its c -> items]) (boxed-slice-len its))]
        [nidx (with-view ([ies indexes -> entries]) (trunc i32 (vec-len ies)))])
    (let ([slot (with-view ([rbox c -> range-agg])
                  (let-view ([(rs rn) (optional-box-view rbox)])
                    (if (= rn 0)
                        -1
                        (let-view ([r (slice-at rs 0)])
                          (sql-range-agg-slot r cached-gen tid nidx nit)))))])
      (when (= slot -1) (return 0))
      (when has-udfs
        (for-index ([i nit])
          (var [id : u32 0])
          (var [clen : bool #f])
          (with-view ([its c -> items])
            (let-view ([(ixs ni) (boxed-slice-view its)])
              (when (< i ni)
                (let-view ([it (slice-at ixs i)])
                  (let-view ([(es en) (optional-box-view (field it expr))])
                    (when (> en 0)
                      (let-view ([e (slice-at es 0)])
                        (perform AggCheckUdfMatch e id clen))))))))
          (let ([ok (with-view ([rbox c -> range-agg])
                      (let-view ([(rs rn) (optional-box-view rbox)])
                        (and (> rn 0)
                             (let-view ([r (slice-at rs 0)])
                               (sql-range-agg-match? r i id clen)))))])
            (when (not ok) (return 0)))))
      ;; Extract bound leaves for `p.b` and `p.c`
      (var [lo-v : SqlResultCell (sql-null-cell)])
      (var [hi-v : SqlResultCell (sql-null-cell)])
      (var [have-lo : bool #f])
      (var [have-hi : bool #f])
      (with-view ([wbox c -> where-expr])
        (let-view ([(ws wn) (optional-box-view wbox)])
          (when (> wn 0)
            (let-view ([p (slice-at ws 0)])
              (let-view ([(bs bn) (optional-box-view (field p b))]
                         [(cs cn) (optional-box-view (field p c))])
                (when (> bn 0)
                  (let-view ([pb (slice-at bs 0)]) (set! have-lo (perform AggBoundLeaf pb lo-v))))
                (when (> cn 0)
                  (let-view ([pc (slice-at cs 0)]) (set! have-hi (perform AggBoundLeaf pc hi-v)))))))))
      (var [row : SqlResultRow (sql-result-row-new nit)])
      (var [rc : i32 0])
      (if (= slot -2)
          (begin
            (unless (and have-lo have-hi (= (field lo-v tag) SQLITE_INTEGER)
                         (= (field hi-v tag) SQLITE_INTEGER))
              (return 0))
            (let ([li (field lo-v i)] [hi (field hi-v i)])
              (with-view #:mut ([rbox c -> range-agg])
                (let-view #:mut ([(rs rn) (optional-box-mut-view rbox)])
                  (when (> rn 0)
                    (let-view #:mut ([r (slice-at rs 0)])
                      (ae-range-prepare-bound! r tm)
                      (with-view #:mut ([accs r -> accs])
                        (let* ([ef (sql-agg-filter-new)]
                               [src : i32
                                (if (<= li hi)
                                    (perform AggRunRecords (trunc u32 tid) li hi accs ef)
                                    0)])
                          (set! rc (- (if (and (= src 0) (not (sql-aggs-row! accs 0 row))) -1 src)))))))))))
          ;; Secondary index range agg
          (with-view ([ies indexes -> entries])
            (let-view ([(ixs nix) (vec-slice ies)])
              (let ([su (zext u64 (if (< slot 0) 0 slot))])
                (when (>= su nix) (return 0))
                (let-view ([sh (slice-at ixs su)] [im (shared-deref sh)])
                  (let* ([iid (trunc u32 (field im engine-idx-id))]
                         [c0  (array-ref (field im col-idxs) 0)]
                         [aff (ae-table-col-aff tm c0)]
                         [tg  (field lo-v tag)]
                         [fast-vals (and have-lo have-hi (= (field im ncols) 1)
                                         (= tg (field hi-v tag))
                                         (>= c0 0) (< c0 (field (field tm layout) ncols))
                                         (or (and (= tg SQLITE_INTEGER)
                                                  (or (= aff AFF_INTEGER) (= aff AFF_NUMERIC) (= aff AFF_BLOB)))
                                             (and (= tg SQLITE_TEXT) (or (= aff AFF_TEXT) (= aff AFF_BLOB)))
                                             (and (= tg SQLITE_BLOB) (= aff AFF_BLOB))))])
                    (if fast-vals
                        (with-view #:mut ([rbox c -> range-agg])
                          (let-view #:mut ([(rs rn) (optional-box-mut-view rbox)])
                            (when (> rn 0)
                              (let-view #:mut ([r (slice-at rs 0)])
                                (ae-range-prepare-bound! r tm)
                                (with-view #:mut ([accs r -> accs] [lo r -> lo] [hi r -> hi])
                                  (let* ([valid (let-view ([(ax an) (sql-cell-bytes lo-v)]
                                                           [(bx bn) (sql-cell-bytes hi-v)])
                                                  (sql-index-bounds! lo hi (field lo-v tag) (field lo-v i) (field lo-v f) ax an
                                                                     (field hi-v tag) (field hi-v i) (field hi-v f) bx bn
                                                                     (array-ref (field im colls) 0) (array-ref (field im desc) 0)))]
                                         [src : i32 (if valid
                                                        (perform AggRunRange iid (trunc u32 tid) lo hi accs)
                                                        0)])
                                    (set! rc (- (if (and (= src 0) (not (sql-aggs-row! accs 0 row))) -1 src)))))))))
                        (begin
                          (var [blo : Bytes (bytes-empty)])
                          (var [bhi : Bytes (bytes-empty)])
                          (var [ilast : bool #f])
                          (var [iemp : bool #f])
                          (var [icomp : bool #f])
                          (let ([bound (perform AggBindIndexBounds im #f -1 #f blo bhi ilast iemp icomp)])
                            (when (or (!= bound 1) iemp (not icomp))
                              (when (< bound 0) (mut-set! out-err 1) (return 1))
                              (return 0))
                            (with-view #:mut ([rbox c -> range-agg])
                              (let-view #:mut ([(rs rn) (optional-box-mut-view rbox)])
                                (when (> rn 0)
                                  (let-view #:mut ([r (slice-at rs 0)])
                                    (ae-range-prepare-bound! r tm)
                                    (with-view #:mut ([accs r -> accs])
                                      (let ([src (perform AggRunRange iid (trunc u32 tid) blo bhi accs)])
                                        (set! rc (- (if (and (= src 0) (not (sql-aggs-row! accs 0 row))) -1 src))))))))))))))))))
      (when (!= rc 0)
        (ae-scan-error! rc)
        (mut-set! out-err rc)
        (return 1))
      ;; Emit output column metadata & single aggregated row
      (sql-columns-init! out-cols nit)
      (let ([emp (bytes-empty)])
        (with-view ([its-b c -> items])
          (let-view ([(its itn) (boxed-slice-view its-b)])
            (with-view #:mut ([cvals out-cols -> values])
              (let-view #:mut ([(cs cn) (boxed-slice-mut-view cvals)])
                (for-index ([i itn])
                  (let-view ([it (slice-at its i)])
                    (let ([nm (ae-item-name it)])
                      (let-view ([(ns nn) (bytes-slice nm)] [(es en) (bytes-slice emp)])
                        (ignore (sql-column-set! cs cn i es en #f ns nn #t AFF_NONE COLL_BINARY #f #f)))))))))))
      (sql-results-push! out-rows row)
      1)))

;; ============================================================================
;; 5. Streaming Aggregate Planner & Fast Scan Helpers
;; ============================================================================

(define-fn (ae-filter-constant? [e : (Ref SqlExpr)]) -> bool
  (let ([k (field e kind)])
    (or (= k EXPR_LIT) (= k EXPR_PARAM)
        (and (= k EXPR_UNARY) (= (field e op) TOK_MINUS)
             (let-view ([(xs n) (optional-box-view (field e a))])
               (and (> n 0)
                    (let-view ([x (slice-at xs 0)])
                      (or (= (field x kind) EXPR_LIT) (= (field x kind) EXPR_PARAM)))))))))

;; Read the constant as a comparison with column `ci` would. Returns 1 for a
;; value, -1 for NULL and 0 if it cannot be known before the scan. Numeric
;; literals need no conversion, which keeps long IN lists cheap.
(define-fn (ae-filter-value! [ci : i32] [rich : bool] [coll : u8]
                             [slot : (Ref (OptionalBox SqlExpr))]
                             [out : (Mut SqlResultCell)]) -> i32
  #:effects (AggPrepareBound)
  (let-view ([(xs n) (optional-box-view slot)])
    (when (= n 0) (return 0))
    (let-view ([e (slice-at xs 0)])
      (unless (ae-filter-constant? e) (return 0))
      (when (and (= (field e kind) EXPR_LIT) (not rich))
        (let-view ([v (field e lit)])
          (let ([tag (field v tag)])
            (when (or (= tag SQLITE_INTEGER) (= tag SQLITE_FLOAT))
              (mut-set! out (sql-cell-clone v))
              (return 1)))))
      (perform AggPrepareBound ci coll e out))))

(define-fn (ae-filter-column [slot : (Ref (OptionalBox SqlExpr))] [tm : (Ref SqlTable)]
                             [lbl : (Ref CString)]) -> i32
  (let-view ([(xs n) (optional-box-view slot)])
    (if (> n 0) (let-view ([e (slice-at xs 0)]) (ae-expr-inner-col e tm lbl)) -1)))

;; Add the test for one residual predicate to `out`. Column types with their
;; own literals (dates, enums) only take this path for BETWEEN.
(define-fn (ae-plan-filter-test! [tm : (Ref SqlTable)] [lbl : (Ref CString)]
                                 [colls : (Ref SqlCollations)] [p : (Ref SqlExpr)]
                                 [out : (Mut SqlAggFilter)]) -> bool
  #:effects (AggPrepareBound AggImportMembers)
  (let* ([k (field p kind)] [neg (field p negated)]
         [binary (and (= k EXPR_BIN) (ex-is-cmp-op? (field p op)))]
         [left (ae-filter-column (field p a) tm lbl)]
         [flip (and binary (< left 0))]
         [ci (if flip (ae-filter-column (field p b) tm lbl) left)]
         [aff (ae-table-col-aff tm ci)])
    (when (or (< ci 0) (and (!= aff AFF_INTEGER) (!= aff AFF_REAL) (!= aff AFF_NUMERIC)))
      (return #f))
    (let ([rich (ae-table-col-rich? tm ci)] [default (ae-table-col-has-default? tm ci)]
          [coll (sql-column-collation colls tm ci)])
      (when (and rich (or neg (!= k EXPR_BETWEEN))) (return #f))
      (var [v : SqlResultCell (sql-null-cell)])
      (cond
        [binary
         (let ([op (if flip (ex-flip-cmp-op (field p op)) (field p op))]
               [rc (if flip (ae-filter-value! ci rich coll (field p a) v)
                       (ae-filter-value! ci rich coll (field p b) v))])
           (when (<= rc 0) (return #f))
           (let ([low (or (= op TOK_EQ) (= op TOK_NE) (= op TOK_GT) (= op TOK_GE))]
                 [high (or (= op TOK_EQ) (= op TOK_NE) (= op TOK_LT) (= op TOK_LE))]
                 [tag (field v tag)] [i (field v i)] [f (field v f)])
             (sql-agg-filter-range! out ci aff (= op TOK_NE) default
               (= op TOK_GT) (if low tag SQLITE_NULL) i f
               (= op TOK_LT) (if high tag SQLITE_NULL) i f)))]
        [(= k EXPR_BETWEEN)
         (var [hi : SqlResultCell (sql-null-cell)])
         (and (> (ae-filter-value! ci rich coll (field p b) v) 0)
              (> (ae-filter-value! ci rich coll (field p c) hi) 0)
              (sql-agg-filter-range! out ci aff neg default
                #f (field v tag) (field v i) (field v f)
                #f (field hi tag) (field hi i) (field hi f)))]
        [(= k EXPR_IN_LIST)
         (var [members : SqlNumbers (sql-numbers-new)])
         (let-view ([(items ni) (boxed-slice-view (field p args))])
           (for-index ([i ni])
             (let ([rc (let-view ([slot (slice-at items i)]) (ae-filter-value! ci rich coll slot v))])
               (when (= rc 0) (return #f))
               (if (< rc 0)
                   (sql-numbers-add! members SQLITE_NULL 0 0.0)
                   (sql-numbers-add! members (field v tag) (field v i) (field v f))))))
         (sql-agg-filter-members! out ci aff neg default members)]
        [(= k EXPR_IN_SUBQ)
         (var [members : SqlNumbers (sql-numbers-new)])
         (and (perform AggImportMembers p members)
              (sql-agg-filter-members! out ci aff neg default members))]
        [else #f]))))

;; The filter replaces the evaluator only if it decides every residual term.
(define-fn (sql-agg-plan-filter! [tm : (Ref SqlTable)] [lbl : (Ref CString)]
                                 [colls : (Ref SqlCollations)]
                                 [conj : (Ref (Slice (OptionalBox SqlExpr) nconj))] [nconj : u64]
                                 [ids : (Ref (Slice i32 nres))] [nres : u64]
                                 [out : (Mut SqlAggFilter)]) -> Unit
  #:effects (AggPrepareBound AggImportMembers)
  (for-index ([i nres])
    (let* ([id (slice-ref ids i)]
           [ok (and (>= id 0) (< (zext u64 id) nconj)
                    (let-view ([slot (slice-at conj (zext u64 id))] [(ps pn) (optional-box-view slot)])
                      (and (> pn 0)
                           (let-view ([p (slice-at ps 0)])
                             (ae-plan-filter-test! tm lbl colls p out)))))])
      (unless ok
        (sql-agg-filter-clear! out)
        (return)))))

(define-fn (sql-agg-build-reduction! [tm : (Ref SqlTable)] [lbl : (Ref CString)]
                                     [accs : (Ref SqlAggregates)]
                                     [agg-nodes : (Ref (Slice (OptionalBox SqlExpr) na))]
                                     [direct : (Ref (Slice i32 na))] [na : u64]
                                     [n-res : i32] [has-progress : bool] [eval-depth : i32]) -> ScanAggregate
  #:effects (AggBoundLeaf)
  (var [terms : (Array SqlAggTerm 32) (array-repeat (SqlAggTerm -1 0 #f 0 0 0.0) 32)])
  (let ([ncols (field (field tm layout) ncols)]
        [n : u64 (if (or (!= n-res 0) has-progress (> na 32)) 0 na)])
    (var [eff-n : u64 n])
    (var [aborted : bool #f])
    (for-index ([a n])
      (when (not aborted)
        (let ([ci (slice-ref direct a)])
          (if (and (>= ci 0) (< ci ncols) (!= (ae-table-col-rich-type tm ci) RICH_NONE))
              (begin (set! eff-n 0) (set! aborted #t))
              (begin
                (array-set! terms a (SqlAggTerm ci 0 #f 0 0 0.0))
                (when (= ci -1)
                  (let-view ([slot (slice-at agg-nodes a)])
                    (let-view ([(as an) (optional-box-view slot)])
                      (when (> an 0)
                        (let-view ([agg (slice-at as 0)])
                          (let-view ([(args argc) (boxed-slice-view (field agg args))])
                            (when (and (= argc 1) (> ncols 0))
                              (let-view ([a0 (slice-at args 0)])
                                (let-view ([(e0s e0n) (optional-box-view a0)])
                                  (when (> e0n 0)
                                    (let-view ([e (slice-at e0s 0)])
                                      (when (and (= (field e kind) EXPR_BIN)
                                                 (< (+ eval-depth (zext i32 (field e height))) AGG_MAX_EXPR_DEPTH))
                                        (let-view ([(las lan) (optional-box-view (field e a))]
                                                   [(lbs lbn) (optional-box-view (field e b))])
                                          (when (and (> lan 0) (> lbn 0))
                                            (let-view ([ea (slice-at las 0)] [eb (slice-at lbs 0)])
                                              (let* ([first (= (field eb kind) EXPR_COL)]
                                                     [col (if first (ae-expr-inner-col eb tm lbl)
                                                                    (ae-expr-inner-col ea tm lbl))])
                                                (when (and (>= col 0) (< col ncols)
                                                           (= (ae-table-col-rich-type tm col) RICH_NONE))
                                                  (var [v : SqlResultCell (sql-null-cell)])
                                                  (when (if first (perform AggBoundLeaf ea v)
                                                                  (perform AggBoundLeaf eb v))
                                                    (array-set! terms a
                                                      (SqlAggTerm col (field e op) first
                                                        (field v tag) (field v i) (field v f))))))))))))))))))))))))))
    (let ([fn (min eff-n 32)])
      (let-view ([ts (array-slice terms)])
        (let-view ([sub (sub-slice ts 0 fn)])
          (sql-aggs-reduction accs sub fn ncols))))))

(define-fn (sql-agg-bind-direct! [accs : (Mut SqlAggregates)] [tm : (Ref SqlTable)]
                                 [direct : (Ref (Slice i32 na))] [na : u64]
                                 [is-index : bool] [im : (Ref SqlIndex)]
                                 [input-state : (Mut i32)]) -> bool
  (when (and is-index (!= (field (field tm layout) without-rowid) 0))
    (let ([inc (min (zext u64 (if (< (field im ncols) 0) 0 (field im ncols))) 16)])
      (for-index ([a na])
        (let* ([dc (slice-ref direct a)]
               [ci (if (>= dc 0) dc (if (<= dc -3) (- -3 dc) -1))])
          (when (>= ci 0)
            (var [found : bool #f])
            (for-index ([j inc])
              (when (and (not found) (= (array-ref (field im col-idxs) j) ci))
                (set! found #t)))
            (unless found (return #f)))))))
  (let ([st input-state])
    (when (!= st 0) (return (> st 0))))
  (let ([ncols (field (field tm layout) ncols)]
        [ipk   (field (field tm layout) int-pk-col)])
    (unless (sql-aggs-bind-direct! accs direct na ncols ipk)
      (mut-set! input-state -1)
      (return #f))
    (sql-bind-aggregate! accs tm)
    (when is-index
      (var [affs : (Array u8 16) (array-repeat AFF_NONE 16)])
      (let ([inc (min (zext u64 (if (< (field im ncols) 0) 0 (field im ncols))) 16)])
        (for-index ([j inc])
          (let ([ci (array-ref (field im col-idxs) j)])
            (array-set! affs j (if (and (>= ci 0) (< ci ncols)) (ae-table-col-aff tm ci) AFF_NONE))))
        (with-view ([cidxs im -> col-idxs array-slice] [descs im -> desc array-slice])
          (let-view ([as (array-slice affs)])
            (let-view ([csub (sub-slice cidxs 0 inc)]
                       [asub (sub-slice as 0 inc)]
                       [dsub (sub-slice descs 0 inc)])
              (unless (sql-aggs-bind-index! accs csub asub dsub inc)
                (mut-set! input-state -1)
                (return #f)))))))
    (mut-set! input-state 1)
    #t))

;; Fast paths for `scan-agg-index`.
;; Returns: 0 = done cleanly, 1 = needs row fallback (`scan-agg-rows`), <0 = error (err set).
(define-fn (sql-agg-scan-index-fast! [tm : (Ref SqlTable)] [im : (Ref SqlIndex)]
                                     [accs : (Mut SqlAggregates)]
                                     [specs : (Ref (Slice SqlAggSpec na))]
                                     [agg-nodes : (Ref (Slice (OptionalBox SqlExpr) na))]
                                     [direct : (Ref (Slice i32 na))] [na : u64]
                                     [lbl : (Ref CString)] [n-res : i32] [has-progress : bool]
                                     [eval-depth : i32] [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                                     [input-state : (Mut i32)]) -> i32
  #:effects (AggSetError AggBoundLeaf AggIdxScanBlocks AggRunKeys)
  (var [agg : ScanAggregate (sql-agg-build-reduction! tm lbl accs agg-nodes direct na n-res has-progress eval-depth)])
  (let ([col (field agg column)]
        [iid (trunc u32 (field im engine-idx-id))]
        [ncols (field (field tm layout) ncols)]
        [ipk   (field (field tm layout) int-pk-col)]
        [inc   (min (zext u64 (if (< (field im ncols) 0) 0 (field im ncols))) 16)])
    (when (>= col 0)
      (var [lossless : u32 0])
      (var [found-l : bool #f])
      (for-index ([j inc])
        (when (and (not found-l) (= (array-ref (field im col-idxs) j) col)
                   (sql-schema-lossless? tm im (trunc i32 j)))
          (set! lossless (bitor lossless (shl (trunc u32 1) (trunc u32 j))))
          (set! found-l #t)))
      (with-view ([cidxs im -> col-idxs array-slice] [descs im -> desc array-slice])
        (let-view ([csub (sub-slice cidxs 0 inc)] [dsub (sub-slice descs 0 inc)])
          (sql-reduction-index! agg csub dsub inc ipk lossless (ae-table-col-aff tm col)))))
    (when (and (= n-res 0) (< (field agg column) 0) (not has-progress)
               (sql-aggs-direct-safe? specs direct na ncols)
               (sql-agg-bind-direct! accs tm direct na #t im input-state))
      (let ([rc (perform AggRunKeys iid lo hi accs)])
        (when (<= rc 0)
          (when (< rc 0)
            (let ([erc (- rc)])
              (if (= erc AGG_ERR_CORRUPT)
                  (ae-err-b! AGG_ERR_CORRUPT (bytes-lit "corrupt index key"))
                  (ae-scan-error! erc))
              (return (- 0 erc))))
          (return 0))))
    (let ([rows (perform AggIdxScanBlocks iid lo hi agg accs direct na)])
      (when (< rows 0)
        (let ([erc (trunc i32 (- rows))])
          (ae-scan-error! erc)
          (ignore (sql-reduction-finish! accs agg rows))
          (return (- 0 erc))))
      (if (sql-reduction-finish! accs agg rows) 0 1))))

;; Fast paths for `scan-agg-table`.
;; Returns: 0 = done cleanly, 1 = needs full callback scan (`mvcc_*_scan_range`), <0 = error (err set).
(define-fn (sql-agg-scan-table-fast! [tm : (Ref SqlTable)] [tid : u32] [emp-im : (Ref SqlIndex)]
                                     [accs : (Mut SqlAggregates)]
                                     [specs : (Ref (Slice SqlAggSpec na))]
                                     [agg-nodes : (Ref (Slice (OptionalBox SqlExpr) na))]
                                     [direct : (Ref (Slice i32 na))] [na : u64]
                                     [lbl : (Ref CString)] [n-res : i32] [has-progress : bool]
                                     [eval-depth : i32] [filter : (Ref SqlAggFilter)]
                                     [lo : i64] [hi : i64] [input-state : (Mut i32)]) -> i32
  #:effects (AggSetError AggBoundLeaf AggRunTableReduction AggRunRecords)
  (var [agg : ScanAggregate (sql-agg-build-reduction! tm lbl accs agg-nodes direct na n-res has-progress eval-depth)])
  (let ([col (field agg column)]
        [ncols (field (field tm layout) ncols)]
        [ipk   (field (field tm layout) int-pk-col)])
    (when (and (= (field (field tm layout) without-rowid) 0)
               (sql-reduction-table! agg ipk (and (>= col 0) (ae-table-col-has-default? tm col))))
      (let ([rows (perform AggRunTableReduction tid lo hi agg)])
        (when (< rows 0)
          (let ([erc (trunc i32 (- rows))])
            (ae-scan-error! erc)
            (ignore (sql-reduction-finish! accs agg rows))
            (return (- 0 erc))))
        (ignore (sql-reduction-finish! accs agg rows))
        (return 0)))
    (when (and (or (= n-res 0) (sql-agg-filter-active? filter)) (not has-progress)
               (sql-aggs-direct-safe? specs direct na ncols)
               (sql-agg-bind-direct! accs tm direct na #f emp-im input-state))
      (let ([direct-rc (perform AggRunRecords tid lo hi accs filter)])
        (when (<= direct-rc 0)
          (when (< direct-rc 0)
            (let ([erc (- direct-rc)])
              (ae-scan-error! erc)
              (return (- 0 erc))))
          (return 0))))
    1))

;; Fast path for `scan-agg-rows`.
;; Returns: 0 = done cleanly, 1 = needs fallback idx_scan_rows_ref, <0 = error (err set).
(define-fn (sql-agg-scan-rows-fast! [tm : (Ref SqlTable)] [tid : u32] [im : (Ref SqlIndex)]
                                    [accs : (Mut SqlAggregates)]
                                    [specs : (Ref (Slice SqlAggSpec na))]
                                    [direct : (Ref (Slice i32 na))] [na : u64]
                                    [n-res : i32] [has-progress : bool]
                                    [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                                    [input-state : (Mut i32)]) -> i32
  #:effects (AggSetError AggRunRange)
  (let ([ncols (field (field tm layout) ncols)]
        [iid   (trunc u32 (field im engine-idx-id))])
    (when (and (= n-res 0) (not has-progress)
               (sql-aggs-direct-safe? specs direct na ncols)
               (sql-agg-bind-direct! accs tm direct na #f im input-state))
      (let ([rc (- (perform AggRunRange iid tid lo hi accs))])
        (when (!= rc 0)
          (ae-scan-error! rc)
          (return (- 0 rc)))
        (return 0)))
    1))

;; ============================================================================
;; 6. CTE Cross-Product Aggregate Helpers
;; ============================================================================

(define-fn (ae-cross-arg-slot-ok? [slot : (Ref (OptionalBox SqlExpr))] [has-udfs : bool]) -> bool
  #:effects (AggHasUdf)
  (let-view ([(es en) (optional-box-view slot)])
    (if (= en 0) #t (let-view ([e (slice-at es 0)]) (sql-agg-cross-arg-ok? e has-udfs)))))

(define-fn (sql-agg-cross-arg-ok? [e : (Ref SqlExpr)] [has-udfs : bool]) -> bool
  #:effects (AggHasUdf)
  (when (or (not (box-empty? (field e subq)))
            (not (box-empty? (field e win)))
            (> (boxed-slice-len (field e whens)) 0)
            (= (field e kind) EXPR_RAISE))
    (return #f))
  (when (= (field e kind) EXPR_FUNC)
    (when (or (!= (ae-expr-agg-id e) 0) (sql-filtered? e)) (return #f))
    (when (and has-udfs (not (cstring-null? (field e col))))
      (let ([argc (trunc i32 (boxed-slice-len (field e args)))])
        (let-view ([(s n) (cstring-view (field e col))])
          (when (or (perform AggHasUdf s n argc #t) (perform AggHasUdf s n argc #f))
            (return #f))))))
  (unless (and (ae-cross-arg-slot-ok? (field e a) has-udfs)
               (ae-cross-arg-slot-ok? (field e b) has-udfs)
               (ae-cross-arg-slot-ok? (field e c) has-udfs))
    (return #f))
  (let-view ([(xs xn) (boxed-slice-view (field e args))])
    (for-index ([i xn])
      (let-view ([sl (slice-at xs i)])
        (unless (ae-cross-arg-slot-ok? sl has-udfs) (return #f)))))
  #t)

(define-fn (ae-exists-cte-slot-ok? [slot : (Ref (OptionalBox SqlExpr))]
                                   [cols : (Ref (Slice SqlResultColumn nc))] [nc : u64]
                                   [has-outer : bool]) -> bool
  #:effects (AggOuterHasCol)
  (let-view ([(es en) (optional-box-view slot)])
    (if (= en 0) #t (let-view ([e (slice-at es 0)]) (sql-agg-exists-cte-expr-ok? e cols nc has-outer)))))

(define-fn (sql-agg-exists-cte-expr-ok? [e : (Ref SqlExpr)]
                                        [cols : (Ref (Slice SqlResultColumn nc))] [nc : u64]
                                        [has-outer : bool]) -> bool
  #:effects (AggOuterHasCol)
  (when (or (= (field e kind) EXPR_WINDOW) (not (box-empty? (field e win)))) (return #f))
  (when (= (field e kind) EXPR_COL)
    (when (cstring-null? (field e col)) (return #f))
    (let ([has-tbl (not (cstring-null? (field e tbl)))])
      (var [hits : i32 0])
      (for-index ([i nc])
        (let-view ([c (slice-at cols i)])
          (let ([t-ok (or (not has-tbl) (sql-name=? (field e tbl) (field c table)))])
            (when (and t-ok (sql-name=? (field c name) (field e col)))
              (set! hits (+ hits 1))))))
      (when (= hits 1) (return #t))
      (when (> hits 1) (return #f))
      (when (not has-outer) (return #f))
      (if has-tbl
          (let-view ([(ts tn) (cstring-view (field e tbl))] [(cs cn) (cstring-view (field e col))])
            (return (perform AggOuterHasCol #t ts tn cs cn)))
          (let ([emp (bytes-empty)])
            (let-view ([(es en) (bytes-slice emp)] [(cs cn) (cstring-view (field e col))])
              (return (perform AggOuterHasCol #f es en cs cn)))))))
  (when (not (box-empty? (field e subq)))
    (return (ae-exists-cte-slot-ok? (field e a) cols nc has-outer)))
  (unless (and (ae-exists-cte-slot-ok? (field e a) cols nc has-outer)
               (ae-exists-cte-slot-ok? (field e b) cols nc has-outer)
               (ae-exists-cte-slot-ok? (field e c) cols nc has-outer))
    (return #f))
  (let-view ([(xs xn) (boxed-slice-view (field e args))])
    (for-index ([i xn])
      (let-view ([sl (slice-at xs i)])
        (unless (ae-exists-cte-slot-ok? sl cols nc has-outer) (return #f)))))
  (let-view ([(ws wn) (boxed-slice-view (field e whens))]
             [(ts tn) (boxed-slice-view (field e thens))])
    (let ([m (min wn tn)])
      (for-index ([i m])
        (let-view ([w (slice-at ws i)] [t (slice-at ts i)])
          (unless (and (ae-exists-cte-slot-ok? w cols nc has-outer)
                       (ae-exists-cte-slot-ok? t cols nc has-outer))
            (return #f))))))
  #t)

;; Plan printf/format broadcast for CTE cross-product aggregate. Returns `fmt-column` (>= 0) or -1.
(define-fn (sql-agg-plan-formats! [c : (Ref SqlCore)] [tm : (Ref SqlTable)]
                                  [cte-rows : (Ref SqlResultRows)] [scope-ncols : i32]
                                  [eval-depth : i32] [accs : (Mut SqlAggregates)]) -> i32
  #:effects (AggResolveColFast AggBoundLeaf)
  (let ([nrows (with-view ([rs cte-rows -> rows]) (vec-len rs))]
        [tm-nc (field (field tm layout) ncols)])
    (when (> nrows 268435455) (return -1))
    (let-view ([(its nit) (boxed-slice-view (field c items))])
      (when (!= nit 1) (return -1))
      (let-view ([it0 (slice-at its 0)])
        (let-view ([(as an) (optional-box-view (field it0 expr))])
          (when (= an 0) (return -1))
          (let-view ([agg (slice-at as 0)])
            (when (field agg star) (return -1))
            (let-view ([(aargs aargc) (boxed-slice-view (field agg args))])
              (when (!= aargc 1) (return -1))
              (let-view ([arg-sl (slice-at aargs 0)])
                (let-view ([(ags agn) (optional-box-view arg-sl)])
                  (when (= agn 0) (return -1))
                  (let-view ([arg (slice-at ags 0)])
                    (when (or (!= (field arg kind) EXPR_FUNC)
                              (>= (+ eval-depth (zext i32 (field arg height))) AGG_MAX_EXPR_DEPTH)
                              (= (field (field arg facts) extension-id) 0)
                              (let-view ([(cs cn) (cstring-view (field arg col))])
                                (slice-match-ci cs cn
                                  ["printf" #f]
                                  ["format" #f]
                                  [else     #t])))
                      (return -1))
                    (let-view ([(fargs fargc) (boxed-slice-view (field arg args))])
                      (when (!= fargc 2) (return -1))
                      (let-view ([f0s (slice-at fargs 0)] [f1s (slice-at fargs 1)])
                        (let-view ([(f0v f0n) (optional-box-view f0s)] [(f1v f1n) (optional-box-view f1s)])
                          (when (or (= f0n 0) (= f1n 0)) (return -1))
                          (let-view ([fmt (slice-at f0v 0)] [num (slice-at f1v 0)])
                            (when (!= (field num kind) EXPR_COL) (return -1))
                            (var [nd : i32 0]) (var [nc : i32 -1])
                            (when (or (<= (perform AggResolveColFast num nd nc) 0)
                                      (!= nd 0) (< nc 0) (>= nc tm-nc))
                              (return -1))
                            (var [fixed-v : SqlResultCell (sql-null-cell)])
                            (let ([has-fixed (perform AggBoundLeaf fmt fixed-v)])
                              (var [fc : i32 -1])
                              (when (not has-fixed)
                                (when (!= (field fmt kind) EXPR_COL) (return -1))
                                (var [fd : i32 0])
                                (when (or (<= (perform AggResolveColFast fmt fd fc) 0)
                                          (!= fd 0) (< fc tm-nc) (>= fc scope-ncols))
                                  (return -1)))
                              (if has-fixed
                                  (begin
                                    (when (!= (field fixed-v tag) SQLITE_TEXT) (return -1))
                                    (let-view ([(fs fn) (sql-cell-bytes fixed-v)])
                                      (when (not (sql-aggs-bind-format! accs fs fn nrows)) (return -1))))
                                  (let ([rel-col (zext u64 (- fc tm-nc))])
                                    (with-view ([rs cte-rows -> rows])
                                      (let-view ([(rxs rn) (vec-slice rs)])
                                        (for-index ([r rn])
                                          (let-view ([row (slice-at rxs r)])
                                            (let-view ([(vs vn) (boxed-slice-view (field row values))])
                                              (when (>= rel-col vn) (return -1))
                                              (let-view ([v (slice-at vs rel-col)])
                                                (when (!= (field v tag) SQLITE_TEXT) (return -1))
                                                (let-view ([(fs fn) (sql-cell-bytes v)])
                                                  (when (not (sql-aggs-bind-format! accs fs fn 1))
                                                    (return -1)))))))))))
                              nc)))))))))))))))

(define-fn (sql-agg-bind-product! [c : (Ref SqlCore)] [tm : (Ref SqlTable)]
                                  [cte-rows : (Ref SqlResultRows)] [cte-ncols : i32]
                                  [scope-ncols : i32] [eval-depth : i32]
                                  [accs : (Mut SqlAggregates)] [p : (Mut SqlProduct)]) -> bool
  #:effects (AggResolveColFast)
  (var [direct : (Array i32 32) (array-repeat -1 32)])
  (let-view ([(its nit) (boxed-slice-view (field c items))])
    (when (or (= nit 0) (> nit 32)) (return #f))
    (for-index ([i nit])
      (let-view ([it (slice-at its i)])
        (let-view ([(as an) (optional-box-view (field it expr))])
          (when (= an 0) (return #f))
          (let-view ([agg (slice-at as 0)])
            (if (field agg star)
                (array-set! direct i -2)
                (let-view ([(aargs aargc) (boxed-slice-view (field agg args))])
                  (when (!= aargc 1) (return #f))
                  (let-view ([a0s (slice-at aargs 0)])
                    (let-view ([(a0v a0n) (optional-box-view a0s)])
                      (when (= a0n 0) (return #f))
                      (let-view ([arg0 (slice-at a0v 0)])
                        (when (>= (+ eval-depth (zext i32 (field arg0 height))) AGG_MAX_EXPR_DEPTH)
                          (return #f))
                        (let ([is-len (and (= (field arg0 kind) EXPR_FUNC)
                                           (= (boxed-slice-len (field arg0 args)) 1)
                                           (let-view ([(cs cn) (cstring-view (field arg0 col))])
                                             (slice-match-ci cs cn ["length" #t] [else #f])))])
                          (var [dep : i32 0]) (var [col : i32 -1])
                          (var [ok-col : bool #f])
                          (if is-len
                              (let-view ([(largs largc) (boxed-slice-view (field arg0 args))])
                                (when (= largc 1)
                                  (let-view ([la0 (slice-at largs 0)])
                                    (let-view ([(lav lan) (optional-box-view la0)])
                                      (when (> lan 0)
                                        (let-view ([inner (slice-at lav 0)])
                                          (when (and (= (field inner kind) EXPR_COL)
                                                     (> (perform AggResolveColFast inner dep col) 0)
                                                     (= dep 0) (>= col 0) (< col scope-ncols))
                                            (set! ok-col #t))))))))
                              (when (and (= (field arg0 kind) EXPR_COL)
                                         (> (perform AggResolveColFast arg0 dep col) 0)
                                         (= dep 0) (>= col 0) (< col scope-ncols))
                                (set! ok-col #t)))
                          (when (not ok-col) (return #f))
                          (array-set! direct i (if is-len (- -3 col) col))))))))))))
    (let ([mask (let-view ([ds (array-slice direct)])
                  (let-view ([dsub (sub-slice ds 0 nit)])
                    (sql-product-bind! p accs cte-ncols dsub nit)))])
      (when (= mask #xffffffffffffffff) (return #f))
      (sql-bind-aggregate! accs tm)
      (when (!= mask 0)
        (let ([cnc (zext u64 (if (< cte-ncols 0) 0 (min cte-ncols 64)))])
          (with-view ([rs cte-rows -> rows])
            (let-view ([(rxs rn) (vec-slice rs)])
              (for-index ([r rn])
                (let-view ([row (slice-at rxs r)])
                  (let-view ([(vs vn) (boxed-slice-view (field row values))])
                    (for-index ([ci cnc])
                      (when (and (!= (bitand mask (shl (zext u64 1) ci)) 0) (< ci vn))
                        (let-view ([v (slice-at vs ci)])
                          (let-view ([(ds dn) (sql-cell-bytes v)])
                            (sql-product-value! p (field v tag) (field v subtype)
                                                (field v i) (field v f) ds dn))))))))))))
      #t)))

(define-fn (sql-agg-scan-product! [c : (Ref SqlCore)] [tm : (Ref SqlTable)] [tid : u32]
                                  [cte-rows : (Ref SqlResultRows)] [cte-ncols : i32]
                                  [scope-ncols : i32] [eval-depth : i32]
                                  [fmt-col : i32] [accs : (Mut SqlAggregates)]) -> bool
  #:effects (AggSetError AggResolveColFast AggRunProduct)
  (let* ([nrows (with-view ([rs cte-rows -> rows]) (vec-len rs))]
         [table (SqlColumn tid (field (field tm layout) ncols)
                           (field (field tm layout) int-pk-col) fmt-col)])
    (var [p : SqlProduct (sql-product-new table nrows)])
    (var [rc : i32 1])
    (when (or (>= fmt-col 0)
              (sql-agg-bind-product! c tm cte-rows cte-ncols scope-ncols eval-depth accs p))
      (set! rc (perform AggRunProduct p accs)))
    (when (< rc 0) (ae-scan-error! (- rc)))
    (<= rc 0)))

;; ============================================================================
;; 7. Direct Single-Table Scan Planner & Scalar-Index Local Key Checker
;; ============================================================================

(define-fn (ae-scalar-local-slot? [slot : (Ref (OptionalBox SqlExpr))]
                                  [tm : (Ref SqlTable)] [lbl : (Ref CString)]) -> bool
  (let-view ([(es en) (optional-box-view slot)])
    (and (> en 0) (let-view ([e (slice-at es 0)]) (sql-direct-scalar-local-key? e tm lbl)))))

(define-fn (sql-direct-scalar-local-key? [e : (Ref SqlExpr)]
                                         [tm : (Ref SqlTable)] [lbl : (Ref CString)]) -> bool
  (let ([k (field e kind)])
    (when (or (= k EXPR_LIT) (= k EXPR_PARAM)) (return #t))
    (when (= k EXPR_COL) (return (>= (ae-expr-inner-col e tm lbl) 0)))
    (let ([op (field e op)])
      (when (or (!= k EXPR_BIN)
                (and (!= op TOK_PLUS) (!= op TOK_MINUS) (!= op TOK_STAR)
                     (!= op TOK_SLASH) (!= op TOK_PERCENT)))
        (return #f))
      (and (ae-scalar-local-slot? (field e a) tm lbl)
           (ae-scalar-local-slot? (field e b) tm lbl)))))

;; Validate SELECT items (no stars, no subqueries, no aggregates), check `conj` for search preds,
;; and compute `direct-col[]`, `proj-mask`, and `need-scope-id` for `try-exec-single-table-direct`.
(define-fn (sql-direct-plan-single-table! [c : (Ref SqlCore)] [tm : (Ref SqlTable)]
                                          [lbl : (Ref CString)]
                                          [conj : (Ref (Slice (OptionalBox SqlExpr) nc))] [nc : u64]
                                          [out : (Mut SqlDirectPlanOut)]) -> bool
  #:effects (PlanHoisted AggDetectSearch)
  (set-field! out ok #f)
  (set-field! out need-scope-id #f)
  (set-field! out proj-mask 0)
  (let-view ([(its nit) (boxed-slice-view (field c items))])
    (when (or (= nit 0) (> nit 32)) (return #f))
    ;; Reject any star, subquery, or aggregate in SELECT list
    (for-index ([i nit])
      (let-view ([it (slice-at its i)])
        (when (field it is-star) (return #f))
        (let-view ([(es en) (optional-box-view (field it expr))])
          (when (= en 0) (return #f))
          (let-view ([e (slice-at es 0)])
            (when (field (field e facts) subquery) (return #f))
            (var [has-agg : bool #f])
            (let ([ok (handle (sql-collect-fixed! e)
                        [(RecordAggregate node) (set! has-agg #t) #f])])
              (when (or (not ok) has-agg) (return #f)))))))
    ;; Reject FTS / VEC / Hybrid-OR search predicates in WHERE conjuncts
    (for-index ([ci nc])
      (let-view ([sl (slice-at conj ci)])
        (let-view ([(es en) (optional-box-view sl)])
          (when (> en 0)
            (let-view ([e (slice-at es 0)])
              (when (perform AggDetectSearch e) (return #f)))))))
    ;; Classify each SELECT projection item as direct col, rowid (-2), or general expr (-1)
    (var [proj-mask : u64 0])
    (var [proj-all : bool #f])
    (var [need-sid : bool #f])
    (var [dcols : (Array i32 32) (array-repeat -1 32)])
    (for-index ([p nit])
      (let-view ([it (slice-at its p)])
        (let-view ([(es en) (optional-box-view (field it expr))])
          (when (> en 0)
            (let-view ([pe (slice-at es 0)])
              (if (and (= (field pe kind) EXPR_COL)
                       (not (cstring-null? (field pe col)))
                       (or (cstring-null? (field pe tbl)) (sql-name=? (field pe tbl) lbl)))
                  (let ([ci (let-view ([(s n) (cstring-view (field pe col))]) (sql-table-column tm s n))])
                    (if (and (>= ci 0) (< ci 64))
                        (begin
                          (array-set! dcols p ci)
                          (set! proj-mask (bitor proj-mask (shl (zext u64 1) (zext u64 ci)))))
                        (if (and (< ci 0) (sql-rowid-name? pe))
                            (array-set! dcols p -2)
                            (begin
                              (set! need-sid #t)
                              (when (not proj-all)
                                (unless (sql-expression-mask! tm lbl pe proj-mask)
                                  (set! proj-all #t)))))))
                  (begin
                    (set! need-sid #t)
                    (when (not proj-all)
                      (unless (sql-expression-mask! tm lbl pe proj-mask)
                        (set! proj-all #t))))))))))
    (when proj-all (set! proj-mask (bitnot (zext u64 0))))
    (set-field! out ok #t)
    (set-field! out need-scope-id need-sid)
    (set-field! out proj-mask proj-mask)
    (set-field! out direct-col dcols)
    #t))

;; ============================================================================
;; 8. Streaming Aggregate Orchestrator, Extrema Errors & CTE Product Executor
;; ============================================================================

(define-fn (ae-is-schema-tbl? [nm : (Ref CString)]) -> bool
  (let-view ([(cs cn) (cstring-view nm)])
    (slice-match-ci cs cn
      ["sqlite_master" #t]
      ["sqlite_schema" #t]
      [else            #f])))

(define-fn (ae-collect-conj-opt! [ob : (Ref (OptionalBox SqlExpr))] [depth : i32]) -> bool
  #:effects (AggRecordConjunct)
  (let-view ([(xs n) (optional-box-view ob)])
    (if (= n 0)
        #t
        (let-view ([e (slice-at xs 0)])
          (ae-collect-conj! e depth)))))

(define-fn (ae-collect-conj! [e : (Ref SqlExpr)] [depth : i32]) -> bool
  #:effects (AggRecordConjunct)
  (when (and (< depth 256) (= (field e kind) EXPR_BIN) (= (field e op) TOK_AND))
    (return (and (ae-collect-conj-opt! (field e a) (+ depth 1))
                 (ae-collect-conj-opt! (field e b) (+ depth 1)))))
  (perform AggRecordConjunct e))

(define-fn (sql-agg-extrema-error! [rc : i32]) -> Unit
  #:effects (AggSetError)
  (cond
    [(= rc -1)  (ae-err-b! AGG_ERR_ERROR   (bytes-lit "index range edge error"))]
    [(= rc -2)  (ae-err-b! AGG_ERR_CORRUPT (bytes-lit "corrupt index key"))]
    [(= rc -3)  (ae-err-b! AGG_ERR_ERROR   (bytes-lit "table range edge error"))]
    [(= rc -4)  (ae-err-b! AGG_ERR_ERROR   (bytes-lit "range count error"))]
    [(= rc -11) (ae-err-b! AGG_ERR_CORRUPT (bytes-lit "table lookup error"))]
    [else       (ae-err-b! AGG_ERR_ERROR   (bytes-lit "table lookup error"))]))

(define-fn (sql-agg-loose-eligible? [c : (Ref SqlCore)] [n-order-by : i32]
                                    [single-db-bound : bool] [has-temp-or-att : bool]) -> bool
  (let ([nf (with-view ([fr c -> from]) (boxed-slice-len fr))]
        [ni (with-view ([its c -> items]) (boxed-slice-len its))])
    (when (or (field c is-values) (!= nf 1)
              (not (box-empty? (field c where-expr)))
              (not (box-empty? (field c having-expr)))
              (= ni 0) (> ni 16) (< n-order-by 0) (> n-order-by 1)
              (and (not single-db-bound) has-temp-or-att))
      (return #f)))
  (with-view ([fr c -> from])
    (let-view ([(fs nf) (boxed-slice-view fr)])
      (when (= nf 0) (return #f))
      (let-view ([fi (slice-at fs 0)])
        (not (or (not (box-empty? (field fi subq)))
                 (cstring-null? (field fi table-name))
                 (field fi is-tvf)
                 (!= (field fi as-of-kind) 0)
                 (field fi not-indexed)
                 (and (not single-db-bound) (not (cstring-null? (field fi schema-name))))
                 (ae-is-schema-tbl? (field fi table-name))))))))

(define-fn (sql-agg-streaming-eligible? #:forall (T)
                                        [udfs : (Ref (SqlFunctions T))]
                                        [c : (Ref SqlCore)] [n-order-by : i32]
                                        [single-db-bound : bool] [has-temp-or-att : bool]) -> bool
  (when (with-view ([es udfs -> entries]) (> (vec-len es) 0))
    (let ([emp-t (vec-new #:types (SqlTerm))])
      (let-view ([(os on) (vec-slice emp-t)])
        (when (sql-custom-aggregates? udfs c os on) (return #f)))))
  (let ([nf (with-view ([fr c -> from]) (boxed-slice-len fr))]
        [ng (with-view ([gb c -> group-by]) (boxed-slice-len gb))]
        [ni (with-view ([its c -> items]) (boxed-slice-len its))])
    (when (or (!= nf 1) (!= ng 0) (field c distinct)
              (not (box-empty? (field c having-expr)))
              (!= n-order-by 0) (= ni 0) (> ni 32)
              (and (not single-db-bound) has-temp-or-att))
      (return #f)))
  (with-view ([fr c -> from])
    (let-view ([(fs nf) (boxed-slice-view fr)])
      (when (= nf 0) (return #f))
      (let-view ([fi (slice-at fs 0)])
        (not (or (not (box-empty? (field fi subq)))
                 (cstring-null? (field fi table-name))
                 (and (not single-db-bound) (not (cstring-null? (field fi schema-name))))
                 (ae-is-schema-tbl? (field fi table-name))))))))

;; Validate SELECT items, collect agg nodes (via RecordAggregate) & WHERE conjuncts (via AggRecordConjunct),
;; build `specs[0..na]`, compute `agg-class` and `agg-mask`.
(define-fn (sql-agg-streaming-analyze! [c : (Ref SqlCore)] [tm : (Ref SqlTable)] [lbl : (Ref CString)]
                                       [specs : (Mut (Slice SqlAggSpec 32))]
                                       [out-n-aggs : (Mut i32)] [out-n-conj : (Mut i32)]
                                       [out-class : (Mut i32)] [out-mask : (Mut u64)]) -> bool
  #:effects (PlanHoisted RecordAggregate AggRecordConjunct)
  (mut-set! out-n-aggs 0)
  (mut-set! out-n-conj 0)
  (mut-set! out-class -1)
  (mut-set! out-mask 0)
  (with-view ([we c -> where-expr])
    (let-view ([(ws wn) (optional-box-view we)])
      (when (> wn 0)
        (let-view ([w (slice-at ws 0)])
          (when (sql-unhoisted? w) (return #f))))))
  (var [na : i32 0])
  (var [agg-mask : u64 0])
  (var [need-all : bool #f])
  (with-view ([its c -> items])
    (let-view ([(ixs ni) (boxed-slice-view its)])
      (when (or (= ni 0) (> ni 32)) (return #f))
      (for-index ([i ni])
        (let-view ([it (slice-at ixs i)])
          (when (field it is-star) (return #f))
          (let-view ([(es en) (optional-box-view (field it expr))])
            (when (= en 0) (return #f))
            (let-view ([e (slice-at es 0)])
              (when (or (field (field e facts) subquery)
                        (sql-bare-aggregate-column? e tm lbl))
                (return #f))
              (let ([ok (handle (sql-collect-fixed! e)
                          [(RecordAggregate node)
                           (if (or (< na 0) (>= na 32))
                               #f
                               (if (perform RecordAggregate node)
                                   (begin
                                     (let ([idx (if (and (>= na 0) (< na 32)) (zext u64 na) 32)])
                                       (when (< idx 32)
                                         (slice-set! specs idx
                                           (SqlAggSpec (ae-expr-agg-id node) COLL_BINARY (field node distinct)))
                                         (set! na (+ na 1))
                                         (when (not need-all)
                                           (with-view ([args node -> args])
                                             (let-view ([(as an) (boxed-slice-view args)])
                                               (for-index ([k an])
                                                 (when (not need-all)
                                                   (let-view ([ab (slice-at as k)])
                                                     (let-view ([(avs avn) (optional-box-view ab)])
                                                       (when (> avn 0)
                                                         (let-view ([a0 (slice-at avs 0)])
                                                           (unless (sql-expression-mask! tm lbl a0 agg-mask)
                                                             (set! need-all #t)))))))))))))
                                     #t)
                                   #f))])])
                (unless ok (return #f)))))))))
  (let ([na-cur na])
    (when (or (<= na-cur 0) (> na-cur 32)) (return #f))
    (let ([cls (let ([k (zext u64 na-cur)])
                 (let-view ([sp (sub-slice specs 0 k)])
                   (sql-aggs-class sp k)))])
      (when (< cls 0) (return #f))
      (var [nc : i32 0])
      (let ([cok (handle (ae-collect-conj-opt! (field c where-expr) 0)
                   [(AggRecordConjunct e)
                    (if (or (< nc 0) (>= nc 32))
                        #f
                        (if (perform AggRecordConjunct e)
                            (begin (set! nc (+ nc 1)) #t)
                            #f))])])
        (unless cok (return #f))
        (when need-all (set! agg-mask (bitnot (zext u64 0))))
        (mut-set! out-n-aggs na-cur)
        (mut-set! out-n-conj nc)
        (mut-set! out-class cls)
        (mut-set! out-mask agg-mask)
        #t))))

;; Bind `direct-col[0..na]` (including `length(col)` -> `-3 - ci`) and `specs[0..na].coll`.
(define-fn (sql-agg-bind-base-direct! #:forall (T)
                                      [udfs : (Ref (SqlFunctions T))]
                                      [tm : (Ref SqlTable)] [lbl : (Ref CString)]
                                      [colls : (Ref SqlCollations)]
                                      [agg-nodes : (Ref (Slice (OptionalBox SqlExpr) na))]
                                      [specs : (Mut (Slice SqlAggSpec na))]
                                      [direct-col : (Mut (Slice i32 na))]
                                      [na : u64]) -> Unit
  #:effects (ScopeColBind)
  (let ([has-udfs (with-view ([es udfs -> entries]) (> (vec-len es) 0))])
    (for-index ([a na])
      (var [coll : u8 COLL_BINARY])
      (var [dc : i32 -1])
      (let-view ([nb (slice-at agg-nodes a)])
        (let-view ([(ns nn) (optional-box-view nb)])
          (when (> nn 0)
            (let-view ([an (slice-at ns 0)])
              (if (field an star)
                  (set! dc -2)
                  (with-view ([args an -> args])
                    (let-view ([(as alen) (boxed-slice-view args)])
                      (if (= alen 1)
                          (let-view ([a0b (slice-at as 0)])
                            (let-view ([(a0s a0n) (optional-box-view a0b)])
                              (when (> a0n 0)
                                (let-view ([e0 (slice-at a0s 0)])
                                  (if (= (field e0 kind) EXPR_COL)
                                      (let ([ci (if (or (cstring-null? (field e0 tbl))
                                                        (sql-name=? (field e0 tbl) lbl))
                                                    (let-view ([(cs cn) (cstring-view (field e0 col))])
                                                      (sql-table-column tm cs cn))
                                                    -1)])
                                        (if (and (>= ci 0) (< ci 64))
                                            (begin
                                              (set! dc ci)
                                              (set! coll (with-view ([tcols tm -> cols])
                                                           (vec-with-ref tcols (zext u64 ci)
                                                             (lambda (f) (sql-field-collation colls f))
                                                             COLL_BINARY))))
                                            (begin
                                              (var [str : i32 0])
                                              (set! coll (sql-expr-collation-strength colls e0 #t str)))))
                                      (begin
                                        (var [str : i32 0])
                                        (set! coll (sql-expr-collation-strength colls e0 #t str))
                                        (when (and (= (field e0 kind) EXPR_FUNC)
                                                   (= (with-view ([ea e0 -> args]) (boxed-slice-len ea)) 1)
                                                   (let-view ([(cs cn) (cstring-view (field e0 col))])
                                                     (slice-match-ci cs cn ["length" #t] [else #f])))
                                          (with-view ([ea e0 -> args])
                                            (let-view ([(las lan) (boxed-slice-view ea)])
                                              (when (> lan 0)
                                                (let-view ([la0b (slice-at las 0)])
                                                  (let-view ([(la0s la0n) (optional-box-view la0b)])
                                                    (when (> la0n 0)
                                                      (let-view ([inner (slice-at la0s 0)])
                                                        (let ([ci (ae-expr-inner-col inner tm lbl)])
                                                          (when (and (>= ci 0) (< ci 64))
                                                            (let ([is-udf
                                                                   (and has-udfs
                                                                        (not (cstring-null? (field e0 col)))
                                                                        (let-view ([(fs fn) (cstring-view (field e0 col))])
                                                                          (sql-function? udfs fs fn 1 #f)))])
                                                              (when (not is-udf)
                                                                (set! dc (- -3 ci))))))))))))))))))))
                          (when (> alen 1)
                            (let-view ([a0b (slice-at as 0)])
                              (let-view ([(a0s a0n) (optional-box-view a0b)])
                                (when (> a0n 0)
                                  (let-view ([e0 (slice-at a0s 0)])
                                    (var [str : i32 0])
                                    (set! coll (sql-expr-collation-strength colls e0 #t str)))))))))))))))
      (slice-set! direct-col a dc)
      (var [sp : SqlAggSpec (slice-ref specs a)])
      (set-field! sp coll coll)
      (slice-set! specs a sp))))

;; Full base-scan streaming aggregate dispatcher (`aggregate-base-scan` + helpers).
;; Returns 0 on OK (`out-row` filled with finalized aggregate cells), non-zero on error.
(define-fn (sql-agg-exec-base-scan! #:forall (T)
                                    [udfs : (Ref (SqlFunctions T))]
                                    [c : (Mut SqlCore)]
                                    [tm : (Ref SqlTable)] [tid : u32] [lbl : (Ref CString)]
                                    [indexes : (Ref SqlIndexes)] [im : (Ref SqlIndex)] [has-im : bool]
                                    [colls : (Ref SqlCollations)]
                                    [path : (Ref SqlBasePlan)]
                                    [conj : (Ref (Slice (OptionalBox SqlExpr) nconj))] [nconj : u64]
                                    [ids : (Ref (Slice i32 nres))] [nres : u64]
                                    [agg-nodes : (Ref (Slice (OptionalBox SqlExpr) na))]
                                    [specs : (Mut (Slice SqlAggSpec na))]
                                    [direct-col : (Mut (Slice i32 na))] [na : u64]
                                    [all-direct-items : bool]
                                    [can-remember : bool] [cached-gen : u64]
                                    [has-tx : bool] [has-progress : bool] [eval-depth : i32]
                                    [out-set-lookup : (Mut bool)]
                                    [out-row : (Mut SqlResultRow)]) -> i32
  #:effects (AggSetError AggIndexStats AggBindIndexBounds AggPrepareBound AggImportMembers AggBoundLeaf
             AggIdxScanBlocks AggRunCountedSkip AggRunRecords AggRunRange AggRunKeys
             AggRunTableReduction AggBaseCount AggBaseFallback ScopeColBind SqlFinalize)
  (mut-set! out-set-lookup #f)
  (let ([mode (field path mode)])
    ;; 1. O(1)/O(log N) COUNT(*) fast path
    (when (= mode SCAN_MODE_COUNT)
      (let ([fast-cnt (perform AggBaseCount path)])
        (when (< fast-cnt 0)
          (let ([cp (field path count)])
            (ae-err-b! AGG_ERR_ERROR
              (if (field cp full)
                  (bytes-lit "table count error")
                  (if (field cp primary)
                      (bytes-lit "table range count error")
                      (bytes-lit "index range count error")))))
          (return AGG_ERR_ERROR))
        (sql-aggs-count-row! out-row fast-cnt)
        (return 0)))
    ;; 2. Bind direct-col[] and specs[].coll
    (sql-agg-bind-base-direct! udfs tm lbl colls agg-nodes specs direct-col na)
    (var [accs : SqlAggregates (sql-aggs-new specs na)])
    (sql-aggs-add-group! accs 0)
    ;; 3. Compile the residual predicates that need no evaluator
    (var [filter : SqlAggFilter (sql-agg-filter-new)])
    (sql-agg-plan-filter! tm lbl colls conj nconj ids nres filter)
    (let ([agg-empty (= mode SCAN_MODE_EMPTY)]
          [not-idx (with-view ([fr c -> from])
                     (let-view ([(fs nf) (boxed-slice-view fr)])
                       (if (> nf 0) (let-view ([f0 (slice-at fs 0)]) (field f0 not-indexed)) #t)))])
      ;; 4. Composite-prefix skip scan if eligible
      (var [used-comp-skip : bool #f])
      (var [err : i32 0])
      (when (and (not agg-empty) (> nconj 0) (not not-idx)
                 (or (= mode SCAN_MODE_FULL)
                     (and (= mode SCAN_MODE_PK_RANGE) (>= (field (field path pk) est-rows) 256))
                     (and (= mode SCAN_MODE_SEC_IDX) (>= (field (field (field path idx) cost) rows) 256))))
        (let ([best-est (if (= mode SCAN_MODE_FULL)
                            (field (field path pk) table-rows)
                            (if (= mode SCAN_MODE_PK_RANGE)
                                (field (field path pk) est-rows)
                                (field (field (field path idx) cost) rows)))])
          (var [best : SqlSkipIndex (SqlSkipIndex -1 0 0 0 0 0 0 #f #f #f)])
          (var [s-opt : (OptionalBox SqlSkip)
                 (with-view ([fr c -> from])
                   (let-view ([(fs nf) (boxed-slice-view fr)])
                     (if (> nf 0)
                         (let-view ([fi (slice-at fs 0)])
                           (sql-agg-plan-composite-prefix-skip! tm tid fi indexes colls
                             specs direct-col na (trunc i32 nconj) best-est best))
                         (box-empty #:types (SqlSkip)))))])
          (when (not (box-empty? s-opt))
            (when (not has-tx) (mut-set! out-set-lookup #t))
            (if (field best empty)
                (set! used-comp-skip #t)
                (begin
                  (var [src : i32 0])
                  (let-view #:mut ([(ss sn) (optional-box-mut-view s-opt)])
                    (when (> sn 0)
                      (let-view #:mut ([s (slice-at ss 0)])
                        (set! src (perform AggRunCountedSkip s accs)))))
                  (cond
                    [(= src 0) (set! used-comp-skip #t)]
                    [(= src -6) (sql-aggs-reset! accs)]
                    [else
                     (set! used-comp-skip #t)
                     (set! err (if (= src -2) AGG_ERR_CORRUPT (if (= src -9) AGG_ERR_INTERRUPT AGG_ERR_ERROR)))
                     (ae-skip-error! src #t)]))))))
      ;; 5. Standard mode dispatch
      (when (and (not agg-empty) (not used-comp-skip) (= err 0))
        (var [input-state : i32 0])
        (cond
          [(or (= mode SCAN_MODE_PK_POINT) (= mode SCAN_MODE_IN_LIST) (= mode SCAN_MODE_OR_UNION))
           (set! err (perform AggBaseFallback 0 accs filter direct-col na))]
          [(= mode SCAN_MODE_SEC_IDX)
           (let ([lo-b (index-key-bytes (field path lo))]
                 [hi-b (index-key-bytes (field path hi))])
             (var [need-rows : bool (not (field path covering))])
             (when (field path covering)
               (let ([rc (sql-agg-scan-index-fast! tm im accs specs agg-nodes direct-col na lbl
                           (trunc i32 nres) has-progress eval-depth lo-b hi-b input-state)])
                 (cond
                   [(< rc 0) (set! err (- rc))]
                   [(= rc 1)
                    (mut-set! out-set-lookup #t)
                    (set! need-rows #t)])))
             (when (and need-rows (= err 0))
               (when (and (not (field path covering)) can-remember has-im (= nres 0))
                 (let ([slot (field (field path idx) slot)])
                   (when (>= slot 0)
                     (sql-agg-remember-range! c tm (trunc i32 tid) lbl cached-gen slot
                       (array-ref (field im col-idxs) 0) (array-ref (field im colls) 0)
                       specs direct-col na all-direct-items))))
               (let ([frc (sql-agg-scan-rows-fast! tm tid im accs specs direct-col na
                            (trunc i32 nres) has-progress lo-b hi-b input-state)])
                 (cond
                   [(< frc 0) (set! err (- frc))]
                   [(> frc 0)
                    (set! err (perform AggBaseFallback 1 accs filter direct-col na))]))))]
          [else
           (when (and (= mode SCAN_MODE_PK_RANGE) (not has-im) can-remember (= nres 0))
             (sql-agg-remember-range! c tm (trunc i32 tid) lbl cached-gen -2 -1 0
               specs direct-col na all-direct-items))
           (let ([rc (sql-agg-scan-table-fast! tm tid im accs specs agg-nodes direct-col na lbl
                       (trunc i32 nres) has-progress eval-depth filter
                       (field (field path pk) lo) (field (field path pk) hi) input-state)])
             (cond
               [(< rc 0) (set! err (- rc))]
               [(> rc 0)
                (set! err (perform AggBaseFallback 2 accs filter direct-col na))]))]))
      (when (!= err 0) (return err))
      (unless (sql-aggs-row! accs 0 out-row) (return AGG_ERR_ERROR))
      0)))

;; Eligibility check for `try-exec-cte-product-agg` (before catalog lookup).
(define-fn (sql-agg-cte-product-eligible? [c : (Ref SqlCore)] [n-order-by : i32]
                                          [has-temp-or-att : bool]) -> bool
  (let ([nf (with-view ([fr c -> from]) (boxed-slice-len fr))]
        [ni (with-view ([its c -> items]) (boxed-slice-len its))]
        [ng (with-view ([gb c -> group-by]) (boxed-slice-len gb))])
    (when (or (!= nf 2) (= ni 0) (> ni 32)
              (not (box-empty? (field c where-expr)))
              (field c distinct) (!= ng 0)
              (not (box-empty? (field c having-expr)))
              (!= n-order-by 0) has-temp-or-att)
      (return #f)))
  (let ([emp-t (vec-new #:types (SqlTerm))])
    (let-view ([(os on) (vec-slice emp-t)])
      (when (sql-core-needs-join-rowids? c os on) (return #f))))
  (with-view ([fr c -> from])
    (let-view ([(fs nf) (boxed-slice-view fr)])
      (if (>= nf 2)
          (let-view ([f0 (slice-at fs 0)] [f1 (slice-at fs 1)])
            (and (sql-cte-input? f0 #f) (sql-cte-input? f1 #f)))
          #f))))

;; Validate items, build specs, execute fast format/product scan (or fallback), finalize row.
;; Returns: 1 = handled (check `out-err`), 0 = decline (not eligible).
(define-fn (sql-agg-cte-product-exec! #:forall (T)
                                      [udfs : (Ref (SqlFunctions T))]
                                      [colls : (Ref SqlCollations)]
                                      [c : (Ref SqlCore)] [tm : (Ref SqlTable)] [tid : u32]
                                      [cte-rows : (Ref SqlResultRows)] [cte-ncols : i32]
                                      [cols : (Ref (Slice SqlResultColumn nc))] [nc : u64]
                                      [has-outer : bool] [has-progress : bool]
                                      [has-agg-or-win-res : bool] [eval-depth : i32]
                                      [out-row : (Mut SqlResultRow)]
                                      [out-err : (Mut i32)]) -> i32
  #:effects (AggSetError AggHasUdf AggOuterHasCol AggResolveColFast AggBoundLeaf
             AggRunProduct AggCteFallback ScopeColBind SqlFinalize)
  (mut-set! out-err 0)
  (let ([has-udfs (with-view ([es udfs -> entries]) (> (vec-len es) 0))])
    (var [specs : (Array SqlAggSpec 32) (array-repeat (SqlAggSpec 0 0 #f) 32)])
    (var [ni-u : u64 0])
    (with-view ([its c -> items])
      (let-view ([(ixs ni) (boxed-slice-view its)])
        (when (or (= ni 0) (> ni 32)) (return 0))
        (set! ni-u ni)
        (for-index ([i ni])
          (let-view ([it (slice-at ixs i)])
            (let-view ([(es en) (optional-box-view (field it expr))])
              (when (= en 0) (return 0))
              (let-view ([agg (slice-at es 0)])
                (let ([id (if has-udfs (sql-aggregate-id udfs agg) (ae-expr-agg-id agg))])
                  (when (or (= id 0) (> id 7) (field agg distinct) (sql-filtered? agg) (not (box-empty? (field agg win))))
                    (return 0))
                  (var [coll : u8 COLL_BINARY])
                  (unless (field agg star)
                    (with-view ([args agg -> args])
                      (let-view ([(as an) (boxed-slice-view args)])
                        (when (= an 0) (return 0))
                        (let-view ([a0b (slice-at as 0)])
                          (let-view ([(a0s a0n) (optional-box-view a0b)])
                            (when (> a0n 0)
                              (let-view ([arg (slice-at a0s 0)])
                                (when (or (not (sql-agg-cross-arg-ok? arg has-udfs))
                                          (not (sql-agg-exists-cte-expr-ok? arg cols nc has-outer)))
                                  (return 0))
                                (var [str : i32 0])
                                (set! coll (sql-expr-collation-strength colls arg #t str)))))))))
                  (array-set! specs i (SqlAggSpec id coll #f)))))))))
    (let ([n-sp (min ni-u 32)])
      (var [accs : SqlAggregates
             (let-view ([sp (array-slice specs)])
               (let-view ([sub (sub-slice sp 0 n-sp)])
                 (sql-aggs-new sub n-sp)))])
    (sql-aggs-add-group! accs 0)
    (let ([nrows (with-view ([rs cte-rows -> rows]) (vec-len rs))])
      (when (> nrows 0)
        (var [fmt-col : i32 -1])
        (when (and (= ni-u 1) (not has-agg-or-win-res) (not has-progress))
          (let ([fc (sql-agg-plan-formats! c tm cte-rows (trunc i32 nc) eval-depth accs)])
            (when (>= fc 0) (set! fmt-col fc))))
        (let ([fast-ok (and (not has-agg-or-win-res) (not has-progress)
                            (sql-agg-scan-product! c tm tid cte-rows cte-ncols (trunc i32 nc)
                                                   eval-depth fmt-col accs))])
          (unless fast-ok
            (let ([erc (perform AggCteFallback accs fmt-col)])
              (when (!= erc 0)
                (mut-set! out-err erc)
                (return 1)))))))
    (unless (sql-aggs-row! accs 0 out-row)
      (mut-set! out-err AGG_ERR_ERROR))
    1)))
