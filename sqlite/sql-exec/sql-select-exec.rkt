#lang bedrock

;; 0-Unsafe, Z3-Verified SELECT Core Execution Engine (`sqlite/sql-select-exec.rkt`).
;;
;; Migrated from `sqlite/engine/select.brk` and `sqlite/engine/join.brk`:
;;   1. `sql-sel-exec-values!`       — Standalone `VALUES (...), (...)`
;;   2. `sql-sel-exec-seq-joins!`    — Sequential LEFT / NATURAL / USING / Lateral-TVF /
;;                                     Equi-ON Hash Join / Nested-Loop Join
;;   3. `sql-sel-exec-dp-joins!`     — Selinger DP Multi-Way INNER/CROSS Join Executor
;;                                     (PK-INLJ, IDX-INLJ, Streaming Hash, Materialized Hash, NL)
;;   4. `sql-sel-exec-post-join!`    — Remaining WHERE filter, projection/agg/window binding,
;;                                     GROUP BY + HAVING + Top-K ORDER BY, non-agg projection +
;;                                     order-before-subqueries, window loop, DISTINCT, ORDER BY.

(require (for-syntax racket/base)
         bedrock/std/vec
         bedrock/std/cstring
         bedrock/std/optional-box
         "../common/bytes.rkt"
         (only-in "../storage/time-slice.rkt" time-slice-tick!)
         "../format/value.rkt"
         "../runtime/volcano-expr.rkt"
         "../common/sql-cell.rkt"
         "../sql-core/sql-results.rkt"
         "../sql-core/sql-result-columns.rkt"
         "../sql-core/sql-tree.rkt"
         "../sql-core/sql-functions.rkt"
         "../sql-core/sql-collation.rkt"
         "../sql-core/sql-scope.rkt"
         "../sql-core/sql-join.rkt"
         "../sql-core/sql-plan-columns.rkt"
         "../sql-core/sql-plan-expr.rkt"
         "../sql-core/sql-hash-join.rkt"
         "../sql-core/sql-key-buffer.rkt"
         "../sql-plan/sql-plan-pipeline.rkt"
         "../sql-core/sql-order.rkt"
         "../sql-core/sql-aggregate.rkt"
         "../sql-core/sql-aggregate-groups.rkt"
         "../sql-core/sql-aggregate-callbacks.rkt"
         "../sql-core/sql-aggregate-expressions.rkt"
         "../sql-core/sql-aggregate-window.rkt"
         "../sql-core/sql-catalog.rkt"
         "../sql-core/sql-in.rkt"
         "../sql-core/sql-eval.rkt"
         "../ext/ext-api.rkt"
         (only-in "../common/sql-text.rkt" slice-cmp-nocase)
         (only-in "../sql-core/sql-window.rkt" sql-window-id)
         (only-in bedrock/std/bytes-sugar bytes-lit bytes-append-lit! slice-match-ci)
         (only-in "../grammar/sql-parser-ast.rkt" JOIN_LEFT EXPR_LIT EXPR_COL EXPR_FUNC EXPR_COLLATE
                  EXPR_IN_SUBQ EXPR_EXISTS EXPR_SUBQ AFF_NONE COLL_BINARY COLL_CUSTOM_UNRESOLVED))

(provide SelSetError SelCheckInterrupt SelAllocScopeId SelGetErr
         SelEvalExpr SelEvalWhere SelBoundLeaf SelExprMeta
         SelSeqTakeRight SelSeqEvalTvf SelSeqEvalResOn SelSeqBindEquiOn SelSeqEvalHashKeys
         SelDpPrepStep SelDpEvalDriveKey SelDpGetRow SelDpPkMatchRow SelDpIdxScanOne
         SelDpStreamHashScan SelDpScanCand SelDpEvalResPair SelDpEmptySchema SelDpEndStep
         SelEvalRemWhere SelRunPostBound
         SelViewHasCycle SelViewExecBody
         SelCoreFastPath SelCoreInitSrcs SelCoreLoadSrc SelCoreEmptySchema
         SelCoreDpSetup SelCoreDpFinish SelCoreSeqSetup SelCoreSeqFinish
         SelCorePushWhere SelCoreCleanup
         EvSubqEvalLhs EvSubqInCache EvSubqExecSelect EvSubqExistsProbe
         EvSubqScalarHoist EvSubqSetAff EvSubqScalarEarlyStop
         sql-sel-eval-limit-offset!
         sql-sel-eval-where-list!
         sql-sel-eval-pair-where-list!
         sql-sel-eval-hash-keys!
         sql-sel-eval-drive-key!
         sql-sel-sort-compound!
         sql-sel-exec-values!
         sql-sel-exec-seq-joins!
         sql-sel-exec-dp-joins!
         sql-sel-exec-post-bound!
         sql-sel-exec-post-join!
         sql-sel-exec-view!
         sql-sel-exec-core!
         sql-eval-subq!)

(define-const SEL_OK      : i32 0)
(define-const SEL_ERROR   : i32 1)
(define-const SEL_CORRUPT : i32 11)
(define-const SEL_TOOBIG  : i32 18)
(define-const SUBTYPE_ENUM : u8 69)

;; ============================================================================
;; Effects connecting 0-unsafe SELECT orchestration to the engine
;; ============================================================================

(define-effect (SelSetError [code : i32] [msg : (Ref (Slice u8 n))] [n : u64]) -> Unit #:call)
(define-effect (SelCheckInterrupt) -> bool #:call)
(define-effect (SelAllocScopeId) -> u64 #:call)
(define-effect (SelGetErr) -> i32 #:call)

;; General 2-level scope expression evaluator (`agg-mode`: 0=keep, 1=clear null, 2=set agg-row).
(define-effect (SelEvalExpr [cols : (Ref SqlResultColumns)] [has-cols : bool] [col-hr : bool]
                            [has-row : bool] [row : (Ref (Slice SqlResultCell nr))] [nr : u64]
                            [rowid : i64] [rhr : bool] [sid : u64]
                            [pcols : (Ref SqlResultColumns)] [has-pcols : bool] [pcol-hr : bool]
                            [has-prow : bool] [prow : (Ref (Slice SqlResultCell pnr))] [pnr : u64]
                            [prid : i64] [prhr : bool] [psid : u64]
                            [agg-mode : i32] [agg-row : (Ref SqlResultRow)]
                            [has-win : bool] [win-row : (Ref SqlResultRow)]
                            [e : (Ref SqlExpr)] [raw : bool]
                            [out : (Mut SqlResultCell)]) -> i32 #:call)

;; Single-level WHERE truthiness evaluator. Returns 1 truthy, 0 false/null, -err on error.
(define-effect (SelEvalWhere [cols : (Ref SqlResultColumns)] [has-cols : bool] [col-hr : bool]
                             [has-row : bool] [row : (Ref (Slice SqlResultCell nr))] [nr : u64]
                             [rowid : i64] [rhr : bool] [sid : u64]
                             [agg-mode : i32] [agg-row : (Ref SqlResultRow)]
                             [e : (Ref SqlExpr)]) -> i32 #:call)

;; Side-effect-free bound leaf resolver (reuses `mvcc_xs_bound_leaf`).
(define-effect (SelBoundLeaf [cols : (Ref SqlResultColumns)] [has-cols : bool] [col-hr : bool]
                             [row : (Ref (Slice SqlResultCell nr))] [nr : u64]
                             [rowid : i64] [rhr : bool] [sid : u64]
                             [e : (Ref SqlExpr)] [out : (Mut SqlResultCell)]) -> bool #:call)

;; Expression affinity & collation metadata lookup over 1- or 2-level column scope.
(define-effect (SelExprMeta [cols : (Ref SqlResultColumns)] [has-cols : bool] [col-hr : bool]
                            [pcols : (Ref SqlResultColumns)] [has-pcols : bool] [pcol-hr : bool]
                            [e : (Ref SqlExpr)]
                            [out-aff : (Mut u8)] [out-coll : (Mut u8)]) -> Unit #:call)

;; Sequential joins (`LEFT` / `NATURAL` / `USING` / TVF / Equi-ON / NL)
(define-effect (SelSeqTakeRight [i : u64] [out-cols : (Mut SqlResultColumns)]
                                [out-rows : (Mut SqlResultRows)]) -> Unit #:call)
(define-effect (SelSeqEvalTvf [lr : u64] [joined : (Ref SqlResultRows)]
                              [joined-cols : (Ref SqlResultColumns)] [fi : (Ref SqlFrom)]
                              [out-elems : (Mut SqlResultRow)]) -> i32 #:call)
(define-effect (SelSeqEvalResOn [lr : u64] [rr : u64] [jsid : u64]
                                [joined : (Ref SqlResultRows)] [right : (Ref SqlResultRows)]
                                [full-cols : (Ref SqlResultColumns)]) -> i32 #:call)
(define-effect (SelSeqBindEquiOn [joined-cols : (Ref SqlResultColumns)]
                                 [right-cols : (Ref SqlResultColumns)]
                                 [fi : (Ref SqlFrom)]
                                 [out-plans : (Mut (Slice EquiKeyPlan 16))]
                                 [out-n-res : (Mut u64)]) -> i32 #:call)
;; side: 0=right-build (seq equi-on), 1=left-probe (seq equi-on),
;;       2=dp-left (equi-l), 3=dp-right (equi-r)
(define-effect (SelSeqEvalHashKeys [side : i32] [build : bool] [row : u64] [sid : u64]
                                   [rs-cols : (Ref SqlResultColumns)]
                                   [rs-rows : (Ref SqlResultRows)]
                                   [ht : (Mut SqlHashJoin)]) -> i32 #:call)

;; Multi-way DP INNER/CROSS join
;; Prepares step `sk`, binds terms, builds `next-cols`, and returns metadata needed for `sql-join-action!`.
;; Returns 0=OK, !=0 on error.
(define-effect (SelDpPrepStep [sk : u64] [joined-mask : u64]
                              [joined-cols : (Ref SqlResultColumns)]
                              [joined-nr : u64]
                              [out-cand : (Mut i32)] [out-rnc : (Mut i32)]
                              [out-tid : (Mut u32)] [out-is-base : (Mut bool)]
                              [out-plan-method : (Mut i32)] [out-fanout : (Mut f64)]
                              [out-source : (Mut SqlJoinSource)] [out-terms : (Mut SqlJoinTerms)]
                              [out-aff-l : (Mut u8)] [out-aff-r : (Mut u8)]
                              [out-idx-coll : (Mut u8)] [out-idx-desc : (Mut bool)]
                              [out-plans : (Mut (Slice EquiKeyPlan 16))]
                              [out-next-cols : (Mut SqlResultColumns)]) -> i32 #:call)
(define-effect (SelDpEvalDriveKey [lr : u64] [lsid : u64] [joined-cols : (Ref SqlResultColumns)]
                                  [joined-rows : (Ref SqlResultRows)]
                                  [out-cell : (Mut SqlResultCell)]) -> i32 #:call)
;; Direct MVCC point lookup for PK_LOOKUP (handled in core_bridge via tx-get-bytes / engine-get-bytes!)
(define-effect (SelDpGetRow [tid : u32] [pk-key : i64] [out-buf : (Mut Bytes)]) -> i32 #:call)
(define-effect (SelDpPkMatchRow [lr : u64] [pk-key : i64]
                                [rec : (Ref (Slice u8 rn))] [rn : u64]
                                [joined-cols : (Ref SqlResultColumns)]
                                [joined-rows : (Ref SqlResultRows)]
                                [next-cols : (Ref SqlResultColumns)]
                                [next-rows : (Mut SqlResultRows)]) -> i32 #:call)
(define-effect (SelDpIdxScanOne [lr : u64] [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                                [joined-cols : (Ref SqlResultColumns)]
                                [joined-rows : (Ref SqlResultRows)]
                                [next-cols : (Ref SqlResultColumns)]
                                [next-rows : (Mut SqlResultRows)]) -> i32 #:call)
(define-effect (SelDpStreamHashScan [ht : (Mut SqlHashJoin)]
                                    [joined-cols : (Ref SqlResultColumns)]
                                    [joined-rows : (Ref SqlResultRows)]
                                    [next-cols : (Ref SqlResultColumns)]
                                    [next-rows : (Mut SqlResultRows)]) -> i32 #:call)
(define-effect (SelDpScanCand [cand : i32] [out-cols : (Mut SqlResultColumns)]
                              [out-rows : (Mut SqlResultRows)]) -> i32 #:call)
(define-effect (SelDpEvalResPair [lr : u64] [rr : u64] [jsid : u64]
                                 [joined-rows : (Ref SqlResultRows)]
                                 [right-rows : (Ref SqlResultRows)]
                                 [next-cols : (Ref SqlResultColumns)]) -> i32 #:call)
(define-effect (SelDpEmptySchema [out-cols : (Mut SqlResultColumns)]) -> Unit #:call)
(define-effect (SelDpEndStep) -> Unit #:call)

;; Post-join SELECT pipeline (remaining WHERE + bound projection/agg/window execution)
(define-effect (SelEvalRemWhere [r : u64] [sid : u64] [joined-cols : (Ref SqlResultColumns)]
                                [joined-rows : (Ref SqlResultRows)]) -> i32 #:call)
(define-effect (SelRunPostBound [joined-cols : (Mut SqlResultColumns)]
                                [joined-rows : (Mut SqlResultRows)]
                                [out-cols : (Mut SqlResultColumns)]
                                [out-rows : (Mut SqlResultRows)]
                                [out-lim-app : (Mut bool)]
                                [single-has-rowid : bool]
                                [limit-is-zero : bool]
                                [row-limit : u64]) -> i32 #:call)

;; View execution effects (replaces `exec-view-source`)
(define-effect (SelViewHasCycle [vname : (Ref (Slice u8 n))] [n : u64]) -> bool #:call)
(define-effect (SelViewExecBody [limit-zero : bool]
                                [out-cols : (Mut SqlResultColumns)]
                                [out-rows : (Mut SqlResultRows)]) -> i32 #:call)

;; Top-level SELECT core FROM-source orchestration effects (replaces `exec-select-core`)
;; `attached-mode`: #t = attached-scope single-table fast paths, #f = unattached fast paths.
;; Returns 1 = handled (check out-err), 0 = fallback, <0 = error code (-rc).
(define-effect (SelCoreFastPath [attached-mode : bool] [out-err : (Mut i32)]) -> i32 #:call)
(define-effect (SelCoreInitSrcs [nf : i32]) -> Unit #:call)
;; `kind`: 0=subq, 1=is-tvf, 2=as-of, 3=tvf-expr, 4=sqlite_master, 5=cte/view/table
(define-effect (SelCoreLoadSrc [i : u64] [kind : i32] [limit-is-zero : bool]
                               [out-single-hr : (Mut bool)]) -> i32 #:call)
(define-effect (SelCoreEmptySchema [jcols : (Mut SqlResultColumns)]) -> Unit #:call)
;; Returns: 0 = run DP join (`out-first`), 1 = any-empty (`jcols` ready), 2 = handled by pipe, <0 = err (-rc)
(define-effect (SelCoreDpSetup [jcols : (Mut SqlResultColumns)] [jrows : (Mut SqlResultRows)]
                               [out-cols : (Mut SqlResultColumns)] [out-rows : (Mut SqlResultRows)]
                               [out-first : (Mut i32)] [out-rem-len : (Mut u64)]) -> i32 #:call)
(define-effect (SelCoreDpFinish [drc : i32] [out-rem-len : (Mut u64)]) -> Unit #:call)
(define-effect (SelCoreSeqSetup [jcols : (Mut SqlResultColumns)] [jrows : (Mut SqlResultRows)]
                                [out-borrowed : (Mut bool)] [out-rem-len : (Mut u64)]) -> i32 #:call)
(define-effect (SelCoreSeqFinish) -> Unit #:call)
(define-effect (SelCorePushWhere) -> u64 #:call)
(define-effect (SelCoreCleanup [mode : i32] [n-srcs : i32]) -> Unit #:call)

;; Subquery expression evaluation effects (replaces `mvcc_ev_subq`)
(define-effect (EvSubqEvalLhs [e : (Ref SqlExpr)] [out-lhs : (Mut SqlResultCell)]
                              [out-aff : (Mut u8)] [out-coll : (Mut u8)]
                              [out-coll-str : (Mut i32)]) -> i32 #:call)
;; Returns 1 = hit (`out-ans`: -1=NULL, 0/1=int), 0 = miss, <0 = error
(define-effect (EvSubqInCache [e : (Ref SqlExpr)] [aff : u8] [coll : u8] [coll-str : i32]
                              [lhs : (Ref SqlResultCell)] [out-ans : (Mut i32)]) -> i32 #:call)
(define-effect (EvSubqExecSelect [e : (Ref SqlExpr)] [early-stop : i32]
                                 [out-cols : (Mut SqlResultColumns)]
                                 [out-rows : (Mut SqlResultRows)]) -> i32 #:call)
;; Returns 1 = handled (`out-has`: 0/1), 0 = fallback, <0 = error
(define-effect (EvSubqExistsProbe [e : (Ref SqlExpr)] [out-has : (Mut i32)]) -> i32 #:call)
;; Returns 1 = hit (`out-val` set), 0 = miss, <0 = error
(define-effect (EvSubqScalarHoist [e : (Ref SqlExpr)] [out-val : (Mut SqlResultCell)]) -> i32 #:call)
(define-effect (EvSubqSetAff [e : (Ref SqlExpr)] [aff : u8]) -> Unit #:call)
(define-effect (EvSubqScalarEarlyStop [e : (Ref SqlExpr)]) -> bool #:call)

(define-fn (sel-empty-cols) -> SqlResultColumns #:inline always
  (SqlResultColumns (vec-into-boxed-slice (vec-new #:types (SqlResultColumn)))))

(define-fn (sel-empty-rows) -> SqlResultRows #:inline always
  (SqlResultRows (vec-new #:types (SqlResultRow))))

(define-fn (sel-err-lit! [code : i32] [msg : Bytes]) -> i32
  #:effects (SelSetError)
  (let-view ([(s n) (bytes-slice msg)])
    (perform SelSetError code s n))
  code)

(define-fn (sel-append-cstr! [dst : (Mut Bytes)] [cs : (Ref CString)]) -> Unit
  (unless (cstring-null? cs)
    (let-view ([(s n) (cstring-view cs)])
      (for-index ([i n]) (bytes-push! dst (slice-ref s i))))))

(define-fn (sel-append-u64! [dst : (Mut Bytes)] [v0 : u64]) -> Unit
  (var [v : u64 v0])
  (let ([digits : (Array u8 24) (array-repeat (trunc u8 0) 24)])
    (var [nd : u64 0])
    (loop ()
      (let ([pos nd])
        (when (and (< pos 24) (or (> v 0) (= pos 0)))
          (array-set! digits pos (trunc u8 (+ 48 (rem v 10))))
          (set! v (/ v 10))
          (set! nd (+ pos 1))
          (recur))))
    (let ([cnt nd])
      (loop ([i : u64 cnt]) #:invariant (<= i cnt)
        (when (> i 0)
          (let ([idx (-! i 1)])
            (when (< idx 24) (bytes-push! dst (array-ref digits idx)))
            (recur idx)))))))

(define-fn (sel-skip-col? [skip : u64] [i : u64]) -> bool #:inline always
  (and (< i 64) (!= (bitand skip (shl (zext u64 1) i)) 0)))

(define-fn (sel-compare-cells [a : (Ref SqlResultCell)] [b : (Ref SqlResultCell)] [coll : u8]) -> i32
  #:effects (SqlCollate)
  (when (and (= (field a tag) 1) (= (field b tag) 1))
    (let ([x (field a i)] [y (field b i)])
      (return (cond [(< x y) -1] [(> x y) 1] [else 0]))))
  (when (and (= (field a tag) 3) (= (field b tag) 3)
             (= (field a subtype) SUBTYPE_ENUM) (= (field b subtype) SUBTYPE_ENUM))
    (let* ([ua (zext u64 (field a i))] [ub (zext u64 (field b i))]
           [ta (shr ua 32)] [tb (shr ub 32)])
      (when (and (!= ta 0) (= ta tb))
        (let ([oa (bitand ua #xFFFFFFFF)] [ob (bitand ub #xFFFFFFFF)])
          (return (cond [(< oa ob) -1] [(> oa ob) 1] [else 0]))))))
  (let-view ([(xs n) (sql-cell-bytes a)] [(ys m) (sql-cell-bytes b)])
    (sql-cmp-fields (field a tag) (field a i) (field a f) xs n
                    (field b tag) (field b i) (field b f) ys m coll)))

(define-fn (sel-hash-feed-row-cols! [ht : (Mut SqlHashJoin)] [row : (Ref SqlResultRow)]
                                    [pairs : (Ref (Slice SqlJoinPair np))] [np : u64]
                                    [build : bool]) -> bool
  (sql-hash-begin! ht build)
  (with-view ([vs row -> values])
    (let-view ([(cs nc) (boxed-slice-view vs)])
      (loop ([k : u64 0]) #:invariant (<= k np)
        (if (< k np)
            (let* ([p (slice-ref pairs k)]
                   [ci-raw (if build (field p right) (field p left))])
              (if (< ci-raw 0)
                  #f
                  (let ([ci (zext u64 ci-raw)])
                    (if (>= ci nc)
                        #f
                        (let-view ([cell (slice-at cs ci)])
                          (let ([ok (let-view ([(bs bl) (sql-cell-bytes cell)])
                                      (sql-hash-key! ht (field cell tag) (field cell i) (field cell f) bs bl))])
                            (if ok (recur (+! k 1)) #f)))))))
            #t)))))

(define-fn (sel-match-columns! [left : (Ref SqlResultColumns)] [right : (Ref SqlResultColumns)]
                               [fi : (Ref SqlFrom)] [bounded : bool] [ignore-hidden : bool]
                               [out : (Mut SqlJoinLayout)]) -> Unit
  (let ([nat (field fi natural)]
        [nu (with-view ([us fi -> using-cols]) (boxed-slice-len us))])
    (when (and (not nat) (= nu 0))
      (mut-set! out (SqlJoinLayout (array-repeat (SqlJoinPair 0 0 0 0 0) 32) 0 0 0 -1 -1 #t))
      (return))
    (var [names : SqlJoinNames (sql-join-names)])
    (with-view ([lv left -> values])
      (let-view ([(cs nl) (boxed-slice-view lv)])
        (for-index ([i nl])
          (let-view ([c (slice-at cs i)])
            (let ([hide (and ignore-hidden (field c hidden))])
              (with-view ([nm c -> name] [tb c -> table])
                (let ([has-n (and (not hide) (not (cstring-null? nm)))]
                      [has-t (not (cstring-null? tb))])
                  (let-view ([(ns nn) (cstring-view nm)] [(ts tn) (cstring-view tb)])
                    (let ([nl2 (if has-n nn 0)] [tl2 (if has-t tn 0)])
                      (let-view ([ns2 (sub-slice ns 0 nl2)] [ts2 (sub-slice ts 0 tl2)])
                        (sql-join-column! names #f ns2 nl2 has-n ts2 tl2 has-t
                                          (field c affinity) (field c collation))))))))))))
    (with-view ([rv right -> values])
      (let-view ([(cs nr) (boxed-slice-view rv)])
        (for-index ([i nr])
          (let-view ([c (slice-at cs i)])
            (let ([hide (and ignore-hidden (field c hidden))])
              (with-view ([nm c -> name] [tb c -> table])
                (let ([has-n (and (not hide) (not (cstring-null? nm)))]
                      [has-t (not (cstring-null? tb))])
                  (let-view ([(ns nn) (cstring-view nm)] [(ts tn) (cstring-view tb)])
                    (let ([nl2 (if has-n nn 0)] [tl2 (if has-t tn 0)])
                      (let-view ([ns2 (sub-slice ns 0 nl2)] [ts2 (sub-slice ts 0 tl2)])
                        (sql-join-column! names #t ns2 nl2 has-n ts2 tl2 has-t
                                          (field c affinity) (field c collation))))))))))))
    (unless nat
      (with-view ([us fi -> using-cols])
        (let-view ([(uxs un) (boxed-slice-view us)])
          (for-index ([u un])
            (let-view ([uc (slice-at uxs u)])
              (let-view ([(s l) (cstring-view uc)])
                (sql-join-using! names s l)))))))
    (sql-join-layout! names nat bounded -1 out)))

;; ============================================================================
;; Pure-Bedrock Expression, Hash-Key, Predicate, Ordering & Window Helpers
;; ============================================================================

(define-fn (sel-eval-outer-expr! [e : (Ref SqlExpr)] [out : (Mut SqlResultCell)]) -> i32
  #:effects (SelEvalExpr)
  (let ([ec (sel-empty-cols)]
        [er (vec-new #:types (SqlResultCell))]
        [ar (sql-result-row-new 0)])
    (let-view ([(rs rn) (vec-slice er)])
      (perform SelEvalExpr ec #f #f #f rs rn 0 #f 0
                           ec #f #f #f rs rn 0 #f 0
                           0 ar #f ar e #f out))))

(define-fn (sql-sel-eval-limit-offset! [want-lim : bool] [has-lim : bool] [lim-expr : (Ref SqlExpr)]
                                       [want-off : bool] [has-off : bool] [off-expr : (Ref SqlExpr)]
                                       [out-lim : (Mut i64)] [out-off : (Mut i64)]) -> i32
  #:effects (SelEvalExpr)
  (when (and want-lim has-lim)
    (var [lv : SqlResultCell (sql-null-cell)])
    (let ([rc (sel-eval-outer-expr! lim-expr lv)])
      (when (!= rc SEL_OK) (return rc))
      (when (!= (field lv tag) 5) (mut-set! out-lim (sql-cell-integer lv)))))
  (when (and want-off has-off)
    (var [ov : SqlResultCell (sql-null-cell)])
    (let ([rc (sel-eval-outer-expr! off-expr ov)])
      (when (!= rc SEL_OK) (return rc))
      (when (!= (field ov tag) 5) (mut-set! out-off (sql-cell-integer ov)))))
  SEL_OK)

(define-fn (sql-sel-eval-where-list! [cols : (Ref SqlResultColumns)]
                                     [rows : (Ref SqlResultRows)] [r : u64] [sid : u64]
                                     [preds : (Ref (Slice (OptionalBox SqlExpr) np))] [np : u64]) -> i32
  #:effects (SelEvalWhere)
  (let ([ar (sql-result-row-new 0)])
    (with-view ([rs rows -> rows])
      (let-view ([(rxs rn) (vec-slice rs)])
        (when (>= r rn) (return 1))
        (let-view ([row (slice-at rxs r)])
          (with-view ([vs row -> values])
            (let-view ([(cs cn) (boxed-slice-view vs)])
              (for-index ([i np])
                (let-view ([pb (slice-at preds i)])
                  (let-view ([(ps pn) (optional-box-view pb)])
                    (when (> pn 0)
                      (let-view ([pe (slice-at ps 0)])
                        (let ([ok (perform SelEvalWhere cols #t #f #t cs cn (field row rowid) (field row has-rowid) sid 0 ar pe)])
                          (when (<= ok 0) (return ok))))))))))))))
  1)

(define-fn (sel-build-pair-buf! [joined : (Ref SqlResultRows)] [lr : u64]
                                [right : (Ref SqlResultRows)] [rr : u64]
                                [use-tvf : bool] [tvf-cell : (Ref SqlResultCell)]
                                [comb : (Mut (Vec SqlResultCell))]) -> Unit
  (with-view ([jrs joined -> rows])
    (let-view ([(jxs jn) (vec-slice jrs)])
      (when (< lr jn)
        (let-view ([lrow (slice-at jxs lr)])
          (with-view ([lvs lrow -> values])
            (let-view ([(lcs lcn) (boxed-slice-view lvs)])
              (for-index ([k lcn])
                (let-view ([c (slice-at lcs k)]) (vec-push! comb (sql-cell-clone c))))))))))
  (if use-tvf
      (vec-push! comb (sql-cell-clone tvf-cell))
      (with-view ([rrs right -> rows])
        (let-view ([(rxs rn) (vec-slice rrs)])
          (when (< rr rn)
            (let-view ([rrow (slice-at rxs rr)])
              (with-view ([rvs rrow -> values])
                (let-view ([(rcs rcn) (boxed-slice-view rvs)])
                  (for-index ([k rcn])
                    (let-view ([c (slice-at rcs k)]) (vec-push! comb (sql-cell-clone c))))))))))))

(define-fn (sql-sel-eval-pair-where-list! [joined : (Ref SqlResultRows)] [lr : u64]
                                          [right : (Ref SqlResultRows)] [rr : u64]
                                          [fcols : (Ref SqlResultColumns)] [sid : u64]
                                          [preds : (Ref (Slice (OptionalBox SqlExpr) np))] [np : u64]) -> i32
  #:effects (SelEvalWhere)
  (let ([null-c (sql-null-cell)]
        [ar (sql-result-row-new 0)])
    (var [comb : (Vec SqlResultCell) (vec-new #:types (SqlResultCell))])
    (sel-build-pair-buf! joined lr right rr #f null-c comb)
    (let-view ([(cs cn) (vec-slice comb)])
      (for-index ([i np])
        (let-view ([pb (slice-at preds i)])
          (let-view ([(ps pn) (optional-box-view pb)])
            (when (> pn 0)
              (let-view ([pe (slice-at ps 0)])
                (let ([ok (perform SelEvalWhere fcols #t #f #t cs cn 0 #f sid 0 ar pe)])
                  (when (<= ok 0) (return ok))))))))))
  1)

(define-fn (sel-eval-on-expr! [joined : (Ref SqlResultRows)] [lr : u64]
                              [right : (Ref SqlResultRows)] [rr : u64]
                              [use-tvf : bool] [tvf-cell : (Ref SqlResultCell)]
                              [fcols : (Ref SqlResultColumns)] [sid : u64]
                              [fi : (Ref SqlFrom)]) -> i32
  #:effects (SelEvalWhere)
  (let ([ar (sql-result-row-new 0)])
    (with-view ([ob fi -> on-expr])
      (let-view ([(os on) (optional-box-view ob)])
        (if (= on 0)
            1
            (let-view ([oe (slice-at os 0)])
              (var [comb : (Vec SqlResultCell) (vec-new #:types (SqlResultCell))])
              (sel-build-pair-buf! joined lr right rr use-tvf tvf-cell comb)
              (let-view ([(cs cn) (vec-slice comb)])
                (perform SelEvalWhere fcols #t #f #t cs cn 0 #f sid 0 ar oe))))))))

(define-fn (sql-sel-eval-hash-keys! [cols : (Ref SqlResultColumns)]
                                    [rows : (Ref SqlResultRows)] [r : u64] [sid : u64]
                                    [exprs : (Ref (Slice (OptionalBox SqlExpr) ne))] [ne : u64]
                                    [build : bool] [ht : (Mut SqlHashJoin)]) -> i32
  #:effects (SelEvalExpr SqlCollate)
  (sql-hash-begin! ht build)
  (let ([ec (sel-empty-cols)]
        [er (vec-new #:types (SqlResultCell))]
        [ar (sql-result-row-new 0)])
    (var [valid : bool #t])
    (with-view ([rs rows -> rows])
      (let-view ([(rxs rn) (vec-slice rs)])
        (when (>= r rn) (return 0))
        (let-view ([row (slice-at rxs r)])
          (with-view ([vs row -> values])
            (let-view ([(cs cn) (boxed-slice-view vs)] [(ers ern) (vec-slice er)])
              (for-index ([k ne])
                (when (or build valid)
                  (let-view ([eb (slice-at exprs k)])
                    (let-view ([(es en) (optional-box-view eb)])
                      (if (= en 0)
                          (set! valid #f)
                          (let-view ([e (slice-at es 0)])
                            (var [v : SqlResultCell (sql-null-cell)])
                            (let ([rc (perform SelEvalExpr cols #t #f #t cs cn (field row rowid) (field row has-rowid) sid
                                                           ec #f #f #f ers ern 0 #f 0 0 ar #f ar e #t v)])
                              (when (!= rc SEL_OK) (return (- 0 rc)))
                              (let ([kok (let-view ([(bs bl) (sql-cell-bytes v)])
                                           (sql-hash-key! ht (field v tag) (field v i) (field v f) bs bl))])
                                (unless kok (set! valid #f)))))))))))))))
    (if valid 1 0)))

(define-fn (sql-sel-eval-drive-key! [cols : (Ref SqlResultColumns)]
                                    [rows : (Ref SqlResultRows)] [lr : u64] [sid : u64]
                                    [e : (Ref SqlExpr)] [out : (Mut SqlResultCell)]) -> i32
  #:effects (SelEvalExpr)
  (let ([ec (sel-empty-cols)]
        [er (vec-new #:types (SqlResultCell))]
        [ar (sql-result-row-new 0)])
    (with-view ([rs rows -> rows])
      (let-view ([(rxs rn) (vec-slice rs)])
        (when (>= lr rn) (return SEL_OK))
        (let-view ([row (slice-at rxs lr)])
          (with-view ([vs row -> values])
            (let-view ([(cs cn) (boxed-slice-view vs)] [(ers ern) (vec-slice er)])
              (perform SelEvalExpr cols #t #f #t cs cn (field row rowid) (field row has-rowid) sid
                                   ec #f #f #f ers ern 0 #f 0 0 ar #f ar e #t out))))))))

;; ============================================================================
;; 1. Standalone `VALUES (...), (...)` (`select.brk:370-388`)
;; ============================================================================

(define-fn (sql-sel-exec-values! [c : (Ref SqlCore)]
                                 [out-cols : (Mut SqlResultColumns)]
                                 [out-rows : (Mut SqlResultRows)]) -> i32
  #:effects (SelEvalExpr SelExprMeta)
  (let ([nrows (with-view ([vr c -> val-rows]) (boxed-slice-len vr))]
        [ncols (with-view ([vr c -> val-rows])
                 (let-view ([(rs rn) (boxed-slice-view vr)])
                   (if (> rn 0)
                       (let-view ([r0 (slice-at rs 0)]) (boxed-slice-len r0))
                       0)))]
        [ec (sel-empty-cols)])
    (sql-columns-init! out-cols ncols)
    (for-index ([i ncols])
      (let ([nm (bytes-empty)])
        (bytes-append-lit! nm "column")
        (sel-append-u64! nm (+ i 1))
        (with-view #:mut ([cv out-cols -> values])
          (let-view #:mut ([(cs cn) (boxed-slice-mut-view cv)])
            (let-view ([(ns nn) (bytes-slice nm)])
              (ignore (sql-column-name! cs cn i ns nn #t)))))))
    (when (> nrows 8) (sql-results-reserve! out-rows nrows))
    (for-index ([r nrows])
      (let ([cells (vec-with-cap #:types (SqlResultCell) ncols)])
        (with-view ([vr c -> val-rows])
          (let-view ([(rs rn) (boxed-slice-view vr)])
            (when (< r rn)
              (let-view ([rr (slice-at rs r)])
                (let-view ([(es en) (boxed-slice-view rr)])
                  (for-index ([j ncols])
                    (if (< j en)
                        (let-view ([eb (slice-at es j)])
                          (let-view ([(exs exn) (optional-box-view eb)])
                            (if (= exn 0)
                                (vec-push! cells (sql-null-cell))
                                (let-view ([e (slice-at exs 0)])
                                  (var [cell : SqlResultCell (sql-null-cell)])
                                  (let ([rc (sel-eval-outer-expr! e cell)])
                                    (when (!= rc SEL_OK)
                                      (sql-columns-drop! out-cols)
                                      (sql-results-drop! out-rows)
                                      (return rc)))
                                  (when (= r 0)
                                    (var [aff : u8 0])
                                    (var [coll : u8 0])
                                    (perform SelExprMeta ec #f #f ec #f #f e aff coll)
                                    (with-view #:mut ([cv out-cols -> values])
                                      (let-view #:mut ([(cs cn) (boxed-slice-mut-view cv)])
                                        (when (< j cn)
                                          (let-view #:mut ([col (slice-at cs j)])
                                            (set-field! col affinity aff)
                                            (set-field! col collation coll))))))
                                  (vec-push! cells cell)))))
                        (vec-push! cells (sql-null-cell)))))))))
        (var [row : SqlResultRow (SqlResultRow (vec-into-boxed-slice cells) (zext i64 (+ r 1)) #f)])
        (sql-results-push! out-rows row)))
    SEL_OK))

;; ============================================================================
;; 2. Sequential Joins: LEFT / NATURAL / USING / Lateral-TVF / Equi-ON / NL
;;    (`select.brk:1486-1727`)
;; ============================================================================

(define-fn (sql-sel-exec-seq-joins! [c : (Ref SqlCore)]
                                    [joined-cols : (Mut SqlResultColumns)]
                                    [joined-rows : (Mut SqlResultRows)]) -> i32
  #:effects (SelSetError SelCheckInterrupt SelAllocScopeId SelEvalWhere
             SelSeqTakeRight SelSeqEvalTvf SelSeqEvalResOn SelSeqBindEquiOn SelSeqEvalHashKeys SqlCollate)
  (let ([nf (with-view ([fs c -> from]) (boxed-slice-len fs))])
    (when (<= nf 1) (return SEL_OK))
    (loop ([i : u64 1]) #:invariant (<= i nf)
      (when (>= i nf) (return SEL_OK))
      (var [right-cols : SqlResultColumns (sel-empty-cols)])
      (var [right-rows : SqlResultRows (sel-empty-rows)])
      (perform SelSeqTakeRight i right-cols right-rows)
      (let ([jsid (perform SelAllocScopeId)])
        (with-view ([fs c -> from])
          (let-view ([(fxs fn) (boxed-slice-view fs)])
            (when (>= i fn) (return SEL_CORRUPT))
            (let-view ([fi (slice-at fxs i)])
              (var [layout : SqlJoinLayout
                     (SqlJoinLayout (array-repeat (SqlJoinPair 0 0 0 0 0) 32) 0 0 0 -1 -1 #t)])
              (sel-match-columns! joined-cols right-cols fi #t #t layout)
              (when (>= (field layout missing) 0)
                (let ([b (bytes-empty)] [mi (zext u64 (field layout missing))])
                  (bytes-append-lit! b "cannot join using column ")
                  (with-view ([us fi -> using-cols])
                    (let-view ([(uxs un) (boxed-slice-view us)])
                      (when (< mi un)
                        (let-view ([uc (slice-at uxs mi)]) (sel-append-cstr! b uc)))))
                  (return (sel-err-lit! SEL_ERROR b))))
              (let* ([lnc (with-view ([lv joined-cols -> values]) (boxed-slice-len lv))]
                     [rnc (with-view ([rv right-cols -> values]) (boxed-slice-len rv))]
                     [full-nc (+ lnc rnc)]
                     [omit (zext u64 (if (< (field layout omitted) 0) 0 (field layout omitted)))]
                     [out-nc (if (>= full-nc omit) (- full-nc omit) 0)]
                     [n-match (min (zext u64 (if (< (field layout count) 0) 0 (field layout count))) 32)]
                     [skip (field layout skip)]
                     [is-left (= (field fi join-kind) JOIN_LEFT)]
                     [has-on (not (box-empty? (field fi on-expr)))]
                     [has-tvf (not (box-empty? (field fi tvf-expr)))]
                     [jnr (with-view ([jr joined-rows -> rows]) (vec-len jr))]
                     [rnr (with-view ([rr right-rows -> rows]) (vec-len rr))])
                (var [full-cols : SqlResultColumns (sel-empty-cols)])
                (sql-columns-init! full-cols full-nc)
                (with-view #:mut ([fv full-cols -> values])
                  (with-view ([lv joined-cols -> values] [rv right-cols -> values])
                    (let-view #:mut ([(ds dn) (boxed-slice-mut-view fv)])
                      (let-view ([(ls ln) (boxed-slice-view lv)] [(rs rn) (boxed-slice-view rv)])
                        (ignore (sql-columns-copy! ds dn 0 ls ln 0))
                        (ignore (sql-columns-copy! ds dn ln rs rn 0))))))
                (var [next-cols : SqlResultColumns (sel-empty-cols)])
                (var [next-rows : SqlResultRows (sel-empty-rows)])
                (sql-columns-init! next-cols out-nc)
                (with-view #:mut ([nv next-cols -> values])
                  (with-view ([lv joined-cols -> values] [rv right-cols -> values])
                    (let-view #:mut ([(ds dn) (boxed-slice-mut-view nv)])
                      (let-view ([(ls ln) (boxed-slice-view lv)] [(rs rn) (boxed-slice-view rv)])
                        (ignore (sql-columns-copy! ds dn 0 ls ln 0))
                        (ignore (sql-columns-copy! ds dn ln rs rn skip))))))
                (var [used-hash : bool #f])
                (var [rc : i32 SEL_OK])
                (let ([null-cell (sql-null-cell)])
                  ;; Path 0: Lateral table-valued function join (`FROM t, unnest(t.arr)`)
                  (when has-tvf
                    (set! used-hash #t)
                    (for-index ([lr jnr])
                      (when (= rc SEL_OK)
                        (when (and (= (bitand lr 63) 0) (perform SelCheckInterrupt))
                          (set! rc SEL_ERROR))
                        (when (= rc SEL_OK)
                          (var [elems : SqlResultRow (sql-result-row-new 0)])
                          (let ([erc (perform SelSeqEvalTvf lr joined-rows joined-cols fi elems)])
                            (if (!= erc SEL_OK)
                                (set! rc erc)
                                (let ([keep-r0 (not (sel-skip-col? skip 0))])
                                  (var [matched : bool #f])
                                  (with-view ([ev elems -> values])
                                    (let-view ([(es en) (boxed-slice-view ev)])
                                      (for-index ([ei en])
                                        (when (= rc SEL_OK)
                                          (let-view ([ec (slice-at es ei)])
                                            (var [ok : i32 1])
                                            (when has-on
                                              (set! ok (sel-eval-on-expr! joined-rows lr right-rows 0 #t ec full-cols jsid fi))
                                              (when (< ok 0) (set! rc (- 0 ok))))
                                            (when (and (= rc SEL_OK) (> ok 0))
                                              (set! matched #t)
                                              (let ([cells (vec-with-cap #:types (SqlResultCell) out-nc)])
                                                (with-view ([jrs joined-rows -> rows])
                                                  (let-view ([(jxs jn) (vec-slice jrs)])
                                                    (when (< lr jn)
                                                      (let-view ([lrow (slice-at jxs lr)])
                                                        (with-view ([lvs lrow -> values])
                                                          (let-view ([(lcs lcn) (boxed-slice-view lvs)])
                                                            (for-index ([k (min lnc lcn)])
                                                              (let-view ([lc (slice-at lcs k)])
                                                                (vec-push! cells (sql-cell-clone lc))))))))))
                                                (when keep-r0 (vec-push! cells (sql-cell-clone ec)))
                                                (var [out-r : SqlResultRow (SqlResultRow (vec-into-boxed-slice cells) 0 #f)])
                                                (sql-results-push! next-rows out-r))))))))
                                  (when (and (= rc SEL_OK) (not matched) is-left)
                                    (let ([cells (vec-with-cap #:types (SqlResultCell) out-nc)])
                                      (with-view ([jrs joined-rows -> rows])
                                        (let-view ([(jxs jn) (vec-slice jrs)])
                                          (when (< lr jn)
                                            (let-view ([lrow (slice-at jxs lr)])
                                              (with-view ([lvs lrow -> values])
                                                (let-view ([(lcs lcn) (boxed-slice-view lvs)])
                                                  (for-index ([k (min lnc lcn)])
                                                    (let-view ([lc (slice-at lcs k)])
                                                      (vec-push! cells (sql-cell-clone lc))))))))))
                                      (when keep-r0 (vec-push! cells (sql-null-cell)))
                                      (var [out-r : SqlResultRow (SqlResultRow (vec-into-boxed-slice cells) 0 #f)])
                                      (sql-results-push! next-rows out-r))))))))))
                  ;; Fast path A: Hash join for NATURAL / USING (`n-match > 0`)
                  (when (and (= rc SEL_OK) (not used-hash) (> n-match 0) (> jnr 0) (> rnr 0))
                    (set! used-hash #t)
                    (var [ht : SqlHashJoin
                           (with-view ([ps layout -> pairs array-slice])
                             (let-view ([psub (sub-slice ps 0 n-match)])
                               (sql-hash-join-pairs psub n-match rnr)))])
                    (with-view ([rrs right-rows -> rows])
                      (let-view ([(rxs rn) (vec-slice rrs)])
                        (loop ([idx : u64 rn]) #:invariant (<= idx rn)
                          (when (> idx 0)
                            (let ([r (-! idx 1)])
                              (let-view ([rrow (slice-at rxs r)])
                                (with-view ([ps layout -> pairs array-slice])
                                  (let-view ([psub (sub-slice ps 0 n-match)])
                                    (when (sel-hash-feed-row-cols! ht rrow psub n-match #t)
                                      (ignore (sql-hash-store! ht r)))))))
                            (recur (-! idx 1))))))
                    (for-index ([lr jnr])
                      (when (= rc SEL_OK)
                        (when (and (= (bitand lr 63) 0) (perform SelCheckInterrupt))
                          (set! rc SEL_ERROR))
                        (when (= rc SEL_OK)
                          (var [matched : bool #f])
                          (let ([pok (with-view ([jrs joined-rows -> rows])
                                       (let-view ([(jxs jn) (vec-slice jrs)])
                                         (and (< lr jn)
                                              (let-view ([lrow (slice-at jxs lr)])
                                                (with-view ([ps layout -> pairs array-slice])
                                                  (let-view ([psub (sub-slice ps 0 n-match)])
                                                    (sel-hash-feed-row-cols! ht lrow psub n-match #f)))))))])
                            (when pok
                              (loop ()
                                (when (= rc SEL_OK)
                                  (let ([br (sql-hash-next! ht)])
                                    (when (>= br 0)
                                      (let ([rr (zext u64 br)])
                                        (var [ok : i32 1])
                                        (when has-on
                                          (set! ok (sel-eval-on-expr! joined-rows lr right-rows rr #f null-cell full-cols jsid fi))
                                          (when (< ok 0) (set! rc (- 0 ok))))
                                        (when (and (= rc SEL_OK) (> ok 0))
                                          (set! matched #t)
                                          (ignore (sql-results-push-pair! next-rows joined-rows lr right-rows rr #f rnc skip))))
                                      (recur)))))))
                          (when (and (= rc SEL_OK) (not matched) is-left)
                            (ignore (sql-results-push-pair! next-rows joined-rows lr right-rows 0 #t rnc skip)))))))
                  ;; Fast path B: Hash join for equi-ON joins
                  (when (and (= rc SEL_OK) (not used-hash) has-on (> jnr 0) (> rnr 0))
                    (var [plans : (Array EquiKeyPlan 16) (array-repeat (EquiKeyPlan 0 0 0) 16)])
                    (var [n-res : u64 0])
                    (let ([n-equi-i32 (let-view #:mut ([ps (array-slice plans)])
                                        (perform SelSeqBindEquiOn joined-cols right-cols fi ps n-res))])
                      (when (> n-equi-i32 0)
                        (set! used-hash #t)
                        (let ([n-equi (min (zext u64 n-equi-i32) 16)]
                              [bsid (perform SelAllocScopeId)]
                              [psid (perform SelAllocScopeId)])
                          (var [ht : SqlHashJoin
                                 (let-view ([ps (array-slice plans)])
                                   (let-view ([psub (sub-slice ps 0 n-equi)])
                                     (sql-hash-join-new psub n-equi #f rnr)))])
                          (loop ([idx : u64 rnr]) #:invariant (<= idx rnr)
                            (when (and (> idx 0) (= rc SEL_OK))
                              (let* ([r (-! idx 1)]
                                     [hk (perform SelSeqEvalHashKeys 0 #t r bsid right-cols right-rows ht)])
                                (cond
                                  [(< hk 0) (set! rc (- 0 hk))]
                                  [(> hk 0) (ignore (sql-hash-store! ht r))]
                                  [else (void)]))
                              (recur (-! idx 1))))
                          (for-index ([lr jnr])
                            (when (= rc SEL_OK)
                              (when (and (= (bitand lr 63) 0) (perform SelCheckInterrupt))
                                (set! rc SEL_ERROR))
                              (when (= rc SEL_OK)
                                (var [matched : bool #f])
                                (let ([pk (perform SelSeqEvalHashKeys 1 #f lr psid joined-cols joined-rows ht)])
                                  (cond
                                    [(< pk 0) (set! rc (- 0 pk))]
                                    [(> pk 0)
                                     (loop ()
                                       (when (= rc SEL_OK)
                                         (let ([br (sql-hash-next! ht)])
                                           (when (>= br 0)
                                             (let ([rr (zext u64 br)])
                                               (var [ok : i32 1])
                                               (when (> n-res 0)
                                                 (set! ok (perform SelSeqEvalResOn lr rr jsid joined-rows right-rows full-cols))
                                                 (when (< ok 0) (set! rc (- 0 ok))))
                                               (when (and (= rc SEL_OK) (> ok 0))
                                                 (set! matched #t)
                                                 (ignore (sql-results-push-pair! next-rows joined-rows lr right-rows rr #f rnc skip))))
                                             (recur)))))]
                                    [else (void)]))
                                (when (and (= rc SEL_OK) (not matched) is-left)
                                  (ignore (sql-results-push-pair! next-rows joined-rows lr right-rows 0 #t rnc skip))))))))))
                  ;; Fallback: Nested-loop join
                  (when (and (= rc SEL_OK) (not used-hash))
                    (for-index ([lr jnr])
                      (when (= rc SEL_OK)
                        (when (and (= (bitand lr 63) 0) (perform SelCheckInterrupt))
                          (set! rc SEL_ERROR))
                        (when (= rc SEL_OK)
                          (var [matched : bool #f])
                          (for-index ([rr rnr])
                            (when (= rc SEL_OK)
                              (var [ok : i32 1])
                              (when (> n-match 0)
                                (with-view ([jrs joined-rows -> rows] [rrs right-rows -> rows]
                                            [ps layout -> pairs array-slice])
                                  (let-view ([(jxs jn) (vec-slice jrs)] [(rxs rn) (vec-slice rrs)])
                                    (when (and (< lr jn) (< rr rn))
                                      (let-view ([lrow (slice-at jxs lr)] [rrow (slice-at rxs rr)])
                                        (with-view ([lvs lrow -> values] [rvs rrow -> values])
                                          (let-view ([(lcs lcn) (boxed-slice-view lvs)]
                                                     [(rcs rcn) (boxed-slice-view rvs)])
                                            (loop ([m : u64 0]) #:invariant (<= m n-match)
                                              (when (and (< m n-match) (> ok 0))
                                                (let* ([p (slice-ref ps m)]
                                                       [li-r (field p left)] [ri-r (field p right)])
                                                  (if (or (< li-r 0) (< ri-r 0))
                                                      (set! ok 0)
                                                      (let ([li (zext u64 li-r)] [ri (zext u64 ri-r)])
                                                        (if (or (>= li lcn) (>= ri rcn))
                                                            (set! ok 0)
                                                            (let-view ([lc (slice-at lcs li)] [rcell (slice-at rcs ri)])
                                                              (when (or (= (field lc tag) 5) (= (field rcell tag) 5)
                                                                        (!= (sel-compare-cells lc rcell (field p coll)) 0))
                                                                (set! ok 0)))))))
                                                (recur (+! m 1)))))))))))
                              (when (and (> ok 0) has-on)
                                (set! ok (sel-eval-on-expr! joined-rows lr right-rows rr #f null-cell full-cols jsid fi))
                                (when (< ok 0) (set! rc (- 0 ok))))
                              (when (and (= rc SEL_OK) (> ok 0))
                                (set! matched #t)
                                (ignore (sql-results-push-pair! next-rows joined-rows lr right-rows rr #f rnc skip)))))
                          (when (and (= rc SEL_OK) (not matched) is-left)
                            (ignore (sql-results-push-pair! next-rows joined-rows lr right-rows 0 #t rnc skip))))))))
                (mut-set! joined-cols next-cols)
                (mut-set! joined-rows next-rows)
                (when (!= rc SEL_OK) (return rc)))))))
      (recur (+! i 1)))))

;; ============================================================================
;; 3. Selinger DP Multi-Way INNER/CROSS Join Executor (`select.brk:901-1406`)
;; ============================================================================

(define-fn (sql-sel-exec-dp-joins! [nf : u64] [first-idx : i32]
                                   [joined-cols : (Mut SqlResultColumns)]
                                   [joined-rows : (Mut SqlResultRows)]) -> i32
  #:effects (SelSetError SelAllocScopeId SelDpPrepStep SelDpEvalDriveKey SelDpGetRow SelDpPkMatchRow
             SelDpIdxScanOne SelDpStreamHashScan SelDpScanCand SelDpEvalResPair
             SelDpEmptySchema SelDpEndStep SelSeqEvalHashKeys SqlCollate)
  (when (or (<= nf 1) (> nf 64)) (return SEL_OK))
  (var [join-order : (Array i32 64) (array-repeat 0 64)])
  (var [order-widths : (Array i32 64) (array-repeat 0 64)])
  (array-set! join-order 0 first-idx)
  (array-set! order-widths 0 (trunc i32 (with-view ([jv joined-cols -> values]) (boxed-slice-len jv))))
  (var [n-joined : u64 1])
  (var [joined-mask : u64 (if (and (>= first-idx 0) (< first-idx 64)) (shl (zext u64 1) (zext u64 first-idx)) 0)])
  (var [rc : i32 SEL_OK])
  (loop ([sk : u64 1]) #:invariant (<= sk nf)
    (let ([jnr (with-view ([jr joined-rows -> rows]) (vec-len jr))])
      (when (and (< sk nf) (> jnr 0) (= rc SEL_OK))
        (var [cand : i32 0])
        (var [rnc-i32 : i32 0])
        (var [tid : u32 0])
        (var [is-base : bool #f])
        (var [plan-method : i32 0])
        (var [fanout : f64 -1.0])
        (var [source : SqlJoinSource (SqlJoinSource 0 0 0.0 #f)])
        (var [terms : SqlJoinTerms (SqlJoinTerms (array-repeat 0 16) (array-repeat #f 16) 0 -1 0 0)])
        (var [aff-l : u8 0])
        (var [aff-r : u8 0])
        (var [idx-coll : u8 0])
        (var [idx-desc : bool #f])
        (var [plans : (Array EquiKeyPlan 16) (array-repeat (EquiKeyPlan 0 0 0) 16)])
        (var [next-cols : SqlResultColumns (sel-empty-cols)])
        (var [next-rows : SqlResultRows (sel-empty-rows)])
        (let ([prc (let-view #:mut ([ps (array-slice plans)])
                     (perform SelDpPrepStep sk joined-mask joined-cols jnr
                              cand rnc-i32 tid is-base plan-method fanout source terms
                              aff-l aff-r idx-coll idx-desc ps next-cols))]
              [lsid (perform SelAllocScopeId)]
              [jsid (perform SelAllocScopeId)]
              [bsid (perform SelAllocScopeId)]
              [psid (perform SelAllocScopeId)])
          (if (!= prc SEL_OK)
              (set! rc prc)
              (begin
                (var [action : SqlJoinAction (SqlJoinAction 0 #f #f)])
                (sql-join-action! action source terms plan-method is-base fanout jnr 0.0 #f)
                (let ([meth (field action method)]
                      [n-equi (min (zext u64 (if (< (field terms count) 0) 0 (field terms count))) 16)]
                      [n-res (zext u64 (if (< (field terms residual) 0) 0 (field terms residual)))]
                      [rnc (zext u64 (if (< rnc-i32 0) 0 rnc-i32))])
                  (cond
                    ;; Path 1: Direct B+Tree IPK Nested-Loop Lookup
                    [(= meth PK_LOOKUP)
                     (var [rec-buf : Bytes (bytes-empty)])
                     (for-index ([lr jnr])
                       (when (= rc SEL_OK)
                         (var [kv : SqlResultCell (sql-null-cell)])
                         (let ([krc (perform SelDpEvalDriveKey lr lsid joined-cols joined-rows kv)])
                           (if (!= krc SEL_OK)
                               (set! rc krc)
                               (when (!= (field kv tag) 5)
                                 (let ([pk-res (let-view ([(ks kn) (sql-cell-bytes kv)])
                                                 (let ([bc (BvCell (field kv tag) 0 0 0
                                                                   (bv-num-of (field kv tag) (field kv i) (field kv f))
                                                                   0 kn)])
                                                   (bv-value-to-exact-pk bc aff-l ks kn)))])
                                   (when (field pk-res ok)
                                     (bytes-clear! rec-buf)
                                     (let ([grc (perform SelDpGetRow tid (field pk-res val) rec-buf)])
                                       (cond
                                         [(< grc 0)
                                          (set! rc (sel-err-lit! SEL_ERROR (bytes-lit "table lookup error")))]
                                         [(= grc 1)
                                          (let ([mrc (let-view ([(rs rn) (bytes-slice rec-buf)])
                                                       (perform SelDpPkMatchRow lr (field pk-res val) rs rn
                                                                joined-cols joined-rows next-cols next-rows))])
                                            (when (!= mrc SEL_OK) (set! rc mrc)))]
                                         [else (void)])))))))))]
                    ;; Path 2: Secondary-Index Nested-Loop Join
                    [(= meth INDEX_LOOKUP)
                     (var [lo-k : SqlIndexKey (SqlIndexKey (array-repeat (trunc u8 0) 256) (bytes-empty) 0)])
                     (var [hi-k : SqlIndexKey (SqlIndexKey (array-repeat (trunc u8 0) 256) (bytes-empty) 0)])
                     (for-index ([lr jnr])
                       (when (= rc SEL_OK)
                         (var [kv : SqlResultCell (sql-null-cell)])
                         (let ([krc (perform SelDpEvalDriveKey lr lsid joined-cols joined-rows kv)])
                           (if (!= krc SEL_OK)
                               (set! rc krc)
                               (when (!= (field kv tag) 5)
                                 (index-key-truncate! lo-k 0)
                                 (index-key-truncate! hi-k 0)
                                 (let ([bok (if (and (= (field kv tag) 3) (= (field kv subtype) SUBTYPE_ENUM))
                                                (and (index-key-enum! lo-k (field kv i) idx-desc)
                                                     (index-key-enum! hi-k (field kv i) idx-desc)
                                                     (index-key-ff9! hi-k))
                                                (let-view ([(ks kn) (sql-cell-bytes kv)])
                                                  (sql-join-bounds! lo-k hi-k (field kv tag) (field kv i) (field kv f)
                                                                    ks kn aff-l aff-r idx-coll idx-desc)))])
                                   (if (not bok)
                                       (set! rc (sel-err-lit! SEL_TOOBIG (bytes-lit "index key too large")))
                                       (let ([lob (index-key-bytes lo-k)] [hib (index-key-bytes hi-k)])
                                         (let ([src (perform SelDpIdxScanOne lr lob hib
                                                             joined-cols joined-rows next-cols next-rows)])
                                           (when (!= src SEL_OK) (set! rc src)))))))))))]
                    ;; Path 3: Streaming Equi-Join Hash-Probe
                    [(field action stream)
                     (var [ht : SqlHashJoin
                            (let-view ([ps (array-slice plans)])
                              (let-view ([psub (sub-slice ps 0 n-equi)])
                                (sql-hash-join-new psub n-equi #t jnr)))])
                     (loop ([idx : u64 jnr]) #:invariant (<= idx jnr)
                       (when (and (> idx 0) (= rc SEL_OK))
                         (let* ([r (-! idx 1)]
                                [hk (perform SelSeqEvalHashKeys 2 #t r bsid joined-cols joined-rows ht)])
                           (cond
                             [(< hk 0) (set! rc (- 0 hk))]
                             [(> hk 0) (ignore (sql-hash-store! ht r))]
                             [else (void)]))
                         (recur (-! idx 1))))
                     (when (= rc SEL_OK)
                       (let ([src (perform SelDpStreamHashScan ht joined-cols joined-rows next-cols next-rows)])
                         (when (!= src SEL_OK) (set! rc src))))]
                    ;; Path 4: Materialized Hash Join or Nested-Loop
                    [else
                     (var [right-cols : SqlResultColumns (sel-empty-cols)])
                     (var [right-rows : SqlResultRows (sel-empty-rows)])
                     (let ([src (perform SelDpScanCand cand right-cols right-rows)])
                       (if (!= src SEL_OK)
                           (set! rc src)
                           (let ([rnr (with-view ([rr right-rows -> rows]) (vec-len rr))])
                             (if (and (> n-equi 0) (> jnr 0) (> rnr 0))
                                 (let* ([build-right (<= rnr jnr)]
                                        [build-nr (if build-right rnr jnr)]
                                        [probe-nr (if build-right jnr rnr)]
                                        [bside : i32 (if build-right 3 2)]
                                        [pside : i32 (if build-right 2 3)])
                                   (var [ht : SqlHashJoin
                                          (let-view ([ps (array-slice plans)])
                                            (let-view ([psub (sub-slice ps 0 n-equi)])
                                              (sql-hash-join-new psub n-equi (not build-right) build-nr)))])
                                   (loop ([idx : u64 build-nr]) #:invariant (<= idx build-nr)
                                     (when (and (> idx 0) (= rc SEL_OK))
                                       (let* ([r (-! idx 1)]
                                              [hk (if build-right
                                                      (perform SelSeqEvalHashKeys bside #t r bsid right-cols right-rows ht)
                                                      (perform SelSeqEvalHashKeys bside #t r bsid joined-cols joined-rows ht))])
                                         (cond
                                           [(< hk 0) (set! rc (- 0 hk))]
                                           [(> hk 0) (ignore (sql-hash-store! ht r))]
                                           [else (void)]))
                                       (recur (-! idx 1))))
                                   (for-index ([pr probe-nr])
                                     (when (= rc SEL_OK)
                                       (let ([pk (if build-right
                                                     (perform SelSeqEvalHashKeys pside #f pr psid joined-cols joined-rows ht)
                                                     (perform SelSeqEvalHashKeys pside #f pr psid right-cols right-rows ht))])
                                         (cond
                                           [(< pk 0) (set! rc (- 0 pk))]
                                           [(> pk 0)
                                            (loop ()
                                              (when (= rc SEL_OK)
                                                (let ([br (sql-hash-next! ht)])
                                                  (when (>= br 0)
                                                    (let ([lr (if build-right pr (zext u64 br))]
                                                          [rr (if build-right (zext u64 br) pr)])
                                                      (var [ok : i32 1])
                                                      (when (> n-res 0)
                                                        (set! ok (perform SelDpEvalResPair lr rr jsid joined-rows right-rows next-cols))
                                                        (when (< ok 0) (set! rc (- 0 ok))))
                                                      (when (and (= rc SEL_OK) (> ok 0))
                                                        (ignore (sql-results-push-pair! next-rows joined-rows lr right-rows rr #f rnc 0))))
                                                    (recur)))))]
                                           [else (void)])))))
                                 ;; Nested-loop join
                                 (for-index ([lr jnr])
                                   (when (= rc SEL_OK)
                                     (for-index ([rr rnr])
                                       (when (= rc SEL_OK)
                                         (var [ok : i32 1])
                                         (when (> n-res 0)
                                           (set! ok (perform SelDpEvalResPair lr rr jsid joined-rows right-rows next-cols))
                                           (when (< ok 0) (set! rc (- 0 ok))))
                                         (when (and (= rc SEL_OK) (> ok 0))
                                           (ignore (sql-results-push-pair! next-rows joined-rows lr right-rows rr #f rnc 0)))))))))))]))))
          (perform SelDpEndStep)
          (mut-set! joined-cols next-cols)
          (mut-set! joined-rows next-rows)
          (when (= rc SEL_OK)
            (let ([c cand] [nj n-joined])
              (when (and (>= c 0) (< c 64))
                (set! joined-mask (bitor joined-mask (shl (zext u64 1) (zext u64 c)))))
              (when (< nj 64)
                (array-set! join-order nj c)
                (array-set! order-widths nj rnc-i32))
              (set! n-joined (+ nj 1))))
          (recur (+! sk 1))))))
  (when (!= rc SEL_OK) (return rc))
  (if (< n-joined nf)
      (begin
        (sql-columns-drop! joined-cols)
        (sql-results-drop! joined-rows)
        (perform SelDpEmptySchema joined-cols))
      ;; Restore canonical 0..nf-1 column order if reordered
      (let ([jnc (with-view ([jv joined-cols -> values]) (boxed-slice-len jv))])
        (var [ident : bool #t])
        (for-index ([i nf])
          (when (!= (array-ref join-order i) (trunc i32 i)) (set! ident #f)))
        (when (and (not ident) (> jnc 0))
          (let ([ok (let-view ([os (array-slice join-order)] [ws (array-slice order-widths)])
                      (let-view ([osub (sub-slice os 0 nf)] [wsub (sub-slice ws 0 nf)])
                        (sql-columns-restore! joined-cols joined-rows osub wsub nf)))])
            (unless ok
              (return (sel-err-lit! 2 (bytes-lit "invalid join column order"))))))))
  SEL_OK)

;; ============================================================================
;; 4. Post-Join SELECT Core Pipeline (`select.brk:1728-2093` & `105-218`)
;; ============================================================================

(define-fn (sel-items-have-agg? #:forall (T) [udfs : (Ref (SqlFunctions T))] [c : (Ref SqlCore)]) -> bool
  (with-view ([its c -> items])
    (let-view ([(xs n) (boxed-slice-view its)])
      (loop ([i : u64 0]) #:invariant (<= i n)
        (if (< i n)
            (let-view ([it (slice-at xs i)])
              (let ([has (and (not (field it is-star))
                              (with-view ([ex it -> expr])
                                (let-view ([(es en) (optional-box-view ex)])
                                  (and (> en 0)
                                       (let-view ([e (slice-at es 0)])
                                         (sql-has-aggregate? udfs e))))))])
                (if has #t (recur (+! i 1)))))
            #f)))))

(define-fn (sel-order-key-cell! [sorter : (Mut SqlOrder)] [cell : (Ref SqlResultCell)]) -> Unit
  (let-view ([(bs bn) (sql-cell-bytes cell)])
    (sql-order-key-sub! sorter (field cell tag) (field cell subtype)
                        (field cell i) (field cell f) bs bn)))

(define-fn (sel-int-cell [v : i64]) -> SqlResultCell #:inline always
  (SqlResultCell 1 #f 0 #f (ValNum #:i v) (vec-into-boxed-slice (vec-new #:types (u8)))))

(define-fn (sel-win-offset-cell! [win : (Mut SqlWindows)] [first : bool]
                                  [cell : (Ref SqlResultCell)]) -> bool
  (let-view ([(bs bn) (sql-cell-bytes cell)])
    (sql-windows-offset! win first (field cell tag) (field cell i) (field cell f) bs bn)))

(define-fn (sel-cbytes-len [b : (Ref Bytes)]) -> u64
  (let-view ([(s n) (bytes-slice b)])
    (loop ([i : u64 0]) #:invariant (<= i n)
      (if (and (< i n) (!= (slice-ref s i) 0)) (recur (+! i 1)) i))))

(define-fn (sel-err-b! [code : i32] [b : (Ref Bytes)]) -> Unit
  #:effects (SelSetError)
  (let-view ([(s n) (bytes-slice b)])
    (perform SelSetError code s n)))

(define-fn (sel-win-error! [wname : (Ref Bytes)] [aid : u32] [rc : i32]) -> Unit
  #:effects (SelSetError)
  (cond
    [(= rc 12) (let ([m (bytes-lit "integer overflow")]) (sel-err-b! SEL_ERROR m))]
    [(= rc 6)
     (var [m : Bytes (if (and (>= aid 18) (<= aid 20))
                         (bytes-lit "wrong number of arguments to ")
                         (bytes-lit "wrong number of arguments to function "))])
     (let-view ([(ns nn) (bytes-slice wname)]) (bytes-append-slice! m ns nn))
     (bytes-append-lit! m "()")
     (sel-err-b! SEL_ERROR m)]
    [(= rc 7) (let ([m (bytes-lit "argument of ntile must be a positive integer")]) (sel-err-b! SEL_ERROR m))]
    [(= rc 8)
     (var [m : Bytes (bytes-lit "second argument to ")])
     (let-view ([(ns nn) (bytes-slice wname)]) (bytes-append-slice! m ns nn))
     (bytes-append-lit! m "() must be non-negative")
     (sel-err-b! SEL_ERROR m)]
    [(= rc 9) (let ([m (bytes-lit "second argument to nth_value must be positive")]) (sel-err-b! SEL_ERROR m))]
    [(= rc 10) (let ([m (bytes-lit "RANGE with offset requires exactly one ORDER BY term")]) (sel-err-b! SEL_ERROR m))]
    [else
     (var [m : Bytes (bytes-empty)])
     (let-view ([(ns nn) (bytes-slice wname)]) (bytes-append-slice! m ns nn))
     (bytes-append-lit! m "() may not be used as a window function")
     (sel-err-b! SEL_ERROR m)]))

(define-fn (sel-order-col-key-ordinal [e : (Ref SqlExpr)] [ocols : (Ref SqlResultColumns)]) -> i64
  (if (= (field e kind) EXPR_COLLATE)
      (with-view ([ab e -> a])
        (let-view ([(as an) (optional-box-view ab)])
          (if (> an 0)
              (let-view ([ch (slice-at as 0)]) (sel-order-col-key-ordinal ch ocols))
              0)))
      (if (= (field e kind) EXPR_COL)
          (let ([hit (with-view ([ov ocols -> values])
                       (let-view ([(cs cn) (boxed-slice-view ov)])
                         (sql-scope-find-col cs cn #f (field e tbl) (field e col))))])
            (if (and (> (field hit status) 0) (>= (field hit col-idx) 0))
                (+ (sext i64 (field hit col-idx)) 1)
                0))
          0)))

(define-fn (sel-order-col-ordinal [e : (Ref SqlExpr)] [ocols : (Ref SqlResultColumns)]) -> i64
  (let ([kord (sel-order-col-key-ordinal e ocols)])
    (if (!= kord 0)
        kord
        (if (and (= (field e kind) EXPR_LIT) (= (field (field e lit) tag) 1))
            (field (field e lit) i)
            0))))

(define-fn (sel-explicit-collation [colls : (Ref SqlCollations)] [e : (Ref SqlExpr)]) -> u8
  (if (!= (field e collation) COLL_CUSTOM_UNRESOLVED)
      (field e collation)
      (with-view ([nm e -> col])
        (if (cstring-null? nm)
            COLL_BINARY
            (let-view ([(s n) (cstring-view nm)])
              (let ([c (sql-find-collation colls s n)])
                (if (= c COLL_CUSTOM_UNRESOLVED) COLL_BINARY c)))))))

(define-fn (sel-subq-affinity-of [e : (Ref SqlExpr)] [out-aff : (Mut u8)]) -> bool
  (cond
    [(= (field e kind) EXPR_COLLATE)
     (with-view ([ab e -> a])
       (let-view ([(as an) (optional-box-view ab)])
         (and (> an 0) (let-view ([ch (slice-at as 0)]) (sel-subq-affinity-of ch out-aff)))))]
    [(= (field e kind) EXPR_SUBQ)
     (mut-set! out-aff (field e subq-affinity))
     #t]
    [else #f]))

(define-fn (sel-resolve-group-match? [oe : (Ref SqlExpr)] [ge : (Ref SqlExpr)]
                                     [projs : (Ref (Slice SqlProjected np))] [np : u64]) -> bool
  (let ([iv (field (field ge lit) i)])
    (if (and (= (field ge kind) EXPR_LIT) (= (field (field ge lit) tag) 1)
             (>= iv 1) (<= (zext u64 iv) np))
        (let-view ([pr (slice-at projs (- (zext u64 iv) 1))])
          (with-view ([pe pr -> expr])
            (let-view ([(ps pn) (optional-box-view pe)])
              (and (> pn 0) (let-view ([p (slice-at ps 0)]) (sql-expr-same-group-ref? oe p))))))
        (sql-expr-same-group-ref? oe ge))))

(define-fn (sel-input-order-col-check [e : (Ref SqlExpr)] [jcols : (Ref SqlResultColumns)]) -> i32
  (when (!= (field e kind) EXPR_COL) (return -1))
  (let ([hit (with-view ([jv jcols -> values])
               (let-view ([(cs cn) (boxed-slice-view jv)])
                 (sql-scope-find-col cs cn #f (field e tbl) (field e col))))])
    (if (> (field hit status) 0) (field hit col-idx) -1)))

(define-fn (sel-input-order-column [e : (Ref SqlExpr)]
                                   [projs : (Ref (Slice SqlProjected np))] [np : u64]
                                   [jcols : (Ref SqlResultColumns)]) -> i32
  (cond
    [(and (= (field e kind) EXPR_LIT) (= (field (field e lit) tag) 1))
     (let ([iv (field (field e lit) i)])
       (if (and (>= iv 1) (<= (zext u64 iv) np))
           (let-view ([pr (slice-at projs (- (zext u64 iv) 1))])
             (with-view ([pe pr -> expr])
               (let-view ([(ps pn) (optional-box-view pe)])
                 (if (> pn 0) (let-view ([p (slice-at ps 0)]) (sel-input-order-col-check p jcols)) -1))))
           -1))]
    [(and (= (field e kind) EXPR_COL) (with-view ([tb e -> tbl]) (cstring-null? tb)))
     (for-index ([p np])
       (let-view ([pr (slice-at projs p)])
         (when (with-view ([pn pr -> name] [ec e -> col]) (sql-name=? pn ec))
           (return
             (with-view ([pe pr -> expr])
               (let-view ([(ps pn2) (optional-box-view pe)])
                 (if (> pn2 0) (let-view ([pe2 (slice-at ps 0)]) (sel-input-order-col-check pe2 jcols)) -1)))))))
     (sel-input-order-col-check e jcols)]
    [else (sel-input-order-col-check e jcols)]))

(define-fn (sel-order-projection! [order-by : (Ref (Slice SqlTerm on))] [on : u64]
                                  [jcols : (Ref SqlResultColumns)] [has-jcols : bool] [jcol-hr : bool]
                                  [out-cols : (Ref SqlResultColumns)]
                                  [sorter : (Mut SqlOrder)]) -> Unit
  #:effects (SelExprMeta)
  (let ([out-nc (with-view ([ov out-cols -> values]) (boxed-slice-len ov))])
    (for-index ([i on])
      (let-view ([item (slice-at order-by i)])
        (with-view ([ex item -> expr])
          (let-view ([(es en) (optional-box-view ex)])
            (var [ord : i64 0])
            (var [aff : u8 0])
            (var [coll : u8 COLL_BINARY])
            (var [has-exp-coll : bool #f])
            (when (> en 0)
              (let-view ([e (slice-at es 0)])
                (set! ord (sel-order-col-ordinal e out-cols))
                (set! has-exp-coll (= (field e kind) EXPR_COLLATE))
                (perform SelExprMeta out-cols #t #f jcols has-jcols jcol-hr e aff coll)))
            (let ([idx (sql-order-output! sorter ord (trunc i32 out-nc))])
              (var [eff-coll : u8 coll])
              (when (and (>= idx 0) (not has-exp-coll))
                (let ([u (zext u64 idx)])
                  (with-view ([ov out-cols -> values])
                    (let-view ([(cs cn) (boxed-slice-view ov)])
                      (when (< u cn)
                        (let-view ([col (slice-at cs u)]) (set! eff-coll (field col collation))))))))
              (sql-order-rule! sorter (field item desc) (field item nulls-order) eff-coll))))))))

(define-fn (sel-order-projected-row! [sorter : (Mut SqlOrder)]
                                     [order-by : (Ref (Slice SqlTerm on))] [on : u64]
                                     [out-cols : (Ref SqlResultColumns)]
                                     [row : (Ref (Slice SqlResultCell nr))] [nr : u64] [osid : u64]
                                     [pcols : (Ref SqlResultColumns)] [has-pcols : bool] [pcol-hr : bool]
                                     [has-prow : bool] [prow : (Ref (Slice SqlResultCell pnr))] [pnr : u64]
                                     [prid : i64] [prhr : bool] [psid : u64]
                                     [agg-mode : i32] [agg-row : (Ref SqlResultRow)]
                                     [has-win : bool] [win-row : (Ref SqlResultRow)]) -> i32
  #:effects (SelEvalExpr)
  (when (> (sql-order-row-width sorter) 0) (return SEL_OK))
  (for-index ([i on])
    (let ([idx (sql-order-column sorter i #f)])
      (if (and (>= idx 0) (< (zext u64 idx) nr))
          (let-view ([c (slice-at row (zext u64 idx))])
            (sel-order-key-cell! sorter c))
          (let-view ([item (slice-at order-by i)])
            (with-view ([ex item -> expr])
              (let-view ([(es en) (optional-box-view ex)])
                (var [v : SqlResultCell (sql-null-cell)])
                (when (> en 0)
                  (let-view ([e (slice-at es 0)])
                    (let ([rc (perform SelEvalExpr out-cols #t #f #t row nr 0 #f osid
                                                   pcols has-pcols pcol-hr has-prow prow pnr prid prhr psid
                                                   agg-mode agg-row has-win win-row e #f v)])
                      (when (!= rc SEL_OK) (return rc)))))
                (sel-order-key-cell! sorter v)))))))
  SEL_OK)

(define-fn (sel-abort-or-corrupt) -> i32
  #:effects (SelGetErr)
  (let ([err (perform SelGetErr)])
    (if (!= err SEL_OK) err SEL_CORRUPT)))

(define-fn (sql-sel-sort-compound! [order-by : (Ref (Slice SqlTerm on))] [on : u64]
                                   [cols : (Mut SqlResultColumns)]
                                   [rows : (Mut SqlResultRows)]) -> i32
  #:effects (SelAllocScopeId SelCheckInterrupt SelGetErr SelEvalExpr SelExprMeta SqlCollate)
  (when (= on 0) (return SEL_OK))
  (let ([ec (sel-empty-cols)]
        [er (vec-new #:types (SqlResultCell))]
        [ar (sql-result-row-new 0)]
        [cosid (perform SelAllocScopeId)])
    (var [sorter : SqlOrder (sql-order-new 0 on)])
    (sel-order-projection! order-by on ec #f #f cols sorter)
    (with-view ([rs rows -> rows])
      (let-view ([(rxs rn) (vec-slice rs)] [(ers ern) (vec-slice er)])
        (for-index ([r rn])
          (when (and (= (bitand r 63) 0) (perform SelCheckInterrupt))
            (return (sel-abort-or-corrupt)))
          (let-view ([row (slice-at rxs r)])
            (with-view ([vs row -> values])
              (let-view ([(cs cn) (boxed-slice-view vs)])
                (let ([rc (sel-order-projected-row! sorter order-by on cols cs cn cosid
                                                    ec #f #f #f ers ern 0 #f 0 0 ar #f ar)])
                  (when (!= rc SEL_OK) (return rc)))))))))
    (unless (handle (sql-results-sort! rows sorter)
              [(SqlCheckInterrupt) (perform SelCheckInterrupt)])
      (return (sel-abort-or-corrupt)))
    SEL_OK))

;; Direct depth-0 bound column index (returns `>= 0` when `e` is bound to `sid` column `cidx`, else `-1`).
(define-fn (sel-bound-col-idx [e : (Ref SqlExpr)] [sid : u64]) -> i32 #:inline always
  (if (and (!= sid 0)
           (= (field e kind) EXPR_COL)
           (= (field e bind-scope-id) sid)
           (= (field e bind-depth) 0))
      (sext i32 (field e bind-col-idx))
      -1))

(define-fn (sel-clone-cell-fast [cv : (Ref SqlResultCell)]) -> SqlResultCell #:inline always
  (let ([t (field cv tag)])
    (if (or (= t 1) (= t 2) (= t 5))
        (SqlResultCell t #f (field cv subtype) #f (field cv num)
                       (vec-into-boxed-slice (vec-new #:types (u8))))
        (sql-cell-clone cv))))

(define-fn (sel-try-bound-leaf! [e : (Ref SqlExpr)]
                                [row : (Ref (Slice SqlResultCell nr))] [nr : u64]
                                [rid : i64] [rhr : bool] [sid : u64]
                                [out : (Mut SqlResultCell)]) -> bool
  #:inline always
  (let ([k (field e kind)])
    (when (and (!= sid 0) (= k EXPR_COL)
               (= (field e bind-scope-id) sid) (= (field e bind-depth) 0))
      (let ([cidx (sext i32 (field e bind-col-idx))])
        (if (>= cidx 0)
            (when (< (zext u64 cidx) nr)
              (let-view ([cv (slice-at row (zext u64 cidx))])
                (mut-set! out (sel-clone-cell-fast cv)))
              (return #t))
            (begin
              (mut-set! out (if rhr
                                (SqlResultCell 1 #f 0 #f (ValNum #:i rid)
                                               (vec-into-boxed-slice (vec-new #:types (u8))))
                                (sql-null-cell)))
              (return #t)))))
    (when (= k EXPR_LIT)
      (with-view ([lit e -> lit])
        (mut-set! out (sel-clone-cell-fast lit)))
      (return #t))
    #f))

(define-fn (sel-project-final-row! [out-cols : (Ref SqlResultColumns)]
                                   [out-rows : (Mut SqlResultRows)]
                                   [projs : (Ref (Slice SqlProjected np))] [np : u64]
                                   [jcols : (Ref SqlResultColumns)] [jcol-hr : bool]
                                   [has-jrow : bool] [jrow : (Ref (Slice SqlResultCell jnr))] [jnr : u64]
                                   [jrid : i64] [jrhr : bool] [jsid : u64]
                                   [keep-rowid : bool]
                                   [agg-mode : i32] [agg-row : (Ref SqlResultRow)]
                                   [has-win : bool] [win-row : (Ref SqlResultRow)]
                                   [has-sorter : bool] [sorter : (Mut SqlOrder)]
                                   [order-by : (Ref (Slice SqlTerm on))] [on : u64]
                                   [osid : u64]) -> i32
  #:effects (SelEvalExpr)
  (let ([ec (sel-empty-cols)]
        [er (vec-new #:types (SqlResultCell))]
        [out-nc (with-view ([ov out-cols -> values]) (boxed-slice-len ov))])
    (var [cells : (Vec SqlResultCell) (vec-with-cap #:types (SqlResultCell) out-nc)])
    (let-view ([(ers ern) (vec-slice er)])
      (for-index ([p out-nc])
        (if (< p np)
            (let-view ([pr (slice-at projs p)])
              (with-view ([pe pr -> expr])
                (let-view ([(ps pn) (optional-box-view pe)])
                  (if (= pn 0)
                      (vec-push! cells (sql-null-cell))
                      (let-view ([e (slice-at ps 0)])
                        (var [v : SqlResultCell (sql-null-cell)])
                        (if (and (= agg-mode 0) (not has-win) has-jrow
                                 (sel-try-bound-leaf! e jrow jnr jrid jrhr jsid v))
                            (vec-push! cells v)
                            (let ([rc (perform SelEvalExpr jcols #t jcol-hr has-jrow jrow jnr jrid jrhr jsid
                                                           ec #f #f #f ers ern 0 #f 0
                                                           agg-mode agg-row has-win win-row e #f v)])
                              (when (!= rc SEL_OK) (return rc))
                              (vec-push! cells v))))))))
            (vec-push! cells (sql-null-cell)))))
    (var [orow : SqlResultRow
           (SqlResultRow (vec-into-boxed-slice cells) (if keep-rowid jrid 0) (if keep-rowid jrhr #f))])
    (when has-sorter
      (let ([orc (with-view ([vs orow -> values])
                   (let-view ([(cs cn) (boxed-slice-view vs)])
                     (sel-order-projected-row! sorter order-by on out-cols cs cn osid
                                               jcols #t jcol-hr has-jrow jrow jnr jrid jrhr jsid
                                               agg-mode agg-row has-win win-row)))])
        (when (!= orc SEL_OK) (return orc))))
    (sql-results-push! out-rows orow)
    SEL_OK))

(define-fn (sel-agg-step-cell! [accs : (Mut SqlAggregates)] [group : u64] [col : u64]
                               [v : (Ref SqlResultCell)] [has-sep : bool]
                               [sep : (Ref SqlResultCell)]) -> bool
  #:effects (SqlCollate)
  (let-view ([(vs vl) (sql-cell-bytes v)] [(ss sl) (sql-cell-bytes sep)])
    (if has-sep
        (sql-aggs-step! accs group col 1
          (field v tag) (field v subtype) (field v i) (field v f) vs vl
          (field sep tag) (field sep i) (field sep f) ss sl)
        (let-view ([ss0 (sub-slice ss 0 0)])
          (sql-aggs-step! accs group col 1
            (field v tag) (field v subtype) (field v i) (field v f) vs vl
            0 0 0.0 ss0 0)))))

(define-fn (sel-eval-agg-arg! #:forall (D)
                              [udfs : (Ref (SqlFunctions D))]
                              [accs : (Ref SqlAggregates)] [col : u64]
                              [arg : (Ref SqlExpr)]
                              [jcols : (Ref SqlResultColumns)] [jcol-hr : bool]
                              [jrow : (Ref (Slice SqlResultCell jnr))] [jnr : u64]
                              [jrid : i64] [jrhr : bool] [sid : u64]
                              [outer-has-aw : bool]
                              [out : (Mut SqlResultCell)]) -> i32
  #:effects (SelEvalExpr SelBoundLeaf)
  (when (and (= (field arg kind) EXPR_FUNC)
             (= (with-view ([as arg -> args]) (boxed-slice-len as)) 2)
             (sql-aggs-numeric? accs col)
             (not outer-has-aw))
    (let ([has-udf (and (not (cstring-null? (field arg col)))
                        (let-view ([(cs cn) (cstring-view (field arg col))])
                          (sql-function? udfs cs cn 2 #f)))])
      (when (not has-udf)
        (with-view ([as-b arg -> args])
          (let-view ([(as an) (boxed-slice-view as-b)])
            (when (>= an 2)
              (let-view ([a0b (slice-at as 0)] [a1b (slice-at as 1)])
                (let-view ([(a0s a0n) (optional-box-view a0b)]
                           [(a1s a1n) (optional-box-view a1b)])
                  (when (and (> a0n 0) (> a1n 0))
                    (let-view ([e0 (slice-at a0s 0)] [e1 (slice-at a1s 0)])
                      (var [fmt : SqlResultCell (sql-null-cell)])
                      (var [num : SqlResultCell (sql-null-cell)])
                      (when (and (perform SelBoundLeaf jcols #t jcol-hr jrow jnr jrid jrhr sid e0 fmt)
                                 (= (field fmt tag) 3)
                                 (perform SelBoundLeaf jcols #t jcol-hr jrow jnr jrid jrhr sid e1 num)
                                 (or (= (field num tag) 1) (= (field num tag) 2)))
                        (let ([d (if (= (field num tag) 1) (i64->f64 (field num i)) (field num f))])
                          (let ([ok (let-view ([(fs fn) (sql-cell-bytes fmt)])
                                      (!= (ext-numeric! (field (field arg facts) extension-id) fs fn d out) 0))])
                            (when ok (return SEL_OK)))))))))))))))
  (let ([ec (sel-empty-cols)]
        [er (vec-new #:types (SqlResultCell))]
        [ar (sql-result-row-new 0)])
    (let-view ([(ers ern) (vec-slice er)])
      (perform SelEvalExpr jcols #t jcol-hr #t jrow jnr jrid jrhr sid
                           ec #f #f #f ers ern 0 #f 0 0 ar #f ar arg #t out))))

;; Whether an input row passes the FILTER of an aggregate: 1, 0, or -1
;; after an error.
(define-fn (sel-filter-row! [e : (Ref SqlExpr)] [cols : (Ref SqlResultColumns)]
                            [has-row : bool] [row : (Ref (Slice SqlResultCell nr))] [nr : u64]
                            [rowid : i64] [has-rowid : bool] [sid : u64]
                            [agg-mode : i32] [agg-row : (Ref SqlResultRow)]) -> i32
  #:effects (SelEvalWhere)
  (with-view ([slot e -> a])
    (let-view ([(xs n) (optional-box-view slot)])
      (if (= n 0) 1
          (let-view ([f (slice-at xs 0)])
            (perform SelEvalWhere cols #t #f has-row row nr rowid has-rowid sid agg-mode agg-row f))))))

(define-fn (sel-filter-error) -> i32
  #:effects (SelGetErr)
  (let ([err (perform SelGetErr)]) (if (= err SEL_OK) SEL_ERROR err)))

(define-fn (sql-sel-eval-windows! [wins : (Ref (Slice (OptionalBox SqlExpr) nw))] [nw : u64]
                                  [n-aggs : u64] [entries-row : (Mut SqlResultRow)]
                                  [joined-cols : (Ref SqlResultColumns)] [jcol-hr : bool]
                                  [joined-rows : (Ref SqlResultRows)]
                                  [wsid : u64]
                                  [win-in : (Mut SqlWindows)]) -> i32
  #:effects (SelSetError SelCheckInterrupt SelGetErr SelEvalExpr SelEvalWhere SelExprMeta SqlCollate)
  (let ([n-rows (sql-windows-len win-in)]
        [ec (sel-empty-cols)]
        [er (vec-new #:types (SqlResultCell))]
        [ar0 (sql-result-row-new 0)]
        [agg-mode : i32 (if (> n-aggs 0) 2 0)])
    (when (or (= n-rows 0) (= nw 0)) (return SEL_OK))
    (var [rc : i32 SEL_OK])
    (for-index ([w nw])
      (when (= rc SEL_OK)
        (let-view ([wb (slice-at wins w)])
          (let-view ([(ws0 wn0) (optional-box-view wb)])
            (when (> wn0 0)
              (let-view ([we (slice-at ws0 0)])
                (var [wname : Bytes (bytes-empty)])
                (with-view ([wc we -> col]) (sel-append-cstr! wname wc))
                ;; COUNT(*) with a FILTER counts a 1 for each row that passes.
                (let* ([filtered (with-view ([f we -> a]) (not (box-empty? f)))]
                       [ones (and filtered (field we star))]
                       [argc (if ones 1 (with-view ([as we -> args]) (trunc i32 (boxed-slice-len as))))]
                       [aid (if (> (bytes-len wname) 0) (sql-window-id wname (and (field we star) (not ones))) 0)]
                       [np (with-view ([wob we -> win])
                             (let-view ([(wxs wxn) (optional-box-view wob)])
                               (if (> wxn 0) (let-view ([ws (slice-at wxs 0)]) (with-view ([pb ws -> partition-by]) (boxed-slice-len pb))) 0)))]
                       [no (with-view ([wob we -> win])
                             (let-view ([(wxs wxn) (optional-box-view wob)])
                               (if (> wxn 0) (let-view ([ws (slice-at wxs 0)]) (with-view ([ob ws -> order-by]) (boxed-slice-len ob))) 0)))]
                       [fmode (with-view ([wob we -> win])
                                (let-view ([(wxs wxn) (optional-box-view wob)])
                                  (if (> wxn 0) (let-view ([ws (slice-at wxs 0)]) (field ws frame-mode)) 0)))]
                       [skind (with-view ([wob we -> win])
                                (let-view ([(wxs wxn) (optional-box-view wob)])
                                  (if (> wxn 0) (let-view ([ws (slice-at wxs 0)]) (field ws start-kind)) 0)))]
                       [ekind (with-view ([wob we -> win])
                                (let-view ([(wxs wxn) (optional-box-view wob)])
                                  (if (> wxn 0) (let-view ([ws (slice-at wxs 0)]) (field ws end-kind)) 0)))])
                  (var [aff0 : u8 0])
                  (var [coll0 : u8 COLL_BINARY])
                  (with-view ([as we -> args])
                    (let-view ([(axs axn) (boxed-slice-view as)])
                      (when (> axn 0)
                        (let-view ([a0b (slice-at axs 0)])
                          (let-view ([(a0s a0n) (optional-box-view a0b)])
                            (when (> a0n 0)
                              (let-view ([e0 (slice-at a0s 0)])
                                (perform SelExprMeta joined-cols #t jcol-hr ec #f #f e0 aff0 coll0))))))))
                  (var [wsorter : SqlOrder (sql-order-new n-rows (+ np no))])
                  (with-view ([wob we -> win])
                    (let-view ([(wxs wxn) (optional-box-view wob)])
                      (when (> wxn 0)
                        (let-view ([ws (slice-at wxs 0)])
                          (with-view ([pb ws -> partition-by])
                            (let-view ([(pbs pbn) (boxed-slice-view pb)])
                              (for-index ([i pbn])
                                (var [pa : u8 0]) (var [pc : u8 COLL_BINARY])
                                (let-view ([eb (slice-at pbs i)])
                                  (let-view ([(es en) (optional-box-view eb)])
                                    (when (> en 0)
                                      (let-view ([e (slice-at es 0)])
                                        (perform SelExprMeta joined-cols #t jcol-hr ec #f #f e pa pc)))))
                                (sql-order-rule! wsorter #f 0 pc))))
                          (with-view ([ob ws -> order-by])
                            (let-view ([(obs obn) (boxed-slice-view ob)])
                              (for-index ([i obn])
                                (let-view ([it (slice-at obs i)])
                                  (var [oa : u8 0]) (var [oc : u8 COLL_BINARY])
                                  (with-view ([eb it -> expr])
                                    (let-view ([(es en) (optional-box-view eb)])
                                      (when (> en 0)
                                        (let-view ([e (slice-at es 0)])
                                          (perform SelExprMeta joined-cols #t jcol-hr ec #f #f e oa oc)))))
                                  (sql-order-rule! wsorter (field it desc) (field it nulls-order) oc)))))))))
                  (when (or (> np 0) (> no 0))
                    (with-view ([wob we -> win])
                      (let-view ([(wxs wxn) (optional-box-view wob)])
                        (when (> wxn 0)
                          (let-view ([ws (slice-at wxs 0)])
                            (for-index ([r n-rows])
                              (time-slice-tick!)
                              (when (and (= rc SEL_OK) (= (bitand r 63) 0) (perform SelCheckInterrupt))
                                (set! rc (sel-abort-or-corrupt)))
                              (when (= rc SEL_OK)
                                (when (> n-aggs 0) (ignore (sql-windows-exchange! win-in r entries-row)))
                                (let ([jr (sql-windows-joined win-in r)])
                                  (with-view ([jrs joined-rows -> rows])
                                    (let-view ([(jxs jn) (vec-slice jrs)] [(ers ern) (vec-slice er)])
                                      (let ([has-jr (< jr jn)])
                                        (with-view ([pb ws -> partition-by])
                                          (let-view ([(pbs pbn) (boxed-slice-view pb)])
                                            (for-index ([i pbn])
                                              (when (= rc SEL_OK)
                                                (let-view ([eb (slice-at pbs i)])
                                                  (let-view ([(es en) (optional-box-view eb)])
                                                    (var [v : SqlResultCell (sql-null-cell)])
                                                    (when (> en 0)
                                                      (let-view ([e (slice-at es 0)])
                                                        (set! rc
                                                          (if (< jr jn)
                                                              (let-view ([jrow (slice-at jxs jr)])
                                                                (with-view ([jvs jrow -> values])
                                                                  (let-view ([(jcs jcn) (boxed-slice-view jvs)])
                                                                    (perform SelEvalExpr joined-cols #t #f #t jcs jcn (field jrow rowid) (field jrow has-rowid) wsid
                                                                                         ec #f #f #f ers ern 0 #f 0 agg-mode entries-row #f ar0 e #t v))))
                                                              (perform SelEvalExpr joined-cols #t #f #f ers ern 0 #f wsid
                                                                                   ec #f #f #f ers ern 0 #f 0 agg-mode entries-row #f ar0 e #t v)))))
                                                    (when (= rc SEL_OK) (sel-order-key-cell! wsorter v))))))))
                                        (with-view ([ob ws -> order-by])
                                          (let-view ([(obs obn) (boxed-slice-view ob)])
                                            (for-index ([i obn])
                                              (when (= rc SEL_OK)
                                                (let-view ([it (slice-at obs i)])
                                                  (with-view ([eb it -> expr])
                                                    (let-view ([(es en) (optional-box-view eb)])
                                                      (var [v : SqlResultCell (sql-null-cell)])
                                                      (when (> en 0)
                                                        (let-view ([e (slice-at es 0)])
                                                          (set! rc
                                                            (if (< jr jn)
                                                                (let-view ([jrow (slice-at jxs jr)])
                                                                  (with-view ([jvs jrow -> values])
                                                                    (let-view ([(jcs jcn) (boxed-slice-view jvs)])
                                                                      (perform SelEvalExpr joined-cols #t #f #t jcs jcn (field jrow rowid) (field jrow has-rowid) wsid
                                                                                           ec #f #f #f ers ern 0 #f 0 agg-mode entries-row #f ar0 e #t v))))
                                                                (perform SelEvalExpr joined-cols #t #f #f ers ern 0 #f wsid
                                                                                     ec #f #f #f ers ern 0 #f 0 agg-mode entries-row #f ar0 e #t v)))))
                                                      (when (= rc SEL_OK) (sel-order-key-cell! wsorter v)))))))))))))
                                (when (> n-aggs 0) (ignore (sql-windows-exchange! win-in r entries-row))))))))))
                  (when (= rc SEL_OK)
                    (unless (handle (sql-windows-order! win-in wsorter np)
                              [(SqlCheckInterrupt) (perform SelCheckInterrupt)])
                      (return (sel-abort-or-corrupt)))
                    (let ([mask (sql-windows-bind! win-in w aid argc fmode skind ekind coll0 (field we distinct))])
                      (when (< mask 0) (return SEL_CORRUPT))
                      (when (!= mask 0)
                        (var [lo-c : SqlResultCell (sql-null-cell)])
                        (var [hi-c : SqlResultCell (sql-null-cell)])
                        (with-view ([wob we -> win])
                          (let-view ([(wxs wxn) (optional-box-view wob)])
                            (when (> wxn 0)
                              (let-view ([ws (slice-at wxs 0)])
                                (when (!= (bitand mask 1) 0)
                                  (with-view ([sb ws -> start-expr])
                                    (let-view ([(ss sn) (optional-box-view sb)])
                                      (when (> sn 0)
                                        (let-view ([se (slice-at ss 0)])
                                          (set! rc (sel-eval-outer-expr! se lo-c)))))))
                                (when (and (= rc SEL_OK) (!= (bitand mask 2) 0))
                                  (with-view ([eb ws -> end-expr])
                                    (let-view ([(es en) (optional-box-view eb)])
                                      (when (> en 0)
                                        (let-view ([ee (slice-at es 0)])
                                          (set! rc (sel-eval-outer-expr! ee hi-c)))))))))))
                        (when (and (= rc SEL_OK) (!= (bitand mask 1) 0))
                          (unless (sel-win-offset-cell! win-in #t lo-c)
                            (let ([m (bytes-lit "frame start offset must be a non-negative number")])
                              (sel-err-b! SEL_ERROR m))
                            (set! rc SEL_ERROR)))
                        (when (and (= rc SEL_OK) (!= (bitand mask 2) 0))
                          (unless (sel-win-offset-cell! win-in #f hi-c)
                            (let ([m (bytes-lit "frame end offset must be a non-negative number")])
                              (sel-err-b! SEL_ERROR m))
                            (set! rc SEL_ERROR))))
                      (loop ([wstep : u64 0])
                        (when (= rc SEL_OK)
                          (time-slice-tick!)
                          (if (and (= (bitand wstep 63) 0) (perform SelCheckInterrupt))
                              (set! rc (sel-abort-or-corrupt))
                              (begin
                                (var [inp : SqlWindowInput (SqlWindowInput 0 0)])
                                (let ([wrc (sql-windows-next! win-in inp)])
                            (if (or (!= wrc 0) (= (field inp argc) 0))
                                (when (!= wrc 0)
                                  (sel-win-error! wname aid wrc)
                                  (set! rc SEL_ERROR))
                                (let ([row-i (field inp row)]
                                      [ac (if (> (field inp argc) 0) (zext u64 (field inp argc)) 0)])
                                  (when (> n-aggs 0) (ignore (sql-windows-exchange! win-in row-i entries-row)))
                                  (let ([jr (sql-windows-joined win-in row-i)])
                                    (with-view ([jrs joined-rows -> rows] [as we -> args])
                                      (let-view ([(jxs jn) (vec-slice jrs)] [(axs axn) (boxed-slice-view as)]
                                                 [(ers ern) (vec-slice er)])
                                        (var [pass : i32 1])
                                        (when filtered
                                          (set! pass
                                            (if (< jr jn)
                                                (let-view ([jrow (slice-at jxs jr)])
                                                  (with-view ([jvs jrow -> values])
                                                    (let-view ([(jcs jcn) (boxed-slice-view jvs)])
                                                      (sel-filter-row! we joined-cols #t jcs jcn (field jrow rowid) (field jrow has-rowid)
                                                                       wsid agg-mode entries-row))))
                                                (sel-filter-row! we joined-cols #f ers ern 0 #f wsid agg-mode entries-row))))
                                        (when (< pass 0) (set! rc (sel-filter-error)))
                                        (when (and (= rc SEL_OK) (or ones (= pass 0)))
                                          (let-view ([(none _n) (bytes-slice wname)])
                                            (for-index ([_j ac])
                                              (ignore (sql-windows-argument! win-in (if (= pass 0) 0 1) 0 1 0.0 none _n)))))
                                        (let ([has-jr (< jr jn)] [alim (if (or ones (= pass 0)) 0 (min ac axn))])
                                          (for-index ([j alim])
                                            (when (= rc SEL_OK)
                                              (let-view ([ab (slice-at axs j)])
                                                (let-view ([(es en) (optional-box-view ab)])
                                                  (var [v : SqlResultCell (sql-null-cell)])
                                                  (when (> en 0)
                                                    (let-view ([e (slice-at es 0)])
                                                      (set! rc
                                                        (if (< jr jn)
                                                            (let-view ([jrow (slice-at jxs jr)])
                                                              (with-view ([jvs jrow -> values])
                                                                (let-view ([(jcs jcn) (boxed-slice-view jvs)])
                                                                  (perform SelEvalExpr joined-cols #t #f #t jcs jcn (field jrow rowid) (field jrow has-rowid) wsid
                                                                                       ec #f #f #f ers ern 0 #f 0 agg-mode entries-row #f ar0 e #t v))))
                                                            (perform SelEvalExpr joined-cols #t #f #f ers ern 0 #f wsid
                                                                                 ec #f #f #f ers ern 0 #f 0 agg-mode entries-row #f ar0 e #t v)))))
                                                  (when (= rc SEL_OK)
                                                    (unless (let-view ([(bs bn) (sql-cell-bytes v)])
                                                              (sql-windows-argument! win-in (field v tag) (field v subtype) (field v i) (field v f) bs bn))
                                                      (set! rc SEL_CORRUPT)))))))))))
                                  (when (> n-aggs 0) (ignore (sql-windows-exchange! win-in row-i entries-row)))
                                  (recur (+ wstep 1))))))))))))))))))
    rc))

(define-fn (sql-sel-exec-post-bound! #:forall (T F D)
                                     [udfs : (Mut (SqlFunctions D))]
                                     [get-target : (Fn ([v : (Ref D)]) -> F)]
                                     [call-udf : (Fn ([f : (Ref F)] [st : (Mut (SqlUserState T))]
                                                      [args : (Ref (Vec SqlResultCell))] [is-final : bool]
                                                      [out : (Mut SqlResultCell)]) -> Unit)]
                                     [colls : (Ref SqlCollations)]
                                     [c : (Ref SqlCore)]
                                     [order-by : (Ref (Slice SqlTerm on))] [on : u64]
                                     [has-lim : bool] [lim-expr : (Ref SqlExpr)]
                                     [has-off : bool] [off-expr : (Ref SqlExpr)]
                                     [limit-is-zero : bool] [row-limit : u64]
                                     [has-out-lim-app : bool]
                                     [early-stop-limit : i32]
                                     [single-has-rowid : bool]
                                     [outer-has-aw : bool]
                                     [projs : (Ref (Slice SqlProjected np))] [np : u64]
                                     [aggs : (Ref (Slice (OptionalBox SqlExpr) na))] [na : u64]
                                     [wins : (Ref (Slice (OptionalBox SqlExpr) nw))] [nw : u64]
                                     [joined-cols : (Mut SqlResultColumns)]
                                     [joined-rows : (Ref SqlResultRows)]
                                     [out-cols : (Mut SqlResultColumns)]
                                     [out-rows : (Mut SqlResultRows)]
                                     [out-lim-app : (Mut bool)]) -> i32
  #:effects (SelSetError SelCheckInterrupt SelAllocScopeId SelGetErr
             SelEvalExpr SelEvalWhere SelBoundLeaf SelExprMeta SqlCollate)
  (when limit-is-zero
    (mut-set! out-lim-app #t)
    (return SEL_OK))
  (let* ([n-gb (with-view ([gb c -> group-by]) (boxed-slice-len gb))]
         [is-agg (or (> n-gb 0) (not (box-empty? (field c having-expr))) (> na 0))]
         [has-wins (> nw 0)]
         [jnr (with-view ([jr joined-rows -> rows]) (vec-len jr))]
         [ec (sel-empty-cols)]
         [er (vec-new #:types (SqlResultCell))]
         [null-c (sql-null-cell)])
    ;; Build ORDER BY sorter (`order-projection`)
    (var [has-sorter : bool (> on 0)])
    (var [sorter : SqlOrder (sql-order-new 0 (if has-sorter on 0))])
    (when has-sorter
      (sel-order-projection! order-by on joined-cols #t single-has-rowid out-cols sorter))
    (var [win-in : SqlWindows (if has-wins (sql-windows-new na nw) (sql-windows-new 0 0))])
    (var [entries-row : SqlResultRow (sql-result-row-new na)])
    (var [wentries-row : SqlResultRow (sql-result-row-new (if has-wins nw 0))])
    (var [rc : i32 SEL_OK])
    (if is-agg
        ;; Aggregate + GROUP BY + HAVING + Top-K ORDER BY
        (let ([gstep-sid (perform SelAllocScopeId)]
              [gfinal-sid (perform SelAllocScopeId)]
              [gord-sid (perform SelAllocScopeId)])
          (var [groups : SqlAggregates (sql-aggs-begin na)])
          (var [g-index : SqlGroups (sql-groups-new (if (> n-gb 0) jnr 0))])
          (var [has-custom : bool #f])
          (for-index ([a na])
            (let-view ([ab (slice-at aggs a)])
              (let-view ([(as0 an0) (optional-box-view ab)])
                (if (= an0 0)
                    (unless (sql-aggs-spec! groups (SqlAggSpec 0 COLL_BINARY #f)) (set! rc SEL_CORRUPT))
                    (let-view ([an (slice-at as0 0)])
                      (let ([aid (sql-aggregate-id udfs an)])
                        (var [aff : u8 0])
                        (var [acoll : u8 COLL_BINARY])
                        (when (not (field an star))
                          (with-view ([args-b an -> args])
                            (let-view ([(axs axn) (boxed-slice-view args-b)])
                              (when (> axn 0)
                                (let-view ([a0b (slice-at axs 0)])
                                  (let-view ([(a0s a0n) (optional-box-view a0b)])
                                    (when (> a0n 0)
                                      (let-view ([e0 (slice-at a0s 0)])
                                        (perform SelExprMeta joined-cols #t single-has-rowid ec #f #f e0 aff acoll)))))))))
                        (unless (sql-aggs-spec! groups (SqlAggSpec aid acoll (field an distinct)))
                          (set! rc SEL_CORRUPT))
                        (when (= aid CUSTOM) (set! has-custom #t))))))))
          (with-view ([gb c -> group-by])
            (let-view ([(gbs gbn) (boxed-slice-view gb)])
              (for-index ([g gbn])
                (var [gaff : u8 0])
                (var [gcoll : u8 COLL_BINARY])
                (let-view ([gb-b (slice-at gbs g)])
                  (let-view ([(gs gn) (optional-box-view gb-b)])
                    (when (> gn 0)
                      (let-view ([ge (slice-at gs 0)])
                        (let ([iv (field (field ge lit) i)])
                          (if (and (= (field ge kind) EXPR_LIT) (= (field (field ge lit) tag) 1)
                                   (>= iv 1) (<= (zext u64 iv) np))
                              (let-view ([pr (slice-at projs (- (zext u64 iv) 1))])
                                (set! gcoll (field pr collation)))
                              (perform SelExprMeta joined-cols #t single-has-rowid ec #f #f ge gaff gcoll)))))))
                (sql-groups-rule! g-index gcoll))))
          (var [cu : (SqlUserGroups T F) (sql-user-groups #:types (T F) groups)])
          (when (and (= rc SEL_OK) has-custom)
            (for-index ([a na])
              (when (and (= rc SEL_OK) (sql-aggs-custom? groups a))
                (let-view ([ab (slice-at aggs a)])
                  (let-view ([(as0 an0) (optional-box-view ab)])
                    (when (> an0 0)
                      (let-view ([an (slice-at as0 0)])
                        (unless (sql-user-bind! cu udfs a an get-target)
                          (var [m : Bytes (bytes-lit "no such function: ")])
                          (with-view ([nm an -> col]) (sel-append-cstr! m nm))
                          (sel-err-b! SEL_ERROR m)
                          (set! rc SEL_ERROR)))))))))
          ;; Step every input row into its group
          (for-index ([r jnr])
            (when (= rc SEL_OK)
              (when (and (= (bitand r 63) 0) (perform SelCheckInterrupt))
                (set! rc SEL_ERROR))
              (when (= rc SEL_OK)
                (with-view ([jrs joined-rows -> rows])
                  (let-view ([(jxs jn) (vec-slice jrs)] [(ers ern) (vec-slice er)])
                    (when (< r jn)
                      (let-view ([row (slice-at jxs r)])
                        (with-view ([vs row -> values])
                          (let-view ([(cs cn) (boxed-slice-view vs)])
                            (let ([rid (field row rowid)] [rhr (field row has-rowid)])
                              (with-view ([gb c -> group-by])
                                (let-view ([(gbs gbn) (boxed-slice-view gb)])
                                  (for-index ([g gbn])
                                    (when (= rc SEL_OK)
                                      (let-view ([gb-b (slice-at gbs g)])
                                        (let-view ([(gs gn) (optional-box-view gb-b)])
                                          (when (> gn 0)
                                            (let-view ([ge (slice-at gs 0)])
                                              (let ([bci (if outer-has-aw -1 (sel-bound-col-idx ge gstep-sid))])
                                                (if (and (>= bci 0) (< (zext u64 bci) cn))
                                                    (let-view ([cv (slice-at cs (zext u64 bci))]
                                                               [(bs bn) (sql-cell-bytes cv)])
                                                      (sql-groups-key! g-index (field cv tag) (field cv i) (field cv f) bs bn))
                                                    (begin
                                                      (var [gv : SqlResultCell (sql-null-cell)])
                                                      (let ([iv (field (field ge lit) i)])
                                                        (set! rc
                                                          (if (and (= (field ge kind) EXPR_LIT) (= (field (field ge lit) tag) 1)
                                                                   (>= iv 1) (<= (zext u64 iv) np))
                                                              (let-view ([pr (slice-at projs (- (zext u64 iv) 1))])
                                                                (with-view ([pe pr -> expr])
                                                                  (let-view ([(ps pn) (optional-box-view pe)])
                                                                    (if (> pn 0)
                                                                        (let-view ([e2 (slice-at ps 0)])
                                                                          (if (and (not outer-has-aw)
                                                                                   (sel-try-bound-leaf! e2 cs cn rid rhr gstep-sid gv))
                                                                              SEL_OK
                                                                              (perform SelEvalExpr joined-cols #t #f #t cs cn rid rhr gstep-sid
                                                                                                   ec #f #f #f ers ern 0 #f 0 0 entries-row #f wentries-row e2 #f gv)))
                                                                        SEL_OK))))
                                                              (perform SelEvalExpr joined-cols #t #f #t cs cn rid rhr gstep-sid
                                                                                   ec #f #f #f ers ern 0 #f 0 0 entries-row #f wentries-row ge #f gv))))
                                                      (when (= rc SEL_OK)
                                                        (let-view ([(bs bn) (sql-cell-bytes gv)])
                                                          (sql-groups-key! g-index (field gv tag) (field gv i) (field gv f) bs bn))))))))))))))
                              (when (= rc SEL_OK)
                                (let ([gi (sql-groups-route! g-index groups r)])
                                  (if (= gi #xffffffffffffffff)
                                      (set! rc SEL_CORRUPT)
                                      (begin
                                      (sql-aggs-begin-row! groups)
                                      (for-index ([a na])
                                        (when (= rc SEL_OK)
                                          (let-view ([ab (slice-at aggs a)])
                                            (let-view ([(as0 an0) (optional-box-view ab)])
                                              (when (> an0 0)
                                                (let-view ([an (slice-at as0 0)])
                                                  (let ([pass (sel-filter-row! an joined-cols #t cs cn rid rhr gstep-sid 0 entries-row)]) (cond
                                                    [(< pass 0) (set! rc (sel-filter-error))]
                                                    [(= pass 0) (void)]
                                                    [(and has-custom (sql-aggs-custom? groups a))
                                                     (let ([ac (if (field an star) 0 (with-view ([args-b an -> args]) (boxed-slice-len args-b)))])
                                                       (var [av : (Vec SqlResultCell) (vec-with-cap #:types (SqlResultCell) ac)])
                                                       (with-view ([args-b an -> args])
                                                         (let-view ([(axs axn) (boxed-slice-view args-b)])
                                                           (for-index ([k (min ac axn)])
                                                             (when (= rc SEL_OK)
                                                               (let-view ([akb (slice-at axs k)])
                                                                 (let-view ([(aks akn) (optional-box-view akb)])
                                                                   (var [v : SqlResultCell (sql-null-cell)])
                                                                   (when (> akn 0)
                                                                     (let-view ([ek (slice-at aks 0)])
                                                                       (set! rc (perform SelEvalExpr joined-cols #t #f #t cs cn rid rhr gstep-sid
                                                                                                     ec #f #f #f ers ern 0 #f 0 0 entries-row #f wentries-row ek #t v))))
                                                                   (when (= rc SEL_OK) (vec-push! av v))))))))
                                                       (when (= rc SEL_OK)
                                                         (let ([do-step
                                                                (or (not (field an distinct))
                                                                    (if (> (vec-len av) 0)
                                                                        (let-view ([(avs avn) (vec-slice av)])
                                                                          (if (> avn 0)
                                                                              (let-view ([a0 (slice-at avs 0)])
                                                                                (sel-agg-step-cell! groups gi a a0 #f null-c))
                                                                              (sel-agg-step-cell! groups gi a null-c #f null-c)))
                                                                        (sel-agg-step-cell! groups gi a null-c #f null-c)))])
                                                           (when do-step
                                                             (var [dummy-out : SqlResultCell (sql-null-cell)])
                                                             (ignore (sql-user-visit! cu gi a
                                                                       (lambda ([f : (Ref F)] [st : (Mut (SqlUserState T))])
                                                                         (call-udf f st av #f dummy-out))))
                                                             (let ([uerr (perform SelGetErr)])
                                                               (when (!= uerr SEL_OK) (set! rc uerr)))))))]
                                                    [(field an star)
                                                     (ignore (sel-agg-step-cell! groups gi a null-c #f null-c))]
                                                    [else
                                                     (with-view ([args-b an -> args])
                                                       (let-view ([(axs argc) (boxed-slice-view args-b)])
                                                         (var [fast-done : bool #f])
                                                         (when (and (= argc 1) (not outer-has-aw))
                                                           (let-view ([a0b (slice-at axs 0)])
                                                             (let-view ([(a0s a0n) (optional-box-view a0b)])
                                                               (when (> a0n 0)
                                                                 (let-view ([e0 (slice-at a0s 0)])
                                                                   (let ([bci (sel-bound-col-idx e0 gstep-sid)])
                                                                     (when (and (>= bci 0) (< (zext u64 bci) cn))
                                                                       (let-view ([cv (slice-at cs (zext u64 bci))])
                                                                         (ignore (sel-agg-step-cell! groups gi a cv #f null-c)))
                                                                       (set! fast-done #t))))))))
                                                         (when (not fast-done)
                                                           (var [v0 : SqlResultCell (sql-null-cell)])
                                                           (var [v1 : SqlResultCell (sql-null-cell)])
                                                           (when (>= argc 1)
                                                             (let-view ([a0b (slice-at axs 0)])
                                                               (let-view ([(a0s a0n) (optional-box-view a0b)])
                                                                 (when (> a0n 0)
                                                                   (let-view ([e0 (slice-at a0s 0)])
                                                                     (set! rc (sel-eval-agg-arg! udfs groups a e0 joined-cols #f cs cn rid rhr gstep-sid outer-has-aw v0)))))))
                                                           (when (and (= rc SEL_OK) (>= argc 2))
                                                             (let-view ([a1b (slice-at axs 1)])
                                                               (let-view ([(a1s a1n) (optional-box-view a1b)])
                                                                 (when (> a1n 0)
                                                                   (let-view ([e1 (slice-at a1s 0)])
                                                                     (if (and (not outer-has-aw)
                                                                              (sel-try-bound-leaf! e1 cs cn rid rhr gstep-sid v1))
                                                                         (set! rc SEL_OK)
                                                                         (set! rc (perform SelEvalExpr joined-cols #t #f #t cs cn rid rhr gstep-sid
                                                                                                       ec #f #f #f ers ern 0 #f 0 0 entries-row #f wentries-row e1 #t v1))))))))
                                                           (when (= rc SEL_OK)
                                                             (ignore (sel-agg-step-cell! groups gi a v0 (>= argc 2) v1))))))]))))))))
                                      (sql-aggs-settle! groups gi r)))))))))))))))
          ;; Top-K group ORDER BY optimization
          (var [group-lim : i64 -1])
          (var [group-off : i64 0])
          (when (and (= rc SEL_OK) (> jnr 0) (> n-gb 0) has-sorter (<= on 32)
                     has-lim (not has-wins) (not (field c distinct)))
            (var [all-in-gb : bool #t])
            (for-index ([oi on])
              (when all-in-gb
                (let-view ([item (slice-at order-by oi)])
                  (let ([ocol (sql-order-column sorter oi #f)]
                        [ocoll (sql-order-coll sorter oi)])
                    (var [mg : i32 -1])
                    (var [gcoll : u8 ocoll])
                    (with-view ([oeb item -> expr])
                      (let-view ([(oes oen) (optional-box-view oeb)])
                        (when (> oen 0)
                          (let-view ([oe0 (slice-at oes 0)])
                            (when (= (field oe0 kind) EXPR_COLLATE)
                              (set! gcoll (sel-explicit-collation colls oe0)))
                            (with-view ([gb c -> group-by])
                              (let-view ([(gbs gbn) (boxed-slice-view gb)])
                                (if (and (>= ocol 0) (< (zext u64 ocol) np))
                                    (let-view ([pr (slice-at projs (zext u64 ocol))])
                                      (with-view ([pe pr -> expr])
                                        (let-view ([(ps pn) (optional-box-view pe)])
                                          (when (> pn 0)
                                            (let-view ([oe (slice-at ps 0)])
                                              (for-index ([g gbn])
                                                (when (< mg 0)
                                                  (let-view ([gb-b (slice-at gbs g)])
                                                    (let-view ([(gs gn) (optional-box-view gb-b)])
                                                      (when (and (> gn 0)
                                                                 (let-view ([ge (slice-at gs 0)])
                                                                   (sel-resolve-group-match? oe ge projs np)))
                                                        (set! mg (trunc i32 g))))))))))))
                                    (for-index ([g gbn])
                                      (when (< mg 0)
                                        (let-view ([gb-b (slice-at gbs g)])
                                          (let-view ([(gs gn) (optional-box-view gb-b)])
                                            (when (and (> gn 0)
                                                       (let-view ([ge (slice-at gs 0)])
                                                         (sel-resolve-group-match? oe0 ge projs np)))
                                              (set! mg (trunc i32 g))))))))))))))
                    (set! all-in-gb (sql-groups-order! g-index mg (field item desc) (field item nulls-order) #t gcoll))))))
            (when all-in-gb
              (let ([lrc (sql-sel-eval-limit-offset! #t has-lim lim-expr has-off has-off off-expr group-lim group-off)])
                (when (!= lrc SEL_OK) (set! rc lrc)))))
          (when (= rc SEL_OK)
            (unless (handle (sql-groups-finish! g-index groups group-lim group-off)
                      [(SqlCheckInterrupt) (perform SelCheckInterrupt)])
              (set! rc (sel-abort-or-corrupt))))
          ;; Finalize each group -> HAVING -> projection / window input
          (when (= rc SEL_OK)
            (let ([agg-mode : i32 (if (> na 0) 2 1)])
              (loop ([gpos : u64 0])
                (when (= rc SEL_OK)
                  (let* ([out-nr (with-view ([orw out-rows -> rows]) (vec-len orw))]
                         [gi (sql-groups-at g-index gpos out-nr)])
                    (when (!= gi #xffffffffffffffff)
                      (time-slice-tick!)
                      (when (and (= (bitand gpos 63) 0) (perform SelCheckInterrupt))
                        (set! rc (sel-abort-or-corrupt)))
                      (when (= rc SEL_OK)
                        (let ([rep (sql-aggs-representative groups gi)])
                          (unless (handle (sql-aggs-row! groups gi entries-row)
                                    [(SqlFinalize idx user? ov)
                                     (if user?
                                         (ignore (sql-user-visit! cu gi idx
                                                   (lambda ([f : (Ref F)] [st : (Mut (SqlUserState T))])
                                                     (call-udf f st er #t ov))))
                                         (ignore (sel-err-lit! SEL_ERROR (bytes-lit "integer overflow"))))])
                            (set! rc SEL_CORRUPT))
                          (when (= rc SEL_OK)
                            (let ([ferr (perform SelGetErr)])
                              (when (!= ferr SEL_OK) (set! rc ferr))))
                          (when (= rc SEL_OK)
                            (with-view ([jrs joined-rows -> rows])
                              (let-view ([(jxs jn) (vec-slice jrs)] [(ers ern) (vec-slice er)])
                                (let ([has-rep (< rep jn)])
                                  (var [pass : i32 1])
                                  (with-view ([hb c -> having-expr])
                                    (let-view ([(hs hn) (optional-box-view hb)])
                                      (when (> hn 0)
                                        (let-view ([he (slice-at hs 0)])
                                          (set! pass
                                            (if (< rep jn)
                                                (let-view ([jrow (slice-at jxs rep)])
                                                  (with-view ([jvs jrow -> values])
                                                    (let-view ([(jcs jcn) (boxed-slice-view jvs)])
                                                      (perform SelEvalWhere joined-cols #t #f #t jcs jcn (field jrow rowid) (field jrow has-rowid) gfinal-sid agg-mode entries-row he))))
                                                (perform SelEvalWhere joined-cols #t #f #f ers ern 0 #f gfinal-sid agg-mode entries-row he)))
                                          (when (< pass 0) (set! rc (- 0 pass)))))))
                                  (when (and (= rc SEL_OK) (> pass 0))
                                    (if has-wins
                                        (unless (sql-windows-group! win-in rep entries-row) (set! rc SEL_CORRUPT))
                                        (set! rc
                                          (if (< rep jn)
                                              (let-view ([jrow (slice-at jxs rep)])
                                                (with-view ([jvs jrow -> values])
                                                  (let-view ([(jcs jcn) (boxed-slice-view jvs)])
                                                    (sel-project-final-row! out-cols out-rows projs np
                                                      joined-cols #f #t jcs jcn (field jrow rowid) (field jrow has-rowid) gfinal-sid
                                                      #f agg-mode entries-row #f wentries-row
                                                      has-sorter sorter order-by on gord-sid))))
                                              (sel-project-final-row! out-cols out-rows projs np
                                                joined-cols #f #f ers ern 0 #f gfinal-sid
                                                #f agg-mode entries-row #f wentries-row
                                                has-sorter sorter order-by on gord-sid)))))))))))
                      (recur (+ gpos 1))))))))
          (sql-user-finish! cu udfs))
        ;; Non-aggregate path
        (if has-wins
            (unless (sql-windows-sequence! win-in jnr) (set! rc SEL_CORRUPT))
            (let ([proj-sid (perform SelAllocScopeId)]
                  [osid (perform SelAllocScopeId)])
              (var [proj-limit : u64
                     (if (and (> early-stop-limit 0) (not (field c distinct))
                              (not has-sorter) (not has-lim) (not has-off))
                         (zext u64 early-stop-limit) #xffffffffffffffff)])
              (var [proj-start : u64 0])
              (var [has-moves : bool #f])
              ;; Check order-before-subqueries
              (var [has-subq : bool #f])
              (when (and has-lim has-out-lim-app (not (field c distinct))
                         (or (< row-limit jnr) has-off))
                (for-index ([i np])
                  (when (not has-subq)
                    (let-view ([pr (slice-at projs i)])
                      (when (with-view ([pe pr -> expr]) (sel-opt-expr-has-subq? pe))
                        (set! has-subq #t))))))
              (var [limited : bool has-subq])
              (when (and limited has-sorter)
                (for-index ([oi on])
                  (when limited
                    (var [icol : i32 -1])
                    (let-view ([item (slice-at order-by oi)])
                      (with-view ([oeb item -> expr])
                        (let-view ([(oes oen) (optional-box-view oeb)])
                          (when (> oen 0)
                            (let-view ([oe (slice-at oes 0)])
                              (set! icol (sel-input-order-column oe projs np joined-cols)))))))
                    (let ([jnc (with-view ([jv joined-cols -> values]) (boxed-slice-len jv))])
                      (unless (sql-order-input! sorter oi icol (trunc i32 jnc))
                        (set! limited #f)))))
                (when (and limited (> jnr 1))
                  (with-view ([jrs joined-rows -> rows])
                    (let-view ([(jxs jn) (vec-slice jrs)])
                      (for-index ([r jn])
                        (time-slice-tick!)
                        (when (and (= rc SEL_OK) (= (bitand r 63) 0) (perform SelCheckInterrupt))
                          (set! rc (sel-abort-or-corrupt)))
                        (when (= rc SEL_OK)
                          (let-view ([row (slice-at jxs r)])
                            (with-view ([vs row -> values])
                              (let-view ([(cs cn) (boxed-slice-view vs)])
                                (for-index ([oi on])
                                  (let ([col (sql-order-column sorter oi #t)])
                                    (when (and (>= col 0) (< (zext u64 col) cn))
                                      (let-view ([cell (slice-at cs (zext u64 col))])
                                        (sel-order-key-cell! sorter cell))))))))))))))
              (var [moves : SqlOrderMoves (if (and (= rc SEL_OK) limited has-sorter (> jnr 1))
                                              (handle (sql-order-moves sorter jnr)
                                                [(SqlCheckInterrupt) (perform SelCheckInterrupt)])
                                              (handle (sql-order-moves (sql-order-new 0 0) 0)
                                                [(SqlCheckInterrupt) #f]))])
              (when (and (= rc SEL_OK) limited has-sorter (> jnr 1) (not (field moves valid)))
                (set! rc (sel-abort-or-corrupt)))
              (when limited
                (when (and has-sorter (> jnr 1)) (set! has-moves #t))
                (set! has-sorter #f)
                (when has-off
                  (var [ulim : i64 -1])
                  (var [uoff : i64 0])
                  (let ([orc (sql-sel-eval-limit-offset! #f has-lim lim-expr #t has-off off-expr ulim uoff)])
                    (when (!= orc SEL_OK) (set! rc orc))
                    (when (> uoff 0) (set! proj-start (zext u64 uoff)))))
                (set! proj-limit row-limit)
                (mut-set! out-lim-app #t))
              (when (and (= rc SEL_OK) (< proj-start jnr))
                (let ([est (min (- jnr proj-start) proj-limit)])
                  (when (> est 8) (sql-results-reserve! out-rows est))))
              (loop ([pos : u64 (min proj-start jnr)]) #:invariant (<= pos jnr)
                (let ([out-nr (with-view ([orw out-rows -> rows]) (vec-len orw))])
                  (when (and (< pos jnr) (< out-nr proj-limit) (= rc SEL_OK))
                    (when (and (= (bitand pos 63) 0) (perform SelCheckInterrupt))
                      (set! rc SEL_ERROR))
                    (when (= rc SEL_OK)
                      (let ([r (if has-moves (sql-order-source moves pos) pos)])
                        (if (>= r jnr)
                            (set! rc SEL_CORRUPT)
                            (with-view ([jrs joined-rows -> rows])
                              (let-view ([(jxs jn) (vec-slice jrs)])
                                (when (< r jn)
                                  (let-view ([jrow (slice-at jxs r)])
                                    (with-view ([jvs jrow -> values])
                                      (let-view ([(jcs jcn) (boxed-slice-view jvs)])
                                        (let ([prc (sel-project-final-row! out-cols out-rows projs np
                                                     joined-cols #f #t jcs jcn (field jrow rowid) (field jrow has-rowid) proj-sid
                                                     #t 0 entries-row #f wentries-row
                                                     has-sorter sorter order-by on osid)])
                                          (when (!= prc SEL_OK) (set! rc prc))))))))))))
                    (recur (+! pos 1))))))))
    ;; Window Function Evaluation & Final Projection (directly in safe Bedrock!)
    (when (and has-wins (= rc SEL_OK))
      (let ([wsid (perform SelAllocScopeId)]
            [wpsid (perform SelAllocScopeId)]
            [wosid (perform SelAllocScopeId)]
            [w-agg-mode : i32 (if (> na 0) 2 0)])
        (let ([wrc (sql-sel-eval-windows! wins nw na entries-row joined-cols single-has-rowid joined-rows wsid win-in)])
          (if (!= wrc SEL_OK)
              (set! rc wrc)
              (let ([n-win-in (sql-windows-len win-in)])
                (when (> n-win-in 8) (sql-results-reserve! out-rows n-win-in))
                (for-index ([r n-win-in])
                  (time-slice-tick!)
                  (when (and (= rc SEL_OK) (= (bitand r 63) 0) (perform SelCheckInterrupt))
                    (set! rc (sel-abort-or-corrupt)))
                  (when (= rc SEL_OK)
                    (if (not (sql-windows-project! win-in r entries-row wentries-row))
                        (set! rc SEL_CORRUPT)
                        (let ([jr (sql-windows-joined win-in r)])
                          (with-view ([jrs joined-rows -> rows])
                            (let-view ([(jxs jn) (vec-slice jrs)] [(ers ern) (vec-slice er)])
                              (let ([prc
                                     (if (< jr jn)
                                         (let-view ([jrow (slice-at jxs jr)])
                                           (with-view ([jvs jrow -> values])
                                             (let-view ([(jcs jcn) (boxed-slice-view jvs)])
                                               (sel-project-final-row! out-cols out-rows projs np
                                                 joined-cols #f #t jcs jcn (field jrow rowid) (field jrow has-rowid) wpsid
                                                 #t w-agg-mode entries-row #t wentries-row
                                                 has-sorter sorter order-by on wosid))))
                                         (sel-project-final-row! out-cols out-rows projs np
                                           joined-cols #f #f ers ern 0 #f wpsid
                                           #t w-agg-mode entries-row #t wentries-row
                                           has-sorter sorter order-by on wosid))])
                                (when (!= prc SEL_OK) (set! rc prc))))))))))))))
    ;; Propagate nested scalar subquery affinity onto out-cols
    (when (= rc SEL_OK)
      (with-view #:mut ([ov out-cols -> values])
        (let-view #:mut ([(cs cn) (boxed-slice-mut-view ov)])
          (for-index ([p (min np cn)])
            (let-view ([pr (slice-at projs p)])
              (with-view ([pe pr -> expr])
                (let-view ([(ps pn) (optional-box-view pe)])
                  (when (> pn 0)
                    (let-view ([e (slice-at ps 0)])
                      (var [saff : u8 0])
                      (when (sel-subq-affinity-of e saff)
                        (let-view #:mut ([col (slice-at cs p)])
                          (set-field! col affinity saff))))))))))))
    (when (!= rc SEL_OK) (return rc))
    ;; Final DISTINCT & ORDER BY
    (let ([final-nr (with-view ([orw out-rows -> rows]) (vec-len orw))])
      (when (and (field c distinct) (> final-nr 1))
        (let ([dok (with-view ([ov out-cols -> values])
                     (let-view ([(cs cn) (boxed-slice-view ov)])
                       (if has-sorter
                           (handle (sql-results-ordered-distinct! out-rows cs cn sorter)
                             [(SqlCheckInterrupt) (perform SelCheckInterrupt)])
                           (handle (sql-results-distinct! out-rows cs cn #f)
                             [(SqlCheckInterrupt) (perform SelCheckInterrupt)]))))])
          (unless dok (return (sel-abort-or-corrupt)))))
      (when has-sorter
        (unless (handle (sql-results-sort! out-rows sorter)
                  [(SqlCheckInterrupt) (perform SelCheckInterrupt)])
          (return (sel-abort-or-corrupt)))))
    SEL_OK))

(define-fn (sql-sel-exec-post-join! #:forall (T)
                                    [udfs : (Ref (SqlFunctions T))]
                                    [c : (Ref SqlCore)]
                                    [on : u64]
                                    [has-lim : bool] [has-off : bool]
                                    [limit-is-zero : bool] [row-limit : u64]
                                    [early-stop-limit : i32]
                                    [single-has-rowid : bool]
                                    [rem-where-len : u64]
                                    [joined-cols : (Mut SqlResultColumns)]
                                    [joined-rows : (Mut SqlResultRows)]
                                    [out-cols : (Mut SqlResultColumns)]
                                    [out-rows : (Mut SqlResultRows)]
                                    [out-lim-app : (Mut bool)]) -> i32
  #:effects (SelCheckInterrupt SelAllocScopeId SelEvalRemWhere SelRunPostBound)
  (let ([n-gb (with-view ([gb c -> group-by]) (boxed-slice-len gb))])
    ;; Step 2: Apply remaining WHERE predicates
    (when (> rem-where-len 0)
      (let* ([es-rem (and (> early-stop-limit 0)
                          (= n-gb 0)
                          (box-empty? (field c having-expr))
                          (not (field c distinct))
                          (= on 0)
                          (not has-lim)
                          (not has-off)
                          (not (sel-items-have-agg? udfs c)))]
             [stop-at (if es-rem (zext u64 early-stop-limit) #xffffffffffffffff)]
             [jnr (with-view ([jr joined-rows -> rows]) (vec-len jr))]
             [rem-sid (perform SelAllocScopeId)])
        (var [keep-n : u64 0])
        (for-index ([r jnr])
          (time-slice-tick!)
          (when (and (= (bitand r 63) 0) (perform SelCheckInterrupt))
            (return SEL_ERROR))
          (when (< keep-n stop-at)
            (let ([ok (perform SelEvalRemWhere r rem-sid joined-cols joined-rows)])
              (when (< ok 0) (return (- 0 ok)))
              (when (> ok 0)
                (when (!= keep-n r) (ignore (sql-results-swap! joined-rows keep-n r)))
                (set! keep-n (+ keep-n 1))))))
        (ignore (sql-results-limit! joined-rows 0 keep-n))))
    ;; Steps 3-6: Bind projection/aggregates/windows and execute post-bound pipeline
    (perform SelRunPostBound joined-cols joined-rows out-cols out-rows out-lim-app
             single-has-rowid limit-is-zero row-limit)))

;; ============================================================================
;; 5. View Execution (`exec-view-source`)
;; ============================================================================

(define-fn (sql-sel-exec-view! [vm : (Ref SqlDefinition)]
                               [has-alias : bool] [alias : (Ref (Slice u8 an))] [an : u64]
                               [limit-zero : bool] [view-depth : i32]
                               [out-cols : (Mut SqlResultColumns)]
                               [out-rows : (Mut SqlResultRows)]) -> i32
  #:effects (SelSetError SelViewHasCycle SelViewExecBody)
  (let ([blen (with-view ([bs vm -> body-sql]) (sel-cbytes-len bs))])
    (when (= blen 0)
      (let ([m (bytes-lit "corrupt view definition")]) (sel-err-b! SEL_ERROR m))
      (return SEL_ERROR)))
  (let ([is-circ
         (or (>= view-depth 32)
             (with-view ([vn vm -> name])
               (let ([vlen (sel-cbytes-len vn)])
                 (let-view ([(vs vcap) (bytes-slice vn)])
                   (if (<= vlen vcap)
                       (let-view ([sub (sub-slice vs 0 vlen)])
                         (perform SelViewHasCycle sub vlen))
                       #f)))))])
    (when is-circ
      (var [m : Bytes (bytes-lit "view ")])
      (with-view ([vn vm -> name])
        (let ([vlen (sel-cbytes-len vn)])
          (let-view ([(vs vcap) (bytes-slice vn)])
            (when (<= vlen vcap)
              (let-view ([sub (sub-slice vs 0 vlen)]) (bytes-append-slice! m sub vlen))))))
      (let ([t (bytes-lit " is circularly defined")])
        (let-view ([(ts tn) (bytes-slice t)]) (bytes-append-slice! m ts tn)))
      (sel-err-b! SEL_ERROR m)
      (return SEL_ERROR)))
  (let ([vrc (perform SelViewExecBody limit-zero out-cols out-rows)])
    (when (!= vrc SEL_OK)
      (sql-columns-drop! out-cols)
      (sql-results-drop! out-rows)
      (return vrc)))
  (let ([exp-cols (with-view ([vc vm -> columns]) (vec-len vc))]
        [got-cols (with-view ([ov out-cols -> values]) (boxed-slice-len ov))])
    (when (and (> exp-cols 0) (!= got-cols exp-cols))
      (sql-columns-drop! out-cols)
      (sql-results-drop! out-rows)
      (var [m : Bytes (bytes-lit "expected ")])
      (sel-append-u64! m exp-cols)
      (bytes-append-lit! m " columns for '")
      (with-view ([vn vm -> name])
        (let ([vlen (sel-cbytes-len vn)])
          (let-view ([(vs vcap) (bytes-slice vn)])
            (when (<= vlen vcap)
              (let-view ([sub (sub-slice vs 0 vlen)]) (bytes-append-slice! m sub vlen))))))
      (bytes-append-lit! m "' but got ")
      (sel-append-u64! m got-cols)
      (sel-err-b! SEL_ERROR m)
      (return SEL_ERROR))
    (with-view #:mut ([ov out-cols -> values])
      (let-view #:mut ([(cs cn) (boxed-slice-mut-view ov)])
        (if has-alias
            (sql-columns-qualify! cs cn alias an #t)
            (with-view ([vn vm -> name])
              (let ([vlen (sel-cbytes-len vn)])
                (let-view ([(vs vcap) (bytes-slice vn)])
                  (when (<= vlen vcap)
                    (let-view ([sub (sub-slice vs 0 vlen)])
                      (sql-columns-qualify! cs cn sub vlen #t)))))))
        (with-view ([vc vm -> columns])
          (let-view ([(cvs cvn) (vec-slice vc)])
            (for-index ([col cvn])
              (let-view ([cname (slice-at cvs col)])
                (let ([clen (sel-cbytes-len cname)])
                  (let-view ([(bs bcap) (bytes-slice cname)])
                    (when (<= clen bcap)
                      (let-view ([sub (sub-slice bs 0 clen)])
                        (ignore (sql-column-name! cs cn col sub clen (> bcap 0))))))))))))))
  (with-view #:mut ([rs out-rows -> rows])
    (let-view #:mut ([(rxs rn) (vec-mut-slice rs)])
      (for-index ([r rn])
        (let-view #:mut ([row (slice-at rxs r)])
          (set-field! row has-rowid #f)
          (set-field! row rowid 0)))))
  SEL_OK)

;; ============================================================================
;; 6. Full SELECT Core Orchestrator (`exec-select-core`)
;; ============================================================================

(define-fn (sel-opt-expr-has-subq? [ob : (Ref (OptionalBox SqlExpr))]) -> bool
  (let-view ([(s n) (optional-box-view ob)])
    (and (> n 0) (let-view ([e (slice-at s 0)]) (field (field e facts) subquery)))))

(define-fn (sql-core-has-subq? [c : (Ref SqlCore)]
                               [order-by : (Ref (Slice SqlTerm on))] [on : u64]
                               [lim-has-subq : bool] [off-has-subq : bool]) -> bool
  (when (or (with-view ([we c -> where-expr]) (sel-opt-expr-has-subq? we))
            (with-view ([he c -> having-expr]) (sel-opt-expr-has-subq? he))
            lim-has-subq off-has-subq)
    (return #t))
  (var [found : bool #f])
  (with-view ([its c -> items])
    (let-view ([(is in) (boxed-slice-view its)])
      (for-index ([i in])
        (when (not found)
          (let-view ([it (slice-at is i)])
            (when (with-view ([ex it -> expr]) (sel-opt-expr-has-subq? ex)) (set! found #t)))))))
  (when found (return #t))
  (with-view ([gbs c -> group-by])
    (let-view ([(gs gn) (boxed-slice-view gbs)])
      (for-index ([i gn])
        (when (not found)
          (let-view ([ge (slice-at gs i)])
            (when (sel-opt-expr-has-subq? ge) (set! found #t)))))))
  (when found (return #t))
  (for-index ([i on])
    (when (not found)
      (let-view ([oi (slice-at order-by i)])
        (when (with-view ([ex oi -> expr]) (sel-opt-expr-has-subq? ex)) (set! found #t)))))
  found)

(define-fn (sel-cstr-ci-eq? [c : (Ref CString)] [lit : Bytes]) -> bool
  (let-view ([(cs cn) (cstring-view c)]
             [(ls ln) (bytes-slice lit)])
    (and (= cn ln) (= (slice-cmp-nocase cs ls cn) 0))))

(define-fn (sel-is-sqlite-master? [tn : (Ref CString)]) -> bool
  (let-view ([(cs cn) (cstring-view tn)])
    (slice-match-ci cs cn
      ["sqlite_master"      #t]
      ["sqlite_schema"      #t]
      ["sqlite_temp_master" #t]
      ["sqlite_temp_schema" #t]
      [else                 #f])))

(define-fn (sql-sel-exec-core! #:forall (T)
                               [udfs : (Ref (SqlFunctions T))]
                               [c : (Ref SqlCore)]
                               [order-by : (Ref (Slice SqlTerm on))] [on : u64]
                               [has-lim : bool] [lim-expr : (Ref SqlExpr)] [lim-has-subq : bool]
                               [has-off : bool] [off-expr : (Ref SqlExpr)] [off-has-subq : bool]
                               [early-stop-limit : i32]
                               [has-attached-env : bool]
                               [jcols : (Mut SqlResultColumns)]
                               [jrows : (Mut SqlResultRows)]
                               [out-j-borrowed : (Mut bool)]
                               [out-cols : (Mut SqlResultColumns)]
                               [out-rows : (Mut SqlResultRows)]
                               [out-lim-app : (Mut bool)]) -> i32
  #:effects (SelSetError SelCheckInterrupt SelAllocScopeId SelEvalExpr SelEvalWhere SelExprMeta
             SelSeqTakeRight SelSeqEvalTvf SelSeqEvalResOn SelSeqBindEquiOn SelSeqEvalHashKeys
             SelDpPrepStep SelDpEvalDriveKey SelDpGetRow SelDpPkMatchRow SelDpIdxScanOne
             SelDpStreamHashScan SelDpScanCand SelDpEvalResPair SelDpEmptySchema SelDpEndStep
             SelEvalRemWhere SelRunPostBound
             SelCoreFastPath SelCoreInitSrcs SelCoreLoadSrc SelCoreEmptySchema
             SelCoreDpSetup SelCoreDpFinish SelCoreSeqSetup SelCoreSeqFinish
             SelCorePushWhere SelCoreCleanup SqlCollate)
  (mut-set! out-lim-app #f)
  (mut-set! out-j-borrowed #f)
  (when (field c is-values)
    (let ([vrc (sql-sel-exec-values! c out-cols out-rows)])
      (when (!= vrc SEL_OK)
        (sql-columns-drop! out-cols)
        (sql-results-drop! out-rows))
      (return vrc)))
  (var [limit-is-zero : bool #f])
  (var [row-limit : u64 #xffffffffffffffff])
  (when has-lim
    (var [lv : i64 -1])
    (var [ov : i64 0])
    (let ([lrc (sql-sel-eval-limit-offset! #t has-lim lim-expr #f has-off off-expr lv ov)])
      (when (!= lrc SEL_OK) (return lrc))
      (when (>= lv 0) (set! row-limit (zext u64 lv)))
      (when (= lv 0) (set! limit-is-zero #t))))
  (let ([nf (with-view ([fr c -> from]) (boxed-slice-len fr))])
    (var [has-special-from : bool #f])
    (with-view ([fr c -> from])
      (let-view ([(fs fn) (boxed-slice-view fr)])
        (for-index ([i fn])
          (when (not has-special-from)
            (let-view ([fi (slice-at fs i)])
              (when (or (field fi is-tvf) (!= (field fi as-of-kind) 0))
                (set! has-special-from #t)))))))
    (when (and (not limit-is-zero) (not has-special-from))
      (let ([has-attached
             (or has-attached-env
                 (and (= nf 1)
                      (with-view ([fr c -> from])
                        (let-view ([(fs fn) (boxed-slice-view fr)])
                          (and (> fn 0)
                               (let-view ([f0 (slice-at fs 0)])
                                 (with-view ([sn f0 -> schema-name]) (not (cstring-null? sn)))))))))])
        (if has-attached
            (let ([can-att-fp
                   (and (= nf 1)
                        (with-view ([fr c -> from])
                          (let-view ([(fs fn) (boxed-slice-view fr)])
                            (and (> fn 0)
                                 (let-view ([f0 (slice-at fs 0)])
                                   (and (box-empty? (field f0 subq))
                                        (not (field f0 is-tvf))
                                        (= (field f0 as-of-kind) 0)
                                        (with-view ([tn f0 -> table-name])
                                          (and (not (cstring-null? tn)) (not (sel-is-sqlite-master? tn)))))))))
                        (not (sql-core-has-subq? c order-by on lim-has-subq off-has-subq)))])
              (when can-att-fp
                (var [ferr : i32 SEL_OK])
                (let ([hit (perform SelCoreFastPath #t ferr)])
                  (when (!= hit 0) (return ferr)))))
            (begin
              (var [ferr : i32 SEL_OK])
              (let ([hit (perform SelCoreFastPath #f ferr)])
                (when (!= hit 0) (return ferr)))))))
    ;; Step 1: Materialize FROM sources
    (var [single-has-rowid : bool #f])
    (var [rem-where-len : u64 0])
    (if (= nf 0)
        (begin
          (sql-columns-init! jcols 0)
          (sql-results-push-empty! jrows)
          (when (not (box-empty? (field c where-expr)))
            (set! rem-where-len (perform SelCorePushWhere))))
        (begin
          (perform SelCoreInitSrcs (trunc i32 nf))
          (with-view ([fr c -> from])
            (let-view ([(fs fn) (boxed-slice-view fr)])
              (for-index ([i fn])
                (let ([skind : i32
                       (let-view ([fi (slice-at fs i)])
                         (cond
                           [(not (box-empty? (field fi subq))) 0]
                           [(field fi is-tvf) 1]
                           [(!= (field fi as-of-kind) 0) 2]
                           [(not (box-empty? (field fi tvf-expr))) 3]
                           [(with-view ([tn fi -> table-name])
                              (and (not (cstring-null? tn)) (sel-is-sqlite-master? tn))) 4]
                           [else 5]))])
                  (let ([lrc (perform SelCoreLoadSrc i skind limit-is-zero single-has-rowid)])
                    (when (!= lrc SEL_OK)
                      (perform SelCoreCleanup 0 (trunc i32 (+ i 1)))
                      (return lrc)))))))
          (var [use-multi : bool
                (and (>= nf 2) (<= nf 64)
                     (with-view ([fr c -> from])
                       (let-view ([(fs fn) (boxed-slice-view fr)])
                         (and (> fn 0)
                              (let-view ([f0 (slice-at fs 0)]) (box-empty? (field f0 tvf-expr)))))))])
          (when use-multi
            (with-view ([fr c -> from])
              (let-view ([(fs fn) (boxed-slice-view fr)])
                (for-index ([i fn])
                  (when (and (> i 0) use-multi)
                    (let-view ([fi (slice-at fs i)])
                      (when (or (= (field fi join-kind) JOIN_LEFT)
                                (field fi natural)
                                (> (with-view ([uc fi -> using-cols]) (boxed-slice-len uc)) 0)
                                (not (box-empty? (field fi tvf-expr))))
                        (set! use-multi #f))))))))
          (cond
            [limit-is-zero
             (perform SelCoreEmptySchema jcols)
             (perform SelCoreCleanup 0 (trunc i32 nf))]
            [use-multi
             (var [first-idx : i32 0])
             (let ([dpr (perform SelCoreDpSetup jcols jrows out-cols out-rows first-idx rem-where-len)])
               (when (< dpr 0) (return (- 0 dpr)))
               (when (= dpr 2) (return SEL_OK))
               (when (= dpr 0)
                 (let ([drc (sql-sel-exec-dp-joins! nf first-idx jcols jrows)])
                   (perform SelCoreDpFinish drc rem-where-len)
                   (when (!= drc SEL_OK) (return drc)))))]
            [else
             (let ([src (perform SelCoreSeqSetup jcols jrows out-j-borrowed rem-where-len)])
               (when (!= src SEL_OK) (return src)))
             (when (> nf 1)
               (let ([jrc (sql-sel-exec-seq-joins! c jcols jrows)])
                 (perform SelCoreSeqFinish)
                 (when (!= jrc SEL_OK) (return jrc))))
             (when (= nf 1)
               (perform SelCoreSeqFinish))])))
    ;; Steps 2-6: Remaining WHERE, projection, GROUP BY/HAVING, windows, DISTINCT & ORDER BY
    (let ([prc (sql-sel-exec-post-join! udfs c on has-lim has-off limit-is-zero row-limit
                                        early-stop-limit single-has-rowid rem-where-len
                                        jcols jrows out-cols out-rows out-lim-app)])
      (perform SelCoreCleanup 1 0)
      (when (!= prc SEL_OK)
        (sql-columns-drop! out-cols)
        (sql-results-drop! out-rows))
      prc)))

;; ============================================================================
;; 7. Expression Subquery Evaluator (`mvcc_ev_subq`)
;; ============================================================================

(define-fn (sql-eval-subq! [e : (Ref SqlExpr)] [out : (Mut SqlResultCell)]) -> bool
  #:effects (SelSetError EvSubqEvalLhs EvSubqInCache EvSubqExecSelect EvSubqExistsProbe
             EvSubqScalarHoist EvSubqSetAff EvSubqScalarEarlyStop SqlCollate)
  (let ([kind (field e kind)]
        [neg (field e negated)])
    (cond
      [(= kind EXPR_IN_SUBQ)
       (var [lhs : SqlResultCell (sql-null-cell)])
       (var [aff : u8 0]) (var [coll : u8 0]) (var [coll-str : i32 0])
       (when (!= (perform EvSubqEvalLhs e lhs aff coll coll-str) SEL_OK)
         (mut-set! out (sql-null-cell))
         (return #f))
       (var [cached-ans : i32 0])
       (let ([ch (perform EvSubqInCache e aff coll coll-str lhs cached-ans)])
         (when (< ch 0) (mut-set! out (sql-null-cell)) (return #f))
         (when (> ch 0)
           (mut-set! out (if (< cached-ans 0) (sql-null-cell) (sel-int-cell (sext i64 cached-ans))))
           (return #t)))
       (var [scols : SqlResultColumns (sel-empty-cols)])
       (var [srows : SqlResultRows (sel-empty-rows)])
       (when (!= (perform EvSubqExecSelect e 0 scols srows) SEL_OK)
         (mut-set! out (sql-null-cell))
         (return #f))
       (let ([snc (with-view ([sv scols -> values]) (boxed-slice-len sv))]
             [snr (with-view ([sr srows -> rows]) (vec-len sr))])
         (when (!= snc 1)
           (let ([m (bytes-lit "only a single result allowed for a SELECT that is part of an expression")])
             (sel-err-b! SEL_ERROR m))
           (mut-set! out (sql-null-cell))
           (return #f))
         (when (= snr 0)
           (mut-set! out (sel-int-cell (if neg 1 0)))
           (return #t))
         (when (= (field lhs tag) 5)
           (mut-set! out (sql-null-cell))
           (return #t))
         (let* ([col0-aff (with-view ([sv scols -> values])
                            (let-view ([(cs cn) (boxed-slice-view sv)])
                              (if (> cn 0)
                                  (let-view ([c0 (slice-at cs 0)]) (field c0 affinity))
                                  AFF_NONE)))]
                [col0-coll (with-view ([sv scols -> values])
                             (let-view ([(cs cn) (boxed-slice-view sv)])
                               (if (> cn 0)
                                   (let-view ([c0 (slice-at cs 0)]) (field c0 collation))
                                   COLL_BINARY)))]
                [aff-b (sql-cmp-column-affinity col0-aff)]
                [eff-coll (if (>= coll-str 1) coll col0-coll)])
           (var [members : SqlInSet (sql-in-new aff aff-b eff-coll snr)])
           (with-view ([sr srows -> rows])
             (let-view ([(rxs rn) (vec-slice sr)])
               (for-index ([r rn])
                 (let-view ([row (slice-at rxs r)])
                   (with-view ([vs row -> values])
                     (let-view ([(cs cn) (boxed-slice-view vs)])
                       (when (> cn 0)
                         (let-view ([c0 (slice-at cs 0)])
                           (let-view ([(bs bn) (sql-cell-bytes c0)])
                             (sql-in-add! members (field c0 tag) (field c0 i) (field c0 f) bs bn))))))))))
           (let ([ans (let-view ([(bs bn) (sql-cell-bytes lhs)])
                        (sql-in-test! members neg (field lhs tag) (field lhs i) (field lhs f) bs bn))])
             (mut-set! out (if (< ans 0) (sql-null-cell) (sel-int-cell (sext i64 ans))))
             #t)))]
      [(= kind EXPR_EXISTS)
       (var [has : i32 0])
       (let ([pr (perform EvSubqExistsProbe e has)])
         (when (< pr 0) (mut-set! out (sql-null-cell)) (return #f))
         (when (> pr 0)
           (mut-set! out (sel-int-cell (if neg (if (!= has 0) 0 1) (if (!= has 0) 1 0))))
           (return #t)))
       (let ([can-es
              (with-view ([sq e -> subq])
                (let-view ([(ss sn) (optional-box-view sq)])
                  (and (> sn 0)
                       (let-view ([sel (slice-at ss 0)])
                         (and (= (with-view ([cs sel -> cores]) (boxed-slice-len cs)) 1)
                              (box-empty? (field sel limit-expr))
                              (box-empty? (field sel offset-expr))
                              (= (with-view ([ob sel -> order-by]) (boxed-slice-len ob)) 0))))))])
         (var [scols : SqlResultColumns (sel-empty-cols)])
         (var [srows : SqlResultRows (sel-empty-rows)])
         (when (!= (perform EvSubqExecSelect e (if can-es 1 0) scols srows) SEL_OK)
           (mut-set! out (sql-null-cell))
           (return #f))
         (let ([h (with-view ([sr srows -> rows]) (> (vec-len sr) 0))])
           (mut-set! out (sel-int-cell (if neg (if h 0 1) (if h 1 0))))
           #t))]
      [(= kind EXPR_SUBQ)
       (var [hv : SqlResultCell (sql-null-cell)])
       (let ([hr (perform EvSubqScalarHoist e hv)])
         (when (< hr 0) (mut-set! out (sql-null-cell)) (return #f))
         (when (> hr 0) (mut-set! out hv) (return #t)))
       (let ([es : i32 (if (perform EvSubqScalarEarlyStop e) 1 0)])
         (var [scols : SqlResultColumns (sel-empty-cols)])
         (var [srows : SqlResultRows (sel-empty-rows)])
         (when (!= (perform EvSubqExecSelect e es scols srows) SEL_OK)
           (mut-set! out (sql-null-cell))
           (return #f))
         (let ([snc (with-view ([sv scols -> values]) (boxed-slice-len sv))]
               [snr (with-view ([sr srows -> rows]) (vec-len sr))])
           (when (!= snc 1)
             (let ([m (bytes-lit "only a single result allowed for a SELECT that is part of an expression")])
               (sel-err-b! SEL_ERROR m))
             (mut-set! out (sql-null-cell))
             (return #f))
           (let ([c0-aff (with-view ([sv scols -> values])
                           (let-view ([(cs cn) (boxed-slice-view sv)])
                             (if (> cn 0) (let-view ([c0 (slice-at cs 0)]) (field c0 affinity)) 0)))])
             (perform EvSubqSetAff e c0-aff))
           (if (> snr 0)
               (with-view ([sr srows -> rows])
                 (let-view ([(rxs rn) (vec-slice sr)])
                   (if (> rn 0)
                       (let-view ([r0 (slice-at rxs 0)])
                         (with-view ([vs r0 -> values])
                           (let-view ([(cs cn) (boxed-slice-view vs)])
                             (if (> cn 0)
                                 (let-view ([c0 (slice-at cs 0)]) (mut-set! out (sql-cell-clone c0)))
                                 (mut-set! out (sql-null-cell))))))
                       (mut-set! out (sql-null-cell)))))
               (mut-set! out (sql-null-cell)))
           #t))]
      [else
       (mut-set! out (sql-null-cell))
       #t])))
