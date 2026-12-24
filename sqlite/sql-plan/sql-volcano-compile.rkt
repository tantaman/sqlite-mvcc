#lang bedrock

;; 0-Unsafe, Z3-Verified Volcano Stream Compilation Engine (`sqlite/sql-volcano-compile.rkt`).
;;
;; Migrates the full Volcano streaming query compiler front-end from
;; `sqlite/engine/plan.brk`, `scans.brk`, `join-plan.brk`, and `stream.brk`:
;;   1. `sql-vc-collect-conjuncts!`       — Top-level AND conjunct collector
;;   2. `sql-vc-eval-limit-offset!`       — Evaluates LIMIT/OFFSET into `SqlPlanLimits`
;;   3. `sql-vc-build-table-cols!`        — Builds `SqlResultColumns` for a base table
;;   4. `sql-vc-build-single-table!`      — Single-table streaming plan compiler
;;   5. `sql-vc-build-join!`              — Multi-table streaming join compiler
;;   6. `sql-vc-build-group-single!`      — Single-table streaming GROUP BY source builder
;;   7. `sql-vc-build-select-core!`       — SelectCore dispatcher (agg / single / join)
;;   8. `sql-vc-open-union-branch!`       — UNION ALL branch streaming / fallback opener
;;   9. `sql-vc-compile-stream!`          — Top-level SelectStmt -> SqlPlan compiler

(require (for-syntax racket/base)
         bedrock/std/vec
         bedrock/std/cstring
         bedrock/std/optional-box
         bedrock/std/bytes-sugar
         "../common/bytes.rkt"
         "../grammar/sql-lexer-safe.rkt"
         "../grammar/sql-parser-ast.rkt"
         "../common/sql-cell.rkt"
         "../sql-core/sql-eval.rkt"
         "../sql-core/sql-results.rkt"
         "../sql-core/sql-result-columns.rkt"
         "../sql-core/sql-table.rkt"
         "../sql-core/sql-collation.rkt"
         "../sql-core/sql-enums.rkt"
         "../sql-core/sql-functions.rkt"
         "../sql-core/sql-tree.rkt"
         "../sql-core/sql-scope.rkt"
         "../sql-core/sql-plan-columns.rkt"
         "sql-plan-join.rkt"
         "sql-plan-bind.rkt"
         "../sql-core/sql-plan.rkt"
         "sql-volcano-plan.rkt")

(provide VcSetError VcCheckPageErr VcClearErr VcGetErr VcEvalOuterExpr
         VcResolveTable VcBuildTableCols
         VcBindProj VcFreeProj VcProjMask VcExprMask VcProjOrderOk VcBindOutput
         VcPreHoist VcTryLooseSkip VcTryOrderedOffset
         VcTermReset VcTermPush
         VcTrySingleOrderScan VcOpenBaseScan
         VcExecSubq VcMaterializeCore
         VcJoinReset VcJoinSetBase VcJoinSetSubq VcJoinBuildCols VcJoinMasks
         VcJoinRunStream VcJoinEmpty VcProjectJoin VcJoinCleanup
         VcGroupLoose VcGroupFinish
         sql-vc-collect-conjuncts!
         sql-vc-eval-limit-offset!
         sql-vc-build-table-cols!
         sql-vc-build-single-table!
         sql-vc-build-join!
         sql-vc-build-group-single!
         sql-vc-build-group!
         sql-vc-build-select-core!
         sql-vc-open-union-branch!
         sql-vc-compile-stream!)

;; ============================================================================
;; Effects connecting 0-unsafe Volcano stream compilation to engine/bridge
;; ============================================================================

(define-effect (VcSetError [code : i32] [msg : (Ref (Slice u8 n))] [n : u64]) -> Unit #:call)
(define-effect (VcCheckPageErr) -> bool #:call)
(define-effect (VcClearErr) -> Unit #:call)
(define-effect (VcGetErr) -> i32 #:call)
(define-effect (VcEvalOuterExpr [e : (Ref SqlExpr)] [out : (Mut SqlResultCell)]) -> i32 #:call)

(define-effect (VcResolveTable [fi : (Ref SqlFrom)] [check-index : bool] [allow-schema : bool]
                               [out-tok : (Mut u64)] [out-tid : (Mut i32)]
                               [out-rich : (Mut bool)] [out-wo-rowid : (Mut bool)]
                               [out-ncols : (Mut i32)]) -> bool #:call)
(define-effect (VcBuildTableCols [tm-tok : u64] [fi : (Ref SqlFrom)]
                                 [out-cols : (Mut SqlResultColumns)]) -> Unit #:call)

;; Projection binding & masking (implemented directly in `core_bridge.rkt`)
(define-effect (VcBindProj [c : (Ref SqlCore)] [cols : (Ref SqlResultColumns)]
                           [has-rowid : bool] [direct : bool]
                           [out-tok : (Mut u64)] [out-n : (Mut i32)]) -> i32 #:call)
(define-effect (VcFreeProj [tok : u64]) -> Unit #:call)
(define-effect (VcProjMask [tm-tok : u64] [fi : (Ref SqlFrom)] [proj-tok : u64]) -> u64 #:call)
(define-effect (VcExprMask [tm-tok : u64] [fi : (Ref SqlFrom)] [e : (Ref SqlExpr)]
                           [mask : (Mut u64)]) -> bool #:call)
(define-effect (VcProjOrderOk [order : (Ref (Slice SqlTerm on))] [on : u64] [proj-tok : u64]) -> bool #:call)
(define-effect (VcBindOutput [plan : (Mut SqlPlan)] [proj-tok : u64] [distinct : bool]
                             [order : (Ref (Slice SqlTerm on))] [on : u64]
                             [limit : u64] [offset : u64]) -> bool #:call)

;; Hoisting & specialized single-table scan openers
;; Evaluate the subqueries of a condition and note the results in the
;; plan. Returns 0 to go on, 1 to decline, -1 on an error.
(define-effect (VcPreHoist [plan : (Mut SqlPlan)] [e : (Ref SqlExpr)] [cols : (Ref SqlResultColumns)]
                           [has-rowid : bool]) -> i32 #:call)
;; Returns: 2=matched & emitted, 1=matched & declined, 0=not matched, -1=error
(define-effect (VcTryLooseSkip [plan : (Mut SqlPlan)] [c : (Ref SqlCore)]
                               [order : (Ref (Slice SqlTerm on))] [on : u64]
                               [limits : (Ref SqlPlanLimits)]) -> i32 #:call)
(define-effect (VcTryOrderedOffset [plan : (Mut SqlPlan)] [c : (Ref SqlCore)]
                                   [order : (Ref (Slice SqlTerm on))] [on : u64]
                                   [has-lim : bool] [lim : (Ref SqlExpr)]
                                   [has-off : bool] [off : (Ref SqlExpr)]
                                   [limits : (Ref SqlPlanLimits)]
                                   [out-declined : (Mut bool)]) -> i32 #:call)

;; Conjunct scratch accumulator (owned in `core_bridge.rkt`)
(define-effect (VcTermReset) -> Unit #:call)
(define-effect (VcTermPush [e : (Ref SqlExpr)]) -> u64 #:call)

;; Single-table ordered / base scan openers
(define-effect (VcTrySingleOrderScan [plan : (Mut SqlPlan)] [tm-tok : u64] [fi : (Ref SqlFrom)]
                                     [proj-tok : u64]
                                     [order : (Ref (Slice SqlTerm on))] [on : u64]
                                     [col-mask : u64] [has-lim : bool] [offset : u64]
                                     [allow-skip : bool]
                                     [out-used-skip : (Mut bool)]
                                     [out-declined : (Mut bool)]) -> i32 #:call)
(define-effect (VcOpenBaseScan [plan : (Mut SqlPlan)] [tm-tok : u64] [fi : (Ref SqlFrom)]
                               [n-terms : u64] [base-mask : u64] [try-off : u64]
                               [out-used-skip : (Mut bool)] [out-declined : (Mut bool)]
                               [out-range-tok : (Mut u64)]) -> i32 #:call)

;; Subquery & fallback core materialization
(define-effect (VcExecSubq [subq : (Ref SqlSelect)] [has-alias : bool] [alias : (Ref CString)]
                           [out-cols : (Mut SqlResultColumns)]
                           [out-rows : (Mut SqlResultRows)]) -> i32 #:call)
(define-effect (VcMaterializeCore [plan : (Mut SqlPlan)] [c : (Ref SqlCore)]) -> i32 #:call)

;; Multi-table join state & streaming join execution (managed in `core_bridge.rkt`)
(define-effect (VcJoinReset [nf : u64]) -> Unit #:call)
(define-effect (VcJoinSetBase [i : u64] [tm-tok : u64] [tid : i32] [fi : (Ref SqlFrom)]) -> Unit #:call)
(define-effect (VcJoinSetSubq [i : u64] [fi : (Ref SqlFrom)]
                              [cols : (Mut SqlResultColumns)]
                              [rows : (Mut SqlResultRows)]) -> Unit #:call)
(define-effect (VcJoinBuildCols [c : (Ref SqlCore)] [nf : u64] [merged : bool]
                                [out-cols : (Mut SqlResultColumns)] [out-nc : (Mut i32)]) -> bool #:call)
(define-effect (VcJoinMasks [c : (Ref SqlCore)] [order : (Ref (Slice SqlTerm on))] [on : u64]
                            [nf : u64] [merged : bool]) -> Unit #:call)
(define-effect (VcJoinRunStream [plan : (Mut SqlPlan)] [c : (Ref SqlCore)]
                                [shape : (Ref SqlJoinShape)]
                                [inputs : (Ref (Slice SqlJoinInput nf))] [nf : u64]
                                [np : u64] [n : u64]
                                [order : (Ref (Slice SqlTerm on))] [on : u64]
                                [limits : (Ref SqlPlanLimits)]
                                [out-declined : (Mut bool)]
                                [out-range-tok : (Mut u64)]) -> i32 #:call)
(define-effect (VcJoinEmpty [plan : (Mut SqlPlan)] [c : (Ref SqlCore)] [nf : u64]
                            [out-cols : (Mut SqlResultColumns)] [out-nc : (Mut i32)]) -> bool #:call)
(define-effect (VcProjectJoin [plan : (Mut SqlPlan)] [c : (Ref SqlCore)]
                              [order : (Ref (Slice SqlTerm on))] [on : u64]
                              [limit : u64] [offset : u64]) -> i32 #:call)
(define-effect (VcJoinCleanup) -> Unit #:call)

;; Streaming GROUP BY helpers (`sql-volcano-group-plan!` + `sql-volcano-group-finish!`)
(define-effect (VcGroupLoose [c : (Ref SqlCore)] [order : (Ref (Slice SqlTerm on))] [on : u64]) -> bool #:call)
(define-effect (VcGroupFinish [plan : (Mut SqlPlan)] [c : (Ref SqlCore)]
                              [order : (Ref (Slice SqlTerm on))] [on : u64]
                              [limits : (Ref SqlPlanLimits)] [proj-tok : u64]
                              [positions : (Ref (Slice i64 ng))] [ng : u64]) -> i32 #:call)

;; ============================================================================
;; Local Helpers (0 unsafe)
;; ============================================================================

(define-fn (vc-empty-cols) -> SqlResultColumns #:inline always
  (SqlResultColumns (vec-into-boxed-slice (vec-new #:types (SqlResultColumn)))))

(define-fn (vc-empty-rows) -> SqlResultRows #:inline always
  (SqlResultRows (vec-new #:types (SqlResultRow))))

(define-fn (vc-bytes-cstr-len [b : (Ref Bytes)]) -> u64
  (let-view ([(s n) (bytes-slice b)])
    (loop ([i : u64 0]) #:invariant (<= i n)
      (if (and (< i n) (!= (slice-ref s i) 0)) (recur (+! i 1)) i))))

(define-fn (vc-opt-has-subq? [ob : (Ref (OptionalBox SqlExpr))]) -> bool
  (let-view ([(s n) (optional-box-view ob)])
    (and (> n 0) (let-view ([e (slice-at s 0)]) (field (field e facts) subquery)))))

(define-fn (vc-collect-rec! [e : (Ref SqlExpr)] [depth : i32]) -> u64
  #:effects (VcTermPush)
  (if (and (< depth 256) (= (field e kind) EXPR_BIN) (= (field e op) TOK_AND))
      (let ([n1 (with-view ([ea e -> a])
                  (let-view ([(s n) (optional-box-view ea)])
                    (if (> n 0) (let-view ([c (slice-at s 0)]) (vc-collect-rec! c (+ depth 1))) 0)))]
            [n2 (with-view ([eb e -> b])
                  (let-view ([(s n) (optional-box-view eb)])
                    (if (> n 0) (let-view ([c (slice-at s 0)]) (vc-collect-rec! c (+ depth 1))) 0)))])
        (+ n1 n2))
      (begin (ignore (perform VcTermPush e)) 1)))

(define-fn (sql-vc-collect-conjuncts! [ob : (Ref (OptionalBox SqlExpr))]) -> u64
  #:effects (VcTermPush)
  (let-view ([(s n) (optional-box-view ob)])
    (if (> n 0)
        (let-view ([e (slice-at s 0)]) (vc-collect-rec! e 0))
        0)))

;; ============================================================================
;; 1. Evaluate LIMIT / OFFSET into `SqlPlanLimits`
;; ============================================================================

(define-fn (sql-vc-eval-limit-offset! [s : (Ref SqlSelect)] [out : (Mut SqlPlanLimits)]) -> i32
  #:effects (VcEvalOuterExpr)
  (var [lim : i64 -1])
  (var [off : i64 0])
  (with-view ([lb s -> limit-expr] [ob s -> offset-expr])
    (let-view ([(ls ln) (optional-box-view lb)])
      (when (> ln 0)
        (var [lv : SqlResultCell (sql-null-cell)])
        (let ([rc (let-view ([le (slice-at ls 0)]) (perform VcEvalOuterExpr le lv))])
          (when (!= rc 0) (return -1))
          (when (!= (field lv tag) 5) (set! lim (sql-cell-integer lv))))
        (let-view ([(os on) (optional-box-view ob)])
          (when (> on 0)
            (var [ov : SqlResultCell (sql-null-cell)])
            (let ([rc (let-view ([oe (slice-at os 0)]) (perform VcEvalOuterExpr oe ov))])
              (when (!= rc 0) (return -1))
              (when (!= (field ov tag) 5) (set! off (sql-cell-integer ov)))))))))
  (if (sql-plan-limits! lim off out) 1 0))

;; ============================================================================
;; 2. Build Base Table Column Metadata (`SqlResultColumns`)
;; ============================================================================

(define-fn (sql-vc-build-table-cols! [tm : (Ref SqlTable)] [alias : (Ref CString)]
                                     [colls : (Ref SqlCollations)]
                                     [out : (Mut SqlResultColumns)]) -> Unit
  (let ([nc (with-view ([cs tm -> cols]) (vec-len cs))])
    (sql-columns-init! out nc)
    (with-view #:mut ([ov out -> values])
      (let-view #:mut ([(dst dn) (boxed-slice-mut-view ov)])
        (with-view ([tcols tm -> cols] [tnm tm -> name])
          (let-view ([(src sn) (vec-slice tcols)])
            (let ([lim (min dn sn)]
                  [tlen (vc-bytes-cstr-len tnm)])
              (for-index ([i lim])
                (let-view ([col (slice-at src i)])
                  (let ([coll (sql-column-collation colls tm (trunc i32 i))]
                        [aff (field col affinity)]
                        [is-ipk (field col is-int-pk)])
                    (with-view ([cname col -> name])
                      (let ([clen (vc-bytes-cstr-len cname)])
                        (let-view ([(cs ccap) (bytes-slice cname)])
                          (let ([ctake (min clen ccap)])
                            (let-view ([csub (sub-slice cs 0 ctake)])
                              (if (not (cstring-null? alias))
                                  (let-view ([(as an) (cstring-view alias)])
                                    (ignore (sql-column-set! dst dn i as an #t csub ctake #t aff coll is-ipk #f)))
                                  (let-view ([(ts tcap) (bytes-slice tnm)])
                                    (let ([ttake (min tlen tcap)])
                                      (let-view ([tsub (sub-slice ts 0 ttake)])
                                        (ignore (sql-column-set! dst dn i tsub ttake (> ttake 0) csub ctake #t aff coll is-ipk #f)))))))))))))))))))))

;; ============================================================================
;; 3. Single-Table Streaming Plan Builder (`volcano-build-single-table`)
;; ============================================================================

(define-fn (sql-vc-build-single-table! [plan : (Mut SqlPlan)]
                                       [c : (Ref SqlCore)]
                                       [order-by : (Ref (Slice SqlTerm on))] [on : u64]
                                       [has-lim : bool] [lim-e : (Ref SqlExpr)]
                                       [has-off : bool] [off-e : (Ref SqlExpr)]
                                       [limits : (Ref SqlPlanLimits)]
                                       [single-db-bound : bool] [allow-hoist : bool]
                                       [out-declined : (Mut bool)]
                                       [out-range-tok : (Mut u64)]) -> i32
  #:effects (VcGetErr VcResolveTable VcBuildTableCols
             VcBindProj VcFreeProj VcProjMask VcExprMask VcProjOrderOk VcBindOutput
             VcPreHoist VcTryLooseSkip VcTryOrderedOffset
             VcTermReset VcTermPush VcTrySingleOrderScan VcOpenBaseScan)
  (with-view ([fr c -> from])
    (let-view ([(fs nf) (boxed-slice-view fr)])
      (when (= nf 0) (return 0))
      (let-view ([fi (slice-at fs 0)])
        (var [tm-tok : u64 0])
        (var [tid : i32 0])
        (var [has-rich : bool #f])
        (var [wo-rowid : bool #f])
        (var [ncols : i32 0])
        (unless (perform VcResolveTable fi #t single-db-bound tm-tok tid has-rich wo-rowid ncols)
          (return 0))
        ;; Loose index skip scan for DISTINCT
        (when (field c distinct)
          (let ([lrc (perform VcTryLooseSkip plan c order-by on limits)])
            (when (< lrc 0) (return -1))
            (when (= lrc 2) (return 1))
            (when (= lrc 1) (return 0))))
        ;; Ordered offset scan fast path
        (when (and (> on 0) (not (field c distinct)))
          (let ([cp (sql-plan-checkpoint plan)]
                [saved-r (deref out-range-tok)])
            (var [decl : bool #f])
            (let ([orc (perform VcTryOrderedOffset plan c order-by on has-lim lim-e has-off off-e limits decl)])
              (when (!= (perform VcGetErr) 0) (return -1))
              (when decl
                (sql-plan-rollback! plan cp)
                (mut-set! out-range-tok saved-r)
                (mut-set! out-declined #t)
                (return 0))
              (when (!= orc 0) (return orc)))))
        ;; Bind projection
        (var [tcols : SqlResultColumns (vc-empty-cols)])
        (perform VcBuildTableCols tm-tok fi tcols)
        (var [proj-tok : u64 0])
        (var [proj-n : i32 0])
        (let ([prc (perform VcBindProj c tcols (not wo-rowid) #t proj-tok proj-n)])
          (when (<= prc 0) (return prc)))
        ;; Pre-hoist WHERE subqueries
        (when allow-hoist
          (with-view ([we c -> where-expr])
            (let-view ([(ws wn) (optional-box-view we)])
              (when (> wn 0)
                (let ([hrc (let-view ([w0 (slice-at ws 0)])
                             (perform VcPreHoist plan w0 tcols (not wo-rowid)))])
                  (when (!= hrc 0)
                    (perform VcFreeProj proj-tok)
                    (when (> hrc 0) (mut-set! out-declined #t))
                    (return (if (< hrc 0) -1 0))))))))
        ;; Collect WHERE conjuncts & projection column mask
        (perform VcTermReset)
        (let* ([n-conj (with-view ([we c -> where-expr]) (sql-vc-collect-conjuncts! we))]
               [proj-mask (perform VcProjMask tm-tok fi proj-tok)]
               [emp-o (vec-new #:types (SqlTerm))])
          ;; Try ordered table/index scan when ORDER BY present
          (when (> on 0)
            (let ([cp (sql-plan-checkpoint plan)]
                  [saved-r (deref out-range-tok)])
              (var [ord-skip : bool #f])
              (var [decl : bool #f])
              (let ([orc (perform VcTrySingleOrderScan plan tm-tok fi proj-tok order-by on
                                  proj-mask (field limits active) (field limits offset)
                                  (not (field c distinct)) ord-skip decl)])
                (when (or (< orc 0) decl)
                  (perform VcFreeProj proj-tok)
                  (sql-plan-rollback! plan cp)
                  (mut-set! out-range-tok saved-r)
                  (when decl (mut-set! out-declined #t))
                  (return (if (< orc 0) -1 0)))
                (when (= orc 1)
                  (let ([ok (let-view ([(eo eon) (vec-slice emp-o)])
                              (perform VcBindOutput plan proj-tok (field c distinct) eo eon
                                       (field limits limit) (if ord-skip 0 (field limits offset))))])
                    (perform VcFreeProj proj-tok)
                    (unless ok
                      (sql-plan-rollback! plan cp)
                      (mut-set! out-range-tok saved-r)
                      (mut-set! out-declined #t)
                      (return 0))
                    (return 1)))
                (when (or (not (field limits topk))
                          (and (field c distinct)
                               (not (perform VcProjOrderOk order-by on proj-tok))))
                  (perform VcFreeProj proj-tok)
                  (return 0)))))
          ;; Compute base scan column mask (proj + ORDER BY)
          (var [base-mask : u64 proj-mask])
          (var [need-all : bool (= proj-mask #xffffffffffffffff)])
          (for-index ([oi on])
            (when (not need-all)
              (let-view ([item (slice-at order-by oi)])
                (with-view ([ex item -> expr])
                  (let-view ([(es en) (optional-box-view ex)])
                    (when (> en 0)
                      (let-view ([e0 (slice-at es 0)])
                        (unless (perform VcExprMask tm-tok fi e0 base-mask)
                          (set! need-all #t)))))))))
          (when need-all (set! base-mask #xffffffffffffffff))
          ;; Open base scan + bind output
          (let ([try-off (if (and (= on 0) (field limits active) (not (field c distinct)))
                             (field limits offset) 0)]
                [cp (sql-plan-checkpoint plan)]
                [saved-r (deref out-range-tok)])
            (var [used-skip : bool #f])
            (var [decl : bool #f])
            (var [rng : u64 0])
            (let ([brc (perform VcOpenBaseScan plan tm-tok fi n-conj base-mask try-off used-skip decl rng)])
              (when (!= rng 0) (mut-set! out-range-tok rng))
              (when (or (!= brc 0) decl)
                (perform VcFreeProj proj-tok)
                (sql-plan-rollback! plan cp)
                (mut-set! out-range-tok saved-r)
                (when decl (mut-set! out-declined #t))
                (return (if (!= brc 0) -1 0))))
            (let ([ok (perform VcBindOutput plan proj-tok (field c distinct) order-by on
                               (field limits limit) (if used-skip 0 (field limits offset)))])
              (perform VcFreeProj proj-tok)
              (unless ok
                (sql-plan-rollback! plan cp)
                (mut-set! out-range-tok saved-r)
                (mut-set! out-declined #t)
                (return 0))
              1)))))))

;; ============================================================================
;; 4. Multi-Table Streaming Join Builder (`volcano-build-join` + `volcano-bind-join`)
;; ============================================================================

(define-fn (sql-vc-build-join! [plan : (Mut SqlPlan)]
                               [c : (Ref SqlCore)]
                               [order-by : (Ref (Slice SqlTerm on))] [on : u64]
                               [outer : bool]
                               [limits : (Ref SqlPlanLimits)]
                               [skip-project : bool]
                               [single-db-bound : bool] [allow-hoist : bool]
                               [out-declined : (Mut bool)]
                               [out-range-tok : (Mut u64)]) -> i32
  #:effects (VcGetErr VcResolveTable VcBindProj VcFreeProj VcBindOutput
             VcPreHoist VcTermReset VcTermPush VcExecSubq
             VcJoinReset VcJoinSetBase VcJoinSetSubq VcJoinBuildCols VcJoinMasks
             VcJoinRunStream VcJoinEmpty VcProjectJoin VcJoinCleanup)
  (let ([nf (with-view ([fr c -> from]) (boxed-slice-len fr))])
    (when (or (< nf 2) (> nf 64)) (return 0))
    (var [inputs : (Array SqlJoinInput 64) (array-repeat (SqlJoinInput 0 #f #f #f 0 0) 64)])
    (var [shape : SqlJoinShape (SqlJoinShape 0 0 0 #f #f #f #f)])
    (unless (let-view #:mut ([ia (array-slice inputs)])
              (sql-volcano-join-inputs-shape! c outer (> on 0) (field limits topk) ia 64 shape))
      (return 0))
    (perform VcJoinReset nf)
    (let ([cp (sql-plan-checkpoint plan)]
          [saved-r (deref out-range-tok)])
      ;; Pass 1: validate base tables & indexes before running any derived subqueries
      (var [rc : i32 1])
      (with-view ([fr c -> from])
        (let-view ([(fs fn) (boxed-slice-view fr)])
          (for-index ([i (min fn 64)])
            (when (= rc 1)
              (let-view ([fi (slice-at fs i)])
                (when (or (with-view ([sn fi -> schema-name]) (not (cstring-null? sn)))
                          (field fi is-tvf)
                          (!= (field fi as-of-kind) 0))
                  (set! rc 0))
                (when (and (= rc 1) (box-empty? (field fi subq)))
                  (var [tm-tok : u64 0])
                  (var [tid : i32 0])
                  (var [rich : bool #f])
                  (var [wor : bool #f])
                  (var [nc : i32 0])
                  (if (perform VcResolveTable fi #t single-db-bound tm-tok tid rich wor nc)
                      (begin
                        (let ([cur (array-ref inputs i)])
                          (array-set! inputs i (SqlJoinInput (field cur kind) (field cur base)
                                                             (field cur merged) (field cur not-indexed)
                                                             nc (field cur on-count))))
                        (perform VcJoinSetBase i tm-tok tid fi))
                      (set! rc 0))))))))
      ;; Pass 2: materialize derived FROM subqueries
      (when (= rc 1)
        (with-view ([fr c -> from])
          (let-view ([(fs fn) (boxed-slice-view fr)])
            (for-index ([i (min fn 64)])
              (when (= rc 1)
                (let-view ([fi (slice-at fs i)])
                  (with-view ([sb fi -> subq])
                    (let-view ([(ss sn) (optional-box-view sb)])
                      (when (> sn 0)
                        (var [scols : SqlResultColumns (vc-empty-cols)])
                        (var [srows : SqlResultRows (vc-empty-rows)])
                        (let ([src (let-view ([sq (slice-at ss 0)])
                                     (with-view ([al fi -> alias])
                                       (perform VcExecSubq sq (not (cstring-null? al)) al scols srows)))])
                          (if (!= src 0)
                              (set! rc -1)
                              (let ([nc (with-view ([cv scols -> values]) (trunc i32 (boxed-slice-len cv)))]
                                    [cur (array-ref inputs i)])
                                (array-set! inputs i (SqlJoinInput (field cur kind) (field cur base)
                                                                   (field cur merged) (field cur not-indexed)
                                                                   nc (field cur on-count)))
                                (perform VcJoinSetSubq i fi scols srows)))))))))))))
      ;; Pre-hoist WHERE and ON subqueries against complete input schema
      (when (and (= rc 1) allow-hoist)
        (var [need-hoist : bool (with-view ([we c -> where-expr]) (vc-opt-has-subq? we))])
        (with-view ([fr c -> from])
          (let-view ([(fs fn) (boxed-slice-view fr)])
            (for-index ([i fn])
              (when (and (> i 0) (not need-hoist))
                (let-view ([fi (slice-at fs i)])
                  (when (with-view ([oe fi -> on-expr]) (vc-opt-has-subq? oe))
                    (set! need-hoist #t)))))))
        (when need-hoist
          (var [hcols : SqlResultColumns (vc-empty-cols)])
          (var [hnc : i32 0])
          (if (not (perform VcJoinBuildCols c nf #f hcols hnc))
              (set! rc 0)
              (begin
                (with-view ([we c -> where-expr])
                  (let-view ([(ws wn) (optional-box-view we)])
                    (when (> wn 0)
                      (let ([hrc (let-view ([w0 (slice-at ws 0)]) (perform VcPreHoist plan w0 hcols #f))])
                        (when (!= hrc 0) (set! rc (if (< hrc 0) -1 0)))))))
                (when (= rc 1)
                  (with-view ([fr c -> from])
                    (let-view ([(fs fn) (boxed-slice-view fr)])
                      (for-index ([i fn])
                        (when (and (> i 0) (= rc 1))
                          (let-view ([fi (slice-at fs i)])
                            (with-view ([oe fi -> on-expr])
                              (let-view ([(os on2) (optional-box-view oe)])
                                (when (> on2 0)
                                  (let ([hrc (let-view ([o0 (slice-at os 0)]) (perform VcPreHoist plan o0 hcols #f))])
                                    (when (!= hrc 0) (set! rc (if (< hrc 0) -1 0)))))))))))))))))
      ;; Compute column masks, collect WHERE + ON conjuncts, run streaming join planner
      (var [decl : bool #f])
      (when (= rc 1)
        (perform VcJoinMasks c order-by on nf (field shape merged))
        (perform VcTermReset)
        (var [np : u64 (with-view ([we c -> where-expr]) (sql-vc-collect-conjuncts! we))])
        (var [total-n : u64 np])
        (with-view ([fr c -> from])
          (let-view ([(fs fn) (boxed-slice-view fr)])
            (for-index ([i (min fn 64)])
              (when (> i 0)
                (let-view ([fi (slice-at fs i)])
                  (let ([added (with-view ([oe fi -> on-expr]) (sql-vc-collect-conjuncts! oe))])
                    (set! total-n (+ total-n added))
                    (when (field shape outer)
                      (let ([cur (array-ref inputs i)])
                        (array-set! inputs i (SqlJoinInput (field cur kind) (field cur base)
                                                           (field cur merged) (field cur not-indexed)
                                                           (field cur width) (trunc i32 added)))))))))))
        (unless (field shape outer) (set! np total-n))
        (let ([jcp (sql-plan-checkpoint plan)])
          (var [rng : u64 0])
          (set! rc
            (let-view ([ia (array-slice inputs)])
              (let-view ([isub (sub-slice ia 0 nf)])
                (perform VcJoinRunStream plan c shape isub nf np total-n order-by on limits decl rng))))
          (when (!= rng 0) (mut-set! out-range-tok rng))
          (cond
            [(and decl (= (perform VcGetErr) 0)) (set! rc 0)]
            [(<= rc 0) (void)]
            [(= rc 3)
             ;; Proven empty join
             (sql-plan-rollback! plan jcp)
             (var [ecols : SqlResultColumns (vc-empty-cols)])
             (var [enc : i32 0])
             (if (not (perform VcJoinEmpty plan c nf ecols enc))
                 (set! rc 0)
                 (if skip-project
                     (set! rc 1)
                     (begin
                       (var [ptok : u64 0])
                       (var [pn : i32 0])
                       (let ([prc (perform VcBindProj c ecols #f #t ptok pn)])
                         (if (<= prc 0)
                             (set! rc prc)
                             (let* ([emp-o (vec-new #:types (SqlTerm))]
                                    [ok (let-view ([(eo eon) (vec-slice emp-o)])
                                          (perform VcBindOutput plan ptok #f eo eon #xffffffffffffffff 0))])
                               (perform VcFreeProj ptok)
                               (set! rc (if ok 1 0))))))))]
            [skip-project (set! rc 1)]
            [else
             (let ([on2 (if (= rc 2) 0 on)])
               (let-view ([osub (sub-slice order-by 0 on2)])
                 (set! rc (perform VcProjectJoin plan c osub on2
                                   (field limits limit) (field limits offset)))))])))
      (perform VcJoinCleanup)
      (when (or (<= rc 0) decl)
        (sql-plan-rollback! plan cp)
        (mut-set! out-range-tok saved-r)
        (when decl (mut-set! out-declined #t))
        (when (and (> rc 0) decl) (set! rc 0)))
      rc)))

;; ============================================================================
;; 5. Single-Table Streaming GROUP BY Source Builder (`mvcc_vp_cb_group_source`)
;; ============================================================================

(define-fn (sql-vc-build-group-single! [plan : (Mut SqlPlan)]
                                       [c : (Ref SqlCore)]
                                       [single-db-bound : bool] [allow-hoist : bool]
                                       [out-declined : (Mut bool)]
                                       [out-range-tok : (Mut u64)]) -> i32
  #:effects (VcResolveTable VcBuildTableCols VcExprMask VcPreHoist
             VcTermReset VcTermPush VcOpenBaseScan)
  (with-view ([fr c -> from])
    (let-view ([(fs nf) (boxed-slice-view fr)])
      (when (= nf 0) (return 0))
      (let-view ([fi (slice-at fs 0)])
        (var [tm-tok : u64 0])
        (var [tid : i32 0])
        (var [rich : bool #f])
        (var [wor : bool #f])
        (var [nc : i32 0])
        (unless (perform VcResolveTable fi #t single-db-bound tm-tok tid rich wor nc)
          (return 0))
        (when allow-hoist
          (with-view ([we c -> where-expr])
            (let-view ([(ws wn) (optional-box-view we)])
              (when (> wn 0)
                (var [tcols : SqlResultColumns (vc-empty-cols)])
                (perform VcBuildTableCols tm-tok fi tcols)
                (let ([hrc (let-view ([w0 (slice-at ws 0)]) (perform VcPreHoist plan w0 tcols (not wor)))])
                  (when (> hrc 0) (mut-set! out-declined #t))
                  (when (!= hrc 0) (return (if (< hrc 0) -1 0))))))))
        (var [mask : u64 0])
        (var [all : bool #f])
        (with-view ([its c -> items])
          (let-view ([(ixs ni) (boxed-slice-view its)])
            (for-index ([i ni])
              (when (not all)
                (let-view ([it (slice-at ixs i)])
                  (if (field it is-star)
                      (set! all #t)
                      (with-view ([ex it -> expr])
                        (let-view ([(es en) (optional-box-view ex)])
                          (when (> en 0)
                            (let-view ([e0 (slice-at es 0)])
                              (unless (perform VcExprMask tm-tok fi e0 mask) (set! all #t))))))))))))
        (with-view ([gb c -> group-by])
          (let-view ([(gs ng) (boxed-slice-view gb)])
            (for-index ([g ng])
              (when (not all)
                (let-view ([geb (slice-at gs g)])
                  (let-view ([(es en) (optional-box-view geb)])
                    (when (> en 0)
                      (let-view ([e0 (slice-at es 0)])
                        (unless (perform VcExprMask tm-tok fi e0 mask) (set! all #t))))))))))
        (when (not all)
          (with-view ([he c -> having-expr])
            (let-view ([(es en) (optional-box-view he)])
              (when (> en 0)
                (let-view ([e0 (slice-at es 0)])
                  (unless (perform VcExprMask tm-tok fi e0 mask) (set! all #t)))))))
        (when all (set! mask #xffffffffffffffff))
        (perform VcTermReset)
        (let ([n-conj (with-view ([we c -> where-expr]) (sql-vc-collect-conjuncts! we))])
          (var [used-skip : bool #f])
          (var [decl : bool #f])
          (var [rng : u64 0])
          (let ([rc (perform VcOpenBaseScan plan tm-tok fi n-conj mask 0 used-skip decl rng)])
            (when (!= rng 0) (mut-set! out-range-tok rng))
            (when decl (mut-set! out-declined #t))
            (if (!= rc 0) -1 (if decl 0 1))))))))

;; ============================================================================
;; 6. Streaming GROUP BY Builder (`volcano-build-agg-select-core`)
;; ============================================================================

(define-fn (vc-copy-top-cols! [plan : (Ref SqlPlan)] [out : (Mut SqlResultColumns)]
                              [out-hr : (Mut bool)]) -> Unit
  (mut-set! out-hr (sql-plan-node-preserves-rowid? plan 0))
  (let-view ([(cs cn) (sql-plan-node-cols plan 0)])
    (sql-columns-init! out cn)
    (with-view #:mut ([ov out -> values])
      (let-view #:mut ([(ds dn) (boxed-slice-mut-view ov)])
        (ignore (sql-columns-copy! ds dn 0 cs cn 0))))))

(define-fn (sql-vc-build-group! [plan : (Mut SqlPlan)]
                                [c : (Ref SqlCore)]
                                [order-by : (Ref (Slice SqlTerm on))] [on : u64]
                                [route : (Ref SqlPlanRoute)]
                                [limits : (Ref SqlPlanLimits)]
                                [single-db-bound : bool] [allow-hoist : bool]
                                [out-range-tok : (Mut u64)]) -> i32
  #:effects (VcGetErr VcResolveTable VcBuildTableCols
             VcBindProj VcFreeProj VcExprMask VcBindOutput
             VcPreHoist VcTermReset VcTermPush VcOpenBaseScan VcExecSubq
             VcJoinReset VcJoinSetBase VcJoinSetSubq VcJoinBuildCols VcJoinMasks
             VcJoinRunStream VcJoinEmpty VcProjectJoin VcJoinCleanup
             VcGroupLoose VcGroupFinish)
  (let ([cp (sql-plan-checkpoint plan)]
        [saved-r (deref out-range-tok)]
        [emp-o (vec-new #:types (SqlTerm))]
        [unlim (SqlPlanLimits #xffffffffffffffff 0 #f #f)])
    (var [positions : (Array i64 64) (array-repeat (sext i64 0) 64)])
    (var [proj-tok : u64 0])
    (var [decl : bool #f])
    (let ([rc1 (let-view #:mut ([ps (array-slice positions)])
                 (handle
                   (sql-volcano-group-plan! plan c order-by on route limits ps 64)
                   [(VGroupLoose) (perform VcGroupLoose c order-by on)]
                   [(VGroupOpenSource p2 single outer)
                    (if single
                        (sql-vc-build-group-single! p2 c single-db-bound allow-hoist decl out-range-tok)
                        (let-view ([(os on0) (vec-slice emp-o)])
                          (sql-vc-build-join! p2 c os on0 outer unlim #t single-db-bound allow-hoist decl out-range-tok)))]
                   [(VGroupProject p2 pos2 ng2)
                    (when (!= proj-tok 0) (perform VcFreeProj proj-tok) (set! proj-tok 0))
                    (var [ccols : SqlResultColumns (vc-empty-cols)])
                    (var [hr : bool #f])
                    (vc-copy-top-cols! p2 ccols hr)
                    (var [pn : i32 0])
                    (let ([brc (perform VcBindProj c ccols hr #f proj-tok pn)])
                      (if (<= brc 0) brc pn))]))])
      (when (<= rc1 0)
        (when (!= proj-tok 0) (perform VcFreeProj proj-tok))
        (sql-plan-rollback! plan cp)
        (mut-set! out-range-tok saved-r)
        (return rc1))
      (let ([ng (with-view ([gb c -> group-by]) (boxed-slice-len gb))])
        (when (or (= proj-tok 0) (> ng 64))
          (when (!= proj-tok 0) (perform VcFreeProj proj-tok))
          (sql-plan-rollback! plan cp)
          (mut-set! out-range-tok saved-r)
          (return 0))
        (let ([rc2 (let-view ([ps (array-slice positions)])
                     (let-view ([psub (sub-slice ps 0 ng)])
                       (perform VcGroupFinish plan c order-by on limits proj-tok psub ng)))])
          (perform VcFreeProj proj-tok)
          (when (<= rc2 0)
            (sql-plan-rollback! plan cp)
            (mut-set! out-range-tok saved-r)
            (return rc2))
          1)))))

;; ============================================================================
;; 7. SelectCore Dispatcher & UNION ALL Branch Opener
;; ============================================================================

(define-fn (sql-vc-build-select-core! [plan : (Mut SqlPlan)]
                                      [c : (Ref SqlCore)]
                                      [order-by : (Ref (Slice SqlTerm on))] [on : u64]
                                      [has-lim : bool] [lim-e : (Ref SqlExpr)]
                                      [has-off : bool] [off-e : (Ref SqlExpr)]
                                      [route : (Ref SqlPlanRoute)]
                                      [limits : (Ref SqlPlanLimits)]
                                      [single-db-bound : bool] [allow-hoist : bool]
                                      [out-declined : (Mut bool)]
                                      [out-range-tok : (Mut u64)]) -> i32
  #:effects (VcGetErr VcResolveTable VcBuildTableCols
             VcBindProj VcFreeProj VcProjMask VcExprMask VcProjOrderOk VcBindOutput
             VcPreHoist VcTryLooseSkip VcTryOrderedOffset
             VcTermReset VcTermPush VcTrySingleOrderScan VcOpenBaseScan
             VcExecSubq VcJoinReset VcJoinSetBase VcJoinSetSubq VcJoinBuildCols VcJoinMasks
             VcJoinRunStream VcJoinEmpty VcProjectJoin VcJoinCleanup VcGroupLoose VcGroupFinish)
  (when (sql-core-needs-join-rowids? c order-by on) (return 0))
  (when (field route aggregate)
    (return (sql-vc-build-group! plan c order-by on route limits single-db-bound allow-hoist out-range-tok)))
  (let ([nf (with-view ([fr c -> from]) (boxed-slice-len fr))])
    (if (= nf 1)
        (sql-vc-build-single-table! plan c order-by on has-lim lim-e has-off off-e limits
                                    single-db-bound allow-hoist out-declined out-range-tok)
        (sql-vc-build-join! plan c order-by on (field route outer) limits #f
                            single-db-bound allow-hoist out-declined out-range-tok))))

(define-fn (sql-vc-open-union-branch! #:forall (T)
                                      [udfs : (Ref (SqlFunctions T))]
                                      [plan : (Mut SqlPlan)]
                                      [core : (Ref SqlCore)]
                                      [idx : u64]
                                      [dummy-e : (Ref SqlExpr)]
                                      [single-db-bound : bool] [allow-hoist : bool]
                                      [out-range-tok : (Mut u64)]) -> i32
  #:effects (VcClearErr VcGetErr VcResolveTable VcBuildTableCols
             VcBindProj VcFreeProj VcProjMask VcExprMask VcProjOrderOk VcBindOutput
             VcPreHoist VcTryLooseSkip VcTryOrderedOffset
             VcTermReset VcTermPush VcTrySingleOrderScan VcOpenBaseScan
             VcExecSubq VcMaterializeCore
             VcJoinReset VcJoinSetBase VcJoinSetSubq VcJoinBuildCols VcJoinMasks
             VcJoinRunStream VcJoinEmpty VcProjectJoin VcJoinCleanup VcGroupLoose VcGroupFinish)
  (let ([emp-c (vec-new #:types (SqlCore))]
        [emp-o (vec-new #:types (SqlTerm))])
    (var [route : SqlPlanRoute (SqlPlanRoute #f #f #f #f #f #f #f)])
    (var [rc : i32 0])
    (let ([can-stream
           (let-view ([(cs cn) (vec-slice emp-c)] [(os on) (vec-slice emp-o)])
             (sql-volcano-select-route! udfs cs cn core os on #f #f #f route))])
      (if (not can-stream)
          (set! rc (perform VcMaterializeCore plan core))
          (let ([cp (sql-plan-checkpoint plan)]
                [saved-r (deref out-range-tok)]
                [unlim (SqlPlanLimits #xffffffffffffffff 0 #f #f)])
            (var [decl : bool #f])
            (let ([brc (let-view ([(os on) (vec-slice emp-o)])
                         (sql-vc-build-select-core! plan core os on #f dummy-e #f dummy-e route unlim
                                                    single-db-bound allow-hoist decl out-range-tok))])
              (cond
                [(< brc 0)
                 (sql-plan-rollback! plan cp)
                 (mut-set! out-range-tok saved-r)
                 (set! rc -1)]
                [(and (= brc 1) (not decl))
                 (set! rc 1)]
                [else
                 (sql-plan-rollback! plan cp)
                 (mut-set! out-range-tok saved-r)
                 (set! rc (perform VcMaterializeCore plan core))])))))
    (when (and (> idx 0) (or (<= rc 0) (!= (perform VcGetErr) 0)))
      (perform VcClearErr)
      (return 0))
    rc))

;; ============================================================================
;; 7. Top-Level `sql-vc-compile-stream!` (`volcano-compile-stream` + `limit/offset`)
;; ============================================================================

(define-fn (sql-vc-compile-stream! #:forall (T)
                                   [udfs : (Ref (SqlFunctions T))]
                                   [plan : (Mut SqlPlan)]
                                   [s : (Ref SqlSelect)]
                                   [route : (Ref SqlPlanRoute)]
                                   [dummy-e : (Ref SqlExpr)]
                                   [params : (Ref (Slice SqlResultCell np))] [np : u64]
                                   [colls : (Ref SqlCollations)]
                                   [enums : (Ref SqlEnums)] [has-enums : bool]
                                   [single-db-bound : bool] [allow-hoist : bool]
                                   [out-range-tok : (Mut u64)]) -> i32
  #:effects (PlanHasUdf PlanExprKey VCompoundSrcWidth
             VcSetError VcCheckPageErr VcClearErr VcGetErr VcEvalOuterExpr
             VcResolveTable VcBuildTableCols
             VcBindProj VcFreeProj VcProjMask VcExprMask VcProjOrderOk VcBindOutput
             VcPreHoist VcTryLooseSkip VcTryOrderedOffset
             VcTermReset VcTermPush VcTrySingleOrderScan VcOpenBaseScan
             VcExecSubq VcMaterializeCore
             VcJoinReset VcJoinSetBase VcJoinSetSubq VcJoinBuildCols VcJoinMasks
             VcJoinRunStream VcJoinEmpty VcProjectJoin VcJoinCleanup VcGroupLoose VcGroupFinish)
  (var [limits : SqlPlanLimits (SqlPlanLimits #xffffffffffffffff 0 #f #f)])
  (let ([lrc (sql-vc-eval-limit-offset! s limits)])
    (when (perform VcCheckPageErr) (return -1))
    (when (<= lrc 0) (return lrc)))
  (var [decl : bool #f])
  (var [rc : i32 0])
  (with-view ([cs s -> cores])
    (let-view ([(cxs ncores) (boxed-slice-view cs)])
      (if (> ncores 1)
          (let ([saved-r (deref out-range-tok)])
            (set! rc
              (handle
                (sql-volcano-compound-plan! plan s limits params np colls enums has-enums)
                [(VCompoundOpenBranch p2 idx)
                 (if (< idx ncores)
                     (let-view ([bc (slice-at cxs idx)])
                       (sql-vc-open-union-branch! udfs p2 bc idx dummy-e single-db-bound allow-hoist out-range-tok))
                     0)]))
            (when (= rc -2)
              (mut-set! out-range-tok saved-r)
              (let ([msg (bytes-lit "SELECTs to the left and right of UNION ALL do not have the same number of result columns")])
                (let-view ([(ms mn) (bytes-slice msg)]) (perform VcSetError 1 ms mn)))
              (return -1))
            (when (<= rc 0)
              (mut-set! out-range-tok saved-r)
              (when (and (= (perform VcGetErr) 0) decl) (set! rc 0))))
          (when (> ncores 0)
            (let-view ([c0 (slice-at cxs 0)])
              (with-view ([ob s -> order-by] [lb s -> limit-expr] [ofb s -> offset-expr])
                (let-view ([(os on) (boxed-slice-view ob)]
                           [(ls ln) (optional-box-view lb)]
                           [(ofs ofn) (optional-box-view ofb)])
                  (cond
                    [(and (> ln 0) (> ofn 0))
                     (let-view ([le (slice-at ls 0)] [oe (slice-at ofs 0)])
                       (set! rc (sql-vc-build-select-core! plan c0 os on #t le #t oe route limits
                                                           single-db-bound allow-hoist decl out-range-tok)))]
                    [(> ln 0)
                     (let-view ([le (slice-at ls 0)])
                       (set! rc (sql-vc-build-select-core! plan c0 os on #t le #f dummy-e route limits
                                                           single-db-bound allow-hoist decl out-range-tok)))]
                    [(> ofn 0)
                     (let-view ([oe (slice-at ofs 0)])
                       (set! rc (sql-vc-build-select-core! plan c0 os on #f dummy-e #t oe route limits
                                                           single-db-bound allow-hoist decl out-range-tok)))]
                    [else
                     (set! rc (sql-vc-build-select-core! plan c0 os on #f dummy-e #f dummy-e route limits
                                                         single-db-bound allow-hoist decl out-range-tok))]))))))))
  (when (or (perform VcCheckPageErr) (< rc 0) (!= (perform VcGetErr) 0)) (set! rc -1))
  (when (and (> rc 0) decl) (set! rc 0))
  rc)
