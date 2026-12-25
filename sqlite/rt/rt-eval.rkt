#lang bedrock

;; 0-Unsafe Execution Environment, Lexical Scopes, AST Expression Evaluator,
;; Subquery Hoisting, Planner Predicate/Index Binding, EXISTS Fast-Path &
;; FTS/Vector Scalar Evaluator (`sqlite/rt-eval.rkt`).
;;
;; Replaces `sqlite/engine/expressions.brk`, `sqlite/engine/predicates.brk`,
;; `sqlite/engine/index.brk`, `sqlite/engine/plan.brk`, and `sqlite/engine/fts.brk`.

(require (for-syntax racket/base)
         bedrock/std/vec
         bedrock/std/cstring
         bedrock/std/optional-box
         bedrock/std/sync
         bedrock/std/bytes-sugar
         "../common/bytes.rkt"
         "../storage/btree.rkt"
         "../storage/kbtree.rkt"
         "../storage/mvcc.rkt"
         "../storage/storage-io.rkt"
         "../storage/time-slice.rkt"
         "../runtime/os-runtime.rkt"
         "../runtime/volcano-expr.rkt"
         "../grammar/sql-lexer-safe.rkt"
         "../grammar/sql-parser-ast.rkt"
         "../common/sql-text.rkt"
         "../common/sql-cell.rkt"
         "../sql-core/sql-results.rkt"
         "../sql-core/sql-result-columns.rkt"
         "../runtime/sql-rows.rkt"
         "../sql-core/sql-table.rkt"
         "../sql-core/sql-index.rkt"
         "../sql-core/sql-catalog.rkt"
         "../sql-core/sql-collation.rkt"
         "../sql-core/sql-enums.rkt"
         "../sql-core/sql-functions.rkt"
         "../sql-core/sql-stats.rkt"
         "../sql-core/sql-tree.rkt"
         "../sql-plan/sql-cte.rkt"
         "../sql-core/sql-scope.rkt"
         "../sql-core/sql-key-buffer.rkt"
         "../sql-core/sql-range.rkt"
         "../sql-core/sql-plan-expr.rkt"
         "../sql-plan/sql-plan-source.rkt"
         "../sql-plan/sql-plan-predicate.rkt"
         "../sql-plan/sql-plan-index.rkt"
         "../sql-plan/sql-plan-probe.rkt"
         "../sql-exec/sql-exec-cache.rkt"
         "../sql-exec/sql-expr-eval.rkt"
         "../sql-exec/sql-select-exec.rkt"
         "../sql-exec/sql-exists.rkt"
         "../sql-search/sql-search-engine.rkt"
         "../sql-search/sql-search-sql.rkt"
         "../sql-exec/sql-control-plane.rkt"
         "sql-library.rkt"
         "../ext/ext-api.rkt"
         (only-in "../sql-core/sql-rich-types.rkt"
                  SUBTYPE_NONE RichEnumLookup RichEnumFindByName RichEnumGetInfo
                  rich-val-cmp-fast)
         (only-in "../sql-core/sql-builtin.rkt" ScalarCompare)
         "rt-ffi.rkt"
         "rt-types.rkt"
         "rt-shared-db.rkt"
         "rt-conn.rkt"
         "rt-udf.rkt")

(provide
  ;; Upward subquery execution effect (handled by `rt-query.rkt`)
  RtExecSubq

  ;; Small reusable value/option helpers
  rt-int-cell
  rt-empty-sql-table
  rt-table-has-col-cstr?
  rt-custom-collate-bytes
  rt-opt-cat-clone
  rt-opt-cat-has-enums?
  rt-opt-rs-some?
  rt-opt-tm-some?
  rt-opt-tm-clone
  rt-opt-tm-tid
  rt-opt-tm-without?
  rt-table-label-cstr
  rt-env-ensure-exec-cache!
  rt-opt-colls-view
  rt-opt-enums-view
  rt-opt-indexes-view
  rt-opt-table-view
  rt-opt-cte-cols-rows-view

  ;; Execution environment lifecycle, errors, interrupts, scopes, CTEs & tx access
  rt-alloc-scope-id
  rt-exec-env-new
  rt-exec-set-error!
  rt-exec-set-error-bytes!
  rt-exec-set-error-slice!
  rt-exec-clear-error!
  rt-exec-check-page-err!
  rt-env-check-interrupt!
  rt-env-check-pause!
  rt-env-cat-clone
  rt-env-sdb-clone
  rt-env-has-tx?
  rt-env-tx-addr
  rt-env-with-tx!
  rt-env-with-tx-ref
  rt-cte-lookup
  rt-env-push-outer-scope!
  rt-env-pop-outer-scope!
  rt-result-cols-key
  rt-clone-result-cols

  ;; Storage dispatch helpers (transparent over active tx or wait-free engine)
  rt-env-get-row!
  rt-env-idx-first!
  rt-env-idx-keys-batch!
  rt-env-idx-scan-rows-offset!
  rt-env-table-scan-offset!
  rt-env-est-table-rows
  rt-env-est-pk-range-rows
  rt-env-est-idx-range-rows
  rt-env-get-index-sample-stats!
  rt-env-est-index-eq-fanout

  ;; Scope resolution, O(1) AST bind cache, affinity & collation helpers
  rt-scope-has-col?
  rt-scope-resolve-col-raw!
  rt-scope-resolve-col-fast!
  rt-expr-affinity
  rt-cmp-expr-affinity
  rt-expr-collation-strength
  rt-cmp-collation-pair
  rt-cmp-with-expr-affinity
  rt-bound-leaf!
  rt-select-is-correlated?

  ;; Subquery hoisting & expression / WHERE evaluation
  rt-hoist-has-scalar?
  rt-hoist-borrow-scalar!
  rt-hoist-has-in-set?
  rt-hoist-find-exists
  rt-plan-hoisted?
  rt-expr-has-unhoisted-subquery?
  rt-pre-hoist-where-slice!
  rt-pre-hoist-where!
  rt-eval-expr-2!
  rt-eval-expr!
  rt-eval-expr-nosubq!
  rt-eval-expr-outer!
  rt-eval-where-truthy-2!
  rt-eval-where-truthy!
  rt-eval-where-truthy-nosubq!

  ;; Planner predicate / index / projection / EXISTS / search helpers
  rt-collect-conjuncts!
  rt-collect-conjuncts-fixed!
  rt-collect-single-table-col-mask!
  rt-collect-multi-table-col-mask!
  rt-is-pk-col-expr?
  rt-primary-integer-resolve!
  rt-bound-value-resolve!
  rt-outer-operand-type!
  rt-bind-primary!
  rt-analyze-pk-preds!
  rt-prepare-index-bound!
  rt-bind-index-bounds!
  rt-analyze-index-preds-ex!
  rt-analyze-index-preds!
  rt-projection-item-name
  rt-projection-item-schema!
  rt-exec-exists-fast!
  RtSearchIndexHit
  rt-search-find-index-ex!
  rt-detect-search-pred!
  rt-try-eval-search-func!)

;; ============================================================================
;; 1. Upward Effect, Thread-Local Scope ID & RtExecEnv Helpers
;; ============================================================================

;; Handled by `rt-query.rkt` to execute nested `SELECT` subqueries.
(define-effect (RtExecSubq [env : (Mut RtExecEnv)] [subq : (Ref SqlSelect)]
                           [esl : i32] [out : (Mut RtResultSet)]) -> i32 #:call)

(define-fn (rt-int-cell [x : i64]) -> SqlResultCell #:inline always
  (SqlResultCell SQLITE_INTEGER #f 0 #f (ValNum #:i x)
                 (vec-into-boxed-slice (vec-new #:types (u8)))))

(define-fn (rt-empty-sql-table) -> SqlTable
  (SqlTable (bytes-empty) (bytes-empty) (bytes-empty)
            (vec-new #:types (SqlField)) (vec-new #:types (SqlCheck)) (vec-new #:types (SqlForeignKey))
            (ast-table-schema-empty) #f #f))

(define-fn (rt-table-has-col-cstr? [t : (Ref SqlTable)] [col : (Ref CString)]) -> bool
  (if (cstring-null? col)
      #f
      (let-view ([(cs cn) (cstring-view col)])
        (>= (sql-table-column t cs cn) 0))))

(define-fn (rt-custom-collate-bytes [a : (Ref Bytes)] [ao : u64] [an : u64]
                                    [b : (Ref Bytes)] [bo : u64] [bn : u64] [coll : u8]) -> i32
  (let-view ([(sa la) (bytes-slice a)] [(sb lb) (bytes-slice b)])
    (let* ([o1 (min ao la)] [n1 (min an (- la o1))]
           [o2 (min bo lb)] [n2 (min bn (- lb o2))])
      (let-view ([pa (sub-slice sa o1 n1)] [pb (sub-slice sb o2 n2)])
        (rt-custom-collate pa n1 pb n2 coll)))))

(define-thread-local RT_TL_SCOPE_ID_GEN : u64 0)

(define-fn (rt-alloc-scope-id) -> u64
  (let ([next (+ (tls-get RT_TL_SCOPE_ID_GEN) 1)])
    (tls-set! RT_TL_SCOPE_ID_GEN next)
    next))

(define-fn (rt-exec-env-new [dbh : u64] [sdb : OptSharedDb] [cat : OptCatalogSnap]
                            [tx-src : i32] [params : (Shared (Vec SqlResultCell))]) -> RtExecEnv
  (let ([um (if (= dbh 0)
                0
                (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
                  (if (= xn 0)
                      0
                      (let-view ([db (slice-at xs 0)])
                        (with-view ([u db -> udfs]) (sql-functions-builtin-mask u))))))])
    (RtExecEnv dbh sdb cat tx-src tx-src
               (box-empty #:types (TxState)) 0
               params
               (vec-new #:types (RtEvalScopeFrame))
               (vec-new #:types (RtCteFrame))
               (box-empty #:types (RtAggBinding))
               (box-empty #:types (RtAggBinding))
               0 #t #t #f 0
               (box-empty #:types ((SqlExecCache u64)))
               (box-empty #:types ((SqlExecCache u64)))
               0 0
               RT_SQLITE_OK (bytes-empty)
               0 0
               (vec-new #:types (RtTrigTxSlot))
               (vec-new #:types (RtViewStackEntry))
               (cstring-null)
               #f #f
               um
               (box-empty #:types (SqlSearchCache)))))

(define-fn (rt-exec-set-error-slice! [env : (Mut RtExecEnv)] [code : i32]
                                     [msg : (Ref (Slice u8 n))] [n : u64]) -> Unit
  (when (!= (field env err) RT_SQLITE_OK) (return))
  (set-field! env err code)
  (set-field! env errmsg (if (> n 0) (bytes-from-slice msg n) (bytes-empty))))

(define-fn (rt-exec-clear-error! [env : (Mut RtExecEnv)]) -> Unit
  (set-field! env err RT_SQLITE_OK)
  (set-field! env errmsg (bytes-empty)))

(define-fn (rt-exec-set-error-bytes! [env : (Mut RtExecEnv)] [code : i32] [msg : (Ref Bytes)]) -> Unit
  (let-view ([(s n) (bytes-slice msg)])
    (rt-exec-set-error-slice! env code s n)))

(define-fn (rt-exec-set-error! [env : (Mut RtExecEnv)] [code : i32] [msg : Bytes]) -> Unit
  (when (!= (field env err) RT_SQLITE_OK) (return))
  (set-field! env err code)
  (set-field! env errmsg msg))

(define-fn (rt-exec-check-page-err! [env : (Mut RtExecEnv)]) -> bool
  (let ([perr (sqlite_io_take_page_err)])
    (when (!= perr 0)
      (rt-exec-set-error! env (rt-page-err-to-rc perr) (rt-page-err-to-msg perr))
      (return #t))
    #f))

(define-fn (rt-env-check-interrupt! [env : (Mut RtExecEnv)]) -> bool
  (when (= (field env err) RT_SQLITE_INTERRUPT) (return #t))
  (let ([dbh (field env db-handle)])
    (when (= dbh 0) (return #f))
    (var [cancelled : bool #f])
    (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
      (when (> xn 0)
        (let-view #:mut ([db (slice-at xs 0)])
          (let ([intr (with-view ([ia db -> interrupted])
                        (!= (atomic-load ia #:order relaxed) 0))])
            (when (or intr (rt-db-progress-cancelled! db))
              (set! cancelled #t))))))
    (when cancelled
      (rt-exec-set-error! env RT_SQLITE_INTERRUPT (bytes-lit "interrupted")))
    cancelled))

;; Lets other statements run if the time slice is used up, then checks as
;; `rt-env-check-interrupt!` does. Not for the rows of a scan: an in-memory
;; database is scanned inside `with-epoch`.
(define-fn (rt-env-check-pause! [env : (Mut RtExecEnv)]) -> bool
  (time-slice-check!)
  (rt-env-check-interrupt! env))

(define-fn (rt-opt-cat-clone [c : (Ref OptCatalogSnap)]) -> OptCatalogSnap #:inline always
  (match c [(CatSome sh) (CatSome (shared-clone sh))] [(CatNone) (CatNone)]))

(define-fn (rt-opt-cat-has-enums? [c : (Ref OptCatalogSnap)]) -> bool #:inline always
  (match c
    [(CatSome csh)
     (let-view ([cat (shared-deref csh)])
       (with-view ([en cat -> enums]) (> (sql-enums-count en) 0)))]
    [(CatNone) #f]))

(define-fn (rt-opt-rs-some? [r : (Ref OptSharedRs)]) -> bool #:inline always
  (match r [(RsSome _) #t] [(RsNone) #f]))

(define-fn (rt-opt-tm-some? [t : (Ref OptTableMeta)]) -> bool #:inline always
  (match t [(TmSome _) #t] [(TmNone) #f]))

(define-fn (rt-opt-tm-clone [t : (Ref OptTableMeta)]) -> OptTableMeta #:inline always
  (match t [(TmSome sh) (TmSome (shared-clone sh))] [(TmNone) (TmNone)]))

(define-fn (rt-opt-tm-tid [t : (Ref OptTableMeta)]) -> u32 #:inline always
  (match t
    [(TmSome tsh) (let-view ([tm (shared-deref tsh)]) (zext u32 (field tm table-id)))]
    [(TmNone) 0]))

(define-fn (rt-opt-tm-without? [t : (Ref OptTableMeta)]) -> bool #:inline always
  (match t
    [(TmSome tsh)
     (let-view ([tm (shared-deref tsh)])
       (with-view ([ow tm -> owner]) (!= (field (field ow layout) without-rowid) 0)))]
    [(TmNone) #f]))

(define-view (rt-opt-colls-view [dbh : u64] [emp : (Ref SqlCollations)])
  -> [c : (Ref SqlCollations)]
  (if (= dbh 0)
      (yield emp)
      (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
        (if (= xn 0)
            (yield emp)
            (let-view ([db (slice-at xs 0)])
              (with-view ([cn db -> coll-names])
                (yield cn)))))))

(define-view (rt-opt-enums-view [cat-opt : (Ref OptCatalogSnap)] [emp : (Ref SqlEnums)])
  -> [e : (Ref SqlEnums)]
  (match cat-opt
    [(CatSome csh)
     (let-view ([cat (shared-deref csh)])
       (with-view ([en cat -> enums]) (yield en)))]
    [(CatNone) (yield emp)]))

(define-view (rt-opt-indexes-view [cat-opt : (Ref OptCatalogSnap)] [emp : (Ref SqlIndexes)])
  -> [ix : (Ref SqlIndexes)]
  (match cat-opt
    [(CatSome csh)
     (let-view ([cat (shared-deref csh)])
       (with-view ([ixs cat -> indexes]) (yield ixs)))]
    [(CatNone) (yield emp)]))

(define-view (rt-opt-table-view [tm-opt : (Ref OptTableMeta)] [emp : (Ref SqlTable)])
  -> [t : (Ref SqlTable)]
  (match tm-opt
    [(TmSome tsh)
     (let-view ([tm (shared-deref tsh)])
       (with-view ([ow tm -> owner]) (yield ow)))]
    [(TmNone) (yield emp)]))

(define-view (rt-opt-cte-cols-rows-view [cte-opt : (Ref OptSharedRs)]
                                        [emp-cc : (Ref (Vec SqlResultColumn))]
                                        [emp-rr : (Ref SqlResultRows)])
  -> ([cs : (Ref (Slice SqlResultColumn cn))] [cn : u64] [rr : (Ref SqlResultRows)])
  (match cte-opt
    [(RsSome rsh)
     (let-view ([crs (shared-deref rsh)])
       (with-view ([cc crs -> cols] [cr crs -> rows])
         (with-view ([cv cc -> values])
           (let-view ([(s n) (boxed-slice-view cv)])
             (yield s n cr)))))]
    [(RsNone)
     (let-view ([(es en) (vec-slice emp-cc)])
       (yield es en emp-rr))]))

(define-fn (rt-env-cat-clone [env : (Ref RtExecEnv)]) -> OptCatalogSnap #:inline always
  (with-view ([c env -> cat])
    (match c
      [(CatSome sh) (CatSome (shared-clone sh))]
      [(CatNone) (CatNone)])))

;; The schema for an evaluator, which only looks up enums in it. Every
;; reference counts in a cell that all threads of the server share, so an
;; evaluator that runs for each row must not take one without need.
(define-fn (rt-env-enum-cat [env : (Ref RtExecEnv)] [has-enums : bool]) -> OptCatalogSnap #:inline always
  (if has-enums (rt-env-cat-clone env) (CatNone)))

(define-fn (rt-env-sdb-clone [env : (Ref RtExecEnv)]) -> OptSharedDb #:inline always
  (with-view ([s env -> sdb])
    (match s
      [(SdbSome sh) (SdbSome (shared-clone sh))]
      [(SdbNone) (SdbNone)])))

(define-fn (rt-env-has-tx? [env : (Ref RtExecEnv)]) -> bool #:inline always
  (!= (field env tx-source) RT_TX_SRC_NONE))

;; Dispatch a closure with mutable access to the active `TxState` (if any).
;; Returns `missing` if `tx-source == RT_TX_SRC_NONE` or the slot is empty.
(define-fn (rt-env-with-tx! #:forall (R) [env : (Mut RtExecEnv)]
                            [use : (Fn ([tx : (Mut TxState)]) -> R)]
                            [missing : R]) -> R
  (let ([src (field env tx-source)]
        [dbh (field env db-handle)])
    (cond
      [(= src RT_TX_SRC_NONE) missing]
      [(= src RT_TX_SRC_AUTO)
       (with-view #:mut ([atx env -> auto-tx])
         (let-view ([(ts tn) (optional-box-mut-view atx)])
           (if (> tn 0) (let-view #:mut ([tx (slice-at ts 0)]) (use tx)) missing)))]
      [(>= src RT_TX_SRC_TRIG_BASE)
       (let ([k (zext u64 (- src RT_TX_SRC_TRIG_BASE))])
         (with-view #:mut ([tt env -> trig-txs])
           (let-view ([(xs xn) (vec-mut-slice tt)])
             (if (< k xn)
                 (let-view #:mut ([slot (slice-at xs k)])
                   (with-view #:mut ([t slot -> tx])
                     (let-view ([(ts tn) (optional-box-mut-view t)])
                       (if (> tn 0) (let-view #:mut ([tx (slice-at ts 0)]) (use tx)) missing))))
                 missing))))]
      [(= dbh 0) missing]
      [(= src RT_TX_SRC_MAIN)
       (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
         (if (= xn 0)
             missing
             (let-view #:mut ([db (slice-at xs 0)])
               (with-view #:mut ([t db -> tx])
                 (let-view ([(ts tn) (optional-box-mut-view t)])
                   (if (> tn 0) (let-view #:mut ([tx (slice-at ts 0)]) (use tx)) missing))))))]
      [(= src RT_TX_SRC_TEMP)
       (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
         (if (= xn 0)
             missing
             (let-view #:mut ([db (slice-at xs 0)])
               (with-view #:mut ([tb db -> temp-db])
                 (let-view ([(as an) (optional-box-mut-view tb)])
                   (if (= an 0)
                       missing
                       (let-view #:mut ([adb (slice-at as 0)])
                         (with-view #:mut ([t adb -> tx])
                           (let-view ([(ts tn) (optional-box-mut-view t)])
                             (if (> tn 0) (let-view #:mut ([tx (slice-at ts 0)]) (use tx)) missing))))))))))]
      [(>= src RT_TX_SRC_ATT_BASE)
       (let ([ai (zext u64 (- src RT_TX_SRC_ATT_BASE))])
         (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
           (if (= xn 0)
               missing
               (let-view #:mut ([db (slice-at xs 0)])
                 (with-view #:mut ([att db -> attached])
                   (let-view ([(as an) (vec-mut-slice att)])
                     (if (< ai an)
                         (let-view #:mut ([adb (slice-at as ai)])
                           (with-view #:mut ([t adb -> tx])
                             (let-view ([(ts tn) (optional-box-mut-view t)])
                               (if (> tn 0) (let-view #:mut ([tx (slice-at ts 0)]) (use tx)) missing))))
                         missing)))))))]
      [else missing])))

(define-fn (rt-env-with-tx-ref #:forall (R) [env : (Ref RtExecEnv)]
                               [use : (Fn ([tx : (Ref TxState)]) -> R)]
                               [missing : R]) -> R
  (let ([src (field env tx-source)]
        [dbh (field env db-handle)])
    (cond
      [(= src RT_TX_SRC_NONE) missing]
      [(= src RT_TX_SRC_AUTO)
       (with-view ([atx env -> auto-tx])
         (let-view ([(ts tn) (optional-box-view atx)])
           (if (> tn 0) (let-view ([tx (slice-at ts 0)]) (use tx)) missing)))]
      [(>= src RT_TX_SRC_TRIG_BASE)
       (let ([k (zext u64 (- src RT_TX_SRC_TRIG_BASE))])
         (with-view ([tt env -> trig-txs])
           (let-view ([(xs xn) (vec-slice tt)])
             (if (< k xn)
                 (let-view ([slot (slice-at xs k)])
                   (with-view ([t slot -> tx])
                     (let-view ([(ts tn) (optional-box-view t)])
                       (if (> tn 0) (let-view ([tx (slice-at ts 0)]) (use tx)) missing))))
                 missing))))]
      [(= dbh 0) missing]
      [(= src RT_TX_SRC_MAIN)
       (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
         (if (= xn 0)
             missing
             (let-view ([db (slice-at xs 0)])
               (with-view ([t db -> tx])
                 (let-view ([(ts tn) (optional-box-view t)])
                   (if (> tn 0) (let-view ([tx (slice-at ts 0)]) (use tx)) missing))))))]
      [(= src RT_TX_SRC_TEMP)
       (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
         (if (= xn 0)
             missing
             (let-view ([db (slice-at xs 0)])
               (with-view ([tb db -> temp-db])
                 (let-view ([(as an) (optional-box-view tb)])
                   (if (= an 0)
                       missing
                       (let-view ([adb (slice-at as 0)])
                         (with-view ([t adb -> tx])
                           (let-view ([(ts tn) (optional-box-view t)])
                             (if (> tn 0) (let-view ([tx (slice-at ts 0)]) (use tx)) missing))))))))))]
      [(>= src RT_TX_SRC_ATT_BASE)
       (let ([ai (zext u64 (- src RT_TX_SRC_ATT_BASE))])
         (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
           (if (= xn 0)
               missing
               (let-view ([db (slice-at xs 0)])
                 (with-view ([att db -> attached])
                   (let-view ([(as an) (vec-slice att)])
                     (if (< ai an)
                         (let-view ([adb (slice-at as ai)])
                           (with-view ([t adb -> tx])
                             (let-view ([(ts tn) (optional-box-view t)])
                               (if (> tn 0) (let-view ([tx (slice-at ts 0)]) (use tx)) missing))))
                         missing)))))))]
      [else missing])))

(define-fn (rt-env-tx-addr [env : (Ref RtExecEnv)]) -> u64
  (rt-env-with-tx-ref env (lambda ([tx : (Ref TxState)]) (rt-ref-id tx)) 0))

(define-fn (rt-cte-lookup [env : (Ref RtExecEnv)] [name : (Ref (Slice u8 n))] [n : u64]) -> OptSharedRs
  (when (= n 0) (return (RsNone)))
  (with-view ([stk env -> cte-stack])
    (let-view ([(xs len) (vec-slice stk)])
      (loop ([rem : u64 len]) #:invariant (<= rem len)
        (if (= rem 0)
            (RsNone)
            (let ([i (-! rem 1)])
              (let-view ([fr (slice-at xs i)])
                (let ([hit : OptSharedRs
                       (with-view ([sc fr -> scope])
                         (sql-cte-lookup sc name n
                           (lambda ([v : (Ref OptSharedRs)])
                             (match v
                               [(RsSome sh) (RsSome (shared-clone sh))]
                               [(RsNone) (RsNone)]))
                           (lambda () (RsNone))))])
                  (match hit
                    [(RsSome sh) (RsSome sh)]
                    [(RsNone) (recur i)])))))))))

(define-fn (rt-result-cols-key [cols : (Ref SqlResultColumns)]) -> u64 #:inline always
  (with-view ([vs cols -> values])
    (let-view ([(cs cn) (boxed-slice-view vs)])
      (rt-result-cols-ptr-key cs cn))))

(define-fn (rt-clone-result-cols [cols : (Ref (Slice SqlResultColumn n))] [n : u64]) -> SqlResultColumns
  (var [v : (Vec SqlResultColumn) (vec-with-cap #:types (SqlResultColumn) (max n 1))])
  (for-index ([i n])
    (let-view ([c (slice-at cols i)])
      (vec-push! v
        (SqlResultColumn (cstring-clone (field c table))
                         (cstring-clone (field c name))
                         (field c affinity) (field c collation)
                         (field c rowid) (field c hidden)))))
  (SqlResultColumns (vec-into-boxed-slice v)))

(define-fn (rt-env-push-outer-scope! [env : (Mut RtExecEnv)]
                                     [cols : (Ref (Slice SqlResultColumn nc))] [nc : u64]
                                     [has-row : bool]
                                     [row : (Ref (Slice SqlResultCell nr))] [nr : u64]
                                     [rowid : i64] [has-rowid : bool] [sid : u64]) -> Unit
  (var [rc : (Vec SqlResultCell) (vec-with-cap #:types (SqlResultCell) (if has-row nr 0))])
  (when has-row
    (for-index ([i nr])
      (let-view ([c (slice-at row i)])
        (vec-push! rc (sql-cell-clone c)))))
  (let ([cc (rt-clone-result-cols cols nc)])
    (with-view #:mut ([os env -> outer-scopes])
      (vec-push! os (RtEvalScopeFrame cc rc has-row rowid has-rowid sid)))))

(define-fn (rt-env-pop-outer-scope! [env : (Mut RtExecEnv)]) -> Unit
  (with-view #:mut ([os env -> outer-scopes])
    (ignore (vec-pop! os))))

;; ============================================================================
;; 2. Storage Dispatch & Planner Cardinality Estimation Helpers
;; ============================================================================

(define-fn (rt-push-span-row! [k : i64] [buf : (Ref Bytes)] [off : u64] [len : u64]
                              [out-rids : (Mut (Vec i64))] [out-vals : (Mut (Vec Bytes))]) -> Unit
  (vec-push! out-rids k)
  (var [b : Bytes (bytes-empty)])
  (let-view ([(s n) (bytes-slice buf)])
    (when (and (> len 0) (<= off n) (<= len (- n off)))
      (let-view ([sub (sub-slice s off len)])
        (bytes-append-slice! b sub len))))
  (vec-push! out-vals b))

(define-fn (rt-env-get-row! [env : (Mut RtExecEnv)] [tid : u32] [rid : i64]
                            [out : (Mut Bytes)]) -> i32
  (bytes-clear! out)
  (if (rt-env-has-tx? env)
      (rt-env-with-tx! env
        (lambda ([tx : (Mut TxState)])
          (handle
            (let ([src (handle (tx-get-span-source tx tid rid)
                         [(EmitValSpan buf off len)
                          (let-view ([(s n) (bytes-slice buf)])
                            (when (and (> len 0) (<= off n) (<= len (- n off)))
                              (let-view ([sub (sub-slice s off len)])
                                (bytes-append-slice! out sub len))))])])
              (if (> src 0) 1 0))
            [(TableNotFound) -1]))
        -1)
      (match (rt-env-sdb-clone env)
        [(SdbNone) -1]
        [(SdbSome sh)
         (let-view ([sdb (shared-deref sh)])
           (with-view ([eng sdb -> engine])
             (handle
               (let ([found (handle (db-engine-get-span-fast eng tid rid)
                              [(EmitValSpan buf off len)
                               (let-view ([(s n) (bytes-slice buf)])
                                 (when (and (> len 0) (<= off n) (<= len (- n off)))
                                   (let-view ([sub (sub-slice s off len)])
                                     (bytes-append-slice! out sub len))))])])
                 (if found 1 0))
               [(TableNotFound) -1])))])))

(define-fn (rt-env-idx-first! [env : (Mut RtExecEnv)] [iid : u32]
                              [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                              [out-rid : (Mut i64)]) -> i32
  (if (rt-env-has-tx? env)
      (rt-env-with-tx! env
        (lambda ([tx : (Mut TxState)])
          (handle
            (match (tx-idx-first-in-range tx iid lo hi)
              [(KNoEntry) 0]
              [(KSomeEntry rid _k) (mut-set! out-rid rid) 1])
            [(TableNotFound) -1]))
        -1)
      (match (rt-env-sdb-clone env)
        [(SdbNone) -1]
        [(SdbSome sh)
         (let-view ([sdb (shared-deref sh)])
           (with-view ([eng sdb -> engine])
             (handle
               (match (db-engine-idx-first-in-range-fast eng iid lo hi)
                 [(KNoEntry) 0]
                 [(KSomeEntry rid _k) (mut-set! out-rid rid) 1])
               [(TableNotFound) -1])))])))

(define-fn (rt-env-idx-keys-batch! [env : (Mut RtExecEnv)] [iid : u32]
                                   [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                                   [off : u64] [lim : u64]
                                   [out-rids : (Mut (Vec i64))]) -> i64
  (if (rt-env-has-tx? env)
      (rt-env-with-tx! env
        (lambda ([tx : (Mut TxState)])
          (handle
            (let ([cnt (handle (tx-idx-scan-keys-offset-span tx iid lo hi off lim #f)
                         [(KEmitKeySpan _kb _ko _kl rowid) (vec-push! out-rids rowid)])])
              (zext i64 cnt))
            [(TableNotFound) -1]))
        -1)
      (match (rt-env-sdb-clone env)
        [(SdbNone) -1]
        [(SdbSome sh)
         (let-view ([sdb (shared-deref sh)])
           (with-view ([eng sdb -> engine])
             (handle
               (let ([cnt (handle (db-engine-idx-scan-keys-offset-span-fast eng iid lo hi off lim #f)
                            [(KEmitKeySpan _kb _ko _kl rowid) (vec-push! out-rids rowid)])])
                 (zext i64 cnt))
               [(TableNotFound) -1])))])))

(define-fn (rt-env-idx-scan-rows-offset! [env : (Mut RtExecEnv)] [without : bool]
                                         [iid : u32] [tid : u32]
                                         [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                                         [off : u64] [lim : u64]
                                         [out-rids : (Mut (Vec i64))]
                                         [out-vals : (Mut (Vec Bytes))]) -> i64
  (if (rt-env-has-tx? env)
      (rt-env-with-tx! env
        (lambda ([tx : (Mut TxState)])
          (if without
              (let ([cid (tx-table-clustered-idx tx tid)])
                (if (< cid 0)
                    -1
                    (let ([cid-u (zext u32 cid)])
                      (handle
                        (let ([cnt (if (= iid cid-u)
                                       (handle (tx-idx-scan-kv-offset-span tx cid-u lo hi off lim)
                                         [(KEmitKvSpan _kb _ko _kl buf bo bl)
                                          (rt-push-span-row! 0 buf bo bl out-rids out-vals)])
                                       (handle (tx-idx-scan-clustered-rows-offset-span tx iid cid-u lo hi off lim)
                                         [(KEmitKvSpan _kb _ko _kl buf bo bl)
                                          (rt-push-span-row! 0 buf bo bl out-rids out-vals)]))])
                          (zext i64 cnt))
                        [(TableNotFound) -1]))))
              (handle
                (let ([cnt (handle (tx-idx-scan-rows-offset-span tx iid tid lo hi off lim)
                             [(EmitKvSpan k buf bo bl) (rt-push-span-row! k buf bo bl out-rids out-vals)])])
                  (zext i64 cnt))
                [(TableNotFound) -1])))
        -1)
      (match (rt-env-sdb-clone env)
        [(SdbNone) -1]
        [(SdbSome sh)
         (let-view ([sdb (shared-deref sh)])
           (with-view ([eng sdb -> engine])
             (if without
                 (let ([cid (db-engine-table-clustered-idx eng tid)])
                   (if (< cid 0)
                       -1
                       (let ([cid-u (zext u32 cid)])
                         (handle
                           (let ([cnt (if (= iid cid-u)
                                          (handle (db-engine-idx-scan-kv-offset-span-fast eng cid-u lo hi off lim)
                                            [(KEmitKvSpan _kb _ko _kl buf bo bl)
                                             (rt-push-span-row! 0 buf bo bl out-rids out-vals)])
                                          (handle (db-engine-idx-scan-clustered-rows-offset-span-fast eng iid cid-u lo hi off lim)
                                            [(KEmitKvSpan _kb _ko _kl buf bo bl)
                                             (rt-push-span-row! 0 buf bo bl out-rids out-vals)]))])
                             (zext i64 cnt))
                           [(TableNotFound) -1]))))
                 (handle
                   (let ([cnt (handle (db-engine-idx-scan-rows-offset-span-fast eng iid tid lo hi off lim)
                                [(EmitKvSpan k buf bo bl) (rt-push-span-row! k buf bo bl out-rids out-vals)])])
                     (zext i64 cnt))
                   [(TableNotFound) -1]))))])))

(define-fn (rt-env-table-scan-offset! [env : (Mut RtExecEnv)] [without : bool]
                                      [tid : u32] [lo : i64] [hi : i64]
                                      [off : u64] [lim : u64]
                                      [out-rids : (Mut (Vec i64))]
                                      [out-vals : (Mut (Vec Bytes))]) -> i64
  (if (rt-env-has-tx? env)
      (rt-env-with-tx! env
        (lambda ([tx : (Mut TxState)])
          (if without
              (let ([cid (tx-table-clustered-idx tx tid)])
                (if (< cid 0)
                    -1
                    (handle
                      (let ([cnt (handle (tx-idx-scan-all-kv-offset-span tx (zext u32 cid) off lim)
                                   [(KEmitKvSpan _kb _ko _kl buf bo bl)
                                    (rt-push-span-row! 0 buf bo bl out-rids out-vals)])])
                        (zext i64 cnt))
                      [(TableNotFound) -1])))
              (handle
                (let ([cnt (handle (tx-table-scan-range-offset-span tx tid lo hi off lim)
                             [(EmitKvSpan k buf bo bl) (rt-push-span-row! k buf bo bl out-rids out-vals)])])
                  (zext i64 cnt))
                [(TableNotFound) -1])))
        -1)
      (match (rt-env-sdb-clone env)
        [(SdbNone) -1]
        [(SdbSome sh)
         (let-view ([sdb (shared-deref sh)])
           (with-view ([eng sdb -> engine])
             (if without
                 (let ([cid (db-engine-table-clustered-idx eng tid)])
                   (if (< cid 0)
                       -1
                       (handle
                         (let ([cnt (handle (db-engine-idx-scan-all-kv-offset-span-fast eng (zext u32 cid) off lim)
                                      [(KEmitKvSpan _kb _ko _kl buf bo bl)
                                       (rt-push-span-row! 0 buf bo bl out-rids out-vals)])])
                           (zext i64 cnt))
                         [(TableNotFound) -1])))
                 (handle
                   (let ([cnt (handle (db-engine-table-scan-range-offset-span-fast eng tid lo hi off lim)
                                [(EmitKvSpan k buf bo bl) (rt-push-span-row! k buf bo bl out-rids out-vals)])])
                     (zext i64 cnt))
                   [(TableNotFound) -1]))))])))

(define-fn (rt-env-est-table-rows [env : (Mut RtExecEnv)] [tm : (Ref RtTableMeta)]) -> i64
  (let ([tid (zext u32 (field tm table-id))]
        [without (with-view ([t tm -> owner]) (!= (field (field t layout) without-rowid) 0))]
        [dbh (field env db-handle)])
    (when (rt-env-has-tx? env)
      (return
        (rt-env-with-tx! env
          (lambda ([tx : (Mut TxState)])
            (if without
                (let* ([cid0 (field tm clustered-idx-id)]
                       [cid (if (< cid0 0) (tx-table-clustered-idx tx tid) cid0)])
                  (if (< cid 0)
                      0
                      (max 0 (tx-idx-count-plan tx (zext u32 cid)))))
                (max 0 (tx-table-count-plan tx tid))))
          0)))
    (match (rt-env-sdb-clone env)
      [(SdbNone) 0]
      [(SdbSome sh)
       (let-view ([sdb (shared-deref sh)])
         (let ([pseq (with-view ([ps sdb -> publish-seq]) (atomic-load ps #:order acquire))]
               [cgen (with-view ([cg sdb -> catalog-gen]) (atomic-load cg #:order relaxed))]
               [src  (field sdb id)])
           (with-view ([eng sdb -> engine])
             (if (= dbh 0)
                 (if without
                     (let* ([cid0 (field tm clustered-idx-id)]
                            [cid (if (< cid0 0) (db-engine-table-clustered-idx eng tid) cid0)])
                       (if (< cid 0) 0 (max 0 (db-engine-idx-count-fast eng (zext u32 cid)))))
                     (max 0 (db-engine-table-count-fast eng tid)))
                 (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
                   (if (= xn 0)
                       0
                       (let-view #:mut ([db (slice-at xs 0)])
                         (with-view #:mut ([st db -> stats])
                           (if without
                               (let* ([cid0 (field tm clustered-idx-id)]
                                      [cid (if (< cid0 0) (db-engine-table-clustered-idx eng tid) cid0)])
                                 (if (< cid 0)
                                     0
                                     (sql-stats-clustered-table! st eng src cgen pseq (zext u32 cid))))
                               (sql-stats-table! st eng src cgen pseq tid))))))))))])))

(define-fn (rt-env-est-pk-range-rows [env : (Mut RtExecEnv)] [tid : u32]
                                     [lo : i64] [hi : i64]) -> i64
  (when (> lo hi) (return 0))
  (let ([c (if (rt-env-has-tx? env)
               (rt-env-with-tx! env
                 (lambda ([tx : (Mut TxState)]) (tx-table-range-count-est tx tid lo hi))
                 0)
               (match (rt-env-sdb-clone env)
                 [(SdbNone) 0]
                 [(SdbSome sh)
                  (let-view ([sdb (shared-deref sh)])
                    (with-view ([eng sdb -> engine])
                      (db-engine-table-range-count-fast eng tid lo hi)))]))])
    (max 0 c)))

(define-fn (rt-env-est-idx-range-rows [env : (Mut RtExecEnv)] [iid : u32]
                                      [lo : (Ref Bytes)] [hi : (Ref Bytes)]) -> i64
  (let ([c (if (rt-env-has-tx? env)
               (rt-env-with-tx! env
                 (lambda ([tx : (Mut TxState)]) (tx-idx-range-count-est tx iid lo hi))
                 0)
               (match (rt-env-sdb-clone env)
                 [(SdbNone) 0]
                 [(SdbSome sh)
                  (let-view ([sdb (shared-deref sh)])
                    (with-view ([eng sdb -> engine])
                      (db-engine-idx-range-count-fast eng iid lo hi)))]))])
    (max 0 c)))

(define-fn (rt-env-get-index-sample-stats! [env : (Mut RtExecEnv)] [idx : (Ref SqlIndex)]
                                           [out : (Mut IdxSampleStats)]) -> bool
  (let ([eiid (field idx engine-idx-id)]
        [dbh  (field env db-handle)])
    (when (< eiid 0) (return #f))
    (let ([iid (zext u32 eiid)]
          [desc (array-ref (field idx desc) 0)])
      (match (rt-env-sdb-clone env)
        [(SdbNone) #f]
        [(SdbSome sh)
         (let-view ([sdb (shared-deref sh)])
           (let ([src  (field sdb id)]
                 [cgen (with-view ([cg sdb -> catalog-gen]) (atomic-load cg #:order relaxed))]
                 [pseq (with-view ([ps sdb -> publish-seq]) (atomic-load ps #:order acquire))])
             (if (rt-env-has-tx? env)
                 (rt-env-with-tx! env
                   (lambda ([tx : (Mut TxState)])
                     (if (= dbh 0)
                         (let ([st (tx-idx-sample-stats tx iid desc)])
                           (mut-set! out st)
                           (field st valid))
                         (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
                           (if (= xn 0)
                               #f
                               (let-view #:mut ([db (slice-at xs 0)])
                                 (let ([st (with-view #:mut ([sts db -> stats])
                                             (sql-stats-tx-index! sts tx src cgen iid desc))])
                                   (mut-set! out st)
                                   (field st valid)))))))
                   #f)
                 (with-view ([eng sdb -> engine])
                   (if (= dbh 0)
                       (let ([st (db-engine-idx-sample-stats eng iid desc)])
                         (mut-set! out st)
                         (field st valid))
                       (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
                         (if (= xn 0)
                             #f
                             (let-view #:mut ([db (slice-at xs 0)])
                               (let ([st (with-view #:mut ([sts db -> stats])
                                           (sql-stats-index! sts eng src cgen pseq iid desc))])
                                 (mut-set! out st)
                                 (field st valid))))))))))]))))

(define-fn (rt-env-est-index-eq-fanout [env : (Mut RtExecEnv)] [idx : (Ref SqlIndex)]) -> f64
  (when (< (field idx engine-idx-id) 0) (return 100.0))
  (when (and (field idx is-unique) (= (field idx ncols) 1)) (return 1.0))
  (var [st : IdxSampleStats (IdxSampleStats #f 0 0 100 0)])
  (if (rt-env-get-index-sample-stats! env idx st)
      (sql-stats-fanout st)
      10.0))

;; ============================================================================
;; 3. Scope Resolution, O(1) AST Bind Cache, Affinity & Collation Helpers
;; ============================================================================

(define-fn (rt-outer-has-col? [env : (Ref RtExecEnv)]
                              [tbl : (Ref CString)] [col : (Ref CString)]) -> i32
  (with-view ([os env -> outer-scopes])
    (let-view ([(xs len) (vec-slice os)])
      (loop ([rem : u64 len]) #:invariant (<= rem len)
        (if (= rem 0)
            0
            (let ([i (-! rem 1)])
              (let-view ([fr (slice-at xs i)])
                (let ([st (with-view ([fc fr -> cols])
                            (with-view ([fv fc -> values])
                              (let-view ([(cs cn) (boxed-slice-view fv)])
                                (if (and (= cn 0) (not (field fr has-rowid)))
                                    0
                                    (field (sql-scope-find-col cs cn (field fr has-rowid) tbl col) status)))))])
                  (cond [(> st 0) 1]
                        [(< st 0) 0]
                        [else (recur i)])))))))))

(define-fn (rt-scope-has-col? [env : (Ref RtExecEnv)]
                              [cols0 : (Ref (Slice SqlResultColumn n0))] [n0 : u64] [hr0 : bool]
                              [cols1 : (Ref (Slice SqlResultColumn n1))] [n1 : u64] [hr1 : bool]
                              [tbl : (Ref CString)] [col : (Ref CString)]) -> i32
  (when (or (> n0 0) hr0)
    (let ([st (field (sql-scope-find-col cols0 n0 hr0 tbl col) status)])
      (when (> st 0) (return 1))
      (when (< st 0) (return 0))))
  (when (or (> n1 0) hr1)
    (let ([st (field (sql-scope-find-col cols1 n1 hr1 tbl col) status)])
      (when (> st 0) (return 1))
      (when (< st 0) (return 0))))
  (rt-outer-has-col? env tbl col))

(define-fn (rt-scope-read-at! [env : (Ref RtExecEnv)]
                              [has0 : bool] [has-r0 : bool]
                              [row0 : (Ref (Slice SqlResultCell nr0))] [nr0 : u64]
                              [rid0 : i64] [hr0 : bool]
                              [has1 : bool] [has-r1 : bool]
                              [row1 : (Ref (Slice SqlResultCell nr1))] [nr1 : u64]
                              [rid1 : i64] [hr1 : bool]
                              [depth : i32] [cidx : i32]
                              [out : (Mut SqlResultCell)]) -> Unit
  (var [d : i32 depth])
  (when has0
    (when (= d 0)
      (if (>= cidx 0)
          (let ([ci (zext u64 cidx)])
            (mut-set! out (if (and has-r0 (< ci nr0))
                              (let-view ([c (slice-at row0 ci)]) (sql-cell-clone c))
                              (sql-null-cell))))
          (mut-set! out (if hr0 (rt-int-cell rid0) (sql-null-cell))))
      (return))
    (set! d (- d 1)))
  (when has1
    (when (= d 0)
      (if (>= cidx 0)
          (let ([ci (zext u64 cidx)])
            (mut-set! out (if (and has-r1 (< ci nr1))
                              (let-view ([c (slice-at row1 ci)]) (sql-cell-clone c))
                              (sql-null-cell))))
          (mut-set! out (if hr1 (rt-int-cell rid1) (sql-null-cell))))
      (return))
    (set! d (- d 1)))
  (with-view ([os env -> outer-scopes])
    (let-view ([(xs len) (vec-slice os)])
      (if (and (>= d 0) (> len 0))
          (let ([du (zext u64 d)])
            (if (< du len)
                (let ([idx (- (- len 1) du)])
                  (if (< idx len)
                      (let-view ([fr (slice-at xs idx)])
                        (if (>= cidx 0)
                            (let ([ci (zext u64 cidx)])
                              (mut-set! out
                                (if (field fr has-row)
                                    (with-view ([rv fr -> row])
                                      (let-view ([(rs rn) (vec-slice rv)])
                                        (if (< ci rn)
                                            (let-view ([c (slice-at rs ci)]) (sql-cell-clone c))
                                            (sql-null-cell))))
                                    (sql-null-cell))))
                            (mut-set! out (if (field fr has-rowid) (rt-int-cell (field fr rowid)) (sql-null-cell)))))
                      (mut-set! out (sql-null-cell))))
                (mut-set! out (sql-null-cell))))
          (mut-set! out (sql-null-cell))))))

(define-fn (rt-scope-resolve-col-raw!
             [env : (Ref RtExecEnv)]
             [has0 : bool] [cols0 : (Ref (Slice SqlResultColumn nc0))] [nc0 : u64]
             [has-r0 : bool] [row0 : (Ref (Slice SqlResultCell nr0))] [nr0 : u64]
             [rid0 : i64] [hr0 : bool]
             [has1 : bool] [cols1 : (Ref (Slice SqlResultColumn nc1))] [nc1 : u64]
             [has-r1 : bool] [row1 : (Ref (Slice SqlResultCell nr1))] [nr1 : u64]
             [rid1 : i64] [hr1 : bool]
             [tbl : (Ref CString)] [col : (Ref CString)]
             [want-val : bool] [out : (Mut SqlResultCell)]
             [out-aff : (Mut u8)] [out-coll : (Mut u8)]
             [out-depth : (Mut i32)] [out-cidx : (Mut i32)]) -> i32
  (var [depth : i32 0])
  (when has0
    (when (or (> nc0 0) has-r0 hr0)
      (let ([hit (sql-scope-find-col cols0 nc0 hr0 tbl col)])
        (when (< (field hit status) 0) (return -1))
        (when (> (field hit status) 0)
          (when want-val
            (let ([ci (field hit col-idx)])
              (if (>= ci 0)
                  (let ([ciu (zext u64 ci)])
                    (mut-set! out (if (and has-r0 (< ciu nr0))
                                      (let-view ([c (slice-at row0 ciu)]) (sql-cell-clone c))
                                      (sql-null-cell))))
                  (mut-set! out (rt-int-cell rid0)))))
          (mut-set! out-aff (field hit affinity))
          (mut-set! out-coll (field hit collation))
          (mut-set! out-depth depth)
          (mut-set! out-cidx (field hit col-idx))
          (return 1))))
    (set! depth (+ depth 1)))
  (when has1
    (when (or (> nc1 0) has-r1 hr1)
      (let ([hit (sql-scope-find-col cols1 nc1 hr1 tbl col)])
        (when (< (field hit status) 0) (return -1))
        (when (> (field hit status) 0)
          (when want-val
            (let ([ci (field hit col-idx)])
              (if (>= ci 0)
                  (let ([ciu (zext u64 ci)])
                    (mut-set! out (if (and has-r1 (< ciu nr1))
                                      (let-view ([c (slice-at row1 ciu)]) (sql-cell-clone c))
                                      (sql-null-cell))))
                  (mut-set! out (rt-int-cell rid1)))))
          (mut-set! out-aff (field hit affinity))
          (mut-set! out-coll (field hit collation))
          (mut-set! out-depth depth)
          (mut-set! out-cidx (field hit col-idx))
          (return 1))))
    (set! depth (+ depth 1)))
  (with-view ([os env -> outer-scopes])
    (let-view ([(xs len) (vec-slice os)])
      (loop ([rem : u64 len] [d : i32 depth]) #:invariant (<= rem len)
        (if (= rem 0)
            0
            (let ([i (-! rem 1)])
              (let-view ([fr (slice-at xs i)])
                (let ([hit : SqlScopeHit
                       (with-view ([fc fr -> cols])
                         (with-view ([fv fc -> values])
                           (let-view ([(cs cn) (boxed-slice-view fv)])
                             (if (and (= cn 0) (not (field fr has-row)) (not (field fr has-rowid)))
                                 (SqlScopeHit 0 -1 AFF_BLOB COLL_BINARY)
                                 (sql-scope-find-col cs cn (field fr has-rowid) tbl col)))))])
                  (cond
                    [(< (field hit status) 0) -1]
                    [(> (field hit status) 0)
                     (when want-val
                       (let ([ci (field hit col-idx)])
                         (if (>= ci 0)
                             (let ([ciu (zext u64 ci)])
                               (mut-set! out
                                 (if (field fr has-row)
                                     (with-view ([rv fr -> row])
                                       (let-view ([(rs rn) (vec-slice rv)])
                                         (if (< ciu rn)
                                             (let-view ([c (slice-at rs ciu)]) (sql-cell-clone c))
                                             (sql-null-cell))))
                                     (sql-null-cell))))
                             (mut-set! out (rt-int-cell (field fr rowid))))))
                     (mut-set! out-aff (field hit affinity))
                     (mut-set! out-coll (field hit collation))
                     (mut-set! out-depth d)
                     (mut-set! out-cidx (field hit col-idx))
                     1]
                    [else (recur i (+ d 1))])))))))))

(define-fn (rt-scope-resolve-col-fast!
             [env : (Ref RtExecEnv)] [e : (Ref SqlExpr)]
             [has0 : bool] [cols0 : (Ref (Slice SqlResultColumn nc0))] [nc0 : u64]
             [has-r0 : bool] [row0 : (Ref (Slice SqlResultCell nr0))] [nr0 : u64]
             [rid0 : i64] [hr0 : bool] [sid0 : u64]
             [has1 : bool] [cols1 : (Ref (Slice SqlResultColumn nc1))] [nc1 : u64]
             [has-r1 : bool] [row1 : (Ref (Slice SqlResultCell nr1))] [nr1 : u64]
             [rid1 : i64] [hr1 : bool]
             [want-val : bool] [out : (Mut SqlResultCell)]
             [out-aff : (Mut u8)] [out-coll : (Mut u8)]) -> i32
  (let ([ckey : u64 (if has0 (rt-result-cols-ptr-key cols0 nc0) 0)])
    (when (and has0 (!= sid0 0)
               (= (field e bind-scope-id) sid0)
               (= (field e bind-cols-key) ckey))
      (when want-val
        (rt-scope-read-at! env has0 has-r0 row0 nr0 rid0 hr0 has1 has-r1 row1 nr1 rid1 hr1
                           (sext i32 (field e bind-depth)) (sext i32 (field e bind-col-idx)) out))
      (mut-set! out-aff (field e bind-aff))
      (mut-set! out-coll (field e bind-coll))
      (return 1))
    (var [aff : u8 AFF_BLOB])
    (var [coll : u8 COLL_BINARY])
    (var [depth : i32 0])
    (var [cidx : i32 -1])
    (let ([rc (with-view ([tbl e -> tbl] [col e -> col])
                (rt-scope-resolve-col-raw! env
                  has0 cols0 nc0 has-r0 row0 nr0 rid0 hr0
                  has1 cols1 nc1 has-r1 row1 nr1 rid1 hr1
                  tbl col want-val out aff coll depth cidx))])
      (when (<= rc 0) (return rc))
      (when (and has0 (!= sid0 0) (>= depth 0) (< depth 32767) (< cidx 32767))
        (rt-expr-cache-bind! e sid0 ckey (trunc i16 depth) (trunc i16 cidx) aff coll))
      (mut-set! out-aff aff)
      (mut-set! out-coll coll)
      1)))

(define-fn (rt-expr-affinity [env : (Ref RtExecEnv)] [e : (Ref SqlExpr)]
                             [has0 : bool] [cols0 : (Ref (Slice SqlResultColumn nc0))] [nc0 : u64]
                             [hr0 : bool] [sid0 : u64]
                             [has1 : bool] [cols1 : (Ref (Slice SqlResultColumn nc1))] [nc1 : u64]
                             [hr1 : bool]) -> u8
  (let ([k (field e kind)]
        [ckey : u64 (if has0 (rt-result-cols-ptr-key cols0 nc0) 0)])
    (when (and (= k EXPR_COL) has0 (!= sid0 0)
               (= (field e bind-scope-id) sid0)
               (= (field e bind-cols-key) ckey))
      (return (field e bind-aff)))
    (when (or (= k EXPR_LIT) (= k EXPR_PARAM)) (return AFF_NONE))
    (var [emp-r : (Vec SqlResultCell) (vec-new #:types (SqlResultCell))])
    (var [dummy-v : SqlResultCell (sql-null-cell)])
    (let ([has-sc (or has0 has1 (> (with-view ([os env -> outer-scopes]) (vec-len os)) 0))])
      (let-view ([(er en) (vec-slice emp-r)])
        (handle (sql-expr-affinity e has-sc)
          [(ScopeColBind ce oaff ocoll)
           (> (rt-scope-resolve-col-fast! env ce
                has0 cols0 nc0 #f er en 0 hr0 sid0
                has1 cols1 nc1 #f er en 0 hr1
                #f dummy-v oaff ocoll) 0)])))))

(define-fn (rt-cmp-expr-affinity [env : (Ref RtExecEnv)] [e : (Ref SqlExpr)]
                                 [has0 : bool] [cols0 : (Ref (Slice SqlResultColumn nc0))] [nc0 : u64]
                                 [hr0 : bool] [sid0 : u64]
                                 [has1 : bool] [cols1 : (Ref (Slice SqlResultColumn nc1))] [nc1 : u64]
                                 [hr1 : bool]) -> u8
  (sql-cmp-column-affinity (rt-expr-affinity env e has0 cols0 nc0 hr0 sid0 has1 cols1 nc1 hr1)))

(define-fn (rt-expr-collation-strength [env : (Ref RtExecEnv)] [e : (Ref SqlExpr)]
                                       [has0 : bool] [cols0 : (Ref (Slice SqlResultColumn nc0))] [nc0 : u64]
                                       [hr0 : bool] [sid0 : u64]
                                       [has1 : bool] [cols1 : (Ref (Slice SqlResultColumn nc1))] [nc1 : u64]
                                       [hr1 : bool] [out-str : (Mut i32)]) -> u8
  (let ([k (field e kind)]
        [ckey : u64 (if has0 (rt-result-cols-ptr-key cols0 nc0) 0)])
    (when (and (= k EXPR_COL) has0 (!= sid0 0)
               (= (field e bind-scope-id) sid0)
               (= (field e bind-cols-key) ckey))
      (mut-set! out-str 1)
      (return (field e bind-coll)))
    (when (and (!= k EXPR_COLLATE) (!= k EXPR_COL) (not (sql-keeps-collation? e)))
      (mut-set! out-str 0)
      (return COLL_BINARY))
    (var [emp-r : (Vec SqlResultCell) (vec-new #:types (SqlResultCell))])
    (var [dummy-v : SqlResultCell (sql-null-cell)])
    (let ([dbh (field env db-handle)]
          [has-sc (or has0 has1 (> (with-view ([os env -> outer-scopes]) (vec-len os)) 0))])
      (let-view ([(er en) (vec-slice emp-r)])
        (if (= dbh 0)
            (let ([none (sql-collations)])
              (handle (sql-expr-collation-strength none e has-sc out-str)
                [(ScopeColBind ce oaff ocoll)
                 (> (rt-scope-resolve-col-fast! env ce
                      has0 cols0 nc0 #f er en 0 hr0 sid0
                      has1 cols1 nc1 #f er en 0 hr1
                      #f dummy-v oaff ocoll) 0)]))
            (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
              (if (= xn 0)
                  (let ([none (sql-collations)])
                    (handle (sql-expr-collation-strength none e has-sc out-str)
                      [(ScopeColBind ce oaff ocoll)
                       (> (rt-scope-resolve-col-fast! env ce
                            has0 cols0 nc0 #f er en 0 hr0 sid0
                            has1 cols1 nc1 #f er en 0 hr1
                            #f dummy-v oaff ocoll) 0)]))
                  (let-view ([db (slice-at xs 0)])
                    (with-view ([cn db -> coll-names])
                      (handle (sql-expr-collation-strength cn e has-sc out-str)
                        [(ScopeColBind ce oaff ocoll)
                         (> (rt-scope-resolve-col-fast! env ce
                              has0 cols0 nc0 #f er en 0 hr0 sid0
                              has1 cols1 nc1 #f er en 0 hr1
                              #f dummy-v oaff ocoll) 0)]))))))))))

(define-fn (rt-cmp-collation-pair [env : (Ref RtExecEnv)]
                                  [ea : (Ref SqlExpr)] [eb : (Ref SqlExpr)]
                                  [has0 : bool] [cols0 : (Ref (Slice SqlResultColumn nc0))] [nc0 : u64]
                                  [hr0 : bool] [sid0 : u64]
                                  [has1 : bool] [cols1 : (Ref (Slice SqlResultColumn nc1))] [nc1 : u64]
                                  [hr1 : bool]) -> u8
  (var [sa : i32 0]) (var [sb : i32 0])
  (let ([ca (rt-expr-collation-strength env ea has0 cols0 nc0 hr0 sid0 has1 cols1 nc1 hr1 sa)]
        [cb (rt-expr-collation-strength env eb has0 cols0 nc0 hr0 sid0 has1 cols1 nc1 hr1 sb)])
    (if (>= sa sb) (if (> sa 0) ca COLL_BINARY) cb)))

(define-fn (rt-cmp-with-expr-affinity [env : (Ref RtExecEnv)]
                                      [a : (Ref SqlResultCell)] [ea : (Ref SqlExpr)]
                                      [b : (Ref SqlResultCell)] [eb : (Ref SqlExpr)]
                                      [has0 : bool] [cols0 : (Ref (Slice SqlResultColumn nc0))] [nc0 : u64]
                                      [hr0 : bool] [sid0 : u64]
                                      [has1 : bool] [cols1 : (Ref (Slice SqlResultColumn nc1))] [nc1 : u64]
                                      [hr1 : bool]) -> i32
  (let ([aff-a (rt-cmp-expr-affinity env ea has0 cols0 nc0 hr0 sid0 has1 cols1 nc1 hr1)]
        [aff-b (rt-cmp-expr-affinity env eb has0 cols0 nc0 hr0 sid0 has1 cols1 nc1 hr1)]
        [coll  (rt-cmp-collation-pair env ea eb has0 cols0 nc0 hr0 sid0 has1 cols1 nc1 hr1)])
    (handle
      (if (or (!= (field a subtype) 0) (!= (field b subtype) 0))
          (rich-val-cmp-fast a b coll)
          (sql-cmp-cells-affinity a aff-a b aff-b coll))
      [(SqlCollateSlices sa na sb nb cl) (rt-custom-collate sa na sb nb cl)])))

(define-fn (rt-bound-leaf! [env : (Ref RtExecEnv)] [e : (Ref SqlExpr)]
                           [has0 : bool] [cols0 : (Ref (Slice SqlResultColumn nc0))] [nc0 : u64]
                           [has-r0 : bool] [row0 : (Ref (Slice SqlResultCell nr0))] [nr0 : u64]
                           [rid0 : i64] [hr0 : bool] [sid0 : u64]
                           [has1 : bool] [has-r1 : bool] [row1 : (Ref (Slice SqlResultCell nr1))] [nr1 : u64]
                           [rid1 : i64] [hr1 : bool]
                           [out : (Mut SqlResultCell)]) -> bool
  (let ([k (field e kind)])
    (when (= k EXPR_LIT)
      (with-view ([lit e -> lit]) (mut-set! out (sql-cell-clone lit)))
      (return #t))
    (when (= k EXPR_PARAM)
      (let ([pi (field e param-idx)])
        (when (> pi 0)
          (let ([idx (zext u64 (- pi 1))])
            (let-view ([pv (shared-deref (field env params))])
              (let-view ([(ps pn) (vec-slice pv)])
                (when (< idx pn)
                  (let-view ([c (slice-at ps idx)])
                    (mut-set! out (sql-cell-clone c))
                    (return #t))))))))
      (return #f))
    (let ([ckey : u64 (if has0 (rt-result-cols-ptr-key cols0 nc0) 0)])
      (when (or (!= k EXPR_COL) (not has0) (= sid0 0)
                (!= (field e bind-scope-id) sid0)
                (!= (field e bind-cols-key) ckey)
                (< (field e bind-col-idx) 0))
        (return #f))
      (rt-scope-read-at! env has0 has-r0 row0 nr0 rid0 hr0 has1 has-r1 row1 nr1 rid1 hr1
                         (sext i32 (field e bind-depth)) (sext i32 (field e bind-col-idx)) out)
      #t)))

;; What a subquery's FROM entry names: 0 if it is unknown, 1 for the
;; schema table, or else 10 + the table's id.
(define-fn (rt-corr-table [cat-opt : (Ref OptCatalogSnap)] [ns : (Ref (Slice u8 nn))] [nn : u64]) -> u64
  (when (slice-match-ci ns nn [("sqlite_master" "sqlite_schema") #t] [else #f]) (return 1))
  (match cat-opt
    [(CatNone) 0]
    [(CatSome csh)
     (let-view ([cat (shared-deref csh)])
       (match (rt-catalog-find-table cat ns nn)
         [(TmNone) 0]
         [(TmSome tsh)
          (let-view ([tm (shared-deref tsh)])
            (+ (zext u64 (field tm table-id)) 10))]))]))

(define-fn (rt-corr-has-col? [cat-opt : (Ref OptCatalogSnap)] [tok : u64] [col : (Ref CString)]) -> bool
  (cond
    [(cstring-null? col) #f]
    [(= tok 1)
     (let-view ([(cs cn) (cstring-view col)])
       (slice-match-ci cs cn
         [("type" "name" "tbl_name" "rootpage" "sql") #t]
         [else #f]))]
    [(>= tok 10)
     (match cat-opt
       [(CatNone) #f]
       [(CatSome csh)
        (let-view ([cat (shared-deref csh)])
          (match (rt-catalog-table-at cat (trunc i32 (- tok 10)))
            [(TmNone) #f]
            [(TmSome tsh)
             (let-view ([tm (shared-deref tsh)])
               (with-view ([t tm -> owner])
                 (or (rt-table-has-col-cstr? t col)
                     (and (= (field (field t layout) without-rowid) 0)
                          (sql-rowid-cstring? col)))))]))])]
    [else #f]))

(define-fn (rt-select-is-correlated? [env : (Ref RtExecEnv)] [subq : (Ref SqlSelect)]) -> bool
  (let ([cat-opt (rt-env-cat-clone env)])
    (handle
      (sql-select-is-correlated? subq)
      [(CorrResolveFrom name)
       (if (cstring-null? name)
           0
           (let-view ([(ns nn) (cstring-view name)])
             (if (rt-opt-rs-some? (rt-cte-lookup env ns nn)) 0 (rt-corr-table cat-opt ns nn))))]
      [(CorrTableHasCol tok col) (rt-corr-has-col? cat-opt tok col)])))

;; ============================================================================
;; 4. Subquery Hoisting Cache Helpers
;; ============================================================================

(define-fn (rt-env-ensure-exec-cache! [env : (Mut RtExecEnv)]) -> Unit
  (when (with-view ([ec env -> exec-cache]) (box-empty? ec))
    (set-field! env exec-cache (box-present (sql-exec-cache-new #:types (u64))))))

(define-fn (rt-hoist-has-scalar? [env : (Ref RtExecEnv)] [e : (Ref SqlExpr)]) -> bool
  (with-view ([ec env -> exec-cache])
    (let-view ([(xs xn) (optional-box-view ec)])
      (and (> xn 0)
           (let-view ([c (slice-at xs 0)])
             (sql-hoist-scalar-has? c (rt-ref-id e)))))))

(define-fn (rt-hoist-borrow-scalar! [env : (Ref RtExecEnv)] [e : (Ref SqlExpr)]
                                    [out : (Mut SqlResultCell)]) -> bool
  (with-view ([ec env -> exec-cache])
    (let-view ([(xs xn) (optional-box-view ec)])
      (and (> xn 0)
           (let-view ([c (slice-at xs 0)])
             (let ([key (rt-ref-id e)])
               (if (sql-hoist-scalar-has? c key)
                   (begin
                     (handle
                       (let-view ([v (sql-hoist-scalar-at c key)])
                         (mut-set! out (sql-cell-clone v)))
                       [(CacheMiss) (mut-set! out (sql-null-cell))])
                     #t)
                   #f)))))))

(define-fn (rt-hoist-has-in-set? [env : (Ref RtExecEnv)] [e : (Ref SqlExpr)]) -> bool
  (with-view ([ec env -> exec-cache])
    (let-view ([(xs xn) (optional-box-view ec)])
      (and (> xn 0)
           (let-view ([c (slice-at xs 0)])
             (sql-hoist-in-has? c (rt-ref-id e)))))))

(define-fn (rt-hoist-find-exists [env : (Ref RtExecEnv)] [e : (Ref SqlExpr)]) -> i32
  (with-view ([ec env -> exec-cache])
    (let-view ([(xs xn) (optional-box-view ec)])
      (if (= xn 0)
          -1
          (let-view ([c (slice-at xs 0)])
            (sql-hoist-exists-find c (rt-ref-id e)))))))

(define-fn (rt-hoist-find-link [env : (Ref RtExecEnv)] [e : (Ref SqlExpr)]) -> i32
  (with-view ([ec env -> exec-cache])
    (let-view ([(xs xn) (optional-box-view ec)])
      (if (= xn 0)
          0
          (let-view ([c (slice-at xs 0)])
            (sql-hoist-link-find c (rt-ref-id e)))))))

;; Answers `PlanHoisted`.
(define-fn (rt-plan-hoisted? [env : (Ref RtExecEnv)] [e : (Ref SqlExpr)]) -> i32
  (let ([k (field e kind)])
    (cond
      [(= k EXPR_SUBQ)    (if (rt-hoist-has-scalar? env e) 1 0)]
      [(= k EXPR_EXISTS)  (if (>= (rt-hoist-find-exists env e) 0) 1 (rt-hoist-find-link env e))]
      [(= k EXPR_IN_SUBQ) (if (rt-hoist-has-in-set? env e) 1 0)]
      [else 0])))

(define-fn (rt-expr-has-unhoisted-subquery? [env : (Ref RtExecEnv)] [e : (Ref SqlExpr)]) -> bool
  (handle (sql-unhoisted? e)
    [(PlanHoisted child) (rt-plan-hoisted? env child)]))

;; Tokens for the columns of a common table, above those of any table.
(define-const CORR_CTE : u64 #x100000000)

(define-fn (rt-corr-cte-has-col? [ctes : (Ref (Vec OptSharedRs))] [i : u64] [col : (Ref CString)]) -> bool
  (vec-with-ref ctes i
    (lambda ([cte : (Ref OptSharedRs)])
      (let ([emp-c (vec-new #:types (SqlResultColumn))] [emp-r (SqlResultRows (vec-new #:types (SqlResultRow)))]
            [none (cstring-null)])
        (let-view ([(cs cn _rows) (rt-opt-cte-cols-rows-view cte emp-c emp-r)])
          (> (field (sql-scope-find-col cs cn #f none col) status) 0))))
    #f))

;; `all` is for a plan that needs every result before its first row. It
;; also covers operands that may never be evaluated, and subqueries on the
;; common tables of the statement, which are complete by then.
(define-fn (rt-pre-hoist-where-slice! [env : (Mut RtExecEnv)] [e : (Ref SqlExpr)] [all : bool]
                                      [has0 : bool] [cols0 : (Ref (Slice SqlResultColumn nc0))] [nc0 : u64]
                                      [hr0 : bool]) -> Unit
  #:effects (RtExecSubq)
  (when (or (not (field env allow-hoist)) (!= (field env err) RT_SQLITE_OK)) (return))
  (rt-env-ensure-exec-cache! env)
  (let ([dbh (field env db-handle)]
        [allow-h (field env allow-hoist)]
        [has-outer (or has0 (> (with-view ([os env -> outer-scopes]) (vec-len os)) 0))]
        [emp-r (vec-new #:types (SqlResultCell))]
        [emp-c (vec-new #:types (SqlResultColumn))]
        [emp-cl (sql-collations)]
        [cat-opt (rt-env-cat-clone env)])
    (var [dummy-v : SqlResultCell (sql-null-cell)])
    (var [ctes : (Vec OptSharedRs) (vec-new #:types (OptSharedRs))])
    (let-view ([(er en) (vec-slice emp-r)] [(ec ecn) (vec-slice emp-c)]
               [colls (rt-opt-colls-view dbh emp-cl)])
      (handle
        (sql-pre-hoist-where! allow-h all colls has-outer e)
                   [(HoistExprKey ce) (rt-ref-id ce)]
                   [(HoistExecSubq subq esl out-cols out-rows)
                    (var [sub-rs : RtResultSet (rt-result-set-empty)])
                    (let ([rc (perform RtExecSubq env subq esl sub-rs)])
                      (when (= rc RT_SQLITE_OK)
                        (mut-set! out-cols (replace-field! sub-rs cols
                                             (SqlResultColumns (vec-into-boxed-slice (vec-new #:types (SqlResultColumn))))))
                        (mut-set! out-rows (replace-field! sub-rs rows
                                             (SqlResultRows (vec-new #:types (SqlResultRow))))))
                      rc)]
                   [(HoistSetSubqAff ce aff) (rt-expr-set-subq-aff! ce aff)]
                   [(HoistSetError code msg mn) (rt-exec-set-error-slice! env code msg mn)]
                   [(HoistGetErr) (field env err)]
                   [(HoistScalarHas key)
                    (with-view ([ex env -> exec-cache])
                      (let-view ([(xs xn) (optional-box-view ex)])
                        (and (> xn 0) (let-view ([c (slice-at xs 0)]) (sql-hoist-scalar-has? c key)))))]
                   [(HoistScalarPut key cell)
                    (rt-env-ensure-exec-cache! env)
                    (with-view #:mut ([ex env -> exec-cache])
                      (let-view ([(xs xn) (optional-box-mut-view ex)])
                        (when (> xn 0) (let-view #:mut ([c (slice-at xs 0)]) (sql-hoist-scalar-put! c key (sql-cell-clone cell))))))]
                   [(HoistInHas key)
                    (with-view ([ex env -> exec-cache])
                      (let-view ([(xs xn) (optional-box-view ex)])
                        (and (> xn 0) (let-view ([c (slice-at xs 0)]) (sql-hoist-in-has? c key)))))]
                   [(HoistInPutRows key aff coll cstr affb effc rows)
                    (rt-env-ensure-exec-cache! env)
                    (with-view #:mut ([ex env -> exec-cache])
                      (let-view ([(xs xn) (optional-box-mut-view ex)])
                        (when (> xn 0)
                          (let-view #:mut ([c (slice-at xs 0)])
                            (handle
                              (sql-hoist-in-from-rows! c key aff coll cstr affb effc rows)
                              [(SqlCollate a ao an b bo bn cl) (rt-custom-collate-bytes a ao an b bo bn cl)])))))]
                   [(HoistExistsFind key)
                    (with-view ([ex env -> exec-cache])
                      (let-view ([(xs xn) (optional-box-view ex)])
                        (if (= xn 0) -1 (let-view ([c (slice-at xs 0)]) (sql-hoist-exists-find c key)))))]
                   [(HoistExistsPut key has)
                    (rt-env-ensure-exec-cache! env)
                    (with-view #:mut ([ex env -> exec-cache])
                      (let-view ([(xs xn) (optional-box-mut-view ex)])
                        (when (> xn 0) (let-view #:mut ([c (slice-at xs 0)]) (sql-hoist-exists-put! c key has)))))]
                   [(CorrResolveFrom name)
                    (if (cstring-null? name)
                        0
                        (let-view ([(ns nn) (cstring-view name)])
                          (let ([cte (rt-cte-lookup env ns nn)])
                            (cond
                              [(not (rt-opt-rs-some? cte)) (rt-corr-table cat-opt ns nn)]
                              [all (vec-push! ctes cte) (+ CORR_CTE (vec-len ctes))]
                              [else 0]))))]
                   [(CorrTableHasCol tok col)
                    (if (> tok CORR_CTE)
                        (rt-corr-cte-has-col? ctes (- tok (+ CORR_CTE 1)) col)
                        (rt-corr-has-col? cat-opt tok col))]
                   [(ScopeColBind ce oaff ocoll)
                    (> (rt-scope-resolve-col-fast! env ce
                         has0 cols0 nc0 #f er en 0 hr0 0
                         #f ec ecn #f er en 0 #f
                         #f dummy-v oaff ocoll) 0)]))))

(define-fn (rt-pre-hoist-where! [env : (Mut RtExecEnv)] [e : (Ref SqlExpr)]
                                [all : bool] [cols : (Ref SqlResultColumns)] [hr : bool]) -> Unit
  #:effects (RtExecSubq)
  (with-view ([vs cols -> values])
    (let-view ([(cs cn) (boxed-slice-view vs)])
      (rt-pre-hoist-where-slice! env e all #t cs cn hr))))

;; ============================================================================
;; 5. FTS / Vector Index Lookup, Predicate Detection & Scalar Evaluator
;; ============================================================================

(define-struct RtSearchIndexHit
  [found      : bool]
  [cat        : OptCatalogSnap]
  [index-slot : i32]
  [tm         : OptTableMeta]
  [sdb        : OptSharedDb]
  [tx-src     : i32])

(define-fn (rt-search-hit-none) -> RtSearchIndexHit
  (RtSearchIndexHit #f (CatNone) -1 (TmNone) (SdbNone) RT_TX_SRC_NONE))

(define-fn (rt-search-find-in-cat [cat-sh : (Ref (Shared RtCatalogSnap))]
                                  [name : (Ref (Slice u8 n))] [n : u64]
                                  [is-vec : bool] [sdb : OptSharedDb] [tx-src : i32]) -> RtSearchIndexHit
  (let-view ([cat (shared-deref cat-sh)])
    (let ([slot (with-view ([ixs cat -> indexes])
                  (sql-search-cat-find-index ixs name n is-vec))])
      (if (< slot 0)
          (rt-search-hit-none)
          (let ([tm-opt
                 (with-view ([ixs cat -> indexes])
                   (with-view ([es ixs -> entries])
                     (vec-with-ref es (zext u64 slot)
                       (lambda ([im-sh : (Ref (Shared SqlIndex))])
                         (let-view ([im (shared-deref im-sh)])
                           (with-view ([tn im -> tbl-name])
                             (let-view ([(ts tn-len) (bytes-slice tn)])
                               (let* ([cl (rt-bytes-cstr-len tn)]
                                      [tk (min cl tn-len)])
                                 (let-view ([sub (sub-slice ts 0 tk)])
                                   (rt-catalog-find-table cat sub tk)))))))
                       (TmNone))))])
            (RtSearchIndexHit #t (CatSome (shared-clone cat-sh)) slot tm-opt sdb tx-src))))))

(define-fn (rt-search-find-index-ex! [env : (Mut RtExecEnv)]
                                     [raw-name : (Ref (Slice u8 n))] [n : u64]
                                     [is-vec : bool]) -> RtSearchIndexHit
  (when (= n 0) (return (rt-search-hit-none)))
  (let ([dbh (field env db-handle)])
    ;; Check for `schema.index_name` qualification
    (var [dot : u64 n])
    (for-index ([i n])
      (when (and (= dot n) (= (slice-ref raw-name i) 46))
        (set! dot i)))
    (let ([d dot])
      (when (and (< d n) (!= dbh 0))
        (let ([rlen (- (- n d) 1)])
          (let-view ([sname (sub-slice raw-name 0 d)]
                     [iname (sub-slice raw-name (+ d 1) rlen)])
            (var [res-hit : RtSearchIndexHit (rt-search-hit-none)])
            (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
              (when (> xn 0)
                (let-view #:mut ([db (slice-at xs 0)])
                  (let ([rr (rt-db-resolve-schema-target! db #t sname d #f #f)])
                (when (> (field rr kind) 0)
                  (let ([is-temp (field rr is-temp)]
                        [att-idx (field rr att-idx)]
                        [tsdb (with-view ([rs rr -> sdb])
                                (match rs [(SdbSome sh) (SdbSome (shared-clone sh))] [(SdbNone) (SdbNone)]))])
                    (var [tcat : OptCatalogSnap (CatNone)])
                    (cond
                      [is-temp
                       (with-view #:mut ([tb db -> temp-db])
                         (let-view ([(ts tn) (optional-box-mut-view tb)])
                           (when (> tn 0)
                             (let-view #:mut ([adb (slice-at ts 0)])
                               (set! tcat (CatSome (rt-adb-get-catalog! adb)))))))]
                      [(>= att-idx 0)
                       (with-view #:mut ([att db -> attached])
                         (let-view ([(as an) (vec-mut-slice att)])
                           (let ([au (zext u64 att-idx)])
                             (when (< au an)
                               (let-view #:mut ([adb (slice-at as au)])
                                 (set! tcat (CatSome (rt-adb-get-catalog! adb))))))))]
                      [else
                       (set! tcat (CatSome (rt-db-get-catalog! db)))])
                    (match tcat
                      [(CatNone) (void)]
                      [(CatSome csh)
                       (let ([tx-src : i32
                              (cond
                                [is-temp
                                 (if (rt-db-get-tx-for-adb! db #t -1) RT_TX_SRC_TEMP RT_TX_SRC_NONE)]
                                [(>= att-idx 0)
                                 (if (rt-db-get-tx-for-adb! db #f att-idx)
                                     (+ RT_TX_SRC_ATT_BASE att-idx)
                                     RT_TX_SRC_NONE)]
                                [(with-view ([t db -> tx]) (not (box-empty? t))) RT_TX_SRC_MAIN]
                                [(!= (field env main-tx-source) RT_TX_SRC_NONE) (field env main-tx-source)]
                                [else (field env tx-source)])])
                         (set! res-hit (rt-search-find-in-cat csh iname rlen is-vec tsdb tx-src)))])))))))
        (return res-hit)))))
    ;; Unqualified: search E.cat -> temp -> attached
    (match (rt-env-cat-clone env)
      [(CatSome csh)
       (let ([h0 (rt-search-find-in-cat csh raw-name n is-vec (rt-env-sdb-clone env) (field env tx-source))])
         (when (field h0 found) (return h0)))]
      [(CatNone) (void)])
    (when (!= dbh 0)
      (var [res-hit : RtSearchIndexHit (rt-search-hit-none)])
      (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
        (when (> xn 0)
          (let-view #:mut ([db (slice-at xs 0)])
            ;; Check temp DB
            (var [temp-cat : OptCatalogSnap (CatNone)])
            (var [temp-sdb : OptSharedDb (SdbNone)])
            (with-view #:mut ([tb db -> temp-db])
              (let-view ([(ts tn) (optional-box-mut-view tb)])
                (when (> tn 0)
                  (let-view #:mut ([adb (slice-at ts 0)])
                    (set! temp-sdb (SdbSome (shared-clone (field adb sdb))))
                    (set! temp-cat (CatSome (rt-adb-get-catalog! adb)))))))
            (match temp-cat
              [(CatSome csh)
               (let* ([txs (if (rt-db-get-tx-for-adb! db #t -1) RT_TX_SRC_TEMP RT_TX_SRC_NONE)]
                      [h1 (rt-search-find-in-cat csh raw-name n is-vec temp-sdb txs)])
                 (when (field h1 found) (set! res-hit h1)))]
              [(CatNone) (void)])
            ;; Check attached DBs
            (when (not (field res-hit found))
              (let ([natt (with-view ([att db -> attached]) (vec-len att))])
                (loop ([ai : u64 0]) #:invariant (<= ai natt)
                  (when (and (< ai natt) (not (field res-hit found)))
                    (var [acat : OptCatalogSnap (CatNone)])
                    (var [asdb : OptSharedDb (SdbNone)])
                    (with-view #:mut ([att db -> attached])
                      (let-view ([(as an) (vec-mut-slice att)])
                        (when (< ai an)
                          (let-view #:mut ([adb (slice-at as ai)])
                            (set! asdb (SdbSome (shared-clone (field adb sdb))))
                            (set! acat (CatSome (rt-adb-get-catalog! adb)))))))
                    (match acat
                      [(CatSome csh)
                       (let* ([aii (trunc i32 ai)]
                              [txs (if (rt-db-get-tx-for-adb! db #f aii)
                                       (+ RT_TX_SRC_ATT_BASE aii)
                                       RT_TX_SRC_NONE)]
                              [h2 (rt-search-find-in-cat csh raw-name n is-vec asdb txs)])
                         (when (field h2 found) (set! res-hit h2)))]
                      [(CatNone) (void)])
                    (recur (+! ai 1)))))))))
      (when (field res-hit found) (return res-hit)))
    (rt-search-hit-none)))

(define-fn (rt-detect-search-pred! [env : (Mut RtExecEnv)] [tm : (Ref SqlTable)]
                                   [e : (Ref SqlExpr)] [out : (Mut SqlSearchPredInfo)]) -> bool
  (handle
    (sql-search-detect-pred! tm e out)
    [(PlanHoisted child) (rt-plan-hoisted? env child)]
    [(SearchLookupIndex name n is-vec out-tbl-lower)
     (let ([hit (rt-search-find-index-ex! env name n is-vec)])
       (if (not (field hit found))
           0
           (begin
             (with-view ([copt hit -> cat])
               (match copt
                 [(CatSome csh)
                  (let-view ([cat (shared-deref csh)])
                    (with-view ([ixs cat -> indexes])
                      (with-view ([es ixs -> entries])
                        (vec-with-ref es (zext u64 (field hit index-slot))
                          (lambda ([im-sh : (Ref (Shared SqlIndex))])
                            (let-view ([im (shared-deref im-sh)])
                              (with-view ([tn im -> tbl-name])
                                (let ([cl (rt-bytes-cstr-len tn)])
                                  (let-view ([(ts tnl) (bytes-slice tn)])
                                    (let ([tk (min cl tnl)])
                                      (bytes-clear! out-tbl-lower)
                                      (for-index ([i tk])
                                        (let ([ch (slice-ref ts i)])
                                          (bytes-push! out-tbl-lower
                                            (if (and (>= ch 65) (<= ch 90)) (+ ch 32) ch)))))))))
                            (void))
                          (void)))))]
                 [(CatNone) (void)]))
             (+ (zext u64 (field hit index-slot)) 1))))]))

(define-fn (rt-scope-rowid [env : (Ref RtExecEnv)]
                           [has0 : bool] [has-r0 : bool] [nc0 : u64] [rid0 : i64] [hr0 : bool]
                           [has1 : bool] [has-r1 : bool] [nc1 : u64] [rid1 : i64] [hr1 : bool]
                           [out-rid : (Mut i64)]) -> bool
  (when (and has0 hr0) (mut-set! out-rid rid0) (return #t))
  (when (and has1 hr1) (mut-set! out-rid rid1) (return #t))
  (with-view ([os env -> outer-scopes])
    (let-view ([(xs len) (vec-slice os)])
      (loop ([rem : u64 len]) #:invariant (<= rem len)
        (when (> rem 0)
          (let ([i (-! rem 1)])
            (let-view ([fr (slice-at xs i)])
              (when (field fr has-rowid)
                (mut-set! out-rid (field fr rowid))
                (return #t))))
          (recur (-! rem 1))))))
  ;; Fallback: non-empty row scope
  (when (and has0 has-r0 (> nc0 0)) (mut-set! out-rid rid0) (return #t))
  (when (and has1 has-r1 (> nc1 0)) (mut-set! out-rid rid1) (return #t))
  (with-view ([os env -> outer-scopes])
    (let-view ([(xs len) (vec-slice os)])
      (loop ([rem : u64 len]) #:invariant (<= rem len)
        (when (> rem 0)
          (let ([i (-! rem 1)])
            (let-view ([fr (slice-at xs i)])
              (when (and (field fr has-row)
                         (with-view ([fc fr -> cols])
                           (with-view ([fv fc -> values]) (> (boxed-slice-len fv) 0))))
                (mut-set! out-rid (field fr rowid))
                (return #t))))
          (recur (-! rem 1))))))
  #f)

(define-fn (rt-try-eval-search-func! [env : (Mut RtExecEnv)]
                                     [fn-name : (Ref (Slice u8 fn-len))] [fn-len : u64]
                                     [args : (Ref (Slice SqlResultCell argc))] [argc : u64]
                                     [has0 : bool] [has-r0 : bool] [nc0 : u64] [rid0 : i64] [hr0 : bool]
                                     [has1 : bool] [has-r1 : bool] [nc1 : u64] [rid1 : i64] [hr1 : bool]
                                     [out-val : (Mut SqlResultCell)]) -> bool
  (when (= fn-len 0) (return #f))
  (var [rid : i64 0])
  (let ([has-rid (rt-scope-rowid env has0 has-r0 nc0 rid0 hr0 has1 has-r1 nc1 rid1 hr1 rid)])
    (when (with-view ([sc env -> search-cache]) (box-empty? sc))
      (set-field! env search-cache (box-present (sql-search-cache-new))))
    (var [sc-box : (OptionalBox SqlSearchCache) (box-empty #:types (SqlSearchCache))])
    (with-view #:mut ([sc env -> search-cache]) (swap! sc-box sc))
    (var [handled : bool #f])
    (let-view ([(scs scn) (optional-box-mut-view sc-box)])
      (when (> scn 0)
        (let-view #:mut ([cache (slice-at scs 0)])
          (set! handled
            (handle
              (sql-search-eval-func! cache fn-name fn-len args argc has-rid rid out-val)
              [(SearchSetError code msg mn) (rt-exec-set-error-slice! env code msg mn)]
              [(SearchCheckPageErr) (rt-exec-check-page-err! env)]
              [(SearchFuncRunFts c iname inl q qlen k1 b req-lim reuse-lim out-slot err ecap)
               (let ([hit (rt-search-find-index-ex! env iname inl #f)])
                 (if (not (field hit found))
                     -3
                     (let ([saved-tx (field env tx-source)]
                           [slot-u (zext u64 (field hit index-slot))]
                           [emp-tm (rt-empty-sql-table)])
                       (set-field! env tx-source (field hit tx-src))
                       (var [rc : i32 -1])
                       (with-view ([copt hit -> cat] [sopt hit -> sdb] [topt hit -> tm])
                         (match copt
                           [(CatNone) (void)]
                           [(CatSome csh)
                            (let-view ([cat (shared-deref csh)])
                              (with-view ([ixs cat -> indexes])
                                (with-view ([es ixs -> entries])
                                  (let-view ([(ixv ixn) (vec-slice es)])
                                    (when (< slot-u ixn)
                                      (let-view ([im-sh (slice-at ixv slot-u)])
                                        (let-view ([im (shared-deref im-sh)])
                                          (match sopt
                                            [(SdbNone) (void)]
                                            [(SdbSome ssh)
                                             (let-view ([sdb (shared-deref ssh)])
                                               (let ([tag (field sdb id)])
                                                 (match topt
                                                   [(TmSome tsh)
                                                    (let-view ([tm (shared-deref tsh)])
                                                      (let ([tid (zext u32 (field tm table-id))])
                                                        (with-view ([t tm -> owner])
                                                          (set! rc
                                                            (if (rt-env-has-tx? env)
                                                                (rt-env-with-tx! env
                                                                  (lambda ([tx : (Mut TxState)])
                                                                    (sql-fts-run-and-cache-tx! c tag tx im t #t tid
                                                                      q qlen k1 b req-lim reuse-lim out-slot err ecap))
                                                                  -1)
                                                                (with-view ([eng sdb -> engine])
                                                                  (sql-fts-run-and-cache-eng! c tag eng im t #t tid
                                                                    q qlen k1 b req-lim reuse-lim out-slot err ecap)))))))]
                                                   [(TmNone)
                                                    (set! rc
                                                      (if (rt-env-has-tx? env)
                                                          (rt-env-with-tx! env
                                                            (lambda ([tx : (Mut TxState)])
                                                              (sql-fts-run-and-cache-tx! c tag tx im emp-tm #f 0
                                                                q qlen k1 b req-lim reuse-lim out-slot err ecap))
                                                            -1)
                                                          (with-view ([eng sdb -> engine])
                                                            (sql-fts-run-and-cache-eng! c tag eng im emp-tm #f 0
                                                              q qlen k1 b req-lim reuse-lim out-slot err ecap))))])))]))))))))]))
                       (set-field! env tx-source saved-tx)
                       rc)))]
              [(SearchFuncRunVec c iname inl q-valid q qlen have-k k req-np vrid out-slot
                                 out-exact-hit out-exact-dist err ecap)
               (let ([hit (rt-search-find-index-ex! env iname inl #t)])
                 (if (not (field hit found))
                     -3
                     (let ([saved-tx (field env tx-source)]
                           [slot-u (zext u64 (field hit index-slot))]
                           [emp-tm (rt-empty-sql-table)])
                       (set-field! env tx-source (field hit tx-src))
                       (var [rc : i32 0])
                       (with-view ([copt hit -> cat] [sopt hit -> sdb] [topt hit -> tm])
                         (match copt
                           [(CatNone) (void)]
                           [(CatSome csh)
                            (let-view ([cat (shared-deref csh)])
                              (with-view ([ixs cat -> indexes])
                                (with-view ([es ixs -> entries])
                                  (let-view ([(ixv ixn) (vec-slice es)])
                                    (when (< slot-u ixn)
                                      (let-view ([im-sh (slice-at ixv slot-u)])
                                        (let-view ([im (shared-deref im-sh)])
                                          (match sopt
                                            [(SdbNone) (void)]
                                            [(SdbSome ssh)
                                             (let-view ([sdb (shared-deref ssh)])
                                               (let ([tag (field sdb id)])
                                                 (if (and (not have-k) q-valid)
                                                     ;; 2-arg `vec_distance(idx, q)`: check any cached k first, else exact row dist
                                                     (begin
                                                       (var [d0 : f64 0.0])
                                                       (if (sql-vec-find-any-k-lookup c tag (field im engine-idx-id)
                                                                                      q qlen vrid d0)
                                                           (begin
                                                             (mut-set! out-exact-hit #t)
                                                             (mut-set! out-exact-dist d0)
                                                             (set! rc 0))
                                                           (match topt
                                                             [(TmSome tsh)
                                                              (let-view ([tm (shared-deref tsh)])
                                                                (let ([tid (zext u32 (field tm table-id))])
                                                                  (with-view ([t tm -> owner])
                                                                    (var [ed : f64 0.0])
                                                                    (let ([erc (if (rt-env-has-tx? env)
                                                                                   (rt-env-with-tx! env
                                                                                     (lambda ([tx : (Mut TxState)])
                                                                                       (sql-vec-exact-row-dist-tx! tx t im tid vrid q qlen ed err ecap))
                                                                                     -1)
                                                                                   (with-view ([eng sdb -> engine])
                                                                                     (sql-vec-exact-row-dist-eng! eng t im tid vrid q qlen ed err ecap)))])
                                                                      (if (= erc 1)
                                                                          (begin (mut-set! out-exact-hit #t) (mut-set! out-exact-dist ed) (set! rc 0))
                                                                          (if (< erc 0) (set! rc -1) (set! rc 0)))))))]
                                                             [(TmNone) (set! rc 0)])))
                                                     (when q-valid
                                                       (match topt
                                                         [(TmSome tsh)
                                                          (let-view ([tm (shared-deref tsh)])
                                                            (let ([tid (zext u32 (field tm table-id))])
                                                              (with-view ([t tm -> owner])
                                                                (set! rc
                                                                  (if (rt-env-has-tx? env)
                                                                      (rt-env-with-tx! env
                                                                        (lambda ([tx : (Mut TxState)])
                                                                          (sql-vec-run-and-cache-tx! c tag tx im t #t tid
                                                                            q qlen k req-np out-slot err ecap))
                                                                        -1)
                                                                      (with-view ([eng sdb -> engine])
                                                                        (sql-vec-run-and-cache-eng! c tag eng im t #t tid
                                                                          q qlen k req-np out-slot err ecap)))))))]
                                                         [(TmNone)
                                                          (set! rc
                                                            (if (rt-env-has-tx? env)
                                                                (rt-env-with-tx! env
                                                                  (lambda ([tx : (Mut TxState)])
                                                                    (sql-vec-run-and-cache-tx! c tag tx im emp-tm #f 0
                                                                      q qlen k req-np out-slot err ecap))
                                                                  -1)
                                                                (with-view ([eng sdb -> engine])
                                                                  (sql-vec-run-and-cache-eng! c tag eng im emp-tm #f 0
                                                                    q qlen k req-np out-slot err ecap))))])))))]))))))))]))
                       (set-field! env tx-source saved-tx)
                       rc)))])))))
    (with-view #:mut ([sc env -> search-cache]) (swap! sc-box sc))
    handled))

;; ============================================================================
;; 6. Full AST Expression & WHERE Truthiness Evaluators
;; ============================================================================

(define-fn (rt-find-agg-res! [ar : (Ref RtAggBinding)] [eid : u64]
                             [out : (Mut SqlResultCell)]) -> bool
  (with-view ([ids ar -> expr-ids] [vals ar -> values])
    (with-view ([cells vals -> values])
      (let-view ([(is in) (vec-slice ids)] [(cs cn) (boxed-slice-view cells)])
        (let ([lim (min in cn)])
          (for-index ([i lim])
            (when (= (slice-ref is i) eid)
              (let-view ([c (slice-at cs i)])
                (mut-set! out (sql-cell-clone c)))
              (return #t)))
          #f)))))

(define-fn (rt-eval-agg-or-win! [env : (Ref RtExecEnv)] [e : (Ref SqlExpr)]
                                [out : (Mut SqlResultCell)]) -> bool
  (let ([eid (rt-ref-id e)])
    (with-view ([ag env -> agg-results])
      (let-view ([(xs xn) (optional-box-view ag)])
        (when (> xn 0)
          (let-view ([ar (slice-at xs 0)])
            (when (rt-find-agg-res! ar eid out) (return #t))))))
    (when (= (field e kind) EXPR_WINDOW)
      (with-view ([wn env -> win-results])
        (let-view ([(xs xn) (optional-box-view wn)])
          (when (> xn 0)
            (let-view ([wr (slice-at xs 0)])
              (when (rt-find-agg-res! wr eid out) (return #t)))))))
    #f))

(define-fn (rt-eval-call-special!
             [env : (Mut RtExecEnv)] [e : (Ref SqlExpr)]
             [args : (Ref (Slice SqlResultCell argc))] [argc : u64]
             [depth : i32]
             [has0 : bool] [has-r0 : bool] [nc0 : u64] [rid0 : i64] [hr0 : bool]
             [has1 : bool] [has-r1 : bool] [nc1 : u64] [rid1 : i64] [hr1 : bool]
             [out : (Mut SqlResultCell)]) -> i32
  (let ([saved-depth (field env eval-depth)]
        [dbh (field env db-handle)])
    (set-field! env eval-depth depth)
    ;; 1. Custom scalar UDF
    (when (!= dbh 0)
      (let ([has-udfs (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
                        (and (> xn 0)
                             (let-view ([db (slice-at xs 0)])
                               (with-view ([u db -> udfs])
                                 (with-view ([es u -> entries]) (> (vec-len es) 0))))))])
        (when has-udfs
          (var [udf : RtUdfTarget (rt-udf-target-empty)])
          (let ([entered (with-view ([fnm e -> col])
                           (if (cstring-null? fnm)
                               #f
                               (let-view ([(ns nn) (cstring-view fnm)])
                                 (rt-udf-enter! dbh ns nn (trunc i32 argc) #f udf))))])
            (when entered
              (var [ures : SqlResultCell (sql-null-cell)])
              (with-view #:mut ([eerr env -> err] [eemsg env -> errmsg])
                (rt-call-user-scalar! dbh udf args argc ures eerr eemsg))
              (set-field! env eval-depth saved-depth)
              (if (= (field env err) RT_SQLITE_OK)
                  (begin (mut-set! out ures) (return 1))
                  (begin (mut-set! out (sql-null-cell)) (return -1))))))))
    ;; 2. FTS/Vector scalar funcs & 0-arg connection info funcs
    (when (and (= (field (field e facts) scalar-id) 0)
               (= (field (field e facts) extension-id) 0))
      (with-view ([fnm e -> col])
        (when (not (cstring-null? fnm))
          (let-view ([(ns nn) (cstring-view fnm)])
            (var [fv-res : SqlResultCell (sql-null-cell)])
            (when (rt-try-eval-search-func! env ns nn args argc
                                            has0 has-r0 nc0 rid0 hr0
                                            has1 has-r1 nc1 rid1 hr1 fv-res)
              (set-field! env eval-depth saved-depth)
              (if (= (field env err) RT_SQLITE_OK)
                  (begin (mut-set! out fv-res) (return 1))
                  (begin (mut-set! out (sql-null-cell)) (return -1))))
            (when (= argc 0)
              (var [hit : bool #t])
              (var [cres : SqlResultCell (sql-null-cell)])
              (slice-match-ci ns nn
                ["changes"           (set! cres (rt-int-cell (sext i64 (rt-db-changes dbh))))]
                ["total_changes"     (set! cres (rt-int-cell (sext i64 (rt-db-total-changes dbh))))]
                ["last_insert_rowid" (set! cres (rt-int-cell (rt-db-last-insert-rowid dbh)))]
                ["sqlite_version"
                 (let-view ([(vs vn) (rt-cstr-view (sql-lib-version))])
                   (set! cres (sql-result-copy SQLITE_TEXT 0 vs vn)))]
                [else (set! hit #f)])
              (when hit
                (set-field! env eval-depth saved-depth)
                (mut-set! out cres)
                (return 1)))))))
    (set-field! env eval-depth saved-depth)
    0))

;; Zero-`Suspend` variant of `rt-eval-call-special!` (handles custom scalar UDFs,
;; pure FTS/hybrid/Vector scalar funcs, and 0-arg connection info funcs; index-backed
;; FTS/Vector search lookups are routed to `rt-eval-call-special!` via `rt-expr-needs-full-eval?`).
(define-fn (rt-eval-call-special-nosubq!
             [env : (Mut RtExecEnv)] [e : (Ref SqlExpr)]
             [args : (Ref (Slice SqlResultCell argc))] [argc : u64]
             [depth : i32]
             [out : (Mut SqlResultCell)]) -> i32
  (let ([saved-depth (field env eval-depth)]
        [dbh (field env db-handle)])
    (set-field! env eval-depth depth)
    (when (!= dbh 0)
      (let ([has-udfs (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
                        (and (> xn 0)
                             (let-view ([db (slice-at xs 0)])
                               (with-view ([u db -> udfs])
                                 (with-view ([es u -> entries]) (> (vec-len es) 0))))))])
        (when has-udfs
          (var [udf : RtUdfTarget (rt-udf-target-empty)])
          (let ([entered (with-view ([fnm e -> col])
                           (if (cstring-null? fnm)
                               #f
                               (let-view ([(ns nn) (cstring-view fnm)])
                                 (rt-udf-enter! dbh ns nn (trunc i32 argc) #f udf))))])
            (when entered
              (var [ures : SqlResultCell (sql-null-cell)])
              (with-view #:mut ([eerr env -> err] [eemsg env -> errmsg])
                (rt-call-user-scalar! dbh udf args argc ures eerr eemsg))
              (set-field! env eval-depth saved-depth)
              (if (= (field env err) RT_SQLITE_OK)
                  (begin (mut-set! out ures) (return 1))
                  (begin (mut-set! out (sql-null-cell)) (return -1))))))))
    (when (and (= (field (field e facts) scalar-id) 0)
               (= (field (field e facts) extension-id) 0))
      (with-view ([fnm e -> col])
        (when (not (cstring-null? fnm))
          (let-view ([(ns nn) (cstring-view fnm)])
            (var [fv-res : SqlResultCell (sql-null-cell)])
            (when (handle
                    (sql-search-eval-pure-func! ns nn args argc fv-res)
                    [(SearchSetError code msg mn) (rt-exec-set-error-slice! env code msg mn)])
              (set-field! env eval-depth saved-depth)
              (if (= (field env err) RT_SQLITE_OK)
                  (begin (mut-set! out fv-res) (return 1))
                  (begin (mut-set! out (sql-null-cell)) (return -1))))
            (when (= argc 0)
              (var [hit : bool #t])
              (var [cres : SqlResultCell (sql-null-cell)])
              (slice-match-ci ns nn
                ["changes"           (set! cres (rt-int-cell (sext i64 (rt-db-changes dbh))))]
                ["total_changes"     (set! cres (rt-int-cell (sext i64 (rt-db-total-changes dbh))))]
                ["last_insert_rowid" (set! cres (rt-int-cell (rt-db-last-insert-rowid dbh)))]
                ["sqlite_version"
                 (let-view ([(vs vn) (rt-cstr-view (sql-lib-version))])
                   (set! cres (sql-result-copy SQLITE_TEXT 0 vs vn)))]
                [else (set! hit #f)])
              (when hit
                (set-field! env eval-depth saved-depth)
                (mut-set! out cres)
                (return 1)))))))
    (set-field! env eval-depth saved-depth)
    0))

;; Evaluate the values that a subquery receives from the query around it
;; and make them a scope of their own. False after an error.
(define-fn (rt-env-push-args!
             [env : (Mut RtExecEnv)] [e : (Ref SqlExpr)]
             [has0 : bool] [cols0 : (Ref (Slice SqlResultColumn nc0))] [nc0 : u64]
             [has-r0 : bool] [row0 : (Ref (Slice SqlResultCell nr0))] [nr0 : u64]
             [rid0 : i64] [hr0 : bool] [sid0 : u64]
             [has1 : bool] [cols1 : (Ref (Slice SqlResultColumn nc1))] [nc1 : u64]
             [has-r1 : bool] [row1 : (Ref (Slice SqlResultCell nr1))] [nr1 : u64]
             [rid1 : i64] [hr1 : bool]) -> bool
  #:effects (RtExecSubq)
  (let ([row (vec-new #:types (SqlResultCell))] [cols (vec-new #:types (SqlResultColumn))])
    (use-view [(xs count) (boxed-slice-view (field e args))])
    (for-index ([i count])
      (let-view ([slot (slice-at xs i)] [(as an) (optional-box-view slot)])
        (when (> an 0)
          (let-view ([arg (slice-at as 0)])
            (var [value : SqlResultCell (sql-null-cell)])
            (rt-eval-expr-2! env arg
              has0 cols0 nc0 has-r0 row0 nr0 rid0 hr0 sid0
              has1 cols1 nc1 has-r1 row1 nr1 rid1 hr1 value)
            (when (!= (field env err) RT_SQLITE_OK) (return #f))
            (var [strength : i32 0])
            (let ([name (bytes-empty)]
                  [aff (rt-expr-affinity env arg has0 cols0 nc0 hr0 sid0 has1 cols1 nc1 hr1)]
                  [coll (rt-expr-collation-strength env arg has0 cols0 nc0 hr0 sid0 has1 cols1 nc1 hr1 strength)])
              (bytes-append-u64-text! name i)
              (let-view ([(s n) (bytes-slice name)])
                (vec-push! cols (SqlResultColumn (cstring-clone (field e col)) (cstring-copy s n) aff coll #f #f)))
              (vec-push! row value))))))
    (let-view ([(cs cn) (vec-slice cols)] [(rs rn) (vec-slice row)])
      (rt-env-push-outer-scope! env cs cn #t rs rn 0 #f 0))
    #t))

(define-fn (rt-eval-subq-dispatch!
             [env : (Mut RtExecEnv)] [e : (Ref SqlExpr)] [depth : i32]
             [has0 : bool] [cols0 : (Ref (Slice SqlResultColumn nc0))] [nc0 : u64]
             [has-r0 : bool] [row0 : (Ref (Slice SqlResultCell nr0))] [nr0 : u64]
             [rid0 : i64] [hr0 : bool] [sid0 : u64]
             [has1 : bool] [cols1 : (Ref (Slice SqlResultColumn nc1))] [nc1 : u64]
             [has-r1 : bool] [row1 : (Ref (Slice SqlResultCell nr1))] [nr1 : u64]
             [rid1 : i64] [hr1 : bool]
             [out : (Mut SqlResultCell)]) -> bool
  #:effects (RtExecSubq)
  (let ([saved-depth (field env eval-depth)]
        [passed (with-view ([xs e -> args]) (> (boxed-slice-len xs) 0))])
    (set-field! env eval-depth depth)
    (when passed
      (unless (rt-env-push-args! env e
                has0 cols0 nc0 has-r0 row0 nr0 rid0 hr0 sid0
                has1 cols1 nc1 has-r1 row1 nr1 rid1 hr1)
        (set-field! env eval-depth saved-depth)
        (return #f)))
    (let ([ok
           (handle
             (sql-eval-subq! e out)
             [(SelSetError code msg mn) (rt-exec-set-error-slice! env code msg mn)]
             [(SqlCollate a ao an b bo bn cl) (rt-custom-collate-bytes a ao an b bo bn cl)]
             [(EvSubqEvalLhs se out-lhs out-aff out-coll out-cstr)
              (let-view ([(as an) (optional-box-view (field se a))])
                (if (= an 0)
                    RT_SQLITE_ERROR
                    (let-view ([ea (slice-at as 0)])
                      (rt-eval-expr-2! env ea
                        has0 cols0 nc0 has-r0 row0 nr0 rid0 hr0 sid0
                        has1 cols1 nc1 has-r1 row1 nr1 rid1 hr1 out-lhs)
                      (if (!= (field env err) RT_SQLITE_OK)
                          (field env err)
                          (begin
                            (mut-set! out-aff (rt-cmp-expr-affinity env ea has0 cols0 nc0 hr0 sid0 has1 cols1 nc1 hr1))
                            (mut-set! out-coll (rt-expr-collation-strength env ea has0 cols0 nc0 hr0 sid0 has1 cols1 nc1 hr1 out-cstr))
                            RT_SQLITE_OK)))))]
             [(EvSubqInCache se aff coll cstr lhs out-ans)
              (let ([key (rt-ref-id se)])
                (var [hit : i32 0])
                (when (with-view ([ec env -> exec-cache])
                        (let-view ([(xs xn) (optional-box-view ec)])
                          (and (> xn 0) (let-view ([c (slice-at xs 0)]) (sql-hoist-in-has? c key)))))
                  (with-view #:mut ([ec env -> exec-cache])
                    (let-view ([(xs xn) (optional-box-mut-view ec)])
                      (when (> xn 0)
                        (let-view #:mut ([c (slice-at xs 0)])
                          (when (handle (sql-hoist-in-test! c key aff coll cstr (field se negated) lhs out-ans)
                                  [(SqlCollate a ao an b bo bn cl) (rt-custom-collate-bytes a ao an b bo bn cl)])
                            (set! hit 1)))))))
                (if (!= hit 0)
                    1
                    (if (and (field env allow-hoist)
                             (let-view ([(sqs sn) (optional-box-view (field se subq))])
                               (and (> sn 0) (let-view ([sq (slice-at sqs 0)]) (not (rt-select-is-correlated? env sq))))))
                        (begin
                          (var [sub-rs : RtResultSet (rt-result-set-empty)])
                          (let ([rc (let-view ([(sqs sn) (optional-box-view (field se subq))])
                                      (if (= sn 0)
                                          RT_SQLITE_ERROR
                                          (let-view ([sq (slice-at sqs 0)])
                                            (perform RtExecSubq env sq 0 sub-rs))))])
                            (if (!= rc RT_SQLITE_OK)
                                (- 0 rc)
                                (let ([scols (with-view ([sc sub-rs -> cols])
                                               (with-view ([sv sc -> values]) (boxed-slice-len sv)))])
                                  (if (!= scols 1)
                                      (begin
                                        (rt-exec-set-error! env RT_SQLITE_ERROR (bytes-lit "sub-select returns more than 1 column"))
                                        (- 0 RT_SQLITE_ERROR))
                                      (let ([aff-b (with-view ([sc sub-rs -> cols])
                                                     (with-view ([sv sc -> values])
                                                       (let-view ([(cs cn) (boxed-slice-view sv)])
                                                         (if (> cn 0)
                                                             (let-view ([c0 (slice-at cs 0)])
                                                               (sql-cmp-column-affinity (field c0 affinity)))
                                                             AFF_NONE))))]
                                            [eff-c (if (>= cstr 1)
                                                       coll
                                                       (with-view ([sc sub-rs -> cols])
                                                         (with-view ([sv sc -> values])
                                                           (let-view ([(cs cn) (boxed-slice-view sv)])
                                                             (if (> cn 0)
                                                                 (let-view ([c0 (slice-at cs 0)])
                                                                   (field c0 collation))
                                                                 COLL_BINARY)))))])
                                        (rt-env-ensure-exec-cache! env)
                                        (with-view #:mut ([ec env -> exec-cache])
                                          (let-view ([(xs xn) (optional-box-mut-view ec)])
                                            (when (> xn 0)
                                              (let-view #:mut ([c (slice-at xs 0)])
                                                (with-view ([sr sub-rs -> rows])
                                                  (handle
                                                    (sql-hoist-in-from-rows! c key aff coll cstr aff-b eff-c sr)
                                                    [(SqlCollate a ao an b bo bn cl) (rt-custom-collate-bytes a ao an b bo bn cl)]))
                                                (ignore (handle (sql-hoist-in-test! c key aff coll cstr (field se negated) lhs out-ans)
                                                          [(SqlCollate a ao an b bo bn cl) (rt-custom-collate-bytes a ao an b bo bn cl)]))))))
                                        1))))))
                        0)))]
             [(EvSubqExecSelect se esl out-cols out-rows)
              ;; Push active scope levels (1 then 0) so correlated inner query sees them
              (when has1 (rt-env-push-outer-scope! env cols1 nc1 has-r1 row1 nr1 rid1 hr1 0))
              (when has0 (rt-env-push-outer-scope! env cols0 nc0 has-r0 row0 nr0 rid0 hr0 sid0))
              (var [sub-rs : RtResultSet (rt-result-set-empty)])
              (let ([rc (let-view ([(sqs sn) (optional-box-view (field se subq))])
                          (if (= sn 0)
                              RT_SQLITE_ERROR
                              (let-view ([sq (slice-at sqs 0)])
                                (perform RtExecSubq env sq esl sub-rs))))])
                (when has0 (rt-env-pop-outer-scope! env))
                (when has1 (rt-env-pop-outer-scope! env))
                (when (= rc RT_SQLITE_OK)
                  (mut-set! out-cols (replace-field! sub-rs cols
                                       (SqlResultColumns (vec-into-boxed-slice (vec-new #:types (SqlResultColumn))))))
                  (mut-set! out-rows (replace-field! sub-rs rows
                                       (SqlResultRows (vec-new #:types (SqlResultRow))))))
                rc)]
             [(EvSubqExistsProbe se out-has)
              (let ([cached (rt-hoist-find-exists env se)])
                (if (>= cached 0)
                    (begin (mut-set! out-has cached) 1)
                    (let ([is-uncorr (and (field env allow-hoist)
                                          (let-view ([(sqs sn) (optional-box-view (field se subq))])
                                            (and (> sn 0) (let-view ([sq (slice-at sqs 0)]) (not (rt-select-is-correlated? env sq))))))])
                      (if is-uncorr
                          (begin
                            (var [sub-rs : RtResultSet (rt-result-set-empty)])
                            (let ([rc (let-view ([(sqs sn) (optional-box-view (field se subq))])
                                        (if (= sn 0)
                                            RT_SQLITE_ERROR
                                            (let-view ([sq (slice-at sqs 0)])
                                              (perform RtExecSubq env sq 1 sub-rs))))])
                              (if (!= rc RT_SQLITE_OK)
                                  (- 0 rc)
                                  (let ([has (with-view ([sr sub-rs -> rows]) (> (with-view ([rv sr -> rows]) (vec-len rv)) 0))])
                                    (rt-env-ensure-exec-cache! env)
                                    (with-view #:mut ([ec env -> exec-cache])
                                      (let-view ([(xs xn) (optional-box-mut-view ec)])
                                        (when (> xn 0)
                                          (let-view #:mut ([c (slice-at xs 0)])
                                            (sql-hoist-exists-put! c (rt-ref-id se) has)))))
                                    (mut-set! out-has (if has 1 0))
                                    1))))
                          (begin
                            (when has1 (rt-env-push-outer-scope! env cols1 nc1 has-r1 row1 nr1 rid1 hr1 0))
                            (let ([frc (rt-exec-exists-fast! env se
                                         has0 cols0 nc0 has-r0 row0 nr0 rid0 hr0 sid0 out-has)])
                              (when has1 (rt-env-pop-outer-scope! env))
                              (if (!= (field env err) RT_SQLITE_OK)
                                  (- 0 (field env err))
                                  ;; -1 means that only the general path can run it.
                                  (if (> frc 0) 1 0))))))))]
             [(EvSubqScalarHoist se out-val)
              (if (rt-hoist-borrow-scalar! env se out-val)
                  1
                  (if (and (field env allow-hoist)
                           (let-view ([(sqs sn) (optional-box-view (field se subq))])
                             (and (> sn 0) (let-view ([sq (slice-at sqs 0)]) (not (rt-select-is-correlated? env sq))))))
                      (begin
                        (var [sub-rs : RtResultSet (rt-result-set-empty)])
                        (let ([rc (let-view ([(sqs sn) (optional-box-view (field se subq))])
                                    (if (= sn 0)
                                        RT_SQLITE_ERROR
                                        (let-view ([sq (slice-at sqs 0)])
                                          (perform RtExecSubq env sq 1 sub-rs))))])
                          (if (!= rc RT_SQLITE_OK)
                              (- 0 rc)
                              (let ([scols (with-view ([sc sub-rs -> cols])
                                             (with-view ([sv sc -> values]) (boxed-slice-len sv)))])
                                (if (> scols 1)
                                    (begin
                                      (rt-exec-set-error! env RT_SQLITE_ERROR (bytes-lit "sub-select returns more than 1 column"))
                                      (- 0 RT_SQLITE_ERROR))
                                    (begin
                                      (when (= scols 1)
                                        (let ([aff (with-view ([sc sub-rs -> cols])
                                                     (with-view ([sv sc -> values])
                                                       (let-view ([(cs cn) (boxed-slice-view sv)])
                                                         (if (> cn 0) (let-view ([c0 (slice-at cs 0)]) (field c0 affinity)) AFF_NONE))))])
                                          (rt-expr-set-subq-aff! se aff)))
                                      (var [sv : SqlResultCell (sql-null-cell)])
                                      (with-view ([sr sub-rs -> rows])
                                        (with-view ([rv sr -> rows])
                                          (let-view ([(rs rn) (vec-slice rv)])
                                            (when (> rn 0)
                                              (let-view ([r0 (slice-at rs 0)])
                                                (with-view ([cs r0 -> values])
                                                  (let-view ([(cv cn) (boxed-slice-view cs)])
                                                    (when (> cn 0)
                                                      (let-view ([c0 (slice-at cv 0)])
                                                        (set! sv (sql-cell-clone c0)))))))))))
                                      (rt-env-ensure-exec-cache! env)
                                      (with-view #:mut ([ec env -> exec-cache])
                                        (let-view ([(xs xn) (optional-box-mut-view ec)])
                                          (when (> xn 0)
                                            (let-view #:mut ([c (slice-at xs 0)])
                                              (sql-hoist-scalar-put! c (rt-ref-id se) (sql-cell-clone sv))))))
                                      (mut-set! out-val sv)
                                      1))))))
                      0))]
             [(EvSubqSetAff se aff) (rt-expr-set-subq-aff! se aff)]
             [(EvSubqScalarEarlyStop se)
              ;; SQLite scalar subquery only needs 1 row unless no LIMIT/ORDER BY guarantees; safe to early-stop at 1!
              (let-view ([(sqs sn) (optional-box-view (field se subq))])
                (and (> sn 0)
                     (let-view ([sq (slice-at sqs 0)])
                       (and (= (with-view ([ob sq -> order-by]) (boxed-slice-len ob)) 0)
                            (box-empty? (field sq offset-expr))
                            (= (with-view ([cs sq -> cores]) (boxed-slice-len cs)) 1)))))])])
      (when passed (rt-env-pop-outer-scope! env))
      (set-field! env eval-depth saved-depth)
      ok)))

(define-struct RtEvalScopeMeta
  [has0 : bool]
  [has-r0 : bool]
  [rid0 : i64]
  [hr0 : bool]
  [sid0 : u64]
  [has1 : bool]
  [has-r1 : bool]
  [rid1 : i64]
  [hr1 : bool])

(define-fn (rt-eval-expr-2!
             [env : (Mut RtExecEnv)] [e : (Ref SqlExpr)]
             [has0 : bool] [cols0 : (Ref (Slice SqlResultColumn nc0))] [nc0 : u64]
             [has-r0 : bool] [row0 : (Ref (Slice SqlResultCell nr0))] [nr0 : u64]
             [rid0 : i64] [hr0 : bool] [sid0 : u64]
             [has1 : bool] [cols1 : (Ref (Slice SqlResultColumn nc1))] [nc1 : u64]
             [has-r1 : bool] [row1 : (Ref (Slice SqlResultCell nr1))] [nr1 : u64]
             [rid1 : i64] [hr1 : bool]
             [out : (Mut SqlResultCell)]) -> Unit
  #:effects (RtExecSubq)
  (when (!= (field env err) RT_SQLITE_OK)
    (mut-set! out (sql-null-cell))
    (return))
  (let ([has-agg (with-view ([ag env -> agg-results]) (not (box-empty? ag)))]
        [has-win (with-view ([wn env -> win-results]) (not (box-empty? wn)))]
        [ckey : u64 (if has0 (rt-result-cols-ptr-key cols0 nc0) 0)])
    ;; Fast leaves without entering evaluator frame
    (when (not has-agg)
      (let ([k (field e kind)])
        (when (= k EXPR_LIT)
          (with-view ([lit e -> lit]) (mut-set! out (sql-cell-clone lit)))
          (return))
        (when (and (= k EXPR_COL) has0 (!= sid0 0)
                   (= (field e bind-scope-id) sid0)
                   (= (field e bind-cols-key) ckey))
          (rt-scope-read-at! env has0 has-r0 row0 nr0 rid0 hr0 has1 has-r1 row1 nr1 rid1 hr1
                             (sext i32 (field e bind-depth)) (sext i32 (field e bind-col-idx)) out)
          (return))))
    (let* ([dbh (field env db-handle)]
           [udf-mask (field env udf-mask)]
           [has-enums (with-view ([c env -> cat]) (rt-opt-cat-has-enums? c))]
           [ctx (SqlEvalCtx sid0 ckey rid0 rid1 RT_MVCC_MAX_LENGTH udf-mask
                            (and has0 hr0) (and has1 hr1) has-enums (or has-agg has-win) #t)]
           [depth (field env eval-depth)]
           [eff-nr0 (if has-r0 nr0 0)]
           [eff-nr1 (if has-r1 nr1 0)])
      ;; 1. Zero-effect, zero-refcount-clone pure fast path
      (let ([pure-hit
             (with-view ([psh env -> params])
               (let-view ([pv (shared-deref psh)])
                 (let-view ([(ps pn) (vec-slice pv)]
                            [r0 (sub-slice row0 0 eff-nr0)]
                            [r1 (sub-slice row1 0 eff-nr1)])
                   (sql-eval-pure-expr! e r0 eff-nr0 r1 eff-nr1 ps pn ctx depth out))))])
        (when pure-hit (return)))
      ;; 2. Full effectful evaluator (zero borrow of `env` via `pars-sh`/`cat-opt`/`dbh`!)
      (let ([pars-sh (shared-clone (field env params))]
            [cat-opt (rt-env-enum-cat env has-enums)]
            [emp-en (sql-enums-new)]
            [emp-cl (sql-collations)])
        (let-view ([pv (shared-deref pars-sh)])
          (let-view ([(ps pn) (vec-slice pv)]
                     [r0 (sub-slice row0 0 eff-nr0)]
                     [r1 (sub-slice row1 0 eff-nr1)]
                     [colls (rt-opt-colls-view dbh emp-cl)]
                     [enums (rt-opt-enums-view cat-opt emp-en)])
            (let ([sm (RtEvalScopeMeta has0 has-r0 rid0 hr0 sid0 has1 has-r1 rid1 hr1)])
              (let ([ok
                     (handle
                       (sql-eval-expr! e r0 eff-nr0 r1 eff-nr1 ps pn colls enums ctx depth out)
                       [(ScopeColBind ce oaff ocoll)
                        (var [dummy-v : SqlResultCell (sql-null-cell)])
                        (> (rt-scope-resolve-col-fast! env ce
                             (field sm has0) cols0 nc0 (field sm has-r0) row0 nr0 (field sm rid0) (field sm hr0) (field sm sid0)
                             (field sm has1) cols1 nc1 (field sm has-r1) row1 nr1 (field sm rid1) (field sm hr1)
                             #f dummy-v oaff ocoll) 0)]
                       [(SqlCollateSlices sa na sb nb cl) (rt-custom-collate sa na sb nb cl)]
                       [(ExtClockMillis) (rt-clock-millis)]
                       [(ExtLocalOffset ts) (rt-local-offset-sec ts)]
                       [(EvalResolveCol ce out-c)
                        (var [dummy-aff : u8 0])
                        (var [dummy-coll : u8 0])
                        (rt-scope-resolve-col-fast! env ce
                          (field sm has0) cols0 nc0 (field sm has-r0) row0 nr0 (field sm rid0) (field sm hr0) (field sm sid0)
                          (field sm has1) cols1 nc1 (field sm has-r1) row1 nr1 (field sm rid1) (field sm hr1)
                          #t out-c dummy-aff dummy-coll)]
                       [(EvalAggOrWin ce out-c) (rt-eval-agg-or-win! env ce out-c)]
                       [(EvalSubq ce d out-c)
                        (rt-eval-subq-dispatch! env ce d
                          (field sm has0) cols0 nc0 (field sm has-r0) row0 nr0 (field sm rid0) (field sm hr0) (field sm sid0)
                          (field sm has1) cols1 nc1 (field sm has-r1) row1 nr1 (field sm rid1) (field sm hr1) out-c)]
                       [(EvalCallSpecial ce args ac d out-c)
                        (rt-eval-call-special! env ce args ac d
                          (field sm has0) (field sm has-r0) nc0 (field sm rid0) (field sm hr0)
                          (field sm has1) (field sm has-r1) nc1 (field sm rid1) (field sm hr1) out-c)]
                       [(EvalCallSpecial2 ce a0 a1 d out-c)
                        (var [av : (Vec SqlResultCell) (vec-with-cap #:types (SqlResultCell) 2)])
                        (vec-push! av (sql-cell-clone a0))
                        (vec-push! av (sql-cell-clone a1))
                        (let-view ([(as an) (vec-slice av)])
                          (rt-eval-call-special! env ce as an d
                            (field sm has0) (field sm has-r0) nc0 (field sm rid0) (field sm hr0)
                            (field sm has1) (field sm has-r1) nc1 (field sm rid1) (field sm hr1) out-c))]
                       [(EvalSetError code msg mn rb)
                        (when rb (set-field! env raise-rollback #t))
                        (rt-exec-set-error-slice! env code msg mn)])])
                (when (not ok) (mut-set! out (sql-null-cell)))))))))))

(define-fn (rt-eval-expr!
             [env : (Mut RtExecEnv)] [e : (Ref SqlExpr)]
             [has0 : bool] [cols0 : (Ref (Slice SqlResultColumn nc0))] [nc0 : u64]
             [has-r0 : bool] [row0 : (Ref (Slice SqlResultCell nr0))] [nr0 : u64]
             [rid0 : i64] [hr0 : bool] [sid0 : u64]
             [out : (Mut SqlResultCell)]) -> Unit
  #:effects (RtExecSubq)
  (let ([emp-c (vec-new #:types (SqlResultColumn))]
        [emp-r (vec-new #:types (SqlResultCell))])
    (let-view ([(ec ecn) (vec-slice emp-c)] [(er ern) (vec-slice emp-r)])
      (rt-eval-expr-2! env e
        has0 cols0 nc0 has-r0 row0 nr0 rid0 hr0 sid0
        #f ec ecn #f er ern 0 #f out))))

(define-fn (rt-eval-expr-outer! [env : (Mut RtExecEnv)] [e : (Ref SqlExpr)]
                                [out : (Mut SqlResultCell)]) -> Unit
  #:effects (RtExecSubq)
  (let ([emp-c (vec-new #:types (SqlResultColumn))]
        [emp-r (vec-new #:types (SqlResultCell))])
    (let-view ([(ec ecn) (vec-slice emp-c)] [(er ern) (vec-slice emp-r)])
      (rt-eval-expr-2! env e
        #f ec ecn #f er ern 0 #f 0
        #f ec ecn #f er ern 0 #f out))))

(define-fn (rt-eval-where-truthy-2!
             [env : (Mut RtExecEnv)] [e : (Ref SqlExpr)]
             [has0 : bool] [cols0 : (Ref (Slice SqlResultColumn nc0))] [nc0 : u64]
             [has-r0 : bool] [row0 : (Ref (Slice SqlResultCell nr0))] [nr0 : u64]
             [rid0 : i64] [hr0 : bool] [sid0 : u64]
             [has1 : bool] [cols1 : (Ref (Slice SqlResultColumn nc1))] [nc1 : u64]
             [has-r1 : bool] [row1 : (Ref (Slice SqlResultCell nr1))] [nr1 : u64]
             [rid1 : i64] [hr1 : bool]) -> i32
  #:effects (RtExecSubq)
  (when (!= (field env err) RT_SQLITE_OK) (return 0))
  (let* ([has-agg (with-view ([ag env -> agg-results]) (not (box-empty? ag)))]
         [has-win (with-view ([wn env -> win-results]) (not (box-empty? wn)))]
         [ckey : u64 (if has0 (rt-result-cols-ptr-key cols0 nc0) 0)]
         [dbh (field env db-handle)]
         [udf-mask (field env udf-mask)]
         [has-enums (with-view ([c env -> cat]) (rt-opt-cat-has-enums? c))]
         [ctx (SqlEvalCtx sid0 ckey rid0 rid1 RT_MVCC_MAX_LENGTH udf-mask
                          (and has0 hr0) (and has1 hr1) has-enums (or has-agg has-win) #t)]
         [depth (field env eval-depth)]
         [eff-nr0 (if has-r0 nr0 0)]
         [eff-nr1 (if has-r1 nr1 0)])
    ;; 1. Zero-effect, zero-refcount-clone pure fast path
    (let ([pr
           (with-view ([psh env -> params])
             (let-view ([pv (shared-deref psh)])
               (let-view ([(ps pn) (vec-slice pv)]
                          [r0 (sub-slice row0 0 eff-nr0)]
                          [r1 (sub-slice row1 0 eff-nr1)])
                 (sql-eval-pure-where! e r0 eff-nr0 r1 eff-nr1 ps pn ctx depth))))])
      (when (>= pr 0) (return pr)))
    ;; 2. Full effectful evaluator
    (let ([pars-sh (shared-clone (field env params))]
          [cat-opt (rt-env-enum-cat env has-enums)]
          [emp-en (sql-enums-new)]
          [emp-cl (sql-collations)])
      (let-view ([pv (shared-deref pars-sh)])
        (let-view ([(ps pn) (vec-slice pv)]
                   [r0 (sub-slice row0 0 eff-nr0)]
                   [r1 (sub-slice row1 0 eff-nr1)]
                   [colls (rt-opt-colls-view dbh emp-cl)]
                   [enums (rt-opt-enums-view cat-opt emp-en)])
          (let ([sm (RtEvalScopeMeta has0 has-r0 rid0 hr0 sid0 has1 has-r1 rid1 hr1)])
            (let ([r (handle
                       (sql-eval-where-truthy! e r0 eff-nr0 r1 eff-nr1 ps pn colls enums ctx depth)
                       [(ScopeColBind ce oaff ocoll)
                        (var [dummy-v : SqlResultCell (sql-null-cell)])
                        (> (rt-scope-resolve-col-fast! env ce
                             (field sm has0) cols0 nc0 (field sm has-r0) row0 nr0 (field sm rid0) (field sm hr0) (field sm sid0)
                             (field sm has1) cols1 nc1 (field sm has-r1) row1 nr1 (field sm rid1) (field sm hr1)
                             #f dummy-v oaff ocoll) 0)]
                       [(SqlCollateSlices sa na sb nb cl) (rt-custom-collate sa na sb nb cl)]
                       [(ExtClockMillis) (rt-clock-millis)]
                       [(ExtLocalOffset ts) (rt-local-offset-sec ts)]
                       [(EvalResolveCol ce out-c)
                        (var [dummy-aff : u8 0])
                        (var [dummy-coll : u8 0])
                        (rt-scope-resolve-col-fast! env ce
                          (field sm has0) cols0 nc0 (field sm has-r0) row0 nr0 (field sm rid0) (field sm hr0) (field sm sid0)
                          (field sm has1) cols1 nc1 (field sm has-r1) row1 nr1 (field sm rid1) (field sm hr1)
                          #t out-c dummy-aff dummy-coll)]
                       [(EvalAggOrWin ce out-c) (rt-eval-agg-or-win! env ce out-c)]
                       [(EvalSubq ce d out-c)
                        (rt-eval-subq-dispatch! env ce d
                          (field sm has0) cols0 nc0 (field sm has-r0) row0 nr0 (field sm rid0) (field sm hr0) (field sm sid0)
                          (field sm has1) cols1 nc1 (field sm has-r1) row1 nr1 (field sm rid1) (field sm hr1) out-c)]
                       [(EvalCallSpecial ce args ac d out-c)
                        (rt-eval-call-special! env ce args ac d
                          (field sm has0) (field sm has-r0) nc0 (field sm rid0) (field sm hr0)
                          (field sm has1) (field sm has-r1) nc1 (field sm rid1) (field sm hr1) out-c)]
                       [(EvalCallSpecial2 ce a0 a1 d out-c)
                        (var [av : (Vec SqlResultCell) (vec-with-cap #:types (SqlResultCell) 2)])
                        (vec-push! av (sql-cell-clone a0))
                        (vec-push! av (sql-cell-clone a1))
                        (let-view ([(as an) (vec-slice av)])
                          (rt-eval-call-special! env ce as an d
                            (field sm has0) (field sm has-r0) nc0 (field sm rid0) (field sm hr0)
                            (field sm has1) (field sm has-r1) nc1 (field sm rid1) (field sm hr1) out-c))]
                       [(EvalSetError code msg mn rb)
                        (when rb (set-field! env raise-rollback #t))
                        (rt-exec-set-error-slice! env code msg mn)])])
              (if (= r 1) 1 0))))))))

(define-fn (rt-eval-where-truthy!
             [env : (Mut RtExecEnv)] [e : (Ref SqlExpr)]
             [has0 : bool] [cols0 : (Ref (Slice SqlResultColumn nc0))] [nc0 : u64]
             [has-r0 : bool] [row0 : (Ref (Slice SqlResultCell nr0))] [nr0 : u64]
             [rid0 : i64] [hr0 : bool] [sid0 : u64]) -> i32
  #:effects (RtExecSubq)
  (let ([emp-c (vec-new #:types (SqlResultColumn))]
        [emp-r (vec-new #:types (SqlResultCell))])
    (let-view ([(ec ecn) (vec-slice emp-c)] [(er ern) (vec-slice emp-r)])
      (rt-eval-where-truthy-2! env e
        has0 cols0 nc0 has-r0 row0 nr0 rid0 hr0 sid0
        #f ec ecn #f er ern 0 #f))))

;; Cold fallback for `rt-eval-expr-nosubq!` when `sql-eval-pure-expr!` cannot
;; evaluate `e` directly (e.g. unresolved columns, custom collations, UDFs).
(define-fn (rt-eval-expr-nosubq-slow!
             [env : (Mut RtExecEnv)] [e : (Ref SqlExpr)]
             [has0 : bool] [cols0 : (Ref (Slice SqlResultColumn nc0))] [nc0 : u64]
             [has-r0 : bool] [row0 : (Ref (Slice SqlResultCell nr0))] [nr0 : u64]
             [rid0 : i64] [hr0 : bool] [sid0 : u64]
             [ctx : SqlEvalCtx] [depth : i32] [has-enums : bool]
             [out : (Mut SqlResultCell)]) -> Unit
  #:inline never
  (let ([dbh (field env db-handle)]
        [eff-nr0 (if has-r0 nr0 0)]
        [emp-c (vec-new #:types (SqlResultColumn))]
        [emp-r (vec-new #:types (SqlResultCell))]
        [pars-sh (shared-clone (field env params))]
        [cat-opt (rt-env-enum-cat env has-enums)]
        [emp-en (sql-enums-new)]
        [emp-cl (sql-collations)])
    (let-view ([pv (shared-deref pars-sh)])
      (let-view ([(ec ecn) (vec-slice emp-c)]
                 [(er ern) (vec-slice emp-r)]
                 [(ps pn) (vec-slice pv)]
                 [r0 (sub-slice row0 0 eff-nr0)]
                 [colls (rt-opt-colls-view dbh emp-cl)]
                 [enums (rt-opt-enums-view cat-opt emp-en)])
        (let ([sm (RtEvalScopeMeta has0 has-r0 rid0 hr0 sid0 #f #f 0 #f)])
          (let ([ok
                 (handle
                   (sql-eval-expr! e r0 eff-nr0 er ern ps pn colls enums ctx depth out)
                   [(ScopeColBind ce oaff ocoll)
                    (var [dummy-v : SqlResultCell (sql-null-cell)])
                    (> (rt-scope-resolve-col-fast! env ce
                         (field sm has0) cols0 nc0 (field sm has-r0) row0 nr0 (field sm rid0) (field sm hr0) (field sm sid0)
                         #f ec ecn #f er ern 0 #f
                         #f dummy-v oaff ocoll) 0)]
                   [(SqlCollateSlices sa na sb nb cl) (rt-custom-collate sa na sb nb cl)]
                   [(ExtClockMillis) (rt-clock-millis)]
                   [(ExtLocalOffset ts) (rt-local-offset-sec ts)]
                   [(EvalResolveCol ce out-c)
                    (var [dummy-aff : u8 0])
                    (var [dummy-coll : u8 0])
                    (rt-scope-resolve-col-fast! env ce
                      (field sm has0) cols0 nc0 (field sm has-r0) row0 nr0 (field sm rid0) (field sm hr0) (field sm sid0)
                      #f ec ecn #f er ern 0 #f
                      #t out-c dummy-aff dummy-coll)]
                   [(EvalAggOrWin ce out-c) (rt-eval-agg-or-win! env ce out-c)]
                   [(EvalSubq _ce _d out-c) (mut-set! out-c (sql-null-cell)) #f]
                   [(EvalCallSpecial ce args ac d out-c)
                    (rt-eval-call-special-nosubq! env ce args ac d out-c)]
                   [(EvalCallSpecial2 ce a0 a1 d out-c)
                    (var [av : (Vec SqlResultCell) (vec-with-cap #:types (SqlResultCell) 2)])
                    (vec-push! av (sql-cell-clone a0))
                    (vec-push! av (sql-cell-clone a1))
                    (let-view ([(as an) (vec-slice av)])
                      (rt-eval-call-special-nosubq! env ce as an d out-c))]
                   [(EvalSetError code msg mn rb)
                    (when rb (set-field! env raise-rollback #t))
                    (rt-exec-set-error-slice! env code msg mn)])])
            (when (not ok) (mut-set! out (sql-null-cell)))))))))

;; Zero-`RtExecSubq`, zero-`Suspend` single-scope evaluators for `with-epoch` non-object scans.
;; Callers verify `(field (field e facts) subquery) == #f` before dispatching here.
(define-fn (rt-eval-expr-nosubq!
             [env : (Mut RtExecEnv)] [e : (Ref SqlExpr)]
             [has0 : bool] [cols0 : (Ref (Slice SqlResultColumn nc0))] [nc0 : u64]
             [has-r0 : bool] [row0 : (Ref (Slice SqlResultCell nr0))] [nr0 : u64]
             [rid0 : i64] [hr0 : bool] [sid0 : u64]
             [out : (Mut SqlResultCell)]) -> Unit
  (when (unlikely (!= (field env err) RT_SQLITE_OK))
    (mut-set! out (sql-null-cell))
    (return))
  (let ([has-agg (with-view ([ag env -> agg-results]) (not (box-empty? ag)))]
        [has-win (with-view ([wn env -> win-results]) (not (box-empty? wn)))]
        [ckey : u64 (if has0 (rt-result-cols-ptr-key cols0 nc0) 0)]
        [emp-r (vec-new #:types (SqlResultCell))])
    (let-view ([(er ern) (vec-slice emp-r)])
      (when (not has-agg)
        (let ([k (field e kind)])
          (when (= k EXPR_LIT)
            (with-view ([lit e -> lit]) (mut-set! out (sql-cell-clone lit)))
            (return))
          (when (and (= k EXPR_COL) has0 (!= sid0 0)
                     (= (field e bind-scope-id) sid0)
                     (= (field e bind-cols-key) ckey))
            (rt-scope-read-at! env has0 has-r0 row0 nr0 rid0 hr0 #f #f er ern 0 #f
                               (sext i32 (field e bind-depth)) (sext i32 (field e bind-col-idx)) out)
            (return))))
      (let* ([udf-mask (field env udf-mask)]
             [has-enums (with-view ([c env -> cat]) (rt-opt-cat-has-enums? c))]
             [ctx (SqlEvalCtx sid0 ckey rid0 0 RT_MVCC_MAX_LENGTH udf-mask
                              (and has0 hr0) #f has-enums (or has-agg has-win) #t)]
             [depth (field env eval-depth)]
             [eff-nr0 (if has-r0 nr0 0)])
        (let ([pure-hit
               (with-view ([psh env -> params])
                 (let-view ([pv (shared-deref psh)])
                   (let-view ([(ps pn) (vec-slice pv)]
                              [r0 (sub-slice row0 0 eff-nr0)])
                     (sql-eval-pure-expr! e r0 eff-nr0 er ern ps pn ctx depth out))))])
          (when (likely pure-hit) (return)))
        (rt-eval-expr-nosubq-slow! env e has0 cols0 nc0 has-r0 row0 nr0 rid0 hr0 sid0
                                   ctx depth has-enums out)))))

(define-fn (rt-eval-where-truthy-nosubq!
             [env : (Mut RtExecEnv)] [e : (Ref SqlExpr)]
             [has0 : bool] [cols0 : (Ref (Slice SqlResultColumn nc0))] [nc0 : u64]
             [has-r0 : bool] [row0 : (Ref (Slice SqlResultCell nr0))] [nr0 : u64]
             [rid0 : i64] [hr0 : bool] [sid0 : u64]) -> i32
  (when (!= (field env err) RT_SQLITE_OK) (return 0))
  (let* ([has-agg (with-view ([ag env -> agg-results]) (not (box-empty? ag)))]
         [has-win (with-view ([wn env -> win-results]) (not (box-empty? wn)))]
         [ckey : u64 (if has0 (rt-result-cols-ptr-key cols0 nc0) 0)]
         [dbh (field env db-handle)]
         [udf-mask (field env udf-mask)]
         [has-enums (with-view ([c env -> cat]) (rt-opt-cat-has-enums? c))]
         [ctx (SqlEvalCtx sid0 ckey rid0 0 RT_MVCC_MAX_LENGTH udf-mask
                          (and has0 hr0) #f has-enums (or has-agg has-win) #t)]
         [depth (field env eval-depth)]
         [eff-nr0 (if has-r0 nr0 0)]
         [emp-c (vec-new #:types (SqlResultColumn))]
         [emp-r (vec-new #:types (SqlResultCell))])
    (let-view ([(ec ecn) (vec-slice emp-c)] [(er ern) (vec-slice emp-r)])
      (let ([pr
             (with-view ([psh env -> params])
               (let-view ([pv (shared-deref psh)])
                 (let-view ([(ps pn) (vec-slice pv)]
                            [r0 (sub-slice row0 0 eff-nr0)])
                   (sql-eval-pure-where! e r0 eff-nr0 er ern ps pn ctx depth))))])
        (when (>= pr 0) (return pr)))
      (let ([pars-sh (shared-clone (field env params))]
            [cat-opt (rt-env-enum-cat env has-enums)]
            [emp-en (sql-enums-new)]
            [emp-cl (sql-collations)])
        (let-view ([pv (shared-deref pars-sh)])
          (let-view ([(ps pn) (vec-slice pv)]
                     [r0 (sub-slice row0 0 eff-nr0)]
                     [colls (rt-opt-colls-view dbh emp-cl)]
                     [enums (rt-opt-enums-view cat-opt emp-en)])
            (let ([sm (RtEvalScopeMeta has0 has-r0 rid0 hr0 sid0 #f #f 0 #f)])
              (let ([r (handle
                         (sql-eval-where-truthy! e r0 eff-nr0 er ern ps pn colls enums ctx depth)
                         [(ScopeColBind ce oaff ocoll)
                          (var [dummy-v : SqlResultCell (sql-null-cell)])
                          (> (rt-scope-resolve-col-fast! env ce
                               (field sm has0) cols0 nc0 (field sm has-r0) row0 nr0 (field sm rid0) (field sm hr0) (field sm sid0)
                               #f ec ecn #f er ern 0 #f
                               #f dummy-v oaff ocoll) 0)]
                         [(SqlCollateSlices sa na sb nb cl) (rt-custom-collate sa na sb nb cl)]
                         [(ExtClockMillis) (rt-clock-millis)]
                         [(ExtLocalOffset ts) (rt-local-offset-sec ts)]
                         [(EvalResolveCol ce out-c)
                          (var [dummy-aff : u8 0])
                          (var [dummy-coll : u8 0])
                          (rt-scope-resolve-col-fast! env ce
                            (field sm has0) cols0 nc0 (field sm has-r0) row0 nr0 (field sm rid0) (field sm hr0) (field sm sid0)
                            #f ec ecn #f er ern 0 #f
                            #t out-c dummy-aff dummy-coll)]
                         [(EvalAggOrWin ce out-c) (rt-eval-agg-or-win! env ce out-c)]
                         [(EvalSubq _ce _d out-c) (mut-set! out-c (sql-null-cell)) #f]
                         [(EvalCallSpecial ce args ac d out-c)
                          (rt-eval-call-special-nosubq! env ce args ac d out-c)]
                         [(EvalCallSpecial2 ce a0 a1 d out-c)
                          (var [av : (Vec SqlResultCell) (vec-with-cap #:types (SqlResultCell) 2)])
                          (vec-push! av (sql-cell-clone a0))
                          (vec-push! av (sql-cell-clone a1))
                          (let-view ([(as an) (vec-slice av)])
                            (rt-eval-call-special-nosubq! env ce as an d out-c))]
                         [(EvalSetError code msg mn rb)
                          (when rb (set-field! env raise-rollback #t))
                          (rt-exec-set-error-slice! env code msg mn)])])
                (if (= r 1) 1 0)))))))))

;; ============================================================================
;; 7. Planner Predicate, Index Binding, Projection & EXISTS Fast-Path Helpers
;; ============================================================================

(define-fn (rt-collect-conjuncts! [e : (Ref SqlExpr)] [out : (Mut (Vec RtExprRef))]) -> Unit
  (if (and (= (field e kind) EXPR_BIN) (= (field e op) TOK_AND))
      (begin
        (let-view ([(as an) (optional-box-view (field e a))])
          (when (> an 0) (let-view ([ea (slice-at as 0)]) (rt-collect-conjuncts! ea out))))
        (let-view ([(bs bn) (optional-box-view (field e b))])
          (when (> bn 0) (let-view ([eb (slice-at bs 0)]) (rt-collect-conjuncts! eb out)))))
      (vec-push! out (rt-expr-ref e))))

(define-fn (rt-collect-conjuncts-fixed! [e : (Ref SqlExpr)] [out : (Mut (Vec RtExprRef))]
                                        [max-n : u64]) -> bool
  (if (and (= (field e kind) EXPR_BIN) (= (field e op) TOK_AND))
      (let ([ok-a (let-view ([(as an) (optional-box-view (field e a))])
                    (if (> an 0) (let-view ([ea (slice-at as 0)]) (rt-collect-conjuncts-fixed! ea out max-n)) #t))])
        (and ok-a
             (let-view ([(bs bn) (optional-box-view (field e b))])
               (if (> bn 0) (let-view ([eb (slice-at bs 0)]) (rt-collect-conjuncts-fixed! eb out max-n)) #t))))
      (if (>= (vec-len out) max-n)
          #f
          (begin (vec-push! out (rt-expr-ref e)) #t))))

(define-fn (rt-table-label-cstr [tm : (Ref SqlTable)] [alias : (Ref CString)]) -> CString
  (if (not (cstring-null? alias))
      (cstring-clone alias)
      (with-view ([nm tm -> name])
        (let ([cl (rt-bytes-cstr-len nm)])
          (let-view ([(s n) (bytes-slice nm)])
            (let ([tk (min cl n)])
              (let-view ([sub (sub-slice s 0 tk)])
                (cstring-copy sub tk))))))))

(define-fn (rt-collect-single-table-col-mask! [env : (Ref RtExecEnv)] [e : (Ref SqlExpr)]
                                              [tm : (Ref SqlTable)] [alias : (Ref CString)]
                                              [mask : (Mut u64)] [need-all : (Mut bool)]) -> Unit
  (when need-all (return))
  (let ([lbl (rt-table-label-cstr tm alias)])
    (when (not (handle (sql-expression-mask! tm lbl e mask)
                 [(PlanHoisted child) (rt-plan-hoisted? env child)]))
      (mut-set! need-all #t))))

(define-fn (rt-collect-multi-table-col-mask! [env : (Ref RtExecEnv)] [e : (Ref SqlExpr)]
                                             [srcs : (Ref (Slice RtPlanSourceRaw n))] [n : u64]
                                             [masks : (Mut (Slice u64 n))]
                                             [fallback-all : (Mut bool)]) -> Unit
  (when fallback-all (return))
  (let-view ([sv (rt-plan-sources-view srcs n)])
    (when (not (handle (sql-source-mask! sv n e masks)
                 [(PlanHoisted child) (rt-plan-hoisted? env child)]))
      (mut-set! fallback-all #t))))

(define-fn (rt-is-pk-col-expr? [e : (Ref SqlExpr)] [tm : (Ref SqlTable)]
                               [alias : (Ref CString)]) -> bool
  (let ([lbl (rt-table-label-cstr tm alias)])
    (sql-primary-column? tm lbl e)))

(define-fn (rt-primary-integer-resolve! [env : (Ref RtExecEnv)] [e : (Ref SqlExpr)]
                                        [out : (Mut i64)]) -> bool
  (when (= (field e kind) EXPR_SUBQ)
    (var [hv : SqlResultCell (sql-null-cell)])
    (when (and (rt-hoist-borrow-scalar! env e hv) (= (field hv tag) SQLITE_INTEGER))
      (mut-set! out (field hv i))
      (return #t))
    (return #f))
  (let ([emp-c (vec-new #:types (SqlResultColumn))]
        [emp-r (vec-new #:types (SqlResultCell))])
    (var [v : SqlResultCell (sql-null-cell)])
    (var [aff : u8 0]) (var [coll : u8 0]) (var [d : i32 0]) (var [ci : i32 0])
    (let-view ([(ec ecn) (vec-slice emp-c)] [(er ern) (vec-slice emp-r)])
      (let ([ok (and (> (with-view ([tbl e -> tbl] [col e -> col])
                          (rt-scope-resolve-col-raw! env
                            #f ec ecn #f er ern 0 #f
                            #f ec ecn #f er ern 0 #f
                            tbl col #t v aff coll d ci)) 0)
                     (= (field v tag) SQLITE_INTEGER))])
        (when ok (mut-set! out (field v i)))
        ok))))

(define-fn (rt-outer-operand-type! [env : (Ref RtExecEnv)] [e : (Ref SqlExpr)]
                                   [out : (Mut SqlOperand)]) -> Unit
  (let ([emp-c (vec-new #:types (SqlResultColumn))]
        [emp-r (vec-new #:types (SqlResultCell))])
    (var [v : SqlResultCell (sql-null-cell)])
    (var [aff : u8 0]) (var [coll : u8 0]) (var [d : i32 0]) (var [ci : i32 0])
    (let-view ([(ec ecn) (vec-slice emp-c)] [(er ern) (vec-slice emp-r)])
      (when (> (with-view ([tbl e -> tbl] [col e -> col])
                 (rt-scope-resolve-col-raw! env
                   #f ec ecn #f er ern 0 #f
                   #f ec ecn #f er ern 0 #f
                   tbl col #f v aff coll d ci)) 0)
        (set-field! out affinity aff)
        (set-field! out collation coll)
        (set-field! out strength 1)))))

(define-fn (rt-bound-value-resolve! [env : (Mut RtExecEnv)] [has-tm : bool] [tm : (Ref SqlTable)]
                                    [e : (Ref SqlExpr)] [aff : u8]
                                    [slab : (Mut Bytes)] [out : (Mut BvCell)]) -> i32
  #:effects (RtExecSubq)
  (let ([cat-opt (rt-env-cat-clone env)]
        [emp-en (sql-enums-new)])
    (let-view ([enums (rt-opt-enums-view cat-opt emp-en)])
      (handle
        (sql-cp-bound-value! enums has-tm tm e aff slab out)
        [(CpEvalBoundExpr ce _raw out-cell)
         (rt-eval-expr-outer! env ce out-cell)
         (field env err)]))))

(define-fn (rt-bind-primary! [env : (Mut RtExecEnv)] [tm : (Ref RtTableMeta)]
                             [alias : (Ref CString)]
                             [preds : (Ref (Slice RtExprRef np))] [np : u64]
                             [rows : i64] [check : bool]
                             [out : (Mut PkRange)]
                             [covered : (Mut (Slice bool nc))] [nc : u64]) -> Unit
  (let ([pars-sh (shared-clone (field env params))]
        [dbh (field env db-handle)]
        [tid (zext u32 (field tm table-id))]
        [emp-cl (sql-collations)])
    (with-view ([t tm -> owner])
      (let ([lbl (rt-table-label-cstr t alias)])
        (let-view ([pv (shared-deref pars-sh)]
                   [colls (rt-opt-colls-view dbh emp-cl)])
          (let-view ([(ps pn) (vec-slice pv)])
            (let-view ([pview (rt-predicates-view preds np ps pn lbl colls)])
              (handle
                (sql-index-primary! pview t (box-empty #:types (SqlExpr))
                                    (trunc i32 np) rows check out covered nc)
                [(PredicateId pred) pred]
                [(PrimaryInteger expr value) (rt-primary-integer-resolve! env expr value)]
                [(PrimaryRows lo hi) (rt-env-est-pk-range-rows env tid lo hi)]
                [(TableRows) (rt-env-est-table-rows env tm)]))))))))

(define-fn (rt-analyze-pk-preds! [env : (Mut RtExecEnv)]
                                 [preds : (Ref (Slice RtExprRef np))] [np : u64]
                                 [tm : (Ref RtTableMeta)] [alias : (Ref CString)]
                                 [out : (Mut PkRange)]
                                 [covered : (Mut (Slice bool nc))] [nc : u64]) -> Unit
  (rt-bind-primary! env tm alias preds np -1 #t out covered nc))

(define-fn (rt-prepare-index-bound! [env : (Mut RtExecEnv)] [tm : (Ref SqlTable)]
                                    [alias : (Ref CString)] [ci : i32] [idx-coll : u8]
                                    [bound-expr : (Ref SqlExpr)] [col-is-lhs : bool]
                                    [out-val : (Mut SqlResultCell)]) -> i32
  #:effects (RtExecSubq)
  (mut-set! out-val (sql-null-cell))
  (let ([pars-sh (shared-clone (field env params))]
        [cat-opt (rt-env-cat-clone env)]
        [dbh (field env db-handle)]
        [lbl (rt-table-label-cstr tm alias)]
        [emp-t (vec-new #:types (RtExprRef))]
        [emp-cl (sql-collations)]
        [emp-en (sql-enums-new)])
    (let-view ([pv (shared-deref pars-sh)] [(ts tn) (vec-slice emp-t)]
               [colls (rt-opt-colls-view dbh emp-cl)]
               [enums (rt-opt-enums-view cat-opt emp-en)])
      (let-view ([(ps pn) (vec-slice pv)])
        (let-view ([pview (rt-predicates-view ts tn ps pn lbl colls)])
          (handle
            (sql-cp-prepare-index-bound! pview enums tm ci idx-coll bound-expr col-is-lhs out-val)
            [(PlanHoisted child) (rt-plan-hoisted? env child)]
            [(SourceOuterType child op) (rt-outer-operand-type! env child op)]
            [(CpEvalBoundExpr ce _raw out-c)
             (rt-eval-expr-outer! env ce out-c)
             (field env err)]))))))

(define-fn (rt-bind-index-bounds! [env : (Mut RtExecEnv)] [im : (Ref SqlIndex)]
                                  [preds : (Ref (Slice RtExprRef np))] [np : u64]
                                  [tm : (Ref SqlTable)] [alias : (Ref CString)]
                                  [skip : bool] [target : i32] [want-max : bool]
                                  [low : (Mut Bytes)] [high : (Mut Bytes)]
                                  [info : (Mut SqlRangeInfo)]) -> i32
  #:effects (RtExecSubq)
  (let ([pars-sh (shared-clone (field env params))]
        [dbh (field env db-handle)]
        [lbl (rt-table-label-cstr tm alias)]
        [emp-cl (sql-collations)])
    (let-view ([pv (shared-deref pars-sh)]
               [colls (rt-opt-colls-view dbh emp-cl)])
      (let-view ([(ps pn) (vec-slice pv)])
        (let-view ([pview (rt-predicates-view preds np ps pn lbl colls)])
          (handle
            (sql-index-interval! pview tm (box-empty #:types (SqlExpr)) im (trunc i32 np)
                                 skip target want-max low high info)
            [(PredicateId pred) pred]
            [(PlanHoisted child) (rt-plan-hoisted? env child)]
            [(SourceOuterType child op) (rt-outer-operand-type! env child op)]
            [(BoundValue child aff slab cell)
             (rt-bound-value-resolve! env #t tm child aff slab cell)]))))))

(define-fn (rt-analyze-index-preds-ex! [env : (Mut RtExecEnv)]
                                       [preds : (Ref (Slice RtExprRef np))] [np : u64]
                                       [tm : (Ref RtTableMeta)] [alias : (Ref CString)]
                                       [not-indexed : bool] [indexed-by : (Ref CString)]
                                       [allow-wide : bool] [has-cov-mask : bool]
                                       [cov-mask : u64] [skip-est : bool]
                                       [out : (Mut RtIdxPlan)]) -> Unit
  #:effects (RtExecSubq)
  (mut-set! out (rt-idx-plan-empty))
  (let ([tbl-rows (if skip-est 0 (rt-env-est-table-rows env tm))])
    (set-field! out table-rows tbl-rows)
    (when (or (= np 0) not-indexed) (return))
    (match (rt-env-cat-clone env)
      [(CatNone) (return)]
      [(CatSome csh)
       (let ([pars-sh (shared-clone (field env params))]
             [dbh (field env db-handle)]
             [has-ib (not (cstring-null? indexed-by))]
             [emp-cl (sql-collations)]
             [emp-b (bytes-empty)])
         (var [choice : SqlIndexChoice
                (SqlIndexChoice -1 #f (SqlIndexCost 0 0 0 #f #f #f #f #f))])
         (var [lo-k : SqlIndexKey (SqlIndexKey (array-repeat (trunc u8 0) 256) (bytes-empty) 0)])
         (var [hi-k : SqlIndexKey (SqlIndexKey (array-repeat (trunc u8 0) 256) (bytes-empty) 0)])
         (let ([q (SqlIndexSearch (trunc i32 np) tbl-rows cov-mask allow-wide has-ib has-cov-mask skip-est)])
           (let-view ([cat (shared-deref csh)] [pv (shared-deref pars-sh)]
                      [colls (rt-opt-colls-view dbh emp-cl)])
             (with-view ([ixs cat -> indexes] [t tm -> owner])
               (let ([lbl (rt-table-label-cstr t alias)])
                 (let-view ([(ps pn) (vec-slice pv)])
                   (let ([ok
                          (let-view ([pview (rt-predicates-view preds np ps pn lbl colls)])
                            (if has-ib
                                (let-view ([(ibs ibn) (cstring-view indexed-by)])
                                  (handle
                                    (sql-index-choice! pview ixs t (box-empty #:types (SqlExpr))
                                                       q ibs ibn choice lo-k hi-k)
                                    [(PredicateId pred) pred]
                                    [(PlanHoisted child) (rt-plan-hoisted? env child)]
                                    [(SourceOuterType child op) (rt-outer-operand-type! env child op)]
                                    [(BoundValue child aff slab cell)
                                     (rt-bound-value-resolve! env #t t child aff slab cell)]
                                    [(ReadIndexSample im stats) (rt-env-get-index-sample-stats! env im stats)]
                                    [(IndexRows id lo hi) (rt-env-est-idx-range-rows env (zext u32 id) lo hi)]))
                                (let-view ([(es _en) (bytes-slice emp-b)])
                                  (let-view ([es0 (sub-slice es 0 0)])
                                    (handle
                                      (sql-index-choice! pview ixs t (box-empty #:types (SqlExpr))
                                                         q es0 0 choice lo-k hi-k)
                                      [(PredicateId pred) pred]
                                      [(PlanHoisted child) (rt-plan-hoisted? env child)]
                                      [(SourceOuterType child op) (rt-outer-operand-type! env child op)]
                                      [(BoundValue child aff slab cell)
                                       (rt-bound-value-resolve! env #t t child aff slab cell)]
                                      [(ReadIndexSample im stats) (rt-env-get-index-sample-stats! env im stats)]
                                      [(IndexRows id lo hi) (rt-env-est-idx-range-rows env (zext u32 id) lo hi)])))))])
                     (when (not ok)
                       (when (= (field env err) RT_SQLITE_OK)
                         (rt-exec-set-error! env RT_SQLITE_TOOBIG (bytes-lit "index key too large")))
                       (return))
                     (when (>= (field choice slot) 0)
                       (set-field! out use-index #t)
                       (set-field! out empty-range (field choice empty))
                       (set-field! out all-conj-covered (field (field choice cost) complete))
                       (set-field! out is-covering (field (field choice cost) covering))
                       (set-field! out eq-count (field (field choice cost) equal))
                       (set-field! out has-range (field (field choice cost) ranged))
                       (set-field! out index-slot (field choice slot))
                       (set-field! out est-rows (field (field choice cost) rows))
                       (set-field! out lo (index-key-bytes lo-k))
                       (set-field! out hi (index-key-bytes hi-k))))))))))])))

(define-fn (rt-analyze-index-preds! [env : (Mut RtExecEnv)]
                                    [preds : (Ref (Slice RtExprRef np))] [np : u64]
                                    [tm : (Ref RtTableMeta)] [alias : (Ref CString)]
                                    [not-indexed : bool] [indexed-by : (Ref CString)]
                                    [allow-wide : bool] [out : (Mut RtIdxPlan)]) -> Unit
  #:effects (RtExecSubq)
  (rt-analyze-index-preds-ex! env preds np tm alias not-indexed indexed-by allow-wide #f 0 #f out))

(define-fn (rt-projection-item-name [it : (Ref SqlItem)]) -> Bytes
  (with-view ([al it -> alias])
    (when (not (cstring-null? al))
      (let-view ([(s n) (cstring-view al)]) (return (bytes-from-slice s n)))))
  (let-view ([(es en) (optional-box-view (field it expr))])
    (when (> en 0)
      (let-view ([e (slice-at es 0)])
        (when (and (= (field e kind) EXPR_COL) (not (cstring-null? (field e col))))
          (let-view ([(s n) (cstring-view (field e col))]) (return (bytes-from-slice s n))))
        (when (not (cstring-null? (field e raw-sql)))
          (let-view ([(s n) (cstring-view (field e raw-sql))]) (return (bytes-from-slice s n)))))))
  (bytes-lit "column"))

(define-fn (rt-projection-item-schema! [env : (Ref RtExecEnv)]
                                       [items : (Ref (Slice SqlItem ni))] [ni : u64]
                                       [cols0 : (Ref (Slice SqlResultColumn nc0))] [nc0 : u64] [hr0 : bool]
                                       [out-cols : (Mut SqlResultColumns)]) -> Unit
  (sql-columns-init! out-cols ni)
  (let ([emp-c (vec-new #:types (SqlResultColumn))])
    (let-view ([(ec ecn) (vec-slice emp-c)])
      (for-index ([i ni])
        (let-view ([it (slice-at items i)])
          (let ([nm (rt-projection-item-name it)])
            (var [aff : u8 AFF_NONE])
            (var [coll : u8 COLL_BINARY])
            (var [cstr : i32 0])
            (let-view ([(es en) (optional-box-view (field it expr))])
              (when (> en 0)
                (let-view ([e (slice-at es 0)])
                  (set! aff (rt-expr-affinity env e #t cols0 nc0 hr0 0 #f ec ecn #f))
                  (set! coll (rt-expr-collation-strength env e #t cols0 nc0 hr0 0 #f ec ecn #f cstr)))))
            (with-view #:mut ([vs out-cols -> values])
              (let-view ([(cs cn) (boxed-slice-mut-view vs)] [(ns nn) (bytes-slice nm)])
                (let ([emp-b (bytes-empty)])
                  (let-view ([(ts _tn) (bytes-slice emp-b)])
                    (let-view ([ts0 (sub-slice ts 0 0)])
                      (ignore (sql-column-set! cs cn i ts0 0 #f ns nn #t aff coll #f #f)))))))))))))

;; ============================================================================
;; 8. EXISTS Fast-Path (`sql-exec-exists-fast!`)
;; ============================================================================

(define-fn (rt-exec-exists-fast!
             [env : (Mut RtExecEnv)] [exists-expr : (Ref SqlExpr)]
             [has-outer : bool]
             [ocols : (Ref (Slice SqlResultColumn onc))] [onc : u64]
             [has-orow : bool] [orow : (Ref (Slice SqlResultCell orl))] [orl : u64]
             [orowid : i64] [ohas-rowid : bool] [outer-sid : u64]
             [out-found : (Mut i32)]) -> i32
  #:effects (RtExecSubq)
  (when (!= (field exists-expr kind) EXPR_EXISTS) (return 0))
  (let ([dbh (field env db-handle)])
    (when (= dbh 0) (return 0))
    ;; Only fast-path when no temp/attached DBs
    (let ([has-extra (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
                       (or (= xn 0)
                           (let-view ([db (slice-at xs 0)])
                             (or (with-view ([tb db -> temp-db]) (not (box-empty? tb)))
                                 (with-view ([att db -> attached]) (> (vec-len att) 0))))))])
      (when has-extra (return 0)))
    (var [cte-opt : OptSharedRs (RsNone)])
    (var [tm-opt  : OptTableMeta (TmNone)])
    (var [fi-alias : CString (cstring-null)])
    (var [fi-not-idx : bool #f])
    (var [fi-idx-by : CString (cstring-null)])
    (var [abort-fast : bool #f])
    (let-view ([(sqs sn) (optional-box-view (field exists-expr subq))])
      (when (= sn 0) (return 0))
      (let-view ([sq (slice-at sqs 0)] [(cs cn) (boxed-slice-view (field sq cores))])
        (when (> cn 0)
          (let-view ([c0 (slice-at cs 0)] [(fs fn) (boxed-slice-view (field c0 from))])
            (when (= fn 1)
              (let-view ([f0 (slice-at fs 0)])
                (if (or (field f0 is-tvf) (!= (field f0 as-of-kind) 0))
                    (set! abort-fast #t)
                    (begin
                      (set! fi-not-idx (field f0 not-indexed))
                      (when (and (box-empty? (field f0 subq))
                                 (not (cstring-null? (field f0 table-name)))
                                 (cstring-null? (field f0 schema-name)))
                        (let-view ([(tn tnl) (cstring-view (field f0 table-name))])
                          (set! cte-opt (rt-cte-lookup env tn tnl))
                          (when (not (rt-opt-rs-some? cte-opt))
                            (set! fi-alias (cstring-clone (field f0 alias)))
                            (set! fi-idx-by (cstring-clone (field f0 indexed-by)))
                            (match (rt-env-cat-clone env)
                              [(CatSome csh)
                               (let-view ([cat (shared-deref csh)])
                                 (set! tm-opt (rt-catalog-find-table cat tn tnl)))]
                              [(CatNone) (void)]))))))))))))
    (when abort-fast (return 0))
    (when (with-view ([ec env -> exists-cache]) (box-empty? ec))
      (set-field! env exists-cache (box-present (sql-exec-cache-new #:types (u64)))))
    (var [ex-box : (OptionalBox (SqlExecCache u64)) (box-empty #:types ((SqlExecCache u64)))])
    (with-view #:mut ([ec env -> exists-cache]) (swap! ex-box ec))
    (var [rc : i32 0])
    (let* ([is-cte (rt-opt-rs-some? cte-opt)]
           [cat-opt (if is-cte (CatNone) (rt-env-cat-clone env))]
           [pars-sh (shared-clone (field env params))]
           [udf-mask (field env udf-mask)]
           [has-enums (if is-cte #f (rt-opt-cat-has-enums? cat-opt))]
           [has-aw (or (with-view ([ag env -> agg-results]) (not (box-empty? ag)))
                       (with-view ([wn env -> win-results]) (not (box-empty? wn))))]
           [depth (field env eval-depth)]
           [expr-key (rt-ref-id exists-expr)]
           [outer-sig : u64 (if has-outer (rt-result-cols-ptr-key ocols onc) 0)]
           [allow-h (field env allow-hoist)]
           [has-tm (rt-opt-tm-some? tm-opt)]
           [tid : u32 (rt-opt-tm-tid tm-opt)]
           [without : bool (rt-opt-tm-without? tm-opt)]
           [emp-cc (vec-new #:types (SqlResultColumn))]
           [emp-rr (SqlResultRows (vec-new #:types (SqlResultRow)))]
           [emp-tm (rt-empty-sql-table)]
           [emp-ix (sql-schema-indexes-new)]
           [emp-cl (sql-collations)]
           [emp-en (sql-enums-new)]
           [emp-t  (vec-new #:types (RtExprRef))]
           [emp-r0 (vec-new #:types (SqlResultCell))])
      (let-view ([(exs exn) (optional-box-mut-view ex-box)]
                 [pv (shared-deref pars-sh)]
                 [(et etn) (vec-slice emp-t)]
                 [(er0 en0) (vec-slice emp-r0)])
        (when (> exn 0)
          (let-view #:mut ([cache (slice-at exs 0)])
            (let-view ([(cr-cols cr-nc cr-rows) (rt-opt-cte-cols-rows-view cte-opt emp-cc emp-rr)]
                       [tm (rt-opt-table-view tm-opt emp-tm)]
                       [all-idxs (rt-opt-indexes-view cat-opt emp-ix)]
                       [colls (rt-opt-colls-view dbh emp-cl)]
                       [enums (rt-opt-enums-view cat-opt emp-en)]
                       [(ps pn) (vec-slice pv)])
              (let ([lbl (rt-table-label-cstr tm fi-alias)])
                (let-view ([pview (rt-predicates-view et etn ps pn lbl colls)])
                  (var [dummy-v : SqlResultCell (sql-null-cell)])
                  (let ([eff-orl (if has-orow orl 0)])
                    (let-view ([or-sub (sub-slice orow 0 eff-orl)])
                      (set! rc
                        (handle
                          (sql-exec-exists-fast! cache expr-key outer-sig outer-sid exists-expr
                                                 is-cte cr-cols cr-nc cr-rows
                                                 has-tm tm tid all-idxs colls enums
                                                 ocols onc or-sub eff-orl has-outer allow-h out-found)
                                 [(ScopeColBind ce oaff ocoll)
                                  (let ([emp-c (vec-new #:types (SqlResultColumn))]
                                        [emp-r (vec-new #:types (SqlResultCell))])
                                    (let-view ([(ec ecn) (vec-slice emp-c)] [(er ern) (vec-slice emp-r)])
                                      (> (rt-scope-resolve-col-fast! env ce
                                           has-outer ocols onc has-orow orow orl orowid ohas-rowid outer-sid
                                           #f ec ecn #f er ern 0 #f
                                           #f dummy-v oaff ocoll) 0)))]
                                 [(PlanHoisted child) (rt-plan-hoisted? env child)]
                                 [(PlanOuter child)
                                  (and has-outer
                                       (let ([emp-c (vec-new #:types (SqlResultColumn))]
                                             [emp-r (vec-new #:types (SqlResultCell))])
                                         (var [aff : u8 0]) (var [cl : u8 0]) (var [d : i32 0]) (var [ci : i32 0])
                                         (let-view ([(ec ecn) (vec-slice emp-c)] [(er ern) (vec-slice emp-r)])
                                           (> (with-view ([tbl child -> tbl] [col child -> col])
                                                (rt-scope-resolve-col-raw! env
                                                  #t ocols onc has-orow orow orl orowid ohas-rowid
                                                  #f ec ecn #f er ern 0 #f
                                                  tbl col #f dummy-v aff cl d ci)) 0))))]
                                 [(ExAllocScopeId) (rt-alloc-scope-id)]
                                 [(ExSelectCorrelated sq) (rt-select-is-correlated? env sq)]
                                 [(ExOuterHasCol tbl col)
                                  (and has-outer
                                       (let ([emp-c (vec-new #:types (SqlResultColumn))])
                                         (let-view ([(ec ecn) (vec-slice emp-c)])
                                           (!= (rt-scope-has-col? env ocols onc ohas-rowid ec ecn #f tbl col) 0))))]
                                 [(ExPreHoist we cols hr)
                                  (when has-outer
                                    (rt-env-push-outer-scope! env ocols onc has-orow orow orl orowid ohas-rowid outer-sid))
                                  (rt-pre-hoist-where! env we #f cols hr)
                                  (when has-outer (rt-env-pop-outer-scope! env))
                                  (field env err)]
                                 [(ExIndexFanout slot)
                                  (with-view ([es all-idxs -> entries])
                                    (vec-with-ref es (zext u64 slot)
                                      (lambda ([im-sh : (Ref (Shared SqlIndex))])
                                        (let-view ([im (shared-deref im-sh)])
                                          (rt-env-est-index-eq-fanout env im)))
                                      1000.0))]
                                 [(ExConstIntBound ce _ii out-i)
                                  (if has-tm
                                      (begin
                                        (when has-outer
                                          (rt-env-push-outer-scope! env ocols onc has-orow orow orl orowid ohas-rowid outer-sid))
                                        (let ([ok (handle (sql-integer-bound! pview tm ce out-i)
                                                    [(PrimaryInteger expr value) (rt-primary-integer-resolve! env expr value)])])
                                          (when has-outer (rt-env-pop-outer-scope! env))
                                          ok))
                                      #f)]
                                 [(ExEvalOuterExpr ce out-c)
                                  (rt-eval-expr! env ce
                                    has-outer ocols onc has-orow orow orl orowid ohas-rowid outer-sid out-c)
                                  (= (field env err) RT_SQLITE_OK)]
                                 [(ExEvalRowWhere ce rid hr row nc cols sid wo)
                                  (with-view ([cv cols -> values])
                                    (let-view ([(cs cn) (boxed-slice-view cv)])
                                      (let ([keep
                                             (if (and (not has-aw) (!= sid 0))
                                                 (let* ([ckey (rt-result-cols-ptr-key cs cn)]
                                                        [pctx (SqlEvalCtx sid ckey rid (if (and wo has-outer) orowid 0)
                                                                          RT_MVCC_MAX_LENGTH udf-mask
                                                                          hr (and wo has-outer ohas-rowid) has-enums #f #t)]
                                                        [pr (if (and wo has-outer)
                                                                (sql-eval-pure-where! ce row nc or-sub eff-orl ps pn pctx depth)
                                                                (sql-eval-pure-where! ce row nc er0 en0 ps pn pctx depth))])
                                                   (if (>= pr 0)
                                                       pr
                                                       (if (and wo has-outer)
                                                           (rt-eval-where-truthy-2! env ce
                                                             #t cs cn #t row nc rid hr sid
                                                             #t ocols onc has-orow orow orl orowid ohas-rowid)
                                                           (rt-eval-where-truthy! env ce
                                                             #t cs cn #t row nc rid hr sid))))
                                                 (if (and wo has-outer)
                                                     (rt-eval-where-truthy-2! env ce
                                                       #t cs cn #t row nc rid hr sid
                                                       #t ocols onc has-orow orow orl orowid ohas-rowid)
                                                     (rt-eval-where-truthy! env ce
                                                       #t cs cn #t row nc rid hr sid)))])
                                        (if (!= (field env err) RT_SQLITE_OK) -1 keep))))]
                                 [(ExAnalyzePkIdx we skip _io wi opk ocov osec oac oie oiid olo ohi)
                                  (var [all-c : (Vec RtExprRef) (vec-with-cap #:types (RtExprRef) 32)])
                                  (if (not (rt-collect-conjuncts-fixed! we all-c 32))
                                      -1
                                      (begin
                                        (var [fpreds : (Vec RtExprRef) (vec-with-cap #:types (RtExprRef) 32)])
                                        (var [orig : (Vec i32) (vec-with-cap #:types (i32) 32)])
                                        (let-view ([(as an) (vec-slice all-c)])
                                          (for-index ([i an])
                                            (when (!= (trunc i32 i) skip)
                                              (vec-push! orig (trunc i32 i))
                                              (vec-push! fpreds (slice-ref as i)))))
                                        (var [cov : (Array bool 32) (array-repeat #f 32)])
                                        (when has-outer
                                          (rt-env-push-outer-scope! env ocols onc has-orow orow orl orowid ohas-rowid outer-sid))
                                        (let-view ([(fps fpn) (vec-slice fpreds)])
                                          (let ([npu (min fpn 32)])
                                            (let-view ([fpsub (sub-slice fps 0 npu)])
                                              (match (rt-opt-tm-clone tm-opt)
                                                [(TmSome tsh)
                                                 (let-view ([tmr (shared-deref tsh)])
                                                   (let-view #:mut ([cs (array-slice cov)])
                                                     (let-view #:mut ([csub (sub-slice cs 0 npu)])
                                                       (rt-bind-primary! env tmr fi-alias fpsub npu -1 #t opk csub npu))))]
                                                [(TmNone) (mut-set! opk (sql-pk-new #f))])
                                              (var [cm : u32 0])
                                              (let-view ([cs (array-slice cov)] [(os on) (vec-slice orig)])
                                                (for-index ([i (min npu on)])
                                                  (when (slice-ref cs i)
                                                    (let ([oi (slice-ref os i)])
                                                      (when (and (>= oi 0) (< oi 32))
                                                        (set! cm (bitor cm (shl (trunc u32 1) (trunc u32 (bitand oi 31))))))))))
                                              (mut-set! ocov cm)
                                              (mut-set! osec #f)
                                              (mut-set! oac #f)
                                              (mut-set! oie #f)
                                              (mut-set! oiid 0)
                                              (bytes-clear! olo)
                                              (bytes-clear! ohi)
                                              (when (and wi (not (field opk empty-range)) (not (field opk is-point))
                                                         (> npu 0) (not fi-not-idx))
                                                (match (rt-opt-tm-clone tm-opt)
                                                  [(TmSome tsh)
                                                   (let-view ([tmr (shared-deref tsh)])
                                                     (var [ip : RtIdxPlan (rt-idx-plan-empty)])
                                                     (rt-analyze-index-preds! env fpsub npu tmr fi-alias fi-not-idx fi-idx-by #f ip)
                                                     (when (field ip use-index)
                                                       (let ([islot (field ip index-slot)])
                                                         (with-view ([es all-idxs -> entries])
                                                           (let ([eiid (vec-with-ref es (zext u64 islot)
                                                                         (lambda ([im-sh : (Ref (Shared SqlIndex))])
                                                                           (let-view ([im (shared-deref im-sh)])
                                                                             (field im engine-idx-id)))
                                                                         -1)])
                                                             (when (>= eiid 0)
                                                               (mut-set! osec #t)
                                                               (mut-set! oac (field ip all-conj-covered))
                                                               (mut-set! oie (field ip empty-range))
                                                               (mut-set! oiid (zext u32 eiid))
                                                               (mut-set! olo (replace-field! ip lo (bytes-empty)))
                                                               (mut-set! ohi (replace-field! ip hi (bytes-empty)))))))))]
                                                  [(TmNone) (void)])))))
                                        (when has-outer (rt-env-pop-outer-scope! env))
                                        (if (!= (field env err) RT_SQLITE_OK) 1 0)))]
                                 [(ExSetError code msg mn) (rt-exec-set-error-slice! env code msg mn)]
                                 [(ExGetRow t r out-b) (rt-env-get-row! env t r out-b)]
                                 [(ExIdxFirst iid lo hi orid) (rt-env-idx-first! env iid lo hi orid)]
                                 [(ExIdxKeysBatch iid lo hi off lim orids)
                                  (rt-env-idx-keys-batch! env iid lo hi off lim orids)]
                                 [(ExIdxScanRowsOffset iid t lo hi off lim orids ovals)
                                  (rt-env-idx-scan-rows-offset! env without iid t lo hi off lim orids ovals)]
                                 [(ExTableScanOffset t lo hi off lim orids ovals)
                                  (rt-env-table-scan-offset! env without t lo hi off lim orids ovals)])))))))))))
    (with-view #:mut ([ec env -> exists-cache]) (swap! ex-box ec))
    rc))
