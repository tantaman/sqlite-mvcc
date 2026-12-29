#lang bedrock

;; 0-Unsafe Query Execution Engine: Base/Ordered/Direct/Pipeline/Aggregate/CTE/Join/
;; SELECT/Volcano/EXPLAIN/TVF/AS-OF Runtime (`sqlite/rt-query.rkt`).
;;
;; Replaces `ranges.brk`, `projection.brk`, `direct.brk`, `pipeline.brk`,
;; `aggregate.brk`, `cte.brk`, `join.brk`, `scans.brk`, `stream.brk`,
;; `select.brk`, `explain.brk` (query part), and TVF/`AS OF` in `branch.brk`.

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
         "../runtime/volcano-expr.rkt"
         "../runtime/volcano.rkt"
         "../runtime/aggregate-scan.rkt"
         "../grammar/sql-lexer-safe.rkt"
         "../grammar/sql-parser-ast.rkt"
         "../common/sql-text.rkt"
         "../common/sql-cell.rkt"
         "../sql-core/sql-eval.rkt"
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
         "../sql-core/sql-prepare.rkt"
         (only-in "../sql-core/sql-resolve.rkt" LacksColumn)
         "../sql-core/sql-parameters.rkt"
         (only-in "../sql-exec/sql-pragma.rkt"
                  sql-pragma-set-cols!
                  sql-master-init-cols!
                  sql-master-push-table!
                  sql-master-push-schema-objs!)
         "../sql-plan/sql-cte.rkt"
         "../sql-plan/sql-cte-plan.rkt"
         "../sql-exec/sql-cte-exec.rkt"
         "../sql-core/sql-scope.rkt"
         "../sql-core/sql-key-buffer.rkt"
         "../sql-core/sql-range.rkt"
         "../sql-core/sql-join.rkt"
         "../sql-core/sql-join-scratch.rkt"
         "../sql-core/sql-hash-join.rkt"
         "../sql-core/sql-plan-expr.rkt"
         (only-in "../sql-core/sql-in.rkt" SqlInSet sql-in-new sql-in-add!)
         "../sql-core/sql-plan-columns.rkt"
         "../sql-plan/sql-plan-source.rkt"
         "../sql-plan/sql-plan-predicate.rkt"
         "../sql-plan/sql-plan-index.rkt"
         "../sql-plan/sql-plan-probe.rkt"
         "../sql-plan/sql-plan-or.rkt"
         "../sql-plan/sql-plan-order.rkt"
         "../sql-plan/sql-plan-scan.rkt"
         "../sql-plan/sql-plan-base.rkt"
         "../sql-plan/sql-plan-ordered.rkt"
         "../sql-plan/sql-plan-graph.rkt"
         "../sql-plan/sql-plan-pipeline.rkt"
         "../sql-plan/sql-plan-join.rkt"
         "../sql-plan/sql-plan-steps.rkt"
         "../sql-plan/sql-plan-bind.rkt"
         "../sql-plan/sql-plan-exists.rkt"
         "../sql-core/sql-plan.rkt"
         "../sql-core/sql-stream.rkt"
         "../sql-plan/sql-volcano-plan.rkt"
         "../sql-plan/sql-volcano-compile.rkt"
         "../sql-exec/sql-read-scan.rkt"
         "../sql-exec/sql-exec-cache.rkt"
         "../sql-exec/sql-expr-eval.rkt"
         "../sql-exec/sql-scan-exec.rkt"
         "../sql-exec/sql-exec-scans.rkt"
         "../sql-core/sql-aggregate.rkt"
         "../sql-core/sql-aggregate-plan.rkt"
         "../sql-core/sql-aggregate-scan.rkt"
         "../sql-core/sql-aggregate-product.rkt"
         "../sql-core/sql-aggregate-expressions.rkt"
         "../sql-core/sql-aggregate-callbacks.rkt"
         "../sql-exec/sql-agg-exec.rkt"
         "../sql-exec/sql-exists.rkt"
         "../sql-search/sql-search-engine.rkt"
         "../sql-search/sql-search-sql.rkt"
         "../sql-exec/sql-select-exec.rkt"
         "../sql-exec/sql-explain.rkt"
         "../sql-branch/sql-branch-merge.rkt"
         "../sql-exec/sql-control-plane.rkt"
         "sql-library.rkt"
         (only-in "../sql-core/sql-rich-types.rkt"
                  SUBTYPE_ENUM RichEnumLookup RichEnumFindByName RichEnumGetInfo
                  rich-val-is-array? rich-array-read-count rich-array-decode-one!)
         (only-in "../json/ext-json.rkt" json-each! JsonCheckInterrupt)
         "rt-ffi.rkt"
         "rt-types.rkt"
         "rt-shared-db.rkt"
         "rt-conn.rkt"
         "rt-udf.rkt"
         "rt-eval.rkt")

(provide
  ;; Reusable helpers for `rt-dml-ddl.rkt`, `rt-admin.rkt`, `rt-stmt.rkt`
  rt-cstr-or-bytes-view
  rt-opt-cstr-view
  rt-conn-interrupt-ptr
  rt-empty-cols
  rt-empty-rows
  rt-dummy-expr
  rt-make-col-expr
  rt-fill-table-cols!
  rt-select-core-has-custom-agg?
  rt-env-cp-lookup-col!
  rt-env-cp-lookup-kcol!

  ;; Base scans, master, TVF & AS OF materializers
  rt-materialize-sqlite-master-ex!
  rt-materialize-tvf!
  rt-materialize-as-of-table!
  rt-scan-base-table-ex!
  rt-scan-base-table!

  ;; Specialized & general SELECT / CTE / Join execution
  rt-exec-view-source!
  rt-exec-cached-pipe-plan!
  rt-cte-build-scope!
  rt-exec-select-core-ex!
  rt-exec-select-core!
  rt-exec-select-stmt-with-cache!
  rt-exec-select-stmt!

  ;; Volcano streaming lifecycle
  rt-volcano-plan-close!
  rt-volcano-rebind-range!
  rt-volcano-try-open-select!
  rt-volcano-plan-step!
  rt-volcano-plan-step-hot!

  ;; EXPLAIN & EXPLAIN QUERY PLAN
  rt-exec-explain!
  rt-exec-explain-qp!)

;; ============================================================================
;; 1. Common Helpers, Projection Owner & Shared Effect Dispatchers
;; ============================================================================

(define-fn (rt-empty-cols) -> SqlResultColumns #:inline always
  (SqlResultColumns (vec-into-boxed-slice (vec-new #:types (SqlResultColumn)))))

(define-view (rt-borrow-opt-sdb [s : (Ref OptSharedDb)]) -> [r : (Ref OptSharedDb)] (yield s))
(define-view (rt-borrow-opt-cat [c : (Ref OptCatalogSnap)]) -> [r : (Ref OptCatalogSnap)] (yield c))
(define-view (rt-borrow-opt-rs  [s : (Ref OptSharedRs)]) -> [r : (Ref OptSharedRs)] (yield s))
(define-view (rt-opt-rs-rows-view [opt : (Ref OptSharedRs)] [fb : (Ref SqlResultRows)])
  -> [r : (Ref SqlResultRows)]
  (match opt
    [(RsSome sh) (let-view ([rs (shared-deref sh)]) (with-view ([rws rs -> rows]) (yield rws)))]
    [(RsNone) (yield fb)]))

(define-view (rt-cstr-or-bytes-view [c : (Ref CString)] [fb : (Ref Bytes)])
  -> ([s : (Ref (Slice u8 n))] [n : u64])
  (if (cstring-null? c)
      (let-view ([(bs bn) (bytes-slice fb)]) (yield bs bn))
      (let-view ([(cs cn) (cstring-view c)]) (yield cs cn))))

(define-view (rt-opt-cstr-view [has : bool] [c : (Ref CString)] [fb : (Ref Bytes)])
  -> ([s : (Ref (Slice u8 n))] [n : u64])
  (if (and has (not (cstring-null? c)))
      (let-view ([(cs cn) (cstring-view c)]) (yield cs cn))
      (let-view ([(bs bn) (bytes-slice fb)]) (yield bs bn))))

(define-view (rt-pushed-at-view [pvs : (Ref (Slice (Vec RtExprRef) pn))] [pn : u64]
                                [idx : u64] [emp : (Ref (Vec RtExprRef))])
  -> ([s : (Ref (Slice RtExprRef m))] [m : u64])
  (if (< idx pn)
      (let-view ([pv (slice-at pvs idx)])
        (let-view ([(ps m) (vec-slice pv)]) (yield ps m)))
      (let-view ([(ps m) (vec-slice emp)]) (yield ps m))))

(define-fn (rt-col-affinity [tcs : (Ref (Vec SqlField))] [ci : i32]) -> u8
  (if (< ci 0)
      AFF_NONE
      (let-view ([(cs cn) (vec-slice tcs)])
        (let ([cu (zext u64 ci)])
          (if (< cu cn)
              (let-view ([f (slice-at cs cu)]) (field f affinity))
              AFF_NONE)))))

(define-fn (rt-empty-rows) -> SqlResultRows #:inline always
  (SqlResultRows (vec-new #:types (SqlResultRow))))

(define-fn (rt-collect-conjuncts-arr! [e : (Ref SqlExpr)]
                                      [out : (Mut (Slice RtExprRef max-n))] [max-n : u64]
                                      [cnt : (Mut i32)]) -> bool
  (var [v : (Vec RtExprRef) (vec-with-cap #:types (RtExprRef) max-n)])
  (let ([ok (rt-collect-conjuncts-fixed! e v max-n)])
    (let-view ([(xs xn) (vec-slice v)])
      (let ([k (min xn max-n)])
        (for-index ([i k]) (slice-set! out i (slice-ref xs i)))
        (mut-set! cnt (trunc i32 k))))
    ok))

(define-fn (rt-dummy-expr) -> SqlExpr
  (SqlExpr
    (vec-into-boxed-slice (vec-new #:types ((OptionalBox SqlExpr))))
    (vec-into-boxed-slice (vec-new #:types ((OptionalBox SqlExpr))))
    (vec-into-boxed-slice (vec-new #:types ((OptionalBox SqlExpr))))
    0 #f (sql-null-cell) 0 (cstring-null) (cstring-null) 0 #f #f #f 0 0
    (box-empty #:types (SqlExpr)) (box-empty #:types (SqlExpr)) (box-empty #:types (SqlExpr))
    (box-empty #:types (SqlSelect)) (box-empty #:types (SqlWindow))
    (cstring-null) (ExprFacts 0 #f #f #f 0 0 0 0) 0 0 0 0 0 0 0 0 (sql-null-cell)))

(define-fn (rt-make-col-expr [tbl : CString] [col : CString]) -> SqlExpr
  (SqlExpr
    (vec-into-boxed-slice (vec-new #:types ((OptionalBox SqlExpr))))
    (vec-into-boxed-slice (vec-new #:types ((OptionalBox SqlExpr))))
    (vec-into-boxed-slice (vec-new #:types ((OptionalBox SqlExpr))))
    EXPR_COL #f (sql-null-cell) 0 tbl col 0 #f #f #f 0 0
    (box-empty #:types (SqlExpr)) (box-empty #:types (SqlExpr)) (box-empty #:types (SqlExpr))
    (box-empty #:types (SqlSelect)) (box-empty #:types (SqlWindow))
    (cstring-null) (ExprFacts 0 #f #f #f 0 0 0 0) 0 0 0 0 0 0 0 0 (sql-null-cell)))

(define-fn (rt-cstr-ci-eq-lit? [c : (Ref CString)] [lit : Bytes]) -> bool
  (if (cstring-null? c)
      #f
      (let-view ([(cs cn) (cstring-view c)] [(ls ln) (bytes-slice lit)])
        (and (= cn ln) (= (slice-cmp-nocase cs ls cn) 0)))))

(define-fn (rt-cstr-ci-eq? [a : (Ref CString)] [b : (Ref CString)]) -> bool
  (and (not (cstring-null? a)) (not (cstring-null? b))
       (let-view ([(sa na) (cstring-view a)] [(sb nb) (cstring-view b)])
         (and (= na nb) (= (slice-cmp-nocase sa sb na) 0)))))

(define-fn (rt-bytes-ci-eq-cstr? [b : (Ref Bytes)] [c : (Ref CString)]) -> bool
  (if (cstring-null? c)
      #f
      (let ([lb (rt-bytes-cstr-len b)])
        (let-view ([(bs bn) (bytes-slice b)] [(cs cn) (cstring-view c)])
          (and (= lb cn) (<= lb bn)
               (let-view ([sub (sub-slice bs 0 lb)])
                 (= (slice-cmp-nocase sub cs lb) 0)))))))

(define-fn (rt-sdb-id [sdb : (Ref OptSharedDb)]) -> u64 #:inline always
  (match sdb
    [(SdbSome sh) (let-view ([s (shared-deref sh)]) (field s id))]
    [(SdbNone) 0]))

(define-fn (rt-q-cat-some? [c : (Ref OptCatalogSnap)]) -> bool #:inline always
  (match c [(CatSome _) #t] [(CatNone) #f]))

(define-fn (rt-q-sdb-none? [s : (Ref OptSharedDb)]) -> bool #:inline always
  (match s [(SdbSome _) #f] [(SdbNone) #t]))

(define-fn (rt-q-cat-id [c : (Ref OptCatalogSnap)]) -> u64 #:inline always
  (match c [(CatSome sh) (let-view ([cs (shared-deref sh)]) (rt-ref-id cs))] [(CatNone) 0]))

(define-fn (rt-q-rs-clone [r : (Ref OptSharedRs)]) -> OptSharedRs #:inline always
  (match r [(RsSome sh) (RsSome (shared-clone sh))] [(RsNone) (RsNone)]))

(define-fn (rt-conn-has-extra-dbs? [dbh : u64]) -> bool
  (if (= dbh 0)
      #f
      (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
        (and (> xn 0)
             (let-view ([db (slice-at xs 0)])
               (or (with-view ([tb db -> temp-db]) (not (box-empty? tb)))
                   (with-view ([att db -> attached]) (> (vec-len att) 0))))))))

(define-fn (rt-conn-has-progress? [dbh : u64]) -> bool
  (if (= dbh 0)
      #f
      (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
        (and (> xn 0)
             (let-view ([db (slice-at xs 0)])
               (with-view ([ph db -> progress-hook]) (rt-progress-present? ph)))))))

(define-fn (rt-conn-has-udfs? [dbh : u64]) -> bool
  (if (= dbh 0)
      #f
      (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
        (and (> xn 0)
             (let-view ([db (slice-at xs 0)])
               (with-view ([u db -> udfs])
                 (with-view ([es u -> entries]) (> (vec-len es) 0))))))))

(define-fn (rt-conn-has-tx-cat? [dbh : u64]) -> bool
  (if (= dbh 0)
      #f
      (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
        (and (> xn 0)
             (let-view ([db (slice-at xs 0)])
               (with-view ([tc db -> tx-cat])
                 (match tc [(CatSome _) #t] [(CatNone) #f])))))))

(define-fn (rt-conn-cached-cat-id-matches? [dbh : u64] [my-id : u64]
                                           [out-gen : (Mut u64)]) -> bool
  (mut-set! out-gen 0)
  (when (= dbh 0) (return #f))
  (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
    (and (> xn 0)
         (let-view ([db (slice-at xs 0)])
           (with-view ([cc db -> cached-cat])
             (match cc
               [(CatNone) #f]
               [(CatSome ccsh)
                (let ([cid (let-view ([c (shared-deref ccsh)]) (rt-ref-id c))])
                  (if (= my-id cid)
                      (begin (mut-set! out-gen (field db cached-gen)) #t)
                      #f))]))))))

(define-fn (rt-conn-cached-cat-matches? [dbh : u64] [cat-opt : (Ref OptCatalogSnap)]
                                        [out-gen : (Mut u64)]) -> bool
  (mut-set! out-gen 0)
  (when (= dbh 0) (return #f))
  (match cat-opt
    [(CatNone) #f]
    [(CatSome csh)
     (let ([my-id (let-view ([c (shared-deref csh)]) (rt-ref-id c))])
       (rt-conn-cached-cat-id-matches? dbh my-id out-gen))]))

(define-fn (rt-conn-interrupt-ptr [dbh : u64]) -> (Ptr u8)
  (if (= dbh 0)
      (rt-null-ptr)
      (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
        (if (= xn 0)
            (rt-null-ptr)
            (let-view ([db (slice-at xs 0)])
              (with-view ([ia db -> interrupted])
                (rt-atomic-u64-ptr ia)))))))

(define-fn (rt-select-core-has-custom-agg? [dbh : u64] [c : (Ref SqlCore)]
                                           [order-by : (Ref (Slice SqlTerm on))] [on : u64]) -> bool
  (when (= dbh 0) (return #f))
  (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
    (and (> xn 0)
         (let-view ([db (slice-at xs 0)])
           (with-view ([u db -> udfs])
             (and (with-view ([es u -> entries]) (> (vec-len es) 0))
                  (sql-custom-aggregates? u c order-by on)))))))

(define-fn (rt-fill-table-cols! [dbh : u64] [tm : (Ref SqlTable)] [alias : (Ref CString)]
                                [add-hr : bool] [out : (Mut SqlResultColumns)]) -> u64
  (let* ([nc (with-view ([f tm -> cols]) (vec-len f))]
         [hr (and add-hr (= (field (field tm layout) without-rowid) 0))]
         [tot (+ nc (if hr 1 0))]
         [lbl (rt-table-label-cstr tm alias)]
         [emp-cl (sql-collations)])
    (sql-columns-init! out tot)
    (let-view ([colls (rt-opt-colls-view dbh emp-cl)])
      (with-view #:mut ([vs out -> values])
        (let-view #:mut ([(cs cn) (boxed-slice-mut-view vs)])
          (if (not (cstring-null? lbl))
              (let-view ([(ls ln) (cstring-view lbl)])
                (ignore (sql-columns-table! cs cn 0 tm ls ln hr colls)))
              (let ([eb (bytes-empty)])
                (let-view ([(es _en) (bytes-slice eb)])
                  (let-view ([e0 (sub-slice es 0 0)])
                    (ignore (sql-columns-table! cs cn 0 tm e0 0 hr colls)))))))))
    tot))

;; Checked projection owner (0-unsafe, zero-copy `SqlProjected` view via `rt-proj-cols-view`)
(define-struct RtBoundProj
  [cols     : (Vec RtProjColRaw)]
  [stars    : (Vec SqlExpr)]
  [direct   : (Vec i32)]
  [fallback : CString])

(define-fn (rt-bound-proj-empty) -> RtBoundProj
  (RtBoundProj (vec-new #:types (RtProjColRaw))
               (vec-new #:types (SqlExpr))
               (vec-new #:types (i32))
               (cstring-null)))

(define-fn (rt-bind-projection! [env : (Mut RtExecEnv)]
                                [sc-cols : (Ref (Slice SqlResultColumn nsc))] [nsc : u64]
                                [has-rowid : bool]
                                [items : (Ref (Slice SqlItem ni))] [ni : u64]
                                [require-expr : bool] [direct : bool] [diagnose : bool]
                                [out : (Mut RtBoundProj)]) -> i32
  (mut-set! out (rt-bound-proj-empty))
  (var [n : i32 (trunc i32 ni)])
  (var [explicit : i32 0])
  (var [has-m : bool #f])
  (var [bad-item : i32 -1])
  (var [m : SqlProjection (sql-projection 0 0 #f)])
  (let ([prc (sql-volcano-projection-plan! sc-cols nsc has-rowid items ni require-expr direct
                                           n explicit has-m bad-item m)])
    (when (= prc 0) (return 0))
    (when (< prc 0)
      (when diagnose
        (if (= prc -1)
            (let ([msg (bytes-lit "no such table: ")])
              (when (>= bad-item 0)
                (let ([biu (zext u64 bad-item)])
                  (when (< biu ni)
                    (let-view ([bi (slice-at items biu)])
                      (with-view ([st bi -> star-tbl])
                        (unless (cstring-null? st)
                          (let-view ([(ss sn) (cstring-view st)])
                            (bytes-append-slice! msg ss sn))))))))
              (rt-exec-set-error! env RT_SQLITE_ERROR msg))
            (rt-exec-set-error! env RT_SQLITE_TOOBIG (bytes-lit "too many columns in result set"))))
      (return -1))
    (let* ([nu : u64 (if (> n 0) (zext u64 n) 0)]
           [n-stars : u64 (if (> n explicit) (zext u64 (- n explicit)) 0)]
           [emp-c (vec-new #:types (SqlResultColumn))])
      (var [slots : (Vec SqlProjectionSlot) (vec-with-cap #:types (SqlProjectionSlot) nu)])
      (var [stars : (Vec SqlExpr) (vec-with-cap #:types (SqlExpr) n-stars)])
      (var [dir-v : (Vec i32) (vec-with-cap #:types (i32) (if direct nu 0))])
      (for-index ([i nu])
        (var [slot : SqlProjectionSlot (SqlProjectionSlot (trunc i32 i) -1 -1)])
        (when (and has-m (not (sql-projection-slot! m i slot)))
          (rt-exec-set-error! env RT_SQLITE_CORRUPT (bytes-lit "invalid projection slot"))
          (return -1))
        (vec-push! slots slot)
        (when direct (vec-push! dir-v (field slot direct)))
        (when (>= (field slot source) 0)
          (let ([si (zext u64 (field slot source))])
            (if (< si nsc)
                (let-view ([src (slice-at sc-cols si)])
                  (with-view ([st src -> table] [sn src -> name])
                    (let ([tbl-c (cstring-clone st)]
                          [col-c (if (cstring-null? sn)
                                     (let ([eb (bytes-lit "")])
                                       (let-view ([(es en) (bytes-slice eb)]) (cstring-copy es en)))
                                     (cstring-clone sn))])
                      (vec-push! stars (rt-make-col-expr tbl-c col-c)))))
                (vec-push! stars (rt-make-col-expr (cstring-null) (cstring-null)))))))
      (let ([fb (let ([cb (bytes-lit "column")]) (let-view ([(bs bn) (bytes-slice cb)]) (cstring-copy bs bn)))])
        (var [cols : (Vec RtProjColRaw) (vec-with-cap #:types (RtProjColRaw) nu)])
        (var [star-i : u64 0])
        (let-view ([(sls sln) (vec-slice slots)] [(sts stn) (vec-slice stars)] [(ec ecn) (vec-slice emp-c)])
          (for-index ([i sln])
            (let ([slot (slice-ref sls i)])
              (if (>= (field slot source) 0)
                  (let ([si (zext u64 (field slot source))]
                        [sti star-i])
                    (if (and (< si nsc) (< sti stn))
                        (let-view ([src (slice-at sc-cols si)] [ce (slice-at sts sti)])
                          (with-view ([cc ce -> col])
                            (vec-push! cols (rt-proj-col-from-expr ce cc (field src affinity) (field src collation)))))
                        (vec-push! cols (rt-proj-col-null fb 0 0)))
                    (set! star-i (+ star-i 1)))
                  (let ([ii (if (>= (field slot item) 0) (zext u64 (field slot item)) ni)])
                    (if (< ii ni)
                        (let-view ([it (slice-at items ii)])
                          (with-view ([ex it -> expr] [al it -> alias])
                            (let-view ([(es en) (optional-box-view ex)])
                              (var [aff : u8 0])
                              (var [coll : u8 0])
                              (var [cstr : i32 0])
                              (when (> en 0)
                                (let-view ([e0 (slice-at es 0)])
                                  (set! aff (rt-expr-affinity env e0 #t sc-cols nsc has-rowid 0 #f ec ecn #f))
                                  (set! coll (rt-expr-collation-strength env e0 #t sc-cols nsc has-rowid 0 #f ec ecn #f cstr))))
                              (if (> en 0)
                                  (let-view ([e0 (slice-at es 0)])
                                    (cond
                                      [(not (cstring-null? al))
                                       (vec-push! cols (rt-proj-col-from-expr e0 al aff coll))]
                                      [(and (= (field e0 kind) EXPR_COL) (with-view ([ec2 e0 -> col]) (not (cstring-null? ec2))))
                                       (with-view ([ec2 e0 -> col])
                                         (vec-push! cols (rt-proj-col-from-expr e0 ec2 aff coll)))]
                                      [(with-view ([rs e0 -> raw-sql]) (not (cstring-null? rs)))
                                       (with-view ([rs e0 -> raw-sql])
                                         (vec-push! cols (rt-proj-col-from-expr e0 rs aff coll)))]
                                      [else
                                       (vec-push! cols (rt-proj-col-from-expr e0 fb aff coll))]))
                                  (if (not (cstring-null? al))
                                      (vec-push! cols (rt-proj-col-null al aff coll))
                                      (vec-push! cols (rt-proj-col-null fb aff coll)))))))
                        (vec-push! cols (rt-proj-col-null fb 0 0))))))))
        (mut-set! out (RtBoundProj cols stars dir-v fb))
        n))))

(define-fn (rt-projection-result-cols! [proj : (Ref RtBoundProj)]
                                       [out : (Mut SqlResultColumns)]) -> Unit
  (with-view ([cv proj -> cols])
    (let-view ([(ps pn) (vec-slice cv)])
      (let-view ([prs (rt-proj-cols-view ps pn)])
        (sql-columns-init! out pn)
        (let ([eb (bytes-empty)])
          (with-view #:mut ([ov out -> values])
            (let-view #:mut ([(ds dn) (boxed-slice-mut-view ov)])
              (let-view ([(es _en) (bytes-slice eb)])
                (let-view ([e0 (sub-slice es 0 0)])
                  (for-index ([i pn])
                    (let-view ([p (slice-at prs i)])
                      (with-view ([nm p -> name])
                        (if (not (cstring-null? nm))
                            (let-view ([(ns nn) (cstring-view nm)])
                              (ignore (sql-column-set! ds dn i e0 0 #f ns nn #t
                                                       (field p affinity) (field p collation) #f #f)))
                            (ignore (sql-column-set! ds dn i e0 0 #f e0 0 #f
                                                     (field p affinity) (field p collation) #f #f)))))))))))))))

;; Unified MVCC column lookup helpers for `CpLookupColumn` / `CpLookupKColumn`
(define-fn (rt-env-cp-lookup-col! [env : (Mut RtExecEnv)] [spec : SqlColumn] [rid : i64]
                                  [out : (Mut SqlAggResult)]) -> i32
  (if (rt-env-has-tx? env)
      (rt-env-with-tx! env (lambda ([tx : (Mut TxState)]) (sql-tx-column! tx spec rid out)) -1)
      (match (rt-env-sdb-clone env)
        [(SdbNone) -1]
        [(SdbSome ssh)
         (let-view ([sdb (shared-deref ssh)])
           (with-view ([eng sdb -> engine])
             (if (db-engine-is-object? eng)
                 (sql-engine-column! eng spec rid out)
                 (sql-engine-column-nonobj! eng spec rid out))))])))

(define-fn (rt-env-cp-lookup-kcol! [env : (Mut RtExecEnv)] [spec : SqlColumn] [tid : u32]
                                   [pk : (Ref (Slice u8 n))] [n : u64]
                                   [out : (Mut SqlAggResult)]) -> i32
  (if (rt-env-has-tx? env)
      (rt-env-with-tx! env
        (lambda ([tx : (Mut TxState)])
          (let ([cid (tx-table-clustered-idx tx tid)])
            (if (< cid 0) -1 (sql-tx-kcolumn! tx spec (zext u32 cid) pk n out))))
        -1)
      (match (rt-env-sdb-clone env)
        [(SdbNone) -1]
        [(SdbSome ssh)
         (let-view ([sdb (shared-deref ssh)])
           (with-view ([eng sdb -> engine])
             (let ([cid (db-engine-table-clustered-idx eng tid)])
               (if (< cid 0)
                   -1
                   (if (db-engine-is-object? eng)
                       (sql-engine-kcolumn! eng spec (zext u32 cid) pk n out)
                       (sql-engine-kcolumn-nonobj! eng spec (zext u32 cid) pk n out))))))])))

(define-fn (rt-env-idx-collect! [env : (Mut RtExecEnv)] [iid : u32] [tid : u32]
                                [has-rowid : bool] [cid : i32]
                                [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                                [keys : (Mut (Vec i64))] [vals : (Mut (Vec Bytes))]) -> i32
  (if (rt-env-has-tx? env)
      (rt-env-with-tx! env
        (lambda ([tx : (Mut TxState)])
          (var [ok : bool #t])
          (if (not has-rowid)
              (if (< cid 0)
                  (set! ok #f)
                  (let ([cid-u (zext u32 cid)])
                    (handle
                      (if (= iid cid-u)
                          (handle (tx-idx-scan-kv-span tx cid-u lo hi)
                            [(KEmitKvSpan _kb _ko _kl buf off len)
                             (let ([cp (bytes-empty)])
                               (let-view ([(bs bn) (bytes-slice buf)])
                                 (when (and (<= off bn) (<= len (- bn off)))
                                   (let-view ([sub (sub-slice bs off len)]) (bytes-append-slice! cp sub len))))
                               (vec-push! keys 0) (vec-push! vals cp))])
                          (handle (tx-idx-scan-clustered-rows-span tx iid cid-u lo hi)
                            [(KEmitKvSpan _kb _ko _kl buf off len)
                             (let ([cp (bytes-empty)])
                               (let-view ([(bs bn) (bytes-slice buf)])
                                 (when (and (<= off bn) (<= len (- bn off)))
                                   (let-view ([sub (sub-slice bs off len)]) (bytes-append-slice! cp sub len))))
                               (vec-push! keys 0) (vec-push! vals cp))]))
                      [(TableNotFound) (set! ok #f)])))
              (handle
                (handle (tx-idx-scan-rows-span tx iid tid lo hi #f)
                  [(EmitKvSpan k buf off len)
                   (let ([cp (bytes-empty)])
                     (let-view ([(bs bn) (bytes-slice buf)])
                       (when (and (<= off bn) (<= len (- bn off)))
                         (let-view ([sub (sub-slice bs off len)]) (bytes-append-slice! cp sub len))))
                     (vec-push! keys k) (vec-push! vals cp))])
                [(TableNotFound) (set! ok #f)]))
          (if ok 0 -1))
        -1)
      (match (rt-env-sdb-clone env)
        [(SdbNone) -1]
        [(SdbSome ssh)
         (let-view ([sdb (shared-deref ssh)])
           (with-view ([eng sdb -> engine])
             (var [ok : bool #t])
             (if (not has-rowid)
                 (if (< cid 0)
                     (set! ok #f)
                     (let ([cid-u (zext u32 cid)])
                       (handle
                         (if (= iid cid-u)
                             (handle (db-engine-idx-scan-kv-span-fast eng cid-u lo hi)
                               [(KEmitKvSpan _kb _ko _kl buf off len)
                                (let ([cp (bytes-empty)])
                                  (let-view ([(bs bn) (bytes-slice buf)])
                                    (when (and (<= off bn) (<= len (- bn off)))
                                      (let-view ([sub (sub-slice bs off len)]) (bytes-append-slice! cp sub len))))
                                  (vec-push! keys 0) (vec-push! vals cp))])
                             (handle (db-engine-idx-scan-clustered-rows-span-fast eng iid cid-u lo hi)
                               [(KEmitKvSpan _kb _ko _kl buf off len)
                                (let ([cp (bytes-empty)])
                                  (let-view ([(bs bn) (bytes-slice buf)])
                                    (when (and (<= off bn) (<= len (- bn off)))
                                      (let-view ([sub (sub-slice bs off len)]) (bytes-append-slice! cp sub len))))
                                  (vec-push! keys 0) (vec-push! vals cp))]))
                         [(TableNotFound) (set! ok #f)])))
                 (handle
                   (handle (db-engine-idx-scan-rows-span-fast eng iid tid lo hi)
                     [(EmitKvSpan k buf off len)
                      (let ([cp (bytes-empty)])
                        (let-view ([(bs bn) (bytes-slice buf)])
                          (when (and (<= off bn) (<= len (- bn off)))
                            (let-view ([sub (sub-slice bs off len)]) (bytes-append-slice! cp sub len))))
                        (vec-push! keys k) (vec-push! vals cp))])
                   [(TableNotFound) (set! ok #f)]))
             (if ok 0 -1)))])))

;; Unified 0-unsafe `Xs*` effect handlers for `sql-exec-scans.rkt`
(define-fn (rt-xs-eval-expr! [env : (Mut RtExecEnv)]
                             [all-cols : (Ref (Slice SqlResultColumn tot))] [tot : u64]
                             [col-off : i32] [ncols : i32]
                             [e : (Ref SqlExpr)] [rid : i64] [hr : bool]
                             [row : (Ref (Slice SqlResultCell nr))] [nr : u64]
                             [sid : u64] [out : (Mut SqlResultCell)]) -> bool
  #:effects (RtExecSubq)
  (let* ([off : u64 (if (>= col-off 0) (min (zext u64 col-off) tot) tot)]
         [nc  : u64 (if (> ncols 0) (min (zext u64 ncols) (- tot off)) 0)])
    (let-view ([csub (sub-slice all-cols off nc)])
      (rt-eval-expr! env e (> nc 0) csub nc #t row nr rid hr sid out)))
  (= (field env err) RT_SQLITE_OK))

(define-fn (rt-xs-eval-where! [env : (Mut RtExecEnv)]
                              [all-cols : (Ref (Slice SqlResultColumn tot))] [tot : u64]
                              [col-off : i32] [ncols : i32]
                              [e : (Ref SqlExpr)] [rid : i64] [hr : bool]
                              [row : (Ref (Slice SqlResultCell nr))] [nr : u64]
                              [sid : u64]) -> i32
  #:effects (RtExecSubq)
  (let* ([off : u64 (if (>= col-off 0) (min (zext u64 col-off) tot) tot)]
         [nc  : u64 (if (> ncols 0) (min (zext u64 ncols) (- tot off)) 0)]
         [ok  (let-view ([csub (sub-slice all-cols off nc)])
                (rt-eval-where-truthy! env e (> nc 0) csub nc #t row nr rid hr sid))])
    (if (!= (field env err) RT_SQLITE_OK) -1 ok)))

;; Zero-`RtExecSubq`, zero-`Suspend` `Xs*` handlers & expression-subquery scanners for
;; `with-epoch` zero-copy non-object scans in `sql-exec-scans.rkt`.
(define-fn (rt-xs-eval-expr-nosubq! [env : (Mut RtExecEnv)]
                                    [all-cols : (Ref (Slice SqlResultColumn tot))] [tot : u64]
                                    [col-off : i32] [ncols : i32]
                                    [e : (Ref SqlExpr)] [rid : i64] [hr : bool]
                                    [row : (Ref (Slice SqlResultCell nr))] [nr : u64]
                                    [sid : u64] [out : (Mut SqlResultCell)]) -> bool
  (let* ([off : u64 (if (>= col-off 0) (min (zext u64 col-off) tot) tot)]
         [nc  : u64 (if (> ncols 0) (min (zext u64 ncols) (- tot off)) 0)])
    (let-view ([csub (sub-slice all-cols off nc)])
      (rt-eval-expr-nosubq! env e (> nc 0) csub nc #t row nr rid hr sid out)))
  (= (field env err) RT_SQLITE_OK))

(define-fn (rt-xs-eval-where-nosubq! [env : (Mut RtExecEnv)]
                                     [all-cols : (Ref (Slice SqlResultColumn tot))] [tot : u64]
                                     [col-off : i32] [ncols : i32]
                                     [e : (Ref SqlExpr)] [rid : i64] [hr : bool]
                                     [row : (Ref (Slice SqlResultCell nr))] [nr : u64]
                                     [sid : u64]) -> i32
  (let* ([off : u64 (if (>= col-off 0) (min (zext u64 col-off) tot) tot)]
         [nc  : u64 (if (> ncols 0) (min (zext u64 ncols) (- tot off)) 0)]
         [ok  (let-view ([csub (sub-slice all-cols off nc)])
                (rt-eval-where-truthy-nosubq! env e (> nc 0) csub nc #t row nr rid hr sid))])
    (if (!= (field env err) RT_SQLITE_OK) -1 ok)))

(define-fn (rt-eng-cp-lookup-kcol-nonobj! [eng : (Ref DbEngine)] [spec : SqlColumn] [tid : u32]
                                          [pk : (Ref (Slice u8 n))] [n : u64]
                                          [out : (Mut SqlAggResult)]) -> i32
  (let ([cid (db-engine-table-clustered-idx-nonobj eng tid)])
    (if (< cid 0) -1 (sql-engine-kcolumn-nonobj! eng spec (zext u32 cid) pk n out))))

(define-fn (rt-expr-needs-full-eval? [e : (Ref SqlExpr)]) -> bool
  (when (field (field e facts) subquery) (return #t))
  (let ([k (field e kind)])
    (when (and (= k EXPR_FUNC)
               (= (field (field e facts) scalar-id) 0)
               (= (field (field e facts) extension-id) 0))
      (with-view ([fnm e -> col])
        (when (not (cstring-null? fnm))
          (let-view ([(ns nn) (cstring-view fnm)])
            (when (slice-match-ci ns nn
                    ["fts_match" #t] ["fts_bm25" #t] ["fts_rank" #t]
                    ["vec_match" #t] ["vec_rank" #t] ["vec_distance" #t]
                    [else #f])
              (return #t)))))))
  (when (with-view ([ab e -> a])
          (let-view ([(as an) (optional-box-view ab)])
            (and (> an 0) (let-view ([ea (slice-at as 0)]) (rt-expr-needs-full-eval? ea)))))
    (return #t))
  (when (with-view ([bb e -> b])
          (let-view ([(bs bn) (optional-box-view bb)])
            (and (> bn 0) (let-view ([eb (slice-at bs 0)]) (rt-expr-needs-full-eval? eb)))))
    (return #t))
  (when (with-view ([cb e -> c])
          (let-view ([(cs cn) (optional-box-view cb)])
            (and (> cn 0) (let-view ([ec (slice-at cs 0)]) (rt-expr-needs-full-eval? ec)))))
    (return #t))
  (when (with-view ([av e -> args])
          (let-view ([(as an) (boxed-slice-view av)])
            (rt-expr-opt-boxes-have-subq? as an)))
    (return #t))
  (when (with-view ([wv e -> whens])
          (let-view ([(ws wn) (boxed-slice-view wv)])
            (rt-expr-opt-boxes-have-subq? ws wn)))
    (return #t))
  (with-view ([tv e -> thens])
    (let-view ([(ts tn) (boxed-slice-view tv)])
      (rt-expr-opt-boxes-have-subq? ts tn))))

(define-fn (rt-expr-opt-boxes-have-subq? [preds : (Ref (Slice (OptionalBox SqlExpr) np))] [np : u64]) -> bool
  (for-index ([i np])
    (let-view ([pb (slice-at preds i)])
      (let-view ([(ps pn) (optional-box-view pb)])
        (when (and (> pn 0) (let-view ([e (slice-at ps 0)]) (rt-expr-needs-full-eval? e)))
          (return #t)))))
  #f)

(define-fn (rt-items-have-subq? [items : (Ref (Slice SqlItem ni))] [ni : u64]) -> bool
  (for-index ([i ni])
    (let-view ([it (slice-at items i)])
      (with-view ([eb it -> expr])
        (let-view ([(es en) (optional-box-view eb)])
          (when (and (> en 0) (let-view ([e (slice-at es 0)]) (rt-expr-needs-full-eval? e)))
            (return #t))))))
  #f)

(define-fn (rt-proj-cols-have-subq? [projs : (Ref (Slice SqlProjected np))] [np : u64]) -> bool
  (for-index ([i np])
    (let-view ([pr (slice-at projs i)])
      (with-view ([eb pr -> expr])
        (let-view ([(es en) (optional-box-view eb)])
          (when (and (> en 0) (let-view ([e (slice-at es 0)]) (rt-expr-needs-full-eval? e)))
            (return #t))))))
  #f)

(define-fn (rt-opt-sdb-is-nonobj? [sdb-opt : (Ref OptSharedDb)]) -> bool
  (match sdb-opt
    [(SdbNone) #f]
    [(SdbSome ssh)
     (let-view ([sdb (shared-deref ssh)])
       (with-view ([eng sdb -> engine])
         (not (db-engine-is-object? eng))))]))

(define-fn (rt-xs-bound-leaf! [env : (Ref RtExecEnv)]
                              [all-cols : (Ref (Slice SqlResultColumn tot))] [tot : u64]
                              [col-off : i32] [ncols : i32]
                              [e : (Ref SqlExpr)] [rid : i64] [hr : bool]
                              [row : (Ref (Slice SqlResultCell nr))] [nr : u64]
                              [sid : u64] [out : (Mut SqlResultCell)]) -> bool
  (let* ([off : u64 (if (>= col-off 0) (min (zext u64 col-off) tot) tot)]
         [nc  : u64 (if (> ncols 0) (min (zext u64 ncols) (- tot off)) 0)]
         [emp-c (vec-new #:types (SqlResultColumn))]
         [emp-r (vec-new #:types (SqlResultCell))])
    (let-view ([csub (sub-slice all-cols off nc)] [(ec ecn) (vec-slice emp-c)] [(er ern) (vec-slice emp-r)])
      (rt-bound-leaf! env e (> nc 0) csub nc #t row nr rid hr sid #f #f er ern 0 #f out))))

(define-fn (rt-xs-cmp-expr-aff [env : (Ref RtExecEnv)]
                               [all-cols : (Ref (Slice SqlResultColumn tot))] [tot : u64]
                               [col-off : i32] [ncols : i32]
                               [a : (Ref SqlResultCell)] [ea : (Ref SqlExpr)]
                               [b : (Ref SqlResultCell)] [eb : (Ref SqlExpr)]
                               [sid : u64]) -> i32
  (let* ([off : u64 (if (>= col-off 0) (min (zext u64 col-off) tot) tot)]
         [nc  : u64 (if (> ncols 0) (min (zext u64 ncols) (- tot off)) 0)]
         [emp-c (vec-new #:types (SqlResultColumn))])
    (let-view ([csub (sub-slice all-cols off nc)] [(ec ecn) (vec-slice emp-c)])
      (rt-cmp-with-expr-affinity env a ea b eb (> nc 0) csub nc #f sid #f ec ecn #f))))

;; Clone a `SqlResultRow` into an owned `SqlResultRow` (needed when temporarily binding `agg-results`/`win-results`).
(define-fn (rt-clone-result-row [r : (Ref SqlResultRow)]) -> SqlResultRow
  (with-view ([vs r -> values])
    (let-view ([(cs cn) (boxed-slice-view vs)])
      (let ([out (vec-with-cap #:types (SqlResultCell) cn)])
        (for-index ([i cn])
          (let-view ([c (slice-at cs i)])
            (vec-push! out (sql-cell-clone c))))
        (SqlResultRow (vec-into-boxed-slice out) (field r rowid) (field r has-rowid))))))

;; Unified 0-unsafe `SelEvalExpr` / `SelEvalWhere` / `SelExprMeta` / `SelBoundLeaf` handlers
(define-fn (rt-sel-eval-expr! [env : (Mut RtExecEnv)]
                              [agg-ids : (Ref (Slice u64 na))] [na : u64]
                              [win-ids : (Ref (Slice u64 nw))] [nw : u64]
                              [cols : (Ref SqlResultColumns)] [has-cols : bool] [col-hr : bool]
                              [has-row : bool] [row : (Ref (Slice SqlResultCell nr))] [nr : u64]
                              [rid : i64] [rhr : bool] [sid : u64]
                              [pcols : (Ref SqlResultColumns)] [has-pcols : bool] [pcol-hr : bool]
                              [has-prow : bool] [prow : (Ref (Slice SqlResultCell pnr))] [pnr : u64]
                              [prid : i64] [prhr : bool]
                              [agg-mode : i32] [agg-row : (Ref SqlResultRow)]
                              [has-win : bool] [win-row : (Ref SqlResultRow)]
                              [e : (Ref SqlExpr)] [out : (Mut SqlResultCell)]) -> i32
  #:effects (RtExecSubq)
  (var [saved-agg : (OptionalBox RtAggBinding) (box-empty #:types (RtAggBinding))])
  (var [saved-win : (OptionalBox RtAggBinding) (box-empty #:types (RtAggBinding))])
  (var [swapped-agg : bool #f])
  (var [swapped-win : bool #f])
  (cond
    [(= agg-mode 1)
     (with-view #:mut ([ag env -> agg-results]) (swap! saved-agg ag))
     (set! swapped-agg #t)]
    [(and (= agg-mode 2) (> na 0))
     (let ([iv (vec-with-cap #:types (u64) na)])
       (for-index ([i na]) (vec-push! iv (slice-ref agg-ids i)))
       (set! saved-agg (box-present (RtAggBinding iv (rt-clone-result-row agg-row))))
       (with-view #:mut ([ag env -> agg-results]) (swap! saved-agg ag))
       (set! swapped-agg #t))]
    [else (void)])
  (when (and has-win (> nw 0))
    (let ([iv (vec-with-cap #:types (u64) nw)])
      (for-index ([i nw]) (vec-push! iv (slice-ref win-ids i)))
      (set! saved-win (box-present (RtAggBinding iv (rt-clone-result-row win-row))))
      (with-view #:mut ([wn env -> win-results]) (swap! saved-win wn))
      (set! swapped-win #t)))
  (with-view ([cv cols -> values] [pv pcols -> values])
    (let-view ([(cs cn) (boxed-slice-view cv)] [(ps pn) (boxed-slice-view pv)])
      (rt-eval-expr-2! env e
        has-cols cs cn has-row row nr rid (if has-row rhr col-hr) sid
        has-pcols ps pn has-prow prow pnr prid (if has-prow prhr pcol-hr)
        out)))
  (when swapped-win
    (with-view #:mut ([wn env -> win-results]) (swap! saved-win wn)))
  (when swapped-agg
    (with-view #:mut ([ag env -> agg-results]) (swap! saved-agg ag)))
  (field env err))

(define-fn (rt-sel-eval-where! [env : (Mut RtExecEnv)]
                               [agg-ids : (Ref (Slice u64 na))] [na : u64]
                               [cols : (Ref SqlResultColumns)] [has-cols : bool] [col-hr : bool]
                               [has-row : bool] [row : (Ref (Slice SqlResultCell nr))] [nr : u64]
                               [rid : i64] [rhr : bool] [sid : u64]
                               [agg-mode : i32] [agg-row : (Ref SqlResultRow)]
                               [e : (Ref SqlExpr)]) -> i32
  #:effects (RtExecSubq)
  (var [saved-agg : (OptionalBox RtAggBinding) (box-empty #:types (RtAggBinding))])
  (var [swapped-agg : bool #f])
  (cond
    [(= agg-mode 1)
     (with-view #:mut ([ag env -> agg-results]) (swap! saved-agg ag))
     (set! swapped-agg #t)]
    [(and (= agg-mode 2) (> na 0))
     (let ([iv (vec-with-cap #:types (u64) na)])
       (for-index ([i na]) (vec-push! iv (slice-ref agg-ids i)))
       (set! saved-agg (box-present (RtAggBinding iv (rt-clone-result-row agg-row))))
       (with-view #:mut ([ag env -> agg-results]) (swap! saved-agg ag))
       (set! swapped-agg #t))]
    [else (void)])
  (let ([ok (with-view ([cv cols -> values])
              (let-view ([(cs cn) (boxed-slice-view cv)])
                (rt-eval-where-truthy! env e has-cols cs cn has-row row nr rid (if has-row rhr col-hr) sid)))])
    (when swapped-agg
      (with-view #:mut ([ag env -> agg-results]) (swap! saved-agg ag)))
    (if (!= (field env err) RT_SQLITE_OK) (- 0 (field env err)) ok)))

(define-fn (rt-sel-expr-meta! [env : (Ref RtExecEnv)]
                              [cols : (Ref SqlResultColumns)] [has-cols : bool] [col-hr : bool]
                              [pcols : (Ref SqlResultColumns)] [has-pcols : bool] [pcol-hr : bool]
                              [e : (Ref SqlExpr)]
                              [out-aff : (Mut u8)] [out-coll : (Mut u8)]) -> Unit
  (var [cstr : i32 0])
  (with-view ([cv cols -> values] [pv pcols -> values])
    (let-view ([(cs cn) (boxed-slice-view cv)] [(ps pn) (boxed-slice-view pv)])
      (mut-set! out-aff (rt-expr-affinity env e has-cols cs cn col-hr 0 has-pcols ps pn pcol-hr))
      (mut-set! out-coll (rt-expr-collation-strength env e has-cols cs cn col-hr 0 has-pcols ps pn pcol-hr cstr)))))

(define-fn (rt-sel-bound-leaf! [env : (Ref RtExecEnv)]
                               [cols : (Ref SqlResultColumns)] [has-cols : bool] [col-hr : bool]
                               [row : (Ref (Slice SqlResultCell nr))] [nr : u64]
                               [rid : i64] [rhr : bool] [sid : u64]
                               [e : (Ref SqlExpr)] [out : (Mut SqlResultCell)]) -> bool
  (let ([emp-c (vec-new #:types (SqlResultColumn))]
        [emp-r (vec-new #:types (SqlResultCell))])
    (with-view ([cv cols -> values])
      (let-view ([(cs cn) (boxed-slice-view cv)] [(ec ecn) (vec-slice emp-c)] [(er ern) (vec-slice emp-r)])
        (rt-bound-leaf! env e has-cols cs cn #t row nr rid (or rhr col-hr) sid #f #f er ern 0 #f out)))))

;; ============================================================================
;; 2. Effect-Powered Base & Ordered Plan Drivers (single-handle macros: 0 aliasing)
;; ============================================================================

(define-syntax (rt-with-base-plan! stx)
  (syntax-case stx ()
    [(_ env tm alias preds np req indexed-by (path ids cnt) body ...)
     #'(match (rt-env-cat-clone env)
         [(CatNone)
          (rt-exec-set-error! env RT_SQLITE_ERROR (bytes-lit "missing table schema"))
          (field env err)]
         [(CatSome bp-csh)
          (let ([bp-pars (shared-clone (field env params))]
                [bp-dbh (field env db-handle)]
                [bp-tid (zext u32 (field tm table-id))]
                [bp-has-ib (not (cstring-null? indexed-by))]
                [bp-emp-cl (sql-collations)]
                [bp-emp-b (bytes-empty)])
            (let-view ([bp-cat (shared-deref bp-csh)] [bp-pv (shared-deref bp-pars)]
                       [bp-colls (rt-opt-colls-view bp-dbh bp-emp-cl)]
                       [(bp-ibs bp-ibn) (rt-opt-cstr-view bp-has-ib indexed-by bp-emp-b)])
              (with-view ([bp-ixs bp-cat -> indexes] [bp-t tm -> owner])
                (let ([bp-lbl (rt-table-label-cstr bp-t alias)])
                  (let-view ([(bp-ps bp-pn) (vec-slice bp-pv)])
                    (let ([bp-ok
                           (let-view ([bp-pview (rt-predicates-view preds np bp-ps bp-pn bp-lbl bp-colls)])
                             (handle (sql-base! bp-pview bp-t bp-ixs req bp-ibs bp-ibn)
                               [(PlanHoisted child) (rt-plan-hoisted? env child)]
                               [(SourceOuterType child op) (rt-outer-operand-type! env child op)]
                               [(BoundValue child aff slab cell) (rt-bound-value-resolve! env #t bp-t child aff slab cell)]
                               [(PrimaryInteger expr value) (rt-primary-integer-resolve! env expr value)]
                               [(PrimaryRows lo hi) (rt-env-est-pk-range-rows env bp-tid lo hi)]
                               [(ProbeInfo child facts)
                                (with-view ([ec env -> exec-cache])
                                  (let-view ([(xs xn) (optional-box-view ec)])
                                    (if (= xn 0) #xffffffffffffffff
                                        (let-view ([c (slice-at xs 0)]) (sql-hoist-in-probe-info c (rt-ref-id child) facts)))))]
                               [(ProbeImport child probes aff)
                                (with-view ([ec env -> exec-cache])
                                  (let-view ([(xs xn) (optional-box-view ec)])
                                    (and (> xn 0)
                                         (let-view ([c (slice-at xs 0)]) (sql-hoist-in-probe-import! c (rt-ref-id child) probes aff)))))]
                               [(ReadIndexSample im stats) (rt-env-get-index-sample-stats! env im stats)]
                               [(IndexRows id lo hi) (rt-env-est-idx-range-rows env (zext u32 id) lo hi)]
                               [(TableRows) (rt-env-est-table-rows env tm)]
                               [(SqlCollate a ao an b bo bn cl) (rt-custom-collate-bytes a ao an b bo bn cl)]
                               [(BaseEmit path ids cnt) body ...]))])
                      (when (and (not bp-ok) (= (field env err) RT_SQLITE_OK))
                        (rt-exec-set-error! env RT_SQLITE_TOOBIG (bytes-lit "index key too large")))
                      (field env err)))))))])]))

(define-syntax (rt-with-ordered-plan! stx)
  (syntax-case stx ()
    [(_ env tm alias preds np keys req indexed-by
        ((lim off) lim-body ...)
        ((path low high ids cnt) emit-body ...))
     #'(match (rt-env-cat-clone env)
         [(CatNone) 0]
         [(CatSome op-csh)
          (let ([op-pars (shared-clone (field env params))]
                [op-dbh (field env db-handle)]
                [op-tid (zext u32 (field tm table-id))]
                [op-has-ib (not (cstring-null? indexed-by))]
                [op-emp-cl (sql-collations)]
                [op-emp-b (bytes-empty)])
            (let-view ([op-cat (shared-deref op-csh)] [op-pv (shared-deref op-pars)]
                       [op-colls (rt-opt-colls-view op-dbh op-emp-cl)]
                       [(op-ibs op-ibn) (rt-opt-cstr-view op-has-ib indexed-by op-emp-b)])
              (with-view ([op-ixs op-cat -> indexes] [op-t tm -> owner])
                (let ([op-lbl (rt-table-label-cstr op-t alias)])
                  (let-view ([(op-ps op-pn) (vec-slice op-pv)])
                    (let ([op-rc
                           (let-view ([op-pview (rt-predicates-view preds np op-ps op-pn op-lbl op-colls)])
                             (handle (sql-ordered! op-pview op-t op-ixs keys req op-ibs op-ibn)
                               [(PlanHoisted child) (rt-plan-hoisted? env child)]
                               [(SourceOuterType child op) (rt-outer-operand-type! env child op)]
                               [(BoundValue child aff slab cell) (rt-bound-value-resolve! env #t op-t child aff slab cell)]
                               [(PrimaryInteger expr value) (rt-primary-integer-resolve! env expr value)]
                               [(PrimaryRows lo hi) (rt-env-est-pk-range-rows env op-tid lo hi)]
                               [(TableRows) (rt-env-est-table-rows env tm)]
                               [(ReadIndexSample im stats) (rt-env-get-index-sample-stats! env im stats)]
                               [(IndexRows id lo hi) (rt-env-est-idx-range-rows env (zext u32 id) lo hi)]
                               [(OrderedLimits lim off) lim-body ...]
                               [(OrderedEmit path low high ids cnt) emit-body ...]))])
                      (when (and (< op-rc 0) (= (field env err) RT_SQLITE_OK))
                        (rt-exec-set-error! env RT_SQLITE_TOOBIG (bytes-lit "index key too large")))
                      op-rc))))))])]))

;; ============================================================================
;; 3. sqlite_master, TVF, AS OF, Hybrid/FTS/Vector Search & Base Table Scans
;; ============================================================================

(define-fn (rt-materialize-sqlite-master-ex! [cat-opt : (Ref OptCatalogSnap)]
                                             [alias : (Ref CString)]
                                             [add-hr : bool]
                                             [out : (Mut RtResultSet)]) -> Unit
  (rt-result-set-clear! out)
  (let ([has-al (not (cstring-null? alias))]
        [eb (bytes-empty)])
    (with-view #:mut ([oc out -> cols])
      (if has-al
          (let-view ([(as an) (cstring-view alias)])
            (sql-master-init-cols! oc as an #t add-hr))
          (let-view ([(es _en) (bytes-slice eb)])
            (let-view ([e0 (sub-slice es 0 0)])
              (sql-master-init-cols! oc e0 0 #f add-hr)))))
    (match cat-opt
      [(CatNone) (void)]
      [(CatSome csh)
       (let-view ([cat (shared-deref csh)])
         (with-view #:mut ([orw out -> rows])
           (with-view ([ts cat -> tables])
             (let-view ([(tv tn) (vec-slice ts)])
               (for-index ([i tn])
                 (let-view ([slot (slice-at tv i)])
                   (match slot
                     [(TmNone) (void)]
                     [(TmSome tsh)
                      (let-view ([tm (shared-deref tsh)])
                        (with-view ([ow tm -> owner])
                          (sql-master-push-table! orw ow (field tm table-id) (trunc i32 i) add-hr)))])))))
           (with-view ([ixs cat -> indexes] [trs cat -> triggers] [vws cat -> views])
             (sql-master-push-schema-objs! orw ixs trs vws add-hr))))])))

;; `json_each(document)` or `json_each(document, path)`, where `path` says where in the document to begin.
(define-fn (rt-materialize-json-each! [env : (Mut RtExecEnv)] [fi : (Ref SqlFrom)]
                                      [label : (Ref (Slice u8 ln))] [ln : u64] [add-hr : bool]
                                      [out : (Mut RtResultSet)]) -> i32
  #:effects (RtExecSubq)
  (var [cells : (Vec SqlResultCell) (vec-new #:types (SqlResultCell))])
  (with-view ([ta fi -> tvf-args])
    (let-view ([(as an) (boxed-slice-view ta)])
      (when (or (< an 1) (> an 2))
        (rt-exec-set-error! env RT_SQLITE_ERROR (bytes-lit "json_each() takes 1 or 2 arguments"))
        (return RT_SQLITE_ERROR))
      (var [doc : SqlResultCell (sql-null-cell)])
      (var [at : SqlResultCell (sql-null-cell)])
      (if (= an 2)
          (let-view ([ab (slice-at as 1)])
            (let-view ([(xs xn) (optional-box-view ab)])
              (when (> xn 0)
                (let-view ([ae (slice-at xs 0)]) (rt-eval-expr-outer! env ae at)))))
          (set! at (bm-bytes-text-cell (bytes-lit "$"))))
      (when (!= (field env err) RT_SQLITE_OK) (return (field env err)))
      (let-view ([ab (slice-at as 0)])
        (let-view ([(xs xn) (optional-box-view ab)])
          (when (> xn 0)
            (let-view ([ae (slice-at xs 0)]) (rt-eval-expr-outer! env ae doc)))))
      (when (!= (field env err) RT_SQLITE_OK) (return (field env err)))
      (var [ebuf : (Array u8 128) (array-repeat (trunc u8 0) 128)])
      (unless (let-view #:mut ([es (array-slice ebuf)])
                (handle (json-each! doc at cells es 128)
                  [(JsonCheckInterrupt) (rt-env-check-pause! env)]))
        (when (!= (field env err) RT_SQLITE_OK) (return (field env err)))
        (let-view ([es (array-slice ebuf)])
          (let ([elen (min (loop ([i : u64 0]) #:invariant (<= i 128)
                             (if (and (< i 128) (!= (slice-ref es i) 0)) (recur (+! i 1)) i))
                           128)])
            (if (= elen 0)
                (rt-exec-set-error! env RT_SQLITE_ERROR (bytes-lit "malformed JSON"))
                (let-view ([sub (sub-slice es 0 elen)])
                  (rt-exec-set-error-slice! env RT_SQLITE_ERROR sub elen)))))
        (return RT_SQLITE_ERROR))))
  (with-view #:mut ([cols out -> cols])
    (sql-columns-init! cols (if add-hr 9 8))
    (bm-set-col-lit! cols 0 label ln (bytes-lit "key") AFF_NONE)
    (bm-set-col-lit! cols 1 label ln (bytes-lit "value") AFF_NONE)
    (bm-set-col-lit! cols 2 label ln (bytes-lit "type") AFF_NONE)
    (bm-set-col-lit! cols 3 label ln (bytes-lit "atom") AFF_NONE)
    (bm-set-col-lit! cols 4 label ln (bytes-lit "id") AFF_NONE)
    (bm-set-col-lit! cols 5 label ln (bytes-lit "parent") AFF_NONE)
    (bm-set-col-lit! cols 6 label ln (bytes-lit "fullkey") AFF_NONE)
    (bm-set-col-lit! cols 7 label ln (bytes-lit "path") AFF_NONE)
    (when add-hr (bm-set-hidden-rowid! cols 8 label ln)))
  (let-view ([(cs cn) (vec-slice cells)])
    (for-index ([r (/ cn 8)])
      (when (and (= (bitand r 255) 0) (rt-env-check-pause! env))
        (return (field env err)))
      (let ([row (vec-with-cap #:types (SqlResultCell) 9)] [rowid (zext i64 r)])
        (for-index ([c 8])
          (let ([at (+ (* r 8) c)])
            (when (< at cn)
              (let-view ([cell (slice-at cs at)]) (vec-push! row (sql-cell-clone cell))))))
        (when add-hr (vec-push! row (rt-int-cell rowid)))
        (var [made : SqlResultRow (SqlResultRow (vec-into-boxed-slice row) rowid #t)])
        (with-view #:mut ([rows out -> rows]) (sql-results-push! rows made)))))
  RT_SQLITE_OK)

(define-fn (rt-materialize-tvf! [env : (Mut RtExecEnv)] [fi : (Ref SqlFrom)]
                                [alias : (Ref CString)] [add-hr : bool]
                                [out : (Mut RtResultSet)]) -> i32
  #:effects (RtExecSubq)
  (rt-result-set-clear! out)
  (when (rt-cstr-ci-eq-lit? (field fi table-name) (bytes-lit "json_each"))
    (let ([label (if (cstring-null? alias) (cstring-clone (field fi table-name)) (cstring-clone alias))])
      (let-view ([(ls ln) (cstring-view label)])
        (return (rt-materialize-json-each! env fi ls ln add-hr out)))))
  (when (rt-cstr-ci-eq-lit? (field fi table-name) (bytes-lit "pragma_encoding"))
    (let ([label (if (cstring-null? alias) (cstring-clone (field fi table-name)) (cstring-clone alias))]
          [row (vec-with-cap #:types (SqlResultCell) 2)])
      (let-view ([(ls ln) (cstring-view label)])
        (with-view #:mut ([cols out -> cols])
          (sql-columns-init! cols (if add-hr 2 1))
          (bm-set-col-lit! cols 0 ls ln (bytes-lit "encoding") AFF_NONE)
          (when add-hr (bm-set-hidden-rowid! cols 1 ls ln))))
      (vec-push! row (bm-bytes-text-cell (bytes-lit "UTF-8")))
      (when add-hr (vec-push! row (rt-int-cell 0)))
      (var [made : SqlResultRow (SqlResultRow (vec-into-boxed-slice row) 0 #t)])
      (with-view #:mut ([rows out -> rows]) (sql-results-push! rows made))
      (return RT_SQLITE_OK)))
  (match (rt-env-sdb-clone env)
    [(SdbNone)
     (rt-exec-set-error! env RT_SQLITE_ERROR (bytes-lit "TVF evaluation failed"))
     RT_SQLITE_ERROR]
    [(SdbSome ssh)
     (let ([lbl-c (if (not (cstring-null? alias)) (cstring-clone alias) (cstring-clone (field fi table-name)))]
           [n-args (with-view ([ta fi -> tvf-args]) (boxed-slice-len ta))]
           [eb (bytes-empty)])
       (var [ebuf : (Array u8 256) (array-repeat (trunc u8 0) 256)])
       (let ([rc
              (let-view ([sdb (shared-deref ssh)])
                (with-view ([eng sdb -> engine] [tn fi -> table-name])
                  (with-view #:mut ([oc out -> cols] [orw out -> rows])
                    (let-view #:mut ([es (array-slice ebuf)])
                      (let-view ([(ns nn) (rt-cstr-or-bytes-view tn eb)]
                                 [(ls ln) (rt-cstr-or-bytes-view lbl-c eb)])
                        (handle
                          (br-materialize-tvf! eng ns nn ls ln n-args add-hr oc orw es 256)
                          [(BrEvalArgText idx out-b out-null)
                           (mut-set! out-null #t)
                           (with-view ([ta fi -> tvf-args])
                             (let-view ([(as an) (boxed-slice-view ta)])
                               (if (< idx an)
                                   (let-view ([ab (slice-at as idx)])
                                     (let-view ([(xs xn) (optional-box-view ab)])
                                       (if (= xn 0)
                                           RT_SQLITE_OK
                                           (let-view ([ae (slice-at xs 0)])
                                             (var [v0 : SqlResultCell (sql-null-cell)])
                                             (rt-eval-expr-outer! env ae v0)
                                             (if (!= (field env err) RT_SQLITE_OK)
                                                 (field env err)
                                                 (let ([vt (sql-cast AFF_TEXT v0)])
                                                   (when (!= (field vt tag) SQLITE_NULL)
                                                     (mut-set! out-null #f)
                                                     (let-view ([(bs bn) (sql-cell-bytes vt)])
                                                       (when (> bn 0) (bytes-append-slice! out-b bs bn))))
                                                   RT_SQLITE_OK))))))
                                   RT_SQLITE_OK)))]))))))])
         (when (and (!= rc RT_SQLITE_OK) (= (field env err) RT_SQLITE_OK))
           (let ([elen (min (let-view ([er (array-slice ebuf)])
                              (loop ([i : u64 0]) #:invariant (<= i 256)
                                (if (and (< i 256) (!= (slice-ref er i) 0)) (recur (+! i 1)) i)))
                            256)])
             (if (> elen 0)
                 (let-view ([er (array-slice ebuf)])
                   (let-view ([sub (sub-slice er 0 elen)])
                     (rt-exec-set-error-slice! env rc sub elen)))
                 (rt-exec-set-error! env rc (bytes-lit "TVF evaluation failed")))))
         rc))]))

(define-fn (rt-materialize-as-of-table! [env : (Mut RtExecEnv)] [fi : (Ref SqlFrom)]
                                        [alias : (Ref CString)] [add-hr : bool]
                                        [out : (Mut RtResultSet)]) -> i32
  (rt-result-set-clear! out)
  (match (rt-env-sdb-clone env)
    [(SdbNone)
     (rt-exec-set-error! env RT_SQLITE_ERROR (bytes-lit "failed to open AS OF reference"))
     RT_SQLITE_ERROR]
    [(SdbSome ssh)
     (let ([rkind : i32 (if (= (field fi as-of-kind) AS_OF_SNAPSHOT) 1 0)]
           [main-b (bytes-lit "main")]
           [eb (bytes-empty)])
       (var [ebuf : (Array u8 256) (array-repeat (trunc u8 0) 256)])
       (let ([rc
              (let-view ([sdb (shared-deref ssh)])
                (with-view ([eng sdb -> engine] [rn fi -> as-of-name] [tn fi -> table-name])
                  (with-view #:mut ([oc out -> cols] [orw out -> rows])
                    (let-view #:mut ([es (array-slice ebuf)])
                      (let-view ([(rs rlen) (rt-cstr-or-bytes-view rn main-b)]
                                 [(ts tlen) (rt-cstr-or-bytes-view tn eb)]
                                 [(as alen) (rt-cstr-or-bytes-view alias eb)])
                        (br-materialize-as-of! eng rkind rs rlen ts tlen as alen add-hr oc orw es 256))))))])
         (when (!= rc RT_SQLITE_OK)
           (let ([elen (min (let-view ([er (array-slice ebuf)])
                              (loop ([i : u64 0]) #:invariant (<= i 256)
                                (if (and (< i 256) (!= (slice-ref er i) 0)) (recur (+! i 1)) i)))
                            256)])
             (if (> elen 0)
                 (let-view ([er (array-slice ebuf)])
                   (let-view ([sub (sub-slice er 0 elen)])
                     (rt-exec-set-error-slice! env rc sub elen)))
                 (rt-exec-set-error! env rc (bytes-lit "failed to open AS OF reference")))))
         rc))]))

;; Zero-copy `with-epoch` non-object materialize-base helper (statically 0 `Suspend`).
(define-fn (rt-materialize-base-nonobj! [env : (Mut RtExecEnv)]
                                        [ocs : (Ref (Slice SqlResultColumn ocn))] [ocn : u64]
                                        [eng : (Ref DbEngine)] [enums : (Ref SqlEnums)]
                                        [t : (Ref SqlTable)] [tid : u32]
                                        [im : (Ref SqlIndex)] [has-im : bool]
                                        [path : (Ref SqlBasePlan)] [col-mask : u64] [add-hr : bool]
                                        [po : (Ref (Slice (OptionalBox SqlExpr) np))] [np : u64]
                                        [ids : (Ref (Slice i32 nr))] [nr : u64]
                                        [ps : (Ref (Slice SqlResultCell pn))] [pn : u64]
                                        [has-outer : bool] [out-rows : (Mut SqlResultRows)]) -> i32
  (handle
    (sql-exec-materialize-base! eng enums t tid im has-im path col-mask add-hr
                                po np ids nr ps pn has-outer out-rows)
    [(CpLookupColumn spec rid ov) (sql-engine-column-nonobj! eng spec rid ov)]
    [(CpLookupKColumn spec ktid pk n ov) (rt-eng-cp-lookup-kcol-nonobj! eng spec ktid pk n ov)]
    [(XsMarkIdxRowLookup) (set-field! env index-row-lookup #t)]
    [(XsEvalWhere co nc e rid hr row rn sid)
     (rt-xs-eval-where-nosubq! env ocs ocn co nc e rid hr row rn sid)]
    [(XsAllocScopeId) (rt-alloc-scope-id)]
    [(XsSetError code msg n) (rt-exec-set-error-slice! env code msg n)]
    [(ReadContinue) (= (field env err) RT_SQLITE_OK)]))

;; Helper: execute `sql-exec-materialize-base{-tx,-obj,}!` on a chosen `SqlBasePlan`.
(define-fn (rt-materialize-base-scan! [env : (Mut RtExecEnv)] [tm : (Ref RtTableMeta)]
                                      [out-cols : (Ref SqlResultColumns)]
                                      [preds : (Ref (Slice RtExprRef np))] [np : u64]
                                      [col-mask : u64] [add-hr : bool]
                                      [path : (Ref SqlBasePlan)]
                                      [ids : (Ref (Slice i32 nr))] [nr : u64]
                                      [out-rows : (Mut SqlResultRows)]) -> Unit
  #:effects (RtExecSubq)
  (when (= (field path mode) SCAN_MODE_EMPTY) (return))
  (let* ([pars-sh (shared-clone (field env params))]
         [cat-opt (rt-env-cat-clone env)]
         [sdb-opt (rt-env-sdb-clone env)]
         [tid (zext u32 (field tm table-id))]
         [has-outer (> (with-view ([os env -> outer-scopes]) (vec-len os)) 0)]
         [emp-en (sql-enums-new)]
         [emp-im (sql-index-empty)]
         [slot (field (field path idx) slot)]
         [want-im (and (field path covering) (>= slot 0))])
    (let-view ([pv (shared-deref pars-sh)]
               [enums (rt-opt-enums-view cat-opt emp-en)]
               [po (rt-expr-opt-box-view preds np)])
      (let-view ([(ps pn) (vec-slice pv)])
        (with-view ([t tm -> owner] [ocv out-cols -> values])
          (let-view ([(ocs ocn) (boxed-slice-view ocv)])
            (var [im-opt : (OptionalBox (Shared SqlIndex)) (box-empty #:types ((Shared SqlIndex)))])
            (when want-im
              (match (rt-opt-cat-clone cat-opt)
                [(CatSome csh)
                 (let-view ([cat (shared-deref csh)])
                   (with-view ([ixs cat -> indexes])
                     (with-view ([es ixs -> entries])
                       (let-view ([(ev en) (vec-slice es)])
                         (let ([su (zext u64 slot)])
                           (when (< su en)
                             (let-view ([ish (slice-at ev su)])
                               (set! im-opt (box-present (shared-clone ish))))))))))]
                [(CatNone) (void)]))
            (let ([has-im (not (box-empty? im-opt))]
                  [tx-addr (rt-env-tx-addr env)]
                  [no-subq (not (rt-expr-opt-boxes-have-subq? po np))])
              (let-view ([(ims imn) (optional-box-view im-opt)])
                (if (> imn 0)
                    (let-view ([ish (slice-at ims 0)])
                      (let-view ([im (shared-deref ish)])
                        (ignore
                          (if (and (= tx-addr 0) no-subq (let-view ([s (rt-borrow-opt-sdb sdb-opt)]) (rt-opt-sdb-is-nonobj? s)))
                              (let-view ([s (rt-borrow-opt-sdb sdb-opt)])
                                (match s
                                  [(SdbNone) RT_SQLITE_ERROR]
                                  [(SdbSome ssh)
                                   (let-view ([sdb (shared-deref ssh)])
                                     (with-view ([eng sdb -> engine])
                                       (rt-materialize-base-nonobj! env ocs ocn eng enums t tid im #t path col-mask add-hr
                                                                    po np ids nr ps pn has-outer out-rows)))]))
                              (handle
                                (if (!= tx-addr 0)
                                    (let-view ([(txs txn) (rt-handle-mut-view #:types (TxState) tx-addr)])
                                      (if (> txn 0)
                                          (let-view #:mut ([tx (slice-at txs 0)])
                                            (sql-exec-materialize-base-tx! tx enums t tid im #t path col-mask add-hr
                                                                           po np ids nr ps pn has-outer out-rows))
                                          -1))
                                    (let-view ([s (rt-borrow-opt-sdb sdb-opt)])
                                      (match s
                                        [(SdbNone) -1]
                                        [(SdbSome ssh)
                                         (let-view ([sdb (shared-deref ssh)])
                                           (with-view ([eng sdb -> engine])
                                             (sql-exec-materialize-base-obj! eng enums t tid im #t path col-mask add-hr
                                                                             po np ids nr ps pn has-outer out-rows)))])))
                                [(CpLookupColumn spec rid ov) (rt-env-cp-lookup-col! env spec rid ov)]
                                [(CpLookupKColumn spec ktid pk n ov) (rt-env-cp-lookup-kcol! env spec ktid pk n ov)]
                                [(XsMarkIdxRowLookup) (set-field! env index-row-lookup #t)]
                                [(XsEvalWhere co nc e rid hr row rn sid)
                                 (rt-xs-eval-where! env ocs ocn co nc e rid hr row rn sid)]
                                [(XsAllocScopeId) (rt-alloc-scope-id)]
                                [(XsSetError code msg n) (rt-exec-set-error-slice! env code msg n)]
                                [(ReadContinue) (= (field env err) RT_SQLITE_OK)])))))
                    (ignore
                      (if (and (= tx-addr 0) no-subq (let-view ([s (rt-borrow-opt-sdb sdb-opt)]) (rt-opt-sdb-is-nonobj? s)))
                          (let-view ([s (rt-borrow-opt-sdb sdb-opt)])
                            (match s
                              [(SdbNone) RT_SQLITE_ERROR]
                              [(SdbSome ssh)
                               (let-view ([sdb (shared-deref ssh)])
                                 (with-view ([eng sdb -> engine])
                                   (rt-materialize-base-nonobj! env ocs ocn eng enums t tid emp-im #f path col-mask add-hr
                                                                po np ids nr ps pn has-outer out-rows)))]))
                          (handle
                            (if (!= tx-addr 0)
                                (let-view ([(txs txn) (rt-handle-mut-view #:types (TxState) tx-addr)])
                                  (if (> txn 0)
                                      (let-view #:mut ([tx (slice-at txs 0)])
                                        (sql-exec-materialize-base-tx! tx enums t tid emp-im #f path col-mask add-hr
                                                                       po np ids nr ps pn has-outer out-rows))
                                      -1))
                                (let-view ([s (rt-borrow-opt-sdb sdb-opt)])
                                  (match s
                                    [(SdbNone) -1]
                                    [(SdbSome ssh)
                                     (let-view ([sdb (shared-deref ssh)])
                                       (with-view ([eng sdb -> engine])
                                         (sql-exec-materialize-base-obj! eng enums t tid emp-im #f path col-mask add-hr
                                                                         po np ids nr ps pn has-outer out-rows)))])))
                            [(CpLookupColumn spec rid ov) (rt-env-cp-lookup-col! env spec rid ov)]
                            [(CpLookupKColumn spec ktid pk n ov) (rt-env-cp-lookup-kcol! env spec ktid pk n ov)]
                            [(XsMarkIdxRowLookup) (set-field! env index-row-lookup #t)]
                            [(XsEvalWhere co nc e rid hr row rn sid)
                             (rt-xs-eval-where! env ocs ocn co nc e rid hr row rn sid)]
                            [(XsAllocScopeId) (rt-alloc-scope-id)]
                            [(XsSetError code msg n) (rt-exec-set-error-slice! env code msg n)]
                            [(ReadContinue) (= (field env err) RT_SQLITE_OK)]))))))))))))

;; Helper `define-view` for optional `(Shared SqlIndex)` from catalog slot (0-unsafe, zero duplication!)
(define-view (rt-cat-index-view [cat-opt : (Ref OptCatalogSnap)] [slot : i32] [emp : (Ref SqlIndex)])
  -> ([im : (Ref SqlIndex)] [found : bool])
  (if (< slot 0)
      (yield emp #f)
      (match cat-opt
        [(CatNone) (yield emp #f)]
        [(CatSome csh)
         (let-view ([cat (shared-deref csh)])
           (with-view ([ixs cat -> indexes])
             (with-view ([es ixs -> entries])
               (let-view ([(ev en) (vec-slice es)])
                 (let ([su (zext u64 slot)])
                   (if (< su en)
                       (let-view ([ish (slice-at ev su)])
                         (let-view ([im (shared-deref ish)])
                           (yield im #t)))
                       (yield emp #f)))))))])))

;; Helper: cost-based FTS / Vector / Hybrid search pushdown for `rt-scan-base-table-ex!`.
(define-fn (rt-try-search-scan-table! [env : (Mut RtExecEnv)] [tm : (Ref RtTableMeta)]
                                      [alias : (Ref CString)]
                                      [out-cols : (Ref SqlResultColumns)]
                                      [preds : (Ref (Slice RtExprRef np))] [np : u64]
                                      [col-mask : u64] [not-indexed : bool]
                                      [indexed-by : (Ref CString)] [has-hr : bool]
                                      [out-rows : (Mut SqlResultRows)]
                                      [out-handled : (Mut bool)]) -> i32
  #:effects (RtExecSubq)
  (mut-set! out-handled #f)
  (when (or not-indexed (= np 0)) (return RT_SQLITE_OK))
  (when (with-view ([sc env -> search-cache]) (box-empty? sc))
    (set-field! env search-cache (box-present (sql-search-cache-new))))
  (var [sc-box : (OptionalBox SqlSearchCache) (box-empty #:types (SqlSearchCache))])
  (with-view #:mut ([sc env -> search-cache]) (swap! sc-box sc))
  (var [rc : i32 RT_SQLITE_OK])
  (let* ([cat-opt (rt-env-cat-clone env)]
         [sdb-opt (rt-env-sdb-clone env)]
         [sdb-tag (rt-sdb-id sdb-opt)]
         [tid (zext u32 (field tm table-id))]
         [without (with-view ([t tm -> owner]) (!= (field (field t layout) without-rowid) 0))]
         [scan-sid (rt-alloc-scope-id)]
         [has-ib (not (cstring-null? indexed-by))]
         [eb (bytes-empty)]
         [emp-im (sql-index-empty)])
    (with-view ([t tm -> owner] [ocv out-cols -> values])
      (let ([lbl (rt-table-label-cstr t alias)])
        (let-view ([(scs scn) (optional-box-mut-view sc-box)]
                   [(ocs ocn) (boxed-slice-view ocv)]
                   [(ibs ibn) (rt-opt-cstr-view has-ib indexed-by eb)])
          (when (> scn 0)
            (let-view #:mut ([cache0 (slice-at scs 0)])
              (set! rc
                (handle
                  (sql-search-try-scan-table! cache0 sdb-tag t tid (trunc i32 np) col-mask not-indexed
                    has-ib ibs ibn has-hr out-rows out-handled)
                  [(SearchSetError code msg n) (rt-exec-set-error-slice! env code msg n)]
                  [(SearchCheckPageErr) (rt-exec-check-page-err! env)]
                  [(SearchProbeRelPlan oest opt oemp)
                   (mut-set! oest -1) (mut-set! opt #f) (mut-set! oemp #f)
                   (var [req : SqlBaseRequest (SqlBaseRequest -1 col-mask 0 tid has-ib not-indexed #t #f #f #f)])
                   (rt-with-base-plan! env tm alias preds np req indexed-by (path _ids _cnt)
                     (var [em : bool #f]) (var [pt : bool #f])
                     (mut-set! oest (sql-se-base-probe-est! path em pt))
                     (mut-set! oemp em)
                     (mut-set! opt pt))]
                  [(SearchRunPrefilterScan skip-i rmask orows)
                   (let ([sub-preds (vec-with-cap #:types (RtExprRef) np)])
                     (for-index ([i np])
                       (when (!= (trunc i32 i) skip-i)
                         (vec-push! sub-preds (slice-ref preds i))))
                     (let-view ([(sps spn) (vec-slice sub-preds)])
                       (var [req : SqlBaseRequest (SqlBaseRequest -1 rmask 0 tid has-ib not-indexed #t #f #f #f)])
                       (rt-with-base-plan! env tm alias sps spn req indexed-by (path ids cnt)
                         (when (and (rt-env-has-tx? env) (= (field path mode) SCAN_MODE_EMPTY))
                           (rt-env-with-tx! env (lambda ([tx : (Mut TxState)]) (sql-track-base! tx path)) (void)))
                         (rt-materialize-base-scan! env tm out-cols sps spn rmask has-hr path ids cnt orows))))]
                  [(SearchGetRow rtid rid buf)
                   (vec-clear! buf)
                   (var [tmp : Bytes (bytes-empty)])
                   (let ([r (rt-env-get-row! env rtid rid tmp)])
                     (when (> r 0)
                       (let-view ([(ts tn) (bytes-slice tmp)])
                         (for-index ([bi tn]) (vec-push! buf (slice-ref ts bi)))))
                     r)]
                  [(SearchPrefetchRowids rtid rids nr)
                   (when (> nr 0)
                     (let ([v (vec-with-cap #:types (i64) nr)])
                       (for-index ([i nr]) (vec-push! v (slice-ref rids i)))
                       (if (rt-env-has-tx? env)
                           (rt-env-with-tx! env (lambda ([tx : (Mut TxState)]) (tx-prefetch-rowids! tx rtid v)) (void))
                           (match (rt-opt-sdb-clone sdb-opt)
                             [(SdbNone) (void)]
                             [(SdbSome ssh)
                              (let-view ([sdb (shared-deref ssh)])
                                (with-view ([eng sdb -> engine]) (db-engine-prefetch-rowids! eng rtid v)))]))))]
                  [(SearchIndexMetaName im-tok onm)
                   (bytes-clear! onm)
                   (when (> im-tok 0)
                     (let-view ([(im ok) (rt-cat-index-view cat-opt (trunc i32 (- im-tok 1)) emp-im)])
                       (when ok
                         (with-view ([nm im -> name])
                           (let ([nl (rt-bytes-cstr-len nm)])
                             (let-view ([(bs bn) (bytes-slice nm)])
                               (let ([tk (min nl bn)])
                                 (when (> tk 0)
                                   (let-view ([sub (sub-slice bs 0 tk)])
                                     (bytes-append-slice! onm sub tk))))))))))]
                  [(SearchVecInfo im-tok okind onp odims ocol0 oeid)
                   (when (> im-tok 0)
                     (let-view ([(im ok) (rt-cat-index-view cat-opt (trunc i32 (- im-tok 1)) emp-im)])
                       (when ok
                         (mut-set! okind (field im index-kind))
                         (mut-set! onp (field im vec-nprobe))
                         (mut-set! odims (field im vec-dims))
                         (mut-set! ocol0 (array-ref (field im col-idxs) 0))
                         (mut-set! oeid (field im engine-idx-id)))))]
                  [(SearchDetectPredAt pi oinfo)
                   (if (and (>= pi 0) (< (zext u64 pi) np))
                       (let-view ([(es en) (rt-expr-ref-view (slice-ref preds (zext u64 pi)))])
                         (and (> en 0)
                              (let-view ([e (slice-at es 0)])
                                (rt-detect-search-pred! env t e oinfo))))
                       #f)]
                  [(SearchEvalPredArgAt pi pinfo which oval)
                   (if (and (>= pi 0) (< (zext u64 pi) np))
                       (let-view ([(es en) (rt-expr-ref-view (slice-ref preds (zext u64 pi)))])
                         (if (> en 0)
                             (let-view ([e (slice-at es 0)])
                               (handle (sql-search-eval-pred-arg! e pinfo which oval)
                                 [(SearchEvalExpr ex ov)
                                  (rt-eval-expr-outer! env ex ov)
                                  (field env err)]))
                             0))
                       0)]
                  [(SearchPredMaskAt pi mask)
                   (if (and (>= pi 0) (< (zext u64 pi) np))
                       (let-view ([(es en) (rt-expr-ref-view (slice-ref preds (zext u64 pi)))])
                         (if (> en 0)
                             (let-view ([e (slice-at es 0)])
                               (handle (sql-expression-mask! t lbl e mask)
                                 [(PlanHoisted child) (rt-plan-hoisted? env child)]))
                             #t))
                       #t)]
                  [(SearchEvalWhere pi row nc rid okeep)
                   (mut-set! okeep #t)
                   (if (and (>= pi 0) (< (zext u64 pi) np))
                       (let-view ([(es en) (rt-expr-ref-view (slice-ref preds (zext u64 pi)))])
                         (if (> en 0)
                             (let-view ([e (slice-at es 0)])
                               (let ([ok (rt-eval-where-truthy! env e #t ocs ocn #t row nc rid (not without) scan-sid)])
                                 (if (!= (field env err) RT_SQLITE_OK)
                                     (field env err)
                                     (begin (mut-set! okeep (!= ok 0)) RT_SQLITE_OK))))
                             RT_SQLITE_OK))
                       RT_SQLITE_OK)]
                  [(SearchRunFts cache im-tok q ql k1 b rlim reuse oslot err ecap)
                   (if (= im-tok 0)
                       1
                       (let-view ([(im ok) (rt-cat-index-view cat-opt (trunc i32 (- im-tok 1)) emp-im)])
                         (if (not ok)
                             1
                             (if (rt-env-has-tx? env)
                                 (rt-env-with-tx! env
                                   (lambda ([tx : (Mut TxState)])
                                     (sql-fts-run-and-cache-tx! cache sdb-tag tx im t #t tid q ql k1 b rlim reuse oslot err ecap))
                                   1)
                                 (match (rt-opt-sdb-clone sdb-opt)
                                   [(SdbNone) 1]
                                   [(SdbSome ssh)
                                    (let-view ([sdb (shared-deref ssh)])
                                      (with-view ([eng sdb -> engine])
                                        (sql-fts-run-and-cache-eng! cache sdb-tag eng im t #t tid q ql k1 b rlim reuse oslot err ecap)))])))))]
                  [(SearchRunVec cache im-tok q ql k rnp oslot err ecap)
                   (if (= im-tok 0)
                       1
                       (let-view ([(im ok) (rt-cat-index-view cat-opt (trunc i32 (- im-tok 1)) emp-im)])
                         (if (not ok)
                             1
                             (if (rt-env-has-tx? env)
                                 (rt-env-with-tx! env
                                   (lambda ([tx : (Mut TxState)])
                                     (sql-vec-run-and-cache-tx! cache sdb-tag tx im t #t tid q ql k rnp oslot err ecap))
                                   1)
                                 (match (rt-opt-sdb-clone sdb-opt)
                                   [(SdbNone) 1]
                                   [(SdbSome ssh)
                                    (let-view ([sdb (shared-deref ssh)])
                                      (with-view ([eng sdb -> engine])
                                        (sql-vec-run-and-cache-eng! cache sdb-tag eng im t #t tid q ql k rnp oslot err ecap)))])))))]
                  [(SearchRunVecRaw im-tok q ql k enp orc err ecap)
                   (if (= im-tok 0)
                       (begin (mut-set! orc 1) (sql-vec-hitlist-new 0))
                       (let-view ([(im ok) (rt-cat-index-view cat-opt (trunc i32 (- im-tok 1)) emp-im)])
                         (if (not ok)
                             (begin (mut-set! orc 1) (sql-vec-hitlist-new 0))
                             (if (rt-env-has-tx? env)
                                 (begin
                                   (mut-set! orc 1)
                                   (rt-env-with-tx! env
                                     (lambda ([tx : (Mut TxState)])
                                       (sql-vec-search-raw-tx! tx im t #t tid q ql k enp orc err ecap))
                                     (sql-vec-hitlist-new 0)))
                                 (match (rt-opt-sdb-clone sdb-opt)
                                   [(SdbNone) (mut-set! orc 1) (sql-vec-hitlist-new 0)]
                                   [(SdbSome ssh)
                                    (let-view ([sdb (shared-deref ssh)])
                                      (with-view ([eng sdb -> engine])
                                        (sql-vec-search-raw-eng! eng im t #t tid q ql k enp orc err ecap)))])))))]
                  [(SearchPrefilterScore cache im-tok q ql k rnp vact fslot rrows orows)
                   (when (> im-tok 0)
                     (let-view ([(im ok) (rt-cat-index-view cat-opt (trunc i32 (- im-tok 1)) emp-im)])
                       (when ok
                         (sql-vec-prefilter-score-and-transfer! cache sdb-tag im q ql k rnp vact fslot rrows orows))))])))))))
  (with-view #:mut ([sc env -> search-cache]) (swap! sc-box sc))
  rc))

(define-fn (rt-scan-base-table-ex! [env : (Mut RtExecEnv)] [tm : (Ref RtTableMeta)]
                                   [alias : (Ref CString)]
                                   [preds : (Ref (Slice RtExprRef np))] [np : u64]
                                   [col-mask : u64] [not-indexed : bool]
                                   [indexed-by : (Ref CString)] [add-hr : bool]
                                   [out : (Mut RtResultSet)]) -> i32
  #:effects (RtExecSubq)
  (rt-result-set-clear! out)
  (let* ([dbh (field env db-handle)]
         [without (with-view ([t tm -> owner]) (!= (field (field t layout) without-rowid) 0))]
         [has-hr (and add-hr (not without))]
         [tid (zext u32 (field tm table-id))])
    (var [out-cols : SqlResultColumns (rt-empty-cols)])
    (with-view ([t tm -> owner])
      (ignore (rt-fill-table-cols! dbh t alias has-hr out-cols)))
    (when (and (> np 0) (field env allow-hoist))
      (for-index ([i np])
        (when (= (field env err) RT_SQLITE_OK)
          (let-view ([(es en) (rt-expr-ref-view (slice-ref preds i))])
            (when (> en 0)
              (let-view ([e (slice-at es 0)])
                (rt-pre-hoist-where! env e #f out-cols (not without)))))))
      (when (!= (field env err) RT_SQLITE_OK)
        (set-field! out cols out-cols)
        (return (field env err))))
    (var [out-rows : SqlResultRows (rt-empty-rows)])
    (when (and (not not-indexed) (> np 0))
      (var [handled : bool #f])
      (let ([src (rt-try-search-scan-table! env tm alias out-cols preds np col-mask
                                            not-indexed indexed-by has-hr out-rows handled)])
        (when handled
          (set-field! out cols out-cols)
          (set-field! out rows out-rows)
          (return src))))
    (var [req : SqlBaseRequest
           (SqlBaseRequest -1 col-mask 0 tid (not (cstring-null? indexed-by)) not-indexed #t #f #f #f)])
    (let ([rc (rt-with-base-plan! env tm alias preds np req indexed-by (path ids cnt)
                (when (and (rt-env-has-tx? env) (= (field path mode) SCAN_MODE_EMPTY))
                  (rt-env-with-tx! env (lambda ([tx : (Mut TxState)]) (sql-track-base! tx path)) (void)))
                (rt-materialize-base-scan! env tm out-cols preds np col-mask has-hr path ids cnt out-rows))])
      (set-field! out cols out-cols)
      (set-field! out rows out-rows)
      rc)))

(define-fn (rt-scan-base-table! [env : (Mut RtExecEnv)] [tm : (Ref RtTableMeta)]
                                [alias : (Ref CString)]
                                [preds : (Ref (Slice RtExprRef np))] [np : u64]
                                [col-mask : u64] [not-indexed : bool]
                                [indexed-by : (Ref CString)]
                                [out : (Mut RtResultSet)]) -> i32
  #:effects (RtExecSubq)
  (rt-scan-base-table-ex! env tm alias preds np col-mask not-indexed indexed-by #f out))

;; ============================================================================
;; 4. Ordered Offset Scan, EXISTS Semijoin & Direct Single-Table Fast Paths
;; ============================================================================

(define-fn (rt-volcano-base-table [env : (Ref RtExecEnv)] [cat-opt : (Ref OptCatalogSnap)]
                                  [fi : (Ref SqlFrom)] [check-index : bool]
                                  [allow-schema : bool]) -> OptTableMeta
  (when (or (not (box-empty? (field fi subq)))
            (field fi is-tvf)
            (!= (field fi as-of-kind) 0)
            (and (not allow-schema) (not (cstring-null? (field fi schema-name))))
            (cstring-null? (field fi table-name)))
    (return (TmNone)))
  (with-view ([tn fi -> table-name] [ib fi -> indexed-by])
    (let-view ([(ns nn) (cstring-view tn)])
      (when (or (slice-match-ci ns nn
                  [("sqlite_master" "sqlite_schema" "sqlite_temp_master" "sqlite_temp_schema") #t]
                  [else #f])
                (rt-opt-rs-some? (rt-cte-lookup env ns nn)))
        (return (TmNone)))
      (match cat-opt
        [(CatNone) (TmNone)]
        [(CatSome csh)
         (let-view ([cat (shared-deref csh)])
           (let ([tm-opt (rt-catalog-find-table cat ns nn)])
             (match (rt-opt-tm-clone tm-opt)
               [(TmNone) (TmNone)]
               [(TmSome tsh)
                (let ([ok (let-view ([tm (shared-deref tsh)])
                            (let ([nc (with-view ([ow tm -> owner]) (field (field ow layout) ncols))])
                              (and (> nc 0) (<= nc 64)
                                   (or (not check-index)
                                       (cstring-null? ib)
                                       (let-view ([(ibs ibn) (cstring-view ib)])
                                         (with-view ([ow tm -> owner])
                                           (rt-catalog-table-has-index? cat ow ibs ibn)))))))])
                  (if ok (TmSome tsh) (TmNone)))])))]))))

;; A set takes a scan of the whole inner table. Beyond this many rows, a
;; lookup for each outer row can be cheaper.
(define-const RT_EXISTS_SET_ROWS : i64 4096)

;; Add `value` of every row that satisfies all `terms`.
;; Returns #f if interrupted, an error occurred, or a rich-typed cell (`subtype != 0`)
;; is encountered (bailing out to the general executor so subtypes are preserved).
(define-fn (rt-exists-set-fill! [env : (Mut RtExecEnv)] [members : (Mut SqlInSet)]
                                [terms : (Ref (Slice RtExprRef n))] [n : u64] [value : RtExprRef]
                                [cols : (Ref (Slice SqlResultColumn nc))] [nc : u64] [hr : bool]
                                [rows : (Ref SqlResultRows)]) -> bool
  #:effects (RtExecSubq)
  (let ([sid (rt-alloc-scope-id)])
    (var [v : SqlResultCell (sql-null-cell)])
    (let-view ([(rs m) (vec-slice (field rows rows))] [(vs vn) (rt-expr-ref-view value)])
      (for-index ([r m])
        (when (and (= (bitand r 255) 0) (rt-env-check-pause! env))
          (return #f))
        (let-view ([row (slice-at rs r)] [(cells w) (boxed-slice-view (field row values))])
          (var [keep : bool (= (field env err) RT_SQLITE_OK)])
          (for-index ([i n])
            (when keep
              (let-view ([(ts tn) (rt-expr-ref-view (slice-ref terms i))])
                (when (> tn 0)
                  (let-view ([t (slice-at ts 0)])
                    (set! keep (= (rt-eval-where-truthy! env t #t cols nc #t cells w (field row rowid) hr sid) 1)))))))
          (when (!= (field env err) RT_SQLITE_OK) (return #f))
          (when (and keep (> vn 0))
            (let-view ([e (slice-at vs 0)])
              (rt-eval-expr! env e #t cols nc #t cells w (field row rowid) hr sid v))
            (when (!= (field env err) RT_SQLITE_OK) (return #f))
            (when (!= (field v subtype) 0) (return #f))
            (when (!= (field v tag) SQLITE_NULL)
              (let-view ([(s len) (sql-cell-bytes v)])
                (handle (sql-in-add! members (field v tag) (field v i) (field v f) s len)
                  [(SqlCollate a ao an b bo bn cl) (rt-custom-collate-bytes a ao an b bo bn cl)])))))))
    (= (field env err) RT_SQLITE_OK)))

(define-fn (rt-rows-have-rich-subtype? [rows : (Ref SqlResultRows)]) -> bool
  (let-view ([(rs nr) (vec-slice (field rows rows))])
    (for-index ([r nr])
      (let-view ([row (slice-at rs r)] [(cells w) (boxed-slice-view (field row values))])
        (for-index ([c w])
          (let-view ([cell (slice-at cells c)])
            (when (!= (field cell subtype) 0)
              (return #t)))))))
  #f)

;; Work out the values that a correlated EXISTS looks its row up in.
;; Returns #f if the subquery has to run for each row.
(define-fn (rt-plan-exists! [env : (Mut RtExecEnv)] [cat-opt : (Ref OptCatalogSnap)]
                            [plan : (Mut SqlPlan)] [e : (Ref SqlExpr)]
                            [cols : (Ref SqlResultColumns)] [hr : bool]) -> bool
  #:effects (RtExecSubq)
  (unless (sql-exists-shape? e) (return #f))
  (use-view [(qs qn) (optional-box-view (field e subq))])
  (when (= qn 0) (return #f))
  (let-view ([q (slice-at qs 0)])
    (use-view [(cs cn) (boxed-slice-view (field q cores))])
    (when (= cn 0) (return #f))
    (let-view ([c (slice-at cs 0)])
      (use-view [(fs fn) (boxed-slice-view (field c from))])
      (when (= fn 0) (return #f))
      (let-view ([fi (slice-at fs 0)] [(ns nn) (cstring-view (field fi table-name))])
        (let ([dbh (field env db-handle)] [emp-cl (sql-collations)]
              [tmo (rt-volcano-base-table env cat-opt fi #t #f)])
          (var [ic : SqlResultColumns (rt-empty-cols)])
          (var [in-rowid : bool #f])
          (match (rt-cte-lookup env ns nn)
            [(RsSome sh)
             (let-view ([rs (shared-deref sh)])
               (let ([cte-nr (vec-len (field (field rs rows) rows))])
                 (when (or (> cte-nr (zext u64 RT_EXISTS_SET_ROWS))
                           (rt-rows-have-rich-subtype? (field rs rows)))
                   (return #f)))
               (let-view ([(ss sn) (boxed-slice-view (field (field rs cols) values))])
                 (sql-columns-init! ic sn)
                 (with-view #:mut ([iv ic -> values])
                   (let-view #:mut ([(ds dn) (boxed-slice-mut-view iv)])
                     (when (= dn sn)
                       (if (cstring-null? (field fi alias))
                           (sql-columns-cte! ds ss sn ns nn)
                           (let-view ([(as an) (cstring-view (field fi alias))])
                             (sql-columns-cte! ds ss sn as an))))))))]
            [(RsNone)
             (match (rt-opt-tm-clone tmo)
               [(TmNone) (return #f)]
               [(TmSome sh)
                (let-view ([tm (shared-deref sh)])
                  (when (or (field (field tm owner) has-rich-cols)
                            (> (rt-env-est-table-rows env tm) RT_EXISTS_SET_ROWS))
                    (return #f))
                  (set! in-rowid (= (field (field (field tm owner) layout) without-rowid) 0))
                  (ignore (rt-fill-table-cols! dbh (field tm owner) (field fi alias) #f ic)))])])
          (var [set : SqlExistsSet (sql-exists-set-new)])
          (let-view ([colls (rt-opt-colls-view dbh emp-cl)]
                     [(is in) (boxed-slice-view (field ic values))] [(os on) (boxed-slice-view (field cols values))])
            (unless (sql-exists-set! colls e is in in-rowid os on hr set) (return #f)))
          (when (>= (field set coll) 3) (return #f))
          (var [terms : (Vec RtExprRef) (vec-new #:types (RtExprRef))])
          (var [value : RtExprRef (rt-expr-ref-null)])
          (handle (sql-exists-inner! e (field set at))
            [(ExistsTerm t is-value)
             (if is-value (set! value (rt-expr-ref t)) (vec-push! terms (rt-expr-ref t)))])
          (var [members : SqlInSet (sql-in-new (field set outer) (field set inner) (field set coll) 0)])
          (var [filled : bool #f])
          (let-view ([(is in) (boxed-slice-view (field ic values))] [(ts tn) (vec-slice terms)])
            (match (rt-cte-lookup env ns nn)
              [(RsSome sh)
               (let-view ([rs (shared-deref sh)])
                 (set! filled (rt-exists-set-fill! env members ts tn value is in in-rowid (field rs rows))))]
              [(RsNone)
               (match (rt-opt-tm-clone tmo)
                 [(TmNone) (void)]
                 [(TmSome sh)
                  (var [found : RtResultSet (rt-result-set-empty)])
                  (let-view ([tm (shared-deref sh)] [none (sub-slice ts 0 0)])
                    (when (= (rt-scan-base-table! env tm (field fi alias) ts tn #xffffffffffffffff
                                                  (field fi not-indexed) (field fi indexed-by) found)
                             RT_SQLITE_OK)
                      (set! filled (rt-exists-set-fill! env members none 0 value is in in-rowid (field found rows)))))])]))
          (when (or (not filled)
                    (!= (field env err) RT_SQLITE_OK)
                    (not (sql-plan-know-set! plan (rt-ref-id e) (field set at) members)))
            (return #f))
          (rt-env-ensure-exec-cache! env)
          (with-view #:mut ([ex env -> exec-cache])
            (let-view ([(xs xn) (optional-box-mut-view ex)])
              (when (> xn 0)
                (let-view #:mut ([cache (slice-at xs 0)])
                  (sql-hoist-link-put! cache (rt-ref-id e) (field set at))))))
          #t)))))

;; Note what is known of one subquery in the plan. Answers `PlanHoisted`.
(define-fn (rt-plan-subquery! [env : (Mut RtExecEnv)] [cat-opt : (Ref OptCatalogSnap)]
                              [plan : (Mut SqlPlan)] [e : (Ref SqlExpr)]
                              [cols : (Ref SqlResultColumns)] [hr : bool]) -> i32
  #:effects (RtExecSubq)
  (let ([known (rt-plan-hoisted? env e)] [kind (field e kind)])
    (cond
      [(and (= known 0) (= kind EXPR_EXISTS))
       (if (rt-plan-exists! env cat-opt plan e cols hr) (rt-plan-hoisted? env e) 0)]
      [(!= known 1) known]
      [(= kind EXPR_IN_SUBQ)
       (with-view ([ec env -> exec-cache])
         (let-view ([(xs xn) (optional-box-view ec)])
           (when (> xn 0)
             (let-view ([c (slice-at xs 0)]) (ignore (sql-hoist-in-plan! c (rt-ref-id e) plan))))))
       1]
      [else
       (var [v : SqlResultCell (sql-null-cell)])
       (if (= kind EXPR_EXISTS)
           (set! v (rt-int-cell (if (= (= (rt-hoist-find-exists env e) 0) (field e negated)) 1 0)))
           (ignore (rt-hoist-borrow-scalar! env e v)))
       (ignore (sql-plan-know-value! plan (rt-ref-id e) v))
       1])))

;; Evaluate the subqueries of a condition before the first row of a
;; streaming plan. Returns #f if there was an error, or if one of them has
;; to run for each row.
(define-fn (rt-plan-subqueries! [env : (Mut RtExecEnv)] [cat-opt : (Ref OptCatalogSnap)]
                                [plan : (Mut SqlPlan)] [e : (Ref SqlExpr)]
                                [cols : (Ref SqlResultColumns)] [hr : bool]) -> bool
  #:effects (RtExecSubq)
  (unless (field (field e facts) subquery) (return #t))
  (rt-pre-hoist-where! env e #t cols hr)
  (and (= (field env err) RT_SQLITE_OK)
       (not (handle (sql-unhoisted? e)
              [(PlanHoisted q) (rt-plan-subquery! env cat-opt plan q cols hr)]))
       (= (field env err) RT_SQLITE_OK)))

(define-fn (rt-materialize-ordered-scan! [env : (Mut RtExecEnv)] [tm : (Ref RtTableMeta)]
                                         [tbl-cols : (Ref SqlResultColumns)]
                                         [proj : (Ref RtBoundProj)]
                                         [path : (Ref SqlOrderedPlan)]
                                         [low : (Ref SqlIndexKey)] [high : (Ref SqlIndexKey)]
                                         [out : (Mut RtResultSet)]
                                         [out-applied : (Mut bool)]) -> Unit
  #:effects (RtExecSubq)
  (with-view #:mut ([oc out -> cols]) (rt-projection-result-cols! proj oc))
  (when (or (= (field path limit) 0) (field path empty))
    (mut-set! out-applied #t)
    (return))
  (let* ([cat-opt (rt-env-cat-clone env)]
         [sdb-opt (rt-env-sdb-clone env)]
         [tid (zext u32 (field tm table-id))]
         [emp-en (sql-enums-new)]
         [emp-im (sql-index-empty)]
         [slot (field path slot)]
         [sid (rt-alloc-scope-id)])
    (var [out-rows : SqlResultRows (rt-empty-rows)])
    (let-view ([enums (rt-opt-enums-view cat-opt emp-en)]
               [(im im-found) (rt-cat-index-view cat-opt slot emp-im)])
      (let ([iid : u32 (if im-found (zext u32 (field im engine-idx-id)) 0)]
            [has-im (and (field path covering) im-found)])
        (with-view ([t tm -> owner] [tcv tbl-cols -> values] [pcols proj -> cols] [pdir proj -> direct])
          (let-view ([(tcs tcn) (boxed-slice-view tcv)]
                     [(pcs pcn) (vec-slice pcols)]
                     [(dcs dcn) (vec-slice pdir)])
            (let-view ([prs (rt-proj-cols-view pcs pcn)])
              (let ([np (min pcn dcn)])
                (let-view ([prs-s (sub-slice prs 0 np)] [dcs-s (sub-slice dcs 0 np)])
                  (let* ([tx-addr (rt-env-tx-addr env)]
                         [no-subq (not (rt-proj-cols-have-subq? prs-s np))]
                         [rc
                         (if (and (= tx-addr 0) no-subq (let-view ([s (rt-borrow-opt-sdb sdb-opt)]) (rt-opt-sdb-is-nonobj? s)))
                             (let-view ([s (rt-borrow-opt-sdb sdb-opt)])
                               (match s
                                 [(SdbNone) RT_SQLITE_ERROR]
                                 [(SdbSome ssh)
                                  (let-view ([sdb (shared-deref ssh)])
                                    (with-view ([eng sdb -> engine])
                                      (handle
                                        (sql-exec-ordered-scan! eng enums t tid im has-im iid path low high
                                                                prs-s dcs-s np sid out-rows)
                                        [(CpLookupColumn spec rid ov) (sql-engine-column-nonobj! eng spec rid ov)]
                                        [(CpLookupKColumn spec ktid pk n ov) (rt-eng-cp-lookup-kcol-nonobj! eng spec ktid pk n ov)]
                                        [(XsMarkIdxRowLookup) (set-field! env index-row-lookup #t)]
                                        [(XsEvalExpr co nc e rid hr row rn sid2 _raw ov)
                                         (rt-xs-eval-expr-nosubq! env tcs tcn co nc e rid hr row rn sid2 ov)]
                                        [(XsCheckInterrupt) (rt-env-check-interrupt! env)]
                                        [(XsSetError code msg n) (rt-exec-set-error-slice! env code msg n)])))]))
                             (handle
                               (if (!= tx-addr 0)
                                   (let-view ([(txs txn) (rt-handle-mut-view #:types (TxState) tx-addr)])
                                     (if (> txn 0)
                                         (let-view #:mut ([tx (slice-at txs 0)])
                                           (sql-exec-ordered-scan-tx! tx enums t tid im has-im iid path low high
                                                                      prs-s dcs-s np sid out-rows))
                                         1))
                                   (let-view ([s (rt-borrow-opt-sdb sdb-opt)])
                                     (match s
                                       [(SdbNone) 1]
                                       [(SdbSome ssh)
                                        (let-view ([sdb (shared-deref ssh)])
                                          (with-view ([eng sdb -> engine])
                                            (sql-exec-ordered-scan-obj! eng enums t tid im has-im iid path low high
                                                                        prs-s dcs-s np sid out-rows)))])))
                               [(CpLookupColumn spec rid ov) (rt-env-cp-lookup-col! env spec rid ov)]
                               [(CpLookupKColumn spec ktid pk n ov) (rt-env-cp-lookup-kcol! env spec ktid pk n ov)]
                               [(XsMarkIdxRowLookup) (set-field! env index-row-lookup #t)]
                               [(XsEvalExpr co nc e rid hr row rn sid2 _raw ov)
                                (rt-xs-eval-expr! env tcs tcn co nc e rid hr row rn sid2 ov)]
                               [(XsCheckInterrupt) (rt-env-check-pause! env)]
                               [(XsSetError code msg n) (rt-exec-set-error-slice! env code msg n)]))])
                    (if (and (= rc RT_SQLITE_OK) (= (field env err) RT_SQLITE_OK))
                        (begin (set-field! out rows out-rows) (mut-set! out-applied #t))
                        (rt-result-set-clear! out))))))))))
    (void)))

(define-fn (rt-eval-ordered-limits! [env : (Mut RtExecEnv)]
                                    [has-lim : bool] [lim-e : (Ref SqlExpr)]
                                    [has-off : bool] [off-e : (Ref SqlExpr)]
                                    [lim : (Mut i64)] [off : (Mut i64)]) -> bool
  #:effects (RtExecSubq)
  (when (!= (field env err) RT_SQLITE_OK) (return #f))
  (when has-lim
    (var [lv : SqlResultCell (sql-null-cell)])
    (rt-eval-expr-outer! env lim-e lv)
    (when (!= (field lv tag) SQLITE_NULL)
      (mut-set! lim (sql-cell-integer lv)))
    (when (and has-off (= (field env err) RT_SQLITE_OK))
      (var [ov : SqlResultCell (sql-null-cell)])
      (rt-eval-expr-outer! env off-e ov)
      (when (!= (field ov tag) SQLITE_NULL)
        (mut-set! off (sql-cell-integer ov)))))
  (= (field env err) RT_SQLITE_OK))

;; Shared ordered-offset scan planner used by Materialize (`mode=0`), Volcano (`mode=1`), and EXPLAIN (`mode=2`).
;; For Volcano/EXPLAIN, callers pass `plan` / `exp-rows` & `exp-id` directly; returns >0 if matched, 0 if declined, <0 on err.
(define-fn (rt-plan-ordered-offset-scan! [env : (Mut RtExecEnv)] [c : (Ref SqlCore)]
                                         [order-by : (Ref (Slice SqlTerm on))] [on : u64]
                                         [has-lim : bool] [lim-e : (Ref SqlExpr)]
                                         [has-off : bool] [off-e : (Ref SqlExpr)]
                                         [has-limits : bool] [limits : (Ref SqlPlanLimits)]
                                         [mode : i32] ;; 0=materialize, 1=volcano, 2=explain
                                         [out-rs : (Mut RtResultSet)]
                                         [out-applied : (Mut bool)]
                                         [vplan : (Mut SqlPlan)]
                                         [out-declined : (Mut bool)]
                                         [exp-id : (Mut i32)]
                                         [exp-rows : (Mut SqlResultRows)]) -> i32
  #:effects (RtExecSubq)
  (let ([dbh (field env db-handle)]
        [cat-opt (rt-env-cat-clone env)])
    (when (not (rt-q-cat-some? cat-opt)) (return 0))
    (let ([lo-box (if has-lim (box-present (rt-dummy-expr)) (box-empty #:types (SqlExpr)))]
          [oo-box (if has-off (box-present (rt-dummy-expr)) (box-empty #:types (SqlExpr)))])
      (var [lim-ok : bool #t])
      (when (and has-lim (field (field lim-e facts) subquery)) (set! lim-ok #f))
      (when (and has-off (field (field off-e facts) subquery)) (set! lim-ok #f))
      (unless (and lim-ok (sql-ordered-candidate? c (trunc i32 on) lo-box oo-box))
        (return 0)))
    (when (or (and (not (field env single-db-bound)) (rt-conn-has-extra-dbs? dbh))
              (rt-select-core-has-custom-agg? dbh c order-by on))
      (return 0))
    (with-view ([fr c -> from] [its c -> items] [we c -> where-expr])
      (let-view ([(fs fn) (boxed-slice-view fr)] [(is in) (boxed-slice-view its)])
        (when (= fn 0) (return 0))
        (let-view ([fi (slice-at fs 0)])
          (match (rt-volcano-base-table env cat-opt fi #t (field env single-db-bound))
            [(TmNone) 0]
            [(TmSome tsh)
             (let-view ([tm (shared-deref tsh)])
               (var [tcols : SqlResultColumns (rt-empty-cols)])
               (let ([without (with-view ([t tm -> owner]) (!= (field (field t layout) without-rowid) 0))])
                 (with-view ([t tm -> owner] [al fi -> alias])
                   (ignore (rt-fill-table-cols! dbh t al #f tcols)))
                 (var [proj : RtBoundProj (rt-bound-proj-empty)])
                 (let ([np (with-view ([tcv tcols -> values])
                             (let-view ([(tcs tcn) (boxed-slice-view tcv)])
                               (rt-bind-projection! env tcs tcn (not without) is in (= mode 1) #t #f proj)))])
                   (when (<= np 0) (return 0))
                   (var [keys : SqlScanOrder (SqlScanOrder (array-repeat 0 16) (array-repeat #f 16) (array-repeat (trunc u8 0) 16) 0 #f)])
                   (var [terms : (Array RtExprRef 32) (array-repeat (rt-expr-ref-null) 32)])
                   (var [nt : i32 0])
                   (let ([emp-cl (sql-collations)])
                     (let ([ord-ok
                            (with-view ([t tm -> owner] [al fi -> alias] [pcols proj -> cols])
                              (let ([lbl (rt-table-label-cstr t al)])
                                (let-view ([colls (rt-opt-colls-view dbh emp-cl)] [(pcs pcn) (vec-slice pcols)])
                                  (let-view ([prs (rt-proj-cols-view pcs pcn)])
                                    (handle (sql-scan-order! t lbl colls prs pcn order-by on #t -1 keys)
                                      [(ScanShadow _s _e) #f])))))]
                           [conj-ok
                            (let-view ([(ws wn) (optional-box-view we)])
                              (if (= wn 0)
                                  #t
                                  (let-view ([w0 (slice-at ws 0)])
                                    (let-view #:mut ([ts (array-slice terms)])
                                      (rt-collect-conjuncts-arr! w0 ts 32 nt)))))])
                       (when (not (and ord-ok conj-ok)) (return 0))
                       (let ([pmask (with-view ([t tm -> owner] [al fi -> alias] [pcols proj -> cols])
                                      (let ([lbl (rt-table-label-cstr t al)])
                                        (let-view ([(pcs pcn) (vec-slice pcols)])
                                          (let-view ([prs (rt-proj-cols-view pcs pcn)])
                                            (handle (sql-projection-mask t lbl prs pcn)
                                              [(PlanHoisted ch) (rt-plan-hoisted? env ch)])))))]
                             [nt-u : u64 (if (> nt 0) (min (zext u64 nt) 32) 0)])
                         (var [req : SqlOrderRequest
                                (SqlOrderRequest pmask
                                                 (if has-limits (field limits limit) #xffffffffffffffff)
                                                 (if has-limits (field limits offset) 0)
                                                 #t (= mode 0) (= mode 2)
                                                 has-lim (not (cstring-null? (field fi indexed-by)))
                                                 (field fi not-indexed))])
                         (let-view ([ts-all (array-slice terms)])
                           (let-view ([ts (sub-slice ts-all 0 nt-u)])
                             (rt-with-ordered-plan! env tm (field fi alias) ts nt-u keys req (field fi indexed-by)
                               ((lim off)
                                (rt-eval-ordered-limits! env has-lim lim-e has-off off-e lim off))
                               ((path low high ids cnt)
                                (let ([emp-im (sql-index-empty)]
                                      [emp-ix (sql-schema-indexes-new)])
                                  (cond
                                    [(= mode 2)
                                     (let-view ([ixs (rt-opt-indexes-view cat-opt emp-ix)])
                                       (with-view ([t tm -> owner])
                                         (sql-explain-ordered-scan! exp-rows exp-id t ixs path (or has-lim has-off))))
                                     1]
                                    [(= mode 1)
                                     (let-view ([(im im-found) (rt-cat-index-view cat-opt (field path slot) emp-im)])
                                       (if (and (>= (field path slot) 0) (not im-found))
                                           0
                                           (let ([pars-sh (shared-clone (field env params))]
                                                 [has-en (rt-opt-cat-has-enums? cat-opt)]
                                                 [emp-en (sql-enums-new)])
                                             (let-view ([pv (shared-deref pars-sh)]
                                                        [colls (rt-opt-colls-view dbh emp-cl)]
                                                        [enums (rt-opt-enums-view cat-opt emp-en)]
                                                        [po (rt-expr-opt-box-view ts nt-u)])
                                               (let-view ([(ps pn) (vec-slice pv)])
                                                 (with-view ([t tm -> owner] [al fi -> alias] [pcols proj -> cols] [pdir proj -> direct])
                                                   (let ([lbl (rt-table-label-cstr t al)]
                                                         [eb (bytes-empty)])
                                                     (let-view ([(ls ln) (rt-cstr-or-bytes-view lbl eb)]
                                                                [(pcs pcn) (vec-slice pcols)]
                                                                [(dcs dcn) (vec-slice pdir)])
                                                       (let-view ([prs (rt-proj-cols-view pcs pcn)])
                                                         (let ([ok (handle
                                                                     (sql-volcano-emit-ordered-node!
                                                                       vplan t (field tm table-id) (field t has-rich-cols)
                                                                       (field tm clustered-idx-id) ls ln im im-found path low high
                                                                       po nt-u ids cnt #t prs pcn dcs dcn
                                                                       ps pn colls enums has-en)
                                                                     [(PlanExprKey ke) (rt-ref-id ke)]
                                                                     [(PlanHasUdf nm nlen argc)
                                                                      (if (= dbh 0)
                                                                          #f
                                                                          (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
                                                                            (and (> xn 0)
                                                                                 (let-view ([db (slice-at xs 0)])
                                                                                   (with-view ([u db -> udfs])
                                                                                     (sql-function? u nm nlen argc #f))))))])])
                                                           (if ok
                                                               (begin
                                                                 (mut-set! out-applied (> (field path offset) 0))
                                                                 1)
                                                               (begin
                                                                 (mut-set! out-declined #t)
                                                                 0))))))))))))]
                                    [else
                                     (let-view ([(im im-found) (rt-cat-index-view cat-opt (field path slot) emp-im)])
                                       (if (and (>= (field path slot) 0) (not im-found))
                                           0
                                           (begin
                                             (rt-materialize-ordered-scan! env tm tcols proj path low high out-rs out-applied)
                                             1)))])))
                                )))))))))])
            )))))

(define-fn (rt-try-exec-ordered-offset-scan! [env : (Mut RtExecEnv)] [c : (Ref SqlCore)]
                                             [order-by : (Ref (Slice SqlTerm on))] [on : u64]
                                             [has-lim : bool] [lim-e : (Ref SqlExpr)]
                                             [has-off : bool] [off-e : (Ref SqlExpr)]
                                             [out : (Mut RtResultSet)]
                                             [out-limit-applied : (Mut bool)]) -> i32
  #:effects (RtExecSubq)
  (var [dummy-lim : SqlPlanLimits (SqlPlanLimits #xffffffffffffffff 0 #f #f)])
  (var [dummy-vp  : SqlPlan (sql-plan-new)])
  (var [dummy-dec : bool #f])
  (var [dummy-id  : i32 0])
  (var [dummy-er  : SqlResultRows (rt-empty-rows)])
  (let ([rc (rt-plan-ordered-offset-scan! env c order-by on has-lim lim-e has-off off-e
                                          #f dummy-lim 0 out out-limit-applied
                                          dummy-vp dummy-dec dummy-id dummy-er)])
    (if (and (= rc 0) (= (field env err) RT_SQLITE_OK)) 0 1)))

(define-fn (rt-try-exec-exists-semijoin! [env : (Mut RtExecEnv)] [c : (Ref SqlCore)]
                                         [n-order-by : i32] [has-lim : bool] [has-off : bool]
                                         [out : (Mut RtResultSet)]) -> i32
  #:effects (RtExecSubq)
  (let ([dbh (field env db-handle)])
    (when (or (rt-env-has-tx? env)
              (> (with-view ([os env -> outer-scopes]) (vec-len os)) 0)
              (= dbh 0)
              (rt-conn-has-extra-dbs? dbh))
      (return 0))
    (var [chk : SeExistsCheckOut (SeExistsCheckOut #f -1 0)])
    (let ([ok (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
                (and (> xn 0)
                     (let-view ([db (slice-at xs 0)])
                       (with-view ([u db -> udfs])
                         (sql-se-exists-semijoin-check! u c n-order-by has-lim has-off (field env early-stop-limit) chk)))))])
      (when (not ok) (return 0)))
    (match (rt-env-sdb-clone env)
      [(SdbNone) 0]
      [(SdbSome ssh)
       (match (rt-env-cat-clone env)
         [(CatNone) 0]
         [(CatSome csh)
          (with-view ([fr c -> from] [we c -> where-expr] [its c -> items])
            (let-view ([(fs fn) (boxed-slice-view fr)] [(is in) (boxed-slice-view its)])
              (when (= fn 0) (return 0))
              (let-view ([fi (slice-at fs 0)])
                (when (cstring-null? (field fi table-name)) (return 0))
                (let ([otm-opt (let-view ([(tn tnl) (cstring-view (field fi table-name))])
                                 (if (rt-opt-rs-some? (rt-cte-lookup env tn tnl))
                                     (TmNone)
                                     (let-view ([cat (shared-deref csh)]) (rt-catalog-find-table cat tn tnl))))])
                  (match otm-opt
                    [(TmNone) 0]
                    [(TmSome otsh)
                     (let-view ([otm (shared-deref otsh)])
                       (let ([onc (with-view ([ow otm -> owner]) (field (field ow layout) ncols))]
                             [owor (with-view ([ow otm -> owner]) (!= (field (field ow layout) without-rowid) 0))])
                         (when (or owor (<= onc 0) (> onc 64)) (return 0)))
                       (var [conj : (Array RtExprRef 32) (array-repeat (rt-expr-ref-null) 32)])
                       (var [n-conj : i32 0])
                       (let ([cok (let-view ([(ws wn) (optional-box-view we)])
                                    (and (> wn 0)
                                         (let-view ([w0 (slice-at ws 0)])
                                           (let-view #:mut ([cs (array-slice conj)])
                                             (rt-collect-conjuncts-arr! w0 cs 32 n-conj)))))])
                         (let ([ex-ref (let ([ei (field chk ex-idx)])
                                         (if (and cok (>= ei 0) (< ei n-conj) (< ei 32))
                                             (array-ref conj (zext u64 ei))
                                             (rt-expr-ref-null)))])
                           (when (rt-expr-ref-null? ex-ref) (return 0))
                           (let-view ([(exs exn) (rt-expr-ref-view ex-ref)])
                             (when (= exn 0) (return 0))
                             (let-view ([exe (slice-at exs 0)])
                               (let-view ([(sqs sqn) (optional-box-view (field exe subq))])
                                 (when (= sqn 0) (return 0))
                                 (let-view ([sq (slice-at sqs 0)])
                                   (with-view ([scs sq -> cores])
                                     (let-view ([(cs cn) (boxed-slice-view scs)])
                                       (when (= cn 0) (return 0))
                                       (let-view ([sc0 (slice-at cs 0)])
                                         (with-view ([ifr sc0 -> from])
                                           (let-view ([(ifs ifn) (boxed-slice-view ifr)])
                                             (when (= ifn 0) (return 0))
                                             (let-view ([ifi (slice-at ifs 0)])
                                               (when (cstring-null? (field ifi table-name)) (return 0))
                                               (let ([itm-opt (let-view ([(tn tnl) (cstring-view (field ifi table-name))])
                                                                (if (rt-opt-rs-some? (rt-cte-lookup env tn tnl))
                                                                    (TmNone)
                                                                    (let-view ([cat (shared-deref csh)]) (rt-catalog-find-table cat tn tnl))))])
                                                 (match itm-opt
                                                   [(TmNone) 0]
                                                   [(TmSome itsh)
                                                    (let-view ([itm (shared-deref itsh)] [sdb (shared-deref ssh)] [cat (shared-deref csh)])
                                                      (let ([inc (with-view ([ow itm -> owner]) (field (field ow layout) ncols))]
                                                            [iwor (with-view ([ow itm -> owner]) (!= (field (field ow layout) without-rowid) 0))])
                                                        (when (or iwor (<= inc 0) (> inc 64)) (return 0)))
                                                      (let ([pars-sh (shared-clone (field env params))]
                                                            [emp-cl (sql-collations)]
                                                            [emp-t  (vec-new #:types (RtExprRef))])
                                                        (var [out-cols : SqlResultColumns (rt-empty-cols)])
                                                        (var [out-rows : SqlResultRows (rt-empty-rows)])
                                                        (let-view ([pv (shared-deref pars-sh)]
                                                                   [colls (rt-opt-colls-view dbh emp-cl)]
                                                                   [(et etn) (vec-slice emp-t)])
                                                          (let-view ([(ps pn) (vec-slice pv)])
                                                            (with-view ([eng sdb -> engine] [ixs cat -> indexes]
                                                                        [ot otm -> owner] [it itm -> owner])
                                                              (let ([ilbl (rt-table-label-cstr it (field ifi alias))])
                                                                (let-view ([ipview (rt-predicates-view et etn ps pn ilbl colls)])
                                                                  (let ([rc
                                                                         (handle
                                                                           (sql-try-exec-exists-semijoin!
                                                                             eng c ot (zext u32 (field otm table-id))
                                                                             it (zext u32 (field itm table-id))
                                                                             ixs colls (field chk ex-idx)
                                                                             (zext u64 (field chk n-conj))
                                                                             out-cols out-rows)
                                                                           [(PlanHoisted child) (rt-plan-hoisted? env child)]
                                                                           [(ExAllocScopeId) (rt-alloc-scope-id)]
                                                                           [(ExIndexFanout slot)
                                                                            (let ([emp-im (sql-index-empty)]
                                                                                  [cat-opt2 (CatSome (shared-clone csh))])
                                                                              (let-view ([(im ok2) (rt-cat-index-view cat-opt2 slot emp-im)])
                                                                                (if ok2 (rt-env-est-index-eq-fanout env im) 100.0)))]
                                                                           [(ExConstIntBound ce _ii out-i)
                                                                            (handle (sql-integer-bound! ipview it ce out-i)
                                                                              [(PrimaryInteger expr value) (rt-primary-integer-resolve! env expr value)])]
                                                                           [(ExEvalRowExpr ce rid hr row nc cols sid _wo ov)
                                                                            (with-view ([cv cols -> values])
                                                                              (let-view ([(cs cn) (boxed-slice-view cv)])
                                                                                (rt-eval-expr! env ce (> cn 0) cs cn #t row nc rid hr sid ov)))
                                                                            (= (field env err) RT_SQLITE_OK)]
                                                                           [(ExEvalRowWhere ce rid hr row nc cols sid _wo)
                                                                            (let ([w (with-view ([cv cols -> values])
                                                                                       (let-view ([(cs cn) (boxed-slice-view cv)])
                                                                                         (rt-eval-where-truthy! env ce (> cn 0) cs cn #t row nc rid hr sid)))])
                                                                              (if (!= (field env err) RT_SQLITE_OK) -1 w))]
                                                                           [(ExAnalyzePkIdx we2 skip _io wi opk ocov osec oac oie oiid olo ohi)
                                                                            (var [fpreds : (Array RtExprRef 32) (array-repeat (rt-expr-ref-null) 32)])
                                                                            (var [npu : u64 0])
                                                                            (var [cnt : i32 0])
                                                                            (let-view #:mut ([fp (array-slice fpreds)])
                                                                              (when (rt-collect-conjuncts-arr! we2 fp 32 cnt)
                                                                                (let ([c0 cnt])
                                                                                  (when (and (>= skip 0) (< skip c0) (<= c0 32))
                                                                                    (let ([k (zext u64 skip)] [cn2 (zext u64 c0)])
                                                                                      (loop ([j : u64 (+ k 1)]) #:invariant (and (>= j 1) (<= j cn2) (<= cn2 32))
                                                                                        (when (< j cn2)
                                                                                          (slice-set! fp (- j 1) (slice-ref fp j))
                                                                                          (recur (+! j 1))))
                                                                                      (set! cnt (- c0 1)))))
                                                                                (let ([c1 cnt])
                                                                                  (set! npu (if (> c1 0) (min (zext u64 c1) 32) 0)))))
                                                                            (let ([npu2 (min npu 32)])
                                                                              (let-view ([fpa (array-slice fpreds)])
                                                                                (let-view ([fps (sub-slice fpa 0 npu2)])
                                                                                  (var [cov-arr : (Array bool 32) (array-repeat #f 32)])
                                                                                  (let-view #:mut ([ca (array-slice cov-arr)])
                                                                                    (let-view #:mut ([cs-c (sub-slice ca 0 npu2)])
                                                                                      (rt-analyze-pk-preds! env fps npu2 otm (field fi alias) opk cs-c npu2)))
                                                                                  (var [cm-u : u32 0])
                                                                                  (for-index ([ci npu2])
                                                                                    (when (and (< ci 32) (array-ref cov-arr ci))
                                                                                      (set! cm-u (bitor cm-u (shl (trunc u32 1) (trunc u32 ci))))))
                                                                                  (mut-set! ocov cm-u)
                                                                                  (mut-set! osec #f) (mut-set! oac #f) (mut-set! oie #f) (mut-set! oiid 0)
                                                                                (bytes-clear! olo) (bytes-clear! ohi)
                                                                                (when (and wi (not (field opk empty-range)) (not (field opk is-point))
                                                                                           (> npu2 0) (not (field fi not-indexed)))
                                                                                  (var [ip : RtIdxPlan (rt-idx-plan-empty)])
                                                                                  (rt-analyze-index-preds! env fps npu2 otm (field fi alias)
                                                                                                           (field fi not-indexed) (field fi indexed-by) #f ip)
                                                                                  (when (field ip use-index)
                                                                                    (let ([emp-im (sql-index-empty)]
                                                                                          [cat-opt3 (CatSome (shared-clone csh))])
                                                                                      (let-view ([(im ok2) (rt-cat-index-view cat-opt3 (field ip index-slot) emp-im)])
                                                                                        (when (and ok2 (>= (field im engine-idx-id) 0))
                                                                                          (mut-set! osec #t)
                                                                                          (mut-set! oac (field ip all-conj-covered))
                                                                                          (mut-set! oie (field ip empty-range))
                                                                                          (mut-set! oiid (zext u32 (field im engine-idx-id)))
                                                                                          (mut-set! olo (replace-field! ip lo (bytes-empty)))
                                                                                          (mut-set! ohi (replace-field! ip hi (bytes-empty)))))))))))
                                                                            (if (!= (field env err) RT_SQLITE_OK) 1 0)]
                                                                           [(ExInitProjCols scols hr ocols)
                                                                            (with-view ([sv scols -> values])
                                                                              (let-view ([(scs scn) (boxed-slice-view sv)])
                                                                                (rt-projection-item-schema! env is in scs scn hr ocols)))]
                                                                           [(ExSetError code msg mn) (rt-exec-set-error-slice! env code msg mn)])])
                                                                    (set-field! out cols out-cols)
                                                                    (set-field! out rows out-rows)
                                                                    (when (and (!= rc 0) (!= (field env err) RT_SQLITE_OK))
                                                                      (rt-result-set-clear! out))
                                                                    rc))))))))])))))))))))))))])))))])])))

;; Zero-copy `with-epoch` non-object direct-base-scan helper (statically 0 `Suspend`).
(define-fn (rt-direct-base-scan-nonobj! [env : (Mut RtExecEnv)]
                                        [tcs : (Ref (Slice SqlResultColumn tcn))] [tcn : u64]
                                        [eng : (Ref DbEngine)]
                                        [enums : (Ref SqlEnums)] [colls : (Ref SqlCollations)]
                                        [t : (Ref SqlTable)] [tid : u32] [lbl : (Ref CString)]
                                        [im : (Ref SqlIndex)] [has-im : bool]
                                        [path : (Mut SqlBasePlan)]
                                        [ca : (Mut (SqlExecCache u64))] [has-ca : bool]
                                        [allow-sc : bool]
                                        [tm-key : u64] [pred-key : u64] [a-key : u64] [b-key : u64]
                                        [po : (Ref (Slice (OptionalBox SqlExpr) np))] [np : u64]
                                        [ids : (Ref (Slice i32 nr))] [nr : u64]
                                        [its-s : (Ref (Slice SqlItem ni))]
                                        [dcs : (Ref (Slice i32 ni))] [ni : u64]
                                        [proj-mask : u64] [sid : u64] [row-lim : u64]
                                        [out-rows : (Mut SqlResultRows)]) -> i32
  (handle
    (sql-exec-direct-base-scan!
      eng enums colls t tid lbl im has-im path
      ca has-ca allow-sc tm-key pred-key a-key b-key
      po np ids nr its-s dcs ni proj-mask sid row-lim out-rows)
    [(CpLookupColumn spec rid ov) (sql-engine-column-nonobj! eng spec rid ov)]
    [(CpLookupKColumn spec ktid pk n ov) (rt-eng-cp-lookup-kcol-nonobj! eng spec ktid pk n ov)]
    [(XsMarkIdxRowLookup) (set-field! env index-row-lookup #t)]
    [(XsEvalExpr co nc2 e rid hr row rn sid2 _raw ov)
     (rt-xs-eval-expr-nosubq! env tcs tcn co nc2 e rid hr row rn sid2 ov)]
    [(XsEvalWhere co nc2 e rid hr row rn sid2)
     (rt-xs-eval-where-nosubq! env tcs tcn co nc2 e rid hr row rn sid2)]
    [(XsCheckInterrupt) (rt-env-check-interrupt! env)]
    [(XsAllocScopeId) (rt-alloc-scope-id)]
    [(XsSetError code msg n) (rt-exec-set-error-slice! env code msg n)]
    [(ReadContinue) (= (field env err) RT_SQLITE_OK)]
    [(PlanHoisted ch) (rt-plan-hoisted? env ch)]
    [(PlanOuter ch)
     (with-view ([tbl ch -> tbl] [col ch -> col])
       (let ([emp-c (vec-new #:types (SqlResultColumn))])
         (let-view ([(ec2 ecn2) (vec-slice emp-c)])
           (!= (rt-scope-has-col? env ec2 ecn2 #f ec2 ecn2 #f tbl col) 0))))]
    [(ScopeColBind ch a co)
     (let ([emp-r (vec-new #:types (SqlResultCell))]
           [emp-c (vec-new #:types (SqlResultColumn))])
       (var [dv : SqlResultCell (sql-null-cell)])
       (let-view ([(er ern) (vec-slice emp-r)] [(ec2 ecn2) (vec-slice emp-c)])
         (> (rt-scope-resolve-col-fast! env ch
              #t tcs tcn #f er ern 0 #f sid
              #f ec2 ecn2 #f er ern 0 #f #f dv a co) 0)))]
    [(SeEvalExpr ex ov)
     (let ([emp-r (vec-new #:types (SqlResultCell))])
       (let-view ([(er ern) (vec-slice emp-r)])
         (rt-eval-expr-nosubq! env ex #t tcs tcn #f er ern 0 #f sid ov)
         (= (field env err) RT_SQLITE_OK)))]
    [(SeCheckInterrupt) (rt-env-check-pause! env)]))

(define-fn (rt-try-exec-single-table-direct! [env : (Mut RtExecEnv)] [c : (Ref SqlCore)]
                                             [n-order-by : i32] [has-lim : bool] [has-off : bool]
                                             [out : (Mut RtResultSet)]) -> i32
  #:effects (RtExecSubq)
  (let ([dbh (field env db-handle)])
    (when (= dbh 0) (return 0))
    (let ([elig (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
                  (and (> xn 0)
                       (let-view ([db (slice-at xs 0)])
                         (with-view ([u db -> udfs])
                           (sql-se-direct-single-eligible? u c n-order-by has-lim has-off
                                                           (field env early-stop-limit)
                                                           (field env single-db-bound)
                                                           (or (with-view ([tb db -> temp-db]) (not (box-empty? tb)))
                                                               (with-view ([att db -> attached]) (> (vec-len att) 0))))))))])
      (when (not elig) (return 0)))
    (match (rt-env-cat-clone env)
      [(CatNone) 0]
      [(CatSome csh)
       (with-view ([fr c -> from] [we c -> where-expr] [its c -> items])
         (let-view ([(fs fn) (boxed-slice-view fr)] [(is in) (boxed-slice-view its)])
           (when (= fn 0) (return 0))
           (let-view ([fi (slice-at fs 0)])
             (when (cstring-null? (field fi table-name)) (return 0))
             (let ([tm-opt (let-view ([(tn tnl) (cstring-view (field fi table-name))])
                             (if (rt-opt-rs-some? (rt-cte-lookup env tn tnl))
                                 (TmNone)
                                 (let-view ([cat (shared-deref csh)]) (rt-catalog-find-table cat tn tnl))))])
               (match tm-opt
                 [(TmNone) 0]
                 [(TmSome tsh)
                  (let-view ([tm (shared-deref tsh)])
                    (let ([nc (with-view ([ow tm -> owner]) (field (field ow layout) ncols))]
                          [wor (with-view ([ow tm -> owner]) (!= (field (field ow layout) without-rowid) 0))])
                      (when (or wor (<= nc 0) (> nc 64)) (return 0)))
                    (when (not (cstring-null? (field fi indexed-by)))
                      (let ([has-i (let-view ([cat (shared-deref csh)] [(ibs ibn) (cstring-view (field fi indexed-by))])
                                     (with-view ([ow tm -> owner])
                                       (rt-catalog-table-has-index? cat ow ibs ibn)))])
                        (when (not has-i) (return 0))))
                    (var [tcols : SqlResultColumns (rt-empty-cols)])
                    (with-view ([t tm -> owner])
                      (ignore (rt-fill-table-cols! dbh t (field fi alias) #f tcols)))
                    ;; Pre-hoist WHERE subqueries if present
                    (let-view ([(ws wn) (optional-box-view we)])
                      (when (> wn 0)
                        (let-view ([w0 (slice-at ws 0)])
                          (when (and (field env allow-hoist) (field (field w0 facts) subquery))
                            (rt-pre-hoist-where! env w0 #f tcols #t)
                            (when (!= (field env err) RT_SQLITE_OK) (return 1)))
                          (when (and (rt-env-has-tx? env) (rt-expr-has-unhoisted-subquery? env w0))
                            (return 0)))))
                    (var [conj-buf : (Array RtExprRef 32) (array-repeat (rt-expr-ref-null) 32)])
                    (var [n-conj : i32 0])
                    (let ([cok (let-view ([(ws wn) (optional-box-view we)])
                                 (if (= wn 0)
                                     #t
                                     (let-view ([w0 (slice-at ws 0)])
                                       (let-view #:mut ([cb (array-slice conj-buf)])
                                         (rt-collect-conjuncts-arr! w0 cb 32 n-conj)))))])
                      (when (not cok) (return 0))
                      (let ([nc-u : u64 (if (> n-conj 0) (min (zext u64 n-conj) 32) 0)])
                        (var [dp : SqlDirectPlanOut (SqlDirectPlanOut #f #f 0 (array-repeat (trunc i32 -1) 32))])
                        (let ([pok (with-view ([t tm -> owner])
                                     (let ([lbl (rt-table-label-cstr t (field fi alias))])
                                       (let-view ([cba (array-slice conj-buf)])
                                         (let-view ([cbs (sub-slice cba 0 nc-u)])
                                           (let-view ([po (rt-expr-opt-box-view cbs nc-u)])
                                             (handle (sql-direct-plan-single-table! c t lbl po nc-u dp)
                                               [(PlanHoisted child) (rt-plan-hoisted? env child)]
                                               [(AggDetectSearch ex)
                                                (var [spi : SqlSearchPredInfo (SqlSearchPredInfo 0 #f #f #f 0 0)])
                                                (rt-detect-search-pred! env t ex spi)]))))))])
                          (when (not pok) (return 0))
                          (let ([tid (zext u32 (field tm table-id))]
                                [sid (if (field dp need-scope-id) (rt-alloc-scope-id) 0)]
                                [row-lim : u64 (if (> (field env early-stop-limit) 0)
                                                   (zext u64 (field env early-stop-limit))
                                                   #xffffffffffffffff)]
                                [cat-opt (CatSome (shared-clone csh))]
                                [sdb-opt (rt-env-sdb-clone env)]
                                [emp-en (sql-enums-new)]
                                [emp-cl (sql-collations)]
                                [emp-im (sql-index-empty)])
                            (var [req : SqlBaseRequest
                                   (SqlBaseRequest -1 (field dp proj-mask) 0 tid
                                                   (not (cstring-null? (field fi indexed-by)))
                                                   (field fi not-indexed) #t #f #f #f)])
                            (let-view ([cba (array-slice conj-buf)])
                              (let-view ([cbs (sub-slice cba 0 nc-u)])
                                (ignore
                                  (rt-with-base-plan! env tm (field fi alias) cbs nc-u req (field fi indexed-by) (path ids cnt)
                                     (when (and (rt-env-has-tx? env) (= (field path mode) SCAN_MODE_EMPTY))
                                       (rt-env-with-tx! env (lambda ([tx : (Mut TxState)]) (sql-track-base! tx path)) (void)))
                                     (with-view ([tcv tcols -> values])
                                       (let-view ([(tcs tcn) (boxed-slice-view tcv)])
                                         (with-view #:mut ([oc out -> cols])
                                           (rt-projection-item-schema! env is in tcs tcn #t oc))))
                                     (when (!= (field path mode) SCAN_MODE_EMPTY)
                                       (let* ([has-outer (> (with-view ([os env -> outer-scopes]) (vec-len os)) 0)]
                                              [no-ctes (= (with-view ([cs env -> cte-stack]) (vec-len cs)) 0)]
                                              [allow-sc0 (and (= (field path mode) SCAN_MODE_FULL) has-outer (= nc-u 1)
                                                              (field env allow-scalar-index) (field env allow-hoist)
                                                              no-ctes (= (field env early-stop-limit) 1) (= cnt 1))]
                                              [p0-idx : i32 (if (and allow-sc0 (> cnt 0)) (slice-ref ids 0) -1)]
                                              [p0-ref : RtExprRef (if (and allow-sc0 (>= p0-idx 0) (< (zext u64 p0-idx) nc-u))
                                                                      (slice-ref cbs (zext u64 p0-idx))
                                                                      (rt-expr-ref-null))]
                                              [allow-sc (and allow-sc0 (not (rt-expr-ref-null? p0-ref)))]
                                              [tm-key (rt-ref-id tm)]
                                              [pred-key (rt-expr-ref-id p0-ref)])
                                         (var [a-key : u64 0])
                                         (var [b-key : u64 0])
                                         (when allow-sc
                                           (let-view ([(es en) (rt-expr-ref-view p0-ref)])
                                             (when (> en 0)
                                               (let-view ([p0 (slice-at es 0)])
                                                 (let-view ([(as an) (optional-box-view (field p0 a))]
                                                            [(bs bn) (optional-box-view (field p0 b))])
                                                   (when (> an 0) (let-view ([a0 (slice-at as 0)]) (set! a-key (rt-ref-id a0))))
                                                   (when (> bn 0) (let-view ([b0 (slice-at bs 0)]) (set! b-key (rt-ref-id b0)))))))))
                                         (var [ec-box : (OptionalBox (SqlExecCache u64)) (box-empty #:types ((SqlExecCache u64)))])
                                         (when allow-sc
                                           (rt-env-ensure-exec-cache! env)
                                           (with-view #:mut ([ec env -> exec-cache]) (swap! ec-box ec)))
                                         (var [def-ca : (SqlExecCache u64) (sql-exec-cache-new #:types (u64))])
                                         (var [out-rows : SqlResultRows (rt-empty-rows)])
                                         (var [rc : i32 RT_SQLITE_OK])
                                         (let ([has-ca (and allow-sc (not (box-empty? ec-box)))]
                                               [tx-addr (rt-env-tx-addr env)])
                                           (let-view ([enums (rt-opt-enums-view cat-opt emp-en)]
                                                      [colls (rt-opt-colls-view dbh emp-cl)]
                                                      [(im im-found) (rt-cat-index-view cat-opt (field (field path idx) slot) emp-im)]
                                                      [po (rt-expr-opt-box-view cbs nc-u)]
                                                      [dcs-a (array-slice (field dp direct-col))]
                                                      [(ecs ecn) (optional-box-mut-view ec-box)])
                                             (let ([has-im (and (field path covering) im-found)]
                                                   [ni2 (min in 32)])
                                               (let-view ([dcs (sub-slice dcs-a 0 ni2)] [its-s (sub-slice is 0 ni2)])
                                                 (with-view ([t tm -> owner] [tcv tcols -> values])
                                                   (let ([lbl (rt-table-label-cstr t (field fi alias))])
                                                     (let-view ([(tcs tcn) (boxed-slice-view tcv)])
                                                       (let [no-subq (and (not (rt-expr-opt-boxes-have-subq? po nc-u))
                                                                          (not (rt-items-have-subq? its-s ni2)))])
                                                       (set! rc
                                                             (if (and (= tx-addr 0) no-subq (let-view ([s (rt-borrow-opt-sdb sdb-opt)]) (rt-opt-sdb-is-nonobj? s)))
                                                                 (if (and has-ca (> ecn 0))
                                                                     (let-view #:mut ([ca (slice-at ecs 0)])
                                                                       (let-view ([s (rt-borrow-opt-sdb sdb-opt)])
                                                                         (match s
                                                                           [(SdbNone) RT_SQLITE_ERROR]
                                                                           [(SdbSome ssh)
                                                                            (let-view ([sdb (shared-deref ssh)])
                                                                              (with-view ([eng sdb -> engine])
                                                                                (rt-direct-base-scan-nonobj!
                                                                                  env tcs tcn eng enums colls t tid lbl im has-im path
                                                                                  ca #t allow-sc tm-key pred-key a-key b-key
                                                                                  po nc-u ids cnt its-s dcs ni2
                                                                                  (field dp proj-mask) sid row-lim out-rows)))])))
                                                                     (let-view ([s (rt-borrow-opt-sdb sdb-opt)])
                                                                       (match s
                                                                         [(SdbNone) RT_SQLITE_ERROR]
                                                                         [(SdbSome ssh)
                                                                          (let-view ([sdb (shared-deref ssh)])
                                                                            (with-view ([eng sdb -> engine])
                                                                              (rt-direct-base-scan-nonobj!
                                                                                env tcs tcn eng enums colls t tid lbl im has-im path
                                                                                def-ca #f #f tm-key pred-key a-key b-key
                                                                                po nc-u ids cnt its-s dcs ni2
                                                                                (field dp proj-mask) sid row-lim out-rows)))])))
                                                                 (handle
                                                                   (if (and has-ca (> ecn 0))
                                                                       (let-view #:mut ([ca (slice-at ecs 0)])
                                                                         (if (!= tx-addr 0)
                                                                             (let-view ([(txs txn) (rt-handle-mut-view #:types (TxState) tx-addr)])
                                                                               (if (> txn 0)
                                                                                   (let-view #:mut ([tx (slice-at txs 0)])
                                                                                     (sql-exec-direct-base-scan-tx!
                                                                                       tx enums colls t tid lbl im has-im path
                                                                                       ca #t allow-sc tm-key pred-key a-key b-key
                                                                                       po nc-u ids cnt its-s dcs ni2
                                                                                       (field dp proj-mask) sid row-lim out-rows))
                                                                                   1))
                                                                             (let-view ([s (rt-borrow-opt-sdb sdb-opt)])
                                                                               (match s
                                                                                 [(SdbNone) 1]
                                                                                 [(SdbSome ssh)
                                                                                  (let-view ([sdb (shared-deref ssh)])
                                                                                    (with-view ([eng sdb -> engine])
                                                                                      (sql-exec-direct-base-scan-obj!
                                                                                        eng enums colls t tid lbl im has-im path
                                                                                        ca #t allow-sc tm-key pred-key a-key b-key
                                                                                        po nc-u ids cnt its-s dcs ni2
                                                                                        (field dp proj-mask) sid row-lim out-rows)))]))))
                                                                       (if (!= tx-addr 0)
                                                                           (let-view ([(txs txn) (rt-handle-mut-view #:types (TxState) tx-addr)])
                                                                             (if (> txn 0)
                                                                                 (let-view #:mut ([tx (slice-at txs 0)])
                                                                                   (sql-exec-direct-base-scan-tx!
                                                                                     tx enums colls t tid lbl im has-im path
                                                                                     def-ca #f #f tm-key pred-key a-key b-key
                                                                                     po nc-u ids cnt its-s dcs ni2
                                                                                     (field dp proj-mask) sid row-lim out-rows))
                                                                                 1))
                                                                           (let-view ([s (rt-borrow-opt-sdb sdb-opt)])
                                                                             (match s
                                                                               [(SdbNone) 1]
                                                                               [(SdbSome ssh)
                                                                                (let-view ([sdb (shared-deref ssh)])
                                                                                  (with-view ([eng sdb -> engine])
                                                                                    (sql-exec-direct-base-scan-obj!
                                                                                      eng enums colls t tid lbl im has-im path
                                                                                      def-ca #f #f tm-key pred-key a-key b-key
                                                                                      po nc-u ids cnt its-s dcs ni2
                                                                                      (field dp proj-mask) sid row-lim out-rows)))]))))
                                                                   [(CpLookupColumn spec rid ov) (rt-env-cp-lookup-col! env spec rid ov)]
                                                                   [(CpLookupKColumn spec ktid pk n ov) (rt-env-cp-lookup-kcol! env spec ktid pk n ov)]
                                                                   [(XsMarkIdxRowLookup) (set-field! env index-row-lookup #t)]
                                                                   [(XsEvalExpr co nc2 e rid hr row rn sid2 _raw ov)
                                                                    (rt-xs-eval-expr! env tcs tcn co nc2 e rid hr row rn sid2 ov)]
                                                                   [(XsEvalWhere co nc2 e rid hr row rn sid2)
                                                                    (rt-xs-eval-where! env tcs tcn co nc2 e rid hr row rn sid2)]
                                                                   [(XsCheckInterrupt) (rt-env-check-pause! env)]
                                                                   [(XsAllocScopeId) (rt-alloc-scope-id)]
                                                                   [(XsSetError code msg n) (rt-exec-set-error-slice! env code msg n)]
                                                                   [(ReadContinue) (= (field env err) RT_SQLITE_OK)]
                                                                   [(PlanHoisted ch) (rt-plan-hoisted? env ch)]
                                                                   [(PlanOuter ch)
                                                                    (with-view ([tbl ch -> tbl] [col ch -> col])
                                                                      (let ([emp-c (vec-new #:types (SqlResultColumn))])
                                                                        (let-view ([(ec2 ecn2) (vec-slice emp-c)])
                                                                          (!= (rt-scope-has-col? env ec2 ecn2 #f ec2 ecn2 #f tbl col) 0))))]
                                                                   [(ScopeColBind ch a co)
                                                                    (let ([emp-r (vec-new #:types (SqlResultCell))]
                                                                          [emp-c (vec-new #:types (SqlResultColumn))])
                                                                      (var [dv : SqlResultCell (sql-null-cell)])
                                                                      (let-view ([(er ern) (vec-slice emp-r)] [(ec2 ecn2) (vec-slice emp-c)])
                                                                        (> (rt-scope-resolve-col-fast! env ch
                                                                             #t tcs tcn #f er ern 0 #f sid
                                                                             #f ec2 ecn2 #f er ern 0 #f #f dv a co) 0)))]
                                                                   [(SeEvalExpr ex ov)
                                                                    (let ([emp-r (vec-new #:types (SqlResultCell))])
                                                                      (let-view ([(er ern) (vec-slice emp-r)])
                                                                        (rt-eval-expr! env ex #t tcs tcn #f er ern 0 #f sid ov)
                                                                        (= (field env err) RT_SQLITE_OK)))]
                                                                   [(SeCheckInterrupt) (rt-env-check-pause! env)])))))))))
                                           (when allow-sc
                                             (with-view #:mut ([ec env -> exec-cache]) (swap! ec-box ec)))
                                           (if (and (= rc RT_SQLITE_OK) (= (field env err) RT_SQLITE_OK))
                                               (set-field! out rows out-rows)
                                               (rt-result-set-clear! out))))))))
                            1))))))])))))])))

;; ============================================================================
;; 5. Pipelined INLJ & Cached Pipeline Execution
;; ============================================================================

(define-fn (rt-pipe-bind-tables! [env : (Ref RtExecEnv)] [cat : (Ref RtCatalogSnap)]
                                 [plan : (Ref SqlPipeline)] [c : (Ref SqlCore)]
                                 [has-tables : bool] [tables : (Ref (Slice OptTableMeta nt))] [nt : u64]
                                 [step-tms : (Mut (Vec (Shared RtTableMeta)))]
                                 [all-cols : (Mut SqlResultColumns)]) -> bool
  (vec-clear! step-tms)
  (let ([n-steps (if (> (field plan count) 0) (min (zext u64 (field plan count)) 16) 0)]
        [tot-w (if (> (field plan width) 0) (zext u64 (field plan width)) 0)]
        [dbh (field env db-handle)]
        [emp-cl (sql-collations)])
    (sql-columns-init! all-cols tot-w)
    (with-view ([fr c -> from])
      (let-view ([(fs fn) (boxed-slice-view fr)]
                 [colls (rt-opt-colls-view dbh emp-cl)])
        (for-index ([i n-steps])
          (let* ([st (with-view ([sts plan -> steps]) (array-ref sts i))]
                 [src-u (if (>= (field st source) 0) (zext u64 (field st source)) nt)]
                 [tm-opt (if has-tables
                             (if (< src-u nt) (let-view ([s (slice-at tables src-u)]) (rt-opt-tm-clone s)) (TmNone))
                             (rt-catalog-table-at cat (field st table-id)))])
            (match tm-opt
              [(TmNone) (return #f)]
              [(TmSome tsh)
               (let ([ok (let-view ([tm (shared-deref tsh)])
                           (let ([nc (with-view ([ow tm -> owner]) (field (field ow layout) ncols))])
                             (and (= (field tm table-id) (field st table-id)) (= nc (field st width)))))])
                 (when (not ok) (return #f))
                 (let-view ([tm (shared-deref tsh)])
                   (with-view ([ow tm -> owner])
                     (let ([lbl (if (< src-u fn)
                                    (let-view ([fi (slice-at fs src-u)]) (rt-table-label-cstr ow (field fi alias)))
                                    (rt-table-label-cstr ow (cstring-null)))]
                           [off (if (>= (field st offset) 0) (zext u64 (field st offset)) tot-w)]
                           [eb (bytes-empty)])
                       (with-view #:mut ([av all-cols -> values])
                         (let-view #:mut ([(acs acn) (boxed-slice-mut-view av)])
                           (let-view ([(ls ln) (rt-cstr-or-bytes-view lbl eb)])
                             (ignore (sql-columns-table! acs acn off ow ls ln #f colls))))))))
                 (vec-push! step-tms tsh))])))
        #t))))

(define-fn (rt-pipe-init-steps! [env : (Mut RtExecEnv)] [plan : (Ref SqlPipeline)]
                                [step-tms : (Ref (Vec (Shared RtTableMeta)))]
                                [step-hr : (Mut (Slice bool 16))]
                                [step-cids : (Mut (Slice i32 16))]) -> Unit
  (let ([n-steps (min (if (> (field plan count) 0) (zext u64 (field plan count)) 0) 16)]
        [sdb-opt (rt-env-sdb-clone env)])
    (let-view ([(ts tn) (vec-slice step-tms)])
      (for-index ([i n-steps])
        (when (< i tn)
          (let ([wor (let-view ([tsh (slice-at ts i)])
                       (let-view ([tm (shared-deref tsh)])
                         (with-view ([ow tm -> owner]) (!= (field (field ow layout) without-rowid) 0))))])
            (slice-set! step-hr i (not wor))
            (when wor
              (let* ([st (with-view ([sts plan -> steps]) (array-ref sts i))]
                     [tid (zext u32 (field st table-id))]
                     [cid (if (rt-env-has-tx? env)
                              (rt-env-with-tx! env (lambda ([tx : (Mut TxState)]) (tx-table-clustered-idx tx tid)) -1)
                              (match (rt-opt-sdb-clone sdb-opt)
                                [(SdbNone) -1]
                                [(SdbSome ssh)
                                 (let-view ([sdb (shared-deref ssh)])
                                   (with-view ([eng sdb -> engine]) (db-engine-table-clustered-idx eng tid)))]))])
                (slice-set! step-cids i cid)))))))))

(define-fn (rt-pipe-decode-step! [step-tms : (Ref (Vec (Shared RtTableMeta)))]
                                 [sk : i32] [key : i64]
                                 [raw : (Ref (Slice u8 rlen))] [rlen : u64]
                                 [mask : u64]
                                 [out : (Mut (Slice SqlResultCell w))] [w : u64]) -> bool
  (when (< sk 0) (return #f))
  (let ([sku (zext u64 sk)])
    (let-view ([(ts tn) (vec-slice step-tms)])
      (and (< sku tn)
           (let-view ([tsh (slice-at ts sku)])
             (let-view ([tm (shared-deref tsh)])
               (with-view ([ow tm -> owner])
                 (xs-decode-table-row-into! ow key raw rlen mask out w))))))))

(define-fn (rt-pipe-coerce-bounds! [enums : (Ref SqlEnums)]
                                   [step-tms : (Ref (Vec (Shared RtTableMeta)))]
                                   [sk : i32] [col : i32]
                                   [laff : u8] [raff : u8] [coll : u8] [desc : bool]
                                   [v : (Ref SqlResultCell)]
                                   [lo : (Mut SqlIndexKey)] [hi : (Mut SqlIndexKey)]) -> i32
  (when (< sk 0) (return (if (sql-se-join-index-bounds! lo hi v laff raff coll desc) 1 -1)))
  (let ([sku (zext u64 sk)])
    (let-view ([(ts tn) (vec-slice step-tms)])
      (if (< sku tn)
          (let-view ([tsh (slice-at ts sku)])
            (let-view ([tm (shared-deref tsh)])
              (with-view ([ow tm -> owner])
                (handle (sql-se-pipeline-coerce-bounds! ow #t col laff raff coll desc v lo hi)
                  [(RichEnumLookup tid lbl ln) (sql-enums-rich-lookup enums tid lbl ln)]
                  [(RichEnumFindByName nm nl) (sql-enums-rich-find-by-name enums nm nl)]
                  [(RichEnumGetInfo tid idx ob) (sql-enums-rich-get-info enums tid idx ob)]))))
          (if (sql-se-join-index-bounds! lo hi v laff raff coll desc) 1 -1)))))

(define-fn (rt-try-exec-pipelined-inlj! [env : (Mut RtExecEnv)] [c : (Ref SqlCore)]
                                        [tables : (Ref (Slice OptTableMeta nf))]
                                        [srcs : (Ref (Slice RtPlanSourceRaw nf))] [nf : u64]
                                        [steps : (Ref (Slice SqlJoinPlanStep nf))]
                                        [j-sources : (Ref (Slice SqlJoinSource nf))]
                                        [preds : (Ref (Slice RtExprRef np))]
                                        [initial : (Ref (Slice SqlJoinPredicate np))] [np : u64]
                                        [masks : (Ref (Slice u64 nf))]
                                        [n-order-by : i32] [has-lim : bool] [has-off : bool]
                                        [pipe-slot : (Mut (OptionalBox SqlPipeline))]
                                        [out : (Mut RtResultSet)]) -> i32
  #:effects (RtExecSubq)
  (when (or (< nf 2) (> nf 16) (= np 0) (> np 128)) (return 0))
  (let ([dbh (field env db-handle)])
    (when (= dbh 0) (return 0))
    (match (rt-env-cat-clone env)
      [(CatNone) 0]
      [(CatSome csh)
       (var [tids : (Array i32 16) (array-repeat (trunc i32 0) 16)])
       (for-index ([i nf])
         (let-view ([tm-opt (slice-at tables i)])
           (match tm-opt
             [(TmNone) (return 0)]
             [(TmSome tsh) (let-view ([tm (shared-deref tsh)]) (array-set! tids i (field tm table-id)))])))
       (let* ([has-outer (> (with-view ([os env -> outer-scopes]) (vec-len os)) 0)]
              [tx-clean (if (rt-env-has-tx? env)
                            (rt-env-with-tx-ref env
                              (lambda ([tx : (Ref TxState)]) (and (field tx read-only) (sql-stream-clean? tx)))
                              #f)
                            #t)])
         (var [plan : SqlPipeline
                (SqlPipeline 0 0 0 0
                  (array-repeat (SqlPipelineStep 0 0 0 0 0 0 -1 -1 0 #f -1 0 0 0 0 0
                                  (SqlJoinTerms (array-repeat 0 16) (array-repeat #f 16) 0 -1 0 0)) 16)
                  (array-repeat (trunc i32 -1) 32)
                  (array-repeat (trunc i32 0) 128)
                  (array-repeat (trunc i32 0) 128)
                  #f #f 0 0)])
         (let ([prep-ok
                (let-view ([cat (shared-deref csh)]
                           [tids-a (array-slice tids)]
                           [sv (rt-plan-sources-view srcs nf)]
                           [po (rt-expr-opt-box-view preds np)])
                  (let-view ([tids-s (sub-slice tids-a 0 nf)])
                    (with-view ([ixs cat -> indexes])
                      (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
                        (and (> xn 0)
                             (let-view ([db (slice-at xs 0)])
                               (with-view ([u db -> udfs])
                                 (let ([emp-c (vec-new #:types (SqlResultColumn))]
                                       [emp-r (vec-new #:types (SqlResultCell))]
                                       [esl (field env early-stop-limit)])
                                   (var [dv : SqlResultCell (sql-null-cell)])
                                   (let-view ([(ec ecn) (vec-slice emp-c)] [(er ern) (vec-slice emp-r)])
                                     (handle
                                       (sql-se-pipeline-prepare! u tx-clean c sv nf tids-s steps ixs masks
                                                                 po initial np n-order-by has-lim has-off
                                                                 esl has-outer plan)
                                       [(ScopeColBind ch a co)
                                        (> (rt-scope-resolve-col-fast! env ch
                                             #f ec ecn #f er ern 0 #f 0
                                             #f ec ecn #f er ern 0 #f #f dv a co) 0)]))))))))))])
           (when (not prep-ok) (return 0))
           (var [step-tms : (Vec (Shared RtTableMeta)) (vec-with-cap #:types ((Shared RtTableMeta)) 16)])
           (var [all-cols : SqlResultColumns (rt-empty-cols)])
           (unless (let-view ([cat (shared-deref csh)])
                     (rt-pipe-bind-tables! env cat plan c #t tables nf step-tms all-cols))
             (return 0))
           (let* ([first-st (with-view ([sts plan -> steps]) (array-ref sts 0))]
                  [first-src (if (>= (field first-st source) 0) (zext u64 (field first-st source)) nf)]
                  [n-fp (if (> (field first-st pushed) 0) (min (zext u64 (field first-st pushed)) 32) 0)])
             (when (>= first-src nf) (return 0))
             (var [push : (Array RtExprRef 32) (array-repeat (rt-expr-ref-null) 32)])
             (for-index ([i n-fp])
               (let ([pi (with-view ([pa plan -> pushed]) (array-ref pa i))])
                 (when (and (>= pi 0) (< (zext u64 pi) np))
                   (array-set! push i (slice-ref preds (zext u64 pi))))))
             (let-view ([(stms stmn) (vec-slice step-tms)])
               (when (= stmn 0) (return 0))
               (let-view ([tm0-sh (slice-at stms 0)])
                 (let-view ([tm0 (shared-deref tm0-sh)])
                   (with-view ([fr c -> from] [its c -> items])
                     (let-view ([(fs fn) (boxed-slice-view fr)] [(is in) (boxed-slice-view its)])
                       (when (>= first-src fn) (return 0))
                       (let-view ([fi (slice-at fs first-src)])
                         (var [req : SqlBaseRequest
                                (SqlBaseRequest (field (slice-ref j-sources first-src) rows)
                                                0 0 (zext u32 (field tm0 table-id))
                                                (not (cstring-null? (field fi indexed-by)))
                                                (field fi not-indexed) #f #f #f #f)])
                         (let ([sdb-opt (rt-env-sdb-clone env)]
                               [cat-opt (CatSome (shared-clone csh))]
                               [emp-en (sql-enums-new)]
                               [emp-im (sql-index-empty)])
                           (let-view ([pa-all (array-slice push)])
                             (let-view ([fp-s (sub-slice pa-all 0 n-fp)])
                               (ignore
                                 (rt-with-base-plan! env tm0 (field fi alias) fp-s n-fp req (field fi indexed-by) (path ids cnt)
                                    (when (and (rt-env-has-tx? env) (= (field path mode) SCAN_MODE_EMPTY))
                                      (rt-env-with-tx! env (lambda ([tx : (Mut TxState)]) (sql-track-base! tx path)) (void)))
                                    (with-view ([acv all-cols -> values])
                                      (let-view ([(acs acn) (boxed-slice-view acv)])
                                        (let ([ni2 (min (if (> (field plan items) 0) (zext u64 (field plan items)) 0) in)])
                                          (let-view ([is-s (sub-slice is 0 ni2)])
                                            (with-view #:mut ([oc out -> cols])
                                              (rt-projection-item-schema! env is-s ni2 acs acn #f oc))))))
                                    (var [step-hr-arr : (Array bool 16) (array-repeat #t 16)])
                                    (var [step-cid-arr : (Array i32 16) (array-repeat (trunc i32 -1) 16)])
                                    (let-view #:mut ([hrs (array-slice step-hr-arr)] [cids (array-slice step-cid-arr)])
                                      (rt-pipe-init-steps! env plan step-tms hrs cids))
                                    (var [out-rows : SqlResultRows (rt-empty-rows)])
                                    (let-view ([hrs (array-slice step-hr-arr)] [cids (array-slice step-cid-arr)]
                                               [enums (rt-opt-enums-view cat-opt emp-en)]
                                               [po (rt-expr-opt-box-view preds np)]
                                               [fpo (rt-expr-opt-box-view fp-s n-fp)])
                                      (with-view ([acv all-cols -> values])
                                        (let-view ([(acs acn) (boxed-slice-view acv)])
                                          (let* ([tx-addr (rt-env-tx-addr env)]
                                                 [no-subq (and (not (rt-expr-opt-boxes-have-subq? po np))
                                                               (not (rt-expr-opt-boxes-have-subq? fpo n-fp))
                                                               (not (rt-items-have-subq? is in)))]
                                                 [rc
                                                 (if (and (= tx-addr 0) no-subq (let-view ([s (rt-borrow-opt-sdb sdb-opt)]) (rt-opt-sdb-is-nonobj? s)))
                                                     (let-view ([s (rt-borrow-opt-sdb sdb-opt)])
                                                       (match s
                                                         [(SdbNone) RT_SQLITE_ERROR]
                                                         [(SdbSome ssh)
                                                          (let-view ([sdb (shared-deref ssh)])
                                                            (with-view ([eng sdb -> engine])
                                                              (handle
                                                                (sql-exec-pipeline-scan! eng plan path hrs cids po np fpo n-fp ids cnt is in out-rows)
                                                                [(XsEvalExpr co nc e rid hr row rn sid _raw ov)
                                                                 (rt-xs-eval-expr-nosubq! env acs acn co nc e rid hr row rn sid ov)]
                                                                [(XsEvalWhere co nc e rid hr row rn sid)
                                                                 (rt-xs-eval-where-nosubq! env acs acn co nc e rid hr row rn sid)]
                                                                [(XsCmpExprAff co nc a ea b eb _row _rn sid)
                                                                 (rt-xs-cmp-expr-aff env acs acn co nc a ea b eb sid)]
                                                                [(XsAllocScopeId) (rt-alloc-scope-id)]
                                                                [(XsSetError code msg n) (rt-exec-set-error-slice! env code msg n)]
                                                                [(XsMarkIdxRowLookup) (set-field! env index-row-lookup #t)]
                                                                [(XsPipeDecodeStep sk key raw rlen mask slot w)
                                                                 (rt-pipe-decode-step! step-tms sk key raw rlen mask slot w)]
                                                                [(XsPipeCoerceBounds sk col laff raff coll desc v lo hi)
                                                                 (rt-pipe-coerce-bounds! enums step-tms sk col laff raff coll desc v lo hi)]
                                                                [(ReadContinue) (= (field env err) RT_SQLITE_OK)])))]))
                                                     (handle
                                                       (if (!= tx-addr 0)
                                                           (let-view ([(txs txn) (rt-handle-mut-view #:types (TxState) tx-addr)])
                                                             (if (> txn 0)
                                                                 (let-view #:mut ([tx (slice-at txs 0)])
                                                                   (sql-exec-pipeline-scan-tx! tx plan path hrs cids po np fpo n-fp ids cnt is in out-rows))
                                                                 1))
                                                           (let-view ([s (rt-borrow-opt-sdb sdb-opt)])
                                                             (match s
                                                               [(SdbNone) 1]
                                                               [(SdbSome ssh)
                                                                (let-view ([sdb (shared-deref ssh)])
                                                                  (with-view ([eng sdb -> engine])
                                                                    (sql-exec-pipeline-scan-obj! eng plan path hrs cids po np fpo n-fp ids cnt is in out-rows)))])))
                                                       [(XsGetPoint tid key rec) (rt-env-get-row! env tid key rec)]
                                                       [(XsTxIdxCollect iid tid hr cid lo hi ks vs)
                                                        (rt-env-idx-collect! env iid tid hr cid lo hi ks vs)]
                                                       [(XsEvalExpr co nc e rid hr row rn sid _raw ov)
                                                        (rt-xs-eval-expr! env acs acn co nc e rid hr row rn sid ov)]
                                                       [(XsEvalWhere co nc e rid hr row rn sid)
                                                        (rt-xs-eval-where! env acs acn co nc e rid hr row rn sid)]
                                                       [(XsCmpExprAff co nc a ea b eb _row _rn sid)
                                                        (rt-xs-cmp-expr-aff env acs acn co nc a ea b eb sid)]
                                                       [(XsAllocScopeId) (rt-alloc-scope-id)]
                                                       [(XsSetError code msg n) (rt-exec-set-error-slice! env code msg n)]
                                                       [(XsMarkIdxRowLookup) (set-field! env index-row-lookup #t)]
                                                       [(XsPipeDecodeStep sk key raw rlen mask slot w)
                                                        (rt-pipe-decode-step! step-tms sk key raw rlen mask slot w)]
                                                       [(XsPipeCoerceBounds sk col laff raff coll desc v lo hi)
                                                        (rt-pipe-coerce-bounds! enums step-tms sk col laff raff coll desc v lo hi)]
                                                       [(ReadContinue) (= (field env err) RT_SQLITE_OK)]))])
                                            (if (and (= rc RT_SQLITE_OK) (= (field env err) RT_SQLITE_OK))
                                                (begin
                                                  (set-field! out rows out-rows)
                                                  ;; Remember cached pipeline plan on top-level non-tx SELECT
                                                  (when (and (= (field path mode) SCAN_MODE_SEC_IDX)
                                                             (= (rt-ref-id c) (field env stmt-cache-root-id))
                                                             (not (rt-env-has-tx? env))
                                                             (not has-outer)
                                                             (= n-fp 1))
                                                    (var [cgen : u64 0])
                                                    (when (rt-conn-cached-cat-matches? dbh cat-opt cgen)
                                                      (let-view ([(im im-found) (rt-cat-index-view cat-opt (field (field path idx) slot) emp-im)]
                                                                 [(es en) (rt-expr-ref-view (slice-ref fp-s 0))])
                                                        (when (and im-found (> en 0))
                                                          (let-view ([e0 (slice-at es 0)])
                                                            (with-view ([t0 tm0 -> owner])
                                                              (let ([lbl0 (rt-table-label-cstr t0 (field fi alias))]
                                                                    [sc-seq (field env stmt-cache-seq)])
                                                                (when (handle (sql-se-pipeline-remember! plan t0 lbl0 im e0 path
                                                                                                         (trunc i32 cnt) cgen
                                                                                                         sc-seq)
                                                                        [(SeIdxStats im2 st2) (rt-env-get-index-sample-stats! env im2 st2)])
                                                                  (mut-set! pipe-slot (box-present plan)))))))))))
                                                (rt-result-set-clear! out))))))))))
                           1))))))))))])))

;; Returns -1 to request ordinary planning if statement/catalog cannot be rebound; otherwise SQLITE_OK / error.
(define-fn (rt-exec-cached-pipe-plan! [env : (Mut RtExecEnv)] [plan : (Ref SqlPipeline)]
                                      [c : (Ref SqlCore)] [out : (Mut RtResultSet)]) -> i32
  #:effects (RtExecSubq)
  (var [preds : (Array RtExprRef 128) (array-repeat (rt-expr-ref-null) 128)])
  (var [np : i32 0])
  (let ([cok (handle (sql-se-collect-join-conjuncts! c)
               [(RecordConjunct e)
                (let ([cur np])
                  (if (and (>= cur 0) (< cur 128))
                      (begin (array-set! preds (zext u64 cur) (rt-expr-ref e)) (set! np (+ cur 1)) #t)
                      #f))])])
    (when (or (not cok) (!= np (field plan predicates))) (return -1))
    (match (rt-env-cat-clone env)
      [(CatNone) -1]
      [(CatSome csh)
       (var [step-tms : (Vec (Shared RtTableMeta)) (vec-with-cap #:types ((Shared RtTableMeta)) 16)])
       (var [all-cols : SqlResultColumns (rt-empty-cols)])
       (let ([emp-tms (vec-new #:types (OptTableMeta))])
         (unless (let-view ([cat (shared-deref csh)] [(et etn) (vec-slice emp-tms)])
                   (rt-pipe-bind-tables! env cat plan c #f et etn step-tms all-cols))
           (return -1)))
       (let* ([p0-idx (with-view ([pa plan -> pushed]) (array-ref pa 0))]
              [np-u : u64 (if (> np 0) (min (zext u64 np) 128) 0)])
         (when (or (< p0-idx 0) (>= (zext u64 p0-idx) np-u)) (return -1))
         (let ([eq-ok (let-view ([(es en) (rt-expr-ref-view (array-ref preds (zext u64 p0-idx)))])
                        (and (> en 0)
                             (let-view ([e0 (slice-at es 0)])
                               (and (= (field e0 kind) EXPR_BIN) (= (field e0 op) TOK_EQ)))))])
           (when (not eq-ok) (return -1))
           (with-view ([its c -> items] [acv all-cols -> values])
             (let-view ([(is in) (boxed-slice-view its)] [(acs acn) (boxed-slice-view acv)])
               (let ([ni2 (min (if (> (field plan items) 0) (zext u64 (field plan items)) 0) in)])
                 (let-view ([is-s (sub-slice is 0 ni2)])
                   (with-view #:mut ([oc out -> cols])
                     (rt-projection-item-schema! env is-s ni2 acs acn #f oc))))))
           (var [step-hr-arr : (Array bool 16) (array-repeat #t 16)])
           (var [step-cid-arr : (Array i32 16) (array-repeat (trunc i32 -1) 16)])
           (let-view #:mut ([hrs (array-slice step-hr-arr)] [cids (array-slice step-cid-arr)])
             (rt-pipe-init-steps! env plan step-tms hrs cids))
           (var [out-rows : SqlResultRows (rt-empty-rows)])
           (let ([cat-opt (CatSome (shared-clone csh))]
                 [sdb-opt (rt-env-sdb-clone env)]
                 [emp-en (sql-enums-new)])
             (let-view ([hrs (array-slice step-hr-arr)] [cids (array-slice step-cid-arr)]
                        [enums (rt-opt-enums-view cat-opt emp-en)]
                        [pa (array-slice preds)])
               (let-view ([ps (sub-slice pa 0 np-u)])
                 (let-view ([po (rt-expr-opt-box-view ps np-u)])
                   (with-view ([its c -> items] [acv all-cols -> values])
                     (let-view ([(is in) (boxed-slice-view its)] [(acs acn) (boxed-slice-view acv)])
                       (let* ([has-tx (rt-env-has-tx? env)]
                              [no-subq (and (not (rt-expr-opt-boxes-have-subq? po np-u))
                                            (not (rt-items-have-subq? is in)))]
                              [rc
                              (if (and (not has-tx) no-subq (let-view ([s (rt-borrow-opt-sdb sdb-opt)]) (rt-opt-sdb-is-nonobj? s)))
                                  (let-view ([s (rt-borrow-opt-sdb sdb-opt)])
                                    (match s
                                      [(SdbNone) (- 0 RT_SQLITE_ERROR)]
                                      [(SdbSome ssh)
                                       (let-view ([sdb (shared-deref ssh)])
                                         (with-view ([eng sdb -> engine])
                                           (handle
                                             (sql-exec-cached-pipeline! eng plan hrs cids po np-u is in out-rows)
                                             [(XsEvalExpr co nc e rid hr row rn sid _raw ov)
                                              (rt-xs-eval-expr-nosubq! env acs acn co nc e rid hr row rn sid ov)]
                                             [(XsEvalWhere co nc e rid hr row rn sid)
                                              (rt-xs-eval-where-nosubq! env acs acn co nc e rid hr row rn sid)]
                                             [(XsCmpExprAff co nc a ea b eb _row _rn sid)
                                              (rt-xs-cmp-expr-aff env acs acn co nc a ea b eb sid)]
                                             [(XsAllocScopeId) (rt-alloc-scope-id)]
                                             [(XsSetError code msg n) (rt-exec-set-error-slice! env code msg n)]
                                             [(XsPipeDecodeStep sk key raw rlen mask slot w)
                                              (rt-pipe-decode-step! step-tms sk key raw rlen mask slot w)]
                                             [(XsPipeCoerceBounds sk col laff raff coll desc v lo hi)
                                              (rt-pipe-coerce-bounds! enums step-tms sk col laff raff coll desc v lo hi)]
                                             [(ReadContinue) (= (field env err) RT_SQLITE_OK)])))]))
                                  (handle
                                    (if has-tx
                                        (sql-exec-cached-pipeline-tx! plan hrs cids po np-u is in out-rows)
                                        (let-view ([s (rt-borrow-opt-sdb sdb-opt)])
                                          (match s
                                            [(SdbNone) -1]
                                            [(SdbSome _ssh)
                                             (sql-exec-cached-pipeline-tx! plan hrs cids po np-u is in out-rows)])))
                                    [(XsGetPoint tid key rec) (rt-env-get-row! env tid key rec)]
                                    [(XsTxIdxCollect iid tid hr cid lo hi ks vs)
                                     (rt-env-idx-collect! env iid tid hr cid lo hi ks vs)]
                                    [(XsEvalExpr co nc e rid hr row rn sid _raw ov)
                                     (rt-xs-eval-expr! env acs acn co nc e rid hr row rn sid ov)]
                                    [(XsEvalWhere co nc e rid hr row rn sid)
                                     (rt-xs-eval-where! env acs acn co nc e rid hr row rn sid)]
                                    [(XsCmpExprAff co nc a ea b eb _row _rn sid)
                                     (rt-xs-cmp-expr-aff env acs acn co nc a ea b eb sid)]
                                    [(XsAllocScopeId) (rt-alloc-scope-id)]
                                    [(XsSetError code msg n) (rt-exec-set-error-slice! env code msg n)]
                                    [(XsPipeDecodeStep sk key raw rlen mask slot w)
                                     (rt-pipe-decode-step! step-tms sk key raw rlen mask slot w)]
                                    [(XsPipeCoerceBounds sk col laff raff coll desc v lo hi)
                                     (rt-pipe-coerce-bounds! enums step-tms sk col laff raff coll desc v lo hi)]
                                    [(ReadContinue) (= (field env err) RT_SQLITE_OK)]))])
                         (set-field! out rows out-rows)
                         (if (!= (field env err) RT_SQLITE_OK) (field env err) rc))))))))))])))

;; ============================================================================
;; 6. Streaming Aggregates, Loose Index Skip-Scan, Range-Agg & CTE Product Agg
;; ============================================================================

(define-fn (rt-emit-single-agg-result-row! [env : (Mut RtExecEnv)] [c : (Ref SqlCore)]
                                           [tcols : (Ref SqlResultColumns)]
                                           [agg-ids : (Ref (Slice u64 na))] [na : u64]
                                           [agg-row : (Mut SqlResultRow)]
                                           [out : (Mut RtResultSet)]) -> Unit
  #:effects (RtExecSubq)
  (with-view ([its c -> items] [tcv tcols -> values])
    (let-view ([(is in) (boxed-slice-view its)] [(tcs tcn) (boxed-slice-view tcv)])
      (with-view #:mut ([oc out -> cols])
        (rt-projection-item-schema! env is in tcs tcn #f oc))
      (var [direct : bool (= na in)])
      (when direct
        (for-index ([i (min in na)])
          (when direct
            (let-view ([it (slice-at is i)])
              (let-view ([(es en) (optional-box-view (field it expr))])
                (when (or (= en 0)
                          (!= (let-view ([e0 (slice-at es 0)]) (rt-ref-id e0)) (slice-ref agg-ids i)))
                  (set! direct #f)))))))
      (when direct
        (with-view #:mut ([orw out -> rows])
          (sql-results-push! orw agg-row))
        (return))
      (let ([iv (vec-with-cap #:types (u64) na)])
        (for-index ([i na]) (vec-push! iv (slice-ref agg-ids i)))
        (var [saved-agg : (OptionalBox RtAggBinding)
               (box-present (RtAggBinding iv (rt-clone-result-row agg-row)))])
        (with-view #:mut ([ag env -> agg-results]) (swap! saved-agg ag))
        (var [row : SqlResultRow (sql-result-row-new in)])
        (let ([emp-r (vec-new #:types (SqlResultCell))])
          (let-view ([(er ern) (vec-slice emp-r)])
            (with-view #:mut ([rv row -> values])
              (let-view #:mut ([(rs rn) (boxed-slice-mut-view rv)])
                (for-index ([p (min in rn)])
                  (when (= (field env err) RT_SQLITE_OK)
                    (let-view ([it (slice-at is p)])
                      (let-view ([(es en) (optional-box-view (field it expr))])
                        (when (> en 0)
                          (let-view ([e0 (slice-at es 0)])
                            (let-view #:mut ([dst (slice-at rs p)])
                              (rt-eval-expr! env e0 #t tcs tcn #f er ern 0 #f 0 dst))))))))))))
        (with-view #:mut ([ag env -> agg-results]) (swap! saved-agg ag))
        (if (= (field env err) RT_SQLITE_OK)
            (with-view #:mut ([orw out -> rows]) (sql-results-push! orw row))
            (rt-result-set-clear! out))))))

;; Engine/tx runners for `AggRun*` effects
(define-fn (rt-ae-run-skip! [env : (Mut RtExecEnv)] [s : (Mut SqlSkip)]) -> i32
  (if (rt-env-has-tx? env)
      (rt-env-with-tx! env
        (lambda ([tx : (Mut TxState)]) (handle (sql-tx-skip! tx s #f) [(AggregatePrefix _v _c) (void)]))
        -1)
      (with-view ([sb env -> sdb])
        (match sb
          [(SdbNone) -1]
          [(SdbSome ssh)
           (let-view ([sdb (shared-deref ssh)])
             (with-view ([eng sdb -> engine])
               (handle (sql-engine-skip! eng s #f) [(AggregatePrefix _v _c) (void)])))]))))

(define-effect RtScanStop #:abort)

(define-fn (rt-sum-prefix! [accs : (Mut SqlAggregates)] [v : (Ref SqlAggResult)] [count : i64]) -> Unit
  (handle (sql-aggs-weighted! accs v count)
    [(SqlCollate a ao an b bo bn coll) (rt-custom-collate-bytes a ao an b bo bn coll)]))

(define-fn (rt-ae-run-counted-skip! [env : (Mut RtExecEnv)] [s : (Mut SqlSkip)]
                                    [accs : (Mut SqlAggregates)]) -> i32
  (if (rt-env-has-tx? env)
      (rt-env-with-tx! env
        (lambda ([tx : (Mut TxState)]) (handle (sql-tx-skip! tx s #t) [(AggregatePrefix v c) (rt-sum-prefix! accs v c)]))
        -1)
      (with-view ([sb env -> sdb])
        (match sb
          [(SdbNone) -1]
          [(SdbSome ssh)
           (let-view ([sdb (shared-deref ssh)])
             (with-view ([eng sdb -> engine])
               (handle (sql-engine-skip! eng s #t) [(AggregatePrefix v c) (rt-sum-prefix! accs v c)])))]))))

(define-fn (rt-ae-run-records! [env : (Mut RtExecEnv)] [tid : u32] [lo : i64] [hi : i64]
                               [accs : (Mut SqlAggregates)] [flt : (Ref SqlAggFilter)]) -> i32
  (let ([int-p (rt-conn-interrupt-ptr (field env db-handle))])
    (if (rt-env-has-tx? env)
        (rt-env-with-tx! env
          (lambda ([tx : (Mut TxState)])
            (handle (sql-tx-records! tx tid lo hi accs flt)
              [(SqlAggInterrupt) (time-slice-interrupted? int-p)]
              [(SqlCollate a ao an b bo bn cl) (rt-custom-collate-bytes a ao an b bo bn cl)]))
          -1)
        (with-view ([sb env -> sdb])
          (match sb
            [(SdbNone) -1]
            [(SdbSome ssh)
             (let-view ([sdb (shared-deref ssh)])
               (with-view ([eng sdb -> engine])
                 (if (or (field sdb is-object) (not (field sdb is-cow)))
                     (handle (sql-engine-records-obj! eng tid lo hi accs flt)
                       [(SqlAggInterrupt) (time-slice-interrupted? int-p)]
                       [(SqlCollate a ao an b bo bn cl) (rt-custom-collate-bytes a ao an b bo bn cl)])
                     (handle (sql-engine-records! eng tid lo hi accs flt)
                       [(SqlAggInterrupt) (sqlite-interrupted? int-p)]
                       [(SqlCollate a ao an b bo bn cl) (rt-custom-collate-bytes a ao an b bo bn cl)]))))])))))

(define-fn (rt-ae-run-range! [env : (Mut RtExecEnv)] [iid : u32] [tid : u32]
                             [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                             [accs : (Mut SqlAggregates)]) -> i32
  (let ([int-p (rt-conn-interrupt-ptr (field env db-handle))])
    (if (rt-env-has-tx? env)
        (rt-env-with-tx! env
          (lambda ([tx : (Mut TxState)])
            (handle (sql-tx-range! tx iid tid lo hi accs)
              [(SqlAggInterrupt) (time-slice-interrupted? int-p)]
              [(SqlCollate a ao an b bo bn cl) (rt-custom-collate-bytes a ao an b bo bn cl)]))
          -1)
        (with-view ([sb env -> sdb])
          (match sb
            [(SdbNone) -1]
            [(SdbSome ssh)
             (let-view ([sdb (shared-deref ssh)])
               (with-view ([eng sdb -> engine])
                 (if (or (field sdb is-object) (not (field sdb is-cow)))
                     (handle (sql-engine-range-obj! eng iid tid lo hi accs)
                       [(SqlAggInterrupt) (time-slice-interrupted? int-p)]
                       [(SqlCollate a ao an b bo bn cl) (rt-custom-collate-bytes a ao an b bo bn cl)])
                     (handle (sql-engine-range! eng iid tid lo hi accs)
                       [(SqlAggInterrupt) (sqlite-interrupted? int-p)]
                       [(SqlCollate a ao an b bo bn cl) (rt-custom-collate-bytes a ao an b bo bn cl)]))))])))))

(define-fn (rt-ae-run-keys! [env : (Mut RtExecEnv)] [iid : u32]
                            [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                            [accs : (Mut SqlAggregates)]) -> i32
  (let ([int-p (rt-conn-interrupt-ptr (field env db-handle))])
    (if (rt-env-has-tx? env)
        (rt-env-with-tx! env
          (lambda ([tx : (Mut TxState)])
            (handle (sql-tx-keys! tx iid lo hi accs)
              [(SqlAggInterrupt) (time-slice-interrupted? int-p)]
              [(SqlCollate a ao an b bo bn cl) (rt-custom-collate-bytes a ao an b bo bn cl)]))
          -1)
        (with-view ([sb env -> sdb])
          (match sb
            [(SdbNone) -1]
            [(SdbSome ssh)
             (let-view ([sdb (shared-deref ssh)])
               (with-view ([eng sdb -> engine])
                 (if (or (field sdb is-object) (not (field sdb is-cow)))
                     (handle (sql-engine-keys-obj! eng iid lo hi accs)
                       [(SqlAggInterrupt) (time-slice-interrupted? int-p)]
                       [(SqlCollate a ao an b bo bn cl) (rt-custom-collate-bytes a ao an b bo bn cl)])
                     (handle (sql-engine-keys! eng iid lo hi accs)
                       [(SqlAggInterrupt) (sqlite-interrupted? int-p)]
                       [(SqlCollate a ao an b bo bn cl) (rt-custom-collate-bytes a ao an b bo bn cl)]))))])))))

(define-fn (rt-ae-run-table-reduction! [env : (Mut RtExecEnv)] [tid : u32] [lo : i64] [hi : i64]
                                       [a : (Mut ScanAggregate)]) -> i64
  (let ([int-p (rt-conn-interrupt-ptr (field env db-handle))]
        [scratch (bytes-empty)])
    (if (rt-env-has-tx? env)
        (rt-env-with-tx! env
          (lambda ([tx : (Mut TxState)])
            (handle
              (begin
                (handle (tx-scan-range-span tx tid lo hi)
                  [(EmitKvSpan k buf off len) (table-aggregate-row! a scratch k buf off len)])
                (field a rows))
              [(SqlAggInterrupt) (time-slice-interrupted? int-p)]
              [(TableNotFound) -1]))
          -1)
        (with-view ([sb env -> sdb])
          (match sb
            [(SdbNone) -1]
            [(SdbSome ssh)
             (let-view ([sdb (shared-deref ssh)])
               (with-view ([eng sdb -> engine])
                 (let ([ok-r
                        (if (or (field sdb is-object) (not (field sdb is-cow)))
                            (handle
                              (begin
                                (handle (db-engine-scan-range-span-obj eng tid lo hi)
                                  [(EmitKvSpan k buf off len)
                                   (table-aggregate-row! a scratch k buf off len)
                                   (when (< (field a rows) 0) (perform RtScanStop))])
                                1)
                              [(SqlAggInterrupt) (time-slice-interrupted? int-p)]
                              [(TableNotFound) -1]
                              [(RtScanStop) 0])
                            (handle
                              (begin
                                (handle (db-engine-scan-range-span-fast eng tid lo hi)
                                  [(EmitKvSpan k buf off len)
                                   (table-aggregate-row! a scratch k buf off len)
                                   (when (< (field a rows) 0) (perform RtScanStop))])
                                1)
                              [(SqlAggInterrupt) (sqlite-interrupted? int-p)]
                              [(TableNotFound) -1]
                              [(RtScanStop) 0]))])
                   (if (< ok-r 0) -1 (field a rows)))))])))))

(define-fn (rt-ae-run-product! [env : (Mut RtExecEnv)] [p : (Mut SqlProduct)]
                               [accs : (Mut SqlAggregates)]) -> i32
  (let ([int-p (rt-conn-interrupt-ptr (field env db-handle))])
    (if (rt-env-has-tx? env)
        (rt-env-with-tx! env
          (lambda ([tx : (Mut TxState)])
            (handle (sql-tx-product! tx p accs)
              [(SqlAggInterrupt) (time-slice-interrupted? int-p)]
              [(SqlCollate a ao an b bo bn cl) (rt-custom-collate-bytes a ao an b bo bn cl)]))
          -1)
        (with-view ([sb env -> sdb])
          (match sb
            [(SdbNone) -1]
            [(SdbSome ssh)
             (let-view ([sdb (shared-deref ssh)])
               (with-view ([eng sdb -> engine])
                 (if (or (field sdb is-object) (not (field sdb is-cow)))
                     (handle (sql-engine-product-obj! eng p accs)
                       [(SqlAggInterrupt) (time-slice-interrupted? int-p)]
                       [(SqlCollate a ao an b bo bn cl) (rt-custom-collate-bytes a ao an b bo bn cl)])
                     (handle (sql-engine-product! eng p accs)
                       [(SqlAggInterrupt) (sqlite-interrupted? int-p)]
                       [(SqlCollate a ao an b bo bn cl) (rt-custom-collate-bytes a ao an b bo bn cl)]))))])))))

(define-fn (rt-ae-analyze-count-idx! [env : (Mut RtExecEnv)] [tm : (Ref RtTableMeta)]
                                     [fi : (Ref SqlFrom)]
                                     [preds : (Ref (Slice RtExprRef np))] [np : u64]
                                     [out-empty : (Mut bool)] [out-iid : (Mut u32)]
                                     [out-lo : (Mut Bytes)] [out-hi : (Mut Bytes)]) -> i32
  #:effects (RtExecSubq)
  (var [cp : RtIdxPlan (rt-idx-plan-empty)])
  (rt-analyze-index-preds! env preds np tm (field fi alias) (field fi not-indexed) (field fi indexed-by) #t cp)
  (let* ([cat-opt (rt-env-cat-clone env)]
         [emp-im (sql-index-empty)]
         [ok-idx (and (= (field env err) RT_SQLITE_OK)
                      (or (field cp empty-range)
                          (and (field cp use-index) (field cp all-conj-covered) (>= (field cp index-slot) 0))))])
    (if ok-idx
        (begin
          (mut-set! out-empty (field cp empty-range))
          (when (not (field cp empty-range))
            (let-view ([(im ok2) (rt-cat-index-view cat-opt (field cp index-slot) emp-im)])
              (if (and ok2 (>= (field im engine-idx-id) 0))
                  (begin
                    (mut-set! out-iid (zext u32 (field im engine-idx-id)))
                    (mut-set! out-lo (replace-field! cp lo (bytes-empty)))
                    (mut-set! out-hi (replace-field! cp hi (bytes-empty))))
                  (return 0))))
          1)
        (if (!= (field env err) RT_SQLITE_OK) -1 0))))

(define-fn (rt-plan-fast-minmax-aggs! [env : (Mut RtExecEnv)] [tm : (Ref RtTableMeta)]
                                      [fi : (Ref SqlFrom)]
                                      [agg-buf : (Ref (Slice RtExprRef na))] [na : u64]
                                      [conj-buf : (Ref (Slice RtExprRef nc))] [nc : u64]
                                      [pkr : (Ref PkRange)]
                                      [items : (Mut SqlExtrema)]) -> i32
  #:effects (RtExecSubq)
  (when (or (= na 0) (> na 32)) (return 0))
  (let ([cat-opt (rt-env-cat-clone env)]
        [dbh (field env db-handle)]
        [emp-ix (sql-schema-indexes-new)]
        [emp-cl (sql-collations)])
    (let-view ([ixs (rt-opt-indexes-view cat-opt emp-ix)]
               [colls (rt-opt-colls-view dbh emp-cl)]
               [ao (rt-expr-opt-box-view agg-buf na)])
      (with-view ([t tm -> owner])
        (let ([lbl (rt-table-label-cstr t (field fi alias))])
          (handle
            (sql-agg-plan-fast-minmax! t fi lbl ixs colls ao na (trunc i32 nc) pkr items)
            [(AggBindIndexBounds im sc0 tk wmax lo hi ol oe oc)
             (var [info : SqlRangeInfo (SqlRangeInfo 0 0 0 #f #f #f #f #f)])
             (let ([r (rt-bind-index-bounds! env im conj-buf nc t (field fi alias) sc0 tk wmax lo hi info)])
               (mut-set! ol (field info last))
               (mut-set! oe (field info empty))
               (mut-set! oc (field info complete))
               (if (!= (field env err) RT_SQLITE_OK) -1 r))]
            [(AggAnalyzeCountIdx oe oiid olo ohi)
             (rt-ae-analyze-count-idx! env tm fi conj-buf nc oe oiid olo ohi)]))))))

(define-fn (rt-plan-loose-index-skip-scan! [env : (Mut RtExecEnv)] [c : (Ref SqlCore)]
                                           [order-by : (Ref (Slice SqlTerm on))] [on : u64]
                                           [out-tm : (Mut OptTableMeta)]
                                           [out-plan : (Mut SqlLoosePlanOut)]) -> bool
  (mut-set! out-tm (TmNone))
  (let ([dbh (field env db-handle)]
        [cat-opt (rt-env-cat-clone env)])
    (when (not (rt-q-cat-some? cat-opt)) (return #f))
    (unless (sql-agg-loose-eligible? c (trunc i32 on) (field env single-db-bound) (rt-conn-has-extra-dbs? dbh))
      (return #f))
    (with-view ([fr c -> from])
      (let-view ([(fs fn) (boxed-slice-view fr)])
        (when (= fn 0) (return #f))
        (let-view ([fi (slice-at fs 0)])
          (when (cstring-null? (field fi table-name)) (return #f))
          (let ([tm-opt (let-view ([(tn tnl) (cstring-view (field fi table-name))])
                          (if (rt-opt-rs-some? (rt-cte-lookup env tn tnl))
                              (TmNone)
                              (match (rt-opt-cat-clone cat-opt)
                                [(CatSome csh) (let-view ([cat (shared-deref csh)]) (rt-catalog-find-table cat tn tnl))]
                                [(CatNone) (TmNone)])))])
            (match tm-opt
              [(TmNone) #f]
              [(TmSome tsh)
               (let-view ([tm (shared-deref tsh)])
                 (let ([nc (with-view ([ow tm -> owner]) (field (field ow layout) ncols))])
                   (when (or (<= nc 0) (> nc 64)) (return #f)))
                 (when (not (cstring-null? (field fi indexed-by)))
                   (let ([ok-i (match (rt-opt-cat-clone cat-opt)
                                 [(CatSome csh)
                                  (let-view ([cat (shared-deref csh)] [(ibs ibn) (cstring-view (field fi indexed-by))])
                                    (with-view ([ow tm -> owner])
                                      (rt-catalog-table-has-index? cat ow ibs ibn)))]
                                 [(CatNone) #f])])
                     (when (not ok-i) (return #f))))
                 (let ([emp-ix (sql-schema-indexes-new)]
                       [emp-cl (sql-collations)])
                   (let-view ([ixs (rt-opt-indexes-view cat-opt emp-ix)]
                              [colls (rt-opt-colls-view dbh emp-cl)])
                     (with-view ([t tm -> owner])
                       (let ([lbl (rt-table-label-cstr t (field fi alias))])
                         (let ([ok (handle (sql-agg-plan-loose-skip! c order-by on t lbl ixs colls out-plan)
                                     [(AggIndexStats im st) (rt-env-get-index-sample-stats! env im st)])])
                           (when ok (mut-set! out-tm (TmSome (shared-clone tsh))))
                           ok))))))])))))))

(define-fn (rt-try-exec-loose-index-skip-scan! [env : (Mut RtExecEnv)] [c : (Ref SqlCore)]
                                               [order-by : (Ref (Slice SqlTerm on))] [on : u64]
                                               [out : (Mut RtResultSet)]) -> i32
  (let ([dbh (field env db-handle)])
    (when (rt-select-core-has-custom-agg? dbh c order-by on) (return 0))
    (var [tm-opt : OptTableMeta (TmNone)])
    (var [lp : SqlLoosePlanOut
           (SqlLoosePlanOut #f -1 -1 #f 0 0
             (SqlLooseProjection 0 0 0))])
    (unless (rt-plan-loose-index-skip-scan! env c order-by on tm-opt lp) (return 0))
    (when (not (rt-env-has-tx? env)) (set-field! env index-row-lookup #t))
    (let ([cat-opt (rt-env-cat-clone env)]
          [emp-cl (sql-collations)]
          [emp-im (sql-index-empty)])
      (match tm-opt
        [(TmNone) 0]
        [(TmSome tsh)
         (let-view ([tm (shared-deref tsh)]
                    [colls (rt-opt-colls-view dbh emp-cl)]
                    [(im ok-im) (rt-cat-index-view cat-opt (field lp slot) emp-im)])
           (when (not ok-im) (return 0))
           (var [oc : SqlResultColumns (rt-empty-cols)])
           (var [orw : SqlResultRows (rt-empty-rows)])
           (let ([rc (with-view ([t tm -> owner])
                       (handle (sql-agg-exec-loose-skip! c t (zext u32 (field tm table-id)) im colls lp oc orw)
                         [(AggSetError code msg n) (rt-exec-set-error-slice! env code msg n)]
                         [(AggRunSkip s) (rt-ae-run-skip! env s)]))])
             (if (= rc RT_SQLITE_OK)
                 (begin (set-field! out cols oc) (set-field! out rows orw))
                 (rt-result-set-clear! out))
             1))]))))

(define-fn (rt-rebind-range-agg! [env : (Mut RtExecEnv)] [cat : (Ref RtCatalogSnap)]
                                 [c : (Ref SqlCore)]
                                 [tm : (Ref RtTableMeta)] [out : (Mut RtResultSet)]) -> i32
  #:effects (RtExecSubq)
  (let ([dbh (field env db-handle)])
    (when (or (not (field env allow-hoist))
              (> (with-view ([cs env -> cte-stack]) (vec-len cs)) 0)
              (rt-conn-has-tx-cat? dbh)
              (rt-conn-has-progress? dbh))
      (return 0))
    (var [cgen : u64 0])
    (unless (rt-conn-cached-cat-id-matches? dbh (rt-ref-id cat) cgen) (return 0))
    (let ([has-udfs (rt-conn-has-udfs? dbh)]
          [emp-c (vec-new #:types (SqlResultColumn))]
          [emp-r (vec-new #:types (SqlResultCell))])
      (var [wref : (Array RtExprRef 1) (array-repeat (rt-expr-ref-null) 1)])
      (var [wnum : u64 0])
      (with-view ([we c -> where-expr])
        (let-view ([(ws wn) (optional-box-view we)])
          (when (> wn 0)
            (let-view ([w0 (slice-at ws 0)])
              (array-set! wref 0 (rt-expr-ref w0))
              (set! wnum 1)))))
      (let ([al (with-view ([fr c -> from])
                  (let-view ([(fs fn) (boxed-slice-view fr)])
                    (if (> fn 0) (let-view ([f0 (slice-at fs 0)]) (cstring-clone (field f0 alias))) (cstring-null))))])
        (var [oc : SqlResultColumns (rt-empty-cols)])
        (var [orw : SqlResultRows (rt-empty-rows)])
        (var [oerr : i32 0])
        (let* ([wn2 (min wnum 1)]
               [rc
               (with-view ([ixs cat -> indexes] [t tm -> owner])
                 (let-view ([cm (rt-core-mut-view c)]
                            [wa (array-slice wref)]
                            [(ec ecn) (vec-slice emp-c)] [(er ern) (vec-slice emp-r)])
                   (let-view ([ws (sub-slice wa 0 wn2)])
                     (handle
                       (sql-agg-rebind-range! cm t (field tm table-id) ixs cgen has-udfs oc orw oerr)
                       [(AggSetError code msg n) (rt-exec-set-error-slice! env code msg n)]
                       [(AggBoundLeaf ex ov)
                        (rt-bound-leaf! env ex #f ec ecn #f er ern 0 #f 0 #f #f er ern 0 #f ov)]
                       [(AggBindIndexBounds im sc0 tk wmax lo hi ol oe oc2)
                        (var [info : SqlRangeInfo (SqlRangeInfo 0 0 0 #f #f #f #f #f)])
                        (let ([r (rt-bind-index-bounds! env im ws wn2 t al sc0 tk wmax lo hi info)])
                          (mut-set! ol (field info last))
                          (mut-set! oe (field info empty))
                          (mut-set! oc2 (field info complete))
                          (if (!= (field env err) RT_SQLITE_OK) -1 r))]
                       [(AggCheckUdfMatch e oid ocl)
                        (if (= dbh 0)
                            (begin (mut-set! oid 0) (mut-set! ocl #f))
                            (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
                              (if (= xn 0)
                                  (begin (mut-set! oid 0) (mut-set! ocl #f))
                                  (let-view ([db (slice-at xs 0)])
                                    (with-view ([u db -> udfs])
                                      (mut-set! oid (sql-aggregate-id u e))
                                      (let ([len-b (bytes-lit "length")])
                                        (mut-set! ocl (let-view ([(ls ln) (bytes-slice len-b)]) (sql-function? u ls ln 1 #f)))))))))]
                       [(AggRunRecords rtid lo hi accs flt) (rt-ae-run-records! env rtid lo hi accs flt)]
                       [(AggRunRange iid rtid lo hi accs) (rt-ae-run-range! env iid rtid lo hi accs)]
                       [(SqlFinalize _idx user? _v)
                        (unless user? (rt-exec-set-error! env RT_SQLITE_ERROR (bytes-lit "integer overflow")))]))))])
          (when (!= rc 0)
            (set-field! out cols oc)
            (set-field! out rows orw))
          rc)))))

(define-fn (rt-aggregate-base-scan! [env : (Mut RtExecEnv)] [c : (Ref SqlCore)]
                                    [tm : (Ref RtTableMeta)] [fi : (Ref SqlFrom)]
                                    [tcols : (Ref SqlResultColumns)]
                                    [conj : (Ref (Slice RtExprRef nc))] [nc : u64]
                                    [agg-buf : (Ref (Slice RtExprRef na))] [na : u64]
                                    [specs : (Mut (Slice SqlAggSpec na))]
                                    [agg-mask : u64]
                                    [path : (Ref SqlBasePlan)]
                                    [ids : (Ref (Slice i32 nr))] [nr : u64]
                                    [out : (Mut RtResultSet)]) -> Unit
  #:effects (RtExecSubq)
  (let* ([dbh (field env db-handle)]
         [cat-opt (rt-env-cat-clone env)]
         [sdb-opt (rt-env-sdb-clone env)]
         [pars-sh (shared-clone (field env params))]
         [tid (zext u32 (field tm table-id))]
         [sid (rt-alloc-scope-id)]
         [has-outer (> (with-view ([os env -> outer-scopes]) (vec-len os)) 0)]
         [has-aw (or (with-view ([ag env -> agg-results]) (not (box-empty? ag)))
                     (with-view ([wn env -> win-results]) (not (box-empty? wn))))]
         [has-prog (rt-conn-has-progress? dbh)]
         [eval-depth (field env eval-depth)]
         [int-p (rt-conn-interrupt-ptr dbh)]
         [emp-ix (sql-schema-indexes-new)]
         [emp-im (sql-index-empty)]
         [emp-cl (sql-collations)]
         [emp-en (sql-enums-new)])
    (var [all-direct : bool (= (with-view ([its c -> items]) (boxed-slice-len its)) na)])
    (when all-direct
      (with-view ([its c -> items])
        (let-view ([(is in) (boxed-slice-view its)])
          (for-index ([i (min in na)])
            (when all-direct
              (let-view ([it (slice-at is i)])
                (let-view ([(es en) (optional-box-view (field it expr))])
                  (when (or (= en 0)
                            (!= (let-view ([e0 (slice-at es 0)]) (rt-ref-id e0))
                                (rt-expr-ref-id (slice-ref agg-buf i))))
                    (set! all-direct #f)))))))))
    (var [cgen : u64 0])
    (let ([can-rem (and (field env allow-hoist) (not has-outer)
                        (= (with-view ([cs env -> cte-stack]) (vec-len cs)) 0)
                        (not (rt-conn-has-tx-cat? dbh)) (not has-prog)
                        (rt-conn-cached-cat-matches? dbh cat-opt cgen)
                        (= (with-view ([its c -> items]) (boxed-slice-len its)) na))])
      (var [direct-col : (Array i32 32) (array-repeat (trunc i32 -1) 32)])
      (var [set-lookup : bool #f])
      (var [agg-row : SqlResultRow (sql-result-row-new na)])
      (let ([rc
             (let-view ([cm (rt-core-mut-view c)]
                        [ixs (rt-opt-indexes-view cat-opt emp-ix)]
                        [(im im-found) (rt-cat-index-view cat-opt (field (field path idx) slot) emp-im)]
                        [colls (rt-opt-colls-view dbh emp-cl)]
                        [enums (rt-opt-enums-view cat-opt emp-en)]
                        [pv (shared-deref pars-sh)]
                        [co (rt-expr-opt-box-view conj nc)]
                        [ao (rt-expr-opt-box-view agg-buf na)])
               (let-view ([(ps pn) (vec-slice pv)]
                          [(xs xn) (rt-handle-view #:types (RtConn) dbh)])
                 (if (= xn 0)
                     RT_SQLITE_ERROR
                     (let-view ([db (slice-at xs 0)])
                       (with-view ([u db -> udfs] [t tm -> owner] [tcv tcols -> values])
                         (let ([lbl (rt-table-label-cstr t (field fi alias))]
                               [has-tx (rt-env-has-tx? env)]
                               [na2 (min na 32)])
                           (let-view ([(tcs tcn) (boxed-slice-view tcv)]
                                      [ao-s (sub-slice ao 0 na2)])
                             (let-view #:mut ([sp-s (sub-slice specs 0 na2)]
                                              [dc-a (array-slice direct-col)])
                               (let-view #:mut ([dc-s (sub-slice dc-a 0 na2)])
                                 (handle
                                   (sql-agg-exec-base-scan! u cm t tid lbl ixs im im-found colls path
                                                            co nc ids nr ao-s sp-s dc-s na2
                                                            all-direct can-rem cgen
                                                            has-tx has-prog eval-depth set-lookup agg-row)
                                   [(AggSetError code msg n) (rt-exec-set-error-slice! env code msg n)]
                                   [(AggIndexStats im2 st) (rt-env-get-index-sample-stats! env im2 st)]
                                   [(AggBindIndexBounds im2 sc0 tk wmax lo hi ol oe oc)
                                    (var [info : SqlRangeInfo (SqlRangeInfo 0 0 0 #f #f #f #f #f)])
                                    (let ([r (rt-bind-index-bounds! env im2 conj nc t (field fi alias) sc0 tk wmax lo hi info)])
                                      (mut-set! ol (field info last))
                                      (mut-set! oe (field info empty))
                                      (mut-set! oc (field info complete))
                                      (if (!= (field env err) RT_SQLITE_OK) -1 r))]
                                   [(AggPrepareBound ci coll ex ov)
                                    (rt-prepare-index-bound! env t (field fi alias) ci coll ex #t ov)]
                                   [(AggImportMembers e members)
                                    (with-view ([ec env -> exec-cache])
                                      (let-view ([(es en) (optional-box-view ec)])
                                        (and (> en 0)
                                             (let-view ([ca (slice-at es 0)])
                                               (sql-hoist-in-numbers! ca (rt-ref-id e) members)))))]
                                   [(AggBoundLeaf ex ov)
                                    (let ([emp-c (vec-new #:types (SqlResultColumn))]
                                          [emp-r (vec-new #:types (SqlResultCell))])
                                      (let-view ([(ec2 ecn2) (vec-slice emp-c)] [(er2 ern2) (vec-slice emp-r)])
                                        (rt-bound-leaf! env ex #f ec2 ecn2 #f er2 ern2 0 #f 0 #f #f er2 ern2 0 #f ov)))]
                                   [(AggIdxScanBlocks iid blo bhi a accs2 dc-in nd-in)
                                    (let ([tx-addr (rt-env-tx-addr env)]
                                          [k (min na2 nd-in)])
                                      (let-view ([ao-sub (sub-slice ao-s 0 k)] [dc-ro (sub-slice dc-in 0 k)])
                                        (let ([no-subq (and (not (rt-expr-opt-boxes-have-subq? co nc))
                                                            (not (rt-expr-opt-boxes-have-subq? ao-sub k)))])
                                          (if (and (= tx-addr 0) no-subq (let-view ([s (rt-borrow-opt-sdb sdb-opt)]) (rt-opt-sdb-is-nonobj? s)))
                                              (let-view ([s (rt-borrow-opt-sdb sdb-opt)])
                                                (match s
                                                  [(SdbNone) -1]
                                                  [(SdbSome ssh)
                                                   (let-view ([sdb (shared-deref ssh)])
                                                     (with-view ([eng sdb -> engine])
                                                       (handle
                                                         (sql-exec-agg-idx-blocks! eng iid blo bhi a u enums t tid im im-found accs2
                                                                                   (field path where-mask) agg-mask co nc ids nr ao-sub dc-ro k
                                                                                   sid has-aw)
                                                         [(CpLookupColumn spec rid ov) (sql-engine-column-nonobj! eng spec rid ov)]
                                                         [(CpLookupKColumn spec ktid pk n ov) (rt-eng-cp-lookup-kcol-nonobj! eng spec ktid pk n ov)]
                                                         [(XsMarkIdxRowLookup) (set-field! env index-row-lookup #t)]
                                                         [(XsEvalExpr co2 nc2 e rid hr row rn sid2 _raw ov)
                                                          (rt-xs-eval-expr-nosubq! env tcs tcn co2 nc2 e rid hr row rn sid2 ov)]
                                                         [(XsEvalWhere co2 nc2 e rid hr row rn sid2)
                                                          (rt-xs-eval-where-nosubq! env tcs tcn co2 nc2 e rid hr row rn sid2)]
                                                         [(XsBoundLeaf co2 nc2 e rid hr row rn sid2 ov)
                                                          (rt-xs-bound-leaf! env tcs tcn co2 nc2 e rid hr row rn sid2 ov)]
                                                         [(XsCheckInterrupt) (rt-env-check-interrupt! env)]
                                                         [(XsSetError code msg n) (rt-exec-set-error-slice! env code msg n)]
                                                         [(SqlCollate a2 ao2 an2 b2 bo2 bn2 coll2)
                                                          (rt-custom-collate-bytes a2 ao2 an2 b2 bo2 bn2 coll2)]
                                                         [(SqlAggInterrupt) (sqlite-interrupted? int-p)])))]))
                                              (handle
                                                (if (!= tx-addr 0)
                                                    (let-view ([(txs txn) (rt-handle-mut-view #:types (TxState) tx-addr)])
                                                      (if (> txn 0)
                                                          (let-view #:mut ([tx (slice-at txs 0)])
                                                            (sql-exec-agg-idx-blocks-tx! tx iid blo bhi a u enums t tid im im-found accs2
                                                                                         (field path where-mask) agg-mask co nc ids nr ao-sub dc-ro k
                                                                                         sid has-aw))
                                                          -1))
                                                    (let-view ([s (rt-borrow-opt-sdb sdb-opt)])
                                                      (match s
                                                        [(SdbNone) -1]
                                                        [(SdbSome ssh)
                                                         (let-view ([sdb (shared-deref ssh)])
                                                           (with-view ([eng sdb -> engine])
                                                             (sql-exec-agg-idx-blocks-obj! eng iid blo bhi a u enums t tid im im-found accs2
                                                                                           (field path where-mask) agg-mask co nc ids nr ao-sub dc-ro k
                                                                                           sid has-aw)))])))
                                                [(CpLookupColumn spec rid ov) (rt-env-cp-lookup-col! env spec rid ov)]
                                                [(CpLookupKColumn spec ktid pk n ov) (rt-env-cp-lookup-kcol! env spec ktid pk n ov)]
                                                [(XsMarkIdxRowLookup) (set-field! env index-row-lookup #t)]
                                                [(XsEvalExpr co2 nc2 e rid hr row rn sid2 _raw ov)
                                                 (rt-xs-eval-expr! env tcs tcn co2 nc2 e rid hr row rn sid2 ov)]
                                                [(XsEvalWhere co2 nc2 e rid hr row rn sid2)
                                                 (rt-xs-eval-where! env tcs tcn co2 nc2 e rid hr row rn sid2)]
                                                [(XsBoundLeaf co2 nc2 e rid hr row rn sid2 ov)
                                                 (rt-xs-bound-leaf! env tcs tcn co2 nc2 e rid hr row rn sid2 ov)]
                                                [(XsCheckInterrupt) (rt-env-check-pause! env)]
                                                [(XsSetError code msg n) (rt-exec-set-error-slice! env code msg n)]
                                                [(SqlCollate a2 ao2 an2 b2 bo2 bn2 coll2)
                                                 (rt-custom-collate-bytes a2 ao2 an2 b2 bo2 bn2 coll2)]
                                                [(SqlAggInterrupt) (time-slice-interrupted? int-p)])))))]
                                   [(AggRunCountedSkip s accs2) (rt-ae-run-counted-skip! env s accs2)]
                                   [(AggRunRecords rtid lo hi accs2 flt) (rt-ae-run-records! env rtid lo hi accs2 flt)]
                                   [(AggRunRange iid rtid blo bhi accs2) (rt-ae-run-range! env iid rtid blo bhi accs2)]
                                   [(AggRunKeys iid blo bhi accs2) (rt-ae-run-keys! env iid blo bhi accs2)]
                                   [(AggRunTableReduction rtid rlo rhi a) (rt-ae-run-table-reduction! env rtid rlo rhi a)]
                                   [(AggBaseCount p2)
                                    (if (rt-env-has-tx? env)
                                        (rt-env-with-tx! env (lambda ([tx : (Mut TxState)]) (sql-base-count-tx! tx p2)) -1)
                                        (match (rt-opt-sdb-clone sdb-opt)
                                          [(SdbNone) -1]
                                          [(SdbSome ssh)
                                           (let-view ([sdb (shared-deref ssh)])
                                             (with-view ([eng sdb -> engine]) (sql-base-count eng p2)))]))]
                                   [(AggBaseFallback mode accs2 flt dc2 nd2)
                                    (let ([k (min na2 nd2)]
                                          [tx-addr (rt-env-tx-addr env)])
                                      (let-view ([an-sub (sub-slice ao-s 0 k)] [dc-sub (sub-slice dc2 0 k)])
                                        (let ([no-subq (and (not (rt-expr-opt-boxes-have-subq? co nc))
                                                            (not (rt-expr-opt-boxes-have-subq? an-sub k)))])
                                          (if (and (= tx-addr 0) no-subq (let-view ([s (rt-borrow-opt-sdb sdb-opt)]) (rt-opt-sdb-is-nonobj? s)))
                                              (let-view ([s (rt-borrow-opt-sdb sdb-opt)])
                                                (match s
                                                  [(SdbNone) RT_SQLITE_ERROR]
                                                  [(SdbSome ssh)
                                                   (let-view ([sdb (shared-deref ssh)])
                                                     (with-view ([eng sdb -> engine])
                                                       (handle
                                                         (sql-exec-agg-base-fallback! eng mode u t tid im path accs2 flt agg-mask
                                                                                      co nc ids nr ps pn has-outer an-sub dc-sub k sid has-aw)
                                                         [(XsMarkIdxRowLookup) (set-field! env index-row-lookup #t)]
                                                         [(XsEvalExpr co2 nc2 e rid hr row rn sid2 _raw ov)
                                                          (rt-xs-eval-expr-nosubq! env tcs tcn co2 nc2 e rid hr row rn sid2 ov)]
                                                         [(XsEvalWhere co2 nc2 e rid hr row rn sid2)
                                                          (rt-xs-eval-where-nosubq! env tcs tcn co2 nc2 e rid hr row rn sid2)]
                                                         [(XsBoundLeaf co2 nc2 e rid hr row rn sid2 ov)
                                                          (rt-xs-bound-leaf! env tcs tcn co2 nc2 e rid hr row rn sid2 ov)]
                                                         [(XsCheckInterrupt) (rt-env-check-interrupt! env)]
                                                         [(XsSetError code msg n) (rt-exec-set-error-slice! env code msg n)]
                                                         [(SqlCollate a2 ao2 an2 b2 bo2 bn2 coll2)
                                                          (rt-custom-collate-bytes a2 ao2 an2 b2 bo2 bn2 coll2)]
                                                         [(ReadContinue) (= (field env err) RT_SQLITE_OK)])))]))
                                              (handle
                                                (if (!= tx-addr 0)
                                                    (let-view ([(txs txn) (rt-handle-mut-view #:types (TxState) tx-addr)])
                                                      (if (> txn 0)
                                                          (let-view #:mut ([tx (slice-at txs 0)])
                                                            (sql-exec-agg-base-fallback-tx! tx mode u t tid im path accs2 flt agg-mask
                                                                                            co nc ids nr ps pn has-outer an-sub dc-sub k sid has-aw))
                                                          1))
                                                    (let-view ([s (rt-borrow-opt-sdb sdb-opt)])
                                                      (match s
                                                        [(SdbNone) 1]
                                                        [(SdbSome ssh)
                                                         (let-view ([sdb (shared-deref ssh)])
                                                           (with-view ([eng sdb -> engine])
                                                             (sql-exec-agg-base-fallback-obj! eng mode u t tid im path accs2 flt agg-mask
                                                                                              co nc ids nr ps pn has-outer an-sub dc-sub k sid has-aw)))])))
                                                [(XsMarkIdxRowLookup) (set-field! env index-row-lookup #t)]
                                                [(XsEvalExpr co2 nc2 e rid hr row rn sid2 _raw ov)
                                                 (rt-xs-eval-expr! env tcs tcn co2 nc2 e rid hr row rn sid2 ov)]
                                                [(XsEvalWhere co2 nc2 e rid hr row rn sid2)
                                                 (rt-xs-eval-where! env tcs tcn co2 nc2 e rid hr row rn sid2)]
                                                [(XsBoundLeaf co2 nc2 e rid hr row rn sid2 ov)
                                                 (rt-xs-bound-leaf! env tcs tcn co2 nc2 e rid hr row rn sid2 ov)]
                                                [(XsCheckInterrupt) (rt-env-check-pause! env)]
                                                [(XsSetError code msg n) (rt-exec-set-error-slice! env code msg n)]
                                                [(SqlCollate a2 ao2 an2 b2 bo2 bn2 coll2)
                                                 (rt-custom-collate-bytes a2 ao2 an2 b2 bo2 bn2 coll2)]
                                                [(ReadContinue) (= (field env err) RT_SQLITE_OK)])))))]
                                   [(ScopeColBind ch a co2)
                                    (let ([emp-c (vec-new #:types (SqlResultColumn))]
                                          [emp-r (vec-new #:types (SqlResultCell))]
                                          [without (!= (field (field t layout) without-rowid) 0)])
                                      (var [dv : SqlResultCell (sql-null-cell)])
                                      (let-view ([(ec2 ecn2) (vec-slice emp-c)] [(er2 ern2) (vec-slice emp-r)])
                                        (> (rt-scope-resolve-col-fast! env ch
                                             #t tcs tcn #f er2 ern2 0 (not without) 0
                                             #f ec2 ecn2 #f er2 ern2 0 #f #f dv a co2) 0)))]
                                   [(SqlFinalize _idx user? _v)
                                    (unless user? (rt-exec-set-error! env RT_SQLITE_ERROR (bytes-lit "integer overflow")))]))))))))))])
        (when set-lookup (set-field! env index-row-lookup #t))
        (when (and (= rc RT_SQLITE_OK) (= (field env err) RT_SQLITE_OK))
          (var [aids : (Array u64 32) (array-repeat (zext u64 0) 32)])
          (let ([na2 (min na 32)])
            (for-index ([i na2]) (array-set! aids i (rt-expr-ref-id (slice-ref agg-buf i))))
            (let-view ([aa (array-slice aids)])
              (let-view ([as (sub-slice aa 0 na2)])
                (rt-emit-single-agg-result-row! env c tcols as na2 agg-row out)))))))))

(define-fn (rt-try-exec-streaming-agg! [env : (Mut RtExecEnv)] [c : (Ref SqlCore)]
                                       [n-order-by : i32] [out : (Mut RtResultSet)]) -> i32
  #:effects (RtExecSubq)
  (let ([dbh (field env db-handle)])
    (when (= dbh 0) (return 0))
    (let ([elig (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
                  (and (> xn 0)
                       (let-view ([db (slice-at xs 0)])
                         (with-view ([u db -> udfs])
                           (sql-agg-streaming-eligible? u c n-order-by (field env single-db-bound)
                                                        (or (with-view ([tb db -> temp-db]) (not (box-empty? tb)))
                                                            (with-view ([att db -> attached]) (> (vec-len att) 0))))))))])
      (when (not elig) (return 0)))
    (match (rt-env-cat-clone env)
      [(CatNone) 0]
      [(CatSome csh)
       (with-view ([fr c -> from] [we c -> where-expr])
         (let-view ([(fs fn) (boxed-slice-view fr)])
           (when (= fn 0) (return 0))
           (let-view ([fi (slice-at fs 0)])
             (when (cstring-null? (field fi table-name)) (return 0))
             (let-view ([cat (shared-deref csh)])
               (let ([slot (let-view ([(tn tnl) (cstring-view (field fi table-name))])
                             (if (rt-opt-rs-some? (rt-cte-lookup env tn tnl))
                                 -1
                                 (rt-catalog-find-table-slot cat tn tnl)))])
                 (when (< slot 0) (return 0))
                 (with-view ([ts cat -> tables])
                   (let-view ([(tms tmn) (vec-slice ts)])
                     (let ([su (zext u64 slot)])
                       (when (>= su tmn) (return 0))
                       (let-view ([tm-opt (slice-at tms su)])
                         (match tm-opt
                           [(TmNone) 0]
                           [(TmSome tsh)
                            (let-view ([tm (shared-deref tsh)])
                              (when (> (with-view ([ow tm -> owner]) (field (field ow layout) ncols)) 64) (return 0))
                              (when (and (not (field env single-db-bound))
                                         (not (box-empty? (field c range-agg)))
                                         (= (with-view ([os env -> outer-scopes]) (vec-len os)) 0))
                                (when (!= (rt-rebind-range-agg! env cat c tm out) 0) (return 1)))
                    (when (not (cstring-null? (field fi indexed-by)))
                      (let ([has-i (let-view ([cat (shared-deref csh)] [(ibs ibn) (cstring-view (field fi indexed-by))])
                                     (with-view ([ow tm -> owner])
                                       (rt-catalog-table-has-index? cat ow ibs ibn)))])
                        (when (not has-i) (return 0))))
                    (var [tcols : SqlResultColumns (rt-empty-cols)])
                    (let ([without (with-view ([ow tm -> owner]) (!= (field (field ow layout) without-rowid) 0))])
                      (with-view ([t tm -> owner])
                        (ignore (rt-fill-table-cols! dbh t (field fi alias) #f tcols)))
                      (when (field env allow-hoist)
                        (let-view ([(ws wn) (optional-box-view we)])
                          (when (> wn 0)
                            (let-view ([w0 (slice-at ws 0)])
                              (rt-pre-hoist-where! env w0 #f tcols (not without))
                              (when (!= (field env err) RT_SQLITE_OK) (return 1)))))))
                    (var [agg-buf : (Array RtExprRef 32) (array-repeat (rt-expr-ref-null) 32)])
                    (var [specs   : (Array SqlAggSpec 32) (array-repeat (SqlAggSpec 0 0 #f) 32)])
                    (var [conj-buf : (Array RtExprRef 32) (array-repeat (rt-expr-ref-null) 32)])
                    (var [n-aggs : i32 0])
                    (var [n-conj : i32 0])
                    (var [agg-class : i32 -1])
                    (var [agg-mask : u64 0])
                    (var [na-cnt : i32 0])
                    (var [nc-cnt : i32 0])
                    (let ([aok (with-view ([t tm -> owner])
                                 (let ([lbl (rt-table-label-cstr t (field fi alias))])
                                   (let-view #:mut ([sa (array-slice specs)])
                                     (handle (sql-agg-streaming-analyze! c t lbl sa n-aggs n-conj agg-class agg-mask)
                                       [(PlanHoisted ch) (rt-plan-hoisted? env ch)]
                                       [(RecordAggregate ch)
                                        (let ([r (rt-expr-ref ch)] [rid (rt-ref-id ch)])
                                          (var [dup : bool #f])
                                          (for-index ([i (if (> na-cnt 0) (min (zext u64 na-cnt) 32) 0)])
                                            (when (= (rt-expr-ref-id (array-ref agg-buf i)) rid) (set! dup #t)))
                                          (if dup #t
                                              (let ([ai na-cnt])
                                                (if (and (>= ai 0) (< ai 32))
                                                    (begin (array-set! agg-buf (zext u64 ai) r) (set! na-cnt (+ ai 1)) #t)
                                                    #f))))]
                                       [(AggRecordConjunct ch)
                                        (let ([ci nc-cnt])
                                          (if (and (>= ci 0) (< ci 32))
                                              (begin (array-set! conj-buf (zext u64 ci) (rt-expr-ref ch)) (set! nc-cnt (+ ci 1)) #t)
                                              #f))]))))])
                      (when (not aok) (return 0))
                      (let* ([na-u : u64 (if (> n-aggs 0) (min (zext u64 n-aggs) 32) 0)]
                             [nc-u : u64 (if (> n-conj 0) (min (zext u64 n-conj) 32) 0)]
                             [all-count-star (= agg-class 1)]
                             [all-minmax-or-cnt (> agg-class 0)]
                             [tid (zext u32 (field tm table-id))])
                        ;; Fast extrema (MIN/MAX/COUNT*) path with atomic autocommit snapshot pinning
                        (when (and all-minmax-or-cnt (not all-count-star))
                          (var [pkr : PkRange (sql-pk-new #t)])
                          (var [cov : (Array bool 32) (array-repeat #f 32)])
                          (when (> nc-u 0)
                            (let-view ([ca (array-slice conj-buf)])
                              (let-view ([cs (sub-slice ca 0 nc-u)])
                                (let-view #:mut ([cv (array-slice cov)])
                                  (rt-analyze-pk-preds! env cs nc-u tm (field fi alias) pkr cv 32)))))
                          (var [mm-items : SqlExtrema
                                 (with-view ([ow tm -> owner])
                                   (sql-extrema-new tid (field (field ow layout) ncols)
                                                    (field (field ow layout) int-pk-col) (= nc-u 0)))])
                          (let ([mm-ok (let-view ([aa (array-slice agg-buf)] [ca (array-slice conj-buf)])
                                         (let-view ([as (sub-slice aa 0 na-u)] [cs (sub-slice ca 0 nc-u)])
                                           (rt-plan-fast-minmax-aggs! env tm fi as na-u cs nc-u pkr mm-items)))])
                            (when (!= (field env err) RT_SQLITE_OK) (return 1))
                            (when (!= mm-ok 0)
                              ;; Pin atomic autocommit read snapshot if multi-aggregate extrema requires it
                              (var [pinned-auto : bool #f])
                              (var [saved-tx-src : i32 (field env tx-source)])
                              (var [prev-pinned : OptCatalogSnap (CatNone)])
                              (when (and (not (rt-env-has-tx? env)) (sql-extrema-snapshot? mm-items))
                                (match (rt-env-sdb-clone env)
                                  [(SdbNone) (return 0)]
                                  [(SdbSome ssh)
                                   (var [stripe : u8 0])
                                   (var [pcat : OptCatalogSnap (CatNone)])
                                   (var [stx : (OptionalBox TxState) (box-empty #:types (TxState))])
                                   (let-view ([sdb (shared-deref ssh)] [(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
                                     (when (> xn 0)
                                       (let-view #:mut ([db (slice-at xs 0)])
                                         (set! stx (rt-begin-catalog-tx! db sdb #f -1 #t stripe pcat)))))
                                   (when (box-empty? stx)
                                     (var [emsg : Bytes (bytes-empty)])
                                     (let ([erc (rt-take-tx-begin-err emsg)])
                                       (rt-exec-set-error! env erc emsg))
                                     (return 1))
                                   (let ([same-cat
                                          (let ([cur-id (let-view ([c0 (shared-deref csh)]) (rt-ref-id c0))])
                                            (match (rt-opt-cat-clone pcat)
                                              [(CatSome psh) (= (let-view ([c1 (shared-deref psh)]) (rt-ref-id c1)) cur-id)]
                                              [(CatNone) #f]))])
                                     (when (not same-cat)
                                       (let-view ([sdb (shared-deref ssh)])
                                         (rt-engine-tx-free! sdb stx stripe))
                                       (set-field! env index-row-lookup #t)
                                       (return 0))
                                     (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
                                       (when (> xn 0)
                                         (let-view #:mut ([db (slice-at xs 0)])
                                           (set! prev-pinned (replace-field! db pinned-cat (rt-opt-cat-clone pcat))))))
                                     (set-field! env auto-tx stx)
                                     (set-field! env auto-tx-stripe stripe)
                                     (set-field! env tx-source RT_TX_SRC_AUTO)
                                     (set! pinned-auto #t))]))
                              (let ([rc (if (rt-env-has-tx? env)
                                            (rt-env-with-tx! env (lambda ([tx : (Mut TxState)]) (sql-tx-extrema! tx mm-items)) -1)
                                            (match (rt-env-sdb-clone env)
                                              [(SdbNone) -1]
                                              [(SdbSome ssh)
                                               (let-view ([sdb (shared-deref ssh)])
                                                 (with-view ([eng sdb -> engine]) (sql-engine-extrema! eng mm-items)))]))])
                                (when (< rc 0)
                                  (handle (sql-agg-extrema-error! rc)
                                    [(AggSetError code msg n) (rt-exec-set-error-slice! env code msg n)]))
                                (when (> rc 0) (set-field! env index-row-lookup #t))
                                (when pinned-auto
                                  (set-field! env tx-source saved-tx-src)
                                  (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
                                    (when (> xn 0)
                                      (let-view #:mut ([db (slice-at xs 0)])
                                        (set-field! db pinned-cat prev-pinned))))
                                  (var [rel-tx : (OptionalBox TxState) (box-empty #:types (TxState))])
                                  (with-view #:mut ([atx env -> auto-tx]) (swap! rel-tx atx))
                                  (let ([st (field env auto-tx-stripe)])
                                     (match (rt-env-sdb-clone env)
                                       [(SdbSome ssh) (let-view ([sdb (shared-deref ssh)]) (rt-engine-tx-free! sdb rel-tx st))]
                                       [(SdbNone) (void)])))
                                (when (= (field env err) RT_SQLITE_OK)
                                  (var [erow : SqlResultRow (sql-result-row-new na-u)])
                                  (when (sql-extrema-row! mm-items erow)
                                    (var [aids : (Array u64 32) (array-repeat (zext u64 0) 32)])
                                    (for-index ([i na-u]) (array-set! aids i (rt-expr-ref-id (array-ref agg-buf i))))
                                    (let-view ([aa (array-slice aids)])
                                      (let-view ([as (sub-slice aa 0 na-u)])
                                        (rt-emit-single-agg-result-row! env c tcols as na-u erow out)))))
                                (return 1)))))
                        ;; General streaming base-scan aggregate
                        (var [req : SqlBaseRequest
                               (SqlBaseRequest -1 agg-mask 0 tid
                                               (not (cstring-null? (field fi indexed-by)))
                                               (field fi not-indexed) #t #f #f all-count-star)])
                        (let-view ([ca (array-slice conj-buf)] [aa (array-slice agg-buf)])
                          (let-view ([cs (sub-slice ca 0 nc-u)] [as (sub-slice aa 0 na-u)])
                            (let-view #:mut ([sa (array-slice specs)])
                              (let-view #:mut ([ss (sub-slice sa 0 na-u)])
                                (ignore
                                  (rt-with-base-plan! env tm (field fi alias) cs nc-u req (field fi indexed-by) (path ids cnt)
                                    (when (and (rt-env-has-tx? env) (= (field path mode) SCAN_MODE_EMPTY))
                                      (rt-env-with-tx! env (lambda ([tx : (Mut TxState)]) (sql-track-base! tx path)) (void)))
                                    (rt-aggregate-base-scan! env c tm fi tcols cs nc-u as na-u ss agg-mask path ids cnt out)))))))
                        1)))])))))))))) ])))

(define-fn (rt-exists-cte-expr-ok? [env : (Ref RtExecEnv)] [e : (Ref SqlExpr)]
                                   [cols : (Ref (Slice SqlResultColumn nc))] [nc : u64]) -> bool
  (let ([has-outer (> (with-view ([os env -> outer-scopes]) (vec-len os)) 0)]
        [emp-c (vec-new #:types (SqlResultColumn))])
    (let-view ([(ec ecn) (vec-slice emp-c)])
      (handle (sql-agg-exists-cte-expr-ok? e cols nc has-outer)
        [(AggOuterHasCol ht tbl tl col cl)
         (let ([tc (if ht (cstring-copy tbl tl) (cstring-null))]
               [cc (cstring-copy col cl)])
           (!= (rt-scope-has-col? env ec ecn #f ec ecn #f tc cc) 0))]))))

(define-fn (rt-try-exec-cte-product-agg! [env : (Mut RtExecEnv)] [c : (Ref SqlCore)]
                                         [n-order-by : i32] [out : (Mut RtResultSet)]) -> bool
  #:effects (RtExecSubq)
  (let ([dbh (field env db-handle)])
    (when (or (= dbh 0)
              (= (with-view ([cs env -> cte-stack]) (vec-len cs)) 0)
              (not (sql-agg-cte-product-eligible? c n-order-by (rt-conn-has-extra-dbs? dbh))))
      (return #f))
    (with-view ([fr c -> from] [its c -> items])
      (let-view ([(fs fn) (boxed-slice-view fr)] [(is in) (boxed-slice-view its)])
        (when (< fn 2) (return #f))
        (let-view ([left (slice-at fs 0)] [right (slice-at fs 1)])
          (when (or (cstring-null? (field left table-name)) (cstring-null? (field right table-name)))
            (return #f))
          (let ([l-is-cte (let-view ([(ln lnl) (cstring-view (field left table-name))])
                            (rt-opt-rs-some? (rt-cte-lookup env ln lnl)))]
                [r-cte (let-view ([(rn rnl) (cstring-view (field right table-name))])
                         (rt-cte-lookup env rn rnl))])
            (when l-is-cte (return #f))
            (match r-cte
              [(RsNone) #f]
              [(RsSome rsh)
               (let ([tm-opt (match (rt-env-cat-clone env)
                               [(CatNone) (TmNone)]
                               [(CatSome csh)
                                (let-view ([cat (shared-deref csh)] [(ln lnl) (cstring-view (field left table-name))])
                                  (rt-catalog-find-table cat ln lnl))])])
                 (match tm-opt
                   [(TmNone) #f]
                   [(TmSome tsh)
                    (let-view ([tm (shared-deref tsh)] [cte (shared-deref rsh)])
                      (let* ([tnc (with-view ([ow tm -> owner]) (field (field ow layout) ncols))]
                             [cnc (with-view ([cc cte -> cols]) (with-view ([cv cc -> values]) (boxed-slice-len cv)))]
                             [tot (+ (zext u64 tnc) cnc)])
                        (when (> tot 64) (return #f))
                        (var [comb-cols : SqlResultColumns (rt-empty-cols)])
                        (sql-columns-init! comb-cols tot)
                        (let ([emp-cl (sql-collations)]
                              [eb (bytes-empty)])
                          (let-view ([colls (rt-opt-colls-view dbh emp-cl)])
                            (with-view #:mut ([cv comb-cols -> values])
                              (let-view #:mut ([(ds dn) (boxed-slice-mut-view cv)])
                                (with-view ([t tm -> owner])
                                  (let ([llbl (rt-table-label-cstr t (field left alias))])
                                    (let-view ([(ls ln) (rt-cstr-or-bytes-view llbl eb)])
                                      (ignore (sql-columns-table! ds dn 0 t ls ln #f colls)))))
                                (with-view ([cc cte -> cols])
                                  (with-view ([ccv cc -> values])
                                    (let-view ([(cs cn) (boxed-slice-view ccv)])
                                      (let ([rlbl (if (not (cstring-null? (field right alias)))
                                                      (cstring-clone (field right alias))
                                                      (cstring-clone (field right table-name)))])
                                        (let-view ([(rs rn) (rt-cstr-or-bytes-view rlbl eb)])
                                          (let ([dst-sub-off (zext u64 tnc)])
                                            (when (and (<= dst-sub-off dn) (<= cn (- dn dst-sub-off)))
                                              (let-view #:mut ([dsub (sub-slice ds dst-sub-off cn)])
                                                (sql-columns-cte! dsub cs cn rs rn)))))))))))))
                        (let* ([sid (rt-alloc-scope-id)]
                               [tid (zext u32 (field tm table-id))]
                               [has-outer (> (with-view ([os env -> outer-scopes]) (vec-len os)) 0)]
                               [has-prog (rt-conn-has-progress? dbh)]
                               [has-aw (or (with-view ([ag env -> agg-results]) (not (box-empty? ag)))
                                           (with-view ([wn env -> win-results]) (not (box-empty? wn))))]
                               [eval-depth (field env eval-depth)]
                               [int-p (rt-conn-interrupt-ptr dbh)]
                               [sdb-opt (rt-env-sdb-clone env)]
                               [emp-cl (sql-collations)]
                               [emp-c (vec-new #:types (SqlResultColumn))]
                               [emp-r (vec-new #:types (SqlResultCell))])
                          (var [row : SqlResultRow (sql-result-row-new in)])
                          (var [oerr : i32 0])
                          (let ([handled
                                 (let-view ([colls (rt-opt-colls-view dbh emp-cl)]
                                            [(xs xn) (rt-handle-view #:types (RtConn) dbh)]
                                            [(ec2 ecn2) (vec-slice emp-c)] [(er2 ern2) (vec-slice emp-r)])
                                   (if (= xn 0)
                                       0
                                       (let-view ([db (slice-at xs 0)])
                                         (with-view ([u db -> udfs] [t tm -> owner]
                                                     [cr cte -> rows] [ccv comb-cols -> values])
                                           (let-view ([(ccs ccn) (boxed-slice-view ccv)])
                                             (handle
                                               (sql-agg-cte-product-exec! u colls c t tid cr (trunc i32 cnc) ccs ccn
                                                                          has-outer has-prog has-aw eval-depth row oerr)
                                               [(AggSetError code msg n) (rt-exec-set-error-slice! env code msg n)]
                                               [(AggHasUdf nm n argc is-agg) (sql-function? u nm n argc is-agg)]
                                               [(AggOuterHasCol ht tbl tl col cl)
                                                (let ([tc (if ht (cstring-copy tbl tl) (cstring-null))]
                                                      [cc (cstring-copy col cl)])
                                                  (!= (rt-scope-has-col? env ec2 ecn2 #f ec2 ecn2 #f tc cc) 0))]
                                               [(AggResolveColFast e od oc)
                                                (var [dv : SqlResultCell (sql-null-cell)])
                                                (var [da : u8 0]) (var [dc : u8 0])
                                                (let ([rc (rt-scope-resolve-col-fast! env e
                                                            #t ccs ccn #f er2 ern2 0 #f sid
                                                            #f ec2 ecn2 #f er2 ern2 0 #f #f dv da dc)])
                                                  (mut-set! od (sext i32 (field e bind-depth)))
                                                  (mut-set! oc (sext i32 (field e bind-col-idx)))
                                                  rc)]
                                               [(AggBoundLeaf ex ov)
                                                (rt-bound-leaf! env ex #f ec2 ecn2 #f er2 ern2 0 #f 0 #f #f er2 ern2 0 #f ov)]
                                               [(AggRunProduct p accs2) (rt-ae-run-product! env p accs2)]
                                               [(AggCteFallback accs2 fmt-col)
                                                (let ([tx-addr (rt-env-tx-addr env)])
                                                  (handle
                                                    (if (!= tx-addr 0)
                                                        (let-view ([(txs txn) (rt-handle-mut-view #:types (TxState) tx-addr)])
                                                          (if (> txn 0)
                                                              (let-view #:mut ([tx (slice-at txs 0)])
                                                                (sql-exec-agg-cte-fallback-tx! tx tid u c t cr (trunc i32 cnc) accs2 fmt-col sid has-aw))
                                                              1))
                                                        (match (rt-opt-sdb-clone sdb-opt)
                                                          [(SdbNone) 1]
                                                          [(SdbSome ssh)
                                                           (let-view ([sdb (shared-deref ssh)])
                                                             (with-view ([eng sdb -> engine])
                                                               (sql-exec-agg-cte-fallback! eng tid u c t cr (trunc i32 cnc) accs2 fmt-col sid has-aw)))]))
                                                    [(XsEvalExpr co nc2 e rid hr r2 rn2 sid2 _raw ov)
                                                     (rt-xs-eval-expr! env ccs ccn co nc2 e rid hr r2 rn2 sid2 ov)]
                                                    [(XsBoundLeaf co nc2 e rid hr r2 rn2 sid2 ov)
                                                     (rt-xs-bound-leaf! env ccs ccn co nc2 e rid hr r2 rn2 sid2 ov)]
                                                    [(XsCheckInterrupt) (rt-env-check-pause! env)]
                                                    [(XsSetError code msg n) (rt-exec-set-error-slice! env code msg n)]
                                                    [(SqlCollate a2 ao2 an2 b2 bo2 bn2 coll2)
                                                     (rt-custom-collate-bytes a2 ao2 an2 b2 bo2 bn2 coll2)]
                                                    [(SqlAggInterrupt) (time-slice-interrupted? int-p)]))]
                                               [(ScopeColBind ch a co)
                                                (var [dv : SqlResultCell (sql-null-cell)])
                                                (> (rt-scope-resolve-col-fast! env ch
                                                     #t ccs ccn #f er2 ern2 0 #f sid
                                                     #f ec2 ecn2 #f er2 ern2 0 #f #f dv a co) 0)]
                                               [(SqlFinalize _idx user? _v)
                                                (unless user? (rt-exec-set-error! env RT_SQLITE_ERROR (bytes-lit "integer overflow")))]))))))])
                            (when (= handled 0) (return #f))
                            (when (and (= (field env err) RT_SQLITE_OK) (= oerr RT_SQLITE_OK))
                              (with-view ([ccv comb-cols -> values])
                                (let-view ([(ccs ccn) (boxed-slice-view ccv)])
                                  (with-view #:mut ([oc out -> cols])
                                    (rt-projection-item-schema! env is in ccs ccn #f oc))))
                              (with-view #:mut ([orw out -> rows])
                                (sql-results-push! orw row)))
                            #t))))]))])))))))

;; ============================================================================
;; 7. Join Planning Helpers (`join.brk` -> 0-unsafe)
;; ============================================================================

(define-fn (rt-join-predicate-facts! [env : (Ref RtExecEnv)]
                                     [all : (Ref (Slice RtExprRef nt))] [nt : u64]
                                     [srcs : (Ref (Slice RtPlanSourceRaw nf))] [nf : u64]
                                     [facts : (Mut (Slice SqlJoinPredicate nt))]) -> Unit
  (when (= nt 0) (return))
  (let ([cat-opt (rt-env-cat-clone env)]
        [has-ix (match (rt-env-cat-clone env) [(CatSome _) #t] [(CatNone) #f])]
        [emp-ix (sql-schema-indexes-new)]
        [emp-c (vec-new #:types (SqlResultColumn))])
    (let-view ([ixs (rt-opt-indexes-view cat-opt emp-ix)]
               [sv (rt-plan-sources-view srcs nf)]
               [to (rt-expr-opt-box-view all nt)]
               [(ec ecn) (vec-slice emp-c)])
      (handle (sql-se-join-predicate-facts! sv nf ixs has-ix to nt facts)
        [(PlanHoisted child) (rt-plan-hoisted? env child)]
        [(PlanOuter child)
         (with-view ([tbl child -> tbl] [col child -> col])
           (!= (rt-scope-has-col? env ec ecn #f ec ecn #f tbl col) 0))]))))

(define-fn (rt-join-bind-step! [facts : (Mut (Slice SqlJoinPredicate nt))]
                               [all : (Ref (Slice RtExprRef nt))] [nt : u64]
                               [joined : u64] [key-sources : u64]
                               [cand : i32] [driver : i32] [on : bool]
                               [el : (Mut (Slice RtExprRef 16))]
                               [er : (Mut (Slice RtExprRef 16))]
                               [swapped : (Mut (Slice bool 16))]
                               [res : (Mut (Vec RtExprRef))]
                               [out : (Mut SqlJoinTerms)]) -> bool
  (vec-clear! res)
  (unless (sql-join-step! facts nt joined key-sources cand driver on #f out)
    (return #f))
  (let ([cnt (if (> (field out count) 0) (min (zext u64 (field out count)) 16) 0)])
    (for-index ([k cnt])
      (let ([pi (with-view ([ks out -> keys]) (array-ref ks k))]
            [sw (with-view ([sws out -> swapped]) (array-ref sws k))])
        (slice-set! swapped k sw)
        (if (and (>= pi 0) (< (zext u64 pi) nt))
            (let-view ([(es en) (rt-expr-ref-view (slice-ref all (zext u64 pi)))])
              (if (> en 0)
                  (let-view ([e (slice-at es 0)])
                    (let-view ([(as an) (optional-box-view (field e a))] [(bs bn) (optional-box-view (field e b))])
                      (let ([ar (if (> an 0) (let-view ([a0 (slice-at as 0)]) (rt-expr-ref a0)) (rt-expr-ref-null))]
                            [br (if (> bn 0) (let-view ([b0 (slice-at bs 0)]) (rt-expr-ref b0)) (rt-expr-ref-null))])
                        (slice-set! el k (if sw br ar))
                        (slice-set! er k (if sw ar br)))))
                  (begin (slice-set! el k (rt-expr-ref-null)) (slice-set! er k (rt-expr-ref-null)))))
            (begin (slice-set! el k (rt-expr-ref-null)) (slice-set! er k (rt-expr-ref-null)))))))
  ;; Collect residuals marked with `slot >= 0` in slot order
  (let ([nres (if (> (field out residual) 0) (zext u64 (field out residual)) 0)])
    (for-index ([_r nres]) (vec-push! res (rt-expr-ref-null)))
    (let-view #:mut ([(rs rn) (vec-mut-slice res)])
      (for-index ([p nt])
        (let ([sl (field (slice-ref facts p) slot)])
          (when (and (>= sl 0) (< (zext u64 sl) rn))
            (slice-set! rs (zext u64 sl) (slice-ref all p)))))))
  #t)

(define-fn (rt-compute-equi-key-plan! [env : (Ref RtExecEnv)]
                                      [el : (Ref SqlExpr)]
                                      [lcols : (Ref (Slice SqlResultColumn lnc))] [lnc : u64]
                                      [er : (Ref SqlExpr)]
                                      [rcols : (Ref (Slice SqlResultColumn rnc))] [rnc : u64]
                                      [swapped : bool]
                                      [out : (Mut EquiKeyPlan)]) -> Unit
  (let ([emp-c (vec-new #:types (SqlResultColumn))])
    (var [sl : i32 0]) (var [sr : i32 0])
    (var [sp : SeEquiKeyPlan (SeEquiKeyPlan 0 0 0)])
    (let-view ([(ec ecn) (vec-slice emp-c)])
      (let ([al (sql-cmp-column-affinity (rt-expr-affinity env el (> lnc 0) lcols lnc #f 0 #f ec ecn #f))]
            [ar (sql-cmp-column-affinity (rt-expr-affinity env er (> rnc 0) rcols rnc #f 0 #f ec ecn #f))]
            [cl (rt-expr-collation-strength env el (> lnc 0) lcols lnc #f 0 #f ec ecn #f sl)]
            [cr (rt-expr-collation-strength env er (> rnc 0) rcols rnc #f 0 #f ec ecn #f sr)])
        (sql-se-compute-equi-key-plan! al ar cl sl cr sr swapped sp)
        (mut-set! out (EquiKeyPlan (field sp norm-l) (field sp norm-r) (field sp coll)))))))

(define-fn (rt-find-join-index! [env : (Mut RtExecEnv)] [fi : (Ref SqlFrom)] [tm : (Ref RtTableMeta)]
                                [sinfo : (Ref (Slice RtPlanSourceRaw nf))] [nf : u64]
                                [el : (Ref SqlExpr)] [er : (Ref SqlExpr)]
                                [right-first : bool] [cost : bool]
                                [choice : (Mut SqlJoinLookup)]) -> i32
  #:effects (RtExecSubq)
  (let ([cat-opt (rt-env-cat-clone env)]
        [dbh (field env db-handle)]
        [emp-cl (sql-collations)]
        [emp-ix (sql-schema-indexes-new)]
        [emp-c (vec-new #:types (SqlResultColumn))]
        [eb (bytes-empty)]
        [forced (not (cstring-null? (field fi indexed-by)))])
    (when (not (rt-q-cat-some? cat-opt))
      (set-field! choice fanout -1.0)
      (return -1))
    (let-view ([colls (rt-opt-colls-view dbh emp-cl)]
               [ixs (rt-opt-indexes-view cat-opt emp-ix)]
               [sv (rt-plan-sources-view sinfo nf)]
               [(ec ecn) (vec-slice emp-c)]
               [(nm nl) (rt-opt-cstr-view forced (field fi indexed-by) eb)])
      (with-view ([t tm -> owner])
        (let ([lbl (rt-table-label-cstr t (field fi alias))])
          (handle
            (sql-se-find-join-index! colls ixs sv nf t lbl (field fi not-indexed) forced nm nl
                                     el er right-first cost choice)
            [(PlanOuter ch)
             (with-view ([tbl ch -> tbl] [col ch -> col])
               (!= (rt-scope-has-col? env ec ecn #f ec ecn #f tbl col) 0))]
            [(SourceOuterType ch op) (rt-outer-operand-type! env ch op)]
            [(ReadIndexSample im st) (rt-env-get-index-sample-stats! env im st)]))))))

(define-fn (rt-estimate-join-input! [env : (Mut RtExecEnv)] [fi : (Ref SqlFrom)]
                                    [tm-opt : (Ref OptTableMeta)]
                                    [has-rs : bool] [rs : (Mut RtResultSet)]
                                    [pushed : (Ref (Slice RtExprRef np))] [np : u64]
                                    [record-ssi : bool]
                                    [source : (Mut SqlJoinSource)]) -> i32
  #:effects (RtExecSubq)
  (match tm-opt
    [(TmNone)
     (set-field! source stream #f)
     (when (not has-rs)
       (set-field! source rows 100)
       (set-field! source filtered (if (> np 0) 25 100))
       (set-field! source scan-cost 100.0)
       (return 1))
     (let ([nr (with-view ([rr rs -> rows]) (with-view ([rv rr -> rows]) (vec-len rv)))])
       (when (and (> np 0) (> nr 0))
         (let ([fsid (rt-alloc-scope-id)])
           (var [w : u64 0])
           (for-index ([r nr])
             (when (= (field env err) RT_SQLITE_OK)
               (var [ok : i32 1])
               (with-view ([rc rs -> cols] [rr rs -> rows])
                 (with-view ([rcv rc -> values] [rv rr -> rows])
                   (let-view ([(cs cn) (boxed-slice-view rcv)] [(rows-s rows-n) (vec-slice rv)])
                     (when (< r rows-n)
                       (let-view ([row (slice-at rows-s r)])
                         (with-view ([rvs row -> values])
                           (let-view ([(cells ncells) (boxed-slice-view rvs)])
                             (for-index ([pi np])
                               (when (= ok 1)
                                 (let-view ([(es en) (rt-expr-ref-view (slice-ref pushed pi))])
                                   (when (> en 0)
                                     (let-view ([e0 (slice-at es 0)])
                                       (set! ok (rt-eval-where-truthy! env e0 #t cs cn #t cells ncells
                                                                       (field row rowid) (field row has-rowid) fsid))
                                       (when (!= (field env err) RT_SQLITE_OK) (set! ok -1))))))))))))))
               (when (> ok 0)
                 (with-view #:mut ([rr rs -> rows]) (sql-results-swap! rr w r))
                 (set! w (+ w 1)))))
           (with-view #:mut ([rr rs -> rows]) (ignore (sql-results-limit! rr 0 w)))))
       (when (!= (field env err) RT_SQLITE_OK) (return -1))
       (let ([fnr (with-view ([rr rs -> rows]) (with-view ([rv rr -> rows]) (vec-len rv)))])
         (let ([fnri (trunc i64 fnr)])
           (set-field! source rows fnri)
           (set-field! source filtered fnri)
           (set-field! source scan-cost (i64->f64 fnri)))
         (if (= fnr 0) 0 1)))]
    [(TmSome tsh)
     (let-view ([tm (shared-deref tsh)])
       (let ([trows (rt-env-est-table-rows env tm)]
             [tid (zext u32 (field tm table-id))]
             [wor (with-view ([ow tm -> owner]) (!= (field (field ow layout) without-rowid) 0))]
             [cid (field tm clustered-idx-id)])
         (when (= trows 0)
           (when (and record-ssi (rt-env-has-tx? env))
             (rt-env-with-tx! env
               (lambda ([tx : (Mut TxState)])
                 (if wor
                     (when (>= cid 0) (ignore (handle (tx-idx-count tx (zext u32 cid)) [(TableNotFound) 0])))
                     (ignore (handle (tx-table-count-tracked tx tid) [(TableNotFound) 0]))))
               (void)))
           (return 0))
         (var [req : SqlBaseRequest
                (SqlBaseRequest trows 0 0 tid
                                (not (cstring-null? (field fi indexed-by)))
                                (field fi not-indexed) #f #t #f #f)])
         (var [used : bool #f])
         (let ([rc (rt-with-base-plan! env tm (field fi alias) pushed np req (field fi indexed-by) (path _ids _cnt)
                     (when (and record-ssi (rt-env-has-tx? env) (= (field path mode) SCAN_MODE_EMPTY))
                       (rt-env-with-tx! env (lambda ([tx : (Mut TxState)]) (sql-track-base! tx path)) (void)))
                     (mut-set! source (field path source))
                     (set! used (!= (field path mode) SCAN_MODE_EMPTY)))])
           (when (!= rc RT_SQLITE_OK) (return -1))
           (if used 1 0))))]))

(define-fn (rt-plan-multi-join! [env : (Mut RtExecEnv)] [from : (Ref (Slice SqlFrom nf))] [nf : u64]
                                [src-tm : (Ref (Slice OptTableMeta nf))]
                                [sinfo : (Ref (Slice RtPlanSourceRaw nf))]
                                [has-rs : bool] [src-rs : (Mut (Slice RtResultSet nf))]
                                [all-conj : (Ref (Slice RtExprRef nc))]
                                [facts : (Ref (Slice SqlJoinPredicate nc))] [nc : u64]
                                [pushed : (Ref (Vec (Vec RtExprRef)))]
                                [record-ssi : bool]
                                [out-sources : (Mut (Slice SqlJoinSource nf))]
                                [out-steps : (Mut (Slice SqlJoinPlanStep nf))]
                                [out-key-sources : (Mut u64)]
                                [out-any-empty : (Mut bool)]) -> Unit
  #:effects (RtExecSubq)
  (mut-set! out-any-empty #f)
  (mut-set! out-key-sources 0)
  (when (or (= nf 0) (> nf 64))
    (rt-exec-set-error! env RT_SQLITE_INTERNAL (bytes-lit "invalid join dimensions"))
    (return))
  (var [dummy-rs : RtResultSet (rt-result-set-empty)])
  (for-index ([i nf])
    (let-view ([tm-opt (slice-at src-tm i)] [fi (slice-at from i)])
      (when (rt-opt-tm-some? tm-opt)
        (mut-set! out-key-sources (bitor (deref out-key-sources) (shl (zext u64 1) (bitand i 63)))))
      (var [rc : i32 1])
      (let-view ([(pvs pvn) (vec-slice pushed)])
        (if (< i pvn)
            (let-view ([pv (slice-at pvs i)])
              (let-view ([(ps pn) (vec-slice pv)])
                (let-view #:mut ([so (slice-at out-sources i)])
                  (if has-rs
                      (let-view #:mut ([rs (slice-at src-rs i)])
                        (set! rc (rt-estimate-join-input! env fi tm-opt #t rs ps pn record-ssi so)))
                      (set! rc (rt-estimate-join-input! env fi tm-opt #f dummy-rs ps pn record-ssi so))))))
            (let ([emp-p (vec-new #:types (RtExprRef))])
              (let-view ([(ps pn) (vec-slice emp-p)])
                (let-view #:mut ([so (slice-at out-sources i)])
                  (if has-rs
                      (let-view #:mut ([rs (slice-at src-rs i)])
                        (set! rc (rt-estimate-join-input! env fi tm-opt #t rs ps pn record-ssi so)))
                      (set! rc (rt-estimate-join-input! env fi tm-opt #f dummy-rs ps pn record-ssi so))))))))
      (when (<= rc 0)
        (mut-set! out-any-empty (= rc 0))
        (return))))
  (var [g : SqlJoinGraph (sql-join-graph)])
  (let-view ([sources-ro (sub-slice out-sources 0 nf)])
    (let ([ok (handle (sql-join-solve! g #f sources-ro nf facts nc out-steps)
                [(JoinKey predicate dst swapped key)
                 (let ([di (if (>= dst 0) (zext u64 dst) nf)]
                       [pi (if (>= predicate 0) (zext u64 predicate) nc)])
                   (when (and (< di nf) (< pi nc))
                     (let-view ([tm-opt (slice-at src-tm di)] [fi (slice-at from di)])
                       (match tm-opt
                         [(TmNone) (void)]
                         [(TmSome tsh)
                          (let-view ([tm (shared-deref tsh)] [(ps pn) (rt-expr-ref-view (slice-ref all-conj pi))])
                            (when (> pn 0)
                              (let-view ([p (slice-at ps 0)])
                                (let-view ([(as an) (optional-box-view (field p a))] [(bs bn) (optional-box-view (field p b))])
                                  (when (and (> an 0) (> bn 0))
                                    (let-view ([a0 (slice-at as 0)] [b0 (slice-at bs 0)])
                                      (with-view ([t tm -> owner])
                                        (let ([is-pk (if swapped
                                                         (rt-is-pk-col-expr? a0 t (field fi alias))
                                                         (rt-is-pk-col-expr? b0 t (field fi alias)))])
                                          (if is-pk
                                              (set-field! key pk #t)
                                              (with-view #:mut ([lk key -> lookup])
                                                (set-field! key slot
                                                  (if swapped
                                                      (rt-find-join-index! env fi tm sinfo nf b0 a0 #t #t lk)
                                                      (rt-find-join-index! env fi tm sinfo nf a0 b0 #f #t lk)))))))))))))]))))])])
      (when (not ok)
        (rt-exec-set-error! env RT_SQLITE_INTERNAL (bytes-lit "invalid join graph"))))))

;; ============================================================================
;; 8. View Execution, SELECT Core, CTEs & Compound SELECT Execution
;; ============================================================================

(define-fn (rt-decode-array-into-row! [env : (Mut RtExecEnv)] [av : (Ref SqlResultCell)]
                                      [out-row : (Mut SqlResultRow)]) -> i32
  (mut-set! out-row (sql-result-row-new 0))
  (when (= (field av tag) SQLITE_NULL) (return RT_SQLITE_OK))
  (unless (rich-val-is-array? av)
    (rt-exec-set-error! env RT_SQLITE_ERROR (bytes-lit "unnest() argument must be an array"))
    (return RT_SQLITE_ERROR))
  (let ([cnt-i (rich-array-read-count av)])
    (when (< cnt-i 0)
      (rt-exec-set-error! env RT_SQLITE_ERROR (bytes-lit "corrupt array value"))
      (return RT_SQLITE_ERROR))
    (let ([cnt (zext u64 cnt-i)])
      (when (= cnt 0) (return RT_SQLITE_OK))
      (let ([elems (vec-with-cap #:types (SqlResultCell) cnt)])
        (var [pos : u64 6])
        (var [ok : bool #t])
        (let-view ([(bs bn) (sql-cell-bytes av)])
          (for-index ([_i cnt])
            (when ok
              (var [el : SqlResultCell (sql-null-cell)])
              (if (rich-array-decode-one! bs bn pos el)
                  (vec-push! elems el)
                  (set! ok #f)))))
        (unless ok
          (rt-exec-set-error! env RT_SQLITE_ERROR (bytes-lit "corrupt array value"))
          (return RT_SQLITE_ERROR))
        (mut-set! out-row (SqlResultRow (vec-into-boxed-slice elems) 0 #f))
        RT_SQLITE_OK))))

(define-fn (rt-build-empty-join-schema! [dbh : u64] [c : (Ref SqlCore)]
                                        [src-tm : (Ref (Slice OptTableMeta nf))]
                                        [src-rs : (Ref (Slice RtResultSet nf))] [nf : u64]
                                        [need-join-rowids : bool]
                                        [out-cols : (Mut SqlResultColumns)]) -> Unit
  (var [tot : u64 0])
  (for-index ([i nf])
    (let-view ([tmo (slice-at src-tm i)] [rs (slice-at src-rs i)])
      (match tmo
        [(TmSome tsh)
         (let-view ([tm (shared-deref tsh)])
           (let ([nc (with-view ([ow tm -> owner]) (field (field ow layout) ncols))]
                 [wor (with-view ([ow tm -> owner]) (!= (field (field ow layout) without-rowid) 0))])
             (set! tot (+ tot (zext u64 nc) (if (and need-join-rowids (not wor)) 1 0)))))]
        [(TmNone)
         (set! tot (+ tot (with-view ([rc rs -> cols]) (with-view ([rv rc -> values]) (boxed-slice-len rv)))))])))
  (sql-columns-init! out-cols tot)
  (let ([emp-cl (sql-collations)]
        [eb (bytes-empty)])
    (let-view ([colls (rt-opt-colls-view dbh emp-cl)])
      (with-view ([fr c -> from])
        (let-view ([(fs fn) (boxed-slice-view fr)])
          (with-view #:mut ([ov out-cols -> values])
            (let-view #:mut ([(ds dn) (boxed-slice-mut-view ov)])
              (var [off : u64 0])
              (for-index ([i nf])
                (let-view ([tmo (slice-at src-tm i)] [rs (slice-at src-rs i)])
                  (match tmo
                    [(TmSome tsh)
                     (let-view ([tm (shared-deref tsh)])
                       (with-view ([ow tm -> owner])
                         (let* ([wor (!= (field (field ow layout) without-rowid) 0)]
                                [hr (and need-join-rowids (not wor))]
                                [al (if (< i fn) (let-view ([fi (slice-at fs i)]) (cstring-clone (field fi alias))) (cstring-null))]
                                [lbl (rt-table-label-cstr ow al)])
                           (let-view ([(ls ln) (rt-cstr-or-bytes-view lbl eb)])
                             (ignore (sql-columns-table! ds dn off ow ls ln hr colls))
                             (let ([tc (with-view ([cols ow -> cols]) (vec-len cols))])
                               (set! off (+ off (+ tc (if hr 1 0)))))))))]
                    [(TmNone)
                     (with-view ([rc rs -> cols])
                       (with-view ([rv rc -> values])
                         (let-view ([(scs scn) (boxed-slice-view rv)])
                           (ignore (sql-columns-copy! ds dn off scs scn 0))
                           (set! off (+ off scn)))))])) ))))))))

(define-fn (rt-build-sinfo-vec! [c : (Ref SqlCore)]
                                [src-tm : (Ref (Slice OptTableMeta nf))]
                                [src-rs : (Ref (Slice RtResultSet nf))] [nf : u64]
                                [out : (Mut (Vec RtPlanSourceRaw))]) -> Unit
  (vec-clear! out)
  (let ([null-cs (cstring-null)])
    (with-view ([fr c -> from])
      (let-view ([(fs fn) (boxed-slice-view fr)])
        (for-index ([i nf])
          (let-view ([tmo (slice-at src-tm i)] [rs (slice-at src-rs i)])
            (match tmo
              [(TmSome tsh)
               (let-view ([tm (shared-deref tsh)])
                 (with-view ([ow tm -> owner])
                   (if (< i fn)
                       (let-view ([fi (slice-at fs i)])
                         (with-view ([al fi -> alias])
                           (vec-push! out (rt-plan-source-from-table ow al))))
                       (vec-push! out (rt-plan-source-from-table ow null-cs)))))]
              [(TmNone)
               (with-view ([rc rs -> cols])
                 (if (< i fn)
                     (let-view ([fi (slice-at fs i)])
                       (with-view ([al fi -> alias] [tn fi -> table-name])
                         (if (not (cstring-null? al))
                             (vec-push! out (rt-plan-source-from-cols rc al))
                             (vec-push! out (rt-plan-source-from-cols rc tn)))))
                     (vec-push! out (rt-plan-source-from-cols rc null-cs))))])))))))

(define-fn (rt-exec-view-source! [env : (Mut RtExecEnv)] [vm : (Ref SqlDefinition)]
                                 [is-temp? : bool] [att-idx : i32]
                                 [target-sdb : (Ref OptSharedDb)]
                                 [target-cat : (Ref OptCatalogSnap)]
                                 [alias : (Ref CString)] [limit-zero : bool]
                                 [out : (Mut RtResultSet)]) -> i32
  #:effects (RtExecSubq)
  (rt-result-set-clear! out)
  (let* ([dbh (field env db-handle)]
         [tsdb-id (rt-sdb-id target-sdb)]
         [vdepth (trunc i32 (with-view ([vs env -> view-stack]) (vec-len vs)))]
         [has-al (not (cstring-null? alias))]
         [eb (bytes-empty)])
    (var [oc : SqlResultColumns (rt-empty-cols)])
    (var [orw : SqlResultRows (rt-empty-rows)])
    (let ([rc
           (let-view ([(as an) (rt-opt-cstr-view has-al alias eb)])
             (handle
               (sql-sel-exec-view! vm has-al as an limit-zero vdepth oc orw)
               [(SelSetError code msg n) (rt-exec-set-error-slice! env code msg n)]
               [(SelViewHasCycle vn vlen)
                (var [cyc : bool #f])
                (with-view ([vs env -> view-stack])
                  (let-view ([(es en) (vec-slice vs)])
                    (for-index ([k en])
                      (let-view ([e (slice-at es k)])
                        (when (= (field e sdb-id) tsdb-id)
                          (with-view ([nm e -> name])
                            (let-view ([(ns nn) (bytes-slice nm)])
                              (when (and (= nn vlen) (= (slice-cmp-nocase ns vn nn) 0))
                                (set! cyc #t)))))))))
                cyc]
               [(SelViewExecBody lz voc vorw)
                (var [err-buf : (Array u8 256) (array-repeat (trunc u8 0) 256)])
                (var [vsel-box : (OptionalBox SqlSelect) (box-empty #:types (SqlSelect))])
                (with-view ([bsql vm -> body-sql])
                  (let ([blen (rt-bytes-cstr-len bsql)])
                    (let-view ([(bs bn) (bytes-slice bsql)])
                      (let ([tk (min blen bn)])
                        (let-view ([sub (sub-slice bs 0 tk)])
                          (let-view #:mut ([eb2 (array-slice err-buf)])
                            ;; Resolving aliases reads the catalog, so the
                            ;; connection lends its arena meanwhile.
                            (var [owner : Bytes (bytes-empty)])
                            (var [scratch : (OptionalBox SqlAstArena) (box-empty #:types (SqlAstArena))])
                            (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
                              (when (> xn 0)
                                (let-view #:mut ([db (slice-at xs 0)])
                                  (set! owner (rt-view-owner db is-temp? att-idx))
                                  (set! scratch (replace-field! db ast-arena (box-empty #:types (SqlAstArena)))))))
                            (when (box-empty? scratch) (set! scratch (box-present (sql-ast-arena-new))))
                            (let-view ([(as2 an2) (optional-box-mut-view scratch)])
                              (when (> an2 0)
                                (let-view #:mut ([arena (slice-at as2 0)])
                                  (set! vsel-box
                                    (handle (sql-prepare-select! arena sub tk eb2 256)
                                      [(LacksColumn schema table col exp)
                                       (if (> (bytes-len schema) 0)
                                           (rt-lacks-column? dbh schema table col exp)
                                           (rt-lacks-column? dbh owner table col exp))])))))
                            (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
                              (when (> xn 0)
                                (let-view #:mut ([db (slice-at xs 0)])
                                  (set-field! db ast-arena scratch))))))))))
                (let ([elen (min (let-view ([er (array-slice err-buf)])
                                   (loop ([i : u64 0]) #:invariant (<= i 256)
                                     (if (and (< i 256) (!= (slice-ref er i) 0)) (recur (+! i 1)) i)))
                                 256)])
                  (if (or (> elen 0) (box-empty? vsel-box))
                      (begin
                        (if (> elen 0)
                            (let-view ([er (array-slice err-buf)])
                              (let-view ([sub (sub-slice er 0 elen)])
                                (rt-exec-set-error-slice! env RT_SQLITE_ERROR sub elen)))
                            (rt-exec-set-error! env RT_SQLITE_ERROR (bytes-lit "invalid view query")))
                        RT_SQLITE_ERROR)
                      (begin
                        (when lz
                          (let-view ([(vs2 vn2) (optional-box-mut-view vsel-box)])
                            (when (> vn2 0)
                              (let-view #:mut ([vsel (slice-at vs2 0)])
                                (sql-select-zero-limit! vsel)))))
                        ;; Build sub-environment bound to target schema's sdb/cat/tx
                        (let* ([has-adb (or is-temp? (>= att-idx 0))]
                               [prev-sdb-id (rt-sdb-id (rt-env-sdb-clone env))]
                               [msdb (if (= dbh 0) (rt-env-sdb-clone env)
                                         (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
                                           (if (> xn 0)
                                               (let-view ([db (slice-at xs 0)]) (rt-db-main-sdb db))
                                               (rt-env-sdb-clone env))))]
                               [msdb-id (rt-sdb-id msdb)]
                               [sub-sdb (if (and has-adb (not is-temp?)) (rt-opt-sdb-clone target-sdb) msdb)])
                          (var [sub-cat : OptCatalogSnap (CatNone)])
                          (var [sub-tx-src : i32 RT_TX_SRC_NONE])
                          (var [sub-vschema : CString (cstring-null)])
                          (var [tx-err : i32 RT_SQLITE_OK])
                          (cond
                            [is-temp?
                             (set! sub-cat (if (= prev-sdb-id msdb-id)
                                               (rt-env-cat-clone env)
                                               (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
                                                 (if (> xn 0)
                                                     (let-view #:mut ([db (slice-at xs 0)]) (CatSome (rt-db-get-catalog! db)))
                                                     (CatNone)))))
                             (set! sub-tx-src (if (= prev-sdb-id msdb-id)
                                                  (field env tx-source)
                                                  (if (and (!= dbh 0)
                                                           (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
                                                             (and (> xn 0) (let-view ([db (slice-at xs 0)]) (with-view ([t db -> tx]) (not (box-empty? t)))))))
                                                      RT_TX_SRC_MAIN
                                                      (field env main-tx-source))))]
                            [(>= att-idx 0)
                             (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
                               (when (> xn 0)
                                 (let-view #:mut ([db (slice-at xs 0)])
                                   (with-view ([att db -> attached])
                                     (let ([au (zext u64 att-idx)])
                                       (let-view ([(as2 an2) (vec-slice att)])
                                         (when (< au an2)
                                           (let-view ([adb (slice-at as2 au)])
                                             (set! sub-vschema (cstring-clone (field adb alias))))))))
                                   (let ([has-main-tx (with-view ([t db -> tx]) (not (box-empty? t)))])
                                     (if (rt-db-get-tx-for-adb! db #f att-idx)
                                         (set! sub-tx-src (+ RT_TX_SRC_ATT_BASE att-idx))
                                         (when has-main-tx
                                           (var [emsg : Bytes (bytes-empty)])
                                           (set! tx-err (rt-take-tx-begin-err emsg))
                                           (rt-exec-set-error! env tx-err emsg)))))))
                             (set! sub-cat (rt-opt-cat-clone target-cat))]
                            [else
                             (let ([mb (bytes-lit "main")])
                               (let-view ([(ms mn) (bytes-slice mb)]) (set! sub-vschema (cstring-copy ms mn))))
                             (set! sub-cat (if (= prev-sdb-id msdb-id)
                                               (rt-env-cat-clone env)
                                               (if (rt-q-cat-some? target-cat)
                                                   (rt-opt-cat-clone target-cat)
                                                   (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
                                                     (if (> xn 0)
                                                         (let-view #:mut ([db (slice-at xs 0)]) (CatSome (rt-db-get-catalog! db)))
                                                         (CatNone))))))
                             (set! sub-tx-src (if (= prev-sdb-id msdb-id)
                                                  (field env tx-source)
                                                  (if (and (!= dbh 0)
                                                           (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
                                                             (and (> xn 0) (let-view ([db (slice-at xs 0)]) (with-view ([t db -> tx]) (not (box-empty? t)))))))
                                                      RT_TX_SRC_MAIN
                                                      (field env main-tx-source))))])
                          (if (!= tx-err RT_SQLITE_OK)
                              tx-err
                              (let ([sub-pars (share (vec-new #:types (SqlResultCell)))])
                                (var [sub-env : RtExecEnv
                                       (rt-exec-env-new dbh sub-sdb sub-cat sub-tx-src sub-pars)])
                                (set-field! sub-env main-tx-source (field env main-tx-source))
                                (set-field! sub-env auto-tx (replace-field! env auto-tx (box-empty #:types (TxState))))
                                (set-field! sub-env auto-tx-stripe (field env auto-tx-stripe))
                                (set-field! sub-env exec-id (rt-alloc-scope-id))
                                (set-field! sub-env allow-hoist (field env allow-hoist))
                                (set-field! sub-env allow-scalar-index (and (field env allow-scalar-index) (not has-adb)))
                                (set-field! sub-env view-schema sub-vschema)
                                ;; Copy view stack + push current view
                                (with-view ([vs env -> view-stack])
                                  (let-view ([(es en) (vec-slice vs)])
                                    (for-index ([k en])
                                      (let-view ([e (slice-at es k)])
                                        (with-view #:mut ([svs sub-env -> view-stack])
                                          (with-view ([nm e -> name])
                                            (let-view ([(ns nn) (bytes-slice nm)])
                                              (vec-push! svs (RtViewStackEntry (field e sdb-id) (bytes-from-slice ns nn))))))))))
                                (with-view ([vnm vm -> name])
                                  (let ([vl (rt-bytes-cstr-len vnm)])
                                    (let-view ([(ns nn) (bytes-slice vnm)])
                                      (let ([tk (min vl nn)])
                                        (let-view ([sub (sub-slice ns 0 tk)])
                                          (with-view #:mut ([svs sub-env -> view-stack])
                                            (vec-push! svs (RtViewStackEntry tsdb-id (bytes-from-slice sub tk)))))))))
                                (var [vrs : RtResultSet (rt-result-set-empty)])
                                (let ([vrc (let-view ([(vs2 vn2) (optional-box-view vsel-box)])
                                             (if (> vn2 0)
                                                 (let-view ([vsel (slice-at vs2 0)])
                                                   (perform RtExecSubq sub-env vsel 0 vrs))
                                                 RT_SQLITE_ERROR))])
                                  (set-field! env auto-tx (replace-field! sub-env auto-tx (box-empty #:types (TxState))))
                                  (when (field sub-env index-row-lookup)
                                    (set-field! env index-row-lookup #t))
                                  (if (!= vrc RT_SQLITE_OK)
                                      (let ([ec (if (!= (field sub-env err) RT_SQLITE_OK) (field sub-env err) vrc)])
                                        (with-view ([em sub-env -> errmsg])
                                          (rt-exec-set-error-bytes! env ec em))
                                        (field env err))
                                      (begin
                                        (mut-set! voc (replace-field! vrs cols (rt-empty-cols)))
                                        (mut-set! vorw (replace-field! vrs rows (rt-empty-rows)))
                                        RT_SQLITE_OK)))))))))]))])
      (set-field! out cols oc)
      (set-field! out rows orw)
      (if (!= rc RT_SQLITE_OK)
          (begin (rt-result-set-clear! out) (if (!= (field env err) RT_SQLITE_OK) (field env err) rc))
          RT_SQLITE_OK))))

;; Helper: push unused conjuncts into `rem-where`
(define-fn (rt-push-unused-conj! [facts : (Ref (Vec SqlJoinPredicate))]
                                 [all-conj : (Ref (Vec RtExprRef))]
                                 [rem-where : (Mut (Vec RtExprRef))]) -> u64
  (let-view ([(fs fn) (vec-slice facts)] [(cs cn) (vec-slice all-conj)])
    (let ([n (min fn cn)])
      (for-index ([i n])
        (when (not (field (slice-ref fs i) used))
          (vec-push! rem-where (slice-ref cs i))))))
  (vec-len rem-where))

;; Helper: split `all-conj` into per-table pushed conjunct vectors + remaining WHERE (`sql-se-join-split-where!`)
(define-fn (rt-join-split-where! [env : (Ref RtExecEnv)]
                                 [all-conj : (Ref (Vec RtExprRef))]
                                 [srcs : (Ref (Slice RtPlanSourceRaw nf))] [nf : u64]
                                 [from : (Ref (Slice SqlFrom nf))]
                                 [out-pushed : (Mut (Vec (Vec RtExprRef)))]
                                 [rem : (Mut (Vec RtExprRef))]) -> Unit
  (vec-clear! out-pushed)
  (for-index ([_i nf]) (vec-push! out-pushed (vec-new #:types (RtExprRef))))
  (let-view ([(cs nc) (vec-slice all-conj)])
    (when (= nc 0) (return))
    (var [facts : (Vec SqlJoinPredicate) (vec-with-cap #:types (SqlJoinPredicate) nc)])
    (for-index ([_i nc]) (vec-push! facts (SqlJoinPredicate 0 0 0 -1 -1 #f #f)))
    (let-view #:mut ([(fs fn) (vec-mut-slice facts)])
      (when (= fn nc)
        (rt-join-predicate-facts! env cs nc srcs nf fs)))
    ;; Compute nullable mask (LEFT JOIN targets and anything after a LEFT JOIN) and allowed mask
    (var [nullable : u64 0])
    (var [allowed : u64 0])
    (var [seen-left : bool #f])
    (for-index ([i (min nf 64)])
      (let-view ([fi (slice-at from i)])
        (when (and (> i 0) (= (field fi join-kind) JOIN_LEFT)) (set! seen-left #t))
        (when (and seen-left (> i 0)) (set! nullable (bitor nullable (shl (zext u64 1) i))))
        ;; Only push single-table predicates into base tables (`schema != null` in `RtPlanSourceRaw`)
        (when (and (or (not seen-left) (= i 0))
                   (rt-plan-source-has-table? (slice-ref srcs i)))
          (set! allowed (bitor allowed (shl (zext u64 1) i))))))
    (let-view ([(fs fn) (vec-slice facts)])
      (let-view #:mut ([(pvs pvn) (vec-mut-slice out-pushed)])
        (for-index ([p (min fn nc)])
          (let* ([f (slice-ref fs p)]
                 [m (field f mask)]
                 [ok-single (and (!= m 0) (= (bitand m (- m 1)) 0)
                                 (not (field f subquery))
                                 (= (bitand m nullable) 0)
                                 (!= (bitand m allowed) 0))])
            (if ok-single
                (let ([ti (loop ([k : u64 0]) #:invariant (<= k 64)
                            (if (and (< k 64) (= (bitand m (shl (zext u64 1) k)) 0))
                                (recur (+! k 1))
                                k))])
                  (if (< ti pvn)
                      (let-view #:mut ([pv (slice-at pvs ti)]) (vec-push! pv (slice-ref cs p)))
                      (vec-push! rem (slice-ref cs p))))
                (vec-push! rem (slice-ref cs p)))))))))

(define-fn (rt-exec-select-core-ex! [env : (Mut RtExecEnv)] [c : (Ref SqlCore)]
                                    [order-by : (Ref (Slice SqlTerm on))] [on : u64]
                                    [has-lim : bool] [lim-e : (Ref SqlExpr)]
                                    [has-off : bool] [off-e : (Ref SqlExpr)]
                                    [pipe-slot : (Mut (OptionalBox SqlPipeline))]
                                    [out : (Mut RtResultSet)]
                                    [out-limit-applied : (Mut bool)]) -> i32
  #:effects (RtExecSubq)
  (rt-result-set-clear! out)
  (mut-set! out-limit-applied #f)
  (let* ([dbh (field env db-handle)]
         [early-stop (field env early-stop-limit)]
         [has-attached-env (or (rt-conn-has-extra-dbs? dbh)
                               (not (cstring-null? (field env view-schema))))]
         [outer-has-aw (or (with-view ([ag env -> agg-results]) (not (box-empty? ag)))
                           (with-view ([wn env -> win-results]) (not (box-empty? wn))))]
         [lim-sq (and has-lim (field (field lim-e facts) subquery))]
         [off-sq (and has-off (field (field off-e facts) subquery))]
         [emp-u64 (vec-new #:types (u64))]
         [emp-cl (sql-collations)]
         [emp-im (sql-index-empty)])
    ;; Mutable execution scratch state owned right on this frame (0 unsafe, 0 leaks!)
    (var [fast-path-hit : bool #f])
    (var [nf-i : i32 0])
    (var [single-hr : bool #f])
    (var [need-join-rowids : bool #f])
    (var [src-rs   : (Vec RtResultSet)     (vec-new #:types (RtResultSet))])
    (var [src-tm   : (Vec OptTableMeta)    (vec-new #:types (OptTableMeta))])
    (var [sinfo    : (Vec RtPlanSourceRaw) (vec-new #:types (RtPlanSourceRaw))])
    (var [all-conj : (Vec RtExprRef)       (vec-new #:types (RtExprRef))])
    (var [facts    : (Vec SqlJoinPredicate) (vec-new #:types (SqlJoinPredicate))])
    (var [pushed   : (Vec (Vec RtExprRef)) (vec-new #:types ((Vec RtExprRef)))])
    (var [rem-where : (Vec RtExprRef)      (vec-new #:types (RtExprRef))])
    (var [tbl-mask : (Array u64 64)        (array-repeat (zext u64 0) 64)])
    (var [j-sources : (Vec SqlJoinSource)  (vec-new #:types (SqlJoinSource))])
    (var [j-steps   : (Vec SqlJoinPlanStep) (vec-new #:types (SqlJoinPlanStep))])
    (var [j-key-srcs : u64 0])
    ;; Equi-join / ON / DP step scratch
    (var [equi-l  : (Array RtExprRef 16) (array-repeat (rt-expr-ref-null) 16)])
    (var [equi-r  : (Array RtExprRef 16) (array-repeat (rt-expr-ref-null) 16)])
    (var [equi-sw : (Array bool 16)      (array-repeat #f 16)])
    (var [n-equi  : i32 0])
    (var [res-on  : (Vec RtExprRef)      (vec-new #:types (RtExprRef))])
    (var [step-res : (Vec RtExprRef)     (vec-new #:types (RtExprRef))])
    (var [dp-cand : i32 0])
    (var [dp-cand-hr : bool #f])
    (var [dp-drv-ei : i32 -1])
    (var [dp-r-ci : i32 -1])
    (var [dp-idx-slot : i32 -1])
    (var [dp-chk-mask : u64 0])
    (var [dp-lsid : u64 0])
    (var [dp-rsid : u64 0])
    (var [dp-jsid : u64 0])
    ;; Output buffers for `sql-sel-exec-core!`
    (var [jcols : SqlResultColumns (rt-empty-cols)])
    (var [jrows : SqlResultRows (rt-empty-rows)])
    (var [j-borrowed : bool #f])
    (var [cte-borrow : OptSharedRs (RsNone)])
    (var [ocols : SqlResultColumns (rt-empty-cols)])
    (var [orows : SqlResultRows (rt-empty-rows)])
    (var [lim-app : bool #f])
    (let ([rc
           (let-view ([(u-xs u-xn) (rt-handle-view #:types (RtConn) dbh)]
                      [(eu eun) (vec-slice emp-u64)]
                      [colls (rt-opt-colls-view dbh emp-cl)])
             (if (= u-xn 0)
                 RT_SQLITE_ERROR
                 (let-view ([db-ro (slice-at u-xs 0)])
                   (with-view ([udfs-r db-ro -> udfs])
                     (handle
                       (sql-sel-exec-core! udfs-r c order-by on has-lim lim-e lim-sq has-off off-e off-sq
                                           early-stop has-attached-env
                                           jcols jrows j-borrowed ocols orows lim-app)
                       [(SelSetError code msg n) (rt-exec-set-error-slice! env code msg n)]
                       [(SelCheckInterrupt) (rt-env-check-pause! env)]
                       [(SelAllocScopeId) (rt-alloc-scope-id)]
                       [(SelEvalExpr c2 hc chr hr rw rn rid rhr sid pc hpc pchr hpr prw prn prid prhr _psid am ar hw wr e _raw ov)
                        (rt-sel-eval-expr! env eu eun eu eun c2 hc chr hr rw rn rid rhr sid pc hpc pchr hpr prw prn prid prhr am ar hw wr e ov)]
                       [(SelEvalWhere c2 hc chr hr rw rn rid rhr sid am ar e)
                        (rt-sel-eval-where! env eu eun c2 hc chr hr rw rn rid rhr sid am ar e)]
                       [(SelExprMeta c2 hc chr pc hpc pchr e oa oc2)
                        (rt-sel-expr-meta! env c2 hc chr pc hpc pchr e oa oc2)]
                       [(SelCoreFastPath am oe)
                        (if am
                            ;; Attached-scope single-table fast paths
                            (with-view ([fr c -> from])
                              (let-view ([(fs fn) (boxed-slice-view fr)])
                                (if (= fn 0)
                                    0
                                    (let-view ([fi0 (slice-at fs 0)])
                                      (if (cstring-null? (field fi0 table-name))
                                          0
                                          (let ([is-cte (let-view ([(tn tnl) (cstring-view (field fi0 table-name))])
                                                          (rt-opt-rs-some? (rt-cte-lookup env tn tnl)))])
                                            (if is-cte
                                                0
                                                (let* ([has-sc (or (not (cstring-null? (field fi0 schema-name)))
                                                                   (not (cstring-null? (field env view-schema))))]
                                                       [sc-c (if (not (cstring-null? (field fi0 schema-name)))
                                                                 (cstring-clone (field fi0 schema-name))
                                                                 (cstring-clone (field env view-schema)))]
                                                       [eb (bytes-empty)])
                                                  (var [res : RtResolvedObj (rt-resolved-none 0)])
                                                  (let-view ([(ss sn) (rt-opt-cstr-view has-sc sc-c eb)]
                                                             [(tn tnl) (cstring-view (field fi0 table-name))]
                                                             [(xs2 xn2) (rt-handle-mut-view #:types (RtConn) dbh)])
                                                    (when (> xn2 0)
                                                      (let-view #:mut ([dbm (slice-at xs2 0)])
                                                        (set! res (rt-db-resolve-table-or-view! dbm has-sc ss sn tn tnl)))))
                                                  (if (= (field res kind) 1)
                                                      (let ([saved-sdb (rt-env-sdb-clone env)]
                                                            [saved-cat (rt-env-cat-clone env)]
                                                            [saved-tx (field env tx-source)]
                                                            [saved-bound (field env single-db-bound)]
                                                            [is-temp (field res is-temp)]
                                                            [att-idx (field res att-idx)])
                                                        (var [ttx-src : i32 RT_TX_SRC_NONE])
                                                        (var [tx-err : i32 RT_SQLITE_OK])
                                                        (let-view ([(xs2 xn2) (rt-handle-mut-view #:types (RtConn) dbh)])
                                                          (when (> xn2 0)
                                                            (let-view #:mut ([dbm (slice-at xs2 0)])
                                                              (let ([has-mtx (with-view ([t dbm -> tx]) (not (box-empty? t)))])
                                                                (cond
                                                                  [is-temp
                                                                   (if (rt-db-get-tx-for-adb! dbm #t -1)
                                                                       (set! ttx-src RT_TX_SRC_TEMP)
                                                                       (when has-mtx
                                                                         (var [emsg : Bytes (bytes-empty)])
                                                                         (set! tx-err (rt-take-tx-begin-err emsg))
                                                                         (rt-exec-set-error! env tx-err emsg)))]
                                                                  [(>= att-idx 0)
                                                                   (if (rt-db-get-tx-for-adb! dbm #f att-idx)
                                                                       (set! ttx-src (+ RT_TX_SRC_ATT_BASE att-idx))
                                                                       (when has-mtx
                                                                         (var [emsg : Bytes (bytes-empty)])
                                                                         (set! tx-err (rt-take-tx-begin-err emsg))
                                                                         (rt-exec-set-error! env tx-err emsg)))]
                                                                  [has-mtx (set! ttx-src RT_TX_SRC_MAIN)]
                                                                  [else (set! ttx-src (field env main-tx-source))])))))
                                                        (if (!= tx-err RT_SQLITE_OK)
                                                            (begin (set! fast-path-hit #t) (mut-set! oe tx-err) 1)
                                                            (begin
                                                              (set-field! env sdb (with-view ([s res -> sdb]) (rt-opt-sdb-clone s)))
                                                              (set-field! env cat (with-view ([c0 res -> cat]) (rt-opt-cat-clone c0)))
                                                              (set-field! env tx-source ttx-src)
                                                              (set-field! env single-db-bound #t)
                                                              (let ([hit (or (!= (rt-try-exec-streaming-agg! env c (trunc i32 on) out) 0)
                                                                             (!= (rt-try-exec-loose-index-skip-scan! env c order-by on out) 0)
                                                                             (!= (rt-try-exec-ordered-offset-scan! env c order-by on has-lim lim-e has-off off-e out out-limit-applied) 0)
                                                                             (!= (rt-try-exec-single-table-direct! env c (trunc i32 on) has-lim has-off out) 0))])
                                                                (set-field! env sdb saved-sdb)
                                                                (set-field! env cat saved-cat)
                                                                (set-field! env tx-source saved-tx)
                                                                (set-field! env single-db-bound saved-bound)
                                                                (if hit
                                                                    (begin (set! fast-path-hit #t) (mut-set! oe (field env err)) 1)
                                                                    0)))))
                                                      0)))))))))
                            ;; Unattached single-table / CTE-product / EXISTS-semijoin fast paths
                            (if (or (!= (rt-try-exec-streaming-agg! env c (trunc i32 on) out) 0)
                                    (rt-try-exec-cte-product-agg! env c (trunc i32 on) out)
                                    (!= (rt-try-exec-loose-index-skip-scan! env c order-by on out) 0)
                                    (!= (rt-try-exec-ordered-offset-scan! env c order-by on has-lim lim-e has-off off-e out out-limit-applied) 0)
                                    (!= (rt-try-exec-exists-semijoin! env c (trunc i32 on) has-lim has-off out) 0)
                                    (!= (rt-try-exec-single-table-direct! env c (trunc i32 on) has-lim has-off out) 0))
                                (begin (set! fast-path-hit #t) (mut-set! oe (field env err)) 1)
                                0))]
                       [(SelCoreInitSrcs nf)
                        (set! nf-i nf)
                        (let ([nfu (if (> nf 0) (zext u64 nf) 0)])
                          (set! need-join-rowids (and (> nf 1) (sql-core-needs-join-rowids? c order-by on)))
                          (vec-clear! src-rs) (vec-clear! src-tm)
                          (for-index ([_k nfu])
                            (vec-push! src-rs (rt-result-set-empty))
                            (vec-push! src-tm (TmNone))))]
                       [(SelCoreLoadSrc i skind lz out-shr)
                        (with-view ([fr c -> from])
                          (let-view ([(fs fn) (boxed-slice-view fr)])
                            (if (>= i fn)
                                RT_SQLITE_ERROR
                                (let-view ([fi (slice-at fs i)])
                                  (cond
                                    [(= skind 0)
                                     ;; Subquery in FROM
                                     (let ([saved-esl (field env early-stop-limit)])
                                       (set-field! env early-stop-limit 0)
                                       (var [sq-rs : RtResultSet (rt-result-set-empty)])
                                       (let ([sq-rc (let-view ([(sqs sqn) (optional-box-view (field fi subq))])
                                                      (if (> sqn 0)
                                                          (let-view ([sq (slice-at sqs 0)])
                                                            (perform RtExecSubq env sq 0 sq-rs))
                                                          RT_SQLITE_ERROR))])
                                         (set-field! env early-stop-limit saved-esl)
                                         (if (!= sq-rc RT_SQLITE_OK)
                                             (if (!= (field env err) RT_SQLITE_OK) (field env err) sq-rc)
                                             (begin
                                               (unless (cstring-null? (field fi alias))
                                                 (let-view ([(as an) (cstring-view (field fi alias))])
                                                   (with-view #:mut ([rc sq-rs -> cols])
                                                     (with-view #:mut ([rv rc -> values])
                                                       (let-view #:mut ([(cs cn) (boxed-slice-mut-view rv)])
                                                         (sql-columns-qualify! cs cn as an #f))))))
                                               (let-view #:mut ([(srs srn) (vec-mut-slice src-rs)])
                                                 (when (< i srn) (slice-set! srs i sq-rs)))
                                               RT_SQLITE_OK))))]
                                    [(or (= skind 1) (= skind 2))
                                     ;; TVF (`db_branches`/`db_diff`/...) or `AS OF` time-travel table
                                     (var [mrs : RtResultSet (rt-result-set-empty)])
                                     (let ([mrc (if (= skind 1)
                                                    (rt-materialize-tvf! env fi (field fi alias) need-join-rowids mrs)
                                                    (rt-materialize-as-of-table! env fi (field fi alias) need-join-rowids mrs))])
                                       (if (!= mrc RT_SQLITE_OK)
                                           mrc
                                           (begin
                                             (when (= nf-i 1) (mut-set! out-shr #t) (set! single-hr #t))
                                             (let-view #:mut ([(srs srn) (vec-mut-slice src-rs)])
                                               (when (< i srn) (slice-set! srs i mrs)))
                                             RT_SQLITE_OK)))]
                                    [(= skind 3)
                                     ;; `unnest(expr)` TVF
                                     (let* ([tlbl (if (not (cstring-null? (field fi alias)))
                                                      (cstring-clone (field fi alias))
                                                      (let ([b (bytes-lit "unnest")]) (let-view ([(s n) (bytes-slice b)]) (cstring-copy s n))))]
                                            [clbl (if (not (cstring-null? (field fi tvf-col)))
                                                      (cstring-clone (field fi tvf-col))
                                                      (cstring-clone tlbl))])
                                       (var [urs : RtResultSet (rt-result-set-empty)])
                                       (with-view #:mut ([uc urs -> cols])
                                         (sql-columns-init! uc 1)
                                         (with-view #:mut ([uv uc -> values])
                                           (let-view #:mut ([(cs cn) (boxed-slice-mut-view uv)])
                                             (let-view ([(ts tn) (cstring-view tlbl)] [(ns nn) (cstring-view clbl)])
                                               (ignore (sql-column-set! cs cn 0 ts tn #t ns nn #t AFF_NONE COLL_BINARY #f #f))))))
                                       (var [urc : i32 RT_SQLITE_OK])
                                       (when (and (= i 0) (not lz))
                                         (let-view ([(es en) (optional-box-view (field fi tvf-expr))])
                                           (when (> en 0)
                                             (let-view ([te (slice-at es 0)])
                                               (var [av : SqlResultCell (sql-null-cell)])
                                               (rt-eval-expr-outer! env te av)
                                               (if (!= (field env err) RT_SQLITE_OK)
                                                   (set! urc (field env err))
                                                   (begin
                                                     (var [erow : SqlResultRow (sql-result-row-new 0)])
                                                     (set! urc (rt-decode-array-into-row! env av erow))
                                                     (when (= urc RT_SQLITE_OK)
                                                       (with-view ([evs erow -> values])
                                                         (let-view ([(ecs ecn) (boxed-slice-view evs)])
                                                           (for-index ([ei ecn])
                                                             (let ([v1 (vec-with-cap #:types (SqlResultCell) 1)])
                                                               (let-view ([c0 (slice-at ecs ei)])
                                                                 (vec-push! v1 (sql-cell-clone c0)))
                                                               (var [rr : SqlResultRow
                                                                      (SqlResultRow (vec-into-boxed-slice v1) (trunc i64 (+ ei 1)) #f)])
                                                               (with-view #:mut ([ur urs -> rows])
                                                                 (sql-results-push! ur rr)))))))))))))
                                       (when (= urc RT_SQLITE_OK)
                                         (let-view #:mut ([(srs srn) (vec-mut-slice src-rs)])
                                           (when (< i srn) (slice-set! srs i urs))))
                                       urc)]
                                    [(= skind 4)
                                     ;; `sqlite_master` / `sqlite_temp_master`
                                     (let* ([want-temp (or (rt-cstr-ci-eq-lit? (field fi table-name) (bytes-lit "sqlite_temp_master"))
                                                           (rt-cstr-ci-eq-lit? (field fi table-name) (bytes-lit "sqlite_temp_schema")))]
                                            [has-sc (or (not (cstring-null? (field fi schema-name)))
                                                        (not (cstring-null? (field env view-schema))))]
                                            [sc-c (if (not (cstring-null? (field fi schema-name)))
                                                      (cstring-clone (field fi schema-name))
                                                      (cstring-clone (field env view-schema)))]
                                            [eb (bytes-empty)])
                                       (var [mcat : OptCatalogSnap (CatNone)])
                                       (var [mtx-src : i32 RT_TX_SRC_NONE])
                                       (var [mrc : i32 RT_SQLITE_OK])
                                       (if (or want-temp has-sc)
                                           (let-view ([(ss sn) (rt-opt-cstr-view has-sc sc-c eb)]
                                                      [(xs2 xn2) (rt-handle-mut-view #:types (RtConn) dbh)])
                                             (when (> xn2 0)
                                               (let-view #:mut ([dbm (slice-at xs2 0)])
                                                 (let ([rr (rt-db-resolve-schema-target! dbm has-sc ss sn want-temp #f)])
                                                   (if (< (field rr kind) 0)
                                                       (let ([msg (bytes-lit "no such table: ")])
                                                         (when (> sn 0) (bytes-append-slice! msg ss sn) (bytes-push! msg 46))
                                                         (unless (cstring-null? (field fi table-name))
                                                           (let-view ([(tns tnl) (cstring-view (field fi table-name))])
                                                             (bytes-append-slice! msg tns tnl)))
                                                         (rt-exec-set-error! env RT_SQLITE_ERROR msg)
                                                         (set! mrc RT_SQLITE_ERROR))
                                                       (when (> (field rr kind) 0)
                                                         (cond
                                                           [(field rr is-temp)
                                                            (with-view #:mut ([tb dbm -> temp-db])
                                                              (let-view ([(ts2 tn2) (optional-box-mut-view tb)])
                                                                (when (> tn2 0)
                                                                  (let-view #:mut ([adb (slice-at ts2 0)])
                                                                    (set! mcat (CatSome (rt-adb-get-catalog! adb)))))))
                                                            (when (rt-db-get-tx-for-adb! dbm #t -1) (set! mtx-src RT_TX_SRC_TEMP))]
                                                           [(>= (field rr att-idx) 0)
                                                            (let ([au (zext u64 (field rr att-idx))])
                                                              (with-view #:mut ([att dbm -> attached])
                                                                (let-view ([(as2 an2) (vec-mut-slice att)])
                                                                  (when (< au an2)
                                                                    (let-view #:mut ([adb (slice-at as2 au)])
                                                                      (set! mcat (CatSome (rt-adb-get-catalog! adb))))))))
                                                            (when (rt-db-get-tx-for-adb! dbm #f (field rr att-idx))
                                                              (set! mtx-src (+ RT_TX_SRC_ATT_BASE (field rr att-idx))))]
                                                           [else
                                                            (set! mcat (CatSome (rt-db-get-catalog! dbm)))
                                                            (set! mtx-src (if (with-view ([t dbm -> tx]) (not (box-empty? t)))
                                                                              RT_TX_SRC_MAIN
                                                                              (if (!= (field env main-tx-source) RT_TX_SRC_NONE)
                                                                                  (field env main-tx-source)
                                                                                  (field env tx-source))))])))))))
                                           (begin
                                             (let-view ([(xs2 xn2) (rt-handle-mut-view #:types (RtConn) dbh)])
                                               (when (> xn2 0)
                                                 (let-view #:mut ([dbm (slice-at xs2 0)])
                                                   (set! mcat (CatSome (rt-db-get-catalog! dbm)))
                                                   (set! mtx-src (if (with-view ([t dbm -> tx]) (not (box-empty? t)))
                                                                     RT_TX_SRC_MAIN
                                                                     (if (!= (field env main-tx-source) RT_TX_SRC_NONE)
                                                                         (field env main-tx-source)
                                                                         (field env tx-source)))))))))
                                       (if (!= mrc RT_SQLITE_OK)
                                           mrc
                                           (begin
                                             (when (!= mtx-src RT_TX_SRC_NONE)
                                               (let ([saved-tx (field env tx-source)])
                                                 (set-field! env tx-source mtx-src)
                                                 (rt-env-with-tx! env (lambda ([tx : (Mut TxState)]) (tx-record-schema-read! tx)) (void))
                                                 (set-field! env tx-source saved-tx)))
                                             (var [mrs : RtResultSet (rt-result-set-empty)])
                                             (let ([al (if (not (cstring-null? (field fi alias)))
                                                           (cstring-clone (field fi alias))
                                                           (cstring-clone (field fi table-name)))])
                                               (rt-materialize-sqlite-master-ex! mcat al need-join-rowids mrs))
                                             (when (= nf-i 1) (mut-set! out-shr #t) (set! single-hr #t))
                                             (let-view #:mut ([(srs srn) (vec-mut-slice src-rs)])
                                               (when (< i srn) (slice-set! srs i mrs)))
                                             RT_SQLITE_OK)))]
                                    [else
                                     ;; skind == 5: CTE / View / Attached table / Local base table
                                     (let ([cte-opt (if (and (cstring-null? (field fi schema-name))
                                                             (not (cstring-null? (field fi table-name))))
                                                        (let-view ([(tn tnl) (cstring-view (field fi table-name))])
                                                          (rt-cte-lookup env tn tnl))
                                                        (RsNone))])
                                       (match cte-opt
                                         [(RsSome rsh)
                                          (var [crs : RtResultSet (rt-result-set-empty)])
                                          (let ([lbl (if (not (cstring-null? (field fi alias)))
                                                         (cstring-clone (field fi alias))
                                                         (cstring-clone (field fi table-name)))]
                                                [eb (bytes-empty)]
                                                [can-borrow (and (= nf-i 1) (not lz) (box-empty? (field c where-expr)))])
                                            (let-view ([src-cte (shared-deref rsh)]
                                                       [(ls ln) (rt-cstr-or-bytes-view lbl eb)])
                                              (with-view ([sc src-cte -> cols] [sr src-cte -> rows])
                                                (with-view ([sv sc -> values])
                                                  (let-view ([(scs scn) (boxed-slice-view sv)])
                                                    (with-view #:mut ([dc crs -> cols])
                                                      (sql-columns-init! dc scn)
                                                      (with-view #:mut ([dv dc -> values])
                                                        (let-view #:mut ([(dcs dcn) (boxed-slice-mut-view dv)])
                                                          (let ([k (min dcn scn)])
                                                            (let-view ([ssub (sub-slice scs 0 k)])
                                                              (let-view #:mut ([dsub (sub-slice dcs 0 k)])
                                                                (sql-columns-cte! dsub ssub k ls ln)))))))))
                                                (unless can-borrow
                                                  (with-view #:mut ([dr crs -> rows])
                                                    (sql-results-clone-all! dr sr)))))
                                            (when can-borrow
                                              (set! cte-borrow (RsSome (shared-clone rsh)))))
                                          (let-view #:mut ([(srs srn) (vec-mut-slice src-rs)])
                                            (when (< i srn) (slice-set! srs i crs)))
                                          RT_SQLITE_OK]
                                         [(RsNone)
                                          (if (and (not (cstring-null? (field env view-schema)))
                                                   (not (cstring-null? (field fi schema-name)))
                                                   (not (rt-cstr-ci-eq? (field fi schema-name) (field env view-schema))))
                                              (let ([msg (bytes-lit "view cannot reference objects in database ")])
                                                (let-view ([(ss sn) (cstring-view (field fi schema-name))])
                                                  (bytes-append-slice! msg ss sn))
                                                (rt-exec-set-error! env RT_SQLITE_ERROR msg)
                                                RT_SQLITE_ERROR)
                                              (let* ([has-sc (or (not (cstring-null? (field fi schema-name)))
                                                                 (not (cstring-null? (field env view-schema))))]
                                                     [sc-c (if (not (cstring-null? (field fi schema-name)))
                                                               (cstring-clone (field fi schema-name))
                                                               (cstring-clone (field env view-schema)))]
                                                     [eb (bytes-empty)])
                                                (var [res : RtResolvedObj (rt-resolved-none 0)])
                                                (if (or has-sc (rt-conn-has-extra-dbs? dbh))
                                                    (unless (cstring-null? (field fi table-name))
                                                      (let-view ([(ss sn) (rt-opt-cstr-view has-sc sc-c eb)]
                                                                 [(tn tnl) (cstring-view (field fi table-name))]
                                                                 [(xs2 xn2) (rt-handle-mut-view #:types (RtConn) dbh)])
                                                        (when (> xn2 0)
                                                          (let-view #:mut ([dbm (slice-at xs2 0)])
                                                            (set! res (rt-db-resolve-table-or-view! dbm has-sc ss sn tn tnl))))))
                                                    (unless (cstring-null? (field fi table-name))
                                                      (match (rt-env-cat-clone env)
                                                        [(CatNone) (void)]
                                                        [(CatSome csh)
                                                         (let-view ([cat (shared-deref csh)] [(tn tnl) (cstring-view (field fi table-name))])
                                                           (match (rt-catalog-find-table cat tn tnl)
                                                             [(TmSome tsh)
                                                              (set! res (RtResolvedObj 1 #f -1 (rt-env-sdb-clone env)
                                                                                       (CatSome (shared-clone csh)) (TmSome tsh) -1))]
                                                             [(TmNone)
                                                              (let ([vs (rt-catalog-find-view-slot cat tn tnl)])
                                                                (when (>= vs 0)
                                                                  (set! res (RtResolvedObj 2 #f -1 (rt-env-sdb-clone env)
                                                                                           (CatSome (shared-clone csh)) (TmNone) vs))))]))])))
                                                (cond
                                                  [(<= (field res kind) 0)
                                                   (let ([msg (bytes-lit "no such table: ")])
                                                     (when has-sc
                                                       (let-view ([(ss sn) (cstring-view sc-c)])
                                                         (when (> sn 0) (bytes-append-slice! msg ss sn) (bytes-push! msg 46))))
                                                     (unless (cstring-null? (field fi table-name))
                                                       (let-view ([(tns tnl) (cstring-view (field fi table-name))])
                                                         (bytes-append-slice! msg tns tnl)))
                                                     (rt-exec-set-error! env RT_SQLITE_ERROR msg)
                                                     RT_SQLITE_ERROR)]
                                                  [(= (field res kind) 2)
                                                   ;; View expansion
                                                   (if (not (cstring-null? (field fi indexed-by)))
                                                       (let ([msg (bytes-lit "no such index: ")])
                                                         (let-view ([(is2 in2) (cstring-view (field fi indexed-by))])
                                                           (bytes-append-slice! msg is2 in2))
                                                         (rt-exec-set-error! env RT_SQLITE_ERROR msg)
                                                         RT_SQLITE_ERROR)
                                                       (let ([vslot (field res view-slot)]
                                                             [is-temp (field res is-temp)]
                                                             [att-idx (field res att-idx)]
                                                             [tsdb (with-view ([s res -> sdb]) (rt-opt-sdb-clone s))]
                                                             [tcat (with-view ([c0 res -> cat]) (rt-opt-cat-clone c0))])
                                                         (var [vrs : RtResultSet (rt-result-set-empty)])
                                                         (let ([vrc
                                                                (match (rt-opt-cat-clone tcat)
                                                                  [(CatNone)
                                                                   (rt-exec-set-error! env RT_SQLITE_ERROR (bytes-lit "corrupt view definition"))
                                                                   RT_SQLITE_ERROR]
                                                                  [(CatSome csh)
                                                                   (let-view ([cat (shared-deref csh)])
                                                                     (with-view ([vws cat -> views])
                                                                       (with-view ([es vws -> entries])
                                                                         (let-view ([(vv vn) (vec-slice es)])
                                                                           (let ([vu (if (>= vslot 0) (zext u64 vslot) vn)])
                                                                             (if (< vu vn)
                                                                                 (let-view ([vsh (slice-at vv vu)])
                                                                                   (let-view ([vm (shared-deref vsh)])
                                                                                     (rt-exec-view-source! env vm is-temp att-idx tsdb tcat
                                                                                                           (field fi alias) lz vrs)))
                                                                                 (begin
                                                                                   (rt-exec-set-error! env RT_SQLITE_ERROR (bytes-lit "corrupt view definition"))
                                                                                   RT_SQLITE_ERROR)))))))])])
                                                           (when (= vrc RT_SQLITE_OK)
                                                             (let-view #:mut ([(srs srn) (vec-mut-slice src-rs)])
                                                               (when (< i srn) (slice-set! srs i vrs))))
                                                           vrc)))]
                                                  [else
                                                   ;; Base table (local or attached/temp)
                                                   (let ([is-temp (field res is-temp)]
                                                         [att-idx (field res att-idx)]
                                                         [tsdb (with-view ([s res -> sdb]) (rt-opt-sdb-clone s))]
                                                         [tcat (with-view ([c0 res -> cat]) (rt-opt-cat-clone c0))]
                                                         [tm-opt (with-view ([t0 res -> tm]) (rt-opt-tm-clone t0))])
                                                     (match tm-opt
                                                       [(TmNone) RT_SQLITE_ERROR]
                                                       [(TmSome tsh)
                                                        (let ([ib-ok
                                                               (if (cstring-null? (field fi indexed-by))
                                                                   #t
                                                                   (match (rt-opt-cat-clone tcat)
                                                                     [(CatNone) #f]
                                                                     [(CatSome csh)
                                                                      (let-view ([cat (shared-deref csh)] [tm (shared-deref tsh)]
                                                                                 [(is2 in2) (cstring-view (field fi indexed-by))])
                                                                        (with-view ([ow tm -> owner])
                                                                          (rt-catalog-table-has-index? cat ow is2 in2)))]))])
                                                          (if (not ib-ok)
                                                              (let ([msg (bytes-lit "no such index: ")])
                                                                (let-view ([(is2 in2) (cstring-view (field fi indexed-by))])
                                                                  (bytes-append-slice! msg is2 in2))
                                                                (rt-exec-set-error! env RT_SQLITE_ERROR msg)
                                                                RT_SQLITE_ERROR)
                                                              (let ([cur-sdb-id (rt-sdb-id (rt-env-sdb-clone env))]
                                                                    [tgt-sdb-id (rt-sdb-id tsdb)]
                                                                    [wor (let-view ([tm (shared-deref tsh)])
                                                                           (with-view ([ow tm -> owner]) (!= (field (field ow layout) without-rowid) 0)))])
                                                                (if (and (!= tgt-sdb-id 0) (!= tgt-sdb-id cur-sdb-id))
                                                                    ;; Materialize cross-DB attached/temp table eagerly with pushed WHERE predicates
                                                                    (let ([att-pushed (vec-new #:types (RtExprRef))])
                                                                      (with-view ([we c -> where-expr])
                                                                        (let-view ([(ws wn) (optional-box-view we)])
                                                                          (when (and (> wn 0) (or (= nf-i 1) (= i 0) (!= (field fi join-kind) JOIN_LEFT)))
                                                                            (var [att-all : (Array RtExprRef 32) (array-repeat (rt-expr-ref-null) 32)])
                                                                            (var [n-all : i32 0])
                                                                            (let ([cok (let-view ([w0 (slice-at ws 0)])
                                                                                         (let-view #:mut ([aa (array-slice att-all)])
                                                                                           (rt-collect-conjuncts-arr! w0 aa 32 n-all)))])
                                                                              (when cok
                                                                                (let-view ([tm (shared-deref tsh)])
                                                                                  (with-view ([ow tm -> owner])
                                                                                    (let ([lbl (rt-table-label-cstr ow (field fi alias))])
                                                                                      (for-index ([ci (if (> n-all 0) (min (zext u64 n-all) 32) 0)])
                                                                                        (let-view ([(es en) (rt-expr-ref-view (array-ref att-all ci))])
                                                                                          (when (> en 0)
                                                                                            (let-view ([e0 (slice-at es 0)])
                                                                                              (when (sql-expr-only-refs-table? e0 ow lbl (= nf-i 1))
                                                                                                (vec-push! att-pushed (array-ref att-all ci)))))))))))))))
                                                                      (let ([saved-sdb (rt-env-sdb-clone env)]
                                                                            [saved-cat (rt-env-cat-clone env)]
                                                                            [saved-tx (field env tx-source)])
                                                                        (var [ttx : i32 RT_TX_SRC_NONE])
                                                                        (var [tx-err : i32 RT_SQLITE_OK])
                                                                        (let-view ([(xs2 xn2) (rt-handle-mut-view #:types (RtConn) dbh)])
                                                                          (when (> xn2 0)
                                                                            (let-view #:mut ([dbm (slice-at xs2 0)])
                                                                              (let ([has-mtx (with-view ([t dbm -> tx]) (not (box-empty? t)))])
                                                                                (cond
                                                                                  [is-temp
                                                                                   (if (rt-db-get-tx-for-adb! dbm #t -1)
                                                                                       (set! ttx RT_TX_SRC_TEMP)
                                                                                       (when has-mtx
                                                                                         (var [emsg : Bytes (bytes-empty)])
                                                                                         (set! tx-err (rt-take-tx-begin-err emsg))
                                                                                         (rt-exec-set-error! env tx-err emsg)))]
                                                                                  [(>= att-idx 0)
                                                                                   (if (rt-db-get-tx-for-adb! dbm #f att-idx)
                                                                                       (set! ttx (+ RT_TX_SRC_ATT_BASE att-idx))
                                                                                       (when has-mtx
                                                                                         (var [emsg : Bytes (bytes-empty)])
                                                                                         (set! tx-err (rt-take-tx-begin-err emsg))
                                                                                         (rt-exec-set-error! env tx-err emsg)))]
                                                                                  [has-mtx (set! ttx RT_TX_SRC_MAIN)]
                                                                                  [else (set! ttx (field env main-tx-source))])))))
                                                                        (var [ars : RtResultSet (rt-result-set-empty)])
                                                                        (let ([sc-rc
                                                                               (if (!= tx-err RT_SQLITE_OK)
                                                                                   tx-err
                                                                                   (begin
                                                                                     (set-field! env sdb tsdb)
                                                                                     (set-field! env cat tcat)
                                                                                     (set-field! env tx-source ttx)
                                                                                     (let ([r (let-view ([tm (shared-deref tsh)] [(aps apn) (vec-slice att-pushed)])
                                                                                                (rt-scan-base-table-ex! env tm (field fi alias) aps apn
                                                                                                                        #xffffffffffffffff (field fi not-indexed)
                                                                                                                        (field fi indexed-by) need-join-rowids ars))])
                                                                                       (set-field! env sdb saved-sdb)
                                                                                       (set-field! env cat saved-cat)
                                                                                       (set-field! env tx-source saved-tx)
                                                                                       r)))])
                                                                          (if (!= sc-rc RT_SQLITE_OK)
                                                                              sc-rc
                                                                              (begin
                                                                                (when (and (= nf-i 1) (not wor)) (mut-set! out-shr #t) (set! single-hr #t))
                                                                                (let-view #:mut ([(srs srn) (vec-mut-slice src-rs)])
                                                                                  (when (< i srn) (slice-set! srs i ars)))
                                                                                RT_SQLITE_OK)))))
                                                                    ;; Local base table — defer scan to DP/Seq join planner
                                                                    (begin
                                                                      (when (and (= nf-i 1) (not wor)) (mut-set! out-shr #t) (set! single-hr #t))
                                                                      (let-view #:mut ([(tms tmn) (vec-mut-slice src-tm)])
                                                                        (when (< i tmn) (slice-set! tms i (TmSome tsh))))
                                                                      RT_SQLITE_OK)))))]))])))]))])))))]
                       [(SelCoreEmptySchema jc)
                        (let-view ([(tms tmn) (vec-slice src-tm)] [(srs srn) (vec-slice src-rs)])
                          (let ([n (min tmn srn)])
                            (let-view ([tm-s (sub-slice tms 0 n)] [rs-s (sub-slice srs 0 n)])
                              (rt-build-empty-join-schema! dbh c tm-s rs-s n need-join-rowids jc))))]
                       [(SelCoreDpSetup jc jr oc2 orw2 ofi orl)
                        (vec-clear! all-conj) (vec-clear! facts) (vec-clear! pushed) (vec-clear! rem-where)
                        (with-view ([we c -> where-expr] [fr c -> from] [its c -> items] [hx c -> having-expr] [gb c -> group-by])
                          (let-view ([(ws wn) (optional-box-view we)] [(fs fn) (boxed-slice-view fr)])
                            (when (> wn 0) (let-view ([w0 (slice-at ws 0)]) (rt-collect-conjuncts! w0 all-conj)))
                            (for-index ([fi-i fn])
                              (when (> fi-i 0)
                                (let-view ([fi (slice-at fs fi-i)])
                                  (let-view ([(os on2) (optional-box-view (field fi on-expr))])
                                    (when (> on2 0) (let-view ([o0 (slice-at os 0)]) (rt-collect-conjuncts! o0 all-conj))))))))
                          ;; Pre-hoist subqueries in WHERE/ON if any exist
                          (let ([any-sq (and (field env allow-hoist)
                                             (let-view ([(cs cn) (vec-slice all-conj)])
                                               (var [has : bool #f])
                                               (for-index ([ci cn])
                                                 (let-view ([(es en) (rt-expr-ref-view (slice-ref cs ci))])
                                                   (when (and (> en 0) (let-view ([e0 (slice-at es 0)]) (field (field e0 facts) subquery)))
                                                     (set! has #t))))
                                               has))])
                            (when any-sq
                              (var [tmp-sch : SqlResultColumns (rt-empty-cols)])
                              (let-view ([(tms tmn) (vec-slice src-tm)] [(srs srn) (vec-slice src-rs)])
                                (let ([n (min tmn srn)])
                                  (let-view ([tm-s (sub-slice tms 0 n)] [rs-s (sub-slice srs 0 n)])
                                    (rt-build-empty-join-schema! dbh c tm-s rs-s n need-join-rowids tmp-sch))))
                              (let-view ([(cs cn) (vec-slice all-conj)])
                                (for-index ([ci cn])
                                  (when (= (field env err) RT_SQLITE_OK)
                                    (let-view ([(es en) (rt-expr-ref-view (slice-ref cs ci))])
                                      (when (> en 0)
                                        (let-view ([e0 (slice-at es 0)]) (rt-pre-hoist-where! env e0 #f tmp-sch #f)))))))))
                          (if (!= (field env err) RT_SQLITE_OK)
                              (- 0 (field env err))
                              (let ([nf-u (min (vec-len src-tm) (vec-len src-rs))])
                                (let-view ([(tms tmn) (vec-slice src-tm)] [(srs srn) (vec-slice src-rs)])
                                  (let ([n (min tmn srn)])
                                    (let-view ([tm-s (sub-slice tms 0 n)] [rs-s (sub-slice srs 0 n)])
                                      (rt-build-sinfo-vec! c tm-s rs-s n sinfo))))
                                (let ([nc-u (vec-len all-conj)])
                                  (for-index ([_k nc-u]) (vec-push! facts (SqlJoinPredicate 0 0 0 -1 -1 #f #f)))
                                  (let-view ([(cs cn) (vec-slice all-conj)] [(si sin) (vec-slice sinfo)])
                                    (let-view #:mut ([(fs2 fn2) (vec-mut-slice facts)])
                                      (when (= fn2 cn) (rt-join-predicate-facts! env cs cn si sin fs2))))
                                  ;; Compute per-table column masks
                                  (let ([nf64 (min nf-u 64)])
                                    (for-index ([i nf64]) (array-set! tbl-mask i 0))
                                    (var [fb-all : bool #f])
                                    (let-view ([(si sin) (vec-slice sinfo)] [(is in) (boxed-slice-view its)]
                                               [(cs cn) (vec-slice all-conj)] [(hs hn) (optional-box-view hx)]
                                               [(gbs gbn) (boxed-slice-view gb)])
                                      (let ([sn2 (min sin 64)])
                                        (let-view ([si-s (sub-slice si 0 sn2)])
                                          (let-view #:mut ([tma (array-slice tbl-mask)])
                                            (let-view #:mut ([tms2 (sub-slice tma 0 sn2)])
                                              (for-index ([j in])
                                                (when (not fb-all)
                                                  (let-view ([it (slice-at is j)])
                                                    (if (field it is-star)
                                                        (set! fb-all #t)
                                                        (let-view ([(es en) (optional-box-view (field it expr))])
                                                          (when (> en 0)
                                                            (let-view ([e0 (slice-at es 0)])
                                                              (rt-collect-multi-table-col-mask! env e0 si-s sn2 tms2 fb-all))))))))
                                              (for-index ([ci cn])
                                                (when (not fb-all)
                                                  (let-view ([(es en) (rt-expr-ref-view (slice-ref cs ci))])
                                                    (when (> en 0)
                                                      (let-view ([e0 (slice-at es 0)])
                                                        (rt-collect-multi-table-col-mask! env e0 si-s sn2 tms2 fb-all))))))
                                              (when (and (not fb-all) (> hn 0))
                                                (let-view ([h0 (slice-at hs 0)])
                                                  (rt-collect-multi-table-col-mask! env h0 si-s sn2 tms2 fb-all)))
                                              (for-index ([j gbn])
                                                (when (not fb-all)
                                                  (let-view ([gb0 (slice-at gbs j)])
                                                    (let-view ([(es en) (optional-box-view gb0)])
                                                      (when (> en 0)
                                                        (let-view ([e0 (slice-at es 0)])
                                                          (rt-collect-multi-table-col-mask! env e0 si-s sn2 tms2 fb-all)))))))
                                              (for-index ([j on])
                                                (when (not fb-all)
                                                  (let-view ([oi (slice-at order-by j)])
                                                    (let-view ([(es en) (optional-box-view (field oi expr))])
                                                      (when (> en 0)
                                                        (let-view ([e0 (slice-at es 0)])
                                                          (rt-collect-multi-table-col-mask! env e0 si-s sn2 tms2 fb-all)))))))))))
                                    (when fb-all (for-index ([i nf64]) (array-set! tbl-mask i #xffffffffffffffff))))
                                  ;; Bind single-table pushes (mark `facts[p].used = #t` and `target = ti`)
                                  (for-index ([_k nf-u]) (vec-push! pushed (vec-new #:types (RtExprRef))))
                                  (let-view ([(cs cn) (vec-slice all-conj)])
                                    (let-view #:mut ([(fs2 fn2) (vec-mut-slice facts)] [(pvs pvn) (vec-mut-slice pushed)])
                                      (for-index ([p (min fn2 cn)])
                                        (let* ([f (slice-ref fs2 p)]
                                               [m (field f mask)]
                                               [ok-s (and (!= m 0) (= (bitand m (- m 1)) 0)
                                                          (not (field f subquery)))])
                                          (when ok-s
                                            (let ([ti (loop ([k : u64 0]) #:invariant (<= k 64)
                                                        (if (and (< k 64) (= (bitand m (shl (zext u64 1) k)) 0))
                                                            (recur (+! k 1)) k))])
                                              (when (< ti pvn)
                                                (let-view #:mut ([pv (slice-at pvs ti)]) (vec-push! pv (slice-ref cs p)))
                                                (let ([f2 f])
                                                  (set-field! f2 used #t)
                                                  (set-field! f2 target (trunc i32 ti))
                                                  (slice-set! fs2 p f2)))))))))
                                  ;; Run DP multi-way join planner
                                  (vec-clear! j-sources) (vec-clear! j-steps)
                                  (for-index ([_k nf-u])
                                    (vec-push! j-sources (SqlJoinSource 0 0 0.0 #f))
                                    (vec-push! j-steps (SqlJoinPlanStep 0 0 -1 -1 -1 0.0)))
                                  (var [any-empty : bool #f])
                                  (let-view ([(fms fmn) (boxed-slice-view fr)]
                                             [(tms tmn) (vec-slice src-tm)]
                                             [(si sin) (vec-slice sinfo)]
                                             [(cs cn) (vec-slice all-conj)]
                                             [(fs2 fn2) (vec-slice facts)])
                                    (let-view #:mut ([(srs srn) (vec-mut-slice src-rs)]
                                                     [(jss jsn) (vec-mut-slice j-sources)]
                                                     [(jts jtn) (vec-mut-slice j-steps)])
                                      (let ([n (min fmn (min tmn (min sin (min srn (min jsn jtn)))))]
                                            [m (min cn fn2)])
                                        (let-view ([fms-s (sub-slice fms 0 n)] [tms-s (sub-slice tms 0 n)]
                                                   [si-s (sub-slice si 0 n)] [cs-s (sub-slice cs 0 m)] [fs-s (sub-slice fs2 0 m)])
                                          (let-view #:mut ([srs-s (sub-slice srs 0 n)] [jss-s (sub-slice jss 0 n)] [jts-s (sub-slice jts 0 n)])
                                            (rt-plan-multi-join! env fms-s n tms-s si-s #t srs-s cs-s fs-s m pushed #t
                                                                 jss-s jts-s j-key-srcs any-empty))))))
                                  (if (!= (field env err) RT_SQLITE_OK)
                                      (- 0 (field env err))
                                      ;; Try pipelined INLJ fast path
                                      (let ([pipe-hit
                                             (if (and (not any-empty) (not need-join-rowids))
                                                 (let-view ([(tms tmn) (vec-slice src-tm)] [(si sin) (vec-slice sinfo)]
                                                            [(jts jtn) (vec-slice j-steps)] [(jss jsn) (vec-slice j-sources)]
                                                            [(cs cn) (vec-slice all-conj)] [(fs2 fn2) (vec-slice facts)]
                                                            [tma (array-slice tbl-mask)])
                                                   (let ([n (min tmn (min sin (min jtn (min jsn 64))))]
                                                         [m (min cn fn2)])
                                                     (let-view ([tms-s (sub-slice tms 0 n)] [si-s (sub-slice si 0 n)]
                                                                [jts-s (sub-slice jts 0 n)] [jss-s (sub-slice jss 0 n)]
                                                                [cs-s (sub-slice cs 0 m)] [fs-s (sub-slice fs2 0 m)]
                                                                [mks-s (sub-slice tma 0 n)])
                                                       (!= (rt-try-exec-pipelined-inlj! env c tms-s si-s n jts-s jss-s cs-s fs-s m mks-s
                                                                                        (trunc i32 on) has-lim has-off pipe-slot out)
                                                           0))))
                                                 #f)])
                                        (cond
                                          [pipe-hit
                                           (if (!= (field env err) RT_SQLITE_OK)
                                               (begin (rt-result-set-clear! out) (- 0 (field env err)))
                                               (begin
                                                 (mut-set! oc2 (replace-field! out cols (rt-empty-cols)))
                                                 (mut-set! orw2 (replace-field! out rows (rt-empty-rows)))
                                                 2))]
                                          [any-empty
                                           (let-view ([(tms tmn) (vec-slice src-tm)] [(srs srn) (vec-slice src-rs)])
                                             (let ([n (min tmn srn)])
                                               (let-view ([tm-s (sub-slice tms 0 n)] [rs-s (sub-slice srs 0 n)])
                                                 (rt-build-empty-join-schema! dbh c tm-s rs-s n need-join-rowids jc))))
                                           (mut-set! orl (rt-push-unused-conj! facts all-conj rem-where))
                                           1]
                                          [else
                                           (let ([first-i (let-view ([(jts jtn) (vec-slice j-steps)])
                                                            (if (> jtn 0) (field (slice-ref jts 0) tbl-idx) 0))])
                                             (let ([fu (if (>= first-i 0) (zext u64 first-i) 0)])
                                               (var [scan-err : i32 RT_SQLITE_OK])
                                               (let ([ftm-opt (let-view ([(tms tmn) (vec-slice src-tm)])
                                                                (if (< fu tmn) (let-view ([t (slice-at tms fu)]) (rt-opt-tm-clone t)) (TmNone)))])
                                                 (match ftm-opt
                                                   [(TmNone) (void)]
                                                   [(TmSome tsh)
                                                    (let-view ([tm (shared-deref tsh)] [(fms fmn) (boxed-slice-view fr)] [(pvs pvn) (vec-slice pushed)])
                                                      (when (< fu fmn)
                                                        (let-view ([fi (slice-at fms fu)])
                                                          (let ([cm (if (< fu 64) (array-ref tbl-mask fu) #xffffffffffffffff)])
                                                            (var [frs : RtResultSet (rt-result-set-empty)])
                                                            (let ([src (if (< fu pvn)
                                                                           (let-view ([pv (slice-at pvs fu)])
                                                                             (let-view ([(ps pn) (vec-slice pv)])
                                                                               (rt-scan-base-table-ex! env tm (field fi alias) ps pn cm
                                                                                                       (field fi not-indexed) (field fi indexed-by)
                                                                                                       need-join-rowids frs)))
                                                                           (let ([ep (vec-new #:types (RtExprRef))])
                                                                             (let-view ([(ps pn) (vec-slice ep)])
                                                                               (rt-scan-base-table-ex! env tm (field fi alias) ps pn cm
                                                                                                       (field fi not-indexed) (field fi indexed-by)
                                                                                                       need-join-rowids frs))))])
                                                              (if (!= src RT_SQLITE_OK)
                                                                  (set! scan-err (if (!= (field env err) RT_SQLITE_OK) (field env err) src))
                                                                  (let-view #:mut ([(srs srn) (vec-mut-slice src-rs)])
                                                                    (when (< fu srn) (slice-set! srs fu frs)))))))))])
                                               (if (!= scan-err RT_SQLITE_OK)
                                                   (- 0 scan-err)
                                                   (begin
                                                     (let-view #:mut ([(srs srn) (vec-mut-slice src-rs)])
                                                       (when (< fu srn)
                                                         (let-view #:mut ([frs (slice-at srs fu)])
                                                           (mut-set! jc (replace-field! frs cols (rt-empty-cols)))
                                                           (mut-set! jr (replace-field! frs rows (rt-empty-rows))))))
                                                     (mut-set! ofi first-i)
                                                     0)))))]))))))))]
                       [(SelCoreDpFinish drc orl)
                        (when (= drc RT_SQLITE_OK)
                          (mut-set! orl (rt-push-unused-conj! facts all-conj rem-where)))]
                       [(SelCoreSeqSetup jc jr ob orl)
                        (vec-clear! all-conj) (vec-clear! pushed) (vec-clear! rem-where)
                        (with-view ([we c -> where-expr] [fr c -> from] [its c -> items] [hx c -> having-expr] [gb c -> group-by])
                          (let-view ([(ws wn) (optional-box-view we)] [(fms fmn) (boxed-slice-view fr)])
                            ;; Single-table WHERE hoisting
                            (when (and (= nf-i 1) (> wn 0) (field env allow-hoist))
                              (let ([tm0-opt (let-view ([(tms tmn) (vec-slice src-tm)])
                                               (if (> tmn 0) (let-view ([t0 (slice-at tms 0)]) (rt-opt-tm-clone t0)) (TmNone)))])
                                (match tm0-opt
                                  [(TmNone) (void)]
                                  [(TmSome tsh)
                                   (let-view ([tm0 (shared-deref tsh)] [w0 (slice-at ws 0)])
                                     (let ([wor (with-view ([ow tm0 -> owner]) (!= (field (field ow layout) without-rowid) 0))]
                                           [al (if (> fmn 0) (let-view ([f0 (slice-at fms 0)]) (cstring-clone (field f0 alias))) (cstring-null))])
                                       (var [mcols : SqlResultColumns (rt-empty-cols)])
                                       (with-view ([ow tm0 -> owner]) (ignore (rt-fill-table-cols! dbh ow al #f mcols)))
                                       (rt-pre-hoist-where! env w0 #f mcols (not wor))))])))
                            (if (!= (field env err) RT_SQLITE_OK)
                                (field env err)
                                (begin
                                  (when (> wn 0) (let-view ([w0 (slice-at ws 0)]) (rt-collect-conjuncts! w0 all-conj)))
                                  (let-view ([(tms tmn) (vec-slice src-tm)] [(srs srn) (vec-slice src-rs)])
                                    (let ([n (min tmn srn)])
                                      (let-view ([tm-s (sub-slice tms 0 n)] [rs-s (sub-slice srs 0 n)])
                                        (rt-build-sinfo-vec! c tm-s rs-s n sinfo))))
                                  (let-view ([(si sin) (vec-slice sinfo)])
                                    (let ([n (min sin fmn)])
                                      (let-view ([si-s (sub-slice si 0 n)] [fm-s (sub-slice fms 0 n)])
                                        (rt-join-split-where! env all-conj si-s n fm-s pushed rem-where))))
                                  ;; Single-table projection column mask
                                  (var [single-mask : u64 #xffffffffffffffff])
                                  (when (= nf-i 1)
                                    (let ([tm0-opt (let-view ([(tms tmn) (vec-slice src-tm)])
                                                     (if (> tmn 0) (let-view ([t0 (slice-at tms 0)]) (rt-opt-tm-clone t0)) (TmNone)))])
                                      (match tm0-opt
                                        [(TmNone) (void)]
                                        [(TmSome tsh)
                                         (let-view ([tm0 (shared-deref tsh)])
                                           (with-view ([ow tm0 -> owner])
                                             (when (<= (field (field ow layout) ncols) 63)
                                               (var [m : u64 0]) (var [need-all : bool #f])
                                               (let ([al (if (> fmn 0) (let-view ([f0 (slice-at fms 0)]) (cstring-clone (field f0 alias))) (cstring-null))])
                                                 (let-view ([(is in) (boxed-slice-view its)] [(hs hn) (optional-box-view hx)] [(gbs gbn) (boxed-slice-view gb)])
                                                   (for-index ([j in])
                                                     (when (not need-all)
                                                       (let-view ([it (slice-at is j)])
                                                         (if (field it is-star)
                                                             (set! need-all #t)
                                                             (let-view ([(es en) (optional-box-view (field it expr))])
                                                               (when (> en 0)
                                                                 (let-view ([e0 (slice-at es 0)]) (rt-collect-single-table-col-mask! env e0 ow al m need-all))))))))
                                                   (when (and (not need-all) (> wn 0))
                                                     (let-view ([w0 (slice-at ws 0)]) (rt-collect-single-table-col-mask! env w0 ow al m need-all)))
                                                   (when (and (not need-all) (> hn 0))
                                                     (let-view ([h0 (slice-at hs 0)]) (rt-collect-single-table-col-mask! env h0 ow al m need-all)))
                                                   (for-index ([j gbn])
                                                     (when (not need-all)
                                                       (let-view ([gb0 (slice-at gbs j)])
                                                         (let-view ([(es en) (optional-box-view gb0)])
                                                           (when (> en 0) (let-view ([e0 (slice-at es 0)]) (rt-collect-single-table-col-mask! env e0 ow al m need-all)))))))
                                                   (for-index ([j on])
                                                     (when (not need-all)
                                                       (let-view ([oi (slice-at order-by j)])
                                                         (let-view ([(es en) (optional-box-view (field oi expr))])
                                                           (when (> en 0) (let-view ([e0 (slice-at es 0)]) (rt-collect-single-table-col-mask! env e0 ow al m need-all))))))))
                                                 (when (not need-all) (set! single-mask m))))))])))
                                  ;; Scan all base tables
                                  (var [sc-err : i32 RT_SQLITE_OK])
                                  (let ([n-scan (min (vec-len src-tm) fmn)])
                                    (for-index ([i n-scan])
                                      (when (= sc-err RT_SQLITE_OK)
                                        (let ([tmo (let-view ([(tms tmn) (vec-slice src-tm)])
                                                     (if (< i tmn) (let-view ([t (slice-at tms i)]) (rt-opt-tm-clone t)) (TmNone)))])
                                          (match tmo
                                            [(TmNone) (void)]
                                            [(TmSome tsh)
                                             (let-view ([tm (shared-deref tsh)] [fi (slice-at fms i)] [(pvs pvn) (vec-slice pushed)])
                                               (var [brs : RtResultSet (rt-result-set-empty)])
                                               (let* ([cm (if (= nf-i 1) single-mask #xffffffffffffffff)]
                                                      [src (if (< i pvn)
                                                              (let-view ([pv (slice-at pvs i)])
                                                                (let-view ([(ps pn) (vec-slice pv)])
                                                                  (rt-scan-base-table-ex! env tm (field fi alias) ps pn cm
                                                                                          (field fi not-indexed) (field fi indexed-by)
                                                                                          need-join-rowids brs)))
                                                              (let ([ep (vec-new #:types (RtExprRef))])
                                                                (let-view ([(ps pn) (vec-slice ep)])
                                                                  (rt-scan-base-table-ex! env tm (field fi alias) ps pn cm
                                                                                          (field fi not-indexed) (field fi indexed-by)
                                                                                          need-join-rowids brs))))])
                                                 (if (!= src RT_SQLITE_OK)
                                                     (set! sc-err (if (!= (field env err) RT_SQLITE_OK) (field env err) src))
                                                     (let-view #:mut ([(srs srn) (vec-mut-slice src-rs)])
                                                       (when (< i srn) (slice-set! srs i brs))))))])))))
                                  (if (!= sc-err RT_SQLITE_OK)
                                      sc-err
                                      (begin
                                        (mut-set! orl (vec-len rem-where))
                                        (mut-set! ob #f)
                                        (let-view #:mut ([(srs srn) (vec-mut-slice src-rs)])
                                          (when (> srn 0)
                                            (let-view #:mut ([rs0 (slice-at srs 0)])
                                              (mut-set! jc (replace-field! rs0 cols (rt-empty-cols)))
                                              (mut-set! jr (replace-field! rs0 rows (rt-empty-rows))))))
                                        RT_SQLITE_OK))))))]
                       [(SelCoreSeqFinish) (void)]
                       [(SelCorePushWhere)
                        (with-view ([we c -> where-expr])
                          (let-view ([(ws wn) (optional-box-view we)])
                            (when (> wn 0) (let-view ([w0 (slice-at ws 0)]) (vec-push! rem-where (rt-expr-ref w0))))))
                        (vec-len rem-where)]
                       [(SelCoreCleanup _mode _ns) (void)]
                       [(SelSeqTakeRight i oc2 orw2)
                        (let-view #:mut ([(srs srn) (vec-mut-slice src-rs)])
                          (when (< i srn)
                            (let-view #:mut ([r (slice-at srs i)])
                              (mut-set! oc2 (replace-field! r cols (rt-empty-cols)))
                              (mut-set! orw2 (replace-field! r rows (rt-empty-rows))))))
                        (set! dp-lsid (rt-alloc-scope-id))]
                       [(SelSeqEvalTvf lr jr jc fi out-elems)
                        (var [av : SqlResultCell (sql-null-cell)])
                        (with-view ([jrv jr -> rows] [jcv jc -> values])
                          (let-view ([(rs rn) (vec-slice jrv)] [(cs cn) (boxed-slice-view jcv)])
                            (if (< lr rn)
                                (let-view ([lrow (slice-at rs lr)])
                                  (with-view ([lvs lrow -> values])
                                    (let-view ([(lcs lcn) (boxed-slice-view lvs)] [(tes ten) (optional-box-view (field fi tvf-expr))])
                                      (when (> ten 0)
                                        (let-view ([te (slice-at tes 0)])
                                          (rt-eval-expr! env te #t cs cn #t lcs lcn (field lrow rowid) (field lrow has-rowid) dp-lsid av))))))
                                (void))))
                        (if (!= (field env err) RT_SQLITE_OK)
                            (field env err)
                            (rt-decode-array-into-row! env av out-elems))]
                       [(SelSeqEvalResOn lr rr jsid jr rr2 fc)
                        (let-view ([(es el) (vec-slice res-on)])
                          (let-view ([eo (rt-expr-opt-box-view es el)])
                            (handle (sql-sel-eval-pair-where-list! jr lr rr2 rr fc jsid eo el)
                              [(SelEvalWhere c2 hc chr hr rw rn rid rhr sid am ar e)
                               (rt-sel-eval-where! env eu eun c2 hc chr hr rw rn rid rhr sid am ar e)])))]
                       [(SelSeqBindEquiOn jc rc2 fi plans nres)
                        (var [on-conj : (Vec RtExprRef) (vec-new #:types (RtExprRef))])
                        (let-view ([(os on2) (optional-box-view (field fi on-expr))])
                          (when (> on2 0) (let-view ([o0 (slice-at os 0)]) (rt-collect-conjuncts! o0 on-conj))))
                        (let ([n-on (vec-len on-conj)])
                          (var [ofacts : (Vec SqlJoinPredicate) (vec-with-cap #:types (SqlJoinPredicate) n-on)])
                          (for-index ([_k n-on]) (vec-push! ofacts (SqlJoinPredicate 0 0 0 -1 -1 #f #f)))
                          (var [sides : (Array RtPlanSourceRaw 2)
                                 (array-make (rt-plan-source-from-cols jc (cstring-null))
                                             (rt-plan-source-from-cols rc2 (cstring-null)))])
                          (let ([emp-c (vec-new #:types (SqlResultColumn))])
                            (let-view ([(ocs ocn) (vec-slice on-conj)] [sa (array-slice sides)] [(ec2 ecn2) (vec-slice emp-c)])
                              (let-view ([sv (rt-plan-sources-view sa 2)] [eo (rt-expr-opt-box-view ocs ocn)])
                                (let-view #:mut ([(ofs ofn) (vec-mut-slice ofacts)])
                                  (when (= ofn ocn)
                                    (handle (sql-source-predicates! sv 2 eo ocn #t ofs)
                                      [(PlanHoisted ch) (rt-plan-hoisted? env ch)]
                                      [(PlanOuter ch)
                                       (with-view ([tbl ch -> tbl] [col ch -> col])
                                         (!= (rt-scope-has-col? env ec2 ecn2 #f ec2 ecn2 #f tbl col) 0))]))))))
                          (var [terms : SqlJoinTerms (SqlJoinTerms (array-repeat 0 16) (array-repeat #f 16) 0 -1 0 0)])
                          (let ([ok (let-view ([(ocs ocn) (vec-slice on-conj)])
                                      (let-view #:mut ([(ofs ofn) (vec-mut-slice ofacts)]
                                                       [ela (array-slice equi-l)] [era (array-slice equi-r)] [swa (array-slice equi-sw)])
                                        (and (= ofn ocn)
                                             (rt-join-bind-step! ofs ocs ocn 1 1 1 -1 #t ela era swa res-on terms))))])
                            (let ([ne (if ok (field terms count) 0)])
                              (set! n-equi ne)
                              (mut-set! nres (if (> (field terms residual) 0) (zext u64 (field terms residual)) 0))
                              (when (> ne 0)
                                (with-view ([jcv jc -> values] [rcv rc2 -> values])
                                  (let-view ([(jcs jcn) (boxed-slice-view jcv)] [(rcs rcn) (boxed-slice-view rcv)])
                                    (for-index ([k (min (zext u64 ne) 16)])
                                      (let-view ([(ls ln) (rt-expr-ref-view (array-ref equi-l k))]
                                                 [(rs rn) (rt-expr-ref-view (array-ref equi-r k))])
                                        (when (and (> ln 0) (> rn 0))
                                          (let-view ([el0 (slice-at ls 0)] [er0 (slice-at rs 0)])
                                            (let-view #:mut ([pl (slice-at plans k)])
                                              (rt-compute-equi-key-plan! env el0 jcs jcn er0 rcs rcn (array-ref equi-sw k) pl)))))))))
                              ne)))]
                       [(SelSeqEvalHashKeys side bld r sid cols2 rows2 ht)
                        (let ([ne-u (if (> n-equi 0) (min (zext u64 n-equi) 16) 0)])
                          (if (or (= side 0) (= side 3))
                              (let-view ([era (array-slice equi-r)])
                                (let-view ([ers (sub-slice era 0 ne-u)])
                                  (let-view ([eo (rt-expr-opt-box-view ers ne-u)])
                                    (handle (sql-sel-eval-hash-keys! cols2 rows2 r sid eo ne-u bld ht)
                                      [(SelEvalExpr c2 hc chr hr rw rn rid rhr sid2 pc hpc pchr hpr prw prn prid prhr _psid am ar hw wr e _raw ov)
                                       (rt-sel-eval-expr! env eu eun eu eun c2 hc chr hr rw rn rid rhr sid2 pc hpc pchr hpr prw prn prid prhr am ar hw wr e ov)]
                                      [(SqlCollate a ao an b bo bn cl) (rt-custom-collate-bytes a ao an b bo bn cl)]))))
                              (let-view ([ela (array-slice equi-l)])
                                (let-view ([els (sub-slice ela 0 ne-u)])
                                  (let-view ([eo (rt-expr-opt-box-view els ne-u)])
                                    (handle (sql-sel-eval-hash-keys! cols2 rows2 r sid eo ne-u bld ht)
                                      [(SelEvalExpr c2 hc chr hr rw rn rid rhr sid2 pc hpc pchr hpr prw prn prid prhr _psid am ar hw wr e _raw ov)
                                       (rt-sel-eval-expr! env eu eun eu eun c2 hc chr hr rw rn rid rhr sid2 pc hpc pchr hpr prw prn prid prhr am ar hw wr e ov)]
                                      [(SqlCollate a ao an b bo bn cl) (rt-custom-collate-bytes a ao an b bo bn cl)]))))))]
                       [(SelDpPrepStep sk jm jc _jnr ocand ornc otid oib opm ofan osrc otms oal oar oic oid opls oncols)
                        (let ([stp (let-view ([(jts jtn) (vec-slice j-steps)])
                                     (if (< sk jtn) (slice-ref jts sk) (SqlJoinPlanStep 0 0 -1 -1 -1 0.0)))])
                          (let ([cand (field stp tbl-idx)])
                            (set! dp-cand cand)
                            (let ([bok (let-view ([(cs cn) (vec-slice all-conj)])
                                         (let-view #:mut ([(fs2 fn2) (vec-mut-slice facts)]
                                                          [ela (array-slice equi-l)] [era (array-slice equi-r)] [swa (array-slice equi-sw)])
                                           (and (= fn2 cn)
                                                (rt-join-bind-step! fs2 cs cn jm j-key-srcs cand (field stp eq-conj-idx)
                                                                    #f ela era swa step-res otms))))])
                              (if (not bok)
                                  (begin (rt-exec-set-error! env RT_SQLITE_INTERNAL (bytes-lit "invalid join step")) RT_SQLITE_INTERNAL)
                                  (let* ([cu (if (>= cand 0) (zext u64 cand) 0)]
                                         [ctm-opt (let-view ([(tms tmn) (vec-slice src-tm)])
                                                    (if (< cu tmn) (let-view ([t (slice-at tms cu)]) (rt-opt-tm-clone t)) (TmNone)))]
                                         [is-base (rt-opt-tm-some? ctm-opt)]
                                         [lnc (with-view ([jcv jc -> values]) (boxed-slice-len jcv))]
                                         [rnc-u : u64
                                          (match (rt-opt-tm-clone ctm-opt)
                                            [(TmSome tsh)
                                             (let-view ([tm (shared-deref tsh)])
                                               (let ([nc (with-view ([ow tm -> owner]) (field (field ow layout) ncols))]
                                                     [wor (with-view ([ow tm -> owner]) (!= (field (field ow layout) without-rowid) 0))])
                                                 (+ (zext u64 nc) (if (and need-join-rowids (not wor)) 1 0))))]
                                            [(TmNone)
                                             (let-view ([(srs srn) (vec-slice src-rs)])
                                               (if (< cu srn)
                                                   (let-view ([rs (slice-at srs cu)])
                                                     (with-view ([rc2 rs -> cols]) (with-view ([rv rc2 -> values]) (boxed-slice-len rv))))
                                                   0))])])
                                    (set! n-equi (field otms count))
                                    (set! dp-drv-ei (field otms driver))
                                    (set! dp-r-ci (field stp inlj-r-ci))
                                    (set! dp-idx-slot (field stp index-slot))
                                    (set! dp-cand-hr (and need-join-rowids is-base (not (rt-opt-tm-without? ctm-opt))))
                                    ;; Build `oncols = jc || right-cols`
                                    (sql-columns-init! oncols (+ lnc rnc-u))
                                    (with-view ([jcv jc -> values] [fr c -> from])
                                      (let-view ([(jcs jcn) (boxed-slice-view jcv)] [(fms fmn) (boxed-slice-view fr)])
                                        (with-view #:mut ([ov oncols -> values])
                                          (let-view #:mut ([(ds dn) (boxed-slice-mut-view ov)])
                                            (ignore (sql-columns-copy! ds dn 0 jcs jcn 0))
                                            (match (rt-opt-tm-clone ctm-opt)
                                              [(TmSome tsh)
                                               (let-view ([tm (shared-deref tsh)])
                                                 (with-view ([ow tm -> owner])
                                                   (let* ([al (if (< cu fmn) (let-view ([fi (slice-at fms cu)]) (cstring-clone (field fi alias))) (cstring-null))]
                                                          [lbl (rt-table-label-cstr ow al)]
                                                          [eb (bytes-empty)])
                                                     (let-view ([(ls ln) (rt-cstr-or-bytes-view lbl eb)])
                                                       (ignore (sql-columns-table! ds dn lnc ow ls ln dp-cand-hr colls))))))]
                                              [(TmNone)
                                               (let-view ([(srs srn) (vec-slice src-rs)])
                                                 (when (< cu srn)
                                                   (let-view ([rs (slice-at srs cu)])
                                                     (with-view ([rc2 rs -> cols])
                                                       (with-view ([rv rc2 -> values])
                                                         (let-view ([(rcs rcn) (boxed-slice-view rv)])
                                                           (ignore (sql-columns-copy! ds dn lnc rcs rcn 0))))))))])))))
                                    (let ([src-s (let-view ([(jss jsn) (vec-slice j-sources)])
                                                   (if (< cu jsn) (slice-ref jss cu) (SqlJoinSource 0 0 0.0 #f)))])
                                      (var [fan : f64 -1.0])
                                      (when (and (= (field stp method) INDEX_LOOKUP) (>= dp-drv-ei 0)
                                                 (>= (field src-s rows) 256)
                                                 (with-view ([fr c -> from])
                                                   (let-view ([(fms fmn) (boxed-slice-view fr)])
                                                     (and (< cu fmn) (let-view ([fi (slice-at fms cu)]) (cstring-null? (field fi indexed-by)))))))
                                        (let ([cat-opt2 (rt-env-cat-clone env)])
                                          (let-view ([(im ok2) (rt-cat-index-view cat-opt2 dp-idx-slot emp-im)])
                                            (when ok2 (set! fan (rt-env-est-index-eq-fanout env im))))))
                                      (mut-set! ocand cand)
                                      (mut-set! ornc (trunc i32 rnc-u))
                                      (mut-set! otid (rt-opt-tm-tid ctm-opt))
                                      (mut-set! oib is-base)
                                      (mut-set! opm (field stp method))
                                      (mut-set! ofan fan)
                                      (mut-set! osrc src-s)
                                      (set! dp-lsid (rt-alloc-scope-id))
                                      (set! dp-rsid (rt-alloc-scope-id))
                                      (set! dp-jsid (rt-alloc-scope-id))
                                      (let ([emp-c (vec-new #:types (SqlResultColumn))])
                                        (with-view ([jcv jc -> values] [ncv oncols -> values])
                                          (let-view ([(jcs jcn) (boxed-slice-view jcv)] [(ncs ncn) (boxed-slice-view ncv)] [(ec2 ecn2) (vec-slice emp-c)])
                                            (let* ([ro (min lnc ncn)] [rn2 (min rnc-u (- ncn ro))])
                                              (let-view ([rcs (sub-slice ncs ro rn2)])
                                                (let ([dei dp-drv-ei])
                                                  (when (and (>= dei 0) (< dei n-equi) (< dei 16))
                                                    (let-view ([(es en) (rt-expr-ref-view (array-ref equi-l (zext u64 dei)))])
                                                    (when (> en 0)
                                                      (let-view ([de (slice-at es 0)])
                                                        (if (= (field stp method) INDEX_LOOKUP)
                                                            (begin
                                                              (mut-set! oal (rt-cmp-expr-affinity env de #t jcs jcn #f dp-lsid #f ec2 ecn2 #f))
                                                              (mut-set! oar
                                                                (match (rt-opt-tm-clone ctm-opt)
                                                                  [(TmSome tsh)
                                                                   (let-view ([tm (shared-deref tsh)])
                                                                     (with-view ([ow tm -> owner])
                                                                       (with-view ([tcs ow -> cols])
                                                                         (if (>= dp-r-ci 0)
                                                                             (sql-cmp-column-affinity (rt-col-affinity tcs dp-r-ci))
                                                                             AFF_NONE))))]
                                                                  [(TmNone) AFF_NONE]))
                                                              (let ([cat-opt3 (rt-env-cat-clone env)])
                                                                (let-view ([(im ok2) (rt-cat-index-view cat-opt3 dp-idx-slot emp-im)])
                                                                  (mut-set! oic (if ok2 (array-ref (field im colls) 0) COLL_BINARY))
                                                                  (mut-set! oid (if ok2 (array-ref (field im desc) 0) #f))))
                                                              ;; Compute chk-mask for pushed predicates on cand
                                                              (let ([full-m (if (< cu 64) (array-ref tbl-mask cu) #xffffffffffffffff)])
                                                                (var [cm : u64 0]) (var [na : bool #f])
                                                                (match (rt-opt-tm-clone ctm-opt)
                                                                  [(TmSome tsh)
                                                                   (let-view ([tm (shared-deref tsh)] [(pvs pvn) (vec-slice pushed)])
                                                                     (if (< cu pvn)
                                                                         (let-view ([pv (slice-at pvs cu)])
                                                                           (let-view ([(ps pn) (vec-slice pv)])
                                                                             (if (> pn 0)
                                                                                 (let ([al (with-view ([fr c -> from])
                                                                                             (let-view ([(fms fmn) (boxed-slice-view fr)])
                                                                                               (if (< cu fmn) (let-view ([fi (slice-at fms cu)]) (cstring-clone (field fi alias))) (cstring-null))))])
                                                                                   (with-view ([ow tm -> owner])
                                                                                     (for-index ([pi pn])
                                                                                       (when (not na)
                                                                                         (let-view ([(ps2 pn2) (rt-expr-ref-view (slice-ref ps pi))])
                                                                                           (when (> pn2 0)
                                                                                             (let-view ([pe (slice-at ps2 0)])
                                                                                               (rt-collect-single-table-col-mask! env pe ow al cm na)))))))
                                                                                   (when na (set! cm full-m)))
                                                                                 (set! cm full-m))))
                                                                         (set! cm full-m)))]
                                                                  [(TmNone) (set! cm full-m)])
                                                                (set! dp-chk-mask cm)))
                                                            (mut-set! oal (rt-expr-affinity env de #t jcs jcn #f dp-lsid #f ec2 ecn2 #f))))))))
                                                (for-index ([k (if (> n-equi 0) (min (zext u64 n-equi) 16) 0)])
                                                  (let-view ([(ls ln) (rt-expr-ref-view (array-ref equi-l k))]
                                                             [(rs rn) (rt-expr-ref-view (array-ref equi-r k))])
                                                    (when (and (> ln 0) (> rn 0))
                                                      (let-view ([el0 (slice-at ls 0)] [er0 (slice-at rs 0)])
                                                        (let-view #:mut ([pl (slice-at opls k)])
                                                          (rt-compute-equi-key-plan! env el0 jcs jcn er0 rcs rn2 (array-ref equi-sw k) pl))))))))))
                                      RT_SQLITE_OK)))))))]
                       [(SelDpEvalDriveKey lr lsid jc jr cell)
                        (let ([dei dp-drv-ei])
                          (if (and (>= dei 0) (< dei n-equi) (< dei 16))
                              (let-view ([(es en) (rt-expr-ref-view (array-ref equi-l (zext u64 dei)))])
                                (if (> en 0)
                                    (let-view ([de (slice-at es 0)])
                                      (handle (sql-sel-eval-drive-key! jc jr lr lsid de cell)
                                        [(SelEvalExpr c2 hc chr hr rw rn rid rhr sid2 pc hpc pchr hpr prw prn prid prhr _psid am ar hw wr e _raw ov)
                                         (rt-sel-eval-expr! env eu eun eu eun c2 hc chr hr rw rn rid rhr sid2 pc hpc pchr hpr prw prn prid prhr am ar hw wr e ov)]))
                                    0))
                              0))]
                       [(SelDpGetRow tid pk out-b) (rt-env-get-row! env tid pk out-b)]
                       [(SelDpPkMatchRow lr pk rs rn jc jr nc nr)
                        (let* ([cu (if (>= dp-cand 0) (zext u64 dp-cand) 0)]
                               [ctm-opt (let-view ([(tms tmn) (vec-slice src-tm)])
                                          (if (< cu tmn) (let-view ([t (slice-at tms cu)]) (rt-opt-tm-clone t)) (TmNone)))]
                               [lnc (trunc i32 (with-view ([jcv jc -> values]) (boxed-slice-len jcv)))]
                               [ne-u (if (> n-equi 0) (min (zext u64 n-equi) 16) 0)]
                               [full-m (if (< cu 64) (array-ref tbl-mask cu) #xffffffffffffffff)])
                          (match ctm-opt
                            [(TmNone) RT_SQLITE_ERROR]
                            [(TmSome tsh)
                             (let-view ([tm (shared-deref tsh)] [ela (array-slice equi-l)] [era (array-slice equi-r)]
                                        [swa (array-slice equi-sw)] [(srs srn) (vec-slice step-res)] [(pvs pvn) (vec-slice pushed)])
                               (let-view ([els (sub-slice ela 0 ne-u)] [ers (sub-slice era 0 ne-u)] [sws (sub-slice swa 0 ne-u)])
                                 (let-view ([elo (rt-expr-opt-box-view els ne-u)] [ero (rt-expr-opt-box-view ers ne-u)]
                                            [sro (rt-expr-opt-box-view srs srn)])
                                   (with-view ([ow tm -> owner] [ncv nc -> values])
                                     (let-view ([(ncs ncn) (boxed-slice-view ncv)])
                                       (let ([emp-p (vec-new #:types (RtExprRef))])
                                         (let ([rc2
                                                (if (< cu pvn)
                                                    (let-view ([pv (slice-at pvs cu)])
                                                      (let-view ([(ps pn) (vec-slice pv)])
                                                        (let-view ([po (rt-expr-opt-box-view ps pn)])
                                                          (handle
                                                            (sql-exec-dp-pk-match-row! ow lnc dp-cand-hr po pn elo ero sws ne-u dp-drv-ei
                                                                                       sro srn full-m dp-rsid dp-jsid jr lr pk rs rn nr)
                                                            [(XsEvalExpr co nc2 e rid hr row rn2 sid _raw ov)
                                                             (rt-xs-eval-expr! env ncs ncn co nc2 e rid hr row rn2 sid ov)]
                                                            [(XsEvalWhere co nc2 e rid hr row rn2 sid)
                                                             (rt-xs-eval-where! env ncs ncn co nc2 e rid hr row rn2 sid)]
                                                            [(XsCmpExprAff co nc2 a ea b eb _row _rn2 sid)
                                                             (rt-xs-cmp-expr-aff env ncs ncn co nc2 a ea b eb sid)]
                                                            [(XsSetError code msg n) (rt-exec-set-error-slice! env code msg n)]))))
                                                    (let-view ([(ps pn) (vec-slice emp-p)])
                                                      (let-view ([po (rt-expr-opt-box-view ps pn)])
                                                        (handle
                                                          (sql-exec-dp-pk-match-row! ow lnc dp-cand-hr po pn elo ero sws ne-u dp-drv-ei
                                                                                     sro srn full-m dp-rsid dp-jsid jr lr pk rs rn nr)
                                                          [(XsEvalExpr co nc2 e rid hr row rn2 sid _raw ov)
                                                           (rt-xs-eval-expr! env ncs ncn co nc2 e rid hr row rn2 sid ov)]
                                                          [(XsEvalWhere co nc2 e rid hr row rn2 sid)
                                                           (rt-xs-eval-where! env ncs ncn co nc2 e rid hr row rn2 sid)]
                                                          [(XsCmpExprAff co nc2 a ea b eb _row _rn2 sid)
                                                           (rt-xs-cmp-expr-aff env ncs ncn co nc2 a ea b eb sid)]
                                                          [(XsSetError code msg n) (rt-exec-set-error-slice! env code msg n)]))))])
                                           (if (!= (field env err) RT_SQLITE_OK) (field env err) rc2))))))))]))]
                       [(SelDpIdxScanOne lr lo hi jc jr nc nr)
                        (let* ([cu (if (>= dp-cand 0) (zext u64 dp-cand) 0)]
                               [ctm-opt (let-view ([(tms tmn) (vec-slice src-tm)])
                                          (if (< cu tmn) (let-view ([t (slice-at tms cu)]) (rt-opt-tm-clone t)) (TmNone)))]
                               [sdb-opt (rt-env-sdb-clone env)]
                               [cat-opt4 (rt-env-cat-clone env)]
                               [lnc (trunc i32 (with-view ([jcv jc -> values]) (boxed-slice-len jcv)))]
                               [ne-u (if (> n-equi 0) (min (zext u64 n-equi) 16) 0)]
                               [full-m (if (< cu 64) (array-ref tbl-mask cu) #xffffffffffffffff)])
                          (match ctm-opt
                            [(TmNone) RT_SQLITE_ERROR]
                            [(TmSome tsh)
                             (let-view ([tm (shared-deref tsh)]
                                        [(im ok2) (rt-cat-index-view cat-opt4 dp-idx-slot emp-im)]
                                        [ela (array-slice equi-l)] [era (array-slice equi-r)] [swa (array-slice equi-sw)]
                                        [(srs srn) (vec-slice step-res)] [(pvs pvn) (vec-slice pushed)])
                               (if (not ok2)
                                   RT_SQLITE_ERROR
                                   (let-view ([els (sub-slice ela 0 ne-u)] [ers (sub-slice era 0 ne-u)] [sws (sub-slice swa 0 ne-u)])
                                     (let-view ([elo (rt-expr-opt-box-view els ne-u)] [ero (rt-expr-opt-box-view ers ne-u)]
                                                [sro (rt-expr-opt-box-view srs srn)])
                                       (with-view ([ow tm -> owner] [ncv nc -> values])
                                         (let-view ([(ncs ncn) (boxed-slice-view ncv)])
                                           (let ([iid (zext u32 (field im engine-idx-id))]
                                                 [tid (zext u32 (field tm table-id))]
                                                 [cid (field tm clustered-idx-id)]
                                                 [icpk (field im is-clustered-pk)]
                                                 [emp-p (vec-new #:types (RtExprRef))]
                                                 [tx-addr (rt-env-tx-addr env)])
                                             (let ([rc2
                                                    (let-view ([(ps pn) (rt-pushed-at-view pvs pvn cu emp-p)])
                                                      (let-view ([po (rt-expr-opt-box-view ps pn)])
                                                        (handle
                                                          (if (!= tx-addr 0)
                                                              (let-view ([(txs txn) (rt-handle-mut-view #:types (TxState) tx-addr)])
                                                                (if (> txn 0)
                                                                    (let-view #:mut ([tx (slice-at txs 0)])
                                                                      (sql-exec-dp-inlj-probe-tx! tx iid tid cid icpk lo hi ow lnc dp-cand-hr
                                                                                                  po pn elo ero sws ne-u dp-drv-ei dp-r-ci
                                                                                                  sro srn dp-chk-mask full-m dp-rsid dp-jsid jr lr nr))
                                                                    1))
                                                              (match (rt-opt-sdb-clone sdb-opt)
                                                                [(SdbNone) 1]
                                                                [(SdbSome ssh)
                                                                 (let-view ([sdb (shared-deref ssh)])
                                                                   (with-view ([eng sdb -> engine])
                                                                     (sql-exec-dp-inlj-probe! eng iid tid cid icpk lo hi ow lnc dp-cand-hr
                                                                                              po pn elo ero sws ne-u dp-drv-ei dp-r-ci
                                                                                              sro srn dp-chk-mask full-m dp-rsid dp-jsid jr lr nr)))]))
                                                          [(XsEvalExpr co nc2 e rid hr row rn2 sid _raw ov)
                                                           (rt-xs-eval-expr! env ncs ncn co nc2 e rid hr row rn2 sid ov)]
                                                          [(XsEvalWhere co nc2 e rid hr row rn2 sid)
                                                           (rt-xs-eval-where! env ncs ncn co nc2 e rid hr row rn2 sid)]
                                                          [(XsCmpExprAff co nc2 a ea b eb _row _rn2 sid)
                                                           (rt-xs-cmp-expr-aff env ncs ncn co nc2 a ea b eb sid)]
                                                          [(XsSetError code msg n) (rt-exec-set-error-slice! env code msg n)])))])
                                               (if (!= (field env err) RT_SQLITE_OK) (field env err) rc2)))))))))]))]
                       [(SelDpStreamHashScan ht jc jr nc nr)
                        (let* ([cu (if (>= dp-cand 0) (zext u64 dp-cand) 0)]
                               [ctm-opt (let-view ([(tms tmn) (vec-slice src-tm)])
                                          (if (< cu tmn) (let-view ([t (slice-at tms cu)]) (rt-opt-tm-clone t)) (TmNone)))]
                               [sdb-opt (rt-env-sdb-clone env)]
                               [lnc (trunc i32 (with-view ([jcv jc -> values]) (boxed-slice-len jcv)))]
                               [ne-u (if (> n-equi 0) (min (zext u64 n-equi) 16) 0)]
                               [full-m (if (< cu 64) (array-ref tbl-mask cu) #xffffffffffffffff)])
                          (match ctm-opt
                            [(TmNone) RT_SQLITE_ERROR]
                            [(TmSome tsh)
                             (let-view ([tm (shared-deref tsh)] [era (array-slice equi-r)]
                                        [(srs srn) (vec-slice step-res)] [(pvs pvn) (vec-slice pushed)])
                               (var [key-mask : u64 0]) (var [key-all : bool #f])
                               (let ([al (with-view ([fr c -> from])
                                           (let-view ([(fms fmn) (boxed-slice-view fr)])
                                             (if (< cu fmn) (let-view ([fi (slice-at fms cu)]) (cstring-clone (field fi alias))) (cstring-null))))])
                                 (with-view ([ow tm -> owner])
                                   (for-index ([k ne-u])
                                     (when (not key-all)
                                       (let-view ([(es en) (rt-expr-ref-view (array-ref equi-r k))])
                                         (when (> en 0) (let-view ([e0 (slice-at es 0)]) (rt-collect-single-table-col-mask! env e0 ow al key-mask key-all))))))
                                   (when (and (not key-all) (< cu pvn))
                                     (let-view ([pv (slice-at pvs cu)])
                                       (let-view ([(ps pn) (vec-slice pv)])
                                         (for-index ([pi pn])
                                           (when (not key-all)
                                             (let-view ([(es en) (rt-expr-ref-view (slice-ref ps pi))])
                                               (when (> en 0) (let-view ([e0 (slice-at es 0)]) (rt-collect-single-table-col-mask! env e0 ow al key-mask key-all)))))))))))
                               (when key-all (set! key-mask #xffffffffffffffff))
                               (let-view ([ers (sub-slice era 0 ne-u)])
                                 (let-view ([ero (rt-expr-opt-box-view ers ne-u)] [sro (rt-expr-opt-box-view srs srn)])
                                   (with-view ([ow tm -> owner] [ncv nc -> values])
                                     (let-view ([(ncs ncn) (boxed-slice-view ncv)])
                                       (let ([tid (zext u32 (field tm table-id))]
                                             [cid (field tm clustered-idx-id)]
                                             [emp-p (vec-new #:types (RtExprRef))]
                                             [tx-addr (rt-env-tx-addr env)])
                                         (let ([rc2
                                                (let-view ([(ps pn) (rt-pushed-at-view pvs pvn cu emp-p)])
                                                  (let-view ([po (rt-expr-opt-box-view ps pn)])
                                                    (handle
                                                      (if (!= tx-addr 0)
                                                          (let-view ([(txs txn) (rt-handle-mut-view #:types (TxState) tx-addr)])
                                                            (if (> txn 0)
                                                                (let-view #:mut ([tx (slice-at txs 0)])
                                                                  (sql-exec-dp-stream-hash-tx! tx tid cid ow lnc dp-cand-hr ht po pn ero ne-u sro srn
                                                                                               key-mask full-m dp-rsid dp-jsid jr nr))
                                                                1))
                                                          (match (rt-opt-sdb-clone sdb-opt)
                                                            [(SdbNone) 1]
                                                            [(SdbSome ssh)
                                                             (let-view ([sdb (shared-deref ssh)])
                                                               (with-view ([eng sdb -> engine])
                                                                 (sql-exec-dp-stream-hash! eng tid cid ow lnc dp-cand-hr ht po pn ero ne-u sro srn
                                                                                           key-mask full-m dp-rsid dp-jsid jr nr)))]))
                                                      [(XsEvalExpr co nc2 e rid hr row rn2 sid _raw ov)
                                                       (rt-xs-eval-expr! env ncs ncn co nc2 e rid hr row rn2 sid ov)]
                                                      [(XsEvalWhere co nc2 e rid hr row rn2 sid)
                                                       (rt-xs-eval-where! env ncs ncn co nc2 e rid hr row rn2 sid)]
                                                      [(XsSetError code msg n) (rt-exec-set-error-slice! env code msg n)]
                                                      [(SqlCollate a ao an b bo bn cl) (rt-custom-collate-bytes a ao an b bo bn cl)])))])
                                           (if (!= (field env err) RT_SQLITE_OK) (field env err) rc2))))))))]))]
                       [(SelDpScanCand cand oc2 orw2)
                        (let* ([cu (if (>= cand 0) (zext u64 cand) 0)]
                               [ctm-opt (let-view ([(tms tmn) (vec-slice src-tm)])
                                          (if (< cu tmn) (let-view ([t (slice-at tms cu)]) (rt-opt-tm-clone t)) (TmNone)))])
                          (var [sc-err : i32 RT_SQLITE_OK])
                          (match ctm-opt
                            [(TmNone) (void)]
                            [(TmSome tsh)
                             (with-view ([fr c -> from])
                               (let-view ([tm (shared-deref tsh)] [(fms fmn) (boxed-slice-view fr)] [(pvs pvn) (vec-slice pushed)])
                                 (when (< cu fmn)
                                   (let-view ([fi (slice-at fms cu)])
                                     (let ([cm (if (< cu 64) (array-ref tbl-mask cu) #xffffffffffffffff)]
                                           [emp-p (vec-new #:types (RtExprRef))])
                                       (var [crs : RtResultSet (rt-result-set-empty)])
                                       (let ([src (let-view ([(ps pn) (rt-pushed-at-view pvs pvn cu emp-p)])
                                                    (rt-scan-base-table-ex! env tm (field fi alias) ps pn cm
                                                                            (field fi not-indexed) (field fi indexed-by)
                                                                            need-join-rowids crs))])
                                         (if (!= src RT_SQLITE_OK)
                                             (set! sc-err (if (!= (field env err) RT_SQLITE_OK) (field env err) src))
                                             (let-view #:mut ([(srs srn) (vec-mut-slice src-rs)])
                                               (when (< cu srn) (slice-set! srs cu crs))))))))))])
                          (if (!= sc-err RT_SQLITE_OK)
                              sc-err
                              (begin
                                (let-view #:mut ([(srs srn) (vec-mut-slice src-rs)])
                                  (when (< cu srn)
                                    (let-view #:mut ([r (slice-at srs cu)])
                                      (mut-set! oc2 (replace-field! r cols (rt-empty-cols)))
                                      (mut-set! orw2 (replace-field! r rows (rt-empty-rows))))))
                                RT_SQLITE_OK)))]
                       [(SelDpEvalResPair lr rr jsid jr rrs nc)
                        (let-view ([(es el) (vec-slice step-res)])
                          (let-view ([eo (rt-expr-opt-box-view es el)])
                            (handle (sql-sel-eval-pair-where-list! jr lr rrs rr nc jsid eo el)
                              [(SelEvalWhere c2 hc chr hr rw rn rid rhr sid am ar e)
                               (rt-sel-eval-where! env eu eun c2 hc chr hr rw rn rid rhr sid am ar e)])))]
                       [(SelDpEmptySchema oc2)
                        (let-view ([(tms tmn) (vec-slice src-tm)] [(srs srn) (vec-slice src-rs)])
                          (let ([n (min tmn srn)])
                            (let-view ([tm-s (sub-slice tms 0 n)] [rs-s (sub-slice srs 0 n)])
                              (rt-build-empty-join-schema! dbh c tm-s rs-s n need-join-rowids oc2))))]
                       [(SelDpEndStep) (vec-clear! step-res)]
                       [(SelEvalRemWhere r sid jc jr)
                        (let-view ([(es el) (vec-slice rem-where)])
                          (let-view ([eo (rt-expr-opt-box-view es el)])
                            (handle (sql-sel-eval-where-list! jc jr r sid eo el)
                              [(SelEvalWhere c2 hc chr hr rw rn rid rhr sid2 am ar e)
                               (rt-sel-eval-where! env eu eun c2 hc chr hr rw rn rid rhr sid2 am ar e)])))]
                       [(SelRunPostBound jc jr oc2 orw2 ola shr lz rlim)
                        (var [proj : RtBoundProj (rt-bound-proj-empty)])
                        (let ([np (with-view ([jcv jc -> values] [its c -> items])
                                    (let-view ([(jcs jcn) (boxed-slice-view jcv)] [(is in) (boxed-slice-view its)])
                                      (rt-bind-projection! env jcs jcn single-hr is in #f #f #t proj)))])
                          (if (< np 0)
                              (field env err)
                              (begin
                                (rt-projection-result-cols! proj oc2)
                                (var [agg-refs : (Vec RtExprRef) (vec-new #:types (RtExprRef))])
                                (var [win-refs : (Vec RtExprRef) (vec-new #:types (RtExprRef))])
                                (var [agg-ids  : (Vec u64)       (vec-new #:types (u64))])
                                (var [win-ids  : (Vec u64)       (vec-new #:types (u64))])
                                (let ([coll-ok
                                       (with-view ([pcols proj -> cols])
                                         (let-view ([(pcs pcn) (vec-slice pcols)])
                                           (let-view ([prs (rt-proj-cols-view pcs pcn)])
                                             (handle (sql-collect-aggregates! udfs-r prs pcn c order-by on)
                                               [(RecordAggregate ch)
                                                (let ([rid (rt-ref-id ch)])
                                                  (var [dup : bool #f])
                                                  (let-view ([(ais ain) (vec-slice agg-ids)])
                                                    (for-index ([k ain])
                                                      (when (= (slice-ref ais k) rid) (set! dup #t))))
                                                  (unless dup
                                                    (vec-push! agg-refs (rt-expr-ref ch))
                                                    (vec-push! agg-ids rid))
                                                  #t)]
                                               [(RecordWindow ch)
                                                (let ([rid (rt-ref-id ch)])
                                                  (var [dup : bool #f])
                                                  (let-view ([(wis win) (vec-slice win-ids)])
                                                    (for-index ([k win])
                                                      (when (= (slice-ref wis k) rid) (set! dup #t))))
                                                  (unless dup
                                                    (vec-push! win-refs (rt-expr-ref ch))
                                                    (vec-push! win-ids rid)))]))))])
                                  (if (not coll-ok)
                                      (begin
                                        (rt-exec-set-error! env RT_SQLITE_ERROR
                                                            (bytes-lit "DISTINCT aggregates must have exactly one argument"))
                                        RT_SQLITE_ERROR)
                                      (with-view ([pcols proj -> cols])
                                        (let-view ([(pcs pcn) (vec-slice pcols)]
                                                   [(ars arn) (vec-slice agg-refs)]
                                                   [(wrs wrn) (vec-slice win-refs)]
                                                   [(ais ain) (vec-slice agg-ids)]
                                                   [(wis win) (vec-slice win-ids)]
                                                   [(xm xmn) (rt-handle-mut-view #:types (RtConn) dbh)])
                                          (let-view ([prs (rt-proj-cols-view pcs pcn)]
                                                     [ago (rt-expr-opt-box-view ars arn)]
                                                     [wno (rt-expr-opt-box-view wrs wrn)])
                                            (if (= xmn 0)
                                                RT_SQLITE_ERROR
                                                (let-view #:mut ([dbm (slice-at xm 0)])
                                                  (with-view #:mut ([udfs-m dbm -> udfs])
                                                    (var [agg-uerr : i32 RT_SQLITE_OK])
                                                    (var [agg-umsg : Bytes (bytes-empty)])
                                                    (let ([agg-uerr-atom (atomic-u64-new 0)])
                                                      (let ([pb-rc
                                                             (let-view ([src-rows (rt-opt-rs-rows-view cte-borrow jr)])
                                                               (handle
                                                                 (sql-sel-exec-post-bound! #:types (RtNativeAux RtUdfTarget RtUdfDef)
                                                                   udfs-m
                                                                   (lambda ([v : (Ref RtUdfDef)]) (rt-udf-def-target v))
                                                                   (lambda ([f : (Ref RtUdfTarget)] [st : (Mut (SqlUserState RtNativeAux))]
                                                                            [args : (Ref (Vec SqlResultCell))] [is-final : bool] [out-c : (Mut SqlResultCell)])
                                                                     (var [uerr : i32 RT_SQLITE_OK])
                                                                     (var [umsg : Bytes (bytes-empty)])
                                                                     (let-view ([(as an) (vec-slice args)])
                                                                       (rt-call-user-agg! dbh f st as an is-final out-c uerr umsg))
                                                                     (when (and (!= uerr RT_SQLITE_OK) (= agg-uerr RT_SQLITE_OK))
                                                                       (set! agg-uerr uerr)
                                                                       (set! agg-umsg umsg)
                                                                       (atomic-store! agg-uerr-atom (zext u64 uerr) #:order relaxed)))
                                                                   colls c order-by on has-lim lim-e has-off off-e
                                                                   lz rlim #t early-stop shr outer-has-aw
                                                                   prs pcn ago arn wno wrn jc src-rows oc2 orw2 ola)
                                                                 [(SelSetError code msg n)
                                                                  (when (= (atomic-load agg-uerr-atom #:order relaxed) 0)
                                                                    (rt-exec-set-error-slice! env code msg n))]
                                                                 [(SelCheckInterrupt) (rt-env-check-pause! env)]
                                                                 [(SelAllocScopeId) (rt-alloc-scope-id)]
                                                                 [(SelGetErr)
                                                                  (let ([ae (trunc i32 (atomic-load agg-uerr-atom #:order relaxed))])
                                                                    (if (!= ae RT_SQLITE_OK) ae (field env err)))]
                                                                 [(SelEvalExpr c2 hc chr hr rw rn rid rhr sid2 pc hpc pchr hpr prw prn prid prhr _psid am ar hw wr e _raw ov)
                                                                  (rt-sel-eval-expr! env ais ain wis win c2 hc chr hr rw rn rid rhr sid2 pc hpc pchr hpr prw prn prid prhr am ar hw wr e ov)]
                                                                 [(SelEvalWhere c2 hc chr hr rw rn rid rhr sid2 am ar e)
                                                                  (rt-sel-eval-where! env ais ain c2 hc chr hr rw rn rid rhr sid2 am ar e)]
                                                                 [(SelBoundLeaf c2 hc chr rw rn rid rhr sid2 e ov)
                                                                  (rt-sel-bound-leaf! env c2 hc chr rw rn rid rhr sid2 e ov)]
                                                                 [(SelExprMeta c2 hc chr pc hpc pchr e oa oc3)
                                                                  (rt-sel-expr-meta! env c2 hc chr pc hpc pchr e oa oc3)]
                                                                 [(SqlCollate a ao an b bo bn cl) (rt-custom-collate-bytes a ao an b bo bn cl)]))])
                                                        (when (and (!= agg-uerr RT_SQLITE_OK) (= (field env err) RT_SQLITE_OK))
                                                          (rt-exec-set-error! env agg-uerr agg-umsg))
                                                        (if (!= agg-uerr RT_SQLITE_OK) agg-uerr pb-rc))))))))))))))]
                       [(SqlCollate a ao an b bo bn cl) (rt-custom-collate-bytes a ao an b bo bn cl)])))))])
      (sql-results-drop! jrows)
      (unless fast-path-hit
        (when lim-app (mut-set! out-limit-applied #t))
        (set-field! out cols ocols)
        (set-field! out rows orows))
      (when (or (!= rc RT_SQLITE_OK) (!= (field env err) RT_SQLITE_OK))
        (rt-result-set-clear! out)
        (return (if (!= (field env err) RT_SQLITE_OK) (field env err) rc)))
      RT_SQLITE_OK)))

(define-fn (rt-exec-select-core! [env : (Mut RtExecEnv)] [c : (Ref SqlCore)]
                                 [order-by : (Ref (Slice SqlTerm on))] [on : u64]
                                 [has-lim : bool] [lim-e : (Ref SqlExpr)]
                                 [has-off : bool] [off-e : (Ref SqlExpr)]
                                 [out : (Mut RtResultSet)]
                                 [out-limit-applied : (Mut bool)]) -> i32
  #:effects (RtExecSubq)
  (var [no-pipe : (OptionalBox SqlPipeline) (box-empty #:types (SqlPipeline))])
  (rt-exec-select-core-ex! env c order-by on has-lim lim-e has-off off-e no-pipe out out-limit-applied))

;; Direct recursive CTE projection box (owned in `rt-cte-run!`)
(define-struct RtCteDirectBox
  [cols   : SqlResultColumns]
  [preds  : (Vec RtExprRef)]
  [cross  : OptSharedRs]
  [pair   : (BoxedSlice RtVal)]
  [sid    : u64])

(define-fn (rt-cte-project-pure-slice! [rec : (Ref SqlCore)]
                                       [row0 : (Ref (Slice SqlResultCell n0))] [n0 : u64]
                                       [empty-r1 : (Ref (Slice SqlResultCell en1))] [en1 : u64]
                                       [pars : (Ref (Slice SqlResultCell npar))] [npar : u64]
                                       [pctx : (Ref SqlEvalCtx)] [depth : i32]
                                       [preds : (Ref (Slice RtExprRef np))] [np : u64]
                                       [out : (Mut SqlResultRow)]) -> i32
  (for-index ([k np])
    (let-view ([(ps pn) (rt-expr-ref-view (slice-ref preds k))])
      (when (> pn 0)
        (let-view ([pe (slice-at ps 0)])
          (let ([pr (sql-eval-pure-where! pe row0 n0 empty-r1 en1 pars npar pctx depth)])
            (when (= pr 0) (return 0))
            (when (< pr 0) (return -2)))))))
  (with-view ([its rec -> items])
    (let-view ([(is in-n) (boxed-slice-view its)])
      (with-view #:mut ([ov out -> values])
        (let-view #:mut ([(os on) (boxed-slice-mut-view ov)])
          (when (< in-n on) (return -2))
          (for-index ([k on])
            (let-view ([it (slice-at is k)])
              (let-view ([(es en) (optional-box-view (field it expr))])
                (if (= en 0)
                    (begin
                      (for-index ([j k]) (slice-set! os j (sql-null-cell)))
                      (return -2))
                    (let-view ([e (slice-at es 0)])
                      (let ([ok (let-view #:mut ([dst (slice-at os k)])
                                  (sql-eval-pure-expr! e row0 n0 empty-r1 en1 pars npar pctx depth dst))])
                        (unless ok
                          (for-index ([j (+ k 1)]) (slice-set! os j (sql-null-cell)))
                          (return -2))))))))))))
  1)

(define-fn (rt-cte-direct-project! [env : (Mut RtExecEnv)] [rec : (Ref SqlCore)]
                                   [bcols : (Ref SqlResultColumns)] [bpreds : (Ref (Vec RtExprRef))] [sid : u64]
                                   [row : (Ref SqlResultRow)]
                                   [merged : (Ref (Slice RtVal m))] [m : u64]
                                   [checks : u64]
                                   [out : (Mut SqlResultRow)]) -> i32
  #:effects (RtExecSubq)
  (for-index ([_c checks])
    (when (rt-env-check-pause! env) (return -1)))
  (with-view ([its rec -> items])
    (with-view ([bcv bcols -> values])
      (let-view ([(cs cn) (boxed-slice-view bcv)] [(ps pn) (vec-slice bpreds)] [(is in) (boxed-slice-view its)])
        (if (> m 0)
              (let-view ([ms (rt-vals-as-cells-view merged m)])
                (var [keep : i32 1])
                (for-index ([k pn])
                  (when (!= keep 0)
                    (let-view ([(es en) (rt-expr-ref-view (slice-ref ps k))])
                      (when (> en 0)
                        (let-view ([e0 (slice-at es 0)])
                          (set! keep (rt-eval-where-truthy! env e0 #t cs cn #t ms m 0 #f sid)))))))
                (when (and (!= keep 0) (= (field env err) RT_SQLITE_OK))
                  (with-view #:mut ([ov out -> values])
                    (let-view #:mut ([(os on2) (boxed-slice-mut-view ov)])
                      (for-index ([k (min on2 in)])
                        (when (= (field env err) RT_SQLITE_OK)
                          (let-view ([it (slice-at is k)])
                            (let-view ([(es en) (optional-box-view (field it expr))])
                              (when (> en 0)
                                (let-view ([e0 (slice-at es 0)])
                                  (let-view #:mut ([dst (slice-at os k)])
                                    (rt-eval-expr! env e0 #t cs cn #t ms m 0 #f sid dst)))))))))))
                (if (= (field env err) RT_SQLITE_OK) keep -1))
              (with-view ([rv row -> values])
                (let-view ([(rs rn) (boxed-slice-view rv)])
                  (var [keep : i32 1])
                  (for-index ([k pn])
                    (when (!= keep 0)
                      (let-view ([(es en) (rt-expr-ref-view (slice-ref ps k))])
                        (when (> en 0)
                          (let-view ([e0 (slice-at es 0)])
                            (set! keep (rt-eval-where-truthy! env e0 #t cs cn #t rs rn 0 #f sid)))))))
                  (when (and (!= keep 0) (= (field env err) RT_SQLITE_OK))
                    (with-view #:mut ([ov out -> values])
                      (let-view #:mut ([(os on2) (boxed-slice-mut-view ov)])
                        (for-index ([k (min on2 in)])
                          (when (= (field env err) RT_SQLITE_OK)
                            (let-view ([it (slice-at is k)])
                              (let-view ([(es en) (optional-box-view (field it expr))])
                                (when (> en 0)
                                  (let-view ([e0 (slice-at es 0)])
                                    (let-view #:mut ([dst (slice-at os k)])
                                      (rt-eval-expr! env e0 #t cs cn #t rs rn 0 #f sid dst)))))))))))
                  (if (= (field env err) RT_SQLITE_OK) keep -1))))))))

(define-fn (rt-cte-run! [env : (Mut RtExecEnv)] [s : (Ref SqlSelect)]
                        [is-stmt : bool] [init-scope-tok : u64]
                        [has-lazy : bool] [lazy-name : (Ref CString)] [budget : i64]
                        [out-cols : (Mut SqlResultColumns)]
                        [out-rows : (Mut SqlResultRows)]
                        [out-inc : (Mut bool)]) -> i32
  #:effects (RtExecSubq)
  (let ([dbh (field env db-handle)]
        [lazy-cs (if has-lazy (cstring-clone lazy-name) (cstring-null))]
        [def-e (rt-dummy-expr)]
        [emp-t (vec-new #:types (SqlTerm))]
        [emp-u64 (vec-new #:types (u64))]
        [emp-r (vec-new #:types (SqlResultRow))]
        [emp-c (vec-new #:types (SqlResultColumn))])
    (var [directs : (Vec (OptionalBox RtCteDirectBox)) (vec-new #:types ((OptionalBox RtCteDirectBox)))])
    (var [active-self : OptSharedRs (RsNone)])
    (let-view ([sm (rt-select-mut-view s)]
               [(u-xs u-xn) (rt-handle-view #:types (RtConn) dbh)]
               [(et etn) (vec-slice emp-t)]
               [(eu eun) (vec-slice emp-u64)])
      (if (= u-xn 0)
          RT_SQLITE_ERROR
          (let-view ([db (slice-at u-xs 0)])
            (with-view ([udfs db -> udfs])
              (handle
                (if is-stmt
                    (sql-cte-exec-stmt! udfs sm 32 32 out-cols out-rows)
                    (sql-cte-build-scope! udfs init-scope-tok sm has-lazy lazy-cs budget 32 32 out-inc))
                [(CteSetError code msg n) (rt-exec-set-error-slice! env code msg n)]
                [(CteCheckInterrupt) (rt-env-check-pause! env)]
                [(CteSetAllowHoist allow)
                 (let ([prev (field env allow-hoist)]) (set-field! env allow-hoist allow) prev)]
                [(CteSetEarlyStop val)
                 (let ([prev (field env early-stop-limit)]) (set-field! env early-stop-limit val) prev)]
                [(CteEvalLimitOffset q want-off olim ooff)
                 (mut-set! olim -1) (mut-set! ooff 0)
                 (with-view ([lb q -> limit-expr] [ob q -> offset-expr])
                   (let-view ([(ls ln) (optional-box-view lb)] [(os on2) (optional-box-view ob)])
                     (cond
                       [(and (> ln 0) (> on2 0))
                        (let-view ([le (slice-at ls 0)] [oe (slice-at os 0)])
                          (handle (sql-sel-eval-limit-offset! #t #t le want-off #t oe olim ooff)
                            [(SelEvalExpr c2 hc chr hr rw rn rid rhr sid pc hpc pchr hpr prw prn prid prhr _psid am ar hw wr e _raw ov)
                             (rt-sel-eval-expr! env eu eun eu eun c2 hc chr hr rw rn rid rhr sid pc hpc pchr hpr prw prn prid prhr am ar hw wr e ov)]))]
                       [(> ln 0)
                        (let-view ([le (slice-at ls 0)])
                          (handle (sql-sel-eval-limit-offset! #t #t le want-off #f def-e olim ooff)
                            [(SelEvalExpr c2 hc chr hr rw rn rid rhr sid pc hpc pchr hpr prw prn prid prhr _psid am ar hw wr e _raw ov)
                             (rt-sel-eval-expr! env eu eun eu eun c2 hc chr hr rw rn rid rhr sid pc hpc pchr hpr prw prn prid prhr am ar hw wr e ov)]))]
                       [(> on2 0)
                        (let-view ([oe (slice-at os 0)])
                          (handle (sql-sel-eval-limit-offset! #t #f def-e want-off #t oe olim ooff)
                            [(SelEvalExpr c2 hc chr hr rw rn rid rhr sid pc hpc pchr hpr prw prn prid prhr _psid am ar hw wr e _raw ov)
                             (rt-sel-eval-expr! env eu eun eu eun c2 hc chr hr rw rn rid rhr sid pc hpc pchr hpr prw prn prid prhr am ar hw wr e ov)]))]
                       [else RT_SQLITE_OK])))]
                [(CteExecCore c hord ord on lim off ocols orows ola)
                 (var [tmp : RtResultSet (rt-result-set-empty)])
                 (let ([rc (let-view ([(ls ln) (optional-box-view lim)] [(os on2) (optional-box-view off)])
                             (cond
                               [(and (> ln 0) (> on2 0))
                                (let-view ([le (slice-at ls 0)] [oe (slice-at os 0)])
                                  (if hord
                                      (rt-exec-select-core! env c ord on #t le #t oe tmp ola)
                                      (rt-exec-select-core! env c et etn #t le #t oe tmp ola)))]
                               [(> ln 0)
                                (let-view ([le (slice-at ls 0)])
                                  (if hord
                                      (rt-exec-select-core! env c ord on #t le #f def-e tmp ola)
                                      (rt-exec-select-core! env c et etn #t le #f def-e tmp ola)))]
                               [(> on2 0)
                                (let-view ([oe (slice-at os 0)])
                                  (if hord
                                      (rt-exec-select-core! env c ord on #f def-e #t oe tmp ola)
                                      (rt-exec-select-core! env c et etn #f def-e #t oe tmp ola)))]
                               [else
                                (if hord
                                    (rt-exec-select-core! env c ord on #f def-e #f def-e tmp ola)
                                    (rt-exec-select-core! env c et etn #f def-e #f def-e tmp ola))]))])
                   (if (!= rc RT_SQLITE_OK)
                       (if (!= (field env err) RT_SQLITE_OK) (field env err) rc)
                       (begin
                         (mut-set! ocols (replace-field! tmp cols (rt-empty-cols)))
                         (mut-set! orows (replace-field! tmp rows (rt-empty-rows)))
                         RT_SQLITE_OK)))]
                [(CteSortCompound ord on ocols orows)
                 (handle (sql-sel-sort-compound! ord on ocols orows)
                   [(SelAllocScopeId) (rt-alloc-scope-id)]
                   [(SelCheckInterrupt) (rt-env-check-pause! env)]
                   [(SelGetErr) (field env err)]
                   [(SelEvalExpr c2 hc chr hr rw rn rid rhr sid pc hpc pchr hpr prw prn prid prhr _psid am ar hw wr e _raw ov)
                    (rt-sel-eval-expr! env eu eun eu eun c2 hc chr hr rw rn rid rhr sid pc hpc pchr hpr prw prn prid prhr am ar hw wr e ov)]
                   [(SelExprMeta c2 hc chr pc hpc pchr e oa oc)
                    (rt-sel-expr-meta! env c2 hc chr pc hpc pchr e oa oc)]
                   [(SqlCollate a ao an b bo bn cl) (rt-custom-collate-bytes a ao an b bo bn cl)])]
                [(CteScopePush defs dn)
                 (with-view #:mut ([cs env -> cte-stack])
                   (vec-push! cs (RtCteFrame (sql-cte-scope defs dn (lambda () (RsNone)))))
                   (vec-len cs))]
                [(CteScopePop tok)
                 (set! active-self (RsNone))
                 (when (> tok 0)
                   (match (with-view #:mut ([cs env -> cte-stack]) (vec-pop! cs))
                     [(VecSome fr)
                      (var [frame : RtCteFrame fr])
                      (rt-cte-frame-drop! frame)]
                     [(VecNone) (void)]))]
                [(CteScopeBegin tok rec)
                 (if (= tok 0)
                     #f
                     (let ([idx (- tok 1)])
                       (with-view #:mut ([cs env -> cte-stack])
                         (let-view #:mut ([(fs fn) (vec-mut-slice cs)])
                           (if (< idx fn)
                               (let-view #:mut ([fr (slice-at fs idx)])
                                 (with-view #:mut ([sc fr -> scope])
                                   (sql-cte-begin! sc rec
                                     (lambda ([_slot : (Mut OptSharedRs)]) #t)
                                     (lambda () #f))))
                               #f)))))]
                [(CteScopeSetView tok cls rws)
                 (when (> tok 0)
                   (let ([idx (- tok 1)])
                     (var [cc : SqlResultColumns
                           (with-view ([cv cls -> values])
                             (let-view ([(cs cn) (boxed-slice-view cv)])
                               (rt-clone-result-cols cs cn)))])
                     (var [rr : SqlResultRows (rt-empty-rows)])
                     (sql-results-clone-all! rr rws)
                     (let ([sh (share (RtResultSet cc rr #f))])
                       (set! active-self (RsSome (shared-clone sh)))
                       (with-view #:mut ([cs env -> cte-stack])
                         (let-view #:mut ([(fs fn) (vec-mut-slice cs)])
                           (when (< idx fn)
                             (let-view #:mut ([fr (slice-at fs idx)])
                               (with-view #:mut ([sc fr -> scope])
                                 (let ([next (field sc done)])
                                   (when (field sc active)
                                     (with-view #:mut ([es sc -> entries])
                                       (let-view #:mut ([(xs2 xn2) (boxed-slice-mut-view es)])
                                         (when (< next xn2)
                                           (let-view #:mut ([sl (slice-at xs2 next)])
                                             (set-field! sl view (RsSome (shared-clone sh)))))))))))))))))]
                [(CteScopeClearView tok)
                 (set! active-self (RsNone))
                 (when (> tok 0)
                   (let ([idx (- tok 1)])
                     (with-view #:mut ([cs env -> cte-stack])
                       (let-view #:mut ([(fs fn) (vec-mut-slice cs)])
                         (when (< idx fn)
                           (let-view #:mut ([fr (slice-at fs idx)])
                             (with-view #:mut ([sc fr -> scope])
                               (let ([next (field sc done)])
                                 (when (field sc active)
                                   (with-view #:mut ([es sc -> entries])
                                     (let-view #:mut ([(xs2 xn2) (boxed-slice-mut-view es)])
                                       (when (< next xn2)
                                         (let-view #:mut ([sl (slice-at xs2 next)])
                                           (set-field! sl view (RsNone)))))))))))))))]
                [(CteScopePublish tok cls rws)
                 (set! active-self (RsNone))
                 (if (= tok 0)
                     #f
                     (let ([idx (- tok 1)])
                       (let ([moved-c (SqlResultColumns (replace-field! cls values
                                        (vec-into-boxed-slice (vec-new #:types (SqlResultColumn)))))]
                             [moved-r (SqlResultRows (replace-field! rws rows
                                        (vec-new #:types (SqlResultRow))))])
                         (let ([published (RsSome (share (RtResultSet moved-c moved-r #f)))])
                           (with-view #:mut ([cs env -> cte-stack])
                             (let-view #:mut ([(fs fn) (vec-mut-slice cs)])
                               (if (< idx fn)
                                   (let-view #:mut ([fr (slice-at fs idx)])
                                     (with-view #:mut ([sc fr -> scope])
                                       (sql-cte-publish! sc cls rws
                                         (lambda ([_c2 : (Ref SqlResultColumns)] [_r2 : (Ref SqlResultRows)])
                                           (rt-q-rs-clone published)))))
                                   #f)))))))]
                [(CtePrepareDirect _tok rec optok ohc ocne)
                 (match (rt-q-rs-clone active-self)
                   [(RsNone) #f]
                   [(RsSome self-sh)
                    (let* ([self-id (let-view ([sr (shared-deref self-sh)]) (rt-ref-id sr))]
                           [self-nc (let-view ([sr (shared-deref self-sh)])
                                      (with-view ([sc sr -> cols]) (with-view ([sv sc -> values]) (boxed-slice-len sv))))]
                           [n-items (with-view ([its rec -> items]) (boxed-slice-len its))])
                      (if (!= n-items self-nc)
                          #f
                          (begin
                            (var [cross-opt : OptSharedRs (RsNone)])
                            (var [tot-nc : u64 0])
                            (var [ok-from : bool #t])
                            (with-view ([fr rec -> from])
                              (let-view ([(fms fmn) (boxed-slice-view fr)])
                                (for-index ([i fmn])
                                  (when ok-from
                                    (let-view ([fi (slice-at fms i)])
                                      (if (cstring-null? (field fi table-name))
                                          (set! ok-from #f)
                                          (let-view ([(tn tnl) (cstring-view (field fi table-name))])
                                            (match (rt-cte-lookup env tn tnl)
                                              [(RsNone) (set! ok-from #f)]
                                              [(RsSome rsh)
                                               (let ([rid (let-view ([r (shared-deref rsh)]) (rt-ref-id r))]
                                                     [rnc (let-view ([r (shared-deref rsh)])
                                                            (with-view ([rc r -> cols]) (with-view ([rv rc -> values]) (boxed-slice-len rv))))])
                                                 (if (!= (= i 0) (= rid self-id))
                                                     (set! ok-from #f)
                                                     (begin
                                                       (when (> i 0) (set! cross-opt (RsSome rsh)))
                                                       (set! tot-nc (+ tot-nc rnc)))))]))))))))
                            (if (not ok-from)
                                #f
                                (begin
                                  (var [bcols : SqlResultColumns (rt-empty-cols)])
                                  (sql-columns-init! bcols tot-nc)
                                  (let ([eb (bytes-empty)])
                                    (with-view ([fr rec -> from])
                                      (let-view ([(fms fmn) (boxed-slice-view fr)])
                                        (with-view #:mut ([bv bcols -> values])
                                          (let-view #:mut ([(ds dn) (boxed-slice-mut-view bv)])
                                            (for-index ([i fmn])
                                              (let-view ([fi (slice-at fms i)])
                                                (let ([lbl (if (not (cstring-null? (field fi alias)))
                                                               (cstring-clone (field fi alias))
                                                               (cstring-clone (field fi table-name)))])
                                                  (let-view ([(ls ln) (rt-cstr-or-bytes-view lbl eb)])
                                                    (if (= i 0)
                                                        (let-view ([sr (shared-deref self-sh)])
                                                          (with-view ([sc sr -> cols])
                                                            (with-view ([sv sc -> values])
                                                              (let-view ([(scs scn) (boxed-slice-view sv)])
                                                                (when (<= scn dn)
                                                                  (let-view #:mut ([dsub (sub-slice ds 0 scn)])
                                                                    (sql-columns-cte! dsub scs scn ls ln)))))))
                                                        (match (rt-q-rs-clone cross-opt)
                                                          [(RsNone) (void)]
                                                          [(RsSome csh)
                                                           (let-view ([cr (shared-deref csh)])
                                                             (with-view ([cc cr -> cols])
                                                               (with-view ([cv cc -> values])
                                                                 (let-view ([(ccs ccn) (boxed-slice-view cv)])
                                                                   (when (and (<= self-nc dn) (<= ccn (- dn self-nc)))
                                                                     (let-view #:mut ([dsub (sub-slice ds self-nc ccn)])
                                                                       (sql-columns-cte! dsub ccs ccn ls ln)))))))])))))))))))
                                  (var [bpreds : (Vec RtExprRef) (vec-new #:types (RtExprRef))])
                                  (var [ok-exprs : bool #t])
                                  (with-view ([bv bcols -> values] [we rec -> where-expr] [its rec -> items])
                                    (let-view ([(cs cn) (boxed-slice-view bv)]
                                               [(ws wn) (optional-box-view we)]
                                               [(is in) (boxed-slice-view its)])
                                      (when (> wn 0)
                                        (let-view ([w0 (slice-at ws 0)])
                                          (unless (rt-exists-cte-expr-ok? env w0 cs cn) (set! ok-exprs #f))
                                          (when ok-exprs
                                            (var [pa : (Array RtExprRef 32) (array-repeat (rt-expr-ref-null) 32)])
                                            (var [np : i32 0])
                                            (let ([cok (let-view #:mut ([ps (array-slice pa)]) (rt-collect-conjuncts-arr! w0 ps 32 np))])
                                              (if (not cok)
                                                  (set! ok-exprs #f)
                                                  (for-index ([k (if (> np 0) (min (zext u64 np) 32) 0)])
                                                    (vec-push! bpreds (array-ref pa k))))))))
                                      (for-index ([k in])
                                        (when ok-exprs
                                          (let-view ([it (slice-at is k)])
                                            (if (field it is-star)
                                                (set! ok-exprs #f)
                                                (let-view ([(es en) (optional-box-view (field it expr))])
                                                  (when (or (= en 0)
                                                            (let-view ([e0 (slice-at es 0)]) (not (rt-exists-cte-expr-ok? env e0 cs cn))))
                                                    (set! ok-exprs #f)))))))))
                                  (if (not ok-exprs)
                                      #f
                                      (let* ([has-c (rt-opt-rs-some? cross-opt)]
                                             [c-ne (match (rt-q-rs-clone cross-opt)
                                                     [(RsNone) #f]
                                                     [(RsSome csh)
                                                      (let-view ([cr (shared-deref csh)])
                                                        (with-view ([crw cr -> rows]) (with-view ([rv crw -> rows]) (> (vec-len rv) 0))))])]
                                             [pair (if has-c (sql-cte-pair tot-nc (lambda () (rt-val-null)))
                                                       (vec-into-boxed-slice (vec-new #:types (RtVal))))]
                                             [dbox (RtCteDirectBox bcols bpreds cross-opt pair (rt-alloc-scope-id))])
                                        (vec-push! directs (box-present dbox))
                                        (mut-set! optok (vec-len directs))
                                        (mut-set! ohc has-c)
                                        (mut-set! ocne c-ne)
                                        #t)))))))])]
                [(CteRunDirect ptok rec queue fifo seed input)
                 (if (= ptok 0)
                     -1
                     (let ([idx (- ptok 1)])
                       (let-view #:mut ([(ds dn) (vec-mut-slice directs)])
                         (if (>= idx dn)
                             -1
                             (let-view #:mut ([dbx (slice-at ds idx)])
                               (let-view ([(bs bn) (optional-box-mut-view dbx)])
                                 (if (= bn 0)
                                     -1
                                     (let-view #:mut ([box (slice-at bs 0)])
                                       (let* ([b-sid (field box sid)]
                                              [cross-cl (with-view ([cr box -> cross]) (rt-q-rs-clone cr))]
                                              [pars-sh (shared-clone (field env params))]
                                              [udf-mask (field env udf-mask)]
                                              [has-enums (with-view ([c env -> cat]) (rt-opt-cat-has-enums? c))]
                                              [can-pure (and (= (with-view ([os env -> outer-scopes]) (vec-len os)) 0)
                                                             (with-view ([ag env -> agg-results]) (box-empty? ag))
                                                             (with-view ([wn env -> win-results]) (box-empty? wn)))]
                                              [depth (field env eval-depth)]
                                              [int-p (rt-conn-interrupt-ptr dbh)]
                                              [has-prog (rt-conn-has-progress? dbh)]
                                              [emp-r1 (vec-new #:types (SqlResultCell))])
                                         (with-view ([bcols box -> cols] [bpreds box -> preds])
                                           (let ([ckey (with-view ([bcv bcols -> values])
                                                         (let-view ([(cs cn) (boxed-slice-view bcv)])
                                                           (rt-result-cols-ptr-key cs cn)))])
                                             (let ([pctx (SqlEvalCtx b-sid ckey 0 0 RT_MVCC_MAX_LENGTH udf-mask
                                                                     #f #f has-enums #f #t)])
                                               (with-view ([in-v input -> rows])
                                                 (let-view ([(is in-n) (vec-slice in-v)]
                                                            [parv (shared-deref pars-sh)]
                                                            [(er1 en1) (vec-slice emp-r1)]
                                                            [(ps pn) (vec-slice bpreds)])
                                                   (let-view ([(pars npar) (vec-slice parv)])
                                                     (with-view #:mut ([pv box -> pair])
                                                       (let-view #:mut ([(prs prn) (boxed-slice-mut-view pv)])
                                                         (match cross-cl
                                                           [(RsSome csh)
                                                            (let-view ([cr (shared-deref csh)])
                                                              (with-view ([crw cr -> rows])
                                                                (with-view ([crv crw -> rows])
                                                                  (let-view ([(crs crn) (vec-slice crv)])
                                                                    (handle
                                                                      (sql-recursion-project! queue seed is in-n crs crn prs prn
                                                                                              fifo 1073741824 rt-val-from-cell-borrowed
                                                                        (lambda ([row : (Ref SqlResultRow)] [merged : (Ref (Slice RtVal m))] [m : u64]
                                                                                 [checks : u64] [out-r : (Mut SqlResultRow)])
                                                                          (var [fast-r : i32 -2])
                                                                          (var [rem-checks : u64 checks])
                                                                          (when (and can-pure (!= b-sid 0) (!= ckey 0))
                                                                            (var [int-abort : bool #f])
                                                                            (when (> checks 0)
                                                                              (if has-prog
                                                                                  (begin
                                                                                    (set! rem-checks 0)
                                                                                    (for-index ([_c checks])
                                                                                      (when (and (not int-abort) (rt-env-check-pause! env))
                                                                                        (set! int-abort #t))))
                                                                                  (when (and (not (rt-ptr-null? int-p)) (time-slice-interrupted? int-p))
                                                                                    (set! int-abort #t))))
                                                                            (if int-abort
                                                                                (set! fast-r (if has-prog -1 (rt-cte-direct-project! env rec bcols bpreds b-sid row merged m rem-checks out-r)))
                                                                                (if (= m 0)
                                                                                    (with-view ([rv row -> values])
                                                                                      (let-view ([(rs rn) (boxed-slice-view rv)])
                                                                                        (set! fast-r (rt-cte-project-pure-slice! rec rs rn er1 en1 pars npar pctx depth ps pn out-r))))
                                                                                    (let-view ([ms (rt-vals-as-cells-view merged m)])
                                                                                      (set! fast-r (rt-cte-project-pure-slice! rec ms m er1 en1 pars npar pctx depth ps pn out-r))))))
                                                                          (if (!= fast-r -2)
                                                                              fast-r
                                                                              (rt-cte-direct-project! env rec bcols bpreds b-sid row merged m rem-checks out-r))))
                                                                      [(SqlCollate a ao an b bo bn cl) (rt-custom-collate-bytes a ao an b bo bn cl)])))))]
                                                           [(RsNone)
                                                            (let-view ([(crs crn) (vec-slice emp-r)])
                                                              (handle
                                                                (sql-recursion-project! queue seed is in-n crs crn prs prn
                                                                                        fifo 1073741824 rt-val-from-cell-borrowed
                                                                  (lambda ([row : (Ref SqlResultRow)] [merged : (Ref (Slice RtVal m))] [m : u64]
                                                                           [checks : u64] [out-r : (Mut SqlResultRow)])
                                                                    (var [fast-r : i32 -2])
                                                                    (var [rem-checks : u64 checks])
                                                                    (when (and can-pure (!= b-sid 0) (!= ckey 0))
                                                                      (var [int-abort : bool #f])
                                                                      (when (> checks 0)
                                                                        (if has-prog
                                                                            (begin
                                                                              (set! rem-checks 0)
                                                                              (for-index ([_c checks])
                                                                                (when (and (not int-abort) (rt-env-check-pause! env))
                                                                                  (set! int-abort #t))))
                                                                            (when (and (not (rt-ptr-null? int-p)) (time-slice-interrupted? int-p))
                                                                              (set! int-abort #t))))
                                                                      (if int-abort
                                                                          (set! fast-r (if has-prog -1 (rt-cte-direct-project! env rec bcols bpreds b-sid row merged m rem-checks out-r)))
                                                                          (if (= m 0)
                                                                              (with-view ([rv row -> values])
                                                                                (let-view ([(rs rn) (boxed-slice-view rv)])
                                                                                  (set! fast-r (rt-cte-project-pure-slice! rec rs rn er1 en1 pars npar pctx depth ps pn out-r))))
                                                                              (let-view ([ms (rt-vals-as-cells-view merged m)])
                                                                                (set! fast-r (rt-cte-project-pure-slice! rec ms m er1 en1 pars npar pctx depth ps pn out-r))))))
                                                                    (if (!= fast-r -2)
                                                                        fast-r
                                                                        (rt-cte-direct-project! env rec bcols bpreds b-sid row merged m rem-checks out-r))))
                                                                [(SqlCollate a ao an b bo bn cl) (rt-custom-collate-bytes a ao an b bo bn cl)] )) ] )))))))))))))))))) ]
                [(CteDropDirect ptok)
                 (when (> ptok 0)
                   (let ([idx (- ptok 1)])
                     (let-view #:mut ([(ds dn) (vec-mut-slice directs)])
                       (when (< idx dn) (slice-set! ds idx (box-empty #:types (RtCteDirectBox)))))))]
                [(CteEnqueueScope cls queue rws terms tn scols wn seed)
                 (with-view ([cv cls -> values])
                   (let-view ([(cs cn) (boxed-slice-view cv)] [(ec2 ecn2) (vec-slice emp-c)])
                     (var [esid : u64 0])
                     (handle
                       (sql-recursion-enqueue! queue rws terms tn scols wn seed)
                       [(CteCollation e)
                        (var [cstr : i32 0])
                        (rt-expr-collation-strength env e #t cs cn #f 0 #f ec2 ecn2 #f cstr)]
                       [(CtePriority e row first out-v)
                        (when first (set! esid (rt-alloc-scope-id)))
                        (with-view ([rv row -> values])
                          (let-view ([(rs rn) (boxed-slice-view rv)])
                            (rt-eval-expr! env e #t cs cn #t rs rn (field row rowid) (field row has-rowid) esid out-v)))
                        (= (field env err) RT_SQLITE_OK)]
                       [(SqlCollate a ao an b bo bn cl) (rt-custom-collate-bytes a ao an b bo bn cl)])))]
                [(SqlCollate a ao an b bo bn cl) (rt-custom-collate-bytes a ao an b bo bn cl)])))))))

(define-fn (rt-cte-build-scope! [env : (Mut RtExecEnv)] [s : (Ref SqlSelect)]
                                [has-lazy : bool] [lazy-name : (Ref CString)]
                                [budget : i64] [out-inc : (Mut bool)]) -> i32
  #:effects (RtExecSubq)
  (mut-set! out-inc #f)
  (let ([n-ctes (with-view ([cs s -> ctes]) (boxed-slice-len cs))])
    (when (= n-ctes 0) (return RT_SQLITE_OK))
    (let ([tok (with-view ([defs s -> ctes])
                 (let-view ([(ds dn) (boxed-slice-view defs)])
                   (with-view #:mut ([st env -> cte-stack])
                     (vec-push! st (RtCteFrame (sql-cte-scope ds dn (lambda () (RsNone)))))
                     (vec-len st))))])
      (var [dc : SqlResultColumns (rt-empty-cols)])
      (var [dr : SqlResultRows (rt-empty-rows)])
      (let ([rc (rt-cte-run! env s #f tok has-lazy lazy-name budget dc dr out-inc)])
        (if (!= rc RT_SQLITE_OK)
            (if (!= (field env err) RT_SQLITE_OK) (field env err) rc)
            RT_SQLITE_OK)))))

(define-fn (rt-exec-select-stmt-inner! [env : (Mut RtExecEnv)] [s : (Ref SqlSelect)]
                                       [pipe-slot : (Mut (OptionalBox SqlPipeline))]
                                       [out : (Mut RtResultSet)]) -> i32
  #:effects (RtExecSubq)
  (rt-result-set-clear! out)
  (let ([n-ctes (with-view ([cs s -> ctes]) (boxed-slice-len cs))]
        [n-cores (with-view ([cs s -> cores]) (boxed-slice-len cs))]
        [def-e (rt-dummy-expr)]
        [emp-u64 (vec-new #:types (u64))])
    ;; Fast path for plain non-CTE single-core SELECT
    (when (and (= n-ctes 0) (= n-cores 1))
      (var [lim-app : bool #f])
      (let ([rc (with-view ([cs s -> cores] [ob s -> order-by] [lb s -> limit-expr] [ofb s -> offset-expr])
                  (let-view ([(cxs cn) (boxed-slice-view cs)] [(obs on) (boxed-slice-view ob)]
                             [(ls ln) (optional-box-view lb)] [(os on2) (optional-box-view ofb)])
                    (if (= cn 0)
                        RT_SQLITE_OK
                        (let-view ([c0 (slice-at cxs 0)])
                          (cond
                            [(and (> ln 0) (> on2 0))
                             (let-view ([le (slice-at ls 0)] [oe (slice-at os 0)])
                               (rt-exec-select-core-ex! env c0 obs on #t le #t oe pipe-slot out lim-app))]
                            [(> ln 0)
                             (let-view ([le (slice-at ls 0)])
                               (rt-exec-select-core-ex! env c0 obs on #t le #f def-e pipe-slot out lim-app))]
                            [(> on2 0)
                             (let-view ([oe (slice-at os 0)])
                               (rt-exec-select-core-ex! env c0 obs on #f def-e #t oe pipe-slot out lim-app))]
                            [else
                             (rt-exec-select-core-ex! env c0 obs on #f def-e #f def-e pipe-slot out lim-app)])))))])
        (when (!= rc RT_SQLITE_OK)
          (rt-result-set-clear! out)
          (return (if (!= (field env err) RT_SQLITE_OK) (field env err) rc)))
        (when (and (not lim-app) (with-view ([lb s -> limit-expr]) (not (box-empty? lb))))
          (var [lim : i64 -1]) (var [off : i64 0])
          (let ([lrc (let-view ([(eu eun) (vec-slice emp-u64)])
                       (with-view ([lb s -> limit-expr] [ofb s -> offset-expr])
                         (let-view ([(ls ln) (optional-box-view lb)] [(os on2) (optional-box-view ofb)])
                           (if (> ln 0)
                               (let-view ([le (slice-at ls 0)])
                                 (if (> on2 0)
                                     (let-view ([oe (slice-at os 0)])
                                       (handle (sql-sel-eval-limit-offset! #t #t le #t #t oe lim off)
                                         [(SelEvalExpr c2 hc chr hr rw rn rid rhr sid pc hpc pchr hpr prw prn prid prhr _psid am ar hw wr e _raw ov)
                                          (rt-sel-eval-expr! env eu eun eu eun c2 hc chr hr rw rn rid rhr sid pc hpc pchr hpr prw prn prid prhr am ar hw wr e ov)]))
                                     (handle (sql-sel-eval-limit-offset! #t #t le #f #f def-e lim off)
                                       [(SelEvalExpr c2 hc chr hr rw rn rid rhr sid pc hpc pchr hpr prw prn prid prhr _psid am ar hw wr e _raw ov)
                                        (rt-sel-eval-expr! env eu eun eu eun c2 hc chr hr rw rn rid rhr sid pc hpc pchr hpr prw prn prid prhr am ar hw wr e ov)])))
                               RT_SQLITE_OK))))])
            (when (!= lrc RT_SQLITE_OK)
              (rt-result-set-clear! out)
              (return (if (!= (field env err) RT_SQLITE_OK) (field env err) lrc)))
            (when (< off 0) (set! off 0))
            (with-view #:mut ([rr out -> rows])
              (let* ([nr (with-view ([rv rr -> rows]) (vec-len rv))]
                     [uoff (zext u64 off)]
                     [start (if (> uoff nr) nr uoff)]
                     [avail (- nr start)]
                     [keep (if (>= lim 0) (min avail (zext u64 lim)) avail)])
                (ignore (sql-results-limit! rr start keep))))))
        (return RT_SQLITE_OK)))
    ;; General CTE / Compound SELECT path
    (var [oc : SqlResultColumns (rt-empty-cols)])
    (var [orw : SqlResultRows (rt-empty-rows)])
    (var [dinc : bool #f])
    (let ([rc (rt-cte-run! env s #t 0 #f (cstring-null) -1 oc orw dinc)])
      (if (!= rc RT_SQLITE_OK)
          (begin (rt-result-set-clear! out) (if (!= (field env err) RT_SQLITE_OK) (field env err) rc))
          (begin (set-field! out cols oc) (set-field! out rows orw) RT_SQLITE_OK)))))

;; Top-level zero-effect entrypoints handling `RtExecSubq` for arbitrary nested subqueries!
(define-fn (rt-exec-select-stmt-with-cache! [env : (Mut RtExecEnv)] [s : (Ref SqlSelect)]
                                            [pipe-slot : (Mut (OptionalBox SqlPipeline))]
                                            [out : (Mut RtResultSet)]) -> i32
  (handle
    (rt-exec-select-stmt-inner! env s pipe-slot out)
    [(RtExecSubq sub-env subq esl sub-out)
     (let ([saved-esl (field sub-env early-stop-limit)])
       (set-field! sub-env early-stop-limit esl)
       (var [no-pipe : (OptionalBox SqlPipeline) (box-empty #:types (SqlPipeline))])
       (let ([rc (rt-exec-select-stmt-with-cache! sub-env subq no-pipe sub-out)])
         (set-field! sub-env early-stop-limit saved-esl)
         rc))]))

(define-fn (rt-exec-select-stmt! [env : (Mut RtExecEnv)] [s : (Ref SqlSelect)]
                                 [out : (Mut RtResultSet)]) -> i32
  (var [no-pipe : (OptionalBox SqlPipeline) (box-empty #:types (SqlPipeline))])
  (rt-exec-select-stmt-with-cache! env s no-pipe out))


;; ============================================================================
;; 9. Volcano Streaming Lifecycle (`stream.brk`, `scans.brk` & `core_bridge.rkt`)
;; ============================================================================

(define-fn (rt-volcano-plan-close! [vp : (Mut RtVolcanoPlan)]) -> Unit
  ;; Drop stream BEFORE freeing tx so any pinned leaf references are released first!
  (set-field! vp stream (box-empty #:types ((SqlStream RtVal))))
  (when (and (field vp owns-tx) (with-view ([t vp -> tx]) (not (box-empty? t))))
    (let ([tx-box (replace-field! vp tx (box-empty #:types (TxState)))]
          [stripe (field vp tx-stripe)]
          [sdb-opt (with-view ([s vp -> sdb]) (rt-opt-sdb-clone s))])
      (match sdb-opt
        [(SdbSome ssh)
         (let-view ([sdb (shared-deref ssh)])
           (rt-engine-tx-free! sdb tx-box stripe))]
        [(SdbNone) (void)])))
  (mut-set! vp (rt-volcano-plan-empty)))

(define-fn (rt-vc-has-udf? [dbh : u64] [nm : (Ref (Slice u8 n))] [n : u64] [argc : i32]) -> bool
  (if (= dbh 0)
      #f
      (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
        (and (> xn 0)
             (let-view ([db (slice-at xs 0)])
               (with-view ([u db -> udfs])
                 (sql-function? u nm n argc #f)))))))

(define-fn (rt-vc-gather-terms [terms : (Ref (Slice RtExprRef nt))] [nt : u64]
                               [ids : (Ref (Slice i32 np))] [np : u64]) -> (Vec RtExprRef)
  (var [out : (Vec RtExprRef) (vec-with-cap #:types (RtExprRef) np)])
  (for-index ([i np])
    (let ([id (slice-ref ids i)])
      (if (and (>= id 0) (< (zext u64 id) nt))
          (vec-push! out (slice-ref terms (zext u64 id)))
          (vec-push! out (rt-expr-ref-null)))))
  out)

(define-fn (rt-vc-gather-equi! [op : (Ref SqlJoinOperator)]
                               [terms : (Ref (Slice RtExprRef nt))] [nt : u64]
                               [lkeys : (Ref (Vec SqlExpr))] [rkeys : (Ref (Vec SqlExpr))]
                               [out-l : (Mut (Vec RtExprRef))] [out-r : (Mut (Vec RtExprRef))]) -> u64
  (vec-clear! out-l)
  (vec-clear! out-r)
  (let ([n : u64 (min (zext u64 (if (> (field (field op terms) count) 0) (field (field op terms) count) 0)) 16)])
    (let-view ([(lks lkn) (vec-slice lkeys)] [(rks rkn) (vec-slice rkeys)])
      (for-index ([i n])
        (let ([id (array-ref (field (field op terms) keys) i)])
          (if (field op merged)
              (let ([iu (if (>= id 0) (zext u64 id) lkn)])
                (if (and (< iu lkn) (< iu rkn))
                    (let-view ([le (slice-at lks iu)] [re (slice-at rks iu)])
                      (vec-push! out-l (rt-expr-ref le))
                      (vec-push! out-r (rt-expr-ref re)))
                    (begin
                      (vec-push! out-l (rt-expr-ref-null))
                      (vec-push! out-r (rt-expr-ref-null)))))
              (let ([iu (if (>= id 0) (zext u64 id) nt)])
                (var [lr : RtExprRef (rt-expr-ref-null)])
                (var [rr : RtExprRef (rt-expr-ref-null)])
                (when (< iu nt)
                  (let-view ([(es en) (rt-expr-ref-view (slice-ref terms iu))])
                    (when (> en 0)
                      (let-view ([p (slice-at es 0)])
                        (with-view ([ea p -> a] [eb p -> b])
                          (let-view ([(as an) (optional-box-view ea)] [(bs bn) (optional-box-view eb)])
                            (when (> an 0) (let-view ([a0 (slice-at as 0)]) (set! lr (rt-expr-ref a0))))
                            (when (> bn 0) (let-view ([b0 (slice-at bs 0)]) (set! rr (rt-expr-ref b0))))))))))
                (if (array-ref (field (field op terms) swapped) i)
                    (begin
                      (vec-push! out-l rr)
                      (vec-push! out-r lr))
                    (begin
                      (vec-push! out-l lr)
                      (vec-push! out-r rr))))))))
    n))

(define-fn (rt-vc-open-ordered! [env : (Mut RtExecEnv)] [plan : (Mut SqlPlan)]
                                [tm : (Ref RtTableMeta)] [fi : (Ref SqlFrom)]
                                [terms : (Ref (Slice RtExprRef nt))] [nt : u64]
                                [keys : (Ref SqlScanOrder)] [col-mask : u64]
                                [has-lim : bool] [offset : u64] [allow-skip : bool]
                                [out-skip : (Mut bool)] [out-decl : (Mut bool)]) -> i32
  #:effects (RtExecSubq)
  (mut-set! out-skip #f)
  (let ([dbh (field env db-handle)]
        [cat-opt (rt-env-cat-clone env)])
    (when (not (rt-q-cat-some? cat-opt)) (return 0))
    (var [req : SqlOrderRequest
           (SqlOrderRequest col-mask #xffffffffffffffff (if allow-skip offset 0)
                            #f #f #f has-lim (not (cstring-null? (field fi indexed-by)))
                            (field fi not-indexed))])
    (let ([emp-im (sql-index-empty)]
          [emp-cl (sql-collations)]
          [emp-en (sql-enums-new)]
          [emp-pr (vec-new #:types (RtProjColRaw))]
          [emp-i  (vec-new #:types (i32))]
          [eb     (bytes-empty)]
          [has-en (rt-opt-cat-has-enums? cat-opt)]
          [pars-sh (shared-clone (field env params))])
      (rt-with-ordered-plan! env tm (field fi alias) terms nt keys req (field fi indexed-by)
        ((_lim _off) #t)
        ((path low high ids cnt)
         (let-view ([(im im-found) (rt-cat-index-view cat-opt (field path slot) emp-im)])
           (if (and (>= (field path slot) 0) (not im-found))
               (begin (mut-set! out-decl #t) 0)
               (let-view ([pv (shared-deref pars-sh)]
                          [colls (rt-opt-colls-view dbh emp-cl)]
                          [enums (rt-opt-enums-view cat-opt emp-en)]
                          [po (rt-expr-opt-box-view terms nt)]
                          [(ep epn) (vec-slice emp-pr)]
                          [(ei ein) (vec-slice emp-i)])
                 (let-view ([(ps pn) (vec-slice pv)]
                            [prs (rt-proj-cols-view ep epn)])
                   (with-view ([t tm -> owner] [al fi -> alias])
                     (let ([lbl (rt-table-label-cstr t al)])
                       (let-view ([(ls ln) (rt-cstr-or-bytes-view lbl eb)])
                         (let ([ok (handle
                                     (sql-volcano-emit-ordered-node!
                                       plan t (field tm table-id) (field t has-rich-cols)
                                       (field tm clustered-idx-id) ls ln im im-found path low high
                                       po nt ids cnt #f prs epn ei ein
                                       ps pn colls enums has-en)
                                     [(PlanExprKey ke) (rt-ref-id ke)]
                                     [(PlanHasUdf nm nlen argc) (rt-vc-has-udf? dbh nm nlen argc)])])
                           (if ok
                               (begin
                                 (mut-set! out-skip (> (field path offset) 0))
                                 1)
                               (begin
                                 (mut-set! out-decl #t)
                                 0)))))))))))))))

(define-fn (rt-vc-open-base! [env : (Mut RtExecEnv)] [plan : (Mut SqlPlan)]
                             [tm : (Ref RtTableMeta)] [fi : (Ref SqlFrom)]
                             [terms : (Ref (Slice RtExprRef nt))] [nt : u64]
                             [mask : u64] [try-off : u64]
                             [out-skip : (Mut bool)] [out-decl : (Mut bool)]
                             [out-rng : (Mut u64)]) -> i32
  #:effects (RtExecSubq)
  (mut-set! out-skip #f)
  (mut-set! out-rng 0)
  (let ([dbh (field env db-handle)]
        [cat-opt (rt-env-cat-clone env)])
    (when (and (> nt 0) (field env allow-hoist))
      (var [mcols : SqlResultColumns (rt-empty-cols)])
      (let ([hr (with-view ([t tm -> owner]) (= (field (field t layout) without-rowid) 0))])
        (with-view ([t tm -> owner] [al fi -> alias])
          (ignore (rt-fill-table-cols! dbh t al #f mcols)))
        (for-index ([i nt])
          (when (= (field env err) RT_SQLITE_OK)
            (let-view ([(es en) (rt-expr-ref-view (slice-ref terms i))])
              (when (> en 0)
                (let-view ([e0 (slice-at es 0)])
                  (rt-pre-hoist-where! env e0 #f mcols hr)))))))
      (when (!= (field env err) RT_SQLITE_OK) (return (field env err))))
    (let* ([has-ib (not (cstring-null? (field fi indexed-by)))]
           [tid (zext u32 (field tm table-id))]
           [has-ix (rt-q-cat-some? cat-opt)]
           [has-en (rt-opt-cat-has-enums? cat-opt)]
           [pars-sh (shared-clone (field env params))]
           [emp-ix (sql-schema-indexes-new)]
           [emp-im (sql-index-empty)]
           [emp-cl (sql-collations)]
           [emp-en (sql-enums-new)]
           [eb     (bytes-empty)])
      (var [req : SqlBaseRequest (SqlBaseRequest -1 mask try-off tid has-ib (field fi not-indexed) #t #f #f #f)])
      (rt-with-base-plan! env tm (field fi alias) terms nt req (field fi indexed-by) (path ids cnt)
         (let-view ([ixs (rt-opt-indexes-view cat-opt emp-ix)]
                    [(im im-found) (rt-cat-index-view cat-opt (field (field path idx) slot) emp-im)]
                    [pv (shared-deref pars-sh)]
                    [colls (rt-opt-colls-view dbh emp-cl)]
                    [enums (rt-opt-enums-view cat-opt emp-en)]
                    [po (rt-expr-opt-box-view terms nt)])
           (let-view ([(ps pn) (vec-slice pv)])
             (with-view ([t tm -> owner] [al fi -> alias])
               (let ([lbl (rt-table-label-cstr t al)])
                 (let-view ([(ls ln) (rt-cstr-or-bytes-view lbl eb)])
                   (var [is-range : bool #f])
                   (let ([ok (handle
                               (sql-volcano-emit-base-node!
                                 plan t (field tm table-id) (field t has-rich-cols)
                                 ls ln ixs has-ix im im-found path po nt ids cnt
                                 ps pn colls enums has-en is-range)
                               [(PlanExprKey ke) (rt-ref-id ke)]
                               [(PlanHasUdf nm nlen argc) (rt-vc-has-udf? dbh nm nlen argc)])])
                     (if (not ok)
                         (mut-set! out-decl #t)
                         (begin
                           (when (and is-range (> nt 0))
                             (mut-set! out-rng (rt-expr-ref-id (slice-ref terms 0))))
                           (when (> (field path offset) 0)
                             (mut-set! out-skip #t))))))))))))))

;; Filters the top node of `plan` by the terms in `ids`. Returns #f if one of them
;; cannot be compiled.
(define-fn (rt-vc-filter-top! [env : (Mut RtExecEnv)] [plan : (Mut SqlPlan)]
                              [terms : (Ref (Slice RtExprRef nt))] [nt : u64]
                              [ids : (Ref (Slice i32 np))] [np : u64]) -> bool
  (when (= np 0) (return #t))
  (let ([dbh (field env db-handle)]
        [cat-opt (rt-env-cat-clone env)]
        [pars-sh (shared-clone (field env params))]
        [picked (rt-vc-gather-terms terms nt ids np)]
        [emp-cl (sql-collations)]
        [emp-en (sql-enums-new)]
        [emp-i  (vec-new #:types (i32))])
    (let-view ([pv (shared-deref pars-sh)]
               [colls (rt-opt-colls-view dbh emp-cl)]
               [enums (rt-opt-enums-view cat-opt emp-en)]
               [(ts tn) (vec-slice picked)] [(eis ein) (vec-slice emp-i)])
      (let-view ([(pars m-par) (vec-slice pv)] [preds (rt-expr-opt-box-view ts tn)])
        (handle
          (sql-plan-bind-filter! plan preds tn eis ein #f pars m-par colls enums
                                 (rt-opt-cat-has-enums? cat-opt))
          [(PlanExprKey ke) (rt-ref-id ke)]
          [(PlanHasUdf name n argc) (rt-vc-has-udf? dbh name n argc)])))))

(define-fn (rt-vc-join-child! [env : (Mut RtExecEnv)] [plan : (Mut SqlPlan)]
                              [c : (Ref SqlCore)] [src : i32]
                              [terms : (Ref (Slice RtExprRef nt))] [nt : u64]
                              [ids : (Ref (Slice i32 np))] [np : u64]
                              [j-tms : (Ref (Vec OptTableMeta))]
                              [j-masks : (Ref (Slice u64 nf))] [nf : u64]
                              [j-subq-cols : (Ref (Vec SqlResultColumns))]
                              [j-subq-rows : (Mut (Vec SqlResultRows))]
                              [out-decl : (Mut bool)] [out-rng : (Mut u64)]) -> i32
  #:effects (RtExecSubq)
  (let ([si (if (>= src 0) (zext u64 src) nf)])
    (when (>= si nf) (return 0))
    (let ([tmo (let-view ([(ts tn) (vec-slice j-tms)])
                 (if (< si tn) (let-view ([t (slice-at ts si)]) (rt-opt-tm-clone t)) (TmNone)))])
      (match tmo
        [(TmNone)
         (var [ok : bool #f])
         (let-view ([(cs cn) (vec-slice j-subq-cols)])
           (let-view #:mut ([(rs rn) (vec-mut-slice j-subq-rows)])
             (when (and (< si cn) (< si rn))
               (let-view ([sc (slice-at cs si)])
                 (let-view #:mut ([sr (slice-at rs si)])
                   (with-view ([cv sc -> values])
                     (let-view ([(cds cdn) (boxed-slice-view cv)])
                       (set! ok (sql-plan-values-rows! plan sr cds cdn #f)))))))))
         (if (and ok (rt-vc-filter-top! env plan terms nt ids np)) 1 0)]
        [(TmSome tsh)
         (with-view ([fr c -> from])
           (let-view ([tm (shared-deref tsh)] [(fs fn) (boxed-slice-view fr)])
             (if (< si fn)
                 (let-view ([fi (slice-at fs si)])
                   (let ([gv (rt-vc-gather-terms terms nt ids np)])
                     (var [usk : bool #f])
                     (var [decl : bool #f])
                     (var [rng : u64 0])
                     (let ([brc (let-view ([(gvs gvn) (vec-slice gv)])
                                  (rt-vc-open-base! env plan tm fi gvs gvn (slice-ref j-masks si) 0 usk decl rng))])
                       (when (!= rng 0) (mut-set! out-rng rng))
                       (when decl (mut-set! out-decl #t))
                       (cond [(!= brc 0) -1] [decl 0] [else 1]))))
                 0)))]))))

(define-fn (rt-vc-join-run-stream! [env : (Mut RtExecEnv)] [plan : (Mut SqlPlan)]
                                   [cat-opt : (Ref OptCatalogSnap)]
                                   [c : (Ref SqlCore)]
                                   [shape : (Ref SqlJoinShape)]
                                   [inputs : (Ref (Slice SqlJoinInput nf))] [nf : u64]
                                   [np : u64] [total-n : u64]
                                   [ords : (Ref (Slice SqlTerm on))] [on : u64]
                                   [limits : (Ref SqlPlanLimits)]
                                   [terms-v : (Ref (Vec RtExprRef))]
                                   [j-tms : (Ref (Vec OptTableMeta))]
                                   [j-tids : (Ref (Slice i32 nf))]
                                   [j-masks : (Ref (Slice u64 nf))]
                                   [j-sources : (Ref (Slice RtPlanSourceRaw nf))]
                                   [j-subq-cols : (Ref (Vec SqlResultColumns))]
                                   [j-subq-rows : (Mut (Vec SqlResultRows))]
                                   [out-decl : (Mut bool)] [out-rng : (Mut u64)]) -> i32
  #:effects (RtExecSubq)
  (let ([dbh (field env db-handle)]
        [has-en (rt-opt-cat-has-enums? cat-opt)]
        [pars-sh (shared-clone (field env params))]
        [emp-ix (sql-schema-indexes-new)]
        [emp-cl (sql-collations)]
        [emp-en (sql-enums-new)]
        [eb     (bytes-empty)])
    (var [j-proj-cols : SqlResultColumns (rt-empty-cols)])
    (var [j-proj : RtBoundProj (rt-bound-proj-empty)])
    (var [j-proj-n : i32 0])
    (var [j-merge-cols : SqlResultColumns (rt-empty-cols)])
    (var [j-lkeys : (Vec SqlExpr) (vec-new #:types (SqlExpr))])
    (var [j-rkeys : (Vec SqlExpr) (vec-new #:types (SqlExpr))])
    (var [j-lcols : (Array i32 16) (array-repeat (trunc i32 0) 16)])
    (var [j-keys : SqlScanOrder (SqlScanOrder (array-repeat 0 16) (array-repeat #f 16) (array-repeat (trunc u8 0) 16) 0 #f)])
    (let-view ([(tvs tvn) (vec-slice terms-v)]
               [pv (shared-deref pars-sh)]
               [indexes (rt-opt-indexes-view cat-opt emp-ix)]
               [colls (rt-opt-colls-view dbh emp-cl)]
               [enums (rt-opt-enums-view cat-opt emp-en)])
      (let ([m-t (min total-n tvn)])
        (let-view ([ts (sub-slice tvs 0 m-t)]
                   [(pars m-par) (vec-slice pv)])
          (handle (sql-join-stream! shape limits inputs nf np m-t)
            [(JoinKey predicate dst swapped key)
             (let ([di (if (>= dst 0) (zext u64 dst) nf)]
                   [pi (if (>= predicate 0) (zext u64 predicate) m-t)])
               (when (and (< di nf) (< pi m-t))
                 (let ([tmo (let-view ([(tms tmn) (vec-slice j-tms)])
                              (if (< di tmn) (let-view ([t (slice-at tms di)]) (rt-opt-tm-clone t)) (TmNone)))])
                   (match tmo
                     [(TmNone) (void)]
                     [(TmSome tsh)
                      (with-view ([fr c -> from])
                        (let-view ([tm (shared-deref tsh)] [(fs fn) (boxed-slice-view fr)])
                          (when (< di fn)
                            (let-view ([fi (slice-at fs di)] [(ps pn) (rt-expr-ref-view (slice-ref ts pi))])
                              (when (> pn 0)
                                (let-view ([p (slice-at ps 0)])
                                  (with-view ([ea p -> a] [eb2 p -> b])
                                    (let-view ([(as an) (optional-box-view ea)] [(bs bn) (optional-box-view eb2)])
                                      (when (and (> an 0) (> bn 0))
                                        (let-view ([a0 (slice-at as 0)] [b0 (slice-at bs 0)])
                                          (with-view ([ow tm -> owner])
                                            (let ([lbl (rt-table-label-cstr ow (field fi alias))])
                                              (if (if swapped (sql-primary-column? ow lbl a0) (sql-primary-column? ow lbl b0))
                                                  (set-field! key pk #t)
                                                  (let ([sl (with-view #:mut ([lk key -> lookup])
                                                              (if swapped
                                                                  (rt-find-join-index! env fi tm j-sources nf b0 a0 #t #t lk)
                                                                  (rt-find-join-index! env fi tm j-sources nf a0 b0 #f #t lk)))])
                                                    (set-field! key slot sl)))))))))))))))]))))]
            [(JoinProjection merged)
             (set! j-proj (rt-bound-proj-empty))
             (set! j-proj-n 0)
             (sql-columns-drop! j-proj-cols)
             (var [nc : i32 0])
             (let ([ok (let-view ([srcs (rt-plan-sources-view j-sources nf)])
                         (sql-volcano-build-canonical-join-cols! c srcs nf merged colls j-proj-cols nc))])
               (if (not ok)
                   0
                   (let ([brc (with-view ([cv j-proj-cols -> values] [its c -> items])
                                (let-view ([(cds cdn) (boxed-slice-view cv)] [(is in) (boxed-slice-view its)])
                                  (rt-bind-projection! env cds cdn #f is in #t #f #t j-proj)))])
                     (set! j-proj-n (if (> brc 0) brc 0))
                     (cond [(<= brc 0) brc] [(<= j-proj-n 0) (set! j-proj (rt-bound-proj-empty)) 0] [else 1]))))]
            [(JoinOrder src ids n)
             (let ([si (if (>= src 0) (zext u64 src) nf)])
               (if (or (>= si nf) (<= j-proj-n 0))
                   0
                   (let ([tmo (let-view ([(tms tmn) (vec-slice j-tms)])
                                (if (< si tmn) (let-view ([t (slice-at tms si)]) (rt-opt-tm-clone t)) (TmNone)))])
                     (match tmo
                       [(TmNone) 0]
                       [(TmSome tsh)
                        (with-view ([fr c -> from])
                          (let-view ([tm (shared-deref tsh)] [(fs fn) (boxed-slice-view fr)])
                            (if (< si fn)
                                (let-view ([fi (slice-at fs si)])
                                  (let ([ord-ok
                                         (with-view ([pcols j-proj -> cols] [ow tm -> owner])
                                           (let ([lbl (rt-table-label-cstr ow (field fi alias))])
                                             (let-view ([(pcs pcn) (vec-slice pcols)] [srcs (rt-plan-sources-view j-sources nf)])
                                               (let-view ([prs (rt-proj-cols-view pcs pcn)])
                                                 (handle (sql-scan-order! ow lbl colls prs pcn ords on #f src j-keys)
                                                   [(ScanShadow s0 e0) (sql-source-shadows? srcs nf s0 e0)])))))])
                                    (if (not ord-ok)
                                        0
                                        (let* ([gv (rt-vc-gather-terms ts m-t ids n)]
                                               [forced (not (cstring-null? (field fi indexed-by)))])
                                          (with-view ([ow tm -> owner])
                                            (let ([lbl (rt-table-label-cstr ow (field fi alias))])
                                              (let-view ([(gvs gvn) (vec-slice gv)]
                                                         [(nm nl) (rt-opt-cstr-view forced (field fi indexed-by) eb)])
                                                (let-view ([pview (rt-predicates-view gvs gvn pars m-par lbl colls)])
                                                  (handle
                                                    (sql-scan-join pview indexes ow j-keys (trunc i32 gvn) (field fi not-indexed) forced nm nl)
                                                    [(PredicateId i2) i2]
                                                    [(PlanHoisted ch) (rt-plan-hoisted? env ch)]
                                                    [(SourceOuterType ch op) (rt-outer-operand-type! env ch op)]
                                                    [(BoundValue ce aff slab cell) (rt-bound-value-resolve! env #t ow ce aff slab cell)])))))))))
                                0)))]))))]
            [(JoinScan src ordered ids n)
             (if (not ordered)
                 (rt-vc-join-child! env plan c src ts m-t ids n j-tms j-masks nf
                                    j-subq-cols j-subq-rows out-decl out-rng)
                 (let ([si (if (>= src 0) (zext u64 src) nf)])
                   (if (>= si nf)
                       0
                       (let ([tmo (let-view ([(tms tmn) (vec-slice j-tms)])
                                    (if (< si tmn) (let-view ([t (slice-at tms si)]) (rt-opt-tm-clone t)) (TmNone)))]
                             [cp (sql-plan-checkpoint plan)]
                             [saved-r (deref out-rng)])
                         (match tmo
                           [(TmNone) 0]
                           [(TmSome tsh)
                            (with-view ([fr c -> from])
                              (let-view ([tm (shared-deref tsh)] [(fs fn) (boxed-slice-view fr)])
                                (if (< si fn)
                                    (let-view ([fi (slice-at fs si)])
                                      (let ([gv (rt-vc-gather-terms ts m-t ids n)])
                                        (var [usk : bool #f])
                                        (var [decl : bool #f])
                                        (let ([rc (let-view ([(gvs gvn) (vec-slice gv)])
                                                    (rt-vc-open-ordered! env plan tm fi gvs gvn j-keys (slice-ref j-masks si)
                                                                         (field limits active) (field limits offset) #f usk decl))])
                                          (cond
                                            [(< rc 0) -1]
                                            [decl (sql-plan-rollback! plan cp) (mut-set! out-rng saved-r) 0]
                                            [else rc]))))
                                    0)))])))))]
            [(JoinProjected)
             (if (or (= on 0) (<= j-proj-n 0))
                 (= on 0)
                 (with-view ([pcols j-proj -> cols])
                   (let-view ([(pcs pcn) (vec-slice pcols)])
                     (let-view ([prs (rt-proj-cols-view pcs pcn)])
                       (sql-projected-order? ords on prs pcn)))))]
            [(JoinFacts first scope facts n)
             (when (and (> n 0) (<= first m-t) (<= n (- m-t first)))
               (let ([sn (min scope nf)])
                 (let-view ([tsub (sub-slice ts first n)]
                            [jsub (sub-slice j-sources 0 sn)])
                   (let-view ([to (rt-expr-opt-box-view tsub n)]
                              [srcs (rt-plan-sources-view jsub sn)])
                     (handle (sql-source-predicates! srcs sn to n #f facts)
                       [(PlanHoisted ch) (rt-plan-hoisted? env ch)]
                       [(PlanOuter _ch) #f])))))]
            [(JoinEstimate src ids n out)
             (let ([si (if (>= src 0) (zext u64 src) nf)])
               (if (>= si nf)
                   0
                   (let ([tmo (let-view ([(tms tmn) (vec-slice j-tms)])
                                (if (< si tmn) (let-view ([t (slice-at tms si)]) (rt-opt-tm-clone t)) (TmNone)))]
                         [gv (rt-vc-gather-terms ts m-t ids n)])
                     (with-view ([fr c -> from])
                       (let-view ([(fs fn) (boxed-slice-view fr)] [(gvs gvn) (vec-slice gv)])
                         (if (< si fn)
                             (let-view ([fi (slice-at fs si)])
                               (if (rt-opt-tm-some? tmo)
                                   (begin
                                     (var [emp-rs : RtResultSet (rt-result-set-empty)])
                                     (rt-estimate-join-input! env fi tmo #f emp-rs gvs gvn #t out))
                                   (let-view ([(cs cn) (vec-slice j-subq-cols)] [(rs rn) (vec-slice j-subq-rows)])
                                     (if (and (< si cn) (< si rn))
                                          (let ([nr (let-view ([sr (slice-at rs si)])
                                                      (with-view ([rv sr -> rows]) (vec-len rv)))])
                                            (let ([nri (trunc i64 nr)])
                                              (set-field! out rows nri)
                                              (set-field! out filtered (if (> gvn 0) (max (/ nri 4) (if (> nri 0) 1 0)) nri))
                                              (set-field! out scan-cost (i64->f64 nri))
                                              (set-field! out stream #f))
                                            1)
                                         0))))
                             0))))))]
            [(JoinMerge src out)
             (let ([si (if (>= src 0) (zext u64 src) nf)])
               (when (< si nf)
                 (let ([tmo (let-view ([(tms tmn) (vec-slice j-tms)])
                              (if (< si tmn) (let-view ([t (slice-at tms si)]) (rt-opt-tm-clone t)) (TmNone)))])
                   (match tmo
                     [(TmNone) (void)]
                     [(TmSome tsh)
                      (with-view ([fr c -> from])
                        (let-view ([tm (shared-deref tsh)] [(fs fn) (boxed-slice-view fr)])
                          (when (< si fn)
                            (let-view ([fi (slice-at fs si)])
                              (sql-columns-drop! j-merge-cols)
                              (let-view ([(pcs pcn) (sql-plan-node-cols plan 0)])
                                (sql-columns-init! j-merge-cols pcn)
                                (with-view #:mut ([ov j-merge-cols -> values])
                                  (let-view #:mut ([(ds dn) (boxed-slice-mut-view ov)])
                                    (ignore (sql-columns-copy! ds dn 0 pcs pcn 0)))))
                              (var [rcols : SqlResultColumns (rt-empty-cols)])
                              (var [pk-col : i32 -1])
                              (with-view ([ow tm -> owner] [al fi -> alias] [ib fi -> indexed-by])
                                (sql-vc-build-table-cols! ow al colls rcols)
                                (when (cstring-null? ib) (set! pk-col (field (field ow layout) int-pk-col))))
                              (with-view ([lv j-merge-cols -> values] [rv rcols -> values] [uc fi -> using-cols])
                                (let-view ([(ls ln) (boxed-slice-view lv)] [(rs rn) (boxed-slice-view rv)]
                                           [(us un) (boxed-slice-view uc)])
                                  (sql-se-join-match-cols! ls ln rs rn (field fi natural) us un #f #f pk-col out)))
                              (when (and (field out fast) (> (field out count) 0) (<= (field out count) 16))
                                (vec-clear! j-lkeys)
                                (vec-clear! j-rkeys)
                                (let ([cnt (min (zext u64 (field out count)) 16)])
                                  (for-index ([k cnt])
                                    (let* ([pr (array-ref (field out pairs) k)]
                                           [lc (field pr left)]
                                           [rc (field pr right)])
                                      (array-set! j-lcols k lc)
                                      (with-view ([lv j-merge-cols -> values])
                                        (let-view ([(ls ln) (boxed-slice-view lv)])
                                          (let ([lcu (if (>= lc 0) (zext u64 lc) ln)])
                                            (if (< lcu ln)
                                                (let-view ([lcol (slice-at ls lcu)])
                                                  (with-view ([lt lcol -> table] [lnm lcol -> name])
                                                    (vec-push! j-lkeys (rt-make-col-expr (cstring-clone lt) (cstring-clone lnm)))))
                                                (vec-push! j-lkeys (rt-make-col-expr (cstring-null) (cstring-null)))))))
                                      (with-view ([rv rcols -> values])
                                        (let-view ([(rs rn) (boxed-slice-view rv)])
                                          (let ([rcu (if (>= rc 0) (zext u64 rc) rn)])
                                            (if (< rcu rn)
                                                (let-view ([rcol (slice-at rs rcu)])
                                                  (with-view ([rt rcol -> table] [rnm rcol -> name])
                                                    (vec-push! j-rkeys (rt-make-col-expr (cstring-clone rt) (cstring-clone rnm)))))
                                                (vec-push! j-rkeys (rt-make-col-expr (cstring-null) (cstring-null)))))))))))))))]))))]
            [(JoinPrimary src key swapped)
             (let ([si (if (>= src 0) (zext u64 src) nf)]
                   [ki (if (>= key 0) (zext u64 key) m-t)])
               (if (and (< si nf) (< ki m-t))
                   (let ([tmo (let-view ([(tms tmn) (vec-slice j-tms)])
                                (if (< si tmn) (let-view ([t (slice-at tms si)]) (rt-opt-tm-clone t)) (TmNone)))])
                     (match tmo
                       [(TmNone) #f]
                       [(TmSome tsh)
                        (with-view ([fr c -> from])
                          (let-view ([tm (shared-deref tsh)] [(fs fn) (boxed-slice-view fr)])
                            (if (< si fn)
                                (let-view ([fi (slice-at fs si)] [(ps pn) (rt-expr-ref-view (slice-ref ts ki))])
                                  (if (> pn 0)
                                      (let-view ([p (slice-at ps 0)])
                                        (with-view ([ow tm -> owner])
                                          (let ([lbl (rt-table-label-cstr ow (field fi alias))])
                                            (if swapped
                                                (with-view ([ea p -> a])
                                                  (let-view ([(as an) (optional-box-view ea)])
                                                    (and (> an 0) (let-view ([a0 (slice-at as 0)]) (sql-primary-column? ow lbl a0)))))
                                                (with-view ([eb2 p -> b])
                                                  (let-view ([(bs bn) (optional-box-view eb2)])
                                                    (and (> bn 0) (let-view ([b0 (slice-at bs 0)]) (sql-primary-column? ow lbl b0)))))))))
                                      #f))
                                #f)))]))
                   #f))]
            [(JoinIndex src key swap merged lookup)
             (let ([si (if (>= src 0) (zext u64 src) nf)])
               (if (>= si nf)
                   -1
                   (let ([tmo (let-view ([(tms tmn) (vec-slice j-tms)])
                                (if (< si tmn) (let-view ([t (slice-at tms si)]) (rt-opt-tm-clone t)) (TmNone)))])
                     (match tmo
                       [(TmNone) -1]
                       [(TmSome tsh)
                        (with-view ([fr c -> from])
                          (let-view ([tm (shared-deref tsh)] [(fs fn) (boxed-slice-view fr)])
                            (if (>= si fn)
                                -1
                                (let-view ([fi (slice-at fs si)])
                                  (if (not merged)
                                      (let ([ki (if (>= key 0) (zext u64 key) m-t)])
                                        (if (< ki m-t)
                                            (let-view ([(ps pn) (rt-expr-ref-view (slice-ref ts ki))])
                                              (if (> pn 0)
                                                  (let-view ([p (slice-at ps 0)])
                                                    (with-view ([ea p -> a] [eb2 p -> b])
                                                      (let-view ([(as an) (optional-box-view ea)] [(bs bn) (optional-box-view eb2)])
                                                        (if (and (> an 0) (> bn 0))
                                                            (let-view ([a0 (slice-at as 0)] [b0 (slice-at bs 0)])
                                                              (let ([sn (min (+ si 1) nf)])
                                                                (let-view ([jsub (sub-slice j-sources 0 sn)])
                                                                  (if swap
                                                                      (rt-find-join-index! env fi tm jsub sn b0 a0 #t #f lookup)
                                                                      (rt-find-join-index! env fi tm jsub sn a0 b0 #f #f lookup)))))
                                                            -1))))
                                                  -1))
                                            -1))
                                      (let ([ki (if (>= key 0) (zext u64 key) 16)])
                                        (let-view ([(lks lkn) (vec-slice j-lkeys)] [(rks rkn) (vec-slice j-rkeys)])
                                          (if (and (< ki lkn) (< ki rkn) (< ki 16))
                                              (let-view ([el (slice-at lks ki)] [er (slice-at rks ki)])
                                                (let ([lc (array-ref j-lcols ki)])
                                                  (var [ok-base : bool #f])
                                                  (with-view ([lv j-merge-cols -> values])
                                                    (let-view ([(ls ln) (boxed-slice-view lv)])
                                                      (let ([lcu (if (>= lc 0) (zext u64 lc) ln)])
                                                        (when (< lcu ln)
                                                          (let-view ([lcol (slice-at ls lcu)])
                                                            (let ([owner
                                                                   (if (with-view ([et el -> tbl]) (cstring-null? et))
                                                                       -1
                                                                       (let-view ([jsub (sub-slice j-sources 0 si)])
                                                                         (let-view ([srcs (rt-plan-sources-view jsub si)])
                                                                           (sql-source-owner srcs si el))))])
                                                              (when (and (>= owner 0) (< (zext u64 owner) nf))
                                                                (let ([ltmo (let-view ([(tms tmn) (vec-slice j-tms)])
                                                                              (let ([ou (zext u64 owner)])
                                                                                (if (< ou tmn) (let-view ([t (slice-at tms ou)]) (rt-opt-tm-clone t)) (TmNone))))])
                                                                  (match ltmo
                                                                    [(TmNone) (void)]
                                                                    [(TmSome ltsh)
                                                                     (let-view ([ltm-m (shared-deref ltsh)])
                                                                       (with-view ([ltm ltm-m -> owner])
                                                                         (let ([ci (with-view ([ec el -> col])
                                                                                     (if (cstring-null? ec) -1
                                                                                         (let-view ([(ecs ecn) (cstring-view ec)])
                                                                                           (sql-table-column ltm ecs ecn))))])
                                                                           (when (>= ci 0)
                                                                             (let ([laff (with-view ([tcs ltm -> cols]) (rt-col-affinity tcs ci))]
                                                                                   [lcoll (sql-column-collation colls ltm ci)])
                                                                               (when (and (= laff (field lcol affinity))
                                                                                          (= lcoll (field lcol collation)))
                                                                                 (set! ok-base #t)))))))])))))))))
                                                  (if ok-base
                                                      (let-view ([jsub (sub-slice j-sources 0 si)])
                                                        (rt-find-join-index! env fi tm jsub si el er #f #f lookup))
                                                      -1)))
                                              -1))))))))]))))]
            [(JoinRows src)
             (let ([si (if (>= src 0) (zext u64 src) nf)])
               (if (< si nf)
                   (let ([tmo (let-view ([(tms tmn) (vec-slice j-tms)])
                                (if (< si tmn) (let-view ([t (slice-at tms si)]) (rt-opt-tm-clone t)) (TmNone)))])
                     (match tmo
                       [(TmSome tsh) (let-view ([tm (shared-deref tsh)]) (rt-env-est-table-rows env tm))]
                       [(TmNone) 0]))
                   0))]
            [(JoinCombine op push n residual nr)
             (let ([rc (let-view ([srcs (rt-plan-sources-view j-sources nf)])
                         (handle
                           (sql-volcano-join-combine! plan c srcs nf j-tids j-masks indexes op push n residual nr)
                           [(VJoinChild p2 src ps2 np2)
                            (rt-vc-join-child! env p2 c src ts m-t ps2 np2 j-tms j-masks nf
                                               j-subq-cols j-subq-rows out-decl out-rng)]
                           [(VJoinUsingErr s2 n2)
                            (var [msg : Bytes (bytes-lit "cannot join using column ")])
                            (bytes-append-slice! msg s2 n2)
                            (rt-exec-set-error! env RT_SQLITE_ERROR msg)]
                           [(VJoinBindLookup p2 op2 tid tm cid lbl ll im has-im mask ps2 np2 rs2 nr2)
                            (var [el-v : (Vec RtExprRef) (vec-with-cap #:types (RtExprRef) 16)])
                            (var [er-v : (Vec RtExprRef) (vec-with-cap #:types (RtExprRef) 16)])
                            (let ([ne (rt-vc-gather-equi! op2 ts m-t j-lkeys j-rkeys el-v er-v)]
                                  [pv2 (rt-vc-gather-terms ts m-t ps2 np2)]
                                  [rv2 (rt-vc-gather-terms ts m-t rs2 nr2)])
                              (let-view ([(els eln) (vec-slice el-v)] [(ers ern) (vec-slice er-v)]
                                         [(pvs pvn) (vec-slice pv2)] [(rvs rvn) (vec-slice rv2)]
                                         [sws (array-slice (field (field op2 terms) swapped))])
                                (let ([ne2 (min ne (min eln (min ern 16)))])
                                  (let-view ([els-s (sub-slice els 0 ne2)] [ers-s (sub-slice ers 0 ne2)]
                                             [sw-sub (sub-slice sws 0 ne2)])
                                    (let-view ([pis (rt-expr-opt-box-view pvs pvn)]
                                               [elo (rt-expr-opt-box-view els-s ne2)]
                                               [ero (rt-expr-opt-box-view ers-s ne2)]
                                               [res2 (rt-expr-opt-box-view rvs rvn)])
                                      (handle
                                        (sql-plan-bind-lookup! p2 (trunc u8 (field op2 kind))
                                          (= (field op2 method) PK_LOOKUP) tid tm cid lbl ll im has-im
                                          (field op2 column) mask pis pvn elo ero sw-sub ne2
                                          (field (field op2 terms) driver) res2 rvn pars m-par colls enums has-en)
                                        [(PlanExprKey ke) (rt-ref-id ke)]
                                        [(PlanHasUdf name n2 argc) (rt-vc-has-udf? dbh name n2 argc)]))))))]
                           [(VJoinBindHash p2 op2 rs2 nr2)
                            (var [el-v : (Vec RtExprRef) (vec-with-cap #:types (RtExprRef) 16)])
                            (var [er-v : (Vec RtExprRef) (vec-with-cap #:types (RtExprRef) 16)])
                            (let ([ne (rt-vc-gather-equi! op2 ts m-t j-lkeys j-rkeys el-v er-v)]
                                  [rv2 (rt-vc-gather-terms ts m-t rs2 nr2)])
                              (let-view ([(els eln) (vec-slice el-v)] [(ers ern) (vec-slice er-v)]
                                         [(rvs rvn) (vec-slice rv2)]
                                         [sws (array-slice (field (field op2 terms) swapped))])
                                (let ([ne2 (min ne (min eln (min ern 16)))])
                                  (let-view ([els-s (sub-slice els 0 ne2)] [ers-s (sub-slice ers 0 ne2)]
                                             [sw-sub (sub-slice sws 0 ne2)])
                                    (let-view ([elo (rt-expr-opt-box-view els-s ne2)]
                                               [ero (rt-expr-opt-box-view ers-s ne2)]
                                               [res2 (rt-expr-opt-box-view rvs rvn)])
                                      (handle
                                        (sql-plan-bind-hash! p2 (field op2 kind) (field op2 build-right)
                                          elo ero sw-sub ne2 res2 rvn pars m-par colls enums has-en)
                                        [(PlanExprKey ke) (rt-ref-id ke)]
                                        [(PlanHasUdf name n2 argc) (rt-vc-has-udf? dbh name n2 argc)]))))))]
                           [(VJoinBindNested p2 op2 pairs np2 rs2 nr2)
                            (let ([rv2 (rt-vc-gather-terms ts m-t rs2 nr2)]
                                  [si (zext u64 (field op2 source))]
                                  [empty-ob (box-empty #:types (SqlExpr))])
                              (let-view ([(rvs rvn) (vec-slice rv2)])
                                (let-view ([res2 (rt-expr-opt-box-view rvs rvn)])
                                  (with-view ([fr c -> from])
                                    (let-view ([(fs fn) (boxed-slice-view fr)])
                                      (if (and (field op2 original) (< si fn))
                                          (let-view ([fi (slice-at fs si)])
                                            (with-view ([oe fi -> on-expr])
                                              (handle
                                                (sql-plan-bind-nested! p2 (trunc u8 (field op2 kind))
                                                  pairs np2 oe res2 rvn pars m-par colls enums has-en)
                                                [(PlanExprKey ke) (rt-ref-id ke)]
                                                [(PlanHasUdf name n2 argc) (rt-vc-has-udf? dbh name n2 argc)])))
                                          (handle
                                            (sql-plan-bind-nested! p2 (trunc u8 (field op2 kind))
                                              pairs np2 empty-ob res2 rvn pars m-par colls enums has-en)
                                            [(PlanExprKey ke) (rt-ref-id ke)]
                                            [(PlanHasUdf name n2 argc) (rt-vc-has-udf? dbh name n2 argc)])))))))]))])
               (when (= rc -2) (mut-set! out-decl #t))
               rc)]
            [(JoinRemap columns n)
             (unless (deref out-decl)
               (unless (sql-volcano-join-remap! plan columns n)
                 (mut-set! out-decl #t)))]
            [(JoinFilter ids n)
             (unless (deref out-decl)
               (unless (rt-vc-filter-top! env plan ts m-t ids n)
                 (mut-set! out-decl #t)))]))))))

(define-fn (rt-vc-same-expr-ref? [a : (Ref RtExprRef)] [b : (Ref RtExprRef)]) -> bool #:inline always
  (= (rt-expr-ref-id (deref a)) (rt-expr-ref-id (deref b))))

(define-fn (rt-vc-group-finish! [dbh : u64] [plan : (Mut SqlPlan)]
                                [cat-opt : (Ref OptCatalogSnap)]
                                [pars-sh : (Ref (Shared (Vec SqlResultCell)))]
                                [c : (Ref SqlCore)]
                                [ords : (Ref (Slice SqlTerm on))] [on : u64]
                                [limits : (Ref SqlPlanLimits)]
                                [proj : (Ref RtBoundProj)]
                                [positions : (Ref (Slice i64 ng))] [ng : u64]) -> i32
  (let ([m-pr (with-view ([cv proj -> cols]) (vec-len cv))])
    (when (or (= m-pr 0) (> ng 64)) (return 0))
    (var [agg-slots : (Array RtExprRef 64) (array-repeat (rt-expr-ref-null) 64)])
    (var [agg-cnt : i32 0])
    (var [collect-ok : bool #t])
    (with-view ([cv proj -> cols])
      (let-view ([(pcs pcn) (vec-slice cv)])
        (let-view ([prs (rt-proj-cols-view pcs pcn)])
          (for-index ([i pcn])
            (when collect-ok
              (let-view ([pr (slice-at prs i)])
                (with-view ([ex pr -> expr])
                  (let-view ([(es en) (optional-box-view ex)])
                    (when (> en 0)
                      (let-view ([e0 (slice-at es 0)])
                        (let-view #:mut ([as (array-slice agg-slots)])
                          (unless (handle (sql-collect-fixed! e0)
                                    [(RecordAggregate ch) (sql-bind-fixed! as 64 agg-cnt (rt-expr-ref ch) rt-vc-same-expr-ref?)])
                            (set! collect-ok #f))))))))))
          (when collect-ok
            (with-view ([hx c -> having-expr])
              (let-view ([(es en) (optional-box-view hx)])
                (when (> en 0)
                  (let-view ([e0 (slice-at es 0)])
                    (let-view #:mut ([as (array-slice agg-slots)])
                      (unless (handle (sql-collect-fixed! e0)
                                [(RecordAggregate ch) (sql-bind-fixed! as 64 agg-cnt (rt-expr-ref ch) rt-vc-same-expr-ref?)])
                        (set! collect-ok #f))))))))
          (unless collect-ok (return 0))
          (let ([na : u64 (if (> agg-cnt 0) (min (zext u64 agg-cnt) 64) 0)]
                [has-en (rt-opt-cat-has-enums? cat-opt)]
                [emp-cl (sql-collations)]
                [emp-en (sql-enums-new)]
                [emp-i  (vec-new #:types (i32))]
                [emp-pr (vec-new #:types (RtProjColRaw))])
            (var [grp-slots : (Array i32 64) (array-repeat (trunc i32 -1) 64)])
            (var [kinds : (Array u8 64) (array-repeat (trunc u8 0) 64)])
            (var [acoll : (Array u8 64) (array-repeat (trunc u8 0) 64)])
            (var [gcoll : (Array u8 64) (array-repeat (trunc u8 0) 64)])
            (let-view ([as-all (array-slice agg-slots)]
                       [pv (shared-deref pars-sh)]
                       [colls (rt-opt-colls-view dbh emp-cl)]
                       [enums (rt-opt-enums-view cat-opt emp-en)])
              (let-view ([as-sub (sub-slice as-all 0 na)]
                         [(pars m-par) (vec-slice pv)])
                (let-view ([ans (rt-expr-opt-box-view as-sub na)])
                  (let ([rc2
                         (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
                           (if (= xn 0)
                               0
                               (let-view ([db (slice-at xs 0)])
                                 (with-view ([udfs db -> udfs])
                                   (let-view #:mut ([gs (array-slice grp-slots)]
                                                    [ks (array-slice kinds)]
                                                    [cs (array-slice acoll)]
                                                    [gcs (array-slice gcoll)])
                                     (let-view #:mut ([gsub (sub-slice gs 0 ng)])
                                       (handle
                                         (sql-volcano-group-finish! plan udfs c ords on limits prs pcn
                                           positions ng ans na gsub pars m-par colls enums has-en ks cs gcs)
                                         [(PlanExprKey ke) (rt-ref-id ke)]
                                         [(PlanHasUdf name n argc) (sql-function? udfs name n argc #f)])))))))])
                    (when (<= rc2 0) (return rc2))
                    (var [grp-ptrs : (Array RtExprRef 64) (array-repeat (rt-expr-ref-null) 64)])
                    (for-index ([g ng])
                      (let* ([sl (array-ref grp-slots g)]
                             [slu (if (>= sl 0) (zext u64 sl) pcn)])
                        (if (< slu pcn)
                            (let-view ([pr (slice-at prs slu)])
                              (with-view ([ex pr -> expr])
                                (let-view ([(es en) (optional-box-view ex)])
                                  (when (> en 0)
                                    (let-view ([e0 (slice-at es 0)]) (array-set! grp-ptrs g (rt-expr-ref e0)))))))
                            (with-view ([gb c -> group-by])
                              (let-view ([(gbs gbn) (boxed-slice-view gb)])
                                (when (< g gbn)
                                  (let-view ([gbi (slice-at gbs g)])
                                    (let-view ([(es en) (optional-box-view gbi)])
                                      (when (> en 0)
                                        (let-view ([e0 (slice-at es 0)]) (array-set! grp-ptrs g (rt-expr-ref e0))))))))))))
                    (let-view ([gp-all (array-slice grp-ptrs)]
                               [ks-all (array-slice kinds)] [ac-all (array-slice acoll)] [gc-all (array-slice gcoll)]
                               [(eis ein) (vec-slice emp-i)] [(eps epn) (vec-slice emp-pr)])
                      (let-view ([gp-sub (sub-slice gp-all 0 ng)]
                                 [ks-sub (sub-slice ks-all 0 na)]
                                 [ac-sub (sub-slice ac-all 0 na)]
                                 [gc-sub (sub-slice gc-all 0 ng)])
                        (let-view ([ges (rt-expr-opt-box-view gp-sub ng)]
                                   [eprs (rt-proj-cols-view eps epn)])
                          (let ([ok (with-view ([hx c -> having-expr])
                                      (handle
                                        (and (sql-plan-bind-agg! plan ges gc-sub ng ans ks-sub ac-sub na
                                                                 hx prs pcn pars m-par colls enums has-en)
                                             (sql-plan-bind-output! plan eprs epn eis ein (field c distinct)
                                                                    ords on (field limits limit) (field limits offset)
                                                                    pars m-par colls enums has-en))
                                        [(PlanExprKey ke) (rt-ref-id ke)]
                                        [(PlanHasUdf name n argc) (rt-vc-has-udf? dbh name n argc)]))])
                            (if ok 1 0)))))))))))))))

(define-fn (rt-vc-compile-stream! [env : (Mut RtExecEnv)]
                                  [s : (Ref SqlSelect)] [route : (Ref SqlPlanRoute)]
                                  [can-note : bool] [n-params : i32]
                                  [out-cols : (Mut SqlResultColumns)]
                                  [out-stream : (Mut (OptionalBox (SqlStream RtVal)))]
                                  [out-lo : (Mut i32)] [out-hi : (Mut i32)]
                                  [out-noted : (Mut bool)]) -> i32
  #:effects (RtExecSubq)
  (mut-set! out-noted #f)
  (let* ([dbh (field env db-handle)]
         [cat-opt (rt-env-cat-clone env)]
         [pars-sh (shared-clone (field env params))]
         [has-en (rt-opt-cat-has-enums? cat-opt)]
         [def-e (rt-dummy-expr)]
         [emp-cl (sql-collations)]
         [emp-en (sql-enums-new)]
         [emp-ix (sql-schema-indexes-new)]
         [emp-i  (vec-new #:types (i32))]
         [eb     (bytes-empty)]
         [null-cs (cstring-null)])
    (var [plan : SqlPlan (sql-plan-new)])
    (var [projs : (Vec (OptionalBox RtBoundProj)) (vec-new #:types ((OptionalBox RtBoundProj)))])
    (var [terms : (Vec RtExprRef) (vec-new #:types (RtExprRef))])
    (var [tbl-tms : (Vec OptTableMeta) (vec-new #:types (OptTableMeta))])
    (var [j-tms : (Vec OptTableMeta) (vec-new #:types (OptTableMeta))])
    (var [j-tids : (Array i32 64) (array-repeat (trunc i32 0) 64)])
    (var [j-masks : (Array u64 64) (array-repeat (zext u64 0) 64)])
    (var [j-sources : (Array RtPlanSourceRaw 64) (array-repeat (rt-plan-source-empty) 64)])
    (var [j-subq-cols : (Vec SqlResultColumns) (vec-new #:types (SqlResultColumns))])
    (var [j-subq-rows : (Vec SqlResultRows) (vec-new #:types (SqlResultRows))])
    (var [range-tok : u64 0])
    (let-view ([pv (shared-deref pars-sh)]
               [colls (rt-opt-colls-view dbh emp-cl)]
               [enums (rt-opt-enums-view cat-opt emp-en)]
               [indexes (rt-opt-indexes-view cat-opt emp-ix)])
      (let-view ([(pars m-par) (vec-slice pv)])
        (let* ([sdb-b (field env single-db-bound)]
               [al-h (field env allow-hoist)]
               [rc
               (handle
                 (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
                   (if (= xn 0)
                       0
                       (let-view ([db (slice-at xs 0)])
                         (with-view ([udfs db -> udfs])
                           (sql-vc-compile-stream! udfs plan s route def-e pars m-par colls enums has-en
                                                   sdb-b al-h range-tok)))))
                 [(PlanExprKey ke) (rt-ref-id ke)]
                 [(PlanHasUdf name n argc) (rt-vc-has-udf? dbh name n argc)]
                 [(VCompoundSrcWidth br src)
                  (with-view ([cs s -> cores])
                    (let-view ([(cxs cn) (boxed-slice-view cs)])
                      (if (>= br cn)
                          -1
                          (let-view ([bc (slice-at cxs br)])
                            (with-view ([fr bc -> from])
                              (let-view ([(fs fn) (boxed-slice-view fr)])
                                (if (>= src fn)
                                    -1
                                    (let-view ([fi (slice-at fs src)])
                                      (if (cstring-null? (field fi table-name))
                                          -1
                                          (let ([is-cte (let-view ([(tn tnl) (cstring-view (field fi table-name))])
                                                          (rt-opt-rs-some? (rt-cte-lookup env tn tnl)))])
                                            (if is-cte
                                                -1
                                                (let ([tmo (if (or (not (cstring-null? (field fi schema-name)))
                                                                   (rt-conn-has-extra-dbs? dbh))
                                                               (let ([has-sc (not (cstring-null? (field fi schema-name)))])
                                                                 (var [rr : RtResolvedObj (rt-resolved-none 0)])
                                                                 (let-view ([(ss sn) (rt-opt-cstr-view has-sc (field fi schema-name) eb)]
                                                                            [(tn tnl) (cstring-view (field fi table-name))]
                                                                            [(xs2 xn2) (rt-handle-mut-view #:types (RtConn) dbh)])
                                                                   (when (> xn2 0)
                                                                     (let-view #:mut ([dbm (slice-at xs2 0)])
                                                                       (set! rr (rt-db-resolve-table! dbm has-sc ss sn tn tnl)))))
                                                                 (if (> (field rr kind) 0) (with-view ([t rr -> tm]) (rt-opt-tm-clone t)) (TmNone)))
                                                               (match (rt-opt-cat-clone cat-opt)
                                                                 [(CatSome csh)
                                                                  (let-view ([cat (shared-deref csh)] [(tn tnl) (cstring-view (field fi table-name))])
                                                                    (rt-catalog-find-table cat tn tnl))]
                                                                 [(CatNone) (TmNone)]))])
                                                  (match tmo
                                                    [(TmSome tsh) (let-view ([tm (shared-deref tsh)])
                                                                    (with-view ([ow tm -> owner]) (field (field ow layout) ncols)))]
                                                    [(TmNone) -1])))))))))))))]
                 [(VcSetError code msg n) (rt-exec-set-error-slice! env code msg n)]
                 [(VcCheckPageErr) (rt-exec-check-page-err! env)]
                 [(VcClearErr) (rt-exec-clear-error! env)]
                 [(VcGetErr) (field env err)]
                 [(VcEvalOuterExpr e ov) (rt-eval-expr-outer! env e ov) (field env err)]
                 [(VcResolveTable fi ci as otok otid orich owor onc)
                  (let ([tmo (rt-volcano-base-table env cat-opt fi ci as)])
                    (match tmo
                      [(TmNone) #f]
                      [(TmSome tsh)
                       (let-view ([tm (shared-deref tsh)])
                         (mut-set! otid (field tm table-id))
                         (with-view ([ow tm -> owner])
                           (mut-set! orich (field ow has-rich-cols))
                           (mut-set! owor (!= (field (field ow layout) without-rowid) 0))
                           (mut-set! onc (field (field ow layout) ncols))))
                       (vec-push! tbl-tms (TmSome tsh))
                       (mut-set! otok (vec-len tbl-tms))
                       #t]))]
                 [(VcBuildTableCols tok fi oc)
                  (when (> tok 0)
                    (let ([idx (- tok 1)])
                      (let ([tmo (let-view ([(ts tn) (vec-slice tbl-tms)])
                                   (if (< idx tn) (let-view ([t (slice-at ts idx)]) (rt-opt-tm-clone t)) (TmNone)))])
                        (match tmo
                          [(TmSome tsh)
                           (let-view ([tm (shared-deref tsh)])
                             (with-view ([ow tm -> owner] [al fi -> alias])
                               (sql-vc-build-table-cols! ow al colls oc)))]
                          [(TmNone) (void)]))))]
                 [(VcBindProj c cols hr dir otok on)
                  (var [bp : RtBoundProj (rt-bound-proj-empty)])
                  (let ([brc (with-view ([cv cols -> values] [its c -> items])
                               (let-view ([(cds cdn) (boxed-slice-view cv)] [(is in) (boxed-slice-view its)])
                                 (rt-bind-projection! env cds cdn hr is in #t dir #t bp)))])
                    (cond
                      [(<= brc 0) brc]
                      [else
                       (let ([slot (+ (vec-len projs) 1)])
                         (vec-push! projs (box-present bp))
                         (mut-set! otok slot)
                         (mut-set! on brc)
                         1)]))]
                 [(VcFreeProj tok)
                  (when (> tok 0)
                    (let ([idx (- tok 1)])
                      (let-view #:mut ([(ps pn) (vec-mut-slice projs)])
                        (when (< idx pn) (slice-set! ps idx (box-empty #:types (RtBoundProj)))))))]
                 [(VcProjMask tok fi ptok)
                  (if (or (= tok 0) (= ptok 0))
                      0
                      (let ([ti (- tok 1)] [pi (- ptok 1)])
                        (let ([tmo (let-view ([(ts tn) (vec-slice tbl-tms)])
                                     (if (< ti tn) (let-view ([t (slice-at ts ti)]) (rt-opt-tm-clone t)) (TmNone)))])
                          (match tmo
                            [(TmNone) #xffffffffffffffff]
                            [(TmSome tsh)
                             (let-view ([tm (shared-deref tsh)] [(ps pn) (vec-slice projs)])
                               (if (>= pi pn)
                                   #xffffffffffffffff
                                   (let-view ([pb (slice-at ps pi)])
                                     (let-view ([(bs bn) (optional-box-view pb)])
                                       (if (= bn 0)
                                           0
                                           (let-view ([bp (slice-at bs 0)])
                                             (with-view ([cv bp -> cols] [ow tm -> owner])
                                               (let-view ([(cs cn) (vec-slice cv)])
                                                 (if (= cn 0)
                                                     0
                                                     (let ([lbl (rt-table-label-cstr ow (field fi alias))])
                                                       (let-view ([prs (rt-proj-cols-view cs cn)])
                                                         (handle (sql-projection-mask ow lbl prs cn)
                                                           [(PlanHoisted ch) (rt-plan-hoisted? env ch)]))))))))))))]))))]
                 [(VcExprMask tok fi e mask)
                  (if (= tok 0)
                      #f
                      (let ([ti (- tok 1)])
                        (let ([tmo (let-view ([(ts tn) (vec-slice tbl-tms)])
                                     (if (< ti tn) (let-view ([t (slice-at ts ti)]) (rt-opt-tm-clone t)) (TmNone)))])
                          (match tmo
                            [(TmNone) #f]
                            [(TmSome tsh)
                             (let-view ([tm (shared-deref tsh)])
                               (with-view ([ow tm -> owner])
                                 (let ([lbl (rt-table-label-cstr ow (field fi alias))])
                                   (handle (sql-expression-mask! ow lbl e mask)
                                     [(PlanHoisted ch) (rt-plan-hoisted? env ch)]))))]))))]
                 [(VcProjOrderOk ord on ptok)
                  (cond
                    [(= on 0) #t]
                    [(= ptok 0) #f]
                    [else
                     (let ([pi (- ptok 1)])
                       (let-view ([(ps pn) (vec-slice projs)])
                         (if (>= pi pn)
                             #f
                             (let-view ([pb (slice-at ps pi)])
                               (let-view ([(bs bn) (optional-box-view pb)])
                                 (if (= bn 0)
                                     #f
                                     (let-view ([bp (slice-at bs 0)])
                                       (with-view ([cv bp -> cols])
                                         (let-view ([(cs cn) (vec-slice cv)])
                                           (and (> cn 0)
                                                (let-view ([prs (rt-proj-cols-view cs cn)])
                                                  (sql-projected-order? ord on prs cn))))))))))))])]
                 [(VcBindOutput p2 ptok dist ord on lim off)
                  (if (= ptok 0)
                      (let ([ep (vec-new #:types (RtProjColRaw))])
                        (let-view ([(cs cn) (vec-slice ep)] [(ds dn) (vec-slice emp-i)])
                          (let-view ([prs (rt-proj-cols-view cs cn)])
                            (handle
                              (sql-plan-bind-output! p2 prs cn ds dn dist ord on lim off pars m-par colls enums has-en)
                              [(PlanExprKey ke) (rt-ref-id ke)]
                              [(PlanHasUdf name n argc) (rt-vc-has-udf? dbh name n argc)]))))
                      (let ([pi (- ptok 1)])
                        (let-view ([(ps pn) (vec-slice projs)])
                          (if (>= pi pn)
                              #f
                              (let-view ([pb (slice-at ps pi)])
                                (let-view ([(bs bn) (optional-box-view pb)])
                                  (if (= bn 0)
                                      #f
                                      (let-view ([bp (slice-at bs 0)])
                                        (with-view ([cv bp -> cols] [dv bp -> direct])
                                          (let-view ([(cs cn) (vec-slice cv)] [(ds dn) (vec-slice dv)])
                                            (let-view ([prs (rt-proj-cols-view cs cn)])
                                              (handle
                                                (sql-plan-bind-output! p2 prs cn ds dn dist ord on lim off pars m-par colls enums has-en)
                                                [(PlanExprKey ke) (rt-ref-id ke)]
                                                [(PlanHasUdf name n argc) (rt-vc-has-udf? dbh name n argc)]))))))))))))]
                 [(VcPreHoist p2 e cols hr)
                  ;; An error may belong to an operand that no row needs.
                  (cond [(rt-plan-subqueries! env cat-opt p2 e cols hr) 0]
                        [(< (rt-volcano-decline! env) 0) -1]
                        [else 1])]
                 [(VcTryLooseSkip p2 c ord on lims)
                  (var [ltm-opt : OptTableMeta (TmNone)])
                  (var [lp : SqlLoosePlanOut
                         (SqlLoosePlanOut #f -1 -1 #f 0 0
                           (SqlLooseProjection 0 0 0))])
                  (if (not (rt-plan-loose-index-skip-scan! env c ord on ltm-opt lp))
                      0
                      (if (not (field lims active))
                          1
                          (if (and (not (field lp reverse-output))
                                   (= (field (field lp projection) width) 1)
                                   (sql-loose-column? (field lp projection) 1))
                              (match ltm-opt
                                [(TmNone) 0]
                                [(TmSome tsh)
                                 (let ([emp-im (sql-index-empty)])
                                   (let-view ([tm (shared-deref tsh)]
                                              [(im im-ok) (rt-cat-index-view cat-opt (field lp slot) emp-im)])
                                     (if (not im-ok)
                                         1
                                         (with-view ([ow tm -> owner])
                                           (let ([cid (if (!= (field (field ow layout) without-rowid) 0)
                                                          (sql-table-clustered-idx indexes ow)
                                                          -1)])
                                             (let ([ok (handle
                                                         (sql-volcano-emit-loose-skip! p2 ow (field tm table-id) (field ow has-rich-cols)
                                                                                       cid im (field lp col-ci) c lims pars m-par colls enums has-en)
                                                         [(PlanExprKey ke) (rt-ref-id ke)]
                                                         [(PlanHasUdf name n argc) (rt-vc-has-udf? dbh name n argc)])])
                                               (if ok 2 1)))))))])
                              0)))]
                 [(VcTryOrderedOffset p2 c ord on hl le ho oe lims odecl)
                  (var [dummy-rs : RtResultSet (rt-result-set-empty)])
                  (var [dummy-app : bool #f])
                  (var [dummy-id : i32 0])
                  (var [dummy-er : SqlResultRows (rt-empty-rows)])
                  (rt-plan-ordered-offset-scan! env c ord on hl le ho oe #t lims 1
                                                dummy-rs dummy-app p2 odecl dummy-id dummy-er)]
                 [(VcTermReset) (vec-clear! terms)]
                 [(VcTermPush e) (vec-push! terms (rt-expr-ref e)) (vec-len terms)]
                 [(VcTrySingleOrderScan p2 tok fi ptok ord on cmask hlim off askip ousk odecl)
                  (mut-set! ousk #f)
                  (if (or (= tok 0) (= ptok 0) (= on 0) (> on 16))
                      0
                      (let ([ti (- tok 1)] [pi (- ptok 1)])
                        (let ([tmo (let-view ([(ts tn) (vec-slice tbl-tms)])
                                     (if (< ti tn) (let-view ([t (slice-at ts ti)]) (rt-opt-tm-clone t)) (TmNone)))])
                          (match tmo
                            [(TmNone) 0]
                            [(TmSome tsh)
                             (var [keys : SqlScanOrder (SqlScanOrder (array-repeat 0 16) (array-repeat #f 16) (array-repeat (trunc u8 0) 16) 0 #f)])
                             (let ([bok (let-view ([tm (shared-deref tsh)] [(ps pn) (vec-slice projs)])
                                          (and (< pi pn)
                                               (let-view ([pb (slice-at ps pi)])
                                                 (let-view ([(bs bn) (optional-box-view pb)])
                                                   (and (> bn 0)
                                                        (let-view ([bp (slice-at bs 0)])
                                                          (with-view ([cv bp -> cols] [ow tm -> owner])
                                                            (let-view ([(cs cn) (vec-slice cv)])
                                                              (and (> cn 0)
                                                                   (let ([lbl (rt-table-label-cstr ow (field fi alias))])
                                                                     (let-view ([prs (rt-proj-cols-view cs cn)])
                                                                       (handle (sql-scan-order! ow lbl colls prs cn ord on #f -1 keys)
                                                                         [(ScanShadow _s _e) #f]))))))))))))])
                               (if (not bok)
                                   0
                                   (let-view ([tm (shared-deref tsh)] [(tvs tvn) (vec-slice terms)])
                                     (rt-vc-open-ordered! env p2 tm fi tvs tvn keys cmask hlim off askip ousk odecl))))]))))]
                 [(VcOpenBaseScan p2 tok fi nt bmask toff ousk odecl orng)
                  (if (= tok 0)
                      0
                      (let ([ti (- tok 1)])
                        (let ([tmo (let-view ([(ts tn) (vec-slice tbl-tms)])
                                     (if (< ti tn) (let-view ([t (slice-at ts ti)]) (rt-opt-tm-clone t)) (TmNone)))])
                          (match tmo
                            [(TmNone) 0]
                            [(TmSome tsh)
                             (let-view ([tm (shared-deref tsh)] [(tvs tvn) (vec-slice terms)])
                               (let ([take (min nt tvn)])
                                 (let-view ([tsub (sub-slice tvs 0 take)])
                                   (rt-vc-open-base! env p2 tm fi tsub take bmask toff ousk odecl orng))))]))))]
                 [(VcExecSubq subq hal al oc orw)
                  (var [rs : RtResultSet (rt-result-set-empty)])
                  (let ([saved-esl (field env early-stop-limit)])
                    (set-field! env early-stop-limit 0)
                    (var [no-pipe : (OptionalBox SqlPipeline) (box-empty #:types (SqlPipeline))])
                    (let ([rc2 (rt-exec-select-stmt-with-cache! env subq no-pipe rs)])
                      (set-field! env early-stop-limit saved-esl)
                      (if (or (!= rc2 RT_SQLITE_OK) (!= (field env err) RT_SQLITE_OK))
                          -1
                          (begin
                            (when (and hal (not (cstring-null? al)))
                              (with-view #:mut ([rc-c rs -> cols])
                                (with-view #:mut ([rcv rc-c -> values])
                                  (let-view #:mut ([(cs cn) (boxed-slice-mut-view rcv)])
                                    (let-view ([(as an) (cstring-view al)])
                                      (sql-columns-qualify! cs cn as an #f))))))
                            (mut-set! oc (replace-field! rs cols (rt-empty-cols)))
                            (mut-set! orw (replace-field! rs rows (rt-empty-rows)))
                            RT_SQLITE_OK))))]
                 [(VcMaterializeCore p2 core)
                  (with-view #:mut ([ex env -> exec-cache])
                    (let-view ([(xs xn) (optional-box-mut-view ex)])
                      (when (> xn 0) (let-view #:mut ([c (slice-at xs 0)]) (sql-hoist-links-clear! c)))))
                  (var [rs : RtResultSet (rt-result-set-empty)])
                  (var [dla : bool #f])
                  (let ([emp-t (vec-new #:types (SqlTerm))])
                    (let ([rc2 (let-view ([(et etn) (vec-slice emp-t)])
                                 (rt-exec-select-core! env core et etn #f def-e #f def-e rs dla))])
                      (if (or (!= rc2 RT_SQLITE_OK) (!= (field env err) RT_SQLITE_OK))
                          -1
                          (let ([ok (with-view ([cc rs -> cols])
                                      (with-view ([cv cc -> values])
                                        (let-view ([(cds cdn) (boxed-slice-view cv)])
                                          (with-view #:mut ([rr rs -> rows])
                                            (sql-plan-values-rows! p2 rr cds cdn #f)))))])
                            (if ok 1 0)))))]
                 [(VcJoinReset nf)
                  (vec-clear! j-tms)
                  (vec-clear! j-subq-cols)
                  (vec-clear! j-subq-rows)
                  (for-index ([i (min nf 64)])
                    (vec-push! j-tms (TmNone))
                    (array-set! j-tids i 0)
                    (array-set! j-masks i 0)
                    (array-set! j-sources i (rt-plan-source-empty))
                    (vec-push! j-subq-cols (rt-empty-cols))
                    (vec-push! j-subq-rows (rt-empty-rows)))]
                 [(VcJoinSetBase i tok tid fi)
                  (when (and (< i 64) (> tok 0))
                    (let ([ti (- tok 1)])
                      (let ([tmo (let-view ([(ts tn) (vec-slice tbl-tms)])
                                   (if (< ti tn) (let-view ([t (slice-at ts ti)]) (rt-opt-tm-clone t)) (TmNone)))])
                        (match tmo
                          [(TmNone) (void)]
                          [(TmSome tsh)
                           (let-view ([tm (shared-deref tsh)])
                             (with-view ([ow tm -> owner] [al fi -> alias])
                               (array-set! j-sources i (rt-plan-source-from-table ow al))))
                           (let-view #:mut ([(js jn) (vec-mut-slice j-tms)])
                             (when (< i jn) (slice-set! js i (TmSome tsh))))
                           (array-set! j-tids i tid)]))))]
                 [(VcJoinSetSubq i fi sc sr)
                  (when (< i 64)
                    (let-view #:mut ([(cs cn) (vec-mut-slice j-subq-cols)] [(rs rn) (vec-mut-slice j-subq-rows)])
                      (when (and (< i cn) (< i rn))
                        (let ([sc-m (replace-field! sc values (vec-into-boxed-slice (vec-new #:types (SqlResultColumn))))]
                              [sr-m (replace-field! sr rows (vec-new #:types (SqlResultRow)))])
                          (slice-set! cs i (SqlResultColumns sc-m))
                          (slice-set! rs i (SqlResultRows sr-m)))))
                    (let-view ([(cs cn) (vec-slice j-subq-cols)])
                      (when (< i cn)
                        (let-view ([sc2 (slice-at cs i)])
                          (with-view ([al fi -> alias])
                            (array-set! j-sources i (rt-plan-source-from-cols sc2 al)))))))]
                 [(VcJoinBuildCols c nf merged oc onc)
                  (let ([nf2 (min nf 64)])
                    (let-view ([js (array-slice j-sources)])
                      (let-view ([jsub (sub-slice js 0 nf2)])
                        (let-view ([srcs (rt-plan-sources-view jsub nf2)])
                          (sql-volcano-build-canonical-join-cols! c srcs nf2 merged colls oc onc)))))]
                 [(VcJoinMasks c ord on nf merged)
                  (let ([nf2 (min nf 64)])
                    (for-index ([i nf2]) (array-set! j-masks i 0))
                    (var [all : bool merged])
                    (let-view ([js (array-slice j-sources)])
                      (let-view ([jsub (sub-slice js 0 nf2)])
                        (let-view ([srcs (rt-plan-sources-view jsub nf2)])
                          (let-view #:mut ([ms-all (array-slice j-masks)])
                            (let-view #:mut ([ms (sub-slice ms-all 0 nf2)])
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
                                                    (unless (handle (sql-source-mask! srcs nf2 e0 ms)
                                                              [(PlanHoisted ch) (rt-plan-hoisted? env ch)])
                                                      (set! all #t))))))))))))
                              (when (not all)
                                (with-view ([we c -> where-expr])
                                  (let-view ([(es en) (optional-box-view we)])
                                    (when (> en 0)
                                      (let-view ([e0 (slice-at es 0)])
                                        (unless (handle (sql-source-mask! srcs nf2 e0 ms)
                                                  [(PlanHoisted ch) (rt-plan-hoisted? env ch)])
                                          (set! all #t)))))))
                              (with-view ([fr c -> from])
                                (let-view ([(fs fn) (boxed-slice-view fr)])
                                  (for-index ([i fn])
                                    (when (and (> i 0) (not all))
                                      (let-view ([fi (slice-at fs i)])
                                        (with-view ([oe fi -> on-expr])
                                          (let-view ([(es en) (optional-box-view oe)])
                                            (when (> en 0)
                                              (let-view ([e0 (slice-at es 0)])
                                                (unless (handle (sql-source-mask! srcs nf2 e0 ms)
                                                          [(PlanHoisted ch) (rt-plan-hoisted? env ch)])
                                                  (set! all #t)))))))))))
                              (for-index ([i on])
                                (when (not all)
                                  (let-view ([oi (slice-at ord i)])
                                    (with-view ([ex oi -> expr])
                                      (let-view ([(es en) (optional-box-view ex)])
                                        (when (> en 0)
                                          (let-view ([e0 (slice-at es 0)])
                                            (unless (handle (sql-source-mask! srcs nf2 e0 ms)
                                                      [(PlanHoisted ch) (rt-plan-hoisted? env ch)])
                                              (set! all #t)))))))))
                              (with-view ([gb c -> group-by])
                                (let-view ([(gs ng) (boxed-slice-view gb)])
                                  (for-index ([g ng])
                                    (when (not all)
                                      (let-view ([geb (slice-at gs g)])
                                        (let-view ([(es en) (optional-box-view geb)])
                                          (when (> en 0)
                                            (let-view ([e0 (slice-at es 0)])
                                              (unless (handle (sql-source-mask! srcs nf2 e0 ms)
                                                        [(PlanHoisted ch) (rt-plan-hoisted? env ch)])
                                                (set! all #t))))))))))
                              (when (not all)
                                (with-view ([he c -> having-expr])
                                  (let-view ([(es en) (optional-box-view he)])
                                    (when (> en 0)
                                      (let-view ([e0 (slice-at es 0)])
                                        (unless (handle (sql-source-mask! srcs nf2 e0 ms)
                                                  [(PlanHoisted ch) (rt-plan-hoisted? env ch)])
                                          (set! all #t))))))))))))
                    (when all (for-index ([i nf2]) (array-set! j-masks i #xffffffffffffffff))))]
                 [(VcJoinRunStream p2 c shape inputs nf np tn ord on lims odecl orng)
                  (let ([nf2 (min nf 64)])
                    (let-view ([tia (array-slice j-tids)] [mka (array-slice j-masks)] [jsa (array-slice j-sources)])
                      (let-view ([tis (sub-slice tia 0 nf2)] [mks (sub-slice mka 0 nf2)] [ins (sub-slice inputs 0 nf2)] [jss (sub-slice jsa 0 nf2)])
                        (rt-vc-join-run-stream! env p2 cat-opt c shape ins nf2 np tn ord on lims
                                                terms j-tms tis mks jss j-subq-cols j-subq-rows odecl orng))))]
                 [(VcJoinEmpty p2 c nf oc onc)
                  (let ([nf2 (min nf 64)])
                    (let-view ([js (array-slice j-sources)])
                      (let-view ([jsub (sub-slice js 0 nf2)])
                        (let-view ([srcs (rt-plan-sources-view jsub nf2)])
                          (sql-volcano-empty-join! p2 c srcs nf2 colls oc onc)))))]
                 [(VcProjectJoin p2 c ord on lim off)
                  (var [bp : RtBoundProj (rt-bound-proj-empty)])
                  (let ([brc (let-view ([(cds cdn) (sql-plan-node-cols p2 0)])
                               (with-view ([its c -> items])
                                 (let-view ([(is in) (boxed-slice-view its)])
                                   (rt-bind-projection! env cds cdn #f is in #t #t #t bp))))])
                    (cond
                      [(<= brc 0) brc]
                      [else
                       (with-view ([cv bp -> cols] [dv bp -> direct])
                         (let-view ([(cs cn) (vec-slice cv)] [(ds dn) (vec-slice dv)])
                           (let-view ([prs (rt-proj-cols-view cs cn)])
                             (let ([ok (handle
                                         (sql-plan-bind-output! p2 prs cn ds dn (field c distinct) ord on lim off pars m-par colls enums has-en)
                                         [(PlanExprKey ke) (rt-ref-id ke)]
                                         [(PlanHasUdf name n argc) (rt-vc-has-udf? dbh name n argc)])])
                               (if ok 1 0)))))]))]
                 [(VcJoinCleanup)
                  (vec-clear! j-tms)
                  (vec-clear! j-subq-cols)
                  (vec-clear! j-subq-rows)]
                 [(VcGroupLoose c ord on)
                  (var [ltm : OptTableMeta (TmNone)])
                  (var [lp : SqlLoosePlanOut
                         (SqlLoosePlanOut #f -1 -1 #f 0 0
                           (SqlLooseProjection 0 0 0))])
                  (rt-plan-loose-index-skip-scan! env c ord on ltm lp)]
                 [(VcGroupFinish p2 c ord on lims ptok pos ng)
                  (if (= ptok 0)
                      0
                      (let ([pi (- ptok 1)])
                        (let-view ([(ps pn) (vec-slice projs)])
                          (if (>= pi pn)
                              0
                              (let-view ([pb (slice-at ps pi)])
                                (let-view ([(bs bn) (optional-box-view pb)])
                                  (if (= bn 0)
                                      0
                                      (let-view ([bp (slice-at bs 0)])
                                        (rt-vc-group-finish! dbh p2 cat-opt pars-sh c ord on lims bp pos ng)))))))))])])
          (when (<= rc 0) (return rc))
          (let ([width (sql-plan-node-width plan 0)])
            (var [cols : SqlResultColumns (rt-empty-cols)])
            (when (or (< width 0) (not (sql-plan-take-top-schema! plan cols)))
              (return 0))
            (var [ok : bool #f])
            (var [st : (SqlStream RtVal) (sql-stream-new #:types (RtVal) (sql-plan-finish! plan width ok))])
            (unless ok (return 0))
            (when (and can-note (!= range-tok 0))
              (let ([re-ref (rt-expr-ref-from-id range-tok)])
                (let-view ([(res ren) (rt-expr-ref-view re-ref)])
                  (when (> ren 0)
                    (let-view ([re (slice-at res 0)])
                      (let ([noted (rt-env-with-tx-ref env
                                     (lambda ([tx : (Ref TxState)])
                                       (sql-volcano-note-range! st tx s re n-params out-lo out-hi))
                                     #f)])
                        (when noted (mut-set! out-noted #t))))))))
            (mut-set! out-cols cols)
            (mut-set! out-stream (box-present st))
            1))))))

(define-fn (rt-volcano-rebind-range! [vp : (Mut RtVolcanoPlan)] [db : (Mut RtConn)]
                                     [params : (Ref (SqlParameters RtVal))]) -> i32
  (when (or (field vp owns-tx)
            (!= (field db cursor-epoch) (field vp cursor-epoch))
            (with-view ([tc db -> tx-cat]) (match tc [(CatSome _) #t] [(CatNone) #f]))
            (with-view ([tb db -> temp-db]) (not (box-empty? tb)))
            (with-view ([att db -> attached]) (> (vec-len att) 0))
            (<= (field vp bound-lo) 0)
            (<= (field vp bound-hi) 0)
            (with-view ([st vp -> stream]) (box-empty? st)))
    (return 0))
  (let ([cur-tx-id (with-view ([t db -> tx])
                     (let-view ([(ts tn) (optional-box-view t)])
                       (if (> tn 0) (let-view ([tx (slice-at ts 0)]) (rt-ref-id tx)) 0)))]
        [cur-cat-id (with-view ([cc db -> cached-cat])
                      (match cc [(CatSome sh) (let-view ([c (shared-deref sh)]) (rt-ref-id c))] [(CatNone) 0]))]
        [vp-cat-id (with-view ([vc vp -> cat])
                     (match vc [(CatSome sh) (let-view ([c (shared-deref sh)]) (rt-ref-id c))] [(CatNone) 0]))])
    (when (or (= cur-tx-id 0) (!= cur-tx-id (field vp tx-id)) (= cur-cat-id 0) (!= cur-cat-id vp-cat-id))
      (return 0)))
  (let ([lo0 (field vp bound-lo)]
        [hi0 (field vp bound-hi)])
    (when (or (<= lo0 0) (<= hi0 0)) (return 0))
    (let ([lo-i (zext u64 (- lo0 1))]
          [hi-i (zext u64 (- hi0 1))])
    (var [rc : i32 -1])
    (with-view ([pvs params -> values])
      (let-view ([(vs vn) (boxed-slice-view pvs)])
        (when (and (< lo-i vn) (< hi-i vn))
          (let-view ([lv (slice-at vs lo-i)] [hv (slice-at vs hi-i)])
            (let-view ([lc (rt-val-as-cell-view lv)] [hc (rt-val-as-cell-view hv)])
              (let-view ([(ls nl) (sql-cell-bytes lc)] [(hs nh) (sql-cell-bytes hc)])
                (with-view #:mut ([stb vp -> stream] [txb db -> tx])
                  (let-view ([(sts stn) (optional-box-mut-view stb)]
                             [(txs txn) (optional-box-mut-view txb)])
                    (when (and (> stn 0) (> txn 0))
                      (let-view #:mut ([st (slice-at sts 0)] [tx (slice-at txs 0)])
                        (set! rc (sql-stream-rebind! st tx
                                   (field lc tag) (field lc i) (field lc f) ls nl
                                   (field hc tag) (field hc i) (field hc f) hs nh))))))))))))
    (when (< rc 0) (return 0))
    (when (> rc 0)
      (rt-db-set-error-cstr! db rc (sql-lib-errstr rc))
      (return -1))
    (set-field! vp active #t)
    (set-field! vp exhausted #f)
    (set-field! vp has-cur-row #f)
    (set-field! vp live-buffered-rows 0)
    1)))

;; Leave the statement to the general executor, which will find the same
;; error if the query does need the value that caused it.
(define-fn (rt-volcano-decline! [env : (Mut RtExecEnv)]) -> i32
  (when (= (field env err) RT_SQLITE_INTERRUPT) (return -1))
  (rt-exec-clear-error! env)
  (ignore (sqlite_io_take_page_err))
  0)

(define-fn (rt-volcano-build-ctes! [env : (Mut RtExecEnv)] [s : (Ref SqlSelect)]) -> bool
  #:effects (RtExecSubq)
  (var [inc : bool #f])
  (let ([none (cstring-null)])
    (and (= (rt-cte-build-scope! env s #f none -1 inc) RT_SQLITE_OK) (not inc))))

(define-fn (rt-volcano-try-open-select! [p : (Mut RtStmt)]) -> i32
  (let ([dbh (field p db-handle)])
    (when (= dbh 0) (return 0))
    ;; Check AST presence & SELECT
    (let ([has-sel (with-view ([ab p -> ast])
                     (let-view ([(as an) (optional-box-view ab)])
                       (and (> an 0)
                            (let-view ([st (slice-at as 0)])
                              (with-view ([sb st -> select]) (not (box-empty? sb)))))))])
      (when (not has-sel) (return 0)))
    (when (field (field p volcano) active)
      (set-field! p cur-vals-ptr (rt-null-ptr))
      (set-field! p cur-vals-len 0)
      (with-view #:mut ([vp p -> volcano]) (rt-volcano-plan-close! vp)))
    ;; Try fast range rebind on cached exhausted cursor
    (when (and (field (field p volcano) exhausted) (> (field (field p volcano) bound-lo) 0))
      (var [rebind-rc : i32 0])
      (with-view #:mut ([vp p -> volcano])
        (with-view ([pars p -> parameters])
          (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
            (when (> xn 0)
              (let-view #:mut ([db (slice-at xs 0)])
                (set! rebind-rc (rt-volcano-rebind-range! vp db pars)))))))
      (when (> rebind-rc 0) (return 1))
      (set-field! p cur-vals-ptr (rt-null-ptr))
      (set-field! p cur-vals-len 0)
      (with-view #:mut ([vp p -> volcano]) (rt-volcano-plan-close! vp))
      (with-view #:mut ([rs p -> rs]) (rt-result-set-clear! rs))
      (when (< rebind-rc 0) (return -1)))
    ;; Bail out on extra DBs / missing sdb / CTEs read as tables / literal LIMIT 0 / ineligible route
    (when (rt-conn-has-extra-dbs? dbh) (return 0))
    (var [route : SqlPlanRoute (SqlPlanRoute #f #f #f #f #f #f #f)])
    (var [route-ok : bool #f])
    (var [is-compound : bool #f])
    (var [ctes : i32 1])
    (var [sdb-opt : OptSharedDb (SdbNone)])
    (var [cat-opt : OptCatalogSnap (CatNone)])
    (var [db-has-tx : bool #f])
    (var [db-has-tx-cat : bool #f])
    (var [db-tx-id : u64 0])
    (var [db-cursor-epoch : u64 0])
    (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
      (when (= xn 0) (return 0))
      (let-view #:mut ([db (slice-at xs 0)])
        (let ([has-sdb (with-view ([s db -> sdb] [ms db -> main-sdb])
                         (or (match s [(SdbSome _) #t] [(SdbNone) #f])
                             (match ms [(SdbSome _) #t] [(SdbNone) #f])))])
          (when (not has-sdb) (return 0))
          (with-view ([ab p -> ast])
            (let-view ([(as an) (optional-box-view ab)])
              (when (> an 0)
                (let-view ([st (slice-at as 0)])
                  (with-view ([sb st -> select])
                    (let-view ([(ss sn) (optional-box-view sb)])
                      (when (> sn 0)
                        (let-view ([s (slice-at ss 0)])
                          (when (> (boxed-slice-len (field s ctes)) 0) (set! ctes (sql-volcano-ctes s)))
                          (let ([lim-zero (with-view ([lb s -> limit-expr])
                                            (let-view ([(ls ln) (optional-box-view lb)])
                                              (and (> ln 0)
                                                   (let-view ([le (slice-at ls 0)])
                                                     (and (= (field le kind) EXPR_LIT)
                                                          (= (field (field le lit) tag) SQLITE_INTEGER)
                                                          (= (field (field le lit) i) 0))))))])
                            (when (and (> ctes 0) (not lim-zero))
                              (with-view ([cs s -> cores] [ob s -> order-by] [udfs db -> udfs])
                                (let-view ([(cxs cn) (boxed-slice-view cs)] [(obs on) (boxed-slice-view ob)])
                                  (when (> cn 0)
                                    (set! is-compound (> cn 1))
                                    (let-view ([c0 (slice-at cxs 0)])
                                      (set! route-ok
                                        (sql-volcano-select-route! udfs cxs cn c0 obs on
                                          (with-view ([lb s -> limit-expr]) (not (box-empty? lb)))
                                          (with-view ([ofb s -> offset-expr]) (not (box-empty? ofb)))
                                          is-compound route))))))))))))))))
          (when (not route-ok)
            (when (field route ungrouped) (set-field! p ungrouped-agg #t))
            (return 0))
          ;; Sync CoW if needed when not in explicit tx
          (set! db-has-tx (with-view ([t db -> tx]) (not (box-empty? t))))
          (when (not db-has-tx)
            (with-view ([s db -> sdb] [ms db -> main-sdb])
              (match s
                [(SdbSome ssh)
                 (let-view ([sdb (shared-deref ssh)])
                   (when (field sdb is-cow) (rt-sdb-sync-cow-if-needed! sdb)))]
                [(SdbNone)
                 (match ms
                   [(SdbSome ssh)
                    (let-view ([sdb (shared-deref ssh)])
                      (when (field sdb is-cow) (rt-sdb-sync-cow-if-needed! sdb)))]
                   [(SdbNone) (void)])])))
          (set! sdb-opt (rt-db-main-sdb db))
          (set! cat-opt (CatSome (rt-db-get-catalog! db)))
          (set! db-has-tx-cat (with-view ([tc db -> tx-cat]) (match tc [(CatSome _) #t] [(CatNone) #f])))
          (set! db-tx-id (with-view ([t db -> tx])
                           (let-view ([(ts tn) (optional-box-view t)])
                             (if (> tn 0) (let-view ([tx (slice-at ts 0)]) (rt-ref-id tx)) 0))))
          (set! db-cursor-epoch (field db cursor-epoch)))))
    ;; Build owned params vector for ExecEnv (copied from statement parameters)
    (let ([params-sh (let ([pv (vec-new #:types (SqlResultCell))])
                       (with-view ([pars p -> parameters])
                         (with-view ([vs pars -> values])
                           (let-view ([(xs xn) (boxed-slice-view vs)])
                             (for-index ([i xn])
                               (let-view ([v (slice-at xs i)])
                                 (vec-push! pv (rt-val-to-owned-cell v)))))))
                       (share pv))]
          [n-params (with-view ([pars p -> parameters])
                      (with-view ([vs pars -> values]) (trunc i32 (boxed-slice-len vs))))])
      ;; Guard point lookups & loose index scans on specialized single-table paths
      (when (not is-compound)
        (var [bail : bool #f])
        (with-view ([ab p -> ast])
          (let-view ([(as an) (optional-box-view ab)])
            (when (> an 0)
              (let-view ([st (slice-at as 0)])
                (with-view ([sb st -> select])
                  (let-view ([(ss sn) (optional-box-view sb)])
                    (when (> sn 0)
                      (let-view ([s (slice-at ss 0)])
                        (with-view ([cs s -> cores] [ob s -> order-by])
                          (let-view ([(cxs cn) (boxed-slice-view cs)] [(obs on) (boxed-slice-view ob)])
                            (when (> cn 0)
                              (let-view ([c0 (slice-at cxs 0)])
                                (with-view ([fr c0 -> from])
                                  (let-view ([(fs fn) (boxed-slice-view fr)])
                                    (when (= fn 1)
                                      (let-view ([fi (slice-at fs 0)])
                                        (if (not (field route probe-loose))
                                            ;; Fast zero-clone check without constructing probe-env
                                            (if (or (not (box-empty? (field fi subq)))
                                                    (field fi is-tvf)
                                                    (!= (field fi as-of-kind) 0)
                                                    (not (cstring-null? (field fi schema-name)))
                                                    (cstring-null? (field fi table-name)))
                                                (set! bail #t)
                                                (with-view ([tn fi -> table-name])
                                                  (let-view ([(ns nn) (cstring-view tn)]
                                                             [co (rt-borrow-opt-cat cat-opt)])
                                                    (if (slice-match-ci ns nn
                                                          [("sqlite_master" "sqlite_schema" "sqlite_temp_master" "sqlite_temp_schema") #t]
                                                          [else #f])
                                                        (set! bail #t)
                                                        (match co
                                                          [(CatNone) (set! bail #t)]
                                                          [(CatSome csh)
                                                           (let-view ([cat (shared-deref csh)])
                                                             (let ([slot (rt-catalog-find-table-slot cat ns nn)])
                                                               (if (< slot 0)
                                                                   (set! bail #t)
                                                                   (with-view ([ts cat -> tables])
                                                                     (let-view ([(tms tmn) (vec-slice ts)])
                                                                       (let ([su (zext u64 slot)])
                                                                         (if (>= su tmn)
                                                                             (set! bail #t)
                                                                             (let-view ([tm-slot (slice-at tms su)])
                                                                               (match tm-slot
                                                                                 [(TmNone) (set! bail #t)]
                                                                                 [(TmSome tsh)
                                                                                  (let-view ([tm (shared-deref tsh)])
                                                                                    (with-view ([ow tm -> owner])
                                                                                      (let ([nc (field (field ow layout) ncols)])
                                                                                        (if (or (<= nc 0) (> nc 64) (field ow has-rich-cols))
                                                                                            (set! bail #t)
                                                                                            (when (and (field route probe-point)
                                                                                                       (sql-volcano-point-probe? c0 ow))
                                                                                              (set! bail #t)))))) ]))))))))) ])))))
                                            (begin
                                              (var [probe-env : RtExecEnv
                                                     (rt-exec-env-new dbh (rt-opt-sdb-clone sdb-opt) (rt-opt-cat-clone cat-opt)
                                                                      (if db-has-tx RT_TX_SRC_MAIN RT_TX_SRC_NONE) (shared-clone params-sh))])
                                              (let ([tmo (rt-volcano-base-table probe-env cat-opt fi #f #f)])
                                                (match tmo
                                                  [(TmNone) (set! bail #t)]
                                                  [(TmSome tsh)
                                                   (let-view ([tm (shared-deref tsh)])
                                                     (when (with-view ([ow tm -> owner]) (field ow has-rich-cols)) (set! bail #t))
                                                     (when (not bail)
                                                       (var [ltm : OptTableMeta (TmNone)])
                                                       (var [lp : SqlLoosePlanOut
                                                              (SqlLoosePlanOut #f -1 -1 #f 0 0
                                                                (SqlLooseProjection 0 0 0))])
                                                       (when (rt-plan-loose-index-skip-scan! probe-env c0 obs on ltm lp)
                                                         (set! bail #t)))
                                                     (when (and (not bail) (field route probe-point))
                                                       (with-view ([ow tm -> owner])
                                                         (when (sql-volcano-point-probe? c0 ow) (set! bail #t)))))])))))))))))))))))) ))
        (when bail (return 0)))
      ;; Pin MVCC snapshot & catalog
      (var [owns-tx : bool #f])
      (var [owned-tx : (OptionalBox TxState) (box-empty #:types (TxState))])
      (var [tx-stripe : u8 0])
      (when (not db-has-tx)
        (let-view ([so (rt-borrow-opt-sdb sdb-opt)])
          (match so
            [(SdbNone) (return 0)]
            [(SdbSome ssh)
             (var [paired-cat : OptCatalogSnap (CatNone)])
             (var [tx-rc : i32 0])
             (let-view ([sdb (shared-deref ssh)] [(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
               (when (> xn 0)
                 (let-view #:mut ([db (slice-at xs 0)])
                   (set! owned-tx (rt-begin-catalog-tx! db sdb #f -1 #t tx-stripe paired-cat))
                   (when (box-empty? owned-tx)
                     (var [emsg : Bytes (bytes-empty)])
                     (let ([erc (rt-take-tx-begin-err emsg)])
                       (rt-db-set-error-bytes! db erc emsg)
                       (set! tx-rc -1))))))
             (when (< tx-rc 0) (return -1))
             (when (box-empty? owned-tx) (return 0))
             ;; Ensure paired-cat matches original cat-opt
             (let ([c1 (rt-q-cat-id cat-opt)]
                   [c2 (rt-q-cat-id paired-cat)])
               (when (!= c1 c2)
                 (let-view ([sdb (shared-deref ssh)])
                   (rt-engine-tx-free! sdb owned-tx tx-stripe))
                 (return 0)))
             (set! cat-opt paired-cat)
             (set! owns-tx #t)])))
      ;; Compile Volcano stream inside ExecEnv (move sdb-opt/cat-opt in & back out)
      (var [env : RtExecEnv
             (rt-exec-env-new dbh sdb-opt cat-opt
                              (if owns-tx RT_TX_SRC_AUTO RT_TX_SRC_MAIN) params-sh)])
      (when owns-tx
        (set-field! env auto-tx owned-tx)
        (set-field! env auto-tx-stripe tx-stripe))
      (set-field! env exec-id (rt-alloc-scope-id))
      (set-field! env allow-hoist #t)
      (let ([prev-coll (rt-active-coll-db-get)])
        (rt-active-coll-db-set! dbh)
        (ignore (sqlite_io_take_page_err))
        (var [cols : SqlResultColumns (rt-empty-cols)])
        (var [stream-box : (OptionalBox (SqlStream RtVal)) (box-empty #:types ((SqlStream RtVal)))])
        (var [lo : i32 0]) (var [hi : i32 0]) (var [noted : bool #f])
        (let ([can-note (and (not owns-tx) (not db-has-tx-cat) (!= db-tx-id 0) (= ctes 1))])
          (var [rc : i32 0])
          (with-view ([ab p -> ast])
            (let-view ([(as an) (optional-box-view ab)])
              (when (> an 0)
                (let-view ([st (slice-at as 0)])
                  (with-view ([sb st -> select])
                    (let-view ([(ss sn) (optional-box-view sb)])
                      (when (> sn 0)
                        (let-view ([s (slice-at ss 0)])
                          (set! rc
                            (handle
                              (if (or (< ctes 2) (rt-volcano-build-ctes! env s))
                                  (rt-vc-compile-stream! env s route can-note n-params cols stream-box lo hi noted)
                                  (rt-volcano-decline! env))
                              [(RtExecSubq sub-env subq esl sub-out)
                               (let ([saved-esl (field sub-env early-stop-limit)])
                                 (set-field! sub-env early-stop-limit esl)
                                 (var [no-pipe : (OptionalBox SqlPipeline) (box-empty #:types (SqlPipeline))])
                                 (let ([src (rt-exec-select-stmt-with-cache! sub-env subq no-pipe sub-out)])
                                   (set-field! sub-env early-stop-limit saved-esl)
                                   src))]))))))))))
          (rt-active-coll-db-set! prev-coll)
          (let ([ret-tx (replace-field! env auto-tx (box-empty #:types (TxState)))]
                [ret-sdb (replace-field! env sdb (SdbNone))]
                [ret-cat (replace-field! env cat (CatNone))])
            (if (> rc 0)
                (begin
                  (with-view #:mut ([rs p -> rs])
                    (rt-result-set-clear! rs)
                    (set-field! rs cols cols))
                  (set-field! p volcano
                    (RtVolcanoPlan #t owns-tx ret-sdb ret-tx (if owns-tx 0 db-tx-id) tx-stripe ret-cat stream-box
                                   0 #f #f (if noted lo 0) (if noted hi 0) (if noted db-cursor-epoch 0) #f 0))
                  1)
                (begin
                  (when (and owns-tx (not (box-empty? ret-tx)))
                    (match ret-sdb
                      [(SdbSome ssh) (let-view ([sdb (shared-deref ssh)]) (rt-engine-tx-free! sdb ret-tx tx-stripe))]
                      [(SdbNone) (void)]))
                  (when (< rc 0)
                    (let ([erc (if (!= (field env err) RT_SQLITE_OK) (field env err) RT_SQLITE_ERROR)])
                      (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
                        (when (> xn 0)
                          (let-view #:mut ([db (slice-at xs 0)])
                            (with-view ([em env -> errmsg])
                              (if (> (bytes-len em) 0)
                                  (rt-db-set-error-bytes! db erc em)
                                  (rt-db-set-error-cstr! db erc (sql-lib-errstr erc)))))))))
                  rc))))))))

(define-fn (rt-volcano-step-err! [p : (Mut RtStmt)] [dbh : u64] [err-code : i32]) -> i32
  #:inline never
  (let* ([erc (sql-stream-error err-code (sqlite_io_take_page_err))]
         [emsg (cond
                 [(= erc RT_SQLITE_INTERRUPT) (bytes-lit "interrupted")]
                 [(= erc RT_SQLITE_BUSY) (rt-page-err-to-msg 3)]
                 [(= erc RT_SQLITE_CORRUPT) (rt-page-err-to-msg 1)]
                 [(= erc RT_SQLITE_IOERR_READ) (rt-page-err-to-msg 2)]
                 [(= erc RT_SQLITE_TOOBIG) (bytes-lit "string or blob too big")]
                 [(= err-code 20) (bytes-lit "integer overflow")]
                 [else (bytes-lit "query execution error")])])
    (with-view #:mut ([vp p -> volcano]) (rt-volcano-plan-close! vp))
    (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
      (when (> xn 0)
        (let-view #:mut ([db (slice-at xs 0)])
          (rt-db-set-error-bytes! db erc emsg))))
    erc))

(define-fn (rt-volcano-plan-step-ex! [p : (Mut RtStmt)] [scan-budget : u64]
                                     [has-budget : bool] [check-intr : bool]) -> i32
  #:inline always
  (let ([dbh (field p db-handle)])
    (when (or (= dbh 0)
              (not (field (field p volcano) active))
              (field (field p volcano) exhausted)
              (with-view ([st (field p volcano) -> stream]) (box-empty? st)))
      (set-field! p cur-vals-ptr (rt-null-ptr))
      (set-field! p cur-vals-len 0)
      (with-view #:mut ([vp p -> volcano]) (rt-volcano-plan-close! vp))
      (return RT_SQLITE_DONE))
    (let ([owns-tx (field (field p volcano) owns-tx)])
      (var [brc : i32 1])
      (var [err-code : i32 0])
      (var [fullscan : u64 0])
      (var [sorts : u64 0])
      (var [live-buf : u64 0])
      (var [peak-buf : u64 0])
      (var [rowid : i64 0])
      (var [has-rowid : bool #f])
      (var [db-epoch : u64 0])
      (var [cv-ptr : (Ptr u8) (rt-null-ptr)])
      (var [cv-len : u64 0])
      (if owns-tx
          (begin
            (var [int-ptr : (Ptr u8) (rt-null-ptr)])
            (var [pre-intr : bool #f])
            (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
              (when (> xn 0)
                (let-view ([db (slice-at xs 0)])
                  (with-view ([ia db -> interrupted])
                    (when (and check-intr (!= (atomic-load ia #:order acquire) 0))
                      (set! pre-intr #t))
                    (set! int-ptr (rt-atomic-u64-ptr ia))))))
            (when pre-intr
              (set-field! p cur-vals-ptr (rt-null-ptr))
              (set-field! p cur-vals-len 0)
              (set-field! (field p volcano) has-cur-row #f)
              (return RT_SQLITE_INTERRUPT))
            (with-view #:mut ([vp p -> volcano])
              (with-view #:mut ([stb vp -> stream] [txb vp -> tx])
                (let-view ([(sts stn) (optional-box-mut-view stb)]
                           [(txs txn) (optional-box-mut-view txb)])
                  (when (and (> stn 0) (> txn 0))
                    (let-view #:mut ([st (slice-at sts 0)] [tx (slice-at txs 0)])
                      (let ([meta (with-view #:mut ([pl st -> plan])
                                    (bv-plan-step! pl tx int-ptr scan-budget has-budget #f))])
                        (set! brc (field meta rc))
                        (set! err-code (field meta err-code))
                        (set! fullscan (field meta fullscan-steps))
                        (set! sorts (field meta sort-count))
                        (set! live-buf (field meta live-buf-rows))
                        (set! peak-buf (field meta peak-buf-rows))
                        (set! rowid (field meta rowid))
                        (set! has-rowid (field meta has-rowid))
                        (when (= brc 0)
                          (let ([perr (sql-stream-publish! st rt-val-publish-bv!)])
                            (if (!= perr 0)
                                (begin (set! brc -1) (set! err-code perr))
                                (with-view ([vs st -> values])
                                  (let-view ([(vxs vxn) (vec-slice vs)])
                                    (set! cv-ptr (rt-rtval-slice-ptr vxs vxn))
                                    (set! cv-len vxn)))))))))))))
          (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
            (when (> xn 0)
              (let-view #:mut ([db (slice-at xs 0)])
                (var [int-ptr : (Ptr u8) (rt-null-ptr)])
                (var [pre-intr : bool #f])
                (with-view ([ia db -> interrupted])
                  (when (and check-intr (!= (atomic-load ia #:order acquire) 0))
                    (set! pre-intr #t))
                  (set! int-ptr (rt-atomic-u64-ptr ia)))
                (if pre-intr
                    (begin (set! brc -2))
                    (begin
                      (set! db-epoch (field db cursor-epoch))
                      (let ([has-tx-cat (with-view ([tc db -> tx-cat]) (match tc [(CatSome _) #t] [(CatNone) #f]))])
                        (with-view #:mut ([vp p -> volcano])
                          (let ([vp-blo (field vp bound-lo)]
                                [vp-ep (field vp cursor-epoch)]
                                [vp-tid (field vp tx-id)])
                            (with-view #:mut ([stb vp -> stream] [txb db -> tx])
                              (let-view ([(sts stn) (optional-box-mut-view stb)]
                                         [(txs txn) (optional-box-mut-view txb)])
                                (when (and (> stn 0) (> txn 0))
                                  (let-view #:mut ([st (slice-at sts 0)] [tx (slice-at txs 0)])
                                    (let* ([memo (and (> vp-blo 0) (= db-epoch vp-ep)
                                                      (= (rt-ref-id tx) vp-tid)
                                                      (not has-tx-cat)
                                                      (sql-stream-clean? tx))]
                                           [meta (with-view #:mut ([pl st -> plan])
                                                   (bv-plan-step! pl tx int-ptr scan-budget has-budget memo))])
                                      (set! brc (field meta rc))
                                      (set! err-code (field meta err-code))
                                      (set! fullscan (field meta fullscan-steps))
                                      (set! sorts (field meta sort-count))
                                      (set! live-buf (field meta live-buf-rows))
                                      (set! peak-buf (field meta peak-buf-rows))
                                      (set! rowid (field meta rowid))
                                      (set! has-rowid (field meta has-rowid))
                                      (when (= brc 0)
                                        (let ([perr (sql-stream-publish! st rt-val-publish-bv!)])
                                          (if (!= perr 0)
                                              (begin (set! brc -1) (set! err-code perr))
                                              (with-view ([vs st -> values])
                                                (let-view ([(vxs vxn) (vec-slice vs)])
                                                  (set! cv-ptr (rt-rtval-slice-ptr vxs vxn))
                                                  (set! cv-len vxn))))))))))))))))))))
      (when (= brc -2)
        (set-field! p cur-vals-ptr (rt-null-ptr))
        (set-field! p cur-vals-len 0)
        (set-field! (field p volcano) has-cur-row #f)
        (return RT_SQLITE_INTERRUPT))
      (when (!= fullscan 0)
        (set-field! p status-fullscan-step (+ (field p status-fullscan-step) (trunc i32 fullscan))))
      (when (!= sorts 0)
        (set-field! p status-sort (+ (field p status-sort) (trunc i32 sorts))))
      (set-field! (field p volcano) live-buffered-rows live-buf)
      (when (> peak-buf (field p stream-peak-rows))
        (set-field! p stream-peak-rows peak-buf))
      (when (= brc 0)
        (set-field! p cur-vals-ptr cv-ptr)
        (set-field! p cur-vals-len cv-len)
        (set-field! (field p volcano) cur-rowid rowid)
        (set-field! (field p volcano) cur-has-rowid has-rowid)
        (set-field! (field p volcano) has-cur-row #t)
        (return RT_SQLITE_ROW))
      (set-field! p cur-vals-ptr (rt-null-ptr))
      (set-field! p cur-vals-len 0)
      (set-field! (field p volcano) has-cur-row #f)
      (when (and (= brc 2) has-budget) (return RT_DB_YIELD))
      (when (= brc 1)
        (set-field! (field p volcano) exhausted #t)
        (set-field! (field p volcano) active #f)
        (when (or (= (field (field p volcano) bound-lo) 0)
                  owns-tx
                  (!= (field (field p volcano) cursor-epoch) db-epoch))
          (with-view #:mut ([vp p -> volcano]) (rt-volcano-plan-close! vp)))
        (return RT_SQLITE_DONE))
      (rt-volcano-step-err! p dbh err-code))))

(define-fn (rt-volcano-plan-step! [p : (Mut RtStmt)] [scan-budget : u64] [has-budget : bool]) -> i32
  (rt-volcano-plan-step-ex! p scan-budget has-budget #f))

(define-fn (rt-volcano-plan-step-hot! [p : (Mut RtStmt)]) -> i32
  (rt-volcano-plan-step-ex! p 0 #f #t))

;; ============================================================================
;; 10. EXPLAIN & EXPLAIN QUERY PLAN (`explain.brk` & `core_bridge.rkt`)
;; ============================================================================

(define-fn (rt-exec-explain! [env : (Mut RtExecEnv)] [has-inner : bool]
                             [inner : (Ref SqlStatement)] [out : (Mut RtResultSet)]) -> i32
  (rt-result-set-clear! out)
  (with-view #:mut ([oc out -> cols] [orw out -> rows])
    (sql-pragma-set-cols! 15 oc)
    (sql-explain-vm-stmt! has-inner inner orw))
  RT_SQLITE_OK)

(define-fn (rt-qp-resolve-table! [env : (Mut RtExecEnv)] [fi : (Ref SqlFrom)]) -> OptTableMeta
  (when (cstring-null? (field fi table-name)) (return (TmNone)))
  (let ([dbh (field env db-handle)])
    (if (and (!= dbh 0)
             (or (not (cstring-null? (field fi schema-name))) (rt-conn-has-extra-dbs? dbh)))
        (let ([has-sc (not (cstring-null? (field fi schema-name)))]
              [eb (bytes-empty)])
          (var [res : RtResolvedObj (rt-resolved-none 0)])
          (let-view ([(ss sn) (rt-opt-cstr-view has-sc (field fi schema-name) eb)]
                     [(tn tnl) (cstring-view (field fi table-name))]
                     [(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
            (when (> xn 0)
              (let-view #:mut ([db (slice-at xs 0)])
                (set! res (rt-db-resolve-table-or-view! db has-sc ss sn tn tnl)))))
          (if (= (field res kind) 1)
              (with-view ([t res -> tm]) (rt-opt-tm-clone t))
              (TmNone)))
        (match (rt-env-cat-clone env)
          [(CatSome csh)
           (let-view ([cat (shared-deref csh)] [(tn tnl) (cstring-view (field fi table-name))])
             (rt-catalog-find-table cat tn tnl))]
          [(CatNone) (TmNone)]))))

(define-fn (rt-qp-open-base-scan! [env : (Mut RtExecEnv)] [tm : (Ref RtTableMeta)]
                                  [alias : (Ref CString)] [ib : (Ref CString)] [not-indexed : bool]
                                  [conj : (Ref (Slice RtExprRef nc))] [nc : u64]
                                  [parent : i32] [has-cov : bool] [cov-mask : u64] [for-count : bool]
                                  [id : (Mut i32)] [rows : (Mut SqlResultRows)]) -> bool
  #:effects (RtExecSubq)
  (let ([cat-opt (rt-env-cat-clone env)]
        [emp-ix (sql-schema-indexes-new)])
    (var [req : SqlBaseRequest
           (SqlBaseRequest -1 (if has-cov cov-mask 0) 0 (zext u32 (field tm table-id))
                           (not (cstring-null? ib)) not-indexed has-cov #f #t for-count)])
    (var [used : bool #f])
    (ignore
      (rt-with-base-plan! env tm alias conj nc req ib (path _ids _cnt)
        (let-view ([ixs (rt-opt-indexes-view cat-opt emp-ix)])
          (with-view ([ow tm -> owner])
            (let ([u (sql-explain-base-scan! rows id parent ow ixs path)])
              (when (= (field path mode) SCAN_MODE_COUNT) (set! used u)))))))
    used))

(define-fn (rt-qp-explain-single-table! [env : (Mut RtExecEnv)] [tm-opt : (Ref OptTableMeta)]
                                        [conj : (Ref (Slice RtExprRef nc))] [nc : u64]
                                        [fb-cs : (Ref CString)] [al-cs : (Ref CString)]
                                        [ib-cs : (Ref CString)] [not-indexed : bool]
                                        [has-cov : bool] [cov-mask : u64]
                                        [parent : i32] [id : (Mut i32)] [rows : (Mut SqlResultRows)]) -> Unit
  #:effects (RtExecSubq)
  (let ([cat-opt (rt-env-cat-clone env)]
        [has-tm (rt-opt-tm-some? tm-opt)]
        [emp-tm (rt-empty-sql-table)]
        [emp-im (sql-index-empty)])
    (let-view ([tm-owner (rt-opt-table-view tm-opt emp-tm)])
      (handle
        (sql-explain-single-table! rows id parent has-tm tm-owner fb-cs ib-cs not-indexed (trunc i32 nc) has-cov cov-mask)
        [(QpDetectSearchAt pi oinfo)
         (if (and (>= pi 0) (< (zext u64 pi) nc))
             (let-view ([(es en) (rt-expr-ref-view (slice-ref conj (zext u64 pi)))])
               (and (> en 0)
                    (let-view ([e0 (slice-at es 0)])
                      (rt-detect-search-pred! env tm-owner e0 oinfo))))
             #f)]
        [(SearchIndexMetaName im-tok onm)
         (bytes-clear! onm)
         (when (> im-tok 0)
           (let-view ([(im ok) (rt-cat-index-view cat-opt (trunc i32 (- im-tok 1)) emp-im)])
             (when ok
               (with-view ([nm im -> name])
                 (let ([nl (rt-bytes-cstr-len nm)])
                   (let-view ([(bs bn) (bytes-slice nm)])
                     (let ([tk (min nl bn)])
                       (when (> tk 0)
                         (let-view ([sub (sub-slice bs 0 tk)])
                           (bytes-append-slice! onm sub tk))))))))))]
        [(SearchVecInfo im-tok okind onp odims ocol0 oeid)
         (when (> im-tok 0)
           (let-view ([(im ok) (rt-cat-index-view cat-opt (trunc i32 (- im-tok 1)) emp-im)])
             (when ok
               (mut-set! okind (field im index-kind))
               (mut-set! onp (field im vec-nprobe))
               (mut-set! odims (field im vec-dims))
               (mut-set! ocol0 (array-ref (field im col-idxs) 0))
               (mut-set! oeid (field im engine-idx-id)))))]
        [(QpProbeSearchRel wpf cm ope opp opk opest optot opnm)
         (bytes-clear! opnm)
         (match (rt-opt-tm-clone tm-opt)
           [(TmNone) (mut-set! ope #f) (mut-set! opp #f)]
           [(TmSome tsh)
            (let-view ([tm (shared-deref tsh)])
              (var [pkr : PkRange (sql-pk-new #f)])
              (var [cov : (Array bool 32) (array-repeat #f 32)])
              (let-view #:mut ([ca (array-slice cov)])
                (let ([n2 (min nc 32)])
                  (let-view ([csub (sub-slice conj 0 n2)])
                    (let-view #:mut ([cva (sub-slice ca 0 n2)])
                      (rt-bind-primary! env tm al-cs csub n2 -1 #t pkr cva n2)))))
              (mut-set! ope (field pkr empty-range))
              (mut-set! opp (field pkr is-point))
              (when (and (not (field pkr empty-range)) (not (field pkr is-point)) wpf)
                (var [ip : RtIdxPlan (rt-idx-plan-empty)])
                (rt-analyze-index-preds-ex! env conj nc tm al-cs #f ib-cs #f #t cm #f ip)
                (when (and (= (field env err) RT_SQLITE_OK)
                           (not (and (field ip use-index) (field ip empty-range))))
                  (let ([slot (field ip index-slot)]
                        [erows (field ip est-rows)])
                    (if (and (field ip use-index) (>= slot 0) (>= erows 0) (<= erows 256))
                        (let-view ([(im ok) (rt-cat-index-view cat-opt slot emp-im)])
                          (when ok
                            (with-view ([nm im -> name])
                              (let ([nl (rt-bytes-cstr-len nm)])
                                (let-view ([(bs bn) (bytes-slice nm)])
                                  (let ([tk (min nl bn)])
                                    (when (> tk 0)
                                      (let-view ([sub (sub-slice bs 0 tk)])
                                        (bytes-append-slice! opnm sub tk)))))))
                            (mut-set! opk 1)
                            (mut-set! opest erows)
                            (mut-set! optot (field ip table-rows))))
                        (when (and (or (field pkr has-lo) (field pkr has-hi))
                                   (>= (field pkr est-rows) 0) (<= (field pkr est-rows) 256))
                          (mut-set! opk 2)
                          (mut-set! opest (field pkr est-rows))
                          (mut-set! optot (field pkr table-rows))))))))])]
        [(QpOpenBaseScan p hc cm fcnt oid orows)
         (match (rt-opt-tm-clone tm-opt)
           [(TmNone) #f]
           [(TmSome tsh)
            (let-view ([tm (shared-deref tsh)])
              (rt-qp-open-base-scan! env tm al-cs ib-cs not-indexed conj nc p hc cm fcnt oid orows))])]))))

(define-fn (rt-qp-try-dp-join! [env : (Mut RtExecEnv)] [c : (Ref SqlCore)]
                               [id : (Mut i32)] [rows : (Mut SqlResultRows)]) -> bool
  #:effects (RtExecSubq)
  (let ([nf (with-view ([fr c -> from]) (boxed-slice-len fr))]
        [cat-opt (rt-env-cat-clone env)]
        [emp-ix (sql-schema-indexes-new)])
    (when (or (< nf 2) (> nf 64)) (return #f))
    (var [src-tm : (Vec OptTableMeta) (vec-with-cap #:types (OptTableMeta) nf)])
    (var [src-rs : (Vec RtResultSet) (vec-with-cap #:types (RtResultSet) nf)])
    (with-view ([fr c -> from])
      (let-view ([(fs fn) (boxed-slice-view fr)])
        (for-index ([i fn])
          (let-view ([fi (slice-at fs i)])
            (let ([tmo (rt-qp-resolve-table! env fi)])
              (when (not (rt-opt-tm-some? tmo)) (return #f))
              (vec-push! src-tm tmo)
              (vec-push! src-rs (rt-result-set-empty)))))))
    (var [sinfo : (Vec RtPlanSourceRaw) (vec-with-cap #:types (RtPlanSourceRaw) nf)])
    (let-view ([(tms tmn) (vec-slice src-tm)] [(rss rsn) (vec-slice src-rs)])
      (let ([n2 (min tmn rsn)])
        (let-view ([tm-s (sub-slice tms 0 n2)] [rs-s (sub-slice rss 0 n2)])
          (rt-build-sinfo-vec! c tm-s rs-s n2 sinfo))))
    (var [all-conj : (Vec RtExprRef) (vec-new #:types (RtExprRef))])
    (with-view ([we c -> where-expr] [fr c -> from])
      (let-view ([(ws wn) (optional-box-view we)])
        (when (> wn 0) (let-view ([w0 (slice-at ws 0)]) (rt-collect-conjuncts! w0 all-conj))))
      (let-view ([(fs fn) (boxed-slice-view fr)])
        (for-index ([i fn])
          (when (> i 0)
            (let-view ([fi (slice-at fs i)])
              (let-view ([(os on) (optional-box-view (field fi on-expr))])
                (when (> on 0) (let-view ([o0 (slice-at os 0)]) (rt-collect-conjuncts! o0 all-conj)))))))))
    (let ([nc (vec-len all-conj)])
      (var [facts : (Vec SqlJoinPredicate) (vec-with-cap #:types (SqlJoinPredicate) (max nc 1))])
      (for-index ([_i (max nc 1)])
        (vec-push! facts (SqlJoinPredicate 0 0 0 0 0 #f #f)))
      (var [pushed : (Vec (Vec RtExprRef)) (vec-with-cap #:types ((Vec RtExprRef)) nf)])
      (for-index ([_i nf]) (vec-push! pushed (vec-new #:types (RtExprRef))))
      (let-view ([(cs cn) (vec-slice all-conj)] [(sis sin) (vec-slice sinfo)])
        (let-view #:mut ([(fs-m fn-m) (vec-mut-slice facts)] [(pvs pvn) (vec-mut-slice pushed)])
          (let ([nc2 (min cn fn-m)])
            (let-view ([cs-s (sub-slice cs 0 nc2)])
              (let-view #:mut ([fs-s (sub-slice fs-m 0 nc2)])
                (rt-join-predicate-facts! env cs-s nc2 sis sin fs-s)
                (for-index ([p nc2])
                  (let* ([f (slice-ref fs-s p)]
                         [m (field f mask)]
                         [ok-s (and (!= m 0) (= (bitand m (- m 1)) 0)
                                    (not (field f subquery)))])
                    (when ok-s
                      (let ([ti (loop ([k : u64 0]) #:invariant (<= k 64)
                                  (if (and (< k 64) (= (bitand m (shl (zext u64 1) k)) 0))
                                      (recur (+! k 1)) k))])
                        (when (< ti pvn)
                          (let-view #:mut ([pv (slice-at pvs ti)]) (vec-push! pv (slice-ref cs-s p)))
                          (let ([f2 f])
                            (set-field! f2 used #t)
                            (set-field! f2 target (trunc i32 ti))
                            (slice-set! fs-s p f2))))))))))))
      (var [j-srcs : (Array SqlJoinSource 64) (array-repeat (SqlJoinSource 0 0 0.0 #f) 64)])
      (var [steps : (Array SqlJoinPlanStep 64) (array-repeat (SqlJoinPlanStep 0 0 -1 -1 -1 0.0) 64)])
      (var [j-ks : u64 0])
      (var [any-empty : bool #f])
      (with-view ([fr c -> from])
        (let-view ([(fms fmn) (boxed-slice-view fr)] [(tms tmn) (vec-slice src-tm)]
                   [(sis sin) (vec-slice sinfo)]
                   [(cs cn) (vec-slice all-conj)] [(fv fvn) (vec-slice facts)])
          (let-view #:mut ([(rss rsn) (vec-mut-slice src-rs)]
                           [js-a (array-slice j-srcs)]
                           [st-a (array-slice steps)])
            (let ([n2 (min fmn (min tmn (min rsn (min sin 64))))]
                  [nc2 (min cn fvn)])
              (let-view ([fm-s (sub-slice fms 0 n2)] [tm-s (sub-slice tms 0 n2)]
                         [si-s (sub-slice sis 0 n2)] [cs-s (sub-slice cs 0 nc2)]
                         [fv-s (sub-slice fv 0 nc2)])
                (let-view #:mut ([rs-s (sub-slice rss 0 n2)]
                                 [js-s (sub-slice js-a 0 n2)]
                                 [st-s (sub-slice st-a 0 n2)])
                  (rt-plan-multi-join! env fm-s n2 tm-s si-s #f rs-s cs-s fv-s nc2 pushed #f
                                       js-s st-s j-ks any-empty)))))))
      (if any-empty
          (let ([emp (bytes-empty)])
            (let-view ([(es _en) (bytes-slice emp)])
              (let-view ([e0 (sub-slice es 0 0)])
                (sql-explain-emit-note! rows id 0 2 0 e0 0))))
          (let-view ([ixs (rt-opt-indexes-view cat-opt emp-ix)]
                     [st-a (array-slice steps)]
                     [(tms tmn) (vec-slice src-tm)]
                     [(pvs pvn) (vec-slice pushed)])
            (with-view ([fr c -> from])
              (let-view ([(fxs fn) (boxed-slice-view fr)])
                (for-index ([k (min nf 64)])
                  (let-view ([stp (slice-at st-a k)])
                    (let ([ti-i (field stp tbl-idx)])
                      (when (and (>= ti-i 0) (< (zext u64 ti-i) nf))
                        (let ([ti (zext u64 ti-i)])
                          (let ([tmo (if (< ti tmn) (let-view ([t (slice-at tms ti)]) (rt-opt-tm-clone t)) (TmNone))])
                            (if (= k 0)
                                (when (< ti fn)
                                  (let-view ([fi (slice-at fxs ti)])
                                    (let ([emp-p (vec-new #:types (RtExprRef))])
                                      (let-view ([(ps pn) (rt-pushed-at-view pvs pvn ti emp-p)])
                                        (rt-qp-explain-single-table! env tmo ps pn (field fi table-name) (field fi alias)
                                                                     (field fi indexed-by) (field fi not-indexed)
                                                                     #f 0 0 id rows)))))
                                (match tmo
                                  [(TmSome tsh)
                                   (let-view ([tm (shared-deref tsh)])
                                     (with-view ([ow tm -> owner])
                                       (sql-explain-join-step! rows id ow ixs stp)))]
                                  [(TmNone) (void)]))))))))))))
      #t)))

(define-fn (rt-exec-explain-qp! [env : (Mut RtExecEnv)] [has-inner : bool]
                                [inner : (Ref SqlStatement)] [out : (Mut RtResultSet)]) -> i32
  (rt-result-set-clear! out)
  (with-view #:mut ([oc out -> cols]) (sql-pragma-set-cols! 16 oc))
  (when (not has-inner) (return RT_SQLITE_OK))
  (let* ([dbh (field env db-handle)]
         [cat-opt (rt-env-cat-clone env)]
         [has-multi (rt-conn-has-extra-dbs? dbh)]
         [allow-h (field env allow-hoist)]
         [single-bound (field env single-db-bound)]
         [emp-tm (rt-empty-sql-table)]
         [emp-ix (sql-schema-indexes-new)]
         [emp-cl (sql-collations)]
         [emp-im (sql-index-empty)]
         [null-cs (cstring-null)]
         [def-e (rt-dummy-expr)])
    ;; Resolve optional single-table FROM target
    (var [stm-opt : OptTableMeta (TmNone)])
    (var [has-sfi : bool #f])
    (when (= (field inner kind) STMT_SELECT)
      (with-view ([sb inner -> select])
        (let-view ([(ss sn) (optional-box-view sb)])
          (when (> sn 0)
            (let-view ([sel (slice-at ss 0)])
              (with-view ([cs sel -> cores])
                (let-view ([(cxs cn) (boxed-slice-view cs)])
                  (when (> cn 0)
                    (let-view ([c0 (slice-at cxs 0)])
                      (with-view ([fr c0 -> from])
                        (let-view ([(fs fn) (boxed-slice-view fr)])
                          (when (= fn 1)
                            (let-view ([fi (slice-at fs 0)])
                              (set! has-sfi #t)
                              (set! stm-opt (rt-qp-resolve-table! env fi)))))))))))))))
    (let ([has-stm (rt-opt-tm-some? stm-opt)]
          [single-tid (rt-opt-tm-tid stm-opt)])
      (var [agg-buf : (Array RtExprRef 32) (array-repeat (rt-expr-ref-null) 32)])
      (var [conj-buf : (Array RtExprRef 32) (array-repeat (rt-expr-ref-null) 32)])
      (var [na-cnt : i32 0])
      (var [nc-cnt : i32 0])
      (var [out-rows : SqlResultRows (rt-empty-rows)])
      (let-view ([stm (rt-opt-table-view stm-opt emp-tm)]
                 [idxs (rt-opt-indexes-view cat-opt emp-ix)]
                 [colls (rt-opt-colls-view dbh emp-cl)])
        (handle
          (handle
            (sql-explain-qp-stmt! #t inner allow-h has-multi single-bound
                                  has-stm stm single-tid idxs colls out-rows)
          [(PlanHoisted child) (rt-plan-hoisted? env child)]
          [(RecordAggregate ch)
           (let-view #:mut ([as (array-slice agg-buf)])
             (sql-bind-fixed! as 32 na-cnt (rt-expr-ref ch) rt-vc-same-expr-ref?))]
          [(AggRecordConjunct ch)
           (let ([idx nc-cnt])
             (if (and (>= idx 0) (< idx 32))
                 (begin
                   (array-set! conj-buf (zext u64 idx) (rt-expr-ref ch))
                   (set! nc-cnt (+ idx 1))
                   #t)
                 #f))]
          [(AggIndexStats im st-out) (rt-env-get-index-sample-stats! env im st-out)]
          [(AggBindIndexBounds im sc0 tk wmax lo hi ol oe oc)
           (match (rt-opt-tm-clone stm-opt)
             [(TmNone) 0]
             [(TmSome tsh)
              (let ([al-c (if (and has-sfi (= (field inner kind) STMT_SELECT))
                              (with-view ([sb inner -> select])
                                (let-view ([(ss sn) (optional-box-view sb)])
                                  (if (> sn 0)
                                      (let-view ([sel (slice-at ss 0)])
                                        (with-view ([cs sel -> cores])
                                          (let-view ([(cxs cn) (boxed-slice-view cs)])
                                            (if (> cn 0)
                                                (let-view ([c0 (slice-at cxs 0)])
                                                  (with-view ([fr c0 -> from])
                                                    (let-view ([(fs fn) (boxed-slice-view fr)])
                                                      (if (> fn 0) (let-view ([fi (slice-at fs 0)]) (cstring-clone (field fi alias))) (cstring-null)))))
                                                (cstring-null)))))
                                      (cstring-null))))
                              (cstring-null))]
                    [ncu (if (> nc-cnt 0) (min (zext u64 nc-cnt) 32) 0)])
                (var [info : SqlRangeInfo (SqlRangeInfo 0 0 0 #f #f #f #f #f)])
                (let-view ([tm (shared-deref tsh)] [ca (array-slice conj-buf)])
                  (let-view ([cs (sub-slice ca 0 ncu)])
                    (with-view ([ow tm -> owner])
                      (let ([r (rt-bind-index-bounds! env im cs ncu ow al-c sc0 tk wmax lo hi info)])
                        (mut-set! ol (field info last))
                        (mut-set! oe (field info empty))
                        (mut-set! oc (field info complete))
                        (if (!= (field env err) RT_SQLITE_OK) -1 r))))))])]
          [(QpPreHoist we fi)
           (when (and has-stm (not has-multi) (cstring-null? (field fi schema-name))
                      (<= (field (field stm layout) ncols) 64))
             (var [mcols : SqlResultColumns (rt-empty-cols)])
             (ignore (rt-fill-table-cols! dbh stm (field fi alias) #f mcols))
             (handle
               (rt-pre-hoist-where! env we #f mcols (= (field (field stm layout) without-rowid) 0))
               [(RtExecSubq sub-env subq esl sub-out)
                (let ([saved-esl (field sub-env early-stop-limit)])
                  (set-field! sub-env early-stop-limit esl)
                  (var [no-pipe : (OptionalBox SqlPipeline) (box-empty #:types (SqlPipeline))])
                  (let ([rc2 (rt-exec-select-stmt-with-cache! sub-env subq no-pipe sub-out)])
                    (set-field! sub-env early-stop-limit saved-esl)
                    rc2))])
             (rt-exec-clear-error! env))]
          [(QpOpenBaseScan p hc cm fcnt oid orows)
           (match (rt-opt-tm-clone stm-opt)
             [(TmNone) #f]
             [(TmSome tsh)
              (let ([ncu (if (> nc-cnt 0) (min (zext u64 nc-cnt) 32) 0)])
                (var [al-c : CString (cstring-null)])
                (var [ib-c : CString (cstring-null)])
                (var [not-idx : bool #f])
                (when (and has-sfi (= (field inner kind) STMT_SELECT))
                  (with-view ([sb inner -> select])
                    (let-view ([(ss sn) (optional-box-view sb)])
                      (when (> sn 0)
                        (let-view ([sel (slice-at ss 0)])
                          (with-view ([cs sel -> cores])
                            (let-view ([(cxs cn) (boxed-slice-view cs)])
                              (when (> cn 0)
                                (let-view ([c0 (slice-at cxs 0)])
                                  (with-view ([fr c0 -> from])
                                    (let-view ([(fs fn) (boxed-slice-view fr)])
                                      (when (> fn 0)
                                        (let-view ([fi (slice-at fs 0)])
                                          (set! al-c (cstring-clone (field fi alias)))
                                          (set! ib-c (cstring-clone (field fi indexed-by)))
                                          (set! not-idx (field fi not-indexed)))))))))))))))
                (let-view ([tm (shared-deref tsh)] [ca (array-slice conj-buf)])
                  (let-view ([cs (sub-slice ca 0 ncu)])
                    (handle
                      (rt-qp-open-base-scan! env tm al-c ib-c not-idx cs ncu p hc cm fcnt oid orows)
                      [(RtExecSubq sub-env subq esl sub-out)
                       (let ([saved-esl (field sub-env early-stop-limit)])
                         (set-field! sub-env early-stop-limit esl)
                         (var [no-pipe : (OptionalBox SqlPipeline) (box-empty #:types (SqlPipeline))])
                         (let ([rc2 (rt-exec-select-stmt-with-cache! sub-env subq no-pipe sub-out)])
                           (set-field! sub-env early-stop-limit saved-esl)
                           rc2))]))))])]
          [(QpTryMinmaxOrBestEst acls na nc amask oid orows ohit obest)
           (mut-set! ohit #f)
           (mut-set! obest 0)
           (when (and has-stm has-sfi (= (field inner kind) STMT_SELECT))
             (match (rt-opt-tm-clone stm-opt)
               [(TmNone) (void)]
               [(TmSome tsh)
                (with-view ([sb inner -> select])
                  (let-view ([(ss sn) (optional-box-view sb)])
                    (when (> sn 0)
                      (let-view ([sel (slice-at ss 0)])
                        (with-view ([cs sel -> cores])
                          (let-view ([(cxs cn) (boxed-slice-view cs)])
                            (when (> cn 0)
                              (let-view ([c0 (slice-at cxs 0)])
                                (with-view ([fr c0 -> from])
                                  (let-view ([(fs fn) (boxed-slice-view fr)])
                                    (when (> fn 0)
                                      (let-view ([fi (slice-at fs 0)] [tm (shared-deref tsh)]
                                                 [as-a (array-slice agg-buf)] [cs-a (array-slice conj-buf)])
                                        (let ([ncu (if (> nc 0) (min (zext u64 nc) 32) 0)]
                                              [nau (if (> na 0) (min (zext u64 na) 32) 0)])
                                          (let-view ([cs-s (sub-slice cs-a 0 ncu)] [as-s (sub-slice as-a 0 nau)])
                                            (var [pkr : PkRange (sql-pk-new #f)])
                                            (var [cov : (Array bool 32) (array-repeat #f 32)])
                                            (let-view #:mut ([cva (array-slice cov)])
                                              (let-view #:mut ([cv-s (sub-slice cva 0 ncu)])
                                                (rt-bind-primary! env tm (field fi alias) cs-s ncu -1 #t pkr cv-s ncu)))
                                            (when (= acls 2)
                                              (var [mm : SqlExtrema
                                                    (sql-extrema-new single-tid (field (field stm layout) ncols)
                                                                     (field (field stm layout) int-pk-col) (= nc 0))])
                                              (let ([mm-ok (rt-plan-fast-minmax-aggs! env tm fi as-s nau cs-s ncu pkr mm)])
                                                (set-field! env err RT_SQLITE_OK)
                                                (set-field! env errmsg (bytes-empty))
                                                (when (!= mm-ok 0)
                                                  (sql-explain-extrema! orows oid stm idxs mm na)
                                                  (mut-set! ohit #t))))
                                            (when (and (not (deref ohit)) (> nc 0) (not (field pkr empty-range))
                                                       (not (field pkr is-point)) (not (field fi not-indexed)))
                                              (var [ip : RtIdxPlan (rt-idx-plan-empty)])
                                              (rt-analyze-index-preds-ex! env cs-s ncu tm (field fi alias)
                                                                          (field fi not-indexed) (field fi indexed-by)
                                                                          #f #t amask #f ip)
                                              (set-field! env err RT_SQLITE_OK)
                                              (set-field! env errmsg (bytes-empty))
                                              (let* ([best0 (if (or (field pkr has-lo) (field pkr has-hi))
                                                                (field pkr est-rows) (field pkr table-rows))]
                                                     [best (if (and (field ip use-index) (< (field ip est-rows) best0))
                                                               (field ip est-rows) best0)])
                                                (mut-set! obest best)))))))))))))))))]))]
          [(QpTryOrderedExplain sel c oid orows)
           (var [dummy-rs : RtResultSet (rt-result-set-empty)])
           (var [dummy-app : bool #f])
           (var [dummy-vp : SqlPlan (sql-plan-new)])
           (var [dummy-dec : bool #f])
           (let ([dummy-lim (SqlPlanLimits #xffffffffffffffff 0 #f #f)])
             (with-view ([ob sel -> order-by] [lb sel -> limit-expr] [ofb sel -> offset-expr])
               (let-view ([(obs on) (boxed-slice-view ob)]
                          [(ls ln) (optional-box-view lb)]
                          [(os on2) (optional-box-view ofb)])
                 (let ([rc2
                        (handle
                          (cond
                            [(and (> ln 0) (> on2 0))
                             (let-view ([le (slice-at ls 0)] [oe (slice-at os 0)])
                               (rt-plan-ordered-offset-scan! env c obs on #t le #t oe #f dummy-lim 2
                                                             dummy-rs dummy-app dummy-vp dummy-dec oid orows))]
                            [(> ln 0)
                             (let-view ([le (slice-at ls 0)])
                               (rt-plan-ordered-offset-scan! env c obs on #t le #f def-e #f dummy-lim 2
                                                             dummy-rs dummy-app dummy-vp dummy-dec oid orows))]
                            [(> on2 0)
                             (let-view ([oe (slice-at os 0)])
                               (rt-plan-ordered-offset-scan! env c obs on #f def-e #t oe #f dummy-lim 2
                                                             dummy-rs dummy-app dummy-vp dummy-dec oid orows))]
                            [else
                             (rt-plan-ordered-offset-scan! env c obs on #f def-e #f def-e #f dummy-lim 2
                                                           dummy-rs dummy-app dummy-vp dummy-dec oid orows)])
                          [(RtExecSubq sub-env subq esl sub-out)
                           (let ([saved-esl (field sub-env early-stop-limit)])
                             (set-field! sub-env early-stop-limit esl)
                             (var [no-pipe : (OptionalBox SqlPipeline) (box-empty #:types (SqlPipeline))])
                             (let ([src (rt-exec-select-stmt-with-cache! sub-env subq no-pipe sub-out)])
                               (set-field! sub-env early-stop-limit saved-esl)
                               src))])])
                   (> rc2 0)))))]
          [(QpRunDpJoin c oid orows)
           (handle
             (rt-qp-try-dp-join! env c oid orows)
             [(RtExecSubq sub-env subq esl sub-out)
              (let ([saved-esl (field sub-env early-stop-limit)])
                (set-field! sub-env early-stop-limit esl)
                (var [no-pipe : (OptionalBox SqlPipeline) (box-empty #:types (SqlPipeline))])
                (let ([src (rt-exec-select-stmt-with-cache! sub-env subq no-pipe sub-out)])
                  (set-field! sub-env early-stop-limit saved-esl)
                  src))])]
          [(QpDescribeSingle fidx is-dml hc cm oid orows)
           (var [conj : (Vec RtExprRef) (vec-new #:types (RtExprRef))])
           (if is-dml
               (begin
                 (with-view ([we inner -> where-expr])
                   (let-view ([(ws wn) (optional-box-view we)])
                     (when (> wn 0) (let-view ([w0 (slice-at ws 0)]) (rt-collect-conjuncts! w0 conj)))))
                 (let ([tmo (if (cstring-null? (field inner table-name))
                                (TmNone)
                                (match (rt-opt-cat-clone cat-opt)
                                  [(CatSome csh)
                                   (let-view ([cat (shared-deref csh)] [(tn tnl) (cstring-view (field inner table-name))])
                                     (rt-catalog-find-table cat tn tnl))]
                                  [(CatNone) (TmNone)]))])
                   (let-view ([(cs cn) (vec-slice conj)])
                     (handle
                       (rt-qp-explain-single-table! env tmo cs cn null-cs null-cs null-cs #f #f 0 0 oid orows)
                       [(RtExecSubq sub-env subq esl sub-out)
                        (let ([saved-esl (field sub-env early-stop-limit)])
                          (set-field! sub-env early-stop-limit esl)
                          (var [no-pipe : (OptionalBox SqlPipeline) (box-empty #:types (SqlPipeline))])
                          (let ([src (rt-exec-select-stmt-with-cache! sub-env subq no-pipe sub-out)])
                            (set-field! sub-env early-stop-limit saved-esl)
                            src))]))))
               (with-view ([sb inner -> select])
                 (let-view ([(ss sn) (optional-box-view sb)])
                   (when (> sn 0)
                     (let-view ([sel (slice-at ss 0)])
                       (with-view ([cs sel -> cores])
                         (let-view ([(cxs cn) (boxed-slice-view cs)])
                           (when (> cn 0)
                             (let-view ([c0 (slice-at cxs 0)])
                               (with-view ([fr c0 -> from] [we c0 -> where-expr])
                                 (let-view ([(fs fn) (boxed-slice-view fr)])
                                   (when (and (>= fidx 0) (< (zext u64 fidx) fn))
                                     (let-view ([fi (slice-at fs (zext u64 fidx))])
                                       (let-view ([(ws wn) (optional-box-view we)])
                                         (when (> wn 0) (let-view ([w0 (slice-at ws 0)]) (rt-collect-conjuncts! w0 conj))))
                                       (let ([tmo (rt-qp-resolve-table! env fi)])
                                         (let-view ([(cjs cjn) (vec-slice conj)])
                                           (handle
                                             (rt-qp-explain-single-table! env tmo cjs cjn (field fi table-name) (field fi alias)
                                                                          (field fi indexed-by) (field fi not-indexed) hc cm 0 oid orows)
                                             [(RtExecSubq sub-env subq esl sub-out)
                                              (let ([saved-esl (field sub-env early-stop-limit)])
                                                (set-field! sub-env early-stop-limit esl)
                                                (var [no-pipe : (OptionalBox SqlPipeline) (box-empty #:types (SqlPipeline))])
                                                (let ([src (rt-exec-select-stmt-with-cache! sub-env subq no-pipe sub-out)])
                                                  (set-field! sub-env early-stop-limit saved-esl)
                                                  src))]))))))))))))))))])
          [(RtExecSubq sub-env subq esl sub-out)
           (let ([saved-esl (field sub-env early-stop-limit)])
             (set-field! sub-env early-stop-limit esl)
             (var [no-pipe : (OptionalBox SqlPipeline) (box-empty #:types (SqlPipeline))])
             (let ([src (rt-exec-select-stmt-with-cache! sub-env subq no-pipe sub-out)])
               (set-field! sub-env early-stop-limit saved-esl)
               src))])
      (set-field! out rows out-rows)
      RT_SQLITE_OK))))
