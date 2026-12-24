#lang bedrock

;; 0-Unsafe, Z3-Verified Volcano Streaming Query Planner & Cursor Helpers
;; (`sqlite/sql-volcano-plan.rkt`).
;;
;; Migrates Volcano plan routing, point-probe guards, range rebinding,
;; base/ordered/loose-skip node emission, canonical join column layout,
;; projection planning, compound UNION ALL planning, streaming GROUP BY
;; planning, and join operator emission from `scans.brk`, `stream.brk`,
;; `plan.brk`, and `join-plan.brk`.

(require (for-syntax racket/base)
         bedrock/std/vec
         bedrock/std/cstring
         bedrock/std/optional-box
         bedrock/std/bytes-sugar
         "../common/bytes.rkt"
         "../storage/mvcc.rkt"
         "../runtime/volcano-expr.rkt"
         "../grammar/sql-lexer-safe.rkt"
         "../grammar/sql-parser-ast.rkt"
         "../common/sql-text.rkt"
         "../common/sql-cell.rkt"
         "../sql-core/sql-results.rkt"
         "../sql-core/sql-result-columns.rkt"
         "../sql-core/sql-table.rkt"
         "../sql-core/sql-index.rkt"
         "../sql-rows/sql-schema.rkt"
         "../sql-core/sql-collation.rkt"
         "../sql-core/sql-enums.rkt"
         "../sql-core/sql-functions.rkt"
         "../sql-core/sql-tree.rkt"
         "../sql-core/sql-scope.rkt"
         "../sql-rows/sql-bind.rkt"
         "../sql-core/sql-key-buffer.rkt"
         "../sql-core/sql-range.rkt"
         "../sql-core/sql-join.rkt"
         "../sql-core/sql-plan-expr.rkt"
         "../sql-core/sql-plan-columns.rkt"
         "sql-plan-source.rkt"
         "sql-plan-probe.rkt"
         "sql-plan-or.rkt"
         "sql-plan-base.rkt"
         "sql-plan-ordered.rkt"
         "sql-plan-join.rkt"
         "sql-plan-steps.rkt"
         "../sql-core/sql-plan.rkt"
         "sql-plan-bind.rkt"
         "sql-plan-exists.rkt"
         "../sql-core/sql-stream.rkt"
         "../sql-core/sql-aggregate-expressions.rkt"
         (only-in "../runtime/funcs.rkt"
                  AGG_COUNT_STAR AGG_COUNT AGG_SUM AGG_TOTAL AGG_AVG AGG_MIN AGG_MAX))

(provide sql-volcano-schema-table?
         sql-volcano-select-route! sql-volcano-ctes
         sql-volcano-point-probe?
         sql-volcano-note-range!
         sql-volcano-emit-base-node!
         sql-volcano-emit-ordered-node!
         sql-volcano-emit-loose-skip!
         sql-volcano-build-canonical-join-cols!
         sql-volcano-projection-plan!
         sql-volcano-join-inputs-shape!
         sql-volcano-join-remap!
         sql-volcano-join-combine!
         sql-volcano-empty-join!
         sql-volcano-compound-plan!
         sql-volcano-group-plan!
         sql-volcano-group-finish!
         VJoinChild VJoinUsingErr VJoinBindLookup VJoinBindHash VJoinBindNested
         VCompoundOpenBranch VCompoundSrcWidth
         VGroupLoose VGroupOpenSource VGroupProject)

;; ============================================================================
;; Effects
;; ============================================================================

;; Emits child `src` onto `SqlPlan` with pushed predicate ids `push[0..np]`.
;; Returns 1 = ok, 0 = decline, -1 = SQL error.
(define-effect (VJoinChild [plan : (Mut SqlPlan)] [src : i32] [push : (Ref (Slice i32 np))] [np : u64]) -> i32 #:call)

;; Report "cannot join using column <name>" SQL error on `ExecEnv`.
(define-effect (VJoinUsingErr [col : (Ref (Slice u8 n))] [n : u64]) -> Unit #:call)

;; Bridge handlers (implemented in `core_bridge.rkt`, zero `.brk` lines!) that
;; gather borrowed `(OptionalBox SqlExpr)` pointers by index and call
;; `sql-plan-bind-lookup!` / `sql-plan-bind-hash!` / `sql-plan-bind-nested!`.
(define-effect (VJoinBindLookup [plan : (Mut SqlPlan)]
                                [op : (Ref SqlJoinOperator)]
                                [tid : i32] [tm : (Ref SqlTable)] [clustered-idx : i32]
                                [label : (Ref (Slice u8 ll))] [ll : u64]
                                [im : (Ref SqlIndex)] [has-im : bool]
                                [mask : u64]
                                [push : (Ref (Slice i32 np))] [np : u64]
                                [res : (Ref (Slice i32 nr))] [nr : u64]) -> bool #:call)
(define-effect (VJoinBindHash [plan : (Mut SqlPlan)]
                              [op : (Ref SqlJoinOperator)]
                              [res : (Ref (Slice i32 nr))] [nr : u64]) -> bool #:call)
(define-effect (VJoinBindNested [plan : (Mut SqlPlan)]
                                [op : (Ref SqlJoinOperator)]
                                [pairs : (Ref (Slice SqlJoinPair np))] [np : u64]
                                [res : (Ref (Slice i32 nr))] [nr : u64]) -> bool #:call)

;; Compound UNION ALL callbacks (2 tiny `.brk` hooks)
(define-effect (VCompoundOpenBranch [plan : (Mut SqlPlan)] [idx : u64]) -> i32 #:call)
(define-effect (VCompoundSrcWidth [branch : u64] [src : u64]) -> i32 #:call)

;; Streaming GROUP BY callbacks (3 tiny `.brk` hooks)
(define-effect (VGroupLoose) -> bool #:call)
(define-effect (VGroupOpenSource [plan : (Mut SqlPlan)] [single : bool] [outer : bool]) -> i32 #:call)
(define-effect (VGroupProject [plan : (Mut SqlPlan)] [positions : (Ref (Slice i64 ng))] [ng : u64]) -> i32 #:call)

;; ============================================================================
;; Local Helpers (0 unsafe)
;; ============================================================================

(define-fn (cstr-ci-eq? [c : (Ref CString)] [lit : Bytes]) -> bool
  (let-view ([(cs cn) (cstring-view c)]
             [(ls ln) (bytes-slice lit)])
    (and (= cn ln) (= (slice-cmp-nocase cs ls cn) 0))))

(define-fn (sql-volcano-schema-table? [name : (Ref CString)]) -> bool
  (let-view ([(cs cn) (cstring-view name)])
    (slice-match-ci cs cn
      ["sqlite_master"      #t]
      ["sqlite_schema"      #t]
      ["sqlite_temp_master" #t]
      ["sqlite_temp_schema" #t]
      [else                 #f])))

(define-fn (opt-expr-has-agg-or-win? [ob : (Ref (OptionalBox SqlExpr))]) -> bool
  (let-view ([(xs n) (optional-box-view ob)])
    (and (> n 0)
         (let-view ([e (slice-at xs 0)])
           (or (field (field e facts) aggregate) (field (field e facts) window))))))

(define-fn (opt-expr-int-pos [ob : (Ref (OptionalBox SqlExpr))]) -> i64
  (let-view ([(xs n) (optional-box-view ob)])
    (if (> n 0)
        (let-view ([e (slice-at xs 0)])
          (if (and (= (field e kind) EXPR_LIT) (= (field (field e lit) tag) SQLITE_INTEGER))
              (field (field e lit) i)
              0))
        0)))

(define-fn (bytes-cstr-len [b : (Ref Bytes)]) -> u64
  (let-view ([(s n) (bytes-slice b)])
    (loop ([i : u64 0]) #:invariant (<= i n)
      (if (and (< i n) (!= (slice-ref s i) 0)) (recur (+! i 1)) i))))

(define-fn (empty-cols-vec) -> SqlResultColumns #:inline always
  (SqlResultColumns (vec-into-boxed-slice (vec-new #:types (SqlResultColumn)))))

(define-fn (col-expr-coll [colls : (Ref SqlCollations)] [e : (Ref SqlExpr)]
                          [sc : (Ref (Slice SqlResultColumn nc))] [nc : u64]
                          [has-rowid : bool]) -> u8
  (var [str : i32 0])
  (handle
    (sql-expr-collation-strength colls e #t str)
    [(ScopeColBind ce out-aff out-coll)
     (if (cstring-null? (field ce col))
         #f
         (let ([h (sql-scope-find-col sc nc has-rowid (field ce tbl) (field ce col))])
           (when (> (field h status) 0)
             (mut-set! out-aff (field h affinity))
             (mut-set! out-coll (field h collation)))
           (> (field h status) 0)))]))

;; ============================================================================
;; 1. Select Route & Single-Table Point-Probe Check
;; ============================================================================

(define-fn (sql-volcano-select-route! #:forall (T)
                                      [udfs : (Ref (SqlFunctions T))]
                                      [cores : (Ref (Slice SqlCore ncores))] [ncores : u64]
                                      [c : (Ref SqlCore)]
                                      [order-by : (Ref (Slice SqlTerm on))] [on : u64]
                                      [limited : bool] [offset : bool] [compound : bool]
                                      [out : (Mut SqlPlanRoute)]) -> bool
  (let ([nf (with-view ([fr c -> from]) (trunc i32 (boxed-slice-len fr)))]
        [ni (with-view ([it c -> items]) (trunc i32 (boxed-slice-len it)))]
        [ng (with-view ([gb c -> group-by]) (trunc i32 (boxed-slice-len gb)))])
    (var [facts : SqlPlanFacts
          (SqlPlanFacts nf ni ng (trunc i32 on)
                        (field c is-values) (field c distinct)
                        (not (box-empty? (field c where-expr)))
                        (not (box-empty? (field c having-expr)))
                        limited offset compound
                        #f #f #f #f #f)])
    (if compound
        (for-index ([i ncores])
          (when (< (+ i 1) ncores)
            (let-view ([cur (slice-at cores i)])
              (when (!= (field cur next-op) COMP_UNION_ALL) (return #f)))))
        (begin
          (when (with-view ([es udfs -> entries]) (> (vec-len es) 0))
            (set-field! facts custom (sql-custom-aggregates? udfs c order-by on)))
          (var [ord-agg : bool #f])
          (for-index ([i on])
            (when (not ord-agg)
              (let-view ([oi (slice-at order-by i)])
                (when (with-view ([ex oi -> expr]) (opt-expr-has-agg-or-win? ex))
                  (set! ord-agg #t)))))
          (set-field! facts order-agg ord-agg)
          (set-field! facts window (field (field c facts) window))
          (set-field! facts aggregate
            (and (field (field c facts) aggregate) (= ng 0) (not (field facts having))))
          (set-field! facts outer (field (field c facts) outer))))
    (sql-plan-route! facts out)))

;; What the subqueries of a condition need: 0 if one has to run for each
;; row, 1 if there is none, or 2 if they can run before the first row.
(define-fn (condition-reads [slot : (Ref (OptionalBox SqlExpr))]) -> i32
  (use-view [(xs n) (optional-box-view slot)])
  (when (or (= n 0) (not (sql-opt-subquery? slot))) (return 1))
  (let-view ([e (slice-at xs 0)]) (if (sql-subquery-per-row? e) 0 2)))

;; A streaming plan can read a common table only through a subquery in a
;; condition or in FROM. Returns 0 if the statement uses one elsewhere, 1
;; if it reads none, or 2 if they must be evaluated before it is planned.
(define-fn (sql-volcano-ctes [s : (Ref SqlSelect)]) -> i32
  (var [reads : i32 1])
  (use-view [(ts nt) (boxed-slice-view (field s ctes))]
            [(cs nc) (boxed-slice-view (field s cores))]
            [(os no) (boxed-slice-view (field s order-by))])
  (when (or (sql-opt-subquery? (field s limit-expr)) (sql-opt-subquery? (field s offset-expr))
            ;; This sort would need all rows at once.
            (and (> no 0) (box-empty? (field s limit-expr))))
    (return 0))
  (for-index ([i no])
    (let-view ([o (slice-at os i)])
      (when (sql-opt-subquery? (field o expr)) (return 0))))
  (for-index ([i nc])
    (let-view ([c (slice-at cs i)])
      (use-view [(is ni) (boxed-slice-view (field c items))]
                [(fs nf) (boxed-slice-view (field c from))]
                [(gs ng) (boxed-slice-view (field c group-by))])
      (when (or (field c is-values) (sql-opt-subquery? (field c having-expr))) (return 0))
      (for-index ([j ni])
        (let-view ([it (slice-at is j)])
          (when (sql-opt-subquery? (field it expr)) (return 0))))
      (for-index ([j ng])
        (let-view ([g (slice-at gs j)])
          (when (sql-opt-subquery? g) (return 0))))
      (let ([r (condition-reads (field c where-expr))])
        (when (= r 0) (return 0))
        (set! reads (max reads r)))
      (for-index ([j nf])
        (let-view ([f (slice-at fs j)])
          (let ([r (condition-reads (field f on-expr))])
            (when (or (= r 0) (field f is-tvf)) (return 0))
            (set! reads (if (box-empty? (field f subq)) (max reads r) 2)))
          (for-index ([t nt])
            (let-view ([cte (slice-at ts t)])
              (when (sql-name=? (field f table-name) (field cte name)) (return 0))))))))
  reads)

(define-fn (sql-volcano-point-probe? [c : (Ref SqlCore)] [tm : (Ref SqlTable)]) -> bool
  (with-view ([we c -> where-expr])
    (let-view ([(ws wn) (optional-box-view we)])
      (when (= wn 0) (return #f))
      (let-view ([w (slice-at ws 0)])
        (when (or (!= (field w kind) EXPR_BIN) (!= (field w op) TOK_EQ)) (return #f))
        (let ([found-a
               (with-view ([ea w -> a])
                 (let-view ([(as an) (optional-box-view ea)])
                   (and (> an 0) (let-view ([a0 (slice-at as 0)]) (= (field a0 kind) EXPR_COL)))))])
          (if found-a
              (with-view ([ea w -> a])
                (let-view ([(as an) (optional-box-view ea)])
                  (if (> an 0)
                      (let-view ([col-e (slice-at as 0)])
                        (point-probe-col? col-e tm))
                      #f)))
              (with-view ([eb w -> b])
                (let-view ([(bs bn) (optional-box-view eb)])
                  (if (> bn 0)
                      (let-view ([col-e (slice-at bs 0)])
                        (if (= (field col-e kind) EXPR_COL)
                            (point-probe-col? col-e tm)
                            #f))
                      #f)))))))))

(define-fn (point-probe-col? [col-e : (Ref SqlExpr)] [tm : (Ref SqlTable)]) -> bool
  (with-view ([cname col-e -> col])
    (when (cstring-null? cname) (return #f))
    (let ([ci (let-view ([(cs cn) (cstring-view cname)]) (sql-table-column tm cs cn))])
      (if (>= ci 0)
          (let* ([lay (field tm layout)]
                 [is-pk-int (= ci (field lay int-pk-col))]
                 [is-single-pk (and (= (field lay n-pk-cols) 1)
                                    (= (array-ref (field lay pk-cols) 0) ci))]
                 [is-uniq (with-view ([cols tm -> cols])
                            (vec-with-ref cols (zext u64 ci)
                              (lambda (f) (field f is-unique)) #f))])
            (or is-pk-int is-uniq is-single-pk))
          (let-view ([(cs cn) (cstring-view cname)])
            (slice-match-ci cs cn
              ["rowid"   #t]
              ["_rowid_" #t]
              ["oid"     #t]
              [else      #f]))))))

;; ============================================================================
;; 2. Range Rebind Candidate Analysis (`volcano-range-filter` & `volcano-note-range`)
;; ============================================================================

(define-fn (range-filter-walk [p : (Ref SqlExpr)] [range : (Ref SqlExpr)]
                              [seen : (Mut i32)] [depth : i32]) -> bool
  (when (> depth 96) (return #f))
  (when (sql-expr-struct-eq? p range)
    (mut-set! seen (+ (deref seen) 1))
    (return #t))
  (when (!= (field p kind) EXPR_BIN) (return #f))
  (let ([op (field p op)])
    (when (= op TOK_AND)
      (let ([ok-a (with-view ([ea p -> a])
                    (let-view ([(as an) (optional-box-view ea)])
                      (or (= an 0)
                          (let-view ([a0 (slice-at as 0)])
                            (range-filter-walk a0 range seen (+ depth 1))))))]
            [ok-b (with-view ([eb p -> b])
                    (let-view ([(bs bn) (optional-box-view eb)])
                      (or (= bn 0)
                          (let-view ([b0 (slice-at bs 0)])
                            (range-filter-walk b0 range seen (+ depth 1))))))])
        (return (and ok-a ok-b))))
    (and (= op TOK_EQ)
         (with-view ([ea p -> a])
           (let-view ([(as an) (optional-box-view ea)])
             (and (> an 0) (let-view ([a0 (slice-at as 0)]) (= (field a0 kind) EXPR_COL)))))
         (with-view ([eb p -> b])
           (let-view ([(bs bn) (optional-box-view eb)])
             (and (> bn 0) (let-view ([b0 (slice-at bs 0)]) (= (field b0 kind) EXPR_COL))))))))

(define-fn (range-filter-opt [ob : (Ref (OptionalBox SqlExpr))] [range : (Ref SqlExpr)]
                             [seen : (Mut i32)]) -> bool
  (let-view ([(xs n) (optional-box-view ob)])
    (if (= n 0)
        #t
        (let-view ([e (slice-at xs 0)])
          (range-filter-walk e range seen 0)))))

(define-fn (opt-expr-param-idx [ob : (Ref (OptionalBox SqlExpr))]) -> i32
  (let-view ([(xs n) (optional-box-view ob)])
    (if (> n 0)
        (let-view ([e (slice-at xs 0)])
          (if (= (field e kind) EXPR_PARAM) (field e param-idx) 0))
        0)))

(define-fn (sql-volcano-note-range! #:forall (T)
                                    [stream : (Mut (SqlStream T))]
                                    [tx : (Ref TxState)]
                                    [s : (Ref SqlSelect)]
                                    [range : (Ref SqlExpr)]
                                    [n-params : i32]
                                    [out-lo : (Mut i32)]
                                    [out-hi : (Mut i32)]) -> bool
  (when (or (not (box-empty? (field s limit-expr)))
            (not (box-empty? (field s offset-expr)))
            (with-view ([ob s -> order-by]) (> (boxed-slice-len ob) 0))
            (with-view ([cs s -> cores]) (!= (boxed-slice-len cs) 1)))
    (return #f))
  (var [seen : i32 0])
  (var [ok : bool #t])
  (with-view ([cs s -> cores])
    (let-view ([(cxs cn) (boxed-slice-view cs)])
      (when (= cn 1)
        (let-view ([c0 (slice-at cxs 0)])
          (unless (with-view ([we c0 -> where-expr]) (range-filter-opt we range seen))
            (set! ok #f))
          (when ok
            (with-view ([fr c0 -> from])
              (let-view ([(fs fn) (boxed-slice-view fr)])
                (for-index ([i fn])
                  (when ok
                    (let-view ([fi (slice-at fs i)])
                      (when (or (not (box-empty? (field fi subq)))
                                (not (box-empty? (field fi tvf-expr)))
                                (not (with-view ([oe fi -> on-expr]) (range-filter-opt oe range seen))))
                        (set! ok #f))))))))))))
  (when (or (not ok) (!= seen 1)) (return #f))
  (var [lo-idx : i32 0])
  (var [hi-idx : i32 0])
  (cond
    [(and (= (field range kind) EXPR_BETWEEN) (not (field range negated)))
     (set! lo-idx (with-view ([eb range -> b]) (opt-expr-param-idx eb)))
     (set! hi-idx (with-view ([ec range -> c]) (opt-expr-param-idx ec)))]
    [(and (= (field range kind) EXPR_BIN) (= (field range op) TOK_EQ))
     (let ([a-is-col (with-view ([ea range -> a])
                       (let-view ([(as an) (optional-box-view ea)])
                         (and (> an 0) (let-view ([a0 (slice-at as 0)]) (= (field a0 kind) EXPR_COL)))))])
       (let ([pidx (if a-is-col
                       (with-view ([eb range -> b]) (opt-expr-param-idx eb))
                       (with-view ([ea range -> a]) (opt-expr-param-idx ea)))])
         (set! lo-idx pidx)
         (set! hi-idx pidx)))]
    [else (return #f)])
  (when (or (<= lo-idx 0) (<= hi-idx 0)) (return #f))
  (unless (sql-stream-can-rebind! stream tx lo-idx hi-idx n-params) (return #f))
  (mut-set! out-lo lo-idx)
  (mut-set! out-hi hi-idx)
  #t)

;; ============================================================================
;; 3. Direct Base / Ordered / Loose-Skip Node Emission onto `SqlPlan`
;; ============================================================================

(define-fn (sql-volcano-emit-base-node! [plan : (Mut SqlPlan)]
                                        [tm : (Ref SqlTable)] [tid : i32] [has-rich : bool]
                                        [label : (Ref (Slice u8 ll))] [ll : u64]
                                        [indexes : (Ref SqlIndexes)] [has-indexes : bool]
                                        [im : (Ref SqlIndex)] [has-im : bool]
                                        [path : (Ref SqlBasePlan)]
                                        [terms : (Ref (Slice (OptionalBox SqlExpr) nt))] [nt : u64]
                                        [ids : (Ref (Slice i32 nid))] [nid : u64]
                                        [params : (Ref (Slice SqlResultCell np))] [np : u64]
                                        [colls : (Ref SqlCollations)]
                                        [enums : (Ref SqlEnums)] [has-enums : bool]
                                        [out-is-range : (Mut bool)]) -> bool
  #:effects (PlanHasUdf PlanExprKey)
  (mut-set! out-is-range #f)
  (let ([ncols (field (field tm layout) ncols)]
        [without (!= (field (field tm layout) without-rowid) 0)]
        [mode (field path mode)]
        [mask (field path mask)]
        [off (field path offset)])
    (when (or has-rich (<= ncols 0) (> ncols 64)) (return #f))
    (let ([cid (if without
                   (if has-indexes (sql-table-clustered-idx indexes tm) (field path clustered-idx))
                   -1)])
      (var [ok : bool #f])
      (cond
        [(= mode SCAN_MODE_EMPTY)
         (set! ok (sql-plan-empty! plan ncols))]
        [(= mode SCAN_MODE_PK_POINT)
         (set! ok (and (sql-compile-source! plan tid tm)
                       (begin
                         (when (and without (>= cid 0)) (sql-plan-clustered! plan cid))
                         (sql-plan-point! plan (field (field path pk) point-key) mask))))]
        [(= mode SCAN_MODE_SEC_IDX)
         (when (and has-im (sql-compile-source! plan tid tm))
           (when (and without (>= cid 0)) (sql-plan-clustered! plan cid))
           (when (sql-schema-plan! plan tm im)
             (let ([lo-b (with-view ([lk path -> lo]) (index-key-bytes lk))]
                   [hi-b (with-view ([hk path -> hi]) (index-key-bytes hk))])
               (set! ok (let-view ([(ls ln) (bytes-slice lo-b)] [(hs hn) (bytes-slice hi-b)])
                          (sql-plan-seek! plan ls ln hs hn off #f (field path covering) mask))))))
         (when (and ok (= nid 0) (= nt 1)) (mut-set! out-is-range #t))]
        [(= mode SCAN_MODE_IN_LIST)
         (set! ok (and has-indexes (sql-compile-source! plan tid tm)
                       (begin
                         (when (and without (>= cid 0)) (sql-plan-clustered! plan cid))
                         (with-view ([ip path -> inp])
                           (sql-compile-probes! plan tm indexes ip #f mask)))))]
        [(= mode SCAN_MODE_OR_UNION)
         (set! ok (and has-indexes
                       (with-view ([op path -> orp])
                         (sql-compile-or! plan tm indexes tid op ncols mask))))]
        [(= mode SCAN_MODE_PK_RANGE)
         (set! ok (and (sql-compile-source! plan tid tm)
                       (begin
                         (when (and without (>= cid 0)) (sql-plan-clustered! plan cid))
                         (sql-plan-scan! plan (field (field path pk) lo) (field (field path pk) hi) off #f mask))))
         (when (and ok (= nid 0) (= nt 1)) (mut-set! out-is-range #t))]
        [else
         (set! ok (and (sql-compile-source! plan tid tm)
                       (begin
                         (when (and without (>= cid 0)) (sql-plan-clustered! plan cid))
                         (sql-plan-scan! plan (field (field path pk) lo) (field (field path pk) hi) off #f mask))))])
      (unless (and ok (sql-plan-set-top-table-schema! plan tm label ll colls (not without)))
        (return #f))
      (when (> nid 0)
        (unless (sql-plan-bind-filter! plan terms nt ids nid #t params np colls enums has-enums)
          (return #f)))
      #t)))

(define-fn (sql-volcano-emit-ordered-node! [plan : (Mut SqlPlan)]
                                           [tm : (Ref SqlTable)] [tid : i32] [has-rich : bool]
                                           [clustered-idx : i32]
                                           [label : (Ref (Slice u8 ll))] [ll : u64]
                                           [im : (Ref SqlIndex)] [has-im : bool]
                                           [path : (Ref SqlOrderedPlan)]
                                           [low : (Ref SqlIndexKey)] [high : (Ref SqlIndexKey)]
                                           [terms : (Ref (Slice (OptionalBox SqlExpr) nt))] [nt : u64]
                                           [ids : (Ref (Slice i32 nid))] [nid : u64]
                                           [has-proj : bool]
                                           [projs : (Ref (Slice SqlProjected npr))] [npr : u64]
                                           [direct : (Ref (Slice i32 ndir))] [ndir : u64]
                                           [params : (Ref (Slice SqlResultCell np))] [np : u64]
                                           [colls : (Ref SqlCollations)]
                                           [enums : (Ref SqlEnums)] [has-enums : bool]) -> bool
  #:effects (PlanHasUdf PlanExprKey)
  (let ([ncols (field (field tm layout) ncols)]
        [without (!= (field (field tm layout) without-rowid) 0)]
        [cid (if (>= clustered-idx 0) clustered-idx (field path clustered-idx))]
        [mask (field path mask)]
        [off (field path offset)]
        [rev (field path reverse)])
    (when (or has-rich (<= ncols 0) (> ncols 64)) (return #f))
    (var [ok : bool #f])
    (cond
      [(field path empty)
       (set! ok (sql-plan-empty! plan ncols))]
      [has-im
       (when (sql-compile-source! plan tid tm)
         (when (and without (>= cid 0)) (sql-plan-clustered! plan cid))
         (when (sql-schema-plan! plan tm im)
           (let ([lo-b (index-key-bytes low)] [hi-b (index-key-bytes high)])
             (set! ok (let-view ([(ls ln) (bytes-slice lo-b)] [(hs hn) (bytes-slice hi-b)])
                        (sql-plan-seek! plan ls ln hs hn off rev (field path covering) mask))))))]
      [else
       (set! ok (and (sql-compile-source! plan tid tm)
                     (begin
                       (when (and without (>= cid 0)) (sql-plan-clustered! plan cid))
                       (sql-plan-scan! plan (field path lo) (field path hi) off rev mask))))])
    (unless (and ok (sql-plan-set-top-table-schema! plan tm label ll colls (not without)))
      (return #f))
    (when (> nid 0)
      (unless (sql-plan-bind-filter! plan terms nt ids nid #t params np colls enums has-enums)
        (return #f)))
    (when has-proj
      (let ([emp-o (vec-new #:types (SqlTerm))]
            [lim (if (field path empty) #xffffffffffffffff (field path limit))])
        (let-view ([(os on) (vec-slice emp-o)])
          (unless (sql-plan-bind-output! plan projs npr direct ndir #f os on lim 0
                                         params np colls enums has-enums)
            (return #f)))))
    #t))

(define-fn (sql-volcano-emit-loose-skip! [plan : (Mut SqlPlan)]
                                         [tm : (Ref SqlTable)] [tid : i32] [has-rich : bool]
                                         [clustered-idx : i32]
                                         [im : (Ref SqlIndex)] [col-ci : i32]
                                         [c : (Ref SqlCore)]
                                         [limits : (Ref SqlPlanLimits)]
                                         [params : (Ref (Slice SqlResultCell np))] [np : u64]
                                         [colls : (Ref SqlCollations)]
                                         [enums : (Ref SqlEnums)] [has-enums : bool]) -> bool
  #:effects (PlanHasUdf PlanExprKey)
  (let ([ncols (field (field tm layout) ncols)]
        [without (!= (field (field tm layout) without-rowid) 0)]
        [cp (sql-plan-checkpoint plan)])
    (when (or has-rich (<= ncols 0) (> ncols 64) (< col-ci 0) (>= col-ci ncols)) (return #f))
    (let* ([aff (with-view ([cols tm -> cols])
                  (vec-with-ref cols (zext u64 col-ci) (lambda (f) (field f affinity)) AFF_NONE))]
           [coll (with-view ([cols tm -> cols])
                   (vec-with-ref cols (zext u64 col-ci) (lambda (f) (sql-field-collation colls f)) COLL_BINARY))]
           [desc (array-ref (field im desc) 0)]
           [lossless (sql-schema-lossless? tm im 0)])
      (unless (and (sql-compile-source! plan tid tm)
                   (begin
                     (when (and without (>= clustered-idx 0)) (sql-plan-clustered! plan clustered-idx))
                     (and (sql-schema-plan! plan tm im)
                          (sql-plan-loose! plan col-ci aff desc lossless))))
        (sql-plan-rollback! plan cp)
        (return #f))
      (var [col-name : Bytes (bytes-empty)])
      (with-view ([its c -> items])
        (let-view ([(ixs in) (boxed-slice-view its)])
          (when (> in 0)
            (let-view ([it (slice-at ixs 0)])
              (with-view ([al it -> alias] [ex it -> expr])
                (if (not (cstring-null? al))
                    (let-view ([(s n) (cstring-view al)]) (bytes-append-slice! col-name s n))
                    (let-view ([(es en) (optional-box-view ex)])
                      (if (> en 0)
                          (let-view ([e (slice-at es 0)])
                            (cond
                              [(and (= (field e kind) EXPR_COL) (not (cstring-null? (field e col))))
                               (let-view ([(s n) (cstring-view (field e col))]) (bytes-append-slice! col-name s n))]
                              [(not (cstring-null? (field e raw-sql)))
                               (let-view ([(s n) (cstring-view (field e raw-sql))]) (bytes-append-slice! col-name s n))]
                              [else (let ([d (bytes-lit "column")])
                                      (let-view ([(s n) (bytes-slice d)]) (bytes-append-slice! col-name s n)))]))
                          (let ([d (bytes-lit "column")])
                            (let-view ([(s n) (bytes-slice d)]) (bytes-append-slice! col-name s n)))))))))))
      (let-view ([(ns nn) (bytes-slice col-name)])
        (sql-plan-set-top-single-col-schema! plan ns nn aff coll #f))
      (let ([emp-p (vec-new #:types (SqlProjected))]
            [emp-i (vec-new #:types (i32))]
            [emp-o (vec-new #:types (SqlTerm))])
        (let-view ([(ps pn) (vec-slice emp-p)] [(is in) (vec-slice emp-i)] [(os on) (vec-slice emp-o)])
          (unless (sql-plan-bind-output! plan ps pn is in #f os on
                                         (field limits limit) (field limits offset)
                                         params np colls enums has-enums)
            (sql-plan-rollback! plan cp)
            (return #f))))
      #t)))

;; ============================================================================
;; 4. Canonical Join Column Builder (`volcano-build-canonical-join-cols`)
;; ============================================================================

(define-fn (src-width [src : (Ref SqlPlanSource)]) -> u64
  (with-view ([sch src -> schema] [cols src -> columns])
    (let-view ([(ts tn) (optional-box-view sch)])
      (if (> tn 0)
          (let-view ([tm (slice-at ts 0)])
            (let ([nc (field (field tm layout) ncols)])
              (if (> nc 0) (zext u64 nc) 0)))
          (boxed-slice-len cols)))))

(define-fn (fill-src-cols! [src : (Ref SqlPlanSource)] [colls : (Ref SqlCollations)]
                           [dst : (Mut SqlResultColumns)] [start : u64]) -> u64
  (with-view ([sch src -> schema] [cols src -> columns] [al src -> alias])
    (let-view ([(ts tn) (optional-box-view sch)])
      (if (> tn 0)
          (let-view ([tm (slice-at ts 0)])
            (let ([nc (field (field tm layout) ncols)])
              (when (<= nc 0) (return 0))
              (with-view #:mut ([ov dst -> values])
                (let-view #:mut ([(ds dn) (boxed-slice-mut-view ov)])
                  (if (not (cstring-null? al))
                      (let-view ([(ls ln) (cstring-view al)])
                        (ignore (sql-columns-table! ds dn start tm ls ln #f colls)))
                      (with-view ([tnm tm -> name])
                        (let ([tl (bytes-cstr-len tnm)])
                          (let-view ([(ls lcap) (bytes-slice tnm)])
                            (let ([take (min tl lcap)])
                              (let-view ([sub (sub-slice ls 0 take)])
                                (ignore (sql-columns-table! ds dn start tm sub take #f colls))))))))))
              (zext u64 nc)))
          (let-view ([(cs cn) (boxed-slice-view cols)])
            (when (> cn 0)
              (with-view #:mut ([ov dst -> values])
                (let-view #:mut ([(ds dn) (boxed-slice-mut-view ov)])
                  (ignore (sql-columns-copy! ds dn start cs cn 0)))))
            cn)))))

(define-fn (join-add-result-cols! [jn : (Mut SqlJoinNames)]
                                  [cols : (Ref (Slice SqlResultColumn n))] [n : u64]
                                  [right : bool] [ignore-hidden : bool]) -> Unit
  (for-index ([i n])
    (let-view ([c (slice-at cols i)])
      (let ([skip-name (and ignore-hidden (field c hidden))])
        (with-view ([nm c -> name] [tb c -> table])
          (let ([has-n (and (not skip-name) (not (cstring-null? nm)))]
                [has-t (not (cstring-null? tb))])
            (let-view ([(ns nl) (cstring-view nm)] [(ts tl) (cstring-view tb)])
              (let ([nn (if has-n nl 0)] [tn (if has-t tl 0)])
                (let-view ([nsub (sub-slice ns 0 nn)] [tsub (sub-slice ts 0 tn)])
                  (sql-join-column! jn right nsub nn has-n tsub tn has-t
                    (field c affinity) (field c collation)))))))))))

(define-fn (match-result-cols! [left : (Ref (Slice SqlResultColumn nl))] [nl : u64]
                               [right : (Ref (Slice SqlResultColumn nr))] [nr : u64]
                               [natural : bool]
                               [using-cols : (Ref (BoxedSlice CString))]
                               [bounded : bool] [ignore-hidden : bool] [pk : i32]
                               [out : (Mut SqlJoinLayout)]) -> Unit
  (let ([nu (boxed-slice-len using-cols)])
    (when (and (not natural) (= nu 0))
      (mut-set! out (SqlJoinLayout (array-repeat (SqlJoinPair 0 0 0 0 0) 32) 0 0 0 -1 -1 #f))
      (return))
    (var [jn : SqlJoinNames (sql-join-names)])
    (join-add-result-cols! jn left nl #f ignore-hidden)
    (join-add-result-cols! jn right nr #t ignore-hidden)
    (unless natural
      (let-view ([(us un) (boxed-slice-view using-cols)])
        (for-index ([u un])
          (let-view ([uc (slice-at us u)])
            (let-view ([(s n) (cstring-view uc)])
              (sql-join-using! jn s n))))))
    (sql-join-layout! jn natural bounded pk out)))

(define-fn (sql-volcano-build-canonical-join-cols! [c : (Ref SqlCore)]
                                                   [sources : (Ref (Slice SqlPlanSource nf))] [nf : u64]
                                                   [handle-nat-using : bool]
                                                   [colls : (Ref SqlCollations)]
                                                   [out : (Mut SqlResultColumns)]
                                                   [out-ncols : (Mut i32)]) -> bool
  (sql-columns-drop! out)
  (mut-set! out-ncols 0)
  (var [max-cols : u64 0])
  (for-index ([i nf])
    (let-view ([src (slice-at sources i)])
      (set! max-cols (+ max-cols (src-width src)))))
  (when (= max-cols 0) (return #t))
  (sql-columns-init! out max-cols)
  (var [cur-nc : u64 0])
  (with-view ([fr c -> from])
    (let-view ([(fs fn) (boxed-slice-view fr)])
      (for-index ([i nf])
        (let-view ([src (slice-at sources i)])
          (let ([rnc (src-width src)])
            (when (> rnc 0)
              (let ([needs-merge
                     (and handle-nat-using (> i 0) (< i fn)
                          (let-view ([fi (slice-at fs i)])
                            (or (field fi natural)
                                (> (with-view ([uc fi -> using-cols]) (boxed-slice-len uc)) 0))))])
                (if (not needs-merge)
                    (set! cur-nc (+ cur-nc (fill-src-cols! src colls out cur-nc)))
                    (begin
                      (var [rcols : SqlResultColumns (empty-cols-vec)])
                      (sql-columns-init! rcols rnc)
                      (let ([added (fill-src-cols! src colls rcols 0)])
                        (var [layout : SqlJoinLayout
                              (SqlJoinLayout (array-repeat (SqlJoinPair 0 0 0 0 0) 32) 0 0 0 -1 -1 #f)])
                        (when (< i fn)
                          (let-view ([fi (slice-at fs i)])
                            (with-view ([uc fi -> using-cols] [lv out -> values] [rv rcols -> values])
                              (let-view ([(ls ln) (boxed-slice-view lv)] [(rs rn) (boxed-slice-view rv)])
                                (let ([take-l (min cur-nc ln)] [take-r (min added rn)])
                                  (let-view ([lsub (sub-slice ls 0 take-l)] [rsub (sub-slice rs 0 take-r)])
                                    (match-result-cols! lsub take-l rsub take-r (field fi natural) uc #f #f -1 layout)))))))
                        (when (>= (field layout missing) 0)
                          (sql-columns-drop! out)
                          (return #f))
                        (let ([skip (field layout skip)])
                          (with-view #:mut ([ov out -> values])
                            (with-view ([rv rcols -> values])
                              (let-view #:mut ([(ds dn) (boxed-slice-mut-view ov)])
                                (let-view ([(rs rn) (boxed-slice-view rv)])
                                  (let ([take-r (min added rn)])
                                    (let-view ([rsub (sub-slice rs 0 take-r)])
                                      (ignore (sql-columns-copy! ds dn cur-nc rsub take-r skip))))))))
                          (for-index ([rc added])
                            (when (or (>= rc 64) (= (bitand skip (shl (zext u64 1) rc)) 0))
                              (set! cur-nc (+ cur-nc 1)))))))))))))))
  (mut-set! out-ncols (trunc i32 cur-nc))
  #t)

;; ============================================================================
;; 5. Projection Item Mapping (`bind-projection` front half)
;; ============================================================================

;; Builds `SqlProjection` and validates all items/stars.
;; Returns: 1 = ok (`out-n`, `out-explicit`, `out-has-map`), 0 = declined (require-expr),
;;          -1 = missing star table (`out-bad-item`), -2 = too many columns.
(define-fn (sql-volcano-projection-plan! [sc-cols : (Ref (Slice SqlResultColumn nsc))] [nsc : u64]
                                         [has-rowid : bool]
                                         [items : (Ref (Slice SqlItem ni))] [ni : u64]
                                         [require-expr : bool] [direct : bool]
                                         [out-n : (Mut i32)] [out-explicit : (Mut i32)]
                                         [out-has-map : (Mut bool)] [out-bad-item : (Mut i32)]
                                         [out-map : (Mut SqlProjection)]) -> i32
  (mut-set! out-n (trunc i32 ni))
  (mut-set! out-explicit 0)
  (mut-set! out-has-map #f)
  (mut-set! out-bad-item -1)
  (var [explicit : i32 0])
  (for-index ([i ni])
    (let-view ([it (slice-at items i)])
      (unless (field it is-star)
        (when (and require-expr (box-empty? (field it expr))) (return 0))
        (set! explicit (+ explicit 1)))))
  (mut-set! out-explicit explicit)
  (when (and (not direct) (= (zext u64 explicit) ni))
    (return 1))
  (var [m : SqlProjection (sql-projection nsc ni has-rowid)])
  (let ([nil : (Array u8 1) (array-make 0)])
    (let-view ([es (array-slice nil)])
      (let-view ([e0 (sub-slice es 0 0)])
        (for-index ([i nsc])
          (let-view ([c (slice-at sc-cols i)])
            (with-view ([tb c -> table] [nm c -> name])
              (let ([has-t (not (cstring-null? tb))]
                    [has-n (and direct (not (cstring-null? nm)))])
                (let-view ([(ts tl) (cstring-view tb)] [(ns nl) (cstring-view nm)])
                  (let ([tn (if has-t tl 0)] [nn (if has-n nl 0)])
                    (let-view ([tsub (sub-slice ts 0 tn)] [nsub (sub-slice ns 0 nn)])
                      (sql-projection-input! m tsub tn has-t nsub nn has-n (field c hidden)))))))))
        (var [tot : i32 (trunc i32 ni)])
        (for-index ([i ni])
          (let-view ([it (slice-at items i)])
            (let ([is-star (field it is-star)])
              (var [nres : i32 0])
              (if is-star
                  (with-view ([st it -> star-tbl])
                    (let ([has-t (not (cstring-null? st))])
                      (let-view ([(ts tl) (cstring-view st)])
                        (let ([tn (if has-t tl 0)])
                          (let-view ([tsub (sub-slice ts 0 tn)])
                            (set! nres (sql-projection-item! m #t tsub tn has-t e0 0 #f #f)))))))
                  (with-view ([ex it -> expr])
                    (let-view ([(exs exn) (optional-box-view ex)])
                      (if (and direct (> exn 0))
                          (let-view ([e (slice-at exs 0)])
                            (if (and (= (field e kind) EXPR_COL) (not (cstring-null? (field e col))))
                                (with-view ([et e -> tbl] [ec e -> col])
                                  (let ([has-t (not (cstring-null? et))]
                                        [rid (sql-rowid-name? e)])
                                    (let-view ([(ts tl) (cstring-view et)] [(cs cl) (cstring-view ec)])
                                      (let ([tn (if has-t tl 0)])
                                        (let-view ([tsub (sub-slice ts 0 tn)])
                                          (set! nres (sql-projection-item! m #f tsub tn has-t cs cl #t rid)))))))
                                (set! nres (sql-projection-item! m #f e0 0 #f e0 0 #f #f))))
                          (set! nres (sql-projection-item! m #f e0 0 #f e0 0 #f #f))))))
              (when (< nres 0)
                (mut-set! out-bad-item (trunc i32 i))
                (return nres))
              (set! tot nres))))
        (mut-set! out-n tot))))
  (mut-set! out-has-map #t)
  (mut-set! out-map m)
  1)

;; ============================================================================
;; 6. Streaming Join Operator Helpers (`join-plan.brk`)
;; ============================================================================

(define-fn (sql-volcano-join-inputs-shape! [c : (Ref SqlCore)] [outer : bool]
                                           [ordered : bool] [topk : bool]
                                           [inputs : (Mut (Slice SqlJoinInput cap))] [cap : u64]
                                           [shape : (Mut SqlJoinShape)]) -> bool
  (with-view ([fr c -> from])
    (let-view ([(fs nf) (boxed-slice-view fr)])
      (when (or (< nf 2) (> nf 64) (> nf cap)) (return #f))
      (for-index ([i nf])
        (let-view ([fi (slice-at fs i)])
          (slice-set! inputs i
            (SqlJoinInput (field fi join-kind)
                          (box-empty? (field fi subq))
                          (or (field fi natural)
                              (> (with-view ([uc fi -> using-cols]) (boxed-slice-len uc)) 0))
                          (field fi not-indexed)
                          0 0))))
      (let-view ([sub (sub-slice inputs 0 nf)])
        (sql-join-shape! sub nf outer ordered (field c distinct) topk shape)))))

(define-fn (sql-volcano-join-remap! [plan : (Mut SqlPlan)]
                                    [columns : (Ref (Slice i32 n))] [n : u64]) -> bool
  (let ([hr (sql-plan-node-preserves-rowid? plan 0)])
    (sql-plan-remap! plan columns n hr)))

(define-fn (sql-volcano-join-combine! [plan : (Mut SqlPlan)]
                                      [c : (Ref SqlCore)]
                                      [sources : (Ref (Slice SqlPlanSource nf))] [nf : u64]
                                      [tids : (Ref (Slice i32 nf))]
                                      [masks : (Ref (Slice u64 nf))]
                                      [indexes : (Ref SqlIndexes)]
                                      [op : (Ref SqlJoinOperator)]
                                      [push : (Ref (Slice i32 np))] [np : u64]
                                      [res : (Ref (Slice i32 nr))] [nr : u64]) -> i32
  #:effects (VJoinChild VJoinUsingErr VJoinBindLookup VJoinBindHash VJoinBindNested)
  (let* ([src-i (field op source)]
         [i (if (>= src-i 0) (zext u64 src-i) nf)]
         [method (field op method)])
    (when (>= i nf) (return -2))
    (if (or (= method PK_LOOKUP) (= method INDEX_LOOKUP))
        (let-view ([src (slice-at sources i)])
          (let ([tid (slice-ref tids i)]
                [mask (slice-ref masks i)]
                [slot (field op slot)])
            (with-view ([sch src -> schema] [al src -> alias])
              (let-view ([(ts tn) (optional-box-view sch)])
                (when (= tn 0) (return -2))
                (let-view ([tm (slice-at ts 0)])
                  (let ([cid (if (!= (field (field tm layout) without-rowid) 0)
                                 (sql-table-clustered-idx indexes tm)
                                 -1)]
                        [ok : bool
                         (let ([def-im (sql-index-empty)])
                           (if (>= slot 0)
                               (sql-index-at indexes slot
                                 (lambda (im)
                                   (let ([cidx (if (!= (field (field tm layout) without-rowid) 0)
                                                   (sql-table-clustered-idx indexes tm)
                                                   -1)])
                                     (if (not (cstring-null? al))
                                         (let-view ([(ls ln) (cstring-view al)])
                                           (perform VJoinBindLookup plan op tid tm cidx ls ln im #t mask push np res nr))
                                         (with-view ([tnm tm -> name])
                                           (let ([tl (bytes-cstr-len tnm)])
                                             (let-view ([(ls lc) (bytes-slice tnm)])
                                               (let ([take (min tl lc)])
                                                 (let-view ([sub (sub-slice ls 0 take)])
                                                   (perform VJoinBindLookup plan op tid tm cidx sub take im #t mask push np res nr)))))))))
                                 #f)
                               (let ([cidx (if (!= (field (field tm layout) without-rowid) 0)
                                               (sql-table-clustered-idx indexes tm)
                                               -1)])
                                 (if (not (cstring-null? al))
                                     (let-view ([(ls ln) (cstring-view al)])
                                       (perform VJoinBindLookup plan op tid tm cidx ls ln def-im #f mask push np res nr))
                                     (with-view ([tnm tm -> name])
                                       (let ([tl (bytes-cstr-len tnm)])
                                         (let-view ([(ls lc) (bytes-slice tnm)])
                                           (let ([take (min tl lc)])
                                             (let-view ([sub (sub-slice ls 0 take)])
                                               (perform VJoinBindLookup plan op tid tm cidx sub take def-im #f mask push np res nr))))))))))])
                    (ignore cid)
                    (unless ok (return -2))))))))
        (begin
          (let ([crc (perform VJoinChild plan src-i push np)])
            (when (< crc 0) (return -1))
            (when (= crc 0) (return -2)))
          (if (= method HASH_JOIN)
              (unless (perform VJoinBindHash plan op res nr) (return -2))
              (begin
                (var [layout : SqlJoinLayout
                      (SqlJoinLayout (array-repeat (SqlJoinPair 0 0 0 0 0) 32) 0 0 0 -1 -1 #f)])
                (let ([orig (field op original)])
                  (when orig
                    (with-view ([fr c -> from])
                      (let-view ([(fs fn) (boxed-slice-view fr)])
                        (when (< i fn)
                          (let-view ([fi (slice-at fs i)])
                            (with-view ([uc fi -> using-cols])
                              (let-view ([(lcs lnc) (sql-plan-node-cols plan 1)]
                                         [(rcs rnc) (sql-plan-node-cols plan 0)])
                                (match-result-cols! lcs lnc rcs rnc (field fi natural) uc
                                                    #t (field fi natural) -1 layout)))
                            (when (>= (field layout missing) 0)
                              (let ([mi (zext u64 (field layout missing))])
                                (with-view ([uc fi -> using-cols])
                                  (let-view ([(us un) (boxed-slice-view uc)])
                                    (when (< mi un)
                                      (let-view ([ucol (slice-at us mi)])
                                        (let-view ([(s n) (cstring-view ucol)])
                                          (perform VJoinUsingErr s n)))))))
                              (return -1))))))))
                (let ([cnt (if (> (field layout count) 0) (zext u64 (field layout count)) 0)])
                  (let ([take (min cnt 32)])
                    (let-view ([ps (array-slice (field layout pairs))])
                      (let-view ([sub (sub-slice ps 0 take)])
                        (unless (perform VJoinBindNested plan op sub take res nr)
                          (return -2))))))))))
    (sql-plan-node-width plan 0)))

(define-fn (sql-volcano-empty-join! [plan : (Mut SqlPlan)]
                                    [c : (Ref SqlCore)]
                                    [sources : (Ref (Slice SqlPlanSource nf))] [nf : u64]
                                    [colls : (Ref SqlCollations)]
                                    [out-cols : (Mut SqlResultColumns)]
                                    [out-nc : (Mut i32)]) -> bool
  (unless (sql-volcano-build-canonical-join-cols! c sources nf #f colls out-cols out-nc)
    (return #f))
  (let ([nc (deref out-nc)])
    (unless (sql-plan-empty! plan nc)
      (sql-columns-drop! out-cols)
      (return #f))
    (with-view ([ov out-cols -> values])
      (let-view ([(cs cn) (boxed-slice-view ov)])
        (let ([take (min (if (> nc 0) (zext u64 nc) 0) cn)])
          (let-view ([sub (sub-slice cs 0 take)])
            (sql-plan-set-top-cols-copy! plan sub take #f)))))
    #t))

;; ============================================================================
;; 7. Compound UNION ALL Planner (`volcano-build-union-all`)
;; ============================================================================

(define-fn (infer-branch-width [b : (Ref SqlCore)] [bidx : u64]) -> i32
  #:effects (VCompoundSrcWidth)
  (when (field b is-values)
    (return (with-view ([vr b -> val-rows])
              (let-view ([(rs rn) (boxed-slice-view vr)])
                (if (> rn 0)
                    (let-view ([r0 (slice-at rs 0)]) (trunc i32 (boxed-slice-len r0)))
                    0)))))
  (var [total : i32 0])
  (with-view ([its b -> items] [fr b -> from])
    (let-view ([(ixs ni) (boxed-slice-view its)] [(fs nf) (boxed-slice-view fr)])
      (for-index ([i ni])
        (let-view ([it (slice-at ixs i)])
          (if (field it is-star)
              (begin
                (when (= nf 0) (return -1))
                (for-index ([j nf])
                  (let-view ([fi (slice-at fs j)])
                    (let ([is-base (and (box-empty? (field fi subq))
                                        (with-view ([tn fi -> table-name]) (not (cstring-null? tn)))
                                        (not (field fi is-tvf))
                                        (= (field fi as-of-kind) 0))]
                          [is-merged (or (field fi natural)
                                         (> (with-view ([uc fi -> using-cols]) (boxed-slice-len uc)) 0))])
                      (when (or (not is-base) is-merged) (return -1))
                      (let ([matches (with-view ([st it -> star-tbl] [al fi -> alias] [tn fi -> table-name])
                                       (or (cstring-null? st)
                                           (if (cstring-null? al) (sql-name=? st tn) (sql-name=? st al))))])
                        (when matches
                          (let ([w (with-view ([tn fi -> table-name])
                                     (if (sql-volcano-schema-table? tn)
                                         5
                                         (perform VCompoundSrcWidth bidx j)))])
                            (when (or (< w 0) (> w (- #x7fffffff total))) (return -1))
                            (set! total (+ total w)))))))))
              (begin
                (when (= total #x7fffffff) (return -1))
                (set! total (+ total 1))))))))
  total)

;; Returns: 1 = built, 0 = decline, -1 = error, -2 = UNION ALL column count mismatch.
(define-fn (sql-volcano-compound-plan! [plan : (Mut SqlPlan)]
                                       [s : (Ref SqlSelect)]
                                       [limits : (Ref SqlPlanLimits)]
                                       [params : (Ref (Slice SqlResultCell np))] [np : u64]
                                       [colls : (Ref SqlCollations)]
                                       [enums : (Ref SqlEnums)] [has-enums : bool]) -> i32
  #:effects (PlanHasUdf PlanExprKey VCompoundOpenBranch VCompoundSrcWidth)
  (let ([cp (sql-plan-checkpoint plan)])
    (with-view ([ob s -> order-by] [cs s -> cores])
      (let-view ([(os on) (boxed-slice-view ob)] [(cxs ncores) (boxed-slice-view cs)])
        (when (or (< ncores 2) (and (> on 0) (not (field limits topk)))) (return 0))
        (for-index ([i on])
          (let-view ([oi (slice-at os i)])
            (when (with-view ([ex oi -> expr]) (opt-expr-has-agg-or-win? ex))
              (return 0))))
        (let ([b0rc (perform VCompoundOpenBranch plan 0)])
          (when (<= b0rc 0)
            (sql-plan-rollback! plan cp)
            (return (if (< b0rc 0) -1 0))))
        (let ([first-w (sql-plan-node-width plan 0)])
          (when (< first-w 0)
            (sql-plan-rollback! plan cp)
            (return -1))
          ;; Validate inferred widths of branches 1..ncores-1 before opening them
          (for-index ([b ncores])
            (when (> b 0)
              (let-view ([bc (slice-at cxs b)])
                (let ([w (infer-branch-width bc b)])
                  (when (< w 0)
                    (sql-plan-rollback! plan cp)
                    (return 0))
                  (when (!= w first-w)
                    (sql-plan-rollback! plan cp)
                    (return -2))))))
          ;; Open branches 1..ncores-1
          (for-index ([b ncores])
            (when (> b 0)
              (let ([brc (perform VCompoundOpenBranch plan b)])
                (when (or (<= brc 0) (!= (sql-plan-node-width plan 0) first-w))
                  (sql-plan-rollback! plan cp)
                  (return 0)))))
          ;; Emit UNION ALL + outer ORDER BY / LIMIT / OFFSET
          (let ([emp-p (vec-new #:types (SqlProjected))]
                [emp-i (vec-new #:types (i32))])
            (let-view ([(ps pn) (vec-slice emp-p)] [(is in) (vec-slice emp-i)])
              (unless (and (sql-plan-union! plan first-w ncores #f)
                           (sql-plan-bind-output! plan ps pn is in #f os on
                                                  (field limits limit) (field limits offset)
                                                  params np colls enums has-enums))
                (sql-plan-rollback! plan cp)
                (return 0))))
          1)))))

;; ============================================================================
;; 8. Streaming GROUP BY Planner (`volcano-build-agg-select-core`)
;; ============================================================================

;; Phase 1 of streaming GROUP BY: validate syntax, open source, request projection.
;; Returns >0 (= projection width) on success, 0 = decline, -1 = error.
(define-fn (sql-volcano-group-plan! [plan : (Mut SqlPlan)]
                                    [c : (Ref SqlCore)]
                                    [order-by : (Ref (Slice SqlTerm on))] [on : u64]
                                    [route : (Ref SqlPlanRoute)] [limits : (Ref SqlPlanLimits)]
                                    [positions : (Mut (Slice i64 cap))] [cap : u64]) -> i32
  #:effects (VGroupLoose VGroupOpenSource VGroupProject)
  (let ([ng (with-view ([gb c -> group-by]) (boxed-slice-len gb))]
        [ni (with-view ([it c -> items]) (boxed-slice-len it))]
        [nf (with-view ([fr c -> from]) (boxed-slice-len fr))])
    (when (or (> ng 64) (> ng cap) (= ni 0)) (return 0))
    (when (and (field route loose-group) (perform VGroupLoose)) (return 0))
    (when (or (with-view ([we c -> where-expr]) (opt-expr-has-agg-or-win? we))
              (and (> on 0) (not (field limits topk))))
      (return 0))
    (with-view ([gb c -> group-by])
      (let-view ([(gs gn) (boxed-slice-view gb)])
        (when (or (> gn 64) (> gn cap)) (return 0))
        (for-index ([g gn])
          (let-view ([ge (slice-at gs g)])
            (when (or (box-empty? ge) (opt-expr-has-agg-or-win? ge)) (return 0))
            (slice-set! positions g (opt-expr-int-pos ge))))))
    (for-index ([i on])
      (let-view ([oi (slice-at order-by i)])
        (when (box-empty? (field oi expr)) (return 0))))
    (let ([src-rc (perform VGroupOpenSource plan (= nf 1) (field route outer))])
      (when (<= src-rc 0) (return src-rc)))
    (let-view ([pos-sub (sub-slice positions 0 ng)])
      (perform VGroupProject plan pos-sub ng))))

(define-fn (group-agg-kind [id : u32] [args : i32] [dist : bool] [present : bool]
                           [nested : bool] [coll : u8]) -> i32
  (when dist (return -1))
  (when (= id (AGG_COUNT_STAR)) (return 0))
  (when (or (!= args 1) (not present) nested (>= coll 3)) (return -1))
  (cond [(= id (AGG_COUNT)) 1] [(= id (AGG_SUM)) 2] [(= id (AGG_TOTAL)) 3]
        [(= id (AGG_AVG)) 4] [(= id (AGG_MIN)) 5] [(= id (AGG_MAX)) 6]
        [else -1]))

(define-fn (proj-slot [position : i64] [width : i32]) -> i32 #:inline always
  (if (and (>= position 1) (<= position (sext i64 width))) (trunc i32 (- position 1)) -1))

;; Phase 2 of streaming GROUP BY: classify aggregates, validate GROUP BY / ORDER BY
;; collations and overflow-safety, and bind aggregate + output operators directly onto `plan`.
(define-fn (sql-volcano-group-finish! #:forall (T)
                                      [plan : (Mut SqlPlan)]
                                      [udfs : (Ref (SqlFunctions T))]
                                      [c : (Ref SqlCore)]
                                      [order-by : (Ref (Slice SqlTerm on))] [on : u64]
                                      [limits : (Ref SqlPlanLimits)]
                                      [projs : (Ref (Slice SqlProjected npr))] [npr : u64]
                                      [positions : (Ref (Slice i64 ng))] [ng : u64]
                                      [agg-nodes : (Ref (Slice (OptionalBox SqlExpr) na))] [na : u64]
                                      [grp-exprs : (Mut (Slice i32 ng))]
                                      [params : (Ref (Slice SqlResultCell np))] [np : u64]
                                      [colls : (Ref SqlCollations)]
                                      [enums : (Ref SqlEnums)] [has-enums : bool]
                                      [out-kinds : (Mut (Slice u8 64))]
                                      [out-colls : (Mut (Slice u8 64))]
                                      [out-gcolls : (Mut (Slice u8 64))]) -> i32
  #:effects (PlanHasUdf PlanExprKey)
  (when (or (> na 64) (> ng 64) (= npr 0)) (return 0))
  (unless (sql-projected-order? order-by on projs npr) (return 0))
  (let ([hr (sql-plan-node-preserves-rowid? plan 0)]
        [width (trunc i32 npr)])
    (var [has-sum : bool #f])
    ;; Classify every aggregate call against top plan node schema
    (for-index ([a na])
      (let-view ([an-box (slice-at agg-nodes a)])
        (let-view ([(as an) (optional-box-view an-box)])
          (when (= an 0) (return 0))
          (let-view ([e (slice-at as 0)])
            (let* ([id (sql-aggregate-id udfs e)]
                   [argc (with-view ([al e -> args]) (trunc i32 (boxed-slice-len al)))]
                   [dist (field e distinct)])
              (var [present : bool #f])
              (var [nested : bool #f])
              (var [coll : u8 COLL_BINARY])
              (when (= argc 1)
                (with-view ([al e -> args])
                  (let-view ([(axs axn) (boxed-slice-view al)])
                    (when (> axn 0)
                      (let-view ([a0b (slice-at axs 0)])
                        (let-view ([(a0s a0n) (optional-box-view a0b)])
                          (when (> a0n 0)
                            (let-view ([a0 (slice-at a0s 0)])
                              (set! present #t)
                              (set! nested (or (field (field a0 facts) aggregate)
                                               (field (field a0 facts) window)))
                              (let-view ([(ccs ccn) (sql-plan-node-cols plan 0)])
                                (set! coll (col-expr-coll colls a0 ccs ccn hr)))))))))))
              (let ([kind (group-agg-kind id argc dist present nested coll)])
                (when (< kind 0) (return 0))
                (when (= id (AGG_SUM)) (set! has-sum #t))
                (slice-set! out-kinds a (trunc u8 kind))
                (slice-set! out-colls a (if (= kind 0) 0 coll))))))))
    ;; Validate GROUP BY keys and record projection slot (-1 = use c.group-by[g])
    (for-index ([g ng])
      (let ([slot (proj-slot (slice-ref positions g) width)])
        (slice-set! grp-exprs g slot)
        (var [gcoll : u8 COLL_BINARY])
        (if (>= slot 0)
            (let ([us (zext u64 slot)])
              (when (>= us npr) (return 0))
              (let-view ([pr (slice-at projs us)])
                (when (or (box-empty? (field pr expr))
                          (with-view ([ex pr -> expr]) (opt-expr-has-agg-or-win? ex)))
                  (return 0))
                (set! gcoll (field pr collation))))
            (with-view ([gb c -> group-by])
              (let-view ([(gs gn) (boxed-slice-view gb)])
                (when (>= g gn) (return 0))
                (let-view ([geb (slice-at gs g)])
                  (let-view ([(ges gen) (optional-box-view geb)])
                    (when (= gen 0) (return 0))
                    (let-view ([ge (slice-at ges 0)])
                      (when (or (field (field ge facts) aggregate) (field (field ge facts) window))
                        (return 0))
                      (let-view ([(ccs ccn) (sql-plan-node-cols plan 0)])
                        (set! gcoll (col-expr-coll colls ge ccs ccn hr)))))))))
        (when (>= gcoll 3) (return 0))
        (slice-set! out-gcolls g gcoll)))
    ;; Defer SUM + LIMIT + ORDER BY grouping keys (discarded group overflow safety)
    (when (and has-sum (> ng 0) (> on 0) (field limits active) (not (field c distinct)))
      (var [all-in-gb : bool #t])
      (for-index ([oi on])
        (when all-in-gb
          (let-view ([ot (slice-at order-by oi)])
            (let ([slot (proj-slot (with-view ([ex ot -> expr]) (opt-expr-int-pos ex)) width)])
              (var [found : bool #f])
              (for-index ([g ng])
                (when (not found)
                  (let ([gslot (slice-ref grp-exprs g)])
                    (let ([eq-g
                           (if (>= slot 0)
                               (let ([us (zext u64 slot)])
                                 (and (< us npr)
                                      (let-view ([pr (slice-at projs us)])
                                        (with-view ([oe pr -> expr])
                                          (opt-expr-eq-group? oe c projs npr g gslot)))))
                               (with-view ([oe ot -> expr])
                                 (opt-expr-eq-group? oe c projs npr g gslot)))])
                      (when eq-g (set! found #t))))))
              (unless found (set! all-in-gb #f))))))
      (when all-in-gb (return 0)))
    1))

(define-fn (opt-expr-eq-group? [oe : (Ref (OptionalBox SqlExpr))]
                               [c : (Ref SqlCore)]
                               [projs : (Ref (Slice SqlProjected npr))] [npr : u64]
                               [g : u64] [gslot : i32]) -> bool
  (let-view ([(os on) (optional-box-view oe)])
    (when (= on 0) (return #f))
    (let-view ([o (slice-at os 0)])
      (if (>= gslot 0)
          (let ([ug (zext u64 gslot)])
            (and (< ug npr)
                 (let-view ([gp (slice-at projs ug)])
                   (with-view ([ge gp -> expr])
                     (let-view ([(gs gn) (optional-box-view ge)])
                       (and (> gn 0) (let-view ([ge0 (slice-at gs 0)]) (sql-expr-struct-eq? o ge0))))))))
          (with-view ([gb c -> group-by])
            (let-view ([(gbs gbn) (boxed-slice-view gb)])
              (and (< g gbn)
                   (let-view ([geb (slice-at gbs g)])
                     (let-view ([(gs gn) (optional-box-view geb)])
                       (and (> gn 0) (let-view ([ge0 (slice-at gs 0)]) (sql-expr-struct-eq? o ge0))))))))))))
