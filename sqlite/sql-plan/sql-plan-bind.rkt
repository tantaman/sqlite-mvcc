#lang bedrock

;; 0-Unsafe, Z3-Verified Direct Streaming Plan Expression & Operator Binder
;; (`sqlite/sql-plan-bind.rkt`).
;;
;; Replaces `sqlite/engine/compile.brk` AND eliminates the intermediate
;; `VolcanoNode` / `BvArena` layer completely: scans, filters, joins,
;; aggregates, unions, and SELECT outputs compile directly into `SqlPlan`
;; while tracking their checked `SqlResultColumns` schema on `SqlPlan.stack`.

(require bedrock/std/vec
         bedrock/std/cstring
         bedrock/std/optional-box
         "../common/bytes.rkt"
         "../runtime/volcano-expr.rkt"
         "../grammar/sql-lexer-safe.rkt"
         "../grammar/sql-parser-ast.rkt"
         (only-in "../grammar/sql-parser-ddl.rkt" compute-affinity-span)
         (only-in "../common/sql-text.rkt" slice-cmp-nocase)
         "../common/sql-cell.rkt"
         "../sql-core/sql-results.rkt"
         "../sql-core/sql-result-columns.rkt"
         "../sql-core/sql-table.rkt"
         "../sql-core/sql-index.rkt"
         "../sql-rows/sql-schema.rkt"
         "../sql-rows/sql-bind.rkt"
         "../sql-core/sql-collation.rkt"
         "../sql-core/sql-enums.rkt"
         (only-in "../sql-core/sql-rich-types.rkt" rich-type-name-is-rich?)
         "../sql-core/sql-tree.rkt"
         "../sql-core/sql-scope.rkt"
         "../sql-core/sql-plan-expr.rkt"
         "../sql-core/sql-plan-columns.rkt"
         "../sql-core/sql-compile.rkt"
         "../sql-core/sql-plan.rkt")

(provide PlanHasUdf PlanExprKey BindScopeHit bind-scope-find bind-cmp-aff bind-cmp-coll
         sql-plan-bind-filter!
         sql-plan-bind-output!
         sql-plan-bind-nested!
         sql-plan-bind-lookup!
         sql-plan-bind-hash!
         sql-plan-bind-agg!)

;; Query whether `(name, argc)` is shadowed by a connection scalar UDF.
(define-effect (PlanHasUdf [name : (Ref (Slice u8 n))] [n : u64] [argc : i32]) -> bool #:call)

;; The key under which the caller recorded a subquery's result in the plan.
(define-effect (PlanExprKey [e : (Ref SqlExpr)]) -> u64 #:call)

(define-const BV_PRED   : u8 0)
(define-const BV_OUTPUT : u8 1)
(define-const BV_LEFT   : u8 2)
(define-const BV_RIGHT  : u8 3)

;; ============================================================================
;; Checked 1-or-2-Level Scope Resolution & Affinity / Collation Helpers
;; ============================================================================

(define-struct BindScopeHit #:layout c
  [found : bool]
  [depth : i32]
  [col   : i32]
  [aff   : u8]
  [coll  : u8])

(define-fn (bind-scope-find [sc0 : (Ref (Slice SqlResultColumn n0))] [n0 : u64] [hr0 : bool]
                            [sc1 : (Ref (Slice SqlResultColumn n1))] [n1 : u64] [hr1 : bool] [has1 : bool]
                            [tbl : (Ref CString)] [col : (Ref CString)]) -> BindScopeHit
  (let ([h0 (sql-scope-find-col sc0 n0 hr0 tbl col)])
    (when (> (field h0 status) 0)
      (return (BindScopeHit #t 0 (field h0 col-idx) (field h0 affinity) (field h0 collation))))
    (when (< (field h0 status) 0)
      (return (BindScopeHit #f 0 -1 AFF_BLOB COLL_BINARY))))
  (when has1
    (let ([h1 (sql-scope-find-col sc1 n1 hr1 tbl col)])
      (when (> (field h1 status) 0)
        (return (BindScopeHit #t 1 (field h1 col-idx) (field h1 affinity) (field h1 collation))))))
  (BindScopeHit #f 0 -1 AFF_BLOB COLL_BINARY))

(define-fn (bind-expr-aff [e : (Ref SqlExpr)]
                          [sc0 : (Ref (Slice SqlResultColumn n0))] [n0 : u64] [hr0 : bool]
                          [sc1 : (Ref (Slice SqlResultColumn n1))] [n1 : u64] [hr1 : bool] [has1 : bool]) -> u8
  (handle
    (sql-expr-affinity e #t)
    [(ScopeColBind ce out-aff out-coll)
     (if (cstring-null? (field ce col))
         #f
         (let ([h (bind-scope-find sc0 n0 hr0 sc1 n1 hr1 has1 (field ce tbl) (field ce col))])
           (when (field h found)
             (mut-set! out-aff (field h aff))
             (mut-set! out-coll (field h coll)))
           (field h found)))]))

(define-fn (bind-cmp-aff [e : (Ref SqlExpr)]
                         [sc0 : (Ref (Slice SqlResultColumn n0))] [n0 : u64] [hr0 : bool]
                         [sc1 : (Ref (Slice SqlResultColumn n1))] [n1 : u64] [hr1 : bool] [has1 : bool]) -> u8
  (sql-cmp-column-affinity (bind-expr-aff e sc0 n0 hr0 sc1 n1 hr1 has1)))

(define-fn (bind-expr-coll-str [colls : (Ref SqlCollations)] [e : (Ref SqlExpr)]
                               [sc0 : (Ref (Slice SqlResultColumn n0))] [n0 : u64] [hr0 : bool]
                               [sc1 : (Ref (Slice SqlResultColumn n1))] [n1 : u64] [hr1 : bool] [has1 : bool]
                               [out-str : (Mut i32)]) -> u8
  (handle
    (sql-expr-collation-strength colls e #t out-str)
    [(ScopeColBind ce out-aff out-coll)
     (if (cstring-null? (field ce col))
         #f
         (let ([h (bind-scope-find sc0 n0 hr0 sc1 n1 hr1 has1 (field ce tbl) (field ce col))])
           (when (field h found)
             (mut-set! out-aff (field h aff))
             (mut-set! out-coll (field h coll)))
           (field h found)))]))

(define-fn (bind-expr-coll [colls : (Ref SqlCollations)] [e : (Ref SqlExpr)]
                           [sc0 : (Ref (Slice SqlResultColumn n0))] [n0 : u64] [hr0 : bool]
                           [sc1 : (Ref (Slice SqlResultColumn n1))] [n1 : u64] [hr1 : bool] [has1 : bool]) -> u8
  (var [s : i32 0])
  (bind-expr-coll-str colls e sc0 n0 hr0 sc1 n1 hr1 has1 s))

(define-fn (bind-cmp-coll [colls : (Ref SqlCollations)]
                          [a : (Ref SqlExpr)] [b : (Ref SqlExpr)]
                          [sc0 : (Ref (Slice SqlResultColumn n0))] [n0 : u64] [hr0 : bool]
                          [sc1 : (Ref (Slice SqlResultColumn n1))] [n1 : u64] [hr1 : bool] [has1 : bool]
                          [swapped : bool]) -> u8
  (var [sa : i32 0])
  (var [sb : i32 0])
  (let ([ca (if swapped
                (bind-expr-coll-str colls b sc0 n0 hr0 sc1 n1 hr1 has1 sa)
                (bind-expr-coll-str colls a sc0 n0 hr0 sc1 n1 hr1 has1 sa))]
        [cb (if swapped
                (bind-expr-coll-str colls a sc0 n0 hr0 sc1 n1 hr1 has1 sb)
                (bind-expr-coll-str colls b sc0 n0 hr0 sc1 n1 hr1 has1 sb))])
    (sql-cmp-collation-pair ca sa cb sb)))

(define-fn (bind-cmp-coll-two [colls : (Ref SqlCollations)]
                              [ea : (Ref SqlExpr)] [sca : (Ref (Slice SqlResultColumn na))] [na : u64]
                              [eb : (Ref SqlExpr)] [scb : (Ref (Slice SqlResultColumn nb))] [nb : u64]
                              [swapped : bool]) -> u8
  (var [sa : i32 0])
  (var [sb : i32 0])
  (let ([ca (if swapped
                (bind-expr-coll-str colls eb scb nb #f scb nb #f #f sa)
                (bind-expr-coll-str colls ea sca na #f sca na #f #f sa))]
        [cb (if swapped
                (bind-expr-coll-str colls ea sca na #f sca na #f #f sb)
                (bind-expr-coll-str colls eb scb nb #f scb nb #f #f sb))])
    (sql-cmp-collation-pair ca sa cb sb)))

(define-fn (slice-is-typeof? [s : (Ref (Slice u8 n))] [n : u64]) -> bool
  (let ([arr : (Array u8 6) (array-make 116 121 112 101 111 102)])
    (and (= n 6)
         (let-view ([ts (array-slice arr)])
           (= (slice-cmp-nocase s ts 6) 0)))))

;; ============================================================================
;; Prefix Expression Binder (replaces `compile.brk:bv-bind-expr`)
;; ============================================================================

(define-fn (emit-col-term! [p : (Mut SqlPlan)] [source : i32] [col : i32] [direct : bool]) -> bool
  (with-view #:mut ([c p -> compiler])
    (sql-term! c (SqlExprTerm EXPR_COL source col #f #f #f direct 0 0 0 0 0 0))))

(define-fn (emit-cell-lit! [p : (Mut SqlPlan)] [v : (Ref SqlResultCell)]) -> bool
  (when (!= (field v subtype) 0) (return #f))
  (let-view ([(bs bl) (sql-cell-bytes v)])
    (with-view #:mut ([c p -> compiler])
      (sql-literal! c (field v tag) (field v i) (field v f) bs bl))))

(define-fn (emit-null-lit! [p : (Mut SqlPlan)]) -> bool
  (let ([nil : (Array u8 1) (array-make 0)])
    (let-view ([es (array-slice nil)])
      (let-view ([e0 (sub-slice es 0 0)])
        (with-view #:mut ([c p -> compiler])
          (sql-literal! c SQLITE_NULL 0 0.0 e0 0))))))

(define-fn (opt-expr-exact-eq? [sa : (Ref (OptionalBox SqlExpr))]
                               [sb : (Ref (OptionalBox SqlExpr))]
                               [depth : i32]) -> bool
  (use-view [(xa na) (optional-box-view sa)]
            [(xb nb) (optional-box-view sb)])
  (cond
    [(and (= na 0) (= nb 0)) #t]
    [(and (> na 0) (> nb 0))
     (let-view ([ea (slice-at xa 0)] [eb (slice-at xb 0)])
       (expr-exact-eq? ea eb depth))]
    [else #f]))

(define-fn (slice-expr-exact-eq? [sa : (Ref (BoxedSlice (OptionalBox SqlExpr)))]
                                 [sb : (Ref (BoxedSlice (OptionalBox SqlExpr)))]
                                 [depth : i32]) -> bool
  (use-view [(xa na) (boxed-slice-view sa)]
            [(xb nb) (boxed-slice-view sb)])
  (when (!= na nb) (return #f))
  (for-index ([i na])
    (let-view ([ea (slice-at xa i)] [eb (slice-at xb i)])
      (unless (opt-expr-exact-eq? ea eb depth) (return #f))))
  #t)

;; Exact structural equality over all streamable AST kinds (preserving COLLATE).
(define-fn (expr-exact-eq? [a : (Ref SqlExpr)] [b : (Ref SqlExpr)] [depth : i32]) -> bool
  (when (> depth 96) (return #f))
  (let ([ka (field a kind)] [d (+ depth 1)])
    (when (!= ka (field b kind)) (return #f))
    (switch ka
      [EXPR_COL
       (and (sql-name=? (field a col) (field b col))
            (or (and (cstring-null? (field a tbl)) (cstring-null? (field b tbl)))
                (sql-name=? (field a tbl) (field b tbl))))]
      [EXPR_LIT
       (let ([ta (field (field a lit) tag)])
         (when (!= ta (field (field b lit) tag)) (return #f))
         (cond
           [(= ta SQLITE_NULL) #t]
           [(= ta SQLITE_INTEGER) (= (field (field a lit) i) (field (field b lit) i))]
           [(= ta SQLITE_FLOAT)
            (let ([fa (field (field a lit) f)] [fb (field (field b lit) f)])
              (and (f= fa fa) (f= fb fb) (f= fa fb)))]
           [(or (= ta SQLITE_TEXT) (= ta SQLITE_BLOB))
            (use-view [(pa na) (sql-cell-bytes (field a lit))]
                      [(pb nb) (sql-cell-bytes (field b lit))])
            (and (= na nb) (slice-equal? pa 0 pb 0 na))]
           [else #f]))]
      [EXPR_PARAM (= (field a param-idx) (field b param-idx))]
      [EXPR_COLLATE
       (and (= (field a collation) (field b collation))
            (or (< (field a collation) 3) (sql-name=? (field a col) (field b col)))
            (opt-expr-exact-eq? (field a a) (field b a) d))]
      [(EXPR_UNARY EXPR_IS_NULL)
       (and (= (field a op) (field b op))
            (= (field a negated) (field b negated))
            (opt-expr-exact-eq? (field a a) (field b a) d))]
      [(EXPR_BIN EXPR_IS)
       (and (= (field a op) (field b op))
            (= (field a negated) (field b negated))
            (opt-expr-exact-eq? (field a a) (field b a) d)
            (opt-expr-exact-eq? (field a b) (field b b) d))]
      [(EXPR_BETWEEN EXPR_LIKE)
       (and (= (field a op) (field b op))
            (= (field a negated) (field b negated))
            (opt-expr-exact-eq? (field a a) (field b a) d)
            (opt-expr-exact-eq? (field a b) (field b b) d)
            (opt-expr-exact-eq? (field a c) (field b c) d))]
      [EXPR_CAST
       (and (sql-name=? (field a col) (field b col))
            (opt-expr-exact-eq? (field a a) (field b a) d))]
      [EXPR_IN_LIST
       (and (= (field a negated) (field b negated))
            (opt-expr-exact-eq? (field a a) (field b a) d)
            (slice-expr-exact-eq? (field a args) (field b args) d))]
      [EXPR_FUNC
       (and (sql-name=? (field a col) (field b col))
            (= (field a star) (field b star))
            (= (field a distinct) (field b distinct))
            (opt-expr-exact-eq? (field a a) (field b a) d)
            (slice-expr-exact-eq? (field a args) (field b args) d))]
      [EXPR_CASE
       (and (opt-expr-exact-eq? (field a a) (field b a) d)
            (opt-expr-exact-eq? (field a b) (field b b) d)
            (slice-expr-exact-eq? (field a whens) (field b whens) d)
            (slice-expr-exact-eq? (field a thens) (field b thens) d))]
      [else #f])))

(define-fn (bind-expr-rec! [e : (Ref SqlExpr)] [p : (Mut SqlPlan)]
                           [sc0 : (Ref (Slice SqlResultColumn n0))] [n0 : u64] [hr0 : bool]
                           [sc1 : (Ref (Slice SqlResultColumn n1))] [n1 : u64] [hr1 : bool] [has1 : bool]
                           [split-lnc : i32]
                           [dmap : (Ref (Slice i32 dml))] [dml : u64]
                           [agg-mode : bool]
                           [agg-nodes : (Ref (Slice (OptionalBox SqlExpr) na))] [na : u64]
                           [grp-exprs : (Ref (Slice (OptionalBox SqlExpr) ng))] [ng : u64]
                           [params : (Ref (Slice SqlResultCell np))] [np : u64]
                           [colls : (Ref SqlCollations)]
                           [enums : (Ref SqlEnums)] [has-enums : bool]
                           [depth : i32]) -> bool
  #:effects (PlanHasUdf PlanExprKey)
  (when (> depth 96) (return #f))
  (let ([kind (field e kind)])
    (when agg-mode
      (when (= kind EXPR_FUNC)
        (for-index ([a na])
          (let-view ([slot (slice-at agg-nodes a)])
            (use-view [(xs cnt) (optional-box-view slot)])
            (when (> cnt 0)
              (let-view ([ae (slice-at xs 0)])
                (when (expr-exact-eq? e ae 0)
                  (return (emit-col-term! p 0 (trunc i32 a) #f))))))))
      (when (and (= kind EXPR_COLLATE) (>= (field e collation) 3)) (return #f))
      ;; Bind a COLLATE itself, then match its operand: matching the whole
      ;; term to a group key would lose the collation.
      (when (and (!= kind EXPR_LIT) (!= kind EXPR_PARAM) (!= kind EXPR_COLLATE))
        (for-index ([g ng])
          (let-view ([slot (slice-at grp-exprs g)])
            (use-view [(xs cnt) (optional-box-view slot)])
            (when (> cnt 0)
              (let-view ([ge (slice-at xs 0)])
                (when (sql-expr-struct-eq? e ge)
                  (return (emit-col-term! p 0 (trunc i32 (+ na g)) #f)))))))))
    (when (= kind EXPR_COL)
      (when (cstring-null? (field e col)) (return #f))
      (let ([h (bind-scope-find sc0 n0 hr0 sc1 n1 hr1 has1 (field e tbl) (field e col))])
        (when (not (field h found)) (return #f))
        (return (sql-plan-resolve! p (field h depth) (field h col) split-lnc agg-mode dmap dml))))
    (when (= kind EXPR_LIT)
      (with-view ([lit e -> lit])
        (return (emit-cell-lit! p lit))))
    (when (= kind EXPR_PARAM)
      (let ([pi (field e param-idx)])
        (if (and (>= pi 1) (<= (zext u64 pi) np))
            (let-view ([pv (slice-at params (- (zext u64 pi) 1))])
              (return (emit-cell-lit! p pv)))
            (return (emit-null-lit! p)))))
    (var [t : SqlExprTerm (SqlExprTerm kind (field e op) 0 (field e negated) #f #f #f 0 0 0 0 0 0)])
    (let ([d (+ depth 1)])
      (switch kind
        [(EXPR_COLLATE EXPR_UNARY EXPR_IS_NULL EXPR_CAST)
         (when (= kind EXPR_COLLATE) (set-field! t coll (field e collation)))
         (when (= kind EXPR_CAST)
           (when (cstring-null? (field e col)) (return #f))
           (let-view ([(cs cn) (cstring-view (field e col))])
             (when (or (rich-type-name-is-rich? cs cn)
                       (and has-enums (!= (sql-enums-find-id enums cs cn) 0)))
               (return #f))
             (set-field! t lhs (compute-affinity-span cs cn (bytes-empty) (span-sql 0 cn)))))
         (unless (with-view #:mut ([c p -> compiler]) (sql-term! c t)) (return #f))
         (use-view [(xs cnt) (optional-box-view (field e a))])
         (and (> cnt 0)
              (let-view ([ea (slice-at xs 0)])
                (bind-expr-rec! ea p sc0 n0 hr0 sc1 n1 hr1 has1 split-lnc dmap dml
                                agg-mode agg-nodes na grp-exprs ng params np colls enums has-enums d)))]
        [(EXPR_IS EXPR_BIN EXPR_BETWEEN EXPR_LIKE)
         (when (and (= kind EXPR_BIN)
                    (let ([op (field e op)])
                      (or (= op TOK_ARROW) (= op TOK_ARROW2) (= op TOK_AT_GT) (= op TOK_AMP2))))
           (return #f))
         (use-view [(xa cnt-a) (optional-box-view (field e a))]
                   [(xb cnt-b) (optional-box-view (field e b))]
                   [(xc cnt-c) (optional-box-view (field e c))])
         (when (or (= cnt-a 0) (= cnt-b 0)) (return #f))
         (let-view ([ea (slice-at xa 0)] [eb (slice-at xb 0)])
           (when (or (= kind EXPR_IS) (= kind EXPR_BETWEEN)
                     (and (= kind EXPR_BIN) (>= (field e op) TOK_EQ) (<= (field e op) TOK_GE)))
             (set-field! t lhs (bind-cmp-aff ea sc0 n0 hr0 sc1 n1 hr1 has1))
             (set-field! t rhs (bind-cmp-aff eb sc0 n0 hr0 sc1 n1 hr1 has1))
             (set-field! t coll (bind-cmp-coll colls ea eb sc0 n0 hr0 sc1 n1 hr1 has1 #f)))
           (when (= kind EXPR_BETWEEN)
             (when (= cnt-c 0) (return #f))
             (let-view ([ec (slice-at xc 0)])
               (set-field! t high (bind-cmp-aff ec sc0 n0 hr0 sc1 n1 hr1 has1))
               (set-field! t high-coll (bind-cmp-coll colls ea ec sc0 n0 hr0 sc1 n1 hr1 has1 #f))))
           (when (and (= kind EXPR_LIKE) (> cnt-c 0))
             (set-field! t arg 1))
           (unless (with-view #:mut ([c p -> compiler]) (sql-term! c t)) (return #f))
           (unless (bind-expr-rec! ea p sc0 n0 hr0 sc1 n1 hr1 has1 split-lnc dmap dml
                                   agg-mode agg-nodes na grp-exprs ng params np colls enums has-enums d)
             (return #f))
           (unless (bind-expr-rec! eb p sc0 n0 hr0 sc1 n1 hr1 has1 split-lnc dmap dml
                                   agg-mode agg-nodes na grp-exprs ng params np colls enums has-enums d)
             (return #f))
           (if (or (= kind EXPR_BETWEEN) (and (= kind EXPR_LIKE) (> cnt-c 0)))
               (and (> cnt-c 0)
                    (let-view ([ec (slice-at xc 0)])
                      (bind-expr-rec! ec p sc0 n0 hr0 sc1 n1 hr1 has1 split-lnc dmap dml
                                      agg-mode agg-nodes na grp-exprs ng params np colls enums has-enums d)))
               #t))]
        [(EXPR_IN_LIST EXPR_FUNC)
         (use-view [(args nargs) (boxed-slice-view (field e args))])
         (when (> nargs #x7fffffff) (return #f))
         (let ([argc (trunc i32 nargs)])
           (set-field! t arg argc)
           (if (= kind EXPR_IN_LIST)
               (begin
                 (use-view [(xa cnt-a) (optional-box-view (field e a))])
                 (when (= cnt-a 0) (return #f))
                 (let-view ([ea (slice-at xa 0)])
                   (set-field! t lhs (bind-cmp-aff ea sc0 n0 hr0 sc1 n1 hr1 has1))
                   (set-field! t coll (bind-expr-coll colls ea sc0 n0 hr0 sc1 n1 hr1 has1))))
               (begin
                 (when (cstring-null? (field e col)) (return #f))
                 (let-view ([(cs cn) (cstring-view (field e col))])
                   (when (or (slice-is-typeof? cs cn) (perform PlanHasUdf cs cn argc))
                     (return #f)))
                 (let ([sid (zext i32 (field (field e facts) scalar-id))])
                   (set-field! t op sid)
                   (when (and (= sid 11) (= nargs 2))
                     (let-view ([s0 (slice-at args 0)] [s1 (slice-at args 1)])
                       (use-view [(x0 c0) (optional-box-view s0)] [(x1 c1) (optional-box-view s1)])
                       (when (and (> c0 0) (> c1 0))
                         (let-view ([a0 (slice-at x0 0)] [a1 (slice-at x1 0)])
                           (var [sa : i32 0])
                           (var [sb : i32 0])
                           (let ([ca (bind-expr-coll-str colls a0 sc0 n0 hr0 sc1 n1 hr1 has1 sa)]
                                 [cb (bind-expr-coll-str colls a1 sc0 n0 hr0 sc1 n1 hr1 has1 sb)])
                             (set-field! t coll (if (> sa 0) ca (if (> sb 0) cb COLL_BINARY)))))))))))
           (unless (with-view #:mut ([c p -> compiler]) (sql-term! c t)) (return #f))
           (when (= kind EXPR_IN_LIST)
             (use-view [(xa cnt-a) (optional-box-view (field e a))])
             (when (= cnt-a 0) (return #f))
             (let-view ([ea (slice-at xa 0)])
               (unless (bind-expr-rec! ea p sc0 n0 hr0 sc1 n1 hr1 has1 split-lnc dmap dml
                                       agg-mode agg-nodes na grp-exprs ng params np colls enums has-enums d)
                 (return #f))))
           (for-index ([i nargs])
             (let-view ([slot (slice-at args i)])
               (use-view [(xs cnt) (optional-box-view slot)])
               (when (= cnt 0) (return #f))
               (let-view ([ai (slice-at xs 0)])
                 (unless (bind-expr-rec! ai p sc0 n0 hr0 sc1 n1 hr1 has1 split-lnc dmap dml
                                         agg-mode agg-nodes na grp-exprs ng params np colls enums has-enums d)
                   (return #f)))))
           #t)]
        [EXPR_CASE
         (use-view [(xa cnt-a) (optional-box-view (field e a))]
                   [(xb cnt-b) (optional-box-view (field e b))]
                   [(ws nw) (boxed-slice-view (field e whens))]
                   [(ts nt) (boxed-slice-view (field e thens))])
         (when (or (!= nw nt) (> nw #x7fffffff)) (return #f))
         (set-field! t has-base (> cnt-a 0))
         (set-field! t has-else (> cnt-b 0))
         (set-field! t arg (trunc i32 nw))
         (unless (with-view #:mut ([c p -> compiler]) (sql-term! c t)) (return #f))
         (when (> cnt-a 0)
           (let-view ([ea (slice-at xa 0)])
             (unless (bind-expr-rec! ea p sc0 n0 hr0 sc1 n1 hr1 has1 split-lnc dmap dml
                                     agg-mode agg-nodes na grp-exprs ng params np colls enums has-enums d)
               (return #f))))
         (for-index ([i nw])
           (let-view ([wslot (slice-at ws i)] [tslot (slice-at ts i)])
             (use-view [(xw cw) (optional-box-view wslot)] [(xt ct) (optional-box-view tslot)])
             (when (or (= cw 0) (= ct 0)) (return #f))
             (let-view ([ew (slice-at xw 0)] [et (slice-at xt 0)])
               (when (> cnt-a 0)
                 (let-view ([ea (slice-at xa 0)])
                   (var [cmp : SqlExprTerm (SqlExprTerm EXPR_BIN TOK_EQ 0 #f #f #f #f
                                             (bind-cmp-aff ea sc0 n0 hr0 sc1 n1 hr1 has1)
                                             (bind-cmp-aff ew sc0 n0 hr0 sc1 n1 hr1 has1)
                                             (bind-cmp-coll colls ea ew sc0 n0 hr0 sc1 n1 hr1 has1 #f)
                                             0 0 0)])
                   (unless (with-view #:mut ([c p -> compiler]) (sql-term! c cmp)) (return #f))))
               (unless (bind-expr-rec! ew p sc0 n0 hr0 sc1 n1 hr1 has1 split-lnc dmap dml
                                       agg-mode agg-nodes na grp-exprs ng params np colls enums has-enums d)
                 (return #f))
               (unless (bind-expr-rec! et p sc0 n0 hr0 sc1 n1 hr1 has1 split-lnc dmap dml
                                       agg-mode agg-nodes na grp-exprs ng params np colls enums has-enums d)
                 (return #f)))))
         (if (> cnt-b 0)
             (let-view ([eb (slice-at xb 0)])
               (bind-expr-rec! eb p sc0 n0 hr0 sc1 n1 hr1 has1 split-lnc dmap dml
                               agg-mode agg-nodes na grp-exprs ng params np colls enums has-enums d))
             #t)]
        [(EXPR_SUBQ EXPR_EXISTS EXPR_IN_SUBQ)
         (let ([known (sql-plan-known! p (perform PlanExprKey e) (field e negated))])
           (cond
             [(<= known 0) (= known 0)]
             [(= known 1)
              (use-view [(xs cnt) (optional-box-view (field e a))])
              (and (> cnt 0)
                   (let-view ([ea (slice-at xs 0)])
                     (bind-expr-rec! ea p sc0 n0 hr0 sc1 n1 hr1 has1 split-lnc dmap dml
                                     agg-mode agg-nodes na grp-exprs ng params np colls enums has-enums d)))]
             [else
              (handle (sql-exists-link! e known)
                [(SqlLink outer)
                 (bind-expr-rec! outer p sc0 n0 hr0 sc1 n1 hr1 has1 split-lnc dmap dml
                                 agg-mode agg-nodes na grp-exprs ng params np colls enums has-enums d)])]))]
        [else #f]))))

(define-fn (bind-one-expr! [e : (Ref SqlExpr)] [p : (Mut SqlPlan)] [group : u8]
                           [sc0 : (Ref (Slice SqlResultColumn n0))] [n0 : u64] [hr0 : bool]
                           [sc1 : (Ref (Slice SqlResultColumn n1))] [n1 : u64] [hr1 : bool] [has1 : bool]
                           [split-lnc : i32]
                           [dmap : (Ref (Slice i32 dml))] [dml : u64]
                           [agg-mode : bool]
                           [agg-nodes : (Ref (Slice (OptionalBox SqlExpr) na))] [na : u64]
                           [grp-exprs : (Ref (Slice (OptionalBox SqlExpr) ng))] [ng : u64]
                           [params : (Ref (Slice SqlResultCell np))] [np : u64]
                           [colls : (Ref SqlCollations)]
                           [enums : (Ref SqlEnums)] [has-enums : bool]) -> bool
  #:effects (PlanHasUdf PlanExprKey)
  (and (bind-expr-rec! e p sc0 n0 hr0 sc1 n1 hr1 has1 split-lnc dmap dml
                       agg-mode agg-nodes na grp-exprs ng params np colls enums has-enums 0)
       (sql-plan-expr! p group)))

;; Simple expression binding helper (single scope, no agg-mode, no direct-map).
(define-fn (bind-simple-expr! [e : (Ref SqlExpr)] [p : (Mut SqlPlan)] [group : u8]
                              [sc : (Ref (Slice SqlResultColumn ns))] [ns : u64] [hr : bool]
                              [split-lnc : i32]
                              [params : (Ref (Slice SqlResultCell np))] [np : u64]
                              [colls : (Ref SqlCollations)]
                              [enums : (Ref SqlEnums)] [has-enums : bool]) -> bool
  #:effects (PlanHasUdf PlanExprKey)
  (let ([empty-dm (vec-new #:types (i32))]
        [empty-ex (vec-new #:types ((OptionalBox SqlExpr)))])
    (let-view ([(dm dml) (vec-slice empty-dm)]
               [(ex exl) (vec-slice empty-ex)])
      (bind-one-expr! e p group sc ns hr sc ns #f #f split-lnc dm dml
                      #f ex exl ex exl params np colls enums has-enums))))

(define-fn (bind-simple-exprs! [exprs : (Ref (Slice (OptionalBox SqlExpr) ne))] [ne : u64]
                               [p : (Mut SqlPlan)] [group : u8]
                               [sc : (Ref (Slice SqlResultColumn ns))] [ns : u64] [hr : bool]
                               [split-lnc : i32]
                               [params : (Ref (Slice SqlResultCell np))] [np : u64]
                               [colls : (Ref SqlCollations)]
                               [enums : (Ref SqlEnums)] [has-enums : bool]) -> bool
  #:effects (PlanHasUdf PlanExprKey)
  (for-index ([i ne])
    (let-view ([slot (slice-at exprs i)])
      (use-view [(xs cnt) (optional-box-view slot)])
      (when (= cnt 0) (return #f))
      (let-view ([e (slice-at xs 0)])
        (unless (bind-simple-expr! e p group sc ns hr split-lnc params np colls enums has-enums)
          (return #f)))))
  #t)

(define-fn (clone-node-cols [p : (Ref SqlPlan)] [back : u64]) -> SqlResultColumns
  (let ([out (SqlResultColumns (vec-into-boxed-slice (vec-new #:types (SqlResultColumn))))])
    (let-view ([(cs cn) (sql-plan-node-cols p back)])
      (sql-columns-init! out cn)
      (with-view #:mut ([vs out -> values])
        (let-view #:mut ([(ds dn) (boxed-slice-mut-view vs)])
          (ignore (sql-columns-copy! ds dn 0 cs cn 0)))))
    out))

(define-fn (concat-two-cols [lcols : (Ref (Slice SqlResultColumn nl))] [nl : u64]
                            [rcols : (Ref (Slice SqlResultColumn nr))] [nr : u64]) -> SqlResultColumns
  (let ([out (SqlResultColumns (vec-into-boxed-slice (vec-new #:types (SqlResultColumn))))])
    (sql-columns-init! out (+ nl nr))
    (with-view #:mut ([vs out -> values])
      (let-view #:mut ([(ds dn) (boxed-slice-mut-view vs)])
        (ignore (sql-columns-copy! ds dn 0 lcols nl 0))
        (ignore (sql-columns-copy! ds dn nl rcols nr 0))))
    out))

(define-fn (build-proj-cols [projs : (Ref (Slice SqlProjected n))] [n : u64]) -> SqlResultColumns
  (let ([out (SqlResultColumns (vec-into-boxed-slice (vec-new #:types (SqlResultColumn))))]
        [nil : (Array u8 1) (array-make 0)])
    (sql-columns-init! out n)
    (with-view #:mut ([vs out -> values])
      (let-view #:mut ([(ds dn) (boxed-slice-mut-view vs)])
        (let-view ([es (array-slice nil)])
          (let-view ([e0 (sub-slice es 0 0)])
            (for-index ([i n])
              (let-view ([pr (slice-at projs i)])
                (with-view ([nm pr -> name])
                  (let-view ([(ns nl) (cstring-view nm)])
                    (ignore (sql-column-set! ds dn i e0 0 #f ns nl (not (cstring-null? nm))
                                             (field pr affinity) (field pr collation) #f #f))))))))))
    out))

;; ============================================================================
;; 1. Filter Binder (`sql-plan-bind-filter!`)
;; ============================================================================

;; If `use-ids` is `#t`, binds `all-preds[ids[k]]` for `k < n-ids`; else `all-preds[0..n-preds)`.
(define-fn (sql-plan-bind-filter! [p : (Mut SqlPlan)]
                                  [all-preds : (Ref (Slice (OptionalBox SqlExpr) np))] [np : u64]
                                  [ids : (Ref (Slice i32 nid))] [nid : u64] [use-ids : bool]
                                  [params : (Ref (Slice SqlResultCell npar))] [npar : u64]
                                  [colls : (Ref SqlCollations)]
                                  [enums : (Ref SqlEnums)] [has-enums : bool]) -> bool
  #:effects (PlanHasUdf PlanExprKey)
  (let ([count (if use-ids nid np)])
    (when (= count 0) (return #t))
    (let ([hr (sql-plan-node-preserves-rowid? p 0)]
          [sc-cols (clone-node-cols p 0)])
      (with-view ([sv sc-cols -> values])
        (let-view ([(sc sn) (boxed-slice-view sv)])
          (for-index ([k count])
            (let ([idx : u64 (if use-ids
                                 (if (< k nid)
                                     (let ([id (slice-ref ids k)])
                                       (if (< id 0) np (zext u64 id)))
                                     np)
                                 k)])
              (when (>= idx np) (return #f))
              (let-view ([slot (slice-at all-preds idx)])
                (use-view [(xs cnt) (optional-box-view slot)])
                (when (= cnt 0) (return #f))
                (let-view ([e (slice-at xs 0)])
                  (unless (bind-simple-expr! e p BV_PRED sc sn hr -1 params npar colls enums has-enums)
                    (return #f))))))))
      (sql-plan-filter! p))))

;; ============================================================================
;; 2. Output Binder (`sql-plan-bind-output!`)
;; ============================================================================

(define-fn (bind-sort-keys! [p : (Mut SqlPlan)]
                            [orders : (Ref (Slice SqlTerm no))] [no : u64]
                            [out-ncols : i32]
                            [sc0 : (Ref (Slice SqlResultColumn n0))] [n0 : u64] [hr0 : bool]
                            [sc1 : (Ref (Slice SqlResultColumn n1))] [n1 : u64] [hr1 : bool] [has1 : bool]
                            [dmap : (Ref (Slice i32 dml))] [dml : u64]
                            [params : (Ref (Slice SqlResultCell npar))] [npar : u64]
                            [colls : (Ref SqlCollations)]
                            [enums : (Ref SqlEnums)] [has-enums : bool]) -> bool
  #:effects (PlanHasUdf PlanExprKey)
  (let ([empty-ex (vec-new #:types ((OptionalBox SqlExpr)))])
    (let-view ([(ex exl) (vec-slice empty-ex)])
      (for-index ([i no])
        (let-view ([o (slice-at orders i)])
          (use-view [(xs cnt) (optional-box-view (field o expr))])
          (when (= cnt 0) (return #f))
          (let-view ([e (slice-at xs 0)])
            (if (and (sql-integer? e)
                     (let ([pos (field (field e lit) i)])
                       (and (>= pos 1) (<= pos (sext i64 out-ncols)))))
                (unless (sql-plan-order-col! p (trunc i32 (- (field (field e lit) i) 1)) dmap dml)
                  (return #f))
                (unless (bind-one-expr! e p BV_LEFT sc0 n0 hr0 sc1 n1 hr1 has1 -1 dmap dml
                                        #f ex exl ex exl params npar colls enums has-enums)
                  (return #f)))))))
    #t))

(define-fn (sql-plan-bind-output! [p : (Mut SqlPlan)]
                                  [projs : (Ref (Slice SqlProjected npr))] [npr : u64]
                                  [direct : (Ref (Slice i32 ndir))] [ndir : u64]
                                  [distinct : bool]
                                  [orders : (Ref (Slice SqlTerm no))] [no : u64]
                                  [limit : u64] [offset : u64]
                                  [params : (Ref (Slice SqlResultCell npar))] [npar : u64]
                                  [colls : (Ref SqlCollations)]
                                  [enums : (Ref SqlEnums)] [has-enums : bool]) -> bool
  #:effects (PlanHasUdf PlanExprKey)
  (when (and (= npr 0) (not distinct) (= no 0) (= limit #xffffffffffffffff) (= offset 0))
    (return #t))
  (let* ([has-projs (> npr 0)]
         [ch-w (sql-plan-node-width p 0)]
         [ch-hr (sql-plan-node-preserves-rowid? p 0)]
         [ch-cols (clone-node-cols p 0)]
         [out-cols (if has-projs (build-proj-cols projs npr) (clone-node-cols p 0))]
         [out-ncols : i32 (if has-projs (trunc i32 npr) ch-w)]
         [defer (and has-projs (not distinct))])
    (when (or (< ch-w 0) (and has-projs (or (!= ndir npr) (> npr #x7fffffff)))) (return #f))
    (var [on-child : bool #f])
    (with-view ([cv ch-cols -> values] [ov out-cols -> values])
      (let-view ([(sc sn) (boxed-slice-view cv)]
                 [(osc osn) (boxed-slice-view ov)])
        (for-index ([i no])
          (let-view ([o (slice-at orders i)])
            (use-view [(xs cnt) (optional-box-view (field o expr))])
            (when (= cnt 0) (return #f))
            (let-view ([e (slice-at xs 0)])
              (let* ([pos (field (field e lit) i)]
                     [co : u8
                      (if (and (sql-integer? e) (>= pos 1) (<= pos (sext i64 out-ncols)))
                          (let ([idx (zext u64 (- pos 1))])
                            (if (< idx osn)
                                (let-view ([oc (slice-at osc idx)])
                                  (field oc collation))
                                COLL_BINARY))
                          (bind-expr-coll colls e osc osn #f sc sn ch-hr defer))])
                (unless (sql-plan-order! p (field o desc) (field o nulls-order) co)
                  (return #f))))))
        (when (> no 0)
          (when defer
            (set! on-child
              (bind-sort-keys! p orders no out-ncols osc osn #f sc sn ch-hr #t
                               direct ndir params npar colls enums has-enums))
            (unless on-child (sql-plan-retry! p)))
          (unless on-child
            (let ([empty-dm (vec-new #:types (i32))])
              (let-view ([(dm dml) (vec-slice empty-dm)])
                (if (or has-projs distinct)
                    (unless (bind-sort-keys! p orders no out-ncols osc osn #f sc sn ch-hr defer
                                             dm dml params npar colls enums has-enums)
                      (return #f))
                    (unless (bind-sort-keys! p orders no out-ncols sc sn ch-hr sc sn #f #f
                                             dm dml params npar colls enums has-enums)
                      (return #f)))))))
        (when (and has-projs (= ndir npr))
          (for-index ([i npr])
            (when (= (slice-ref direct i) -1)
              (let-view ([pr (slice-at projs i)])
                (use-view [(xs cnt) (optional-box-view (field pr expr))])
                (when (= cnt 0) (return #f))
                (let-view ([e (slice-at xs 0)])
                  (unless (bind-simple-expr! e p BV_OUTPUT sc sn ch-hr -1 params npar colls enums has-enums)
                    (return #f)))))))))
    (let ([dcolls (vec-with-cap #:types (u8) (if distinct (zext u64 (if (> out-ncols 0) out-ncols 0)) 0))])
      (when distinct
        (with-view ([ov out-cols -> values])
          (let-view ([(osc osn) (boxed-slice-view ov)])
            (for-index ([i osn])
              (let-view ([oc (slice-at osc i)])
                (vec-push! dcolls (field oc collation)))))))
      (let ([ok (let-view ([(dcs dcn) (vec-slice dcolls)])
                  (if has-projs
                      (sql-plan-output! p direct ndir dcs dcn distinct ch-hr on-child limit offset)
                      (let-view ([d0 (sub-slice direct 0 0)])
                        (sql-plan-output! p d0 0 dcs dcn distinct ch-hr on-child limit offset))))])
        (unless ok (return #f))
        (when has-projs
          (sql-plan-set-top-schema! p out-cols (and (not distinct) ch-hr)))
        #t))))

;; ============================================================================
;; 3. Nested Loop Join Binder (`sql-plan-bind-nested!`)
;; ============================================================================

(define-fn (sql-plan-bind-nested! [p : (Mut SqlPlan)] [join-kind : u8]
                                  [pairs : (Ref (Slice SqlJoinPair npairs))] [npairs : u64]
                                  [on-expr : (Ref (OptionalBox SqlExpr))]
                                  [step-res : (Ref (Slice (OptionalBox SqlExpr) nr))] [nr : u64]
                                  [params : (Ref (Slice SqlResultCell npar))] [npar : u64]
                                  [colls : (Ref SqlCollations)]
                                  [enums : (Ref SqlEnums)] [has-enums : bool]) -> bool
  #:effects (PlanHasUdf PlanExprKey)
  (when (> npairs 32) (return #f))
  (let ([lw (sql-plan-node-width p 1)]
        [rw (sql-plan-node-width p 0)])
    (when (or (< lw 0) (< rw 0)) (return #f))
    (let ([full-cols
           (let-view ([(lc ln) (sql-plan-node-cols p 1)]
                      [(rc rn) (sql-plan-node-cols p 0)])
             (concat-two-cols lc ln rc rn))])
      (with-view ([fv full-cols -> values])
        (let-view ([(fc fn) (boxed-slice-view fv)])
          (use-view [(ox oc) (optional-box-view on-expr)])
          (when (> oc 0)
            (let-view ([oe (slice-at ox 0)])
              (unless (bind-simple-expr! oe p BV_PRED fc fn #f lw params npar colls enums has-enums)
                (return #f))))
          (unless (bind-simple-exprs! step-res nr p BV_PRED fc fn #f lw params npar colls enums has-enums)
            (return #f))))
      (sql-plan-nested! p join-kind pairs npairs))))

;; ============================================================================
;; 4. PK / Index Nested Loop Join Binder (`sql-plan-bind-lookup!`)
;; ============================================================================

(define-fn (sql-plan-bind-lookup! [p : (Mut SqlPlan)] [join-kind : u8] [is-pk : bool]
                                  [table-id : i32] [tm : (Ref SqlTable)] [clustered-idx : i32]
                                  [alias : (Ref (Slice u8 al))] [al : u64]
                                  [im : (Ref SqlIndex)] [has-im : bool]
                                  [drv-r-ci : i32] [col-mask : u64]
                                  [pushed-inner : (Ref (Slice (OptionalBox SqlExpr) npi))] [npi : u64]
                                  [equi-l : (Ref (Slice (OptionalBox SqlExpr) ne))]
                                  [equi-r : (Ref (Slice (OptionalBox SqlExpr) ne))]
                                  [equi-swapped : (Ref (Slice bool ne))] [ne : u64]
                                  [drv-ei : i32]
                                  [step-res : (Ref (Slice (OptionalBox SqlExpr) nr))] [nr : u64]
                                  [params : (Ref (Slice SqlResultCell npar))] [npar : u64]
                                  [colls : (Ref SqlCollations)]
                                  [enums : (Ref SqlEnums)] [has-enums : bool]) -> bool
  #:effects (PlanHasUdf PlanExprKey)
  (let ([lw (sql-plan-node-width p 0)]
        [lhr (sql-plan-node-preserves-rowid? p 0)]
        [rncols (field (field tm layout) ncols)]
        [rwithout (!= (field (field tm layout) without-rowid) 0)])
    (when (or (< lw 0) (< drv-ei 0) (>= (zext u64 drv-ei) ne) (> ne 16)
              (field tm has-rich-cols) (<= rncols 0) (> rncols 64)
              (not (sql-compile-source! p table-id tm)))
      (return #f))
    (when (and rwithout (>= clustered-idx 0))
      (sql-plan-clustered! p clustered-idx))
    (when (and (not is-pk) (or (not has-im) (not (sql-schema-plan! p tm im))))
      (return #f))
    (let* ([lcols (clone-node-cols p 0)]
           [rcols (let ([out (SqlResultColumns (vec-into-boxed-slice (vec-new #:types (SqlResultColumn))))])
                    (sql-columns-init! out (zext u64 rncols))
                    (with-view #:mut ([vs out -> values])
                      (let-view #:mut ([(ds dn) (boxed-slice-mut-view vs)])
                        (ignore (sql-columns-table! ds dn 0 tm alias al #f colls))))
                    out)]
           [jcols (with-view ([lv lcols -> values] [rv rcols -> values])
                    (let-view ([(ls ln) (boxed-slice-view lv)] [(rs rn) (boxed-slice-view rv)])
                      (concat-two-cols ls ln rs rn)))])
      (var [drv-aff-l : u8 AFF_NONE])
      (let ([drv-aff-r : u8
             (if (and (not is-pk) (>= drv-r-ci 0))
                 (with-view ([tcs tm -> cols])
                   (let-view ([(cs cn) (vec-slice tcs)])
                     (if (< (zext u64 drv-r-ci) cn)
                         (let-view ([rc (slice-at cs (zext u64 drv-r-ci))])
                           (sql-cmp-column-affinity (field rc affinity)))
                         AFF_INTEGER)))
                 AFF_INTEGER)])
        (with-view ([lv lcols -> values] [rv rcols -> values] [jv jcols -> values])
          (let-view ([(ls ln) (boxed-slice-view lv)]
                     [(rs rn) (boxed-slice-view rv)]
                     [(js jn) (boxed-slice-view jv)])
            (let-view ([dslot (slice-at equi-l (zext u64 drv-ei))])
              (use-view [(dx dc) (optional-box-view dslot)])
              (when (= dc 0) (return #f))
              (let-view ([de (slice-at dx 0)])
                (set! drv-aff-l (bind-cmp-aff de ls ln #f ls ln #f #f))
                (unless (bind-simple-expr! de p BV_LEFT ls ln lhr -1 params npar colls enums has-enums)
                  (return #f))))
            (unless (bind-simple-exprs! pushed-inner npi p BV_RIGHT rs rn (not rwithout) -1 params npar colls enums has-enums)
              (return #f))
            (for-index ([i ne])
              (unless (= i (zext u64 drv-ei))
                (let-view ([sl (slice-at equi-l i)] [sr (slice-at equi-r i)])
                  (use-view [(xl cl) (optional-box-view sl)] [(xr cr) (optional-box-view sr)])
                  (when (or (= cl 0) (= cr 0)) (return #f))
                  (let-view ([el (slice-at xl 0)] [er (slice-at xr 0)])
                    (let ([sw (slice-ref equi-swapped i)])
                      (var [cmp : SqlExprTerm (SqlExprTerm EXPR_BIN TOK_EQ 0 #f #f #f #f
                                                (bind-cmp-aff el js jn #f js jn #f #f)
                                                (bind-cmp-aff er js jn #f js jn #f #f)
                                                (bind-cmp-coll colls el er js jn #f js jn #f #f sw)
                                                0 0 0)])
                      (unless (with-view #:mut ([c p -> compiler]) (sql-term! c cmp)) (return #f))
                      (let ([empty-dm (vec-new #:types (i32))]
                            [empty-ex (vec-new #:types ((OptionalBox SqlExpr)))])
                        (let-view ([(dm dml) (vec-slice empty-dm)] [(ex exl) (vec-slice empty-ex)])
                          (unless (and (bind-expr-rec! el p js jn #f js jn #f #f lw dm dml
                                                       #f ex exl ex exl params npar colls enums has-enums 0)
                                       (bind-expr-rec! er p js jn #f js jn #f #f lw dm dml
                                                       #f ex exl ex exl params npar colls enums has-enums 0)
                                       (sql-plan-expr! p BV_PRED))
                            (return #f)))))))))
            (unless (bind-simple-exprs! step-res nr p BV_PRED js jn #f lw params npar colls enums has-enums)
              (return #f))))
        (ignore (sql-plan-set-right-table-schema! p tm alias al colls))
        (sql-plan-lookup! p join-kind is-pk drv-r-ci col-mask drv-aff-l drv-aff-r)))))

;; ============================================================================
;; 5. Hash Join Binder (`sql-plan-bind-hash!`)
;; ============================================================================

(define-fn (sql-plan-bind-hash! [p : (Mut SqlPlan)] [join-kind : i32] [build-right : bool]
                                [equi-l : (Ref (Slice (OptionalBox SqlExpr) ne))]
                                [equi-r : (Ref (Slice (OptionalBox SqlExpr) ne))]
                                [equi-swapped : (Ref (Slice bool ne))] [ne : u64]
                                [step-res : (Ref (Slice (OptionalBox SqlExpr) nr))] [nr : u64]
                                [params : (Ref (Slice SqlResultCell npar))] [npar : u64]
                                [colls : (Ref SqlCollations)]
                                [enums : (Ref SqlEnums)] [has-enums : bool]) -> bool
  #:effects (PlanHasUdf PlanExprKey)
  (when (or (= ne 0) (> ne 16)) (return #f))
  (let ([lw (sql-plan-node-width p 1)]
        [rw (sql-plan-node-width p 0)]
        [lhr (sql-plan-node-preserves-rowid? p 1)]
        [rhr (sql-plan-node-preserves-rowid? p 0)])
    (when (or (< lw 0) (< rw 0)) (return #f))
    (let* ([lcols (clone-node-cols p 1)]
           [rcols (clone-node-cols p 0)]
           [jcols (with-view ([lv lcols -> values] [rv rcols -> values])
                    (let-view ([(ls ln) (boxed-slice-view lv)] [(rs rn) (boxed-slice-view rv)])
                      (concat-two-cols ls ln rs rn)))]
           [rules (vec-with-cap #:types (SqlHashRule) ne)])
      (with-view ([lv lcols -> values] [rv rcols -> values] [jv jcols -> values])
        (let-view ([(ls ln) (boxed-slice-view lv)]
                   [(rs rn) (boxed-slice-view rv)]
                   [(js jn) (boxed-slice-view jv)])
          (for-index ([i ne])
            (let-view ([sl (slice-at equi-l i)] [sr (slice-at equi-r i)])
              (use-view [(xl cl) (optional-box-view sl)] [(xr cr) (optional-box-view sr)])
              (when (or (= cl 0) (= cr 0)) (return #f))
              (let-view ([el (slice-at xl 0)] [er (slice-at xr 0)])
                (let* ([sw (slice-ref equi-swapped i)]
                       [al-l (bind-cmp-aff el ls ln #f ls ln #f #f)]
                       [ar-r (bind-cmp-aff er rs rn #f rs rn #f #f)]
                       [co (bind-cmp-coll-two colls el ls ln er rs rn sw)]
                       [nl (bv-comparison-affinity al-l ar-r)]
                       [nr2 (bv-comparison-affinity ar-r al-l)]
                       [al-j (bind-cmp-aff el js jn #f js jn #f #f)]
                       [ar-j (bind-cmp-aff er js jn #f js jn #f #f)])
                  (vec-push! rules (SqlHashRule nl nr2 al-j ar-j co))))))
          (unless (bind-simple-exprs! equi-l ne p BV_LEFT ls ln lhr -1 params npar colls enums has-enums)
            (return #f))
          (unless (bind-simple-exprs! equi-r ne p BV_RIGHT rs rn rhr -1 params npar colls enums has-enums)
            (return #f))
          (unless (bind-simple-exprs! step-res nr p BV_PRED js jn #f lw params npar colls enums has-enums)
            (return #f))))
      (let ([eff-bir (if (= join-kind JOIN_LEFT) #t build-right)])
        (let-view ([(rs rn) (vec-slice rules)])
          (sql-plan-hash! p (trunc u8 join-kind) eff-bir rs rn))))))

;; ============================================================================
;; 6. Streaming Aggregate Binder (`sql-plan-bind-agg!`)
;; ============================================================================

(define-fn (sql-plan-bind-agg! [p : (Mut SqlPlan)]
                               [grp-exprs : (Ref (Slice (OptionalBox SqlExpr) ng))]
                               [grp-colls : (Ref (Slice u8 ng))] [ng : u64]
                               [agg-nodes : (Ref (Slice (OptionalBox SqlExpr) na))]
                               [agg-kinds : (Ref (Slice u8 na))]
                               [agg-colls : (Ref (Slice u8 na))] [na : u64]
                               [having-expr : (Ref (OptionalBox SqlExpr))]
                               [projs : (Ref (Slice SqlProjected npr))] [npr : u64]
                               [params : (Ref (Slice SqlResultCell npar))] [npar : u64]
                               [colls : (Ref SqlCollations)]
                               [enums : (Ref SqlEnums)] [has-enums : bool]) -> bool
  #:effects (PlanHasUdf PlanExprKey)
  (let ([ch-w (sql-plan-node-width p 0)]
        [ch-hr (sql-plan-node-preserves-rowid? p 0)]
        [ch-cols (clone-node-cols p 0)]
        [out-cols (build-proj-cols projs npr)]
        [empty-dm (vec-new #:types (i32))])
    (when (< ch-w 0) (return #f))
    (with-view ([cv ch-cols -> values])
      (let-view ([(sc sn) (boxed-slice-view cv)]
                 [(dm dml) (vec-slice empty-dm)])
        (use-view [(hx hc) (optional-box-view having-expr)])
        (when (> hc 0)
          (let-view ([he (slice-at hx 0)])
            (unless (bind-one-expr! he p BV_PRED sc sn ch-hr sc sn #f #f -1 dm dml
                                    #t agg-nodes na grp-exprs ng params npar colls enums has-enums)
              (return #f))))
        (for-index ([i npr])
          (let-view ([pr (slice-at projs i)])
            (use-view [(px pc) (optional-box-view (field pr expr))])
            (when (= pc 0) (return #f))
            (let-view ([pe (slice-at px 0)])
              (unless (bind-one-expr! pe p BV_OUTPUT sc sn ch-hr sc sn #f #f -1 dm dml
                                      #t agg-nodes na grp-exprs ng params npar colls enums has-enums)
                (return #f)))))
        (unless (bind-simple-exprs! grp-exprs ng p BV_LEFT sc sn ch-hr -1 params npar colls enums has-enums)
          (return #f))
        (for-index ([a na])
          (unless (= (slice-ref agg-kinds a) 0)
            (let-view ([slot (slice-at agg-nodes a)])
              (use-view [(ax ac) (optional-box-view slot)])
              (when (= ac 0) (return #f))
              (let-view ([ae (slice-at ax 0)])
                (use-view [(args nargs) (boxed-slice-view (field ae args))])
                (when (!= nargs 1) (return #f))
                (let-view ([arg0 (slice-at args 0)])
                  (use-view [(a0x a0c) (optional-box-view arg0)])
                  (when (= a0c 0) (return #f))
                  (let-view ([arg-e (slice-at a0x 0)])
                    (unless (bind-simple-expr! arg-e p BV_RIGHT sc sn ch-hr -1 params npar colls enums has-enums)
                      (return #f))))))))))
    (unless (sql-plan-aggregate! p grp-colls ng agg-kinds agg-colls na) (return #f))
    (sql-plan-set-top-schema! p out-cols #f)
    #t))
