#lang bedrock

;; Turn a correlated EXISTS into a set. The subquery in
;; `EXISTS (SELECT … FROM t WHERE p(t) AND t.a = outer.b)` is true when
;; outer.b is among the values that t.a has in the rows with p(t). Those
;; values are worked out once, and a scan tests each of its rows against
;; them instead of running the subquery again.
(require bedrock/std/vec bedrock/std/cstring bedrock/std/optional-box
         "../grammar/sql-parser-ast.rkt" (only-in "../grammar/sql-lexer-safe.rkt" TOK_EQ)
         (only-in "../sql-core/sql-collation.rkt" SqlCollations)
         (only-in "../sql-core/sql-results.rkt" SqlResultColumn)
         "../sql-core/sql-tree.rkt" "../sql-core/sql-plan-expr.rkt" "sql-plan-bind.rkt")

(provide SqlExistsSet sql-exists-set-new sql-exists-shape? sql-exists-set! ExistsTerm sql-exists-inner!
         sql-opt-subquery? sql-subquery-per-row?)

;; `at` is the outer operand's position for `sql-exists-link!`, or 0 if
;; there is none. The affinities are those of a comparison.
(define-struct SqlExistsSet #:layout c
  [at : i32] [outer : u8] [inner : u8] [coll : u8])

(define-fn (sql-exists-set-new) -> SqlExistsSet
  (SqlExistsSet 0 AFF_NONE AFF_NONE COLL_BINARY))

;; A table for `CorrResolveFrom` that has every column.
(define-const CORR_ANY_TABLE : u64 3)

(define-fn (sql-opt-subquery? [slot : (Ref (OptionalBox SqlExpr))]) -> bool
  (use-view [(xs n) (optional-box-view slot)])
  (and (> n 0) (let-view ([e (slice-at xs 0)]) (field (field e facts) subquery))))

(define-fn (returns-rows? [limit : (Ref (OptionalBox SqlExpr))]) -> bool
  (use-view [(xs n) (optional-box-view limit)])
  (or (= n 0)
      (let-view ([e (slice-at xs 0)])
        (and (sql-integer? e) (!= (field (field e lit) i) 0)))))

;; One SELECT over one plain table, where every row of the table is at
;; most one row of the result. The result columns must have no effect,
;; and the condition no subquery.
(define-fn (sql-exists-shape? [e : (Ref SqlExpr)]) -> bool
  (use-view [(qs n) (optional-box-view (field e subq))])
  (when (or (!= (field e kind) EXPR_EXISTS) (= n 0) (> (boxed-slice-len (field e args)) 0))
    (return #f))
  (let-view ([q (slice-at qs 0)])
    (use-view [(cs cn) (boxed-slice-view (field q cores))])
    (when (or (!= cn 1) (> (boxed-slice-len (field q ctes)) 0)
              (> (boxed-slice-len (field q order-by)) 0)
              (not (box-empty? (field q offset-expr)))
              (not (returns-rows? (field q limit-expr))))
      (return #f))
    (let-view ([c (slice-at cs 0)])
      (use-view [(fs fn) (boxed-slice-view (field c from))]
                [(is in) (boxed-slice-view (field c items))])
      (when (or (!= fn 1) (field c is-values) (sql-opt-subquery? (field c where-expr))
                (> (boxed-slice-len (field c group-by)) 0)
                (not (box-empty? (field c having-expr))))
        (return #f))
      (for-index ([i in])
        (let-view ([it (slice-at is i)])
          (use-view [(xs k) (optional-box-view (field it expr))])
          (unless (if (= k 0)
                      (and (field it is-star) (cstring-null? (field it star-tbl)))
                      (let-view ([x (slice-at xs 0)])
                        (let ([kind (field x kind)])
                          (or (= kind EXPR_LIT) (= kind EXPR_PARAM) (= kind EXPR_COL)))))
            (return #f))))
      (let-view ([f (slice-at fs 0)])
        (and (box-empty? (field f subq)) (box-empty? (field f tvf-expr)) (not (field f is-tvf))
             (= (field f as-of-kind) 0) (box-empty? (field f on-expr))
             (cstring-null? (field f schema-name)) (not (cstring-null? (field f table-name))))))))

;; Whether an expression has a subquery whose value surely depends on the
;; row it is tested for, and which cannot be turned into a set. This looks
;; only at the names of tables, so a missing column may go unnoticed.
(define-fn (sql-subquery-per-row? [e : (Ref SqlExpr)]) -> bool
  (handle (sql-unhoisted? e)
    [(PlanHoisted q)
     (use-view [(qs n) (optional-box-view (field q subq))])
     (if (and (> n 0) (not (sql-exists-shape? q))
              (let-view ([s (slice-at qs 0)])
                (handle (sql-select-is-correlated? s)
                  [(CorrResolveFrom name) CORR_ANY_TABLE]
                  [(CorrTableHasCol tok col) #t])))
         0
         1)]))

(define-const SIDE_OTHER : i32 0)
(define-const SIDE_INNER : i32 1)
(define-const SIDE_OUTER : i32 2)

;; Which of the two scopes an expression reads. It is SIDE_OTHER if it
;; reads both, or if its value may change from one call to the next.
(define-fn (expr-side [slot : (Ref (OptionalBox SqlExpr))]
                      [ic : (Ref (Slice SqlResultColumn ni))] [ni : u64] [in-rowid : bool]
                      [oc : (Ref (Slice SqlResultColumn no))] [no : u64] [out-rowid : bool]) -> i32
  (var [inner : bool #f])
  (var [outer : bool #f])
  (use-view [(xs n) (optional-box-view slot)])
  (when (= n 0) (return SIDE_OTHER))
  (let-view ([e (slice-at xs 0)])
    (unless (handle (sql-source-available? e #t)
              [(PlanHoisted q) 0]
              [(PlanColumn c)
               (let ([h (bind-scope-find ic ni in-rowid oc no out-rowid #t (field c tbl) (field c col))])
                 (if (= (field h depth) 0) (set! inner #t) (set! outer #t))
                 (field h found))])
      (return SIDE_OTHER)))
  (cond [(not outer) SIDE_INNER]
        [inner SIDE_OTHER]
        [else SIDE_OUTER]))

(define-fn (items-resolve? [e : (Ref SqlExpr)]
                           [ic : (Ref (Slice SqlResultColumn ni))] [ni : u64] [in-rowid : bool]
                           [oc : (Ref (Slice SqlResultColumn no))] [no : u64] [out-rowid : bool]) -> bool
  (use-view [(qs n) (optional-box-view (field e subq))])
  (when (= n 0) (return #f))
  (let-view ([q (slice-at qs 0)])
    (use-view [(cs cn) (boxed-slice-view (field q cores))])
    (when (= cn 0) (return #f))
    (let-view ([c (slice-at cs 0)])
      (use-view [(is in) (boxed-slice-view (field c items))])
      (for-index ([i in])
        (let-view ([it (slice-at is i)])
          (unless (or (field it is-star)
                      (!= (expr-side (field it expr) ic ni in-rowid oc no out-rowid) SIDE_OTHER))
            (return #f))))
      #t)))

;; Find the one equality between the scopes. The caller has checked
;; `sql-exists-shape?`. `ic` are the columns of the subquery's table, and
;; `oc` those of the row that the EXISTS is tested for.
(define-fn (sql-exists-set! [colls : (Ref SqlCollations)] [e : (Ref SqlExpr)]
                            [ic : (Ref (Slice SqlResultColumn ni))] [ni : u64] [in-rowid : bool]
                            [oc : (Ref (Slice SqlResultColumn no))] [no : u64] [out-rowid : bool]
                            [found : (Mut SqlExistsSet)]) -> bool
  (var [ok : bool (items-resolve? e ic ni in-rowid oc no out-rowid)])
  (var [set : SqlExistsSet (sql-exists-set-new)])
  (when ok
    (let ([all (handle (sql-exists-terms! e)
                 [(ScanTerm i slot)
                  (if (= (expr-side slot ic ni in-rowid oc no out-rowid) SIDE_INNER)
                      1
                      (begin
                        (use-view [(xs n) (optional-box-view slot)])
                        (if (or (= n 0) (!= (field set at) 0))
                            0
                            (let-view ([t (slice-at xs 0)])
                              (if (not (and (= (field t kind) EXPR_BIN) (= (field t op) TOK_EQ)))
                                  0
                                  (let ([a (expr-side (field t a) ic ni in-rowid oc no out-rowid)]
                                        [b (expr-side (field t b) ic ni in-rowid oc no out-rowid)])
                                    (if (not (or (and (= a SIDE_INNER) (= b SIDE_OUTER))
                                                 (and (= a SIDE_OUTER) (= b SIDE_INNER))))
                                        0
                                        (let-view ([(as an) (optional-box-view (field t a))]
                                                   [(bs bn) (optional-box-view (field t b))])
                                          (if (or (= an 0) (= bn 0))
                                              0
                                              (let-view ([ea (slice-at as 0)] [eb (slice-at bs 0)])
                                                (let ([aa (bind-cmp-aff ea ic ni in-rowid oc no out-rowid #t)]
                                                      [ab (bind-cmp-aff eb ic ni in-rowid oc no out-rowid #t)]
                                                      [left (= a SIDE_OUTER)])
                                                  (set-field! set at (+ (+ 2 (* 2 i)) (if left 1 0)))
                                                  (set-field! set outer (if left aa ab))
                                                  (set-field! set inner (if left ab aa))
                                                  (set-field! set coll
                                                    (bind-cmp-coll colls ea eb ic ni in-rowid oc no out-rowid #t #f))
                                                  1))))))))))) ])])
      (set! ok (and all (!= (field set at) 0)))))
  (when ok (mut-set! found set))
  ok)

;; A term that holds for a row of the subquery's table before its value
;; joins the set, or that value itself.
(define-effect (ExistsTerm [e : (Ref SqlExpr)] [value : bool]) -> Unit #:call)

(define-fn (sql-exists-inner! [e : (Ref SqlExpr)] [at : i32]) -> Unit
  #:effects (ExistsTerm)
  (ignore
    (handle (sql-exists-terms! e)
      [(ScanTerm i slot)
       (use-view [(xs n) (optional-box-view slot)])
       (when (> n 0)
         (let-view ([t (slice-at xs 0)])
           (if (!= i (/ (- at 2) 2))
               (perform ExistsTerm t #f)
               (let-view ([(as an) (optional-box-view (field t a))] [(bs bn) (optional-box-view (field t b))])
                 (when (and (> an 0) (> bn 0))
                   (if (= (rem at 2) 1)
                       (let-view ([v (slice-at bs 0)]) (perform ExistsTerm v #t))
                       (let-view ([v (slice-at as 0)]) (perform ExistsTerm v #t))))))))
       1])))
