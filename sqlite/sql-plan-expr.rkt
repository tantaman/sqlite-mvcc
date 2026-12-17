#lang bedrock

;; Read-only views of prepared expressions and expanded projection
;; descriptors. The statement and the plan arena keep their storage alive.
(require bedrock/std/vec bedrock/std/cstring bedrock/std/optional-box "sql-tree.rkt"
         "bytes.rkt" (only-in "sql-text.rkt" slice-cmp-nocase)
         (only-in "sql-table.rkt" SqlTable sql-table-column)
         (only-in "sql-syntax.rkt" rowid-name-bit)
         (only-in "sql-collation.rkt" SqlCollations sql-find-collation)
         "sql-parser-ast.rkt")

(provide SqlProjected sql-projected-name sql-name=? sql-column? sql-column-index
         sql-rowid-name? sql-integer? sql-explicit-collation uncollated
         PlanHoisted PlanOuter PlanColumn sql-source-available? sql-inner-column? sql-scan-constant?
         sql-unhoisted? sql-expression-mask! sql-projected-order?)

(define-struct SqlProjected #:layout c
  [expr : (OptionalBox SqlExpr)] [name : CString] [affinity : u8] [collation : u8])

(define-fn (sql-name=? [a : (Ref CString)] [b : (Ref CString)]) -> bool
  (and (not (cstring-null? a)) (not (cstring-null? b))
       (let-view ([(x n) (cstring-view a)] [(y m) (cstring-view b)])
         (and (= n m) (= (slice-cmp-nocase x y n) 0)))))

(define-fn (sql-projected-name [projs : (Ref (Slice SqlProjected n))] [n : u64]
                               [name : (Ref CString)]) -> i32
  (for-index ([i n])
    (let-view ([p (slice-at projs i)])
      (when (sql-name=? name (field p name))
        (return (trunc i32 i)))))
  -1)

(define-fn (sql-integer? [e : (Ref SqlExpr)]) -> bool #:inline always
  (and (= (field e kind) EXPR_LIT) (= (field (field e lit) tag) SQLITE_INTEGER)))

(define-fn (sql-column? [e : (Ref SqlExpr)]) -> bool #:inline always
  (and (= (field e kind) EXPR_COL) (not (cstring-null? (field e col)))))

(define-fn (sql-rowid-name? [e : (Ref SqlExpr)]) -> bool
  (use-view [(s n) (cstring-view (field e col))])
  (!= (rowid-name-bit s n (bytes-empty) (span-sql 0 n)) 0))

;; -2 means another table. -1 leaves open an implicit rowid reference.
(define-fn (sql-column-index [tm : (Ref SqlTable)] [label : (Ref CString)] [e : (Ref SqlExpr)]) -> i32
  (when (or (cstring-null? (field e col))
            (and (not (cstring-null? (field e tbl))) (not (sql-name=? (field e tbl) label))))
    (return -2))
  (use-view [(s n) (cstring-view (field e col))])
  (sql-table-column tm s n))

(define-fn (sql-explicit-collation [r : (Ref SqlCollations)] [e : (Ref SqlExpr)]) -> u8
  (when (!= (field e collation) COLL_CUSTOM_UNRESOLVED)
    (return (field e collation)))
  (use-view [(s n) (cstring-view (field e col))])
  (sql-find-collation r s n))

;; Remove one wrapper. A missing operand leaves a non-column expression.
(define-view (uncollated [e : (Ref SqlExpr)] [allow : bool]) -> [result : (Ref SqlExpr)]
  (if (and allow (= (field e kind) EXPR_COLLATE))
      (let-view ([(xs n) (optional-box-view (field e a))])
        (if (> n 0) (let-view ([x (slice-at xs 0)]) (yield x)) (yield e)))
      (yield e)))

;; A scan may evaluate a bound only when its columns come from an
;; enclosing scope and its subqueries have already been evaluated.
(define-effect (PlanColumn [e : (Ref SqlExpr)]) -> bool #:call)
(define-effect (PlanHoisted [e : (Ref SqlExpr)]) -> bool #:call)
(define-effect (PlanOuter [e : (Ref SqlExpr)]) -> bool #:call)

(define-fn (sql-inner-column? [tm : (Ref SqlTable)] [label : (Ref CString)] [e : (Ref SqlExpr)]) -> bool
  (if (cstring-null? (field e tbl))
      (or (>= (sql-column-index tm label e) 0)
          (and (= (field (field tm layout) without-rowid) 0) (sql-rowid-name? e)))
      (sql-name=? (field e tbl) label)))

(define-fn (stable-function? [e : (Ref SqlExpr)] [bound : bool]) -> bool
  (when (and bound (!= (field (field e facts) aggregate-id) 0)) (return #f))
  (use-view [(s n) (cstring-view (field e col))])
  (let ([slab (bytes-empty)] [sp (span-sql 0 n)])
    (not (or (span-ci-eq-lit? s n slab sp "random")
             (span-ci-eq-lit? s n slab sp "randomblob")
             (span-ci-eq-lit? s n slab sp "uuidv4")
             (span-ci-eq-lit? s n slab sp "uuidv7")
             (span-ci-eq-lit? s n slab sp "gen_random_uuid")
             (and bound (or (span-ci-eq-lit? s n slab sp "changes")
                            (span-ci-eq-lit? s n slab sp "total_changes")
                            (span-ci-eq-lit? s n slab sp "last_insert_rowid")))))))

(define-fn (constant-form? [e : (Ref SqlExpr)]) -> bool
  (let ([k (field e kind)])
    (cond
      [(or (= k EXPR_LIT) (= k EXPR_PARAM) (= k EXPR_CASE)) #t]
      [(= k EXPR_FUNC) (stable-function? e #t)]
      [(or (= k EXPR_UNARY) (= k EXPR_IS_NULL) (= k EXPR_CAST) (= k EXPR_COLLATE) (= k EXPR_IN_LIST))
       (not (box-empty? (field e a)))]
      [(or (= k EXPR_BIN) (= k EXPR_IS) (= k EXPR_BETWEEN) (= k EXPR_LIKE) (= k EXPR_GLOB))
       (not (or (box-empty? (field e a)) (box-empty? (field e b))))]
      [else #f])))

(define-const WALK_FULL : i32 0)
(define-const WALK_BOUND : i32 1)
(define-const WALK_PROJECTED : i32 2)
(define-const WALK_SIDE : i32 3)

(define-fn (child? [slot : (Ref (OptionalBox SqlExpr))] [mode : i32]) -> bool
  #:effects (PlanColumn PlanHoisted)
  (use-view [(xs n) (optional-box-view slot)])
  (or (= n 0) (let-view ([e (slice-at xs 0)]) (available? e mode))))

(define-fn (children? [slots : (Ref (BoxedSlice (OptionalBox SqlExpr)))]
                       [mode : i32]) -> bool
  #:effects (PlanColumn PlanHoisted)
  (use-view [(xs n) (boxed-slice-view slots)])
  (for-index ([i n])
    (let-view ([slot (slice-at xs i)])
      (when (or (and (= mode WALK_BOUND) (box-empty? slot))
                (not (child? slot mode)))
        (return #f))))
  #t)

(define-fn (window? [w : (Ref SqlWindow)]) -> bool
  #:effects (PlanColumn PlanHoisted)
  (unless (children? (field w partition-by) WALK_FULL) (return #f))
  (use-view [(xs n) (boxed-slice-view (field w order-by))])
  (for-index ([i n])
    (let-view ([term (slice-at xs i)])
      (unless (child? (field term expr) WALK_FULL) (return #f))))
  (and (child? (field w start-expr) WALK_FULL)
       (child? (field w end-expr) WALK_FULL)))

;; These analyses visit the same expression children. A hoisted IN
;; still needs its left operand. A subquery's own SELECT belongs to a
;; separate scope and is never walked as part of this expression.
(define-fn (available? [e : (Ref SqlExpr)] [mode : i32]) -> bool
  #:effects (PlanColumn PlanHoisted)
  (let ([k (field e kind)])
    (when (and (= mode WALK_SIDE)
               (or (not (box-empty? (field e win)))
                   (and (= k EXPR_FUNC) (not (stable-function? e #f)))))
      (return #f))
    (when (or (= k EXPR_SUBQ) (= k EXPR_EXISTS)) (return (perform PlanHoisted e)))
    (when (= k EXPR_IN_SUBQ)
      (return (and (perform PlanHoisted e)
                   (or (!= mode WALK_BOUND) (not (box-empty? (field e a))))
                   (child? (field e a) mode))))
    (unless (box-empty? (field e subq)) (return #f))
    (when (= k EXPR_COL) (return (perform PlanColumn e)))
    (when (and (= mode WALK_BOUND) (not (constant-form? e))) (return #f))
    (and (child? (field e a) mode) (child? (field e b) mode) (child? (field e c) mode)
         (children? (field e args) mode) (children? (field e whens) mode)
         (children? (field e thens) mode)
         (or (!= mode WALK_FULL)
             (let-view ([(xs n) (optional-box-view (field e win))])
               (or (= n 0) (let-view ([w (slice-at xs 0)]) (window? w))))))))

;; A materialized ON clause is eligible as a hash key only if its
;; operands can be evaluated once per input row, in isolation.
(define-fn (sql-source-available? [e : (Ref SqlExpr)] [merged : bool]) -> bool
  #:effects (PlanColumn PlanHoisted)
  (if merged
      (handle (available? e WALK_SIDE) [(PlanHoisted q) #f])
      (available? e WALK_FULL)))

(define-fn (sql-scan-constant? [tm : (Ref SqlTable)] [label : (Ref CString)]
                               [e : (Ref SqlExpr)]) -> bool
  #:effects (PlanHoisted PlanOuter)
  (handle (available? e WALK_BOUND)
    [(PlanColumn c) (and (not (sql-inner-column? tm label c)) (perform PlanOuter c))]))

(define-fn (sql-unhoisted? [e : (Ref SqlExpr)]) -> bool
  #:effects (PlanHoisted)
  (not (handle (available? e WALK_FULL) [(PlanColumn c) #t])))

;; Missing and outer columns need no value from this source. Return
;; false if a subquery or a wide schema forces a full row read.
(define-fn (sql-expression-mask! [tm : (Ref SqlTable)] [label : (Ref CString)]
                                 [e : (Ref SqlExpr)] [mask : (Mut u64)]) -> bool
  #:effects (PlanHoisted)
  (handle (available? e WALK_FULL)
    [(PlanColumn c)
     (let ([ci (sql-column-index tm label c)])
       (when (and (>= ci 0) (< ci 64))
         (mut-set! mask (bitor (deref mask) (shl 1 (zext u64 ci)))))
       (< ci 64))]))

(define-fn (projected-term? [e : (Ref SqlExpr)] [projs : (Ref (Slice SqlProjected width))]
                            [width : u64]) -> bool
  (when (sql-integer? e)
    (let ([pos (field (field e lit) i)])
      (return (and (> pos 0) (<= (zext u64 pos) width)))))
  (handle (available? e WALK_PROJECTED)
    [(PlanHoisted q) #f]
    [(PlanColumn c)
     (and (cstring-null? (field c tbl))
          (>= (sql-projected-name projs width (field c col)) 0))]))

(define-fn (sql-projected-order? [order : (Ref (Slice SqlTerm n))] [n : u64]
                                 [projs : (Ref (Slice SqlProjected width))] [width : u64]) -> bool
  (for-index ([i n])
    (let-view ([term (slice-at order i)] [slot (field term expr)])
      (unless (let-view ([(xs count) (optional-box-view slot)])
                (and (> count 0)
                     (let-view ([e (slice-at xs 0)]) (projected-term? e projs width))))
        (return #f))))
  #t)
