#lang bedrock

;; Read-only views of prepared expressions and expanded projection
;; descriptors. The statement and the plan arena keep their storage alive.
(require bedrock/std/vec bedrock/std/cstring bedrock/std/optional-box (only-in bedrock/std/bytes-sugar slice-match-ci) "sql-tree.rkt"
         "../common/bytes.rkt" (only-in "../common/sql-text.rkt" slice-cmp-nocase)
         (only-in "../common/sql-cell.rkt" sql-cell-bytes)
         (only-in "sql-table.rkt" SqlTable sql-table-column)
         (only-in "../grammar/sql-syntax.rkt" rowid-name-bit)
         (only-in "sql-collation.rkt" SqlCollations sql-find-collation)
         (only-in "../grammar/sql-lexer-safe.rkt" TOK_AND TOK_PLUS) "../grammar/sql-parser-ast.rkt")

(provide SqlProjected sql-projected-name sql-name=? sql-column? sql-column-index
         sql-rowid-name? sql-integer? sql-explicit-collation sql-keeps-collation? uncollated
         PlanHoisted PlanOuter PlanColumn ScanTerm sql-walk-terms! sql-exists-terms! SqlLink sql-exists-link!
         sql-source-available? sql-inner-column? sql-scan-constant?
         sql-unhoisted? sql-expression-mask! sql-projected-order?
         sql-expr-same-group-ref? sql-expr-struct-eq?
         sql-expr-only-refs-table?
         CorrResolveFrom CorrTableHasCol sql-select-is-correlated?)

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

;; A cast or a unary plus compares with the collation of its operand.
(define-fn (sql-keeps-collation? [e : (Ref SqlExpr)]) -> bool #:inline always
  (or (= (field e kind) EXPR_CAST)
      (and (= (field e kind) EXPR_UNARY) (= (field e op) TOK_PLUS))))

;; Remove one wrapper. A missing operand leaves a non-column expression.
(define-view (uncollated [e : (Ref SqlExpr)] [allow : bool]) -> [result : (Ref SqlExpr)]
  (if (and allow (= (field e kind) EXPR_COLLATE))
      (let-view ([(xs n) (optional-box-view (field e a))])
        (if (> n 0) (let-view ([x (slice-at xs 0)]) (yield x)) (yield e)))
      (yield e)))

;; A scan may evaluate a bound only when its columns come from an
;; enclosing scope and its subqueries have already been evaluated.
(define-effect (PlanColumn [e : (Ref SqlExpr)]) -> bool #:call)
;; 0 if the subquery still has to be evaluated, 1 if its result is known.
;; From 2 on, it is an EXISTS that became a set to look an operand up in,
;; and the number is that operand's position for `sql-exists-link!`.
(define-effect (PlanHoisted [e : (Ref SqlExpr)]) -> i32 #:call)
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
             (span-ci-eq-lit? s n slab sp "changes")
             (span-ci-eq-lit? s n slab sp "total_changes")
             (span-ci-eq-lit? s n slab sp "last_insert_rowid")))))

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

;; Return 1 to visit the next term. All other statuses stop this walk
;; immediately, including when the left branch has proved an empty range.
(define-effect (ScanTerm [ordinal : i32] [slot : (Ref (OptionalBox SqlExpr))]) -> i32 #:call)

(define-fn (walk-terms! [slot : (Ref (OptionalBox SqlExpr))] [op : i32] [max-n : u64]
                        [depth : u64] [seen : (Mut u64)]) -> i32
  #:effects (ScanTerm)
  (when (>= depth max-n) (return 0))
  (let-view ([(xs count) (optional-box-view slot)])
    (if (= count 0) 1
        (let-view ([e (slice-at xs 0)])
          (if (and (= (field e kind) EXPR_BIN) (= (field e op) op))
              (with-view ([a e -> a] [b e -> b])
                (let ([rc (walk-terms! a op max-n (+! depth 1) seen)])
                  (if (= rc 1) (walk-terms! b op max-n (+! depth 1) seen) rc)))
              (let ([i (deref seen)])
                (if (or (>= i max-n) (> i #x7fffffff)) 0
                    (begin (mut-set! seen (+! i 1)) (perform ScanTerm (trunc i32 i) slot)))))))))

;; Visit the terms of a chain of ANDs or ORs in syntax order. They stay
;; borrowed from the statement.
(define-fn (sql-walk-terms! [root : (Ref (OptionalBox SqlExpr))] [op : i32]
                            [max-n : u64] [seen : (Mut u64)]) -> i32
  #:effects (ScanTerm)
  (mut-set! seen 0)
  (walk-terms! root op max-n 0 seen))

(define-const EXISTS_TERMS_MAX : u64 64)

;; Visit the AND terms in the WHERE of an EXISTS over one SELECT.
(define-fn (sql-exists-terms! [e : (Ref SqlExpr)]) -> bool
  #:effects (ScanTerm)
  (var [seen : u64 0])
  (use-view [(qs n) (optional-box-view (field e subq))])
  (when (= n 0) (return #f))
  (let-view ([q (slice-at qs 0)])
    (use-view [(cs m) (boxed-slice-view (field q cores))])
    (when (!= m 1) (return #f))
    (let-view ([c (slice-at cs 0)])
      (= (sql-walk-terms! (field c where-expr) TOK_AND EXISTS_TERMS_MAX seen) 1))))

;; `EXISTS (SELECT … WHERE … AND inner = outer)` asks whether `outer` is
;; among the values of `inner`. This visits the outer operand. Its position
;; is 2 + 2 * the AND term of the equality, plus 1 if it is on the left.
(define-effect (SqlLink [e : (Ref SqlExpr)]) -> bool #:call)

(define-fn (sql-exists-link! [e : (Ref SqlExpr)] [at : i32]) -> bool
  #:effects (SqlLink)
  (var [ok : bool #f])
  (ignore
    (handle (sql-exists-terms! e)
      [(ScanTerm i slot)
       (when (= i (/ (- at 2) 2))
         (let-view ([(xs n) (optional-box-view slot)])
           (when (> n 0)
             (let-view ([t (slice-at xs 0)]
                        [(as an) (optional-box-view (field t a))] [(bs bn) (optional-box-view (field t b))])
               (cond
                 [(and (= (rem at 2) 1) (> an 0))
                  (let-view ([o (slice-at as 0)]) (set! ok (perform SqlLink o)))]
                 [(and (= (rem at 2) 0) (> bn 0))
                  (let-view ([o (slice-at bs 0)]) (set! ok (perform SqlLink o)))]
                 [else (void)])))))
       1]))
  ok)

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
;; separate scope and is never walked as part of this expression, except
;; for the outer operand of an EXISTS that became a set.
(define-fn (available? [e : (Ref SqlExpr)] [mode : i32]) -> bool
  #:effects (PlanColumn PlanHoisted)
  (let ([k (field e kind)])
    (when (and (= mode WALK_SIDE)
               (or (not (box-empty? (field e win)))
                   (and (= k EXPR_FUNC) (not (stable-function? e #f)))))
      (return #f))
    (when (or (= k EXPR_SUBQ) (= k EXPR_EXISTS))
      (let ([known (perform PlanHoisted e)])
        (return (if (< known 2)
                    (= known 1)
                    (handle (sql-exists-link! e known)
                      [(SqlLink outer) (available? outer mode)])))))
    (when (= k EXPR_IN_SUBQ)
      (return (and (!= (perform PlanHoisted e) 0)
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
      (handle (available? e WALK_SIDE) [(PlanHoisted q) 0])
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
    [(PlanHoisted q) 0]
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

;; ============================================================================
;; 0-Unsafe Expression Equivalence (`sql-expr-same-group-ref?` & `sql-expr-struct-eq?`)
;; ============================================================================

;; Strip arbitrarily nested `EXPR_COLLATE` wrappers.
(define-fn (expr-same-group-ref-inner [a : (Ref SqlExpr)] [b : (Ref SqlExpr)] [depth : i32]) -> bool
  (when (> depth 64) (return #f))
  (when (= (field a kind) EXPR_COLLATE)
    (use-view [(xs n) (optional-box-view (field a a))])
    (return (and (> n 0) (let-view ([inner (slice-at xs 0)])
                           (expr-same-group-ref-inner inner b (+ depth 1))))))
  (when (= (field b kind) EXPR_COLLATE)
    (use-view [(xs n) (optional-box-view (field b a))])
    (return (and (> n 0) (let-view ([inner (slice-at xs 0)])
                           (expr-same-group-ref-inner a inner (+ depth 1))))))
  (and (= (field a kind) EXPR_COL) (= (field b kind) EXPR_COL)
       (sql-name=? (field a col) (field b col))
       (or (and (cstring-null? (field a tbl)) (cstring-null? (field b tbl)))
           (sql-name=? (field a tbl) (field b tbl)))))

(define-fn (sql-expr-same-group-ref? [a : (Ref SqlExpr)] [b : (Ref SqlExpr)]) -> bool
  (expr-same-group-ref-inner a b 0))

(define-fn (opt-expr-eq? [sa : (Ref (OptionalBox SqlExpr))] [sb : (Ref (OptionalBox SqlExpr))]
                         [depth : i32]) -> bool
  (use-view [(xa na) (optional-box-view sa)]
            [(xb nb) (optional-box-view sb)])
  (cond
    [(and (= na 0) (= nb 0)) #t]
    [(and (> na 0) (> nb 0))
     (let-view ([ea (slice-at xa 0)] [eb (slice-at xb 0)])
       (expr-struct-eq-inner ea eb depth))]
    [else #f]))

(define-fn (expr-slice-eq? [sa : (Ref (BoxedSlice (OptionalBox SqlExpr)))]
                           [sb : (Ref (BoxedSlice (OptionalBox SqlExpr)))]
                           [depth : i32]) -> bool
  (use-view [(xa na) (boxed-slice-view sa)]
            [(xb nb) (boxed-slice-view sb)])
  (when (!= na nb) (return #f))
  (for-index ([i na])
    (let-view ([ea (slice-at xa i)] [eb (slice-at xb i)])
      (unless (opt-expr-eq? ea eb depth) (return #f))))
  #t)

;; A COLLATE inside an expression can change its value: a = 'X' and
;; a = 'X' COLLATE NOCASE differ. It must match exactly here.
(define-fn (expr-struct-eq-inner [a : (Ref SqlExpr)] [b : (Ref SqlExpr)] [depth : i32]) -> bool
  (when (> depth 96) (return #f))
  (let ([ka (field a kind)] [d (+ depth 1)])
    (when (!= ka (field b kind)) (return #f))
    (switch ka
      [EXPR_COL (expr-same-group-ref-inner a b 0)]
      [EXPR_COLLATE
       (and (= (field a collation) (field b collation))
            (or (< (field a collation) 3) (sql-name=? (field a col) (field b col)))
            (opt-expr-eq? (field a a) (field b a) d))]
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
      [EXPR_UNARY
       (and (= (field a op) (field b op))
            (opt-expr-eq? (field a a) (field b a) d))]
      [EXPR_BIN
       (and (= (field a op) (field b op))
            (opt-expr-eq? (field a a) (field b a) d)
            (opt-expr-eq? (field a b) (field b b) d))]
      [EXPR_BETWEEN
       (and (= (field a negated) (field b negated))
            (opt-expr-eq? (field a a) (field b a) d)
            (opt-expr-eq? (field a b) (field b b) d)
            (opt-expr-eq? (field a c) (field b c) d))]
      [EXPR_CAST
       (and (sql-name=? (field a col) (field b col))
            (opt-expr-eq? (field a a) (field b a) d))]
      [EXPR_FUNC
       (and (sql-name=? (field a col) (field b col))
            (= (field a star) (field b star))
            (= (field a distinct) (field b distinct))
            (opt-expr-eq? (field a a) (field b a) d)
            (expr-slice-eq? (field a args) (field b args) d))]
      [else #f])))

;; An outermost COLLATE only changes how the value is compared later, so
;; `a COLLATE NOCASE` and `a` hold the same value.
(define-fn (expr-value-eq-inner [a : (Ref SqlExpr)] [b : (Ref SqlExpr)] [depth : i32]) -> bool
  (when (> depth 96) (return #f))
  (when (= (field a kind) EXPR_COLLATE)
    (use-view [(xs n) (optional-box-view (field a a))])
    (return (and (> n 0) (let-view ([inner (slice-at xs 0)])
                           (expr-value-eq-inner inner b (+ depth 1))))))
  (when (= (field b kind) EXPR_COLLATE)
    (use-view [(xs n) (optional-box-view (field b a))])
    (return (and (> n 0) (let-view ([inner (slice-at xs 0)])
                           (expr-value-eq-inner a inner (+ depth 1))))))
  (expr-struct-eq-inner a b depth))

(define-fn (sql-expr-struct-eq? [a : (Ref SqlExpr)] [b : (Ref SqlExpr)]) -> bool
  (expr-value-eq-inner a b 0))

;; ============================================================================
;; 0-Unsafe Single-Table Reference & Subquery Correlation Analyzers
;; ============================================================================

(define-fn (cstr-ci-eq-lit? [name : (Ref CString)] [lit : (Ref (Slice u8 ln))] [ln : u64]) -> bool
  (and (not (cstring-null? name))
       (let-view ([(s n) (cstring-view name)])
         (and (= n ln) (= (slice-cmp-nocase s lit ln) 0)))))

(define-fn (is-search-func-name? [name : (Ref CString)]) -> bool
  (when (cstring-null? name) (return #f))
  (use-view [(s n) (cstring-view name)])
  (let ([slab (bytes-empty)] [sp (span-sql 0 n)])
    (or (span-ci-eq-lit? s n slab sp "fts_match")
        (span-ci-eq-lit? s n slab sp "fts_bm25")
        (span-ci-eq-lit? s n slab sp "fts_rank")
        (span-ci-eq-lit? s n slab sp "vec_match")
        (span-ci-eq-lit? s n slab sp "vec_rank")
        (span-ci-eq-lit? s n slab sp "vec_distance"))))

(define-fn (is-volatile-func-name? [name : (Ref CString)]) -> bool
  (when (cstring-null? name) (return #f))
  (use-view [(s n) (cstring-view name)])
  (let ([slab (bytes-empty)] [sp (span-sql 0 n)])
    (or (span-ci-eq-lit? s n slab sp "random")
        (span-ci-eq-lit? s n slab sp "randomblob")
        (span-ci-eq-lit? s n slab sp "uuidv4")
        (span-ci-eq-lit? s n slab sp "uuidv7")
        (span-ci-eq-lit? s n slab sp "gen_random_uuid")
        (span-ci-eq-lit? s n slab sp "changes")
        (span-ci-eq-lit? s n slab sp "total_changes")
        (span-ci-eq-lit? s n slab sp "last_insert_rowid")
        (is-search-func-name? name))))

(define-fn (is-master-col-name? [name : (Ref CString)]) -> bool
  (when (cstring-null? name) (return #f))
  (use-view [(s n) (cstring-view name)])
  (let ([slab (bytes-empty)] [sp (span-sql 0 n)])
    (or (span-ci-eq-lit? s n slab sp "type")
        (span-ci-eq-lit? s n slab sp "name")
        (span-ci-eq-lit? s n slab sp "tbl_name")
        (span-ci-eq-lit? s n slab sp "rootpage")
        (span-ci-eq-lit? s n slab sp "sql"))))

(define-fn (opt-only-refs-table? [slot : (Ref (OptionalBox SqlExpr))]
                                 [tm : (Ref SqlTable)] [lbl : (Ref CString)]
                                 [single-from : bool] [depth : i32]) -> bool
  (use-view [(xs cnt) (optional-box-view slot)])
  (if (= cnt 0)
      #t
      (let-view ([e (slice-at xs 0)])
        (expr-only-refs-table-inner e tm lbl single-from depth))))

(define-fn (slice-only-refs-table? [bs : (Ref (BoxedSlice (OptionalBox SqlExpr)))]
                                   [tm : (Ref SqlTable)] [lbl : (Ref CString)]
                                   [single-from : bool] [depth : i32]) -> bool
  (use-view [(xs n) (boxed-slice-view bs)])
  (for-index ([i n])
    (let-view ([slot (slice-at xs i)])
      (unless (opt-only-refs-table? slot tm lbl single-from depth) (return #f))))
  #t)

(define-fn (expr-only-refs-table-inner [e : (Ref SqlExpr)] [tm : (Ref SqlTable)]
                                       [lbl : (Ref CString)] [single-from : bool]
                                       [depth : i32]) -> bool
  (when (> depth 128) (return #f))
  (use-view [(sx sc) (optional-box-view (field e subq))]
            [(wx wc) (optional-box-view (field e win))])
  (let ([k (field e kind)])
    (when (or (> sc 0) (> wc 0) (= k EXPR_SUBQ) (= k EXPR_EXISTS) (= k EXPR_IN_SUBQ))
      (return #f))
    (when (and (not single-from) (= k EXPR_FUNC) (is-search-func-name? (field e col)))
      (return #f))
    (when (= k EXPR_COL)
      (when (cstring-null? (field e col)) (return #f))
      (if (not (cstring-null? (field e tbl)))
          (when (not (sql-name=? (field e tbl) lbl)) (return #f))
          (when (not single-from) (return #f)))
      (use-view [(cs cn) (cstring-view (field e col))])
      (return (or (>= (sql-table-column tm cs cn) 0)
                  (and (= (field (field tm layout) without-rowid) 0)
                       (sql-rowid-name? e)))))
    (let ([d (+ depth 1)])
      (and (opt-only-refs-table? (field e a) tm lbl single-from d)
           (opt-only-refs-table? (field e b) tm lbl single-from d)
           (opt-only-refs-table? (field e c) tm lbl single-from d)
           (slice-only-refs-table? (field e args) tm lbl single-from d)
           (slice-only-refs-table? (field e whens) tm lbl single-from d)
           (slice-only-refs-table? (field e thens) tm lbl single-from d)))))

(define-fn (sql-expr-only-refs-table? [e : (Ref SqlExpr)] [tm : (Ref SqlTable)]
                                      [lbl : (Ref CString)] [single-from : bool]) -> bool
  (expr-only-refs-table-inner e tm lbl single-from 0))

;; Correlation effects:
;; - `CorrResolveFrom`: returns 0 if CTE or missing table, 1 if sqlite_master/sqlite_schema,
;;   or a non-zero table token otherwise.
;; - `CorrTableHasCol`: tests whether table `tok` contains column `col`.
(define-effect (CorrResolveFrom [name : (Ref CString)]) -> u64 #:call)
(define-effect (CorrTableHasCol [tok : u64] [col : (Ref CString)]) -> bool #:call)

(define-struct CorrEntry
  [alias : CString]
  [tok : u64]
  [is-master : bool]
  [is-json-each : bool]
  [has-rowid : bool])

(define-fn (corr-col-in-scope? [scope : (Ref (Vec CorrEntry))] [e : (Ref SqlExpr)]) -> bool
  #:effects (CorrTableHasCol)
  (when (cstring-null? (field e col)) (return #f))
  (let-view ([(es n) (vec-slice scope)])
    (for-index ([i n])
      (let-view ([ent (slice-at es i)])
        (when (or (cstring-null? (field e tbl))
                  (sql-name=? (field e tbl) (field ent alias)))
          (when (or (and (field ent has-rowid) (sql-rowid-name? e))
                    (cond
                      [(field ent is-master) (is-master-col-name? (field e col))]
                      [(field ent is-json-each) (is-json-each-col-name? (field e col))]
                      [else (perform CorrTableHasCol (field ent tok) (field e col))]))
            (return #t))))))
  #f)

(define-fn (corr-in-ob-aliases? [items : (Ref (Slice SqlItem ni))] [ni : u64]
                                [col : (Ref CString)]) -> bool
  (for-index ([i ni])
    (let-view ([it (slice-at items i)])
      (when (and (not (cstring-null? (field it alias)))
                 (sql-name=? (field it alias) col))
        (return #t))))
  #f)

(define-fn (corr-opt-expr? [slot : (Ref (OptionalBox SqlExpr))]
                           [scope : (Mut (Vec CorrEntry))]
                           [ob-items : (Ref (Slice SqlItem ni))] [ni : u64] [has-ob : bool]
                           [depth : i32]) -> bool
  #:effects (CorrResolveFrom CorrTableHasCol)
  (use-view [(xs cnt) (optional-box-view slot)])
  (if (= cnt 0)
      #f
      (let-view ([e (slice-at xs 0)])
        (corr-expr? e scope ob-items ni has-ob depth))))

(define-fn (corr-slice-exprs? [bs : (Ref (BoxedSlice (OptionalBox SqlExpr)))]
                              [scope : (Mut (Vec CorrEntry))]
                              [ob-items : (Ref (Slice SqlItem ni))] [ni : u64] [has-ob : bool]
                              [depth : i32]) -> bool
  #:effects (CorrResolveFrom CorrTableHasCol)
  (use-view [(xs n) (boxed-slice-view bs)])
  (for-index ([i n])
    (let-view ([slot (slice-at xs i)])
      (when (corr-opt-expr? slot scope ob-items ni has-ob depth) (return #t))))
  #f)

(define-fn (corr-win? [slot : (Ref (OptionalBox SqlWindow))]
                      [scope : (Mut (Vec CorrEntry))]
                      [ob-items : (Ref (Slice SqlItem ni))] [ni : u64] [has-ob : bool]
                      [depth : i32]) -> bool
  #:effects (CorrResolveFrom CorrTableHasCol)
  (use-view [(ws wc) (optional-box-view slot)])
  (when (= wc 0) (return #f))
  (let-view ([w (slice-at ws 0)])
    (when (corr-slice-exprs? (field w partition-by) scope ob-items ni has-ob depth) (return #t))
    (use-view [(obs obn) (boxed-slice-view (field w order-by))])
    (for-index ([i obn])
      (let-view ([it (slice-at obs i)])
        (when (corr-opt-expr? (field it expr) scope ob-items ni has-ob depth) (return #t))))
    (or (corr-opt-expr? (field w start-expr) scope ob-items ni has-ob depth)
        (corr-opt-expr? (field w end-expr) scope ob-items ni has-ob depth))))

(define-fn (corr-expr? [e : (Ref SqlExpr)]
                       [scope : (Mut (Vec CorrEntry))]
                       [ob-items : (Ref (Slice SqlItem ni))] [ni : u64] [has-ob : bool]
                       [depth : i32]) -> bool
  #:effects (CorrResolveFrom CorrTableHasCol)
  (when (> depth 96) (return #t))
  (let ([k (field e kind)] [d (+ depth 1)])
    (switch k
      [(EXPR_LIT EXPR_PARAM) #f]
      [EXPR_COL
       (if (corr-col-in-scope? scope e)
           #f
           (not (and has-ob (cstring-null? (field e tbl))
                     (corr-in-ob-aliases? ob-items ni (field e col)))))]
      [(EXPR_UNARY EXPR_IS_NULL EXPR_CAST EXPR_COLLATE)
       (corr-opt-expr? (field e a) scope ob-items ni has-ob d)]
      [(EXPR_BIN EXPR_IS)
       (or (corr-opt-expr? (field e a) scope ob-items ni has-ob d)
           (corr-opt-expr? (field e b) scope ob-items ni has-ob d))]
      [(EXPR_BETWEEN EXPR_LIKE EXPR_GLOB)
       (or (corr-opt-expr? (field e a) scope ob-items ni has-ob d)
           (corr-opt-expr? (field e b) scope ob-items ni has-ob d)
           (corr-opt-expr? (field e c) scope ob-items ni has-ob d))]
      [EXPR_IN_LIST
       (or (corr-opt-expr? (field e a) scope ob-items ni has-ob d)
           (corr-slice-exprs? (field e args) scope ob-items ni has-ob d))]
      [EXPR_CASE
       (or (corr-opt-expr? (field e a) scope ob-items ni has-ob d)
           (corr-slice-exprs? (field e whens) scope ob-items ni has-ob d)
           (corr-slice-exprs? (field e thens) scope ob-items ni has-ob d)
           (corr-opt-expr? (field e b) scope ob-items ni has-ob d))]
      [EXPR_FUNC
       (or (is-volatile-func-name? (field e col))
           (corr-opt-expr? (field e a) scope ob-items ni has-ob d)
           (corr-slice-exprs? (field e args) scope ob-items ni has-ob d)
           (corr-win? (field e win) scope ob-items ni has-ob d))]
      [(EXPR_SUBQ EXPR_EXISTS)
       (use-view [(sx sc) (optional-box-view (field e subq))])
       (if (= sc 0) #t (let-view ([sq (slice-at sx 0)]) (corr-select? sq scope d)))]
      [EXPR_IN_SUBQ
       (or (corr-opt-expr? (field e a) scope ob-items ni has-ob d)
           (let-view ([(sx sc) (optional-box-view (field e subq))])
             (if (= sc 0) #t (let-view ([sq (slice-at sx 0)]) (corr-select? sq scope d)))))]
      [else #t])))

(define-fn (is-json-each-col-name? [col : (Ref CString)]) -> bool
  (let-view ([(cs cn) (cstring-view col)])
    (slice-match-ci cs cn
      [("key" "value" "type" "atom" "id" "parent" "fullkey" "path") #t]
      [else #f])))

(define-fn (is-json-each-call? [fi : (Ref SqlFrom)]) -> bool
  (and (field fi is-tvf)
       (let-view ([(ns nn) (cstring-view (field fi table-name))])
         (slice-match-ci ns nn ["json_each" #t] [else #f]))))

(define-fn (push-core-from-scope! [core : (Ref SqlCore)] [scope : (Mut (Vec CorrEntry))]
                                  [depth : i32]) -> bool
  #:effects (CorrResolveFrom CorrTableHasCol)
  (use-view [(fs nf) (boxed-slice-view (field core from))])
  (when (> nf 64) (return #f))
  (for-index ([i nf])
    (let-view ([fi (slice-at fs i)])
      (use-view [(sx sc) (optional-box-view (field fi subq))])
      (when (or (> sc 0) (cstring-null? (field fi table-name))) (return #f))
      (let* ([each (is-json-each-call? fi)]
             [tok (if each 2 (perform CorrResolveFrom (field fi table-name)))])
        (when (= tok 0) (return #f))
        ;; Its rows depend on nothing but its argument.
        (when each
          (let ([no-items (vec-new #:types (SqlItem))])
            (let-view ([(is ni) (vec-slice no-items)])
              (when (corr-slice-exprs? (field fi tvf-args) scope is ni #f (+ depth 1)) (return #f)))))
        (let ([lbl (if (cstring-null? (field fi alias))
                       (cstring-clone (field fi table-name))
                       (cstring-clone (field fi alias)))]
              [is-master (and (not each) (= tok 1))])
          ;; `has-rowid` is true for `sqlite_master` (`tok == 1`), false for TVFs like `json_each`,
          ;; and for regular / `WITHOUT ROWID` / CTE tables `CorrTableHasCol` decides rowid validity.
          (vec-push! scope (CorrEntry lbl tok is-master each is-master))))))
  #t)

(define-fn (corr-select? [s : (Ref SqlSelect)] [scope : (Mut (Vec CorrEntry))] [depth : i32]) -> bool
  #:effects (CorrResolveFrom CorrTableHasCol)
  (when (> depth 64) (return #t))
  (use-view [(ctes nctes) (boxed-slice-view (field s ctes))]
            [(cores ncores) (boxed-slice-view (field s cores))]
            [(ords nords) (boxed-slice-view (field s order-by))])
  (when (or (> nctes 0) (= ncores 0)) (return #t))
  (let ([empty-items (vec-new #:types (SqlItem))]
        [d (+ depth 1)]
        [outer-mark (vec-len scope)])
    (let-view ([(ei ein) (vec-slice empty-items)])
      (var [have-first : bool #f])
      (var [first-core-idx : u64 0])
      (for-index ([ci ncores])
        (let-view ([core (slice-at cores ci)])
          (if (field core is-values)
              (begin
                (use-view [(vrows nvr) (boxed-slice-view (field core val-rows))])
                (for-index ([r nvr])
                  (let-view ([row (slice-at vrows r)])
                    (when (corr-slice-exprs? row scope ei ein #f d)
                      (vec-truncate! scope outer-mark)
                      (return #t)))))
              (begin
                (unless (push-core-from-scope! core scope d)
                  (vec-truncate! scope outer-mark)
                  (return #t))
                (use-view [(fs nf) (boxed-slice-view (field core from))]
                          [(items nitems) (boxed-slice-view (field core items))])
                (for-index ([i nf])
                  (let-view ([fi (slice-at fs i)])
                    (when (corr-opt-expr? (field fi on-expr) scope ei ein #f d)
                      (vec-truncate! scope outer-mark)
                      (return #t))))
                (for-index ([i nitems])
                  (let-view ([it (slice-at items i)])
                    (when (and (not (field it is-star))
                               (corr-opt-expr? (field it expr) scope ei ein #f d))
                      (vec-truncate! scope outer-mark)
                      (return #t))))
                (when (corr-opt-expr? (field core where-expr) scope ei ein #f d)
                  (vec-truncate! scope outer-mark)
                  (return #t))
                (when (corr-slice-exprs? (field core group-by) scope items nitems #t d)
                  (vec-truncate! scope outer-mark)
                  (return #t))
                (when (corr-opt-expr? (field core having-expr) scope items nitems #t d)
                  (vec-truncate! scope outer-mark)
                  (return #t))
                (unless have-first
                  (set! have-first #t)
                  (set! first-core-idx ci))
                (vec-truncate! scope outer-mark)))))
      (when (> nords 0)
        (let ([fidx first-core-idx])
          (when (and have-first (< fidx ncores))
            (let-view ([fcore (slice-at cores fidx)])
              (ignore (push-core-from-scope! fcore scope d))))
          (let-view ([core0 (slice-at cores 0)])
            (use-view [(items0 nitems0) (boxed-slice-view (field core0 items))])
            (for-index ([i nords])
              (let-view ([o (slice-at ords i)])
                (when (corr-opt-expr? (field o expr) scope items0 nitems0 #t d)
                  (vec-truncate! scope outer-mark)
                  (return #t)))))
          (vec-truncate! scope outer-mark)))
      (when (or (corr-opt-expr? (field s limit-expr) scope ei ein #f d)
                (corr-opt-expr? (field s offset-expr) scope ei ein #f d))
        (return #t))
      #f)))

(define-fn (sql-select-is-correlated? [s : (Ref SqlSelect)]) -> bool
  #:effects (CorrResolveFrom CorrTableHasCol)
  (let ([scope (vec-new #:types (CorrEntry))])
    (corr-select? s scope 0)))
