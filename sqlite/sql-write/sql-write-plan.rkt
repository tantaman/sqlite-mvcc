#lang bedrock

;; Prepared writes retain a range description, never an address inside
;; a literal or a binding. A new execution checks the current value tags
;; before choosing the cursor, including after sqlite3_clear_bindings.
(require bedrock/std/vec bedrock/std/cstring bedrock/std/optional-box
         (only-in "../storage/mvcc.rkt" TxState)
         (only-in "../grammar/sql-parser-ast.rkt" AFF_INTEGER AFF_NUMERIC AFF_BLOB AFF_TEXT
                  SQLITE_INTEGER SQLITE_TEXT SQLITE_BLOB EXPR_LIT EXPR_PARAM EXPR_COL
                  EXPR_UNARY EXPR_IS_NULL EXPR_BIN EXPR_IS EXPR_BETWEEN)
         (only-in "../grammar/sql-lexer-safe.rkt" TOK_IDENT TOK_INT TOK_PARAM TOK_EQ)
         (only-in "../sql-core/sql-plan-expr.rkt" sql-column-index sql-column? sql-integer?)
         (only-in "../sql-core/sql-tree.rkt" SqlExpr SqlStatement)
         (only-in "../sql-core/sql-results.rkt" SqlResultCell sql-cell-bytes sql-null-cell)
         (only-in "../sql-core/sql-table.rkt" SqlTable)
         (only-in "../sql-core/sql-index.rkt" SqlIndexes)
         (only-in "../sql-rows/sql-bind.rkt" sql-bind-names!)
         (only-in "../sql-rows/sql-write-rows.rkt" SqlWriteView)
         (only-in "../sql-rows/sql-write-target.rkt" SqlWriteTargets)
         (only-in "../sql-rows/sql-write-bulk.rkt" WriteInterrupted)
         (only-in "../sql-rows/sql-write-index.rkt" SqlWriteIndexes sql-indexes-lookup-slot
                  sql-delete-table! sql-delete-index!)
         (only-in "sql-write-update.rkt" SqlUpdate sql-update-invalid sql-update-table! sql-update-index!
                  sql-update-reset-invalid! sql-update-reset-table! sql-update-reset-index!
                  sql-update-next! sql-update-changes)
         (only-in "sql-write-values.rkt" sql-write-input)
         "sql-write-int.rkt")

(provide SqlWriteRange sql-modify-bind! sql-modify-ready? sql-modify-delete! sql-modify-update!
         sql-modify-update-exec!
         sql-write-row-expr? sql-write-program! sql-write-refresh!)

;; Negative slots select the table's integer primary key. An unfiltered
;; UPDATE uses the whole table, regardless of any indexes on that table.
(define-struct SqlWriteRange #:layout c
  [slot : i32] [affinity : u8] [filtered : bool] [point : bool])

(define-fn (row-child? [tm : (Ref SqlTable)] [label : (Ref CString)]
                       [slot : (Ref (OptionalBox SqlExpr))]) -> bool
  (let-view ([(xs n) (optional-box-view slot)])
    (and (> n 0) (let-view ([e (slice-at xs 0)]) (sql-write-row-expr? tm label e)))))

;; Only built-in operations on this row can run between writes. User
;; functions or a subquery could observe an earlier output row.
(define-fn (sql-write-row-expr? [tm : (Ref SqlTable)] [label : (Ref CString)]
                                [e : (Ref SqlExpr)]) -> bool
  (when (> (field e height) 64) (return #f))
  (let ([k (field e kind)])
    (cond
      [(or (= k EXPR_LIT) (= k EXPR_PARAM)) #t]
      [(= k EXPR_COL) (>= (sql-column-index tm label e) 0)]
      [(or (= k EXPR_UNARY) (= k EXPR_IS_NULL))
       (let-view ([a (field e a)]) (row-child? tm label a))]
      [(or (= k EXPR_BIN) (= k EXPR_IS) (= k EXPR_BETWEEN))
       (let-view ([a (field e a)] [b (field e b)] [c (field e c)])
         (and (row-child? tm label a) (row-child? tm label b)
              (or (!= k EXPR_BETWEEN) (row-child? tm label c))))]
      [else #f])))

(define-fn (integer-child! [p : (Mut SqlWriteExpr)] [tm : (Ref SqlTable)] [label : (Ref CString)]
                            [slot : (Ref (OptionalBox SqlExpr))] [nparams : u64]) -> bool
  (let-view ([(xs n) (optional-box-view slot)])
    (and (> n 0) (let-view ([e (slice-at xs 0)]) (integer-expr! p tm label e nparams)))))

(define-fn (integer-expr! [p : (Mut SqlWriteExpr)] [tm : (Ref SqlTable)] [label : (Ref CString)]
                           [e : (Ref SqlExpr)] [nparams : u64]) -> bool
  (cond
    [(= (field e kind) EXPR_BIN)
     (let-view ([a (field e a)] [b (field e b)])
       (and (integer-child! p tm label a nparams) (integer-child! p tm label b nparams)
            (sql-write-op! p (field e op) 0 0)))]
    [(sql-column? e)
     ;; TEXT affinity can change the meaning of a comparison.
     (let ([ci (sql-column-index tm label e)])
       (and (>= ci 0)
            (with-view ([cols tm -> cols])
              (vec-with-ref cols (zext u64 ci) (lambda (c) (!= (field c affinity) AFF_TEXT)) #f))
            (sql-write-op! p TOK_IDENT ci 0)))]
    [(sql-integer? e) (sql-write-op! p TOK_INT 0 (field (field e lit) i))]
    [else
     (let ([id (field e param-idx)])
       (and (= (field e kind) EXPR_PARAM) (> id 0) (<= (zext u64 id) nparams)
            (sql-write-op! p TOK_PARAM id 0)))]))

(define-fn (sql-write-program! [p : (Mut SqlWriteExpr)] [tm : (Ref SqlTable)] [label : (Ref CString)]
                               [e : (Ref SqlExpr)] [nparams : u64]) -> Unit
  (set-field! p count 0)
  (set-field! p depth 0)
  (unless (and (<= (field e height) 64) (integer-expr! p tm label e nparams))
    (set-field! p count 0)
    (set-field! p depth 0)))

(define-fn (sql-write-refresh! [p : (Mut SqlWriteExpr)]
                               [params : (Ref (Slice SqlResultCell n))] [n : u64]) -> bool
  (let ([count (field p count)])
    (when (or (!= (field p depth) 1) (= count 0) (> count 11)) (return #f))
    (for-index ([i count])
      (let ([step (array-ref (field p steps) i)])
        (when (= (field step op) TOK_PARAM)
          (let ([id (zext u64 (field step source))])
            (when (or (= id 0) (> id n)) (return #f))
            (let-view ([v (slice-at params (- id 1))])
              (unless (= (field v tag) SQLITE_INTEGER) (return #f))
              (set-field! step value (field v i)))
            (array-set! (field p steps) i step)))))
    #t))

(define-fn (bind-assignments! [p : (Mut SqlWriteExpr)] [tm : (Ref SqlTable)] [label : (Ref CString)]
                               [st : (Ref SqlStatement)] [targets : (Mut SqlWriteTargets)]
                               [nparams : u64]) -> bool
  (set-field! p count 0)
  (set-field! p depth 0)
  (var [rejected : i32 -1])
  (with-view ([names st -> set-cols] [values st -> set-exprs])
    (let-view ([(cols count) (boxed-slice-view names)] [(exprs n) (boxed-slice-view values)])
      (and (= count n) (= (sql-bind-names! targets tm cols count #f rejected) 0)
           (field targets distinct) (not (field targets changes-pk))
           (loop ([i : u64 0])
             (or (>= i n)
                 (and (let-view ([slot (slice-at exprs i)] [(xs m) (optional-box-view slot)])
                        (and (> m 0)
                             (let-view ([e (slice-at xs 0)])
                               (and (sql-write-row-expr? tm label e)
                                    (begin
                                      (when (field targets int-edit)
                                        (sql-write-program! p tm label e nparams))
                                      #t)))))
                      (recur (+! i 1)))))))))

(define-fn (bind-filter! [out : (Mut SqlWriteRange)] [tm : (Ref SqlTable)] [label : (Ref CString)]
                         [indexes : (Ref SqlIndexes)] [where : (Ref SqlExpr)]) -> bool
  (let ([k (field where kind)])
    (unless (or (and (= k EXPR_BETWEEN) (not (field where negated)))
                (and (= k EXPR_BIN) (= (field where op) TOK_EQ))) (return #f))
    (set-field! out filtered #t)
    (set-field! out point (= k EXPR_BIN)))
  (let ([ci (let-view ([slot (field where a)] [(xs n) (optional-box-view slot)])
              (if (= n 0) (trunc i32 -1)
                  (let-view ([e (slice-at xs 0)])
                    (if (sql-column? e) (sql-column-index tm label e) -1))))])
    (when (< ci 0) (return #f))
    (when (= ci (field (field tm layout) int-pk-col)) (return #t))
    (with-view ([cols tm -> cols])
      (vec-with-ref cols (zext u64 ci)
        (lambda (c)
          (let ([slot (sql-indexes-lookup-slot indexes ci (field c collation))])
            (set-field! out slot slot)
            (set-field! out affinity (field c affinity))
            (>= slot 0))) #f))))

(define-fn (sql-modify-bind! [out : (Mut SqlWriteRange)] [p : (Mut SqlWriteExpr)]
                             [targets : (Mut SqlWriteTargets)] [tm : (Ref SqlTable)]
                             [indexes : (Ref SqlIndexes)] [label : (Ref CString)]
                             [st : (Ref SqlStatement)] [nparams : u64]) -> bool
  (mut-set! out (SqlWriteRange -1 AFF_INTEGER #f #f))
  (and (not (field tm has-custom))
       (= (field (field tm layout) without-rowid) 0)
       (bind-assignments! p tm label st targets nparams)
       (let-view ([slot (field st where-expr)] [(xs n) (optional-box-view slot)])
         (or (= n 0) (let-view ([where (slice-at xs 0)]) (bind-filter! out tm label indexes where))))))

(define-view (endpoint [slot : (Ref (OptionalBox SqlExpr))]
                       [params : (Ref (Slice SqlResultCell n))] [n : u64])
  -> ([v : (Ref SqlResultCell)] [ok : bool])
  (let-view ([(xs count) (optional-box-view slot)])
    (if (= count 0)
        (let ([empty (sql-null-cell)]) (yield empty #f))
        (let-view ([e (slice-at xs 0)] [(value valid) (sql-write-input e params n)])
          (yield value valid)))))

(define-view (endpoints [r : (Ref SqlWriteRange)] [st : (Ref SqlStatement)]
                        [params : (Ref (Slice SqlResultCell n))] [n : u64])
  -> ([lo : (Ref SqlResultCell)] [hi : (Ref SqlResultCell)] [ok : bool])
  (let-view ([slot (field st where-expr)] [(xs count) (optional-box-view slot)])
    (if (= count 0)
        (let ([empty (sql-null-cell)]) (yield empty empty #f))
        (let-view ([where (slice-at xs 0)] [b (field where b)] [(x valid) (endpoint b params n)])
          (if (field r point) (yield x x valid)
              (let-view ([c (field where c)] [(y good) (endpoint c params n)])
                (yield x y (and valid good))))))))

;; A mixed range or a comparison that needs coercion uses the ordinary
;; scan planner, which also handles unsupported operands and NULLs.
(define-fn (sql-modify-ready? [r : (Ref SqlWriteRange)] [st : (Ref SqlStatement)]
                              [params : (Ref (Slice SqlResultCell n))] [n : u64]) -> bool
  (or (not (field r filtered))
      (let-view ([(a b ok) (endpoints r st params n)])
        (let ([tag (field a tag)] [aff (field r affinity)])
          (and ok (= tag (field b tag))
               (or (and (= tag SQLITE_INTEGER)
                        (or (= aff AFF_INTEGER) (= aff AFF_NUMERIC) (= aff AFF_BLOB)))
                   (and (= tag SQLITE_TEXT) (or (= aff AFF_TEXT) (= aff AFF_BLOB)))
                   (and (= tag SQLITE_BLOB) (= aff AFF_BLOB))))))))

(define-fn (sql-modify-delete! [r : (Ref SqlWriteRange)] [plan : (Mut SqlWriteIndexes)]
                               [tx : (Mut TxState)] [st : (Ref SqlStatement)]
                               [params : (Ref (Slice SqlResultCell n))] [n : u64]) -> i64
  #:effects (WriteInterrupted)
  (unless (field r filtered)
    (return (sql-delete-table! plan tx -9223372036854775808 9223372036854775807 #f)))
  (let ([point (field r point)] [slot (field r slot)])
    (let-view ([(a b ok) (endpoints r st params n)])
      (cond
        [(not ok) -11]
        [(< slot 0) (sql-delete-table! plan tx (field a i) (field b i) point)]
        [else
         (let-view ([(x nx) (sql-cell-bytes a)] [(y ny) (sql-cell-bytes b)])
           (sql-delete-index! plan tx (zext u64 slot) point (field a tag)
                              (field a i) x nx (field b i) y ny))]))))

(define-fn (sql-modify-update! [r : (Ref SqlWriteRange)] [plan : (Ref SqlWriteIndexes)]
                               [tx : (Mut TxState)] [st : (Ref SqlStatement)]
                               [params : (Ref (Slice SqlResultCell n))] [n : u64]) -> SqlUpdate
  (unless (field r filtered)
    (return (sql-update-table! plan tx -9223372036854775808 9223372036854775807 #f)))
  (let ([point (field r point)] [slot (field r slot)])
    (let-view ([(a b ok) (endpoints r st params n)])
      (cond
        [(not ok) (sql-update-invalid plan)]
        [(< slot 0) (sql-update-table! plan tx (field a i) (field b i) point)]
        [else
         (let-view ([(x nx) (sql-cell-bytes a)] [(y ny) (sql-cell-bytes b)])
           (sql-update-index! plan tx (zext u64 slot) point (field a tag)
                              (field a i) x nx (field b i) y ny))]))))

(define-fn (sql-modify-update-exec! [s : (Mut SqlUpdate)] [r : (Ref SqlWriteRange)]
                                    [plan : (Mut SqlWriteIndexes)] [tx : (Mut TxState)]
                                    [targets : (Ref SqlWriteTargets)] [expr : (Mut SqlWriteExpr)]
                                    [st : (Ref SqlStatement)]
                                    [params : (Ref (Slice SqlResultCell n))] [n : u64]
                                    [view : (Mut SqlWriteView)]
                                    [error-col : (Mut u64)] [error-tag : (Mut i32)]
                                    [out-integer : (Mut bool)] [out-changes : (Mut i64)]) -> i32
  #:effects (WriteInterrupted)
  (let ([integer (sql-write-refresh! expr params n)])
    (mut-set! out-integer integer)
    (if (not (field r filtered))
        (sql-update-reset-table! s plan tx -9223372036854775808 9223372036854775807 #f)
        (let ([point (field r point)] [slot (field r slot)])
          (let-view ([(a b ok) (endpoints r st params n)])
            (cond
              [(not ok) (sql-update-reset-invalid! s plan)]
              [(< slot 0) (sql-update-reset-table! s plan tx (field a i) (field b i) point)]
              [else
               (let-view ([(x nx) (sql-cell-bytes a)] [(y ny) (sql-cell-bytes b)])
                 (sql-update-reset-index! s plan tx (zext u64 slot) point (field a tag)
                                          (field a i) x nx (field b i) y ny))]))))
    (let ([rc (sql-update-next! s plan tx targets expr integer view error-col error-tag)])
      (mut-set! out-changes (sql-update-changes s))
      rc)))
