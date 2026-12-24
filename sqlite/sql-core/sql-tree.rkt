#lang bedrock

;; Move a parsed statement out of the reusable parser arena. Syntax,
;; payloads and per-expression caches have one owner. Compound SELECTs
;; occupy a flat slice so their length never determines drop stack depth.
(require (for-syntax racket/base)
         bedrock/std/cstring bedrock/std/optional-box bedrock/std/vec
         "../grammar/sql-parser-ast.rkt" (only-in bedrock/std/bytes-sugar bytes-lit)
         (only-in "../common/bytes.rkt" bytes-empty bytes-from-slice bytes-slice)
         (only-in "../common/sql-cell.rkt" ValNum val-num-of)
         (only-in "sql-results.rkt" SqlResultCell SqlResultRow sql-result-copy)
         (only-in "sql-aggregate-plan.rkt" RangeAggPlan))
(provide SqlExpr SqlItem SqlTerm SqlWindow SqlFrom SqlCore SqlCte SqlSelect SqlUpsert SqlStatement
         sql-expression sql-expression-name sql-select sql-statement SqlLiterals sql-select-zero-limit! sql-column-term
         sql-literal-statement! sql-is-literal-statement? sql-literal-offset)

;; Keep boxed slices together at the start of each C layout. In the ABI
;; their fields are projected as a pointer followed by an aligned u64.
;; On wasm32 a pointer alone has weaker alignment than a whole slice.
(define-struct SqlExpr #:layout c
  ;; For a subquery, `args` are the outer values that it reads by position
  ;; as columns of a table called `col`.
  [args : (BoxedSlice (OptionalBox SqlExpr))] [whens : (BoxedSlice (OptionalBox SqlExpr))]
  [thens : (BoxedSlice (OptionalBox SqlExpr))]
  [kind : i32] [min-magnitude : bool] [lit : SqlResultCell] [param-idx : i32] [tbl : CString]
  [col : CString] [op : i32] [negated : bool] [distinct : bool] [star : bool] [collation : u8]
  [height : u16] [a : (OptionalBox SqlExpr)] [b : (OptionalBox SqlExpr)]
  [c : (OptionalBox SqlExpr)] [subq : (OptionalBox SqlSelect)] [win : (OptionalBox SqlWindow)]
  [raw-sql : CString] [facts : ExprFacts] [bind-scope-id : u64] [bind-cols-key : u64]
  [bind-depth : i16] [bind-col-idx : i16] [bind-aff : u8] [bind-coll : u8] [subq-affinity : u8]
  [const-exec-id : u64] [const-val : SqlResultCell])

(define-struct SqlItem #:layout c
  [expr : (OptionalBox SqlExpr)] [alias : CString] [is-star : bool] [star-tbl : CString])

(define-struct SqlTerm #:layout c
  [expr : (OptionalBox SqlExpr)] [desc : bool] [nulls-order : i32])

(define-struct SqlWindow #:layout c
  [partition-by : (BoxedSlice (OptionalBox SqlExpr))] [order-by : (BoxedSlice SqlTerm)]
  [frame-mode : i32] [start-kind : i32] [start-expr : (OptionalBox SqlExpr)]
  [end-kind : i32] [end-expr : (OptionalBox SqlExpr)])

(define-struct SqlFrom #:layout c
  [using-cols : (BoxedSlice CString)]
  [tvf-args : (BoxedSlice (OptionalBox SqlExpr))]
  [schema-name : CString] [table-name : CString] [subq : (OptionalBox SqlSelect)]
  [tvf-expr : (OptionalBox SqlExpr)] [tvf-col : CString]
  [alias : CString] [not-indexed : bool] [indexed-by : CString] [join-kind : i32]
  [natural : bool] [on-expr : (OptionalBox SqlExpr)]
  [as-of-kind : i32] [as-of-name : CString] [is-tvf : bool])

(define-struct SqlCore #:layout c
  [val-rows : (BoxedSlice (BoxedSlice (OptionalBox SqlExpr)))] [items : (BoxedSlice SqlItem)]
  [from : (BoxedSlice SqlFrom)] [group-by : (BoxedSlice (OptionalBox SqlExpr))]
  [facts : CoreFacts] [is-values : bool] [distinct : bool] [where-expr : (OptionalBox SqlExpr)]
  [having-expr : (OptionalBox SqlExpr)] [next-op : i32] [range-agg : (OptionalBox RangeAggPlan)])

(define-struct SqlCte #:layout c
  [cols : (BoxedSlice CString)]
  [name : CString] [materialized-hint : i32] [query : (OptionalBox SqlSelect)])

(define-struct SqlSelect #:layout c
  [ctes : (BoxedSlice SqlCte)] [cores : (BoxedSlice SqlCore)] [order-by : (BoxedSlice SqlTerm)]
  [facts : SelectFacts] [recursive : bool] [limit-expr : (OptionalBox SqlExpr)]
  [offset-expr : (OptionalBox SqlExpr)])

(define-struct SqlUpsert #:layout c
  [target-cols : (BoxedSlice CString)] [set-cols : (BoxedSlice CString)]
  [set-exprs : (BoxedSlice (OptionalBox SqlExpr))]
  [target-where : (OptionalBox SqlExpr)] [do-nothing : bool]
  [update-where : (OptionalBox SqlExpr)])

(define-struct SqlLiterals #:layout c
  [row : SqlResultRow] [names : (BoxedSlice u8)] [raw-sql : CString])

(define-struct SqlStatement #:layout c
  [param-names : (BoxedSlice CString)] [col-names : (BoxedSlice CString)]
  [insert-rows : (BoxedSlice (BoxedSlice (OptionalBox SqlExpr)))]
  [upserts : (BoxedSlice SqlUpsert)] [set-cols : (BoxedSlice CString)]
  [set-exprs : (BoxedSlice (OptionalBox SqlExpr))] [returning-items : (BoxedSlice SqlItem)]
  [kind : i32] [raw-sql : CString] [select : (OptionalBox SqlSelect)] [schema-name : CString]
  [is-temp : bool] [table-name : CString] [index-name : CString] [rename-to : CString]
  [attach-file-expr : (OptionalBox SqlExpr)] [attach-alias : CString] [if-not-exists : bool]
  [if-exists : bool] [is-unique : bool] [is-cascade : bool] [enum-before : bool] [enum-after : bool]
  [alter-subkind : i32] [alter-expr : (OptionalBox SqlExpr)]
  [alter-col-sql : CString] [alter-old-col : CString]
  [alter-new-col : CString] [conflict : i32] [default-values : bool]
  [insert-select : (OptionalBox SqlSelect)] [where-expr : (OptionalBox SqlExpr)]
  [with-ctes : (OptionalBox SqlSelect)] [read-only-tx : bool] [savepoint-name : CString]
  [pragma-name : CString] [pragma-arg : CString] [inner-stmt : (OptionalBox SqlStatement)]
  [branch-force : bool] [branch-src-is-snap : bool] [branch-expires-sec : i64])

(define-fn (sql-expression-name [e : (Ref SqlExpr)] [alias : (Ref CString)]) -> CString
  (with-view ([name e -> col] [raw e -> raw-sql])
    (cond
      [(not (cstring-null? alias)) (cstring-clone alias)]
      [(and (= (field e kind) EXPR_COL) (not (cstring-null? name))) (cstring-clone name)]
      [(not (cstring-null? raw)) (cstring-clone raw)]
      [else
       (let ([label (bytes-lit "column")])
         (let-view ([(s n) (bytes-slice label)]) (cstring-copy s n)))])))

;; Both quoted identifiers in the slab and token spans in the SQL are
;; byte ranges. Null spans and quoted empty names have different meanings.
(define-view (source-range [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                           [span : AstSpan]) -> ([s : (Ref (Slice u8 size))] [size : u64])
  (let ([off (field span off)] [len (field span len)])
    (if (= (field span in-slab) SPAN_SLAB)
        (with-view ([slab a -> slab])
          (let-view ([(bs count) (bytes-slice slab)])
            (if (and (<= off count) (<= len (- count off)))
                (let-view ([text (sub-slice bs off len)]) (yield text len))
                (let-view ([empty (sub-slice bs 0 0)]) (yield empty 0)))))
        (if (and (<= off n) (<= len (- n off)))
            (let-view ([text (sub-slice sql off len)]) (yield text len))
            (let-view ([empty (sub-slice sql 0 0)]) (yield empty 0))))))

(define-fn (name [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64] [sp : AstSpan])
  -> CString
  (if (span-is-null? sp) (cstring-null)
      (let-view ([(s size) (source-range a sql n sp)]) (cstring-copy s size))))

(define-fn (cell [tag : i32] [i : i64] [f : f64]) -> SqlResultCell
  (SqlResultCell tag #f 0 #f (val-num-of tag i f) (vec-into-boxed-slice (vec-new #:types (u8)))))

;; Synthetic SELECT terms have no parser arena. Give them the same
;; owning shape and cache defaults as expressions copied from the AST.
(define-fn (empty-operands) -> (BoxedSlice (OptionalBox SqlExpr))
  (vec-into-boxed-slice (vec-new #:types ((OptionalBox SqlExpr)))))

(define-fn (synthetic-expression [kind : i32] [lit : SqlResultCell] [tbl : CString] [col : CString])
  -> (OptionalBox SqlExpr)
  (box-present
    (SqlExpr (empty-operands) (empty-operands) (empty-operands) kind #f lit 0 tbl col
             0 #f #f #f 0 1 (box-empty #:types (SqlExpr)) (box-empty #:types (SqlExpr))
             (box-empty #:types (SqlExpr)) (box-empty #:types (SqlSelect)) (box-empty #:types (SqlWindow))
             (cstring-null) (empty-expr-facts) 0 0 0 0 0 0 AFF_NONE 0 (cell SQLITE_NULL 0 0.0))))

(define-fn (sql-select-zero-limit! [q : (Mut SqlSelect)]) -> Unit
  (set-field! q offset-expr (box-empty #:types (SqlExpr)))
  (set-field! q limit-expr
    (synthetic-expression EXPR_LIT (cell SQLITE_INTEGER 0 0.0) (cstring-null) (cstring-null))))

(define-fn (sql-column-term [label : (Ref CString)] [name : (Ref (Slice u8 n))] [n : u64]
                            [desc : bool]) -> SqlTerm
  (SqlTerm (synthetic-expression EXPR_COL (cell SQLITE_NULL 0 0.0)
                                 (cstring-clone label) (cstring-copy name n)) desc 0))

(define-fn (literal [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                    [e : (Ref AstExpr)]) -> SqlResultCell
  (let ([t (field e lit-type)]
        [sub : u8 (if (!= (bitand (field e flags) EXPR_FLAG_BOOL) 0) 66 0)])
    (cond
      [(!= (field e kind) EXPR_LIT) (cell SQLITE_NULL 0 0.0)]
      [(= t SQLITE_INTEGER)
       (SqlResultCell t #f sub #f (ValNum #:i (field e ival)) (vec-into-boxed-slice (vec-new #:types (u8))))]
      [(= t SQLITE_FLOAT) (cell t 0 (field e fval))]
      [(or (= t SQLITE_TEXT) (= t SQLITE_BLOB))
       (let-view ([(s len) (source-range a sql n (field e lit-span))])
         (sql-result-copy t 0 s len))]
      [else (cell SQLITE_NULL 0 0.0)])))

;; Avoid constructing an expression tree for small literal-only SELECTs.
;; Reject non-literals before allocating any result storage.
(define-fn (literal-core [a : (Ref SqlAstArena)] [id : i32]) -> i32
  (let* ([st (ast-entry a stmts id (ast-stmt-empty))] [sel (field st select)])
    (unless (and (= (field st kind) STMT_SELECT) (>= sel 0) (< (field st with-ctes) 0))
      (return -1))
    (let* ([s (ast-entry a selects sel (ast-select-stmt-empty))] [core (field s core)])
      (if (and (= (field s n-ctes) 0) (= (field s n-order) 0)
               (< (field s limit-expr) 0) (< (field s offset-expr) 0))
          core -1))))

;; Validate whether `id` is a small literal-only SELECT and return the total
;; label byte size (or -1 if not). Allocates nothing.
(define-fn (sql-literal-statement-size [a : (Ref SqlAstArena)] [id : i32]) -> i64
  (let ([core (literal-core a id)])
    (when (< core 0) (return -1))
    (let* ([c (ast-entry a select-cores core (ast-select-core-empty))]
           [count (field c n-items)] [start (field c items-off)])
      (unless (and (= (field c is-values) 0) (= (field c distinct) 0) (= (field c n-from) 0)
                   (< (field c where-expr) 0) (= (field c n-group) 0) (< (field c having-expr) 0)
                   (< (field c next) 0) (> count 0) (<= count 16))
        (return -1))
      (let* ([width (zext u64 count)] [prefix (* (- width 1) 8)])
        (var [size : u64 prefix])
        (for-index ([i width])
          (let* ([item (ast-entry a sel-items (+ start (trunc i32 i)) (ast-select-item-empty))]
                 [idx (field item expr)])
            (unless (and (= (field item is-star) 0) (span-is-null? (field item alias)) (>= idx 0))
              (return -1))
            (let ([e (ast-entry a exprs idx (ast-expr-empty EXPR_COL))])
              (unless (= (field e kind) EXPR_LIT) (return -1))
              (set! size (+ size (+ 1 (field (field e raw-sql) len)))))))
        (sext i64 size)))))

(define-fn (sql-is-literal-statement? [a : (Ref SqlAstArena)] [id : i32]) -> bool
  (>= (sql-literal-statement-size a id) 0))

(define-fn (sql-literal-statement! [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                                  [id : i32] [out : (Mut (OptionalBox SqlLiterals))]) -> bool
  (let ([sz (sql-literal-statement-size a id)])
    (when (< sz 0) (return #f))
    (let* ([core (literal-core a id)]
           [c (ast-entry a select-cores core (ast-select-core-empty))]
           [count (field c n-items)] [start (field c items-off)]
           [width (zext u64 count)] [prefix (* (- width 1) 8)]
           [size (zext u64 sz)]
           [labels (vec-with-cap #:types (u8) size)]
           [cells (vec-with-cap #:types (SqlResultCell) width)])
      (vec-append-repeat-u8! labels prefix 0)
      (for-index ([i width])
        (let* ([item (ast-entry a sel-items (+ start (trunc i32 i)) (ast-select-item-empty))]
               [e (ast-entry a exprs (field item expr) (ast-expr-empty EXPR_COL))])
          (vec-push! cells (literal a sql n e))
          (when (> i 0)
            (let-view ([(dst end) (vec-mut-slice labels)])
              (let ([slot (* (- i 1) 8)])
                (when (and (<= slot end) (<= 8 (- end slot)))
                  (store-le! u64 dst slot end)))))
          (let-view ([(s len) (source-range a sql n (field e raw-sql))])
            (vec-append-slice-u8! labels s len))
          (vec-push! labels 0)))
      (let* ([s (ast-entry a stmts id (ast-stmt-empty))]
             [row (SqlResultRow (vec-into-boxed-slice cells) 0 #f)]
             [lits (SqlLiterals row (vec-into-boxed-slice labels) (name a sql n (field s raw-sql)))])
        (mut-set! out (box-present lits)))
      #t)))

;; SQL with an explicit byte length can include NULs. Prefix the labels
;; with one offset per subsequent name so those boundaries stay intact.
;; The first label follows this prefix, which is empty for SELECT 1.
(define-fn (sql-literal-offset [row : (Ref SqlLiterals)] [idx : u64]) -> u64
  (with-view ([labels row -> names] [cells row -> row values])
    (let-view ([(s n) (boxed-slice-view labels)])
      (let ([width (boxed-slice-len cells)])
        (cond
          [(>= idx width) n]
          [(= idx 0) (* (- width 1) 8)]
          [else
           (let ([slot (* (- idx 1) 8)])
             (if (and (<= slot n) (<= 8 (- n slot))) (load-le u64 s slot) n))])))))

;; Each list is built by moving its elements into the final owner.
;; The index always refers to the original arena, even for nested lists.
(define-syntax (copy-pool stx)
  (syntax-case stx ()
    [(_ type (item a pool off cnt empty) value)
     #'(let* ([count : i32 cnt] [start : i32 off] [len (if (> count 0) (zext u64 count) 0)]
              [items (vec-with-cap #:types (type) len)])
         (for-index ([i len])
           (let ([item (ast-entry a pool (+ start (trunc i32 i)) empty)])
             (vec-push! items value)))
         (vec-into-boxed-slice items))]))

(define-fn (names [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                  [off : i32] [count : i32]) -> (BoxedSlice CString)
  (copy-pool CString (sp a span-pool off count (span-null)) (name a sql n sp)))

(define-fn (expressions [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                        [off : i32] [count : i32]) -> (BoxedSlice (OptionalBox SqlExpr))
  (copy-pool (OptionalBox SqlExpr) (id a expr-pool off count -1) (sql-expression a sql n id)))

(define-fn (rows [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64] [off : i32] [count : i32])
  -> (BoxedSlice (BoxedSlice (OptionalBox SqlExpr)))
  (copy-pool (BoxedSlice (OptionalBox SqlExpr)) (r a row-spans off count (AstRowSpan 0 0))
    (expressions a sql n (field r expr-off) (field r expr-len))))

(define-fn (ordering [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                     [off : i32] [count : i32]) -> (BoxedSlice SqlTerm)
  (copy-pool SqlTerm (x a order-items off count (ast-order-item-empty))
    (SqlTerm (sql-expression a sql n (field x expr)) (!= (field x desc) 0) (field x nulls-order))))

(define-fn (window [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64] [id : i32])
  -> (OptionalBox SqlWindow)
  (if (< id 0) (box-empty #:types (SqlWindow))
      (let ([w (ast-entry a windows id (ast-window-empty))])
        (box-present
          (SqlWindow (expressions a sql n (field w part-off) (field w n-part))
                     (ordering a sql n (field w order-off) (field w n-order))
                     (field w frame-mode)
                     (field w start-kind) (sql-expression a sql n (field w start-expr))
                     (field w end-kind) (sql-expression a sql n (field w end-expr)))))))

(define-fn (copy-expression [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                            [e : (Ref AstExpr)]) -> SqlExpr
  (let ([flags (field e flags)])
    (SqlExpr (expressions a sql n (field e list-off) (field e list-len))
             (expressions a sql n (field e whens-off) (field e n-whens))
             (expressions a sql n (field e thens-off) (field e n-whens)) (field e kind)
             (!= (bitand flags EXPR_FLAG_INT64_MIN) 0) (literal a sql n e) (field e param-idx)
             (name a sql n (field e tbl)) (name a sql n (field e col)) (field e op)
             (!= (bitand flags EXPR_FLAG_NEGATED) 0) (!= (bitand flags EXPR_FLAG_DISTINCT) 0)
             (!= (bitand flags EXPR_FLAG_STAR) 0) (field e collation) (field e height)
             (sql-expression a sql n (field e a)) (sql-expression a sql n (field e b))
             (sql-expression a sql n (field e c)) (sql-select a sql n (field e subq))
             (window a sql n (field e win)) (name a sql n (field e raw-sql)) (field e facts) 0 0 0 0
             0 0 AFF_NONE 0 (cell SQLITE_NULL 0 0.0))))

(define-fn (sql-expression [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64] [id : i32])
  -> (OptionalBox SqlExpr)
  (if (< id 0) (box-empty #:types (SqlExpr))
      (with-view ([pool a -> exprs])
        (vec-with-ref pool (zext u64 id)
          (lambda (e) (box-present (copy-expression a sql n e)))
          (box-empty #:types (SqlExpr))))))

(define-fn (items [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                  [off : i32] [count : i32]) -> (BoxedSlice SqlItem)
  (copy-pool SqlItem (x a sel-items off count (ast-select-item-empty))
    (SqlItem (sql-expression a sql n (field x expr)) (name a sql n (field x alias))
             (!= (field x is-star) 0) (name a sql n (field x star-tbl)))))

(define-fn (sources [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                    [off : i32] [count : i32]) -> (BoxedSlice SqlFrom)
  (copy-pool SqlFrom (x a from-items off count (ast-from-item-empty))
    (SqlFrom (names a sql n (field x using-off) (field x n-using))
             (expressions a sql n (field x tvf-args-off) (field x n-tvf-args))
             (name a sql n (field x schema-name)) (name a sql n (field x table-name))
             (sql-select a sql n (field x subq))
             (sql-expression a sql n (field x tvf-expr)) (name a sql n (field x tvf-col))
             (name a sql n (field x alias))
             (!= (field x not-indexed) 0) (name a sql n (field x indexed-by)) (field x join-kind)
             (!= (field x natural) 0) (sql-expression a sql n (field x on-expr))
             (field x as-of-kind) (name a sql n (field x as-of-name)) (!= (field x is-tvf) 0))))

(define-fn (cores [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64] [first : i32])
  -> (BoxedSlice SqlCore)
  (let ([out (vec-with-cap #:types (SqlCore) (if (< first 0) 0 1))]
        [count (with-view ([pool a -> select-cores]) (vec-len pool))])
    ;; Compound arms are parsed in source order. A following arm may
    ;; have nested subqueries between it and its predecessor in the pool.
    (loop ([id : i32 first])
      (when (and (>= id 0) (< (zext u64 id) count))
        (let* ([c (ast-entry a select-cores id (ast-select-core-empty))]
               [next (field c next)] [more (and (> next id) (< (zext u64 next) count))])
          (vec-push! out
            (SqlCore (rows a sql n (field c val-rows-off) (field c n-val-rows))
                     (items a sql n (field c items-off) (field c n-items))
                     (sources a sql n (field c from-off) (field c n-from))
                     (expressions a sql n (field c group-off) (field c n-group)) (field c facts)
                     (!= (field c is-values) 0) (!= (field c distinct) 0)
                     (sql-expression a sql n (field c where-expr))
                     (sql-expression a sql n (field c having-expr))
                     (if more (field c next-op) COMP_NONE) (box-empty #:types (RangeAggPlan))))
          (when more (recur next)))))
    (vec-into-boxed-slice out)))

(define-fn (sql-select [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64] [id : i32])
  -> (OptionalBox SqlSelect)
  (if (or (< id 0) (>= (zext u64 id) (with-view ([pool a -> selects]) (vec-len pool))))
      (box-empty #:types (SqlSelect))
      (let* ([q (ast-entry a selects id (ast-select-stmt-empty))]
             [ctes (copy-pool SqlCte (c a ctes (field q ctes-off) (field q n-ctes) (ast-cte-empty))
                     (SqlCte (names a sql n (field c cols-off) (field c n-cols))
                             (name a sql n (field c name)) (field c materialized-hint)
                             (sql-select a sql n (field c query))))])
        (box-present
          (SqlSelect ctes (cores a sql n (field q core))
                     (ordering a sql n (field q order-off) (field q n-order)) (field q facts)
                     (!= (field q recursive) 0) (sql-expression a sql n (field q limit-expr))
                     (sql-expression a sql n (field q offset-expr)))))))

(define-fn (upserts [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                    [off : i32] [count : i32]) -> (BoxedSlice SqlUpsert)
  (copy-pool SqlUpsert (u a upserts off count (ast-upsert-empty))
    (SqlUpsert (names a sql n (field u target-off) (field u n-target))
               (names a sql n (field u set-cols-off) (field u n-sets))
               (expressions a sql n (field u set-exprs-off) (field u n-sets))
               (sql-expression a sql n (field u target-where)) (!= (field u do-nothing) 0)
               (sql-expression a sql n (field u update-where)))))

(define-fn (parameters [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                       [attach : bool]) -> (BoxedSlice CString)
  (let ([count (if attach (with-view ([xs a -> param-names]) (vec-len xs)) 0)])
    (copy-pool CString (sp a param-names 0 (trunc i32 count) (span-null)) (name a sql n sp))))

(define-fn (sql-statement [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                          [id : i32] [attach : bool]) -> (OptionalBox SqlStatement)
  (if (or (< id 0) (>= (zext u64 id) (with-view ([pool a -> stmts]) (vec-len pool))))
      (box-empty #:types (SqlStatement))
      (let* ([s (ast-entry a stmts id (ast-stmt-empty))] [flags (field s flags)])
        (box-present
          (SqlStatement (parameters a sql n attach)
                        (names a sql n (field s col-names-off) (field s n-col-names))
                        (rows a sql n (field s ins-rows-off) (field s n-ins-rows))
                        (upserts a sql n (field s upserts-off) (field s n-upserts))
                        (names a sql n (field s set-cols-off) (field s n-sets))
                        (expressions a sql n (field s set-exprs-off) (field s n-sets))
                        (items a sql n (field s ret-off) (field s n-ret)) (field s kind)
                        (name a sql n (field s raw-sql)) (sql-select a sql n (field s select))
                        (name a sql n (field s schema-name)) (!= (bitand flags STMT_FLAG_IS_TEMP) 0)
                        (name a sql n (field s table-name)) (name a sql n (field s index-name))
                        (name a sql n (field s rename-to))
                        (sql-expression a sql n (field s attach-file-expr))
                        (name a sql n (field s attach-alias))
                        (!= (bitand flags STMT_FLAG_IF_NOT_EXISTS) 0)
                        (!= (bitand flags STMT_FLAG_IF_EXISTS) 0)
                        (!= (bitand flags STMT_FLAG_IS_UNIQUE) 0)
                        (!= (bitand flags STMT_FLAG_CASCADE) 0)
                        (!= (bitand flags STMT_FLAG_ENUM_BEFORE) 0)
                        (!= (bitand flags STMT_FLAG_ENUM_AFTER) 0)
                        (field s alter-subkind)
                        (sql-expression a sql n (field s alter-expr))
                        (name a sql n (field s alter-col-sql))
                        (name a sql n (field s alter-old-col))
                        (name a sql n (field s alter-new-col)) (field s conflict)
                        (!= (bitand flags STMT_FLAG_DEFAULT_VALUES) 0)
                        (sql-select a sql n (field s insert-select))
                        (sql-expression a sql n (field s where-expr))
                        (sql-select a sql n (field s with-ctes))
                        (!= (bitand flags STMT_FLAG_READ_ONLY_TX) 0)
                        (name a sql n (field s savepoint-name)) (name a sql n (field s pragma-name))
                        (name a sql n (field s pragma-arg))
                        (sql-statement a sql n (field s inner-stmt) #f)
                        (!= (bitand flags STMT_FLAG_FORCE) 0)
                        (!= (bitand flags STMT_FLAG_SRC_SNAPSHOT) 0)
                        (field s branch-expires-sec))))))
