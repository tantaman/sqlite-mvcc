#lang bedrock

;; During parsing, children are already in the arena when their parent is
;; appended. Summarize each node once. This is purely syntactic information
;; shared by the evaluators and the planner. Application functions and
;; collations still need connection-specific resolution.
(require bedrock/std/vec "../common/bytes.rkt" "sql-parser-ast.rkt"
         (only-in "../common/ext-syntax.rkt" ext-lookup-code ext-id)
         (only-in "sql-lexer-safe.rkt" TOK_ARROW TOK_ARROW2 TOK_AT_GT)
         (only-in "../common/sql-builtin-ids.rkt" sql-fn-id-from-slice sql-agg-id))
(provide ast-push-expr! ast-push-expr-h! ast-push-select-core! ast-push-select-stmt!
         rowid-name-bit)

;; An output alias can hide an unqualified rowid name in GROUP or ORDER BY.
;; Bit 3 is a qualified reference, or a reference in a nested query. Neither
;; can be hidden by an alias in the surrounding query.
(define-const SCOPED_ROWID : u8 8)
(define-fn (rowid-name-bit [sql : (Ref (Slice u8 n))] [n : u64]
                           [slab : (Ref Bytes)] [s : AstSpan]) -> u8
  (cond [(span-ci-eq-lit? sql n slab s "rowid") 1]
        [(span-ci-eq-lit? sql n slab s "_rowid_") 2]
        [(span-ci-eq-lit? sql n slab s "oid") 4]
        [else 0]))

(define-fn (expr-facts [a : (Ref SqlAstArena)] [idx : i32]) -> ExprFacts #:inline always
  (if (< idx 0)
      (empty-expr-facts)
      (field (ast-entry a exprs idx (ast-expr-empty EXPR_LIT)) facts)))

(define-fn (query-rowids? [a : (Ref SqlAstArena)] [idx : i32]) -> bool
  (and (>= idx 0) (field (field (ast-entry a selects idx (ast-select-stmt-empty)) facts) rowids)))

(define-fn (include! [f : (Mut ExprFacts)] [child : ExprFacts]) -> Unit #:inline always
  (set-field! f rowids (bitor (field f rowids) (field child rowids)))
  (when (field child subquery) (set-field! f subquery #t))
  (when (field child window) (set-field! f window #t))
  (when (field child aggregate) (set-field! f aggregate #t)))

(define-fn (include-list! [f : (Mut ExprFacts)] [a : (Ref SqlAstArena)]
                          [off : i32] [count : i32]) -> Unit
  (for-index ([i (zext u64 count)])
    (let ([idx (ast-entry a expr-pool (+ off (trunc i32 i)) -1)])
      (include! f (expr-facts a idx)))))

(define-fn (order-facts [a : (Ref SqlAstArena)] [off : i32] [count : i32]) -> ExprFacts
  (let ([f (empty-expr-facts)])
    (for-index ([i (zext u64 count)])
      (let ([item (ast-entry a order-items (+ off (trunc i32 i)) (ast-order-item-empty))])
        (include! f (expr-facts a (field item expr)))))
    f))

(define-fn (builtin! [f : (Mut ExprFacts)] [s : (Ref (Slice u8 n))] [n : u64]
                     [name : AstSpan] [star : bool] [argc : i32]) -> Unit
  (let ([off (field name off)] [len (field name len)])
    (when (and (<= off n) (<= len (- n off)))
      (let-view ([id (sub-slice s off len)])
        (set-field! f extension-id (ext-lookup-code id len))
        (set-field! f scalar-id (sql-fn-id-from-slice id len))
        (let ([agg (sql-agg-id id len star argc)])
          (set-field! f aggregate-id agg)
          (when (!= agg 0) (set-field! f aggregate #t)))))))

(define-fn (summarize-expr [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                           [e : (Ref AstExpr)]) -> ExprFacts
  (let ([f (empty-expr-facts)] [k (field e kind)])
    (when (= k EXPR_COL)
      (let ([bits (with-view ([slab a -> slab]) (rowid-name-bit sql n slab (field e col)))])
        (set-field! f rowids
          (if (and (!= bits 0) (not (span-is-null? (field e tbl)))) SCOPED_ROWID bits))))
    (when (= k EXPR_BIN)
      (when (= (field e op) TOK_ARROW) (set-field! f extension-id (ext-id json_arrow)))
      (when (= (field e op) TOK_ARROW2) (set-field! f extension-id (ext-id json_arrow2)))
      (when (= (field e op) TOK_AT_GT) (set-field! f extension-id (ext-id jsonb_contains))))
    (when (= k EXPR_FUNC)
      (let ([name (field e col)] [star (!= (bitand (field e flags) EXPR_FLAG_STAR) 0)]
            [argc (field e list-len)])
        (if (= (field name in-slab) SPAN_SLAB)
            (with-view ([slab a -> slab])
              (let-view ([(s len) (bytes-slice slab)]) (builtin! f s len name star argc)))
            (builtin! f sql n name star argc))))
    (when (>= (field e a) 0) (include! f (expr-facts a (field e a))))
    (when (>= (field e b) 0) (include! f (expr-facts a (field e b))))
    (when (>= (field e c) 0) (include! f (expr-facts a (field e c))))
    (when (> (field e list-len) 0)
      (include-list! f a (field e list-off) (field e list-len)))
    (when (> (field e n-whens) 0)
      (include-list! f a (field e whens-off) (field e n-whens))
      (include-list! f a (field e thens-off) (field e n-whens)))
    (when (= k EXPR_WINDOW)
      (let ([w (ast-entry a windows (field e win) (ast-window-empty))])
        (include-list! f a (field w part-off) (field w n-part))
        (include! f (order-facts a (field w order-off) (field w n-order)))
        (include! f (expr-facts a (field w start-expr)))
        (include! f (expr-facts a (field w end-expr))))
      (set-field! f window #t))
    ;; Query boundaries stop the aggregate and window walks. IN retains
    ;; rowid references from the left operand in the current scope.
    (when (or (= k EXPR_SUBQ) (= k EXPR_EXISTS) (= k EXPR_IN_SUBQ))
      (set-field! f subquery #t)
      (set-field! f aggregate #f)
      (set-field! f window #f)
      (when (query-rowids? a (field e subq)) (set-field! f rowids SCOPED_ROWID)))
    f))

(define-fn (ast-push-expr! [sql : (Ref (Slice u8 n))] [n : u64]
                           [a : (Mut SqlAstArena)] [node : AstExpr]) -> i32
  (var [e : AstExpr node])
  (set-field! e facts (summarize-expr a sql n e))
  (with-view #:mut ([v a -> exprs])
    (let ([idx (trunc i32 (vec-len v))])
      (vec-push! v e)
      idx)))

(define-fn (ast-push-expr-h! [sql : (Ref (Slice u8 n))] [n : u64] [ps : (Mut SafeParserState)]
                             [a : (Mut SqlAstArena)] [e : AstExpr]) -> i32
  (let ([idx (ast-push-expr! sql n a e)])
    (ast-expr-update-height! ps a idx)
    idx))

(define-fn (summarize-core [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                           [c : (Ref AstSelectCore)]) -> CoreFacts
  (let ([items (empty-expr-facts)] [other (empty-expr-facts)] [groups (empty-expr-facts)])
    (var [aliases : u8 0])
    (var [nested : bool #f])
    (var [outer : bool #f])
    (var [qualified : bool #f])
    (var [inner-rowids : bool #f])
    (for-index ([i (zext u64 (field c n-items))])
      (let ([it (ast-entry a sel-items (+ (field c items-off) (trunc i32 i)) (ast-select-item-empty))])
        (when (= (field it is-star) 0)
          (include! items (expr-facts a (field it expr)))
          (unless (span-is-null? (field it alias))
            (with-view ([slab a -> slab])
              (set! aliases (bitor aliases (rowid-name-bit sql n slab (field it alias)))))))))
    (for-index ([i (zext u64 (field c n-from))])
      (let ([fi (ast-entry a from-items (+ (field c from-off) (trunc i32 i)) (ast-from-item-empty))])
        (when (and (> i 0) (or (= (field fi join-kind) JOIN_LEFT) (!= (field fi natural) 0)
                               (> (field fi n-using) 0)))
          (set! outer #t))
        (unless (span-is-null? (field fi schema-name)) (set! qualified #t))
        (when (or (>= (field fi tvf-expr) 0) (!= (field fi is-tvf) 0) (!= (field fi as-of-kind) 0))
          (set! qualified #t))
        (when (>= (field fi subq) 0)
          (set! nested #t)
          (when (query-rowids? a (field fi subq)) (set! inner-rowids #t)))
        (include! other (expr-facts a (field fi on-expr)))))
    (include! other (expr-facts a (field c where-expr)))
    (include! other (expr-facts a (field c having-expr)))
    (include-list! groups a (field c group-off) (field c n-group))
    (when (!= (field c is-values) 0)
      (for-index ([i (zext u64 (field c n-val-rows))])
        (let ([row (ast-entry a row-spans (+ (field c val-rows-off) (trunc i32 i)) (AstRowSpan 0 0))]
              [values (empty-expr-facts)])
          (include-list! values a (field row expr-off) (field row expr-len))
          (when (!= (field values rowids) 0) (set! inner-rowids #t)))))
    (let ([uses (or (!= (field items rowids) 0) (!= (field other rowids) 0)
                    (!= (bitand (field groups rowids) (bitnot aliases)) 0))])
      (CoreFacts aliases uses (or uses inner-rowids)
                 (or nested (field items subquery) (field groups subquery) (field other subquery))
                 qualified (field items window) (field items aggregate) outer))))

(define-fn (ast-push-select-core! [sql : (Ref (Slice u8 n))] [n : u64]
                                  [a : (Mut SqlAstArena)] [node : AstSelectCore]) -> i32
  (var [c : AstSelectCore node])
  (set-field! c facts (summarize-core a sql n c))
  (with-view #:mut ([v a -> select-cores])
    (let ([idx (trunc i32 (vec-len v))])
      (vec-push! v c)
      idx)))

;; The compound chain is linked after each core is complete. ORDER BY
;; aliases come from the first core. LIMIT and OFFSET have no such aliases.
(define-fn (summarize-select [a : (Ref SqlAstArena)] [s : (Ref AstSelectStmt)]) -> SelectFacts
  (let* ([order (order-facts a (field s order-off) (field s n-order))]
         [lim (expr-facts a (field s limit-expr))] [off (expr-facts a (field s offset-expr))]
         [c (ast-entry a select-cores (field s core) (ast-select-core-empty))] [f (field c facts)]
         [simple (and (>= (field s core) 0) (< (field c next) 0))]
         [single (and simple (= (field c next-op) COMP_NONE) (= (field s n-ctes) 0)
                      (= (field c is-values) 0) (<= (field c n-from) 1)
                      (not (field f qualified)) (not (field f nested))
                      (not (field order subquery)) (not (field lim subquery)) (not (field off subquery)))]
         [stop (and simple (< (field s limit-expr) 0) (< (field s offset-expr) 0)
                    (= (field s n-order) 0) (not (field f window)))])
    (var [uses : bool (or (field f rowids) (!= (field lim rowids) 0) (!= (field off rowids) 0)
                          (!= (bitand (field order rowids) (bitnot (field f aliases))) 0))])
    (for-index ([i (zext u64 (field s n-ctes))])
      (let ([cte (ast-entry a ctes (+ (field s ctes-off) (trunc i32 i)) (ast-cte-empty))])
        (when (query-rowids? a (field cte query)) (set! uses #t))))
    (loop ([idx : i32 (field c next)])
      (when (and (>= idx 0) (not uses))
        (let ([next (ast-entry a select-cores idx (ast-select-core-empty))])
          (when (field (field next facts) rowids) (set! uses #t))
          (recur (field next next)))))
    (SelectFacts uses single stop)))

(define-fn (ast-push-select-stmt! [a : (Mut SqlAstArena)] [node : AstSelectStmt]) -> i32
  (var [s : AstSelectStmt node])
  (set-field! s facts (summarize-select a s))
  (with-view #:mut ([v a -> selects])
    (let ([idx (trunc i32 (vec-len v))])
      (vec-push! v s)
      idx)))
