#lang bedrock

;; During parsing, children are already in the arena when their parent is
;; appended. Summarize each node once. This is purely syntactic information
;; shared by the evaluators and the planner. Application functions and
;; collations still need connection-specific resolution.
(require bedrock/std/vec "../common/bytes.rkt" "sql-parser-ast.rkt"
         (only-in "../common/ext-syntax.rkt" ext-lookup-code ext-id)
         (only-in "sql-lexer-safe.rkt" TOK_ARROW TOK_ARROW2 TOK_AT_GT TOK_CONCAT TOK_PLUS
                  TOK_EQ TOK_NE TOK_LT TOK_LE TOK_GT TOK_GE)
         (only-in "../common/sql-builtin-ids.rkt" sql-fn-id-from-slice sql-agg-id))
(provide ast-push-expr! ast-push-expr-h! ast-filterable? ast-push-select-core! ast-push-select-stmt!
         ast-replace-expr! ast-capture-expr! ast-refresh-aggregates! rowid-name-bit)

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
  (when (field child aggregate) (set-field! f aggregate #t))
  (when (= (field f collate) 0) (set-field! f collate (field child collate))))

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
    ;; A COLLATE inside FILTER says nothing about the aggregate's value.
    (when (>= (field e a) 0)
      (var [child : ExprFacts (expr-facts a (field e a))])
      (when (or (= k EXPR_FUNC) (= k EXPR_WINDOW)) (set-field! child collate 0))
      (include! f child))
    ;; ELSE comes last: the first COLLATE in source order applies.
    (when (and (!= k EXPR_CASE) (>= (field e b) 0)) (include! f (expr-facts a (field e b))))
    (when (>= (field e c) 0) (include! f (expr-facts a (field e c))))
    (when (> (field e list-len) 0)
      (include-list! f a (field e list-off) (field e list-len)))
    (when (> (field e n-whens) 0)
      (for-index ([i (field e n-whens)])
        (include-list! f a (+ (field e whens-off) i) 1)
        (include-list! f a (+ (field e thens-off) i) 1)))
    (when (and (= k EXPR_CASE) (>= (field e b) 0)) (include! f (expr-facts a (field e b))))
    (when (= k EXPR_WINDOW)
      ;; Window PARTITION/ORDER/frame clauses do not set the result's COLLATE.
      (let ([coll (field f collate)]
            [w (ast-entry a windows (field e win) (ast-window-empty))])
        (include-list! f a (field w part-off) (field w n-part))
        (include! f (order-facts a (field w order-off) (field w n-order)))
        (include! f (expr-facts a (field w start-expr)))
        (include! f (expr-facts a (field w end-expr)))
        (set-field! f collate coll))
      (set-field! f window #t))
    ;; The query has a scope of its own, but the left operand of IN and
    ;; the values passed to a subquery belong to the current one.
    (when (or (= k EXPR_SUBQ) (= k EXPR_EXISTS) (= k EXPR_IN_SUBQ))
      (set-field! f subquery #t)
      (when (query-rowids? a (field e subq)) (set-field! f rowids SCOPED_ROWID)))
    f))

;; Whether a call may have a FILTER. Outside a window, an unknown name may
;; be an application-defined aggregate.
(define-fn (ast-filterable? [sql : (Ref (Slice u8 n))] [n : u64] [a : (Ref SqlAstArena)]
                            [e : (Ref AstExpr)] [window : bool]) -> bool
  (let ([f (summarize-expr a sql n e)])
    (or (!= (field f aggregate-id) 0)
        (not (or window (!= (field f scalar-id) 0) (!= (field f extension-id) 0))))))

;; `a || 'k' COLLATE NOCASE` parses as `a || ('k' COLLATE NOCASE)`, yet
;; the whole value compares with NOCASE. Where a value is compared,
;; grouped or sorted, put that COLLATE around it, so that later stages
;; only ever look for an outermost one. Operators that yield numbers and
;; expressions that already end in COLLATE stay as they are.
(define-fn (collated-value? [e : (Ref AstExpr)]) -> bool
  (let ([k (field e kind)] [op (field e op)])
    (cond
      [(= k EXPR_BIN) (or (= op TOK_CONCAT) (= op TOK_ARROW) (= op TOK_ARROW2))]
      [(= k EXPR_UNARY) (= op TOK_PLUS)]
      [else (or (= k EXPR_FUNC) (= k EXPR_WINDOW) (= k EXPR_CASE) (= k EXPR_CAST))])))

(define-fn (collate! [sql : (Ref (Slice u8 n))] [n : u64] [a : (Mut SqlAstArena)] [idx : i32]) -> i32
  (let ([source (field (expr-facts a idx) collate)])
    (when (= source 0) (return idx))
    (let ([e (ast-entry a exprs idx (ast-expr-empty EXPR_LIT))]
          [by (ast-entry a exprs source (ast-expr-empty EXPR_COLLATE))])
      (unless (collated-value? e) (return idx))
      (var [w : AstExpr (ast-expr-empty EXPR_COLLATE)])
      (set-field! w a idx)
      (set-field! w collation (field by collation))
      (set-field! w col (field by col))
      (set-field! w raw-sql (field e raw-sql))
      (set-field! w height (field e height))
      (ast-push-expr! sql n a w))))

(define-fn (collate-list! [sql : (Ref (Slice u8 n))] [n : u64] [a : (Mut SqlAstArena)]
                          [off : i32] [count : i32]) -> Unit
  (for-index ([i (zext u64 count)])
    (let* ([k (+ off (trunc i32 i))] [idx (collate! sql n a (ast-entry a expr-pool k -1))])
      (with-view #:mut ([pool a -> expr-pool])
        (ignore (vec-set! pool (zext u64 k) idx))))))

(define-fn (collate-order! [sql : (Ref (Slice u8 n))] [n : u64] [a : (Mut SqlAstArena)]
                           [off : i32] [count : i32]) -> Unit
  (for-index ([i (zext u64 count)])
    (let ([k (+ off (trunc i32 i))])
      (var [item : AstOrderItem (ast-entry a order-items k (ast-order-item-empty))])
      (set-field! item expr (collate! sql n a (field item expr)))
      (with-view #:mut ([pool a -> order-items])
        (ignore (vec-set! pool (zext u64 k) item))))))

(define-fn (compares? [k : i32] [op : i32]) -> bool
  (or (= k EXPR_IS) (= k EXPR_BETWEEN)
      (and (= k EXPR_BIN)
           (or (= op TOK_EQ) (= op TOK_NE) (= op TOK_LT) (= op TOK_LE) (= op TOK_GT) (= op TOK_GE)))))

(define-fn (compares-args? [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                           [e : (Ref AstExpr)]) -> bool
  (or (!= (bitand (field e flags) EXPR_FLAG_DISTINCT) 0)
      (with-view ([slab a -> slab])
        (or (span-ci-eq-lit? sql n slab (field e col) "min")
            (span-ci-eq-lit? sql n slab (field e col) "max")
            (span-ci-eq-lit? sql n slab (field e col) "nullif")))))

(define-fn (collate-operands! [sql : (Ref (Slice u8 n))] [n : u64]
                              [a : (Mut SqlAstArena)] [e : (Mut AstExpr)]) -> Unit
  (let ([k (field e kind)])
    (when (or (compares? k (field e op)) (= k EXPR_IN_LIST) (= k EXPR_IN_SUBQ))
      (set-field! e a (collate! sql n a (field e a)))
      (set-field! e b (collate! sql n a (field e b)))
      (set-field! e c (collate! sql n a (field e c))))
    (when (and (= k EXPR_CASE) (>= (field e a) 0))
      (set-field! e a (collate! sql n a (field e a)))
      (collate-list! sql n a (field e whens-off) (field e n-whens)))
    (when (and (= k EXPR_FUNC) (compares-args? a sql n e))
      (collate-list! sql n a (field e list-off) (field e list-len)))
    (when (= k EXPR_WINDOW)
      (let ([w (ast-entry a windows (field e win) (ast-window-empty))])
        (collate-list! sql n a (field w part-off) (field w n-part))
        (collate-order! sql n a (field w order-off) (field w n-order))))))

(define-fn (ast-push-expr! [sql : (Ref (Slice u8 n))] [n : u64]
                           [a : (Mut SqlAstArena)] [node : AstExpr]) -> i32
  (when (= (field node kind) EXPR_LIT)
    (with-view #:mut ([v a -> exprs])
      (let ([idx (trunc i32 (vec-len v))])
        (vec-push! v node)
        (return idx))))
  (var [e : AstExpr node])
  (var [f : ExprFacts (summarize-expr a sql n e)])
  (if (= (field e kind) EXPR_COLLATE)
      (set-field! f collate (with-view ([v a -> exprs]) (trunc i32 (vec-len v))))
      (when (or (!= (field f collate) 0) (= (field e kind) EXPR_WINDOW))
        (collate-operands! sql n a e)))
  (set-field! e facts f)
  (with-view #:mut ([v a -> exprs])
    (let ([idx (trunc i32 (vec-len v))])
      (vec-push! v e)
      idx)))

;; Recompute the facts of every node after `dst`, which is where all of
;; its ancestors are.
(define-fn (refresh-facts! [sql : (Ref (Slice u8 n))] [n : u64] [a : (Mut SqlAstArena)]
                           [dst : i32]) -> Unit
  (let ([count (with-view ([pool a -> exprs]) (vec-len pool))])
    (for-index ([i count])
      (when (> i (zext u64 dst))
        (var [p : AstExpr (ast-entry a exprs (trunc i32 i) (ast-expr-empty EXPR_LIT))])
        (let ([collate (field (field p facts) collate)])
          (set-field! p facts (summarize-expr a sql n p))
          (with-view #:mut ([f p -> facts]) (set-field! f collate collate))
          (with-view #:mut ([pool a -> exprs]) (ignore (vec-set! pool i p))))))))

;; Copy the expression at `src` over a later one that only names it. In
;; GROUP BY a number is a position, but an alias for a number is not: it
;; groups all rows together, as NULL does.
(define-fn (ast-replace-expr! [sql : (Ref (Slice u8 n))] [n : u64] [a : (Mut SqlAstArena)]
                              [dst : i32] [src : i32] [key : bool]) -> Unit
  (let* ([from (collate! sql n a src)]
         [e (ast-entry a exprs from (ast-expr-empty EXPR_LIT))]
         [number (and key (= (field e kind) EXPR_LIT) (= (field e lit-type) SQLITE_INTEGER))])
    (with-view #:mut ([pool a -> exprs])
      (ignore (vec-set! pool (zext u64 dst) (if number (ast-expr-empty EXPR_LIT) e))))
    (refresh-facts! sql n a dst)))

;; A subquery's label for the values that it receives. No SQL name starts
;; with this byte.
(define-fn (capture-label! [a : (Mut SqlAstArena)] [subquery : i32]) -> AstSpan
  (let ([text (bytes-empty)])
    (bytes-push! text 1)
    (bytes-append-u64-text! text (zext u64 subquery))
    (span-push-lit-to-slab! a text)))

;; Add an expression to those that a subquery receives, once, and return
;; its position.
(define-fn (capture! [a : (Mut SqlAstArena)] [subquery : i32] [src : i32]) -> i32
  (var [e : AstExpr (ast-entry a exprs subquery (ast-expr-empty EXPR_LIT))])
  (let ([count (field e list-len)] [off (field e list-off)])
    (for-index ([i (zext u64 count)])
      (when (= (ast-entry a expr-pool (+ off (trunc i32 i)) -1) src) (return (trunc i32 i))))
    (when (= count 0) (set-field! e col (capture-label! a subquery)))
    (set-field! e list-off (with-view ([pool a -> expr-pool]) (trunc i32 (vec-len pool))))
    (for-index ([i (zext u64 count)])
      (let ([id (ast-entry a expr-pool (+ off (trunc i32 i)) -1)])
        (with-view #:mut ([pool a -> expr-pool]) (vec-push! pool id))))
    (with-view #:mut ([pool a -> expr-pool]) (vec-push! pool src))
    (set-field! e list-len (+ count 1))
    (with-view #:mut ([pool a -> exprs]) (ignore (vec-set! pool (zext u64 subquery) e)))
    count))

;; An expression that stands for `src` inside a subquery. COLLATE, casts
;; and unary plus stay outermost since they decide how it compares. Only
;; a column or a scalar subquery compares like a column: CASE hides that.
(define-fn (captured! [sql : (Ref (Slice u8 n))] [n : u64] [a : (Mut SqlAstArena)]
                      [subquery : i32] [src : i32]) -> i32
  (var [e : AstExpr (ast-entry a exprs src (ast-expr-empty EXPR_LIT))])
  (let ([k (field e kind)])
    (when (or (= k EXPR_COLLATE) (= k EXPR_CAST) (and (= k EXPR_UNARY) (= (field e op) TOK_PLUS)))
      (set-field! e a (captured! sql n a subquery (field e a)))
      (return (ast-push-expr! sql n a e)))
    (let ([slot (capture! a subquery src)] [text (bytes-empty)])
      (bytes-append-u64-text! text (zext u64 slot))
      (var [value : AstExpr (ast-expr-empty EXPR_COL)])
      (set-field! value tbl (field (ast-entry a exprs subquery (ast-expr-empty EXPR_LIT)) col))
      (set-field! value col (span-push-lit-to-slab! a text))
      (let ([id (ast-push-expr! sql n a value)])
        (when (or (= k EXPR_COL) (= k EXPR_SUBQ)) (return id))
        (var [plain : AstExpr (ast-expr-empty EXPR_CASE)])
        (set-field! plain b id)
        (ast-push-expr! sql n a plain)))))

;; Whether each SELECT computes an aggregate, after some have moved.
(define-fn (ast-refresh-aggregates! [a : (Mut SqlAstArena)]) -> Unit
  (let ([count (with-view ([pool a -> select-cores]) (vec-len pool))])
    (for-index ([i count])
      (var [c : AstSelectCore (ast-entry a select-cores (trunc i32 i) (ast-select-core-empty))])
      (var [aggregate : bool #f])
      (for-index ([k (zext u64 (field c n-items))])
        (let ([it (ast-entry a sel-items (+ (field c items-off) (trunc i32 k)) (ast-select-item-empty))])
          (when (and (= (field it is-star) 0) (field (expr-facts a (field it expr)) aggregate))
            (set! aggregate #t))))
      (with-view #:mut ([f c -> facts]) (set-field! f aggregate aggregate))
      (with-view #:mut ([pool a -> select-cores]) (ignore (vec-set! pool i c))))))

;; Let a subquery receive the value of `src`, an expression of the query
;; around it, and read it at `dst`. If they are the same, it moves out.
(define-fn (ast-capture-expr! [sql : (Ref (Slice u8 n))] [n : u64] [a : (Mut SqlAstArena)]
                              [dst : i32] [src : i32] [subquery : i32]) -> Unit
  (let* ([value (if (= dst src) (ast-push-expr! sql n a (ast-entry a exprs src (ast-expr-empty EXPR_LIT)))
                    (collate! sql n a src))]
         [from (captured! sql n a subquery value)]
         [e (ast-entry a exprs from (ast-expr-empty EXPR_LIT))])
    (with-view #:mut ([pool a -> exprs]) (ignore (vec-set! pool (zext u64 dst) e)))
    (refresh-facts! sql n a dst)))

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
    (let ([n-items (field c n-items)] [items-off (field c items-off)])
      (when (and (> n-items 0) (>= items-off 0))
        (with-view ([si a -> sel-items] [slab a -> slab])
          (let-view ([(sxs sn) (vec-slice si)])
            (for-index ([i (zext u64 n-items)])
              (let ([k (+ (zext u64 items-off) i)])
                (when (< k sn)
                  (let-view ([it (slice-at sxs k)])
                    (when (= (field it is-star) 0)
                      (include! items (expr-facts a (field it expr)))
                      (unless (span-is-null? (field it alias))
                        (set! aliases (bitor aliases (rowid-name-bit sql n slab (field it alias))))))))))))))
    (let ([n-from (field c n-from)] [from-off (field c from-off)])
      (when (and (> n-from 0) (>= from-off 0))
        (with-view ([fi-pool a -> from-items])
          (let-view ([(fxs fn) (vec-slice fi-pool)])
            (for-index ([i (zext u64 n-from)])
              (let ([k (+ (zext u64 from-off) i)])
                (when (< k fn)
                  (let-view ([fi (slice-at fxs k)])
                    (when (and (> i 0) (or (= (field fi join-kind) JOIN_LEFT) (!= (field fi natural) 0)
                                           (> (field fi n-using) 0)))
                      (set! outer #t))
                    (unless (span-is-null? (field fi schema-name)) (set! qualified #t))
                    (when (or (>= (field fi tvf-expr) 0) (!= (field fi is-tvf) 0) (!= (field fi as-of-kind) 0))
                      (set! qualified #t))
                    (when (>= (field fi subq) 0)
                      (set! nested #t)
                      (when (query-rowids? a (field fi subq)) (set! inner-rowids #t)))
                    (include! other (expr-facts a (field fi on-expr)))))))))))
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
  ;; Result columns are compared by DISTINCT, compound queries and any
  ;; outer query.
  (var [c : AstSelectCore node])
  (let ([n-items (field c n-items)] [items-off (field c items-off)])
    (when (and (> n-items 0) (>= items-off 0))
      (for-index ([i (zext u64 n-items)])
        (let* ([k (+ (zext u64 items-off) i)]
               [old-expr : i32
                (with-view ([pool a -> sel-items])
                  (let-view ([(sxs sn) (vec-slice pool)])
                    (if (< k sn)
                        (let-view ([it (slice-at sxs k)])
                          (if (= (field it is-star) 0) (field it expr) -1))
                        -1)))])
          (when (>= old-expr 0)
            (let ([new-expr (collate! sql n a old-expr)])
              (when (unlikely (!= new-expr old-expr))
                (with-view #:mut ([pool a -> sel-items])
                  (let-view #:mut ([(sxs sn) (vec-mut-slice pool)])
                    (when (< k sn)
                      (let-view #:mut ([it (slice-at sxs k)])
                        (set-field! it expr new-expr))))))))))))
  (when (> (field c n-group) 0)
    (collate-list! sql n a (field c group-off) (field c n-group)))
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

(define-fn (ast-push-select-stmt! [sql : (Ref (Slice u8 n))] [n : u64]
                                  [a : (Mut SqlAstArena)] [node : AstSelectStmt]) -> i32
  (var [s : AstSelectStmt node])
  (collate-order! sql n a (field s order-off) (field s n-order))
  (set-field! s facts (summarize-select a s))
  (with-view #:mut ([v a -> selects])
    (let ([idx (trunc i32 (vec-len v))])
      (vec-push! v s)
      idx)))
