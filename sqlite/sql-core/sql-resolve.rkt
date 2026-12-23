#lang bedrock

;; Resolve implicit rowids and column aliases, and check persistent views
;; for foreign schema references, on the parser arena. CTE and FROM scopes
;; refer to indices and spans. Only implicit rowids and names that match an
;; alias require a catalog lookup.
(require (for-syntax racket/base)
         bedrock/std/bytes-sugar bedrock/std/vec "../common/bytes.rkt" "../grammar/sql-parser-ast.rkt"
         (only-in "../grammar/sql-parser.rkt" sql-parse-select!)
         (only-in "../grammar/sql-syntax.rkt" rowid-name-bit ast-replace-expr! ast-capture-expr!
                  ast-refresh-aggregates!))
(provide LacksColumn sql-resolve! sql-resolve-select! sql-select-lacks? sql-view-source!)

;; True only if the table or view exists and certainly has no such column.
;; When `explicit` is true (SELECT * expansion), implicit rowids do not count.
(define-effect (LacksColumn [schema : (Ref Bytes)] [table : (Ref Bytes)]
                            [col : (Ref Bytes)] [explicit : bool]) -> bool #:call)
;; The first unresolved name ends the traversal. For views it is the
;; forbidden schema name, with a null span for the implicit temp schema.
(define-effect (NameError [qualifier : AstSpan] [name : AstSpan]) #:abort)

(define-struct Scope #:layout c
  [parent : u64] [schema : AstSpan] [target : AstSpan] [start : i32] [count : i32]
  ;; The SELECT whose aliases are visible, or -1, and the number of CTEs
  ;; that its FROM clause can see.
  [core : i32] [ctes : u64]
  ;; The subquery expression that contains the SELECT, or -1.
  [subquery : i32])
;; `subquery` is the expression in the alias's own SELECT that contains
;; the use, or -1 if the use is not nested.
;; An outer aggregate in a subquery is a use of itself.
(define-struct AliasUse #:layout c [use : i32] [item : i32] [subquery : i32] [key : bool])
;; `key` is the GROUP BY term being visited, or -1, and `subquery` the
;; innermost subquery expression. Table names are looked up among the
;; first `seen` CTEs.
(define-struct Resolution #:layout c
  [scopes : (Vec Scope)] [ctes : (Vec i32)] [local-ctes : (Vec i32)]
  [view : bool] [rowids : bool] [owner : Bytes]
  [key : i32] [subquery : i32] [seen : u64] [aliases : (Vec AliasUse)])

(define-fn (resolution [view : bool] [rowids : bool] [owner : Bytes]) -> Resolution
  (Resolution (vec-new #:types (Scope)) (vec-new #:types (i32)) (vec-new #:types (i32))
              view rowids owner -1 -1 #xffffffffffffffff (vec-new #:types (AliasUse))))

(define-fn (rowid? [sql : (Ref (Slice u8 n))] [n : u64] [slab : (Ref Bytes)]
                   [col : AstSpan]) -> bool
  (!= (rowid-name-bit sql n slab col) 0))

;; Most statements need no scope stack or catalog access.
(define-fn (has-rowid? [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                       [stmt : (Ref AstStmt)]) -> bool
  (with-view ([slab a -> slab] [pool a -> exprs])
    (let-view ([(es ne) (vec-slice pool)])
      (var [found : bool #f])
      (for-index ([i ne])
        (let-view ([e (slice-at es i)])
          (when (> (field (field e facts) rowids) 0)
            (set! found #t))))
      (when (and (not found) (= (field stmt kind) STMT_UPDATE))
        (for-index ([i (zext u64 (field stmt n-sets))])
          (let ([col (ast-entry a span-pool (+ (field stmt set-cols-off) (trunc i32 i)) (span-null))])
            (when (rowid? sql n slab col) (set! found #t)))))
      found)))

;; WHERE, GROUP BY and HAVING may name a result column.
(define-fn (has-alias? [a : (Ref SqlAstArena)]) -> bool
  (with-view ([pool a -> select-cores])
    (let-view ([(cs count) (vec-slice pool)])
      (for-index ([i count])
        (let-view ([c (slice-at cs i)])
          (when (or (>= (field c where-expr) 0) (> (field c n-group) 0) (>= (field c having-expr) 0))
            (for-index ([k (zext u64 (field c n-items))])
              (let ([it (ast-entry a sel-items (+ (field c items-off) (trunc i32 k)) (ast-select-item-empty))])
                (unless (span-is-null? (field it alias)) (return #t)))))))
      #f)))

;; An aggregate in a subquery may belong to an outer query.
(define-fn (has-nested-aggregate? [a : (Ref SqlAstArena)]) -> bool
  (var [subquery : bool #f])
  (var [aggregate : bool #f])
  (with-view ([pool a -> exprs])
    (let-view ([(es count) (vec-slice pool)])
      (for-index ([i count])
        (let-view ([e (slice-at es i)])
          (when (>= (field e subq) 0) (set! subquery #t))
          (when (!= (field (field e facts) aggregate-id) 0) (set! aggregate #t))))))
  (and subquery aggregate))

(define-fn (name-bytes [sql : (Ref (Slice u8 n))] [n : u64]
                       [slab : (Ref Bytes)] [sp : AstSpan]) -> Bytes
  (let ([b (bytes-empty)])
    (unless (span-is-null? sp)
      (span-append-to-bytes! b sql n slab sp)
      (bytes-push! b 0))
    b))

(define-fn (find-cte-in [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                        [ids : (Ref (Slice i32 count))] [count : u64]
                        [limit : u64] [table : AstSpan]) -> i32
  (with-view ([slab a -> slab])
    (loop ([end : u64 (min count limit)]) #:invariant (<= end count)
      (if (= end 0) -1
          (let* ([k (- end 1)] [id (slice-ref ids k)])
            (if (span-ci-eq? sql n slab (field (ast-entry a ctes id (ast-cte-empty)) name) table)
                id (recur k)))))))

;; The innermost visible CTE that a table name refers to, or -1.
(define-fn (find-cte [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                     [ctx : (Ref Resolution)] [schema : AstSpan] [table : AstSpan]) -> i32
  (unless (span-is-null? schema) (return -1))
  (let ([local (with-view ([ctes ctx -> local-ctes])
                 (let-view ([(ids count) (vec-slice ctes)])
                   (find-cte-in a sql n ids count count table)))])
    (if (>= local 0) local
        (with-view ([ctes ctx -> ctes])
          (let-view ([(ids count) (vec-slice ctes)])
            (find-cte-in a sql n ids count (field ctx seen) table))))))

(define-fn (unavailable? [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                         [ctx : (Ref Resolution)] [schema : AstSpan] [table : AstSpan]
                         [col : AstSpan] [explicit : bool]) -> bool
  #:effects (LacksColumn)
  (when (span-is-null? table) (return #f))
  (when (>= (find-cte a sql n ctx schema table) 0) (return #f))
  (with-view ([slab a -> slab])
    (let ([s (name-bytes sql n slab schema)] [t (name-bytes sql n slab table)]
          [c (name-bytes sql n slab col)])
      (perform LacksColumn s t c explicit))))

(define-fn (same? [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                  [x : AstSpan] [y : AstSpan]) -> bool
  (with-view ([slab a -> slab]) (span-ci-eq? sql n slab x y)))

;; Whether a FROM item certainly has no column of this name. Anything
;; unknown, such as a missing table, leaves the name to normal binding.
(define-fn (source-lacks? [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                          [ctx : (Mut Resolution)] [fi : (Ref AstFromItem)] [col : AstSpan]
                          [depth : i32] [explicit : bool]) -> bool
  #:effects (LacksColumn)
  (when (or (> depth 16) (!= (field fi is-tvf) 0)) (return #f))
  (when (>= (field fi subq) 0) (return (select-lacks? a sql n ctx (field fi subq) col depth)))
  (when (>= (field fi tvf-expr) 0)
    (return
      (cond
        [(not (span-is-null? (field fi tvf-col))) (not (same? a sql n (field fi tvf-col) col))]
        [(not (span-is-null? (field fi alias))) (not (same? a sql n (field fi alias) col))]
        [else (with-view ([slab a -> slab]) (not (span-ci-eq-lit? sql n slab col "unnest")))])))
  (let ([id (find-cte a sql n ctx (field fi schema-name) (field fi table-name))])
    (when (< id 0)
      (return (unavailable? a sql n ctx (field fi schema-name) (field fi table-name) col explicit)))
    (let ([cte (ast-entry a ctes id (ast-cte-empty))])
      (if (= (field cte n-cols) 0)
          (select-lacks? a sql n ctx (field cte query) col depth)
          (begin
            (for-index ([i (zext u64 (field cte n-cols))])
              (when (same? a sql n (ast-entry a span-pool (+ (field cte cols-off) (trunc i32 i)) (span-null)) col)
                (return #f)))
            #t)))))

(define-fn (select-lacks-body? [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                               [ctx : (Mut Resolution)] [c : (Ref AstSelectCore)]
                               [col : AstSpan] [depth : i32]) -> bool
  #:effects (LacksColumn)
  ;; VALUES names its columns column1, column2 and so on.
  (when (!= (field c is-values) 0)
    (return
      (with-view ([slab a -> slab])
        (let ([name (name-bytes sql n slab col)])
          (let-view ([(b len) (bytes-slice name)])
            (not (and (> len 6)
                      (let-view ([head (sub-slice b 0 6)]) (slice-match-ci head 6 ["column" #t] [else #f])))))))))
  (for-index ([i (zext u64 (field c n-items))])
    (let ([it (ast-entry a sel-items (+ (field c items-off) (trunc i32 i)) (ast-select-item-empty))])
      (if (!= (field it is-star) 0)
          (for-index ([k (zext u64 (field c n-from))])
            (let* ([fi (ast-entry a from-items (+ (field c from-off) (trunc i32 k)) (ast-from-item-empty))]
                   [label (if (span-is-null? (field fi alias)) (field fi table-name) (field fi alias))])
              (when (or (span-is-null? (field it star-tbl)) (same? a sql n (field it star-tbl) label))
                (unless (source-lacks? a sql n ctx fi col (+ depth 1) #t) (return #f)))))
          (let* ([e (ast-entry a exprs (field it expr) (ast-expr-empty EXPR_LIT))]
                 [name (cond [(not (span-is-null? (field it alias))) (field it alias)]
                             [(= (field e kind) EXPR_COL) (field e col)]
                             [else (field e raw-sql)])])
            (when (same? a sql n name col) (return #f))))))
  #t)

(define-fn (select-lacks? [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                          [ctx : (Mut Resolution)] [idx : i32] [col : AstSpan] [depth : i32]) -> bool
  #:effects (LacksColumn)
  (let* ([s (ast-entry a selects idx (ast-select-stmt-empty))]
         [c (ast-entry a select-cores (field s core) (ast-select-core-empty))]
         [mark (with-view ([names ctx -> local-ctes]) (vec-len names))])
    (with-view #:mut ([names ctx -> local-ctes])
      (for-index ([i (zext u64 (field s n-ctes))])
        (vec-push! names (+ (field s ctes-off) (trunc i32 i)))))
    (let ([lack (select-lacks-body? a sql n ctx c col depth)])
      (with-view #:mut ([names ctx -> local-ctes]) (vec-truncate! names mark))
      lack)))

;; The result column that an alias of this SELECT names, or -1.
(define-fn (alias-item [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                       [core : i32] [col : AstSpan]) -> i32
  (when (< core 0) (return -1))
  (let ([c (ast-entry a select-cores core (ast-select-core-empty))])
    (for-index ([i (zext u64 (field c n-items))])
      (let ([it (ast-entry a sel-items (+ (field c items-off) (trunc i32 i)) (ast-select-item-empty))])
        (when (and (not (span-is-null? (field it alias))) (same? a sql n (field it alias) col))
          (return (field it expr)))))
    -1))

(define-fn (scope-at [ctx : (Ref Resolution)] [k : u64]) -> Scope
  (with-view ([scopes ctx -> scopes])
    (let-view ([(stack count) (vec-slice scopes)])
      (if (and (> k 0) (<= k count)) (slice-ref stack (- k 1))
          (Scope 0 (span-null) (span-null) 0 0 -1 0 -1)))))

;; Whether a scope certainly lacks a bare column name. Each scope sees
;; its own CTEs.
(define-fn (scope-lacks? [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                         [ctx : (Mut Resolution)] [sc : (Ref Scope)] [col : AstSpan]) -> bool
  #:effects (LacksColumn)
  (unless (span-is-null? (field sc target))
    (return (unavailable? a sql n ctx (field sc schema) (field sc target) col #f)))
  (var [lack : bool #t])
  (set-field! ctx seen (field sc ctes))
  (for-index ([i (zext u64 (field sc count))])
    (when lack
      (let ([fi (ast-entry a from-items (+ (field sc start) (trunc i32 i)) (ast-from-item-empty))])
        (set! lack (source-lacks? a sql n ctx fi col 0 #f)))))
  (set-field! ctx seen #xffffffffffffffff)
  lack)

(define-fn (scope-labels? [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                          [sc : (Ref Scope)] [label : AstSpan]) -> bool
  (when (and (not (span-is-null? (field sc target))) (same? a sql n (field sc target) label))
    (return #t))
  (for-index ([i (zext u64 (field sc count))])
    (let ([fi (ast-entry a from-items (+ (field sc start) (trunc i32 i)) (ast-from-item-empty))])
      (when (same? a sql n (if (span-is-null? (field fi alias)) (field fi table-name) (field fi alias)) label)
        (return #t))))
  #f)

;; Whether every scope from `from` out to, but not including, `end`
;; certainly lacks a bare column name.
(define-fn (scopes-lack? [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                         [ctx : (Mut Resolution)] [from : u64] [end : u64] [col : AstSpan]) -> bool
  #:effects (LacksColumn)
  (loop ([k : u64 from])
    (if (or (= k end) (= k 0)) #t
        (let ([sc (scope-at ctx k)])
          (and (scope-lacks? a sql n ctx sc col) (recur (field sc parent)))))))

;; The scope that binds a column or alias, or `from` if none does.
(define-fn (column-scope [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                         [ctx : (Mut Resolution)] [from : u64] [e : (Ref AstExpr)]) -> u64
  #:effects (LacksColumn)
  (let ([bare (span-is-null? (field e tbl))])
    (loop ([k : u64 from])
      (if (= k 0) from
          (let ([sc (scope-at ctx k)])
            (if (if bare
                    (or (not (scope-lacks? a sql n ctx sc (field e col)))
                        (>= (alias-item a sql n (field sc core) (field e col)) 0))
                    (scope-labels? a sql n sc (field e tbl)))
                k (recur (field sc parent))))))))

(define-fn (list-scope [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                       [ctx : (Mut Resolution)] [from : u64] [off : i32] [count : i32]) -> u64
  #:effects (LacksColumn)
  (var [scope : u64 0])
  (for-index ([i (zext u64 count)])
    (set! scope (max scope (expr-scope a sql n ctx from (ast-entry a expr-pool (+ off (trunc i32 i)) -1)))))
  scope)

;; The innermost scope whose columns an expression reads, or 0 if it
;; reads none. An enclosing scope always has a lower position.
(define-fn (expr-scope [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                       [ctx : (Mut Resolution)] [from : u64] [idx : i32]) -> u64
  #:effects (LacksColumn)
  (when (< idx 0) (return 0))
  (let ([e (ast-entry a exprs idx (ast-expr-empty EXPR_LIT))])
    (when (= (field e kind) EXPR_COL) (return (column-scope a sql n ctx from e)))
    (var [scope : u64 (expr-scope a sql n ctx from (field e a))])
    (set! scope (max scope (expr-scope a sql n ctx from (field e b))))
    (set! scope (max scope (expr-scope a sql n ctx from (field e c))))
    (set! scope (max scope (list-scope a sql n ctx from (field e list-off) (field e list-len))))
    (set! scope (max scope (list-scope a sql n ctx from (field e whens-off) (field e n-whens))))
    (set! scope (max scope (list-scope a sql n ctx from (field e thens-off) (field e n-whens))))
    scope))

;; The subquery expression in scope `home` that contains scope `from`.
(define-fn (subquery-in [ctx : (Ref Resolution)] [from : u64] [home : u64]) -> i32
  (var [subquery : i32 -1])
  (loop ([k : u64 from])
    (unless (or (= k home) (= k 0))
      (let ([sc (scope-at ctx k)])
        (set! subquery (field sc subquery))
        (recur (field sc parent)))))
  subquery)

(define-fn (record-use! [ctx : (Mut Resolution)] [use : AliasUse]) -> Unit
  (with-view #:mut ([uses ctx -> aliases]) (vec-push! uses use)))

;; An aggregate belongs to the innermost query whose columns it reads. If
;; that is an outer query, resolve its arguments there and let the
;; subquery receive its value. FILTER counts as an argument. Arguments
;; with a subquery are not moved.
(define-fn (outer-aggregate! [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                             [ctx : (Mut Resolution)] [scope : u64] [idx : i32] [e : (Ref AstExpr)]) -> bool
  #:effects (LacksColumn NameError)
  (let ([facts (field e facts)])
    (when (or (!= (field e kind) EXPR_FUNC) (= (field facts aggregate-id) 0) (field facts subquery))
      (return #f)))
  (let ([home (max (list-scope a sql n ctx scope (field e list-off) (field e list-len))
                   (expr-scope a sql n ctx scope (field e a)))])
    (when (or (= home 0) (= home scope)) (return #f))
    (visit-expr! a sql n ctx home (field e a))
    (visit-list! a sql n ctx home (field e list-off) (field e list-len))
    (record-use! ctx (AliasUse idx idx (subquery-in ctx scope home) #f))
    #t))

;; SQLite looks for a bare name among the columns of FROM, then among the
;; aliases of the same SELECT, then in outer queries in the same way. An
;; alias stands for its whole expression, so note which one replaces the
;; name. The expression of an outer alias belongs to the outer query, so
;; also note the subquery that has to receive its value.
(define-fn (alias-use! [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                       [ctx : (Mut Resolution)] [scope : u64] [idx : i32] [e : (Ref AstExpr)]) -> bool
  #:effects (LacksColumn)
  (unless (span-is-null? (field e tbl)) (return #f))
  (let* ([col (field e col)]
         [home (loop ([k : u64 scope])
                 (if (= k 0) 0
                     (let ([sc (scope-at ctx k)])
                       (if (>= (alias-item a sql n (field sc core) col) 0) k (recur (field sc parent))))))])
    (when (= home 0) (return #f))
    (let ([sc (scope-at ctx home)])
      (unless (scopes-lack? a sql n ctx scope (field sc parent) col) (return #f))
      (record-use! ctx (AliasUse idx (alias-item a sql n (field sc core) col)
                                 (subquery-in ctx scope home) (= (field ctx key) idx)))
      #t)))

;; A qualifier picks the first matching source. For a bare name any
;; viable local source (including a subquery) defers to normal binding.
(define-fn (check-column [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                         [ctx : (Ref Resolution)] [scope : u64] [tbl : AstSpan] [col : AstSpan]) -> Unit
  #:effects (LacksColumn NameError)
  (when (with-view ([sl a -> slab]) (rowid? sql n sl col))
    (var [resolved : bool #f])
    (var [missing : bool #f])
    (let ([bare (span-is-null? tbl)])
      (with-view ([slab a -> slab] [scopes ctx -> scopes])
        (let-view ([(stack ns) (vec-slice scopes)])
          (loop ([k : u64 scope])
            (when (and (> k 0) (<= k ns) (not resolved))
              (let* ([sc (slice-ref stack (- k 1))] [target (field sc target)])
                (when (and (not (span-is-null? target))
                           (or bare (span-ci-eq? sql n slab tbl target)))
                  (set! missing (unavailable? a sql n ctx (field sc schema) target col #f))
                  (set! resolved (or (not bare) (not missing))))
                (for-index ([i (zext u64 (field sc count))])
                  (unless resolved
                    (let* ([fi (ast-entry a from-items (+ (field sc start) (trunc i32 i)) (ast-from-item-empty))]
                           [name (field fi table-name)] [alias (field fi alias)])
                      (when (or bare (span-ci-eq? sql n slab tbl (if (span-is-null? alias) name alias)))
                        (set! missing (and (< (field fi subq) 0)
                                          (unavailable? a sql n ctx (field fi schema-name) name col #f)))
                        (set! resolved (or (not bare) (not missing)))))))
                (recur (field sc parent))))))))
    (when missing (perform NameError tbl col))))

;; TEMP views may reference any database, so only persistent views reach
;; this check. sqlite_temp_schema and sqlite_temp_master name temp even
;; when the SQL has no database qualifier.
(define-fn (check-source [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                         [ctx : (Ref Resolution)] [fi : (Ref AstFromItem)]) -> Unit
  #:effects (NameError)
  (let ([schema (field fi schema-name)] [table (field fi table-name)])
    (with-view ([slab a -> slab] [owner ctx -> owner])
      (when (and (not (span-is-null? schema)) (not (span-ci-eq-bytes? sql n slab schema owner)))
        (perform NameError (span-null) schema))
      (when (or (span-ci-eq-lit? sql n slab table "sqlite_temp_master")
                (span-ci-eq-lit? sql n slab table "sqlite_temp_schema"))
        (perform NameError (span-null) (span-null))))))

(define-fn (visit-list! [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                        [ctx : (Mut Resolution)] [scope : u64] [off : i32] [count : i32]) -> Unit
  #:effects (LacksColumn NameError)
  (for-index ([i (zext u64 count)])
    (visit-expr! a sql n ctx scope (ast-entry a expr-pool (+ off (trunc i32 i)) -1))))

(define-fn (visit-order! [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                         [ctx : (Mut Resolution)] [scope : u64] [off : i32] [count : i32]) -> Unit
  #:effects (LacksColumn NameError)
  (for-index ([i (zext u64 count)])
    (let ([it (ast-entry a order-items (+ off (trunc i32 i)) (ast-order-item-empty))])
      (visit-expr! a sql n ctx scope (field it expr)))))

(define-fn (visit-items! [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                         [ctx : (Mut Resolution)] [scope : u64] [off : i32] [count : i32]) -> Unit
  #:effects (LacksColumn NameError)
  (for-index ([i (zext u64 count)])
    (let ([it (ast-entry a sel-items (+ off (trunc i32 i)) (ast-select-item-empty))])
      (visit-expr! a sql n ctx scope (field it expr)))))

(define-fn (visit-rows! [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                        [ctx : (Mut Resolution)] [scope : u64] [off : i32] [count : i32]) -> Unit
  #:effects (LacksColumn NameError)
  (for-index ([i (zext u64 count)])
    (let ([r (ast-entry a row-spans (+ off (trunc i32 i)) (AstRowSpan 0 0))])
      (visit-list! a sql n ctx scope (field r expr-off) (field r expr-len)))))

(define-fn (visit-subquery! [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                            [ctx : (Mut Resolution)] [scope : u64] [idx : i32] [query : i32]) -> Unit
  #:effects (LacksColumn NameError)
  (let ([outer (field ctx subquery)])
    (set-field! ctx subquery idx)
    (visit-select! a sql n ctx scope query)
    (set-field! ctx subquery outer)))

(define-fn (visit-expr! [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                        [ctx : (Mut Resolution)] [scope : u64] [idx : i32]) -> Unit
  #:effects (LacksColumn NameError)
  (when (< idx 0) (return (void)))
  (let ([e (ast-entry a exprs idx (ast-expr-empty EXPR_LIT))])
    (when (= (field e kind) EXPR_COL)
      (unless (or (field ctx view) (alias-use! a sql n ctx scope idx e) (not (field ctx rowids)))
        (check-column a sql n ctx scope (field e tbl) (field e col)))
      (return (void)))
    (when (and (not (field ctx view)) (outer-aggregate! a sql n ctx scope idx e)) (return (void)))
    (when (field ctx view) (visit-subquery! a sql n ctx scope idx (field e subq)))
    (visit-expr! a sql n ctx scope (field e a))
    (visit-expr! a sql n ctx scope (field e b))
    (visit-expr! a sql n ctx scope (field e c))
    (visit-list! a sql n ctx scope (field e list-off) (field e list-len))
    (for-index ([i (zext u64 (field e n-whens))])
      (visit-expr! a sql n ctx scope (ast-entry a expr-pool (+ (field e whens-off) (trunc i32 i)) -1))
      (visit-expr! a sql n ctx scope (ast-entry a expr-pool (+ (field e thens-off) (trunc i32 i)) -1)))
    (unless (field ctx view) (visit-subquery! a sql n ctx scope idx (field e subq)))
    (when (>= (field e win) 0)
      (let ([w (ast-entry a windows (field e win) (ast-window-empty))])
        (visit-list! a sql n ctx scope (field w part-off) (field w n-part))
        (visit-order! a sql n ctx scope (field w order-off) (field w n-order))
        (when (field ctx view)
          (visit-expr! a sql n ctx scope (field w start-expr))
          (visit-expr! a sql n ctx scope (field w end-expr)))))))

(define-fn (bind-ctes! [ctx : (Mut Resolution)] [s : (Ref AstSelectStmt)]) -> Unit
  (with-view #:mut ([names ctx -> ctes])
    (for-index ([i (zext u64 (field s n-ctes))])
      (vec-push! names (+ (field s ctes-off) (trunc i32 i))))))

;; Bind all names before walking any CTE body so recursive references
;; shadow catalog tables. The outer query's FROM is visible only in
;; expression subqueries, never in sibling FROM items.
(define-fn (visit-ctes! [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                        [ctx : (Mut Resolution)] [parent : u64] [s : (Ref AstSelectStmt)]) -> Unit
  #:effects (LacksColumn NameError)
  (let ([off (field s ctes-off)] [count (zext u64 (field s n-ctes))])
    (bind-ctes! ctx s)
    (for-index ([i count])
      (let ([cte (ast-entry a ctes (+ off (trunc i32 i)) (ast-cte-empty))])
        (visit-select! a sql n ctx parent (field cte query))))))

(define-fn (push! [ctx : (Mut Resolution)] [sc : Scope]) -> u64
  (with-view #:mut ([scopes ctx -> scopes])
    (vec-push! scopes sc)
    (vec-len scopes)))

;; Aliases are visible in WHERE, GROUP BY and HAVING only.
(define-fn (show-aliases! [ctx : (Mut Resolution)] [scope : u64] [core : i32]) -> Unit
  (let ([sc (scope-at ctx scope)])
    (set-field! sc core core)
    (when (> scope 0)
      (with-view #:mut ([scopes ctx -> scopes]) (ignore (vec-set! scopes (- scope 1) sc))))))

(define-fn (visit-select! [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                          [ctx : (Mut Resolution)] [parent : u64] [idx : i32]) -> Unit
  #:effects (LacksColumn NameError)
  (when (< idx 0) (return (void)))
  (let ([s (ast-entry a selects idx (ast-select-stmt-empty))]
        [base (with-view ([names ctx -> ctes]) (vec-len names))]
        [key (field ctx key)]
        [mark (with-view ([stack ctx -> scopes]) (vec-len stack))])
    (visit-ctes! a sql n ctx parent s)
    (var [ctes : u64 (with-view ([names ctx -> ctes]) (vec-len names))])
    (var [first : u64 parent])
    (loop ([ci : i32 (field s core)])
      (when (>= ci 0)
        (let* ([c (ast-entry a select-cores ci (ast-select-core-empty))]
               [off (field c from-off)] [nf (field c n-from)]
               [sc (push! ctx (Scope parent (span-null) (span-null) off nf -1 ctes (field ctx subquery)))])
          (when (= ci (field s core)) (set! first sc))
          (for-index ([i (zext u64 nf)])
            (let ([fi (ast-entry a from-items (+ off (trunc i32 i)) (ast-from-item-empty))])
              (if (>= (field fi subq) 0)
                  (visit-select! a sql n ctx parent (field fi subq))
                  (when (field ctx view) (check-source a sql n ctx fi)))
              (visit-expr! a sql n ctx sc (field fi on-expr))))
          (visit-items! a sql n ctx sc (field c items-off) (field c n-items))
          (show-aliases! ctx sc ci)
          (visit-expr! a sql n ctx sc (field c where-expr))
          (for-index ([i (zext u64 (field c n-group))])
            (let ([term (ast-entry a expr-pool (+ (field c group-off) (trunc i32 i)) -1)])
              (set-field! ctx key term)
              (visit-expr! a sql n ctx sc term)))
          (visit-expr! a sql n ctx sc (field c having-expr))
          (show-aliases! ctx sc -1)
          (visit-rows! a sql n ctx parent (field c val-rows-off) (field c n-val-rows))
          (recur (field c next)))))
    (visit-order! a sql n ctx first (field s order-off) (field s n-order))
    (visit-expr! a sql n ctx parent (field s limit-expr))
    (visit-expr! a sql n ctx parent (field s offset-expr))
    (set-field! ctx key key)
    (with-view #:mut ([stack ctx -> scopes]) (vec-truncate! stack mark))
    (with-view #:mut ([names ctx -> ctes]) (vec-truncate! names base))))

(define-fn (visit-stmt! [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                        [ctx : (Mut Resolution)] [st : (Ref AstStmt)]) -> Unit
  #:effects (LacksColumn NameError)
  (let ([kind (field st kind)])
    (cond
      [(= kind STMT_SELECT) (visit-select! a sql n ctx 0 (field st select))]
      [(or (= kind STMT_INSERT) (= kind STMT_UPDATE) (= kind STMT_DELETE))
       (when (>= (field st with-ctes) 0)
         (let ([s (ast-entry a selects (field st with-ctes) (ast-select-stmt-empty))])
           (visit-ctes! a sql n ctx 0 s)))
       (let ([sc (push! ctx (Scope 0 (field st schema-name) (field st table-name) 0 0 -1 0 -1))])
         (when (= kind STMT_UPDATE)
           (for-index ([i (zext u64 (field st n-sets))])
             (let ([col (ast-entry a span-pool (+ (field st set-cols-off) (trunc i32 i)) (span-null))])
               (check-column a sql n ctx sc (span-null) col)))
           (visit-list! a sql n ctx sc (field st set-exprs-off) (field st n-sets)))
         (when (= kind STMT_INSERT)
           (visit-rows! a sql n ctx 0 (field st ins-rows-off) (field st n-ins-rows))
           (visit-select! a sql n ctx 0 (field st insert-select))
           (for-index ([i (zext u64 (field st n-upserts))])
             (let ([u (ast-entry a upserts (+ (field st upserts-off) (trunc i32 i)) (ast-upsert-empty))])
               (visit-expr! a sql n ctx sc (field u target-where))
               (visit-list! a sql n ctx sc (field u set-exprs-off) (field u n-sets))
               (visit-expr! a sql n ctx sc (field u update-where)))))
         (visit-expr! a sql n ctx sc (field st where-expr))
         (visit-items! a sql n ctx sc (field st ret-off) (field st n-ret)))]
      [(or (= kind STMT_EXPLAIN) (= kind STMT_EXPLAIN_QP))
       (when (>= (field st inner-stmt) 0)
         (set-field! ctx rowids #f)
         (let ([inner (ast-entry a stmts (field st inner-stmt) (ast-stmt-empty))])
           (visit-stmt! a sql n ctx inner)))]
      [else (void)])))

;; Items precede the clauses that name them, so replacing in order never
;; reaches a node that is itself replaced later.
(define-fn (replace-aliases! [a : (Mut SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                             [ctx : (Ref Resolution)]) -> Unit
  (with-view ([uses ctx -> aliases])
    (let-view ([(us count) (vec-slice uses)])
      (for-index ([i count])
        (let ([u (slice-ref us i)])
          (if (< (field u subquery) 0)
              (ast-replace-expr! sql n a (field u use) (field u item) (field u key))
              (ast-capture-expr! sql n a (field u use) (field u item) (field u subquery)))))
      (when (> count 0) (ast-refresh-aggregates! a)))))

;; Put the expression behind each alias in its place. For a public
;; statement also report a rowid that its table does not have.
(define-fn (sql-resolve! [a : (Mut SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                         [idx : i32] [public : bool] [err : (Mut (Slice u8 cap))] [cap : u64]) -> bool
  #:effects (LacksColumn)
  (let* ([st (ast-entry a stmts idx (ast-stmt-empty))]
         [rowids (and public (has-rowid? a sql n st))])
    (unless (or rowids (has-alias? a) (has-nested-aggregate? a)) (return #t))
    (handle
      (let ([ctx (resolution #f rowids (bytes-empty))])
        (visit-stmt! a sql n ctx st)
        (replace-aliases! a sql n ctx)
        #t)
      [(NameError table col)
       (when (> cap 0)
         (let ([msg (bytes-lit "no such column: ")])
           (with-view ([slab a -> slab])
             (unless (span-is-null? table)
               (span-append-to-bytes! msg sql n slab table)
               (bytes-push! msg 46))
             (span-append-to-bytes! msg sql n slab col))
           (let-view ([(s len) (bytes-slice msg)])
             (let ([k (min (- cap 1) len)])
               (slice-copy! err 0 s 0 k)
               (slice-set! err k 0)))))
       #f])))

(define-fn (sql-resolve-select! [a : (Mut SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                                [root : i32]) -> Unit
  #:effects (LacksColumn)
  (when (or (has-alias? a) (has-nested-aggregate? a))
    (handle
      (let ([ctx (resolution #f #f (bytes-empty))])
        (visit-select! a sql n ctx 0 root)
        (replace-aliases! a sql n ctx))
      [(NameError table col) (void)])))

;; Whether the parsed query certainly has no result column of this name.
(define-fn (sql-select-lacks? [sql : (Ref (Slice u8 n))] [n : u64]
                              [name : (Ref (Slice u8 m))] [m : u64]) -> bool
  #:effects (LacksColumn)
  (let* ([a (sql-ast-arena-new)] [root (sql-parse-select! sql n a)])
    (when (or (< root 0) (!= (field a err) 0)) (return #f))
    (let ([col (with-view #:mut ([slab a -> slab])
                 (let ([off (bytes-len slab)])
                   (bytes-append-slice! slab name m)
                   (span-slab off m)))]
          [ctx (resolution #f #f (bytes-empty))])
      (select-lacks? a sql n ctx root col 0))))

;; Report a NUL-terminated schema name, preserving the original spelling.
;; Invalid view bodies keep their parse diagnostic for the execution path.
(define-fn (sql-view-source! [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                             [root : i32] [schema : (Ref (Slice u8 m))] [m : u64]
                             [bad : (Mut Bytes)]) -> bool
  (when (or (< root 0) (!= (field a err) 0)) (return #t))
  (handle
    (let ([ctx (resolution #t #f (bytes-from-slice schema m))])
      (visit-select! a sql n ctx 0 root)
      #t)
    [(LacksColumn s t c e) #f]
    [(NameError qualifier name)
     (if (span-is-null? name)
         (mut-set! bad (bytes-lit "temp"))
         (with-view ([slab a -> slab])
           (span-append-to-bytes! bad sql n slab name)))
     (bytes-push! bad 0)
     #f]))
