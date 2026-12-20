#lang bedrock

;; Resolve implicit rowids and check persistent views for foreign schema
;; references on the parser arena. CTE and FROM scopes refer to indices
;; and spans. Only implicit rowids require a catalog lookup.
(require (for-syntax racket/base)
         bedrock/std/bytes-sugar bedrock/std/vec "../common/bytes.rkt" "../grammar/sql-parser-ast.rkt"
         (only-in "../grammar/sql-syntax.rkt" rowid-name-bit))
(provide NoImplicitRowid sql-check-rowids! sql-view-source!)

(define-effect (NoImplicitRowid [schema : (Ref Bytes)] [table : (Ref Bytes)]
                                [col : (Ref Bytes)]) -> bool #:call)
;; The first unresolved name ends the traversal. For views it is the
;; forbidden schema name, with a null span for the implicit temp schema.
(define-effect (NameError [qualifier : AstSpan] [name : AstSpan]) #:abort)

(define-struct Scope #:layout c
  [parent : u64] [schema : AstSpan] [target : AstSpan] [start : i32] [count : i32])
(define-struct Resolution #:layout c
  [scopes : (Vec Scope)] [ctes : (Vec AstSpan)] [view : bool] [owner : Bytes])

(define-fn (resolution [view : bool] [owner : Bytes]) -> Resolution
  (Resolution (vec-new #:types (Scope)) (vec-new #:types (AstSpan)) view owner))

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

(define-fn (name-bytes [sql : (Ref (Slice u8 n))] [n : u64]
                       [slab : (Ref Bytes)] [sp : AstSpan]) -> Bytes
  (let ([b (bytes-empty)])
    (unless (span-is-null? sp)
      (span-append-to-bytes! b sql n slab sp)
      (bytes-push! b 0))
    b))

(define-fn (unavailable? [sql : (Ref (Slice u8 n))] [n : u64] [slab : (Ref Bytes)]
                         [ctx : (Ref Resolution)] [schema : AstSpan] [table : AstSpan]
                         [col : AstSpan]) -> bool
  #:effects (NoImplicitRowid)
  (when (span-is-null? table) (return #f))
  (when (span-is-null? schema)
    (let ([visible (with-view ([ctes ctx -> ctes])
                     (let-view ([(names count) (vec-slice ctes)])
                       (loop ([i : u64 0])
                         (and (< i count)
                              (if (span-ci-eq? sql n slab (slice-ref names i) table)
                                  #t (recur (+! i 1)))))))])
      (when visible (return #f))))
  (let ([s (name-bytes sql n slab schema)] [t (name-bytes sql n slab table)]
        [c (name-bytes sql n slab col)])
    (perform NoImplicitRowid s t c)))

;; A qualifier picks the first matching source. For a bare name any
;; viable local source (including a subquery) defers to normal binding.
(define-fn (check-column [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                         [ctx : (Ref Resolution)] [scope : u64] [tbl : AstSpan] [col : AstSpan]) -> Unit
  #:effects (NoImplicitRowid NameError)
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
                  (set! missing (unavailable? sql n slab ctx (field sc schema) target col))
                  (set! resolved (or (not bare) (not missing))))
                (for-index ([i (zext u64 (field sc count))])
                  (unless resolved
                    (let* ([fi (ast-entry a from-items (+ (field sc start) (trunc i32 i)) (ast-from-item-empty))]
                           [name (field fi table-name)] [alias (field fi alias)])
                      (when (or bare (span-ci-eq? sql n slab tbl (if (span-is-null? alias) name alias)))
                        (set! missing (and (< (field fi subq) 0)
                                          (unavailable? sql n slab ctx (field fi schema-name) name col)))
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
  #:effects (NoImplicitRowid NameError)
  (for-index ([i (zext u64 count)])
    (visit-expr! a sql n ctx scope (ast-entry a expr-pool (+ off (trunc i32 i)) -1))))

(define-fn (visit-order! [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                         [ctx : (Mut Resolution)] [scope : u64] [off : i32] [count : i32]) -> Unit
  #:effects (NoImplicitRowid NameError)
  (for-index ([i (zext u64 count)])
    (let ([it (ast-entry a order-items (+ off (trunc i32 i)) (ast-order-item-empty))])
      (visit-expr! a sql n ctx scope (field it expr)))))

(define-fn (visit-items! [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                         [ctx : (Mut Resolution)] [scope : u64] [off : i32] [count : i32]) -> Unit
  #:effects (NoImplicitRowid NameError)
  (for-index ([i (zext u64 count)])
    (let ([it (ast-entry a sel-items (+ off (trunc i32 i)) (ast-select-item-empty))])
      (visit-expr! a sql n ctx scope (field it expr)))))

(define-fn (visit-rows! [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                        [ctx : (Mut Resolution)] [scope : u64] [off : i32] [count : i32]) -> Unit
  #:effects (NoImplicitRowid NameError)
  (for-index ([i (zext u64 count)])
    (let ([r (ast-entry a row-spans (+ off (trunc i32 i)) (AstRowSpan 0 0))])
      (visit-list! a sql n ctx scope (field r expr-off) (field r expr-len)))))

(define-fn (visit-expr! [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                        [ctx : (Mut Resolution)] [scope : u64] [idx : i32]) -> Unit
  #:effects (NoImplicitRowid NameError)
  (when (< idx 0) (return (void)))
  (let ([e (ast-entry a exprs idx (ast-expr-empty EXPR_LIT))])
    (when (= (field e kind) EXPR_COL)
      (unless (field ctx view)
        (check-column a sql n ctx scope (field e tbl) (field e col)))
      (return (void)))
    (when (and (field ctx view) (>= (field e subq) 0))
      (visit-select! a sql n ctx scope (field e subq)))
    (visit-expr! a sql n ctx scope (field e a))
    (visit-expr! a sql n ctx scope (field e b))
    (visit-expr! a sql n ctx scope (field e c))
    (visit-list! a sql n ctx scope (field e list-off) (field e list-len))
    (for-index ([i (zext u64 (field e n-whens))])
      (visit-expr! a sql n ctx scope (ast-entry a expr-pool (+ (field e whens-off) (trunc i32 i)) -1))
      (visit-expr! a sql n ctx scope (ast-entry a expr-pool (+ (field e thens-off) (trunc i32 i)) -1)))
    (when (and (not (field ctx view)) (>= (field e subq) 0))
      (visit-select! a sql n ctx scope (field e subq)))
    (when (>= (field e win) 0)
      (let ([w (ast-entry a windows (field e win) (ast-window-empty))])
        (visit-list! a sql n ctx scope (field w part-off) (field w n-part))
        (visit-order! a sql n ctx scope (field w order-off) (field w n-order))
        (when (field ctx view)
          (visit-expr! a sql n ctx scope (field w start-expr))
          (visit-expr! a sql n ctx scope (field w end-expr)))))))

;; Bind all names before walking any CTE body so recursive references
;; shadow catalog tables. The outer query's FROM is visible only in
;; expression subqueries, never in sibling FROM items.
(define-fn (visit-ctes! [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                        [ctx : (Mut Resolution)] [parent : u64] [s : (Ref AstSelectStmt)]) -> Unit
  #:effects (NoImplicitRowid NameError)
  (let ([off (field s ctes-off)] [count (zext u64 (field s n-ctes))])
    (with-view #:mut ([names ctx -> ctes])
      (for-index ([i count])
        (let ([cte (ast-entry a ctes (+ off (trunc i32 i)) (ast-cte-empty))])
          (vec-push! names (field cte name)))))
    (for-index ([i count])
      (let ([cte (ast-entry a ctes (+ off (trunc i32 i)) (ast-cte-empty))])
        (visit-select! a sql n ctx parent (field cte query))))))

(define-fn (push! [ctx : (Mut Resolution)] [sc : Scope]) -> u64
  (with-view #:mut ([scopes ctx -> scopes])
    (vec-push! scopes sc)
    (vec-len scopes)))

(define-fn (visit-select! [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                          [ctx : (Mut Resolution)] [parent : u64] [idx : i32]) -> Unit
  #:effects (NoImplicitRowid NameError)
  (when (< idx 0) (return (void)))
  (let ([s (ast-entry a selects idx (ast-select-stmt-empty))]
        [base (with-view ([names ctx -> ctes]) (vec-len names))]
        [mark (with-view ([stack ctx -> scopes]) (vec-len stack))])
    (visit-ctes! a sql n ctx parent s)
    (var [first : u64 parent])
    (loop ([ci : i32 (field s core)])
      (when (>= ci 0)
        (let* ([c (ast-entry a select-cores ci (ast-select-core-empty))]
               [off (field c from-off)] [nf (field c n-from)]
               [sc (push! ctx (Scope parent (span-null) (span-null) off nf))])
          (when (= ci (field s core)) (set! first sc))
          (for-index ([i (zext u64 nf)])
            (let ([fi (ast-entry a from-items (+ off (trunc i32 i)) (ast-from-item-empty))])
              (if (>= (field fi subq) 0)
                  (visit-select! a sql n ctx parent (field fi subq))
                  (when (field ctx view) (check-source a sql n ctx fi)))
              (visit-expr! a sql n ctx sc (field fi on-expr))))
          (visit-items! a sql n ctx sc (field c items-off) (field c n-items))
          (visit-expr! a sql n ctx sc (field c where-expr))
          (visit-list! a sql n ctx sc (field c group-off) (field c n-group))
          (visit-expr! a sql n ctx sc (field c having-expr))
          (visit-rows! a sql n ctx parent (field c val-rows-off) (field c n-val-rows))
          (recur (field c next)))))
    (visit-order! a sql n ctx first (field s order-off) (field s n-order))
    (visit-expr! a sql n ctx parent (field s limit-expr))
    (visit-expr! a sql n ctx parent (field s offset-expr))
    (with-view #:mut ([stack ctx -> scopes]) (vec-truncate! stack mark))
    (with-view #:mut ([names ctx -> ctes]) (vec-truncate! names base))))

(define-fn (visit-stmt! [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                        [ctx : (Mut Resolution)] [st : (Ref AstStmt)]) -> Unit
  #:effects (NoImplicitRowid NameError)
  (let ([kind (field st kind)])
    (cond
      [(= kind STMT_SELECT) (visit-select! a sql n ctx 0 (field st select))]
      [(or (= kind STMT_INSERT) (= kind STMT_UPDATE) (= kind STMT_DELETE))
       (when (>= (field st with-ctes) 0)
         (let ([s (ast-entry a selects (field st with-ctes) (ast-select-stmt-empty))])
           (visit-ctes! a sql n ctx 0 s)))
       (let ([sc (push! ctx (Scope 0 (field st schema-name) (field st table-name) 0 0))])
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
      [else (void)])))

(define-fn (sql-check-rowids! [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                              [idx : i32] [err : (Mut (Slice u8 cap))] [cap : u64]) -> bool
  #:effects (NoImplicitRowid)
  (let ([st (ast-entry a stmts idx (ast-stmt-empty))])
    (unless (has-rowid? a sql n st) (return #t))
    (handle
      (let ([ctx (resolution #f (bytes-empty))])
        (visit-stmt! a sql n ctx st)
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

;; Report a NUL-terminated schema name, preserving the original spelling.
;; Invalid view bodies keep their parse diagnostic for the execution path.
(define-fn (sql-view-source! [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                             [root : i32] [schema : (Ref (Slice u8 m))] [m : u64]
                             [bad : (Mut Bytes)]) -> bool
  (when (or (< root 0) (!= (field a err) 0)) (return #t))
  (handle
    (let ([ctx (resolution #t (bytes-from-slice schema m))])
      (visit-select! a sql n ctx 0 root)
      #t)
    [(NoImplicitRowid s t c) #f]
    [(NameError qualifier name)
     (if (span-is-null? name)
         (mut-set! bad (bytes-lit "temp"))
         (with-view ([slab a -> slab])
           (span-append-to-bytes! bad sql n slab name)))
     (bytes-push! bad 0)
     #f]))
