#lang bedrock

;; The catalog owns default values and expression trees. Nothing in a
;; table, including generated expressions, refers back to the parser arena.
(require bedrock/std/vec bedrock/std/optional-box "../common/bytes.rkt" "../grammar/sql-parser-ast.rkt" "sql-catalog.rkt"
         (only-in "sql-tree.rkt" SqlExpr sql-expression)
         (only-in "sql-results.rkt" SqlResultCell sql-null-cell sql-number-cell sql-result-buffer)
         (only-in "../common/sql-cell.rkt" sql-cell-clone)
         (only-in "sql-eval.rkt" sql-cast)
         (only-in "../runtime/volcano-expr.rkt" BvCell bv-num-of bv-apply-numeric))
(provide SqlTable SqlCheck SqlField SqlForeignKey sql-table sql-table-column sql-field-dynamic-default?
         sql-table-has-trigger? sql-table-triggers!
         sql-table-set-col-enum! sql-table-set-col-default!)

(define-struct SqlField #:layout c
  [name : Bytes] [type-name : Bytes] [default-sql : Bytes] [custom-name : Bytes]
  [enum-type-name : Bytes]
  [default-val : SqlResultCell]
  [default-expr : (OptionalBox SqlExpr)] [gen-expr : (OptionalBox SqlExpr)]
  [affinity : u8] [collation : u8] [strict-type : u8] [gen-kind : u8]
  [rich-type : u8] [elem-rich-type : u8] [enum-type-id : u32]
  [is-pk : bool] [is-int-pk : bool] [autoincrement : bool]
  [not-null : bool] [is-unique : bool] [has-default : bool])

(define-struct SqlForeignKey #:layout c
  [n-cols : i32] [child-cols : (Array i32 16)]
  [parent-table : Bytes] [parent-lower : Bytes] [parent-cols : (Vec Bytes)]
  [on-delete : i32] [on-update : i32] [deferrable : bool] [initially-deferred : bool])

;; Scalar checks are shared by all users of the catalog snapshot. The
;; legacy evaluator mutates nested SELECT plans and interprets parameter
;; positions relative to each CHECK. Keep private source for these cases.
(define-struct SqlCheck #:layout c
  [expr : (OptionalBox SqlExpr)] [source : Bytes])

(define-struct SqlTable #:layout c
  [name : Bytes] [lower-name : Bytes] [sql : Bytes]
  [cols : (Vec SqlField)] [checks : (Vec SqlCheck)] [fks : (Vec SqlForeignKey)]
  [layout : AstTableSchema] [has-custom : bool] [has-rich-cols : bool])

(define-fn (sql-field-dynamic-default? [c : (Ref SqlField)]) -> bool
  (with-view ([e c -> default-expr]) (not (box-empty? e))))

(define-fn (sql-default [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                        [c : (Ref AstColDef)]) -> SqlResultCell
  (let ([t (field c const-lit-type)] [i (field c const-ival)] [f (field c const-fval)]
        [aff (field c affinity)] [flags (field c flags)]
        [sub : u8 (if (!= (bitand (field c flags) COL_FLAG_CONST_BOOL) 0) 66 0)])
    (cond
      [(or (= (bitand flags COL_FLAG_HAS_DEFAULT) 0) (= (bitand flags COL_FLAG_HAS_CONST_DEFAULT) 0)
           (= t SQLITE_NULL) (and (= t SQLITE_FLOAT) (f-nan? f)))
       (sql-null-cell)]
      [(and (= aff AFF_TEXT) (or (= t SQLITE_INTEGER) (= t SQLITE_FLOAT)))
       (sql-cast AFF_TEXT (sql-number-cell (BvCell t 0 sub 0 (bv-num-of t i f) 0 0)))]
      [else
       (let ([b (bytes-empty)])
         (when (or (= t SQLITE_TEXT) (= t SQLITE_BLOB))
           (with-view ([slab a -> slab])
             (span-append-to-bytes! b sql n slab (field c const-span))))
         (let ([v (let-view ([(s m) (bytes-slice b)])
                    (let ([cell (BvCell t 0 sub 0 (bv-num-of t i f) 0 m)])
                      (if (or (= t SQLITE_BLOB) (= aff AFF_BLOB) (= aff AFF_TEXT))
                          cell (bv-apply-numeric cell aff s m))))])
           (if (or (= (field v tag) SQLITE_BLOB) (= (field v tag) SQLITE_TEXT))
               (sql-result-buffer (field v tag) 0 (replace-field! b data (vec-new #:types (u8))))
               (sql-number-cell v))))])))

(define-fn (table-field [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                        [c : (Ref AstColDef)]) -> SqlField
  (let ([flags (field c flags)])
    (SqlField (schema-name a sql n (field c name)) (schema-name a sql n (field c type-name))
              (schema-text a sql n (field c default-sql)) (schema-text a sql n (field c custom-name))
              (bytes-empty)
              (sql-default a sql n c)
              (if (or (= (bitand flags COL_FLAG_HAS_DEFAULT) 0)
                      (!= (bitand flags COL_FLAG_HAS_CONST_DEFAULT) 0))
                  (box-empty #:types (SqlExpr))
                  (sql-expression a sql n (field c default-expr)))
              (sql-expression a sql n (field c gen-expr))
              (field c affinity) (field c collation) (field c strict-type)
              (field c gen-kind) (field c rich-type) (field c elem-rich-type) 0
              (!= (bitand flags COL_FLAG_IS_PK) 0)
              (!= (bitand flags COL_FLAG_IS_INT_PK) 0) (!= (bitand flags COL_FLAG_AUTOINCREMENT) 0)
              (!= (bitand flags COL_FLAG_NOT_NULL) 0) (!= (bitand flags COL_FLAG_IS_UNIQUE) 0)
              (!= (bitand flags COL_FLAG_HAS_DEFAULT) 0))))

(define-fn (table-fk [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                     [f : (Ref AstFkDef)]) -> SqlForeignKey
  (let* ([name (schema-name a sql n (field f parent-table))]
         [lower (bytes-lower name)]
         [cols (schema-columns a sql n (field f parent-cols-off) (field f n-parent-cols))]
         [defer (field f defer-flags)])
    (SqlForeignKey (field f n-cols) (field f child-cols) name lower cols
                   (field f on-delete) (field f on-update)
                   (!= (bitand defer 1) 0) (!= (bitand defer 2) 0))))

(define-fn (table-check [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]
                         [id : i32]) -> SqlCheck
  (let ([e (ast-entry a exprs id (ast-expr-empty 0))])
    (if (or (field (field e facts) subquery)
            (with-view ([names a -> param-names]) (> (vec-len names) 0)))
        (SqlCheck (box-empty #:types (SqlExpr)) (schema-text a sql n (field e raw-sql)))
        (SqlCheck (sql-expression a sql n id) (bytes-empty)))))

(define-fn (sql-table [a : (Ref SqlAstArena)] [sql : (Ref (Slice u8 n))] [n : u64]) -> SqlTable
  (let* ([layout (field a tbl-schema)]
         [name (schema-name a sql n (field layout name))]
         [lower (bytes-lower name)]
         [source (bytes-from-slice sql n)]
         [cols (vec-with-cap #:types (SqlField) (zext u64 (field layout ncols)))]
         [checks (vec-with-cap #:types (SqlCheck) (zext u64 (field layout n-checks)))]
         [fks (vec-with-cap #:types (SqlForeignKey) (zext u64 (field layout n-fks)))])
    (var [custom? : bool #f])
    (var [rich? : bool #f])
    (bytes-push! source 0)
    (loop ([i : i32 0])
      (when (< i (field layout ncols))
        (let ([c (ast-entry a col-defs i (ast-col-def-empty))])
          (when (= (field c collation) COLL_CUSTOM_UNRESOLVED) (set! custom? #t))
          (when (!= (field c rich-type) RICH_NONE) (set! rich? #t))
          (vec-push! cols (table-field a sql n c)))
        (recur (+ i 1))))
    (loop ([i : i32 0])
      (when (< i (field layout n-checks))
        (let ([id (ast-entry a expr-pool (+ (field layout checks-off) i) -1)])
          (vec-push! checks (table-check a sql n id)))
        (recur (+ i 1))))
    (loop ([i : i32 0])
      (when (< i (field layout n-fks))
        (let ([f (ast-entry a fk-defs i (ast-fk-def-empty))])
          (vec-push! fks (table-fk a sql n f)))
        (recur (+ i 1))))
    (SqlTable name lower source cols checks fks layout custom? rich?)))

;; Safe mutators used during pre-publication enum binding (`table-meta-bind-enums`).
(define-fn (sql-table-set-col-enum! [t : (Mut SqlTable)] [ci : u64]
                                    [rich : u8] [elem-rich : u8] [strict : u8] [aff : u8]
                                    [type-id : u32] [ename : (Ref (Slice u8 elen))] [elen : u64]) -> Unit
  (with-view #:mut ([cols t -> cols])
    (let-view #:mut ([(cs n) (vec-mut-slice cols)])
      (when (< ci n)
        (let-view #:mut ([c (slice-at cs ci)])
          (set-field! c rich-type rich)
          (set-field! c elem-rich-type elem-rich)
          (set-field! c strict-type strict)
          (set-field! c affinity aff)
          (set-field! c enum-type-id type-id)
          (if (> elen 0)
              (let ([b (bytes-from-slice ename elen)])
                (bytes-push! b 0)
                (set-field! c enum-type-name b))
              (set-field! c enum-type-name (bytes-empty)))))))
  (when (!= rich RICH_NONE)
    (set-field! t has-rich-cols #t)))

(define-fn (sql-table-set-col-default! [t : (Mut SqlTable)] [ci : u64]
                                       [val : (Ref SqlResultCell)]) -> Unit
  (with-view #:mut ([cols t -> cols])
    (let-view #:mut ([(cs n) (vec-mut-slice cols)])
      (when (< ci n)
        (let-view #:mut ([c (slice-at cs ci)])
          (set-field! c default-val (sql-cell-clone val)))))))

(define-fn (sql-table-column [t : (Ref SqlTable)] [s : (Ref (Slice u8 n))] [n : u64]) -> i32
  (with-view ([cols t -> cols])
    (let ([len (vec-len cols)])
      (loop ([i : u64 0])
        (cond
          [(>= i len) -1]
          [(vec-with-ref cols i
             (lambda (c) (with-view ([name c -> name]) (schema-identifier=? name s n))) #f)
           (trunc i32 i)]
          [else (recur (+ i 1))])))))

(define-fn (trigger-applies? [t : (Ref SqlTable)] [x : (Ref SqlDefinition)] [event : i32]) -> bool
  (and (= (field x event) event)
       (with-view ([name t -> name] [target x -> tbl-name]) (= (bytes-cmp-nocase name target) 0))))

(define-fn (sql-table-has-trigger? [t : (Ref SqlTable)] [d : (Ref SqlDefinitions)]
                                   [event : i32]) -> bool
  (let ([count (sql-definitions-count d)])
    (loop ([i : i32 0])
      (cond
        [(>= i count) #f]
        [(sql-definition-at d i (lambda (x) (trigger-applies? t x event)) #f) #t]
        [else (recur (+ i 1))]))))

(define-fn (updated-column? [t : (Ref SqlTable)] [name : (Ref Bytes)] [mask : u64]) -> bool
  (let-view ([(s n) (bytes-slice name)])
    (and (> n 0)
         (let-view ([id (sub-slice s 0 (- n 1))])
           (let ([ci (zext u64 (sql-table-column t id (- n 1)))])
             (and (< ci 64) (!= (bitand mask (shl 1 ci)) 0)))))))

(define-fn (updated? [t : (Ref SqlTable)] [x : (Ref SqlDefinition)] [mask : u64]) -> bool
  (with-view ([names x -> columns])
    (let ([n (vec-len names)])
      (or (= n 0)
          (loop ([i : u64 0])
            (cond
              [(>= i n) #f]
              [(vec-with-ref names i (lambda (name) (updated-column? t name mask)) #f) #t]
              [else (recur (+ i 1))]))))))

;; Retain each matching definition until the entire firing sequence has
;; finished, including nested statements. Append temporary triggers after
;; persistent ones so that reverse traversal runs the temporary ones first.
(define-fn (sql-table-triggers! [out : (Mut SqlDefinitions)] [t : (Ref SqlTable)]
                                [d : (Ref SqlDefinitions)] [timing : i32] [event : i32]
                                [mask : u64]) -> Unit
  (with-view #:mut ([matched out -> entries])
    (with-view ([stored d -> entries])
      (let-view ([(refs n) (vec-slice stored)])
        (loop ([i : u64 0])
          (when (< i n)
            (let-view ([entry (slice-at refs i)] [x (shared-deref entry)])
              (when (and (= (field x timing) timing) (trigger-applies? t x event)
                         (or (!= event TRIG_UPDATE) (updated? t x mask)))
                (vec-push! matched (shared-clone entry))))
            (recur (+ i 1))))))))
