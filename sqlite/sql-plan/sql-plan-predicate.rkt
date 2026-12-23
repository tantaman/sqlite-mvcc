#lang bedrock

;; A scan sees the statement's immutable syntax and bound parameters for
;; the duration of planning. The caller evaluates only non-leaf scalar
;; expressions, which may use the enclosing scope and statement caches.
(require bedrock/std/vec bedrock/std/optional-box bedrock/std/cstring "../common/bytes.rkt"
         "../sql-core/sql-tree.rkt" "../sql-core/sql-plan-expr.rkt" "../grammar/sql-parser-ast.rkt"
         (only-in "../sql-core/sql-table.rkt" SqlTable)
         (only-in "../sql-core/sql-results.rkt" SqlResultCell)
         (only-in "../runtime/sql-rows.rkt" sql-copy-cell!)
         (only-in "../sql-core/sql-collation.rkt" SqlCollations sql-field-collation)
         (only-in "sql-plan-source.rkt" SqlOperand SourceOuterType)
         (only-in "../grammar/sql-parser-ddl.rkt" compute-affinity-span)
         (only-in "../grammar/sql-lexer-safe.rkt" TOK_MINUS)
         (only-in "../runtime/volcano-expr.rkt" BvCell BvNum bv-apply-numeric bv-tag-needs-conv?
                  bv-cell-text bv-aff-is-num?))

(provide SqlPredicates PredicateId PrimaryInteger BoundValue SqlBoundColumn
         sql-predicate-mask sql-primary-column? sql-integer-leaf! sql-null-leaf?
         sql-integer-bound! sql-bound-column! sql-rich-column?
         sql-bound-scalar! sql-bound-value! sql-bound-cell! sql-bound-affinity sql-constant-affinity
         sql-scan-column sql-scan-operand sql-stable-bound?)

(define-struct SqlPredicates #:layout c
  [terms : (BoxedSlice (OptionalBox SqlExpr))] [params : (BoxedSlice SqlResultCell)]
  [label : CString] [registry : (OptionalBox SqlCollations)])

;; A filtered subset is numbered densely by the range builder. Resolve
;; its source ordinal before lending an expression to the evaluator.
(define-effect (PredicateId [i : i32]) -> i32 #:call)
(define-effect (PrimaryInteger [e : (Ref SqlExpr)] [out : (Mut i64)]) -> bool #:call)
(define-effect (BoundValue [e : (Ref SqlExpr)] [aff : u8]
                           [slab : (Mut Bytes)] [out : (Mut BvCell)]) -> i32 #:call)

(define-fn (sql-predicate-mask [p : (Ref SqlPredicates)] [tm : (Ref SqlTable)] [pred : i32]) -> u64
  #:effects (PlanHoisted)
  (with-view ([terms p -> terms] [label p -> label])
    (let-view ([(xs n) (boxed-slice-view terms)])
      (let ([i (zext u64 pred)])
        (if (>= i n) #xffffffffffffffff
            (let-view ([slot (slice-at xs i)] [(es count) (optional-box-view slot)])
              (var [mask : u64 0])
              (if (or (= count 0) (let-view ([e (slice-at es 0)]) (sql-expression-mask! tm label e mask)))
                  mask #xffffffffffffffff)))))))

(define-fn (sql-primary-column? [tm : (Ref SqlTable)] [label : (Ref CString)] [e : (Ref SqlExpr)]) -> bool
  (unless (sql-column? e) (return #f))
  (let ([ci (sql-column-index tm label e)])
    (if (>= ci 0) (= ci (field (field tm layout) int-pk-col))
        (and (= ci -1) (= (field (field tm layout) without-rowid) 0) (sql-rowid-name? e)))))

(define-fn (sql-integer-leaf! [p : (Ref SqlPredicates)] [e : (Ref SqlExpr)] [out : (Mut i64)]) -> bool
  (let ([kind (field e kind)])
    (cond
      [(sql-integer? e) (mut-set! out (field (field e lit) i)) #t]
      [(= kind EXPR_PARAM)
       (with-view ([params p -> params])
         (let-view ([(args n) (boxed-slice-view params)])
           (let ([i (zext u64 (field e param-idx))])
             (and (> i 0) (<= i n)
                  (let-view ([value (slice-at args (- i 1))])
                    (and (= (field value tag) SQLITE_INTEGER)
                         (begin (mut-set! out (field value i)) #t)))))))]
      [(and (= kind EXPR_UNARY) (= (field e op) TOK_MINUS))
       (let-view ([a (field e a)] [(xs n) (optional-box-view a)])
         (and (> n 0)
              (let-view ([child (slice-at xs 0)])
                (let ([v (field (field child lit) i)])
                  (and (sql-integer? child) (!= v -9223372036854775808)
                       (begin (mut-set! out (- 0 v)) #t))))))]
      [else #f])))

(define-fn (sql-null-leaf? [p : (Ref SqlPredicates)] [e : (Ref SqlExpr)]) -> bool
  (let ([kind (field e kind)])
    (cond
      [(= kind EXPR_LIT) (= (field (field e lit) tag) SQLITE_NULL)]
      [(= kind EXPR_PARAM)
       (with-view ([params p -> params])
         (let-view ([(args n) (boxed-slice-view params)])
           (let ([i (zext u64 (field e param-idx))])
             (and (> i 0) (<= i n)
                  (let-view ([value (slice-at args (- i 1))])
                    (= (field value tag) SQLITE_NULL))))))]
      [else #f])))

;; Only integer literals and bindings qualify. Converting a REAL or a
;; numeric string here would incorrectly eliminate the residual test.
(define-fn (sql-integer-bound! [p : (Ref SqlPredicates)] [tm : (Ref SqlTable)]
                               [e : (Ref SqlExpr)] [out : (Mut i64)]) -> bool
  #:effects (PrimaryInteger)
  (when (sql-integer-leaf! p e out) (return #t))
  (let ([kind (field e kind)])
    (cond
      [(or (= kind EXPR_SUBQ)
           (and (sql-column? e)
                (with-view ([label p -> label]) (not (sql-inner-column? tm label e)))))
       (perform PrimaryInteger e out)]
      [else #f])))

(define-struct SqlBoundColumn
  [column : i32] [index-coll : u8] [lhs : bool] [explicit : bool] [coll : u8])

(define-fn (explicit [p : (Ref SqlPredicates)] [e : (Ref SqlExpr)]) -> u8
  (let-view ([r (field p registry)] [(rs count) (optional-box-view r)])
    (if (> count 0) (let-view ([registry (slice-at rs 0)]) (sql-explicit-collation registry e))
        (field e collation))))

(define-fn (is-column? [tm : (Ref SqlTable)] [label : (Ref CString)] [e : (Ref SqlExpr)]
                       [ci : i32] [allow : bool]) -> bool
  (if (and allow (= (field e kind) EXPR_COLLATE))
      (let-view ([a (field e a)] [(xs n) (optional-box-view a)])
        (and (> n 0) (let-view ([child (slice-at xs 0)]) (is-column? tm label child ci #t))))
      (and (>= ci 0) (sql-column? e) (= (sql-column-index tm label e) ci))))

;; Only ordinary index intervals accept explicit COLLATE on the column.
;; The outermost wrapper supplies its collation.
(define-fn (sql-bound-column! [p : (Ref SqlPredicates)] [tm : (Ref SqlTable)]
                              [slot : (Ref (OptionalBox SqlExpr))] [allow : bool]
                              [key : (Mut SqlBoundColumn)]) -> bool
  (let-view ([(xs n) (optional-box-view slot)])
    (and (> n 0)
         (let-view ([e (slice-at xs 0)] [label (field p label)])
           (and (is-column? tm label e (field key column) allow)
                (begin
                  (when (= (field e kind) EXPR_COLLATE)
                    (set-field! key explicit #t)
                    (set-field! key coll (explicit p e)))
                  #t))))))

;; Return -1 for a comparison that cannot use this index, zero for
;; unchanged operands, or the affinity to apply to the constant. Explicit
;; collations take precedence and the left operand wins ties.
(define-fn (sql-bound-affinity [idx : u8] [lhs : bool] [explicit : bool] [coll : u8]
                               [declared : u8] [other : u8] [strength : i32]
                               [aff : u8] [rhs : u8]) -> i32
  (let ([comparison (cond [(and lhs explicit) coll] [(>= strength 2) other]
                          [explicit coll] [(and (not lhs) (>= strength 1)) other]
                          [else declared])])
    (cond [(!= comparison idx) -1]
          [(bv-aff-is-num? rhs) (if (bv-aff-is-num? aff) 0 -1)]
          [(or (bv-aff-is-num? aff) (and (= aff AFF_TEXT) (= rhs AFF_NONE))) (zext i32 aff)]
          [else 0])))

(define-fn (comparison-affinity [aff : u8]) -> u8 #:inline always
  (if (= aff AFF_REAL) AFF_NUMERIC aff))

(define-fn (outer-type [e : (Ref SqlExpr)]) -> SqlOperand
  #:effects (SourceOuterType)
  (let ([op (SqlOperand AFF_NONE COLL_BINARY 0)])
    (perform SourceOuterType e op)
    op))

(define-fn (sql-scan-operand [p : (Ref SqlPredicates)] [e : (Ref SqlExpr)]) -> SqlOperand
  #:effects (SourceOuterType)
  (cond
    [(= (field e kind) EXPR_COLLATE)
     (let-view ([a (field e a)] [(xs count) (optional-box-view a)])
       (let ([aff (if (> count 0)
                      (let-view ([child (slice-at xs 0)]) (field (sql-scan-operand p child) affinity))
                      AFF_NONE)])
         (SqlOperand aff (explicit p e) 2)))]
    [(sql-keeps-collation? e)
     (let-view ([a (field e a)] [(xs count) (optional-box-view a)])
       (let ([inner (if (> count 0) (let-view ([child (slice-at xs 0)]) (sql-scan-operand p child))
                        (SqlOperand AFF_NONE COLL_BINARY 0))]
             [aff (if (= (field e kind) EXPR_CAST)
                      (with-view ([name e -> col])
                        (let-view ([(s len) (cstring-view name)])
                          (compute-affinity-span s len (bytes-empty) (span-sql 0 len))))
                      AFF_NONE)])
         (SqlOperand aff (field inner collation) (field inner strength))))]
    [(sql-column? e) (outer-type e)]
    [(= (field e kind) EXPR_SUBQ) (SqlOperand (field e subq-affinity) COLL_BINARY 0)]
    [else (SqlOperand AFF_NONE COLL_BINARY 0)]))

(define-fn (sql-scan-column [p : (Ref SqlPredicates)] [tm : (Ref SqlTable)] [ci : i32]) -> SqlOperand
  (with-view ([cols tm -> cols] [r p -> registry])
    (vec-with-ref cols (zext u64 ci)
      (lambda (f)
        (let ([coll (let-view ([(rs count) (optional-box-view r)])
                      (if (> count 0)
                          (let-view ([registry (slice-at rs 0)]) (sql-field-collation registry f))
                          (field f collation)))])
          (SqlOperand (comparison-affinity (field f affinity)) coll 1)))
      (SqlOperand AFF_NONE COLL_BINARY 0))))

(define-fn (sql-stable-bound? [p : (Ref SqlPredicates)] [tm : (Ref SqlTable)] [e : (Ref SqlExpr)]) -> bool
  #:effects (PlanHoisted SourceOuterType)
  (with-view ([label p -> label])
    (handle (sql-scan-constant? tm label e)
      [(PlanOuter child) (> (field (outer-type child) strength) 0)])))

(define-fn (sql-constant-affinity [p : (Ref SqlPredicates)] [tm : (Ref SqlTable)]
                                  [e : (Ref SqlExpr)] [key : (Ref SqlBoundColumn)]) -> i32
  #:effects (PlanHoisted SourceOuterType)
  (unless (sql-stable-bound? p tm e) (return -1))
  (let ([rhs (sql-scan-operand p e)] [col (sql-scan-column p tm (field key column))])
    (if (= (field col strength) 0) -1
        (sql-bound-affinity (field key index-coll) (field key lhs) (field key explicit)
                            (field key coll) (field col collation) (field rhs collation) (field rhs strength)
                            (field col affinity) (comparison-affinity (field rhs affinity))))))

(define-fn (sql-rich-column? [tm : (Ref SqlTable)] [ci : i32]) -> bool
  (and (>= ci 0)
       (with-view ([cols tm -> cols])
         (vec-with-ref cols (zext u64 ci)
           (lambda (f) (!= (field f rich-type) RICH_NONE))
           #f))))

;; Write converted values directly to the bounds slab. Integer and REAL
;; operands keep their original tags unless a text comparison needs them.
(define-fn (sql-bound-cell! [v : (Ref SqlResultCell)] [aff : u8] [slab : (Mut Bytes)]
                            [out : (Mut BvCell)]) -> i32
  (let ([tag (field v tag)] [sub (field v subtype)] [i (field v i)] [f (field v f)])
    (when (= tag SQLITE_NULL) (return -1))
    (with-view ([data v -> data])
      (let-view ([(s n) (boxed-slice-view data)])
        (mut-set! out
          (cond
            [(not (bv-tag-needs-conv? tag aff))
              (let ([c (sql-copy-cell! slab tag i f s n)])
                (BvCell (field c tag) (field c slab-id) sub 0
                        (if (and (= tag SQLITE_TEXT) (= sub 69)) (BvNum #:ival i) (field c num))
                        (field c off) (field c len)))]
            [(= aff AFF_TEXT)
             (let* ([off (bytes-len slab)] [len (if (= tag SQLITE_INTEGER)
                                                    (bytes-append-i64-text-nul! slab i)
                                                    (bytes-append-real-text-nul! slab f #t))])
               (bv-cell-text 0 off len))]
            [else
             (let ([num (bv-apply-numeric (bv-cell-text 0 0 n) aff s n)])
               (sql-copy-cell! slab (field num tag) (field num ival) (field num fval) s n))]))))
    1))

(define-fn (sql-bound-scalar! [p : (Ref SqlPredicates)] [e : (Ref SqlExpr)] [aff : u8]
                              [slab : (Mut Bytes)] [out : (Mut BvCell)]) -> i32
  #:effects (BoundValue)
  (cond
    [(= (field e kind) EXPR_LIT)
     (with-view ([v e -> lit]) (sql-bound-cell! v aff slab out))]
    [(= (field e kind) EXPR_PARAM)
     (let-view ([params (field p params)] [(args n) (boxed-slice-view params)])
       (let ([i (zext u64 (field e param-idx))])
         (if (and (> i 0) (<= i n))
             (let-view ([v (slice-at args (- i 1))]) (sql-bound-cell! v aff slab out)) -1)))]
    [else (perform BoundValue e aff slab out)]))

(define-view (scalar-slot [e : (Ref SqlExpr)] [lhs : bool] [upper : bool])
  -> [slot : (Ref (OptionalBox SqlExpr))]
  (with-view ([a e -> a] [b e -> b] [c e -> c])
    (if upper (yield c) (if lhs (yield b) (yield a)))))

(define-fn (sql-bound-value! [p : (Ref SqlPredicates)] [tm : (Ref SqlTable)] [e : (Ref SqlExpr)]
                             [upper : bool] [key : (Ref SqlBoundColumn)]
                             [slab : (Mut Bytes)] [out : (Mut BvCell)]) -> i32
  #:effects (PlanHoisted SourceOuterType BoundValue)
  (let-view ([slot (scalar-slot e (field key lhs) upper)]
             [(xs n) (optional-box-view slot)])
    (if (= n 0) 0
        (let-view ([x (slice-at xs 0)])
          (let ([aff (sql-constant-affinity p tm x key)]
                [ci (field key column)])
            (cond
              [(< aff 0) 0]
              [(sql-rich-column? tm ci)
               (if (and (>= ci 0) (< ci 128))
                   (perform BoundValue x (trunc u8 (+ 128 ci)) slab out)
                   0)]
              [else (sql-bound-scalar! p x (trunc u8 aff) slab out)]))))))
