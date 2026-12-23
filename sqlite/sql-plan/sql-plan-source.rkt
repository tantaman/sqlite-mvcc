#lang bedrock

;; A SELECT borrows each base schema from its snapshot, and each derived
;; schema from a result set. The same descriptor can describe a joined
;; input whose column qualifiers belong to several earlier FROM items.
(require bedrock/std/vec bedrock/std/cstring bedrock/std/optional-box
         "../sql-core/sql-plan-expr.rkt" "../sql-core/sql-tree.rkt" "../grammar/sql-parser-ast.rkt" "../common/bytes.rkt"
         (only-in "../sql-core/sql-results.rkt" SqlResultColumn)
         (only-in "../sql-core/sql-table.rkt" SqlTable sql-table-column)
         (only-in "../sql-core/sql-collation.rkt" SqlCollations sql-field-collation)
         (only-in "../grammar/sql-parser-ddl.rkt" compute-affinity-span)
         (only-in "../grammar/sql-lexer-safe.rkt" TOK_EQ)
         (only-in "../sql-core/sql-join.rkt" SqlJoinPredicate)
         (only-in "../sql-core/sql-plan-columns.rkt" SqlJoinLookup sql-join-lookup!)
         (only-in "sql-plan-pipeline.rkt" SqlPipeline sql-pipeline-bind!))

(provide SqlPlanSource sql-source-owner sql-source-shadows? sql-source-local?
         sql-source-mask! sql-source-predicates! sql-source-pipeline!
         SourceOuterType SqlOperand sql-source-lookup!)

(define-struct SqlPlanSource #:layout c
  [columns : (BoxedSlice SqlResultColumn)] [schema : (OptionalBox SqlTable)] [alias : CString])

(define-struct Binding [source : i32] [column : i32])

(define-fn (matches? [qualifier : (Ref CString)] [label : (Ref CString)]) -> bool
  (or (cstring-null? qualifier) (sql-name=? qualifier label)))

(define-fn (in-scope? [src : (Ref SqlPlanSource)] [e : (Ref SqlExpr)]) -> bool
  (with-view ([alias src -> alias] [tbl e -> tbl]) (matches? tbl alias)))

(define-fn (column-in? [col : (Ref SqlResultColumn)] [e : (Ref SqlExpr)] [merged : bool]) -> bool
  (or (not merged) (with-view ([tbl e -> tbl] [label col -> table]) (matches? tbl label))))

(define-fn (derived-column [cols : (Ref (Slice SqlResultColumn n))] [n : u64]
                           [e : (Ref SqlExpr)] [merged : bool]) -> i32
  (for-index ([i n])
    (let-view ([c (slice-at cols i)])
      (when (and (column-in? c e merged)
                 (with-view ([a c -> name] [b e -> col]) (sql-name=? a b)))
        (return (trunc i32 i)))))
  -1)

(define-fn (source-column [src : (Ref SqlPlanSource)] [e : (Ref SqlExpr)] [merged : bool]) -> i32
  (with-view ([schema src -> schema] [cols src -> columns] [name e -> col])
    (let-view ([(tables count) (optional-box-view schema)])
      (if (> count 0)
          (let-view ([tm (slice-at tables 0)] [(s n) (cstring-view name)]) (sql-table-column tm s n))
          (let-view ([(cs n) (boxed-slice-view cols)]) (derived-column cs n e merged))))))

;; Two hidden rowids in a merged input are ambiguous within that side.
(define-fn (hidden-count [cols : (Ref (Slice SqlResultColumn n))] [n : u64]
                         [e : (Ref SqlExpr)] [merged : bool]) -> i32
  (var [count : i32 0])
  (for-index ([i n])
    (let-view ([c (slice-at cols i)])
      (when (and (field c hidden) (column-in? c e merged))
        (unless merged (return 1))
        (when (> count 0) (return 2))
        (set! count 1))))
  count)

(define-fn (implicit-rowids [src : (Ref SqlPlanSource)] [e : (Ref SqlExpr)] [merged : bool]) -> i32
  (with-view ([schema src -> schema] [cols src -> columns])
    (let-view ([(tables count) (optional-box-view schema)])
      (if (> count 0)
          (let-view ([tm (slice-at tables 0)]) (if (= (field (field tm layout) without-rowid) 0) 1 0))
          (let-view ([(cs n) (boxed-slice-view cols)]) (hidden-count cs n e merged))))))

;; An explicit column in any matching source shadows every implicit
;; rowid. A missing name (-1) can bind outside this query. An ambiguous
;; name (-2) must be left for the ordinary evaluator.
(define-fn (resolve [sources : (Ref (Slice SqlPlanSource n))] [n : u64]
                    [e : (Ref SqlExpr)] [merged : bool]) -> Binding
  (unless (sql-column? e) (return (Binding -1 -1)))
  (var [found : i32 -1])
  (var [column : i32 -1])
  (for-index ([i n])
    (let-view ([src (slice-at sources i)])
      (when (or merged (in-scope? src e))
        (let ([ci (source-column src e merged)])
          (when (>= ci 0)
            (when (>= found 0) (return (Binding -2 -1)))
            (set! found (trunc i32 i))
            (set! column ci))))))
  (when (and (< found 0) (sql-rowid-name? e))
    (for-index ([i n])
      (let-view ([src (slice-at sources i)])
        (when (or merged (in-scope? src e))
          (let ([count (implicit-rowids src e merged)])
            (when (> count 0)
              (when (or (> count 1) (>= found 0)) (return (Binding -2 -1)))
              (set! found (trunc i32 i))))))))
  (Binding found column))

(define-fn (sql-source-owner [sources : (Ref (Slice SqlPlanSource n))] [n : u64]
                             [e : (Ref SqlExpr)]) -> i32
  (field (resolve sources n e #f) source))

(define-fn (sql-source-shadows? [sources : (Ref (Slice SqlPlanSource n))] [n : u64]
                                [i : i32] [e : (Ref SqlExpr)]) -> bool
  (let ([j (zext u64 i)])
    (and (< j n) (let-view ([src (slice-at sources j)])
                   (and (in-scope? src e) (>= (source-column src e #f) 0))))))

(define-fn (master-column? [e : (Ref SqlExpr)]) -> bool
  (with-view ([name e -> col])
    (let-view ([(s n) (cstring-view name)])
      (let ([slab (bytes-empty)] [sp (span-sql 0 n)])
        (or (span-ci-eq-lit? s n slab sp "type") (span-ci-eq-lit? s n slab sp "name")
            (span-ci-eq-lit? s n slab sp "tbl_name") (span-ci-eq-lit? s n slab sp "rootpage")
            (span-ci-eq-lit? s n slab sp "sql"))))))

;; Correlation analysis asks only whether some local input can supply
;; the name, including the built-in columns on sqlite_schema.
(define-fn (sql-source-local? [sources : (Ref (Slice SqlPlanSource n))]
                              [masters : (Ref (Slice bool n))] [n : u64] [e : (Ref SqlExpr)]) -> bool
  (for-index ([i n])
    (let-view ([src (slice-at sources i)])
      (when (and (in-scope? src e)
                 (or (sql-rowid-name? e)
                     (if (slice-ref masters i) (master-column? e) (>= (source-column src e #f) 0))))
        (return #t))))
  #f)

(define-fn (mark-column! [masks : (Mut (Slice u64 n))] [n : u64] [i : u64] [ci : i32]) -> bool
  (when (>= ci 64) (return #f))
  (when (and (< i n) (>= ci 0))
    (slice-set! masks i (bitor (slice-ref masks i) (shl 1 (zext u64 ci)))))
  #t)

(define-fn (mark-sources! [sources : (Ref (Slice SqlPlanSource n))] [n : u64]
                          [e : (Ref SqlExpr)] [masks : (Mut (Slice u64 n))]) -> bool
  (let* ([b (resolve sources n e #f)] [idx (field b source)] [j (zext u64 idx)])
    (cond
      [(< j n)
       (let-view ([src (slice-at sources j)] [schema (field src schema)])
         (or (box-empty? schema) (mark-column! masks n j (field b column))))]
      [(= idx -2)
       ;; Decode every possible input when the name is ambiguous.
       (for-index ([i n])
         (let-view ([src (slice-at sources i)] [schema (field src schema)])
           (unless (or (box-empty? schema) (mark-column! masks n i (source-column src e #f)))
             (return #f))))
       #t]
      [else #t])))

(define-fn (sql-source-mask! [sources : (Ref (Slice SqlPlanSource n))] [n : u64]
                             [e : (Ref SqlExpr)] [masks : (Mut (Slice u64 n))]) -> bool
  #:effects (PlanHoisted)
  (handle (sql-source-available? e #f)
    [(PlanColumn c) (mark-sources! sources n c masks)]))

(define-fn (source-references! [sources : (Ref (Slice SqlPlanSource n))] [n : u64]
                               [e : (Ref SqlExpr)] [merged : bool] [mask : (Mut u64)]) -> bool
  #:effects (PlanHoisted PlanOuter)
  (handle (sql-source-available? e merged)
    [(PlanColumn c)
     (let ([idx (field (resolve sources n c merged) source)])
       (if (and (>= idx 0) (< idx 64))
           (begin (mut-set! mask (bitor (deref mask) (shl 1 (zext u64 idx)))) #t)
           (and (= idx -1) (sql-column? c) (not (and merged (sql-rowid-name? c)))
                (perform PlanOuter c))))]))

(define-fn (operand! [sources : (Ref (Slice SqlPlanSource n))] [n : u64]
                     [slot : (Ref (OptionalBox SqlExpr))] [merged : bool] [mask : (Mut u64)]) -> bool
  #:effects (PlanHoisted PlanOuter)
  (let-view ([(xs count) (optional-box-view slot)])
    (and (> count 0) (let-view ([e (slice-at xs 0)]) (source-references! sources n e merged mask)))))

(define-fn (predicate [sources : (Ref (Slice SqlPlanSource n))] [n : u64]
                      [e : (Ref SqlExpr)] [merged : bool]) -> SqlJoinPredicate
  #:effects (PlanHoisted PlanOuter)
  (let ([p (SqlJoinPredicate 0 0 0 0 0 #f #f)])
    (if (and (= (field e kind) EXPR_BIN) (= (field e op) TOK_EQ))
        (begin
          (let ([safe (with-view ([a e -> a] [b e -> b])
                        (and (with-view #:mut ([lhs p -> lhs]) (operand! sources n a merged lhs))
                             (with-view #:mut ([rhs p -> rhs]) (operand! sources n b merged rhs))))])
            (set-field! p subquery (not safe)))
          (set-field! p mask (bitor (field p lhs) (field p rhs))))
        (unless merged
          (let ([safe (with-view #:mut ([mask p -> mask]) (source-references! sources n e #f mask))])
            (set-field! p subquery (not safe)))))
    p))

(define-fn (sql-source-predicates! [sources : (Ref (Slice SqlPlanSource n))] [n : u64]
                                   [terms : (Ref (Slice (OptionalBox SqlExpr) m))] [m : u64]
                                   [merged : bool] [out : (Mut (Slice SqlJoinPredicate m))]) -> Unit
  #:effects (PlanHoisted PlanOuter)
  (for-index ([i m])
    (let-view ([slot (slice-at terms i)] [(xs count) (optional-box-view slot)])
      (slice-set! out i (if (> count 0)
                            (let-view ([e (slice-at xs 0)]) (predicate sources n e merged))
                            (SqlJoinPredicate 0 0 0 0 0 #t #f))))))

(define-fn (sql-source-pipeline! [plan : (Mut SqlPipeline)] [sources : (Ref (Slice SqlPlanSource n))]
                                 [n : u64] [driver : bool] [slot : u64] [expr : (Ref (OptionalBox SqlExpr))]
                                 [left : u8] [right : u8]) -> bool
  (let* ([b (let-view ([(xs count) (optional-box-view expr)])
              (if (> count 0) (let-view ([e (slice-at xs 0)]) (resolve sources n e #f)) (Binding -1 -1)))]
         [src (field b source)] [j (zext u64 src)] [column (field b column)]
         [ci (if (and (< column 0) (< j n))
                 (let-view ([s (slice-at sources j)] [schema (field s schema)]
                            [(tables count) (optional-box-view schema)])
                   (if (> count 0)
                       (let-view ([tm (slice-at tables 0)]) (field (field tm layout) int-pk-col)) -1))
                 column)])
    (sql-pipeline-bind! plan driver slot src ci left right)))

(define-struct SqlOperand #:layout c [affinity : u8] [collation : u8] [strength : i32])
(define-effect (SourceOuterType [e : (Ref SqlExpr)] [out : (Mut SqlOperand)]) -> Unit #:call)

(define-fn (unknown) -> SqlOperand (SqlOperand AFF_BLOB COLL_BINARY 0))

(define-fn (schema-type [r : (Ref SqlCollations)] [tm : (Ref SqlTable)] [ci : i32]) -> SqlOperand
  (with-view ([cols tm -> cols])
    (vec-with-ref cols (zext u64 ci)
      (lambda (c) (SqlOperand (field c affinity) (sql-field-collation r c) 1)) (unknown))))

(define-fn (source-type [r : (Ref SqlCollations)] [src : (Ref SqlPlanSource)] [ci : i32]) -> SqlOperand
  (when (< ci 0) (return (SqlOperand AFF_INTEGER COLL_BINARY 1)))
  (with-view ([schema src -> schema] [cols src -> columns])
    (let-view ([(tables count) (optional-box-view schema)])
      (if (> count 0)
          (let-view ([tm (slice-at tables 0)]) (schema-type r tm ci))
          (let-view ([(cs n) (boxed-slice-view cols)])
            (let ([i (zext u64 ci)])
              (if (< i n)
                  (let-view ([c (slice-at cs i)]) (SqlOperand (field c affinity) (field c collation) 1))
                  (unknown))))))))

(define-fn (operand-type [r : (Ref SqlCollations)] [sources : (Ref (Slice SqlPlanSource n))] [n : u64]
                         [e : (Ref SqlExpr)]) -> SqlOperand
  #:effects (SourceOuterType)
  (cond
    [(= (field e kind) EXPR_COLLATE)
     (let-view ([a (field e a)] [(xs count) (optional-box-view a)])
       (let ([inner (if (> count 0)
                        (let-view ([child (slice-at xs 0)]) (operand-type r sources n child)) (unknown))])
         (SqlOperand (field inner affinity) (sql-explicit-collation r e) 2)))]
    [(sql-keeps-collation? e)
     (let-view ([a (field e a)] [(xs count) (optional-box-view a)])
       (let ([inner (if (> count 0) (let-view ([child (slice-at xs 0)]) (operand-type r sources n child))
                        (unknown))]
             [aff (if (= (field e kind) EXPR_CAST)
                      (with-view ([name e -> col])
                        (let-view ([(s len) (cstring-view name)])
                          (compute-affinity-span s len (bytes-empty) (span-sql 0 len))))
                      AFF_BLOB)])
         (SqlOperand aff (field inner collation) (field inner strength))))]
    [(sql-column? e)
     (let* ([b (resolve sources n e #f)] [i (zext u64 (field b source))])
       (if (< i n)
           (let-view ([src (slice-at sources i)]) (source-type r src (field b column)))
           (let ([outer (unknown)]) (perform SourceOuterType e outer) outer)))]
    [else (unknown)]))

(define-fn (sql-source-lookup! [r : (Ref SqlCollations)] [sources : (Ref (Slice SqlPlanSource n))]
                               [n : u64] [tm : (Ref SqlTable)] [label : (Ref CString)]
                               [left : (Ref SqlExpr)] [right : (Ref SqlExpr)] [right-first : bool]
                               [out : (Mut SqlJoinLookup)]) -> bool
  #:effects (SourceOuterType)
  (unless (sql-column? right) (return #f))
  (let ([ci (sql-column-index tm label right)])
    (when (< ci 0) (return #f))
    (let ([lhs (operand-type r sources n left)] [rhs (schema-type r tm ci)])
      (when (= (field rhs strength) 0) (return #f))
      (sql-join-lookup! out ci (field lhs affinity) (field lhs collation) (field lhs strength)
                        (field rhs affinity) (field rhs collation) right-first)
      #t)))
