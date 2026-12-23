#lang bedrock

;; Aggregate discovery follows only the current SELECT scope. CASE arms
;; are visited in pairs, and an OVER clause contributes its argument,
;; partition and order expressions to the enclosing aggregate query.
(require bedrock/std/vec bedrock/std/cstring bedrock/std/optional-box
         "sql-tree.rkt" "../grammar/sql-parser-ast.rkt" "sql-functions.rkt"
         (only-in "sql-aggregate.rkt" CUSTOM)
         (only-in "sql-plan-expr.rkt" SqlProjected sql-column-index sql-name=? sql-rowid-name?)
         (only-in "sql-table.rkt" SqlTable))
(provide sql-aggregate-id sql-aggregate-arity sql-has-aggregate? sql-custom-aggregates?
         sql-bare-aggregate-column? sql-collect-aggregates! sql-collect-fixed! sql-filtered?
         RecordAggregate RecordWindow sql-bind-node! sql-bind-fixed!)

(define-fn (sql-aggregate-arity [e : (Ref SqlExpr)]) -> i32 #:inline always
  (if (field e star) 0 (with-view ([args e -> args]) (trunc i32 (boxed-slice-len args)))))

(define-fn (builtin-id [e : (Ref SqlExpr)]) -> u32 #:inline always
  (if (and (= (field e kind) EXPR_FUNC) (with-view ([name e -> col]) (not (cstring-null? name))))
      (field (field e facts) aggregate-id) 0))

;; A registered scalar can shadow a builtin aggregate. A registered
;; aggregate can introduce a new name or replace a builtin.
(define-fn (sql-aggregate-id #:forall (T) [r : (Ref (SqlFunctions T))]
                             [e : (Ref SqlExpr)]) -> u32
  (when (!= (field e kind) EXPR_FUNC) (return 0))
  (when (with-view ([xs r -> entries]) (= 0 (vec-len xs))) (return (builtin-id e)))
  (let ([argc (sql-aggregate-arity e)])
    (with-view ([name e -> col])
      (let-view ([(s n) (cstring-view name)])
        (cond [(= n 0) 0]
              [(sql-function? r s n argc #t) CUSTOM]
              [(sql-function? r s n argc #f) 0]
              [else (builtin-id e)])))))

(define-const DESCEND : u8 0)
(define-const PRUNE : u8 1)
(define-const STOP : u8 2)
(define-effect (OnExpression [e : (Ref SqlExpr)]) -> u8 #:call)

(define-fn (visit-slot [slot : (Ref (OptionalBox SqlExpr))] [columns : bool]) -> bool
  #:effects (OnExpression)
  (let-view ([(xs n) (optional-box-view slot)])
    (or (= n 0) (let-view ([e (slice-at xs 0)]) (visit e columns)))))

(define-fn (visit-args [args : (Ref (BoxedSlice (OptionalBox SqlExpr)))] [columns : bool]) -> bool
  #:effects (OnExpression)
  (let-view ([(xs n) (boxed-slice-view args)])
    (loop ([i : u64 0])
      (or (>= i n)
          (let-view ([child (slice-at xs i)])
            (and (visit-slot child columns) (recur (+! i 1))))))))

(define-fn (visit-case [whens : (Ref (BoxedSlice (OptionalBox SqlExpr)))]
                       [thens : (Ref (BoxedSlice (OptionalBox SqlExpr)))] [columns : bool]) -> bool
  #:effects (OnExpression)
  (let-view ([(ws n) (boxed-slice-view whens)] [(ts m) (boxed-slice-view thens)])
    (loop ([i : u64 0])
      (or (>= i n)
          (and (< i m)
               (let-view ([w (slice-at ws i)] [t (slice-at ts i)])
                 (and (visit-slot w columns) (visit-slot t columns) (recur (+! i 1)))))))))

(define-fn (visit-terms [terms : (Ref (Slice SqlTerm n))] [n : u64] [columns : bool]) -> bool
  #:effects (OnExpression)
  (loop ([i : u64 0])
    (or (>= i n)
        (let-view ([term (slice-at terms i)] [slot (field term expr)])
          (and (visit-slot slot columns) (recur (+! i 1)))))))

(define-fn (visit-window [w : (Ref SqlWindow)] [columns : bool]) -> bool
  #:effects (OnExpression)
  (with-view ([parts w -> partition-by] [keys w -> order-by] [start w -> start-expr] [end w -> end-expr])
    (and (visit-args parts columns)
         (let-view ([(xs n) (boxed-slice-view keys)]) (visit-terms xs n columns))
         (or (not columns) (and (visit-slot start #t) (visit-slot end #t))))))

;; A bare-column check also sees window-frame bounds. A subquery is a
;; different scope, but not the values passed to it or the left operand
;; of IN.
(define-fn (visit [e : (Ref SqlExpr)] [columns : bool]) -> bool
  #:effects (OnExpression)
  (let ([action (perform OnExpression e)])
    (unless (= action DESCEND) (return (= action PRUNE))))
  (with-view ([a e -> a] [b e -> b] [c e -> c] [args e -> args]
              [whens e -> whens] [thens e -> thens] [win e -> win])
    (and (visit-slot a columns) (visit-slot b columns) (visit-slot c columns)
         (visit-args args columns) (visit-case whens thens columns)
         (let-view ([(xs n) (optional-box-view win)])
           (or (= n 0) (let-view ([w (slice-at xs 0)]) (visit-window w columns)))))))

(define-fn (sql-has-aggregate? #:forall (T) [r : (Ref (SqlFunctions T))]
                               [e : (Ref SqlExpr)]) -> bool
  (not (handle (visit e #f)
         [(OnExpression child) (if (!= (sql-aggregate-id r child) 0) STOP DESCEND)])))

(define-fn (visit-core [core : (Ref SqlCore)] [terms : (Ref (Slice SqlTerm n))] [n : u64]) -> bool
  #:effects (OnExpression)
  (with-view ([items core -> items] [having core -> having-expr])
    (and (let-view ([(xs len) (boxed-slice-view items)])
           (loop ([i : u64 0])
             (or (>= i len)
                 (let-view ([item (slice-at xs i)] [slot (field item expr)])
                   (and (or (field item is-star) (visit-slot slot #f)) (recur (+! i 1)))))))
         (visit-slot having #f) (visit-terms terms n #f))))

;; A scalar shadowing SUM or COUNT also invalidates plans that use the
;; parser's builtin aggregate facts. Those queries need normal projection.
(define-fn (sql-custom-aggregates? #:forall (T) [r : (Ref (SqlFunctions T))]
                                   [core : (Ref SqlCore)] [terms : (Ref (Slice SqlTerm n))]
                                   [n : u64]) -> bool
  (and (with-view ([xs r -> entries]) (> (vec-len xs) 0))
       (not (handle (visit-core core terms n)
              [(OnExpression e)
               (let ([id (sql-aggregate-id r e)])
                 (if (or (= id CUSTOM) (!= id (builtin-id e))) STOP DESCEND))]))))

(define-fn (sql-bare-aggregate-column? [e : (Ref SqlExpr)] [tm : (Ref SqlTable)]
                                        [label : (Ref CString)]) -> bool
  (not (handle (visit e #t)
         [(OnExpression child)
          (cond [(!= (builtin-id child) 0) PRUNE]
                [(!= (field child kind) EXPR_COL) DESCEND]
                [(with-view ([tbl child -> tbl])
                   (if (cstring-null? tbl)
                       (or (>= (sql-column-index tm label child) 0) (sql-rowid-name? child))
                       (sql-name=? tbl label))) STOP]
                [else PRUNE])])))

;; The execution frame keeps borrowed identities for matching a calculated
;; result back to the original expression. It releases those bindings before
;; releasing the projection or the statement that owns the expressions.
(define-effect (RecordAggregate [e : (Ref SqlExpr)]) -> bool #:call)
(define-effect (RecordWindow [e : (Ref SqlExpr)]) -> Unit #:call)

(define-fn (visit-projection [projs : (Ref (Slice SqlProjected width))] [width : u64]
                             [core : (Ref SqlCore)] [having : bool]
                             [terms : (Ref (Slice SqlTerm n))] [n : u64]) -> bool
  #:effects (OnExpression)
  (and (loop ([i : u64 0])
         (or (>= i width)
             (let-view ([col (slice-at projs i)] [slot (field col expr)])
               (and (visit-slot slot #f) (recur (+! i 1))))))
       (or (not having) (with-view ([slot core -> having-expr]) (visit-slot slot #f)))
       (visit-terms terms n #f)))

;; Collect aggregates within window arguments before collecting the
;; windows themselves. HAVING only participates in the first pass.
(define-fn (sql-collect-aggregates! #:forall (T) [r : (Ref (SqlFunctions T))]
                                    [projs : (Ref (Slice SqlProjected width))] [width : u64]
                                    [core : (Ref SqlCore)] [terms : (Ref (Slice SqlTerm n))]
                                    [n : u64]) -> bool
  #:effects (RecordAggregate RecordWindow)
  (and (handle (visit-projection projs width core #t terms n)
         [(OnExpression e)
          (cond [(= (sql-aggregate-id r e) 0) DESCEND]
                [(and (field e distinct) (!= (sql-aggregate-arity e) 1)) STOP]
                [(perform RecordAggregate e) PRUNE]
                [else STOP])])
       (handle (visit-projection projs width core #f terms n)
         [(OnExpression e)
          (if (= (field e kind) EXPR_WINDOW) (begin (perform RecordWindow e) PRUNE) DESCEND)])))

;; Whether a call has a FILTER clause.
(define-fn (sql-filtered? [e : (Ref SqlExpr)]) -> bool #:inline always
  (and (= (field e kind) EXPR_FUNC) (with-view ([a e -> a]) (not (box-empty? a)))))

;; A bounded fast path declines any window, FILTER or overflow, leaving
;; the materializing SELECT path to handle the full set of expressions.
(define-fn (sql-collect-fixed! [e : (Ref SqlExpr)]) -> bool
  #:effects (RecordAggregate)
  (handle (visit e #f)
    [(OnExpression child)
     (cond [(= (field child kind) EXPR_WINDOW) STOP]
           [(= (builtin-id child) 0) DESCEND]
           [(sql-filtered? child) STOP]
           [(perform RecordAggregate child) PRUNE]
           [else STOP])]))

(define-fn (node-present? #:forall (T) [slots : (Ref (Slice T n))] [n : u64] [used : u64]
                           [node : (Ref T)]
                           [same : (Fn ([a : (Ref T)] [b : (Ref T)]) -> bool)]) -> bool
  (loop ([i : u64 0])
    (and (< i used) (< i n)
         (let-view ([prior (slice-at slots i)])
           (or (same prior node) (recur (+! i 1)))))))

(define-fn (sql-bind-node! #:forall (T) [nodes : (Mut (Vec T))] [node : T]
                           [same : (Fn ([a : (Ref T)] [b : (Ref T)]) -> bool)]) -> Unit
  (unless (let-view ([(xs n) (vec-slice nodes)]) (node-present? xs n n node same))
    (vec-push! nodes node)))

(define-fn (sql-bind-fixed! #:forall (T) [slots : (Mut (Slice T n))] [n : u64]
                            [count : (Mut i32)] [node : T]
                            [same : (Fn ([a : (Ref T)] [b : (Ref T)]) -> bool)]) -> bool
  (let ([used (zext u64 (deref count))])
    (cond [(> used n) #f]
          [(node-present? slots n used node same) #t]
          [(or (>= used n) (>= used #x7fffffff)) #f]
          [else (slice-set! slots used node)
                (mut-set! count (trunc i32 (+ used 1))) #t])))
