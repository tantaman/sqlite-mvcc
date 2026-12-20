#lang bedrock

;; A scan consumes either an already partitioned list of predicates or
;; the AND terms in one OR branch. Traverse the latter directly, keeping
;; its expressions borrowed from the statement and in syntax order.
(require bedrock/std/vec bedrock/std/optional-box
         (only-in "../grammar/sql-parser-ast.rkt" EXPR_BIN)
         (only-in "../grammar/sql-lexer-safe.rkt" TOK_AND)
         (only-in "../sql-core/sql-tree.rkt" SqlExpr)
         (only-in "sql-plan-predicate.rkt" SqlPredicates PredicateId))

(provide ScanTerm sql-walk-terms! sql-visit-predicates)

;; Return 1 to visit the next term. All other statuses stop this walk
;; immediately, including when the left branch has proved an empty range.
(define-effect (ScanTerm [ordinal : i32] [slot : (Ref (OptionalBox SqlExpr))]) -> i32 #:call)

(define-fn (walk! [slot : (Ref (OptionalBox SqlExpr))] [op : i32] [max-n : u64]
                  [depth : u64] [seen : (Mut u64)]) -> i32
  #:effects (ScanTerm)
  (when (>= depth max-n) (return 0))
  (let-view ([(xs count) (optional-box-view slot)])
    (if (= count 0) 1
        (let-view ([e (slice-at xs 0)])
          (if (and (= (field e kind) EXPR_BIN) (= (field e op) op))
              (with-view ([a e -> a] [b e -> b])
                (let ([rc (walk! a op max-n (+! depth 1) seen)])
                  (if (= rc 1) (walk! b op max-n (+! depth 1) seen) rc)))
              (let ([i (deref seen)])
                (if (or (>= i max-n) (> i #x7fffffff)) 0
                    (begin
                      (mut-set! seen (+! i 1))
                      (perform ScanTerm (trunc i32 i) slot)))))))))

(define-fn (sql-walk-terms! [root : (Ref (OptionalBox SqlExpr))] [op : i32]
                            [max-n : u64] [seen : (Mut u64)]) -> i32
  #:effects (ScanTerm)
  (mut-set! seen 0)
  (walk! root op max-n 0 seen))

(define-fn (sql-visit-predicates [p : (Ref SqlPredicates)] [branch : (Ref (OptionalBox SqlExpr))]
                                [count : u64]) -> i32
  #:effects (PredicateId ScanTerm)
  (when (not (box-empty? branch))
    (var [seen : u64 0])
    (return (sql-walk-terms! branch TOK_AND count seen)))
  (when (> count #x7fffffff) (return 0))
  (let-view ([items (field p terms)] [(terms n) (boxed-slice-view items)])
    (loop ([i : u64 0])
      (if (>= i count) 1
          (let* ([id (trunc i32 i)] [j (zext u64 (perform PredicateId id))]
                 [rc (if (< j n) (let-view ([slot (slice-at terms j)]) (perform ScanTerm id slot)) 0)])
            (if (= rc 1) (recur (+! i 1)) rc))))))
