#lang bedrock

;; A scan consumes either an already partitioned list of predicates or
;; the AND terms in one OR branch. Traverse the latter directly, keeping
;; its expressions borrowed from the statement and in syntax order.
(require bedrock/std/vec bedrock/std/optional-box
         (only-in "../grammar/sql-lexer-safe.rkt" TOK_AND)
         (only-in "../sql-core/sql-tree.rkt" SqlExpr)
         (only-in "../sql-core/sql-plan-expr.rkt" ScanTerm sql-walk-terms!)
         (only-in "sql-plan-predicate.rkt" SqlPredicates PredicateId))

(provide sql-visit-predicates)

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
