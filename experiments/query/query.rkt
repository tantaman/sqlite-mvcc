#lang db/query
(require "schema.rkt")
(provide run-filter-gt Emit)

(define-effect (Emit [r : (Ref Row)]) -> Unit #:call)

(define-pipeline (run-filter-gt [rows : (Ref (Slice Row n))] [n : u64] [min-v : i64])
  #:effects (Emit)
  (scan rows n
    |> (filter (row) (> (field row val) min-v))
    |> (emit)))
