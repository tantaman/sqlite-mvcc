#lang db/storage
(require "schema.rkt")
(provide with-pinned-page BufferPool DiskIO)

(define-effect DiskIO #:abort)

(define-scoped (with-pinned-page [pool : (Ref BufferPool)] [pid : u64]
                                 [body : (Fn ([rows : (Ref (Slice Row n))] [n : u64]) -> Unit)])
  #:effects (DiskIO)
  (let ([latch (pin-page pool pid)])
    (let-lent ([(rows n) (page-rows latch)])
      (body rows n))))
