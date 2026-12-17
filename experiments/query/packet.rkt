#lang db/packet
(require "schema.rkt")
(provide QueryReq parse-QueryReq encode-row WireErr)

(define-effect WireErr #:abort)

(define-frame QueryReq                    ; 18 bytes, little-endian
  [magic : u16 #:expect #xDB01]
  [page  : u64]
  [min-v : i64])

;; Appends one row at the cursor, or aborts if 16 bytes do not fit.
(define-encoder (encode-row [tx : (Mut (Slice u8 cap))] [cap : u64]
                            [cursor : (Mut u64)] [r : (Ref Row)])
  #:effects (WireErr)
  (put-i64-le (field r id))
  (put-i64-le (field r val)))
