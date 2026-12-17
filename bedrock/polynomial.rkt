#lang racket/base

;; Reference semantics shared by the checked model and Core IR interpreter.
;; CRC takes a running, uncomplemented register. Feed the low bit first.
(provide ieee-crc-update carryless-mul32 carryless-mul64)

(define (ieee-crc-update state word width)
  (for/fold ([v (bitwise-xor (bitwise-and state #xffffffff)
                             (bitwise-bit-field word 0 width))])
            ([_ (in-range width)])
    (bitwise-xor (arithmetic-shift v -1) (if (odd? v) #xedb88320 0))))

(define (carryless-mul32 a b)
  (define x (bitwise-and a #xffffffff))
  (for/fold ([p 0]) ([k (in-range 32)] #:when (bitwise-bit-set? b k))
    (bitwise-xor p (arithmetic-shift x k))))

(define (carryless-mul64 a b)
  (define x (bitwise-and a #xffffffffffffffff))
  (define product
    (for/fold ([p 0]) ([k (in-range 64)] #:when (bitwise-bit-set? b k))
      (bitwise-xor p (arithmetic-shift x k))))
  (vector (bitwise-bit-field product 0 64) (arithmetic-shift product -64)))
