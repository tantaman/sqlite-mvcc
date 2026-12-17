#lang racket/base

;; Generate the portable slicing-by-8 table and the GF(2) shifts that join
;; independent CRC streams. All loop bodies are checked Bedrock terms.
(require (for-syntax racket/base racket/list bedrock/polynomial))
(provide crc32-table crc32-stripes)

(define-syntax (crc32-table stx)
  (define entries
    (for*/list ([k (in-range 1 9)] [byte (in-range 256)])
      (ieee-crc-update byte 0 (* k 8))))
  (datum->syntax stx (cons 'array-make entries) stx))

;; A stripe spans "lanes" independent 16-byte polynomials. Unroll the
;; lanes at expansion so the checked program has one register per lane,
;; no mutable array or scratch buffer. The loop over stripes stays dynamic.
(define-syntax (crc32-stripes stx)
  (syntax-case stx ()
    [(_ lanes input size fold finish)
     (let* ([width (syntax-e #'lanes)]
            [stride (* width 16)]
            [s (syntax-e #'input)]
            [n (syntax-e #'size)]
            [step (syntax-e #'fold)]
            [done (syntax-e #'finish)]
            ;; Keep generated names unique without putting a process-wide
            ;; gensym counter in the LLVM or the object cache key.
            [xs (for/list ([i (in-range width)])
                  (string->uninterned-symbol (format "crc-lane~a" i)))]
            [off (string->uninterned-symbol "crc-offset")]
            [stripe (string->uninterned-symbol "crc-stripe")])
       ;; For T the right shift and conditional polynomial XOR, multiplying
       ;; either half by T^k(1) advances its contribution by k shifts. The
       ;; upper half starts 64 bits later than the lower half.
       (define (factor k)
         (define shift (* 128 k))
         `(simd-make (Simd u64 2)
                     ,(ieee-crc-update 1 0 shift)
                     ,(ieee-crc-update 1 0 (- shift 64))))
       ;; Move each earlier lane onto a later lane by half a stripe,
       ;; then combine the remaining half. For odd lane counts the middle
       ;; lane is carried forward unchanged.
       (define (reduce lanes)
         (cond
           [(null? (cdr lanes)) (car lanes)]
           [else
            (define gap (quotient (add1 (length lanes)) 2))
            (define rest (drop lanes gap))
            (define merged
              (for/list ([a (in-list lanes)] [b (in-list rest)])
                `(,step ,a ,b ,(factor gap))))
            (reduce (if (odd? (length lanes))
                        (cons (list-ref lanes (sub1 gap)) merged)
                        merged))]))
       (datum->syntax stx
         `(loop ([,off : u64 ,stride]
                 ,@(for/list ([x (in-list xs)] [i (in-naturals)])
                     (define load `(crc32-load ,s ,n ,(* 16 i)))
                     `[,x : (Simd u64 2)
                          ,(if (zero? i)
                               `(simd-xor ,load (simd-make (Simd u64 2) #xffffffff 0))
                               load)]))
            #:invariant (<= ,off ,n)
            (if (>= (- ,n ,off) ,stride)
                ;; Prove the dynamic range once. Each lane is now a
                ;; constant offset in a slice of known length.
                (let-view ([,stripe (sub-slice ,s ,off ,stride)])
                  (recur (+! ,off ,stride)
                         ,@(for/list ([x (in-list xs)] [i (in-naturals)])
                             `(,step ,x (crc32-load ,stripe ,stride ,(* 16 i))
                                     ,(factor width)))))
                (,done ,s ,n ,off ,(reduce xs))))
         stx))]))
