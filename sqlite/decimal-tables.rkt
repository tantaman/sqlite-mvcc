#lang racket/base

;; Generate the small read-only lookup tables while expanding the module.
;; Exact rational arithmetic here costs nothing at run time. In particular
;; there is no global initialization, lock or dependence on a host libc.
(require (for-syntax racket/base))
(provide scale-significand-table scale-tail-table integer-pow10-table exact-pow10-table decimal-pair-table
         scale-significand scale-tail integer-pow10 exact-pow10 decimal-pair)

(begin-for-syntax
  (define (array-expr stx values)
    (datum->syntax stx `(array-make ,@values) stx))
  (define (table stx ty values)
    (syntax-case stx ()
      [(_ i)
       (datum->syntax
        stx
        `(let ([a : (Array ,ty ,(length values)) (array-make ,@values)])
           (array-ref a ,(syntax-e #'i)))
        stx)]))
  (define (make-scale-sig-vals)
    (for/list ([q (in-range -342 343)])
      ;; Prove the fixed-point log2(10) approximation in scale-exponent
      ;; produces the right binary exponent throughout the lookup range.
      (define e (- (arithmetic-shift (* q 108853) -15) 63))
      (define m (floor (/ (expt 10 q) (expt 2 e))))
      (unless (<= (expt 2 63) m (sub1 (expt 2 64)))
        (error 'scale-significand "bad binary exponent for 10^~a" q))
      m))
  (define (make-scale-tail-vals)
    (for/list ([q (in-range -342 343)])
      (define e (- (arithmetic-shift (* q 108853) -15) 127))
      (modulo (floor (/ (expt 10 q) (expt 2 e))) (expt 2 64))))
  (define (make-int-pow10-vals)
    (for/list ([q (in-range 20)]) (expt 10 q)))
  (define (make-exact-pow10-vals)
    (for/list ([q (in-range 23)]) (exact->inexact (expt 10 q))))
  (define (make-decimal-pair-vals)
    (for/list ([i (in-range 100)])
      (+ #x3030 (quotient i 10) (* 256 (remainder i 10))))))

(define-syntax (scale-significand-table stx) (array-expr stx (make-scale-sig-vals)))
(define-syntax (scale-tail-table stx)        (array-expr stx (make-scale-tail-vals)))
(define-syntax (integer-pow10-table stx)     (array-expr stx (make-int-pow10-vals)))
(define-syntax (exact-pow10-table stx)       (array-expr stx (make-exact-pow10-vals)))
(define-syntax (decimal-pair-table stx)      (array-expr stx (make-decimal-pair-vals)))

(define-syntax (scale-significand stx) (table stx 'u64 (make-scale-sig-vals)))
(define-syntax (scale-tail stx)        (table stx 'u64 (make-scale-tail-vals)))
(define-syntax (integer-pow10 stx)     (table stx 'u64 (make-int-pow10-vals)))
(define-syntax (exact-pow10 stx)       (table stx 'f64 (make-exact-pow10-vals)))
(define-syntax (decimal-pair stx)      (table stx 'u16 (make-decimal-pair-vals)))
