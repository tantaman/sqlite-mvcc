#lang bedrock

;; Common arithmetic for SUM, TOTAL and AVG. The caller counts non-NULL
;; entries. An integer overflow is an error only for a SUM that never
;; encounters a real value. Keep accumulating in REAL for the other cases.
(provide SqlSum sum-new sum-add-int! sum-add-real! sum-total
         sum-repeat-int! sum-repeat-real! sum-sub-int! sum-sub-real!)

(define-struct SqlSum #:layout c
  [isum     : i64]
  [fsum     : f64]
  [fcomp    : f64]
  [is-float : bool]
  [overflow : bool])

(define-fn (sum-new) -> SqlSum #:inline always
  (SqlSum 0 0.0 0.0 #f #f))

;; Kahan-Babuska-Neumaier summation in input order. A finite result implies
;; both operands are finite. Compare absolute values by their unsigned bits,
;; preserving the sign of zero and avoiding arithmetic on infinities.
(define-fn (sum-compensate! [a : (Mut SqlSum)] [x : f64]) -> Unit #:inline always
  (let* ([s (field a fsum)]
         [t (f+ s x)])
    (when (likely (< (bitand (f64->bits t) #x7FFFFFFFFFFFFFFF) #x7FF0000000000000))
      (let ([c (if (>= (bitand (f64->bits s) #x7FFFFFFFFFFFFFFF)
                       (bitand (f64->bits x) #x7FFFFFFFFFFFFFFF))
                   (f+ (f- s t) x)
                   (f+ (f- x t) s))])
        (set-field! a fcomp (f+ (field a fcomp) c))))
    (set-field! a fsum t)))

;; Split large integers before conversion. This preserves the low bits
;; when a later REAL term cancels most of the integer subtotal.
(define-fn (sum-low-bits [n : i64]) -> i64 #:inline always
  (if (or (<= n -4503599627370496) (>= n 4503599627370496)) (rem n 16384) 0))

(define-fn (sum-promote! [a : (Mut SqlSum)]) -> Unit #:inline always
  (let* ([n (field a isum)]
         [low (sum-low-bits n)])
    (set-field! a fsum (i64->f64 (- n low)))
    (set-field! a fcomp (i64->f64 low))))

(define-fn (sum-add-real! [a : (Mut SqlSum)] [x : f64]) -> Unit #:inline always
  (unless (field a is-float)
    (unless (field a overflow) (sum-promote! a))
    (set-field! a is-float #t))
  (sum-compensate! a x))

(define-fn (sum-fadd-int! [a : (Mut SqlSum)] [iv : i64]) -> Unit #:inline always
  (let ([low (sum-low-bits iv)])
    (sum-compensate! a (i64->f64 (- iv low)))
    (when (!= low 0) (sum-compensate! a (i64->f64 low)))))

(define-fn (sum-add-int! [a : (Mut SqlSum)] [iv : i64]) -> Unit #:inline always
  (if (or (field a overflow) (field a is-float))
      (sum-fadd-int! a iv)
      (let* ([cur (field a isum)]
             [next (+ cur iv)])
        (if (unlikely (< (bitand (bitxor next cur) (bitxor next iv)) 0))
            (begin
              (sum-promote! a)
              (sum-fadd-int! a iv)
              (set-field! a overflow #t))
            (set-field! a isum next)))))

;; Remove a term that an earlier step added, for a window frame whose start
;; moves. As in SQLite, a REAL or overflowing sum stays REAL afterwards and
;; subtracts by adding the negated term to the compensated total. The most
;; negative integer has no negation, so it is added back in two parts.
(define-fn (sum-sub-int! [a : (Mut SqlSum)] [iv : i64]) -> Unit
  (let* ([cur (field a isum)]
         [next (- cur iv)]
         [real? (or (field a overflow) (field a is-float))])
    (if (and (not real?) (>= (bitand (bitxor cur iv) (bitxor next cur)) 0))
        (set-field! a isum next)
        (begin
          (unless real?
            (sum-promote! a)
            (set-field! a overflow #t))
          (if (= iv -9223372036854775808)
              (begin (sum-fadd-int! a 9223372036854775807) (sum-fadd-int! a 1))
              (sum-fadd-int! a (- 0 iv)))))))

(define-fn (sum-sub-real! [a : (Mut SqlSum)] [x : f64]) -> Unit
  (sum-add-real! a (fneg x)))

;; Counted skip-scans add an entire group at once. The integer terms
;; all have the same sign, so a representable final subtotal implies all
;; intermediate subtotals fit. Check the full double-width product plus
;; subtotal, including carry from the low word. Otherwise replay the terms
;; in order, since multiplying a REAL before compensation changes rounding.
(define-fn (sum-repeat-int! [a : (Mut SqlSum)] [v : i64] [n : i64]) -> Unit
  (when (> n 0)
    (let* ([base (field a isum)]
           [prod (* v n)]
           [lo (+ prod base)]
           [carry : i64 (if (< (zext u64 lo) (zext u64 prod)) 1 0)]
           [hi (+ (+ (mul-hi v n) (shr base 63)) carry)])
      (if (and (not (field a is-float)) (not (field a overflow)) (= hi (shr lo 63)))
          (set-field! a isum lo)
          (for-index ([_i (zext u64 n)]) (sum-add-int! a v))))))

(define-fn (sum-repeat-real! [a : (Mut SqlSum)] [v : f64] [n : i64]) -> Unit
  (when (> n 0)
    (for-index ([_i (zext u64 n)]) (sum-add-real! a v))))

(define-fn (sum-total [a : (Ref SqlSum)]) -> f64 #:inline always
  (if (or (field a overflow) (field a is-float))
      (f+ (field a fsum) (field a fcomp))
      (i64->f64 (field a isum))))
