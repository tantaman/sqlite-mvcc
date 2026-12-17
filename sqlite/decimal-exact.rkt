#lang bedrock

;; Exact conversion for the rare cases where 64 significant bits do not
;; decide which side of a halfway point a number lies on. Both directions
;; use the same unsigned long division. No locale, NUL copy or heap storage.
;;
;; A binary64 midpoint is an odd integer of at most 54 bits times a power
;; of two with exponent >= -1075. Its terminating decimal has at most 768
;; significant digits (54 * log10(2) + 1075 * log10(5) < 768). Keeping 800
;; and a sticky bit therefore distinguishes every midpoint. At the smallest
;; relevant magnitude, 1e-324, the largest denominator is 10^1123 (< 2^3731).
;; The numerator, when aligned, and twice the remainder fit in 4096 bits.

(provide decimal-exact-input decimal-exact-pair decimal-exact-scaled)

(define-struct Wide #:layout c
  [limbs : (Array u32 128)]
  [len : u64])

(define-fn (wide-new [n : u64]) -> Wide
  (let ([w (Wide (array-repeat 0 128) (if (> n #xffffffff) 2 1))])
    (let-view #:mut ([a (field w limbs)])
      (array-set! a 0 (trunc u32 n))
      (array-set! a 1 (trunc u32 (shr n 32))))
    w))

(define-fn (wide-len [w : (Ref Wide)]) -> u64 #:inline always
  #:ensures (and (> result 0) (<= result 128))
  (let ([n (field w len)]) (if (and (> n 0) (<= n 128)) n 1)))

(define-fn (wide-bits [w : (Ref Wide)]) -> i32
  (let ([n (wide-len w)])
    (let-view ([a (field w limbs)])
      (- (* (trunc i32 n) 32) (zext i32 (clz (array-ref a (-! n 1))))))))

;; w := w * m + b. A complete limb product and carry fit in 64 bits.
(define-fn (wide-mul! [w : (Mut Wide)] [m : u32] [b : u32]) -> Unit
  (let* ([n (wide-len w)]
         [carry
          (let-view #:mut ([a (field w limbs)])
            (loop ([i : u64 0] [c : u64 (zext u64 b)])
              (if (< i n)
                  (let ([v (+ (* (zext u64 (array-ref a i)) (zext u64 m)) c)])
                    (array-set! a i (trunc u32 v))
                    (recur (+! i 1) (shr v 32)))
                  c)))])
    (when (and (!= carry 0) (< n 128))
      (let-view #:mut ([a (field w limbs)]) (array-set! a n (trunc u32 carry)))
      (set-field! w len (+! n 1)))))

(define-fn (wide-shift! [w : (Mut Wide)] [k : i32]) -> Unit
  (loop ([left : i32 k])
    (cond
      [(>= left 31) (wide-mul! w #x80000000 0) (recur (- left 31))]
      [(> left 0) (wide-mul! w (shl (trunc u32 1) (bitand (zext u32 left) 31)) 0)]
      [else (void)])))

(define-fn (wide-scale! [w : (Mut Wide)] [e : i32]) -> Unit
  (loop ([left : i32 e])
    (cond
      [(>= left 9) (wide-mul! w 1000000000 0) (recur (- left 9))]
      [(> left 0) (wide-mul! w 10 0) (recur (- left 1))]
      [else (void)])))

(define-fn (wide-cmp [a : (Ref Wide)] [b : (Ref Wide)]) -> i32
  (let ([na (wide-len a)] [nb (wide-len b)])
    (cond
      [(< na nb) -1]
      [(> na nb) 1]
      [else
       (let-view ([x (field a limbs)] [y (field b limbs)])
         (loop ([i : u64 na]) #:invariant (<= i 128)
           (if (= i 0)
               0
               (let* ([j (-! i 1)] [u (array-ref x j)] [v (array-ref y j)])
                 (cond [(< u v) -1] [(> u v) 1] [else (recur j)])))))])))

;; a >= b. Canonical zero occupies one limb.
(define-fn (wide-sub! [a : (Mut Wide)] [b : (Ref Wide)]) -> Unit
  (let* ([na (wide-len a)] [nb (wide-len b)]
         [len
          (let-view #:mut ([x (field a limbs)])
            (let-view ([y (field b limbs)])
              (loop ([i : u64 0] [borrow : u64 0] [used : u64 1])
                (if (< i na)
                    (let* ([v : u64 (if (< i nb) (zext u64 (array-ref y i)) 0)]
                           [d (- (- (zext u64 (array-ref x i)) v) borrow)]
                           [low (trunc u32 d)])
                      (array-set! x i low)
                      (recur (+! i 1) (shr d 63) (if (= low 0) used (+! i 1))))
                    used))))])
    (set-field! a len len)))

;; Normalize the nonzero ratio a / b into [1, 2), returning its binary exponent.
(define-fn (normalize! [a : (Mut Wide)] [b : (Mut Wide)]) -> i32
  (let ([e (- (wide-bits a) (wide-bits b))])
    (if (< e 0) (wide-shift! a (neg e)) (wide-shift! b e))
    (if (< (wide-cmp a b) 0)
        (begin (wide-mul! a 2 0) (- e 1))
        e)))

;; Take k leading bits of the normalized ratio and round to nearest even.
;; A discarded nonzero decimal suffix pushes an exact tie upward.
(define-fn (rounded! [a : (Mut Wide)] [b : (Ref Wide)] [k : i32] [sticky : bool]) -> u64
  (loop ([i : i32 k] [q : u64 0])
    (if (> i 0)
        (let ([take (>= (wide-cmp a b) 0)])
          (when take (wide-sub! a b))
          (wide-mul! a 2 0)
          (recur (- i 1) (bitor (shl q 1) (if take 1 0))))
        (let ([c (wide-cmp a b)])
          (if (or (> c 0) (and (= c 0) (or sticky (!= (bitand q 1) 0))))
              (+ q 1) q)))))

(define-fn (to-f64! [a : (Mut Wide)] [q : i32] [sticky : bool]) -> f64
  (let ([b (wide-new 1)])
    (if (< q 0) (wide-scale! b (neg q)) (wide-scale! a q))
    (let ([e (normalize! a b)])
      (cond
        [(> e 1023) (bits->f64 #x7ff0000000000000)]
        [(< e -1075) 0.0]
        [(< e -1022) (bits->f64 (rounded! a b (+ e 1075) sticky))]
        [else
         (let ([biased (shl (zext u64 (+ e 1022)) 52)])
           (bits->f64 (+ biased (rounded! a b 53 sticky))))]))))

;; m * 10^q, used when restoring SQLite printf/round output.
(define-fn (decimal-exact-pair [m : u64] [q : i32]) -> f64 #:inline never
  (cond
    [(or (= m 0) (< q -343)) 0.0]
    [(> q 308) (bits->f64 #x7ff0000000000000)]
    [else (let ([a (wide-new m)]) (to-f64! a q #f))]))

;; Input slice holds just the significand (possibly with a decimal point).
;; 'decade' is the exponent of its first nonzero digit, including any e/E.
(define-fn (decimal-exact-input [s : (Ref (Slice u8 n))] [n : u64] [decade : i64]) -> f64
  #:inline never
  (cond
    [(< decade -324) 0.0]
    [(> decade 308) (bits->f64 #x7ff0000000000000)]
    [else
     (let ([a (wide-new 0)])
       (loop ([i : u64 0] [digits : i32 0] [sticky : bool #f])
         (if (< i n)
             (let ([digit (- (slice-ref s i) 48)])
               (cond
                 [(or (> digit 9) (and (= digits 0) (= digit 0)))
                  (recur (+! i 1) digits sticky)]
                 [(< digits 800)
                  (wide-mul! a 10 (zext u32 digit))
                  (recur (+! i 1) (+ digits 1) sticky)]
                 [else (recur (+! i 1) digits (or sticky (!= digit 0)))]))
             (if (= digits 0)
                 0.0
                 (to-f64! a (- (+ (trunc i32 decade) 1) digits) sticky)))))]))

;; For correctly rounded %e / %f / %g. Here d = m * 2^(e-63).
;; UINT64_MAX signals that the caller should use a wider formatter.
(define-fn (decimal-exact-scaled [m : u64] [e : i32] [s : i32]) -> u64 #:inline never
  (if (or (= m 0) (< e -1074) (> e 1023) (< s -342) (> s 342))
      #xffffffffffffffff
      (let ([a (wide-new m)] [b (wide-new 1)])
        (if (< e 63) (wide-shift! b (- 63 e)) (wide-shift! a (- e 63)))
        (if (< s 0) (wide-scale! b (neg s)) (wide-scale! a s))
        (let ([bits (normalize! a b)])
          (cond
            [(< bits -1) 0]
            [(> bits 62) #xffffffffffffffff]
            [else (rounded! a b (+ bits 1) #f)])))))
