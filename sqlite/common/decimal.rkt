#lang bedrock

;; SQLite decimal conversions. Keep SQL printf's decimal half-up rules
;; separate from binary64 parsing and %g's nearest-even rounding.
(require "decimal-tables.rkt" "decimal-exact.rkt")
(provide decimal-pow10 decimal-to-double decimal-round
         PrintDecimal printf-decimal
         decimal-f64-to-i64 decimal-parse-int decimal-strict-int!
         decimal-float-arith? decimal-lex-number!
         ParsedDecimal parse-decimal decimal-parse-real decimal-strict-real!
         decimal-uint! decimal-format-int!
         decimal-fmt-double decimal-fmt-g15 decimal-format-real!
         decimal-format-real-exact! decimal-format-real-quoted!)

;; Read-only `.rodata` decimal lookup tables are provided by `decimal-tables.rkt`.

(define-fn (decimal-finite? [d : f64]) -> bool #:inline always
  (!= (bitand (f64->bits d) #x7ff0000000000000) #x7ff0000000000000))

;; For q in [-342,342], 10^q = (scale-sig(q) + t) * 2^scale-exponent(q)
;; with 0 <= t < 1. See decimal-tables.rkt for the compile-time check.
(define-fn (scale-sig [q : i32]) -> u64 #:inline always
  (let ([i (zext u64 (+ q 342))])
    (if (< i 685) (array-ref SCALE_SIGNIFICAND i) 0)))

(define-fn (scale-exponent [q : i32]) -> i32 #:inline always
  (- (shr (* q 108853) 15) 63))

(define-fn (decimal-pow10 [q : i32]) -> u64 #:inline always
  #:ensures (> result 0)
  (let* ([i (zext u64 q)] [p : u64 (if (< i 20) (array-ref INTEGER_POW10 i) 1)])
    (if (> p 0) p 1)))

(define-fn (small-pow10 [q : i32]) -> f64 #:inline always
  (let ([i (zext u64 q)])
    (if (< i 23) (array-ref EXACT_POW10 i) 1.0)))

(define-fn (scale-low [q : i32]) -> u64 #:inline always
  (let ([i (zext u64 (+ q 342))])
    (if (< i 685) (array-ref SCALE_TAIL i) 0)))

;; For a product one unit below or exactly at halfway, look at the low
;; half. Powers 10^0..10^27 fit exactly in the first 64 bits; 10^28..10^55
;; fit in 128 bits. A negative exponent or a larger power always has a
;; positive discarded suffix. A carry raises the high word by one.
(define-fn (resolve-half [m : u64] [sig : u64] [q : i32] [at-half : bool] [whole : u64]) -> u64
  (let ([low (* m sig)])
    (cond
      [at-half
       (if (or (!= low 0) (< q 0) (> q 27) (!= (bitand whole 1) 0)) (+ whole 1) whole)]
      [(and (>= q 0) (<= q 27)) whole]
      [else
       (let* ([tail (scale-low q)] [sum (+ low (mul-hi m tail))])
         (cond
           [(< sum low)
            (if (or (!= sum 0) (< q 0) (> q 55) (!= (* m tail) 0) (!= (bitand whole 1) 0))
                (+ whole 1) whole)]
           ;; Even 128 bits cannot distinguish this tie. Ask the exact
           ;; converter to compare the full integer numerator and divisor.
           [(and (= sum #xffffffffffffffff) (or (< q 0) (> q 55))) #xffffffffffffffff]
           [else whole]))])))

;; The exact scaled product is in [high, high+2): one unit for the low
;; half of the product and less than one from truncating the table entry.
(define-fn (rounded-high [m : u64] [sig : u64] [q : i32] [high : u64]
                         [shift : u64] [strict : bool]) -> u64 #:inline always
  (let* ([half (shl (trunc u64 1) (bitand (- shift 1) 63))]
         [r (bitand high (- (* half 2) 1))]
         [whole : u64 (if (= shift 64) 0 (shr high (bitand shift 63)))])
    (cond
      [(< r (- half 1)) whole]
      [(> r half) (+ whole 1)]
      ;; Some libcs retain a zero after a decimal tie in %g. The optional
      ;; snprintf shortcut explicitly declines these cases.
      [strict #xffffffffffffffff]
      [else (resolve-half m sig q (= r half) whole)])))

;; Return false only if the exact path is needed. Subnormals round once,
;; directly in the units of their least significant bit (2^-1074).
(define-fn (decimal-to-double [m : u64] [q : i32] [out : (Mut f64)]) -> bool
  #:inline always
  (cond
    [(= m 0) (mut-set! out 0.0) #t]
    [(or (< q -342) (> q 342)) #f]
    [else
     (let* ([left (zext u64 (clz m))] [a (shl m (bitand left 63))]
            [sig (scale-sig q)] [high (mul-hi a sig)]
            [shift : i32 (if (!= (shr high 63) 0) 11 10)]
            [biased (+ (- (scale-exponent q) (trunc i32 left)) (+ 1139 shift))]
            [k (if (< biased 1) (- (+ shift 1) biased) shift)])
       (cond
         [(> biased 2046) (mut-set! out (bits->f64 #x7ff0000000000000)) #t]
         [(> k 64) (mut-set! out 0.0) #t]
         [else
          (let* ([rounded (rounded-high a sig q high (zext u64 k) #f)]
                 [exp : i32 (if (> biased 1) (- biased 1) 0)])
            (if (= rounded #xffffffffffffffff) #f
                (begin
                  (mut-set! out (bits->f64 (+ (shl (zext u64 exp) 52) rounded)))
                  #t)))]))]))

(define-fn (from-pair [m : u64] [q : i32]) -> f64 #:inline always
  ;; Clinger's fast path uses one correctly rounded operation when the
  ;; mantissa and power of ten both fit exactly in binary64.
  (cond
    [(= q 0) (u64->f64 m)]
    [(and (<= m #x20000000000000) (>= q -22) (<= q 22))
     (if (< q 0)
         (f/ (u64->f64 m) (small-pow10 (neg q)))
         (f* (u64->f64 m) (small-pow10 q)))]
    [else
     (let ([r : f64 0.0])
       (if (decimal-to-double m q r) r (decimal-exact-pair m q)))]))

;; Normalized binary64 magnitude m * 2^(e - 63), including subnormals.
(define-struct Binary #:layout c [m : u64] [e : i32])

(define-fn (binary-parts [d : f64]) -> Binary #:inline always
  (let* ([bits (bitand (f64->bits d) #x7fffffffffffffff)]
         [e (- (trunc i32 (shr bits 52)) 1023)])
    (if (= e -1023)
        (let ([leading (zext u64 (clz bits))])
          (Binary (shl bits (bitand leading 63)) (- -1011 (trunc i32 leading))))
        (Binary (bitor (shl bits 11) #x8000000000000000) e))))

;; floor(log10(2^e)) for binary64 exponents -1074..1023.
(define-fn (decade [e : i32]) -> i32 #:inline always
  (trunc i32 (shr (* (sext i64 e) 1292913986) 32)))

;; Value = sig * 10^(exp10 + 1 - digits).
(define-struct PrintDecimal #:layout c [sig : u64] [digits : i32] [exp10 : i32])

(define-fn (round-digits [n : u64] [nd : i32] [x : i32] [keep : i32]) -> PrintDecimal
  (cond
    [(< keep 0) (PrintDecimal 0 1 0)]
    [(>= keep nd) (PrintDecimal n nd x)]
    [else
     (let* ([divisor (decimal-pow10 (- nd keep))]
            [rounded (/ (+ n (shr divisor 1)) divisor)])
       (cond
         [(= rounded 0) (PrintDecimal 0 1 0)]
         [(= rounded (decimal-pow10 keep)) (PrintDecimal 1 1 (+ x 1))]
         [else (PrintDecimal rounded keep x)]))]))

;; At 17 significant digits SQLite's ! form can abbreviate trailing
;; runs of zeros or nines, provided the original value still round trips.
(define-fn (abbreviate [n : u64] [nd : i32] [x : i32] [d : f64]) -> PrintDecimal
  (let* ([scale (decimal-pow10 (- nd 14))]
         [shorter (/ (+ n (shr scale 1)) scale)]
         [candidate (* shorter scale)])
    (if (and (if (>= n candidate)
                 (and (< (- n candidate) (/ scale 100)) (= (rem shorter 10) 0))
                 (<= (- candidate n) (/ scale 100)))
             (f= (from-pair shorter (- x 13)) d))
        (if (= shorter 100000000000000)
            (PrintDecimal 1 1 (+ x 1))
            (PrintDecimal shorter 14 x))
        (round-digits n nd x 17))))

(define-fn (printf-decimal [d : f64] [spec : u8] [prec : i32] [bang : bool]) -> PrintDecimal
  #:inline always
  (cond
    [(f= d 0.0) (PrintDecimal 0 1 0)]
    [(not (decimal-finite? d)) (PrintDecimal 9 1 999)]
    [else
     ;; 10^x <= d < 20*10^x. Keep one guard digit, or use the full
     ;; mantissa for fixed-point and extended precision formats.
     (let* ([general (= (bitor spec 32) 103)]
            [fixed (= spec 102)]
            [requested (if general (if (= prec 0) 1 prec) (+ prec 1))]
            [full (or fixed (> requested 16))]
            [q : i32 (if full 17 requested)]
            [b (binary-parts d)]
            [e (field b e)] [x (decade e)]
            [s (- q x)]
            [shift (neg (+ (+ e (scale-exponent s)) 1))])
       (if (or (and fixed (< (+ (+ x 1) prec) 0)) (< shift 1) (> shift 63))
           (PrintDecimal 0 1 0)
           (let* ([hi (mul-hi (field b m) (scale-sig s))]
                  [k (bitand (zext u64 shift) 63)]
                  [n (+ (shr hi k) (if full (bitand (shr hi (bitand (- k 1) 63)) 1) 0))]
                  [extra : i32 (if (>= n (decimal-pow10 (+ q 1))) 1 0)]
                  [nd (+ (+ q 1) extra)]
                  [exp (+ x extra)]
                  [want (if fixed (+ (+ exp 1) prec) requested)]
                  [keep : i32 (if (and (not bang) (> want 16)) 16 want)])
             (cond
               ;; With one guard digit the only divisors are 10 or 100.
               ;; Keep the divisions constant, including at a power of ten.
               [(not full)
                (let ([rounded (if (= extra 0) (/ (+ n 5) 10) (/ (+ n 50) 100))])
                  (if (= rounded (decimal-pow10 q))
                      (PrintDecimal 1 1 (+ exp 1))
                      (PrintDecimal rounded q exp)))]
               [(and bang (= keep 17)) (abbreviate n nd exp d)]
               [else (round-digits n nd exp keep)]))))]))

(define-fn (round-fraction [a : f64] [p : i32]) -> f64
  #:inline never
  ;; Fractional decimal places use %!.*f then parse, avoiding binary
  ;; double rounding (e.g. 2.675). Keep the general conversion out of
  ;; the hot path for large or tiny magnitudes and integral rounds.
  (let ([v (printf-decimal a 102 p #t)])
    (from-pair (field v sig) (- (+ (field v exp10) 1) (field v digits)))))

(define-fn (decimal-round-mid [a : f64] [p : u64]) -> f64
  #:inline never
  ;; Away from `.5` ties with exact `10^p` (p <= 15) and `a * 10^p < 2^40`
  ;; (max product error <= 2^-13 < 0.001), `m / 10^p` is exact IEEE-754
  ;; correctly rounded division; ties fall back to `round-fraction`.
  (if (<= p 15)
      (let* ([scale (small-pow10 (trunc i32 p))]
             [scaled (f* a scale)])
        (if (f< scaled 1099511627776.0)
            (let* ([lo (f64->i64 scaled)]
                   [frac (f- scaled (i64->f64 lo))])
              (cond
                [(f< frac 0.499) (f/ (i64->f64 lo) scale)]
                [(f> frac 0.501) (f/ (i64->f64 (+ lo 1)) scale)]
                [else (round-fraction a (trunc i32 p))]))
            (round-fraction a (trunc i32 p))))
      (round-fraction a (trunc i32 p))))

(define-fn (decimal-round [x : f64] [digits : i64]) -> f64
  #:inline always
  (let* ([bits (f64->bits x)]
         [abits (bitand bits #x7fffffffffffffff)])
    (if (<= digits 0)
        ;; Values >= 2^52 in magnitude are already integral. Leave NaNs/Infs alone.
        (if (< abits #x4330000000000000)
            (i64->f64 (f64->i64 (f+ x (if (f< x 0.0) -0.5 0.5))))
            x)
        ;; 0.5 * 16^-p is an exact lower bound for 0.5 * 10^-p; >= 2^52 is
        ;; already integral and NaN/Inf have abits >= #x7ff0000000000000.
        ;; Test `tiny <= |x| < 2^52` in one unsigned range check so extreme
        ;; random exponents stay branch-predictable and select branchlessly.
        (let* ([p : u64 (if (> digits 30) 30 (zext u64 digits))]
               [tiny-bits (shl (- 1022 (* 4 p)) 52)])
          (if (< (- abits tiny-bits) (- #x4330000000000000 tiny-bits))
              (let ([r (decimal-round-mid (bits->f64 abits) p)])
                (bits->f64 (bitor (f64->bits r) (bitand bits #x8000000000000000))))
              (let ([zbits (if (= abits 0) 0 (bitand bits #x8000000000000000))])
                (bits->f64 (if (< abits tiny-bits) zbits bits))))))))

;; Text input. No temporary NUL terminator: SQL input can be a slice
;; embedded in a larger page, and a numeric prefix can be arbitrarily long.

(define-fn (decimal-f64-to-i64 [v : f64]) -> i64 #:inline always
  (cond
    [(f-nan? v) 0]
    [(f>= v 9223372036854775808.0) 9223372036854775807]
    [(f<= v -9223372036854775808.0) -9223372036854775808]
    [else (f64->i64 v)]))

(define-fn (at [s : (Ref (Slice u8 n))] [n : u64] [i : u64]) -> u8 #:inline always
  (if (< i n) (slice-ref s i) 0))

(define-fn (skip-space [s : (Ref (Slice u8 n))] [n : u64] [start : u64]) -> u64
  #:inline always
  (loop ([i : u64 start])
    (if (< i n)
        (let ([c (slice-ref s i)])
          (if (or (= c 32) (<= (- c 9) 4)) (recur (+! i 1)) i))
        i)))

(define-fn (skip-sign [c : u8] [i : u64]) -> u64 #:inline always
  (if (or (= c 43) (= c 45)) (+ i 1) i))

(define-struct Digits #:layout c [m : u64] [nd : i64] [end : u64])

;; Short inputs fit in the accumulator even if every byte is a digit.
;; No overflow guard, leading-zero scan or wide load in this common case.
(define-fn (short-digits [s : (Ref (Slice u8 n))] [n : u64]
                         [start : u64] [initial : u64] [count : i64]) -> Digits #:inline always
  (loop ([i : u64 start] [m : u64 initial])
    (let ([digit (- (at s n i) 48)])
      (if (<= digit 9)
          (recur (+ i 1) (+ (* m 10) (zext u64 digit)))
          (Digits m (+ count (sext i64 (- i start))) i)))))

;; Read eight ASCII digits in one unaligned load when a long run is
;; available. The first non-digit sets a high bit in at least one of the
;; two expressions; earlier valid bytes cannot carry or borrow into it.
;; Combine adjacent bytes in pairs, then groups of four, then eight.
(define-fn (eight-digits [s : (Ref (Slice u8 n))] [n : u64] [i : u64]) -> u64
  #:inline always
  (if (and (<= i n) (>= (- n i) 8))
      (let* ([a (load-le u64 s i)] [d (- a #x3030303030303030)]
             [bad (bitand (bitor d (+ a #x4646464646464646)) #x8080808080808080)])
        (if (= bad 0)
            (let* ([pairs (bitand (+ (* d 10) (shr d 8)) #x00ff00ff00ff00ff)]
                   [quads (bitand (+ (* pairs 100) (shr pairs 16)) #x0000ffff0000ffff)])
              (+ (* (bitand quads 65535) 10000) (shr quads 32)))
            100000000))
      100000000))

;; On overflow saturate the prefix value but leave its first excess digit
;; unconsumed. Strict conversion then fails, and arithmetic promotes to REAL.
(define-struct IntegerPrefix #:layout c [value : i64] [end : u64])

(define-fn (long-integer-prefix [s : (Ref (Slice u8 n))] [n : u64]
                           [start : u64] [minus : bool]) -> IntegerPrefix #:inline always
  (let* ([group (eight-digits s n start)] [fast (< group 100000000)])
    (loop ([i : u64 (if fast (+ start 8) start)] [m : u64 (if fast group 0)])
      (let ([digit (- (at s n i) 48)])
        (cond
          [(> digit 9)
           (let ([v (sext i64 m)])
             (IntegerPrefix (if minus (neg v) v) i))]
          [(or (> m 922337203685477580)
               (and (= m 922337203685477580) (> digit (if minus 8 7))))
           (IntegerPrefix (if minus -9223372036854775808 9223372036854775807) i)]
          [else (recur (+ i 1) (+ (* m 10) (zext u64 digit)))])))))

(define-fn (integer-prefix [s : (Ref (Slice u8 n))] [n : u64]
                           [start : u64] [minus : bool]) -> IntegerPrefix #:inline always
  (if (< n 8)
      (let* ([v (short-digits s n start 0 0)] [m (sext i64 (field v m))])
        (IntegerPrefix (if minus (neg m) m) (field v end)))
      (long-integer-prefix s n start minus)))

(define-fn (decimal-parse-int [s : (Ref (Slice u8 n))] [n : u64]) -> i64
  (let* ([p (skip-space s n 0)] [c (at s n p)])
    (field (integer-prefix s n (skip-sign c p) (= c 45)) value)))

(define-fn (decimal-strict-int! [s : (Ref (Slice u8 n))] [n : u64] [out : (Mut i64)]) -> i32
  (let* ([p (skip-space s n 0)] [c (at s n p)] [start (skip-sign c p)]
         [v (integer-prefix s n start (= c 45))] [end (field v end)])
    (if (and (> end start) (= (skip-space s n end) n))
        (begin (mut-set! out (field v value)) 1) 0)))

;; Arithmetic uses a decimal prefix, including a dot or a well-formed
;; exponent. Integer overflow promotes to REAL; leading zeroes alone do not.
(define-fn (decimal-float-arith? [s : (Ref (Slice u8 n))] [n : u64]) -> bool
  (let* ([p (skip-space s n 0)] [c (at s n p)] [start (skip-sign c p)]
         [v (integer-prefix s n start (= c 45))] [i (field v end)]
         [ch (at s n i)])
    (cond
      [(<= (- ch 48) 9) #t]
      [(= ch 46) (or (> i start) (<= (- (at s n (+ i 1)) 48) 9))]
      [(and (> i start) (= (bitor ch 32) 101))
       (let* ([j (+ i 1)] [k (skip-sign (at s n j) j)])
         (<= (- (at s n k) 48) 9))]
      [else #f])))

;; Keep the leading 19 significant digits in one unsigned word. Count
;; later digits for the exponent even when their value can be ignored.
(define-fn (long-digits [s : (Ref (Slice u8 n))] [n : u64]
                        [start : u64] [initial : u64] [count : i64]) -> Digits
  #:inline always
  (let* ([p (if (= initial 0)
                (loop ([i : u64 start])
                  (if (= (at s n i) 48) (recur (+ i 1)) i))
                start)]
         [limit (if (< count 19) (+ p (zext u64 (- 19 count))) p)]
         [group : u64 (if (<= count 11) (eight-digits s n p) 100000000)]
         [fast (< group 100000000)])
    (loop ([i : u64 (if fast (+ p 8) p)]
           [m : u64 (if fast (+ (* initial 100000000) group) initial)])
      (let ([digit (- (at s n i) 48)])
        (if (and (<= digit 9) (< i limit))
            (recur (+ i 1) (+ (* m 10) (zext u64 digit)))
            (let ([end (loop ([j : u64 i])
                         (if (<= (- (at s n j) 48) 9) (recur (+ j 1)) j))])
              (Digits m (+ count (sext i64 (- end p))) end)))))))

(define-fn (scan-digits [s : (Ref (Slice u8 n))] [n : u64]
                        [start : u64] [initial : u64] [count : i64]) -> Digits #:inline always
  (if (< n 8) (short-digits s n start initial count) (long-digits s n start initial count)))

(define-struct Exponent #:layout c [q : i64] [end : u64])

;; An incomplete exponent is not part of the numeric prefix (e.g. '1e+').
(define-fn (scan-exponent [s : (Ref (Slice u8 n))] [n : u64] [e : u64]) -> Exponent
  (let* ([c (at s n (+ e 1))] [start (skip-sign c (+ e 1))])
    (loop ([i : u64 start] [q : i64 0])
      (let ([digit (- (at s n i) 48)])
        (cond
          [(> digit 9) (Exponent (if (= c 45) (neg q) q) (if (> i start) i e))]
          ;; Saturate only beyond any possible cancellation by the
          ;; significand length, and still consume all exponent digits.
          [(>= q 100000000000000000) (recur (+ i 1) q)]
          [else (recur (+ i 1) (+ (* q 10) (zext i64 digit)))])))))

(define-fn (long-magnitude [s : (Ref (Slice u8 n))] [n : u64] [start : u64]
                           [end : u64] [m : u64] [x : i64]) -> f64
  #:inline never
  ;; If both ends of the interval for a truncated decimal convert to
  ;; the same binary64, the discarded suffix cannot affect rounding.
  (let ([lo : f64 0.0] [hi : f64 0.0] [q (- (trunc i32 x) 18)])
    (cond
      [(and (decimal-to-double m q lo) (decimal-to-double (+ m 1) q hi) (f= lo hi)) lo]
      [(and (<= start end) (<= end n))
       (let ([k (-! end start)])
         (let-view ([digits (sub-slice s start k)])
           (decimal-exact-input digits k x)))]
      [else 0.0])))

(define-struct ParsedDecimal #:layout c [value : f64] [complete : bool])

(define-struct RealPrefix #:layout c [mag : f64] [end : u64])

(define-fn (finish-real [s : (Ref (Slice u8 n))] [n : u64] [start : u64]
                        [whole : Digits] [literal : bool]) -> RealPrefix
  #:inline always
  (let* ([dot (field whole end)]
         [frac (if (= (at s n dot) 46) (+ dot 1) dot)]
         [digits (if (= dot frac) whole
                     (scan-digits s n frac (field whole m) (field whole nd)))]
         [end (field digits end)])
    (if (and (= dot start) (= end frac))
        (RealPrefix 0.0 start)
        (let* ([has-exp (= (bitor (at s n end) 32) 101)]
               [ex (if has-exp (scan-exponent s n end) (Exponent 0 end))]
               [m (field digits m)] [nd (field digits nd)]
               [q (- (field ex q) (sext i64 (- end frac)))]
               [x (+ q (- nd 1))]
               [mag : f64
                    (cond
                      [(= m 0) 0.0]
                      [(<= nd 19)
                       (cond [(< q -342) 0.0]
                             [(> q 308) (bits->f64 #x7ff0000000000000)]
                             [else (from-pair m (trunc i32 q))])]
                      [(< x -324) 0.0]
                      [(> x 308) (bits->f64 #x7ff0000000000000)]
                      [else (long-magnitude s n start end m x)])])
          ;; The lexer consumes an incomplete exponent marker and sign,
          ;; even though neither contributes to the numeric value.
          (RealPrefix mag
            (if (and literal has-exp (= (field ex end) end))
                (skip-sign (at s n (+ end 1)) (+ end 1))
                (field ex end)))))))

(define-fn (parse-real-prefix [s : (Ref (Slice u8 n))] [n : u64]) -> ParsedDecimal #:inline always
  (let* ([p (skip-space s n 0)] [c (at s n p)] [start (skip-sign c p)]
         [whole (scan-digits s n start 0 0)]
         [v (finish-real s n start whole #f)] [end (field v end)] [mag (field v mag)])
    (ParsedDecimal (if (and (= c 45) (> end start)) (fneg mag) mag)
                   (and (> end start) (= (skip-space s n end) n)))))

;; Hexadecimal notation is only recognized in SQL literals. Like
;; strtoull(...,16), values wider than 64 bits saturate to UINT64_MAX.
(define-fn (lex-hex! [s : (Ref (Slice u8 n))] [n : u64] [out : (Mut i64)]) -> u64
  (loop ([i : u64 2] [m : u64 0])
    (let* ([c (at s n i)] [d (- c 48)] [a (- (bitor c 32) 97)])
      (if (or (<= d 9) (<= a 5))
          (let ([digit : u8 (if (<= d 9) d (+ a 10))])
            (recur (+ i 1) (if (> m #x0fffffffffffffff) #xffffffffffffffff
                               (bitor (shl m 4) (zext u64 digit)))))
          (begin (mut-set! out (sext i64 m)) i)))))

;; Called at the first digit (or a dot followed by a digit). Scan the
;; integer prefix once and reuse it for a real or overflowing literal.
;; Return 1 for an integer and 0 for a real, writing only that output.
(define-fn (decimal-lex-number! [s : (Ref (Slice u8 n))] [n : u64]
                               [len : (Mut u64)] [iv : (Mut i64)] [fv : (Mut f64)]) -> i32
  (if (and (= (at s n 0) 48) (= (bitor (at s n 1) 32) 120))
      (begin (mut-set! len (lex-hex! s n iv)) 1)
      (let* ([whole (scan-digits s n 0 0 0)] [end (field whole end)]
             [c (at s n end)] [m (field whole m)])
        (if (and (!= c 46) (!= (bitor c 32) 101) (<= (field whole nd) 19)
                 (<= m #x7fffffffffffffff))
            (begin (mut-set! len end) (mut-set! iv (sext i64 m)) 1)
            (let ([v (finish-real s n 0 whole #t)])
              (mut-set! len (field v end)) (mut-set! fv (field v mag)) 0)))))

;; SQL date/time functions require a complete and finite number. Strict
;; numeric affinity checks accept a syntactically valid overflow to Inf.
(define-fn (parse-decimal [s : (Ref (Slice u8 n))] [n : u64]) -> ParsedDecimal
  (let ([v (parse-real-prefix s n)])
    (ParsedDecimal (field v value) (and (field v complete) (decimal-finite? (field v value))))))

(define-fn (decimal-parse-real [s : (Ref (Slice u8 n))] [n : u64]) -> f64
  (field (parse-real-prefix s n) value))

(define-fn (decimal-strict-real! [s : (Ref (Slice u8 n))] [n : u64] [out : (Mut f64)]) -> i32
  (let ([v (parse-real-prefix s n)])
    (if (field v complete) (begin (mut-set! out (field v value)) 1) 0)))

;; Integer output. Two digits at a time, in digit order on either endian.
(define-fn (pair [i : u64]) -> u16 #:inline always
  (if (< i 100) (array-ref DECIMAL_PAIR i) 0))

(define-fn (backward-digits! [out : (Mut (Slice u8 n))] [n : u64]
                             [end : u64] [value : u64]) -> u64
  #:inline always
  #:requires (<= end n)
  #:ensures (<= result end)
  (loop ([i : u64 end] [v : u64 value]) #:invariant (<= i end)
    (cond
      [(and (< v 10) (>= i 1))
       (slice-set! out (-! i 1) (+ (trunc u8 v) 48))
       (-! i 1)]
      [(>= i 2)
       (let ([j (-! i 2)])
         (store-le! u16 out j (pair (rem v 100)))
         (if (< v 100) j (recur j (/ v 100))))]
      [else i])))

(define-fn (write-four! [out : (Mut (Slice u8 n))] [n : u64] [off : u64] [v : u64]) -> Unit
  #:inline always
  #:requires (and (<= off 16) (<= (+ off 4) n))
  (store-le! u16 out off (pair (/ v 100)))
  (store-le! u16 out (+! off 2) (pair (rem v 100))))

(define-fn (write-eight! [out : (Mut (Slice u8 n))] [n : u64] [off : u64] [v : u64]) -> Unit
  #:inline always
  #:requires (and (<= off 12) (<= (+ off 8) n))
  (write-four! out n off (/ v 10000))
  (write-four! out n (+! off 4) (rem v 10000)))

(define-fn (leading-four! [out : (Mut (Slice u8 n))] [n : u64] [v : u64]) -> u64
  #:inline always
  #:requires (>= n 4)
  #:ensures (<= result 4)
  (cond
    [(< v 10) (slice-set! out 0 (+ (trunc u8 v) 48)) 1]
    [(< v 100) (store-le! u16 out 0 (pair v)) 2]
    [(< v 1000)
     (slice-set! out 0 (+ (trunc u8 (/ v 100)) 48))
     (store-le! u16 out 1 (pair (rem v 100)))
     3]
    [else (write-four! out n 0 v) 4]))

(define-fn (leading-eight! [out : (Mut (Slice u8 n))] [n : u64] [v : u64]) -> u64
  #:inline always
  #:requires (>= n 8)
  #:ensures (<= result 8)
  (if (< v 10000)
      (let ([k (leading-four! out n v)]) k)
      (let ([k (leading-four! out n (/ v 10000))])
        (write-four! out n k (rem v 10000))
        (+! k 4))))

;; Write directly into the caller's buffer, splitting into independent
;; eight-digit groups. Only the most significant group is variable width.
(define-fn (unsigned-digits! [out : (Mut (Slice u8 n))] [n : u64] [v : u64]) -> u64
  #:inline always
  #:requires (>= n 20)
  #:ensures (<= result 20)
  (cond
    [(< v 100000000) (let ([k (leading-eight! out n v)]) k)]
    [(< v 10000000000000000)
     (let ([k (leading-eight! out n (/ v 100000000))])
       (write-eight! out n k (rem v 100000000))
       (+! k 8))]
    [else
     (let ([k (leading-four! out n (/ v 10000000000000000))])
       (write-eight! out n k (rem (/ v 100000000) 100000000))
       (write-eight! out n (+! k 8) (rem v 100000000))
       (+! k 16))]))

(define-fn (decimal-uint! [out : (Mut (Slice u8 n))] [n : u64] [v : u64]) -> u64
  ;; Unsigned integer without terminator. Used inside larger strings.
  (if (>= n 20)
      (unsigned-digits! out n v)
      (let* ([tmp : (Array u8 20) (array-repeat 0 20)]
             [k (let-view #:mut ([dst (array-slice tmp)]) (backward-digits! dst 20 20 v))]
             [len (- 20 k)])
        (if (and (<= k 20) (<= len n))
            (begin (let-view ([src (array-slice tmp)]) (slice-copy! out 0 src k len)) len)
            0))))

(define-fn (smaller [a : u64] [b : u64]) -> u64 #:inline always
  #:ensures (and (<= result a) (<= result b))
  (if (< a b) a b))

(define-fn (copy-text! [out : (Mut (Slice u8 n))] [n : u64]
                       [src : (Ref (Slice u8 m))] [m : u64] [start : u64] [k : u64]) -> u64
  #:inline always
  #:requires (and (<= start m) (<= k (- m start)))
  (if (= n 0)
      0
      (let ([count (smaller k (-! n 1))])
        (slice-copy! out 0 src start count)
        (slice-set! out count 0)
        count)))

(define-fn (short-int-buffer! [v : i64] [out : (Mut (Slice u8 n))] [n : u64]) -> u64 #:inline never
  (let* ([tmp : (Array u8 21) (array-repeat 0 21)]
         [mag (zext u64 (if (< v 0) (neg v) v))]
         [start (let-view #:mut ([dst (array-slice tmp)]) (backward-digits! dst 21 21 mag))]
         [pos (smaller start 21)]
         [i (if (and (< v 0) (> pos 0))
                (begin (array-set! tmp (-! pos 1) 45) (-! pos 1)) pos)])
    (let-view ([src (array-slice tmp)])
      (if (<= i 21) (copy-text! out n src 21 i (-! 21 i)) 0))))

(define-fn (put-sign! [out : (Mut (Slice u8 n))] [n : u64] [v : i64]) -> u64 #:inline always
  #:requires (> n 0)
  #:ensures (<= result 1)
  (if (< v 0) (begin (slice-set! out 0 45) 1) 0))

(define-fn (decimal-format-int! [v : i64] [out : (Mut (Slice u8 n))] [n : u64]) -> u64
  (cond
    [(and (< (zext u64 v) 10) (>= n 2))
     (store-le! u16 out 0 (+ (trunc u16 v) 48)) 1]
    [(and (< (zext u64 v) 100) (>= n 3))
     (store-le! u16 out 0 (pair (zext u64 v))) (slice-set! out 2 0) 2]
    [(< n 21) (short-int-buffer! v out n)]
    [else
     (let* ([mag (zext u64 (if (< v 0) (neg v) v))]
            [start (put-sign! out n v)] [avail (-! n start)]
            [k (let-view #:mut ([body (sub-slice out start avail)])
                 (+ start (unsigned-digits! body avail mag)))])
       (if (< k n)
           (begin (slice-set! out k 0) k)
           0))]))

;; Correctly rounded %e/%f/%g. Like decimal-to-double, start with a
;; normalized 64x64 product. Here the discarded part is compared to 1/2
;; instead of being used as a printf guard digit.
(define-fn (scaled-nearest [m : u64] [e : i32] [s : i32] [strict : bool]) -> u64
  #:inline always
  (let ([shift (neg (+ (+ e (scale-exponent s)) 1))])
    (cond
      [(> shift 64) 0]
      [(< shift 2) (decimal-exact-scaled m e s)]
      [else
       (let* ([sig (scale-sig s)]
              [v (rounded-high m sig s (mul-hi m sig) (zext u64 shift) strict)])
         (if (and (not strict) (= v #xffffffffffffffff))
             (decimal-exact-scaled m e s) v))])))

;; The exponent estimate is a lower bound. When the binary significand
;; pushes the result past a decade, rescale from the original, unrounded
;; number to avoid rounding the last decimal digit twice.
(define-fn (nearest-digits [d : f64] [fixed : bool] [p : i32] [strict : bool]) -> PrintDecimal
  #:inline always
  (let* ([b (binary-parts d)] [m (field b m)] [e (field b e)]
         [x (decade e)] [s : i32 (if fixed p (- (- p 1) x))]
         [n (scaled-nearest m e s strict)])
    (cond
      [(or fixed (= n #xffffffffffffffff)) (PrintDecimal n 0 0)]
      [(< n (decimal-pow10 p)) (PrintDecimal n p x)]
      [(= n (decimal-pow10 p)) (PrintDecimal (decimal-pow10 (- p 1)) p (+ x 1))]
      [else (PrintDecimal (scaled-nearest m e (- s 1) strict) p (+ x 1))])))

;; Fixed-point digits end at column 25; significant digits start at
;; column 8 and extend at most to column 25. This leaves room on the
;; left for zeroes/sign and on the right for ".0" plus the exponent.
(define-struct Rendered #:layout c [start : u64] [end : u64])

(define-fn (with-exponent! [buf : (Mut (Slice u8 n))] [n : u64] [end : u64]
                           [op : u8] [x : i32]) -> u64 #:inline always
  #:requires (and (>= n 32) (<= end 27))
  (let* ([mag (zext u64 (if (< x 0) (neg x) x))]
         [at (+! end 2)])
    (slice-set! buf end (if (= (bitand op 32) 0) 69 101))
    (slice-set! buf (+! end 1) (if (< x 0) 45 43))
    (if (>= mag 100)
        (begin
          (slice-set! buf at (+ (trunc u8 (/ mag 100)) 48))
          (store-le! u16 buf (+! at 1) (pair (rem mag 100)))
          (+! at 3))
        (begin
          (store-le! u16 buf at (pair mag))
          (+! at 2)))))

;; Place a decimal point at the given column. When start < point < end,
;; move the integral digits one column to the left to make room.
(define-fn (place-point! [buf : (Mut (Slice u8 n))] [n : u64] [start : u64]
                         [point : u64] [end : u64] [alt : bool] [whole : bool]) -> Rendered
  #:inline always
  #:requires (and (>= n 32) (>= start 2) (>= point 2) (< start end) (<= end 27))
  (cond
    [(<= point start)
     (slice-fill! buf point (-! start point) 48)
     (store-be! u16 buf (-! point 2) #x302e)
     (Rendered (-! point 2) end)]
    [(< point end)
     (slice-move! buf (-! start 1) start (-! point start))
     (slice-set! buf (-! point 1) 46)
     (Rendered (-! start 1) end)]
    [whole (store-be! u16 buf end #x2e30) (Rendered start (+! end 2))]
    [alt (slice-set! buf end 46) (Rendered start (+! end 1))]
    [else (Rendered start end)]))

;; General format suppresses zeroes after the point. Remove them in
;; groups before materializing the digits; at most 16 can be discarded.
(define-fn (trim-significand [m : u64] [removable : i32]) -> u64 #:inline always
  (if (or (<= removable 0) (!= (rem m 10) 0))
      m
      (let* ([q8 (and (>= removable 8) (= (rem m 100000000) 0))]
             [v8 (if q8 (/ m 100000000) m)]
             [k8 (if q8 (- removable 8) removable)]
             [q4 (and (>= k8 4) (= (rem v8 10000) 0))]
             [v4 (if q4 (/ v8 10000) v8)]
             [k4 (if q4 (- k8 4) k8)]
             [q2 (and (>= k4 2) (= (rem v4 100) 0))]
             [v2 (if q2 (/ v4 100) v4)]
             [k2 (if q2 (- k4 2) k4)])
        (cond
          [(and (>= k2 2) (= (rem v2 100) 0)) (/ v2 100)]
          [(and (> k2 0) (= (rem v2 10) 0)) (/ v2 10)]
          [else v2]))))

(define-fn (render-number! [buf : (Mut (Slice u8 n))] [n : u64] [d : f64] [spec : u8]
                           [prec : i32] [alt : bool] [strict : bool] [sql : bool] [room : u64]) -> Rendered
  #:inline always
  #:requires (>= n 32)
  (let* ([general (= (bitor spec 32) 103)] [fixed (= spec 102)]
         [p : i32 (cond [general (if (= prec 0) 1 prec)] [fixed prec] [else (+ prec 1)])]
         [v (nearest-digits d fixed p strict)] [mag (field v sig)] [x (field v exp10)]
         [exp (and (not fixed) (or (not general) (< x -4) (>= x p)))]
         [room-after-point (if (or exp (< x 0)) (- p 1) (- (- p 1) x))]
         [value (if (and general (not alt)) (trim-significand mag room-after-point) mag)]
         [start : u64 (if fixed (backward-digits! buf n 25 value) 8)]
         [end : u64
              (if fixed 25
                  (let-view #:mut ([body (sub-slice buf 8 20)])
                    (+ 8 (unsigned-digits! body 20 value))))]
         [point : u64 (cond [fixed (- 25 (zext u64 p))]
                            [exp (+ start 1)]
                            [else (+ start (zext u64 (sext i64 (+ x 1))))])])
    (if (and (!= mag #xffffffffffffffff) (>= start 2) (>= point 2)
             (< start end) (<= end 25))
        (let* ([suffix : u64 (if exp (if (or (<= x -100) (>= x 100)) 5 4) 0)]
               [whole (and sql (< (+ (-! end start) (+ suffix 2)) room))]
               [v (place-point! buf n start point end alt whole)]
               [tail (field v end)])
          (if (and exp (<= tail 27))
              (Rendered (field v start) (with-exponent! buf n tail spec x)) v))
        (Rendered 0 0))))

(define-fn (render-special! [buf : (Mut (Slice u8 n))] [n : u64] [d : f64]
                            [sql : bool] [upper : bool] [room : u64]) -> Rendered
  #:requires (>= n 32)
  (cond
    [(f= d 0.0)
     (slice-set! buf 1 48)
     (if (and sql (>= room 4))
         (begin (store-be! u16 buf 2 #x2e30) (Rendered 1 4))
         (Rendered 1 2))]
    [(f-nan? d)
     (store-be! u16 buf 1 #x6e61) (slice-set! buf 3 110) (Rendered 1 4)]
    [else
     (slice-set! buf 1 (if upper 73 105))
     (store-be! u16 buf 2 #x6e66)
     (Rendered 1 4)]))

;; strict: the fast format C API returns -1 on unsupported inputs or
;; truncation. Plain %g returns snprintf's untruncated length. SQL real
;; text normalizes -0.0, includes .0 for whole reals and counts bytes used.
(define-fn (write-real! [out : (Mut (Slice u8 n))] [n : u64] [d : f64]
                        [spec : u8] [prec : i32] [alt : bool]
                        [strict : bool] [sql : bool] [upper : bool]) -> i32
  #:inline always
  (let* ([tmp : (Array u8 32) (array-repeat 0 32)]
         [minus (and (!= (shr (f64->bits d) 63) 0) (not (f-nan? d))
                     (or (not sql) (f!= d 0.0)))]
         [room (if (and minus (> n 0)) (-! n 1) n)]
         [v (let-view #:mut ([buf (array-slice tmp)])
              (if (and (decimal-finite? d) (f!= d 0.0))
                  (render-number! buf 32 d spec prec alt strict sql room)
                  (render-special! buf 32 d sql upper room)))]
         [pos (field v start)] [end (field v end)])
    (if (and (> pos 0) (< pos end) (<= end 32))
        (let* ([start (if minus (-! pos 1) pos)]
               [k (- end start)])
          (when minus (array-set! tmp (-! pos 1) 45))
          (if (and (< start end) (or (not strict) (< k n)))
              (let-view ([src (array-slice tmp)])
                (let ([used (copy-text! out n src 32 start k)])
                  (trunc i32 (if sql used k))))
              -1))
        -1)))

(define-fn (decimal-fmt-double [out : (Mut (Slice u8 n))] [n : u64] [spec : u8]
                               [alt : i32] [prec : i32] [d : f64]) -> i32
  (if (and (f> d 0.0) (decimal-finite? d) (>= prec 0) (<= prec 17)
           (or (= (bitor spec 32) 103)
               (and (= (bitor spec 32) 101) (< prec 17))
               (and (= spec 102) (f< d 1e17))))
      (write-real! out n d spec prec (!= alt 0) #t #f #f)
      -1))

(define-fn (decimal-fmt-g15 [out : (Mut (Slice u8 n))] [n : u64] [d : f64]) -> i32
  (write-real! out n d 103 15 #f #f #f #f))

(define-fn (decimal-format-real! [d : f64] [out : (Mut (Slice u8 n))] [n : u64]
                                 [upper : bool]) -> u64
  (let ([used (write-real! out n d 103 15 #f #f #t upper)])
    (if (> used 0) (zext u64 used) 0)))

;; Like decimal-format-real!, but the text always reads back as the same
;; double: it has the fewest of 15, 16 or 17 significant digits that do,
;; and -0.0 keeps its sign. Not for text that SQL sees.
(define-fn (decimal-format-real-exact! [d : f64] [out : (Mut (Slice u8 n))] [n : u64]) -> u64
  (if (and (= (f64->bits d) #x8000000000000000) (>= n 4))
      (begin (store-be! u32 out 0 #x2d302e30) 4)
      (loop ([digits : i32 15])
        (let* ([used (write-real! out n d 103 digits #f #f #t #t)]
               [k : u64 (if (> used 0) (min (zext u64 used) n) 0)]
               [same (or (>= digits 17) (not (decimal-finite? d))
                         (let-view ([text (sub-slice out 0 k)])
                           (f= (decimal-parse-real text k) d)))])
          (if same k (recur (+ digits 1)))))))

;; hi + lo, with about 106 significant bits.
(define-struct DoubleDouble #:layout c [hi : f64] [lo : f64])

(define-fn (high-bits [x : f64]) -> f64 #:inline always
  (bits->f64 (bitand (f64->bits x) #xfffffffffc000000)))

;; a * (y + yy) after Dekker, with SQLite's order of operations.
(define-fn (times [a : DoubleDouble] [y : f64] [yy : f64]) -> DoubleDouble
  (let* ([x (field a hi)] [hx (high-bits x)] [tx (f- x hx)]
         [hy (high-bits y)] [ty (f- y hy)]
         [p (f* hx hy)] [q (f+ (f* hx ty) (f* tx hy))]
         [c (f+ p q)]
         [cc (f+ (f+ (f- p c) q) (f* tx ty))]
         [cc2 (f+ (f+ (f* x yy) (f* (field a lo) y)) cc)]
         [hi (f+ c cc2)])
    (DoubleDouble hi (f+ (f- c hi) cc2))))

;; The 18 or 19 digits that sqlite3FpDecode of SQLite 3.51 finds for d > 0,
;; as the value sig * 10^q. Its powers of ten are not exact. Far from 1.0 the
;; digits can belong to a neighbor of d.
(define-struct SqliteDigits #:layout c [sig : u64] [q : i32])
(define-fn (sqlite-digits [d : f64]) -> SqliteDigits
  (var [r : DoubleDouble (DoubleDouble d 0.0)])
  (var [q : i32 0])
  (if (f> d 9.223372036854774784e18)
      (begin
        (while (f> (field r hi) 9.223372036854774784e118)
          (set! q (+ q 100)) (set! r (times r 1.0e-100 -1.99918998026028836196e-117)))
        (while (f> (field r hi) 9.223372036854774784e28)
          (set! q (+ q 10)) (set! r (times r 1.0e-10 -3.6432197315497741579e-27)))
        (while (f> (field r hi) 9.223372036854774784e18)
          (set! q (+ q 1)) (set! r (times r 1.0e-1 -5.5511151231257827021e-18))))
      (begin
        (while (f< (field r hi) 9.223372036854774784e-83)
          (set! q (- q 100)) (set! r (times r 1.0e100 -1.5902891109759918046e83)))
        (while (f< (field r hi) 9.223372036854774784e7)
          (set! q (- q 10)) (set! r (times r 1.0e10 0.0)))
        (while (f< (field r hi) 9.22337203685477478e17)
          (set! q (- q 1)) (set! r (times r 1.0e1 0.0)))))
  (let ([hi (zext u64 (f64->i64 (field r hi)))] [lo (field r lo)])
    (SqliteDigits (if (f< lo 0.0)
                      (- hi (zext u64 (f64->i64 (f- 0.0 lo))))
                      (+ hi (zext u64 (f64->i64 lo))))
                  q)))

;; The text of quote(d), which always reads back as d: 15 significant digits
;; if they are enough, or else those of SQLite, or 17 if SQLite's are wrong.
;; Infinity is a number that overflows. Returns 0 if `out` has less than 32 bytes.
(define-fn (decimal-format-real-quoted! [d : f64] [out : (Mut (Slice u8 n))] [n : u64]) -> u64
  (when (< n 32) (return 0))
  (when (or (f= d 0.0) (f-nan? d)) (return (decimal-format-real! d out n #t)))
  (let* ([a (bits->f64 (bitand (f64->bits d) #x7fffffffffffffff))] [finite (decimal-finite? d)]
         [short (if finite (nearest-digits a #f 15 #f) (PrintDecimal 9 1 999))])
    (when (and finite (f= (from-pair (field short sig) (- (field short exp10) 14)) a))
      (return (decimal-format-real! d out n #t)))
    (let* ([z (if finite (sqlite-digits a) (SqliteDigits 9 999))]
           [good (or (not finite) (f= (from-pair (field z sig) (field z q)) a))]
           [v (cond
                [(not finite) short]
                [good (PrintDecimal (field z sig) 0
                                    (+ (field z q) (if (< (field z sig) (decimal-pow10 18)) 17 18)))]
                [else (nearest-digits a #f 17 #f)])]
           [end (let-view #:mut ([body (sub-slice out 8 20)])
                  (+ 8 (unsigned-digits! body 20 (trim-significand (field v sig) 16))))])
      (if (and (> end 8) (<= end 27))
          (let* ([r (place-point! out n 8 9 end #f #t)] [tail (field r end)])
            (if (<= tail 27)
                (let* ([stop (with-exponent! out n tail 101 (field v exp10))]
                       [start (if (f< d 0.0) (- (field r start) 1) (field r start))])
                  (if (and (< start stop) (<= stop n))
                      (let ([k (-! stop start)])
                        (when (f< d 0.0) (slice-set! out start 45))
                        (slice-move! out 0 start k)
                        k)
                      0))
                0))
          0))))
