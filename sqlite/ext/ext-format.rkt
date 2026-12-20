#lang bedrock

;; SQLite printf() and format(). Format specifiers consume argument slots as
;; they are parsed. Fields are emitted straight into the result, then aligned
;; in place if a width was requested. No allocation per format conversion.
(require "../common/bytes.rkt" "../common/aggregate.rkt" "../common/decimal.rkt" "../json/ext-values.rkt" "../common/ext-syntax.rkt")
(provide ext-printf! ext-printf-numeric! ext-printf-code ext-printf-sum!)

(define-struct PfNumber #:layout c
  [value : u64] [next : u64] [arg : u64] [negative : bool])

(define-struct PfSpec #:layout c
  [op : u8] [next : u64] [arg : u64]
  [width : u64] [prec : u64] [has-prec : bool]
  [left : bool] [plus : bool] [space : bool] [zero : bool]
  [alt : bool] [comma : bool] [bang : bool])

(define-fn (pf-number [fmt : (Ref (Slice u8 n))] [n : u64] [start : u64]
                      [args : (Ref (Slice SqlResultCell count))] [count : u64] [arg : u64]) -> PfNumber
  (if (= (ext-at fmt n start) 42)
      (let ([x (let-view ([a (ext-arg args count arg)]) (ext-to-int a))])
        (PfNumber (ext-min (ext-mag x) 10000000) (+ start 1) (+ arg 1) (< x 0)))
      (loop ([pos : u64 start] [v : u64 0])
        (let ([ch (ext-at fmt n pos)])
          (if (ext-digit? ch)
              (recur (+ pos 1) (ext-min (+ (* v 10) (zext u64 (- ch 48))) 10000000))
              (PfNumber v pos arg #f))))))

(define-fn (pf-parse [fmt : (Ref (Slice u8 n))] [n : u64] [start : u64]
                     [args : (Ref (Slice SqlResultCell count))] [count : u64] [arg : u64]) -> PfSpec
  (loop ([i : u64 start] [flags : u8 0])
    (let* ([ch (ext-at fmt n i)]
           [bit : u8 (cond [(byte-in? ch "-") 1] [(byte-in? ch "+") 2]
                           [(byte-in? ch " ") 4] [(byte-in? ch "0") 8]
                           [(byte-in? ch "#") 16] [(byte-in? ch ",") 32]
                           [(byte-in? ch "!") 64] [else 0])])
      (if (!= bit 0)
          (recur (+ i 1) (bitor flags bit))
          (let* ([w (pf-number fmt n i args count arg)]
                 [p (field w next)] [dot (= (ext-at fmt n p) 46)]
                 [digits (if dot (pf-number fmt n (+ p 1) args count (field w arg))
                             (PfNumber 0 p (field w arg) #f))]
                 ;; SQL uses z as a conversion. Ignore the other C lengths.
                 [pos (loop ([j : u64 (field digits next)])
                        (if (byte-in? (ext-at fmt n j) "lhtjL") (recur (+ j 1)) j))])
            (PfSpec (ext-at fmt n pos) (+ pos 1) (field digits arg)
                    (field w value) (field digits value) dot
                    (or (field w negative) (!= (bitand flags 1) 0))
                    (!= (bitand flags 2) 0) (!= (bitand flags 4) 0)
                    (!= (bitand flags 8) 0) (!= (bitand flags 16) 0)
                    (!= (bitand flags 32) 0) (!= (bitand flags 64) 0)))))))

;; Left padding may start after a sign. In that case it consists of zeros.
;; All range checks also cover the empty-field/zero-precision cases.
(define-fn (pf-pad! [dst : (Mut Bytes)] [start : u64] [display : u64]
                   [spec : (Ref PfSpec)] [zeros : bool] [sign : bool]) -> Unit
  (let ([width (field spec width)])
    (when (> width display)
      (let ([pad (- width display)])
        (if (and (field spec left) (not zeros))
            (ext-repeat! dst 32 pad)
            (let ([at (if (and zeros sign) (+ start 1) start)])
              (bytes-append-zeros! dst pad)
              (bytes-with-mut-slice #:types (Unit) dst
                (lambda ([s : (Mut (Slice u8 n))] [n : u64])
                  (when (and (<= at n) (<= pad (- n at)))
                    ;; Move within the field so both offsets are relative
                    ;; to the same checked range, excluding any sign.
                    (let-view #:mut ([tail (sub-slice s at (- n at))])
                      (slice-move! tail pad 0 (- (- n at) pad))
                      (slice-fill! tail 0 pad (if zeros 48 32))))))))))))

(define-fn (pf-sign! [dst : (Mut Bytes)] [spec : (Ref PfSpec)] [negative : bool]) -> bool
  #:inline always
  (cond [negative (bytes-push! dst 45) #t]
        [(field spec plus) (bytes-push! dst 43) #t]
        [(field spec space) (bytes-push! dst 32) #t]
        [else #f]))

(define-fn (pf-integer! [dst : (Mut Bytes)] [spec : (Ref PfSpec)] [x : i64]) -> Unit
  (let* ([start (bytes-len dst)]
         [op (field spec op)]
         [signed (byte-in? op "di")]
         [base : u64 (cond [(byte-in? op "xX") 16] [(= op 111) 8] [else 10])]
         [mag (if signed (ext-mag x) (zext u64 x))]
         [sign (and signed (pf-sign! dst spec (< x 0)))]
         [comma (and (field spec comma) (= base 10))]
         [digits : (Array u8 24) (array-repeat 0 24)])
    (when (and (field spec alt) (!= mag 0) (!= base 10))
      (bytes-push! dst 48)
      (when (= base 16) (bytes-push! dst op)))
    (let* ([num (loop ([i : u64 0] [v : u64 mag])
                  (if (or (= base 0) (>= i 24)) i
                      (let* ([d (trunc u8 (rem v base))]
                             [ch (if (< d 10) (+ d 48) (+ d (if (= op 88) 55 87)))])
                        (array-set! digits i ch)
                        (if (< v base) (+ i 1) (recur (+ i 1) (/ v base))))))]
           ;; Unsigned formats zero-fill the digits before adding 0x or 0.
           [prec (if (and (not signed) (field spec zero)
                          (> (field spec width) (field spec prec)))
                     (field spec width) (field spec prec))]
           [total (if (> prec num) prec num)])
      (for-index ([i total])
        (let ([k (- total i)])
          (when (and comma (> i 0) (= (rem k 3) 0)) (bytes-push! dst 44))
          (bytes-push! dst (if (and (<= k num) (<= k 24) (> k 0))
                               (array-ref digits (- k 1)) 48))))
      (pf-pad! dst start (- (bytes-len dst) start) spec (and signed (field spec zero)) sign))))

(define-fn (pf-decimal! [dst : (Mut Bytes)] [spec : (Ref PfSpec)]
                       [v : (Ref PrintDecimal)] [prec : i32]) -> Unit
  (let* ([op (field spec op)] [exp (field v exp10)]
         [general (byte-in? op "gG")]
         [p (if (and general (= prec 0)) 1 prec)]
         [sci (or (byte-in? op "eE") (and general (or (< exp -4) (>= exp p))))]
         [whole (if sci 1 (+ exp 1))]
         [requested (if general (- p whole) p)]
         [digits : (Array u8 20) (array-repeat 0 20)]
         [nd (let-view #:mut ([buf (array-slice digits)])
               (decimal-uint! buf 20 (field v sig)))])
    (let* ([trim (if general (not (field spec alt)) (field spec bang))]
           [keep (loop ([i : u64 nd])
                   (if (and trim (> i 1) (<= i 20) (= (array-ref digits (- i 1)) 48))
                       (recur (- i 1)) (trunc i32 i)))]
           [available (- keep whole)]
           [after0 (if (and trim (> requested available)) available requested)]
           [after : i32 (cond [(> after0 0) after0]
                        [(and (field spec bang) (not (and general (field spec alt)))) 1]
                        [else 0])])
      (if (<= whole 0)
          (bytes-push! dst 48)
          (for-index ([i (zext u64 whole)])
            (when (and (field spec comma) (> i 0) (= (rem (- (zext u64 whole) i) 3) 0))
              (bytes-push! dst 44))
            (bytes-push! dst (if (and (< i 20) (< i (zext u64 keep))) (array-ref digits i) 48))))
      (when (or (> after 0) (field spec alt)) (bytes-push! dst 46))
      (when (> after 0)
        (let* ([leading (if (< whole 0) (ext-min (zext u64 (neg whole)) (zext u64 after)) 0)]
               [rest (- (zext u64 after) leading)]
               [first (if (> whole 0) (zext u64 whole) 0)]
               [cnt (if (< first (zext u64 keep))
                        (ext-min (- (zext u64 keep) first) rest) 0)])
          (ext-repeat! dst 48 leading)
          (when (and (<= first 20) (<= cnt (- 20 first)))
            (with-view ([chunk digits -> array-slice (sub-slice first cnt)])
              (bytes-append-slice! dst chunk cnt)))
          (when (< cnt rest) (ext-repeat! dst 48 (- rest cnt)))))
      (when sci
        (bytes-push! dst (if (byte-in? op "EG") 69 101))
        (bytes-push! dst (if (< exp 0) 45 43))
        (ext-uint! dst (ext-mag (sext i64 exp)) 2)))))

(define-fn (pf-float! [dst : (Mut Bytes)] [spec : (Ref PfSpec)] [x : f64]) -> Unit
  (let* ([start (bytes-len dst)] [abs-x (ext-abs x)]
         [op (field spec op)] [zero (and (field spec zero) (not (field spec left)))])
    (if (and (= (f64->bits abs-x) #x7ff0000000000000) (not (field spec zero)))
        (let ([sign (pf-sign! dst spec (f< x 0.0))])
          (put-lit! dst "Inf")
          (pf-pad! dst start (- (bytes-len dst) start) spec #f sign))
        (let* ([prec : i32 (if (field spec has-prec) (trunc i32 (ext-min (field spec prec) 100000)) 6)]
               [v (printf-decimal abs-x op prec (field spec bang))]
               [skip (and (= (field v sig) 0) (= op 102) (field spec alt)
                          (not (field spec plus)) (not (field spec space)))]
               [sign (and (not skip) (pf-sign! dst spec (f< x 0.0)))])
          (pf-decimal! dst spec v prec)
          (pf-pad! dst start (- (bytes-len dst) start) spec zero sign)))))

;; The SQL formatter counts UTF-8 leading-byte widths. Clip a final partial
;; character to the remaining bytes, including when the input is a BLOB.
(define-fn (pf-utf8-width [c : u8]) -> u64 #:inline always
  (cond [(= (bitand c #xe0) #xc0) 2]
        [(= (bitand c #xf0) #xe0) 3]
        [(= (bitand c #xf8) #xf0) 4]
        [else 1]))

(define-fn (pf-prefix [s : (Ref (Slice u8 n))] [n : u64] [limit : u64]) -> u64
  #:ensures (<= result n)
  (loop ([i : u64 0] [k : u64 0]) #:invariant (<= i n)
    (if (and (< i n) (< k limit))
        (let ([step (ext-min (pf-utf8-width (slice-ref s i)) (- n i))])
          (recur (+! i step) (+ k 1))) i)))

(define-fn (pf-text! [dst : (Mut Bytes)] [spec : (Ref PfSpec)] [v : (Ref SqlResultCell)]) -> Unit
  (let ([op (field spec op)] [start (bytes-len dst)]
        [bang (field spec bang)] [prec (field spec prec)])
    (cond
      [(and (byte-in? op "qQw") (= (field v tag) 5))
       (if (= op 81) (put-lit! dst "NULL") (put-lit! dst "(NULL)"))]
      [else
       (ext-with-text #:types (Unit) v
         (lambda ([s : (Ref (Slice u8 n))] [n : u64])
           (if (= op 99)
               (let ([repeat : u64 (if (field spec has-prec) prec 1)]
                     [step (ext-min (pf-utf8-width (ext-at s n 0)) n)])
                 (if (<= step 1)
                     (ext-repeat! dst (ext-at s n 0) repeat)
                     (let-view ([unit (sub-slice s 0 step)])
                       (for-index ([i repeat]) (bytes-append-slice! dst unit step)))))
               (let ([k (cond [(not (field spec has-prec)) n]
                              [bang (pf-prefix s n prec)]
                              [else (ext-min n prec)])])
                 (when (<= k n)
                   (if (byte-in? op "sz")
                       (let-view ([text (sub-slice s 0 k)]) (bytes-append-slice! dst text k))
                       (let ([quote : u8 (if (= op 119) 34 39)])
                         (when (= op 81) (bytes-push! dst 39))
                         (for-index ([i k])
                           (let ([c (slice-ref s i)])
                             (when (= c quote) (bytes-push! dst quote))
                             (bytes-push! dst c)))
                         (when (= op 81) (bytes-push! dst 39)))))))))])
    (let ([len (- (bytes-len dst) start)])
      (when (or (> (field spec width) len) (and bang (> (field spec width) 0)))
        (let ([display
               (if bang
                   (loop ([i : u64 0] [k : u64 0])
                     (if (< i len)
                         (recur (+ i (pf-utf8-width (bytes-get dst (+ start i)))) (+ k 1))
                         k))
                   len)])
          (pf-pad! dst start display spec #f #f))))))

;; Returns #t once any literal text or valid conversion has been emitted,
;; even one that produced zero bytes (SQLite appends it to its accumulator).
(define-fn (pf-format! [dst : (Mut Bytes)] [fmt : (Ref (Slice u8 n))] [n : u64]
                       [args : (Ref (Slice SqlResultCell count))] [count : u64]) -> bool
  (loop ([i : u64 0] [arg : u64 1] [emitted : bool #f])
    (if (< i n)
      (let ([c (slice-ref fmt i)])
        (if (or (!= c 37) (= (+ i 1) n))
            (begin (bytes-push! dst c) (recur (+ i 1) arg #t))
            (let* ([spec (pf-parse fmt n (+ i 1) args count arg)]
                   [op (field spec op)] [next (field spec next)] [slot (field spec arg)])
              (cond
                [(= op 110) (recur next slot #t)] ; %n consumes no argument
                [(= op 37)
                 (let ([start (bytes-len dst)])
                   (bytes-push! dst 37)
                   (pf-pad! dst start 1 spec #f #f))
                 (recur next slot #t)]
                [(byte-in? op "diuxXo")
                 (let-view ([a (ext-arg args count slot)])
                   (pf-integer! dst spec (ext-to-int a)))
                 (recur next (+ slot 1) #t)]
                [(byte-in? op "feEgG")
                 (let-view ([a (ext-arg args count slot)])
                   (pf-float! dst spec (ext-to-real a)))
                 (recur next (+ slot 1) #t)]
                [(byte-in? op "szcqQw")
                 (let-view ([a (ext-arg args count slot)]) (pf-text! dst spec a))
                 (recur next (+ slot 1) #t)]
                [else emitted])))) ; unknown or incomplete conversion ends the output
      emitted)))

(define-fn (ext-printf! [args : (Ref (Slice SqlResultCell n))] [n : u64] [out : (Mut SqlResultCell)]) -> Unit
  (when (> n 0)
    (let* ([dst (bytes-with-cap 64)]
           [emitted (let-view ([fmt (slice-at args 0)])
                      (let-view ([(s len) (ext-slice fmt)]) (pf-format! dst s len args n)))])
      ;; Like SQLite through 3.51, the result is NULL only if nothing was
      ;; emitted: an empty or NULL format, or an unknown conversion before
      ;; any output. A conversion that yields no bytes gives ''. %c on NULL
      ;; produces one NUL byte.
      (when (or emitted (> (bytes-len dst) 0)) (ext-text! out dst #f)))))

;; SUM, AVG and TOTAL can consume a single floating conversion without
;; constructing text. A reusable format code has the specifier in its low
;; byte, the precision in the next byte, and the '!' flag in bit 16.
;; Zero leaves widths, extra flags and unsupported formats to printf.
(define-fn (ext-printf-code [fmt : (Ref (Slice u8 n))] [n : u64]) -> u32
  #:inline always
  (if (or (< n 2) (!= (ext-at fmt n 0) 37))
      0
      (let* ([bang (= (ext-at fmt n 1) 33)]
             [start : u64 (if bang 2 1)]
             [dot (= (ext-at fmt n start) 46)]
             [op (ext-at fmt n (- n 1))]
             [prec : i32
                   (if dot
                       (loop ([i : u64 (+ start 1)] [p : i32 0])
                         (if (>= i (- n 1))
                             (if (and (= i (- n 1)) (> i (+ start 1))) p -1)
                             (let ([c (ext-at fmt n i)])
                               (if (and (ext-digit? c) (<= p 31))
                                   (recur (+ i 1) (+ (* p 10) (zext i32 (- c 48)))) -1))))
                       (if (= (+ start 1) n) 6 -1))])
        (if (or (< prec 0) (> prec 31) (not (byte-in? op "gGeEf")))
            0
            (bitor (zext u32 op)
                   (bitor (shl (zext u32 prec) 8) (if bang #x10000 0)))))))

;; A non-alternate %g or %.0f can yield integer text. Preserve integer
;; accumulation exactly, including SUM's overflow handling. A conversion
;; that might produce an overflowing integer is left to the text path.
(define-fn (printf-number! [code : u32] [x : f64] [out : (Mut SqlResultCell)]) -> bool
  #:inline always
  (let* ([op (trunc u8 code)] [prec (zext i32 (bitand (shr code 8) 255))]
         [bang (!= (bitand code #x10000) 0)] [general (byte-in? op "gG")]
         [v (printf-decimal (ext-abs x) op prec bang)]
         [m (field v sig)] [exp (field v exp10)] [e (+ (- exp (field v digits)) 1)]
         [integer (and (not bang)
                       (or (and general (>= exp 0) (< exp (if (= prec 0) 1 prec)))
                           (and (= op 102) (= prec 0))))]
         [divisor : u64 (if (and integer (<= e 0) (>= e -19)) (decimal-pow10 (neg e)) 0)])
    (cond
      [(and integer (or (> e 0) (= divisor 0))) #f]
      [(and (!= divisor 0) (= (rem m divisor) 0))
       (let ([i (sext i64 (/ m divisor))])
         (ext-int! out (if (f< x 0.0) (neg i) i)) #t)]
      [else
       (let ([r : f64 0.0])
         (if (decimal-to-double m e r)
             (begin (ext-real! out (if (f< x 0.0) (fneg r) r)) #t) #f))])))

(define-fn (ext-printf-numeric! [fmt : (Ref (Slice u8 n))] [n : u64]
                               [x : f64] [out : (Mut SqlResultCell)]) -> i32
  #:inline always
  (let ([code (ext-printf-code fmt n)])
    (if (and (!= code 0) (< (f64->bits (ext-abs x)) #x7ff0000000000000)
             (printf-number! code x out)) 1 0)))

;; Add in input order. Return the exact number of conversions consumed
;; so that the caller can resume at the first required text conversion.
(define-fn (ext-printf-sum! [codes : (Ref (Slice u32 n))] [n : u64] [x : f64]
                           [sum : (Mut SqlSum)]) -> u64
  (if (>= (f64->bits (ext-abs x)) #x7ff0000000000000)
      0
      (let ([v (sql-null-cell)])
        (loop ([i : u64 0])
          (if (and (< i n) (printf-number! (slice-ref codes i) x v))
              (begin
                (if (= (field v tag) 1)
                    (sum-add-int! sum (field v i))
                    (sum-add-real! sum (field v f)))
                (recur (+! i 1)))
              i)))))

;; strftime uses the same rounding as SQL printf for Julian days (%.16g)
;; and for a fractional second that has not undergone calendar arithmetic
;; (%06.3f). Keep the parsed quantity to avoid rounding twice.
(provide ext-printf-date!)
(define-fn (ext-printf-date! [dst : (Mut Bytes)] [v : f64] [julian : bool]) -> Unit
  (let ([spec (PfSpec (if julian 103 102) 0 0 (if julian 0 6) (if julian 16 3) #t
                      #f #f #f (not julian) #f #f #f)])
    (pf-float! dst spec v)))
