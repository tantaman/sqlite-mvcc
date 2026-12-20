#lang bedrock

;; Input borrows and result ownership are independent. Byte conversions
;; operate on the supplied slice, including non-NUL-terminated blobs.
(require "../common/bytes.rkt" "../common/decimal.rkt" "../common/ext-syntax.rkt" "../common/sql-cell.rkt" "ext-result.rkt")
(provide SqlResultCell ext-arg ext-slice sql-null-cell ext-int! ext-real! ext-text! ext-blob!
         ext-with-text ext-to-text ext-to-int ext-to-real ext-real-text
         ext-digit? ext-space? ext-lower ext-at ext-min ext-abs ext-mag
         ext-uint! ext-repeat! ext-error!)

;; Missing printf arguments and optional JSON paths behave like NULL.
(define-view (ext-arg [args : (Ref (Slice SqlResultCell n))] [n : u64] [i : u64])
  -> [arg : (Ref SqlResultCell)]
  (if (< i n)
      (let-view ([v (slice-at args i)]) (yield v))
      (let ([nil : (Array SqlResultCell 1) (array-make (sql-null-cell))])
        (let-view ([v (slice-at nil 0)]) (yield v)))))

(define-fn (ext-at [s : (Ref (Slice u8 n))] [n : u64] [i : u64]) -> u8 #:inline always
  (if (< i n) (slice-ref s i) 0))

(define-fn (ext-digit? [x : u8]) -> bool #:inline always
  (and (>= x 48) (<= x 57)))

(define-fn (ext-space? [x : u8]) -> bool #:inline always
  (or (= x 32) (and (>= x 9) (<= x 13))))

(define-fn (ext-lower [x : u8]) -> u8 #:inline always
  (if (and (>= x 65) (<= x 90)) (+ x 32) x))

(define-fn (ext-min [a : u64] [b : u64]) -> u64 #:inline always
  #:ensures (and (<= result a) (<= result b))
  (if (< a b) a b))

(define-fn (ext-abs [d : f64]) -> f64 #:inline always
  (bits->f64 (bitand (f64->bits d) #x7FFFFFFFFFFFFFFF)))

(define-fn (ext-mag [x : i64]) -> u64 #:inline always
  (zext u64 (if (< x 0) (neg x) x)))

(define-fn (ext-repeat! [b : (Mut Bytes)] [c : u8] [count : u64]) -> Unit
  (when (> count 0)
    (let ([start (bytes-len b)])
      (bytes-append-zeros! b count)
      (bytes-with-mut-slice #:types (Unit) b
        (lambda ([s : (Mut (Slice u8 n))] [n : u64])
          (when (and (<= start n) (<= count (- n start)))
            (slice-fill! s start count c)))))))

;; Decimal output for date fields, exponents and JSON numbers.
(define-fn (ext-uint! [b : (Mut Bytes)] [x : u64] [width : u64]) -> Unit
  (let* ([a : (Array u8 20) (array-repeat 0 20)]
         [start (loop ([i : u64 20] [v : u64 x]) #:invariant (<= i 20)
                  (if (= i 0) i
                      (let ([j (- i 1)])
                        (array-set! a j (+ (trunc u8 (rem v 10)) 48))
                        (if (< v 10) j (recur j (/ v 10))))))])
    (when (<= start 20)
      (let ([k (- 20 start)])
        (when (> width k) (ext-repeat! b 48 (- width k)))
        (let-view ([digits (array-slice a)])
          (let-view ([used (sub-slice digits start k)])
            (bytes-append-slice! b used k)))))))

(define-fn (ext-real-text [r : f64]) -> Bytes
  (cond
    [(f-nan? r) (bytes-empty)]
    [(= (f64->bits (ext-abs r)) #x7ff0000000000000)
     (let ([b (bytes-with-cap 4)])
       (when (f< r 0.0) (bytes-push! b 45))
       (put-lit! b "Inf") b)]
    [else (bytes-from-f64-text r)]))

(define-fn (ext-with-text #:forall (R) [a : (Ref SqlResultCell)]
                          [f : (Fn ([s : (Ref (Slice u8 n))] [n : u64]) -> R)]) -> R
  (let-view ([(s n) (ext-slice a)]) (f s n)))

(define-fn (ext-to-text [a : (Ref SqlResultCell)]) -> Bytes
  (cond
    [(= (field a tag) 1) (bytes-from-i64-text (field a i))]
    [(= (field a tag) 2) (ext-real-text (field a f))]
    [(or (= (field a tag) 3) (= (field a tag) 4))
     (let-view ([(s n) (sql-cell-bytes a)]) (bytes-from-slice s n))]
    [else (bytes-empty)]))

;; Borrow the actual text for the duration of the consumer. Only numeric
;; conversions need an owned temporary, scoped to the same view.
(define-view (ext-slice [a : (Ref SqlResultCell)])
  -> ([s : (Ref (Slice u8 n))] [n : u64])
  (if (or (= (field a tag) 3) (= (field a tag) 4))
      (let-view ([(s n) (sql-cell-bytes a)]) (yield s n))
      (let ([b (ext-to-text a)])
        (let-view ([(s n) (bytes-slice b)]) (yield s n)))))

(define-fn (ext-to-int [a : (Ref SqlResultCell)]) -> i64
  (cond
    [(= (field a tag) 1) (field a i)]
    [(= (field a tag) 2)
     (decimal-f64-to-i64 (field a f))]
    [(or (= (field a tag) 3) (= (field a tag) 4))
     (let-view ([(s n) (sql-cell-bytes a)]) (decimal-parse-int s n))]
    [else 0]))

(define-fn (ext-to-real [a : (Ref SqlResultCell)]) -> f64
  (cond
    [(= (field a tag) 1) (i64->f64 (field a i))]
    [(= (field a tag) 2) (if (f-nan? (field a f)) 0.0 (field a f))]
    [(or (= (field a tag) 3) (= (field a tag) 4))
     (let-view ([(s n) (sql-cell-bytes a)]) (decimal-parse-real s n))]
    [else 0.0]))
