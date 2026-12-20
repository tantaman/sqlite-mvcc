#lang bedrock

;; SQL scalar operations on borrowed input. Return byte offsets to the caller
;; so the ABI adapter alone decides whether to borrow or copy the result.
(require "../common/bytes.rkt" "../common/sql-text.rkt" "../grammar/sql-lexer-safe.rkt")

(provide sql-substr-span! sql-stricmp sql-integer-op! sql-glob-nul?)

(define-fn (sql-glob-nul? [s : (Ref (Slice u8 n))] [n : u64]
                          [p : (Ref (Slice u8 m))] [m : u64]) -> bool
  (let ([sn (slice-find-byte s n 0 0)] [pn (slice-find-byte p m 0 0)])
    (let-view ([str (sub-slice s 0 sn)] [pat (sub-slice p 0 pn)])
      (sql-glob? str sn pat pn))))

;; Unlike SQL NOCASE, sqlite3_str[n]icmp returns the difference of the
;; first unequal folded bytes. The input lengths exclude any terminator.
(define-fn (sql-stricmp [a : (Ref (Slice u8 an))] [an : u64]
                        [b : (Ref (Slice u8 bn))] [bn : u64]) -> i32
  (loop ([i : u64 0]) #:invariant (and (<= i an) (<= i bn))
    (let ([ca : i32 (if (< i an) (zext i32 (ascii-lower-byte (slice-ref a i))) 0)]
          [cb : i32 (if (< i bn) (zext i32 (ascii-lower-byte (slice-ref b i))) 0)])
      (if (and (< i an) (< i bn) (= ca cb) (!= ca 0))
          (recur (+! i 1))
          (- ca cb)))))

(define-fn (sql-substr-span! [s : (Ref (Slice u8 n))] [n : u64] [text : bool]
                             [start : i64] [len : i64] [has-len : bool]
                             [out-len : (Mut u64)]) -> u64
  #:inline always
  #:ensures (<= result n)
  (let* ([units (if (and text (< start 0)) (slice-utf8-count s n 0 n) n)]
         [first (zext u64 (sqlite-substr-first (sext i64 units) start len has-len))]
         [count (zext u64 (sqlite-substr-count (sext i64 units) start len has-len))]
         [off (if text (slice-utf8-skip s n 0 n first) (min first n))]
         [size (if text
                   (if (and (= count 1) (< off n))
                       (let ([b (slice-ref s off)])
                         (if (= b 0)
                             0
                             (if (< b 128) 1 (- (slice-utf8-skip s n off n 1) off))))
                       (- (slice-utf8-skip s n off n count) off))
                   (min count (- n off)))])
    (mut-set! out-len size)
    off))

;; Used by the bound-expression fast paths for SELECT and UPDATE.
;; On overflow or a zero divisor the general evaluator decides REAL vs NULL.
(define-fn (sql-integer-op! [op : i32] [a : i64] [b : i64] [out : (Mut i64)]) -> bool
  #:inline always
  (cond
    [(= op TOK_PLUS)
     (let ([r (+ a b)])
       (when (< (bitand (bitxor r a) (bitxor r b)) 0) (return #f))
       (mut-set! out r))]
    [(= op TOK_MINUS)
     (let ([r (- a b)])
       (when (< (bitand (bitxor a b) (bitxor r a)) 0) (return #f))
       (mut-set! out r))]
    [(= op TOK_STAR)
     (let ([r (* a b)])
       (when (!= (mul-hi a b) (shr r 63)) (return #f))
       (mut-set! out r))]
    [(or (= op TOK_SLASH) (= op TOK_PERCENT))
     (when (or (= b 0) (and (= a -9223372036854775808) (= b -1))) (return #f))
     (mut-set! out (if (= op TOK_SLASH) (/ a b) (rem a b)))]
    [(= op TOK_BITAND) (mut-set! out (bitand a b))]
    [(= op TOK_BITOR) (mut-set! out (bitor a b))]
    [(= op TOK_EQ) (mut-set! out (if (= a b) 1 0))]
    [(= op TOK_NE) (mut-set! out (if (!= a b) 1 0))]
    [(= op TOK_LT) (mut-set! out (if (< a b) 1 0))]
    [(= op TOK_LE) (mut-set! out (if (<= a b) 1 0))]
    [(= op TOK_GT) (mut-set! out (if (> a b) 1 0))]
    [(= op TOK_GE) (mut-set! out (if (>= a b) 1 0))]
    [else (return #f)])
  #t)
