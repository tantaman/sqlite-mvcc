#lang bedrock

;; Strict RFC 4648 Base64. The alphabet tables are literal arrays.

(define-fn (std-alphabet) -> (Array u8 64)
  (array-make
    65 66 67 68 69 70 71 72 73 74 75 76 77 78 79 80
    81 82 83 84 85 86 87 88 89 90 97 98 99 100 101 102
    103 104 105 106 107 108 109 110 111 112 113 114 115 116 117 118
    119 120 121 122 48 49 50 51 52 53 54 55 56 57 43 47))

(define-fn (std-values) -> (Array u8 256)
  (array-make
    255 255 255 255 255 255 255 255 255 255 255 255 255 255 255 255
    255 255 255 255 255 255 255 255 255 255 255 255 255 255 255 255
    255 255 255 255 255 255 255 255 255 255 255 62 255 255 255 63
    52 53 54 55 56 57 58 59 60 61 255 255 255 255 255 255
    255 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14
    15 16 17 18 19 20 21 22 23 24 25 255 255 255 255 255
    255 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40
    41 42 43 44 45 46 47 48 49 50 51 255 255 255 255 255
    255 255 255 255 255 255 255 255 255 255 255 255 255 255 255 255
    255 255 255 255 255 255 255 255 255 255 255 255 255 255 255 255
    255 255 255 255 255 255 255 255 255 255 255 255 255 255 255 255
    255 255 255 255 255 255 255 255 255 255 255 255 255 255 255 255
    255 255 255 255 255 255 255 255 255 255 255 255 255 255 255 255
    255 255 255 255 255 255 255 255 255 255 255 255 255 255 255 255
    255 255 255 255 255 255 255 255 255 255 255 255 255 255 255 255
    255 255 255 255 255 255 255 255 255 255 255 255 255 255 255 255))

(define-fn (url-alphabet) -> (Array u8 64)
  (array-make
    65 66 67 68 69 70 71 72 73 74 75 76 77 78 79 80
    81 82 83 84 85 86 87 88 89 90 97 98 99 100 101 102
    103 104 105 106 107 108 109 110 111 112 113 114 115 116 117 118
    119 120 121 122 48 49 50 51 52 53 54 55 56 57 45 95))

(define-fn (url-values) -> (Array u8 256)
  (array-make
    255 255 255 255 255 255 255 255 255 255 255 255 255 255 255 255
    255 255 255 255 255 255 255 255 255 255 255 255 255 255 255 255
    255 255 255 255 255 255 255 255 255 255 255 255 255 62 255 255
    52 53 54 55 56 57 58 59 60 61 255 255 255 255 255 255
    255 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14
    15 16 17 18 19 20 21 22 23 24 25 255 255 255 255 63
    255 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40
    41 42 43 44 45 46 47 48 49 50 51 255 255 255 255 255
    255 255 255 255 255 255 255 255 255 255 255 255 255 255 255 255
    255 255 255 255 255 255 255 255 255 255 255 255 255 255 255 255
    255 255 255 255 255 255 255 255 255 255 255 255 255 255 255 255
    255 255 255 255 255 255 255 255 255 255 255 255 255 255 255 255
    255 255 255 255 255 255 255 255 255 255 255 255 255 255 255 255
    255 255 255 255 255 255 255 255 255 255 255 255 255 255 255 255
    255 255 255 255 255 255 255 255 255 255 255 255 255 255 255 255
    255 255 255 255 255 255 255 255 255 255 255 255 255 255 255 255))

;; ---------------------------------------------------------------------------
;; Encoding
;; ---------------------------------------------------------------------------

(define-fn (sextet [alpha : (Ref (Array u8 64))] [v : u32] [shift : u32]) -> u8
  #:requires (< shift 32)
  (let ([idx (zext u64 (bitand (shr v shift) 63))])
    (array-ref alpha idx)))

;; Encodes with the given alphabet; pad? selects '=' padding. Returns -1 if out is too small.
(define-fn (encode [alpha : (Ref (Array u8 64))] [pad? : bool]
                   [in : (Ref (Slice u8 len))] [len : u64]
                   [out : (Mut (Slice u8 cap))] [cap : u64]) -> i64
  (loop ([i : u64 0] [o : u64 0]) #:invariant (and (<= i len) (<= o cap))
    (let ([left (- len i)] [room (- cap o)])
      (cond
        [(>= left 3)
         (if (>= room 4)
             (let* ([b0 (slice-ref in i)] [b1 (slice-ref in (+ i 1))] [b2 (slice-ref in (+ i 2))]
                    [v (bitor (shl (zext u32 b0) 16) (bitor (shl (zext u32 b1) 8) (zext u32 b2)))])
               (slice-set! out o (sextet alpha v 18))
               (slice-set! out (+ o 1) (sextet alpha v 12))
               (slice-set! out (+ o 2) (sextet alpha v 6))
               (slice-set! out (+ o 3) (sextet alpha v 0))
               (recur (+ i 3) (+ o 4)))
             -1)]
        [(= left 2)
         (let* ([b0 (slice-ref in i)] [b1 (slice-ref in (+ i 1))]
                [v (bitor (shl (zext u32 b0) 16) (shl (zext u32 b1) 8))])
           (cond
             [(and pad? (>= room 4))
              (slice-set! out o (sextet alpha v 18))
              (slice-set! out (+ o 1) (sextet alpha v 12))
              (slice-set! out (+ o 2) (sextet alpha v 6))
              (slice-set! out (+ o 3) 61)
              (sext i64 (+ o 4))]
             [(and (not pad?) (>= room 3))
              (slice-set! out o (sextet alpha v 18))
              (slice-set! out (+ o 1) (sextet alpha v 12))
              (slice-set! out (+ o 2) (sextet alpha v 6))
              (sext i64 (+ o 3))]
             [else -1]))]
        [(= left 1)
         (let* ([b0 (slice-ref in i)] [v (shl (zext u32 b0) 16)])
           (cond
             [(and pad? (>= room 4))
              (slice-set! out o (sextet alpha v 18))
              (slice-set! out (+ o 1) (sextet alpha v 12))
              (slice-set! out (+ o 2) 61)
              (slice-set! out (+ o 3) 61)
              (sext i64 (+ o 4))]
             [(and (not pad?) (>= room 2))
              (slice-set! out o (sextet alpha v 18))
              (slice-set! out (+ o 1) (sextet alpha v 12))
              (sext i64 (+ o 2))]
             [else -1]))]
        [else (sext i64 o)]))))

;; ---------------------------------------------------------------------------
;; Decoding
;; ---------------------------------------------------------------------------

(define-fn (val [tbl : (Ref (Array u8 256))] [c : u8]) -> u32
  (zext u32 (array-ref tbl (zext u64 c))))

;; #t iff every character of in[0..chars) is in the alphabet and the last one has zero
;; unused bits. chars mod 4 is never 1 here.
(define-fn (valid? [tbl : (Ref (Array u8 256))] [in : (Ref (Slice u8 len))] [len : u64] [chars : u64]) -> bool
  #:requires (<= chars len)
  (let ([ok (loop ([i : u64 0]) #:invariant (<= i chars)
              (if (< i chars)
                  (if (< (val tbl (slice-ref in i)) 64) (recur (+ i 1)) #f)
                  #t))])
    (if (and ok (> chars 0))
        (let* ([r (bitand chars 3)]
               [last (val tbl (slice-ref in (- chars 1)))])
          (cond
            [(= r 2) (= (bitand last 15) 0)]
            [(= r 3) (= (bitand last 3) 0)]
            [else #t]))
        ok)))

;; Decodes in[0..chars) (already validated) into out. Returns the byte count or -2.
(define-fn (decode-valid [tbl : (Ref (Array u8 256))] [in : (Ref (Slice u8 len))] [len : u64] [chars : u64]
                         [out : (Mut (Slice u8 cap))] [cap : u64]) -> i64
  #:requires (<= chars len)
  (loop ([i : u64 0] [o : u64 0]) #:invariant (and (<= i chars) (<= o cap))
    (let ([left (- chars i)] [room (- cap o)])
      (cond
        [(>= left 4)
         (if (>= room 3)
             (let ([v (bitor (shl (val tbl (slice-ref in i)) 18)
                       (bitor (shl (val tbl (slice-ref in (+ i 1))) 12)
                       (bitor (shl (val tbl (slice-ref in (+ i 2))) 6)
                               (val tbl (slice-ref in (+ i 3))))))])
               (slice-set! out o (trunc u8 (shr v 16)))
               (slice-set! out (+ o 1) (trunc u8 (shr v 8)))
               (slice-set! out (+ o 2) (trunc u8 v))
               (recur (+ i 4) (+ o 3)))
             -2)]
        [(= left 3)
         (if (>= room 2)
             (let ([v (bitor (shl (val tbl (slice-ref in i)) 18)
                       (bitor (shl (val tbl (slice-ref in (+ i 1))) 12)
                              (shl (val tbl (slice-ref in (+ i 2))) 6)))])
               (slice-set! out o (trunc u8 (shr v 16)))
               (slice-set! out (+ o 1) (trunc u8 (shr v 8)))
               (sext i64 (+ o 2)))
             -2)]
        [(= left 2)
         (if (>= room 1)
             (let ([v (bitor (shl (val tbl (slice-ref in i)) 18)
                             (shl (val tbl (slice-ref in (+ i 1))) 12))])
               (slice-set! out o (trunc u8 (shr v 16)))
               (sext i64 (+ o 1)))
             -2)]
        [else (sext i64 o)]))))

;; Number of data characters once '=' padding is stripped (padded form, len % 4 == 0).
(define-fn (unpadded-len [in : (Ref (Slice u8 len))] [len : u64]) -> u64
  #:ensures (<= result len)
  (if (>= len 4)
      (if (= (slice-ref in (- len 1)) 61)
          (if (= (slice-ref in (- len 2)) 61) (- len 2) (- len 1))
          len)
      len))

;; Checks the shape, validates everything, then decodes. Validation always runs first,
;; so invalid input wins over a small output buffer.
(define-fn (decode [tbl : (Ref (Array u8 256))] [pad? : bool]
                   [in : (Ref (Slice u8 len))] [len : u64]
                   [out : (Mut (Slice u8 cap))] [cap : u64]) -> i64
  (let ([r (bitand len 3)])
    (cond
      [pad?
       (if (= r 0)
           (let ([chars (unpadded-len in len)])
             (if (valid? tbl in len chars) (decode-valid tbl in len chars out cap) -1))
           -1)]
      [(= r 1) -1]
      [(valid? tbl in len len) (decode-valid tbl in len len out cap)]
      [else -1])))

(export-c (base64_encode [in : (Ref (Slice u8 len))] [len : u64] [out : (Mut (Slice u8 cap))] [cap : u64]) -> i64
  (let ([a (std-alphabet)]) (encode a #t in len out cap)))

(export-c (base64_decode [in : (Ref (Slice u8 len))] [len : u64] [out : (Mut (Slice u8 cap))] [cap : u64]) -> i64
  (let ([t (std-values)]) (decode t #t in len out cap)))

(export-c (base64url_encode [in : (Ref (Slice u8 len))] [len : u64] [out : (Mut (Slice u8 cap))] [cap : u64]) -> i64
  (let ([a (url-alphabet)]) (encode a #f in len out cap)))

(export-c (base64url_decode [in : (Ref (Slice u8 len))] [len : u64] [out : (Mut (Slice u8 cap))] [cap : u64]) -> i64
  (let ([t (url-values)]) (decode t #f in len out cap)))
