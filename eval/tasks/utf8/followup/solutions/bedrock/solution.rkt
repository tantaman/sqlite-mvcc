#lang bedrock

(define-fn (cont? [x : u8]) -> bool (= (bitand x #xC0) #x80))
(define-fn (between? [x : u8] [lo : u8] [hi : u8]) -> bool (and (>= x lo) (<= x hi)))

;; Each helper returns the length of the valid sequence at s[i..], or 0 if it is ill-formed.
(define-fn (seq2 [s : (Ref (Slice u8 len))] [len : u64] [i : u64]) -> u64
  #:requires (< i len)
  #:ensures (<= result (- len i))
  (if (>= (- len i) 2)
      (if (cont? (slice-ref s (+ i 1))) 2 0)
      0))

(define-fn (seq3 [s : (Ref (Slice u8 len))] [len : u64] [i : u64] [lo : u8] [hi : u8]) -> u64
  #:requires (< i len)
  #:ensures (<= result (- len i))
  (if (>= (- len i) 3)
      (if (and (between? (slice-ref s (+ i 1)) lo hi) (cont? (slice-ref s (+ i 2)))) 3 0)
      0))

(define-fn (seq4 [s : (Ref (Slice u8 len))] [len : u64] [i : u64] [lo : u8] [hi : u8]) -> u64
  #:requires (< i len)
  #:ensures (<= result (- len i))
  (if (>= (- len i) 4)
      (if (and (between? (slice-ref s (+ i 1)) lo hi)
               (cont? (slice-ref s (+ i 2)))
               (cont? (slice-ref s (+ i 3))))
          4
          0)
      0))

(define-fn (seq-len [s : (Ref (Slice u8 len))] [len : u64] [i : u64]) -> u64
  #:requires (< i len)
  #:ensures (<= result (- len i))
  ;; A callee's #:ensures becomes a fact only for a let-bound call, hence the lets.
  (let ([b (slice-ref s i)])
    (cond
      [(< b #x80) 1]
      [(between? b #xC2 #xDF) (let ([n (seq2 s len i)]) n)]
      [(= b #xE0) (let ([n (seq3 s len i #xA0 #xBF)]) n)]
      [(= b #xED) (let ([n (seq3 s len i #x80 #x9F)]) n)]
      [(between? b #xE1 #xEF) (let ([n (seq3 s len i #x80 #xBF)]) n)]
      [(= b #xF0) (let ([n (seq4 s len i #x90 #xBF)]) n)]
      [(= b #xF4) (let ([n (seq4 s len i #x80 #x8F)]) n)]
      [(between? b #xF1 #xF3) (let ([n (seq4 s len i #x80 #xBF)]) n)]
      [else 0])))

;; Returns the number of code points, or -(1 + i) for an ill-formed sequence at i.
;; Eight ASCII bytes at a time when it can. (An export-c function cannot be called from
;; bedrock code, so the logic lives in a define-fn that both exports use.)
(define-fn (validate [s : (Ref (Slice u8 len))] [len : u64]) -> i64
  (loop ([i : u64 0] [count : u64 0]) #:invariant (<= i len)
    (if (< i len)
        (if (and (>= (- len i) 8)
                 (= (bitand (load-le u64 s i) #x8080808080808080) 0))
            (recur (+ i 8) (+ count 8))
            (let ([n (seq-len s len i)])
              (if (= n 0)
                  (- -1 (sext i64 i))
                  (recur (+ i n) (+ count 1)))))
        (sext i64 count))))

(export-c (utf8_validate [s : (Ref (Slice u8 len))] [len : u64]) -> i64
  (validate s len))

;; Decodes the code point of the n-byte sequence at s[i..] (already known to be valid).
(define-fn (decode-cp [s : (Ref (Slice u8 len))] [len : u64] [i : u64] [n : u64]) -> u32
  #:requires (and (< i len) (>= n 1) (<= n 4) (<= n (- len i)))
  (let ([b0 (zext u32 (slice-ref s i))])
    (cond
      [(= n 1) b0]
      [(= n 2) (bitor (shl (bitand b0 #x1F) 6) (bitand (zext u32 (slice-ref s (+ i 1))) #x3F))]
      [(= n 3) (bitor (shl (bitand b0 #x0F) 12)
                      (bitor (shl (bitand (zext u32 (slice-ref s (+ i 1))) #x3F) 6)
                             (bitand (zext u32 (slice-ref s (+ i 2))) #x3F)))]
      [else (bitor (shl (bitand b0 #x07) 18)
                   (bitor (shl (bitand (zext u32 (slice-ref s (+ i 1))) #x3F) 12)
                          (bitor (shl (bitand (zext u32 (slice-ref s (+ i 2))) #x3F) 6)
                                 (bitand (zext u32 (slice-ref s (+ i 3))) #x3F))))])))

(define-fn (seq-len-checked [s : (Ref (Slice u8 len))] [len : u64] [i : u64]) -> u64
  #:requires (< i len)
  #:ensures (and (<= result (- len i)) (<= result 4))
  (let ([n (seq-len s len i)])
    (if (<= n 4) n 0)))

;; Validates first (so invalid input always gives -1), then converts.
(export-c (utf8_to_utf16 [s : (Ref (Slice u8 len))] [len : u64]
                         [out : (Mut (Slice u16 cap))] [cap : u64]) -> i64
  (if (< (validate s len) 0)
      -1
      (loop ([i : u64 0] [pos : u64 0]) #:invariant (and (<= i len) (<= pos cap))
        (if (< i len)
            (let ([n (seq-len-checked s len i)])
              (if (= n 0)
                  -1
                  (let ([cp (decode-cp s len i n)])
                    (if (< cp #x10000)
                        (if (< pos cap)
                            (begin (slice-set! out pos (trunc u16 cp))
                                   (recur (+ i n) (+ pos 1)))
                            -2)
                        (if (>= (- cap pos) 2)
                            (let ([v (- cp #x10000)])
                              (slice-set! out pos (trunc u16 (+ #xD800 (shr v 10))))
                              (slice-set! out (+ pos 1) (trunc u16 (+ #xDC00 (bitand v #x3FF))))
                              (recur (+ i n) (+ pos 2)))
                            -2)))))
            (sext i64 pos)))))
