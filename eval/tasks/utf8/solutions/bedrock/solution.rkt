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
;; Eight ASCII bytes at a time when it can.
(export-c (utf8_validate [s : (Ref (Slice u8 len))] [len : u64]) -> i64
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
