#lang bedrock

(define-effect Full #:abort)       ; output buffer too small
(define-effect Truncated #:abort)  ; -1
(define-effect TooLong #:abort)    ; -2
(define-effect TooMany #:abort)    ; -3

;; Writes the varint for v at out[pos0..] and returns the position after it.
(define-fn (put-varint [out : (Mut (Slice u8 cap))] [cap : u64] [pos0 : u64] [v0 : u64]) -> u64
  #:effects (Full)
  (loop ([pos : u64 pos0] [v : u64 v0])
    (unless (< pos cap) (perform Full))
    (if (< v 128)
        (begin (slice-set! out pos (trunc u8 v)) (+ pos 1))
        (begin (slice-set! out pos (trunc u8 (bitor (bitand v 127) 128)))
               (recur (+ pos 1) (shr v 7))))))

(define-fn (zigzag [v : i64]) -> u64
  (bitxor (shl (sext u64 v) 1) (sext u64 (shr v 63))))

(define-fn (unzigzag [u : u64]) -> i64
  (sext i64 (bitxor (shr u 1) (- 0 (bitand u 1)))))

;; Encodes every element of vals, mapped to an unsigned value by f.
(define-fn (encode-all #:forall (T) [vals : (Ref (Slice T n))] [n : u64]
                       [out : (Mut (Slice u8 cap))] [cap : u64]
                       [f : (Fn ([x : T]) -> u64)]) -> u64
  #:effects (Full)
  (loop ([i : u64 0] [pos : u64 0]) #:invariant (<= i n)
    (if (< i n)
        (recur (+ i 1) (put-varint out cap pos (f (slice-ref vals i))))
        pos)))

(export-c (varint_encode [vals : (Ref (Slice u64 n))] [n : u64]
                         [out : (Mut (Slice u8 cap))] [cap : u64]) -> i64
  (handle (sext i64 (encode-all vals n out cap (lambda ([x : u64]) x)))
    [(Full) -1]))

(export-c (zigzag_encode [vals : (Ref (Slice i64 n))] [n : u64]
                         [out : (Mut (Slice u8 cap))] [cap : u64]) -> i64
  (handle (sext i64 (encode-all vals n out cap (lambda ([x : i64]) (zigzag x))))
    [(Full) -1]))

;; One pass over the input. k is the index of the current byte within its value, so the
;; shift for its 7 bits is (* k 7); k = 9 is the 10th byte, which may only be 0 or 1.
(define-fn (decode #:forall (T) [in : (Ref (Slice u8 len))] [len : u64]
                   [out : (Mut (Slice T cap))] [cap : u64] [f : (Fn ([u : u64]) -> T)]) -> u64
  #:effects (Truncated TooLong TooMany)
  (loop ([pos : u64 0] [count : u64 0] [cur : u64 0] [k : u64 0])
        #:invariant (and (<= pos len) (<= k 9))
    (if (< pos len)
        (let* ([b (slice-ref in pos)]
               [shift (* k 7)])
          (when (and (= k 9) (> b 1)) (perform TooLong))
          (let ([acc (bitor cur (shl (zext u64 (bitand b 127)) shift))])
            (if (>= b 128)
                (recur (+ pos 1) count acc (+ k 1))
                (begin
                  (unless (< count cap) (perform TooMany))
                  (slice-set! out count (f acc))
                  (recur (+ pos 1) (+ count 1) 0 0)))))
        (if (= k 0) count (perform Truncated)))))

(export-c (varint_decode [in : (Ref (Slice u8 len))] [len : u64]
                         [out : (Mut (Slice u64 cap))] [cap : u64]) -> i64
  (handle
    (sext i64 (decode in len out cap (lambda ([u : u64]) u)))
    [(Truncated) -1]
    [(TooLong) -2]
    [(TooMany) -3]))

(export-c (zigzag_decode [in : (Ref (Slice u8 len))] [len : u64]
                         [out : (Mut (Slice i64 cap))] [cap : u64]) -> i64
  (handle
    (sext i64 (decode in len out cap (lambda ([u : u64]) (unzigzag u))))
    [(Truncated) -1]
    [(TooLong) -2]
    [(TooMany) -3]))
