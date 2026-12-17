#lang bedrock

;; Adler-32 with the modulo deferred to the end of each block of at most 5552 bytes
;; (the largest block whose sums cannot overflow 32 bits), as zlib does.

;; Sums one block without reducing; returns (b << 32) | a.
(define-fn (adler-block [blk : (Ref (Slice u8 n))] [n : u64] [a : u32] [b : u32]) -> u64
  (loop ([i : u64 0] [a2 : u32 a] [b2 : u32 b]) #:invariant (<= i n)
    (if (< i n)
        (let ([a3 (+ a2 (zext u32 (slice-ref blk i)))])
          (recur (+ i 1) a3 (+ b2 a3)))
        (bitor (shl (zext u64 b2) 32) (zext u64 a2)))))

(define-fn (reduce-a [ab : u64]) -> u32 (rem (trunc u32 ab) 65521))
(define-fn (reduce-b [ab : u64]) -> u32 (rem (trunc u32 (shr ab 32)) 65521))

;; The prover only knows facts about index terms and branch conditions, so each
;; branch handles its own block size rather than computing min(left, 5552).
(export-c (adler32 [buf : (Ref (Slice u8 len))] [len : u64]) -> u32
  (loop ([start : u64 0] [a : u32 1] [b : u32 0]) #:invariant (<= start len)
    (if (< start len)
        (let ([left (- len start)])
          (if (< left 5552)
              (let ([ab (let-view ([blk (sub-slice buf start left)]) (adler-block blk left a b))])
                (recur len (reduce-a ab) (reduce-b ab)))
              (let ([ab (let-view ([blk (sub-slice buf start 5552)]) (adler-block blk 5552 a b))])
                (recur (+ start 5552) (reduce-a ab) (reduce-b ab)))))
        (bitor (shl b 16) a))))

(export-c (fnv1a64 [buf : (Ref (Slice u8 len))] [len : u64]) -> u64
  (loop ([i : u64 0] [h : u64 #xcbf29ce484222325]) #:invariant (<= i len)
    (if (< i len)
        (recur (+ i 1) (* (bitxor h (zext u64 (slice-ref buf i))) #x100000001b3))
        h)))
