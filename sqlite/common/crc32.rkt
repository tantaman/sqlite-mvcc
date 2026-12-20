#lang bedrock

;; IEEE 802.3, reflected polynomial #xedb88320, as used by the on-disk
;; page format. SSE4.2's similarly named instruction computes CRC32C.
(require "crc32-tables.rkt")
(provide crc32-slice crc32-portable)

(define-const CRC32_TABLE : (Array u32 2048) (crc32-table))

(define-fn (crc32-entry [idx : u64]) -> u32
  #:inline always
  #:requires (< idx 2048)
  (array-ref CRC32_TABLE idx))

;; Index a single static array. Each byte's contribution is advanced by
;; the number of bytes still to follow in this little-endian word.
(define-fn (crc32-table-word [c : u32] [word : u64]) -> u32
  #:inline always
  (let* ([w (bitxor (zext u64 c) word)]
         [a (bitxor (crc32-entry (+ 1792 (bitand w 255)))
                    (crc32-entry (+ 1536 (bitand (shr w 8) 255))))]
         [b (bitxor (crc32-entry (+ 1280 (bitand (shr w 16) 255)))
                    (crc32-entry (+ 1024 (bitand (shr w 24) 255))))]
         [d (bitxor (crc32-entry (+ 768 (bitand (shr w 32) 255)))
                    (crc32-entry (+ 512 (bitand (shr w 40) 255))))]
         [e (bitxor (crc32-entry (+ 256 (bitand (shr w 48) 255)))
                    (crc32-entry (shr w 56)))])
    (bitxor (bitxor a b) (bitxor d e))))

(define-fn (crc32-table-tail [s : (Ref (Slice u8 n))] [n : u64] [start : u64] [state : u32]) -> u32
  #:requires (<= start n)
  (loop ([i : u64 start] [c : u32 state]) #:invariant (<= i n)
    (cond
      [(>= (- n i) 8)
       (recur (+! i 8) (crc32-table-word c (load-le u64 s i)))]
      [(< i n)
       (let ([idx (bitxor (trunc u8 c) (slice-ref s i))])
         (recur (+! i 1) (bitxor (shr c 8) (crc32-entry (zext u64 idx)))))]
      [else (bitnot c)])))

(define-fn (crc32-portable [s : (Ref (Slice u8 n))] [n : u64]) -> u32
  (crc32-table-tail s n 0 #xffffffff))

;; A tail has at most one 4-, 2- and 1-byte piece. Branch once per
;; piece so the 8-byte main loop only has one exit.
(define-fn (crc32-tail1 [s : (Ref (Slice u8 n))] [n : u64] [i : u64] [c : u32]) -> u32
  #:target arm-crc32
  #:inline always
  (if (< i n) (bitnot (crc32-ieee c (slice-ref s i))) (bitnot c)))

(define-fn (crc32-tail3 [s : (Ref (Slice u8 n))] [n : u64] [i : u64] [c : u32]) -> u32
  #:target arm-crc32
  #:inline always
  #:requires (<= i n)
  (if (>= (- n i) 2)
      (crc32-tail1 s n (+! i 2) (crc32-ieee c (load-le u16 s i)))
      (crc32-tail1 s n i c)))

(define-fn (crc32-serial [s : (Ref (Slice u8 n))] [n : u64] [start : u64] [state : u32]) -> u32
  #:target arm-crc32
  #:requires (<= start n)
  (loop ([i : u64 start] [c : u32 state]) #:invariant (<= i n)
    (cond
      [(>= (- n i) 8) (recur (+! i 8) (crc32-ieee c (load-le u64 s i)))]
      [(>= (- n i) 4) (crc32-tail3 s n (+! i 4) (crc32-ieee c (load-le u32 s i)))]
      [else (crc32-tail3 s n i c)])))

(define-fn (crc32-load [s : (Ref (Slice u8 n))] [n : u64] [off : u64]) -> (Simd u64 2)
  #:inline always
  #:requires (and (<= off n) (>= (- n off) 16))
  (simd-bitcast (Simd u64 2) (simd-load (Simd u8 16) s off)))

(define-fn (crc32-fold [a : (Simd u64 2)] [b : (Simd u64 2)] [k : (Simd u64 2)]) -> (Simd u64 2)
  #:target arm-pmull
  #:inline always
  (let ([lo (clmul64 (simd-extract a 0) (simd-extract k 0))]
        [hi (clmul64 (simd-extract a 1) (simd-extract k 1))])
    (simd-xor b (simd-xor lo hi))))

(define-fn (crc32-finish [s : (Ref (Slice u8 n))] [n : u64] [off : u64] [pair : (Simd u64 2)]) -> u32
  #:target arm-crc32
  #:inline always
  #:requires (<= off n)
  (let* ([low (crc32-ieee 0 (simd-extract pair 0))]
         [crc (crc32-ieee low (simd-extract pair 1))])
    (crc32-serial s n off crc)))

;; Fifteen 16-byte lanes use 240 bytes per iteration. A 4092-byte page
;; fits exactly 17 full iterations plus 12 tail bytes. Two lanes amortize
;; the reduction for smaller buffers without a large serial dependency.
(define-fn (crc32-parallel [s : (Ref (Slice u8 n))] [n : u64]) -> u32
  #:target (arm-crc32 arm-pmull)
  (cond
    [(< n 32) (crc32-serial s n 0 #xffffffff)]
    [(< n 240) (crc32-stripes 2 s n crc32-fold crc32-finish)]
    [else (crc32-stripes 15 s n crc32-fold crc32-finish)]))

;; PCLMULQDQ handles the same polynomial product. Use the IEEE table
;; to reduce the last pair and tail since x86 CRC32 uses CRC32C.
(define-fn (crc32-fold-x86 [a : (Simd u64 2)] [b : (Simd u64 2)] [k : (Simd u64 2)]) -> (Simd u64 2)
  #:target pclmul
  #:inline always
  (let ([lo (clmul64 (simd-extract a 0) (simd-extract k 0))]
        [hi (clmul64 (simd-extract a 1) (simd-extract k 1))])
    (simd-xor b (simd-xor lo hi))))

(define-fn (crc32-finish-x86 [s : (Ref (Slice u8 n))] [n : u64] [off : u64] [pair : (Simd u64 2)]) -> u32
  #:inline always
  #:requires (<= off n)
  (let* ([low (crc32-table-word 0 (simd-extract pair 0))]
         [crc (crc32-table-word low (simd-extract pair 1))])
    (crc32-table-tail s n off crc)))

(define-fn (crc32-pclmul [s : (Ref (Slice u8 n))] [n : u64]) -> u32
  #:target pclmul
  #:requires (>= n 80)
  (crc32-stripes 5 s n crc32-fold-x86 crc32-finish-x86))

(define-fn (crc32-slice [s : (Ref (Slice u8 n))] [n : u64]) -> u32
  (cond
    [(cpu-has? arm-crc32 arm-pmull) (crc32-parallel s n)]
    [(cpu-has? arm-crc32) (crc32-serial s n 0 #xffffffff)]
    [(and (>= n 80) (cpu-has? pclmul)) (crc32-pclmul s n)]
    [else (crc32-portable s n)]))
