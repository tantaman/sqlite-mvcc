#lang bedrock

;; Owned bytes for the SQLite kernel. Vec handles growth and destruction.
;; String, page and record operations borrow only the initialized range.
(require bedrock/std/vec "crc32.rkt" "decimal.rkt" "sql-text.rkt")

(provide Bytes
         bytes-empty
         bytes-with-cap
         bytes-zeroed
         bytes-from-slice
         bytes-from-u8
         bytes-from-i64-text
         bytes-from-u64-text
         bytes-from-f64-text
         bytes-from-f64-exact-text bytes-from-f64-quoted-text
         bytes-append-i64-text!
         bytes-append-u64-text!
         bytes-clone
         bytes-len
         bytes-is-empty
         bytes-get
         bytes-set!
         bytes-reserve!
         bytes-push!
         bytes-push-be-u16!
         bytes-push-be-u32!
         bytes-push-be-u64!
         bytes-push-be-i64!
         bytes-append-slice!
         bytes-append!
         bytes-append-zeros!
         bytes-clear!
         bytes-eq
         bytes-eq?
         bytes-cmp
         bytes-cmp-nocase
         bytes-cmp-rtrim
         slice-cmp-collated
         slice-contains-nocase
         slice-rtrim-space-len
         bytes-hash64 bytes-hash slice-hash64
         bytes-hash64-prefix
         bytes-hash64-sub
         bytes-crc32
         bytes-crc32-range
         bytes-concat
         bytes-substr
         bytes-lower
         bytes-upper
         bytes-trim
         bytes-ltrim
         bytes-rtrim
         bytes-instr
         slice-instr
         slice-utf8-pos
         bytes-utf8-instr
         bytes-utf8-len
         bytes-utf8-substr
         bytes-utf8-sub-count
         bytes-utf8-sub-skip
         sqlite-substr-first
         sqlite-substr-count
         slice-utf8-next
         bytes-replace slice-replace!
         bytes-hex
         hex-digit
         bytes-like
         bytes-parse-i64
         bytes-parse-f64
         bytes-with-slice
         bytes-with-mut-slice
         bytes-prefetch
         bytes-slice
         bytes-mut-slice
         bytes-window-u64
         bytes-lcp
         bytes-cmp-prefix
         bytes-cmp-from
         bytes-tag-u8
         bytes-sub-copy
         bytes-append-sub!
         bytes-sub-window-u64
         bytes-sub-tag-u8
         bytes-sub-lcp
         bytes-cmp-prefix-sub
         bytes-cmp-sub-vs-bytes
         bytes-cmp-sub-sub
         bytes-cmp-sub2
         slice-find-byte
         slice-fill-u8!
         bytes-append-sub-nul!
         bytes-append-slice-nul!
         bytes-append-case-nul!
         bytes-append-i64-text-nul!
         bytes-append-f64-text-nul!
         bytes-append-real-text-nul!
         bytes-parse-sub-i64
         bytes-parse-sub-f64
         bytes-truncate!)

;; ============================================================================
;; Internal Bulk-Slice, SIMD & Bit-Op Kernels (Zero Unsafe)
;; ============================================================================

(define-fn (bmin-u64 [a : u64] [b : u64]) -> u64
  #:inline always
  #:ensures (and (<= result a) (<= result b))
  (if (< a b) a b))

(define-fn (slice-fill-u8! [dst : (Mut (Slice u8 dn))] [dn : u64]
                           [off : u64] [k : u64] [v : u8]) -> Unit
  #:inline always
  #:requires (and (<= off dn) (<= k (- dn off)))
  (slice-fill! dst off k v))

;; Lexicographic byte-range compare lowered directly to LLVM `memcmp` (inline loop on wasm).
(define-fn (slice-cmp-ranges [a : (Ref (Slice u8 an))] [an : u64] [aoff : u64] [alen : u64]
                             [b : (Ref (Slice u8 bn))] [bn : u64] [boff : u64] [blen : u64]) -> i32
  #:inline always
  #:requires (and (<= aoff an) (<= alen (- an aoff))
                  (<= boff bn) (<= blen (- bn boff)))
  (if (< alen blen)
      (if (= alen 0)
          -1
          (let ([c (slice-compare a aoff b boff alen)])
            (if (!= c 0) (trunc i32 c) -1)))
      (if (= blen 0)
          (if (> alen 0) 1 0)
          (let ([c (slice-compare a aoff b boff blen)])
            (if (!= c 0) (trunc i32 c) (if (> alen blen) 1 0))))))

;; Extract bytes `s[off .. off+rem)` (up to 8) as a big-endian `u64` zero-padded on the right.
(define-fn (slice-window-u64 [s : (Ref (Slice u8 n))] [n : u64] [off : u64] [rem : u64]) -> u64
  #:inline always
  #:requires (and (<= off n) (<= rem (- n off)))
  (let-view ([sub (sub-slice s off rem)])
    (cond
      [(>= rem 8) (load-be u64 sub 0)]
      [(= rem 0)  0]
      [(= rem 1)  (shl (zext u64 (slice-ref sub 0)) 56)]
      [(= rem 2)  (shl (zext u64 (load-be u16 sub 0)) 48)]
      [(= rem 3)  (bitor (shl (zext u64 (load-be u16 sub 0)) 48)
                         (shl (zext u64 (slice-ref sub 2)) 40))]
      [(= rem 4)  (shl (zext u64 (load-be u32 sub 0)) 32)]
      [(= rem 5)  (bitor (shl (zext u64 (load-be u32 sub 0)) 32)
                         (shl (zext u64 (slice-ref sub 4)) 24))]
      [(= rem 6)  (bitor (shl (zext u64 (load-be u32 sub 0)) 32)
                         (shl (zext u64 (load-be u16 sub 4)) 16))]
      [else       (bitor (shl (zext u64 (load-be u32 sub 0)) 32)
                         (bitor (shl (zext u64 (load-be u16 sub 4)) 16)
                                (shl (zext u64 (slice-ref sub 6)) 8)))])))

;; Fast folded-multiply 64-bit hash (`mul-hi` + `load-le u64`), zero per-byte bounds checks!
(define-fn (wymix [a : u64] [b : u64]) -> u64
  #:inline always
  (bitxor (* a b) (mul-hi a b)))

(define-fn (slice-hash64 [s : (Ref (Slice u8 n))] [n : u64]) -> u64
  (let ([k0 : u64 #xA0761D6478BD642F]
        [k1 : u64 #xE7037ED1A0B428DB]
        [k2 : u64 #x8EBC6AF09C88C6E3])
    (let ([h0 (bitxor k0 n)])
      (loop ([i : u64 0] [acc : u64 h0]) #:invariant (<= i n)
        (if (and (>= n 8) (<= i (- n 8)))
            (let ([w (load-le u64 s i)])
              (recur (+! i 8) (wymix (bitxor acc w) k1)))
            (let ([rem (- n i)])
              (let ([tail
                     (cond
                       [(= rem 0) 0]
                       [(>= rem 4)
                        (let* ([lo (zext u64 (load-le u32 s i))]
                               [hi (zext u64 (load-le u32 s (- n 4)))])
                          (bitor lo (shl hi 32)))]
                       [(>= rem 2)
                        (let* ([lo (zext u64 (load-le u16 s i))]
                               [hi (zext u64 (slice-ref s (- n 1)))])
                          (bitor lo (shl hi 16)))]
                       [else
                        (zext u64 (slice-ref s i))])])
                (wymix (bitxor acc tail) k2))))))))

;; 256-bit AVX2 + BMI1 LCP kernel (32 bytes/iter on x86-64).
(define-fn (slice-lcp-avx2 [a : (Ref (Slice u8 lim))]
                           [b : (Ref (Slice u8 lim))]
                           [lim : u64]) -> u64
  #:target (avx2 bmi)
  #:ensures (<= result lim)
  (loop ([i : u64 0]) #:invariant (<= i lim)
    (if (and (>= lim 32) (<= i (- lim 32)))
        (let* ([va (simd-load (Simd u8 32) a i)]
               [vb (simd-load (Simd u8 32) b i)]
               [m  (simd-movemask (simd-eq va vb))])
          (if (= m #xFFFFFFFF)
              (recur (+! i 32))
              (let* ([diff (bitand (bitnot m) #xFFFFFFFF)]
                     [res  (bmin-u64 (+ i (ctz diff)) lim)])
                res)))
        (loop ([j : u64 i]) #:invariant (<= j lim)
          (if (and (>= lim 8) (<= j (- lim 8)))
              (let* ([wa   (load-le u64 a j)]
                     [wb   (load-le u64 b j)]
                     [diff (bitxor wa wb)])
                (if (= diff 0)
                    (recur (+! j 8))
                    (let ([res (bmin-u64 (+ j (shr (ctz diff) 3)) lim)])
                      res)))
              (loop ([k : u64 j]) #:invariant (<= k lim)
                (if (< k lim)
                    (if (= (slice-ref a k) (slice-ref b k))
                        (recur (+! k 1))
                        k)
                    lim)))))))

;; Portable 128-bit SIMD + 8-byte `load-le` LCP kernel (NEON / SSE2 / Wasm SIMD).
(define-fn (slice-lcp-portable [a : (Ref (Slice u8 lim))]
                               [b : (Ref (Slice u8 lim))]
                               [lim : u64]) -> u64
  #:ensures (<= result lim)
  (loop ([i : u64 0]) #:invariant (<= i lim)
    (if (and (>= lim 16) (<= i (- lim 16)))
        (let* ([va (simd-load (Simd u8 16) a i)]
               [vb (simd-load (Simd u8 16) b i)]
               [m  (simd-movemask (simd-eq va vb))])
          (if (= m #xFFFF)
              (recur (+! i 16))
              (let* ([diff (bitand (bitnot m) #xFFFF)]
                     [res  (bmin-u64 (+ i (ctz diff)) lim)])
                res)))
        (loop ([j : u64 i]) #:invariant (<= j lim)
          (if (and (>= lim 8) (<= j (- lim 8)))
              (let* ([wa   (load-le u64 a j)]
                     [wb   (load-le u64 b j)]
                     [diff (bitxor wa wb)])
                (if (= diff 0)
                    (recur (+! j 8))
                    (let ([res (bmin-u64 (+ j (shr (ctz diff) 3)) lim)])
                      res)))
              (loop ([k : u64 j]) #:invariant (<= k lim)
                (if (< k lim)
                    (if (= (slice-ref a k) (slice-ref b k))
                        (recur (+! k 1))
                        k)
                    lim)))))))

(define-fn (slice-lcp-ranges [a : (Ref (Slice u8 an))] [an : u64] [aoff : u64]
                             [b : (Ref (Slice u8 bn))] [bn : u64] [boff : u64]
                             [lim : u64]) -> u64
  #:inline always
  #:requires (and (<= aoff an) (<= lim (- an aoff))
                  (<= boff bn) (<= lim (- bn boff)))
  #:ensures (<= result lim)
  (let-view ([sa (sub-slice a aoff lim)]
             [sb (sub-slice b boff lim)])
    (if (and (>= lim 32) (cpu-has? avx2 bmi))
        (let ([r (slice-lcp-avx2 sa sb lim)]) r)
        (let ([r (slice-lcp-portable sa sb lim)]) r))))

;; 256-bit AVX2 + BMI1 byte search (`memchr`-style): returns first index `>= start`
;; where `s[idx] == needle`, or `n` if absent.
(define-fn (slice-find-byte-avx2 [s : (Ref (Slice u8 n))] [n : u64]
                                 [start : u64] [needle : u8]) -> u64
  #:target (avx2 bmi)
  #:requires (<= start n)
  #:ensures (and (>= result start) (<= result n))
  (let ([vn (simd-splat (Simd u8 32) needle)])
    (loop ([i : u64 start]) #:invariant (and (>= i start) (<= i n))
      (if (and (>= n 32) (<= i (- n 32)))
          (let ([m (simd-movemask (simd-eq (simd-load (Simd u8 32) s i) vn))])
            (if (!= m 0)
                (let ([pos (+ i (ctz m))])
                  (if (and (>= pos start) (< pos n)) pos n))
                (recur (+! i 32))))
          (loop ([j : u64 i]) #:invariant (and (>= j start) (<= j n))
            (if (< j n)
                (if (= (slice-ref s j) needle) j (recur (+! j 1)))
                n))))))

;; Portable 128-bit SIMD byte search (16 bytes/iter on ARM64 NEON / SSE2 / Wasm SIMD).
(define-fn (slice-find-byte-portable [s : (Ref (Slice u8 n))] [n : u64]
                                     [start : u64] [needle : u8]) -> u64
  #:requires (<= start n)
  #:ensures (and (>= result start) (<= result n))
  (let ([vn (simd-splat (Simd u8 16) needle)])
    (loop ([i : u64 start]) #:invariant (and (>= i start) (<= i n))
      (if (and (>= n 16) (<= i (- n 16)))
          (let ([m (simd-movemask (simd-eq (simd-load (Simd u8 16) s i) vn))])
            (if (!= m 0)
                (let ([pos (+ i (ctz m))])
                  (if (and (>= pos start) (< pos n)) pos n))
                (recur (+! i 16))))
          (loop ([j : u64 i]) #:invariant (and (>= j start) (<= j n))
            (if (< j n)
                (if (= (slice-ref s j) needle) j (recur (+! j 1)))
                n))))))

;; Exported SIMD byte finder: returns first index in `[start .. n)` matching `needle`, or `n`.
(define-fn (slice-find-byte [s : (Ref (Slice u8 n))] [n : u64]
                            [start : u64] [needle : u8]) -> u64
  #:inline always
  #:requires (<= start n)
  #:ensures (and (>= result start) (<= result n))
  (if (and (>= (- n start) 32) (cpu-has? avx2 bmi))
      (let ([r (slice-find-byte-avx2 s n start needle)]) r)
      (let ([r (slice-find-byte-portable s n start needle)]) r)))

;; Vectorized ASCII lowercase (`A..Z` -> `a..z`): 32B/iter AVX2 + 16B/iter portable SIMD.
(define-fn (slice-lower-avx2! [dst : (Mut (Slice u8 n))] [src : (Ref (Slice u8 n))] [n : u64]) -> Unit
  #:target avx2
  (let ([v65 (simd-splat (Simd u8 32) 65)]
        [v26 (simd-splat (Simd u8 32) 26)]
        [v32 (simd-splat (Simd u8 32) 32)]
        [v0  (simd-splat (Simd u8 32) 0)])
    (loop ([i : u64 0]) #:invariant (<= i n)
      (if (and (>= n 32) (<= i (- n 32)))
          (let* ([v   (simd-load (Simd u8 32) src i)]
                 [m   (simd-lt (simd-sub v v65) v26)]
                 [out (simd-add v (simd-select m v32 v0))])
            (simd-store! dst i out)
            (recur (+! i 32)))
          (loop ([j : u64 i]) #:invariant (<= j n)
            (when (< j n)
              (let ([c (slice-ref src j)])
                (slice-set! dst j (if (< (- c 65) 26) (+ c 32) c)))
              (recur (+! j 1))))))))

(define-fn (slice-lower-portable! [dst : (Mut (Slice u8 n))] [src : (Ref (Slice u8 n))] [n : u64]) -> Unit
  (loop ([i : u64 0]) #:invariant (<= i n)
    (if (and (>= n 16) (<= i (- n 16)))
        (begin
          (simd-store! dst i (ascii-lower16 (simd-load (Simd u8 16) src i)))
          (recur (+! i 16)))
        (loop ([j : u64 i]) #:invariant (<= j n)
          (when (< j n)
            (slice-set! dst j (ascii-lower-byte (slice-ref src j)))
            (recur (+! j 1)))))))

;; Vectorized ASCII uppercase (`a..z` -> `A..Z`): 32B/iter AVX2 + 16B/iter portable SIMD.
(define-fn (slice-upper-avx2! [dst : (Mut (Slice u8 n))] [src : (Ref (Slice u8 n))] [n : u64]) -> Unit
  #:target avx2
  (let ([v97 (simd-splat (Simd u8 32) 97)]
        [v26 (simd-splat (Simd u8 32) 26)]
        [v32 (simd-splat (Simd u8 32) 32)]
        [v0  (simd-splat (Simd u8 32) 0)])
    (loop ([i : u64 0]) #:invariant (<= i n)
      (if (and (>= n 32) (<= i (- n 32)))
          (let* ([v   (simd-load (Simd u8 32) src i)]
                 [m   (simd-lt (simd-sub v v97) v26)]
                 [out (simd-sub v (simd-select m v32 v0))])
            (simd-store! dst i out)
            (recur (+! i 32)))
          (loop ([j : u64 i]) #:invariant (<= j n)
            (when (< j n)
              (let ([c (slice-ref src j)])
                (slice-set! dst j (if (< (- c 97) 26) (- c 32) c)))
              (recur (+! j 1))))))))

(define-fn (slice-upper-portable! [dst : (Mut (Slice u8 n))] [src : (Ref (Slice u8 n))] [n : u64]) -> Unit
  (let ([v97 (simd-splat (Simd u8 16) 97)]
        [v26 (simd-splat (Simd u8 16) 26)]
        [v32 (simd-splat (Simd u8 16) 32)]
        [v0  (simd-splat (Simd u8 16) 0)])
    (loop ([i : u64 0]) #:invariant (<= i n)
      (if (and (>= n 16) (<= i (- n 16)))
          (let* ([v   (simd-load (Simd u8 16) src i)]
                 [m   (simd-lt (simd-sub v v97) v26)]
                 [out (simd-sub v (simd-select m v32 v0))])
            (simd-store! dst i out)
            (recur (+! i 16)))
          (loop ([j : u64 i]) #:invariant (<= j n)
            (when (< j n)
              (let ([c (slice-ref src j)])
                (slice-set! dst j (if (< (- c 97) 26) (- c 32) c)))
              (recur (+! j 1))))))))

(define-fn (hex-digit [nib : u8]) -> u8
  #:inline always
  (if (< nib 10)
      (+ nib 48)
      (+ (- nib 10) 65)))

(define-fn (slice-to-hex! [dst : (Mut (Slice u8 dn))] [dn : u64]
                          [src : (Ref (Slice u8 sn))] [sn : u64]) -> Unit
  #:requires (and (<= sn #x7FFFFFFFFFFFFFFF) (>= dn (* sn 2)))
  (loop ([i : u64 0]) #:invariant (<= i sn)
    (when (< i sn)
      (let* ([c  (slice-ref src i)]
             [o0 (*! i 2)])
        (slice-set! dst o0 (hex-digit (shr c 4)))
        (slice-set! dst (+! o0 1) (hex-digit (bitand c 15)))
        (recur (+! i 1))))))

;; ============================================================================
;; Owned Heap Byte Buffer (`Bytes`)
;; ============================================================================

;; A single field preserves the pointer, length and capacity layout shared
;; with the native SQL engine. Drop and Send are inherited from Vec.
(define-struct Bytes #:layout c
  [data : (Vec u8)])

(define-fn (bytes-empty) -> Bytes #:inline always
  (Bytes (vec-new #:types (u8))))

(define-fn (bytes-with-cap [cap : u64]) -> Bytes
  (Bytes (vec-with-cap #:types (u8) cap)))

(define-fn (bytes-zeroed [n : u64]) -> Bytes
  (Bytes (vec-repeat-u8 n 0)))

(define-fn (bytes-from-slice [s : (Ref (Slice u8 n))] [n : u64]) -> Bytes
  (let ([b (bytes-with-cap n)])
    (bytes-append-slice! b s n)
    b))

(define-fn (bytes-from-u8 [c : u8]) -> Bytes
  (Bytes (vec-repeat-u8 1 c)))

(define-fn (bytes-append-u64-text! [dst : (Mut Bytes)] [v : u64]) -> Unit
  (if (= v 0)
      (bytes-push! dst 48)
      (let ([tmp : (Array u8 24) (array-repeat (trunc u8 0) 24)])
        (loop ([x : u64 v] [p : u64 24]) #:invariant (<= p 24)
          (if (and (> x 0) (> p 0))
              (let ([np (- p 1)])
                (array-set! tmp np (trunc u8 (+ 48 (rem x 10))))
                (recur (/ x 10) np))
              (let ([len (- 24 p)])
                (let-view ([sl (array-slice tmp)]
                           [sub (sub-slice sl p len)])
                  (bytes-append-slice! dst sub len))))))))

(define-fn (bytes-from-u64-text [v : u64]) -> Bytes
  (let ([b (bytes-with-cap 20)])
    (bytes-append-u64-text! b v)
    b))

(define-fn (bytes-append-i64-text! [dst : (Mut Bytes)] [v : i64]) -> Unit
  (if (< v 0)
      (begin
        (bytes-push! dst 45)
        (bytes-append-u64-text! dst (- (trunc u64 0) (trunc u64 v))))
      (bytes-append-u64-text! dst (trunc u64 v))))

(define-fn (bytes-from-i64-text [v : i64]) -> Bytes
  (let* ([b (bytes-zeroed 32)]
         [k (bytes-with-mut-slice #:types (u64) b
              (lambda ([s : (Mut (Slice u8 n))] [n : u64])
                (decimal-format-int! v s n)))])
    (bytes-truncate! b k)
    b))

(define-fn (bytes-from-f64-text [v : f64]) -> Bytes
  (let* ([b (bytes-zeroed 64)]
         [k (bytes-with-mut-slice #:types (u64) b
              (lambda ([s : (Mut (Slice u8 n))] [n : u64])
                (decimal-format-real! v s n #t)))])
    (bytes-truncate! b k)
    b))

;; For values that leave the engine: SQLite's own text keeps 15 digits, which is not always
;; the same double.
(define-fn (bytes-from-f64-exact-text [v : f64]) -> Bytes
  (let* ([b (bytes-zeroed 32)]
         [k (bytes-with-mut-slice #:types (u64) b
              (lambda ([s : (Mut (Slice u8 n))] [n : u64])
                (decimal-format-real-exact! v s n)))])
    (bytes-truncate! b k)
    b))

;; The text of quote(v).
(define-fn (bytes-from-f64-quoted-text [v : f64]) -> Bytes
  (let* ([b (bytes-zeroed 32)]
         [k (bytes-with-mut-slice #:types (u64) b
              (lambda ([s : (Mut (Slice u8 n))] [n : u64])
                (decimal-format-real-quoted! v s n)))])
    (bytes-truncate! b k)
    b))

(define-fn (bytes-clone [b : (Ref Bytes)]) -> Bytes
  (let-view ([(s n) (bytes-slice b)])
    (bytes-from-slice s n)))

(define-fn (bytes-len [b : (Ref Bytes)]) -> u64 #:inline always
  #:ensures (= result (field (field b data) len))
  (let-view ([v (field b data)]) (vec-len v)))

(define-fn (bytes-is-empty [b : (Ref Bytes)]) -> bool #:inline always
  (= (bytes-len b) 0))

(define-view (bytes-slice [b : (Ref Bytes)])
  -> ([s : (Ref (Slice u8 n))] [n : u64])
  #:ensures (= n (field (field b data) len))
  (let-view ([v (field b data)] [(s n) (vec-slice v)])
    (yield s n)))

(define-view (bytes-mut-slice [b : (Mut Bytes)])
  -> ([s : (Mut (Slice u8 n))] [n : u64])
  #:ensures (= n (field (field b data) len))
  (let-view #:mut ([v (field b data)])
    (let-view ([(s n) (vec-mut-slice v)])
      (yield s n))))

(define-fn (bytes-with-slice #:forall (R) [b : (Ref Bytes)]
                             [k : (Fn ([s : (Ref (Slice u8 n))] [n : u64]) -> R)]) -> R
  (let-view ([(s n) (bytes-slice b)]) (k s n)))

(define-fn (bytes-with-mut-slice #:forall (R) [b : (Mut Bytes)]
                                 [k : (Fn ([s : (Mut (Slice u8 n))] [n : u64]) -> R)]) -> R
  (let-view ([(s n) (bytes-mut-slice b)]) (k s n)))

(define-fn (bytes-get [b : (Ref Bytes)] [i : u64]) -> u8 #:inline always
  (let-view ([(s n) (bytes-slice b)])
    (if (< i n) (slice-ref s i) 0)))

(define-fn (bytes-set! [b : (Mut Bytes)] [i : u64] [v : u8]) -> Unit #:inline always
  (let-view ([(s n) (bytes-mut-slice b)])
    (when (< i n) (slice-set! s i v))))

;; The SQLite API takes an absolute capacity, unlike vec-reserve!.
(define-fn (bytes-reserve! [b : (Mut Bytes)] [need : u64]) -> Unit #:inline always
  (let-view #:mut ([v (field b data)])
    (when (unlikely (> need (vec-cap v))) (vec-ensure-cap! v need))))

(define-fn (bytes-push! [b : (Mut Bytes)] [c : u8]) -> Unit #:inline always
  (let-view #:mut ([v (field b data)]) (vec-push! v c)))

;; One reserve and one fixed-size store, including when the vector grows.
(define-fn (bytes-push-be-u16! [b : (Mut Bytes)] [v : u16]) -> Unit #:inline always
  (let ([tmp : (Array u8 2) (array-repeat 0 2)])
    (let-view #:mut ([dst (array-slice tmp)]) (store-be! u16 dst 0 v))
    (let-view ([src (array-slice tmp)]) (bytes-append-slice! b src 2))))

(define-fn (bytes-push-be-u32! [b : (Mut Bytes)] [v : u32]) -> Unit #:inline always
  (let ([tmp : (Array u8 4) (array-repeat 0 4)])
    (let-view #:mut ([dst (array-slice tmp)]) (store-be! u32 dst 0 v))
    (let-view ([src (array-slice tmp)]) (bytes-append-slice! b src 4))))

(define-fn (bytes-push-be-u64! [b : (Mut Bytes)] [v : u64]) -> Unit #:inline always
  (let ([tmp : (Array u8 8) (array-repeat 0 8)])
    (let-view #:mut ([dst (array-slice tmp)]) (store-be! u64 dst 0 v))
    (let-view ([src (array-slice tmp)]) (bytes-append-slice! b src 8))))

(define-fn (bytes-push-be-i64! [b : (Mut Bytes)] [v : i64]) -> Unit #:inline always
  (let ([tmp : (Array u8 8) (array-repeat 0 8)])
    (let-view #:mut ([dst (array-slice tmp)]) (store-be! i64 dst 0 v))
    (let-view ([src (array-slice tmp)]) (bytes-append-slice! b src 8))))

(define-fn (bytes-append-slice! [b : (Mut Bytes)] [s : (Ref (Slice u8 n))] [n : u64]) -> Unit
  (let-view #:mut ([v (field b data)]) (vec-append-slice-u8! v s n)))

(define-fn (bytes-append! [dst : (Mut Bytes)] [src : (Ref Bytes)]) -> Unit
  (let-view ([(s n) (bytes-slice src)])
    (bytes-append-slice! dst s n)))

(define-fn (bytes-append-zeros! [b : (Mut Bytes)] [count : u64]) -> Unit
  (let-view #:mut ([v (field b data)]) (vec-append-repeat-u8! v count 0)))

(define-fn (bytes-clear! [b : (Mut Bytes)]) -> Unit #:inline always
  (let-view #:mut ([v (field b data)]) (vec-clear! v)))

;; Hardware read prefetch of byte offset `off` inside `b` (never faults, 0 bounds checks).
(define-fn (bytes-prefetch [b : (Ref Bytes)] [off : u64]) -> Unit
  #:inline always
  (bytes-with-slice #:types (Unit) b
    (lambda ([s : (Ref (Slice u8 n))] [n : u64])
      (prefetch s off))))

;; ============================================================================
;; Comparisons & Hashing (LLVM `memcmp` / `slice-equal?` / `mul-hi` Folded Mix)
;; ============================================================================

(define-fn (bytes-cmp [a : (Ref Bytes)] [b : (Ref Bytes)]) -> i32
  #:inline always
  (bytes-with-slice a
    (lambda ([sa : (Ref (Slice u8 na))] [na : u64])
      (bytes-with-slice b
        (lambda ([sb : (Ref (Slice u8 nb))] [nb : u64])
          (slice-cmp-ranges sa na 0 na sb nb 0 nb))))))

(define-fn (bytes-eq [a : (Ref Bytes)] [b : (Ref Bytes)]) -> bool
  #:inline always
  (let ([na (bytes-len a)]
        [nb (bytes-len b)])
    (if (!= na nb)
        #f
        (if (= na 0)
            #t
            (bytes-with-slice a
              (lambda ([sa : (Ref (Slice u8 an))] [an : u64])
                (bytes-with-slice b
                  (lambda ([sb : (Ref (Slice u8 bn))] [bn : u64])
                    (if (and (= an bn) (> an 0))
                        (slice-equal? sa 0 sb 0 an)
                        (= an bn))))))))))

(define-fn (bytes-eq? [a : (Ref Bytes)] [b : (Ref Bytes)]) -> bool
  #:inline always
  (bytes-eq a b))

(define-fn (slice-rtrim-space-len [s : (Ref (Slice u8 n))] [n : u64]
                                   [off : u64] [len : u64]) -> u64 #:inline always
  #:requires (and (<= off n) (<= len (- n off)))
  #:ensures (<= result len)
  ;; Most values are already trimmed. Skip complete groups of spaces
  ;; on padded data and finish within the last nonuniform group.
  (let-view ([span (sub-slice s off len)])
    (if (or (= len 0) (!= (slice-ref span (- len 1)) 32))
        len
        (loop ([k : u64 (- len 1)]) #:invariant (<= k len)
          (if (and (>= k 16)
                   (= (simd-movemask (simd-eq (simd-load (Simd u8 16) span (- k 16))
                                               (simd-splat (Simd u8 16) 32))) #xFFFF))
              (recur (- k 16))
              (loop ([j : u64 k]) #:invariant (<= j len)
                (if (and (> j 0) (= (slice-ref span (- j 1)) 32))
                    (recur (- j 1))
                    j)))))))

(define-fn (slice-contains-nocase [s : (Ref (Slice u8 n))] [n : u64]
                                  [pat : (Ref (Slice u8 m))] [m : u64]) -> bool
  (sql-contains-nocase s n pat m))

;; SQL BINARY, NOCASE and RTRIM, shared with Volcano and native callers.
;; The byte ranges may refer to two parts of the same backing buffer.
(define-fn (slice-cmp-collated [a : (Ref (Slice u8 an))] [an : u64] [ao : u64] [al : u64]
                               [b : (Ref (Slice u8 bn))] [bn : u64] [bo : u64] [bl : u64]
                               [coll : u8]) -> i32 #:inline always
  #:requires (and (<= ao an) (<= al (- an ao)) (<= bo bn) (<= bl (- bn bo)))
  (cond
    [(= coll 1)
     (let ([n (bmin-u64 al bl)])
       (let-view ([sa (sub-slice a ao n)] [sb (sub-slice b bo n)])
         (let ([r (slice-cmp-nocase sa sb n)])
           (cond [(!= r 0) r] [(< al bl) -1] [(> al bl) 1] [else 0]))))]
    [(= coll 2)
     (let ([la (slice-rtrim-space-len a an ao al)]
           [lb (slice-rtrim-space-len b bn bo bl)])
       (slice-cmp-ranges a an ao la b bn bo lb))]
    [else (slice-cmp-ranges a an ao al b bn bo bl)]))

(define-fn (bytes-cmp-collated [a : (Ref Bytes)] [b : (Ref Bytes)] [coll : u8]) -> i32 #:inline always
  (bytes-with-slice a
    (lambda ([sa : (Ref (Slice u8 na))] [na : u64])
      (bytes-with-slice b
        (lambda ([sb : (Ref (Slice u8 nb))] [nb : u64])
          (slice-cmp-collated sa na 0 na sb nb 0 nb coll))))))

(define-fn (bytes-cmp-nocase [a : (Ref Bytes)] [b : (Ref Bytes)]) -> i32 #:inline always
  (bytes-cmp-collated a b 1))

(define-fn (bytes-cmp-rtrim [a : (Ref Bytes)] [b : (Ref Bytes)]) -> i32 #:inline always
  (bytes-cmp-collated a b 2))

(define-fn (bytes-hash64 [b : (Ref Bytes)]) -> u64
  (bytes-with-slice b
    (lambda ([s : (Ref (Slice u8 n))] [n : u64])
      (slice-hash64 s n))))

(define-fn (bytes-hash [b : (Ref Bytes)]) -> u64
  #:inline always
  (bytes-hash64 b))

;; `bytes-hash64` of the first `min(m, len)` bytes of `b`.
(define-fn (bytes-hash64-prefix [b : (Ref Bytes)] [m : u64]) -> u64
  (let-view ([(s n) (bytes-slice b)])
    (let ([k (bmin-u64 m n)])
      (let-view ([part (sub-slice s 0 k)]) (slice-hash64 part k)))))

;; `bytes-hash64` of the sub-span `b[off .. off + len)` (clamped safely to `b`).
(define-fn (bytes-hash64-sub [b : (Ref Bytes)] [off : u64] [len : u64]) -> u64
  (bytes-with-slice #:types (u64) b
    (lambda ([s : (Ref (Slice u8 n))] [n : u64])
      (let* ([safe-off (if (<= off n) off n)]
             [avail    (- n safe-off)]
             [safe-len (if (<= len avail) len avail)])
        (with-view ([sub (sub-slice s safe-off safe-len)])
          (slice-hash64 sub safe-len))))))

;; Fast IEEE 802.3 CRC32 (polynomial #xEDB88320) over the first `min(len, bytes-len(b))` bytes.
(define-fn (bytes-crc32 [b : (Ref Bytes)] [len : u64]) -> u32
  #:inline always
  (bytes-crc32-range b 0 len))

;; Compute a page's checksum in place in a larger write buffer. Clamp the
;; length by subtraction, so even wrapping off + len cannot exceed the buffer.
(define-fn (bytes-crc32-range [b : (Ref Bytes)] [off : u64] [len : u64]) -> u32
  (bytes-with-slice #:types (u32) b
    (lambda ([s : (Ref (Slice u8 n))] [n : u64])
      (if (or (>= off n) (= len 0))
          0
          (let ([count (bmin-u64 len (- n off))])
            (let-view ([sub (sub-slice s off count)])
              (crc32-slice sub count)))))))

;; ============================================================================
;; String/Bytes Manipulation Primitives (SIMD + Bulk Copy)
;; ============================================================================

(define-fn (bytes-concat [a : (Ref Bytes)] [b : (Ref Bytes)]) -> Bytes
  (let ([out (bytes-with-cap (+ (bytes-len a) (bytes-len b)))])
    (bytes-append! out a)
    (bytes-append! out b)
    out))

(define-fn (bytes-substr [b : (Ref Bytes)] [start : u64] [count : u64]) -> Bytes
  (bytes-sub-copy b start count))

(define-fn (bytes-change-case [b : (Ref Bytes)] [upper : bool]) -> Bytes
  (let-view ([(src n) (bytes-slice b)])
    (let ([out (bytes-zeroed n)])
      (let-view ([(dst m) (bytes-mut-slice out)])
        (when (= m n)
          (if (and (>= n 32) (cpu-has? avx2))
              (if upper (slice-upper-avx2! dst src n) (slice-lower-avx2! dst src n))
              (if upper (slice-upper-portable! dst src n) (slice-lower-portable! dst src n)))))
      out)))

(define-fn (bytes-lower [b : (Ref Bytes)]) -> Bytes (bytes-change-case b #f))
(define-fn (bytes-upper [b : (Ref Bytes)]) -> Bytes (bytes-change-case b #t))

(define-fn (bytes-contains-byte [chars : (Ref Bytes)] [c : u8]) -> bool
  (bytes-with-slice chars
    (lambda ([s : (Ref (Slice u8 n))] [n : u64])
      (< (slice-find-byte s n 0 c) n))))

(define-fn (slice-utf8-next [s : (Ref (Slice u8 n))] [n : u64] [i : u64] [end : u64]) -> u64
  #:inline always
  #:requires (and (< i end) (<= end n))
  #:ensures (and (> result i) (<= result end))
  (sql-utf8-next s n i end))

;; 1-based character position of byte `q`: 1 plus the bytes in `s[1 .. q]` that are not
;; continuation bytes (SQLite's instr steps over them).
(define-fn (slice-utf8-pos [s : (Ref (Slice u8 n))] [n : u64] [q : u64]) -> u64
  #:requires (< q n)
  (loop ([j : u64 1] [cnt : u64 1]) #:invariant (>= j 1)
    (if (<= j q)
        (recur (+! j 1) (if (= (bitand (slice-ref s j) 192) 128) cnt (+ cnt 1)))
        cnt)))

;; Characters of TEXT `b` (SQLite length()).
(define-fn (bytes-utf8-len [b : (Ref Bytes)]) -> u64
  (bytes-with-slice b
    (lambda ([s : (Ref (Slice u8 n))] [n : u64])
      (slice-utf8-count s n 0 n))))

;; Characters of `b[off .. off+len)`, 0 if that range is not in `b`.
(define-fn (bytes-utf8-sub-count [b : (Ref Bytes)] [off : u64] [len : u64]) -> u64
  (bytes-with-slice b
    (lambda ([s : (Ref (Slice u8 n))] [n : u64])
      (if (and (<= off n) (<= len (- n off)))
          (let-view ([sub (sub-slice s off len)])
            (slice-utf8-count sub len 0 len))
          0))))

;; In `b[off .. off+len)`, the offset (from `off`) `k` characters after offset `from`,
;; stopping at a NUL byte or the end of the range.
(define-fn (bytes-utf8-sub-skip [b : (Ref Bytes)] [off : u64] [len : u64] [from : u64] [k : u64]) -> u64
  (bytes-with-slice b
    (lambda ([s : (Ref (Slice u8 n))] [n : u64])
      (if (and (<= off n) (<= len (- n off)) (<= from len))
          (let-view ([sub (sub-slice s off len)])
            (let ([r (slice-utf8-skip sub len from len k)]) r))
          from))))

;; SQLite substr(X, start, len) on a value of `n` units (the characters of TEXT, the
;; bytes of a BLOB): the first unit of the result. `has-len` is false for substr(X, start).
;; Callers stop at the end of the value. Same arithmetic as before for ASCII.
(define-fn (sqlite-substr-first [n : i64] [start : i64] [len : i64] [has-len : bool]) -> i64
  (let* ([p1-init (cond
                    [(< start 0) (+ start n)]
                    [(> start 0) (- start 1)]
                    [else -1])]
         [neg-l (if (< len 0)
                    (if (= len -9223372036854775808) 9223372036854775807 (- 0 len))
                    len)]
         [p1 (if (and has-len (< len 0)) (- p1-init neg-l) p1-init)])
    (if (< p1 0) 0 p1)))

;; The number of units of that substr result (not limited to the end of the value).
(define-fn (sqlite-substr-count [n : i64] [start : i64] [len : i64] [has-len : bool]) -> i64
  (let* ([p1-init (cond
                    [(< start 0) (+ start n)]
                    [(> start 0) (- start 1)]
                    [else -1])]
         [neg-l (if (< len 0)
                    (if (= len -9223372036854775808) 9223372036854775807 (- 0 len))
                    len)]
         [p1 (if (and has-len (< len 0)) (- p1-init neg-l) p1-init)]
         [p2-adj (if (< p1 0) (+ neg-l p1) neg-l)])
    ;; An omitted length always extends to the end. Subtracting a very
    ;; negative start from a sentinel length could lose the last byte.
    (if has-len (if (< p2-adj 0) 0 p2-adj) 9223372036854775807)))

;; SQLite substr of TEXT `b`, counting characters.
(define-fn (bytes-utf8-substr [b : (Ref Bytes)] [start : i64] [len : i64] [has-len : bool]) -> Bytes
  (let* ([n     (if (< start 0) (sext i64 (bytes-utf8-len b)) 0)]
         [first (sqlite-substr-first n start len has-len)]
         [cnt   (sqlite-substr-count n start len has-len)]
         [blen  (bytes-len b)]
         [bs    (bytes-utf8-sub-skip b 0 blen 0 (zext u64 first))]
         [be    (bytes-utf8-sub-skip b 0 blen bs (zext u64 cnt))])
    (if (> be bs) (bytes-sub-copy b bs (- be bs)) (bytes-empty))))

;; SQLite instr on TEXT: the 1-based character position of `needle` in `haystack`, 0 if
;; absent, 1 if `needle` is empty.
(define-fn (bytes-utf8-instr [haystack : (Ref Bytes)] [needle : (Ref Bytes)]) -> i64
  (let ([p (bytes-instr haystack needle)])
    (if (<= p 1)
        p
        (bytes-with-slice haystack
          (lambda ([s : (Ref (Slice u8 n))] [n : u64])
            (let ([q (zext u64 (- p 1))])
              (if (< q n) (zext i64 (slice-utf8-pos s n q)) p)))))))

;; Whether every byte of `b` is below 0x80.
(define-fn (bytes-ascii? [b : (Ref Bytes)]) -> bool
  (bytes-with-slice b
    (lambda ([s : (Ref (Slice u8 n))] [n : u64])
      (loop ([i : u64 0]) #:invariant (<= i n)
        (if (< i n)
            (if (< (slice-ref s i) 128) (recur (+! i 1)) #f)
            #t)))))

;; Whether `s[at ..]` starts with the character `cs[cpos .. cend)`.
(define-fn (slice-has-at [s : (Ref (Slice u8 n))] [n : u64] [at : u64]
                         [cs : (Ref (Slice u8 cn))] [cn : u64] [cpos : u64] [cend : u64]) -> bool
  #:requires (and (<= at n) (<= cpos cend) (<= cend cn))
  (let ([len (- cend cpos)])
    (and (<= len (- n at)) (<= len (- cn cpos)) (slice-equal? s at cs cpos len))))

;; Whether `s[.. end)` ends with the character `cs[cpos .. cend)`.
(define-fn (slice-has-before [s : (Ref (Slice u8 n))] [n : u64] [end : u64]
                             [cs : (Ref (Slice u8 cn))] [cn : u64] [cpos : u64] [cend : u64]) -> bool
  #:requires (and (<= end n) (<= cpos cend) (<= cend cn))
  (let ([len (- cend cpos)])
    (and (<= len end)
         (let ([st (- end len)])
           (and (<= len (- n st)) (<= len (- cn cpos)) (slice-equal? s st cs cpos len))))))

;; The length of the first character of `cs` (from `cpos`) that `s` has at `at` (prefix
;; mode) or before `at` (suffix mode), 0 if none. Characters are read from `cs` as in
;; SQLite's trim.
(define-fn (slice-trim-match [s : (Ref (Slice u8 n))] [n : u64] [at : u64] [suffix : bool]
                             [cs : (Ref (Slice u8 cn))] [cn : u64]) -> u64
  #:requires (<= at n)
  (loop ([cpos : u64 0]) #:invariant (<= cpos cn)
    (if (< cpos cn)
        (let* ([cend (slice-utf8-next cs cn cpos cn)]
               [len  (- cend cpos)]
               [hit  (if suffix
                         (slice-has-before s n at cs cn cpos cend)
                         (slice-has-at s n at cs cn cpos cend))])
          (if (and hit (> len 0)) len (recur cend)))
        0)))

;; ltrim / rtrim of TEXT with a set of characters `chars` that are not all ASCII: SQLite
;; drops any character of the set (compared as bytes) from the start or the end.
(define-fn (bytes-utf8-ltrim-end [b : (Ref Bytes)] [chars : (Ref Bytes)]) -> u64
  (bytes-with-slice b
    (lambda ([s : (Ref (Slice u8 n))] [n : u64])
      (bytes-with-slice chars
        (lambda ([cs : (Ref (Slice u8 cn))] [cn : u64])
          (loop ([i : u64 0]) #:invariant (<= i n)
            (let ([m (slice-trim-match s n i #f cs cn)])
              (if (and (> m 0) (<= m (- n i)))
                  (recur (+! i m))
                  i))))))))

(define-fn (bytes-utf8-rtrim-end [b : (Ref Bytes)] [chars : (Ref Bytes)]) -> u64
  (bytes-with-slice b
    (lambda ([s : (Ref (Slice u8 n))] [n : u64])
      (bytes-with-slice chars
        (lambda ([cs : (Ref (Slice u8 cn))] [cn : u64])
          (loop ([j : u64 n]) #:invariant (<= j n)
            (let ([m (slice-trim-match s n j #t cs cn)])
              (if (and (> m 0) (<= m j))
                  (recur (- j m))
                  j))))))))

(define-fn (bytes-ltrim [b : (Ref Bytes)] [chars : (Ref Bytes)]) -> Bytes
  (if (bytes-ascii? chars)
      (bytes-ltrim-ascii b chars)
      (let ([start (bytes-utf8-ltrim-end b chars)])
        (bytes-sub-copy b start (- (bytes-len b) start)))))

(define-fn (bytes-ltrim-ascii [b : (Ref Bytes)] [chars : (Ref Bytes)]) -> Bytes
  (bytes-with-slice b
    (lambda ([s : (Ref (Slice u8 n))] [n : u64])
      (let ([start (loop ([i : u64 0]) #:invariant (<= i n)
                     (if (and (< i n) (bytes-contains-byte chars (slice-ref s i)))
                         (recur (+! i 1))
                         i))])
        (bytes-sub-copy b start (- n start))))))

(define-fn (bytes-rtrim [b : (Ref Bytes)] [chars : (Ref Bytes)]) -> Bytes
  (if (bytes-ascii? chars)
      (bytes-rtrim-ascii b chars)
      (bytes-sub-copy b 0 (bytes-utf8-rtrim-end b chars))))

(define-fn (bytes-rtrim-ascii [b : (Ref Bytes)] [chars : (Ref Bytes)]) -> Bytes
  (bytes-with-slice b
    (lambda ([s : (Ref (Slice u8 n))] [n : u64])
      (let ([end (loop ([j : u64 n]) #:invariant (<= j n)
                   (if (and (> j 0) (bytes-contains-byte chars (slice-ref s (- j 1))))
                       (recur (- j 1))
                       j))])
        (bytes-sub-copy b 0 end)))))

(define-fn (bytes-trim [b : (Ref Bytes)] [chars : (Ref Bytes)]) -> Bytes
  (let ([l (bytes-ltrim b chars)])
    (bytes-rtrim l chars)))

;; 1-based position of `needle` inside `haystack` (0 if not found, 1 if needle empty).
;; Uses SIMD `slice-find-byte` on `needle[0]` + `slice-equal?` verification!
(define-fn (slice-instr [hs : (Ref (Slice u8 hn))] [hn : u64]
                        [ns : (Ref (Slice u8 nn))] [nn : u64]) -> i64
  (cond
    [(= nn 0) 1]
    [(> nn hn) 0]
    [else
     (let ([first (slice-ref ns 0)]
           [max-pos (- hn nn)])
       (if (= nn 1)
           (let ([pos (slice-find-byte hs hn 0 first)])
             (if (< pos hn) (zext i64 (+! pos 1)) 0))
           (let ([limit (+! max-pos 1)])
             (let-view ([hpfx (sub-slice hs 0 limit)])
               (loop ([i : u64 0]) #:invariant (<= i limit)
                 (if (< i limit)
                     (let ([pos (slice-find-byte hpfx limit i first)])
                       (if (and (<= pos max-pos) (<= pos hn) (<= nn (- hn pos)))
                           (if (slice-equal? hs pos ns 0 nn)
                               (zext i64 (+! pos 1))
                               (recur (+! pos 1)))
                           0))
                     0))))))]))

(define-fn (bytes-instr [haystack : (Ref Bytes)] [needle : (Ref Bytes)]) -> i64
  (bytes-with-slice haystack
    (lambda ([hs : (Ref (Slice u8 hn))] [hn : u64])
      (bytes-with-slice needle
        (lambda ([ns : (Ref (Slice u8 nn))] [nn : u64])
          (slice-instr hs hn ns nn))))))

;; Find a non-overlapping match in the unconsumed suffix. n denotes
;; absence, including for an empty pattern.
(define-fn (next-match [s : (Ref (Slice u8 n))] [n : u64] [start : u64]
                       [pat : (Ref (Slice u8 m))] [m : u64]) -> u64
  #:requires (<= start n)
  #:ensures (and (<= start result) (<= result n))
  (when (= m 0) (return n))
  (let ([first (slice-ref pat 0)])
    (loop ([i : u64 start]) #:invariant (and (<= start i) (<= i n))
      (let ([pos (slice-find-byte s n i first)])
        (cond [(or (>= pos n) (> m (- n pos))) n]
              [(or (= m 1) (slice-equal? s pos pat 0 m)) pos]
              [else (recur (+! pos 1))])))))

;; Append runs directly from the source and replacement slices. Check
;; growth before appending a replacement and leave the partial output
;; owned by the caller on failure.
(define-fn (slice-replace! [out : (Mut Bytes)] [limit : u64]
                           [s : (Ref (Slice u8 n))] [n : u64]
                           [pat : (Ref (Slice u8 m))] [m : u64]
                           [rep : (Ref (Slice u8 r))] [r : u64]) -> bool
  (when (> n limit) (return #f))
  (bytes-clear! out)
  (bytes-reserve! out n)
  (let ([budget (if (> r m) (/ (- limit n) (- r m)) n)])
    (loop ([i : u64 0] [remaining : u64 budget]) #:invariant (<= i n)
      (let ([pos (next-match s n i pat m)])
        (when (> pos i)
          (let-view ([run (sub-slice s i (- pos i))])
            (bytes-append-slice! out run (- pos i))))
        (cond [(= pos n) #t]
              [(or (= remaining 0) (= m 0) (> m (- n pos))) #f]
              [else (bytes-append-slice! out rep r)
                    (recur (+! pos m) (- remaining 1))])))))

(define-fn (bytes-replace [s : (Ref Bytes)] [old : (Ref Bytes)] [rep : (Ref Bytes)]) -> Bytes
  (let-view ([(src n) (bytes-slice s)] [(pat m) (bytes-slice old)] [(r k) (bytes-slice rep)])
    (let ([out (bytes-empty)])
      (ignore (slice-replace! out #xffffffffffffffff src n pat m r k))
      out)))

(define-fn (bytes-hex [b : (Ref Bytes)]) -> Bytes
  (let-view ([(src n) (bytes-slice b)])
    (if (> n #x7fffffffffffffff)
        (bytes-empty)
        (let ([out (bytes-zeroed (*! n 2))])
          (let-view ([(dst m) (bytes-mut-slice out)])
            (when (= m (*! n 2)) (slice-to-hex! dst m src n)))
          out))))

(define-fn (bytes-like [str : (Ref Bytes)] [pat : (Ref Bytes)]) -> bool
  (bytes-with-slice str
    (lambda ([ss : (Ref (Slice u8 sn))] [sn : u64])
      (bytes-with-slice pat
        (lambda ([ps : (Ref (Slice u8 pn))] [pn : u64])
          (sql-like? ss sn ps pn -1))))))

(define-fn (bytes-parse-i64 [b : (Ref Bytes)]) -> i64
  (bytes-with-slice #:types (i64) b
    (lambda ([s : (Ref (Slice u8 n))] [n : u64]) (decimal-parse-int s n))))

(define-fn (bytes-parse-f64 [b : (Ref Bytes)]) -> f64
  (bytes-with-slice #:types (f64) b
    (lambda ([s : (Ref (Slice u8 n))] [n : u64]) (decimal-parse-real s n))))

;; ============================================================================
;; bbtree-Inspired Inline Key Windows, Prefix Stripping & Packed Leaf Helpers
;; ============================================================================

;; Extracts bytes `[offset .. offset+8)` as a big-endian `u64` (zero-padded past end)
;; via `load-be u64` (single `ldr` + `rev` / `bswap`).
(define-fn (bytes-window-u64 [b : (Ref Bytes)] [offset : u64]) -> u64
  #:inline always
  (bytes-with-slice b
    (lambda ([s : (Ref (Slice u8 n))] [n : u64])
      (if (>= offset n)
          0
          (slice-window-u64 s n offset (- n offset))))))

;; Longest common prefix length `LCP(a, b)` in bytes (SIMD 16B/32B + `ctz`).
(define-fn (bytes-lcp [a : (Ref Bytes)] [b : (Ref Bytes)]) -> u64
  (bytes-with-slice a
    (lambda ([sa : (Ref (Slice u8 na))] [na : u64])
      (bytes-with-slice b
        (lambda ([sb : (Ref (Slice u8 nb))] [nb : u64])
          (let ([lim (bmin-u64 na nb)])
            (slice-lcp-ranges sa na 0 sb nb 0 lim)))))))

;; Compares `a` against `b[0 .. plen)` lexicographically (`slice-compare` / `memcmp`).
;; Returns -1 if `a < b[0..plen)`, 0 if `a` starts with `b[0..plen)`, +1 if `a > b[0..plen)`.
(define-fn (bytes-cmp-prefix [a : (Ref Bytes)] [b : (Ref Bytes)] [plen : u64]) -> i32
  #:inline always
  (bytes-with-slice a
    (lambda ([sa : (Ref (Slice u8 na))] [na : u64])
      (bytes-with-slice b
        (lambda ([sb : (Ref (Slice u8 nb))] [nb : u64])
          (let* ([p   (bmin-u64 plen nb)]
                 [lim (bmin-u64 na p)])
            (if (= lim 0)
                (if (< na p) -1 0)
                (let ([c (slice-compare sa 0 sb 0 lim)])
                  (if (!= c 0)
                      (trunc i32 c)
                      (if (< na p) -1 0))))))))))

;; Compares `a[offset..]` vs `b[offset..]` lexicographically (`-1`, `0`, `+1`),
;; skipping the already-verified shared prefix `[0 .. offset)`.
(define-fn (bytes-cmp-from [a : (Ref Bytes)] [b : (Ref Bytes)] [offset : u64]) -> i32
  #:inline always
  (bytes-with-slice a
    (lambda ([sa : (Ref (Slice u8 na))] [na : u64])
      (bytes-with-slice b
        (lambda ([sb : (Ref (Slice u8 nb))] [nb : u64])
          (let* ([oa (bmin-u64 offset na)]
                 [ob (bmin-u64 offset nb)]
                 [ra (- na oa)]
                 [rb (- nb ob)])
            (slice-cmp-ranges sa na oa ra sb nb ob rb)))))))

;; Fast 1-byte fingerprint tag for leaf miss filtering (`bbtree` D36).
(define-fn (bytes-tag-u8 [b : (Ref Bytes)]) -> u8
  #:inline always
  (bytes-with-slice b
    (lambda ([s : (Ref (Slice u8 n))] [n : u64])
      (if (= n 0)
          0
          (let ([b0 (zext u64 (slice-ref s 0))]
                [bl (zext u64 (slice-ref s (- n 1)))])
            (trunc u8 (bitxor (bitxor n (shl b0 3)) (shl bl 5))))))))

;; Clamp both ends by subtraction so offset + length cannot wrap.
(define-fn (bytes-sub-copy [b : (Ref Bytes)] [off : u64] [len : u64]) -> Bytes
  (let-view ([(s n) (bytes-slice b)])
    (let* ([start (bmin-u64 off n)] [k (bmin-u64 len (-! n start))])
      (let-view ([part (sub-slice s start k)])
        (bytes-from-slice part k)))))

(define-fn (bytes-append-sub! [dst : (Mut Bytes)] [src : (Ref Bytes)] [off : u64] [len : u64]) -> Unit
  (let-view ([(s n) (bytes-slice src)])
    (let* ([start (bmin-u64 off n)] [k (bmin-u64 len (-! n start))])
      (let-view ([part (sub-slice s start k)])
        (bytes-append-slice! dst part k)))))

;; Extracts bytes `[offset .. offset+8)` of subrange `b[boff .. boff+blen)` as a big-endian
;; `u64` (zero-padded past end) via `load-be u64`. Zero allocations, bounds-clamped safely.
(define-fn (bytes-sub-window-u64 [b : (Ref Bytes)] [boff : u64] [blen : u64] [offset : u64]) -> u64
  #:inline always
  (bytes-with-slice b
    (lambda ([s : (Ref (Slice u8 n))] [n : u64])
      (let* ([safe-off (bmin-u64 boff n)]
             [avail    (- n safe-off)]
             [slen     (bmin-u64 blen avail)])
        (if (>= offset slen)
            0
            (let-view ([sub (sub-slice s safe-off slen)])
              (slice-window-u64 sub slen offset (- slen offset))))))))

;; Fast 1-byte fingerprint tag for subrange `b[boff .. boff+blen)` (exact match with `bytes-tag-u8`).
(define-fn (bytes-sub-tag-u8 [b : (Ref Bytes)] [boff : u64] [blen : u64]) -> u8
  #:inline always
  (bytes-with-slice b
    (lambda ([s : (Ref (Slice u8 n))] [n : u64])
      (let* ([safe-off (bmin-u64 boff n)]
             [avail    (- n safe-off)]
             [slen     (bmin-u64 blen avail)])
        (if (= slen 0)
            0
            (let-view ([sub (sub-slice s safe-off slen)])
              (let ([b0 (zext u64 (slice-ref sub 0))]
                    [bl (zext u64 (slice-ref sub (- slen 1)))])
                (trunc u8 (bitxor (bitxor slen (shl b0 3)) (shl bl 5))))))))))

;; Longest common prefix length `LCP(b[off1..off1+len1), b[off2..off2+len2))` in bytes (SIMD 16B/32B).
(define-fn (bytes-sub-lcp [b : (Ref Bytes)]
                          [off1 : u64] [len1 : u64]
                          [off2 : u64] [len2 : u64]) -> u64
  (bytes-with-slice b
    (lambda ([s : (Ref (Slice u8 n))] [n : u64])
      (let* ([s1  (bmin-u64 off1 n)]
             [l1  (bmin-u64 len1 (- n s1))]
             [s2  (bmin-u64 off2 n)]
             [l2  (bmin-u64 len2 (- n s2))]
             [lim (bmin-u64 l1 l2)])
        (slice-lcp-ranges s n s1 s n s2 lim)))))

;; Compares `a` against the first `plen` bytes of `b[boff .. boff+blen)` via `slice-compare` (`memcmp`).
;; Returns -1 if `a < sub[0..p)`, 0 if `a` starts with `sub[0..p)`, +1 if `a > sub[0..p)`.
(define-fn (bytes-cmp-prefix-sub [a : (Ref Bytes)]
                                 [b : (Ref Bytes)] [boff : u64] [blen : u64]
                                 [plen : u64]) -> i32
  #:inline always
  (bytes-with-slice a
    (lambda ([sa : (Ref (Slice u8 na))] [na : u64])
      (bytes-with-slice b
        (lambda ([sb : (Ref (Slice u8 nb))] [nb : u64])
          (let* ([safe-off (bmin-u64 boff nb)]
                 [slen     (bmin-u64 blen (- nb safe-off))]
                 [p        (bmin-u64 plen slen)]
                 [lim      (bmin-u64 na p)])
            (if (= lim 0)
                (if (< na p) -1 0)
                (let ([c (slice-compare sa 0 sb safe-off lim)])
                  (if (!= c 0)
                      (trunc i32 c)
                      (if (< na p) -1 0))))))))))

;; Zero-copy compare of subrange `b[boff + from-off .. boff + blen)` vs `a[from-off .. len(a))`.
;; Returns -1, 0, or +1 via `slice-compare` (`memcmp`).
(define-fn (bytes-cmp-sub-vs-bytes [b : (Ref Bytes)] [boff : u64] [blen : u64]
                                   [a : (Ref Bytes)] [from-off : u64]) -> i32
  #:inline always
  (bytes-with-slice b
    (lambda ([sb : (Ref (Slice u8 nb))] [nb : u64])
      (bytes-with-slice a
        (lambda ([sa : (Ref (Slice u8 na))] [na : u64])
          (let* ([safe-off (bmin-u64 boff nb)]
                 [slen     (bmin-u64 blen (- nb safe-off))]
                 [fb       (bmin-u64 from-off slen)]
                 [fa       (bmin-u64 from-off na)]
                 [rb       (- slen fb)]
                 [ra       (- na fa)])
            (let-view ([subb (sub-slice sb safe-off slen)])
              (slice-cmp-ranges subb slen fb rb sa na fa ra))))))))

;; Zero-copy compare of two subranges inside the same `Bytes` buffer:
;; `b[off1 .. off1+len1)` vs `b[off2 .. off2+len2)`. Returns -1, 0, or +1.
(define-fn (bytes-cmp-sub-sub [b : (Ref Bytes)]
                              [off1 : u64] [len1 : u64]
                              [off2 : u64] [len2 : u64]) -> i32
  #:inline always
  (bytes-with-slice b
    (lambda ([s : (Ref (Slice u8 n))] [n : u64])
      (let* ([s1 (bmin-u64 off1 n)]
             [l1 (bmin-u64 len1 (- n s1))]
             [s2 (bmin-u64 off2 n)]
             [l2 (bmin-u64 len2 (- n s2))])
        (slice-cmp-ranges s n s1 l1 s n s2 l2)))))

;; Compare `a[aoff .. aoff+alen)` with `b[boff .. boff+blen)` (ranges clamped to each buffer),
;; as `bytes-cmp-sub-sub` orders them. Returns -1, 0, or +1.
(define-fn (bytes-cmp-sub2 [a : (Ref Bytes)] [aoff : u64] [alen : u64]
                           [b : (Ref Bytes)] [boff : u64] [blen : u64]) -> i32
  #:inline always
  (bytes-with-slice a
    (lambda ([sa : (Ref (Slice u8 na))] [na : u64])
      (bytes-with-slice b
        (lambda ([sb : (Ref (Slice u8 nb))] [nb : u64])
          (let* ([s1 (bmin-u64 aoff na)]
                 [l1 (bmin-u64 alen (- na s1))]
                 [s2 (bmin-u64 boff nb)]
                 [l2 (bmin-u64 blen (- nb s2))])
            (slice-cmp-ranges sa na s1 l1 sb nb s2 l2)))))))

;; Shrink logical length to `new-len` (clamped to current len) without freeing capacity.
(define-fn (bytes-truncate! [b : (Mut Bytes)] [new-len : u64]) -> Unit
  (let-view #:mut ([v (field b data)]) (vec-truncate! v new-len)))

;; Reserve the terminator with the value. The offset stays valid on growth.
(define-fn (bytes-append-slice-nul! [dst : (Mut Bytes)]
                                    [s : (Ref (Slice u8 n))] [n : u64]) -> u64
  #:inline always
  (let-view #:mut ([v (field dst data)])
    (vec-append-slice-u8-nul! v s n)))

(define-fn (bytes-append-case-nul! [dst : (Mut Bytes)]
                                   [src : (Ref (Slice u8 n))] [n : u64]
                                   [upper : bool]) -> u64
  (let ([start (bytes-len dst)])
    (bytes-append-zeros! dst (+ n 1))
    (let-view ([(s m) (bytes-mut-slice dst)])
      (when (and (< start m) (< n (- m start)))
        (let-view #:mut ([tail (sub-slice s start n)])
          (if upper
              (slice-upper-portable! tail src n)
              (slice-lower-portable! tail src n)))))
    start))

;; As above, with a clamped source range.
(define-fn (bytes-append-sub-nul! [dst : (Mut Bytes)]
                                  [src : (Ref Bytes)] [off : u64] [len : u64]) -> u64
  (bytes-with-slice #:types (u64) src
    (lambda ([s : (Ref (Slice u8 n))] [n : u64])
      (let* ([start (bmin-u64 off n)]
             [take (bmin-u64 len (- n start))])
        (let-view ([part (sub-slice s start take)])
          (bytes-append-slice-nul! dst part take))))))

;; Format `v` as decimal text directly into `dst` (with trailing NUL), returning text length (excluding NUL).
(define-fn (bytes-append-i64-text-nul! [dst : (Mut Bytes)] [v : i64]) -> u64
  (let* ([start (bytes-len dst)]
         [_ (bytes-append-zeros! dst 32)]
         [used (let-view ([(s m) (bytes-mut-slice dst)])
                 (if (and (<= start m) (<= 32 (- m start)))
                     (let-view #:mut ([out (sub-slice s start 32)])
                       (decimal-format-int! v out 32))
                     0))])
    (bytes-truncate! dst (+ (+ start used) 1))
    used))

;; Format `v` as SQLite real text directly into `dst` (with trailing NUL), returning text length (excluding NUL).
(define-fn (bytes-append-f64-text-nul! [dst : (Mut Bytes)] [v : f64]) -> u64
  (bytes-append-real-text-nul! dst v #t))

(define-fn (bytes-append-real-text-nul! [dst : (Mut Bytes)] [v : f64] [upper : bool]) -> u64
  (let* ([start (bytes-len dst)]
         [_ (bytes-append-zeros! dst 64)]
         [used (let-view ([(s m) (bytes-mut-slice dst)])
                 (if (and (<= start m) (<= 64 (- m start)))
                     (let-view #:mut ([out (sub-slice s start 64)])
                       (decimal-format-real! v out 64 upper))
                     0))])
    (bytes-truncate! dst (+ (+ start used) 1))
    used))

;; Zero-copy parse i64 from `b[off .. off+len)`.
(define-fn (bytes-parse-sub-i64 [b : (Ref Bytes)] [off : u64] [len : u64]) -> i64
  (bytes-with-slice #:types (i64) b
    (lambda ([s : (Ref (Slice u8 n))] [n : u64])
      (let* ([start (bmin-u64 off n)] [k (bmin-u64 len (-! n start))])
        (let-view ([part (sub-slice s start k)])
          (decimal-parse-int part k))))))

;; Zero-copy parse f64 from `b[off .. off+len)`.
(define-fn (bytes-parse-sub-f64 [b : (Ref Bytes)] [off : u64] [len : u64]) -> f64
  (bytes-with-slice #:types (f64) b
    (lambda ([s : (Ref (Slice u8 n))] [n : u64])
      (let* ([start (bmin-u64 off n)] [k (bmin-u64 len (-! n start))])
        (let-view ([part (sub-slice s start k)])
          (decimal-parse-real part k))))))
