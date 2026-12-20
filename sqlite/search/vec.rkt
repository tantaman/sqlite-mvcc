#lang bedrock

;; 0-Unsafe Copy-on-Write Vector Engine (`vec_flat` + SIMD Quantized Kernels)
;;
;; Freestanding (zero `libm`, 100% safe Bedrock, native + wasm32/wasm64):
;;   - IEEE-754 freestanding `vec-sqrt`, `f32`/`f16` <-> `f64` bit codecs
;;   - JSON vector parsing/formatting (`"[0.1, -0.25, ...]"`) <-> raw LE `f32` BLOB
;;   - Exact `f32` distance kernels (Cosine, L2, Dot) & binary Hamming (`popcnt`)
;;   - Quantization codecs:
;;       * `f32` (0): raw LE IEEE-754 float32 (`4 * dims` bytes)
;;       * `f16` (1): raw LE IEEE-754 float16 (`2 * dims` bytes)
;;       * `sq8` (2): 16B header `[min:f32][scale:f32][qsum:u32][norm_sq:f32]` + `dims` u8 codes,
;;                    scored with 16-wide portable integer SIMD (`(Simd u8 16)` / `(Simd u16 8)` / `(Simd u32 4)`)
;;       * `bit` (3): 16B header `[dims:u32][ones:u32][cnorm:f32][mean:f32]` + `ceil(dims/64)` u64 words,
;;                    scored with 64-bit `bitxor` + hardware `popcnt`
;;   - Bounded Top-K max-heap (`VecHit` sorted ascending by `(dist, rowid)`)
;;   - CoW `IndexSlot` key layout (`0x14 | ordered_be64(rowid)` -> encoded vector payload)
;;     sharing Format 5 `kbtree` pages with zero on-disk format changes.

(require bedrock/std/vec "../common/bytes.rkt" "../common/decimal.rkt" "../storage/kbtree.rkt" "../storage/mvcc.rkt")

(provide VEC_METRIC_COSINE
         VEC_METRIC_L2
         VEC_METRIC_DOT
         VEC_METRIC_HAMMING
         VEC_QUANT_F32
         VEC_QUANT_F16
         VEC_QUANT_SQ8
         VEC_QUANT_BIT
         VEC_TAG_DELTA
         VecParseRes
         VecHit
         VecResult
         vec-sqrt
         vec-f32-bits->f64
         vec-f64->f32-bits
         vec-f16-bits->f64
         vec-f64->f16-bits
         vec-parse-json
         vec-format-json
         vec-f32-dims
         vec-f32-norm
         vec-f32-normalize
         vec-f32-dot
         vec-f32-dist-cosine
         vec-f32-dist-l2
         vec-f32-dist-dot
         vec-hamming
         vec-f32-dist
         vec-f16-encode
         vec-f16-decode
         vec-f16-dist
         vec-sq8-encode
         vec-sq8-decode
         vec-u8-dot-simd
         vec-sq8-dist
         vec-bit-encode
         vec-bit-dist
         vec-encode-for-quant
         vec-encoded-dist
         vec-encoded-dist-slices
         vec-heap-push!
         vec-heap-sort-asc!
         vec-order-rowid
         vec-f64-finite?
         vec-finite-f64
         bytes-push-le-u32!
         bytes-push-le-u64!
         vec-make-delta-key
         vec-tx-insert-flat!
         vec-tx-delete-flat!
         vec-search-flat-kbtree
         vec-search-flat-tx
         vec-search-flat-engine)

;; ============================================================================
;; Constants & Public Structs
;; ============================================================================

(define-const VEC_METRIC_COSINE  : u8 0)
(define-const VEC_METRIC_L2      : u8 1)
(define-const VEC_METRIC_DOT     : u8 2)
(define-const VEC_METRIC_HAMMING : u8 3)

(define-const VEC_QUANT_F32 : u8 0)
(define-const VEC_QUANT_F16 : u8 1)
(define-const VEC_QUANT_SQ8 : u8 2)
(define-const VEC_QUANT_BIT : u8 3)

;; Key tag in `IndexSlot` (`kbtree`): `0x14 | ordered_be64(rowid)` -> encoded vector bytes.
(define-const VEC_TAG_DELTA : u8 #x14)

(define-struct VecParseRes #:layout c
  [ok   : bool]
  [blob : Bytes])

(define-struct VecHit #:layout c
  [rowid : i64]
  [dist  : f64])

(define-struct VecResult #:layout c
  [hits : (Vec VecHit)])

;; ============================================================================
;; 1. Freestanding IEEE-754 Math & f32 / f16 Bit Codecs (Zero `libm`)
;; ============================================================================

(define-fn (vec-f64-finite? [x : f64]) -> bool
  #:inline always
  (!= (bitand (f64->bits x) #x7FF0000000000000) #x7FF0000000000000))

(define-fn (vec-finite-f64 [x : f64]) -> f64
  #:inline always
  (if (vec-f64-finite? x) x 0.0))

;; Full-precision IEEE-754 `sqrt(x)` via half-exponent seed + 6 Newton-Raphson steps.
;; Returns 0.0 for x <= 0.0, preserves +Inf/NaN.
(define-fn (vec-sqrt [x : f64]) -> f64
  (cond
    [(not (vec-f64-finite? x)) x]
    [(f<= x 0.0) 0.0]
    [else
     (let* ([bits (f64->bits x)]
            [exp  (bitand (shr bits 52) #x7FF)]
            [sub? (= exp 0)]
            [v    (if sub? (f* x 18014398509481984.0) x)]
            [vb   (f64->bits v)]
            ;; Seed: floor((exp + 1023) / 2) in exponent bits, halving mantissa.
            [g0   (bits->f64 (+ (shr vb 1) #x1FF8000000000000))]
            [g1   (f* 0.5 (f+ g0 (f/ v g0)))]
            [g2   (f* 0.5 (f+ g1 (f/ v g1)))]
            [g3   (f* 0.5 (f+ g2 (f/ v g2)))]
            [g4   (f* 0.5 (f+ g3 (f/ v g3)))]
            [g5   (f* 0.5 (f+ g4 (f/ v g4)))]
            [g6   (f* 0.5 (f+ g5 (f/ v g5)))])
       (if sub? (f* g6 0.000000007450580596923828125) g6))]))

;; Exact IEEE-754 binary32 (`u32`) -> binary64 (`f64`).
(define-fn (vec-f32-bits->f64 [bits : u32]) -> f64
  #:inline always
  (let ([sign (shl (zext u64 (shr bits 31)) 63)]
        [exp  (bitand (shr bits 23) #xFF)]
        [frac (zext u64 (bitand bits #x7FFFFF))])
    (cond
      [(= exp 0)
       (if (= frac 0)
           (bits->f64 sign)
           ;; Subnormal: (-1)^sign * frac * 2^-149 (exact in f64; 1023 - 149 = 874).
           (let ([mag (f* (u64->f64 frac) (bits->f64 (shl (zext u64 874) 52)))])
             (if (= sign 0) mag (fneg mag))))]
      [(= exp 255)
       (bits->f64 (bitor sign (bitor (shl (zext u64 #x7FF) 52) (shl frac 29))))]
      [else
       (let ([dexp (+ (zext u64 exp) 896)])
         (bits->f64 (bitor sign (bitor (shl dexp 52) (shl frac 29)))))])))

;; IEEE-754 binary64 (`f64`) -> binary32 (`u32`) with round-to-nearest-even.
(define-fn (vec-f64->f32-bits [x : f64]) -> u32
  (let* ([bits (f64->bits x)]
         [sign (shl (trunc u32 (shr bits 63)) 31)]
         [exp  (bitand (shr bits 52) #x7FF)]
         [frac (bitand bits #x000FFFFFFFFFFFFF)])
    (cond
      [(= exp #x7FF)
       (bitor sign (if (!= frac 0) #x7FC00000 #x7F800000))]
      [(= exp 0)
       sign]
      [else
       (let ([e32 : i64 (- (zext i64 exp) 896)])
         (cond
           [(>= e32 255)
            (bitor sign #x7F800000)]
           [(<= e32 0)
            (if (< e32 -24)
                sign
                ;; Subnormal binary32: shift = 30 - e32 in [30..54].
                (let* ([sh    (zext u64 (- 30 e32))]
                       [m     (bitor #x0010000000000000 frac)]
                       [q     (shr m sh)]
                       [mask  (- (shl (zext u64 1) sh) 1)]
                       [rem   (bitand m mask)]
                       [half  (shl (zext u64 1) (- sh 1))]
                       [inc  : u64 (if (or (> rem half) (and (= rem half) (= (bitand q 1) 1))) 1 0)]
                       [q2    (+ q inc)])
                  (bitor sign (trunc u32 q2))))]
           [else
            (let* ([q    (shr frac 29)]
                   [rem  (bitand frac #x1FFFFFFF)]
                   [inc  : u64 (if (or (> rem #x10000000)
                                       (and (= rem #x10000000) (= (bitand q 1) 1)))
                                   1 0)]
                   [q2   (+ q inc)])
              (if (>= q2 #x00800000)
                  (let ([e2 (+ e32 1)])
                    (if (>= e2 255)
                        (bitor sign #x7F800000)
                        (bitor sign (shl (trunc u32 e2) 23))))
                  (bitor sign (bitor (shl (trunc u32 e32) 23) (trunc u32 q2)))))]))])))

;; Exact IEEE-754 binary16 (`u16`) -> binary64 (`f64`).
(define-fn (vec-f16-bits->f64 [bits : u16]) -> f64
  #:inline always
  (let ([sign (shl (zext u64 (shr bits 15)) 63)]
        [exp  (bitand (shr bits 10) #x1F)]
        [frac (zext u64 (bitand bits #x3FF))])
    (cond
      [(= exp 0)
       (if (= frac 0)
           (bits->f64 sign)
           ;; Subnormal binary16: (-1)^sign * frac * 2^-24 (1023 - 24 = 999).
           (let ([mag (f* (u64->f64 frac) (bits->f64 (shl (zext u64 999) 52)))])
             (if (= sign 0) mag (fneg mag))))]
      [(= exp 31)
       (bits->f64 (bitor sign (bitor (shl (zext u64 #x7FF) 52) (shl frac 42))))]
      [else
       (let ([dexp (+ (zext u64 exp) 1008)])
         (bits->f64 (bitor sign (bitor (shl dexp 52) (shl frac 42)))))])))

;; IEEE-754 binary64 (`f64`) -> binary16 (`u16`) with round-to-nearest-even.
(define-fn (vec-f64->f16-bits [x : f64]) -> u16
  (let* ([bits (f64->bits x)]
         [sign (shl (trunc u16 (shr bits 63)) 15)]
         [exp  (bitand (shr bits 52) #x7FF)]
         [frac (bitand bits #x000FFFFFFFFFFFFF)])
    (cond
      [(= exp #x7FF)
       (bitor sign (if (!= frac 0) #x7E00 #x7C00))]
      [(= exp 0)
       sign]
      [else
       (let ([e16 : i64 (- (zext i64 exp) 1008)])
         (cond
           [(>= e16 31)
            (bitor sign #x7C00)]
           [(<= e16 0)
            (if (< e16 -11)
                sign
                ;; Subnormal binary16: shift = 43 - e16 in [43..54].
                (let* ([sh   (zext u64 (- 43 e16))]
                       [m    (bitor #x0010000000000000 frac)]
                       [q    (shr m sh)]
                       [mask (- (shl (zext u64 1) sh) 1)]
                       [rem  (bitand m mask)]
                       [half (shl (zext u64 1) (- sh 1))]
                       [inc  : u64 (if (or (> rem half) (and (= rem half) (= (bitand q 1) 1))) 1 0)]
                       [q2   (+ q inc)])
                  (bitor sign (trunc u16 q2))))]
           [else
            (let* ([q    (shr frac 42)]
                   [rem  (bitand frac #x000003FFFFFFFFFF)]
                   [half : u64 #x0000020000000000]
                   [inc  : u64 (if (or (> rem half) (and (= rem half) (= (bitand q 1) 1))) 1 0)]
                   [q2   (+ q inc)])
              (if (>= q2 #x400)
                  (let ([e2 (+ e16 1)])
                    (if (>= e2 31)
                        (bitor sign #x7C00)
                        (bitor sign (shl (trunc u16 e2) 10))))
                  (bitor sign (bitor (shl (trunc u16 e16) 10) (trunc u16 q2)))))]))])))

;; ============================================================================
;; 2. Byte-Buffer Little-Endian Push Helpers
;; ============================================================================

(define-fn (bytes-push-le-u16! [out : (Mut Bytes)] [v : u16]) -> Unit
  #:inline always
  (let ([arr (array-repeat (trunc u8 0) 2)])
    (let-view #:mut ([ms (array-slice arr)])
      (store-le! u16 ms 0 v))
    (let-view ([rs (array-slice arr)])
      (bytes-append-slice! out rs 2))))

(define-fn (bytes-push-le-u32! [out : (Mut Bytes)] [v : u32]) -> Unit
  #:inline always
  (let ([arr (array-repeat (trunc u8 0) 4)])
    (let-view #:mut ([ms (array-slice arr)])
      (store-le! u32 ms 0 v))
    (let-view ([rs (array-slice arr)])
      (bytes-append-slice! out rs 4))))

(define-fn (bytes-push-le-u64! [out : (Mut Bytes)] [v : u64]) -> Unit
  #:inline always
  (let ([arr (array-repeat (trunc u8 0) 8)])
    (let-view #:mut ([ms (array-slice arr)])
      (store-le! u64 ms 0 v))
    (let-view ([rs (array-slice arr)])
      (bytes-append-slice! out rs 8))))

(define-fn (vec-slice-f32-at [s : (Ref (Slice u8 n))] [n : u64] [idx : u64]) -> f64
  #:inline always
  #:requires (< idx (shr n 2))
  (vec-f32-bits->f64 (load-le u32 s (* idx 4))))

;; ============================================================================
;; 3. JSON Vector Codec (`"[0.1, -0.25, 1.5e-2]"` <-> LE `f32` BLOB)
;; ============================================================================

(define-fn (vec-ascii-ws? [c : u8]) -> bool
  #:inline always
  (or (= c 32) (= c 9) (= c 10) (= c 13)))

(define-fn (vec-skip-ws [s : (Ref (Slice u8 n))] [n : u64] [pos : u64]) -> u64
  #:requires (<= pos n)
  #:ensures (and (>= result pos) (<= result n))
  (loop ([i : u64 pos]) #:invariant (and (>= i pos) (<= i n))
    (if (and (< i n) (vec-ascii-ws? (slice-ref s i)))
        (recur (+ i 1))
        i)))

(define-fn (vec-find-elem-end [s : (Ref (Slice u8 n))] [n : u64] [pos : u64]) -> u64
  #:requires (<= pos n)
  #:ensures (and (>= result pos) (<= result n))
  (loop ([i : u64 pos]) #:invariant (and (>= i pos) (<= i n))
    (if (< i n)
        (let ([c (slice-ref s i)])
          (if (or (= c 44) (= c 93) (vec-ascii-ws? c))
              i
              (recur (+ i 1))))
        i)))

;; Parse a JSON array of finite numbers `"[x0, x1, ...]"` into a packed LE `f32` BLOB.
;; Rejects empty arrays, trailing commas, NaN/Inf, and non-numeric tokens.
(define-fn (vec-parse-json [s : (Ref (Slice u8 n))] [n : u64]) -> VecParseRes
  (let ([p0 (vec-skip-ws s n 0)])
    (if (or (>= p0 n) (!= (slice-ref s p0) 91)) ;; '['
        (VecParseRes #f (bytes-empty))
        (let ([out (bytes-with-cap (if (> n 8) n 16))]
              [p1  (vec-skip-ws s n (+ p0 1))])
          (if (or (>= p1 n) (= (slice-ref s p1) 93)) ;; empty '[]'
              (VecParseRes #f (bytes-empty))
              (let ([ok
                     (loop ([pos : u64 p1]) #:invariant (<= pos n)
                       (let* ([start (vec-skip-ws s n pos)]
                              [end   (vec-find-elem-end s n start)])
                         (if (<= end start)
                             #f
                             (let ([tok-len (- end start)]
                                   [val : f64 0.0])
                               (let ([parsed
                                      (let-view ([sub (sub-slice s start tok-len)])
                                        (decimal-strict-real! sub tok-len val))])
                                 (if (or (= parsed 0) (not (vec-f64-finite? val)))
                                     #f
                                     (let ([f32b (vec-f64->f32-bits val)])
                                       ;; Reject overflow to +/-Inf in f32
                                       (if (= (bitand (shr f32b 23) #xFF) #xFF)
                                           #f
                                           (begin
                                             (bytes-push-le-u32! out f32b)
                                             (let ([after (vec-skip-ws s n end)])
                                               (if (>= after n)
                                                   #f
                                                   (let ([sep (slice-ref s after)])
                                                     (cond
                                                       [(= sep 44) ;; ','
                                                        (recur (+ after 1))]
                                                       [(= sep 93) ;; ']'
                                                        (= (vec-skip-ws s n (+ after 1)) n)]
                                                       [else #f])))))))))))))])
                (if (and ok (> (bytes-len out) 0))
                    (VecParseRes #t out)
                    (VecParseRes #f (bytes-empty)))))))))

;; Format a packed LE `f32` BLOB as a JSON array `"[x0,x1,...]"`.
;; Returns empty `Bytes` if `n == 0` or `n % 4 != 0`.
(define-fn (vec-format-json [s : (Ref (Slice u8 n))] [n : u64]) -> Bytes
  (if (or (= n 0) (!= (bitand n 3) 0))
      (bytes-empty)
      (let* ([dims (shr n 2)]
             [out  (bytes-with-cap (+ (* dims 12) 2))]
             [tmp  (array-repeat (trunc u8 0) 64)])
        (bytes-push! out 91) ;; '['
        (loop ([i : u64 0]) #:invariant (<= i dims)
          (when (< i dims)
            (when (> i 0)
              (bytes-push! out 44)) ;; ','
            (let* ([v   (vec-f32-bits->f64 (load-le u32 s (* i 4)))]
                   [fv  (if (vec-f64-finite? v) v 0.0)]
                   [raw-len (let-view #:mut ([ms (array-slice tmp)])
                              (decimal-format-real! fv ms 64 #f))]
                   [len     (if (<= raw-len 64) raw-len 64)])
              (when (> len 0)
                (with-view ([rs tmp -> array-slice (sub-slice 0 len)])
                  (bytes-append-slice! out rs len))))
            (recur (+ i 1))))
        (bytes-push! out 93) ;; ']'
        out)))

;; ============================================================================
;; 4. Exact `f32` Vector Utilities & Distance Kernels + Binary Hamming
;; ============================================================================

;; Number of `f32` dimensions in a BLOB of `n` bytes, or -1 if invalid (`n == 0` or `n % 4 != 0`).
(define-fn (vec-f32-dims [n : u64]) -> i64
  #:inline always
  (if (or (= n 0) (!= (bitand n 3) 0))
      -1
      (zext i64 (shr n 2))))

;; L2 norm `||v||_2` of a packed LE `f32` vector.
(define-fn (vec-f32-norm [s : (Ref (Slice u8 n))] [n : u64]) -> f64
  (if (or (= n 0) (!= (bitand n 3) 0))
      0.0
      (let ([dims (shr n 2)])
        (let ([ss
               (loop ([i : u64 0] [acc : f64 0.0]) #:invariant (<= i dims)
                 (if (< i dims)
                     (let ([v (vec-f32-bits->f64 (load-le u32 s (* i 4)))])
                       (recur (+ i 1) (f+ acc (f* v v))))
                     acc))])
          (vec-sqrt ss)))))

;; L2-normalized copy of a packed LE `f32` vector (zero vector stays zero).
(define-fn (vec-f32-normalize [s : (Ref (Slice u8 n))] [n : u64]) -> Bytes
  (if (or (= n 0) (!= (bitand n 3) 0))
      (bytes-empty)
      (let ([dims (shr n 2)]
            [norm (vec-f32-norm s n)]
            [out  (bytes-zeroed n)])
        (if (f<= norm 0.0)
            out
            (let ([inv (f/ 1.0 norm)])
              (bytes-with-mut-slice #:types (Unit) out
                (lambda ([ds : (Mut (Slice u8 dn))] [dn : u64])
                  (let ([lim (min dims (shr dn 2))])
                    (loop ([i : u64 0]) #:invariant (<= i lim)
                      (when (< i lim)
                        (let* ([off (* i 4)]
                               [v   (vec-f32-bits->f64 (load-le u32 s off))]
                               [nv  (f* v inv)])
                          (store-le! u32 ds off (vec-f64->f32-bits nv)))
                        (recur (+ i 1)))))))
              out)))))

;; Exact dot product of two packed LE `f32` vectors (4-way unrolled + `(Simd f64 4)` FMA-friendly).
(define-fn (vec-f32-dot [a : (Ref (Slice u8 na))] [na : u64]
                        [b : (Ref (Slice u8 nb))] [nb : u64]) -> f64
  (let ([nbytes (min na nb)]
        [vzero  (simd-splat (Simd f64 4) 0.0)])
    (loop ([off : u64 0] [vacc : (Simd f64 4) vzero]) #:invariant (<= off nbytes)
      (if (>= (- nbytes off) 16)
          (let* ([va (simd-make (Simd f64 4)
                       (vec-f32-bits->f64 (load-le u32 a off))
                       (vec-f32-bits->f64 (load-le u32 a (+ off 4)))
                       (vec-f32-bits->f64 (load-le u32 a (+ off 8)))
                       (vec-f32-bits->f64 (load-le u32 a (+ off 12))))]
                 [vb (simd-make (Simd f64 4)
                       (vec-f32-bits->f64 (load-le u32 b off))
                       (vec-f32-bits->f64 (load-le u32 b (+ off 4)))
                       (vec-f32-bits->f64 (load-le u32 b (+ off 8)))
                       (vec-f32-bits->f64 (load-le u32 b (+ off 12))))])
            (recur (+ off 16) (simd-add vacc (simd-mul va vb))))
          (let ([base (f+ (f+ (simd-extract vacc 0) (simd-extract vacc 1))
                          (f+ (simd-extract vacc 2) (simd-extract vacc 3)))])
            (loop ([j : u64 off] [acc : f64 base]) #:invariant (<= j nbytes)
              (if (>= (- nbytes j) 4)
                  (let ([va (vec-f32-bits->f64 (load-le u32 a j))]
                        [vb (vec-f32-bits->f64 (load-le u32 b j))])
                    (recur (+ j 4) (f+ acc (f* va vb))))
                  acc)))))))

;; Exact cosine distance `1.0 - dot(a, b) / (||a|| * ||b||)` in `[0.0, 2.0]`.
;; Single-pass 4-wide `(Simd f64 4)` accumulation of `dot`, `||a||^2`, and `||b||^2`.
(define-fn (vec-f32-dist-cosine [a : (Ref (Slice u8 na))] [na : u64]
                                [b : (Ref (Slice u8 nb))] [nb : u64]) -> f64
  (let ([nbytes (min na nb)])
    (if (< nbytes 4)
        1.0
        (let ([vz (simd-splat (Simd f64 4) 0.0)])
          (loop ([off : u64 0]
                 [vdot : (Simd f64 4) vz]
                 [vaa  : (Simd f64 4) vz]
                 [vbb  : (Simd f64 4) vz])
                #:invariant (<= off nbytes)
            (if (>= (- nbytes off) 16)
                (let* ([va (simd-make (Simd f64 4)
                             (vec-f32-bits->f64 (load-le u32 a off))
                             (vec-f32-bits->f64 (load-le u32 a (+ off 4)))
                             (vec-f32-bits->f64 (load-le u32 a (+ off 8)))
                             (vec-f32-bits->f64 (load-le u32 a (+ off 12))))]
                       [vb (simd-make (Simd f64 4)
                             (vec-f32-bits->f64 (load-le u32 b off))
                             (vec-f32-bits->f64 (load-le u32 b (+ off 4)))
                             (vec-f32-bits->f64 (load-le u32 b (+ off 8)))
                             (vec-f32-bits->f64 (load-le u32 b (+ off 12))))])
                  (recur (+ off 16)
                         (simd-add vdot (simd-mul va vb))
                         (simd-add vaa  (simd-mul va va))
                         (simd-add vbb  (simd-mul vb vb))))
                (let ([d0 (f+ (f+ (simd-extract vdot 0) (simd-extract vdot 1))
                              (f+ (simd-extract vdot 2) (simd-extract vdot 3)))]
                      [a0 (f+ (f+ (simd-extract vaa 0)  (simd-extract vaa 1))
                              (f+ (simd-extract vaa 2)  (simd-extract vaa 3)))]
                      [b0 (f+ (f+ (simd-extract vbb 0)  (simd-extract vbb 1))
                              (f+ (simd-extract vbb 2)  (simd-extract vbb 3)))])
                  (loop ([j : u64 off] [dot : f64 d0] [aa : f64 a0] [bb : f64 b0])
                        #:invariant (<= j nbytes)
                    (if (>= (- nbytes j) 4)
                        (let ([xa (vec-f32-bits->f64 (load-le u32 a j))]
                              [xb (vec-f32-bits->f64 (load-le u32 b j))])
                          (recur (+ j 4)
                                 (f+ dot (f* xa xb))
                                 (f+ aa  (f* xa xa))
                                 (f+ bb  (f* xb xb))))
                        (let ([denom (vec-sqrt (f* aa bb))])
                          (if (f<= denom 0.0)
                              1.0
                              (let ([sim (f/ dot denom)])
                                (cond
                                  [(f>= sim 1.0)  0.0]
                                  [(f<= sim -1.0) 2.0]
                                  [else (f- 1.0 sim)])))))))))))))

;; Exact Euclidean (L2) distance `sqrt(sum_i (a_i - b_i)^2)` using 4-wide `(Simd f64 4)`.
(define-fn (vec-f32-dist-l2 [a : (Ref (Slice u8 na))] [na : u64]
                            [b : (Ref (Slice u8 nb))] [nb : u64]) -> f64
  (let ([nbytes (min na nb)]
        [vz     (simd-splat (Simd f64 4) 0.0)])
    (loop ([off : u64 0] [vacc : (Simd f64 4) vz]) #:invariant (<= off nbytes)
      (if (>= (- nbytes off) 16)
          (let* ([va   (simd-make (Simd f64 4)
                         (vec-f32-bits->f64 (load-le u32 a off))
                         (vec-f32-bits->f64 (load-le u32 a (+ off 4)))
                         (vec-f32-bits->f64 (load-le u32 a (+ off 8)))
                         (vec-f32-bits->f64 (load-le u32 a (+ off 12))))]
                 [vb   (simd-make (Simd f64 4)
                         (vec-f32-bits->f64 (load-le u32 b off))
                         (vec-f32-bits->f64 (load-le u32 b (+ off 4)))
                         (vec-f32-bits->f64 (load-le u32 b (+ off 8)))
                         (vec-f32-bits->f64 (load-le u32 b (+ off 12))))]
                 [diff (simd-sub va vb)])
            (recur (+ off 16) (simd-add vacc (simd-mul diff diff))))
          (let ([base (f+ (f+ (simd-extract vacc 0) (simd-extract vacc 1))
                          (f+ (simd-extract vacc 2) (simd-extract vacc 3)))])
            (loop ([j : u64 off] [acc : f64 base]) #:invariant (<= j nbytes)
              (if (>= (- nbytes j) 4)
                  (let ([diff (f- (vec-f32-bits->f64 (load-le u32 a j))
                                  (vec-f32-bits->f64 (load-le u32 b j)))])
                    (recur (+ j 4) (f+ acc (f* diff diff))))
                  (vec-sqrt acc))))))))

;; Negative inner product `-dot(a, b)` (smaller = closer).
(define-fn (vec-f32-dist-dot [a : (Ref (Slice u8 na))] [na : u64]
                             [b : (Ref (Slice u8 nb))] [nb : u64]) -> f64
  #:inline always
  (fneg (vec-f32-dot a na b nb)))

;; Hardware `popcnt` Hamming distance across raw byte slices (8 bytes/iter + tail).
(define-fn (vec-hamming [a : (Ref (Slice u8 na))] [na : u64]
                        [b : (Ref (Slice u8 nb))] [nb : u64]) -> u64
  (let ([n (min na nb)])
    (loop ([i : u64 0] [acc : u64 0]) #:invariant (<= i n)
      (if (>= (- n i) 8)
          (let ([w (bitxor (load-le u64 a i) (load-le u64 b i))])
            (recur (+ i 8) (+ acc (popcnt w))))
          (loop ([j : u64 i] [acc2 : u64 acc]) #:invariant (<= j n)
            (if (< j n)
                (let ([d (zext u64 (bitxor (slice-ref a j) (slice-ref b j)))])
                  (recur (+ j 1) (+ acc2 (popcnt d))))
                acc2))))))

;; Dispatch exact `f32` (or raw Hamming) distance by metric enum.
(define-fn (vec-f32-dist [a : (Ref (Slice u8 na))] [na : u64]
                         [b : (Ref (Slice u8 nb))] [nb : u64]
                         [metric : u8]) -> f64
  (cond
    [(= metric VEC_METRIC_COSINE)  (vec-f32-dist-cosine a na b nb)]
    [(= metric VEC_METRIC_L2)      (vec-f32-dist-l2 a na b nb)]
    [(= metric VEC_METRIC_DOT)     (vec-f32-dist-dot a na b nb)]
    [(= metric VEC_METRIC_HAMMING) (u64->f64 (vec-hamming a na b nb))]
    [else                          (vec-f32-dist-cosine a na b nb)]))

;; ============================================================================
;; 5. Float16 (`f16`) Quantization Codec & Distance Kernel
;; ============================================================================

;; Encode packed LE `f32` (`4 * dims` bytes) -> packed LE `f16` (`2 * dims` bytes).
(define-fn (vec-f16-encode [s : (Ref (Slice u8 n))] [n : u64]) -> Bytes
  (if (or (= n 0) (!= (bitand n 3) 0))
      (bytes-empty)
      (let* ([dims (shr n 2)]
             [out  (bytes-zeroed (* dims 2))])
        (bytes-with-mut-slice #:types (Unit) out
          (lambda ([ds : (Mut (Slice u8 dn))] [dn : u64])
            (let ([lim (min dims (shr dn 1))])
              (loop ([i : u64 0]) #:invariant (<= i lim)
                (when (< i lim)
                  (let ([v (vec-f32-bits->f64 (load-le u32 s (* i 4)))])
                    (store-le! u16 ds (* i 2) (vec-f64->f16-bits v)))
                  (recur (+ i 1)))))))
        out)))

;; Decode packed LE `f16` (`2 * dims` bytes) -> packed LE `f32` (`4 * dims` bytes).
(define-fn (vec-f16-decode [s : (Ref (Slice u8 n))] [n : u64]) -> Bytes
  (if (or (= n 0) (!= (bitand n 1) 0))
      (bytes-empty)
      (let* ([dims (shr n 1)]
             [out  (bytes-zeroed (* dims 4))])
        (bytes-with-mut-slice #:types (Unit) out
          (lambda ([ds : (Mut (Slice u8 dn))] [dn : u64])
            (let ([lim (min dims (shr dn 2))])
              (loop ([i : u64 0]) #:invariant (<= i lim)
                (when (< i lim)
                  (let ([v (vec-f16-bits->f64 (load-le u16 s (* i 2)))])
                    (store-le! u32 ds (* i 4) (vec-f64->f32-bits v)))
                  (recur (+ i 1)))))))
        out)))

;; Distance between two packed LE `f16` vectors.
(define-fn (vec-f16-dist [a : (Ref (Slice u8 na))] [na : u64]
                         [b : (Ref (Slice u8 nb))] [nb : u64]
                         [metric : u8]) -> f64
  (let* ([nbytes (min na nb)]
         [dims   (shr nbytes 1)])
    (if (= dims 0)
        (if (= metric VEC_METRIC_COSINE) 1.0 0.0)
        (cond
          [(= metric VEC_METRIC_L2)
           (let ([ss (loop ([i : u64 0] [acc : f64 0.0]) #:invariant (<= i dims)
                       (if (< i dims)
                           (let* ([off (* i 2)]
                                  [d   (f- (vec-f16-bits->f64 (load-le u16 a off))
                                           (vec-f16-bits->f64 (load-le u16 b off)))])
                             (recur (+ i 1) (f+ acc (f* d d))))
                           acc))])
             (vec-sqrt ss))]
          [(= metric VEC_METRIC_DOT)
           (let ([dot (loop ([i : u64 0] [acc : f64 0.0]) #:invariant (<= i dims)
                        (if (< i dims)
                            (let* ([off (* i 2)]
                                   [va  (vec-f16-bits->f64 (load-le u16 a off))]
                                   [vb  (vec-f16-bits->f64 (load-le u16 b off))])
                              (recur (+ i 1) (f+ acc (f* va vb))))
                            acc))])
             (fneg dot))]
          [else ;; VEC_METRIC_COSINE
           (loop ([i : u64 0] [dot : f64 0.0] [aa : f64 0.0] [bb : f64 0.0])
                 #:invariant (<= i dims)
             (if (< i dims)
                 (let* ([off (* i 2)]
                        [va  (vec-f16-bits->f64 (load-le u16 a off))]
                        [vb  (vec-f16-bits->f64 (load-le u16 b off))])
                   (recur (+ i 1) (f+ dot (f* va vb)) (f+ aa (f* va va)) (f+ bb (f* vb vb))))
                 (let ([denom (vec-sqrt (f* aa bb))])
                   (if (f<= denom 0.0)
                       1.0
                       (let ([sim (f/ dot denom)])
                         (cond
                           [(f>= sim 1.0)  0.0]
                           [(f<= sim -1.0) 2.0]
                           [else (f- 1.0 sim)]))))))]))))

;; ============================================================================
;; 6. Scalar Quantization 8-bit (`sq8`) + 16-Wide Portable Integer SIMD Kernel
;; ============================================================================
;;
;; Layout (`16 + dims` bytes):
;;   [0..4)   min     : LE f32
;;   [4..8)   scale   : LE f32   ((max - min) / 255.0; 0.0 if constant vector)
;;   [8..12)  qsum    : LE u32   (exact integer sum of all u8 codes)
;;   [12..16) norm_sq : LE f32   (sum_i (min + scale * q_i)^2)
;;   [16..)   codes   : dims x u8

(define-fn (vec-sq8-encode [s : (Ref (Slice u8 n))] [n : u64]) -> Bytes
  (if (or (= n 0) (!= (bitand n 3) 0))
      (bytes-empty)
      (let* ([dims (shr n 2)]
             [v0   (vec-finite-f64 (vec-f32-bits->f64 (load-le u32 s 0)))])
        ;; Pass 1: find finite [vmin, vmax]
        (let ([out (bytes-zeroed (+ 16 dims))])
          (loop ([i : u64 1] [vmin : f64 v0] [vmax : f64 v0]) #:invariant (<= i dims)
            (if (< i dims)
                (let ([v (vec-finite-f64 (vec-f32-bits->f64 (load-le u32 s (* i 4))))])
                  (recur (+ i 1)
                         (if (f< v vmin) v vmin)
                         (if (f> v vmax) v vmax)))
                ;; Pass 2: quantize and compute exact `qsum` and `norm_sq`
                (let* ([span  (f- vmax vmin)]
                       [ok-sp (and (vec-f64-finite? span) (f> span 0.0))]
                       [scale (if ok-sp (f/ span 255.0) 0.0)]
                       [inv   (if ok-sp (f/ 255.0 span) 0.0)])
                  (bytes-with-mut-slice #:types (Unit) out
                    (lambda ([ds : (Mut (Slice u8 dn))] [dn : u64])
                      (when (>= dn (+ 16 dims))
                        (loop ([j : u64 0] [qsum : u64 0] [nsq : f64 0.0]) #:invariant (<= j dims)
                          (if (< j dims)
                              (let* ([v   (vec-finite-f64 (vec-f32-bits->f64 (load-le u32 s (* j 4))))]
                                     [raw (if ok-sp (f+ (f* (f- v vmin) inv) 0.5) 0.0)]
                                     [cl  (cond
                                            [(f>= raw 255.0) 255.0]
                                            [(f> raw 0.0)    raw]
                                            [else 0.0])]
                                     [q   (trunc u8 (f64->u64 cl))]
                                     [rec (f+ vmin (f* scale (u64->f64 (zext u64 q))))])
                                (slice-set! ds (+ 16 j) q)
                                (recur (+ j 1) (+ qsum (zext u64 q)) (f+ nsq (f* rec rec))))
                              (begin
                                (store-le! u32 ds 0  (vec-f64->f32-bits vmin))
                                (store-le! u32 ds 4  (vec-f64->f32-bits scale))
                                (store-le! u32 ds 8  (trunc u32 qsum))
                                (store-le! u32 ds 12 (vec-f64->f32-bits nsq)))))))))))
          out))))

;; Decode SQ8 (`16 + dims` bytes) back to packed LE `f32` (`4 * dims` bytes).
(define-fn (vec-sq8-decode [s : (Ref (Slice u8 n))] [n : u64]) -> Bytes
  (if (<= n 16)
      (bytes-empty)
      (let* ([dims  (- n 16)]
             [vmin  (vec-f32-bits->f64 (load-le u32 s 0))]
             [scale (vec-f32-bits->f64 (load-le u32 s 4))]
             [out   (bytes-zeroed (* dims 4))])
        (bytes-with-mut-slice #:types (Unit) out
          (lambda ([ds : (Mut (Slice u8 dn))] [dn : u64])
            (let ([lim (min dims (shr dn 2))])
              (loop ([i : u64 0]) #:invariant (<= i lim)
                (when (< i lim)
                  (let* ([q (zext u64 (slice-ref s (+ 16 i)))]
                         [v (f+ vmin (f* scale (u64->f64 q)))])
                    (store-le! u32 ds (* i 4) (vec-f64->f32-bits v)))
                  (recur (+ i 1)))))))
        out)))

;; 16-wide portable SIMD `u8` dot product: `sum_{i=0}^{len-1} a[i] * b[i]`.
;; Uses `(Simd u8 16)` load -> `(Simd u16 8)` even/odd split & exact u16 multiply (max 255*255=65025)
;; -> `(Simd u32 4)` widening accumulate in chunks of 4096 bytes (zero overflow for any `len`!).
(define-fn (vec-u8-dot-simd [a : (Ref (Slice u8 na))] [na : u64]
                            [b : (Ref (Slice u8 nb))] [nb : u64]) -> u64
  (let* ([n     (min na nb)]
         [m16   (simd-splat (Simd u16 8) #x00FF)]
         [m32   (simd-splat (Simd u32 4) #x0000FFFF)]
         [vzero (simd-splat (Simd u32 4) 0)])
    ;; Process in 4096-byte chunks so `(Simd u32 4)` never overflows even for huge vectors.
    (loop ([chunk-start : u64 0] [total : u64 0]) #:invariant (<= chunk-start n)
      (if (>= (- n chunk-start) 4096)
          (let* ([chunk-end (+ chunk-start 4096)]
                 [part
                  (loop ([i : u64 chunk-start] [vacc : (Simd u32 4) vzero])
                        #:invariant (and (>= i chunk-start) (<= i chunk-end) (<= chunk-end n))
                    (if (>= (- chunk-end i) 16)
                        (let* ([va8  (simd-load (Simd u8 16) a i)]
                               [vb8  (simd-load (Simd u8 16) b i)]
                               [va16 (simd-bitcast (Simd u16 8) va8)]
                               [vb16 (simd-bitcast (Simd u16 8) vb8)]
                               [ae   (simd-and va16 m16)]
                               [be   (simd-and vb16 m16)]
                               [ao   (simd-shr va16 8)]
                               [bo   (simd-shr vb16 8)]
                               [pe   (simd-mul ae be)]
                               [po   (simd-mul ao bo)]
                               [pe32 (simd-bitcast (Simd u32 4) pe)]
                               [po32 (simd-bitcast (Simd u32 4) po)]
                               [s0   (simd-add (simd-and pe32 m32) (simd-shr pe32 16))]
                               [s1   (simd-add (simd-and po32 m32) (simd-shr po32 16))])
                          (recur (+ i 16) (simd-add vacc (simd-add s0 s1))))
                        (+ (+ (zext u64 (simd-extract vacc 0))
                              (zext u64 (simd-extract vacc 1)))
                           (+ (zext u64 (simd-extract vacc 2))
                              (zext u64 (simd-extract vacc 3))))))])
            (recur chunk-end (+ total part)))
          ;; Final partial chunk (< 4096 bytes): 16-byte SIMD loop + scalar tail
          (loop ([i : u64 chunk-start] [vacc : (Simd u32 4) vzero]) #:invariant (<= i n)
            (if (>= (- n i) 16)
                (let* ([va8  (simd-load (Simd u8 16) a i)]
                       [vb8  (simd-load (Simd u8 16) b i)]
                       [va16 (simd-bitcast (Simd u16 8) va8)]
                       [vb16 (simd-bitcast (Simd u16 8) vb8)]
                       [ae   (simd-and va16 m16)]
                       [be   (simd-and vb16 m16)]
                       [ao   (simd-shr va16 8)]
                       [bo   (simd-shr vb16 8)]
                       [pe   (simd-mul ae be)]
                       [po   (simd-mul ao bo)]
                       [pe32 (simd-bitcast (Simd u32 4) pe)]
                       [po32 (simd-bitcast (Simd u32 4) po)]
                       [s0   (simd-add (simd-and pe32 m32) (simd-shr pe32 16))]
                       [s1   (simd-add (simd-and po32 m32) (simd-shr po32 16))])
                  (recur (+ i 16) (simd-add vacc (simd-add s0 s1))))
                (let ([base (+ total
                               (+ (+ (zext u64 (simd-extract vacc 0))
                                     (zext u64 (simd-extract vacc 1)))
                                  (+ (zext u64 (simd-extract vacc 2))
                                     (zext u64 (simd-extract vacc 3)))))])
                  (loop ([j : u64 i] [acc : u64 base]) #:invariant (<= j n)
                    (if (< j n)
                        (recur (+ j 1)
                               (+ acc (* (zext u64 (slice-ref a j))
                                         (zext u64 (slice-ref b j)))))
                        acc)))))))))

;; Fast SQ8 distance (Cosine, L2, or -Dot) using ONE SIMD `u8` dot product + 6 scalar ops!
(define-fn (vec-sq8-dist [a : (Ref (Slice u8 na))] [na : u64]
                         [b : (Ref (Slice u8 nb))] [nb : u64]
                         [metric : u8]) -> f64
  (if (or (<= na 16) (<= nb 16))
      (if (= metric VEC_METRIC_COSINE) 1.0 0.0)
      (let* ([dims   (min (- na 16) (- nb 16))]
             [ma     (vec-f32-bits->f64 (load-le u32 a 0))]
             [sa     (vec-f32-bits->f64 (load-le u32 a 4))]
             [qsa    (u64->f64 (zext u64 (load-le u32 a 8)))]
             [nsqa   (vec-f32-bits->f64 (load-le u32 a 12))]
             [mb     (vec-f32-bits->f64 (load-le u32 b 0))]
             [sb     (vec-f32-bits->f64 (load-le u32 b 4))]
             [qsb    (u64->f64 (zext u64 (load-le u32 b 8)))]
             [nsqb   (vec-f32-bits->f64 (load-le u32 b 12))]
             [qdot   (let-view ([ca (sub-slice a 16 dims)]
                                [cb (sub-slice b 16 dims)])
                       (u64->f64 (vec-u8-dot-simd ca dims cb dims)))]
             [d-f64  (u64->f64 dims)]
             [dot    (f+ (f+ (f* d-f64 (f* ma mb))
                             (f* ma (f* sb qsb)))
                         (f+ (f* mb (f* sa qsa))
                             (f* sa (f* sb qdot))))])
        (cond
          [(= metric VEC_METRIC_L2)
           (let ([d2 (f- (f+ nsqa nsqb) (f* 2.0 dot))])
             (if (f<= d2 0.0) 0.0 (vec-sqrt d2)))]
          [(= metric VEC_METRIC_DOT)
           (fneg dot)]
          [else ;; VEC_METRIC_COSINE
           (let ([denom (vec-sqrt (f* nsqa nsqb))])
             (if (f<= denom 0.0)
                 1.0
                 (let ([sim (f/ dot denom)])
                   (cond
                     [(f>= sim 1.0)  0.0]
                     [(f<= sim -1.0) 2.0]
                     [else (f- 1.0 sim)]))))]))))

;; ============================================================================
;; 7. 1-Bit Centered Sign / RaBitQ Quantization Codec & `popcnt` Kernel
;; ============================================================================
;;
;; Layout (`16 + ceil(dims/64) * 8` bytes):
;;   [0..4)   dims  : LE u32
;;   [4..8)   ones  : LE u32  (popcount of sign bits)
;;   [8..12)  cnorm : LE f32  (||x - mean||_2)
;;   [12..16) mean  : LE f32  ((1/dims) * sum x_i)
;;   [16..)   words : nwords x LE u64 (bit i = 1 iff x_i >= mean; trailing bits 0)

(define-struct VecBitWord #:layout c
  [word : u64]
  [ones : u64]
  [cn2  : f64])

(define-fn (vec-bit-encode [s : (Ref (Slice u8 n))] [n : u64]) -> Bytes
  (if (or (= n 0) (!= (bitand n 3) 0))
      (bytes-empty)
      (let* ([dims   (shr n 2)]
             [nwords (shr (+ dims 63) 6)]
             [total  (+ 16 (* nwords 8))]
             [out    (bytes-zeroed total)])
        ;; Pass 1: mean (sanitizing non-finite NaN/Inf to 0.0)
        (let* ([sum  (loop ([i : u64 0] [acc : f64 0.0]) #:invariant (<= i dims)
                       (if (< i dims)
                           (recur (+ i 1) (f+ acc (vec-finite-f64 (vec-f32-bits->f64 (load-le u32 s (* i 4))))))
                           acc))]
               [mean (vec-finite-f64 (f/ sum (u64->f64 dims)))])
          ;; Pass 2: centered norm + packed 64-bit sign words
          (bytes-with-mut-slice #:types (Unit) out
            (lambda ([ds : (Mut (Slice u8 dn))] [dn : u64])
              (when (>= dn total)
                (loop ([w : u64 0] [ones : u64 0] [cn2 : f64 0.0]) #:invariant (<= w nwords)
                  (if (< w nwords)
                      (let* ([base (* w 64)]
                             [bw
                              (loop ([b : u64 0] [word : u64 0] [wones : u64 0] [wcn2 : f64 0.0])
                                    #:invariant (<= b 64)
                                (if (and (< b 64) (< (+ base b) dims))
                                    (let* ([idx (+ base b)]
                                           [v   (vec-finite-f64 (vec-f32-bits->f64 (load-le u32 s (* idx 4))))]
                                           [c   (f- v mean)]
                                           [ge? (f>= c 0.0)]
                                           [w2  (if ge? (bitor word (shl (zext u64 1) b)) word)]
                                           [o2  (if ge? (+ wones 1) wones)])
                                      (recur (+ b 1) w2 o2 (f+ wcn2 (f* c c))))
                                    (VecBitWord word wones wcn2)))])
                        (store-le! u64 ds (+ 16 (* w 8)) (field bw word))
                        (recur (+ w 1) (+ ones (field bw ones)) (f+ cn2 (field bw cn2))))
                      (begin
                        (store-le! u32 ds 0  (trunc u32 dims))
                        (store-le! u32 ds 4  (trunc u32 ones))
                        (store-le! u32 ds 8  (vec-f64->f32-bits (vec-sqrt cn2)))
                        (store-le! u32 ds 12 (vec-f64->f32-bits mean)))))))))
        out)))

;; Fast 1-bit distance via 64-bit `bitxor` + `popcnt` and orthogonal mean/centered decomposition.
(define-fn (vec-bit-dist [a : (Ref (Slice u8 na))] [na : u64]
                         [b : (Ref (Slice u8 nb))] [nb : u64]
                         [metric : u8]) -> f64
  (if (or (<= na 16) (<= nb 16))
      (if (= metric VEC_METRIC_COSINE) 1.0 0.0)
      (let* ([da   (zext u64 (load-le u32 a 0))]
             [db   (zext u64 (load-le u32 b 0))]
             [dims (min da db)]
             [lim  (min na nb)])
        (if (= dims 0)
            (if (= metric VEC_METRIC_COSINE) 1.0 0.0)
            (let* ([ham (loop ([off : u64 16] [acc : u64 0]) #:invariant (<= off lim)
                          (if (>= (- lim off) 8)
                              (let ([x (bitxor (load-le u64 a off) (load-le u64 b off))])
                                (recur (+ off 8) (+ acc (popcnt x))))
                              acc))])
              (if (= metric VEC_METRIC_HAMMING)
                  (u64->f64 ham)
                  (let* ([cn-a  (vec-f32-bits->f64 (load-le u32 a 8))]
                         [mu-a  (vec-f32-bits->f64 (load-le u32 a 12))]
                         [cn-b  (vec-f32-bits->f64 (load-le u32 b 8))]
                         [mu-b  (vec-f32-bits->f64 (load-le u32 b 12))]
                         [df    (u64->f64 dims)]
                         [ccos  (f- 1.0 (f/ (f* 2.0 (u64->f64 ham)) df))]
                         [dot   (f+ (f* df (f* mu-a mu-b))
                                    (f* (f* cn-a cn-b) ccos))]
                         [nsqa  (f+ (f* df (f* mu-a mu-a)) (f* cn-a cn-a))]
                         [nsqb  (f+ (f* df (f* mu-b mu-b)) (f* cn-b cn-b))])
                    (cond
                      [(= metric VEC_METRIC_L2)
                       (let ([d2 (f- (f+ nsqa nsqb) (f* 2.0 dot))])
                         (if (f<= d2 0.0) 0.0 (vec-sqrt d2)))]
                      [(= metric VEC_METRIC_DOT)
                       (fneg dot)]
                      [else ;; VEC_METRIC_COSINE
                       (let ([denom (vec-sqrt (f* nsqa nsqb))])
                         (if (f<= denom 0.0)
                             1.0
                             (let ([sim (f/ dot denom)])
                               (cond
                                 [(f>= sim 1.0)  0.0]
                                 [(f<= sim -1.0) 2.0]
                                 [else (f- 1.0 sim)]))))]))))))))

;; ============================================================================
;; 8. Unified Quantization Dispatch (`f32` / `f16` / `sq8` / `bit`)
;; ============================================================================

(define-fn (vec-encode-for-quant [raw : (Ref Bytes)] [quant : u8]) -> Bytes
  (bytes-with-slice #:types (Bytes) raw
    (lambda ([s : (Ref (Slice u8 n))] [n : u64])
      (cond
        [(= quant VEC_QUANT_F32) (bytes-clone raw)]
        [(= quant VEC_QUANT_F16) (vec-f16-encode s n)]
        [(= quant VEC_QUANT_SQ8) (vec-sq8-encode s n)]
        [(= quant VEC_QUANT_BIT) (vec-bit-encode s n)]
        [else                    (bytes-clone raw)]))))

(define-fn (vec-encoded-dist-slices [sa : (Ref (Slice u8 na))] [na : u64]
                                    [sb : (Ref (Slice u8 nb))] [nb : u64]
                                    [metric : u8] [quant : u8]) -> f64
  #:inline always
  (cond
    [(= quant VEC_QUANT_F32) (vec-f32-dist sa na sb nb metric)]
    [(= quant VEC_QUANT_F16) (vec-f16-dist sa na sb nb metric)]
    [(= quant VEC_QUANT_SQ8) (vec-sq8-dist sa na sb nb metric)]
    [(= quant VEC_QUANT_BIT) (vec-bit-dist sa na sb nb metric)]
    [else                    (vec-f32-dist sa na sb nb metric)]))

(define-fn (vec-encoded-dist [a : (Ref Bytes)] [b : (Ref Bytes)]
                             [metric : u8] [quant : u8]) -> f64
  (bytes-with-slice #:types (f64) a
    (lambda ([sa : (Ref (Slice u8 na))] [na : u64])
      (bytes-with-slice #:types (f64) b
        (lambda ([sb : (Ref (Slice u8 nb))] [nb : u64])
          (vec-encoded-dist-slices sa na sb nb metric quant))))))

;; ============================================================================
;; 9. Bounded Top-K Max-Heap (Smallest `(dist, rowid)` First)
;; ============================================================================

;; True iff `a` is WORSE (larger distance, or equal distance with larger rowid) than `b`.
(define-fn (vec-hit-worse? [a : (Ref VecHit)] [b : (Ref VecHit)]) -> bool
  #:inline always
  (or (f> (field a dist) (field b dist))
      (and (f= (field a dist) (field b dist))
           (> (field a rowid) (field b rowid)))))

(define-fn (vec-hit-copy [h : (Ref VecHit)]) -> VecHit
  #:inline always
  (VecHit (field h rowid) (field h dist)))

(define-fn (vec-heap-sift-up! [heap : (Mut (Vec VecHit))] [start : u64]) -> Unit
  (vec-with-mut-slice #:types (VecHit Unit) heap
    (lambda ([s : (Mut (Slice VecHit n))] [n : u64])
      (when (< start n)
        (loop ([idx : u64 start]) #:invariant (< idx n)
          (when (> idx 0)
            (let ([par (shr (- idx 1) 1)])
              (let ([swap? (with-view ([ci s -> (slice-at idx)]
                                       [cp s -> (slice-at par)])
                             (vec-hit-worse? ci cp))])
                (when swap?
                  (let ([vi (with-view ([ci s -> (slice-at idx)]) (vec-hit-copy ci))]
                        [vp (with-view ([cp s -> (slice-at par)]) (vec-hit-copy cp))])
                    (slice-set! s idx vp)
                    (slice-set! s par vi)
                    (recur par)))))))))))

(define-fn (vec-heap-sift-down-slice! [s : (Mut (Slice VecHit n))] [n : u64]
                                      [lim : u64] [start : u64]) -> Unit
  #:requires (<= lim n)
  (when (< start lim)
    (loop ([idx : u64 start]) #:invariant (< idx lim)
      (let ([left  (+ (* idx 2) 1)]
            [right (+ (* idx 2) 2)])
        (if (>= left lim)
            (void)
            (let* ([best1 (if (with-view ([cl s -> (slice-at left)]
                                          [ci s -> (slice-at idx)])
                                (vec-hit-worse? cl ci))
                              left idx)]
                   [best2 (if (and (< right lim)
                                   (with-view ([cr s -> (slice-at right)]
                                               [cb s -> (slice-at best1)])
                                     (vec-hit-worse? cr cb)))
                              right best1)])
              (when (!= best2 idx)
                (let ([vi (with-view ([ci s -> (slice-at idx)])   (vec-hit-copy ci))]
                      [vb (with-view ([cb s -> (slice-at best2)]) (vec-hit-copy cb))])
                  (slice-set! s idx vb)
                  (slice-set! s best2 vi)
                  (recur best2)))))))))

(define-fn (vec-heap-push! [heap : (Mut (Vec VecHit))] [k : u64]
                           [rowid : i64] [dist : f64]) -> Unit
  (when (and (> k 0) (vec-f64-finite? dist))
    (let ([len (vec-len heap)])
      (cond
        [(< len k)
         (vec-push! heap (VecHit rowid dist))
         (vec-heap-sift-up! heap len)]
        [(> len 0)
         (let ([cand (VecHit rowid dist)])
           (let ([better? (vec-with-ref #:types (VecHit bool) heap 0
                            (lambda ([top : (Ref VecHit)])
                              (vec-hit-worse? top cand))
                            #f)])
             (when better?
               (vec-with-mut-slice #:types (VecHit Unit) heap
                 (lambda ([s : (Mut (Slice VecHit n))] [n : u64])
                   (when (> n 0)
                     (slice-set! s 0 (VecHit rowid dist))
                     (vec-heap-sift-down-slice! s n n 0)))))))]
        [else (void)]))))

;; Sort a max-heap in-place into ascending `(dist ASC, rowid ASC)` order.
(define-fn (vec-heap-sort-asc! [heap : (Mut (Vec VecHit))]) -> Unit
  (vec-with-mut-slice #:types (VecHit Unit) heap
    (lambda ([s : (Mut (Slice VecHit n))] [n : u64])
      (when (> n 1)
        (loop ([end : u64 (- n 1)]) #:invariant (< end n)
          (when (> end 0)
            (let ([v0 (with-view ([c0 s -> (slice-at 0)])   (vec-hit-copy c0))]
                  [ve (with-view ([ce s -> (slice-at end)]) (vec-hit-copy ce))])
              (slice-set! s 0 ve)
              (slice-set! s end v0)
              (vec-heap-sift-down-slice! s n end 0)
              (recur (- end 1)))))))))

;; ============================================================================
;; 10. CoW `IndexSlot` Key Codec, DML & `vec_flat` Search
;; ============================================================================

(define-fn (vec-order-rowid [rid : i64]) -> u64
  #:inline always
  (bitxor (zext u64 rid) #x8000000000000000))

(define-fn (vec-make-delta-key [rowid : i64]) -> Bytes
  (let ([out (bytes-with-cap 9)])
    (bytes-push! out VEC_TAG_DELTA)
    (bytes-push-be-u64! out (vec-order-rowid rowid))
    out))

(define-fn (vec-make-delta-lo) -> Bytes
  (bytes-from-u8 VEC_TAG_DELTA))

(define-fn (vec-make-delta-hi) -> Bytes
  (bytes-from-u8 (+ VEC_TAG_DELTA 1)))

;; Insert/update a row's vector in a `vec_flat` index inside an active MVCC transaction.
;; Returns `#f` if `raw-f32` does not have exact byte length `dims * 4`.
(define-fn (vec-tx-insert-flat! [tx : (Mut TxState)]
                                [index-id : u32]
                                [rowid : i64]
                                [raw-f32 : (Ref Bytes)]
                                [dims : u32]
                                [quant : u8]) -> bool
  #:effects (Conflict)
  (let ([expect (* (zext u64 dims) 4)])
    (if (or (= dims 0) (!= (bytes-len raw-f32) expect))
        #f
        (let ([enc (vec-encode-for-quant raw-f32 quant)])
          (tx-idx-put-val tx index-id (vec-make-delta-key rowid) rowid enc)
          #t))))

;; Delete a row's vector from a `vec_flat` index inside an active MVCC transaction.
(define-fn (vec-tx-delete-flat! [tx : (Mut TxState)]
                                [index-id : u32]
                                [rowid : i64]) -> Unit
  #:effects (Conflict)
  (tx-idx-delete tx index-id (vec-make-delta-key rowid)))

;; In-memory `kbtree` `vec_flat` search (for standalone kernel tests).
(define-fn (vec-search-flat-kbtree [tree : (Ref (Shared KBNode))]
                                   [query-f32 : (Ref Bytes)]
                                   [dims : u32]
                                   [metric : u8]
                                   [quant : u8]
                                   [k : u64]) -> VecResult
  (let ([expect (* (zext u64 dims) 4)])
    (if (or (= dims 0) (= k 0) (!= (bytes-len query-f32) expect))
        (VecResult (vec-new #:types (VecHit)))
        (let ([qenc (vec-encode-for-quant query-f32 quant)]
              [lo   (vec-make-delta-lo)]
              [hi   (vec-make-delta-hi)]
              [heap (vec-with-cap #:types (VecHit) k)])
          (handle
            (kbtree-scan-range tree lo hi)
            [(KTrackRange _l _h) (void)]
            [(KEmitKv _key rid val)
             (when (> (bytes-len val) 0)
               (let ([d (vec-encoded-dist qenc val metric quant)])
                 (vec-heap-push! heap k rid d)))])
          (vec-heap-sort-asc! heap)
          (VecResult heap)))))

;; Transactional `vec_flat` search (sees uncommitted writes, tracks SSI read range).
(define-fn (vec-search-flat-tx [tx : (Mut TxState)]
                               [index-id : u32]
                               [query-f32 : (Ref Bytes)]
                               [dims : u32]
                               [metric : u8]
                               [quant : u8]
                               [k : u64]) -> VecResult
  #:effects (TableNotFound)
  (let ([expect (* (zext u64 dims) 4)])
    (if (or (= dims 0) (= k 0) (!= (bytes-len query-f32) expect))
        (VecResult (vec-new #:types (VecHit)))
        (let ([qenc (vec-encode-for-quant query-f32 quant)]
              [lo   (vec-make-delta-lo)]
              [hi   (vec-make-delta-hi)]
              [heap (vec-with-cap #:types (VecHit) k)])
          (handle
            (tx-idx-scan-range tx index-id lo hi)
            [(KEmitKv _key rid val)
             (when (> (bytes-len val) 0)
               (let ([d (vec-encoded-dist qenc val metric quant)])
                 (vec-heap-push! heap k rid d)))])
          (vec-heap-sort-asc! heap)
          (VecResult heap)))))

;; Fast-path read-only autocommit `vec_flat` search directly over `DbEngine` snapshot.
(define-fn (vec-search-flat-engine [eng : (Ref DbEngine)]
                                   [index-id : u32]
                                   [query-f32 : (Ref Bytes)]
                                   [dims : u32]
                                   [metric : u8]
                                   [quant : u8]
                                   [k : u64]) -> VecResult
  #:effects (TableNotFound)
  (let ([expect (* (zext u64 dims) 4)])
    (if (or (= dims 0) (= k 0) (!= (bytes-len query-f32) expect))
        (VecResult (vec-new #:types (VecHit)))
        (let ([qenc (vec-encode-for-quant query-f32 quant)]
              [lo   (vec-make-delta-lo)]
              [hi   (vec-make-delta-hi)]
              [heap (vec-with-cap #:types (VecHit) k)])
          (handle
            (db-engine-idx-scan-range-fast eng index-id lo hi)
            [(KEmitKv _key rid val)
             (when (> (bytes-len val) 0)
               (let ([d (vec-encoded-dist qenc val metric quant)])
                 (vec-heap-push! heap k rid d)))])
          (vec-heap-sort-asc! heap)
          (VecResult heap)))))

;; ============================================================================
;; 11. Built-In Kernel Unit Tests (`bedrockc test sqlite/vec.rkt`)
;; ============================================================================

(define-fn (vec-f64-near? [a : f64] [b : f64] [eps : f64]) -> bool
  (let ([d (f- a b)])
    (and (f>= d (fneg eps)) (f<= d eps))))

(define-fn (vec-make-f32-4 [x0 : f64] [x1 : f64] [x2 : f64] [x3 : f64]) -> Bytes
  (let ([b (bytes-with-cap 16)])
    (bytes-push-le-u32! b (vec-f64->f32-bits x0))
    (bytes-push-le-u32! b (vec-f64->f32-bits x1))
    (bytes-push-le-u32! b (vec-f64->f32-bits x2))
    (bytes-push-le-u32! b (vec-f64->f32-bits x3))
    b))

(define-test vec-ieee-and-sqrt-test
  (let* ([s2    (vec-sqrt 2.0)]
         [s9    (vec-sqrt 9.0)]
         [s0    (vec-sqrt 0.0)]
         [sn    (vec-sqrt -4.0)]
         [f32a  (vec-f32-bits->f64 (vec-f64->f32-bits 0.125))]
         [f32b  (vec-f32-bits->f64 (vec-f64->f32-bits -3.5))]
         [f32z  (vec-f32-bits->f64 (vec-f64->f32-bits 0.0))]
         [f16a  (vec-f16-bits->f64 (vec-f64->f16-bits 1.5))]
         [f16b  (vec-f16-bits->f64 (vec-f64->f16-bits -0.25))]
         [f16s  (vec-f16-bits->f64 (vec-f64->f16-bits 0.00001))])
    (and (vec-f64-near? s2 1.4142135623730951 1e-12)
         (vec-f64-near? s9 3.0 1e-12)
         (f= s0 0.0)
         (f= sn 0.0)
         (f= f32a 0.125)
         (f= f32b -3.5)
         (f= f32z 0.0)
         (f= f16a 1.5)
         (f= f16b -0.25)
         (vec-f64-near? f16s 0.00001 1e-6))))

(define-test vec-json-roundtrip-test
  (let* ([raw (bytes-with-cap 32)]
         [_1  (begin
                (bytes-push! raw 91)  ;; [
                (bytes-push! raw 49)  ;; 1
                (bytes-push! raw 46)  ;; .
                (bytes-push! raw 53)  ;; 5
                (bytes-push! raw 44)  ;; ,
                (bytes-push! raw 32)  ;; ' '
                (bytes-push! raw 45)  ;; -
                (bytes-push! raw 48)  ;; 0
                (bytes-push! raw 46)  ;; .
                (bytes-push! raw 50)  ;; 2
                (bytes-push! raw 53)  ;; 5
                (bytes-push! raw 44)  ;; ,
                (bytes-push! raw 48)  ;; 0
                (bytes-push! raw 93))] ;; ]
         [pr  (bytes-with-slice #:types (VecParseRes) raw
                (lambda ([s : (Ref (Slice u8 n))] [n : u64]) (vec-parse-json s n)))]
         [ok1 (and (field pr ok)
                   (= (bytes-len (field pr blob)) 12))]
         [txt (bytes-with-slice #:types (Bytes) (field pr blob)
                (lambda ([s : (Ref (Slice u8 n))] [n : u64]) (vec-format-json s n)))]
         [pr2 (bytes-with-slice #:types (VecParseRes) txt
                (lambda ([s : (Ref (Slice u8 n))] [n : u64]) (vec-parse-json s n)))]
         [ok2 (and (field pr2 ok)
                   (bytes-eq (field pr blob) (field pr2 blob)))])
    (and ok1 ok2)))

(define-test vec-simd-sq8-and-bit-test
  ;; Test 35-dim vectors (exercises two 16-byte SIMD iterations + 3-byte scalar tail!)
  (let ([va (bytes-with-cap 140)]
        [vb (bytes-with-cap 140)])
    (loop ([i : u64 0]) #:invariant (<= i 35)
      (when (< i 35)
        (let* ([fi (u64->f64 i)]
               [xa (f- (f* fi 0.05) 0.8)]
               [xb (f- (f* fi 0.04) 0.6)])
          (bytes-push-le-u32! va (vec-f64->f32-bits xa))
          (bytes-push-le-u32! vb (vec-f64->f32-bits xb)))
        (recur (+ i 1))))
    (let* ([exact-cos (vec-encoded-dist va vb VEC_METRIC_COSINE VEC_QUANT_F32)]
           [exact-l2  (vec-encoded-dist va vb VEC_METRIC_L2     VEC_QUANT_F32)]
           [exact-dot (vec-encoded-dist va vb VEC_METRIC_DOT    VEC_QUANT_F32)]
           [fa        (vec-encode-for-quant va VEC_QUANT_F16)]
           [fb        (vec-encode-for-quant vb VEC_QUANT_F16)]
           [f16-cos   (vec-encoded-dist fa fb VEC_METRIC_COSINE VEC_QUANT_F16)]
           [f16-l2    (vec-encoded-dist fa fb VEC_METRIC_L2     VEC_QUANT_F16)]
           [sa        (vec-encode-for-quant va VEC_QUANT_SQ8)]
           [sb        (vec-encode-for-quant vb VEC_QUANT_SQ8)]
           [sq8-cos   (vec-encoded-dist sa sb VEC_METRIC_COSINE VEC_QUANT_SQ8)]
           [sq8-l2    (vec-encoded-dist sa sb VEC_METRIC_L2     VEC_QUANT_SQ8)]
           [sq8-dot   (vec-encoded-dist sa sb VEC_METRIC_DOT    VEC_QUANT_SQ8)]
           [ba        (vec-encode-for-quant va VEC_QUANT_BIT)]
           [bb        (vec-encode-for-quant vb VEC_QUANT_BIT)]
           [bit-cos   (vec-encoded-dist ba bb VEC_METRIC_COSINE VEC_QUANT_BIT)]
           [bit-self  (vec-encoded-dist ba ba VEC_METRIC_COSINE VEC_QUANT_BIT)])
      (and (vec-f64-near? f16-cos exact-cos 1e-3)
           (vec-f64-near? f16-l2  exact-l2  1e-2)
           (vec-f64-near? sq8-cos exact-cos 5e-3)
           (vec-f64-near? sq8-l2  exact-l2  5e-2)
           (vec-f64-near? sq8-dot exact-dot 5e-2)
           (vec-f64-near? bit-self 0.0 1e-9)
           (f< bit-cos 0.25)))))

(define-test vec-flat-kbtree-topk-test
  (let* ([v1  (vec-make-f32-4 1.0 0.0 0.0 0.0)]
         [v2  (vec-make-f32-4 0.9 0.1 0.0 0.0)]
         [v3  (vec-make-f32-4 0.0 1.0 0.0 0.0)]
         [v4  (vec-make-f32-4 -1.0 0.0 0.0 0.0)]
         [k1  (vec-make-delta-key 10)]
         [k2  (vec-make-delta-key 20)]
         [k3  (vec-make-delta-key 30)]
         [k4  (vec-make-delta-key 40)]
         [e1  (vec-encode-for-quant v1 VEC_QUANT_SQ8)]
         [e2  (vec-encode-for-quant v2 VEC_QUANT_SQ8)]
         [e3  (vec-encode-for-quant v3 VEC_QUANT_SQ8)]
         [e4  (vec-encode-for-quant v4 VEC_QUANT_SQ8)]
         [t0  (kbtree-empty-with-ver 1)]
         [t1  (kbtree-put-ref t0 k1 10 e1 1)]
         [t2  (kbtree-put-ref t1 k2 20 e2 1)]
         [t3  (kbtree-put-ref t2 k3 30 e3 1)]
         [t4  (kbtree-put-ref t3 k4 40 e4 1)]
         [res (vec-search-flat-kbtree t4 v1 4 VEC_METRIC_COSINE VEC_QUANT_SQ8 2)])
    (let-view ([hs (field res hits)])
      (and (= (vec-len hs) 2)
           (= (vec-with-ref #:types (VecHit i64) hs 0 (lambda ([h : (Ref VecHit)]) (field h rowid)) -1) 10)
           (= (vec-with-ref #:types (VecHit i64) hs 1 (lambda ([h : (Ref VecHit)]) (field h rowid)) -1) 20)))))
