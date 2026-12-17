#lang racket/base

;; Comprehensive Test Suite for Scalar Bit-Ops (ctz/clz/popcnt) and Portable SIMD ((Simd T N)):
;;   1. 3-way differential parity (Racket reference model == Core IR interp == Native LLVM FFI)
;;      across scalar bit-ops, 128-bit & 256-bit SIMD arithmetic/bitwise/sat/min-max/shifts/
;;      comparisons/select/shuffle/bitcast/extract/insert/unaligned byte & typed slice loads/stores,
;;      mask reductions (movemask/any/all/mask-count/reduce-add), and structs holding SIMD values.
;;   2. Z3 QF_BV proof-gate integration:
;;      - Grep-style 16-byte & 32-byte SIMD scan proving `pos + ctz(mask) < len` with 0 unsafe.
;;      - 16-byte tag-match iteration (`m = bitand m (- m 1)`) proving `lane < 16`.
;;      - B-tree count-search with `(Simd i64 4)` + `simd-mask-count` proving `#:ensures (<= result 32)`.
;;   3. LLVM IR & ARM64 NEON assembly verification + `--checked` build + target flags check.
;;   4. Negative corpus (SMT bounds refutation, wraparound refutation, ownership immutability,
;;      shift overflow, lane OOB, mask memory restriction, C ABI rejection, invalid shapes).

(require racket/file
         racket/list
         racket/path
         racket/port
         racket/string
         racket/system
         ffi/unsafe
         bedrock/compiler/driver
         bedrock/model/runtime)

(provide run-simd-tests)

(define pass-count 0)
(define fail-count 0)

(define (check-true label cond-val [detail ""])
  (if cond-val
      (begin (set! pass-count (+ pass-count 1))
             (printf "  [PASS] ~a\n" label))
      (begin (set! fail-count (+ fail-count 1))
             (printf "  [FAIL] ~a ~a\n" label detail))))

(define (check-equal label actual expected)
  (if (equal? actual expected)
      (check-true label #t)
      (check-true label #f (format "(got ~v, expected ~v)" actual expected))))

(define (run-cmd-out . args)
  (define out (open-output-string))
  (define err (open-output-string))
  (define ok?
    (parameterize ([current-output-port out]
                   [current-error-port err])
      (apply system* args)))
  (values ok? (get-output-string out) (get-output-string err)))

(define (compile-temp-module-expect-error dir name code expected-substr)
  (define p (build-path dir name))
  (display-to-file code p #:exists 'replace)
  (define err-msg #f)
  (with-handlers ([exn:fail? (lambda (e) (set! err-msg (exn-message e)))])
    (parameterize ([current-namespace (make-base-namespace)])
      (dynamic-require p #f)))
  (check-true
   (format "negative corpus rejects ~a (~a)" name expected-substr)
   (and (string? err-msg)
        (regexp-match? (regexp (regexp-quote expected-substr)) err-msg))
   (format "(got error: ~v)" err-msg)))

(define simd-test-module-src #<<BEDROCK
#lang bedrock

(provide
 bitops_check
 simd_find_byte_16
 simd_find_byte_32
 simd_tag_match_sum
 simd_btree_count_lt
 simd_u8_arith_sat
 simd_i8_min_max_sat
 simd_u32_ops_and_shuffle
 simd_i32_shifts_and_neg
 simd_f64_ops_and_nan
 simd_bitcast_and_struct
 simd_mask_ops
 simd_store_transform)

;; 1. Scalar bit-ops (ctz, clz, popcnt) across u8, u16, u32, u64, i64 (including 0)
(export-c (bitops_check [x : u64] [kind : u64]) -> u64
  (cond
    [(= kind 0) (ctz x)]
    [(= kind 1) (clz x)]
    [(= kind 2) (popcnt x)]
    [(= kind 3) (zext u64 (ctz (trunc u8 x)))]
    [(= kind 4) (zext u64 (clz (trunc u8 x)))]
    [(= kind 5) (zext u64 (popcnt (trunc u16 x)))]
    [(= kind 6) (zext u64 (ctz (trunc u32 x)))]
    [else       (zext u64 (popcnt (zext i64 x)))]))

;; 2. Grep-style 16-byte unaligned SIMD scan:
;;    Z3 proves BOTH `pos <= n - 16` AND `pos + ctz(mask) < n` with ZERO unsafe!
(export-c (simd_find_byte_16 [buf : (Ref (Slice u8 n))] [n : u64] [needle : u8]) -> i64
  (let ([vneedle (simd-splat (Simd u8 16) needle)])
    (loop ([pos : u64 0]) #:invariant (<= pos n)
      (if (and (>= n 16) (<= pos (- n 16)))
          (let* ([chunk (simd-load (Simd u8 16) buf pos)]
                 [cmp   (simd-eq chunk vneedle)]
                 [mask  (simd-movemask cmp)])
            (if (!= mask 0)
                (let* ([lane (ctz mask)]
                       [idx  (+ pos lane)]
                       ;; Extra slice-ref proves Z3 knows `pos + ctz(mask) < n`!
                       [chk  (slice-ref buf idx)])
                  (if (= chk needle) (zext i64 idx) -2))
                (recur (+ pos 16))))
          ;; Scalar tail
          (loop ([i : u64 pos]) #:invariant (<= i n)
            (if (< i n)
                (if (= (slice-ref buf i) needle)
                    (zext i64 i)
                    (recur (+ i 1)))
                -1))))))

;; 3. 32-byte (256-bit) unaligned SIMD scan (AVX2 on x86-64-v3, 2x NEON on ARM64, 2x v128 on wasm)
(export-c (simd_find_byte_32 [buf : (Ref (Slice u8 n))] [n : u64] [needle : u8]) -> i64
  (let ([vneedle (simd-splat (Simd u8 32) needle)])
    (loop ([pos : u64 0]) #:invariant (<= pos n)
      (if (and (>= n 32) (<= pos (- n 32)))
          (let* ([chunk (simd-load (Simd u8 32) buf pos)]
                 [mask  (simd-movemask (simd-eq chunk vneedle))])
            (if (!= mask 0)
                (let* ([lane (ctz mask)]
                       [idx  (+ pos lane)]
                       [_chk (slice-ref buf idx)])
                  (zext i64 idx))
                (recur (+ pos 32))))
          (loop ([i : u64 pos]) #:invariant (<= i n)
            (if (< i n)
                (if (= (slice-ref buf i) needle)
                    (zext i64 i)
                    (recur (+ i 1)))
                -1))))))

;; 4. 16-byte tag-match iteration (`m = bitand m (- m 1)`):
;;    Proves `lane = ctz(m) < 16` inside loop with `#:invariant (< m 65536)`!
(export-c (simd_tag_match_sum [tags : (Ref (Slice u8 16))] [needle : u8]) -> u64
  (let* ([v    (simd-load (Simd u8 16) tags 0)]
         [m0   (simd-movemask (simd-eq v (simd-splat (Simd u8 16) needle)))])
    (loop ([m : u64 m0] [acc : u64 0]) #:invariant (< m 65536)
      (if (!= m 0)
          (let* ([lane (ctz m)]
                 [tagv (slice-ref tags lane)]
                 [next (bitand m (- m 1))])
            (recur next (+ acc (+ lane (zext u64 tagv)))))
          acc))))

;; 5. B-tree count-search with (Simd i64 4) + simd-mask-count, proving `#:ensures (<= result 32)`!
(define-fn (btree-count-lt-simd [ks : (Ref (Slice i64 32))] [n : u64] [target : i64]) -> u64
  #:requires (<= n 32)
  #:ensures (<= result 32)
  (let ([vtgt (simd-splat (Simd i64 4) target)])
    (loop ([i : u64 0] [cnt : u64 0]) #:invariant (and (<= i n) (<= cnt i))
      (if (and (>= n 4) (<= i (- n 4)))
          (let* ([v   (simd-load (Simd i64 4) ks i)]
                 [c4  (simd-mask-count (simd-lt v vtgt))])
            (recur (+ i 4) (+ cnt c4)))
          (loop ([j : u64 i] [c : u64 cnt]) #:invariant (and (<= j n) (<= c j))
            (if (< j n)
                (if (< (slice-ref ks j) target)
                    (recur (+ j 1) (+ c 1))
                    (recur (+ j 1) c))
                c))))))

(define-fn (clamp-u64 [v : u64] [hi : u64]) -> u64
  #:ensures (<= result hi)
  (if (> v hi) hi v))

(export-c (simd_btree_count_lt [ks : (Ref (Slice i64 32))] [n : u64] [target : i64]) -> u64
  (let ([cn (clamp-u64 n 32)])
    (btree-count-lt-simd ks cn target)))

;; 6. Unsigned u8x16 wrap add/sub, saturating add/sub, min/max, reduce-add
(export-c (simd_u8_arith_sat [a : (Ref (Slice u8 16))] [b : (Ref (Slice u8 16))] [mode : u64]) -> u64
  (let* ([va (simd-load (Simd u8 16) a 0)]
         [vb (simd-load (Simd u8 16) b 0)]
         [vr (cond
               [(= mode 0) (simd-add va vb)]
               [(= mode 1) (simd-sub va vb)]
               [(= mode 2) (simd-add-sat va vb)]
               [(= mode 3) (simd-sub-sat va vb)]
               [(= mode 4) (simd-min va vb)]
               [(= mode 5) (simd-max va vb)]
               [(= mode 6) (simd-mul va vb)]
               [else       (simd-select (simd-gt va vb) va vb)])])
    (zext u64 (simd-reduce-add vr))))

;; 7. Signed i8x16 saturating add/sub, signed min/max, signed lt/ge
(export-c (simd_i8_min_max_sat [a : (Ref (Slice i8 16))] [b : (Ref (Slice i8 16))] [mode : u64]) -> i64
  (let* ([va (simd-load (Simd i8 16) a 0)]
         [vb (simd-load (Simd i8 16) b 0)]
         [vr (cond
               [(= mode 0) (simd-add-sat va vb)]
               [(= mode 1) (simd-sub-sat va vb)]
               [(= mode 2) (simd-min va vb)]
               [(= mode 3) (simd-max va vb)]
               [else       (simd-select (simd-lt va vb) va vb)])])
    (sext i64 (simd-reduce-add vr))))

;; 8. u32x4 make, extract (runtime & literal), insert, shuffle (same-width & cross-width), unaligned byte load
(export-c (simd_u32_ops_and_shuffle [buf : (Ref (Slice u8 n))] [n : u64] [off : u64] [lane : u64]) -> u64
  (if (and (>= n 16) (<= off (- n 16)))
      (let* ([ln (clamp-u64 lane 3)]
             [v0 (simd-load (Simd u32 4) buf off)]
             [v1 (simd-make (Simd u32 4) 10 20 30 40)]
             [v2 (simd-add v0 v1)]
             [v3 (simd-shuffle v2 v1 3 0 5 7)]
             [v4 (simd-insert v3 ln 999)]
             ;; Cross-width shuffle 4 -> 8 lanes and reduce
             [v8 (simd-shuffle v4 v1 0 1 2 3 4 5 6 7)]
             [s8 (simd-reduce-add v8)]
             [el (simd-extract v4 ln)])
        (+ (zext u64 s8) (zext u64 el)))
      0))

;; 9. Signed i32x4 shl, ashr, neg, bitwise and/or/xor/not
(export-c (simd_i32_shifts_and_neg [a : i32] [b : i32] [c : i32] [d : i32] [sh : u64]) -> i64
  (let* ([v   (simd-make (Simd i32 4) a b c d)]
         [s   (clamp-u64 sh 31)]
         [vsh (simd-shr (simd-shl v s) s)]
         [vn  (simd-neg vsh)]
         [vb  (simd-xor (simd-not vn) (simd-or (simd-and v vn) vsh))])
    (sext i64 (simd-reduce-add vb))))

;; 10. f64x2 add/sub/mul/div/neg/cmp (including NaN semantics!) & select
(export-c (simd_f64_ops_and_nan [x0 : f64] [x1 : f64] [y0 : f64] [y1 : f64] [mode : u64]) -> f64
  (let* ([vx (simd-make (Simd f64 2) x0 x1)]
         [vy (simd-make (Simd f64 2) y0 y1)])
    (cond
      [(= mode 0)
       (let ([vr (simd-add (simd-mul vx vy) (simd-neg (simd-sub vx vy)))])
         (f+ (simd-extract vr 0) (simd-extract vr 1)))]
      [(= mode 1)
       (let ([vr (simd-div vx vy)])
         (f+ (simd-extract vr 0) (simd-extract vr 1)))]
      [(= mode 2)
       (let* ([m  (simd-lt vx vy)]
              [vr (simd-select m vx vy)])
         (f+ (simd-extract vr 0) (simd-extract vr 1)))]
      [else
       ;; NaN != x is true (une), NaN == NaN is false (oeq)
       (let ([m-eq (simd-movemask (simd-eq vx vy))]
             [m-ne (simd-movemask (simd-ne vx vy))])
         (u64->f64 (+ (* m-eq 16) m-ne)))])))

;; 11. Bitcast + struct storing (Simd u8 16) + sizeof((Simd u8 16)) == 16
(define-struct SimdBox #:layout c
  [tag : u64]
  [vec : (Simd u8 16)])

(define-fn (helper-use-simd-struct [sb : (Ref SimdBox)]) -> u64
  #:requires (= (sizeof (Simd u8 16)) 16)
  (let* ([v   (field sb vec)]
         [u64v (simd-bitcast (Simd u64 2) v)]
         [lo  (simd-extract u64v 0)]
         [hi  (simd-extract u64v 1)])
    (bitxor (field sb tag) (+ lo hi))))

(export-c (simd_bitcast_and_struct [buf : (Ref (Slice u8 16))] [tag : u64]) -> u64
  (let* ([v  (simd-load (Simd u8 16) buf 0)]
         [sb (SimdBox tag v)])
    (helper-use-simd-struct sb)))

;; 12. Mask ops: simd-any, simd-all, simd-not, simd-and, simd-or, simd-xor, simd-eq on masks
(export-c (simd_mask_ops [a : (Ref (Slice u8 16))] [b : (Ref (Slice u8 16))]) -> u64
  (let* ([va  (simd-load (Simd u8 16) a 0)]
         [vb  (simd-load (Simd u8 16) b 0)]
         [m1  (simd-eq va vb)]
         [m2  (simd-lt va vb)]
         [m3  (simd-or m1 m2)]
         [m4  (simd-not m3)]
         [m5  (simd-xor m1 (simd-and m3 m4))]
         [b-any : u64 (if (simd-any m1) 1 0)]
         [b-all : u64 (if (simd-all m3) 2 0)]
         [mc    (simd-mask-count m5)]
         [mm    (simd-movemask (simd-eq m1 m5))])
    (+ (+ b-any b-all) (+ (* mc 256) (* mm 65536)))))

;; 13. Unaligned byte-slice AND typed-slice simd-store!
(export-c (simd_store_transform [out : (Mut (Slice u8 n))] [n : u64] [off : u64] [delta : u8]) -> u64
  (if (and (>= n 16) (<= off (- n 16)))
      (let* ([v  (simd-load (Simd u8 16) out off)]
             [v2 (simd-add-sat v (simd-splat (Simd u8 16) delta))])
        (simd-store! out off v2)
        (zext u64 (simd-reduce-add v2)))
      0))
BEDROCK
  )

(define (run-simd-tests)
  (set! pass-count 0)
  (set! fail-count 0)
  (define tmp (make-temporary-directory "lm-simd-~a"))
  (dynamic-wind
    void
    (lambda ()
      (printf "=== SIMD & Bit-Ops: Compile, Verify, 3-Way Diff & ARM64 NEON Codegen ===\n")
      (define src-path (build-path tmp "simd_suite.rkt"))
      (display-to-file simd-test-module-src src-path #:exists 'replace)

      (define dylib-path (build-path tmp "simd_suite.dylib"))
      (define ll-path    (build-path tmp "simd_suite.ll"))
      (define h-path     (build-path tmp "simd_suite.h"))
      (define aud-path   (build-path tmp "simd_suite.audit"))
      (define checked-o  (build-path tmp "simd_suite_checked.o"))

      ;; Build native shared library + LLVM IR + C header + audit report
      (define build-res
        (build-bedrock-program src-path
                               #:output dylib-path
                               #:emit-ll ll-path
                               #:emit-h h-path
                               #:audit aud-path
                               #:shared-lib? #t))
      (define core-prog (hash-ref build-res 'core-prog))
      (define ll-str    (hash-ref build-res 'llvm-ir))

      (check-true "SIMD module builds native .dylib with 0 runtime symbols"
                  (and (file-exists? dylib-path)
                       (null? (hash-ref build-res 'runtime-symbols))))
      (check-true "SIMD Core IR passes verify-core-prog" (verify-core-prog core-prog))
      ;; Proved slice indexing carries `getelementptr inbounds`; --no-ub-attrs drops every fact.
      (check-true "SIMD LLVM IR marks proved element addresses inbounds"
                  (regexp-match? #px"getelementptr inbounds" ll-str))
      (define no-ub-ll
        (hash-ref (parameterize ([current-ub-attrs? #f])
                    (build-bedrock-program src-path #:output (build-path tmp "simd_noub.o")))
                  'llvm-ir))
      (check-true "SIMD LLVM IR under --no-ub-attrs emits zero UB attributes"
                  (not (regexp-match? #px"getelementptr inbounds|\\b(add|sub|mul) (nuw|nsw)\\b|\\bnoalias\\b" no-ub-ll)))
      (check-true "SIMD LLVM IR uses generic LLVM vector types (<16 x i8>, <4 x i64>, <2 x double>)"
                  (and (regexp-match? #rx"<16 x i8>" ll-str)
                       (regexp-match? #rx"<4 x i64>" ll-str)
                       (regexp-match? #rx"<2 x double>" ll-str)))

      ;; Verify --checked build compiles cleanly
      (build-bedrock-program src-path #:output checked-o #:checked? #t)
      (check-true "SIMD --checked build compiles cleanly" (file-exists? checked-o))

      ;; Verify ARM64 NEON assembly generation when on ARM64
      (define clang (find-executable-path "clang"))
      (define asm-path (build-path tmp "simd_suite.s"))
      (define-values (asm-ok _asm-out asm-err)
        (run-cmd-out clang "-O3" "-S" (path->string ll-path) "-o" (path->string asm-path)))
      (check-true "SIMD clang -O3 -S compiles" asm-ok asm-err)
      (when (and asm-ok (file-exists? asm-path))
        (define asm-str (file->string asm-path))
        (when (regexp-match? #rx"arm64|aarch64" (path->string (system-library-subpath #f)))
          (check-true "ARM64 assembly uses genuine NEON vector instructions (cmeq/cmgt/addv/uqadd)"
                      (and (regexp-match? #px"\\bcmeq(?:\\.16b|\\.2d|\\.4s|\\s+v[0-9]+\\.(?:16b|2d|4s))" asm-str)
                           (regexp-match? #px"\\buqadd(?:\\.16b|\\s+v[0-9]+\\.16b)" asm-str)
                           (regexp-match? #px"\\b(?:addv|uaddlv)(?:\\.|\\s+[bhsd][0-9]+,\\s*v[0-9]+\\.)" asm-str)))))

      ;; Target flags checks (wasm32 -msimd128 + --march propagation)
      (define wasm-flags (target-clang-flags (build-target "wasm32" "wasm32-unknown-unknown" "" 4 '())))
      (check-true "wasm32 target-clang-flags enables -msimd128 and -mbulk-memory"
                  (and (member "-msimd128" wasm-flags)
                       (member "-mbulk-memory" wasm-flags)
                       #t))
      (define march-tgt (resolve-build-target "native" #:march "native"))
      (define expected-native-flag
        (if (regexp-match? #px"^(arm64|aarch64)" (build-target-triple march-tgt))
            "-mcpu=native"
            "-march=native"))
      (check-true "resolve-build-target #:march propagates native CPU tuning flag"
                  (and (member expected-native-flag (target-clang-flags march-tgt)) #t))

      ;; Load Racket reference model functions and native FFI functions
      (define mod-ns (make-base-namespace))
      (namespace-attach-module (current-namespace) 'bedrock/model/runtime mod-ns)
      (define (get-model sym)
        (parameterize ([current-namespace mod-ns])
          (dynamic-require src-path sym)))

      (define lib (ffi-lib dylib-path))
      (define (interp1 fn args [mem #f])
        (define-values (vs _m) (core-interp-prog core-prog fn args #:mem mem))
        (car vs))

      ;; --- Test 1: Scalar bit-ops 3-way diff ---
      (define m-bitops (get-model 'bitops_check))
      (define n-bitops (get-ffi-obj "bitops_check" lib (_fun _uint64 _uint64 -> _uint64)))
      (define bitops-ok?
        (for/and ([x (in-list (list 0 1 2 16 255 256 #x8000 #x80000000 #x8000000000000000 #xFFFFFFFFFFFFFFFF #x0F0F00F012345678))])
          (for/and ([k (in-range 8)])
            (define mv (m-bitops x k))
            (define cv (interp1 'bitops_check (list x k)))
            (define nv (n-bitops x k))
            (and (= mv cv) (= cv nv)))))
      (check-true "3-way diff: bitops (ctz/clz/popcnt across u8/u16/u32/u64/i64 incl. 0)" bitops-ok?)
      (check-equal "ctz(0) on u64 == 64" (n-bitops 0 0) 64)
      (check-equal "clz(0) on u64 == 64" (n-bitops 0 1) 64)
      (check-equal "popcnt(0xFFFFFFFFFFFFFFFF) == 64" (n-bitops #xFFFFFFFFFFFFFFFF 2) 64)
      (check-equal "ctz(0) on u8 == 8" (n-bitops 0 3) 8)
      (check-equal "clz(0) on u8 == 8" (n-bitops 0 4) 8)

      ;; --- Test 2 & 3: 16-byte and 32-byte grep-style SIMD byte finder 3-way diff ---
      (define m-find16 (get-model 'simd_find_byte_16))
      (define n-find16 (get-ffi-obj "simd_find_byte_16" lib (_fun _bytes _uint64 _uint8 -> _int64)))
      (define m-find32 (get-model 'simd_find_byte_32))
      (define n-find32 (get-ffi-obj "simd_find_byte_32" lib (_fun _bytes _uint64 _uint8 -> _int64)))

      (define find-cases
        (list (cons #"" 65)
              (cons #"hello" (char->integer #\o))
              (cons #"0123456789abcdef" (char->integer #\a))
              (cons #"0123456789abcdef" (char->integer #\f))
              (cons #"0123456789abcdef" (char->integer #\Z))
              (cons #"aaaaaaaaaaaaaaaaXbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" (char->integer #\X))
              (cons #"0123456789abcdef0123456789abcdef0123456789abcdeZ!" (char->integer #\Z))
              (cons #"0123456789abcdef0123456789abcdef0123456789abcdef" (char->integer #\Q))))

      (define find-ok?
        (for/and ([tc (in-list find-cases)])
          (define bs (car tc))
          (define nd (cdr tc))
          (define n  (bytes-length bs))
          (define m16 (m-find16 (br:bytes->slice bs) n nd))
          (define n16 (n-find16 bs n nd))
          (define m32 (m-find32 (br:bytes->slice bs) n nd))
          (define n32 (n-find32 bs n nd))
          (define mem (make-interp-mem))
          (define p (mem-alloc! mem (max 1 n) 1))
          (mem-write-bytes! mem p bs)
          (define c16 (core-val->signed 64 (interp1 'simd_find_byte_16 (list p n nd) mem)))
          (define c32 (core-val->signed 64 (interp1 'simd_find_byte_32 (list p n nd) mem)))
          (and (= m16 c16) (= c16 n16) (= n16 m32) (= m32 c32) (= c32 n32))))
      (check-true "3-way diff: 16-byte & 32-byte SIMD byte scan (empty, short, exact, multi-chunk, tail, miss)" find-ok?)
      (check-equal "simd_find_byte_32 finds byte at index 47"
                   (n-find32 #"0123456789abcdef0123456789abcdef0123456789abcdeZ!" 49 (char->integer #\Z))
                   47)

      ;; --- Test 4: 16-byte tag-match iteration 3-way diff ---
      (define m-tags (get-model 'simd_tag_match_sum))
      (define n-tags (get-ffi-obj "simd_tag_match_sum" lib (_fun _bytes _uint8 -> _uint64)))
      (define tag-buf (bytes 7 1 7 2 3 7 4 5 6 7 8 9 7 10 11 7))
      (define m-tag-r (m-tags (br:bytes->slice tag-buf) 7))
      (define n-tag-r (n-tags tag-buf 7))
      (define mem-t (make-interp-mem))
      (define pt (mem-alloc! mem-t 16 1))
      (mem-write-bytes! mem-t pt tag-buf)
      (define c-tag-r (interp1 'simd_tag_match_sum (list pt 7) mem-t))
      ;; Matches at lanes 0, 2, 5, 9, 12, 15 => sum(lanes) = 43, sum(6 * 7) = 42 => 85
      (check-equal "3-way diff: 16-byte tag-match iteration == 85" (list m-tag-r c-tag-r n-tag-r) '(85 85 85))

      ;; --- Test 5: B-tree count-search with (Simd i64 4) + simd-mask-count ---
      (define m-bt (get-model 'simd_btree_count_lt))
      (define n-bt (get-ffi-obj "simd_btree_count_lt" lib (_fun _bytes _uint64 _int64 -> _uint64)))
      (define keys-vec (for/vector ([i (in-range 32)]) (* (- i 16) 10)))
      (define keys-bytes (make-bytes (* 32 8) 0))
      (for ([i (in-range 32)])
        (integer->integer-bytes (vector-ref keys-vec i) 8 #t #f keys-bytes (* i 8)))
      (define bt-ok?
        (for/and ([n (in-list '(0 1 3 4 7 15 16 31 32))])
          (for/and ([tgt (in-list '(-200 -160 -155 -10 0 5 140 150 999))])
            (define mv (m-bt (br:vector->slice keys-vec) n tgt))
            (define nv (n-bt keys-bytes n tgt))
            (define mem (make-interp-mem))
            (define pk (mem-alloc! mem (* 32 8) 8))
            (mem-write-bytes! mem pk keys-bytes)
            (define cv (interp1 'simd_btree_count_lt (list pk n tgt) mem))
            (define expected (for/sum ([i (in-range n)]) (if (< (vector-ref keys-vec i) tgt) 1 0)))
            (and (= mv expected) (= cv expected) (= nv expected)))))
      (check-true "3-way diff: SIMD (Simd i64 4) B-tree leaf-count-lt across n & signed targets" bt-ok?)

      ;; --- Test 6 & 7: u8x16 & i8x16 arith/sat/min/max/select 3-way diff ---
      (define m-u8 (get-model 'simd_u8_arith_sat))
      (define n-u8 (get-ffi-obj "simd_u8_arith_sat" lib (_fun _bytes _bytes _uint64 -> _uint64)))
      (define ba (bytes 0 1 100 200 250 255 127 128 10 20 30 40 50 60 70 80))
      (define bb (bytes 1 255 200 100 20 10 128 127 50 40 30 20 10 250 1 200))
      (define u8-ok?
        (for/and ([mode (in-range 8)])
          (define mv (m-u8 (br:bytes->slice ba) (br:bytes->slice bb) mode))
          (define nv (n-u8 ba bb mode))
          (define mem (make-interp-mem))
          (define pa (mem-alloc! mem 16 1))
          (define pb (mem-alloc! mem 16 1))
          (mem-write-bytes! mem pa ba)
          (mem-write-bytes! mem pb bb)
          (define cv (interp1 'simd_u8_arith_sat (list pa pb mode) mem))
          (and (= mv cv) (= cv nv))))
      (check-true "3-way diff: u8x16 add/sub/add-sat/sub-sat/min/max/mul/select + reduce-add" u8-ok?)

      (define m-i8 (get-model 'simd_i8_min_max_sat))
      (define n-i8 (get-ffi-obj "simd_i8_min_max_sat" lib (_fun _bytes _bytes _uint64 -> _int64)))
      (define i8-vec-a (for/vector ([b (in-bytes ba)]) (if (>= b 128) (- b 256) b)))
      (define i8-vec-b (for/vector ([b (in-bytes bb)]) (if (>= b 128) (- b 256) b)))
      (define i8-ok?
        (for/and ([mode (in-range 5)])
          (define mv (m-i8 (br:vector->slice i8-vec-a) (br:vector->slice i8-vec-b) mode))
          (define nv (n-i8 ba bb mode))
          (define mem (make-interp-mem))
          (define pa (mem-alloc! mem 16 1))
          (define pb (mem-alloc! mem 16 1))
          (mem-write-bytes! mem pa ba)
          (mem-write-bytes! mem pb bb)
          (define cv (core-val->signed 64 (interp1 'simd_i8_min_max_sat (list pa pb mode) mem)))
          (and (= mv cv) (= cv nv))))
      (check-true "3-way diff: i8x16 signed add-sat/sub-sat/min/max/lt+select" i8-ok?)

      ;; --- Test 8: u32x4 unaligned byte load, make, insert, extract, same & cross-width shuffle ---
      (define m-u32 (get-model 'simd_u32_ops_and_shuffle))
      (define n-u32 (get-ffi-obj "simd_u32_ops_and_shuffle" lib (_fun _bytes _uint64 _uint64 _uint64 -> _uint64)))
      (define raw24 (apply bytes (for/list ([i (in-range 24)]) (modulo (* i 17) 256))))
      (define u32-ok?
        (for/and ([off (in-list '(0 1 3 5 8))])
          (for/and ([lane (in-range 4)])
            (define mv (m-u32 (br:bytes->slice raw24) 24 off lane))
            (define nv (n-u32 raw24 24 off lane))
            (define mem (make-interp-mem))
            (define pr (mem-alloc! mem 24 1))
            (mem-write-bytes! mem pr raw24)
            (define cv (interp1 'simd_u32_ops_and_shuffle (list pr 24 off lane) mem))
            (and (= mv cv) (= cv nv)))))
      (check-true "3-way diff: u32x4 unaligned byte load, make, insert, runtime extract, cross-width shuffle" u32-ok?)

      ;; --- Test 9: i32x4 shifts (shl/ashr), neg, bitwise ---
      (define m-i32 (get-model 'simd_i32_shifts_and_neg))
      (define n-i32 (get-ffi-obj "simd_i32_shifts_and_neg" lib (_fun _int32 _int32 _int32 _int32 _uint64 -> _int64)))
      (define i32-ok?
        (for/and ([sh (in-list '(0 1 7 15 24 31))])
          (define mv (m-i32 -123456 789012 -1 2147483647 sh))
          (define nv (n-i32 -123456 789012 -1 2147483647 sh))
          (define cv (core-val->signed 64 (interp1 'simd_i32_shifts_and_neg
                                                   (list -123456 789012 -1 2147483647 sh))))
          (and (= mv cv) (= cv nv))))
      (check-true "3-way diff: i32x4 shl/ashr/neg/not/and/or/xor" i32-ok?)

      ;; --- Test 10: f64x2 ops & NaN comparisons ---
      (define m-f64 (get-model 'simd_f64_ops_and_nan))
      (define n-f64 (get-ffi-obj "simd_f64_ops_and_nan" lib (_fun _double _double _double _double _uint64 -> _double)))
      (define f64-ok?
        (for/and ([tc (in-list (list (list 1.5 -2.25 4.0 0.5 0)
                                     (list 10.0 -9.0 2.5 3.0 1)
                                     (list 3.5 1.25 2.0 8.5 2)
                                     (list +nan.0 2.0 +nan.0 2.0 3)
                                     (list 5.0 +nan.0 5.0 1.0 3)))])
          (define mv (apply m-f64 tc))
          (define nv (apply n-f64 tc))
          (define cv (interp1 'simd_f64_ops_and_nan tc))
          (and (= mv cv) (= cv nv))))
      (check-true "3-way diff: f64x2 add/sub/mul/div/neg/lt/select and NaN oeq/une movemask" f64-ok?)
      ;; +nan.0 vs +nan.0 -> eq=0, ne=1; 2.0 vs 2.0 -> eq=1, ne=0 => m-eq=2, m-ne=1 => 2*16+1 = 33.0
      (check-equal "f64x2 NaN semantics: oeq(NaN,NaN)=false, une(NaN,NaN)=true"
                   (n-f64 +nan.0 2.0 +nan.0 2.0 3) 33.0)

      ;; --- Test 11: bitcast + struct containing (Simd u8 16) + sizeof ---
      (define m-bc (get-model 'simd_bitcast_and_struct))
      (define n-bc (get-ffi-obj "simd_bitcast_and_struct" lib (_fun _bytes _uint64 -> _uint64)))
      (define m-bc-r (m-bc (br:bytes->slice ba) #xDEADBEEF))
      (define n-bc-r (n-bc ba #xDEADBEEF))
      (define mem-bc (make-interp-mem))
      (define pbc (mem-alloc! mem-bc 16 1))
      (mem-write-bytes! mem-bc pbc ba)
      (define c-bc-r (interp1 'simd_bitcast_and_struct (list pbc #xDEADBEEF) mem-bc))
      (check-true "3-way diff: simd-bitcast u8x16->u64x2 + struct holding (Simd u8 16) + sizeof == 16"
                  (and (= m-bc-r c-bc-r) (= c-bc-r n-bc-r)))

      ;; --- Test 12: mask ops (any/all/not/and/or/xor/mask-count/movemask/eq) ---
      (define m-mk (get-model 'simd_mask_ops))
      (define n-mk (get-ffi-obj "simd_mask_ops" lib (_fun _bytes _bytes -> _uint64)))
      (define m-mk-r (m-mk (br:bytes->slice ba) (br:bytes->slice bb)))
      (define n-mk-r (n-mk ba bb))
      (define mem-mk (make-interp-mem))
      (define pma (mem-alloc! mem-mk 16 1))
      (define pmb (mem-alloc! mem-mk 16 1))
      (mem-write-bytes! mem-mk pma ba)
      (mem-write-bytes! mem-mk pmb bb)
      (define c-mk-r (interp1 'simd_mask_ops (list pma pmb) mem-mk))
      (check-true "3-way diff: mask ops (any/all/not/and/or/xor/mask-count/movemask/eq)"
                  (and (= m-mk-r c-mk-r) (= c-mk-r n-mk-r)))

      ;; --- Test 13: unaligned simd-store! mutation 3-way diff ---
      (define m-st (get-model 'simd_store_transform))
      (define n-st (get-ffi-obj "simd_store_transform" lib (_fun _bytes _uint64 _uint64 _uint8 -> _uint64)))
      (define b-mod (bytes-copy raw24))
      (define b-nat (bytes-copy raw24))
      (define mem-st (make-interp-mem))
      (define pst (mem-alloc! mem-st 24 1))
      (mem-write-bytes! mem-st pst raw24)
      (define mr-st (m-st (br:bytes->slice b-mod) 24 3 100))
      (define nr-st (n-st b-nat 24 3 100))
      (define cr-st (interp1 'simd_store_transform (list pst 24 3 100) mem-st))
      (define b-cor (mem-read-bytes mem-st pst 24))
      (check-true "3-way diff: unaligned simd-store! return value and mutated buffer bytes identical"
                  (and (= mr-st cr-st) (= cr-st nr-st)
                       (bytes=? b-mod b-cor) (bytes=? b-cor b-nat)))

      ;; --- Test 14: Negative Corpus ---
      (printf "\n=== SIMD Negative Corpus (SMT Proofs, Ownership, Register-Only Masks, C ABI) ===\n")
      (compile-temp-module-expect-error
       tmp "neg_simd_oob_wrap.rkt"
       "#lang bedrock
        ;; Classic 64-bit wraparound bug: `(+ off 16) <= n` wraps when off = 2^64 - 16!
        (define-fn (bad [buf : (Ref (Slice u8 n))] [n : u64] [off : u64]) -> u8
          #:requires (<= (+ off 16) n)
          (simd-extract (simd-load (Simd u8 16) buf off) 0))"
       "counterexample")

      (compile-temp-module-expect-error
       tmp "neg_simd_oob_short.rkt"
       "#lang bedrock
        (define-fn (bad [buf : (Ref (Slice u8 15))]) -> u8
          (simd-extract (simd-load (Simd u8 16) buf 0) 0))"
       "smt")

      (compile-temp-module-expect-error
       tmp "neg_simd_store_immut.rkt"
       "#lang bedrock
        (define-fn (bad [buf : (Ref (Slice u8 16))]) -> Unit
          (simd-store! buf 0 (simd-splat (Simd u8 16) 1)))"
       "ownership")

      (compile-temp-module-expect-error
       tmp "neg_simd_extract_oob.rkt"
       "#lang bedrock
        (define-fn (bad [v : (Simd u32 4)] [idx : u64]) -> u32
          (simd-extract v idx))"
       "counterexample")

      (compile-temp-module-expect-error
       tmp "neg_simd_shift_oob.rkt"
       "#lang bedrock
        (define-fn (bad [v : (Simd u16 8)] [amt : u64]) -> (Simd u16 8)
          #:requires (<= amt 16)
          (simd-shl v amt))"
       "counterexample")

      (compile-temp-module-expect-error
       tmp "neg_simd_ctz_zero_oob.rkt"
       "#lang bedrock
        ;; Without checking `m != 0`, `ctz(m)` can be 64, which is OOB for a 16-byte slice!
        (define-fn (bad [buf : (Ref (Slice u8 16))] [needle : u8]) -> u8
          (let* ([v (simd-load (Simd u8 16) buf 0)]
                 [m (simd-movemask (simd-eq v (simd-splat (Simd u8 16) needle)))])
            (slice-ref buf (ctz m))))"
       "counterexample")

      (compile-temp-module-expect-error
       tmp "neg_simd_mask_in_struct.rkt"
       "#lang bedrock
        (define-struct BadMask #:layout c
          [m : (Simd bool 16)])"
       "register-only")

      (compile-temp-module-expect-error
       tmp "neg_simd_mask_sizeof.rkt"
       "#lang bedrock
        (define-fn (bad [n : u64]) -> u64
          #:requires (= n (sizeof (Simd bool 16)))
          n)"
       "register-only")

      (compile-temp-module-expect-error
       tmp "neg_simd_export_c.rkt"
       "#lang bedrock
        (export-c (bad [v : (Simd u8 16)]) -> u8
          (simd-extract v 0))"
       "C ABI")

      (compile-temp-module-expect-error
       tmp "neg_simd_invalid_shape.rkt"
       "#lang bedrock
        (define-fn (bad [v : (Simd u8 12)]) -> u8
          (simd-extract v 0))"
       "invalid SIMD type")

      (compile-temp-module-expect-error
       tmp "neg_simd_shuffle_oob.rkt"
       "#lang bedrock
        (define-fn (bad [a : (Simd u32 4)] [b : (Simd u32 4)]) -> (Simd u32 4)
          (simd-shuffle a b 0 1 2 8))"
       "out of range")

      (printf "\nSIMD & Bit-Ops Summary: ~a passed, ~a failed\n" pass-count fail-count)
      (values pass-count fail-count))
    (lambda ()
      (delete-directory/files tmp #:must-exist? #f))))

(module+ main
  (define-values (_p f) (run-simd-tests))
  (unless (zero? f) (exit 1)))
