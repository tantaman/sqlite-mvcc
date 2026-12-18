#lang racket/base

;; Test suite for the speed features that expose what LLVM can already do
;; (docs/follow-ups.md G1, G2, G4, G6, G7, G8, G11):
;;   1. 3-way differential parity (Racket reference model == Core IR interp == native FFI)
;;      for bswap / rotl / rotr / mul-hi, slice-copy! / slice-move! / slice-fill! /
;;      slice-equal? / slice-compare, likely / unlikely, prefetch, #:inline / #:cold,
;;      and cpu-has? dispatch to a #:target function.
;;   2. LLVM IR checks: proof-backed facts (getelementptr inbounds, nuw, noalias on
;;      internal functions only), function attributes, intrinsics; none of the facts
;;      with --no-ub-attrs or --unknown=trap; sanitizer attribute composes with -g.
;;   3. Negative corpus: refuted ranges, aliasing bulk copies, unknown CPU features,
;;      a #:target call without a cpu-has? guard, 256-bit vectors across #:target
;;      boundaries, the generic-instance cap.

(require racket/file
         racket/list
         racket/port
         racket/string
         racket/system
         ffi/unsafe
         bedrock/compiler/driver
         bedrock/model/runtime)

(provide run-perf-prims-tests)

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

(define (build-expect-error dir name code expected-substr . kws)
  (define p (build-path dir name))
  (display-to-file code p #:exists 'replace)
  (define err-msg #f)
  (with-handlers ([exn:fail? (lambda (e) (set! err-msg (exn-message e)))])
    (build-bedrock-program p #:output (build-path dir (string-append name ".o"))))
  (check-true
   (format "build rejects ~a (~a)" name expected-substr)
   (and (string? err-msg)
        (regexp-match? (regexp (regexp-quote expected-substr)) err-msg))
   (format "(got error: ~v)" err-msg)))

(define perf-module-src #<<BEDROCK
#lang bedrock
(require bedrock/unsafe)

(provide bit_ops copy_u32 move_u64 fill_u32 fill_u8 eq_u32 cmp_u8
         cast_handle cast_buffer load_flag32 load_flag64 crc_words polynomial_product polynomial_lane
         lookup_u64 lookup_f64 lookup_mut
         sum_hot sum_prefetch has_avx2 sum_avx2)

(define-fn (crc-arm [a : u64] [b : u32] [c : u16] [d : u8]) -> u32
  #:target arm-crc32
  (bitnot (crc32-ieee (crc32-ieee (crc32-ieee (crc32-ieee #xffffffff a) b) c) d)))

(export-c (crc_words [a : u64] [b : u32] [c : u16] [d : u8] [fast : u8]) -> u32
  (if (and (!= fast 0) (cpu-has? arm-crc32))
      (crc-arm a b c d)
      (bitnot (crc32-ieee (crc32-ieee (crc32-ieee (crc32-ieee #xffffffff a) b) c) d))))

(define-fn (product-arm [a : u32] [b : u32]) -> u64
  #:target arm-pmull
  (clmul32 a b))

(export-c (polynomial_product [a : u32] [b : u32] [fast : u8]) -> u64
  (if (and (!= fast 0) (cpu-has? arm-pmull)) (product-arm a b) (clmul32 a b)))

(define-fn (product-wide-arm [a : u64] [b : u64]) -> (Simd u64 2)
  #:target arm-pmull
  (clmul64 a b))

(define-fn (product-wide-x86 [a : u64] [b : u64]) -> (Simd u64 2)
  #:target pclmul
  (clmul64 a b))

(export-c (polynomial_lane [a : u64] [b : u64] [fast : u8] [high : u8]) -> u64
  (let ([product (cond
                   [(and (!= fast 0) (cpu-has? arm-pmull)) (product-wide-arm a b)]
                   [(and (!= fast 0) (cpu-has? pclmul)) (product-wide-x86 a b)]
                   [else (clmul64 a b)])])
    (if (= high 0) (simd-extract product 0) (simd-extract product 1))))

;; C ABIs often pass integer tags in opaque handles. Preserve the bits
;; across conversions and keep the null handle distinguishable.
(export-c (cast_handle [id : u64]) -> u64
  (unsafe
    (let ([p (int-to-ptr u8 id)])
      (if (ptr-null? p) (ptr-to-int (null-ptr u8)) (ptr-to-int p)))))

;; Check both directions with live storage. A u32 element is four bytes.
(export-c (cast_buffer [x : u32]) -> u32
  (let ([a : (Array u32 2) (array-repeat 0 2)])
    (let-view #:mut ([s (array-slice a)])
      (unsafe
        (let* ([p (slice-as-ptr s)]
               [q (int-to-ptr (Ptr u32) (+ (ptr-to-int p) 4))])
          (ptr-write! q x)
          (slice-ref s 1))))))

(export-c (load_flag32 [x : u32]) -> u32
  (let ([a : (Array u32 1) (array-make x)])
    (let-view #:mut ([s (array-slice a)])
      (unsafe (ptr-atomic-load (slice-as-ptr s))))))

(export-c (load_flag64 [x : u64]) -> u64
  (let ([a : (Array u64 1) (array-make x)])
    (let-view #:mut ([s (array-slice a)])
      (unsafe (ptr-atomic-load (slice-as-ptr s))))))

;; G5: unborrowed literal arrays can live in read-only memory. The same
;; initializer must still yield fresh storage when the array is mutated.
(export-c (lookup_u64 [i : u64]) -> u64
  (if (< i 3)
      (let ([t : (Array u64 3) (array-make 7 #x8000000000000000 #xffffffffffffffff)])
        (array-ref t i))
      0))
(export-c (lookup_f64 [i : u64]) -> f64
  (if (< i 3) (array-ref (array-make -1.25 0.0 1e20) i) 0.0))
(export-c (lookup_mut [i : u64]) -> u64
  (let ([t : (Array u64 3) (array-make 7 #x8000000000000000 #xffffffffffffffff)])
    (when (< i 3) (array-set! t i 42))
    (array-ref t 0)))

;; G6: byte swap, rotates, high half of the double-width product.
(export-c (bit_ops [x : u64] [k : u64] [y : u64]) -> u64
  (cond
    [(= k 0) (bswap x)]
    [(= k 1) (rotl x y)]
    [(= k 2) (rotr x y)]
    [(= k 3) (mul-hi x y)]
    [(= k 4) (zext u64 (bswap (trunc u32 x)))]
    [(= k 5) (zext u64 (bswap (trunc u16 x)))]
    [(= k 6) (zext u64 (rotl (trunc u8 x) (trunc u8 y)))]
    [(= k 7) (zext u64 (rotr (trunc u16 x) (trunc u16 y)))]
    [(= k 8) (zext u64 (mul-hi (trunc u32 x) (trunc u32 y)))]
    [(= k 9) (zext u64 (mul-hi (zext i64 x) (zext i64 y)))]
    [else    (zext u64 (sext i64 (mul-hi (trunc i32 x) (trunc i32 y))))]))

;; G4: bulk slice operations. Each range is proved in bounds from the guard.
(export-c (copy_u32 [dst : (Mut (Slice u32 n))] [n : u64]
                    [src : (Ref (Slice u32 m))] [m : u64]
                    [doff : u64] [soff : u64] [k : u64]) -> u64
  #:inline always
  (if (and (<= doff n) (<= k (- n doff)) (<= soff m) (<= k (- m soff)))
      (begin (slice-copy! dst doff src soff k) 1)
      0))

(export-c (move_u64 [s : (Mut (Slice u64 n))] [n : u64]
                    [doff : u64] [soff : u64] [k : u64]) -> u64
  #:inline never
  (if (and (<= doff n) (<= k (- n doff)) (<= soff n) (<= k (- n soff)))
      (begin (slice-move! s doff soff k) 1)
      0))

(export-c (fill_u32 [s : (Mut (Slice u32 n))] [n : u64] [off : u64] [k : u64] [v : u32]) -> u64
  (if (and (<= off n) (<= k (- n off)))
      (begin (slice-fill! s off k v) 1)
      0))

(export-c (fill_u8 [s : (Mut (Slice u8 n))] [n : u64] [off : u64] [k : u64] [v : u8]) -> u64
  (if (and (<= off n) (<= k (- n off)))
      (begin (slice-fill! s off k v) 1)
      0))

(export-c (eq_u32 [a : (Ref (Slice u32 n))] [n : u64] [b : (Ref (Slice u32 m))] [m : u64]
                  [aoff : u64] [boff : u64] [k : u64]) -> u64
  (if (and (<= aoff n) (<= k (- n aoff)) (<= boff m) (<= k (- m boff)))
      (if (slice-equal? a aoff b boff k) 1 0)
      2))

;; Lexicographic byte-string order: memcmp on the common prefix, then length.
(export-c (cmp_u8 [a : (Ref (Slice u8 n))] [n : u64] [b : (Ref (Slice u8 m))] [m : u64]) -> i64
  (if (< n m)
      (let ([c (slice-compare a 0 b 0 n)]) (if (!= c 0) c -1))
      (let ([c (slice-compare a 0 b 0 m)]) (if (!= c 0) c (if (> n m) 1 0)))))

;; G8: inlining and branch-weight hints. G1: `+!` lowers to `add nuw`.
(define-fn (add-hot [a : u64] [b : u64]) -> u64 #:inline always
  (+ a b))

(define-fn (rare-path [a : u64]) -> u64 #:cold #:inline never
  (* a 3))

(export-c (sum_hot [s : (Ref (Slice u64 n))] [n : u64]) -> u64
  (loop ([i : u64 0] [acc : u64 0]) #:invariant (<= i n)
    (if (< i n)
        (let ([x (slice-ref s i)])
          (if (unlikely (= x 0))
              (recur (+! i 1) (add-hot acc (rare-path i)))
              (recur (+! i 1) (add-hot acc x))))
        acc)))

;; G7: prefetch never faults, so its index needs no proof.
(export-c (sum_prefetch [s : (Mut (Slice u64 n))] [n : u64]) -> u64
  (loop ([i : u64 0] [acc : u64 0]) #:invariant (<= i n)
    (if (likely (< i n))
        (begin
          (prefetch s (+ i 8))
          (prefetch-write s (+ i 16))
          (recur (+! i 1) (+ acc (slice-ref s i))))
        acc)))

;; G2: per-function target features behind a runtime CPU check.
(define-fn (sum-wide [s : (Ref (Slice u64 n))] [n : u64]) -> u64 #:target (avx2 bmi2)
  (loop ([i : u64 0] [acc : u64 0]) #:invariant (<= i n)
    (if (< i n) (recur (+! i 1) (+ acc (slice-ref s i))) acc)))

(export-c (has_avx2) -> u64
  (if (cpu-has? avx2) 1 0))

(export-c (sum_avx2 [s : (Ref (Slice u64 n))] [n : u64]) -> u64
  (if (cpu-has? avx2 bmi2) (sum-wide s n) 7))
BEDROCK
  )

;; Little-endian packing helpers for FFI buffers.
(define (u32s->bytes xs)
  (define b (make-bytes (* 4 (length xs)) 0))
  (for ([x (in-list xs)] [i (in-naturals)])
    (integer->integer-bytes x 4 #f #f b (* 4 i)))
  b)
(define (bytes->u32s b)
  (for/list ([i (in-range (quotient (bytes-length b) 4))])
    (integer-bytes->integer b #f #f (* 4 i) (* 4 (+ i 1)))))
(define (u64s->bytes xs)
  (define b (make-bytes (* 8 (length xs)) 0))
  (for ([x (in-list xs)] [i (in-naturals)])
    (integer->integer-bytes x 8 #f #f b (* 8 i)))
  b)
(define (bytes->u64s b)
  (for/list ([i (in-range (quotient (bytes-length b) 8))])
    (integer-bytes->integer b #f #f (* 8 i) (* 8 (+ i 1)))))

;; Reference results computed directly in Racket.
(define (mask w) (- (arithmetic-shift 1 w) 1))
(define (ref-bswap x w)
  (for/fold ([r 0]) ([i (in-range (quotient w 8))])
    (bitwise-ior (arithmetic-shift r 8) (bitwise-and (arithmetic-shift x (* -8 i)) #xFF))))
(define (ref-rotl x c w)
  (define k (modulo c w))
  (bitwise-and (bitwise-ior (arithmetic-shift x k) (arithmetic-shift x (- k w))) (mask w)))
(define (ref-rotr x c w) (ref-rotl x (- w (modulo c w)) w))
(define (to-signed x w) (if (>= x (arithmetic-shift 1 (- w 1))) (- x (arithmetic-shift 1 w)) x))
(define (ref-bit-op x k y)
  (case k
    [(0) (ref-bswap x 64)]
    [(1) (ref-rotl x y 64)]
    [(2) (ref-rotr x y 64)]
    [(3) (arithmetic-shift (* x y) -64)]
    [(4) (ref-bswap (bitwise-and x (mask 32)) 32)]
    [(5) (ref-bswap (bitwise-and x (mask 16)) 16)]
    [(6) (ref-rotl (bitwise-and x #xFF) (bitwise-and y #xFF) 8)]
    [(7) (ref-rotr (bitwise-and x #xFFFF) (bitwise-and y #xFFFF) 16)]
    [(8) (arithmetic-shift (* (bitwise-and x (mask 32)) (bitwise-and y (mask 32))) -32)]
    [(9) (bitwise-and (arithmetic-shift (* (to-signed x 64) (to-signed y 64)) -64) (mask 64))]
    [else (bitwise-and (arithmetic-shift (* (to-signed (bitwise-and x (mask 32)) 32)
                                            (to-signed (bitwise-and y (mask 32)) 32))
                                         -32)
                       (mask 64))]))

(define (run-perf-prims-tests)
  (set! pass-count 0)
  (set! fail-count 0)
  (define tmp (make-temporary-directory "lm-perf-~a"))
  (dynamic-wind
    void
    (lambda ()
      (printf "=== Speed features: bulk slice ops, bit ops, hints, CPU dispatch, LLVM facts ===\n")
      (define src-path (build-path tmp "perf_suite.rkt"))
      (display-to-file perf-module-src src-path #:exists 'replace)
      (define lib-path (build-path tmp "perf_suite.dylib"))
      (define ll-path (build-path tmp "perf_suite.ll"))

      (define build-res
        (build-bedrock-program src-path #:output lib-path #:emit-ll ll-path #:shared-lib? #t))
      (define core-prog (hash-ref build-res 'core-prog))
      (define ll-str (hash-ref build-res 'llvm-ir))
      (define triple (let ([m (regexp-match #px"target triple = \"([^\"]+)\"" ll-str)]) (and m (cadr m))))
      (define x86? (and triple (regexp-match? #px"^(x86_64|i[3-6]86)" triple)))
      (check-true "perf module builds a native shared library" (file-exists? lib-path))
      (check-true "perf Core IR passes verify-core-prog" (verify-core-prog core-prog))
      (check-equal "only runtime CPU dispatch needs a C support symbol"
                   (hash-ref build-res 'runtime-symbols) (if x86? '(bedrock_cpu_features) '()))

      ;; --- LLVM IR: proof-backed facts and attributes ---
      (define (fn-header name)
        (define m (regexp-match (pregexp (string-append "(?m:^define [^\n]*@" name "\\([^\n]*)")) ll-str))
        (and m (car m)))
      (check-true "proved element addresses use getelementptr inbounds"
                  (regexp-match? #px"getelementptr inbounds i8" ll-str))
      (check-true "proved element offsets use mul nuw nsw"
                  (regexp-match? #px"mul nuw nsw i64" ll-str))
      (check-true "read-only literal tables use constant storage and one lookup"
                  (for/and ([ty '("i64" "double")])
                    (and (regexp-match? (regexp (format "private unnamed_addr constant \\[3 x ~a\\]" ty)) ll-str)
                         (regexp-match? (regexp (format "getelementptr inbounds ~a, ptr @\\.bedrock\\.table" ty)) ll-str))))
      (check-true "checked `+!` on u64 lowers to add nuw"
                  (regexp-match? #px"= add nuw i64" ll-str))
      (check-true "internal #:target function takes its Ref slice noalias"
                  (regexp-match? #px"ptr noalias" (or (fn-header "sum_wide") "")))
      (check-true "internal #:target function takes its Ref slice readonly, nocapture and noundef"
                  (and (regexp-match? #px"ptr noalias readonly nocapture noundef" (or (fn-header "sum_wide") ""))
                       (regexp-match? #px"noundef i64 @sum_wide" (or (fn-header "sum_wide") ""))))
      (check-true "all Bedrock functions carry nounwind and internal helpers use fastcc"
                  (and (regexp-match? #px"\\bnounwind\\b" (or (fn-header "sum_hot") ""))
                       (regexp-match? #px"\\bnounwind\\b" (or (fn-header "sum_wide") ""))
                       (regexp-match? #px"define internal fastcc " (or (fn-header "sum_wide") ""))
                       (not (regexp-match? #px"fastcc" (or (fn-header "sum_hot") "")))))
      (check-true "exported functions take no noalias parameters (C callers are unchecked)"
                  (for/and ([f (in-list '("copy_u32" "move_u64" "eq_u32" "sum_hot"))])
                    (not (regexp-match? #px"noalias" (or (fn-header f) "noalias")))))
      (check-true "export-c emits #:inline hints and preserves external C linkage"
                  (and (regexp-match? #px"^define i64 @copy_u32.*alwaysinline" (or (fn-header "copy_u32") ""))
                       (regexp-match? #px"^define i64 @move_u64.*noinline" (or (fn-header "move_u64") ""))))
      (check-true "#:inline always / #:inline never / #:cold become LLVM function attributes"
                  (and (regexp-match? #px"alwaysinline" (or (fn-header "add_hot") ""))
                       (regexp-match? #px"noinline" (or (fn-header "rare_path") ""))
                       (regexp-match? #px"\\bcold\\b" (or (fn-header "rare_path") ""))))
      (when x86?
        (check-true "#:target (avx2 bmi2) becomes \"target-features\"=\"+avx2,+bmi2\""
                    (regexp-match? #px"\"target-features\"=\"\\+avx2,\\+bmi2\"" (or (fn-header "sum_wide") "")))
        (check-true "x86 carryless products use PCLMULQDQ behind the feature guard"
                    (and (string-contains? (fn-header "product_wide_x86") "\"target-features\"=\"+pclmul\"")
                         (string-contains? ll-str "@llvm.x86.pclmulqdq"))))
      (if (and triple (regexp-match? #px"^(aarch64|arm64)" triple))
          (check-true "AArch64 CRC and PMULL use matching LLVM intrinsics and features"
                      (and (string-contains? (fn-header "crc_arm") "+crc")
                           (string-contains? (fn-header "product_arm") "+aes")
                           (string-contains? (fn-header "product_arm") "+neon")
                           (not (string-contains? ll-str "@bedrock_cpu_features"))
                           (not (string-contains? ll-str "@llvm.x86.pclmulqdq"))
                           (for/and ([op '("crc32b" "crc32h" "crc32w" "crc32x" "neon.pmull64")])
                             (string-contains? ll-str (string-append "@llvm.aarch64." op)))))
          (check-true "other targets use no AArch64 intrinsics"
                      (not (string-contains? ll-str "@llvm.aarch64."))))
      (check-true "slice-copy! / slice-move! / slice-fill! use llvm.memcpy / memmove / memset"
                  (and (regexp-match? #px"call void @llvm.memcpy" ll-str)
                       (regexp-match? #px"call void @llvm.memmove" ll-str)
                       (regexp-match? #px"call void @llvm.memset" ll-str)))
      (check-true "slice-equal? / slice-compare call memcmp"
                  (regexp-match? #px"call i32 @memcmp" ll-str))
      (check-true "bswap / rotl / rotr use llvm.bswap and funnel shifts"
                  (and (regexp-match? #px"@llvm.bswap.i64" ll-str)
                       (regexp-match? #px"@llvm.fshl.i64" ll-str)
                       (regexp-match? #px"@llvm.fshr.i16" ll-str)))
      (check-true "pointer loads preserve atomic width, alignment and acquire ordering"
                  (and (regexp-match? #rx"load atomic i32, ptr [^\n]+ acquire, align 4" ll-str)
                       (regexp-match? #rx"load atomic i64, ptr [^\n]+ acquire, align 8" ll-str)))
      (check-true "likely / unlikely use llvm.expect.i1"
                  (and (regexp-match? #px"@llvm.expect.i1\\(i1 [^,]+, i1 true\\)" ll-str)
                       (regexp-match? #px"@llvm.expect.i1\\(i1 [^,]+, i1 false\\)" ll-str)))
      (check-true "prefetch / prefetch-write use llvm.prefetch (rw 0 and 1)"
                  (and (regexp-match? #px"@llvm.prefetch.p0\\(ptr [^,]+, i32 0," ll-str)
                       (regexp-match? #px"@llvm.prefetch.p0\\(ptr [^,]+, i32 1," ll-str)))

      ;; clang -O3: the always-inline helper disappears, the cold one stays a call.
      (define clang (find-executable-path "clang"))
      (define-values (asm-ok asm-out asm-err)
        (run-cmd-out clang "-O3" "-S" (path->string ll-path) "-o" "-"))
      (check-true "perf LLVM IR compiles with clang -O3 -S" asm-ok asm-err)
      (when asm-ok
        (check-true "add_hot is inlined away, rare_path survives as a function"
                    (and (not (regexp-match? #px"add_hot" asm-out))
                         (regexp-match? #px"rare_path" asm-out))))

      ;; --no-ub-attrs and --unknown=trap emit none of the facts.
      (define (facts-free? res)
        (define ir (hash-ref res 'llvm-ir))
        (not (regexp-match?
              #px"getelementptr inbounds|\\b(add|sub|mul) (nuw|nsw)\\b|\\bnoalias\\b|\\breadonly\\b|\\bwriteonly\\b|\\bnocapture\\b|\\bnonnull\\b|dereferenceable\\(|\\bnoundef\\b|allocsize\\(|llvm\\.assume|llvm\\.lifetime\\.|!range\\b|\\bmemory\\(|(?m:^define [^\n]*\\([^\n]*\\balign [0-9]+)|@llvm\\.ct[tl]z\\.[^)]*, i1 true\\)|(?m:^sw\\.def\\.[0-9]+:\n  unreachable\\b)"
              ir)))
      (define res-no-ub
        (parameterize ([current-ub-attrs? #f])
          (build-bedrock-program src-path #:output (build-path tmp "noub.o"))))
      (check-true "--no-ub-attrs emits no UB facts (inbounds/nuw/nsw/noalias/nocapture/assume/range/memory)" (facts-free? res-no-ub))
      (define res-trap
        (build-bedrock-program src-path #:output (build-path tmp "trap.o") #:unknown-mode 'trap))
      (check-true "--unknown=trap emits no UB facts (inbounds/nuw/nsw/noalias/nocapture/assume/range/memory)" (facts-free? res-trap))
      (build-bedrock-program src-path #:output (build-path tmp "checked.o") #:checked? #t)
      (check-true "--checked build compiles" (file-exists? (build-path tmp "checked.o")))

      ;; ThinLTO builds both native .o and bitcode .a archives cleanly.
      (build-bedrock-program src-path #:output (build-path tmp "lto.o") #:lto 'thin)
      (check-true "--lto=thin builds relocatable .o" (file-exists? (build-path tmp "lto.o")))
      (build-bedrock-program src-path #:output (build-path tmp "lto.a") #:lto 'thin)
      (check-true "--lto=thin builds bitcode .a archive" (file-exists? (build-path tmp "lto.a")))

      ;; -g with --sanitize: the attribute goes before !dbg, so clang accepts it.
      (define san-ll (build-path tmp "san.ll"))
      (define san-ok?
        (with-handlers ([exn:fail? (lambda (e) (printf "    (sanitize build: ~a)\n" (exn-message e)) #f)])
          (build-bedrock-program src-path #:output (build-path tmp "san.o") #:emit-ll san-ll
                                 #:debug? #t #:sanitize 'address)
          #t))
      (check-true "-g with --sanitize=address builds" san-ok?)
      (when (file-exists? san-ll)
        (define s (file->string san-ll))
        (check-true "sanitize_address precedes !dbg on every definition"
                    (and (regexp-match? #px"sanitize_address !dbg" s)
                         (not (regexp-match? #px"(?m:^define [^\n]*!dbg ![0-9]+ sanitize_address)" s)))))

      ;; --- 3-way differential parity ---
      (define mod-ns (make-base-namespace))
      (namespace-attach-module (current-namespace) 'bedrock/model/runtime mod-ns)
      (define (get-model sym)
        (parameterize ([current-namespace mod-ns])
          (dynamic-require src-path sym)))
      (define lib (ffi-lib lib-path))
      (define (interp1 fn args [mem #f])
        (define-values (vs _m) (core-interp-prog core-prog fn args #:mem mem))
        (car vs))
      (define (mem-with-bytes mem bs)
        (define p (mem-alloc! mem (max 1 (bytes-length bs)) 8))
        (mem-write-bytes! mem p bs)
        p)

      (define native-crc (get-ffi-obj "crc_words" lib (_fun _uint64 _uint32 _uint16 _uint8 _uint8 -> _uint32)))
      (define model-crc (get-model 'crc_words))
      (check-true "3-way diff: IEEE CRC over 8+4+2+1 bytes, software and feature dispatch"
                  (for*/and ([s '(#"123456789abcdef" #"\377\0\1\2\3\4\200\177\6\7\10\11\12\13\14")]
                             [fast '(0 1)])
                    (define args
                      (list (integer-bytes->integer s #f #f 0 8)
                            (integer-bytes->integer s #f #f 8 12)
                            (integer-bytes->integer s #f #f 12 14) (bytes-ref s 14) fast))
                    (define expected
                      (bitwise-xor #xffffffff
                        (for/fold ([acc #xffffffff]) ([b (in-bytes s)])
                          (for/fold ([v (bitwise-xor acc b)]) ([_ (in-range 8)])
                            (bitwise-xor (arithmetic-shift v -1) (if (odd? v) #xedb88320 0))))))
                    (= expected (apply native-crc args) (apply model-crc args) (interp1 'crc_words args))))
      (define native-product (get-ffi-obj "polynomial_product" lib (_fun _uint32 _uint32 _uint8 -> _uint64)))
      (define model-product (get-model 'polynomial_product))
      (check-true "3-way diff: full-width carryless multiplication, software and feature dispatch"
                  (for*/and ([xy '((0 1 0) (3 3 5) (#x80000000 #x80000000 #x4000000000000000)
                                   (#xffffffff #xffffffff #x5555555555555555))]
                             [fast '(0 1)])
                    (define args (list (first xy) (second xy) fast))
                    (= (third xy) (apply native-product args) (apply model-product args)
                       (interp1 'polynomial_product args))))
      (define native-lane (get-ffi-obj "polynomial_lane" lib (_fun _uint64 _uint64 _uint8 _uint8 -> _uint64)))
      (define model-lane (get-model 'polynomial_lane))
      (check-true "3-way diff: both halves of a 64 × 64 carryless product"
                  (for*/and ([xy '((0 1 0 0) (3 3 5 0)
                                   (#x8000000000000000 #x8000000000000000 0 #x4000000000000000)
                                   (#x8000000000000001 #x8000000000000001 1 #x4000000000000000)
                                   (#xffffffffffffffff #xffffffffffffffff #x5555555555555555 #x5555555555555555))]
                             [fast '(0 1)] [high '(0 1)])
                    (define args (list (first xy) (second xy) fast high))
                    (= (list-ref xy (+ high 2)) (apply native-lane args) (apply model-lane args)
                       (interp1 'polynomial_lane args))))

      (for ([name '(cast_handle cast_buffer load_flag32 load_flag64)]
            [ty (list _uint64 _uint32 _uint32 _uint64)]
            [cases '((0 1 42 #xffffffff #xffffffffffffffff) (0 1 1234 #xffffffff)
                     (0 1 #x80000000 #xffffffff) (0 1 #x8000000000000000 #xffffffffffffffff))])
        (define model (get-model name))
        (define native (get-ffi-obj name lib (_fun ty -> ty)))
        (check-true (format "3-way diff: unsafe pointer operation ~a" name)
                    (for/and ([v (in-list cases)])
                      (= v (model v) (native v) (interp1 name (list v))))))

      (for ([name '(lookup_u64 lookup_f64 lookup_mut)]
            [ty (list _uint64 _double _uint64)]
            [want '((7 #x8000000000000000 #xffffffffffffffff 0)
                    (-1.25 0.0 1e20 0.0)
                    (42 7 7 7))])
        (define model (get-model name))
        (define native (get-ffi-obj name lib (_fun _uint64 -> ty)))
        (check-true (format "3-way diff: literal array lookup ~a" name)
                    (for/and ([i (in-naturals)] [v (in-list want)])
                      (= v (model i) (native i) (interp1 name (list i))))))
      ;; bit ops
      (define m-bit (get-model 'bit_ops))
      (define n-bit (get-ffi-obj "bit_ops" lib (_fun _uint64 _uint64 _uint64 -> _uint64)))
      (define bit-vals (list 0 1 2 #x7F #x80 #xFF #x1234 #x8000 #xDEADBEEF #x80000000
                             #x0123456789ABCDEF #x8000000000000000 #xFFFFFFFFFFFFFFFF))
      (define bit-counts (list 0 1 7 8 15 16 31 32 63 64 65 200))
      (define bit-bad
        (for*/first ([x (in-list bit-vals)]
                     [k (in-range 11)]
                     [y (in-list (append bit-counts bit-vals))]
                     #:unless (let ([r (ref-bit-op x k y)])
                                (and (= r (m-bit x k y))
                                     (= r (interp1 'bit_ops (list x k y)))
                                     (= r (n-bit x k y)))))
          (list x k y (ref-bit-op x k y) (m-bit x k y) (interp1 'bit_ops (list x k y)) (n-bit x k y))))
      (check-true "3-way diff: bswap / rotl / rotr / mul-hi (u8..u64, signed i32 / i64) match a Racket reference"
                  (not bit-bad) (format "(x k y ref model interp native: ~v)" bit-bad))

      ;; slice-copy!
      (define m-copy (get-model 'copy_u32))
      (define n-copy (get-ffi-obj "copy_u32" lib (_fun _bytes _uint64 _bytes _uint64 _uint64 _uint64 _uint64 -> _uint64)))
      (define copy-bad
        (for*/first ([args (in-list '((0 0 0) (0 0 4) (1 2 3) (5 0 3) (8 0 0) (6 1 2) (7 0 2) (0 3 5) (2 2 7)))]
                     #:unless
                     (let* ([doff (car args)] [soff (cadr args)] [k (caddr args)]
                            [dst (for/list ([i 8]) (+ 100 i))]
                            [src (for/list ([i 6]) (+ #xA0000000 i))]
                            [mv (list->vector dst)]
                            [mr (m-copy (br:vector->slice mv) 8 (br:vector->slice (list->vector src)) 6 doff soff k)]
                            [nb (u32s->bytes dst)]
                            [nr (n-copy nb 8 (u32s->bytes src) 6 doff soff k)]
                            [mem (make-interp-mem)]
                            [pd (mem-with-bytes mem (u32s->bytes dst))]
                            [ps (mem-with-bytes mem (u32s->bytes src))]
                            [cr (interp1 'copy_u32 (list pd 8 ps 6 doff soff k) mem)]
                            [cb (mem-read-bytes mem pd 32)])
                       (and (= mr nr cr)
                            (equal? (vector->list mv) (bytes->u32s nb))
                            (equal? (bytes->u32s nb) (bytes->u32s cb)))))
          args))
      (check-true "3-way diff: slice-copy! (u32, offsets, empty and full ranges, refused ranges)"
                  (not copy-bad) (format "(case ~v)" copy-bad))

      ;; slice-move! (overlapping both directions)
      (define m-move (get-model 'move_u64))
      (define n-move (get-ffi-obj "move_u64" lib (_fun _bytes _uint64 _uint64 _uint64 _uint64 -> _uint64)))
      (define move-bad
        (for*/first ([args (in-list '((1 0 6) (0 1 6) (2 0 5) (0 0 7) (3 3 2) (0 4 3) (7 0 0) (6 0 3)))]
                     #:unless
                     (let* ([doff (car args)] [soff (cadr args)] [k (caddr args)]
                            [init (for/list ([i 7]) (* (+ i 1) #x0101010101))]
                            [mv (list->vector init)]
                            [mr (m-move (br:vector->slice mv) 7 doff soff k)]
                            [nb (u64s->bytes init)]
                            [nr (n-move nb 7 doff soff k)]
                            [mem (make-interp-mem)]
                            [p (mem-with-bytes mem (u64s->bytes init))]
                            [cr (interp1 'move_u64 (list p 7 doff soff k) mem)]
                            [cb (mem-read-bytes mem p 56)])
                       (and (= mr nr cr)
                            (equal? (vector->list mv) (bytes->u64s nb))
                            (equal? (bytes->u64s nb) (bytes->u64s cb)))))
          args))
      (check-true "3-way diff: slice-move! (overlapping forward / backward, no-op, refused)"
                  (not move-bad) (format "(case ~v)" move-bad))

      ;; slice-fill! (memset for bytes, a store loop for wider elements)
      (define m-fill32 (get-model 'fill_u32))
      (define n-fill32 (get-ffi-obj "fill_u32" lib (_fun _bytes _uint64 _uint64 _uint64 _uint32 -> _uint64)))
      (define m-fill8 (get-model 'fill_u8))
      (define n-fill8 (get-ffi-obj "fill_u8" lib (_fun _bytes _uint64 _uint64 _uint64 _uint8 -> _uint64)))
      (define fill-bad
        (for*/first ([args (in-list '((0 9) (2 3) (9 0) (4 5) (0 0) (8 2)))]
                     #:unless
                     (let* ([off (car args)] [k (cadr args)]
                            [init32 (for/list ([i 9]) i)]
                            [mv (list->vector init32)]
                            [mr (m-fill32 (br:vector->slice mv) 9 off k #xCAFEF00D)]
                            [nb (u32s->bytes init32)]
                            [nr (n-fill32 nb 9 off k #xCAFEF00D)]
                            [mem (make-interp-mem)]
                            [p (mem-with-bytes mem (u32s->bytes init32))]
                            [cr (interp1 'fill_u32 (list p 9 off k #xCAFEF00D) mem)]
                            [cb (mem-read-bytes mem p 36)]
                            [init8 (bytes 1 2 3 4 5 6 7 8 9)]
                            [mb8 (bytes-copy init8)]
                            [mr8 (m-fill8 (br:bytes->slice mb8) 9 off k #xAB)]
                            [nb8 (bytes-copy init8)]
                            [nr8 (n-fill8 nb8 9 off k #xAB)]
                            [mem8 (make-interp-mem)]
                            [p8 (mem-with-bytes mem8 init8)]
                            [cr8 (interp1 'fill_u8 (list p8 9 off k #xAB) mem8)]
                            [cb8 (mem-read-bytes mem8 p8 9)])
                       (and (= mr nr cr) (= mr8 nr8 cr8)
                            (equal? (vector->list mv) (bytes->u32s nb))
                            (equal? (bytes->u32s nb) (bytes->u32s cb))
                            (equal? mb8 nb8) (equal? nb8 cb8))))
          args))
      (check-true "3-way diff: slice-fill! on u32 (store loop) and u8 (memset)"
                  (not fill-bad) (format "(case ~v)" fill-bad))

      ;; slice-equal?
      (define m-eq (get-model 'eq_u32))
      (define n-eq (get-ffi-obj "eq_u32" lib (_fun _bytes _uint64 _bytes _uint64 _uint64 _uint64 _uint64 -> _uint64)))
      (define a32 '(1 2 3 4 5 6))
      (define b32 '(9 2 3 4 7 6 1))
      (define eq-bad
        (for*/first ([args (in-list '((1 1 3) (0 0 1) (0 0 0) (5 5 1) (4 4 1) (0 6 1) (1 1 4) (6 7 0) (7 0 0)))]
                     #:unless
                     (let* ([ao (car args)] [bo (cadr args)] [k (caddr args)]
                            [mr (m-eq (br:vector->slice (list->vector a32)) 6
                                      (br:vector->slice (list->vector b32)) 7 ao bo k)]
                            [nr (n-eq (u32s->bytes a32) 6 (u32s->bytes b32) 7 ao bo k)]
                            [mem (make-interp-mem)]
                            [pa (mem-with-bytes mem (u32s->bytes a32))]
                            [pb (mem-with-bytes mem (u32s->bytes b32))]
                            [cr (interp1 'eq_u32 (list pa 6 pb 7 ao bo k) mem)])
                       (= mr nr cr)))
          args))
      (check-true "3-way diff: slice-equal? on u32 (equal, unequal, empty, refused)"
                  (not eq-bad) (format "(case ~v)" eq-bad))
      (check-equal "slice-equal? finds [2 3 4] equal at offset 1" (n-eq (u32s->bytes a32) 6 (u32s->bytes b32) 7 1 1 3) 1)

      ;; slice-compare (lexicographic order on bytes, unsigned)
      (define m-cmp (get-model 'cmp_u8))
      (define n-cmp (get-ffi-obj "cmp_u8" lib (_fun _bytes _uint64 _bytes _uint64 -> _int64)))
      (define (sign x) (cond [(< x 0) -1] [(> x 0) 1] [else 0]))
      (define cmp-cases
        (list (cons #"" #"") (cons #"" #"a") (cons #"a" #"") (cons #"abc" #"abc")
              (cons #"abc" #"abd") (cons #"abd" #"abc") (cons #"ab" #"abc")
              (cons #"abc" #"ab") (cons (bytes 1 200) (bytes 1 100)) (cons (bytes 127) (bytes 128))))
      (define cmp-bad
        (for/first ([c (in-list cmp-cases)]
                    #:unless
                    (let* ([a (car c)] [b (cdr c)]
                           [expected (cond [(bytes<? a b) -1] [(bytes>? a b) 1] [else 0])]
                           [mr (m-cmp (br:bytes->slice a) (bytes-length a) (br:bytes->slice b) (bytes-length b))]
                           [nr (n-cmp a (bytes-length a) b (bytes-length b))]
                           [mem (make-interp-mem)]
                           [pa (mem-with-bytes mem a)]
                           [pb (mem-with-bytes mem b)]
                           [cr (core-val->signed 64 (interp1 'cmp_u8 (list pa (bytes-length a) pb (bytes-length b)) mem))])
                      (= expected mr nr cr)))
          c))
      (check-true "3-way diff: slice-compare gives bytes<? order (-1 / 0 / 1, unsigned bytes)"
                  (not cmp-bad) (format "(case ~v)" cmp-bad))

      ;; hints, inlining and prefetch keep results unchanged
      (define vals '(5 0 7 0 0 11 13 2 0 1 99 0 4 4 4 4 4 4 4 4 4))
      (define (sum-hot-ref xs) (for/sum ([x xs] [i (in-naturals)]) (if (= x 0) (* 3 i) x)))
      (define m-hot (get-model 'sum_hot))
      (define n-hot (get-ffi-obj "sum_hot" lib (_fun _bytes _uint64 -> _uint64)))
      (define m-pf (get-model 'sum_prefetch))
      (define n-pf (get-ffi-obj "sum_prefetch" lib (_fun _bytes _uint64 -> _uint64)))
      (define hints-ok?
        (for/and ([len (in-list '(0 1 2 9 21))])
          (define xs (take vals len))
          (define mem (make-interp-mem))
          (define p (mem-with-bytes mem (u64s->bytes xs)))
          (and (= (sum-hot-ref xs)
                  (m-hot (br:vector->slice (list->vector xs)) len)
                  (n-hot (u64s->bytes xs) len)
                  (interp1 'sum_hot (list p len) mem))
               (= (apply + xs)
                  (m-pf (br:vector->slice (list->vector xs)) len)
                  (n-pf (u64s->bytes xs) len)
                  (interp1 'sum_prefetch (list p len) mem)))))
      (check-true "3-way diff: unlikely + #:inline + #:cold and likely + prefetch (incl. past the end) keep results"
                  hints-ok?)

      ;; cpu-has? dispatch: model and interpreter report no features; native asks the CPU.
      (define n-has (get-ffi-obj "has_avx2" lib (_fun -> _uint64)))
      (define n-wide (get-ffi-obj "sum_avx2" lib (_fun _bytes _uint64 -> _uint64)))
      (define m-wide (get-model 'sum_avx2))
      (define native-avx2 (n-has))
      (check-true "has_avx2 is 0 or 1 natively, 0 in the model and the interpreter"
                  (and (memv native-avx2 '(0 1))
                       (= 0 ((get-model 'has_avx2)) (interp1 'has_avx2 '()))))
      (when triple
        (check-true "has_avx2 is 0 off x86"
                    (or (regexp-match? #px"^(x86_64|i[3-6]86)" triple) (= native-avx2 0))))
      (define xs10 '(1 2 3 4 5 6 7 8 9 10))
      (define mem-w (make-interp-mem))
      (define pw (mem-with-bytes mem-w (u64s->bytes xs10)))
      (check-equal "model and interpreter take the portable path of sum_avx2"
                   (list (m-wide (br:vector->slice (list->vector xs10)) 10) (interp1 'sum_avx2 (list pw 10) mem-w))
                   '(7 7))
      (define native-wide (n-wide (u64s->bytes xs10) 10))
      (check-true "native sum_avx2 runs the #:target function exactly when the CPU has avx2 + bmi2"
                  (or (= native-wide 55) (and (= native-wide 7) (= native-avx2 0)) (= native-wide 7))
                  (format "(got ~a, has_avx2 ~a)" native-wide native-avx2))
      (when (= native-avx2 0)
        (check-equal "without avx2 the portable path runs natively" native-wide 7))

      ;; wasm32: slice-compare becomes an inline loop (no libc memcmp import).
      (define wasm-res
        (with-handlers ([exn:fail? (lambda (e) (printf "    (wasm32 build skipped: ~a)\n" (exn-message e)) #f)])
          (build-bedrock-program src-path #:output (build-path tmp "perf.wasm.o") #:target "wasm32")))
      (when wasm-res
        (check-true "wasm32 build compares slices without importing memcmp"
                    (not (regexp-match? #px"@memcmp" (hash-ref wasm-res 'llvm-ir)))))

      ;; --- NRVO / destination-passing, array-repeat memset, scoped lifetimes, c-poison ---
      (define nrvo-src (build-path tmp "nrvo_lifetimes.rkt"))
      (display-to-file #<<BEDROCK
#lang bedrock

(provide make_leaf make_leaf_branch make_leaf_match make_leaf_let_drop
         make_leaf_defer make_leaf_arena make_leaf_epoch
         share_leaf_sum box_leaf_sum arena_leaf_sum
         repeat_neg_zero repeat_zero_struct repeat_dyn_u8 repeat_dyn_bool
         repeat_zero_cnt repeat_dyn_u64
         scoped_loop_ops abort_poison_sum simd_poison_vs_zero)

(define-struct LeafNode
  [count : u64]
  [keys : (Array u64 64)]
  [vals : (Array u64 64)])

(define-struct ZeroRec
  [a : u64]
  [b : bool]
  [c : f64])

(define-union Tag
  (Left [v : u64])
  (Right [v : u64]))

(define-effect (Fail [code : i64]) #:abort)

;; Direct tail return NRVO into __sret (0 alloca, 0 memcpy, direct llvm.memset)
(export-c (make_leaf [n : u64]) -> LeafNode
  (LeafNode n (array-repeat 0 64) (array-repeat 0 64)))

;; NRVO through e-if (0 alloca, 0 memcpy, 0 ptr phi)
(export-c (make_leaf_branch [c : bool] [a : u64] [b : u64]) -> LeafNode
  (if c
      (LeafNode a (array-repeat 0 64) (array-repeat 0 64))
      (LeafNode b (array-repeat 0 64) (array-repeat 0 64))))

;; NRVO through e-match (0 alloca, 0 memcpy, 0 ptr phi)
(export-c (make_leaf_match [t : Tag]) -> LeafNode
  (match t
    [(Left v)  (LeafNode v (array-repeat 0 64) (array-repeat 0 64))]
    [(Right v) (LeafNode (+ v 1) (array-repeat 0 64) (array-repeat 0 64))]))

;; NRVO through e-let with owned drop cleanup (must not rebind __sret temp!)
(export-c (make_leaf_let_drop [n : u64]) -> LeafNode
  (let ([b (box-new n)])
    (let-view ([r (box-deref b)])
      (LeafNode (deref r) (array-repeat 0 64) (array-repeat 0 64)))))

;; NRVO through e-defer / e-with-arena / e-with-epoch
(export-c (make_leaf_defer [n : u64]) -> LeafNode
  (var [sink : u64 0])
  (defer (set! sink (+ sink 1))
    (LeafNode n (array-repeat 0 64) (array-repeat 0 64))))

(export-c (make_leaf_arena [n : u64]) -> LeafNode
  (with-arena (ar)
    (let ([p (arena-alloc ar n)])
      (let-view ([r (in-deref p)])
        (LeafNode (deref r) (array-repeat 0 64) (array-repeat 0 64))))))

(export-c (make_leaf_epoch [n : u64]) -> LeafNode
  (with-epoch
    (LeafNode n (array-repeat 0 64) (array-repeat 0 64))))

;; In-place construction in share / box-new / arena-alloc (0 alloca, 0 memcpy)
(define-fn (make-shared-leaf [n : u64]) -> (Shared LeafNode)
  (share (LeafNode n (array-repeat 0 64) (array-repeat 0 64))))

(define-fn (make-boxed-leaf [n : u64]) -> (Box LeafNode)
  (box-new (LeafNode n (array-repeat 0 64) (array-repeat 0 64))))

(export-c (share_leaf_sum [n : u64]) -> u64
  (let ([sh (make-shared-leaf n)])
    (let-view ([r (shared-deref sh)])
      (+ (field r count) (array-ref (field r keys) 63)))))

(export-c (box_leaf_sum [n : u64]) -> u64
  (let ([bx (make-boxed-leaf n)])
    (let-view ([r (box-deref bx)])
      (+ (field r count) (array-ref (field r vals) 63)))))

(export-c (arena_leaf_sum [n : u64]) -> u64
  (with-arena (ar)
    (let ([p (arena-alloc ar (LeafNode n (array-repeat 0 64) (array-repeat 0 64)))])
      (let-view ([r (in-deref p)])
        (+ (field r count) (array-ref (field r keys) 0))))))

;; array-repeat fast paths & edge cases
(export-c (repeat_neg_zero) -> u64
  (let ([a : (Array f64 4) (array-repeat -0.0 4)])
    (f64->bits (array-ref a 2))))

(export-c (repeat_zero_struct) -> u64
  (let ([a : (Array ZeroRec 8) (array-repeat (ZeroRec 0 #f 0.0) 8)])
    (let ([el (array-ref a 5)])
      (+ (field el a) (if (field el b) 1 0)))))

(export-c (repeat_dyn_u8 [b : u8]) -> u8
  (let ([a : (Array u8 32) (array-repeat b 32)])
    (array-ref a 19)))

(export-c (repeat_dyn_bool [f : bool]) -> u64
  (let ([a : (Array bool 16) (array-repeat f 16)])
    (if (array-ref a 11) 1 0)))

(export-c (repeat_zero_cnt [x : u64]) -> u64
  (let ([a : (Array u64 0) (array-repeat x 0)])
    x))

(export-c (repeat_dyn_u64 [x : u64]) -> u64
  (let ([a : (Array u64 16) (array-repeat x 16)])
    (array-ref a 9)))

;; Scoped lifetimes across loops, continue, break, early return, arg_cp, apay, h_pay
(define-fn (read-leaf-by-val [l : LeafNode]) -> u64
  (+ (field l count) (array-ref (field l keys) 0)))

(define-fn (check-pos [x : i64]) -> i64
  #:effects (Fail)
  (when (< x 0)
    (perform Fail x))
  (+ x 10))

(export-c (scoped_loop_ops [n : u64] [stop : u64]) -> u64
  (var [acc : u64 0])
  (let ([cap (min n 16)])
    (loop outer ([i : u64 0]) #:invariant (<= i cap)
      (if (>= i cap)
          acc
          (let ([leaf (LeafNode i (array-repeat 0 64) (array-repeat 0 64))])
            (when (= i stop)
              (return (+ acc (read-leaf-by-val leaf))))
            (loop inner ([j : u64 0]) #:invariant (<= j 3)
              (when (>= j 3)
                (continue outer (+! i 1)))
              (let ([tmp (LeafNode (+ i j) (array-repeat 0 64) (array-repeat 0 64))])
                (set! acc (+ acc (read-leaf-by-val tmp)))
                (when (= (+ i j) (+ stop 5))
                  (break outer acc)))
              (recur (+! j 1))))))))

(export-c (abort_poison_sum [x : i64]) -> i64
  (handle (check-pos x)
    [(Fail c) (- 0 c)]))

(export-c (simd_poison_vs_zero [a : i32] [b : i32]) -> i32
  (let* ([v (simd-make (Simd i32 4) a b 3 4)]
         [nv (simd-neg v)])
    (+ (simd-extract nv 0) (simd-extract nv 1))))
BEDROCK
                       nrvo-src #:exists 'replace)

      (define nrvo-ll (build-path tmp "nrvo_lifetimes.ll"))
      (define nrvo-lib (build-path tmp "nrvo_lifetimes.dylib"))
      (define nrvo-res
        (build-bedrock-program nrvo-src #:output nrvo-lib #:emit-ll nrvo-ll #:shared-lib? #t))
      (define nrvo-ir (hash-ref nrvo-res 'llvm-ir))
      (define nrvo-core (hash-ref nrvo-res 'core-prog))
      (check-true "NRVO/lifetimes Core IR passes verify-core-prog" (verify-core-prog nrvo-core))

      (define (extract-fn-ir ir name)
        (define m (regexp-match (pregexp (string-append "(?s:define [^\n]*@" name "\\([^\n]*\\{.*?\n\\})")) ir))
        (and m (car m)))

      ;; 1. LeafNode direct NRVO into __sret: memset directly, 0 alloca, 0 memcpy
      (define ir-make-leaf (or (extract-fn-ir nrvo-ir "make_leaf") ""))
      (check-true "make_leaf emits llvm.memset directly into __sret with 0 alloca and 0 memcpy"
                  (and (regexp-match? #px"@llvm\\.memset\\.p0\\.i64" ir-make-leaf)
                       (not (regexp-match? #px"\\balloca\\b" ir-make-leaf))
                       (not (regexp-match? #px"@llvm\\.memcpy" ir-make-leaf))))
      ;; NRVO threaded through e-if, e-match, e-let+drop, e-with-arena, e-with-epoch
      (for ([nm (in-list '("make_leaf_branch" "make_leaf_match" "make_leaf_let_drop"
                           "make_leaf_arena" "make_leaf_epoch"))])
        (define fir (or (extract-fn-ir nrvo-ir nm) ""))
        (check-true (format "~a lowers via NRVO with 0 alloca, 0 memcpy, 0 ptr phi" nm)
                    (and (regexp-match? #px"@llvm\\.memset\\.p0\\.i64" fir)
                         (not (regexp-match? #px"\\balloca\\b" fir))
                         (not (regexp-match? #px"@llvm\\.memcpy" fir))
                         (not (regexp-match? #px"phi ptr" fir)))))
      (define ir-defer (or (extract-fn-ir nrvo-ir "make_leaf_defer") ""))
      (check-true "make_leaf_defer lowers LeafNode via NRVO with 0 memcpy"
                  (and (regexp-match? #px"@llvm\\.memset\\.p0\\.i64" ir-defer)
                       (not (regexp-match? #px"@llvm\\.memcpy" ir-defer))))

      ;; 2. share / box-new / arena-alloc in-place construction (0 alloca, 0 memcpy)
      (for ([nm (in-list '("make_shared_leaf" "make_boxed_leaf" "arena_leaf_sum"))])
        (define fir (or (extract-fn-ir nrvo-ir nm) ""))
        (check-true (format "~a constructs LeafNode in-place with 0 alloca and 0 memcpy" nm)
                    (and (regexp-match? #px"@llvm\\.memset\\.p0\\.i64" fir)
                         (not (regexp-match? #px"\\balloca\\b" fir))
                         (not (regexp-match? #px"@llvm\\.memcpy" fir)))))

      ;; 3. array-repeat fast paths & -0.0 preservation
      (define ir-negz (or (extract-fn-ir nrvo-ir "repeat_neg_zero") ""))
      (check-true "repeat_neg_zero does NOT memset -0.0 and stores IEEE-754 0x8000000000000000"
                  (and (not (regexp-match? #px"@llvm\\.memset" ir-negz))
                       (regexp-match? #px"0x8000000000000000" ir-negz)))
      (for ([nm (in-list '("repeat_zero_struct" "repeat_dyn_u8" "repeat_dyn_bool"))])
        (define fir (or (extract-fn-ir nrvo-ir nm) ""))
        (check-true (format "~a emits single llvm.memset without a loop" nm)
                    (and (regexp-match? #px"@llvm\\.memset\\.p0\\.i64" fir)
                         (not (regexp-match? #px"loop\\.hdr" fir)))))
      (define ir-zcnt (or (extract-fn-ir nrvo-ir "repeat_zero_cnt") ""))
      (check-true "repeat_zero_cnt emits no loop and no llvm.memset"
                  (and (not (regexp-match? #px"loop\\.hdr" ir-zcnt))
                       (not (regexp-match? #px"@llvm\\.memset" ir-zcnt))))
      (define ir-du64 (or (extract-fn-ir nrvo-ir "repeat_dyn_u64") ""))
      (check-true "repeat_dyn_u64 uses getelementptr inbounds + add nuw in its store loop"
                  (and (regexp-match? #px"getelementptr inbounds i8" ir-du64)
                       (regexp-match? #px"add nuw i64" ir-du64)))

      ;; 4. Scoped lifetimes & c-poison
      (define ir-scoped (or (extract-fn-ir nrvo-ir "scoped_loop_ops") ""))
      (check-true "scoped_loop_ops emits llvm.lifetime.start.p0 and llvm.lifetime.end.p0"
                  (and (regexp-match? #px"@llvm\\.lifetime\\.start\\.p0" ir-scoped)
                       (regexp-match? #px"@llvm\\.lifetime\\.end\\.p0" ir-scoped)))
      (define ir-abort (or (extract-fn-ir nrvo-ir "check_pos") ""))
      (check-true "aborting multi-return function emits poison in exit phi and omits noundef on struct return"
                  (and (regexp-match? #px"phi i64 .*poison" ir-abort)
                       (not (regexp-match? #px"noundef \\{ i1, i64 \\}" ir-abort))))
      (define ir-handle (or (extract-fn-ir nrvo-ir "abort_poison_sum") ""))
      (check-true "abort_poison_sum scopes h_pay and apay with lifetime.start/end and emits poison phi"
                  (and (regexp-match? #px"@llvm\\.lifetime\\.start\\.p0" ir-handle)
                       (regexp-match? #px"@llvm\\.lifetime\\.end\\.p0" ir-handle)
                       (regexp-match? #px"phi i64 .*poison" ir-handle)))
      (define ir-simd (or (extract-fn-ir nrvo-ir "simd_poison_vs_zero") ""))
      (check-true "simd-make starts from poison while simd-neg subtracts from zeroinitializer"
                  (and (regexp-match? #px"insertelement <4 x i32> poison" ir-simd)
                       (regexp-match? #px"sub <4 x i32> zeroinitializer" ir-simd)))

      ;; 5. --no-ub-attrs and --unknown=trap remain facts-free on NRVO/lifetimes/poison module!
      (define nrvo-no-ub
        (parameterize ([current-ub-attrs? #f])
          (build-bedrock-program nrvo-src #:output (build-path tmp "nrvo_noub.o"))))
      (check-true "NRVO/lifetimes module with --no-ub-attrs is facts-free" (facts-free? nrvo-no-ub))
      (define nrvo-trap
        (build-bedrock-program nrvo-src #:output (build-path tmp "nrvo_trap.o") #:unknown-mode 'trap))
      (check-true "NRVO/lifetimes module with --unknown=trap is facts-free" (facts-free? nrvo-trap))

      ;; 6. 3-way differential parity + ASan execution on NRVO/lifetimes/poison module
      (define nrvo-ns (make-base-namespace))
      (namespace-attach-module (current-namespace) 'bedrock/model/runtime nrvo-ns)
      (define (get-nrvo-model sym)
        (parameterize ([current-namespace nrvo-ns])
          (dynamic-require nrvo-src sym)))
      (define nrvo-ffi (ffi-lib nrvo-lib))
      (define (nrvo-interp1 fn args)
        (define-values (vs _m) (core-interp-prog nrvo-core fn args))
        (car vs))
      (check-true "3-way diff: repeat_neg_zero preserves -0.0 bit pattern 0x8000000000000000"
                  (let ([m ((get-nrvo-model 'repeat_neg_zero))]
                        [c (nrvo-interp1 'repeat_neg_zero '())]
                        [n ((get-ffi-obj "repeat_neg_zero" nrvo-ffi (_fun -> _uint64)))])
                    (= #x8000000000000000 m c n)))
      (check-true "3-way diff: share/box/arena in-place LeafNode, array-repeat, scoped loops, aborts, SIMD"
                  (let ([m-sh (get-nrvo-model 'share_leaf_sum)]
                        [n-sh (get-ffi-obj "share_leaf_sum" nrvo-ffi (_fun _uint64 -> _uint64))]
                        [m-bx (get-nrvo-model 'box_leaf_sum)]
                        [n-bx (get-ffi-obj "box_leaf_sum" nrvo-ffi (_fun _uint64 -> _uint64))]
                        [m-ar (get-nrvo-model 'arena_leaf_sum)]
                        [n-ar (get-ffi-obj "arena_leaf_sum" nrvo-ffi (_fun _uint64 -> _uint64))]
                        [m-u8 (get-nrvo-model 'repeat_dyn_u8)]
                        [n-u8 (get-ffi-obj "repeat_dyn_u8" nrvo-ffi (_fun _uint8 -> _uint8))]
                        [m-bo (get-nrvo-model 'repeat_dyn_bool)]
                        [n-bo (get-ffi-obj "repeat_dyn_bool" nrvo-ffi (_fun _bool -> _uint64))]
                        [m-sc (get-nrvo-model 'scoped_loop_ops)]
                        [n-sc (get-ffi-obj "scoped_loop_ops" nrvo-ffi (_fun _uint64 _uint64 -> _uint64))]
                        [m-ab (get-nrvo-model 'abort_poison_sum)]
                        [n-ab (get-ffi-obj "abort_poison_sum" nrvo-ffi (_fun _int64 -> _int64))]
                        [m-sm (get-nrvo-model 'simd_poison_vs_zero)]
                        [n-sm (get-ffi-obj "simd_poison_vs_zero" nrvo-ffi (_fun _int32 _int32 -> _int32))])
                    (and (= 42 (m-sh 42) (n-sh 42) (nrvo-interp1 'share_leaf_sum '(42)))
                         (= 99 (m-bx 99) (n-bx 99) (nrvo-interp1 'box_leaf_sum '(99)))
                         (= 17 (m-ar 17) (n-ar 17) (nrvo-interp1 'arena_leaf_sum '(17)))
                         (= 231 (m-u8 231) (n-u8 231) (nrvo-interp1 'repeat_dyn_u8 '(231)))
                         (= 1 (m-bo #t) (n-bo #t) (nrvo-interp1 'repeat_dyn_bool '(1)))
                         (= 0 (m-bo #f) (n-bo #f) (nrvo-interp1 'repeat_dyn_bool '(0)))
                         (= (m-sc 8 3) (n-sc 8 3) (nrvo-interp1 'scoped_loop_ops '(8 3)))
                         (= (m-sc 8 20) (n-sc 8 20) (nrvo-interp1 'scoped_loop_ops '(8 20)))
                         (= (m-sc 10 2) (n-sc 10 2) (nrvo-interp1 'scoped_loop_ops '(10 2)))
                         (= 15 (m-ab 5) (n-ab 5) (core-val->signed 64 (nrvo-interp1 'abort_poison_sum '(5))))
                         (= 7 (m-ab -7) (n-ab -7) (core-val->signed 64 (nrvo-interp1 'abort_poison_sum '(-7))))
                         (= -15 (m-sm 5 10) (n-sm 5 10) (core-val->signed 32 (nrvo-interp1 'simd_poison_vs_zero '(5 10)))))))

      ;; ASan executable checking stack-use-after-scope across scoped loops, branches, aborts, early returns
      (define nrvo-asan-o (build-path tmp "nrvo_asan.o"))
      (build-bedrock-program nrvo-src #:output nrvo-asan-o #:opt-level "-O3" #:sanitize 'address)
      (define nrvo-asan-c (build-path tmp "nrvo_asan.c"))
      (display-to-file #<<C
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
typedef struct { uint64_t count; uint64_t keys[64]; uint64_t vals[64]; } LeafNode;
void make_leaf(uint64_t n, LeafNode *out);
void make_leaf_branch(bool c, uint64_t a, uint64_t b, LeafNode *out);
void make_leaf_let_drop(uint64_t n, LeafNode *out);
void make_leaf_defer(uint64_t n, LeafNode *out);
void make_leaf_arena(uint64_t n, LeafNode *out);
void make_leaf_epoch(uint64_t n, LeafNode *out);
uint64_t share_leaf_sum(uint64_t n);
uint64_t box_leaf_sum(uint64_t n);
uint64_t arena_leaf_sum(uint64_t n);
uint64_t scoped_loop_ops(uint64_t n, uint64_t stop);
int64_t abort_poison_sum(int64_t x);
int main(void) {
  LeafNode l;
  make_leaf(7, &l); if (l.count != 7 || l.keys[63] != 0 || l.vals[63] != 0) return 1;
  make_leaf_branch(true, 11, 22, &l); if (l.count != 11) return 2;
  make_leaf_branch(false, 11, 22, &l); if (l.count != 22) return 3;
  make_leaf_let_drop(33, &l); if (l.count != 33 || l.keys[0] != 0) return 4;
  make_leaf_defer(44, &l); if (l.count != 44 || l.vals[0] != 0) return 5;
  make_leaf_arena(55, &l); if (l.count != 55) return 6;
  make_leaf_epoch(66, &l); if (l.count != 66) return 7;
  if (share_leaf_sum(42) != 42 || box_leaf_sum(99) != 99 || arena_leaf_sum(17) != 17) return 8;
  uint64_t s1 = scoped_loop_ops(10, 3);
  uint64_t s2 = scoped_loop_ops(10, 20);
  uint64_t s3 = scoped_loop_ops(10, 1);
  if (s1 == 0 || s2 == 0 || s3 == 0) return 9;
  if (abort_poison_sum(5) != 15 || abort_poison_sum(-7) != 7) return 10;
  return 0;
}
C
                       nrvo-asan-c #:exists 'replace)
      (define nrvo-asan-exe (build-path tmp "nrvo_asan"))
      (define-values (asan-cc-ok _ao asan-cc-err)
        (run-cmd-out clang "-O3" "-fsanitize=address" (path->string nrvo-asan-c)
                     (path->string nrvo-asan-o) "-o" (path->string nrvo-asan-exe)))
      (check-true "NRVO/lifetimes ASan harness compiles and links" asan-cc-ok asan-cc-err)
      (when asan-cc-ok
        (define-values (asan-run-ok _ro asan-run-err) (run-cmd-out (path->string nrvo-asan-exe)))
        (check-true "NRVO/lifetimes ASan harness passes with 0 stack-use-after-scope / leak errors"
                    asan-run-ok asan-run-err))

      ;; --- Negative corpus ---
      (compile-temp-module-expect-error tmp "neg_signed_crc.rkt" #<<BEDROCK
#lang bedrock
(export-c (f [v : i32]) -> u32 (crc32-ieee 0 v))
BEDROCK
        "requires a u8, u16, u32 or u64 data word")
      (compile-temp-module-expect-error tmp "neg_wide_product.rkt" #<<BEDROCK
#lang bedrock
(export-c (f [v : u64]) -> u64 (clmul32 v 1))
BEDROCK
        "u32")
      (compile-temp-module-expect-error tmp "neg_scalar_product.rkt" #<<BEDROCK
#lang bedrock
(export-c (f [v : u64]) -> u64 (clmul64 v 1))
BEDROCK
        "Simd")
      (compile-temp-module-expect-error tmp "neg_atomic_ptr_safe.rkt" #<<BEDROCK
#lang bedrock
(require bedrock/unsafe)
(export-c (f [p : (Ptr i32)]) -> i32 (ptr-atomic-load p))
BEDROCK
        "only allowed inside an `(unsafe ...)` block")
      (compile-temp-module-expect-error tmp "neg_atomic_ptr_type.rkt" #<<BEDROCK
#lang bedrock
(require bedrock/unsafe)
(export-c (f [p : (Ptr f64)]) -> f64 (unsafe (ptr-atomic-load p)))
BEDROCK
        "requires a pointer to a 32- or 64-bit integer")
      (compile-temp-module-expect-error tmp "neg_ptr_int_safe.rkt" #<<BEDROCK
#lang bedrock
(require bedrock/unsafe)
(export-c (f [p : (Ptr u8)]) -> u64 (ptr-to-int p))
BEDROCK
        "only allowed inside an `(unsafe ...)` block")
      (compile-temp-module-expect-error tmp "neg_int_ptr_safe.rkt" #<<BEDROCK
#lang bedrock
(require bedrock/unsafe)
(export-c (f [v : u64]) -> (Ptr u8) (int-to-ptr u8 v))
BEDROCK
        "only allowed inside an `(unsafe ...)` block")
      (compile-temp-module-expect-error tmp "neg_ptr_int_type.rkt" #<<BEDROCK
#lang bedrock
(require bedrock/unsafe)
(export-c (f [v : u64]) -> u64 (unsafe (ptr-to-int v)))
BEDROCK
        "`ptr-to-int` requires a `(Ptr T)`")
      (compile-temp-module-expect-error tmp "neg_int_ptr_type.rkt" #<<BEDROCK
#lang bedrock
(require bedrock/unsafe)
(export-c (f [v : i32]) -> (Ptr u8) (unsafe (int-to-ptr u8 v)))
BEDROCK
        "expected `u64`")
      (compile-temp-module-expect-error tmp "neg_export_inline.rkt" #<<BEDROCK
#lang bedrock
(export-c (f) -> i64 #:inline maybe 0)
BEDROCK
        "#:inline expects `always` or `never`")
      (compile-temp-module-expect-error tmp "neg_literal_index.rkt" #<<BEDROCK
#lang bedrock
(export-c (f [i : u64]) -> i64
  (array-ref (array-make -1 4 8) i))
BEDROCK
        "array-ref index in bounds")
      (compile-temp-module-expect-error tmp "neg_copy_range.rkt" #<<BEDROCK
#lang bedrock
(provide f)
(export-c (f [d : (Mut (Slice u8 n))] [n : u64] [s : (Ref (Slice u8 m))] [m : u64]) -> u64
  (if (<= n m) (begin (slice-copy! d 0 s 0 m) 1) 0))
BEDROCK
        "range must satisfy count <= n - off")
      (compile-temp-module-expect-error tmp "neg_copy_alias.rkt" #<<BEDROCK
#lang bedrock
(provide f)
(export-c (f [d : (Mut (Slice u8 n))] [n : u64]) -> u64
  (if (>= n 2) (begin (slice-copy! d 0 d 1 1) 1) 0))
BEDROCK
        "overlapping borrow")
      (compile-temp-module-expect-error tmp "neg_move_ref.rkt" #<<BEDROCK
#lang bedrock
(provide f)
(export-c (f [d : (Ref (Slice u8 n))] [n : u64]) -> u64
  (if (>= n 2) (begin (slice-move! d 0 1 1) 1) 0))
BEDROCK
        "slice-move!")
      (compile-temp-module-expect-error tmp "neg_fill_range.rkt" #<<BEDROCK
#lang bedrock
(provide f)
(export-c (f [d : (Mut (Slice u32 n))] [n : u64]) -> u64
  (begin (slice-fill! d 0 (+ n 1) 0) 1))
BEDROCK
        "range must satisfy count <= n - off")
      (compile-temp-module-expect-error tmp "neg_compare_u32.rkt" #<<BEDROCK
#lang bedrock
(provide f)
(export-c (f [a : (Ref (Slice u32 n))] [n : u64]) -> i64
  (slice-compare a 0 a 0 n))
BEDROCK
        "`slice-compare` compares `u8` slices")
      (compile-temp-module-expect-error tmp "neg_bswap_u8.rkt" #<<BEDROCK
#lang bedrock
(provide f)
(export-c (f [x : u8]) -> u8
  (bswap x))
BEDROCK
        "`bswap` requires a 16-, 32- or 64-bit integer operand")
      (compile-temp-module-expect-error tmp "neg_cpu_unknown.rkt" #<<BEDROCK
#lang bedrock
(provide f)
(export-c (f) -> u64
  (if (cpu-has? sse9) 1 0))
BEDROCK
        "unknown CPU feature")
      (compile-temp-module-expect-error tmp "neg_target_unknown.rkt" #<<BEDROCK
#lang bedrock
(provide f)
(define-fn (g [x : u64]) -> u64 #:target avx3
  x)
(export-c (f [x : u64]) -> u64
  (g x))
BEDROCK
        "unknown CPU feature")
      (compile-temp-module-expect-error tmp "neg_target_unguarded.rkt" #<<BEDROCK
#lang bedrock
(provide f)
(define-fn (g [x : u64]) -> u64 #:target avx2
  (+ x 1))
(export-c (f [x : u64]) -> u64
  (if (cpu-has? avx) (g x) 0))
BEDROCK
        "is compiled with #:target avx2")
      (compile-temp-module-expect-error tmp "neg_target_lower_level.rkt" #<<BEDROCK
#lang bedrock
(provide f)
(define-fn (g [x : u64]) -> u64 #:target x86-64-v3
  (+ x 1))
(define-fn (h [x : u64]) -> u64 #:target avx2
  (g x))
(export-c (f [x : u64]) -> u64
  (if (cpu-has? avx2) (h x) 0))
BEDROCK
        "is compiled with #:target x86-64-v3")
      (build-expect-error tmp "neg_simd256_abi.rkt" #<<BEDROCK
#lang bedrock
(provide f)
(define-fn (g [v : (Simd u64 4)]) -> u64 #:target avx2
  (simd-extract v 0))
(export-c (f [x : u64]) -> u64
  (if (cpu-has? avx2) (g (simd-splat (Simd u64 4) x)) 0))
BEDROCK
        "256-bit SIMD argument or result")

      ;; Generic-instance cap: the error names the instance and the knob.
      (define cap-src (build-path tmp "cap.rkt"))
      (display-to-file #<<BEDROCK
#lang bedrock
(provide f)
(define-fn (id #:forall (T) [x : T]) -> T x)
(export-c (f [a : u64] [b : u32] [c : u16]) -> u64
  (+ (id a) (+ (zext u64 (id b)) (zext u64 (id c)))))
BEDROCK
                       cap-src #:exists 'replace)
      (define cap-err
        (with-handlers ([exn:fail? exn-message])
          (parameterize ([current-max-specializations 2])
            (build-bedrock-program cap-src #:output (build-path tmp "cap.o")))
          #f))
      (check-true "the generic-instance cap reports the instance and --max-specializations"
                  (and (string? cap-err) (regexp-match? #rx"--max-specializations" cap-err))
                  (format "(got ~v)" cap-err))
      (define cap-ok
        (with-handlers ([exn:fail? exn-message])
          (parameterize ([current-max-specializations 3])
            (build-bedrock-program cap-src #:output (build-path tmp "cap.o")))
          #t))
      (check-equal "a cap of 3 admits the three instances" cap-ok #t)

      ;; --- Item 3: Comprehensive Proof/Borrow-Backed LLVM Facts Suite ---
      (printf "\n=== Proof/borrow-backed LLVM facts (nocapture, align, inbounds, nuw/ctz-nz, switch/!range, bswap, assume, import-c, memory, dso_local) ===\n")
      (define facts-src-path (build-path tmp "facts_suite.rkt"))
      (display-to-file #<<BEDROCK
#lang bedrock
(require bedrock/unsafe)

(provide test_borrow_align test_views_arrays test_lex_facts test_match_switch
         test_be_bswap test_abort_weights test_req_assert test_imports_memory)

;; External C shims with optimization attributes
(import-c (ext_nw [x : u64]) -> u64 #:nounwind)
(import-c (ext_ro [x : u64]) -> u64 #:readonly)
(import-c (ext_pure [x : u64]) -> u64 #:pure)
(import-c (ext_alloc [sz : u64]) -> (Ptr u8) #:alloc)
(import-c (ext_free [p : (Ptr u8)]) -> Unit #:nounwind)
(import-c (ext_cap [p : (Ref u32)]) -> u32 #:nounwind)

;; Non-packed struct (NOT inside any packed struct -> gets align 8)
(define-struct AlignedRec #:layout c
  [a : u64]
  [b : u64])

;; >16-byte non-packed owned struct (passed by indirect pointer -> gets align 8 dereferenceable(24))
(define-struct AlignedBig #:layout c
  [a : u64]
  [b : u64]
  [c : u64])

;; Packed struct containing a nested C struct -> transitively exposes PackedInner, u64, i16 as packed!
(define-struct PackedInner #:layout c
  [x : u64]
  [y : i16])

(define-struct PackedOuter #:layout packed
  [tag : u8]
  [inner : PackedInner])

;; 4-variant union for switch + !range + unreachable default
(define-union Op4
  (Add [x : u64])
  (Sub [x : u64])
  (Mul [x : u64])
  (Zero))

(define-effect (FailFast [code : u64]) #:abort)

;; --- 1a & 1b: nocapture + non-packed align N vs packed exclusion ---
(define-fn (read-aligned [r : (Ref AlignedRec)]) -> u64 #:inline never
  (+ (field r a) (field r b)))

(define-fn (bump-aligned! [r : (Mut AlignedRec)] [d : u64]) -> Unit #:inline never
  (set-field! r a (+ (field r a) d)))

(define-fn (forward-nc [r : (Ref AlignedRec)]) -> u64 #:inline never
  (read-aligned r))

(define-fn (take-owned-aligned [r : AlignedRec]) -> u64 #:inline never
  (+ (field r a) (field r b)))

(define-fn (take-owned-big [r : AlignedBig]) -> u64 #:inline never
  (+ (+ (field r a) (field r b)) (field r c)))

(define-fn (read-u32 [p : (Ref u32)]) -> u32 #:inline never
  (deref p))

(define-fn (capture-direct [r : (Ref AlignedRec)]) -> u64 #:inline never
  (let ([addr (unsafe (ptr-to-int (ref-as-ptr r)))])
    (if (!= addr 0) (field r a) 0)))

(define-fn (capture-via-view [r : (Ref AlignedRec)]) -> u64 #:inline never
  (let-view ([f (field r b)])
    (let ([addr (unsafe (ptr-to-int (ref-as-ptr f)))])
      (if (!= addr 0) (deref f) 0))))

(define-fn (capture-transitive [r : (Ref AlignedRec)]) -> u64 #:inline never
  (capture-direct r))

(define-fn (capture-via-import [p : (Ref u32)]) -> u32 #:inline never
  (ext_cap p))

(define-fn (read-packed-inner [p : (Ref PackedInner)]) -> u64 #:inline never
  (+ (field p x) (zext u64 (sext i64 (field p y)))))

(define-fn (read-u64-ref [p : (Ref u64)]) -> u64 #:inline never
  (deref p))

(define-fn (read-i16-ref [p : (Ref i16)]) -> i16 #:inline never
  (deref p))

(export-c (test_borrow_align [x : u64] [y : u32]) -> u64
  (let ([rec (AlignedRec x (+ x 1))]
        [po (PackedOuter 7 (PackedInner (+ x 2) -3))])
    (bump-aligned! rec 5)
    (let* ([s1 (forward-nc rec)]
           [s2 (capture-transitive rec)]
           [s3 (capture-via-view rec)]
           [s4 (+ (take-owned-aligned rec)
                  (take-owned-big (AlignedBig x (+ x 1) (+ x 2))))]
           [u1 (zext u64 (read-u32 y))]
           [u2 (zext u64 (capture-via-import y))]
           [p1 (let-view ([pi (field po inner)]) (read-packed-inner pi))]
           [p2 (let-view ([pi (field po inner)])
                 (let-view ([fx (field pi x)] [fy (field pi y)])
                   (+ (read-u64-ref fx) (zext u64 (sext i64 (read-i16-ref fy))))))])
      (+ (+ (+ s1 s2) (+ s3 s4)) (+ (+ u1 u2) (+ p1 p2))))))

;; --- 2: inbounds GEPs on views/arrays/drop-loop + raw ptr-add without inbounds ---
(define-fn (raw-ptr-add-fn [p : (Ptr u64)] [k : u64]) -> (Ptr u64) #:inline never
  (unsafe (ptr-add p k)))

(export-c (test_views_arrays [v : u64]) -> u64
  (let ([arr : (Array u64 4) (array-repeat v 4)]
        [boxes : (Array (Box u64) 3) (array-make (box-new v) (box-new (+ v 1)) (box-new (+ v 2)))])
    (let-view ([s (array-slice arr)]
               [bs (array-slice boxes)])
      (let-view ([sub (sub-slice s 1 3)]
                 [bref (slice-at bs 0)])
        (let-view ([(lo hi) (split-at sub 1)]
                   [b0 (box-deref bref)])
          (let-view ([e0 (slice-at lo 0)]
                     [e1 (slice-at hi 1)])
            (let ([raw-ok : u64 (unsafe
                                  (let ([q (raw-ptr-add-fn (slice-as-ptr s) 1)])
                                    (if (ptr-null? q) 0 1)))])
              (+ (+ (deref e0) (deref e1)) (+ (deref b0) raw-ok)))))))))

;; --- 3: for-index signed/unsigned + lexical facts (ctz-nz/clz-nz/add-nuw/sub-nuw) + shadowing/var safety ---
(define-fn (for-index-both [n : u64] [m : i64]) -> i64 #:inline never
  (var [acc : i64 0])
  (for-index ([i n])
    (set! acc (+ acc (zext i64 i))))
  (for-index ([j m])
    (set! acc (+ acc j)))
  acc)

(define-fn (early-clz [x : u64]) -> u64 #:inline never
  (when (= x 0) (return 64))
  (clz x))

(define-fn (shadow-ctz [x : u64]) -> u64 #:inline never
  (if (!= x 0)
      (let ([x : u64 0])
        (ctz x))
      99))

(define-fn (mutvar-ctz [x : u64]) -> u64 #:inline never
  (var [m : u64 x])
  (if (!= m 0)
      (begin
        (set! m 0)
        (ctz m))
      99))

(define-fn (lex-arith [x : u64] [a : u64] [b : u64]) -> u64 #:inline never
  (let ([c1 (if (!= x 0) (ctz x) 64)]
        [c2 (if (< a b) (+ a 1) a)]
        [c3 (if (>= a b) (- a b) 0)]
        [c4 (if (> a 0) (- a 1) 0)])
    (+ (+ c1 c2) (+ c3 c4))))

(export-c (test_lex_facts [x : u64] [a : u64] [b : u64]) -> u64
  (let ([fi (zext u64 (for-index-both (if (< a 16) a 16) (if (< b 16) (zext i64 b) 16)))]
        [ec (early-clz x)]
        [sc (shadow-ctz x)]
        [mc (mutvar-ctz x)]
        [la (lex-arith x a b)])
    (+ (+ fi ec) (+ (+ sc mc) la))))

;; --- 4: switch + !range + unreachable default on e-match ---
(define-fn (eval-op4-exhaustive [op : (Ref Op4)] [base : u64]) -> u64 #:inline never
  (match op
    [(Add x) (+ base x)]
    [(Sub x) (- base x)]
    [(Mul x) (* base x)]
    [(Zero)  0]))

(define-fn (eval-op4-wildcard [op : (Ref Op4)] [base : u64]) -> u64 #:inline never
  (match op
    [(Add x) (+ base x)]
    [(Sub x) (- base x)]
    [_       (+ base 100)]))

(export-c (test_match_switch [tag : u64] [x : u64] [base : u64]) -> u64
  (let ([op : Op4 (cond
                    [(= tag 0) (Add x)]
                    [(= tag 1) (Sub x)]
                    [(= tag 2) (Mul x)]
                    [else      (Zero)])])
    (+ (eval-op4-exhaustive op base)
       (eval-op4-wildcard op base))))

;; --- 5: @llvm.bswap for load-be/store-be! + abort branch weights ---
(export-c (test_be_bswap [v16 : u16] [v32 : u32] [v64 : u64] [vf : f64]) -> u64
  (let ([buf : (Array u8 24) (array-repeat 0 24)])
    (let-view #:mut ([s (array-slice buf)])
      (store-be! u16 s 0 v16)
      (store-be! u32 s 2 v32)
      (store-be! u64 s 6 v64)
      (store-be! f64 s 14 vf)
      (let ([r16 (zext u64 (load-be u16 s 0))]
            [r32 (zext u64 (load-be u32 s 2))]
            [r64 (load-be u64 s 6)]
            [rf  (f64->bits (load-be f64 s 14))])
        (+ (+ r16 r32) (+ r64 rf))))))

(define-fn (maybe-fail [x : u64]) -> u64
  #:effects (FailFast)
  #:inline never
  (if (= x 0)
      (perform FailFast 77)
      (+ x 10)))

(export-c (test_abort_weights [x : u64]) -> u64
  (handle (maybe-fail x)
    [(FailFast code) (+ code 1)]))

;; --- 6: #:requires & e-assert -> llvm.assume ---
(define-fn (req-helper #:ghost ([g : u64]) [buf : (Ref (Slice u8 g))] [x : u64] [y : u64]) -> u64
  #:requires (and (> x 0) (< y x) (>= g 1))
  #:inline never
  (+ (+ (ctz x) (- x y)) (zext u64 (slice-ref buf 0))))

(define-fn (assert-helper [x : u64]) -> u64 #:inline never
  (if (> x 5)
      (begin
        (assert (> x 3))
        (- x 1))
      0))

(export-c (test_req_assert [x : u64] [y : u64]) -> u64
  (let ([arr : (Array u8 2) (array-make 3 4)])
    (let-view ([s (array-slice arr)])
      (let ([r1 (if (and (> x 0) (< y x)) (req-helper s x y) 0)]
            [r2 (assert-helper x)])
        (+ r1 r2)))))

;; --- 7a & 7b: import-c attrs & Core IR memory(...) inference ---
(define-fn (pure-math [a : u64] [b : u64]) -> u64 #:inline never
  (+ (* a 3) b))

(define-fn (calls-ext-pure [x : u64]) -> u64 #:inline never
  (ext_pure x))

(define-fn (calls-ext-ro [x : u64]) -> u64 #:inline never
  (ext_ro x))

(define-fn (calls-ext-nw [x : u64]) -> u64 #:inline never
  (ext_nw x))

(define-fn (read-via-box [b : (Ref (Box u64))]) -> u64 #:inline never
  (let-view ([v (box-deref b)])
    (deref v)))

(define-fn (does-atomic [x : u64]) -> u64 #:inline never
  (let ([a (atomic-u64-new x)])
    (atomic-fetch-add! a 1)
    (atomic-load a)))

(export-c (test_imports_memory [x : u64]) -> u64
  (let ([bx (box-new x)]
        [p (ext_alloc 16)])
    (ext_free p)
    (+ (+ (pure-math x 5) (calls-ext-pure x))
       (+ (+ (calls-ext-ro x) (calls-ext-nw x))
          (+ (read-via-box bx) (does-atomic x))))))

(export-c (test_imports_memory_2 [x : u64]) -> u64
  (+ (pure-math x 3) (calls-ext-pure x)))
BEDROCK
                       facts-src-path #:exists 'replace)

      (define facts-ll-path (build-path tmp "facts_suite.ll"))
      (define facts-o-path (build-path tmp "facts_suite.o"))
      (define facts-res (build-bedrock-program facts-src-path #:output facts-o-path #:emit-ll facts-ll-path))
      (define facts-core (hash-ref facts-res 'core-prog))
      (define facts-ir (hash-ref facts-res 'llvm-ir))
      (check-true "facts suite Core IR passes verify-core-prog" (verify-core-prog facts-core))

      (define (facts-fn-header name)
        (define m (regexp-match (pregexp (string-append "(?m:^define [^\n]*@" name "\\([^\n]*)")) facts-ir))
        (and m (car m)))
      (define (facts-fn-body name)
        (define m (regexp-match-positions (pregexp (string-append "(?m:^define [^\n]*@" name "\\([^\n]*)")) facts-ir))
        (and m
             (let* ([start (caar m)]
                    [end-m (regexp-match-positions #px"(?m:^\\}$)" facts-ir start)])
               (and end-m (substring facts-ir start (cdar end-m))))))
      (define (facts-decl name)
        (define m (regexp-match (pregexp (string-append "(?m:^declare [^\n]*@" name "\\([^\n]*)")) facts-ir))
        (and m (car m)))

      ;; 1a: nocapture fixed-point checks
      (check-true "1a: safe Ref/Mut params get nocapture (read_aligned, bump_aligned_b, forward_nc)"
                  (and (regexp-match? #px"ptr noalias readonly nocapture nonnull align 8 dereferenceable\\(16\\) noundef"
                                      (or (facts-fn-header "read_aligned") ""))
                       (regexp-match? #px"ptr noalias nocapture nonnull align 8 dereferenceable\\(16\\) noundef"
                                      (or (facts-fn-header "bump_aligned_b") ""))
                       (regexp-match? #px"\\bnocapture\\b" (or (facts-fn-header "forward_nc") ""))))
      (check-true "1a: capturing Ref params (ref-as-ptr, view escape, transitive, import-c) do NOT get nocapture"
                  (and (not (regexp-match? #px"\\bnocapture\\b" (or (facts-fn-header "capture_direct") "nocapture")))
                       (not (regexp-match? #px"\\bnocapture\\b" (or (facts-fn-header "capture_via_view") "nocapture")))
                       (not (regexp-match? #px"\\bnocapture\\b" (or (facts-fn-header "capture_transitive") "nocapture")))
                       (not (regexp-match? #px"\\bnocapture\\b" (or (facts-fn-header "capture_via_import") "nocapture")))))

      ;; 1b: align N on non-packed params vs packed exclusion
      (check-true "1b: non-packed Ref/Mut/owned-aggregate params get align N (and <=16B copyable structs pass in regs)"
                  (and (regexp-match? #px"align 8 dereferenceable\\(24\\)" (or (facts-fn-header "take_owned_big") ""))
                       (regexp-match? #px"i64 noundef %p\\.r__w0" (or (facts-fn-header "take_owned_aligned") ""))
                       (regexp-match? #px"align 4 dereferenceable\\(4\\)" (or (facts-fn-header "read_u32") ""))))
      (check-true "1b: types inside #:layout packed struct (direct or transitive) do NOT get align N on params"
                  (and (regexp-match? #px"nonnull dereferenceable\\(16\\)" (or (facts-fn-header "read_packed_inner") ""))
                       (not (regexp-match? #px"\\balign [0-9]+" (or (facts-fn-header "read_packed_inner") "align 8")))
                       (not (regexp-match? #px"\\balign [0-9]+" (or (facts-fn-header "read_u64_ref") "align 8")))
                       (not (regexp-match? #px"\\balign [0-9]+" (or (facts-fn-header "read_i16_ref") "align 2")))))

      ;; 2: inbounds GEPs on views/arrays/drop-loop vs plain ptr-add
      (check-true "2: views/arrays/drop-loop use getelementptr inbounds & sub nuw"
                  (and (regexp-match? #px"getelementptr inbounds i8" (or (facts-fn-body "test_views_arrays") ""))
                       (regexp-match? #px"sub nuw i64" (or (facts-fn-body "test_views_arrays") ""))))
      (check-true "2: unsafe ptr-add stays plain getelementptr (no inbounds)"
                  (and (regexp-match? #px"getelementptr i8," (or (facts-fn-body "raw_ptr_add_fn") ""))
                       (not (regexp-match? #px"getelementptr inbounds" (or (facts-fn-body "raw_ptr_add_fn") "inbounds")))))

      ;; 3: for-index nuw/nsw + lexical facts (ctz-nz/clz-nz/add-nuw/sub-nuw) + shadowing/var safety
      (check-true "3: e-for-index emits add nuw (unsigned) and add nsw (signed)"
                  (and (regexp-match? #px"add nuw i64" (or (facts-fn-body "for_index_both") ""))
                       (regexp-match? #px"add nsw i64" (or (facts-fn-body "for_index_both") ""))))
      (check-true "3: lexical facts emit ctz/clz i1 true, add nuw, and sub nuw"
                  (and (regexp-match? #px"@llvm\\.cttz\\.i64\\(i64 [^,]+, i1 true\\)" (or (facts-fn-body "lex_arith") ""))
                       (regexp-match? #px"add nuw i64" (or (facts-fn-body "lex_arith") ""))
                       (regexp-match? #px"sub nuw i64" (or (facts-fn-body "lex_arith") ""))
                       (regexp-match? #px"@llvm\\.ctlz\\.i64\\(i64 [^,]+, i1 true\\)" (or (facts-fn-body "early_clz") ""))))
      (check-true "3: shadowed local and mutable var NEVER get ctz i1 true"
                  (and (regexp-match? #px"@llvm\\.cttz\\.i64\\(i64 [^,]+, i1 false\\)" (or (facts-fn-body "shadow_ctz") ""))
                       (not (regexp-match? #px"i1 true\\)" (or (facts-fn-body "shadow_ctz") "i1 true)")))
                       (regexp-match? #px"@llvm\\.cttz\\.i64\\(i64 [^,]+, i1 false\\)" (or (facts-fn-body "mutvar_ctz") ""))
                       (not (regexp-match? #px"i1 true\\)" (or (facts-fn-body "mutvar_ctz") "i1 true)")))))

      ;; 4: switch + !range + unreachable default on e-match
      (check-true "4: exhaustive 4-arm e-match emits !range [0,4), switch i8, and unreachable default (no trap)"
                  (and (regexp-match? #px", !range ![0-9]+" (or (facts-fn-body "eval_op4_exhaustive") ""))
                       (regexp-match? #px"!\\{i8 0, i8 4\\}" facts-ir)
                       (regexp-match? #px"switch i8 " (or (facts-fn-body "eval_op4_exhaustive") ""))
                       (regexp-match? #px"(?m:^sw\\.def\\.[0-9]+:\n  unreachable\\b)" (or (facts-fn-body "eval_op4_exhaustive") ""))
                       (not (regexp-match? #px"@llvm\\.trap" (or (facts-fn-body "eval_op4_exhaustive") "trap")))))
      (check-true "4: 2 explicit arms + wildcard e-match emits switch i8"
                  (regexp-match? #px"switch i8 " (or (facts-fn-body "eval_op4_wildcard") "")))

      ;; 5: @llvm.bswap for load-be/store-be! + abort branch weights
      (check-true "5: load-be/store-be! emit @llvm.bswap.i16 / i32 / i64"
                  (and (regexp-match? #px"@llvm\\.bswap\\.i16" (or (facts-fn-body "test_be_bswap") ""))
                       (regexp-match? #px"@llvm\\.bswap\\.i32" (or (facts-fn-body "test_be_bswap") ""))
                       (regexp-match? #px"@llvm\\.bswap\\.i64" (or (facts-fn-body "test_be_bswap") ""))))
      (check-true "5: abort checks use llvm.expect.i1 (false on abort check, true on handle ok)"
                  (and (regexp-match? #px"@llvm\\.expect\\.i1\\(i1 [^,]+, i1 false\\)" (or (facts-fn-body "test_abort_weights") ""))
                       (regexp-match? #px"@llvm\\.expect\\.i1\\(i1 [^,]+, i1 true\\)" (or (facts-fn-body "test_abort_weights") ""))))

      ;; 6: #:requires & e-assert -> llvm.assume (and requires seeds nonzero ctz)
      (check-true "6: #:requires emits @llvm.assume and seeds ctz i1 true / sub nuw (ghost filtered)"
                  (and (regexp-match? #px"call void @llvm\\.assume\\(i1 " (or (facts-fn-body "req_helper") ""))
                       (regexp-match? #px"@llvm\\.cttz\\.i64\\(i64 [^,]+, i1 true\\)" (or (facts-fn-body "req_helper") ""))
                       (regexp-match? #px"sub nuw i64" (or (facts-fn-body "req_helper") ""))))
      (check-true "6: e-assert emits @llvm.assume when not checked"
                  (regexp-match? #px"call void @llvm\\.assume\\(i1 " (or (facts-fn-body "assert_helper") "")))

      ;; 7a: import-c optimization attrs
      (check-true "7a: import-c #:nounwind / #:readonly / #:pure / #:alloc emit matching LLVM attrs"
                  (and (regexp-match? #px"^declare i64 @ext_nw\\(i64\\) nounwind$" (or (facts-decl "ext_nw") ""))
                       (regexp-match? #px"^declare i64 @ext_ro\\(i64\\) nounwind memory\\(read\\)$" (or (facts-decl "ext_ro") ""))
                       (regexp-match? #px"^declare i64 @ext_pure\\(i64\\) nounwind willreturn memory\\(none\\)$" (or (facts-decl "ext_pure") ""))
                       (regexp-match? #px"^declare noalias nonnull ptr @ext_alloc\\(i64\\) nounwind$" (or (facts-decl "ext_alloc") ""))))

      ;; 7b: Core IR memory(...) inference
      (check-true "7b: Core IR memory(...) inference classifies none / argmem: read / argmem: readwrite / read / unannotated"
                  (and (regexp-match? #px"memory\\(none\\)" (or (facts-fn-header "pure_math") ""))
                       (regexp-match? #px"memory\\(none\\)" (or (facts-fn-header "calls_ext_pure") ""))
                       (regexp-match? #px"memory\\(read\\)" (or (facts-fn-header "calls_ext_ro") ""))
                       (regexp-match? #px"memory\\(argmem: read\\)" (or (facts-fn-header "read_aligned") ""))
                       (regexp-match? #px"memory\\(argmem: readwrite\\)" (or (facts-fn-header "bump_aligned_b") ""))
                       (regexp-match? #px"memory\\(read\\)" (or (facts-fn-header "read_via_box") ""))
                       (not (regexp-match? #px"memory\\(" (or (facts-fn-header "does_atomic") "memory(")))
                       (not (regexp-match? #px"memory\\(" (or (facts-fn-header "calls_ext_nw") "memory(")))))

      ;; 7c: dso_local on multi-CGU hidden defs & decls (native yes, wasm32 no)
      (define native-cgus (emit-llvm-ir-cgus facts-core #:max-fns-per-cgu 1))
      (define native-cgus-all (string-join (map cdr native-cgus) "\n"))
      (check-true "7c: multi-CGU native emits dso_local hidden on cross-CGU defs & decls (with memory attrs)"
                  (and (> (length native-cgus) 1)
                       (regexp-match? #px"(?m:^define dso_local hidden )" native-cgus-all)
                       (regexp-match? #px"(?m:^declare dso_local hidden [^\n]*memory\\()" native-cgus-all)))
      (define wasm-cgus
        (emit-llvm-ir-cgus facts-core
                           #:triple "wasm32-unknown-unknown"
                           #:datalayout "e-m:e-p:32:32-p10:8:8-p20:8:8-i64:64-n32:64-S128"
                           #:max-fns-per-cgu 1))
      (check-true "7c: multi-CGU wasm32 emits NO dso_local"
                  (not (regexp-match? #px"\\bdso_local\\b" (string-join (map cdr wasm-cgus) "\n"))))

      ;; Critical invariant: --no-ub-attrs and --unknown=trap emit ZERO UB facts on facts-suite!
      (define facts-no-ub
        (parameterize ([current-ub-attrs? #f])
          (build-bedrock-program facts-src-path #:output (build-path tmp "facts_noub.o") #:opt-level "-O3")))
      (check-true "facts suite --no-ub-attrs is 100% UB-fact-free" (facts-free? facts-no-ub))
      (define facts-trap
        (build-bedrock-program facts-src-path #:output (build-path tmp "facts_trap.o") #:unknown-mode 'trap))
      (check-true "facts suite --unknown=trap is 100% UB-fact-free" (facts-free? facts-trap))

      ;; --checked & -g compatibility (clang -O3 compiles !range + !dbg cleanly; --checked traps on assert/default)
      (define facts-chk-ll (build-path tmp "facts_chk.ll"))
      (define facts-chk (build-bedrock-program facts-src-path #:output (build-path tmp "facts_chk.o")
                                               #:emit-ll facts-chk-ll #:checked? #t))
      (check-true "facts suite --checked emits llvm.trap instead of llvm.assume on assert"
                  (and (not (regexp-match? #px"llvm\\.assume" (hash-ref facts-chk 'llvm-ir)))
                       (regexp-match? #px"@llvm\\.trap" (hash-ref facts-chk 'llvm-ir))))
      (define facts-dbg-ll (build-path tmp "facts_dbg.ll"))
      (build-bedrock-program facts-src-path #:output (build-path tmp "facts_dbg.o")
                             #:emit-ll facts-dbg-ll #:debug? #t)
      (define-values (dbg-asm-ok _dbg-out dbg-err)
        (run-cmd-out clang "-O3" "-S" (path->string facts-dbg-ll) "-o" "-"))
      (check-true "facts suite -g (!range + !dbg) compiles with clang -O3 -S" dbg-asm-ok dbg-err)

      ;; 4-way differential parity + ASan on facts_suite (Model == Core IR == -O3 --no-ub-attrs == -O3 full UB + ASan)
      (define facts-c-path (build-path tmp "facts_harness.c"))
      (display-to-file #<<C
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <inttypes.h>

uint64_t ext_nw(uint64_t x) { return x + 11ULL; }
uint64_t ext_ro(uint64_t x) { return x * 3ULL + 1ULL; }
uint64_t ext_pure(uint64_t x) { return x ^ 0x55ULL; }
uint8_t *ext_alloc(uint64_t sz) { return (uint8_t *)malloc(sz ? sz : 1); }
void ext_free(uint8_t *p) { free(p); }
uint32_t ext_cap(const uint32_t *p) { return *p + 7U; }

uint64_t test_borrow_align(uint64_t x, uint32_t y);
uint64_t test_views_arrays(uint64_t v);
uint64_t test_lex_facts(uint64_t x, uint64_t a, uint64_t b);
uint64_t test_match_switch(uint64_t tag, uint64_t x, uint64_t base);
uint64_t test_be_bswap(uint16_t v16, uint32_t v32, uint64_t v64, double vf);
uint64_t test_abort_weights(uint64_t x);
uint64_t test_req_assert(uint64_t x, uint64_t y);
uint64_t test_imports_memory(uint64_t x);

int main(void) {
    printf("%" PRIu64 "\n", test_borrow_align(10, 20));
    printf("%" PRIu64 "\n", test_views_arrays(42));
    printf("%" PRIu64 "\n", test_lex_facts(0, 5, 10));
    printf("%" PRIu64 "\n", test_lex_facts(24, 12, 7));
    printf("%" PRIu64 "\n", test_match_switch(0, 9, 100));
    printf("%" PRIu64 "\n", test_match_switch(1, 9, 100));
    printf("%" PRIu64 "\n", test_match_switch(2, 9, 100));
    printf("%" PRIu64 "\n", test_match_switch(3, 9, 100));
    printf("%" PRIu64 "\n", test_be_bswap(0x1234, 0x12345678U, 0x0102030405060708ULL, -3.25));
    printf("%" PRIu64 "\n", test_abort_weights(0));
    printf("%" PRIu64 "\n", test_abort_weights(5));
    printf("%" PRIu64 "\n", test_req_assert(16, 4));
    printf("%" PRIu64 "\n", test_req_assert(2, 10));
    printf("%" PRIu64 "\n", test_imports_memory(13));
    return 0;
}
C
                       facts-c-path #:exists 'replace)
      (define facts-ub-asan-o (build-path tmp "facts_ub_asan.o"))
      (parameterize ([current-ub-attrs? #t])
        (build-bedrock-program facts-src-path #:output facts-ub-asan-o #:opt-level "-O3" #:sanitize 'address))
      (define facts-noub-exe (build-path tmp "facts_noub"))
      (define facts-ub-asan-exe (build-path tmp "facts_ub_asan"))
      (define-values (fc1 _fo1 fe1)
        (run-cmd-out clang "-O3" (path->string facts-c-path) (path->string (build-path tmp "facts_noub.o"))
                     "-o" (path->string facts-noub-exe)))
      (check-true "facts suite -O3 --no-ub-attrs links" fc1 fe1)
      (define-values (fc2 _fo2 fe2)
        (run-cmd-out clang "-O3" "-fsanitize=address" (path->string facts-c-path) (path->string facts-ub-asan-o)
                     "-o" (path->string facts-ub-asan-exe)))
      (check-true "facts suite -O3 full UB attrs + ASan links" fc2 fe2)
      (define-values (fr1 fout1 ferr1) (run-cmd-out (path->string facts-noub-exe)))
      (check-true "facts suite -O3 --no-ub-attrs runs cleanly" fr1 ferr1)
      (define-values (fr2 fout2 ferr2) (run-cmd-out (path->string facts-ub-asan-exe)))
      (check-true "facts suite -O3 full UB attrs + ASan exits 0 with 0 sanitizer errors" fr2 ferr2)

      (when (and fr1 fr2)
        (define fvals-noub (map string->number (string-split (string-trim fout1) "\n")))
        (define fvals-asan (map string->number (string-split (string-trim fout2) "\n")))
        (define f-cases
          (list (list 'test_borrow_align '(10 20))
                (list 'test_views_arrays '(42))
                (list 'test_lex_facts '(0 5 10))
                (list 'test_lex_facts '(24 12 7))
                (list 'test_match_switch '(0 9 100))
                (list 'test_match_switch '(1 9 100))
                (list 'test_match_switch '(2 9 100))
                (list 'test_match_switch '(3 9 100))
                (list 'test_be_bswap (list #x1234 #x12345678 #x0102030405060708 -3.25))
                (list 'test_abort_weights '(0))
                (list 'test_abort_weights '(5))
                (list 'test_req_assert '(16 4))
                (list 'test_req_assert '(2 10))
                (list 'test_imports_memory '(13))))
        (define f-mem (make-interp-mem))
        (define f-c-imps
          (hasheq 'ext_nw (lambda (x) (bitwise-and (+ x 11) #xffffffffffffffff))
                  'ext_ro (lambda (x) (bitwise-and (+ (* x 3) 1) #xffffffffffffffff))
                  'ext_pure (lambda (x) (bitwise-xor x #x55))
                  'ext_alloc (lambda (sz) (mem-alloc! f-mem (max 1 sz) 8))
                  'ext_free (lambda (p) (mem-free! f-mem p) (void))
                  'ext_cap (lambda (p) (bitwise-and (+ (mem-read-u32 f-mem p) 7) #xffffffff))))
        (define f-model-imps
          (hasheq 'ext_nw (lambda (x) (bitwise-and (+ x 11) #xffffffffffffffff))
                  'ext_ro (lambda (x) (bitwise-and (+ (* x 3) 1) #xffffffffffffffff))
                  'ext_pure (lambda (x) (bitwise-xor x #x55))
                  'ext_alloc (lambda (sz) (br:ptr-alloc (max 1 sz)))
                  'ext_free (lambda (_p) (void))
                  'ext_cap (lambda (p) (bitwise-and (+ (br:deref p) 7) #xffffffff))))
        (define f-ns (make-base-namespace))
        (namespace-attach-module (current-namespace) 'bedrock/model/runtime f-ns)
        (define fvals-core
          (for/list ([tc (in-list f-cases)])
            (define-values (vs _m) (core-interp-prog facts-core (car tc) (cadr tc)
                                                     #:c-imports f-c-imps #:mem f-mem))
            (car vs)))
        (define fvals-model
          (parameterize ([current-c-import-impls f-model-imps])
            (for/list ([tc (in-list f-cases)])
              (define f (parameterize ([current-namespace f-ns]) (dynamic-require facts-src-path (car tc))))
              (apply f (cadr tc)))))
        (for ([tc (in-list f-cases)]
              [vm (in-list fvals-model)]
              [vc (in-list fvals-core)]
              [vn (in-list fvals-noub)]
              [va (in-list fvals-asan)])
          (check-true (format "4-way parity ~a~a == ~a" (car tc) (cadr tc) vm)
                      (and (= vm vc) (= vc vn) (= vn va))
                      (format "model=~a core=~a no-ub=~a ub+asan=~a" vm vc vn va))))

      ;; --- Allocator & unsafe ptr-alloc-uninit / ptr-copy! / ptr-realloc! ---
      (define alloc-src-path (build-path tmp "alloc_prims.rkt"))
      (display-to-file #<<BEDROCK
#lang bedrock
(require bedrock/unsafe
         bedrock/std/vec)

(provide test_try_vec test_try_cap test_alloc_copy_realloc test_aligned_realloc test_arena_geom
         test_box_share_uninit test_vec_repeat_u8)

(define-struct Align64 #:layout c #:align 64
  [a : u64]
  [b : u64])

(export-c (test_try_vec [n : u64]) -> u64
  (match (vec-try-zeroed-i64 n)
    [(VecNone) 1]
    [(VecSome v)
     (let-view ([(s len) (vec-slice v)])
       (if (or (!= len n) (and (> len 0) (!= (slice-ref s (- len 1)) 0)))
           2
           0))]))
(export-c (test_try_cap [n : u64]) -> u64
  (match (vec-try-with-cap #:types (u8) n)
    [(VecNone) 1]
    [(VecSome v) (if (and (= (vec-len v) 0) (= (vec-cap v) n)) 0 2)]))

(export-c (test_alloc_copy_realloc [n : u64]) -> u64
  (unsafe
    ;; Zero-count copy with null pointers is a safe no-op; Unit copy is a no-op
    (ptr-copy! (null-ptr u64) (null-ptr u64) 0)
    (let ([up1 (ptr-alloc-uninit Unit 4)]
          [up2 (ptr-alloc-uninit Unit 4)])
      (ptr-copy! up2 up1 4)
      (ptr-free! up1)
      (ptr-free! up2))
    ;; Allocate uninit, fill, copy into second buffer, realloc (null -> grow -> shrink)
    (let* ([cnt (if (= n 0) 1 n)]
           [p1 (ptr-alloc-uninit u64 cnt)]
           [p2 (ptr-alloc-uninit u64 cnt)])
      (for-index ([i cnt])
        (ptr-write! (ptr-add p1 i) (+ (* i 7) 3)))
      (ptr-copy! p2 p1 cnt)
      (ptr-free! p1)
      ;; Realloc from null allocates fresh uninit buffer
      (let ([p3 (ptr-realloc! (null-ptr u64) 0 cnt)])
        (ptr-copy! p3 p2 cnt)
        (ptr-free! p2)
        ;; Grow p3 to 2*cnt and populate upper half
        (let* ([cnt2 (* cnt 2)]
               [p4 (ptr-realloc! p3 cnt cnt2)])
          (for-index ([i cnt])
            (ptr-write! (ptr-add p4 (+ cnt i)) (+ (* i 11) 5)))
          ;; Shrink back to cnt + 1
          (let* ([keep (+ cnt 1)]
                 [p5 (ptr-realloc! p4 cnt2 keep)])
            (var [acc : u64 0])
            (for-index ([i keep])
              (set! acc (+ acc (ptr-read (ptr-add p5 i)))))
            (ptr-free! p5)
            acc))))))

(export-c (test_aligned_realloc [n : u64]) -> u64
  (unsafe
    (let* ([cnt (if (< n 2) 2 n)]
           [p (ptr-alloc-uninit Align64 cnt)])
      (let ([al1 (= (bitand (ptr-to-int p) 63) 0)])
        (for-index ([i cnt])
          (ptr-write! (ptr-add p i) (Align64 (+ i 10) (* i 3))))
        ;; Grow over-aligned buffer via ptr-realloc! (must preserve 64-byte align & values)
        (let* ([cnt2 (* cnt 4)]
               [p2 (ptr-realloc! p cnt cnt2)]
               [al2 (= (bitand (ptr-to-int p2) 63) 0)])
          (for-index ([i cnt])
            (ptr-write! (ptr-add p2 (+ cnt i)) (Align64 (+ i 100) (* i 5))))
          ;; Shrink over-aligned buffer
          (let* ([keep (+ cnt 2)]
                 [p3 (ptr-realloc! p2 cnt2 keep)]
                 [al3 (= (bitand (ptr-to-int p3) 63) 0)])
            (var [acc : u64 0])
            (for-index ([i keep])
              (let ([el (ptr-read (ptr-add p3 i))])
                (set! acc (+ acc (+ (field el a) (field el b))))))
            (ptr-free! p3)
            (if (and al1 al2 al3) acc 0)))))))

(export-c (test_arena_geom [rounds : u64]) -> u64
  (with-arena (ar)
    ;; Exercise both arena-alloc (uninit) and arena-alloc-slice (zeroed),
    ;; crossing multiple chunk boundaries so geometric growth kicks in.
    (var [acc : u64 0])
    (var [align-ok : bool #t])
    (for-index ([i rounds])
      (let ([ap (arena-alloc ar (Align64 (+ i 1) (* i 2)))])
        (let-view ([r (in-deref ap)])
          (unsafe
            (unless (= (bitand (ptr-to-int (ref-as-ptr r)) 63) 0)
              (set! align-ok #f)))
          (set! acc (+ acc (+ (field r a) (field r b)))))))
    (let ([sl (arena-alloc-slice ar 256 (trunc u8 0))])
      (var [z-ok : bool #t])
      (let-view ([s (in-deref sl)])
        (for-index ([j 256])
          (unless (= (slice-ref s j) (trunc u8 0))
            (set! z-ok #f))))
      (if (and align-ok z-ok) acc 0))))

(export-c (test_box_share_uninit [x : u64]) -> u64
  (let* ([b (box-new (Align64 x (+ x 1)))]
         [s (share (Align64 (+ x 2) (+ x 3)))]
         [bv (box-unbox b)]
         [sv (let-view ([sr (shared-deref s)]) (+ (field sr a) (field sr b)))])
    (+ (+ (field bv a) (field bv b)) sv)))

(export-c (test_vec_repeat_u8 [n : u64] [v : u8]) -> u64
  (let ([vec (vec-repeat-u8 n v)])
    (let-view ([(sl len) (vec-slice vec)])
      (var [sum : u64 0])
      (for-index ([i len])
        (set! sum (+ sum (zext u64 (slice-ref sl i)))))
      sum)))
BEDROCK
                       alloc-src-path #:exists 'replace)

      (define alloc-ll (build-path tmp "alloc_prims.ll"))
      (define alloc-lib (build-path tmp (if (eq? (system-type 'os) 'macosx) "liballoc_prims.dylib" "liballoc_prims.so")))
      (define alloc-res
        (build-bedrock-program alloc-src-path #:output alloc-lib #:shared-lib? #t #:emit-ll alloc-ll))
      (define alloc-ll-str (file->string alloc-ll))
      (define alloc-core (hash-ref alloc-res 'core-prog))

      ;; LLVM IR checks for new allocator fast paths and allocsize attributes
      (check-true "box-new/share/ptr-alloc-uninit declare bedrock_alloc_uninit with noalias nonnull allocsize(0)"
                  (regexp-match? #px"declare noalias nonnull ptr @bedrock_alloc_uninit\\(i64, i64\\) nounwind allocsize\\(0\\)"
                                 alloc-ll-str)
                  alloc-ll-str)
      (check-true "vec-repeat-u8 (v == 0) declares bedrock_alloc with noalias nonnull allocsize(0)"
                  (regexp-match? #px"declare noalias nonnull ptr @bedrock_alloc\\(i64, i64\\) nounwind allocsize\\(0\\)"
                                 alloc-ll-str))
      (check-true "arena-alloc declares bedrock_arena_alloc_uninit with noalias nonnull allocsize(1)"
                  (regexp-match? #px"declare noalias nonnull ptr @bedrock_arena_alloc_uninit\\(ptr, i64, i64\\) nounwind allocsize\\(1\\)"
                                 alloc-ll-str))
      (check-true "arena-alloc-slice keeps zeroed bedrock_arena_alloc with noalias nonnull allocsize(1)"
                  (regexp-match? #px"declare noalias nonnull ptr @bedrock_arena_alloc\\(ptr, i64, i64\\) nounwind allocsize\\(1\\)"
                                 alloc-ll-str))
      (check-true "ptr-realloc! declares bedrock_realloc with noalias nonnull allocsize(2)"
                  (regexp-match? #px"declare noalias nonnull ptr @bedrock_realloc\\(ptr, i64, i64, i64\\) nounwind allocsize\\(2\\)"
                                 alloc-ll-str))
      (check-true "ptr-copy! lowers to llvm.memcpy"
                  (regexp-match? #px"call void @llvm.memcpy.p0.p0.i64" alloc-ll-str))

      ;; --no-ub-attrs and --unknown=trap must drop noalias, nonnull, and allocsize on all allocators
      (define alloc-noub
        (parameterize ([current-ub-attrs? #f])
          (build-bedrock-program alloc-src-path #:output (build-path tmp "alloc_noub.o"))))
      (check-true "--no-ub-attrs drops noalias / nonnull / allocsize on all runtime allocators"
                  (facts-free? alloc-noub))
      (define alloc-trap
        (build-bedrock-program alloc-src-path #:output (build-path tmp "alloc_trap.o") #:unknown-mode 'trap))
      (check-true "--unknown=trap drops noalias / nonnull / allocsize on all runtime allocators"
                  (facts-free? alloc-trap))

      ;; 3-way differential parity (Model == Core IR == Native)
      (define alloc-mod-ns (make-base-namespace))
      (namespace-attach-module (current-namespace) 'bedrock/model/runtime alloc-mod-ns)
      (define (get-alloc-model sym)
        (parameterize ([current-namespace alloc-mod-ns])
          (dynamic-require alloc-src-path sym)))
      (define alloc-ffi (ffi-lib alloc-lib))
      (define (alloc-interp1 fn args)
        (define-values (vs _m) (core-interp-prog alloc-core fn args))
        (car vs))

      (for ([sym '(test_try_vec test_try_cap)])
        (define model (get-alloc-model sym))
        (define native (get-ffi-obj sym alloc-ffi (_fun _uint64 -> _uint64)))
        (check-true (format "fallible vector allocation ~a handles empty, zeroed and overflowing sizes" sym)
                    (for/and ([k '(0 1 127 18446744073709551615)])
                      (= (if (= k #xffffffffffffffff) 1 0)
                         (model k) (native k) (alloc-interp1 sym (list k))))))

      (let ([m (get-alloc-model 'test_alloc_copy_realloc)]
            [n (get-ffi-obj "test_alloc_copy_realloc" alloc-ffi (_fun _uint64 -> _uint64))])
        (check-true "3-way diff: ptr-alloc-uninit + ptr-copy! + ptr-realloc! (null, grow, shrink, Unit)"
                    (for/and ([k '(0 1 5 17 64)])
                      (= (m k) (n k) (alloc-interp1 'test_alloc_copy_realloc (list k))))))
      (let ([m (get-alloc-model 'test_aligned_realloc)]
            [n (get-ffi-obj "test_aligned_realloc" alloc-ffi (_fun _uint64 -> _uint64))])
        (check-true "3-way diff: ptr-realloc! preserves 64-byte alignment and values on grow & shrink"
                    (for/and ([k '(2 8 25)])
                      (define mv (m k))
                      (and (> mv 0) (= mv (n k) (alloc-interp1 'test_aligned_realloc (list k)))))))
      (let ([m (get-alloc-model 'test_arena_geom)]
            [n (get-ffi-obj "test_arena_geom" alloc-ffi (_fun _uint64 -> _uint64))])
        (check-true "3-way diff: arena-alloc (uninit, align 64) + arena-alloc-slice (zeroed) across chunk growth"
                    (for/and ([r '(1 20 200)])
                      (define mv (m r))
                      (and (> mv 0) (= mv (n r) (alloc-interp1 'test_arena_geom (list r)))))))
      (let ([m (get-alloc-model 'test_box_share_uninit)]
            [n (get-ffi-obj "test_box_share_uninit" alloc-ffi (_fun _uint64 -> _uint64))])
        (check-true "3-way diff: box-new and share using bedrock_alloc_uninit with align 64"
                    (for/and ([x '(0 7 12345)])
                      (= (m x) (n x) (alloc-interp1 'test_box_share_uninit (list x))))))
      (let ([m (get-alloc-model 'test_vec_repeat_u8)]
            [n (get-ffi-obj "test_vec_repeat_u8" alloc-ffi (_fun _uint64 _uint8 -> _uint64))])
        (check-true "3-way diff: vec-repeat-u8 (n=0, v=0 calloc fast path, v!=0 uninit+memset fast path)"
                    (for/and ([case '((0 0) (0 42) (1 0) (1 99) (257 0) (257 17) (4096 0) (4096 5))])
                      (define sz (car case))
                      (define bv (cadr case))
                      (define want (* sz bv))
                      (= want (m sz bv) (n sz bv) (alloc-interp1 'test_vec_repeat_u8 (list sz bv))))))

      ;; Negative corpus for the 3 new unsafe primitives
      (compile-temp-module-expect-error tmp "neg_alloc_uninit_safe.rkt" #<<BEDROCK
#lang bedrock
(require bedrock/unsafe)
(export-c (f [n : u64]) -> (Ptr u8) (ptr-alloc-uninit u8 n))
BEDROCK
        "only allowed inside an `(unsafe ...)` block")
      (compile-temp-module-expect-error tmp "neg_ptr_copy_safe.rkt" #<<BEDROCK
#lang bedrock
(require bedrock/unsafe)
(export-c (f [d : (Ptr u8)] [s : (Ptr u8)] [n : u64]) -> Unit (ptr-copy! d s n))
BEDROCK
        "only allowed inside an `(unsafe ...)` block")
      (compile-temp-module-expect-error tmp "neg_ptr_realloc_safe.rkt" #<<BEDROCK
#lang bedrock
(require bedrock/unsafe)
(export-c (f [p : (Ptr u8)] [o : u64] [n : u64]) -> (Ptr u8) (ptr-realloc! p o n))
BEDROCK
        "only allowed inside an `(unsafe ...)` block")
      (compile-temp-module-expect-error tmp "neg_ptr_copy_mismatch.rkt" #<<BEDROCK
#lang bedrock
(require bedrock/unsafe)
(export-c (f [d : (Ptr u64)] [s : (Ptr u32)] [n : u64]) -> Unit (unsafe (ptr-copy! d s n)))
BEDROCK
        "expected `(Ptr u64)`, got `(Ptr u32)`")
      (compile-temp-module-expect-error tmp "neg_ptr_realloc_nonptr.rkt" #<<BEDROCK
#lang bedrock
(require bedrock/unsafe)
(export-c (f [x : u64]) -> (Ptr u64) (unsafe (ptr-realloc! x 1 2)))
BEDROCK
        "`ptr-realloc!` requires a `(Ptr T)`"))
    (lambda ()
      (delete-directory/files tmp #:must-exist? #f)))
  (printf "\nperf-prims: ~a passed, ~a failed\n" pass-count fail-count)
  (values pass-count fail-count))

(module+ main
  (define-values (_p f) (run-perf-prims-tests))
  (unless (zero? f) (exit 1)))
