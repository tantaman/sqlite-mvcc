#lang racket/base

;; 4-Way Differential Semantics & UB-Attribute Parity Suite.
;;
;; Verifies exact result equality across ALL 4 execution engines on a single
;; comprehensive Bedrock program exercising every modern language feature:
;;   1. Racket reference model
;;   2. Core IR interpreter (`core-interp-prog`)
;;   3. Native `-O3 --no-ub-attrs` (no `inbounds`/`nuw`/`nsw`/`noalias`)
;;   4. Native `-O3` default (full UB attributes) + AddressSanitizer
;;
;; Features exercised:
;;   - `min`/`max`/`clamp` (unsigned & signed, including INT64_MIN/INT64_MAX/UINT64_MAX)
;;   - `define-const` arrays, structs, and scalar constants
;;   - `var`/`set!`, `while`, `return`, labeled `loop`/`break`/`continue`
;;   - Payload-bearing `#:abort` effects & generic `handle`
;;   - `define-view`, `vec-slice`, `vec-mut-slice`, unannotated `lambda`, auto eta-expansion
;;   - `#:align 64` structs & fields
;;   - Checked `+!`/`-!`/`*!` and Z3-proven `inbounds` slice loops

(require racket/file
         racket/path
         racket/port
         racket/string
         racket/system
         "../bedrock/compiler/driver.rkt")

(provide run-diff-ub-tests)

(define pass-count 0)
(define fail-count 0)

(define (check-true label cond [detail ""])
  (if cond
      (begin (set! pass-count (+ pass-count 1))
             (printf "  [PASS] ~a\n" label))
      (begin (set! fail-count (+ fail-count 1))
             (printf "  [FAIL] ~a~a\n" label (if (string=? detail "") "" (format " — ~a" detail))))))

(define (run-cmd-out prog . args)
  (define out (open-output-string))
  (define err (open-output-string))
  (define ok?
    (parameterize ([current-output-port out]
                   [current-error-port err])
      (apply system* prog args)))
  (values ok? (get-output-string out) (get-output-string err)))

(define diff-program-src
  #<<BEDROCK
#lang bedrock

(require bedrock/std/vec
         bedrock/std/option
         bedrock/std/result
         bedrock/std/bytes)

(provide diff_minmax_const diff_ctrl_vec diff_abort_stdlib diff_nrvo_lifetimes)

(define-const WEIGHTS : (Array u64 8) (array-make 3 7 11 13 17 19 23 29))
(define-const BIAS : i64 -42)

(define-struct AlignedPair #:layout c #:align 64
  [lo : i64]
  [hi : i64 #:align 64])

(define-effect (Bail [code : i64] [acc : i64]) #:abort)

(define-view (pair-lo [p : (Ref AlignedPair)]) -> [v : (Ref i64)]
  (let-view ([f (field p lo)])
    (yield f)))

(define-fn (add-bias [x : i64]) -> i64
  (+ x BIAS))

;; 1. Signed & unsigned min/max/clamp + define-const + checked +! arithmetic
(export-c (diff_minmax_const [a : i64] [b : i64] [c : i64]) -> i64
  (let* ([lo (min a b)]
         [hi (max a b)]
         [cl (clamp c lo hi)]
         [idx (bitand (zext u64 (if (< cl 0) (- 0 cl) cl)) 7)]
         [w (array-ref WEIGHTS idx)]
         [ap (AlignedPair lo hi)]
         [lo2 (let-view ([lv (pair-lo ap)]) (deref lv))])
    (+ (+ cl (zext i64 w)) (+ lo2 (add-bias hi)))))

;; 2. var/set!, while, return, labeled loop/break/continue, owned Vec + define-view
(export-c (diff_ctrl_vec [n : u64] [stop : u64]) -> i64
  (let ([cap (min n 64)])
    (var [v (vec-with-cap #:types (u64) cap)])
    (for-index ([i cap])
      (vec-push! v (+ (* i 3) (array-ref WEIGHTS (bitand i 7)))))
    ;; Mutate via vec-mut-slice
    (let-view ([(ms mlen) (vec-mut-slice v)])
      (var [k : u64 0])
      (while (< k mlen)
        (let ([idx k])
          (when (< idx mlen)
            (let ([cur (slice-ref ms idx)])
              (slice-set! ms idx (+ cur (zext u64 idx))))))
        (set! k (+ k 1))))
    ;; Nested labeled loop with break/continue + vec-slice + early return
    (let-view ([(s slen) (vec-slice v)])
      (var [acc : u64 0])
      (let ([found
             (loop outer ([i : u64 0]) #:invariant (<= i slen)
               (if (>= i slen)
                   acc
                   (let ([vi (slice-ref s i)])
                     (loop inner ([j : u64 0]) #:invariant (<= j 4)
                       (when (>= j 4)
                         (continue outer (+! i 1)))
                       (set! acc (+ acc (bitxor vi j)))
                       (when (= (+ i j) stop)
                         (break outer acc))
                       (recur (+! j 1))))))])
        (zext i64 found)))))

;; 3. Payload-bearing abort effect + generic handle + ByteBuf + Option/Result + auto eta
(define-fn (dbl-u64 [x : u64]) -> u64 (* x 2))

(define-fn (scan-checked [n : u64] [limit : i64]) -> i64
  #:effects (Bail)
  (var [buf (bytebuf-new)])
  (let ([m (min n 32)])
    (for-index ([i m])
      (bytebuf-push! buf (trunc u8 (+ i 1))))
    (let-view ([(s slen) (bytebuf-slice buf)])
      (var [sum : i64 0])
      (for-index ([i slen])
        (let ([next (+ sum (zext i64 (slice-ref s i)))])
          (when (> next limit)
            (perform Bail (zext i64 i) next))
          (set! sum next)))
      sum)))

(export-c (diff_abort_stdlib [n : u64] [limit : i64]) -> i64
  (let* ([base (handle (scan-checked n limit)
                 [(Bail idx val) (+ (* idx 1000) val)])]
         [opt (option-map (Some (zext u64 (if (< base 0) 0 base))) dbl-u64)]
         [res : (Result u64 i64) (if (> base 50) (Ok (option-unwrap-or opt 0)) (Err base))])
    (zext i64 (result-unwrap-or-else res (lambda (e) (+ (zext u64 (if (< e 0) 0 e)) 7))))))

;; 4. NRVO, in-place Box/Shared/Arena, array-repeat fast paths, packed structs,
;;    staged resource drops on abort, and scoped stack-slot lifetimes under ASan.
(define-struct ZeroRec
  [a : u64]
  [b : bool]
  [c : f64])

(define-struct LeafPage
  [count : u64]
  [keys : (Array u64 64)]
  [flags : (Array u8 16)])

(define-struct PackedWrap #:layout packed
  [tag : u8]
  [pair : AlignedPair])

(define-struct OwnedPair
  [first : (Box u64)]
  [second : (Box u64)])

(define-fn (make-leaf-page [n : u64] [b : u8]) -> LeafPage
  (let ([guard (box-new n)])
    (let-view ([r (box-deref guard)])
      (if (= (bitand (deref r) 1) 0)
          (LeafPage (deref r) (array-repeat 0 64) (array-repeat b 16))
          (with-epoch
            (LeafPage (+ (deref r) 10) (array-repeat 0 64) (array-repeat b 16)))))))

(define-fn (sum-leaf-page [p : LeafPage]) -> u64
  (+ (+ (field p count) (array-ref (field p keys) 3))
     (zext u64 (array-ref (field p flags) 7))))

(define-fn (maybe-abort-box [x : i64]) -> (Box u64)
  #:effects (Bail)
  (when (< x 0)
    (perform Bail x -99))
  (box-new (zext u64 x)))

(define-fn (make-owned-pair-abort [x : i64]) -> OwnedPair
  #:effects (Bail)
  (OwnedPair (box-new 100) (maybe-abort-box x)))

(define-fn (make-boxed-leaf-abort [x : i64]) -> (Box LeafPage)
  #:effects (Bail)
  (box-new (if (< x 0)
               (perform Bail x -77)
               (LeafPage (zext u64 x) (array-repeat 0 64) (array-repeat 5 16)))))

(define-fn (early-ret-scoped [n : u64]) -> u64
  (let ([p (make-leaf-page n (trunc u8 n))])
    (when (> n 10)
      (return (+ (sum-leaf-page p) 1000)))
    (sum-leaf-page p)))

(export-c (diff_nrvo_lifetimes [n : u64] [x : i64]) -> i64
  ;; Direct NRVO + share/box-new/arena-alloc in-place construction
  (let* ([sh (share (make-leaf-page n (trunc u8 (+ n 3))))]
         [bx (box-new (LeafPage n (array-repeat 0 64) (array-repeat (trunc u8 n) 16)))]
         [sh-sum (let-view ([r (shared-deref sh)])
                   (+ (field r count) (zext u64 (array-ref (field r flags) 5))))]
         [bx-sum (let-view ([r (box-deref bx)])
                   (+ (field r count) (zext u64 (array-ref (field r flags) 15))))]
         [ar-sum (with-arena (ar)
                   (let ([ap (arena-alloc ar (LeafPage (+ n 1) (array-repeat 0 64) (array-repeat 9 16)))])
                     (let-view ([r (in-deref ap)])
                       (+ (field r count) (zext u64 (array-ref (field r flags) 0))))))]
         ;; array-repeat edge cases: -0.0 sign bit, nested zero struct, dynamic bool, count 0
         [negz : (Array f64 4) (array-repeat -0.0 4)]
         [negz-bit (shr (f64->bits (array-ref negz 3)) 63)]
         [zrecs : (Array ZeroRec 4) (array-repeat (ZeroRec 0 #f 0.0) 4)]
         [zrec-v (field (array-ref zrecs 2) a)]
         [dbools : (Array bool 8) (array-repeat (= (bitand n 1) 1) 8)]
         [dbool-v : u64 (if (array-ref dbools 4) 1 0)]
         [empty-arr : (Array u64 0) (array-repeat n 0)]
         ;; Packed struct containing aligned sub-struct (must not over-align)
         [pw (PackedWrap 7 (AlignedPair x (+ x 1)))]
         [pw-v (+ (zext i64 (field pw tag)) (field (field pw pair) hi))]
         ;; Staged drops on abort in struct-make & box-new (ASan checks 0 leaks!)
         [ab1 (handle (let ([op (make-owned-pair-abort x)])
                        (let-view ([r (box-deref (field op second))])
                          (zext i64 (deref r))))
                [(Bail code tag) (+ code tag)])]
         [ab2 (handle (let ([bl (make-boxed-leaf-abort x)])
                        (let-view ([r (box-deref bl)])
                          (zext i64 (field r count))))
                [(Bail code tag) (+ code tag)])]
         ;; Scoped slots inside nested labeled loops with continue/break + early return
         [loop-sum
          (let ([cap (min n 8)])
            (var [acc : u64 0])
            (loop outer ([i : u64 0]) #:invariant (<= i cap)
              (if (>= i cap)
                  acc
                  (let ([p (make-leaf-page i (trunc u8 i))])
                    (loop inner ([j : u64 0]) #:invariant (<= j 3)
                      (when (>= j 3)
                        (continue outer (+! i 1)))
                      (let ([q (LeafPage (+ i j) (array-repeat 0 64) (array-repeat 1 16))])
                        (set! acc (+ acc (sum-leaf-page q)))
                        (when (= (+ i j) 5)
                          (break outer (+ acc (sum-leaf-page p)))))
                      (recur (+! j 1)))))))]
         ;; Loop with aggregate loop variable (recur) + aggregate break value
         [agg-loop-v
          (let ([res
                 (loop agg ([cur : AlignedPair (AlignedPair 1 2)] [k : u64 0])
                   (if (>= k (min n 4))
                       (let ([done (AlignedPair (field cur lo) (+ (field cur hi) 10))])
                         (break agg done))
                       (let ([next (AlignedPair (+ (field cur lo) (zext i64 k))
                                                (+ (field cur hi) 1))])
                         (recur next (+ k 1)))))])
            (+ (field res lo) (field res hi)))])
    (+ (+ (+ (zext i64 sh-sum) (zext i64 bx-sum))
          (+ (zext i64 ar-sum) (zext i64 (+ (+ negz-bit zrec-v) (+ dbool-v (early-ret-scoped n))))))
       (+ (+ pw-v (+ ab1 ab2))
          (+ (zext i64 loop-sum) agg-loop-v)))))
BEDROCK
  )

(define diff-c-harness
  #<<C
#include <stdint.h>
#include <stdio.h>
#include <inttypes.h>

int64_t diff_minmax_const(int64_t a, int64_t b, int64_t c);
int64_t diff_ctrl_vec(uint64_t n, uint64_t stop);
int64_t diff_abort_stdlib(uint64_t n, int64_t limit);
int64_t diff_nrvo_lifetimes(uint64_t n, int64_t x);

int main(void) {
    printf("%" PRId64 "\n", diff_minmax_const(10, -5, 3));
    printf("%" PRId64 "\n", diff_minmax_const(-100, 50, -999));
    printf("%" PRId64 "\n", diff_minmax_const(9223372036854775807LL, -9223372036854775807LL - 1LL, 0));
    printf("%" PRId64 "\n", diff_ctrl_vec(0, 5));
    printf("%" PRId64 "\n", diff_ctrl_vec(12, 7));
    printf("%" PRId64 "\n", diff_ctrl_vec(20, 999));
    printf("%" PRId64 "\n", diff_abort_stdlib(10, 1000));
    printf("%" PRId64 "\n", diff_abort_stdlib(20, 15));
    printf("%" PRId64 "\n", diff_abort_stdlib(5, 10));
    printf("%" PRId64 "\n", diff_nrvo_lifetimes(0, 5));
    printf("%" PRId64 "\n", diff_nrvo_lifetimes(7, -3));
    printf("%" PRId64 "\n", diff_nrvo_lifetimes(12, 42));
    return 0;
}
C
  )

(define test-cases
  (list
   (list 'diff_minmax_const (list 10 -5 3))
   (list 'diff_minmax_const (list -100 50 -999))
   (list 'diff_minmax_const (list 9223372036854775807 -9223372036854775808 0))
   (list 'diff_ctrl_vec     (list 0 5))
   (list 'diff_ctrl_vec     (list 12 7))
   (list 'diff_ctrl_vec     (list 20 999))
   (list 'diff_abort_stdlib (list 10 1000))
   (list 'diff_abort_stdlib (list 20 15))
   (list 'diff_abort_stdlib (list 5 10))
   (list 'diff_nrvo_lifetimes (list 0 5))
   (list 'diff_nrvo_lifetimes (list 7 -3))
   (list 'diff_nrvo_lifetimes (list 12 42))))

(define (run-diff-ub-tests)
  (set! pass-count 0)
  (set! fail-count 0)
  (define tmp (make-temporary-directory "bedrock-diff-ub-~a"))
  (define clang (path->string (or (find-executable-path "clang") (string->path "/usr/bin/clang"))))

  (dynamic-wind
    void
    (lambda ()
      (printf "\n=== 4-Way Differential Parity (Model == Core IR == --no-ub-attrs == Full UB + ASan) ===\n")
      (define src (build-path tmp "diff_ub.rkt"))
      (define c-path (build-path tmp "harness.c"))
      (display-to-file diff-program-src src #:exists 'replace)
      (display-to-file diff-c-harness c-path #:exists 'replace)

      ;; Build 1: Native -O3 --no-ub-attrs
      (define no-ub-o (build-path tmp "diff_no_ub.o"))
      (define res-no-ub
        (parameterize ([current-ub-attrs? #f])
          (build-bedrock-program src #:output no-ub-o #:opt-level "-O3")))
      (define no-ub-exe (build-path tmp "diff_no_ub"))
      (define-values (cc1 _o1 e1)
        (run-cmd-out clang "-O3" (path->string c-path) (path->string no-ub-o) "-o" (path->string no-ub-exe)))
      (check-true "native -O3 --no-ub-attrs builds and links" cc1 e1)

      ;; Build 2: Native -O3 default (full UB attrs) + ASan
      (define ub-asan-o (build-path tmp "diff_ub_asan.o"))
      (define res-ub
        (parameterize ([current-ub-attrs? #t])
          (build-bedrock-program src #:output ub-asan-o #:opt-level "-O3" #:sanitize 'address)))
      (define ub-asan-exe (build-path tmp "diff_ub_asan"))
      (define-values (cc2 _o2 e2)
        (run-cmd-out clang "-O3" "-fsanitize=address"
                     (path->string c-path) (path->string ub-asan-o) "-o" (path->string ub-asan-exe)))
      (check-true "native -O3 full UB attrs + ASan builds and links" cc2 e2)

      (define-values (r1 out1 err1) (run-cmd-out (path->string no-ub-exe)))
      (check-true "native -O3 --no-ub-attrs exits 0" r1 err1)
      (define-values (r2 out2 err2) (run-cmd-out (path->string ub-asan-exe)))
      (check-true "native -O3 full UB attrs + ASan exits 0 with 0 sanitizer errors" r2 err2)

      (define vals-no-ub (map string->number (string-split (string-trim out1) "\n")))
      (define vals-ub-asan (map string->number (string-split (string-trim out2) "\n")))

      ;; Run 3: Core IR interpreter (Core IR `i64` is signless two's-complement u64 -> convert to i64)
      (define (u64->i64 x)
        (if (>= x (arithmetic-shift 1 63))
            (- x (arithmetic-shift 1 64))
            x))
      (define core-prog (hash-ref res-ub 'core-prog))
      (define vals-core
        (for/list ([tc (in-list test-cases)])
          (define-values (vs _mem) (core-interp-prog core-prog (car tc) (cadr tc)))
          (u64->i64 (car vs))))

      ;; Run 4: Racket reference model
      (define vals-model
        (for/list ([tc (in-list test-cases)])
          (define f (dynamic-require src (car tc)))
          (apply f (cadr tc))))

      (for ([tc (in-list test-cases)]
            [vm (in-list vals-model)]
            [vc (in-list vals-core)]
            [vn (in-list vals-no-ub)]
            [vu (in-list vals-ub-asan)])
        (define label (format "4-way parity ~a~a == ~a" (car tc) (cadr tc) vm))
        (check-true label
                    (and (= vm vc) (= vc vn) (= vn vu))
                    (format "model=~a core=~a no-ub=~a ub+asan=~a" vm vc vn vu))))
    (lambda () (delete-directory/files tmp #:must-exist? #f)))

  (printf "\nDifferential UB-Attribute Parity Summary: ~a passed, ~a failed\n" pass-count fail-count)
  (values pass-count fail-count))

(module+ main
  (define-values (_p f) (run-diff-ub-tests))
  (when (> f 0) (exit 1)))
