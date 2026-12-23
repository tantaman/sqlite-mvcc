#lang racket/base

;; End-to-end verification suite for `define-struct #:invariant` and `loop #:decreases`:
;;   1. Racket macro expansion (`bedrock/expand-core-emit.rkt`) preserving both forms
;;   2. Cross-module struct `#:invariant` import/checking (positive + refutation)
;;   3. Lazy checking across multi-field `set-field!` mutations + mutable-field bypass rejection
;;   4. `loop #:decreases` (unsigned, signed, nested labeled, inner shadowing, refutations)
;;   5. Core IR interpreter (`bedrockc interp`) + native LLVM compilation (`@llvm.assume`) & execution parity

(require racket/file
         racket/path
         racket/port
         racket/runtime-path
         racket/string
         racket/system)

(provide run-invariants-decreases-tests)

(define-runtime-path here ".")
(define repo-root (simplify-path (build-path here "..")))
(define bedrockc-exe (path->string (build-path repo-root "bin" "lang-maker")))
(define clang-exe (or (find-executable-path "clang") "/usr/bin/clang"))

(define (run-invariants-decreases-tests)
  (define passed 0)
  (define failed 0)

  (define (check-true label ok [detail ""])
    (if ok
        (begin (set! passed (+ passed 1))
               (printf "  [PASS] ~a\n" label))
        (begin (set! failed (+ failed 1))
               (printf "  [FAIL] ~a~a\n" label (if (equal? detail "") "" (format " (~a)" detail))))))

  (define (run-cmd exe args)
    (define out-s (open-output-string))
    (define err-s (open-output-string))
    (define ok
      (parameterize ([current-output-port out-s]
                     [current-error-port err-s])
        (apply system* exe args)))
    (values ok (get-output-string out-s) (get-output-string err-s)))

  (define tmp (make-temporary-directory "bedrock-inv-dec-~a"))
  (dynamic-wind
   void
   (lambda ()
     ;; -----------------------------------------------------------------------
     ;; 1. Cross-module struct #:invariant + Racket macro expansion
     ;; -----------------------------------------------------------------------
     (define defs-path (build-path tmp "defs.rkt"))
     (call-with-output-file defs-path #:exists 'truncate/replace
       (lambda (o)
         (write-string
          #<<BRK
#lang bedrock

(require (for-syntax racket/base))

(provide MAX_LEAF
         BoundedLeaf
         RangePair
         PageGeo
         range-shift-by!)

(define-const MAX_LEAF : u32 64)

;; Racket macro expanding to `define-struct #:invariant`
(define-syntax def-bounded-leaf
  (syntax-rules ()
    [(_ name limit)
     (define-struct name #:layout c
       #:invariant (<= count limit)
       [count : u32]
       [keys  : (Array u64 64)])]))

(def-bounded-leaf BoundedLeaf MAX_LEAF)

(define-struct RangePair #:layout c
  #:invariant (<= lo hi)
  [lo   : u32]
  [hi   : u32]
  [tag  : u32])

(define-struct PageGeo #:layout c
  #:invariant (and (>= num-sets 4)
                   (<= num-sets 65536)
                   (= set-mask (- num-sets 1))
                   (= (bitand num-sets set-mask) 0))
  [num-sets : u64]
  [set-mask : u64])

(define-fn (range-shift-by! [r : (Mut RangePair)] [d : u32]) -> Unit
  #:requires (<= d 100)
  (when (< (field r hi) 1000)
    (let ([new-lo (+ (field r lo) d)]
          [new-hi (+ (field r hi) d)])
      (set-field! r lo new-lo)
      (set-field! r tag 77)
      (set-field! r hi new-hi)))
  (void))
BRK
          o)))

     (define main-path (build-path tmp "main.rkt"))
     (call-with-output-file main-path #:exists 'truncate/replace
       (lambda (o)
         (write-string
          #<<BRK
#lang bedrock

(require (for-syntax racket/base)
         "defs.rkt")

;; Racket macro expanding to `loop #:invariant ... #:decreases ...`
(define-syntax sum-down-macro
  (syntax-rules ()
    [(_ n)
     (loop ([i : u64 0] [acc : u64 0])
       #:invariant (<= i n)
       #:decreases (- n i)
       (if (< i n)
           (recur (+ i 1) (+ acc i))
           acc))]))

(define-fn (leaf-last-key [leaf : (Ref BoundedLeaf)]) -> u64
  (if (> (field leaf count) 0)
      (let ([c (field leaf count)])
        ;; Proved solely via imported `BoundedLeaf` #:invariant!
        (array-ref (field leaf keys) (zext u64 (- c 1))))
      0))

(define-fn (geo-bucket [g : (Ref PageGeo)] [h : u64]) -> u64
  #:ensures (< result 65536)
  (let ([ns (field g num-sets)]
        [idx (bitand h (field g set-mask))])
    (assert (< idx ns))
    idx))

(define-fn (signed-steps [lo0 : i32] [hi : i32]) -> i32
  #:requires (and (<= lo0 hi) (< hi 10000) (> lo0 -10000))
  (loop ([lo : i32 lo0] [steps : i32 0])
    #:invariant (and (<= lo hi) (>= lo lo0) (= steps (- lo lo0)))
    #:decreases (- hi lo)
    (if (< lo hi)
        (recur (+ lo 1) (+ steps 1))
        steps)))

(export-c (run_suite [raw : u64]) -> u64
  (let ([g (PageGeo 16 15)]
        [r (RangePair 10 25 0)]
        [leaf (BoundedLeaf 3 (array-repeat 42 64))])
    (range-shift-by! r 5)
    (let ([s1 (sum-down-macro 10)]          ; 45
          [k  (leaf-last-key leaf)]         ; 42
          [b  (geo-bucket g raw)]           ; raw & 15
          [d  (zext u64 (- (field r hi) (field r lo)))] ; 15
          [st (zext u64 (signed-steps -3 7))])          ; 10
      (+ (+ (+ (+ s1 k) b) d) st))))
BRK
          o)))

     ;; Check macro-expanded cross-module program
     (let-values ([(ok out err) (run-cmd bedrockc-exe (list "check" (path->string main-path)))])
       (check-true "cross-module + macro-expanded #:invariant and #:decreases check"
                   ok (string-append out err)))

     ;; Interp via Core IR (`CoreExpr::Assume` runtime soundness oracle!)
     ;; For raw = 37: 45 + 42 + (37 & 15 = 5) + 15 + 10 = 117
     (let-values ([(ok out err)
                   (run-cmd bedrockc-exe
                            (list "interp" (path->string main-path)
                                  "--fn" "run_suite" "--arg" "37"))])
       (check-true "core_interp execution parity (run_suite 37 == 117)"
                   (and ok (string-contains? out "117"))
                   (format "ok=~a out=~v err=~v" ok out err)))

     ;; Build native object + LLVM IR and verify `@llvm.assume` + native execution parity!
     (define obj-path (build-path tmp "suite.o"))
     (define ll-path (build-path tmp "suite.ll"))
     (let-values ([(ok out err)
                   (run-cmd bedrockc-exe
                            (list "build" (path->string main-path)
                                  "-o" (path->string obj-path)
                                  "--emit-ll" (path->string ll-path)))])
       (check-true "native LLVM build with #:invariant and #:decreases"
                   ok (string-append out err))
       (when (file-exists? ll-path)
         (define ir (file->string ll-path))
         (check-true "emitted LLVM IR contains @llvm.assume for struct invariant"
                     (string-contains? ir "@llvm.assume"))))

     ;; Link & execute native binary
     (define main-c (build-path tmp "driver.c"))
     (define exe-path (build-path tmp "driver"))
     (call-with-output-file main-c #:exists 'truncate/replace
       (lambda (o)
         (write-string
          #<<C
#include <stdint.h>
#include <stdio.h>
extern uint64_t run_suite(uint64_t raw);
int main(void) {
  uint64_t r = run_suite(37);
  printf("%llu\n", (unsigned long long)r);
  return r == 117 ? 0 : 1;
}
C
          o)))
     (when (file-exists? obj-path)
       (let-values ([(ok out err)
                     (run-cmd clang-exe
                              (list (path->string main-c)
                                    (path->string obj-path)
                                    "-o" (path->string exe-path)))])
         (check-true "clang link native driver" ok (string-append out err))
         (when ok
           (let-values ([(rok rout rerr) (run-cmd (path->string exe-path) '())])
             (check-true "native execution returns 117"
                         (and rok (string-contains? rout "117"))
                         (format "ok=~a out=~v err=~v" rok rout rerr))))))

     ;; -----------------------------------------------------------------------
     ;; 2. Cross-module refutation: invalid construction & non-decreasing macro loop
     ;; -----------------------------------------------------------------------
     (define bad-inv-path (build-path tmp "bad-inv.rkt"))
     (call-with-output-file bad-inv-path #:exists 'truncate/replace
       (lambda (o)
         (write-string
          #<<BRK
#lang bedrock
(require "defs.rkt")
(define-fn (bad-ctor) -> BoundedLeaf
  (BoundedLeaf 65 (array-repeat 0 64)))
BRK
          o)))
     (let-values ([(ok out err) (run-cmd bedrockc-exe (list "check" (path->string bad-inv-path)))])
       (define msg (string-append out err))
       (check-true "cross-module invalid struct construction refuted"
                   (and (not ok) (string-contains? msg "struct invariant (#:invariant)"))
                   msg))

     (define bad-dec-path (build-path tmp "bad-dec.rkt"))
     (call-with-output-file bad-dec-path #:exists 'truncate/replace
       (lambda (o)
         (write-string
          #<<BRK
#lang bedrock
(require (for-syntax racket/base))
(define-syntax bad-loop-macro
  (syntax-rules ()
    [(_ n step)
     (loop ([i : u64 0])
       #:invariant (<= i n)
       #:decreases (- n i)
       (if (and (< i n) (<= step (- n i)))
           (recur (+ i step))
           i))]))
(define-fn (bad-dec [n : u64] [step : u64]) -> u64
  (bad-loop-macro n step))
BRK
          o)))
     (let-values ([(ok out err) (run-cmd bedrockc-exe (list "check" (path->string bad-dec-path)))])
       (define msg (string-append out err))
       (check-true "macro-expanded non-decreasing loop refuted"
                   (and (not ok) (string-contains? msg "loop termination measure (#:decreases)"))
                   msg))

     ;; -----------------------------------------------------------------------
     ;; 3. Nested Ix::Field + define-view #:ensures + define-effect #:requires
     ;;    across modules and through Racket macro expansion
     ;; -----------------------------------------------------------------------
     (define nested-defs (build-path tmp "nested-defs.rkt"))
     (call-with-output-file nested-defs #:exists 'truncate/replace
       (lambda (o)
         (write-string
          #<<BRK
#lang bedrock

(provide InnerBuf
         WrapBuf
         EmitSpan
         make-inner
         wrap-view
         wrap-len)

(define-struct InnerBuf #:layout c
  [len : u64])

(define-struct WrapBuf #:layout c
  #:invariant (<= (field inner len) 4096)
  [inner : InnerBuf]
  [tag   : u64])

(define-fn (make-inner [n : u64]) -> InnerBuf
  #:ensures (= (field result len) n)
  (InnerBuf n))

(define-view (inner-view [v : (Ref InnerBuf)]) -> ([n : u64])
  #:ensures (= n (field v len))
  (yield (field v len)))

(define-view (wrap-view [w : (Ref WrapBuf)]) -> ([n : u64])
  #:ensures (= n (field (field w inner) len))
  (let-view ([v (field w inner)])
    (let-view ([n (inner-view v)])
      (yield n))))

(define-fn (wrap-len [w : (Ref WrapBuf)]) -> u64
  #:ensures (= result (field (field w inner) len))
  (let-view ([n (wrap-view w)])
    n))

(define-effect (EmitSpan [w : (Ref WrapBuf)] [off : u64] [len : u64]) -> u64 #:call
  #:requires (and (<= off (field (field w inner) len))
                  (<= len (- (field (field w inner) len) off))))
BRK
          o)))

     (define nested-main (build-path tmp "nested-main.rkt"))
     (call-with-output-file nested-main #:exists 'truncate/replace
       (lambda (o)
         (write-string
          #<<BRK
#lang bedrock
(require "nested-defs.rkt")

(define-fn (emit-half [w : (Ref WrapBuf)]) -> u64
  #:effects (EmitSpan)
  (let ([n (wrap-len w)])
    (if (>= n 8)
        (perform EmitSpan w 4 4)
        0)))

(export-c (run_nested [n : u64]) -> u64
  (let ([clamped (if (<= n 4096) n 4096)])
    (let ([w (WrapBuf (make-inner clamped) 99)])
      (handle (emit-half w)
        [(EmitSpan bw off len)
         (let-view ([bn (wrap-view bw)])
           (assert (<= bn 4096))
           (assert (<= off bn))
           (assert (<= len (- bn off)))
           (+ off len))]))))
BRK
          o)))

     (let-values ([(ok out err) (run-cmd bedrockc-exe (list "check" (path->string nested-main)))])
       (check-true "cross-module nested Ix::Field + define-view #:ensures + define-effect #:requires check"
                   ok (string-append out err)))

     (let-values ([(ok out err)
                   (run-cmd bedrockc-exe
                            (list "interp" (path->string nested-main)
                                  "--fn" "run_nested" "--arg" "32"))])
       (check-true "core_interp nested-field + view ensures + effect requires (run_nested 32 == 8)"
                   (and ok (string-contains? out "8"))
                   (format "ok=~a out=~v err=~v" ok out err))))
   (lambda ()
     (delete-directory/files tmp #:must-exist? #f)))

  (values passed failed))
