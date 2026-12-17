#lang racket/base

;; Section 1 Compiler Soundness Regression Suite:
;; Verifies SMT/obligation soundness, deferred sizeof & --unknown=trap,
;; ownership/generics/encapsulation/effect soundness, partial primitive traps,
;; define-const overflow checks, and backed LLVM UB attributes.

(require racket/file
         racket/format
         racket/list
         racket/match
         racket/path
         racket/port
         racket/runtime-path
         racket/string
         racket/system
         ffi/unsafe
         "../bedrock/ast.rkt"
         "../bedrock/compiler/driver.rkt")

(provide run-soundness-tests)

(define-runtime-path optional-box-tests "fixtures/optional-box")
(define-runtime-path cstring-tests "fixtures/cstring")
(define-runtime-path boxed-slice-tests "fixtures/boxed-slice")

(define (run-soundness-tests)
  (define passed 0)
  (define failed 0)

  (define (check-true label ok [detail ""])
    (if ok
        (begin (set! passed (+ passed 1))
               (printf "  [PASS] ~a\n" label))
        (begin (set! failed (+ failed 1))
               (printf "  [FAIL] ~a~a\n" label (if (equal? detail "") "" (format " (~a)" detail))))))

  (define (check-equal label actual expected)
    (if (equal? actual expected)
        (begin (set! passed (+ passed 1))
               (printf "  [PASS] ~a\n" label))
        (begin (set! failed (+ failed 1))
               (printf "  [FAIL] ~a (expected ~v, got ~v)\n" label expected actual))))

  ;; Compile a temporary module in an isolated namespace, expecting an error matching `substrings`.
  (define (check-compile-error tmp fname src substrings [label #f]
                               #:unknown-mode [unk 'error]
                               #:build? [build? #f]
                               #:target [target #f]
                               #:ptr-size [ptr-size #f])
    (define p (build-path tmp fname))
    (call-with-output-file p #:exists 'truncate/replace (lambda (o) (write-string src o)))
    (define err-msg #f)
    (with-handlers ([exn:fail? (lambda (e) (set! err-msg (exn-message e)))])
      (parameterize ([current-unknown-mode unk]
                     [current-target-pointer-size (or ptr-size (current-target-pointer-size))])
        (if build?
            (build-bedrock-program p
                                   #:output (build-path tmp (string-append fname ".o"))
                                   #:unknown-mode unk
                                   #:target target)
            (let ([ns (make-base-namespace)])
              (parameterize ([current-namespace ns])
                (dynamic-require p #f))))))
    (define ok?
      (and err-msg
           (for/and ([s (in-list substrings)])
             (string-contains? err-msg s))))
    (check-true (or label (format "~a rejected" fname))
                ok?
                (cond [(not err-msg) "unexpectedly succeeded!"]
                      [else (format "missing ~v in: ~a" substrings err-msg)])))

  ;; Compile a temporary module and assert it succeeds.
  (define (check-compile-ok tmp fname src [label #f]
                            #:unknown-mode [unk 'error]
                            #:build? [build? #f]
                            #:target [target #f]
                            #:ptr-size [ptr-size #f])
    (define p (build-path tmp fname))
    (call-with-output-file p #:exists 'truncate/replace (lambda (o) (write-string src o)))
    (define err-msg #f)
    (define res #f)
    (with-handlers ([exn:fail? (lambda (e) (set! err-msg (exn-message e)))])
      (parameterize ([current-unknown-mode unk]
                     [current-target-pointer-size (or ptr-size (current-target-pointer-size))])
        (set! res
              (if build?
                  (build-bedrock-program p
                                         #:output (build-path tmp (string-append fname ".o"))
                                         #:unknown-mode unk
                                         #:target target)
                  (let ([ns (make-base-namespace)])
                    (parameterize ([current-namespace ns])
                      (dynamic-require p #f)))))))
    (check-true (or label (format "~a compiles cleanly" fname))
                (not err-msg)
                (or err-msg ""))
    res)

  ;; Run a native executable and return its exit code (0 = normal, non-zero = trap/signal).
  (define (run-native-exit exe . args)
    (define-values (proc out in err)
      (apply subprocess #f #f #f exe args))
    (close-output-port in)
    (define out-s (port->string out))
    (define err-s (port->string err))
    (close-input-port out)
    (close-input-port err)
    (subprocess-wait proc)
    (values (subprocess-status proc) out-s err-s))

  (define tmp (make-temporary-directory "bedrock-soundness-~a"))
  (dynamic-wind
    void
    (lambda ()
      ;; =======================================================================
      ;; 1. SMT & Obligation Soundness
      ;; =======================================================================
      (printf "\n=== 1. SMT & Obligation Soundness ===\n")

      ;; 1a. Immutable let/param integers cannot be Mut-borrowed or mutably captured
      (check-compile-error
       tmp "neg_immut_let_mut_param.rkt"
       #<<BEDROCK
#lang bedrock
(define-fn (clobber! [x : (Mut u64)]) -> Unit (set! x 99))
(define-fn (bad [s : (Ref (Slice u8 n))] [n : u64]) -> u8
  #:requires (> n 1)
  (let ([i : u64 0])
    (clobber! i)
    (slice-ref s i)))
BEDROCK
       '("immutable integer `i`")
       "rejects passing immutable `let` integer as (Mut u64)")

      (check-compile-error
       tmp "neg_immut_param_mut.rkt"
       #<<BEDROCK
#lang bedrock
(define-fn (clobber! [x : (Mut u64)]) -> Unit (set! x 99))
(define-fn (bad [i : u64]) -> u64
  (clobber! i)
  i)
BEDROCK
       '("immutable integer `i`")
       "rejects passing immutable integer param as (Mut u64)")

      (check-compile-error
       tmp "neg_immut_let_lam_mut.rkt"
       #<<BEDROCK
#lang bedrock
(define-fn (run [f : (Fn () -> Unit)]) -> Unit (f))
(define-fn (clobber! [x : (Mut u64)]) -> Unit (set! x 99))
(define-fn (bad) -> u64
  (let ([i : u64 0])
    (run (lambda () (clobber! i)))
    i))
BEDROCK
       '("immutable integer `i`")
       "rejects mutably capturing immutable `let` integer in closure")

      (check-compile-ok
       tmp "pos_var_mut_param.rkt"
       #<<BEDROCK
#lang bedrock
(define-fn (inc! [x : (Mut u64)]) -> Unit (set! x (+ x 1)))
(define-fn (run [f : (Fn () -> Unit)]) -> Unit (f))
(define-fn (ok) -> u64
  (var [i : u64 0])
  (inc! i)
  (run (lambda () (inc! i)))
  i)
BEDROCK
       "accepts Mut borrow & mutable capture of `(var [i : u64 0])`")

      ;; 1b. Signed arithmetic right shift (`shr` -> `ashr` vs `lshr`)
      (check-compile-error
       tmp "neg_signed_shr_lshr.rkt"
       #<<BEDROCK
#lang bedrock
(define-fn (bad [x : i64]) -> i64
  #:requires (= x -2)
  #:ensures (= result 9223372036854775807)
  (shr x 1))
BEDROCK
       '("postcondition")
       "Z3 refutes logical-shift claim on signed `(shr -2 1)`")

      (check-compile-ok
       tmp "pos_signed_shr_ashr.rkt"
       #<<BEDROCK
#lang bedrock
(define-fn (ok [x : i64]) -> i64
  #:requires (= x -2)
  #:ensures (= result -1)
  (shr x 1))
BEDROCK
       "Z3 proves arithmetic shift `(= (shr -2 1) -1)` on i64")

      ;; 1c. Bit-width & signedness soundness in slice lengths and views
      (check-compile-error
       tmp "neg_signed_slice_len.rkt"
       #<<BEDROCK
#lang bedrock
(define-fn (bad [s : (Ref (Slice u8 n))] [n : i64]) -> u8
  #:requires (> n 0)
  (slice-ref s 0))
BEDROCK
       '("unsigned integer")
       "elaborate rejects signed slice length `(Slice u8 n)` with `n : i64`")

      (check-compile-error
       tmp "neg_neg_lit_slice_len.rkt"
       #<<BEDROCK
#lang bedrock
(define-fn (bad [s : (Ref (Slice u8 -1))]) -> u64 0)
BEDROCK
       '("cannot be negative")
       "elaborate rejects negative literal slice length `(Slice u8 -1)`")

      (check-compile-error
       tmp "neg_u8_slice_len_256.rkt"
       #<<BEDROCK
#lang bedrock
(define-fn (bad [s : (Ref (Slice u8 n))] [n : u8]) -> u8
  (let-view ([lo hi (split-at s 256)])
    0))
BEDROCK
       '("split-at")
       "Z3 refutes `split-at` at 256 on narrow `(Slice u8 n)` (`n : u8`)")

      (check-compile-error
       tmp "neg_i8_sub_slice_neg.rkt"
       #<<BEDROCK
#lang bedrock
(define-fn (bad [s : (Ref (Slice u8 10))] [k : i8]) -> u8
  #:requires (< k 0)
  (let-view ([sub (sub-slice s k 1)])
    (slice-ref sub 0)))
BEDROCK
       '("sub-slice")
       "Z3 refutes negative `i8` start offset in `sub-slice`")

      (check-compile-error
       tmp "neg_i8_split_at_neg.rkt"
       #<<BEDROCK
#lang bedrock
(define-fn (bad [s : (Ref (Slice u8 10))] [k : i8]) -> u8
  #:requires (< k 0)
  (let-view ([lo hi (split-at s k)])
    0))
BEDROCK
       '("split-at")
       "Z3 refutes negative `i8` cut offset in `split-at`")

      (check-compile-ok
       tmp "pos_u8_index_256.rkt"
       #<<BEDROCK
#lang bedrock
(define-fn (ok [a : (Ref (Array u8 256))] [i : u8]) -> u8
  (array-ref a i))
BEDROCK
       "proves narrow `u8` index into `(Array u8 256)` in bounds")

      ;; 1d. e-break & e-perform #:ensures verification
      (check-compile-error
       tmp "neg_break_ensures.rkt"
       #<<BEDROCK
#lang bedrock
(define-fn (bad [n : u64]) -> u64
  #:ensures (= result 42)
  (loop ([i : u64 0])
    (if (< i n)
        (break 7)
        42)))
BEDROCK
       '("postcondition")
       "Z3 refutes `break` value violating function `#:ensures`")

      (check-compile-error
       tmp "neg_perform_ensures.rkt"
       #<<BEDROCK
#lang bedrock
(define-effect (GetVal) -> u64 #:call)
(define-fn (bad) -> u64
  #:effects (GetVal)
  #:ensures (= result 42)
  (perform GetVal))
BEDROCK
       '("postcondition")
       "Z3 refutes tail `#:call` `perform` violating `#:ensures`")

      ;; 1e. Slice-length agreement across closures, In-slices, and let-view shadowing
      (check-compile-error
       tmp "neg_closure_slice_len.rkt"
       #<<BEDROCK
#lang bedrock
(define-fn (bad [s : (Ref (Slice u8 2))]
                [f : (Fn ([xs : (Ref (Slice u8 10))]) -> u8)]) -> u8
  (f s))
BEDROCK
       '("slice length agreement")
       "Z3 refutes closure call with mismatched slice length (2 vs 10)")

      (check-compile-error
       tmp "neg_if_in_slice_len.rkt"
       #<<BEDROCK
#lang bedrock
(define-fn (bad #:region (r) [a : (Arena r)] [c : bool]) -> (In r (Slice u8 10))
  (if c
      (arena-alloc-slice a 10 (trunc u8 0))
      (arena-alloc-slice a 2 (trunc u8 0))))
BEDROCK
       '("slice length agreement")
       "Z3 refutes `(In r (Slice u8 2))` returned where `(In r (Slice u8 10))` expected")

      (check-compile-error
       tmp "neg_let_view_shadow_len.rkt"
       #<<BEDROCK
#lang bedrock
(define-fn (bad [s : (Ref (Slice u8 n))] [n : u64]) -> u8
  #:requires (> n 0)
  (let ([arr : (Array u64 2) (array-make 99 99)])
    (let-view ([n (slice-at arr 0)])
      (slice-ref s (deref n)))))
BEDROCK
       '("slice-ref index in bounds")
       "let-view shadowing length variable `n` does not leak stale equality")

      ;; 1f. Generic callee _targs substitution in #:requires / #:ensures
      (check-compile-error
       tmp "neg_generic_sizeof_req.rkt"
       #<<BEDROCK
#lang bedrock
(define-fn (only-small #:forall (T) [x : (Ref T)]) -> u64
  #:requires (< (sizeof T) 8)
  0)
(define-fn (bad [x : (Ref u64)]) -> u64
  (only-small x))
BEDROCK
       '("precondition")
       "Z3 refutes generic callee `#:requires (< (sizeof T) 8)` when T = u64")

      (check-compile-ok
       tmp "pos_generic_sizeof_req.rkt"
       #<<BEDROCK
#lang bedrock
(define-fn (only-word #:forall (T) [x : (Ref T)]) -> u64
  #:requires (= (sizeof T) 8)
  #:ensures (= result 8)
  8)
(define-fn (ok [x : (Ref u64)]) -> u64
  #:ensures (= result 8)
  (only-word x))
BEDROCK
       "Z3 proves generic callee `#:requires`/`#:ensures` with `(sizeof T)` when T = u64")

      ;; =======================================================================
      ;; 2. Deferred sizeof & --unknown=trap
      ;; =======================================================================
      (printf "\n=== 2. Deferred sizeof & --unknown=trap ===\n")

      (define wasm-triple "wasm32-unknown-unknown")
      ;; Deferred sizeof inside export-c, actor, unreferenced define-fn
      (check-compile-error
       tmp "neg_sizeof_export_wasm.rkt"
       #<<BEDROCK
#lang bedrock
(export-c (bad_ptr_sz) -> u64
  (assert (= (sizeof (Ptr u8)) 8))
  0)
BEDROCK
       '("assert")
       "deferred sizeof in export-c refuted on wasm32 (ptr-size = 4)"
       #:build? #t #:target wasm-triple #:ptr-size 4)

      (check-compile-error
       tmp "neg_sizeof_actor_wasm.rkt"
       #<<BEDROCK
#lang bedrock
(define-actor BadActor
  [x : u64]
  (on (Check) -> u64
    (assert (= (sizeof (Ptr u8)) 8))
    x))
(export-c (trigger) -> u64
  (let ([a (actor-spawn BadActor 0)])
    (actor-send! a Check)
    0))
BEDROCK
       '("assert")
       "deferred sizeof in actor handler refuted on wasm32 (ptr-size = 4)"
       #:build? #t #:target wasm-triple #:ptr-size 4)

      (check-compile-error
       tmp "neg_sizeof_unref_fn_wasm.rkt"
       #<<BEDROCK
#lang bedrock
(define-fn (unreferenced_helper) -> u64
  (assert (= (sizeof (Ptr u8)) 8))
  0)
(export-c (ok_root) -> u64 1)
BEDROCK
       '("assert")
       "deferred sizeof in unreferenced library define-fn refuted on wasm32"
       #:build? #t #:target wasm-triple #:ptr-size 4)

      (check-compile-ok
       tmp "pos_sizeof_export_64.rkt"
       #<<BEDROCK
#lang bedrock
(export-c (ok_ptr_sz) -> u64
  (assert (= (sizeof (Ptr u8)) 8))
  8)
BEDROCK
       "deferred sizeof in export-c verified on 64-bit native"
       #:build? #t)

      ;; --unknown=trap: runtime traps on unproved bounds & uncheckable contracts + cache-poisoning guard
      (define unk-mod-src
        #<<BEDROCK
#lang bedrock
(define-fn (require_prod [x : u64] [y : u64]) -> u64
  #:requires (= (* x (+ y 1)) 97)
  x)

(export-c (trap_bounds [a : u64] [b : u64]) -> u64
  (let ([arr : (Array u64 4) (array-make 10 20 30 40)])
    (array-ref arr (rem (* a (+ b 3)) 7))))

(export-c (trap_subslice [a : u64] [b : u64]) -> u64
  (let ([arr : (Array u64 4) (array-make 10 20 30 40)])
    (let-view ([s (array-slice arr)])
      (let-view ([sub (sub-slice s (rem (* a (+ b 3)) 7) 1)])
        (slice-ref sub 0)))))

(export-c (trap_contract [x : u64] [y : u64]) -> u64
  (require_prod x y))
BEDROCK
        )
      (define unk-p (build-path tmp "unk_trap_mod.rkt"))
      (call-with-output-file unk-p #:exists 'truncate/replace (lambda (o) (write-string unk-mod-src o)))
      (define unk-o (build-path tmp "unk_trap_mod.o"))
      ;; Force Z3 unknown by setting rlimit = 1!
      (define unk-res
        (build-bedrock-program unk-p #:output unk-o #:unknown-mode 'trap #:rlimit 1))
      (check-true "--unknown=trap builds with trapped obligations and disables ub-attrs"
                  (and (file-exists? unk-o)
                       (not (regexp-match? #px"getelementptr inbounds|\\bnoalias\\b|\\breadonly\\b"
                                           (hash-ref unk-res 'llvm-ir)))))
      (define unk-cp (hash-ref unk-res 'core-prog))
      ;; Valid in-bounds call succeeds in Core IR interp (a=1, b=0 -> (1*3)%7 = 3 < 4 -> 40)
      (define-values (ub-ok _m1) (core-interp-prog unk-cp 'trap_bounds '(1 0)))
      (check-equal "--unknown=trap bounds check allows valid in-bounds index" (car ub-ok) 40)
      ;; OOB call traps in Core IR interp (a=2, b=0 -> (2*3)%7 = 6 >= 4 -> TRAP!)
      (define ub-trapped?
        (with-handlers ([exn:bedrock-trap? (lambda (_) #t)])
          (core-interp-prog unk-cp 'trap_bounds '(2 0))
          #f))
      (check-true "--unknown=trap traps at runtime on OOB array-ref" ub-trapped?)
      ;; sub-slice OOB traps at runtime
      (define usub-trapped?
        (with-handlers ([exn:bedrock-trap? (lambda (_) #t)])
          (core-interp-prog unk-cp 'trap_subslice '(2 0))
          #f))
      (check-true "--unknown=trap traps at runtime on OOB sub-slice" usub-trapped?)
      ;; Uncheckable contract fails closed (traps even if runtime args happen to satisfy it)
      (define ucon-trapped?
        (with-handlers ([exn:bedrock-trap? (lambda (_) #t)])
          (core-interp-prog unk-cp 'trap_contract '(97 0))
          #f))
      (check-true "--unknown=trap fails closed on uncheckable precondition" ucon-trapped?)
      ;; Cache-poisoning guard: compiling the SAME already-compiled module under --unknown=error MUST FAIL!
      (define strict-err #f)
      (with-handlers ([exn:fail? (lambda (e) (set! strict-err (exn-message e)))])
        (build-bedrock-program unk-p #:output (build-path tmp "unk_strict.o") #:unknown-mode 'error #:rlimit 1))
      (check-true "strict --unknown=error rejects cached module built under --unknown=trap"
                  (and strict-err (or (string-contains? strict-err "unknown")
                                      (string-contains? strict-err "counterexample")
                                      (string-contains? strict-err "failed")))
                  (or strict-err "unexpectedly accepted poisoned .zo!"))

      ;; =======================================================================
      ;; 3. Ownership, Generics, Encapsulation & Effects
      ;; =======================================================================
      (printf "\n=== 3. Ownership, Generics, Encapsulation & Effects ===\n")

      ;; 3a. Generic type variable T is conservatively move-only
      (check-compile-error
       tmp "neg_generic_dup.rkt"
       #<<BEDROCK
#lang bedrock
(define-struct Pair #:forall (A B) #:layout c [a : A] [b : B])
(define-fn (dup #:forall (T) [x : T]) -> (Pair T T)
  (Pair x x))
BEDROCK
       '("use after move")
       "ownership rejects duplicating generic `T`")

      (check-compile-error
       tmp "neg_generic_copy_ref.rkt"
       #<<BEDROCK
#lang bedrock
(define-fn (copy-ref #:forall (T) [x : (Ref T)]) -> T x)
BEDROCK
       '("cannot move resource")
       "ownership rejects copying generic `T` out of `(Ref T)`")

      ;; 3b. Recursive second-class & SIMD-mask escape via generic containers
      (check-compile-error
       tmp "neg_option_fn.rkt"
       #<<BEDROCK
#lang bedrock
(require bedrock/std/option)
(define-fn (bad [f : (Fn () -> u64)]) -> (Option (Fn () -> u64))
  (Some f))
BEDROCK
       '("second-class")
       "elaborate rejects `(Option (Fn () -> u64))`")

      (check-compile-error
       tmp "neg_box_simd_mask.rkt"
       #<<BEDROCK
#lang bedrock
(define-fn (bad [m : (Simd bool 4)]) -> (Box (Simd bool 4))
  (box-new m))
BEDROCK
       '("SIMD mask")
       "elaborate rejects `(Box (Simd bool 4))`")

      ;; 3c. AtomicPtr (In r T) cannot escape with-arena
      (check-compile-error
       tmp "neg_atomic_ptr_in_escape.rkt"
       #<<BEDROCK
#lang bedrock
(require bedrock/unsafe)
(define-fn (bad) -> u64
  (let ([ap (with-arena (a)
              (unsafe (atomic-ptr-new (null-ptr (In a u64)))))])
    0))
BEDROCK
       '("escapes `with-arena`")
       "ownership rejects `(AtomicPtr (In a u64))` escaping `with-arena`")

      ;; 3d. let-bound closure UAF, shadowing, and overlapping Mut capture
      (check-compile-error
       tmp "neg_let_lam_uaf.rkt"
       #<<BEDROCK
#lang bedrock
(define-fn (drop-b [b : (Box u64)]) -> Unit (void))
(define-fn (bad) -> u64
  (let ([b (box-new (zext u64 42))])
    (let ([f (lambda () (let-view ([v (box-deref b)]) (deref v)))])
      (drop-b b)
      (f))))
BEDROCK
       '("use after move")
       "ownership rejects calling `let`-bound closure after moving captured Box")

      (check-compile-error
       tmp "neg_let_lam_uaf_shadow.rkt"
       #<<BEDROCK
#lang bedrock
(define-fn (drop-b [b : (Box u64)]) -> Unit (void))
(define-fn (bad) -> u64
  (let ([b (box-new (zext u64 42))])
    (let ([f (lambda () (let-view ([v (box-deref b)]) (deref v)))])
      (drop-b b)
      (let ([b : u64 0])
        (f)))))
BEDROCK
       '("use after move")
       "ownership rejects `let`-bound closure UAF even when outer var is shadowed")

      (check-compile-error
       tmp "neg_let_lam_overlap_mut.rkt"
       #<<BEDROCK
#lang bedrock
(define-fn (call2 [f : (Fn () -> Unit)] [g : (Fn () -> Unit)]) -> Unit (f) (g))
(define-fn (bad) -> u64
  (var [x : u64 0])
  (let ([f (lambda () (set! x (+ x 1)))])
    (call2 f f)
    x))
BEDROCK
       '("shared-borrowed")
       "ownership rejects passing same mutably-capturing `let` closure twice")

      ;; 3e. Argument evaluation order UAF & simd-store! capture
      (check-compile-error
       tmp "neg_arg_order_uaf.rkt"
       #<<BEDROCK
#lang bedrock
(define-fn (consume [b : (Box u64)]) -> u64 (box-unbox b))
(define-fn (read2 [b : (Ref (Box u64))] [k : u64]) -> u64
  (let-view ([v (box-deref b)]) (+ (deref v) k)))
(define-fn (bad) -> u64
  (let ([b (box-new (zext u64 10))])
    (read2 b (consume b))))
BEDROCK
       '("shared-borrowed")
       "ownership rejects `(read2 b (consume b))` argument evaluation-order UAF")

      (check-compile-error
       tmp "neg_view_idx_uaf.rkt"
       #<<BEDROCK
#lang bedrock
(define-fn (consume-arr [a : (Box (Array u64 4))]) -> u64
  (let-view ([v (box-deref a)]) (array-ref v 0)))
(define-fn (drop-box [a : (Box (Array u64 4))]) -> u64 0)
(define-fn (bad) -> u64
  (let ([arr : (Array (Box u64) 2) (array-make (box-new (zext u64 1)) (box-new (zext u64 2)))])
    (let ([dummy (box-new (zext u64 0))])
      (let-view ([e (slice-at arr (begin (let ([_ : (Array (Box u64) 2) arr]) 0)))])
        0))))
BEDROCK
       '("shared-borrowed")
       "ownership rejects moving target array inside `slice-at` index expression")

      (check-compile-error
       tmp "neg_simd_store_ref_capture.rkt"
       #<<BEDROCK
#lang bedrock
(define-fn (run [f : (Fn () -> Unit)]) -> Unit (f))
(define-fn (bad [s : (Ref (Slice u8 16))]) -> Unit
  (let ([v (simd-splat (Simd u8 16) (trunc u8 7))])
    (run (lambda () (simd-store! s 0 v)))))
BEDROCK
       '("shared Ref")
       "ownership rejects closure capturing Ref slice with `simd-store!`")

      ;; 3f. e-defer early-exit UAF and cleanup-move abort UAF
      (check-compile-error
       tmp "neg_defer_early_return_uaf.rkt"
       #<<BEDROCK
#lang bedrock
(define-fn (drop-b [b : (Box u64)]) -> Unit (void))
(define-fn (use-b [b : (Ref (Box u64))]) -> u64
  (let-view ([v (box-deref b)]) (deref v)))
(define-fn (bad [c : bool]) -> u64
  (let ([b (box-new (zext u64 5))])
    (defer (ignore (use-b b))
      (begin
        (when c
          (drop-b b)
          (return 0))
        1))))
BEDROCK
       '("use after move")
       "ownership rejects `defer` cleanup reading resource moved before early `return`")

      (check-compile-error
       tmp "neg_defer_cleanup_move_abort_uaf.rkt"
       #<<BEDROCK
#lang bedrock
(define-effect (Boom) -> Never #:abort)
(define-fn (drop-b [b : (Box u64)]) -> Unit (void))
(define-fn (use-b [b : (Ref (Box u64))]) -> u64
  (let-view ([v (box-deref b)]) (deref v)))
(define-fn (bad) -> u64
  (let ([b (box-new (zext u64 5))])
    (handle
      (defer (drop-b b)
        (perform Boom))
      [(Boom) (use-b b)])))
BEDROCK
       '("use after move")
       "ownership rejects `handle` abort clause reading resource moved by inner `defer` cleanup")

      ;; 3g. Foreign #:drop struct encapsulation, raw Ptr atomics/retire, provide visibility
      (check-compile-error
       tmp "neg_foreign_drop_mutate.rkt"
       #<<BEDROCK
#lang bedrock
(require bedrock/std/vec)
(define-fn (bad) -> u64
  (let ([v (vec-new #:types (u64))])
    (set-field! v len 999)
    (vec-len v)))
BEDROCK
       '("foreign #:drop struct")
       "elaborate rejects `set-field!` on foreign `#:drop` struct `Vec`")

      (check-compile-error
       tmp "neg_boxed_forge.rkt"
       #<<BEDROCK
#lang bedrock
(require bedrock/std/vec)
(define-fn (bad [s : (Ref (Vec u8))]) -> (BoxedSlice u8)
  (BoxedSlice (field s ptr) 99))
BEDROCK
       '("foreign #:drop struct")
       "reject construction of a boxed slice from borrowed storage")

      (check-compile-error
       tmp "neg_boxed_resize.rkt"
       #<<BEDROCK
#lang bedrock
(require bedrock/std/vec)
(define-fn (bad [s : (Mut (BoxedSlice u8))]) -> Unit
  (set-field! s len 99))
BEDROCK
       '("foreign #:drop struct")
       "reject length changes to a boxed slice")

      (check-compile-error
       tmp "neg_boxed_moved_vec.rkt"
       #<<BEDROCK
#lang bedrock
(require bedrock/std/vec)
(define-fn (bad) -> u64
  (let* ([v (vec-new #:types (u8))] [s (vec-into-boxed-slice v)])
    (vec-len v)))
BEDROCK
       '("use after move")
       "reject a borrow after conversion moves the vector")

      (check-compile-error
       tmp "neg_boxed_moved_slice.rkt"
       #<<BEDROCK
#lang bedrock
(require bedrock/std/vec)
(define-fn (discard [s : (BoxedSlice u8)]) -> Unit (void))
(define-fn (bad [s : (BoxedSlice u8)]) -> u64
  (discard s)
  (boxed-slice-len s))
BEDROCK
       '("use after move")
       "reject a borrow after transferring a boxed slice")

      (when (check-compile-ok tmp "boxed-slice.rkt"
                              (file->string (build-path boxed-slice-tests "drop.rkt"))
                              "nested boxed slices compile" #:build? #t)
        (define exe (build-path tmp "boxed-slice"))
        (define linked? (system* (find-executable-path "clang") "-O2"
                                 (build-path boxed-slice-tests "drop.c")
                                 (build-path tmp "boxed-slice.rkt.o") "-o" exe))
        (check-true "boxed slice drop driver links" linked?)
        (when linked?
          (check-true "boxed slices drop each initialized element once" (system* exe))))

      (check-compile-error
       tmp "neg_optional_forge.rkt"
       #<<BEDROCK
#lang bedrock
(require bedrock/std/optional-box)
(define-fn (bad [s : (Ref (OptionalBox u8))]) -> (OptionalBox u8)
  (OptionalBox (field s ptr)))
BEDROCK
       '("foreign #:drop struct")
       "reject an optional box forged from a borrowed address")

      (check-compile-error
       tmp "neg_optional_mutate.rkt"
       #<<BEDROCK
#lang bedrock
(require bedrock/std/optional-box)
(define-fn (bad [a : (Mut (OptionalBox u8))] [b : (Ref (OptionalBox u8))]) -> Unit
  (set-field! a ptr (field b ptr)))
BEDROCK
       '("foreign #:drop struct")
       "reject replacing the address of an optional box")

      (check-compile-error
       tmp "neg_optional_moved.rkt"
       #<<BEDROCK
#lang bedrock
(require bedrock/std/optional-box)
(define-fn (discard [s : (OptionalBox u8)]) -> Unit (void))
(define-fn (bad [s : (OptionalBox u8)]) -> bool
  (discard s)
  (box-empty? s))
BEDROCK
       '("use after move")
       "reject using a transferred optional box")

      (when (check-compile-ok tmp "optional-box.rkt"
                              (file->string (build-path optional-box-tests "drop.rkt"))
                              "recursive optional boxes compile" #:build? #t)
        (define exe (build-path tmp "optional-box"))
        (define linked? (system* (find-executable-path "clang") "-O2"
                                 (build-path optional-box-tests "drop.c")
                                 (build-path tmp "optional-box.rkt.o") "-o" exe))
        (check-true "optional box drop driver links" linked?)
        (when linked?
          (check-true "recursive chains drop every child once" (system* exe))))

      (check-compile-error
       tmp "neg_cstring_forge.rkt"
       #<<BEDROCK
#lang bedrock
(require bedrock/std/cstring)
(define-fn (bad [s : (Ref CString)]) -> CString
  (CString (field s ptr)))
BEDROCK
       '("foreign #:drop struct")
       "reject a forged C string owner")

      (check-compile-error
       tmp "neg_cstring_mutate.rkt"
       #<<BEDROCK
#lang bedrock
(require bedrock/std/cstring)
(define-fn (bad [s : (Mut CString)]) -> Unit
  (let-view ([(xs n) (cstring-view s)])
    (when (> n 0) (slice-set! xs 0 1))))
BEDROCK
       '("shared Ref")
       "reject mutable access through a C string view")

      (check-compile-error
       tmp "neg_cstring_moved.rkt"
       #<<BEDROCK
#lang bedrock
(require bedrock/std/cstring)
(define-fn (discard [s : CString]) -> Unit (void))
(define-fn (bad [s : CString]) -> u64
  (discard s)
  (cstring-len s))
BEDROCK
       '("use after move")
       "reject a borrow after transferring a C string")

      (when (check-compile-ok tmp "cstring.rkt"
                              (file->string (build-path cstring-tests "drop.rkt"))
                              "C string owners compile" #:build? #t)
        (define exe (build-path tmp "cstring"))
        (define linked? (system* (find-executable-path "clang") "-O2"
                                 (build-path cstring-tests "drop.c")
                                 (build-path tmp "cstring.rkt.o") "-o" exe))
        (check-true "C string drop driver links" linked?)
        (when linked?
          (check-true "nullable C strings clone, replace and drop" (system* exe))))

      (check-compile-error
       tmp "neg_foreign_drop_construct.rkt"
       #<<BEDROCK
#lang bedrock
(require bedrock/std/sync)
(define-fn (bad) -> Unit
  (let ([tok (MutexLockToken 0)])
    (void)))
BEDROCK
       '("foreign #:drop struct")
       "elaborate rejects constructing foreign `#:drop` struct `MutexLockToken`")

      (check-compile-error
       tmp "neg_raw_atomic_ptr_safe.rkt"
       #<<BEDROCK
#lang bedrock
(define-fn (bad [ap : (Ref (AtomicPtr u64))]) -> (Ptr u64)
  (atomic-ptr-load ap))
BEDROCK
       '("unsafe")
       "elaborate rejects `atomic-ptr-load` on raw `(AtomicPtr u64)` outside `unsafe`")

      (check-compile-error
       tmp "neg_shared_atomic_ptr_load_safe.rkt"
       #<<BEDROCK
#lang bedrock
(define-fn (bad [ap : (Ref (AtomicPtr (Shared u64)))]) -> (Shared u64)
  (atomic-ptr-load ap))
BEDROCK
       '("unsafe")
       "elaborate rejects `atomic-ptr-load` on `(AtomicPtr (Shared u64))` outside `unsafe`")

      (check-compile-error
       tmp "neg_shared_atomic_ptr_store_safe.rkt"
       #<<BEDROCK
#lang bedrock
(define-fn (bad [ap : (Ref (AtomicPtr (Shared u64)))] [v : (Shared u64)]) -> Unit
  (atomic-ptr-store! ap v))
BEDROCK
       '("unsafe")
       "elaborate rejects `atomic-ptr-store!` on `(AtomicPtr (Shared u64))` outside `unsafe`")

      (check-compile-error
       tmp "neg_shared_atomic_ptr_cas_safe.rkt"
       #<<BEDROCK
#lang bedrock
(define-fn (bad [ap : (Ref (AtomicPtr (Shared u64)))] [e : (Ref (Shared u64))] [d : (Shared u64)]) -> bool
  (atomic-ptr-cas! ap e d))
BEDROCK
       '("unsafe")
       "elaborate rejects `atomic-ptr-cas!` on `(AtomicPtr (Shared u64))` outside `unsafe`")

      (check-compile-error
       tmp "neg_raw_epoch_retire_safe.rkt"
       #<<BEDROCK
#lang bedrock
(define-fn (bad [p : (Ptr u64)]) -> Unit
  (epoch-retire p))
BEDROCK
       '("unsafe")
       "elaborate rejects `epoch-retire` on raw `(Ptr u64)` outside `unsafe`")

      ;; Module `provide` visibility enforcement
      (define priv-mod (build-path tmp "priv_lib.rkt"))
      (call-with-output-file priv-mod #:exists 'truncate/replace
        (lambda (o)
          (write-string "#lang bedrock\n(provide pub-fn)\n(define-fn (secret-fn) -> u64 7)\n(define-fn (pub-fn) -> u64 (secret-fn))\n" o)))
      (check-compile-error
       tmp "neg_unprovided_import.rkt"
       "#lang bedrock\n(require \"priv_lib.rkt\")\n(define-fn (bad) -> u64 (secret-fn))\n"
       '("unknown function `secret-fn`")
       "elaborate rejects calling non-provided function from required module")

      ;; 3h. with-epoch compound closure bypass (defense-in-depth: ownership + effects)
      (check-compile-error
       tmp "neg_epoch_begin_cb.rkt"
       #<<BEDROCK
#lang bedrock
(define-fn (run [f : (Fn () -> u64)]) -> u64 (f))
(define-fn (bad [cb : (Fn () -> u64)]) -> u64
  (with-epoch
    (run (begin (void) cb))))
BEDROCK
       '("second-class")
       "ownership rejects `(with-epoch (run (begin (void) cb)))` closure smuggling")

      (check-compile-error
       tmp "neg_epoch_if_cb.rkt"
       #<<BEDROCK
#lang bedrock
(define-fn (run [f : (Fn () -> u64)]) -> u64 (f))
(define-fn (bad [c : bool] [cb : (Fn () -> u64)]) -> u64
  (with-epoch
    (run (if c cb cb))))
BEDROCK
       '("second-class")
       "ownership rejects `(with-epoch (run (if c cb cb)))` closure smuggling")

      (check-compile-error
       tmp "neg_epoch_let_alias_cb.rkt"
       #<<BEDROCK
#lang bedrock
(define-fn (bad [cb : (Fn () -> u64)]) -> u64
  (with-epoch
    (let ([g cb])
      (g))))
BEDROCK
       '("with-epoch")
       "effects rejects `(with-epoch (let ([g cb]) (g)))` aliased outer closure")

      ;; =======================================================================
      ;; 4. Partial Ops, define-const & Backed LLVM UB Attributes
      ;; =======================================================================
      (printf "\n=== 4. Partial Ops, define-const & Backed LLVM UB Attributes ===\n")

      ;; 4a. define-const overflow & MIN / -1
      (check-compile-error
       tmp "neg_const_add_ovf.rkt"
       "#lang bedrock\n(define-const X : u8 (+! (trunc u8 255) (trunc u8 1)))\n"
       '("overflowed")
       "define-const rejects u8 `+!` overflow")

      (check-compile-error
       tmp "neg_const_sub_ovf.rkt"
       "#lang bedrock\n(define-const X : u8 (-! (trunc u8 0) (trunc u8 1)))\n"
       '("overflowed")
       "define-const rejects u8 `-!` underflow")

      (check-compile-error
       tmp "neg_const_div_min.rkt"
       "#lang bedrock\n(define-const X : i8 (/ (trunc i8 -128) (trunc i8 -1)))\n"
       '("MIN / -1")
       "define-const rejects i8 `MIN / -1`")

      (check-compile-error
       tmp "neg_arena_slice_resource.rkt"
       #<<BEDROCK
#lang bedrock
(define-fn (bad) -> u64
  (with-arena (a)
    (let ([s (arena-alloc-slice a 4 (box-new (zext u64 1)))])
      0)))
BEDROCK
       '("non-copyable resource")
       "ownership rejects `arena-alloc-slice` with non-copyable resource element")

      ;; 4b. f64->i64, f64->u64 & arena-alloc-slice runtime behavior (Core IR + Native)
      (define rt-src
        #<<BEDROCK
#lang bedrock
(export-c (cast_i64 [x : f64]) -> i64 (f64->i64 x))
(export-c (cast_u64 [x : f64]) -> u64 (f64->u64 x))
(export-c (arena_init_sum [n : u64] [v : u64]) -> u64
  (with-arena (a)
    (let ([s (arena-alloc-slice a n v)])
      (let-view ([sl (in-deref s)])
        (if (> n 0)
            (+ (slice-ref sl 0) (slice-ref sl (- n 1)))
            0)))))
BEDROCK
        )
      (define rt-p (build-path tmp "rt_traps.rkt"))
      (call-with-output-file rt-p #:exists 'truncate/replace (lambda (o) (write-string rt-src o)))
      (define rt-o (build-path tmp "rt_traps.o"))
      (define rt-res (build-bedrock-program rt-p #:output rt-o))
      (define rt-cp (hash-ref rt-res 'core-prog))

      (define (interp-traps? fn args)
        (with-handlers ([exn:bedrock-trap? (lambda (_) #t)])
          (core-interp-prog rt-cp fn args)
          #f))
      (define (interp-val fn args)
        (define-values (vs _m) (core-interp-prog rt-cp fn args))
        (car vs))

      ;; Valid edge cases in Core IR
      (check-equal "Core IR f64->i64(-2^63) == -2^63 (two's comp u64)"
                   (interp-val 'cast_i64 (list -9223372036854775808.0))
                   #x8000000000000000)
      (check-equal "Core IR f64->u64(-0.5) == 0"
                   (interp-val 'cast_u64 (list -0.5))
                   0)
      (check-equal "Core IR f64->u64(42.9) == 42"
                   (interp-val 'cast_u64 (list 42.9))
                   42)
      ;; Trap cases in Core IR
      (check-true "Core IR f64->i64(NaN) traps" (interp-traps? 'cast_i64 (list +nan.0)))
      (check-true "Core IR f64->i64(+inf) traps" (interp-traps? 'cast_i64 (list +inf.0)))
      (check-true "Core IR f64->i64(2^63) traps" (interp-traps? 'cast_i64 (list 9223372036854775808.0)))
      (check-true "Core IR f64->u64(NaN) traps" (interp-traps? 'cast_u64 (list +nan.0)))
      (check-true "Core IR f64->u64(-1.0) traps" (interp-traps? 'cast_u64 (list -1.0)))
      (check-true "Core IR f64->u64(2^64) traps" (interp-traps? 'cast_u64 (list 18446744073709551616.0)))
      ;; arena-alloc-slice non-zero init & overflow trap in Core IR
      (check-equal "Core IR arena-alloc-slice fills non-zero init value (42 + 42 == 84)"
                   (interp-val 'arena_init_sum '(5 42))
                   84)
      (check-true "Core IR arena-alloc-slice traps on cnt * stride overflow"
                  (interp-traps? 'arena_init_sum (list #x2000000000000000 0)))

      ;; Native executable test for f64->i64/u64 traps and arena-alloc-slice overflow trap!
      (define drv-c (build-path tmp "rt_driver.c"))
      (define drv-bin (build-path tmp "rt_driver"))
      (call-with-output-file drv-c #:exists 'truncate/replace
        (lambda (o)
          (write-string
           #<<C
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>

extern int64_t cast_i64(double x);
extern uint64_t cast_u64(double x);
extern uint64_t arena_init_sum(uint64_t n, uint64_t v);

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    if (strcmp(argv[1], "ok") == 0) {
        if (cast_i64(-9223372036854775808.0) != INT64_MIN) return 10;
        if (cast_u64(-0.5) != 0) return 11;
        if (cast_u64(42.9) != 42) return 12;
        if (arena_init_sum(5, 42) != 84) return 13;
        return 0;
    }
    if (strcmp(argv[1], "i64_nan") == 0) { (void)cast_i64(NAN); return 0; }
    if (strcmp(argv[1], "i64_hi") == 0) { (void)cast_i64(9223372036854775808.0); return 0; }
    if (strcmp(argv[1], "u64_neg") == 0) { (void)cast_u64(-1.0); return 0; }
    if (strcmp(argv[1], "u64_hi") == 0) { (void)cast_u64(18446744073709551616.0); return 0; }
    if (strcmp(argv[1], "arena_ovf") == 0) { (void)arena_init_sum(0x2000000000000000ULL, 0); return 0; }
    return 3;
}
C
           o)))
      (define clang (find-executable-path "clang"))
      (define cc-ok (system* clang "-O2" (path->string drv-c) (path->string rt-o) "-o" (path->string drv-bin)))
      (check-true "native trap test driver compiles" cc-ok)
      (when cc-ok
        (let-values ([(st _o _e) (run-native-exit drv-bin "ok")])
          (check-equal "native valid f64->i64/u64 + arena-alloc-slice init pass" st 0))
        (for ([mode (in-list '("i64_nan" "i64_hi" "u64_neg" "u64_hi" "arena_ovf"))])
          (let-values ([(st _o _e) (run-native-exit drv-bin mode)])
            (check-true (format "native ~a traps cleanly (non-zero status)" mode)
                        (not (equal? st 0))
                        (format "got exit status ~a" st)))))

      ;; 4c. LLVM UB attributes: mut-from-ref & raw Ptr suppress readonly/noalias
      (define ub-src
        #<<BEDROCK
#lang bedrock
(require bedrock/unsafe bedrock/std/sync)

(define-fn (inner_mut [x : (Ref u64)]) -> u64
  #:inline never
  (unsafe
    (let ([m (mut-from-ref x)])
      (ptr-write! m 99)
      (deref x))))

(define-fn (caller_mut [x : (Ref u64)]) -> u64
  #:inline never
  (inner_mut x))

(define-fn (mutex_touch [mu : (Ref (Mutex u64))]) -> u64
  #:inline never
  (mutex-with-lock mu (lambda ([v : (Mut u64)]) (set! v (+ v 1)) v)))

(export-c (run_ub [v : u64]) -> u64
  (let ([mu (mutex-new v)])
    (+ (caller_mut v) (mutex_touch mu))))
BEDROCK
        )
      (define ub-res (check-compile-ok tmp "ub_mut_from_ref.rkt" ub-src
                                       "mut-from-ref & Mutex module compiles" #:build? #t))
      (when ub-res
        (define ll-str (hash-ref ub-res 'llvm-ir))
        (define (fn-header pat)
          (define m (regexp-match (pregexp (string-append "(?m:^define [^\n]*@" pat "[^\n]*)")) ll-str))
          (and m (car m)))
        (define h-inner (fn-header "inner_mut"))
        (define h-caller (fn-header "caller_mut"))
        (define h-mutex (fn-header "mutex_touch"))
        (check-true "inner_mut (uses mut-from-ref) omits readonly and noalias on Ref param"
                    (and h-inner
                         (not (regexp-match? #px"\\breadonly\\b" h-inner))
                         (not (regexp-match? #px"\\bnoalias\\b" h-inner)))
                    (or h-inner "missing inner_mut"))
        (check-true "caller_mut (transitively calls mut-from-ref) omits readonly and noalias on Ref param"
                    (and h-caller
                         (not (regexp-match? #px"\\breadonly\\b" h-caller))
                         (not (regexp-match? #px"\\bnoalias\\b" h-caller)))
                    (or h-caller "missing caller_mut"))
        (check-true "mutex_touch (Ref (Mutex u64) contains raw Ptr) omits readonly and noalias"
                    (and h-mutex
                         (not (regexp-match? #px"\\breadonly\\b" h-mutex))
                         (not (regexp-match? #px"\\bnoalias\\b" h-mutex)))
                    (or h-mutex "missing mutex_touch"))))
    (lambda ()
      (delete-directory/files tmp #:must-exist? #f)))

  (printf "\nSoundness Suite Summary: ~a passed, ~a failed\n" passed failed)
  (values passed failed))

(module+ main
  (define-values (p f) (run-soundness-tests))
  (unless (zero? f) (exit 1)))
