#lang racket/base

;; Tests for:
;;   1. Explicit alignment (`#:align N`) on structs and fields (layout, LLVM IR, C header, runtime)
;;   2. Explicit atomic memory orderings (`#:order relaxed|acquire|release|acq-rel|seq-cst`)
;;   3. Standard library modules: `bedrock/std/option`, `bedrock/std/result`, `bedrock/std/bytes`
;;   4. Thread-safe `bedrock/std/once` (`OnceBox`): model, ASan, and 8-thread TSan stress test

(require racket/file
         racket/list
         racket/path
         racket/port
         racket/string
         racket/system
         "../bedrock/ast.rkt"
         "../bedrock/compiler/driver.rkt"
         "../bedrock/test-runner.rkt")

(provide run-stdlib-tests)

(define pass-count 0)
(define fail-count 0)

(define (check-true label cond [detail ""])
  (if cond
      (begin (set! pass-count (+ pass-count 1))
             (printf "  [PASS] ~a\n" label))
      (begin (set! fail-count (+ fail-count 1))
             (printf "  [FAIL] ~a~a\n" label (if (string=? detail "") "" (format " — ~a" detail))))))

(define (compile-temp-module dir fname src)
  (define p (build-path dir fname))
  (display-to-file src p #:exists 'replace)
  p)

(define (check-temp-module-error dir fname src expected-substrings)
  (define p (compile-temp-module dir fname src))
  (define err-msg
    (with-handlers ([exn:fail? exn-message])
      (dynamic-require p #f)
      #f))
  (cond
    [(not err-msg)
     (check-true (format "~a rejected" fname) #f "compiled unexpectedly!")]
    [else
     (define missing
       (for/list ([s (in-list expected-substrings)]
                  #:unless (string-contains? err-msg s))
         s))
     (check-true (format "~a rejected with expected diagnostics" fname)
                 (null? missing)
                 (format "missing ~v in:\n~a" missing err-msg))]))

(define (run-cmd-out #:env [env '()] prog . args)
  (define out (open-output-string))
  (define err (open-output-string))
  (define env-vars
    (if (null? env)
        (current-environment-variables)
        (let ([copy (environment-variables-copy (current-environment-variables))])
          (for ([kv (in-list env)])
            (environment-variables-set! copy (string->bytes/utf-8 (car kv))
                                        (string->bytes/utf-8 (cdr kv))))
          copy)))
  (define ok?
    (parameterize ([current-output-port out]
                   [current-error-port err]
                   [current-environment-variables env-vars])
      (apply system* prog args)))
  (values ok? (get-output-string out) (get-output-string err)))

(define (run-stdlib-tests)
  (set! pass-count 0)
  (set! fail-count 0)
  (define tmp (make-temporary-directory "bedrock-stdlib-~a"))
  (define clang (path->string (or (find-executable-path "clang") (string->path "/usr/bin/clang"))))

  (dynamic-wind
    void
    (lambda ()
      ;; =======================================================================
      ;; 1. Explicit alignment (`#:align N`) on structs and fields
      ;; =======================================================================
      (printf "\n=== 1. Explicit Alignment (`#:align N`) on Structs & Fields ===\n")
      (define align-src
        #<<BEDROCK
#lang bedrock
(require bedrock/unsafe)

;; Cache-line padded counters to prevent false sharing: field `b` at offset 64, total size 128!
(define-struct CachePadded #:layout c #:align 64
  [a : AtomicU64]
  [b : AtomicU64 #:align 64])

(define-struct Plain64 #:layout c #:align 64
  [x : u64])

(define-const STATIC_P64 : Plain64 (Plain64 777))

(export-c (align_check_header [p : (Ref CachePadded)]) -> u64
  (+ (atomic-load (field p a) #:order relaxed)
     (atomic-load (field p b) #:order relaxed)))

(export-c (align_runtime_check) -> u64
  (assert (= (sizeof CachePadded) 128))
  (assert (= (sizeof Plain64) 64))
  (let* ([local-p (Plain64 11)]
         [boxed (box-new (Plain64 22))]
         [sh (share (Plain64 33))])
    (let ([ok-stack
           (unsafe (= (bitand (ptr-to-int (ref-as-ptr local-p)) 63) 0))]
          [ok-box
           (let-view ([br (box-deref boxed)])
             (unsafe (= (bitand (ptr-to-int (ref-as-ptr br)) 63) 0)))]
          [ok-shared
           (let-view ([sr (shared-deref sh)])
             (unsafe (= (bitand (ptr-to-int (ref-as-ptr sr)) 63) 0)))]
          [ok-arena
           (with-arena (ar)
             (let ([ap (arena-alloc ar (Plain64 44))])
               (let-view ([ar-ref (in-deref ap)])
                 (unsafe (= (bitand (ptr-to-int (ref-as-ptr ar-ref)) 63) 0)))))]
          [ok-const
           (let ([c STATIC_P64])
             (= (field c x) 777))]
          [ok-field-off
           (let ([cp (CachePadded (atomic-u64-new 1) (atomic-u64-new 2))])
             (let-view ([fa (field cp a)]
                        [fb (field cp b)])
               (unsafe
                 (let ([pa (ptr-to-int (ref-as-ptr fa))]
                       [pb (ptr-to-int (ref-as-ptr fb))])
                   (and (= (bitand pa 63) 0)
                        (= (bitand pb 63) 0)
                        (= (- pb pa) 64))))))])
      (if (and ok-stack ok-box ok-shared ok-arena ok-const ok-field-off)
          1
          0))))
BEDROCK
        )
      (define align-mod (compile-temp-module tmp "align_mod.rkt" align-src))
      (define align-o (build-path tmp "align_mod.o"))
      (define align-h (build-path tmp "align_mod.h"))
      (define align-ll (build-path tmp "align_mod.ll"))
      (build-bedrock-program align-mod #:output align-o #:emit-h align-h #:emit-ll align-ll)
      (define h-txt (file->string align-h))
      (define ll-txt (file->string align-ll))
      (check-true "C header emits __attribute__((aligned(64))) on struct CachePadded"
                  (regexp-match? #rx"typedef struct __attribute__\\(\\(aligned\\(64\\)\\)\\) CachePadded \\{" h-txt)
                  h-txt)
      (check-true "C header emits __attribute__((aligned(64))) on field b"
                  (regexp-match? #rx"__attribute__\\(\\(aligned\\(64\\)\\)\\) uint64_t b;" h-txt)
                  h-txt)
      (check-true "LLVM IR emits align 64 on stack allocas and const storage"
                  (and (regexp-match? #rx"alloca \\[128 x i8\\], align 64" ll-txt)
                       (regexp-match? #rx"alloca \\[64 x i8\\], align 64" ll-txt)
                       (regexp-match? #rx"constant \\[64 x i8\\].*, align 64" ll-txt)))

      (define align-c
        #<<C
#include <stdio.h>
#include <stddef.h>
#include <stdalign.h>
#include "align_mod.h"
int main(void) {
    if (sizeof(CachePadded) != 128) { fprintf(stderr, "sizeof=%zu\n", sizeof(CachePadded)); return 1; }
    if (alignof(CachePadded) != 64) { fprintf(stderr, "alignof=%zu\n", alignof(CachePadded)); return 2; }
    if (offsetof(CachePadded, b) != 64) { fprintf(stderr, "offsetof=%zu\n", offsetof(CachePadded, b)); return 3; }
    CachePadded cp = { 10, 32 };
    uint64_t sum = align_check_header(&cp);
    uint64_t rt = align_runtime_check();
    printf("%llu %llu\n", (unsigned long long)sum, (unsigned long long)rt);
    return 0;
}
C
        )
      (define align-c-path (compile-temp-module tmp "align_test.c" align-c))
      (define align-exe (build-path tmp "align_test"))
      (define-values (cc-ok _co cc-err)
        (run-cmd-out clang "-O2" "-I" (path->string tmp)
                     (path->string align-c-path) (path->string align-o)
                     "-o" (path->string align-exe)))
      (check-true "C test verifying sizeof/alignof/offsetof against generated header compiles" cc-ok cc-err)
      (when cc-ok
        (define-values (rok rout rerr) (run-cmd-out (path->string align-exe)))
        (check-true "runtime stack/Box/Shared/Arena/const/field alignment == 64 and C ABI matches"
                    (and rok (string=? (string-trim rout) "42 1"))
                    (format "ok=~a out=~v err=~v" rok rout rerr)))

      ;; Negative alignment tests
      (check-temp-module-error
       tmp "neg_align_non_pow2.rkt"
       "#lang bedrock\n(define-struct Bad #:layout c #:align 48 [x : u64])\n"
       '("#:align requires a power-of-2"))
      (check-temp-module-error
       tmp "neg_align_zero.rkt"
       "#lang bedrock\n(define-struct Bad #:layout c #:align 0 [x : u64])\n"
       '("#:align requires a power-of-2"))
      (check-temp-module-error
       tmp "neg_align_packed.rkt"
       "#lang bedrock\n(define-struct Bad #:layout packed #:align 16 [x : u64])\n"
       '("#:align is not allowed on #:layout packed"))
      (check-temp-module-error
       tmp "neg_align_field_packed.rkt"
       "#lang bedrock\n(define-struct Bad #:layout packed [x : u64 #:align 16])\n"
       '("#:align is not allowed on #:layout packed"))

      ;; =======================================================================
      ;; 2. Explicit Atomic Memory Orderings (`#:order`)
      ;; =======================================================================
      (printf "\n=== 2. Explicit Atomic Memory Orderings (`#:order`) ===\n")
      (define ord-src
        #<<BEDROCK
#lang bedrock
(require bedrock/unsafe)

(define-struct Atomics #:layout c
  [u : AtomicU64]
  [p : (AtomicPtr u64)])

(export-c (test_orders [a : (Ref Atomics)] [ptr : (Ptr u64)]) -> u64
  (let-view ([u (field a u)]
             [p (field a p)])
    ;; Leading and trailing #:order syntax across all 5 orderings
    (atomic-store! u 10 #:order relaxed)
    (atomic-store! #:order release u 20)
    (atomic-store! u 30 #:order seq-cst)
    (let* ([v1 (atomic-load u #:order relaxed)]
           [v2 (atomic-load #:order acquire u)]
           [v3 (atomic-load u #:order seq-cst)]
           [old1 (atomic-fetch-add! u 5 #:order relaxed)]
           [old2 (atomic-fetch-sub! #:order acq-rel u 2)]
           [ok1 (atomic-cas! u 33 40 #:order release)]
           [ok2 (atomic-cas! u 40 50 #:order seq-cst)])
      (unsafe (atomic-ptr-store! p ptr #:order release))
      (let* ([lp (unsafe (atomic-ptr-load p #:order relaxed))]
             [okp (unsafe (atomic-ptr-cas! p lp ptr #:order acquire))]
             [_sw (unsafe (atomic-ptr-swap! p (null-ptr u64) #:order acq-rel))])
        (if (and (= v1 30) (= v2 30) (= v3 30)
                 (= old1 30) (= old2 35) ok1 ok2 okp)
            (atomic-load u #:order acquire)
            0)))))
BEDROCK
        )
      (define ord-mod (compile-temp-module tmp "ord_mod.rkt" ord-src))
      (define ord-o (build-path tmp "ord_mod.o"))
      (define ord-ll (build-path tmp "ord_mod.ll"))
      (build-bedrock-program ord-mod #:output ord-o #:emit-ll ord-ll)
      (define ord-ll-txt (file->string ord-ll))
      (check-true "LLVM IR emits store atomic monotonic, release, seq_cst"
                  (and (regexp-match? #rx"store atomic i64 10, ptr [^ ]+ monotonic, align 8" ord-ll-txt)
                       (regexp-match? #rx"store atomic i64 20, ptr [^ ]+ release, align 8" ord-ll-txt)
                       (regexp-match? #rx"store atomic i64 30, ptr [^ ]+ seq_cst, align 8" ord-ll-txt)))
      (check-true "LLVM IR emits load atomic monotonic, acquire, seq_cst"
                  (and (regexp-match? #rx"load atomic i64, ptr [^ ]+ monotonic, align 8" ord-ll-txt)
                       (regexp-match? #rx"load atomic i64, ptr [^ ]+ acquire, align 8" ord-ll-txt)
                       (regexp-match? #rx"load atomic i64, ptr [^ ]+ seq_cst, align 8" ord-ll-txt)))
      (check-true "LLVM IR emits atomicrmw monotonic & acq_rel, and cmpxchg release/monotonic, seq_cst/seq_cst, acquire/acquire"
                  (and (regexp-match? #rx"atomicrmw add ptr [^ ]+, i64 5 monotonic, align 8" ord-ll-txt)
                       (regexp-match? #rx"atomicrmw sub ptr [^ ]+, i64 2 acq_rel, align 8" ord-ll-txt)
                       (regexp-match? #rx"cmpxchg ptr [^ ]+, i64 33, i64 40 release monotonic, align 8" ord-ll-txt)
                       (regexp-match? #rx"cmpxchg ptr [^ ]+, i64 40, i64 50 seq_cst seq_cst, align 8" ord-ll-txt)
                       (regexp-match? #rx"cmpxchg ptr [^ ]+, ptr [^ ]+, ptr [^ ]+ acquire acquire, align 8" ord-ll-txt)
                       (regexp-match? #rx"atomicrmw xchg ptr [^ ]+, ptr null acq_rel, align 8" ord-ll-txt)))

      ;; Negative ordering tests
      (check-temp-module-error
       tmp "neg_ord_load_release.rkt"
       "#lang bedrock\n(define-fn (bad [a : (Ref AtomicU64)]) -> u64 (atomic-load a #:order release))\n"
       '("invalid memory ordering `release` for atomic load"))
      (check-temp-module-error
       tmp "neg_ord_load_acqrel.rkt"
       "#lang bedrock\n(define-fn (bad [a : (Ref AtomicU64)]) -> u64 (atomic-load a #:order acq-rel))\n"
       '("invalid memory ordering `acq-rel` for atomic load"))
      (check-temp-module-error
       tmp "neg_ord_store_acquire.rkt"
       "#lang bedrock\n(define-fn (bad [a : (Ref AtomicU64)]) -> Unit (atomic-store! a 1 #:order acquire))\n"
       '("invalid memory ordering `acquire` for atomic store"))
      (check-temp-module-error
       tmp "neg_ord_store_acqrel.rkt"
       "#lang bedrock\n(define-fn (bad [a : (Ref AtomicU64)]) -> Unit (atomic-store! a 1 #:order acq-rel))\n"
       '("invalid memory ordering `acq-rel` for atomic store"))
      (check-temp-module-error
       tmp "neg_ord_unknown.rkt"
       "#lang bedrock\n(define-fn (bad [a : (Ref AtomicU64)]) -> u64 (atomic-load a #:order bogus))\n"
       '("unknown memory ordering `bogus`"))

      ;; =======================================================================
      ;; 3. Standard Library: option, result, bytes (zero unsafe!)
      ;; =======================================================================
      (printf "\n=== 3. Standard Library: option, result, bytes ===\n")
      (for ([mod '("bedrock/std/option.rkt" "bedrock/std/result.rkt" "bedrock/std/bytes.rkt")])
        (define-values (target-art _all-arts) (load-module-artifacts mod))
        (check-true (format "~a has ZERO unsafe/import-c audit entries" mod)
                    (null? (k-module-artifact-audits target-art))
                    (format "audits=~v" (k-module-artifact-audits target-art))))

      (define std-src
        #<<BEDROCK
#lang bedrock
(require bedrock/std/option
         bedrock/std/result
         bedrock/std/bytes
         bedrock/std/once
         bedrock/std/vec)

(define-fn (dbl [x : u64]) -> u64 (* x 2))
(define-fn (half-even [x : u64]) -> (Option u64)
  (if (= (rem x 2) 0) (Some (/ x 2)) (None)))
(define-fn (div100 [x : u64]) -> (Result u64 i64)
  (if (= x 0) (Err -1) (Ok (/ 100 x))))

(define-test test-option-and-result
  (let* ([o1 (Some (zext u64 21))]
         [o2 (option-map o1 dbl)]
         [is-s (option-is-some? o2)]
         [o3 (option-and-then o2 half-even)]
         [v3 (option-unwrap-or o3 0)]
         [n1 (None #:types (u64))]
         [is-n (option-is-none? n1)]
         [v4 (option-unwrap-or-else n1 (lambda () (zext u64 99)))]
         ;; Owned resource inside Option: dropping unused default / None frees cleanly under ASan
         [ob (Some (box-new (zext u64 55)))]
         [ub (option-unwrap-or ob (box-new (zext u64 1)))]
         ;; Result combinators
         [r1 (div100 5)]
         [r2 (result-map r1 dbl)]
         [ok-flag (result-is-ok? r2)]
         [rv1 (result-unwrap-or r2 0)]
         [e1 (div100 0)]
         [err-flag (result-is-err? e1)]
         [e2 (result-map-err e1 (lambda (code) (- code 10)))]
         [rv2 (result-unwrap-or-else e2 (lambda (code) (if (= code -11) 77 0)))])
    (and is-s is-n (= v3 21) (= v4 99) (= (box-unbox ub) 55)
         ok-flag (= rv1 40) err-flag (= rv2 77))))

(define-test test-bytebuf-and-bytes-ops
  (var [b (bytebuf-new)])
  (bytebuf-push! b (trunc u8 65))
  (bytebuf-push! b (trunc u8 66))
  (bytebuf-push-u16-le! b (trunc u16 #x0403))
  (bytebuf-push-u32-le! b (trunc u32 #x08070605))
  (bytebuf-push-u64-le! b #x100f0e0d0c0b0a09)
  (var [pfx (bytebuf-new)])
  (bytebuf-push! pfx (trunc u8 65))
  (bytebuf-push! pfx (trunc u8 66))
  (var [b2 (bytebuf-with-cap 32)])
  (let-view ([(s n) (bytebuf-slice b)])
    (bytebuf-append-slice! b2 s n))
  (let ([ok1
         (let-view ([(s1 n1) (bytebuf-slice b)]
                    [(s2 n2) (bytebuf-slice b2)]
                    [(sp np) (bytebuf-slice pfx)])
           (and (= n1 16)
                (bytes-eq? s1 n1 s2 n2)
                (= (bytes-cmp s1 n1 s2 n2) 0)
                (bytes-starts-with? s1 n1 sp np)
                (= (bytes-cmp sp np s1 n1) -1)
                (= (option-unwrap-or (bytes-find-byte s1 n1 (trunc u8 66)) 999) 1)
                (option-is-none? (bytes-find-byte s1 n1 (trunc u8 255)))
                (= (load-le u16 s1 2) (trunc u16 #x0403))
                (= (load-le u32 s1 4) (trunc u32 #x08070605))
                (= (load-le u64 s1 8) #x100f0e0d0c0b0a09)))])
    ;; Mutate via bytebuf-mut-slice and clear
    (let-view ([(ms mn) (bytebuf-mut-slice b2)])
      (when (> mn 0)
        (slice-set! ms 0 (trunc u8 90))))
    (let ([cmp-after
           (let-view ([(s1 n1) (bytebuf-slice b)]
                      [(s2 n2) (bytebuf-slice b2)])
             (bytes-cmp s1 n1 s2 n2))])
      (bytebuf-clear! b2)
      (and ok1 (= cmp-after -1) (bytebuf-is-empty? b2)))))

(define-test test-once-box-single-thread
  (var [cell (once-box-new #:types ((Vec u64)))])
  (let ([init0 (once-box-is-init? cell)]
        [empty-read (once-box-with-ref cell (lambda (v) (vec-len v)) (zext u64 999))])
    (let ([got1 (let-view ([v (once-box-get-or-init cell
                                (lambda ()
                                  (var [xs (vec-new #:types (u64))])
                                  (vec-push! xs 10)
                                  (vec-push! xs 20)
                                  (vec-push! xs 30)
                                  xs))])
                  (let-view ([(s n) (vec-slice v)])
                    (if (= n 3)
                        (+ (slice-ref s 0) (+ (slice-ref s 1) (slice-ref s 2)))
                        0)))])
      ;; Second set! must fail cleanly and drop its duplicate Vec without leaking!
      (var [dup (vec-new #:types (u64))])
      (vec-push! dup 999)
      (let ([won2 (once-box-set! cell dup)]
            [init1 (once-box-is-init? cell)]
            [got2 (once-box-with-ref cell (lambda (v) (vec-len v)) (zext u64 0))])
        ;; Exclusive mut borrow via once-box-with-mut
        (ignore (once-box-with-mut cell (lambda (v) (vec-push! v 40) (vec-len v)) (zext u64 0)))
        (let ([got3 (once-box-with-ref cell (lambda (v) (vec-len v)) (zext u64 0))])
          (and (not init0) (= empty-read 999)
               (= got1 60) (not won2) init1 (= got2 3) (= got3 4)))))))
BEDROCK
        )
      (define std-mod (compile-temp-module tmp "std_tests.rkt" std-src))
      (define std-res
        (run-bedrock-tests (path->string std-mod)
                           #:mode 'both
                           #:checked? #t
                           #:sanitize 'address
                           #:quiet? #t))
      (check-true "option/result/bytes/once tests pass in Racket model (3/3)"
                  (and (= (hash-ref std-res 'test-count) 3)
                       (= (hash-ref std-res 'model-passed) 3)
                       (= (hash-ref std-res 'model-failed) 0))
                  (format "~v" (hash-ref std-res 'model-results)))
      (check-true "option/result/bytes/once tests pass natively with --checked + ASan (3/3)"
                  (and (= (hash-ref std-res 'native-passed) 3)
                       (= (hash-ref std-res 'native-failed) 0))
                  (format "~v" (hash-ref std-res 'native-results)))

      ;; =======================================================================
      ;; 4. Multi-threaded OnceBox TSan + ASan race stress test (8 pthreads!)
      ;; =======================================================================
      (printf "\n=== 4. OnceBox Multi-Threaded TSan & ASan Race Test (8 threads) ===\n")
      (define mt-src
        #<<BEDROCK
#lang bedrock
(require bedrock/std/once
         bedrock/std/vec)

(define-struct SharedOnce #:layout c
  [cell : (OnceBox (Vec u64))]
  [inits : AtomicU64])

(export-c (mt_once_new) -> (Box SharedOnce)
  (box-new (SharedOnce (once-box-new #:types ((Vec u64))) (atomic-u64-new 0))))

(export-c (mt_once_free [s : (Box SharedOnce)]) -> Unit
  (void))

;; Concurrent racers initialize `cell` with a Vec containing [tid+1, tid+2, tid+3, tid+4].
;; All threads MUST observe the same winner's vector without data races or memory leaks!
(export-c (mt_once_get [s : (Ref SharedOnce)] [tid : u64]) -> u64
  (let-view ([c (field s cell)]
             [cnt (field s inits)])
    (let-view ([v (once-box-get-or-init c
                    (lambda ()
                      (ignore (atomic-fetch-add! cnt 1 #:order relaxed))
                      (var [xs (vec-with-cap #:types (u64) 4)])
                      (vec-push! xs (+ tid 1))
                      (vec-push! xs (+ tid 2))
                      (vec-push! xs (+ tid 3))
                      (vec-push! xs (+ tid 4))
                      xs))])
      (let-view ([(sl n) (vec-slice v)])
        (if (= n 4)
            (+ (slice-ref sl 0) (+ (slice-ref sl 1) (+ (slice-ref sl 2) (slice-ref sl 3))))
            0)))))
BEDROCK
        )
      (define mt-c
        #<<C
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

typedef struct SharedOnce SharedOnce;
SharedOnce *mt_once_new(void);
void mt_once_free(SharedOnce *s);
uint64_t mt_once_get(const SharedOnce *s, uint64_t tid);

#define NTHREADS 8
#define NROUNDS  50

typedef struct {
    SharedOnce *s;
    uint64_t tid;
    pthread_mutex_t *mu;
    pthread_cond_t *cv;
    int *ready;
    uint64_t out;
} Arg;

static void *worker(void *p) {
    Arg *a = (Arg *)p;
    pthread_mutex_lock(a->mu);
    (*a->ready)++;
    if (*a->ready == NTHREADS) {
        pthread_cond_broadcast(a->cv);
    } else {
        while (*a->ready < NTHREADS) {
            pthread_cond_wait(a->cv, a->mu);
        }
    }
    pthread_mutex_unlock(a->mu);
    /* Hammer get-or-init multiple times concurrently */
    uint64_t v = mt_once_get(a->s, a->tid);
    for (int k = 0; k < 10; k++) {
        uint64_t v2 = mt_once_get(a->s, a->tid);
        if (v2 != v) { fprintf(stderr, "mismatch %llu vs %llu\n", (unsigned long long)v, (unsigned long long)v2); abort(); }
    }
    a->out = v;
    return NULL;
}

int main(void) {
    for (int r = 0; r < NROUNDS; r++) {
        SharedOnce *s = mt_once_new();
        pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
        pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
        int ready = 0;
        pthread_t th[NTHREADS];
        Arg args[NTHREADS];
        for (int i = 0; i < NTHREADS; i++) {
            args[i].s = s;
            args[i].tid = (uint64_t)(i + 10);
            args[i].mu = &mu;
            args[i].cv = &cv;
            args[i].ready = &ready;
            args[i].out = 0;
            pthread_create(&th[i], NULL, worker, &args[i]);
        }
        for (int i = 0; i < NTHREADS; i++) pthread_join(th[i], NULL);
        uint64_t first = args[0].out;
        if (first == 0) { fprintf(stderr, "zero result\n"); return 1; }
        for (int i = 1; i < NTHREADS; i++) {
            if (args[i].out != first) {
                fprintf(stderr, "round %d thread %d saw %llu != %llu\n",
                        r, i, (unsigned long long)args[i].out, (unsigned long long)first);
                return 2;
            }
        }
        mt_once_free(s);
    }
    printf("OK\n");
    return 0;
}
C
        )
      (define mt-mod (compile-temp-module tmp "mt_once.rkt" mt-src))
      (define mt-c-path (compile-temp-module tmp "mt_once.c" mt-c))

      ;; ASan run
      (define mt-asan-o (build-path tmp "mt_once_asan.o"))
      (build-bedrock-program mt-mod #:output mt-asan-o #:sanitize 'address)
      (define mt-asan-exe (build-path tmp "mt_once_asan"))
      (define-values (asan-cc _ao asan-cerr)
        (run-cmd-out clang "-O2" "-fsanitize=address"
                     (path->string mt-c-path) (path->string mt-asan-o) "-lpthread"
                     "-o" (path->string mt-asan-exe)))
      (check-true "OnceBox 8-thread ASan harness compiles" asan-cc asan-cerr)
      (when asan-cc
        (define-values (rok rout rerr) (run-cmd-out (path->string mt-asan-exe)))
        (check-true "OnceBox 8-thread x 50 rounds ASan clean (0 leaks, 0 UAF, identical winner)"
                    (and rok (string=? (string-trim rout) "OK"))
                    (format "ok=~a out=~v err=~v" rok rout rerr)))

      ;; TSan run
      (define mt-tsan-o (build-path tmp "mt_once_tsan.o"))
      (build-bedrock-program mt-mod #:output mt-tsan-o #:sanitize 'thread)
      (define mt-tsan-exe (build-path tmp "mt_once_tsan"))
      (define-values (tsan-cc _to tsan-cerr)
        (run-cmd-out clang "-O2" "-fsanitize=thread"
                     (path->string mt-c-path) (path->string mt-tsan-o) "-lpthread"
                     "-o" (path->string mt-tsan-exe)))
      (check-true "OnceBox 8-thread TSan harness compiles" tsan-cc tsan-cerr)
      (when tsan-cc
        (define-values (rok rout rerr) (run-cmd-out (path->string mt-tsan-exe)))
        (check-true "OnceBox 8-thread x 50 rounds TSan clean (0 data races!)"
                    (and rok (string=? (string-trim rout) "OK"))
                    (format "ok=~a out=~v err=~v" rok rout rerr)))

      ;; =======================================================================
      ;; 5. Allocator Fast Paths, Geometric Arena & Vec Growth (Model, Core IR, ASan)
      ;; =======================================================================
      (printf "\n=== 5. Allocator Fast Paths, Geometric Arena & Vec Growth ===\n")

      ;; Verify wasm host compatibility: bedrock_alloc and bedrock_free are emitted
      ;; whenever bedrock_alloc_uninit or bedrock_realloc is needed.
      (for ([sym '(bedrock_alloc_uninit bedrock_realloc)])
        (define rt-sub (emit-c-runtime-source (list sym)))
        (check-true (format "emit-c-runtime-source (~a) also emits bedrock_alloc and bedrock_free" sym)
                    (and (string? rt-sub)
                         (string-contains? rt-sub "void *bedrock_alloc(")
                         (string-contains? rt-sub "void bedrock_free("))))

      ;; Direct C runtime test under ASan: allocator, realloc, and geometric arena growth
      (define rt-c-path (build-path tmp "rt_full.c"))
      (display-to-file (emit-c-runtime-source all-runtime-symbols) rt-c-path #:exists 'replace)
      (define rt-harness-c
        #<<C
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void *bedrock_alloc(uint64_t size, uint64_t align);
void *bedrock_alloc_uninit(uint64_t size, uint64_t align);
void *bedrock_realloc(void *ptr, uint64_t old_size, uint64_t new_size, uint64_t align);
void bedrock_free(void *ptr);
void *bedrock_arena_create(void);
void *bedrock_arena_alloc(void *arena_ptr, uint64_t size, uint64_t align);
void *bedrock_arena_alloc_uninit(void *arena_ptr, uint64_t size, uint64_t align);
void bedrock_arena_destroy(void *arena_ptr);

typedef struct ArenaChunkView {
    struct ArenaChunkView *next;
    size_t cap;
    size_t used;
} ArenaChunkView;

typedef struct ArenaView {
    ArenaChunkView *head;
    size_t next_cap;
} ArenaView;

int main(void) {
    /* 1. bedrock_alloc zeroing + alignment (normal & over-aligned & size 0) */
    const uint64_t aligns[] = {0, 1, 4, 8, 16, 64, 128, 4096};
    for (size_t i = 0; i < sizeof(aligns) / sizeof(aligns[0]); i++) {
        uint64_t al = aligns[i];
        uint64_t eff = (al == 0) ? 1 : al;
        uint64_t sz = (al > 64) ? al * 2 : 128;
        uint8_t *p = (uint8_t *)bedrock_alloc(sz, al);
        if (!p || ((uintptr_t)p & (eff - 1)) != 0) return 10 + (int)i;
        for (uint64_t k = 0; k < sz; k++) {
            if (p[k] != 0) return 20 + (int)i;
            p[k] = 0xAA;
        }
        bedrock_free(p);

        /* Reallocate zeroed to ensure dirty freed memory comes back zeroed */
        uint8_t *p2 = (uint8_t *)bedrock_alloc(sz, al);
        if (!p2 || ((uintptr_t)p2 & (eff - 1)) != 0) return 30 + (int)i;
        for (uint64_t k = 0; k < sz; k++) {
            if (p2[k] != 0) return 40 + (int)i;
        }
        bedrock_free(p2);

        /* Size 0 allocation must succeed and be freeable */
        void *pz = bedrock_alloc_uninit(0, al);
        if (!pz || ((uintptr_t)pz & (eff - 1)) != 0) return 50 + (int)i;
        bedrock_free(pz);
    }

    /* 2. bedrock_realloc: NULL, grow/shrink normal & align 64/128, old_size=0, new_size=0 */
    uint8_t *r0 = (uint8_t *)bedrock_realloc(NULL, 0, 32, 8);
    for (int i = 0; i < 32; i++) r0[i] = (uint8_t)(i + 1);
    r0 = (uint8_t *)bedrock_realloc(r0, 32, 256, 8);
    for (int i = 0; i < 32; i++) if (r0[i] != (uint8_t)(i + 1)) return 60;
    r0 = (uint8_t *)bedrock_realloc(r0, 256, 16, 8);
    for (int i = 0; i < 16; i++) if (r0[i] != (uint8_t)(i + 1)) return 61;
    r0 = (uint8_t *)bedrock_realloc(r0, 16, 0, 8);
    if (!r0) return 62;
    bedrock_free(r0);

    uint8_t *ra = (uint8_t *)bedrock_alloc_uninit(128, 64);
    if (((uintptr_t)ra & 63) != 0) return 63;
    for (int i = 0; i < 128; i++) ra[i] = (uint8_t)(i ^ 0x5A);
    ra = (uint8_t *)bedrock_realloc(ra, 128, 1024, 64);
    if (((uintptr_t)ra & 63) != 0) return 64;
    for (int i = 0; i < 128; i++) if (ra[i] != (uint8_t)(i ^ 0x5A)) return 65;
    ra = (uint8_t *)bedrock_realloc(ra, 1024, 64, 64);
    if (((uintptr_t)ra & 63) != 0) return 66;
    for (int i = 0; i < 64; i++) if (ra[i] != (uint8_t)(i ^ 0x5A)) return 67;
    /* Realloc with old_size == 0 on non-null over-aligned pointer */
    ra = (uint8_t *)bedrock_realloc(ra, 0, 256, 64);
    if (!ra || ((uintptr_t)ra & 63) != 0) return 68;
    bedrock_free(ra);

    /* 3. Geometric arena growth up to 1 MiB cap + bitmask alignment + zeroing */
    void *a = bedrock_arena_create();
    for (int i = 0; i < 6000; i++) {
        uint64_t al = (i % 7 == 0) ? 64 : ((i % 13 == 0) ? 24 : 8); /* incl. non-pow2 fallback */
        uint64_t eff = (al == 24) ? 32 : al;
        uint8_t *p = (i % 5 == 0)
            ? (uint8_t *)bedrock_arena_alloc(a, 512, al)
            : (uint8_t *)bedrock_arena_alloc_uninit(a, 512, al);
        if (!p || ((uintptr_t)p & (eff - 1)) != 0) return 70;
        if (i % 5 == 0) {
            for (int k = 0; k < 512; k++) if (p[k] != 0) return 71;
        }
        p[0] = (uint8_t)(i & 0xFF);
        p[511] = (uint8_t)((i >> 8) & 0xFF);
    }
    /* Oversized single allocation (> 1 MiB) */
    uint8_t *big = (uint8_t *)bedrock_arena_alloc(a, 1500000, 64);
    if (!big || ((uintptr_t)big & 63) != 0 || big[0] != 0 || big[1499999] != 0) return 72;

    ArenaView *av = (ArenaView *)a;
    if (av->next_cap != 1048576u) {
        fprintf(stderr, "expected next_cap=1048576, got %zu\n", av->next_cap);
        return 73;
    }
    int chunks = 0;
    for (ArenaChunkView *c = av->head; c; c = c->next) chunks++;
    /* 6000 * 512B (~3 MiB) + 1.5 MiB oversized => geometric doubling needs ~12 chunks, NOT 750+! */
    if (chunks > 16) {
        fprintf(stderr, "too many arena chunks (%d) — geometric growth broken\n", chunks);
        return 74;
    }
    bedrock_arena_destroy(a);
    printf("OK chunks=%d\n", chunks);
    return 0;
}
C
        )
      (define rt-harness-path (compile-temp-module tmp "rt_harness.c" rt-harness-c))
      (define rt-harness-exe (build-path tmp "rt_harness"))
      (define-values (rt-cc _rto rt-cerr)
        (run-cmd-out clang "-O2" "-Wall" "-Wextra" "-Werror" "-fsanitize=address"
                     (path->string rt-c-path) (path->string rt-harness-path) "-lpthread"
                     "-o" (path->string rt-harness-exe)))
      (check-true "C runtime allocator/realloc/geometric-arena ASan harness compiles (-Wall -Wextra -Werror)"
                  rt-cc rt-cerr)
      (when rt-cc
        (define-values (rok rout rerr) (run-cmd-out (path->string rt-harness-exe)))
        (check-true "C runtime allocator/realloc/geometric-arena passes under ASan"
                    (and rok (regexp-match? #rx"^OK chunks=" (string-trim rout)))
                    (format "ok=~a out=~v err=~v" rok rout rerr)))

      ;; Comprehensive Vec growth tests: plain, #:align 64, Box, ByteBuf, nested Vec, vec-repeat-u8
      (define vec-fast-src
        #<<BEDROCK
#lang bedrock
(require bedrock/unsafe
         bedrock/std/vec
         bedrock/std/bytes)

(provide vec_fast_check_all)

(define-struct CacheElem #:layout c #:align 64
  [id : u64]
  [tag : u64])

(define-fn (check-aligned-vec [n : u64]) -> u64
  (var [v (vec-with-cap #:types (CacheElem) 4)])
  ;; Grow from len=0 (tests ptr-realloc! with old_len=0 on over-aligned buffer)
  (vec-reserve! v 6)
  (var [align-ok : bool #t])
  (for-index ([i n])
    (vec-push! v (CacheElem (+ i 1) (* i 3)))
    (let-view ([(sl slen) (vec-slice v)])
      (when (> slen 0)
        (unsafe
          (unless (= (bitand (ptr-to-int (slice-as-ptr sl)) 63) 0)
            (set! align-ok #f))))))
  (let ([sum
         (let-view ([(sl slen) (vec-slice v)])
           (var [acc : u64 0])
           (for-index ([i slen])
             (let-view ([el (slice-at sl i)])
               (set! acc (+ acc (+ (field el id) (field el tag))))))
           acc)])
    (if align-ok sum 0)))

(define-fn (check-owned-vecs [n : u64]) -> u64
  ;; 1. Vec of Box<u64> across multiple reallocations
  (var [vb (vec-new #:types ((Box u64)))])
  (for-index ([i n])
    (vec-push! vb (box-new (+ i 100))))
  ;; Exercise vec-pop!, vec-replace!, vec-truncate!
  (var [pop-v : u64 0])
  (match (vec-pop! vb)
    [(VecSome b) (set! pop-v (box-unbox b))]
    [(VecNone) (void)])
  (var [rep-v : u64 0])
  (match (vec-replace! vb 0 (box-new (zext u64 999)))
    [(VecSome old-b) (set! rep-v (box-unbox old-b))]
    [(VecNone) (void)])

  ;; 2. Vec of ByteBuf across multiple reallocations
  (var [vbytes (vec-new #:types (ByteBuf))])
  (for-index ([i n])
    (var [bb (bytebuf-new)])
    (bytebuf-push! bb (trunc u8 (bitand i 255)))
    (bytebuf-push! bb (trunc u8 (bitand (+ i 1) 255)))
    (bytebuf-push-u64-le! bb (* i 17))
    (vec-push! vbytes bb))
  (var [byte-acc : u64 0])
  (for-index ([i (vec-len vbytes)])
    (set! byte-acc
          (+ byte-acc
             (vec-with-ref vbytes i
               (lambda (bb)
                 (let-view ([(s slen) (bytebuf-slice bb)])
                   (if (>= slen 10)
                       (+ (zext u64 (slice-ref s 0)) (load-le u64 s 2))
                       0)))
               (zext u64 0)))))

  ;; 3. Nested Vec (Vec u64) across multiple reallocations
  (var [vnest (vec-with-cap #:types ((Vec u64)) 2)])
  (for-index ([i n])
    (var [inner (vec-new #:types (u64))])
    (for-index ([j 10])
      (vec-push! inner (+ (* i 10) j)))
    (vec-push! vnest inner))
  (var [nest-acc : u64 0])
  (for-index ([i (vec-len vnest)])
    (set! nest-acc
          (+ nest-acc
             (vec-with-ref vnest i
               (lambda (inner)
                 (let-view ([(s slen) (vec-slice inner)])
                   (var [sacc : u64 0])
                   (for-index ([k slen])
                     (set! sacc (+ sacc (slice-ref s k))))
                   sacc))
               (zext u64 0)))))

  ;; 4. vec-repeat-u8 (both v=0 calloc path and v!=0 uninit+memset path)
  (let ([vz (vec-repeat-u8 512 (trunc u8 0))]
        [vf (vec-repeat-u8 512 (trunc u8 7))]
        [ve (vec-repeat-u8 0 (trunc u8 9))])
    (var [rep-acc : u64 0])
    (let-view ([(sz nz) (vec-slice vz)]
               [(sf nf) (vec-slice vf)])
      (for-index ([i nz])
        (set! rep-acc (+ rep-acc (zext u64 (slice-ref sz i)))))
      (for-index ([i nf])
        (set! rep-acc (+ rep-acc (zext u64 (slice-ref sf i))))))
    (+ (+ pop-v rep-v) (+ (+ byte-acc nest-acc) (+ rep-acc (vec-len ve))))))

(define-fn (vec-fast-check-all-fn [n : u64]) -> u64
  (+ (check-aligned-vec n) (check-owned-vecs n)))

(export-c (vec_fast_check_all [n : u64]) -> u64
  (vec-fast-check-all-fn n))

(define-fn (check-bulk-append) -> bool
  (let ([v (vec-with-cap #:types (u8) 2)]
        [src (vec-repeat-u8 9 17)])
    (vec-push! v 3)
    (let-view ([(s n) (vec-slice src)])
      (vec-append-slice-u8! v s n))
    (vec-append-repeat-u8! v 13 255)
    (vec-append-repeat-u8! v 0 7)
    (let-view ([(s n) (vec-slice v)])
      (and (= n 23) (= (slice-ref s 0) 3)
           (= (slice-ref s 1) 17) (= (slice-ref s 9) 17)
           (= (slice-ref s 10) 255) (= (slice-ref s 22) 255)))))

(define-test test-vec-fast-paths
  (and (check-bulk-append) (> (vec-fast-check-all-fn 30) 0)))
BEDROCK
        )
      (define vec-fast-mod (compile-temp-module tmp "vec_fast.rkt" vec-fast-src))
      ;; Run define-test under Model and Native --checked + ASan
      (define vf-res
        (run-bedrock-tests (path->string vec-fast-mod)
                           #:mode 'both
                           #:checked? #t
                           #:sanitize 'address
                           #:quiet? #t))
      (check-true "Vec fast paths (#:align 64, Box, ByteBuf, nested Vec, vec-repeat-u8) pass in Model"
                  (and (= (hash-ref vf-res 'model-passed) 1)
                       (= (hash-ref vf-res 'model-failed) 0))
                  (format "~v" (hash-ref vf-res 'model-results)))
      (check-true "Vec fast paths (#:align 64, Box, ByteBuf, nested Vec, vec-repeat-u8) pass in Native --checked + ASan"
                  (and (= (hash-ref vf-res 'native-passed) 1)
                       (= (hash-ref vf-res 'native-failed) 0))
                  (format "~v" (hash-ref vf-res 'native-results)))

      ;; 3-way parity (Model == Core IR == Native ASan) + --no-ub-attrs check on vec_fast_check_all
      (define vf-asan-o (build-path tmp "vec_fast_asan.o"))
      (define vf-build (build-bedrock-program vec-fast-mod #:output vf-asan-o #:sanitize 'address))
      (define vf-core (hash-ref vf-build 'core-prog))
      (define vf-noub-o (build-path tmp "vec_fast_noub.o"))
      (define vf-noub (parameterize ([current-ub-attrs? #f])
                        (build-bedrock-program vec-fast-mod #:output vf-noub-o)))
      (check-true "Vec fast paths --no-ub-attrs emits no noalias / nonnull / allocsize"
                  (not (regexp-match? #px"\\bnoalias\\b|\\bnonnull\\b|allocsize\\("
                                      (hash-ref vf-noub 'llvm-ir))))
      (define vf-c-path
        (compile-temp-module tmp "vec_fast_main.c"
                             "#include <stdint.h>\n#include <stdio.h>\nuint64_t vec_fast_check_all(uint64_t n);\nint main(void) { printf(\"%llu\\n\", (unsigned long long)vec_fast_check_all(30)); return 0; }\n"))
      (define vf-exe (build-path tmp "vec_fast_exe"))
      (define-values (vf-cc _vfo vf-cerr)
        (run-cmd-out clang "-O2" "-fsanitize=address"
                     (path->string vf-c-path) (path->string vf-asan-o) "-o" (path->string vf-exe)))
      (check-true "Vec fast paths native ASan harness compiles" vf-cc vf-cerr)
      (when vf-cc
        (define-values (rok rout rerr) (run-cmd-out (path->string vf-exe)))
        (define native-val (and rok (string->number (string-trim rout))))
        (define mod-ns (make-base-namespace))
        (namespace-attach-module (current-namespace) 'bedrock/model/runtime mod-ns)
        (define model-val
          (parameterize ([current-namespace mod-ns])
            ((dynamic-require vec-fast-mod 'vec_fast_check_all) 30)))
        (define-values (interp-vs _imem) (core-interp-prog vf-core 'vec_fast_check_all '(30)))
        (define interp-val (car interp-vs))
        (check-true "3-way parity (Model == Core IR == Native ASan) for vec_fast_check_all(30)"
                    (and rok native-val (= model-val interp-val native-val))
                    (format "model=~v interp=~v native=~v err=~v" model-val interp-val native-val rerr))))
    (lambda () (delete-directory/files tmp #:must-exist? #f)))

  (printf "\nStdlib, Alignment & Atomics Suite Summary: ~a passed, ~a failed\n" pass-count fail-count)
  (values pass-count fail-count))

(module+ main
  (define-values (_p f) (run-stdlib-tests))
  (when (> f 0) (exit 1)))
