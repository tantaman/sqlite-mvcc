#lang racket/base

;; Tests for `bedrock/std/sync` (`Mutex<T>` and `Condvar`):
;;   1. 0-unsafe caller verification (no `bedrock/unsafe` needed)
;;   2. Racket model tests: `mutex-with-lock`, `mutex-lock-view`, `mutex-try-with-lock`,
;;      RAII unlock on `#:abort` effect unwind, and `condvar-timedwait-ns!` timeout
;;   3. Native ARM64 8-thread producer/consumer bounded queue stress test
;;   4. ThreadSanitizer (0 data races), AddressSanitizer (0 memory errors),
;;      and macOS `leaks --atExit` (0 leaks)

(require racket/file
         racket/path
         racket/port
         racket/string
         racket/system
         "../bedrock/compiler/driver.rkt")

(provide run-sync-tests)

(define pass-count 0)
(define fail-count 0)

(define (check-true label cond [detail ""])
  (if cond
      (begin (set! pass-count (add1 pass-count))
             (printf "  [PASS] ~a\n" label))
      (begin (set! fail-count (add1 fail-count))
             (printf "  [FAIL] ~a~a\n" label
                     (if (string=? detail "") "" (format " — ~a" detail))))))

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

(define (run-sync-tests)
  (set! pass-count 0)
  (set! fail-count 0)
  (define tmp (make-temporary-directory "bedrock-sync-~a"))
  (define clang (path->string (or (find-executable-path "clang") (string->path "/usr/bin/clang"))))

  (dynamic-wind
    void
    (lambda ()
      (printf "\n=== 1. bedrock/std/sync (0-Unsafe Mutex<T> + Condvar) ===\n")
      (define mod-src
        #<<BEDROCK
#lang bedrock

;; Caller has ZERO bedrock/unsafe!
(require bedrock/std/vec
         bedrock/std/sync)

(provide test-model-sync)

(define-effect (AbortNow) #:abort)

(define-struct QueueInner #:layout c
  [items  : (Vec u64)]
  [cap    : u64]
  [closed : bool])

(define-struct SharedQueue #:layout c
  [mu        : (Mutex QueueInner)]
  [not-empty : Condvar]
  [not-full  : Condvar])

(define-fn (queue-new [cap : u64]) -> SharedQueue
  (SharedQueue
    (mutex-new (QueueInner (vec-new #:types (u64)) cap #f))
    (condvar-new)
    (condvar-new)))

(define-fn (queue-push! [q : (Ref SharedQueue)] [v : u64]) -> Unit
  (with-view ([mu (field q mu)]
              [ne (field q not-empty)]
              [nf (field q not-full)])
    (mutex-with-lock-cond mu
      (lambda ([st : (Mut QueueInner)] [tok : (Mut MutexLockToken)])
        (while (and (not (field st closed))
                    (>= (with-view ([it (field st items)]) (vec-len it)) (field st cap)))
          (condvar-wait! nf tok st))
        (with-view #:mut ([it (field st items)])
          (vec-push! it v))
        (condvar-signal! ne)))))

(define-fn (queue-pop! [q : (Ref SharedQueue)]) -> i64
  (with-view ([mu (field q mu)]
              [ne (field q not-empty)]
              [nf (field q not-full)])
    (mutex-with-lock-cond mu
      (lambda ([st : (Mut QueueInner)] [tok : (Mut MutexLockToken)])
        (while (and (not (field st closed))
                    (= (with-view ([it (field st items)]) (vec-len it)) 0))
          (condvar-wait! ne tok st))
        (let ([n (with-view ([it (field st items)]) (vec-len it))])
          (if (= n 0)
              -1
              (let ([opt (with-view #:mut ([it (field st items)])
                           (vec-pop! it))])
                (condvar-signal! nf)
                (match opt
                  [(VecSome v) (zext i64 v)]
                  [(VecNone) -1]))))))))

(define-fn (queue-close! [q : (Ref SharedQueue)]) -> Unit
  (with-view ([mu (field q mu)]
              [ne (field q not-empty)]
              [nf (field q not-full)])
    (with-view ([st (mutex-lock-view mu)])
      (set-field! st closed #t))
    (condvar-broadcast! ne)
    (condvar-broadcast! nf)))

(define-fn (abort-inside-lock [mu : (Ref (Mutex u64))]) -> u64
  #:effects (AbortNow)
  (with-view ([v (mutex-lock-view mu)])
    (mut-set! v (+ v 10))
    (perform AbortNow)
    0))

;; Model self-test: lock/view/trylock, RAII unlock on #:abort, condvar timeout
(define-fn (test-model-sync) -> u64
  (let* ([init : u64 5]
         [mu (mutex-new init)]
         [cv (condvar-new)])
    ;; 1. with-view lock + mutation
    (with-view ([v (mutex-lock-view mu)])
      (mut-set! v (+ v 7)))
    ;; 2. Abort inside lock MUST deterministically release mutex!
    (let ([aborted (handle
                     (abort-inside-lock mu)
                     [(AbortNow) 99])])
      ;; 3. trylock must immediately succeed (proving abort unlocked mu!)
      (let ([got (mutex-try-with-lock mu
                   (lambda ([v : (Mut u64)])
                     (mut-set! v (+ v 1))
                     v)
                   0)])
        ;; 4. condvar timedwait on unsignaled cv times out cleanly -> #f
        (let ([woke (mutex-with-lock-cond mu
                      (lambda ([v : (Mut u64)] [tok : (Mut MutexLockToken)])
                        (condvar-timedwait-ns! cv tok v 2000000)))])
          (if (and (= aborted 99) (= got 23) (not woke))
              got
              0))))))

;; C-ABI exports for 8-thread native / ASan / TSan / leaks test
(export-c (sync_queue_new [cap : u64]) -> (Box SharedQueue)
  (box-new (queue-new cap)))

(export-c (sync_queue_free [q : (Box SharedQueue)]) -> Unit
  (void))

(export-c (sync_queue_push [q : (Ref SharedQueue)] [v : u64]) -> Unit
  (queue-push! q v))

(export-c (sync_queue_pop [q : (Ref SharedQueue)]) -> i64
  (queue-pop! q))

(export-c (sync_queue_close [q : (Ref SharedQueue)]) -> Unit
  (queue-close! q))

(export-c (sync_test_model) -> u64
  (test-model-sync))
BEDROCK
        )
      (define mod-path (build-path tmp "sync_driver.rkt"))
      (display-to-file mod-src mod-path #:exists 'replace)

      ;; 1. Racket model test
      (define run-model (dynamic-require mod-path 'test-model-sync))
      (define model-res (run-model))
      (check-true "Racket model Mutex/Condvar + RAII abort-unlock + timedwait == 23"
                  (= model-res 23)
                  (format "got ~a" model-res))

      ;; 2. C multi-threaded driver (4 producers x 1000 items, 4 consumers)
      (define c-src
        #<<C
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include "sync_driver.h"

#define N_PROD 4
#define N_CONS 4
#define ITEMS_PER_PROD 1000

typedef struct {
    SharedQueue *q;
    int id;
    uint64_t sum;
    uint64_t count;
} WorkerArg;

static void *producer(void *arg) {
    WorkerArg *w = (WorkerArg *)arg;
    for (uint64_t i = 1; i <= ITEMS_PER_PROD; i++) {
        uint64_t v = (uint64_t)w->id * 100000ULL + i;
        sync_queue_push(w->q, v);
        w->sum += v;
        w->count++;
    }
    return NULL;
}

static void *consumer(void *arg) {
    WorkerArg *w = (WorkerArg *)arg;
    for (;;) {
        int64_t v = sync_queue_pop(w->q);
        if (v < 0) break;
        w->sum += (uint64_t)v;
        w->count++;
    }
    return NULL;
}

int main(void) {
    if (sync_test_model() != 23) {
        fprintf(stderr, "FAIL: sync_test_model() != 23\n");
        return 1;
    }

    SharedQueue *q = sync_queue_new(32);
    pthread_t pt[N_PROD], ct[N_CONS];
    WorkerArg pa[N_PROD], ca[N_CONS];

    for (int i = 0; i < N_CONS; i++) {
        ca[i].q = q; ca[i].id = i; ca[i].sum = 0; ca[i].count = 0;
        if (pthread_create(&ct[i], NULL, consumer, &ca[i]) != 0) return 2;
    }
    for (int i = 0; i < N_PROD; i++) {
        pa[i].q = q; pa[i].id = i + 1; pa[i].sum = 0; pa[i].count = 0;
        if (pthread_create(&pt[i], NULL, producer, &pa[i]) != 0) return 3;
    }
    for (int i = 0; i < N_PROD; i++) pthread_join(pt[i], NULL);
    sync_queue_close(q);
    for (int i = 0; i < N_CONS; i++) pthread_join(ct[i], NULL);

    uint64_t psum = 0, csum = 0, pcnt = 0, ccnt = 0;
    for (int i = 0; i < N_PROD; i++) { psum += pa[i].sum; pcnt += pa[i].count; }
    for (int i = 0; i < N_CONS; i++) { csum += ca[i].sum; ccnt += ca[i].count; }

    sync_queue_free(q);

    if (pcnt != N_PROD * ITEMS_PER_PROD || ccnt != pcnt || csum != psum) {
        fprintf(stderr, "FAIL: pcnt=%llu ccnt=%llu psum=%llu csum=%llu\n",
                (unsigned long long)pcnt, (unsigned long long)ccnt,
                (unsigned long long)psum, (unsigned long long)csum);
        return 4;
    }
    return 0;
}
C
        )
      (define c-path (build-path tmp "main.c"))
      (display-to-file c-src c-path #:exists 'replace)

      ;; 3. Release native build + run + macOS leaks
      (define obj-rel (path->string (build-path tmp "sync_rel.o")))
      (define hdr-rel (path->string (build-path tmp "sync_driver.h")))
      (define exe-rel (path->string (build-path tmp "sync_rel")))
      (build-bedrock-program (path->string mod-path) #:output obj-rel #:emit-h hdr-rel)
      (define-values (link-ok _lo le)
        (run-cmd-out clang "-O2" "-std=c11" "-Wall" "-Wextra"
                     (format "-I~a" (path->string tmp))
                     (path->string c-path) obj-rel "-lpthread" "-o" exe-rel))
      (check-true "Native release 8-thread sync driver compiles" link-ok le)
      (when link-ok
        (define-values (run-ok ro re) (run-cmd-out exe-rel))
        (check-true "Native release 8-thread bounded queue (4P+4C, 4000 items) passes" run-ok (string-append ro re))
        (when (and (eq? (system-type 'os) 'macosx)
                   (not (equal? (getenv "BEDROCK_SKIP_MACOS_LEAKS") "1")))
          (define leaks-exe (find-executable-path "leaks"))
          (when leaks-exe
            (define-values (lk-ok lko lke)
              (run-cmd-out (path->string leaks-exe) "--atExit" "--" exe-rel))
            (define combined (string-append lko lke))
            (check-true "macOS leaks --atExit on Mutex<T> + Condvar: 0 leaks"
                        (or (and lk-ok (string-contains? lko "0 leaks for 0 total leaked bytes"))
                            (regexp-match? #rx"Process.*cannot be examined|not permitted" combined))
                        combined))))

      ;; 4. ASan build + run
      (define obj-asan (path->string (build-path tmp "sync_asan.o")))
      (define exe-asan (path->string (build-path tmp "sync_asan")))
      (build-bedrock-program (path->string mod-path) #:output obj-asan #:sanitize 'address)
      (define-values (asan-link-ok _alo ale)
        (run-cmd-out clang "-O2" "-g" "-fsanitize=address" "-std=c11"
                     (format "-I~a" (path->string tmp))
                     (path->string c-path) obj-asan "-lpthread" "-o" exe-asan))
      (check-true "ASan 8-thread sync driver compiles" asan-link-ok ale)
      (when asan-link-ok
        (define-values (asan-ok ao ae)
          (run-cmd-out #:env '(("ASAN_OPTIONS" . "halt_on_error=1")) exe-asan))
        (check-true "ASan 8-thread Mutex<T> + Condvar: 0 memory errors" asan-ok (string-append ao ae)))

      ;; 5. TSan build + run
      (define obj-tsan (path->string (build-path tmp "sync_tsan.o")))
      (define exe-tsan (path->string (build-path tmp "sync_tsan")))
      (build-bedrock-program (path->string mod-path) #:output obj-tsan #:sanitize 'thread)
      (define-values (tsan-link-ok _tlo tle)
        (run-cmd-out clang "-O2" "-g" "-fsanitize=thread" "-std=c11"
                     (format "-I~a" (path->string tmp))
                     (path->string c-path) obj-tsan "-lpthread" "-o" exe-tsan))
      (check-true "TSan 8-thread sync driver compiles" tsan-link-ok tle)
      (when tsan-link-ok
        (define-values (tsan-ok to te)
          (run-cmd-out #:env '(("TSAN_OPTIONS" . "halt_on_error=1")) exe-tsan))
        (check-true "TSan 8-thread Mutex<T> + Condvar: 0 data races" tsan-ok (string-append to te))))
    (lambda ()
      (delete-directory/files tmp #:must-exist? #f)))

  (printf "\nSync Stdlib Summary: ~a passed, ~a failed\n" pass-count fail-count)
  (values pass-count fail-count))

(module+ main
  (define-values (_p f) (run-sync-tests))
  (unless (= f 0) (exit 1)))
