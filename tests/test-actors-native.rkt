#lang racket/base

;; Native actors behave like the actor simulator.
;;   1. The same `#lang actor` program runs natively and under actor/sim:
;;      ask!, send! from outside and inside handlers, a send! to an actor that is
;;      queued before a later ask! to it, a send! to the sender itself, struct and
;;      Box arguments, and a dropped Box reply. Results agree, and the Core IR
;;      interpreter, which models the same runtime, agrees too.
;;   2. Deadlocks: an ask! cycle (A asks B, B asks A) and an ask! to oneself
;;      abort natively and trap in the simulator. Before, native code ran the
;;      second handler inside the first, on state the first held as `Mut`.
;;   3. Actors stay on the thread that spawned them: use from another thread aborts.
;;   4. The same program on wasm32 under Node (single-threaded, freestanding
;;      runtime), when node and wasm-ld are installed.
;;   5. The native build runs clean under AddressSanitizer.
;;   6. Checker: ask! performs Suspend (so it needs `#:effects (Suspend)` and is
;;      rejected inside with-epoch), actor fields are reachable only through
;;      `self`, and a message whose handler can abort is a clear build error.

(require racket/file
         racket/list
         racket/runtime-path
         racket/port
         racket/string
         racket/system
         bedrock/compiler/driver
         actor/sim)

(provide run-actors-native-tests)

(define-runtime-path call-exports-mjs "wasm/call-exports.mjs")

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

(define (run-cmd-out #:env [env-pairs '()] . args)
  (define out (open-output-string))
  (define err (open-output-string))
  (define env (environment-variables-copy (current-environment-variables)))
  (for ([kv (in-list env-pairs)])
    (environment-variables-set! env (string->bytes/utf-8 (car kv)) (string->bytes/utf-8 (cdr kv))))
  (define ok?
    (parameterize ([current-output-port out]
                   [current-error-port err]
                   [current-environment-variables env])
      (apply system* args)))
  (values ok? (get-output-string out) (get-output-string err)))

(define (expect-compile-error label dir name code substr)
  (define p (build-path dir name))
  (display-to-file code p #:exists 'replace)
  (define msg #f)
  (with-handlers ([exn:fail? (lambda (e) (set! msg (exn-message e)))])
    (parameterize ([current-namespace (make-base-namespace)])
      (dynamic-require p #f)))
  (check-true label
              (and (string? msg) (regexp-match? (regexp (regexp-quote substr)) msg))
              (format "(got error: ~v)" msg)))

(define (expect-build-error label dir name code substr)
  (define p (build-path dir name))
  (display-to-file code p #:exists 'replace)
  (define msg #f)
  (with-handlers ([exn:fail? (lambda (e) (set! msg (exn-message e)))])
    (build-bedrock-program p #:output (build-path dir (string-append name ".o"))))
  (check-true label
              (and (string? msg) (regexp-match? (regexp (regexp-quote substr)) msg))
              (format "(got error: ~v)" msg)))

;; ============================================================================
;; The program: every entry point handles Suspend at its root, as `ask!` needs.
;; ============================================================================

(define program-src #<<RKT
#lang actor
(provide counter_ask send_external queued_before_ask self_send struct_msg box_msg
         box_reply_dropped reenter_deadlock self_ask_deadlock make_counter counter_get)

(define-struct Pair #:layout c
  [a : i64]
  [b : i64])

(define-actor Counter
  [n : i64]
  (on (Get) -> i64 (field self n))
  (on (Add [d : i64]) -> Unit (set-field! self n (+ (field self n) d)))
  (on (AddPair [p : Pair]) -> Unit
    (set-field! self n (+ (field self n) (+ (field p a) (field p b)))))
  (on (AddBox [b : (Box i64)]) -> Unit
    (set-field! self n (+ (field self n) (box-unbox b))))
  (on (MakeBox [v : i64]) -> (Box i64) (box-new v)))

(define-actor Kicker
  [n : i64]
  (on (SendThenAsk [c : (Actor Counter)]) -> i64
    #:effects (Suspend)
    (begin (send! c Add 5) (ask! c Get)))
  (on (Start [me : (Actor Kicker)]) -> i64
    (begin (send! me Inc) (field self n)))
  (on (Inc) -> Unit (set-field! self n (+ (field self n) 1)))
  (on (Get) -> i64 (field self n))
  (on (AskSelf [me : (Actor Kicker)]) -> i64
    #:effects (Suspend)
    (ask! me Get)))

(define-actor Pinger
  [k : i64]
  (on (Ping [a : (Actor Ponger)]) -> i64
    #:effects (Suspend)
    (ask! a Bump)))

(define-actor Ponger
  [n : i64]
  (on (Get) -> i64 (field self n))
  (on (Bump) -> i64
    (begin (set-field! self n (+ (field self n) 1)) (field self n)))
  (on (Run [me : (Actor Ponger)] [b : (Actor Pinger)]) -> i64
    #:effects (Suspend)
    (let ([before (field self n)])
      (let ([_r (ask! b Ping me)])
        (- (field self n) before)))))

(export-c (counter_ask [k : i64]) -> i64
  (handle
    (let ([c (spawn Counter 0)])
      (begin (ask! c Add k) (ask! c Add k) (ask! c Get)))
    [(Suspend) (void)]))

(export-c (send_external [k : i64]) -> i64
  (handle
    (let ([c (spawn Counter 0)])
      (begin (send! c Add k) (send! c Add 1) (ask! c Get)))
    [(Suspend) (void)]))

;; Kicker's send! to the counter is queued; its ask! runs that message first.
(export-c (queued_before_ask) -> i64
  (handle
    (let ([c (spawn Counter 0)]
          [kk (spawn Kicker 0)])
      (ask! kk SendThenAsk c))
    [(Suspend) (void)]))

;; Start's send! to itself runs after Start returns, not inside it: Start sees
;; n = 0 and the later Get sees 1, so 0 * 10 + 1 = 1.
(export-c (self_send) -> i64
  (handle
    (let ([kk (spawn Kicker 0)])
      (let ([s (ask! kk Start kk)])
        (+ (* s 10) (ask! kk Get))))
    [(Suspend) (void)]))

(export-c (struct_msg) -> i64
  (handle
    (let ([c (spawn Counter 0)])
      (begin (send! c AddPair (Pair 3 4))
             (ask! c AddPair (Pair 10 20))
             (ask! c Get)))
    [(Suspend) (void)]))

(export-c (box_msg) -> i64
  (handle
    (let ([c (spawn Counter 0)])
      (begin (send! c AddBox (box-new 40))
             (ask! c AddBox (box-new 2))
             (ask! c Get)))
    [(Suspend) (void)]))

;; A send! drops the Box its handler returns; an ask! hands it back.
(export-c (box_reply_dropped) -> i64
  (handle
    (let ([c (spawn Counter 0)])
      (begin (send! c MakeBox 7)
             (box-unbox (ask! c MakeBox 9))))
    [(Suspend) (void)]))

;; Ponger.Run asks Pinger.Ping, which asks Ponger.Bump while Run is still running.
(export-c (reenter_deadlock) -> i64
  (handle
    (let ([a (spawn Ponger 0)]
          [b (spawn Pinger 0)])
      (let ([d (ask! a Run a b)]) (+ (* d 100) (ask! a Get))))
    [(Suspend) (void)]))

(export-c (self_ask_deadlock) -> i64
  (handle
    (let ([kk (spawn Kicker 0)])
      (ask! kk AskSelf kk))
    [(Suspend) (void)]))

(export-c (make_counter) -> (Actor Counter)
  (spawn Counter 0))

(export-c (counter_get [c : (Actor Counter)]) -> i64
  (handle (ask! c Get) [(Suspend) (void)]))
RKT
  )

(define harness-src #<<C
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

int64_t counter_ask(int64_t k);
int64_t send_external(int64_t k);
int64_t queued_before_ask(void);
int64_t self_send(void);
int64_t struct_msg(void);
int64_t box_msg(void);
int64_t box_reply_dropped(void);
int64_t reenter_deadlock(void);
int64_t self_ask_deadlock(void);
void *make_counter(void);
int64_t counter_get(void *c);

static void *other_thread(void *c) {
    printf("%lld\n", (long long)counter_get(c));
    return NULL;
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    const char *t = argv[1];
    if (!strcmp(t, "counter_ask")) printf("%lld\n", (long long)counter_ask(21));
    else if (!strcmp(t, "send_external")) printf("%lld\n", (long long)send_external(41));
    else if (!strcmp(t, "queued_before_ask")) printf("%lld\n", (long long)queued_before_ask());
    else if (!strcmp(t, "self_send")) printf("%lld\n", (long long)self_send());
    else if (!strcmp(t, "struct_msg")) printf("%lld\n", (long long)struct_msg());
    else if (!strcmp(t, "box_msg")) printf("%lld\n", (long long)box_msg());
    else if (!strcmp(t, "box_reply_dropped")) printf("%lld\n", (long long)box_reply_dropped());
    else if (!strcmp(t, "reenter_deadlock")) printf("%lld\n", (long long)reenter_deadlock());
    else if (!strcmp(t, "self_ask_deadlock")) printf("%lld\n", (long long)self_ask_deadlock());
    else if (!strcmp(t, "same_thread")) printf("%lld\n", (long long)counter_get(make_counter()));
    else if (!strcmp(t, "other_thread")) {
        void *c = make_counter();
        pthread_t th;
        pthread_create(&th, NULL, other_thread, c);
        pthread_join(th, NULL);
    } else return 2;
    fflush(stdout);
    return 0;
}
C
  )

;; (name expected-value) for entries that return normally; checked natively and in the simulator.
(define value-cases
  '((counter_ask       (21)  42)
    (send_external     (41)  42)
    (queued_before_ask ()    5)
    (self_send         ()    1)
    (struct_msg        ()    37)
    (box_msg           ()    42)
    (box_reply_dropped ()    9)))

;; (name simulator-trap-kind)
(define deadlock-cases
  '((reenter_deadlock  actor-deadlock)
    (self_ask_deadlock self-ask-deadlock)))

(define (run-in-sim f args)
  (define sim (make-actor-sim #:seed 1))
  (with-handlers ([exn:fail:bedrock? (lambda (e) (list 'trap (exn:fail:bedrock-kind e)))])
    (with-actor-sim sim (lambda () (apply f args)))))

(define (run-actors-native-tests)
  (set! pass-count 0)
  (set! fail-count 0)
  (define tmp (make-temporary-directory "lm-actors-~a"))
  (dynamic-wind
    void
    (lambda ()
      (define src (build-path tmp "actors_native.rkt"))
      (display-to-file program-src src #:exists 'replace)
      (define harness (build-path tmp "harness.c"))
      (display-to-file harness-src harness #:exists 'replace)
      (define clang (path->string (or (find-executable-path "clang") (string->path "/usr/bin/clang"))))

      (printf "\n=== 1. Native == simulator for ask!, send!, queued and self messages ===\n")
      (define obj (build-path tmp "actors_native.o"))
      (define ll (build-path tmp "actors_native.ll"))
      (define build-res (build-bedrock-program src #:output obj #:emit-ll ll))
      (define core-prog (hash-ref build-res 'core-prog))
      (define exe (build-path tmp "harness"))
      (define-values (cc-ok _o cc-err)
        (run-cmd-out clang "-O2" (path->string harness) (path->string obj) "-lpthread"
                     "-o" (path->string exe)))
      (check-true "harness links against the native actor runtime" cc-ok cc-err)

      (define (run-native case-name #:exe [e exe] #:env [env '()])
        (run-cmd-out #:env env (path->string e) case-name))

      (for ([c (in-list value-cases)])
        (define name (car c))
        (define args (cadr c))
        (define expected (caddr c))
        (define-values (ok? out err) (run-native (symbol->string name)))
        (check-true (format "native ~a = ~a" name expected)
                    (and ok? (equal? (string-trim out) (number->string expected)))
                    (format "(ok=~a out=~v err=~v)" ok? out err))
        (define f (dynamic-require src name))
        (check-equal (format "simulator ~a = ~a" name expected) (run-in-sim f args) expected)
        (define-values (vs _m) (core-interp-prog core-prog name args))
        (check-equal (format "Core IR interpreter ~a = ~a" name expected) vs (list expected)))

      (define ll-txt (file->string ll))
      (check-true "send! queues through bedrock_actor_post with a generated deliver function"
                  (and (regexp-match? #rx"call void @bedrock_actor_post\\(ptr [^,]+, ptr @Counter__on__Add__deliver" ll-txt)
                       (regexp-match? #rx"define internal void @Counter__on__Add__deliver\\(ptr" ll-txt)))
      (check-true "ask! brackets the handler call with bedrock_actor_enter / bedrock_actor_exit"
                  (regexp-match? #px"call void @bedrock_actor_enter\\([^\n]*\n[^\n]*call (?:fastcc )?i64 @Counter__on__Get\\([^\n]*\n[^\n]*call void @bedrock_actor_exit"
                                 ll-txt))
      (check-true "the deliver function for a Box-returning handler frees the reply"
                  (regexp-match? #rx"define internal void @Counter__on__MakeBox__deliver[^}]*call void @bedrock_free"
                                 ll-txt))

      (printf "\n=== 2. Deadlocks abort natively and trap in the simulator ===\n")
      (for ([c (in-list deadlock-cases)])
        (define name (car c))
        (define kind (cadr c))
        (define-values (ok? out err) (run-native (symbol->string name)))
        (check-true (format "native ~a aborts with an actor deadlock instead of re-entering" name)
                    (and (not ok?) (regexp-match? #rx"actor deadlock" err) (string=? (string-trim out) ""))
                    (format "(ok=~a out=~v err=~v)" ok? out err))
        (define f (dynamic-require src name))
        (check-equal (format "simulator ~a traps ~a" name kind) (run-in-sim f '()) (list 'trap kind))
        (define interp-msg
          (with-handlers ([exn:fail? exn-message])
            (core-interp-prog core-prog name '())
            #f))
        (check-true (format "Core IR interpreter ~a stops with an actor deadlock" name)
                    (and interp-msg (regexp-match? #rx"actor deadlock" interp-msg))
                    (format "(got ~v)" interp-msg)))

      (printf "\n=== 3. Actors stay on their spawning thread ===\n")
      (let-values ([(ok? out err) (run-native "same_thread")])
        (check-true "ask! from the spawning thread works" (and ok? (string=? (string-trim out) "0"))
                    (format "(out=~v err=~v)" out err)))
      (let-values ([(ok? out err) (run-native "other_thread")])
        (check-true "ask! from another thread aborts"
                    (and (not ok?) (regexp-match? #rx"other than the one that spawned it" err))
                    (format "(ok=~a out=~v err=~v)" ok? out err)))

      (printf "\n=== 4. The same program on wasm32 ===\n")
      (define node-exe (find-executable-path "node"))
      (cond
        [(not (and node-exe (find-executable-path "wasm-ld")))
         (printf "  [SKIP] wasm32 run needs node and wasm-ld\n")]
        [else
         (define wasm (build-path tmp "actors_native.wasm"))
         (build-bedrock-program src #:output wasm #:target "wasm32")
         (define calls
           (string-append
            "["
            (string-join
             (for/list ([c (in-list value-cases)])
               (format "[\"~a\",[~a]]" (car c)
                       (string-join (map (lambda (a) (format "\"~a\"" a)) (cadr c)) ",")))
             ",")
            "]"))
         (define-values (ok? out err) (run-cmd-out (path->string node-exe) (path->string call-exports-mjs)
                                                   (path->string wasm) calls))
         (define lines (take (string-split out "\n") (min (length value-cases) (length (string-split out "\n")))))
         (check-equal "wasm32 results match native and the simulator"
                      lines
                      (for/list ([c (in-list value-cases)]) (number->string (caddr c))))
         (define-values (dl-ok? _dl-out _dl-err)
           (run-cmd-out (path->string node-exe) (path->string call-exports-mjs) (path->string wasm)
                        "[[\"reenter_deadlock\",[]]]"))
         (check-true "wasm32 reenter_deadlock traps" (not dl-ok?))])

      (printf "\n=== 5. The same cases under AddressSanitizer ===\n")
      (define asan-obj (build-path tmp "actors_native_asan.o"))
      (define asan-exe (build-path tmp "harness_asan"))
      (define asan-built?
        (with-handlers ([exn:fail? (lambda (e) (printf "  (ASan build failed: ~a)\n" (exn-message e)) #f)])
          (build-bedrock-program src #:output asan-obj #:sanitize 'address #:opt-level "-O1")
          (define-values (ok? _o err)
            (run-cmd-out clang "-fsanitize=address" (path->string harness) (path->string asan-obj)
                         "-lpthread" "-o" (path->string asan-exe)))
          (unless ok? (printf "  (ASan link failed: ~a)\n" err))
          ok?))
      (check-true "ASan build of the actor program links" asan-built?)
      (when asan-built?
        (for ([c (in-list value-cases)])
          (define name (car c))
          (define-values (ok? out err)
            ;; Actors are never freed, so leak checking would report every spawn.
            (run-native (symbol->string name) #:exe asan-exe #:env '(("ASAN_OPTIONS" . "detect_leaks=0"))))
          (check-true (format "ASan clean: ~a = ~a" name (caddr c))
                      (and ok? (equal? (string-trim out) (number->string (caddr c))))
                      (format "(ok=~a err=~v)" ok? err))))

      (printf "\n=== 6. Checker rules ===\n")
      (expect-compile-error
       "ask! inside with-epoch is rejected (waiting for a reply suspends)"
       tmp "ask_epoch.rkt"
       "#lang actor
        (define-actor C [n : i64] (on (Get) -> i64 (field self n)))
        (define-actor D [c : (Actor C)]
          (on (Run) -> i64 #:effects (Suspend)
            (with-epoch (ask! (field self c) Get))))"
       "cannot perform `actor-ask!` (`Suspend`) inside `with-epoch`")
      (expect-compile-error
       "ask! in a handler without #:effects (Suspend) is rejected"
       tmp "ask_no_suspend.rkt"
       "#lang actor
        (define-actor C [n : i64] (on (Get) -> i64 (field self n)))
        (define-actor D [c : (Actor C)]
          (on (Run) -> i64 (ask! (field self c) Get)))"
       "unhandled effect `Suspend` performed in actor handler `D.Run`")
      (expect-compile-error
       "ask! in an export-c without handling Suspend is rejected"
       tmp "ask_export.rkt"
       "#lang actor
        (define-actor C [n : i64] (on (Get) -> i64 (field self n)))
        (export-c (go) -> i64 (let ([c (spawn C 1)]) (ask! c Get)))"
       "unhandled effect `Suspend` performed in export-c `go`")
      (expect-compile-error
       "a function that asks must declare Suspend, so it cannot recurse"
       tmp "ask_recursive.rkt"
       "#lang actor
        (define-actor C [n : i64] (on (Get) -> i64 (field self n)))
        (define-fn (spin [c : (Actor C)] [k : i64]) -> i64 #:effects (Suspend)
          (if (= k 0) (ask! c Get) (spin c (- k 1))))"
       "recursive call through suspending function")
      (expect-compile-error
       "reading an actor's field through a handle is rejected"
       tmp "field_read.rkt"
       "#lang actor
        (define-actor C [n : i64] (on (Get) -> i64 (field self n)))
        (export-c (peek) -> i64 (let ([c (spawn C 1)]) (field c n)))"
       "can only be used through `self`")
      (expect-compile-error
       "writing an actor's field through a handle is rejected"
       tmp "field_write.rkt"
       "#lang actor
        (define-actor C [n : i64] (on (Get) -> i64 (field self n)))
        (define-actor D [c : (Actor C)]
          (on (Poke) -> Unit (set-field! (field self c) n 5)))"
       "can only be used through `self`")
      (expect-build-error
       "a message whose handler can abort is a clear build error, not invalid LLVM IR"
       tmp "handler_abort.rkt"
       "#lang actor
        (define-effect Oops #:abort)
        (define-actor A [n : i64]
          (on (Get) -> i64 #:effects (Oops) (if (> (field self n) 0) (perform Oops) 7)))
        (export-c (go) -> i64
          (handle (let ([a (spawn A 1)]) (handle (ask! a Get) [(Oops) -1]))
                  [(Suspend) (void)]))"
       "can end in an abort effect (Oops)")

      (printf "\nNative Actors Summary: ~a passed, ~a failed\n" pass-count fail-count)
      (values pass-count fail-count))
    (lambda ()
      (delete-directory/files tmp #:must-exist? #f))))

(module+ main
  (define-values (p f) (run-actors-native-tests))
  (unless (zero? f) (exit 1)))
