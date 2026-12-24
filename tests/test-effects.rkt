#lang racket/base

;; Comprehensive Test Suite for Bedrock Effect System Hardening, Diagnostics,
;; Standard System Effects (`bedrock/std/sys`), `define-test` / `lang-maker test`,
;; and Swappable `Fs*`-Effectful SQLite CoW Pager (`sqlite/cow-pager.rkt`).

(require racket/file
         racket/format
         racket/list
         racket/match
         racket/path
         racket/port
         racket/string
         racket/system
         bedrock/ast
         bedrock/compiler/driver
         bedrock/model/runtime
         bedrock/std/sys
         bedrock/std/sys-test
         sqlite/model-shims
         sqlite/runtime/funcs)

(provide run-effects-tests)

(define repo-root (simplify-path (build-path (current-directory))))
(define racket-exe (or (find-executable-path "racket") "/opt/homebrew/bin/racket"))
(define lang-maker-exe (path->string (build-path repo-root "bin" "lang-maker")))

(define pass-count 0)
(define fail-count 0)

(define (check-true label cond-val [detail ""])
  (if cond-val
      (begin
        (set! pass-count (+ pass-count 1))
        (printf "  [PASS] ~a\n" label))
      (begin
        (set! fail-count (+ fail-count 1))
        (printf "  [FAIL] ~a~a\n" label (if (string=? detail "") "" (format " (~a)" detail))))))

(define (run-cmd-capture exe args)
  (define out (open-output-string))
  (define ok?
    (parameterize ([current-output-port out]
                   [current-error-port out])
      (apply system* exe args)))
  (values ok? (get-output-string out)))

(define (compile-temp-module code-str)
  (define tmp (make-temporary-file "effects-test-~a.rkt"))
  (dynamic-wind
    void
    (lambda ()
      (display-to-file code-str tmp #:exists 'replace)
      (run-cmd-capture racket-exe (list "-S" (path->string repo-root) (path->string tmp))))
    (lambda ()
      (delete-file tmp))))

;; ============================================================================
;; 1. Effect Checker & Lowering Soundness Fixes
;; ============================================================================

(define (test-soundness-fixes!)
  (printf "\n=== 1. Effect Checker & Lowering Soundness Fixes ===\n")

  ;; 1a. Reject calling an opaque Fn parameter inside with-epoch
  (let-values ([(ok? out)
                (compile-temp-module
                 "#lang bedrock
                  (define-fn (bad-in-epoch [f : (Fn () -> Unit)]) -> Unit
                    (with-epoch (f)))")])
    (check-true "with-epoch rejects calling opaque Fn parameter"
                (and (not ok?) (regexp-match? #rx"cannot call closure `f` inside `with-epoch`" out))
                out))

  ;; 1b. Reject forwarding an opaque Fn parameter through a helper inside with-epoch
  (let-values ([(ok? out)
                (compile-temp-module
                 "#lang bedrock
                  (define-fn (call-it [f : (Fn () -> Unit)]) -> Unit (f))
                  (define-fn (sneaky-epoch [f : (Fn () -> Unit)]) -> Unit
                    (with-epoch (call-it f)))")])
    (check-true "with-epoch rejects forwarding opaque Fn parameter"
                (and (not ok?) (regexp-match? #rx"cannot pass closure `f` inside `with-epoch`" out))
                out))

  ;; 1c. Reject calling an outer let-bound lambda inside with-epoch
  (let-values ([(ok? out)
                (compile-temp-module
                 "#lang bedrock
                  (define-fn (outer-lam-epoch) -> Unit
                    #:effects (Suspend)
                    (let ([f (lambda () (perform Suspend))])
                      (with-epoch (f))))")])
    (check-true "with-epoch rejects calling outer let-bound lambda"
                (and (not ok?) (regexp-match? #rx"cannot call closure `f` inside `with-epoch`" out))
                out))

  ;; 1d. Allow inline lambda & inner let-bound lambda inside with-epoch when non-suspending
  (let-values ([(ok? out)
                (compile-temp-module
                 "#lang bedrock
                  (define-fn (apply-i64 [x : i64] [f : (Fn ([v : i64]) -> i64)]) -> i64
                    (f x))
                  (define-fn (good-epoch [x : i64]) -> i64
                    (with-epoch
                      (let ([inc (lambda ([v : i64]) (+ v 1))])
                        (+ (inc x) (apply-i64 x (lambda ([v : i64]) (* v 2)))))))")])
    (check-true "with-epoch accepts non-suspending inline & inner let-bound lambdas" ok? out))

  ;; 1d2. Allow `#:no-suspend` Fn parameters and `define-view #:no-suspend` inside `with-epoch`
  (let-values ([(ok? out)
                (compile-temp-module
                 "#lang bedrock
                  (define-view (with-ebr-val [ap : (Ref (AtomicPtr (Shared u64)))]) -> [v : (Ref u64)]
                    #:no-suspend
                    (with-epoch
                      (let ([cur (epoch-load ap)])
                        (with-view ([x cur -> shared-deref])
                          (yield x)))))
                  (define-fn (read-ebr [ap : (Ref (AtomicPtr (Shared u64)))]) -> u64
                    (with-view ([x (with-ebr-val ap)])
                      x))
                  (define-fn (run-no-susp [f : (Fn #:no-suspend () -> u64)]) -> u64
                    (with-epoch (f)))
                  (define-fn (test-auto-drop) -> u64
                    (let* ([n : u64 42]
                           [ap (atomic-ptr-new (share n))])
                      (read-ebr ap)))")])
    (check-true "define-view #:no-suspend and (Fn #:no-suspend ...) work inside with-epoch with auto-drop" ok? out))

  ;; 1d3. Reject performing Suspend inside a `#:no-suspend` view/closure body
  (let-values ([(ok? out)
                (compile-temp-module
                 "#lang bedrock
                  (define-view (with-ebr-val [ap : (Ref (AtomicPtr (Shared u64)))]) -> [v : (Ref u64)]
                    #:no-suspend
                    (with-epoch
                      (let ([cur (epoch-load ap)])
                        (with-view ([x cur -> shared-deref])
                          (yield x)))))
                  (define-fn (bad-susp [ap : (Ref (AtomicPtr (Shared u64)))]) -> u64
                    #:effects (Suspend)
                    (with-view ([x (with-ebr-val ap)])
                      (perform Suspend)
                      x))")])
    (check-true "define-view #:no-suspend rejects Suspend inside caller body"
                (and (not ok?) (regexp-match? #rx"cannot perform `Suspend` inside `with-epoch`" out))
                out))

  ;; 1d4. Reject passing an ordinary (Fn ...) where (Fn #:no-suspend ...) is required
  (let-values ([(ok? out)
                (compile-temp-module
                 "#lang bedrock
                  (define-fn (run-ns [f : (Fn #:no-suspend () -> Unit)]) -> Unit (with-epoch (f)))
                  (define-fn (bad-pass [f : (Fn () -> Unit)]) -> Unit (run-ns f))")])
    (check-true "elaborate rejects passing ordinary Fn where (Fn #:no-suspend ...) is required"
                (and (not ok?) (regexp-match? #rx"no-suspend|expected" out))
                out))

  ;; 1e. actor-ask! is rejected inside with-epoch and #:no-suspend, and colourless by default
  (let-values ([(ok? out)
                (compile-temp-module
                 "#lang actor
                  (define-actor Worker [n : i64]
                    (on (Ping) -> i64 (field self n)))
                  (define-actor Caller [w : (Actor Worker)]
                    (on (BadAskEpoch) -> i64
                      (with-epoch (ask! (field self w) Ping))))")])
    (check-true "with-epoch statically rejects colourless actor-ask!"
                (and (not ok?) (regexp-match? #rx"actor-ask!.*with-epoch" out))
                out))

  (let-values ([(ok? out)
                (compile-temp-module
                 "#lang actor
                  (define-actor Worker [n : i64]
                    (on (Ping) -> i64 (field self n)))
                  (define-actor Caller [w : (Actor Worker)]
                    (on (ColorlessAsk) -> i64
                      (ask! (field self w) Ping)))")])
    (check-true "actor-ask! is colourless (succeeds without #:effects (Suspend))"
                ok?
                out))

  (let-values ([(ok? out)
                (compile-temp-module
                 "#lang actor
                  (define-actor Worker [n : i64]
                    (on (Ping) -> i64 (field self n)))
                  (define-actor Caller [w : (Actor Worker)]
                    (on (NoSuspAsk) -> i64
                      #:no-suspend
                      (ask! (field self w) Ping)))")])
    (check-true "actor handler #:no-suspend rejects actor-ask!"
                (and (not ok?) (regexp-match? #rx"actor-ask!.*#:no-suspend" out))
                out))

  ;; 1f. Whole-program specializer rejects #:call handler performing Suspend inside with-epoch
  (let ([tmp-dir (make-temporary-directory "eff-spec-ep-~a")])
    (dynamic-wind
      void
      (lambda ()
        (define mod-p (build-path tmp-dir "bad_ep_handler.rkt"))
        (display-to-file
         "#lang actor
          (define-effect (Ping) -> Unit #:call)
          (define-fn (epoch-caller) -> Unit
            #:effects (Ping)
            (with-epoch (perform Ping)))
          (define-actor BadActor [x : i64]
            (on (Go) -> i64
              #:effects (Suspend)
              (handle (epoch-caller)
                [(Ping) (yield)])
              (field self x)))"
         mod-p #:exists 'replace)
        (define-values (ok? out)
          (run-cmd-capture lang-maker-exe (list "check" (path->string mod-p))))
        (check-true "specializer rejects #:call handler performing Suspend dynamically inside with-epoch"
                    (and (not ok?) (regexp-match? #rx"with-epoch.*may reach Suspend" out))
                    out))
      (lambda () (delete-directory/files tmp-dir #:must-exist? #f))))

  ;; 1g. Reject user-defined #:resumable effects
  (let-values ([(ok? out)
                (compile-temp-module
                 "#lang bedrock
                  (define-effect (MyGen [x : i64]) -> i64 #:resumable)")])
    (check-true "elaborate rejects user-defined #:resumable effects"
                (and (not ok?) (regexp-match? #rx"user-defined #:resumable effect `MyGen` is not supported" out))
                out))

  ;; 1h. Reject borrowed (Ref/Mut) parameters on #:abort effects (owned payloads ARE supported!)
  (let-values ([(ok? out)
                (compile-temp-module
                 "#lang bedrock
                  (define-effect (ErrRef [code : (Ref i32)]) #:abort)")])
    (check-true "elaborate rejects borrowed Ref parameter on #:abort effect"
                (and (not ok?) (regexp-match? #rx"abort effect `ErrRef` parameter `code` must be owned" out))
                out))

  ;; 1h2. Reject SuspendWait inside with-epoch
  (let-values ([(ok? out)
                (compile-temp-module
                 "#lang bedrock
                  (define-fn (bad-wait) -> i64
                    #:effects (SuspendWait)
                    (with-epoch
                      (perform SuspendWait 42)))")])
    (check-true "effects rejects SuspendWait inside with-epoch"
                (and (not ok?) (regexp-match? #rx"cannot perform `SuspendWait` inside `with-epoch`" out))
                out))

  (let-values ([(ok? out)
                (compile-temp-module
                 "#lang bedrock
                  (define-effect (BadMut [r : (Mut i64)]) #:abort)")])
    (check-true "elaborate rejects #:abort effect with Mut payload parameter"
                (and (not ok?) (regexp-match? #rx"abort effect `BadMut` parameter `r` must be owned" out))
                out))

  ;; 1h2. with-epoch rejects Suspend inside e-let-view's view expression (static + dynamic via #:call)
  (let-values ([(ok? out)
                (compile-temp-module
                 "#lang bedrock
                  (define-fn (bad-idx) -> u64
                    #:effects (Suspend)
                    (perform Suspend)
                    0)
                  (define-fn (bad-epoch-view [s : (Ref (Slice u8 n))] [n : u64]) -> u8
                    #:requires (>= n 4)
                    #:effects (Suspend)
                    (with-epoch
                      (let-view ([sub (sub-slice s (bad-idx) 0)])
                        (trunc u8 0))))")])
    (check-true "effects rejects direct Suspend inside e-let-view view expression"
                (and (not ok?) (regexp-match? #rx"cannot call suspending function `bad-idx` \\(`Suspend`\\) inside `with-epoch`" out))
                out))

  (let ([tmp-dir (make-temporary-directory "effects-epoch-view-~a")])
    (dynamic-wind
      void
      (lambda ()
        (define mod-p (build-path tmp-dir "bad_epoch_view_call.rkt"))
        (display-to-file
         "#lang actor
          (define-effect (GetIdx) -> u64 #:call)
          (define-fn (helper [s : (Ref (Slice u8 n))] [n : u64]) -> u8
            #:requires (>= n 4)
            #:effects (GetIdx)
            (with-epoch
              (let-view ([sub (sub-slice s (bitand (perform GetIdx) 1) 0)])
                (trunc u8 0))))
          (define-actor BadViewActor [x : u8]
            (on (Go) -> u8
              #:effects (Suspend)
              (let ([a (array-make (trunc u8 1) (trunc u8 2) (trunc u8 3) (trunc u8 4))])
                (let-view ([s (array-slice a)])
                  (handle (helper s 4)
                    [(GetIdx) (begin (yield) 0)])))))"
         mod-p #:exists 'replace)
        (define-values (ok? out)
          (run-cmd-capture lang-maker-exe (list "check" (path->string mod-p))))
        (check-true "specializer rejects #:call handler performing Suspend inside e-let-view view expr in with-epoch"
                    (and (not ok?) (regexp-match? #rx"with-epoch.*may reach Suspend" out))
                    out))
      (lambda () (delete-directory/files tmp-dir #:must-exist? #f))))

  ;; 1i. Reject #:drop function declaring non-empty effects
  (let-values ([(ok? out)
                (compile-temp-module
                 "#lang bedrock
                  (define-effect (LogDrop) -> Unit #:call)
                  (define-struct Res #:layout c #:drop bad-drop [x : i64])
                  (define-fn (bad-drop [r : (Mut Res)]) -> Unit
                    #:effects (LogDrop)
                    (perform LogDrop))")])
    (check-true "effects rejects #:drop function with non-empty effect set"
                (and (not ok?) (regexp-match? #rx"#:drop function `bad-drop`.*empty effect set" out))
                out))

  ;; 1j. e-perform enforces slice-length agreement via Z3; e-handle renames slice length vars
  (let-values ([(ok? out)
                (compile-temp-module
                 "#lang bedrock
                  (require bedrock/std/sys)
                  (define-fn (bad-write [fd : i32]) -> i64
                    #:effects (FsPwrite)
                    (let ([a (array-make (trunc u8 1) (trunc u8 2))])
                      (let-view ([s (array-slice a)])
                        (perform FsPwrite fd s 99 0))))")])
    (check-true "e-perform Z3-refutes mismatched slice length argument (2 vs 99)"
                (and (not ok?) (regexp-match? #rx"slice length agreement.*FsPwrite" out))
                out))

  (let-values ([(ok? out)
                (compile-temp-module
                 "#lang bedrock
                  (require bedrock/std/sys)
                  (define-fn (renamed-handler-slice) -> u8
                    (let ([a (array-make (trunc u8 42) (trunc u8 7))])
                      (handle
                        (let-view ([s (array-slice a)])
                          (let ([_w (perform FsPwrite 1 s 2 0)])
                            (trunc u8 0)))
                        [(FsPwrite _fd b len _off)
                         (if (> len 0)
                             (zext i64 (slice-ref b 0))
                             0)])))")])
    (check-true "e-handle clause renaming dependent slice length var (`n` -> `len`) verifies in Z3" ok? out))

  ;; 1k. Colourless async suspension, opt-in #:no-suspend, #:drop, recursion, & sync/async specialization
  (let-values ([(ok? out)
                (compile-temp-module
                 "#lang actor
                  (define-fn (may-yield [x : i64]) -> i64
                    (yield)
                    (+ x (perform SuspendWait 7)))
                  (define-actor Worker [n : i64]
                    (on (Bump) -> i64
                      (let ([v (may-yield (field self n))])
                        (set-field! self n (+ v 1))
                        (field self n))))
                  (export-c (run_colorless [x : i64]) -> i64
                    (let ([w (spawn Worker x)])
                      (let ([_w (perform SuspendWait 9)])
                        (yield)
                        (ask! w Bump))))
                  (define-test colorless-test
                    (let ([w (spawn Worker 10)])
                      (= (ask! w Bump) 11)))")])
    (check-true "colourless Suspend/SuspendWait/ask! compile without #:effects or dummy handle wrappers" ok? out))

  (let-values ([(ok? out)
                (compile-temp-module
                 "#lang bedrock
                  (define-fn (helper) -> i64 (perform Suspend) 1)
                  (define-fn (bad-ns) -> i64 #:no-suspend (helper))")])
    (check-true "define-fn #:no-suspend rejects transitive colourless Suspend callee"
                (and (not ok?) (regexp-match? #rx"cannot call suspending function `helper`.*#:no-suspend" out))
                out))

  (let-values ([(ok? out)
                (compile-temp-module
                 "#lang bedrock
                  (define-fn (helper) -> i64 (perform SuspendWait 1))
                  (export-c (bad_export_ns) -> i64 #:no-suspend (helper))")])
    (check-true "export-c #:no-suspend rejects transitive colourless SuspendWait callee"
                (and (not ok?) (regexp-match? #rx"cannot call suspending function `helper`.*#:no-suspend" out))
                out))

  ;; A fiber that suspends with a lock held would block the next fiber on the
  ;; same thread that wants the lock, and with it the thread.
  (for ([body (in-list '("(let-view ([v (mutex-lock-view m)]) (fiber-park! (zext u64 (deref v))))"
                         "(let-view ([(v tok) (mutex-lock-cond-view m)]) (helper))"
                         "(mutex-with-lock m (lambda ([v : (Mut i64)]) (helper)))"))])
    (let-values ([(ok? out)
                  (compile-temp-module
                   (string-append
                    "#lang bedrock
                    (require bedrock/std/sync bedrock/std/fiber)
                    (define-fn (helper) -> i64 (perform SuspendWait 1))
                    (define-fn (bad [m : (Ref (Mutex i64))]) -> i64 " body ")
                    (export-c (bad_mutex) -> i64 (let ([m (mutex-new 3)]) (bad m)))"))])
      (check-true (string-append "suspending while holding a mutex is rejected: " body)
                  (and (not ok?) (regexp-match? #rx"epoch-pinned code may not suspend|may not suspend|no-suspend" out))
                  out)))

  (let-values ([(ok? out)
                (compile-temp-module
                 "#lang bedrock
                  (define-fn (dt-susp [x : i64]) -> i64 (perform SuspendWait 3) x)
                  (define-dispatch-table SuspOps (dt-susp))
                  (define-fn (bad-dt) -> i64 #:no-suspend (dispatch SuspOps 0 42))")])
    (check-true "define-fn #:no-suspend rejects dispatching suspending dispatch table"
                (and (not ok?) (regexp-match? #rx"cannot dispatch suspending table `SuspOps`.*#:no-suspend" out))
                out))

  (let-values ([(ok? out)
                (compile-temp-module
                 "#lang bedrock
                  (define-fn (hidden-susp) -> Unit (perform SuspendWait 5) (void))
                  (define-struct Res #:layout c #:drop drop-susp [x : i64])
                  (define-fn (drop-susp [r : (Mut Res)]) -> Unit (hidden-susp))")])
    (check-true "effects rejects #:drop function calling colourless suspending helper"
                (and (not ok?) (regexp-match? #rx"#:drop function `drop-susp`.*may not suspend" out))
                out))

  (let-values ([(ok? out)
                (compile-temp-module
                 "#lang actor
                  (define-actor C [n : i64] (on (Get) -> i64 (field self n)))
                  (define-fn (rec-ask [c : (Actor C)] [k : i64]) -> i64
                    (if (= k 0) (ask! c Get) (rec-ask c (- k 1))))")])
    (check-true "recursion through colourless actor-ask! is still rejected without #:effects (Suspend)"
                (and (not ok?) (regexp-match? #rx"recursive call through suspending function" out))
                out))

  (let-values ([(ok? out)
                (compile-temp-module
                 "#lang db/func
                  (define-sql-fn (bad-det-susp [x : i64]) -> i64 #:deterministic
                    (perform Suspend)
                    x)")])
    (check-true "db/func #:deterministic rejects unannotated Suspend via #:no-suspend"
                (and (not ok?) (regexp-match? #rx"cannot perform `Suspend` inside `#:no-suspend`" out))
                out))

  (let-values ([(ok? out)
                (compile-temp-module
                 "#lang db/func
                  (define-sql-agg bad-agg-susp #:deterministic
                    #:state ([s : i64 0])
                    #:step (st [x : i64]) (begin (let ([_w (perform SuspendWait 1)]) (void)) (set-field! st s (+ (field st s) x)))
                    #:final (st) -> i64 (field st s))")])
    (check-true "db/func define-sql-agg #:deterministic rejects unannotated SuspendWait via #:no-suspend"
                (and (not ok?) (regexp-match? #rx"cannot perform `SuspendWait` inside `#:no-suspend`" out))
                out))

  ;; 1k2. Cross-module colourless may_suspend propagation into with-epoch and #:no-suspend
  (let ([tmp-dir (make-temporary-directory "eff-xmod-susp-~a")])
    (dynamic-wind
      void
      (lambda ()
        (define helper-p (build-path tmp-dir "susp_helper.rkt"))
        (define caller-epoch-p (build-path tmp-dir "bad_epoch_xmod.rkt"))
        (define caller-ns-p (build-path tmp-dir "bad_ns_xmod.rkt"))
        (display-to-file
         "#lang bedrock
          (provide remote-wait)
          (define-fn (remote-wait [tok : u64]) -> i64
            (perform SuspendWait tok))"
         helper-p #:exists 'replace)
        (display-to-file
         "#lang bedrock
          (require \"susp_helper.rkt\")
          (export-c (bad_ep) -> i64
            (with-epoch (remote-wait 7)))"
         caller-epoch-p #:exists 'replace)
        (display-to-file
         "#lang bedrock
          (require \"susp_helper.rkt\")
          (export-c (bad_ns) -> i64 #:no-suspend
            (remote-wait 7))"
         caller-ns-p #:exists 'replace)
        (define-values (ok1? out1)
          (run-cmd-capture lang-maker-exe (list "check" (path->string caller-epoch-p))))
        (check-true "cross-module colourless SuspendWait rejected inside with-epoch"
                    (and (not ok1?) (regexp-match? #rx"cannot call suspending function `remote-wait`.*with-epoch" out1))
                    out1)
        (define-values (ok2? out2)
          (run-cmd-capture lang-maker-exe (list "check" (path->string caller-ns-p))))
        (check-true "cross-module colourless SuspendWait rejected inside #:no-suspend export-c"
                    (and (not ok2?) (regexp-match? #rx"cannot call suspending function `remote-wait`.*#:no-suspend" out2))
                    out2))
      (lambda () (delete-directory/files tmp-dir #:must-exist? #f))))

  ;; 1k3. Handler-polymorphic sync/async specialization:
  ;; ONE `#:call` function compiles BOTH in `with-epoch`/`#:no-suspend` (sync handler)
  ;; AND outside `with-epoch` (colourless suspending handler), while a suspending handler
  ;; inside `#:no-suspend` is rejected post-specialization.
  (let ([tmp-dir (make-temporary-directory "eff-poly-sync-async-~a")])
    (dynamic-wind
      void
      (lambda ()
        (define ok-p (build-path tmp-dir "poly_ok.rkt"))
        (define bad-p (build-path tmp-dir "poly_bad_ns.rkt"))
        (display-to-file
         "#lang bedrock
          (define-effect (Fetch [k : u64]) -> i64 #:call)
          (define-fn (sum-two [a : u64] [b : u64]) -> i64
            #:effects (Fetch)
            (+ (perform Fetch a) (perform Fetch b)))
          (export-c (sync_fast [x : u64]) -> i64 #:no-suspend
            (with-epoch
              (handle (sum-two x (+ x 1))
                [(Fetch k) (zext i64 k)])))
          (export-c (async_io [x : u64]) -> i64
            (handle (sum-two x (+ x 1))
              [(Fetch k) (+ (zext i64 k) (perform SuspendWait k))]))"
         ok-p #:exists 'replace)
        (display-to-file
         "#lang bedrock
          (define-effect (Fetch [k : u64]) -> i64 #:call)
          (define-fn (no-susp-fetch [x : u64]) -> i64
            #:no-suspend
            #:effects (Fetch)
            (perform Fetch x))
          (export-c (bad_ns_spec [x : u64]) -> i64
            (handle (no-susp-fetch x)
              [(Fetch k) (perform SuspendWait k)]))"
         bad-p #:exists 'replace)
        (define-values (ok1? out1)
          (run-cmd-capture lang-maker-exe (list "check" (path->string ok-p))))
        (check-true "handler-polymorphic sync (#:no-suspend + with-epoch) & async (SuspendWait) specialize cleanly"
                    ok1? out1)
        (define-values (ok2? out2)
          (run-cmd-capture lang-maker-exe (list "check" (path->string bad-p))))
        (check-true "specializer rejects suspending #:call handler supplied to #:no-suspend callee"
                    (and (not ok2?) (regexp-match? #rx"#:no-suspend.*may reach Suspend" out2))
                    out2))
      (lambda () (delete-directory/files tmp-dir #:must-exist? #f)))))

;; ============================================================================
;; 2. Actionable Unhandled-Effect Diagnostics & FFI Taint Audit Note
;; ============================================================================

(define (test-diagnostics!)
  (printf "\n=== 2. Actionable Unhandled-Effect Diagnostics ===\n")

  ;; 2a. define-fn diagnostic suggests both #:effects and (handle ...) with signature
  (let-values ([(ok? out)
                (compile-temp-module
                 "#lang bedrock
                  (require bedrock/std/sys)
                  (define-fn (f) -> i64 (perform Clock))")])
    (check-true "define-fn unhandled effect suggests #:effects and (handle ... [(Clock) <i64>])"
                (and (not ok?)
                     (regexp-match? #rx"unhandled effect `Clock` performed in `f`" out)
                     (regexp-match? #rx"fix: add `Clock` to `#:effects \\(\\.\\.\\.\\)` on `f`, or wrap in `\\(handle \\.\\.\\. \\[\\(Clock\\) <i64>\\]\\)`" out))
                out))

  ;; 2b. export-c diagnostic cites Rule 6 and suggests (handle ...)
  (let-values ([(ok? out)
                (compile-temp-module
                 "#lang bedrock
                  (define-effect BadMagic #:abort)
                  (define-fn (parse) -> i32 #:effects (BadMagic) (perform BadMagic))
                  (export-c (entry) -> i32 (parse))")])
    (check-true "export-c unhandled effect cites Rule 6 and suggests [(BadMagic) <recovery>]"
                (and (not ok?)
                     (regexp-match? #rx"Rule 6" out)
                     (regexp-match? #rx"\\[\\(BadMagic\\) <recovery>\\]" out))
                out))

  ;; 2c. define-test diagnostic suggests wrapping test body in (handle ...)
  (let-values ([(ok? out)
                (compile-temp-module
                 "#lang bedrock
                  (require bedrock/std/sys)
                  (define-test t-unhandled (= (perform Clock) 0))")])
    (check-true "define-test unhandled effect gives test-specific fix hint"
                (and (not ok?)
                     (regexp-match? #rx"define-test `t-unhandled`" out)
                     (regexp-match? #rx"fix: `define-test` must handle all effects" out)
                     (regexp-match? #rx"\\[\\(Clock\\) <i64>\\]" out))
                out))

  ;; 2d. import-c callee error identifies imported C function and audit marks FFI taint
  (let-values ([(ok? out)
                (compile-temp-module
                 "#lang bedrock
                  (require bedrock/unsafe bedrock/std/sys)
                  (import-c (c_time) -> i64 #:effects (Clock))
                  (define-fn (caller) -> i64 (c_time))")])
    (check-true "unhandled import-c effect identifies imported C function"
                (and (not ok?)
                     (regexp-match? #rx"call to imported C function `c_time`" out))
                out))

  (let ([tmp-dir (make-temporary-directory "eff-audit-taint-~a")])
    (dynamic-wind
      void
      (lambda ()
        (define mod-p (build-path tmp-dir "taint.rkt"))
        (define aud-p (build-path tmp-dir "taint.audit"))
        (define out-p (build-path tmp-dir "taint.o"))
        (display-to-file
         "#lang bedrock
          (require bedrock/unsafe bedrock/std/sys)
          (import-c (c_time) -> i64 #:effects (Clock))
          (define-fn (get-t) -> i64 #:effects (Clock) (c_time))
          (export-c (run_t) -> i64 (with-fixed-clock 0 (get-t)))"
         mod-p #:exists 'replace)
        (build-bedrock-program (path->string mod-p)
                               #:output (path->string out-p)
                               #:audit (path->string aud-p))
        (define aud-txt (file->string aud-p))
        (check-true "audit marks import-c #:effects as FFI taint not intercepted by handle"
                    (regexp-match? #rx"c_time.*effects: Clock.*not intercepted by handle" aud-txt)
                    aud-txt))
      (lambda () (delete-directory/files tmp-dir #:must-exist? #f)))))

;; ============================================================================
;; 3. Standard System Effects (`bedrock/std/sys` & `bedrock/std/sys-test`)
;; ============================================================================

(define (test-std-sys!)
  (printf "\n=== 3. Standard System Effects (`bedrock/std/sys`) ===\n")

  ;; 3a. Verify bedrock/std/sys.rkt itself has ZERO unsafe blocks / ZERO import-c
  (define-values (sys-art _arts)
    (load-module-artifacts (path->string (build-path repo-root "bedrock" "std" "sys.rkt"))))
  (check-true "bedrock/std/sys.rkt has ZERO unsafe/import-c audit entries"
              (null? (k-module-artifact-audits sys-art))
              (format "audits=~v" (k-module-artifact-audits sys-art)))

  ;; 3b. Racket-side single-function fake clock & seeded random on real sqlite/funcs.rkt!
  (parameterize ([current-c-import-impls (make-sqlite-c-imports)])
    (define u1 (call-with-fixed-clock 1700000000 (lambda () (sql-unixepoch))))
    (define u2 (call-with-fixed-clock 1234567890 (lambda () (sql-unixepoch))))
    (check-true "call-with-fixed-clock swaps Clock directly on sqlite/funcs.rkt sql-unixepoch"
                (and (br:union? u1) (eq? (br:union-tag u1) 'SqlInt)
                     (= (vector-ref (br:union-values u1) 0) 1700000000)
                     (br:union? u2) (eq? (br:union-tag u2) 'SqlInt)
                     (= (vector-ref (br:union-values u2) 0) 1234567890)))

    (define step-vals
      (call-with-step-clock 100 5
        (lambda ()
          (list (vector-ref (br:union-values (sql-unixepoch)) 0)
                (vector-ref (br:union-values (sql-unixepoch)) 0)
                (vector-ref (br:union-values (sql-unixepoch)) 0)))))
    (check-true "call-with-step-clock advances Clock deterministically (100, 105, 110)"
                (equal? step-vals '(100 105 110))
                (format "got ~v" step-vals))

    (define r1 (call-with-seeded-random 99 (lambda () (vector-ref (br:union-values (sql-random)) 0))))
    (define r2 (call-with-seeded-random 99 (lambda () (vector-ref (br:union-values (sql-random)) 0))))
    (define r3 (call-with-seeded-random 100 (lambda () (vector-ref (br:union-values (sql-random)) 0))))
    (check-true "call-with-seeded-random makes sqlite/funcs.rkt sql-random reproducible per seed"
                (and (= r1 r2) (not (= r1 r3)))
                (format "r1=~a r2=~a r3=~a" r1 r2 r3))))

;; ============================================================================
;; 4. `define-test`, `lang-maker test`, and Swappable `Fs*`-Effectful CoW Pager
;; ============================================================================

(define (test-define-test-and-pager-effects!)
  (printf "\n=== 4. `define-test`, `lang-maker test` & Native MemFile SQLite CoW Pager ===\n")

  ;; 4a. Verify sqlite/cow-pager.rkt still has ZERO unsafe blocks in its own artifact!
  (define-values (pager-art _parts)
    (load-module-artifacts (path->string (build-path repo-root "sqlite" "storage" "cow-pager.rkt"))))
  (check-true "sqlite/cow-pager.rkt has ZERO unsafe/import-c audit entries after Fs* migration"
              (null? (k-module-artifact-audits pager-art))
              (format "audits=~v" (k-module-artifact-audits pager-art)))

  (let ([tmp-dir (make-temporary-directory "eff-define-test-~a")])
    (dynamic-wind
      void
      (lambda ()
        (define mod-p (build-path tmp-dir "sys_and_pager_tests.rkt"))
        (define prod-o (build-path tmp-dir "prod.o"))
        (define prod-h (build-path tmp-dir "prod.h"))
        (define c-mem-path (path->string (build-path repo-root "sqlite" "c_mem.c")))
        (display-to-file
         "#lang bedrock

          (require bedrock/std/vec
                   bedrock/std/sys
                   bedrock/std/bytes-sugar
                   sqlite/common/bytes
                   sqlite/format/format
                   sqlite/format/cow-format
                   sqlite/storage/cow-pager
                   sqlite/runtime/funcs
                   sqlite/format/value)

          ;; Production export: verify define-test NEVER leaks into prod.o / prod.h
          (export-c (prod_add [a : i64] [b : i64]) -> i64
            (+ a b))

          ;; 1. Single-test fake clock & seeded random on real SQLite functions
          (define-test test-sql-unixepoch-fixed-clock
            (with-fixed-clock 1700000123
              (match (sql-unixepoch)
                [(SqlInt v) (= v 1700000123)]
                [_ #f])))

          (define-test test-sql-random-seeded-parity
            (let ([r1 (seeded-rng-new 777)]
                  [r2 (seeded-rng-new 777)])
              (let ([a (with-seeded-random r1
                         (match (sql-random) [(SqlInt v) v] [_ 0]))]
                    [b (with-seeded-random r2
                         (match (sql-random) [(SqlInt v) v] [_ 0]))])
                (and (= a b) (!= a 0)))))

          ;; 2. Full LMDB dual-meta CoW page-chain commit & reopen on pure-Bedrock MemFile (zero OS disk!)
          (define-test test-cow-pager-memfile-commit-and-reopen
            (let ([mf   (mem-file-new)]
                  [path (bytes-lit \"mem.db\")]
                  [v1   (bytes-lit \"alpha-catalog-v1\")]
                  [v2   (bytes-lit \"beta-catalog-v2\")])
              (with-mem-file mf
                (handle
                  (begin
                    (let ([cp (cow-pager-open-io path 4)])
                      (let ([a1 (cow-alloc-begin-io cp 1 0)])
                        (let ([pid1 (cow-pager-write-chain-io! cp a1 (COW_PT_CATALOG) 1 v1)])
                          (let ([h1 (CowMetaHdr 1 0 pid1 1 0 0 (field a1 next-pid) 2 1 1 0 (bytes-empty))])
                            (cow-pager-publish-meta-io! cp h1 #f))))
                      (let ([a2 (cow-alloc-begin-io cp 2 1)])
                        (let ([pid2 (cow-pager-write-chain-io! cp a2 (COW_PT_CATALOG) 2 v2)])
                          (let ([h2 (CowMetaHdr 2 1 pid2 2 0 0 (field a2 next-pid) 3 1 1 0 (bytes-empty))])
                            (cow-pager-publish-meta-io! cp h2 #f))))
                      (cow-pager-close-io cp))
                    (let ([cp2 (cow-pager-open-io path 4)])
                      (let ([txid   (cow-pager-txid cp2)]
                            [catpid (cow-pager-catalog-pid cp2)]
                            [cattx  (cow-pager-catalog-txid cp2)])
                        (let ([got (cow-pager-read-chain-io cp2 catpid cattx (COW_PT_CATALOG))])
                          (cow-pager-close-io cp2)
                          (and (= txid 2)
                               (and (= cattx 2)
                                    (bytes-eq got v2)))))))
                  [(DiskIO) #f]
                  [(PageDiskIO) #f]
                  [(Corrupt) #f]
                  [(SqliteFormat) #f]))))

          ;; 3. Native deterministic 12-byte torn-header crash injection & recovery on MemFile!
          (define-test test-cow-pager-memfile-torn-header-recovery
            (let ([mf   (mem-file-new)]
                  [path (bytes-lit \"crash.db\")]
                  [v1   (bytes-lit \"committed-v1\")]
                  [v2   (bytes-lit \"uncommitted-v2\")])
              (handle
                (let ([cp (with-mem-file mf
                            (let ([cp0 (cow-pager-open-io path 4)])
                              (let ([a1 (cow-alloc-begin-io cp0 1 0)])
                                (let ([pid1 (cow-pager-write-chain-io! cp0 a1 (COW_PT_CATALOG) 1 v1)])
                                  (let ([h1 (CowMetaHdr 1 0 pid1 1 0 0 (field a1 next-pid) 2 1 1 0 (bytes-empty))])
                                    (cow-pager-publish-meta-io! cp0 h1 #f))))
                              cp0))])
                  ;; Inject 12-byte torn write on the alternating meta-slot flip (write 1 of tx 2:
                  ;; write 0 = new catalog page, write 1 = alternating 4 KiB CowMetaHdr slot)!
                  (mem-file-set-partial-fail! mf 1 12)
                  (let ([crashed
                         (with-mem-file mf
                           (let ([c (handle
                                      (begin
                                        (let ([a2 (cow-alloc-begin-io cp 2 1)])
                                          (let ([pid2 (cow-pager-write-chain-io! cp a2 (COW_PT_CATALOG) 2 v2)])
                                            (let ([h2 (CowMetaHdr 2 1 pid2 2 0 0 (field a2 next-pid) 3 1 1 0 (bytes-empty))])
                                              (cow-pager-publish-meta-io! cp h2 #f))))
                                        #f)
                                      [(DiskIO) #t]
                                      [(PageDiskIO) #t])])
                             (cow-pager-close-io cp)
                             c))])
                    (mem-file-clear-faults! mf)
                    ;; Reopen and verify alternating CowMetaHdr slot recovered tx 1 cleanly!
                    (with-mem-file mf
                      (let ([cp2 (cow-pager-open-io path 4)])
                        (let ([txid   (cow-pager-txid cp2)]
                              [catpid (cow-pager-catalog-pid cp2)]
                              [cattx  (cow-pager-catalog-txid cp2)])
                          (let ([got (cow-pager-read-chain-io cp2 catpid cattx (COW_PT_CATALOG))])
                            (cow-pager-close-io cp2)
                            (and crashed
                                 (and (= txid 1)
                                      (and (= cattx 1)
                                           (bytes-eq got v1))))))))))
                [(DiskIO) #f]
                [(PageDiskIO) #f]
                [(Corrupt) #f]
                [(SqliteFormat) #f])))

          ;; 4. CoW compaction, dual-slot relocation & file truncation on MemFile!
          (define-test test-cow-pager-memfile-truncate-and-reopen
            (let ([mf      (mem-file-new)]
                  [path    (bytes-lit \"compact.db\")]
                  [val     (bytes-lit \"old-generation-payload\")]
                  [v-final (bytes-lit \"compacted-final-payload\")])
              (with-mem-file mf
                (handle
                  (let ([cp (cow-pager-open-io path 4)])
                    ;; Grow file across 5 commits (pages 2..6 => 7 * 4096 = 28672 B)
                    (for-index ([i 5])
                      (let ([txid (+ i 1)])
                        (let ([a (cow-alloc-begin-io cp txid i)])
                          (let ([pid (cow-pager-write-chain-io! cp a (COW_PT_CATALOG) txid val)])
                            (let ([h (CowMetaHdr txid i pid txid 0 0 (field a next-pid) (+ txid 1) 1 1 0 (bytes-empty))])
                              (cow-pager-publish-meta-io! cp h #f))))))
                    (let ([size-before (perform FsSize 1)]
                          [a-compact (cow-alloc-sequential 2 7)])
                      ;; Relocate live catalog to pid 2 and publish BOTH alternating meta slots
                      (let ([new-pid (cow-pager-write-chain-io! cp a-compact (COW_PT_CATALOG) 6 v-final)])
                        (let ([h6 (CowMetaHdr 6 5 new-pid 6 0 0 3 10 1 1 0 (bytes-empty))]
                              [h7 (CowMetaHdr 7 6 new-pid 6 0 0 3 10 1 1 0 (bytes-empty))])
                          (cow-pager-publish-meta-io! cp h6 #f)
                          (cow-pager-publish-meta-io! cp h7 #f)
                          (cow-pager-truncate-and-sync-io! cp 3)
                          (let ([size-after (perform FsSize 1)])
                            (cow-pager-close-io cp)
                            (let ([cp2 (cow-pager-open-io path 4)])
                              (let ([txid   (cow-pager-txid cp2)]
                                    [catpid (cow-pager-catalog-pid cp2)]
                                    [cattx  (cow-pager-catalog-txid cp2)])
                                (let ([got (cow-pager-read-chain-io cp2 catpid cattx (COW_PT_CATALOG))])
                                  (cow-pager-close-io cp2)
                                  (and (< size-after size-before)
                                       (and (= size-after 12288)
                                            (and (= txid 7)
                                                 (and (= catpid 2)
                                                      (bytes-eq got v-final)))))))))))))
                  [(DiskIO) #f]
                  [(PageDiskIO) #f]
                  [(Corrupt) #f]
                  [(SqliteFormat) #f]))))

          ;; 4b. Standard SQLite 3 file header on MemFile triggers SqliteFormat (not Corrupt)
          (define-test test-cow-pager-memfile-rejects-sqlite-format
            (let ([mf   (mem-file-new)]
                  [path (bytes-lit \"legacy.sqlite\")]
                  [hdr  (bytes-lit \"SQLite format 3\")])
              (bytes-push! hdr 0)
              (with-mem-file mf
                (let ([fd : i32
                          (bytes-with-slice
                            path
                            (lambda ([ps : (Ref (Slice u8 plen))] [plen : u64])
                              (perform FsOpen ps plen)))])
                  (let ([_w : i64
                            (bytes-with-slice
                              hdr
                              (lambda ([s : (Ref (Slice u8 slen))] [slen : u64])
                                (perform FsPwrite fd s slen 0)))])
                    (let ([_c (perform FsClose fd)])
                      (void))))
                (handle
                  (let ([cp (cow-pager-open-io path 4)])
                    (cow-pager-close-io cp)
                    #f)
                  [(DiskIO) #f]
                  [(Corrupt) #f]
                  [(SqliteFormat) #t]))))

          ;; 5. Regression: nested same-name abort handle + Rule 4 through helper calls!
          (define-effect Boom #:abort)
          (define-effect (Ping) -> i64 #:call)

          (define-fn (helper-boom) -> i64
            #:effects (Boom)
            (perform Boom))

          (define-fn (call-ping-catching-own-boom) -> i64
            #:effects (Ping)
            (handle
              (perform Ping)
              [(Boom) 111]))

          (define-test test-nested-abort-and-rule4-through-helpers
            ;; Inner handle must catch helper-boom (returns 10), while outer handle
            ;; catches Ping handler's Boom bypassing inner handle (Rule 4 -> returns 222)!
            (let ([nested (handle
                            (handle (helper-boom) [(Boom) 10])
                            [(Boom) 20])]
                  [rule4  (handle
                            (handle (call-ping-catching-own-boom)
                              [(Ping) (helper-boom)])
                            [(Boom) 222])])
              (and (= nested 10) (= rule4 222))))"
         mod-p #:exists 'replace)

        ;; 4b. Production build omits define-test completely from C header and symbols
        (build-bedrock-program (path->string mod-p)
                               #:output (path->string prod-o)
                               #:emit-h (path->string prod-h))
        (define h-txt (file->string prod-h))
        (check-true "production build includes prod_add and omits all define-test symbols from header"
                    (and (regexp-match? #rx"prod_add" h-txt)
                         (not (regexp-match? #rx"__bedrock_test_" h-txt)))
                    h-txt)

        ;; 4c. Run all define-test entries in Racket Model AND Native ARM64 (--checked --sanitize=address)!
        (define res
          (parameterize ([current-c-import-impls (make-sqlite-c-imports)])
            (run-bedrock-tests (path->string mod-p)
                               #:mode 'both
                               #:checked? #t
                               #:sanitize 'address
                               #:extra-c (list c-mem-path)
                               #:quiet? #t)))
        (check-true "define-test runner executed all 7 tests in Racket model (7/7 pass)"
                    (and (= (hash-ref res 'test-count) 7)
                         (= (hash-ref res 'model-passed) 7)
                         (= (hash-ref res 'model-failed) 0))
                    (format "~v" (hash-ref res 'model-results)))
        (check-true "define-test runner executed all 7 tests natively with --checked + ASan (7/7 pass)"
                    (and (= (hash-ref res 'native-passed) 7)
                         (= (hash-ref res 'native-failed) 0))
                    (format "~v" (hash-ref res 'native-results)))

        ;; 4d. Verify CLI `lang-maker test --filter` works end-to-end
        (define-values (cli-ok? cli-out)
          (run-cmd-capture lang-maker-exe
                           (list "test" (path->string mod-p)
                                 "--mode" "native"
                                 "--filter" "torn-header"
                                 "--extra-c" c-mem-path)))
        (check-true "CLI `lang-maker test --mode native --filter torn-header` passes"
                    (and cli-ok?
                         (regexp-match? #rx"\\[PASS\\] \\(native\\) test-cow-pager-memfile-torn-header-recovery" cli-out)
                         (regexp-match? #rx"Tests: 1 passed, 0 failed \\(1 defined\\)" cli-out))
                    cli-out)

        ;; 4e. Verify failing define-test is properly reported as failure in both model and native
        (define fail-p (build-path tmp-dir "failing_test.rkt"))
        (display-to-file
         "#lang bedrock
          (require bedrock/std/sys)
          (define-test t-ok (with-fixed-clock 10 (= (perform Clock) 10)))
          (define-test t-fail (with-fixed-clock 10 (= (perform Clock) 99)))"
         fail-p #:exists 'replace)
        (define fres (run-bedrock-tests (path->string fail-p) #:mode 'both #:quiet? #t))
        (check-true "failing define-test reports 1 pass, 1 fail in both model and native"
                    (and (= (hash-ref fres 'model-passed) 1)
                         (= (hash-ref fres 'model-failed) 1)
                         (= (hash-ref fres 'native-passed) 1)
                         (= (hash-ref fres 'native-failed) 1))
                    (format "~v" fres)))
      (lambda () (delete-directory/files tmp-dir #:must-exist? #f)))))

(define (test-payload-aborts-and-fibers!)
  (printf "\n--- 5. Payload #:abort Effects, SuspendWait Fibers & MemObjectStore ---\n")
  (define tmp-dir (make-temporary-file "bedrock_payload_fiber_~a" 'directory))
  (dynamic-wind
    void
    (lambda ()
      ;; 5a. Payload #:abort (scalars, multi-field, owned #:drop struct, #:call Rule 4 retag) + MemObjectStore
      (define mod-p (build-path tmp-dir "payload_abort_and_obj.rkt"))
      (display-to-file
       #<<RKT
#lang bedrock
(require bedrock/std/sys bedrock/std/vec)

(define-effect (PageFault [req-id : u64] [pid : u64] [txid : u64]) #:abort)
(define-effect (LoadNode [pid : u64]) -> u64 #:call)

(define-struct DropRec #:layout c #:drop drop-rec-free
  [val : u64]
  [buf : (Vec u64)])

(define-fn (drop-rec-free [r : (Mut DropRec)]) -> Unit
  (set-field! r buf (vec-new #:types (u64))))

(define-effect (FailOwned [rec : DropRec]) #:abort)

(define-fn (deep-load [pid : u64] [depth : u64]) -> u64
  #:effects (LoadNode)
  (if (= depth 0)
      (perform LoadNode pid)
      (+ (deep-load (+ pid 1) (- depth 1)) 1)))

(define-fn (maybe-fail-owned [x : u64]) -> u64
  #:effects (FailOwned)
  (let ([v (vec-with-cap #:types (u64) 4)])
    (vec-push! v x)
    (vec-push! v (+ x 1))
    (perform FailOwned (DropRec x v))))

(define-fn (recursive-wait-sum [n : u64]) -> i64
  (if (= n 0)
      0
      (let ([v (perform SuspendWait n)])
        (+ v (recursive-wait-sum (- n 1))))))

(define-test test-payload-abort-through-call-handler
  (let ([res
         (handle
           (handle
             (deep-load 100 3)
             [(LoadNode pid)
              (if (= pid 103)
                  (perform PageFault 777 pid 99)
                  (+ pid 1))])
           [(PageFault req pid tx)
            (+ (+ req pid) tx)])])
    (= res (+ (+ 777 103) 99))))

(define-test test-payload-abort-owned-struct-no-leak
  (let ([res
         (handle
           (maybe-fail-owned 42)
           [(FailOwned r)
            (let ([v (field r val)]
                  [n (let-view ([b (field r buf)]) (vec-len b))])
              (+ v n))])])
    (= res 44)))

(define-test test-recursive-suspend-wait-root
  (= (recursive-wait-sum 5) 0))

(define-test test-mem-object-store-cas-and-range
  (let ([os (mem-obj-store-new)])
    (let ([ok
           (with-mem-object-store os
             (let ([k-head (array-make (trunc u8 104) (trunc u8 101) (trunc u8 97) (trunc u8 100))]
                   [k-seg  (array-make (trunc u8 115) (trunc u8 49))]
                   [d1     (array-make (trunc u8 10) (trunc u8 20) (trunc u8 30) (trunc u8 40) (trunc u8 50))]
                   [d2     (array-make (trunc u8 99) (trunc u8 88))]
                   [empty  (array-make (trunc u8 0))]
                   [et1    (array-repeat (trunc u8 0) 32)]
                   [et2    (array-repeat (trunc u8 0) 32)]
                   [out1   (array-repeat (trunc u8 0) 16)]
                   [out2   (array-repeat (trunc u8 0) 16)])
               (var ([etag-len : u64 0])
                 (let-view ([kh (array-slice k-head)]
                            [ks (array-slice k-seg)]
                            [sd1 (array-slice d1)]
                            [sd2 (array-slice d2)])
                   (let ([p0 (perform ObjPut ks 2 sd1 5)])
                     (let-view #:mut ([out1-sl (array-slice out1)]
                                      [out2-sl (array-slice out2)])
                       (let ([r0 (perform ObjGetRange ks 2 1 3 out1-sl 16)])
                         (let ([c1 (with-view ([emp empty -> array-slice (sub-slice 0 0)])
                                     (let-view #:mut ([et1-sl (array-slice et1)])
                                       (perform ObjCasPut kh 4 emp 0 sd1 5 et1-sl 32)))])
                           ;; Duplicate If-None-Match:* must return -2 (412 conflict)
                           (let ([c-dup (with-view ([emp empty -> array-slice (sub-slice 0 0)])
                                          (let-view #:mut ([et2-sl (array-slice et2)])
                                            (perform ObjCasPut kh 4 emp 0 sd2 2 et2-sl 32)))])
                             ;; Matching If-Match with et1 succeeds
                             (let ([c2 (if (and (> c1 0) (<= (zext u64 c1) 32))
                                           (let ([e1n (zext u64 c1)])
                                             (with-view ([e1-sub et1 -> array-slice (sub-slice 0 e1n)])
                                               (let-view #:mut ([et2-sl (array-slice et2)])
                                                 (perform ObjCasPut kh 4 e1-sub e1n sd2 2 et2-sl 32))))
                                           -1)])
                               ;; GetHead reads d2 into out2-sl
                               (let ([gh (let-view #:mut ([e-out (array-slice et1)])
                                           (perform ObjGetHead kh 4 out2-sl 16 e-out 32 etag-len))])
                                 (and (= p0 0)
                                      (= r0 3)
                                      (= (slice-ref out1-sl 0) 20)
                                      (= (slice-ref out1-sl 1) 30)
                                      (= (slice-ref out1-sl 2) 40)
                                      (> c1 0)
                                      (= c-dup -2)
                                      (> c2 0)
                                      (= gh 2)
                                      (= (slice-ref out2-sl 0) 99)
                                      (= (slice-ref out2-sl 1) 88)))))))))))))])
      (and ok (= (mem-obj-store-cas-conflicts os) 1)))))

(export-c (fiber_recursive_sum [n : u64]) -> i64
  (recursive-wait-sum n))
RKT
       mod-p #:exists 'replace)
      (define res (run-bedrock-tests (path->string mod-p) #:mode 'both #:checked? #t #:sanitize 'address #:quiet? #t))
      (check-true "payload #:abort + SuspendWait + MemObjectStore model tests pass (4/4)"
                  (and (= (hash-ref res 'model-passed) 4) (= (hash-ref res 'model-failed) 0))
                  (format "~v" (hash-ref res 'model-results)))
      (check-true "payload #:abort + SuspendWait + MemObjectStore native ASan tests pass (4/4)"
                  (and (= (hash-ref res 'native-passed) 4) (= (hash-ref res 'native-failed) 0))
                  (format "~v" (hash-ref res 'native-results)))

      ;; 5b. Verify real interleaved stackful fibers on native C harness (plain + ASan + TSan)
      (define obj-p (build-path tmp-dir "fiber_mod.o"))
      (define-values (b-ok? b-out)
        (run-cmd-capture lang-maker-exe (list "build" (path->string mod-p) "-o" (path->string obj-p))))
      (check-true "compile module using SuspendWait to native object" b-ok? b-out)
      (when b-ok?
        (define drv-c (build-path tmp-dir "fiber_drv.c"))
        (define drv-bin (build-path tmp-dir "fiber_drv"))
        (display-to-file
         #<<C
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

extern int64_t fiber_recursive_sum(uint64_t n);
extern void *bedrock_fiber_create(void (*fn)(void *), void *arg, uint64_t stack_bytes);
extern int32_t bedrock_fiber_resume(void *f, int64_t resume_val, uint64_t *out_tok);
extern void bedrock_fiber_destroy(void *f);

typedef struct { uint64_t n; int64_t out; } Task;
static void run_task(void *p) {
    Task *t = (Task *)p;
    t->out = fiber_recursive_sum(t->n);
}

int main(void) {
    Task t1 = { 4, 0 }, t2 = { 3, 0 };
    void *f1 = bedrock_fiber_create(run_task, &t1, 65536);
    void *f2 = bedrock_fiber_create(run_task, &t2, 65536);
    int alive1 = 1, alive2 = 1;
    uint64_t tok1 = 0, tok2 = 0;
    int64_t val1 = 0, val2 = 0;
    int steps = 0;
    while (alive1 || alive2) {
        if (alive1) {
            alive1 = bedrock_fiber_resume(f1, val1, &tok1);
            if (alive1) val1 = (int64_t)(tok1 * 10);
        }
        if (alive2) {
            alive2 = bedrock_fiber_resume(f2, val2, &tok2);
            if (alive2) val2 = (int64_t)(tok2 * 100);
        }
        if (++steps > 20) return 2;
    }
    bedrock_fiber_destroy(f1);
    bedrock_fiber_destroy(f2);
    /* t1: (4+3+2+1)*10 = 100; t2: (3+2+1)*100 = 600 */
    if (t1.out != 100 || t2.out != 600) {
        fprintf(stderr, "unexpected fiber outputs: %lld %lld\n", (long long)t1.out, (long long)t2.out);
        return 1;
    }
    return 0;
}
C
         drv-c #:exists 'replace)
        (define clang-exe (path->string (or (find-executable-path "clang") (string->path "/usr/bin/clang"))))
        (define-values (cc-ok? cc-out)
          (run-cmd-capture clang-exe (list "-O2" (path->string drv-c) (path->string obj-p) "-lpthread" "-o" (path->string drv-bin))))
        (check-true "link native stackful fiber driver" cc-ok? cc-out)
        (when cc-ok?
          (define-values (run-ok? run-out) (run-cmd-capture (path->string drv-bin) '()))
          (check-true "interleaved native stackful fibers produce exact recursive SuspendWait sums (100, 600)"
                      run-ok? run-out))
        ;; Also verify ASan and TSan fiber switching!
        (for ([san (in-list '(("address" . "ASan") ("thread" . "TSan")))])
          (define sobj (build-path tmp-dir (format "fiber_mod_~a.o" (car san))))
          (define sbin (build-path tmp-dir (format "fiber_drv_~a" (car san))))
          (define-values (sb-ok? sb-out)
            (run-cmd-capture lang-maker-exe (list "build" (path->string mod-p) "--sanitize" (car san) "-o" (path->string sobj))))
          (define-values (scc-ok? scc-out)
            (if sb-ok?
                (run-cmd-capture clang-exe (list "-O2" (format "-fsanitize=~a" (car san))
                                                 (path->string drv-c) (path->string sobj) "-lpthread" "-o" (path->string sbin)))
                (values #f sb-out)))
          (define-values (srun-ok? srun-out)
            (if scc-ok? (run-cmd-capture (path->string sbin) '()) (values #f scc-out)))
          (check-true (format "interleaved stackful fibers clean under ~a" (cdr san))
                      srun-ok? srun-out))))
    (lambda () (delete-directory/files tmp-dir #:must-exist? #f))))

;; ============================================================================
;; 6. Abort Effects with Payloads & Generic handle (Model + Core IR + Native ASan)
;; ============================================================================

(define (test-abort-payloads!)
  (printf "\n=== 6. Abort Effects with Payloads & Generic handle ===\n")
  (define tmp-dir (make-temporary-directory "effects-payload-~a"))
  (dynamic-wind
    void
    (lambda ()
      ;; 5a. Cross-module abort effect definition
      (define defs-p (build-path tmp-dir "err_defs.rkt"))
      (display-to-file
       "#lang bedrock
        (provide ErrAt ErrPair ParseErr raise-err-at)
        (define-struct ParseErr #:layout c
          [code : i32]
          [at   : u64])
        (define-effect (ErrAt [at : u64]) #:abort)
        (define-effect (ErrPair [code : i32] [at : u64]) #:abort)
        (define-fn (raise-err-at [x : u64]) -> u64
          #:effects (ErrAt)
          (if (> x 10)
              (perform ErrAt (+ x 100))
              (+ x 1)))"
       defs-p #:exists 'replace)

      ;; 5b. Main test module covering local/escaping/multi/struct/resource/closure/generic/cross-module
      (define main-p (build-path tmp-dir "payload_tests.rkt"))
      (display-to-file
       "#lang bedrock
        (require \"err_defs.rkt\"
                 bedrock/unsafe
                 bedrock/std/vec)

        (define-effect PlainErr #:abort)
        (define-effect (StructErr [e : ParseErr]) #:abort)
        (define-effect (Ping) -> i64 #:call)

        ;; Resource with deterministic drop counter via raw Ptr cell
        (define-struct Tracked #:layout c #:drop tracked-drop
          [id : i64]
          [drops : (Ptr i64)])

        (define-fn (tracked-drop [t : (Mut Tracked)]) -> Unit
          (unsafe
            (let ([p (field t drops)])
              (ptr-write! p (+ (ptr-read p) 1)))))

        (define-effect (ResErr [tok : Tracked] [code : i64]) #:abort)

        ;; Escaping single-abort with scalar payload
        (define-fn (check-pos [n : u64]) -> u64
          #:effects (ErrAt)
          (if (= n 0)
              (perform ErrAt 42)
              (+ n 5)))

        ;; Escaping multi-abort (mixed payload-bearing + payload-less -> i32 tag)
        (define-fn (multi-step [kind : i32] [pos : u64]) -> i64
          #:effects (PlainErr ErrAt ErrPair StructErr)
          (if (= kind 0)
              (perform PlainErr)
              (if (= kind 1)
                  (perform ErrAt pos)
                  (if (= kind 2)
                      (perform ErrPair 77 pos)
                      (if (= kind 3)
                          (perform StructErr (ParseErr 99 pos))
                          (zext i64 pos))))))

        ;; Escaping resource payload + local drop of another resource during unwind
        (define-fn (fail-with-res [cnt : (Ptr i64)] [id : i64]) -> i64
          #:effects (ResErr)
          (let ([local-t (Tracked 999 cnt)]
                [payload-t (Tracked id cnt)])
            (perform ResErr payload-t 55)))

        ;; Generic function with internal handle & payload-bearing abort
        (define-fn (run-generic-handle #:forall (T) [x : T] [n : u64] [f : (Fn ([v : T] [k : u64]) -> u64)]) -> u64
          (handle (f x (check-pos n))
            [(ErrAt at) (+ at 1000)]))

        ;; Closure-taking function with inner handler catching its own abort while
        ;; outer closure's payload-bearing abort escapes to caller's handler (Rule 4 + Rule 5)
        (define-fn (apply-with-inner [f : (Fn ([x : u64]) -> u64)] [x : u64]) -> u64
          (handle
            (if (= x 999)
                (perform ErrAt 1)
                (f x))
            [(ErrAt at) (+ at 10)]))

        ;; Exported entrypoints for Core IR interpreter verification
        (export-c (core_scalar [x : u64]) -> u64
          (handle (check-pos x)
            [(ErrAt at) (+ at 100)]))

        (export-c (core_multi [kind : i32] [pos : u64]) -> i64
          (handle (multi-step kind pos)
            [(PlainErr) -1]
            [(ErrAt at) (zext i64 (+ at 10))]
            [(ErrPair c at) (+ (sext i64 c) (zext i64 at))]
            [(StructErr e) (+ (sext i64 (field e code)) (zext i64 (field e at)))]))

        ;; Test 1: local & escaping scalar abort payload
        (define-test test-scalar-payload
          (let ([local-hit : u64 (handle
                                   (begin (perform ErrAt 17) 0)
                                   [(ErrAt at) (+ at 3)])]
                [esc-hit   (handle (check-pos 0)
                             [(ErrAt at) (+ at 100)])]
                [esc-ok    (handle (check-pos 5)
                             [(ErrAt at) (+ at 100)])])
            (and (= local-hit 20) (= esc-hit 142) (= esc-ok 10))))

        ;; Test 2: multi-abort handler (PlainErr, ErrAt, ErrPair, StructErr)
        (define-test test-multi-and-struct-payload
          (let ([r0 (handle (multi-step 0 5)
                      [(PlainErr) -1]
                      [(ErrAt at) (zext i64 at)]
                      [(ErrPair c at) (+ (sext i64 c) (zext i64 at))]
                      [(StructErr e) (+ (sext i64 (field e code)) (zext i64 (field e at)))])]
                [r1 (handle (multi-step 1 33)
                      [(PlainErr) -1]
                      [(ErrAt at) (zext i64 at)]
                      [(ErrPair c at) (+ (sext i64 c) (zext i64 at))]
                      [(StructErr e) (+ (sext i64 (field e code)) (zext i64 (field e at)))])]
                [r2 (handle (multi-step 2 23)
                      [(PlainErr) -1]
                      [(ErrAt at) (zext i64 at)]
                      [(ErrPair c at) (+ (sext i64 c) (zext i64 at))]
                      [(StructErr e) (+ (sext i64 (field e code)) (zext i64 (field e at)))])]
                [r3 (handle (multi-step 3 11)
                      [(PlainErr) -1]
                      [(ErrAt at) (zext i64 at)]
                      [(ErrPair c at) (+ (sext i64 c) (zext i64 at))]
                      [(StructErr e) (+ (sext i64 (field e code)) (zext i64 (field e at)))])]
                [r4 (handle (multi-step 4 88)
                      [(PlainErr) -1]
                      [(ErrAt at) (zext i64 at)]
                      [(ErrPair c at) (+ (sext i64 c) (zext i64 at))]
                      [(StructErr e) (+ (sext i64 (field e code)) (zext i64 (field e at)))])])
            (and (= r0 -1) (= r1 33) (= r2 100) (= r3 110) (= r4 88))))

        ;; Test 3: owned-resource payload — auto-drop at clause exit, move-out, and re-abort
        (define-test test-resource-payload-drops
          (let ([drops (array-make 0)])
            (let-view #:mut ([dp (array-slice drops)])
              (let ([p (unsafe (slice-as-ptr dp))])
                ;; (a) Clause reads payload field and lets payload auto-drop at clause end:
                ;;     local-t drops on unwind (+1), payload-t drops at handler exit (+1) -> total 2
                (let ([v1 (handle (fail-with-res p 123)
                            [(ResErr tok code) (+ (field tok id) code)])]
                      [d1 (unsafe (ptr-read p))])
                  ;; (b) Clause moves payload into outer handler via re-abort:
                  ;;     local-t drops on inner unwind (+1), payload-t moves into re-abort without double-drop,
                  ;;     outer handler inspects & drops payload-t (+1) -> delta 2, total 4
                  (let ([v2 (handle
                              (handle (fail-with-res p 456)
                                [(ResErr tok code) (perform ResErr tok (+ code 1))])
                              [(ResErr tok code) (+ (field tok id) code)])]
                        [d2 (unsafe (ptr-read p))])
                    (and (= v1 178) (= d1 2) (= v2 512) (= d2 4))))))))

        ;; Test 4: cross-module payload-bearing abort
        (define-test test-cross-module-payload
          (let ([a (handle (raise-err-at 20)
                     [(ErrAt at) (+ at 5)])]
                [b (handle (raise-err-at 3)
                     [(ErrAt at) (+ at 5)])])
            (and (= a 125) (= b 4))))

        ;; Test 5: generic handle + closure lexical scoping with payload retagging
        (define-test test-generic-and-closure-payload
          (let* ([ten : u64 10]
                [g1 (run-generic-handle ten 0 (lambda ([v : u64] [k : u64]) (+ v k)))]
                [g2 (run-generic-handle ten 7 (lambda ([v : u64] [k : u64]) (+ v k)))]
                ;; Rule 5: outer closure's ErrAt(555) bypasses apply-with-inner's inner handler!
                [c1 (handle
                      (apply-with-inner (lambda ([x : u64]) (perform ErrAt (+ x 500))) 55)
                      [(ErrAt at) (+ at 2000)])]
                ;; apply-with-inner's OWN ErrAt(1) is caught by its inner handler -> 11
                [c2 (handle
                      (apply-with-inner (lambda ([x : u64]) x) 999)
                      [(ErrAt at) (+ at 2000)])]
                ;; Rule 4: #:call handler performing payload-bearing abort escapes to outer handler
                [c3 : u64 (handle
                            (handle
                              (handle (begin (ignore (perform Ping)) 0)
                                [(ErrAt at) (+ at 1)])
                              [(Ping) (perform ErrAt 77)])
                            [(ErrAt at) (+ at 300)])])
            (and (= g1 1042) (= g2 22) (= c1 2555) (= c2 11) (= c3 377))))"
       main-p #:exists 'replace)

      ;; Run all 5 define-test cases in Racket Model AND Native ARM64 (--checked + ASan)!
      (define res
        (run-bedrock-tests (path->string main-p)
                           #:mode 'both
                           #:checked? #t
                           #:sanitize 'address
                           #:quiet? #t))
      (check-true "abort payload tests pass in Racket model (5/5)"
                  (and (= (hash-ref res 'test-count) 5)
                       (= (hash-ref res 'model-passed) 5)
                       (= (hash-ref res 'model-failed) 0))
                  (format "~v" (hash-ref res 'model-results)))
      (check-true "abort payload tests pass natively with --checked + ASan (5/5)"
                  (and (= (hash-ref res 'native-passed) 5)
                       (= (hash-ref res 'native-failed) 0))
                  (format "~v" (hash-ref res 'native-results)))

      ;; Also verify Core IR interpreter directly on core_scalar & core_multi!
      (define-values (root-art arts) (load-module-artifacts (path->string main-p)))
      (define-values (sp _audits _solver) (specialize-program root-art arts))
      (define cp (lower-to-core-ir sp #:checked? #t))
      (define (run-core fn args)
        (define-values (res _mem) (core-interp-prog cp fn args))
        (car res))
      (check-true "Core IR interp core_scalar(0) == 142"
                  (= (run-core 'core_scalar '(0)) 142))
      (check-true "Core IR interp core_scalar(5) == 10"
                  (= (run-core 'core_scalar '(5)) 10))
      (check-true "Core IR interp core_multi(0, 5) == -1"
                  (= (core-val->signed 64 (run-core 'core_multi '(0 5))) -1))
      (check-true "Core IR interp core_multi(1, 33) == 43"
                  (= (run-core 'core_multi '(1 33)) 43))
      (check-true "Core IR interp core_multi(2, 23) == 100"
                  (= (run-core 'core_multi '(2 23)) 100))
      (check-true "Core IR interp core_multi(3, 11) == 110"
                  (= (run-core 'core_multi '(3 11)) 110)))
    (lambda () (delete-directory/files tmp-dir #:must-exist? #f))))

(define (run-effects-tests)
  (set! pass-count 0)
  (set! fail-count 0)
  (test-soundness-fixes!)
  (test-diagnostics!)
  (test-std-sys!)
  (test-define-test-and-pager-effects!)
  (test-payload-aborts-and-fibers!)
  (test-abort-payloads!)
  (printf "\nEffects & Testing Suite Summary: ~a passed, ~a failed\n" pass-count fail-count)
  (values pass-count fail-count))

(module+ main
  (define-values (_p f) (run-effects-tests))
  (unless (zero? f)
    (exit 1)))
