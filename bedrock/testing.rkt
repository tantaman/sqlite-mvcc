#lang racket/base

;; Named tests and check helpers shared by the test suites.
;;
;;   (require bedrock/testing)
;;   (define-test "kbtree range edges" body ...)
;;   (define-test "native stress" #:always body ...)   ; never skipped by selection
;;   (check-true label value [detail])
;;   (check-equal label actual expected)
;;
;; `define-test` registers the test under its module's source path when the
;; module is instantiated. Run them with:
;;   - bedrock/test-runner (`bin/lang-maker test`): only the tests affected by
;;     what changed since their last run, see that module;
;;   - (run-this-module-tests): every test in the module, in order, e.g. from
;;     a legacy `run-...-tests` suite entry point;
;;   - `raco test <file>` once the module has `(module+ test (test-main))`.
;;
;; Check helpers print the same [PASS]/[FAIL] lines the suites always have.
;; An exception escaping a test counts as one failed check, and the remaining
;; tests still run.

(require (for-syntax racket/base))

(provide define-test
         check-true
         check-equal
         run-this-module-tests
         test-main
         ;; for bedrock/test-runner
         (struct-out test-entry)
         (struct-out test-tally)
         module-tests
         clear-module-tests!
         run-test-entry)

(struct test-entry (module name always? thunk) #:transparent)
(struct test-tally ([pass #:mutable] [fail #:mutable]) #:transparent)

;; module source (path or symbol) -> (listof test-entry), in definition order
(define registry (make-hash))

(define (register-test! mod name always? thunk)
  (define e (test-entry mod name always? thunk))
  (define existing (hash-ref registry mod '()))
  (hash-set! registry mod
             (if (for/or ([x (in-list existing)]) (equal? (test-entry-name x) name))
                 (for/list ([x (in-list existing)])
                   (if (equal? (test-entry-name x) name) e x))
                 (append existing (list e)))))

(define (module-tests mod) (hash-ref registry mod '()))
(define (clear-module-tests! mod) (hash-remove! registry mod))

(define-syntax (define-test stx)
  (syntax-case stx ()
    [(_ name #:always body ...)
     #'(register-test! (variable-reference->module-source (#%variable-reference))
                       name #t (lambda () body ... (void)))]
    [(_ name body ...)
     #'(register-test! (variable-reference->module-source (#%variable-reference))
                       name #f (lambda () body ... (void)))]))

;; Tally of the test being run, or a fallback tally for checks made outside
;; any test (e.g. a suite that still calls its sections directly).
(define loose-tally (test-tally 0 0))
(define current-tally (make-parameter #f))

(define (tally) (or (current-tally) loose-tally))

(define (check-true label cond-val [detail ""])
  (define t (tally))
  (if cond-val
      (begin
        (set-test-tally-pass! t (add1 (test-tally-pass t)))
        (printf "  [PASS] ~a\n" label))
      (begin
        (set-test-tally-fail! t (add1 (test-tally-fail t)))
        (printf "  [FAIL] ~a~a\n" label (if (equal? detail "") "" (format " (~a)" detail)))))
  (void))

(define (check-equal label actual expected)
  (if (equal? actual expected)
      (check-true label #t)
      (check-true label #f (format "got ~v, expected ~v" actual expected))))

;; Runs one test. Returns its tally; an escaping exception adds one failure.
(define (run-test-entry e)
  (define t (test-tally 0 0))
  (parameterize ([current-tally t])
    (with-handlers ([exn:fail?
                     (lambda (ex)
                       (set-test-tally-fail! t (add1 (test-tally-fail t)))
                       (printf "  [FAIL] ~a raised: ~a\n" (test-entry-name e) (exn-message ex)))])
      ((test-entry-thunk e))))
  t)

(define (run-module-tests mod)
  (for/fold ([p 0] [f 0]) ([e (in-list (module-tests mod))])
    (define t (run-test-entry e))
    (values (+ p (test-tally-pass t)) (+ f (test-tally-fail t)))))

;; Runs every test registered by the enclosing module; returns (values pass fail).
(define-syntax (run-this-module-tests stx)
  (syntax-case stx ()
    [(_) #'(run-module-tests (variable-reference->module-source (#%variable-reference)))]))

;; For `(module+ test (test-main))` and `(module+ main (test-main))`: runs the
;; enclosing module's tests and exits non-zero on failure.
(define-syntax (test-main stx)
  (syntax-case stx ()
    [(_)
     #'(let-values ([(p f) (run-module-tests
                            (let ([src (variable-reference->module-source (#%variable-reference))])
                              ;; In a submodule the source is the enclosing file.
                              (if (pair? src) (car src) src)))])
         (printf "\n~a passed, ~a failed\n" p f)
         (unless (zero? f) (exit 1)))]))
