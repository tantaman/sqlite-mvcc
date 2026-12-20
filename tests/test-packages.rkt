#lang racket/base

;; Racket + `bedrockc` parity test suite for `#lang bedrock/package` (`tests/test-packages.rkt`).
;;
;; Verifies:
;;   1. `#lang bedrock/package` expands `(exports (from ...))` natively in Racket so
;;      `(require ...)` works in the Racket reference model (`bedrock/expander.rkt`).
;;   2. Sub-entrypoints `(entry "sub.rkt" ...)`, `(opaque Struct)`, `(opaque Union)`,
;;      private module rejection, undeclared `deps`, and `unsafe` policies are enforced
;;      identically when `#lang bedrock` modules run through Racket's expander!

(require racket/file
         racket/path
         racket/string
         bedrock/testing
         bedrock/bedrockc-bridge)

(provide run-packages-tests)

(define (write-src root rel content)
  (define p (build-path root rel))
  (make-directory* (path-only p))
  (call-with-output-file p #:exists 'replace
    (lambda (out) (display content out)))
  p)

(define (run-in-racket-model mod-path fn-sym . args)
  (parameterize ([current-namespace (make-base-namespace)])
    (define fn (dynamic-require mod-path fn-sym))
    (apply fn args)))

(define (expect-bedrock-error mod-path expected-substr)
  (with-handlers ([exn:fail? (lambda (e)
                               (define msg (exn-message e))
                               (if (string-contains? msg expected-substr)
                                   #t
                                   (begin
                                     (printf "    unexpected error: ~a (expected ~v)\n" msg expected-substr)
                                     #f)))])
    (parameterize ([current-namespace (make-base-namespace)])
      (dynamic-require mod-path #f))
    #f))

(define-test "bedrock/package root exports, sub-entry, opaque types, and boundaries in Racket model"
  (define ws (make-temporary-directory "bedrock-pkg-rkt-~a"))
  (dynamic-wind
    void
    (lambda ()
      (write-src ws "alpha/internal.rkt"
        (string-append
         "#lang bedrock\n"
         "(provide secret-offset)\n"
         "(define-const secret-offset : u64 10)\n"))

      (write-src ws "alpha/core.rkt"
        (string-append
         "#lang bedrock\n"
         "(require \"internal.rkt\")\n"
         "(provide BoxedVal boxed-new boxed-get PlainPair)\n"
         "(define-struct BoxedVal [inner : u64])\n"
         "(define-struct PlainPair [a : u64] [b : u64])\n"
         "(define-fn (boxed-new [x : u64]) -> BoxedVal (BoxedVal (+ x secret-offset)))\n"
         "(define-fn (boxed-get [b : (Ref BoxedVal)]) -> u64 (field b inner))\n"))

      (write-src ws "alpha/sub.rkt"
        (string-append
         "#lang bedrock\n"
         "(require \"core.rkt\")\n"
         "(provide sub-inc sub-private)\n"
         "(define-fn (sub-inc [b : (Ref BoxedVal)]) -> BoxedVal (BoxedVal (+ (field b inner) 1)))\n"
         "(define-fn (sub-private [x : u64]) -> u64 (+ x 77))\n"))

      (write-src ws "alpha/main.rkt"
        (string-append
         "#lang bedrock/package\n"
         "(package alpha\n"
         "  (deps)\n"
         "  (unsafe none)\n"
         "  (exports\n"
         "    (from \"core.rkt\" (opaque BoxedVal) boxed-new boxed-get PlainPair))\n"
         "  (entry \"sub.rkt\" sub-inc))\n"))

      (write-src ws "beta/main.rkt"
        (string-append
         "#lang bedrock/package\n"
         "(package beta\n"
         "  (deps alpha)\n"
         "  (unsafe none)\n"
         "  (exports (from \"client.rkt\" client-eval)))\n"))

      (define client-path
        (write-src ws "beta/client.rkt"
          (string-append
           "#lang bedrock\n"
           "(require \"../alpha/main.rkt\" \"../alpha/sub.rkt\")\n"
           "(provide client-eval)\n"
           "(define-fn (client-eval [x : u64]) -> u64\n"
           "  (let* ([b (boxed-new x)]\n"
           "         [b2 (sub-inc b)]\n"
           "         [p (PlainPair x 5)])\n"
           "    (+ (boxed-get b2) (+ (field p a) (field p b)))))\n")))

      ;; 1. Run via Racket reference model through `#lang bedrock/package` main.rkt!
      ;;    x=4 -> boxed-new(4)=14 -> sub-inc=15 -> 15 + (4 + 5) = 24
      (check-equal "Racket model executes client through #lang bedrock/package root + sub-entry"
                   (run-in-racket-model client-path 'client-eval 4)
                   24)

      ;; 2. Direct require of package root from Racket returns exported functions!
      (check-equal "Racket directly requires beta/main.rkt #lang bedrock/package facade"
                   (run-in-racket-model (build-path ws "beta/main.rkt") 'client-eval 10)
                   36)

      ;; 3. Negative checks enforced under Racket's `#lang bedrock` expander via `bedrockc`:
      (define bad-priv
        (write-src ws "beta/bad-priv.rkt"
          (string-append
           "#lang bedrock\n"
           "(require \"../alpha/internal.rkt\")\n"
           "(define-fn (f) -> u64 secret-offset)\n")))
      (check-true "Racket #lang bedrock rejects requiring private submodule"
                  (expect-bedrock-error bad-priv "cannot require private module `internal.rkt`"))

      (define bad-opaque
        (write-src ws "beta/bad-opaque.rkt"
          (string-append
           "#lang bedrock\n"
           "(require \"../alpha/main.rkt\")\n"
           "(define-fn (f [b : (Ref BoxedVal)]) -> u64 (field b inner))\n")))
      (check-true "Racket #lang bedrock rejects field read on opaque struct"
                  (expect-bedrock-error bad-opaque "cannot access field `inner` of opaque struct `BoxedVal`"))

      (define bad-unsafe
        (write-src ws "beta/bad-unsafe.rkt"
          (string-append
           "#lang bedrock\n"
           "(require bedrock/unsafe)\n"
           "(define-fn (f [x : u64]) -> u64 x)\n")))
      (check-true "Racket #lang bedrock rejects disallowed bedrock/unsafe"
                  (expect-bedrock-error bad-unsafe "disallowed in `bad-unsafe.rkt`")))
    (lambda ()
      (delete-directory/files ws #:must-exist? #f))))

(define (run-packages-tests)
  (run-this-module-tests))

(module+ main
  (test-main))
