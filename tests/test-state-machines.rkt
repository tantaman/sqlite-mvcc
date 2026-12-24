#lang racket/base

;; State machines: a loop around a `switch` on its state (tests/fixtures/state-machines).
;;
;; Verifies:
;;   1. The interpreter and native code agree where arms branch straight to one another.
;;   2. `bedrockc` turns LLVM's DFA jump threading off. It is off by default up to LLVM 22, so
;;      this uses a clang that has it on unless told otherwise, as LLVM 23 does.

(require racket/file
         racket/port
         racket/runtime-path
         racket/string
         racket/system
         bedrock/testing)

(provide run-state-machines-tests)

(define-runtime-path repo "..")
(define flag "-enable-dfa-jump-thread")

(define (run env-vars prog . args)
  (define out (open-output-string))
  (define ok?
    (parameterize ([current-directory repo]
                   [current-environment-variables
                    (environment-variables-copy (current-environment-variables))]
                   [current-output-port out]
                   [current-error-port out])
      (for ([kv (in-list env-vars)]) (putenv (car kv) (cdr kv)))
      (apply system* prog args)))
  (values ok? (get-output-string out)))

(define (test-machines mode [env-vars '()])
  (define-values (ok? out)
    (run env-vars (build-path repo "bin" "lang-maker")
         "test" "tests/fixtures/state-machines/main.rkt" "--mode" mode "--no-cache"))
  (unless ok? (printf "~a\n" out))
  (and ok? (string-contains? out " 0 failed")))

(define-test "state machines agree in the interpreter and native code"
  (check-true "interpreted" (test-machines "interp"))
  (check-true "compiled" (test-machines "native")))

(define-test "bedrockc turns off LLVM's DFA jump threading"
  (define clang (or (getenv "CLANG") (find-executable-path "clang")))
  (define-values (known? _)
    (run '() clang "-mllvm" (string-append flag "=false") "-x" "c" "-c" "/dev/null" "-o" "/dev/null"))
  (cond
    [(not known?) (printf "  [SKIP] this clang does not have it\n")]
    [else
     (define dir (make-temporary-directory "bedrock-machines-~a"))
     (define wrapper (build-path dir "clang"))
     (dynamic-wind
      void
      (lambda ()
        (with-output-to-file wrapper
          (lambda ()
            (printf "#!/bin/sh\ncase \"$*\" in\n  *~a*) exec '~a' \"$@\" ;;\n" flag clang)
            (printf "  *) exec '~a' -mllvm ~a \"$@\" ;;\nesac\n" clang flag)))
        (file-or-directory-permissions wrapper #o755)
        (check-true "with a clang that runs it by default"
                    (test-machines "native" (list (cons "CLANG" (path->string wrapper))))))
      (lambda () (delete-directory/files dir)))]))

(define (run-state-machines-tests)
  (run-this-module-tests))

(module+ main
  (test-main))
