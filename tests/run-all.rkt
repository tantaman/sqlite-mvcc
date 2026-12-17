#lang racket/base

;; Master test runner for Lang-maker.
;; Run with: racket -S . tests/run-all.rkt [name-substring ...]
;;
;; Runs every tests/test-<name>.rkt, in name order, by calling the
;; `run-<name>-tests` it provides, which returns (values passed failed).
;; A new suite needs no edit here: add tests/test-<name>.rkt with that export.
;; Arguments, if given, keep only the suites whose <name> contains one of them.

(require racket/path
         racket/runtime-path
         racket/string)

;; Flush stdout line-by-line so piped CI logs show progress immediately.
(file-stream-buffer-mode (current-output-port) 'line)

(define-runtime-path tests-dir ".")

;; These test modules take a loaded native library and a check procedure.
;; Their checks and counts belong to run-sqlite-full-tests. Include their
;; names in filtering so "decimal" and "runtime" still select that suite.
(define sqlite-full-components '("sqlite-decimal" "sqlite-runtime"))

(define (suite-name path)
  (define m (regexp-match #px"^test-(.+)\\.rkt$" (path->string (file-name-from-path path))))
  (and m (not (member (cadr m) sqlite-full-components)) (cadr m)))

(define (matches? name filters)
  (define names (if (equal? name "sqlite-full") (cons name sqlite-full-components) (list name)))
  (or (null? filters)
      (for*/or ([f (in-list filters)] [n (in-list names)]) (string-contains? n f))))

(define (suite-files)
  (sort (for/list ([p (in-list (directory-list tests-dir #:build? #t))]
                   #:when (suite-name p))
          p)
        string<?
        #:key suite-name))

(define (main filters)
  (define total-pass 0)
  (define total-fail 0)
  (define selected
    (for/list ([p (in-list (suite-files))]
               #:when (matches? (suite-name p) filters))
      p))
  (when (null? selected)
    (eprintf "run-all: no suite name contains ~a\n" (string-join filters " or "))
    (exit 1))

  (for ([p (in-list selected)])
    (define name (suite-name p))
    (define runner-sym (string->symbol (format "run-~a-tests" name)))
    (printf "\n============================================================\n")
    (printf "Running suite: ~a\n" name)
    (printf "============================================================\n")
    (define runner
      (dynamic-require p runner-sym
                       (lambda ()
                         (error 'run-all "~a does not provide `~a`" (file-name-from-path p) runner-sym))))
    (define-values (passed failed) (runner))
    (set! total-pass (+ total-pass passed))
    (set! total-fail (+ total-fail failed)))

  (printf "\n============================================================\n")
  (printf "TOTAL: ~a passed, ~a failed (~a suites)\n" total-pass total-fail (length selected))
  (printf "============================================================\n")
  (unless (zero? total-fail)
    (exit 1)))

(main (vector->list (current-command-line-arguments)))
