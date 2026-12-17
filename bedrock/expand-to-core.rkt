#lang racket/base

;; Cached Racket Macro/DSL Pre-Pass CLI for `bedrockc`.
;;
;; Invoked ONLY on cache misses for DSL/macro files (`#lang db/*`, `#lang actor`,
;; or `#lang bedrock` modules with `define-syntax` / macro requires):
;;
;;   Single file:
;;     racket -S <repo-root> -t bedrock/expand-to-core.rkt -- <file.rkt>
;;
;;   Batched (multiple files in ONE Racket VM startup):
;;     racket -S <repo-root> -t bedrock/expand-to-core.rkt -- --batch <file1.rkt> <file2.rkt> ...
;;
;; Expands all top-level and expression-level Racket macros in each <file.rkt> and
;; prints a clean, macro-free, hygienically renamed `#lang bedrock` module to
;; stdout — WITHOUT running `check-module`, Z3, or the Racket reference model.

(require racket/path
         syntax/modread)

(define (expand-one! raw-path)
  (define canon-path (simplify-path (path->complete-path (string->path raw-path))))
  (define canon-str (path->string canon-path))
  (define mod-dir (or (path-only canon-path) (current-directory)))
  (putenv "BEDROCK_EXPAND_ONLY" canon-str)

  (define stx
    (call-with-input-file* canon-path
      (lambda (in)
        (port-count-lines! in)
        (with-module-reading-parameterization
          (lambda ()
            (read-syntax canon-path in))))))

  (when (eof-object? stx)
    (eprintf "expand-to-core: empty file ~a\n" canon-str)
    (exit 1))

  (define ns (make-base-namespace))
  (parameterize ([current-namespace ns]
                 [current-load-relative-directory mod-dir])
    (void (expand stx))))

(define (main)
  (define args (vector->list (current-command-line-arguments)))
  (cond
    [(null? args)
     (eprintf "usage: racket -S <repo> -t bedrock/expand-to-core.rkt -- [--batch] <file.rkt> ...\n")
     (exit 2)]
    [(string=? (car args) "--batch")
     (for ([raw-path (in-list (cdr args))])
       (define canon-path (simplify-path (path->complete-path (string->path raw-path))))
       (define canon-str (path->string canon-path))
       (printf ";;;===BEDROCK_EXPAND_BEGIN ~a===\n" canon-str)
       (flush-output)
       (expand-one! raw-path)
       (printf "\n;;;===BEDROCK_EXPAND_END ~a===\n" canon-str)
       (flush-output))]
    [(= (length args) 1)
     (expand-one! (car args))]
    [else
     (eprintf "usage: racket -S <repo> -t bedrock/expand-to-core.rkt -- [--batch] <file.rkt> ...\n")
     (exit 2)]))

(module+ main
  (main))
