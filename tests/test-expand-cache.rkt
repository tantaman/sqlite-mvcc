#lang racket/base

;; Tests that expanding a module with compiled import stubs (`bedrock/expand-stub-cache.rkt`)
;; gives what expanding it without them gives, whatever changed since the stubs were written.
;;
;; Run with: racket -S . tests/run-all.rkt expand-cache

(require racket/file
         racket/list
         racket/path
         racket/port
         racket/runtime-path
         racket/string
         racket/system)

(provide run-expand-cache-tests)

(define-runtime-path repo-root "..")
(define racket-exe (or (getenv "RACKET") (find-executable-path "racket") "/opt/homebrew/bin/racket"))

;; helper.rkt runs during expansion; macros.rkt uses it; leaf.rkt exports no syntax;
;; middle.rkt re-exports macros.rkt; user.rkt is the module being expanded.
(define sources
  (hash
   "helper.rkt" "#lang racket/base\n(provide bonus)\n(define bonus 1)\n"
   "macros.rkt"
   (string-append
    "#lang bedrock\n"
    "(require (for-syntax racket/base \"helper.rkt\"))\n"
    "(provide plus)\n"
    "(define-syntax (plus stx)\n"
    "  (syntax-case stx () [(_ x) #`(+! x #,bonus)]))\n")
   "leaf.rkt"
   (string-append
    "#lang bedrock\n(provide leaf Pair)\n"
    "(define-struct Pair [a : u64] [b : u64])\n"
    "(define-fn (leaf [x : u64]) -> u64 (+! x 5))\n")
   "middle.rkt" "#lang bedrock\n(require \"macros.rkt\")\n(provide (all-from-out \"macros.rkt\"))\n"
   "above.rkt"
   (string-append
    "#lang bedrock\n(require \"leaf.rkt\" \"macros.rkt\")\n(provide above)\n"
    "(define-fn (above [x : u64]) -> u64 (plus (leaf x)))\n")
   "user.rkt"
   (string-append
    "#lang bedrock\n(require \"middle.rkt\" \"above.rkt\" \"leaf.rkt\")\n(provide user)\n"
    "(define-fn (user [x : u64]) -> u64 (plus (above (leaf x))))\n")))

(define (run-expand-cache-tests)
  (define pass-count 0)
  (define fail-count 0)
  (define (check-true desc ok? [detail ""])
    (if ok?
        (begin (set! pass-count (+ pass-count 1))
               (printf "  [PASS] ~a\n" desc))
        (begin (set! fail-count (+ fail-count 1))
               (printf "  [FAIL] ~a ~a\n" desc detail))))

  (define tmp (simplify-path (path->complete-path (make-temporary-directory "lm-xcache-~a"))))
  (define (write-mod! name src) (display-to-file src (build-path tmp name) #:exists 'truncate/replace))
  (define (edit! name from to)
    (define old (file->string (build-path tmp name)))
    (unless (string-contains? old from) (error 'edit! "~s is not in ~a" from name))
    (write-mod! name (string-replace old from to)))

  ;; -> (list exit-ok? stdout stderr)
  (define (expand cached? . names)
    (define out (open-output-string))
    (define err (open-output-string))
    (define ok?
      (parameterize ([current-output-port out]
                     [current-error-port err]
                     [current-directory repo-root]
                     [current-environment-variables
                      (environment-variables-copy (current-environment-variables))])
        (putenv "BEDROCK_EXPAND_STUB_CACHE" (if cached? "1" "0"))
        (apply system* racket-exe "-y" "-S" "." "-t" "bedrock/expand-to-core.rkt" "--"
               (append (if (= (length names) 1) null '("--batch"))
                       (for/list ([n (in-list names)]) (path->string (build-path tmp n)))))))
    ;; Racket prints the expander's own stack after the message.
    (list ok? (get-output-string out) (car (regexp-match #rx"^.*?(?=context[.][.][.]:|$)" (get-output-string err)))))

  (define stubs-dir (build-path tmp ".bedrock-expand-cache" "stubs"))
  (define (stub-bytes)
    (for/hash ([p (in-list (directory-list stubs-dir #:build? #t))])
      (values (cadr (regexp-match #rx"^(.*)_rkt_stub[.]zo$" (path->string (file-name-from-path p))))
              (file->bytes p))))
  ;; Names of the modules whose stub changed.
  (define (changed-stubs before after)
    (sort (for/list ([(k v) (in-hash after)] #:unless (equal? v (hash-ref before k #f))) k) string<?))

  ;; The cached result must match the uncached one. Checks which stubs were rebuilt.
  (define (check-edit desc rebuilt)
    (define before (stub-bytes))
    (define cached (expand #t "user.rkt"))
    (define after (stub-bytes))
    (define plain (expand #f "user.rkt"))
    (check-true (string-append desc ": same result as without stubs") (equal? cached plain)
                (format "\n--- cached ~a\n--- plain ~a" cached plain))
    (check-true (format "~a: rebuilds ~a" desc rebuilt) (equal? (changed-stubs before after) rebuilt)
                (format "(rebuilt ~a)" (changed-stubs before after)))
    cached)

  (dynamic-wind
   void
   (lambda ()
     (for ([(name src) (in-hash sources)]) (write-mod! name src))
     (define first-run (expand #t "user.rkt"))
     (check-true "cold expansion succeeds" (car first-run) (caddr first-run))
     (check-true "cold expansion matches plain expansion" (equal? first-run (expand #f "user.rkt")))
     (check-true "every import has a stub"
                 (equal? (sort (hash-keys (stub-bytes)) string<?) '("above" "helper" "leaf" "macros" "middle"))
                 (hash-keys (stub-bytes)))
     (check-true "stubs stay out of compiled/" (not (directory-exists? (build-path tmp "compiled"))))
     (check-edit "no change" '())

     (edit! "leaf.rkt" "(+! x 5)" "(+! x 6)")
     (check-edit "function body edit" '("leaf"))

     (edit! "leaf.rkt" "(provide leaf Pair)" "(provide leaf Pair extra)")
     (edit! "leaf.rkt" "(define-fn (leaf" "(define-fn (extra) -> u64 1)\n(define-fn (leaf")
     (check-edit "new export" '("above" "leaf"))

     (edit! "helper.rkt" "bonus 1" "bonus 2")
     (define helper-run (check-edit "compile-time helper edit" '("above" "helper" "macros" "middle")))
     (check-true "expansion uses the new helper" (string-contains? (cadr helper-run) " 2)") (cadr helper-run))

     (edit! "macros.rkt" "(+! x" "(bitxor x")
     (define macro-run (check-edit "macro edit" '("above" "macros" "middle")))
     (check-true "expansion uses the new macro" (string-contains? (cadr macro-run) "(bitxor") (cadr macro-run))

     (define middle-src (file->string (build-path tmp "middle.rkt")))
     (edit! "middle.rkt" "(provide (all-from-out \"macros.rkt\"))" "")
     (define missing (check-edit "macro no longer re-exported" '("middle")))
     (check-true "the lost macro is left as a call" (string-contains? (cadr missing) "(plus ") (cadr missing))
     (write-mod! "middle.rkt" middle-src)
     (check-edit "macro re-exported again" '("middle"))

     (edit! "macros.rkt" "#`(bitxor x" "(raise-syntax-error #f \"no\" #'here) #`(bitxor x")
     (define located (check-edit "error at a macro's own source location" '("above" "macros" "middle")))
     (check-true "the location is a full path"
                 (string-contains? (caddr located) (path->string (build-path tmp "macros.rkt")))
                 (caddr located))
     (edit! "macros.rkt" "(raise-syntax-error #f \"no\" #'here) " "")
     (check-edit "macro repaired" '("above" "macros" "middle"))

     (define above-src (file->string (build-path tmp "above.rkt")))
     (edit! "above.rkt" "(plus (leaf x))" "(plus (leaf x)")
     (define broken (check-edit "unbalanced import" '()))
     (check-true "a broken import is an error" (not (car broken)))
     (write-mod! "above.rkt" above-src)
     (check-edit "import repaired" '())

     (delete-file (build-path tmp "leaf.rkt"))
     (define gone (check-edit "deleted import" '()))
     (check-true "a deleted import is an error" (not (car gone)))
     (write-mod! "leaf.rkt" (hash-ref sources "leaf.rkt"))
     (check-edit "import restored" '("above" "leaf"))

     (for ([p (in-list (directory-list stubs-dir #:build? #t))])
       (call-with-output-file p #:exists 'truncate (lambda (o) (write-bytes #"((not a stub" o))))
     (check-edit "damaged stubs" '("above" "helper" "leaf" "macros" "middle"))

     (define batch (expand #t "above.rkt" "user.rkt"))
     (check-true "batch matches plain batch" (equal? batch (expand #f "above.rkt" "user.rkt"))
                 (caddr batch)))
   (lambda () (delete-directory/files tmp)))
  (values pass-count fail-count))

(module+ main
  (define-values (p f) (run-expand-cache-tests))
  (printf "~a passed, ~a failed\n" p f)
  (exit (if (zero? f) 0 1)))
