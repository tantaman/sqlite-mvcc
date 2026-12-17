#lang racket/base

;; Edit-check benchmark for the DevSpeed follow-ups. Generates a module chain
;; (see gen-chain.rkt), then times compiling the leaf module after each kind
;; of edit, and counts modules compiled, Z3 calls and proof-cache hits.
;;
;;   racket benchmarks/devspeed/bench.rkt [--modules M] [--fns F] [--dir D] [--varied] [--native] [--raco]
;;
;; Every step runs `bin/lang-maker make` (or `raco make` with --raco) in a
;; fresh process with the repo on the collection path, so times include about
;; 0.3 s of Racket start-up. After each step the compiled files are dated 10 s
;; back, so the next edit is always newer than them: the compilation manager
;; compares timestamps in whole seconds before it compares hashes.

(require racket/cmdline racket/file racket/format racket/list racket/match racket/path
         racket/port racket/string racket/system
         "gen-chain.rkt")

(define repo-root
  (simplify-path (build-path (path-only (path->complete-path (syntax-source #'here))) 'up 'up)))

(define modules 40)
(define fns 25)
(define dir #f)
(define native? #f)
(define varied? #f)
(define use-raco? #f)

(command-line
 #:once-each
 [("--modules") m "Modules in the chain (default 40)" (set! modules (string->number m))]
 [("--fns") f "Functions per module (default 25)" (set! fns (string->number f))]
 [("--dir") d "Work directory (default: a new temporary directory)" (set! dir d)]
 [("--varied") "Give every function its own bounds, so obligations do not repeat" (set! varied? #t)]
 [("--native") "Also time a native build of the leaf module" (set! native? #t)]
 [("--raco") "Compile with plain `raco make` instead of `bin/lang-maker make`" (set! use-raco? #t)])

(define work (if dir (path->complete-path dir) (make-temporary-directory "devspeed-~a")))
(define raco (or (find-executable-path "raco") (error 'bench "raco not found")))
(define lang-maker (build-path repo-root "bin" "lang-maker"))
(define racket (or (find-executable-path "racket") (error 'bench "racket not found")))
(define stats-log (build-path work "smt-stats.rktd"))

(define (mod-path m) (build-path work (format "m~a.rkt" m)))
(define top (mod-path (sub1 modules)))

(define (env-with extra)
  (define env (environment-variables-copy (current-environment-variables)))
  (environment-variables-set! env #"PLTCOLLECTS"
                              (string->bytes/utf-8 (format "~a:" (path->string repo-root))))
  (for ([kv (in-list extra)])
    (environment-variables-set! env (car kv) (cdr kv)))
  env)

;; Returns (values seconds modules-checked z3-calls cache-hits obligations)
(define (timed-make)
  (when (file-exists? stats-log) (delete-file stats-log))
  (define t0 (current-inexact-monotonic-milliseconds))
  (define out (open-output-string))
  (define ok?
    (parameterize ([current-environment-variables
                    (env-with (list (cons #"BEDROCK_SMT_STATS_LOG"
                                          (string->bytes/utf-8 (path->string stats-log)))))]
                   [current-output-port out]
                   [current-error-port out])
      (if use-raco?
          (system* raco "make" top)
          (system* lang-maker "make" top))))
  (define secs (/ (- (current-inexact-monotonic-milliseconds) t0) 1000.0))
  (unless ok? (error 'bench "make failed:\n~a" (get-output-string out)))
  (backdate-compiled!)
  (define rows (if (file-exists? stats-log) (file->list stats-log) '()))
  (define (sum i) (for/sum ([r (in-list rows)]) (list-ref r i)))
  (values secs (length rows) (sum 4) (sum 3) (sum 1)))

(define (backdate-compiled!)
  (define t (- (current-seconds) 10))
  (for ([f (in-list (append (directory-list work #:build? #t)
                            (let ([c (build-path work "compiled")])
                              (if (directory-exists? c) (directory-list c #:build? #t) '()))))]
        #:when (file-exists? f))
    (file-or-directory-modify-seconds f t)))

(define (edit! m from to)
  (define p (mod-path m))
  (define s (file->string p))
  (unless (string-contains? s from) (error 'bench "edit target ~s not in ~a" from p))
  (call-with-output-file p (lambda (o) (write-string (string-replace s from to #:all? #f) o))
    #:exists 'truncate))

(define (rm-compiled!)
  (delete-directory/files (build-path work "compiled") #:must-exist? #f))
(define (rm-cache!)
  (delete-directory/files (build-path work ".bedrock-proof-cache") #:must-exist? #f)
  (for ([f (in-list (directory-list work #:build? #t))]
        #:when (regexp-match? #rx"bedrock-proof-cache\\.rktd$" (path->string f)))
    (delete-file f)))

(define results '())
(define (step! label thunk)
  (thunk)
  (define-values (secs mods z3 hits obls) (timed-make))
  (printf "~a  ~a s  ~a modules compiled  ~a Z3 calls  ~a cache hits\n"
          (~a label #:min-width 48) (~r secs #:precision '(= 2) #:min-width 6)
          (~a mods #:min-width 3 #:align 'right)
          (~a z3 #:min-width 4 #:align 'right) (~a hits #:min-width 4 #:align 'right))
  (flush-output)
  (set! results (cons (list label secs mods z3 hits obls) results)))

(printf "Chain: ~a modules x ~a functions~a in ~a (~a, BEDROCK_SMT_JOBS=~a)\n" modules fns
        (if varied? ", varied bounds" "") work (if use-raco? "raco make" "lang-maker make")
        (or (getenv "BEDROCK_SMT_JOBS") "default"))
(void (generate-chain! work modules fns #:varied? varied?))
(rm-compiled!)
(rm-cache!)
(define mid (quotient modules 2))

(step! "cold: no compiled files, empty proof cache" void)
(step! "nothing changed" void)
(step! "compiled files deleted, proof cache kept" rm-compiled!)
(step! "body edit in the leaf module" (lambda () (edit! (sub1 modules) "(bitxor a b)" "(bitxor b a)")))
(step! "body edit in the root module" (lambda () (edit! 0 "(bitxor a b)" "(bitxor b a)")))
(step! "comment line at the top of the root module"
       (lambda () (edit! 0 "(provide" ";; shifts every line below\n(provide")))
(step! "rename a local in the middle module"
       (lambda ()
         (edit! mid "[a (zext u64 (slice-ref s i))]" "[a-renamed (zext u64 (slice-ref s i))]")
         (edit! mid "(bitxor (bitxor a b)" "(bitxor (bitxor a-renamed b)")))
(step! "add a function at the top of the middle module"
       (lambda ()
         (edit! mid "(define-fn (" (string-append
                                    "(define-fn (extra #:ghost ([n : u64]) [s : (Ref (Slice u8 n))] [i : u64]) -> u64\n"
                                    "  #:requires (< i n)\n"
                                    "  (zext u64 (slice-ref s i)))\n\n"
                                    "(define-fn ("))))

(when native?
  (define obj (build-path work "chain.o"))
  (define t0 (current-inexact-monotonic-milliseconds))
  (define ok?
    (parameterize ([current-environment-variables (env-with '())])
      (system* (build-path repo-root "bin" "lang-maker") "build" top "-o" obj)))
  (printf "~a  ~a s\n" (~a "native build of the leaf module" #:min-width 48)
          (~r (/ (- (current-inexact-monotonic-milliseconds) t0) 1000.0) #:precision '(= 2) #:min-width 6))
  (unless ok? (error 'bench "native build failed")))
