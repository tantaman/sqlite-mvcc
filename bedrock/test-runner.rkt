#lang racket/base

;; Affected-test runner: runs only the tests that what changed could affect.
;;
;;   bin/lang-maker test [--all] [--dry-run] [--verbose] [--filter RX] [--state FILE] [file.rkt ...]
;;
;; With no files it runs every tests/*.rkt that uses `define-test`.
;;
;; `lang-maker test` also runs the kernel `define-test` declarations of one
;; Bedrock module, in the Racket model and/or natively:
;;
;;   bin/lang-maker test <module.rkt> [--mode model|native|both] [--checked] ...
;;
;; Given a module whose `#lang` is not racket, or one of that runner's own flags
;; (see `kernel-test-flags`), the command line goes to the compiler driver.
;;
;; A test is re-run when:
;;   - it is new, failed last time, or is marked #:always;
;;   - it reached an actor last time (actor scheduling is not tracked);
;;   - a Racket file its module depends on changed (the test file itself,
;;     helpers, shims, the bedrock toolchain: compared by content);
;;   - a type, effect, import or export declaration changed in a bedrock
;;     module its module depends on;
;;   - a kernel function it reached last time changed: the function's checked
;;     body in the module's artifact, compared with source locations removed,
;;     so edits elsewhere in the file do not count.
;;
;; Modules are loaded through the compilation manager, so an edited module and
;; everything that depends on it are recompiled (and re-checked) first.
;; State lives in .bedrock-test-state.rktd at the repo root.
;;
;; Selection assumes tests are deterministic and independent: each test must
;; set up what it uses. Calls to C imports run the Racket implementations the
;; test installs, which are Racket files in the test's dependencies, so they
;; are covered by the file check. Native builds, subprocesses and data files
;; are not tracked: mark such tests #:always.

(require racket/cmdline
         racket/file
         racket/format
         racket/list
         racket/path
         racket/string
         file/sha1
         compiler/cm
         compiler/compilation-path
         syntax/modresolve
         bedrock/testing
         (only-in bedrock/model/runtime call-with-reach-recording)
         bedrock/ast)

(provide run-affected-tests)

(define repo-root
  (simplify-path (build-path (collection-file-path "ast.rkt" "bedrock") 'up 'up)))
(define repo-root-str (path->string (path->directory-path repo-root)))

(define (repo-file? p)
  (and (path? p) (string-prefix? (path->string p) repo-root-str)))

(define (rel p)
  (define s (if (path? p) (path->string p) p))
  (if (string-prefix? s repo-root-str) (substring s (string-length repo-root-str)) s))

;; ----------------------------------------------------------------------------
;; Content hashes
;; ----------------------------------------------------------------------------

(define file-hashes (make-hash))
(define (file-hash p)
  (hash-ref! file-hashes p
             (lambda ()
               (if (file-exists? p)
                   (call-with-input-file p sha1)
                   "missing"))))

;; Remove source locations so a function's hash changes only when the function
;; does, not when lines above it move.
(define (strip-locs v)
  (cond
    [(pair? v) (cons (strip-locs (car v)) (strip-locs (cdr v)))]
    [(vector? v) (for/vector #:length (vector-length v) ([x (in-vector v)]) (strip-locs x))]
    [(box? v) (box (strip-locs (unbox v)))]
    [(prefab-struct-key v)
     => (lambda (key)
          (if (eq? key 'k-loc)
              #f
              (apply make-prefab-struct key
                     (map strip-locs (cdr (vector->list (struct->vector v)))))))]
    [else v]))

(define (datum-hash v)
  (sha1 (open-input-string (format "~s" (strip-locs v)))))

;; ----------------------------------------------------------------------------
;; Bedrock module artifacts
;; ----------------------------------------------------------------------------

(struct modinfo (mod-path   ; the artifact's mod-path string (as in reach keys)
                 decls      ; hash of everything but function bodies
                 fns))      ; function or export name -> hash of its checked body

(define (load-artifact path)
  (define sub `(submod ,path bedrock-artifact))
  (with-handlers ([exn:fail? (lambda (_) #f)])
    (and (module-declared? sub #t)
         (dynamic-require sub 'artifact))))

(define (artifact->modinfo art)
  (modinfo
   (k-module-artifact-mod-path art)
   (datum-hash (list (k-module-artifact-imports art)
                     (k-module-artifact-provides art)
                     (k-module-artifact-structs art)
                     (k-module-artifact-unions art)
                     (k-module-artifact-effects art)
                     (k-module-artifact-consts art)
                     (k-module-artifact-globals art)
                     (k-module-artifact-dispatch-tables art)
                     (k-module-artifact-imports-c art)
                     (k-module-artifact-actors art)))
   (for/hasheq ([d (in-list (append (k-module-artifact-fns art)
                                    (k-module-artifact-exports-c art)))])
     (values (if (d-fn? d) (d-fn-name d) (d-export-c-name d))
             (datum-hash d)))))

;; Hashing a large artifact is slow (printing sqlite/kbtree.rkt's takes about
;; 175 ms), so results are kept across runs, keyed by the SHA-1 of the
;; module's compiled .zo: the same .zo holds the same artifact.
;;   zo-sha1 -> (vector mod-path decls fns), or #f for a plain Racket module
(define artifact-cache (make-hash))   ; loaded from the state file
(define artifact-cache-used (make-hash))

(define by-path (make-hash))       ; source path -> modinfo or #f
(define by-mod-path (make-hash))   ; artifact mod-path string -> modinfo or #f

(define (zo-sha1 path)
  (define zo (get-compilation-bytecode-file path))
  (and (file-exists? zo) (call-with-input-file zo sha1)))

;; The bedrock artifact info of a module file, or #f for a plain Racket
;; module. Declares the module first, so the compilation manager brings a
;; stale .zo up to date before it is hashed.
(define (bedrock-info path)
  (hash-ref! by-path path
             (lambda ()
               (with-handlers ([exn:fail? void]) (module-declared? path #t))
               (define key (zo-sha1 path))
               (define cached (if key (hash-ref artifact-cache key 'unknown) 'unknown))
               (define mi
                 (cond
                   [(vector? cached) (modinfo (vector-ref cached 0) (vector-ref cached 1) (vector-ref cached 2))]
                   [(not cached) #f]
                   [else (let ([art (load-artifact path)]) (and art (artifact->modinfo art)))]))
               (when key
                 (hash-set! artifact-cache-used key
                            (and mi (vector (modinfo-mod-path mi) (modinfo-decls mi) (modinfo-fns mi)))))
               (when mi (hash-set! by-mod-path (modinfo-mod-path mi) mi))
               mi)))

;; Looks up a bedrock module by the mod-path string recorded in reach keys.
(define (modinfo-for mod-path-str)
  (hash-ref! by-mod-path mod-path-str
             (lambda () (bedrock-info (simplify-path (string->path mod-path-str))))))

;; ----------------------------------------------------------------------------
;; Module dependency closure (repo files only; the installation is stable)
;; ----------------------------------------------------------------------------

;; Returns (values racket-files bedrock-mod-paths): Racket files as complete
;; paths, bedrock modules as artifact mod-path strings.
(define (module-closure root)
  (define seen (make-hash))
  (define racket-files '())
  (define bedrock-mods '())
  (define (visit! name)
    (define base (cond [(path? name) name]
                       [(and (pair? name) (path? (car name))) (car name)]
                       [else #f]))
    (when (and base (repo-file? base) (not (hash-ref seen name #f)))
      (hash-set! seen name #t)
      (when (path? name)
        (define mi (bedrock-info name))
        (if mi
            (set! bedrock-mods (cons (modinfo-mod-path mi) bedrock-mods))
            (set! racket-files (cons name racket-files))))
      (define imports
        (with-handlers ([exn:fail? (lambda (_) '())])
          (module->imports (make-resolved-module-path name))))
      (for* ([phase+mpis (in-list imports)]
             [mpi (in-list (cdr phase+mpis))])
        ;; Relative requires resolve against the requiring module's file.
        (define r (with-handlers ([exn:fail? (lambda (_) #f)])
                    (resolve-module-path-index mpi base)))
        (define name
          (cond
            [(path? r) (simplify-path r)]
            [(and (pair? r) (eq? (car r) 'submod) (path? (cadr r)))
             (cons (simplify-path (cadr r)) (cddr r))]
            [else #f]))
        (when name (visit! name)))))
  (visit! root)
  (values (reverse racket-files) (reverse bedrock-mods)))

;; ----------------------------------------------------------------------------
;; State
;; ----------------------------------------------------------------------------
;; (hash 'version 1
;;       'artifacts (hash zo-sha1 -> (vector mod-path decls fns) or #f)
;;       'modules (hash test-file -> (hash 'racket (hash file -> sha1)
;;                                         'bedrock (hash mod-path -> decls-hash)))
;;       'tests   (hash (list test-file name) -> (hash 'status 'pass|'fail
;;                                                    'always bool
;;                                                    'reached (hash (mod-path . fn) -> hash))))

(define (load-state p)
  (or (with-handlers ([exn:fail? (lambda (_) #f)])
        (define s (call-with-input-file p read))
        (and (hash? s) (equal? (hash-ref s 'version #f) 1) s))
      (hash 'version 1 'modules (hash) 'tests (hash))))

(define (save-state! p s)
  (define tmp (make-temporary-file ".bedrock-test-state-~a" #f (path-only (path->complete-path p))))
  (call-with-output-file tmp (lambda (o) (write s o)) #:exists 'truncate)
  (rename-file-or-directory tmp p #t))

;; ----------------------------------------------------------------------------
;; Selection
;; ----------------------------------------------------------------------------

(define (first-difference now before)
  (or (for/first ([(k v) (in-hash now)]
                  #:unless (equal? (hash-ref before k #f) v))
        k)
      (for/first ([k (in-hash-keys before)]
                  #:unless (hash-has-key? now k))
        k)))

;; Returns a reason string if the test must run, #f if it can be skipped.
(define (run-reason e prev mod-now mod-before all?)
  (cond
    [all? "--all"]
    [(test-entry-always? e) "marked #:always"]
    [(not prev) "new test"]
    [(eq? (hash-ref prev 'status #f) 'fail) "failed last time"]
    [(hash-ref prev 'always #f) "reaches actors or untracked code"]
    [(not mod-before) "no record of its module's dependencies"]
    [(first-difference (hash-ref mod-now 'racket) (hash-ref mod-before 'racket (hash)))
     => (lambda (p) (format "~a changed" (rel p)))]
    [(first-difference (hash-ref mod-now 'bedrock) (hash-ref mod-before 'bedrock (hash)))
     => (lambda (mp) (format "declarations in ~a changed" (rel mp)))]
    [(for/first ([(key h) (in-hash (hash-ref prev 'reached (hash)))]
                 #:unless (let ([mi (modinfo-for (car key))])
                            (and mi h (equal? (hash-ref (modinfo-fns mi) (cdr key) #f) h))))
       key)
     => (lambda (key) (format "~a in ~a changed" (cdr key) (rel (car key))))]
    [else #f]))

;; Reach keys -> (values reached-hash always?)
(define (summarize-reach keys)
  (define always? (memq 'bedrock:actors keys))
  (define reached
    (for/hash ([k (in-list keys)] #:when (pair? k))
      (define mi (modinfo-for (car k)))
      (values (cons (car k) (cdr k))
              (and mi (hash-ref (modinfo-fns mi) (cdr k) #f)))))
  (values reached (and always? #t)))

;; ----------------------------------------------------------------------------
;; Runner
;; ----------------------------------------------------------------------------

(define (discover-test-files)
  (define dir (build-path repo-root "tests"))
  (sort
   (for/list ([f (in-list (directory-list dir #:build? #t))]
              #:when (and (regexp-match? #rx"[.]rkt$" (path->string f))
                          (regexp-match? #rx"[(]define-test " (file->string f))))
     f)
   string<? #:key path->string))

;; Returns #t when every test that ran passed.
(define (run-affected-tests files
                            #:all? [all? #f]
                            #:dry-run? [dry-run? #f]
                            #:verbose? [verbose? #f]
                            #:filter [name-rx #f]
                            #:state-file [state-file (build-path repo-root ".bedrock-test-state.rktd")])
  (define state (load-state state-file))
  (for ([(k v) (in-hash (hash-ref state 'artifacts (hash)))])
    (hash-set! artifact-cache k v))
  (define mods-before (hash-ref state 'modules))
  (define tests-before (hash-ref state 'tests))
  (define mods-after mods-before)
  (define tests-after tests-before)
  (define ran '())       ; (list key reason tally)
  (define skipped 0)
  (define t0 (current-inexact-monotonic-milliseconds))

  (parameterize ([current-load/use-compiled (make-compilation-manager-load/use-compiled-handler)])
    (for ([f (in-list files)])
      (define path (simplify-path (path->complete-path f)))
      (define key-file (path->string path))
      (dynamic-require path #f)
      (define-values (rkt-files br-mods) (module-closure path))
      (define mod-now
        (hash 'racket (for/hash ([p (in-list rkt-files)]) (values (path->string p) (file-hash p)))
              'bedrock (for/hash ([mp (in-list br-mods)]) (values mp (modinfo-decls (modinfo-for mp))))))
      (define mod-before (hash-ref mods-before key-file #f))
      (unless dry-run?
        (set! mods-after (hash-set mods-after key-file mod-now)))
      (define names (map test-entry-name (module-tests path)))
      (unless dry-run?
        (set! tests-after
              (for/fold ([h tests-after]) ([k (in-list (hash-keys tests-after))]
                                          #:when (and (equal? (first k) key-file)
                                                      (not (member (second k) names))))
                (hash-remove h k))))
      (for ([e (in-list (module-tests path))]
            #:when (or (not name-rx) (regexp-match? name-rx (test-entry-name e))))
        (define tkey (list key-file (test-entry-name e)))
        (define prev (hash-ref tests-before tkey #f))
        (define reason (run-reason e prev mod-now mod-before all?))
        (cond
          [(not reason) (set! skipped (add1 skipped))]
          [dry-run?
           (set! ran (cons (list tkey reason #f) ran))]
          [else
           ;; Output is captured and shown only for failures (or with --verbose).
           (define out (if verbose? (current-output-port) (open-output-string)))
           (when verbose?
             (printf "\n--- ~a: ~a (~a)\n" (rel path) (test-entry-name e) reason))
           (define t-start (current-inexact-monotonic-milliseconds))
           (define-values (tally keys)
             (parameterize ([current-output-port out])
               (call-with-reach-recording (lambda () (run-test-entry e)))))
           (define failed? (positive? (test-tally-fail tally)))
           (unless verbose?
             (printf "~a ~a: ~a  (~a, ~a s)\n"
                     (if failed? "FAIL" "ok  ") (rel path) (test-entry-name e) reason
                     (~r (/ (- (current-inexact-monotonic-milliseconds) t-start) 1000.0)
                         #:precision '(= 1)))
             (when failed?
               (write-string (get-output-string out))))
           (define-values (reached always?) (summarize-reach keys))
           (set! tests-after
                 (hash-set tests-after tkey
                           (hash 'status (if (zero? (test-tally-fail tally)) 'pass 'fail)
                                 'always always?
                                 'reached reached)))
           (set! ran (cons (list tkey reason tally) ran))]))))

  (unless dry-run?
    ;; Keep cached artifact hashes for the modules seen in this run, plus older
    ;; entries while the cache stays small.
    (define artifacts
      (for/fold ([h (for/hash ([(k v) (in-hash artifact-cache-used)]) (values k v))])
                ([(k v) (in-hash artifact-cache)]
                 #:when (< (hash-count artifact-cache) 2000))
        (if (hash-has-key? h k) h (hash-set h k v))))
    (save-state! state-file (hash 'version 1 'artifacts artifacts 'modules mods-after 'tests tests-after)))

  (define secs (/ (- (current-inexact-monotonic-milliseconds) t0) 1000.0))
  (define total-pass (for/sum ([r (in-list ran)] #:when (third r)) (test-tally-pass (third r))))
  (define total-fail (for/sum ([r (in-list ran)] #:when (third r)) (test-tally-fail (third r))))
  (printf "\n============================================================\n")
  (cond
    [dry-run?
     (printf "Would run ~a test(s), skip ~a unaffected:\n" (length ran) skipped)
     (for ([r (in-list (reverse ran))])
       (printf "  ~a: ~a  (~a)\n" (rel (first (first r))) (second (first r)) (second r)))]
    [else
     (printf "Ran ~a test(s), skipped ~a unaffected, in ~a s: ~a checks passed, ~a failed\n"
             (length ran) skipped (~r secs #:precision '(= 1)) total-pass total-fail)
     (for ([r (in-list (reverse ran))]
           #:unless (zero? (test-tally-fail (third r))))
       (printf "  FAILED ~a: ~a (~a failed checks)\n"
               (rel (first (first r))) (second (first r)) (test-tally-fail (third r))))])
  (zero? total-fail))

;; ----------------------------------------------------------------------------
;; Routing to the compiler driver's kernel `define-test` runner
;; ----------------------------------------------------------------------------

(define kernel-test-flags '("--mode" "--checked" "--sanitize" "--extra-c" "--rlimit"))
;; Flags of either runner that take a value, which is never a test file.
(define flags-with-value '("--mode" "--sanitize" "--extra-c" "--rlimit" "--filter" "--state"))

;; A Bedrock module (`#lang bedrock`, `#lang actor`, `#lang db/...`), as opposed
;; to a Racket test suite.
(define (bedrock-module-file? f)
  (and (file-exists? f)
       (let ([m (call-with-input-file f
                  (lambda (in) (regexp-match #px"(?m:^#lang\\s+(\\S+))" in 0 4096)))])
         (and m (not (regexp-match? #px"^racket(?:/|$)" (bytes->string/utf-8 (cadr m) #\?)))))))

(define (kernel-test-args? args)
  (let loop ([as args])
    (cond
      [(null? as) #f]
      [else
       (define a (car as))
       (define flag (car (regexp-split #rx"=" a)))
       (cond
         [(member flag kernel-test-flags) #t]
         [(and (member a flags-with-value) (pair? (cdr as))) (loop (cddr as))]
         [(regexp-match? #rx"^-" a) (loop (cdr as))]
         [(bedrock-module-file? a) #t]
         [else (loop (cdr as))])])))

(module+ main
  (define argv (vector->list (current-command-line-arguments)))
  (when (kernel-test-args? argv)
    (parameterize ([current-command-line-arguments (list->vector (cons "test" argv))])
      (dynamic-require '(submod bedrock/compiler/driver main) #f))
    (exit 0))
  (define all? #f)
  (define dry-run? #f)
  (define verbose? #f)
  (define name-rx #f)
  (define state-file #f)
  (define files
    (command-line
     #:program "lang-maker test"
     #:usage-help
     "Runs the define-test tests (bedrock/testing) in Racket suites that what changed could affect."
     "Given a Bedrock module, runs its kernel define-test declarations instead:"
     "  lang-maker test <module.rkt> [--mode model|native|both] [--checked] [--sanitize address|thread]"
     "                               [--filter <substr>] [--extra-c <file.c>] [--rlimit <N>]"
     #:once-each
     [("--all") "Run every test, not only affected ones" (set! all? #t)]
     [("--dry-run") "List the tests that would run, and why, without running them" (set! dry-run? #t)]
     [("--verbose" "-v") "Show every test's output, not only failures'" (set! verbose? #t)]
     [("--filter") rx "Only tests whose name matches the regexp" (set! name-rx (regexp rx))]
     [("--state") file "State file (default: .bedrock-test-state.rktd at the repo root)" (set! state-file file)]
     #:args test-files
     test-files))
  (define ok?
    (run-affected-tests (if (null? files) (discover-test-files) files)
                        #:all? all?
                        #:dry-run? dry-run?
                        #:verbose? verbose?
                        #:filter name-rx
                        #:state-file (or state-file (build-path repo-root ".bedrock-test-state.rktd"))))
  (unless ok? (exit 1)))
