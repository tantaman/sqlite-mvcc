#lang racket/base

;; Tests for content-addressed parallel CGU codegen, build artifact caching,
;; deterministic naming/abort IDs, write-if-changed headers, and --dev / --whole-program.
;;
;; Run with: racket -S . tests/test-build-cache.rkt

(require racket/file
         racket/list
         racket/path
         racket/port
         racket/runtime-path
         racket/string
         racket/system
         ffi/unsafe
         bedrock/compiler/driver)

(provide run-build-cache-tests)

(define-runtime-path repo-root "..")
(define lang-maker-exe (path->string (build-path repo-root "bin" "lang-maker")))

(define shlib-ext
  (case (system-type 'os)
    [(macosx) "dylib"]
    [(windows) "dll"]
    [else "so"]))

(define (make-helper-fns prefix n delta)
  (string-join
   (for/list ([i (in-range n)])
     (format "(define-fn (~a-~a [x : u64]) -> u64 (+ x ~a))" prefix i (+ i delta)))
   "\n"))

(define (make-helper-sum prefix n arg)
  (for/fold ([acc "0"]) ([i (in-range n)])
    (format "(+ ~a (~a-~a ~a))" acc prefix i arg)))

(define (run-build-cache-tests)
  (define pass-count 0)
  (define fail-count 0)
  (define (check-true desc cond [detail ""])
    (if cond
        (begin (set! pass-count (+ pass-count 1))
               (printf "  [PASS] ~a\n" desc))
        (begin (set! fail-count (+ fail-count 1))
               (printf "  [FAIL] ~a ~a\n" desc detail))))
  (define (check-equal desc got expected)
    (check-true desc (equal? got expected)
                (format "(got ~v, expected ~v)" got expected)))

  (define tmp (make-temporary-directory "lm-bcache-~a"))
  (define cache-dir (build-path tmp "obj-cache"))
  (define prev-cache-env (getenv "BEDROCK_BUILD_CACHE_DIR"))

  (dynamic-wind
    (lambda ()
      (putenv "BEDROCK_BUILD_CACHE_DIR" (path->string cache-dir)))
    (lambda ()
      (define (write-mod! name src)
        (define p (build-path tmp name))
        (display-to-file src p #:exists 'replace)
        p)
      (define (backdate-all!)
        (define t (- (current-seconds) 10))
        (for ([f (in-list (append (directory-list tmp #:build? #t)
                                  (let ([c (build-path tmp "compiled")])
                                    (if (directory-exists? c) (directory-list c #:build? #t) '()))))]
              #:when (file-exists? f))
          (file-or-directory-modify-seconds f t)))

      ;; Multi-module program (>50 fns so multi-CGU partitioning activates):
      ;; A function that another CGU may inline is compiled into that CGU as well, and
      ;; one with a single caller is inlined up to a larger size. So `a-sum` is marked
      ;; `#:inline never`, and `a-copied` is one that entry.rkt gets a copy of.
      ;;   - mod_a.rkt: 30 fns + #:inline always helper + multi-abort handler + Shared/epoch-retire (c-fn-ptr!)
      ;;   - mod_b.rkt: 30 fns + closure specialization
      ;;   - entry.rkt: exports calling both mod_a and mod_b
      (define (mod-a-src [bias 10] [extra-abort? #f] [copied 5])
        (string-append
         "#lang bedrock\n"
         "(provide hot-mix a-sum a-copied a-multi-abort a-retire-shared"
         (if extra-abort? " a-extra-abort" "")
         ")\n\n"
         "(define-effect ErrA #:abort)\n"
         "(define-effect ErrB #:abort)\n"
         (if extra-abort? "(define-effect ErrExtra #:abort)\n" "")
         "(define-struct Payload #:layout c [v : u64] [inner : (Box u64)])\n\n"
         "(define-fn (hot-mix [x : u64]) -> u64 #:inline always (bitxor (+ x 7) 3))\n\n"
         (make-helper-fns "fa" 28 1) "\n\n"
         (format "(define-fn (a-sum [x : u64]) -> u64 #:inline never (+ ~a ~a))\n\n" bias (make-helper-sum "fa" 28 "x"))
         (format "(define-fn (a-copied [x : u64]) -> u64 (* x ~a))\n\n" copied)
         "(define-fn (a-may-fail [k : u64]) -> u64 #:effects (ErrA ErrB)\n"
         "  (cond [(= k 1) (perform ErrA)]\n"
         "        [(= k 2) (perform ErrB)]\n"
         "        [else (+ k 100)]))\n\n"
         "(define-fn (a-multi-abort [k : u64]) -> u64\n"
         "  (handle (a-may-fail k) [(ErrA) 11] [(ErrB) 22]))\n\n"
         "(define-fn (a-retire-shared [x : u64]) -> u64\n"
         "  (let* ([sh (share (Payload x (box-new (+ x 1))))]\n"
         "         [v (with-epoch (let-view ([p (shared-deref sh)]) (field p v)))])\n"
         "    (epoch-retire sh)\n"
         "    v))\n"
         (if extra-abort?
             (string-append
              "\n(define-fn (a-extra-abort [k : u64]) -> u64\n"
              "  (handle (if (= k 9) (perform ErrExtra) k) [(ErrExtra) 99]))\n")
             "")))

      (define (mod-b-src [mul 2])
        (string-append
         "#lang bedrock\n"
         "(require \"mod_a.rkt\")\n"
         "(provide b-sum b-apply)\n\n"
         (make-helper-fns "fb" 28 2) "\n\n"
         "(define-fn (b-apply [x : u64] [f : (Fn ([v : u64]) -> u64)]) -> u64 (f x))\n\n"
         (format "(define-fn (b-sum [x : u64]) -> u64 (+ (* ~a (hot-mix x)) ~a))\n"
                 mul (make-helper-sum "fb" 28 "x"))))

      (define (entry-src [use-extra? #f])
        (string-append
         "#lang bedrock\n"
         "(require \"mod_a.rkt\" \"mod_b.rkt\")\n"
         "(provide run_a run_b run_copied run_abort run_retire)\n\n"
         "(export-c (run_a [x : u64]) -> u64 (a-sum x))\n"
         "(export-c (run_b [x : u64]) -> u64\n"
         "  (+ (b-sum x) (b-apply x (lambda ([v : u64]) (+ v 5)))))\n"
         "(export-c (run_copied [x : u64]) -> u64 (a-copied x))\n"
         "(export-c (run_abort [k : u64]) -> u64\n"
         (if use-extra?
             "  (+ (a-multi-abort k) (a-extra-abort k)))\n"
             "  (a-multi-abort k))\n")
         "(export-c (run_retire [x : u64]) -> u64 (a-retire-shared x))\n"))

      (write-mod! "mod_a.rkt" (mod-a-src 10 #f))
      (write-mod! "mod_b.rkt" (mod-b-src 2))
      (define entry-p (write-mod! "entry.rkt" (entry-src #f)))
      (backdate-all!)

      (printf "\n=== 1. Multi-CGU Cold Build, Warm Cache Hit & Runtime Parity ===\n")
      (define so-1 (build-path tmp (format "app1.~a" shlib-ext)))
      (define hdr-p (build-path tmp "app.h"))
      (define aud-p (build-path tmp "app.audit"))
      (define res1 (build-bedrock-program entry-p #:output so-1 #:emit-h hdr-p #:audit aud-p #:shared-lib? #t))
      (define prof1 (hash-ref res1 'profile))
      (check-true "multi-CGU splits >48-fn multi-module program into >= 3 CGUs"
                  (>= (hash-ref prof1 'cgu-count) 3)
                  (format "(got cgu-count=~a)" (hash-ref prof1 'cgu-count)))
      (check-equal "cold build has 0 object cache hits" (hash-ref prof1 'obj-cache-hits) 0)
      (check-true "cold build compiles all CGUs + runtime"
                  (>= (hash-ref prof1 'obj-cache-misses) 4))

      (define lib1 (ffi-lib so-1))
      (define (call-u64 lib nm arg) ((get-ffi-obj nm lib (_fun _uint64 -> _uint64)) arg))
      (define base-a (call-u64 lib1 "run_a" 5))
      (define base-b (call-u64 lib1 "run_b" 5))
      (check-equal "multi-CGU run_abort(1) = 11 (ErrA)" (call-u64 lib1 "run_abort" 1) 11)
      (check-equal "multi-CGU run_abort(2) = 22 (ErrB)" (call-u64 lib1 "run_abort" 2) 22)
      (check-equal "multi-CGU run_abort(3) = 103 (ok)" (call-u64 lib1 "run_abort" 3) 103)
      (check-equal "multi-CGU cross-CGU Shared/epoch-retire c-fn-ptr works" (call-u64 lib1 "run_retire" 42) 42)

      ;; Parity against --whole-program
      (define so-wp (build-path tmp (format "app_wp.~a" shlib-ext)))
      (define res-wp (build-bedrock-program entry-p #:output so-wp #:shared-lib? #t #:whole-program? #t))
      (check-equal "--whole-program uses 1 CGU" (hash-ref (hash-ref res-wp 'profile) 'cgu-count) 1)
      (define lib-wp (ffi-lib so-wp))
      (check-equal "multi-CGU run_a matches --whole-program" base-a (call-u64 lib-wp "run_a" 5))
      (check-equal "multi-CGU run_b matches --whole-program" base-b (call-u64 lib-wp "run_b" 5))

      ;; Warm rebuild with no edits: 100% cache hit!
      (define so-2 (build-path tmp (format "app2.~a" shlib-ext)))
      (define res2 (build-bedrock-program entry-p #:output so-2 #:emit-h hdr-p #:audit aud-p #:shared-lib? #t))
      (define prof2 (hash-ref res2 'profile))
      (check-equal "warm rebuild compiles 0 objects (100% cache hit)" (hash-ref prof2 'obj-cache-misses) 0)
      (check-equal "warm rebuild hits all cached objects"
                   (hash-ref prof2 'obj-cache-hits)
                   (hash-ref prof1 'obj-cache-misses))

      ;; --no-cache bypasses cache
      (define obj-nc (build-path tmp "app_nc.o"))
      (define res-nc (build-bedrock-program entry-p #:output obj-nc #:cache? #f))
      (check-equal "--no-cache has 0 cache hits" (hash-ref (hash-ref res-nc 'profile) 'obj-cache-hits) 0)

      (printf "\n=== 2. Incremental Body Edit Invalidates Only Affected CGU & Preserves Header Mtime ===\n")
      (backdate-all!)
      (define hdr-mtime-before (file-or-directory-modify-seconds hdr-p))
      (define aud-mtime-before (file-or-directory-modify-seconds aud-p))
      ;; Edit ONLY mod_a's body (bias 10 -> 1000)
      (write-mod! "mod_a.rkt" (mod-a-src 1000 #f))
      (define so-3 (build-path tmp (format "app3.~a" shlib-ext)))
      (define res3 (build-bedrock-program entry-p #:output so-3 #:emit-h hdr-p #:audit aud-p #:shared-lib? #t))
      (define prof3 (hash-ref res3 'profile))
      (check-equal "body edit in mod_a recompiles ONLY 1 CGU" (hash-ref prof3 'obj-cache-misses) 1)
      (check-equal "all other CGUs + runtime hit cache"
                   (hash-ref prof3 'obj-cache-hits)
                   (- (hash-ref prof1 'obj-cache-misses) 1))
      (check-equal "unchanged C header preserves mtime after body edit"
                   (file-or-directory-modify-seconds hdr-p) hdr-mtime-before)
      (check-equal "unchanged audit report preserves mtime after body edit"
                   (file-or-directory-modify-seconds aud-p) aud-mtime-before)
      (define lib3 (ffi-lib so-3))
      (check-equal "rebuilt binary reflects mod_a edit (+990)" (call-u64 lib3 "run_a" 5) (+ base-a 990))
      (check-equal "untouched mod_b result unchanged" (call-u64 lib3 "run_b" 5) base-b)

      ;; An edit to a function that entry.rkt holds a copy of must reach that copy too.
      (backdate-all!)
      (write-mod! "mod_a.rkt" (mod-a-src 1000 #f 7))
      (define so-3b (build-path tmp (format "app3b.~a" shlib-ext)))
      (define res3b (build-bedrock-program entry-p #:output so-3b #:shared-lib? #t))
      (check-equal "edit of a function that entry inlines recompiles mod_a and entry only"
                   (hash-ref (hash-ref res3b 'profile) 'obj-cache-misses) 2)
      (check-equal "entry's copy of the function is up to date"
                   (call-u64 (ffi-lib so-3b) "run_copied" 6) 42)

      (printf "\n=== 3. Adding New Abort Effect Keeps Unrelated CGUs Cached ===\n")
      (backdate-all!)
      ;; Adding ErrExtra + a-extra-abort in mod_a + entry should NOT invalidate mod_b or synth-drops or runtime!
      (write-mod! "mod_a.rkt" (mod-a-src 1000 #t 7))
      (write-mod! "entry.rkt" (entry-src #t))
      (define so-4 (build-path tmp (format "app4.~a" shlib-ext)))
      (define res4 (build-bedrock-program entry-p #:output so-4 #:shared-lib? #t))
      (define prof4 (hash-ref res4 'profile))
      (check-true "adding a new abort effect still hits cache for unaffected CGUs (mod_b, runtime, synth)"
                  (>= (hash-ref prof4 'obj-cache-hits) 2)
                  (format "(hits=~a, misses=~a)"
                          (hash-ref prof4 'obj-cache-hits) (hash-ref prof4 'obj-cache-misses)))
      (define lib4 (ffi-lib so-4))
      (check-equal "new abort effect ErrExtra works alongside ErrA/ErrB" (call-u64 lib4 "run_abort" 9) (+ 109 99))
      (check-equal "existing ErrA still returns 11+1=12" (call-u64 lib4 "run_abort" 1) 12)

      (printf "\n=== 4. Multi-CGU with -g + --sanitize=address and CLI --dev ===\n")
      (define obj-san (build-path tmp "app_asan.o"))
      (define san-ok?
        (with-handlers ([exn:fail? (lambda (e) (printf "  (asan err: ~a)\n" (exn-message e)) #f)])
          (build-bedrock-program entry-p #:output obj-san #:debug? #t #:sanitize 'address)
          #t))
      (check-true "multi-CGU builds cleanly with -g --sanitize=address" (and san-ok? (file-exists? obj-san)))

      (define dev-so (build-path tmp (format "app_dev.~a" shlib-ext)))
      (define dev-ok?
        (parameterize ([current-output-port (open-output-nowhere)]
                       [current-error-port (open-output-nowhere)])
          (system* lang-maker-exe "build" (path->string entry-p)
                   "-o" (path->string dev-so) "--shared" "--dev")))
      (check-true "CLI `lang-maker build --dev` succeeds" (and dev-ok? (file-exists? dev-so)))
      (when (file-exists? dev-so)
        (define lib-dev (ffi-lib dev-so))
        (check-equal "--dev binary computes identical run_a" (call-u64 lib-dev "run_a" 5) (+ base-a 990))
        (check-equal "--dev binary computes identical run_b" (call-u64 lib-dev "run_b" 5) base-b)))
    (lambda ()
      (putenv "BEDROCK_BUILD_CACHE_DIR" (or prev-cache-env ""))
      (delete-directory/files tmp #:must-exist? #f)))

  (printf "\nbuild-cache: ~a passed, ~a failed\n" pass-count fail-count)
  (values pass-count fail-count))

(module+ main
  (define-values (_p f) (run-build-cache-tests))
  (unless (zero? f) (exit 1)))
