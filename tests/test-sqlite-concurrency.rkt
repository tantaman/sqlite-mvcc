#lang racket/base

;; Native Multi-Threaded Stress, Sanitizer (TSan/ASan/macOS leaks) & Benchmark Suite
;; (`tests/test-sqlite-concurrency.rkt`).
;;
;; Run standalone:
;;   racket -S . tests/test-sqlite-concurrency.rkt
;;
;; Or via tests/run-all.rkt:
;;   (require "test-sqlite-concurrency.rkt")
;;   (run-sqlite-concurrency-tests)

(require racket/file
         racket/list
         racket/path
         racket/port
         racket/string
         racket/system)

(provide run-sqlite-concurrency-tests)

(define repo-root
  (simplify-path (build-path (collection-file-path "ast.rkt" "bedrock") 'up 'up)))

(define pass-count 0)
(define fail-count 0)

(define (check-true label cond-val [detail ""])
  (if cond-val
      (begin
        (set! pass-count (+ pass-count 1))
        (printf "  [PASS] ~a\n" label))
      (begin
        (set! fail-count (+ fail-count 1))
        (printf "  [FAIL] ~a\n" label)
        (unless (string=? detail "")
          (printf "         ~a\n" detail)))))

(define (run-cmd-out-env env-pairs . args)
  (define out (open-output-string))
  (define err (open-output-string))
  (define ev (environment-variables-copy (current-environment-variables)))
  (for ([kv (in-list env-pairs)])
    (environment-variables-set! ev (car kv) (cdr kv)))
  (define ok?
    (parameterize ([current-output-port out]
                   [current-error-port err]
                   [current-environment-variables ev])
      (apply system* args)))
  (values ok? (get-output-string out) (get-output-string err)))

(define (run-cmd-out . args)
  (apply run-cmd-out-env '() args))

(define (resolve-sanitizer-link-args build-dir kind)
  (define cand-a1 (build-path build-dir (format "libsqlite_mvcc_~a.a" kind)))
  (define cand-a2 (build-path build-dir kind "libsqlite_mvcc.a"))
  (define cand-o1-c (build-path build-dir (format "c_api_~a.o" kind)))
  (define cand-o1-k (build-path build-dir (format "sqlite_core_~a.o" kind)))
  (define cand-o2-c (build-path build-dir kind "c_api.o"))
  (define cand-o2-k (build-path build-dir kind "sqlite_core.o"))
  (define shlib-ext (if (eq? (system-type 'os) 'macosx) "dylib" "so"))
  (define cand-d1 (build-path build-dir (format "libsqlite_mvcc_~a.~a" kind shlib-ext)))
  (define fallback-a (build-path build-dir "libsqlite_mvcc.a"))
  (cond
    [(file-exists? cand-a1) (list (path->string cand-a1))]
    [(file-exists? cand-a2) (list (path->string cand-a2))]
    [(and (file-exists? cand-o1-c) (file-exists? cand-o1-k))
     (list (path->string cand-o1-c) (path->string cand-o1-k))]
    [(and (file-exists? cand-o2-c) (file-exists? cand-o2-k))
     (list (path->string cand-o2-c) (path->string cand-o2-k))]
    [(file-exists? cand-d1)
     (list (path->string cand-d1) (format "-Wl,-rpath,~a" (path->string build-dir)))]
    [else (list (path->string fallback-a))]))

(define (trim-detail s [max-chars 1200])
  (define trimmed (string-trim s))
  (if (> (string-length trimmed) max-chars)
      (string-append (substring trimmed 0 max-chars) "\n... (truncated)")
      trimmed))

(define (run-sqlite-concurrency-tests)
  (set! pass-count 0)
  (set! fail-count 0)

  (define make-bin  (or (find-executable-path "make")  "/usr/bin/make"))
  (define clang-bin (or (find-executable-path "clang") "/usr/bin/clang"))
  (define build-dir (build-path repo-root "build"))
  (define inc-dir   (build-path repo-root "include"))
  (define bench-src (build-path repo-root "tests" "bench_mvcc.c"))
  (define static-lib (build-path build-dir "libsqlite_mvcc.a"))
  (define bench-bin  (build-path build-dir "bench_mvcc"))
  (define tsan-bin   (build-path build-dir "bench_mvcc_tsan"))
  (define asan-bin   (build-path build-dir "bench_mvcc_asan"))

  (parameterize ([current-directory repo-root])
    ;; ------------------------------------------------------------------------
    ;; 1. Ensure build/libsqlite_mvcc.a exists (`make all` if missing)
    ;; ------------------------------------------------------------------------
    (printf "=== 1. Ensure Native MVCC Static Library (build/libsqlite_mvcc.a) ===\n")
    (if (file-exists? static-lib)
        (check-true "build/libsqlite_mvcc.a already present" #t)
        (let-values ([(mk-ok mk-out mk-err) (run-cmd-out make-bin "all")])
          (check-true "make all builds build/libsqlite_mvcc.a"
                      (and mk-ok (file-exists? static-lib))
                      (trim-detail (string-append mk-out "\n" mk-err)))))

    ;; ------------------------------------------------------------------------
    ;; 2. Compile & run native stress tests + scaling/group-commit benchmarks
    ;; ------------------------------------------------------------------------
    (printf "\n=== 2. Compile & Run Native Concurrency Stress + Benchmarks (--all) ===\n")
    (define-values (cc-ok cc-out cc-err)
      (run-cmd-out clang-bin
                   "-O2" "-std=c11" "-Wall" "-Wextra" "-Werror"
                   (format "-I~a" (path->string inc-dir))
                   (path->string bench-src)
                   (path->string static-lib)
                   "-lpthread" "-lm"
                   "-o" (path->string bench-bin)))
    (check-true "Compile tests/bench_mvcc.c (-std=c11 -Wall -Wextra -Werror)"
                cc-ok
                (trim-detail (string-append cc-out "\n" cc-err)))

    (when cc-ok
      (define-values (run-ok run-out run-err)
        (run-cmd-out (path->string bench-bin) "--all"))
      (unless (string=? (string-trim run-out) "")
        (display run-out)
        (unless (string-suffix? run-out "\n") (newline)))
      (check-true "bench_mvcc --all (9 stress tests + read-scaling & group-commit benchmarks)"
                  (and run-ok (not (regexp-match? #rx"\\[FAIL\\]" run-out)))
                  (trim-detail (string-append run-err "\n" run-out))))

    ;; ------------------------------------------------------------------------
    ;; 3. macOS `leaks --atExit -- ./build/bench_mvcc --test`
    ;; ------------------------------------------------------------------------
    (printf "\n=== 3. macOS Heap Leak Verification (leaks --atExit) ===\n")
    (cond
      [(not (file-exists? bench-bin))
       (check-true "macOS leaks check (skipped: bench_mvcc binary missing)" #f)]
      [(equal? (getenv "BEDROCK_SKIP_MACOS_LEAKS") "1")
       (printf "  [NOTE] BEDROCK_SKIP_MACOS_LEAKS=1 set; skipping macOS leaks --atExit check.\n")]
      [(file-exists? "/usr/bin/leaks")
       (define-values (lk-ok lk-out lk-err)
         (run-cmd-out "/usr/bin/leaks" "--atExit" "--" (path->string bench-bin) "--test"))
       (define combined (string-append lk-out "\n" lk-err))
       (define zero-leaks? (regexp-match? #rx"0 leaks for 0 total leaked bytes" combined))
       (define attach-blocked?
         (regexp-match?
          #rx"(?i:cannot examine process|not debuggable|task_for_pid|System Integrity Protection|Operation not permitted|Unable to acquire|could not inspect|sandbox|Permission denied)"
          combined))
       (cond
         [(and lk-ok zero-leaks?)
          (check-true "macOS leaks --atExit reports 0 leaks for 0 total leaked bytes" #t)]
         [lk-ok
          (check-true "macOS leaks --atExit exited 0 (no leaks reported)" #t)]
         [attach-blocked?
          (printf "  [NOTE] macOS SIP/sandbox blocked leaks attach; verifying clean exit of bench_mvcc --test directly.\n")
          (define-values (fb-ok fb-out fb-err)
            (run-cmd-out (path->string bench-bin) "--test"))
          (check-true "bench_mvcc --test exited 0 (leaks attach restricted by SIP/sandbox)"
                      (and fb-ok (not (regexp-match? #rx"\\[FAIL\\]" fb-out)))
                      (trim-detail (string-append fb-err "\n" fb-out)))]
         [else
          (check-true "macOS leaks --atExit reports 0 leaks"
                      #f
                      (trim-detail combined))])]
      [else
       (printf "  [NOTE] /usr/bin/leaks not found on this OS; skipping macOS leaks check.\n")])

    ;; ------------------------------------------------------------------------
    ;; 4. ThreadSanitizer (`make tsan` -> `build/bench_mvcc_tsan --test --quick`)
    ;; ------------------------------------------------------------------------
    (printf "\n=== 4. ThreadSanitizer (TSan) Multi-Threaded Race Verification ===\n")
    (define-values (mk-tsan-ok mk-tsan-out mk-tsan-err)
      (run-cmd-out make-bin "tsan"))
    (check-true "make tsan builds TSan-instrumented library"
                mk-tsan-ok
                (trim-detail (string-append mk-tsan-out "\n" mk-tsan-err)))

    (when mk-tsan-ok
      (define tsan-link-args (resolve-sanitizer-link-args build-dir "tsan"))
      (define-values (cc-tsan-ok cc-tsan-out cc-tsan-err)
        (apply run-cmd-out
               (append (list clang-bin
                             "-O1" "-std=c11" "-Wall" "-Wextra" "-Werror"
                             "-fsanitize=thread" "-g" "-fno-omit-frame-pointer"
                             (format "-I~a" (path->string inc-dir))
                             (path->string bench-src))
                       tsan-link-args
                       (list "-lpthread" "-lm"
                             "-o" (path->string tsan-bin)))))
      (check-true "Compile build/bench_mvcc_tsan (-fsanitize=thread)"
                  cc-tsan-ok
                  (trim-detail (string-append cc-tsan-out "\n" cc-tsan-err)))

      (when cc-tsan-ok
        (define-values (t-ok t-out t-err)
          (run-cmd-out-env (list (cons #"TSAN_OPTIONS" #"halt_on_error=1"))
                           (path->string tsan-bin) "--test" "--quick"))
        (unless (string=? (string-trim t-out) "")
          (display t-out)
          (unless (string-suffix? t-out "\n") (newline)))
        (define tsan-clean?
          (and t-ok
               (not (regexp-match? #rx"WARNING: ThreadSanitizer" t-err))
               (not (regexp-match? #rx"WARNING: ThreadSanitizer" t-out))
               (not (regexp-match? #rx"\\[FAIL\\]" t-out))))
        (check-true "TSan run (bench_mvcc_tsan --test --quick) passed with 0 data races"
                    tsan-clean?
                    (trim-detail (string-append t-err "\n" t-out)))))

    ;; ------------------------------------------------------------------------
    ;; 5. AddressSanitizer (`make asan` -> `build/bench_mvcc_asan --test --quick`)
    ;; ------------------------------------------------------------------------
    (printf "\n=== 5. AddressSanitizer (ASan) Memory Safety Verification ===\n")
    (define-values (mk-asan-ok mk-asan-out mk-asan-err)
      (run-cmd-out make-bin "asan"))
    (check-true "make asan builds ASan-instrumented library"
                mk-asan-ok
                (trim-detail (string-append mk-asan-out "\n" mk-asan-err)))

    (when mk-asan-ok
      (define asan-link-args (resolve-sanitizer-link-args build-dir "asan"))
      (define-values (cc-asan-ok cc-asan-out cc-asan-err)
        (apply run-cmd-out
               (append (list clang-bin
                             "-O1" "-std=c11" "-Wall" "-Wextra" "-Werror"
                             "-fsanitize=address" "-g" "-fno-omit-frame-pointer"
                             (format "-I~a" (path->string inc-dir))
                             (path->string bench-src))
                       asan-link-args
                       (list "-lpthread" "-lm"
                             "-o" (path->string asan-bin)))))
      (check-true "Compile build/bench_mvcc_asan (-fsanitize=address)"
                  cc-asan-ok
                  (trim-detail (string-append cc-asan-out "\n" cc-asan-err)))

      (for ([test '("test_read_paths_asan" "test_write_paths_asan" "test_integrity_asan")])
        (define-values (ok? out err)
          (run-cmd-out-env (list (cons #"ASAN_OPTIONS" #"halt_on_error=1"))
                           (path->string (build-path build-dir test))))
        (check-true (format "ASan run of ~a" test) ok? (trim-detail (string-append err "\n" out))))

      (when cc-asan-ok
        (define-values (a-ok a-out a-err)
          (run-cmd-out-env (list (cons #"ASAN_OPTIONS" #"halt_on_error=1"))
                           (path->string asan-bin) "--test" "--quick"))
        (unless (string=? (string-trim a-out) "")
          (display a-out)
          (unless (string-suffix? a-out "\n") (newline)))
        (define asan-clean?
          (and a-ok
               (not (regexp-match? #rx"ERROR: (AddressSanitizer|LeakSanitizer)" a-err))
               (not (regexp-match? #rx"ERROR: (AddressSanitizer|LeakSanitizer)" a-out))
               (not (regexp-match? #rx"\\[FAIL\\]" a-out))))
        (check-true "ASan run (bench_mvcc_asan --test --quick) passed with 0 memory errors"
                    asan-clean?
                    (trim-detail (string-append a-err "\n" a-out)))))

    (printf "\nNative Concurrency / Sanitizer / Benchmark Summary: ~a passed, ~a failed\n"
            pass-count fail-count)
    (values pass-count fail-count)))

(module+ main
  (define-values (p f) (run-sqlite-concurrency-tests))
  (unless (zero? f)
    (exit 1)))
