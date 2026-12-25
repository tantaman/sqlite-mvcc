#lang racket/base

;; Thin Racket driver shim delegating ALL compilation, checking, specialization,
;; Core IR verification/interpretation, and LLVM codegen to `bedrockc`.

(require racket/file
         racket/format
         racket/list
         racket/match
         racket/path
         racket/port
         racket/string
         racket/system
         "../ast.rkt"
         "../bedrockc-bridge.rkt")

(provide build-bedrock-program
         check-bedrock-program
         audit-bedrock-program
         profile-bedrock-program
         run-bedrock-tests
         load-module-artifacts
         emit-c-runtime-source
         all-runtime-symbols
         canonicalize-mod-path
         current-unknown-mode
         current-rlimit
         current-ub-attrs?
         current-frame-pointers?
         current-max-specializations
         current-max-total-specializations
         current-target-pointer-size
         (struct-out exn:bedrock-trap)
         ;; Compatibility wrappers for test suites (all backed by bedrockc)
         (struct-out spec-prog)
         (struct-out spec-fn)
         specialize-program
         lower-to-core-ir
         verify-core-prog
         emit-llvm-ir-cgus
         (struct-out build-target)
         resolve-build-target
         target-clang-flags
         (struct-out smt-stats)
         make-smt-stats
         merge-smt-stats!
         format-smt-stats
         ;; Batch Core IR interpreter shim (backed by `bedrockc interp --batch`)
         make-interp-mem
         mem-alloc!
         mem-free!
         mem-write-bytes!
         mem-read-bytes
         mem-read-u32
         mem-write-u32!
         mem-read-u64
         mem-write-u64!
         core-val->signed
         core-interp-prog)

;; ============================================================================
;; Parameters
;; ============================================================================

(define current-ub-attrs? (make-parameter #t))
(define current-frame-pointers? (make-parameter #f))
(define current-max-specializations (make-parameter #f))
(define current-max-total-specializations (make-parameter #f))
(define current-target-pointer-size (make-parameter 8))

(struct exn:bedrock-trap exn:fail () #:transparent)

(define (run-bedrockc-env args)
  (define max-tot (current-max-total-specializations))
  (if (and (exact-integer? max-tot) (> max-tot 0))
      (let ([ev (environment-variables-copy (current-environment-variables))])
        (environment-variables-set! ev #"BEDROCK_MAX_TOTAL_SPECIALIZATIONS"
                                    (string->bytes/utf-8 (number->string max-tot)))
        (parameterize ([current-environment-variables ev])
          (bedrockc-run args)))
      (bedrockc-run args)))

;; ============================================================================
;; Small structs & helpers
;; ============================================================================

(struct spec-fn (name) #:transparent)
(struct spec-prog (entry-path fns checked? unknown-mode rlimit target) #:transparent)
(struct core-prog-handle (entry-path checked? unknown-mode rlimit target) #:transparent)
(struct build-target (name triple datalayout pointer-size clang-flags) #:transparent)

(struct smt-stats (total tier1-proven tier2-cache-hits tier3-z3-calls
                   z3-total-ms z3-max-ms trapped rlimit)
  #:mutable #:transparent)

(define (make-smt-stats [rlimit (current-rlimit)])
  (smt-stats 0 0 0 0 0.0 0.0 0 rlimit))

(define (merge-smt-stats! dst src)
  (set-smt-stats-total! dst (+ (smt-stats-total dst) (smt-stats-total src)))
  (set-smt-stats-tier1-proven! dst (+ (smt-stats-tier1-proven dst) (smt-stats-tier1-proven src)))
  (set-smt-stats-tier2-cache-hits! dst (+ (smt-stats-tier2-cache-hits dst) (smt-stats-tier2-cache-hits src)))
  (set-smt-stats-tier3-z3-calls! dst (+ (smt-stats-tier3-z3-calls dst) (smt-stats-tier3-z3-calls src)))
  (set-smt-stats-z3-total-ms! dst (+ (smt-stats-z3-total-ms dst) (smt-stats-z3-total-ms src)))
  (when (> (smt-stats-z3-max-ms src) (smt-stats-z3-max-ms dst))
    (set-smt-stats-z3-max-ms! dst (smt-stats-z3-max-ms src)))
  (set-smt-stats-trapped! dst (+ (smt-stats-trapped dst) (smt-stats-trapped src)))
  (set-smt-stats-rlimit! dst (smt-stats-rlimit src))
  dst)

(define (format-smt-stats st)
  (format "SMT Obligations: ~a total (Tier-1: ~a, cache: ~a, Z3: ~a, trapped: ~a, rlimit: ~a)"
          (smt-stats-total st)
          (smt-stats-tier1-proven st)
          (smt-stats-tier2-cache-hits st)
          (smt-stats-tier3-z3-calls st)
          (smt-stats-trapped st)
          (smt-stats-rlimit st)))

(define (path->str p)
  (if (path? p) (path->string p) p))

(define (raise-bedrockc-err who out err)
  (define raw (string-trim (if (non-empty-string? (string-trim err)) err out)))
  (define msg (regexp-replace #rx"^bedrockc: " raw ""))
  (error who "~a" msg))

(define (effective-target target)
  (or target
      (and (= (current-target-pointer-size) 4) "wasm32")))

(define (max-spec-flags [override #f])
  (define ms (if (eq? override #f) (current-max-specializations) override))
  (cond
    [(eq? ms 'unlimited) (list "--max-specializations" "unlimited")]
    [(and (exact-integer? ms) (> ms 0)) (list "--max-specializations" (number->string ms))]
    [else '()]))

(define (parse-build-profile out)
  (define cgu-m (regexp-match #px"([0-9]+) CGUs, cache: ([0-9]+) hits / ([0-9]+) compiled" out))
  (define fns-m (regexp-match #px"([0-9]+) fns," out))
  (hash 'cgu-count        (if cgu-m (string->number (cadr cgu-m)) 1)
        'obj-cache-hits   (if cgu-m (string->number (caddr cgu-m)) 0)
        'obj-cache-misses (if cgu-m (string->number (cadddr cgu-m)) 0)
        'spec-fn-count    (if fns-m (string->number (cadr fns-m)) 0)))

(define (parse-profile-smt-stats out)
  (define m (regexp-match
             #px"obligations: ([0-9]+) \\(T1: ([0-9]+), cache: ([0-9]+), libz3: ([0-9]+), trapped: ([0-9]+), rlimit: ([0-9]+)\\)"
             out))
  (if m
      (smt-stats (string->number (list-ref m 1))
                 (string->number (list-ref m 2))
                 (string->number (list-ref m 3))
                 (string->number (list-ref m 4))
                 0.0 0.0
                 (string->number (list-ref m 5))
                 (string->number (list-ref m 6)))
      (make-smt-stats)))

;; ============================================================================
;; Main Compiler Driver Functions
;; ============================================================================

(define (build-bedrock-program entry-path
                               #:output output-path
                               #:emit-ll [emit-ll #f]
                               #:emit-h [emit-h #f]
                               #:audit [audit-path #f]
                               #:extra-c [extra-c '()]
                               #:shared-lib? [shared-lib? #f]
                               #:checked? [checked? #f]
                               #:opt-level [opt-level #f]
                               #:dev? [dev? #f]
                               #:whole-program? [whole-program? #f]
                               #:external-runtime? [external-runtime? #f]
                               #:lto [lto #f]
                               #:cache? [cache? #t]
                               #:jobs [jobs #f]
                               #:debug? [debug? #f]
                               #:sanitize [sanitize #f]
                               #:rlimit [rlimit #f]
                               #:unknown-mode [unknown-mode #f]
                               #:target [target #f]
                               #:march [march #f]
                               #:profile? [profile? #f]
                               #:ub-attrs? [ub-attrs-override 'default]
                               #:frame-pointers? [fp-override 'default]
                               #:pgo-generate [pgo-gen #f]
                               #:pgo-use [pgo-use #f]
                               #:max-specializations [max-spec #f])
  (define canon (canonicalize-mod-path entry-path))
  (define eff-unk (or unknown-mode (current-unknown-mode)))
  (define eff-rlim (or rlimit (current-rlimit)))
  (define eff-tgt (effective-target target))
  (define eff-ub (if (eq? ub-attrs-override 'default) (current-ub-attrs?) ub-attrs-override))
  (define eff-fp (if (eq? fp-override 'default) (current-frame-pointers?) fp-override))

  ;; Always emit LLVM IR (to user path or temporary file) so callers inspecting 'llvm-ir work
  (define tmp-ll (and (not emit-ll) (make-temporary-file "bedrock-ll-~a.ll")))
  (define ll-target (or (and emit-ll (path->str emit-ll)) (path->str tmp-ll)))
  (define tmp-rt (make-temporary-file "bedrock-rt-~a.txt"))

  (define args
    (append
     (list "build" canon "-o" (path->str output-path)
           "--emit-ll" ll-target
           "--emit-rt-syms" (path->str tmp-rt))
     (if emit-h (list "--emit-h" (path->str emit-h)) '())
     (if audit-path (list "--audit" (path->str audit-path)) '())
     (append-map (lambda (cf) (list "--extra-c" (path->str cf))) extra-c)
     (if shared-lib? (list "--shared") '())
     (if checked? (list "--checked") '())
     (if opt-level (list opt-level) '())
     (if dev? (list "--dev") '())
     (if whole-program? (list "--whole-program") '())
     (if external-runtime? (list "--external-runtime") '())
     (cond [(eq? lto 'thin) (list "--lto=thin")]
           [(eq? lto 'full) (list "--lto=full")]
           [(string? lto)   (list (string-append "--lto=" lto))]
           [else '()])
     (if (not cache?) (list "--no-cache") '())
     (if jobs (list "-j" (number->string jobs)) '())
     (if debug? (list "-g") '())
     (if sanitize (list (format "--sanitize=~a" sanitize)) '())
     (if eff-rlim (list "--rlimit" (number->string eff-rlim)) '())
     (if (eq? eff-unk 'trap) (list "--unknown=trap") (list "--unknown=error"))
     (if eff-tgt (list "--target" (if (build-target? eff-tgt) (build-target-name eff-tgt) (format "~a" eff-tgt))) '())
     (if march (list "--march" (format "~a" march)) '())
     (if profile? (list "--profile") '())
     (if (not eff-ub) (list "--no-ub-attrs") '())
     (if eff-fp (list "--frame-pointers") '())
     (if pgo-gen (list (if (string? pgo-gen) (string-append "--pgo-generate=" pgo-gen) "--pgo-generate")) '())
     (if pgo-use (list "--pgo-use" (path->str pgo-use)) '())
     (max-spec-flags max-spec)))

  (dynamic-wind
    void
    (lambda ()
      (define-values (rc out err) (run-bedrockc-env args))
      (unless (zero? rc)
        (raise-bedrockc-err 'build-bedrock-program out err))
      (define ll-str (if (file-exists? ll-target) (file->string ll-target) ""))
      (define h-str (if (and emit-h (file-exists? emit-h)) (file->string emit-h) #f))
      (define aud-str (if (and audit-path (file-exists? audit-path)) (file->string audit-path) #f))
      (define rt-syms
        (if (file-exists? tmp-rt)
            (for/list ([l (in-list (string-split (file->string tmp-rt) "\n"))]
                       #:when (non-empty-string? (string-trim l)))
              (string->symbol (string-trim l)))
            '()))
      (hash 'output          (path->str output-path)
            'llvm-ir         ll-str
            'c-header        h-str
            'audit-report    aud-str
            'runtime-symbols rt-syms
            'core-prog       (core-prog-handle canon checked? eff-unk eff-rlim eff-tgt)
            'profile         (parse-build-profile out)
            'stdout          out))
    (lambda ()
      (when (and tmp-ll (file-exists? tmp-ll))
        (delete-file tmp-ll))
      (when (file-exists? tmp-rt)
        (delete-file tmp-rt)))))

(define (check-bedrock-program entry-path
                               #:rlimit [rlimit #f]
                               #:unknown-mode [unknown-mode #f]
                               #:target [target #f]
                               #:cache? [cache? #t]
                               #:max-specializations [max-spec #f])
  (define canon (canonicalize-mod-path entry-path))
  (define eff-unk (or unknown-mode (current-unknown-mode)))
  (define eff-rlim (or rlimit (current-rlimit)))
  (define eff-tgt (effective-target target))
  (define args
    (append (list "check" canon)
            (if (not cache?) (list "--no-cache") '())
            (if eff-rlim (list "--rlimit" (number->string eff-rlim)) '())
            (if (eq? eff-unk 'trap) (list "--unknown=trap") (list "--unknown=error"))
            (if eff-tgt (list "--target" (format "~a" eff-tgt)) '())
            (max-spec-flags max-spec)))
  (define-values (rc out err) (run-bedrockc-env args))
  (unless (zero? rc)
    (raise-bedrockc-err 'check-bedrock-program out err))
  out)

(define (audit-bedrock-program entry-path #:output [out-path #f])
  (define canon (canonicalize-mod-path entry-path))
  (define args (append (list "audit" canon) (if out-path (list "--audit" (path->str out-path)) '())))
  (define-values (rc out err) (bedrockc-run args))
  (unless (zero? rc)
    (raise-bedrockc-err 'audit-bedrock-program out err))
  out)

(define (profile-bedrock-program entry-path
                                 #:rlimit [rlimit #f]
                                 #:checked? [checked? #f]
                                 #:unknown-mode [unknown-mode #f]
                                 #:target [target #f]
                                 #:cache? [cache? #t])
  (define canon (canonicalize-mod-path entry-path))
  (define eff-unk (or unknown-mode (current-unknown-mode)))
  (define eff-rlim (or rlimit (current-rlimit)))
  (define eff-tgt (effective-target target))
  (define args
    (append (list "profile" canon)
            (if checked? (list "--checked") '())
            (if (not cache?) (list "--no-cache") '())
            (if eff-rlim (list "--rlimit" (number->string eff-rlim)) '())
            (if (eq? eff-unk 'trap) (list "--unknown=trap") (list "--unknown=error"))
            (if eff-tgt (list "--target" (format "~a" eff-tgt)) '())))
  (define-values (rc out err) (bedrockc-run args))
  (unless (zero? rc)
    (raise-bedrockc-err 'profile-bedrock-program out err))
  (values out (parse-profile-smt-stats out)))

;; ============================================================================
;; Module Artifacts, Runtime Emission, Target Info, Specialize & CGUs
;; ============================================================================

(define (load-module-artifacts entry-path)
  (define root-path (canonicalize-mod-path entry-path))
  (define arts (make-hash))
  (define (visit! p)
    (define cp (canonicalize-mod-path p))
    (unless (hash-has-key? arts cp)
      (define art (bedrockc-emit-artifact-from-file cp))
      (define amp (k-module-artifact-mod-path art))
      (hash-set! arts cp art)
      (when (and (string? amp) (not (equal? amp cp)))
        (hash-set! arts amp art))
      (for ([imp (in-list (k-module-artifact-imports art))])
        (visit! imp))))
  (visit! root-path)
  (values (hash-ref arts root-path) arts))

(define all-runtime-symbols
  '(bedrock_alloc bedrock_alloc_uninit bedrock_alloc_zeroed bedrock_realloc bedrock_free
    bedrock_arena_create bedrock_arena_alloc bedrock_arena_alloc_uninit bedrock_arena_reset bedrock_arena_destroy
    bedrock_shared_alloc bedrock_shared_inc bedrock_shared_dec bedrock_shared_ptr bedrock_shared_free
    bedrock_epoch_enter bedrock_epoch_exit bedrock_epoch_retire bedrock_epoch_reclaim bedrock_epoch_collect bedrock_epoch_stats
    bedrock_actor_init bedrock_actor_retain bedrock_actor_release bedrock_actor_stop bedrock_actor_is_stopped
    bedrock_actor_msg_new bedrock_actor_post bedrock_actor_ask bedrock_actor_drain bedrock_actor_set_workers
    bedrock_actor_sim_begin bedrock_actor_sim_end
    bedrock_cpu_features bedrock_suspend_yield bedrock_fiber_park bedrock_in_fiber
    bedrock_mutex_new bedrock_mutex_free bedrock_mutex_lock bedrock_mutex_trylock bedrock_mutex_unlock
    bedrock_cond_new bedrock_cond_free bedrock_cond_wait bedrock_cond_timedwait_ns bedrock_cond_signal bedrock_cond_broadcast))

(define (emit-c-runtime-source [syms #f])
  (define args
    (if (and syms (not (equal? syms all-runtime-symbols)))
        (list "emit-runtime" "--syms"
              (string-join (map (lambda (s) (if (symbol? s) (symbol->string s) s)) syms) ","))
        (list "emit-runtime")))
  (define-values (rc out err) (bedrockc-run args))
  (unless (zero? rc)
    (raise-bedrockc-err 'emit-c-runtime-source out err))
  out)

(define (resolve-build-target [spec "native"] #:march [march #f])
  (define args
    (append (list "target-info")
            (if spec (list "--target" (format "~a" spec)) '())
            (if march (list "--march" (format "~a" march)) '())))
  (define-values (rc out err) (bedrockc-run args))
  (unless (zero? rc)
    (raise-bedrockc-err 'resolve-build-target out err))
  (define d (read (open-input-string out)))
  (match d
    [(list 'target nm tr psz flags)
     (build-target nm tr "" psz flags)]
    [_ (error 'resolve-build-target "unexpected target-info output: ~a" out)]))

(define (target-clang-flags tgt)
  (define resolved
    (if (and (build-target? tgt) (null? (build-target-clang-flags tgt)))
        (resolve-build-target (build-target-name tgt))
        tgt))
  (build-target-clang-flags resolved))

(define (specialize-program root-art _arts
                            #:max-specializations [max-spec #f]
                            #:target [target #f])
  (define mp (k-module-artifact-mod-path root-art))
  (define eff-tgt (effective-target target))
  (define args
    (append (list "check" mp "--list-spec-fns")
            (if (eq? (current-unknown-mode) 'trap) (list "--unknown=trap") '())
            (if (current-rlimit) (list "--rlimit" (number->string (current-rlimit))) '())
            (if eff-tgt (list "--target" (format "~a" eff-tgt)) '())
            (max-spec-flags max-spec)))
  (define-values (rc out err) (run-bedrockc-env args))
  (unless (zero? rc)
    (raise-bedrockc-err 'specialize-program out err))
  (define fns
    (for/list ([l (in-list (string-split out "\n"))]
               #:when (non-empty-string? (string-trim l)))
      (spec-fn (string->symbol (string-trim l)))))
  (values (spec-prog mp fns #f (current-unknown-mode) (current-rlimit) eff-tgt)
          (k-module-artifact-audits root-art)
          (or (k-module-artifact-solver-version root-art) "Z3")))

(define (lower-to-core-ir sp #:checked? [checked? #f])
  (core-prog-handle (spec-prog-entry-path sp)
                    checked?
                    (spec-prog-unknown-mode sp)
                    (spec-prog-rlimit sp)
                    (spec-prog-target sp)))

(define (verify-core-prog cp)
  ;; `bedrockc` runs `verify_core_prog` on every build/profile/interp automatically.
  (define args
    (append (list "profile" (core-prog-handle-entry-path cp))
            (if (core-prog-handle-checked? cp) (list "--checked") '())
            (if (eq? (core-prog-handle-unknown-mode cp) 'trap) (list "--unknown=trap") '())
            (if (core-prog-handle-rlimit cp)
                (list "--rlimit" (number->string (core-prog-handle-rlimit cp)))
                '())
            (if (core-prog-handle-target cp)
                (list "--target" (format "~a" (core-prog-handle-target cp)))
                '())))
  (define-values (rc out err) (bedrockc-run args))
  (unless (zero? rc)
    (raise-bedrockc-err 'verify-core-prog out err))
  #t)

(define (emit-llvm-ir-cgus cp
                           #:max-fns-per-cgu [max-fns 240]
                           #:inline-small-limit [inline-lim 0]
                           #:target [target #f]
                           #:triple [triple #f]
                           #:datalayout [_datalayout #f]
                           #:ub-attrs? [ub-attrs? (current-ub-attrs?)])
  (define tmp-dir (make-temporary-directory "bedrock-cgus-~a"))
  (define eff-tgt (or target triple (core-prog-handle-target cp)))
  (define args
    (append (list "build" (core-prog-handle-entry-path cp)
                  "--emit-cgus-dir" (path->string tmp-dir)
                  "--max-fns-per-cgu" (number->string max-fns)
                  "--inline-small-limit" (number->string inline-lim))
            (if (not ub-attrs?) (list "--no-ub-attrs") '())
            (if (core-prog-handle-checked? cp) (list "--checked") '())
            (if (eq? (core-prog-handle-unknown-mode cp) 'trap) (list "--unknown=trap") '())
            (if eff-tgt (list "--target" (format "~a" eff-tgt)) '())))
  (dynamic-wind
    void
    (lambda ()
      (define-values (rc out err) (bedrockc-run args))
      (unless (zero? rc)
        (raise-bedrockc-err 'emit-llvm-ir-cgus out err))
      (define files (sort (directory-list tmp-dir #:build? #t) string<? #:key path->string))
      (for/list ([f (in-list files)])
        (cons (path->string (file-name-from-path f)) (file->string f))))
    (lambda ()
      (delete-directory/files tmp-dir))))

;; ============================================================================
;; `run-bedrock-tests` (Model in Racket + Native via `bedrockc test`)
;; ============================================================================

(define (run-bedrock-tests entry-path
                           #:mode [mode 'both]
                           #:checked? [checked? #f]
                           #:sanitize [sanitize #f]
                           #:extra-c [extra-c '()]
                           #:rlimit [rlimit #f]
                           #:filter [name-filter #f]
                           #:quiet? [quiet? #f])
  (unless (memq mode '(model native both))
    (error 'run-bedrock-tests "unsupported mode ~a (expected model, native, or both)" mode))
  (define root-path (canonicalize-mod-path entry-path))
  (define root-art (bedrockc-emit-artifact-from-file root-path #:rlimit (or rlimit (current-rlimit))))
  (define all-tests (k-module-artifact-tests root-art))
  (define selected-tests
    (if name-filter
        (filter (lambda (t) (string-contains? (symbol->string (d-test-name t)) name-filter))
                all-tests)
        all-tests))

  (define model-results '())
  (define model-pass 0)
  (define model-fail 0)

  (when (and (memq mode '(model both)) (pair? selected-tests))
    (unless quiet?
      (printf "=== Model tests (~a) ===\n" entry-path))
    (define mod-tests
      (dynamic-require `(submod ,(string->path root-path) bedrock-tests) 'bedrock-tests))
    (define selected-names (for/hasheq ([t (in-list selected-tests)]) (values (d-test-name t) #t)))
    (for ([entry (in-list mod-tests)]
          #:when (hash-has-key? selected-names (car entry)))
      (define tname (car entry))
      (define thunk (cdr entry))
      (define-values (ok? detail)
        (with-handlers ([exn:fail? (lambda (e) (values #f (exn-message e)))])
          (define res (thunk))
          (if res (values #t "") (values #f "test returned #f"))))
      (if ok?
          (begin
            (set! model-pass (+ model-pass 1))
            (unless quiet? (printf "  [PASS] (model) ~a\n" tname)))
          (begin
            (set! model-fail (+ model-fail 1))
            (unless quiet? (printf "  [FAIL] (model) ~a: ~a\n" tname detail))))
      (set! model-results (cons (list tname ok? detail) model-results))))

  (define native-results '())
  (define native-pass 0)
  (define native-fail 0)

  (when (and (memq mode '(native both)) (pair? selected-tests))
    (define eff-rlim (or rlimit (current-rlimit)))
    (define args
      (append (list "test" root-path "--mode=native")
              (if checked? (list "--checked") '())
              (if sanitize (list (format "--sanitize=~a" sanitize)) '())
              (append-map (lambda (cf) (list "--extra-c" (path->str cf))) extra-c)
              (if eff-rlim (list "--rlimit" (number->string eff-rlim)) '())
              (if name-filter (list "--filter" name-filter) '())))
    (define-values (rc out err) (bedrockc-run args))
    (unless quiet?
      (display out))
    (define seen (make-hasheq))
    (for ([line (in-list (string-split out "\n"))])
      (cond
        [(regexp-match #px"^  \\[PASS\\] \\(native\\) (.+)$" line)
         => (lambda (m) (hash-set! seen (string->symbol (string-trim (cadr m))) (cons #t "")))]
        [(regexp-match #px"^  \\[FAIL\\] \\(native\\) ([^:]+): (.*)$" line)
         => (lambda (m) (hash-set! seen (string->symbol (string-trim (cadr m))) (cons #f (caddr m))))]))
    (for ([t (in-list selected-tests)])
      (define tname (d-test-name t))
      (define rec (hash-ref seen tname #f))
      (cond
        [(and rec (car rec))
         (set! native-pass (+ native-pass 1))
         (set! native-results (cons (list tname #t "") native-results))]
        [rec
         (set! native-fail (+ native-fail 1))
         (set! native-results (cons (list tname #f (cdr rec)) native-results))]
        [else
         (define msg (string-trim (if (non-empty-string? (string-trim err)) err out)))
         (set! native-fail (+ native-fail 1))
         (set! native-results (cons (list tname #f msg) native-results))]))
    (when (and (not (zero? rc)) (zero? native-fail))
      (set! native-fail (+ native-fail 1))))

  (hash 'test-count     (length selected-tests)
        'model-passed   model-pass
        'model-failed   model-fail
        'model-results  (reverse model-results)
        'native-passed  native-pass
        'native-failed  native-fail
        'native-results (reverse native-results)))

;; ============================================================================
;; Batch Core IR Interpreter Shim (`bedrockc interp --batch`)
;; ============================================================================

;; Deterministic host memory tracker whose allocated addresses match
;; `InterpMem::alloc_block` in `compiler/src/kernel/core_interp.rs` byte-for-byte!
(struct interp-mem (next-addr-box blocks-box) #:mutable)
;; Each block: (vector base size align bytes-buf)

(define (align-up-int a al)
  (define r (remainder a al))
  (if (zero? r) a (+ a (- al r))))

(define current-active-batch-sess (make-parameter #f))

(define (make-interp-mem)
  (interp-mem (box #x00100000) (box '())))

(define (mem-alloc! mem size [align 8])
  (define sess (current-active-batch-sess))
  (cond
    [sess
     (define logical (max 1 size))
     (define r (batch-cmd! sess (format "ALLOC ~a ~a ~a" logical align (bytes->hex (make-bytes logical 0)))))
     (match r
       [(list 'ptr addr) addr]
       [_ (error 'mem-alloc! "live ALLOC failed: ~v" r)])]
    [else
     (define eff-align (max 16 align))
     (define logical (max 1 size))
     (define base (align-up-int (unbox (interp-mem-next-addr-box mem)) eff-align))
     (define span (align-up-int logical 16))
     (set-box! (interp-mem-next-addr-box mem) (+ base span 64))
     (define blk (vector base logical align (make-bytes logical 0)))
     (set-box! (interp-mem-blocks-box mem) (append (unbox (interp-mem-blocks-box mem)) (list blk)))
     base]))

(define (mem-free! mem addr)
  (define sess (current-active-batch-sess))
  (cond
    [sess
     (define r (batch-cmd! sess (format "FREE ~a" addr)))
     (unless (equal? r '(ok))
       (error 'mem-free! "live FREE failed: ~v" r))]
    [else
     (set-box! (interp-mem-blocks-box mem)
               (filter (lambda (blk) (not (= (vector-ref blk 0) addr)))
                       (unbox (interp-mem-blocks-box mem))))]))

(define (mem-find-block mem addr len)
  (for/first ([blk (in-list (unbox (interp-mem-blocks-box mem)))]
              #:when (and (>= addr (vector-ref blk 0))
                          (<= (+ (- addr (vector-ref blk 0)) len) (vector-ref blk 1))))
    (cons blk (- addr (vector-ref blk 0)))))

(define (mem-write-bytes! mem addr bs)
  (define sess (current-active-batch-sess))
  (cond
    [sess
     (define r (batch-cmd! sess (format "WRITE ~a ~a" addr (bytes->hex bs))))
     (unless (equal? r '(ok))
       (error 'mem-write-bytes! "live WRITE failed: ~v" r))]
    [else
     (define found (mem-find-block mem addr (bytes-length bs)))
     (unless found (error 'mem-write-bytes! "address 0x~x out of bounds" addr))
     (bytes-copy! (vector-ref (car found) 3) (cdr found) bs)]))

(define (mem-read-bytes mem addr len)
  (define sess (current-active-batch-sess))
  (cond
    [sess
     (define r (batch-cmd! sess (format "READ ~a ~a" addr len)))
     (match r
       [(list 'bytes hex) (hex->bytes hex)]
       [_ (error 'mem-read-bytes "live READ failed: ~v" r)])]
    [else
     (define found (mem-find-block mem addr len))
     (unless found (error 'mem-read-bytes "address 0x~x out of bounds" addr))
     (subbytes (vector-ref (car found) 3) (cdr found) (+ (cdr found) len))]))

(define (mem-read-u32 mem addr)
  (integer-bytes->integer (mem-read-bytes mem addr 4) #f #f))

(define (mem-write-u32! mem addr v)
  (mem-write-bytes! mem addr (integer->integer-bytes (bitwise-and v #xffffffff) 4 #f #f)))

(define (mem-read-u64 mem addr)
  (integer-bytes->integer (mem-read-bytes mem addr 8) #f #f))

(define (mem-write-u64! mem addr v)
  (mem-write-bytes! mem addr (integer->integer-bytes (bitwise-and v #xffffffffffffffff) 8 #f #f)))

(define (bytes->hex bs)
  (define out (open-output-string))
  (for ([b (in-bytes bs)])
    (when (< b 16) (write-char #\0 out))
    (display (number->string b 16) out))
  (get-output-string out))

(define (hex->bytes s)
  (define n (quotient (string-length s) 2))
  (define out (make-bytes n 0))
  (for ([i (in-range n)])
    (bytes-set! out i (string->number (substring s (* 2 i) (* 2 (+ i 1))) 16)))
  out)

(define (core-val->signed bits v)
  (define mask (- (arithmetic-shift 1 bits) 1))
  (define u (bitwise-and v mask))
  (if (>= u (arithmetic-shift 1 (- bits 1)))
      (- u (arithmetic-shift 1 bits))
      u))

;; Persistent batch-session pool keyed by `core-prog-handle`
(struct batch-sess (proc out-port in-port err-port))
(define batch-pool (make-hash))
(define batch-pool-order '())

(define (close-batch-sess! s)
  (with-handlers ([exn:fail? void])
    (displayln "QUIT" (batch-sess-in-port s))
    (flush-output (batch-sess-in-port s))
    (close-output-port (batch-sess-in-port s)))
  (with-handlers ([exn:fail? void]) (close-input-port (batch-sess-out-port s)))
  (with-handlers ([exn:fail? void]) (close-input-port (batch-sess-err-port s)))
  (with-handlers ([exn:fail? void]) (subprocess-kill (batch-sess-proc s) #t)))

(define (get-or-start-batch-sess! cp)
  (define existing (hash-ref batch-pool cp #f))
  (cond
    [(and existing (eq? (subprocess-status (batch-sess-proc existing)) 'running))
     existing]
    [else
     (when existing (close-batch-sess! existing))
     ;; Evict oldest if pool > 6
     (when (>= (length batch-pool-order) 6)
       (define oldest (car batch-pool-order))
       (set! batch-pool-order (cdr batch-pool-order))
       (define os (hash-ref batch-pool oldest #f))
       (when os (close-batch-sess! os) (hash-remove! batch-pool oldest)))
     (define bin (find-bedrockc-bin))
     (define args
       (append (list "interp" (core-prog-handle-entry-path cp) "--batch")
               (if (core-prog-handle-checked? cp) (list "--checked") '())
               (if (eq? (core-prog-handle-unknown-mode cp) 'trap) (list "--unknown=trap") '())
               (if (core-prog-handle-rlimit cp)
                   (list "--rlimit" (number->string (core-prog-handle-rlimit cp)))
                   '())
               (if (core-prog-handle-target cp)
                   (list "--target" (format "~a" (core-prog-handle-target cp)))
                   '())))
     (define-values (proc out-p in-p err-p)
       (apply subprocess #f #f #f bin args))
     (define s (batch-sess proc out-p in-p err-p))
     (hash-set! batch-pool cp s)
     (set! batch-pool-order (append batch-pool-order (list cp)))
     s]))

(define (batch-cmd! sess line)
  (displayln line (batch-sess-in-port sess))
  (flush-output (batch-sess-in-port sess))
  (define resp (read (batch-sess-out-port sess)))
  (when (eof-object? resp)
    (define err-txt (port->string (batch-sess-err-port sess)))
    (error 'core-interp-prog "bedrockc interp exited unexpectedly: ~a" (string-trim err-txt)))
  resp)

(define (format-arg-for-batch v)
  (cond
    [(boolean? v) (if v "1" "0")]
    [(exact-integer? v) (number->string v)]
    [(flonum? v)
     (cond [(not (= v v)) "+nan.0"]
           [(equal? v +inf.0) "+inf.0"]
           [(equal? v -inf.0) "-inf.0"]
           [else (number->string v)])]
    [(real? v) (number->string (exact->inexact v))]
    [else (format "~a" v)]))

(define (core-interp-prog cp fn-name args #:mem [mem #f] #:c-imports [c-imports #f])
  (define sess (get-or-start-batch-sess! cp))
  (define r-reset (batch-cmd! sess "RESET"))
  (unless (equal? r-reset '(ok))
    (error 'core-interp-prog "reset failed: ~v" r-reset))
  (define use-mem (or mem (make-interp-mem)))
  (when mem
    (for ([blk (in-list (unbox (interp-mem-blocks-box mem)))])
      (define expected-base (vector-ref blk 0))
      (define sz (vector-ref blk 1))
      (define al (vector-ref blk 2))
      (define bs (vector-ref blk 3))
      (define r-alloc (batch-cmd! sess (format "ALLOC ~a ~a ~a" sz al (bytes->hex bs))))
      (match r-alloc
        [(list 'ptr got-addr)
         (unless (= got-addr expected-base)
           (error 'core-interp-prog "interp mem address mismatch: host=0x~x rust=0x~x"
                  expected-base got-addr))]
        [_ (error 'core-interp-prog "ALLOC failed: ~v" r-alloc)])))
  (define fn-str (if (symbol? fn-name) (symbol->string fn-name) fn-name))
  (define arg-strs (map format-arg-for-batch args))
  (define call-line (string-join (cons "CALL" (cons fn-str arg-strs)) " "))
  (let loop ([resp (batch-cmd! sess call-line)])
    (match resp
      [(list* 'c-call cname cargs)
       (define cb (and c-imports (hash-ref c-imports (string->symbol cname) #f)))
       (cond
         [cb
          (define-values (cb-ok? cb-res)
            (with-handlers ([exn:fail? (lambda (e) (values #f (exn-message e)))])
              (values #t (parameterize ([current-active-batch-sess sess])
                           (apply cb cargs)))))
          (if cb-ok?
              (let ([ret-line (if (void? cb-res)
                                  "CRET"
                                  (format "CRET ~a" (format-arg-for-batch cb-res)))])
                (loop (batch-cmd! sess ret-line)))
              (loop (batch-cmd! sess (format "CERR ~a" cb-res))))]
         [else
          (loop (batch-cmd! sess (format "CERR no C import handler provided for `~a`" cname)))])]
      [(cons 'ok vals)
       (when mem
         (for ([blk (in-list (unbox (interp-mem-blocks-box mem)))])
           (define base (vector-ref blk 0))
           (define sz (vector-ref blk 1))
           (define r-read (batch-cmd! sess (format "READ ~a ~a" base sz)))
           (match r-read
             [(list 'bytes hex) (bytes-copy! (vector-ref blk 3) 0 (hex->bytes hex))]
             [_ (error 'core-interp-prog "READ failed: ~v" r-read)])))
       (values vals use-mem)]
      [(list 'trap msg)
       (raise (exn:bedrock-trap (format "Core IR trap: ~a" msg) (current-continuation-marks)))]
      [(list 'err msg)
       (error 'core-interp-prog "~a" msg)]
      [_
       (error 'core-interp-prog "unexpected interp response: ~v" resp)])))

;; CLI entrypoint used by `bedrock/test-runner.rkt` when invoking `lang-maker test <module.rkt>`
(module+ main
  (define argv (vector->list (current-command-line-arguments)))
  (match argv
    [(cons "test" rest)
     (define mode 'both)
     (define checked? #f)
     (define sanitize #f)
     (define extra-c '())
     (define rlimit #f)
     (define name-filter #f)
     (define entry #f)
     (let loop ([as rest])
       (match as
         ['() (void)]
         [(list* "--mode" m more) (set! mode (string->symbol m)) (loop more)]
         [(list* (regexp #px"^--mode=(.+)$" (list _ m)) more) (set! mode (string->symbol m)) (loop more)]
         [(list* "--checked" more) (set! checked? #t) (loop more)]
         [(list* "--sanitize" s more) (set! sanitize (string->symbol s)) (loop more)]
         [(list* (regexp #px"^--sanitize=(.+)$" (list _ s)) more) (set! sanitize (string->symbol s)) (loop more)]
         [(list* "--extra-c" f more) (set! extra-c (append extra-c (list f))) (loop more)]
         [(list* "--rlimit" n more) (set! rlimit (string->number n)) (loop more)]
         [(list* "--filter" s more) (set! name-filter s) (loop more)]
         [(list* f more) (set! entry f) (loop more)]))
     (unless entry
       (eprintf "Usage: lang-maker test <module.rkt> [--mode model|native|both] [--checked] [--sanitize=address|thread] [--filter <substr>] [--extra-c <f>] [--rlimit <N>]\n")
       (exit 1))
     (define res (run-bedrock-tests entry
                                    #:mode mode
                                    #:checked? checked?
                                    #:sanitize sanitize
                                    #:extra-c extra-c
                                    #:rlimit rlimit
                                    #:filter name-filter))
     (when (or (> (hash-ref res 'model-failed) 0)
               (> (hash-ref res 'native-failed) 0))
       (exit 1))]
    [_
     (define-values (rc out err) (bedrockc-run argv))
     (display out)
     (display err (current-error-port))
     (exit rc)]))
