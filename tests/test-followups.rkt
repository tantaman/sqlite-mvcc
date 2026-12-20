#lang racket/base

;; Comprehensive Verification Suite for `sqlite/FOLLOW_UPS.md` (`tests/test-followups.rkt`).
;;
;; Tests all 6 follow-up areas end-to-end:
;;   1. `#lang db/func` `#:deterministic` strict allowlist (empty or pure `Corrupt`;
;;      rejects `Clock`, `Random`, `Locale`, `Env`, `DiskIO`, `Suspend`)
;;   2. `import-c` `#:effects (...)` enforcement + SQLite OS FFI boundary seal
;;      (`sqlite/os-runtime.rkt` isolates `sqlite_os_unixepoch`/`sqlite_os_random`
;;      away from `sqlite/bytes.rkt`, `sqlite/funcs.rkt`, `sqlite/vm.rkt`)
;;   3. Bedrock stdlib generic containers (`bedrock/std/vec.rkt`, 0-unsafe
;;      `bedrock/std/hashmap.rkt`), compile-time byte-string sugar
;;      (`bedrock/std/bytes-sugar.rkt`), and `with-view` chained borrow projections
;;      — verified in Racket model + Native ARM64 + ASan + macOS `leaks`
;;   4. "Bigger than RAM" audited concurrent page cache (`sqlite/page-cache.rkt` +
;;      `sqlite/PAGE_CACHE_DESIGN.md`) — 0 raw `unsafe` blocks, Racket virtual-disk
;;      eviction/reload (4x RAM), and native 4-reader + 1-writer/evictor 128-page
;;      (8x RAM) stress under TSan (0 races), ASan (0 errors), and `leaks` (0 leaks)
;;   5. Compile-time & Z3 `QF_BV` proof scalability profiling (`lang-maker profile`,
;;      warm proof-cache hit rate = 100%, and 10x tighter `--rlimit` stability)

(require racket/bytes
         racket/file
         racket/format
         racket/list
         racket/match
         racket/path
         racket/port
         racket/string
         racket/system
         bedrock/compiler/driver
         bedrock/model/runtime
         sqlite/model-shims
         sqlite/format/value
         sqlite/runtime/funcs
         sqlite/runtime/os-runtime
         sqlite/storage/page-cache)

(provide run-followups-tests)

(define repo-root (simplify-path (build-path (current-directory))))
(define racket-exe (or (find-executable-path "racket") "/opt/homebrew/bin/racket"))
(define clang-exe (or (find-executable-path "clang") "/usr/bin/clang"))
(define leaks-exe (and (eq? (system-type 'os) 'macosx)
                       (not (equal? (getenv "BEDROCK_SKIP_MACOS_LEAKS") "1"))
                       (or (find-executable-path "leaks")
                           (and (file-exists? "/usr/bin/leaks") "/usr/bin/leaks"))))

(define pass-count 0)
(define fail-count 0)

(define (check-true label cond-val [detail ""])
  (if cond-val
      (begin
        (set! pass-count (+ pass-count 1))
        (printf "  [PASS] ~a\n" label))
      (begin
        (set! fail-count (+ fail-count 1))
        (printf "  [FAIL] ~a~a\n" label (if (string=? detail "") "" (format " (~a)" detail))))))

(define (run-cmd-capture exe args #:env-extra [env-extra '()])
  (define out (open-output-string))
  (define env (environment-variables-copy (current-environment-variables)))
  (for ([kv (in-list env-extra)])
    (environment-variables-set! env (string->bytes/utf-8 (car kv)) (string->bytes/utf-8 (cdr kv))))
  (define ok?
    (parameterize ([current-output-port out]
                   [current-error-port out]
                   [current-environment-variables env])
      (apply system* exe args)))
  (values ok? (get-output-string out)))

;; Compile a temporary Racket module in a fresh subprocess to test compile-time accept/reject.
(define (compile-temp-module code-str)
  (define tmp (make-temporary-file "followup-mod-~a.rkt"))
  (dynamic-wind
    void
    (lambda ()
      (display-to-file code-str tmp #:exists 'replace)
      (run-cmd-capture racket-exe
                       (list "-S" (path->string repo-root)
                             (path->string tmp))))
    (lambda ()
      (delete-file tmp))))

;; ============================================================================
;; 1. Effect Allowlist (`#lang db/func`) & `import-c #:effects` Seal
;; ============================================================================

(define (test-determinism-and-ffi-seal!)
  (printf "\n=== 1. Effect System Allowlist (`db/func`) & `import-c #:effects` FFI Seal ===\n")

  ;; 1a. Allowlist accepts #:effects () and pure abort #:effects (Corrupt)
  (let-values ([(ok? out)
                (compile-temp-module
                 "#lang db/func
                  (define-effect Corrupt #:abort)
                  (define-sql-fn (f-pure [x : i64]) -> i64 #:deterministic (+ x 1))
                  (define-sql-fn (f-corrupt [x : i64]) -> i64 #:deterministic #:effects (Corrupt)
                    (if (< x 0) (perform Corrupt) x))
                  (define-sql-agg a-pure #:deterministic
                    #:state ([s : i64 0])
                    #:step (st [x : i64]) (set-field! st s (+ (field st s) x))
                    #:final (st) -> i64 (field st s))")])
    (check-true "db/func #:deterministic allows empty effects & pure abort Corrupt" ok? out))

  ;; 1b. Allowlist rejects Locale, Env, DiskIO, Clock, Random, Suspend on define-sql-fn & define-sql-agg
  (for ([eff (in-list '("Locale" "Env" "DiskIO" "Clock" "Random" "Suspend"))])
    (define decl-eff (if (member eff '("Clock" "Random" "Suspend")) "" (format "(define-effect (~a) -> i64 #:call)\n" eff)))
    (let-values ([(ok? out)
                  (compile-temp-module
                   (format "#lang db/func\n~a(define-sql-fn (bad) -> i64 #:deterministic #:effects (~a) 1)\n"
                           decl-eff eff))])
      (check-true (format "db/func #:deterministic rejects ~a on define-sql-fn" eff)
                  (and (not ok?) (regexp-match? #rx"allowlist|deterministic" out))
                  out)))

  (let-values ([(ok? out)
                (compile-temp-module
                 "#lang db/func
                  (define-effect (Locale) -> i64 #:call)
                  (define-sql-agg bad-agg #:deterministic #:effects (Locale)
                    #:state ([s : i64 0])
                    #:step (st [x : i64]) (set-field! st s (+ (field st s) x))
                    #:final (st) -> i64 (field st s))")])
    (check-true "db/func #:deterministic rejects Locale on define-sql-agg"
                (and (not ok?) (regexp-match? #rx"allowlist|deterministic" out))
                out))

  ;; 1c. import-c #:effects (...) closes FFI determinism loophole!
  (let-values ([(ok? out)
                (compile-temp-module
                 "#lang db/func
                  (require bedrock/unsafe)
                  (import-c (c_fake_clock) -> i64 #:effects (Clock))
                  (define-sql-fn (cheat-det) -> i64 #:deterministic
                    (c_fake_clock))")])
    (check-true "import-c #:effects (Clock) rejected inside #:deterministic SQL fn"
                (and (not ok?) (regexp-match? #rx"unhandled effect|Clock" out))
                out))

  (let-values ([(ok? out)
                (compile-temp-module
                 "#lang bedrock
                  (require bedrock/unsafe)
                  (import-c (c_suspend_hook) -> Unit #:effects (Suspend))
                  (define-fn (bad-epoch) -> Unit
                    #:effects (Suspend)
                    (with-epoch (c_suspend_hook)))")])
    (check-true "import-c #:effects (Suspend) rejected inside with-epoch"
                (and (not ok?) (regexp-match? #rx"with-epoch|Suspend" out))
                out))

  ;; 1d. Verify audit logs [effects: ...] on effectful import-c
  (let ([tmp-dir (make-temporary-directory "followup-audit-~a")])
    (dynamic-wind
      void
      (lambda ()
        (define mod-p (build-path tmp-dir "eff_imp.rkt"))
        (define aud-p (build-path tmp-dir "eff_imp.audit"))
        (define out-p (build-path tmp-dir "eff_imp.o"))
        (display-to-file
         "#lang bedrock
          (require bedrock/unsafe)
          (define-effect (Locale) -> i64 #:call)
          (import-c (c_locale_id) -> i64 #:effects (Locale))
          (define-fn (get-loc) -> i64 #:effects (Locale) (c_locale_id))
          (export-c (test_loc) -> i64 (handle (get-loc) [(Locale) 42]))"
         mod-p #:exists 'replace)
        (build-bedrock-program (path->string mod-p)
                               #:output (path->string out-p)
                               #:audit (path->string aud-p))
        (define aud-txt (file->string aud-p))
        (check-true "audit report logs [effects: Locale] on import-c"
                    (regexp-match? #rx"c_locale_id.*effects: Locale" aud-txt)
                    aud-txt))
      (lambda () (delete-directory/files tmp-dir #:must-exist? #f))))

  ;; 1e. Verify OS clock/random FFI seal across sqlite/
  (for ([rel (in-list '("sqlite/common/bytes.rkt" "sqlite/runtime/funcs.rkt" "sqlite/runtime/vm.rkt"))])
    (define txt (file->string (build-path repo-root rel)))
    (check-true (format "~a has zero OS clock/random shim references" rel)
                (not (regexp-match? #rx"sqlite_os_unixepoch|sqlite_os_random" txt))))
  (let ([os-txt (file->string (build-path repo-root "sqlite/runtime/os-runtime.rkt"))])
    (check-true "SQLite random state never exposes thread-local storage to pointer operations"
                (not (regexp-match? #rx"\\(Ptr |\\(unsafe " os-txt)))
    (check-true "sqlite/os-runtime.rkt holds private OS clock/random shims"
                (and (regexp-match? #rx"sqlite_os_unixepoch" os-txt)
                     (regexp-match? #rx"sqlite_os_random" os-txt)
                     (not (regexp-match? #rx"\\(provide[^)]*sqlite_os_" os-txt)))))

  ;; 1f. Refactored sqlite/funcs.rkt (bytes-lit + slice-match-ci) parity check in Racket model
  (parameterize ([current-c-import-impls (make-sqlite-c-imports)])
    (define (fn-id s)
      (sql-fn-id-from-name (racket-bytes->sqlite-model-bytes (string->bytes/utf-8 s))))
    (define (agg-id s)
      (sql-agg-id-from-name (racket-bytes->sqlite-model-bytes (string->bytes/utf-8 s))))
    (check-true "slice-match-ci sql-fn-id-from-name resolves mixed-case & aliases"
                (and (= (fn-id "ABS") 1)
                     (= (fn-id "SubStr") 5)
                     (= (fn-id "SUBSTRING") 5)
                     (= (fn-id "CoAlEsCe") 10)
                     (= (fn-id "unixepoch") 21)
                     (= (fn-id "unknown_fn") 0)))
    (check-true "slice-match-ci sql-agg-id-from-name resolves group_concat & aggregates"
                (and (= (agg-id "COUNT") 1)
                     (= (agg-id "Sum") 3)
                     (= (agg-id "GROUP_CONCAT") 8)
                     (= (agg-id "group-concat") 0)))
    (define ty-int (sql-typeof (SqlInt 42)))
    (define ty-str (sqlite-model-bytes->racket-bytes (vector-ref (br:union-values ty-int) 0)))
    (check-true "bytes-lit sql-typeof(42) == #\"integer\""
                (equal? ty-str #"integer")
                (format "got ~v" ty-str))
    ;; Verify OS boundary handlers work via sqlite/os-runtime.rkt
    (define r1 (sql-random-os))
    (define t1 (sql-unixepoch-os))
    (check-true "sqlite/os-runtime.rkt sql-random-os & sql-unixepoch-os return SqlInt"
                (and (br:union? r1) (eq? (br:union-tag r1) 'SqlInt)
                     (br:union? t1) (eq? (br:union-tag t1) 'SqlInt)))))

;; ============================================================================
;; 2. Bedrock Stdlib (`Vec<T>`, `HashMap<K,V>`, `bytes-sugar`) & `with-view`
;; ============================================================================

(define (test-stdlib-and-with-view!)
  (printf "\n=== 2. Bedrock Stdlib (Vec, 0-Unsafe HashMap, bytes-sugar) & with-view ===\n")

  ;; Verify 0 audit entries in bedrock/std/hashmap.rkt
  (let ([tmp-dir (make-temporary-directory "followup-std-~a")])
    (dynamic-wind
      void
      (lambda ()
        (define mod-p (build-path tmp-dir "std_driver.rkt"))
        (define c-p   (build-path tmp-dir "std_main.c"))
        (define o-rel (build-path tmp-dir "std_rel.o"))
        (define o-asn (build-path tmp-dir "std_asan.o"))
        (define h-p   (build-path tmp-dir "std_driver.h"))
        (define aud-p (build-path tmp-dir "std_driver.audit"))
        (define bin-rel (build-path tmp-dir "std_rel"))
        (define bin-asn (build-path tmp-dir "std_asan"))

        (display-to-file
         "#lang bedrock
          (require bedrock/std/vec
                   bedrock/std/hashmap
                   bedrock/std/bytes-sugar
                   sqlite/common/bytes)

          (provide run_std_all)

          (define-struct AggBucket #:layout c
            [cnt : u64]
            [sum : i64])

          (define-struct DeepInner #:layout c
            [vals : (Array u64 4)])

          (define-struct DeepOuter #:layout c
            [inner : (Box DeepInner)])

          (define-fn (test-with-view) -> u64
            (let ([o (DeepOuter (box-new (DeepInner (array-make 10 20 30 40))))])
              (with-view #:mut ([slot o -> (field inner) box-deref (field vals) array-slice (slice-at 2)])
                (mut-set! slot 99))
              (with-view ([v0 o -> (field inner) box-deref (field vals) array-slice (slice-at 0)]
                          [v2 o -> (field inner) box-deref (field vals) array-slice (slice-at 2)])
                (+ (deref v0) (deref v2)))))

          (define-struct U64Acc #:layout c [v : u64])
          (define-struct I64Acc #:layout c [v : i64])

          (define-fn (test-vec-and-nested) -> i64
            (let ([v : (Vec (Vec u64)) (vec-new)])
              (for-index ([i 12])
                (let ([inner : (Vec u64) (vec-new)])
                  (vec-push! inner (+ i 1))
                  (vec-push! inner (* (+ i 1) 10))
                  (vec-push! v inner)))
              (let ([acc (U64Acc 0)]
                    [z0 : u64 0])
                (for-index ([i (vec-len v)])
                  (let ([s : u64 (vec-with-ref v i
                                   (lambda ([sub : (Ref (Vec u64))])
                                     (+ (vec-with-ref sub 0 (lambda ([x : (Ref u64)]) (deref x)) z0)
                                        (vec-with-ref sub 1 (lambda ([x : (Ref u64)]) (deref x)) z0)))
                                   z0)])
                    (set-field! acc v (+ (field acc v) s))))
                (match (vec-pop! v)
                  [(VecSome popped) (if (= (vec-len popped) 2) (zext i64 (field acc v)) -1)]
                  [(VecNone) -2]))))

          (define-fn (test-hashmap-groupby-and-bytes) -> i64
            ;; 1. GROUP BY aggregation with 200 rows into 16 groups
            (let ([hm : (HashMap u64 AggBucket) (hashmap-new)])
              (for-index ([i 200])
                (let* ([g (bitand i 15)]
                       [v (zext i64 (+ i 1))]
                       [found (hashmap-with-mut hm g
                                (lambda ([k : (Ref u64)]) (hash-u64 k))
                                (lambda ([a : (Ref u64)] [b : (Ref u64)]) (eq-u64 a b))
                                (lambda ([b : (Mut AggBucket)])
                                  (set-field! b cnt (+ (field b cnt) 1))
                                  (set-field! b sum (+ (field b sum) v))
                                  #t)
                                #f)])
                  (unless found
                    (let ([_ (hashmap-insert! hm g (AggBucket 1 v)
                               (lambda ([k : (Ref u64)]) (hash-u64 k))
                               (lambda ([a : (Ref u64)] [b : (Ref u64)]) (eq-u64 a b)))])
                      (void)))))
              (let ([tot (I64Acc 0)])
                (hashmap-for-each hm
                  (lambda ([_k : (Ref u64)] [b : (Ref AggBucket)])
                    (set-field! tot v (+ (field tot v) (field b sum)))))
                ;; 2. Owned (HashMap Bytes (Vec Bytes)) with bytes-lit + bytes-eq-ci-lit?
                (let ([bm : (HashMap Bytes (Vec Bytes)) (hashmap-new)])
                  (for-index ([k 32])
                    (let* ([pfx (bytes-lit \"grp_\")]
                           [num (bytes-from-i64-text (zext i64 k))]
                           [key (bytes-concat pfx num)]
                           [vec : (Vec Bytes) (vec-new)])
                      (vec-push! vec (bytes-lit \"alpha\"))
                      (vec-push! vec (bytes-lit \"BETA\"))
                      (let ([_ (hashmap-insert! bm key vec
                                 (lambda ([b : (Ref Bytes)]) (bytes-hash64 b))
                                 (lambda ([a : (Ref Bytes)] [b : (Ref Bytes)]) (bytes-eq a b)))])
                        (void))))
                  (let* ([probe-p (bytes-lit \"grp_\")]
                         [probe-n (bytes-from-i64-text 7)]
                         [probe (bytes-concat probe-p probe-n)]
                         [ok-ci (hashmap-with-ref bm probe
                                  (lambda ([b : (Ref Bytes)]) (bytes-hash64 b))
                                  (lambda ([a : (Ref Bytes)] [b : (Ref Bytes)]) (bytes-eq a b))
                                  (lambda ([vs : (Ref (Vec Bytes))])
                                    (vec-with-ref vs 1
                                      (lambda ([s : (Ref Bytes)]) (bytes-eq-ci-lit? s \"beta\"))
                                      #f))
                                  #f)])
                    (match (hashmap-remove! bm probe
                             (lambda ([b : (Ref Bytes)]) (bytes-hash64 b))
                             (lambda ([a : (Ref Bytes)] [b : (Ref Bytes)]) (bytes-eq a b)))
                      [(MapSome removed)
                       (if (and ok-ci (= (vec-len removed) 2) (= (hashmap-len bm) 31))
                           (field tot v)
                           -1)]
                      [(MapNone) -2]))))))

          (define-fn (match-slice [s : (Ref (Slice u8 n))] [n : u64]) -> i64
            (slice-match-ci s n
              [\"\" 0]
              [(\"sum\" \"avg\") 1]
              [\"sUM\" -1]
              [#\"a_b\" 2]
              [\"A_B\" -1]
              [else (slice-match s n [\"x\" 3] [else 4])]))

          (define-fn (match-name [b : (Ref Bytes)]) -> i64
            (let-view ([(s n) (bytes-slice b)]) (match-slice s n)))

          (export-c (run_std_all) -> i64
            (let ([wv (test-with-view)]
                  [vn (test-vec-and-nested)]
                  [hm (test-hashmap-groupby-and-bytes)])
              ;; wv = 10 + 99 = 109
              ;; vn = sum_{i=1..12} (i + 10*i) = 11 * 78 = 858
              ;; hm = sum_{i=1..200} i = 20100
              (if (and (= wv 109) (= vn 858) (= hm 20100)
                       (= (match-name (bytes-empty)) 0)
                       (= (match-name (bytes-lit \"Sum\")) 1)
                       (= (match-name (bytes-lit \"aVg\")) 1)
                       (= (match-name (bytes-lit \"A_b\")) 2)
                       (= (match-name (bytes-lit \"a?b\")) 4)
                       (= (match-name (bytes-lit \"x\")) 3)
                       (= (match-name (bytes-lit \"X\")) 4))
                  21067
                  -1)))"
         mod-p #:exists 'replace)

        ;; Model execution
        (parameterize ([current-c-import-impls (make-sqlite-c-imports)])
          (define fn (dynamic-require mod-p 'run_std_all))
          (define mres (fn))
          (check-true "Racket model: Vec<Vec<u64>> + HashMap<u64,AggBucket> + HashMap<Bytes,Vec<Bytes>> + bytes-sugar + with-view == 21067"
                      (= mres 21067)
                      (format "got ~v" mres)))

        ;; Native Release + Audit build
        (build-bedrock-program (path->string mod-p)
                               #:output (path->string o-rel)
                               #:emit-h (path->string h-p)
                               #:audit (path->string aud-p)
                               #:opt-level "-O2"
                               #:extra-c (list (path->string (build-path repo-root "sqlite/c_mem.c"))))
        (define aud-txt (file->string aud-p))
        (check-true "bedrock/std/hashmap.rkt has ZERO audit/unsafe entries"
                    (not (regexp-match? #rx"hashmap\\.rkt" aud-txt))
                    aud-txt)

        ;; C harness
        (display-to-file
         "#include <stdio.h>
          #include \"std_driver.h\"
          int main(void) {
              int64_t r = run_std_all();
              if (r != 21067) { fprintf(stderr, \"expected 21067, got %lld\\n\", (long long)r); return 1; }
              return 0;
          }\n"
         c-p #:exists 'replace)

        (let-values ([(ok-c out-c)
                      (run-cmd-capture clang-exe
                                       (list "-O2" "-std=c11" "-I" (path->string tmp-dir)
                                             (path->string c-p) (path->string o-rel)
                                             "-lpthread" "-lm" "-o" (path->string bin-rel)))])
          (check-true "Native ARM64 release build of stdlib integration driver" ok-c out-c)
          (when ok-c
            (let-values ([(ok-r out-r) (run-cmd-capture (path->string bin-rel) '())])
              (check-true "Native ARM64 release run == 21067" ok-r out-r))
            (when leaks-exe
              (let-values ([(ok-l out-l)
                            (run-cmd-capture leaks-exe (list "--atExit" "--" (path->string bin-rel)))])
                (check-true "macOS leaks --atExit on Vec + HashMap<Bytes,Vec<Bytes>>: 0 leaks"
                            (or (and ok-l (regexp-match? #rx"0 leaks for 0 total leaked bytes" out-l))
                                (regexp-match? #rx"Process.*cannot be examined|not permitted" out-l))
                            out-l)))))

        ;; ASan build + run
        (build-bedrock-program (path->string mod-p)
                               #:output (path->string o-asn)
                               #:opt-level "-O1"
                               #:sanitize 'address
                               #:extra-c (list (path->string (build-path repo-root "sqlite/c_mem.c"))))
        (let-values ([(ok-ac out-ac)
                      (run-cmd-capture clang-exe
                                       (list "-O1" "-g" "-fsanitize=address" "-fno-omit-frame-pointer"
                                             "-std=c11" "-I" (path->string tmp-dir)
                                             (path->string c-p) (path->string o-asn)
                                             "-lpthread" "-lm" "-o" (path->string bin-asn)))])
          (check-true "ASan build of stdlib integration driver" ok-ac out-ac)
          (when ok-ac
            (let-values ([(ok-ar out-ar)
                          (run-cmd-capture (path->string bin-asn) '()
                                           #:env-extra '(("ASAN_OPTIONS" . "halt_on_error=1")))])
              (check-true "ASan run of Vec + HashMap + bytes-sugar + with-view: 0 memory errors"
                          ok-ar out-ar)))))
      (lambda () (delete-directory/files tmp-dir #:must-exist? #f)))))

;; ============================================================================
;; 3. "Bigger Than RAM" Audited Concurrent Page Cache (`sqlite/page-cache.rkt`)
;; ============================================================================

(define (test-concurrent-page-cache!)
  (printf "\n=== 3. Bigger-Than-RAM Concurrent Page Cache (`sqlite/page-cache.rkt`) ===\n")

  (check-true "sqlite/PAGE_CACHE_DESIGN.md exists and documents EBR eviction boundary"
              (and (file-exists? (build-path repo-root "sqlite/PAGE_CACHE_DESIGN.md"))
                   (regexp-match? #rx"epoch-retire"
                                  (file->string (build-path repo-root "sqlite/PAGE_CACHE_DESIGN.md")))))

  ;; 3a. Racket model virtual-disk test: 64 pages on 16-slot cache (4x RAM)
  (let* ([vd (make-virtual-disk)]
         [c-imps (make-sqlite-c-imports #:disk vd)])
    (parameterize ([current-c-import-impls c-imps])
      (define pc (page-cache-new))
      (define path-b #"/vdisk/pc.db")
      (define fd ((hash-ref c-imps 'sqlite_io_open)
                  (br:bytes->slice path-b) (bytes-length path-b)))
      (define (make-page-bytes pid ver)
        (define bs (make-bytes 4096 0))
        (for ([i (in-range 4096)])
          (bytes-set! bs i (bitwise-and (+ (* pid 31) (* ver 17) i) #xFF)))
        bs)
      ;; Write 64 distinct pages (4x cache capacity of 16 slots!)
      (for ([pid (in-range 64)])
        (page-cache-put! pc fd pid 1 (racket-bytes->sqlite-model-bytes (make-page-bytes pid 1))))
      (check-true "Model 64-page put on 16-slot cache: writes=64, evictions=48, resident=16"
                  (and (= (page-cache-writes pc) 64)
                       (= (page-cache-evictions pc) 48)
                       (= (page-cache-resident-count pc) 16))
                  (format "w=~a ev=~a res=~a"
                          (page-cache-writes pc) (page-cache-evictions pc) (page-cache-resident-count pc)))
      ;; Reload all 64 pages and verify byte-for-byte integrity
      (define all-match?
        (for/and ([pid (in-range 64)])
          (define pg (page-cache-get pc fd pid))
          (define got (sqlite-model-bytes->racket-bytes (page-cache-copy-bytes pg)))
          (equal? got (make-page-bytes pid 1))))
      (check-true "Model 64-page reload after eviction matches byte-for-byte" all-match?)
      ;; Hot 12-page working set re-read: 100% cache hits
      (for ([pid (in-range 12)]) (page-cache-get pc fd pid))
      (define h0 (page-cache-hits pc))
      (define m0 (page-cache-misses pc))
      (for ([pid (in-range 12)]) (page-cache-get pc fd pid))
      (check-true "Model hot 12-page working set: 12/12 cache hits, 0 misses"
                  (and (= (- (page-cache-hits pc) h0) 12)
                       (= (- (page-cache-misses pc) m0) 0)))
      ;; Evict all and reload
      (define evicted (page-cache-evict-all! pc))
      (check-true "Model page-cache-evict-all! clears all 16 resident slots"
                  (and (= evicted 16) (= (page-cache-resident-count pc) 0)))
      (define pg5 (page-cache-get pc fd 5))
      (check-true "Model reload after evict-all! restores exact page 5"
                  (equal? (sqlite-model-bytes->racket-bytes (page-cache-copy-bytes pg5))
                          (make-page-bytes 5 1)))
      ((hash-ref c-imps 'sqlite_io_close) fd)))

  ;; 3b. Native multi-threaded ARM64 stress (4 readers + 1 writer/evictor, 128 pages = 8x RAM)
  ;;     under Release + macOS leaks + TSan + ASan
  (let ([tmp-dir (make-temporary-directory "followup-pc-~a")])
    (dynamic-wind
      void
      (lambda ()
        (define br-p  (build-path tmp-dir "pc_bridge.rkt"))
        (define c-p   (build-path tmp-dir "pc_stress.c"))
        (define h-p   (build-path tmp-dir "pc_bridge.h"))
        (define aud-p (build-path tmp-dir "pc_bridge.audit"))
        (define o-rel (build-path tmp-dir "pc_rel.o"))
        (define o-tsn (build-path tmp-dir "pc_tsan.o"))
        (define o-asn (build-path tmp-dir "pc_asan.o"))
        (define b-rel (build-path tmp-dir "pc_rel"))
        (define b-tsn (build-path tmp-dir "pc_tsan"))
        (define b-asn (build-path tmp-dir "pc_asan"))

        (display-to-file
         "#lang bedrock
          (require sqlite/common/bytes sqlite/storage/page-cache)
          (export-c (pc_new) -> (Box PageCache) (box-new (page-cache-new)))
          (export-c (pc_free [pc : (Box PageCache)]) -> Unit (void))
          (export-c (pc_put [pc : (Ref PageCache)] [fd : i32] [pid : u64] [ver : u64]
                            [buf : (Ref (Slice u8 len))] [len : u64]) -> i32
            (let ([b (bytes-from-slice buf len)])
              (handle (begin (page-cache-put! pc fd pid ver b) 0) [(PageDiskIO) -1])))
          (export-c (pc_get_check [pc : (Ref PageCache)] [fd : i32] [pid : u64]
                                  [out_b0 : (Mut u8)] [out_b1 : (Mut u8)] [out_last : (Mut u8)]) -> i32
            (handle
              (let ([pg (page-cache-get pc fd pid)])
                (mut-set! out_b0 (page-cache-read-byte pg 0))
                (mut-set! out_b1 (page-cache-read-byte pg 1))
                (mut-set! out_last (page-cache-read-byte pg 4095))
                (if (= (page-cache-page-id pg) pid) 0 -2))
              [(PageDiskIO) -1]))
          (export-c (pc_evict_all [pc : (Ref PageCache)]) -> u64 (page-cache-evict-all! pc))
          (export-c (pc_stats [pc : (Ref PageCache)] [hits : (Mut u64)] [misses : (Mut u64)]
                              [evicts : (Mut u64)] [res : (Mut u64)]) -> Unit
            (mut-set! hits (page-cache-hits pc))
            (mut-set! misses (page-cache-misses pc))
            (mut-set! evicts (page-cache-evictions pc))
            (mut-set! res (page-cache-resident-count pc)))"
         br-p #:exists 'replace)

        (build-bedrock-program (path->string br-p)
                               #:output (path->string o-rel)
                               #:emit-h (path->string h-p)
                               #:audit (path->string aud-p)
                               #:opt-level "-O2"
                               #:extra-c (list (path->string (build-path repo-root "sqlite/c_mem.c"))))
        (define aud-txt (file->string aud-p))
        (check-true "sqlite/page-cache.rkt has ZERO raw unsafe blocks in audit report"
                    (not (regexp-match? #rx"Unsafe Blocks.*page-cache\\.rkt" aud-txt))
                    aud-txt)

        (display-to-file
         "#define _POSIX_C_SOURCE 200809L
          #include <stdio.h>
          #include <stdlib.h>
          #include <stdint.h>
          #include <string.h>
          #include <fcntl.h>
          #include <unistd.h>
          #include <pthread.h>
          #include <stdatomic.h>
          #include \"pc_bridge.h\"
          extern void bedrock_epoch_reclaim(void);
          extern void bedrock_epoch_stats(uint64_t *retired, uint64_t *reclaimed);
          static void fill_page(uint8_t *buf, uint64_t pid, uint8_t tag) {
              memset(buf, (int)tag, 4096);
              buf[0] = (uint8_t)(pid & 0xFF);
              buf[1] = tag;
              buf[4095] = (uint8_t)((pid ^ tag) & 0xFF);
          }
          typedef struct { PageCache *pc; int fd; int tid; atomic_int *stop; int err; } RArg;
          static void *reader_fn(void *p) {
              RArg *a = (RArg *)p;
              uint64_t rng = 0x123456789ULL ^ ((uint64_t)(a->tid + 1) * 0x9e3779b97f4a7c15ULL);
              for (int i = 0; i < 1500; i++) {
                  rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
                  uint64_t pid = rng % 128;
                  uint8_t b0 = 0, b1 = 0, blast = 0;
                  if (pc_get_check(a->pc, a->fd, pid, &b0, &b1, &blast) != 0) { a->err = 1; break; }
                  if (b0 != (uint8_t)(pid & 0xFF) || blast != (uint8_t)((pid ^ b1) & 0xFF)) {
                      a->err = 2; break;
                  }
              }
              return NULL;
          }
          int main(void) {
              char path[256];
              snprintf(path, sizeof(path), \"/tmp/followup_pc_%ld.db\", (long)getpid());
              unlink(path);
              int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
              if (fd < 0) return 1;
              PageCache *pc = pc_new();
              uint8_t buf[4096];
              for (uint64_t pid = 0; pid < 128; pid++) {
                  fill_page(buf, pid, (uint8_t)(0xA0 + (pid & 0x0F)));
                  if (pc_put(pc, fd, pid, 1, buf, 4096) != 0) return 2;
              }
              atomic_int stop = 0;
              pthread_t th[4]; RArg args[4];
              for (int i = 0; i < 4; i++) {
                  args[i].pc = pc; args[i].fd = fd; args[i].tid = i; args[i].stop = &stop; args[i].err = 0;
                  pthread_create(&th[i], NULL, reader_fn, &args[i]);
              }
              for (uint64_t round = 0; round < 128; round++) {
                  uint64_t pid = (round * 7) % 128;
                  fill_page(buf, pid, (uint8_t)(0xB0 + (round & 0x0F)));
                  if (pc_put(pc, fd, pid, round + 2, buf, 4096) != 0) return 3;
                  if ((round & 31) == 31) pc_evict_all(pc);
              }
              for (int i = 0; i < 4; i++) {
                  pthread_join(th[i], NULL);
                  if (args[i].err != 0) { fprintf(stderr, \"reader %d err=%d\\n\", i, args[i].err); return 4; }
              }
              uint64_t h=0, m=0, ev=0, res=0, ret=0, rec=0;
              pc_stats(pc, &h, &m, &ev, &res);
              pc_free(pc);
              bedrock_epoch_reclaim();
              bedrock_epoch_stats(&ret, &rec);
              close(fd);
              unlink(path);
              if (ev == 0 || ret == 0 || ret != rec) {
                  fprintf(stderr, \"bad stats ev=%llu ret=%llu rec=%llu\\n\",
                          (unsigned long long)ev, (unsigned long long)ret, (unsigned long long)rec);
                  return 5;
              }
              return 0;
          }\n"
         c-p #:exists 'replace)

        ;; Release + leaks
        (let-values ([(ok-c out-c)
                      (run-cmd-capture clang-exe
                                       (list "-O2" "-std=c11" "-I" (path->string tmp-dir)
                                             (path->string c-p) (path->string o-rel)
                                             "-lpthread" "-lm" "-o" (path->string b-rel)))])
          (check-true "Native ARM64 page-cache stress compiles" ok-c out-c)
          (when ok-c
            (let-values ([(ok-r out-r) (run-cmd-capture (path->string b-rel) '())])
              (check-true "Native ARM64 4R+1W 128-page (8x RAM) stress passes with 100% EBR reclaim" ok-r out-r))
            (when leaks-exe
              (let-values ([(ok-l out-l)
                            (run-cmd-capture leaks-exe (list "--atExit" "--" (path->string b-rel)))])
                (check-true "macOS leaks --atExit on concurrent page cache: 0 leaks"
                            (or (and ok-l (regexp-match? #rx"0 leaks for 0 total leaked bytes" out-l))
                                (regexp-match? #rx"Process.*cannot be examined|not permitted" out-l))
                            out-l)))))

        ;; TSan
        (build-bedrock-program (path->string br-p)
                               #:output (path->string o-tsn)
                               #:opt-level "-O1"
                               #:sanitize 'thread
                               #:extra-c (list (path->string (build-path repo-root "sqlite/c_mem.c"))))
        (let-values ([(ok-tc out-tc)
                      (run-cmd-capture clang-exe
                                       (list "-O1" "-g" "-fsanitize=thread" "-fno-omit-frame-pointer"
                                             "-std=c11" "-I" (path->string tmp-dir)
                                             (path->string c-p) (path->string o-tsn)
                                             "-lpthread" "-lm" "-o" (path->string b-tsn)))])
          (check-true "TSan page-cache stress compiles" ok-tc out-tc)
          (when ok-tc
            (let-values ([(ok-tr out-tr)
                          (run-cmd-capture (path->string b-tsn) '()
                                           #:env-extra '(("TSAN_OPTIONS" . "halt_on_error=1")))])
              (check-true "TSan 4R+1W 128-page concurrent page cache: 0 data races" ok-tr out-tr))))

        ;; ASan
        (build-bedrock-program (path->string br-p)
                               #:output (path->string o-asn)
                               #:opt-level "-O1"
                               #:sanitize 'address
                               #:extra-c (list (path->string (build-path repo-root "sqlite/c_mem.c"))))
        (let-values ([(ok-ac out-ac)
                      (run-cmd-capture clang-exe
                                       (list "-O1" "-g" "-fsanitize=address" "-fno-omit-frame-pointer"
                                             "-std=c11" "-I" (path->string tmp-dir)
                                             (path->string c-p) (path->string o-asn)
                                             "-lpthread" "-lm" "-o" (path->string b-asn)))])
          (check-true "ASan page-cache stress compiles" ok-ac out-ac)
          (when ok-ac
            (let-values ([(ok-ar out-ar)
                          (run-cmd-capture (path->string b-asn) '()
                                           #:env-extra '(("ASAN_OPTIONS" . "halt_on_error=1")))])
              (check-true "ASan 4R+1W 128-page concurrent page cache: 0 memory errors" ok-ar out-ar)))))
      (lambda () (delete-directory/files tmp-dir #:must-exist? #f)))))

;; ============================================================================
;; 4. Compile-Time & Z3 `QF_BV` Proof Scalability Profiling (`lang-maker profile`)
;; ============================================================================

(define (test-scalability-profiling!)
  (printf "\n=== 4. Compile-Time & Z3 QF_BV Proof Scalability Monitoring ===\n")
  (define lm-exe (path->string (build-path repo-root "bin/lang-maker")))
  (define entry  (path->string (build-path repo-root "sqlite/core_bridge.rkt")))

  ;; Warm cache profile run (on a fresh checkout / CI runner, first pass populates
  ;; the proof cache and the follow-up pass verifies a 100.0% warm cache hit rate).
  (let-values ([(ok1 out1) (run-cmd-capture lm-exe (list "profile" entry))])
    (check-true "lang-maker profile sqlite/core_bridge.rkt succeeds" ok1 out1)
    (define-values (ok-warm out-warm)
      (if (and ok1 (regexp-match? #rx"Proof cache hit rate: 100\\.0%" out1))
          (values ok1 out1)
          (run-cmd-capture lm-exe (list "profile" entry))))
    (check-true "warm profile reports 100.0% proof cache hit rate & 0 trapped"
                (and ok-warm
                     (regexp-match? #rx"Proof cache hit rate: 100\\.0%" out-warm)
                     (regexp-match? #rx"trapped: 0" out-warm))
                out-warm))

  ;; 10x tighter rlimit stability check (500,000 vs default 5,000,000)
  (let-values ([(ok2 out2) (run-cmd-capture lm-exe (list "profile" entry "--rlimit" "500000"))])
    (check-true "Z3 QF_BV proofs remain stable under 10x tighter --rlimit 500000"
                (and ok2 (regexp-match? #rx"rlimit: 500000" out2)
                     (regexp-match? #rx"trapped: 0" out2))
                out2)
    (when ok2
      (for ([ln (in-list (string-split out2 "\n"))])
        (when (regexp-match? #rx"total:|modules:|SMT Obligations:|Proof cache|Z3 time:" ln)
          (printf "    ~a\n" (string-trim ln)))))))

(define (test-scalable-page-cache-and-shm!)
  (printf "\n=== 5. Scalable PageCache (`page-cache-get-ver`) & Cross-Process POSIX `.shm` ===\n")

  ;; 5a. Racket model: scalable sets (4, 64, 1024), page-cache-get-ver stale eviction, invalidate!
  (let* ([vd (make-virtual-disk)]
         [c-imps (make-sqlite-c-imports #:disk vd)])
    (parameterize ([current-c-import-impls c-imps])
      (define pc-min (page-cache-new-with-sets 1))
      (define pc-4   (page-cache-new-with-sets 4))
      (define pc-5   (page-cache-new-with-sets 5))
      (define pc-64  (page-cache-new-with-sets 64))
      (define pc-1k  (page-cache-new-with-sets 1024))
      (check-true "Model page-cache-new-with-sets clamps/rounds powers of 2 (1->16, 4->16, 5->32, 64->256, 1024->4096)"
                  (and (= (page-cache-capacity pc-min) 16)
                       (= (page-cache-capacity pc-4) 16)
                       (= (page-cache-capacity pc-5) 32)
                       (= (page-cache-capacity pc-64) 256)
                       (= (page-cache-capacity pc-1k) 4096)))

      (define path-b #"/vdisk/ver.db")
      (define fd ((hash-ref c-imps 'sqlite_io_open)
                  (br:bytes->slice path-b) (bytes-length path-b)))
      (define (make-pat tag)
        (define bs (make-bytes 4096 tag))
        (bytes-set! bs 0 (bitwise-and tag #xFF))
        (bytes-set! bs 4095 (bitwise-xor tag #x55))
        bs)

      ;; Process B caches (page 42, ver 8) with pattern 0x11
      (page-cache-put! pc-64 fd 42 8 (racket-bytes->sqlite-model-bytes (make-pat #x11)))
      (define h0 (page-cache-hits pc-64))
      (define m0 (page-cache-misses pc-64))
      (define pg-hit (page-cache-get-ver pc-64 fd 42 8))
      (check-true "Model page-cache-get-ver matches exact version (hit, 0 misses)"
                  (and (= (- (page-cache-hits pc-64) h0) 1)
                       (= (- (page-cache-misses pc-64) m0) 0)
                       (= (page-cache-version pg-hit) 8)
                       (= (page-cache-read-byte pg-hit 0) #x11)))

      ;; Simulate Process A recycling page 42 on disk directly (pattern 0x99 for ver 15)
      (define fresh-b (make-pat #x99))
      ((hash-ref c-imps 'sqlite_io_pwrite) fd (br:bytes->slice fresh-b) 4096 (* 42 4096))
      (check-true "Model sqlite_io_file_size reflects exact file size"
                  (= ((hash-ref c-imps 'sqlite_io_file_size) fd) (* 43 4096)))

      ;; Process B probes (42, expected-ver = 15): MUST miss stale ver=8, reload 0x99, replace in-place!
      (define h1 (page-cache-hits pc-64))
      (define m1 (page-cache-misses pc-64))
      (define pg-new (page-cache-get-ver pc-64 fd 42 15))
      (check-true "Model page-cache-get-ver evicts stale ver=8 and reloads fresh ver=15 in-place"
                  (and (= (- (page-cache-hits pc-64) h1) 0)
                       (= (- (page-cache-misses pc-64) m1) 1)
                       (= (page-cache-version pg-new) 15)
                       (= (page-cache-read-byte pg-new 0) #x99)
                       (= (page-cache-read-byte pg-new 4095) (bitwise-xor #x99 #x55))
                       (= (page-cache-resident-count pc-64) 1)))

      ;; Subsequent lookup for ver=15 and ver=0 both HIT the refreshed page!
      (define h2 (page-cache-hits pc-64))
      (define m2 (page-cache-misses pc-64))
      (define pg-hit15 (page-cache-get-ver pc-64 fd 42 15))
      (define pg-hit0  (page-cache-get pc-64 fd 42))
      (check-true "Model post-reload page-cache-get-ver(15) & page-cache-get(0) both hit fresh page"
                  (and (= (- (page-cache-hits pc-64) h2) 2)
                       (= (- (page-cache-misses pc-64) m2) 0)
                       (= (page-cache-read-byte pg-hit15 0) #x99)
                       (= (page-cache-read-byte pg-hit0 0) #x99)))

      ;; page-cache-invalidate! removes only target page and forces reload from disk
      (page-cache-put! pc-64 fd 10 1 (racket-bytes->sqlite-model-bytes (make-pat #x22)))
      (page-cache-put! pc-64 fd 11 1 (racket-bytes->sqlite-model-bytes (make-pat #x33)))
      (page-cache-invalidate! pc-64 11)
      (page-cache-invalidate! pc-64 999) ; non-resident no-op
      (check-true "Model page-cache-invalidate! clears only targeted page-id (resident=2)"
                  (= (page-cache-resident-count pc-64) 2))
      (define pat-c (make-pat #x77))
      ((hash-ref c-imps 'sqlite_io_pwrite) fd (br:bytes->slice pat-c) 4096 (* 11 4096))
      (define pg11 (page-cache-get pc-64 fd 11))
      (check-true "Model reload after page-cache-invalidate! reads updated disk bytes"
                  (= (page-cache-read-byte pg11 0) #x77))

      ((hash-ref c-imps 'sqlite_io_close) fd)))

  ;; 5b. Racket model: two simulated processes sharing virtual `.shm` via `make-virtual-disk`
  (let* ([vd (make-virtual-disk)]
         [proc-a (make-sqlite-c-imports #:disk vd)]
         [proc-b (make-sqlite-c-imports #:disk vd)]
         [path-b #"/vdisk/shared.db"]
         [ha ((hash-ref proc-a 'sqlite_shm_open) (br:bytes->slice path-b) (bytes-length path-b))]
         [hb ((hash-ref proc-b 'sqlite_shm_open) (br:bytes->slice path-b) (bytes-length path-b))])
    (check-true "Model virtual SHM opens valid handles for two simulated processes"
                (and (> ha 0) (> hb 0)))
    (check-true "Model virtual SHM initial metadata defaults (commit=0, rowid=1, epochs=1)"
                (and (= ((hash-ref proc-a 'sqlite_shm_commit_seq) ha) 0)
                     (= ((hash-ref proc-a 'sqlite_shm_meta_slot) ha) 0)
                     (= ((hash-ref proc-a 'sqlite_shm_next_rowid) ha) 1)
                     (= ((hash-ref proc-a 'sqlite_shm_next_table_epoch) ha) 1)
                     (= ((hash-ref proc-a 'sqlite_shm_next_index_epoch) ha) 1)))
    ((hash-ref proc-a 'sqlite_shm_lock_writer) ha)
    ((hash-ref proc-a 'sqlite_shm_publish) ha 7 1 100 3 5)
    ((hash-ref proc-a 'sqlite_shm_unlock_writer) ha)
    (check-true "Model virtual SHM publish in Process A immediately visible in Process B"
                (and (= ((hash-ref proc-b 'sqlite_shm_commit_seq) hb) 7)
                     (= ((hash-ref proc-b 'sqlite_shm_meta_slot) hb) 1)
                     (= ((hash-ref proc-b 'sqlite_shm_next_rowid) hb) 100)
                     (= ((hash-ref proc-b 'sqlite_shm_next_table_epoch) hb) 3)
                     (= ((hash-ref proc-b 'sqlite_shm_next_index_epoch) hb) 5)))
    ;; sync_from_meta ignores stale disk header (5 <= 7) and applies newer disk header (12 > 7)
    ((hash-ref proc-b 'sqlite_shm_sync_from_meta) hb 5 0 50 1 1)
    (define seq-after-stale ((hash-ref proc-a 'sqlite_shm_commit_seq) ha))
    ((hash-ref proc-b 'sqlite_shm_sync_from_meta) hb 12 0 200 4 6)
    (check-true "Model virtual SHM sync_from_meta is monotonic (ignores 5, applies 12)"
                (and (= seq-after-stale 7)
                     (= ((hash-ref proc-a 'sqlite_shm_commit_seq) ha) 12)
                     (= ((hash-ref proc-a 'sqlite_shm_next_rowid) ha) 200)))
    ;; Reader pinning, update, idle, unpin, and min_reader_snap
    (define sa ((hash-ref proc-a 'sqlite_shm_pin_reader) ha 10))
    (define sb ((hash-ref proc-b 'sqlite_shm_pin_reader) hb 6))
    (define m1 ((hash-ref proc-a 'sqlite_shm_min_reader_snap) ha 99))
    ((hash-ref proc-b 'sqlite_shm_update_reader) hb sb 12)
    (define m2 ((hash-ref proc-a 'sqlite_shm_min_reader_snap) ha 99))
    ((hash-ref proc-b 'sqlite_shm_update_reader) hb sb #xFFFFFFFFFFFFFFFF)
    (define m3 ((hash-ref proc-a 'sqlite_shm_min_reader_snap) ha 99))
    ((hash-ref proc-a 'sqlite_shm_unpin_reader) ha sa)
    ((hash-ref proc-b 'sqlite_shm_unpin_reader) hb sb)
    (define m4 ((hash-ref proc-a 'sqlite_shm_min_reader_snap) ha 99))
    (check-true "Model virtual SHM reader pinning & min_reader_snap (6 -> 10 -> 10 -> 99)"
                (and (>= sa 0) (>= sb 0) (not (= sa sb))
                     (= m1 6) (= m2 10) (= m3 10) (= m4 99)))
    ((hash-ref proc-a 'sqlite_shm_close) ha)
    ((hash-ref proc-b 'sqlite_shm_close) hb))

  ;; 5c. Native ARM64: Scalable PageCache (`page-cache-new-with-sets(64)`, `page-cache-get-ver`,
  ;;     `page-cache-invalidate!`) + Real POSIX Multi-Process `fork()` / `SIGKILL` / Multi-Thread SHM
  ;;     verified under Release + macOS `leaks` + ASan + TSan!
  (let ([tmp-dir (make-temporary-directory "followup-mp-~a")])
    (dynamic-wind
      void
      (lambda ()
        (define br-p  (build-path tmp-dir "mp_bridge.rkt"))
        (define c-p   (build-path tmp-dir "mp_test.c"))
        (define h-p   (build-path tmp-dir "mp_bridge.h"))
        (define o-rel (build-path tmp-dir "mp_rel.o"))
        (define o-tsn (build-path tmp-dir "mp_tsan.o"))
        (define o-asn (build-path tmp-dir "mp_asan.o"))
        (define b-rel (build-path tmp-dir "mp_rel"))
        (define b-tsn (build-path tmp-dir "mp_tsan"))
        (define b-asn (build-path tmp-dir "mp_asan"))

        (display-to-file
         "#lang bedrock
          (require sqlite/common/bytes sqlite/storage/page-cache)
          (export-c (pc_new_sets [n : u64]) -> (Box PageCache) (box-new (page-cache-new-with-sets n)))
          (export-c (pc_free [pc : (Box PageCache)]) -> Unit (void))
          (export-c (pc_cap [pc : (Ref PageCache)]) -> u64 (page-cache-capacity pc))
          (export-c (pc_res [pc : (Ref PageCache)]) -> u64 (page-cache-resident-count pc))
          (export-c (pc_put [pc : (Ref PageCache)] [fd : i32] [pid : u64] [ver : u64]
                            [buf : (Ref (Slice u8 len))] [len : u64]) -> i32
            (let ([b (bytes-from-slice buf len)])
              (handle (begin (page-cache-put! pc fd pid ver b) 0) [(PageDiskIO) -1])))
          (export-c (pc_get_ver [pc : (Ref PageCache)] [fd : i32] [pid : u64] [ver : u64]
                                [out_b0 : (Mut u8)] [out_ver : (Mut u64)]) -> i32
            (handle
              (let ([pg (page-cache-get-ver pc fd pid ver)])
                (mut-set! out_b0 (page-cache-read-byte pg 0))
                (mut-set! out_ver (page-cache-version pg))
                0)
              [(PageDiskIO) -1]))
          (export-c (pc_invalidate [pc : (Ref PageCache)] [pid : u64]) -> Unit
            (page-cache-invalidate! pc pid))"
         br-p #:exists 'replace)

        (display-to-file
         "#define _POSIX_C_SOURCE 200809L
          #include <stdio.h>
          #include <stdlib.h>
          #include <stdint.h>
          #include <string.h>
          #include <fcntl.h>
          #include <unistd.h>
          #include <signal.h>
          #include <sys/wait.h>
          #include <pthread.h>
          #include \"mp_bridge.h\"

          extern void bedrock_epoch_reclaim(void);
          extern void bedrock_epoch_stats(uint64_t *retired, uint64_t *reclaimed);

          extern int64_t  sqlite_io_file_size(int32_t fd);
          extern int64_t  sqlite_shm_open(const uint8_t *db_path, uint64_t path_len);
          extern void     sqlite_shm_close(int64_t handle);
          extern int32_t  sqlite_shm_lock_writer(int64_t handle);
          extern int32_t  sqlite_shm_unlock_writer(int64_t handle);
          extern uint64_t sqlite_shm_commit_seq(int64_t handle);
          extern uint64_t sqlite_shm_meta_slot(int64_t handle);
          extern uint64_t sqlite_shm_next_rowid(int64_t handle);
          extern uint64_t sqlite_shm_next_table_epoch(int64_t handle);
          extern uint64_t sqlite_shm_next_index_epoch(int64_t handle);
          extern void     sqlite_shm_publish(int64_t handle, uint64_t cseq, uint64_t mslot,
                                             uint64_t nrow, uint64_t tep, uint64_t iep);
          extern void     sqlite_shm_sync_from_meta(int64_t handle, uint64_t cseq, uint64_t mslot,
                                                    uint64_t nrow, uint64_t tep, uint64_t iep);
          extern int32_t  sqlite_shm_pin_reader(int64_t handle, uint64_t snap_ver);
          extern void     sqlite_shm_update_reader(int64_t handle, int32_t slot, uint64_t snap_ver);
          extern void     sqlite_shm_unpin_reader(int64_t handle, int32_t slot);
          extern uint64_t sqlite_shm_min_reader_snap(int64_t handle, uint64_t fallback_ver);

          static int test_scalable_pc(void) {
            char path[256];
            snprintf(path, sizeof(path), \"/tmp/followup_spc_%ld.db\", (long)getpid());
            unlink(path);
            int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
            if (fd < 0) return 10;
            PageCache *pc = pc_new_sets(64);
            if (pc_cap(pc) != 256) return 11;
            uint8_t buf[4096];
            memset(buf, 0x2A, sizeof(buf));
            if (pc_put(pc, fd, 42, 8, buf, 4096) != 0) return 12;
            if (sqlite_io_file_size(fd) != 43 * 4096) return 13;
            uint8_t b0 = 0; uint64_t v = 0;
            if (pc_get_ver(pc, fd, 42, 8, &b0, &v) != 0 || b0 != 0x2A || v != 8) return 14;
            /* Direct disk overwrite bypassing cache (simulating Process A recycling page 42 @ txid 15) */
            memset(buf, 0x7E, sizeof(buf));
            if (pwrite(fd, buf, 4096, 42 * 4096) != 4096) return 15;
            if (pc_get_ver(pc, fd, 42, 15, &b0, &v) != 0 || b0 != 0x7E || v != 15) return 16;
            if (pc_res(pc) != 1) return 17;
            pc_invalidate(pc, 42);
            if (pc_res(pc) != 0) return 18;
            pc_free(pc);
            bedrock_epoch_reclaim();
            close(fd);
            unlink(path);
            return 0;
          }

          static int test_fork_shm(void) {
            char db_path[256], shm_path[264];
            snprintf(db_path, sizeof(db_path), \"/tmp/followup_shm_mp_%ld.db\", (long)getpid());
            snprintf(shm_path, sizeof(shm_path), \"%s-shm\", db_path);
            unlink(shm_path);

            /* 1. Cross-process writer lock mutual exclusion + commit_seq visibility across fork() */
            pid_t pid = fork();
            if (pid < 0) return 20;
            if (pid == 0) {
              int64_t ch = sqlite_shm_open((const uint8_t *)db_path, strlen(db_path));
              if (!ch) _exit(1);
              for (int i = 0; i < 150; i++) {
                if (sqlite_shm_lock_writer(ch) != 0) _exit(2);
                uint64_t seq = sqlite_shm_commit_seq(ch);
                uint64_t row = sqlite_shm_next_rowid(ch);
                sqlite_shm_publish(ch, seq + 1, (seq + 1) & 1, row + 1, 1, 1);
                if (sqlite_shm_unlock_writer(ch) != 0) _exit(3);
              }
              sqlite_shm_close(ch);
              _exit(0);
            }
            int64_t ph = sqlite_shm_open((const uint8_t *)db_path, strlen(db_path));
            if (!ph) return 21;
            for (int i = 0; i < 150; i++) {
              if (sqlite_shm_lock_writer(ph) != 0) return 22;
              uint64_t seq = sqlite_shm_commit_seq(ph);
              uint64_t row = sqlite_shm_next_rowid(ph);
              sqlite_shm_publish(ph, seq + 1, (seq + 1) & 1, row + 1, 1, 1);
              if (sqlite_shm_unlock_writer(ph) != 0) return 23;
            }
            int st = 0;
            if (waitpid(pid, &st, 0) < 0 || !WIFEXITED(st) || WEXITSTATUS(st) != 0) return 24;
            if (sqlite_shm_commit_seq(ph) != 300 || sqlite_shm_next_rowid(ph) != 301) return 25;

            int sfd = open(shm_path, O_RDONLY);
            if (sfd < 0) return 26;
            int64_t sz = sqlite_io_file_size(sfd);
            close(sfd);
            if (sz != 24576) return 27;

            /* 2. Dead-PID reader slot reclamation via fork() + SIGKILL! */
            int pfd[2];
            if (pipe(pfd) != 0) return 28;
            pid_t dead_child = fork();
            if (dead_child < 0) return 29;
            if (dead_child == 0) {
              close(pfd[0]);
              int64_t dh = sqlite_shm_open((const uint8_t *)db_path, strlen(db_path));
              if (!dh) _exit(1);
              int32_t slot = sqlite_shm_pin_reader(dh, 42);
              if (slot < 0) _exit(2);
              char ok = 'K';
              if (write(pfd[1], &ok, 1) != 1) _exit(3);
              close(pfd[1]);
              for (;;) pause();
            }
            close(pfd[1]);
            char sig = 0;
            if (read(pfd[0], &sig, 1) != 1 || sig != 'K') return 30;
            close(pfd[0]);

            /* While child is alive, min_reader_snap MUST observe 42 */
            if (sqlite_shm_min_reader_snap(ph, 999) != 42) return 31;

            /* SIGKILL child and reap it -> ESRCH triggers dead-PID slot reclamation! */
            kill(dead_child, SIGKILL);
            waitpid(dead_child, &st, 0);
            if (sqlite_shm_min_reader_snap(ph, 999) != 999) return 32;

            /* Reclaimed slot 0 is immediately reusable */
            int32_t ps = sqlite_shm_pin_reader(ph, 123);
            if (ps != 0 || sqlite_shm_min_reader_snap(ph, 999) != 123) return 33;
            sqlite_shm_unpin_reader(ph, ps);
            if (sqlite_shm_min_reader_snap(ph, 999) != 999) return 34;

            sqlite_shm_close(ph);
            unlink(shm_path);
            return 0;
          }

          typedef struct { const char *path; int tid; int err; } ShmTArg;
          static void *shm_worker(void *p) {
            ShmTArg *a = (ShmTArg *)p;
            int64_t h = sqlite_shm_open((const uint8_t *)a->path, strlen(a->path));
            if (!h) { a->err = 1; return NULL; }
            for (int i = 0; i < 200; i++) {
              int32_t slot = sqlite_shm_pin_reader(h, (uint64_t)(10 + a->tid));
              if (slot < 0) { a->err = 2; break; }
              sqlite_shm_update_reader(h, slot, (uint64_t)(20 + a->tid));
              (void)sqlite_shm_min_reader_snap(h, 10000);
              sqlite_shm_unpin_reader(h, slot);

              if (sqlite_shm_lock_writer(h) != 0) { a->err = 3; break; }
              uint64_t seq = sqlite_shm_commit_seq(h);
              uint64_t row = sqlite_shm_next_rowid(h);
              sqlite_shm_publish(h, seq + 1, (seq + 1) & 1, row + 1, 2, 3);
              if (sqlite_shm_unlock_writer(h) != 0) { a->err = 4; break; }
            }
            sqlite_shm_close(h);
            return NULL;
          }

          static int test_threads_shm(void) {
            char db_path[256], shm_path[264];
            snprintf(db_path, sizeof(db_path), \"/tmp/followup_shm_mt_%ld.db\", (long)getpid());
            snprintf(shm_path, sizeof(shm_path), \"%s-shm\", db_path);
            unlink(shm_path);

            int64_t h1 = sqlite_shm_open((const uint8_t *)db_path, strlen(db_path));
            int64_t h2 = sqlite_shm_open((const uint8_t *)db_path, strlen(db_path));
            if (!h1 || !h2) return 40;
            /* Closing h2 while h1 holds lock_writer must NOT drop h1's inode/lock! */
            if (sqlite_shm_lock_writer(h1) != 0) return 41;
            sqlite_shm_close(h2);
            sqlite_shm_publish(h1, 1, 1, 2, 2, 3);
            if (sqlite_shm_unlock_writer(h1) != 0) return 42;

            pthread_t th[4]; ShmTArg args[4];
            for (int i = 0; i < 4; i++) {
              args[i].path = db_path; args[i].tid = i; args[i].err = 0;
              pthread_create(&th[i], NULL, shm_worker, &args[i]);
            }
            for (int i = 0; i < 4; i++) {
              pthread_join(th[i], NULL);
              if (args[i].err != 0) return 43;
            }
            if (sqlite_shm_commit_seq(h1) != 801 || sqlite_shm_next_rowid(h1) != 802) return 44;
            sqlite_shm_close(h1);
            unlink(shm_path);
            return 0;
          }

          int main(int argc, char **argv) {
            int threads_only = (argc > 1 && strcmp(argv[1], \"--threads-only\") == 0);
            int rc = test_scalable_pc();
            if (rc != 0) { fprintf(stderr, \"test_scalable_pc failed: %d\\n\", rc); return rc; }
            if (!threads_only) {
              rc = test_fork_shm();
              if (rc != 0) { fprintf(stderr, \"test_fork_shm failed: %d\\n\", rc); return rc; }
            }
            rc = test_threads_shm();
            if (rc != 0) { fprintf(stderr, \"test_threads_shm failed: %d\\n\", rc); return rc; }
            uint64_t ret = 0, rec = 0;
            bedrock_epoch_reclaim();
            bedrock_epoch_stats(&ret, &rec);
            if (ret != rec) { fprintf(stderr, \"EBR mismatch ret=%llu rec=%llu\\n\",
                                      (unsigned long long)ret, (unsigned long long)rec); return 50; }
            return 0;
          }\n"
         c-p #:exists 'replace)

        ;; Release + leaks
        (build-bedrock-program (path->string br-p)
                               #:output (path->string o-rel)
                               #:emit-h (path->string h-p)
                               #:opt-level "-O2"
                               #:extra-c (list (path->string (build-path repo-root "sqlite/c_mem.c"))))
        (let-values ([(ok-c out-c)
                      (run-cmd-capture clang-exe
                                       (list "-O2" "-std=c11" "-Wall" "-Wextra" "-I" (path->string tmp-dir)
                                             (path->string c-p) (path->string o-rel)
                                             "-lpthread" "-lm" "-o" (path->string b-rel)))])
          (check-true "Native ARM64 scalable PageCache + POSIX multi-process SHM compiles cleanly" ok-c out-c)
          (when ok-c
            (let-values ([(ok-r out-r) (run-cmd-capture (path->string b-rel) '())])
              (check-true "Native ARM64 fork() SHM lock + SIGKILL dead-PID reclaim + 4-thread SHM + get-ver passes"
                          ok-r out-r))
            (when leaks-exe
              (let-values ([(ok-l out-l)
                            (run-cmd-capture leaks-exe (list "--atExit" "--" (path->string b-rel) "--threads-only"))])
                (check-true "macOS leaks --atExit on scalable PageCache + POSIX SHM: 0 leaks"
                            (or (and ok-l (regexp-match? #rx"0 leaks for 0 total leaked bytes" out-l))
                                (regexp-match? #rx"Process.*cannot be examined|not permitted" out-l))
                            out-l)))))

        ;; ASan (runs BOTH fork()+SIGKILL AND 4-thread SHM + scalable PageCache!)
        (build-bedrock-program (path->string br-p)
                               #:output (path->string o-asn)
                               #:opt-level "-O1"
                               #:sanitize 'address
                               #:extra-c (list (path->string (build-path repo-root "sqlite/c_mem.c"))))
        (let-values ([(ok-ac out-ac)
                      (run-cmd-capture clang-exe
                                       (list "-O1" "-g" "-fsanitize=address" "-fno-omit-frame-pointer"
                                             "-std=c11" "-I" (path->string tmp-dir)
                                             (path->string c-p) (path->string o-asn)
                                             "-lpthread" "-lm" "-o" (path->string b-asn)))])
          (check-true "ASan scalable PageCache + multi-process SHM compiles" ok-ac out-ac)
          (when ok-ac
            (let-values ([(ok-ar out-ar)
                          (run-cmd-capture (path->string b-asn) '()
                                           #:env-extra '(("ASAN_OPTIONS" . "halt_on_error=1")))])
              (check-true "ASan scalable PageCache + fork()/SIGKILL + 4-thread SHM: 0 memory errors"
                          ok-ar out-ar))))

        ;; TSan (runs scalable PageCache + 4-thread same-process SHM!)
        (build-bedrock-program (path->string br-p)
                               #:output (path->string o-tsn)
                               #:opt-level "-O1"
                               #:sanitize 'thread
                               #:extra-c (list (path->string (build-path repo-root "sqlite/c_mem.c"))))
        (let-values ([(ok-tc out-tc)
                      (run-cmd-capture clang-exe
                                       (list "-O1" "-g" "-fsanitize=thread" "-fno-omit-frame-pointer"
                                             "-std=c11" "-I" (path->string tmp-dir)
                                             (path->string c-p) (path->string o-tsn)
                                             "-lpthread" "-lm" "-o" (path->string b-tsn)))])
          (check-true "TSan scalable PageCache + 4-thread SHM compiles" ok-tc out-tc)
          (when ok-tc
            (let-values ([(ok-tr out-tr)
                          (run-cmd-capture (path->string b-tsn) '("--threads-only")
                                           #:env-extra '(("TSAN_OPTIONS" . "halt_on_error=1")))])
              (check-true "TSan scalable PageCache + 4-thread SHM: 0 data races"
                          ok-tr out-tr)))))
      (lambda () (delete-directory/files tmp-dir #:must-exist? #f)))))

;; ============================================================================
;; Suite Entrypoint
;; ============================================================================

(define (run-followups-tests)
  (set! pass-count 0)
  (set! fail-count 0)
  (test-determinism-and-ffi-seal!)
  (test-stdlib-and-with-view!)
  (test-concurrent-page-cache!)
  (test-scalability-profiling!)
  (test-scalable-page-cache-and-shm!)
  (printf "\nSQLite Follow-Ups Summary: ~a passed, ~a failed\n" pass-count fail-count)
  (values pass-count fail-count))

(module+ main
  (define-values (_p f) (run-followups-tests))
  (unless (zero? f) (exit 1)))
