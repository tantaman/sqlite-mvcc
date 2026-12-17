#lang racket/base

;; WebAssembly targets (`tests/test-wasm.rkt`).
;;
;; `lang-maker build --target wasm32|wasm64` (and `build-bedrock-program #:target`)
;; compiles a Bedrock program for WebAssembly. These tests build the worked
;; examples for wasm32 and wasm64, run them under Node, and compare the output
;; with the native expected output or the Racket model:
;;   - Worked Example 1 (experiments/packet) as a module, wasm32 and wasm64,
;;     against expected/harness.out; a wasm32 object has the wasm magic
;;   - Worked Example 2 (experiments/query, three languages + a C host) against
;;     expected/pool_test.out
;;   - tests/fixtures/mvcc-slice (Box, Shared, epochs, atomics, f64) against the model,
;;     with the freestanding runtime allocator, no imports and bounded memory
;;   - target-dependent layout: a `#:layout c` struct with a pointer field agrees
;;     with clang's layout of the same C struct on each target
;;   - target-dependent proofs: `(sizeof (Ptr u8))` is 4 on wasm32, so a proof
;;     that needs it to be 8 is refuted there and holds on native and wasm64
;;   - `--shared` and `--sanitize` are rejected for wasm
;;   - the generated C runtime's allocator, arenas and epochs on wasm32/wasm64
;;
;; Needs clang with the WebAssembly target, wasm-ld (lld) and Node. Without them
;; the suite prints [SKIP] and counts nothing.

(require racket/file
         racket/list
         racket/port
         racket/string
         racket/system
         bedrock/compiler/driver)

(provide run-wasm-tests)

(define repo-root (simplify-path (build-path (current-directory))))
(define clang-exe (or (find-executable-path "clang") "/usr/bin/clang"))
(define node-exe (find-executable-path "node"))
(define lang-maker-exe (build-path repo-root "bin" "lang-maker"))
(define wasm-dir (build-path repo-root "tests" "wasm"))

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

(define (check-equal label actual expected)
  (check-true label (equal? actual expected)
              (format "expected ~s, got ~s" expected actual)))

(define (run-cmd-capture exe args)
  (define out (open-output-string))
  (define ok?
    (parameterize ([current-output-port out]
                   [current-error-port out])
      (apply system* exe (map (lambda (a) (if (path? a) (path->string a) a)) args))))
  (values ok? (get-output-string out)))

(define (first-line s)
  (let ([ls (string-split s "\n")]) (if (null? ls) "" (car ls))))

;; Builds with `build-bedrock-program`; returns (values ok? log), where log holds
;; the driver's output and, on failure, the error message.
(define (try-build src out
                   #:target target
                   #:extra-c [extra-c '()]
                   #:emit-ll [ll #f]
                   #:shared-lib? [shared? #f]
                   #:sanitize [sanitize #f])
  (define log (open-output-string))
  (with-handlers ([exn:fail? (lambda (e)
                               (values #f (string-append (get-output-string log) (exn-message e))))])
    (parameterize ([current-output-port log]
                   [current-error-port log])
      (build-bedrock-program (path->string src)
                             #:output (path->string out)
                             #:target target
                             #:extra-c (map path->string extra-c)
                             #:emit-ll (and ll (path->string ll))
                             #:shared-lib? shared?
                             #:sanitize sanitize))
    (values #t (get-output-string log))))

(define (node . args) (run-cmd-capture node-exe args))

;; Node 22 needs a flag for memory64; later versions may not accept the flag.
(define (node-wasm64 . args)
  (define-values (ok? out) (run-cmd-capture node-exe args))
  (if ok?
      (values ok? out)
      (run-cmd-capture node-exe (cons "--experimental-wasm-memory64" args))))

(define (node-for bits) (if (= bits 64) node-wasm64 node))

;; Can clang compile and link a wasm module for `triple`, and Node run it?
(define (toolchain-works? dir triple bits)
  (define c (build-path dir (format "probe~a.c" bits)))
  (define w (build-path dir (format "probe~a.wasm" bits)))
  (display-to-file "__attribute__((export_name(\"probe\"))) int probe(void) { return 7; }\n"
                   c #:exists 'replace)
  (define-values (cc-ok? _cc-out)
    (run-cmd-capture clang-exe (list (string-append "--target=" triple) "-O2" "-nostdlib"
                                     "-Wl,--no-entry" "-o" w c)))
  (and cc-ok?
       (let-values ([(ok? out) ((node-for bits) (build-path wasm-dir "call-exports.mjs") w
                                                "[[\"probe\", []]]")])
         (and ok? (string=? (first-line out) "7")))))

(define (module-info wasm)
  (define-values (ok? out) (node (build-path wasm-dir "module-info.mjs") wasm))
  (if ok?
      (let ([m (regexp-match #rx"\"imports\":\\[([^]]*)\\],\"exports\":\\[([^]]*)\\]" out)])
        (define (names s)
          (for/list ([x (in-list (string-split s ","))]) (string-trim x "\"")))
        (if m (values (names (cadr m)) (names (caddr m))) (values #f #f)))
      (values #f #f)))

(define (file-prefix path n)
  (call-with-input-file path (lambda (in) (read-bytes n in))))

;; Runs `thunk`, counting an unexpected exception as one failure so that one
;; broken case doesn't stop the rest of the suite.
(define (guarded label thunk)
  (with-handlers ([exn:fail? (lambda (e)
                               (check-true label #f (first-line (exn-message e))))])
    (thunk)))

(define tagged-src
  "#lang bedrock
;; C: typedef struct { uint8_t *p; uint32_t tag; } Tagged;
(define-struct Tagged #:layout c [p : (Ptr u8)] [tag : u32])
(export-c (get_tag [x : (Ref Tagged)]) -> u32
  (field x tag))
")

(define tagged-host-c
  "#include <stdint.h>
typedef struct { uint8_t *p; uint32_t tag; } Tagged;
uint32_t get_tag(const Tagged *x);
static uint8_t byte;
static Tagged t;
__attribute__((export_name(\"call_it\"))) uint32_t call_it(void) { t.p = &byte; t.tag = 42; return get_tag(&t); }
__attribute__((export_name(\"c_offset_of_tag\"))) uint32_t c_offset_of_tag(void) { return (uint32_t)__builtin_offsetof(Tagged, tag); }
")

;; Byte `idx` of a buffer that holds at least one pointer: provable for idx 5
;; only where pointers are 8 bytes.
(define (ptrsize-src idx)
  (format "#lang bedrock
(define-fn (peek #:ghost ([n : u64]) [buf : (Ref (Slice u8 n))]) -> u8
  #:requires (>= n (sizeof (Ptr u8)))
  (slice-ref buf ~a))

(export-c (peek_ptr [buf : (Ref (Slice u8 len))] [len : u64]) -> u8
  (if (>= len 8) (peek buf) 0))
" idx))

(define (run-wasm-tests)
  (set! pass-count 0)
  (set! fail-count 0)
  (define tmp (make-temporary-directory "bedrock-wasm-~a"))
  (dynamic-wind
    void
    (lambda () (run-cases tmp))
    (lambda () (delete-directory/files tmp #:must-exist? #f)))
  (printf "\nWebAssembly targets: ~a passed, ~a failed\n" pass-count fail-count)
  (values pass-count fail-count))

(define (run-cases tmp)
  (define (t . parts) (apply build-path tmp parts))
  (define has-wasm32? (and node-exe (toolchain-works? tmp "wasm32-unknown-unknown" 32)))
  (define has-wasm64? (and has-wasm32? (toolchain-works? tmp "wasm64-unknown-unknown" 64)))
  (cond
    [(not node-exe)
     (printf "  [SKIP] node not found: WebAssembly tests need Node to run modules\n")]
    [(not has-wasm32?)
     (printf "  [SKIP] clang cannot link a wasm32 module (needs the WebAssembly target and wasm-ld)\n")]
    [else
     (unless has-wasm64?
       (printf "  [NOTE] no wasm64 toolchain or Node memory64 support: wasm64 cases skipped\n"))
     (define bit-widths (if has-wasm64? '(32 64) '(32)))

     ;; ---- Worked Example 1: packet ----------------------------------------
     (printf "\n-- Worked Example 1 (experiments/packet)\n")
     (define pkt-src (build-path repo-root "experiments" "packet" "packet.rkt"))
     (define harness-out
       (string-trim (file->string (build-path repo-root "experiments" "packet" "expected" "harness.out"))))
     (for ([bits (in-list bit-widths)])
       (guarded (format "packet wasm~a" bits)
         (lambda ()
           (define w (t (format "packet~a.wasm" bits)))
           (define-values (ok? log) (try-build pkt-src w #:target (format "wasm~a" bits)))
           (check-true (format "packet.rkt builds as a wasm~a module" bits) ok? (first-line log))
           (when ok?
             (define-values (run-ok? out)
               ((node-for bits) (build-path wasm-dir "packet-harness.mjs") w (number->string bits)))
             (check-true (format "packet wasm~a output == expected/harness.out" bits)
                         (and run-ok? (string=? (string-trim out) harness-out))
                         (first-line out))))))
     (guarded "packet wasm32 object"
       (lambda ()
         (define o (t "packet32.o"))
         (define-values (ok? log) (try-build pkt-src o #:target "wasm32"))
         (check-true "packet.rkt -o packet.o --target wasm32 gives a wasm object"
                     (and ok? (equal? (file-prefix o 4) #"\0asm"))
                     (first-line log))))

     ;; ---- Worked Example 2: query (three languages + C host) --------------
     (printf "\n-- Worked Example 2 (experiments/query + C host)\n")
     (guarded "query wasm32"
       (lambda ()
         (define w (t "query32.wasm"))
         (define-values (ok? log)
           (try-build (build-path repo-root "experiments" "query" "server.rkt") w
                      #:target "wasm32"
                      #:extra-c (list (build-path wasm-dir "query-host.c"))))
         (check-true "query/server.rkt + query-host.c builds as a wasm32 module" ok? (first-line log))
         (when ok?
           (define-values (imports _exports) (module-info w))
           (check-equal "query module has no imports (pool_pin/pool_unpin linked from C)" imports '())
           (define-values (run-ok? out) (node (build-path wasm-dir "query-harness.mjs") w))
           (check-true "query wasm32 output == expected/pool_test.out"
                       (and run-ok?
                            (string=? (string-trim out)
                                      (string-trim (file->string (build-path repo-root "experiments" "query"
                                                                             "expected" "pool_test.out")))))
                       (first-line out)))))

     ;; ---- tests/fixtures/mvcc-slice vs the Racket model --------------------
     (printf "\n-- tests/fixtures/mvcc-slice vs the Racket model\n")
     (define mvcc-src (build-path repo-root "tests" "fixtures" "mvcc-slice" "mvcc.rkt"))
     (define m-cow (dynamic-require mvcc-src 'mvcc_demo_cow_and_track))
     (define m-real (dynamic-require mvcc-src 'mvcc_demo_sqlval_real))
     (define cow-cases '((10 100 20 200) (5 -7 9 1000000000000) (3 1 3 2) (0 0 1 -1)))
     (define real-cases '((10 2.5) (-3 0.25) (1099511627776 0.5)))
     (for ([bits (in-list bit-widths)])
       (guarded (format "mvcc wasm~a" bits)
         (lambda ()
           (define w (t (format "mvcc~a.wasm" bits)))
           (define-values (ok? log) (try-build mvcc-src w #:target (format "wasm~a" bits)))
           (check-true (format "mvcc.rkt builds as a wasm~a module" bits) ok? (first-line log))
           (when ok?
             (define-values (imports exports) (module-info w))
             (check-equal (format "mvcc wasm~a module has no imports (freestanding runtime)" bits)
                          imports '())
             (check-true (format "mvcc wasm~a exports memory, the demos, bedrock_alloc/free, __heap_base" bits)
                         (and exports
                              (for/and ([e (in-list '("memory" "mvcc_demo_cow_and_track"
                                                      "mvcc_demo_sqlval_real" "bedrock_alloc"
                                                      "bedrock_free" "__heap_base"))])
                                (member e exports)))
                         (format "~s" exports))
             (define calls
               (append
                (for/list ([c (in-list cow-cases)])
                  (format "[\"mvcc_demo_cow_and_track\", [~a]]"
                          (string-join (map (lambda (v) (format "\"~a\"" v)) c) ", ")))
                (for/list ([c (in-list real-cases)])
                  (format "[\"mvcc_demo_sqlval_real\", [\"~a\", ~a]]" (car c) (cadr c)))
                (list "[\"mvcc_demo_cow_and_track\", [\"10\", \"100\", \"20\", \"200\"], 20000]")))
             (define-values (run-ok? out)
               ((node-for bits) (build-path wasm-dir "call-exports.mjs") w
                                (string-append "[" (string-join calls ", ") "]")))
             (define lines (string-split out "\n"))
             (check-true (format "mvcc wasm~a runs" bits)
                         (and run-ok? (= (length lines) (+ (length cow-cases) (length real-cases) 2)))
                         (first-line out))
             (when (and run-ok? (= (length lines) (+ (length cow-cases) (length real-cases) 2)))
               (for ([c (in-list cow-cases)] [line (in-list lines)])
                 (check-equal (format "wasm~a mvcc_demo_cow_and_track~a == model" bits c)
                              (string->number line) (apply m-cow c)))
               (for ([c (in-list real-cases)] [line (in-list (drop lines (length cow-cases)))])
                 (define got (string->number line))
                 (define want (apply m-real c))
                 (check-true (format "wasm~a mvcc_demo_sqlval_real~a == model (~a)" bits c want)
                             (and got (= got want))
                             (format "got ~a" line)))
               (define repeat-result (list-ref lines (+ (length cow-cases) (length real-cases))))
               (define pages (string->number (cadr (string-split (last lines)))))
               (check-true (format "wasm~a: 20000 more calls still give 302 and memory stays <= 4 pages" bits)
                           (and (equal? (string->number repeat-result) 302) pages (<= pages 4))
                           (format "result ~a, ~a" repeat-result (last lines))))))))

     ;; ---- Target-dependent struct layout ----------------------------------
     (printf "\n-- Target-dependent layout (Ptr field in a #:layout c struct)\n")
     (define tagged-rkt (t "tagged.rkt"))
     (define tagged-c (t "tagged_host.c"))
     (display-to-file tagged-src tagged-rkt #:exists 'replace)
     (display-to-file tagged-host-c tagged-c #:exists 'replace)
     (define (get-tag-offset ll)
       (define m (regexp-match #px"define i32 @get_tag[^}]*getelementptr (?:inbounds )?i8, ptr [^,]+, i64 ([0-9]+)"
                               (file->string ll)))
       (and m (string->number (cadr m))))
     (guarded "tagged layout"
       (lambda ()
         (for ([target (in-list (append '("native" "wasm32") (if has-wasm64? '("wasm64") '())))]
               [want (in-list '(8 4 8))])
           (define ll (t (format "tagged-~a.ll" target)))
           (define-values (ok? log) (try-build tagged-rkt (t (format "tagged-~a.o" target))
                                               #:target target #:emit-ll ll))
           (check-equal (format "Tagged.tag is at offset ~a on ~a" want target)
                        (and ok? (get-tag-offset ll)) want))
         (for ([bits (in-list bit-widths)])
           (define w (t (format "tagged~a.wasm" bits)))
           (define-values (ok? log)
             (try-build tagged-rkt w #:target (format "wasm~a" bits) #:extra-c (list tagged-c)))
           (check-true (format "tagged.rkt + C host builds as a wasm~a module" bits) ok? (first-line log))
           (when ok?
             (define-values (run-ok? out)
               ((node-for bits) (build-path wasm-dir "call-exports.mjs") w
                                "[[\"call_it\", []], [\"c_offset_of_tag\", []]]"))
             (check-equal (format "wasm~a: get_tag reads the tag C wrote (42); C offsetof(tag)" bits)
                          (and run-ok? (take (string-split out "\n") 2))
                          (list "42" (if (= bits 32) "4" "8")))))))

     ;; ---- Target-dependent proofs -----------------------------------------
     (printf "\n-- Target-dependent proofs ((sizeof (Ptr u8)) per target)\n")
     (define p3 (t "ptrsize3.rkt"))
     (define p5 (t "ptrsize5.rkt"))
     (display-to-file (ptrsize-src 3) p3 #:exists 'replace)
     (display-to-file (ptrsize-src 5) p5 #:exists 'replace)
     (guarded "ptrsize proofs"
       (lambda ()
         (define-values (ok3 log3) (try-build p3 (t "p3.o") #:target "wasm32"))
         (check-true "byte 3 of a pointer-sized buffer: proved on wasm32" ok3 (first-line log3))
         (define-values (ok5n log5n) (try-build p5 (t "p5n.o") #:target "native"))
         (check-true "byte 5 of a pointer-sized buffer: proved on native (8-byte pointers)"
                     ok5n (first-line log5n))
         (when has-wasm64?
           (define-values (ok5w log5w) (try-build p5 (t "p5w64.o") #:target "wasm64"))
           (check-true "byte 5: proved on wasm64" ok5w (first-line log5w)))
         (define-values (ok5 log5) (try-build p5 (t "p5w32.o") #:target "wasm32"))
         (check-true "byte 5: refuted on wasm32 with counterexample n = 4"
                     (and (not ok5) (regexp-match? #rx"n = 4" log5))
                     (if ok5 "built" (first-line log5)))
         (define-values (chk32 chk32-out)
           (run-cmd-capture lang-maker-exe (list "check" p5 "--target" "wasm32")))
         (check-true "lang-maker check --target wasm32 rejects byte 5"
                     (and (not chk32) (regexp-match? #px"n (?:= 4|-> #x0*4)\\b" chk32-out))
                     (first-line chk32-out))
         (define-values (chk64 chk64-out)
           (run-cmd-capture lang-maker-exe (list "check" "--target" "wasm64" p5)))
         (check-true "lang-maker check --target wasm64 accepts byte 5" chk64 (first-line chk64-out))))

     ;; ---- Options that make no sense for wasm ------------------------------
     (printf "\n-- Rejected options\n")
     (guarded "rejected options"
       (lambda ()
         (define-values (sh-ok? sh-log)
           (try-build pkt-src (t "packet.so") #:target "wasm32" #:shared-lib? #t))
         (check-true "--shared with --target wasm32 is an error that points at -o <file>.wasm"
                     (and (not sh-ok?) (regexp-match? #rx"[.]wasm" sh-log))
                     (first-line sh-log))
         (define-values (san-ok? san-log)
           (try-build pkt-src (t "packet-asan.wasm") #:target "wasm32" #:sanitize 'address))
         (check-true "--sanitize with --target wasm32 is an error" (not san-ok?) (first-line san-log))))

     ;; ---- The generated C runtime on its own -------------------------------
     (printf "\n-- Freestanding C runtime (allocator, arenas, epochs)\n")
     (define rt-c (t "runtime.c"))
     (display-to-file (emit-c-runtime-source all-runtime-symbols) rt-c #:exists 'replace)
     (for ([bits (in-list bit-widths)])
       (guarded (format "runtime wasm~a" bits)
         (lambda ()
           (define w (t (format "runtime~a.wasm" bits)))
           (define-values (cc-ok? cc-out)
             (run-cmd-capture clang-exe
                              (list (format "--target=wasm~a-unknown-unknown" bits) "-O2" "-mbulk-memory"
                                    "-Wall" "-nostdlib" "-Wl,--no-entry" "-o" w rt-c
                                    (build-path wasm-dir "runtime-alloc-test.c"))))
           (check-true (format "full runtime compiles and links for wasm~a" bits) cc-ok? (first-line cc-out))
           (when cc-ok?
             (define-values (run-ok? out)
               ((node-for bits) (build-path wasm-dir "call-exports.mjs") w "[[\"run\", []]]"))
             (check-true (format "wasm~a runtime: alloc/free reuse, alignment, zeroing, memory.grow, arenas, epochs"
                                 bits)
                         (and run-ok? (string=? (first-line out) "0"))
                         (format "run() = ~a" (first-line out)))))))]))
