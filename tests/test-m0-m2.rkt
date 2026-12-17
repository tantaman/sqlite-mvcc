#lang racket/base

;; Regression test suite for Milestones M0, M1, M2, and M4 basics:
;;   - M0: Multi-module integers/let/if/calls, Racket model, native C call
;;   - M1: Worked Example 1 (unmodified experiments/packet/packet.rkt + harness.c),
;;         lazy precondition refutation with counterexample, ARM64 load fusion,
;;         zero runtime symbols, --checked trap builds, negative ownership/effect/refinement corpus
;;   - M2: Cross-module closures, abort & call effects (Rules 4 & 5), defer & drops on abort
;;   - M2b: Abort handlers inside closure-taking functions (lexical scoping), split field borrows
;;   - M4: Core IR interpreter vs Racket reference model vs native .dylib via FFI differential test

(require racket/file
         racket/list
         racket/path
         racket/port
         racket/string
         racket/system
         ffi/unsafe
         bedrock/compiler/driver
         bedrock/model/runtime)

(provide run-m0-m2-tests)

(define repo-root
  (simplify-path (build-path (collection-file-path "ast.rkt" "bedrock") 'up 'up)))

(define pass-count 0)
(define fail-count 0)

(define (check-true label cond-val [detail ""])
  (if cond-val
      (begin (set! pass-count (+ pass-count 1))
             (printf "  [PASS] ~a\n" label))
      (begin (set! fail-count (+ fail-count 1))
             (printf "  [FAIL] ~a ~a\n" label detail))))

(define (check-equal label actual expected)
  (if (equal? actual expected)
      (check-true label #t)
      (check-true label #f (format "(got ~v, expected ~v)" actual expected))))

(define (run-cmd-out . args)
  (define out (open-output-string))
  (define err (open-output-string))
  (define ok?
    (parameterize ([current-output-port out]
                   [current-error-port err])
      (apply system* args)))
  (values ok? (get-output-string out) (get-output-string err)))

(define (compile-temp-module-expect-error dir name code expected-stage-substr)
  (define p (build-path dir name))
  (display-to-file code p #:exists 'replace)
  (define err-msg #f)
  (with-handlers ([exn:fail? (lambda (e) (set! err-msg (exn-message e)))])
    (parameterize ([current-namespace (make-base-namespace)])
      (dynamic-require p #f)))
  (check-true
   (format "negative corpus rejects ~a (~a)" name expected-stage-substr)
   (and (string? err-msg)
        (regexp-match? (regexp (regexp-quote expected-stage-substr)) err-msg))
   (format "(got error: ~v)" err-msg)))

(define (run-m0-m2-tests)
  (set! pass-count 0)
  (set! fail-count 0)
  (define tmp (make-temporary-directory "lm-m0-m2-~a"))
  (dynamic-wind
    void
    (lambda ()
      (printf "=== M0: Multi-module Plumbing (Model + Native C) ===\n")
      (let* ([released '()]
             [owner (lambda (id)
                      (br:share id (lambda (v) (set! released (cons v released)))))]
             [box (br:make-struct 'Owner '(handle) (vector (owner 1)))])
        (br:field-set! box 'handle (owner 2))
        (check-true "Replacing an owned field drops the old value" (equal? released '(1)))
        (br:field-set! box 'handle (br:shared-clone (br:field-ref box 'handle)))
        (check-true "Replacement evaluates before the previous handle drops" (equal? released '(1)))
        (define prev (br:field-set! box 'handle (owner 3) #t))
        (br:drop! box)
        (check-true "Structural drop releases only the current owner" (equal? released '(3 1)))
        (br:drop! prev)
        (check-true "The returned owner stays live until its own drop" (equal? released '(2 3 1))))
      (define m0-a (build-path tmp "m0_math.rkt"))
      (define m0-b (build-path tmp "m0_entry.rkt"))
      (display-to-file
       "#lang bedrock
        (provide add-scaled)
        (define-fn (add-scaled [x : i64] [y : i64]) -> i64
          (let ([t (* x 3)])
            (if (> y 0) (+ t y) (- t y))))"
       m0-a #:exists 'replace)
      (display-to-file
       "#lang bedrock
        (require \"m0_math.rkt\")
        (provide compute_m0)
        (export-c (compute_m0 [a : i64] [b : i64]) -> i64
          (+ (add-scaled a b) 10))"
       m0-b #:exists 'replace)

      ;; Run in Racket reference model
      (define model-compute (dynamic-require m0-b 'compute_m0))
      (check-equal "M0 model compute_m0(4, 5) = 27" (model-compute 4 5) 27)
      (check-equal "M0 model compute_m0(4, -5) = 27" (model-compute 4 -5) 27)

      ;; Build native shared library and call via Racket FFI
      (define shlib-ext (if (eq? (system-type 'os) 'macosx) "dylib" "so"))
      (define m0-dylib (build-path tmp (format "m0.~a" shlib-ext)))
      (build-bedrock-program m0-b #:output m0-dylib #:shared-lib? #t)
      (define lib-m0 (ffi-lib m0-dylib))
      (define native-compute (get-ffi-obj "compute_m0" lib-m0 (_fun _int64 _int64 -> _int64)))
      (check-equal "M0 native FFI compute_m0(4, 5) = 27" (native-compute 4 5) 27)
      (check-equal "M0 native FFI compute_m0(4, -5) = 27" (native-compute 4 -5) 27)

      (printf "\n=== M1: Worked Example 1 (experiments/packet/packet.rkt) ===\n")
      (define pkt-src (build-path repo-root "experiments" "packet" "packet.rkt"))
      (define pkt-o   (build-path tmp "packet.o"))
      (define pkt-ll  (build-path tmp "packet.ll"))
      (define pkt-h   (build-path tmp "packet.h"))
      (define pkt-aud (build-path tmp "packet.audit"))
      (define pkt-so  (build-path tmp (format "packet.~a" shlib-ext)))

      (build-bedrock-program pkt-src
                             #:output pkt-o
                             #:emit-ll pkt-ll
                             #:emit-h pkt-h
                             #:audit pkt-aud)
      (check-true "M1 packet.o exists" (file-exists? pkt-o))

      ;; Link with unmodified experiments/packet/harness.c
      (define harness-c (build-path repo-root "experiments" "packet" "harness.c"))
      (define harness-bin (build-path tmp "harness"))
      (define expected-out
        (file->string (build-path repo-root "experiments" "packet" "expected" "harness.out")))
      (define-values (cc-ok _1 cc-err)
        (run-cmd-out (find-executable-path "clang") "-O2"
                     (path->string harness-c) (path->string pkt-o)
                     "-o" (path->string harness-bin)))
      (check-true "M1 harness.c links with zero runtime" cc-ok cc-err)
      (define-values (run-ok run-out run-err) (run-cmd-out (path->string harness-bin)))
      (check-true "M1 harness executes" run-ok run-err)
      (check-equal "M1 harness output matches expected/harness.out byte-for-byte"
                   run-out expected-out)

      ;; Check symbols (only _process_packet exported)
      (define-values (_nm-ok nm-out _nm-err)
        (run-cmd-out (find-executable-path "nm") (path->string pkt-o)))
      (check-true "M1 exports process_packet" (regexp-match? #rx"T _?process_packet" nm-out))
      (check-true "M1 imports zero runtime symbols" (not (regexp-match? #rx" U " nm-out)))

      ;; Check emitted LLVM IR satisfies Appendix Test 8 (scalar phis, no aggregate phi)
      (define ll-txt (file->string pkt-ll))
      (check-true "M1 LLVM IR uses scalar phi + insertvalue poison"
                  (and (regexp-match? #rx"insertvalue \\{ i1, i16 \\} poison" ll-txt)
                       (not (regexp-match? #rx"phi \\{ i1, i16 \\}" ll-txt))))
      ;; LLVM facts appear only where proved; never `noalias` on a C entry point.
      (check-true "M1 LLVM IR puts no noalias on the exported entry point"
                  (not (regexp-match? #rx"define[^\n]*@process_packet[^\n]*noalias" ll-txt)))

      ;; Check native assembly fuses two byte loads into 16-bit load (ldrh on ARM64, movzwl on x86_64)
      ;; and fully inlines read-and-mark (no bl / call instructions).
      (define-values (asm-ok asm-out _asm-err)
        (run-cmd-out (find-executable-path "clang") "-O3" "-S" (path->string pkt-ll) "-o" "-"))
      (check-true "M1 clang -O3 assembly compiles" asm-ok)
      (check-true "M1 native assembly fuses two byte loads into 16-bit load (ldrh/movzwl)"
                  (regexp-match? #rx"(ldrh|movzwl)\t" asm-out))
      (check-true "M1 read-and-mark is fully inlined (no bl/call calls)"
                  (not (regexp-match? #rx"\t(bl|callq?)\t" asm-out)))

      ;; Check C header & audit report
      (define hdr-txt (file->string pkt-h))
      (check-true "M1 C header declares process_packet"
                  (regexp-match? #rx"int32_t process_packet\\(uint8_t \\*pkt, uint64_t len, uint64_t off\\);" hdr-txt))
      (define aud-txt (file->string pkt-aud))
      (check-true "M1 audit report records export-c slice assumption and Z3"
                  (and (regexp-match? #rx"export-c `process_packet`" aud-txt)
                       (regexp-match? #rx"Z3" aud-txt)))

      ;; Differential test: Racket model vs Core IR interpreter vs Native FFI (.dylib)
      (build-bedrock-program pkt-src #:output pkt-so #:shared-lib? #t)
      (define lib-pkt (ffi-lib pkt-so))
      (define native-pkt (get-ffi-obj "process_packet" lib-pkt (_fun _pointer _uint64 _uint64 -> _int32)))

      (define pkt-ns (begin (dynamic-require pkt-src #f) (module->namespace pkt-src)))
      (define model-pkt (eval 'process_packet pkt-ns))

      (define-values (pkt-root pkt-arts) (load-module-artifacts pkt-src))
      (define-values (pkt-spec _sa _sv) (specialize-program pkt-root pkt-arts))
      (define pkt-core (lower-to-core-ir pkt-spec))
      (check-true "M1 Core IR passes verify-core-prog" (verify-core-prog pkt-core))

      (define diff-cases
        (list (list (bytes #xAA 0 #x34 #x12 0 0 #xCD #xAB) 8 2)
              (list (bytes #xAA 0 #x34 #x12 0 0 #xCD #xAB) 8 6)
              (list (bytes #xAA 0 #x34 #x12 0 0 #xCD #xAB) 8 7)
              (list (bytes #xAA 0 #x34 #x12 0 0 #xCD #xAB) 8 #xFFFFFFFFFFFFFFFF)
              (list (bytes #xAA 0 #x34 #x12 0 0 #xCD #xAB) 7 0)
              (list (bytes #x00 0 #x34 #x12 0 0 #xCD #xAB) 8 2)))
      (define all-diff-ok?
        (for/and ([tc (in-list diff-cases)])
          (define init-bs (first tc))
          (define len (second tc))
          (define off (third tc))
          ;; Model
          (define m-bs (bytes-copy init-bs))
          (define m-res (model-pkt (br:bytes->slice m-bs) len off))
          ;; Native FFI
          (define n-bs (bytes-copy init-bs))
          (define n-res (native-pkt n-bs len off))
          ;; Core IR interp
          (define mem (make-interp-mem))
          (define ptr (mem-alloc! mem (bytes-length init-bs)))
          (mem-write-bytes! mem ptr init-bs)
          (define-values (c-vals _mem2) (core-interp-prog pkt-core 'process_packet (list ptr len off) #:mem mem))
          (define c-res (core-val->signed 32 (car c-vals)))
          (define c-bs (mem-read-bytes mem ptr (bytes-length init-bs)))
          (and (= m-res n-res c-res)
               (equal? m-bs n-bs)
               (equal? m-bs c-bs))))
      (check-true "M1/M4 3-way differential parity (Model == Core IR Interp == Native FFI) on 6 packet cases"
                  all-diff-ok?)

      ;; Checked build mode (--checked) compiles and matches harness
      (define pkt-chk-o (build-path tmp "packet_chk.o"))
      (build-bedrock-program pkt-src #:output pkt-chk-o #:checked? #t)
      (define harness-chk-bin (build-path tmp "harness_chk"))
      (define-values (cc2 _2 _e2)
        (run-cmd-out (find-executable-path "clang") "-O2"
                     (path->string harness-c) (path->string pkt-chk-o)
                     "-o" (path->string harness-chk-bin)))
      (define-values (r2 o2 _re2) (run-cmd-out (path->string harness-chk-bin)))
      (check-true "M1 --checked build passes harness with zero false traps"
                  (and cc2 r2 (equal? o2 expected-out)))

      (printf "\n=== M1: Negative Corpus (Refinements, Ownership, Effects, Unsafe) ===\n")
      ;; 1. Lazy precondition (off + 2 <= n) refuted by Z3 with counterexample
      (compile-temp-module-expect-error
       tmp "neg_lazy_precond.rkt"
       "#lang bedrock
        (define-effect BadMagic #:abort)
        (define-fn (bad-read #:ghost ([n : u64]) [pkt : (Mut (Slice u8 n))] [off : u64]) -> u16
          #:effects (BadMagic)
          #:requires (and (>= n 8) (<= (+ off 2) n))
          (let* ([lo (zext u16 (slice-ref pkt off))]
                 [hi (zext u16 (slice-ref pkt (+ off 1)))])
            (bitor lo (shl hi 8))))"
       "counterexample")

      ;; 2. Use after move of Box resource
      (compile-temp-module-expect-error
       tmp "neg_use_after_move.rkt"
       "#lang bedrock
        (define-fn (consume [b : (Box i64)]) -> i64 (box-unbox b))
        (define-fn (bad) -> i64
          (let ([b (box-new 42)])
            (let ([x (consume b)])
              (+ x (consume b)))))"
       "ownership")

      ;; 3. Overlapping Mut arguments
      (compile-temp-module-expect-error
       tmp "neg_mut_overlap.rkt"
       "#lang bedrock
        (define-fn (swap [a : (Mut u64)] [b : (Mut u64)]) -> Unit
          (let ([tmp (deref a)])
            (mut-set! a (deref b))
            (mut-set! b tmp)))
        (define-fn (bad [x : (Mut u64)]) -> Unit
          (swap x x))"
       "ownership")

      ;; 4. Mutating source while Ref view active
      (compile-temp-module-expect-error
       tmp "neg_view_conflict.rkt"
       "#lang bedrock
        (define-struct Pair #:layout c [a : u64] [b : u64])
        (define-fn (bad [p : (Mut Pair)]) -> u64
          (let-view ([v (field p a)])
            (set-field! p a 99)
            (deref v)))"
       "ownership")

      ;; 5. let-view #:mut on immutable Shared
      (compile-temp-module-expect-error
       tmp "neg_shared_mut.rkt"
       "#lang bedrock
        (define-fn (bad [s : (Ref (Shared u64))]) -> u64
          (let-view #:mut ([v (shared-deref s)])
            (deref v)))"
       "Shared data is immutable")

      ;; 6. Unhandled abort effect
      (compile-temp-module-expect-error
       tmp "neg_unhandled_eff.rkt"
       "#lang bedrock
        (define-effect Boom #:abort)
        (define-fn (bad) -> u64 (perform Boom))"
       "effects")

      ;; 7. Effect Rule 4: handle clause cannot re-enter its own handler
      (compile-temp-module-expect-error
       tmp "neg_rule4.rkt"
       "#lang bedrock
        (define-effect Boom #:abort)
        (define-fn (bad) -> i64
          (handle
            (perform Boom)
            [(Boom) (perform Boom)]))"
       "effects")

      ;; 8. export-c with unhandled effect
      (compile-temp-module-expect-error
       tmp "neg_export_eff.rkt"
       "#lang bedrock
        (define-effect Boom #:abort)
        (export-c (bad_export) -> i32 (perform Boom))"
       "effects")

      ;; 9. Suspend inside with-epoch rejected
      (compile-temp-module-expect-error
       tmp "neg_epoch_suspend.rkt"
       "#lang bedrock
        (define-fn (bad) -> Unit
          #:effects (Suspend)
          (with-epoch
            (perform Suspend)))"
       "effects")

      ;; 10. Arena region escape rejected
      (compile-temp-module-expect-error
       tmp "neg_arena_escape.rkt"
       "#lang bedrock
        (define-fn (bad) -> i64
          (let ([p (with-arena (a) (arena-alloc a 42))])
            (let-view ([v (in-deref p)]) (deref v))))"
       "escapes `with-arena`")

      ;; 11. Ghost index used in runtime computation rejected
      (compile-temp-module-expect-error
       tmp "neg_ghost_runtime.rkt"
       "#lang bedrock
        (define-fn (bad #:ghost ([n : u64]) [s : (Ref (Slice u8 n))]) -> u64
          n)"
       "elaborate")

      ;; 12. Unsafe block without requiring bedrock/unsafe rejected
      (compile-temp-module-expect-error
       tmp "neg_unsafe_gate.rkt"
       "#lang bedrock
        (define-fn (bad) -> u64 (unsafe 42))"
       "parse")

      (printf "\n=== M2: Cross-Module Closures, Call/Abort Effects, Defer & Drops ===\n")
      (define m2-lib (build-path tmp "m2_iter.rkt"))
      (define m2-app (build-path tmp "m2_app.rkt"))
      (display-to-file
       "#lang bedrock
        (provide for-each-row Row Emit)
        (define-struct Row #:layout c [k : i64] [v : i64])
        (define-effect (Emit [x : i64]) -> Unit #:call)
        (define-fn (for-each-row [rows : (Ref (Slice Row n))] [n : u64]
                                 [pred : (Fn ([r : (Ref Row)]) -> bool)]) -> Unit
          #:effects (Emit)
          (for-index ([i n])
            (let-view ([r (slice-at rows i)])
              (when (pred r)
                (perform Emit (field r v))))))"
       m2-lib #:exists 'replace)
      (display-to-file
       "#lang bedrock
        (require \"m2_iter.rkt\")
        (provide sum_matching)
        (define-struct Acc #:layout c [total : i64])
        (define-effect LimitHit #:abort)
        (export-c (sum_matching [rows : (Ref (Slice Row n))] [n : u64]
                                [min-k : i64] [limit : i64] [cleanup-flag : (Mut i64)]) -> i64
          (handle
            (defer (mut-set! cleanup-flag 1)
              (let ([acc (Acc 0)])
                (let-view #:mut ([acc-mut (field acc total)])
                  (handle
                    (for-each-row rows n
                      (lambda ([r : (Ref Row)]) (>= (field r k) min-k)))
                    [(Emit val)
                     (let ([next (+ (deref acc-mut) val)])
                       (if (> next limit)
                           (perform LimitHit)
                           (mut-set! acc-mut next)))])
                  (deref acc-mut))))
            [(LimitHit) -999]))"
       m2-app #:exists 'replace)

      (define m2-ll (build-path tmp "m2.ll"))
      (define m2-so (build-path tmp (format "m2.~a" shlib-ext)))
      (build-bedrock-program m2-app #:output m2-so #:emit-ll m2-ll #:shared-lib? #t)
      (define-values (m2-asm-ok m2-asm _m2-aerr)
        (run-cmd-out (find-executable-path "clang") "-O3" "-S" (path->string m2-ll) "-o" "-"))
      (check-true "M2 cross-module closure + call-effect loop compiles with ZERO bl/call calls"
                  (and m2-asm-ok (not (regexp-match? #rx"\t(bl|callq?)\t" m2-asm))))

      ;; Execute native M2 via FFI: normal case & abort case (defer must set cleanup-flag=1 on BOTH!)
      (define lib-m2 (ffi-lib m2-so))
      (define native-m2 (get-ffi-obj "sum_matching" lib-m2
                                     (_fun _pointer _uint64 _int64 _int64 _pointer -> _int64)))
      ;; 4 rows: (1,10), (5,20), (10,30), (20,40)
      (define rows-buf (malloc _int64 8 'atomic))
      (for ([v (in-list '(1 10 5 20 10 30 20 40))] [idx (in-naturals)])
        (ptr-set! rows-buf _int64 idx v))
      (define flag-ptr (malloc _int64 1 'atomic))
      (ptr-set! flag-ptr _int64 0 0)
      (define m2-res-ok (native-m2 rows-buf 4 5 1000 flag-ptr))
      (check-equal "M2 normal sum_matching = 20+30+40 = 90" m2-res-ok 90)
      (check-equal "M2 defer ran on normal exit (cleanup-flag = 1)" (ptr-ref flag-ptr _int64 0) 1)

      (ptr-set! flag-ptr _int64 0 0)
      (define m2-res-abort (native-m2 rows-buf 4 5 45 flag-ptr))
      (check-equal "M2 LimitHit abort returns -999" m2-res-abort -999)
      (check-equal "M2 defer STILL ran on LimitHit abort exit (cleanup-flag = 1)"
                   (ptr-ref flag-ptr _int64 0) 1)

      (printf "\n=== M2b: Abort Handlers Around Closures (Lexical Scoping) ===\n")
      (define m2b-src (build-path tmp "m2b_handlers.rkt"))
      (display-to-file
       "#lang bedrock
        (require bedrock/unsafe)
        (define-effect Boom #:abort)
        (define-effect (Emit [x : i64]) -> Unit #:call)
        (define-fn (boom-if [x : i64]) -> i64
          #:effects (Boom)
          (if (> x 5) (perform Boom) x))
        ;; Handles a Boom from a plain callee, inside a function that takes a closure
        (define-fn (apply-safe [x : i64] [g : (Fn ([v : i64]) -> i64)]) -> i64
          (handle (boom-if (g x)) [(Boom) -1]))
        ;; Handles Boom itself; a Boom raised by the closure it is given is not its to catch
        (define-fn (guarded [g : (Fn ([v : i64]) -> i64)] [x : i64]) -> i64
          (handle (g x) [(Boom) -100]))
        ;; Calls its closure directly and forwards it to guarded, inside its own Boom handler
        (define-fn (twice [g : (Fn ([v : i64]) -> i64)] [x : i64]) -> i64
          (handle (guarded g (g x)) [(Boom) -200]))
        (define-fn (emit-all [n : i64]) -> Unit
          #:effects (Emit)
          (perform Emit n))
        ;; Rule 4: the Emit handler's Boom goes to handlers outside this handle
        (define-fn (rule4-inner [x : i64]) -> i64
          #:effects (Boom)
          (handle (begin (emit-all x) 0)
            [(Emit v) (when (> v 5) (perform Boom))]
            [(Boom) -100]))
        (export-c (handle_in_hof [x : i64]) -> i64
          (apply-safe x (lambda ([v : i64]) (+ v 1))))
        (export-c (closure_perform [x : i64]) -> i64
          (handle (guarded (lambda ([v : i64]) (if (> v 5) (perform Boom) v)) x) [(Boom) -1]))
        (export-c (closure_callee [x : i64]) -> i64
          (handle (guarded (lambda ([v : i64]) (boom-if v)) x) [(Boom) -1]))
        (export-c (forwarded [x : i64]) -> i64
          (handle (twice (lambda ([v : i64]) (boom-if v)) x) [(Boom) -1]))
        (export-c (let_bound [x : i64]) -> i64
          (handle
            (let ([g (lambda ([v : i64]) (boom-if v))])
              (handle (g x) [(Boom) -100]))
            [(Boom) -1]))
        (export-c (rule4 [x : i64]) -> i64
          (handle (rule4-inner x) [(Boom) -1]))
        (export-c (nested [x : i64]) -> i64
          (handle (+ 1 (handle (boom-if x) [(Boom) (perform Boom)])) [(Boom) -1]))

        (define-effect Early #:abort)
        (define-struct Token #:layout c #:drop release [counter : (Ptr i64)])
        (define-fn (release [t : (Mut Token)]) -> Unit
          (unsafe (let ([p (field t counter)]) (ptr-write! p (+ (ptr-read p) 1)))))
        (define-fn (consume [t : Token] [x : i64]) -> i64
          #:effects (Boom)
          (if (> x 0) (perform Boom) x))
        (export-c (drop_paths [p : (Ptr i64)] [x : i64]) -> i64
          (let ([t (Token p)])
            (handle
              (handle (if (< x 0) (perform Boom) (consume t x))
                [(Boom) (perform Boom)])
              [(Boom) -1])))
        (export-c (drop_nested [p : (Ptr i64)] [x : i64]) -> i64
          (let ([t (Token p)])
            (handle
              (handle (if (< x 0) (perform Early) (consume t x))
                [(Early) (consume t 0)])
              [(Boom) -1])))
        (export-c (drop_args [p : (Ptr i64)] [x : i64]) -> i64
          (let ([t (Token p)])
            (handle (consume t (if (< x 0) (perform Boom) x))
              [(Boom) -1])))
        (define-struct Pair #:layout c [t : Token] [v : i64])
        (export-c (drop_pack [p : (Ptr i64)] [x : i64]) -> i64
          (let ([t (Token p)])
            (handle (let ([pair (Pair t (if (= x 0) 0 (perform Boom)))])
                      (field pair v))
              [(Boom) -1])))
        (export-c (shadow_drop [p : (Ptr i64)]) -> i64
          (let ([t (Token p)])
            (handle
              (let ([t (Token p)]) (consume t 1))
              [(Boom) (handle (consume t 0) [(Boom) -1])])))
        (define-fn (borrow_token [t : (Ref Token)] [x : i64]) -> i64
          #:effects (Boom)
          (if (> x 0) (perform Boom) x))
        (export-c (drop_ref_temp [p : (Ptr i64)] [x : i64]) -> i64
          (handle
            (borrow_token (Token p) (if (< x 0) (perform Boom) x))
            [(Boom) -1]))
        (export-c (drop_field_temp [p : (Ptr i64)] [x : i64]) -> i64
          (field (Pair (Token p) x) v))
        (export-c (drop_view_temp [p : (Ptr i64)] [x : i64]) -> i64
          (handle
            (let-view ([v (field (Pair (Token p) x) v)])
              (if (> (deref v) 0) (perform Boom) (deref v)))
            [(Boom) -1]))
        (define-struct OuterDrop #:layout c #:drop outer_drop [counter : (Ptr i64)] [inner : Token])
        (define-fn (outer_drop [o : (Mut OuterDrop)]) -> Unit
          (unsafe (let ([p (field o counter)]) (ptr-write! p (+ (* (ptr-read p) 10) 1)))))
        (export-c (drop_custom_then_fields [p : (Ptr i64)]) -> i64
          (let ([o (OuterDrop p (Token p))])
            0))"
       m2b-src #:exists 'replace)
      (define m2b-so (build-path tmp (format "m2b.~a" shlib-ext)))
      (build-bedrock-program m2b-src #:output m2b-so #:shared-lib? #t)
      (define lib-m2b (ffi-lib m2b-so))
      (define (m2b fn x) ((get-ffi-obj fn lib-m2b (_fun _int64 -> _int64)) x))
      (check-equal "handle in a closure-taking fn catches its callee's abort" (m2b "handle_in_hof" 9) -1)
      (check-equal "handle in a closure-taking fn: no abort, normal result" (m2b "handle_in_hof" 4) 5)
      (check-equal "closure's own perform skips the callee's handler" (m2b "closure_perform" 9) -1)
      (check-equal "abort from a closure's callee skips the callee's handler" (m2b "closure_callee" 9) -1)
      (check-equal "forwarded closure's abort skips both callees' handlers" (m2b "forwarded" 9) -1)
      (check-equal "forwarded closure without abort returns normally" (m2b "forwarded" 3) 3)
      (check-equal "let-bound closure's abort skips a handle written after it" (m2b "let_bound" 9) -1)
      (check-equal "Rule 4: #:call handler's abort skips its own handle's clause" (m2b "rule4" 9) -1)
      (check-equal "nested handle re-raises to the enclosing handle" (m2b "nested" 9) -1)
      (check-equal "nested handle without abort returns normally" (m2b "nested" 3) 4)

      (for ([name '("drop_paths" "drop_nested" "drop_args" "drop_pack" "drop_ref_temp")])
        (define go (get-ffi-obj name lib-m2b (_fun _pointer _int64 -> _int64)))
        (for ([x '(-1 0 1)])
          (ptr-set! flag-ptr _int64 0 0)
          (define got (go flag-ptr x))
          (check-equal (format "~a(~a) handler result" name x) got
                       (if (or (> x 0) (and (< x 0) (not (equal? name "drop_nested")))) -1 0))
          (check-equal (format "~a(~a) drops the owned token exactly once" name x)
                       (ptr-ref flag-ptr _int64 0) 1)))
      (let ([go-fld (get-ffi-obj "drop_field_temp" lib-m2b (_fun _pointer _int64 -> _int64))]
            [go-vw  (get-ffi-obj "drop_view_temp"  lib-m2b (_fun _pointer _int64 -> _int64))])
        (ptr-set! flag-ptr _int64 0 0)
        (check-equal "drop_field_temp returns scalar field" (go-fld flag-ptr 42) 42)
        (check-equal "drop_field_temp drops temporary struct exactly once" (ptr-ref flag-ptr _int64 0) 1)
        (for ([x '(0 1)])
          (ptr-set! flag-ptr _int64 0 0)
          (check-equal (format "drop_view_temp(~a) result" x) (go-vw flag-ptr x) (if (> x 0) -1 0))
          (check-equal (format "drop_view_temp(~a) drops temporary struct exactly once" x)
                       (ptr-ref flag-ptr _int64 0) 1))
        ;; Custom #:drop runs first (0*10+1 = 1), then inner Token field auto-drops (1+1 = 2)
        (let ([go-cf (get-ffi-obj "drop_custom_then_fields" lib-m2b (_fun _pointer -> _int64))])
          (ptr-set! flag-ptr _int64 0 0)
          (check-equal "drop_custom_then_fields result" (go-cf flag-ptr) 0)
          (check-equal "custom #:drop runs before automatic field drop" (ptr-ref flag-ptr _int64 0) 2)))
      (define shadow-drop (get-ffi-obj "shadow_drop" lib-m2b (_fun _pointer -> _int64)))
      (ptr-set! flag-ptr _int64 0 0)
      (check-equal "a moved inner binding does not move its namesake" (shadow-drop flag-ptr) 0)
      (check-equal "shadowed and shadowing tokens drop separately" (ptr-ref flag-ptr _int64 0) 2)
      (compile-temp-module-expect-error
       tmp "moved_abort.rkt"
       "#lang bedrock
        (define-effect Boom #:abort)
        (define-fn (consume [t : (Box i64)]) -> Unit #:effects (Boom) (perform Boom))
        (define-fn (bad [t : (Box i64)] [x : i64]) -> Unit #:effects (Boom)
          (handle (if (< x 0) (perform Boom) (consume t))
            [(Boom) (consume t)]))"
       "use after move of `t`")
      (compile-temp-module-expect-error
       tmp "shadowed_abort.rkt"
       "#lang bedrock
        (define-effect Boom #:abort)
        (define-fn (consume [t : (Box i64)]) -> Unit (void))
        (define-fn (bad [t : (Box i64)]) -> Unit
          (handle (begin (consume t) (let ([t 42]) (perform Boom)))
            [(Boom) (consume t)]))"
       "use after move of `t`")

      (printf "\n=== M2b: Split Borrows of Disjoint Struct Fields ===\n")
      (define fields-src (build-path tmp "m2b_fields.rkt"))
      (display-to-file
       "#lang bedrock
        (provide take_fields take_after_abort)
        (define-struct P #:layout c [x : i64] [y : i64])
        (define-struct Node #:layout c [val : (Box i64)] [rank : i64])
        (define-struct State #:layout c [node : Node] [count : i64])
        (define-fn (take [s : (Mut State)] [i : i64]) -> Node
          (replace-field! s node (Node (box-new i) (field s count))))
        (export-c (take_fields [i : i64]) -> i64
          (let* ([s (State (Node (box-new i) 7) 3)]
                 [prev (take s 9)]
                 [cnt (replace-field! s count (+ 2 (field s count)))]
                 [a (replace-field! prev val (box-new 0))]
                 [b (replace-field! (field s node) val (box-new 1))])
            (+ (* (box-unbox a) 100)
               (+ (* (box-unbox b) 10) (+ (field prev rank) (+ cnt (field s count)))))))
        (define-effect (Stop) #:abort)
        (export-c (take_after_abort [i : i64]) -> i64
          (let ([s (State (Node (box-new i) 7) 3)])
            (let ([old (handle (replace-field! s node (perform Stop))
                         [(Stop) (take s 4)])])
              (box-unbox (replace-field! old val (box-new 0))))))
        (export-c (split_views [i : i64]) -> i64
          (let ([p (P 1 2)])
            (let-view #:mut ([a (field p x)])
              (let-view #:mut ([b (field p y)])
                (begin
                  (mut-set! a (+ (deref a) i))
                  (mut-set! b (* (deref b) i))
                  (+ (deref a) (deref b)))))))
        (export-c (sibling_access [i : i64]) -> i64
          (let ([p (P 1 2)])
            (let-view #:mut ([a (field p x)])
              (begin
                (set-field! p y i)
                (mut-set! a (+ (deref a) (field p y)))
                (+ (deref a) (field p y))))))"
       fields-src #:exists 'replace)
      (define fields-so (build-path tmp (format "m2b_fields.~a" shlib-ext)))
      (build-bedrock-program fields-src #:output fields-so #:shared-lib? #t)
      (define lib-fields (ffi-lib fields-so))
      (define (fields fn x) ((get-ffi-obj fn lib-fields (_fun _int64 -> _int64)) x))
      (check-equal "nested let-view #:mut of two fields of one struct" (fields "split_views" 3) 10)
      (check-equal "set-field!/read of a sibling while a field is #:mut-viewed" (fields "sibling_access" 3) 7)
      (for ([name '(take_fields take_after_abort)] [expected '(605 5)])
        (check-equal (format "model replace-field! ~a" name)
                     ((dynamic-require fields-src name) 5) expected)
        (check-equal (format "native replace-field! ~a" name)
                     (fields (symbol->string name) 5) expected))

      (define p-decl "#lang bedrock
        (define-struct P #:layout c [x : i64] [y : i64])
        (define-fn (sum-p [q : (Ref P)]) -> i64 (+ (field q x) (field q y)))
        ")
      (compile-temp-module-expect-error
       tmp "neg_take_borrowed_field.rkt"
       (string-append p-decl
                      "(define-fn (bad) -> i64
                         (let ([p (P 1 2)])
                           (let-view ([a (field p x)])
                             (replace-field! p x (deref a)))))")
       "shared-borrowed")
      (compile-temp-module-expect-error
       tmp "neg_take_ref_field.rkt"
       (string-append p-decl
                      "(define-fn (bad [p : (Ref P)]) -> i64 (replace-field! p x 0))")
       "shared Ref")
      (compile-temp-module-expect-error
       tmp "neg_take_moved_parent.rkt"
       "#lang bedrock
        (define-struct Node #:layout c [v : (Box i64)])
        (define-fn (consume [n : Node]) -> (Box i64) (box-new 9))
        (define-fn (bad) -> (Box i64)
          (let ([n (Node (box-new 1))]) (replace-field! n v (consume n))))"
       "use after move")
      (compile-temp-module-expect-error
       tmp "neg_same_field_twice.rkt"
       (string-append p-decl
                      "(define-fn (bad) -> i64
                         (let ([p (P 1 2)])
                           (let-view #:mut ([a (field p x)])
                             (let-view #:mut ([b (field p x)]) (deref b)))))")
       "exclusively borrowed")
      (compile-temp-module-expect-error
       tmp "neg_write_viewed_field.rkt"
       (string-append p-decl
                      "(define-fn (bad) -> i64
                         (let ([p (P 1 2)])
                           (let-view #:mut ([a (field p x)])
                             (begin (set-field! p x 5) (deref a)))))")
       "exclusively borrowed")
      (compile-temp-module-expect-error
       tmp "neg_read_viewed_field.rkt"
       (string-append p-decl
                      "(define-fn (bad) -> i64
                         (let ([p (P 1 2)])
                           (let-view #:mut ([a (field p x)])
                             (begin (mut-set! a 3) (field p x)))))")
       "exclusively borrowed")
      (compile-temp-module-expect-error
       tmp "neg_whole_struct_while_field_viewed.rkt"
       (string-append p-decl
                      "(define-fn (bad) -> i64
                         (let ([p (P 1 2)])
                           (let-view #:mut ([a (field p x)])
                             (+ (sum-p p) (deref a)))))")
       "exclusively borrowed")
      (compile-temp-module-expect-error
       tmp "neg_write_shared_viewed_field.rkt"
       (string-append p-decl
                      "(define-fn (bad) -> i64
                         (let ([p (P 1 2)])
                           (let-view ([a (field p x)])
                             (begin (set-field! p x 5) (deref a)))))")
       "shared-borrowed")

      (printf "\nM0–M2 Summary: ~a passed, ~a failed\n" pass-count fail-count)
      (values pass-count fail-count))
    (lambda ()
      (delete-directory/files tmp #:must-exist? #f))))

(module+ main
  (define-values (p f) (run-m0-m2-tests))
  (unless (zero? f) (exit 1)))
