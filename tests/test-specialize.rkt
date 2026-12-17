#lang racket/base

;; Tests for whole-program specialization deduplication, lexical abort scoping
;; under deduplication, generic #:drop active-stack checks, unlimited default
;; per-function specializations, and the runaway-DAG guard.

(require racket/file
         racket/list
         racket/path
         racket/port
         racket/runtime-path
         racket/string
         racket/system
         ffi/unsafe
         bedrock/ast
         bedrock/compiler/driver)

(provide run-specialize-tests)

(define-runtime-path repo-root "..")
(define lang-maker-exe (path->string (build-path repo-root "bin" "lang-maker")))

(define shlib-ext
  (case (system-type 'os)
    [(macosx) "dylib"]
    [(windows) "dll"]
    [else "so"]))

(define (count-specs-with-base sp base)
  (define prefix (string-append base "__"))
  (for/sum ([f (in-list (spec-prog-fns sp))])
    (define s (symbol->string (spec-fn-name f)))
    (if (or (string=? s base) (string-prefix? s prefix)) 1 0)))

(define (run-specialize-tests)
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

  (define tmp (make-temporary-file "lm-spec-~a" 'directory))
  (dynamic-wind
    void
    (lambda ()
      (define (write-mod name src)
        (define p (build-path tmp name))
        (display-to-file src p #:exists 'replace)
        p)
      (define (specialize-src name src)
        (define p (write-mod name src))
        (define-values (root arts) (load-module-artifacts p))
        (define-values (sp _a _s) (specialize-program root arts))
        (values p sp))

      (printf "\n=== 1. Closure & #:call Handler Deduplication ===\n")
      (define-values (dedup-src dedup-sp)
        (specialize-src "dedup.rkt" #<<BEDROCK
#lang bedrock
(require bedrock/std/hashmap)

(define-struct Acc #:layout c [total : i64])
(define-effect (Emit [x : i64]) -> Unit #:call)

(define-fn (apply-val [x : i64] [f : (Fn ([v : i64]) -> i64)]) -> i64
  (f x))

(define-fn (emit-two [a : i64] [b : i64]) -> Unit
  #:effects (Emit)
  (perform Emit a)
  (perform Emit b))

;; Pure self-recursive function called from identical lambdas
(define-fn (sum-down [n : i64]) -> i64
  (if (<= n 0) 0 (+ n (sum-down (- n 1)))))

(define-fn (f64-bits [f : (Fn () -> f64)]) -> u64
  (f64->bits (f)))

;; 4 call sites with alpha-equivalent capturing lambdas (different local names)
(export-c (test_closures [a : i64] [b : i64] [c : i64] [d : i64]) -> i64
  (let* ([r1 (apply-val 10 (lambda ([v : i64]) (+ v a)))]
         [r2 (apply-val 20 (lambda ([w : i64]) (+ w b)))]
         [r3 (apply-val 30 (lambda ([z : i64]) (+ z c)))]
         [r4 (apply-val 40 (lambda ([q : i64]) (+ q d)))])
    (+ (+ r1 r2) (+ r3 r4))))

;; Multiple identical capturing and no-op #:call handlers
(export-c (test_handlers [x : i64] [y : i64]) -> i64
  (let ([acc1 (Acc 0)]
        [acc2 (Acc 0)])
    (handle (emit-two x y)
      [(Emit _v) (void)])
    (handle (emit-two x y)
      [(Emit _w) (void)])
    (let-view #:mut ([m1 (field acc1 total)])
      (handle (emit-two x y)
        [(Emit v) (mut-set! m1 (+ (deref m1) v))]))
    (let-view #:mut ([m2 (field acc2 total)])
      (handle (emit-two (* x 2) (* y 2))
        [(Emit u) (mut-set! m2 (+ (deref m2) u))]))
    (+ (field acc1 total) (field acc2 total))))

;; Pure self-recursive callee inside identical lambdas
(export-c (test_self_rec [n : i64]) -> i64
  (+ (apply-val n (lambda ([k : i64]) (sum-down k)))
     (apply-val n (lambda ([m : i64]) (sum-down m)))))

;; +0.0 vs -0.0 must NOT be deduplicated together
(export-c (test_signed_zero) -> u64
  (bitxor (f64-bits (lambda () 0.0))
          (f64-bits (lambda () -0.0))))

;; Slice lambdas with renamed length vars under --checked
(define-fn (with-slice-fn [s : (Ref (Slice u8 n))] [n : u64]
                          [f : (Fn ([b : (Ref (Slice u8 m))] [m : u64]) -> u64)]) -> u64
  (f s n))

(export-c (test_slice_dedup [a : (Ref (Slice u8 alen))] [alen : u64]
                            [b : (Ref (Slice u8 blen))] [blen : u64]) -> u64
  (+ (with-slice-fn a alen
       (lambda ([s : (Ref (Slice u8 n))] [n : u64])
         (if (> n 0) (zext u64 (slice-ref s 0)) 0)))
     (with-slice-fn b blen
       (lambda ([buf : (Ref (Slice u8 len))] [len : u64])
         (if (> len 0) (zext u64 (slice-ref buf 0)) 0)))))

;; HashMap called from multiple sites with identical inline hash/eq lambdas
(export-c (test_hashmap [k1 : u64] [k2 : u64]) -> u64
  (let ([m (hashmap-new #:types (u64 u64))])
    (let ([_1 (hashmap-insert! m k1 100
                (lambda ([k : (Ref u64)]) (hash-u64 k))
                (lambda ([a : (Ref u64)] [b : (Ref u64)]) (eq-u64 a b)))]
          [_2 (hashmap-insert! m k2 200
                (lambda ([x : (Ref u64)]) (hash-u64 x))
                (lambda ([p : (Ref u64)] [q : (Ref u64)]) (eq-u64 p q)))])
      (let ([has1 (hashmap-contains? m k1
                    (lambda ([z : (Ref u64)]) (hash-u64 z))
                    (lambda ([u : (Ref u64)] [v : (Ref u64)]) (eq-u64 u v)))]
            [v2 : u64 (hashmap-with-ref #:types (u64 u64 u64) m k2
                        (lambda ([k : (Ref u64)]) (hash-u64 k))
                        (lambda ([a : (Ref u64)] [b : (Ref u64)]) (eq-u64 a b))
                        (lambda ([vp : (Ref u64)]) (deref vp))
                        0)])
        (if has1 (+ 100 v2) v2)))))
BEDROCK
                        ))

      ;; apply-val has 2 genuinely distinct lambdas: (+ v cap) and (sum-down k)
      (check-equal "alpha-equivalent capturing lambdas collapse apply-val to 2 copies"
                   (count-specs-with-base dedup-sp "apply-val") 2)
      ;; Emit_handler collapses 4 sites -> 2 copies (no-op + capturing)
      (check-equal "alpha-equivalent #:call handlers collapse Emit_handler to 2 copies"
                   (count-specs-with-base dedup-sp "Emit_handler") 2)
      (check-equal "emit-two specializes to 2 copies (no-op + capturing)"
                   (count-specs-with-base dedup-sp "emit-two") 2)
      ;; f64-bits MUST keep 2 copies for +0.0 vs -0.0
      (check-equal "+0.0 and -0.0 lambdas stay distinct (2 copies of f64-bits)"
                   (count-specs-with-base dedup-sp "f64-bits") 2)
      ;; HashMap: hashmap-find-slot collapses to 1 copy across contains? and with-ref
      (check-equal "HashMap inline hash/eq lambdas collapse hashmap-find-slot to 1 copy"
                   (count-specs-with-base dedup-sp "hashmap-find-slot") 1)
      (check-equal "HashMap inline hash/eq lambdas collapse hashmap-insert! to 1 copy"
                   (count-specs-with-base dedup-sp "hashmap-insert!") 1)
      (check-equal "slice lambdas with renamed length vars collapse with-slice-fn to 1 copy"
                   (count-specs-with-base dedup-sp "with-slice-fn") 1)

      ;; Compile and run natively (with --checked!) to verify runtime semantics!
      (define dedup-so (build-path tmp (format "dedup.~a" shlib-ext)))
      (build-bedrock-program dedup-src #:output dedup-so #:shared-lib? #t #:checked? #t)
      (define lib-dedup (ffi-lib dedup-so))
      (check-equal "dedup native test_closures(1, 2, 3, 4) = 110"
                   ((get-ffi-obj "test_closures" lib-dedup (_fun _int64 _int64 _int64 _int64 -> _int64))
                    1 2 3 4)
                   110)
      (check-equal "dedup native test_handlers(3, 5) = 24"
                   ((get-ffi-obj "test_handlers" lib-dedup (_fun _int64 _int64 -> _int64)) 3 5)
                   24)
      (check-equal "dedup native test_self_rec(5) = 30"
                   ((get-ffi-obj "test_self_rec" lib-dedup (_fun _int64 -> _int64)) 5)
                   30)
      (check-equal "dedup native test_signed_zero = 0x8000000000000000"
                   ((get-ffi-obj "test_signed_zero" lib-dedup (_fun -> _uint64)))
                   #x8000000000000000)
      (check-equal "dedup native test_hashmap(7, 9) = 300"
                   ((get-ffi-obj "test_hashmap" lib-dedup (_fun _uint64 _uint64 -> _uint64)) 7 9)
                   300)
      (check-equal "dedup --checked native test_slice_dedup(#\"A\", #\"B\") = 131"
                   ((get-ffi-obj "test_slice_dedup" lib-dedup (_fun _bytes _uint64 _bytes _uint64 -> _uint64))
                    #"A" 1 #"B" 1)
                   131)

      (printf "\n=== 2. Lexical Abort Scoping Under Deduplication ===\n")
      (define-values (abort-src abort-sp)
        (specialize-src "abort_dedup.rkt" #<<BEDROCK
#lang bedrock

(define-effect Boom #:abort)

(define-fn (guarded [g : (Fn ([v : i64]) -> i64)] [x : i64]) -> i64
  (handle (g x) [(Boom) -100]))

(define-fn (both [a : (Fn ([x : i64]) -> i64)] [b : (Fn ([x : i64]) -> i64)] [first? : bool] [x : i64]) -> i64
  (handle (if first? (a x) (b x)) [(Boom) -100]))

(define-fn (mid-direct [f : (Fn ([x : i64]) -> i64)] [first? : bool] [x : i64]) -> i64
  (handle
    (both f (lambda ([v : i64]) (if (> v 0) (perform Boom) v)) first? x)
    [(Boom) 2]))

(define-fn (inner-rewrap [g : (Fn ([x : i64]) -> i64)] [first? : bool] [x : i64]) -> i64
  (handle
    (both g (lambda ([v : i64]) (if (> v 0) (perform Boom) v)) first? x)
    [(Boom) 2]))

(define-fn (mid-rewrap [f : (Fn ([x : i64]) -> i64)] [first? : bool] [x : i64]) -> i64
  (inner-rewrap (lambda ([v : i64]) (f v)) first? x))

;; Sibling calls with identical aborting lambdas: can share guarded + lifted lambda
(export-c (sibling_a [x : i64]) -> i64
  (handle (guarded (lambda ([v : i64]) (if (> v 5) (perform Boom) v)) x) [(Boom) -1]))

(export-c (sibling_b [x : i64]) -> i64
  (handle (guarded (lambda ([w : i64]) (if (> w 5) (perform Boom) w)) x) [(Boom) -2]))

;; Nested let-bound closure + identical inline closure under different handlers!
(export-c (nested_let [first? : bool] [x : i64]) -> i64
  (handle
    (let ([f (lambda ([v : i64]) (if (> v 0) (perform Boom) v))])
      (handle
        (both f (lambda ([w : i64]) (if (> w 0) (perform Boom) w)) first? x)
        [(Boom) 2]))
    [(Boom) 1]))

;; Forwarded closure into helper + identical inline closure under helper's handler!
(export-c (nested_forwarded [first? : bool] [x : i64]) -> i64
  (handle
    (mid-direct (lambda ([v : i64]) (if (> v 0) (perform Boom) v)) first? x)
    [(Boom) 1]))

;; Re-wrapped closure (lambda (v) (f v)) forwarded to inner + identical inline closure!
(export-c (nested_rewrapped [first? : bool] [x : i64]) -> i64
  (handle
    (mid-rewrap (lambda ([v : i64]) (if (> v 0) (perform Boom) v)) first? x)
    [(Boom) 1]))

;; Mutual recursion: mut-f calls mut-g then raises Boom; mut-g calls mut-f.
;; A lambda calling mut-g must still re-tag Boom (SCC conservative over-approx).
(define-fn (mut-g [n : i64]) -> i64
  #:effects (Boom)
  (if (<= n 0) 0 (mut-f (- n 1))))

(define-fn (mut-f [n : i64]) -> i64
  #:effects (Boom)
  (if (= n 0)
      (perform Boom)
      (let ([r (mut-g (- n 1))])
        (if (> n 10) (perform Boom) r))))

;; Two identical aborting lambdas in the SAME call sharing one closure-boundary
(export-c (same_call_pair [first? : bool] [x : i64]) -> i64
  (handle
    (both (lambda ([v : i64]) (if (> v 0) (perform Boom) v))
          (lambda ([w : i64]) (if (> w 0) (perform Boom) w))
          first? x)
    [(Boom) 7]))

;; Call mut-f first so mut-g finishes while mut-f is on active-stack, then call mut-g via lambda
(export-c (mutual_rec_abort [n : i64]) -> i64
  (let ([_init (handle (mut-f 0) [(Boom) 0])])
    (handle
      (guarded (lambda ([k : i64]) (mut-g k)) n)
      [(Boom) 42])))
BEDROCK
                        ))

      ;; Sibling aborting closures share guarded (2 copies across 3 call sites: sibling_a+sibling_b share 1, mutual_rec_abort uses 1)
      (check-equal "sibling aborting closures share guarded (3 call sites -> 2 copies)"
                   (count-specs-with-base abort-sp "guarded") 2)

      (define abort-so (build-path tmp (format "abort_dedup.~a" shlib-ext)))
      (build-bedrock-program abort-src #:output abort-so #:shared-lib? #t)
      (define lib-abort (ffi-lib abort-so))
      (define (call-i64 fn x) ((get-ffi-obj fn lib-abort (_fun _int64 -> _int64)) x))
      (define (call-bi fn b x) ((get-ffi-obj fn lib-abort (_fun _bool _int64 -> _int64)) b x))

      (check-equal "sibling_a(9) reaches sibling_a's handler (-1)" (call-i64 "sibling_a" 9) -1)
      (check-equal "sibling_b(9) reaches sibling_b's handler (-2)" (call-i64 "sibling_b" 9) -2)
      (check-equal "sibling_a(3) normal return = 3" (call-i64 "sibling_a" 3) 3)
      (check-equal "nested_let(#t, 1) reaches outer handler (1), NOT inner (2)" (call-bi "nested_let" #t 1) 1)
      (check-equal "nested_let(#f, 1) reaches inner handler (2)" (call-bi "nested_let" #f 1) 2)
      (check-equal "nested_let(#t, 0) normal return = 0" (call-bi "nested_let" #t 0) 0)
      (check-equal "nested_forwarded(#t, 1) reaches outer handler (1)" (call-bi "nested_forwarded" #t 1) 1)
      (check-equal "nested_forwarded(#f, 1) reaches mid-direct's inner handler (2)" (call-bi "nested_forwarded" #f 1) 2)
      (check-equal "nested_rewrapped(#t, 1) reaches outer handler (1)" (call-bi "nested_rewrapped" #t 1) 1)
      (check-equal "nested_rewrapped(#f, 1) reaches inner-rewrap's handler (2)" (call-bi "nested_rewrapped" #f 1) 2)
      (check-equal "same_call_pair(#t, 1) skips both's handler and reaches outer (7)" (call-bi "same_call_pair" #t 1) 7)
      (check-equal "same_call_pair(#f, 1) skips both's handler and reaches outer (7)" (call-bi "same_call_pair" #f 1) 7)
      (check-equal "mutual_rec_abort(1) skips guarded's handler and reaches outer (42)" (call-i64 "mutual_rec_abort" 1) 42)
      (check-equal "mutual_rec_abort(0) returns normally (0)" (call-i64 "mutual_rec_abort" 0) 0)

      (printf "\n=== 3. >64 Distinct Specializations Allowed by Default ===\n")
      (define n-distinct 80)
      (define many-calls
        (let loop ([i 1] [acc "0"])
          (if (> i n-distinct)
              acc
              (loop (+ i 1)
                    (format "(+ ~a (apply1 x (lambda ([v : i64]) (+ v ~a))))" acc i)))))
      (define many-src
        (write-mod "many80.rkt"
                   (format "#lang bedrock
(define-fn (apply1 [x : i64] [f : (Fn ([v : i64]) -> i64)]) -> i64
  (f x))
(export-c (sum80 [x : i64]) -> i64
  ~a)
" many-calls)))
      (define many-so (build-path tmp (format "many80.~a" shlib-ext)))
      (build-bedrock-program many-src #:output many-so #:shared-lib? #t)
      (define lib-many (ffi-lib many-so))
      (define got-80 ((get-ffi-obj "sum80" lib-many (_fun _int64 -> _int64)) 10))
      (check-equal "80 distinct closure specializations build by default and compute sum80(10) = 4040"
                   got-80 (+ (* 80 10) (quotient (* 80 81) 2)))

      ;; Opt-in per-function cap still works via current-max-specializations
      (define opt-in-err
        (with-handlers ([exn:fail? exn-message])
          (parameterize ([current-max-specializations 10])
            (define-values (root arts) (load-module-artifacts many-src))
            (specialize-program root arts))
          #f))
      (check-true "opt-in current-max-specializations=10 rejects 80 instances with --max-specializations hint"
                  (and (string? opt-in-err)
                       (regexp-match? #rx"specialization instance limit \\(10\\) exceeded" opt-in-err)
                       (regexp-match? #rx"--max-specializations" opt-in-err))
                  (format "(got ~v)" opt-in-err))

      (printf "\n=== 4. Generic #:drop Polymorphic Recursion Caught by active-stack ===\n")
      (define drop-rec-src
        (write-mod "drop_poly_rec.rkt" #<<BEDROCK
#lang bedrock
(define-struct Wrap #:forall (T) #:layout c [val : T])
(define-struct Bad #:forall (T) #:layout c #:drop bad-drop [tag : u64])
(define-fn (bad-drop #:forall (T) [b : (Mut (Bad T))]) -> Unit
  (let ([w (Bad #:types ((Wrap T)) 0)])
    (void)))
(export-c (trigger) -> u64
  (let ([b (Bad #:types (u64) 1)])
    (field b tag)))
BEDROCK
                   ))
      (define drop-rec-err
        (with-handlers ([exn:fail? exn-message])
          (parameterize ([current-max-specializations 'unlimited])
            (define-values (root arts) (load-module-artifacts drop-rec-src))
            (specialize-program root arts))
          #f))
      (check-true "generic #:drop polymorphic recursion is rejected via active-stack even when unlimited"
                  (and (string? drop-rec-err)
                       (regexp-match? #rx"non-terminating polymorphic recursion" drop-rec-err))
                  (format "(got ~v)" drop-rec-err))

      ;; Finite recursive union whose earlier variant holds (Vec Node) and later variant
      ;; holds (Vec Leaf) must NOT trigger a false-positive polymorphic-recursion error!
      (define rec-union-ok
        (with-handlers ([exn:fail? exn-message])
          (define-values (_p _sp)
            (specialize-src "rec_union_drop.rkt" #<<BEDROCK
#lang bedrock
(require bedrock/std/vec)
(define-struct Leaf #:layout c [v : u64])
(define-struct BranchState #:layout c [kids : (Vec Node)])
(define-struct LeafState #:layout c [items : (Vec Leaf)])
(define-union Node
  (NBranch [st : (Box BranchState)])
  (NLeaf   [st : (Box LeafState)]))
(export-c (make_empty_node) -> u64
  (let ([n (NLeaf (box-new (LeafState (vec-new #:types (Leaf)))))])
    (match n
      [(NBranch _) 1]
      [(NLeaf _) 2])))
BEDROCK
                            ))
          #t))
      (check-equal "finite recursive union with (Vec Node) and (Vec Leaf) specializes cleanly"
                   rec-union-ok #t)

      (printf "\n=== 5. Runaway-DAG Guard & --max-specializations unlimited ===\n")
      (define dag-defs
        (string-join
         (for/list ([k (in-range 1 11)])
           (format "(define-fn (d~a [x : i64] [f : (Fn ([v : i64]) -> i64)]) -> i64
  (+ (d~a x (lambda ([v : i64]) (+ (f v) ~a)))
     (d~a x (lambda ([v : i64]) (+ (f v) ~a)))))"
                   k (- k 1) (* 2 k) (- k 1) (+ (* 2 k) 1)))
         "\n"))
      (define dag-src
        (write-mod "dag10.rkt"
                   (format "#lang bedrock
(define-fn (d0 [x : i64] [f : (Fn ([v : i64]) -> i64)]) -> i64 (f x))
~a
(export-c (run_dag [x : i64]) -> i64
  (d10 x (lambda ([v : i64]) v)))
" dag-defs)))

      (define dag-err
        (with-handlers ([exn:fail? exn-message])
          (parameterize ([current-max-specializations #f]
                         [current-max-total-specializations 500])
            (define-values (root arts) (load-module-artifacts dag-src))
            (specialize-program root arts))
          #f))
      (check-true "exponential DAG triggers total runaway guard naming d0 and --max-specializations unlimited"
                  (and (string? dag-err)
                       (regexp-match? #rx"specialization runaway limit \\(500 total instances\\)" dag-err)
                       (regexp-match? #rx"d0:" dag-err)
                       (regexp-match? #rx"--max-specializations unlimited" dag-err))
                  (format "(got ~v)" dag-err))

      ;; 'unlimited bypasses even the runaway guard
      (define dag-unlimited-ok
        (with-handlers ([exn:fail? exn-message])
          (parameterize ([current-max-specializations 'unlimited]
                         [current-max-total-specializations 500])
            (define-values (root arts) (load-module-artifacts dag-src))
            (define-values (sp _a _s) (specialize-program root arts))
            (= (count-specs-with-base sp "d0") 1024))))
      (check-equal "current-max-specializations='unlimited admits all 1024 DAG instances of d0"
                   dag-unlimited-ok #t)

      ;; CLI flag `--max-specializations unlimited` works end-to-end
      (define cli-o (build-path tmp "many80_cli.o"))
      (define cli-ok
        (parameterize ([current-output-port (open-output-nowhere)]
                       [current-error-port (open-output-nowhere)])
          (system* lang-maker-exe "build" (path->string many-src)
                   "-o" (path->string cli-o)
                   "--max-specializations" "unlimited")))
      (check-true "CLI `lang-maker build --max-specializations unlimited` succeeds"
                  (and cli-ok (file-exists? cli-o))))
    (lambda ()
      (delete-directory/files tmp #:must-exist? #f)))

  (printf "\nspecialize: ~a passed, ~a failed\n" pass-count fail-count)
  (values pass-count fail-count))

(module+ main
  (define-values (_p f) (run-specialize-tests))
  (unless (zero? f) (exit 1)))
