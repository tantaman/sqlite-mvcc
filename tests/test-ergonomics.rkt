#lang racket/base

;; Tests for proof choreography elimination, Tier-1 SMT closure, actionable
;; refutation diagnostics, and built-in min/max/clamp.

(require racket/file
         racket/list
         racket/port
         racket/string
         racket/system
         ffi/unsafe
         bedrock/compiler/driver
         bedrock/model/runtime)

(provide run-ergonomics-tests)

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

(define (compile-temp-module dir name code)
  (define p (build-path dir name))
  (display-to-file code p #:exists 'replace)
  p)

(define (check-temp-module-error dir name code expected-substrs)
  (define p (compile-temp-module dir name code))
  (define err-msg #f)
  (with-handlers ([exn:fail? (lambda (e) (set! err-msg (exn-message e)))])
    (parameterize ([current-namespace (make-base-namespace)])
      (dynamic-require p #f)))
  (define missing
    (for/list ([sub (in-list expected-substrs)]
               #:unless (and err-msg (string-contains? err-msg sub)))
      sub))
  (if (and err-msg (null? missing))
      (check-true (format "~a rejected with expected diagnostics" name) #t)
      (check-true (format "~a rejected with expected diagnostics" name) #f
                  (format "(missing ~v in: ~a)" missing (or err-msg "<no error>")))))

(define (compile-temp-module-with-stats dir name code)
  (define p (compile-temp-module dir name code))
  (define-values (_out st) (profile-bedrock-program p #:cache? #f))
  (values p st))

(define (run-ergonomics-tests)
  (set! pass-count 0)
  (set! fail-count 0)
  (define tmp (make-temporary-directory "bedrock-ergo-~a"))
  (dynamic-wind
    void
    (lambda ()
      (printf "\n=== 1. Proof Choreography Elimination & min/max/clamp ===\n")
      (define proof-mod-src #<<BEDROCK
#lang bedrock

(provide lookup_masked
         call_ensures_inline
         tail_ensures_call
         if_min_index
         clamp_index
         min_max_f64
         shadow_sound
         reverse_sum
         tier1_mask_step)

;; 1. Inline load + mask inside let without pre-binding the slice load
(define-fn (lookup-masked [src : (Ref (Slice u8 n))] [n : u64]
                          [tbl : (Ref (Slice u64 64))] [i : u64]) -> u64
  #:requires (< i n)
  (let ([j (bitand (zext u64 (slice-ref src i)) 63)])
    (slice-ref tbl j)))

;; 2. Nested call with #:ensures directly inside index expression (no let-binding needed)
(define-fn (bounded-idx [x : u64] [m : u64]) -> u64
  #:requires (> m 0)
  #:ensures (< result m)
  (rem x m))

(define-fn (call-ensures-inline [buf : (Ref (Slice u64 m))] [m : u64] [x : u64]) -> u64
  #:requires (> m 0)
  (slice-ref buf (bounded-idx x m)))

;; 3. Tail call propagates callee #:ensures to caller #:ensures
(define-fn (tail-ensures-call [x : u64] [m : u64]) -> u64
  #:requires (> m 0)
  #:ensures (< result m)
  (bounded-idx x m))

;; 4. Inline if expression value is transparent to Z3
(define-fn (if-min-index [buf : (Ref (Slice u8 n))] [n : u64] [a : u64] [b : u64]) -> u64
  (let ([k (if (< a b) a b)])
    (let ([lim (if (< k n) k n)])
      (let-view ([sub (sub-slice buf 0 lim)])
        (loop ([i : u64 0] [acc : u64 0]) #:invariant (<= i lim)
          (if (< i lim)
              (recur (+! i 1) (+ acc (zext u64 (slice-ref sub i))))
              acc))))))

;; 5. Built-in min / max / clamp with automatic bounds proof
(define-fn (clamp-index [buf : (Ref (Slice u8 n))] [n : u64] [idx : u64]) -> u8
  #:requires (> n 0)
  (let ([c (clamp idx 0 (-! n 1))])
    (slice-ref buf c)))

(define-fn (min-max-i64 [a : i64] [b : i64] [c : i64]) -> i64
  (+ (min a b c) (max a b c)))

(define-fn (min-max-f64-fn [a : f64] [b : f64]) -> f64
  (f+ (min a b) (clamp b 0.0 10.0)))

;; 6. Sound shadowing in sequential let* preserves prior facts
(define-fn (shadow-sound [buf : (Ref (Slice u8 n))] [n : u64]) -> u8
  #:requires (>= n 4)
  (let* ([i : u64 1]
         [i (+! i 1)]
         [i (+! i 1)])
    (slice-ref buf i)))

;; 7. Reverse-step loop discharged cleanly
(define-fn (reverse-sum [buf : (Ref (Slice u8 n))] [n : u64]) -> u64
  (loop ([i : u64 n] [acc : u64 0]) #:invariant (<= i n)
    (if (> i 0)
        (let ([prev (-! i 1)])
          (recur prev (+ acc (zext u64 (slice-ref buf prev)))))
        acc)))

;; 8. Mask bound + min + constant step all in one function
(define-fn (tier1-mask-step [buf : (Ref (Slice u8 n))] [n : u64] [h : u64]) -> u64
  #:requires (> n 0)
  (let ([idx (bitand h (-! n 1))]
        [take-n (min n 4)])
    (let ([v0 (zext u64 (slice-ref buf idx))])
      (loop ([i : u64 0] [acc : u64 v0]) #:invariant (<= i take-n)
        (if (< i take-n)
            (recur (+! i 1) (+ acc (zext u64 (slice-ref buf i))))
            acc)))))

(export-c (lookup_masked [src : (Ref (Slice u8 n))] [n : u64]
                         [tbl : (Ref (Slice u64 64))] [i : u64]) -> u64
  (if (< i n) (lookup-masked src n tbl i) 0))

(export-c (call_ensures_inline [buf : (Ref (Slice u64 m))] [m : u64] [x : u64]) -> u64
  (if (> m 0) (call-ensures-inline buf m x) 0))

(export-c (tail_ensures_call [x : u64] [m : u64]) -> u64
  (if (> m 0) (tail-ensures-call x m) 0))

(export-c (if_min_index [buf : (Ref (Slice u8 n))] [n : u64] [a : u64] [b : u64]) -> u64
  (if-min-index buf n a b))

(export-c (clamp_index [buf : (Ref (Slice u8 n))] [n : u64] [idx : u64]) -> u8
  (if (> n 0) (clamp-index buf n idx) 0))

(export-c (min_max_f64 [a : f64] [b : f64]) -> f64
  (min-max-f64-fn a b))

(export-c (shadow_sound [buf : (Ref (Slice u8 n))] [n : u64]) -> u8
  (if (>= n 4) (shadow-sound buf n) 0))

(export-c (reverse_sum [buf : (Ref (Slice u8 n))] [n : u64]) -> u64
  (reverse-sum buf n))

(export-c (tier1_mask_step [buf : (Ref (Slice u8 n))] [n : u64] [h : u64]) -> u64
  (if (> n 0) (tier1-mask-step buf n h) 0))
BEDROCK
        )

      (define-values (proof-mod st)
        (compile-temp-module-with-stats tmp "proof_ergo.rkt" proof-mod-src))
      (check-true "proof_ergo.rkt compiles cleanly" #t)
      (printf "    [info] ~a\n" (format-smt-stats st))

      ;; Dedicated Tier-1 zero-Z3 check (no proof cache hits either — pure Tier-1!)
      (define tier1-src #<<BEDROCK
#lang bedrock
(define-fn (pure-tier1 [buf : (Ref (Slice u8 n))] [n : u64] [h : u64] [k : u64]) -> u64
  #:requires (> n 0)
  (let* ([m (min k n)]
         [idx (bitand h (-! n 1))]
         [b0 (zext u64 (slice-ref buf idx))])
    (loop ([i : u64 0] [acc : u64 b0]) #:invariant (<= i m)
      (if (< i m)
          (recur (+! i 1) (+ acc (zext u64 (slice-ref buf i))))
          (loop ([j : u64 m] [tot : u64 acc]) #:invariant (<= j m)
            (if (> j 0)
                (let ([p (-! j 1)])
                  (recur p (+ tot (zext u64 (slice-ref buf p)))))
                tot))))))
(export-c (pure_tier1 [buf : (Ref (Slice u8 n))] [n : u64] [h : u64] [k : u64]) -> u64
  (if (> n 0) (pure-tier1 buf n h k) 0))
BEDROCK
        )
      (define-values (_t1p t1-st)
        (compile-temp-module-with-stats tmp "pure_tier1.rkt" tier1-src))
      (printf "    [info] pure_tier1: ~a\n" (format-smt-stats t1-st))
      (check-true "pure_tier1 has non-zero obligations" (> (smt-stats-total t1-st) 0))
      (check-equal "pure_tier1 discharges ALL obligations in Tier-1 (0 Z3 calls)"
                   (smt-stats-tier3-z3-calls t1-st) 0)
      (check-equal "pure_tier1 uses 0 cache hits (pure Tier-1)"
                   (smt-stats-tier2-cache-hits t1-st) 0)

      ;; Compile proof_ergo.rkt to native shared library and verify 3-way parity!
      (define so-ext (if (eq? (system-type 'os) 'macosx) ".dylib" ".so"))
      (define so-path (build-path tmp (string-append "proof_ergo" so-ext)))
      (define bres (build-bedrock-program proof-mod #:output so-path #:shared-lib? #t))
      (check-true "proof_ergo.rkt builds natively" (file-exists? so-path))
      (define lib (ffi-lib so-path))
      (define c-if-min (get-ffi-obj "if_min_index" lib (_fun _bytes _uint64 _uint64 _uint64 -> _uint64)))
      (define c-clamp (get-ffi-obj "clamp_index" lib (_fun _bytes _uint64 _uint64 -> _uint8)))
      (define c-f64 (get-ffi-obj "min_max_f64" lib (_fun _double _double -> _double)))
      (define c-shadow (get-ffi-obj "shadow_sound" lib (_fun _bytes _uint64 -> _uint8)))
      (define c-rev (get-ffi-obj "reverse_sum" lib (_fun _bytes _uint64 -> _uint64)))
      (define c-t1 (get-ffi-obj "tier1_mask_step" lib (_fun _bytes _uint64 _uint64 -> _uint64)))

      (define data (bytes 10 20 30 40 50 60))
      (check-equal "native if_min_index(data, 6, 4, 3) == 60" (c-if-min data 6 4 3) 60)
      (check-equal "native if_min_index(data, 6, 99, 100) == 210" (c-if-min data 6 99 100) 210)
      (check-equal "native clamp_index(data, 6, 100) == 60" (c-clamp data 6 100) 60)
      (check-equal "native clamp_index(data, 6, 2) == 30" (c-clamp data 6 2) 30)
      (check-equal "native min_max_f64(3.5, 20.0) == 13.5" (c-f64 3.5 20.0) 13.5)
      (check-equal "native shadow_sound(data, 6) == 40" (c-shadow data 6) 40)
      (check-equal "native reverse_sum(data, 6) == 210" (c-rev data 6) 210)
      (check-equal "native tier1_mask_step(data, 6, 13) == 100+60=160 (13&5=5->60 + 10+20+30+40=100)"
                   (c-t1 data 6 13) 160)

      ;; Also verify Racket model agrees
      (define m-if-min (dynamic-require proof-mod 'if_min_index))
      (define m-clamp (dynamic-require proof-mod 'clamp_index))
      (define m-rev (dynamic-require proof-mod 'reverse_sum))
      (define b-slice (br:bytes->slice data))
      (check-equal "model if_min_index matches native" (m-if-min b-slice 6 4 3) 60)
      (check-equal "model clamp_index matches native" (m-clamp b-slice 6 100) 60)
      (check-equal "model reverse_sum matches native" (m-rev b-slice 6) 210)

      (printf "\n=== 2. Soundness & Refutation Diagnostics (facts + hints) ===\n")
      ;; Shadowing must NOT create a false contradiction (x = x + 1) that proves false!
      (check-temp-module-error
       tmp "neg_shadow_contradiction.rkt"
       #<<BEDROCK
#lang bedrock
(define-fn (inc [v : u64]) -> u64
  #:requires (< v 100)
  #:ensures (= result (+ v 1))
  (+ v 1))
(define-fn (bad-shadow [buf : (Ref (Slice u8 n))] [n : u64] [x : u64]) -> u8
  #:requires (< x 100)
  (let* ([x (inc x)])
    (slice-ref buf x)))
BEDROCK
       '("obligation refuted" "facts:" "hint:"))

      ;; Unsigned wraparound hint
      (check-temp-module-error
       tmp "neg_wrap_hint.rkt"
       #<<BEDROCK
#lang bedrock
(define-fn (bad-wrap [buf : (Ref (Slice u8 n))] [n : u64] [off : u64]) -> u8
  #:requires (<= (+ off 4) n)
  (slice-ref buf (+ off 1)))
BEDROCK
       '("obligation refuted" "facts:" "hint:" "wraps modulo 2^64"))

      ;; ctz on zero hint
      (check-temp-module-error
       tmp "neg_ctz_hint.rkt"
       #<<BEDROCK
#lang bedrock
(define-fn (bad-ctz [buf : (Ref (Slice u8 16))] [m : u64]) -> u8
  #:requires (< m 65536)
  (let ([idx (ctz m)])
    (slice-ref buf idx)))
BEDROCK
       '("obligation refuted" "facts:" "hint:" "(!= m 0)"))

      ;; Shift amount hint
      (check-temp-module-error
       tmp "neg_shift_hint.rkt"
       #<<BEDROCK
#lang bedrock
(define-fn (bad-shift [x : u64] [k : u64]) -> u64
  (shr x k))
BEDROCK
       '("obligation refuted" "facts:" "hint:" "shift amount"))

      ;; Checked arithmetic hint
      (check-temp-module-error
       tmp "neg_ovf_hint.rkt"
       #<<BEDROCK
#lang bedrock
(define-fn (bad-ovf [a : u64] [b : u64]) -> u64
  (+! a b))
BEDROCK
       '("obligation refuted" "facts:" "hint:" "wrapping `+`"))

      ;; Loop invariant hint
      (check-temp-module-error
       tmp "neg_loop_hint.rkt"
       #<<BEDROCK
#lang bedrock
(define-fn (bad-loop [n : u64]) -> u64
  (loop ([i : u64 0]) #:invariant (< i n)
    (if (< i n) (recur (+ i 1)) i)))
BEDROCK
       '("obligation refuted" "facts:" "hint:" "#:invariant"))

      (printf "\n=== 3. Auto Eta-Expansion, Generic Fn Inference, Discards & Resource Drops ===\n")
      (define eta-discard-src #<<BEDROCK
#lang bedrock

(require bedrock/std/vec
         bedrock/std/hashmap)

(provide test_eta_hashmap
         test_infer_no_types
         test_discard_drops
         test_when_non_unit)

(define-fn (double-ref [x : (Ref u64)]) -> u64
  (* (deref x) 2))

(define-fn (apply-u64 [v : u64] [f : (Fn ([x : (Ref u64)]) -> u64)]) -> u64
  (f v))

;; 1. Auto eta-expansion: pass named hash-u64 / eq-u64 / double-ref directly (no lambda wrappers!)
(define-fn (eta-hashmap-sum [k1 : u64] [v1 : u64] [k2 : u64] [v2 : u64]) -> u64
  (let ([m (hashmap-new #:types (u64 u64))])
    ;; Non-Unit statement-position discard of hashmap-insert! result (no let _ needed!)
    (hashmap-insert! m k1 v1 hash-u64 eq-u64)
    (ignore (hashmap-insert! m k2 v2 hash-u64 eq-u64))
    (let ([a (hashmap-with-ref m k1 hash-u64 eq-u64 double-ref 0)]
          [b (hashmap-with-ref m k2 hash-u64 eq-u64 double-ref 0)])
      (+ a b (apply-u64 5 double-ref)))))

;; 2. Generic Fn return-type inference: NO #:types on vec-with-slice / vec-with-ref!
(define-fn (infer-no-types [a : u64] [b : u64]) -> u64
  (let ([v (vec-new #:types (u64))])
    (vec-push! v a)
    (vec-push! v b)
    (let ([s (vec-with-slice v
               (lambda ([xs : (Ref (Slice u64 n))] [n : u64])
                 (loop ([i : u64 0] [acc : u64 0]) #:invariant (<= i n)
                   (if (< i n) (recur (+! i 1) (+ acc (slice-ref xs i))) acc))))]
          [first-v (vec-with-ref v 0 (lambda ([x : (Ref u64)]) (deref x)) 0)]
          [miss-v  (vec-with-ref v 99 (lambda ([x : (Ref u64)]) (deref x)) 7)])
      (+ s first-v miss-v))))

;; 3. Non-Unit `when` / `unless` bodies (and aborting `when` still preserves Never!)
(define-effect TooSmall #:abort)

(define-fn (when-non-unit-fn [flag : bool] [x : u64]) -> u64
  (let ([v (vec-new #:types (u64))])
    (vec-push! v 10)
    (when flag
      (vec-set! v 0 x))
    (unless flag
      (vec-set! v 0 99))
    (handle
      (begin
        (when (= x 0) (perform TooSmall))
        (vec-with-ref v 0 (lambda ([p : (Ref u64)]) (deref p)) 0))
      [(TooSmall) 777])))

;; 4. Discarded owned resources MUST drop immediately in begin, ignore, when, for-index!
(define-struct DropLog #:layout c
  [drops : AtomicU64])

(define-struct Tracked #:layout c #:drop tracked-drop
  [log : (Shared DropLog)])

(define-fn (tracked-drop [t : (Mut Tracked)]) -> Unit
  (let-view ([dl (shared-deref (field t log))])
    (ignore (atomic-fetch-add! (field dl drops) 1))))

(define-fn (make-tracked [log : (Ref (Shared DropLog))]) -> Tracked
  (Tracked (shared-clone log)))

(define-fn (discard-drops-count) -> u64
  (let ([log (share (DropLog (atomic-u64-new 0)))])
    ;; 1) bare statement in begin
    (make-tracked log)
    ;; 2) explicit (ignore ...)
    (ignore (make-tracked log))
    ;; 3) non-Unit when branch
    (when #t (make-tracked log))
    ;; 4) false when branch (0 drops)
    (when #f (make-tracked log))
    ;; 5) for-index body returning owned resource (3 iterations => 3 drops)
    (for-index ([_i 3])
      (make-tracked log))
    ;; 6) owned vec discarded directly (should free cleanly under ASan!)
    (let ([tmp (vec-new #:types (u64))])
      (vec-push! tmp 1)
      (vec-push! tmp 2)
      (ignore tmp))
    ;; Total drops so far MUST be 1 + 1 + 1 + 0 + 3 = 6!
    (let-view ([dl (shared-deref log)])
      (atomic-load (field dl drops)))))

(export-c (test_eta_hashmap [k1 : u64] [v1 : u64] [k2 : u64] [v2 : u64]) -> u64
  (eta-hashmap-sum k1 v1 k2 v2))

(export-c (test_infer_no_types [a : u64] [b : u64]) -> u64
  (infer-no-types a b))

(export-c (test_discard_drops) -> u64
  (discard-drops-count))

(export-c (test_when_non_unit [flag : bool] [x : u64]) -> u64
  (when-non-unit-fn flag x))

;; Run under ASan below: a #:drop fn that views a Shared field must not release it.
(define-test test-discard-drops-shared-field
  (and (= (discard-drops-count) 6)
       (= (discard-drops-count) 6)))
BEDROCK
        )
      (define eta-mod (compile-temp-module tmp "eta_discard.rkt" eta-discard-src))
      (define eta-so (build-path tmp (string-append "eta_discard" so-ext)))
      (build-bedrock-program eta-mod #:output eta-so #:shared-lib? #t)
      (check-true "eta_discard.rkt builds natively" (file-exists? eta-so))
      (define eta-lib (ffi-lib eta-so))
      (define c-eta-hm (get-ffi-obj "test_eta_hashmap" eta-lib (_fun _uint64 _uint64 _uint64 _uint64 -> _uint64)))
      (define c-infer (get-ffi-obj "test_infer_no_types" eta-lib (_fun _uint64 _uint64 -> _uint64)))
      (define c-drops (get-ffi-obj "test_discard_drops" eta-lib (_fun -> _uint64)))
      (define c-when (get-ffi-obj "test_when_non_unit" eta-lib (_fun _bool _uint64 -> _uint64)))

      ;; Expected: (10*2) + (20*2) + (5*2) = 70
      (check-equal "native eta-expanded hashmap == 70" (c-eta-hm 1 10 2 20) 70)
      ;; Expected: (11+22) + 11 + 7 = 51
      (check-equal "native generic Fn inference without #:types == 51" (c-infer 11 22) 51)
      ;; Expected: exactly 6 drops
      (check-equal "native discarded owned resources drop immediately (6 drops)" (c-drops) 6)
      (check-equal "native when non-unit (#t, 42) == 42" (c-when #t 42) 42)
      (check-equal "native when non-unit (#f, 42) == 99" (c-when #f 42) 99)
      (check-equal "native when abort preserves Never (#t, 0) == 777" (c-when #t 0) 777)

      ;; Model parity checks!
      (define m-eta-hm (dynamic-require eta-mod 'test_eta_hashmap))
      (define m-infer (dynamic-require eta-mod 'test_infer_no_types))
      (define m-drops (dynamic-require eta-mod 'test_discard_drops))
      (define m-when (dynamic-require eta-mod 'test_when_non_unit))
      (check-equal "model eta-expanded hashmap == 70" (m-eta-hm 1 10 2 20) 70)
      (check-equal "model generic Fn inference without #:types == 51" (m-infer 11 22) 51)
      (check-equal "model discarded owned resources drop immediately (6 drops)" (m-drops) 6)
      (check-equal "model when non-unit (#t, 0) == 777" (m-when #t 0) 777)
      (define eta-res
        (run-bedrock-tests (path->string eta-mod)
                           #:mode 'native
                           #:checked? #t
                           #:sanitize 'address
                           #:quiet? #t))
      (check-true "native discarded Shared-holding resources are released once under ASan"
                  (and (= (hash-ref eta-res 'native-passed) 1)
                       (= (hash-ref eta-res 'native-failed) 0))
                  (format "~v" (hash-ref eta-res 'native-results)))

      ;; Negative tests for eta-expansion and discarding closures / borrowed resources
      (check-temp-module-error
       tmp "neg_fn_first_class.rkt"
       #<<BEDROCK
#lang bedrock
(define-fn (f [x : u64]) -> u64 (+ x 1))
(define-fn (bad) -> u64
  (let ([g f]) 0))
BEDROCK
       '("cannot be used as a first-class value"))

      (check-temp-module-error
       tmp "neg_eta_mode_mismatch.rkt"
       #<<BEDROCK
#lang bedrock
(define-fn (takes-owned [x : u64]) -> u64 x)
(define-fn (ho [v : u64] [f : (Fn ([x : (Ref u64)]) -> u64)]) -> u64 (f v))
(define-fn (bad [v : u64]) -> u64 (ho v takes-owned))
BEDROCK
       '("has mode `owned`, expected `ref`"))

      (check-temp-module-error
       tmp "neg_discard_closure.rkt"
       #<<BEDROCK
#lang bedrock
(define-fn (bad) -> u64
  (ignore (lambda ([x : u64]) x))
  0)
BEDROCK
       '("cannot discard closure value"))

      (printf "\n=== 4. Read-Only Static Constants (`define-const`) ===\n")
      (define const-defs-src #<<BEDROCK
#lang bedrock
(provide TBL_LEN HEX_TBL POW10 ORIGIN)

(define-const TBL_LEN : u64 16)
(define-const HEX_TBL : (Array u8 16)
  (array-make 48 49 50 51 52 53 54 55 56 57 97 98 99 100 101 102))
(define-const POW10 : (Array u64 4)
  (array-make 1 10 100 (* 10 100)))

(define-struct Pair #:layout c [a : u32] [b : u64])
(define-const ORIGIN : Pair (Pair 7 (+ 30 5)))
BEDROCK
        )
      (define const-defs-mod (compile-temp-module tmp "const_defs.rkt" const-defs-src))
      (define const-user-src #<<BEDROCK
#lang bedrock
(require "const_defs.rkt")

(provide test_const_hex
         test_const_slice_sum
         test_const_struct
         test_const_copy_mutate)

(define-union TagVal
  (NoVal)
  (HasVal [x : u64]))

(define-const DEFAULT_TAG : TagVal (HasVal (+ 40 2)))

;; Scalar constant TBL_LEN works in #:requires and slice indexing!
(define-fn (hex-at [i : u64]) -> u8
  #:requires (< i TBL_LEN)
  (array-ref HEX_TBL i))

;; Borrowing HEX_TBL via array-slice / Ref (zero stack copy!)
(define-fn (sum-pow10) -> u64
  (let-view ([s (array-slice POW10)])
    (loop ([i : u64 0] [acc : u64 0]) #:invariant (<= i 4)
      (if (< i 4) (recur (+! i 1) (+ acc (slice-ref s i))) acc))))

;; Reading struct & union constants directly
(define-fn (read-struct-and-union) -> u64
  (let ([u : u64 (match DEFAULT_TAG
                   [(NoVal) 0]
                   [(HasVal xr) (deref xr)])])
    (+ (zext u64 (field ORIGIN a)) (field ORIGIN b) u)))

;; Copying aggregate constant into owned local and mutating MUST NOT touch .rodata!
(define-fn (copy-and-mutate [idx : u64] [v : u64]) -> u64
  #:requires (< idx 4)
  (let ([local-copy POW10])
    (array-set! local-copy idx v)
    (+ (array-ref local-copy idx) (array-ref POW10 idx))))

(export-c (test_const_hex [i : u64]) -> u8
  (if (< i TBL_LEN) (hex-at i) 0))

(export-c (test_const_slice_sum) -> u64
  (sum-pow10))

(export-c (test_const_struct) -> u64
  (read-struct-and-union))

(export-c (test_const_copy_mutate [idx : u64] [v : u64]) -> u64
  (if (< idx 4) (copy-and-mutate idx v) 0))
BEDROCK
        )
      (define const-user-mod (compile-temp-module tmp "const_user.rkt" const-user-src))
      (define const-so (build-path tmp (string-append "const_user" so-ext)))
      (define const-ll (build-path tmp "const_user.ll"))
      (build-bedrock-program const-user-mod #:output const-so #:emit-ll const-ll #:shared-lib? #t)
      (check-true "define-const cross-module builds natively" (file-exists? const-so))
      (define ll-txt (file->string const-ll))
      (check-true "LLVM IR emits private unnamed_addr constant for define-const"
                  (string-contains? ll-txt "private unnamed_addr constant"))
      (define c-lib (ffi-lib const-so))
      (define c-hex (get-ffi-obj "test_const_hex" c-lib (_fun _uint64 -> _uint8)))
      (define c-sum (get-ffi-obj "test_const_slice_sum" c-lib (_fun -> _uint64)))
      (define c-stu (get-ffi-obj "test_const_struct" c-lib (_fun -> _uint64)))
      (define c-mut (get-ffi-obj "test_const_copy_mutate" c-lib (_fun _uint64 _uint64 -> _uint64)))

      (check-equal "native define-const HEX_TBL[10] == 'a' (97)" (c-hex 10) 97)
      (check-equal "native define-const sum-pow10 == 1111" (c-sum) 1111)
      (check-equal "native define-const struct + union == 7+35+42=84" (c-stu) 84)
      (check-equal "native define-const copy+mutate == 999+100=1099" (c-mut 2 999) 1099)
      ;; Re-check original POW10 wasn't mutated!
      (check-equal "native define-const POW10 unchanged after local copy mutate" (c-sum) 1111)

      ;; Racket model parity for define-const
      (define m-hex (dynamic-require const-user-mod 'test_const_hex))
      (define m-sum (dynamic-require const-user-mod 'test_const_slice_sum))
      (define m-stu (dynamic-require const-user-mod 'test_const_struct))
      (define m-mut (dynamic-require const-user-mod 'test_const_copy_mutate))
      (check-equal "model define-const HEX_TBL[10] == 97" (m-hex 10) 97)
      (check-equal "model define-const sum-pow10 == 1111" (m-sum) 1111)
      (check-equal "model define-const struct + union == 84" (m-stu) 84)
      (check-equal "model define-const copy+mutate == 1099" (m-mut 2 999) 1099)
      (check-equal "model define-const POW10 unchanged" (m-sum) 1111)

      ;; Negative tests for define-const: mutating constant, cyclic constant, non-const init
      (check-temp-module-error
       tmp "neg_const_mutate.rkt"
       #<<BEDROCK
#lang bedrock
(define-const A : (Array u64 2) (array-make 1 2))
(define-fn (bad) -> Unit (array-set! A 0 9))
BEDROCK
       '("read-only constant"))

      (check-temp-module-error
       tmp "neg_const_mut_arg.rkt"
       #<<BEDROCK
#lang bedrock
(define-const A : (Array u64 2) (array-make 1 2))
(define-fn (w [x : (Mut (Array u64 2))]) -> Unit (array-set! x 0 9))
(define-fn (bad) -> Unit (w A))
BEDROCK
       '("read-only constant"))

      (check-temp-module-error
       tmp "neg_const_cycle.rkt"
       #<<BEDROCK
#lang bedrock
(define-const A : u64 (+ B 1))
(define-const B : u64 (+ A 1))
BEDROCK
       '("cyclic define-const"))

      (check-temp-module-error
       tmp "neg_const_nonconst.rkt"
       #<<BEDROCK
#lang bedrock
(define-fn (f) -> u64 5)
(define-const A : u64 (f))
BEDROCK
       '("compile-time constant"))

      ;; ====================================================================
      ;; 5. Safe Mutable Locals (`var`/`set!`), `return`, `while`, Labeled `loop`/`break`/`continue`
      ;; ====================================================================
      (printf "\n=== 5. var/set!, return, while, and Labeled loop/break/continue ===\n")
      (define ctrl-src
        #<<BEDROCK
#lang bedrock
(require bedrock/unsafe)

(define-struct Res #:layout c #:drop res-drop
  [id : i64]
  [drops : (Ptr i64)])

(define-fn (res-drop [r : (Mut Res)]) -> Unit
  (unsafe
    (let ([p (field r drops)])
      (ptr-write! p (+ (ptr-read p) 1)))))

(define-fn (inc-mut [x : (Mut u64)] [by : u64]) -> Unit
  (set! x (+ (deref x) by)))

(define-effect DummyErr #:abort)

;; 1. Statement-style `var`, `set!`, `while`, passing `var` as Mut param
(define-fn (sum-while [n : u64]) -> u64
  (var [i : u64 0] [acc : u64 0])
  (while (< i n)
    (set! acc (+ acc i))
    (inc-mut i 1))
  acc)

;; 2. Early `return` + Never fact propagation + #:ensures checked on BOTH early return & tail!
(define-fn (first-or-neg [s : (Ref (Slice u8 n))] [n : u64]) -> i64
  #:ensures (>= result -1)
  (when (= n 0)
    (return -1))
  ;; Z3 knows n != 0 automatically after `(when (= n 0) (return -1))`!
  (zext i64 (slice-ref s 0)))

;; 3. Generic early `return`
(define-fn (pick-first #:forall (T) [flag : bool] [a : T] [b : T]) -> T
  (when flag (return a))
  b)

;; 4. Conditional early return of an owned resource while sibling local drops cleanly!
(define-fn (make-or-early [early? : bool] [cnt : (Ptr i64)]) -> Res
  (let ([sibling (Res 100 cnt)]
        [kept (Res 7 cnt)])
    (when early?
      (return kept))
    ;; fallthrough drops `kept` (+1) and `sibling` (+1), returns fresh Res(9)
    (Res 9 cnt)))

;; 5. Owned resource `var` overwrite drops old value immediately on `set!`
(define-test test-var-resource-overwrite
  (let ([drops (array-make 0)])
    (let-view #:mut ([dp (array-slice drops)])
      (let ([p (unsafe (slice-as-ptr dp))])
        (var ([r (Res 1 p)])
          (set! r (Res 2 p))
          (let ([d-mid (unsafe (ptr-read p))]
                [id2 (field r id)])
            (set! r (Res 3 p))
            (let ([d-mid2 (unsafe (ptr-read p))]
                  [id3 (field r id)])
              ;; After var scope exits, r(3) drops too -> checked outside!
              (ignore (and (= d-mid 1) (= id2 2) (= d-mid2 2) (= id3 3))))))
        (= (unsafe (ptr-read p)) 3)))))

;; 6. Conditional early return of resource: exact drop counts in BOTH paths
(define-test test-early-return-resource-drops
  (let ([drops (array-make 0)])
    (let-view #:mut ([dp (array-slice drops)])
      (let ([p (unsafe (slice-as-ptr dp))])
        ;; early? = #t: sibling drops on early return (+1), kept returned & dropped here (+1) => total 2
        (let ([id1 (let ([r1 (make-or-early #t p)]) (field r1 id))]
              [d1 (unsafe (ptr-read p))])
          ;; early? = #f: sibling (+1) & kept (+1) drop inside callee, Res(9) drops here (+1) => +3 => total 5
          (let ([id2 (let ([r2 (make-or-early #f p)]) (field r2 id))]
                [d2 (unsafe (ptr-read p))])
            (and (= id1 7) (= d1 2) (= id2 9) (= d2 5))))))))

;; 7. Labeled nested loops with multi-level `break` and `continue` across `handle` + resource drops!
(define-test test-labeled-loops-and-drops
  (let ([drops (array-make 0)])
    (let-view #:mut ([dp (array-slice drops)])
      (let ([p (unsafe (slice-as-ptr dp))])
        ;; Break outer loop with value inferred purely from `break` (body tail is `recur` -> Never!)
        (let ([found : u64
                (loop outer ([i : u64 0])
                  (when (>= i 5) (break outer 999))
                  (let ([t-outer (Res 1 p)])
                    (loop inner ([j : u64 0])
                      (when (>= j 5) (break))
                      (let ([t-inner (Res 2 p)])
                        ;; Skip j=1 in outer i=1 via `continue outer` (must drop BOTH t-inner and t-outer!)
                        (when (and (= i 1) (= j 1))
                          (continue outer (+ i 1)))
                        ;; Break outer from inside an enclosing `handle` when i=2, j=3!
                        (handle
                          (when (and (= i 2) (= j 3))
                            (break outer (+ (* i 100) j)))
                          [(DummyErr) (void)])
                        (continue inner (+ j 1)))))
                  (recur (+ i 1)))])
          ;; Trace drops:
          ;; i=0: 1 outer + 5 inner = 6
          ;; i=1: j=0 (1 inner), j=1 (1 inner + continue outer drops t-inner & t-outer -> 1+1+1 = 3)
          ;; i=2: j=0,1,2 (3 inner), j=3 (break outer drops t-inner + t-outer -> 2) => 5
          ;; Total = 6 + 3 + 5 = 14!
          (and (= found 203) (= (unsafe (ptr-read p)) 14)))))))

;; 8. Statement-style var, while with break/continue, generic return, early return Z3 Never
(define-test test-ctrl-basics
  (let ([a (array-make (trunc u8 42) (trunc u8 99))])
    (let-view ([s (array-slice a)])
      (var [total : u64 0] [k : u64 0])
      (while (< k 10)
        (set! k (+ k 1))
        (when (= (rem k 2) 0) (continue))
        (when (> k 7) (break))
        (set! total (+ total k)))
      ;; odd numbers <= 7: 1 + 3 + 5 + 7 = 16
      (and (= (sum-while 10) 45)
           (= (first-or-neg s 2) 42)
           (let-view ([empty (sub-slice s 0 0)])
             (= (first-or-neg empty 0) -1))
           (= (pick-first #t 11 22) 11)
           (= (pick-first #f 11 22) 22)
           (= total 16)))))
BEDROCK
        )
      (define ctrl-mod (compile-temp-module tmp "ctrl_flow.rkt" ctrl-src))
      (define ctrl-res
        (run-bedrock-tests (path->string ctrl-mod)
                           #:mode 'both
                           #:checked? #t
                           #:sanitize 'address
                           #:quiet? #t))
      (check-true "var/set!/return/while/labeled-break tests pass in Racket model (4/4)"
                  (and (= (hash-ref ctrl-res 'test-count) 4)
                       (= (hash-ref ctrl-res 'model-passed) 4)
                       (= (hash-ref ctrl-res 'model-failed) 0))
                  (format "~v" (hash-ref ctrl-res 'model-results)))
      (check-true "var/set!/return/while/labeled-break tests pass natively with --checked + ASan (4/4)"
                  (and (= (hash-ref ctrl-res 'native-passed) 4)
                       (= (hash-ref ctrl-res 'native-failed) 0))
                  (format "~v" (hash-ref ctrl-res 'native-results)))

      ;; Negative soundness tests for var/set!/return/break
      (check-temp-module-error
       tmp "neg_set_immut.rkt"
       #<<BEDROCK
#lang bedrock
(define-fn (bad) -> u64
  (let ([x : u64 1])
    (set! x 2)
    x))
BEDROCK
       '("cannot mutate immutable binding `x`"))

      (check-temp-module-error
       tmp "neg_var_toctou.rkt"
       #<<BEDROCK
#lang bedrock
(define-fn (bad [s : (Ref (Slice u8 n))] [n : u64]) -> u8
  (var [i : u64 0])
  (if (< i n)
      (begin
        (set! i 999)
        (slice-ref s i))
      (trunc u8 0)))
BEDROCK
       '("obligation refuted"))

      (check-temp-module-error
       tmp "neg_var_in_contract.rkt"
       #<<BEDROCK
#lang bedrock
(define-fn (bad) -> u64
  (var [x : u64 5])
  (assert (= x 5))
  x)
BEDROCK
       '("mutable variable `x` cannot appear in an index expression or contract"))

      (check-temp-module-error
       tmp "neg_var_self_consume.rkt"
       #<<BEDROCK
#lang bedrock
(define-fn (bad) -> Unit
  (var [b (box-new 1)])
  (set! b (box-new (+ (box-unbox b) 1))))
BEDROCK
       '("use after move"))

      (check-temp-module-error
       tmp "neg_var_mut_while_borrowed.rkt"
       #<<BEDROCK
#lang bedrock
(define-fn (bad) -> Unit
  (var [a (array-make 1 2)])
  (let-view ([s (array-slice a)])
    (set! a (array-make 3 4))
    (ignore (slice-ref s 0))))
BEDROCK
       '("borrowed"))

      (check-temp-module-error
       tmp "neg_return_ensures.rkt"
       #<<BEDROCK
#lang bedrock
(define-fn (bad [x : i64]) -> i64
  #:ensures (>= result 0)
  (when (< x 0) (return -5))
  x)
BEDROCK
       '("postcondition (#:ensures)"))

      (check-temp-module-error
       tmp "neg_return_in_lambda.rkt"
       #<<BEDROCK
#lang bedrock
(define-fn (apply1 [f : (Fn ([x : u64]) -> u64)]) -> u64 (f 1))
(define-fn (bad) -> u64
  (apply1 (lambda ([x : u64]) (return x))))
BEDROCK
       '("`return` cannot be used outside a function body"))

      ;; =======================================================================
      ;; 6. User-Defined Scoped Views (define-view), with-view chaining & unannotated lambdas
      ;; =======================================================================
      (displayln "  [6/6] User-defined scoped views (define-view), vec views & unannotated lambdas...")
      (define clean-view-src
        #<<BEDROCK
#lang bedrock
(require bedrock/std/vec)

(define-effect (OutOfBounds [idx : u64] [len : u64]) #:abort)

(define-struct Pair #:layout c [a : u64] [b : u64])

(define-view (pair-first [p : (Ref Pair)]) -> [a : (Ref u64)]
  (let-view ([f (field p a)])
    (yield f)))

(define-view (pair-second-mut [p : (Mut Pair)]) -> [b : (Mut u64)]
  (let-view #:mut ([f (field p b)])
    (yield f)))

(define-view (vec-elem #:forall (T) [v : (Ref (Vec T))] [idx : u64])
  -> ([elem : (Ref T)])
  #:effects (OutOfBounds)
  (let-view ([(s n) (vec-slice v)])
    (if (< idx n)
        (let-view ([el (slice-at s idx)])
          (yield el))
        (perform OutOfBounds idx n))))

(define-struct Wrapper #:layout c [inner : Pair])

(define-view (wrapper-pair [w : (Ref Wrapper)]) -> [p : (Ref Pair)]
  (let-view ([p (field w inner)])
    (yield p)))

(define-test test-define-view-vec-and-chaining
  (var [v (vec-new #:types (u64))])
  (vec-push! v 10)
  (vec-push! v 20)
  (vec-push! v 30)
  (let ([sum1 (let-view ([(xs len) (vec-slice v)])
                (var [acc : u64 0])
                (for-index ([i len])
                  (set! acc (+ acc (slice-ref xs i))))
                acc)])
    (let-view ([(ms mlen) (vec-mut-slice v)])
      (for-index ([i mlen])
        (slice-set! ms i (* (slice-ref ms i) 2))))
    (let ([sum2 (vec-with-slice v (lambda (s n)
                                    (var [acc : u64 0])
                                    (for-index ([i n])
                                      (set! acc (+ acc (slice-ref s i))))
                                    acc))]
          [w (Wrapper (Pair 7 9))])
      (let ([a-val (with-view ([a w -> (wrapper-pair) (pair-first)])
                     (deref a))])
        (var [p2 (Pair 3 4)])
        (with-view #:mut ([b p2 -> (pair-second-mut)])
          (mut-set! b 40))
        (let ([ok-el (handle (let-view ([e (vec-elem v 1)]) (deref e))
                       [(OutOfBounds _i _n) 999])]
              [oob-el (handle (let-view ([e (vec-elem v 99)]) (deref e))
                        [(OutOfBounds idx len) (+ (* idx 10) len)])])
          (and (= sum1 60)
               (= sum2 120)
               (= a-val 7)
               (= (field p2 b) 40)
               (= ok-el 40)
               (= oob-el 993)))))))
BEDROCK
        )
      (define view-mod (compile-temp-module tmp "define_view.rkt" clean-view-src))
      (define view-res
        (run-bedrock-tests (path->string view-mod)
                           #:mode 'both
                           #:checked? #t
                           #:sanitize 'address
                           #:quiet? #t))
      (check-true "define-view tests pass in Racket model (1/1)"
                  (and (= (hash-ref view-res 'test-count) 1)
                       (= (hash-ref view-res 'model-passed) 1)
                       (= (hash-ref view-res 'model-failed) 0))
                  (format "~v" (hash-ref view-res 'model-results)))
      (check-true "define-view tests pass natively with --checked + ASan (1/1)"
                  (and (= (hash-ref view-res 'native-passed) 1)
                       (= (hash-ref view-res 'native-failed) 0))
                  (format "~v" (hash-ref view-res 'native-results)))

      ;; Negative ownership & arity tests for define-view
      (check-temp-module-error
       tmp "neg_view_mut_while_shared.rkt"
       #<<BEDROCK
#lang bedrock
(require bedrock/std/vec)
(define-fn (bad) -> Unit
  (var [v (vec-new #:types (u64))])
  (vec-push! v 1)
  (let-view ([(s n) (vec-slice v)])
    (vec-push! v 2)
    (ignore n)))
BEDROCK
       '("borrow"))

      (check-temp-module-error
       tmp "neg_view_read_while_mut.rkt"
       #<<BEDROCK
#lang bedrock
(require bedrock/std/vec)
(define-fn (bad) -> u64
  (var [v (vec-new #:types (u64))])
  (vec-push! v 1)
  (let-view ([(s n) (vec-mut-slice v)])
    (+ n (vec-len v))))
BEDROCK
       '("borrow"))

      (check-temp-module-error
       tmp "neg_view_wrong_arity.rkt"
       #<<BEDROCK
#lang bedrock
(require bedrock/std/vec)
(define-fn (bad) -> u64
  (var [v (vec-new #:types (u64))])
  (let-view ([(s n extra) (vec-slice v)])
    n))
BEDROCK
       '("expects 2 parameter(s), got 3"))

      (check-temp-module-error
       tmp "neg_unann_lambda_no_ctx.rkt"
       #<<BEDROCK
#lang bedrock
(define-fn (bad) -> u64
  (let ([f (lambda (x) x)])
    (f 1)))
BEDROCK
       '("cannot infer parameter type for unannotated parameter `x`"))

      ;; 7. Disjoint nested with-view, use-view, direct field Mut borrows, and safe swap!
      (displayln "\n=== 7. Disjoint with-view, use-view, direct field borrows & safe swap! ===")
      (define ergo-step12-src
        #<<BEDROCK
#lang bedrock
(require bedrock/std/vec)

(define-struct Inner [xs : (Vec u64)] [ys : (Vec u64)] [tag : u64])
(define-struct Outer [inner : Inner] [count : u64])

(define-fn (inc-mut! [x : (Mut u64)] [d : u64]) -> Unit
  (mut-set! x (+ (deref x) d)))

(define-test test-disjoint-use-view-and-swap
  (var [o (Outer (Inner (vec-new #:types (u64)) (vec-new #:types (u64)) 10) 1)])
  ;; 1. Direct field Mut borrows (local + imported vec-push!)
  (vec-push! (field (field o inner) xs) 100)
  (vec-push! (field (field o inner) ys) 200)
  (inc-mut! (field o count) 4)
  (inc-mut! (field (field o inner) tag) 5)
  ;; 2. Disjoint sibling nested paths in single `with-view #:mut`
  (with-view #:mut ([a o -> inner xs] [b o -> inner ys])
    (vec-push! a 101)
    (vec-push! b 202))
  ;; 3. Statement-level `use-view` and `use-view #:mut`
  (var [sum-before : u64 0])
  (begin
    (use-view [a o -> inner xs] [b o -> inner ys])
    (set! sum-before (+ (vec-len a) (vec-len b))))
  (begin
    (use-view #:mut [a o -> inner xs] [b o -> inner ys])
    (vec-push! a 103)
    (swap! a b))
  ;; After swap: o.inner.xs has [200, 202] (len 2), o.inner.ys has [100, 101, 103] (len 3)
  ;; 4. Direct `(swap! (field ...) (field ...))` on resource fields + scalar vars
  (var [p : u64 7] [q : u64 9])
  (swap! p q)
  (swap! (field (field o inner) tag) (field o count))
  (swap! (field (field o inner) xs) (field (field o inner) ys))
  ;; Now xs has len 3, ys has len 2, tag == 5, count == 15, p == 9, q == 7
  (and (= sum-before 4)
       (= (vec-len (field (field o inner) xs)) 3)
       (= (vec-len (field (field o inner) ys)) 2)
       (= (field (field o inner) tag) 5)
       (= (field o count) 15)
       (= p 9)
       (= q 7)))
BEDROCK
        )
      (define step12-mod (compile-temp-module tmp "ergo_step12.rkt" ergo-step12-src))
      (define step12-res
        (run-bedrock-tests (path->string step12-mod)
                           #:mode 'both
                           #:checked? #t
                           #:sanitize 'address
                           #:quiet? #t))
      (check-true "disjoint with-view / use-view / field-mut / swap! pass in Racket model (1/1)"
                  (and (= (hash-ref step12-res 'test-count) 1)
                       (= (hash-ref step12-res 'model-passed) 1)
                       (= (hash-ref step12-res 'model-failed) 0))
                  (format "~v" (hash-ref step12-res 'model-results)))
      (check-true "disjoint with-view / use-view / field-mut / swap! pass natively with --checked + ASan (1/1)"
                  (and (= (hash-ref step12-res 'native-passed) 1)
                       (= (hash-ref step12-res 'native-failed) 0))
                  (format "~v" (hash-ref step12-res 'native-results)))

      ;; Negative tests for swap!
      (check-temp-module-error
       tmp "neg_swap_overlap.rkt"
       #<<BEDROCK
#lang bedrock
(define-struct Pair [a : u64] [b : u64])
(define-fn (bad [p : (Mut Pair)]) -> Unit
  (swap! (field p a) (field p a)))
BEDROCK
       '("disjoint"))

      (check-temp-module-error
       tmp "neg_swap_immut_var.rkt"
       #<<BEDROCK
#lang bedrock
(define-fn (bad) -> Unit
  (let ([x : u64 1] [y : u64 2])
    (swap! x y)))
BEDROCK
       '("cannot `swap!` immutable binding"))

      (check-temp-module-error
       tmp "neg_swap_ref.rkt"
       #<<BEDROCK
#lang bedrock
(define-fn (bad [x : (Ref u64)] [y : (Mut u64)]) -> Unit
  (swap! x y))
BEDROCK
       '("cannot `swap!` immutable binding"))

      (check-temp-module-error
       tmp "neg_swap_ref_field.rkt"
       #<<BEDROCK
#lang bedrock
(define-struct Pair [a : u64] [b : u64])
(define-fn (bad [p : (Ref Pair)]) -> Unit
  (swap! (field p a) (field p b)))
BEDROCK
       '("Ref"))

      (call-with-output-file (build-path tmp "foreign_drop_mod.rkt") #:exists 'replace
        (lambda (out)
          (display
           #<<BEDROCK
#lang bedrock
(provide OwnedDrop)
(define-struct OwnedDrop #:drop owned-drop [a : u64] [b : u64])
(define-fn (owned-drop [_x : (Mut OwnedDrop)]) -> Unit (void))
BEDROCK
           out)))
      (check-temp-module-error
       tmp "neg_swap_foreign_drop.rkt"
       #<<BEDROCK
#lang bedrock
(require "foreign_drop_mod.rkt")
(define-fn (bad [a : (Mut OwnedDrop)] [b : (Mut OwnedDrop)]) -> Unit
  (swap! (field a a) (field b a)))
BEDROCK
       '("foreign #:drop"))

      ;; 8. Niche Option(Box/Shared/In), borrowing match, if-let/when-let, direct deref places
      (displayln "\n=== 8. Niche Option(Box/Shared/In), borrow match, if-let/when-let & deref places ===")
      (define ergo-step3-src
        #<<BEDROCK
#lang bedrock
(require bedrock/std/option)

(define-struct Node #:layout c
  [val : u64]
  [left : (Option (Box Node))]
  [right : (Option (Box Node))])

(define-fn (leaf [v : u64]) -> (Option (Box Node))
  (Some (box-new (Node v (None) (None)))))

(define-fn (tree-sum [n : (Ref Node)]) -> u64
  (let ([ls (if-let ([Some l] (field n left)) (tree-sum (box-deref l)) 0)]
        [rs (if-let ([Some r] (field n right)) (tree-sum (box-deref r)) 0)])
    (+ (field n val) (+ ls rs))))

(define-fn (tree-bump-right! [n : (Mut Node)] [delta : u64]) -> Unit
  (when-let ([Some r] (field n right))
    (set-field! (box-deref r) val (+ (field (box-deref r) val) delta))))

(define-test test-niche-option-and-deref-places
  ;; 1. Null-pointer niche layout: Option(Box/Shared/In) is pointer-sized (verified by Z3 + layout)!
  (assert (= (sizeof (Option (Box Node))) (sizeof (Ptr Node))))
  (assert (= (sizeof (Option (Shared u64))) (sizeof (Ptr u64))))
  (assert (> (sizeof (Option u64)) (sizeof (Ptr Node))))
  ;; 2. Recursive owned tree using zero-unsafe (Option (Box Node)) + direct (box-deref ...)
  (var [root (Node 10
                   (Some (box-new (Node 20 (leaf 30) (None))))
                   (leaf 40))])
  (let ([sum1 (tree-sum root)])
    (tree-bump-right! root 5)
    ;; 3. Explicit `match #:ref` and `match #:mut` on local var + direct `mut-set! (box-deref ...)`
    (var [opt-b : (Option (Box u64)) (Some (box-new 7))])
    (let ([v1 (if-let #:ref ([Some b] opt-b) (box-deref b) 0)])
      (when-let #:mut ([Some b] opt-b)
        (mut-set! (box-deref b) 77))
      (let ([v2 (if-let #:ref ([Some b] opt-b) (box-deref b) 0)])
        ;; 4. Shared niche option + direct (shared-deref ...)
        (let ([opt-sh : (Option (Shared u64)) (Some (share 123))])
          (let ([shv (if-let #:ref ([Some s] opt-sh) (shared-deref s) 0)])
            ;; 5. Arena In niche option + direct (in-deref ...)
            (let ([inv
                   (with-arena (a)
                     (let ([p : (In a u64) (arena-alloc a 55)])
                       (var [opt-in : (Option (In a u64)) (Some p)])
                       (assert (= (sizeof (Option (In a u64))) (sizeof (Ptr u64))))
                       (when-let #:mut ([Some q] opt-in)
                         (mut-set! (in-deref q) 88))
                       (if-let #:ref ([Some q] opt-in) (in-deref q) 0)))])
              ;; 6. Owned wildcard `_` arm drops consumed Box cleanly (verified under ASan!)
              (let ([drop-res (let ([owned-opt : (Option (Box u64)) (Some (box-new 999))])
                                (if-let (None owned-opt) 0 1))])
                (and (= sum1 100)
                     (= (tree-sum root) 105)
                     (= v1 7)
                     (= v2 77)
                     (= shv 123)
                     (= inv 88)
                     (= drop-res 1))))))))))
BEDROCK
        )
      (define step3-mod (compile-temp-module tmp "ergo_step3.rkt" ergo-step3-src))
      (define step3-res
        (run-bedrock-tests (path->string step3-mod)
                           #:mode 'both
                           #:checked? #t
                           #:sanitize 'address
                           #:quiet? #t))
      (check-true "niche Option(Box/Shared/In), borrow match, if-let/when-let & deref places pass in Racket model (1/1)"
                  (and (= (hash-ref step3-res 'test-count) 1)
                       (= (hash-ref step3-res 'model-passed) 1)
                       (= (hash-ref step3-res 'model-failed) 0))
                  (format "~v" (hash-ref step3-res 'model-results)))
      (check-true "niche Option(Box/Shared/In), borrow match, if-let/when-let & deref places pass natively with --checked + ASan (1/1)"
                  (and (= (hash-ref step3-res 'native-passed) 1)
                       (= (hash-ref step3-res 'native-failed) 0))
                  (format "~v" (hash-ref step3-res 'native-results)))

      ;; Every alternative of an `or` pattern binds the same variables. Loading the module
      ;; runs the Racket expander, which renames them; the native build does not run it.
      (define or-pat-mod
        (compile-temp-module tmp "ergo_or_pat.rkt" #<<BEDROCK
#lang bedrock
(provide or_pat_passed)

(define-union Shape
  (Sq [side : u64])
  (Circ [r : u64])
  (Rect [w : u64] [h : u64])
  (Tall [h : u64] [w : u64])
  (Held [b : (Box u64)])
  (Lent [b : (Box u64)])
  (Wrap [in : (Box Shape)])
  (Dot))

;; `x` is a name that is taken already, so the pattern variables get another one.
(define-fn (size [s : (Ref Shape)] [x : u64]) -> u64
  (match #:ref s
    [(or (Sq x) (Circ x)) #:when (> x 100) 100]
    [(or (Sq x) (Circ x)) x]
    [(or (Rect a b) (Tall b a)) (+ (* 10 a) b)]
    [(or (Held b) (Lent b)) (box-deref b)]
    [(or (Wrap (box (or (Sq x) (Circ x)))) (Wrap (box (Rect x _)))) (+ 1000 x)]
    [_ x]))

(define-fn (take-box [s : Shape]) -> u64
  (match s
    [(or (Held b) (Lent b)) (box-unbox b)]
    [_ 0]))

(define-fn (side [s : (Ref Shape)]) -> u64
  (let-else #:ref ([(or (Sq x) (Circ x)) s]) (return 7))
  (+ x 1))

(define-fn (wrapped-three? [s : (Ref Shape)]) -> bool
  (let-else #:ref ([(Wrap (box (Rect 3 _))) s]) (return #f))
  #t)

;; Adds one to `n`, the number of checks that passed, if `ok`.
(define-fn (check! [n : (Mut u64)] [ok : bool]) -> Unit
  (when ok (mut-set! n (+ (deref n) 1))))

(export-c (or_pat_passed) -> u64
  (var [n : u64 0])
  (let ([sq (Sq 4)] [circ (Circ 500)] [rect (Rect 3 2)] [tall (Tall 2 3)] [dot (Dot)])
    (check! n (= (size sq 9) 4))
    (check! n (= (size circ 9) 100))
    (check! n (= (size rect 9) 32))
    (check! n (= (size tall 9) 32))
    (check! n (= (size dot 9) 9))
    (check! n (= (if-let #:ref ([(or (Sq x) (Circ x)) circ]) x 0) 500))
    (check! n (= (side sq) 5))
    (check! n (= (side rect) 7)))
  (let ([w1 (Wrap (box-new (Circ 5)))] [w2 (Wrap (box-new (Rect 3 8)))] [w3 (Wrap (box-new (Dot)))])
    (check! n (= (size w1 9) 1005))
    (check! n (= (size w2 9) 1003))
    (check! n (= (size w3 9) 9))
    (check! n (wrapped-three? w2))
    (check! n (not (wrapped-three? w1))))
  (let ([h (Held (box-new 11))] [l (Lent (box-new 12))])
    (check! n (= (size h 0) 11))
    (check! n (= (take-box h) 11))
    (check! n (= (take-box l) 12)))
  n)
BEDROCK
        ))
      (define or-pat-so (build-path tmp (string-append "ergo_or_pat" so-ext)))
      (build-bedrock-program or-pat-mod #:output or-pat-so #:shared-lib? #t)
      (check-equal "`or` patterns with variables, native"
                   ((get-ffi-obj "or_pat_passed" (ffi-lib or-pat-so) (_fun -> _uint64))) 16)
      (check-equal "`or` patterns with variables, through the Racket expander"
                   ((dynamic-require or-pat-mod 'or_pat_passed)) 16)

      (check-temp-module-error
       tmp "neg_or_pat_vars.rkt"
       #<<BEDROCK
#lang bedrock
(define-union V (A [x : u64]) (B [x : u64]))
(define-fn (bad [v : V]) -> u64
  (match v
    [(or (A x) (B y)) x]))
BEDROCK
       '("must bind the same variables"))

      ;; Negative tests for Step 3
      (check-temp-module-error
       tmp "neg_shared_deref_mut.rkt"
       #<<BEDROCK
#lang bedrock
(define-fn (bad [s : (Ref (Shared u64))]) -> Unit
  (mut-set! (shared-deref s) 1))
BEDROCK
       '("Ref"))

      (check-temp-module-error
       tmp "neg_shared_deref_field_mut.rkt"
       #<<BEDROCK
#lang bedrock
(define-struct Boxed [x : u64])
(define-fn (bad [s : (Ref (Shared Boxed))]) -> Unit
  (set-field! (shared-deref s) x 1))
BEDROCK
       '("Ref"))

      (check-temp-module-error
       tmp "neg_box_deref_move_res.rkt"
       #<<BEDROCK
#lang bedrock
(require bedrock/std/vec)
(define-fn (bad [b : (Ref (Box (Vec u64)))]) -> (Vec u64)
  (box-deref b))
BEDROCK
       '("cannot move non-copyable resource"))

      (check-temp-module-error
       tmp "neg_match_mut_ref.rkt"
       #<<BEDROCK
#lang bedrock
(require bedrock/std/option)
(define-fn (bad [o : (Ref (Option u64))]) -> u64
  (match #:mut o
    [(Some x) (mut-set! x 1) 1]
    [None 0]))
BEDROCK
       '("Ref"))

      ;; =======================================================================
      ;; 9. First-Class Non-CPS define-view, Zero-Closure Lowering & vec-at
      ;; =======================================================================
      (displayln "\n=== 9. Non-CPS define-view, ViewJoin, Loop Hygiene & vec-at ===")
      (define ergo-step4-src
        #<<BEDROCK
#lang bedrock
(require bedrock/std/vec)
(require bedrock/std/bytes)
(require bedrock/std/sync)
(require bedrock/std/once)

;; 1. Early return inside use-view + vec-slice
(define-fn (find-first-gt [v : (Ref (Vec u64))] [limit : u64]) -> i64
  (use-view [(s n) (vec-slice v)])
  (for-index ([i n])
    (when (> (slice-ref s i) limit)
      (return (zext i64 i))))
  -1)

;; 2. break and recur inside use-view + vec-slice
(define-fn (sum-until-zero [v : (Ref (Vec u64))]) -> u64
  (loop ([i : u64 0] [acc : u64 0])
    (use-view [(s n) (vec-slice v)])
    (when (>= i n) (break acc))
    (let ([x (slice-ref s i)])
      (when (= x 0) (break acc))
      (recur (+ i 1) (+ acc x)))))

;; 3. Early return inside vec-mut-slice
(define-fn (double-first-even! [v : (Mut (Vec u64))]) -> bool
  (use-view [(s n) (vec-mut-slice v)])
  (for-index ([i n])
    (let ([x (slice-ref s i)])
      (when (= (bitand x 1) 0)
        (slice-set! s i (* x 2))
        (return #t))))
  #f)

;; 4. Early return inside mutex-lock-view (RAII unlock must run!)
(define-fn (mutex-early-set! [mu : (Ref (Mutex u64))] [early : bool]) -> u64
  (use-view [val (mutex-lock-view mu)])
  (when early
    (mut-set! val 99)
    (return 99))
  (mut-set! val 42)
  42)

;; 5. Multi-yield ViewJoin (Case B)
(define-struct TwoVals [a : u64] [b : u64])
(define-view (pick-two [p : (Ref TwoVals)] [first : bool]) -> [v : (Ref u64)]
  (if first
      (yield (field p a))
      (yield (field p b))))

;; 6. Loop-walking ViewJoin (Case B) + outer caller loop unlabeled break
(define-view (walk-find [s : (Ref (Slice u64 n))] [n : u64] [target : u64])
  -> [elem : (Ref u64)]
  #:effects (VecOutOfBounds)
  (loop ([i : u64 0])
    (when (>= i n) (perform VecOutOfBounds))
    (if (>= (slice-ref s i) target)
        (let-view ([e (slice-at s i)])
          (yield e))
        (recur (+ i 1)))))

(define-fn (outer-loop-with-walk [v : (Ref (Vec u64))]) -> u64
  (handle
    (begin
      (use-view [(s n) (vec-slice v)])
      (loop ([t : u64 10] [acc : u64 0])
        (when (> t 50) (break acc))
        (use-view [e (walk-find s n t)])
        (when (= (deref e) 30)
          (break (+ acc 1000)))
        (recur (+ t 10) (+ acc (deref e)))))
    [(VecOutOfBounds) 9999]))

;; 7. Loop-walking view WITH local Box resource cleanup (Case A + __vw_int_ loop hygiene)
(define-view (walk-with-res [s : (Ref (Slice u64 n))] [n : u64] [target : u64])
  -> [elem : (Ref u64)]
  #:effects (VecOutOfBounds)
  (loop ([i : u64 0])
    (when (>= i n) (perform VecOutOfBounds))
    (let ([tmp (box-new i)])
      (if (>= (slice-ref s i) target)
          (let-view ([e (slice-at s i)])
            (yield e))
          (recur (+ (box-deref tmp) 1))))))

(define-fn (outer-loop-with-res-walk [v : (Ref (Vec u64))]) -> u64
  (handle
    (begin
      (use-view [(s n) (vec-slice v)])
      (loop ([t : u64 10] [acc : u64 0])
        (when (> t 50) (break acc))
        (use-view [e (walk-with-res s n t)])
        (when (= (deref e) 30)
          (break (+ acc 2000)))
        (recur (+ t 10) (+ acc (deref e)))))
    [(VecOutOfBounds) 9999]))

;; 8. View with internal early return (must exit view only, NOT caller!)
(define-view (early-ret-view [p : (Ref TwoVals)] [first : bool]) -> [v : (Ref u64)]
  (let ([guard (box-new 1)])
    (when first
      (return (yield (field p a))))
    (let ([_ (box-deref guard)])
      (yield (field p b)))))

(define-fn (caller-around-early-ret-view [p : (Ref TwoVals)] [first : bool]) -> u64
  (+ 100 (let-view ([v (early-ret-view p first)])
           (+ (deref v) 1))))

;; 9. Nested view calling another view
(define-view (vec-first [v : (Ref (Vec u64))]) -> [elem : (Ref u64)]
  #:effects (VecOutOfBounds)
  (let-view ([e (vec-at v 0)])
    (yield e)))

(define-test test-non-cps-views
  (var [v : (Vec u64) (vec-new #:types (u64))])
  (vec-push! v 10)
  (vec-push! v 25)
  (vec-push! v 30)
  (vec-push! v 0)
  (vec-push! v 99)

  (let ([idx (find-first-gt v 20)]
        [sum0 (sum-until-zero v)]
        [ev (double-first-even! v)])
    ;; v is now [20, 25, 30, 0, 99]
    ;; Test mutex early return + immediate re-lock (verifies unlock ran!)
    (let* ([mu : (Mutex u64) (mutex-new 1)]
           [m1 (mutex-early-set! mu #t)]
           [m2 (let-view ([val (mutex-lock-view mu)]) (deref val))]
           [m3 (mutex-early-set! mu #f)]
           [m4 (let-view ([val (mutex-lock-view mu)]) (deref val))]
           ;; Test multi-yield ViewJoin + early return in caller
           [tv (TwoVals 11 22)]
           [p1 (let-view ([x (pick-two tv #t)]) (deref x))]
           [p2 (let-view ([x (pick-two tv #f)]) (deref x))]
           ;; Test loop-walking ViewJoin & Case A with local cleanup
           [w1 (outer-loop-with-walk v)]
           [w2 (outer-loop-with-res-walk v)]
           ;; Test view with internal return (must add 100 after view!)
           [er1 (caller-around-early-ret-view tv #t)]
           [er2 (caller-around-early-ret-view tv #f)]
           ;; Test nested same-view (vec-slice inside vec-slice)
           [same-sum (let-view ([(s1 n1) (vec-slice v)])
                       (let-view ([(s2 n2) (vec-slice v)])
                         (if (and (> n1 0) (> n2 1))
                             (+ (slice-ref s1 0) (slice-ref s2 1))
                             0)))]
           ;; Test OnceBox with capturing closure + vec-at / vec-at-mut
           [ob (once-box-new #:types (u64))]
           [base : u64 70]
           [ov (let-view ([x (once-box-get-or-init ob (lambda () (+ base 7)))])
                 (deref x))]
           [at0 (handle (let-view ([e (vec-first v)]) (deref e))
                  [(VecOutOfBounds) 0])]
           [at-oob (handle (let-view ([e (vec-at v 99)]) (deref e))
                     [(VecOutOfBounds) 555])])
      (handle
        (begin
          (use-view [e (vec-at-mut v 1)])
          (mut-set! e 26))
        [(VecOutOfBounds) (void)])
      ;; Test boxed-slice-at / boxed-slice-at-mut
      (var [v2 : (Vec u64) (vec-new #:types (u64))])
      (vec-push! v2 5)
      (vec-push! v2 6)
      (var [bs : (BoxedSlice u64) (vec-into-boxed-slice v2)])
      (handle
        (begin
          (use-view [e (boxed-slice-at-mut bs 1)])
          (mut-set! e 60))
        [(VecOutOfBounds) (void)])
      (let ([bs1 (handle (let-view ([e (boxed-slice-at bs 1)]) (deref e))
                   [(VecOutOfBounds) 0])]
            [at1 (handle (let-view ([e (vec-at v 1)]) (deref e))
                   [(VecOutOfBounds) 0])])
        (and (= idx 1)
             (= sum0 65)
             ev
             (= m1 99) (= m2 99) (= m3 42) (= m4 42)
             (= p1 11) (= p2 22)
             ;; t=10 -> 20, t=20 -> 20, t=30 -> 30 => break (+ 40 1000) = 1040
             (= w1 1040)
             (= w2 2040)
             (= er1 112) (= er2 123)
             (= same-sum 45)
             (= ov 77)
             (= at0 20)
             (= at-oob 555)
             (= at1 26)
             (= bs1 60))))))
BEDROCK
        )
      (define step4-mod (compile-temp-module tmp "ergo_step4.rkt" ergo-step4-src))
      (define step4-res
        (run-bedrock-tests (path->string step4-mod)
                           #:mode 'both
                           #:checked? #t
                           #:sanitize 'address
                           #:quiet? #t))
      (check-true "non-CPS define-view, ViewJoin, loop hygiene & vec-at pass in Racket model (1/1)"
                  (and (= (hash-ref step4-res 'test-count) 1)
                       (= (hash-ref step4-res 'model-passed) 1)
                       (= (hash-ref step4-res 'model-failed) 0))
                  (format "~v" (hash-ref step4-res 'model-results)))
      (check-true "non-CPS define-view, ViewJoin, loop hygiene & vec-at pass natively with --checked + ASan (1/1)"
                  (and (= (hash-ref step4-res 'native-passed) 1)
                       (= (hash-ref step4-res 'native-failed) 0))
                  (format "~v" (hash-ref step4-res 'native-results)))

      ;; Negative tests for Step 4
      (check-temp-module-error
       tmp "neg_recursive_view.rkt"
       #<<BEDROCK
#lang bedrock
(define-view (rec-view [x : (Ref u64)] [n : u64]) -> [v : (Ref u64)]
  (if (= n 0)
      (yield x)
      (let-view ([y (rec-view x (- n 1))])
        (yield y))))
(define-fn (caller [x : (Ref u64)]) -> u64
  (let-view ([v (rec-view x 3)]) (deref v)))
BEDROCK
       '("recursive"))

      (check-temp-module-error
       tmp "neg_view_return_loaned.rkt"
       #<<BEDROCK
#lang bedrock
(require bedrock/std/vec)
(define-fn (bad [v : (Vec u64)]) -> (Vec u64)
  (use-view [(s n) (vec-slice v)])
  (when (> n 0) (return v))
  v)
BEDROCK
       '("borrowed"))

      (check-temp-module-error
       tmp "neg_view_mut_loaned_body.rkt"
       #<<BEDROCK
#lang bedrock
(require bedrock/std/vec)
(define-fn (bad [v : (Mut (Vec u64))]) -> u64
  (use-view [(s n) (vec-slice v)])
  (vec-push! v 1)
  n)
BEDROCK
       '("borrowed"))

      (printf "\n=== 10. Statement let, rodata slice-lit, for-slice/for-vec & auto loop invariants ===\n")
      (define ergo-step5-src #<<BEDROCK
#lang bedrock
(require bedrock/std/vec
         bedrock/std/bytes
         bedrock/std/bytes-sugar)

(define-fn (stmt-let-demo [x : u64]) -> u64
  (let [a (+ x 1)])
  (let [b : u64 (* a 2)] [c (+ b 3)])
  (var [acc : u64 0])
  (set! acc (+ c 4))
  (let [final (+ acc (let () 5))])
  final)

(define-fn (slice-lit-demo) -> u64
  (use-view [h (slice-lit "hello")])
  (use-view [(bin bn) (slice-lit #"ab\0cd")])
  (use-view [(emp en) (slice-lit "")])
  (var [buf : ByteBuf (bytebuf-new)])
  (bytebuf-append-lit! buf "key=")
  (bytebuf-append-lit! buf "val")
  (bytebuf-append-lit! buf "")
  (use-view [(bs blen) (bytebuf-slice buf)])
  (let [ok-buf (and (= blen 7)
                    (slice-eq-lit? bs blen "key=val"))])
  (if (and ok-buf (= bn 5) (= en 0) (= (slice-ref bin 2) 0))
      (+ (zext u64 (slice-ref h 0)) (+ (zext u64 (slice-ref bin 4)) blen))
      0))

(define-fn (auto-inv-sum [s : (Ref (Slice u64 n))] [n : u64]) -> u64
  (loop ([i : u64 0] [acc : u64 0])
    (if (< i n)
        (recur (+! i 1) (+ acc (slice-ref s i)))
        acc)))

(define-fn (auto-inv-rev [s : (Ref (Slice u64 n))] [n : u64]) -> u64
  (loop ([i : u64 n] [acc : u64 0])
    (if (> i 0)
        (recur (-! i 1) (+ acc (slice-ref s (-! i 1))))
        acc)))

(define-fn (auto-inv-break [s : (Ref (Slice u64 n))] [n : u64]) -> u64
  (loop ([i : u64 0] [acc : u64 0])
    (when (>= i n) (break acc))
    (recur (+! i 1) (+ acc (slice-ref s i)))))

(define-fn (auto-inv-filter! [s : (Mut (Slice u64 n))] [n : u64] [min-v : u64]) -> u64
  #:ensures (<= result n)
  (loop ([i : u64 0] [w : u64 0])
    (if (< i n)
        (begin
          (let [x (slice-ref s i)])
          (if (>= x min-v)
              (begin
                (slice-set! s w x)
                (recur (+! i 1) (+! w 1)))
              (recur (+! i 1) w)))
        w)))

(define-fn (for-loops-demo) -> bool
  (var [v : (Vec u64) (vec-new)])
  (vec-push! v 5)
  (vec-push! v 15)
  (vec-push! v 25)
  (vec-push! v 35)
  (var [sum1 : u64 0])
  (for-vec ([x v])
    (set! sum1 (+ sum1 (deref x))))
  ;; Mutate in place with index
  (for-vec #:mut ([i x v])
    (mut-set! x (+ (deref x) i)))
  ;; Verify break & continue with label on for-vec
  (var [sum2 : u64 0])
  (for-vec #:label outer ([i x v])
    (when (= i 1) (continue outer))
    (when (= i 3) (break outer))
    (set! sum2 (+ sum2 (deref x))))
  ;; Verify for-slice (read + mut) + auto-invariant loops
  (use-view #:mut [(s n) (vec-mut-slice v)])
  (var [idx-weighted : u64 0])
  (for-slice ([i x s n])
    (set! idx-weighted (+ idx-weighted (* i (deref x)))))
  (let [s-fwd (auto-inv-sum s n)])
  (let [s-rev (auto-inv-rev s n)])
  (let [s-brk (auto-inv-break s n)])
  (for-slice #:mut ([x s n])
    (mut-set! x (+ (deref x) 1)))
  ;; v elements before filter: [6, 17, 28, 39] -> filter >= 20 -> [28, 39], kept=2
  (let [kept (auto-inv-filter! s n 20)])
  (use-view [ks (sub-slice s 0 kept)])
  (let [kept-sum (auto-inv-sum ks kept)])
  ;; sum1 = 5+15+25+35 = 80
  ;; after +i: [5, 16, 27, 38] -> sum2 (i=0,2) = 5+27 = 32
  ;; idx-weighted = 0*5 + 1*16 + 2*27 + 3*38 = 184
  ;; s-fwd == s-rev == s-brk == 86
  ;; kept == 2, kept-sum == 28+39 == 67
  (and (= sum1 80)
       (= sum2 32)
       (= idx-weighted 184)
       (= s-fwd 86)
       (= s-rev 86)
       (= s-brk 86)
       (= kept 2)
       (= kept-sum 67)))

(define-test step5-ergonomics-and-auto-invariants
  (and (= (stmt-let-demo 4) 22)
       (= (slice-lit-demo) (+ 104 (+ 100 7)))
       (for-loops-demo)))
BEDROCK
        )
      (define step5-mod (compile-temp-module tmp "ergo_step5.rkt" ergo-step5-src))
      (define step5-res
        (run-bedrock-tests (path->string step5-mod)
                           #:mode 'both
                           #:checked? #t
                           #:sanitize 'address
                           #:quiet? #t))
      (check-true "statement let, rodata slice-lit, for-slice/for-vec & auto loop invariants pass in Racket model (1/1)"
                  (and (= (hash-ref step5-res 'test-count) 1)
                       (= (hash-ref step5-res 'model-passed) 1)
                       (= (hash-ref step5-res 'model-failed) 0))
                  (format "~v" (hash-ref step5-res 'model-results)))
      (check-true "statement let, rodata slice-lit, for-slice/for-vec & auto loop invariants pass natively with --checked + ASan (1/1)"
                  (and (= (hash-ref step5-res 'native-passed) 1)
                       (= (hash-ref step5-res 'native-failed) 0))
                  (format "~v" (hash-ref step5-res 'native-results)))

      ;; Negative tests for Step 5
      (check-temp-module-error
       tmp "neg_slice_lit_mut.rkt"
       #<<BEDROCK
#lang bedrock
(define-fn (bad) -> u8
  (let-view #:mut ([s (slice-lit "immutable")])
    (slice-ref s 0)))
BEDROCK
       '("slice-lit"))

      (check-temp-module-error
       tmp "neg_for_vec_mutate_loaned.rkt"
       #<<BEDROCK
#lang bedrock
(require bedrock/std/vec)
(define-fn (bad [v : (Mut (Vec u64))]) -> Unit
  (for-vec ([x v])
    (vec-push! v (deref x))))
BEDROCK
       '("borrowed"))

      (check-temp-module-error
       tmp "neg_auto_inv_oob.rkt"
       #<<BEDROCK
#lang bedrock
(define-fn (bad [s : (Ref (Slice u64 n))] [n : u64]) -> u64
  (loop ([i : u64 0] [acc : u64 0])
    (if (<= i n)
        (recur (+ i 1) (+ acc (slice-ref s i)))
        acc)))
BEDROCK
       '("slice-ref" "refuted"))

      ;; Verify slice-lit emits read-only `.rodata` constant in LLVM IR (no stack byte-store array)
      (define sl-ir-mod
        (compile-temp-module
         tmp "slice_lit_rodata.rkt"
         #<<BEDROCK
#lang bedrock
(export-c (rodata_lit_check) -> u8
  (use-view [(s n) (slice-lit "RODATA_MARKER_XYZ")])
  (if (= n 17) (slice-ref s 0) 0))
BEDROCK
         ))
      (define sl-ll (build-path tmp "slice_lit_rodata.ll"))
      (build-bedrock-program sl-ir-mod #:output (build-path tmp "slice_lit_rodata.o") #:emit-ll sl-ll)
      (define sl-ll-txt (file->string sl-ll))
      (check-true "LLVM IR emits private unnamed_addr constant for slice-lit"
                  (and (string-contains? sl-ll-txt "private unnamed_addr constant")
                       (string-contains? sl-ll-txt "RODATA_MARKER_XYZ"))))
    (lambda () (delete-directory/files tmp #:must-exist? #f)))
  (printf "\nErgonomics & SMT Suite Summary: ~a passed, ~a failed\n" pass-count fail-count)
  (values pass-count fail-count))

(module+ main
  (define-values (_p f) (run-ergonomics-tests))
  (when (> f 0) (exit 1)))
