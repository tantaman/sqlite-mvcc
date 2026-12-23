#lang bedrock

;; Pure-Bedrock Choice-Sequence Property Testing Library (`bedrock/std/prop`).
;;
;; 100% safe `#lang bedrock`:
;;   - ZERO `bedrock/unsafe`
;;   - ZERO `import-c`
;;   - ZERO Racket `(for-syntax ...)`
;;   - 100% freestanding and WebAssembly-compatible.
;;
;; Choice-sequence `Tape` records bounded `u64` choices drawn from a deterministic
;; SplitMix64 PRNG (`SeededRng`) or replayed from a recorded/shrunk choice buffer,
;; together with structural spans (`span-starts`, `span-lens`) for deterministic
;; 3-stage shrinking (ddmin span deletion -> choice deletion/truncation -> binary
;; search each choice toward 0).

(require bedrock/std/sys
         bedrock/std/vec)

(provide
 ;; Choice-sequence tape state
 Tape
 tape-new-seeded
 tape-new-replay
 tape-push-replay-word!
 tape-is-discarded?
 tape-is-overrun?
 tape-choice-count
 tape-choice-at
 tape-span-count
 tape-span-start-at
 tape-span-len-at
 tape-set-trace!
 tape-init-from-runner
 tape-export-results

 ;; Primitive & composite generators
 prop-draw!
 prop-u64
 prop-i64
 prop-u32
 prop-i32
 prop-u8
 prop-bool
 prop-range-u64
 prop-range-i64
 prop-choice
 prop-bytes
 prop-vec-u64
 prop-assume!
 prop-span-begin!
 prop-span-end!
 prop-trace-enabled?

 ;; Effect-based wrapper
 PropDraw
 PropDiscard
 with-prop-tape)

;; ============================================================================
;; 1. Choice-Sequence Tape
;; ============================================================================

(define-struct Tape #:layout c
  [rng         : SeededRng]
  [choices     : (Vec u64)]
  [span-starts : (Vec u64)]
  [span-lens   : (Vec u64)]
  [cursor      : u64]
  [replaying   : bool]
  [max-choices : u64]
  [overrun     : bool]
  [discarded   : bool]
  [trace       : bool]
  [replay-buf  : (Vec u64)])

(define-fn (tape-new-seeded [seed : u64] [max-choices : u64]) -> Tape
  (Tape (seeded-rng-new seed)
        (vec-with-cap #:types (u64) max-choices)
        (vec-with-cap #:types (u64) max-choices)
        (vec-with-cap #:types (u64) max-choices)
        0
        #f
        max-choices
        #f
        #f
        #f
        (vec-new #:types (u64))))

(define-fn (tape-new-replay [max-choices : u64]) -> Tape
  (Tape (seeded-rng-new 0)
        (vec-with-cap #:types (u64) max-choices)
        (vec-with-cap #:types (u64) max-choices)
        (vec-with-cap #:types (u64) max-choices)
        0
        #t
        max-choices
        #f
        #f
        #f
        (vec-new #:types (u64))))

(define-fn (tape-push-replay-word! [t : (Mut Tape)] [w : u64]) -> Unit
  (let-view #:mut ([rb (field t replay-buf)])
    (vec-push! rb w)))

(define-fn (tape-is-discarded? [t : (Ref Tape)]) -> bool
  (field t discarded))

(define-fn (tape-is-overrun? [t : (Ref Tape)]) -> bool
  (field t overrun))

(define-fn (tape-choice-count [t : (Ref Tape)]) -> u64
  (let-view ([cs (field t choices)])
    (vec-len cs)))

(define-fn (tape-choice-at [t : (Ref Tape)] [idx : u64]) -> u64
  (let-view ([cs (field t choices)])
    (vec-with-slice #:types (u64 u64) cs
      (lambda ([s : (Ref (Slice u64 n))] [n : u64])
        (if (< idx n)
            (slice-ref s idx)
            0)))))

(define-fn (tape-span-count [t : (Ref Tape)]) -> u64
  (let-view ([ss (field t span-starts)])
    (vec-len ss)))

(define-fn (tape-span-start-at [t : (Ref Tape)] [idx : u64]) -> u64
  (let-view ([ss (field t span-starts)])
    (vec-with-slice #:types (u64 u64) ss
      (lambda ([s : (Ref (Slice u64 n))] [n : u64])
        (if (< idx n)
            (slice-ref s idx)
            0)))))

(define-fn (tape-span-len-at [t : (Ref Tape)] [idx : u64]) -> u64
  (let-view ([sl (field t span-lens)])
    (vec-with-slice #:types (u64 u64) sl
      (lambda ([s : (Ref (Slice u64 n))] [n : u64])
        (if (< idx n)
            (slice-ref s idx)
            0)))))

(define-fn (tape-set-trace! [t : (Mut Tape)] [enabled : bool]) -> Unit
  (set-field! t trace enabled))

(define-fn (prop-trace-enabled? [t : (Ref Tape)]) -> bool
  (field t trace))

;; Runner helper: construct a `Tape` pre-populated for either seeded generation
;; or replay, with internal vectors pre-allocated to `max-choices` so zero-alloc
;; property tests incur 0 heap allocations during the test body.
(define-fn (tape-init-from-runner [seed : u64]
                                  [replaying : u64]
                                  [replay : (Ref (Slice u64 rlen))]
                                  [rlen : u64]
                                  [max-choices : u64]
                                  [trace : u64]) -> Tape
  (let ([t : Tape (if (!= replaying 0)
                      (tape-new-replay max-choices)
                      (tape-new-seeded seed max-choices))])
    (when (!= replaying 0)
      (for-index ([i rlen])
        (tape-push-replay-word! t (slice-ref replay i))))
    (tape-set-trace! t (!= trace 0))
    t))

;; Runner helper: copy recorded choices & spans into caller out-buffers and
;; return status code: 1=PASS, 0=FAIL, 2=DISCARD, 3=OVERRUN.
(define-fn (tape-export-results [t : (Ref Tape)]
                                [ok : bool]
                                [out-choices : (Mut (Slice u64 cap))]
                                [out-span-starts : (Mut (Slice u64 cap))]
                                [out-span-lens : (Mut (Slice u64 cap))]
                                [cap : u64]
                                [out-nc : (Mut u64)]
                                [out-ns : (Mut u64)]) -> i32
  (let* ([nc      (tape-choice-count t)]
         [copy-nc (if (< nc cap) nc cap)]
         [ns      (tape-span-count t)]
         [copy-ns (if (< ns cap) ns cap)])
    (let-view ([cs (field t choices)])
      (vec-with-slice #:types (u64 Unit) cs
        (lambda ([s : (Ref (Slice u64 slen))] [slen : u64])
          (let ([lim (if (< copy-nc slen) copy-nc slen)])
            (for-index ([i lim])
              (slice-set! out-choices i (slice-ref s i)))))))
    (let-view ([ss (field t span-starts)])
      (vec-with-slice #:types (u64 Unit) ss
        (lambda ([s : (Ref (Slice u64 slen))] [slen : u64])
          (let ([lim (if (< copy-ns slen) copy-ns slen)])
            (for-index ([i lim])
              (slice-set! out-span-starts i (slice-ref s i)))))))
    (let-view ([sl (field t span-lens)])
      (vec-with-slice #:types (u64 Unit) sl
        (lambda ([s : (Ref (Slice u64 slen))] [slen : u64])
          (let ([lim (if (< copy-ns slen) copy-ns slen)])
            (for-index ([i lim])
              (slice-set! out-span-lens i (slice-ref s i)))))))
    (mut-set! out-nc copy-nc)
    (mut-set! out-ns copy-ns)
    (if (tape-is-discarded? t)
        2
        (if (tape-is-overrun? t)
            3
            (if ok 1 0)))))

;; ============================================================================
;; 2. Core Bounded Choice Draw & Spans
;; ============================================================================

(define-fn (prop-rng-u64! [t : (Mut Tape)]) -> u64
  (let-view #:mut ([g (field t rng)])
    (zext u64 (seeded-rng-next! g))))

(define-fn (prop-gen-bounded! [t : (Mut Tape)] [max : u64]) -> u64
  (if (= max 0)
      0
      (let ([r1 (prop-rng-u64! t)])
        (if (= max 1)
            (bitand r1 1)
            (let ([bucket (bitand r1 7)])
              (if (= bucket 0)
                  ;; Edge-value bias: 0, 1, max, max-1, powers of 2, 2^k-1, max/2, small 0..=15
                  (let ([kind (bitand (shr r1 3) 7)]
                        [one  : u64 1])
                    (cond
                      [(= kind 0) 0]
                      [(= kind 1) 1]
                      [(= kind 2) max]
                      [(= kind 3) (- max 1)]
                      [(= kind 4)
                       (let* ([sh (bitand (shr r1 6) 63)]
                              [p  (shl one sh)])
                         (if (<= p max) p max))]
                      [(= kind 5)
                       (let* ([sh (bitand (shr r1 6) 63)]
                              [p  (- (shl one sh) 1)])
                         (if (<= p max) p max))]
                      [(= kind 6) (shr max 1)]
                      [else
                       (let ([s (bitand (shr r1 6) 15)])
                         (if (<= s max) s max))]))
                  (if (= bucket 1)
                      ;; Small-value bias (0..=min(max, 255))
                      (let* ([lim (if (< max 255) max 255)]
                             [r2  (prop-rng-u64! t)])
                        (rem r2 (+ lim 1)))
                      ;; Uniform in 0..=max
                      (let ([r2 (prop-rng-u64! t)])
                        (if (= max #xFFFFFFFFFFFFFFFF)
                            r2
                            (rem r2 (+ max 1)))))))))))

(define-fn (prop-draw! [t : (Mut Tape)] [max : u64]) -> u64
  (if (or (field t overrun) (field t discarded))
      0
      (let ([cur-len (tape-choice-count t)])
        (if (>= cur-len (field t max-choices))
            (begin
              (set-field! t overrun #t)
              0)
            (if (field t replaying)
                (let ([cur  (field t cursor)]
                      [rlen (let-view ([rb (field t replay-buf)]) (vec-len rb))])
                  (if (>= cur rlen)
                      (begin
                        (set-field! t overrun #t)
                        0)
                      (let* ([raw
                              (let-view ([rb (field t replay-buf)])
                                (vec-with-slice #:types (u64 u64) rb
                                  (lambda ([s : (Ref (Slice u64 n))] [n : u64])
                                    (if (< cur n) (slice-ref s cur) 0))))]
                             [val (if (> raw max) max raw)])
                        (set-field! t cursor (+ cur 1))
                        (let-view #:mut ([cs (field t choices)])
                          (vec-push! cs val))
                        val)))
                (let ([val (prop-gen-bounded! t max)])
                  (let-view #:mut ([cs (field t choices)])
                    (vec-push! cs val))
                  val))))))

(define-fn (prop-assume! [t : (Mut Tape)] [cond : bool]) -> Unit
  (unless cond
    (set-field! t discarded #t)))

(define-fn (prop-span-begin! [t : (Mut Tape)]) -> u64
  (tape-choice-count t))

(define-fn (prop-span-end! [t : (Mut Tape)] [start : u64]) -> Unit
  (let ([end (tape-choice-count t)])
    (when (> end start)
      (let ([scnt (tape-span-count t)])
        (when (< scnt (field t max-choices))
          (let ([slen (- end start)])
            (let-view #:mut ([ss (field t span-starts)])
              (vec-push! ss start))
            (let-view #:mut ([sl (field t span-lens)])
              (vec-push! sl slen))))))))

;; ============================================================================
;; 3. Primitive & Composite Generators
;; ============================================================================

(define-fn (prop-u64 [t : (Mut Tape)]) -> u64
  (prop-draw! t #xFFFFFFFFFFFFFFFF))

(define-fn (prop-i64 [t : (Mut Tape)]) -> i64
  (let* ([u    (prop-draw! t #xFFFFFFFFFFFFFFFF)]
         [zero : u64 0]
         [z    (bitxor (shr u 1) (- zero (bitand u 1)))])
    (zext i64 z)))

(define-fn (prop-u32 [t : (Mut Tape)]) -> u32
  (trunc u32 (prop-draw! t #xFFFFFFFF)))

(define-fn (prop-i32 [t : (Mut Tape)]) -> i32
  (let* ([u    (prop-draw! t #xFFFFFFFF)]
         [zero : u64 0]
         [z    (bitxor (shr u 1) (- zero (bitand u 1)))])
    (trunc i32 z)))

(define-fn (prop-u8 [t : (Mut Tape)]) -> u8
  (trunc u8 (prop-draw! t 255)))

(define-fn (prop-bool [t : (Mut Tape)]) -> bool
  (!= (prop-draw! t 1) 0))

(define-fn (prop-range-u64 [t : (Mut Tape)] [lo : u64] [hi : u64]) -> u64
  (if (>= lo hi)
      lo
      (+ lo (prop-draw! t (- hi lo)))))

(define-fn (prop-range-i64 [t : (Mut Tape)] [lo : i64] [hi : i64]) -> i64
  (if (>= lo hi)
      lo
      (let ([span (- (zext u64 hi) (zext u64 lo))])
        (if (>= lo 0)
            (zext i64 (+ (zext u64 lo) (prop-draw! t span)))
            (if (< hi 0)
                (zext i64 (- (zext u64 hi) (prop-draw! t span)))
                (let ([d    (prop-draw! t span)]
                      [hi-u (zext u64 hi)]
                      [zero : u64 0])
                  (if (<= d hi-u)
                      (zext i64 d)
                      (zext i64 (- zero (- d hi-u))))))))))

(define-fn (prop-choice [t : (Mut Tape)] [n : u64]) -> u64
  (if (<= n 1)
      0
      (prop-draw! t (- n 1))))

(define-fn (prop-bytes [t : (Mut Tape)] [max-len : u64]) -> (Vec u8)
  (let ([out : (Vec u8) (vec-new #:types (u8))])
    (loop ([i : u64 0]) #:invariant (<= i max-len)
      (when (and (< i max-len) (not (tape-is-overrun? t)) (not (tape-is-discarded? t)))
        (let* ([sp   (prop-span-begin! t)]
               [more (prop-draw! t 7)])
          (when (!= more 0)
            (let ([b (prop-u8 t)])
              (prop-span-end! t sp)
              (vec-push! out b)
              (recur (+ i 1)))))))
    out))

(define-fn (prop-vec-u64 [t : (Mut Tape)] [max-len : u64] [max-val : u64]) -> (Vec u64)
  (let ([out : (Vec u64) (vec-new #:types (u64))])
    (loop ([i : u64 0]) #:invariant (<= i max-len)
      (when (and (< i max-len) (not (tape-is-overrun? t)) (not (tape-is-discarded? t)))
        (let* ([sp   (prop-span-begin! t)]
               [more (prop-draw! t 7)])
          (when (!= more 0)
            (let ([v (prop-draw! t max-val)])
              (prop-span-end! t sp)
              (vec-push! out v)
              (recur (+ i 1)))))))
    out))

;; ============================================================================
;; 4. Effect-Based Wrapper (Zero Racket, Native `define-syntax-rule`)
;; ============================================================================

(define-effect (PropDraw [max : u64]) -> u64 #:call)
(define-effect PropDiscard #:abort)

(define-syntax-rule (with-prop-tape tape body0 body ...)
  (handle (begin body0 body ...)
    [(PropDraw max) (prop-draw! tape max)]
    [(PropDiscard)  (begin (prop-assume! tape #f) #t)]))
