// Example programs for the live checker on ./bedrock.html. Each one is checked by
// tests/wasm/bedrock-site-test.mjs: `expect` is text the compiler's refusal must
// contain, and applying `fix` ([from, to]) must make the program pass.

export const EXAMPLES = [
  {
    id: "overflow",
    label: "overflow",
    expect: "refuted",
    fix: [
      "#:requires (<= (+ off 2) n)",
      "#:requires (and (>= n 2) (<= off (- n 2)))",
    ],
    source: `#lang bedrock

;; Read a little-endian u16 at \`off\`. The precondition looks right, and is wrong:
;; \`(+ off 2)\` can wrap around 2^64. The hint says what to write instead.
(define-fn (u16-at [buf : (Ref (Slice u8 n))] [n : u64] [off : u64]) -> u16
  #:requires (<= (+ off 2) n)
  (let* ([lo (zext u16 (slice-ref buf off))]
         [hi (zext u16 (slice-ref buf (+ off 1)))])
    (bitor lo (shl hi 8))))

;; C: int64_t lib_first_u16(const uint8_t *buf, uint64_t n);
(export-c (lib_first_u16 [buf : (Ref (Slice u8 n))] [n : u64]) -> i64
  (if (>= n 2) (zext i64 (u16-at buf n 0)) -1))

(define-test reads-little-endian
  (let ([bytes : (Array u8 4) (array-make 0 #x34 #x12 0)])
    (let-view ([s (array-slice bytes)])
      (= (u16-at s 4 1) #x1234))))
`,
  },
  {
    id: "bounds",
    label: "bounds",
    source: `#lang bedrock

;; Every slice-ref below is proved in bounds, so none is checked at run time.
(define-fn (sum [buf : (Ref (Slice u8 n))] [n : u64]) -> u64
  (loop ([i : u64 0] [acc : u64 0]) #:invariant (<= i n)
    (if (< i n)
        (recur (+ i 1) (+ acc (zext u64 (slice-ref buf i))))
        acc)))

;; C: uint64_t lib_sum(const uint8_t *buf, uint64_t len);
(export-c (lib_sum [buf : (Ref (Slice u8 len))] [len : u64]) -> u64
  (sum buf len))

(define-test sum-of-five-bytes
  (let ([bytes : (Array u8 5) (array-make 1 2 3 4 250)])
    (let-view ([s (array-slice bytes)])
      (= (sum s 5) 260))))
`,
  },
  {
    id: "ownership",
    label: "ownership",
    expect: "use after move",
    fix: [
      "(let ([t (total v)])\n      (+ t (vec-len v)))))",
      "(let ([t (vec-len v)])\n      (+ t (total v)))))",
    ],
    source: `#lang bedrock

(require bedrock/std/vec)

;; Passing \`v\` by value moves it: \`total\` owns the vector and frees it on return.
(define-fn (total [v : (Vec u64)]) -> u64
  (let-view ([(s n) (vec-slice v)])
    (loop ([i : u64 0] [acc : u64 0]) #:invariant (<= i n)
      (if (< i n) (recur (+ i 1) (+ acc (slice-ref s i))) acc))))

(define-fn (sum-plus-length) -> u64
  (let ([v (vec-new #:types (u64))])
    (vec-push! v 40)
    (vec-push! v 2)
    (let ([t (total v)])
      (+ t (vec-len v)))))   ; refused: \`v\` is gone

(export-c (lib_demo) -> u64
  (sum-plus-length))

(define-test sums-and-counts
  (= (sum-plus-length) 44))
`,
  },
  {
    id: "borrows",
    label: "borrows",
    expect: "borrow",
    fix: [
      "  (let-else ([(Some first) (vec-get v 0)]) (return 0))\n  (vec-push! v 99)          ; refused: `first` still borrows `v`\n  (deref first))",
      "  (let ([x (let-else ([(Some first) (vec-get v 0)]) (return 0)\n             (deref first))])\n    (vec-push! v 99)\n    x))",
    ],
    source: `#lang bedrock

(require bedrock/std/vec
         bedrock/std/option)

;; \`vec-get\` returns \`(Option (Ref u64))\` tied to \`v\` via \`#:from\`.
;; Mutating \`v\` while that borrow is still live is refused at build time.
(define-fn (bump-from-first [v : (Mut (Vec u64))]) -> u64
  (let-else ([(Some first) (vec-get v 0)]) (return 0))
  (vec-push! v 99)          ; refused: \`first\` still borrows \`v\`
  (deref first))

(export-c (lib_bump_demo) -> u64
  (let ([v (vec-new #:types (u64))])
    (vec-push! v 42)
    (bump-from-first v)))

(define-test returns-first-after-push
  (let ([v (vec-new #:types (u64))])
    (vec-push! v 42)
    (and (= (bump-from-first v) 42) (= (vec-len v) 2))))
`,
  },
  {
    id: "linear",
    label: "linear",
    expect: "linear",
    fix: [
      "        0)))                 ; refused: `tx` is linear and was not consumed",
      "        (tx-abort tx))))",
    ],
    source: `#lang bedrock

;; A linear struct cannot be silently dropped: every path must consume it.
(define-struct Tx #:linear [id : u64] [amount : u64])

(define-fn (tx-commit [tx : Tx]) -> u64
  (destruct-struct (Tx id amount) tx
    (+ id amount)))

(define-fn (tx-abort [tx : Tx]) -> u64
  (destruct-struct (Tx _id _amount) tx 0))

(define-fn (run-tx [ok : bool]) -> u64
  (let ([tx (Tx 1 41)])
    (if ok
        (tx-commit tx)
        0)))                 ; refused: \`tx\` is linear and was not consumed

(export-c (lib_run_tx [ok : bool]) -> u64
  (run-tx ok))

(define-test commits-or-aborts #:max-allocs 0
  (and (= (run-tx #t) 42) (= (run-tx #f) 0)))
`,
  },
  {
    id: "effects",
    label: "effects",
    source: `#lang bedrock

;; An abort effect carries a payload and compiles to a plain branch.
(define-effect (BadDigit [at : u64]) #:abort)

(define-fn (parse-u32 [s : (Ref (Slice u8 n))] [n : u64]) -> u64
  #:effects (BadDigit)
  #:requires (<= n 9)
  (loop ([i : u64 0] [acc : u64 0]) #:invariant (<= i n)
    (if (< i n)
        (let ([c (slice-ref s i)])
          (unless (and (>= c 48) (<= c 57))
            (perform BadDigit i))
          (recur (+ i 1) (+ (* acc 10) (zext u64 (- c 48)))))
        acc)))

;; Exports may not perform effects, so the abort has to be handled here.
;; Returns the number, or -1 - position of the first bad byte.
(export-c (lib_parse [s : (Ref (Slice u8 n))] [n : u64]) -> i64
  (if (<= n 9)
      (handle (sext i64 (parse-u32 s n))
        [(BadDigit at) (- -1 (sext i64 at))])
      -100))

(define-test parses-and-reports-position
  (let ([good : (Array u8 3) (array-make 52 50 48)]
        [bad : (Array u8 3) (array-make 52 120 48)])
    (let-view ([g (array-slice good)] [b (array-slice bad)])
      (and (= (handle (parse-u32 g 3) [(BadDigit at) 0]) 420)
           (= (handle (parse-u32 b 3) [(BadDigit at) at]) 1)))))
`,
  },
  {
    id: "sys-effects",
    label: "sys effects",
    source: `#lang bedrock

(require bedrock/std/sys
         bedrock/std/os)

;; Writes the note and returns when it was saved.
(define-fn (save-note [path : (Ref (Slice u8 plen))] [plen : u64]
                      [body : (Ref (Slice u8 blen))] [blen : u64]) -> u64
  #:effects (ClockNanos FsWriteAtomic IoError)
  (let ([ts (perform ClockNanos)])
    (fs-write-atomic! path plen body blen)
    ts))

;; C export: wires sys effects to #:taint OS capabilities (OsFs, OsClock).
(export-c (lib_save_note [path : (Ref (Slice u8 plen))] [plen : u64]
                         [body : (Ref (Slice u8 blen))] [blen : u64]) -> i64
  (handle (with-os (#:fs #:clock) (sext i64 (save-note path plen body blen)))
    [(IoError) -1]))

;; Test swaps in deterministic in-memory handlers (no OS calls).
(define-test saves-a-note
  (with-sys ([#:mem-file] [#:clock-nanos 0])
    (let-view ([(p plen) (slice-lit "/a.txt")] [(b blen) (slice-lit "hi")])
      (handle (= (save-note p plen b blen) 0) [(IoError) #f]))))
`,
  },
  {
    id: "threads",
    label: "scoped threads",
    expect: "does not outlive scope",
    fix: [
      "  (let ([base : u64 x])\n    (os-thread-scope\n      (lambda ([sc : (Mut OsScope)])\n        (let ([inner : u64 y])\n          (match (os-scope-fork! sc (lambda () (combine base inner))) ; refused: `inner` is inside `sc`\n            [(Ok task) (match (os-task-join task) [(Ok v) v] [(Err _e) 0])]\n            [(Err _e) 0]))))))",
      "  (let ([base : u64 x]\n        [inner : u64 y])\n    (os-thread-scope\n      (lambda ([sc : (Mut OsScope)])\n        (match (os-scope-fork! sc (lambda () (combine base inner)))\n          [(Ok task) (match (os-task-join task) [(Ok v) v] [(Err _e) 0])]\n          [(Err _e) 0])))))",
    ],
    source: `#lang bedrock

(require bedrock/std/os
         bedrock/std/result)

(define-fn (combine [a : u64] [b : u64]) -> u64
  (+ a b))

;; \`os-scope-fork!\` pins closures with \`#:scoped-to\` so worker threads may
;; borrow data that outlives the scope, but cannot capture inner locals.
;; The returned \`ScopedTask\` is \`#:linear\` and must be joined or detached.
(define-fn (fork-sum [x : u64] [y : u64]) -> u64
  #:effects (OsThread)
  (let ([base : u64 x])
    (os-thread-scope
      (lambda ([sc : (Mut OsScope)])
        (let ([inner : u64 y])
          (match (os-scope-fork! sc (lambda () (combine base inner))) ; refused: \`inner\` is inside \`sc\`
            [(Ok task) (match (os-task-join task) [(Ok v) v] [(Err _e) 0])]
            [(Err _e) 0]))))))

(export-c (lib_fork_sum [x : u64] [y : u64]) -> u64
  (fork-sum x y))

(define-test combines-values
  (= (combine 20 22) 42))
`,
  },
  {
    id: "dst",
    label: "dst",
    expect: "deterministic DST test",
    fix: [
      "         [out (with-os (#:clock) (kv-step v))])       ; refused: OsClock taint inside define-dst",
      "         [out (with-sys ([#:clock-nanos (prop-u64 t)]) (kv-step v))])",
    ],
    source: `#lang bedrock

(require bedrock/std/prop
         bedrock/std/dst
         bedrock/std/oracle
         bedrock/std/sys
         bedrock/std/os)

(define-fn (kv-step [v : i64]) -> i64
  #:effects (ClockNanos)
  (+ v (sext i64 (bitand (perform ClockNanos) 0))))

;; C export wires the real OS clock (\`OsClock\` #:taint).
(export-c (lib_kv_step [v : i64]) -> i64
  (with-os (#:clock) (kv-step v)))

;; \`define-dst\` statically rejects \`#:taint\` OS effects and impure FFI so
;; simulations stay reproducible. Swap \`with-os\` for \`with-sys\` to run
;; 100 deterministic trials checked by the Wing-Gong linearizability oracle.
(define-dst (kv-linearizable [t : (Mut Tape)])
  (let* ([v   (sext i64 (prop-range-u64 t 1 100))]
         [out (with-os (#:clock) (kv-step v))])       ; refused: OsClock taint inside define-dst
    (var ([hist : LinHistory (lin-history-new)])
      (lin-record-write! hist 0 1 v 1 2)
      (lin-record-read!  hist 1 1 #t out 3 4)
      (let ([res (lin-check-kv hist 1000)])
        (let-view ([(nm nlen) (slice-lit "kv-is-linearizable")])
          (dst-always! (= (field res status) LIN_OK) nm nlen))))))
`,
  },
  {
    id: "hashmap",
    label: "hash map",
    source: `#lang bedrock

(require bedrock/std/hashmap)

;; Generic code and closures are specialized per call, so nothing is indirect.
;; \`seen\` and everything it owns are freed on the way out.
(define-fn (count-distinct [xs : (Ref (Slice u64 n))] [n : u64]) -> u64
  (let ([seen (hashmap-new #:types (u64 u8))])
    (for-index ([i n])
      (ignore (hashmap-insert! seen (slice-ref xs i) 1 hash-u64 eq-u64)))
    (hashmap-len seen)))

(export-c (lib_count_distinct [xs : (Ref (Slice u64 n))] [n : u64]) -> u64
  (count-distinct xs n))

(define-test counts-distinct
  (let ([xs : (Array u64 6) (array-make 7 7 9 1 9 7)])
    (let-view ([s (array-slice xs)])
      (= (count-distinct s 6) 3))))
`,
  },
  {
    id: "simd",
    label: "simd",
    source: `#lang bedrock

;; Find a byte, 16 at a time. The solver knows \`(ctz m)\` is below the lane count,
;; and that the vector load stays inside the slice.
(define-fn (find-byte [buf : (Ref (Slice u8 n))] [n : u64] [needle : u8]) -> i64
  (let ([vn (simd-splat (Simd u8 16) needle)])
    (loop ([pos : u64 0]) #:invariant (<= pos n)
      (if (and (>= n 16) (<= pos (- n 16)))
          (let ([m (simd-movemask (simd-eq (simd-load (Simd u8 16) buf pos) vn))])
            (if (!= m 0)
                (sext i64 (+ pos (ctz m)))
                (recur (+ pos 16))))
          (loop ([i : u64 pos]) #:invariant (<= i n)     ; scalar tail
            (if (< i n)
                (if (= (slice-ref buf i) needle) (sext i64 i) (recur (+ i 1)))
                -1))))))

(export-c (lib_find_byte [buf : (Ref (Slice u8 n))] [n : u64] [needle : u8]) -> i64
  (find-byte buf n needle))

(define-test finds-in-block-and-tail
  (var [bytes : (Array u8 20) (array-repeat 0 20)])
  (array-set! bytes 5 9)
  (array-set! bytes 18 7)
  (let ([b bytes])
    (let-view ([s (array-slice b)])
      (and (= (find-byte s 20 9) 5) (= (find-byte s 20 7) 18) (= (find-byte s 20 3) -1)))))
`,
  },
];
