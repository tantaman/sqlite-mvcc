#lang bedrock

;; Pure-Bedrock Deterministic Simulation Testing (DST) Oracles (`bedrock/std/oracle`).
;;
;; 100% safe `#lang bedrock`:
;;   - ZERO `bedrock/unsafe`
;;   - ZERO `import-c`
;;   - ZERO `#:send` trust markers
;;   - ZERO Racket `(for-syntax ...)`
;;   - 100% freestanding and WebAssembly-compatible
;;   - Z3-verified bounds and shift safety on every operation
;;
;; Provides two exact concurrent-history consistency checkers:
;;   1. Wing-Gong Linearizability Checker (`LinHistory` / `lin-check-kv`):
;;      Key-partitioned (by Herlihy-Wing locality) iterative DFS with Lowe-style
;;      dead-end memoization, supporting `READ`, `WRITE`, `CAS`, `DELETE`,
;;      same-client + real-time precedence, and crash-indeterminate operations.
;;   2. Strict Serializability / MVCC History Checker (`SerHistory` /
;;      `ser-check-strict` / `ser-check-strict-final`):
;;      Multi-key transactional history verifier with coordinate-compressed DB
;;      state, undo-logged iterative DFS, incremental 128-bit Zobrist dead-end
;;      memoization, read-your-own-write validation, and optional final-state check.

(require bedrock/std/vec
         bedrock/std/hashmap
         bedrock/std/option)

(provide
 ;; Wing-Gong Linearizability constants
 LIN_OP_READ
 LIN_OP_WRITE
 LIN_OP_CAS
 LIN_OP_DELETE
 LIN_OK
 LIN_VIOLATION
 LIN_MALFORMED
 LIN_BUDGET_EXCEEDED

 ;; Wing-Gong Linearizability types & API
 LinOp
 LinResult
 LinHistory
 lin-history-new
 lin-history-with-default
 lin-history-len
 lin-history-clear!
 lin-record-read!
 lin-record-write!
 lin-record-cas!
 lin-record-delete!
 lin-record-indeterminate!
 lin-check-kv

 ;; Strict Serializability / MVCC constants
 SER_OK
 SER_VIOLATION
 SER_RYW_VIOLATION
 SER_MALFORMED
 SER_BUDGET_EXCEEDED

 ;; Strict Serializability / MVCC types & API
 SerKv
 SerTx
 SerResult
 SerHistory
 ser-history-new
 ser-set-initial!
 ser-tx-begin!
 ser-tx-read!
 ser-tx-write!
 ser-tx-commit!
 ser-tx-abort!
 ser-check-strict
 ser-check-strict-final)

;; ============================================================================
;; 0. Shared Hashing Helpers (Deterministic SplitMix64 & 128-bit Zobrist)
;; ============================================================================

(define-fn (mix64 [x : u64]) -> u64
  #:inline always
  (let* ([a (bitxor x (shr x 30))]
         [b (* a #xBF58476D1CE4E5B9)]
         [c (bitxor b (shr b 27))]
         [d (* c #x94D049BB133111EB)])
    (bitxor d (shr d 31))))

(define-fn (zobrist-idx-h1 [idx : u64]) -> u64
  #:inline always
  (mix64 (* (+ idx 1) #x9E3779B97F4A7C15)))

(define-fn (zobrist-idx-h2 [idx : u64]) -> u64
  #:inline always
  (mix64 (* (+ idx 1) #x517CC1B727220A95)))

(define-fn (zobrist-kv-h1 [kidx : u64] [val : i64]) -> u64
  #:inline always
  (mix64 (bitxor (* (+ kidx 1) #x9E3779B97F4A7C15)
                 (zext u64 val))))

(define-fn (zobrist-kv-h2 [kidx : u64] [val : i64]) -> u64
  #:inline always
  (mix64 (bitxor (* (+ kidx 1) #xD1B54A32D192ED03)
                 (rotr (zext u64 val) 29))))

;; ============================================================================
;; 1. Wing-Gong Linearizability Checker (`LinHistory`)
;; ============================================================================

(define-const LIN_OP_READ   : u32 0)
(define-const LIN_OP_WRITE  : u32 1)
(define-const LIN_OP_CAS    : u32 2)
(define-const LIN_OP_DELETE : u32 3)

(define-const LIN_OK              : i32 0)
(define-const LIN_VIOLATION       : i32 1)
(define-const LIN_MALFORMED       : i32 2)
(define-const LIN_BUDGET_EXCEEDED : i32 3)

(define-struct LinOp #:layout c
  [client         : u64]
  [kind           : u32]
  [key            : i64]
  [arg1           : i64]
  [arg2           : i64]
  [ret-val        : i64]
  [ret-ok?        : bool]
  [invoke-t       : u64]
  [return-t       : u64]
  [indeterminate? : bool])

(define-struct LinResult #:layout c
  [status       : i32]
  [steps        : u64]
  [keys-checked : u64]
  [ops-checked  : u64]
  [failed-key   : i64])

(define-struct LinHistory #:layout c
  [ops              : (Vec LinOp)]
  [default-present? : bool]
  [default-val      : i64])

;; Internal per-key helper structs
(define-struct IndexedLinOp #:layout c
  [op       : LinOp]
  [orig-idx : u64])

(define-struct LinKeyGroup #:layout c
  [key : i64]
  [ops : (Vec IndexedLinOp)])

(define-struct LinStep #:layout c
  [ok?           : bool]
  [next-present? : bool]
  [next-val      : i64])

(define-struct LinSingleRes #:layout c
  [status : i32]
  [steps  : u64])

(define-struct LinStateKey #:layout c
  [rem     : u64]
  [val     : i64]
  [present : u8])

(define-struct LinStateKey128 #:layout c
  [h1      : u64]
  [h2      : u64]
  [val     : i64]
  [present : u8])

(define-struct LinFrame64 #:layout c
  [rem      : u64]
  [val      : i64]
  [present? : bool]
  [next-idx : u64])

(define-struct LinPick64 #:layout c
  [found?    : bool]
  [picked-i  : u64]
  [next-rem  : u64]
  [next-val  : i64]
  [next-pres : bool])

(define-struct LinFrameAny #:layout c
  [chosen-op : u64]
  [val       : i64]
  [present?  : bool]
  [rem-h1    : u64]
  [rem-h2    : u64]
  [rem-comp  : u64]
  [next-idx  : u64])

(define-struct LinPickAny #:layout c
  [found?    : bool]
  [picked-i  : u64]
  [next-val  : i64]
  [next-pres : bool]
  [next-h1   : u64]
  [next-h2   : u64]
  [next-comp : u64])

(define-fn (hash-lin-key [k : (Ref LinStateKey)]) -> u64
  #:inline always
  (let* ([h0 (mix64 (field k rem))]
         [h1 (mix64 (bitxor h0 (zext u64 (field k val))))])
    (mix64 (bitxor h1 (zext u64 (field k present))))))

(define-fn (eq-lin-key [a : (Ref LinStateKey)] [b : (Ref LinStateKey)]) -> bool
  #:inline always
  (and (= (field a rem) (field b rem))
       (= (field a val) (field b val))
       (= (field a present) (field b present))))

(define-fn (hash-lin-key128 [k : (Ref LinStateKey128)]) -> u64
  #:inline always
  (let* ([h0 (mix64 (bitxor (field k h1) (rotr (field k h2) 17)))]
         [h1 (mix64 (bitxor h0 (zext u64 (field k val))))])
    (mix64 (bitxor h1 (zext u64 (field k present))))))

(define-fn (eq-lin-key128 [a : (Ref LinStateKey128)] [b : (Ref LinStateKey128)]) -> bool
  #:inline always
  (and (= (field a h1) (field b h1))
       (= (field a h2) (field b h2))
       (= (field a val) (field b val))
       (= (field a present) (field b present))))

(define-fn (lin-op-clone [op : (Ref LinOp)]) -> LinOp
  #:inline always
  (LinOp (field op client)
         (field op kind)
         (field op key)
         (field op arg1)
         (field op arg2)
         (field op ret-val)
         (field op ret-ok?)
         (field op invoke-t)
         (field op return-t)
         (field op indeterminate?)))

;; Construct an empty `LinHistory` where keys are initially absent.
(define-fn (lin-history-new) -> LinHistory
  (LinHistory (vec-new #:types (LinOp)) #f 0))

;; Construct an empty `LinHistory` where every key is initially present with `val`.
(define-fn (lin-history-with-default [val : i64]) -> LinHistory
  (LinHistory (vec-new #:types (LinOp)) #t val))

(define-fn (lin-history-len [h : (Ref LinHistory)]) -> u64
  (let-view ([ops (field h ops)])
    (vec-len ops)))

(define-fn (lin-history-clear! [h : (Mut LinHistory)]) -> Unit
  (let-view #:mut ([ops (field h ops)])
    (vec-clear! ops)))

(define-fn (lin-record-read! [h : (Mut LinHistory)]
                             [client : u64]
                             [key : i64]
                             [found? : bool]
                             [val : i64]
                             [invoke-t : u64]
                             [return-t : u64]) -> Unit
  (let-view #:mut ([ops (field h ops)])
    (vec-push! ops (LinOp client LIN_OP_READ key 0 0 val found? invoke-t return-t #f))))

(define-fn (lin-record-write! [h : (Mut LinHistory)]
                              [client : u64]
                              [key : i64]
                              [val : i64]
                              [invoke-t : u64]
                              [return-t : u64]) -> Unit
  (let-view #:mut ([ops (field h ops)])
    (vec-push! ops (LinOp client LIN_OP_WRITE key val 0 0 #t invoke-t return-t #f))))

(define-fn (lin-record-cas! [h : (Mut LinHistory)]
                            [client : u64]
                            [key : i64]
                            [expected : i64]
                            [desired : i64]
                            [swapped? : bool]
                            [invoke-t : u64]
                            [return-t : u64]) -> Unit
  (let-view #:mut ([ops (field h ops)])
    (vec-push! ops (LinOp client LIN_OP_CAS key expected desired 0 swapped? invoke-t return-t #f))))

(define-fn (lin-record-delete! [h : (Mut LinHistory)]
                               [client : u64]
                               [key : i64]
                               [invoke-t : u64]
                               [return-t : u64]) -> Unit
  (let-view #:mut ([ops (field h ops)])
    (vec-push! ops (LinOp client LIN_OP_DELETE key 0 0 0 #t invoke-t return-t #f))))

(define-fn (lin-record-indeterminate! [h : (Mut LinHistory)]
                                      [client : u64]
                                      [kind : u32]
                                      [key : i64]
                                      [arg1 : i64]
                                      [arg2 : i64]
                                      [invoke-t : u64]) -> Unit
  (let-view #:mut ([ops (field h ops)])
    (vec-push! ops (LinOp client kind key arg1 arg2 0 #f invoke-t #xFFFFFFFFFFFFFFFF #t))))

;; Strict real-time + same-client precedence check: does `a` strictly precede `b`?
;; Along every precedence edge `a -> b`, `(invoke-t, orig-idx)` strictly increases,
;; guaranteeing an acyclic precedence DAG on every well-formed history.
(define-fn (lin-op-precedes? [a : (Ref IndexedLinOp)] [b : (Ref IndexedLinOp)]) -> bool
  #:inline always
  (let-view ([oa (field a op)]
             [ob (field b op)])
    (if (field oa indeterminate?)
        #f
        (let ([aret (field oa return-t)]
              [binv (field ob invoke-t)])
          (if (< aret binv)
              #t
              (if (and (= (field oa client) (field ob client))
                       (<= aret binv))
                  (let ([ainv (field oa invoke-t)])
                    (or (< ainv binv)
                        (and (= ainv binv)
                             (< (field a orig-idx) (field b orig-idx)))))
                  #f))))))

;; Sort order for single-key ops: completed before indeterminate, then by
;; `(return-t asc, invoke-t asc, orig-idx asc)`.
(define-fn (lin-indexed-op-lt? [a : (Ref IndexedLinOp)] [b : (Ref IndexedLinOp)]) -> bool
  #:inline always
  (let-view ([oa (field a op)]
             [ob (field b op)])
    (let ([ai (field oa indeterminate?)]
          [bi (field ob indeterminate?)])
      (cond
        [(and (not ai) bi) #t]
        [(and ai (not bi)) #f]
        [(< (field oa return-t) (field ob return-t)) #t]
        [(> (field oa return-t) (field ob return-t)) #f]
        [(< (field oa invoke-t) (field ob invoke-t)) #t]
        [(> (field oa invoke-t) (field ob invoke-t)) #f]
        [else (< (field a orig-idx) (field b orig-idx))]))))

(define-fn (lin-ops-lt-at? [v : (Ref (Vec IndexedLinOp))] [i : u64] [j : u64]) -> bool
  #:inline always
  (let-view ([(s n) (vec-slice v)])
    (if (and (< i n) (< j n))
        (let-view ([a (slice-at s i)]
                   [b (slice-at s j)])
          (lin-indexed-op-lt? a b))
        #f)))

;; Iterative in-place heapsort for `(Vec IndexedLinOp)` (O(k log k), O(1) extra space).
(define-fn (lin-sift-down! [v : (Mut (Vec IndexedLinOp))] [start : u64] [end : u64]) -> Unit
  (let ([half (shr end 1)])
    (loop ([root : u64 start])
      (when (< root half)
        (let* ([left  (+ (* root 2) 1)]
               [right (+ left 1)]
               [child (if (and (< right end) (lin-ops-lt-at? v left right))
                          right
                          left)])
          (when (lin-ops-lt-at? v root child)
            (let ([_ok (vec-swap! v root child)])
              (void))
            (recur child)))))))

(define-fn (lin-sort-ops! [v : (Mut (Vec IndexedLinOp))]) -> Unit
  (let ([n (vec-len v)])
    (when (> n 1)
      (loop ([i : u64 (shr n 1)]) #:invariant (<= i n)
        (when (> i 0)
          (let ([p (-! i 1)])
            (lin-sift-down! v p n)
            (recur p))))
      (loop ([end : u64 n]) #:invariant (<= end n)
        (when (> end 1)
          (let ([last (-! end 1)])
            (let ([_ok (vec-swap! v 0 last)])
              (void))
            (lin-sift-down! v 0 last)
            (recur last)))))))

;; Evaluate a single-key KV operation on `(present?, cur-val)`.
;; For indeterminate operations, only transitions that actually mutate the key state
;; are expanded (no-op indeterminate transitions are losslessly skipped while keeping
;; the operation available in `remaining` for later states).
(define-fn (lin-apply-op [op : (Ref LinOp)] [present? : bool] [cur-val : i64]) -> LinStep
  #:inline always
  (let ([kind  (field op kind)]
        [indet (field op indeterminate?)])
    (cond
      [(= kind LIN_OP_READ)
       (if indet
           (LinStep #f present? cur-val)
           (if (field op ret-ok?)
               (LinStep (and present? (= cur-val (field op ret-val))) present? cur-val)
               (LinStep (not present?) present? cur-val)))]
      [(= kind LIN_OP_WRITE)
       (let ([nv (field op arg1)])
         (if indet
             (LinStep (or (not present?) (!= cur-val nv)) #t nv)
             (LinStep #t #t nv)))]
      [(= kind LIN_OP_CAS)
       (let* ([exp      (field op arg1)]
              [des      (field op arg2)]
              [can-swap (and present? (= cur-val exp))])
         (if indet
             (if (and can-swap (!= cur-val des))
                 (LinStep #t #t des)
                 (LinStep #f present? cur-val))
             (if (= can-swap (field op ret-ok?))
                 (if can-swap
                     (LinStep #t #t des)
                     (LinStep #t present? cur-val))
                 (LinStep #f present? cur-val))))]
      [(= kind LIN_OP_DELETE)
       (if indet
           (LinStep present? #f 0)
           (LinStep #t #f 0))]
      [else
       (LinStep #f present? cur-val)])))

;; Precompute per-op predecessor bitmasks and return the completed-ops bitmask.
(define-fn (lin-build-preds-64! [ops : (Ref (Vec IndexedLinOp))]
                                [k : u64]
                                [pred-masks : (Mut (Vec u64))]) -> u64
  (var ([completed-mask : u64 0])
    (let-view ([(os on) (vec-slice ops)])
      (let ([lim (min k on)])
        (for-index ([i lim])
          (when (< i 64)
            (let-view ([iop-i (slice-at os i)])
              (let-view ([op-i (field iop-i op)])
                (unless (field op-i indeterminate?)
                  (set! completed-mask (bitor completed-mask (shl (zext u64 1) i)))))
              (var ([pm : u64 0])
                (for-index ([j lim])
                  (when (and (!= i j) (< j 64))
                    (let-view ([iop-j (slice-at os j)])
                      (when (lin-op-precedes? iop-j iop-i)
                        (set! pm (bitor pm (shl (zext u64 1) j)))))))
                (vec-push! pred-masks pm)))))))
    completed-mask))

;; Find the next unvisited eligible transition from `(f-rem, f-pres, f-val)` at `>= f-idx`.
(define-fn (lin-find-next-64 [ops : (Ref (Vec IndexedLinOp))]
                             [pred-masks : (Ref (Vec u64))]
                             [failed : (Ref (HashMap LinStateKey bool))]
                             [k : u64]
                             [f-rem : u64]
                             [f-val : i64]
                             [f-pres : bool]
                             [f-idx : u64]) -> LinPick64
  (let-view ([(os on) (vec-slice ops)]
             [(ps pn) (vec-slice pred-masks)])
    (let* ([lim   (min (min k on) pn)]
           [start (if (<= f-idx lim) f-idx lim)])
      (loop ([i : u64 start]) #:invariant (<= i lim)
        (if (and (< i lim) (< i 64))
            (let ([bit (shl (zext u64 1) i)])
              (if (and (!= (bitand f-rem bit) 0)
                       (= (bitand f-rem (slice-ref ps i)) 0))
                  (let ([step (let-view ([iop (slice-at os i)])
                                (let-view ([op (field iop op)])
                                  (lin-apply-op op f-pres f-val)))])
                    (if (field step ok?)
                        (let* ([nrem  (bitxor f-rem bit)]
                               [npres (field step next-present?)]
                               [nval  (field step next-val)]
                               [mkey  (LinStateKey nrem nval (if npres (trunc u8 1) (trunc u8 0)))])
                          (if (not (hashmap-contains? failed mkey hash-lin-key eq-lin-key))
                              (LinPick64 #t i nrem nval npres)
                              (recur (+! i 1))))
                        (recur (+! i 1))))
                  (recur (+! i 1))))
            (LinPick64 #f 0 0 0 #f))))))

;; Fast `u64`-bitmask Wing-Gong + Lowe-memoized iterative DFS for `<= 64` ops on one key.
(define-fn (lin-check-single-key-64 [ops : (Ref (Vec IndexedLinOp))]
                                    [k : u64]
                                    [init-present? : bool]
                                    [init-val : i64]
                                    [max-steps : u64]) -> LinSingleRes
  #:requires (and (> k 0) (<= k 64))
  (var ([pred-masks : (Vec u64) (vec-with-cap #:types (u64) k)])
    (let ([completed-mask (lin-build-preds-64! ops k pred-masks)])
      (if (= completed-mask 0)
          (LinSingleRes LIN_OK 0)
          (let ([init-rem (if (= k 64)
                              #xFFFFFFFFFFFFFFFF
                              (- (shl (zext u64 1) k) 1))])
            (var ([failed : (HashMap LinStateKey bool) (hashmap-new #:types (LinStateKey bool))]
                  [stack  : (Vec LinFrame64) (vec-with-cap #:types (LinFrame64) k)]
                  [steps  : u64 0])
              (vec-push! stack (LinFrame64 init-rem init-val init-present? 0))
              (loop ()
                (let ([slen (vec-len stack)])
                  (if (= slen 0)
                      (LinSingleRes LIN_VIOLATION steps)
                      (let ([top (-! slen 1)])
                        (var ([f-rem  : u64  0]
                              [f-val  : i64  0]
                              [f-pres : bool #f]
                              [f-idx  : u64  0])
                          (let-view ([(ss sn) (vec-slice stack)])
                            (when (< top sn)
                              (let-view ([fr (slice-at ss top)])
                                (set! f-rem  (field fr rem))
                                (set! f-val  (field fr val))
                                (set! f-pres (field fr present?))
                                (set! f-idx  (field fr next-idx)))))
                          (let ([pick (lin-find-next-64 ops pred-masks failed k f-rem f-val f-pres f-idx)])
                            (if (field pick found?)
                                (if (>= steps max-steps)
                                    (LinSingleRes LIN_BUDGET_EXCEEDED steps)
                                    (begin
                                      (set! steps (+ steps 1))
                                      (let-view ([(ms mn) (vec-mut-slice stack)])
                                        (when (< top mn)
                                          (let-view #:mut ([fr (slice-at ms top)])
                                            (set-field! fr next-idx (+ (field pick picked-i) 1)))))
                                      (if (= (bitand (field pick next-rem) completed-mask) 0)
                                          (LinSingleRes LIN_OK steps)
                                          (begin
                                            (vec-push! stack (LinFrame64 (field pick next-rem)
                                                                         (field pick next-val)
                                                                         (field pick next-pres)
                                                                         0))
                                            (recur)))))
                                (begin
                                  (let ([_ins (hashmap-insert! failed
                                                               (LinStateKey f-rem f-val (if f-pres (trunc u8 1) (trunc u8 0)))
                                                               #t
                                                               hash-lin-key
                                                               eq-lin-key)])
                                    (void))
                                  (let ([_pop (vec-pop! stack)])
                                    (void))
                                  (recur)))))))))))))))

;; Minimum `return-t` across remaining completed ops (ops sorted with completed prefix ascending).
(define-fn (lin-min-rem-ret [ops : (Ref (Vec IndexedLinOp))]
                            [used : (Ref (Vec u8))]
                            [k : u64]) -> u64
  (let-view ([(os on) (vec-slice ops)]
             [(us un) (vec-slice used)])
    (let ([lim (min (min k on) un)])
      (loop ([j : u64 0]) #:invariant (<= j lim)
        (if (< j lim)
            (let-view ([iop (slice-at os j)])
              (let-view ([op (field iop op)])
                (if (field op indeterminate?)
                    #xFFFFFFFFFFFFFFFF
                    (if (= (slice-ref us j) 0)
                        (field op return-t)
                        (recur (+! j 1))))))
            #xFFFFFFFFFFFFFFFF)))))

;; Check whether op `i` is blocked by an earlier remaining same-client completed op `j`.
(define-fn (lin-is-blocked-any? [ops : (Ref (Vec IndexedLinOp))]
                                [used : (Ref (Vec u8))]
                                [k : u64]
                                [i : u64]
                                [i-inv : u64]
                                [min-rem-ret : u64]) -> bool
  (if (< min-rem-ret i-inv)
      #t
      (if (< i-inv min-rem-ret)
          #f
          (let-view ([(os on) (vec-slice ops)]
                     [(us un) (vec-slice used)])
            (let ([lim (min (min k on) un)])
              (if (>= i lim)
                  #t
                  (loop ([j : u64 0]) #:invariant (<= j lim)
                    (if (< j lim)
                        (let-view ([iop-j (slice-at os j)])
                          (let-view ([op-j (field iop-j op)])
                            (if (or (field op-j indeterminate?)
                                    (> (field op-j return-t) i-inv))
                                #f
                                (if (and (!= j i)
                                         (= (slice-ref us j) 0)
                                         (let-view ([iop-i (slice-at os i)])
                                           (lin-op-precedes? iop-j iop-i)))
                                    #t
                                    (recur (+! j 1))))))
                        #f))))))))

;; Find next unvisited eligible transition in arbitrary-size single-key search.
(define-fn (lin-find-next-any [ops : (Ref (Vec IndexedLinOp))]
                              [used : (Ref (Vec u8))]
                              [failed : (Ref (HashMap LinStateKey128 bool))]
                              [k : u64]
                              [min-rem-ret : u64]
                              [f-val : i64]
                              [f-pres : bool]
                              [f-h1 : u64]
                              [f-h2 : u64]
                              [f-comp : u64]
                              [f-idx : u64]) -> LinPickAny
  (let-view ([(os on) (vec-slice ops)]
             [(us un) (vec-slice used)])
    (let* ([lim   (min (min k on) un)]
           [start (if (<= f-idx lim) f-idx lim)])
      (loop ([i : u64 start]) #:invariant (<= i lim)
        (if (< i lim)
            (if (!= (slice-ref us i) 0)
                (recur (+! i 1))
                (let ([i-inv (let-view ([iop (slice-at os i)])
                               (let-view ([op (field iop op)])
                                 (field op invoke-t)))])
                  (if (lin-is-blocked-any? ops used k i i-inv min-rem-ret)
                      (recur (+! i 1))
                      (let ([step (let-view ([iop (slice-at os i)])
                                    (let-view ([op (field iop op)])
                                      (lin-apply-op op f-pres f-val)))]
                            [is-indet (let-view ([iop (slice-at os i)])
                                        (let-view ([op (field iop op)])
                                          (field op indeterminate?)))])
                        (if (field step ok?)
                            (let* ([nh1   (bitxor f-h1 (zobrist-idx-h1 i))]
                                   [nh2   (bitxor f-h2 (zobrist-idx-h2 i))]
                                   [npres (field step next-present?)]
                                   [nval  (field step next-val)]
                                   [mkey  (LinStateKey128 nh1 nh2 nval (if npres (trunc u8 1) (trunc u8 0)))])
                              (if (not (hashmap-contains? failed mkey hash-lin-key128 eq-lin-key128))
                                  (LinPickAny #t i nval npres nh1 nh2
                                              (if is-indet f-comp (if (> f-comp 0) (- f-comp 1) 0)))
                                  (recur (+! i 1))))
                            (recur (+! i 1)))))))
            (LinPickAny #f 0 0 #f 0 0 0))))))

;; Arbitrary-size Wing-Gong + 128-bit Zobrist memoized iterative DFS for `> 64` ops on one key.
(define-fn (lin-check-single-key-any [ops : (Ref (Vec IndexedLinOp))]
                                     [k : u64]
                                     [init-present? : bool]
                                     [init-val : i64]
                                     [max-steps : u64]) -> LinSingleRes
  (var ([init-h1   : u64 0]
        [init-h2   : u64 0]
        [init-comp : u64 0])
    (let-view ([(os on) (vec-slice ops)])
      (let ([lim (min k on)])
        (for-index ([i lim])
          (set! init-h1 (bitxor init-h1 (zobrist-idx-h1 i)))
          (set! init-h2 (bitxor init-h2 (zobrist-idx-h2 i)))
          (let-view ([iop (slice-at os i)])
            (let-view ([op (field iop op)])
              (unless (field op indeterminate?)
                (set! init-comp (+ init-comp 1))))))))
    (if (= init-comp 0)
        (LinSingleRes LIN_OK 0)
        (var ([used   : (Vec u8) (vec-repeat-u8 k (trunc u8 0))]
              [failed : (HashMap LinStateKey128 bool) (hashmap-new #:types (LinStateKey128 bool))]
              [stack  : (Vec LinFrameAny) (vec-with-cap #:types (LinFrameAny) k)]
              [steps  : u64 0])
          (vec-push! stack (LinFrameAny #xFFFFFFFFFFFFFFFF init-val init-present? init-h1 init-h2 init-comp 0))
          (loop ()
            (let ([slen (vec-len stack)])
              (if (= slen 0)
                  (LinSingleRes LIN_VIOLATION steps)
                  (let ([top (-! slen 1)])
                    (var ([f-chosen : u64  #xFFFFFFFFFFFFFFFF]
                          [f-val    : i64  0]
                          [f-pres   : bool #f]
                          [f-h1     : u64  0]
                          [f-h2     : u64  0]
                          [f-comp   : u64  0]
                          [f-idx    : u64  0])
                      (let-view ([(ss sn) (vec-slice stack)])
                        (when (< top sn)
                          (let-view ([fr (slice-at ss top)])
                            (set! f-chosen (field fr chosen-op))
                            (set! f-val    (field fr val))
                            (set! f-pres   (field fr present?))
                            (set! f-h1     (field fr rem-h1))
                            (set! f-h2     (field fr rem-h2))
                            (set! f-comp   (field fr rem-comp))
                            (set! f-idx    (field fr next-idx)))))
                      (let* ([min-ret (lin-min-rem-ret ops used k)]
                             [pick    (lin-find-next-any ops used failed k min-ret f-val f-pres f-h1 f-h2 f-comp f-idx)])
                        (if (field pick found?)
                            (if (>= steps max-steps)
                                (LinSingleRes LIN_BUDGET_EXCEEDED steps)
                                (begin
                                  (set! steps (+ steps 1))
                                  (let-view ([(ms mn) (vec-mut-slice stack)])
                                    (when (< top mn)
                                      (let-view #:mut ([fr (slice-at ms top)])
                                        (set-field! fr next-idx (+ (field pick picked-i) 1)))))
                                  (if (= (field pick next-comp) 0)
                                      (LinSingleRes LIN_OK steps)
                                      (begin
                                        (let ([_ok (vec-set! used (field pick picked-i) (trunc u8 1))])
                                          (void))
                                        (vec-push! stack (LinFrameAny (field pick picked-i)
                                                                      (field pick next-val)
                                                                      (field pick next-pres)
                                                                      (field pick next-h1)
                                                                      (field pick next-h2)
                                                                      (field pick next-comp)
                                                                      0))
                                        (recur)))))
                            (begin
                              (let ([_ins (hashmap-insert! failed
                                                           (LinStateKey128 f-h1 f-h2 f-val (if f-pres (trunc u8 1) (trunc u8 0)))
                                                           #t
                                                           hash-lin-key128
                                                           eq-lin-key128)])
                                (void))
                              (let ([_pop (vec-pop! stack)])
                                (void))
                              (when (< f-chosen k)
                                (let ([_ok (vec-set! used f-chosen (trunc u8 0))])
                                  (void)))
                              (recur)))))))))))))

;; Check whether `h` is linearizable with respect to a sequential key-value store.
;; Exploits Herlihy-Wing locality by partitioning operations independently per key.
(define-fn (lin-check-kv [h : (Ref LinHistory)] [max-steps : u64]) -> LinResult
  (let ([total-ops (lin-history-len h)]
        [def-pres  (field h default-present?)]
        [def-val   (field h default-val)])
    ;; Pass 1: validate well-formedness across the entire history.
    (var ([bad-form? : bool #f]
          [bad-key   : i64  0])
      (let-view ([ops (field h ops)])
        (let-view ([(os on) (vec-slice ops)])
          (loop ([i : u64 0]) #:invariant (<= i on)
            (when (and (not bad-form?) (< i on))
              (let-view ([op (slice-at os i)])
                (if (or (> (field op kind) LIN_OP_DELETE)
                        (and (not (field op indeterminate?))
                             (< (field op return-t) (field op invoke-t))))
                    (begin
                      (set! bad-form? #t)
                      (set! bad-key (field op key)))
                    (recur (+! i 1))))))))
      (if bad-form?
          (LinResult LIN_MALFORMED 0 0 0 bad-key)
          (if (= total-ops 0)
              (LinResult LIN_OK 0 0 0 0)
              ;; Pass 2: partition operations by distinct key.
              (var ([key-to-grp : (HashMap i64 u64) (hashmap-new #:types (i64 u64))]
                    [groups     : (Vec LinKeyGroup) (vec-new #:types (LinKeyGroup))])
                (let-view ([ops (field h ops)])
                  (let-view ([(os on) (vec-slice ops)])
                    (for-index ([i on])
                      (let* ([copied (let-view ([op (slice-at os i)])
                                       (lin-op-clone op))]
                             [k      (field copied key)]
                             [g-opt  (match (hashmap-get key-to-grp k hash-i64 eq-i64)
                                       [(Some gr) (Some (deref gr))]
                                       [(None)    (None)])])
                        (match g-opt
                          [(Some gidx)
                           (let-view ([(gs gn) (vec-mut-slice groups)])
                             (when (< gidx gn)
                               (let-view #:mut ([grp (slice-at gs gidx)])
                                 (let-view #:mut ([gops (field grp ops)])
                                   (vec-push! gops (IndexedLinOp copied i))))))]
                          [(None)
                           (let ([gidx (vec-len groups)])
                             (let ([_ins (hashmap-insert! key-to-grp k gidx hash-i64 eq-i64)])
                               (void))
                             (var ([gops : (Vec IndexedLinOp) (vec-new #:types (IndexedLinOp))])
                               (vec-push! gops (IndexedLinOp copied i))
                               (vec-push! groups (LinKeyGroup k gops))))])))))
                ;; Pass 3: check each key independently under the shared step budget.
                (let ([num-groups (vec-len groups)])
                  (var ([total-steps  : u64 0]
                        [keys-checked : u64 0]
                        [ops-checked  : u64 0]
                        [final-status : i32 LIN_OK]
                        [failed-k     : i64 0])
                    (loop ([g : u64 0]) #:invariant (<= g num-groups)
                      (when (and (= final-status LIN_OK) (< g num-groups))
                        (let-view ([(gs gn) (vec-mut-slice groups)])
                          (when (< g gn)
                            (let-view #:mut ([grp (slice-at gs g)])
                              (let ([gkey (field grp key)])
                                (let-view #:mut ([gops (field grp ops)])
                                  (lin-sort-ops! gops)
                                  (let* ([klen   (vec-len gops)]
                                         [budget (if (>= max-steps total-steps)
                                                     (- max-steps total-steps)
                                                     0)]
                                         [res    (if (= klen 0)
                                                     (LinSingleRes LIN_OK 0)
                                                     (if (<= klen 64)
                                                         (lin-check-single-key-64 gops klen def-pres def-val budget)
                                                         (lin-check-single-key-any gops klen def-pres def-val budget)))])
                                    (set! total-steps (+ total-steps (field res steps)))
                                    (set! keys-checked (+ keys-checked 1))
                                    (set! ops-checked (+ ops-checked klen))
                                    (when (!= (field res status) LIN_OK)
                                      (set! final-status (field res status))
                                      (set! failed-k gkey))))))))
                        (recur (+! g 1))))
                    (LinResult final-status total-steps keys-checked ops-checked failed-k)))))))))

;; ============================================================================
;; 2. Strict Serializability / MVCC History Checker (`SerHistory`)
;; ============================================================================

(define-const SER_OK              : i32 0)
(define-const SER_VIOLATION       : i32 1)
(define-const SER_RYW_VIOLATION   : i32 2)
(define-const SER_MALFORMED       : i32 3)
(define-const SER_BUDGET_EXCEEDED : i32 4)

;; Internal sentinel tx-id pushed into `SerHistory.txns` when a caller passes an
;; invalid `tx-id` or violates transaction lifecycle (e.g., double commit / read after abort).
(define-const SER_MALFORMED_SENTINEL : u64 #xFFFFFFFFFFFFFFFF)

(define-struct SerKv #:layout c
  [key : i64]
  [val : i64])

(define-struct SerTx #:layout c
  [tx-id      : u64]
  [start-t    : u64]
  [commit-t   : u64]
  [committed? : bool]
  [aborted?   : bool]
  [ryw-bad?   : bool]
  [reads      : (Vec SerKv)]
  [writes     : (Vec SerKv)])

(define-struct SerResult #:layout c
  [status         : i32]
  [steps          : u64]
  [committed-txns : u64]
  [aborted-txns   : u64])

(define-struct SerHistory #:layout c
  [init-kvs    : (Vec SerKv)]
  [default-val : i64]
  [txns        : (Vec SerTx)])

;; Internal dense-indexed serializability structs
(define-struct SerCompactKv #:layout c
  [kidx : u64]
  [val  : i64])

(define-struct CompactSerTx #:layout c
  [orig-tx-id : u64]
  [start-t    : u64]
  [commit-t   : u64]
  [reads      : (Vec SerCompactKv)]
  [writes     : (Vec SerCompactKv)])

(define-struct HashPair #:layout c
  [h1 : u64]
  [h2 : u64])

(define-struct SerScanSummary #:layout c
  [committed-cnt : u64]
  [aborted-cnt   : u64]
  [malformed?    : bool]
  [ryw-bad?      : bool])

(define-struct SerMemoKey64 #:layout c
  [rem   : u64]
  [db-h1 : u64]
  [db-h2 : u64])

(define-struct SerMemoKeyAny #:layout c
  [rem-h1 : u64]
  [rem-h2 : u64]
  [db-h1  : u64]
  [db-h2  : u64])

(define-struct SerFrame64 #:layout c
  [rem       : u64]
  [db-h1     : u64]
  [db-h2     : u64]
  [undo-mark : u64]
  [next-idx  : u64])

;; action: 0 = exhausted, 1 = push child, 2 = SER_OK, 3 = SER_BUDGET_EXCEEDED
(define-struct SerPick64 #:layout c
  [action     : i32]
  [picked-i   : u64]
  [child-rem  : u64]
  [child-h1   : u64]
  [child-h2   : u64]
  [child-mark : u64]
  [new-steps  : u64])

(define-struct SerFrameAny #:layout c
  [chosen-tx : u64]
  [rem-h1    : u64]
  [rem-h2    : u64]
  [rem-cnt   : u64]
  [db-h1     : u64]
  [db-h2     : u64]
  [undo-mark : u64]
  [next-idx  : u64])

(define-struct SerPickAny #:layout c
  [action     : i32]
  [picked-i   : u64]
  [child-rh1  : u64]
  [child-rh2  : u64]
  [child-rcnt : u64]
  [child-dh1  : u64]
  [child-dh2  : u64]
  [child-mark : u64]
  [new-steps  : u64])

(define-fn (hash-ser-key64 [k : (Ref SerMemoKey64)]) -> u64
  #:inline always
  (let ([h0 (mix64 (bitxor (field k rem) (rotr (field k db-h1) 19)))])
    (mix64 (bitxor h0 (field k db-h2)))))

(define-fn (eq-ser-key64 [a : (Ref SerMemoKey64)] [b : (Ref SerMemoKey64)]) -> bool
  #:inline always
  (and (= (field a rem) (field b rem))
       (= (field a db-h1) (field b db-h1))
       (= (field a db-h2) (field b db-h2))))

(define-fn (hash-ser-key-any [k : (Ref SerMemoKeyAny)]) -> u64
  #:inline always
  (let* ([h0 (mix64 (bitxor (field k rem-h1) (rotr (field k rem-h2) 13)))]
         [h1 (mix64 (bitxor h0 (rotr (field k db-h1) 29)))])
    (mix64 (bitxor h1 (field k db-h2)))))

(define-fn (eq-ser-key-any [a : (Ref SerMemoKeyAny)] [b : (Ref SerMemoKeyAny)]) -> bool
  #:inline always
  (and (= (field a rem-h1) (field b rem-h1))
       (= (field a rem-h2) (field b rem-h2))
       (= (field a db-h1) (field b db-h1))
       (= (field a db-h2) (field b db-h2))))

(define-fn (ser-mark-malformed! [h : (Mut SerHistory)]) -> Unit
  (let-view #:mut ([txns (field h txns)])
    (vec-push! txns
               (SerTx SER_MALFORMED_SENTINEL 0 0 #f #f #f
                      (vec-new #:types (SerKv))
                      (vec-new #:types (SerKv))))))

(define-fn (ser-history-new [default-val : i64]) -> SerHistory
  (SerHistory (vec-new #:types (SerKv))
              default-val
              (vec-new #:types (SerTx))))

(define-fn (ser-set-initial! [h : (Mut SerHistory)] [key : i64] [val : i64]) -> Unit
  (let-view #:mut ([init (field h init-kvs)])
    (var ([updated? : bool #f])
      (let-view ([(s n) (vec-mut-slice init)])
        (loop ([i : u64 0]) #:invariant (<= i n)
          (when (and (not updated?) (< i n))
            (let-view #:mut ([kv (slice-at s i)])
              (if (= (field kv key) key)
                  (begin
                    (set-field! kv val val)
                    (set! updated? #t))
                  (recur (+! i 1)))))))
      (unless updated?
        (vec-push! init (SerKv key val))))))

(define-fn (ser-tx-begin! [h : (Mut SerHistory)] [start-t : u64]) -> u64
  (let-view #:mut ([txns (field h txns)])
    (let ([tid (vec-len txns)])
      (vec-push! txns (SerTx tid start-t 0 #f #f #f
                             (vec-new #:types (SerKv))
                             (vec-new #:types (SerKv))))
      tid)))

(define-fn (ser-tx-read! [h : (Mut SerHistory)]
                         [tx-id : u64]
                         [key : i64]
                         [observed-val : i64]) -> Unit
  (let ([bad?
         (let-view #:mut ([txns (field h txns)])
           (let-view ([(ts n) (vec-mut-slice txns)])
             (if (< tx-id n)
                 (let-view #:mut ([tx (slice-at ts tx-id)])
                   (if (or (= (field tx tx-id) SER_MALFORMED_SENTINEL)
                           (field tx committed?)
                           (field tx aborted?))
                       #t
                       (begin
                         ;; Check read-your-own-write against this transaction's local writes.
                         (var ([found-own? : bool #f]
                               [own-val    : i64  0])
                           (let-view ([ws (field tx writes)])
                             (let-view ([(wslice wn) (vec-slice ws)])
                               (loop ([i : u64 0]) #:invariant (<= i wn)
                                 (when (and (not found-own?) (< i wn))
                                   (let-view ([w (slice-at wslice i)])
                                     (if (= (field w key) key)
                                         (begin
                                           (set! found-own? #t)
                                           (set! own-val (field w val)))
                                         (recur (+! i 1))))))))
                           (if found-own?
                               (when (!= own-val observed-val)
                                 (set-field! tx ryw-bad? #t))
                               (let-view #:mut ([rs (field tx reads)])
                                 (vec-push! rs (SerKv key observed-val)))))
                         #f)))
                 #t)))])
    (when bad?
      (ser-mark-malformed! h))))

(define-fn (ser-tx-write! [h : (Mut SerHistory)]
                          [tx-id : u64]
                          [key : i64]
                          [val : i64]) -> Unit
  (let ([bad?
         (let-view #:mut ([txns (field h txns)])
           (let-view ([(ts n) (vec-mut-slice txns)])
             (if (< tx-id n)
                 (let-view #:mut ([tx (slice-at ts tx-id)])
                   (if (or (= (field tx tx-id) SER_MALFORMED_SENTINEL)
                           (field tx committed?)
                           (field tx aborted?))
                       #t
                       (begin
                         (let-view #:mut ([ws (field tx writes)])
                           (var ([updated? : bool #f])
                             (let-view ([(wslice wn) (vec-mut-slice ws)])
                               (loop ([i : u64 0]) #:invariant (<= i wn)
                                 (when (and (not updated?) (< i wn))
                                   (let-view #:mut ([w (slice-at wslice i)])
                                     (if (= (field w key) key)
                                         (begin
                                           (set-field! w val val)
                                           (set! updated? #t))
                                         (recur (+! i 1)))))))
                             (unless updated?
                               (vec-push! ws (SerKv key val)))))
                         #f)))
                 #t)))])
    (when bad?
      (ser-mark-malformed! h))))

(define-fn (ser-tx-commit! [h : (Mut SerHistory)] [tx-id : u64] [commit-t : u64]) -> Unit
  (let ([bad?
         (let-view #:mut ([txns (field h txns)])
           (let-view ([(ts n) (vec-mut-slice txns)])
             (if (< tx-id n)
                 (let-view #:mut ([tx (slice-at ts tx-id)])
                   (if (or (= (field tx tx-id) SER_MALFORMED_SENTINEL)
                           (field tx committed?)
                           (field tx aborted?))
                       #t
                       (begin
                         (set-field! tx commit-t commit-t)
                         (set-field! tx committed? #t)
                         #f)))
                 #t)))])
    (when bad?
      (ser-mark-malformed! h))))

(define-fn (ser-tx-abort! [h : (Mut SerHistory)] [tx-id : u64]) -> Unit
  (let ([bad?
         (let-view #:mut ([txns (field h txns)])
           (let-view ([(ts n) (vec-mut-slice txns)])
             (if (< tx-id n)
                 (let-view #:mut ([tx (slice-at ts tx-id)])
                   (if (or (= (field tx tx-id) SER_MALFORMED_SENTINEL)
                           (field tx committed?)
                           (field tx aborted?))
                       #t
                       (begin
                         (set-field! tx aborted? #t)
                         #f)))
                 #t)))])
    (when bad?
      (ser-mark-malformed! h))))

;; Intern `key` into dense index map `0..num-keys-1`.
(define-fn (ser-intern-key! [kmap : (Mut (HashMap i64 u64))] [key : i64]) -> u64
  (let ([existing (match (hashmap-get kmap key hash-i64 eq-i64)
                    [(Some r) (Some (deref r))]
                    [(None)   (None)])])
    (match existing
      [(Some idx) idx]
      [(None)
       (let ([idx (hashmap-len kmap)])
         (let ([_ins (hashmap-insert! kmap key idx hash-i64 eq-i64)])
           (void))
         idx)])))

;; Sort committed transactions by `(commit-t asc, start-t asc, orig-tx-id asc)`.
(define-fn (ser-compact-tx-lt? [a : (Ref CompactSerTx)] [b : (Ref CompactSerTx)]) -> bool
  #:inline always
  (cond
    [(< (field a commit-t) (field b commit-t)) #t]
    [(> (field a commit-t) (field b commit-t)) #f]
    [(< (field a start-t) (field b start-t)) #t]
    [(> (field a start-t) (field b start-t)) #f]
    [else (< (field a orig-tx-id) (field b orig-tx-id))]))

(define-fn (ser-txns-lt-at? [v : (Ref (Vec CompactSerTx))] [i : u64] [j : u64]) -> bool
  #:inline always
  (let-view ([(s n) (vec-slice v)])
    (if (and (< i n) (< j n))
        (let-view ([a (slice-at s i)]
                   [b (slice-at s j)])
          (ser-compact-tx-lt? a b))
        #f)))

(define-fn (ser-sift-down! [v : (Mut (Vec CompactSerTx))] [start : u64] [end : u64]) -> Unit
  (let ([half (shr end 1)])
    (loop ([root : u64 start])
      (when (< root half)
        (let* ([left  (+ (* root 2) 1)]
               [right (+ left 1)]
               [child (if (and (< right end) (ser-txns-lt-at? v left right))
                          right
                          left)])
          (when (ser-txns-lt-at? v root child)
            (let ([_ok (vec-swap! v root child)])
              (void))
            (recur child)))))))

(define-fn (ser-sort-txns! [v : (Mut (Vec CompactSerTx))]) -> Unit
  (let ([n (vec-len v)])
    (when (> n 1)
      (loop ([i : u64 (shr n 1)]) #:invariant (<= i n)
        (when (> i 0)
          (let ([p (-! i 1)])
            (ser-sift-down! v p n)
            (recur p))))
      (loop ([end : u64 n]) #:invariant (<= end n)
        (when (> end 1)
          (let ([last (-! end 1)])
            (let ([_ok (vec-swap! v 0 last)])
              (void))
            (ser-sift-down! v 0 last)
            (recur last)))))))

;; Check whether every `(kidx, expected-val)` in `kvs` matches `db[kidx]`.
(define-fn (ser-db-matches? [db : (Ref (Vec i64))] [kvs : (Ref (Vec SerCompactKv))]) -> bool
  (let-view ([(ds dn) (vec-slice db)]
             [(ks kn) (vec-slice kvs)])
    (loop ([i : u64 0]) #:invariant (<= i kn)
      (if (< i kn)
          (let-view ([kv (slice-at ks i)])
            (let ([kidx (field kv kidx)])
              (if (and (< kidx dn) (= (slice-ref ds kidx) (field kv val)))
                  (recur (+! i 1))
                  #f)))
          #t))))

;; Apply `writes` to `db`, pushing overwritten `(kidx, old-val)` entries to `undo-log`,
;; and return updated incremental 128-bit Zobrist hash `(h1, h2)`.
(define-fn (ser-apply-writes! [db : (Mut (Vec i64))]
                              [writes : (Ref (Vec SerCompactKv))]
                              [undo-log : (Mut (Vec SerCompactKv))]
                              [h1 : u64]
                              [h2 : u64]) -> HashPair
  (var ([nh1 : u64 h1]
        [nh2 : u64 h2])
    (let-view ([(ds dn) (vec-mut-slice db)]
               [(ws wn) (vec-slice writes)])
      (for-index ([i wn])
        (let-view ([w (slice-at ws i)])
          (let ([kidx (field w kidx)]
                [nv   (field w val)])
            (when (< kidx dn)
              (let ([old-v (slice-ref ds kidx)])
                (vec-push! undo-log (SerCompactKv kidx old-v))
                (when (!= old-v nv)
                  (slice-set! ds kidx nv)
                  (set! nh1 (bitxor nh1 (bitxor (zobrist-kv-h1 kidx old-v) (zobrist-kv-h1 kidx nv))))
                  (set! nh2 (bitxor nh2 (bitxor (zobrist-kv-h2 kidx old-v) (zobrist-kv-h2 kidx nv)))))))))))
    (HashPair nh1 nh2)))

;; Roll back `db` using `undo-log` entries down to `mark` (in reverse order).
(define-fn (ser-rollback-db! [db : (Mut (Vec i64))]
                             [undo-log : (Mut (Vec SerCompactKv))]
                             [mark : u64]) -> Unit
  (loop ()
    (when (> (vec-len undo-log) mark)
      (match (vec-pop! undo-log)
        [(VecSome kv)
         (let ([_ok (vec-set! db (field kv kidx) (field kv val))])
           (void))
         (recur)]
        [(VecNone) (void)]))))

;; Precompute real-time predecessor bitmasks for `<= 64` committed transactions.
(define-fn (ser-build-preds-64! [ctxns : (Ref (Vec CompactSerTx))]
                                [n : u64]
                                [pred-masks : (Mut (Vec u64))]) -> Unit
  (let-view ([(ts tn) (vec-slice ctxns)])
    (let ([lim (min n tn)])
      (for-index ([i lim])
        (let ([si (let-view ([ti (slice-at ts i)]) (field ti start-t))])
          (var ([pm : u64 0])
            (for-index ([j lim])
              (when (and (!= i j) (< j 64))
                (let ([cj (let-view ([tj (slice-at ts j)]) (field tj commit-t))])
                  (when (< cj si)
                    (set! pm (bitor pm (shl (zext u64 1) j)))))))
            (vec-push! pred-masks pm)))))))

;; Scan candidates from `f-idx` for the `<= 64` bitmask DFS path.
;; Leaves `db` and `undo-log` updated on `action == 1`, restored on `action == 0`.
(define-fn (ser-find-next-64! [ctxns : (Ref (Vec CompactSerTx))]
                              [pred-masks : (Ref (Vec u64))]
                              [failed : (Ref (HashMap SerMemoKey64 bool))]
                              [db : (Mut (Vec i64))]
                              [undo-log : (Mut (Vec SerCompactKv))]
                              [check-final? : bool]
                              [c-final : (Ref (Vec SerCompactKv))]
                              [n : u64]
                              [f-rem : u64]
                              [f-h1 : u64]
                              [f-h2 : u64]
                              [f-idx : u64]
                              [steps : u64]
                              [max-steps : u64]) -> SerPick64
  (let-view ([(ts tn) (vec-slice ctxns)]
             [(ps pn) (vec-slice pred-masks)])
    (let* ([lim   (min (min n tn) pn)]
           [start (if (<= f-idx lim) f-idx lim)])
      (loop ([i : u64 start] [st : u64 steps]) #:invariant (<= i lim)
        (if (and (< i lim) (< i 64))
            (let ([bit (shl (zext u64 1) i)])
              (if (and (!= (bitand f-rem bit) 0)
                       (= (bitand f-rem (slice-ref ps i)) 0))
                  (let ([reads-ok? (let-view ([ti (slice-at ts i)])
                                     (let-view ([rs (field ti reads)])
                                       (ser-db-matches? db rs)))])
                    (if reads-ok?
                        (let* ([mark (vec-len undo-log)]
                               [hp   (let-view ([ti (slice-at ts i)])
                                       (let-view ([ws (field ti writes)])
                                         (ser-apply-writes! db ws undo-log f-h1 f-h2)))]
                               [nrem (bitxor f-rem bit)]
                               [nh1  (field hp h1)]
                               [nh2  (field hp h2)])
                          (if (= nrem 0)
                              (if (>= st max-steps)
                                  (SerPick64 3 0 0 0 0 0 st)
                                  (let ([nst (+ st 1)])
                                    (if (or (not check-final?) (ser-db-matches? db c-final))
                                        (SerPick64 2 0 0 0 0 0 nst)
                                        (begin
                                          (ser-rollback-db! db undo-log mark)
                                          (recur (+! i 1) nst)))))
                              (let ([mkey (SerMemoKey64 nrem nh1 nh2)])
                                (if (hashmap-contains? failed mkey hash-ser-key64 eq-ser-key64)
                                    (begin
                                      (ser-rollback-db! db undo-log mark)
                                      (recur (+! i 1) st))
                                    (if (>= st max-steps)
                                        (SerPick64 3 0 0 0 0 0 st)
                                        (SerPick64 1 i nrem nh1 nh2 mark (+ st 1)))))))
                        (recur (+! i 1) st)))
                  (recur (+! i 1) st)))
            (SerPick64 0 0 0 0 0 0 st))))))

;; Fast `u64`-bitmask strict serializability DFS for `<= 64` committed transactions.
(define-fn (ser-search-64 [ctxns : (Ref (Vec CompactSerTx))]
                          [n : u64]
                          [db : (Mut (Vec i64))]
                          [init-h1 : u64]
                          [init-h2 : u64]
                          [check-final? : bool]
                          [c-final : (Ref (Vec SerCompactKv))]
                          [max-steps : u64]
                          [committed-cnt : u64]
                          [aborted-cnt : u64]) -> SerResult
  #:requires (and (> n 0) (<= n 64))
  (var ([pred-masks : (Vec u64) (vec-with-cap #:types (u64) n)])
    (ser-build-preds-64! ctxns n pred-masks)
    (let ([init-rem (if (= n 64)
                        #xFFFFFFFFFFFFFFFF
                        (- (shl (zext u64 1) n) 1))])
      (var ([failed   : (HashMap SerMemoKey64 bool) (hashmap-new #:types (SerMemoKey64 bool))]
            [undo-log : (Vec SerCompactKv) (vec-new #:types (SerCompactKv))]
            [stack    : (Vec SerFrame64) (vec-with-cap #:types (SerFrame64) n)]
            [steps    : u64 0])
        (vec-push! stack (SerFrame64 init-rem init-h1 init-h2 0 0))
        (loop ()
          (let ([slen (vec-len stack)])
            (if (= slen 0)
                (SerResult SER_VIOLATION steps committed-cnt aborted-cnt)
                (let ([top (-! slen 1)])
                  (var ([f-rem  : u64 0]
                        [f-h1   : u64 0]
                        [f-h2   : u64 0]
                        [f-mark : u64 0]
                        [f-idx  : u64 0])
                    (let-view ([(ss sn) (vec-slice stack)])
                      (when (< top sn)
                        (let-view ([fr (slice-at ss top)])
                          (set! f-rem  (field fr rem))
                          (set! f-h1   (field fr db-h1))
                          (set! f-h2   (field fr db-h2))
                          (set! f-mark (field fr undo-mark))
                          (set! f-idx  (field fr next-idx)))))
                    (let ([pick (ser-find-next-64! ctxns pred-masks failed db undo-log
                                                   check-final? c-final n f-rem f-h1 f-h2 f-idx steps max-steps)])
                      (set! steps (field pick new-steps))
                      (cond
                        [(= (field pick action) 2)
                         (SerResult SER_OK steps committed-cnt aborted-cnt)]
                        [(= (field pick action) 3)
                         (SerResult SER_BUDGET_EXCEEDED steps committed-cnt aborted-cnt)]
                        [(= (field pick action) 1)
                         (let-view ([(ms mn) (vec-mut-slice stack)])
                           (when (< top mn)
                             (let-view #:mut ([fr (slice-at ms top)])
                               (set-field! fr next-idx (+ (field pick picked-i) 1)))))
                         (vec-push! stack (SerFrame64 (field pick child-rem)
                                                      (field pick child-h1)
                                                      (field pick child-h2)
                                                      (field pick child-mark)
                                                      0))
                         (recur)]
                        [else
                         (let ([_ins (hashmap-insert! failed
                                                      (SerMemoKey64 f-rem f-h1 f-h2)
                                                      #t
                                                      hash-ser-key64
                                                      eq-ser-key64)])
                           (void))
                         (ser-rollback-db! db undo-log f-mark)
                         (let ([_pop (vec-pop! stack)])
                           (void))
                         (recur)])))))))))))

;; Minimum `commit-t` across remaining transactions (`ctxns` sorted by `commit-t` ascending).
(define-fn (ser-min-rem-commit [ctxns : (Ref (Vec CompactSerTx))]
                               [used : (Ref (Vec u8))]
                               [n : u64]) -> u64
  (let-view ([(ts tn) (vec-slice ctxns)]
             [(us un) (vec-slice used)])
    (let ([lim (min (min n tn) un)])
      (loop ([j : u64 0]) #:invariant (<= j lim)
        (if (< j lim)
            (if (= (slice-ref us j) 0)
                (let-view ([tj (slice-at ts j)])
                  (field tj commit-t))
                (recur (+! j 1)))
            #xFFFFFFFFFFFFFFFF)))))

;; Scan candidates from `f-idx` for the arbitrary-size (`> 64` txns) DFS path.
(define-fn (ser-find-next-any! [ctxns : (Ref (Vec CompactSerTx))]
                               [used : (Ref (Vec u8))]
                               [failed : (Ref (HashMap SerMemoKeyAny bool))]
                               [db : (Mut (Vec i64))]
                               [undo-log : (Mut (Vec SerCompactKv))]
                               [check-final? : bool]
                               [c-final : (Ref (Vec SerCompactKv))]
                               [n : u64]
                               [min-rem-commit : u64]
                               [f-rh1 : u64]
                               [f-rh2 : u64]
                               [f-rcnt : u64]
                               [f-dh1 : u64]
                               [f-dh2 : u64]
                               [f-idx : u64]
                               [steps : u64]
                               [max-steps : u64]) -> SerPickAny
  (let-view ([(ts tn) (vec-slice ctxns)]
             [(us un) (vec-slice used)])
    (let* ([lim   (min (min n tn) un)]
           [start (if (<= f-idx lim) f-idx lim)])
      (loop ([i : u64 start] [st : u64 steps]) #:invariant (<= i lim)
        (if (< i lim)
            (if (!= (slice-ref us i) 0)
                (recur (+! i 1) st)
                (let ([si (let-view ([ti (slice-at ts i)]) (field ti start-t))])
                  (if (> si min-rem-commit)
                      (recur (+! i 1) st)
                      (let ([reads-ok? (let-view ([ti (slice-at ts i)])
                                         (let-view ([rs (field ti reads)])
                                           (ser-db-matches? db rs)))])
                        (if reads-ok?
                            (let* ([mark  (vec-len undo-log)]
                                   [hp    (let-view ([ti (slice-at ts i)])
                                            (let-view ([ws (field ti writes)])
                                              (ser-apply-writes! db ws undo-log f-dh1 f-dh2)))]
                                   [nrh1  (bitxor f-rh1 (zobrist-idx-h1 i))]
                                   [nrh2  (bitxor f-rh2 (zobrist-idx-h2 i))]
                                   [nrcnt (if (> f-rcnt 0) (- f-rcnt 1) 0)]
                                   [ndh1  (field hp h1)]
                                   [ndh2  (field hp h2)])
                              (if (= nrcnt 0)
                                  (if (>= st max-steps)
                                      (SerPickAny 3 0 0 0 0 0 0 0 st)
                                      (let ([nst (+ st 1)])
                                        (if (or (not check-final?) (ser-db-matches? db c-final))
                                            (SerPickAny 2 0 0 0 0 0 0 0 nst)
                                            (begin
                                              (ser-rollback-db! db undo-log mark)
                                              (recur (+! i 1) nst)))))
                                  (let ([mkey (SerMemoKeyAny nrh1 nrh2 ndh1 ndh2)])
                                    (if (hashmap-contains? failed mkey hash-ser-key-any eq-ser-key-any)
                                        (begin
                                          (ser-rollback-db! db undo-log mark)
                                          (recur (+! i 1) st))
                                        (if (>= st max-steps)
                                            (SerPickAny 3 0 0 0 0 0 0 0 st)
                                            (SerPickAny 1 i nrh1 nrh2 nrcnt ndh1 ndh2 mark (+ st 1)))))))
                            (recur (+! i 1) st))))))
            (SerPickAny 0 0 0 0 0 0 0 0 st))))))

;; Arbitrary-size strict serializability DFS for `> 64` committed transactions.
(define-fn (ser-search-any [ctxns : (Ref (Vec CompactSerTx))]
                           [n : u64]
                           [db : (Mut (Vec i64))]
                           [init-h1 : u64]
                           [init-h2 : u64]
                           [check-final? : bool]
                           [c-final : (Ref (Vec SerCompactKv))]
                           [max-steps : u64]
                           [committed-cnt : u64]
                           [aborted-cnt : u64]) -> SerResult
  (var ([init-rh1 : u64 0]
        [init-rh2 : u64 0])
    (for-index ([i n])
      (set! init-rh1 (bitxor init-rh1 (zobrist-idx-h1 i)))
      (set! init-rh2 (bitxor init-rh2 (zobrist-idx-h2 i))))
    (var ([used     : (Vec u8) (vec-repeat-u8 n (trunc u8 0))]
          [failed   : (HashMap SerMemoKeyAny bool) (hashmap-new #:types (SerMemoKeyAny bool))]
          [undo-log : (Vec SerCompactKv) (vec-new #:types (SerCompactKv))]
          [stack    : (Vec SerFrameAny) (vec-with-cap #:types (SerFrameAny) n)]
          [steps    : u64 0])
      (vec-push! stack (SerFrameAny #xFFFFFFFFFFFFFFFF init-rh1 init-rh2 n init-h1 init-h2 0 0))
      (loop ()
        (let ([slen (vec-len stack)])
          (if (= slen 0)
              (SerResult SER_VIOLATION steps committed-cnt aborted-cnt)
              (let ([top (-! slen 1)])
                (var ([f-chosen : u64 #xFFFFFFFFFFFFFFFF]
                      [f-rh1    : u64 0]
                      [f-rh2    : u64 0]
                      [f-rcnt   : u64 0]
                      [f-dh1    : u64 0]
                      [f-dh2    : u64 0]
                      [f-mark   : u64 0]
                      [f-idx    : u64 0])
                  (let-view ([(ss sn) (vec-slice stack)])
                    (when (< top sn)
                      (let-view ([fr (slice-at ss top)])
                        (set! f-chosen (field fr chosen-tx))
                        (set! f-rh1    (field fr rem-h1))
                        (set! f-rh2    (field fr rem-h2))
                        (set! f-rcnt   (field fr rem-cnt))
                        (set! f-dh1    (field fr db-h1))
                        (set! f-dh2    (field fr db-h2))
                        (set! f-mark   (field fr undo-mark))
                        (set! f-idx    (field fr next-idx)))))
                  (let* ([min-commit (ser-min-rem-commit ctxns used n)]
                         [pick       (ser-find-next-any! ctxns used failed db undo-log
                                                         check-final? c-final n min-commit
                                                         f-rh1 f-rh2 f-rcnt f-dh1 f-dh2 f-idx steps max-steps)])
                    (set! steps (field pick new-steps))
                    (cond
                      [(= (field pick action) 2)
                       (SerResult SER_OK steps committed-cnt aborted-cnt)]
                      [(= (field pick action) 3)
                       (SerResult SER_BUDGET_EXCEEDED steps committed-cnt aborted-cnt)]
                      [(= (field pick action) 1)
                       (let-view ([(ms mn) (vec-mut-slice stack)])
                         (when (< top mn)
                           (let-view #:mut ([fr (slice-at ms top)])
                             (set-field! fr next-idx (+ (field pick picked-i) 1)))))
                       (let ([_ok (vec-set! used (field pick picked-i) (trunc u8 1))])
                         (void))
                       (vec-push! stack (SerFrameAny (field pick picked-i)
                                                     (field pick child-rh1)
                                                     (field pick child-rh2)
                                                     (field pick child-rcnt)
                                                     (field pick child-dh1)
                                                     (field pick child-dh2)
                                                     (field pick child-mark)
                                                     0))
                       (recur)]
                      [else
                       (let ([_ins (hashmap-insert! failed
                                                    (SerMemoKeyAny f-rh1 f-rh2 f-dh1 f-dh2)
                                                    #t
                                                    hash-ser-key-any
                                                    eq-ser-key-any)])
                         (void))
                       (ser-rollback-db! db undo-log f-mark)
                       (let ([_pop (vec-pop! stack)])
                         (void))
                       (when (< f-chosen n)
                         (let ([_ok (vec-set! used f-chosen (trunc u8 0))])
                           (void)))
                       (recur)]))))))))))

;; Pass 1 helper: count committed/aborted txns and validate lifecycle, timestamps, and RYW.
(define-fn (ser-scan-txns [h : (Ref SerHistory)]) -> SerScanSummary
  (var ([committed-cnt : u64  0]
        [aborted-cnt   : u64  0]
        [malformed?    : bool #f]
        [ryw-bad?      : bool #f])
    (let-view ([txns (field h txns)])
      (let-view ([(ts tn) (vec-slice txns)])
        (for-index ([i tn])
          (let-view ([tx (slice-at ts i)])
            (if (= (field tx tx-id) SER_MALFORMED_SENTINEL)
                (set! malformed? #t)
                (if (field tx committed?)
                    (begin
                      (set! committed-cnt (+ committed-cnt 1))
                      (when (or (field tx aborted?)
                                (< (field tx commit-t) (field tx start-t)))
                        (set! malformed? #t))
                      (when (field tx ryw-bad?)
                        (set! ryw-bad? #t)))
                    (when (field tx aborted?)
                      (set! aborted-cnt (+ aborted-cnt 1)))))))))
    (SerScanSummary committed-cnt aborted-cnt malformed? ryw-bad?)))

;; Pass 2 helper: intern keys and convert committed transactions + optional final state to dense form.
(define-fn (ser-compact-history! [h : (Ref SerHistory)]
                                 [check-final? : bool]
                                 [final-kvs : (Ref (Vec SerKv))]
                                 [kmap : (Mut (HashMap i64 u64))]
                                 [ctxns : (Mut (Vec CompactSerTx))]
                                 [c-final : (Mut (Vec SerCompactKv))]) -> Unit
  (let-view ([init (field h init-kvs)])
    (let-view ([(is in) (vec-slice init)])
      (for-index ([i in])
        (let ([k (let-view ([kv (slice-at is i)]) (field kv key))])
          (let ([_idx (ser-intern-key! kmap k)])
            (void))))))
  (let-view ([txns (field h txns)])
    (let-view ([(ts tn) (vec-slice txns)])
      (for-index ([i tn])
        (let-view ([tx (slice-at ts i)])
          (when (field tx committed?)
            (var ([creads  : (Vec SerCompactKv) (vec-new #:types (SerCompactKv))]
                  [cwrites : (Vec SerCompactKv) (vec-new #:types (SerCompactKv))])
              (let-view ([rs (field tx reads)])
                (let-view ([(rsl rn) (vec-slice rs)])
                  (for-index ([j rn])
                    (let-view ([kv (slice-at rsl j)])
                      (let ([kidx (ser-intern-key! kmap (field kv key))])
                        (vec-push! creads (SerCompactKv kidx (field kv val))))))))
              (let-view ([ws (field tx writes)])
                (let-view ([(wsl wn) (vec-slice ws)])
                  (for-index ([j wn])
                    (let-view ([kv (slice-at wsl j)])
                      (let ([kidx (ser-intern-key! kmap (field kv key))])
                        (vec-push! cwrites (SerCompactKv kidx (field kv val))))))))
              (vec-push! ctxns (CompactSerTx (field tx tx-id)
                                             (field tx start-t)
                                             (field tx commit-t)
                                             creads
                                             cwrites))))))))
  (when check-final?
    (let-view ([(fs fn) (vec-slice final-kvs)])
      (for-index ([i fn])
        (let-view ([kv (slice-at fs i)])
          (let ([kidx (ser-intern-key! kmap (field kv key))])
            (vec-push! c-final (SerCompactKv kidx (field kv val)))))))))

;; Pass 3 helper: populate initial dense DB array and return its 128-bit Zobrist hash.
(define-fn (ser-init-db! [h : (Ref SerHistory)]
                         [kmap : (Ref (HashMap i64 u64))]
                         [db : (Mut (Vec i64))]) -> HashPair
  (let ([num-keys (hashmap-len kmap)]
        [def-val  (field h default-val)])
    (for-index ([_k num-keys])
      (vec-push! db def-val))
    (let-view ([init (field h init-kvs)])
      (let-view ([(is in) (vec-slice init)])
        (for-index ([i in])
          (let-view ([kv (slice-at is i)])
            (let ([k (field kv key)]
                  [v (field kv val)])
              (match (hashmap-get kmap k hash-i64 eq-i64)
                [(Some idx-ref)
                 (let ([_ok (vec-set! db (deref idx-ref) v)])
                   (void))]
                [(None) (void)]))))))
    (var ([db-h1 : u64 0]
          [db-h2 : u64 0])
      (let-view ([(ds dn) (vec-slice db)])
        (for-index ([kidx dn])
          (let ([v (slice-ref ds kidx)])
            (set! db-h1 (bitxor db-h1 (zobrist-kv-h1 kidx v)))
            (set! db-h2 (bitxor db-h2 (zobrist-kv-h2 kidx v))))))
      (HashPair db-h1 db-h2))))

(define-fn (ser-check-impl [h : (Ref SerHistory)]
                           [check-final? : bool]
                           [final-kvs : (Ref (Vec SerKv))]
                           [max-steps : u64]) -> SerResult
  (let* ([summary       (ser-scan-txns h)]
         [committed-cnt (field summary committed-cnt)]
         [aborted-cnt   (field summary aborted-cnt)])
    (cond
      [(field summary malformed?)
       (SerResult SER_MALFORMED 0 committed-cnt aborted-cnt)]
      [(field summary ryw-bad?)
       (SerResult SER_RYW_VIOLATION 0 committed-cnt aborted-cnt)]
      [else
       (var ([kmap    : (HashMap i64 u64) (hashmap-new #:types (i64 u64))]
             [ctxns   : (Vec CompactSerTx) (vec-with-cap #:types (CompactSerTx) committed-cnt)]
             [c-final : (Vec SerCompactKv) (vec-new #:types (SerCompactKv))])
         (ser-compact-history! h check-final? final-kvs kmap ctxns c-final)
         (var ([db : (Vec i64) (vec-with-cap #:types (i64) (hashmap-len kmap))])
           (let* ([init-hp (ser-init-db! h kmap db)]
                  [db-h1   (field init-hp h1)]
                  [db-h2   (field init-hp h2)]
                  [n       (vec-len ctxns)])
             (if (= n 0)
                 (if (or (not check-final?) (ser-db-matches? db c-final))
                     (SerResult SER_OK 0 0 aborted-cnt)
                     (SerResult SER_VIOLATION 0 0 aborted-cnt))
                 (begin
                   (ser-sort-txns! ctxns)
                   (if (<= n 64)
                       (ser-search-64 ctxns n db db-h1 db-h2 check-final? c-final max-steps committed-cnt aborted-cnt)
                       (ser-search-any ctxns n db db-h1 db-h2 check-final? c-final max-steps committed-cnt aborted-cnt)))))))])))

(define-fn (ser-check-strict [h : (Ref SerHistory)] [max-steps : u64]) -> SerResult
  (let ([empty-final : (Vec SerKv) (vec-new #:types (SerKv))])
    (ser-check-impl h #f empty-final max-steps)))

(define-fn (ser-check-strict-final [h : (Ref SerHistory)]
                                   [final-kvs : (Ref (Vec SerKv))]
                                   [max-steps : u64]) -> SerResult
  (ser-check-impl h #t final-kvs max-steps))
