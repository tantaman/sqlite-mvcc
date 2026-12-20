#lang bedrock

;; Top-Level OS Runtime Boundary for Non-Deterministic SQL Effects (`Clock`, `Random`).
;;
;; Keep OS clock, thread-local state and seed allocation private here.
;; SQL functions and the VM only see Clock and Random effects.

(require bedrock/unsafe
         db/func/effects
         "../common/bytes.rkt"
         "../format/value.rkt"
         "../format/format.rkt"
         "../storage/mvcc.rkt"
         "funcs.rkt"
         "vm.rkt")

(provide sql-random-os
         sql-unixepoch-os
         call-sql-fn-0-os
         call-sql-fn-1-os
         call-sql-fn-2-os
         call-sql-fn-3-os
         vdbe-exec-verified-os
         vdbe-eval-row-predicate-os
         vdbe-filter-table-count-os)

;; Private OS FFI shims — NEVER exported!
(import-c (sqlite_os_unixepoch) -> i64)
(import-c (sqlite_os_random_state) -> u64)
(import-c (sqlite_os_random_store [state : u64]) -> Unit)
(import-c (sqlite_os_random_sequence) -> u64)

;; SplitMix64 maps the native thread sequence (starting at 1) to a
;; nonzero xorshift state. Sequence 0 preserves an explicit model seed of 0.
(define-fn (random-initial-state [seq : u64]) -> u64 #:inline never
  (if (= seq 0)
      0
      (let* ([a (+ seq #x9e3779b97f4a7c15)]
             [b (* (bitxor a (shr a 30)) #xbf58476d1ce4e5b9)]
             [c (* (bitxor b (shr b 27)) #x94d049bb133111eb)]
             [d (bitxor c (shr c 31))])
        (if (= d 0) #x9e3779b97f4a7c15 d))))

;; One xorshift64* step. Only scalar values cross the platform boundary.
;; Nothing can suspend between reading and updating this thread's state.
(define-fn (sqlite-os-random) -> i64 #:inline always
  (let* ([prior (sqlite_os_random_state)]
         [x (if (unlikely (= prior 0)) (random-initial-state (sqlite_os_random_sequence)) prior)]
         [a (bitxor x (shr x 12))]
         [b (bitxor a (shl a 25))]
         [c (bitxor b (shr b 27))])
    (sqlite_os_random_store c)
    (zext i64 (* c #x2545F4914F6CDD1D))))

;; ============================================================================
;; 1. SQL Scalar Function OS Effect Handlers
;; ============================================================================

(define-fn (sql-random-os) -> SqlVal
  (handle (sql-random)
    [(Random) (sqlite-os-random)]))

(define-fn (sql-unixepoch-os) -> SqlVal
  (handle (sql-unixepoch)
    [(Clock) (sqlite_os_unixepoch)]))

(define-fn (call-sql-fn-0-os [fn-id : u32]) -> SqlVal
  (handle (call-sql-fn-0 fn-id)
    [(Clock)  (sqlite_os_unixepoch)]
    [(Random) (sqlite-os-random)]))

(define-fn (call-sql-fn-1-os [fn-id : u32] [a : (Ref SqlVal)]) -> SqlVal
  (handle (call-sql-fn-1 fn-id a)
    [(Clock)  (sqlite_os_unixepoch)]
    [(Random) (sqlite-os-random)]))

(define-fn (call-sql-fn-2-os [fn-id : u32] [a : (Ref SqlVal)] [b : (Ref SqlVal)]) -> SqlVal
  (handle (call-sql-fn-2 fn-id a b)
    [(Clock)  (sqlite_os_unixepoch)]
    [(Random) (sqlite-os-random)]))

(define-fn (call-sql-fn-3-os [fn-id : u32]
                             [a : (Ref SqlVal)]
                             [b : (Ref SqlVal)]
                             [c : (Ref SqlVal)]) -> SqlVal
  (handle (call-sql-fn-3 fn-id a b c)
    [(Clock)  (sqlite_os_unixepoch)]
    [(Random) (sqlite-os-random)]))

;; ============================================================================
;; 2. VDBE Bytecode VM OS Effect Handlers
;; ============================================================================

(define-fn (vdbe-exec-verified-os [prog : (Ref (Slice SqlVdbe-Inst n))] [n : u64]) -> VdbeVal
  #:effects (VmErr)
  (handle (vdbe-exec-verified prog n)
    [(Clock)  (sqlite_os_unixepoch)]
    [(Random) (sqlite-os-random)]))

(define-fn (vdbe-eval-row-predicate-os [prog : (Ref (Slice SqlVdbe-Inst n))]
                                       [n : u64]
                                       [rec : (Ref Bytes)]
                                       [ncols : u64]) -> bool
  #:effects (VmErr Corrupt)
  (handle (vdbe-eval-row-predicate prog n rec ncols)
    [(Clock)  (sqlite_os_unixepoch)]
    [(Random) (sqlite-os-random)]))

(define-fn (vdbe-filter-table-count-os [tx : (Mut TxState)]
                                       [table-id : u32]
                                       [prog : (Ref (Slice SqlVdbe-Inst n))]
                                       [n : u64]
                                       [ncols : u64]) -> u64
  #:effects (VmErr Corrupt TableNotFound)
  (handle (vdbe-filter-table-count tx table-id prog n ncols)
    [(Clock)  (sqlite_os_unixepoch)]
    [(Random) (sqlite-os-random)]))
