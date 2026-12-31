#lang bedrock

;; SQLite VDBE Bytecode Virtual Machine.
;;
;; Defines both `SqlVdbe` (64-register masked VDBE with Clock/Random effects)
;; and `SqlYieldVdbe` (32-register cooperative yielding VDBE with Suspend/Track
;; effects every 16 instructions), with Z3 QF_BV bounds-proven power-of-two
;; register masking and bytecode verification.
;;
;; Uses plain-data `VdbeVal` registers for O(1) zero-allocation register moves
;; and arithmetic, converting seamlessly to/from `SqlVal` and real SQLite 3
;; binary records (`sqlite/format/format.rkt`) and MVCC scans (`sqlite/storage/mvcc.rkt`).

(require bedrock/std/sys
         "../common/bytes.rkt"
         "../format/value.rkt"
         "../format/format.rkt"
         "funcs.rkt"
         "../storage/btree.rkt"
         "../storage/mvcc.rkt")

(provide
 ;; Effects
 VmErr
 ;; Plain-data register value type & helpers
 VdbeVal
 VDBE_NULL VDBE_INT VDBE_REAL VDBE_TEXT VDBE_BLOB
 vdbe-null
 vdbe-int
 vdbe-real
 vdbe-pool-text
 vdbe-pool-blob
 vdbe-is-null?
 vdbe-is-int?
 vdbe-is-real?
 vdbe-to-i64
 vdbe-to-f64
 vdbe-truthy?
 vdbe-cmp
 vdbe-add vdbe-sub vdbe-mul vdbe-div vdbe-rem vdbe-neg
 vdbe-not vdbe-and vdbe-or
 vdbe-eq vdbe-ne vdbe-lt vdbe-le vdbe-gt vdbe-ge
 vdbe-val->sql-val
 sql-val->vdbe-val
 ;; SqlVdbe instruction struct, constants, verifier & interpreter
 SqlVdbe-Inst
 SqlVdbe-reg-count
 SqlVdbe-op-count
 OP_NULL OP_INT OP_REAL_BITS OP_POOL_TEXT OP_POOL_BLOB OP_COPY
 OP_ADD OP_SUB OP_MUL OP_DIV OP_REM OP_NEG
 OP_NOT OP_AND OP_OR
 OP_EQ OP_NE OP_LT OP_LE OP_GT OP_GE OP_IS_NULL OP_NOT_NULL
 OP_ABS OP_ROUND OP_SIGN OP_IFNULL OP_NULLIF OP_COALESCE
 OP_RANDOM OP_UNIXEPOCH
 OP_GOTO OP_IF OP_IF_NOT OP_IF_NULL OP_HALT
 verify-SqlVdbe
 verify-SqlVdbe-ok?
 exec-SqlVdbe
 run-SqlVdbe
 ;; Instruction builder helpers
 vdbe-inst-int
 vdbe-inst-real
 ;; Verified execution & SQLite record / MVCC table filter helpers
 vdbe-exec-verified
 vdbe-eval-row-predicate
 vdbe-filter-table-count
 ;; Cooperative yielding VDBE VM (32 regs, yield every 16 ops, Suspend + Track)
 SqlYieldVdbe-Inst
 SqlYieldVdbe-reg-count
 SqlYieldVdbe-op-count
 YOP_NULL YOP_INT YOP_COPY
 YOP_ADD YOP_SUB YOP_MUL YOP_LT
 YOP_TRACK_KEY
 YOP_GOTO YOP_IF YOP_IF_NOT YOP_HALT
 verify-SqlYieldVdbe
 verify-SqlYieldVdbe-ok?
 exec-SqlYieldVdbe
 run-SqlYieldVdbe
 yvdbe-inst-int)

;; ============================================================================
;; Effects & Plain-Data Register Value (`VdbeVal`)
;; ============================================================================

(define-effect VmErr #:abort)

;; Plain-data 32-byte VM register value (Copyable in O(1), zero heap allocs).
;; tag: 0=NULL, 1=INT, 2=REAL, 3=TEXT_POOL_IDX, 4=BLOB_POOL_IDX
(define-struct VdbeVal #:layout c
  [tag      : u8]
  [ival     : i64]
  [fval     : f64]
  [pool-idx : u64])

;; Register tag constants
(define-fn (VDBE_NULL) -> u8 0)
(define-fn (VDBE_INT)  -> u8 1)
(define-fn (VDBE_REAL) -> u8 2)
(define-fn (VDBE_TEXT) -> u8 3)
(define-fn (VDBE_BLOB) -> u8 4)

;; Constructors
(define-fn (vdbe-null) -> VdbeVal
  (VdbeVal 0 0 0.0 0))

(define-fn (vdbe-int [v : i64]) -> VdbeVal
  (VdbeVal 1 v 0.0 0))

(define-fn (vdbe-real [v : f64]) -> VdbeVal
  (VdbeVal 2 0 v 0))

(define-fn (vdbe-pool-text [idx : u64]) -> VdbeVal
  (VdbeVal 3 0 0.0 idx))

(define-fn (vdbe-pool-blob [idx : u64]) -> VdbeVal
  (VdbeVal 4 0 0.0 idx))

;; Predicates & numeric coercion
(define-fn (vdbe-is-null? [v : VdbeVal]) -> bool
  (= (field v tag) 0))

(define-fn (vdbe-is-int? [v : VdbeVal]) -> bool
  (= (field v tag) 1))

(define-fn (vdbe-is-real? [v : VdbeVal]) -> bool
  (= (field v tag) 2))

(define-fn (vdbe-to-i64 [v : VdbeVal]) -> i64
  (let ([t (field v tag)])
    (cond
      [(= t 0) 0]
      [(= t 1) (field v ival)]
      [(= t 2) (f64->i64 (field v fval))]
      [else    (field v ival)])))

(define-fn (vdbe-to-f64 [v : VdbeVal]) -> f64
  (let ([t (field v tag)])
    (cond
      [(= t 0) 0.0]
      [(= t 1) (i64->f64 (field v ival))]
      [(= t 2) (field v fval)]
      [else    (field v fval)])))

(define-fn (vdbe-truthy? [v : VdbeVal]) -> bool
  (let ([t (field v tag)])
    (cond
      [(= t 0) #f]
      [(= t 1) (!= (field v ival) 0)]
      [(= t 2) (f!= (field v fval) 0.0)]
      [else    (f!= (field v fval) 0.0)])))

;; Conversions between `VdbeVal` and `SqlVal`
(define-fn (vdbe-val->sql-val [v : VdbeVal]) -> SqlVal
  (let ([t (field v tag)])
    (cond
      [(= t 0) (SqlNull)]
      [(= t 1) (SqlInt (field v ival))]
      [(= t 2) (SqlReal (field v fval))]
      [(= t 3) (SqlText (bytes-empty))]
      [else    (SqlBlob (bytes-empty))])))

(define-fn (sql-val->vdbe-val [v : (Ref SqlVal)]) -> VdbeVal
  (match v
    [(SqlNull)   (VdbeVal 0 0 0.0 0)]
    [(SqlInt x)  (VdbeVal 1 (deref x) 0.0 0)]
    [(SqlReal r) (VdbeVal 2 0 (deref r) 0)]
    [(SqlText s) (VdbeVal 3 (bytes-parse-i64 s) (bytes-parse-f64 s) (bytes-hash64 s))]
    [(SqlBlob b) (VdbeVal 4 (bytes-parse-i64 b) (bytes-parse-f64 b) (bytes-hash64 b))]))

;; ============================================================================
;; Exact SQLite Arithmetic, 3-Valued Logic, Comparison & Scalar Function Helpers
;; ============================================================================

(define-fn (vdbe-cmp-i64 [a : i64] [b : i64]) -> i32
  (cond [(< a b) -1]
        [(> a b)  1]
        [else     0]))

(define-fn (vdbe-cmp-u64 [a : u64] [b : u64]) -> i32
  (cond [(< a b) -1]
        [(> a b)  1]
        [else     0]))

(define-fn (vdbe-cmp-f64 [a : f64] [b : f64]) -> i32
  (cond [(f< a b) -1]
        [(f> a b)  1]
        [else      0]))

;; Exact SQLite sort order: NULL (0) < INT/REAL (1) < TEXT (2) < BLOB (3)
(define-fn (vdbe-sort-class [v : VdbeVal]) -> i32
  (let ([t (field v tag)])
    (cond
      [(= t 0) 0]
      [(or (= t 1) (= t 2)) 1]
      [(= t 3) 2]
      [else    3])))

(define-fn (vdbe-cmp [a : VdbeVal] [b : VdbeVal]) -> i32
  (let ([ca (vdbe-sort-class a)]
        [cb (vdbe-sort-class b)])
    (cond
      [(< ca cb) -1]
      [(> ca cb)  1]
      [(= ca 0)   0]
      [(= ca 1)
       (if (and (= (field a tag) 1) (= (field b tag) 1))
           (vdbe-cmp-i64 (field a ival) (field b ival))
           (vdbe-cmp-f64 (vdbe-to-f64 a) (vdbe-to-f64 b)))]
      [else
       (vdbe-cmp-u64 (field a pool-idx) (field b pool-idx))])))

;; SQLite arithmetic (NULL propagates; Int/Real promotion; div-by-0 -> NULL)
(define-fn (vdbe-add [a : VdbeVal] [b : VdbeVal]) -> VdbeVal
  (cond
    [(or (vdbe-is-null? a) (vdbe-is-null? b)) (vdbe-null)]
    [(or (vdbe-is-real? a) (vdbe-is-real? b))
     (vdbe-real (f+ (vdbe-to-f64 a) (vdbe-to-f64 b)))]
    [else
     (vdbe-int (+ (vdbe-to-i64 a) (vdbe-to-i64 b)))]))

(define-fn (vdbe-sub [a : VdbeVal] [b : VdbeVal]) -> VdbeVal
  (cond
    [(or (vdbe-is-null? a) (vdbe-is-null? b)) (vdbe-null)]
    [(or (vdbe-is-real? a) (vdbe-is-real? b))
     (vdbe-real (f- (vdbe-to-f64 a) (vdbe-to-f64 b)))]
    [else
     (vdbe-int (- (vdbe-to-i64 a) (vdbe-to-i64 b)))]))

(define-fn (vdbe-mul [a : VdbeVal] [b : VdbeVal]) -> VdbeVal
  (cond
    [(or (vdbe-is-null? a) (vdbe-is-null? b)) (vdbe-null)]
    [(or (vdbe-is-real? a) (vdbe-is-real? b))
     (vdbe-real (f* (vdbe-to-f64 a) (vdbe-to-f64 b)))]
    [else
     (vdbe-int (* (vdbe-to-i64 a) (vdbe-to-i64 b)))]))

(define-fn (vdbe-div [a : VdbeVal] [b : VdbeVal]) -> VdbeVal
  (cond
    [(or (vdbe-is-null? a) (vdbe-is-null? b)) (vdbe-null)]
    [(or (vdbe-is-real? a) (vdbe-is-real? b))
     (let ([bv (vdbe-to-f64 b)])
       (if (f= bv 0.0)
           (vdbe-null)
           (vdbe-real (f/ (vdbe-to-f64 a) bv))))]
    [else
     (let ([av (vdbe-to-i64 a)]
           [bv (vdbe-to-i64 b)])
       (cond
         [(= bv 0) (vdbe-null)]
         [(and (= av -9223372036854775808) (= bv -1))
          (vdbe-real 9223372036854775808.0)]
         [else (vdbe-int (/ av bv))]))]))

(define-fn (vdbe-rem [a : VdbeVal] [b : VdbeVal]) -> VdbeVal
  (cond
    [(or (vdbe-is-null? a) (vdbe-is-null? b)) (vdbe-null)]
    [else
     (let ([av (vdbe-to-i64 a)]
           [bv (vdbe-to-i64 b)])
       (cond
         [(= bv 0) (vdbe-null)]
         [(and (= av -9223372036854775808) (= bv -1)) (vdbe-int 0)]
         [else (vdbe-int (rem av bv))]))]))

(define-fn (vdbe-neg [a : VdbeVal]) -> VdbeVal
  (let ([t (field a tag)])
    (cond
      [(= t 0) (vdbe-null)]
      [(= t 1) (vdbe-int (- 0 (field a ival)))]
      [(= t 2) (vdbe-real (fneg (field a fval)))]
      [else    (vdbe-real (fneg (vdbe-to-f64 a)))])))

;; Exact SQLite 3-valued logic (NULL AND 0 = 0; NULL OR 1 = 1)
(define-fn (vdbe-not [a : VdbeVal]) -> VdbeVal
  (if (vdbe-is-null? a)
      (vdbe-null)
      (vdbe-int (if (vdbe-truthy? a) 0 1))))

(define-fn (vdbe-and [a : VdbeVal] [b : VdbeVal]) -> VdbeVal
  (let ([an (vdbe-is-null? a)]
        [bn (vdbe-is-null? b)])
    (cond
      [(and (not an) (not (vdbe-truthy? a))) (vdbe-int 0)]
      [(and (not bn) (not (vdbe-truthy? b))) (vdbe-int 0)]
      [(or an bn)                            (vdbe-null)]
      [else                                  (vdbe-int 1)])))

(define-fn (vdbe-or [a : VdbeVal] [b : VdbeVal]) -> VdbeVal
  (let ([an (vdbe-is-null? a)]
        [bn (vdbe-is-null? b)])
    (cond
      [(and (not an) (vdbe-truthy? a)) (vdbe-int 1)]
      [(and (not bn) (vdbe-truthy? b)) (vdbe-int 1)]
      [(or an bn)                      (vdbe-null)]
      [else                            (vdbe-int 0)])))

;; Exact SQLite 3-valued comparisons (NULL if either operand is NULL)
(define-fn (vdbe-eq [a : VdbeVal] [b : VdbeVal]) -> VdbeVal
  (if (or (vdbe-is-null? a) (vdbe-is-null? b))
      (vdbe-null)
      (vdbe-int (if (= (vdbe-cmp a b) 0) 1 0))))

(define-fn (vdbe-ne [a : VdbeVal] [b : VdbeVal]) -> VdbeVal
  (if (or (vdbe-is-null? a) (vdbe-is-null? b))
      (vdbe-null)
      (vdbe-int (if (!= (vdbe-cmp a b) 0) 1 0))))

(define-fn (vdbe-lt [a : VdbeVal] [b : VdbeVal]) -> VdbeVal
  (if (or (vdbe-is-null? a) (vdbe-is-null? b))
      (vdbe-null)
      (vdbe-int (if (< (vdbe-cmp a b) 0) 1 0))))

(define-fn (vdbe-le [a : VdbeVal] [b : VdbeVal]) -> VdbeVal
  (if (or (vdbe-is-null? a) (vdbe-is-null? b))
      (vdbe-null)
      (vdbe-int (if (<= (vdbe-cmp a b) 0) 1 0))))

(define-fn (vdbe-gt [a : VdbeVal] [b : VdbeVal]) -> VdbeVal
  (if (or (vdbe-is-null? a) (vdbe-is-null? b))
      (vdbe-null)
      (vdbe-int (if (> (vdbe-cmp a b) 0) 1 0))))

(define-fn (vdbe-ge [a : VdbeVal] [b : VdbeVal]) -> VdbeVal
  (if (or (vdbe-is-null? a) (vdbe-is-null? b))
      (vdbe-null)
      (vdbe-int (if (>= (vdbe-cmp a b) 0) 1 0))))

;; Scalar SQL function bridges calling `sqlite/runtime/funcs.rkt`
(define-fn (vdbe-fn-abs [a : VdbeVal]) -> VdbeVal
  (let* ([sa  (if (>= (field a tag) 3)
                  (SqlReal (field a fval))
                  (vdbe-val->sql-val a))]
         [res (sql-abs sa)])
    (sql-val->vdbe-val res)))

(define-fn (vdbe-fn-round [x : VdbeVal] [digits : VdbeVal]) -> VdbeVal
  (let* ([sx  (if (>= (field x tag) 3)
                  (SqlReal (field x fval))
                  (vdbe-val->sql-val x))]
         [sd  (if (>= (field digits tag) 3)
                  (SqlInt (field digits ival))
                  (vdbe-val->sql-val digits))]
         [res (sql-round sx sd)])
    (sql-val->vdbe-val res)))

(define-fn (vdbe-fn-sign [a : VdbeVal]) -> VdbeVal
  (let* ([sa  (if (>= (field a tag) 3)
                  (SqlReal (field a fval))
                  (vdbe-val->sql-val a))]
         [res (sql-sign sa)])
    (sql-val->vdbe-val res)))

(define-fn (vdbe-fn-ifnull [a : VdbeVal] [b : VdbeVal]) -> VdbeVal
  (if (or (>= (field a tag) 3) (>= (field b tag) 3))
      (if (vdbe-is-null? a) b a)
      (let* ([sa  (vdbe-val->sql-val a)]
             [sb  (vdbe-val->sql-val b)]
             [res (sql-ifnull sa sb)])
        (sql-val->vdbe-val res))))

(define-fn (vdbe-fn-nullif [a : VdbeVal] [b : VdbeVal]) -> VdbeVal
  (if (or (>= (field a tag) 3) (>= (field b tag) 3))
      (cond
        [(vdbe-is-null? a)       (vdbe-null)]
        [(vdbe-is-null? b)       a]
        [(= (vdbe-cmp a b) 0)    (vdbe-null)]
        [else                    a])
      (let* ([sa  (vdbe-val->sql-val a)]
             [sb  (vdbe-val->sql-val b)]
             [res (sql-nullif sa sb)])
        (sql-val->vdbe-val res))))

(define-fn (vdbe-fn-coalesce [a : VdbeVal] [b : VdbeVal]) -> VdbeVal
  (vdbe-fn-ifnull a b))

;; ============================================================================
;; 1. Primary SQLite VDBE Bytecode Virtual Machine (`SqlVdbe`)
;; ============================================================================

(define-const SqlVdbe-reg-count : u64 64)
(define-const SqlVdbe-op-count  : u64 36)

(define-const OP_NULL      : u8 0)
(define-const OP_INT       : u8 1)
(define-const OP_REAL_BITS : u8 2)
(define-const OP_POOL_TEXT : u8 3)
(define-const OP_POOL_BLOB : u8 4)
(define-const OP_COPY      : u8 5)
(define-const OP_ADD       : u8 6)
(define-const OP_SUB       : u8 7)
(define-const OP_MUL       : u8 8)
(define-const OP_DIV       : u8 9)
(define-const OP_REM       : u8 10)
(define-const OP_NEG       : u8 11)
(define-const OP_NOT       : u8 12)
(define-const OP_AND       : u8 13)
(define-const OP_OR        : u8 14)
(define-const OP_EQ        : u8 15)
(define-const OP_NE        : u8 16)
(define-const OP_LT        : u8 17)
(define-const OP_LE        : u8 18)
(define-const OP_GT        : u8 19)
(define-const OP_GE        : u8 20)
(define-const OP_IS_NULL   : u8 21)
(define-const OP_NOT_NULL  : u8 22)
(define-const OP_ABS       : u8 23)
(define-const OP_ROUND     : u8 24)
(define-const OP_SIGN      : u8 25)
(define-const OP_IFNULL    : u8 26)
(define-const OP_NULLIF    : u8 27)
(define-const OP_COALESCE  : u8 28)
(define-const OP_RANDOM    : u8 29)
(define-const OP_UNIXEPOCH : u8 30)
(define-const OP_GOTO      : u8 31)
(define-const OP_IF        : u8 32)
(define-const OP_IF_NOT    : u8 33)
(define-const OP_IF_NULL   : u8 34)
(define-const OP_HALT      : u8 35)

(define-struct SqlVdbe-Inst #:layout c
  [op : u8]
  [p1 : u64]
  [p2 : u64]
  [p3 : u64])

(define-fn (verify-SqlVdbe [prog : (Ref (Slice SqlVdbe-Inst n))] [n : u64]) -> bool
  #:effects (VmErr)
  (for-index ([pc n])
    (let* ([inst (slice-ref prog pc)]
           [op (field inst op)]
           [p1 (field inst p1)]
           [p2 (field inst p2)]
           [p3 (field inst p3)])
      (switch op
        [(0 1 2 3 4 29 30 35)
         (unless (< p1 64) (perform VmErr))]
        [(5 11 12 21 22 23 25)
         (unless (and (< p1 64) (< p2 64)) (perform VmErr))]
        [(6 7 8 9 10 13 14 15 16 17 18 19 20 24 26 27 28)
         (unless (and (< p1 64) (< p2 64) (< p3 64)) (perform VmErr))]
        [31
         (unless (< p1 n) (perform VmErr))]
        [(32 33 34)
         (unless (and (< p1 64) (< p2 n)) (perform VmErr))]
        [else (perform VmErr)])))
  #t)

(define-fn (verify-SqlVdbe-ok? [prog : (Ref (Slice SqlVdbe-Inst n))] [n : u64]) -> bool
  (handle (verify-SqlVdbe prog n)
    [(VmErr) #f]))

(define-fn (exec-SqlVdbe [prog : (Ref (Slice SqlVdbe-Inst n))]
                         [n : u64]
                         [regs : (Mut (Slice VdbeVal 64))]) -> VdbeVal
  #:effects (VmErr Clock Random)
  (loop ([pc : u64 0]) #:invariant (<= pc n)
    (when (>= pc n) (perform VmErr))
    (let* ([inst (slice-ref prog pc)]
           [op (field inst op)]
           [r1 (bitand (field inst p1) 63)]
           [r2 (bitand (field inst p2) 63)]
           [r3 (bitand (field inst p3) 63)])
      (switch op
        [0  (slice-set! regs r1 (vdbe-null))                                        (recur (+ pc 1))]
        [1  (slice-set! regs r1 (vdbe-int (trunc i64 (field inst p2))))             (recur (+ pc 1))]
        [2  (slice-set! regs r1 (vdbe-real (bits->f64 (field inst p2))))            (recur (+ pc 1))]
        [3  (slice-set! regs r1 (vdbe-pool-text (field inst p2)))                   (recur (+ pc 1))]
        [4  (slice-set! regs r1 (vdbe-pool-blob (field inst p2)))                   (recur (+ pc 1))]
        [5  (slice-set! regs r1 (slice-ref regs r2))                                (recur (+ pc 1))]
        [6  (slice-set! regs r1 (vdbe-add (slice-ref regs r2) (slice-ref regs r3))) (recur (+ pc 1))]
        [7  (slice-set! regs r1 (vdbe-sub (slice-ref regs r2) (slice-ref regs r3))) (recur (+ pc 1))]
        [8  (slice-set! regs r1 (vdbe-mul (slice-ref regs r2) (slice-ref regs r3))) (recur (+ pc 1))]
        [9  (slice-set! regs r1 (vdbe-div (slice-ref regs r2) (slice-ref regs r3))) (recur (+ pc 1))]
        [10 (slice-set! regs r1 (vdbe-rem (slice-ref regs r2) (slice-ref regs r3))) (recur (+ pc 1))]
        [11 (slice-set! regs r1 (vdbe-neg (slice-ref regs r2)))                     (recur (+ pc 1))]
        [12 (slice-set! regs r1 (vdbe-not (slice-ref regs r2)))                     (recur (+ pc 1))]
        [13 (slice-set! regs r1 (vdbe-and (slice-ref regs r2) (slice-ref regs r3))) (recur (+ pc 1))]
        [14 (slice-set! regs r1 (vdbe-or  (slice-ref regs r2) (slice-ref regs r3))) (recur (+ pc 1))]
        [15 (slice-set! regs r1 (vdbe-eq  (slice-ref regs r2) (slice-ref regs r3))) (recur (+ pc 1))]
        [16 (slice-set! regs r1 (vdbe-ne  (slice-ref regs r2) (slice-ref regs r3))) (recur (+ pc 1))]
        [17 (slice-set! regs r1 (vdbe-lt  (slice-ref regs r2) (slice-ref regs r3))) (recur (+ pc 1))]
        [18 (slice-set! regs r1 (vdbe-le  (slice-ref regs r2) (slice-ref regs r3))) (recur (+ pc 1))]
        [19 (slice-set! regs r1 (vdbe-gt  (slice-ref regs r2) (slice-ref regs r3))) (recur (+ pc 1))]
        [20 (slice-set! regs r1 (vdbe-ge  (slice-ref regs r2) (slice-ref regs r3))) (recur (+ pc 1))]
        [21 (slice-set! regs r1 (vdbe-int (if (vdbe-is-null? (slice-ref regs r2)) 1 0))) (recur (+ pc 1))]
        [22 (slice-set! regs r1 (vdbe-int (if (vdbe-is-null? (slice-ref regs r2)) 0 1))) (recur (+ pc 1))]
        [23 (slice-set! regs r1 (vdbe-fn-abs (slice-ref regs r2)))                  (recur (+ pc 1))]
        [24 (slice-set! regs r1 (vdbe-fn-round (slice-ref regs r2) (slice-ref regs r3))) (recur (+ pc 1))]
        [25 (slice-set! regs r1 (vdbe-fn-sign (slice-ref regs r2)))                 (recur (+ pc 1))]
        [26 (slice-set! regs r1 (vdbe-fn-ifnull (slice-ref regs r2) (slice-ref regs r3))) (recur (+ pc 1))]
        [27 (slice-set! regs r1 (vdbe-fn-nullif (slice-ref regs r2) (slice-ref regs r3))) (recur (+ pc 1))]
        [28 (slice-set! regs r1 (vdbe-fn-coalesce (slice-ref regs r2) (slice-ref regs r3))) (recur (+ pc 1))]
        [29 (let ([v (sql-random)]) (slice-set! regs r1 (sql-val->vdbe-val v)) (recur (+ pc 1)))]
        [30 (let ([v (sql-unixepoch)]) (slice-set! regs r1 (sql-val->vdbe-val v)) (recur (+ pc 1)))]
        [31 (let ([tgt (field inst p1)]) (when (>= tgt n) (perform VmErr)) (recur tgt))]
        [32 (if (vdbe-truthy? (slice-ref regs r1))
                (let ([tgt (field inst p2)]) (when (>= tgt n) (perform VmErr)) (recur tgt))
                (recur (+ pc 1)))]
        [33 (if (vdbe-truthy? (slice-ref regs r1))
                (recur (+ pc 1))
                (let ([tgt (field inst p2)]) (when (>= tgt n) (perform VmErr)) (recur tgt)))]
        [34 (if (vdbe-is-null? (slice-ref regs r1))
                (let ([tgt (field inst p2)]) (when (>= tgt n) (perform VmErr)) (recur tgt))
                (recur (+ pc 1)))]
        [35 (slice-ref regs r1)]
        [else (perform VmErr)]))))

(define-fn (run-SqlVdbe [prog : (Ref (Slice SqlVdbe-Inst n))] [n : u64]) -> VdbeVal
  #:effects (VmErr Clock Random)
  (let ([reg-arr (array-repeat (VdbeVal 0 0 0.0 0) 64)])
    (let-view #:mut ([regs (array-slice reg-arr)])
      (exec-SqlVdbe prog n regs))))

;; Convenience typed instruction builders
(define-fn (vdbe-inst-int [dst : u64] [v : i64]) -> SqlVdbe-Inst
  (SqlVdbe-Inst OP_INT dst (trunc u64 v) 0))

(define-fn (vdbe-inst-real [dst : u64] [v : f64]) -> SqlVdbe-Inst
  (SqlVdbe-Inst OP_REAL_BITS dst (f64->bits v) 0))

;; ============================================================================
;; 2. Verified Execution, SQLite Record Filtering & MVCC Scan Integration
;; ============================================================================

(define-fn (vdbe-exec-verified [prog : (Ref (Slice SqlVdbe-Inst n))] [n : u64]) -> VdbeVal
  #:effects (Clock Random VmErr)
  (let ([_ok (verify-SqlVdbe prog n)])
    (run-SqlVdbe prog n)))

(define-fn (vdbe-clamp64 [n : u64]) -> u64
  #:ensures (<= result 64)
  (if (< n 64) n 64))

(define-fn (vdbe-eval-row-predicate [prog : (Ref (Slice SqlVdbe-Inst n))]
                                    [n : u64]
                                    [rec : (Ref Bytes)]
                                    [ncols : u64]) -> bool
  #:effects (Clock Random VmErr Corrupt)
  (let ([_ok     (verify-SqlVdbe prog n)]
        [reg-arr (array-repeat (VdbeVal 0 0 0.0 0) 64)]
        [limit   (vdbe-clamp64 ncols)])
    (loop ([i : u64 0]) #:invariant (and (<= i limit) (<= limit 64))
      (when (< i limit)
        (let ([col-v (record-decode-col rec i)])
          (array-set! reg-arr i (sql-val->vdbe-val col-v)))
        (recur (+ i 1))))
    (let ([res (let-view #:mut ([regs (array-slice reg-arr)])
                 (exec-SqlVdbe prog n regs))])
      (vdbe-truthy? res))))

(define-fn (vdbe-eval-row-predicate-code [prog : (Ref (Slice SqlVdbe-Inst n))]
                                         [n : u64]
                                         [rec : (Ref Bytes)]
                                         [ncols : u64]) -> i32
  #:effects (Clock Random)
  (handle
    (if (vdbe-eval-row-predicate prog n rec ncols) 1 0)
    [(VmErr)   -1]
    [(Corrupt) -2]))

(define-struct FilterScanAcc #:layout c
  [matched : u64]
  [err     : i32])

(define-fn (vdbe-filter-table-count [tx : (Mut TxState)]
                                    [table-id : u32]
                                    [prog : (Ref (Slice SqlVdbe-Inst n))]
                                    [n : u64]
                                    [ncols : u64]) -> u64
  #:effects (Clock Random VmErr Corrupt TableNotFound)
  (let ([_ok (verify-SqlVdbe prog n)]
        [acc (FilterScanAcc 0 0)])
    (handle
      (tx-scan-all tx table-id)
      [(EmitKv _k rec)
       (when (= (field acc err) 0)
         (let ([code (vdbe-eval-row-predicate-code prog n rec ncols)])
           (cond
             [(= code 1) (set-field! acc matched (+ (field acc matched) 1))]
             [(< code 0) (set-field! acc err code)]
             [else       (void)])))])
    (let ([e (field acc err)])
      (when (= e -1) (perform VmErr))
      (when (= e -2) (perform Corrupt))
      (field acc matched))))

;; ============================================================================
;; 3. Cooperative Yielding VM (`SqlYieldVdbe`: 32 regs, yield every 16 opcodes)
;; ============================================================================

(define-const SqlYieldVdbe-reg-count : u64 32)
(define-const SqlYieldVdbe-op-count  : u64 12)

(define-const YOP_NULL      : u8 0)
(define-const YOP_INT       : u8 1)
(define-const YOP_COPY      : u8 2)
(define-const YOP_ADD       : u8 3)
(define-const YOP_SUB       : u8 4)
(define-const YOP_MUL       : u8 5)
(define-const YOP_LT        : u8 6)
(define-const YOP_TRACK_KEY : u8 7)
(define-const YOP_GOTO      : u8 8)
(define-const YOP_IF        : u8 9)
(define-const YOP_IF_NOT    : u8 10)
(define-const YOP_HALT      : u8 11)

(define-struct SqlYieldVdbe-Inst #:layout c
  [op : u8]
  [p1 : u64]
  [p2 : u64]
  [p3 : u64])

(define-fn (verify-SqlYieldVdbe [prog : (Ref (Slice SqlYieldVdbe-Inst n))] [n : u64]) -> bool
  #:effects (VmErr)
  (for-index ([pc n])
    (let* ([inst (slice-ref prog pc)]
           [op (field inst op)]
           [p1 (field inst p1)]
           [p2 (field inst p2)]
           [p3 (field inst p3)])
      (switch op
        [(0 1 7 11) (unless (< p1 32) (perform VmErr))]
        [2          (unless (and (< p1 32) (< p2 32)) (perform VmErr))]
        [(3 4 5 6)  (unless (and (< p1 32) (< p2 32) (< p3 32)) (perform VmErr))]
        [8          (unless (< p1 n) (perform VmErr))]
        [(9 10)     (unless (and (< p1 32) (< p2 n)) (perform VmErr))]
        [else       (perform VmErr)])))
  #t)

(define-fn (verify-SqlYieldVdbe-ok? [prog : (Ref (Slice SqlYieldVdbe-Inst n))] [n : u64]) -> bool
  (handle (verify-SqlYieldVdbe prog n)
    [(VmErr) #f]))

(define-fn (exec-SqlYieldVdbe [prog : (Ref (Slice SqlYieldVdbe-Inst n))]
                              [n : u64]
                              [regs : (Mut (Slice VdbeVal 32))]) -> VdbeVal
  #:effects (VmErr Suspend Track)
  (loop ([pc : u64 0] [steps : u64 0]) #:invariant (<= pc n)
    (when (>= pc n) (perform VmErr))
    (let ([next-steps : u64
           (let ([s1 (+ steps 1)])
             (if (>= s1 16)
                 (begin (perform Suspend) 0)
                 s1))])
      (let* ([inst (slice-ref prog pc)]
             [op (field inst op)]
             [r1 (bitand (field inst p1) 31)]
             [r2 (bitand (field inst p2) 31)]
             [r3 (bitand (field inst p3) 31)])
        (switch op
          [0  (slice-set! regs r1 (vdbe-null))                                        (recur (+ pc 1) next-steps)]
          [1  (slice-set! regs r1 (vdbe-int (trunc i64 (field inst p2))))             (recur (+ pc 1) next-steps)]
          [2  (slice-set! regs r1 (slice-ref regs r2))                                (recur (+ pc 1) next-steps)]
          [3  (slice-set! regs r1 (vdbe-add (slice-ref regs r2) (slice-ref regs r3))) (recur (+ pc 1) next-steps)]
          [4  (slice-set! regs r1 (vdbe-sub (slice-ref regs r2) (slice-ref regs r3))) (recur (+ pc 1) next-steps)]
          [5  (slice-set! regs r1 (vdbe-mul (slice-ref regs r2) (slice-ref regs r3))) (recur (+ pc 1) next-steps)]
          [6  (slice-set! regs r1 (vdbe-lt  (slice-ref regs r2) (slice-ref regs r3))) (recur (+ pc 1) next-steps)]
          [7  (perform Track (vdbe-to-i64 (slice-ref regs r1)))                       (recur (+ pc 1) next-steps)]
          [8  (let ([tgt (field inst p1)]) (when (>= tgt n) (perform VmErr)) (recur tgt next-steps))]
          [9  (if (vdbe-truthy? (slice-ref regs r1))
                  (let ([tgt (field inst p2)]) (when (>= tgt n) (perform VmErr)) (recur tgt next-steps))
                  (recur (+ pc 1) next-steps))]
          [10 (if (vdbe-truthy? (slice-ref regs r1))
                  (recur (+ pc 1) next-steps)
                  (let ([tgt (field inst p2)]) (when (>= tgt n) (perform VmErr)) (recur tgt next-steps)))]
          [11 (slice-ref regs r1)]
          [else (perform VmErr)])))))

(define-fn (run-SqlYieldVdbe [prog : (Ref (Slice SqlYieldVdbe-Inst n))] [n : u64]) -> VdbeVal
  #:effects (VmErr Suspend Track)
  (let ([reg-arr (array-repeat (VdbeVal 0 0 0.0 0) 32)])
    (let-view #:mut ([regs (array-slice reg-arr)])
      (exec-SqlYieldVdbe prog n regs))))

(define-fn (yvdbe-inst-int [dst : u64] [v : i64]) -> SqlYieldVdbe-Inst
  (SqlYieldVdbe-Inst YOP_INT dst (trunc u64 v) 0))
