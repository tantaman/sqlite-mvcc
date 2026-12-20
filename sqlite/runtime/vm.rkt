#lang db/vm

;; SQLite VDBE Bytecode Virtual Machine (`#lang db/vm`).
;;
;; Generates FOUR synchronized artifacts from single declarative VM definitions:
;;   1. Instruction structs (`SqlVdbe-Inst`, `SqlYieldVdbe-Inst`) + opcode tags
;;   2. Bytecode verifiers (`verify-SqlVdbe`, `verify-SqlVdbe-ok?`,
;;      `verify-SqlYieldVdbe`, `verify-SqlYieldVdbe-ok?`)
;;   3. Dispatch loops (`exec-SqlVdbe`, `run-SqlVdbe`, `exec-SqlYieldVdbe`,
;;      `run-SqlYieldVdbe`) with power-of-two masked register files proven in
;;      bounds by Z3 QF_BV with ZERO per-operand runtime bounds checks
;;   4. EXPLAIN formatters (`explain-SqlVdbe`, `explain-SqlVdbe->string`,
;;      `explain-SqlYieldVdbe`, `explain-SqlYieldVdbe->string`, also in `explain`
;;      submodule)
;;
;; Uses plain-data `VdbeVal` registers for O(1) zero-allocation register moves
;; and arithmetic, converting seamlessly to/from `SqlVal` and real SQLite 3
;; binary records (`sqlite/format.rkt`) and MVCC scans (`sqlite/mvcc.rkt`).

(require db/func/effects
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
 ;; SqlVdbe instruction struct, constants, verifier, interpreter & EXPLAIN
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
 SqlVdbe-opcode-table
 explain-SqlVdbe
 explain-SqlVdbe->string
 ;; Instruction builder helpers
 vdbe-inst-int
 vdbe-inst-real
 ;; Verified execution & SQLite record / MVCC table filter helpers
 vdbe-exec-verified
 vdbe-eval-row-predicate
 vdbe-filter-table-count
 ;; Cooperative yielding VDBE VM (#:reg-count 32, #:yield-interval 16, Suspend + Track)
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
 SqlYieldVdbe-opcode-table
 explain-SqlYieldVdbe
 explain-SqlYieldVdbe->string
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

;; Conversions between `VdbeVal` and `SqlVal` (`sqlite/value.rkt`)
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

;; Exact SQLite 3-valued logic (NULL AND 0 = 0; NULL OR 1 = 1!)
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

;; Scalar SQL function bridges calling `sqlite/funcs.rkt`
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
  (if (or (>= (field a tag) 3) (>= (field b tag) 3))
      (if (vdbe-is-null? a) b a)
      (let* ([sa  (vdbe-val->sql-val a)]
             [sb  (vdbe-val->sql-val b)]
             [res (sql-coalesce2 sa sb)])
        (sql-val->vdbe-val res))))

;; ============================================================================
;; 1. Primary SQLite VDBE Bytecode Virtual Machine (`SqlVdbe`)
;; ============================================================================

(define-vm SqlVdbe
  #:reg-type VdbeVal
  #:reg-count 64
  #:reg-init (VdbeVal 0 0 0.0 0)
  #:abort VmErr
  #:effects (Clock Random)

  ;; --- Constants & Register Moves ---
  (opcode OP_NULL ([dst : reg]) #:flags (pure)
    (reg-set! dst (vdbe-null)))

  (opcode OP_INT ([dst : reg] [val : imm-i64]) #:flags (pure)
    (reg-set! dst (vdbe-int val)))

  (opcode OP_REAL_BITS ([dst : reg] [bits : imm-u64]) #:flags (pure)
    (reg-set! dst (vdbe-real (bits->f64 bits))))

  (opcode OP_POOL_TEXT ([dst : reg] [idx : imm-u64]) #:flags (pure)
    (reg-set! dst (vdbe-pool-text idx)))

  (opcode OP_POOL_BLOB ([dst : reg] [idx : imm-u64]) #:flags (pure)
    (reg-set! dst (vdbe-pool-blob idx)))

  (opcode OP_COPY ([dst : reg] [src : reg]) #:flags (pure)
    (reg-set! dst (reg-ref src)))

  ;; --- Arithmetic (NULL propagation & Int/Real promotion) ---
  (opcode OP_ADD ([dst : reg] [a : reg] [b : reg]) #:flags (pure)
    (reg-set! dst (vdbe-add (reg-ref a) (reg-ref b))))

  (opcode OP_SUB ([dst : reg] [a : reg] [b : reg]) #:flags (pure)
    (reg-set! dst (vdbe-sub (reg-ref a) (reg-ref b))))

  (opcode OP_MUL ([dst : reg] [a : reg] [b : reg]) #:flags (pure)
    (reg-set! dst (vdbe-mul (reg-ref a) (reg-ref b))))

  (opcode OP_DIV ([dst : reg] [a : reg] [b : reg]) #:flags (pure)
    (reg-set! dst (vdbe-div (reg-ref a) (reg-ref b))))

  (opcode OP_REM ([dst : reg] [a : reg] [b : reg]) #:flags (pure)
    (reg-set! dst (vdbe-rem (reg-ref a) (reg-ref b))))

  (opcode OP_NEG ([dst : reg] [src : reg]) #:flags (pure)
    (reg-set! dst (vdbe-neg (reg-ref src))))

  ;; --- 3-Valued SQL Logic ---
  (opcode OP_NOT ([dst : reg] [src : reg]) #:flags (pure)
    (reg-set! dst (vdbe-not (reg-ref src))))

  (opcode OP_AND ([dst : reg] [a : reg] [b : reg]) #:flags (pure)
    (reg-set! dst (vdbe-and (reg-ref a) (reg-ref b))))

  (opcode OP_OR ([dst : reg] [a : reg] [b : reg]) #:flags (pure)
    (reg-set! dst (vdbe-or (reg-ref a) (reg-ref b))))

  ;; --- 3-Valued Comparisons & Null Checks ---
  (opcode OP_EQ ([dst : reg] [a : reg] [b : reg]) #:flags (pure)
    (reg-set! dst (vdbe-eq (reg-ref a) (reg-ref b))))

  (opcode OP_NE ([dst : reg] [a : reg] [b : reg]) #:flags (pure)
    (reg-set! dst (vdbe-ne (reg-ref a) (reg-ref b))))

  (opcode OP_LT ([dst : reg] [a : reg] [b : reg]) #:flags (pure)
    (reg-set! dst (vdbe-lt (reg-ref a) (reg-ref b))))

  (opcode OP_LE ([dst : reg] [a : reg] [b : reg]) #:flags (pure)
    (reg-set! dst (vdbe-le (reg-ref a) (reg-ref b))))

  (opcode OP_GT ([dst : reg] [a : reg] [b : reg]) #:flags (pure)
    (reg-set! dst (vdbe-gt (reg-ref a) (reg-ref b))))

  (opcode OP_GE ([dst : reg] [a : reg] [b : reg]) #:flags (pure)
    (reg-set! dst (vdbe-ge (reg-ref a) (reg-ref b))))

  (opcode OP_IS_NULL ([dst : reg] [src : reg]) #:flags (pure)
    (reg-set! dst (vdbe-int (if (vdbe-is-null? (reg-ref src)) 1 0))))

  (opcode OP_NOT_NULL ([dst : reg] [src : reg]) #:flags (pure)
    (reg-set! dst (vdbe-int (if (vdbe-is-null? (reg-ref src)) 0 1))))

  ;; --- Scalar SQL Functions (calling `sqlite/funcs`) ---
  (opcode OP_ABS ([dst : reg] [src : reg]) #:flags (pure)
    (reg-set! dst (vdbe-fn-abs (reg-ref src))))

  (opcode OP_ROUND ([dst : reg] [x : reg] [digits : reg]) #:flags (pure)
    (reg-set! dst (vdbe-fn-round (reg-ref x) (reg-ref digits))))

  (opcode OP_SIGN ([dst : reg] [src : reg]) #:flags (pure)
    (reg-set! dst (vdbe-fn-sign (reg-ref src))))

  (opcode OP_IFNULL ([dst : reg] [a : reg] [b : reg]) #:flags (pure)
    (reg-set! dst (vdbe-fn-ifnull (reg-ref a) (reg-ref b))))

  (opcode OP_NULLIF ([dst : reg] [a : reg] [b : reg]) #:flags (pure)
    (reg-set! dst (vdbe-fn-nullif (reg-ref a) (reg-ref b))))

  (opcode OP_COALESCE ([dst : reg] [a : reg] [b : reg]) #:flags (pure)
    (reg-set! dst (vdbe-fn-coalesce (reg-ref a) (reg-ref b))))

  (opcode OP_RANDOM ([dst : reg]) #:flags (nondet)
    (let ([v (sql-random)])
      (reg-set! dst (sql-val->vdbe-val v))))

  (opcode OP_UNIXEPOCH ([dst : reg]) #:flags (nondet)
    (let ([v (sql-unixepoch)])
      (reg-set! dst (sql-val->vdbe-val v))))

  ;; --- Control Flow ---
  (opcode OP_GOTO ([target : jump]) #:flags (branch)
    (jump! target))

  (opcode OP_IF ([cond-r : reg] [target : jump]) #:flags (branch)
    (when (vdbe-truthy? (reg-ref cond-r))
      (jump! target)))

  (opcode OP_IF_NOT ([cond-r : reg] [target : jump]) #:flags (branch)
    (unless (vdbe-truthy? (reg-ref cond-r))
      (jump! target)))

  (opcode OP_IF_NULL ([cond-r : reg] [target : jump]) #:flags (branch)
    (when (vdbe-is-null? (reg-ref cond-r))
      (jump! target)))

  (opcode OP_HALT ([src : reg]) #:flags (halt)
    (halt! (reg-ref src))))

;; Convenience typed instruction builders
(define-fn (vdbe-inst-int [dst : u64] [v : i64]) -> SqlVdbe-Inst
  (SqlVdbe-Inst OP_INT dst (trunc u64 v) 0))

(define-fn (vdbe-inst-real [dst : u64] [v : f64]) -> SqlVdbe-Inst
  (SqlVdbe-Inst OP_REAL_BITS dst (f64->bits v) 0))

;; ============================================================================
;; 2. Verified Execution, SQLite Record Filtering & MVCC Scan Integration
;; ============================================================================

;; Verify bytecode with `verify-SqlVdbe`, then execute with `run-SqlVdbe`.
;; Propagates `Clock` and `Random` effects cleanly to the top-level runtime boundary.
(define-fn (vdbe-exec-verified [prog : (Ref (Slice SqlVdbe-Inst n))] [n : u64]) -> VdbeVal
  #:effects (Clock Random VmErr)
  (let ([_ok (verify-SqlVdbe prog n)])
    (run-SqlVdbe prog n)))

(define-fn (vdbe-clamp64 [n : u64]) -> u64
  #:ensures (<= result 64)
  (if (< n 64) n 64))

;; Decode columns `0..ncols-1` from a real SQLite 3 binary record (`sqlite/format`)
;; into registers `0..ncols-1`, run verified `SqlVdbe` bytecode filter, and return
;; truthiness of the halted register.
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

;; Helper returning i32 status code so `EmitKv` callback never aborts mid-scan:
;;   1 = predicate true, 0 = predicate false, -1 = VmErr, -2 = Corrupt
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

;; Scan an MVCC table inside `tx` (`sqlite/mvcc`), decoding each SQLite binary
;; record into `SqlVdbe` registers and counting rows matching `prog`.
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

(define-vm SqlYieldVdbe
  #:reg-type VdbeVal
  #:reg-count 32
  #:reg-init (VdbeVal 0 0 0.0 0)
  #:yield-interval 16
  #:abort VmErr
  #:effects (Suspend Track)

  (opcode YOP_NULL ([dst : reg]) #:flags (pure)
    (reg-set! dst (vdbe-null)))

  (opcode YOP_INT ([dst : reg] [val : imm-i64]) #:flags (pure)
    (reg-set! dst (vdbe-int val)))

  (opcode YOP_COPY ([dst : reg] [src : reg]) #:flags (pure)
    (reg-set! dst (reg-ref src)))

  (opcode YOP_ADD ([dst : reg] [a : reg] [b : reg]) #:flags (pure)
    (reg-set! dst (vdbe-add (reg-ref a) (reg-ref b))))

  (opcode YOP_SUB ([dst : reg] [a : reg] [b : reg]) #:flags (pure)
    (reg-set! dst (vdbe-sub (reg-ref a) (reg-ref b))))

  (opcode YOP_MUL ([dst : reg] [a : reg] [b : reg]) #:flags (pure)
    (reg-set! dst (vdbe-mul (reg-ref a) (reg-ref b))))

  (opcode YOP_LT ([dst : reg] [a : reg] [b : reg]) #:flags (pure)
    (reg-set! dst (vdbe-lt (reg-ref a) (reg-ref b))))

  (opcode YOP_TRACK_KEY ([key-r : reg]) #:flags (read)
    (perform Track (vdbe-to-i64 (reg-ref key-r))))

  (opcode YOP_GOTO ([target : jump]) #:flags (branch)
    (jump! target))

  (opcode YOP_IF ([cond-r : reg] [target : jump]) #:flags (branch)
    (when (vdbe-truthy? (reg-ref cond-r))
      (jump! target)))

  (opcode YOP_IF_NOT ([cond-r : reg] [target : jump]) #:flags (branch)
    (unless (vdbe-truthy? (reg-ref cond-r))
      (jump! target)))

  (opcode YOP_HALT ([src : reg]) #:flags (halt)
    (halt! (reg-ref src))))

(define-fn (yvdbe-inst-int [dst : u64] [v : i64]) -> SqlYieldVdbe-Inst
  (SqlYieldVdbe-Inst YOP_INT dst (trunc u64 v) 0))
