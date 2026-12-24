#lang bedrock

;; 0-Unsafe, Z3-Verified SQL AST Expression Evaluator (`sqlite/sql-expr-eval.rkt`).
;;
;; Evaluates materialized SQL expressions (`SqlExpr`) directly over Bedrock's
;; checked scalar, collation, affinity, extension, enum, and rich-type modules.
;;
;; Provides BOTH:
;;   1. Pure 0-effect fast paths (`sql-eval-pure-expr!`, `sql-eval-pure-where!`)
;;      with zero `handle` overhead, unboxed numeric/ROUND/integer evaluation,
;;      zero-copy SUBSTR slice predicates, zero-copy LIKE/GLOB, zero-copy raw-BLOB
;;      vector distances, and depth-0/depth-1 pre-bound column resolution.
;;   2. Full effectful evaluator (`sql-eval-expr!`, `sql-eval-where-truthy!`)
;;      for unbound columns, deeper scopes, subqueries, custom collations, UDFs,
;;      rich types, and SQL error diagnostics.

(require bedrock/std/vec
         bedrock/std/cstring
         bedrock/std/optional-box
         bedrock/std/bytes-sugar
         "../common/bytes.rkt"
         (only-in "../common/decimal.rkt" decimal-round decimal-f64-to-i64)
         "../grammar/sql-lexer-safe.rkt"
         "../grammar/sql-parser-ast.rkt"
         (only-in "../grammar/sql-parser-ddl.rkt" compute-affinity-span)
         "../common/sql-cell.rkt"
         "../sql-core/sql-tree.rkt"
         "../sql-core/sql-collation.rkt"
         "../sql-core/sql-enums.rkt"
         (only-in "../runtime/funcs.rkt"
                  FN_LENGTH FN_ABS FN_ROUND FN_TYPEOF FN_INSTR FN_SUBSTR FN_REPLACE FN_RANDOM)
         (only-in "../sql-core/sql-rich-types.rkt"
                  SUBTYPE_NONE SUBTYPE_BOOL SUBTYPE_UUID SUBTYPE_JSON
                  SUBTYPE_JSONB SUBTYPE_ENUM SUBTYPE_ARRAY
                  RichEnumLookup RichEnumFindByName RichEnumGetInfo
                  rich-val-cmp-fast rich-val-format-text! rich-type-name-is-rich?
                  rich-array-concat! rich-array-contains! rich-array-overlap!
                  rich-cast! rich-eval-builtin!)
         "../sql-core/sql-scope.rkt"
         (only-in "../sql-core/sql-plan-expr.rkt" sql-keeps-collation?)
         "../sql-core/sql-eval.rkt"
         (only-in "../common/sql-text.rkt" slice-utf8-skip)
         (only-in "../sql-core/sql-scalar.rkt" sql-integer-op! sql-substr-span!)
         (only-in "../format/value.rkt" sql-cmp-fields)
         (only-in "../sql-search/sql-vec-funcs.rkt" vec-eval-pure-2-fast!)
         (only-in "../sql-core/sql-builtin.rkt"
                  ScalarCompare sql-builtin! sql-builtin-0! sql-builtin-1! sql-builtin-2! sql-builtin-3!
                  sql-concat-2!)
         (only-in "../ext/ext-api.rkt" ExtClockMillis ExtLocalOffset ext-run! ext-printf! ext-printf-id?))

(provide SqlEvalCtx
         EvalResolveCol EvalAggOrWin EvalSubq EvalCallSpecial EvalCallSpecial2 EvalSetError
         sql-eval-pure-expr! sql-eval-pure-where!
         sql-eval-expr! sql-eval-where-truthy!)

(define-const EV_SQLITE_ERROR              : i32 1)
(define-const EV_SQLITE_TOOBIG             : i32 18)
(define-const EV_SQLITE_CONSTRAINT_TRIGGER : i32 1811)
(define-const EV_MAX_EXPR_DEPTH            : i32 1000)
(define-const EV_RAISE_IGNORE              : i32 1001)

;; Per-evaluation context shared across recursive calls without extra registers.
(define-struct SqlEvalCtx #:layout c
  [scope-id     : u64]
  [cols-key     : u64]
  [rowid        : i64]
  [rowid1       : i64]
  [max-len      : u64]
  [udf-mask     : u64]
  [has-rowid    : bool]
  [has-rowid1   : bool]
  [has-enums    : bool]
  [has-agg-win  : bool]
  [allow-params : bool])

(define-fn (udf-overrides-id? [ctx : (Ref SqlEvalCtx)] [id : u32]) -> bool #:inline always
  (let ([bit : u64 (if (< id 64) (shl 1 (zext u64 id)) 1)])
    (!= (bitand (field ctx udf-mask) bit) 0)))

;; Resolve an `EXPR_COL` against the current `EvalScope` (and populate fast bind cache).
;; Returns 1 if resolved (writing owned cell to `out`), 0 if not found, -1 if ambiguous.
(define-effect (EvalResolveCol [e : (Ref SqlExpr)] [out : (Mut SqlResultCell)]) -> i32 #:call)

;; Substitute a precomputed aggregate or window result for `e`. Returns `#t` if matched.
(define-effect (EvalAggOrWin [e : (Ref SqlExpr)] [out : (Mut SqlResultCell)]) -> bool #:call)

;; Evaluate `EXPR_SUBQ`, `EXPR_EXISTS`, or `EXPR_IN_SUBQ` at current recursion depth.
;; Returns `#t` on success (`out` populated), `#f` if an error was recorded on `ExecEnv`.
(define-effect (EvalSubq [e : (Ref SqlExpr)] [depth : i32] [out : (Mut SqlResultCell)]) -> bool #:call)

;; Try custom scalar UDF, FTS/VEC scalar function, or 0-arg connection info function.
;; Returns 1 if handled OK (`out` populated), 0 to fall through to standard builtins, -1 on error.
(define-effect (EvalCallSpecial [e : (Ref SqlExpr)]
                                [args : (Ref (Slice SqlResultCell argc))] [argc : u64]
                                [depth : i32]
                                [out : (Mut SqlResultCell)]) -> i32 #:call)

;; Zero-copy 2-arg fast path for custom UDFs and FTS/VEC scalar functions (e.g. `vec_distance_cosine`).
(define-effect (EvalCallSpecial2 [e : (Ref SqlExpr)]
                                 [a0 : (Ref SqlResultCell)] [a1 : (Ref SqlResultCell)]
                                 [depth : i32]
                                 [out : (Mut SqlResultCell)]) -> i32 #:call)

;; Record an error code + message (and optional `raise-rollback` flag) on `ExecEnv`.
(define-effect (EvalSetError [code : i32] [msg : (Ref (Slice u8 n))] [n : u64]
                             [raise-rollback : bool]) -> Unit #:call)

;; ============================================================================
;; Helpers
;; ============================================================================

(define-fn (cell-int [x : i64]) -> SqlResultCell #:inline always
  (SqlResultCell SQLITE_INTEGER #f 0 #f (ValNum #:i x)
                 (vec-into-boxed-slice (vec-new #:types (u8)))))

(define-fn (cell-real [x : f64]) -> SqlResultCell #:inline always
  (SqlResultCell SQLITE_FLOAT #f 0 #f (ValNum #:f x)
                 (vec-into-boxed-slice (vec-new #:types (u8)))))

(define-fn (cell-bool [b : bool]) -> SqlResultCell #:inline always
  (SqlResultCell SQLITE_INTEGER #f SUBTYPE_BOOL #f (ValNum #:i (if b 1 0))
                 (vec-into-boxed-slice (vec-new #:types (u8)))))

(define-fn (cell-text-lit [b : Bytes]) -> SqlResultCell #:inline always
  (let-view ([(s n) (bytes-slice b)])
    (sql-result-copy SQLITE_TEXT 0 s n)))

(define-fn (fast-col-bound? [e : (Ref SqlExpr)] [ctx : (Ref SqlEvalCtx)]) -> bool #:inline always
  (and (= (field e kind) EXPR_COL)
       (!= (field ctx scope-id) 0)
       (= (field e bind-scope-id) (field ctx scope-id))
       (= (field e bind-cols-key) (field ctx cols-key))))

(define-fn (emit-err-lit! [code : i32] [lit : Bytes] [rollback : bool]) -> Unit
  #:inline never
  #:effects (EvalSetError)
  (let-view ([(s n) (bytes-slice lit)])
    (perform EvalSetError code s n rollback)))

(define-fn (emit-err-buf! [code : i32] [buf : (Ref (Slice u8 cap))] [cap : u64]
                          [fallback : Bytes]) -> Unit
  #:effects (EvalSetError)
  (let ([len (loop ([i : u64 0]) #:invariant (<= i cap)
               (if (and (< i cap) (!= (slice-ref buf i) 0))
                   (recur (+! i 1))
                   i))])
    (if (and (> len 0) (<= len cap))
        (let-view ([msg (sub-slice buf 0 len)])
          (perform EvalSetError code msg len #f))
        (emit-err-lit! code fallback #f))))

(define-fn (emit-col-err! [ambig : bool] [tbl : (Ref CString)] [col : (Ref CString)]) -> Unit
  #:inline never
  #:effects (EvalSetError)
  (let ([bb (bytes-with-cap 64)]
        [pref (if ambig (bytes-lit "ambiguous column name: ") (bytes-lit "no such column: "))])
    (let-view ([(ps pn) (bytes-slice pref)]) (bytes-append-slice! bb ps pn))
    (when (not (cstring-null? tbl))
      (let-view ([(ts tn) (cstring-view tbl)]) (bytes-append-slice! bb ts tn))
      (bytes-push! bb 46))
    (when (not (cstring-null? col))
      (let-view ([(cs cn) (cstring-view col)]) (bytes-append-slice! bb cs cn)))
    (let-view ([(ms mn) (bytes-slice bb)])
      (perform EvalSetError EV_SQLITE_ERROR ms mn #f))))

(define-fn (emit-fn-err! [prefix : Bytes] [name : (Ref CString)] [suffix : Bytes]) -> Unit
  #:inline never
  #:effects (EvalSetError)
  (let ([bb (bytes-with-cap 64)])
    (let-view ([(ps pn) (bytes-slice prefix)]) (bytes-append-slice! bb ps pn))
    (when (not (cstring-null? name))
      (let-view ([(cs cn) (cstring-view name)]) (bytes-append-slice! bb cs cn)))
    (let-view ([(ss sn) (bytes-slice suffix)]) (bytes-append-slice! bb ss sn))
    (let-view ([(ms mn) (bytes-slice bb)])
      (perform EvalSetError EV_SQLITE_ERROR ms mn #f))))

(define-fn (eval-cmp-op [op : i32] [order : i32]) -> i64 #:inline always
  (let ([ok (switch op
              [TOK_EQ (= order 0)]
              [TOK_NE (!= order 0)]
              [TOK_LT (< order 0)]
              [TOK_LE (<= order 0)]
              [TOK_GT (> order 0)]
              [TOK_GE (>= order 0)]
              [else #f])])
    (if ok 1 0)))

;; ============================================================================
;; Zero-Copy Operand Reference Helpers (depth 0 & depth 1)
;; ============================================================================
;;
;; Source tags:
;;   -1 = evaluation error / fallback
;;    0 = value written into local `tmp`
;;    1 = borrow `(field e lit)` directly from `slot` (no clone)
;;    2 = borrow `(slice-at params idx)` directly (no clone)
;;    3 = borrow `(slice-at row0 idx)` directly (depth 0, no clone, no FFI)
;;    4 = borrow `(slice-at row1 idx)` directly (depth 1, no clone, no FFI)

(define-fn (with-cell-ref #:forall (R)
                          [src : i32] [slot : (Ref (OptionalBox SqlExpr))]
                          [row0 : (Ref (Slice SqlResultCell n0))] [n0 : u64]
                          [row1 : (Ref (Slice SqlResultCell n1))] [n1 : u64]
                          [params : (Ref (Slice SqlResultCell np))] [np : u64]
                          [tmp : (Ref SqlResultCell)] [idx : u64]
                          [k : (Fn ([v : (Ref SqlResultCell)]) -> R)]) -> R
  #:inline always
  (cond
    [(and (= src 3) (< idx n0)) (let-view ([c (slice-at row0 idx)]) (k c))]
    [(and (= src 4) (< idx n1)) (let-view ([c (slice-at row1 idx)]) (k c))]
    [(and (= src 2) (< idx np)) (let-view ([c (slice-at params idx)]) (k c))]
    [(= src 1)
     (let-view ([(xs n) (optional-box-view slot)])
       (if (> n 0)
           (let-view ([e (slice-at xs 0)]) (with-view ([lit e -> lit]) (k lit)))
           (k tmp)))]
    [else (k tmp)]))

(define-fn (with-expr-leaf #:forall (R)
                           [src : i32] [e : (Ref SqlExpr)]
                           [row0 : (Ref (Slice SqlResultCell n0))] [n0 : u64]
                           [row1 : (Ref (Slice SqlResultCell n1))] [n1 : u64]
                           [params : (Ref (Slice SqlResultCell np))] [np : u64]
                           [tmp : (Ref SqlResultCell)] [idx : u64]
                           [k : (Fn ([v : (Ref SqlResultCell)]) -> R)]) -> R
  #:inline always
  (cond
    [(and (= src 3) (< idx n0)) (let-view ([c (slice-at row0 idx)]) (k c))]
    [(and (= src 4) (< idx n1)) (let-view ([c (slice-at row1 idx)]) (k c))]
    [(and (= src 2) (< idx np)) (let-view ([c (slice-at params idx)]) (k c))]
    [(= src 1) (with-view ([lit e -> lit]) (k lit))]
    [else (k tmp)]))

(define-fn (take-opt-cell [src : i32] [slot : (Ref (OptionalBox SqlExpr))]
                          [row0 : (Ref (Slice SqlResultCell n0))] [n0 : u64]
                          [row1 : (Ref (Slice SqlResultCell n1))] [n1 : u64]
                          [params : (Ref (Slice SqlResultCell np))] [np : u64]
                          [tmp : SqlResultCell] [idx : u64]) -> SqlResultCell
  #:inline always
  (cond
    [(and (= src 3) (< idx n0)) (let-view ([c (slice-at row0 idx)]) (sql-cell-clone c))]
    [(and (= src 4) (< idx n1)) (let-view ([c (slice-at row1 idx)]) (sql-cell-clone c))]
    [(and (= src 2) (< idx np)) (let-view ([c (slice-at params idx)]) (sql-cell-clone c))]
    [(= src 1)
     (let-view ([(xs n) (optional-box-view slot)])
       (if (> n 0)
           (let-view ([e (slice-at xs 0)]) (with-view ([lit e -> lit]) (sql-cell-clone lit)))
           (sql-null-cell)))]
    [else tmp]))

(define-fn (cell-tag-fast [src : i32] [slot : (Ref (OptionalBox SqlExpr))]
                          [row0 : (Ref (Slice SqlResultCell n0))] [n0 : u64]
                          [row1 : (Ref (Slice SqlResultCell n1))] [n1 : u64]
                          [params : (Ref (Slice SqlResultCell np))] [np : u64]
                          [tmp : (Ref SqlResultCell)] [idx : u64]) -> i32
  #:inline always
  (with-cell-ref #:types (i32) src slot row0 n0 row1 n1 params np tmp idx
    (lambda ([v : (Ref SqlResultCell)]) (field v tag))))

;; Try resolving a bound leaf expression without effects or allocation.
;; Returns 0..4 on hit (writing `tmp` for rowid/null), or -1 if not a fast leaf.
(define-fn (pure-leaf-src! [e : (Ref SqlExpr)]
                           [n0 : u64] [n1 : u64] [np : u64]
                           [ctx : (Ref SqlEvalCtx)]
                           [tmp : (Mut SqlResultCell)] [out-idx : (Mut u64)]) -> i32
  #:inline always
  (let ([k (field e kind)])
    (cond
      [(= k EXPR_LIT) 1]
      [(= k EXPR_PARAM)
       (if (not (field ctx allow-params))
           -1
           (let ([pi (field e param-idx)])
             (if (and (>= pi 1) (<= (zext u64 pi) np))
                 (begin (mut-set! out-idx (- (zext u64 pi) 1)) 2)
                 (begin (mut-set! tmp (sql-null-cell)) 0))))]
      [(fast-col-bound? e ctx)
       (let ([dep (sext i32 (field e bind-depth))]
             [cidx (sext i32 (field e bind-col-idx))])
         (cond
           [(= dep 0)
            (if (>= cidx 0)
                (if (< (zext u64 cidx) n0)
                    (begin (mut-set! out-idx (zext u64 cidx)) 3)
                    -1)
                (begin
                  (mut-set! tmp (if (field ctx has-rowid) (cell-int (field ctx rowid)) (sql-null-cell)))
                  0))]
           [(= dep 1)
            (if (>= cidx 0)
                (if (< (zext u64 cidx) n1)
                    (begin (mut-set! out-idx (zext u64 cidx)) 4)
                    -1)
                ;; Without a second row, depth 1 is the row of an outer query.
                (if (field ctx has-rowid1)
                    (begin (mut-set! tmp (cell-int (field ctx rowid1))) 0)
                    -1))]
           [else -1]))]
      [else -1])))

;; Zero-copy pure 2-arg builtin dispatch (`round`, `instr`, `substr`).
(define-fn (call-builtin-2-refs! [id : u32]
                                 [s0 : i32] [slot0 : (Ref (OptionalBox SqlExpr))]
                                 [tmp0 : (Ref SqlResultCell)] [idx0 : u64]
                                 [s1 : i32] [slot1 : (Ref (OptionalBox SqlExpr))]
                                 [tmp1 : (Ref SqlResultCell)] [idx1 : u64]
                                 [row0 : (Ref (Slice SqlResultCell n0))] [n0 : u64]
                                 [row1 : (Ref (Slice SqlResultCell n1))] [n1 : u64]
                                 [params : (Ref (Slice SqlResultCell np))] [np : u64]
                                 [out : (Mut SqlResultCell)]) -> i32
  (with-cell-ref #:types (i32) s0 slot0 row0 n0 row1 n1 params np tmp0 idx0
    (lambda ([a0 : (Ref SqlResultCell)])
      (with-cell-ref #:types (i32) s1 slot1 row0 n0 row1 n1 params np tmp1 idx1
        (lambda ([a1 : (Ref SqlResultCell)])
          (sql-builtin-2! id a0 a1 out))))))

;; Zero-copy pure 3-arg builtin dispatch (`substr`, `replace`).
(define-fn (call-builtin-3-refs! [id : u32]
                                 [s0 : i32] [slot0 : (Ref (OptionalBox SqlExpr))]
                                 [tmp0 : (Ref SqlResultCell)] [idx0 : u64]
                                 [s1 : i32] [slot1 : (Ref (OptionalBox SqlExpr))]
                                 [tmp1 : (Ref SqlResultCell)] [idx1 : u64]
                                 [s2 : i32] [slot2 : (Ref (OptionalBox SqlExpr))]
                                 [tmp2 : (Ref SqlResultCell)] [idx2 : u64]
                                 [row0 : (Ref (Slice SqlResultCell n0))] [n0 : u64]
                                 [row1 : (Ref (Slice SqlResultCell n1))] [n1 : u64]
                                 [params : (Ref (Slice SqlResultCell np))] [np : u64]
                                 [limit : u64] [out : (Mut SqlResultCell)]) -> i32
  (if (= id (FN_SUBSTR))
      (let ([null1 (= (cell-tag-fast s1 slot1 row0 n0 row1 n1 params np tmp1 idx1) SQLITE_NULL)]
            [null2 (= (cell-tag-fast s2 slot2 row0 n0 row1 n1 params np tmp2 idx2) SQLITE_NULL)])
        (if (or null1 null2)
            (begin (mut-set! out (sql-null-cell)) 0)
            (let ([i1 (with-cell-ref #:types (i64) s1 slot1 row0 n0 row1 n1 params np tmp1 idx1
                        (lambda ([v : (Ref SqlResultCell)]) (sql-cell-integer v)))]
                  [i2 (with-cell-ref #:types (i64) s2 slot2 row0 n0 row1 n1 params np tmp2 idx2
                        (lambda ([v : (Ref SqlResultCell)]) (sql-cell-integer v)))])
              (let ([c1 (cell-int i1)] [c2 (cell-int i2)])
                (with-cell-ref #:types (i32) s0 slot0 row0 n0 row1 n1 params np tmp0 idx0
                  (lambda ([a0 : (Ref SqlResultCell)])
                    (sql-builtin-3! id a0 c1 c2 limit out)))))))
      (let ([c2 (take-opt-cell s2 slot2 row0 n0 row1 n1 params np (sql-cell-clone tmp2) idx2)])
        (with-cell-ref #:types (i32) s0 slot0 row0 n0 row1 n1 params np tmp0 idx0
          (lambda ([a0 : (Ref SqlResultCell)])
            (with-cell-ref #:types (i32) s1 slot1 row0 n0 row1 n1 params np tmp1 idx1
              (lambda ([a1 : (Ref SqlResultCell)])
                (sql-builtin-3! id a0 a1 c2 limit out))))))))

(define-fn (call-vec2-refs! [name : (Ref CString)]
                            [s0 : i32] [slot0 : (Ref (OptionalBox SqlExpr))]
                            [tmp0 : (Ref SqlResultCell)] [idx0 : u64]
                            [s1 : i32] [slot1 : (Ref (OptionalBox SqlExpr))]
                            [tmp1 : (Ref SqlResultCell)] [idx1 : u64]
                            [row0 : (Ref (Slice SqlResultCell n0))] [n0 : u64]
                            [row1 : (Ref (Slice SqlResultCell n1))] [n1 : u64]
                            [params : (Ref (Slice SqlResultCell np))] [np : u64]
                            [out : (Mut SqlResultCell)]) -> i32
  (when (cstring-null? name) (return 0))
  (let-view ([(fs fn) (cstring-view name)])
    (with-cell-ref #:types (i32) s0 slot0 row0 n0 row1 n1 params np tmp0 idx0
      (lambda ([a0 : (Ref SqlResultCell)])
        (with-cell-ref #:types (i32) s1 slot1 row0 n0 row1 n1 params np tmp1 idx1
          (lambda ([a1 : (Ref SqlResultCell)])
            (vec-eval-pure-2-fast! fs fn a0 a1 out)))))))

;; ============================================================================
;; 0-Effect Pure Fast Evaluator (`sql-eval-pure-expr!` & `sql-eval-pure-where!`)
;; ============================================================================

;; 16-byte register-returned unboxed results (no inline union -> returned in x0/x1 without sret spill).
(define-struct PureInt #:layout c [ok : bool] [val : i64])
(define-struct PureNum #:layout c [tag : i32] [bits : u64])

(define-fn (pure-num-none) -> PureNum #:inline always (PureNum 0 0))
(define-fn (pure-num-int [v : i64]) -> PureNum #:inline always (PureNum 1 (zext u64 v)))
(define-fn (pure-num-float [v : f64]) -> PureNum #:inline always (PureNum 2 (f64->bits v)))
(define-fn (pure-num-i [rn : PureNum]) -> i64 #:inline always (sext i64 (field rn bits)))
(define-fn (pure-num-f [rn : PureNum]) -> f64 #:inline always (bits->f64 (field rn bits)))

;; Direct zero-allocation integer leaf reader (no `SqlResultCell` stack local).
(define-fn (pure-leaf-int [e : (Ref SqlExpr)]
                          [row0 : (Ref (Slice SqlResultCell n0))] [n0 : u64]
                          [row1 : (Ref (Slice SqlResultCell n1))] [n1 : u64]
                          [params : (Ref (Slice SqlResultCell np))] [np : u64]
                          [ctx : (Ref SqlEvalCtx)]) -> PureInt
  #:inline always
  (let ([k (field e kind)])
    (cond
      [(= k EXPR_LIT)
       (if (= (field (field e lit) tag) SQLITE_INTEGER)
           (PureInt #t (field (field e lit) i))
           (PureInt #f 0))]
      [(fast-col-bound? e ctx)
       (let ([dep (sext i32 (field e bind-depth))]
             [cidx (sext i32 (field e bind-col-idx))])
         (cond
           [(= dep 0)
            (if (>= cidx 0)
                (if (< (zext u64 cidx) n0)
                    (let-view ([v (slice-at row0 (zext u64 cidx))])
                      (if (= (field v tag) SQLITE_INTEGER)
                          (PureInt #t (field v i))
                          (PureInt #f 0)))
                    (PureInt #f 0))
                (if (field ctx has-rowid)
                    (PureInt #t (field ctx rowid))
                    (PureInt #f 0)))]
           [(= dep 1)
            (if (>= cidx 0)
                (if (< (zext u64 cidx) n1)
                    (let-view ([v (slice-at row1 (zext u64 cidx))])
                      (if (= (field v tag) SQLITE_INTEGER)
                          (PureInt #t (field v i))
                          (PureInt #f 0)))
                    (PureInt #f 0))
                (if (field ctx has-rowid1)
                    (PureInt #t (field ctx rowid1))
                    (PureInt #f 0)))]
           [else (PureInt #f 0)]))]
      [(= k EXPR_PARAM)
       (if (not (field ctx allow-params))
           (PureInt #f 0)
           (let ([pi (field e param-idx)])
             (if (and (>= pi 1) (<= (zext u64 pi) np))
                 (let-view ([v (slice-at params (- (zext u64 pi) 1))])
                   (if (= (field v tag) SQLITE_INTEGER)
                       (PureInt #t (field v i))
                       (PureInt #f 0)))
                 (PureInt #f 0))))]
      [else (PureInt #f 0)])))

;; Direct zero-allocation numeric leaf reader (no `SqlResultCell` stack local).
;; Returns: tag 0 = not plain number, 1 = integer, 2 = float.
(define-fn (pure-leaf-num [e : (Ref SqlExpr)]
                          [row0 : (Ref (Slice SqlResultCell n0))] [n0 : u64]
                          [row1 : (Ref (Slice SqlResultCell n1))] [n1 : u64]
                          [params : (Ref (Slice SqlResultCell np))] [np : u64]
                          [ctx : (Ref SqlEvalCtx)]) -> PureNum
  #:inline always
  (let ([k (field e kind)])
    (cond
      [(= k EXPR_LIT)
       (if (!= (field (field e lit) subtype) 0)
           (pure-num-none)
           (let ([t (field (field e lit) tag)])
             (cond
               [(= t SQLITE_INTEGER) (pure-num-int (field (field e lit) i))]
               [(= t SQLITE_FLOAT)   (pure-num-float (field (field e lit) f))]
               [else (pure-num-none)])))]
      [(fast-col-bound? e ctx)
       (let ([dep (sext i32 (field e bind-depth))]
             [cidx (sext i32 (field e bind-col-idx))])
         (cond
           [(= dep 0)
            (if (>= cidx 0)
                (if (< (zext u64 cidx) n0)
                    (let-view ([v (slice-at row0 (zext u64 cidx))])
                      (if (!= (field v subtype) 0)
                          (pure-num-none)
                          (let ([t (field v tag)])
                            (cond
                              [(= t SQLITE_INTEGER) (pure-num-int (field v i))]
                              [(= t SQLITE_FLOAT)   (pure-num-float (field v f))]
                              [else (pure-num-none)]))))
                    (pure-num-none))
                (if (field ctx has-rowid)
                    (pure-num-int (field ctx rowid))
                    (pure-num-none)))]
           [(= dep 1)
            (if (>= cidx 0)
                (if (< (zext u64 cidx) n1)
                    (let-view ([v (slice-at row1 (zext u64 cidx))])
                      (if (!= (field v subtype) 0)
                          (pure-num-none)
                          (let ([t (field v tag)])
                            (cond
                              [(= t SQLITE_INTEGER) (pure-num-int (field v i))]
                              [(= t SQLITE_FLOAT)   (pure-num-float (field v f))]
                              [else (pure-num-none)]))))
                    (pure-num-none))
                (if (field ctx has-rowid1)
                    (pure-num-int (field ctx rowid1))
                    (pure-num-none)))]
           [else (pure-num-none)]))]
      [(= k EXPR_PARAM)
       (if (not (field ctx allow-params))
           (pure-num-none)
           (let ([pi (field e param-idx)])
             (if (and (>= pi 1) (<= (zext u64 pi) np))
                 (let-view ([v (slice-at params (- (zext u64 pi) 1))])
                   (if (!= (field v subtype) 0)
                       (pure-num-none)
                       (let ([t (field v tag)])
                         (cond
                           [(= t SQLITE_INTEGER) (pure-num-int (field v i))]
                           [(= t SQLITE_FLOAT)   (pure-num-float (field v f))]
                           [else (pure-num-none)]))))
                 (pure-num-none))))]
      [else (pure-num-none)])))

;; Zero-allocation borrowed-cell leaf classifier (returns 1=lit, 2=param, 3=row0, 4=row1, -1=miss).
(define-fn (pure-borrowed-leaf-src! [e : (Ref SqlExpr)]
                                    [n0 : u64] [n1 : u64] [np : u64]
                                    [ctx : (Ref SqlEvalCtx)]
                                    [out-idx : (Mut u64)]) -> i32
  #:inline always
  (let ([k (field e kind)])
    (cond
      [(= k EXPR_LIT) 1]
      [(fast-col-bound? e ctx)
       (let ([dep (sext i32 (field e bind-depth))]
             [cidx (sext i32 (field e bind-col-idx))])
         (cond
           [(and (= dep 0) (>= cidx 0) (< (zext u64 cidx) n0))
            (mut-set! out-idx (zext u64 cidx)) 3]
           [(and (= dep 1) (>= cidx 0) (< (zext u64 cidx) n1))
            (mut-set! out-idx (zext u64 cidx)) 4]
           [else -1]))]
      [(= k EXPR_PARAM)
       (if (not (field ctx allow-params))
           -1
           (let ([pi (field e param-idx)])
             (if (and (>= pi 1) (<= (zext u64 pi) np))
                 (begin (mut-set! out-idx (- (zext u64 pi) 1)) 2)
                 -1)))]
      [else -1])))

(define-fn (with-borrowed-leaf #:forall (R)
                               [src : i32] [e : (Ref SqlExpr)]
                               [row0 : (Ref (Slice SqlResultCell n0))] [n0 : u64]
                               [row1 : (Ref (Slice SqlResultCell n1))] [n1 : u64]
                               [params : (Ref (Slice SqlResultCell np))] [np : u64]
                               [idx : u64]
                               [k : (Fn ([v : (Ref SqlResultCell)]) -> R)]) -> R
  #:inline always
  (cond
    [(and (= src 3) (< idx n0)) (let-view ([c (slice-at row0 idx)]) (k c))]
    [(and (= src 4) (< idx n1)) (let-view ([c (slice-at row1 idx)]) (k c))]
    [(and (= src 2) (< idx np)) (let-view ([c (slice-at params idx)]) (k c))]
    [else (with-view ([lit e -> lit]) (k lit))]))

;; Evaluate integer arithmetic trees (`+`, `-`, `*`, `/`, `%`) in unboxed `i64`.
;; On overflow, division by zero, or non-integer leaves, returns `(PureInt #f 0)`.
(define-fn (pure-eval-checked-int [e : (Ref SqlExpr)]
                                  [row0 : (Ref (Slice SqlResultCell n0))] [n0 : u64]
                                  [row1 : (Ref (Slice SqlResultCell n1))] [n1 : u64]
                                  [params : (Ref (Slice SqlResultCell np))] [np : u64]
                                  [ctx : (Ref SqlEvalCtx)]) -> PureInt
  (when (!= (field e kind) EXPR_BIN)
    (return (pure-leaf-int e row0 n0 row1 n1 params np ctx)))
  (let ([op (field e op)])
    (when (not (or (= op TOK_PLUS) (= op TOK_MINUS) (= op TOK_STAR)
                   (= op TOK_SLASH) (= op TOK_PERCENT)))
      (return (PureInt #f 0)))
    (use-view [(xa ca) (optional-box-view (field e a))]
              [(xb cb) (optional-box-view (field e b))])
    (when (or (= ca 0) (= cb 0)) (return (PureInt #f 0)))
    (let-view ([ea (slice-at xa 0)] [eb (slice-at xb 0)])
      (let ([ra (if (= (field ea kind) EXPR_BIN)
                    (pure-eval-checked-int ea row0 n0 row1 n1 params np ctx)
                    (pure-leaf-int ea row0 n0 row1 n1 params np ctx))])
        (unless (field ra ok) (return (PureInt #f 0)))
        (let ([rb (if (= (field eb kind) EXPR_BIN)
                      (pure-eval-checked-int eb row0 n0 row1 n1 params np ctx)
                      (pure-leaf-int eb row0 n0 row1 n1 params np ctx))])
          (unless (field rb ok) (return (PureInt #f 0)))
          (var [res : i64 0])
          (if (sql-integer-op! op (field ra val) (field rb val) res)
              (PureInt #t res)
              (PureInt #f 0)))))))

;; Evaluate short unboxed numeric/comparison/ROUND trees (`+`, `-`, `*`,
;; `= != < <= > >=`, `round(x[, d])`) without constructing intermediate cells.
;; Returns: tag 0 = fallback, 1 = integer, 2 = float.
(define-fn (pure-eval-bound-number [e : (Ref SqlExpr)]
                                   [row0 : (Ref (Slice SqlResultCell n0))] [n0 : u64]
                                   [row1 : (Ref (Slice SqlResultCell n1))] [n1 : u64]
                                   [params : (Ref (Slice SqlResultCell np))] [np : u64]
                                   [ctx : (Ref SqlEvalCtx)]) -> PureNum
  (let ([k (field e kind)])
    (when (= k EXPR_FUNC)
      (let ([id (zext u32 (field (field e facts) scalar-id))]
            [ext-id (sext i32 (field (field e facts) extension-id))])
        (when (or (!= id (FN_ROUND)) (!= ext-id 0) (udf-overrides-id? ctx (FN_ROUND)))
          (return (pure-num-none)))
        (use-view [(args argc) (boxed-slice-view (field e args))])
        (when (and (!= argc 1) (!= argc 2)) (return (pure-num-none)))
        (let-view ([s0 (slice-at args 0)])
          (use-view [(x0 c0) (optional-box-view s0)])
          (when (= c0 0) (return (pure-num-none)))
          (let ([ra (let-view ([e0 (slice-at x0 0)])
                      (let ([k0 (field e0 kind)])
                        (if (or (= k0 EXPR_BIN) (= k0 EXPR_FUNC))
                            (pure-eval-bound-number e0 row0 n0 row1 n1 params np ctx)
                            (pure-leaf-num e0 row0 n0 row1 n1 params np ctx))))])
            (when (= (field ra tag) 0) (return (pure-num-none)))
            (let ([x : f64 (if (= (field ra tag) 1) (i64->f64 (pure-num-i ra)) (pure-num-f ra))])
              (if (= argc 1)
                  (return (pure-num-float (decimal-round x 0)))
                  (let-view ([s1 (slice-at args 1)])
                    (use-view [(x1 c1) (optional-box-view s1)])
                    (when (= c1 0) (return (pure-num-none)))
                    (let ([rb (let-view ([e1 (slice-at x1 0)])
                                (let ([k1 (field e1 kind)])
                                  (if (or (= k1 EXPR_BIN) (= k1 EXPR_FUNC))
                                      (pure-eval-bound-number e1 row0 n0 row1 n1 params np ctx)
                                      (pure-leaf-num e1 row0 n0 row1 n1 params np ctx))))])
                      (when (= (field rb tag) 0) (return (pure-num-none)))
                      (let ([dig : i64 (if (= (field rb tag) 1) (pure-num-i rb) (decimal-f64-to-i64 (pure-num-f rb)))])
                        (return (pure-num-float (decimal-round x dig))))))))))))
    (when (!= k EXPR_BIN)
      (return (pure-leaf-num e row0 n0 row1 n1 params np ctx)))
    (let* ([op (field e op)]
           [compare (and (>= op TOK_EQ) (<= op TOK_GE))])
      (when (not (or compare (= op TOK_PLUS) (= op TOK_MINUS) (= op TOK_STAR)))
        (return (pure-num-none)))
      (use-view [(xa ca) (optional-box-view (field e a))]
                [(xb cb) (optional-box-view (field e b))])
      (when (or (= ca 0) (= cb 0)) (return (pure-num-none)))
      (let-view ([ea (slice-at xa 0)] [eb (slice-at xb 0)])
        (when (and compare
                   (or (and (= (field ea kind) EXPR_COL) (= (field ea bind-aff) AFF_TEXT))
                       (and (= (field eb kind) EXPR_COL) (= (field eb bind-aff) AFF_TEXT))))
          (return (pure-num-none)))
        (let* ([ka (field ea kind)]
               [ra (if (or (= ka EXPR_BIN) (= ka EXPR_FUNC))
                       (pure-eval-bound-number ea row0 n0 row1 n1 params np ctx)
                       (pure-leaf-num ea row0 n0 row1 n1 params np ctx))]
               [ta (field ra tag)])
          (when (= ta 0) (return (pure-num-none)))
          (let* ([kb (field eb kind)]
                 [rb (if (or (= kb EXPR_BIN) (= kb EXPR_FUNC))
                         (pure-eval-bound-number eb row0 n0 row1 n1 params np ctx)
                         (pure-leaf-num eb row0 n0 row1 n1 params np ctx))]
                 [tb (field rb tag)])
            (when (= tb 0) (return (pure-num-none)))
            (when (and (= ta 1) (= tb 1))
              (var [res : i64 0])
              (return (if (sql-integer-op! op (pure-num-i ra) (pure-num-i rb) res)
                          (pure-num-int res)
                          (pure-num-none))))
            (when compare
              (if (and (= ta 2) (= tb 2))
                  (let ([fa (pure-num-f ra)] [fb (pure-num-f rb)])
                    (if (and (f= fa fa) (f= fb fb))
                        (let ([ord : i32 (if (f< fa fb) -1 (if (f> fa fb) 1 0))])
                          (return (pure-num-int (eval-cmp-op op ord))))
                        (return (pure-num-none))))
                  (let ([emp : (Array u8 1) (array-repeat (trunc u8 0) 1)])
                    (let ([ord (let-view ([es (array-slice emp)] [z (sub-slice es 0 0)])
                                 (sql-cmp-fields ta (pure-num-i ra) (pure-num-f ra) z 0
                                                 tb (pure-num-i rb) (pure-num-f rb) z 0 COLL_BINARY))])
                      (return (pure-num-int (eval-cmp-op op ord)))))))
            (let* ([x : f64 (if (= ta 1) (i64->f64 (pure-num-i ra)) (pure-num-f ra))]
                   [y : f64 (if (= tb 1) (i64->f64 (pure-num-i rb)) (pure-num-f rb))]
                   [z : f64 (if (= op TOK_PLUS) (f+ x y)
                                (if (= op TOK_MINUS) (f- x y) (f* x y)))])
              (when (not (f= z z)) (return (pure-num-none)))
              (pure-num-float z))))))))

;; Zero-copy `other = substr(source, start[, length])` predicate (Sudoku hot path).
;; Returns: 1 = true, 0 = false/NULL, -2 = fallback.
;; `other-e` binding/collation/affinity is validated once by `pure-eval-slice-predicate!`
;; so this stays at 6 register arguments with zero stack spill.
(define-fn (pure-slice-eq-check [source : (Ref SqlResultCell)] [other : (Ref SqlResultCell)]
                                [op : i32] [start : i64] [len : i64] [has-len : bool]) -> i32
  (when (= (field other tag) SQLITE_NULL) (return 0))
  (when (or (!= (field source tag) SQLITE_TEXT)
            (!= (field other tag) SQLITE_TEXT)
            (!= (field other subtype) 0))
    (return -2))
  (let-view ([(ss sn) (sql-cell-bytes source)]
             [(os on) (sql-cell-bytes other)])
    (when (and has-len (= len 1) (> start 0))
      (let* ([k (zext u64 (- start 1))]
             [off (slice-utf8-skip ss sn 0 sn k)])
        (if (>= off sn)
            (let ([eq (= on 0)])
              (return (if (= op TOK_EQ) (if eq 1 0) (if eq 0 1))))
            (let ([b (slice-ref ss off)])
              (cond
                [(= b 0)
                 (let ([eq (= on 0)])
                   (return (if (= op TOK_EQ) (if eq 1 0) (if eq 0 1))))]
                [(< b 128)
                 (let ([eq (and (= on 1) (= b (slice-ref os 0)))])
                   (return (if (= op TOK_EQ) (if eq 1 0) (if eq 0 1))))])))))
    (var [out-len : u64 0])
    (let* ([off (sql-substr-span! ss sn #t start len has-len out-len)]
           [size (min out-len (- sn off))]
           [eq (and (= size on)
                    (or (= size 0)
                        (if (= size 1)
                            (and (< off sn) (> on 0) (= (slice-ref ss off) (slice-ref os 0)))
                            (and (<= off sn) (<= size (- sn off))
                                 (slice-equal? ss off os 0 size)))))])
      (if (= op TOK_EQ) (if eq 1 0) (if eq 0 1)))))

(define-fn (pure-eval-slice-predicate! [fn-e : (Ref SqlExpr)] [other-e : (Ref SqlExpr)]
                                       [op : i32]
                                       [row0 : (Ref (Slice SqlResultCell n0))] [n0 : u64]
                                       [row1 : (Ref (Slice SqlResultCell n1))] [n1 : u64]
                                       [params : (Ref (Slice SqlResultCell np))] [np : u64]
                                       [ctx : (Ref SqlEvalCtx)]) -> i32
  (when (or (!= (zext u32 (field (field fn-e facts) scalar-id)) (FN_SUBSTR))
            (!= (field (field fn-e facts) extension-id) 0)
            (udf-overrides-id? ctx (FN_SUBSTR)))
    (return -2))
  (when (= (field other-e kind) EXPR_COL)
    (unless (and (fast-col-bound? other-e ctx)
                 (= (field other-e bind-coll) COLL_BINARY)
                 (or (= (field other-e bind-aff) AFF_NONE)
                     (= (field other-e bind-aff) AFF_BLOB)
                     (= (field other-e bind-aff) AFF_TEXT)))
      (return -2)))
  (use-view [(args argc) (boxed-slice-view (field fn-e args))])
  (when (and (!= argc 2) (!= argc 3)) (return -2))
  (let-view ([s0 (slice-at args 0)] [s1 (slice-at args 1)])
    (use-view [(x0 c0) (optional-box-view s0)] [(x1 c1) (optional-box-view s1)])
    (when (or (= c0 0) (= c1 0)) (return -2))
    (var [isrc : u64 0])
    (var [ioth : u64 0])
    (let ([s-oth (pure-borrowed-leaf-src! other-e n0 n1 np ctx ioth)])
      (when (< s-oth 0) (return -2))
      (let-view ([src-e (slice-at x0 0)] [start-e (slice-at x1 0)])
        (let ([s-src (pure-borrowed-leaf-src! src-e n0 n1 np ctx isrc)])
          (when (< s-src 0) (return -2))
          (let ([rs (if (= (field start-e kind) EXPR_BIN)
                        (pure-eval-checked-int start-e row0 n0 row1 n1 params np ctx)
                        (pure-leaf-int start-e row0 n0 row1 n1 params np ctx))])
            (unless (field rs ok) (return -2))
            (var [len : i64 0])
            (when (= argc 3)
              (let-view ([s2 (slice-at args 2)])
                (use-view [(x2 c2) (optional-box-view s2)])
                (when (= c2 0) (return -2))
                (let ([rl (let-view ([len-e (slice-at x2 0)])
                            (if (= (field len-e kind) EXPR_BIN)
                                (pure-eval-checked-int len-e row0 n0 row1 n1 params np ctx)
                                (pure-leaf-int len-e row0 n0 row1 n1 params np ctx)))])
                  (unless (field rl ok) (return -2))
                  (set! len (field rl val)))))
            (let ([has-len (= argc 3)] [start (field rs val)])
              (with-borrowed-leaf #:types (i32) s-src src-e row0 n0 row1 n1 params np isrc
                (lambda ([scell : (Ref SqlResultCell)])
                  (with-borrowed-leaf #:types (i32) s-oth other-e row0 n0 row1 n1 params np ioth
                    (lambda ([ocell : (Ref SqlResultCell)])
                      (pure-slice-eq-check scell ocell op start len has-len))))))))))))

(define-fn (pure-eval-opt! [slot : (Ref (OptionalBox SqlExpr))]
                           [row0 : (Ref (Slice SqlResultCell n0))] [n0 : u64]
                           [row1 : (Ref (Slice SqlResultCell n1))] [n1 : u64]
                           [params : (Ref (Slice SqlResultCell np))] [np : u64]
                           [ctx : (Ref SqlEvalCtx)] [depth : i32]
                           [tmp : (Mut SqlResultCell)] [out-idx : (Mut u64)]) -> i32
  (use-view [(xs cnt) (optional-box-view slot)])
  (when (= cnt 0)
    (mut-set! tmp (sql-null-cell))
    (return 0))
  (let-view ([e (slice-at xs 0)])
    (let ([lsrc (pure-leaf-src! e n0 n1 np ctx tmp out-idx)])
      (when (>= lsrc 0) (return lsrc))
      (if (pure-eval-rec! e row0 n0 row1 n1 params np ctx depth tmp) 0 -1))))

;; Pure 0-effect recursive AST evaluator. Returns `#t` if evaluated into `out`,
;; `#f` (with no side effects) to fall back to the full effectful evaluator.
(define-fn (pure-eval-rec! [e : (Ref SqlExpr)]
                           [row0 : (Ref (Slice SqlResultCell n0))] [n0 : u64]
                           [row1 : (Ref (Slice SqlResultCell n1))] [n1 : u64]
                           [params : (Ref (Slice SqlResultCell np))] [np : u64]
                           [ctx : (Ref SqlEvalCtx)] [depth : i32]
                           [out : (Mut SqlResultCell)]) -> bool
  (when (>= depth EV_MAX_EXPR_DEPTH) (return #f))
  (let ([k (field e kind)] [d (+ depth 1)])
    (when (and (= k EXPR_BIN) (<= (field e height) 8))
      (let ([rn (pure-eval-bound-number e row0 n0 row1 n1 params np ctx)])
        (when (= (field rn tag) 1) (mut-set! out (cell-int (pure-num-i rn))) (return #t))
        (when (= (field rn tag) 2) (mut-set! out (cell-real (pure-num-f rn))) (return #t))))
    (when (and (= k EXPR_FUNC)
               (= (zext u32 (field (field e facts) scalar-id)) (FN_ROUND))
               (= (field (field e facts) extension-id) 0)
               (not (udf-overrides-id? ctx (FN_ROUND))))
      (let ([rn (pure-eval-bound-number e row0 n0 row1 n1 params np ctx)])
        (when (= (field rn tag) 2) (mut-set! out (cell-real (pure-num-f rn))) (return #t))))
    (switch k
      [EXPR_LIT
       (with-view ([lit e -> lit])
         (let ([t (field lit tag)])
           (if (or (= t SQLITE_INTEGER) (= t SQLITE_FLOAT) (= t SQLITE_NULL))
               (mut-set! out (SqlResultCell t #f (field lit subtype) #f (field lit num)
                                            (vec-into-boxed-slice (vec-new #:types (u8)))))
               (mut-set! out (sql-cell-clone lit)))))
       #t]
      [EXPR_PARAM
       (when (not (field ctx allow-params)) (return #f))
       (let ([pi (field e param-idx)])
         (if (and (>= pi 1) (<= (zext u64 pi) np))
             (let-view ([pv (slice-at params (- (zext u64 pi) 1))])
               (let ([t (field pv tag)])
                 (if (or (= t SQLITE_INTEGER) (= t SQLITE_FLOAT) (= t SQLITE_NULL))
                     (mut-set! out (SqlResultCell t #f (field pv subtype) #f (field pv num)
                                                  (vec-into-boxed-slice (vec-new #:types (u8)))))
                     (mut-set! out (sql-cell-clone pv)))))
             (mut-set! out (sql-null-cell))))
       #t]
      [EXPR_COL
       (unless (fast-col-bound? e ctx) (return #f))
       (let ([dep (sext i32 (field e bind-depth))]
             [cidx (sext i32 (field e bind-col-idx))])
         (cond
           [(= dep 0)
            (if (>= cidx 0)
                (if (< (zext u64 cidx) n0)
                    (begin
                      (let-view ([cv (slice-at row0 (zext u64 cidx))])
                        (let ([t (field cv tag)])
                          (if (or (= t SQLITE_INTEGER) (= t SQLITE_FLOAT) (= t SQLITE_NULL))
                              (mut-set! out (SqlResultCell t #f (field cv subtype) #f (field cv num)
                                                           (vec-into-boxed-slice (vec-new #:types (u8)))))
                              (mut-set! out (sql-cell-clone cv)))))
                      #t)
                    #f)
                (begin
                  (mut-set! out (if (field ctx has-rowid) (cell-int (field ctx rowid)) (sql-null-cell)))
                  #t))]
           [(= dep 1)
            (if (>= cidx 0)
                (if (< (zext u64 cidx) n1)
                    (begin
                      (let-view ([cv (slice-at row1 (zext u64 cidx))])
                        (let ([t (field cv tag)])
                          (if (or (= t SQLITE_INTEGER) (= t SQLITE_FLOAT) (= t SQLITE_NULL))
                              (mut-set! out (SqlResultCell t #f (field cv subtype) #f (field cv num)
                                                           (vec-into-boxed-slice (vec-new #:types (u8)))))
                              (mut-set! out (sql-cell-clone cv)))))
                      #t)
                    #f)
                (if (field ctx has-rowid1)
                    (begin (mut-set! out (cell-int (field ctx rowid1))) #t)
                    #f))]
           [else #f]))]
      [EXPR_BIN
       (let ([op (field e op)])
         (when (or (= op TOK_AND) (= op TOK_OR)
                   (= op TOK_ARROW) (= op TOK_ARROW2) (= op TOK_AT_GT) (= op TOK_AMP2)
                   (and (>= op TOK_EQ) (<= op TOK_GE)))
           (return #f))
         (var [ta : SqlResultCell (sql-null-cell)])
         (var [tb : SqlResultCell (sql-null-cell)])
         (var [ia : u64 0]) (var [ib : u64 0])
         (let ([sa (pure-eval-opt! (field e a) row0 n0 row1 n1 params np ctx d ta ia)])
           (when (< sa 0) (return #f))
           (let ([sb (pure-eval-opt! (field e b) row0 n0 row1 n1 params np ctx d tb ib)])
             (when (< sb 0) (return #f))
             (when (or (= (cell-tag-fast sa (field e a) row0 n0 row1 n1 params np ta ia) SQLITE_NULL)
                       (= (cell-tag-fast sb (field e b) row0 n0 row1 n1 params np tb ib) SQLITE_NULL))
               (mut-set! out (sql-null-cell))
               (return #t))
             (if (= op TOK_CONCAT)
                 (let ([is-arr (with-cell-ref #:types (bool) sa (field e a) row0 n0 row1 n1 params np ta ia
                                 (lambda ([a : (Ref SqlResultCell)])
                                   (or (= (field a subtype) SUBTYPE_ARRAY)
                                       (with-cell-ref #:types (bool) sb (field e b) row0 n0 row1 n1 params np tb ib
                                         (lambda ([b : (Ref SqlResultCell)])
                                           (= (field b subtype) SUBTYPE_ARRAY))))))])
                   (when is-arr (return #f))
                   (let ([maxl (field ctx max-len)])
                     (with-cell-ref #:types (bool) sa (field e a) row0 n0 row1 n1 params np ta ia
                       (lambda ([a : (Ref SqlResultCell)])
                         (with-cell-ref #:types (bool) sb (field e b) row0 n0 row1 n1 params np tb ib
                           (lambda ([b : (Ref SqlResultCell)])
                             (sql-concat! a b maxl out)))))))
                 (begin
                   (with-cell-ref #:types (Unit) sa (field e a) row0 n0 row1 n1 params np ta ia
                     (lambda ([a : (Ref SqlResultCell)])
                       (with-cell-ref #:types (Unit) sb (field e b) row0 n0 row1 n1 params np tb ib
                         (lambda ([b : (Ref SqlResultCell)])
                           (mut-set! out (sql-arithmetic op a b))))))
                   #t)))))]
      [EXPR_FUNC
       (let ([id (zext u32 (field (field e facts) scalar-id))]
             [ext-id (sext i32 (field (field e facts) extension-id))])
         (when (udf-overrides-id? ctx id) (return #f))
         (use-view [(arg-slots argc) (boxed-slice-view (field e args))])
         (when (!= ext-id 0)
           (when (and (= id 0) (= argc 2) (ext-printf-id? ext-id))
             (var [t0 : SqlResultCell (sql-null-cell)]) (var [t1 : SqlResultCell (sql-null-cell)])
             (var [i0 : u64 0]) (var [i1 : u64 0])
             (let-view ([slot0 (slice-at arg-slots 0)] [slot1 (slice-at arg-slots 1)])
               (let ([s0 (pure-eval-opt! slot0 row0 n0 row1 n1 params np ctx d t0 i0)])
                 (when (< s0 0) (return #f))
                 (let ([s1 (pure-eval-opt! slot1 row0 n0 row1 n1 params np ctx d t1 i1)])
                   (when (< s1 0) (return #f))
                   (var [arr2 : (Array SqlResultCell 2)
                         (array-make (take-opt-cell s0 slot0 row0 n0 row1 n1 params np t0 i0)
                                     (take-opt-cell s1 slot1 row0 n0 row1 n1 params np t1 i1))])
                   (let-view ([as (array-slice arr2)])
                     (ext-printf! as 2 out))
                   (return #t)))))
           (return #f))
         (cond
           [(and (= argc 0) (= id (FN_RANDOM)))
            (= (sql-builtin-0! id out) 0)]
           [(and (= argc 1) (or (= id (FN_LENGTH)) (= id (FN_ABS)) (= id (FN_ROUND))))
            (var [t0 : SqlResultCell (sql-null-cell)]) (var [i0 : u64 0])
            (let-view ([slot0 (slice-at arg-slots 0)])
              (let ([s0 (pure-eval-opt! slot0 row0 n0 row1 n1 params np ctx d t0 i0)])
                (when (< s0 0) (return #f))
                (let ([res (with-cell-ref #:types (i32) s0 slot0 row0 n0 row1 n1 params np t0 i0
                             (lambda ([a0 : (Ref SqlResultCell)]) (sql-builtin-1! id a0 out)))])
                  (= res 0))))]
           [(and (= argc 2) (= id 0) (not (cstring-null? (field e col)))
                 (let-view ([(fs fn) (cstring-view (field e col))])
                   (slice-match-ci fs fn ["concat" #t] [else #f])))
            (var [t0 : SqlResultCell (sql-null-cell)]) (var [t1 : SqlResultCell (sql-null-cell)])
            (var [i0 : u64 0]) (var [i1 : u64 0])
            (let-view ([slot0 (slice-at arg-slots 0)] [slot1 (slice-at arg-slots 1)])
              (let ([s0 (pure-eval-opt! slot0 row0 n0 row1 n1 params np ctx d t0 i0)])
                (when (< s0 0) (return #f))
                (let ([s1 (pure-eval-opt! slot1 row0 n0 row1 n1 params np ctx d t1 i1)])
                  (when (< s1 0) (return #f))
                  (let ([maxl (field ctx max-len)])
                    (let ([res (with-cell-ref #:types (i32) s0 slot0 row0 n0 row1 n1 params np t0 i0
                                 (lambda ([a0 : (Ref SqlResultCell)])
                                   (with-cell-ref #:types (i32) s1 slot1 row0 n0 row1 n1 params np t1 i1
                                     (lambda ([a1 : (Ref SqlResultCell)])
                                       (sql-concat-2! a0 a1 maxl out)))))])
                      (= res 0))))))]
           [(and (= argc 2) (or (= id (FN_ROUND)) (= id (FN_INSTR)) (= id (FN_SUBSTR))))
            (var [t0 : SqlResultCell (sql-null-cell)]) (var [t1 : SqlResultCell (sql-null-cell)])
            (var [i0 : u64 0]) (var [i1 : u64 0])
            (let-view ([slot0 (slice-at arg-slots 0)] [slot1 (slice-at arg-slots 1)])
              (let ([s0 (pure-eval-opt! slot0 row0 n0 row1 n1 params np ctx d t0 i0)])
                (when (< s0 0) (return #f))
                (let ([s1 (pure-eval-opt! slot1 row0 n0 row1 n1 params np ctx d t1 i1)])
                  (when (< s1 0) (return #f))
                  (= (call-builtin-2-refs! id s0 slot0 t0 i0 s1 slot1 t1 i1 row0 n0 row1 n1 params np out) 0))))]
           [(and (= argc 3) (or (= id (FN_SUBSTR)) (= id (FN_REPLACE))))
            (var [t0 : SqlResultCell (sql-null-cell)])
            (var [t1 : SqlResultCell (sql-null-cell)])
            (var [t2 : SqlResultCell (sql-null-cell)])
            (var [i0 : u64 0]) (var [i1 : u64 0]) (var [i2 : u64 0])
            (let-view ([slot0 (slice-at arg-slots 0)]
                       [slot1 (slice-at arg-slots 1)]
                       [slot2 (slice-at arg-slots 2)])
              (let ([s0 (pure-eval-opt! slot0 row0 n0 row1 n1 params np ctx d t0 i0)])
                (when (< s0 0) (return #f))
                (let ([s1 (pure-eval-opt! slot1 row0 n0 row1 n1 params np ctx d t1 i1)])
                  (when (< s1 0) (return #f))
                  (let ([s2 (pure-eval-opt! slot2 row0 n0 row1 n1 params np ctx d t2 i2)])
                    (when (< s2 0) (return #f))
                    (= (call-builtin-3-refs! id s0 slot0 t0 i0 s1 slot1 t1 i1 s2 slot2 t2 i2
                                             row0 n0 row1 n1 params np (field ctx max-len) out) 0)))))]
           [(and (= argc 2) (= id 0))
            ;; Pure zero-copy raw-BLOB vector distance (`vec_distance_cosine`, etc.)
            (var [t0 : SqlResultCell (sql-null-cell)]) (var [t1 : SqlResultCell (sql-null-cell)])
            (var [i0 : u64 0]) (var [i1 : u64 0])
            (let-view ([slot0 (slice-at arg-slots 0)] [slot1 (slice-at arg-slots 1)])
              (let ([s0 (pure-eval-opt! slot0 row0 n0 row1 n1 params np ctx d t0 i0)])
                (when (< s0 0) (return #f))
                (let ([s1 (pure-eval-opt! slot1 row0 n0 row1 n1 params np ctx d t1 i1)])
                  (when (< s1 0) (return #f))
                  (= (call-vec2-refs! (field e col) s0 slot0 t0 i0 s1 slot1 t1 i1
                                      row0 n0 row1 n1 params np out) 1))))]
           [else #f]))]
      [EXPR_IS_NULL
       (var [ta : SqlResultCell (sql-null-cell)]) (var [ia : u64 0])
       (let ([sa (pure-eval-opt! (field e a) row0 n0 row1 n1 params np ctx d ta ia)])
         (when (< sa 0) (return #f))
         (let ([is-n (= (cell-tag-fast sa (field e a) row0 n0 row1 n1 params np ta ia) SQLITE_NULL)])
           (mut-set! out (cell-int (if (if (field e negated) (not is-n) is-n) 1 0))))
         #t)]
      [else #f])))

(define-fn (sql-eval-pure-expr! [e : (Ref SqlExpr)]
                                [row0 : (Ref (Slice SqlResultCell n0))] [n0 : u64]
                                [row1 : (Ref (Slice SqlResultCell n1))] [n1 : u64]
                                [params : (Ref (Slice SqlResultCell np))] [np : u64]
                                [ctx : (Ref SqlEvalCtx)] [depth : i32]
                                [out : (Mut SqlResultCell)]) -> bool
  (when (or (field ctx has-agg-win)
            (>= (+ depth (zext i32 (field e height))) EV_MAX_EXPR_DEPTH))
    (return #f))
  (pure-eval-rec! e row0 n0 row1 n1 params np ctx depth out))

;; Pure 0-effect WHERE predicate evaluator.
;; Returns: 1 = truthy, 0 = false/NULL, -2 = fallback to full effectful evaluator.
(define-fn (sql-eval-pure-where! [e : (Ref SqlExpr)]
                                 [row0 : (Ref (Slice SqlResultCell n0))] [n0 : u64]
                                 [row1 : (Ref (Slice SqlResultCell n1))] [n1 : u64]
                                 [params : (Ref (Slice SqlResultCell np))] [np : u64]
                                 [ctx : (Ref SqlEvalCtx)] [depth : i32]) -> i32
  (when (or (field ctx has-agg-win)
            (>= (+ depth (zext i32 (field e height))) EV_MAX_EXPR_DEPTH))
    (return -2))
  (let ([k (field e kind)])
    (when (= k EXPR_BIN)
      (let ([op (field e op)])
        (when (= op TOK_OR)
          (use-view [(xa ca) (optional-box-view (field e a))]
                    [(xb cb) (optional-box-view (field e b))])
          (when (> ca 0)
            (let-view ([ea (slice-at xa 0)])
              (let ([ra (sql-eval-pure-where! ea row0 n0 row1 n1 params np ctx depth)])
                (when (or (= ra 1) (= ra -2)) (return ra)))))
          (if (> cb 0)
              (let-view ([eb (slice-at xb 0)])
                (return (sql-eval-pure-where! eb row0 n0 row1 n1 params np ctx depth)))
              (return 0)))
        (when (= op TOK_AND)
          (use-view [(xa ca) (optional-box-view (field e a))]
                    [(xb cb) (optional-box-view (field e b))])
          (if (> ca 0)
              (let-view ([ea (slice-at xa 0)])
                (let ([ra (sql-eval-pure-where! ea row0 n0 row1 n1 params np ctx depth)])
                  (when (<= ra 0) (return ra))))
              (return 0))
          (if (> cb 0)
              (let-view ([eb (slice-at xb 0)])
                (return (sql-eval-pure-where! eb row0 n0 row1 n1 params np ctx depth)))
              (return 0)))
        ;; Zero-copy `other = substr(s, pos, len)` predicate (Sudoku inner NOT EXISTS!)
        (when (or (= op TOK_EQ) (= op TOK_NE))
          (use-view [(xa ca) (optional-box-view (field e a))]
                    [(xb cb) (optional-box-view (field e b))])
          (when (and (> ca 0) (> cb 0))
            (let-view ([ea (slice-at xa 0)] [eb (slice-at xb 0)])
              (cond
                [(= (field ea kind) EXPR_FUNC)
                 (let ([sr (pure-eval-slice-predicate! ea eb op row0 n0 row1 n1 params np ctx)])
                   (when (>= sr 0) (return sr)))]
                [(= (field eb kind) EXPR_FUNC)
                 (let ([sr (pure-eval-slice-predicate! eb ea op row0 n0 row1 n1 params np ctx)])
                   (when (>= sr 0) (return sr)))]))))
        ;; Unboxed numeric comparison (`x < 1000000`, `(x*x+y*y) < 4.0`, `ind > 0`)
        (when (and (>= op TOK_EQ) (<= op TOK_GE) (<= (field e height) 8))
          (let ([rn (pure-eval-bound-number e row0 n0 row1 n1 params np ctx)])
            (when (= (field rn tag) 1) (return (if (!= (pure-num-i rn) 0) 1 0)))))))
    ;; Zero-copy `LIKE` / `GLOB` without ESCAPE (`c LIKE ?1` in main 140 / 142!)
    (when (and (or (= k EXPR_LIKE) (= k EXPR_GLOB)) (box-empty? (field e c)))
      (let ([glob (= k EXPR_GLOB)] [neg (field e negated)])
        ;; Ultra-fast zero-cell-alloc path when both operands are direct borrowed leaves
        (use-view [(xa ca) (optional-box-view (field e a))]
                  [(xb cb) (optional-box-view (field e b))])
        (when (and (> ca 0) (> cb 0))
          (let-view ([ea (slice-at xa 0)] [eb (slice-at xb 0)])
            (var [ia0 : u64 0]) (var [ib0 : u64 0])
            (let ([sa0 (pure-borrowed-leaf-src! ea n0 n1 np ctx ia0)]
                  [sb0 (pure-borrowed-leaf-src! eb n0 n1 np ctx ib0)])
              (when (and (> sa0 0) (> sb0 0))
                (let ([m (with-borrowed-leaf #:types (i32) sa0 ea row0 n0 row1 n1 params np ia0
                           (lambda ([s : (Ref SqlResultCell)])
                             (with-borrowed-leaf #:types (i32) sb0 eb row0 n0 row1 n1 params np ib0
                               (lambda ([p : (Ref SqlResultCell)])
                                 (sql-match s p s #f glob neg)))))])
                  (return (if (= m 1) 1 0)))))))
        (var [ts : SqlResultCell (sql-null-cell)])
        (var [tp : SqlResultCell (sql-null-cell)])
        (var [is : u64 0]) (var [ip : u64 0])
        (let ([ss (pure-eval-opt! (field e a) row0 n0 row1 n1 params np ctx (+ depth 1) ts is)])
          (when (< ss 0) (return -2))
          (let ([sp (pure-eval-opt! (field e b) row0 n0 row1 n1 params np ctx (+ depth 1) tp ip)])
            (when (< sp 0) (return -2))
            (let ([m (with-cell-ref #:types (i32) ss (field e a) row0 n0 row1 n1 params np ts is
                       (lambda ([s : (Ref SqlResultCell)])
                         (with-cell-ref #:types (i32) sp (field e b) row0 n0 row1 n1 params np tp ip
                           (lambda ([p : (Ref SqlResultCell)])
                             (sql-match s p tp #f glob neg)))))])
              (return (if (= m 1) 1 0)))))))
    ;; General pure expression fallback
    (var [v : SqlResultCell (sql-null-cell)])
    (when (pure-eval-rec! e row0 n0 row1 n1 params np ctx depth v)
      (return (if (sql-truthy? v) 1 0)))
    -2))

;; ============================================================================
;; Effectful Expression Comparison & Evaluation Helpers
;; ============================================================================

(define-fn (fast-expr-affinity [e : (Ref SqlExpr)] [ctx : (Ref SqlEvalCtx)]) -> u8
  #:effects (ScopeColBind)
  #:inline always
  (let ([k (field e kind)])
    (cond
      [(or (= k EXPR_LIT) (= k EXPR_PARAM)) AFF_NONE]
      [(fast-col-bound? e ctx) (field e bind-aff)]
      [else (sql-expr-affinity e #t)])))

;; Under a cast or a unary plus the column may already be bound too.
(define-fn (operand-collation [colls : (Ref SqlCollations)] [e : (Ref SqlExpr)]
                              [ctx : (Ref SqlEvalCtx)] [out-str : (Mut i32)]) -> u8
  #:effects (ScopeColBind)
  (cond
    [(fast-col-bound? e ctx)
     (mut-set! out-str 1)
     (field e bind-coll)]
    [(sql-keeps-collation? e)
     (use-view [(xs count) (optional-box-view (field e a))])
     (if (> count 0)
         (let-view ([child (slice-at xs 0)]) (operand-collation colls child ctx out-str))
         (begin (mut-set! out-str 0) COLL_BINARY))]
    [else (sql-expr-collation-strength colls e #t out-str)]))

(define-fn (fast-expr-collation [colls : (Ref SqlCollations)] [e : (Ref SqlExpr)]
                                [ctx : (Ref SqlEvalCtx)] [out-str : (Mut i32)]) -> u8
  #:effects (ScopeColBind)
  #:inline always
  (let ([k (field e kind)])
    (cond
      [(fast-col-bound? e ctx)
       (mut-set! out-str 1)
       (field e bind-coll)]
      [(sql-keeps-collation? e) (operand-collation colls e ctx out-str)]
      [(and (!= k EXPR_COLLATE) (!= k EXPR_COL))
       (mut-set! out-str 0)
       COLL_BINARY]
      [else (sql-expr-collation-strength colls e #t out-str)])))

(define-fn (eval-cmp-cells [a : (Ref SqlResultCell)] [ea : (Ref SqlExpr)]
                           [b : (Ref SqlResultCell)] [eb : (Ref SqlExpr)] [has-eb : bool]
                           [colls : (Ref SqlCollations)]
                           [enums : (Ref SqlEnums)] [ctx : (Ref SqlEvalCtx)]) -> i32
  #:effects (ScopeColBind SqlCollateSlices)
  (let ([ta (field a tag)] [tb (field b tag)]
        [sub-a (field a subtype)] [sub-b (field b subtype)])
    (when (and (field ctx has-enums)
               (= ta SQLITE_TEXT) (= tb SQLITE_TEXT)
               (!= sub-a sub-b))
      (let ([ecmp (sql-enums-cmp-enum-text enums a b)])
        (when (!= ecmp 2) (return ecmp))))
    (let* ([aff-a (sql-cmp-column-affinity (fast-expr-affinity ea ctx))]
           [aff-b (if has-eb (sql-cmp-column-affinity (fast-expr-affinity eb ctx)) AFF_NONE)])
      (when (and (= sub-a 0) (= sub-b 0) (!= aff-a AFF_TEXT) (!= aff-b AFF_TEXT))
        (when (and (= ta SQLITE_INTEGER) (= tb SQLITE_INTEGER))
          (let ([ia (field a i)] [ib (field b i)])
            (return (if (< ia ib) -1 (if (> ia ib) 1 0)))))
        (when (and (= ta SQLITE_FLOAT) (= tb SQLITE_FLOAT))
          (let ([fa (field a f)] [fb (field b f)])
            (when (and (f= fa fa) (f= fb fb))
              (return (if (f< fa fb) -1 (if (f> fa fb) 1 0)))))))
      (var [sa : i32 0])
      (var [sb : i32 0])
      (let* ([ca (fast-expr-collation colls ea ctx sa)]
             [cb (if has-eb (fast-expr-collation colls eb ctx sb) COLL_BINARY)]
             [coll (sql-cmp-collation-pair ca sa cb sb)])
        (if (or (!= sub-a 0) (!= sub-b 0))
            (rich-val-cmp-fast a b coll)
            (sql-cmp-cells-affinity a aff-a b aff-b coll))))))

(define-fn (eval-cmp-opt-b [a : (Ref SqlResultCell)] [ea : (Ref SqlExpr)]
                           [sb : i32] [slot-b : (Ref (OptionalBox SqlExpr))]
                           [row0 : (Ref (Slice SqlResultCell n0))] [n0 : u64]
                           [row1 : (Ref (Slice SqlResultCell n1))] [n1 : u64]
                           [params : (Ref (Slice SqlResultCell np))] [np : u64]
                           [tmp-b : (Ref SqlResultCell)] [idx-b : u64]
                           [eb : (Ref SqlExpr)] [has-eb : bool]
                           [colls : (Ref SqlCollations)]
                           [enums : (Ref SqlEnums)] [ctx : (Ref SqlEvalCtx)]) -> i32
  #:effects (ScopeColBind SqlCollateSlices)
  (cond
    [(and (= sb 3) (< idx-b n0))
     (let-view ([b (slice-at row0 idx-b)])
       (eval-cmp-cells a ea b eb has-eb colls enums ctx))]
    [(and (= sb 4) (< idx-b n1))
     (let-view ([b (slice-at row1 idx-b)])
       (eval-cmp-cells a ea b eb has-eb colls enums ctx))]
    [(and (= sb 2) (< idx-b np))
     (let-view ([b (slice-at params idx-b)])
       (eval-cmp-cells a ea b eb has-eb colls enums ctx))]
    [(= sb 1)
     (let-view ([(xs n) (optional-box-view slot-b)])
       (if (> n 0)
           (let-view ([e (slice-at xs 0)])
             (with-view ([b e -> lit])
               (eval-cmp-cells a ea b eb has-eb colls enums ctx)))
           (eval-cmp-cells a ea tmp-b eb has-eb colls enums ctx)))]
    [else (eval-cmp-cells a ea tmp-b eb has-eb colls enums ctx)]))

(define-fn (eval-cmp-refs [sa : i32] [slot-a : (Ref (OptionalBox SqlExpr))]
                          [tmp-a : (Ref SqlResultCell)] [idx-a : u64]
                          [ea : (Ref SqlExpr)]
                          [sb : i32] [slot-b : (Ref (OptionalBox SqlExpr))]
                          [tmp-b : (Ref SqlResultCell)] [idx-b : u64]
                          [eb : (Ref SqlExpr)] [has-eb : bool]
                          [row0 : (Ref (Slice SqlResultCell n0))] [n0 : u64]
                          [row1 : (Ref (Slice SqlResultCell n1))] [n1 : u64]
                          [params : (Ref (Slice SqlResultCell np))] [np : u64]
                          [colls : (Ref SqlCollations)]
                          [enums : (Ref SqlEnums)] [ctx : (Ref SqlEvalCtx)]) -> i32
  #:effects (ScopeColBind SqlCollateSlices)
  (cond
    [(and (= sa 3) (< idx-a n0))
     (let-view ([a (slice-at row0 idx-a)])
       (eval-cmp-opt-b a ea sb slot-b row0 n0 row1 n1 params np tmp-b idx-b eb has-eb colls enums ctx))]
    [(and (= sa 4) (< idx-a n1))
     (let-view ([a (slice-at row1 idx-a)])
       (eval-cmp-opt-b a ea sb slot-b row0 n0 row1 n1 params np tmp-b idx-b eb has-eb colls enums ctx))]
    [(and (= sa 2) (< idx-a np))
     (let-view ([a (slice-at params idx-a)])
       (eval-cmp-opt-b a ea sb slot-b row0 n0 row1 n1 params np tmp-b idx-b eb has-eb colls enums ctx))]
    [(= sa 1)
     (let-view ([(xs n) (optional-box-view slot-a)])
       (if (> n 0)
           (let-view ([e (slice-at xs 0)])
             (with-view ([a e -> lit])
               (eval-cmp-opt-b a ea sb slot-b row0 n0 row1 n1 params np tmp-b idx-b eb has-eb colls enums ctx)))
           (eval-cmp-opt-b tmp-a ea sb slot-b row0 n0 row1 n1 params np tmp-b idx-b eb has-eb colls enums ctx)))]
    [else (eval-cmp-opt-b tmp-a ea sb slot-b row0 n0 row1 n1 params np tmp-b idx-b eb has-eb colls enums ctx)]))

(define-fn (call-special2-b! [e : (Ref SqlExpr)] [a0 : (Ref SqlResultCell)]
                             [s1 : i32] [slot1 : (Ref (OptionalBox SqlExpr))]
                             [row0 : (Ref (Slice SqlResultCell n0))] [n0 : u64]
                             [row1 : (Ref (Slice SqlResultCell n1))] [n1 : u64]
                             [params : (Ref (Slice SqlResultCell np))] [np : u64]
                             [tmp1 : (Ref SqlResultCell)] [idx1 : u64]
                             [depth : i32] [out : (Mut SqlResultCell)]) -> i32
  #:effects (EvalCallSpecial2)
  (cond
    [(and (= s1 3) (< idx1 n0))
     (let-view ([a1 (slice-at row0 idx1)]) (perform EvalCallSpecial2 e a0 a1 depth out))]
    [(and (= s1 4) (< idx1 n1))
     (let-view ([a1 (slice-at row1 idx1)]) (perform EvalCallSpecial2 e a0 a1 depth out))]
    [(and (= s1 2) (< idx1 np))
     (let-view ([a1 (slice-at params idx1)]) (perform EvalCallSpecial2 e a0 a1 depth out))]
    [(= s1 1)
     (let-view ([(xs n) (optional-box-view slot1)])
       (if (> n 0)
           (let-view ([ex (slice-at xs 0)])
             (with-view ([a1 ex -> lit]) (perform EvalCallSpecial2 e a0 a1 depth out)))
           (perform EvalCallSpecial2 e a0 tmp1 depth out)))]
    [else (perform EvalCallSpecial2 e a0 tmp1 depth out)]))

(define-fn (call-special2-refs! [e : (Ref SqlExpr)]
                                [s0 : i32] [slot0 : (Ref (OptionalBox SqlExpr))]
                                [tmp0 : (Ref SqlResultCell)] [idx0 : u64]
                                [s1 : i32] [slot1 : (Ref (OptionalBox SqlExpr))]
                                [tmp1 : (Ref SqlResultCell)] [idx1 : u64]
                                [row0 : (Ref (Slice SqlResultCell n0))] [n0 : u64]
                                [row1 : (Ref (Slice SqlResultCell n1))] [n1 : u64]
                                [params : (Ref (Slice SqlResultCell np))] [np : u64]
                                [depth : i32] [out : (Mut SqlResultCell)]) -> i32
  #:effects (EvalCallSpecial2)
  (cond
    [(and (= s0 3) (< idx0 n0))
     (let-view ([a0 (slice-at row0 idx0)])
       (call-special2-b! e a0 s1 slot1 row0 n0 row1 n1 params np tmp1 idx1 depth out))]
    [(and (= s0 4) (< idx0 n1))
     (let-view ([a0 (slice-at row1 idx0)])
       (call-special2-b! e a0 s1 slot1 row0 n0 row1 n1 params np tmp1 idx1 depth out))]
    [(and (= s0 2) (< idx0 np))
     (let-view ([a0 (slice-at params idx0)])
       (call-special2-b! e a0 s1 slot1 row0 n0 row1 n1 params np tmp1 idx1 depth out))]
    [(= s0 1)
     (let-view ([(xs n) (optional-box-view slot0)])
       (if (> n 0)
           (let-view ([ex (slice-at xs 0)])
             (with-view ([a0 ex -> lit])
               (call-special2-b! e a0 s1 slot1 row0 n0 row1 n1 params np tmp1 idx1 depth out)))
           (call-special2-b! e tmp0 s1 slot1 row0 n0 row1 n1 params np tmp1 idx1 depth out)))]
    [else (call-special2-b! e tmp0 s1 slot1 row0 n0 row1 n1 params np tmp1 idx1 depth out)]))

(define-fn (rich-typeof-override! [a0 : (Ref SqlResultCell)] [out : (Mut SqlResultCell)]) -> bool
  (let ([sub (field a0 subtype)])
    (when (= sub SUBTYPE_NONE) (return #f))
    (switch sub
      [SUBTYPE_BOOL  (mut-set! out (cell-text-lit (bytes-lit "boolean"))) #t]
      [SUBTYPE_UUID  (mut-set! out (cell-text-lit (bytes-lit "uuid")))    #t]
      [SUBTYPE_JSON  (mut-set! out (cell-text-lit (bytes-lit "json")))    #t]
      [SUBTYPE_JSONB (mut-set! out (cell-text-lit (bytes-lit "jsonb")))   #t]
      [SUBTYPE_ENUM  (mut-set! out (cell-text-lit (bytes-lit "enum")))    #t]
      [SUBTYPE_ARRAY (mut-set! out (cell-text-lit (bytes-lit "array")))   #t]
      [else #f])))

(define-fn (emit-builtin-err! [res : i32] [name : (Ref CString)]) -> bool
  #:effects (EvalSetError)
  (switch res
    [0 #t]
    [-1 (emit-err-lit! EV_SQLITE_ERROR (bytes-lit "integer overflow") #f) #f]
    [-2 (emit-err-lit! EV_SQLITE_TOOBIG (bytes-lit "string or blob too big") #f) #f]
    [-3 (emit-err-lit! EV_SQLITE_ERROR (bytes-lit "wrong number of arguments to function glob()") #f) #f]
    [else (emit-fn-err! (bytes-lit "no such function: ") name (bytes-empty)) #f]))

;; ============================================================================
;; Full Effectful Recursive AST Evaluator
;; ============================================================================

(define-fn (eval-opt! [slot : (Ref (OptionalBox SqlExpr))]
                      [row0 : (Ref (Slice SqlResultCell n0))] [n0 : u64]
                      [row1 : (Ref (Slice SqlResultCell n1))] [n1 : u64]
                      [params : (Ref (Slice SqlResultCell np))] [np : u64]
                      [colls : (Ref SqlCollations)]
                      [enums : (Ref SqlEnums)] [ctx : (Ref SqlEvalCtx)]
                      [depth : i32] [out : (Mut SqlResultCell)]) -> bool
  #:effects (ScopeColBind SqlCollateSlices ExtClockMillis ExtLocalOffset
             EvalResolveCol EvalAggOrWin EvalSubq EvalCallSpecial EvalCallSpecial2 EvalSetError)
  (use-view [(xs cnt) (optional-box-view slot)])
  (if (= cnt 0)
      (begin (mut-set! out (sql-null-cell)) #t)
      (let-view ([e (slice-at xs 0)])
        (eval-rec! e row0 n0 row1 n1 params np colls enums ctx depth out))))

(define-fn (eval-opt-fast! [slot : (Ref (OptionalBox SqlExpr))]
                           [row0 : (Ref (Slice SqlResultCell n0))] [n0 : u64]
                           [row1 : (Ref (Slice SqlResultCell n1))] [n1 : u64]
                           [params : (Ref (Slice SqlResultCell np))] [np : u64]
                           [colls : (Ref SqlCollations)]
                           [enums : (Ref SqlEnums)] [ctx : (Ref SqlEvalCtx)]
                           [depth : i32]
                           [tmp : (Mut SqlResultCell)] [out-idx : (Mut u64)]) -> i32
  #:effects (ScopeColBind SqlCollateSlices ExtClockMillis ExtLocalOffset
             EvalResolveCol EvalAggOrWin EvalSubq EvalCallSpecial EvalCallSpecial2 EvalSetError)
  (use-view [(xs cnt) (optional-box-view slot)])
  (when (= cnt 0)
    (mut-set! tmp (sql-null-cell))
    (return 0))
  (let-view ([e (slice-at xs 0)])
    (when (not (field ctx has-agg-win))
      (let ([lsrc (pure-leaf-src! e n0 n1 np ctx tmp out-idx)])
        (when (>= lsrc 0) (return lsrc))))
    (if (eval-rec! e row0 n0 row1 n1 params np colls enums ctx depth tmp) 0 -1)))

(define-fn (dispatch-func-slice! [e : (Ref SqlExpr)]
                                 [args : (Ref (Slice SqlResultCell argc))] [argc : u64]
                                 [id : u32] [ext-id : i32] [skip-special : bool]
                                 [colls : (Ref SqlCollations)]
                                 [enums : (Ref SqlEnums)] [ctx : (Ref SqlEvalCtx)]
                                 [depth : i32] [out : (Mut SqlResultCell)]) -> i32
  #:effects (ScopeColBind SqlCollateSlices ExtClockMillis ExtLocalOffset
             EvalCallSpecial EvalSetError)
  (when (and (not skip-special)
             (or (udf-overrides-id? ctx id) (and (= id 0) (= ext-id 0))))
    (let ([src (perform EvalCallSpecial e args argc depth out)])
      (when (> src 0) (return 1))
      (when (< src 0) (return -1))))
  (when (and (= id (FN_TYPEOF)) (= argc 1))
    (when (let-view ([a0 (slice-at args 0)]) (rich-typeof-override! a0 out))
      (return 1)))
  (when (and (= id 0) (= ext-id 0) (not (cstring-null? (field e col))))
    (var [ebuf : (Array u8 256) (array-repeat (trunc u8 0) 256)])
    (let ([rrc (let-view ([(fs fn) (cstring-view (field e col))])
                 (let-view #:mut ([es (array-slice ebuf)])
                   (handle
                     (rich-eval-builtin! fs fn args argc out es 256)
                     [(RichEnumLookup tid lbl ln) (sql-enums-rich-lookup enums tid lbl ln)]
                     [(RichEnumFindByName nm nl) (sql-enums-rich-find-by-name enums nm nl)]
                     [(RichEnumGetInfo tid idx ob) (sql-enums-rich-get-info enums tid idx ob)])))])
      (when (> rrc 0) (return 1))
      (when (< rrc 0)
        (let-view ([es (array-slice ebuf)])
          (emit-err-buf! EV_SQLITE_ERROR es 256 (bytes-lit "rich-type function error")))
        (return -1))))
  (when (and (!= ext-id 0) (or (= id 0) (> argc 0)))
    (var [ebuf : (Array u8 256) (array-repeat (trunc u8 0) 256)])
    (let ([erc (let-view #:mut ([es (array-slice ebuf)])
                 (ext-run! ext-id args argc out es 256))])
      (when (!= erc 0)
        (mut-set! out (sql-null-cell))
        (let-view ([es (array-slice ebuf)])
          (emit-err-buf! EV_SQLITE_ERROR es 256 (bytes-lit "extension function error")))
        (return -1))
      (return 1)))
  (let* ([coll : u8
          (if (and (>= argc 2) (or (= id 11) (= id 18) (= id 24)))
              (sql-scalar-collation colls e #t)
              COLL_BINARY)]
         [res (handle
                (sql-builtin! id (field e col) args argc coll (field ctx max-len) out)
                [(ScalarCompare a b c)
                 (let-view ([(x nx) (sql-cell-bytes a)] [(y ny) (sql-cell-bytes b)])
                   (perform SqlCollateSlices x nx y ny c))])])
    (when (and (> res 0) (<= (zext u64 res) argc))
      (return (+ res 1)))
    (if (emit-builtin-err! res (field e col)) 1 -1)))

(define-fn (eval-call-func! [e : (Ref SqlExpr)]
                            [row0 : (Ref (Slice SqlResultCell n0))] [n0 : u64]
                            [row1 : (Ref (Slice SqlResultCell n1))] [n1 : u64]
                            [params : (Ref (Slice SqlResultCell np))] [np : u64]
                            [colls : (Ref SqlCollations)]
                            [enums : (Ref SqlEnums)] [ctx : (Ref SqlEvalCtx)]
                            [depth : i32] [out : (Mut SqlResultCell)]) -> bool
  #:effects (ScopeColBind SqlCollateSlices ExtClockMillis ExtLocalOffset
             EvalResolveCol EvalAggOrWin EvalSubq EvalCallSpecial EvalCallSpecial2 EvalSetError)
  #:inline never
  ;; The parser cannot tell an application's scalar function from its
  ;; aggregates, which never get here.
  (unless (box-empty? (field e a))
    (emit-fn-err! (bytes-lit "FILTER may not be used with non-aggregate ") (field e col) (bytes-lit "()"))
    (return #f))
  (use-view [(arg-slots argc) (boxed-slice-view (field e args))])
  (let* ([id (zext u32 (field (field e facts) scalar-id))]
         [ext-id (sext i32 (field (field e facts) extension-id))]
         [no-udf (not (udf-overrides-id? ctx id))])
    (when (= argc 0)
      (when (and no-udf (= ext-id 0) (= id (FN_RANDOM)))
        (return (emit-builtin-err! (sql-builtin-0! id out) (field e col))))
      (when (or (not no-udf) (and (= id 0) (= ext-id 0)))
        (let ([emp (vec-new #:types (SqlResultCell))])
          (let-view ([(as an) (vec-slice emp)])
            (let ([src (perform EvalCallSpecial e as an depth out)])
              (when (> src 0) (return #t))
              (when (< src 0) (return #f)))))))
    (when (and no-udf (= argc 1) (= ext-id 0)
               (or (= id (FN_LENGTH)) (= id (FN_ABS)) (= id (FN_ROUND)) (= id (FN_TYPEOF))))
      (var [t0 : SqlResultCell (sql-null-cell)]) (var [i0 : u64 0])
      (let-view ([slot0 (slice-at arg-slots 0)])
        (let ([s0 (eval-opt-fast! slot0 row0 n0 row1 n1 params np colls enums ctx depth t0 i0)])
          (when (< s0 0) (return #f))
          (let ([res (with-cell-ref #:types (i32) s0 slot0 row0 n0 row1 n1 params np t0 i0
                       (lambda ([a0 : (Ref SqlResultCell)])
                         (if (and (= id (FN_TYPEOF)) (rich-typeof-override! a0 out))
                             0
                             (sql-builtin-1! id a0 out))))])
            (return (emit-builtin-err! res (field e col)))))))
    (when (and no-udf (= argc 2) (= ext-id 0)
               (or (= id (FN_ROUND)) (= id (FN_INSTR)) (= id (FN_SUBSTR))))
      (var [t0 : SqlResultCell (sql-null-cell)]) (var [t1 : SqlResultCell (sql-null-cell)])
      (var [i0 : u64 0]) (var [i1 : u64 0])
      (let-view ([slot0 (slice-at arg-slots 0)] [slot1 (slice-at arg-slots 1)])
        (let ([s0 (eval-opt-fast! slot0 row0 n0 row1 n1 params np colls enums ctx depth t0 i0)])
          (when (< s0 0) (return #f))
          (let ([s1 (eval-opt-fast! slot1 row0 n0 row1 n1 params np colls enums ctx depth t1 i1)])
            (when (< s1 0) (return #f))
            (let ([res (call-builtin-2-refs! id s0 slot0 t0 i0 s1 slot1 t1 i1 row0 n0 row1 n1 params np out)])
              (return (emit-builtin-err! res (field e col))))))))
    (when (and no-udf (= argc 3) (= ext-id 0)
               (or (= id (FN_SUBSTR)) (= id (FN_REPLACE))))
      (var [t0 : SqlResultCell (sql-null-cell)])
      (var [t1 : SqlResultCell (sql-null-cell)])
      (var [t2 : SqlResultCell (sql-null-cell)])
      (var [i0 : u64 0]) (var [i1 : u64 0]) (var [i2 : u64 0])
      (let-view ([slot0 (slice-at arg-slots 0)]
                 [slot1 (slice-at arg-slots 1)]
                 [slot2 (slice-at arg-slots 2)])
        (let ([s0 (eval-opt-fast! slot0 row0 n0 row1 n1 params np colls enums ctx depth t0 i0)])
          (when (< s0 0) (return #f))
          (let ([s1 (eval-opt-fast! slot1 row0 n0 row1 n1 params np colls enums ctx depth t1 i1)])
            (when (< s1 0) (return #f))
            (let ([s2 (eval-opt-fast! slot2 row0 n0 row1 n1 params np colls enums ctx depth t2 i2)])
              (when (< s2 0) (return #f))
              (let ([res (call-builtin-3-refs! id s0 slot0 t0 i0 s1 slot1 t1 i1 s2 slot2 t2 i2
                                               row0 n0 row1 n1 params np (field ctx max-len) out)])
                (return (emit-builtin-err! res (field e col)))))))))
    (when (and (= argc 2) (or (not no-udf) (and (= id 0) (= ext-id 0))))
      (var [t0 : SqlResultCell (sql-null-cell)]) (var [t1 : SqlResultCell (sql-null-cell)])
      (var [i0 : u64 0]) (var [i1 : u64 0])
      (let-view ([slot0 (slice-at arg-slots 0)] [slot1 (slice-at arg-slots 1)])
        (let ([s0 (eval-opt-fast! slot0 row0 n0 row1 n1 params np colls enums ctx depth t0 i0)])
          (when (< s0 0) (return #f))
          (let ([s1 (eval-opt-fast! slot1 row0 n0 row1 n1 params np colls enums ctx depth t1 i1)])
            (when (< s1 0) (return #f))
            (when (and no-udf (= id 0) (= ext-id 0))
              (when (= (call-vec2-refs! (field e col) s0 slot0 t0 i0 s1 slot1 t1 i1
                                        row0 n0 row1 n1 params np out) 1)
                (return #t)))
            (let ([src (call-special2-refs! e s0 slot0 t0 i0 s1 slot1 t1 i1 row0 n0 row1 n1 params np depth out)])
              (when (> src 0) (return #t))
              (when (< src 0) (return #f))
              (var [arr2 : (Array SqlResultCell 2)
                    (array-make (take-opt-cell s0 slot0 row0 n0 row1 n1 params np t0 i0)
                                (take-opt-cell s1 slot1 row0 n0 row1 n1 params np t1 i1))])
              (let ([drc (let-view ([as (array-slice arr2)])
                           (dispatch-func-slice! e as 2 id ext-id #t colls enums ctx depth out))])
                (when (> drc 1)
                  (let ([pick (- (zext u64 drc) 2)])
                    (when (< pick 2)
                      (let-view ([as (array-slice arr2)])
                        (let-view ([ch (slice-at as pick)])
                          (mut-set! out (sql-cell-clone ch))))))
                  (return #t))
                (return (> drc 0))))))))
    (if (<= argc 8)
        (begin
          (var [sargs : (Array SqlResultCell 8)
                (array-make (sql-null-cell) (sql-null-cell) (sql-null-cell) (sql-null-cell)
                            (sql-null-cell) (sql-null-cell) (sql-null-cell) (sql-null-cell))])
          (for-index ([i argc])
            (let-view ([slot (slice-at arg-slots i)])
              (var [v : SqlResultCell (sql-null-cell)])
              (unless (eval-opt! slot row0 n0 row1 n1 params np colls enums ctx depth v)
                (return #f))
              (array-set! sargs i v)))
          (let ([drc (let-view ([all (array-slice sargs)])
                       (let-view ([as (sub-slice all 0 argc)])
                         (dispatch-func-slice! e as argc id ext-id #f colls enums ctx depth out)))])
            (when (> drc 1)
              (let ([pick (- (zext u64 drc) 2)])
                (when (< pick argc)
                  (let-view ([all (array-slice sargs)])
                    (let-view ([ch (slice-at all pick)])
                      (mut-set! out (sql-cell-clone ch))))))
              (return #t))
            (> drc 0)))
        (let ([args (vec-with-cap #:types (SqlResultCell) argc)])
          (for-index ([i argc])
            (let-view ([slot (slice-at arg-slots i)])
              (var [v : SqlResultCell (sql-null-cell)])
              (unless (eval-opt! slot row0 n0 row1 n1 params np colls enums ctx depth v)
                (return #f))
              (vec-push! args v)))
          (let ([drc (let-view ([(as an) (vec-slice args)])
                       (dispatch-func-slice! e as an id ext-id #f colls enums ctx depth out))])
            (when (> drc 1)
              (let ([pick (- (zext u64 drc) 2)])
                (match (vec-replace! args pick (sql-null-cell))
                  [(VecSome chosen) (mut-set! out chosen)]
                  [(VecNone) (mut-set! out (sql-null-cell))]))
              (return #t))
            (> drc 0))))))

(define-fn (eval-like-glob! [e : (Ref SqlExpr)] [glob : bool]
                            [row0 : (Ref (Slice SqlResultCell n0))] [n0 : u64]
                            [row1 : (Ref (Slice SqlResultCell n1))] [n1 : u64]
                            [params : (Ref (Slice SqlResultCell np))] [np : u64]
                            [colls : (Ref SqlCollations)]
                            [enums : (Ref SqlEnums)] [ctx : (Ref SqlEvalCtx)]
                            [depth : i32]) -> i32
  #:effects (ScopeColBind SqlCollateSlices ExtClockMillis ExtLocalOffset
             EvalResolveCol EvalAggOrWin EvalSubq EvalCallSpecial EvalCallSpecial2 EvalSetError)
  #:inline never
  (use-view [(xc cc) (optional-box-view (field e c))])
  (var [ts : SqlResultCell (sql-null-cell)])
  (var [tp : SqlResultCell (sql-null-cell)])
  (var [is : u64 0]) (var [ip : u64 0])
  (let ([ss (eval-opt-fast! (field e a) row0 n0 row1 n1 params np colls enums ctx depth ts is)])
    (when (< ss 0) (return -2))
    (let ([sp (eval-opt-fast! (field e b) row0 n0 row1 n1 params np colls enums ctx depth tp ip)])
      (when (< sp 0) (return -2))
      (var [tesc : SqlResultCell (sql-null-cell)])
      (var [iesc : u64 0]) (var [sesc : i32 0])
      (when (> cc 0)
        (set! sesc (eval-opt-fast! (field e c) row0 n0 row1 n1 params np colls enums ctx depth tesc iesc))
        (when (< sesc 0) (return -2)))
      (let ([has-esc (> cc 0)] [neg (field e negated)])
        (let ([m (if has-esc
                     (let ([ecell (take-opt-cell sesc (field e c) row0 n0 row1 n1 params np tesc iesc)])
                       (with-cell-ref #:types (i32) ss (field e a) row0 n0 row1 n1 params np ts is
                         (lambda ([s : (Ref SqlResultCell)])
                           (with-cell-ref #:types (i32) sp (field e b) row0 n0 row1 n1 params np tp ip
                             (lambda ([p : (Ref SqlResultCell)])
                               (sql-match s p ecell #t glob neg))))))
                     (with-cell-ref #:types (i32) ss (field e a) row0 n0 row1 n1 params np ts is
                       (lambda ([s : (Ref SqlResultCell)])
                         (with-cell-ref #:types (i32) sp (field e b) row0 n0 row1 n1 params np tp ip
                           (lambda ([p : (Ref SqlResultCell)])
                             (sql-match s p tesc #f glob neg))))))])
          (when (= m -2)
            (emit-err-lit! EV_SQLITE_ERROR (bytes-lit "ESCAPE expression must be a single character") #f)
            (return -2))
          m)))))

(define-fn (eval-cast-rich-slow! [col : (Ref CString)] [a : SqlResultCell]
                                 [enums : (Ref SqlEnums)] [out : (Mut SqlResultCell)]) -> bool
  #:effects (EvalSetError)
  #:inline never
  (var [ebuf : (Array u8 256) (array-repeat (trunc u8 0) 256)])
  (let ([crc (let-view ([(cs cn) (cstring-view col)])
               (let-view #:mut ([es (array-slice ebuf)])
                 (handle
                   (rich-cast! cs cn a out es 256)
                   [(RichEnumLookup tid lbl ln) (sql-enums-rich-lookup enums tid lbl ln)]
                   [(RichEnumFindByName nm nl) (sql-enums-rich-find-by-name enums nm nl)]
                   [(RichEnumGetInfo tid idx ob) (sql-enums-rich-get-info enums tid idx ob)])))])
    (when (< crc 0)
      (let-view ([es (array-slice ebuf)])
        (emit-err-buf! EV_SQLITE_ERROR es 256 (bytes-lit "cast error")))
      (mut-set! out (sql-null-cell))
      (return #f))
    (when (= crc 0)
      (let-view ([(cs cn) (cstring-view col)])
        (let ([aff (compute-affinity-span cs cn (bytes-empty) (span-sql 0 cn))])
          (mut-set! out (sql-cast aff a)))))
    #t))

(define-fn (eval-bin-ext2-slow! [ext-id : i32] [a : SqlResultCell] [b : SqlResultCell]
                                [out : (Mut SqlResultCell)]) -> bool
  #:effects (ExtClockMillis ExtLocalOffset EvalSetError)
  #:inline never
  (var [arr2 : (Array SqlResultCell 2) (array-make a b)])
  (var [ebuf : (Array u8 256) (array-repeat (trunc u8 0) 256)])
  (let ([erc (let-view ([as (array-slice arr2)])
               (let-view #:mut ([es (array-slice ebuf)])
                 (ext-run! ext-id as 2 out es 256)))])
    (when (!= erc 0)
      (mut-set! out (sql-null-cell))
      (let-view ([es (array-slice ebuf)])
        (emit-err-buf! EV_SQLITE_ERROR es 256 (bytes-lit "extension function error")))
      (return #f))
    #t))

(define-fn (eval-bin-at-gt-slow! [ext-id : i32] [a : SqlResultCell] [b : SqlResultCell]
                                 [enums : (Ref SqlEnums)] [out : (Mut SqlResultCell)]) -> bool
  #:effects (SqlCollateSlices ExtClockMillis ExtLocalOffset EvalSetError)
  #:inline never
  (if (or (= (field a subtype) SUBTYPE_ARRAY) (= (field b subtype) SUBTYPE_ARRAY))
      (begin
        (var [ebuf : (Array u8 256) (array-repeat (trunc u8 0) 256)])
        (let ([rc (let-view #:mut ([es (array-slice ebuf)])
                    (handle
                      (rich-array-contains! a b out es 256)
                      [(RichEnumLookup tid lbl ln) (sql-enums-rich-lookup enums tid lbl ln)]))])
          (when (< rc 0)
            (let-view ([es (array-slice ebuf)])
              (emit-err-buf! EV_SQLITE_ERROR es 256 (bytes-lit "array containment error")))
            (return #f))
          #t))
      (eval-bin-ext2-slow! ext-id a b out)))

(define-fn (eval-bin-amp2-slow! [a : SqlResultCell] [b : SqlResultCell]
                                [enums : (Ref SqlEnums)] [out : (Mut SqlResultCell)]) -> bool
  #:effects (SqlCollateSlices EvalSetError)
  #:inline never
  (var [ebuf : (Array u8 256) (array-repeat (trunc u8 0) 256)])
  (let ([rc (let-view #:mut ([es (array-slice ebuf)])
              (handle
                (rich-array-overlap! a b out es 256)
                [(RichEnumLookup tid lbl ln) (sql-enums-rich-lookup enums tid lbl ln)]))])
    (when (< rc 0)
      (let-view ([es (array-slice ebuf)])
        (emit-err-buf! EV_SQLITE_ERROR es 256 (bytes-lit "array overlap error")))
      (return #f))
    #t))

(define-fn (eval-bin-array-concat-slow! [a : SqlResultCell] [b : SqlResultCell]
                                        [out : (Mut SqlResultCell)]) -> bool
  #:effects (EvalSetError)
  #:inline never
  (var [ebuf : (Array u8 256) (array-repeat (trunc u8 0) 256)])
  (let ([rc (let-view #:mut ([es (array-slice ebuf)])
              (rich-array-concat! a b out es 256))])
    (when (< rc 0)
      (let-view ([es (array-slice ebuf)])
        (emit-err-buf! EV_SQLITE_ERROR es 256 (bytes-lit "corrupt array value")))
      (return #f))
    #t))

(define-fn (eval-bin-logic! [e : (Ref SqlExpr)] [disj : bool]
                            [row0 : (Ref (Slice SqlResultCell n0))] [n0 : u64]
                            [row1 : (Ref (Slice SqlResultCell n1))] [n1 : u64]
                            [params : (Ref (Slice SqlResultCell np))] [np : u64]
                            [colls : (Ref SqlCollations)]
                            [enums : (Ref SqlEnums)] [ctx : (Ref SqlEvalCtx)]
                            [d : i32] [out : (Mut SqlResultCell)]) -> bool
  #:inline never
  #:effects (ScopeColBind SqlCollateSlices ExtClockMillis ExtLocalOffset
             EvalResolveCol EvalAggOrWin EvalSubq EvalCallSpecial EvalCallSpecial2 EvalSetError)
  (var [ta : SqlResultCell (sql-null-cell)]) (var [ia : u64 0])
  (let ([sa (eval-opt-fast! (field e a) row0 n0 row1 n1 params np colls enums ctx d ta ia)])
    (when (< sa 0) (return #f))
    (let ([l-null (= (cell-tag-fast sa (field e a) row0 n0 row1 n1 params np ta ia) SQLITE_NULL)])
      (var [r : i32 (with-cell-ref #:types (i32) sa (field e a) row0 n0 row1 n1 params np ta ia
                      (lambda ([a : (Ref SqlResultCell)]) (sql-logical disj #f #f a)))])
      (when (= r -2)
        (var [tb : SqlResultCell (sql-null-cell)]) (var [ib : u64 0])
        (let ([sb (eval-opt-fast! (field e b) row0 n0 row1 n1 params np colls enums ctx d tb ib)])
          (when (< sb 0) (return #f))
          (set! r (with-cell-ref #:types (i32) sb (field e b) row0 n0 row1 n1 params np tb ib
                    (lambda ([b : (Ref SqlResultCell)]) (sql-logical disj #t l-null b))))))
      (mut-set! out (if (< r 0) (sql-null-cell) (cell-int (sext i64 r))))
      #t)))

(define-fn (eval-bin-non-arith! [e : (Ref SqlExpr)] [op : i32]
                                [sa : i32] [ta : SqlResultCell] [ia : u64]
                                [sb : i32] [tb : SqlResultCell] [ib : u64]
                                [row0 : (Ref (Slice SqlResultCell n0))] [n0 : u64]
                                [row1 : (Ref (Slice SqlResultCell n1))] [n1 : u64]
                                [params : (Ref (Slice SqlResultCell np))] [np : u64]
                                [colls : (Ref SqlCollations)]
                                [enums : (Ref SqlEnums)] [ctx : (Ref SqlEvalCtx)]
                                [out : (Mut SqlResultCell)]) -> bool
  #:inline never
  #:effects (ScopeColBind SqlCollateSlices ExtClockMillis ExtLocalOffset EvalSetError)
  (when (or (= op TOK_ARROW) (= op TOK_ARROW2))
    (let ([ext-id (sext i32 (field (field e facts) extension-id))]
          [a (take-opt-cell sa (field e a) row0 n0 row1 n1 params np ta ia)]
          [b (take-opt-cell sb (field e b) row0 n0 row1 n1 params np tb ib)])
      (return (eval-bin-ext2-slow! ext-id a b out))))
  (when (= op TOK_AT_GT)
    (let ([tag-a (cell-tag-fast sa (field e a) row0 n0 row1 n1 params np ta ia)]
          [tag-b (cell-tag-fast sb (field e b) row0 n0 row1 n1 params np tb ib)])
      (when (or (= tag-a SQLITE_NULL) (= tag-b SQLITE_NULL))
        (mut-set! out (sql-null-cell))
        (return #t))
      (let ([ext-id (sext i32 (field (field e facts) extension-id))]
            [a (take-opt-cell sa (field e a) row0 n0 row1 n1 params np ta ia)]
            [b (take-opt-cell sb (field e b) row0 n0 row1 n1 params np tb ib)])
        (return (eval-bin-at-gt-slow! ext-id a b enums out)))))
  (when (= op TOK_AMP2)
    (let ([a (take-opt-cell sa (field e a) row0 n0 row1 n1 params np ta ia)]
          [b (take-opt-cell sb (field e b) row0 n0 row1 n1 params np tb ib)])
      (return (eval-bin-amp2-slow! a b enums out))))
  (let ([tag-a (cell-tag-fast sa (field e a) row0 n0 row1 n1 params np ta ia)]
        [tag-b (cell-tag-fast sb (field e b) row0 n0 row1 n1 params np tb ib)])
    (when (or (= tag-a SQLITE_NULL) (= tag-b SQLITE_NULL))
      (mut-set! out (sql-null-cell))
      (return #t)))
  (cond
    [(and (>= op TOK_EQ) (<= op TOK_GE))
     (use-view [(xa ca) (optional-box-view (field e a))]
               [(xb cb) (optional-box-view (field e b))])
     (let ([order : i32
            (if (and (> ca 0) (> cb 0))
                (let-view ([ea (slice-at xa 0)] [eb (slice-at xb 0)])
                  (eval-cmp-refs sa (field e a) ta ia ea sb (field e b) tb ib eb #t
                                 row0 n0 row1 n1 params np colls enums ctx))
                (with-cell-ref #:types (i32) sa (field e a) row0 n0 row1 n1 params np ta ia
                  (lambda ([a : (Ref SqlResultCell)])
                    (with-cell-ref #:types (i32) sb (field e b) row0 n0 row1 n1 params np tb ib
                      (lambda ([b : (Ref SqlResultCell)])
                        (rich-val-cmp-fast a b COLL_BINARY))))))])
       (mut-set! out (cell-int (eval-cmp-op op order)))
       #t)]
    [else
     (let ([is-arr (with-cell-ref #:types (bool) sa (field e a) row0 n0 row1 n1 params np ta ia
                     (lambda ([a : (Ref SqlResultCell)])
                       (or (= (field a subtype) SUBTYPE_ARRAY)
                           (with-cell-ref #:types (bool) sb (field e b) row0 n0 row1 n1 params np tb ib
                             (lambda ([b : (Ref SqlResultCell)])
                               (= (field b subtype) SUBTYPE_ARRAY))))))])
       (if is-arr
           (let ([a (take-opt-cell sa (field e a) row0 n0 row1 n1 params np ta ia)]
                 [b (take-opt-cell sb (field e b) row0 n0 row1 n1 params np tb ib)])
             (eval-bin-array-concat-slow! a b out))
           (let ([maxl (field ctx max-len)])
             (let ([ok (with-cell-ref #:types (bool) sa (field e a) row0 n0 row1 n1 params np ta ia
                         (lambda ([a : (Ref SqlResultCell)])
                           (with-cell-ref #:types (bool) sb (field e b) row0 n0 row1 n1 params np tb ib
                             (lambda ([b : (Ref SqlResultCell)])
                               (sql-concat! a b maxl out)))))])
               (if ok
                   #t
                   (begin
                     (emit-err-lit! EV_SQLITE_TOOBIG (bytes-lit "string or blob too big") #f)
                     #f))))))]))

(define-fn (eval-rec-other! [e : (Ref SqlExpr)] [k : i32]
                            [row0 : (Ref (Slice SqlResultCell n0))] [n0 : u64]
                            [row1 : (Ref (Slice SqlResultCell n1))] [n1 : u64]
                            [params : (Ref (Slice SqlResultCell np))] [np : u64]
                            [colls : (Ref SqlCollations)]
                            [enums : (Ref SqlEnums)] [ctx : (Ref SqlEvalCtx)]
                            [d : i32] [out : (Mut SqlResultCell)]) -> bool
  #:inline never
  #:effects (ScopeColBind SqlCollateSlices ExtClockMillis ExtLocalOffset
             EvalResolveCol EvalAggOrWin EvalSubq EvalCallSpecial EvalCallSpecial2 EvalSetError)
  (switch k
    [EXPR_UNARY
     (when (= (field e op) TOK_PLUS)
       (return (eval-opt! (field e a) row0 n0 row1 n1 params np colls enums ctx d out)))
     (var [ta : SqlResultCell (sql-null-cell)]) (var [ia : u64 0])
     (let ([sa (eval-opt-fast! (field e a) row0 n0 row1 n1 params np colls enums ctx d ta ia)])
       (when (< sa 0) (return #f))
       (let ([op (field e op)])
         (with-cell-ref #:types (Unit) sa (field e a) row0 n0 row1 n1 params np ta ia
           (lambda ([a : (Ref SqlResultCell)])
             (cond
               [(= (field a tag) SQLITE_NULL) (mut-set! out (sql-null-cell))]
               [(and (= op TOK_NOT) (= (field a subtype) SUBTYPE_BOOL))
                (mut-set! out (cell-bool (not (sql-truthy? a))))]
               [else (mut-set! out (sql-unary op a))]))))
       #t)]
    [EXPR_IS_NULL
     (var [ta : SqlResultCell (sql-null-cell)]) (var [ia : u64 0])
     (let ([sa (eval-opt-fast! (field e a) row0 n0 row1 n1 params np colls enums ctx d ta ia)])
       (when (< sa 0) (return #f))
       (let ([is-n (= (cell-tag-fast sa (field e a) row0 n0 row1 n1 params np ta ia) SQLITE_NULL)])
         (mut-set! out (cell-int (if (if (field e negated) (not is-n) is-n) 1 0))))
       #t)]
    [EXPR_IS
     (use-view [(xa ca) (optional-box-view (field e a))]
               [(xb cb) (optional-box-view (field e b))])
     (var [ta : SqlResultCell (sql-null-cell)]) (var [tb : SqlResultCell (sql-null-cell)])
     (var [ia : u64 0]) (var [ib : u64 0])
     (let ([sa (eval-opt-fast! (field e a) row0 n0 row1 n1 params np colls enums ctx d ta ia)])
       (when (< sa 0) (return #f))
       (let ([sb (eval-opt-fast! (field e b) row0 n0 row1 n1 params np colls enums ctx d tb ib)])
         (when (< sb 0) (return #f))
         (let* ([tag-a (cell-tag-fast sa (field e a) row0 n0 row1 n1 params np ta ia)]
                [tag-b (cell-tag-fast sb (field e b) row0 n0 row1 n1 params np tb ib)]
                [eq : bool
                 (cond
                   [(and (= tag-a SQLITE_NULL) (= tag-b SQLITE_NULL)) #t]
                   [(or (= tag-a SQLITE_NULL) (= tag-b SQLITE_NULL)) #f]
                   [(and (> ca 0) (> cb 0))
                    (let-view ([ea (slice-at xa 0)] [eb (slice-at xb 0)])
                      (= (eval-cmp-refs sa (field e a) ta ia ea sb (field e b) tb ib eb #t
                                        row0 n0 row1 n1 params np colls enums ctx) 0))]
                   [else #f])])
           (mut-set! out (cell-int (if (if (field e negated) (not eq) eq) 1 0))))
         #t))]
    [EXPR_BETWEEN
     (use-view [(xa ca) (optional-box-view (field e a))]
               [(xb cb) (optional-box-view (field e b))]
               [(xc cc) (optional-box-view (field e c))])
     (var [tx : SqlResultCell (sql-null-cell)])
     (var [tlo : SqlResultCell (sql-null-cell)])
     (var [thi : SqlResultCell (sql-null-cell)])
     (var [ix : u64 0]) (var [ilo : u64 0]) (var [ihi : u64 0])
     (let ([sx (eval-opt-fast! (field e a) row0 n0 row1 n1 params np colls enums ctx d tx ix)])
       (when (< sx 0) (return #f))
       (let ([slo (eval-opt-fast! (field e b) row0 n0 row1 n1 params np colls enums ctx d tlo ilo)])
         (when (< slo 0) (return #f))
         (let ([shi (eval-opt-fast! (field e c) row0 n0 row1 n1 params np colls enums ctx d thi ihi)])
           (when (< shi 0) (return #f))
           (let ([tx-tag (cell-tag-fast sx (field e a) row0 n0 row1 n1 params np tx ix)]
                 [tlo-tag (cell-tag-fast slo (field e b) row0 n0 row1 n1 params np tlo ilo)]
                 [thi-tag (cell-tag-fast shi (field e c) row0 n0 row1 n1 params np thi ihi)])
             (var [ge-st : i32 -1])
             (var [le-st : i32 -1])
             (when (and (!= tx-tag SQLITE_NULL) (!= tlo-tag SQLITE_NULL) (> ca 0) (> cb 0))
               (let-view ([ea (slice-at xa 0)] [eb (slice-at xb 0)])
                 (set! ge-st (if (>= (eval-cmp-refs sx (field e a) tx ix ea slo (field e b) tlo ilo eb #t
                                                    row0 n0 row1 n1 params np colls enums ctx) 0) 1 0))))
             (when (and (!= tx-tag SQLITE_NULL) (!= thi-tag SQLITE_NULL) (> ca 0) (> cc 0))
               (let-view ([ea (slice-at xa 0)] [ec (slice-at xc 0)])
                 (set! le-st (if (<= (eval-cmp-refs sx (field e a) tx ix ea shi (field e c) thi ihi ec #t
                                                    row0 n0 row1 n1 params np colls enums ctx) 0) 1 0))))
             (let ([and-res : i32
                    (cond [(or (= ge-st 0) (= le-st 0)) 0]
                          [(and (= ge-st 1) (= le-st 1)) 1]
                          [else -1])])
               (if (< and-res 0)
                   (mut-set! out (sql-null-cell))
                   (let ([truth (!= and-res 0)])
                     (mut-set! out (cell-int (if (if (field e negated) (not truth) truth) 1 0)))))))
           #t)))]
    [EXPR_IN_LIST
     (use-view [(xa ca) (optional-box-view (field e a))]
               [(items ni) (boxed-slice-view (field e args))])
     (var [tlhs : SqlResultCell (sql-null-cell)]) (var [ilhs : u64 0])
     (let ([slhs (eval-opt-fast! (field e a) row0 n0 row1 n1 params np colls enums ctx d tlhs ilhs)])
       (when (< slhs 0) (return #f))
       (when (= ni 0)
         (mut-set! out (cell-int (if (field e negated) 1 0)))
         (return #t))
       (when (= (cell-tag-fast slhs (field e a) row0 n0 row1 n1 params np tlhs ilhs) SQLITE_NULL)
         (mut-set! out (sql-null-cell))
         (return #t))
       (var [saw-null : bool #f])
       (var [matched : bool #f])
       (for-index ([i ni])
         (unless matched
           (let-view ([slot (slice-at items i)])
             (var [tit : SqlResultCell (sql-null-cell)]) (var [iit : u64 0])
             (let ([sit (eval-opt-fast! slot row0 n0 row1 n1 params np colls enums ctx d tit iit)])
               (when (< sit 0) (return #f))
               (if (= (cell-tag-fast sit slot row0 n0 row1 n1 params np tit iit) SQLITE_NULL)
                   (set! saw-null #t)
                   (when (> ca 0)
                     (let-view ([ea (slice-at xa 0)])
                       (when (= (eval-cmp-refs slhs (field e a) tlhs ilhs ea sit slot tit iit ea #f
                                               row0 n0 row1 n1 params np colls enums ctx) 0)
                         (set! matched #t)))))))))
       (cond
         [matched (mut-set! out (cell-int (if (field e negated) 0 1)))]
         [saw-null (mut-set! out (sql-null-cell))]
         [else (mut-set! out (cell-int (if (field e negated) 1 0)))])
       #t)]
    [EXPR_CASE
     (use-view [(xa ca) (optional-box-view (field e a))]
               [(ws nw) (boxed-slice-view (field e whens))]
               [(ts nt) (boxed-slice-view (field e thens))])
     (var [tbase : SqlResultCell (sql-null-cell)])
     (var [ibase : u64 0]) (var [sbase : i32 0])
     (when (> ca 0)
       (set! sbase (eval-opt-fast! (field e a) row0 n0 row1 n1 params np colls enums ctx d tbase ibase))
       (when (< sbase 0) (return #f)))
     (let ([base-not-null (and (> ca 0) (!= (cell-tag-fast sbase (field e a) row0 n0 row1 n1 params np tbase ibase) SQLITE_NULL))]
           [n (min nw nt)])
       (for-index ([i n])
         (let-view ([wslot (slice-at ws i)] [tslot (slice-at ts i)])
           (var [tw : SqlResultCell (sql-null-cell)]) (var [iw : u64 0])
           (let ([sw (eval-opt-fast! wslot row0 n0 row1 n1 params np colls enums ctx d tw iw)])
             (when (< sw 0) (return #f))
             (let ([hit : bool
                    (if (> ca 0)
                        (and base-not-null
                             (!= (cell-tag-fast sw wslot row0 n0 row1 n1 params np tw iw) SQLITE_NULL)
                             (let-view ([ea (slice-at xa 0)])
                               (use-view [(wx wc) (optional-box-view wslot)])
                               (if (> wc 0)
                                   (let-view ([ew (slice-at wx 0)])
                                     (= (eval-cmp-refs sbase (field e a) tbase ibase ea sw wslot tw iw ew #t
                                                       row0 n0 row1 n1 params np colls enums ctx) 0))
                                   (= (eval-cmp-refs sbase (field e a) tbase ibase ea sw wslot tw iw ea #f
                                                     row0 n0 row1 n1 params np colls enums ctx) 0))))
                        (with-cell-ref #:types (bool) sw wslot row0 n0 row1 n1 params np tw iw
                          (lambda ([w : (Ref SqlResultCell)]) (sql-truthy? w))))])
               (when hit
                 (return (eval-opt! tslot row0 n0 row1 n1 params np colls enums ctx d out))))))))
     (eval-opt! (field e b) row0 n0 row1 n1 params np colls enums ctx d out)]
    [EXPR_CAST
     (var [ta : SqlResultCell (sql-null-cell)]) (var [ia : u64 0])
     (let ([sa (eval-opt-fast! (field e a) row0 n0 row1 n1 params np colls enums ctx d ta ia)])
       (when (< sa 0) (return #f))
       (when (= (cell-tag-fast sa (field e a) row0 n0 row1 n1 params np ta ia) SQLITE_NULL)
         (mut-set! out (sql-null-cell))
         (return #t))
       (when (cstring-null? (field e col))
         (with-cell-ref #:types (Unit) sa (field e a) row0 n0 row1 n1 params np ta ia
           (lambda ([a : (Ref SqlResultCell)]) (mut-set! out (sql-cast AFF_BLOB a))))
         (return #t))
       (let ([try-rich (or (field ctx has-enums)
                           (let-view ([(cs cn) (cstring-view (field e col))])
                             (rich-type-name-is-rich? cs cn)))])
         (when try-rich
           (let ([a (take-opt-cell sa (field e a) row0 n0 row1 n1 params np ta ia)])
             (return (eval-cast-rich-slow! (field e col) a enums out))))
         (let-view ([(cs cn) (cstring-view (field e col))])
           (let ([aff (compute-affinity-span cs cn (bytes-empty) (span-sql 0 cn))])
             (with-cell-ref #:types (Unit) sa (field e a) row0 n0 row1 n1 params np ta ia
               (lambda ([a : (Ref SqlResultCell)]) (mut-set! out (sql-cast aff a)))))))
       #t)]
    [EXPR_WINDOW
     (emit-fn-err! (bytes-lit "misuse of window function ") (field e col) (bytes-lit "()"))
     (mut-set! out (sql-null-cell))
     #f]
    [EXPR_RAISE
     (when (= (field e op) TOK_IGNORE)
       (emit-err-lit! EV_RAISE_IGNORE (bytes-lit "RAISE(IGNORE)") #f)
       (mut-set! out (sql-null-cell))
       (return #f))
     (use-view [(xa ca) (optional-box-view (field e a))])
     (var [mv : SqlResultCell (sql-null-cell)])
     (if (> ca 0)
         (unless (eval-opt! (field e a) row0 n0 row1 n1 params np colls enums ctx d mv)
           (return #f))
         (let ([def (bytes-lit "constraint failed")])
           (let-view ([(ds dn) (bytes-slice def)])
             (set! mv (sql-result-copy SQLITE_TEXT 0 ds dn)))))
     (var [mt : SqlResultCell (sql-null-cell)])
     (if (= (field mv tag) SQLITE_TEXT)
         (set! mt mv)
         (if (and (!= (field mv subtype) 0) (rich-val-format-text! mv mt))
             (void)
             (set! mt (sql-cast AFF_TEXT mv))))
     (let ([rb (= (field e op) TOK_ROLLBACK)])
       (let-view ([(ms mn) (sql-cell-bytes mt)])
         (if (> mn 0)
             (perform EvalSetError EV_SQLITE_CONSTRAINT_TRIGGER ms mn rb)
             (emit-err-lit! EV_SQLITE_CONSTRAINT_TRIGGER (bytes-lit "constraint failed") rb))))
     (mut-set! out (sql-null-cell))
     #f]
    [else
     (mut-set! out (sql-null-cell))
     #t]))

(define-fn (eval-rec! [e : (Ref SqlExpr)]
                      [row0 : (Ref (Slice SqlResultCell n0))] [n0 : u64]
                      [row1 : (Ref (Slice SqlResultCell n1))] [n1 : u64]
                      [params : (Ref (Slice SqlResultCell np))] [np : u64]
                      [colls : (Ref SqlCollations)]
                      [enums : (Ref SqlEnums)] [ctx : (Ref SqlEvalCtx)]
                      [depth : i32] [out : (Mut SqlResultCell)]) -> bool
  #:effects (ScopeColBind SqlCollateSlices ExtClockMillis ExtLocalOffset
             EvalResolveCol EvalAggOrWin EvalSubq EvalCallSpecial EvalCallSpecial2 EvalSetError)
  (when (>= depth EV_MAX_EXPR_DEPTH)
    (emit-err-lit! EV_SQLITE_ERROR (bytes-lit "Expression tree is too large (maximum depth 1000)") #f)
    (mut-set! out (sql-null-cell))
    (return #f))
  (when (field ctx has-agg-win)
    (when (perform EvalAggOrWin e out) (return #t)))
  (let ([k (field e kind)] [d (+ depth 1)])
    (switch k
      [EXPR_LIT
       (with-view ([lit e -> lit]) (mut-set! out (sql-cell-clone lit)))
       #t]
      [EXPR_PARAM
       (let ([pi (field e param-idx)])
         (if (and (>= pi 1) (<= (zext u64 pi) np))
             (let-view ([pv (slice-at params (- (zext u64 pi) 1))])
               (mut-set! out (sql-cell-clone pv)))
             (mut-set! out (sql-null-cell))))
       #t]
      [EXPR_COL
       (var [tmp : SqlResultCell (sql-null-cell)]) (var [idx : u64 0])
       (let ([src (pure-leaf-src! e n0 n1 np ctx tmp idx)])
         (when (>= src 0)
           (let ([ix idx])
             (cond
               [(and (= src 3) (< ix n0))
                (let-view ([cv (slice-at row0 ix)]) (mut-set! out (sql-cell-clone cv)))]
               [(and (= src 4) (< ix n1))
                (let-view ([cv (slice-at row1 ix)]) (mut-set! out (sql-cell-clone cv)))]
               [else (mut-set! out tmp)]))
           (return #t)))
       (let ([rc (perform EvalResolveCol e out)])
         (when (> rc 0) (return #t))
         (emit-col-err! (< rc 0) (field e tbl) (field e col))
         (mut-set! out (sql-null-cell))
         #f)]
      [EXPR_COLLATE
       (eval-opt! (field e a) row0 n0 row1 n1 params np colls enums ctx d out)]
      [(EXPR_LIKE EXPR_GLOB)
       (let ([m (eval-like-glob! e (= k EXPR_GLOB) row0 n0 row1 n1 params np colls enums ctx d)])
         (when (= m -2)
           (mut-set! out (sql-null-cell))
           (return #f))
         (mut-set! out (if (< m 0) (sql-null-cell) (cell-int (sext i64 m))))
         #t)]
      [(EXPR_IN_SUBQ EXPR_EXISTS EXPR_SUBQ)
       (perform EvalSubq e d out)]
      [EXPR_BIN
       (let ([op (field e op)])
         (when (or (= op TOK_AND) (= op TOK_OR))
           (return (eval-bin-logic! e (= op TOK_OR) row0 n0 row1 n1 params np colls enums ctx d out)))
         (var [ta : SqlResultCell (sql-null-cell)]) (var [tb : SqlResultCell (sql-null-cell)])
         (var [ia : u64 0]) (var [ib : u64 0])
         (let ([sa (eval-opt-fast! (field e a) row0 n0 row1 n1 params np colls enums ctx d ta ia)])
           (when (< sa 0) (return #f))
           (let ([sb (eval-opt-fast! (field e b) row0 n0 row1 n1 params np colls enums ctx d tb ib)])
             (when (< sb 0) (return #f))
             (when (or (= op TOK_ARROW) (= op TOK_ARROW2) (= op TOK_AT_GT) (= op TOK_AMP2)
                       (= op TOK_CONCAT) (and (>= op TOK_EQ) (<= op TOK_GE)))
               (return (eval-bin-non-arith! e op sa ta ia sb tb ib
                                            row0 n0 row1 n1 params np colls enums ctx out)))
             (let ([tag-a (cell-tag-fast sa (field e a) row0 n0 row1 n1 params np ta ia)]
                   [tag-b (cell-tag-fast sb (field e b) row0 n0 row1 n1 params np tb ib)])
               (when (or (= tag-a SQLITE_NULL) (= tag-b SQLITE_NULL))
                 (mut-set! out (sql-null-cell))
                 (return #t)))
             (with-cell-ref #:types (Unit) sa (field e a) row0 n0 row1 n1 params np ta ia
               (lambda ([a : (Ref SqlResultCell)])
                 (with-cell-ref #:types (Unit) sb (field e b) row0 n0 row1 n1 params np tb ib
                   (lambda ([b : (Ref SqlResultCell)])
                     (mut-set! out (sql-arithmetic op a b))))))
             #t)))]
      [EXPR_FUNC
       (eval-call-func! e row0 n0 row1 n1 params np colls enums ctx d out)]
      [else
       (eval-rec-other! e k row0 n0 row1 n1 params np colls enums ctx d out)])))

(define-fn (sql-eval-expr! [e : (Ref SqlExpr)]
                           [row0 : (Ref (Slice SqlResultCell n0))] [n0 : u64]
                           [row1 : (Ref (Slice SqlResultCell n1))] [n1 : u64]
                           [params : (Ref (Slice SqlResultCell np))] [np : u64]
                           [colls : (Ref SqlCollations)]
                           [enums : (Ref SqlEnums)] [ctx : (Ref SqlEvalCtx)]
                           [depth : i32] [out : (Mut SqlResultCell)]) -> bool
  #:effects (ScopeColBind SqlCollateSlices ExtClockMillis ExtLocalOffset
             EvalResolveCol EvalAggOrWin EvalSubq EvalCallSpecial EvalCallSpecial2 EvalSetError)
  (eval-rec! e row0 n0 row1 n1 params np colls enums ctx depth out))

(define-fn (eval-where-rec! [e : (Ref SqlExpr)]
                            [row0 : (Ref (Slice SqlResultCell n0))] [n0 : u64]
                            [row1 : (Ref (Slice SqlResultCell n1))] [n1 : u64]
                            [params : (Ref (Slice SqlResultCell np))] [np : u64]
                            [colls : (Ref SqlCollations)]
                            [enums : (Ref SqlEnums)] [ctx : (Ref SqlEvalCtx)]
                            [depth : i32]) -> i32
  #:effects (ScopeColBind SqlCollateSlices ExtClockMillis ExtLocalOffset
             EvalResolveCol EvalAggOrWin EvalSubq EvalCallSpecial EvalCallSpecial2 EvalSetError)
  (when (and (not (field ctx has-agg-win))
             (< (+ depth (zext i32 (field e height))) EV_MAX_EXPR_DEPTH))
    (let ([k (field e kind)])
      (when (= k EXPR_BIN)
        (let ([op (field e op)])
          (when (= op TOK_OR)
            (use-view [(xa ca) (optional-box-view (field e a))]
                      [(xb cb) (optional-box-view (field e b))])
            (when (> ca 0)
              (let-view ([ea (slice-at xa 0)])
                (let ([ra (eval-where-rec! ea row0 n0 row1 n1 params np colls enums ctx depth)])
                  (when (!= ra 0) (return ra)))))
            (if (> cb 0)
                (let-view ([eb (slice-at xb 0)])
                  (return (eval-where-rec! eb row0 n0 row1 n1 params np colls enums ctx depth)))
                (return 0)))
          (when (= op TOK_AND)
            (use-view [(xa ca) (optional-box-view (field e a))]
                      [(xb cb) (optional-box-view (field e b))])
            (if (> ca 0)
                (let-view ([ea (slice-at xa 0)])
                  (let ([ra (eval-where-rec! ea row0 n0 row1 n1 params np colls enums ctx depth)])
                    (when (<= ra 0) (return ra))))
                (return 0))
            (if (> cb 0)
                (let-view ([eb (slice-at xb 0)])
                  (return (eval-where-rec! eb row0 n0 row1 n1 params np colls enums ctx depth)))
                (return 0)))
          (when (and (>= op TOK_EQ) (<= op TOK_GE))
            (use-view [(xa ca) (optional-box-view (field e a))]
                      [(xb cb) (optional-box-view (field e b))])
            (var [ta : SqlResultCell (sql-null-cell)]) (var [tb : SqlResultCell (sql-null-cell)])
            (var [ia : u64 0]) (var [ib : u64 0])
            (let ([sa (eval-opt-fast! (field e a) row0 n0 row1 n1 params np colls enums ctx (+ depth 1) ta ia)])
              (when (< sa 0) (return -1))
              (let ([sb (eval-opt-fast! (field e b) row0 n0 row1 n1 params np colls enums ctx (+ depth 1) tb ib)])
                (when (< sb 0) (return -1))
                (when (or (= (cell-tag-fast sa (field e a) row0 n0 row1 n1 params np ta ia) SQLITE_NULL)
                          (= (cell-tag-fast sb (field e b) row0 n0 row1 n1 params np tb ib) SQLITE_NULL))
                  (return 0))
                (let ([order : i32
                       (if (and (> ca 0) (> cb 0))
                           (let-view ([ea (slice-at xa 0)] [eb (slice-at xb 0)])
                             (eval-cmp-refs sa (field e a) ta ia ea sb (field e b) tb ib eb #t
                                            row0 n0 row1 n1 params np colls enums ctx))
                           (with-cell-ref #:types (i32) sa (field e a) row0 n0 row1 n1 params np ta ia
                             (lambda ([a : (Ref SqlResultCell)])
                               (with-cell-ref #:types (i32) sb (field e b) row0 n0 row1 n1 params np tb ib
                                 (lambda ([b : (Ref SqlResultCell)])
                                   (rich-val-cmp-fast a b COLL_BINARY))))))])
                  (return (if (!= (eval-cmp-op op order) 0) 1 0))))))))
      (when (or (= k EXPR_LIKE) (= k EXPR_GLOB))
        (let ([m (eval-like-glob! e (= k EXPR_GLOB) row0 n0 row1 n1 params np colls enums ctx (+ depth 1))])
          (when (= m -2) (return -1))
          (return (if (= m 1) 1 0))))))
  (var [v : SqlResultCell (sql-null-cell)])
  (unless (eval-rec! e row0 n0 row1 n1 params np colls enums ctx depth v)
    (return -1))
  (if (sql-truthy? v) 1 0))

(define-fn (sql-eval-where-truthy! [e : (Ref SqlExpr)]
                                   [row0 : (Ref (Slice SqlResultCell n0))] [n0 : u64]
                                   [row1 : (Ref (Slice SqlResultCell n1))] [n1 : u64]
                                   [params : (Ref (Slice SqlResultCell np))] [np : u64]
                                   [colls : (Ref SqlCollations)]
                                   [enums : (Ref SqlEnums)] [ctx : (Ref SqlEvalCtx)]
                                   [depth : i32]) -> i32
  #:effects (ScopeColBind SqlCollateSlices ExtClockMillis ExtLocalOffset
             EvalResolveCol EvalAggOrWin EvalSubq EvalCallSpecial EvalCallSpecial2 EvalSetError)
  (eval-where-rec! e row0 n0 row1 n1 params np colls enums ctx depth))
