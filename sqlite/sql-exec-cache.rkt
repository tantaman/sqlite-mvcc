#lang bedrock

;; Per-execution subquery caches: hoisted scalar values, hoisted IN sets,
;; hoisted EXISTS booleans, and the bounded prefix hash index for correlated
;; scalar probes. All buffers and cell allocations drop automatically.
(require bedrock/std/vec
         bedrock/std/cstring
         "sql-cell.rkt"
         "sql-collation.rkt"
         "sql-eval.rkt"
         "sql-in.rkt"
         "sql-parser-ast.rkt"
         "sql-plan-probe.rkt"
         "sql-result-columns.rkt"
         "sql-results.rkt"
         "sql-rows.rkt"
         "sql-table.rkt"
         "volcano-expr.rkt")

(provide SqlExecCache SqlExistsPlan CacheMiss
         sql-exec-cache-new
         sql-hoist-scalar-has? sql-hoist-scalar-at sql-hoist-scalar-put!
         sql-hoist-in-has? sql-hoist-in-put! sql-hoist-in-from-rows!
         sql-hoist-in-test! sql-hoist-in-probe-info sql-hoist-in-probe-import!
         sql-hoist-exists-find sql-hoist-exists-put!
         sql-exists-plan-find-idx sql-exists-plan-push!
         sql-exists-plan-set-table-cols! sql-exists-plan-set-cte-cols!
         sql-scalar-index-ready! sql-scalar-index-probe! sql-scalar-index-visit!
         sql-scalar-index-mark-done!
         sql-hash-cell-norm)

(define-effect CacheMiss #:abort)

(define-struct HoistedScalarEntry #:layout c
  [key : u64]
  [val : SqlResultCell])

(define-struct HoistedInEntry #:layout c
  [key : u64]
  [built-aff : u8]
  [built-coll : u8]
  [built-coll-str : i32]
  [lhs-norm-aff : u8]
  [eff-coll : u8]
  [members : SqlInSet])

(define-struct HoistedExistsEntry #:layout c
  [key : u64]
  [exists-val : i32])

(define-struct ScalarIndexSlot #:layout c
  [hash : u64]
  [rowid : i64])

(define-const SCALAR_INDEX_INIT_CAP : u64 128)
(define-const SCALAR_INDEX_MAX_USED : u64 524288)
(define-const INT64_MIN_VAL : i64 -9223372036854775808)
(define-const INT64_MAX_VAL : i64 9223372036854775807)

(define-struct ScalarIndex #:layout c
  [active : bool]
  [pred-key : u64]
  [tm-key : u64]
  [key-expr : u64]
  [slots : (Vec ScalarIndexSlot)]
  [used : u64]
  [next : i64]
  [probe : u64]
  [norm : u8]
  [coll : u8]
  [done : bool])

;; Heap-stable cached plan for single-table and CTE EXISTS subqueries.
;; Polymorphic over pointer handle `P` so layout matches `ExistsFastPlan` in
;; `sqlite/engine/types.brk` bit-for-bit on both 64-bit native and 32-bit wasm32.
(define-struct SqlExistsPlan #:forall (P) #:layout c
  [expr              : P]
  [outer-cols-sig    : P]
  [usable            : bool]
  [tried-fast        : bool]
  [can-single-table  : bool]
  [tm                : P]
  [alias             : P]
  [cols              : SqlResultColumns]
  [is-pk-point       : bool]
  [pk-rhs            : P]
  [pk-rhs-aff        : u8]
  [index             : P]
  [eq-count          : i32]
  [eq-col-idxs       : (Array i32 16)]
  [eq-rhs            : (Array P 16)]
  [eq-outer-col      : (Array i32 16)]
  [eq-rhs-aff        : (Array u8 16)]
  [all-conj-covered  : bool]
  [res-preds         : (Array P 32)]
  [n-res             : i32]
  [has-fast-int-pred : bool]
  [fast-pred-col     : i32]
  [fast-pred-op      : i32]
  [fast-pred-val     : i64]
  [where-mask        : u64]
  [scope-id          : u64]
  [is-cte            : bool]
  [cte-name          : P]
  [cte-ncols         : i32])

(define-struct SqlExecCache #:forall (P) #:layout c
  [scalars      : (Vec HoistedScalarEntry)]
  [ins          : (Vec HoistedInEntry)]
  [exists       : (Vec HoistedExistsEntry)]
  [exists-plans : (Vec (Box (SqlExistsPlan P)))]
  [scalar-index : ScalarIndex])

(define-fn (empty-scalar-index) -> ScalarIndex
  (ScalarIndex #f 0 0 0 (vec-new #:types (ScalarIndexSlot)) 0 INT64_MIN_VAL 0 0 0 #f))

(define-fn (null-array-16 #:forall (P) [mk : (Fn () -> P)]) -> (Array P 16)
  (array-make (mk) (mk) (mk) (mk) (mk) (mk) (mk) (mk)
              (mk) (mk) (mk) (mk) (mk) (mk) (mk) (mk)))

(define-fn (null-array-32 #:forall (P) [mk : (Fn () -> P)]) -> (Array P 32)
  (array-make (mk) (mk) (mk) (mk) (mk) (mk) (mk) (mk)
              (mk) (mk) (mk) (mk) (mk) (mk) (mk) (mk)
              (mk) (mk) (mk) (mk) (mk) (mk) (mk) (mk)
              (mk) (mk) (mk) (mk) (mk) (mk) (mk) (mk)))

(define-fn (empty-exists-plan #:forall (P) [expr-key : P] [outer-sig : P]
                              [mk : (Fn () -> P)]) -> (SqlExistsPlan P)
  (SqlExistsPlan
    expr-key outer-sig #f #t #f (mk) (mk)
    (SqlResultColumns (vec-into-boxed-slice (vec-new #:types (SqlResultColumn))))
    #f (mk) 0 (mk) 0
    (array-repeat (trunc i32 0) 16)
    (null-array-16 mk)
    (array-repeat (trunc i32 0) 16)
    (array-repeat (trunc u8 0) 16)
    #f
    (null-array-32 mk)
    0 #f 0 0 0 0 0 #f (mk) 0))

(define-fn (sql-exec-cache-new #:forall (P)) -> (SqlExecCache P)
  (SqlExecCache (vec-new #:types (HoistedScalarEntry))
                (vec-new #:types (HoistedInEntry))
                (vec-new #:types (HoistedExistsEntry))
                (vec-new #:types ((Box (SqlExistsPlan P))))
                (empty-scalar-index)))

;; ============================================================================
;; Heap-Stable EXISTS Fast Plans (Newest-First Lookup)
;; ============================================================================

(define-fn (sql-exists-plan-find-idx #:forall (P) [c : (Ref (SqlExecCache P))]
                                     [expr-key : (Ref P)] [outer-sig : (Ref P)]
                                     [same? : (Fn ((Ref P) (Ref P)) -> bool)]) -> i64
  (use-view [plans c -> exists-plans])
  (use-view [(xs n) (vec-slice plans)])
  (loop ([rem : u64 n]) #:invariant (<= rem n)
    (if (> rem 0)
        (let ([i (- rem 1)])
          (use-view [bx (slice-at xs i)])
          (use-view [p (box-deref bx)])
          (use-view [pe p -> expr] [po p -> outer-cols-sig])
          (if (and (same? pe expr-key) (same? po outer-sig))
              (zext i64 i)
              (recur i)))
        -1)))

(define-fn (sql-exists-plan-push! #:forall (P) [c : (Mut (SqlExecCache P))]
                                  [expr-key : P] [outer-sig : P]
                                  [mk : (Fn () -> P)]) -> u64
  (use-view #:mut [plans c -> exists-plans])
  (let ([idx (vec-len plans)])
    (vec-push! plans (box-new (empty-exists-plan expr-key outer-sig mk)))
    idx))

(define-fn (sql-exists-plan-set-table-cols! #:forall (P) [p : (Mut (SqlExistsPlan P))]
                                            [tbl : (Ref SqlTable)]
                                            [label : (Ref (Slice u8 len))] [len : u64]
                                            [colls : (Ref SqlCollations)]) -> bool
  (let ([n (begin (use-view [f tbl -> cols]) (vec-len f))])
    (use-view #:mut [cols p -> cols])
    (sql-columns-init! cols n)
    (use-view #:mut [vals cols -> values])
    (use-view #:mut [(cs m) (boxed-slice-mut-view vals)])
    (sql-columns-table! cs m 0 tbl label len #f colls)))

(define-fn (sql-exists-plan-set-cte-cols! #:forall (P) [p : (Mut (SqlExistsPlan P))]
                                          [src : (Ref (Slice SqlResultColumn n))] [n : u64]
                                          [label : (Ref (Slice u8 len))] [len : u64]) -> bool
  (use-view #:mut [cols p -> cols])
  (sql-columns-init! cols n)
  (use-view #:mut [vals cols -> values])
  (use-view #:mut [(cs m) (boxed-slice-mut-view vals)])
  (if (= m n)
      (begin (sql-columns-cte! cs src n label len) #t)
      #f))

;; ============================================================================
;; Hoisted Scalar Subqueries
;; ============================================================================

(define-fn (sql-hoist-scalar-has? #:forall (P) [c : (Ref (SqlExecCache P))] [key : u64]) -> bool
  (use-view [(xs n) (vec-slice (field c scalars))])
  (for-index ([i n])
    (let-view ([e (slice-at xs i)])
      (when (= (field e key) key) (return #t))))
  #f)

(define-view (sql-hoist-scalar-at #:forall (P) [c : (Ref (SqlExecCache P))] [key : u64])
  -> [val : (Ref SqlResultCell)]
  #:effects (CacheMiss)
  (use-view [(xs n) (vec-slice (field c scalars))])
  (for-index ([i n])
    (let-view ([e (slice-at xs i)])
      (when (= (field e key) key)
        (return (yield (field e val))))))
  (perform CacheMiss))

(define-fn (sql-hoist-scalar-put! #:forall (P) [c : (Mut (SqlExecCache P))] [key : u64]
                                  [val : SqlResultCell]) -> Unit
  (vec-push! (field c scalars) (HoistedScalarEntry key val)))

;; ============================================================================
;; Hoisted IN (SELECT ...) Sets
;; ============================================================================

(define-fn (sql-hoist-in-has? #:forall (P) [c : (Ref (SqlExecCache P))] [key : u64]) -> bool
  (use-view [(xs n) (vec-slice (field c ins))])
  (for-index ([i n])
    (let-view ([e (slice-at xs i)])
      (when (= (field e key) key) (return #t))))
  #f)

(define-fn (sql-hoist-in-put! #:forall (P) [c : (Mut (SqlExecCache P))] [key : u64]
                              [aff : u8] [coll : u8] [coll-str : i32]
                              [aff-b : u8] [eff-coll : u8]
                              [members : SqlInSet]) -> Unit
  (vec-push! (field c ins)
             (HoistedInEntry key aff coll coll-str
                             (bv-comparison-affinity aff aff-b)
                             eff-coll members)))

(define-fn (sql-hoist-in-from-rows! #:forall (P) [c : (Mut (SqlExecCache P))] [key : u64]
                                    [aff : u8] [coll : u8] [coll-str : i32]
                                    [aff-b : u8] [eff-coll : u8]
                                    [rows : (Ref SqlResultRows)]) -> Unit
  #:effects (SqlCollate)
  (use-view [(rs n) (vec-slice (field rows rows))])
  (let ([members (sql-in-new aff aff-b eff-coll n)])
    (for-index ([r n])
      (let-view ([row (slice-at rs r)])
        (use-view [(cells w) (boxed-slice-view (field row values))])
        (when (> w 0)
          (let-view ([v (slice-at cells 0)])
            (use-view [(s len) (sql-cell-bytes v)])
            (sql-in-add! members (field v tag) (field v i) (field v f) s len)))))
    (sql-hoist-in-put! c key aff coll coll-str aff-b eff-coll members)))

(define-fn (sql-hoist-in-test! #:forall (P) [c : (Mut (SqlExecCache P))] [key : u64]
                               [aff : u8] [coll : u8] [coll-str : i32]
                               [negated : bool] [v : (Ref SqlResultCell)]
                               [out-answer : (Mut i32)]) -> bool
  #:effects (SqlCollate)
  (use-view [(xs n) (vec-mut-slice (field c ins))])
  (for-index ([i n])
    (let-view #:mut ([e (slice-at xs i)])
      (when (= (field e key) key)
        (when (and (= (field e built-aff) aff)
                   (= (field e built-coll) coll)
                   (= (field e built-coll-str) coll-str))
          (use-view [(s len) (sql-cell-bytes v)])
          (mut-set! out-answer
                    (sql-in-test! (field e members) negated
                                  (field v tag) (field v i) (field v f) s len))
          (return #t))
        (return #f))))
  #f)

(define-fn (sql-hoist-in-probe-info #:forall (P) [c : (Ref (SqlExecCache P))] [key : u64]
                                    [facts : (Mut SqlProbeFacts)]) -> u64
  (use-view [(xs n) (vec-slice (field c ins))])
  (for-index ([i n])
    (let-view ([e (slice-at xs i)])
      (when (= (field e key) key)
        (set-field! facts built-aff (field e built-aff))
        (set-field! facts built-coll (field e built-coll))
        (set-field! facts lhs-norm-aff (field e lhs-norm-aff))
        (set-field! facts eff-coll (field e eff-coll))
        (return (sql-in-count (field e members))))))
  #xffffffffffffffff)

(define-fn (sql-hoist-in-probe-import! #:forall (P) [c : (Ref (SqlExecCache P))] [key : u64]
                                       [probes : (Mut SqlProbes)] [aff : u8]) -> bool
  (use-view [(xs n) (vec-slice (field c ins))])
  (for-index ([i n])
    (let-view ([e (slice-at xs i)])
      (when (= (field e key) key)
        (sql-probes-import! probes (field e members) aff)
        (return #t))))
  #f)

;; ============================================================================
;; Hoisted EXISTS Subqueries
;; ============================================================================

(define-fn (sql-hoist-exists-find #:forall (P) [c : (Ref (SqlExecCache P))] [key : u64]) -> i32
  (use-view [(xs n) (vec-slice (field c exists))])
  (for-index ([i n])
    (let-view ([e (slice-at xs i)])
      (when (= (field e key) key) (return (field e exists-val)))))
  -1)

(define-fn (sql-hoist-exists-put! #:forall (P) [c : (Mut (SqlExecCache P))] [key : u64] [exists? : bool]) -> Unit
  (vec-push! (field c exists) (HoistedExistsEntry key (if exists? 1 0))))

;; ============================================================================
;; Normalized Value Hash & Bounded Prefix Hash Index for Correlated Scalars
;; ============================================================================

(define-fn (sql-hash-cell-norm [v : (Ref SqlResultCell)] [norm-aff : u8] [coll : u8]) -> u64
  (let ([t (field v tag)])
    (when (and (!= norm-aff AFF_BLOB) (bv-tag-needs-conv? t norm-aff))
      (if (= norm-aff AFF_TEXT)
          (return (sql-with-text #:types (u64) v
                    (lambda ([s : (Ref (Slice u8 n))] [n : u64])
                      (bv-hash-value SQLITE_TEXT 0 0.0 s n coll))))
          (begin
            (use-view [(s n) (sql-cell-bytes v)])
            (let ([c (bv-apply-numeric (BvCell t 0 0 0 (field v i) (field v f) 0 n) norm-aff s n)])
              (when (= (field c tag) SQLITE_INTEGER)
                (return (bv-hash-value SQLITE_INTEGER (field c ival) 0.0 s n coll)))
              (when (= (field c tag) SQLITE_FLOAT)
                (let ([fv (field c fval)])
                  (return (if (f= fv fv)
                              (bv-hash-value SQLITE_FLOAT 0 fv s n coll)
                              (bv-hash-value SQLITE_NULL 0 0.0 s n coll)))))))))
    (use-view [(s n) (sql-cell-bytes v)])
    (bv-hash-value t (field v i) (field v f) s n coll)))

(define-fn (scalar-slots-alloc [cap : u64]) -> (Vec ScalarIndexSlot)
  (let ([v (vec-with-cap #:types (ScalarIndexSlot) cap)])
    (for-index ([_i cap])
      (vec-push! v (ScalarIndexSlot 0 0)))
    v))

(define-fn (scalar-slots-insert-into! [xs : (Mut (Slice ScalarIndexSlot n))] [n : u64]
                                      [h : u64] [rowid : i64]) -> bool
  (when (or (= n 0) (!= (bitand n (- n 1)) 0)) (return #f))
  (let ([mask (- n 1)])
    (loop ([step : u64 0] [i : u64 (bitand h mask)]) #:invariant (<= step n)
      (when (or (>= step n) (>= i n)) (return #f))
      (let ([cur (slice-ref xs i)])
        (cond
          [(= (field cur hash) 0)
           (slice-set! xs i (ScalarIndexSlot h rowid))
           #t]
          [(= (field cur hash) h) #f]
          [else (recur (+! step 1) (bitand (+ i 1) mask))])))))

(define-fn (scalar-slots-probe [xs : (Ref (Slice ScalarIndexSlot n))] [n : u64]
                               [h : u64] [out-rowid : (Mut i64)]) -> bool
  (when (or (= n 0) (!= (bitand n (- n 1)) 0)) (return #f))
  (let ([mask (- n 1)])
    (loop ([step : u64 0] [i : u64 (bitand h mask)]) #:invariant (<= step n)
      (when (or (>= step n) (>= i n)) (return #f))
      (let ([cur (slice-ref xs i)])
        (cond
          [(= (field cur hash) 0) #f]
          [(= (field cur hash) h)
           (mut-set! out-rowid (field cur rowid))
           #t]
          [else (recur (+! step 1) (bitand (+ i 1) mask))])))))

(define-fn (scalar-index-grow! [idx : (Mut ScalarIndex)]) -> Unit
  (let ([old-cap (vec-len (field idx slots))])
    (when (or (= old-cap 0) (> old-cap #x3fffffffffffffff)) (return))
    (let ([new-cap (* old-cap 2)])
      (var [grown : (Vec ScalarIndexSlot) (scalar-slots-alloc new-cap)])
      (begin
        (use-view [(src sn) (vec-slice (field idx slots))]
                  [(dst dn) (vec-mut-slice grown)])
        (for-index ([i sn])
          (let ([slot (slice-ref src i)])
            (when (!= (field slot hash) 0)
              (ignore (scalar-slots-insert-into! dst dn (field slot hash) (field slot rowid)))))))
      (swap! (field idx slots) grown))))

;; First call records the correlated equality metadata and returns #f so the
;; first full scan registers the table range with SSI before any index probe.
;; Subsequent matching calls return #t.
(define-fn (sql-scalar-index-ready! #:forall (P) [c : (Mut (SqlExecCache P))]
                                    [pred-key : u64] [tm-key : u64] [key-expr : u64]
                                    [norm-l : u8] [coll : u8]) -> bool
  (use-view #:mut [idx c -> scalar-index])
  (unless (field idx active)
    (set-field! idx active #t)
    (set-field! idx pred-key pred-key)
    (set-field! idx tm-key tm-key)
    (set-field! idx key-expr key-expr)
    (set-field! idx norm norm-l)
    (set-field! idx coll coll)
    (set-field! idx next INT64_MIN_VAL)
    (set-field! idx done #f)
    (return #f))
  (and (= (field idx pred-key) pred-key)
       (= (field idx tm-key) tm-key)
       (= (field idx key-expr) key-expr)
       (= (field idx norm) norm-l)
       (= (field idx coll) coll)))

;; Probe the prefix hash index for `v` (outer column value).
;; Return codes:
;;   1 = hit (out-rowid set -> SCAN_MODE_PK_POINT)
;;   2 = miss and index complete (-> SCAN_MODE_EMPTY)
;;   3 = miss, resume building from out-lo (-> SCAN_MODE_FULL with building)
;;   4 = miss, prefix cap reached; scan from out-lo without building
(define-fn (sql-scalar-index-probe! #:forall (P) [c : (Mut (SqlExecCache P))]
                                    [v : (Ref SqlResultCell)] [norm-r : u8]
                                    [out-rowid : (Mut i64)] [out-lo : (Mut i64)]) -> i32
  (use-view #:mut [idx c -> scalar-index])
  (when (= (vec-len (field idx slots)) 0)
    (set-field! idx slots (scalar-slots-alloc SCALAR_INDEX_INIT_CAP)))
  (let* ([h (sql-hash-cell-norm v norm-r (field idx coll))]
         [probe : u64 (if (= (field v tag) SQLITE_NULL) 0 (if (= h 0) 1 h))])
    (set-field! idx probe probe)
    (when (!= probe 0)
      (use-view [(xs n) (vec-slice (field idx slots))])
      (when (scalar-slots-probe xs n probe out-rowid)
        (return 1)))
    (when (field idx done) (return 2))
    (mut-set! out-lo (field idx next))
    (if (>= (field idx used) SCALAR_INDEX_MAX_USED) 4 3)))

;; Record one visited row during incremental prefix index construction.
;; Returns: 0 = not matched, 1 = matched current probe, 2 = cap reached (stop building).
(define-fn (sql-scalar-index-visit! #:forall (P) [c : (Mut (SqlExecCache P))]
                                    [rowid : i64] [v : (Ref SqlResultCell)]) -> i32
  (use-view #:mut [idx c -> scalar-index])
  (when (>= (field idx used) SCALAR_INDEX_MAX_USED) (return 2))
  (if (= rowid INT64_MAX_VAL)
      (set-field! idx done #t)
      (set-field! idx next (+ rowid 1)))
  (when (= (field v tag) SQLITE_NULL) (return 0))
  (let* ([h0 (sql-hash-cell-norm v (field idx norm) (field idx coll))]
         [h : u64 (if (= h0 0) 1 h0)])
    (when (>= (field idx used) (shr (vec-len (field idx slots)) 1))
      (scalar-index-grow! idx))
    (let ([inserted
           (let-view ([(xs n) (vec-mut-slice (field idx slots))])
             (scalar-slots-insert-into! xs n h rowid))])
      (when inserted
        (set-field! idx used (+ (field idx used) 1))))
    (if (= h (field idx probe)) 1 0)))

(define-fn (sql-scalar-index-mark-done! #:forall (P) [c : (Mut (SqlExecCache P))]) -> Unit
  (set-field! (field c scalar-index) done #t))
