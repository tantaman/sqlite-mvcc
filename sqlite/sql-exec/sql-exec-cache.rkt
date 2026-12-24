#lang bedrock

;; Per-execution subquery caches: hoisted scalar values, hoisted IN sets,
;; hoisted EXISTS booleans, and the bounded prefix hash index for correlated
;; scalar probes. All buffers and cell allocations drop automatically.
(require bedrock/std/vec
         bedrock/std/cstring
         bedrock/std/optional-box
         bedrock/std/bytes-sugar
         "../common/bytes.rkt"
         "../common/sql-cell.rkt"
         "../sql-core/sql-collation.rkt"
         "../sql-core/sql-eval.rkt"
         "../sql-core/sql-in.rkt"
         "../grammar/sql-lexer-safe.rkt"
         "../grammar/sql-parser-ast.rkt"
         "../sql-core/sql-plan-expr.rkt"
         (only-in "../sql-core/sql-plan.rkt" SqlPlan sql-plan-know-set!)
         "../sql-plan/sql-plan-probe.rkt"
         "../sql-core/sql-result-columns.rkt"
         "../sql-core/sql-results.rkt"
         "../runtime/sql-rows.rkt"
         "../sql-core/sql-scope.rkt"
         "../sql-core/sql-table.rkt"
         "../sql-core/sql-tree.rkt"
         "../runtime/volcano-expr.rkt")

(provide SqlExecCache SqlExistsPlan CacheMiss
         HoistExprKey HoistExecSubq HoistSetSubqAff HoistSetError HoistGetErr
         HoistScalarHas HoistScalarPut HoistInHas HoistInPutRows
         HoistExistsFind HoistExistsPut
         sql-exec-cache-new empty-exists-plan
         sql-hoist-scalar-has? sql-hoist-scalar-at sql-hoist-scalar-put!
         sql-hoist-in-has? sql-hoist-in-put! sql-hoist-in-from-rows!
         sql-hoist-in-test! sql-hoist-in-probe-info sql-hoist-in-probe-import!
         sql-hoist-in-numbers! sql-hoist-in-plan! sql-hoist-exists-find sql-hoist-exists-put!
         sql-hoist-link-find sql-hoist-link-put! sql-hoist-links-clear!
         sql-hoist-eval-scalar! sql-hoist-eval-in-set! sql-hoist-eval-exists!
         sql-pre-hoist-where!
         sql-exists-plan-find-idx sql-exists-plan-at sql-exists-plan-put!
         sql-exists-plan-set-table-cols! sql-exists-plan-set-cte-cols!
         sql-scalar-index-ready! sql-scalar-index-probe! sql-scalar-index-visit!
         sql-scalar-index-mark-done!
         sql-hash-cell-norm)

(define-effect CacheMiss #:abort)
(define-effect (HoistExprKey [e : (Ref SqlExpr)]) -> u64 #:call)
(define-effect (HoistExecSubq [subq : (Ref SqlSelect)] [esl : i32]
                              [out-cols : (Mut SqlResultColumns)]
                              [out-rows : (Mut SqlResultRows)]) -> i32 #:call)
(define-effect (HoistSetSubqAff [e : (Ref SqlExpr)] [aff : u8]) -> Unit #:call)
(define-effect (HoistSetError [code : i32] [msg : (Ref (Slice u8 n))] [n : u64]) -> Unit #:call)
(define-effect (HoistGetErr) -> i32 #:call)
(define-effect (HoistScalarHas [key : u64]) -> bool #:call)
(define-effect (HoistScalarPut [key : u64] [cell : (Ref SqlResultCell)]) -> Unit #:call)
(define-effect (HoistInHas [key : u64]) -> bool #:call)
(define-effect (HoistInPutRows [key : u64] [aff : u8] [coll : u8] [coll-str : i32]
                               [aff-b : u8] [eff-coll : u8] [rows : (Ref SqlResultRows)]) -> Unit #:call)
(define-effect (HoistExistsFind [key : u64]) -> i32 #:call)
(define-effect (HoistExistsPut [key : u64] [has : bool]) -> Unit #:call)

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

;; An EXISTS whose set of matches was handed to a streaming plan.
(define-struct SqlExistsLink #:layout c
  [key : u64]
  [at  : i32])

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
;; Pure pointer-free representation (conjuncts addressed by DFS index `0..31`,
;; secondary indexes addressed by catalog slot).
(define-struct SqlExistsPlan #:layout c
  [expr-key          : u64]
  [outer-cols-sig    : u64]
  [usable            : bool]
  [tried-fast        : bool]
  [can-single-table  : bool]
  [tid               : u32]
  [cols              : SqlResultColumns]
  [is-pk-point       : bool]
  [pk-conj-idx       : i32]
  [pk-rhs-is-a       : bool]
  [pk-rhs-aff        : u8]
  [index-slot        : i32]
  [eq-count          : i32]
  [eq-col-idxs       : (Array i32 16)]
  [eq-conj-idx       : (Array i32 16)]
  [eq-rhs-is-a       : (Array bool 16)]
  [eq-outer-col      : (Array i32 16)]
  [eq-rhs-aff        : (Array u8 16)]
  [all-conj-covered  : bool]
  [res-mask          : u32]
  [n-res             : i32]
  [has-fast-int-pred : bool]
  [fast-pred-col     : i32]
  [fast-pred-op      : i32]
  [fast-pred-val     : i64]
  [where-mask        : u64]
  [scope-id          : u64]
  [is-cte            : bool]
  [cte-ncols         : i32])

(define-struct SqlExecCache #:forall (P) #:layout c
  [scalars      : (Vec HoistedScalarEntry)]
  [ins          : (Vec HoistedInEntry)]
  [exists       : (Vec HoistedExistsEntry)]
  [links        : (Vec SqlExistsLink)]
  [exists-plans : (Vec (Shared SqlExistsPlan))]
  [scalar-index : ScalarIndex])

(define-fn (empty-scalar-index) -> ScalarIndex
  (ScalarIndex #f 0 0 0 (vec-new #:types (ScalarIndexSlot)) 0 INT64_MIN_VAL 0 0 0 #f))

(define-fn (empty-exists-plan [expr-key : u64] [outer-sig : u64]) -> SqlExistsPlan
  (SqlExistsPlan
    expr-key outer-sig #f #t #f 0
    (SqlResultColumns (vec-into-boxed-slice (vec-new #:types (SqlResultColumn))))
    #f -1 #f 0 -1 0
    (array-repeat (trunc i32 0) 16)
    (array-repeat (trunc i32 -1) 16)
    (array-repeat #f 16)
    (array-repeat (trunc i32 -1) 16)
    (array-repeat (trunc u8 0) 16)
    #f 0 0 #f -1 0 0 0 0 #f 0))

(define-fn (sql-exec-cache-new #:forall (P)) -> (SqlExecCache P)
  (SqlExecCache (vec-new #:types (HoistedScalarEntry))
                (vec-new #:types (HoistedInEntry))
                (vec-new #:types (HoistedExistsEntry))
                (vec-new #:types (SqlExistsLink))
                (vec-new #:types ((Shared SqlExistsPlan)))
                (empty-scalar-index)))

;; ============================================================================
;; Heap-Stable EXISTS Fast Plans (Newest-First Lookup, Reentrancy-Safe Shared)
;; ============================================================================

(define-fn (sql-exists-plan-find-idx #:forall (P) [c : (Ref (SqlExecCache P))]
                                     [expr-key : u64] [outer-sig : u64]) -> i64
  (use-view [plans c -> exists-plans])
  (use-view [(xs n) (vec-slice plans)])
  (loop ([rem : u64 n]) #:invariant (<= rem n)
    (if (> rem 0)
        (let ([i (- rem 1)])
          (use-view [sh (slice-at xs i)])
          (use-view [p (shared-deref sh)])
          (if (and (= (field p expr-key) expr-key) (= (field p outer-cols-sig) outer-sig))
              (zext i64 i)
              (recur i)))
        -1)))

(define-fn (sql-exists-plan-at #:forall (P) [c : (Ref (SqlExecCache P))] [idx : u64]) -> (Shared SqlExistsPlan)
  (use-view [plans c -> exists-plans])
  (use-view [(xs n) (vec-slice plans)])
  (if (< idx n)
      (let-view ([sh (slice-at xs idx)]) (shared-clone sh))
      (share (empty-exists-plan 0 0))))

(define-fn (sql-exists-plan-put! #:forall (P) [c : (Mut (SqlExecCache P))]
                                 [plan : (Shared SqlExistsPlan)]) -> Unit
  (use-view #:mut [plans c -> exists-plans])
  (vec-push! plans plan))

(define-fn (sql-exists-plan-set-table-cols! [p : (Mut SqlExistsPlan)]
                                            [tbl : (Ref SqlTable)]
                                            [label : (Ref (Slice u8 len))] [len : u64]
                                            [colls : (Ref SqlCollations)]) -> bool
  (let ([n (begin (use-view [f tbl -> cols]) (vec-len f))])
    (use-view #:mut [cols p -> cols])
    (sql-columns-init! cols n)
    (use-view #:mut [vals cols -> values])
    (use-view #:mut [(cs m) (boxed-slice-mut-view vals)])
    (sql-columns-table! cs m 0 tbl label len #f colls)))

(define-fn (sql-exists-plan-set-cte-cols! [p : (Mut SqlExistsPlan)]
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

;; One expression can have several sets. A set hoisted before the first row
;; does not know the affinity of a correlated subquery on the left, so the
;; first row builds another one.
(define-fn (sql-hoist-in-test! #:forall (P) [c : (Mut (SqlExecCache P))] [key : u64]
                               [aff : u8] [coll : u8] [coll-str : i32]
                               [negated : bool] [v : (Ref SqlResultCell)]
                               [out-answer : (Mut i32)]) -> bool
  #:effects (SqlCollate)
  (use-view [(xs n) (vec-mut-slice (field c ins))])
  (for-index ([i n])
    (let-view #:mut ([e (slice-at xs i)])
      (when (and (= (field e key) key)
                 (= (field e built-aff) aff)
                 (= (field e built-coll) coll)
                 (= (field e built-coll-str) coll-str))
        (use-view [(s len) (sql-cell-bytes v)])
        (mut-set! out-answer
                  (sql-in-test! (field e members) negated
                                (field v tag) (field v i) (field v f) s len))
        (return #t))))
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

(define-fn (sql-hoist-in-plan! #:forall (P) [c : (Ref (SqlExecCache P))] [key : u64]
                               [plan : (Mut SqlPlan)]) -> bool
  (use-view [(xs n) (vec-slice (field c ins))])
  (for-index ([i n])
    (let-view ([e (slice-at xs i)])
      (when (= (field e key) key)
        (return (sql-plan-know-set! plan key 0 (field e members))))))
  #f)

(define-fn (sql-hoist-in-numbers! #:forall (P) [c : (Ref (SqlExecCache P))] [key : u64]
                                  [out : (Mut SqlNumbers)]) -> bool
  (use-view [(xs n) (vec-slice (field c ins))])
  (for-index ([i n])
    (let-view ([e (slice-at xs i)])
      (when (= (field e key) key)
        (when (and (bv-aff-is-num? (field e built-aff)) (= (field e lhs-norm-aff) 0))
          (sql-in-numbers! (field e members) out)
          (return #t))
        (return #f))))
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

(define-fn (sql-hoist-link-find #:forall (P) [c : (Ref (SqlExecCache P))] [key : u64]) -> i32
  (use-view [(xs n) (vec-slice (field c links))])
  (for-index ([i n])
    (let-view ([e (slice-at xs i)])
      (when (= (field e key) key) (return (field e at)))))
  0)

(define-fn (sql-hoist-link-put! #:forall (P) [c : (Mut (SqlExecCache P))] [key : u64] [at : i32]) -> Unit
  (vec-push! (field c links) (SqlExistsLink key at)))

;; The ordinary evaluator knows nothing of these sets.
(define-fn (sql-hoist-links-clear! #:forall (P) [c : (Mut (SqlExecCache P))]) -> Unit
  (vec-clear! (field c links)))

(define-fn (sql-hash-cell-norm [v : (Ref SqlResultCell)] [norm-aff : u8] [coll : u8]) -> u64
  (let ([t (field v tag)])
    (when (and (!= norm-aff AFF_BLOB) (bv-tag-needs-conv? t norm-aff))
      (if (= norm-aff AFF_TEXT)
          (return (sql-with-text #:types (u64) v
                    (lambda ([s : (Ref (Slice u8 n))] [n : u64])
                      (bv-hash-value SQLITE_TEXT 0 0.0 s n coll))))
          (begin
            (use-view [(s n) (sql-cell-bytes v)])
            (let ([c (bv-apply-numeric (BvCell t 0 0 0 (bv-num-of t (field v i) (field v f)) 0 n) norm-aff s n)])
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
  #:inline always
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
  #:inline never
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

;; ============================================================================
;; Uncorrelated Subquery Hoisting & WHERE Pre-Hoist Walk (0 unsafe)
;; ============================================================================

(define-fn (hoist-empty-cols) -> SqlResultColumns
  (SqlResultColumns (vec-into-boxed-slice (vec-new #:types (SqlResultColumn)))))

(define-fn (hoist-empty-rows) -> SqlResultRows
  (SqlResultRows (vec-new #:types (SqlResultRow))))

(define-fn (hoist-run-subq! [sq : (Ref SqlSelect)] [esl : i32] [one-col : bool]
                            [out-cols : (Mut SqlResultColumns)]
                            [out-rows : (Mut SqlResultRows)]) -> bool
  #:effects (HoistExecSubq HoistSetError)
  (let ([rc (perform HoistExecSubq sq esl out-cols out-rows)])
    (when (!= rc 0) (return #f))
    (when one-col
      (let ([nc (boxed-slice-len (field out-cols values))])
        (when (!= nc 1)
          (let ([msg (bytes-lit "only a single result allowed for a SELECT that is part of an expression")])
            (let-view ([(ms mn) (bytes-slice msg)])
              (perform HoistSetError 1 ms mn)))
          (return #f))))
    #t))

(define-fn (hoist-col0-aff [cols : (Ref SqlResultColumns)]) -> u8
  (let-view ([(cs cn) (boxed-slice-view (field cols values))])
    (if (> cn 0) (let-view ([c0 (slice-at cs 0)]) (field c0 affinity)) AFF_NONE)))

(define-fn (hoist-col0-coll [cols : (Ref SqlResultColumns)]) -> u8
  (let-view ([(cs cn) (boxed-slice-view (field cols values))])
    (if (> cn 0) (let-view ([c0 (slice-at cs 0)]) (field c0 collation)) COLL_BINARY)))

(define-fn (sql-hoist-eval-scalar! [allow-hoist : bool] [e : (Ref SqlExpr)]) -> bool
  #:effects (HoistExprKey HoistExecSubq HoistSetSubqAff HoistSetError
             HoistScalarHas HoistScalarPut
             CorrResolveFrom CorrTableHasCol)
  (when (!= (field e kind) EXPR_SUBQ) (return #f))
  (let-view ([(sqs sn) (optional-box-view (field e subq))])
    (when (= sn 0) (return #f))
    (let ([key (perform HoistExprKey e)])
      (when (perform HoistScalarHas key) (return #t))
      (when (not allow-hoist) (return #f))
      (let-view ([sq (slice-at sqs 0)])
        (when (sql-select-is-correlated? sq) (return #f))
        (var [scols : SqlResultColumns (hoist-empty-cols)])
        (var [srows : SqlResultRows (hoist-empty-rows)])
        (let ([esl : i32 (if (field (field sq facts) early-stop) 1 0)])
          (unless (hoist-run-subq! sq esl #t scols srows) (return #f))
          (perform HoistSetSubqAff e (hoist-col0-aff scols))
          (let ([cell : SqlResultCell
                 (let-view ([(rs nr) (vec-slice (field srows rows))])
                   (if (> nr 0)
                       (let-view ([r0 (slice-at rs 0)]
                                  [(vs w) (boxed-slice-view (field r0 values))])
                         (if (> w 0)
                             (let-view ([v0 (slice-at vs 0)]) (sql-cell-clone v0))
                             (sql-null-cell)))
                       (sql-null-cell)))])
            (perform HoistScalarPut key cell)
            #t))))))

(define-fn (sql-hoist-eval-in-set! [allow-hoist : bool] [e : (Ref SqlExpr)]
                                   [aff : u8] [coll : u8] [coll-str : i32]) -> bool
  #:effects (HoistExprKey HoistExecSubq HoistSetError
             HoistInHas HoistInPutRows
             CorrResolveFrom CorrTableHasCol)
  (when (!= (field e kind) EXPR_IN_SUBQ) (return #f))
  (let-view ([(sqs sn) (optional-box-view (field e subq))])
    (when (= sn 0) (return #f))
    (let ([key (perform HoistExprKey e)])
      (when (perform HoistInHas key) (return #t))
      (when (not allow-hoist) (return #f))
      (let-view ([sq (slice-at sqs 0)])
        (when (sql-select-is-correlated? sq) (return #f))
        (var [scols : SqlResultColumns (hoist-empty-cols)])
        (var [srows : SqlResultRows (hoist-empty-rows)])
        (unless (hoist-run-subq! sq 0 #t scols srows) (return #f))
        (let ([aff-b (sql-cmp-column-affinity (hoist-col0-aff scols))]
              [eff-coll (if (>= coll-str 1) coll (hoist-col0-coll scols))])
          (perform HoistInPutRows key aff coll coll-str aff-b eff-coll srows)
          #t)))))

(define-fn (sql-hoist-eval-exists! [allow-hoist : bool] [e : (Ref SqlExpr)]) -> i32
  #:effects (HoistExprKey HoistExecSubq HoistSetError
             HoistExistsFind HoistExistsPut
             CorrResolveFrom CorrTableHasCol)
  (when (!= (field e kind) EXPR_EXISTS) (return -1))
  (let-view ([(sqs sn) (optional-box-view (field e subq))])
    (when (= sn 0) (return -1))
    (let* ([key (perform HoistExprKey e)]
           [existing (perform HoistExistsFind key)])
      (when (>= existing 0) (return existing))
      (when (not allow-hoist) (return -1))
      (let-view ([sq (slice-at sqs 0)])
        (when (sql-select-is-correlated? sq) (return -1))
        (let ([can-es : bool
               (and (= (boxed-slice-len (field sq cores)) 1)
                    (box-empty? (field sq limit-expr))
                    (box-empty? (field sq offset-expr))
                    (= (boxed-slice-len (field sq order-by)) 0))])
          (var [scols : SqlResultColumns (hoist-empty-cols)])
          (var [srows : SqlResultRows (hoist-empty-rows)])
          (unless (hoist-run-subq! sq (if can-es 1 0) #f scols srows) (return -1))
          (let ([has (> (vec-len (field srows rows)) 0)])
            (perform HoistExistsPut key has)
            (if has 1 0)))))))

;; `all` also visits the operands that might never be evaluated, for a
;; caller that needs every result up front. An error there must not reach
;; the user.
(define-fn (sql-pre-hoist-opt! [allow-hoist : bool] [all : bool] [colls : (Ref SqlCollations)]
                               [has-scope : bool] [opt : (Ref (OptionalBox SqlExpr))]) -> Unit
  #:effects (HoistExprKey HoistExecSubq HoistSetSubqAff HoistSetError HoistGetErr
             HoistScalarHas HoistScalarPut HoistInHas HoistInPutRows
             HoistExistsFind HoistExistsPut
             CorrResolveFrom CorrTableHasCol ScopeColBind)
  (let-view ([(xs n) (optional-box-view opt)])
    (when (and (> n 0) (= (perform HoistGetErr) 0))
      (let-view ([ch (slice-at xs 0)])
        (sql-pre-hoist-where! allow-hoist all colls has-scope ch)))))

(define-fn (sql-pre-hoist-where! [allow-hoist : bool] [all : bool] [colls : (Ref SqlCollations)]
                                 [has-scope : bool] [e : (Ref SqlExpr)]) -> Unit
  #:effects (HoistExprKey HoistExecSubq HoistSetSubqAff HoistSetError HoistGetErr
             HoistScalarHas HoistScalarPut HoistInHas HoistInPutRows
             HoistExistsFind HoistExistsPut
             CorrResolveFrom CorrTableHasCol ScopeColBind)
  (when (or (not allow-hoist) (!= (perform HoistGetErr) 0)) (return))
  (switch (field e kind)
    [EXPR_SUBQ
     (ignore (sql-hoist-eval-scalar! allow-hoist e))]
    [EXPR_IN_SUBQ
     (sql-pre-hoist-opt! allow-hoist all colls has-scope (field e a))
     (when (= (perform HoistGetErr) 0)
       (var [aff : u8 AFF_NONE])
       (var [coll : u8 COLL_BINARY])
       (var [coll-str : i32 0])
       (let-view ([(as an) (optional-box-view (field e a))])
         (when (> an 0)
           (let-view ([ea (slice-at as 0)])
             (set! aff (sql-cmp-column-affinity (sql-expr-affinity ea has-scope)))
             (set! coll (sql-expr-collation-strength colls ea has-scope coll-str)))))
       (ignore (sql-hoist-eval-in-set! allow-hoist e aff coll coll-str)))]
    [EXPR_EXISTS
     (ignore (sql-hoist-eval-exists! allow-hoist e))]
    [EXPR_BIN
     (when (or all (!= (field e op) TOK_OR))
       (sql-pre-hoist-opt! allow-hoist all colls has-scope (field e a))
       (sql-pre-hoist-opt! allow-hoist all colls has-scope (field e b)))]
    [(EXPR_UNARY EXPR_IS_NULL EXPR_CAST EXPR_COLLATE)
     (sql-pre-hoist-opt! allow-hoist all colls has-scope (field e a))]
    [EXPR_IS
     (sql-pre-hoist-opt! allow-hoist all colls has-scope (field e a))
     (sql-pre-hoist-opt! allow-hoist all colls has-scope (field e b))]
    [(EXPR_BETWEEN EXPR_LIKE EXPR_GLOB)
     (sql-pre-hoist-opt! allow-hoist all colls has-scope (field e a))
     (sql-pre-hoist-opt! allow-hoist all colls has-scope (field e b))
     (sql-pre-hoist-opt! allow-hoist all colls has-scope (field e c))]
    [EXPR_IN_LIST
     (sql-pre-hoist-opt! allow-hoist all colls has-scope (field e a))
     (let-view ([(xs n) (boxed-slice-view (field e args))])
       (for-index ([i n])
         (when (!= (perform HoistGetErr) 0) (return))
         (let-view ([slot (slice-at xs i)])
           (sql-pre-hoist-opt! allow-hoist all colls has-scope slot))))]
    [EXPR_FUNC
     (sql-pre-hoist-opt! allow-hoist all colls has-scope (field e a))
     (let-view ([(xs n) (boxed-slice-view (field e args))])
       (for-index ([i n])
         (when (!= (perform HoistGetErr) 0) (return))
         (let-view ([slot (slice-at xs i)])
           (sql-pre-hoist-opt! allow-hoist all colls has-scope slot))))]
    [EXPR_CASE
     (when all
       (sql-pre-hoist-opt! allow-hoist all colls has-scope (field e a))
       (sql-pre-hoist-opt! allow-hoist all colls has-scope (field e b))
       (let-view ([(ws n) (boxed-slice-view (field e whens))]
                  [(ts m) (boxed-slice-view (field e thens))])
         (for-index ([i n])
           (let-view ([slot (slice-at ws i)])
             (sql-pre-hoist-opt! allow-hoist all colls has-scope slot)))
         (for-index ([i m])
           (let-view ([slot (slice-at ts i)])
             (sql-pre-hoist-opt! allow-hoist all colls has-scope slot)))))]
    [else (void)]))
