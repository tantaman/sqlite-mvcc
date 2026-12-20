#lang bedrock

;; Resolve ORDER BY once for a candidate scan. The same numeric key
;; list is used for direct materialization, streaming and join ordering.
(require bedrock/std/vec bedrock/std/cstring bedrock/std/optional-box
         "../common/bytes.rkt" "../sql-core/sql-range.rkt" "../sql-core/sql-key-buffer.rkt" "sql-plan-order.rkt"
         "../sql-core/sql-index.rkt" "../sql-core/sql-table.rkt" "../sql-core/sql-tree.rkt" "../sql-core/sql-plan-expr.rkt"
         "sql-plan-index.rkt" "sql-plan-predicate.rkt" "../sql-core/sql-collation.rkt"
         (only-in "sql-plan-source.rkt" SourceOuterType)
         (only-in "../grammar/sql-parser-ast.rkt" EXPR_COLLATE)
         (only-in "../sql-rows/sql-schema.rkt" sql-schema-covers?))

(provide SqlScanOrder ScanShadow sql-scan-order! sql-scan-direction sql-scan-full-index!
         sql-scan-join sql-scan-ranges!)

(define-struct SqlScanOrder #:layout c
  [columns : (Array i32 16)] [desc : (Array bool 16)] [colls : (Array u8 16)]
  [count : i32] [primary : bool])

;; Previous join inputs may be materialized subqueries with no SqlTable.
(define-effect (ScanShadow [source : i32] [expr : (Ref SqlExpr)]) -> bool #:call)

;; A B-tree places NULLs first in ascending order. A NOT NULL key is
;; compatible with either placement. The direct scan requires the
;; default syntax and leaves explicit NULLS clauses to the stream.
(define-fn (null-order? [nulls : i32] [desc : bool] [required : bool]) -> bool
  (cond [(= nulls 0) #t] [(= nulls 1) (or required (not desc))]
        [(= nulls 2) (or required desc)] [else #f]))

(define-fn (column-key! [tm : (Ref SqlTable)] [label : (Ref CString)] [r : (Ref SqlCollations)]
                         [e : (Ref SqlExpr)] [coll : i32] [term : (Ref SqlTerm)]
                         [previous : i32] [out : (Mut SqlScanOrder)] [i : u64]) -> bool
  #:requires (and (< i 16) (>= previous -1) (< previous 64))
  #:effects (ScanShadow)
  (unless (sql-column? e) (return #f))
  (when (> previous 0)
    (for-index ([j (zext u64 previous)])
      (when (perform ScanShadow (trunc i32 j) e) (return #f))))
  (let* ([ci (sql-column-index tm label e)] [rowid (= ci -1)]
         [primary (field (field tm layout) int-pk-col)] [pk (or rowid (= ci primary))])
    (when (or (< ci -1) (and rowid (or (>= previous 0) (not (sql-rowid-name? e))
                                      (!= (field (field tm layout) without-rowid) 0))))
      (return #f))
    (let ([c (if (>= coll 0) (trunc u8 coll) (if rowid 0 (sql-column-collation r tm ci)))]
          [required (or pk (with-view ([cols tm -> cols])
                             (vec-with-ref cols (zext u64 ci) (lambda (f) (field f not-null)) #f)))]
          [desc (field term desc)])
      (unless (null-order? (field term nulls-order) desc required) (return #f))
      (when (and pk (= c 0) (= (field out count) 1)) (set-field! out primary #t))
      (array-set! (field out columns) i (if rowid primary ci))
      (array-set! (field out desc) i desc)
      (array-set! (field out colls) i c)
      #t)))

(define-fn (explicit [r : (Ref SqlCollations)] [e : (Ref SqlExpr)] [prior : i32]) -> i32
  (if (and (< prior 0) (= (field e kind) EXPR_COLLATE))
      (zext i32 (sql-explicit-collation r e)) prior))

;; Positions and aliases select exactly one projection. A physical column
;; inside it must never be resolved a second time as an alias.
(define-fn (projection-key! [tm : (Ref SqlTable)] [label : (Ref CString)] [r : (Ref SqlCollations)]
                             [p : (Ref SqlProjected)] [coll : i32] [term : (Ref SqlTerm)]
                             [previous : i32] [out : (Mut SqlScanOrder)] [i : u64]) -> bool
  #:requires (and (< i 16) (>= previous -1) (< previous 64))
  #:effects (ScanShadow)
  (with-view ([slot p -> expr])
    (let-view ([(xs n) (optional-box-view slot)])
      (and (> n 0)
           (let-view ([e (slice-at xs 0)] [column (uncollated e #t)])
             (column-key! tm label r column (explicit r e coll) term previous out i))))))

(define-fn (order-key! [tm : (Ref SqlTable)] [label : (Ref CString)] [r : (Ref SqlCollations)]
                        [projs : (Ref (Slice SqlProjected width))] [width : u64]
                        [e : (Ref SqlExpr)] [coll : i32] [term : (Ref SqlTerm)]
                        [previous : i32] [out : (Mut SqlScanOrder)] [i : u64]) -> bool
  #:requires (and (< i 16) (>= previous -1) (< previous 64))
  #:effects (ScanShadow)
  (when (sql-integer? e)
    (let ([pos (zext u64 (field (field e lit) i))])
      (when (or (= pos 0) (> pos width)) (return #f))
      (let-view ([p (slice-at projs (- pos 1))])
        (return (projection-key! tm label r p coll term previous out i)))))
  (let-view ([column (uncollated e #t)])
    (let ([id (explicit r e coll)]
          [slot (if (and (sql-column? column) (with-view ([tbl column -> tbl]) (cstring-null? tbl)))
                    (with-view ([name column -> col]) (sql-projected-name projs width name)) -1)])
      (if (and (>= slot 0) (< (zext u64 slot) width))
          (let-view ([p (slice-at projs (zext u64 slot))])
            (projection-key! tm label r p id term previous out i))
          (column-key! tm label r column id term previous out i)))))

(define-fn (order-term! [tm : (Ref SqlTable)] [label : (Ref CString)] [r : (Ref SqlCollations)]
                         [projs : (Ref (Slice SqlProjected width))] [width : u64]
                         [term : (Ref SqlTerm)] [e : (Ref SqlExpr)] [direct : bool]
                         [previous : i32] [out : (Mut SqlScanOrder)] [i : u64]) -> bool
  #:requires (and (< i 16) (>= previous -1) (< previous 64))
  #:effects (ScanShadow)
  (let ([facts (field e facts)])
    (when (or (field facts subquery)
              (and direct (or (!= (field term nulls-order) 0) (field facts aggregate)
                              (field facts window))))
      (return #f)))
  (let-view ([operand (uncollated e (not direct))])
    (order-key! tm label r projs width operand (if direct -1 (explicit r e -1)) term previous out i)))

;; Previous is -1 for a single table and the candidate's FROM ordinal
;; for a join. An empty key list describes the direct LIMIT/OFFSET path.
(define-fn (sql-scan-order! [tm : (Ref SqlTable)] [label : (Ref CString)] [r : (Ref SqlCollations)]
                            [projs : (Ref (Slice SqlProjected width))] [width : u64]
                            [order : (Ref (Slice SqlTerm n))] [n : u64] [direct : bool]
                            [previous : i32] [out : (Mut SqlScanOrder)]) -> bool
  #:effects (ScanShadow)
  (when (or (> n 16) (= width 0) (> width #x7fffffff) (< previous -1) (>= previous 64)) (return #f))
  (mut-set! out (SqlScanOrder (array-repeat -1 16) (array-repeat #f 16) (array-repeat 0 16)
                              (trunc i32 n) #f))
  (when (= n 0) (return direct))
  (for-index ([i n])
    (let-view ([term (slice-at order i)] [slot (field term expr)])
      (unless (let-view ([(xs count) (optional-box-view slot)])
                (and (> count 0)
                     (let-view ([e (slice-at xs 0)])
                       (order-term! tm label r projs width term e direct previous out i))))
        (return #f))))
  #t)

;; Bind the initialized prefixes directly from the two typed records.
(define-fn (sql-scan-direction [im : (Ref SqlIndex)] [order : (Ref SqlScanOrder)]
                               [equal : i32] [any-prefix : bool]) -> i32
  (let ([n (zext u64 (field im ncols))] [m (zext u64 (field order count))])
    (when (or (> n 16) (> m n) (= m 0)) (return -1))
    (with-view ([ids im -> col-idxs] [dirs im -> desc] [colls im -> colls]
                [cols order -> columns] [desc order -> desc] [want order -> colls])
      (let-view ([all-ids (array-slice ids)] [index-cols (sub-slice all-ids 0 n)]
                 [all-dirs (array-slice dirs)] [index-dirs (sub-slice all-dirs 0 n)]
                 [all-colls (array-slice colls)] [index-colls (sub-slice all-colls 0 n)]
                 [all-cols (array-slice cols)] [order-cols (sub-slice all-cols 0 m)]
                 [all-desc (array-slice desc)] [order-dirs (sub-slice all-desc 0 m)]
                 [all-want (array-slice want)] [order-colls (sub-slice all-want 0 m)])
        (sql-index-direction index-cols index-dirs index-colls n order-cols order-dirs order-colls m
                             equal any-prefix)))))

(define-fn (no-index) -> SqlIndexOrder #:inline always
  (SqlIndexOrder 0 0 #f #f #f #f))

(define-fn (full-order [tm : (Ref SqlTable)] [im : (Ref SqlIndex)] [order : (Ref SqlScanOrder)]
                       [mask : u64]) -> SqlIndexOrder
  (unless (sql-usable-index? tm im) (return (no-index)))
  (let ([dir (sql-scan-direction im order 0 #f)])
    (if (< dir 0) (no-index)
        (SqlIndexOrder (field im ncols) 0 (= dir 1)
                       (or (field im is-clustered-pk) (sql-schema-covers? tm im mask))
                       (field im is-unique) #f))))

;; Keep only the winning catalog slot across the adapter boundary.
(define-fn (sql-scan-full-index! [indexes : (Ref SqlIndexes)] [tm : (Ref SqlTable)]
                                 [order : (Ref SqlScanOrder)] [mask : u64] [prefer-unique : bool]
                                 [forced : bool] [name : (Ref (Slice u8 n))] [n : u64]
                                 [out : (Mut SqlIndexOrder)]) -> i32
  (mut-set! out (no-index))
  (let ([count (sql-schema-indexes-count indexes)]
        [wanted (if forced (sql-index-find indexes name n) -1)])
    (when (or (<= count 0) (and forced (< wanted 0))) (return -1))
    (var [slot : i32 -1])
    (for-index ([i (zext u64 count)])
      (let ([k (trunc i32 i)])
        (when (or (not forced) (= k wanted))
          (let ([p (sql-index-at indexes k (lambda (im) (full-order tm im order mask)) (no-index))])
            (when (sql-order-full! out (field p width) (field p covering) (field p unique)
                                   (field p reverse) prefer-unique)
              (set! slot k))))))
    slot))

;; A candidate driving a join need only demonstrate that it can deliver
;; the requested order. No cost estimate or persistent scan key is needed.
(define-fn (check-prefix [p : (Ref SqlPredicates)] [tm : (Ref SqlTable)]
                         [im : (Ref SqlIndex)] [order : (Ref SqlScanOrder)] [preds : i32]
                         [lo : (Mut Bytes)] [hi : (Mut Bytes)]) -> i32
  #:effects (PredicateId PlanHoisted SourceOuterType BoundValue)
  (when (>= (sql-scan-direction im order 0 #f) 0) (return 1))
  (when (or (<= preds 0) (< (sql-scan-direction im order 0 #t) 0)) (return 0))
  (let* ([info (SqlRangeInfo 0 0 0 #f #f #f #f #f)]
         [rc (sql-index-interval! p tm (box-empty #:types (SqlExpr)) im preds #f -1 #f lo hi info)])
    (if (<= rc 0) rc (if (>= (sql-scan-direction im order (field info equal) #f) 0) 1 0))))

(define-fn (sql-scan-join [p : (Ref SqlPredicates)] [indexes : (Ref SqlIndexes)] [tm : (Ref SqlTable)]
                            [order : (Ref SqlScanOrder)] [preds : i32] [disabled : bool]
                            [forced : bool] [name : (Ref (Slice u8 n))] [n : u64]) -> i32
  #:effects (PredicateId PlanHoisted SourceOuterType BoundValue)
  (when (and (not forced) (field order primary)) (return 1))
  (when disabled (return 0))
  (let ([wanted (if forced (sql-index-find indexes name n) -1)]
        [lo (bytes-empty)] [hi (bytes-empty)])
    (var [rc : i32 0])
    (with-view ([items indexes -> entries])
      (let-view ([(refs count) (vec-slice items)])
        (for-index ([i (if forced 1 count)])
          (let ([k (if forced (zext u64 wanted) i)])
            (when (and (= rc 0) (< k count))
              (let-view ([entry (slice-at refs k)] [im (shared-deref entry)])
                (when (sql-usable-index? tm im)
                  (set! rc (check-prefix p tm im order preds lo hi)))))))))
    rc))

;; Direct projection needs every filter covered to jump to the OFFSET.
;; Streaming can evaluate a residual, and can use an alternative index
;; when its scan cost is close enough to the cheapest unordered range.
(define-fn (ordered-alternative! [p : (Ref SqlPredicates)] [tm : (Ref SqlTable)] [im : (Ref SqlIndex)] [slot : i32]
                                 [q : (Ref SqlIndexSearch)] [order : (Ref SqlScanOrder)]
                                 [direct : bool] [guard : bool] [baseline : i64]
                                 [lo : (Mut Bytes)] [hi : (Mut Bytes)]
                                 [out : (Mut SqlIndexChoice)] [best : (Mut SqlIndexOrder)]
                                 [low : (Mut SqlIndexKey)] [high : (Mut SqlIndexKey)]) -> i32
  #:effects (PredicateId PlanHoisted SourceOuterType BoundValue ReadIndexSample IndexRows)
  (let ([first (and direct (not (field q skip-est)))])
    (when (and (not first) (< (sql-scan-direction im order 0 #t) 0)) (return 0))
    (let* ([alt (sql-index-none)] [rc (sql-index-candidate! p tm (box-empty #:types (SqlExpr)) im slot q lo hi alt)])
      (when (<= rc 0) (return rc))
      (let* ([cost (field alt cost)] [dir (sql-scan-direction im order (field cost equal) #f)])
        (when (or (< dir 0) (and direct (not (field cost complete)))) (return 0))
        (let ([cover (or (field im is-clustered-pk)
                         (if direct (sql-schema-covers? tm im (field q mask)) (field cost covering)))])
          (unless (sql-order-range! best (field im ncols) (field cost rows) cover
                                    (and (not direct) (field alt empty)) (= dir 1) guard baseline)
            (return 0))
          (unless (and (index-key-copy-span! low lo 0 (bytes-len lo))
                       (index-key-copy-span! high hi 0 (bytes-len hi))) (return -1))
          (mut-set! out alt)
          (if (or first (and direct cover)) 1 0))))))

(define-fn (baseline-order [tm : (Ref SqlTable)] [im : (Ref SqlIndex)] [order : (Ref SqlScanOrder)]
                           [cost : SqlIndexCost] [direct : bool] [limit : bool] [mask : u64]) -> SqlIndexOrder
  (when (and direct (not (field cost complete))) (return (no-index)))
  (let ([dir (if (and (= (field order count) 0) limit)
                 0 (sql-scan-direction im order (field cost equal) #f))])
    (if (< dir 0) (no-index)
        (SqlIndexOrder (field im ncols) (field cost rows) (= dir 1)
                       (or (field im is-clustered-pk)
                           (if direct (sql-schema-covers? tm im mask) (field cost covering)))
                       (field im is-unique) #f))))

;; First try the cheapest unrestricted range. When estimates are omitted,
;; direct scans search only matching prefixes and stop at the first
;; covering key. A failed match retains the baseline for the full-scan guard.
(define-fn (sql-scan-ranges! [p : (Ref SqlPredicates)] [indexes : (Ref SqlIndexes)] [tm : (Ref SqlTable)]
                              [order : (Ref SqlScanOrder)] [q : (Ref SqlIndexSearch)]
                              [name : (Ref (Slice u8 n))] [n : u64] [direct : bool] [limit : bool]
                              [out : (Mut SqlIndexChoice)] [best : (Mut SqlIndexOrder)]
                              [low : (Mut SqlIndexKey)] [high : (Mut SqlIndexKey)]) -> i32
  #:effects (PredicateId PlanHoisted SourceOuterType BoundValue ReadIndexSample IndexRows)
  (mut-set! best (no-index))
  (mut-set! out (sql-index-none))
  (when (<= (field q preds) 0) (return 0))
  (unless (field q skip-est)
    (unless (sql-index-choice! p indexes tm (box-empty #:types (SqlExpr)) q name n out low high) (return -1))
    (let ([slot (field out slot)] [cost (field out cost)] [mask (field q mask)])
      (when (>= slot 0)
        (mut-set! best (sql-index-at indexes slot
                        (lambda (im) (baseline-order tm im order cost direct limit mask)) (no-index)))
        (when (> (field best width) 0) (return 1))))
    (when (or (field q forced) (= (field order count) 0)) (return 0)))
  (let* ([base (field out slot)] [baseline (field (field out cost) rows)]
         [guard (and (not direct) (not limit) (>= base 0))]
         [forced (field q forced)] [wanted (if forced (sql-index-find indexes name n) -1)]
         [lo (bytes-empty)] [hi (bytes-empty)])
    (var [rc : i32 0])
    (with-view ([items indexes -> entries])
      (let-view ([(refs count) (vec-slice items)])
        (for-index ([i (if forced 1 count)])
          (let ([k (if forced (zext u64 wanted) i)])
            (when (and (= rc 0) (< k count) (<= k #x7fffffff) (!= (trunc i32 k) base))
              (let-view ([entry (slice-at refs k)] [im (shared-deref entry)])
                (set! rc (ordered-alternative! p tm im (trunc i32 k) q order direct guard baseline
                                              lo hi out best low high))))))))
    (if (< rc 0) -1 (if (> (field best width) 0) 1 0))))
