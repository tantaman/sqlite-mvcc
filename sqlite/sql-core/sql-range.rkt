#lang bedrock

;; Build a primary-key interval from the constant bounds resolved by the
;; statement. Keep point constraints separate so the planner can still
;; choose a direct lookup and record the key even on a miss.
(require "../grammar/sql-parser-ast.rkt" "../grammar/sql-lexer-safe.rkt" "../common/bytes.rkt" "../runtime/volcano-expr.rkt" "../runtime/sql-rows.rkt")
(provide SCAN_MODE_EMPTY SCAN_MODE_PK_POINT SCAN_MODE_PK_RANGE SCAN_MODE_SEC_IDX
         SCAN_MODE_IN_LIST SCAN_MODE_OR_UNION SCAN_MODE_FULL
         SqlScanKinds sql-scan-term!
         PkRange sql-pk-new sql-pk-bound! sql-pk-finish! sql-scan-mode sql-scan-coverage!
         SqlIndexCost SqlProbeCost SqlOrCost sql-index-better? sql-probe-better?
         sql-prefer-secondary? sql-or-add! sql-or-add-ex! sql-or-better?
         SqlBounds SqlRangeInfo sql-bounds-new sql-bounds-add! sql-bounds-merge!
         sql-bounds-eq-null! sql-bounds-column! sql-bounds-finish!)

(define-struct SqlScanKinds #:layout c
  [comparison : bool] [probes : bool] [disjunction : bool])

(define-fn (sql-scan-term! [k : (Mut SqlScanKinds)] [kind : i32] [op : i32] [negated : bool]) -> Unit
  (cond
    [(= kind EXPR_BIN)
     (cond [(= op TOK_OR) (set-field! k disjunction #t)]
           [(or (= op TOK_EQ) (= op TOK_LT) (= op TOK_LE) (= op TOK_GT) (= op TOK_GE))
            (set-field! k comparison #t)]
           [else (void)])]
    [(and (not negated) (= kind EXPR_BETWEEN)) (set-field! k comparison #t)]
    [(and (not negated) (= kind EXPR_IS_NULL)) (set-field! k comparison #t)]
    [(and (not negated) (or (= kind EXPR_IN_LIST) (= kind EXPR_IN_SUBQ)))
     (set-field! k probes #t)]
    [else (void)]))

(define-struct PkRange #:layout c
  [is-point : bool] [point-key : i64]
  [has-lo : bool] [lo : i64] [has-hi : bool] [hi : i64]
  [empty-range : bool] [all-covered : bool]
  [est-rows : i64] [table-rows : i64])

(define-fn (sql-pk-new [valid : bool]) -> PkRange
  (PkRange #f 0 #f -9223372036854775808 #f 9223372036854775807 #f valid 0 0))

;; Put the indexed expression on the left of the comparison.
(define-fn (bound-op [op : i32] [reverse : bool]) -> i32 #:inline always
  (cond [(not reverse) op]
        [(= op TOK_GE) TOK_LE] [(= op TOK_LE) TOK_GE]
        [(= op TOK_GT) TOK_LT] [(= op TOK_LT) TOK_GT]
        [else op]))

(define-fn (pk-low! [r : (Mut PkRange)] [key : i64]) -> Unit #:inline always
  (set-field! r has-lo #t)
  (when (> key (field r lo)) (set-field! r lo key)))

(define-fn (pk-high! [r : (Mut PkRange)] [key : i64]) -> Unit #:inline always
  (set-field! r has-hi #t)
  (when (< key (field r hi)) (set-field! r hi key)))

;; Return whether the constraint is fully enforced by this interval.
;; Unresolved or unsupported terms remain residual filters.
(define-fn (sql-pk-bound! [r : (Mut PkRange)] [op : i32] [reverse : bool]
                          [key : i64] [hi : i64]) -> bool
  (let ([kind (bound-op op reverse)])
    (cond
      [(= kind TOK_EQ)
       (when (and (field r is-point) (!= (field r point-key) key))
         (set-field! r empty-range #t))
       (set-field! r is-point #t)
       (set-field! r point-key key)]
      [(= kind TOK_GE) (pk-low! r key)]
      [(= kind TOK_LE) (pk-high! r key)]
      [(= kind TOK_GT)
       (if (= key 9223372036854775807) (set-field! r empty-range #t) (pk-low! r (+! key 1)))]
      [(= kind TOK_LT)
       (if (= key -9223372036854775808) (set-field! r empty-range #t) (pk-high! r (-! key 1)))]
      [(= kind TOK_BETWEEN) (pk-low! r key) (pk-high! r hi)]
      [else (set-field! r all-covered #f) (return #f)])
    #t))

;; Only a proper interval needs a separate range cardinality lookup.
(define-fn (sql-pk-finish! [r : (Mut PkRange)] [total : i64]) -> bool
  (let ([lo (field r lo)] [hi (field r hi)] [key (field r point-key)])
    (when (or (> lo hi) (and (field r is-point) (or (< key lo) (> key hi))))
      (set-field! r empty-range #t))
    (set-field! r table-rows total)
    (set-field! r est-rows (cond [(field r empty-range) 0] [(field r is-point) 1] [else total]))
    (and (not (field r empty-range)) (not (field r is-point))
         (or (field r has-lo) (field r has-hi)))))

;; ScanMode in engine/constants.brk. Negative cardinalities indicate
;; unavailable alternatives. A zero estimate is an observed empty scan.
(define-const SCAN_MODE_EMPTY : i32 0)
(define-const SCAN_MODE_PK_POINT : i32 1)
(define-const SCAN_MODE_PK_RANGE : i32 2)
(define-const SCAN_MODE_SEC_IDX : i32 3)
(define-const SCAN_MODE_IN_LIST : i32 4)
(define-const SCAN_MODE_OR_UNION : i32 5)
(define-const SCAN_MODE_FULL : i32 6)

(define-fn (seek-cost [n : i64] [extra : i64]) -> i64 #:inline always
  (if (or (< n 0) (< extra 0) (> n (/ (- 9223372036854775807 extra) 2)))
      9223372036854775807
      (+ (* n 2) extra)))

(define-fn (sql-scan-mode [pk : (Ref PkRange)] [empty : bool] [forced : bool]
                          [idx : i64] [covering : bool] [in-est : i64] [in-pk : bool]
                          [keys : i32] [or-est : i64] [branches : i32]) -> i32
  (when (or empty (field pk empty-range)) (return SCAN_MODE_EMPTY))
  (when (field pk is-point) (return SCAN_MODE_PK_POINT))
  (var [mode : i32 (if (or (field pk has-lo) (field pk has-hi)) SCAN_MODE_PK_RANGE SCAN_MODE_FULL)])
  (var [cost : i64 (field pk est-rows)])
  (when (or (= cost 0) (= idx 0)) (return SCAN_MODE_EMPTY))
  (when (> idx 0)
    (let ([c (if covering idx (seek-cost idx 0))])
      (when (or forced (= mode SCAN_MODE_FULL) (< c cost))
        (set! mode SCAN_MODE_SEC_IDX)
        (set! cost c))))
  (when (>= in-est 0)
    (when (and (not in-pk) (= in-est 0)) (return SCAN_MODE_EMPTY))
    (let* ([n (sext i64 keys)]
           [c (if in-pk (seek-cost n 0) (seek-cost in-est n))])
      (when (or (= mode SCAN_MODE_FULL) (< c cost) (and forced (not in-pk) (< idx 0)))
        (set! mode SCAN_MODE_IN_LIST)
        (set! cost c))))
  (when (and (not forced) (>= or-est 0))
    (when (= or-est 0) (return SCAN_MODE_EMPTY))
    (let ([c (seek-cost or-est (* (sext i64 branches) 2))])
      (when (or (= mode SCAN_MODE_FULL) (< c cost)) (return SCAN_MODE_OR_UNION))))
  mode)

;; The primary key analyzer marked the individual bounds it enforces.
;; Other access paths replace those marks. An OR union can discharge its
;; expression only when every branch enforced all of its predicates.
(define-fn (sql-scan-coverage! [covered : (Mut (Slice bool n))] [n : u64] [mode : i32]
                               [index-all : bool] [in-term : i32] [or-term : i32]
                               [or-all : bool]) -> Unit
  (unless (or (= mode SCAN_MODE_PK_POINT) (= mode SCAN_MODE_PK_RANGE) (= mode SCAN_MODE_FULL))
    (for-index ([i n])
      (slice-set! covered i
        (cond [(= mode SCAN_MODE_SEC_IDX) index-all]
              [(= mode SCAN_MODE_IN_LIST) (and (>= in-term 0) (= (zext u64 in-term) i))]
              [(= mode SCAN_MODE_OR_UNION) (and or-all (>= or-term 0) (= (zext u64 or-term) i))]
              [else #f])))))

;; A secondary index can use an equality prefix followed by one interval.
;; Keep only the current column's scalars. Once equality is established,
;; append its index encoding to the prefix and recycle the text storage.
(define-struct SqlBounds #:layout c
  [prefix : Bytes] [slab : Bytes]
  [eq : BvCell] [low : BvCell] [high : BvCell]
  [eq-null : bool] [has-null-eq : bool]
  [low-strict : bool] [high-strict : bool] [empty : bool]
  [coll : u8] [desc : bool] [covered : u64]
  [low-strict-mask : u64] [high-strict-mask : u64] [equal : i32])

(define-struct SqlRangeInfo #:layout c
  [covered : u64] [equal : i32] [score : i32]
  [empty : bool] [complete : bool] [ranged : bool] [last : bool] [has-null-eq : bool])

(define-fn (sql-bounds-new) -> SqlBounds
  (SqlBounds (bytes-empty) (bytes-empty) (bv-cell-null) (bv-cell-null) (bv-cell-null)
             #f #f #f #f #f 0 #f 0 0 0 0))

(define-fn (bound-cmp [s : (Ref SqlBounds)] [a : BvCell] [b : BvCell] [coll : u8]) -> i32
  (with-view ([slab s -> slab])
    (bv-cell-cmp a b coll slab slab slab slab)))

(define-fn (has-value? [v : BvCell]) -> bool #:inline always
  (!= (field v tag) 5))

;; pred = -1 for one usable half of a BETWEEN whose other half must still
;; be evaluated on the row. A NULL operand makes every comparison unknown.
(define-fn (sql-bounds-add! [s : (Mut SqlBounds)] [op : i32] [reverse : bool]
                            [pred : i32] [coll : u8] [tag : i32] [i : i64] [f : f64]
                            [data : (Ref (Slice u8 n))] [n : u64]) -> bool
  (when (field s empty) (return #f))
  (let ([v (with-view #:mut ([slab s -> slab]) (sql-copy-cell! slab tag i f data n))])
    (sql-bounds-merge! s op reverse pred coll v)))

(define-fn (sql-bounds-eq-null! [s : (Mut SqlBounds)] [pred : i32]) -> bool
  (when (field s empty) (return #f))
  (if (has-value? (field s eq))
      (set-field! s empty #t)
      (set-field! s eq-null #t))
  (when (and (>= pred 0) (< pred 64))
    (set-field! s covered (bitor (field s covered) (shl 1 (zext u64 pred)))))
  (not (field s empty)))

(define-fn (sql-bounds-merge! [s : (Mut SqlBounds)] [op : i32] [reverse : bool]
                              [pred : i32] [coll : u8] [v : BvCell]) -> bool
  (when (field s empty) (return #f))
  (let ([kind (bound-op op reverse)])
    (cond
      [(not (has-value? v)) (set-field! s empty #t)]
      [(= kind TOK_EQ)
       (let ([eq (field s eq)])
         (cond
           [(field s eq-null) (set-field! s empty #t)]
           [(has-value? eq) (when (!= (bound-cmp s eq v coll) 0) (set-field! s empty #t))]
           [else (set-field! s eq v)]))]
      [(or (= kind TOK_GT) (= kind TOK_GE))
       (let* ([lo (field s low)] [strict (= kind TOK_GT)]
              [cmp : i32 (if (has-value? lo) (bound-cmp s v lo coll) 1)])
         (when (or (> cmp 0) (and (= cmp 0) strict (not (field s low-strict))))
           (set-field! s low v)
           (set-field! s low-strict strict))
         (when (and strict (>= pred 0) (< pred 64))
           (set-field! s low-strict-mask (bitor (field s low-strict-mask) (shl 1 (zext u64 pred))))))]
      [(or (= kind TOK_LT) (= kind TOK_LE))
       (let* ([hi (field s high)] [strict (= kind TOK_LT)]
              [cmp : i32 (if (has-value? hi) (bound-cmp s v hi coll) -1)])
         (when (or (< cmp 0) (and (= cmp 0) strict (not (field s high-strict))))
           (set-field! s high v)
           (set-field! s high-strict strict))
         (when (and strict (>= pred 0) (< pred 64))
           (set-field! s high-strict-mask (bitor (field s high-strict-mask) (shl 1 (zext u64 pred))))))]
      [else (return #t)])
    (when (and (>= pred 0) (< pred 64))
      (set-field! s covered (bitor (field s covered) (shl 1 (zext u64 pred)))))
    (not (field s empty))))

(define-fn (bounds-cross? [s : (Ref SqlBounds)] [a : BvCell] [b : BvCell]
                          [strict : bool] [coll : u8]) -> bool
  (and (has-value? a) (has-value? b)
       (let ([c (bound-cmp s a b coll)]) (or (> c 0) (and strict (= c 0))))))

;; Return whether another index column can narrow the scan.
(define-fn (sql-bounds-column! [s : (Mut SqlBounds)] [coll : u8] [desc : bool]) -> bool
  (when (field s empty) (return #f))
  (let ([eq (field s eq)] [lo (field s low)] [hi (field s high)]
        [ls (field s low-strict)] [hs (field s high-strict)])
    (set-field! s coll coll)
    (set-field! s desc desc)
    (cond
      [(field s eq-null)
       (when (or (has-value? lo) (has-value? hi))
         (set-field! s empty #t)
         (return #f))
       (with-view #:mut ([prefix s -> prefix] [slab s -> slab])
         (bytes-push! prefix (if desc #xfa #x05))
         (bytes-clear! slab))
       (set-field! s equal (+ (field s equal) 1))
       (set-field! s has-null-eq #t)
       (set-field! s eq-null #f)
       (set-field! s eq (bv-cell-null))
       (set-field! s low (bv-cell-null))
       (set-field! s high (bv-cell-null))
       (set-field! s low-strict #f)
       (set-field! s high-strict #f)
       (set-field! s low-strict-mask 0)
       (set-field! s high-strict-mask 0)
       #t]
      [(or (bounds-cross? s lo eq ls coll) (bounds-cross? s eq hi hs coll)
           (bounds-cross? s lo hi (or ls hs) coll))
       (set-field! s empty #t)
       #f]
      [(not (has-value? eq)) #f]
      [else
       (with-view #:mut ([prefix s -> prefix] [slab s -> slab])
         (bv-key-encode-cell! prefix eq coll desc slab slab slab slab)
         (bytes-clear! slab))
       (set-field! s equal (+ (field s equal) 1))
       (set-field! s eq (bv-cell-null))
       (set-field! s low (bv-cell-null))
       (set-field! s high (bv-cell-null))
       (set-field! s low-strict #f)
       (set-field! s high-strict #f)
       (set-field! s low-strict-mask 0)
       (set-field! s high-strict-mask 0)
       #t])))

;; Convert SQL comparison order to physical order once. For an unbounded
;; side, 06 excludes the ascending NULL marker 05 and F9 excludes its
;; descending form FA. A 9-byte suffix sorts beyond every rowid.
(define-fn (bounds-encode! [s : (Ref SqlBounds)] [lo : (Mut Bytes)] [hi : (Mut Bytes)]
                           [interval : bool]) -> Unit
  (with-view ([prefix s -> prefix] [slab s -> slab])
    (bytes-append! lo prefix)
    (bytes-append! hi prefix)
    (if (not interval)
        (bv-key-append-ff9! hi)
        (let* ([desc (field s desc)] [coll (field s coll)]
               [first (if desc (field s high) (field s low))]
               [last (if desc (field s low) (field s high))]
               [strict-first (if desc (field s high-strict) (field s low-strict))]
               [strict-last (if desc (field s low-strict) (field s high-strict))])
          (cond
            [(has-value? first)
             (bv-key-encode-cell! lo first coll desc slab slab slab slab)
             (when strict-first (bv-key-append-ff9! lo))]
            [(not desc) (bytes-push! lo #x06)])
          (cond
            [(has-value? last)
             (bv-key-encode-cell! hi last coll desc slab slab slab slab)
             (when (not strict-last) (bv-key-append-ff9! hi))]
            [desc (bytes-push! hi #xf9)]
            [else (bv-key-append-ff9! hi)])))))

(define-fn (range-score [eq : i32] [ncols : i32] [unique : bool] [has-null-eq : bool] [low : bool] [high : bool]) -> i32
  (cond
    [(and unique (not has-null-eq) (= eq ncols)) 10000]
    [(or low high) (+ (+ (* 1000 eq) (if (and low high) 500 200))
                      (if (and (= eq 0) unique) 20 0))]
    [else (+ (* 1000 eq) (if unique 50 0))]))

;; A nonnegative target requests an index edge for MIN or MAX. It must be
;; fixed by the prefix or be the first varying column. Exclude NULLs even
;; when an aggregate has no explicit predicate on that column.
;; When `no-suffix` is true (the final column of a clustered WITHOUT ROWID PK),
;; there are no trailing bytes after the encoded column, so an inclusive scan
;; up to `hi = prefix || encode(last)` still includes `last` when `strict-last`
;; is set. Leave those strict upper-bound predicates uncovered so residual
;; filters reject the boundary key, and decline edge/skip plans that have no
;; residual evaluation.
(define-fn (sql-bounds-finish! [s : (Ref SqlBounds)] [preds : i32] [cols : i32]
                               [unique : bool] [no-suffix : bool] [skip : bool]
                               [target : i32] [max? : bool]
                               [lo : (Mut Bytes)] [hi : (Mut Bytes)] [info : (Mut SqlRangeInfo)]) -> bool
  (let* ([eq (field s equal)] [low (has-value? (field s low))] [high (has-value? (field s high))]
         [ranged (or low high)] [null-eq (field s has-null-eq)]
         [unexact-hi (and no-suffix ranged
                          (if (field s desc)
                              (and low (field s low-strict))
                              (and high (field s high-strict))))]
         [drop-mask (if unexact-hi
                        (if (field s desc) (field s low-strict-mask) (field s high-strict-mask))
                        0)]
         [mask (bitand (field s covered) (bitnot drop-mask))]
         [complete (and (not unexact-hi) (>= preds 0) (<= preds 64)
                        (= mask (if (= preds 64) #xffffffffffffffff (- (shl 1 (zext u64 preds)) 1))))]
         [edge (>= target 0)] [last (and edge (= target eq) (!= (field s desc) max?))])
    (when (or (<= cols 0) (> cols 16) (< eq 0) (> eq cols) (>= target cols))
      (return #f))
    (bytes-clear! lo)
    (bytes-clear! hi)
    (cond
      [(field s empty)
       (mut-set! info (SqlRangeInfo mask eq 0 #t #t #f #f null-eq))
       #t]
      [(if (or edge skip) (or (not complete) (> target eq)) (and (= eq 0) (not ranged))) #f]
      [else
       (bounds-encode! s lo hi (or ranged (= target eq)))
       (mut-set! info (SqlRangeInfo mask eq (range-score eq cols unique null-eq low high)
                                    (> (bytes-cmp lo hi) 0) complete ranged last null-eq))
       #t])))

;; Keep pointer-free estimates for the current best candidate. A negative
;; estimate means there is no plan yet. A runtime count of zero is still
;; a plan and requires the same SSI read tracking as a non-empty scan.
(define-struct SqlIndexCost #:layout c
  [rows : i64] [equal : i32] [score : i32]
  [covering : bool] [complete : bool] [unique : bool] [ranged : bool] [clustered : bool])

(define-struct SqlProbeCost #:layout c
  [rows : i64] [keys : i32] [cols : i32] [pk : bool] [unique : bool])

(define-struct SqlOrCost #:layout c
  [total : i64] [branch-rows : i64] [complete : bool])

;; An index-only scan can cover four fifths of a table before we prefer a
;; sequential scan. A secondary lookup with table reads gets one quarter.
(define-fn (selective? [rows : i64] [total : i64] [covering : bool]) -> bool
  (or (< total 64)
      (if covering
          (<= rows (- total (+ 1 (/ (- total 1) 5))))
          (<= rows (/ total 4)))))

;; The maximum signed row count doubled still fits in an unsigned word.
(define-fn (index-cost [v : (Ref SqlIndexCost)]) -> u64
  (let ([rows (zext u64 (field v rows))])
    (if (or (field v covering) (field v clustered)) rows (* rows 2))))

(define-fn (sql-index-better? [best : (Ref SqlIndexCost)] [v : (Ref SqlIndexCost)]
                               [total : i64] [wide : bool] [forced : bool]) -> bool
  (cond
    [(< (field v rows) 0) #f]
    [(and (not wide) (not forced) (not (field v clustered))
          (not (selective? (field v rows) total (field v covering)))) #f]
    [(< (field best rows) 0) #t]
    ;; An index enforcing every predicate can serve COUNT or OFFSET by rank.
    [(and wide (!= (field v complete) (field best complete))) (field v complete)]
    [(!= (index-cost v) (index-cost best)) (< (index-cost v) (index-cost best))]
    [(!= (or (field v covering) (field v clustered))
         (or (field best covering) (field best clustered)))
     (or (field v covering) (field v clustered))]
    [(!= (field v covering) (field best covering)) (field v covering)]
    [(!= (field v complete) (field best complete)) (field v complete)]
    [(!= (field v unique) (field best unique)) (field v unique)]
    [(!= (field v equal) (field best equal)) (> (field v equal) (field best equal))]
    [(!= (field v ranged) (field best ranged)) (field v ranged)]
    [else (> (field v score) (field best score))]))

(define-fn (sql-probe-better? [best : (Ref SqlProbeCost)] [v : (Ref SqlProbeCost)]
                               [total : i64] [forced : bool]) -> bool
  (cond
    [(or (< (field v rows) 0) (<= (field v keys) 0)) #f]
    [(and (not forced) (not (selective? (field v rows) total #f))) #f]
    [(< (field best rows) 0) #t]
    [(!= (field v rows) (field best rows)) (< (field v rows) (field best rows))]
    [(field v pk) (not (field best pk))]
    [(and (not (field best pk)) (!= (field v unique) (field best unique))) (field v unique)]
    [(and (not (field best pk)) (!= (field v cols) (field best cols)))
     (< (field v cols) (field best cols))]
    [else (< (field v keys) (field best keys))]))

(define-fn (sql-prefer-secondary? [pk : (Ref PkRange)] [rows : i64] [forced : bool]) -> bool
  (and (>= rows 0) (not (field pk is-point))
       (or forced (not (or (field pk has-lo) (field pk has-hi)))
           (< (seek-cost rows 0) (field pk est-rows)))))

;; OR branches can only use point, range, index and IN paths. The first
;; four non-empty scan codes also name these paths in the OR executor.
;; Reject a full-scan branch and use the ordinary scan for the whole OR.
(define-fn (sql-or-add-ex! [cost : (Mut SqlOrCost)] [pk : (Ref PkRange)] [total : i64]
                           [idx : i64] [covered : bool] [clustered : bool]
                           [in-est : i64] [in-pk : bool] [keys : i32] [terms : i32]) -> i32
  (var [mode : i32 SCAN_MODE_EMPTY])
  (var [best : i64 9223372036854775807])
  (var [rows : i64 (field pk est-rows)])
  (var [complete : bool (field pk all-covered)])
  (if (field pk is-point)
      (set! mode SCAN_MODE_PK_POINT)
      (begin
        (when (and (or (field pk has-lo) (field pk has-hi)) (selective? rows total #f))
          (set! mode SCAN_MODE_PK_RANGE)
          (set! best rows))
        (when (>= idx 0)
          (let ([v (if clustered idx (seek-cost idx 0))])
            (when (or (= mode SCAN_MODE_EMPTY) (< v best))
              (set! mode SCAN_MODE_SEC_IDX)
              (set! best v)
              (set! rows idx)
              (set! complete covered))))
        (when (>= in-est 0)
          (let* ([n (sext i64 keys)] [v (if in-pk (seek-cost n 0) (seek-cost in-est n))])
            (when (or (= mode SCAN_MODE_EMPTY) (< v best))
              (set! mode SCAN_MODE_IN_LIST)
              (set! rows in-est)
              (set! complete (= terms 1)))))))
  (let ([prev (field cost total)] [delta rows])
    (when (or (= mode SCAN_MODE_EMPTY) (< prev 0) (< delta 0) (> delta (- 9223372036854775807 prev)))
      (return SCAN_MODE_EMPTY))
    (set-field! cost branch-rows rows)
    (set-field! cost total (+! prev delta))
    (when (not complete) (set-field! cost complete #f))
    mode))

(define-fn (sql-or-add! [cost : (Mut SqlOrCost)] [pk : (Ref PkRange)] [total : i64]
                        [idx : i64] [covered : bool] [in-est : i64] [in-pk : bool]
                        [keys : i32] [terms : i32]) -> i32
  (sql-or-add-ex! cost pk total idx covered #f in-est in-pk keys terms))

(define-fn (sql-or-better? [cost : (Ref SqlOrCost)] [rows : i64] [best : i64]) -> bool
  (let ([n (field cost total)])
    (and (>= n 0) (or (< best 0) (< n best))
         (or (= n 0) (if (< rows 64) (< n rows) (selective? n rows #f))))))
