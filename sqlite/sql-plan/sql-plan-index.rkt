#lang bedrock

;; Resolve primary and secondary constraints over borrowed syntax. Every
;; bound is copied into the planner's own key buffer before another scalar
;; expression can run.
(require bedrock/std/vec bedrock/std/optional-box
         "../common/bytes.rkt" "../sql-core/sql-range.rkt" "../sql-core/sql-index.rkt" "../sql-core/sql-table.rkt"
         "../sql-core/sql-key-buffer.rkt" "../sql-core/sql-stats.rkt" "sql-plan-predicate.rkt" "sql-plan-terms.rkt"
         (only-in "../sql-core/sql-tree.rkt" SqlExpr)
         (only-in "../sql-core/sql-plan-expr.rkt" PlanHoisted ScanTerm)
         (only-in "sql-plan-source.rkt" SourceOuterType)
         (only-in "../storage/mvcc.rkt" IdxSampleStats)
         (only-in "../sql-rows/sql-schema.rkt" sql-schema-covers?)
         (only-in "../sql-core/sql-plan-columns.rkt" SqlJoinLookup sql-join-candidate!)
         (only-in "../runtime/volcano-expr.rkt" BvCell bv-cell-null bv-cell-int)
         (only-in "../grammar/sql-parser-ast.rkt" EXPR_BIN EXPR_BETWEEN EXPR_IS_NULL COLL_RTRIM AFF_NONE
                  STRICT_INT STRICT_INTEGER SQLITE_INTEGER IDX_KIND_BTREE)
         (only-in "../grammar/sql-lexer-safe.rkt" TOK_EQ TOK_LT TOK_LE TOK_GT TOK_GE TOK_BETWEEN
                  TOK_PLUS TOK_MINUS))

(provide PrimaryRows TableRows sql-index-kinds! sql-index-primary!
         sql-index-interval! sql-usable-index?
         SqlIndexSearch SqlIndexChoice ReadIndexSample IndexRows
         sql-index-none sql-index-candidate! sql-index-choice! sql-index-join!)

(define-fn (comparison? [op : i32]) -> bool #:inline always
  (or (= op TOK_EQ) (= op TOK_GE) (= op TOK_GT) (= op TOK_LE) (= op TOK_LT)))

(define-effect (PrimaryRows [lo : i64] [hi : i64]) -> i64 #:call)
(define-effect (TableRows) -> i64 #:call)

(define-fn (sql-index-kinds! [terms : (Ref (Slice (OptionalBox SqlExpr) n))] [n : u64]
                             [out : (Mut SqlScanKinds)]) -> Unit
  (mut-set! out (SqlScanKinds #f #f #f))
  (for-index ([i n])
    (let-view ([slot (slice-at terms i)] [(xs count) (optional-box-view slot)])
      (when (> count 0)
        (let-view ([e (slice-at xs 0)])
          (sql-scan-term! out (field e kind) (field e op) (field e negated)))))))

(define-fn (primary? [p : (Ref SqlPredicates)] [tm : (Ref SqlTable)]
                     [col : (Ref (OptionalBox SqlExpr))]) -> bool
  (let-view ([(xs n) (optional-box-view col)] [label (field p label)])
    (and (> n 0) (let-view ([e (slice-at xs 0)]) (sql-primary-column? tm label e)))))

(define-fn (integer! [p : (Ref SqlPredicates)] [tm : (Ref SqlTable)]
                     [slot : (Ref (OptionalBox SqlExpr))] [out : (Mut i64)]) -> bool
  #:effects (PrimaryInteger)
  (let-view ([(xs n) (optional-box-view slot)])
    (and (> n 0) (let-view ([e (slice-at xs 0)]) (sql-integer-bound! p tm e out)))))

(define-fn (checked-sub-i64 [a : i64] [b : i64] [out : (Mut i64)]) -> bool
  (when (and (< b 0) (> a (+ 9223372036854775807 b))) (return #f))
  (when (and (> b 0) (< a (+ -9223372036854775808 b))) (return #f))
  (mut-set! out (- a b))
  #t)

(define-fn (flip-cmp [op : i32]) -> i32 #:inline always
  (cond [(= op TOK_LT) TOK_GT] [(= op TOK_LE) TOK_GE]
        [(= op TOK_GT) TOK_LT] [(= op TOK_GE) TOK_LE]
        [else op]))

;; Match affine integer expressions over PK/rowid:
;;   pk + K, K + pk -> k = K, neg = #f
;;   pk - K         -> k = -K, neg = #f
;;   K - pk         -> k = K, neg = #t
(define-fn (affine-pk! [p : (Ref SqlPredicates)] [tm : (Ref SqlTable)]
                       [slot : (Ref (OptionalBox SqlExpr))]
                       [out-k : (Mut i64)] [out-neg : (Mut bool)]) -> bool
  #:effects (PrimaryInteger)
  (let-view ([(xs n) (optional-box-view slot)])
    (if (= n 0) #f
        (let-view ([e (slice-at xs 0)])
          (if (!= (field e kind) EXPR_BIN) #f
              (let ([op (field e op)])
                (var [k : i64 0])
                (with-view ([a e -> a] [b e -> b])
                  (cond
                    [(= op TOK_PLUS)
                     (cond
                       [(and (primary? p tm a) (integer! p tm b k))
                        (mut-set! out-k k) (mut-set! out-neg #f) #t]
                       [(and (primary? p tm b) (integer! p tm a k))
                        (mut-set! out-k k) (mut-set! out-neg #f) #t]
                       [else #f])]
                    [(= op TOK_MINUS)
                     (cond
                       [(and (primary? p tm a) (integer! p tm b k) (!= k -9223372036854775808))
                        (mut-set! out-k (- 0 k)) (mut-set! out-neg #f) #t]
                       [(and (primary? p tm b) (integer! p tm a k))
                        (mut-set! out-k k) (mut-set! out-neg #t) #t]
                       [else #f])]
                    [else #f]))))))))

;; 1 = integer in (INT64_MIN, INT64_MAX), -1 = NULL leaf, 0 = unusable.
(define-fn (affine-pk-rhs! [p : (Ref SqlPredicates)] [tm : (Ref SqlTable)]
                           [slot : (Ref (OptionalBox SqlExpr))] [out : (Mut i64)]) -> i32
  #:effects (PrimaryInteger)
  (var [v : i64 0])
  (when (integer! p tm slot v)
    (return (if (and (> v -9223372036854775808) (< v 9223372036854775807))
                (begin (mut-set! out v) 1) 0)))
  (let-view ([(xs n) (optional-box-view slot)])
    (if (and (> n 0) (let-view ([e (slice-at xs 0)]) (sql-null-leaf? p e))) -1 0)))

;; Sound affine narrowing on PK/rowid. Never marks the term covered so
;; residual evaluation always verifies overflow and exact SQL semantics.
(define-fn (affine-pk-cmp! [pk : (Mut PkRange)] [op : i32] [k : i64] [neg : bool]
                           [rhs-rc : i32] [rhs : i64]) -> Unit
  (cond
    [(< rhs-rc 0) (set-field! pk empty-range #t)]
    [(> rhs-rc 0)
     (let ([eff (if neg (flip-cmp op) op)])
       (var [target : i64 0])
       (when (if neg (checked-sub-i64 k rhs target) (checked-sub-i64 rhs k target))
         (ignore (sql-pk-bound! pk eff #f target 0))))]))

;; Either operand of a comparison can supply a primary key. A BETWEEN
;; is covered only if both bounds are known integers.
(define-fn (primary-term! [pk : (Mut PkRange)] [p : (Ref SqlPredicates)] [tm : (Ref SqlTable)]
                          [e : (Ref SqlExpr)]) -> bool
  #:effects (PrimaryInteger)
  (var [lo : i64 0])
  (var [hi : i64 0])
  (let ([op (field e op)])
    (with-view ([a e -> a] [b e -> b] [c e -> c])
      (cond
        [(and (= (field e kind) EXPR_BIN) (comparison? op))
         (if (or (and (primary? p tm a) (integer! p tm b lo) (sql-pk-bound! pk op #f lo 0))
                 (and (primary? p tm b) (integer! p tm a lo) (sql-pk-bound! pk op #t lo 0)))
             #t
             (begin
               (var [k : i64 0] [neg : bool #f] [rhs : i64 0])
               (cond
                 [(affine-pk! p tm a k neg)
                  (let ([rr (affine-pk-rhs! p tm b rhs)])
                    (affine-pk-cmp! pk op k neg rr rhs))]
                 [(affine-pk! p tm b k neg)
                  (let ([rr (affine-pk-rhs! p tm a rhs)])
                    (affine-pk-cmp! pk (flip-cmp op) k neg rr rhs))])
               #f))]
        [(and (= (field e kind) EXPR_BETWEEN) (not (field e negated)))
         (if (and (primary? p tm a) (integer! p tm b lo) (integer! p tm c hi)
                  (sql-pk-bound! pk TOK_BETWEEN #f lo hi))
             #t
             (begin
               (var [k : i64 0] [neg : bool #f])
               (when (affine-pk! p tm a k neg)
                 (let ([r1 (affine-pk-rhs! p tm b lo)] [r2 (affine-pk-rhs! p tm c hi)])
                   (cond
                     [(or (< r1 0) (< r2 0)) (set-field! pk empty-range #t)]
                     [(and (> r1 0) (> r2 0))
                      (var [tlo : i64 0] [thi : i64 0])
                      (when (if neg
                                (and (checked-sub-i64 k hi tlo) (checked-sub-i64 k lo thi))
                                (and (checked-sub-i64 lo k tlo) (checked-sub-i64 hi k thi)))
                        (ignore (sql-pk-bound! pk TOK_BETWEEN #f tlo thi)))])))
               #f))]
        [else #f]))))

;; A negative row count requests an estimate. A join or an OR branch may
;; already have one. Callers that need no residual bitmap pass an empty slice.
(define-fn (sql-index-primary! [p : (Ref SqlPredicates)] [tm : (Ref SqlTable)]
                                [branch : (Ref (OptionalBox SqlExpr))] [preds : i32] [rows : i64] [check : bool]
                                [out : (Mut PkRange)] [covered : (Mut (Slice bool n))] [n : u64]) -> Unit
  #:effects (PredicateId PrimaryInteger PrimaryRows TableRows)
  (mut-set! out (sql-pk-new (or check (= preds 0))))
  (when (> preds 0)
    (let ([rc (handle (sql-visit-predicates p branch (zext u64 preds))
                [(ScanTerm id slot)
                 (let ([i (zext u64 id)]
                       [used (and check
                                  (let-view ([(xs m) (optional-box-view slot)])
                                    (and (> m 0)
                                         (let-view ([e (slice-at xs 0)]) (primary-term! out p tm e)))))])
                   (unless used (set-field! out all-covered #f))
                   (when (< i n) (slice-set! covered i used))
                   1)])])
      (unless (= rc 1) (set-field! out all-covered #f))))
  (when (sql-pk-finish! out (if (< rows 0) (perform TableRows) rows))
    (set-field! out est-rows (perform PrimaryRows (field out lo) (field out hi)))))

;; A BETWEEN with only one usable operand still narrows a scan, but its
;; predicate remains a row filter. Both values refer to the same slab and
;; survive its growth because their locations are offsets.
(define-fn (bind-values! [s : (Mut SqlBounds)] [p : (Ref SqlPredicates)] [tm : (Ref SqlTable)]
                          [e : (Ref SqlExpr)] [pred : i32] [key : (Ref SqlBoundColumn)]
                          [between : bool] [op : i32]) -> i32
  #:effects (PlanHoisted SourceOuterType BoundValue)
  (let* ([lo (bv-cell-null)] [coll (field key index-coll)]
         [a (with-view #:mut ([slab s -> slab]) (sql-bound-value! p tm e #f key slab lo))])
    (when (< a -1) (return -2))
    (when (or (not between) (< a 0))
      (when (= a 0) (return 0))
      (return (if (sql-bounds-merge! s (if between TOK_GE op) (not (field key lhs)) pred coll lo)
                  1 -1)))
    (let* ([hi (bv-cell-null)]
           [b (with-view #:mut ([slab s -> slab]) (sql-bound-value! p tm e #t key slab hi))]
           [full (and (> a 0) (> b 0))] [covered (if full pred -1)])
      (when (< b -1) (return -2))
      (when (and (> a 0) (not (sql-bounds-merge! s TOK_GE #f covered coll lo))) (return -1))
      (when (and (!= b 0) (not (sql-bounds-merge! s TOK_LE #f covered coll hi))) (return -1))
      (if full 1 0))))

(define-fn (strict-int-column? [tm : (Ref SqlTable)] [ci : i32]) -> bool
  (and (!= (field (field tm layout) is-strict) 0) (>= ci 0)
       (with-view ([cols tm -> cols])
         (vec-with-ref cols (zext u64 ci)
           (lambda (f)
             (let ([st (field f strict-type)])
               (or (= st STRICT_INT) (= st STRICT_INTEGER))))
           #f))))

;; 1 = usable i64, -1 = NULL, -2 = eval error, 0 = unusable.
(define-fn (affine-idx-int! [p : (Ref SqlPredicates)] [tm : (Ref SqlTable)]
                            [slot : (Ref (OptionalBox SqlExpr))]
                            [strict-range : bool] [out : (Mut i64)]) -> i32
  #:effects (PlanHoisted SourceOuterType BoundValue)
  (let-view ([(xs n) (optional-box-view slot)])
    (if (= n 0) 0
        (let-view ([e (slice-at xs 0)])
          (var [v : i64 0])
          (cond
            [(sql-integer-leaf! p e v)
             (if (or (not strict-range) (and (> v -9223372036854775808) (< v 9223372036854775807)))
                 (begin (mut-set! out v) 1) 0)]
            [(sql-null-leaf? p e) -1]
            [(not (sql-stable-bound? p tm e)) 0]
            [else
             (let* ([slab (bytes-empty)] [cell (bv-cell-null)]
                    [rc (sql-bound-scalar! p e AFF_NONE slab cell)])
               (cond
                 [(< rc -1) -2]
                 [(< rc 0) -1]
                 [(and (> rc 0) (= (field cell tag) SQLITE_INTEGER))
                  (let ([iv (field cell ival)])
                    (if (or (not strict-range) (and (> iv -9223372036854775808) (< iv 9223372036854775807)))
                        (begin (mut-set! out iv) 1) 0))]
                 [else 0]))])))))

;; 1 = matched affine expr over column (no COLLATE override), -2 = eval error, 0 = no match.
(define-fn (affine-col! [p : (Ref SqlPredicates)] [tm : (Ref SqlTable)]
                        [slot : (Ref (OptionalBox SqlExpr))] [column : i32] [coll : u8]
                        [out-k : (Mut i64)] [out-neg : (Mut bool)]) -> i32
  #:effects (PlanHoisted SourceOuterType BoundValue)
  (let-view ([(xs n) (optional-box-view slot)])
    (if (= n 0) 0
        (let-view ([e (slice-at xs 0)])
          (if (!= (field e kind) EXPR_BIN) 0
              (let ([op (field e op)] [key (SqlBoundColumn column coll #t #f 0)])
                (var [k : i64 0])
                (with-view ([a e -> a] [b e -> b])
                  (cond
                    [(= op TOK_PLUS)
                     (cond
                       [(sql-bound-column! p tm a #f key)
                        (let ([rc (affine-idx-int! p tm b #f k)])
                          (cond [(= rc 1) (mut-set! out-k k) (mut-set! out-neg #f) 1]
                                [(< rc -1) -2] [else 0]))]
                       [(sql-bound-column! p tm b #f key)
                        (let ([rc (affine-idx-int! p tm a #f k)])
                          (cond [(= rc 1) (mut-set! out-k k) (mut-set! out-neg #f) 1]
                                [(< rc -1) -2] [else 0]))]
                       [else 0])]
                    [(= op TOK_MINUS)
                     (cond
                       [(sql-bound-column! p tm a #f key)
                        (let ([rc (affine-idx-int! p tm b #f k)])
                          (cond [(and (= rc 1) (!= k -9223372036854775808))
                                 (mut-set! out-k (- 0 k)) (mut-set! out-neg #f) 1]
                                [(< rc -1) -2] [else 0]))]
                       [(sql-bound-column! p tm b #f key)
                        (let ([rc (affine-idx-int! p tm a #f k)])
                          (cond [(= rc 1) (mut-set! out-k k) (mut-set! out-neg #t) 1]
                                [(< rc -1) -2] [else 0]))]
                       [else 0])]
                    [else 0]))))))))

;; Sound affine rewrite on STRICT INT/INTEGER indexed columns.
;; Always merges with pred = -1 and returns 0 (or -1 on empty, -2 on error)
;; so residual verification always runs.
(define-fn (affine-bind-term! [s : (Mut SqlBounds)] [p : (Ref SqlPredicates)] [tm : (Ref SqlTable)]
                              [e : (Ref SqlExpr)] [column : i32] [coll : u8]
                              [between : bool] [op : i32]) -> i32
  #:effects (PlanHoisted SourceOuterType BoundValue)
  (var [k : i64 0] [neg : bool #f])
  (with-view ([a e -> a] [b e -> b] [c e -> c])
    (if between
        (let ([m (affine-col! p tm a column coll k neg)])
          (if (<= m 0) m
              (begin
                (var [lo : i64 0] [hi : i64 0])
                (let ([r1 (affine-idx-int! p tm b #t lo)])
                  (if (< r1 -1) -2
                      (let ([r2 (affine-idx-int! p tm c #t hi)])
                        (cond
                          [(< r2 -1) -2]
                          [(or (< r1 0) (< r2 0)) (set-field! s empty #t) -1]
                          [(and (> r1 0) (> r2 0))
                           (var [tlo : i64 0] [thi : i64 0])
                           (if (and (if neg
                                        (and (checked-sub-i64 k hi tlo) (checked-sub-i64 k lo thi))
                                        (and (checked-sub-i64 lo k tlo) (checked-sub-i64 hi k thi)))
                                    (not (and (sql-bounds-merge! s TOK_GE #f -1 coll (bv-cell-int tlo))
                                              (sql-bounds-merge! s TOK_LE #f -1 coll (bv-cell-int thi)))))
                               -1 0)]
                          [else 0])))))))
        (let ([m1 (affine-col! p tm a column coll k neg)])
          (if (< m1 0) m1
              (let ([dir (if (= m1 1) 1
                             (let ([m2 (affine-col! p tm b column coll k neg)])
                               (if (< m2 0) m2 (if (= m2 1) 2 0))))])
                (if (<= dir 0) dir
                    (begin
                      (var [rhs : i64 0])
                      (let ([rr (if (= dir 1)
                                    (affine-idx-int! p tm b #t rhs)
                                    (affine-idx-int! p tm a #t rhs))])
                        (cond
                          [(< rr -1) -2]
                          [(< rr 0) (set-field! s empty #t) -1]
                          [(> rr 0)
                           (let* ([base (if (= dir 1) op (flip-cmp op))]
                                  [eff (if neg (flip-cmp base) base)])
                             (var [target : i64 0])
                             (if (and (if neg (checked-sub-i64 k rhs target) (checked-sub-i64 rhs k target))
                                      (not (sql-bounds-merge! s eff #f -1 coll (bv-cell-int target))))
                                 -1 0))]
                          [else 0]))))))))))

;; Return 1 for a covered term, 0 for a residual, -1 for an empty
;; interval or -2 if the statement failed while evaluating a bound.
(define-fn (bind-term! [s : (Mut SqlBounds)] [p : (Ref SqlPredicates)] [tm : (Ref SqlTable)]
                        [e : (Ref SqlExpr)] [pred : i32] [column : i32]
                        [coll : u8] [allow : bool]) -> i32
  #:effects (PlanHoisted SourceOuterType BoundValue)
  (let ([between (and (= (field e kind) EXPR_BETWEEN) (not (field e negated)))]
        [is-null (and (= (field e kind) EXPR_IS_NULL) (not (field e negated)))]
        [key (SqlBoundColumn column coll #t #f 0)])
    (when is-null
      (unless (and allow (with-view ([a e -> a]) (sql-bound-column! p tm a allow key))) (return 0))
      (return (if (sql-bounds-eq-null! s pred) 1 -1)))
    (unless (or between (and (= (field e kind) EXPR_BIN) (comparison? (field e op))))
      (return 0))
    (unless (with-view ([a e -> a]) (sql-bound-column! p tm a allow key))
      (when between
        (return (if (and allow (strict-int-column? tm column))
                    (affine-bind-term! s p tm e column coll #t (field e op))
                    0)))
      (set-field! key lhs #f)
      (unless (with-view ([b e -> b]) (sql-bound-column! p tm b allow key))
        (return (if (and allow (strict-int-column? tm column))
                    (affine-bind-term! s p tm e column coll #f (field e op))
                    0))))
    (bind-values! s p tm e pred key between (field e op))))

(define-fn (bind-terms! [s : (Mut SqlBounds)] [p : (Ref SqlPredicates)] [tm : (Ref SqlTable)]
                         [branch : (Ref (OptionalBox SqlExpr))] [n : u64]
                         [column : i32] [coll : u8] [skip : bool] [allow : bool]) -> i32
  #:effects (PredicateId PlanHoisted SourceOuterType BoundValue)
  (let ([status
         (handle (sql-visit-predicates p branch n)
           [(ScanTerm pred slot)
            (let ([rc (let-view ([(xs m) (optional-box-view slot)])
                        (if (= m 0) 0
                            (let-view ([e (slice-at xs 0)]) (bind-term! s p tm e pred column coll allow))))])
              (cond [(< rc 0) (if (= rc -1) 2 -1)]
                    [(and skip (= rc 0)) 0]
                    [else 1]))])])
    (if (= status 2) 1 status)))

;; A skip scan binds only the second column after a distinct prefix.
;; MIN/MAX edges and skip scans have no residual evaluation.
(define-fn (sql-index-interval! [p : (Ref SqlPredicates)] [tm : (Ref SqlTable)]
                                [branch : (Ref (OptionalBox SqlExpr))] [im : (Ref SqlIndex)]
                                [preds : i32] [skip : bool]
                                [target : i32] [want-max : bool] [lo : (Mut Bytes)]
                                [hi : (Mut Bytes)] [info : (Mut SqlRangeInfo)]) -> i32
  #:effects (PredicateId PlanHoisted SourceOuterType BoundValue)
  (let ([width (field im ncols)] [allow (and (not skip) (< target 0))])
    (when (or (< preds 0) (<= width 0) (> width 16) (and skip (< width 2))) (return 0))
    (let ([s (sql-bounds-new)] [n (if skip 2 (zext u64 width))])
      (let ([status
             (loop ([k : u64 (if skip 1 0)])
               (if (and (< k n) (< k 16))
                   (let ([ci (array-ref (field im col-idxs) k)] [coll (array-ref (field im colls) k)])
                     (if (or (< ci 0) (> coll COLL_RTRIM))
                         1
                         (let ([rc (bind-terms! s p tm branch (zext u64 preds) ci coll skip allow)])
                           (if (and (> rc 0) (sql-bounds-column! s coll (array-ref (field im desc) k)))
                               (recur (+! k 1)) rc))))
                   1))])
        (when (<= status 0) (return status))
        (let ([no-suffix (and (field im is-clustered-pk)
                              (= (field s equal) (- width (if skip 2 1))))])
          (if (sql-bounds-finish! s preds (if skip 1 width) (field im is-unique)
                                  no-suffix skip target want-max lo hi info) 1 0))))))

;; Plans retain a catalog slot and their encoded bounds. No reference to
;; the current entry or its statistics survives the catalog traversal.
(define-struct SqlIndexSearch #:layout c
  [preds : i32] [rows : i64] [mask : u64]
  [wide : bool] [forced : bool] [projected : bool] [skip-est : bool])

(define-struct SqlIndexChoice #:layout c
  [slot : i32] [empty : bool] [cost : SqlIndexCost])

(define-effect (ReadIndexSample [im : (Ref SqlIndex)] [out : (Mut IdxSampleStats)]) -> bool #:call)
(define-effect (IndexRows [id : i32] [lo : (Ref Bytes)] [hi : (Ref Bytes)]) -> i64 #:call)

(define-fn (sql-usable-index? [tm : (Ref SqlTable)] [im : (Ref SqlIndex)]) -> bool
  (and (= (field im index-kind) IDX_KIND_BTREE)
       (>= (field im engine-idx-id) 0) (> (field im ncols) 0) (<= (field im ncols) 16)
       (with-view ([owner im -> tbl-lower] [name tm -> lower-name]) (bytes-eq owner name))))

;; An exact range count of zero is still a plan. Only an interval
;; contradicted by the predicates can be discarded without an SSI read.
(define-fn (estimate [im : (Ref SqlIndex)] [q : (Ref SqlIndexSearch)] [info : (Ref SqlRangeInfo)]
                     [lo : (Ref Bytes)] [hi : (Ref Bytes)]) -> i64
  #:effects (ReadIndexSample IndexRows)
  (when (or (field info empty) (field q skip-est)) (return 0))
  (let ([eq (field info equal)])
    (when (and (not (field info ranged)) (> eq 0) (field info complete) (not (field info has-null-eq)))
      (when (and (field im is-unique) (= eq (field im ncols))) (return 1))
      (let ([stats (IdxSampleStats #f 0 0 0 0)])
        (when (perform ReadIndexSample im stats)
          (let ([rows (sql-stats-estimate stats (field q rows) 1 eq)])
            (when (> rows 0) (return rows)))))))
  (perform IndexRows (field im engine-idx-id) lo hi))

;; Every residual filter contributes its columns to the projection.
;; The mask can distinguish at most 64 conjuncts.
(define-fn (covering? [p : (Ref SqlPredicates)] [tm : (Ref SqlTable)] [im : (Ref SqlIndex)]
                      [q : (Ref SqlIndexSearch)] [info : (Ref SqlRangeInfo)]) -> bool
  #:effects (PredicateId PlanHoisted)
  (unless (field q projected) (return #f))
  (var [mask : u64 (field q mask)])
  (unless (field info complete)
    (let ([n (zext u64 (field q preds))])
      (when (> n 64) (return #f))
      (for-index ([i n])
        (when (and (!= mask #xffffffffffffffff) (= (bitand (field info covered) (shl 1 i)) 0))
          (set! mask (bitor mask (sql-predicate-mask p tm (perform PredicateId (trunc i32 i)))))))))
  (sql-schema-covers? tm im mask))

(define-fn (sql-index-candidate! [p : (Ref SqlPredicates)] [tm : (Ref SqlTable)]
                                  [branch : (Ref (OptionalBox SqlExpr))] [im : (Ref SqlIndex)] [slot : i32]
                                  [q : (Ref SqlIndexSearch)] [lo : (Mut Bytes)] [hi : (Mut Bytes)]
                                  [out : (Mut SqlIndexChoice)]) -> i32
  #:effects (PredicateId PlanHoisted SourceOuterType BoundValue ReadIndexSample IndexRows)
  (unless (sql-usable-index? tm im) (return 0))
  (let* ([info (SqlRangeInfo 0 0 0 #f #f #f #f #f)]
         [rc (sql-index-interval! p tm branch im (field q preds) #f -1 #f lo hi info)])
    (when (<= rc 0) (return rc))
    ;; A contradiction ends the whole search. An empty encoded key
    ;; interval is specific to this index and competes on cost as usual.
    (let* ([stop (and (field info empty) (bytes-is-empty lo) (bytes-is-empty hi))]
           [rows (estimate im q info lo hi)]
           [cover (and (not stop) (covering? p tm im q info))]
           [cost (SqlIndexCost rows (field info equal) (field info score) cover
                               (field info complete) (field im is-unique) (field info ranged)
                               (field im is-clustered-pk))])
      (mut-set! out (SqlIndexChoice slot (field info empty) cost))
      (if stop 2 1))))

(define-fn (consider! [p : (Ref SqlPredicates)] [tm : (Ref SqlTable)]
                      [branch : (Ref (OptionalBox SqlExpr))] [im : (Ref SqlIndex)] [slot : i32]
                      [q : (Ref SqlIndexSearch)] [lo : (Mut Bytes)] [hi : (Mut Bytes)]
                      [out : (Mut SqlIndexChoice)] [low : (Mut SqlIndexKey)]
                      [high : (Mut SqlIndexKey)]) -> i32
  #:effects (PredicateId PlanHoisted SourceOuterType BoundValue ReadIndexSample IndexRows)
  (let* ([candidate (sql-index-none)] [rc (sql-index-candidate! p tm branch im slot q lo hi candidate)])
    (when (<= rc 0) (return rc))
    (unless (or (= rc 2) (with-view ([best out -> cost] [cost candidate -> cost])
                          (sql-index-better? best cost (field q rows) (field q wide) (field q forced))))
      (return 0))
    (unless (and (index-key-copy-span! low lo 0 (bytes-len lo))
                 (index-key-copy-span! high hi 0 (bytes-len hi))) (return -2))
    (mut-set! out candidate)
    (if (= rc 2) 1 0)))

(define-fn (sql-index-none) -> SqlIndexChoice #:inline always
  (SqlIndexChoice -1 #f (SqlIndexCost -1 0 0 #f #f #f #f #f)))

(define-fn (sql-index-choice! [p : (Ref SqlPredicates)] [indexes : (Ref SqlIndexes)] [tm : (Ref SqlTable)]
                               [branch : (Ref (OptionalBox SqlExpr))]
                               [q : (Ref SqlIndexSearch)] [name : (Ref (Slice u8 n))] [n : u64]
                               [out : (Mut SqlIndexChoice)] [low : (Mut SqlIndexKey)]
                               [high : (Mut SqlIndexKey)]) -> bool
  #:effects (PredicateId PlanHoisted SourceOuterType BoundValue ReadIndexSample IndexRows)
  (mut-set! out (sql-index-none))
  (when (<= (field q preds) 0) (return #t))
  (let* ([forced (field q forced)] [wanted (if forced (sql-index-find indexes name n) -1)]
         [lo (bytes-empty)] [hi (bytes-empty)])
    (var [rc : i32 0])
    (with-view ([items indexes -> entries])
      (let-view ([(refs count) (vec-slice items)])
        (for-index ([i (if forced 1 count)])
          (let ([k (if forced (zext u64 wanted) i)])
            (when (and (= rc 0) (< k count) (<= k #x7fffffff))
              (let-view ([entry (slice-at refs k)] [im (shared-deref entry)])
                (set! rc (consider! p tm branch im (trunc i32 k) q lo hi out low high))))))))
    (when (< rc 0)
      (index-key-release! low)
      (index-key-release! high)
      (mut-set! out (sql-index-none)))
    (>= rc 0)))

(define-fn (fanout [im : (Ref SqlIndex)]) -> f64
  #:effects (ReadIndexSample)
  (when (and (field im is-unique) (= (field im ncols) 1)) (return 1.0))
  (let ([stats (IdxSampleStats #f 0 0 0 0)])
    (if (perform ReadIndexSample im stats) (sql-stats-fanout stats) 10.0)))

;; Even when a key cannot serve the lookup, its fanout can inform join
;; ordering. Binding the actual operator needs only compatible keys.
(define-fn (sql-index-join! [indexes : (Ref SqlIndexes)] [tm : (Ref SqlTable)]
                             [forced : bool] [name : (Ref (Slice u8 n))] [n : u64]
                             [cost : bool] [choice : (Mut SqlJoinLookup)]) -> i32
  #:effects (ReadIndexSample)
  (when (and (not cost) (not (field choice sound))) (return -1))
  (let ([wanted (if forced (sql-index-find indexes name n) -1)])
    (var [chosen : i32 -1])
    (with-view ([items indexes -> entries])
      (let-view ([(refs count) (vec-slice items)])
        (for-index ([i (if forced 1 count)])
          (let ([k (if forced (zext u64 wanted) i)])
            (when (and (< k count) (<= k #x7fffffff))
              (let-view ([entry (slice-at refs k)] [im (shared-deref entry)])
                (let ([coll (array-ref (field im colls) 0)])
                  (when (and (sql-usable-index? tm im)
                             (= (array-ref (field im col-idxs) 0) (field choice column))
                             (or cost (= coll (field choice coll)))
                             (sql-join-candidate! choice (fanout im) (field im ncols) coll
                                                  (field im is-unique)))
                    (set! chosen (trunc i32 k))))))))))
    chosen))
