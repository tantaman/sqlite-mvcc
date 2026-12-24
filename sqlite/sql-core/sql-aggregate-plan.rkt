#lang bedrock

;; Specialize a group of aggregates over a common column or arithmetic
;; expression. General expressions and progress callbacks keep the ordinary
;; evaluator. The reduction remains private until its scan succeeds.
(require bedrock/std/vec "../runtime/aggregate-scan.rkt" "../common/bytes.rkt" "../runtime/funcs.rkt" "sql-aggregate.rkt"
         (only-in "sql-in.rkt" SqlNumbers sql-numbers-new sql-numbers-has? sql-numbers-has-int?)
         (only-in "../grammar/sql-lexer-safe.rkt" TOK_PLUS TOK_MINUS TOK_STAR TOK_SLASH TOK_PERCENT)
         "../runtime/volcano-expr.rkt" "../runtime/record-layout.rkt")
(provide SqlAggTerm SqlAggFilter sql-agg-filter-new sql-agg-filter-clear! sql-agg-filter-active?
         sql-agg-filter-range! sql-agg-filter-members! sql-agg-filter-mask sql-agg-match
         sql-agg-match-record sql-aggs-direct-safe?
         sql-aggs-class sql-prefix-column sql-aggs-reduction sql-reduction-index! sql-reduction-table!
         sql-reduction-finish!
         RangeAggPlan sql-range-agg-new sql-range-agg-slot sql-range-agg-match? sql-range-agg-open
         sql-range-agg-prepare!)

(define-struct SqlAggTerm #:layout c
  [column : i32] [token : i32] [first : bool] [tag : i32] [i : i64] [f : f64])

(define-fn (arithmetic-op [token : i32]) -> u8
  (cond [(= token TOK_PLUS) (BVOP_ADD)] [(= token TOK_MINUS) (BVOP_SUB)]
        [(= token TOK_STAR) (BVOP_MUL)] [(= token TOK_SLASH) (BVOP_DIV)]
        [(= token TOK_PERCENT) (BVOP_REM)] [else 0]))

;; A shared operation must preserve operand order, the input storage
;; class, and the sign bit of a floating-point zero.
(define-fn (same-input! [a : (Mut ScanAggregate)] [term : SqlAggTerm] [col : i32]) -> bool
  (let* ([ci (field term column)] [token (field term token)]
         [op (arithmetic-op token)] [tag (field term tag)])
    (when (or (< ci 0) (and (>= col 0) (!= ci col))) (return #f))
    (when (= token 0) (return (= (field a op) 0)))
    (when (or (= op 0) (and (!= tag 1) (!= tag 2))) (return #f))
    (if (>= col 0)
        (let ([prev (field a constant)])
          (and (= (field a op) op) (= (field a constant-first) (field term first))
               (= (field prev tag) tag)
               (if (= tag 1) (= (field prev ival) (field term i))
                   (= (f64->bits (field prev fval)) (f64->bits (field term f))))))
        (begin
          (set-field! a op op)
          (set-field! a constant-first (field term first))
          (set-field! a constant (if (= tag 1) (bv-cell-int (field term i))
                                     (bv-cell-real (field term f))))
          #t))))

(define-fn (reduce-kind! [a : (Mut ScanAggregate)] [spec : SqlAggSpec]) -> bool
  (let ([id (field spec id)] [binary (= (field spec coll) 0)])
    (cond [(= id (AGG_COUNT)) #t]
          [(or (= id (AGG_SUM)) (= id (AGG_TOTAL)) (= id (AGG_AVG)))
           (set-field! a sum-values #t) #t]
          [(and binary (= id (AGG_MIN))) (set-field! a min-values #t) #t]
          [(and binary (= id (AGG_MAX))) (set-field! a max-values #t) #t]
          [else #f])))

(define-fn (shared-column! [a : (Mut ScanAggregate)] [specs : (Ref (Slice SqlAggSpec len))]
                           [len : u64] [terms : (Ref (Slice SqlAggTerm n))]
                           [n : u64] [cols : i32]) -> i32
  (when (!= len n) (return -1))
  (loop ([i : u64 0] [col : i32 -1])
    (if (and (< i len) (< i n))
        (let* ([spec (slice-ref specs i)] [term (slice-ref terms i)] [ci (field term column)])
          (cond [(field spec distinct) -1]
                [(= (field spec id) (AGG_COUNT_STAR)) (recur (+ i 1) col)]
                [(or (>= ci cols) (not (same-input! a term col)) (not (reduce-kind! a spec))) -1]
                [else (recur (+ i 1) ci)]))
        col)))

(define-fn (sql-aggs-reduction [s : (Ref SqlAggregates)] [terms : (Ref (Slice SqlAggTerm n))]
                               [n : u64] [cols : i32]) -> ScanAggregate
  (let* ([a (scan-aggregate-new)]
         [col (with-view ([specs s -> specs] [groups s -> rows])
                (if (= (vec-len groups) 1)
                    (let-view ([(xs len) (vec-slice specs)])
                      (shared-column! a xs len terms n cols))
                    -1))])
    (set-field! a column col)
    a))

(define-fn (sql-reduction-table! [a : (Mut ScanAggregate)] [pk : i32] [default : bool]) -> bool
  (let ([col (field a column)])
    (when (or (< col 0) default) (return #f))
    (when (= col pk) (set-field! a column -2))
    #t))

;; The first lossless occurrence determines the position and the bits
;; needed to step over possibly descending prefix columns.
(define-fn (sql-reduction-index! [a : (Mut ScanAggregate)] [cols : (Ref (Slice i32 n))]
                                [desc : (Ref (Slice bool n))] [n : u64]
                                [pk : i32] [lossless : u32] [affinity : u8]) -> Unit
  (let ([col (field a column)])
    (set-field! a column -1)
    (when (and (>= col 0) (!= col pk))
      (loop ([i : u64 0] [mask : u32 0])
        (when (and (< i n) (< i 32))
          (let* ([bit : u32 (shl 1 (trunc u32 i))]
                 [dirs (if (slice-ref desc i) (bitor mask bit) mask)])
            (if (and (= (slice-ref cols i) col) (!= (bitand lossless bit) 0))
                (begin
                  (set-field! a column (trunc i32 i))
                  (set-field! a desc-mask dirs)
                  (set-field! a affinity affinity))
                (recur (+ i 1) dirs))))))))

(define-fn (sql-reduction-finish! [s : (Mut SqlAggregates)] [a : (Ref ScanAggregate)]
                                  [rows : i64]) -> bool
  (when (and (>= rows 0) (field a needs-table)) (return #f))
  (when (and (>= rows 0) (!= (field a column) -1)) (sql-aggs-import! s a rows))
  #t)

;; Classification is shared by execution and EXPLAIN. -1 requires the
;; grouped evaluator, 0 the ordinary stream, 1 a pure COUNT(*) probe,
;; and 2 a collection of MIN/MAX probes with optional COUNT(*).
(define-fn (sql-aggs-class [specs : (Ref (Slice SqlAggSpec n))] [n : u64]) -> i32
  (when (or (= n 0) (> n 32)) (return -1))
  (loop ([i : u64 0] [mode : i32 1])
    (if (< i n)
        (let* ([spec (slice-ref specs i)] [id (field spec id)])
          (cond [(field spec distinct) -1]
                [(or (= mode 0) (= id (AGG_COUNT_STAR))) (recur (+ i 1) mode)]
                [(or (= id (AGG_MIN)) (= id (AGG_MAX))) (recur (+ i 1) 2)]
                [else (recur (+ i 1) 0)]))
        mode)))

;; The composite skip scan can weight COUNT(*) and aggregates over
;; exactly one common leading column. -1 means no value is required,
;; while -2 declines the optimization.
(define-fn (sql-prefix-column [specs : (Ref (Slice SqlAggSpec n))]
                              [direct : (Ref (Slice i32 n))] [n : u64]) -> i32
  (when (or (= n 0) (> n 32)) (return -2))
  (loop ([i : u64 0] [target : i32 -1])
    (if (< i n)
        (let* ([spec (slice-ref specs i)] [id (field spec id)] [ci (slice-ref direct i)])
          (cond [(field spec distinct) -2]
                [(and (= id (AGG_COUNT_STAR)) (= ci -2)) (recur (+ i 1) target)]
                [(or (< ci 0) (and (>= target 0) (!= ci target))) -2]
                [(or (= id (AGG_COUNT)) (= id (AGG_SUM)) (= id (AGG_TOTAL))
                     (= id (AGG_AVG)) (= id (AGG_MIN)) (= id (AGG_MAX)))
                 (recur (+ i 1) ci)]
                [else -2]))
        target)))

;; Comparisons of a numeric column with constants can be decided from the
;; encoded record, before the remaining projected fields are decoded. The
;; filter is the conjunction of its tests, and covers every residual
;; predicate or none. TEXT, BLOB and missing fields that have a default stay
;; with the ordinary evaluator.
(define-struct SqlAggTest #:layout c
  [column : i32] [negated : bool]
  [null-fails : bool]                     ; NULL cannot stand for a default
  [listed : bool]                         ; members, instead of an interval
  [low-open : bool] [high-open : bool]
  [low : BvCell] [high : BvCell]          ; NULL leaves a side unbounded
  [first : i64] [last : i64]              ; the INTEGERs of the interval
  [members : SqlNumbers])

(define-struct SqlAggFilter #:layout c
  [tests : (Vec SqlAggTest)] [mask : u64]) ; the columns that the tests read

(define-fn (sql-agg-filter-new) -> SqlAggFilter
  (SqlAggFilter (vec-new #:types (SqlAggTest)) 0))

(define-fn (sql-agg-filter-clear! [f : (Mut SqlAggFilter)]) -> Unit
  (set-field! f mask 0)
  (with-view #:mut ([tests f -> tests]) (vec-clear! tests)))

(define-fn (sql-agg-filter-mask [f : (Ref SqlAggFilter)]) -> u64 #:inline always (field f mask))

(define-fn (add-test! [f : (Mut SqlAggFilter)] [t : SqlAggTest]) -> Unit
  (set-field! f mask (bitor (field f mask) (record-column-mask (field t column))))
  (with-view #:mut ([tests f -> tests]) (vec-push! tests t)))

(define-fn (sql-agg-filter-active? [f : (Ref SqlAggFilter)]) -> bool #:inline always
  (with-view ([tests f -> tests]) (> (vec-len tests) 0)))

;; Match the storage class of a REAL column where no precision is lost, so
;; that the usual comparison is between two doubles.
(define-fn (numeric-bound [affinity : u8] [tag : i32] [i : i64] [f : f64]) -> BvCell
  (cond [(= tag 1)
         (let ([real (i64->f64 i)])
           (if (and (= affinity 4) (= (bv-cmp-i64-f64-exact i real) 0))
               (bv-cell-real real)
               (bv-cell-int i)))]
        [(= tag 2) (bv-cell-real f)]
        [else (bv-cell-null)]))

(define-fn (filter-column? [column : i32] [affinity : u8]) -> bool
  (and (>= column 0) (< column 64) (bv-aff-is-num? affinity)))

;; The first INTEGER above a bound, or with `upper` the last one below it.
;; Clears `any` if there is none.
(define-fn (integer-bound [b : BvCell] [open : bool] [upper : bool] [any : (Mut bool)]) -> i64
  (let ([edge : i64 (if upper 9223372036854775807 -9223372036854775808)]
        [tag (field b tag)] [f (field b fval)])
    (when (= tag 5) (return edge))
    (when (and (!= tag 1) (not (and (f>= f -9223372036854775808.0) (f< f 9223372036854775808.0))))
      (unless (if upper (f>= f 0.0) (f< f 0.0)) (mut-set! any #f))
      (return edge))
    (let* ([i (if (= tag 1) (field b ival) (f64->i64 f))]
           [c (if (= tag 1) 0 (bv-cmp-i64-f64-exact i f))] ; a REAL may lie next to i
           [inside (if upper (< c 0) (> c 0))])
      (cond
        [(or inside (and (= c 0) (not open))) i]
        [upper (when (= i -9223372036854775808) (mut-set! any #f)) (- i 1)]
        [else (when (= i 9223372036854775807) (mut-set! any #f)) (+ i 1)]))))

;; Add column BETWEEN low AND high, where either side can be open or, with
;; a NULL tag, absent. Any other storage class declines the test.
(define-fn (sql-agg-filter-range! [out : (Mut SqlAggFilter)] [column : i32] [affinity : u8]
                                  [negated : bool] [default : bool]
                                  [low-open : bool] [lt : i32] [li : i64] [lf : f64]
                                  [high-open : bool] [ht : i32] [hi : i64] [hf : f64]) -> bool
  (let ([lo (numeric-bound affinity lt li lf)] [high (numeric-bound affinity ht hi hf)])
    (if (and (filter-column? column affinity)
             (= (= (field lo tag) 5) (= lt 5)) (= (= (field high tag) 5) (= ht 5)))
        (begin
          (var [any : bool #t])
          (let ([first (integer-bound lo low-open #f any)]
                [last (integer-bound high high-open #t any)])
            (add-test! out (SqlAggTest column negated (not default) #f low-open high-open lo high
                                       (if any first 1) (if any last 0) (sql-numbers-new))))
          #t)
        #f)))

;; Add column [NOT] IN members. NULL is not in an empty set, so there NOT IN
;; accepts it.
(define-fn (sql-agg-filter-members! [out : (Mut SqlAggFilter)] [column : i32] [affinity : u8]
                                    [negated : bool] [default : bool]
                                    [members : SqlNumbers]) -> bool
  (if (filter-column? column affinity)
      (let ([null-fails (not (or default (and negated (field members empty))))])
        (add-test! out (SqlAggTest column negated null-fails #t #f #f
                                   (bv-cell-null) (bv-cell-null) 0 0 members))
        #t)
      #f))

(define-fn (above? [v : BvCell] [low : BvCell] [open : bool]) -> bool #:inline always
  (or (= (field low tag) 5)
      (let ([c (bv-cmp-numbers v low)]) (or (> c 0) (and (= c 0) (not open))))))

(define-fn (below? [v : BvCell] [high : BvCell] [open : bool]) -> bool #:inline always
  (or (= (field high tag) 5)
      (let ([c (bv-cmp-numbers v high)]) (or (< c 0) (and (= c 0) (not open))))))

;; NOT IN never accepts a value once a member is NULL.
(define-fn (test-integer [t : (Ref SqlAggTest)] [v : i64]) -> bool #:inline always
  (let ([negated (field t negated)])
    (!= negated
        (if (field t listed)
            (with-view ([members t -> members])
              (or (and negated (field members has-null)) (sql-numbers-has-int? members v)))
            (and (<= (field t first) v) (<= v (field t last)))))))

(define-fn (test-real-slow [t : (Ref SqlAggTest)] [f : f64]) -> i32 #:inline never
  (let ([negated (field t negated)] [v (bv-cell-real f)])
    (when (= (field v tag) 5) (return (if (field t null-fails) -1 0)))
    (if (!= negated
            (if (field t listed)
                (with-view ([members t -> members])
                  (or (and negated (field members has-null)) (sql-numbers-has? members v)))
                (and (above? v (field t low) (field t low-open))
                     (below? v (field t high) (field t high-open)))))
        1 -1)))

;; Fast inline double comparison for non-listed REAL/unbounded intervals; falls
;; back to `test-real-slow` for IN lists or mixed INTEGER bounds.
(define-fn (test-real [t : (Ref SqlAggTest)] [f : f64]) -> i32 #:inline always
  (when (unlikely (not (f= f f))) (return (if (field t null-fails) -1 0)))
  (let ([ltag (field (field t low) tag)] [htag (field (field t high) tag)])
    (if (likely (and (not (field t listed))
                     (or (= ltag 2) (= ltag 5))
                     (or (= htag 2) (= htag 5))))
        (let ([ok-lo (or (= ltag 5)
                         (let ([lf (field (field t low) fval)])
                           (if (field t low-open) (f> f lf) (f>= f lf))))]
              [ok-hi (or (= htag 5)
                         (let ([hf (field (field t high) fval)])
                           (if (field t high-open) (f< f hf) (f<= f hf))))])
          (if (!= (field t negated) (and ok-lo ok-hi)) 1 -1))
        (test-real-slow t f))))

;; 1 matches, -1 rejects, and 0 asks the evaluator to decide. `columns` is
;; the layout of the record, and `pk` the column that stands for its rowid.
(define-fn (sql-agg-match [filter : (Ref SqlAggFilter)] [columns : (Ref (Slice RecordColumn width))]
                          [width : u64] [rowid : i64] [pk : i32]
                          [rec : (Ref (Slice u8 n))] [n : u64]) -> i32 #:inline always
  (with-view ([tests filter -> tests])
    (let-view ([(xs count) (vec-slice tests)])
      (loop ([i : u64 0] [found : i32 (if (= count 0) 0 1)])
        (if (< i count)
            (let-view ([t (slice-at xs i)])
              (let* ([ci (field t column)]
                     [c (if (< (zext u64 ci) width) (slice-ref columns (zext u64 ci))
                            (RecordColumn COLUMN_MISSING 0 0 0 0))]
                     [kind (field c kind)])
                (cond
                  [(= ci pk) (if (test-integer t rowid) (recur (+ i 1) found) -1)]
                  [(= kind COLUMN_INT)
                   (if (test-integer t (record-int rec n c)) (recur (+ i 1) found) -1)]
                  [(= kind COLUMN_REAL)
                   (let ([m (test-real t (record-real rec n c))])
                     (if (< m 0) -1 (recur (+ i 1) (if (= m 0) 0 found))))]
                  [(and (or (= kind COLUMN_NULL) (= kind COLUMN_MISSING)) (field t null-fails)) -1]
                  [(>= (record-boolean c) 0)
                   (if (test-integer t (record-boolean c)) (recur (+ i 1) found) -1)]
                  [else (recur (+ i 1) 0)])))
            found)))))

;; Match a record that has not been located yet, with the layouts of the
;; aggregates it is for. A test of a malformed column is left to the evaluator.
(define-fn (sql-agg-match-record [filter : (Ref SqlAggFilter)] [s : (Mut SqlAggregates)]
                                 [rowid : i64] [pk : i32]
                                 [rec : (Ref (Slice u8 n))] [n : u64]) -> i32
  (let* ([mask (bitand (field filter mask) (bitnot (record-column-mask pk)))]
         [base (with-view #:mut ([layouts s -> inputs layouts])
                 (let ([base (record-locate! layouts mask rec n)])
                   (if (= base NO_LAYOUT) (record-partial layouts) base)))])
    (with-view ([layouts s -> inputs layouts])
      (let ([width (field layouts width)])
        (with-view ([columns layouts -> columns])
          (let-view ([(all count) (vec-slice columns)])
            (if (> base count)
                0
                (let ([len (min width (- count base))])
                  (let-view ([cs (sub-slice all base len)])
                    (sql-agg-match filter cs len rowid pk rec n))))))))))

;; Direct scans only borrow pinned records while stepping built-ins.
;; An expression or user collation needs the ordinary evaluator.
(define-fn (sql-aggs-direct-safe? [specs : (Ref (Slice SqlAggSpec n))]
                                  [direct : (Ref (Slice i32 n))] [n : u64] [cols : i32]) -> bool
  (when (or (= n 0) (> n 32) (< cols 0) (> cols 64)) (return #f))
  (for-index ([i n])
    (let* ([spec (slice-ref specs i)] [dc (slice-ref direct i)]
           [ci (if (<= dc -3) (- -3 dc) dc)])
      (when (or (field spec distinct) (> (field spec coll) 2)
                (< (field spec id) (AGG_COUNT)) (> (field spec id) (AGG_GROUP_CONCAT))
                (= dc -1) (>= ci cols) (!= (= dc -2) (= (field spec id) (AGG_COUNT_STAR))))
        (return #f))))
  #t)

;; A prepared BETWEEN statement keeps only immutable catalog identifiers,
;; copied projections, and reusable accumulator/key scratch buffers.
;; slot == -2 denotes an integer primary-key range; slot >= 0 an index slot.
(define-struct RangeAggPlan #:layout c
  [generation : u64] [table : i32] [slot : i32] [cols : i32] [pk : i32]
  [bound : bool] [specs : (Vec SqlAggSpec)] [direct : (Vec i32)]
  [accs : SqlAggregates] [lo : Bytes] [hi : Bytes])

(define-fn (sql-range-agg-new [generation : u64] [table : i32] [slot : i32]
                              [cols : i32] [pk : i32] [specs : (Ref (Slice SqlAggSpec n))]
                              [direct : (Ref (Slice i32 n))] [n : u64]) -> RangeAggPlan
  (let* ([ok (and (or (>= slot 0) (and (= slot -2) (>= pk 0)))
                  (sql-aggs-direct-safe? specs direct n cols))]
         [len (if ok n 0)] [xs (vec-with-cap #:types (SqlAggSpec) len)]
         [ds (vec-with-cap #:types (i32) len)])
    (when ok
      (for-index ([i n])
        (let ([spec (slice-ref specs i)] [dc (slice-ref direct i)])
          (vec-push! xs (SqlAggSpec (field spec id) (if (>= dc 0) (field spec coll) 0) #f))
          (vec-push! ds dc))))
    (RangeAggPlan generation table (if ok slot -1) cols pk #f xs ds
                  (sql-aggs-begin 0) (bytes-empty) (bytes-empty))))

(define-fn (sql-range-agg-slot [p : (Ref RangeAggPlan)] [generation : u64] [table : i32]
                               [indexes : i32] [width : u64]) -> i32
  (let ([slot (field p slot)])
    (if (and (= (field p generation) generation) (= (field p table) table)
             (or (= slot -2) (and (>= slot 0) (< slot indexes)))
             (with-view ([specs p -> specs]) (= (vec-len specs) width)))
        slot -1)))

;; UDF registration can change the meaning of an aggregate or LENGTH
;; without changing the catalog generation.
(define-fn (sql-range-agg-match? [p : (Ref RangeAggPlan)] [i : u64]
                                 [id : u32] [custom-length : bool]) -> bool
  (with-view ([specs p -> specs] [direct p -> direct])
    (let-view ([(xs n) (vec-slice specs)] [(ds m) (vec-slice direct)])
      (and (< i n) (< i m) (= (field (slice-ref xs i) id) id)
           (not (and custom-length (<= (slice-ref ds i) -3)))))))

(define-fn (sql-range-agg-open [p : (Ref RangeAggPlan)]) -> SqlAggregates
  (let ([s (with-view ([specs p -> specs])
             (let-view ([(xs n) (vec-slice specs)]) (sql-aggs-new xs n)))])
    (sql-aggs-add-group! s 0)
    (with-view ([direct p -> direct])
      (let-view ([(ds n) (vec-slice direct)])
        ;; The constructor validated the projection and its table width.
        (ignore (sql-aggs-bind-direct! s ds n (field p cols) (field p pk)))))
    s))

;; Lazily initialize the cached SqlAggregates once, then reset in place.
;; Returns #t on first initialization so the caller binds table defaults once.
(define-fn (sql-range-agg-prepare! [p : (Mut RangeAggPlan)]) -> bool
  (if (not (field p bound))
      (begin
        (set-field! p accs (sql-range-agg-open p))
        (set-field! p bound #t)
        #t)
      (begin
        (with-view #:mut ([accs p -> accs]) (sql-aggs-reset! accs))
        #f)))
