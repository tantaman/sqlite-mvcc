#lang bedrock

;; Specialize a group of aggregates over a common column or arithmetic
;; expression. General expressions and progress callbacks keep the ordinary
;; evaluator. The reduction remains private until its scan succeeds.
(require bedrock/std/vec "../runtime/aggregate-scan.rkt" "../common/bytes.rkt" "../runtime/funcs.rkt" "sql-aggregate.rkt"
         (only-in "../grammar/sql-lexer-safe.rkt" TOK_PLUS TOK_MINUS TOK_STAR TOK_SLASH TOK_PERCENT)
         "../runtime/volcano-expr.rkt")
(provide SqlAggTerm SqlAggFilter sql-agg-filter! sql-agg-match sql-aggs-direct-safe?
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

;; Homogeneous numeric BETWEEN predicates can be evaluated before the
;; remaining projected fields are decoded. Leave mixed storage classes
;; and missing fields to the ordinary comparison and default rules.
(define-struct SqlAggFilter #:layout c
  [column : i32] [tag : i32] [low : i64] [high : i64] [low-real : f64] [high-real : f64])

(define-fn (numeric-bound [affinity : u8] [tag : i32] [i : i64] [f : f64]) -> BvCell
  (cond [(= tag 1)
         (let ([real (i64->f64 i)])
           (if (and (= affinity 4) (= (bv-cmp-i64-f64-exact i real) 0))
               (bv-cell-real real)
               (bv-cell-int i)))]
        [(= tag 2) (bv-cell-real f)]
        [else (bv-cell-null)]))

(define-fn (sql-agg-filter! [out : (Mut SqlAggFilter)] [column : i32] [affinity : u8]
                            [lt : i32] [li : i64] [lf : f64] [ht : i32] [hi : i64] [hf : f64]) -> Unit
  (set-field! out tag 0)
  (when (and (>= column 0) (< column 64) (bv-aff-is-num? affinity))
    (let* ([lo (numeric-bound affinity lt li lf)] [high (numeric-bound affinity ht hi hf)]
           [tag (field lo tag)])
      (when (and (= tag (field high tag)) (or (= tag 1) (= tag 2)))
        (mut-set! out (SqlAggFilter column tag (field lo ival) (field high ival)
                                    (field lo fval) (field high fval)))))))

;; 1 matches, -1 rejects, and 0 asks the evaluator to decide.
(define-fn (sql-agg-match [filter : (Ref SqlAggFilter)] [rowid : i64] [pk : i32]
                          [rec : (Ref (Slice u8 n))] [n : u64]) -> i32
  (let ([ci (field filter column)] [tag (field filter tag)])
    (when (or (= tag 0) (< ci 0)) (return 0))
    (let* ([scratch (bytes-empty)]
           [v (if (= ci pk) (bv-cell-int rowid)
                  (bv-decode-table-column! rec n 0 (zext u64 ci) scratch))])
      (cond [(!= (field v tag) tag) 0]
            [(= tag 1) (if (and (>= (field v ival) (field filter low))
                                 (<= (field v ival) (field filter high))) 1 -1)]
            [(= tag 2) (if (and (f>= (field v fval) (field filter low-real))
                                 (f<= (field v fval) (field filter high-real))) 1 -1)]
            [else 0]))))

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
