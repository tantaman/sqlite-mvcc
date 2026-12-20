#lang bedrock

;; Each group owns one accumulator per expression, in expression order.
;; Input slices may name pinned table records or temporary expression
;; values. Only the chosen extreme, concatenation and DISTINCT keys survive
;; a step. The same arithmetic is used for grouped and counted scans.
(require (only-in "../common/sql-cell.rkt" val-num-of)
         (only-in "sql-results.rkt" SqlResultCell SqlResultRow sql-null-cell)
         bedrock/std/vec "../common/aggregate.rkt" "../runtime/aggregate-scan.rkt" "../common/bytes.rkt"
         "../common/decimal.rkt" "../ext/ext-format.rkt" "../runtime/funcs.rkt" "sql-buffer.rkt"
         "../runtime/sql-rows.rkt" "../runtime/sql-sets.rkt" "../common/sql-text.rkt" "../format/value.rkt" "../runtime/volcano-expr.rkt")

(provide CUSTOM SqlAggSpec SqlAggResult SqlAggregates sql-aggs-new sql-aggs-add-group!
         sql-aggs-begin sql-aggs-spec! sql-aggs-custom? sql-aggs-numeric?
         sql-aggs-representative sql-aggs-step! sql-aggs-reset! sql-aggs-take!
         sql-aggs-import! sql-aggs-bind-format! sql-aggs-formats!
         sql-aggs-bind-direct! sql-aggs-default! sql-aggs-record!
         sql-aggs-bind-index! sql-aggs-key! sql-aggs-product-record!
         sql-aggs-count sql-agg-cell sql-aggs-row! sql-aggs-count-row! SqlFinalize
         sql-aggs-weighted! sql-agg-frame! null-result real-result save-value!)

(define-const CUSTOM : u32 9)

(define-struct SqlAggSpec #:layout c [id : u32] [coll : u8] [distinct : bool])

;; The byte vector moves out when the result is consumed. TEXT and BLOB
;; retain a trailing NUL outside the logical length, including empty values.
(define-struct SqlAggResult #:layout c
  [tag : i32] [subtype : u8] [i : i64] [f : f64] [data : Bytes])

(define-struct Accumulator #:layout c
  [spec : SqlAggSpec] [count : i64] [sum : SqlSum]
  [result : SqlAggResult] [set-index : u64])

;; Resolve direct input expressions once. A missing physical field can
;; use an ALTER default, while an explicit NULL always remains NULL.
(define-struct AggSource #:layout c
  [column : i32] [length : bool] [fallback : SqlAggResult])
(define-struct AggInputs #:layout c
  [cols : i32] [pk : i32] [mask : u64] [sources : (Vec AggSource)]
  [cells : (Vec BvCell)] [index : BvIdxMeta] [scratch : Bytes])

(define-struct SqlAggregates #:layout c
  [specs : (Vec SqlAggSpec)] [rows : (Vec u64)] [accs : (Vec Accumulator)]
  [sets : (Vec SqlRowSet)] [formats : (Vec u32)] [inputs : AggInputs])

(define-fn (null-result) -> SqlAggResult
  (SqlAggResult 5 0 0 0.0 (bytes-empty)))

;; Allocate a key set only for a DISTINCT expression. The vector owns
;; all such sets regardless of the number or layout of groups.
(define-fn (acc-new [spec : SqlAggSpec] [sets : (Mut (Vec SqlRowSet))]) -> Accumulator
  (let ([idx (vec-len sets)])
    (when (field spec distinct) (vec-push! sets (sql-rowset-one (field spec coll) 0)))
    (Accumulator spec 0 (sum-new) (null-result) idx)))

(define-fn (sql-aggs-begin [hint : u64]) -> SqlAggregates
  (let ([n (min hint 64)])
    (SqlAggregates (vec-with-cap #:types (SqlAggSpec) n)
                   (vec-new #:types (u64)) (vec-with-cap #:types (Accumulator) n)
                   (vec-new #:types (SqlRowSet)) (vec-new #:types (u32))
                   (AggInputs 0 -1 0 (vec-new #:types (AggSource))
                              (vec-new #:types (BvCell)) (bv-idx-meta-empty) (bytes-empty)))))

;; Grouping can have an arbitrary number of expressions. Build the
;; descriptor vector as SQL resolves each one, then freeze its width.
(define-fn (sql-aggs-spec! [s : (Mut SqlAggregates)] [spec : SqlAggSpec]) -> bool
  (when (!= (vec-len (field s rows)) 0) (return #f))
  (vec-push! (field s specs) spec)
  #t)

(define-fn (sql-aggs-new [specs : (Ref (Slice SqlAggSpec n))] [n : u64]) -> SqlAggregates
  (let ([s (sql-aggs-begin n)])
    (for-index ([i n]) (vec-push! (field s specs) (slice-ref specs i)))
    s))

(define-fn (agg-spec [s : (Ref SqlAggregates)] [col : u64]) -> SqlAggSpec
  (use-view [(xs n) (vec-slice (field s specs))])
  (if (< col n) (slice-ref xs col) (SqlAggSpec 0 0 #f)))

(define-fn (sql-aggs-custom? [s : (Ref SqlAggregates)] [col : u64]) -> bool
  (= (field (agg-spec s col) id) CUSTOM))

;; A DISTINCT expression compares the formatted text. Only ordinary
;; numeric reductions may consume a rounded number in its place.
(define-fn (sql-aggs-numeric? [s : (Ref SqlAggregates)] [col : u64]) -> bool
  (let* ([spec (agg-spec s col)] [id (field spec id)])
    (and (not (field spec distinct))
         (or (= id (AGG_SUM)) (= id (AGG_AVG)) (= id (AGG_TOTAL))))))

(define-fn (sql-aggs-add-group! [s : (Mut SqlAggregates)] [row : u64]) -> Unit
  (vec-push! (field s rows) row)
  (use-view [(xs n) (vec-slice (field s specs))])
  (for-index ([i n])
    (vec-push! (field s accs) (acc-new (slice-ref xs i) (field s sets)))))

(define-fn (sql-aggs-representative [s : (Ref SqlAggregates)] [group : u64]) -> u64
  (use-view [(xs n) (vec-slice (field s rows))])
  (if (< group n) (slice-ref xs group) #xffffffffffffffff))

;; Each allocated group contributed exactly width cells to the vector.
;; Reject an invalid column even when it would index the next group.
(define-fn (acc-slot [s : (Ref SqlAggregates)] [group : u64] [col : u64]) -> u64
  #:inline always
  (let ([width (vec-len (field s specs))])
    (if (and (< group (vec-len (field s rows))) (< col width))
        (+ (* group width) col)
        #xffffffffffffffff)))

(define-fn (sql-aggs-count [s : (Ref SqlAggregates)]) -> i64
  (use-view [(xs n) (vec-slice (field s accs))])
  (if (> n 0) (let-view ([a (slice-at xs 0)]) (field a count)) 0))

;; A failed counted scan starts again on the ordinary path.
(define-fn (sql-aggs-reset! [s : (Mut SqlAggregates)]) -> Unit
  (vec-truncate! (field s sets) 0)
  (use-view [(xs n) (vec-mut-slice (field s accs))])
  (for-index ([i n])
    (let-view #:mut ([a (slice-at xs i)])
      (let ([spec (field a spec)]) (mut-set! a (acc-new spec (field s sets)))))))

(define-fn (first-input? [sets : (Mut (Vec SqlRowSet))] [idx : u64]
                         [tag : i32] [i : i64] [f : f64]
                         [data : (Ref (Slice u8 n))] [n : u64]) -> bool
  #:effects (SqlCollate)
  (let-view ([(xs len) (vec-mut-slice sets)])
    (and (< idx len)
         (let-view #:mut ([set (slice-at xs idx)])
           (sql-rowset-key! set tag i f data n)
           (= (sql-rowset-finish! set #t) -1)))))

;; Numeric TEXT can contribute an exact integer. Even an ASCII integer
;; in a BLOB promotes SUM to REAL.
(define-fn (sql-agg-int! [tag : i32] [i : i64] [data : (Ref (Slice u8 n))] [n : u64]
                         [out : (Mut i64)]) -> bool #:inline always
  (cond [(= tag 1) (mut-set! out i) #t]
        [(= tag 3) (!= 0 (decimal-strict-int! data n out))]
        [else #f]))

(define-fn (step-sum! [sum : (Mut SqlSum)] [mult : i64]
                      [tag : i32] [i : i64] [f : f64]
                      [data : (Ref (Slice u8 n))] [n : u64]) -> Unit
  (var [iv : i64 0])
  (if (sql-agg-int! tag i data n iv)
      (if (= mult 1) (sum-add-int! sum iv) (sum-repeat-int! sum iv mult))
      (let ([r (if (= tag 2) f (decimal-parse-real data n))])
        (if (= mult 1) (sum-add-real! sum r) (sum-repeat-real! sum r mult)))))

(define-fn (cmp-prev [prev : (Ref SqlAggResult)] [coll : u8]
                     [tag : i32] [subtype : u8] [i : i64] [f : f64]
                     [data : (Ref (Slice u8 n))] [n : u64]) -> i32
  #:effects (SqlCollate)
  (let* ([pt (field prev tag)] [ca (sql-sort-class tag)] [cb (sql-sort-class pt)])
    (cond
      [(< ca cb) -1] [(> ca cb) 1]
      [(= ca 1) (sql-cmp-numbers tag i f pt (field prev i) (field prev f))]
      [(and (= tag 3) (= pt 3) (= subtype 69) (= (field prev subtype) 69)
            (let ([ta (shr (zext u64 i) 32)] [tb (shr (zext u64 (field prev i)) 32)])
              (and (!= ta 0) (= ta tb))))
       (let ([oa (bitand (zext u64 i) #xFFFFFFFF)]
             [ob (bitand (zext u64 (field prev i)) #xFFFFFFFF)])
         (cond [(< oa ob) -1] [(> oa ob) 1] [else 0]))]
      [else
       (with-view ([old prev -> data])
         (if (and (= tag 3) (> coll 2))
             (let ([cur (bytes-from-slice data n)])
               (perform SqlCollate cur 0 n old 0 (bytes-len old) coll))
             (let-view ([(xs len) (bytes-slice old)])
               (slice-cmp-collated data n 0 n xs len 0 len (if (= tag 3) coll 0)))))])))

(define-fn (save-value! [out : (Mut SqlAggResult)] [tag : i32] [subtype : u8]
                        [i : i64] [f : f64] [data : (Ref (Slice u8 n))] [n : u64]) -> Unit
  (set-field! out tag tag)
  (set-field! out subtype subtype)
  (set-field! out i i)
  (set-field! out f f)
  (if (or (= tag 3) (= tag 4))
      (begin
        (bytes-clear! (field out data))
        (sql-append-text! (field out data) data n))
      (set-field! out data (bytes-empty))))

;; DISTINCT custom functions see one NULL, whereas built-ins skip NULLs.
;; A separator tag of 0 means the argument was omitted. An explicit NULL
;; separator appends nothing.
(define-fn (acc-step! [a : (Mut Accumulator)] [sets : (Mut (Vec SqlRowSet))] [mult : i64]
                      [tag : i32] [subtype : u8] [i : i64] [f : f64]
                      [data : (Ref (Slice u8 n))] [n : u64]
                      [st : i32] [si : i64] [sf : f64]
                      [sep : (Ref (Slice u8 m))] [m : u64]) -> bool
  #:effects (SqlCollate)
  (let* ([spec (field a spec)] [id (field spec id)] [count (field a count)])
    (when (<= mult 0) (return #f))
    (when (= id (AGG_COUNT_STAR))
      (set-field! a count (+ count mult))
      (return #t))
    (when (and (= tag 5) (!= id CUSTOM) (!= id (AGG_ARRAY_AGG))) (return #f))
    (when (and (field spec distinct) (not (first-input? sets (field a set-index) tag i f data n))) (return #f))
    (let ([times : i64 (if (field spec distinct) 1 mult)])
      (cond
        [(= id (AGG_COUNT)) (set-field! a count (+ count times))]
        [(or (= id (AGG_SUM)) (= id (AGG_TOTAL)) (= id (AGG_AVG)))
         (set-field! a count (+ count times))
         (step-sum! (field a sum) times tag i f data n)]
        [(or (= id (AGG_MIN)) (= id (AGG_MAX)))
         (when (or (= (field (field a result) tag) 5)
                   (let ([c (cmp-prev (field a result) (field spec coll) tag subtype i f data n)])
                     (if (= id (AGG_MIN)) (< c 0) (> c 0))))
           (save-value! (field a result) tag subtype i f data n))]
        [(= id (AGG_GROUP_CONCAT))
         (set-field! (field a result) tag 3)
         (use-view #:mut [buf a -> result data])
         (when (> count 0)
           (if (= st 0)
               (bytes-push! buf 44)
               (sql-append-value! buf #f st si sf sep m)))
         (sql-append-value! buf #f tag i f data n)
         (set-field! a count (+ count 1))]
        [(= id (AGG_ARRAY_AGG))
         (use-view #:mut [buf a -> result data])
         (when (= count 0)
           (set-field! (field a result) tag 4)
           (set-field! (field a result) subtype 65)
           (bytes-push! buf 1)
           (bytes-push! buf 0)
           (bytes-push-be-u32! buf 0))
         (bytes-push! buf (trunc u8 (zext u32 tag)))
         (bytes-push! buf subtype)
         (cond
           [(= tag 1) (bytes-push-be-u64! buf (zext u64 i))]
           [(= tag 2) (bytes-push-be-u64! buf (f64->bits f))]
           [(= tag 3)
            (when (= subtype 69) (bytes-push-be-u64! buf (zext u64 i)))
            (bytes-push-be-u32! buf (trunc u32 n))
            (when (> n 0) (bytes-append-slice! buf data n))]
           [(= tag 4)
            (bytes-push-be-u32! buf (trunc u32 n))
            (when (> n 0) (bytes-append-slice! buf data n))]
           [else (void)])
         (set-field! a count (+ count 1))]))
    #t))

(define-fn (sql-aggs-step! [s : (Mut SqlAggregates)] [group : u64] [col : u64] [mult : i64]
                           [tag : i32] [subtype : u8] [i : i64] [f : f64]
                           [data : (Ref (Slice u8 n))] [n : u64]
                           [st : i32] [si : i64] [sf : f64]
                           [sep : (Ref (Slice u8 m))] [m : u64]) -> bool
  #:effects (SqlCollate)
  (let ([slot (acc-slot s group col)])
    (with-view #:mut ([accs s -> accs] [sets s -> sets])
      (let-view ([(xs len) (vec-mut-slice accs)])
        (and (< slot len)
             (let-view #:mut ([a (slice-at xs slot)])
               (acc-step! a sets mult tag subtype i f data n st si sf sep m)))))))

(define-fn (read-extreme! [out : (Mut SqlAggResult)] [x : (Ref ScanExtreme)]) -> Unit
  (let* ([v (field x value)] [off (field v off)] [len (field v len)])
    (when (!= (field v tag) 0)
      (with-view ([slab x -> slab])
        (let-view ([(xs n) (bytes-slice slab)])
          (when (and (<= off n) (<= len (- n off)))
            (let-view ([b (sub-slice xs off len)])
              (save-value! out (field v tag) (field v subtype) (field v ival) (field v fval) b len))))))))

;; Import one successful table or covering-index traversal. Multiple
;; aggregates on the same column share one compensated sum and row count.
(define-fn (sql-aggs-import! [s : (Mut SqlAggregates)] [scan : (Ref ScanAggregate)]
                             [rows : i64]) -> Unit
  (use-view [(xs n) (vec-mut-slice (field s accs))])
  (for-index ([i n])
    (let-view #:mut ([a (slice-at xs i)])
      (let ([id (field (field a spec) id)])
        (set-field! a count (if (= id (AGG_COUNT_STAR)) rows (field scan count)))
        (cond
          [(= id (AGG_MIN)) (read-extreme! (field a result) (field scan minimum))]
          [(= id (AGG_MAX)) (read-extreme! (field a result) (field scan maximum))]
          [else (set-field! a sum (field scan sum))])))))

;; A product with a materialized CTE can reuse the same sequence of
;; printf conversions for every left row. Keep only the parsed codes.
(define-fn (format-aggregate? [s : (Ref SqlAggregates)]) -> bool
  (and (= (vec-len (field s accs)) 1)
       (sql-aggs-numeric? s 0)))

(define-fn (sql-aggs-bind-format! [s : (Mut SqlAggregates)]
                                  [fmt : (Ref (Slice u8 n))] [n : u64] [repeat : u64]) -> bool
  (let ([code (ext-printf-code fmt n)])
    (when (or (= code 0) (= repeat 0) (not (format-aggregate? s))) (return #f))
    (for-index ([_i repeat]) (vec-push! (field s formats) code))
    #t))

;; Interrupt every 64 joined rows, even if a row starts with a numeric
;; conversion and resumes with the expression evaluator part way through.
(define-fn (add-formats! [a : (Mut Accumulator)] [codes : (Ref (Slice u32 n))]
                         [n : u64] [x : f64] [steps : u64]) -> u64
  #:effects (SqlAggInterrupt)
  (loop ([start : u64 0])
    (when (>= start n) (return n))
    (let* ([phase (bitand (+ steps start) 63)] [left (- n start)]
           [chunk (if (< left (- 64 phase)) left (- 64 phase))])
      (when (and (= phase 0) (perform SqlAggInterrupt)) (return #xffffffffffffffff))
      (let ([done (let-view ([part (sub-slice codes start chunk)])
                    (with-view #:mut ([sum a -> sum]) (ext-printf-sum! part chunk x sum)))])
        (set-field! a count (+ (field a count) (zext i64 done)))
        (if (< done chunk) (+ start done) (recur (+ start done)))))))

(define-fn (sql-aggs-formats! [s : (Mut SqlAggregates)] [x : f64] [steps : u64]) -> u64
  #:effects (SqlAggInterrupt)
  (with-view #:mut ([accs s -> accs] [formats s -> formats])
    (let-view ([(xs len) (vec-mut-slice accs)] [(codes n) (vec-slice formats)])
      (if (= len 1)
          (let-view #:mut ([a (slice-at xs 0)]) (add-formats! a codes n x steps))
          0))))

(define-fn (real-result [v : f64]) -> SqlAggResult
  (if (f= v v) (SqlAggResult 2 0 0 v (bytes-empty)) (null-result)))

;; A tag of 0 reports integer overflow. AVG and TOTAL still have a
;; compensated floating-point total when SUM would overflow.
(define-fn (acc-take! [a : (Mut Accumulator)]) -> SqlAggResult
  (let ([id (field (field a spec) id)] [count (field a count)] [sum (field a sum)])
    (cond
      [(or (= id (AGG_COUNT)) (= id (AGG_COUNT_STAR))) (SqlAggResult 1 0 count 0.0 (bytes-empty))]
      [(= id (AGG_TOTAL)) (real-result (sum-total sum))]
      [(= id (AGG_AVG)) (if (= count 0) (null-result) (real-result (f/ (sum-total sum) (i64->f64 count))))]
      [(= id (AGG_SUM))
       (cond [(= count 0) (null-result)]
             [(field sum is-float) (real-result (sum-total sum))]
             [(field sum overflow) (SqlAggResult 0 0 0 0.0 (bytes-empty))]
             [else (SqlAggResult 1 0 (field sum isum) 0.0 (bytes-empty))])]
      [(= id (AGG_ARRAY_AGG))
       (if (= count 0)
           (null-result)
           (let ([res (replace-field! a result (null-result))])
             (let ([sz (bytes-len (field res data))])
               (with-view #:mut ([buf res -> data])
                 (when (>= sz 6)
                   (let-view #:mut ([(s n) (bytes-mut-slice buf)])
                     (when (>= n 6)
                       (store-be! u32 s 2 (trunc u32 (zext u64 count))))))
                 (bytes-push! buf 0)
                 (bytes-truncate! buf sz)))
             res))]
      [else (replace-field! a result (null-result))])))

(define-fn (sql-aggs-take! [s : (Mut SqlAggregates)] [group : u64] [col : u64]
                           [out : (Mut SqlAggResult)]) -> bool
  (let ([slot (acc-slot s group col)])
    (with-view #:mut ([accs s -> accs])
      (let-view ([(xs len) (vec-mut-slice accs)])
        (and (< slot len)
             (let-view #:mut ([a (slice-at xs slot)])
               (mut-set! out (acc-take! a))
               #t))))))

;; A result owns its bytes, including any extra trailing zero. Converting
;; the populated vector to a fixed span transfers the allocation unchanged.
(define-fn (sql-agg-cell [v : SqlAggResult]) -> SqlResultCell
  (let* ([data (replace-field! v data (bytes-empty))]
         [buf (replace-field! data data (vec-new #:types (u8)))])
    (SqlResultCell (field v tag) #f (field v subtype) #f (val-num-of (field v tag) (field v i) (field v f))
                   (vec-into-boxed-slice buf))))

;; Invoke the registered SQL callback or report a SUM overflow at its
;; position in expression order. Later callbacks must still run after an
;; error, while the evaluator keeps the first error.
(define-effect (SqlFinalize [index : u64] [custom? : bool] [out : (Mut SqlResultCell)]) -> Unit #:call)

(define-fn (finish-cell! [a : (Mut Accumulator)] [idx : u64] [out : (Mut SqlResultCell)]) -> Unit
  #:effects (SqlFinalize)
  (let ([value (acc-take! a)] [custom? (= (field (field a spec) id) CUSTOM)])
    (if (or custom? (= (field value tag) 0))
        (begin (mut-set! out (sql-null-cell)) (perform SqlFinalize idx custom? out))
        (mut-set! out (sql-agg-cell value)))))

(define-fn (sql-aggs-row! [s : (Mut SqlAggregates)] [group : u64] [row : (Mut SqlResultRow)]) -> bool
  #:effects (SqlFinalize)
  (let ([width (with-view ([specs s -> specs]) (vec-len specs))])
    (when (>= group (with-view ([rows s -> rows]) (vec-len rows))) (return #f))
    (with-view #:mut ([accs s -> accs] [values row -> values])
      (let-view ([(xs len) (vec-mut-slice accs)] [(out n) (boxed-slice-mut-view values)])
        (and (= n width) (or (= n 0) (< group (/ len n)))
             (begin
               (for-index ([i n])
                 (let ([pos (+ (* group n) i)])
                   (when (< pos len)
                     (let-view #:mut ([a (slice-at xs pos)] [cell (slice-at out i)])
                       (finish-cell! a i cell)))))
               #t))))))

(define-fn (sql-aggs-count-row! [row : (Mut SqlResultRow)] [count : i64]) -> Unit
  (with-view #:mut ([values row -> values])
    (let-view ([(xs n) (boxed-slice-mut-view values)])
      (for-index ([i n])
        (let-view #:mut ([v (slice-at xs i)])
          (mut-set! v (sql-agg-cell (SqlAggResult 1 0 count 0.0 (bytes-empty)))))))))

;; Replay a window frame in input order. SQLite retains REAL promotion
;; until the partition ends. A FOLLOWING bound can skip values before
;; the first frame, so include them when deciding how to start SUM.
(define-fn (promotes? [v : (Ref SqlAggResult)]) -> bool
  (var [iv : i64 0])
  (and (!= (field v tag) 5)
       (with-view ([data v -> data])
         (let-view ([(s n) (bytes-slice data)])
           (not (sql-agg-int! (field v tag) (field v i) s n iv))))))

(define-fn (frame-step! [a : (Mut Accumulator)] [sets : (Mut (Vec SqlRowSet))]
                        [v : (Ref SqlAggResult)] [sep : (Ref SqlAggResult)]) -> Unit
  #:effects (SqlCollate)
  (with-view ([data v -> data] [delim sep -> data])
    (let-view ([(s n) (bytes-slice data)] [(d m) (bytes-slice delim)])
      (ignore (acc-step! a sets 1 (field v tag) (field v subtype) (field v i) (field v f) s n
                         (field sep tag) (field sep i) (field sep f) d m)))))

(define-fn (sql-agg-frame! [spec : SqlAggSpec] [args : (Ref (Slice SqlAggResult n))] [n : u64]
                           [width : u64] [lo : u64] [hi : u64]
                           [real : (Mut bool)] [seen : (Mut u64)]) -> SqlAggResult
  #:effects (SqlCollate)
  (when (= (field spec id) (AGG_COUNT_STAR))
    (return (SqlAggResult 1 0 (zext i64 (- hi lo)) 0.0 (bytes-empty))))
  (let* ([sets (vec-new #:types (SqlRowSet))] [a (acc-new spec sets)]
         [no-sep (SqlAggResult 0 0 0 0.0 (bytes-empty))]
         [sum? (= (field spec id) (AGG_SUM))])
    (when (and sum? (> width 0) (not (deref real)))
      (loop ([j : u64 (deref seen)])
        (when (and (< j lo) (not (deref real)))
          (let ([pos (* j width)])
            (when (< pos n)
              (let-view ([v (slice-at args pos)])
                (mut-set! real (promotes? v)))))
          (recur (+! j 1))))
      (mut-set! seen (max (deref seen) hi)))
    (when (and sum? (deref real))
      (with-view #:mut ([sum a -> sum]) (set-field! sum is-float #t)))
    (when (> width 0)
      (loop ([j : u64 lo])
        (when (< j hi)
          (let ([pos (* j width)])
            (when (< pos n)
              (let-view ([v (slice-at args pos)])
                (if (and (> width 1) (< (+ pos 1) n))
                    (let-view ([sep (slice-at args (+ pos 1))]) (frame-step! a sets v sep))
                    (frame-step! a sets v no-sep)))))
          (recur (+! j 1)))))
    (when sum? (mut-set! real (field (field a sum) is-float)))
    (acc-take! a)))

;; A counted skip scan contributes the same leading-column value to
;; every aggregate, with a separate COUNT(*) for NULL groups.
(define-fn (sql-aggs-weighted! [s : (Mut SqlAggregates)] [v : (Ref SqlAggResult)]
                               [count : i64]) -> Unit
  #:effects (SqlCollate)
  (with-view ([buf v -> data])
    (let-view ([(data n) (bytes-slice buf)])
      (with-view #:mut ([accs s -> accs] [sets s -> sets])
        (let-view ([(xs len) (vec-mut-slice accs)])
          (for-index ([i len])
            (let-view #:mut ([a (slice-at xs i)])
              (ignore (acc-step! a sets count (field v tag) (field v subtype) (field v i)
                                 (field v f) data n 0 0 0.0 data n)))))))))

;; The binder uses -2 for COUNT(*), -3-column for LENGTH(column) and
;; -1 for a general SQL expression. Reject a partially supported row
;; before visiting any accumulators.
(define-fn (sql-aggs-bind-direct! [s : (Mut SqlAggregates)]
                                  [direct : (Ref (Slice i32 n))] [n : u64]
                                  [cols : i32] [pk : i32]) -> bool
  (when (or (< cols 0) (> cols 64) (= n 0)
            (with-view ([rows s -> rows] [accs s -> accs])
              (or (!= (vec-len rows) 1) (!= n (vec-len accs)))))
    (return #f))
  (let* ([ncols (zext u64 cols)]
         [buf (vec-with-cap #:types (BvCell) ncols)])
    (for-index ([j ncols]) (vec-push! buf (bv-cell-null)))
    (let ([plan (AggInputs cols pk 0 (vec-with-cap #:types (AggSource) n)
                           buf (bv-idx-meta-empty) (bytes-empty))])
      (for-index ([i n])
        (let* ([dc (slice-ref direct i)] [length (<= dc -3)]
               [ci (if length (- -3 dc) dc)])
          (when (or (= ci -1) (>= ci cols)) (return #f))
          (when (>= ci 0)
            (let ([col (zext u64 ci)])
              (when (>= col 64) (return #f))
              (set-field! plan mask (bitor (field plan mask) (shl 1 col)))))
          (with-view #:mut ([sources plan -> sources])
            (vec-push! sources (AggSource ci length (null-result))))))
      (set-field! s inputs plan)
      #t)))

(define-fn (sql-aggs-default! [s : (Mut SqlAggregates)] [column : i32]
                              [tag : i32] [subtype : u8] [i : i64] [f : f64]
                              [data : (Ref (Slice u8 n))] [n : u64]) -> Unit
  (with-view #:mut ([sources s -> inputs sources])
    (let-view ([(xs len) (vec-mut-slice sources)])
      (for-index ([a len])
        (let-view #:mut ([src (slice-at xs a)])
          (when (= (field src column) column)
            (with-view #:mut ([v src -> fallback])
              (save-value! v tag subtype i f data n))))))))

(define-fn (input-length [tag : i32] [i : i64] [f : f64]
                         [data : (Ref (Slice u8 n))] [n : u64]) -> i64
  (sext i64
    (cond [(= tag 3) (slice-utf8-count data n 0 n)]
          [(= tag 4) n]
          [else
           (let ([buf (array-repeat (trunc u8 0) 64)])
             (let-view #:mut ([text (array-slice buf)])
               (if (= tag 1) (decimal-format-int! i text 64)
                   (decimal-format-real! f text 64 #t))))])))

(define-fn (source-step! [a : (Mut Accumulator)] [sets : (Mut (Vec SqlRowSet))] [length : bool]
                         [tag : i32] [subtype : u8] [i : i64] [f : f64]
                         [data : (Ref (Slice u8 n))] [n : u64]) -> Unit
  #:effects (SqlCollate)
  (if (and length (!= tag 5))
      (ignore (acc-step! a sets 1 1 0 (input-length tag i f data n) 0.0 data n 0 0 0.0 data n))
      (ignore (acc-step! a sets 1 tag subtype i f data n 0 0 0.0 data n))))

(define-fn (source-value! [a : (Mut Accumulator)] [sets : (Mut (Vec SqlRowSet))]
                          [length : bool] [v : (Ref SqlAggResult)]) -> Unit
  #:effects (SqlCollate)
  (with-view ([buf v -> data])
    (let-view ([(p len) (bytes-slice buf)])
      (source-step! a sets length (field v tag) (field v subtype) (field v i) (field v f) p len))))

(define-fn (record-input! [a : (Mut Accumulator)] [sets : (Mut (Vec SqlRowSet))]
                          [src : (Ref AggSource)] [cells : (Ref (Slice BvCell cols))]
                          [cols : u64] [end : u64] [pk : i32]
                          [rec : (Ref (Slice u8 n))] [n : u64]) -> bool
  #:effects (SqlCollate)
  (let* ([ci (field src column)] [col (zext u64 ci)] [length (field src length)])
    (if (or (= ci -2) (and (>= col end) (!= ci pk)))
        (with-view ([v src -> fallback])
          (source-value! a sets length v)
          #t)
        (and (< col cols)
             (let* ([v (slice-ref cells col)] [off (field v off)] [len (field v len)])
               (and (<= off n) (<= len (- n off))
                    (let-view ([p (sub-slice rec off len)])
                      (source-step! a sets length (field v tag) (field v subtype) (field v ival) (field v fval) p len)
                      #t)))))))

(define-fn (step-inputs! [sources : (Ref (Vec AggSource))] [accs : (Mut (Vec Accumulator))]
                         [sets : (Mut (Vec SqlRowSet))] [values : (Ref (Slice BvCell cols))]
                         [cols : u64] [end : u64] [pk : i32]
                         [rec : (Ref (Slice u8 n))] [n : u64]) -> bool
  #:effects (SqlCollate)
  (let-view ([(srcs count) (vec-slice sources)] [(xs len) (vec-mut-slice accs)])
    (and (> count 0) (= count len)
         (loop ([i : u64 0])
           (if (and (< i count) (< i len))
               (and (let-view ([src (slice-at srcs i)])
                      (let-view #:mut ([a (slice-at xs i)])
                        (record-input! a sets src values cols end pk rec n)))
                    (recur (+ i 1)))
               #t)))))

;; Decode the union of requested columns once, and borrow TEXT/BLOB data
;; through the entire step. Only retained extrema and concatenations copy.
(define-fn (sql-aggs-record! [s : (Mut SqlAggregates)] [rowid : i64]
                             [rec : (Ref (Slice u8 n))] [n : u64]) -> bool
  #:effects (SqlCollate)
  (let* ([scratch (bytes-empty)]
         [meta (RecordInfo -1 -1 0 0 0)]
         [cols (zext u64 (field (field s inputs) cols))] [pk (field (field s inputs) pk)]
         [mask (field (field s inputs) mask)])
    (when (> cols 64) (return #f))
    (let ([end (let-view ([(all cap) (vec-mut-slice (field (field s inputs) cells))])
                 (if (< cap cols) #xffffffffffffffff
                     (let-view #:mut ([dst (sub-slice all 0 cols)])
                       (bv-decode-record! rec n rowid pk mask 0 #f scratch dst cols meta))))])
      (when (> end cols) (return #f))
      (use-view [sources s -> inputs sources] [cells s -> inputs cells])
      (use-view [(all cap) (vec-slice cells)])
      (when (< cap cols) (return #f))
      (let-view ([values (sub-slice all 0 cols)])
        (step-inputs! sources (field s accs) (field s sets) values cols end pk rec n)))))

;; A product decodes its left row once. The right side holds only columns
;; requested by the projection and can share one value across many inputs.
(define-fn (product-right! [a : (Mut Accumulator)] [sets : (Mut (Vec SqlRowSet))]
                           [length : bool] [col : u64] [slots : (Ref (Slice u64 k))] [k : u64]
                           [right : (Ref (Slice SqlAggResult width))] [width : u64]) -> bool
  #:effects (SqlCollate)
  (when (>= col k) (return #f))
  (let ([slot (slice-ref slots col)])
    (when (>= slot width) (return #f))
    (let-view ([v (slice-at right slot)]) (source-value! a sets length v))
    #t))

(define-fn (product-row! [sources : (Ref (Vec AggSource))] [accs : (Mut (Vec Accumulator))]
                         [sets : (Mut (Vec SqlRowSet))] [cells : (Ref (Slice BvCell cols))]
                         [cols : u64] [end : u64] [pk : i32]
                         [rec : (Ref (Slice u8 n))] [n : u64]
                         [slots : (Ref (Slice u64 k))] [k : u64]
                         [right : (Ref (Slice SqlAggResult width))] [width : u64]) -> bool
  #:effects (SqlCollate)
  (let-view ([(srcs count) (vec-slice sources)] [(xs len) (vec-mut-slice accs)])
    (and (> count 0) (= count len)
         (loop ([i : u64 0])
           (if (and (< i count) (< i len))
               (and (let-view ([src (slice-at srcs i)])
                      (let-view #:mut ([a (slice-at xs i)])
                        (let ([col (zext u64 (field src column))])
                          (if (or (= (field src column) -2) (< col cols))
                              (record-input! a sets src cells cols end pk rec n)
                              (product-right! a sets (field src length) col slots k right width)))))
                    (recur (+ i 1)))
               #t)))))

(define-fn (sql-aggs-product-record! [s : (Mut SqlAggregates)] [rowid : i64]
                                     [rec : (Ref (Slice u8 n))] [n : u64] [cols : u64]
                                     [slots : (Ref (Slice u64 k))] [k : u64]
                                     [right : (Ref (Slice SqlAggResult len))] [len : u64]
                                     [width : u64] [rows : u64] [steps : u64]) -> i32
  #:effects (SqlAggInterrupt SqlCollate)
  (when (> cols 64) (return -11))
  (let* ([pk (field (field s inputs) pk)]
         [scratch (bytes-empty)] [meta (RecordInfo -1 -1 0 0 0)]
         [end (let-view ([(all cap) (vec-mut-slice (field (field s inputs) cells))])
                (if (< cap cols) #xffffffffffffffff
                    (let-view #:mut ([dst (sub-slice all 0 cols)])
                      (bv-decode-record! rec n rowid pk #xffffffffffffffff 0 #f scratch dst cols meta))))])
    (when (> end cols) (return -11))
    (use-view [sources s -> inputs sources] [cells s -> inputs cells])
    (use-view [(all cap) (vec-slice cells)])
    (when (< cap cols) (return -11))
    (let-view ([values (sub-slice all 0 cols)])
      (loop ([r : u64 0] [off : u64 0])
        (cond [(>= r rows) (if (= off len) 0 -11)]
              [(and (= (bitand (+ steps r) 63) 0) (perform SqlAggInterrupt)) -9]
              [(or (> off len) (> width (- len off))) -11]
              [(let-view ([row (sub-slice right off width)])
                 (product-row! sources (field s accs) (field s sets) values cols end pk rec n slots k row width))
               (recur (+ r 1) (+ off width))]
              [else -11])))))

(define-fn (sql-aggs-bind-index! [s : (Mut SqlAggregates)] [cols : (Ref (Slice i32 n))]
                                  [affs : (Ref (Slice u8 n))] [desc : (Ref (Slice bool n))]
                                  [n : u64]) -> bool
  (when (> n 16) (return #f))
  (use-view #:mut [im s -> inputs index])
  (set-field! im ncols (trunc u32 n))
  (use-view #:mut [cis im -> col-idxs array-slice] [as im -> col-affs array-slice]
                  [ds im -> desc array-slice])
  (for-index ([i n])
    (slice-set! cis i (slice-ref cols i))
    (slice-set! as i (slice-ref affs i))
    (slice-set! ds i (if (slice-ref desc i) 1 0)))
  #t)

;; The covering projection uses the same decoder as the Volcano executor.
;; A positive result delegates the ambiguous numeric key to a table lookup
;; before any accumulator is changed. The scratch slab is reused per key.
(define-fn (sql-aggs-key! [s : (Mut SqlAggregates)] [rowid : i64]
                          [key : (Ref (Slice u8 n))] [n : u64]) -> i32
  #:effects (SqlCollate)
  (let* ([cols (zext u64 (field (field s inputs) cols))] [pk (field (field s inputs) pk)]
         [mask (field (field s inputs) mask)])
    (when (> cols 64) (return -1))
    (let ([rc (begin
                (use-view #:mut [im s -> inputs index] [slab s -> inputs scratch] [cells s -> inputs cells])
                (bytes-clear! slab)
                (use-view [(all cap) (vec-mut-slice cells)])
                (if (< cap cols) -1
                    (bv-decode-idx-slice! cols pk im rowid key n 0 mask #t all cap slab)))])
      (when (!= rc 0) (return rc))
      (use-view [sources s -> inputs sources] [slab s -> inputs scratch] [cells s -> inputs cells])
      (use-view [(all cap) (vec-slice cells)] [(data len) (bytes-slice slab)])
      (when (< cap cols) (return -1))
      (let-view ([values (sub-slice all 0 cols)])
        (if (step-inputs! sources (field s accs) (field s sets) values cols cols pk data len) 0 -1)))))
