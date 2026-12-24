#lang bedrock

;; One owner spans GROUP BY, window partition evaluation and final
;; projection. Row numbers are stable through sorting. The expression
;; evaluator lends argument slices only until the next expression.
(require (only-in "sql-results.rkt" SqlResultCell SqlResultRow sql-null-cell)
         bedrock/std/vec "../common/bytes.rkt" "../common/decimal.rkt" "sql-aggregate.rkt"
         "sql-order.rkt" "../runtime/sql-rows.rkt" "sql-window.rkt")
(provide SqlWindows sql-windows-new sql-windows-group! sql-windows-argument!
         SqlWindowInput sql-windows-sequence! sql-windows-len sql-windows-joined
         sql-windows-order! sql-windows-bind! sql-windows-offset! sql-windows-next!
         sql-windows-exchange! sql-windows-project!)

(define-struct SqlWindowInput #:layout c [row : u64] [argc : i32])

(define-struct SqlWindows #:layout c
  [n-aggs : u64] [n-wins : u64]
  [joined : (Vec u64)] [groups : (Vec SqlResultCell)]
  [frames : (Vec SqlWindowRow)] [args : (Vec SqlAggResult)]
  [results : (Vec SqlResultCell)] [frame : SqlWindowSpec] [column : u64]
  [coll : u8] [distinct : bool] [start : u64] [expected : u64] [pending : i32])

(define-fn (sql-windows-new [aggs : u64] [wins : u64]) -> SqlWindows
  (SqlWindows aggs wins (vec-new #:types (u64)) (vec-new #:types (SqlResultCell))
              (vec-new #:types (SqlWindowRow)) (vec-new #:types (SqlAggResult))
              (vec-new #:types (SqlResultCell)) (SqlWindowSpec 0 0 0 0 0 0 #f 0 0 0.0 0.0)
              wins 0 #f 0 0 0))

(define-fn (sql-windows-row! [s : (Mut SqlWindows)] [row : u64]) -> Unit
  (let ([width (field s n-wins)])
    (with-view #:mut ([rows s -> joined] [frames s -> frames] [results s -> results])
      (vec-push! rows row)
      (vec-push! frames (SqlWindowRow #f #f #f 0 0 0.0 0 0 0 0))
      (for-index ([_i width]) (vec-push! results (sql-null-cell))))))

(define-fn (take-cell! [v : (Mut SqlResultCell)]) -> SqlResultCell
  (let ([moved (SqlResultCell (field v tag) #f (field v subtype) (field v raw)
                              (field v num)
                              (replace-field! v data (vec-into-boxed-slice (vec-new #:types (u8)))))])
    (mut-set! v (sql-null-cell))
    moved))

;; The same row buffer can be reused immediately for the next group.
;; Only groups passing HAVING transfer their bytes into the window input.
(define-fn (sql-windows-group! [s : (Mut SqlWindows)] [rep : u64] [row : (Mut SqlResultRow)]) -> bool
  (let ([width (field s n-aggs)])
    (with-view #:mut ([values row -> values])
      (let-view ([(xs n) (boxed-slice-mut-view values)])
        (and (= n width)
             (begin
               (sql-windows-row! s rep)
               (with-view #:mut ([groups s -> groups])
                 (for-index ([i n])
                   (let-view #:mut ([v (slice-at xs i)]) (vec-push! groups (take-cell! v)))))
               #t))))))

(define-fn (sql-windows-argument! [s : (Mut SqlWindows)] [tag : i32] [subtype : u8]
                                 [i : i64] [f : f64] [data : (Ref (Slice u8 n))] [n : u64]) -> bool
  (let ([limit (field s expected)])
    (with-view #:mut ([args s -> args])
      (and (< (vec-len args) limit)
           (let ([v (null-result)])
             (save-value! v tag subtype i f data n)
             (vec-push! args v)
             #t)))))

(define-fn (sql-windows-len [s : (Ref SqlWindows)]) -> u64
  (with-view ([rows s -> joined]) (vec-len rows)))

(define-fn (sql-windows-sequence! [s : (Mut SqlWindows)] [n : u64]) -> bool
  (let ([width (field s n-wins)])
    (when (or (!= (field s n-aggs) 0) (!= (sql-windows-len s) 0)
              (= width 0) (> n (/ #xffffffffffffffff width)))
      (return #f))
    (with-view #:mut ([rows s -> joined] [frames s -> frames] [results s -> results])
      (vec-ensure-cap! rows n)
      (vec-ensure-cap! frames n)
      (vec-ensure-cap! results (* n width)))
    (for-index ([i n]) (sql-windows-row! s i))
    #t))

;; Derive the RANGE direction from the rules that sorted the rows.
(define-fn (sql-windows-order! [s : (Mut SqlWindows)] [order : (Ref SqlOrder)] [np : u64]) -> bool
  #:effects (SqlCollate SqlCheckInterrupt)
  (unless (with-view #:mut ([frames s -> frames])
            (let-view ([(xs n) (vec-mut-slice frames)])
              (sql-window-order! order np xs n)))
    (return #f))
  (with-view ([rules order -> rules])
    (let-view ([(xs n) (vec-slice rules)])
      (and (<= np n) (<= (- n np) #x7fffffff)
           (begin
             (set-field! s frame
               (SqlWindowSpec 0 0 (trunc i32 (- n np)) 0 0 0
                              (and (< np n) (= (- n np) 1) (field (slice-ref xs np) desc))
                              0 0 0.0 0.0))
             (set-field! s column (field s n-wins))
             #t)))))

;; Return a bit for each static frame offset that the evaluator must
;; supply. Both expressions run before validating the first offset.
(define-fn (sql-windows-bind! [s : (Mut SqlWindows)] [col : u64] [func : u32] [argc : i32]
                             [mode : i32] [start : i32] [end : i32] [coll : u8] [distinct : bool]) -> i32
  (when (or (>= col (field s n-wins)) (< argc 0)) (return -1))
  (let* ([order (field (field s frame) order)] [desc (field (field s frame) desc)]
         [mask : i32 (+ (if (sql-window-offset? start) 1 0) (if (sql-window-offset? end) 2 0))])
    (set-field! s frame (SqlWindowSpec func argc order mode start end desc 0 0 0.0 0.0))
    (set-field! s column col)
    (set-field! s coll coll)
    (set-field! s distinct distinct)
    (set-field! s start 0)
    (set-field! s expected 0)
    (set-field! s pending mask)
    (with-view #:mut ([args s -> args]) (vec-truncate! args 0))
    mask))

(define-fn (sql-windows-offset! [s : (Mut SqlWindows)] [first : bool]
                                [tag : i32] [i : i64] [f : f64]
                                [data : (Ref (Slice u8 n))] [n : u64]) -> bool
  (let* ([bit : i32 (if first 1 2)]
         [real (cond [(= tag 1) (i64->f64 i)] [(= tag 2) f]
                     [else (decimal-parse-real data n)])])
    (when (or (= (bitand (field s pending) bit) 0) (= tag 5) (not (f>= real 0.0)))
      (return #f))
    (let ([rows (integer-value tag i f data n)])
      (with-view #:mut ([frame s -> frame])
        (if first
            (begin (set-field! frame start-rows rows) (set-field! frame start-value real))
            (begin (set-field! frame end-rows rows) (set-field! frame end-value real)))))
    (set-field! s pending (- (field s pending) bit))
    #t))

(define-fn (sql-windows-source [s : (Ref SqlWindows)] [pos : u64]) -> u64
  (with-view ([frames s -> frames])
    (let-view ([(xs n) (vec-slice frames)])
      (if (< pos n) (field (slice-ref xs pos) orig-r) #xffffffffffffffff))))

(define-fn (sql-windows-end [s : (Ref SqlWindows)] [start : u64]) -> u64
  (with-view ([frames s -> frames])
    (let-view ([(xs n) (vec-slice frames)])
      (if (and (< start n) (or (= start 0) (= start (field (slice-ref xs (- start 1)) part-end))))
          (let ([end (field (slice-ref xs start) part-end)])
            (if (and (> end start) (<= end n)) end 0))
          0))))

(define-fn (sql-windows-joined [s : (Ref SqlWindows)] [row : u64]) -> u64
  (with-view ([joined s -> joined])
    (let-view ([(xs n) (vec-slice joined)])
      (if (< row n) (slice-ref xs row) #xffffffffffffffff))))

(define-fn (copy-result [xs : (Ref (Slice SqlAggResult n))] [n : u64] [pos : u64]) -> SqlAggResult
  (let ([r (null-result)])
    (when (< pos n)
      (let-view ([v (slice-at xs pos)])
        (with-view ([buf v -> data])
          (let-view ([(b len) (bytes-slice buf)])
            (save-value! r (field v tag) (field v subtype) (field v i) (field v f) b len)))))
    r))

;; The temporary expression scope exchanges a group with its empty input
;; row and hands it back after evaluating keys or arguments. Final projection
;; consumes both groups and results and drops the previous output row.
(define-fn (row-fits? [cells : (Ref (Vec SqlResultCell))] [width : u64] [row : u64]
                      [out : (Ref SqlResultRow)]) -> bool
  (and (= width (with-view ([vs out -> values]) (boxed-slice-len vs)))
       (or (= width 0) (< row (/ (vec-len cells) width)))))

(define-fn (transfer-row! [cells : (Mut (Vec SqlResultCell))] [row : u64]
                          [out : (Mut SqlResultRow)] [exchange? : bool]) -> Unit
  (with-view #:mut ([values out -> values])
    (let-view ([(xs n) (boxed-slice-mut-view values)])
      (for-index ([i n])
        (let-view #:mut ([v (slice-at xs i)])
          (let ([prior (if exchange? (take-cell! v) (sql-null-cell))])
            (match (vec-replace! cells (+ (* row n) i) prior)
              [(VecSome cell) (mut-set! v cell)]
              [(VecNone) (void)])))))))

(define-fn (sql-windows-exchange! [s : (Mut SqlWindows)] [row : u64] [input : (Mut SqlResultRow)]) -> bool
  (let ([width (field s n-aggs)])
    (and (< row (sql-windows-len s))
         (with-view #:mut ([groups s -> groups])
           (and (row-fits? groups width row input)
                (begin (transfer-row! groups row input #t) #t))))))

(define-fn (sql-windows-project! [s : (Mut SqlWindows)] [row : u64]
                                [input : (Mut SqlResultRow)] [out : (Mut SqlResultRow)]) -> bool
  (let ([na (field s n-aggs)] [nw (field s n-wins)])
    (and (< row (sql-windows-len s))
         (with-view #:mut ([groups s -> groups] [results s -> results])
           (and (row-fits? groups na row input) (row-fits? results nw row out)
                (begin
                  (when (> na 0) (transfer-row! groups row input #f))
                  (transfer-row! results row out #f)
                  #t))))))

(define-fn (integer-value [tag : i32] [i : i64] [f : f64]
                          [data : (Ref (Slice u8 n))] [n : u64]) -> i64
  (cond [(= tag 1) i] [(= tag 2) (decimal-f64-to-i64 f)]
        [(or (= tag 3) (= tag 4)) (decimal-parse-int data n)]
        [else 0]))

(define-fn (integer-arg [v : (Ref SqlAggResult)]) -> i64
  (with-view ([buf v -> data])
    (let-view ([(s n) (bytes-slice buf)])
      (integer-value (field v tag) (field v i) (field v f) s n))))

(define-fn (offsets! [fn : u32] [rows : (Mut (Slice SqlWindowRow n))] [n : u64]
                     [args : (Ref (Slice SqlAggResult len))] [len : u64] [width : u64]) -> Unit
  (let ([offset : u64 (cond [(= fn NTILE) 0]
                            [(or (= fn LAG) (= fn LEAD) (= fn NTH_VALUE)) 1]
                            [else width])])
    (when (< offset width)
      (for-index ([i n])
        (let ([idx (+ (* i width) offset)])
          (when (< idx len)
            (let-view ([v (slice-at args idx)])
              (let-view #:mut ([r (slice-at rows i)])
                (set-field! r missing (= (field v tag) 5))
                (set-field! r integer (integer-arg v))))))))))

;; Keep the first evaluation error in row order. The ABI reports the
;; corresponding SQL message, including the window function's name.
(define-fn (run-partition! [frame : (Ref SqlWindowSpec)] [spec : SqlAggSpec]
                           [rows : (Mut (Slice SqlWindowRow n))] [n : u64]
                           [args : (Ref (Slice SqlAggResult len))] [len : u64]
                           [out : (Mut (Vec SqlResultCell))] [wins : u64] [col : u64]) -> i32
  #:effects (SqlCollate)
  (let ([width (zext u64 (min 3 (max 0 (field frame argc))))])
    (when (or (>= col wins)
              (if (= width 0) (!= len 0) (or (!= (rem len width) 0) (!= (/ len width) n))))
      (return -1))
    (offsets! (field frame func) rows n args len width)
    (sql-window! frame rows n)
    (var [state : SqlFrame (sql-frame-new spec)])
    (for-index ([i n])
      (let* ([row (slice-ref rows i)] [action (field row action)] [pos (field row integer)]
             [lo (field row lo)] [hi (field row hi)])
        (when (> action W_AGGREGATE) (return action))
        (when (or (> hi n) (> lo hi)) (return -1))
        (let ([value
               (cond [(= action W_INTEGER) (SqlAggResult 1 0 pos 0.0 (bytes-empty))]
                     [(= action W_REAL) (real-result (field row real))]
                     [(= action W_VALUE) (copy-result args len (* (zext u64 pos) width))]
                     [(= action W_DEFAULT) (copy-result args len (+ (* i width) 2))]
                     [(= action W_AGGREGATE) (sql-agg-frame! state args len width lo hi)]
                     [else (null-result)])])
          (when (= (field value tag) 0) (return 12))
          (unless (vec-set! out (+ (* (field row orig-r) wins) col) (sql-agg-cell value)) (return -1)))))
    0))

(define-fn (sql-windows-exec! [s : (Mut SqlWindows)] [start : u64] [col : u64]
                              [frame : (Ref SqlWindowSpec)] [coll : u8] [distinct : bool]) -> i32
  #:effects (SqlCollate)
  (let ([end (sql-windows-end s start)] [wins (field s n-wins)]
        [spec (SqlAggSpec (field frame func) coll distinct)])
    (with-view #:mut ([frames s -> frames] [args s -> args] [results s -> results])
      (let ([rc (let-view ([(rows n) (vec-mut-slice frames)] [(xs len) (vec-slice args)])
                  (if (and (< start end) (<= end n))
                      (let-view #:mut ([part (sub-slice rows start (- end start))])
                        (run-partition! frame spec part (- end start) xs len results wins col))
                      -1))])
        (vec-truncate! args 0)
        rc))))

;; Request arguments in partition order. The evaluator supplies at most
;; three values per request, and must finish that row before advancing.
;; Argument-free functions consume their entire input here.
(define-fn (sql-windows-next! [s : (Mut SqlWindows)] [input : (Mut SqlWindowInput)]) -> i32
  #:effects (SqlCollate)
  (mut-set! input (SqlWindowInput 0 0))
  (when (or (!= (field s pending) 0) (>= (field s column) (field s n-wins))) (return -1))
  (let* ([n (sql-windows-len s)] [argc (min 3 (field (field s frame) argc))]
         [width (zext u64 argc)] [frame (field s frame)] [col (field s column)]
         [coll (field s coll)] [distinct (field s distinct)])
    (loop ([start : u64 (field s start)])
      (let ([count (with-view ([args s -> args]) (vec-len args))])
        (when (!= count (field s expected)) (return -1))
        (when (= start n) (return 0))
        (let ([end (sql-windows-end s start)])
          (when (or (<= end start) (> end n)) (return -1))
          (when (and (> width 0) (< (/ count width) (- end start)))
            (let ([row (sql-windows-source s (+ start (/ count width)))])
              (when (or (>= row n) (> width (- #xffffffffffffffff count))) (return -1))
              (set-field! s expected (+! count width))
              (mut-set! input (SqlWindowInput row argc))
              (return 0)))
          (let ([rc (sql-windows-exec! s start col frame coll distinct)])
            (when (!= rc 0) (return rc)))
          (set-field! s expected 0)
          (set-field! s start end)
          (recur end))))))
