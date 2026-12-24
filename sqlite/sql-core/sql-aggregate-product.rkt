#lang bedrock

;; Reduce a table crossed with an already materialized CTE. Keep the
;; projected CTE values alive through the scan. Never retain a table span.
(require bedrock/std/vec "../storage/btree.rkt" "../common/bytes.rkt" "../storage/kbtree.rkt" "../storage/mvcc.rkt" "../runtime/volcano-expr.rkt"
         "sql-aggregate.rkt" (only-in "sql-aggregate-plan.rkt" sql-aggs-direct-safe?)
         (only-in "sql-aggregate-scan.rkt" SqlColumn)
         (only-in "../runtime/aggregate-scan.rkt" SqlAggInterrupt)
         (only-in "../runtime/sql-rows.rkt" SqlCollate))
(provide SqlProduct sql-product-new sql-product-bind! sql-product-value!
         sql-engine-product! sql-engine-product-obj! sql-tx-product!)

(define-struct SqlProduct #:layout c
  [table : SqlColumn] [rows : u64] [steps : u64] [status : i32]
  [slots : (Array u64 64)] [width : u64] [values : (Vec SqlAggResult)])

(define-fn (sql-product-new [table : SqlColumn] [rows : u64]) -> SqlProduct
  (SqlProduct table rows 0 0 (array-repeat #xffffffffffffffff 64)
              0 (vec-new #:types (SqlAggResult))))

;; Map each requested right column to its dense offset in a projected row.
;; At most 32 expressions can request columns, leaving all-ones for failure.
(define-fn (sql-product-bind! [p : (Mut SqlProduct)] [s : (Mut SqlAggregates)] [right : i32]
                              [direct : (Ref (Slice i32 n))] [n : u64]) -> u64
  (let* ([table (field p table)] [left (field table cols)] [start (zext u64 left)])
    (when (or (< left 0) (>= left 64) (< right 1) (> right (- 64 left))
              (>= (field table column) 0))
      (return #xffffffffffffffff))
    (let ([cols (+ left right)])
      (unless (and (with-view ([specs s -> specs])
                     (let-view ([(xs len) (vec-slice specs)])
                       (and (= len n) (sql-aggs-direct-safe? xs direct n cols))))
                   (sql-aggs-bind-direct! s direct n cols (field table pk)))
        (return #xffffffffffffffff)))
    (when (>= start 64) (return #xffffffffffffffff))
    (let ([mask (field (field s inputs) mask)])
      (with-view #:mut ([slots p -> slots array-slice])
        (loop ([i : u64 start] [width : u64 0])
          (if (< i 64)
              (if (!= (bitand mask (shl 1 i)) 0)
                  (begin
                    (slice-set! slots i width)
                    (recur (+ i 1) (+ width 1)))
                  (recur (+ i 1) width))
              (set-field! p width width))))
      (shr mask start))))

(define-fn (sql-product-value! [p : (Mut SqlProduct)] [tag : i32] [subtype : u8]
                               [i : i64] [f : f64] [data : (Ref (Slice u8 n))] [n : u64]) -> Unit
  (let ([v (null-result)])
    (save-value! v tag subtype i f data n)
    (with-view #:mut ([values p -> values]) (vec-push! values v))))

;; Mixed inputs can require general SQL formatting. A partial conversion
;; causes the whole scan to retry with a fresh group and the expression evaluator.
(define-fn (format-row! [s : (Mut SqlAggregates)] [spec : SqlColumn] [key : i64]
                        [row : (Ref (Slice u8 n))] [n : u64] [rows : u64] [steps : u64]) -> i32
  #:effects (SqlAggInterrupt)
  (let* ([ci (field spec column)] [scratch (bytes-empty)])
    (when (or (< ci 0) (>= ci (field spec cols))) (return -11))
    (let* ([v (if (= ci (field spec pk)) (bv-cell-int key)
                  (bv-decode-table-column! row n 0 (zext u64 ci) scratch))]
           [tag (field v tag)])
      (when (= tag 0) (return -11))
      (when (and (!= tag 1) (!= tag 2)) (return 1))
      (let* ([x (if (= tag 1) (i64->f64 (field v ival)) (field v fval))]
             [done (sql-aggs-formats! s x steps)])
        (cond [(= done #xffffffffffffffff) -9] [(= done rows) 0] [else 1])))))

(define-fn (consume-product! [p : (Mut SqlProduct)] [s : (Mut SqlAggregates)]
                             [key : i64] [buf : (Ref Bytes)] [off : u64] [len : u64]) -> Unit
  #:effects (SqlAggInterrupt SqlCollate)
  (when (= (field p status) 0)
    (let* ([table (field p table)] [cols (zext u64 (field table cols))]
           [width (field p width)] [rows (field p rows)] [steps (field p steps)]
           [rc (let-view ([(data n) (bytes-slice buf)])
                 (if (and (<= off n) (<= len (- n off)))
                     (let-view ([row (sub-slice data off len)])
                       (if (>= (field table column) 0)
                           (format-row! s table key row len rows steps)
                           (with-view ([slots p -> slots array-slice] [values p -> values])
                             (let-view ([(right count) (vec-slice values)])
                               (sql-aggs-product-record! s key row len cols slots 64
                                                         right count width rows steps)))))
                     -11))])
      (set-field! p status rc)
      (set-field! p steps (+ steps rows)))))

(define-fn (finish-product! [s : (Mut SqlAggregates)] [rc : i32]) -> i32
  (when (> rc 0) (sql-aggs-reset! s))
  rc)

(define-effect ProductStop #:abort)

(define-fn (sql-engine-product! [eng : (Ref DbEngine)] [p : (Mut SqlProduct)]
                                [s : (Mut SqlAggregates)]) -> i32
  #:effects (SqlAggInterrupt SqlCollate)
  (let* ([tid (field (field p table) table-id)]
         [cid (db-engine-table-clustered-idx eng tid)])
    (handle
      (begin
        (if (>= cid 0)
            (handle (db-engine-idx-scan-all-kv-span-fast eng (zext u32 cid))
              [(KEmitKvSpan _kb _ko _kl buf off len)
               (consume-product! p s 0 buf off len)
               (when (!= (field p status) 0) (perform ProductStop))])
            (handle (db-engine-scan-range-span-fast eng tid -9223372036854775808 9223372036854775807)
              [(EmitKvSpan key buf off len)
               (consume-product! p s key buf off len)
               (when (!= (field p status) 0) (perform ProductStop))]))
        0)
      [(ProductStop) (finish-product! s (field p status))]
      [(TableNotFound) -1])))

(define-fn (sql-engine-product-obj! [eng : (Ref DbEngine)] [p : (Mut SqlProduct)]
                                    [s : (Mut SqlAggregates)]) -> i32
  #:effects (SqlAggInterrupt SqlCollate)
  (let* ([tid (field (field p table) table-id)]
         [cid (db-engine-table-clustered-idx eng tid)])
    (handle
      (begin
        (if (>= cid 0)
            (handle (db-engine-idx-scan-all-kv-span-obj eng (zext u32 cid))
              [(KEmitKvSpan _kb _ko _kl buf off len)
               (consume-product! p s 0 buf off len)
               (when (!= (field p status) 0) (perform ProductStop))])
            (handle (db-engine-scan-range-span-obj eng tid -9223372036854775808 9223372036854775807)
              [(EmitKvSpan key buf off len)
               (consume-product! p s key buf off len)
               (when (!= (field p status) 0) (perform ProductStop))]))
        0)
      [(ProductStop) (finish-product! s (field p status))]
      [(TableNotFound) -1])))

;; Let the transaction finish registering its read range even after an
;; interruption. Further records cannot change the first nonzero status.
(define-fn (sql-tx-product! [tx : (Mut TxState)] [p : (Mut SqlProduct)]
                            [s : (Mut SqlAggregates)]) -> i32
  #:effects (SqlAggInterrupt SqlCollate)
  (let* ([tid (field (field p table) table-id)]
         [cid (tx-table-clustered-idx tx tid)])
    (handle
      (begin
        (if (>= cid 0)
            (handle (tx-idx-scan-all-kv-span tx (zext u32 cid))
              [(KEmitKvSpan _kb _ko _kl buf off len) (consume-product! p s 0 buf off len)])
            (handle (tx-scan-range-span tx tid -9223372036854775808 9223372036854775807)
              [(EmitKvSpan key buf off len) (consume-product! p s key buf off len)]))
        (finish-product! s (field p status)))
      [(TableNotFound) -1])))
