#lang bedrock

;; A bulk INSERT SELECT can omit individual uniqueness probes while every
;; single-column UNIQUE key seen so far is an integer and distinct. REPLACE
;; can truncate first only after proving that the incoming rows are pairwise
;; distinct, every old row conflicts and a fresh rowid range is available.
(require bedrock/std/vec "../common/bytes.rkt" "../storage/mvcc.rkt" "../runtime/volcano-expr.rkt" "../runtime/sql-sets.rkt"
         (only-in "../storage/storage-io.rkt" sqlite_io_peek_page_err)
         (only-in "../grammar/sql-parser-ast.rkt" AFF_INTEGER AFF_NUMERIC))

(provide SqlBulkPlan SqlBulk WriteInterrupted sql-bulk-column! sql-bulk-size!
         sql-bulk-prepare! sql-bulk-track! sql-bulk-track-buf! sql-bulk-clear!)

(define-effect (WriteInterrupted) -> bool #:call)

(define-struct SqlBulkPlan #:layout c
  [src : u32] [dst : u32] [pk : i32] [replace : bool]
  [keys : u64] [count : u64] [src-mask : u64] [dst-mask : u64]
  [src-col : (Array u64 64)] [dst-col : (Array u64 64)])

;; The scan owns both vectors and releases them on every exit.
(define-struct SqlBulk #:layout c
  [plan : SqlBulkPlan] [tags : (Vec u8)] [values : (Vec i64)])

;; Every eligible key must map directly to its source column. Its target
;; affinity must preserve an integer value through the INSERT conversion.
(define-fn (sql-bulk-column! [p : (Mut SqlBulkPlan)] [from : i32] [to : i32]
                             [aff : u8]) -> bool
  (let ([i (field p keys)] [s (zext u64 from)] [d (zext u64 to)])
    (when (or (>= i 64) (>= s 64) (>= d 64)
              (and (!= aff AFF_INTEGER) (!= aff AFF_NUMERIC)))
      (return #f))
    (array-set! (field p src-col) i s)
    (array-set! (field p dst-col) i d)
    (set-field! p src-mask (bitor (field p src-mask) (shl 1 s)))
    (set-field! p dst-mask (bitor (field p dst-mask) (shl 1 d)))
    (set-field! p keys (+! i 1))
    #t))

;; Estimates size the optional hash table only. Limit it to 32 MiB at
;; nine bytes per slot, with a maximum load factor of one half. The
;; optimization is optional even when the estimate fits.
(define-fn (sql-bulk-size! [p : (Mut SqlBulkPlan)] [tx : (Mut TxState)]
                           [filtered? : bool]) -> u64
  (let ([src (field p src)] [dst (field p dst)] [k (field p keys)])
    (when (or (field tx read-only) (= src dst) (= k 0) (> k 64)) (return 0))
    (let* ([incoming (tx-table-count-plan tx src)] [existing (tx-table-count-plan tx dst)]
           [truncate? (and (field p replace) (> existing 0))])
      (when (or (< incoming 128) (< existing 0) (> existing incoming)
                (> incoming 1048576) (and filtered? truncate?))
        (return 0))
      (set-field! p replace truncate?)
      (let ([need (* (* 2 k) (zext u64 (if truncate? incoming (+ incoming existing))))])
        (loop ([cap : u64 256])
          (cond [(> cap 2097152) 0]
                [(>= cap need) cap]
                [else (recur (* 2 cap))]))))))

;; A missing ALTER column or changed storage class always takes the
;; general path. Decode just the key columns and the rowid alias.
(define-fn (sql-bulk-row! [p : (Mut SqlBulkPlan)]
                          [tags : (Mut (Slice u8 cap))] [values : (Mut (Slice i64 cap))]
                          [cap : u64] [source? : bool] [match? : bool]
                          [id : i64] [rec : (Ref (Slice u8 n))] [n : u64]
                          [cells : (Mut (Slice BvCell ccap))] [ccap : u64]) -> i32
  (let ([k (field p keys)] [count (field p count)] [limit (shr cap 1)]
        [mask (if source? (field p src-mask) (field p dst-mask))]
        [pk : i32 (if source? (field p pk) -1)]
        [cols (min ccap 64)])
    (when (or (= k 0) (> k 64) (> count limit)
              (and (not match?) (> k (- limit count))))
      (return 0))
    (let* ([info (RecordInfo -1 -1 0 0 0)] [scratch (bytes-empty)]
           [end (let-view #:mut ([row (sub-slice cells 0 cols)])
                  (bv-decode-record! rec n id pk mask 0 #f scratch row cols info))])
      (when (> end cols) (return -11))
      (let ([pk-col (if (>= pk 0) (zext u64 pk) cols)])
        (for-index ([i k])
          (let ([c (if source? (array-ref (field p src-col) i) (array-ref (field p dst-col) i))])
            (when (>= c cols) (return 0))
            (if (and (>= c end) (!= c pk-col))
                (when (not match?) (return 0))
                (let ([v (slice-ref cells c)])
                  (cond
                    [(= (field v tag) (BV_TAG_INT))
                     (when (sql-bulk-key! tags values cap (trunc i32 i) (field v ival) (not match?))
                       (return (if match? 1 0)))]
                    [(not match?) (return 0)]))))))
      (when match? (return 0))
      (set-field! p count (+! count k))
      1)))

;; Opening the cursor records the entire source predicate in the SSI set.
;; It owns a pinned tree, so the scan and all payload loans end before
;; any modification of the destination transaction.
(define-fn (scan! [tx : (Mut TxState)] [p : (Mut SqlBulkPlan)]
                  [tags : (Mut (Slice u8 cap))] [values : (Mut (Slice i64 cap))]
                  [cap : u64] [source? : bool] [match? : bool]) -> i32
  #:effects (TableNotFound WriteInterrupted)
  (let* ([tid (if source? (field p src) (field p dst))]
         [cur (tx-table-cursor-open tx tid -9223372036854775808 9223372036854775807 0 #f)]
         [cells (array-repeat (bv-cell-null) 64)])
    (var [rc : i32 1])
    (loop ()
      (cond
        [(!= rc 1) rc]
        [(!= (sqlite_io_peek_page_err) 0) 0]
        [(not (tx-table-cursor-valid? cur)) 1]
        [(perform WriteInterrupted) -9]
        [else
         (let ([rows
                (handle
                  (tx-table-cursor-next-batch! cur 256)
                  [(EmitKvSpan id buf off size)
                   (when (= rc 1)
                     (let-view ([(s n) (bytes-slice buf)])
                       (if (and (<= off n) (<= size (- n off)))
                           (let-view ([rec (sub-slice s off size)])
                             (let-view #:mut ([row (array-slice cells)])
                               (set! rc (sql-bulk-row! p tags values cap source? match? id rec size row 64))))
                           (set! rc -11))))])])
           (if (= rows 0) 0 (recur)))]))))

;; 0 falls back, 1 tracks incoming keys, 2 has replaced the destination.
;; A negative result is a negated SQLite error. Page faults remain latched
;; for the DML dispatcher and always prevent truncation.
(define-fn (preflight! [tx : (Mut TxState)] [p : (Mut SqlBulkPlan)]
                              [tags : (Mut (Slice u8 cap))] [values : (Mut (Slice i64 cap))]
                              [cap : u64] [last-id : (Mut i64)]) -> i32
  #:effects (WriteInterrupted)
  (let ([k (field p keys)] [dst (field p dst)])
    (when (or (field tx read-only) (= (field p src) dst) (= k 0) (> k 64)
              (!= (field p count) 0) (< cap 256) (> cap 2097152)
              (!= (bitand cap (- cap 1)) 0))
      (return 0))
    (handle
      (if (not (field p replace))
          (scan! tx p tags values cap #f #f)
          (let ([add (scan! tx p tags values cap #t #f)])
            (if (!= add 1)
                add
                (let ([cover (scan! tx p tags values cap #f #t)])
                  (if (!= cover 1)
                      cover
                      (let* ([top (tx-table-max-key tx dst)] [id (field top key)]
                             [rows (zext i64 (/ (field p count) k))])
                        (if (or (not (field top has)) (> id (- 9223372036854775807 rows))
                                (!= (sqlite_io_peek_page_err) 0))
                            0
                            (begin
                              (tx-truncate-table! tx dst)
                              (mut-set! last-id id)
                              2))))))))
      [(TableNotFound) -1]
      [(Conflict) -13])))

(define-fn (sql-bulk-clear! [s : (Mut SqlBulk)]) -> Unit
  (set-field! s tags (vec-new #:types (u8)))
  (set-field! s values (vec-new #:types (i64))))

;; Allocate before opening either cursor. If one allocation fails, the
;; other is dropped and the caller performs normal UNIQUE probes. Retain
;; the directory only while the INSERT path needs to track further rows.
(define-fn (sql-bulk-prepare! [tx : (Mut TxState)] [s : (Mut SqlBulk)]
                              [filtered? : bool] [last-id : (Mut i64)]) -> i32
  #:effects (WriteInterrupted)
  (sql-bulk-clear! s)
  (let ([cap (with-view #:mut ([p s -> plan]) (sql-bulk-size! p tx filtered?))])
    (when (= cap 0) (return 0))
    (match (vec-try-zeroed-i64 cap)
      [(VecNone) 0]
      [(VecSome data)
       (match (vec-try-zeroed-u8 cap)
         [(VecNone) 0]
         [(VecSome dir)
          (let ([rc (with-view #:mut ([p s -> plan])
                      (let-view ([(tags nt) (vec-mut-slice dir)]
                                 [(values nv) (vec-mut-slice data)])
                        (if (= nt nv) (preflight! tx p tags values nt last-id) 0)))])
            (when (= rc 1)
              (set-field! s tags dir)
              (set-field! s values data))
            rc)])])))

(define-fn (sql-bulk-track-buf! [s : (Mut SqlBulk)] [id : i64]
                                [rec : (Ref (Slice u8 n))] [n : u64]
                                [cells : (Mut (Slice BvCell ccap))] [ccap : u64]) -> bool
  (with-view #:mut ([p s -> plan] [dir s -> tags] [data s -> values])
    (let-view ([(tags nt) (vec-mut-slice dir)] [(values nv) (vec-mut-slice data)])
      (and (= nt nv) (> nt 0) (= 1 (sql-bulk-row! p tags values nt #t #f id rec n cells ccap))))))

(define-fn (sql-bulk-track! [s : (Mut SqlBulk)] [id : i64]
                            [rec : (Ref (Slice u8 n))] [n : u64]) -> bool
  (let ([cells (array-repeat (bv-cell-null) 64)])
    (let-view #:mut ([row (array-slice cells)])
      (sql-bulk-track-buf! s id rec n row 64))))
