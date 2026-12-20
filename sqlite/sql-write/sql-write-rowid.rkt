#lang bedrock

;; Allocation and sqlite_sequence always operate on the caller's transaction.
;; Read the sequence in place so no ResultSet or text payload escapes the
;; snapshot and write it through the same record codec as user tables.
(require "../common/bytes.rkt" "../common/decimal.rkt" "../format/format.rkt" "../format/value.rkt" "../storage/mvcc.rkt"
         "../runtime/volcano-expr.rkt" "../sql-core/sql-scalar.rkt")

(provide sql-sequence-drop! sql-sequence-rename! sql-insert-rowid! sql-generated-rowid!)

(define-struct Sequence #:layout c
  [status : i32] [value : i64] [rowid : i64])

(define-fn (sequence-row! [seq : (Mut Sequence)] [name : (Ref (Slice u8 nn))] [nn : u64]
                          [rowid : i64] [rec : (Ref (Slice u8 n))] [n : u64]) -> Unit
  (let ([cells (array-repeat (bv-cell-null) 2)] [info (RecordInfo -1 -1 0 0 0)]
        [scratch (bytes-empty)])
    (when (> (let-view #:mut ([row (array-slice cells)])
               (bv-decode-record! rec n rowid -1 3 0 #f scratch row 2 info)) 2)
      (set-field! seq status -11)
      (return (void)))
    (let* ([key (array-ref cells 0)] [v (array-ref cells 1)]
           [off (field key off)] [len (field key len)])
      (when (and (= (field seq status) 0) (= (field key tag) (BV_TAG_TEXT))
                 (<= off n) (<= len (- n off))
                 (let-view ([s (sub-slice rec off len)]) (= 0 (sql-stricmp s len name nn))))
        (set-field! seq status 1)
        (set-field! seq rowid rowid)
        (set-field! seq value (if (= (field v tag) (BV_TAG_INT)) (field v ival) 0))))))

;; Scan the entire table even after a hit. This keeps SSI read registration
;; and corruption reporting identical for hits and misses.
(define-fn (find! [tx : (Mut TxState)] [tid : i32]
                  [name : (Ref (Slice u8 nn))] [nn : u64] [seq : (Mut Sequence)]) -> i32
  (when (< tid 0) (return 0))
  (handle
    (begin
      (handle
        (tx-scan-range-span tx (zext u32 tid) -9223372036854775808 9223372036854775807)
        [(EmitKvSpan id buf off len)
         (let-view ([(s n) (bytes-slice buf)])
           (if (and (<= off n) (<= len (- n off)))
               (let-view ([rec (sub-slice s off len)]) (sequence-row! seq name nn id rec len))
               (set-field! seq status -11)))])
      (field seq status))
    [(TableNotFound) -1]))

;; The caller commits a short-lived DROP transaction only after a deletion.
(define-fn (sql-sequence-drop! [tx : (Mut TxState)] [tid : i32]
                               [name : (Ref (Slice u8 n))] [n : u64]) -> bool
  (let ([seq (Sequence 0 0 -1)])
    (and (= (find! tx tid name n seq) 1)
         (handle
           (begin (tx-delete tx (zext u32 tid) (field seq rowid)) #t)
           [(Conflict) #f]))))

(define-fn (write-sequence! [tx : (Mut TxState)] [table : u32] [rid : i64]
                            [name : (Ref (Slice u8 n))] [n : u64] [value : i64]) -> Unit
  #:effects (Conflict)
  (let ([s (SqlText (bytes-from-slice name n))] [v (SqlInt value)])
    (tx-put tx table rid (record-encode-2 s v))))

;; Preserve the exact sequence rowid, including user-supplied negative keys.
(define-fn (sql-sequence-rename! [tx : (Mut TxState)] [tid : i32]
                                 [old : (Ref (Slice u8 no))] [no : u64]
                                 [name : (Ref (Slice u8 n))] [n : u64]) -> i32
  (let ([seq (Sequence 0 0 -1)])
    (unless (= (find! tx tid old no seq) 1) (return 0))
    (handle
      (begin
        (write-sequence! tx (zext u32 tid) (field seq rowid) name n (field seq value))
        0)
      [(Conflict) (if (field tx read-only) 8 13)])))

;; When the largest positive key is occupied, use the same deterministic
;; candidates for each ordinal as the ordinary insert path. A tracked point
;; probe can skip copying the old row, regardless of the payload length.
(define-fn (probe-rowid! [tx : (Mut TxState)] [tid : u32] [ordinal : u64]
                         [out : (Mut i64)]) -> i32
  #:effects (TableNotFound)
  (loop ([i : u64 0] [state : u64 (+ (* ordinal #x9E3779B97F4A7C15) 1)])
    (when (= i 256) (return 13))
    (let* ([a (bitxor state (shl state 13))] [b (bitxor a (shr a 7))]
           [next (bitxor b (shl b 17))]
           [key (zext i64 (bitand next #x7fffffffffffffff))]
           [id : i64 (if (= key 0) 1 key)]
           [found (handle (tx-get-span tx tid id) [(EmitValSpan buf off len) (void)])])
      (if found
          (recur (+ i 1) next)
          (begin (mut-set! out id) 0)))))

(define-fn (sql-generated-rowid! [eng : (Ref DbEngine)] [tx : (Mut TxState)] [tid : u32]
                                 [ordinal : u64] [out : (Mut i64)]) -> i32
  (handle
    (let* ([top (tx-table-max-key tx tid)] [id (field top key)])
      (cond [(not (field top has)) (mut-set! out 1) 0]
            [(< id 9223372036854775807) (mut-set! out (+ id 1)) 0]
            [else (probe-rowid! tx tid ordinal out)]))
    [(TableNotFound) (mut-set! out (db-engine-alloc-rowid eng)) 0]))

(define-fn (store-sequence! [tx : (Mut TxState)] [tid : i32]
                            [name : (Ref (Slice u8 n))] [n : u64]
                            [id : i64] [value : i64]) -> i32
  (when (< tid 0) (return 0))
  (handle
    (let* ([table (zext u32 tid)]
           [rid : i64
            (if (>= id 0)
                id
                (let* ([top (tx-table-max-key tx table)] [key (field top key)])
                  (cond [(not (field top has)) 1]
                        [(= key 9223372036854775807) (return 13)]
                        [else (+ key 1)])))])
      (write-sequence! tx table rid name n value)
      0)
    [(TableNotFound) 1]
    [(Conflict) (if (field tx read-only) 8 13)]))

(define-fn (autoincrement! [tx : (Mut TxState)] [tid : u32] [seq-tid : i32]
                           [name : (Ref (Slice u8 n))] [n : u64]
                           [generated? : bool] [out : (Mut i64)]) -> i32
  (let* ([top : i64 (if generated?
                        (handle
                          (let ([m (tx-table-max-key tx tid)])
                            (if (field m has) (field m key) 0))
                          [(TableNotFound) 0])
                        0)]
         [seq (Sequence 0 0 -1)] [rc (find! tx seq-tid name n seq)]
         [prior (field seq value)])
    (when (< rc 0) (return (- 0 rc)))
    (if generated?
        (let* ([highest : i64 (if (> prior top) prior top)]
               [base : i64 (if (< highest 0) 0 highest)])
          (when (= base 9223372036854775807) (return 13))
          (mut-set! out (+ base 1)))
        (when (<= (deref out) prior) (return 0)))
    (store-sequence! tx seq-tid name n (field seq rowid) (deref out))))

;; SQLite's INTEGER affinity keeps both binary64 endpoints as reals.
;; Avoid converting a real to i64 until the range check succeeds.
(define-fn (explicit! [tag : i32] [i : i64] [f : f64]
                      [data : (Ref (Slice u8 n))] [n : u64] [out : (Mut i64)]) -> bool
  (cond
    [(= tag (SQLITE_INTEGER)) (mut-set! out i) #t]
    [(= tag (SQLITE_TEXT)) (!= (decimal-strict-int! data n out) 0)]
    [(and (= tag (SQLITE_FLOAT)) (f> f -9223372036854775808.0) (f< f 9223372036854775808.0))
     (let ([v (f64->i64 f)])
       (if (f= f (i64->f64 v)) (begin (mut-set! out v) #t) #f))]
    [else #f]))

(define-fn (sql-insert-rowid! [eng : (Ref DbEngine)] [tx : (Mut TxState)] [tid : u32]
                              [ordinal : u64] [auto? : bool] [seq-tid : i32]
                              [name : (Ref (Slice u8 nn))] [nn : u64]
                              [tag : i32] [i : i64] [f : f64]
                              [data : (Ref (Slice u8 n))] [n : u64]
                              [out : (Mut i64)]) -> i32
  (let ([generated? (= tag (SQLITE_NULL))])
    (unless generated?
      (unless (explicit! tag i f data n out) (return 20))
      (when (>= (deref out) 0) (db-engine-sync-rowid! eng (+ (zext u64 (deref out)) 1))))
    (cond [auto? (autoincrement! tx tid seq-tid name nn generated? out)]
          [generated? (sql-generated-rowid! eng tx tid ordinal out)]
          [else 0])))
