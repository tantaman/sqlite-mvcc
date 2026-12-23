#lang bedrock

;; Consume a pinned table record or a checked interval of covering index
;; entries. SUM/AVG/TOTAL on the same column share one ordered accumulation.
;; COUNT(column) skips NULLs and COUNT(*) uses the traversal's row count.
(require "../common/aggregate.rkt"
         "../common/bytes.rkt"
         "../storage/kbtree.rkt"
         "record-layout.rkt"
         "volcano-expr.rkt")

(provide ScanExtreme ScanAggregate IndexCorrupt IndexInterrupt SqlAggInterrupt
         scan-aggregate-new table-aggregate-row! index-aggregate-block!)

;; Only TEXT/BLOB extrema need owned storage. Their single current value
;; occupies a reusable buffer so a monotone scan has bounded live storage.
(define-struct ScanExtreme #:layout c
  [value : BvCell] ; tag 0 until the first non-NULL value
  [slab  : Bytes])

(define-struct ScanAggregate #:layout c
  [column         : i32] ; -1 delegates expressions, -2 reads the table rowid
  [desc-mask      : u32] ; one bit per index component, low bit first
  [affinity       : u8]
  [sum-values     : bool]
  [min-values     : bool]
  [max-values     : bool]
  [op             : u8]  ; 0 for a direct column, or BVOP_ADD..BVOP_REM
  [constant-first : bool]
  [needs-table    : bool] ; an index key alone cannot recover the storage class
  [rows           : i64] ; table rows visited, or negative SQLite error
  [count          : i64]
  [sum            : SqlSum]
  [constant       : BvCell]
  [minimum        : ScanExtreme]
  [maximum        : ScanExtreme]
  [layouts        : RecordLayouts])

(define-effect IndexCorrupt #:abort)
(define-effect IndexInterrupt #:abort)

(define-effect (SqlAggInterrupt) -> bool #:call)

(define-fn (scan-aggregate-new) -> ScanAggregate
  (let ([empty (bv-cell-null)])
    (set-field! empty tag 0)
    (ScanAggregate -1 0 0 #f #f #f 0 #f #f 0 0 (sum-new) (bv-cell-null)
                   (ScanExtreme empty (bytes-empty)) (ScanExtreme empty (bytes-empty))
                   (record-layouts-new))))

(define-fn (take-extreme! [dst : (Mut ScanExtreme)] [v : BvCell] [want-max : bool]
                          [payload : (Ref Bytes)] [scratch : (Ref Bytes)]) -> Unit #:inline always
  (let* ([prev (field dst value)]
         [take? (or (= (field prev tag) 0)
                    (with-view ([sl dst -> slab])
                      (let ([r (bv-agg-cmp-vs-best v prev 0 payload payload scratch payload sl)])
                        (if want-max (> r 0) (< r 0)))))])
    (when take?
      (let ([best (with-view #:mut ([sl dst -> slab])
                    (bytes-clear! sl)
                    (bv-cell-materialize! v sl payload payload scratch payload))])
        (set-field! dst value best)))))

(define-fn (aggregate-extrema! [a : (Mut ScanAggregate)] [v : BvCell]
                               [payload : (Ref Bytes)] [scratch : (Ref Bytes)]) -> Unit #:inline always
  (when (field a min-values)
    (with-view #:mut ([lo a -> minimum]) (take-extreme! lo v #f payload scratch)))
  (when (field a max-values)
    (with-view #:mut ([hi a -> maximum]) (take-extreme! hi v #t payload scratch))))

(define-fn (aggregate-value! [a : (Mut ScanAggregate)] [v : BvCell]
                             [payload : (Ref Bytes)] [scratch : (Ref Bytes)]) -> Unit #:inline always
  (unless (= (field v tag) 5)
    (set-field! a count (+ (field a count) 1))
    (when (field a sum-values)
      (with-view #:mut ([s a -> sum])
        (bv-sum-cell! s v payload payload scratch payload)))
    (when (or (field a min-values) (field a max-values))
      (aggregate-extrema! a v payload scratch))))

(define-fn (aggregate-expression! [a : (Mut ScanAggregate)] [v : BvCell]
                                  [payload : (Ref Bytes)] [scratch : (Ref Bytes)]) -> Unit #:inline never
  (let* ([c (field a constant)]
         [rev (field a constant-first)]
         [r (bv-cell-arithmetic (field a op) (if rev c v) (if rev v c)
                                payload payload scratch payload)])
    (aggregate-value! a r payload scratch)))

(define-fn (aggregate-cell! [a : (Mut ScanAggregate)] [v : BvCell]
                            [payload : (Ref Bytes)] [scratch : (Ref Bytes)]) -> Unit #:inline always
  (if (= (field a op) 0)
      (aggregate-value! a v payload scratch)
      (aggregate-expression! a v payload scratch)))

;; Table spans borrow the row payload pinned by the scan. Only saved
;; TEXT/BLOB extrema are copied. A transaction must finish registering
;; its tracked range even if decoding or an interrupt stops evaluation.
(define-fn (table-aggregate-row! [a : (Mut ScanAggregate)] [scratch : (Mut Bytes)]
                                 [key : i64] [payload : (Ref Bytes)]
                                 [off : u64] [len : u64]) -> Unit
  #:effects (SqlAggInterrupt)
  (let ([rows (field a rows)])
    (cond
      [(< rows 0) (void)]
      [(and (= (bitand rows 63) 0) (perform SqlAggInterrupt))
       (set-field! a rows -9)]
      [else
       (set-field! a rows (+ rows 1))
       (let ([column (field a column)])
         (if (= column -2)
             (aggregate-cell! a (bv-cell-int key) payload scratch)
             (bytes-with-slice #:types (Unit) payload
               (lambda ([p : (Ref (Slice u8 n))] [n : u64])
                 (if (and (<= off n) (<= len (- n off)))
                     (let-view ([rec (sub-slice p off len)])
                       (let* ([mask (record-column-mask column)]
                              [steady (and (!= mask 0)
                                           (with-view ([ls a -> layouts]) (record-layouts-steady? ls)))]
                              [base (if steady
                                        (with-view #:mut ([ls a -> layouts])
                                          (record-locate! ls mask rec len))
                                        NO_LAYOUT)]
                              [c (with-view ([ls a -> layouts]) (record-column ls base (zext u64 column)))]
                              [kind (field c kind)]
                              [v (cond
                                   [(= kind COLUMN_INT) (bv-cell-int (record-int rec len c))]
                                   [(= kind COLUMN_REAL) (bv-cell-real (record-real rec len c))]
                                   [(or (= kind COLUMN_NULL) (and (!= base NO_LAYOUT) (= kind COLUMN_MISSING)))
                                    (bv-cell-null)]
                                   [(!= base NO_LAYOUT)
                                    (let ([cell (record-cell rec len c scratch)])
                                      (if (or (= (field cell tag) 3) (= (field cell tag) 4))
                                          (BvCell (field cell tag) (field cell slab-id) (field cell subtype) 0
                                                  (field cell num) (+ off (field cell off)) (field cell len))
                                          cell))]
                                   [else (bv-decode-table-column! rec len off (zext u64 column) scratch)])])
                         (if (= (field v tag) 0)
                             (set-field! a rows -11)
                             (aggregate-cell! a v payload scratch))))
                     (set-field! a rows -11))))))])))

;; A normal numeric component is ten bytes. A large integer can have an
;; extra eight-byte payload. Always check the discriminator before advancing.
(define-fn (compact-number? [k : (Ref (Slice u8 n))] [n : u64]
                            [pos : u64] [desc : bool]) -> bool #:inline always
  (and (<= pos n) (>= (- n pos) 10)
       (= (bv-idx-kbyte k n pos desc) #x10)
       (= (bv-idx-kbyte k n (+ pos 9) desc) #x80)))

(define-fn (index-column-start [k : (Ref (Slice u8 n))] [n : u64]
                               [column : u32] [desc-mask : u32]) -> u64 #:inline never
  (loop ([left : u32 column] [mask : u32 desc-mask] [pos : u64 0])
    #:invariant (<= pos n)
    (if (= left 0)
        pos
        (let ([len (bv-idx-col-len-at k n pos (!= (bitand mask 1) 0))])
          (if (or (= len 0) (> len (- n pos)))
              n
              (recur (- left 1) (shr mask 1) (+ pos len)))))))

;; Exceptional storage classes still use the same cell decoder and numeric
;; conversions as Volcano. Scratch is reused and only grows on an escaped
;; or descending string. No partial query is ever replayed on another root.
(define-fn (aggregate-wide-key! [a : (Mut ScanAggregate)] [scratch : (Mut Bytes)]
                                [payload : (Ref Bytes)] [off : u64]
                                [k : (Ref (Slice u8 n))] [n : u64]
                                [pos : u64] [desc : bool]) -> bool #:inline never
  (bytes-clear! scratch)
  (let ([dec (bv-decode-idx-col-at! k n pos off desc (field a affinity) #f scratch)])
    (if (not (field dec ok))
        #f
        (begin
          (aggregate-cell! a (field dec cell) payload scratch)
          #t))))

;; Specialize compact numeric keys by operation. Mode 0 evaluates a
;; general cell (expressions and extrema), 1 only counts, 2 accumulates
;; REALs, and 3 preserves the distinction between INTEGER and REAL.
;; All modes use the shared decoder for other storage classes.
(define-fn (aggregate-key! [a : (Mut ScanAggregate)] [scratch : (Mut Bytes)]
                           [payload : (Ref Bytes)] [off : u64]
                           [k : (Ref (Slice u8 n))] [n : u64]
                           [column : u32] [desc-mask : u32] [desc : bool] [mode : u8]) -> bool
  #:inline always
  (let ([pos : u64 (cond
                     [(= column 0) 0]
                     [(and (= column 1) (compact-number? k n 0 (!= (bitand desc-mask 1) 0))) 10]
                     [else (index-column-start k n column desc-mask)])])
    (if (likely (and (<= pos n) (>= (- n pos) 10) (compact-number? k n pos desc)))
        (begin
          (cond
            [(= mode 1) (set-field! a count (+ (field a count) 1))]
            [(= mode 2)
             (set-field! a count (+ (field a count) 1))
             (with-view #:mut ([s a -> sum])
               (sum-add-real! s (bv-idx-real k n (+ pos 1) desc)))]
            [else
             (let* ([d (bv-idx-real k n (+ pos 1) desc)]
                    [int? (and (!= (field a affinity) 4)
                               (f>= d -9223372036854775808.0) (f< d 9223372036854775808.0)
                               (f= (i64->f64 (f64->i64 d)) d))])
               (when (and int? (f= d -9223372036854775808.0))
                 (set-field! a needs-table #t))
               (if (= mode 3)
                   (begin
                     (set-field! a count (+ (field a count) 1))
                     (with-view #:mut ([s a -> sum])
                       (if int? (sum-add-int! s (f64->i64 d)) (sum-add-real! s d))))
                   (aggregate-cell! a (if int? (bv-cell-int (f64->i64 d)) (bv-cell-real d))
                                    payload scratch)))])
          #t)
        (aggregate-wide-key! a scratch payload off k n pos desc))))

(define-fn (aggregate-interval! [a : (Mut ScanAggregate)] [scratch : (Mut Bytes)]
                                [leaf : (Ref KLeafNode)] [start : u64] [end : u64]
                                [p : (Ref (Slice u8 n))] [n : u64]
                                [column : u32] [mask : u32] [mode : u8]) -> bool
  #:inline always
  #:requires (and (<= start end) (<= end 64) (< column 32))
  (with-view ([payload leaf -> key-payload] [offsets leaf -> key-offs array-slice]
              [lens leaf -> key-lens array-slice])
    (let ([desc (!= (bitand (shr mask column) 1) 0)])
      (loop ([i : u64 start])
        (if (< i end)
            (let ([off (zext u64 (slice-ref offsets i))]
                  [len (zext u64 (slice-ref lens i))])
              (and (<= off n) (<= len (- n off))
                   (let-view ([k (sub-slice p off len)])
                     (aggregate-key! a scratch payload off k len column mask desc mode))
                   (recur (+! i 1))))
            #t)))))

(define-fn (index-aggregate-block! [a : (Mut ScanAggregate)] [scratch : (Mut Bytes)]
                                   [leaf : (Ref KLeafNode)] [start : u64] [end : u64]) -> Unit
  #:effects (KEmitKeySpan IndexCorrupt IndexInterrupt SqlAggInterrupt)
  (when (or (> start end) (> end 64)) (perform IndexCorrupt))
  (if (< (field a column) 0)
      (with-view ([payload leaf -> key-payload] [offsets leaf -> key-offs array-slice]
                  [lens leaf -> key-lens array-slice] [ids leaf -> rowids array-slice])
        (let ([n (bytes-len payload)])
          (loop ([i : u64 start])
            (when (< i end)
              (let ([off (zext u64 (slice-ref offsets i))]
                    [len (zext u64 (slice-ref lens i))])
                (when (or (> off n) (> len (- n off))) (perform IndexCorrupt))
                (perform KEmitKeySpan payload off len (slice-ref ids i)))
              (recur (+! i 1))))))
      (let ([column (zext u32 (field a column))]
            [mask (field a desc-mask)])
        (when (perform SqlAggInterrupt)
          (perform IndexInterrupt))
        ;; A literal mode at each call site lets LLVM remove the inner
        ;; dispatch even when PGO training mostly exercises one path.
        (with-view ([payload leaf -> key-payload])
          (unless
              (bytes-with-slice #:types (bool) payload
                (lambda ([p : (Ref (Slice u8 n))] [n : u64])
                  (cond
                    [(or (> start end) (> end 64) (>= column 32)) #f]
                    [(or (field a min-values) (field a max-values) (!= (field a op) 0))
                     (aggregate-interval! a scratch leaf start end p n column mask 0)]
                    [(not (field a sum-values))
                     (aggregate-interval! a scratch leaf start end p n column mask 1)]
                    [(= (field a affinity) 4)
                     (aggregate-interval! a scratch leaf start end p n column mask 2)]
                    [else (aggregate-interval! a scratch leaf start end p n column mask 3)])))
            (perform IndexCorrupt))))))
