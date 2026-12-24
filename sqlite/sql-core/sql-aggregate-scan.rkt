#lang bedrock

;; Index aggregates can often read the first column from the key. If
;; storage-class information or the original spelling was lost, look up
;; the selected record using the same transaction and read only that field.
(require bedrock/std/vec "../storage/btree.rkt" "../common/bytes.rkt" "../storage/kbtree.rkt"
         (only-in "sql-results.rkt" SqlResultCell SqlResultRow SqlResultRows
                  sql-results-reserve! sql-results-push!)
         (only-in "sql-stats.rkt" sql-loose-skip?)
         "../storage/mvcc.rkt" "sql-aggregate.rkt" "../runtime/volcano-expr.rkt"
         (only-in "../runtime/aggregate-scan.rkt" SqlAggInterrupt IndexCorrupt IndexInterrupt)
         (only-in "sql-aggregate-plan.rkt" SqlAggFilter sql-agg-filter-new sql-agg-filter-active?
                  sql-agg-filter-mask sql-agg-match)
         (only-in "../runtime/record-layout.rkt" record-locate! record-partial record-column-mask NO_LAYOUT)
         (only-in "../runtime/sql-rows.rkt" SqlCollate)
         (only-in "../runtime/funcs.rkt" AGG_COUNT_STAR) (only-in "sql-range.rkt" PkRange))
(provide SqlColumn sql-engine-column! sql-engine-column-nonobj! sql-tx-column! sql-engine-kcolumn! sql-engine-kcolumn-nonobj! sql-tx-kcolumn! sql-engine-point! sql-tx-point!
         sql-engine-records! sql-engine-records-obj! sql-tx-records!
         sql-engine-range! sql-engine-range-obj! sql-tx-range!
         sql-engine-keys! sql-engine-keys-obj! sql-tx-keys!
         SqlCountPlan sql-count-plan! sql-count-index! sql-engine-count sql-tx-count
         SqlLooseProjection sql-loose-item! sql-loose-column? sql-skip-literal! sql-skip-rows!
         SqlSkipSpec SqlSkip SqlSkipIndex sql-skip-new sql-skip-default!
         sql-skip-index! sql-loose-index!
         sql-skip-len sql-skip-take! sql-engine-skip! sql-tx-skip! AggregatePrefix
         SqlExtrema SqlExtremeInfo sql-extrema-new sql-extrema-table! sql-extrema-count!
         sql-extrema-index! sql-extrema-default! sql-extrema-info! sql-extrema-snapshot?
         sql-engine-extrema! sql-tx-extrema! sql-extrema-take! sql-extrema-row!)

(define-struct SqlColumn #:layout c [table-id : u32] [cols : i32] [pk : i32] [column : i32])

;; The type decoder appends a trailing NUL for TEXT/BLOB values. Transfer
;; the freshly built bytes and keep that NUL outside their logical length.
(define-fn (unpack-cell! [out : (Mut SqlAggResult)] [cell : BvCell]) -> Unit
  (set-field! out tag (field cell tag))
  (set-field! out subtype (field cell subtype))
  (set-field! out i (field cell ival))
  (set-field! out f (field cell fval))
  (with-view #:mut ([buf out -> data]) (bytes-truncate! buf (field cell len))))

;; 1 is a decoded value, 2 a physically absent column eligible for an
;; ALTER default, and 0 a missing row. Errors use negative SQLite codes.
(define-fn (record-column! [spec : SqlColumn] [rowid : i64] [out : (Mut SqlAggResult)]
                           [rec : (Ref (Slice u8 n))] [n : u64]) -> i32
  (let* ([cols (zext u64 (field spec cols))] [ci (zext u64 (field spec column))]
         [info (RecordInfo -1 -1 0 0 0)] [cells (array-repeat (bv-cell-null) 64)])
    (when (or (> cols 64) (>= ci cols)) (return -11))
    (let ([end (let-view #:mut ([all (array-slice cells)])
                 (let-view #:mut ([dst (sub-slice all 0 cols)])
                   (with-view #:mut ([buf out -> data])
                     (bv-decode-record! rec n rowid (field spec pk) (shl 1 ci)
                                        0 #t buf dst cols info))))])
      (cond [(> end cols) -11]
            [(>= ci end) 2]
            [else
             (let-view ([all (array-slice cells)])
               (unpack-cell! out (slice-ref all ci)))
             1]))))

(define-fn (column-span! [spec : SqlColumn] [rowid : i64] [out : (Mut SqlAggResult)]
                         [buf : (Ref Bytes)] [off : u64] [len : u64]) -> i32
  #:requires (and (<= off (field (field buf data) len))
                  (<= len (- (field (field buf data) len) off)))
  (let-view ([(xs _n) (bytes-slice buf)])
    (let-view ([rec (sub-slice xs off len)]) (record-column! spec rowid out rec len))))

(define-struct ColumnRead #:layout c [code : i32])

(define-fn (sql-engine-column! [eng : (Ref DbEngine)] [spec : SqlColumn]
                               [rowid : i64] [out : (Mut SqlAggResult)]) -> i32
  (mut-set! out (null-result))
  (when (= (field spec column) (field spec pk))
    (set-field! out tag 1)
    (set-field! out i rowid)
    (return 1))
  (let ([r (ColumnRead -11)])
    (handle
      (if (handle (db-engine-get-span-fast eng (field spec table-id) rowid)
            [(EmitValSpan buf off len) (set-field! r code (column-span! spec rowid out buf off len))])
          (field r code) 0)
      [(TableNotFound) -1])))

(define-fn (sql-engine-column-nonobj! [eng : (Ref DbEngine)] [spec : SqlColumn]
                                      [rowid : i64] [out : (Mut SqlAggResult)]) -> i32
  (mut-set! out (null-result))
  (when (= (field spec column) (field spec pk))
    (set-field! out tag 1)
    (set-field! out i rowid)
    (return 1))
  (let ([r (ColumnRead -11)])
    (handle
      (if (handle (db-engine-get-span-nonobj eng (field spec table-id) rowid)
            [(EmitValSpan buf off len) (set-field! r code (column-span! spec rowid out buf off len))])
          (field r code) 0)
      [(TableNotFound) -1])))

(define-fn (sql-tx-column! [tx : (Mut TxState)] [spec : SqlColumn]
                           [rowid : i64] [out : (Mut SqlAggResult)]) -> i32
  (mut-set! out (null-result))
  (when (= (field spec column) (field spec pk))
    (set-field! out tag 1)
    (set-field! out i rowid)
    (return 1))
  (let ([r (ColumnRead -11)])
    (handle
      (if (handle (tx-get-span tx (field spec table-id) rowid)
            [(EmitValSpan buf off len) (set-field! r code (column-span! spec rowid out buf off len))])
          (field r code) 0)
      [(TableNotFound) -1])))

(define-fn (sql-engine-kcolumn! [eng : (Ref DbEngine)] [spec : SqlColumn] [cid : u32]
                                [pk : (Ref (Slice u8 n))] [n : u64]
                                [out : (Mut SqlAggResult)]) -> i32
  (mut-set! out (null-result))
  (let ([r (ColumnRead -11)] [key (bytes-from-slice pk n)])
    (handle
      (if (handle (db-engine-idx-get-span-fast eng cid key)
            [(KEmitValSpan buf off len) (set-field! r code (column-span! spec 0 out buf off len))])
          (field r code) 0)
      [(TableNotFound) -1])))

(define-fn (sql-engine-kcolumn-nonobj! [eng : (Ref DbEngine)] [spec : SqlColumn] [cid : u32]
                                       [pk : (Ref (Slice u8 n))] [n : u64]
                                       [out : (Mut SqlAggResult)]) -> i32
  (mut-set! out (null-result))
  (let ([r (ColumnRead -11)] [key (bytes-from-slice pk n)])
    (handle
      (if (handle (db-engine-idx-get-span-nonobj eng cid key)
            [(KEmitValSpan buf off len) (set-field! r code (column-span! spec 0 out buf off len))])
          (field r code) 0)
      [(TableNotFound) -1])))

(define-fn (sql-tx-kcolumn! [tx : (Mut TxState)] [spec : SqlColumn] [cid : u32]
                            [pk : (Ref (Slice u8 n))] [n : u64]
                            [out : (Mut SqlAggResult)]) -> i32
  (mut-set! out (null-result))
  (let ([r (ColumnRead -11)] [key (bytes-from-slice pk n)])
    (handle
      (if (handle (tx-idx-get-span tx cid key)
            [(KEmitValSpan buf off len) (set-field! r code (column-span! spec 0 out buf off len))])
          (field r code) 0)
      [(TableNotFound) -1])))

;; Loose scans emit one row per leading key. Composite scans count only
;; a suffix interval within each such group and accumulate it immediately.
(define-struct SqlSkipSpec #:layout c
  [column : SqlColumn] [index-id : u32] [desc : bool] [lossless : bool]
  [affinity : u8] [need-count : bool] [need-value : bool])

(define-struct SqlSkipIndex #:layout c
  [slot : i32] [index-id : u32] [column : i32] [width : i32] [ndv : u64] [total : u64]
  [affinity : u8] [desc : bool] [lossless : bool] [empty : bool])

(define-struct PrefixGroup #:layout c [count : i64] [value : SqlAggResult])
(define-struct SqlSkip #:layout c
  [spec : SqlSkipSpec] [fallback : SqlAggResult] [low : Bytes] [high : Bytes]
  [groups : (Vec PrefixGroup)] [best : SqlSkipIndex] [literals : (Vec SqlAggResult)] [bound : u32])

(define-fn (sql-skip-new [spec : SqlSkipSpec]) -> SqlSkip
  (SqlSkip spec (null-result) (bytes-empty) (bytes-empty) (vec-new #:types (PrefixGroup))
           (SqlSkipIndex -1 0 -1 0 0 0 0 #f #f #f) (vec-new #:types (SqlAggResult)) 0))

(define-fn (prefer-skip? [best : SqlSkipIndex] [cand : SqlSkipIndex] [counted : bool]
                         [ordered : bool] [desc : bool]) -> bool
  (cond [(< (field best slot) 0) #t]
        [(and counted (!= (field cand ndv) (field best ndv))) (< (field cand ndv) (field best ndv))]
        [(!= (field cand lossless) (field best lossless)) (field cand lossless)]
        [(!= (field cand width) (field best width)) (< (field cand width) (field best width))]
        [else (and ordered (= desc (field cand desc)) (!= desc (field best desc)))]))

(define-fn (sql-loose-index! [best : (Mut SqlSkipIndex)] [cand : SqlSkipIndex]
                              [ordered : bool] [desc : bool]) -> Unit
  (let ([ndv (field cand ndv)] [total (field cand total)])
    (when (and (sql-loose-skip? total ndv)
               (prefer-skip? (deref best) cand #f ordered desc))
      (mut-set! best cand))))

;; Take ownership of the bound buffers on every branch. An inferior
;; candidate is discarded and a new winner replaces both bounds together.
(define-fn (sql-skip-index! [s : (Mut SqlSkip)] [cand : SqlSkipIndex]
                            [lo : (Mut Bytes)] [hi : (Mut Bytes)]) -> Unit
  (let ([low (Bytes (replace-field! lo data (vec-new #:types (u8))))]
        [high (Bytes (replace-field! hi data (vec-new #:types (u8))))])
    (when (prefer-skip? (field s best) cand #t #f #f)
      (set-field! s best cand)
      (set-field! s low low)
      (set-field! s high high)
      (with-view #:mut ([spec s -> spec])
        (set-field! spec index-id (field cand index-id))
        (set-field! spec desc (field cand desc))
        (set-field! spec affinity (field cand affinity))
        (set-field! spec lossless (field cand lossless))
        (with-view #:mut ([column spec -> column])
          (set-field! column column (field cand column)))))))

(define-fn (sql-skip-default! [s : (Mut SqlSkip)] [tag : i32] [subtype : u8]
                               [i : i64] [f : f64] [data : (Ref (Slice u8 n))] [n : u64]) -> Unit
  (with-view #:mut ([v s -> fallback]) (save-value! v tag subtype i f data n)))

(define-fn (sql-skip-len [s : (Ref SqlSkip)]) -> u64
  (with-view ([gs s -> groups]) (vec-len gs)))

(define-fn (sql-skip-take! [s : (Mut SqlSkip)] [row : u64] [reverse : bool]
                            [out : (Mut SqlAggResult)]) -> i64
  (with-view #:mut ([gs s -> groups])
    (let-view ([(xs n) (vec-mut-slice gs)])
      (let ([i (if reverse (- (- n 1) row) row)])
        (if (and (< row n) (< i n))
            (let-view #:mut ([g (slice-at xs i)])
              (mut-set! out (replace-field! g value (null-result)))
              (field g count))
            -1)))))

;; A loose scan projects only group keys, COUNT(*) and literals. Use
;; the same column mask for ORDER BY validation and value ownership.
(define-struct SqlLooseProjection #:layout c
  [width : i32] [columns : u32] [counts : u32])

(define-fn (sql-loose-item! [p : (Mut SqlLooseProjection)] [column : bool] [id : u32]
                            [distinct : bool] [literal : bool]) -> bool
  (let ([i (field p width)])
    (when (or (< i 0) (>= i 16)) (return #f))
    (let ([bit : u32 (shl 1 (zext u32 i))])
      (cond [column (set-field! p columns (bitor (field p columns) bit))]
            [(and (not distinct) (= id (AGG_COUNT_STAR)))
             (set-field! p counts (bitor (field p counts) bit))]
            [(not literal) (return #f)]))
    (set-field! p width (+ i 1))
    #t))

(define-fn (sql-loose-column? [p : (Ref SqlLooseProjection)] [ordinal : i64]) -> bool
  (and (> ordinal 0) (<= ordinal 16) (<= ordinal (sext i64 (field p width)))
       (!= (bitand (field p columns) (shl 1 (trunc u32 (- ordinal 1)))) 0)))

;; Bind literals in select-list order. Their bytes remain valid even
;; after the parser releases the statement's input buffers.
(define-fn (sql-skip-literal! [s : (Mut SqlSkip)] [col : u64]
                              [tag : i32] [subtype : u8] [i : i64] [f : f64]
                              [data : (Ref (Slice u8 n))] [n : u64]) -> bool
  (when (>= col 16) (return #f))
  (let ([len (with-view ([xs s -> literals]) (vec-len xs))])
    (when (> len col) (return #f))
    (let ([v (null-result)])
      (save-value! v tag subtype i f data n)
      (with-view #:mut ([xs s -> literals])
        (for-index ([_j (- col len)]) (vec-push! xs (null-result)))
        (vec-push! xs v)))
    (set-field! s bound (bitor (field s bound) (shl 1 (trunc u32 col))))
    #t))

(define-fn (copy-output! [out : (Mut SqlAggResult)] [v : (Ref SqlAggResult)]) -> Unit
  (with-view ([buf v -> data])
    (let-view ([(data n) (bytes-slice buf)])
      (save-value! out (field v tag) (field v subtype) (field v i) (field v f) data n))))

;; Emit cells left to right. Earlier occurrences copy a repeated group
;; value, while its last use takes the original allocation.
(define-fn (sql-skip-output! [s : (Mut SqlSkip)] [p : (Ref SqlLooseProjection)]
                             [row : u64] [col : u64] [reverse : bool]
                             [out : (Mut SqlAggResult)]) -> bool
  (when (or (>= col 16) (<= (field p width) 0) (>= col (zext u64 (field p width))))
    (return #f))
  (with-view #:mut ([gs s -> groups] [vs s -> literals])
    (let-view ([(xs n) (vec-mut-slice gs)] [(values len) (vec-slice vs)])
      (let* ([index (if reverse (- (- n 1) row) row)] [shift (trunc u32 col)]
             [columns (shr (field p columns) shift)])
        (and (< row n) (< index n)
             (let-view #:mut ([g (slice-at xs index)])
               (cond
                 [(= columns 1) (mut-set! out (replace-field! g value (null-result))) #t]
                 [(!= (bitand columns 1) 0)
                  (with-view ([v g -> value]) (copy-output! out v)) #t]
                 [(!= (bitand (shr (field p counts) shift) 1) 0)
                  (mut-set! out (SqlAggResult 1 0 (field g count) 0.0 (bytes-empty))) #t]
                 [(< col len) (let-view ([v (slice-at values col)]) (copy-output! out v)) #t]
                 [else #f])))))))

(define-fn (valid-output? [s : (Ref SqlSkip)] [p : (Ref SqlLooseProjection)]) -> bool
  (let ([counts (field p counts)] [cols (field p columns)] [width (field p width)]
        [lits (field s bound)])
    (and (> width 0) (<= width 16)
         (= (bitand counts cols) 0)
         (= (bitand lits (bitor counts cols)) 0)
         (= (bitor lits (bitor counts cols)) (- (shl 1 (zext u32 width)) 1)))))

;; Validate every source before consuming a key, including explicit NULL literals.
(define-fn (sql-skip-rows! [s : (Mut SqlSkip)] [p : (Ref SqlLooseProjection)]
                           [reverse : bool] [out : (Mut SqlResultRows)]) -> bool
  (unless (valid-output? s p) (return #f))
  (let ([n (sql-skip-len s)] [width (zext u64 (field p width))])
    (sql-results-reserve! out n)
    (for-index ([r n])
      (let ([values (vec-with-cap #:types (SqlResultCell) width)])
        (for-index ([i width])
          (let ([v (null-result)])
            (unless (sql-skip-output! s p r i reverse v) (return #f))
            (vec-push! values (sql-agg-cell v))))
        (let ([row (SqlResultRow (vec-into-boxed-slice values) 0 #f)])
          (sql-results-push! out row))))
    #t))

(define-struct IndexEdge #:layout c [bytes : Bytes] [rowid : i64])

;; Seeks and counts use either the live engine or one transaction. The
;; transaction handlers below preserve SSI registration on both reads.
(define-effect (AggregateSeek [iid : u32] [from : (Ref Bytes)] [end : (Ref Bytes)]
                           [last : bool] [key : (Mut IndexEdge)]) -> i32 #:call)
(define-effect (AggregateCount [iid : u32] [lo : (Ref Bytes)] [hi : (Ref Bytes)]) -> i64 #:call)
(define-effect (AggregateLookup [column : SqlColumn] [iid : u32] [key : (Ref IndexEdge)]
                             [out : (Mut SqlAggResult)]) -> i32 #:call)
(define-effect (AggregatePrefix [value : (Ref SqlAggResult)] [count : i64]) -> Unit #:call)

(define-fn (save-edge! [key : (Mut IndexEdge)] [src : (Ref Bytes)] [off : u64] [len : u64]
                        [rowid : i64]) -> Unit
  (set-field! key rowid rowid)
  (with-view #:mut ([buf key -> bytes])
    (bytes-clear! buf)
    (let ([n (bytes-len src)])
      (when (and (<= off n) (<= len (- n off))) (bytes-append-sub! buf src off len)))))

(define-fn (prefix-bounds! [s : (Ref SqlSkip)] [key : (Ref Bytes)] [composite : bool]
                           [next : (Mut Bytes)] [lo : (Mut Bytes)] [hi : (Mut Bytes)]) -> i32
  (let* ([desc (field (field s spec) desc)]
         [plen (let-view ([(k n) (bytes-slice key)]) (bv-idx-col-len-at k n 0 desc))])
    (when (or (= plen 0) (> plen (bytes-len key))) (return -2))
    (bytes-clear! lo)
    (bytes-append-sub! lo key 0 plen)
    (bytes-clear! hi)
    (bytes-append! hi lo)
    ;; Nine FF bytes follow every possible eight-byte rowid suffix.
    (for-index ([_i 9]) (bytes-push! hi #xff))
    (when (<= (bytes-cmp hi next) 0) (return -3))
    (bytes-clear! next)
    (bytes-append! next hi)
    (when composite
      (bytes-truncate! hi plen)
      (with-view ([l s -> low] [h s -> high])
        (bytes-append! lo l)
        (bytes-append! hi h)))
    0))

;; A multi-column key can have a different direction at each position.
;; Preserve the original table value when the key lost its spelling or
;; when the INTEGER/REAL encoding at -2^63 has two possible decodings.
(define-fn (edge-decode! [key : (Ref (Slice u8 n))] [n : u64] [position : u64]
                         [directions : u64] [affinity : u8] [out : (Mut SqlAggResult)]) -> i32
  (loop ([col : u64 0] [pos : u64 0])
    (when (>= col 64) (return -2))
    (let ([desc (!= (bitand directions (shl 1 col)) 0)])
      (if (< col position)
          (let ([len (bv-idx-col-len-at key n pos desc)])
            (if (or (= len 0) (> pos n) (> len (- n pos))) -2
                (recur (+ col 1) (+ pos len))))
          (let* ([dec (with-view #:mut ([buf out -> data])
                        (bv-decode-idx-col-at! key n pos 0 desc affinity #t buf))]
                 [cell (field dec cell)])
            (cond [(not (field dec ok)) -2]
                  [(bv-idx-needs-row? cell) 1]
                  [else (unpack-cell! out cell) 0]))))))

(define-fn (index-value! [column : SqlColumn] [iid : u32] [position : u64] [directions : u64]
                          [affinity : u8] [lossless : bool] [fallback : (Ref SqlAggResult)]
                          [key : (Ref IndexEdge)] [out : (Mut SqlAggResult)]) -> i32
  #:effects (AggregateLookup)
  (when lossless
    (let ([rc (with-view ([buf key -> bytes])
                (let-view ([(k n) (bytes-slice buf)])
                  (edge-decode! k n position directions affinity out)))])
      (when (<= rc 0) (return rc))))
  (let ([rc (perform AggregateLookup column iid key out)])
    (when (< rc 0) (return (if lossless -2 (if (= rc -11) -11 -5))))
    (when (= rc 2)
      (with-view ([buf fallback -> data])
        (let-view ([(p n) (bytes-slice buf)])
          (save-value! out (field fallback tag) (field fallback subtype)
                       (field fallback i) (field fallback f) p n))))
    (if lossless 1 0)))

(define-fn (prefix-value! [s : (Ref SqlSkip)] [key : (Ref IndexEdge)]
                          [out : (Mut SqlAggResult)]) -> i32
  #:effects (AggregateLookup)
  (let ([spec (field s spec)])
    (with-view ([fallback s -> fallback])
      (index-value! (field spec column) (field spec index-id) 0 (if (field spec desc) 1 0)
                    (field spec affinity) (field spec lossless) fallback key out))))

(define-fn (ambiguous-prefix? [v : (Ref SqlAggResult)]) -> bool
  (or (and (= (field v tag) 1) (= (field v i) -9223372036854775808))
      (and (= (field v tag) 2) (f= (field v f) -9223372036854775808.0))))

(define-fn (scan-prefixes! [s : (Mut SqlSkip)] [composite : bool] [total : i64]) -> i32
  #:effects (AggregateSeek AggregateCount AggregateLookup AggregatePrefix)
  (with-view #:mut ([gs s -> groups]) (vec-truncate! gs 0))
  (let* ([spec (field s spec)] [iid (field spec index-id)] [need-count (field spec need-count)]
         [next (bytes-empty)] [end (bytes-from-u8 #xff)]
         [key (IndexEdge (bytes-empty) 0)] [lo (bytes-empty)] [hi (bytes-empty)])
    (when composite (for-index ([_i 8]) (bytes-push! end #xff)))
    (loop ([seen : i64 0])
      (let ([rc (perform AggregateSeek iid next end #f key)])
        (when (<= rc 0) (return rc)))
      (let ([rc (with-view ([buf key -> bytes]) (prefix-bounds! s buf composite next lo hi))])
        (when (< rc 0) (return rc)))
      (let* ([count : i64 (if (or composite need-count) (perform AggregateCount iid lo hi) 0)]
             [done (+ seen count)])
        (when (< count 0) (return -4))
        (when (or (not composite) (> count 0))
          (let ([v (null-result)])
            (when (field spec need-value)
              (let ([rc (prefix-value! s key v)])
                (when (< rc 0) (return rc)))
              ;; A counted prefix cannot distinguish INTEGER and REAL at
              ;; -2^63. Discard the partial sum and use the ordinary scan.
              (when (and composite (= (field spec affinity) 3) (ambiguous-prefix? v))
                (return -6)))
            (if composite
                (perform AggregatePrefix v count)
                (with-view #:mut ([gs s -> groups]) (vec-push! gs (PrefixGroup count v))))))
        (if (and (>= total 0) (>= done total)) 0 (recur done))))))

(define-fn (engine-edge! [eng : (Ref DbEngine)] [iid : u32] [from : (Ref Bytes)]
                         [end : (Ref Bytes)] [last : bool] [key : (Mut IndexEdge)]) -> i32
  (handle
    (if (handle (db-engine-idx-range-edge-span-fast eng iid from end last)
          [(KEmitKeySpan buf off len rowid) (save-edge! key buf off len rowid)])
        1 0)
    [(TableNotFound) -1]))

(define-fn (tx-edge! [tx : (Mut TxState)] [iid : u32] [from : (Ref Bytes)]
                     [end : (Ref Bytes)] [last : bool] [key : (Mut IndexEdge)]) -> i32
  (handle
    (if (handle (tx-idx-range-edge-span tx iid from end last)
          [(KEmitKeySpan buf off len rowid) (save-edge! key buf off len rowid)])
        1 0)
    [(TableNotFound) -1]))

(define-fn (lookup-engine-edge! [eng : (Ref DbEngine)] [column : SqlColumn] [iid : u32]
                                [key : (Ref IndexEdge)] [out : (Mut SqlAggResult)]) -> i32
  (let ([cid (db-engine-table-clustered-idx eng (field column table-id))])
    (if (< cid 0)
        (sql-engine-column! eng column (field key rowid) out)
        (let ([cid-u (zext u32 cid)])
          (with-view ([buf key -> bytes])
            (let-view ([(p n) (bytes-slice buf)])
              (if (= iid cid-u)
                  (sql-engine-kcolumn! eng column cid-u p n out)
                  (let ([rid (field key rowid)])
                    (if (and (>= rid 0) (<= (zext u64 rid) n))
                        (let* ([pko (zext u64 rid)] [plen (- n pko)])
                          (let-view ([pk (sub-slice p pko plen)])
                            (sql-engine-kcolumn! eng column cid-u pk plen out)))
                        -11)))))))))

(define-fn (lookup-tx-edge! [tx : (Mut TxState)] [column : SqlColumn] [iid : u32]
                            [key : (Ref IndexEdge)] [out : (Mut SqlAggResult)]) -> i32
  (let ([cid (tx-table-clustered-idx tx (field column table-id))])
    (if (< cid 0)
        (sql-tx-column! tx column (field key rowid) out)
        (let ([cid-u (zext u32 cid)])
          (with-view ([buf key -> bytes])
            (let-view ([(p n) (bytes-slice buf)])
              (if (= iid cid-u)
                  (sql-tx-kcolumn! tx column cid-u p n out)
                  (let ([rid (field key rowid)])
                    (if (and (>= rid 0) (<= (zext u64 rid) n))
                        (let* ([pko (zext u64 rid)] [plen (- n pko)])
                          (let-view ([pk (sub-slice p pko plen)])
                            (sql-tx-kcolumn! tx column cid-u pk plen out)))
                        -11)))))))))

(define-fn (sql-engine-skip! [eng : (Ref DbEngine)] [s : (Mut SqlSkip)] [composite : bool]) -> i32
  #:effects (AggregatePrefix)
  (let* ([spec (field s spec)]
         [total : i64 (if (and (not composite) (field spec need-count))
                          (db-engine-idx-count-fast eng (field spec index-id)) -1)])
    (handle (scan-prefixes! s composite total)
      [(AggregateSeek iid from end last key) (engine-edge! eng iid from end last key)]
      [(AggregateCount iid lo hi) (db-engine-idx-range-count-fast eng iid lo hi)]
      [(AggregateLookup column iid key out) (lookup-engine-edge! eng column iid key out)])))

(define-fn (sql-tx-skip! [tx : (Mut TxState)] [s : (Mut SqlSkip)] [composite : bool]) -> i32
  #:effects (AggregatePrefix)
  (handle (scan-prefixes! s composite -1)
    [(AggregateSeek iid from end last key) (tx-edge! tx iid from end last key)]
    [(AggregateCount iid lo hi) (tx-idx-range-count tx iid lo hi)]
    [(AggregateLookup column iid key out) (lookup-tx-edge! tx column iid key out)]))

;; Plan an ordered set of MIN, MAX and COUNT probes. The plan stores a
;; catalog slot for EXPLAIN and copies the metadata used by the executor.
;; It takes ownership of bound buffers from sql-bounds-finish!.
(define-struct SqlExtremeInfo #:layout c
  [index-id : u32] [slot : i32] [column : i32] [position : i32]
  [affinity : u8] [lossless : bool] [last : bool] [empty : bool])

(define-struct Extreme #:layout c
  [info : SqlExtremeInfo] [count : bool] [lower : i64] [upper : i64]
  [width : u64] [directions : u64] [low : Bytes] [high : Bytes]
  [fallback : SqlAggResult] [value : SqlAggResult])

(define-struct SqlExtrema #:layout c
  [table-id : u32] [cols : i32] [pk : i32] [full : bool] [items : (Vec Extreme)])

(define-fn (sql-extrema-new [tid : u32] [cols : i32] [pk : i32] [full : bool]) -> SqlExtrema
  (SqlExtrema tid cols pk full (vec-new #:types (Extreme))))

(define-fn (sql-extrema-table! [s : (Mut SqlExtrema)] [count : bool] [empty : bool]
                               [last : bool] [lo : i64] [hi : i64]) -> Unit
  (let ([info (SqlExtremeInfo 0 -1 -1 -1 0 #t last empty)])
    (with-view #:mut ([items s -> items])
      (vec-push! items (Extreme info count lo hi 0 0 (bytes-empty) (bytes-empty)
                                (null-result) (null-result))))))

(define-fn (sql-extrema-count! [s : (Mut SqlExtrema)] [iid : u32]
                               [lo : (Ref (Slice u8 n))] [n : u64]
                               [hi : (Ref (Slice u8 m))] [m : u64]) -> Unit
  (let ([info (SqlExtremeInfo iid 0 -1 -1 0 #t #f #f)])
    (with-view #:mut ([items s -> items])
      (vec-push! items (Extreme info #t 0 0 0 0 (bytes-from-slice lo n) (bytes-from-slice hi m)
                                (null-result) (null-result))))))

(define-fn (prefer-index? [candidate : SqlExtremeInfo] [width : u64] [prev : (Ref Extreme)]) -> bool
  (let ([lossless (field candidate lossless)] [current (field (field prev info) lossless)])
    (if (!= lossless current) lossless (< width (field prev width)))))

(define-fn (direction-mask [desc : (Ref (Slice bool n))] [n : u64]) -> u64
  (loop ([i : u64 0] [mask : u64 0])
    (if (and (< i n) (< i 64))
        (recur (+ i 1) (if (slice-ref desc i) (bitor mask (shl 1 i)) mask))
        mask)))

;; 2 marks the narrowest lossless candidate, 1 any usable candidate,
;; 0 an invalid index. Discarded bounds drop on every exit.
(define-fn (sql-extrema-index! [s : (Mut SqlExtrema)] [a : u64] [info : SqlExtremeInfo]
                               [desc : (Ref (Slice bool n))] [n : u64]
                               [lo : (Mut Bytes)] [hi : (Mut Bytes)]) -> i32
  (let* ([low (Bytes (replace-field! lo data (vec-new #:types (u8))))]
         [high (Bytes (replace-field! hi data (vec-new #:types (u8))))]
         [pos (zext u64 (field info position))] [ci (field info column)]
         [minimum : u64 (if (field s full) 1 (+ pos 1))])
    (when (or (< (field info slot) 0) (< ci 0) (>= ci (field s cols)) (>= pos n) (> n 64))
      (return 0))
    (with-view #:mut ([items s -> items])
      (let* ([len (vec-len items)]
             [take (or (= a len)
                       (and (< a len)
                            (let-view ([(xs size) (vec-slice items)])
                              (and (< a size)
                                   (let-view ([old (slice-at xs a)]) (prefer-index? info n old))))))])
        (when take
          (let ([item (Extreme info #f 0 0 n (direction-mask desc n) low high
                               (null-result) (null-result))])
            (if (= a len) (vec-push! items item) (ignore (vec-replace! items a item)))))
        (cond [(> a len) 0]
              [(and take (field info lossless) (= n minimum)) 2]
              [else 1])))))

(define-fn (sql-extrema-default! [s : (Mut SqlExtrema)] [a : u64] [tag : i32] [subtype : u8]
                                 [i : i64] [f : f64] [data : (Ref (Slice u8 n))] [n : u64]) -> Unit
  (with-view #:mut ([items s -> items])
    (let-view ([(xs len) (vec-mut-slice items)])
      (when (< a len)
        (let-view #:mut ([item (slice-at xs a)])
          (with-view #:mut ([v item -> fallback]) (save-value! v tag subtype i f data n)))))))

(define-fn (sql-extrema-info! [s : (Ref SqlExtrema)] [a : u64] [out : (Mut SqlExtremeInfo)]) -> bool
  (with-view ([items s -> items])
    (let-view ([(xs n) (vec-slice items)])
      (and (< a n)
           (let-view ([item (slice-at xs a)])
             (mut-set! out (field item info))
             (not (field item count)))))))

;; One primary edge is a single atomic read. Multiple probes and a
;; secondary edge that may consult the table require one pinned snapshot.
(define-fn (sql-extrema-snapshot? [s : (Ref SqlExtrema)]) -> bool
  (with-view ([items s -> items])
    (let-view ([(xs n) (vec-slice items)])
      (or (> n 1)
          (and (= n 1)
               (let-view ([item (slice-at xs 0)])
                 (and (not (field item count)) (>= (field (field item info) slot) 0)
                      (not (field (field item info) empty)))))))))

(define-fn (sql-extrema-take! [s : (Mut SqlExtrema)] [a : u64]
                              [out : (Mut SqlAggResult)]) -> bool
  (with-view #:mut ([items s -> items])
    (let-view ([(xs n) (vec-mut-slice items)])
      (and (< a n)
           (let-view #:mut ([item (slice-at xs a)])
             (mut-set! out (replace-field! item value (null-result)))
             #t)))))

(define-fn (sql-extrema-row! [s : (Mut SqlExtrema)] [row : (Mut SqlResultRow)]) -> bool
  (with-view #:mut ([items s -> items] [values row -> values])
    (let-view ([(xs n) (vec-mut-slice items)] [(out len) (boxed-slice-mut-view values)])
      (and (= len n)
           (begin
             (for-index ([i n])
               (when (< i len)
                 (let-view #:mut ([item (slice-at xs i)] [v (slice-at out i)])
                   (mut-set! v (sql-agg-cell (replace-field! item value (null-result)))))))
             #t)))))

(define-effect (TableCount [tid : u32] [full : bool] [lo : i64] [hi : i64]) -> i64 #:call)
(define-effect (TableEdge [tid : u32] [lo : i64] [hi : i64] [last : bool]
                          [out : (Mut SqlAggResult)]) -> i32 #:call)

;; Execution and EXPLAIN use the same decision about which counted
;; tree covers all predicates. A point with residual tests still needs
;; the record, even if the primary key estimate is one.
(define-struct SqlCountPlan #:layout c
  [table : u32] [index : u32] [lo : i64] [hi : i64]
  [full : bool] [primary : bool] [secondary : bool] [empty : bool]
  [clustered-idx : i32])

;; Request secondary index analysis only if it can change the strategy.
(define-fn (sql-count-plan! [out : (Mut SqlCountPlan)] [tid : u32] [pk : (Ref PkRange)]
                            [predicates : i32] [not-indexed : bool]) -> bool
  (let* ([full (= predicates 0)] [primary (and (not full) (field pk all-covered))]
         [point (field pk is-point)] [key (field pk point-key)])
    (mut-set! out (SqlCountPlan tid 0 (if point key (field pk lo)) (if point key (field pk hi))
                                 full primary #f (and primary (field pk empty-range)) -1))
    (not (or full primary point not-indexed))))

;; A partial index match can still drive a stream. Apply its normal
;; quarter-table cutoff without multiplying a possibly large estimate.
(define-fn (sql-count-index! [p : (Mut SqlCountPlan)] [iid : u32] [used : bool]
                             [covered : bool] [empty : bool] [forced : bool]
                             [estimate : i64] [total : i64]) -> bool
  (when (or (field p full) (field p primary)) (return #f))
  (set-field! p index iid)
  (set-field! p secondary (and used covered))
  (set-field! p empty empty)
  (and used (not covered) (not empty) (not forced) (>= total 64) (> estimate (/ total 4))))

(define-fn (probe-count [p : (Ref SqlCountPlan)] [lo : (Ref Bytes)] [hi : (Ref Bytes)]) -> i64
  #:effects (TableCount AggregateCount)
  (cond [(field p empty) 0]
        [(or (field p full) (field p primary))
         (perform TableCount (field p table) (field p full) (field p lo) (field p hi))]
        [(field p secondary) (perform AggregateCount (field p index) lo hi)]
        [else -1]))

(define-fn (sql-engine-count [eng : (Ref DbEngine)] [p : (Ref SqlCountPlan)]
                             [lo : (Ref Bytes)] [hi : (Ref Bytes)]) -> i64
  (handle (probe-count p lo hi)
    [(TableCount tid full first last)
     (if (and full (>= (field p clustered-idx) 0))
         (db-engine-idx-count-fast eng (zext u32 (field p clustered-idx)))
         (if full (db-engine-table-count-fast eng tid)
             (db-engine-table-range-count-fast eng tid first last)))]
    [(AggregateCount iid first last) (db-engine-idx-range-count-fast eng iid first last)]))

(define-fn (sql-tx-count [tx : (Mut TxState)] [p : (Ref SqlCountPlan)]
                         [lo : (Ref Bytes)] [hi : (Ref Bytes)]) -> i64
  (handle (probe-count p lo hi)
    [(TableCount tid full first last)
     (if (and full (>= (field p clustered-idx) 0))
         (tx-idx-count-tracked tx (zext u32 (field p clustered-idx)))
         (if full (tx-table-count-tracked tx tid) (tx-table-range-count tx tid first last)))]
    [(AggregateCount iid first last) (tx-idx-range-count tx iid first last)]))

(define-fn (save-integer! [out : (Mut SqlAggResult)] [i : i64]) -> Unit
  (set-field! out tag 1)
  (set-field! out i i))

(define-fn (probe-extreme! [tid : u32] [cols : i32] [pk : i32] [full : bool]
                           [item : (Mut Extreme)] [key : (Mut IndexEdge)]) -> i32
  #:effects (AggregateSeek AggregateCount AggregateLookup TableCount TableEdge)
  (let* ([info (field item info)] [primary (< (field info slot) 0)]
         [iid (field info index-id)] [last (field info last)]
         [lower (field item lower)] [upper (field item upper)])
    (set-field! item value (null-result))
    (cond
      [(field item count)
       (let ([count : i64
              (cond [(field info empty) 0]
                    [primary (perform TableCount tid full lower upper)]
                    [else (with-view ([lo item -> low] [hi item -> high])
                            (perform AggregateCount iid lo hi))])])
         (if (< count 0) -4
             (begin (with-view #:mut ([out item -> value]) (save-integer! out count)) 0)))]
      [(field info empty) 0]
      [primary
       (with-view #:mut ([out item -> value]) (perform TableEdge tid lower upper last out))]
      [else
       (let ([rc (with-view ([lo item -> low] [hi item -> high])
                   (perform AggregateSeek iid lo hi last key))]
             [column (SqlColumn tid cols pk (field info column))]
             [directions (field item directions)])
         (if (<= rc 0) rc
             (with-view ([fallback item -> fallback])
               (with-view #:mut ([out item -> value])
                 (index-value! column iid (zext u64 (field info position)) directions
                               (field info affinity) (field info lossless) fallback key out)))))])))

(define-fn (probe-all! [s : (Mut SqlExtrema)]) -> i32
  #:effects (AggregateSeek AggregateCount AggregateLookup TableCount TableEdge)
  (let ([tid (field s table-id)] [cols (field s cols)] [pk (field s pk)]
        [full (field s full)] [key (IndexEdge (bytes-empty) 0)])
    (with-view #:mut ([items s -> items])
      (let-view ([(xs n) (vec-mut-slice items)])
        (loop ([a : u64 0] [lookup : i32 0])
          (if (>= a n) lookup
              (let ([rc (let-view #:mut ([item (slice-at xs a)])
                          (probe-extreme! tid cols pk full item key))])
                (if (< rc 0) rc (recur (+ a 1) (if (> rc 0) rc lookup))))))))))

(define-fn (sql-engine-extrema! [eng : (Ref DbEngine)] [s : (Mut SqlExtrema)]) -> i32
  (handle (probe-all! s)
    [(AggregateSeek iid from end last key) (engine-edge! eng iid from end last key)]
    [(AggregateCount iid lo hi) (db-engine-idx-range-count-fast eng iid lo hi)]
    [(AggregateLookup column iid key out) (lookup-engine-edge! eng column iid key out)]
    [(TableCount tid full lo hi)
     (let ([cid (if full (db-engine-table-clustered-idx eng tid) -1)])
       (if (>= cid 0)
           (db-engine-idx-count-fast eng (zext u32 cid))
           (if full (db-engine-table-count-fast eng tid) (db-engine-table-range-count-fast eng tid lo hi))))]
    [(TableEdge tid lo hi last out)
     (handle
       (begin
         (handle (db-engine-table-range-edge-span-fast eng tid lo hi last)
           [(EmitKvSpan key buf off len) (save-integer! out key)])
         0)
       [(TableNotFound) -3])]))

(define-fn (sql-tx-extrema! [tx : (Mut TxState)] [s : (Mut SqlExtrema)]) -> i32
  (handle (probe-all! s)
    [(AggregateSeek iid from end last key) (tx-edge! tx iid from end last key)]
    [(AggregateCount iid lo hi) (tx-idx-range-count tx iid lo hi)]
    [(AggregateLookup column iid key out) (lookup-tx-edge! tx column iid key out)]
    [(TableCount tid full lo hi)
     (let ([cid (if full (tx-table-clustered-idx tx tid) -1)])
       (if (>= cid 0)
           (tx-idx-count-tracked tx (zext u32 cid))
           (if full (tx-table-count-tracked tx tid) (tx-table-range-count tx tid lo hi))))]
    [(TableEdge tid lo hi last out)
     (handle
       (begin
         (handle (tx-table-range-edge-span tx tid lo hi last)
           [(EmitKvSpan key buf off len) (save-integer! out key)])
         0)
       [(TableNotFound) -3])]))

;; A point predicate can still invoke a progress handler, collation or
;; SQL expression. Finish the tracked read and release all page and write
;; log borrows before evaluation, even for a record larger than a page.
(define-fn (save-point! [out : (Mut Bytes)] [buf : (Ref Bytes)] [off : u64] [len : u64]) -> i32
  #:requires (and (<= off (field (field buf data) len))
                  (<= len (- (field (field buf data) len) off)))
  (bytes-append-sub! out buf off len)
  1)

(define-fn (sql-engine-point! [eng : (Ref DbEngine)] [tid : u32] [key : i64]
                              [out : (Mut Bytes)]) -> i32
  (bytes-clear! out)
  (let ([r (ColumnRead -1)])
    (handle
      (if (handle (db-engine-get-span-fast eng tid key)
            [(EmitValSpan buf off len) (set-field! r code (save-point! out buf off len))])
          (field r code) 0)
      [(TableNotFound) -1])))

(define-fn (sql-tx-point! [tx : (Mut TxState)] [tid : u32] [key : i64]
                          [out : (Mut Bytes)]) -> i32
  (bytes-clear! out)
  (let ([r (ColumnRead -1)])
    (handle
      (if (handle (tx-get-span tx tid key)
            [(EmitValSpan buf off len) (set-field! r code (save-point! out buf off len))])
          (field r code) 0)
      [(TableNotFound) -1])))

;; A direct projection can step every accumulator within the lifetime
;; of a pinned span. Only an untracked snapshot may stop early. A
;; transaction finishes its predicate registration after the first error.
(define-effect AggregateStop #:abort)

;; A damaged row matters only if the tests need it or pass. `record-locate!`
;; already left every column before the damage in `record-partial`.
(define-fn (filter-malformed-narrow! [s : (Mut SqlAggregates)] [filter : (Ref SqlAggFilter)]
                                     [key : i64] [row : (Ref (Slice u8 n))] [n : u64]) -> i32 #:inline never
  (let* ([pk (field (field s inputs) pk)]
         [m (with-view ([layouts s -> inputs filter-layouts])
              (let ([base (record-partial layouts)] [width (field layouts width)])
                (with-view ([columns layouts -> columns])
                  (let-view ([(all count) (vec-slice columns)])
                    (if (> base count)
                        0
                        (let ([len (min width (- count base))])
                          (let-view ([cs (sub-slice all base len)])
                            (sql-agg-match filter cs len key pk row n))))))))])
    (cond [(< m 0) 0] [(= m 0) 1] [else -11])))

(define-fn (filter-malformed! [s : (Mut SqlAggregates)] [filter : (Ref SqlAggFilter)]
                              [key : i64] [row : (Ref (Slice u8 n))] [n : u64]) -> i32 #:inline never
  (let* ([pk (field (field s inputs) pk)]
         [m (if (sql-agg-filter-active? filter)
                (with-view ([layouts s -> inputs layouts])
                  (let ([base (record-partial layouts)] [width (field layouts width)])
                    (with-view ([columns layouts -> columns])
                      (let-view ([(all count) (vec-slice columns)])
                        (if (> base count)
                            0
                            (let ([len (min width (- count base))])
                              (let-view ([cs (sub-slice all base len)])
                                (sql-agg-match filter cs len key pk row n))))))))
                1)])
    (cond [(< m 0) 0] [(= m 0) 1] [else -11])))

;; Step accumulators for a row that already passed a narrow filter check,
;; locating the full input columns out-of-line so rejected rows stay lean.
(define-fn (step-matched-record! [s : (Mut SqlAggregates)] [key : i64]
                                 [row : (Ref (Slice u8 n))] [n : u64]) -> i32
  #:inline never
  #:effects (SqlCollate)
  (let* ([pk (field (field s inputs) pk)]
         [imask (field (field s inputs) mask)]
         [base (with-view #:mut ([layouts s -> inputs layouts]) (record-locate! layouts imask row n))])
    (when (unlikely (= base NO_LAYOUT)) (return -11))
    (with-view #:mut ([accs s -> accs] [sets s -> sets])
      (with-view ([sources s -> inputs sources] [layouts s -> inputs layouts])
        (let ([width (field layouts width)])
          (with-view ([columns layouts -> columns])
            (let-view ([(all count) (vec-slice columns)])
              (if (> base count)
                  -11
                  (let ([len (min width (- count base))])
                    (let-view ([cs (sub-slice all base len)])
                      (if (sql-aggs-located! sources accs sets pk cs len key row n) 0 -11)))))))))))

;; A comparison of numbers needs no SQL callback. If any row requires full
;; comparison affinity or a missing-field default, return 1 and discard all
;; tentative steps before the evaluator restarts. When the filter inspects
;; strictly earlier columns than the aggregates, locate only the filter
;; prefix first so variable-length payload columns never touch rejected rows.
(define-fn (filter-record! [s : (Mut SqlAggregates)] [filter : (Ref SqlAggFilter)]
                           [key : i64] [row : (Ref (Slice u8 n))] [n : u64]) -> i32
  #:inline always
  #:effects (SqlCollate)
  (when (> (field (field s inputs) cols) 64) (return -11))
  (let* ([active (sql-agg-filter-active? filter)] [pk (field (field s inputs) pk)]
         [fmask (bitand (sql-agg-filter-mask filter) (bitnot (record-column-mask pk)))]
         [imask (field (field s inputs) mask)])
    (when (and active (or (= fmask 0) (and (!= imask 0) (> (clz fmask) (clz imask)))))
      (let ([fbase (with-view #:mut ([fl s -> inputs filter-layouts])
                     (record-locate! fl fmask row n))])
        (when (unlikely (= fbase NO_LAYOUT))
          (return (filter-malformed-narrow! s filter key row n)))
        (let ([m (with-view ([fl s -> inputs filter-layouts])
                   (let ([width (field fl width)])
                     (with-view ([columns fl -> columns])
                       (let-view ([(all count) (vec-slice columns)])
                         (if (> fbase count)
                             0
                             (let ([len (min width (- count fbase))])
                               (let-view ([cs (sub-slice all fbase len)])
                                 (sql-agg-match filter cs len key pk row n))))))))])
          (cond
            [(< m 0) (return 0)]
            [(= m 0) (return 1)]
            [else (return (step-matched-record! s key row n))]))))
    (let* ([mask (bitor fmask imask)]
           [base (with-view #:mut ([layouts s -> inputs layouts]) (record-locate! layouts mask row n))])
      (when (unlikely (= base NO_LAYOUT)) (return (filter-malformed! s filter key row n)))
      (with-view #:mut ([accs s -> accs] [sets s -> sets])
        (with-view ([sources s -> inputs sources] [layouts s -> inputs layouts])
          (let ([width (field layouts width)])
            (with-view ([columns layouts -> columns])
              (let-view ([(all count) (vec-slice columns)])
                (if (> base count)
                    -11
                    (let ([len (min width (- count base))])
                      (let-view ([cs (sub-slice all base len)])
                        (let ([m (if active (sql-agg-match filter cs len key pk row n) 1)])
                          (cond
                            [(< m 0) 0]
                            [(= m 0) 1]
                            [(sql-aggs-located! sources accs sets pk cs len key row n) 0]
                            [else -11])))))))))))))

(define-fn (consume-record! [s : (Mut SqlAggregates)] [status : (Mut ColumnRead)]
                            [filter : (Ref SqlAggFilter)] [key : i64]
                            [buf : (Ref Bytes)] [off : u64] [len : u64]) -> Unit
  #:inline always
  #:requires (and (<= off (field (field buf data) len))
                  (<= len (- (field (field buf data) len) off)))
  #:effects (SqlAggInterrupt SqlCollate)
  (when (= (field status code) 0)
    (set-field! status code
      (if (and (= (bitand (sql-aggs-count s) 63) 0) (perform SqlAggInterrupt))
          -9
          (let-view ([(p _n) (bytes-slice buf)])
            (let-view ([row (sub-slice p off len)]) (filter-record! s filter key row len)))))))

(define-fn (finish-records! [s : (Mut SqlAggregates)] [rc : i32]) -> i32
  (when (> rc 0) (sql-aggs-reset! s))
  rc)

(define-fn (sql-engine-records! [eng : (Ref DbEngine)] [tid : u32] [lo : i64] [hi : i64]
                                [s : (Mut SqlAggregates)] [filter : (Ref SqlAggFilter)]) -> i32
  #:effects (SqlAggInterrupt SqlCollate)
  (let ([r (ColumnRead 0)] [cid (db-engine-table-clustered-idx eng tid)])
    (handle
      (begin
        (if (>= cid 0)
            (handle (db-engine-idx-scan-all-kv-span-fast eng (zext u32 cid))
              [(KEmitKvSpan _kb _ko _kl buf off len)
               (consume-record! s r filter 0 buf off len)
               (when (!= (field r code) 0) (perform AggregateStop))])
            (handle (db-engine-scan-range-span-fast eng tid lo hi)
              [(EmitKvSpan k buf off len)
               (consume-record! s r filter k buf off len)
               (when (!= (field r code) 0) (perform AggregateStop))]))
        0)
      [(AggregateStop) (finish-records! s (field r code))]
      [(TableNotFound) -1])))

(define-fn (sql-engine-records-obj! [eng : (Ref DbEngine)] [tid : u32] [lo : i64] [hi : i64]
                                    [s : (Mut SqlAggregates)] [filter : (Ref SqlAggFilter)]) -> i32
  #:effects (SqlAggInterrupt SqlCollate)
  (let ([r (ColumnRead 0)] [cid (db-engine-table-clustered-idx eng tid)])
    (handle
      (begin
        (if (>= cid 0)
            (handle (db-engine-idx-scan-all-kv-span-obj eng (zext u32 cid))
              [(KEmitKvSpan _kb _ko _kl buf off len)
               (consume-record! s r filter 0 buf off len)
               (when (!= (field r code) 0) (perform AggregateStop))])
            (handle (db-engine-scan-range-span-obj eng tid lo hi)
              [(EmitKvSpan k buf off len)
               (consume-record! s r filter k buf off len)
               (when (!= (field r code) 0) (perform AggregateStop))]))
        0)
      [(AggregateStop) (finish-records! s (field r code))]
      [(TableNotFound) -1])))

(define-fn (sql-tx-records! [tx : (Mut TxState)] [tid : u32] [lo : i64] [hi : i64]
                            [s : (Mut SqlAggregates)] [filter : (Ref SqlAggFilter)]) -> i32
  #:effects (SqlAggInterrupt SqlCollate)
  (let ([r (ColumnRead 0)] [cid (tx-table-clustered-idx tx tid)])
    (handle
      (begin
        (if (>= cid 0)
            (handle (tx-idx-scan-all-kv-span tx (zext u32 cid))
              [(KEmitKvSpan _kb _ko _kl buf off len) (consume-record! s r filter 0 buf off len)])
            (handle (tx-scan-range-span tx tid lo hi)
              [(EmitKvSpan k buf off len) (consume-record! s r filter k buf off len)]))
        (finish-records! s (field r code)))
      [(TableNotFound) -1])))

(define-fn (sql-engine-range! [eng : (Ref DbEngine)] [iid : u32] [tid : u32]
                              [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                              [s : (Mut SqlAggregates)]) -> i32
  #:effects (SqlAggInterrupt SqlCollate)
  (let ([r (ColumnRead 0)] [none (sql-agg-filter-new)]
        [cid (db-engine-table-clustered-idx eng tid)])
    (handle
      (begin
        (if (>= cid 0)
            (let ([cid-u (zext u32 cid)])
              (if (= iid cid-u)
                  (handle (db-engine-idx-scan-kv-span-fast eng iid lo hi)
                    [(KEmitKvSpan _kb _ko _kl buf off len)
                     (consume-record! s r none 0 buf off len)
                     (when (< (field r code) 0) (perform AggregateStop))])
                  (handle (db-engine-idx-scan-clustered-rows-span-fast eng iid cid-u lo hi)
                    [(KEmitKvSpan _kb _ko _kl buf off len)
                     (consume-record! s r none 0 buf off len)
                     (when (< (field r code) 0) (perform AggregateStop))])))
            (handle (db-engine-idx-scan-rows-span-fast eng iid tid lo hi)
              [(EmitKvSpan k buf off len)
               (consume-record! s r none k buf off len)
               (when (< (field r code) 0) (perform AggregateStop))]))
        (field r code))
      [(AggregateStop) (field r code)]
      [(TableNotFound) -1])))

(define-fn (sql-engine-range-obj! [eng : (Ref DbEngine)] [iid : u32] [tid : u32]
                                  [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                                  [s : (Mut SqlAggregates)]) -> i32
  #:effects (SqlAggInterrupt SqlCollate)
  (let ([r (ColumnRead 0)] [none (sql-agg-filter-new)]
        [cid (db-engine-table-clustered-idx eng tid)])
    (handle
      (begin
        (if (>= cid 0)
            (let ([cid-u (zext u32 cid)])
              (if (= iid cid-u)
                  (handle (db-engine-idx-scan-kv-span-obj eng iid lo hi)
                    [(KEmitKvSpan _kb _ko _kl buf off len)
                     (consume-record! s r none 0 buf off len)
                     (when (< (field r code) 0) (perform AggregateStop))])
                  (handle (db-engine-idx-scan-clustered-rows-span-obj eng iid cid-u lo hi)
                    [(KEmitKvSpan _kb _ko _kl buf off len)
                     (consume-record! s r none 0 buf off len)
                     (when (< (field r code) 0) (perform AggregateStop))])))
            (handle (db-engine-idx-scan-rows-span-obj eng iid tid lo hi)
              [(EmitKvSpan k buf off len)
               (consume-record! s r none k buf off len)
               (when (< (field r code) 0) (perform AggregateStop))]))
        (field r code))
      [(AggregateStop) (field r code)]
      [(TableNotFound) -1])))

(define-fn (sql-tx-range! [tx : (Mut TxState)] [iid : u32] [tid : u32]
                          [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                          [s : (Mut SqlAggregates)]) -> i32
  #:effects (SqlAggInterrupt SqlCollate)
  (let ([r (ColumnRead 0)] [none (sql-agg-filter-new)]
        [cid (tx-table-clustered-idx tx tid)])
    (handle
      (begin
        (if (>= cid 0)
            (let ([cid-u (zext u32 cid)])
              (if (= iid cid-u)
                  (handle (tx-idx-scan-kv-span tx iid lo hi)
                    [(KEmitKvSpan _kb _ko _kl buf off len) (consume-record! s r none 0 buf off len)])
                  (handle (tx-idx-scan-clustered-rows-span tx iid cid-u lo hi)
                    [(KEmitKvSpan _kb _ko _kl buf off len) (consume-record! s r none 0 buf off len)])))
            (handle (tx-idx-scan-rows-span tx iid tid lo hi #t)
              [(EmitKvSpan k buf off len) (consume-record! s r none k buf off len)]))
        (field r code))
      [(TableNotFound) -1])))

;; A covering scan normally needs only the pinned key. The encoding of
;; INT64_MIN can also stand for an integral REAL. Discard the tentative
;; reductions and retry with individual lookups for ambiguous values.
;; This keeps the read set limited to those rows.
(define-effect AggregateRetry #:abort)

(define-fn (consume-key! [s : (Mut SqlAggregates)] [rowid : i64]
                         [buf : (Ref Bytes)] [off : u64] [len : u64]) -> Unit
  #:requires (and (<= off (field (field buf data) len))
                  (<= len (- (field (field buf data) len) off)))
  #:effects (SqlAggInterrupt SqlCollate IndexCorrupt IndexInterrupt AggregateRetry)
  (when (and (= (bitand (sql-aggs-count s) 63) 0) (perform SqlAggInterrupt))
    (perform IndexInterrupt))
  (let ([rc (let-view ([(p _n) (bytes-slice buf)])
              (let-view ([key (sub-slice p off len)]) (sql-aggs-key! s rowid key len)))])
    (when (< rc 0) (perform IndexCorrupt))
    (when (> rc 0) (perform AggregateRetry))))

(define-fn (sql-engine-keys! [eng : (Ref DbEngine)] [iid : u32]
                             [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                             [s : (Mut SqlAggregates)]) -> i32
  #:effects (SqlAggInterrupt SqlCollate)
  (handle
    (begin
      (handle (db-engine-idx-scan-range-span-fast eng iid lo hi)
        [(KEmitKeySpan buf off len rowid) (consume-key! s rowid buf off len)])
      0)
    [(AggregateRetry) (sql-aggs-reset! s) 1]
    [(TableNotFound) -1]
    [(IndexCorrupt) -11]
    [(IndexInterrupt) -9]))

(define-fn (sql-engine-keys-obj! [eng : (Ref DbEngine)] [iid : u32]
                                 [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                                 [s : (Mut SqlAggregates)]) -> i32
  #:effects (SqlAggInterrupt SqlCollate)
  (handle
    (begin
      (handle (ignore (db-engine-idx-scan-keys-offset-span-obj eng iid lo hi 0 #xffffffffffffffff #f))
        [(KEmitKeySpan buf off len rowid) (consume-key! s rowid buf off len)])
      0)
    [(AggregateRetry) (sql-aggs-reset! s) 1]
    [(TableNotFound) -1]
    [(IndexCorrupt) -11]
    [(IndexInterrupt) -9]))

;; tx-idx-scan-range-span registers the complete predicate before it
;; emits a key, so all early exits retain the SSI range.
(define-fn (sql-tx-keys! [tx : (Mut TxState)] [iid : u32]
                         [lo : (Ref Bytes)] [hi : (Ref Bytes)]
                         [s : (Mut SqlAggregates)]) -> i32
  #:effects (SqlAggInterrupt SqlCollate)
  (handle
    (begin
      (handle (tx-idx-scan-range-span tx iid lo hi)
        [(KEmitKeySpan buf off len rowid) (consume-key! s rowid buf off len)])
      0)
    [(AggregateRetry) (sql-aggs-reset! s) 1]
    [(TableNotFound) -1]
    [(IndexCorrupt) -11]
    [(IndexInterrupt) -9]))
