#lang bedrock

;; Direct inserts have no trigger, child action or user callback. Each
;; candidate borrows unmodified cells from its source. The destination
;; owns every conversion and default until the record and all keys have
;; been encoded. Advance the sequential rowid only on a successful put.
(require bedrock/std/vec "../common/bytes.rkt" "../runtime/volcano-expr.rkt" "../storage/mvcc.rkt"
         "../sql-core/sql-table.rkt" "../sql-rows/sql-write-index.rkt" "../sql-rows/sql-write-check.rkt"
         "../sql-rows/sql-write-record.rkt" "sql-write-rowid.rkt" "../sql-rows/sql-write-target.rkt"
         "../sql-rows/sql-write-scan.rkt"
         (only-in "../sql-rows/sql-write-rows.rkt" sql-write-with-cell)
         (only-in "../runtime/sql-rows.rkt" SqlCollate)
         (only-in "../sql-rows/sql-write-bulk.rkt" WriteInterrupted)
         (only-in "../grammar/sql-parser-ast.rkt" CONFLICT_IGNORE CONFLICT_REPLACE))

(provide SqlInsert SqlInsertResult sql-insert-new sql-insert-default! sql-insert-project!
         sql-insert-id! sql-insert-apply!)

;; The diagnostic adapter needs the stage for errors with the same code
;; (1 rowid allocation, 2 conflict removal, 3 preflight).
(define-struct SqlInsertResult #:layout c
  [changes : i64] [last-id : i64] [column : u64] [tag : i32] [slot : i32] [stage : i32])

(define-struct SqlInsert #:layout c
  [conflict : i32] [sequence : i32] [autoincrement : bool] [without : bool] [reuse : bool]
  [ordinal : u64] [sequential : bool] [allocated : bool]
  [name : Bytes] [row : BvRowBuf] [result : SqlInsertResult])

(define-fn (sql-insert-new [table : (Ref SqlTable)] [targets : (Ref SqlWriteTargets)]
                           [mode : i32] [sequence : i32] [primary-index : bool]) -> SqlInsert
  (let* ([pk (field targets pk)] [without (!= (field (field table layout) without-rowid) 0)]
         [autoincrement (and (>= pk 0)
                    (with-view ([cols table -> cols])
                      (vec-with-ref cols (zext u64 pk) (lambda (c) (field c autoincrement)) #f)))]
         [name (if autoincrement (with-view ([b table -> name]) (bytes-clone b)) (bytes-empty))])
    (when (and autoincrement (> (bytes-len name) 0)) (bytes-truncate! name (- (bytes-len name) 1)))
    (SqlInsert mode sequence autoincrement without #f
               0 #f #f name (bv-rowbuf-new (min (field targets width) 64)) (SqlInsertResult 0 0 0 0 -1 0))))

(define-fn (sql-insert-default! [tm : (Ref BvTableMeta)] [c : u64] [out : (Mut Bytes)]) -> BvCell
  (with-view ([defs tm -> def-cells] [bytes tm -> def-slab])
    (let-view ([(cells n) (vec-slice defs)])
      (if (and (field tm has-defaults) (< c n))
          (let ([v (bv-cell-materialize! (slice-ref cells c) out bytes bytes bytes bytes)])
            (set-field! v slab-id 2)
            v)
          (bv-cell-null)))))

;; 1 preserves every input field. It can include a single appended
;; integer default. The caller also verifies physical record completeness.
(define-fn (sql-insert-project! [s : (Mut SqlInsert)] [tm : (Ref BvTableMeta)]
                                [targets : (Ref SqlWriteTargets)] [map : (Ref (Array i32 64))]
                                [src : (Ref BvRowBuf)]) -> i32
  (let ([width (field targets width)] [inputs (bv-rowbuf-ncols src)] [mode (field s conflict)])
    (when (or (> width 64) (= width 0) (!= width (zext u64 (field tm ncols)))
              (!= (field targets pk) (field tm int-pk-col))
              (!= (field targets generated) 0) (not (field targets distinct))) (return -11))
    (var [same : bool (and (< (field targets pk) 0)
                           (or (= width inputs) (= width (+ inputs 1))))])
    (with-view #:mut ([row s -> row])
      (when (!= width (bv-rowbuf-ncols row)) (return -11))
      (bv-rowbuf-reset! row)
      (with-view ([source src -> slab])
        (for-index ([c width])
          (let* ([j (zext u64 (array-ref map c))]
                 [aff (array-ref (field tm col-affs) c)]
                 [required (!= (bitand (field targets required) (shl 1 c)) 0)]
                 [v (bv-rowbuf-get src j)] [tag (field v tag)])
            (cond
              [(and (< j inputs) (sql-write-unchanged? tag (field v fval) aff required mode))
               (unless (= j c) (set! same #f))
               (bv-rowbuf-set! row c v)]
              [(= tag 5)
               (let ([d (with-view #:mut ([out row -> slab]) (sql-insert-default! tm c out))])
                 (unless (and (= c inputs) (= (field d tag) 1)) (set! same #f))
                 (bv-rowbuf-set! row c d))]
              [else
               (set! same #f)
               (let ([rc (sql-write-with-cell v source
                           (lambda (data n)
                             (let ([assigned
                                    (with-view #:mut ([out row -> slab])
                                      (sql-assigned-value! out aff tag (field v ival) (field v fval) data n))])
                               (bv-rowbuf-set! row c assigned)
                               0)))])
                 (when (!= rc 0) (return rc)))])))))
    (if same 1 0)))

(define-fn (resolve-pk! [s : (Ref SqlInsert)] [eng : (Ref DbEngine)] [tx : (Mut TxState)]
                        [tid : u32] [v : BvCell] [slab : (Ref Bytes)] [out : (Mut i64)]) -> i32
  (with-view ([name s -> name])
    (let-view ([(id size) (bytes-slice name)])
      (sql-write-with-cell v slab
        (lambda (data n)
          (- 0 (sql-insert-rowid! eng tx tid (field s ordinal) (field s autoincrement) (field s sequence)
                                    id size (field v tag) (field v ival) (field v fval)
                                    data n out)))))))

(define-fn (sql-insert-id! [s : (Mut SqlInsert)] [eng : (Ref DbEngine)] [tx : (Mut TxState)]
                           [tm : (Ref BvTableMeta)] [source : (Ref Bytes)]) -> i32
  (let ([tid (field tm table-id)] [pk (field tm int-pk-col)] [ordinal (field s ordinal)])
    (when (field s without)
      ;; Clustered WITHOUT ROWID tables have no hidden rowid and never touch tx-table-max-key.
      (set-field! s allocated #f)
      (set-field! s ordinal (+ ordinal 1))
      (with-view #:mut ([row s -> row] [result s -> result])
        (set-field! result stage 0)
        (set-field! row rowid 0)
        (set-field! row has-rowid #f))
      (return 0))
    (with-view #:mut ([result s -> result]) (set-field! result stage 1))
    (when (and (= ordinal 0) (not (field s sequential)) (< pk 0) (not (field s without)))
      (handle
        (let ([m (tx-table-max-key tx tid)])
          (with-view #:mut ([result s -> result])
            (set-field! result last-id (if (field m has) (field m key) 0)))
          (set-field! s sequential #t))
        [(TableNotFound) (void)]))
    (var [id : i64 0])
    (set-field! s allocated #t)
    (let ([last (field (field s result) last-id)])
      (cond
        [(and (field s sequential) (< last 9223372036854775807))
         (set! id (+ last 1))]
        [(< pk 0)
         (set-field! s sequential #f)
         (let ([rc (sql-generated-rowid! eng tx tid ordinal id)])
           (when (!= rc 0) (return (- 0 rc))))]
        [else
         (let* ([col (zext u64 pk)] [v (with-view ([row s -> row]) (bv-rowbuf-get row col))]
                [rc (if (= (field v slab-id) 2)
                        (with-view ([row s -> row])
                          (with-view ([assigned row -> slab]) (resolve-pk! s eng tx tid v assigned id)))
                        (resolve-pk! s eng tx tid v source id))])
           (when (!= rc 0) (return rc))
           (set-field! s allocated (= (field v tag) 5))
           (with-view #:mut ([row s -> row]) (bv-rowbuf-set! row col (bv-cell-int id))))]))
    (set-field! s ordinal (+ ordinal 1))
    (with-view #:mut ([row s -> row] [result s -> result])
      (set-field! result stage 0)
      (set-field! row rowid id)
      (set-field! row has-rowid #t))
    0))

(define-fn (stage! [plan : (Mut SqlWriteIndexes)] [row : (Ref BvRowBuf)]
                   [source : (Ref Bytes)]) -> bool
  (let ([width (bv-rowbuf-ncols row)]
        [first (with-view ([rpk row -> pk])
                 (sql-indexes-start-pk! plan #f (field row rowid) rpk #f))])
    (loop ([next : i32 first])
      (cond
        [(= next -1) #t]
        [(>= (zext u64 next) width) #f]
        [else
         (let ([v (bv-rowbuf-get row (zext u64 next))])
           (recur (if (= (field v slab-id) 2)
                      (with-view ([assigned row -> slab]) (sql-indexes-cell! plan v assigned))
                      (sql-indexes-cell! plan v source))))]))))

;; 1000 skips this candidate.
(define-fn (resolve! [plan : (Mut SqlWriteIndexes)] [tx : (Mut TxState)] [result : (Mut SqlInsertResult)]
                     [mode : i32] [primary : bool] [reuse : bool] [id : i64] [out : (Mut i64)]) -> i32
  #:effects (WriteInterrupted SqlCollate)
  (let ([tid (field (field plan table) table-id)] [pk (field (field plan table) int-pk-col)]
        [without (field (field plan table) without-rowid)]
        [count (with-view ([items plan -> edits]) (vec-len items))])
    (when without
      (let ([cid (with-view ([tm plan -> table]) (sql-table-clustered-id tx tm))])
        (when (< cid 0) (return -1))
        (when (= mode CONFLICT_REPLACE)
          (set-field! result stage 2)
          (let ([rc (sql-indexes-replace! plan tx 0 #t #f out)])
            (when (< rc 0) (return rc))
            (set-field! result stage 0)
            (return rc)))
        (let ([present (with-view ([npk plan -> new-pk]) (sql-write-present-pk tx (zext u32 cid) npk))])
          (when (< present 0) (return -1))
          (when (= present 1)
            (when (= mode CONFLICT_IGNORE) (return 1000))
            (return -1555)))
        (when (> count 0)
          (var [hit : i64 0])
          (let ([slot (sql-indexes-next! plan tx 0 hit)])
            (when (= slot -1) (return 0))
            (when (< slot 0) (return (if (= slot -2) -1 slot)))
            (when (= mode CONFLICT_IGNORE) (return 1000))
            (set-field! result slot slot)
            (return -2067)))
        (return 0)))
    (when (= mode CONFLICT_REPLACE)
      (when (= count 0) (return 0))
      (set-field! result stage 2)
      (let ([rc (sql-indexes-replace! plan tx id primary reuse out)])
        (when (< rc 0) (return rc))
        (set-field! result stage 0)
        (return rc)))
    (when (and primary (= (sql-write-present tx tid id) 1))
      (when (= mode CONFLICT_IGNORE) (return 1000))
      (return (if (>= pk 0) -1555 -2579)))
    (when (> count 0)
      (var [hit : i64 0])
      (let ([slot (sql-indexes-next! plan tx 0 hit)])
        (when (= slot -1) (return 0))
        (when (< slot 0) (return (if (= slot -2) -1 slot)))
        (when (= mode CONFLICT_IGNORE) (return 1000))
        (set-field! result slot slot)
        (return -2067)))
    0))

(define-fn (put! [tx : (Mut TxState)] [tid : u32] [row : (Ref BvRowBuf)]
                 [source : (Ref Bytes)] [rec : (Ref (Slice u8 n))] [n : u64]
                 [same : bool] [append : bool]) -> i32
  (let ([id (field row rowid)] [width (bv-rowbuf-ncols row)])
    (cond
      [(or (not same) (= n 0)) (sql-put-row! tx tid row source)]
      [(not append)
       (handle
         (begin (tx-put tx tid id (bytes-from-slice rec n)) 0)
         [(Conflict) (if (field tx read-only) -8 -13)])]
      [(and (<= n #xffffffff) (< (slice-ref rec 0) 127) (> width 0))
       (let* ([v (bv-rowbuf-get row (- width 1))] [header (zext u64 (slice-ref rec 0))]
              [rc (write-int-field! tx tid id rec n header n 0 (field v ival))])
         (sql-write-error tx rc))]
      [else (sql-put-row! tx tid row source)])))

(define-fn (put-clustered! [tx : (Mut TxState)] [cid : u32] [row : (Ref BvRowBuf)]
                           [source : (Ref Bytes)] [rec : (Ref (Slice u8 n))] [n : u64]
                           [same : bool] [append : bool]) -> i32
  (cond
    [(and same (not append) (> n 0))
     (handle
       (begin
         (tx-idx-put-val tx cid (with-view ([rpk row -> pk]) (bytes-clone rpk)) 0 (bytes-from-slice rec n))
         0)
       [(Conflict) (if (field tx read-only) -8 -13)])]
    [else
     (with-view ([rpk row -> pk])
       (sql-put-krow! tx cid rpk row source))]))

(define-fn (sql-insert-apply! [s : (Mut SqlInsert)] [tx : (Mut TxState)] [plan : (Mut SqlWriteIndexes)]
                              [targets : (Ref SqlWriteTargets)] [source : (Ref Bytes)]
                              [rec : (Ref (Slice u8 n))] [n : u64]
                              [same : bool] [append : bool] [prechecked : bool]) -> i32
  #:effects (WriteInterrupted SqlCollate)
  (let ([tid (field (field plan table) table-id)] [id (field (field s row) rowid)]
        [without (field (field plan table) without-rowid)]
        [mode (field s conflict)] [primary (not (field s allocated))] [reuse (field s reuse)]
        [indexed (with-view ([items plan -> edits]) (> (vec-len items) 0))])
    (with-view #:mut ([row s -> row] [result s -> result])
      (unless (or without (field row has-rowid)) (return -11))
      (let ([check (with-view #:mut ([col result -> column] [tag result -> tag])
                     (sql-write-row-check! row targets mode col tag))])
        (when (= check 1000) (return 1000))
        (when (!= check 0) (return (- 0 check))))
      (when without
        (let ([pk-buf (bytes-empty)])
          (unless (with-view ([tm plan -> table]) (bv-encode-pk-row! tm row source pk-buf))
            (return -11))
          (set-field! row pk pk-buf)))
      (when (and (or indexed without) (not (stage! plan row source))) (return -11))
      (var [existing : i64 0])
      (let ([rc (if prechecked 0 (resolve! plan tx result mode primary reuse id existing))])
        (when (or (< rc 0) (= rc 1000)) (return rc))
        (when (= rc 2) (set-field! row rowid existing))
        (let ([put (if without
                       (let ([cid (with-view ([tm plan -> table]) (sql-table-clustered-id tx tm))])
                         (if (< cid 0) -1
                             (put-clustered! tx (zext u32 cid) row source rec n same append)))
                       (put! tx tid row source rec n same append))])
          (when (!= put 0) (return put)))
        (when (and indexed (!= rc 2) (!= (sql-indexes-apply! plan tx #f) 0))
          (return (if (field tx read-only) -8 -13))))
      (set-field! result last-id id)
      (set-field! result changes (+ (field result changes) 1))
      0)))
