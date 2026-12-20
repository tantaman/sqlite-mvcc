#lang bedrock

;; A write scan owns a pinned cursor for the complete transaction view.
;; Opening the cursor registers the range in SSI. Consumers can consult
;; or modify the same transaction without invalidating this snapshot.
(require "../common/bytes.rkt" "../storage/mvcc.rkt" "../storage/kbtree.rkt" "../runtime/volcano-expr.rkt" "sql-write-rows.rkt"
         (only-in "sql-write-bulk.rkt" WriteInterrupted)
         (only-in "../storage/storage-io.rkt" sqlite_io_peek_page_err))

(provide WriteRow SqlWriteCursor WriteTableCur WriteClusteredCur
         sql-write-table-new sql-table-clustered-id sql-write-cursor sql-write-cursor-empty
         sql-write-scan! sql-write-point! sql-write-point-pk!
         SqlWriteReader sql-write-reader sql-write-fetch! sql-write-fetch-pk!
         SqlWriteWalk sql-write-walk! sql-write-walk-next! sql-snapshot-target?)

(define-effect (WriteRow [row : (Ref BvRowBuf)]) -> i32 #:call)

(define-struct SqlWriteCursor #:layout c
  [clustered : bool] [tcur : TxTableCursor] [icur : TxIndexCursor])

(define-fn (WriteTableCur [cur : TxTableCursor]) -> SqlWriteCursor
  (SqlWriteCursor #f cur (tx-index-cursor-empty)))

(define-fn (WriteClusteredCur [cur : TxIndexCursor]) -> SqlWriteCursor
  (SqlWriteCursor #t (tx-table-cursor-empty) cur))

(define-fn (sql-write-cursor-empty) -> SqlWriteCursor
  (SqlWriteCursor #f (tx-table-cursor-empty) (tx-index-cursor-empty)))

(define-fn (sql-write-table-new [tid : u32] [pk : i32]) -> BvTableMeta
  (let ([meta (bv-table-meta-empty)])
    (set-field! meta table-id tid)
    (set-field! meta int-pk-col pk)
    meta))

(define-fn (sql-table-clustered-id [tx : (Ref TxState)] [tm : (Ref BvTableMeta)]) -> i32
  (if (not (field tm without-rowid))
      -1
      (let ([cid (field tm clustered-idx-id)])
        (if (>= cid 0) cid (tx-table-clustered-idx tx (field tm table-id))))))

(define-fn (sql-write-cursor [tx : (Mut TxState)] [table : (Ref BvTableMeta)]) -> SqlWriteCursor
  #:effects (TableNotFound)
  (if (field table without-rowid)
      (let ([cid (sql-table-clustered-id tx table)])
        (when (< cid 0) (perform TableNotFound))
        (WriteClusteredCur (tx-index-cursor-open-all tx (zext u32 cid) 0 #f)))
      (WriteTableCur (tx-table-cursor-open tx (field table table-id)
                                           -9223372036854775808 9223372036854775807 0 #f))))

;; Register a tracked read and copy selected values into the row's own
;; slab. After this returns even a private log entry may move or disappear.
(define-fn (sql-write-point! [tx : (Mut TxState)] [tm : (Ref BvTableMeta)]
                             [id : i64] [mask : u64] [row : (Mut BvRowBuf)]) -> bool
  #:effects (TableNotFound Corrupt)
  (handle
    (tx-get-span tx (field tm table-id) id)
    [(EmitValSpan buf off len)
     (let ([cap (bytes-len buf)])
       (unless (and (<= off cap) (<= len (- cap off))
                    (= (bv-decode-table-row! tm id buf off len mask #t row) 0))
         (perform Corrupt)))]))

(define-fn (sql-write-point-pk! [tx : (Mut TxState)] [tm : (Ref BvTableMeta)]
                                [pk : (Ref Bytes)] [mask : u64] [row : (Mut BvRowBuf)]) -> bool
  #:effects (TableNotFound Corrupt)
  (let ([cid (sql-table-clustered-id tx tm)])
    (when (< cid 0) (perform TableNotFound))
    (handle
      (tx-idx-get-span tx (zext u32 cid) pk)
      [(KEmitValSpan buf off len)
       (let ([cap (bytes-len buf)])
         (unless (and (<= off cap) (<= len (- cap off))
                      (= (bv-decode-table-row! tm 0 buf off len mask #t row) 0))
           (perform Corrupt))
         (with-view #:mut ([rpk row -> pk])
           (bytes-clear! rpk)
           (bytes-append! rpk pk)))])))

;; A trigger can move the private log or replace the same record. Publish
;; the entire decoded row, including ALTER defaults, before releasing it
;; to the evaluator. Reuse the two owned slabs on subsequent refreshes.
(define-struct SqlWriteReader #:layout c [table : BvTableMeta] [row : BvRowBuf])

(define-fn (sql-write-reader [table : BvTableMeta]) -> SqlWriteReader
  (let ([width (min (zext u64 (field table ncols)) 64)])
    (SqlWriteReader table (bv-rowbuf-new width))))

(define-fn (sql-write-fetch! [r : (Mut SqlWriteReader)] [tx : (Mut TxState)] [id : i64]
                            [view : (Mut SqlWriteView)]) -> i32
  (set-field! view width 0)
  (let ([width (zext u64 (field (field r table) ncols))])
    (when (or (= width 0) (> width 64)) (return -11)))
  (handle
    (with-view #:mut ([tm r -> table] [row r -> row])
      (cond
        [(not (sql-write-point! tx tm id #xffffffffffffffff row)) 0]
        [(sql-write-publish! view row) 1]
        [else -11]))
    [(TableNotFound) -1]
    [(Corrupt) -11]))

(define-fn (sql-write-fetch-pk! [r : (Mut SqlWriteReader)] [tx : (Mut TxState)] [pk : (Ref Bytes)]
                                [view : (Mut SqlWriteView)]) -> i32
  (set-field! view width 0)
  (let ([width (zext u64 (field (field r table) ncols))])
    (when (or (= width 0) (> width 64)) (return -11)))
  (handle
    (with-view #:mut ([tm r -> table] [row r -> row])
      (cond
        [(not (sql-write-point-pk! tx tm pk #xffffffffffffffff row)) 0]
        [(sql-write-publish! view row) 1]
        [else -11]))
    [(TableNotFound) -1]
    [(Corrupt) -11]))

;; Reuse one decoded row including a private slab for payloads and ALTER
;; defaults. Consumers can retain data only by copying it. Negative codes
;; are SQLite errors. The DML dispatcher reports latched page faults.
(define-fn (sql-write-scan! [cur : (Mut SqlWriteCursor)] [table : (Ref BvTableMeta)]
                            [mask : u64]) -> i32
  #:effects (WriteRow WriteInterrupted)
  (let ([n (zext u64 (field table ncols))] [pk (field table int-pk-col)])
    (when (or (= n 0) (> n 64) (< pk -1) (and (>= pk 0) (>= (zext u64 pk) n)))
      (return -11))
    (let ([row (bv-rowbuf-new n)])
      (var [rc : i32 0])
      (if (not (field cur clustered))
          (with-view #:mut ([tc cur -> tcur])
            (loop ()
              (cond
                [(!= rc 0) rc]
                [(!= (sqlite_io_peek_page_err) 0) -1]
                [(not (tx-table-cursor-valid? tc)) 0]
                [(perform WriteInterrupted) -9]
                [else
                 (let ([count
                        (handle
                          (tx-table-cursor-next-batch! tc 256)
                          [(EmitKvSpan id src off len)
                           (when (= rc 0)
                             (let ([cap (bytes-len src)])
                               (set! rc
                                 (if (and (<= off cap) (<= len (- cap off))
                                          (= 0 (bv-decode-table-row! table id src off len mask #t row)))
                                     (perform WriteRow row)
                                     -11))))])])
                   (if (= count 0) -1 (recur)))])))
          (with-view #:mut ([ic cur -> icur])
            (loop ()
              (cond
                [(!= rc 0) rc]
                [(!= (sqlite_io_peek_page_err) 0) -1]
                [(not (tx-index-cursor-valid? ic)) 0]
                [(perform WriteInterrupted) -9]
                [else
                 (let ([count
                        (handle
                          (tx-index-cursor-next-kv! ic 256)
                          [(KEmitKvSpan kbuf koff klen vbuf voff vlen)
                           (when (= rc 0)
                             (let ([vcap (bytes-len vbuf)])
                               (set! rc
                                 (if (and (<= voff vcap) (<= vlen (- vcap voff))
                                          (= 0 (bv-decode-table-row! table 0 vbuf voff vlen mask #t row))
                                          (bv-rowbuf-set-pk-slice! row kbuf koff klen))
                                     (perform WriteRow row)
                                     -11))))])])
                   (if (= count 0) -1 (recur)))])))))))

(define-fn (sql-snapshot-target? [rows : (Ref SqlWriteRows)] [table : (Ref BvTableMeta)]) -> bool
  (and (not (field rows sealed)) (= (field rows expected) 0)
       (= (field rows width) (zext u64 (field table ncols)))))

;; Pause after a single decoded row. The cursor owns its pinned root while
;; the view owns all bytes used by SQL callbacks and nested transaction reads.
(define-struct SqlWriteWalk #:layout c
  [cur : SqlWriteCursor] [table : BvTableMeta] [row : BvRowBuf] [mask : u64] [status : i32])

(define-fn (sql-write-walk! [tx : (Mut TxState)] [table : BvTableMeta] [mask : u64]) -> SqlWriteWalk
  (let ([n (zext u64 (field table ncols))] [pk (field table int-pk-col)])
    (var [status : i32 0])
    (let ([cur (if (or (= n 0) (> n 64) (< pk -1) (and (>= pk 0) (>= (zext u64 pk) n)))
                   (begin (set! status -11) (sql-write-cursor-empty))
                   (handle (sql-write-cursor tx table)
                     [(TableNotFound) (set! status -1) (sql-write-cursor-empty)]))])
      (SqlWriteWalk cur table (bv-rowbuf-new (min n 64)) mask status))))

;; An invalid record still supplies its rowid so integrity_check can report
;; it and continue scanning. A page failure aborts the entire scan.
(define-fn (sql-write-walk-next! [s : (Mut SqlWriteWalk)] [view : (Mut SqlWriteView)]) -> i32
  (set-field! view width 0)
  (let ([status (field s status)])
    (when (!= status 0) (set-field! s status 0) (return status)))
  (when (!= (sqlite_io_peek_page_err) 0) (return -1))
  (let ([mask (field s mask)])
    (var [rc : i32 0])
    (with-view #:mut ([cur s -> cur] [row s -> row] [table s -> table])
      (if (not (field cur clustered))
          (with-view #:mut ([tc cur -> tcur])
            (ignore
              (handle
                (tx-table-cursor-scan! tc)
                [(ScanKvSpan id src off len)
                 (set-field! view id id)
                 (let ([cap (bytes-len src)])
                   (set! rc
                     (if (and (<= off cap) (<= len (- cap off))
                              (= 0 (bv-decode-table-row! table id src off len mask #t row))
                              (sql-write-publish! view row))
                         1 -11)))
                 #f])))
          (with-view #:mut ([ic cur -> icur])
            (ignore
              (handle
                (tx-index-cursor-scan-kv! ic)
                [(KScanKvSpan kbuf koff klen vbuf voff vlen)
                 (set-field! view id 0)
                 (let ([vcap (bytes-len vbuf)])
                   (set! rc
                     (if (and (<= voff vcap) (<= vlen (- vcap voff))
                              (= 0 (bv-decode-table-row! table 0 vbuf voff vlen mask #t row))
                              (bv-rowbuf-set-pk-slice! row kbuf koff klen)
                              (sql-write-publish! view row))
                         1 -11)))
                 #f])))))
    (if (= (sqlite_io_peek_page_err) 0) rc -1)))
