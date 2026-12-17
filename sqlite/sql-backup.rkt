#lang bedrock

;; The source transaction and catalog stay pinned until backup_finish.
;; The plan owns the SQL text and the row offsets across backup_step calls.
;; One page stages the tables, each data page copies up to 128 rows, and a
;; last page builds the remaining objects and publishes the transaction.
(require bedrock/std/vec bedrock/std/bytes-sugar "bytes.rkt" "sql-buffer.rkt"
         "mvcc.rkt" "sql-write-batch.rkt"
         (only-in "storage-io.rkt" sqlite_io_peek_page_err))

(provide SqlBackup BackupDdl sql-backup-new sql-backup-table! sql-backup-create!
         sql-backup-drop! sql-backup-add! sql-backup-stage! sql-backup-copy! sql-backup-pages)

(define-const CHUNK : u64 128)
(define-effect (BackupDdl [sql : (Ref Bytes)] [sequence? : bool]) -> i32 #:call)
(define-struct BackupStatement #:layout c [sql : Bytes] [sequence : bool])
(define-struct BackupTable #:layout c [tid : u32] [cid : i32] [rows : u64])
(define-struct SqlBackup #:layout c
  [drops : (Vec BackupStatement)] [creates : (Vec BackupStatement)]
  [objects : (Vec BackupStatement)] [tables : (Vec BackupTable)]
  [total : u64] [left : u64] [current : u64] [offset : u64])

(define-fn (sql-backup-new) -> SqlBackup
  (SqlBackup (vec-new #:types (BackupStatement)) (vec-new #:types (BackupStatement))
             (vec-new #:types (BackupStatement)) (vec-new #:types (BackupTable)) 2 2 0 0))

(define-fn (sql-backup-pages [p : (Ref SqlBackup)] [remaining? : bool]) -> i32
  (trunc i32 (min 2147483647 (if remaining? (field p left) (field p total)))))

(define-fn (sql-backup-table! [p : (Mut SqlBackup)] [tx : (Mut TxState)] [tid : u32]
                              [sql : (Ref (Slice u8 n))] [n : u64] [sequence? : bool]) -> bool
  (handle
    (let* ([cid (tx-table-clustered-idx tx tid)]
           [count (if (>= cid 0) (tx-idx-count tx (zext u32 cid)) (tx-table-count tx tid))]
           [total (field p total)])
      (when (> count 0)
        (let ([pages (+ 1 (/ (- count 1) CHUNK))])
          (when (> pages (- #xffffffffffffffff total)) (return #f))
          (set-field! p total (+ total pages))
          (set-field! p left (+ total pages)))
        (with-view #:mut ([tables p -> tables]) (vec-push! tables (BackupTable tid cid count))))
      (with-view #:mut ([creates p -> creates])
        (vec-push! creates (BackupStatement (bytes-from-slice sql n) sequence?)))
      #t)
    [(TableNotFound) #f]))

(define-fn (sql-backup-create! [p : (Mut SqlBackup)] [sql : (Ref (Slice u8 n))] [n : u64]) -> Unit
  (with-view #:mut ([creates p -> creates])
    (vec-push! creates (BackupStatement (bytes-from-slice sql n) #f))))

(define-fn (sql-backup-add! [p : (Mut SqlBackup)] [sql : (Ref (Slice u8 n))] [n : u64]) -> Unit
  (with-view #:mut ([objects p -> objects])
    (vec-push! objects (BackupStatement (bytes-from-slice sql n) #f))))

;; Copy every destination name before the first DDL can replace its catalog.
;; kind: 0 = TABLE, 1 = VIEW, 2 = TYPE ... CASCADE.
(define-fn (sql-backup-drop! [p : (Mut SqlBackup)] [name : (Ref (Slice u8 n))] [n : u64]
                             [kind : i32]) -> Unit
  (let ([sql (cond [(= kind 1) (bytes-lit "DROP VIEW IF EXISTS ")]
                   [(= kind 2) (bytes-lit "DROP TYPE IF EXISTS ")]
                   [else (bytes-lit "DROP TABLE IF EXISTS ")])])
    (sql-append-escaped! sql name n 34 #t)
    (when (= kind 2)
      (let ([tail (bytes-lit " CASCADE")])
        (bytes-append! sql tail)))
    (bytes-push! sql 59)
    (with-view #:mut ([drops p -> drops]) (vec-push! drops (BackupStatement sql #f)))))

(define-fn (execute! [list : (Ref (Vec BackupStatement))]) -> i32
  #:effects (BackupDdl)
  (let-view ([(stmts n) (vec-slice list)])
    (loop ([i : u64 0])
      (if (>= i n)
          0
          (let-view ([stmt (slice-at stmts i)])
            (let ([rc (with-view ([sql stmt -> sql])
                        (perform BackupDdl sql (field stmt sequence)))])
              (if (!= rc 0) rc (recur (+! i 1)))))))))

(define-fn (sql-backup-stage! [p : (Mut SqlBackup)] [finish? : bool]) -> i32
  #:effects (BackupDdl)
  (let ([left (field p left)])
    (cond
      [finish?
       ;; The last page stays outstanding until the destination commits.
       (if (= left 1) (with-view ([objects p -> objects]) (execute! objects)) 21)]
      [(!= left (field p total)) 21]
      [else
       (let ([rc (with-view ([drops p -> drops]) (execute! drops))])
         (when (!= rc 0) (return rc)))
       (let ([rc (with-view ([creates p -> creates]) (execute! creates))])
         (when (= rc 0)
           (set-field! p left (- left 1))
           (set-field! p drops (vec-new #:types (BackupStatement)))
           (set-field! p creates (vec-new #:types (BackupStatement))))
         rc)])))

;; Binding only borrows the two pinned catalogs. A chunk is fully owned
;; before the first destination write and is replayed with its autoindexes.
;; Advance progress only after all records and secondary keys succeeded.
(define-fn (sql-backup-copy! [p : (Mut SqlBackup)] [src : (Mut TxState)]
                             [eng : (Ref DbEngine)] [dest : (Mut TxState)]
                             [budget : (Mut i32)]
                             [bind : (Fn ([tid : u32] [batch : (Mut SqlWriteBatch)]) -> i32)]) -> i32
  #:inline always
  (when (= (field p left) (field p total)) (return 21))
  (loop ()
    (let ([left (field p left)] [cur (field p current)] [off (field p offset)]
          [limit (deref budget)])
      (cond
        [(or (<= limit 0) (<= left 1)) 0]
        [else
         (let* ([table (with-view ([tables p -> tables])
                         (let-view ([(ts nt) (vec-slice tables)])
                           (if (< cur nt) (slice-ref ts cur) (BackupTable 0 -1 0))))]
                [rows (field table rows)] [tid (field table tid)] [cid (field table cid)])
           (when (>= off rows) (return 11))
           (let* ([chunk (min CHUNK (- rows off))]
                  [batch (if (>= cid 0)
                             (sql-batch-window-clustered src tid (zext u32 cid) off chunk)
                             (sql-batch-window src tid off chunk))])
             (when (or (!= (sqlite_io_peek_page_err) 0) (!= (sql-batch-rows batch) chunk))
               (return 1))
             (let ([rc (bind tid batch)])
               (when (!= rc 0) (return rc)))
             (let ([rc (sql-batch-replay! batch eng dest)])
               (when (!= rc 0) (return rc)))
             (when (!= (sqlite_io_peek_page_err) 0) (return 1))
             (if (= chunk (- rows off))
                 (begin (set-field! p current (+ cur 1)) (set-field! p offset 0))
                 (set-field! p offset (+ off chunk))))
           (set-field! p left (- left 1))
           (mut-set! budget (- limit 1))
           (recur))]))))
