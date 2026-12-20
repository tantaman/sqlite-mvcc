#lang bedrock

;; The source transaction and catalog stay pinned until backup_finish.
;; The plan owns the SQL text and the row offsets across backup_step calls.
;; One page stages the tables, each data page copies up to 128 rows, and a
;; last page builds the remaining objects and publishes the transaction.
(require bedrock/std/vec bedrock/std/bytes-sugar "../common/bytes.rkt" "../sql-core/sql-buffer.rkt"
         "../sql-core/sql-catalog.rkt" "../sql-core/sql-index.rkt" "../sql-core/sql-enums.rkt"
         "../storage/mvcc.rkt" "../sql-rows/sql-write-batch.rkt"
         (only-in "../storage/storage-io.rkt" sqlite_io_peek_page_err))

(provide SqlBackup SqlBackupSession
         BackupDdl BackupBeginDest BackupCopyRows BackupDestErrmsg BackupCommitDest
         sql-backup-new sql-backup-table! sql-backup-create!
         sql-backup-drop! sql-backup-add! sql-backup-add-indexes!
         sql-backup-add-defs! sql-backup-drop-views!
         sql-backup-add-enums! sql-backup-drop-enums!
         sql-backup-stage! sql-backup-copy! sql-backup-pages
         sql-backup-session-new sql-backup-session-step!
         sql-backup-session-remaining sql-backup-session-pagecount)

(define-const CHUNK : u64 128)
(define-effect (BackupDdl [sql : (Ref Bytes)] [sequence? : bool]) -> i32 #:call)
(define-effect (BackupBeginDest [plan : (Mut SqlBackup)] [err : (Mut Bytes)]) -> i32 #:call)
(define-effect (BackupCopyRows [plan : (Mut SqlBackup)] [budget : (Mut i32)] [err : (Mut Bytes)]) -> i32 #:call)
(define-effect (BackupDestErrmsg [out : (Mut Bytes)]) -> Unit #:call)
(define-effect (BackupCommitDest) -> i32 #:call)

(define-struct BackupStatement #:layout c [sql : Bytes] [sequence : bool])
(define-struct BackupTable #:layout c [tid : u32] [cid : i32] [rows : u64])
(define-struct SqlBackup #:layout c
  [drops : (Vec BackupStatement)] [creates : (Vec BackupStatement)]
  [objects : (Vec BackupStatement)] [tables : (Vec BackupTable)]
  [total : u64] [left : u64] [current : u64] [offset : u64])

(define-struct SqlBackupSession #:layout c
  [plan           : SqlBackup]
  [dest-db        : u64]
  [dest-sdb       : u64]
  [dest-adb       : u64]
  [src-sdb        : u64]
  [src-tx         : u64]
  [src-cat        : u64]
  [src-stripe     : u8]
  [src-user-ver   : i32]
  [dest-tx-active : bool]
  [schema-created : bool]
  [done           : bool]
  [last-err       : i32]
  [errmsg         : Bytes])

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

(define-fn (backup-cstr-len [b : (Ref Bytes)]) -> u64
  (let-view ([(s n) (bytes-slice b)])
    (loop ([i : u64 0]) #:invariant (<= i n)
      (if (and (< i n) (!= (slice-ref s i) 0))
          (recur (+! i 1))
          i))))

(define-fn (sql-backup-add-indexes! [p : (Mut SqlBackup)] [indexes : (Ref SqlIndexes)]) -> Unit
  (with-view ([items indexes -> entries])
    (let-view ([(xs count) (vec-slice items)])
      (for-index ([i count])
        (let-view ([entry (slice-at xs i)] [im (shared-deref entry)])
          (when (not (field im is-autoindex))
            (with-view ([sq im -> sql])
              (let ([clen (backup-cstr-len sq)])
                (when (> clen 0)
                  (let-view ([(s n) (bytes-slice sq)])
                    (let ([take (min clen n)])
                      (let-view ([sub (sub-slice s 0 take)])
                        (sql-backup-add! p sub take)))))))))))))

(define-fn (sql-backup-add-defs! [p : (Mut SqlBackup)] [defs : (Ref SqlDefinitions)]) -> Unit
  (with-view ([items defs -> entries])
    (let-view ([(xs count) (vec-slice items)])
      (for-index ([i count])
        (let-view ([entry (slice-at xs i)] [d (shared-deref entry)])
          (with-view ([sq d -> sql])
            (let ([clen (backup-cstr-len sq)])
              (when (> clen 0)
                (let-view ([(s n) (bytes-slice sq)])
                  (let ([take (min clen n)])
                    (let-view ([sub (sub-slice s 0 take)])
                      (sql-backup-add! p sub take))))))))))))

(define-fn (sql-backup-drop-views! [p : (Mut SqlBackup)] [views : (Ref SqlDefinitions)]) -> Unit
  (with-view ([items views -> entries])
    (let-view ([(xs count) (vec-slice items)])
      (for-index ([i count])
        (let-view ([entry (slice-at xs i)] [d (shared-deref entry)])
          (with-view ([nm d -> name])
            (let ([clen (backup-cstr-len nm)])
              (when (> clen 0)
                (let-view ([(s n) (bytes-slice nm)])
                  (let ([take (min clen n)])
                    (let-view ([sub (sub-slice s 0 take)])
                      (sql-backup-drop! p sub take 1))))))))))))

(define-fn (sql-backup-add-enums! [p : (Mut SqlBackup)] [enums : (Ref SqlEnums)]) -> Unit
  (with-view ([items enums -> entries])
    (let-view ([(xs count) (vec-slice items)])
      (for-index ([i count])
        (let-view ([entry (slice-at xs i)] [em (shared-deref entry)])
          (with-view ([sq em -> sql])
            (let ([clen (backup-cstr-len sq)])
              (when (> clen 0)
                (let-view ([(s n) (bytes-slice sq)])
                  (let ([take (min clen n)])
                    (let-view ([sub (sub-slice s 0 take)])
                      (sql-backup-create! p sub take))))))))))))

(define-fn (sql-backup-drop-enums! [p : (Mut SqlBackup)] [enums : (Ref SqlEnums)]) -> Unit
  (with-view ([items enums -> entries])
    (let-view ([(xs count) (vec-slice items)])
      (for-index ([i count])
        (let-view ([entry (slice-at xs i)] [em (shared-deref entry)])
          (with-view ([nm em -> name])
            (let ([clen (backup-cstr-len nm)])
              (when (> clen 0)
                (let-view ([(s n) (bytes-slice nm)])
                  (let ([take (min clen n)])
                    (let-view ([sub (sub-slice s 0 take)])
                      (sql-backup-drop! p sub take 2))))))))))))

;; Copy every destination name before the first DDL can replace its catalog.
;; kind: 0 = TABLE, 1 = VIEW, 2 = TYPE ... CASCADE.
(define-fn (sql-backup-drop! [p : (Mut SqlBackup)] [name : (Ref (Slice u8 n))] [n : u64]
                             [kind : i32]) -> Unit
  (let ([sql (cond [(= kind 1) (bytes-lit "DROP VIEW IF EXISTS ")]
                   [(= kind 2) (bytes-lit "DROP TYPE IF EXISTS ")]
                   [else (bytes-lit "DROP TABLE IF EXISTS ")])])
    (sql-append-escaped! sql name n 34 #t)
    (when (= kind 2)
      (bytes-append-lit! sql " CASCADE"))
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

;; ============================================================================
;; Checked Online Backup Session State Machine (`sqlite3_backup_*`)
;; ============================================================================

(define-fn (sql-backup-session-new [dest-db : u64] [dest-sdb : u64] [dest-adb : u64]
                                   [src-sdb : u64] [src-tx : u64] [src-cat : u64]
                                   [src-stripe : u8] [src-user-ver : i32]) -> SqlBackupSession
  (SqlBackupSession (sql-backup-new)
                    dest-db dest-sdb dest-adb
                    src-sdb src-tx src-cat src-stripe src-user-ver
                    #f #f #f 0 (bytes-empty)))

(define-fn (sql-backup-session-remaining [s : (Ref SqlBackupSession)]) -> i32
  (if (field s done)
      0
      (with-view ([pl s -> plan]) (sql-backup-pages pl #t))))

(define-fn (sql-backup-session-pagecount [s : (Ref SqlBackupSession)]) -> i32
  (with-view ([pl s -> plan]) (sql-backup-pages pl #f)))

(define-fn (sql-backup-session-step! [s : (Mut SqlBackupSession)] [nPage : i32]) -> i32
  #:effects (BackupDdl BackupBeginDest BackupCopyRows BackupDestErrmsg BackupCommitDest)
  (when (field s done) (return 101)) ;; SQLITE_DONE
  (when (!= (field s last-err) 0) (return (field s last-err)))
  (var [budget : i32 (if (< nPage 0) 2147483647 nPage)])
  (when (= budget 0) (return 0))
  ;; Phase 1: Begin atomic destination transaction, drop existing objects, stage tables/enums.
  (when (and (not (field s schema-created)) (> budget 0))
    (when (not (field s dest-tx-active))
      (var [eb : Bytes (bytes-empty)])
      (let ([brc (with-view #:mut ([pl s -> plan]) (perform BackupBeginDest pl eb))])
        (when (!= brc 0)
          (set-field! s last-err brc)
          (set-field! s errmsg eb)
          (return brc))
        (set-field! s dest-tx-active #t)))
    (let ([p1-rc (with-view #:mut ([pl s -> plan]) (sql-backup-stage! pl #f))])
      (when (!= p1-rc 0)
        (var [eb : Bytes (bytes-empty)])
        (perform BackupDestErrmsg eb)
        (set-field! s last-err p1-rc)
        (set-field! s errmsg eb)
        (return p1-rc)))
    (set-field! s schema-created #t)
    (set! budget (- budget 1)))
  ;; Phase 2: Copy table rows in 128-row chunks into destination transaction.
  (when (and (> budget 0) (> (with-view ([pl s -> plan]) (sql-backup-pages pl #t)) 1))
    (var [eb : Bytes (bytes-empty)])
    (let ([rc (with-view #:mut ([pl s -> plan]) (perform BackupCopyRows pl budget eb))])
      (when (!= rc 0)
        (when (= (bytes-len eb) 0)
          (set! eb (bytes-lit "backup row copy failed")))
        (set-field! s last-err rc)
        (set-field! s errmsg eb)
        (return rc))))
  ;; Phase 3: Stage secondary indexes, triggers and views, then publish atomically.
  (when (and (> budget 0) (= (with-view ([pl s -> plan]) (sql-backup-pages pl #t)) 1))
    (let ([p3-rc (with-view #:mut ([pl s -> plan]) (sql-backup-stage! pl #t))])
      (when (!= p3-rc 0)
        (var [eb : Bytes (bytes-empty)])
        (perform BackupDestErrmsg eb)
        (set-field! s last-err p3-rc)
        (set-field! s errmsg eb)
        (return p3-rc)))
    (let ([crc (perform BackupCommitDest)])
      (set-field! s dest-tx-active #f)
      (when (!= crc 0)
        (set-field! s last-err crc)
        (set-field! s errmsg (bytes-lit "backup destination commit failed"))
        (return crc)))
    (set-field! s done #t)
    (return 101))
  (if (field s done) 101 0))
