#lang bedrock

;; 0-Unsafe Connection, Attached DBs, Catalog Pinning, Collations, Hooks &
;; Multi-DB Atomic Commit Coordinator (`sqlite/rt-conn.rkt`).
;;
;; Replaces `sqlite/engine/connection.brk`, `sqlite/engine/database.brk`,
;; connection accessors in `sqlite/engine/backup.brk`, and multi-DB atomic
;; commit coordination in `sqlite/engine/explain.brk`.

(require (for-syntax racket/base)
         bedrock/std/vec
         bedrock/std/cstring
         bedrock/std/optional-box
         bedrock/std/sync
         bedrock/std/bytes-sugar
         "../common/bytes.rkt"
         "../storage/mvcc.rkt"
         "../storage/storage-io.rkt"
         "../common/sql-text.rkt"
         "../common/sql-cell.rkt"
         "../sql-core/sql-table.rkt"
         "../sql-core/sql-index.rkt"
         "../sql-core/sql-catalog.rkt"
         "../sql-core/sql-enums.rkt"
         "../sql-core/sql-collation.rkt"
         "../sql-core/sql-functions.rkt"
         "../sql-core/sql-savepoints.rkt"
         "../sql-core/sql-stats.rkt"
         "../grammar/sql-uri.rkt"
         (only-in "../grammar/sql-syntax.rkt" rowid-name-bit)
         (only-in "../sql-core/sql-resolve.rkt" LacksColumn sql-select-lacks?)
         "sql-library.rkt"
         "../sql-exec/sql-control-plane.rkt"
         "../sql-exec/sql-stmt-exec.rkt"
         "../sql-branch/sql-branch-api.rkt"
         (only-in "../storage/branch.rkt" db-engine-sweep-objects!)
         "../grammar/sql-parser-ast.rkt"
         "rt-ffi.rkt"
         "rt-types.rkt"
         "rt-shared-db.rkt")

(provide
  ;; Effect for materializing borrowed Volcano cursors (handled by `rt-stmt.rkt`)
  RtMaterializeCursors

  ;; Catalog token helpers for `SqlSavepoints`
  rt-cat-box-to-token
  rt-cat-token-clone
  rt-cat-token-release!
  rt-begin-catalog-tx-slot!

  ;; Active connection / collation helpers
  rt-custom-collate
  rt-column-collation
  rt-db-main-sdb
  rt-db-active-sdb
  rt-db-get-ast-arena!

  ;; Error & status helpers
  rt-db-clear-error!
  rt-db-set-error!
  rt-db-set-error-bytes!
  rt-db-set-error-cstr!
  rt-db-return-rc
  rt-db-progress-cancelled!
  rt-db-invoke-busy!
  rt-db-errmsg-ptr
  rt-db-errcode
  rt-db-extended-errcode
  rt-db-extended-result-codes!
  rt-db-error-offset
  rt-db-changes
  rt-db-changes64
  rt-db-total-changes
  rt-db-total-changes64
  rt-db-last-insert-rowid
  rt-db-set-last-insert-rowid!

  ;; Catalog resolution, pinning, AttachedDb & transaction lifecycle
  rt-opt-sdb-clone
  rt-cat-slot-refresh!
  rt-db-get-catalog!
  rt-adb-get-catalog!
  rt-db-set-tx-cat!
  rt-adb-set-tx-cat!
  rt-begin-catalog-tx!
  rt-db-ensure-temp-db!
  rt-db-find-attached-idx
  rt-db-get-tx-for-adb!
  rt-db-begin-attached-txs!
  rt-db-abort-attached-txs!
  rt-db-clear-savepoints!
  rt-db-clear-tx-state!
  rt-db-abort-main-tx!

  ;; Schema / object / table / view resolution
  RtResolvedObj
  rt-resolved-none
  rt-db-resolve-schema-sdb
  rt-db-resolve-schema-target!
  rt-db-resolve-object!
  rt-db-resolve-table!
  rt-db-resolve-table-or-view!
  rt-lacks-column?
  rt-view-owner

  ;; Connection allocation & destruction
  rt-conn-alloc-handle!
  rt-conn-alloc-err-handle!
  rt-conn-destroy-now!

  ;; Public `sqlite3_*` connection APIs
  rt-sqlite3-open-v2!
  rt-sqlite3-close!
  rt-sqlite3-close-v2!
  rt-sqlite3-txn-state
  rt-sqlite3-db-release-memory
  rt-sqlite3-file-control!
  rt-sqlite3-enable-load-extension!
  rt-sqlite3-load-extension!
  rt-sqlite3-db-mutex
  rt-sqlite3-wal-hook!
  rt-sqlite3-wal-autocheckpoint!
  rt-sqlite3-create-collation-v2!
  rt-sqlite3-trace!
  rt-sqlite3-trace-v2!
  rt-sqlite3-progress-handler!
  rt-sqlite3-set-authorizer!
  rt-sqlite3-update-hook!
  rt-sqlite3-commit-hook!
  rt-sqlite3-rollback-hook!
  rt-sqlite3-table-column-metadata!
  rt-sqlite3-get-autocommit
  rt-sqlite3-db-readonly
  rt-sqlite3-db-filename
  rt-sqlite3-limit!
  rt-sqlite3-db-config-va!
  rt-sqlite3-wal-checkpoint-v2!
  rt-sqlite3-interrupt!
  rt-sqlite3-is-interrupted
  rt-sqlite3-busy-handler!
  rt-sqlite3-busy-timeout!
  rt-sqlite3-mvcc-stats!
  rt-sqlite3-mvcc-sync-remote!
  rt-sqlite3-mvcc-head-etag!
  rt-sqlite3-mvcc-set-head-etag!
  rt-sqlite3-mvcc-head-snapshot!
  rt-sqlite3-mvcc-apply-remote-head!
  rt-sqlite3-mvcc-notify-etag!
  rt-sqlite3-mvcc-gc-objects!
  rt-sqlite3-mvcc-sweep-objects!

  ;; Multi-DB atomic commit coordinator
  RtCommitParticipant
  rt-db-commit-ddl-locked!
  rt-db-commit-one-tx!
  rt-db-commit-multi-atomic!
  rt-db-commit-all-txs!)

;; ============================================================================
;; Effects & Savepoint Catalog Token Helpers
;; ============================================================================

;; Materializes any borrowed Volcano streaming cursors on `db` before a tx
;; abort/commit/rollback-to. Handled in `rt-stmt.rkt`.
(define-effect (RtMaterializeCursors [db-handle : u64]) -> Unit #:call)

(define-fn (rt-cat-box-to-token [cat : (Shared RtCatalogSnap)]) -> u64
  (rt-handle-alloc cat))

(define-fn (rt-cat-token-clone [tok : u64]) -> OptCatalogSnap
  (let-view ([(xs xn) (rt-handle-view #:types ((Shared RtCatalogSnap)) tok)])
    (if (> xn 0)
        (let-view ([sh (slice-at xs 0)])
          (CatSome (shared-clone sh)))
        (CatNone))))

(define-fn (rt-cat-token-release! [tok : u64]) -> Unit
  (when (!= tok 0)
    (rt-handle-free! #:types ((Shared RtCatalogSnap)) tok)))

;; ============================================================================
;; String / Slice Helpers & Active Collations
;; ============================================================================

(define-fn (rt-slice-binary-cmp [a : (Ref (Slice u8 la))] [la : u64]
                                [b : (Ref (Slice u8 lb))] [lb : u64]) -> i32
  (let ([m (min la lb)])
    (loop ([i : u64 0]) #:invariant (<= i m)
      (if (< i m)
          (let ([ca (slice-ref a i)] [cb (slice-ref b i)])
            (cond [(< ca cb) -1]
                  [(> ca cb) 1]
                  [else (recur (+! i 1))]))
          (cond [(< la lb) -1]
                [(> la lb) 1]
                [else 0])))))

(define-fn (rt-custom-collate [sa : (Ref (Slice u8 la))] [la : u64]
                              [sb : (Ref (Slice u8 lb))] [lb : u64]
                              [coll : u8]) -> i32
  (let ([dbh (rt-active-coll-db-get)])
    (when (and (!= dbh 0) (>= coll 3))
      (let ([idx (zext u64 (- coll 3))])
        (when (< idx RT_MVCC_MAX_CUSTOM_COLLS)
          (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
            (when (> xn 0)
              (let-view ([db (slice-at xs 0)])
                (with-view ([colls db -> collations])
                  (let ([found : bool
                         (vec-with-ref colls idx
                           (lambda ([ce : (Ref RtCollationEntry)])
                             (rt-collation-present? ce))
                           #f)])
                    (when found
                      (return
                        (vec-with-ref colls idx
                          (lambda ([ce : (Ref RtCollationEntry)])
                            (rt-collation-compare! ce sa la sb lb))
                          0))))))))))))
  (rt-slice-binary-cmp sa la sb lb))

(define-fn (rt-column-collation [t : (Ref SqlTable)] [ci : i32]) -> u8
  (let ([coll (with-view ([cols t -> cols])
                (vec-with-ref cols (zext u64 ci)
                  (lambda ([f : (Ref SqlField)]) (field f collation))
                  COLL_BINARY))])
    (when (!= coll COLL_CUSTOM_UNRESOLVED) (return coll))
    (let ([dbh (rt-active-coll-db-get)])
      (when (= dbh 0) (return coll))
      (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
        (if (> xn 0)
            (let-view ([db (slice-at xs 0)])
              (with-view ([cn db -> coll-names])
                (sql-column-collation cn t ci)))
            coll)))))

(define-fn (rt-slice-ci-eq? [a : (Ref (Slice u8 la))] [la : u64]
                            [b : (Ref (Slice u8 lb))] [lb : u64]) -> bool
  (and (= la lb) (= (slice-cmp-nocase a b la) 0)))

(define-fn (rt-cstring-ci-eq-slice? [cs : (Ref CString)]
                                    [s : (Ref (Slice u8 n))] [n : u64]) -> bool
  (if (cstring-null? cs)
      #f
      (let-view ([(a la) (cstring-view cs)])
        (rt-slice-ci-eq? a la s n))))

(define-fn (rt-is-main-name? [db : (Ref RtConn)]
                             [s : (Ref (Slice u8 n))] [n : u64]) -> bool
  (or (slice-match-ci s n [("main") #t] [else #f])
      (with-view ([mn db -> main-db-name])
        (rt-cstring-ci-eq-slice? mn s n))))

(define-fn (rt-is-temp-name? [s : (Ref (Slice u8 n))] [n : u64]) -> bool
  (slice-match-ci s n [("temp" "temporary") #t] [else #f]))

(define-fn (rt-is-temp-strict? [s : (Ref (Slice u8 n))] [n : u64]) -> bool
  (slice-match-ci s n [("temp") #t] [else #f]))

;; ============================================================================
;; Active / Main SharedDb Accessors & Error Handling
;; ============================================================================

(define-fn (rt-db-main-sdb [db : (Ref RtConn)]) -> OptSharedDb
  (with-view ([ms db -> main-sdb])
    (match ms
      [(SdbSome sh) (SdbSome (shared-clone sh))]
      [(SdbNone)
       (with-view ([s db -> sdb])
         (match s
           [(SdbSome sh) (SdbSome (shared-clone sh))]
           [(SdbNone) (SdbNone)]))])))

(define-fn (rt-db-active-sdb [db : (Ref RtConn)]) -> OptSharedDb
  (with-view ([s db -> sdb])
    (match s
      [(SdbSome sh) (SdbSome (shared-clone sh))]
      [(SdbNone) (rt-db-main-sdb db)])))

(define-fn (rt-db-get-ast-arena! [db : (Mut RtConn)]) -> Unit
  (when (with-view ([aa db -> ast-arena]) (box-empty? aa))
    (set-field! db ast-arena (box-present (sql-ast-arena-new)))))

(define-fn (rt-db-clear-error-slow! [db : (Mut RtConn)]) -> Unit
  #:inline never
  (set-field! db errcode RT_SQLITE_OK)
  (set-field! db extended-errcode RT_SQLITE_OK)
  (set-field! db error-offset -1)
  (let ([b (bytes-lit "not an error")])
    (bytes-push! b 0)
    (set-field! db errmsg b)))

(define-fn (rt-db-clear-error! [db : (Mut RtConn)]) -> Unit
  #:inline always
  (when (or (!= (field db errcode) RT_SQLITE_OK)
            (!= (field db extended-errcode) RT_SQLITE_OK)
            (!= (field db error-offset) -1))
    (rt-db-clear-error-slow! db)))

(define-fn (rt-db-set-error! [db : (Mut RtConn)] [code : i32]
                             [msg : (Ref (Slice u8 n))] [n : u64]) -> Unit
  (set-field! db extended-errcode code)
  (set-field! db errcode (bitand code #xFF))
  (let ([take (min n 511)])
    (let-view ([sub (sub-slice msg 0 take)])
      (let ([b (bytes-from-slice sub take)])
        (bytes-push! b 0)
        (set-field! db errmsg b)))))

(define-fn (rt-db-set-error-bytes! [db : (Mut RtConn)] [code : i32]
                                   [msg : (Ref Bytes)]) -> Unit
  (let-view ([(s n) (bytes-slice msg)])
    (let ([eff (if (and (> n 0) (= (slice-ref s (- n 1)) 0)) (- n 1) n)])
      (let-view ([sub (sub-slice s 0 eff)])
        (rt-db-set-error! db code sub eff)))))

(define-fn (rt-db-set-error-cstr! [db : (Mut RtConn)] [code : i32] [p : (Ptr u8)]) -> Unit
  (if (rt-ptr-null? p)
      (let ([b (bytes-empty)])
        (bytes-push! b 0)
        (set-field! db extended-errcode code)
        (set-field! db errcode (bitand code #xFF))
        (set-field! db errmsg b))
      (let ([b (rt-cstr-to-bytes p)])
        (rt-db-set-error-bytes! db code b))))

(define-fn (rt-db-return-rc [db : (Ref RtConn)] [rc : i32]) -> i32 #:inline always
  (if (or (= rc RT_SQLITE_OK) (= rc RT_SQLITE_ROW)
          (= rc RT_SQLITE_DONE) (= rc RT_SQLITE_BUSY_SNAPSHOT))
      rc
      (if (field db extended-rc-enabled) rc (bitand rc #xFF))))

(define-fn (rt-db-progress-cancelled! [db : (Mut RtConn)]) -> bool
  (let ([nops (field db progress-nops)])
    (when (or (<= nops 0) (not (with-view ([ph db -> progress-hook]) (rt-progress-present? ph))))
      (return #f))
    (let ([cnt (+ (field db progress-counter) 1)])
      (if (< cnt nops)
          (begin (set-field! db progress-counter cnt) #f)
          (begin
            (set-field! db progress-counter 0)
            (!= (with-view ([ph db -> progress-hook]) (rt-progress-call! ph)) 0))))))

(define-fn (rt-db-invoke-busy! [db : (Ref RtConn)] [attempt : i32]) -> bool
  (when (not (with-view ([bh db -> busy-hook]) (rt-busy-present? bh)))
    (return #f))
  (when (!= (with-view ([intr db -> interrupted]) (atomic-load intr #:order acquire)) 0)
    (return #f))
  (!= (with-view ([bh db -> busy-hook]) (rt-busy-call! bh attempt)) 0))

(define-fn (rt-default-busy-timeout-cb [arg : (Ptr u8)] [count : i32]) -> i32
  (let ([dbh (rt-handle-from-ptr arg)])
    (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
      (if (= xn 0)
          0
          (let ([delay (let-view ([db (slice-at xs 0)])
                         (sql-cp-busy-delay-ms count (field db busy-timeout-ms)))])
            (if (<= delay 0)
                0
                (begin
                  (rt-nanosleep-ms! delay)
                  1)))))))

(define-fn (rt-db-errmsg-ptr [dbh : u64]) -> (Ptr u8)
  (when (= dbh 0) (return (rt-cstr-oom-ptr)))
  (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
    (if (= xn 0)
        (rt-cstr-oom-ptr)
        (let-view ([db (slice-at xs 0)])
          (with-view ([em db -> errmsg])
            (if (<= (bytes-len em) 1)
                (rt-cstr-not-error-ptr)
                (rt-bytes-cstr-ptr em)))))))

(define-fn (rt-db-errcode [dbh : u64]) -> i32
  (when (= dbh 0) (return RT_SQLITE_NOMEM))
  (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
    (if (= xn 0)
        RT_SQLITE_NOMEM
        (let-view ([db (slice-at xs 0)])
          (if (field db extended-rc-enabled)
              (field db extended-errcode)
              (field db errcode))))))

(define-fn (rt-db-extended-errcode [dbh : u64]) -> i32
  (when (= dbh 0) (return RT_SQLITE_NOMEM))
  (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
    (if (= xn 0)
        RT_SQLITE_NOMEM
        (let-view ([db (slice-at xs 0)])
          (field db extended-errcode)))))

(define-fn (rt-db-extended-result-codes! [dbh : u64] [onoff : i32]) -> i32
  (when (= dbh 0) (return RT_SQLITE_MISUSE))
  (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
    (when (> xn 0)
      (let-view #:mut ([db (slice-at xs 0)])
        (set-field! db extended-rc-enabled (!= onoff 0)))))
  RT_SQLITE_OK)

(define-fn (rt-db-error-offset [dbh : u64]) -> i32
  (when (= dbh 0) (return -1))
  (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
    (if (= xn 0) -1 (let-view ([db (slice-at xs 0)]) (field db error-offset)))))

(define-fn (rt-db-changes [dbh : u64]) -> i32
  (trunc i32 (rt-db-changes64 dbh)))

(define-fn (rt-db-changes64 [dbh : u64]) -> i64
  (when (= dbh 0) (return 0))
  (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
    (if (= xn 0) 0 (let-view ([db (slice-at xs 0)]) (field db last-changes)))))

(define-fn (rt-db-total-changes [dbh : u64]) -> i32
  (trunc i32 (rt-db-total-changes64 dbh)))

(define-fn (rt-db-total-changes64 [dbh : u64]) -> i64
  (when (= dbh 0) (return 0))
  (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
    (if (= xn 0) 0 (let-view ([db (slice-at xs 0)]) (field db total-changes)))))

(define-fn (rt-db-last-insert-rowid [dbh : u64]) -> i64
  (when (= dbh 0) (return 0))
  (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
    (if (= xn 0) 0 (let-view ([db (slice-at xs 0)]) (field db last-insert-rowid)))))

(define-fn (rt-db-set-last-insert-rowid! [dbh : u64] [id : i64]) -> Unit
  (when (!= dbh 0)
    (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
      (when (> xn 0)
        (let-view #:mut ([db (slice-at xs 0)])
          (set-field! db last-insert-rowid id))))))

;; ============================================================================
;; Catalog Slot Refresh, Pinning & `begin-catalog-tx!`
;; ============================================================================

(define-fn (rt-cat-slot-refresh! [sdb : (Ref RtSharedDb)]
                                 [cached-cat : (Mut OptCatalogSnap)]
                                 [cached-gen : (Mut u64)]) -> (Shared RtCatalogSnap)
  (let ([g (with-view ([cg sdb -> catalog-gen]) (atomic-load cg #:order acquire))])
    (when (= (deref cached-gen) g)
      (match cached-cat
        [(CatSome sh) (return (shared-clone sh))]
        [(CatNone) (void)]))
    (var [fresh : OptCatalogSnap (CatNone)])
    (var [fg : u64 0])
    (with-view ([dmu sdb -> ddl-state])
      (let-view ([ds (mutex-lock-view dmu)])
        (set! fresh (CatSome (shared-clone (field ds current-cat))))
        (set! fg (with-view ([cg sdb -> catalog-gen]) (atomic-load cg #:order acquire)))))
    (mut-set! cached-gen fg)
    (match fresh
      [(CatSome sh)
       (let ([ret (shared-clone sh)])
         (mut-set! cached-cat (CatSome sh))
         ret)]
      [(CatNone) (share (rt-catalog-new-empty))])))

(define-fn (rt-db-get-catalog! [db : (Mut RtConn)]) -> (Shared RtCatalogSnap)
  (let ([has-tx (with-view ([t db -> tx]) (not (box-empty? t)))])
    (when has-tx
      (with-view ([tc db -> tx-cat])
        (match tc
          [(CatSome sh) (return (shared-clone sh))]
          [(CatNone) (void)]))
      (with-view ([cc db -> cached-cat])
        (match cc
          [(CatSome sh) (return (shared-clone sh))]
          [(CatNone) (void)])))
    (with-view ([pc db -> pinned-cat])
      (match pc
        [(CatSome sh) (return (shared-clone sh))]
        [(CatNone) (void)]))
    (with-view #:mut ([ms db -> main-sdb] [s db -> sdb]
                      [cc db -> cached-cat] [cg db -> cached-gen])
      (match ms
        [(SdbSome sdb-sh)
         (let-view ([sdb (shared-deref sdb-sh)])
           (rt-cat-slot-refresh! sdb cc cg))]
        [(SdbNone)
         (match s
           [(SdbSome sdb-sh)
            (let-view ([sdb (shared-deref sdb-sh)])
              (rt-cat-slot-refresh! sdb cc cg))]
           [(SdbNone) (share (rt-catalog-new-empty))])]))))

(define-fn (rt-adb-get-catalog! [adb : (Mut RtAttachedDb)]) -> (Shared RtCatalogSnap)
  (let ([has-tx (with-view ([t adb -> tx]) (not (box-empty? t)))])
    (when has-tx
      (with-view ([tc adb -> tx-cat])
        (match tc
          [(CatSome sh) (return (shared-clone sh))]
          [(CatNone) (void)]))
      (with-view ([cc adb -> cached-cat])
        (match cc
          [(CatSome sh) (return (shared-clone sh))]
          [(CatNone) (void)])))
    (let ([sdb-sh (shared-clone (field adb sdb))])
      (let-view ([sdb (shared-deref sdb-sh)])
        (with-view #:mut ([cc adb -> cached-cat] [cg adb -> cached-gen])
          (rt-cat-slot-refresh! sdb cc cg))))))

(define-fn (rt-opt-cat-some? [c : (Ref OptCatalogSnap)]) -> bool #:inline always
  (match c [(CatSome _) #t] [(CatNone) #f]))

(define-fn (rt-opt-sdb-none? [s : (Ref OptSharedDb)]) -> bool #:inline always
  (match s [(SdbSome _) #f] [(SdbNone) #t]))

(define-fn (rt-opt-sdb-readonly? [s : (Ref OptSharedDb)]) -> bool #:inline always
  (match s
    [(SdbSome sh) (let-view ([sdb (shared-deref sh)]) (field sdb is-readonly))]
    [(SdbNone) #f]))

(define-fn (rt-opt-sdb-clone [s : (Ref OptSharedDb)]) -> OptSharedDb #:inline always
  (match s [(SdbSome sh) (SdbSome (shared-clone sh))] [(SdbNone) (SdbNone)]))

(define-fn (rt-db-set-tx-cat! [db : (Mut RtConn)] [new-cat : OptCatalogSnap]) -> Unit
  (let ([had-old (with-view ([tc db -> tx-cat]) (rt-opt-cat-some? tc))]
        [has-new (rt-opt-cat-some? new-cat)])
    (set-field! db tx-cat new-cat)
    (when (or had-old has-new)
      (set-field! db stats (sql-stats-empty)))))

(define-fn (rt-adb-set-tx-cat! [db : (Mut RtConn)] [is-temp? : bool] [att-idx : i32]
                               [new-cat : OptCatalogSnap]) -> Unit
  (var [changed : bool (rt-opt-cat-some? new-cat)])
  (if is-temp?
      (with-view #:mut ([tb db -> temp-db])
        (let-view ([(xs xn) (optional-box-mut-view tb)])
          (when (> xn 0)
            (let-view #:mut ([adb (slice-at xs 0)])
              (when (with-view ([tc adb -> tx-cat]) (match tc [(CatSome _) #t] [(CatNone) #f]))
                (set! changed #t))
              (set-field! adb tx-cat new-cat)))))
      (when (>= att-idx 0)
        (let ([ai (zext u64 att-idx)])
          (with-view #:mut ([att db -> attached])
            (let-view ([(xs xn) (vec-mut-slice att)])
              (when (< ai xn)
                (let-view #:mut ([adb (slice-at xs ai)])
                  (when (with-view ([tc adb -> tx-cat]) (match tc [(CatSome _) #t] [(CatNone) #f]))
                    (set! changed #t))
                  (set-field! adb tx-cat new-cat))))))))
  (when changed
    (set-field! db stats (sql-stats-empty))))

;; Atomically pairs a new `TxState` snapshot with a matching `RtCatalogSnap`
;; (retrying under `sdb-lane-lock` if concurrent DDL races).
(define-fn (rt-begin-catalog-tx-slot! [sdb : (Ref RtSharedDb)]
                                      [cached-cat : (Mut OptCatalogSnap)]
                                      [cached-gen : (Mut u64)]
                                      [read-only? : bool]
                                      [out-stripe : (Mut u8)]
                                      [out-cat : (Mut OptCatalogSnap)]) -> (OptionalBox TxState)
  (mut-set! out-cat (CatNone))
  (mut-set! out-stripe 0)
  (loop ([attempt : i32 0])
    (let ([locked (> attempt 0)])
      (when locked
        (rt-sdb-lane-lock! sdb)
        (rt-sdb-sync-cow-if-needed! sdb))
      (let ([cat (rt-cat-slot-refresh! sdb cached-cat cached-gen)]
            [gen (deref cached-gen)])
        (var [st : u8 0])
        (var [tx-opt : (OptionalBox TxState) (rt-engine-tx-begin! sdb read-only? st)])
        (when (box-empty? tx-opt)
          (when locked (rt-sdb-lane-unlock! sdb))
          (return (box-empty #:types (TxState))))
        (let* ([pub-ddl (!= (with-view ([pd sdb -> publishing-ddl]) (atomic-load pd #:order acquire)) 0)]
               [se-ok (or (not (field sdb is-cow))
                          (= (with-view ([eng sdb -> engine]) (db-engine-schema-epoch eng))
                             (with-view ([lse sdb -> last-schema-epoch]) (atomic-load lse #:order acquire))))]
               [gen-ok (= gen (with-view ([cg sdb -> catalog-gen]) (atomic-load cg #:order acquire)))])
          (when locked (rt-sdb-lane-unlock! sdb))
          (if (and (not pub-ddl) se-ok gen-ok)
              (begin
                (mut-set! out-stripe st)
                (mut-set! out-cat (CatSome cat))
                tx-opt)
              (begin
                (rt-engine-tx-free! sdb tx-opt st)
                (recur (+ attempt 1)))))))))

(define-fn (rt-begin-catalog-tx! [db : (Mut RtConn)] [sdb : (Ref RtSharedDb)]
                                 [is-temp? : bool] [att-idx : i32]
                                 [read-only? : bool]
                                 [out-stripe : (Mut u8)]
                                 [out-cat : (Mut OptCatalogSnap)]) -> (OptionalBox TxState)
  (cond
    [is-temp?
     (with-view #:mut ([tb db -> temp-db])
       (let-view ([(xs xn) (optional-box-mut-view tb)])
         (if (> xn 0)
             (let-view #:mut ([adb (slice-at xs 0)])
               (with-view #:mut ([cc adb -> cached-cat] [cg adb -> cached-gen])
                 (rt-begin-catalog-tx-slot! sdb cc cg read-only? out-stripe out-cat)))
             (box-empty #:types (TxState)))))]
    [(>= att-idx 0)
     (let ([ai (zext u64 att-idx)])
       (with-view #:mut ([att db -> attached])
         (let-view ([(xs xn) (vec-mut-slice att)])
           (if (< ai xn)
               (let-view #:mut ([adb (slice-at xs ai)])
                 (with-view #:mut ([cc adb -> cached-cat] [cg adb -> cached-gen])
                   (rt-begin-catalog-tx-slot! sdb cc cg read-only? out-stripe out-cat)))
               (box-empty #:types (TxState))))))]
    [else
     (with-view #:mut ([cc db -> cached-cat] [cg db -> cached-gen])
       (rt-begin-catalog-tx-slot! sdb cc cg read-only? out-stripe out-cat))]))

;; ============================================================================
;; Temp DB, Attached DBs & Transaction State Management
;; ============================================================================

(define-fn (rt-db-find-attached-idx [db : (Ref RtConn)]
                                    [name : (Ref (Slice u8 n))] [n : u64]) -> i32
  (when (= n 0) (return -1))
  (with-view ([att db -> attached])
    (let ([cnt (vec-len att)])
      (loop ([i : u64 0]) #:invariant (<= i cnt)
        (if (>= i cnt)
            -1
            (if (vec-with-ref att i
                  (lambda ([a : (Ref RtAttachedDb)])
                    (with-view ([al a -> alias])
                      (rt-cstring-ci-eq-slice? al name n)))
                  #f)
                (trunc i32 i)
                (recur (+! i 1))))))))

(define-fn (rt-db-ensure-temp-db! [db : (Mut RtConn)]) -> bool
  (when (with-view ([tb db -> temp-db]) (not (box-empty? tb)))
    (return #t))
  (var [sdb-opt : OptSharedDb (SdbNone)])
  (let* ([mem (bytes-lit ":memory:")]
         [rc (let-view ([(ms mn) (bytes-slice mem)])
               (rt-sdb-acquire! ms mn (bitor RT_SQLITE_OPEN_READWRITE RT_SQLITE_OPEN_CREATE) sdb-opt))])
    (when (!= rc RT_SQLITE_OK) (return #f))
    (match sdb-opt
      [(SdbNone) #f]
      [(SdbSome sdb-sh)
       (let* ([tn (bytes-lit "temp")]
              [al (let-view ([(s n) (bytes-slice tn)]) (cstring-copy s n))]
              [la (let-view ([(s n) (bytes-slice tn)]) (cstring-copy s n))]
              [has-main-tx (with-view ([t db -> tx]) (not (box-empty? t)))]
              [main-ro (with-view ([t db -> tx])
                         (let-view ([(ts tn2) (optional-box-view t)])
                           (if (> tn2 0)
                               (let-view ([tx (slice-at ts 0)]) (field tx read-only))
                               #f)))])
         (var [adb : RtAttachedDb
               (RtAttachedDb al la sdb-sh (box-empty #:types (TxState)) 0 (CatNone) (CatNone) 0 #t)])
         (when has-main-tx
           (var [st : u8 0])
           (var [oc : OptCatalogSnap (CatNone)])
           (let ([sh-c (shared-clone (field adb sdb))])
             (let-view ([tsdb (shared-deref sh-c)])
               (with-view #:mut ([cc adb -> cached-cat] [cg adb -> cached-gen])
                 (let ([ttx (rt-begin-catalog-tx-slot! tsdb cc cg main-ro st oc)])
                   (when (box-empty? ttx)
                     (rt-sdb-release! (shared-clone (field adb sdb)))
                     (return #f))
                   (set-field! adb tx ttx)
                   (set-field! adb tx-stripe st))))))
         (set-field! db temp-db (box-present adb))
         #t)])))

(define-fn (rt-db-get-tx-for-adb! [db : (Mut RtConn)] [is-temp? : bool] [att-idx : i32]) -> bool
  (let ([has-main-tx (with-view ([t db -> tx]) (not (box-empty? t)))]
        [main-ro (with-view ([t db -> tx])
                   (let-view ([(ts tn) (optional-box-view t)])
                     (if (> tn 0) (let-view ([tx (slice-at ts 0)]) (field tx read-only)) #f)))])
    (if is-temp?
        (with-view #:mut ([tb db -> temp-db])
          (let-view ([(xs xn) (optional-box-mut-view tb)])
            (if (= xn 0)
                #f
                (let-view #:mut ([adb (slice-at xs 0)])
                  (if (with-view ([t adb -> tx]) (not (box-empty? t)))
                      #t
                      (if (not has-main-tx)
                          #f
                          (let ([sdb-sh (shared-clone (field adb sdb))])
                            (var [st : u8 0]) (var [oc : OptCatalogSnap (CatNone)])
                            (let ([ttx (let-view ([tsdb (shared-deref sdb-sh)])
                                         (with-view #:mut ([cc adb -> cached-cat] [cg adb -> cached-gen])
                                           (rt-begin-catalog-tx-slot! tsdb cc cg main-ro st oc)))])
                              (if (box-empty? ttx)
                                  #f
                                  (begin
                                    (set-field! adb tx ttx)
                                    (set-field! adb tx-stripe st)
                                    #t))))))))))
        (if (< att-idx 0)
            #f
            (let ([ai (zext u64 att-idx)])
              (with-view #:mut ([att db -> attached])
                (let-view ([(xs xn) (vec-mut-slice att)])
                  (if (>= ai xn)
                      #f
                      (let-view #:mut ([adb (slice-at xs ai)])
                        (if (with-view ([t adb -> tx]) (not (box-empty? t)))
                            #t
                            (if (not has-main-tx)
                                #f
                                (let ([sdb-sh (shared-clone (field adb sdb))])
                                  (var [st : u8 0]) (var [oc : OptCatalogSnap (CatNone)])
                                  (let ([ttx (let-view ([asdb (shared-deref sdb-sh)])
                                               (with-view #:mut ([cc adb -> cached-cat] [cg adb -> cached-gen])
                                                 (rt-begin-catalog-tx-slot! asdb cc cg main-ro st oc)))])
                                    (if (box-empty? ttx)
                                        #f
                                        (begin
                                          (set-field! adb tx ttx)
                                          (set-field! adb tx-stripe st)
                                          #t)))))))))))))))

(define-fn (rt-adb-free-tx! [adb : (Mut RtAttachedDb)]) -> Unit
  (let ([sdb-sh (shared-clone (field adb sdb))]
        [st (field adb tx-stripe)])
    (let-view ([sdb (shared-deref sdb-sh)])
      (with-view #:mut ([txopt adb -> tx])
        (rt-engine-tx-free! sdb txopt st))))
  (set-field! adb tx-cat (CatNone)))

(define-fn (rt-db-abort-attached-txs! [db : (Mut RtConn)]) -> Unit
  (with-view #:mut ([tb db -> temp-db])
    (let-view ([(xs xn) (optional-box-mut-view tb)])
      (when (> xn 0)
        (let-view #:mut ([adb (slice-at xs 0)])
          (rt-adb-free-tx! adb)))))
  (with-view #:mut ([att db -> attached])
    (let-view ([(xs xn) (vec-mut-slice att)])
      (for-index ([i xn])
        (let-view #:mut ([adb (slice-at xs i)])
          (rt-adb-free-tx! adb))))))

(define-fn (rt-db-begin-attached-txs! [db : (Mut RtConn)] [read-only? : bool]) -> i32
  ;; Open temp-db tx if present
  (var [failed : bool #f])
  (with-view #:mut ([tb db -> temp-db])
    (let-view ([(xs xn) (optional-box-mut-view tb)])
      (when (> xn 0)
        (let-view #:mut ([adb (slice-at xs 0)])
          (when (with-view ([t adb -> tx]) (box-empty? t))
            (let ([sdb-sh (shared-clone (field adb sdb))])
              (var [st : u8 0]) (var [oc : OptCatalogSnap (CatNone)])
              (let ([ttx (let-view ([sdb (shared-deref sdb-sh)])
                           (with-view #:mut ([cc adb -> cached-cat] [cg adb -> cached-gen])
                             (rt-begin-catalog-tx-slot! sdb cc cg read-only? st oc)))])
                (if (box-empty? ttx)
                    (set! failed #t)
                    (begin
                      (set-field! adb tx ttx)
                      (set-field! adb tx-stripe st))))))))))
  (when failed
    (rt-db-abort-attached-txs! db)
    (var [emsg : Bytes (bytes-empty)])
    (return (rt-take-tx-begin-err emsg)))
  ;; Open each attached DB tx
  (with-view #:mut ([att db -> attached])
    (let-view ([(xs xn) (vec-mut-slice att)])
      (loop ([i : u64 0]) #:invariant (<= i xn)
        (when (and (< i xn) (not failed))
          (let-view #:mut ([adb (slice-at xs i)])
            (when (with-view ([t adb -> tx]) (box-empty? t))
              (let ([sdb-sh (shared-clone (field adb sdb))])
                (var [st : u8 0]) (var [oc : OptCatalogSnap (CatNone)])
                (let ([atx (let-view ([sdb (shared-deref sdb-sh)])
                             (let ([eff-ro (or read-only? (field sdb is-readonly))])
                               (with-view #:mut ([cc adb -> cached-cat] [cg adb -> cached-gen])
                                 (rt-begin-catalog-tx-slot! sdb cc cg eff-ro st oc))))])
                  (if (box-empty? atx)
                      (set! failed #t)
                      (begin
                        (set-field! adb tx atx)
                        (set-field! adb tx-stripe st)))))))
          (recur (+! i 1))))))
  (when failed
    (rt-db-abort-attached-txs! db)
    (var [emsg : Bytes (bytes-empty)])
    (return (rt-take-tx-begin-err emsg)))
  RT_SQLITE_OK)

(define-fn (rt-db-clear-savepoints! [db : (Mut RtConn)]) -> Unit
  (with-view #:mut ([spopt db -> savepoints])
    (let-view ([(xs xn) (optional-box-mut-view spopt)])
      (when (> xn 0)
        (let-view #:mut ([sp (slice-at xs 0)])
          (handle
            (sql-savepoints-pop-from! sp 0)
            [(SpReleaseCat tok) (rt-cat-token-release! tok)])))))
  (set-field! db savepoints (box-empty #:types (SqlSavepoints))))

(define-fn (rt-db-clear-tx-state! [db : (Mut RtConn)]) -> Unit
  (match (rt-db-main-sdb db)
    [(SdbSome sdb-sh)
     (let ([st (field db tx-stripe)])
       (let-view ([sdb (shared-deref sdb-sh)])
         (with-view #:mut ([txopt db -> tx])
           (rt-engine-tx-free! sdb txopt st))))]
    [(SdbNone)
     (set-field! db tx (box-empty #:types (TxState)))])
  (rt-db-set-tx-cat! db (CatNone))
  (rt-db-abort-attached-txs! db)
  (rt-db-clear-savepoints! db)
  (set-field! db has-deferred-fk #f)
  (set-field! db defer-foreign-keys #f))

(define-fn (rt-db-abort-main-tx! [db : (Mut RtConn)]) -> Unit
  #:effects (RtMaterializeCursors)
  (perform RtMaterializeCursors (field db self-handle))
  (rt-db-clear-tx-state! db)
  (with-view ([rh db -> rollback-hook])
    (when (rt-rollback-present? rh)
      (rt-rollback-call! rh))))

;; ============================================================================
;; Schema, Object, Table & View Resolution
;; ============================================================================

;; Result of resolving a table/view across `(temp, main, attached[0..9])`.
;; `kind`: 1=table, 2=view, 0=not found, -1=unknown schema.
;; `is-temp`: #t if in temp-db; `att-idx`: >= 0 if in attached[att-idx], -1 for main/temp.
(define-struct RtResolvedObj
  [kind      : i32]
  [is-temp   : bool]
  [att-idx   : i32]
  [sdb       : OptSharedDb]
  [cat       : OptCatalogSnap]
  [tm        : OptTableMeta]
  [view-slot : i32])

(define-fn (rt-resolved-none [kind : i32]) -> RtResolvedObj
  (RtResolvedObj kind #f -1 (SdbNone) (CatNone) (TmNone) -1))

(define-fn (rt-db-resolve-schema-sdb [db : (Ref RtConn)]
                                     [has-schema? : bool]
                                     [schema : (Ref (Slice u8 sn))] [sn : u64]) -> OptSharedDb
  (when (or (not has-schema?) (= sn 0) (rt-is-main-name? db schema sn))
    (return (rt-db-main-sdb db)))
  (when (rt-is-temp-name? schema sn)
    (with-view ([tb db -> temp-db])
      (let-view ([(xs xn) (optional-box-view tb)])
        (return (if (> xn 0)
                    (let-view ([adb (slice-at xs 0)]) (SdbSome (shared-clone (field adb sdb))))
                    (SdbNone))))))
  (let ([idx (rt-db-find-attached-idx db schema sn)])
    (if (< idx 0)
        (SdbNone)
        (with-view ([att db -> attached])
          (vec-with-ref att (zext u64 idx)
            (lambda ([a : (Ref RtAttachedDb)]) (SdbSome (shared-clone (field a sdb))))
            (SdbNone))))))

;; Resolves explicit schema name / `is-temp` flag into `(kind, is-temp, att-idx, sdb)`.
;; Returns kind: 1=found, 0=temp not yet created (when `!create-temp`), -1=unknown schema.
(define-fn (rt-db-resolve-schema-target! [db : (Mut RtConn)]
                                         [has-schema? : bool]
                                         [schema : (Ref (Slice u8 sn))] [sn : u64]
                                         [want-temp? : bool] [create-temp? : bool]) -> RtResolvedObj
  (let ([eff-temp (or want-temp? (and has-schema? (> sn 0) (rt-is-temp-name? schema sn)))])
    (when eff-temp
      (when (with-view ([tb db -> temp-db]) (box-empty? tb))
        (when (not create-temp?) (return (rt-resolved-none 0)))
        (when (not (rt-db-ensure-temp-db! db)) (return (rt-resolved-none -1))))
      (let ([sdb-opt (with-view ([tb db -> temp-db])
                       (let-view ([(xs xn) (optional-box-view tb)])
                         (if (> xn 0)
                             (let-view ([a (slice-at xs 0)]) (SdbSome (shared-clone (field a sdb))))
                             (SdbNone))))])
        (return (RtResolvedObj 1 #t -1 sdb-opt (CatNone) (TmNone) -1))))
    (when (or (not has-schema?) (= sn 0) (rt-is-main-name? db schema sn))
      (return (RtResolvedObj 1 #f -1 (rt-db-main-sdb db) (CatNone) (TmNone) -1)))
    (let ([idx (rt-db-find-attached-idx db schema sn)])
      (when (< idx 0) (return (rt-resolved-none -1)))
      (let ([sdb-opt (with-view ([att db -> attached])
                       (vec-with-ref att (zext u64 idx)
                         (lambda ([a : (Ref RtAttachedDb)]) (SdbSome (shared-clone (field a sdb))))
                         (SdbNone)))])
        (RtResolvedObj 1 #f idx sdb-opt (CatNone) (TmNone) -1)))))

(define-fn (rt-probe-obj-in-cat [cat-sh : (Ref (Shared RtCatalogSnap))]
                                [name : (Ref (Slice u8 nn))] [nn : u64]
                                [want-views? : bool]
                                [is-temp? : bool] [att-idx : i32]
                                [sdb : OptSharedDb]) -> RtResolvedObj
  (let-view ([cat (shared-deref cat-sh)])
    (match (rt-catalog-find-table cat name nn)
      [(TmSome tm-sh)
       (RtResolvedObj 1 is-temp? att-idx sdb (CatSome (shared-clone cat-sh)) (TmSome tm-sh) -1)]
      [(TmNone)
       (if want-views?
           (let ([vs (rt-catalog-find-view-slot cat name nn)])
             (if (>= vs 0)
                 (RtResolvedObj 2 is-temp? att-idx sdb (CatSome (shared-clone cat-sh)) (TmNone) vs)
                 (rt-resolved-none 0)))
           (rt-resolved-none 0))])))

(define-fn (rt-db-resolve-object! [db : (Mut RtConn)]
                                  [has-schema? : bool]
                                  [schema : (Ref (Slice u8 sn))] [sn : u64]
                                  [name : (Ref (Slice u8 nn))] [nn : u64]
                                  [want-views? : bool]) -> RtResolvedObj
  (when (= nn 0) (return (rt-resolved-none 0)))
  (if (and has-schema? (> sn 0))
      (let ([t (rt-db-resolve-schema-target! db #t schema sn #f #f)])
        (when (<= (field t kind) 0) (return t))
        (let ([cat-sh
               (cond
                 [(field t is-temp)
                  (with-view #:mut ([tb db -> temp-db])
                    (let-view ([(xs xn) (optional-box-mut-view tb)])
                      (if (> xn 0)
                          (let-view #:mut ([a (slice-at xs 0)]) (rt-adb-get-catalog! a))
                          (share (rt-catalog-new-empty)))))]
                 [(>= (field t att-idx) 0)
                  (let ([ai (zext u64 (field t att-idx))])
                    (with-view #:mut ([att db -> attached])
                      (let-view ([(xs xn) (vec-mut-slice att)])
                        (if (< ai xn)
                            (let-view #:mut ([a (slice-at xs ai)]) (rt-adb-get-catalog! a))
                            (share (rt-catalog-new-empty))))))]
                 [else (rt-db-get-catalog! db)])])
          (let ([sdb-c (with-view ([s t -> sdb])
                         (match s [(SdbSome sh) (SdbSome (shared-clone sh))] [(SdbNone) (SdbNone)]))])
            (rt-probe-obj-in-cat cat-sh name nn want-views? (field t is-temp) (field t att-idx) sdb-c))))
      (begin
        ;; Unqualified SQLite search order: temp -> main -> attached[0..n-1]
        (when (with-view ([tb db -> temp-db]) (not (box-empty? tb)))
          (var [tcat : OptCatalogSnap (CatNone)])
          (var [tsdb : OptSharedDb (SdbNone)])
          (with-view #:mut ([tb db -> temp-db])
            (let-view ([(xs xn) (optional-box-mut-view tb)])
              (when (> xn 0)
                (let-view #:mut ([a (slice-at xs 0)])
                  (set! tsdb (SdbSome (shared-clone (field a sdb))))
                  (set! tcat (CatSome (rt-adb-get-catalog! a)))))))
          (match tcat
            [(CatSome csh)
             (let ([hit (rt-probe-obj-in-cat csh name nn want-views? #t -1 tsdb)])
               (when (> (field hit kind) 0) (return hit)))]
            [(CatNone) (void)]))
        (let* ([mcat (rt-db-get-catalog! db)]
               [mhit (rt-probe-obj-in-cat mcat name nn want-views? #f -1 (rt-db-main-sdb db))])
          (when (> (field mhit kind) 0) (return mhit)))
        (let ([natt (with-view ([att db -> attached]) (vec-len att))])
          (loop ([i : u64 0]) #:invariant (<= i natt)
            (when (< i natt)
              (var [acat : OptCatalogSnap (CatNone)])
              (var [asdb : OptSharedDb (SdbNone)])
              (with-view #:mut ([att db -> attached])
                (let-view ([(xs xn) (vec-mut-slice att)])
                  (when (< i xn)
                    (let-view #:mut ([a (slice-at xs i)])
                      (set! asdb (SdbSome (shared-clone (field a sdb))))
                      (set! acat (CatSome (rt-adb-get-catalog! a)))))))
              (match acat
                [(CatSome csh)
                 (let ([hit (rt-probe-obj-in-cat csh name nn want-views? #f (trunc i32 i) asdb)])
                   (when (> (field hit kind) 0) (return hit)))]
                [(CatNone) (void)])
              (recur (+! i 1)))))
        (rt-resolved-none 0))))

(define-fn (rt-db-resolve-table! [db : (Mut RtConn)]
                                 [has-schema? : bool]
                                 [schema : (Ref (Slice u8 sn))] [sn : u64]
                                 [name : (Ref (Slice u8 nn))] [nn : u64]) -> RtResolvedObj
  (rt-db-resolve-object! db has-schema? schema sn name nn #f))

(define-fn (rt-db-resolve-table-or-view! [db : (Mut RtConn)]
                                         [has-schema? : bool]
                                         [schema : (Ref (Slice u8 sn))] [sn : u64]
                                         [name : (Ref (Slice u8 nn))] [nn : u64]) -> RtResolvedObj
  (rt-db-resolve-object! db has-schema? schema sn name nn #t))

;; The database in which a view looks up unqualified names. A temporary
;; view may name any database, so its schema is empty.
(define-fn (rt-view-owner [db : (Ref RtConn)] [is-temp? : bool] [att-idx : i32]) -> Bytes
  (cond
    [is-temp? (bytes-empty)]
    [(< att-idx 0) (bytes-lit "main")]
    [else
     (with-view ([att db -> attached])
       (vec-with-ref att (zext u64 att-idx)
         (lambda ([a : (Ref RtAttachedDb)])
           (with-view ([al a -> alias])
             (if (cstring-null? al) (bytes-empty)
                 (let-view ([(p len) (cstring-view al)]) (bytes-from-slice p len)))))
         (bytes-empty)))]))

;; Certainly no such column: false as well for a missing or unreadable
;; table or view, whose error is reported when the statement runs.
(define-fn (rt-lacks-column-in? [dbh : u64] [schema : (Ref Bytes)] [table : (Ref Bytes)]
                                [col : (Ref Bytes)] [depth : i32] [explicit : bool]) -> bool
  (let ([sl (rt-bytes-cstr-len schema)] [tl (rt-bytes-cstr-len table)] [cl (rt-bytes-cstr-len col)])
    (when (or (= dbh 0) (= tl 0) (= cl 0) (> depth 16)) (return #f))
    (let-view ([(ss sn) (bytes-slice schema)] [(ts tn) (bytes-slice table)] [(cs cn) (bytes-slice col)])
      (let ([sm (min sl sn)] [tm (min tl tn)] [cm (min cl cn)])
        (let-view ([s (sub-slice ss 0 sm)] [t (sub-slice ts 0 tm)] [c (sub-slice cs 0 cm)])
         (let ([rowid (!= (rowid-name-bit c cm (bytes-empty) (span-sql 0 cm)) 0)])
          (when (slice-match-ci t tm
                  [("sqlite_master" "sqlite_schema" "sqlite_temp_master" "sqlite_temp_schema") #t]
                  [else #f])
            (return (not (or (and rowid (not explicit))
                             (slice-match-ci c cm [("type" "name" "tbl_name" "rootpage" "sql") #t] [else #f])))))
          (var [res : RtResolvedObj (rt-resolved-none 0)])
          (var [owner : Bytes (bytes-empty)])
          (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
            (when (> xn 0)
              (let-view #:mut ([db (slice-at xs 0)])
                (set! res (rt-db-resolve-table-or-view! db (> sm 0) s sm t tm))
                (set! owner (rt-view-owner db (field res is-temp) (field res att-idx))))))
          (with-view ([tmo res -> tm])
            (match tmo
              [(TmSome tsh)
               (let-view ([meta (shared-deref tsh)])
                 (with-view ([ow meta -> owner])
                   (return (and (< (sql-table-column ow c cm) 0)
                                (or explicit (not rowid) (!= (field (field ow layout) without-rowid) 0))))))]
              [(TmNone) (void)]))
          (when (!= (field res kind) 2) (return #f))
          (var [body : Bytes (bytes-empty)])
          (with-view ([snap res -> cat])
            (match snap
              [(CatSome csh)
               (let-view ([cat (shared-deref csh)])
                 (with-view ([views cat -> views])
                   (with-view ([entries views -> entries])
                     (let-view ([(vs vn) (vec-slice entries)])
                       (let ([slot (zext u64 (field res view-slot))])
                         (when (< slot vn)
                           (let-view ([entry (slice-at vs slot)] [view (shared-deref entry)])
                             (with-view ([cols view -> columns] [sql view -> body-sql])
                               (let-view ([(names count) (vec-slice cols)])
                                 (when (> count 0)
                                   (for-index ([i count])
                                     (let-view ([name (slice-at names i)])
                                       (when (schema-identifier=? name c cm) (return #f))))
                                   (return #t)))
                               (set! body (schema-contents sql))))))))))]
              [(CatNone) (void)]))
          (let-view ([(p len) (bytes-slice body)])
            (handle (sql-select-lacks? p len c cm)
              [(LacksColumn inner name column exp)
               (if (> (bytes-len inner) 0)
                   (rt-lacks-column-in? dbh inner name column (+ depth 1) exp)
                   (rt-lacks-column-in? dbh owner name column (+ depth 1) exp))]))))))))

(define-fn (rt-lacks-column? [dbh : u64] [schema : (Ref Bytes)] [table : (Ref Bytes)]
                             [col : (Ref Bytes)] [explicit : bool]) -> bool
  (rt-lacks-column-in? dbh schema table col 0 explicit))

;; ============================================================================
;; Connection Allocation & Destruction
;; ============================================================================

(define-fn (rt-conn-make-base [sdb-opt : OptSharedDb] [flags : i32]) -> RtConn
  (var [limits : (Array i32 12) (array-repeat (trunc i32 0) 12)])
  (let-view #:mut ([ls (array-slice limits)])
    (sql-cp-init-limits! ls 12 (trunc i32 RT_MVCC_MAX_LENGTH)))
  (let ([colls (vec-with-cap #:types (RtCollationEntry) RT_MVCC_MAX_CUSTOM_COLLS)])
    (for-index ([_i RT_MVCC_MAX_CUSTOM_COLLS])
      (vec-push! colls (rt-collation-empty)))
    (let* ([eff-flags
            (if (rt-opt-sdb-readonly? sdb-opt)
                (bitor (bitand flags (bitnot (bitor RT_SQLITE_OPEN_READWRITE RT_SQLITE_OPEN_CREATE)))
                       RT_SQLITE_OPEN_READONLY)
                flags)]
           [sdb2 (rt-opt-sdb-clone sdb-opt)]
           [em (bytes-lit "not an error")])
      (bytes-push! em 0)
      (RtConn 0
              sdb-opt
              sdb2
              eff-flags
              #f
              (rt-rmutex-new)
              (box-empty #:types (TxState))
              0
              (CatNone)
              (CatNone)
              (CatNone)
              0
              (box-empty #:types (RtAttachedDb))
              (vec-new #:types (RtAttachedDb))
              (sql-stats-empty)
              (box-empty #:types (SqlSavepoints))
              0 0 0 0
              #f #f #f #t
              (bitor (bitor RT_DBCFG_BIT_TRUSTED_SCHEMA RT_DBCFG_BIT_DQS_DDL) RT_DBCFG_BIT_DQS_DML)
              (cstring-null)
              RT_SQLITE_OK RT_SQLITE_OK #f -1
              em
              (atomic-u64-new 0)
              0 (rt-busy-null)
              (vec-new #:types (u64))
              (sql-functions #:types (RtUdfDef))
              limits
              colls
              (sql-collations)
              (rt-trace-v1-null)
              (rt-trace-v2-null)
              0 (rt-progress-null) 0
              (rt-auth-null)
              (rt-update-null)
              (rt-commit-null)
              (rt-rollback-null)
              (rt-wal-null)
              1000
              (box-empty #:types (SqlAstArena))))))

(define-fn (rt-conn-alloc-handle! [sdb-sh : (Shared RtSharedDb)] [flags : i32]) -> u64
  (let ([h (rt-handle-alloc (rt-conn-make-base (SdbSome sdb-sh) flags))])
    (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) h)])
      (when (> xn 0)
        (let-view #:mut ([db (slice-at xs 0)])
          (set-field! db self-handle h))))
    h))

(define-fn (rt-conn-alloc-err-handle! [flags : i32] [code : i32]
                                      [msg : (Ref (Slice u8 n))] [n : u64]) -> u64
  (let ([h (rt-handle-alloc (rt-conn-make-base (SdbNone) flags))])
    (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) h)])
      (when (> xn 0)
        (let-view #:mut ([db (slice-at xs 0)])
          (set-field! db self-handle h)
          (rt-db-set-error! db code msg n))))
    h))

(define-fn (rt-conn-destroy-now! [dbh : u64]) -> Unit
  (when (= dbh 0) (return))
  (var [main-sdb-rel : OptSharedDb (SdbNone)])
  (var [att-sdbs-rel : (Vec (Shared RtSharedDb)) (vec-new #:types ((Shared RtSharedDb)))])
  (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
    (when (> xn 0)
      (let-view #:mut ([db (slice-at xs 0)])
        ;; Fire SQLITE_TRACE_CLOSE before tearing down state
        (with-view ([t2 db -> trace-v2])
          (rt-trace-v2-call! t2 RT_SQLITE_TRACE_CLOSE (rt-handle-to-ptr dbh) (rt-null-ptr)))
        ;; Free active transactions & savepoints
        (rt-db-clear-tx-state! db)
        ;; Collect temp & attached SharedDb handles to release cleanly
        (with-view #:mut ([tb db -> temp-db])
          (let-view ([(ts tn) (optional-box-mut-view tb)])
            (when (> tn 0)
              (let-view #:mut ([a (slice-at ts 0)])
                (vec-push! att-sdbs-rel (shared-clone (field a sdb)))
                (set-field! a cached-cat (CatNone))
                (set-field! a tx-cat (CatNone))))))
        (set-field! db temp-db (box-empty #:types (RtAttachedDb)))
        (with-view #:mut ([att db -> attached])
          (let-view ([(as an) (vec-mut-slice att)])
            (for-index ([i an])
              (let-view #:mut ([a (slice-at as i)])
                (vec-push! att-sdbs-rel (shared-clone (field a sdb)))
                (set-field! a cached-cat (CatNone))
                (set-field! a tx-cat (CatNone))))))
        (set-field! db attached (vec-new #:types (RtAttachedDb)))
        ;; Close UDF registry (runs xDestroy via RAII drop on detached entries)
        (var [closed-udfs : (SqlFunctions RtUdfDef) (sql-functions #:types (RtUdfDef))])
        (with-view #:mut ([u db -> udfs])
          (sql-functions-close! u closed-udfs))
        ;; Clear custom collations (runs xDestroy via RAII drop)
        (set-field! db collations (vec-new #:types (RtCollationEntry)))
        ;; Release main SharedDb handle AFTER freeing RtConn so no refs remain
        (set-field! db pinned-cat (CatNone))
        (set-field! db cached-cat (CatNone))
        (set-field! db sdb (SdbNone))
        (set! main-sdb-rel (replace-field! db main-sdb (SdbNone))))))
  (rt-handle-free! #:types (RtConn) dbh)
  ;; Release attached & main SharedDb handles (triggers flush/shutdown if refcount == 0)
  (loop ()
    (match (vec-pop! att-sdbs-rel)
      [(VecSome s) (rt-sdb-release! s) (recur)]
      [(VecNone) (void)]))
  (match main-sdb-rel
    [(SdbSome s) (rt-sdb-release! s)]
    [(SdbNone) (void)]))

;; ============================================================================
;; Public `sqlite3_*` Connection APIs (`database.brk`)
;; ============================================================================

(define-fn (rt-sqlite3-open-v2! [filename : (Ptr u8)]
                                [ppDb : (Ptr u8)]
                                [flags : i32]
                                [_zVfs : (Ptr u8)]) -> i32
  (when (rt-ptr-null? ppDb) (return RT_SQLITE_MISUSE))
  (rt-write-ptr-ptr! ppDb (rt-null-ptr))
  (let ([ro (!= (bitand flags RT_SQLITE_OPEN_READONLY) 0)]
        [rw (!= (bitand flags RT_SQLITE_OPEN_READWRITE) 0)]
        [cr (!= (bitand flags RT_SQLITE_OPEN_CREATE) 0)])
    (when (or (and (not ro) (not rw)) (and ro rw) (and ro cr))
      (return RT_SQLITE_MISUSE)))
  (var [eff-flags : i32 flags])
  (var [eff-path : Bytes (if (rt-ptr-null? filename) (bytes-empty) (rt-cstr-to-bytes filename))])
  (let ([uri-on (or (!= (bitand flags RT_SQLITE_OPEN_URI) 0)
                    (!= (sql-lib-uri-enabled) 0))])
    (when (and uri-on (>= (bytes-len eff-path) 5))
      (let ([is-file-uri
             (let-view ([(ps pn) (bytes-slice eff-path)])
               (and (>= pn 5)
                    (= (slice-ref ps 0) 102) ;; 'f'
                    (= (slice-ref ps 1) 105) ;; 'i'
                    (= (slice-ref ps 2) 108) ;; 'l'
                    (= (slice-ref ps 3) 101) ;; 'e'
                    (= (slice-ref ps 4) 58)))]) ;; ':'
        (when is-file-uri
          (let ([orig-len (bytes-len eff-path)])
            (var [out-vec : (Vec u8) (vec-repeat-u8 (+ orig-len 1) 0)])
            (let ([uerr (let-view ([(ps pn) (bytes-slice eff-path)])
                          (let-view ([(os on) (vec-mut-slice out-vec)])
                            (sql-file-uri! ps pn os on eff-flags)))])
              (when (!= uerr RT_SQLITE_OK)
                (let ([msg (bytes-lit "invalid URI filename")])
                  (let-view ([(ms mn) (bytes-slice msg)])
                    (let ([eh (rt-conn-alloc-err-handle! eff-flags uerr ms mn)])
                      (rt-write-ptr-ptr! ppDb (rt-handle-to-ptr eh)))))
                (return uerr))
              ;; Trim out-vec at first NUL
              (let ([plen (let-view ([(os on) (vec-slice out-vec)])
                            (loop ([i : u64 0]) #:invariant (<= i on)
                              (if (and (< i on) (!= (slice-ref os i) 0))
                                  (recur (+! i 1))
                                  i)))])
                (set! eff-path (let-view ([(os on) (vec-slice out-vec)])
                                 (let ([take (min plen on)])
                                   (let-view ([sub (sub-slice os 0 take)])
                                     (bytes-from-slice sub take))))))))))))
  (let* ([plen (bytes-len eff-path)]
         [is-obj (let-view ([(ps pn) (bytes-slice eff-path)]) (rt-is-object-uri? ps pn))]
         [is-mem-lit (let-view ([(ps pn) (bytes-slice eff-path)])
                       (and (= pn 8)
                            (= (slice-ref ps 0) 58)  (= (slice-ref ps 1) 109)
                            (= (slice-ref ps 2) 101) (= (slice-ref ps 3) 109)
                            (= (slice-ref ps 4) 111) (= (slice-ref ps 5) 114)
                            (= (slice-ref ps 6) 121) (= (slice-ref ps 7) 58)))]
         [is-mem (and (not is-obj)
                      (or (= plen 0) is-mem-lit
                          (!= (bitand eff-flags RT_SQLITE_OPEN_MEMORY) 0)))]
         [shared-cache (or (!= (bitand eff-flags RT_SQLITE_OPEN_SHAREDCACHE) 0)
                           (and (!= (sql-lib-shared-cache-enabled) 0)
                                (= (bitand eff-flags RT_SQLITE_OPEN_PRIVATECACHE) 0)))])
    (when (and (not is-mem) (not is-obj) (= (bitand eff-flags RT_SQLITE_OPEN_CREATE) 0))
      (let ([exists (let-view ([(ps pn) (bytes-slice eff-path)]) (rt-file-exists? ps pn))])
        (when (not exists)
          (let ([msg (bytes-lit "unable to open database file")])
            (let-view ([(ms mn) (bytes-slice msg)])
              (let ([eh (rt-conn-alloc-err-handle! eff-flags RT_SQLITE_CANTOPEN ms mn)])
                (rt-write-ptr-ptr! ppDb (rt-handle-to-ptr eh)))))
          (return RT_SQLITE_CANTOPEN))))
    (var [sdb-opt : OptSharedDb (SdbNone)])
    (let ([rc (let-view ([(ps pn) (bytes-slice eff-path)])
                (rt-sdb-acquire-ex! ps pn eff-flags (and is-mem shared-cache) sdb-opt))])
      (when (!= rc RT_SQLITE_OK)
        (let ([emsg-p (sql-lib-open-err-msg rc)])
          (let ([eb (rt-cstr-to-bytes emsg-p)])
            (let-view ([(ms mn) (bytes-slice eb)])
              (let ([eh (rt-conn-alloc-err-handle! eff-flags rc ms mn)])
                (rt-write-ptr-ptr! ppDb (rt-handle-to-ptr eh))))))
        (return rc))
      (match sdb-opt
        [(SdbNone) RT_SQLITE_CANTOPEN]
        [(SdbSome sdb-sh)
         (let ([h (rt-conn-alloc-handle! sdb-sh eff-flags)])
           (rt-write-ptr-ptr! ppDb (rt-handle-to-ptr h))
           RT_SQLITE_OK)]))))

(define-fn (rt-sqlite3-close! [dbh : u64]) -> i32
  (when (= dbh 0) (return RT_SQLITE_OK))
  (var [busy : bool #f])
  (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
    (when (> xn 0)
      (let-view #:mut ([db (slice-at xs 0)])
        (when (with-view ([ss db -> stmts]) (> (vec-len ss) 0))
          (let ([msg (bytes-lit "unable to close due to unfinalized statements")])
            (rt-db-set-error-bytes! db RT_SQLITE_BUSY msg))
          (set! busy #t)))))
  (if busy
      RT_SQLITE_BUSY
      (begin
        (rt-conn-destroy-now! dbh)
        RT_SQLITE_OK)))

(define-fn (rt-sqlite3-close-v2! [dbh : u64]) -> i32
  (when (= dbh 0) (return RT_SQLITE_OK))
  (var [defer : bool #f])
  (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
    (when (> xn 0)
      (let-view #:mut ([db (slice-at xs 0)])
        (when (with-view ([ss db -> stmts]) (> (vec-len ss) 0))
          (set-field! db zombie-close #t)
          (set! defer #t)))))
  (when (not defer)
    (rt-conn-destroy-now! dbh))
  RT_SQLITE_OK)

(define-fn (rt-opt-tx-state [txopt : (Ref (OptionalBox TxState))]) -> i32
  (let-view ([(xs xn) (optional-box-view txopt)])
    (if (= xn 0)
        RT_SQLITE_TXN_NONE
        (let-view ([tx (slice-at xs 0)])
          (sql-cp-txn-state tx)))))

(define-fn (rt-sqlite3-txn-state [dbh : u64] [zSchema : (Ptr u8)]) -> i32
  (when (= dbh 0) (return -1))
  (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
    (when (= xn 0) (return -1))
    (let-view ([db (slice-at xs 0)])
      (when (rt-ptr-null? zSchema)
        (var [best : i32 (with-view ([t db -> tx]) (rt-opt-tx-state t))])
        (when (= best RT_SQLITE_TXN_WRITE) (return best))
        (with-view ([tb db -> temp-db])
          (let-view ([(ts tn) (optional-box-view tb)])
            (when (> tn 0)
              (let-view ([a (slice-at ts 0)])
                (let ([st (with-view ([at a -> tx]) (rt-opt-tx-state at))])
                  (when (> st best) (set! best st)))))))
        (when (= best RT_SQLITE_TXN_WRITE) (return best))
        (with-view ([att db -> attached])
          (let-view ([(as an) (vec-slice att)])
            (for-index ([i an])
              (let-view ([a (slice-at as i)])
                (let ([st (with-view ([at a -> tx]) (rt-opt-tx-state at))])
                  (when (> st best) (set! best st)))))))
        (return best))
      (let ([sb (rt-cstr-to-bytes zSchema)])
        (let-view ([(s n) (bytes-slice sb)])
          (cond
            [(rt-is-main-name? db s n)
             (with-view ([t db -> tx]) (rt-opt-tx-state t))]
            [(rt-is-temp-name? s n)
             (with-view ([tb db -> temp-db])
               (let-view ([(ts tn) (optional-box-view tb)])
                 (if (> tn 0)
                     (let-view ([a (slice-at ts 0)]) (with-view ([at a -> tx]) (rt-opt-tx-state at)))
                     RT_SQLITE_TXN_NONE)))]
            [else
             (let ([idx (rt-db-find-attached-idx db s n)])
               (if (< idx 0)
                   -1
                   (with-view ([att db -> attached])
                     (vec-with-ref att (zext u64 idx)
                       (lambda ([a : (Ref RtAttachedDb)])
                         (with-view ([at a -> tx]) (rt-opt-tx-state at)))
                       -1))))]))))))

(define-fn (rt-sqlite3-db-release-memory [dbh : u64]) -> i32
  (when (= dbh 0) (return RT_SQLITE_OK))
  (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
    (when (> xn 0)
      (let-view ([db (slice-at xs 0)])
        (match (rt-db-main-sdb db)
          [(SdbSome sdb-sh)
           (let-view ([sdb (shared-deref sdb-sh)])
             (when (field sdb is-cow)
               (with-view ([eng sdb -> engine])
                 (ignore (db-engine-cow-evict-all! eng)))))]
          [(SdbNone) (void)]))))
  RT_SQLITE_OK)

(define-fn (rt-sqlite3-file-control! [dbh : u64] [zDbName : (Ptr u8)]
                                     [op : i32] [pArg : (Ptr u8)]) -> i32
  (when (= dbh 0) (return RT_SQLITE_MISUSE))
  (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
    (when (= xn 0) (return RT_SQLITE_MISUSE))
    (let-view ([db (slice-at xs 0)])
      (when (not (rt-ptr-null? zDbName))
        (let ([sb (rt-cstr-to-bytes zDbName)])
          (let-view ([(s n) (bytes-slice sb)])
            (when (and (not (rt-is-main-name? db s n))
                       (not (rt-is-temp-strict? s n))
                       (< (rt-db-find-attached-idx db s n) 0))
              (return RT_SQLITE_ERROR)))))))
  (cond
    [(= op RT_SQLITE_FCNTL_LOCKSTATE)
     (rt-write-i32-ptr! pArg 0)
     RT_SQLITE_OK]
    [(or (= op RT_SQLITE_FCNTL_SIZE_HINT)
         (= op RT_SQLITE_FCNTL_CHUNK_SIZE)
         (= op RT_SQLITE_FCNTL_PERSIST_WAL)
         (= op RT_SQLITE_FCNTL_BUSYHANDLER))
     RT_SQLITE_OK]
    [else RT_SQLITE_NOTFOUND]))

(define-fn (rt-sqlite3-enable-load-extension! [dbh : u64] [onoff : i32]) -> i32
  (when (= dbh 0) (return RT_SQLITE_MISUSE))
  (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
    (when (> xn 0)
      (let-view #:mut ([db (slice-at xs 0)])
        (let ([cur (field db dbcfg-flags)])
          (set-field! db dbcfg-flags
            (if (!= onoff 0)
                (bitor cur RT_DBCFG_BIT_ENABLE_LOAD_EXT)
                (bitand cur (bitnot RT_DBCFG_BIT_ENABLE_LOAD_EXT))))))))
  RT_SQLITE_OK)

(define-fn (rt-sqlite3-load-extension! [dbh : u64] [pzErrMsg : (Ptr u8)]) -> i32
  (let ([msg (bytes-lit "extension loading is not supported")])
    (when (not (rt-ptr-null? pzErrMsg))
      (let-view ([(ms mn) (bytes-slice msg)])
        (rt-write-ptr-ptr! pzErrMsg (rt-malloc-cstr ms mn))))
    (when (!= dbh 0)
      (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
        (when (> xn 0)
          (let-view #:mut ([db (slice-at xs 0)])
            (rt-db-set-error-bytes! db RT_SQLITE_ERROR msg))))))
  RT_SQLITE_ERROR)

(define-fn (rt-sqlite3-db-mutex [dbh : u64]) -> (Ptr u8)
  (when (= dbh 0) (return (rt-null-ptr)))
  (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
    (if (= xn 0)
        (rt-null-ptr)
        (let-view ([db (slice-at xs 0)])
          (with-view ([m db -> mutex]) (rt-rmutex-raw-ptr m))))))

(define-fn (rt-sqlite3-wal-hook! [dbh : u64]
                                 [cb : (CFn ((Ptr u8) (Ptr u8) (Ptr u8) i32) -> i32)]
                                 [arg : (Ptr u8)]) -> (Ptr u8)
  (when (= dbh 0) (return (rt-null-ptr)))
  (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
    (if (= xn 0)
        (rt-null-ptr)
        (let-view #:mut ([db (slice-at xs 0)])
          (let ([prev (with-view ([h db -> wal-hook]) (rt-wal-arg h))])
            (set-field! db wal-hook (rt-wal-make cb arg))
            prev)))))

(define-fn (rt-sqlite3-wal-autocheckpoint! [dbh : u64] [n : i32]) -> i32
  (when (= dbh 0) (return RT_SQLITE_MISUSE))
  (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
    (when (> xn 0)
      (let-view #:mut ([db (slice-at xs 0)])
        (set-field! db wal-autocheckpoint (if (> n 0) n 0)))))
  RT_SQLITE_OK)

(define-fn (rt-sqlite3-create-collation-v2!
             [dbh : u64] [zName : (Ptr u8)] [_eTextRep : i32] [pArg : (Ptr u8)]
             [xCompare : (CFn ((Ptr u8) i32 (Ptr u8) i32 (Ptr u8)) -> i32)]
             [xDestroy : (CFn ((Ptr u8)) -> Unit)]) -> i32
  (when (or (= dbh 0) (rt-ptr-null? zName)) (return RT_SQLITE_MISUSE))
  (let ([nb (rt-cstr-to-bytes zName)])
    (when (= (bytes-len nb) 0) (return RT_SQLITE_MISUSE))
    (var [rc : i32 RT_SQLITE_OK])
    (var [retired : RtCollationEntry (rt-collation-empty)])
    (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
      (when (> xn 0)
        (let-view #:mut ([db (slice-at xs 0)])
          (let* ([enable (not (cfn-null? xCompare))]
                 [slot (with-view #:mut ([cn db -> coll-names])
                         (let-view ([(ns nn) (bytes-slice nb)])
                           (sql-register-collation! cn ns nn enable)))])
            (cond
              [(= slot -1) (set! rc RT_SQLITE_OK)]
              [(or (< slot 0) (>= (zext u64 slot) RT_MVCC_MAX_CUSTOM_COLLS))
               ;; Full registry: run xDestroy on incoming pArg via RAII drop on temporary
               (set! retired (rt-collation-make pArg xCompare xDestroy))
               (let ([msg (bytes-lit "too many custom collations")])
                 (rt-db-set-error-bytes! db RT_SQLITE_NOMEM msg))
               (set! rc RT_SQLITE_NOMEM)]
              [else
               (let ([idx (zext u64 slot)]
                     [fresh (rt-collation-make pArg xCompare xDestroy)])
                 (with-view #:mut ([cs db -> collations])
                   (let-view ([(cxs cxn) (vec-mut-slice cs)])
                     (when (< idx cxn)
                       (let-view #:mut ([entry (slice-at cxs idx)])
                         (var [tmp : RtCollationEntry fresh])
                         (swap! tmp entry)
                         (set! retired tmp))))))
               (set! rc RT_SQLITE_OK)])))))
    ;; `retired` drops cleanly here (invoking old `xDestroy` outside vector borrow!)
    rc))

(define-fn (rt-sqlite3-trace! [dbh : u64]
                              [cb : (CFn ((Ptr u8) (Ptr u8)) -> Unit)]
                              [arg : (Ptr u8)]) -> (Ptr u8)
  (when (= dbh 0) (return (rt-null-ptr)))
  (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
    (if (= xn 0)
        (rt-null-ptr)
        (let-view #:mut ([db (slice-at xs 0)])
          (let ([prev (with-view ([h db -> trace-v1]) (rt-trace-v1-arg h))])
            (set-field! db trace-v1 (rt-trace-v1-make cb arg))
            prev)))))

(define-fn (rt-sqlite3-trace-v2! [dbh : u64] [uMask : u32]
                                 [cb : (CFn (u32 (Ptr u8) (Ptr u8) (Ptr u8)) -> i32)]
                                 [pCtx : (Ptr u8)]) -> i32
  (when (= dbh 0) (return RT_SQLITE_MISUSE))
  (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
    (when (> xn 0)
      (let-view #:mut ([db (slice-at xs 0)])
        (set-field! db trace-v2 (rt-trace-v2-make uMask cb pCtx)))))
  RT_SQLITE_OK)

(define-fn (rt-sqlite3-progress-handler! [dbh : u64] [nOps : i32]
                                         [cb : (CFn ((Ptr u8)) -> i32)]
                                         [arg : (Ptr u8)]) -> Unit
  (when (= dbh 0) (return))
  (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
    (when (> xn 0)
      (let-view #:mut ([db (slice-at xs 0)])
        (if (or (<= nOps 0) (cfn-null? cb))
            (begin
              (set-field! db progress-nops 0)
              (set-field! db progress-hook (rt-progress-null)))
            (begin
              (set-field! db progress-nops nOps)
              (set-field! db progress-hook (rt-progress-make cb arg))))
        (set-field! db progress-counter 0)))))

(define-fn (rt-sqlite3-set-authorizer!
             [dbh : u64]
             [cb : (CFn ((Ptr u8) i32 (Ptr u8) (Ptr u8) (Ptr u8) (Ptr u8)) -> i32)]
             [arg : (Ptr u8)]) -> i32
  (when (= dbh 0) (return RT_SQLITE_MISUSE))
  (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
    (when (> xn 0)
      (let-view #:mut ([db (slice-at xs 0)])
        (set-field! db auth-hook (rt-auth-make cb arg)))))
  RT_SQLITE_OK)

(define-fn (rt-sqlite3-update-hook!
             [dbh : u64]
             [cb : (CFn ((Ptr u8) i32 (Ptr u8) (Ptr u8) i64) -> Unit)]
             [arg : (Ptr u8)]) -> (Ptr u8)
  (when (= dbh 0) (return (rt-null-ptr)))
  (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
    (if (= xn 0)
        (rt-null-ptr)
        (let-view #:mut ([db (slice-at xs 0)])
          (let ([prev (with-view ([h db -> update-hook]) (rt-update-arg h))])
            (set-field! db update-hook (rt-update-make cb arg))
            prev)))))

(define-fn (rt-sqlite3-commit-hook! [dbh : u64]
                                    [cb : (CFn ((Ptr u8)) -> i32)]
                                    [arg : (Ptr u8)]) -> (Ptr u8)
  (when (= dbh 0) (return (rt-null-ptr)))
  (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
    (if (= xn 0)
        (rt-null-ptr)
        (let-view #:mut ([db (slice-at xs 0)])
          (let ([prev (with-view ([h db -> commit-hook]) (rt-commit-arg h))])
            (set-field! db commit-hook (rt-commit-make cb arg))
            prev)))))

(define-fn (rt-sqlite3-rollback-hook! [dbh : u64]
                                      [cb : (CFn ((Ptr u8)) -> Unit)]
                                      [arg : (Ptr u8)]) -> (Ptr u8)
  (when (= dbh 0) (return (rt-null-ptr)))
  (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
    (if (= xn 0)
        (rt-null-ptr)
        (let-view #:mut ([db (slice-at xs 0)])
          (let ([prev (with-view ([h db -> rollback-hook]) (rt-rollback-arg h))])
            (set-field! db rollback-hook (rt-rollback-make cb arg))
            prev)))))

(define-fn (rt-sqlite3-table-column-metadata!
             [dbh : u64] [zDbName : (Ptr u8)] [zTableName : (Ptr u8)] [zColumnName : (Ptr u8)]
             [pzDataType : (Ptr u8)] [pzCollSeq : (Ptr u8)]
             [pNotNull : (Ptr u8)] [pPrimaryKey : (Ptr u8)] [pAutoinc : (Ptr u8)]) -> i32
  (when (or (= dbh 0) (rt-ptr-null? zTableName)) (return RT_SQLITE_ERROR))
  (let ([has-sc (not (rt-ptr-null? zDbName))]
        [scb (rt-cstr-to-bytes zDbName)]
        [tbb (rt-cstr-to-bytes zTableName)])
    (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
      (when (= xn 0) (return RT_SQLITE_ERROR))
      (let-view #:mut ([db (slice-at xs 0)])
        (let ([res (let-view ([(ss sn) (bytes-slice scb)] [(ts tn) (bytes-slice tbb)])
                     (rt-db-resolve-table! db has-sc ss sn ts tn))])
          (when (<= (field res kind) 0)
            (let ([msg (bytes-lit "no such table: ")])
              (bytes-append! msg tbb)
              (rt-db-set-error-bytes! db RT_SQLITE_ERROR msg))
            (return RT_SQLITE_ERROR))
          (when (rt-ptr-null? zColumnName) (return RT_SQLITE_OK))
          (let ([cbb (rt-cstr-to-bytes zColumnName)])
            (with-view ([topt res -> tm])
              (match topt
                [(TmNone) RT_SQLITE_ERROR]
                [(TmSome tm-sh)
                 (var [nn : i32 0]) (var [pk : i32 0]) (var [ai : i32 0]) (var [coll : u8 0])
                 (let ([ci (let-view ([tm (shared-deref tm-sh)])
                             (with-view ([t tm -> owner])
                               (let-view ([(cs cn) (bytes-slice cbb)])
                                 (sql-cp-table-col-meta! t cs cn nn pk ai coll))))])
                   (when (= ci -1)
                     (let ([msg (bytes-lit "no such table column: ")])
                       (bytes-append! msg tbb)
                       (bytes-push! msg 46) ;; '.'
                       (bytes-append! msg cbb)
                       (rt-db-set-error-bytes! db RT_SQLITE_ERROR msg))
                     (return RT_SQLITE_ERROR))
                   (if (= ci -2)
                       (begin
                         (rt-write-ptr-ptr! pzDataType (rt-cstr-integer-ptr))
                         (rt-write-ptr-ptr! pzCollSeq (rt-cstr-binary-ptr)))
                       (let-view ([tm (shared-deref tm-sh)])
                         (with-view ([t tm -> owner])
                           (with-view ([cols t -> cols])
                             (vec-with-ref cols (zext u64 ci)
                               (lambda ([cm : (Ref SqlField)])
                                 (let ([dtp (with-view ([tnm cm -> type-name])
                                              (if (> (rt-bytes-cstr-len tnm) 0)
                                                  (rt-bytes-cstr-ptr tnm)
                                                  (rt-null-ptr)))]
                                       [csp (with-view ([cnm cm -> custom-name])
                                              (if (> (rt-bytes-cstr-len cnm) 0)
                                                  (rt-bytes-cstr-ptr cnm)
                                                  (cond [(= coll 1) (rt-cstr-nocase-ptr)]
                                                        [(= coll 2) (rt-cstr-rtrim-ptr)]
                                                        [else (rt-cstr-binary-ptr)])))])
                                   (rt-write-ptr-ptr! pzDataType dtp)
                                   (rt-write-ptr-ptr! pzCollSeq csp))
                                 (void))
                               (void))))))
                   (rt-write-i32-ptr! pNotNull nn)
                   (rt-write-i32-ptr! pPrimaryKey pk)
                   (rt-write-i32-ptr! pAutoinc ai)
                   RT_SQLITE_OK)]))))))))

(define-fn (rt-sqlite3-get-autocommit [dbh : u64]) -> i32
  (when (= dbh 0) (return 0))
  (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
    (if (= xn 0)
        0
        (let-view ([db (slice-at xs 0)])
          (if (with-view ([t db -> tx]) (box-empty? t)) 1 0)))))

(define-fn (rt-sqlite3-db-readonly [dbh : u64] [zDbName : (Ptr u8)]) -> i32
  (when (= dbh 0) (return -1))
  (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
    (when (= xn 0) (return -1))
    (let-view ([db (slice-at xs 0)])
      (let ([db-ro (!= (bitand (field db open-flags) RT_SQLITE_OPEN_READONLY) 0)])
        (when (rt-ptr-null? zDbName) (return (if db-ro 1 0)))
        (let ([sb (rt-cstr-to-bytes zDbName)])
          (let-view ([(s n) (bytes-slice sb)])
            (cond
              [(rt-is-main-name? db s n) (if db-ro 1 0)]
              [(rt-is-temp-name? s n) 0]
              [else
               (let ([idx (rt-db-find-attached-idx db s n)])
                 (if (< idx 0)
                     -1
                     (with-view ([att db -> attached])
                       (vec-with-ref att (zext u64 idx)
                         (lambda ([a : (Ref RtAttachedDb)])
                           (let ([aro (let-view ([as (shared-deref (field a sdb))]) (field as is-readonly))])
                             (if (or db-ro aro) 1 0)))
                         -1))))])))))))

(define-fn (rt-sqlite3-db-filename [dbh : u64] [zDbName : (Ptr u8)]) -> (Ptr u8)
  (when (= dbh 0) (return (rt-null-ptr)))
  (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
    (when (= xn 0) (return (rt-null-ptr)))
    (let-view ([db (slice-at xs 0)])
      (let ([main-fn
             (match (rt-db-main-sdb db)
               [(SdbSome sh)
                (let-view ([sdb (shared-deref sh)])
                  (with-view ([cp sdb -> canon-path])
                    (rt-cstring-or-empty-ptr cp)))]
               [(SdbNone) (rt-empty-cstr-ptr)])])
        (when (rt-ptr-null? zDbName) (return main-fn))
        (let ([sb (rt-cstr-to-bytes zDbName)])
          (let-view ([(s n) (bytes-slice sb)])
            (cond
              [(rt-is-main-name? db s n) main-fn]
              [(rt-is-temp-name? s n) (rt-empty-cstr-ptr)]
              [else
               (let ([idx (rt-db-find-attached-idx db s n)])
                 (if (< idx 0)
                     (rt-null-ptr)
                     (with-view ([att db -> attached])
                       (vec-with-ref att (zext u64 idx)
                         (lambda ([a : (Ref RtAttachedDb)])
                           (let-view ([as (shared-deref (field a sdb))])
                             (with-view ([cp as -> canon-path])
                               (rt-cstring-or-empty-ptr cp))))
                         (rt-null-ptr)))))])))))))

(define-fn (rt-sqlite3-limit! [dbh : u64] [id : i32] [new-val : i32]) -> i32
  (when (= dbh 0) (return -1))
  (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
    (if (= xn 0)
        -1
        (let-view #:mut ([db (slice-at xs 0)])
          (with-view #:mut ([lims db -> limits])
            (let-view #:mut ([ls (array-slice lims)])
              (sql-cp-set-limit! ls 12 id new-val (trunc i32 RT_MVCC_MAX_LENGTH))))))))

(define-fn (rt-sqlite3-db-config-va! [dbh : u64] [op : i32] [ap : (Ptr u8)]) -> i32
  (when (= dbh 0) (return RT_SQLITE_MISUSE))
  (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
    (when (= xn 0) (return RT_SQLITE_MISUSE))
    (let-view #:mut ([db (slice-at xs 0)])
      (cond
        [(= op RT_SQLITE_DBCONFIG_MAINDBNAME)
         (let ([nm (rt-os-arg-ptr ap)])
           (if (and (not (rt-ptr-null? nm)) (> (rt-cstr-len nm) 0))
               (set-field! db main-db-name (rt-cstr-to-cstring nm))
               (set-field! db main-db-name (cstring-null)))
           RT_SQLITE_OK)]
        [(= op RT_SQLITE_DBCONFIG_LOOKASIDE)
         (ignore (rt-os-arg-ptr ap))
         (ignore (rt-os-arg-i32 ap))
         (ignore (rt-os-arg-i32 ap))
         RT_SQLITE_OK]
        [(= op RT_SQLITE_DBCONFIG_ENABLE_FKEY)
         (let ([v (rt-os-arg-i32 ap)]
               [pout (rt-os-arg-ptr ap)])
           (when (>= v 0) (set-field! db foreign-keys-enabled (!= v 0)))
           (rt-write-i32-ptr! pout (if (field db foreign-keys-enabled) 1 0))
           RT_SQLITE_OK)]
        [(= op RT_SQLITE_DBCONFIG_ENABLE_TRIGGER)
         (let ([v (rt-os-arg-i32 ap)]
               [pout (rt-os-arg-ptr ap)])
           (when (>= v 0) (set-field! db triggers-enabled (!= v 0)))
           (rt-write-i32-ptr! pout (if (field db triggers-enabled) 1 0))
           RT_SQLITE_OK)]
        [else
         (let ([bit (sql-lib-dbcfg-bit op)])
           (when (= bit 0) (return RT_SQLITE_ERROR))
           (let ([v (rt-os-arg-i32 ap)]
                 [pout (rt-os-arg-ptr ap)])
             (cond
               [(= v 0) (set-field! db dbcfg-flags (bitand (field db dbcfg-flags) (bitnot bit)))]
               [(> v 0) (set-field! db dbcfg-flags (bitor (field db dbcfg-flags) bit))]
               [else (void)])
             (rt-write-i32-ptr! pout (if (!= (bitand (field db dbcfg-flags) bit) 0) 1 0))
             RT_SQLITE_OK))]))))

(define-fn (rt-sqlite3-wal-checkpoint-v2! [dbh : u64] [zDb : (Ptr u8)] [_eMode : i32]
                                          [pnLog : (Ptr u8)] [pnCkpt : (Ptr u8)]) -> i32
  (rt-write-i32-ptr! pnLog 0)
  (rt-write-i32-ptr! pnCkpt 0)
  (when (= dbh 0) (return RT_SQLITE_MISUSE))
  (let ([has-sc (not (rt-ptr-null? zDb))]
        [scb (rt-cstr-to-bytes zDb)])
    (when (and has-sc (let-view ([(s n) (bytes-slice scb)]) (rt-is-temp-strict? s n)))
      (return RT_SQLITE_OK))
    (var [target : OptSharedDb (SdbNone)])
    (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
      (when (= xn 0) (return RT_SQLITE_MISUSE))
      (let-view #:mut ([db (slice-at xs 0)])
        (set! target (let-view ([(s n) (bytes-slice scb)])
                       (rt-db-resolve-schema-sdb db has-sc s n)))
        (when (rt-opt-sdb-none? target)
          (let ([msg (bytes-lit "unknown database: ")])
            (if has-sc (bytes-append! msg scb) (bytes-append-lit! msg "main"))
            (rt-db-set-error-bytes! db RT_SQLITE_ERROR msg))
          (return RT_SQLITE_ERROR))))
    (match target
      [(SdbNone) RT_SQLITE_ERROR]
      [(SdbSome sdb-sh)
       (var [frames : u64 0])
       (let ([rc (let-view ([sdb (shared-deref sdb-sh)])
                   (rt-sdb-checkpoint! sdb frames))])
         (if (!= rc RT_SQLITE_OK)
             (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
               (if (> xn 0)
                   (let-view #:mut ([db (slice-at xs 0)])
                     (let ([msg (bytes-lit "checkpoint failed")])
                       (rt-db-set-error-bytes! db rc msg))
                     (rt-db-return-rc db rc))
                   rc))
             (begin
               (rt-write-i32-ptr! pnLog (trunc i32 frames))
               (rt-write-i32-ptr! pnCkpt (trunc i32 frames))
               RT_SQLITE_OK)))])))

(define-fn (rt-sqlite3-interrupt! [dbh : u64]) -> Unit
  (when (!= dbh 0)
    (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
      (when (> xn 0)
        (let-view ([db (slice-at xs 0)])
          (with-view ([intr db -> interrupted])
            (atomic-store! intr 1 #:order release)))))))

(define-fn (rt-sqlite3-is-interrupted [dbh : u64]) -> i32
  (when (= dbh 0) (return 0))
  (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
    (if (= xn 0)
        0
        (let-view ([db (slice-at xs 0)])
          (if (!= (with-view ([intr db -> interrupted]) (atomic-load intr #:order acquire)) 0)
              1 0)))))

(define-fn (rt-sqlite3-busy-handler! [dbh : u64]
                                     [cb : (CFn ((Ptr u8) i32) -> i32)]
                                     [arg : (Ptr u8)]) -> i32
  (when (= dbh 0) (return RT_SQLITE_MISUSE))
  (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
    (when (> xn 0)
      (let-view #:mut ([db (slice-at xs 0)])
        (set-field! db busy-hook (rt-busy-make cb arg))
        (set-field! db busy-timeout-ms 0))))
  RT_SQLITE_OK)

(define-fn (rt-sqlite3-busy-timeout! [dbh : u64] [ms : i32]) -> i32
  (when (= dbh 0) (return RT_SQLITE_MISUSE))
  (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
    (when (> xn 0)
      (let-view #:mut ([db (slice-at xs 0)])
        (if (> ms 0)
            (begin
              (set-field! db busy-timeout-ms ms)
              (set-field! db busy-hook
                (rt-busy-make (cfn-ref rt-default-busy-timeout-cb) (rt-handle-to-ptr dbh))))
            (begin
              (set-field! db busy-timeout-ms 0)
              (set-field! db busy-hook (rt-busy-null)))))))
  RT_SQLITE_OK)

;; ============================================================================
;; `sqlite3_mvcc_*` Extension APIs
;; ============================================================================

(define-fn (rt-sqlite3-mvcc-stats! [dbh : u64]
                                   [commits : (Ptr u8)] [conflicts : (Ptr u8)]
                                   [group-commits : (Ptr u8)]) -> i32
  (when (= dbh 0) (return RT_SQLITE_MISUSE))
  (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
    (when (= xn 0) (return RT_SQLITE_MISUSE))
    (let-view ([db (slice-at xs 0)])
      (match (rt-db-main-sdb db)
        [(SdbNone) RT_SQLITE_MISUSE]
        [(SdbSome sdb-sh)
         (let-view ([sdb (shared-deref sdb-sh)])
           (with-view ([eng sdb -> engine])
             (let ([c (db-engine-total-commits eng)]
                   [cf (db-engine-total-conflicts eng)]
                   [gc (db-engine-total-group-commits eng)])
               (rt-write-u64-ptr! commits c)
               (rt-write-u64-ptr! conflicts cf)
               (rt-write-u64-ptr! group-commits gc))))
         RT_SQLITE_OK]))))

(define-fn (rt-db-resolve-mvcc-sdb-err! [dbh : u64] [zSchema : (Ptr u8)]
                                        [out-sdb : (Mut OptSharedDb)]) -> i32
  (mut-set! out-sdb (SdbNone))
  (when (= dbh 0) (return RT_SQLITE_MISUSE))
  (let ([has-sc (not (rt-ptr-null? zSchema))]
        [scb (rt-cstr-to-bytes zSchema)])
    (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
      (when (= xn 0) (return RT_SQLITE_MISUSE))
      (let-view #:mut ([db (slice-at xs 0)])
        (let ([sdb-opt (let-view ([(s n) (bytes-slice scb)])
                         (rt-db-resolve-schema-sdb db has-sc s n))])
          (match sdb-opt
            [(SdbSome sh) (mut-set! out-sdb (SdbSome sh)) RT_SQLITE_OK]
            [(SdbNone)
             (let ([msg (bytes-lit "unknown database: ")])
               (if has-sc (bytes-append! msg scb) (bytes-append-lit! msg "main"))
               (rt-db-set-error-bytes! db RT_SQLITE_ERROR msg))
             RT_SQLITE_ERROR]))))))

(define-fn (rt-db-finish-mvcc-rc! [dbh : u64] [rc : i32]) -> i32
  (when (and (!= rc RT_SQLITE_OK) (!= dbh 0))
    (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
      (when (> xn 0)
        (let-view #:mut ([db (slice-at xs 0)])
          (rt-db-set-error-cstr! db rc (sql-lib-errstr rc))))))
  rc)

(define-fn (rt-sqlite3-mvcc-sync-remote! [dbh : u64] [zSchema : (Ptr u8)]
                                         [out-updated : (Ptr u8)]) -> i32
  (rt-write-i32-ptr! out-updated 0)
  (var [sdb-opt : OptSharedDb (SdbNone)])
  (let ([rrc (rt-db-resolve-mvcc-sdb-err! dbh zSchema sdb-opt)])
    (when (!= rrc RT_SQLITE_OK) (return rrc)))
  (match sdb-opt
    [(SdbNone) RT_SQLITE_ERROR]
    [(SdbSome sdb-sh)
     (var [upd : i32 0])
     (let ([rc (let-view ([sdb (shared-deref sdb-sh)])
                 (rt-sdb-sync-object-remote! sdb upd))])
       (rt-write-i32-ptr! out-updated upd)
       (rt-db-finish-mvcc-rc! dbh rc))]))

(define-fn (rt-sqlite3-mvcc-head-etag! [dbh : u64] [zSchema : (Ptr u8)]
                                       [out-etag : (Ptr u8)] [ecap : i32]
                                       [out-len : (Ptr u8)]) -> i32
  (rt-write-i32-ptr! out-len 0)
  (when (> ecap 0)
    (let ([emp (bytes-empty)])
      (let-view ([(es en) (bytes-slice emp)])
        (ignore (rt-copy-slice-to-ptr! out-etag (zext u64 ecap) es en #t)))))
  (when (= dbh 0) (return RT_SQLITE_MISUSE))
  (var [sdb-opt : OptSharedDb (SdbNone)])
  (let ([has-sc (not (rt-ptr-null? zSchema))]
        [scb (rt-cstr-to-bytes zSchema)])
    (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
      (when (> xn 0)
        (let-view ([db (slice-at xs 0)])
          (set! sdb-opt (let-view ([(s n) (bytes-slice scb)])
                          (rt-db-resolve-schema-sdb db has-sc s n)))))))
  (match sdb-opt
    [(SdbNone) RT_SQLITE_ERROR]
    [(SdbSome sdb-sh)
     (let ([exp (let-view ([sdb (shared-deref sdb-sh)])
                  (with-view ([eng sdb -> engine])
                    (db-engine-head-export eng #f)))])
       (when (field exp valid)
         (with-view ([et exp -> etag])
           (let-view ([(es en) (bytes-slice et)])
             (when (> ecap 0)
               (ignore (rt-copy-slice-to-ptr! out-etag (zext u64 ecap) es en #t)))
             (rt-write-i32-ptr! out-len (trunc i32 en)))))
       RT_SQLITE_OK)]))

(define-fn (rt-sqlite3-mvcc-set-head-etag! [dbh : u64] [zSchema : (Ptr u8)]
                                           [etag : (Ptr u8)] [etag-len : i32]) -> i32
  (when (= dbh 0) (return RT_SQLITE_MISUSE))
  (var [sdb-opt : OptSharedDb (SdbNone)])
  (let ([has-sc (not (rt-ptr-null? zSchema))]
        [scb (rt-cstr-to-bytes zSchema)])
    (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
      (when (> xn 0)
        (let-view ([db (slice-at xs 0)])
          (set! sdb-opt (let-view ([(s n) (bytes-slice scb)])
                          (rt-db-resolve-schema-sdb db has-sc s n)))))))
  (match sdb-opt
    [(SdbNone) RT_SQLITE_ERROR]
    [(SdbSome sdb-sh)
     (let* ([elen (cond [(rt-ptr-null? etag) 0]
                        [(< etag-len 0) (rt-cstr-len etag)]
                        [else (zext u64 etag-len)])]
            [eb (rt-ptr-to-bytes etag elen)]
            [ok (let-view ([sdb (shared-deref sdb-sh)])
                  (with-view ([eng sdb -> engine])
                    (db-engine-set-head-etag! eng eb)))])
       (if ok RT_SQLITE_OK RT_SQLITE_ERROR))]))

(define-fn (rt-sqlite3-mvcc-head-snapshot! [dbh : u64] [zSchema : (Ptr u8)]
                                           [out-txid : (Ptr u8)]
                                           [out-head : (Ptr u8)] [hcap : i32] [out-hlen : (Ptr u8)]
                                           [out-etag : (Ptr u8)] [ecap : i32] [out-elen : (Ptr u8)]) -> i32
  (rt-write-u64-ptr! out-txid 0)
  (rt-write-i32-ptr! out-hlen 0)
  (rt-write-i32-ptr! out-elen 0)
  (when (> ecap 0)
    (let ([emp (bytes-empty)])
      (let-view ([(es en) (bytes-slice emp)])
        (ignore (rt-copy-slice-to-ptr! out-etag (zext u64 ecap) es en #t)))))
  (when (= dbh 0) (return RT_SQLITE_MISUSE))
  (var [sdb-opt : OptSharedDb (SdbNone)])
  (let ([has-sc (not (rt-ptr-null? zSchema))]
        [scb (rt-cstr-to-bytes zSchema)])
    (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
      (when (> xn 0)
        (let-view ([db (slice-at xs 0)])
          (set! sdb-opt (let-view ([(s n) (bytes-slice scb)])
                          (rt-db-resolve-schema-sdb db has-sc s n)))))))
  (match sdb-opt
    [(SdbNone) RT_SQLITE_ERROR]
    [(SdbSome sdb-sh)
     (let ([exp (let-view ([sdb (shared-deref sdb-sh)])
                  (with-view ([eng sdb -> engine])
                    (db-engine-head-export eng (and (not (rt-ptr-null? out-head)) (> hcap 0)))))])
       (when (not (field exp valid)) (return RT_SQLITE_ERROR))
       (rt-write-u64-ptr! out-txid (field exp txid))
       (with-view ([et exp -> etag])
         (let-view ([(es en) (bytes-slice et)])
           (when (> ecap 0) (ignore (rt-copy-slice-to-ptr! out-etag (zext u64 ecap) es en #t)))
           (rt-write-i32-ptr! out-elen (trunc i32 en))))
       (with-view ([hb exp -> head-bytes])
         (let-view ([(hs hn) (bytes-slice hb)])
           (when (> hcap 0) (ignore (rt-copy-slice-to-ptr! out-head (zext u64 hcap) hs hn #f)))
           (rt-write-i32-ptr! out-hlen (trunc i32 hn))))
       RT_SQLITE_OK)]))

(define-fn (rt-sqlite3-mvcc-apply-remote-head! [dbh : u64] [zSchema : (Ptr u8)]
                                               [head-bytes : (Ptr u8)] [head-len : i32]
                                               [etag : (Ptr u8)] [etag-len : i32]
                                               [out-updated : (Ptr u8)]) -> i32
  (rt-write-i32-ptr! out-updated 0)
  (when (or (= dbh 0) (rt-ptr-null? head-bytes) (<= head-len 0))
    (return RT_SQLITE_MISUSE))
  (var [sdb-opt : OptSharedDb (SdbNone)])
  (let ([rrc (rt-db-resolve-mvcc-sdb-err! dbh zSchema sdb-opt)])
    (when (!= rrc RT_SQLITE_OK) (return rrc)))
  (match sdb-opt
    [(SdbNone) RT_SQLITE_ERROR]
    [(SdbSome sdb-sh)
     (let* ([hb (rt-ptr-to-bytes head-bytes (zext u64 head-len))]
            [elen (cond [(rt-ptr-null? etag) 0]
                        [(< etag-len 0) (rt-cstr-len etag)]
                        [else (zext u64 etag-len)])]
            [eb (rt-ptr-to-bytes etag elen)])
       (var [upd : i32 0])
       (let ([rc (let-view ([sdb (shared-deref sdb-sh)])
                   (let-view ([(hs hn) (bytes-slice hb)] [(es en) (bytes-slice eb)])
                     (rt-sdb-apply-remote-head! sdb hs hn es en upd)))])
         (rt-write-i32-ptr! out-updated upd)
         (rt-db-finish-mvcc-rc! dbh rc)))]))

(define-fn (rt-sqlite3-mvcc-notify-etag! [dbh : u64] [zSchema : (Ptr u8)]
                                         [etag : (Ptr u8)] [etag-len : i32]
                                         [out-updated : (Ptr u8)]) -> i32
  (rt-write-i32-ptr! out-updated 0)
  (var [sdb-opt : OptSharedDb (SdbNone)])
  (let ([rrc (rt-db-resolve-mvcc-sdb-err! dbh zSchema sdb-opt)])
    (when (!= rrc RT_SQLITE_OK) (return rrc)))
  (match sdb-opt
    [(SdbNone) RT_SQLITE_ERROR]
    [(SdbSome sdb-sh)
     (let* ([elen (cond [(rt-ptr-null? etag) 0]
                        [(< etag-len 0) (rt-cstr-len etag)]
                        [else (zext u64 etag-len)])]
            [eb (rt-ptr-to-bytes etag elen)])
       (var [upd : i32 0])
       (let ([rc (let-view ([sdb (shared-deref sdb-sh)])
                   (let-view ([(es en) (bytes-slice eb)])
                     (rt-sdb-notify-etag! sdb es en upd)))])
         (rt-write-i32-ptr! out-updated upd)
         (rt-db-finish-mvcc-rc! dbh rc)))]))

(define-fn (rt-sqlite3-mvcc-gc-objects! [dbh : u64] [zSchema : (Ptr u8)]
                                        [compact : i32] [min-keep-txid : u64]) -> i64
  (when (= dbh 0) (return -1))
  (var [sdb-opt : OptSharedDb (SdbNone)])
  (let ([has-sc (not (rt-ptr-null? zSchema))]
        [scb (rt-cstr-to-bytes zSchema)])
    (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
      (when (> xn 0)
        (let-view ([db (slice-at xs 0)])
          (set! sdb-opt (let-view ([(s n) (bytes-slice scb)])
                          (rt-db-resolve-schema-sdb db has-sc s n)))))))
  (match sdb-opt
    [(SdbNone) -1]
    [(SdbSome sdb-sh)
     (let-view ([sdb (shared-deref sdb-sh)])
       (rt-sdb-gc-objects! sdb compact min-keep-txid))]))

(define-fn (rt-sqlite3-mvcc-sweep-objects! [dbh : u64] [zSchema : (Ptr u8)]
                                           [grace-ttl-ms : i64] [out-deleted : (Ptr u8)]) -> i32
  (rt-write-u64-ptr! out-deleted 0)
  (when (= dbh 0) (return RT_SQLITE_MISUSE))
  (var [sdb-opt : OptSharedDb (SdbNone)])
  (let ([has-sc (not (rt-ptr-null? zSchema))]
        [scb (rt-cstr-to-bytes zSchema)])
    (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
      (when (> xn 0)
        (let-view ([db (slice-at xs 0)])
          (set! sdb-opt (let-view ([(s n) (bytes-slice scb)])
                          (rt-db-resolve-schema-sdb db has-sc s n)))))))
  (match sdb-opt
    [(SdbNone) RT_SQLITE_ERROR]
    [(SdbSome sdb-sh)
     (let-view ([sdb (shared-deref sdb-sh)])
       (when (not (field sdb is-object)) (return RT_SQLITE_ERROR))
       (let ([st (with-view ([eng sdb -> engine])
                   (db-engine-sweep-objects! eng grace-ttl-ms))])
         (rt-write-u64-ptr! out-deleted (field st segs-deleted))
         (if (= (field st rc) 0) RT_SQLITE_OK RT_SQLITE_ERROR)))]))

;; ============================================================================
;; Multi-DB Atomic Commit Coordinator (`explain.brk` -> `sql-stmt-exec.rkt`)
;; ============================================================================

;; Slot descriptor used by `rt-db-commit-slots!` to drive `sql-commit-multi-atomic!`
;; directly without any `mvcc_st_cb_commit_*` C callbacks.
(define-struct RtCommitParticipant
  [sdb    : (Shared RtSharedDb)]
  [tx     : (OptionalBox TxState)]
  [tx-cat : OptCatalogSnap])

(define-fn (rt-cstr-lex-less? [a : (Ref CString)] [b : (Ref CString)]) -> i32
  (cond
    [(and (cstring-null? a) (cstring-null? b)) 0]
    [(cstring-null? a) -1]
    [(cstring-null? b) 1]
    [else
     (let-view ([(sa na) (cstring-view a)] [(sb nb) (cstring-view b)])
       (rt-slice-binary-cmp sa na sb nb))]))

(define-fn (rt-commit-slots-exec! [db : (Mut RtConn)]
                                  [slots : (Mut (Vec RtCommitParticipant))]
                                  [mode : i32] [has-ddl0 : bool]) -> i32
  ;; mode 0: sql-commit-ddl-locked!, mode 1: sql-commit-one-tx!, mode 2: sql-commit-multi-atomic!
  (let ([n (vec-len slots)]
        [is-obj (if (= mode 1)
                    (vec-with-ref slots 0
                      (lambda ([p : (Ref RtCommitParticipant)])
                        (let-view ([s (shared-deref (field p sdb))]) (field s is-object)))
                      #f)
                    #f)])
    (handle
      (cond
        [(= mode 0) (sql-commit-ddl-locked! 0)]
        [(= mode 1) (sql-commit-one-tx! 0 has-ddl0 is-obj)]
        [else (sql-commit-multi-atomic! n)])
      [(CommitHasObjMiss) (rt-obj-has-misses?)]
      [(CommitIoTakeErr clear-only out-perr out-enospc)
       (if clear-only
           (begin
             (rt-errno-clear!)
             (sqlite_io_set_page_err 0))
           (begin
             (mut-set! out-enospc (rt-errno-is-enospc?))
             (mut-set! out-perr (sqlite_io_take_page_err))))]
      [(CommitSlotInfo i out-addr out-ddl out-obj)
       (let-view ([(xs xn) (vec-slice slots)])
         (if (>= i xn)
             #f
             (let-view ([p (slice-at xs i)])
               (if (with-view ([t p -> tx]) (box-empty? t))
                   #f
                   (let-view ([s (shared-deref (field p sdb))])
                     (mut-set! out-addr (field s id))
                     (mut-set! out-ddl (with-view ([tc p -> tx-cat])
                                         (match tc [(CatSome _) #t] [(CatNone) #f])))
                     (mut-set! out-obj (field s is-object))
                     #t)))))]
      [(CommitOrderLess i j)
       (let-view ([(xs xn) (vec-slice slots)])
         (if (or (>= i xn) (>= j xn))
             #f
             (let-view ([pa (slice-at xs i)] [pb (slice-at xs j)])
               (let-view ([sa (shared-deref (field pa sdb))] [sb (shared-deref (field pb sdb))])
                 (let ([oa (field sa is-object)] [ob (field sb is-object)])
                   (cond
                     [(and oa (not ob)) #t]
                     [(and (not oa) ob) #f]
                     [else
                      (let ([cmp (with-view ([ca sa -> canon-path] [cb sb -> canon-path])
                                   (rt-cstr-lex-less? ca cb))])
                        (if (!= cmp 0)
                            (< cmp 0)
                            (< (field sa id) (field sb id))))]))))))]
      [(CommitLockSlot idx has-ddl lock?)
       (let-view ([(xs xn) (vec-slice slots)])
         (when (< idx xn)
           (let-view ([p (slice-at xs idx)] [s (shared-deref (field p sdb))])
             (if lock?
                 (if has-ddl (rt-ddl-exec-lock! s) (rt-commit-exec-lock! s))
                 (rt-commit-exec-unlock! s)))))]
      [(CommitObjLockSlot idx lock?)
       (let-view ([(xs xn) (vec-slice slots)])
         (when (< idx xn)
           (let-view ([p (slice-at xs idx)] [s (shared-deref (field p sdb))])
             (if lock? (rt-sdb-obj-flush-lock! s) (rt-sdb-obj-flush-unlock! s)))))]
      [(CommitSingleFast idx)
       (let-view ([(xs xn) (vec-mut-slice slots)])
         (if (>= idx xn)
             RT_SQLITE_MISUSE
             (let-view #:mut ([p (slice-at xs idx)])
               (let ([sdb-sh (shared-clone (field p sdb))])
                 (var [ver : u64 0])
                 (let-view ([s (shared-deref sdb-sh)])
                   (with-view #:mut ([txopt p -> tx])
                     (rt-sdb-commit-tx! s txopt ver)))))))]
      [(CommitDdlPublish idx)
       (let-view ([(xs xn) (vec-mut-slice slots)])
         (when (< idx xn)
           (let-view #:mut ([p (slice-at xs idx)])
             (match (replace-field! p tx-cat (CatNone))
               [(CatSome cat-sh)
                (let-view ([s (shared-deref (field p sdb))])
                  (rt-sdb-publish-catalog! s cat-sh))
                (set-field! db stats (sql-stats-empty))]
               [(CatNone) (void)]))))]
      [(CommitNotifyObj idx)
       (let-view ([(xs xn) (vec-slice slots)])
         (when (< idx xn)
           (let-view ([p (slice-at xs idx)] [s (shared-deref (field p sdb))])
             (rt-sdb-note-local-publish! s))))]
      [(CommitDdlCowOnce idx out-perr out-enospc)
       (mut-set! out-perr 0)
       (mut-set! out-enospc #f)
       (let-view ([(xs xn) (vec-slice slots)])
         (if (>= idx xn)
             -1
             (let-view ([p (slice-at xs idx)] [s (shared-deref (field p sdb))])
               (if (not (field s is-cow))
                   (begin
                     (with-view ([eng s -> engine] [txopt p -> tx])
                       (let-view ([(ts tn) (optional-box-view txopt)])
                         (if (> tn 0)
                             (let-view ([tx (slice-at ts 0)])
                               (var [mb : CommitBatch (db-batch-begin-mem eng)])
                               (let ([arc (db-batch-try-apply-status! eng mb tx)])
                                 (if (= arc 0)
                                     (begin (ignore (db-batch-publish! eng mb)) 0)
                                     1)))
                             0))))
                   (begin
                     (var [dirty-before : u64 0])
                     (when (field s is-object)
                       (rt-sdb-obj-flush-lock! s)
                       (set! dirty-before
                         (with-view ([dc s -> obj-dirty-commits]) (atomic-load dc #:order acquire))))
                     (rt-errno-clear!)
                     (sqlite_io_set_page_err 0)
                     (let ([crc : i32
                            (with-view ([eng s -> engine] [txopt p -> tx])
                              (let-view ([(ts tn) (optional-box-view txopt)])
                                (if (> tn 0)
                                    (let-view ([tx (slice-at ts 0)])
                                      (handle
                                        (begin (ignore (db-engine-commit-cow eng tx)) 0)
                                        [(Conflict) 1]
                                        [(DiskIO) -1]))
                                    0)))])
                       (when (< crc 0)
                         (mut-set! out-enospc (rt-errno-is-enospc?))
                         (mut-set! out-perr (sqlite_io_take_page_err)))
                       (when (field s is-object)
                         (when (and (= crc 0) (> dirty-before 0))
                           (with-view ([dc s -> obj-dirty-commits])
                             (ignore (atomic-fetch-sub! dc dirty-before #:order acq-rel))))
                         (rt-sdb-obj-flush-unlock! s))
                       crc))))))]
      [(CommitBatchBeginApply idx has-ddl batches out-is-def out-dirty)
       (mut-set! out-is-def #f)
       (mut-set! out-dirty 0)
       (let-view ([(xs xn) (vec-mut-slice slots)])
         (if (>= idx xn)
             1
             (let-view #:mut ([p (slice-at xs idx)])
               (let ([sdb-sh (shared-clone (field p sdb))])
                 (let-view ([s (shared-deref sdb-sh)])
                   (let* ([flush-ms (with-view ([fm s -> obj-flush-ms]) (atomic-load fm #:order acquire))]
                          [is-def (and (field s is-object) (> flush-ms 0) (not has-ddl))])
                     (mut-set! out-is-def is-def)
                     (when (and (field s is-object) (not is-def))
                       (mut-set! out-dirty
                         (with-view ([dc s -> obj-dirty-commits]) (atomic-load dc #:order acquire))))
                     (with-view ([eng s -> engine])
                       (var [b : CommitBatch
                             (cond [is-def (db-batch-begin-object-deferred eng)]
                                   [(field s is-cow) (db-batch-begin-cow eng)]
                                   [else (db-batch-begin-mem eng)])])
                       (var [arc : i32 0])
                       (with-view #:mut ([txopt p -> tx])
                         (let-view ([(ts tn) (optional-box-mut-view txopt)])
                           (when (> tn 0)
                             (let-view #:mut ([tx (slice-at ts 0)])
                               (set! arc (db-batch-try-apply-status! eng b tx))))))
                       (vec-push! batches (box-present b))
                       arc)))))))]
      [(CommitBatchPublish idx is-def dirty-before batch-opt out-notify)
       (mut-set! out-notify #f)
       (let-view ([(xs xn) (vec-slice slots)])
         (if (>= idx xn)
             RT_SQLITE_OK
             (let-view ([p (slice-at xs idx)] [s (shared-deref (field p sdb))])
               (let-view ([(bs bn) (optional-box-mut-view batch-opt)])
                 (if (= bn 0)
                     RT_SQLITE_OK
                     (let-view #:mut ([b (slice-at bs 0)])
                       (with-view ([eng s -> engine])
                         (cond
                           [is-def
                            (let ([prc : i32
                                   (handle
                                     (begin (ignore (db-batch-publish-deferred-mut! eng b)) 0)
                                     [(DiskIO) -1])])
                              (if (< prc 0)
                                  RT_SQLITE_IOERR_WRITE
                                  (begin
                                    (let ([pd (with-view ([dc s -> obj-dirty-commits])
                                                (atomic-fetch-add! dc 1 #:order acq-rel))]
                                          [md (with-view ([mc s -> obj-flush-max-commits])
                                                (atomic-load mc #:order acquire))])
                                      (when (and (> md 0) (>= (+ pd 1) md))
                                        (rt-sdb-wake-flusher! s)))
                                    RT_SQLITE_OK)))]
                           [(field s is-cow)
                            (let ([prc : i32
                                   (handle
                                     (begin (ignore (db-batch-publish-cow-mut! eng b)) 0)
                                     [(DiskIO) -1])])
                              (if (< prc 0)
                                  RT_SQLITE_IOERR_WRITE
                                  (begin
                                    (when (field s is-object)
                                      (when (> dirty-before 0)
                                        (with-view ([dc s -> obj-dirty-commits])
                                          (ignore (atomic-fetch-sub! dc dirty-before #:order acq-rel))))
                                      (mut-set! out-notify #t))
                                    RT_SQLITE_OK)))]
                           [else
                            (ignore (db-batch-publish-mut! eng b))
                            RT_SQLITE_OK]))))))))])))

;; Caller holds `ddl-exec-lock(sdb)`.
(define-fn (rt-db-commit-ddl-locked! [db : (Mut RtConn)] [sdb-sh : (Ref (Shared RtSharedDb))]
                                     [tx-slot : (Mut (OptionalBox TxState))]
                                     [new-cat : (Mut OptCatalogSnap)]) -> i32
  (var [moved-tx : (OptionalBox TxState) (box-empty #:types (TxState))])
  (swap! moved-tx tx-slot)
  (var [moved-cat : OptCatalogSnap (CatNone)])
  (swap! moved-cat new-cat)
  (var [slots : (Vec RtCommitParticipant) (vec-new #:types (RtCommitParticipant))])
  (vec-push! slots (RtCommitParticipant (shared-clone sdb-sh) moved-tx moved-cat))
  (let ([rc (rt-commit-slots-exec! db slots 0 #t)])
    (let-view ([(xs xn) (vec-mut-slice slots)])
      (when (> xn 0)
        (let-view #:mut ([p (slice-at xs 0)])
          (mut-set! tx-slot (replace-field! p tx (box-empty #:types (TxState))))
          (mut-set! new-cat (replace-field! p tx-cat (CatNone))))))
    rc))

(define-fn (rt-db-commit-one-tx! [db : (Mut RtConn)] [sdb-sh : (Ref (Shared RtSharedDb))]
                                 [tx-slot : (Mut (OptionalBox TxState))]
                                 [tx-cat-slot : (Mut OptCatalogSnap)]) -> i32
  (let ([has-ddl (match tx-cat-slot [(CatSome _) #t] [(CatNone) #f])])
    (var [moved-tx : (OptionalBox TxState) (box-empty #:types (TxState))])
    (swap! moved-tx tx-slot)
    (var [moved-cat : OptCatalogSnap (CatNone)])
    (swap! moved-cat tx-cat-slot)
    (var [slots : (Vec RtCommitParticipant) (vec-new #:types (RtCommitParticipant))])
    (vec-push! slots (RtCommitParticipant (shared-clone sdb-sh) moved-tx moved-cat))
    (let ([rc (rt-commit-slots-exec! db slots 1 has-ddl)])
      (let-view ([(xs xn) (vec-mut-slice slots)])
        (when (> xn 0)
          (let-view #:mut ([p (slice-at xs 0)])
            (mut-set! tx-slot (replace-field! p tx (box-empty #:types (TxState))))
            (mut-set! tx-cat-slot (replace-field! p tx-cat (CatNone))))))
      rc)))

(define-fn (rt-db-commit-multi-atomic! [db : (Mut RtConn)]
                                       [slots : (Mut (Vec RtCommitParticipant))]) -> i32
  (rt-commit-slots-exec! db slots 2 #f))

;; Atomic multi-DB commit across main + dirty temp + dirty attached DBs.
(define-fn (rt-db-commit-all-txs! [db : (Mut RtConn)]) -> i32
  (var [slots : (Vec RtCommitParticipant) (vec-new #:types (RtCommitParticipant))])
  ;; Track source indices so we can restore `tx`/`tx-cat` back into `db` afterwards
  ;; (`-2` = main, `-1` = temp, `>= 0` = attached[i])
  (var [origins : (Vec i32) (vec-new #:types (i32))])
  (match (rt-db-main-sdb db)
    [(SdbSome msdb-sh)
     (when (with-view ([t db -> tx]) (not (box-empty? t)))
       (let ([mtx (replace-field! db tx (box-empty #:types (TxState)))]
             [mcat (replace-field! db tx-cat (CatNone))])
         (vec-push! slots (RtCommitParticipant msdb-sh mtx mcat))
         (vec-push! origins -2)))]
    [(SdbNone) (void)])
  ;; Temp DB if it has writes or staged DDL
  (with-view #:mut ([tb db -> temp-db])
    (let-view ([(xs xn) (optional-box-mut-view tb)])
      (when (> xn 0)
        (let-view #:mut ([a (slice-at xs 0)])
          (let ([needs (let ([has-ddl (with-view ([tc a -> tx-cat])
                                        (match tc [(CatSome _) #t] [(CatNone) #f]))])
                         (with-view ([t a -> tx])
                           (let-view ([(ts tn) (optional-box-view t)])
                             (and (> tn 0)
                                  (let-view ([tx (slice-at ts 0)] [s (shared-deref (field a sdb))])
                                    (with-view ([eng s -> engine])
                                      (sql-tx-needs-commit? eng tx has-ddl)))))))])
            (when needs
              (let ([atx (replace-field! a tx (box-empty #:types (TxState)))]
                    [acat (replace-field! a tx-cat (CatNone))])
                (vec-push! slots (RtCommitParticipant (shared-clone (field a sdb)) atx acat))
                (vec-push! origins -1))))))))
  ;; Attached DBs with writes or staged DDL
  (with-view #:mut ([att db -> attached])
    (let-view ([(xs xn) (vec-mut-slice att)])
      (for-index ([i xn])
        (when (< (vec-len slots) 16)
          (let-view #:mut ([a (slice-at xs i)])
            (let ([needs (let ([has-ddl (with-view ([tc a -> tx-cat])
                                          (match tc [(CatSome _) #t] [(CatNone) #f]))])
                           (with-view ([t a -> tx])
                             (let-view ([(ts tn) (optional-box-view t)])
                               (and (> tn 0)
                                    (let-view ([tx (slice-at ts 0)] [s (shared-deref (field a sdb))])
                                      (with-view ([eng s -> engine])
                                        (sql-tx-needs-commit? eng tx has-ddl)))))))])
              (when needs
                (let ([atx (replace-field! a tx (box-empty #:types (TxState)))]
                      [acat (replace-field! a tx-cat (CatNone))])
                  (vec-push! slots (RtCommitParticipant (shared-clone (field a sdb)) atx acat))
                  (vec-push! origins (trunc i32 i))))))))))
  (let ([rc (if (= (vec-len slots) 0)
                RT_SQLITE_OK
                (rt-db-commit-multi-atomic! db slots))])
    ;; Restore tx & any unpublished tx-cat back to their owners so caller's clear-tx-state frees stripes properly
    (let ([cnt (vec-len slots)])
      (for-index ([k cnt])
        (let ([orig : i32 (let-view ([(os on) (vec-slice origins)])
                            (if (< k on) (slice-ref os k) -99))])
          (let-view ([(xs xn) (vec-mut-slice slots)])
            (when (< k xn)
              (let-view #:mut ([p (slice-at xs k)])
                (let ([rtx (replace-field! p tx (box-empty #:types (TxState)))]
                      [rcat (replace-field! p tx-cat (CatNone))])
                  (cond
                    [(= orig -2)
                     (set-field! db tx rtx)
                     (set-field! db tx-cat rcat)]
                    [(= orig -1)
                     (with-view #:mut ([tb db -> temp-db])
                       (let-view ([(ts tn) (optional-box-mut-view tb)])
                         (when (> tn 0)
                           (let-view #:mut ([a (slice-at ts 0)])
                             (set-field! a tx rtx)
                             (set-field! a tx-cat rcat)))))]
                    [(>= orig 0)
                     (let ([ai (zext u64 orig)])
                       (with-view #:mut ([att db -> attached])
                         (let-view ([(as an) (vec-mut-slice att)])
                           (when (< ai an)
                             (let-view #:mut ([a (slice-at as ai)])
                               (set-field! a tx rtx)
                               (set-field! a tx-cat rcat))))))]
                    [else (void)]))))))))
    rc))
