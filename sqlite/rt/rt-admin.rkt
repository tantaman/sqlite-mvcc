#lang bedrock

;; 0-Unsafe Integrity Check, PRAGMA, Branching/Time-Travel, Online Backup &
;; Logical Replication Runtime (`sqlite/rt-admin.rkt`).
;;
;; Replaces `sqlite/engine/integrity.brk`, `sqlite/engine/pragma.brk`,
;; `sqlite/engine/branch.brk`, `sqlite/engine/backup.brk`, and
;; `sqlite/engine/replication.brk` with 100% 0-`unsafe`, Z3-verified `#lang bedrock`.

(require (for-syntax racket/base)
         bedrock/std/vec
         bedrock/std/cstring
         bedrock/std/optional-box
         bedrock/std/sync
         bedrock/std/bytes-sugar
         "../common/bytes.rkt"
         "../storage/mvcc.rkt"
         "../storage/storage-io.rkt"
         "../storage/time-slice.rkt"
         "../runtime/os-runtime.rkt"
         "../grammar/sql-lexer-safe.rkt"
         "../grammar/sql-parser-ast.rkt"
         "../sql-core/sql-prepare.rkt"
         "../sql-core/sql-resolve.rkt"
         "../common/sql-text.rkt"
         "../common/sql-cell.rkt"
         "../sql-core/sql-results.rkt"
         "../sql-core/sql-result-columns.rkt"
         "../runtime/sql-rows.rkt"
         "../sql-core/sql-table.rkt"
         "../sql-core/sql-index.rkt"
         "../sql-core/sql-catalog.rkt"
         "../sql-core/sql-collation.rkt"
         "../sql-core/sql-enums.rkt"
         "../sql-core/sql-tree.rkt"
         "../sql-write/sql-ddl.rkt"
         "../sql-rows/sql-schema.rkt"
         "../sql-rows/sql-write-rows.rkt"
         "../sql-rows/sql-write-check.rkt"
         "../sql-rows/sql-write-batch.rkt"
         "../sql-write/sql-backup.rkt"
         "../sql-exec/sql-pragma.rkt"
         "../sql-exec/sql-explain.rkt"
         "../sql-branch/sql-branch-merge.rkt"
         "../sql-repl/sql-repl-codec.rkt"
         "../sql-repl/sql-repl-decode.rkt"
         "../sql-repl/sql-repl-engine.rkt"
         "sql-library.rkt"
         (only-in "../format/repl-format.rkt"
                  REPL_DDL_CREATE_TABLE REPL_DDL_CREATE_INDEX REPL_DDL_CREATE_VIEW
                  REPL_DDL_CREATE_TRIGGER REPL_DDL_ALTER_TABLE
                  REPL_DDL_CREATE_TYPE REPL_DDL_DROP_TYPE REPL_DDL_ALTER_TYPE)
         (only-in "../sql-plan/sql-plan-pipeline.rkt" SqlPipeline)
         (only-in "../format/format.rkt" DiskIO)
         (only-in "../sql-rows/sql-write-bulk.rkt" WriteInterrupted)
         (only-in "../search/fts.rkt" fts-optimize-wand-tx!)
         "rt-ffi.rkt"
         "rt-types.rkt"
         "rt-shared-db.rkt"
         "rt-conn.rkt"
         "rt-eval.rkt"
         "rt-query.rkt"
         "rt-dml-ddl.rkt")

(provide
  ;; Integrity check & paired snapshot capture
  rt-ic-open-snapshot!
  rt-exec-integrity-check!

  ;; PRAGMA & SQL branching / time-travel / merge
  rt-exec-pragma!
  rt-exec-branch-stmt!

  ;; Online Backup (`sqlite3_backup_*`)
  RtBackupHandle
  rt-sqlite3-backup-init!
  rt-sqlite3-backup-step!
  rt-sqlite3-backup-remaining
  rt-sqlite3-backup-pagecount
  rt-sqlite3-backup-finish!

  ;; Logical Replication & CDC (`db_repl_*`)
  RtReplSnapshot
  rt-sqlite-rc-to-db-rc
  rt-db-repl-durable-lsn
  rt-db-repl-db-id
  rt-db-repl-slot-create!
  rt-db-repl-slot-get
  rt-db-repl-slot-drop!
  rt-db-repl-slot-advance!
  rt-db-repl-prune!
  rt-db-repl-snapshot-open!
  rt-db-repl-snapshot-lsn
  rt-db-repl-snapshot-next-batch!
  rt-db-repl-snapshot-close!
  rt-db-repl-read!
  rt-db-repl-applied-lsn
  rt-db-repl-apply!)

;; ============================================================================
;; 0. Shared Constants & Small Helpers
;; ============================================================================

(define-const RT_DB_SYNC_STALE_DISABLED : u64 #xffffffff)
(define-const RT_DB_REPL_SLOT_INCLUDE_ALL_DDL : u32 #x0007)
(define-const RT_DB_REPL_READ_STRICT_SYNCED   : u32 #x0001)
(define-const RT_DB_REPL_APPLY_SKIP_DDL       : u32 #x0001)
(define-const RT_DB_REPL_APPLY_ALLOW_CASCADE  : u32 #x0002)

(define-fn (rt-sqlite-rc-to-db-rc [rc : i32]) -> i32 #:inline always
  (if (= rc RT_SQLITE_BUSY_SNAPSHOT) RT_DB_CONFLICT rc))

(define-fn (rt-admin-cat-some? [c : (Ref OptCatalogSnap)]) -> bool #:inline always
  (match c [(CatSome _) #t] [(CatNone) #f]))

(define-fn (rt-admin-sdb-some? [s : (Ref OptSharedDb)]) -> bool #:inline always
  (match s [(SdbSome _) #t] [(SdbNone) #f]))

(define-fn (rt-admin-bytes-cstr-len [b : (Ref Bytes)]) -> u64
  (let-view ([(s n) (bytes-slice b)])
    (loop ([i : u64 0]) #:invariant (<= i n)
      (if (and (< i n) (!= (slice-ref s i) 0)) (recur (+! i 1)) i))))

(define-fn (rt-admin-set-db-err-bytes! [dbh : u64] [code : i32] [msg : (Ref Bytes)]) -> Unit
  (when (!= dbh 0)
    (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
      (when (> xn 0)
        (let-view #:mut ([db (slice-at xs 0)])
          (rt-db-set-error-bytes! db code msg))))))

(define-fn (rt-admin-set-db-err-slice! [dbh : u64] [code : i32]
                                       [msg : (Ref (Slice u8 n))] [n : u64]) -> Unit
  (when (!= dbh 0)
    (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
      (when (> xn 0)
        (let-view #:mut ([db (slice-at xs 0)])
          (rt-db-set-error! db code msg n))))))

(define-fn (rt-admin-append-cstr! [dst : (Mut Bytes)] [cs : (Ref CString)]) -> Unit
  (unless (cstring-null? cs)
    (let-view ([(s n) (cstring-view cs)])
      (when (> n 0) (bytes-append-slice! dst s n)))))

(define-fn (rt-admin-append-bytes-cstr! [dst : (Mut Bytes)] [src : (Ref Bytes)]) -> Unit
  (let ([l (rt-admin-bytes-cstr-len src)])
    (when (> l 0)
      (let-view ([(s n) (bytes-slice src)])
        (let ([tk (min l n)])
          (let-view ([sub (sub-slice s 0 tk)])
            (bytes-append-slice! dst sub tk)))))))

(define-fn (rt-admin-commit-cow-raw [eng : (Ref DbEngine)] [tx : (Ref TxState)]
                                    [out-ver : (Mut u64)]) -> i32
  (handle
    (let ([nv (db-engine-commit-cow eng tx)])
      (mut-set! out-ver nv)
      0)
    [(Conflict) 1]
    [(DiskIO) -1]))

(define-fn (rt-admin-pragma-commit-cow [sdb : (Ref RtSharedDb)] [tx : (Ref TxState)]) -> i32
  (var [nv : u64 0])
  (rt-errno-clear!)
  (let ([crc (with-view ([eng sdb -> engine]) (rt-admin-commit-cow-raw eng tx nv))])
    (cond
      [(> crc 0) RT_SQLITE_BUSY_SNAPSHOT]
      [(< crc 0) (if (rt-errno-is-enospc?) RT_SQLITE_FULL RT_SQLITE_IOERR_WRITE)]
      [else RT_SQLITE_OK])))

(define-fn (rt-admin-parse-sql-stmt! [dbh : u64] [sql : (Ref (Slice u8 n))] [n : u64]
                                     [err : (Mut (Slice u8 cap))] [cap : u64]) -> (OptionalBox SqlStatement)
  (when (> cap 0) (slice-set! err 0 0))
  (var [prep : SqlPrepared
         (SqlPrepared (box-empty #:types (SqlStatement)) (box-empty #:types (SqlLiterals))
                      0 0 -1 (SqlStatementInfo #f 0 #f))])
  (let ([ok
         (if (= dbh 0)
             (begin
               (var [a : SqlAstArena (sql-ast-arena-new)])
               (handle (sql-prepare! a sql n 0 #f prep err cap)
                 [(LacksColumn _s _t _c _e) #f])
               #t)
             (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
               (if (= xn 0)
                   #f
                   (let-view #:mut ([db (slice-at xs 0)])
                     (when (with-view ([ab db -> ast-arena]) (box-empty? ab))
                       (set-field! db ast-arena (box-present (sql-ast-arena-new))))
                     (with-view #:mut ([ab db -> ast-arena])
                       (let-view ([(as an) (optional-box-mut-view ab)])
                         (if (= an 0)
                             #f
                             (let-view #:mut ([arena (slice-at as 0)])
                               (handle (sql-prepare! arena sql n 0 #f prep err cap)
                                 [(LacksColumn _s _t _c _e) #f])
                               #t))))))))])
    (if (not ok)
        (box-empty #:types (SqlStatement))
        (replace-field! prep statement (box-empty #:types (SqlStatement))))))

(define-fn (rt-admin-cstr-buf-len [buf : (Ref (Slice u8 cap))] [cap : u64]) -> u64
  (loop ([i : u64 0]) #:invariant (<= i cap)
    (if (and (< i cap) (!= (slice-ref buf i) 0)) (recur (+! i 1)) i)))

(define-fn (rt-admin-bytes-has-mvcc-prefix? [b : (Ref Bytes)]) -> bool
  (let-view ([(s n) (bytes-slice b)])
    (and (>= n 7)
         (= (slice-ref s 0) 95)
         (= (slice-ref s 1) 95)
         (= (slice-ref s 2) 109)
         (= (slice-ref s 3) 118)
         (= (slice-ref s 4) 99)
         (= (slice-ref s 5) 99)
         (= (slice-ref s 6) 95))))

;; ============================================================================
;; 1. Paired Snapshot Capture & `PRAGMA integrity_check` / `quick_check`
;; ============================================================================

;; Retain the committed catalog and a read-only root from the same publication.
;; If writers keep racing the optimistic open, serialize only snapshot capture.
(define-fn (rt-ic-open-snapshot! [sdb : (Ref RtSharedDb)]
                                 [out-cat : (Mut OptCatalogSnap)]
                                 [out-stripe : (Mut u8)]) -> (OptionalBox TxState)
  (mut-set! out-cat (CatNone))
  (mut-set! out-stripe 0)
  (loop ([attempt : i32 0])
    (if (>= attempt 8)
        (box-empty #:types (TxState))
        (let ([locked (>= attempt 3)])
          (when locked (rt-sdb-lane-lock! sdb))
          (when (field sdb is-cow) (rt-sdb-sync-cow-if-needed! sdb))
          (let ([seq (with-view ([ps sdb -> publish-seq]) (atomic-load ps #:order acquire))])
            (var [tx-box : (OptionalBox TxState) (box-empty #:types (TxState))])
            (var [stripe : u8 0])
            (var [got-cat : bool #f])
            (when (= (bitand seq 1) 0)
              (set! tx-box (rt-engine-tx-begin! sdb #t stripe))
              (when (box-empty? tx-box)
                (when locked (rt-sdb-lane-unlock! sdb))
                (return (box-empty #:types (TxState))))
              (with-view ([dmu sdb -> ddl-state])
                (let-view ([ds (mutex-lock-view dmu)])
                  (let ([seq2 (with-view ([ps sdb -> publish-seq]) (atomic-load ps #:order acquire))]
                        [ep-ok (or (not (field sdb is-cow))
                                   (= (with-view ([eng sdb -> engine]) (db-engine-schema-epoch eng))
                                      (with-view ([lse sdb -> last-schema-epoch]) (atomic-load lse #:order acquire))))])
                    (when (and (= seq seq2) ep-ok)
                      (mut-set! out-cat (CatSome (shared-clone (field ds current-cat))))
                      (set! got-cat #t))))))
            (when locked (rt-sdb-lane-unlock! sdb))
            (if got-cat
                (begin
                  (mut-set! out-stripe stripe)
                  tx-box)
                (begin
                  (unless (box-empty? tx-box)
                    (rt-engine-tx-free! sdb tx-box stripe))
                  (recur (+ attempt 1)))))))))

(define-fn (rt-ic-eval-row-checks! [env : (Mut RtExecEnv)] [t : (Ref SqlTable)]
                                   [tcols : (Ref SqlResultColumns)]
                                   [view : (Ref SqlWriteView)]
                                   [errs : (Mut SqlIcErrors)]) -> Unit
  (var [cells : (Vec SqlResultCell) (vec-with-cap #:types (SqlResultCell) 64)])
  (rt-write-view-to-cells! view cells)
  (let ([hr (= (field (field t layout) without-rowid) 0)]
        [rid (field view id)])
    (with-view ([cv tcols -> values])
      (let-view ([(cs cn) (boxed-slice-view cv)] [(rs rn) (vec-slice cells)])
        (var [had-err : bool #f])
        (ignore
          (handle
            (sql-table-checks! t 0)
            [(CheckScalar expr out-v)
             (var [ev : SqlResultCell (sql-null-cell)])
             (handle
               (rt-eval-expr! env expr (> cn 0) cs cn #t rs rn rid hr 0 ev)
               [(RtExecSubq sub-env subq esl sub-out)
                (let ([saved-esl (field sub-env early-stop-limit)])
                  (set-field! sub-env early-stop-limit esl)
                  (var [no-pipe : (OptionalBox SqlPipeline) (box-empty #:types (SqlPipeline))])
                  (let ([src (rt-exec-select-stmt-with-cache! sub-env subq no-pipe sub-out)])
                    (set-field! sub-env early-stop-limit saved-esl)
                    src))])
             (if (!= (field env err) RT_SQLITE_OK)
                 (field env err)
                 (begin
                   (mut-set! out-v ev)
                   RT_SQLITE_OK))]
            [(WriteExpression expr out-v)
             (handle
               (rt-eval-expr! env expr (> cn 0) cs cn #t rs rn rid hr 0 out-v)
               [(RtExecSubq sub-env subq esl sub-out)
                (let ([saved-esl (field sub-env early-stop-limit)])
                  (set-field! sub-env early-stop-limit esl)
                  (var [no-pipe : (OptionalBox SqlPipeline) (box-empty #:types (SqlPipeline))])
                  (let ([src (rt-exec-select-stmt-with-cache! sub-env subq no-pipe sub-out)])
                    (set-field! sub-env early-stop-limit saved-esl)
                    src))])
             (field env err)]
            [(CheckViolation is-err)
             (when is-err (set! had-err #t))
             (with-view #:mut ([ev errs -> items]) (vec-push! ev is-err))
             #t]))
        (when had-err (set-field! env err RT_SQLITE_OK))))))

(define-fn (rt-ic-check-one-db! [dbh : u64] [mode : i32] [schema : (Ref CString)] [slot : i32]
                                [has-only : bool] [only-tbl : (Ref CString)] [full : bool]
                                [rows : (Mut SqlResultRows)] [n-errors : (Mut i32)] [max-errors : i32]
                                [out-rc : (Mut i32)]) -> i32
  (when (= dbh 0) (return 0))
  (var [sdb-opt : OptSharedDb (SdbNone)])
  (var [lbl : Bytes (bytes-empty)])
  (var [has-lbl : bool #f])
  (var [has-prog : bool #f])
  (var [bad-schema : bool #f])
  (let ([eb (bytes-empty)])
    (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
      (when (> xn 0)
        (let-view #:mut ([db (slice-at xs 0)])
          (set! has-prog (with-view ([ph db -> progress-hook]) (rt-progress-present? ph)))
          (if (= mode 0)
              (let ([has-sc (not (cstring-null? schema))])
                (let ([res (let-view ([(ss sn) (rt-opt-cstr-view has-sc schema eb)])
                             (rt-db-resolve-schema-target! db has-sc ss sn #f #f))])
                  (cond
                    [(< (field res kind) 0) (set! bad-schema #t)]
                    [(> (field res kind) 0)
                     (set! sdb-opt (replace-field! res sdb (SdbNone)))
                     (when has-sc
                       (let-view ([(ss sn) (cstring-view schema)])
                         (unless (slice-match-ci ss sn [("main") #t] [else #f])
                           (set! lbl (bytes-from-slice ss sn))
                           (set! has-lbl #t))))]
                    [else (void)])))
              (cond
                [(= slot 0) (set! sdb-opt (rt-db-main-sdb db))]
                [else
                 (let ([natt (with-view ([att db -> attached]) (vec-len att))]
                       [adj (if (> slot 0) (zext u64 (- slot 1)) 0)])
                   (if (< adj natt)
                       (with-view ([att db -> attached])
                         (let-view ([(as an) (vec-slice att)])
                           (when (< adj an)
                             (let-view ([adb (slice-at as adj)])
                               (with-view ([al adb -> alias])
                                 (unless (cstring-null? al)
                                   (set! sdb-opt (SdbSome (shared-clone (field adb sdb))))
                                   (let-view ([(als aln) (cstring-view al)])
                                     (set! lbl (bytes-from-slice als aln))
                                     (set! has-lbl #t))))))))
                       (with-view ([tb db -> temp-db])
                         (let-view ([(ts tn) (optional-box-view tb)])
                           (when (> tn 0)
                             (let-view ([tdb (slice-at ts 0)])
                               (set! sdb-opt (SdbSome (shared-clone (field tdb sdb))))
                               (set! lbl (bytes-lit "temp"))
                               (set! has-lbl #t)))))))]))))))
  (when bad-schema (return -1))
  (match sdb-opt
    [(SdbNone) 0]
    [(SdbSome ssh)
     (var [cat-opt : OptCatalogSnap (CatNone)])
     (var [stripe : u8 0])
     (var [tx-box : (OptionalBox TxState)
            (let-view ([sdb (shared-deref ssh)])
              (rt-ic-open-snapshot! sdb cat-opt stripe))])
     (when (or (box-empty? tx-box) (not (rt-admin-cat-some? cat-opt)))
       (unless (box-empty? tx-box)
         (let-view ([sdb (shared-deref ssh)]) (rt-engine-tx-free! sdb tx-box stripe)))
       (var [emsg : Bytes (bytes-empty)])
       (mut-set! out-rc (rt-take-tx-begin-err emsg))
       (return 0))
     (match cat-opt
       [(CatNone)
        (let-view ([sdb (shared-deref ssh)]) (rt-engine-tx-free! sdb tx-box stripe))
        0]
       [(CatSome csh)
        (let ([nt (let-view ([c (shared-deref csh)]) (rt-catalog-table-count c))]
              [int-p (rt-conn-interrupt-ptr dbh)]
              [emp-cl (sql-collations)]
              [eb (bytes-empty)]
              [emp-p (share (vec-new #:types (SqlResultCell)))])
          (var [label-done : bool #f])
          (var [rc : i32 0])
          (var [env : RtExecEnv
                 (rt-exec-env-new dbh (SdbSome (shared-clone ssh)) (CatSome (shared-clone csh))
                                  RT_TX_SRC_AUTO emp-p)])
          (set-field! env auto-tx tx-box)
          (set-field! env auto-tx-stripe stripe)
          (let ([tx-addr (rt-env-tx-addr env)])
            (loop ([ti : i32 0])
              (when (and (= rc 0) (< (deref n-errors) max-errors) (< ti nt))
                (let ([tmo (let-view ([c (shared-deref csh)]) (rt-catalog-table-at c ti))])
                  (match tmo
                    [(TmNone) (void)]
                    [(TmSome tsh)
                     (let-view ([tm (shared-deref tsh)])
                       (with-view ([t tm -> owner])
                         (let ([match-tbl
                                (or (not has-only)
                                    (cstring-null? only-tbl)
                                    (with-view ([tn t -> name])
                                      (let-view ([(os on) (cstring-view only-tbl)])
                                        (schema-identifier=? tn os on))))])
                           (when match-tbl
                             (set-field! env exec-id (rt-alloc-scope-id))
                             (var [tcols : SqlResultColumns (rt-empty-cols)])
                             (when (> (with-view ([chks t -> checks]) (vec-len chks)) 0)
                               (let ([null-cs (cstring-null)])
                                 (ignore (rt-fill-table-cols! dbh t null-cs #f tcols))))
                             (let ([trc
                                    (let-view ([cat (shared-deref csh)]
                                               [colls (rt-opt-colls-view dbh emp-cl)]
                                               [(ls ln) (bytes-slice lbl)]
                                               [(txs txn) (rt-handle-mut-view #:types (TxState) tx-addr)])
                                      (if (= txn 0)
                                          0
                                          (let-view #:mut ([tx (slice-at txs 0)])
                                            (with-view ([ixs cat -> indexes])
                                              (handle
                                                (sql-integrity-check-table!
                                                  tx (zext u32 (field tm table-id)) t ixs colls
                                                  full has-prog rows n-errors max-errors
                                                  ls ln has-lbl label-done)
                                                [(SqlCollate a ao an b bo bn cl) (rt-custom-collate-bytes a ao an b bo bn cl)]
                                                [(WriteInterrupted)
                                                 (or (time-slice-interrupted? int-p)
                                                     (let-view ([(dxs dxn) (rt-handle-mut-view #:types (RtConn) dbh)])
                                                       (and (> dxn 0)
                                                            (let-view #:mut ([db2 (slice-at dxs 0)])
                                                              (rt-db-progress-cancelled! db2)))))]
                                                [(IcCheckRow view chk-errs)
                                                 (rt-ic-eval-row-checks! env t tcols view chk-errs)])))))])
                               (cond
                                 [(< trc 0)
                                  (let ([ci (- -1 trc)])
                                    (var [msg : Bytes (bytes-lit "no such collation sequence: ")])
                                    (when (>= ci 0)
                                      (with-view ([cs t -> cols])
                                        (let-view ([(vs vn) (vec-slice cs)])
                                          (let ([u (zext u64 ci)])
                                            (when (< u vn)
                                              (let-view ([cm (slice-at vs u)])
                                                (with-view ([cnm cm -> custom-name])
                                                  (rt-admin-append-bytes-cstr! msg cnm))))))))
                                    (rt-admin-set-db-err-bytes! dbh RT_SQLITE_ERROR msg)
                                    (set! rc RT_SQLITE_ERROR))]
                                 [(> trc 0) (set! rc trc)]
                                 [else (void)]))))))]))
                (recur (+ ti 1)))))
          (var [rel-tx : (OptionalBox TxState) (replace-field! env auto-tx (box-empty #:types (TxState)))])
          (let-view ([sdb (shared-deref ssh)]) (rt-engine-tx-free! sdb rel-tx stripe))
          (when (!= rc 0) (mut-set! out-rc rc))
          1)])]))

(define-fn (rt-exec-integrity-check! [dbh : u64] [st : (Ref SqlStatement)] [full : bool]
                                     [out : (Mut RtResultSet)]) -> i32
  (rt-result-set-clear! out)
  (let ([n-slots
         (if (= dbh 0)
             2
             (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
               (if (= xn 0)
                   2
                   (let-view ([db (slice-at xs 0)])
                     (+ (trunc i32 (with-view ([att db -> attached]) (vec-len att))) 2)))))])
    (var [cols : SqlResultColumns (rt-empty-cols)])
    (var [rows : SqlResultRows (rt-empty-rows)])
    (let ([rc
           (handle
             (sql-integrity-exec! st full n-slots cols rows)
             [(IcSetDbError code msg n) (rt-admin-set-db-err-slice! dbh code msg n)]
             [(IcResolveTable has-sc schema tbl)
              (if (= dbh 0)
                  0
                  (let ([eb (bytes-empty)])
                    (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)]
                               [(ss sn) (rt-opt-cstr-view has-sc schema eb)]
                               [(ts tn) (rt-opt-cstr-view (not (cstring-null? tbl)) tbl eb)])
                      (if (= xn 0)
                          0
                          (let-view #:mut ([db (slice-at xs 0)])
                            (let ([r (rt-db-resolve-table! db has-sc ss sn ts tn)])
                              (field r kind)))))))]
             [(IcCheckOneDb mode schema slot has-only only-tbl fl rws nerrs maxe out-rc)
              (rt-ic-check-one-db! dbh mode schema slot has-only only-tbl fl rws nerrs maxe out-rc)])])
      (set-field! out cols cols)
      (set-field! out rows rows)
      rc)))

;; ============================================================================
;; 2. PRAGMA Execution (`rt-exec-pragma!`)
;; ============================================================================

(define-fn (rt-pragma-special-fts-opt! [dbh : u64] [st : (Ref SqlStatement)]
                                       [ssh : (Ref (Shared RtSharedDb))] [in-tx : bool]
                                       [cols : (Mut SqlResultColumns)]
                                       [rows : (Mut SqlResultRows)]) -> i32
  (var [nblks : i64 0])
  (var [opt-rc : i32 RT_SQLITE_OK])
  (unless in-tx
    (let-view ([sdb (shared-deref ssh)]) (rt-commit-exec-lock! sdb)))
  (let ([cat-sh
         (if in-tx
             (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
               (if (> xn 0)
                   (let-view #:mut ([db (slice-at xs 0)]) (rt-db-get-catalog! db))
                   (share (rt-catalog-new-empty))))
             (let-view ([sdb (shared-deref ssh)])
               (with-view ([dmu sdb -> ddl-state])
                 (let-view ([ds (mutex-lock-view dmu)])
                   (shared-clone (field ds current-cat))))))])
    (var [iid : i32 -1])
    (with-view ([parg st -> pragma-arg])
      (unless (cstring-null? parg)
        (let-view ([cat (shared-deref cat-sh)] [(ps pn) (cstring-view parg)])
          (with-view ([ixs cat -> indexes])
            (let ([slot (sql-pragma-find-index-slot ixs ps pn (shl (trunc u32 1) (zext u32 IDX_KIND_FTS)) #t)])
              (when (>= slot 0)
                (with-view ([es ixs -> entries])
                  (let-view ([(ev en) (vec-slice es)])
                    (let ([u (zext u64 slot)])
                      (when (< u en)
                        (let-view ([ish (slice-at ev u)] [im (shared-deref ish)])
                          (set! iid (field im engine-idx-id)))))))))))))
    (when (< iid 0)
      (unless in-tx (let-view ([sdb (shared-deref ssh)]) (rt-commit-exec-unlock! sdb)))
      (var [msg : Bytes (bytes-lit "no such FTS index: ")])
      (with-view ([parg st -> pragma-arg]) (rt-admin-append-cstr! msg parg))
      (rt-admin-set-db-err-bytes! dbh RT_SQLITE_ERROR msg)
      (return RT_SQLITE_ERROR))
    (if in-tx
        (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
          (when (> xn 0)
            (let-view #:mut ([db (slice-at xs 0)])
              (with-view #:mut ([tb db -> tx])
                (let-view ([(ts tn) (optional-box-mut-view tb)])
                  (when (> tn 0)
                    (let-view #:mut ([tx (slice-at ts 0)])
                      (set! nblks (handle (zext i64 (fts-optimize-wand-tx! tx (zext u32 iid)))
                                    [(Conflict) -1]))
                      (when (< nblks 0) (set! opt-rc RT_SQLITE_BUSY_SNAPSHOT)))))))))
        (begin
          (var [stripe : u8 0])
          (var [ptx : (OptionalBox TxState)
                 (let-view ([sdb (shared-deref ssh)]) (rt-engine-tx-begin! sdb #f stripe))])
          (if (box-empty? ptx)
              (begin
                (var [emsg : Bytes (bytes-empty)])
                (set! opt-rc (rt-take-tx-begin-err emsg)))
              (begin
                (let-view ([sdb (shared-deref ssh)] [(ts tn) (optional-box-mut-view ptx)])
                  (when (> tn 0)
                    (let-view #:mut ([tx (slice-at ts 0)])
                      (set! nblks (handle (zext i64 (fts-optimize-wand-tx! tx (zext u32 iid)))
                                    [(Conflict) -1]))
                      (set! opt-rc (if (< nblks 0) RT_SQLITE_BUSY_SNAPSHOT (rt-admin-pragma-commit-cow sdb tx))))))
                (let-view ([sdb (shared-deref ssh)]) (rt-engine-tx-free! sdb ptx stripe))))
          (let-view ([sdb (shared-deref ssh)]) (rt-commit-exec-unlock! sdb))))
    (when (!= opt-rc RT_SQLITE_OK)
      (var [msg : Bytes (bytes-lit "failed to optimize FTS index ")])
      (with-view ([parg st -> pragma-arg]) (rt-admin-append-cstr! msg parg))
      (rt-admin-set-db-err-bytes! dbh opt-rc msg)
      (return opt-rc))
    (sql-columns-init! cols 1)
    (let ([cnm (bytes-lit "wand_blocks")])
      (with-view #:mut ([vs cols -> values])
        (let-view #:mut ([(cs cn) (boxed-slice-mut-view vs)])
          (let-view ([(ns nn) (bytes-slice cnm)])
            (ignore (sql-column-name! cs cn 0 ns nn #t))))))
    (let ([row (sql-result-row-new 1)])
      (with-view #:mut ([vs row -> values])
        (let-view #:mut ([(ds dn) (boxed-slice-mut-view vs)])
          (when (> dn 0)
            (let-view #:mut ([d0 (slice-at ds 0)])
              (mut-set! d0 (rt-int-cell nblks))))))
      (set-field! row rowid 0)
      (set-field! row has-rowid #f)
      (sql-results-push! rows row))
    RT_SQLITE_OK))

(define-fn (rt-pragma-special-vec-compact! [dbh : u64] [st : (Ref SqlStatement)]
                                           [ssh : (Ref (Shared RtSharedDb))] [in-tx : bool]) -> i32
  (let ([vmask (bitor (shl (trunc u32 1) (zext u32 IDX_KIND_VEC_FLAT))
                      (shl (trunc u32 1) (zext u32 IDX_KIND_VEC_IVF)))])
    (unless in-tx
      (let-view ([sdb (shared-deref ssh)]) (rt-commit-exec-lock! sdb)))
    (let ([cur-cat
           (if in-tx
               (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
                 (if (> xn 0)
                     (let-view #:mut ([db (slice-at xs 0)]) (rt-db-get-catalog! db))
                     (share (rt-catalog-new-empty))))
               (let-view ([sdb (shared-deref ssh)])
                 (with-view ([dmu sdb -> ddl-state])
                   (let-view ([ds (mutex-lock-view dmu)])
                     (shared-clone (field ds current-cat))))))])
      (var [im-slot : i32 -1])
      (var [im-name : Bytes (bytes-empty)])
      (var [im-tname : Bytes (bytes-empty)])
      (var [im-sql : Bytes (bytes-empty)])
      (with-view ([parg st -> pragma-arg])
        (unless (cstring-null? parg)
          (let-view ([cat (shared-deref cur-cat)] [(ps pn) (cstring-view parg)])
            (with-view ([ixs cat -> indexes])
              (set! im-slot (sql-pragma-find-index-slot ixs ps pn vmask #f))
              (when (>= im-slot 0)
                (with-view ([es ixs -> entries])
                  (let-view ([(ev en) (vec-slice es)])
                    (let ([u (zext u64 im-slot)])
                      (when (< u en)
                        (let-view ([ish (slice-at ev u)] [im (shared-deref ish)])
                          (with-view ([nm im -> name] [tn im -> tbl-name] [sq im -> sql])
                            (set! im-name (bytes-clone nm))
                            (set! im-tname (bytes-clone tn))
                            (set! im-sql (bytes-clone sq)))))))))))))
      (when (< im-slot 0)
        (unless in-tx (let-view ([sdb (shared-deref ssh)]) (rt-commit-exec-unlock! sdb)))
        (var [msg : Bytes (bytes-lit "no such vector index: ")])
        (with-view ([parg st -> pragma-arg]) (rt-admin-append-cstr! msg parg))
        (rt-admin-set-db-err-bytes! dbh RT_SQLITE_ERROR msg)
        (return RT_SQLITE_ERROR))
      (let ([tmo (let-view ([cat (shared-deref cur-cat)] [(ts tn) (bytes-slice im-tname)])
                   (let ([tk (min (rt-admin-bytes-cstr-len im-tname) tn)])
                     (let-view ([tsub (sub-slice ts 0 tk)])
                       (rt-catalog-find-table cat tsub tk))))])
        (match tmo
          [(TmNone)
           (unless in-tx (let-view ([sdb (shared-deref ssh)]) (rt-commit-exec-unlock! sdb)))
           (var [msg : Bytes (bytes-lit "no such table: ")])
           (rt-admin-append-bytes-cstr! msg im-tname)
           (rt-admin-set-db-err-bytes! dbh RT_SQLITE_ERROR msg)
           RT_SQLITE_ERROR]
          [(TmSome tsh)
           (var [ebuf : (Array u8 128) (array-repeat (trunc u8 0) 128)])
           (var [nim-box : (OptionalBox SqlIndex)
                  (let ([sl (rt-admin-bytes-cstr-len im-sql)])
                    (let-view ([(ss sn) (bytes-slice im-sql)])
                      (let ([tk (min sl sn)])
                        (let-view ([sub (sub-slice ss 0 tk)])
                          (let-view #:mut ([eb (array-slice ebuf)])
                            (rt-parse-index-schema sub tk eb 128))))))])
           (var [bind-ok : bool #f])
           (unless (box-empty? nim-box)
             (let-view ([tm (shared-deref tsh)] [(ns nn) (optional-box-mut-view nim-box)])
               (when (> nn 0)
                 (let-view #:mut ([nim (slice-at ns 0)] [eb (array-slice ebuf)])
                   (with-view ([t tm -> owner])
                     (set! bind-ok (sql-index-bind! nim t eb 128)))))))
           (when (not bind-ok)
             (unless in-tx (let-view ([sdb (shared-deref ssh)]) (rt-commit-exec-unlock! sdb)))
             (var [msg : Bytes (bytes-lit "failed to parse vector index ")])
             (rt-admin-append-bytes-cstr! msg im-name)
             (rt-admin-set-db-err-bytes! dbh RT_SQLITE_ERROR msg)
             (return RT_SQLITE_ERROR))
           (var [new-cat : RtCatalogSnap (let-view ([cat (shared-deref cur-cat)]) (rt-catalog-clone cat 0))])
           (var [pop-rc : i32 RT_SQLITE_OK])
           (let ([emp-cl (sql-collations)]
                 [int-p (rt-conn-interrupt-ptr dbh)])
             (let-view ([sdb (shared-deref ssh)] [cat (shared-deref cur-cat)] [tm (shared-deref tsh)]
                        [colls (rt-opt-colls-view dbh emp-cl)]
                        [(ns nn) (optional-box-mut-view nim-box)])
               (when (> nn 0)
                 (let-view #:mut ([nim (slice-at ns 0)])
                   (with-view ([eng sdb -> engine] [t tm -> owner] [oixs cat -> indexes])
                     (with-view ([oes oixs -> entries])
                       (let-view ([(ov on) (vec-slice oes)])
                         (let ([su (zext u64 im-slot)])
                           (when (< su on)
                             (let-view ([osh (slice-at ov su)] [oim (shared-deref osh)])
                               (if in-tx
                                   (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
                                     (when (> xn 0)
                                       (let-view #:mut ([db (slice-at xs 0)])
                                         (with-view #:mut ([tb db -> tx])
                                           (let-view ([(ts tn) (optional-box-mut-view tb)])
                                             (when (> tn 0)
                                               (let-view #:mut ([tx (slice-at ts 0)])
                                                 (let ([sddl (tx-ddl-savepoint tx)]
                                                       [sdw (tx-write-count tx)]
                                                       [siw (tx-idx-write-count tx)]
                                                       [stw (tx-trunc-count tx)])
                                                   (with-view #:mut ([nixs new-cat -> indexes])
                                                     (ignore (sql-ddl-drop-index! tx nixs oim)))
                                                   (set! pop-rc
                                                     (handle
                                                       (rt-stage-populated-index! eng tx (zext u32 (field tm table-id)) t nim colls)
                                                       [(WriteInterrupted) (time-slice-interrupted? int-p)]
                                                       [(SqlCollate a ao an b bo bn cl) (rt-custom-collate-bytes a ao an b bo bn cl)]))
                                                   (when (!= pop-rc RT_SQLITE_OK)
                                                     (tx-rollback-to-with-trunc! tx sdw siw stw)
                                                     (tx-ddl-rollback-to! eng tx sddl))))))))))
                                   (begin
                                     (var [stripe : u8 0])
                                     (var [ptx : (OptionalBox TxState) (rt-engine-tx-begin! sdb #f stripe)])
                                     (if (box-empty? ptx)
                                         (begin
                                           (var [emsg : Bytes (bytes-empty)])
                                           (set! pop-rc (rt-take-tx-begin-err emsg)))
                                         (begin
                                           (let-view ([(ts tn) (optional-box-mut-view ptx)])
                                             (when (> tn 0)
                                               (let-view #:mut ([tx (slice-at ts 0)])
                                                 (with-view #:mut ([nixs new-cat -> indexes])
                                                   (ignore (sql-ddl-drop-index! tx nixs oim)))
                                                 (set! pop-rc
                                                   (handle
                                                     (rt-stage-populated-index! eng tx (zext u32 (field tm table-id)) t nim colls)
                                                     [(WriteInterrupted) (time-slice-interrupted? int-p)]
                                                     [(SqlCollate a ao an b bo bn cl) (rt-custom-collate-bytes a ao an b bo bn cl)]))
                                                 (when (= pop-rc RT_SQLITE_OK)
                                                   (set! pop-rc (rt-admin-pragma-commit-cow sdb tx))))))
                                           (rt-engine-tx-free! sdb ptx stripe)))))))))))))))
           (when (!= pop-rc RT_SQLITE_OK)
             (unless in-tx (let-view ([sdb (shared-deref ssh)]) (rt-commit-exec-unlock! sdb)))
             (var [msg : Bytes (bytes-lit "failed to compact vector index ")])
             (rt-admin-append-bytes-cstr! msg im-name)
             (rt-admin-set-db-err-bytes! dbh pop-rc msg)
             (return pop-rc))
           ;; Swap owned `SqlIndex` out of `nim-box` and install into `new-cat.indexes`
           (var [nim-val : SqlIndex (sql-index-empty)])
           (let-view ([(ns nn) (optional-box-mut-view nim-box)])
             (when (> nn 0) (let-view #:mut ([v (slice-at ns 0)]) (swap! nim-val v))))
           (with-view #:mut ([nixs new-cat -> indexes])
             (sql-index-put! nixs nim-val))
           (let ([cat-sh (share new-cat)])
             (if in-tx
                 (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
                   (when (> xn 0)
                     (let-view #:mut ([db (slice-at xs 0)])
                       (rt-db-set-tx-cat! db (CatSome cat-sh)))))
                 (let-view ([sdb (shared-deref ssh)])
                   (rt-sdb-publish-catalog! sdb cat-sh)
                   (rt-commit-exec-unlock! sdb))))
           RT_SQLITE_OK])))))

(define-fn (rt-redact-db-uri-path [s : (Ref (Slice u8 n))] [n : u64]) -> Bytes
  (let ([is-file-uri (and (>= n 5)
                          (let-view ([pfx (sub-slice s 0 5)])
                            (slice-match-ci pfx 5 ["file:" #t] [else #f])))]
        [scheme-end : u64
          (cond
            [(and (>= n 5) (let-view ([p (sub-slice s 0 5)]) (slice-match-ci p 5 ["s3://" #t] [else #f]))) 5]
            [(and (>= n 5) (let-view ([p (sub-slice s 0 5)]) (slice-match-ci p 5 ["gs://" #t] [else #f]))) 5]
            [(and (>= n 6) (let-view ([p (sub-slice s 0 6)]) (slice-match-ci p 6 ["mem://" #t] [else #f]))) 6]
            [(and (>= n 7) (let-view ([p (sub-slice s 0 7)]) (slice-match-ci p 7 ["http://" #t] [else #f]))) 7]
            [(and (>= n 8) (let-view ([p (sub-slice s 0 8)]) (slice-match-ci p 8 ["https://" #t] [else #f]))) 8]
            [else 0])])
    (when (and (not is-file-uri) (= scheme-end 0))
      (return (bytes-from-slice s n)))
    ;; Strip query string (`?...`) which may carry credentials/tokens.
    (let ([end0 : u64 (loop ([i : u64 0]) #:invariant (<= i n)
                        (cond
                          [(>= i n) n]
                          [(= (slice-ref s i) 63) i]
                          [else (recur (+! i 1))]))])
      (let ([end (min end0 n)])
        (when (or (= scheme-end 0) (< end scheme-end))
          (return (let-view ([sub (sub-slice s 0 end)]) (bytes-from-slice sub end))))
        ;; Strip URL userinfo (`scheme://user:pass@host/...` -> `scheme://host/...`).
        (let ([auth-end0 : u64 (loop ([i : u64 scheme-end]) #:invariant (<= i end)
                                 (cond
                                   [(>= i end) end]
                                   [(= (slice-ref s i) 47) i]
                                   [else (recur (+! i 1))]))])
          (let ([auth-end (max scheme-end (min auth-end0 end))])
            (var [at-pos : i64 -1])
            (loop ([i : u64 scheme-end]) #:invariant (<= i auth-end)
              (when (< i auth-end)
                (when (= (slice-ref s i) 64) (set! at-pos (zext i64 i)))
                (recur (+! i 1))))
            (if (< at-pos 0)
                (let-view ([sub (sub-slice s 0 end)]) (bytes-from-slice sub end))
                (let* ([after (+ (zext u64 at-pos) 1)]
                       [tail-len (if (<= after end) (- end after) 0)]
                       [out (bytes-with-cap (+ scheme-end tail-len))])
                  (when (<= scheme-end n)
                    (let-view ([sp (sub-slice s 0 scheme-end)])
                      (bytes-append-slice! out sp scheme-end)))
                  (when (and (> tail-len 0) (<= after end) (<= end n))
                    (let-view ([tp (sub-slice s after tail-len)])
                      (bytes-append-slice! out tp tail-len)))
                  out))))))))

(define-fn (rt-exec-pragma! [dbh : u64] [st : (Ref SqlStatement)] [out : (Mut RtResultSet)]) -> i32
  (rt-result-set-clear! out)
  (when (or (= dbh 0) (with-view ([pn st -> pragma-name]) (cstring-null? pn)))
    (return RT_SQLITE_OK))
  (var [main-sdb : OptSharedDb (SdbNone)])
  (var [tgt-sdb : OptSharedDb (SdbNone)])
  (var [is-ro : bool #f])
  (let ([eb (bytes-empty)])
    (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
      (when (> xn 0)
        (let-view ([db (slice-at xs 0)])
          (set! main-sdb (rt-db-active-sdb db))
          (with-view ([sc st -> schema-name])
            (let ([has-sc (not (cstring-null? sc))])
              (let-view ([(ss sn) (rt-opt-cstr-view has-sc sc eb)])
                (set! tgt-sdb (rt-db-resolve-schema-sdb db has-sc ss sn)))))
          (set! is-ro (or (!= (bitand (field db open-flags) RT_SQLITE_OPEN_READONLY) 0)
                          (match (rt-opt-sdb-clone main-sdb)
                            [(SdbSome sh) (let-view ([s (shared-deref sh)]) (field s is-readonly))]
                            [(SdbNone) #f])))))))
  (match main-sdb
    [(SdbNone) RT_SQLITE_OK]
    [(SdbSome msh)
     (let* ([has-tgt (rt-admin-sdb-some? tgt-sdb)]
            [tsh (match tgt-sdb [(SdbSome sh) sh] [(SdbNone) (shared-clone msh)])]
            [eb (bytes-empty)])
       (var [cols : SqlResultColumns (rt-empty-cols)])
       (var [rows : SqlResultRows (rt-empty-rows)])
       (let ([rc
              (let-view ([msdb (shared-deref msh)] [tsdb (shared-deref tsh)])
                (with-view ([meng msdb -> engine] [teng tsdb -> engine]
                            [pname st -> pragma-name] [parg st -> pragma-arg] [sname st -> schema-name])
                  (let ([has-arg (and (not (cstring-null? parg))
                                      (let-view ([(s n) (cstring-view parg)]) (> n 0)))]
                        [has-sc (not (cstring-null? sname))])
                    (let-view ([(pns pnn) (cstring-view pname)]
                               [(pas pan) (rt-opt-cstr-view has-arg parg eb)]
                               [(scs scn) (rt-opt-cstr-view has-sc sname eb)])
                      (handle
                        (sql-pragma-exec-all!
                          pns pnn pas pan has-arg scs scn
                          #t meng (field msdb is-cow) is-ro
                          teng has-tgt (and has-tgt (field tsdb is-cow))
                          cols rows)
                        [(PragmaSetErr code msg n) (rt-admin-set-db-err-slice! dbh code msg n)]
                        [(PragmaDbIntOp op is-set val oa ob)
                         (cond
                           [(= op 1)
                            (if is-set
                                (rt-sqlite3-busy-timeout! dbh (trunc i32 val))
                                (begin
                                  (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
                                    (when (> xn 0)
                                      (let-view ([db (slice-at xs 0)]) (mut-set! oa (sext i64 (field db busy-timeout-ms))))))
                                  RT_SQLITE_OK))]
                           [(= op 2)
                            (let ([main-opt (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
                                              (if (> xn 0)
                                                  (let-view ([db (slice-at xs 0)]) (rt-db-main-sdb db))
                                                  (SdbNone)))])
                              (match main-opt
                                [(SdbNone) (unless is-set (mut-set! oa 0))]
                                [(SdbSome sh)
                                 (let-view ([s (shared-deref sh)])
                                   (with-view ([uv s -> user-version])
                                     (if is-set
                                         (atomic-store! uv (zext u64 (trunc u32 val)) #:order release)
                                         (mut-set! oa (sext i64 (trunc i32 (atomic-load uv #:order acquire)))))))])
                              RT_SQLITE_OK)]
                           [(or (= op 3) (= op 4))
                            (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
                              (when (> xn 0)
                                (let-view #:mut ([db (slice-at xs 0)])
                                  (if (= op 3)
                                      (if is-set
                                          (set-field! db foreign-keys-enabled (!= val 0))
                                          (mut-set! oa (if (field db foreign-keys-enabled) 1 0)))
                                      (if is-set
                                          (set-field! db defer-foreign-keys (!= val 0))
                                          (mut-set! oa (if (field db defer-foreign-keys) 1 0)))))))
                            RT_SQLITE_OK]
                           [(= op 5)
                            (var [frames : u64 0])
                            (let ([crc (rt-sdb-checkpoint! msdb frames)])
                              (mut-set! oa (trunc i64 frames))
                              crc)]
                           [(not has-tgt) -2]
                           [(= op 6)
                            (var [upd : i32 0])
                            (let ([src (rt-sdb-sync-object-remote! tsdb upd)])
                              (mut-set! oa (sext i64 upd))
                              (mut-set! ob (trunc i64 (db-engine-commit-seq teng)))
                              src)]
                           [(= op 7)
                            (if is-set
                                (let ([cur-st (with-view ([ms tsdb -> obj-max-stale-ms]) (atomic-load ms #:order acquire))])
                                  (rt-sdb-set-sync-policy! tsh (trunc u32 val) (trunc u32 cur-st)))
                                (begin
                                  (mut-set! oa (trunc i64 (with-view ([sm tsdb -> obj-sync-ms]) (atomic-load sm #:order acquire))))
                                  RT_SQLITE_OK))]
                           [(= op 8)
                            (if is-set
                                (let ([cur-sm (with-view ([sm tsdb -> obj-sync-ms]) (atomic-load sm #:order acquire))])
                                  (rt-sdb-set-sync-policy! tsh (trunc u32 cur-sm) (trunc u32 val)))
                                (let ([cur-st (with-view ([ms tsdb -> obj-max-stale-ms]) (atomic-load ms #:order acquire))])
                                  (mut-set! oa (if (= cur-st RT_DB_SYNC_STALE_DISABLED) -1 (trunc i64 cur-st)))
                                  RT_SQLITE_OK))]
                           [else RT_SQLITE_OK])]
                        [(PragmaDbList idx out-seq out-name out-file)
                         (bytes-clear! out-name)
                         (bytes-clear! out-file)
                         (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
                           (if (= xn 0)
                               #f
                               (let-view ([db (slice-at xs 0)])
                                 (cond
                                   [(= idx 0)
                                    (mut-set! out-seq 0)
                                    (with-view ([mn db -> main-db-name])
                                      (if (cstring-null? mn)
                                          (mut-set! out-name (bytes-lit "main"))
                                          (let-view ([(s n) (cstring-view mn)]) (mut-set! out-name (bytes-from-slice s n)))))
                                    (match (rt-db-main-sdb db)
                                      [(SdbSome sh)
                                       (let-view ([s (shared-deref sh)])
                                         (with-view ([cp s -> canon-path])
                                           (unless (cstring-null? cp)
                                             (let-view ([(s2 n2) (cstring-view cp)]) (mut-set! out-file (rt-redact-db-uri-path s2 n2))))))]
                                      [(SdbNone) (void)])
                                    #t]
                                   [else
                                    (let ([has-tmp (with-view ([tb db -> temp-db]) (not (box-empty? tb)))])
                                      (if (and has-tmp (= idx 1))
                                          (begin
                                            (mut-set! out-seq 1)
                                            (mut-set! out-name (bytes-lit "temp"))
                                            #t)
                                          (let ([adj (if has-tmp (- idx 2) (- idx 1))]
                                                [natt (with-view ([att db -> attached]) (vec-len att))])
                                            (if (or (< adj 0) (>= (zext u64 adj) natt))
                                                #f
                                                (begin
                                                  (mut-set! out-seq (sext i64 (+ adj 2)))
                                                  (with-view ([att db -> attached])
                                                    (let-view ([(as an) (vec-slice att)])
                                                      (let ([au (zext u64 adj)])
                                                        (when (< au an)
                                                          (let-view ([adb (slice-at as au)])
                                                            (with-view ([al adb -> alias])
                                                              (unless (cstring-null? al)
                                                                (let-view ([(s n) (cstring-view al)]) (mut-set! out-name (bytes-from-slice s n)))))
                                                            (let-view ([asdb (shared-deref (field adb sdb))])
                                                              (with-view ([cp asdb -> canon-path])
                                                                (unless (cstring-null? cp)
                                                                  (let-view ([(s n) (cstring-view cp)]) (mut-set! out-file (rt-redact-db-uri-path s n)))))))))))
                                                  #t)))))]))))]
                        [(PragmaTableInfo is-xinfo orows)
                         (if (not has-arg)
                             RT_SQLITE_OK
                             (let ([res (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
                                          (if (> xn 0)
                                              (let-view #:mut ([db (slice-at xs 0)])
                                                (rt-db-resolve-table-or-view! db has-sc scs scn pas pan))
                                              (rt-resolved-none 0)))])
                               (cond
                                 [(= (field res kind) 1)
                                  (with-view ([tmo res -> tm])
                                    (match tmo
                                      [(TmSome tsh)
                                       (let-view ([tm (shared-deref tsh)])
                                         (with-view ([t tm -> owner])
                                           (sql-pragma-emit-table-info! t is-xinfo orows)))]
                                      [(TmNone) (void)]))
                                  RT_SQLITE_OK]
                                 [(= (field res kind) 2)
                                  (let ([vslot (field res view-slot)]
                                        [v-is-temp (field res is-temp)]
                                        [v-att-idx (field res att-idx)])
                                    (with-view ([vsdb res -> sdb] [vcat res -> cat])
                                      (match vcat
                                        [(CatNone) RT_SQLITE_OK]
                                        [(CatSome vcsh)
                                         (let ([has-tx (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
                                                         (and (> xn 0)
                                                              (let-view ([db (slice-at xs 0)])
                                                                (with-view ([t db -> tx]) (not (box-empty? t))))))]
                                               [mcat (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
                                                       (if (> xn 0)
                                                           (let-view #:mut ([db (slice-at xs 0)]) (CatSome (rt-db-get-catalog! db)))
                                                           (CatNone)))]
                                               [emp-p (share (vec-new #:types (SqlResultCell)))]
                                               [null-cs (cstring-null)])
                                           (var [env : RtExecEnv
                                                  (rt-exec-env-new dbh (SdbSome (shared-clone msh)) mcat
                                                                   (if has-tx RT_TX_SRC_MAIN RT_TX_SRC_NONE) emp-p)])
                                           (set-field! env exec-id (rt-alloc-scope-id))
                                           (var [vrs : RtResultSet (rt-result-set-empty)])
                                           (var [vrc : i32 RT_SQLITE_OK])
                                           (let-view ([vc (shared-deref vcsh)])
                                             (with-view ([vs vc -> views])
                                               (with-view ([es vs -> entries])
                                                 (let-view ([(ev en) (vec-slice es)])
                                                   (when (and (>= vslot 0) (< (zext u64 vslot) en))
                                                     (let-view ([vsh (slice-at ev (zext u64 vslot))] [vm (shared-deref vsh)])
                                                       (set! vrc
                                                         (handle
                                                           (rt-exec-view-source! env vm v-is-temp v-att-idx vsdb vcat null-cs #t vrs)
                                                           [(RtExecSubq sub-env subq esl sub-out)
                                                            (let ([saved-esl (field sub-env early-stop-limit)])
                                                              (set-field! sub-env early-stop-limit esl)
                                                              (var [no-pipe : (OptionalBox SqlPipeline) (box-empty #:types (SqlPipeline))])
                                                              (let ([src (rt-exec-select-stmt-with-cache! sub-env subq no-pipe sub-out)])
                                                                (set-field! sub-env early-stop-limit saved-esl)
                                                                src))]))))))))
                                           (if (!= vrc RT_SQLITE_OK)
                                               (begin
                                                 (with-view ([em env -> errmsg])
                                                   (if (> (bytes-len em) 0)
                                                       (rt-admin-set-db-err-bytes! dbh vrc em)
                                                       (rt-admin-set-db-err-bytes! dbh vrc (bytes-lit "view introspection failed"))))
                                                 vrc)
                                               (begin
                                                 (with-view ([vcs vrs -> cols])
                                                   (sql-pragma-emit-view-info! vcs is-xinfo orows))
                                                 RT_SQLITE_OK)))])))]
                                 [else RT_SQLITE_OK])))]
                        [(PragmaIndexList orows)
                         (when has-arg
                           (let ([res (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
                                        (if (> xn 0)
                                            (let-view #:mut ([db (slice-at xs 0)])
                                              (rt-db-resolve-table! db has-sc scs scn pas pan))
                                            (rt-resolved-none 0)))])
                             (when (> (field res kind) 0)
                               (with-view ([tmo res -> tm] [tcat res -> cat])
                                 (match tmo
                                   [(TmSome tsh)
                                    (match tcat
                                      [(CatSome tcsh)
                                       (let-view ([tm (shared-deref tsh)] [tc (shared-deref tcsh)])
                                         (with-view ([t tm -> owner] [ixs tc -> indexes])
                                           (sql-pragma-emit-index-list! t ixs orows)))]
                                      [(CatNone) (void)])]
                                   [(TmNone) (void)])))))]
                        [(PragmaFkList orows)
                         (when has-arg
                           (let ([res (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
                                        (if (> xn 0)
                                            (let-view #:mut ([db (slice-at xs 0)])
                                              (rt-db-resolve-table! db has-sc scs scn pas pan))
                                            (rt-resolved-none 0)))])
                             (when (> (field res kind) 0)
                               (with-view ([tmo res -> tm] [tcat res -> cat])
                                 (match tmo
                                   [(TmSome tsh)
                                    (let-view ([tm (shared-deref tsh)])
                                      (with-view ([t tm -> owner])
                                        (let ([nfks (with-view ([fks t -> fks]) (vec-len fks))]
                                              [emp-t (rt-empty-sql-table)])
                                          (var [ridx : i32 0])
                                          (for-index ([fi nfks])
                                            (let ([ptm-opt
                                                   (with-view ([fks t -> fks])
                                                     (let-view ([(fs fn) (vec-slice fks)])
                                                       (if (< fi fn)
                                                           (let-view ([fk (slice-at fs fi)])
                                                             (with-view ([ptbl fk -> parent-table])
                                                               (let ([pl (rt-admin-bytes-cstr-len ptbl)])
                                                                 (let-view ([(ps pn) (bytes-slice ptbl)])
                                                                   (let ([tk (min pl pn)])
                                                                     (let-view ([sub (sub-slice ps 0 tk)])
                                                                       (match tcat
                                                                         [(CatSome tcsh)
                                                                          (let-view ([tc (shared-deref tcsh)])
                                                                            (rt-catalog-find-table tc sub tk))]
                                                                         [(CatNone) (TmNone)])))))))
                                                           (TmNone))))])
                                              (match ptm-opt
                                                [(TmSome psh)
                                                 (let-view ([ptm (shared-deref psh)])
                                                   (with-view ([pt ptm -> owner])
                                                     (sql-pragma-emit-fk-one! t (trunc i32 fi) pt #t ridx orows)))]
                                                [(TmNone)
                                                 (sql-pragma-emit-fk-one! t (trunc i32 fi) emp-t #f ridx orows)]))))))]
                                   [(TmNone) (void)])))))]
                        [(PragmaSearchInfo is-vec ocols orows)
                         (let ([res (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
                                      (if (> xn 0)
                                          (let-view #:mut ([db (slice-at xs 0)])
                                            (let ([eff-sc (and has-sc (> scn 0))])
                                              (rt-db-resolve-schema-target! db eff-sc scs scn #f #f)))
                                          (rt-resolved-none 0)))])
                           (if (<= (field res kind) 0)
                               (sql-pragma-set-cols! (if is-vec PRAGMA_SHAPE_VEC_INFO PRAGMA_SHAPE_FTS_INFO) ocols)
                               (let ([ss-cat
                                      (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
                                        (if (= xn 0)
                                            (CatNone)
                                            (let-view #:mut ([db (slice-at xs 0)])
                                              (cond
                                                [(field res is-temp)
                                                 (with-view #:mut ([tb db -> temp-db])
                                                   (let-view ([(ts tn) (optional-box-mut-view tb)])
                                                     (if (> tn 0)
                                                         (let-view #:mut ([tdb (slice-at ts 0)]) (CatSome (rt-adb-get-catalog! tdb)))
                                                         (CatNone))))]
                                                [(>= (field res att-idx) 0)
                                                 (let ([au (zext u64 (field res att-idx))])
                                                   (with-view #:mut ([att db -> attached])
                                                     (let-view ([(as an) (vec-mut-slice att)])
                                                       (if (< au an)
                                                           (let-view #:mut ([adb (slice-at as au)]) (CatSome (rt-adb-get-catalog! adb)))
                                                           (CatNone)))))]
                                                [else (CatSome (rt-db-get-catalog! db))]))))])
                                 (match ss-cat
                                   [(CatNone)
                                    (sql-pragma-set-cols! (if is-vec PRAGMA_SHAPE_VEC_INFO PRAGMA_SHAPE_FTS_INFO) ocols)]
                                   [(CatSome scsh)
                                    (with-view ([rsdb res -> sdb])
                                      (match rsdb
                                        [(SdbNone)
                                         (sql-pragma-set-cols! (if is-vec PRAGMA_SHAPE_VEC_INFO PRAGMA_SHAPE_FTS_INFO) ocols)]
                                        [(SdbSome rsh)
                                         (let ([same-sdb (= (let-view ([r (shared-deref rsh)]) (rt-ref-id r))
                                                            (rt-ref-id msdb))]
                                               [has-tx (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
                                                         (and (> xn 0)
                                                              (let-view ([db (slice-at xs 0)])
                                                                (with-view ([t db -> tx]) (not (box-empty? t))))))])
                                           (let-view ([sc (shared-deref scsh)] [rs (shared-deref rsh)])
                                             (with-view ([ixs sc -> indexes] [reng rs -> engine])
                                               (if (and same-sdb has-tx)
                                                   (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
                                                     (when (> xn 0)
                                                       (let-view #:mut ([db (slice-at xs 0)])
                                                         (with-view #:mut ([t db -> tx])
                                                           (let-view ([(txs txn) (optional-box-mut-view t)])
                                                             (when (> txn 0)
                                                               (let-view #:mut ([tx (slice-at txs 0)])
                                                                 (sql-pragma-exec-search-info-tx! is-vec ixs pas pan tx ocols orows))))))))
                                                   (sql-pragma-exec-search-info-eng! is-vec ixs pas pan reng ocols orows)))))]))]))))]
                        [(PragmaSpecial kind ocols orows)
                         (cond
                           [(or (= kind 1) (= kind 2))
                            (var [tmp : RtResultSet (rt-result-set-empty)])
                            (let ([irc (rt-exec-integrity-check! dbh st (= kind 1) tmp)])
                              (when (= irc RT_SQLITE_OK)
                                (mut-set! ocols (replace-field! tmp cols (rt-empty-cols)))
                                (mut-set! orows (replace-field! tmp rows (rt-empty-rows))))
                              irc)]
                           [(not has-arg)
                            (var [msg : Bytes (bytes-lit "PRAGMA ")])
                            (rt-admin-append-cstr! msg pname)
                            (let ([sf (bytes-lit " requires an index name")])
                              (let-view ([(s n) (bytes-slice sf)]) (bytes-append-slice! msg s n)))
                            (rt-admin-set-db-err-bytes! dbh RT_SQLITE_ERROR msg)
                            RT_SQLITE_ERROR]
                           [(not has-tgt)
                            (rt-admin-set-db-err-bytes! dbh RT_SQLITE_ERROR (bytes-lit "unknown schema"))
                            RT_SQLITE_ERROR]
                           [else
                            (let ([in-tx (and (= (rt-ref-id tsdb) (rt-ref-id msdb))
                                              (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
                                                (and (> xn 0)
                                                     (let-view ([db (slice-at xs 0)])
                                                       (with-view ([t db -> tx]) (not (box-empty? t)))))))])
                              (if (= kind 3)
                                  (rt-pragma-special-fts-opt! dbh st tsh in-tx ocols orows)
                                  (rt-pragma-special-vec-compact! dbh st tsh in-tx)))])])))))])
         (if (= rc RT_SQLITE_OK)
             (begin
               (set-field! out cols cols)
               (set-field! out rows rows)
               RT_SQLITE_OK)
             (begin
               (rt-result-set-clear! out)
               rc))))]))

;; ============================================================================
;; 3. SQL Branching, Snapshots & 3-Way `MERGE BRANCH` (`rt-exec-branch-stmt!`)
;; ============================================================================

;; Propagates `BrExecSql` upward so `rt-stmt.rkt` handles recursive SQL execution
;; without creating a module cycle.
(define-fn (rt-exec-branch-stmt! [dbh : u64] [st : (Ref SqlStatement)]
                                 [out : (Mut RtResultSet)]) -> i32
  #:effects (BrExecSql)
  (rt-result-set-clear! out)
  (when (= dbh 0) (return RT_SQLITE_MISUSE))
  (var [sdb-opt : OptSharedDb (SdbNone)])
  (var [db-ro-flag : bool #f])
  (var [has-tx : bool #f])
  (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
    (when (> xn 0)
      (let-view ([db (slice-at xs 0)])
        (set! sdb-opt (rt-db-active-sdb db))
        (set! db-ro-flag (!= (bitand (field db open-flags) RT_SQLITE_OPEN_READONLY) 0))
        (set! has-tx (with-view ([t db -> tx]) (not (box-empty? t)))))))
  (match sdb-opt
    [(SdbNone) RT_SQLITE_MISUSE]
    [(SdbSome ssh)
     (var [cols : SqlResultColumns (rt-empty-cols)])
     (var [rows : SqlResultRows (rt-empty-rows)])
     (var [ebuf : (Array u8 512) (array-repeat (trunc u8 0) 512)])
     (let ([eb (bytes-empty)]
           [emp-cl (sql-collations)]
           [int-p (rt-conn-interrupt-ptr dbh)])
       (let ([rc
              (let-view ([sdb (shared-deref ssh)])
                (with-view ([eng sdb -> engine] [tn st -> table-name] [rn st -> rename-to])
                  (let ([is-ro (or (field sdb is-readonly)
                                   db-ro-flag
                                   (and (field sdb is-cow) (db-engine-cow-read-only? eng)))])
                    (let-view ([(ts tlen) (rt-opt-cstr-view (not (cstring-null? tn)) tn eb)]
                               [(rs rlen) (rt-opt-cstr-view (not (cstring-null? rn)) rn eb)])
                      (let-view #:mut ([em (array-slice ebuf)])
                        (handle
                          (br-exec-stmt!
                            eng is-ro has-tx (field st kind) ts tlen rs rlen
                            (field st if-not-exists) (field st if-exists)
                            (field st branch-src-is-snap) (field st branch-force)
                            (field st branch-expires-sec) (field st conflict)
                            cols rows em 512)
                          [(BrCommitLock lock?)
                           (if lock?
                               (begin
                                 (rt-commit-exec-lock! sdb)
                                 (when (field sdb is-object)
                                   (ignore (rt-sdb-flush-object-ex! sdb #t #t))
                                   (rt-sdb-obj-flush-lock! sdb)))
                               (begin
                                 (when (field sdb is-object)
                                   (rt-sdb-obj-flush-unlock! sdb))
                                 (rt-commit-exec-unlock! sdb)))]
                          [(BrReloadCatalog) (rt-sdb-force-reload-catalog! sdb)]
                          [(BrWallMs) (let ([t (rt-clock-millis)]) (if (> t 0) (zext u64 t) 0))]
                          [(BrGetDbErrmsg out-b)
                           (let-view ([(xs xn) (rt-handle-view #:types (RtConn) dbh)])
                             (when (> xn 0)
                               (let-view ([db (slice-at xs 0)])
                                 (with-view ([m db -> errmsg])
                                   (let-view ([(ms mn) (bytes-slice m)])
                                     (when (> mn 0) (bytes-append-slice! out-b ms mn)))))))]
                          [(BrApplyRowOp op out-existed err-s ecap)
                           (var [cat-opt : OptCatalogSnap (CatNone)])
                           (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
                             (when (> xn 0)
                               (let-view #:mut ([db (slice-at xs 0)])
                                 (set! cat-opt (CatSome (rt-db-get-catalog! db))))))
                           (match cat-opt
                             [(CatNone) -99]
                             [(CatSome csh)
                              (let ([tmo (let-view ([cat (shared-deref csh)])
                                           (with-view ([tnm op -> table-name])
                                             (let ([l (rt-admin-bytes-cstr-len tnm)])
                                               (let-view ([(s n) (bytes-slice tnm)])
                                                 (let ([tk (min l n)])
                                                   (let-view ([sub (sub-slice s 0 tk)])
                                                     (rt-catalog-find-table cat sub tk)))))))])
                                (match tmo
                                  [(TmNone) -99]
                                  [(TmSome tsh)
                                   (let ([active-cdbh (rt-active-coll-db-get)])
                                     (let-view ([cat (shared-deref csh)] [tm (shared-deref tsh)]
                                                [colls (rt-opt-colls-view active-cdbh emp-cl)]
                                                [(xs xn) (rt-handle-mut-view #:types (RtConn) dbh)])
                                       (if (= xn 0)
                                           RT_SQLITE_ERROR
                                           (let-view #:mut ([db (slice-at xs 0)])
                                             (with-view #:mut ([tb db -> tx])
                                               (let-view ([(txs txn) (optional-box-mut-view tb)])
                                                 (if (= txn 0)
                                                     RT_SQLITE_ERROR
                                                     (let-view #:mut ([tx (slice-at txs 0)])
                                                       (with-view ([t tm -> owner] [ixs cat -> indexes])
                                                         (handle
                                                           (br-apply-row-with-table!
                                                             eng op (zext u32 (field tm table-id)) t ixs
                                                             tx colls out-existed err-s ecap)
                                                           [(SqlCollate a ao an b bo bn cl) (rt-custom-collate-bytes a ao an b bo bn cl)]
                                                           [(WriteInterrupted) (time-slice-interrupted? int-p)]))))))))))]))])]))))))])
         (set-field! out cols cols)
         (set-field! out rows rows)
         (when (!= rc RT_SQLITE_OK)
           (let-view ([es (array-slice ebuf)])
             (let ([el (min (rt-admin-cstr-buf-len es 512) 512)])
               (when (> el 0)
                 (let-view ([sub (sub-slice es 0 el)])
                   (rt-admin-set-db-err-slice! dbh rc sub el))))))
         rc))]))

;; ============================================================================
;; 4. Online Backup (`RtBackupHandle`, `rt-sqlite3-backup-*`)
;; ============================================================================

;; 0-unsafe owned backup handle wrapping `SqlBackupSession` + pinned source snapshot.
(define-struct RtBackupHandle
  [session      : SqlBackupSession]
  [dest-db      : u64]
  [dest-sdb     : (Shared RtSharedDb)]
  [dest-is-temp : bool]
  [dest-att-idx : i32]
  [src-sdb      : (Shared RtSharedDb)]
  [src-tx       : (OptionalBox TxState)]
  [src-cat      : (Shared RtCatalogSnap)]
  [src-stripe   : u8]
  [src-user-ver : i32])

(define-fn (rt-bk-get-dest-cat! [db : (Mut RtConn)] [is-temp : bool] [att-idx : i32]) -> OptCatalogSnap
  (cond
    [is-temp
     (with-view #:mut ([tb db -> temp-db])
       (let-view ([(ts tn) (optional-box-mut-view tb)])
         (if (> tn 0)
             (let-view #:mut ([tdb (slice-at ts 0)]) (CatSome (rt-adb-get-catalog! tdb)))
             (CatNone))))]
    [(>= att-idx 0)
     (let ([au (zext u64 att-idx)])
       (with-view #:mut ([att db -> attached])
         (let-view ([(as an) (vec-mut-slice att)])
           (if (< au an)
               (let-view #:mut ([adb (slice-at as au)]) (CatSome (rt-adb-get-catalog! adb)))
               (CatNone)))))]
    [else (CatSome (rt-db-get-catalog! db))]))

(define-fn (rt-bk-handle-ddl! [dest-dbh : u64] [dest-sdb : (Ref (Shared RtSharedDb))]
                              [dest-is-temp : bool] [dest-att-idx : i32]
                              [sql : (Ref Bytes)] [is-seq : bool]) -> i32
  #:effects (RtMaterializeCursors)
  (when (= dest-dbh 0) (return RT_SQLITE_MISUSE))
  (when is-seq
    (let ([has-seq
           (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dest-dbh)])
             (and (> xn 0)
                  (let-view #:mut ([db (slice-at xs 0)])
                    (match (rt-bk-get-dest-cat! db dest-is-temp dest-att-idx)
                      [(CatNone) #f]
                      [(CatSome csh)
                       (let ([sq (bytes-lit "sqlite_sequence")])
                         (let-view ([c (shared-deref csh)] [(ss sn) (bytes-slice sq)])
                           (rt-opt-tm-some? (rt-catalog-find-table c ss sn))))]))))])
      (when has-seq (return RT_SQLITE_OK))))
  (var [ebuf : (Array u8 256) (array-repeat (trunc u8 0) 256)])
  (let ([st-box
         (let-view ([(ss sn) (bytes-slice sql)])
           (let-view #:mut ([eb (array-slice ebuf)])
             (rt-admin-parse-sql-stmt! dest-dbh ss sn eb 256)))])
    (let ([elen (min (let-view ([es (array-slice ebuf)]) (rt-admin-cstr-buf-len es 256)) 256)])
      (when (or (> elen 0) (box-empty? st-box))
        (if (> elen 0)
            (let-view ([es (array-slice ebuf)])
              (let-view ([sub (sub-slice es 0 elen)])
                (rt-admin-set-db-err-slice! dest-dbh RT_SQLITE_ERROR sub elen)))
            (rt-admin-set-db-err-bytes! dest-dbh RT_SQLITE_ERROR (bytes-lit "invalid backup DDL")))
        (return RT_SQLITE_ERROR)))
    (var [saved-fk : bool #f])
    (var [saved-tr : bool #t])
    (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dest-dbh)])
      (when (> xn 0)
        (let-view #:mut ([db (slice-at xs 0)])
          (set! saved-fk (field db foreign-keys-enabled))
          (set! saved-tr (field db triggers-enabled))
          (set-field! db foreign-keys-enabled #f)
          (set-field! db triggers-enabled #f))))
    (var [rc : i32 RT_SQLITE_ERROR])
    (let-view ([(ss sn) (optional-box-view st-box)])
      (when (> sn 0)
        (let-view ([st (slice-at ss 0)])
          (set! rc (rt-exec-ddl-on-sdb-staged! dest-dbh (shared-clone dest-sdb) dest-is-temp dest-att-idx st)))))
    (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dest-dbh)])
      (when (> xn 0)
        (let-view #:mut ([db (slice-at xs 0)])
          (set-field! db foreign-keys-enabled saved-fk)
          (set-field! db triggers-enabled saved-tr))))
    rc))

(define-fn (rt-bk-begin-dest! [dest-dbh : u64] [dest-is-temp : bool] [dest-att-idx : i32]
                              [plan : (Mut SqlBackup)] [err : (Mut Bytes)]) -> i32
  (when (= dest-dbh 0) (return RT_SQLITE_MISUSE))
  (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dest-dbh)])
    (when (= xn 0) (return RT_SQLITE_MISUSE))
    (let-view #:mut ([db (slice-at xs 0)])
      (when (with-view ([t db -> tx]) (not (box-empty? t)))
        (mut-set! err (bytes-lit "destination database has an active transaction"))
        (return RT_SQLITE_BUSY))
      (match (rt-db-main-sdb db)
        [(SdbNone) RT_SQLITE_ERROR]
        [(SdbSome msh)
         (var [stripe : u8 0])
         (var [pcat : OptCatalogSnap (CatNone)])
         (var [ntx : (OptionalBox TxState)
                (let-view ([msdb (shared-deref msh)])
                  (rt-begin-catalog-tx! db msdb #f -1 #f stripe pcat))])
         (when (box-empty? ntx)
           (var [emsg : Bytes (bytes-empty)])
           (let ([erc (rt-take-tx-begin-err emsg)])
             (mut-set! err emsg)
             (return erc)))
         (set-field! db tx ntx)
         (set-field! db tx-stripe stripe)
         (let ([arc (rt-db-begin-attached-txs! db #f)])
           (when (!= arc RT_SQLITE_OK)
             (var [rtx : (OptionalBox TxState) (replace-field! db tx (box-empty #:types (TxState)))])
             (let-view ([msdb (shared-deref msh)]) (rt-engine-tx-free! msdb rtx stripe))
             (rt-db-set-tx-cat! db (CatNone))
             (mut-set! err (rt-cstr-to-bytes (sql-lib-errstr arc)))
             (return arc)))
         (match (rt-bk-get-dest-cat! db dest-is-temp dest-att-idx)
           [(CatNone) (void)]
           [(CatSome dcsh)
            (let-view ([dcat (shared-deref dcsh)])
              (with-view ([vs dcat -> views] [ens dcat -> enums])
                (sql-backup-drop-views! plan vs)
                (let ([nt (rt-catalog-table-count dcat)])
                  (loop ([ti : i32 0])
                    (when (< ti nt)
                      (match (rt-catalog-table-at dcat ti)
                        [(TmNone) (void)]
                        [(TmSome tsh)
                         (let-view ([tm (shared-deref tsh)])
                           (with-view ([t tm -> owner])
                             (with-view ([tn t -> name])
                               (let ([nl (rt-admin-bytes-cstr-len tn)])
                                 (when (> nl 0)
                                   (let-view ([(ns nn) (bytes-slice tn)])
                                     (let ([tk (min nl nn)])
                                       (let-view ([sub (sub-slice ns 0 tk)])
                                         (sql-backup-drop! plan sub tk 0)))))))))])
                      (recur (+ ti 1)))))
                (sql-backup-drop-enums! plan ens)))])
         RT_SQLITE_OK]))))

(define-fn (rt-bk-copy-rows! [dest-dbh : u64] [dest-sdb : (Ref (Shared RtSharedDb))]
                             [dest-is-temp : bool] [dest-att-idx : i32]
                             [src-tx : (Mut (OptionalBox TxState))]
                             [src-cat : (Ref (Shared RtCatalogSnap))]
                             [plan : (Mut SqlBackup)] [budget : (Mut i32)]
                             [err : (Mut Bytes)]) -> i32
  (when (or (= dest-dbh 0) (box-empty? src-tx)) (return RT_SQLITE_MISUSE))
  ;; Ensure dest tx exists (may begin adb tx) and fetch dest catalog & tx-addr
  (var [dest-tx-addr : u64 0])
  (var [dest-cat-opt : OptCatalogSnap (CatNone)])
  (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dest-dbh)])
    (when (= xn 0) (return RT_SQLITE_MISUSE))
    (let-view #:mut ([db (slice-at xs 0)])
      (when (or dest-is-temp (>= dest-att-idx 0))
        (unless (rt-db-get-tx-for-adb! db dest-is-temp dest-att-idx)
          (var [emsg : Bytes (bytes-empty)])
          (let ([erc (rt-take-tx-begin-err emsg)])
            (mut-set! err emsg)
            (return erc))))
      (set! dest-cat-opt (rt-bk-get-dest-cat! db dest-is-temp dest-att-idx))
      (cond
        [dest-is-temp
         (with-view ([tb db -> temp-db])
           (let-view ([(ts tn) (optional-box-view tb)])
             (when (> tn 0)
               (let-view ([tdb (slice-at ts 0)])
                 (with-view ([t tdb -> tx])
                   (let-view ([(txs txn) (optional-box-view t)])
                     (when (> txn 0) (let-view ([tx (slice-at txs 0)]) (set! dest-tx-addr (rt-ref-id tx))))))))))]
        [(>= dest-att-idx 0)
         (let ([au (zext u64 dest-att-idx)])
           (with-view ([att db -> attached])
             (let-view ([(as an) (vec-slice att)])
               (when (< au an)
                 (let-view ([adb (slice-at as au)])
                   (with-view ([t adb -> tx])
                     (let-view ([(txs txn) (optional-box-view t)])
                       (when (> txn 0) (let-view ([tx (slice-at txs 0)]) (set! dest-tx-addr (rt-ref-id tx)))))))))))]
        [else
         (with-view ([t db -> tx])
           (let-view ([(txs txn) (optional-box-view t)])
             (when (> txn 0) (let-view ([tx (slice-at txs 0)]) (set! dest-tx-addr (rt-ref-id tx))))))])))
  (when (= dest-tx-addr 0)
    (mut-set! err (bytes-lit "missing destination transaction"))
    (return RT_SQLITE_ERROR))
  (match dest-cat-opt
    [(CatNone) RT_SQLITE_CORRUPT]
    [(CatSome dcsh)
     (ignore (sqlite_io_take_page_err))
     (let ([rc
            (let-view ([dsdb (shared-deref dest-sdb)]
                       [scat (shared-deref src-cat)]
                       [dcat (shared-deref dcsh)]
                       [(stxs stxn) (optional-box-mut-view src-tx)]
                       [(dtxs dtxn) (rt-handle-mut-view #:types (TxState) dest-tx-addr)])
              (if (or (= stxn 0) (= dtxn 0))
                  RT_SQLITE_ERROR
                  (let-view #:mut ([stx (slice-at stxs 0)] [dtx (slice-at dtxs 0)])
                    (with-view ([deng dsdb -> engine] [dixs dcat -> indexes])
                      (sql-backup-copy! plan stx deng dtx budget
                        (lambda ([tid : u32] [batch : (Mut SqlWriteBatch)])
                          (match (rt-catalog-table-at scat (trunc i32 tid))
                            [(TmNone) RT_SQLITE_CORRUPT]
                            [(TmSome stsh)
                             (let-view ([stm (shared-deref stsh)])
                               (with-view ([stbl stm -> owner])
                                 (with-view ([snm stbl -> name])
                                   (let ([nl (rt-admin-bytes-cstr-len snm)])
                                     (let-view ([(ns nn) (bytes-slice snm)])
                                       (let ([tk (min nl nn)])
                                         (let-view ([sub (sub-slice ns 0 tk)])
                                           (match (rt-catalog-find-table dcat sub tk)
                                             [(TmNone) RT_SQLITE_ERROR]
                                             [(TmSome dtsh)
                                              (let-view ([dtm (shared-deref dtsh)])
                                                (with-view ([dtbl dtm -> owner])
                                                  (if (sql-schema-bind-batch! batch (zext u32 (field dtm table-id)) dtbl dixs)
                                                      RT_SQLITE_OK
                                                      RT_SQLITE_CORRUPT)))]))))))))])))))))])
       (let ([perr (sqlite_io_take_page_err)])
         (if (!= perr 0)
             (begin
               (mut-set! err (rt-page-err-to-msg perr))
               (rt-page-err-to-rc perr))
             rc)))]))

(define-fn (rt-bk-commit-dest! [dest-dbh : u64] [dest-sdb : (Ref (Shared RtSharedDb))]
                               [dest-is-temp : bool] [dest-att-idx : i32]
                               [src-sdb : (Ref (Shared RtSharedDb))] [src-user-ver : i32]) -> i32
  #:effects (RtMaterializeCursors)
  (when (= dest-dbh 0) (return RT_SQLITE_MISUSE))
  (perform RtMaterializeCursors dest-dbh)
  (let-view ([dsdb (shared-deref dest-sdb)] [ssdb (shared-deref src-sdb)])
    (with-view ([deng dsdb -> engine] [seng ssdb -> engine])
      (db-engine-sync-rowid! deng (db-engine-get-next-rowid seng))))
  (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dest-dbh)])
    (when (= xn 0) (return RT_SQLITE_MISUSE))
    (let-view #:mut ([db (slice-at xs 0)])
      (var [tx-slot : (OptionalBox TxState) (box-empty #:types (TxState))])
      (var [cat-slot : OptCatalogSnap (CatNone)])
      (cond
        [dest-is-temp
         (with-view #:mut ([tb db -> temp-db])
           (let-view ([(ts tn) (optional-box-mut-view tb)])
             (when (> tn 0)
               (let-view #:mut ([tdb (slice-at ts 0)])
                 (set! tx-slot (replace-field! tdb tx (box-empty #:types (TxState))))
                 (set! cat-slot (replace-field! tdb tx-cat (CatNone)))))))]
        [(>= dest-att-idx 0)
         (let ([au (zext u64 dest-att-idx)])
           (with-view #:mut ([att db -> attached])
             (let-view ([(as an) (vec-mut-slice att)])
               (when (< au an)
                 (let-view #:mut ([adb (slice-at as au)])
                   (set! tx-slot (replace-field! adb tx (box-empty #:types (TxState))))
                   (set! cat-slot (replace-field! adb tx-cat (CatNone))))))))]
        [else
         (set! tx-slot (replace-field! db tx (box-empty #:types (TxState))))
         (set! cat-slot (replace-field! db tx-cat (CatNone)))])
      (let ([crc (rt-db-commit-one-tx! db dest-sdb tx-slot cat-slot)])
        ;; Restore slots before clear/abort so tx-free runs cleanly if uncommitted
        (cond
          [dest-is-temp
           (with-view #:mut ([tb db -> temp-db])
             (let-view ([(ts tn) (optional-box-mut-view tb)])
               (when (> tn 0)
                 (let-view #:mut ([tdb (slice-at ts 0)])
                   (set-field! tdb tx tx-slot)
                   (set-field! tdb tx-cat cat-slot)))))]
          [(>= dest-att-idx 0)
           (let ([au (zext u64 dest-att-idx)])
             (with-view #:mut ([att db -> attached])
               (let-view ([(as an) (vec-mut-slice att)])
                 (when (< au an)
                   (let-view #:mut ([adb (slice-at as au)])
                     (set-field! adb tx tx-slot)
                     (set-field! adb tx-cat cat-slot))))))]
          [else
           (set-field! db tx tx-slot)
           (set-field! db tx-cat cat-slot)])
        (when (!= crc RT_SQLITE_OK)
          (handle (rt-db-abort-main-tx! db) [(RtMaterializeCursors _d) (void)])
          (return crc))
        (handle (rt-db-clear-tx-state! db) [(RtMaterializeCursors _d) (void)])
        (let-view ([dsdb (shared-deref dest-sdb)])
          (with-view ([uv dsdb -> user-version])
            (atomic-store! uv (zext u64 (trunc u32 src-user-ver)) #:order release)))
        RT_SQLITE_OK))))

(define-fn (rt-sqlite3-backup-finish! [bh : u64]) -> i32
  #:effects (RtMaterializeCursors)
  (when (= bh 0) (return RT_SQLITE_OK))
  (var [rc : i32 RT_SQLITE_OK])
  (var [need-mat-dbh : u64 0])
  (let-view ([(xs xn) (rt-handle-view #:types (RtBackupHandle) bh)])
    (when (> xn 0)
      (let-view ([h (slice-at xs 0)])
        (when (and (field (field h session) dest-tx-active) (!= (field h dest-db) 0))
          (set! need-mat-dbh (field h dest-db))))))
  (when (!= need-mat-dbh 0)
    (perform RtMaterializeCursors need-mat-dbh))
  (let-view ([(xs xn) (rt-handle-mut-view #:types (RtBackupHandle) bh)])
    (when (> xn 0)
      (let-view #:mut ([h (slice-at xs 0)])
        (let ([dest-dbh (field h dest-db)]
              [dest-active (field (field h session) dest-tx-active)]
              [lerr (field (field h session) last-err)]
              [stripe (field h src-stripe)])
          (set! rc lerr)
          (when (and dest-active (!= dest-dbh 0))
            (let-view ([(ds dn) (rt-handle-mut-view #:types (RtConn) dest-dbh)])
              (when (> dn 0)
                (let-view #:mut ([db (slice-at ds 0)])
                  (handle (rt-db-abort-main-tx! db) [(RtMaterializeCursors _d) (void)])))))
          (when (and (!= lerr RT_SQLITE_OK) (!= dest-dbh 0))
            (with-view ([s h -> session])
              (with-view ([em s -> errmsg])
                (if (> (bytes-len em) 0)
                    (rt-admin-set-db-err-bytes! dest-dbh lerr em)
                    (let-view ([(ds dn) (rt-handle-mut-view #:types (RtConn) dest-dbh)])
                      (when (> dn 0)
                        (let-view #:mut ([db (slice-at ds 0)])
                          (rt-db-set-error-cstr! db lerr (sql-lib-errstr lerr)))))))))
          (var [rel-tx : (OptionalBox TxState) (replace-field! h src-tx (box-empty #:types (TxState)))])
          (unless (box-empty? rel-tx)
            (let-view ([ssdb (shared-deref (field h src-sdb))])
              (rt-engine-tx-free! ssdb rel-tx stripe)))))))
  (rt-handle-free! #:types (RtBackupHandle) bh)
  rc)

(define-fn (rt-sqlite3-backup-init! [dest-dbh : u64] [dest-name : (Ref (Slice u8 dn))] [dn : u64]
                                    [src-dbh : u64] [src-name : (Ref (Slice u8 sn))] [sn : u64]) -> u64
  #:effects (RtMaterializeCursors)
  (when (or (= dest-dbh 0) (= src-dbh 0)) (return 0))
  (var [dest-res : RtResolvedObj (rt-resolved-none 0)])
  (var [dest-busy : bool #f])
  (var [dest-ro : bool #f])
  (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dest-dbh)])
    (when (= xn 0) (return 0))
    (let-view #:mut ([db (slice-at xs 0)])
      (when (with-view ([t db -> tx]) (not (box-empty? t)))
        (rt-db-set-error-bytes! db RT_SQLITE_ERROR (bytes-lit "destination database has an active transaction"))
        (set! dest-busy #t))
      (unless dest-busy
        (let ([mn (bytes-lit "main")])
          (set! dest-res
            (if (> dn 0)
                (rt-db-resolve-schema-target! db #t dest-name dn #f #f)
                (let-view ([(ms mln) (bytes-slice mn)])
                  (rt-db-resolve-schema-target! db #t ms mln #f #f)))))
        (set! dest-ro (!= (bitand (field db open-flags) RT_SQLITE_OPEN_READONLY) 0)))))
  (when dest-busy (return 0))
  (when (or (<= (field dest-res kind) 0) (with-view ([ds dest-res -> sdb]) (not (rt-admin-sdb-some? ds))))
    (rt-admin-set-db-err-bytes! dest-dbh RT_SQLITE_ERROR (bytes-lit "unknown destination database"))
    (return 0))
  (when (and dest-ro (not (field dest-res is-temp)))
    (rt-admin-set-db-err-bytes! dest-dbh RT_SQLITE_READONLY (bytes-lit "attempt to write a readonly database"))
    (return 0))
  (var [src-res : RtResolvedObj (rt-resolved-none 0)])
  (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) src-dbh)])
    (when (= xn 0) (return 0))
    (let-view #:mut ([db (slice-at xs 0)])
      (let ([mn (bytes-lit "main")])
        (set! src-res
          (if (> sn 0)
              (rt-db-resolve-schema-target! db #t src-name sn #f #f)
              (let-view ([(ms mln) (bytes-slice mn)])
                (rt-db-resolve-schema-target! db #t ms mln #f #f)))))))
  (when (or (<= (field src-res kind) 0) (with-view ([ss src-res -> sdb]) (not (rt-admin-sdb-some? ss))))
    (rt-admin-set-db-err-bytes! dest-dbh RT_SQLITE_ERROR (bytes-lit "unknown source database"))
    (return 0))
  (let ([dsdb-opt (replace-field! dest-res sdb (SdbNone))]
        [ssdb-opt (replace-field! src-res sdb (SdbNone))])
    (match dsdb-opt
      [(SdbNone) 0]
      [(SdbSome dsh)
       (match ssdb-opt
         [(SdbNone) 0]
         [(SdbSome ssh)
          (when (= (let-view ([d (shared-deref dsh)]) (rt-ref-id d))
                   (let-view ([s (shared-deref ssh)]) (rt-ref-id s)))
            (rt-admin-set-db-err-bytes! dest-dbh RT_SQLITE_ERROR (bytes-lit "source and destination must be distinct"))
            (return 0))
          (let ([syrc (let-view ([ssdb (shared-deref ssh)])
                        (if (field ssdb is-object)
                            (rt-sdb-sync-object-if-stale! ssdb)
                            RT_SQLITE_OK))])
            (when (!= syrc RT_SQLITE_OK)
              (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) dest-dbh)])
                (when (> xn 0)
                  (let-view #:mut ([db (slice-at xs 0)])
                    (rt-db-set-error-cstr! db syrc (sql-lib-errstr syrc)))))
              (return 0)))
          (let-view ([ssdb (shared-deref ssh)])
            (when (field ssdb is-cow) (rt-sdb-sync-cow-if-needed! ssdb)))
          (var [snap-cat-opt : OptCatalogSnap (CatNone)])
          (var [snap-stripe : u8 0])
          (var [snap-tx : (OptionalBox TxState)
                 (let-view ([ssdb (shared-deref ssh)])
                   (rt-ic-open-snapshot! ssdb snap-cat-opt snap-stripe))])
          (when (or (box-empty? snap-tx) (not (rt-admin-cat-some? snap-cat-opt)))
            (var [emsg : Bytes (bytes-empty)])
            (let ([erc (rt-take-tx-begin-err emsg)])
              (unless (box-empty? snap-tx)
                (let-view ([ssdb (shared-deref ssh)]) (rt-engine-tx-free! ssdb snap-tx snap-stripe)))
              (rt-admin-set-db-err-bytes! dest-dbh erc emsg)
              (return 0)))
          (match snap-cat-opt
            [(CatNone)
             (let-view ([ssdb (shared-deref ssh)]) (rt-engine-tx-free! ssdb snap-tx snap-stripe))
             0]
            [(CatSome scsh)
             (let ([u-ver (let-view ([ssdb (shared-deref ssh)])
                            (with-view ([uv ssdb -> user-version])
                              (trunc i32 (atomic-load uv #:order acquire))))])
               (var [sess : SqlBackupSession (sql-backup-session-new dest-dbh 0 0 0 0 0 snap-stripe u-ver)])
               (var [plan-ok : bool #t])
               (let-view ([scat (shared-deref scsh)] [(stxs stxn) (optional-box-mut-view snap-tx)])
                 (when (> stxn 0)
                   (let-view #:mut ([stx (slice-at stxs 0)])
                     (with-view #:mut ([pl sess -> plan])
                       (with-view ([ens scat -> enums] [ixs scat -> indexes]
                                   [trs scat -> triggers] [vs scat -> views])
                         (sql-backup-add-enums! pl ens)
                         (let ([nt (rt-catalog-table-count scat)])
                           (loop ([ti : i32 0])
                             (when (and plan-ok (< ti nt))
                               (match (rt-catalog-table-at scat ti)
                                 [(TmNone) (void)]
                                 [(TmSome tsh)
                                  (let-view ([tm (shared-deref tsh)])
                                    (with-view ([t tm -> owner])
                                      (with-view ([sq t -> sql] [tn t -> name])
                                        (let ([sl (rt-admin-bytes-cstr-len sq)]
                                              [nl (rt-admin-bytes-cstr-len tn)])
                                          (when (> sl 0)
                                            (let-view ([(ss2 sn2) (bytes-slice sq)] [(ns2 nn2) (bytes-slice tn)])
                                              (let ([tk (min sl sn2)]
                                                    [nk (min nl nn2)])
                                                (let-view ([ssub (sub-slice ss2 0 tk)] [nsub (sub-slice ns2 0 nk)])
                                                  (let ([is-seq (slice-match-ci nsub nk [("sqlite_sequence") #t] [else #f])])
                                                    (unless (sql-backup-table! pl stx (zext u32 (field tm table-id)) ssub tk is-seq)
                                                      (set! plan-ok #f)))))))))))])
                               (recur (+ ti 1)))))
                         (when plan-ok
                           (sql-backup-add-indexes! pl ixs)
                           (sql-backup-add-defs! pl trs)
                           (sql-backup-add-defs! pl vs)))))))
               (let ([bh (rt-handle-alloc
                           (RtBackupHandle sess dest-dbh dsh
                                           (field dest-res is-temp) (field dest-res att-idx)
                                           ssh snap-tx scsh snap-stripe u-ver))])
                 (when (not plan-ok)
                   (let-view ([(xs xn) (rt-handle-mut-view #:types (RtBackupHandle) bh)])
                     (when (> xn 0)
                       (let-view #:mut ([h (slice-at xs 0)])
                         (with-view #:mut ([s h -> session])
                           (set-field! s last-err RT_SQLITE_CORRUPT)))))
                   (ignore (rt-sqlite3-backup-finish! bh))
                   (return 0))
                 bh))])])])))

(define-fn (rt-sqlite3-backup-step! [bh : u64] [n-page : i32]) -> i32
  #:effects (RtMaterializeCursors)
  (when (= bh 0) (return RT_SQLITE_MISUSE))
  (let-view ([(xs xn) (rt-handle-mut-view #:types (RtBackupHandle) bh)])
    (when (= xn 0) (return RT_SQLITE_MISUSE))
    (let-view #:mut ([h (slice-at xs 0)])
      (let ([dest-dbh (field h dest-db)]
            [dest-it (field h dest-is-temp)]
            [dest-ai (field h dest-att-idx)]
            [src-uv (field h src-user-ver)])
        (with-view #:mut ([sess h -> session] [stx h -> src-tx])
          (with-view ([dsdb h -> dest-sdb] [ssdb h -> src-sdb] [scat h -> src-cat])
            (handle
              (sql-backup-session-step! sess n-page)
              [(BackupDdl sql is-seq) (rt-bk-handle-ddl! dest-dbh dsdb dest-it dest-ai sql is-seq)]
              [(BackupBeginDest pl err) (rt-bk-begin-dest! dest-dbh dest-it dest-ai pl err)]
              [(BackupCopyRows pl bud err) (rt-bk-copy-rows! dest-dbh dsdb dest-it dest-ai stx scat pl bud err)]
              [(BackupDestErrmsg out-b)
               (bytes-clear! out-b)
               (let-view ([(ds dn) (rt-handle-view #:types (RtConn) dest-dbh)])
                 (if (> dn 0)
                     (let-view ([db (slice-at ds 0)])
                       (with-view ([em db -> errmsg])
                         (if (> (bytes-len em) 0)
                             (mut-set! out-b (bytes-clone em))
                             (mut-set! out-b (bytes-lit "not an error")))))
                     (mut-set! out-b (bytes-lit "out of memory"))))]
              [(BackupCommitDest) (rt-bk-commit-dest! dest-dbh dsdb dest-it dest-ai ssdb src-uv)])))))))

(define-fn (rt-sqlite3-backup-remaining [bh : u64]) -> i32
  (when (= bh 0) (return 0))
  (let-view ([(xs xn) (rt-handle-view #:types (RtBackupHandle) bh)])
    (if (= xn 0)
        0
        (let-view ([h (slice-at xs 0)])
          (with-view ([s h -> session]) (sql-backup-session-remaining s))))))

(define-fn (rt-sqlite3-backup-pagecount [bh : u64]) -> i32
  (when (= bh 0) (return 0))
  (let-view ([(xs xn) (rt-handle-view #:types (RtBackupHandle) bh)])
    (if (= xn 0)
        0
        (let-view ([h (slice-at xs 0)])
          (with-view ([s h -> session]) (sql-backup-session-pagecount s))))))

;; ============================================================================
;; 5. Logical Replication & Structured CDC (`rt-db-repl-*`)
;; ============================================================================

(define-struct RtReplSnapshot
  [sdb       : (Shared RtSharedDb)]
  [tx        : (OptionalBox TxState)]
  [tx-stripe : u8]
  [cat       : (Shared RtCatalogSnap)]
  [plan      : SqlReplSnapPlan])

(define-fn (rt-repl-sync-for-read! [sdb : (Ref RtSharedDb)]) -> i32
  (when (field sdb is-object)
    (return (rt-sqlite-rc-to-db-rc (rt-sdb-sync-object-if-stale! sdb))))
  (when (field sdb is-cow) (rt-sdb-sync-cow-if-needed! sdb))
  RT_DB_OK)

;; Commit a suppressed replication admin transaction while caller holds `ddl-exec-lock`.
;; Returns 0 on success, 1 on conflict, -2 on corrupt page, -1 on I/O error.
(define-fn (rt-repl-commit-locked-tx! [sdb : (Ref RtSharedDb)] [tx : (Ref TxState)]
                                      [sync-schema-epoch : bool] [out-ver : (Mut u64)]) -> i32
  (var [nv : u64 0])
  (var [dirty-before : u64 0])
  (when (field sdb is-object)
    (rt-sdb-obj-flush-lock! sdb)
    (set! dirty-before (with-view ([dc sdb -> obj-dirty-commits]) (atomic-load dc #:order acquire))))
  (rt-errno-clear!)
  (ignore (sqlite_io_take_page_err))
  (let ([crc (with-view ([eng sdb -> engine]) (rt-admin-commit-cow-raw eng tx nv))])
    (let ([perr (if (< crc 0) (sqlite_io_take_page_err) 0)])
      (ignore (sqlite_io_take_page_err))
      (when (field sdb is-object)
        (when (and (= crc 0) (> dirty-before 0))
          (with-view ([dc sdb -> obj-dirty-commits])
            (ignore (atomic-fetch-sub! dc dirty-before #:order acq-rel))))
        (rt-sdb-obj-flush-unlock! sdb))
      (cond
        [(= crc 0)
         (when (and sync-schema-epoch (field sdb is-cow))
           (let ([se (with-view ([eng sdb -> engine]) (db-engine-schema-epoch eng))])
             (with-view ([lse sdb -> last-schema-epoch])
               (atomic-store! lse se #:order release))))
         (mut-set! out-ver nv)
         0]
        [(> crc 0) 1]
        [(= perr 1) -2]
        [else -1]))))

(define-fn (rt-repl-run-admin-tx! [eh : u64] [op : i32]
                                  [name : (Ref (Slice u8 nl))] [nl : u64]
                                  [sflags : u32] [arg-lsn : u64]
                                  [out-info : (Mut ReplSlotInfo)]
                                  [out-u64 : (Mut u64)]) -> i32
  (when (= eh 0) (return RT_SQLITE_MISUSE))
  (when (and (!= op 3) (= nl 0)) (return RT_SQLITE_MISUSE))
  (var [sdb-opt : OptSharedDb (SdbNone)])
  (var [is-ro : bool #f])
  (let-view ([(xs xn) (rt-handle-view #:types (RtDbEngine) eh)])
    (when (= xn 0) (return RT_SQLITE_MISUSE))
    (let-view ([e (slice-at xs 0)])
      (set! sdb-opt (SdbSome (shared-clone (field e sdb))))
      (set! is-ro (or (!= (bitand (field e open-flags) RT_SQLITE_OPEN_READONLY) 0)
                      (let-view ([s (shared-deref (field e sdb))]) (field s is-readonly))))))
  (when is-ro (return RT_SQLITE_READONLY))
  (match sdb-opt
    [(SdbNone) RT_SQLITE_MISUSE]
    [(SdbSome ssh)
     (let-view ([sdb (shared-deref ssh)])
       (rt-ddl-exec-lock! sdb)
       (when (field sdb is-object)
         (let ([flrc (rt-sdb-flush-object-ex! sdb #t #t)])
           (when (!= flrc RT_SQLITE_OK)
             (rt-commit-exec-unlock! sdb)
             (return (rt-sqlite-rc-to-db-rc flrc))))
         (var [du : i32 0])
         (let ([syrc (rt-sdb-sync-object-remote! sdb du)])
           (when (!= syrc RT_SQLITE_OK)
             (rt-commit-exec-unlock! sdb)
             (return (rt-sqlite-rc-to-db-rc syrc)))))
       (when (and (field sdb is-cow) (not (field sdb is-object)))
         (rt-sdb-sync-cow-if-needed! sdb))
       (var [tx-box : (OptionalBox TxState) (box-empty #:types (TxState))])
       (var [stripe : u8 0])
       (var [res-info : ReplSlotInfo (ReplSlotInfo (array-repeat (trunc u8 0) 16) 0 0 0)])
       (var [res-u64 : u64 0])
       (var [published : bool #f])
       (let ([rc
              (handle
                (sql-repl-run-admin-tx! published)
                [(ReplAdminOp aop flag ob ob2)
                 (cond
                   [(= aop 0)
                    (set! tx-box (rt-engine-tx-begin! sdb #f stripe))
                    (if (box-empty? tx-box)
                        (begin
                          (var [emsg : Bytes (bytes-empty)])
                          (rt-sqlite-rc-to-db-rc (rt-take-tx-begin-err emsg)))
                        (begin
                          (let-view ([(ts tn) (optional-box-mut-view tx-box)])
                            (when (> tn 0)
                              (let-view #:mut ([tx (slice-at ts 0)])
                                (ignore (tx-set-repl-suppress! tx #t)))))
                          RT_DB_OK))]
                   [(= aop 2)
                    (mut-set! ob #t)
                    (mut-set! ob2 #f)
                    (let-view ([(ts tn) (optional-box-mut-view tx-box)])
                      (if (= tn 0)
                          RT_DB_ERROR
                          (let-view #:mut ([tx (slice-at ts 0)])
                            (cond
                              [(= op 0)
                               (var [id-arr : (Array u8 16) (array-repeat (trunc u8 0) 16)])
                               (let ([trc (with-view ([eng sdb -> engine])
                                            (let-view #:mut ([ids (array-slice id-arr)])
                                              (sql-repl-ensure-tables-tx! eng tx ids 16 ob2)))])
                                 (if (!= trc RT_DB_OK)
                                     trc
                                     (begin
                                       (set-field! res-info db-id id-arr)
                                       (let ([cat-sh (with-view ([dmu sdb -> ddl-state])
                                                       (let-view ([ds (mutex-lock-view dmu)])
                                                         (shared-clone (field ds current-cat))))])
                                         (let-view ([cat (shared-deref cat-sh)])
                                           (let ([nt (rt-catalog-table-count cat)])
                                             (loop ([ti : i32 0])
                                               (when (< ti nt)
                                                 (match (rt-catalog-table-at cat ti)
                                                   [(TmNone) (void)]
                                                   [(TmSome tsh)
                                                    (let-view ([tm (shared-deref tsh)])
                                                      (with-view ([t tm -> owner])
                                                        (with-view ([lnm t -> lower-name])
                                                          (unless (rt-admin-bytes-has-mvcc-prefix? lnm)
                                                            (sql-repl-seed-schema-tx! tx t (zext u32 (field tm table-id)))))))])
                                                 (recur (+ ti 1)))))))
                                       (sql-repl-slot-create-tx! tx name nl sflags res-info))))]
                              [(= op 1) (sql-repl-slot-drop-tx! tx name nl)]
                              [(= op 2) (sql-repl-slot-advance-tx! tx name nl arg-lsn ob)]
                              [else
                               (let ([prc (sql-repl-prune-tx! tx res-u64)])
                                 (mut-set! ob (> res-u64 0))
                                 prc)]))))]
                   [(= aop 3)
                    (var [nv : u64 0])
                    (let ([crc (let-view ([(ts tn) (optional-box-view tx-box)])
                                 (if (> tn 0)
                                     (let-view ([tx (slice-at ts 0)])
                                       (rt-repl-commit-locked-tx! sdb tx flag nv))
                                     -1))])
                      (rt-engine-tx-free! sdb tx-box stripe)
                      crc)]
                   [(= aop 4)
                    (rt-engine-tx-free! sdb tx-box stripe)
                    0]
                   [(= aop 5)
                    (if (field sdb is-object)
                        (begin (var [du : i32 0]) (ignore (rt-sdb-sync-object-remote! sdb du)))
                        (when (field sdb is-cow) (rt-sdb-sync-cow-if-needed! sdb)))
                    0]
                   [else 0])])])
         (unless (box-empty? tx-box) (rt-engine-tx-free! sdb tx-box stripe))
         (rt-commit-exec-unlock! sdb)
         (when (and (field sdb is-object) published (= rc RT_DB_OK))
           (rt-sdb-note-local-publish! sdb))
         (when (= rc RT_DB_OK)
           (mut-set! out-info res-info)
           (mut-set! out-u64 res-u64))
         rc))]))

(define-fn (rt-db-repl-durable-lsn [eh : u64] [flags : u32]) -> u64
  (when (= eh 0) (return 0))
  (let-view ([(xs xn) (rt-handle-view #:types (RtDbEngine) eh)])
    (if (= xn 0)
        0
        (let-view ([e (slice-at xs 0)])
          (let-view ([sdb (shared-deref (field e sdb))])
            (ignore (rt-repl-sync-for-read! sdb))
            (with-view ([eng sdb -> engine])
              (db-engine-durable-lsn eng (!= (bitand flags RT_DB_REPL_READ_STRICT_SYNCED) 0))))))))

(define-fn (rt-db-repl-db-id [eh : u64] [out-id : (Mut (Slice u8 16))]) -> i32
  (when (= eh 0) (return RT_SQLITE_MISUSE))
  (let-view ([(xs xn) (rt-handle-view #:types (RtDbEngine) eh)])
    (when (= xn 0) (return RT_SQLITE_MISUSE))
    (let-view ([e (slice-at xs 0)])
      (let-view ([sdb (shared-deref (field e sdb))])
        (let ([syrc (rt-repl-sync-for-read! sdb)])
          (when (!= syrc RT_DB_OK) (return syrc)))
        (var [stripe : u8 0])
        (var [tx-box : (OptionalBox TxState) (rt-engine-tx-begin! sdb #t stripe)])
        (when (box-empty? tx-box)
          (var [emsg : Bytes (bytes-empty)])
          (return (rt-sqlite-rc-to-db-rc (rt-take-tx-begin-err emsg))))
        (let ([rc (let-view ([(ts tn) (optional-box-mut-view tx-box)])
                    (if (> tn 0)
                        (let-view #:mut ([tx (slice-at ts 0)])
                          (sql-repl-read-db-id-tx! tx out-id 16))
                        RT_DB_ERROR))])
          (rt-engine-tx-free! sdb tx-box stripe)
          rc)))))

(define-fn (rt-db-repl-slot-create! [eh : u64] [name : (Ref (Slice u8 nl))] [nl : u64]
                                    [has-opts : bool] [opts-flags : u32]
                                    [out-info : (Mut ReplSlotInfo)]) -> i32
  (var [du : u64 0])
  (rt-repl-run-admin-tx! eh 0 name nl (if has-opts opts-flags RT_DB_REPL_SLOT_INCLUDE_ALL_DDL) 0 out-info du))

(define-fn (rt-db-repl-slot-get [eh : u64] [name : (Ref (Slice u8 nl))] [nl : u64]
                                [out-info : (Mut ReplSlotInfo)]) -> i32
  (when (or (= eh 0) (= nl 0)) (return RT_SQLITE_MISUSE))
  (let-view ([(xs xn) (rt-handle-view #:types (RtDbEngine) eh)])
    (when (= xn 0) (return RT_SQLITE_MISUSE))
    (let-view ([e (slice-at xs 0)])
      (let-view ([sdb (shared-deref (field e sdb))])
        (let ([syrc (rt-repl-sync-for-read! sdb)])
          (when (!= syrc RT_DB_OK) (return syrc)))
        (var [stripe : u8 0])
        (var [tx-box : (OptionalBox TxState) (rt-engine-tx-begin! sdb #t stripe)])
        (when (box-empty? tx-box)
          (var [emsg : Bytes (bytes-empty)])
          (return (rt-sqlite-rc-to-db-rc (rt-take-tx-begin-err emsg))))
        (let ([rc (let-view ([(ts tn) (optional-box-mut-view tx-box)])
                    (if (> tn 0)
                        (let-view #:mut ([tx (slice-at ts 0)])
                          (sql-repl-slot-get-tx! tx name nl out-info))
                        RT_DB_ERROR))])
          (rt-engine-tx-free! sdb tx-box stripe)
          rc)))))

(define-fn (rt-db-repl-slot-drop! [eh : u64] [name : (Ref (Slice u8 nl))] [nl : u64]) -> i32
  (var [di : ReplSlotInfo (ReplSlotInfo (array-repeat (trunc u8 0) 16) 0 0 0)])
  (var [du : u64 0])
  (rt-repl-run-admin-tx! eh 1 name nl 0 0 di du))

(define-fn (rt-db-repl-slot-advance! [eh : u64] [name : (Ref (Slice u8 nl))] [nl : u64]
                                     [confirmed-lsn : u64]) -> i32
  (var [di : ReplSlotInfo (ReplSlotInfo (array-repeat (trunc u8 0) 16) 0 0 0)])
  (var [du : u64 0])
  (rt-repl-run-admin-tx! eh 2 name nl 0 confirmed-lsn di du))

(define-fn (rt-db-repl-prune! [eh : u64] [out-deleted : (Mut u64)]) -> i32
  (mut-set! out-deleted 0)
  (var [di : ReplSlotInfo (ReplSlotInfo (array-repeat (trunc u8 0) 16) 0 0 0)])
  (let ([eb (bytes-empty)])
    (let-view ([(es _en) (bytes-slice eb)])
      (let-view ([e0 (sub-slice es 0 0)])
        (rt-repl-run-admin-tx! eh 3 e0 0 0 0 di out-deleted)))))

(define-fn (rt-db-repl-snapshot-open! [eh : u64] [has-slot : bool]
                                      [slot-name : (Ref (Slice u8 sl))] [sl : u64]
                                      [out-sh : (Mut u64)]) -> i32
  (mut-set! out-sh 0)
  (when (= eh 0) (return RT_SQLITE_MISUSE))
  (var [sdb-opt : OptSharedDb (SdbNone)])
  (let-view ([(xs xn) (rt-handle-view #:types (RtDbEngine) eh)])
    (when (= xn 0) (return RT_SQLITE_MISUSE))
    (let-view ([e (slice-at xs 0)])
      (set! sdb-opt (SdbSome (shared-clone (field e sdb))))))
  (match sdb-opt
    [(SdbNone) RT_SQLITE_MISUSE]
    [(SdbSome ssh)
     (let ([syrc (let-view ([sdb (shared-deref ssh)]) (rt-repl-sync-for-read! sdb))])
       (when (!= syrc RT_DB_OK) (return syrc)))
     (var [cat-opt : OptCatalogSnap (CatNone)])
     (var [stripe : u8 0])
     (var [tx-box : (OptionalBox TxState)
            (let-view ([sdb (shared-deref ssh)]) (rt-ic-open-snapshot! sdb cat-opt stripe))])
     (when (or (box-empty? tx-box) (not (rt-admin-cat-some? cat-opt)))
       (unless (box-empty? tx-box)
         (let-view ([sdb (shared-deref ssh)]) (rt-engine-tx-free! sdb tx-box stripe)))
       (var [emsg : Bytes (bytes-empty)])
       (return (rt-sqlite-rc-to-db-rc (rt-take-tx-begin-err emsg))))
     (match cat-opt
       [(CatNone)
        (let-view ([sdb (shared-deref ssh)]) (rt-engine-tx-free! sdb tx-box stripe))
        RT_DB_ERROR]
       [(CatSome csh)
        (var [prc : i32 RT_DB_OK])
        (var [plan : SqlReplSnapPlan
               (let-view ([(ts tn) (optional-box-mut-view tx-box)])
                 (if (> tn 0)
                     (let-view #:mut ([tx (slice-at ts 0)])
                       (sql-repl-snap-new! tx slot-name sl (and has-slot (> sl 0)) prc))
                     (begin
                       (set! prc RT_DB_ERROR)
                       (SqlReplSnapPlan (array-repeat (trunc u8 0) 16) 0 0 (vec-new #:types (SqlReplSnapTable)) 0 #f #f))))])
        (when (!= prc RT_DB_OK)
          (let-view ([sdb (shared-deref ssh)]) (rt-engine-tx-free! sdb tx-box stripe))
          (return prc))
        (let-view ([cat (shared-deref csh)] [(ts tn) (optional-box-mut-view tx-box)])
          (when (> tn 0)
            (let-view #:mut ([tx (slice-at ts 0)])
              (let ([nt (rt-catalog-table-count cat)])
                (loop ([ti : i32 0])
                  (when (< ti nt)
                    (match (rt-catalog-table-at cat ti)
                      [(TmNone) (void)]
                      [(TmSome tsh)
                       (let-view ([tm (shared-deref tsh)])
                         (with-view ([t tm -> owner])
                           (with-view ([lnm t -> lower-name])
                             (unless (rt-admin-bytes-has-mvcc-prefix? lnm)
                               (sql-repl-snap-add-table! plan tx t (zext u32 (field tm table-id)))))))])
                    (recur (+ ti 1))))))))
        (mut-set! out-sh (rt-handle-alloc (RtReplSnapshot ssh tx-box stripe csh plan)))
        RT_DB_OK])]))

(define-fn (rt-db-repl-snapshot-lsn [sh : u64]) -> u64
  (when (= sh 0) (return 0))
  (let-view ([(xs xn) (rt-handle-view #:types (RtReplSnapshot) sh)])
    (if (= xn 0)
        0
        (let-view ([s (slice-at xs 0)])
          (with-view ([pl s -> plan]) (sql-repl-snap-lsn pl))))))

(define-fn (rt-db-repl-snapshot-next-batch! [sh : u64] [max-bytes : u64]
                                            [out-has : (Mut bool)]
                                            [out-batch : (Mut SqlReplBatch)]) -> i32
  (mut-set! out-has #f)
  (when (= sh 0) (return RT_SQLITE_MISUSE))
  (let-view ([(xs xn) (rt-handle-mut-view #:types (RtReplSnapshot) sh)])
    (when (= xn 0) (return RT_SQLITE_MISUSE))
    (let-view #:mut ([s (slice-at xs 0)])
      (var [rc : i32 RT_DB_OK])
      (var [has : bool #f])
      (let ([cat-sh (with-view ([cs s -> cat]) (shared-clone cs))])
        (with-view #:mut ([pl s -> plan] [tb s -> tx])
          (let-view ([cat (shared-deref cat-sh)] [(ts tn) (optional-box-mut-view tb)])
            (when (> tn 0)
              (let-view #:mut ([tx (slice-at ts 0)])
                (with-view ([ixs cat -> indexes] [vs cat -> views] [trs cat -> triggers])
                  (let ([b (sql-repl-snap-next-batch! pl tx ixs vs trs #t max-bytes has rc)])
                    (when has (mut-set! out-batch b)))))))))
      (mut-set! out-has has)
      rc)))

(define-fn (rt-db-repl-snapshot-close! [sh : u64]) -> Unit
  (when (= sh 0) (return))
  (let-view ([(xs xn) (rt-handle-mut-view #:types (RtReplSnapshot) sh)])
    (when (> xn 0)
      (let-view #:mut ([s (slice-at xs 0)])
        (let ([stripe (field s tx-stripe)])
          (var [rtx : (OptionalBox TxState) (replace-field! s tx (box-empty #:types (TxState)))])
          (unless (box-empty? rtx)
            (let-view ([sdb (shared-deref (field s sdb))])
              (rt-engine-tx-free! sdb rtx stripe)))))))
  (rt-handle-free! #:types (RtReplSnapshot) sh))

(define-fn (rt-db-repl-read! [eh : u64] [after-lsn : u64]
                             [has-opts : bool] [opts-flags : u32] [opts-max-bytes : u64]
                             [out-has : (Mut bool)] [out-batch : (Mut SqlReplBatch)]) -> i32
  (mut-set! out-has #f)
  (when (= eh 0) (return RT_SQLITE_MISUSE))
  (let-view ([(xs xn) (rt-handle-view #:types (RtDbEngine) eh)])
    (when (= xn 0) (return RT_SQLITE_MISUSE))
    (let-view ([e (slice-at xs 0)])
      (let-view ([sdb (shared-deref (field e sdb))])
        (let ([syrc (rt-repl-sync-for-read! sdb)])
          (when (!= syrc RT_DB_OK) (return syrc)))
        (let* ([strict (and has-opts (!= (bitand opts-flags RT_DB_REPL_READ_STRICT_SYNCED) 0))]
               [max-b (if (and has-opts (> opts-max-bytes 0)) opts-max-bytes 1048576)]
               [dur-lsn (with-view ([eng sdb -> engine]) (db-engine-durable-lsn eng strict))])
          (when (<= dur-lsn after-lsn) (return RT_DB_OK))
          (var [stripe : u8 0])
          (var [tx-box : (OptionalBox TxState) (rt-engine-tx-begin! sdb #t stripe)])
          (when (box-empty? tx-box)
            (var [emsg : Bytes (bytes-empty)])
            (return (rt-sqlite-rc-to-db-rc (rt-take-tx-begin-err emsg))))
          (var [has : bool #f])
          (var [rc : i32 RT_DB_OK])
          (let-view ([(ts tn) (optional-box-mut-view tx-box)])
            (when (> tn 0)
              (let-view #:mut ([tx (slice-at ts 0)])
                (let ([b (sql-repl-read-tx! tx after-lsn dur-lsn max-b has rc)])
                  (when has (mut-set! out-batch b))))))
          (rt-engine-tx-free! sdb tx-box stripe)
          (mut-set! out-has has)
          rc)))))

(define-fn (rt-db-repl-applied-lsn [eh : u64] [src-id : (Ref (Slice u8 16))]
                                   [out-lsn : (Mut u64)]) -> i32
  (mut-set! out-lsn 0)
  (when (= eh 0) (return RT_SQLITE_MISUSE))
  (let-view ([(xs xn) (rt-handle-view #:types (RtDbEngine) eh)])
    (when (= xn 0) (return RT_SQLITE_MISUSE))
    (let-view ([e (slice-at xs 0)])
      (let-view ([sdb (shared-deref (field e sdb))])
        (let ([syrc (rt-repl-sync-for-read! sdb)])
          (when (!= syrc RT_DB_OK) (return syrc)))
        (var [stripe : u8 0])
        (var [tx-box : (OptionalBox TxState) (rt-engine-tx-begin! sdb #t stripe)])
        (when (box-empty? tx-box)
          (var [emsg : Bytes (bytes-empty)])
          (return (rt-sqlite-rc-to-db-rc (rt-take-tx-begin-err emsg))))
        (let ([rc (let-view ([(ts tn) (optional-box-mut-view tx-box)])
                    (if (> tn 0)
                        (let-view #:mut ([tx (slice-at ts 0)])
                          (sql-repl-applied-lsn-tx! tx src-id 16 out-lsn))
                        RT_DB_ERROR))])
          (rt-engine-tx-free! sdb tx-box stripe)
          rc)))))

(define-fn (rt-db-repl-apply! [eh : u64] [data : (Ref (Slice u8 dlen))] [dlen : u64]
                              [has-opts : bool] [opts-flags : u32] [opts-origin : u64]
                              [out-applied-lsn : (Mut u64)]) -> i32
  (mut-set! out-applied-lsn 0)
  (when (= eh 0) (return RT_SQLITE_MISUSE))
  (var [sdb-opt : OptSharedDb (SdbNone)])
  (var [open-flags : i32 0])
  (var [is-ro : bool #f])
  (let-view ([(xs xn) (rt-handle-view #:types (RtDbEngine) eh)])
    (when (= xn 0) (return RT_SQLITE_MISUSE))
    (let-view ([e (slice-at xs 0)])
      (set! sdb-opt (SdbSome (shared-clone (field e sdb))))
      (set! open-flags (field e open-flags))
      (set! is-ro (or (!= (bitand open-flags RT_SQLITE_OPEN_READONLY) 0)
                      (let-view ([s (shared-deref (field e sdb))]) (field s is-readonly))))))
  (when is-ro (return RT_SQLITE_READONLY))
  (match sdb-opt
    [(SdbNone) RT_SQLITE_MISUSE]
    [(SdbSome ssh)
     (let* ([skip-ddl (and has-opts (!= (bitand opts-flags RT_DB_REPL_APPLY_SKIP_DDL) 0))]
            [allow-cascade (and has-opts (!= (bitand opts-flags RT_DB_REPL_APPLY_ALLOW_CASCADE) 0))]
            [override-origin (if has-opts opts-origin 0)]
            [sub-dbh (rt-conn-alloc-handle! (shared-clone ssh) open-flags)])
       (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) sub-dbh)])
         (when (> xn 0)
           (let-view #:mut ([db (slice-at xs 0)])
             (set-field! db triggers-enabled #f)
             (set-field! db foreign-keys-enabled #f))))
       (var [tx-box : (OptionalBox TxState) (box-empty #:types (TxState))])
       (var [tx-stripe : u8 0])
       (var [cur-cat : OptCatalogSnap (CatNone)])
       (var [tx-has-ddl : bool #f])
       (var [applied : u64 0])
       (let ([rc
              (handle
                (sql-repl-apply-batch! data dlen skip-ddl allow-cascade override-origin applied)
                [(ReplReadApplied src-id out-app)
                 (rt-db-repl-applied-lsn eh src-id out-app)]
                [(ReplBeginTx ac eff-orig out-mtid out-cmeta)
                 (var [pcat : OptCatalogSnap (CatNone)])
                 (var [stripe : u8 0])
                 (var [ntx : (OptionalBox TxState)
                        (let-view ([sdb (shared-deref ssh)] [(xs xn) (rt-handle-mut-view #:types (RtConn) sub-dbh)])
                          (if (> xn 0)
                              (let-view #:mut ([db (slice-at xs 0)])
                                (rt-begin-catalog-tx! db sdb #f -1 #f stripe pcat))
                              (box-empty #:types (TxState))))])
                 (if (or (box-empty? ntx) (not (rt-admin-cat-some? pcat)))
                     (begin
                       (unless (box-empty? ntx)
                         (let-view ([sdb (shared-deref ssh)]) (rt-engine-tx-free! sdb ntx stripe)))
                       (var [emsg : Bytes (bytes-empty)])
                       (rt-sqlite-rc-to-db-rc (rt-take-tx-begin-err emsg)))
                     (let ([irc (let-view ([sdb (shared-deref ssh)] [(ts tn) (optional-box-mut-view ntx)])
                                  (if (> tn 0)
                                      (let-view #:mut ([tx (slice-at ts 0)])
                                        (with-view ([eng sdb -> engine])
                                          (sql-repl-tx-init-apply! eng tx ac eff-orig out-mtid out-cmeta)))
                                      RT_DB_ERROR))])
                       (if (!= irc RT_DB_OK)
                           (begin
                             (let-view ([sdb (shared-deref ssh)]) (rt-engine-tx-free! sdb ntx stripe))
                             irc)
                           (begin
                             (set! tx-box ntx)
                             (set! tx-stripe stripe)
                             (set! cur-cat pcat)
                             (set! tx-has-ddl #f)
                             RT_DB_OK))))]
                [(ReplApplyDdl kind sql sl arg1 a1l arg2 a2l)
                 (var [st-box : (OptionalBox SqlStatement) (box-empty #:types (SqlStatement))])
                 (var [valid : bool #f])
                 (if (or (= kind (REPL_DDL_CREATE_TABLE)) (= kind (REPL_DDL_CREATE_INDEX))
                         (= kind (REPL_DDL_CREATE_VIEW)) (= kind (REPL_DDL_CREATE_TRIGGER))
                         (= kind (REPL_DDL_ALTER_TABLE)) (= kind (REPL_DDL_CREATE_TYPE))
                         (= kind (REPL_DDL_DROP_TYPE)) (= kind (REPL_DDL_ALTER_TYPE)))
                     (begin
                       (var [ebuf : (Array u8 256) (array-repeat (trunc u8 0) 256)])
                       (set! st-box (let-view #:mut ([eb (array-slice ebuf)])
                                      (rt-admin-parse-sql-stmt! sub-dbh sql sl eb 256)))
                       (let ([elen (let-view ([es (array-slice ebuf)]) (rt-admin-cstr-buf-len es 256))])
                         (when (and (= elen 0) (not (box-empty? st-box)))
                           (let-view ([(ss sn) (optional-box-mut-view st-box)])
                             (when (> sn 0)
                               (let-view #:mut ([st (slice-at ss 0)])
                                 (set! valid (sql-repl-validate-parsed-ddl! kind st))))))))
                     (begin
                       (var [syn : SqlStatement
                             (SqlStatement
                               (vec-into-boxed-slice (vec-new #:types (CString)))
                               (vec-into-boxed-slice (vec-new #:types (CString)))
                               (vec-into-boxed-slice (vec-new #:types ((BoxedSlice (OptionalBox SqlExpr)))))
                               (vec-into-boxed-slice (vec-new #:types (SqlUpsert)))
                               (vec-into-boxed-slice (vec-new #:types (CString)))
                               (vec-into-boxed-slice (vec-new #:types ((OptionalBox SqlExpr))))
                               (vec-into-boxed-slice (vec-new #:types (SqlItem)))
                               0 (cstring-null) (box-empty #:types (SqlSelect))
                               (cstring-null) #f (cstring-null) (cstring-null) (cstring-null)
                               (box-empty #:types (SqlExpr)) (cstring-null)
                               #f #f #f #f #f #f
                               0 (box-empty #:types (SqlExpr))
                               (cstring-null) (cstring-null) (cstring-null) 0 #f
                               (box-empty #:types (SqlSelect)) (box-empty #:types (SqlExpr))
                               (box-empty #:types (SqlSelect)) #f
                               (cstring-null) (cstring-null) (cstring-null)
                               (box-empty #:types (SqlStatement)) #f #f 0)])
                       (when (sql-repl-build-synthetic-ddl! kind sql sl arg1 a1l arg2 a2l syn)
                         (set! st-box (box-present syn))
                         (set! valid #t))))
                 (if (not valid)
                     RT_DB_CORRUPT
                     (match (rt-opt-cat-clone cur-cat)
                       [(CatNone) RT_DB_ERROR]
                       [(CatSome ccsh)
                        (var [next-cat : OptCatalogSnap (CatNone)])
                        (let ([own-sc (bytes-lit "main")])
                          (let ([drc (let-view ([(ts tn) (optional-box-mut-view tx-box)]
                                                [(ss sn) (optional-box-view st-box)])
                                       (if (and (> tn 0) (> sn 0))
                                           (let-view #:mut ([tx (slice-at ts 0)])
                                             (let-view ([st (slice-at ss 0)])
                                               (rt-exec-ddl-on-tx! sub-dbh (shared-clone ssh) #f own-sc tx ccsh st next-cat)))
                                           RT_SQLITE_ERROR))])
                            (when (and (= drc RT_SQLITE_OK) (rt-admin-cat-some? next-cat))
                              (set! cur-cat next-cat)
                              (set! tx-has-ddl #t))
                            (rt-sqlite-rc-to-db-rc drc)))]))]
                [(ReplTruncateTable tname tl)
                 (match (rt-opt-cat-clone cur-cat)
                   [(CatNone) RT_DB_ERROR]
                   [(CatSome ccsh)
                    (let ([tmo (let-view ([c (shared-deref ccsh)]) (rt-catalog-find-table c tname tl))])
                      (match tmo
                        [(TmNone) RT_DB_ERROR]
                        [(TmSome tsh)
                         (let ([tid (let-view ([tm (shared-deref tsh)]) (zext u32 (field tm table-id)))])
                           (let-view ([(ts tn) (optional-box-mut-view tx-box)])
                             (if (= tn 0)
                                 RT_DB_ERROR
                                 (let-view #:mut ([tx (slice-at ts 0)])
                                   (handle
                                     (begin (tx-truncate-table! tx tid) RT_DB_OK)
                                     [(TableNotFound) RT_DB_ERROR]
                                     [(Conflict) RT_DB_CONFLICT])))))]))])]
                [(ReplApplyRow tname tl op rid pk pl aft al rec rlen frame cache)
                 (match (rt-opt-cat-clone cur-cat)
                   [(CatNone) RT_DB_ERROR]
                   [(CatSome ccsh)
                    (let ([tmo (let-view ([c (shared-deref ccsh)]) (rt-catalog-find-table c tname tl))])
                      (match tmo
                        [(TmNone) RT_DB_ERROR]
                        [(TmSome tsh)
                         (let-view ([sdb (shared-deref ssh)] [cat (shared-deref ccsh)] [tm (shared-deref tsh)]
                                    [(ts tn) (optional-box-mut-view tx-box)])
                           (if (= tn 0)
                               RT_DB_ERROR
                               (let-view #:mut ([tx (slice-at ts 0)])
                                 (with-view ([eng sdb -> engine] [t tm -> owner] [ixs cat -> indexes])
                                   (sql-repl-apply-row! eng tx t (zext u32 (field tm table-id)) ixs
                                                        op rid pk pl aft al rec rlen frame cache)))))]))])]
                [(ReplCommitTx rec-prog mtid src-id clsn eff-orig cmeta)
                 (var [prc : i32 RT_DB_OK])
                 (when (and rec-prog (>= mtid 0))
                   (set! prc (let-view ([(ts tn) (optional-box-mut-view tx-box)])
                               (if (> tn 0)
                                   (let-view #:mut ([tx (slice-at ts 0)])
                                     (sql-repl-write-progress-tx! tx (zext u32 mtid) src-id 16 clsn eff-orig))
                                   RT_DB_ERROR))))
                 (if (!= prc RT_DB_OK)
                     (begin
                       (unless (box-empty? tx-box)
                         (let-view ([sdb (shared-deref ssh)]) (rt-engine-tx-free! sdb tx-box tx-stripe)))
                       (set! cur-cat (CatNone))
                       prc)
                     (begin
                       (var [crc : i32 RT_SQLITE_OK])
                       (cond
                         [tx-has-ddl
                          (var [pub-cat : OptCatalogSnap (CatNone)])
                          (swap! pub-cat cur-cat)
                          (let-view ([(xs xn) (rt-handle-mut-view #:types (RtConn) sub-dbh)])
                            (when (> xn 0)
                              (let-view #:mut ([db (slice-at xs 0)])
                                (set! crc (rt-db-commit-one-tx! db ssh tx-box pub-cat)))))]
                         [cmeta
                          (let-view ([sdb (shared-deref ssh)])
                            (rt-ddl-exec-lock! sdb)
                            (var [nv : u64 0])
                            (let ([lrc (let-view ([(ts tn) (optional-box-view tx-box)])
                                         (if (> tn 0)
                                             (let-view ([tx (slice-at ts 0)])
                                               (rt-repl-commit-locked-tx! sdb tx #t nv))
                                             -1))])
                              (rt-commit-exec-unlock! sdb)
                              (when (and (field sdb is-object) (= lrc 0))
                                (rt-sdb-note-local-publish! sdb))
                              (set! crc (cond [(= lrc 0) RT_SQLITE_OK]
                                              [(= lrc 1) RT_SQLITE_BUSY_SNAPSHOT]
                                              [(= lrc -2) RT_SQLITE_CORRUPT]
                                              [else RT_SQLITE_IOERR_WRITE]))))]
                         [else
                          (var [nv : u64 0])
                          (let-view ([sdb (shared-deref ssh)])
                            (set! crc (rt-sdb-commit-tx! sdb tx-box nv)))])
                       (unless (box-empty? tx-box)
                         (let-view ([sdb (shared-deref ssh)]) (rt-engine-tx-free! sdb tx-box tx-stripe)))
                       (set! cur-cat (CatNone))
                       (rt-sqlite-rc-to-db-rc crc)))]
                [(ReplAbortTx)
                 (unless (box-empty? tx-box)
                   (let-view ([sdb (shared-deref ssh)]) (rt-engine-tx-free! sdb tx-box tx-stripe)))
                 (set! cur-cat (CatNone))])])
         (unless (box-empty? tx-box)
           (let-view ([sdb (shared-deref ssh)]) (rt-engine-tx-free! sdb tx-box tx-stripe)))
         ;; Drop temporary `RtConn` handle via RAII without decrementing global registry refcount
         (rt-handle-free! #:types (RtConn) sub-dbh)
         (when (= rc RT_DB_OK)
           (mut-set! out-applied-lsn applied))
         rc))]))
