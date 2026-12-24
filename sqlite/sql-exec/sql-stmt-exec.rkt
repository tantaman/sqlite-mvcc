#lang bedrock

;; 0-Unsafe, Z3-Verified Statement Execution, Transaction & Savepoint State Machine,
;; and Two-Phase Multi-DB Atomic Commit Coordinator (`sqlite/sql-stmt-exec.rkt`).
;;
;; Migrates `exec-tx-stmt` and `execute-stmt-ex-inner` from `sqlite/engine/transaction.brk`
;; plus `db-commit-ddl-locked`, `db-commit-one-tx`, `db-commit-multi-atomic`,
;; `db-tx-needs-commit`, and `db-commit-all-txs` from `sqlite/engine/explain.brk`.

(require (for-syntax racket/base)
         bedrock/std/vec
         bedrock/std/optional-box
         bedrock/std/cstring
         "../common/bytes.rkt"
         "../storage/mvcc.rkt"
         "../sql-core/sql-savepoints.rkt"
         "../sql-core/sql-tree.rkt"
         (only-in "../format/branch-format.rkt" br-tvf-estimated-ncols)
         (only-in bedrock/std/bytes-sugar bytes-lit slice-eq-ci-lit? slice-match-ci)
         (only-in "../common/sql-text.rkt" slice-cmp-nocase)
         (only-in "../grammar/sql-parser-ast.rkt"
                  STMT_SELECT STMT_CREATE_TABLE STMT_DROP_TABLE STMT_CREATE_INDEX
                  STMT_DROP_INDEX STMT_CREATE_TRIGGER STMT_DROP_TRIGGER STMT_CREATE_VIEW
                  STMT_DROP_VIEW STMT_ALTER_ADD_COL STMT_ALTER_RENAME_TABLE STMT_ALTER_RENAME_COL
                  STMT_ATTACH STMT_DETACH STMT_INSERT STMT_UPDATE STMT_DELETE
                  STMT_BEGIN STMT_COMMIT STMT_ROLLBACK STMT_SAVEPOINT STMT_RELEASE
                  STMT_ROLLBACK_TO STMT_PRAGMA STMT_VACUUM STMT_ANALYZE STMT_REINDEX STMT_EXPLAIN
                  STMT_EXPLAIN_QP STMT_CREATE_BRANCH STMT_DROP_BRANCH STMT_USE_BRANCH
                  STMT_RESET_BRANCH STMT_PROMOTE_BRANCH STMT_MERGE_BRANCH
                  STMT_CREATE_SNAPSHOT STMT_DROP_SNAPSHOT STMT_ALTER_DROP_COL STMT_ALTER_COL
                  STMT_ALTER_ADD_CONSTRAINT STMT_ALTER_DROP_CONSTRAINT STMT_ALTER_TABLE_OPT
                  STMT_CREATE_TYPE STMT_DROP_TYPE STMT_ALTER_TYPE))

(provide CommitHasObjMiss CommitIoTakeErr CommitSlotInfo CommitOrderLess
         CommitLockSlot CommitObjLockSlot CommitSingleFast CommitDdlPublish
         CommitBatchBeginApply CommitBatchPublish CommitNotifyObj CommitDdlCowOnce
         StmtSetDbError StmtCheckInterrupt StmtSyncCow StmtTxBegin StmtTxOp
         StmtTxSpPush StmtTxSpFind StmtTxSpIsImplicit StmtTxSpPopFrom StmtTxSpRollbackAll
         StmtExecDelegate StmtAnalyzeHas StmtInvokeBusy StmtVacuumOnce
         StmtReadPipeCheck StmtReadPipeRun StmtReadInitState StmtReadBeginPin
         StmtReadExecRun StmtReadPostSeq StmtReadRetryPin StmtReadFinish
         StmtDmlResolveTarget StmtDmlBeginAuto StmtDmlBeginExplicit StmtDmlRunBody
         StmtDmlCheckIoErr StmtDmlCommitAuto StmtDmlRetryCleanup StmtDmlFreeAutoTxs
         StmtDmlRollbackMarks StmtDmlSetErrFromEnv StmtDmlFinish
         DdlResolve DdlOp
         EstTableCols PullOp
         TX_OP_ABORT_MAIN TX_OP_VERIFY_FKS TX_OP_COMMIT_HOOK TX_OP_MAT_CURSORS
         TX_OP_COMMIT_ALL TX_OP_FINISH_COMMIT TX_OP_ROLLBACK_HOOK TX_OP_WAL_HOOK
         sql-tx-needs-commit?
         sql-commit-ddl-locked!
         sql-commit-one-tx!
         sql-commit-multi-atomic!
         sql-tx-exec!
         sql-stmt-exec!
         sql-ddl-exec-staged!
         sql-ddl-exec-on-sdb!
         sql-ddl-exec!
         sql-estimate-select-ncols
         sql-stmt-pull!)

(define-const RC_OK                   : i32 0)
(define-const RC_ERROR                : i32 1)
(define-const RC_BUSY                 : i32 5)
(define-const RC_READONLY             : i32 8)
(define-const RC_INTERRUPT            : i32 9)
(define-const RC_CORRUPT              : i32 11)
(define-const RC_FULL                 : i32 13)
(define-const RC_MISUSE               : i32 21)
(define-const RC_IOERR_READ           : i32 266)
(define-const RC_IOERR_WRITE          : i32 778)
(define-const RC_BUSY_SNAPSHOT        : i32 517)
(define-const RC_CONSTRAINT_COMMITHOOK : i32 531)

(define-const TX_OP_ABORT_MAIN       : i32 0)
(define-const TX_OP_VERIFY_FKS       : i32 1)
(define-const TX_OP_COMMIT_HOOK      : i32 2)
(define-const TX_OP_MAT_CURSORS      : i32 3)
(define-const TX_OP_COMMIT_ALL       : i32 4)
(define-const TX_OP_FINISH_COMMIT    : i32 5)
(define-const TX_OP_ROLLBACK_HOOK    : i32 6)
(define-const TX_OP_WAL_HOOK         : i32 7)

;; ============================================================================
;; Effects: Multi-DB Atomic Commit Coordinator
;; ============================================================================

(define-effect (CommitHasObjMiss) -> bool #:call)
;; Clears/reads page error & errno (`clear-only` = #t clears only; otherwise takes perr & is-enospc)
(define-effect (CommitIoTakeErr [clear-only : bool] [out-perr : (Mut i32)]
                                [out-enospc : (Mut bool)]) -> Unit #:call)
;; Slot metadata for entry `i` in `sdbs[0..n-1]`: returns #t if active (`sdb != null && tx != null`)
(define-effect (CommitSlotInfo [i : u64] [out-sdb-addr : (Mut u64)] [out-has-ddl : (Mut bool)]
                               [out-is-obj : (Mut bool)]) -> bool #:call)
(define-effect (CommitOrderLess [i : u64] [j : u64]) -> bool #:call)
;; `lock` = #t acquires (`has-ddl` -> ddl-exec-lock else commit-exec-lock); #f unlocks
(define-effect (CommitLockSlot [idx : u64] [has-ddl : bool] [lock : bool]) -> Unit #:call)
;; `lock` = #t acquires obj-flush-lock; #f unlocks
(define-effect (CommitObjLockSlot [idx : u64] [lock : bool]) -> Unit #:call)
(define-effect (CommitSingleFast [idx : u64]) -> i32 #:call)
(define-effect (CommitDdlPublish [idx : u64]) -> Unit #:call)
(define-effect (CommitNotifyObj [idx : u64]) -> Unit #:call)
;; Runs `db-engine-commit-cow` on slot `idx` (handling obj-flush-lock & dirty-commits accounting)
;; Returns status: 0=ok, >0=conflict, <0=io error
(define-effect (CommitDdlCowOnce [idx : u64] [out-perr : (Mut i32)] [out-enospc : (Mut bool)]) -> i32 #:call)
;; Phase 1: begins batch (deferred/cow/mem), applies tx, appends `OptionalBox CommitBatch` to `batches`.
;; Returns `arc`: 0=ok, 1=conflict, 2=ioerr_read, 3=corrupt.
(define-effect (CommitBatchBeginApply [idx : u64] [has-ddl : bool]
                                      [batches : (Mut (Vec (OptionalBox CommitBatch)))]
                                      [out-is-def : (Mut bool)]
                                      [out-dirty : (Mut u64)]) -> i32 #:call)
;; Phase 2: publishes `batch` slot on `idx` (deferred / cow-ex / mem), adjusts dirty-commits/flusher.
;; Returns `pub-rc` (RC_OK or error code) and sets `out-notify`.
(define-effect (CommitBatchPublish [idx : u64] [is-def : bool] [dirty-before : u64]
                                   [batch : (Mut (OptionalBox CommitBatch))]
                                   [out-notify : (Mut bool)]) -> i32 #:call)

;; ============================================================================
;; Effects: Transaction, Savepoint & Statement Execution
;; ============================================================================

(define-effect (StmtSetDbError [code : i32] [msg : (Ref (Slice u8 n))] [n : u64]) -> Unit #:call)
(define-effect (StmtCheckInterrupt) -> bool #:call)
;; Syncs CoW if needed, checks page error; returns RC_OK or error code (already sets db error)
(define-effect (StmtSyncCow) -> i32 #:call)
;; Begins main + attached txs with `ro` (0 or 1); sets db error on failure
(define-effect (StmtTxBegin [ro : i32]) -> i32 #:call)
(define-effect (StmtTxOp [op : i32]) -> i32 #:call)
(define-effect (StmtTxSpPush [name : (Ref (Slice u8 n))] [n : u64] [started : bool]) -> Unit #:call)
(define-effect (StmtTxSpFind [name : (Ref (Slice u8 n))] [n : u64]) -> i32 #:call)
(define-effect (StmtTxSpIsImplicit [idx : i32]) -> bool #:call)
(define-effect (StmtTxSpPopFrom [from-idx : i32]) -> Unit #:call)
(define-effect (StmtTxSpRollbackAll [found : i32]) -> Unit #:call)

(define-effect (StmtExecDelegate [kind : i32]) -> i32 #:call)
;; `what`: 0 = db-find-attached(name), 1 = catalog-find-table-or-index(name)
(define-effect (StmtAnalyzeHas [what : i32] [name : (Ref CString)]) -> bool #:call)
(define-effect (StmtInvokeBusy [attempt : i32]) -> bool #:call)
;; Runs one locked VACUUM attempt; returns vrc (0=ok, 1=busy, <0=err) and sets `out-enospc`
(define-effect (StmtVacuumOnce [out-enospc : (Mut bool)]) -> i32 #:call)

;; SELECT / EXPLAIN effects
;; Checks if cached pipeline is present and valid; outputs `pseq0`, `cseq0`, `cgen0`
(define-effect (StmtReadPipeCheck [n-from : i32] [n-items : i32]
                                  [out-pseq0 : (Mut u64)] [out-cseq0 : (Mut u64)]
                                  [out-cgen0 : (Mut u64)]) -> bool #:call)
;; Executes cached pipeline; returns `rc` (< 0 means declined), outputs post-seq check `valid`
(define-effect (StmtReadPipeRun [pseq0 : u64] [cseq0 : u64] [cgen0 : u64]
                                [out-valid : (Mut bool)]) -> i32 #:call)
;; Reads initial sequence/gen/ddl-race/view state for wait-free SELECT
(define-effect (StmtReadInitState [check-view : bool] [view-name : (Ref CString)]
                                  [out-pseq0 : (Mut u64)] [out-cseq0 : (Mut u64)]
                                  [out-gen0 : (Mut u64)] [out-is-view : (Mut bool)]
                                  [out-ddl-raced : (Mut bool)]) -> Unit #:call)
;; Pins a read-only snapshot (`with-attached` = #t for multi-DB); returns RC_OK or error (sets db error)
(define-effect (StmtReadBeginPin [with-attached : bool]) -> i32 #:call)
;; Runs SELECT / EXPLAIN_QP / EXPLAIN; outputs `index-row-lookup`
(define-effect (StmtReadExecRun [kind : i32] [use-pinned : bool] [allow-hoist : bool]
                                [allow-scalar-idx : bool] [can-cache-pipe : bool]
                                [opt-pseq0 : u64] [out-idx-lookup : (Mut bool)]) -> i32 #:call)
;; Validates post-query optimistic seqlock (`full-check` = need-opt-validate || idx-lookup)
(define-effect (StmtReadPostSeq [full-check : bool] [pseq0 : u64] [cseq0 : u64] [gen0 : u64]) -> bool #:call)
;; Retries SELECT once on a freshly pinned MVCC snapshot
(define-effect (StmtReadRetryPin [allow-scalar-idx : bool]) -> i32 #:call)
;; Releases held/pinned catalogs & owned txs, sets db error & frees out if `rc != 0`
(define-effect (StmtReadFinish [rc : i32]) -> Unit #:call)

;; DML (INSERT / UPDATE / DELETE) effects
;; Resolves target DB/table/view: returns 1=table, 2=view (sets `out-view-name`), 0=missing, -1=bad schema
(define-effect (StmtDmlResolveTarget [out-is-temp : (Mut bool)] [out-view-name : (Mut Bytes)]) -> i32 #:call)
;; Begins autocommit write tx; returns RC_OK or error code (does NOT set db error on SQLITE_BUSY so retry works)
(define-effect (StmtDmlBeginAuto) -> i32 #:call)
;; Gets explicit tx & captures `marks` across main/temp/attached
(define-effect (StmtDmlBeginExplicit [marks : (Mut SqlStmtMarks)]) -> i32 #:call)
;; Runs bound write-plan or general CTE+exec-write
(define-effect (StmtDmlRunBody [autocommit : bool] [out-changes : (Mut i32)]
                               [out-raise-rb : (Mut bool)] [out-n-trig-txs : (Mut i32)]) -> i32 #:call)
;; Checks page-err / obj-misses after write body and upgrades `rc` if needed
(define-effect (StmtDmlCheckIoErr [rc : i32]) -> i32 #:call)
;; Commits autocommit tx (single or multi-DB trigger atomic)
(define-effect (StmtDmlCommitAuto [n-trig-txs : i32]) -> i32 #:call)
;; Frees trig txs + main auto tx and resets `out` before busy retry
(define-effect (StmtDmlRetryCleanup) -> Unit #:call)
(define-effect (StmtDmlFreeAutoTxs) -> Unit #:call)
(define-effect (StmtDmlRollbackMarks [marks : (Ref SqlStmtMarks)]) -> Unit #:call)
(define-effect (StmtDmlSetErrFromEnv [rc : i32]) -> Unit #:call)
;; Updates `last-changes`/`total-changes` or frees `out`; if `from-begin-err`, also reports `take-tx-begin-err`
(define-effect (StmtDmlFinish [changes : i32] [rc : i32] [from-begin-err : bool]) -> Unit #:call)

;; DDL target resolution & execution effects
;; `mode`: 0=schema-target(name, is-temp, create-temp), 1=table-or-view(name), 2=find-index(name), 3=find-trigger(name)
(define-effect (DdlResolve [mode : i32] [name : (Ref CString)] [is-temp : bool]
                           [create-temp : bool] [out-has-sdb : (Mut bool)]) -> i32 #:call)
;; `op`: 0=run-staged, 1=mat-and-lock, 2=flush-obj, 3=sync-obj-remote, 4=sync-cow,
;;       5=unlock, 6=attempt-once(out-b=errmsg-empty), 7=target-flags(out-u=before-ftx, out-b..),
;;       8=note-publish-if-advanced(arg-u=before-ftx)
(define-effect (DdlOp [op : i32] [arg-u : u64] [out-u : (Mut u64)]
                      [out-b1 : (Mut bool)] [out-b2 : (Mut bool)]
                      [out-b3 : (Mut bool)] [out-b4 : (Mut bool)]) -> i32 #:call)

;; Column count estimation & statement pull effects
(define-effect (EstTableCols [schema : (Ref CString)] [table : (Ref CString)] [depth : i32]) -> i32 #:call)
(define-effect (PullOp [op : i32] [arg-i : i32] [arg-u : u64] [arg-b : bool]) -> i32 #:call)

;; ============================================================================
;; Helpers
;; ============================================================================

(define-fn (stmt-err-lit! [code : i32] [b : Bytes]) -> Unit
  #:effects (StmtSetDbError)
  (let-view ([(s n) (bytes-slice b)])
    (perform StmtSetDbError code s n)))

(define-fn (sql-tx-needs-commit? [eng : (Ref DbEngine)] [tx : (Ref TxState)]
                                 [has-tx-cat : bool]) -> bool
  (or has-tx-cat
      (> (tx-write-count tx) 0)
      (> (tx-idx-write-count tx) 0)
      (> (tx-trunc-count tx) 0)
      (tx-is-stale? eng tx)))

;; ============================================================================
;; 1. Two-Phase Deadlock-Free Multi-DB Atomic Commit Coordinator
;; ============================================================================

(define-fn (sql-commit-ddl-locked! [idx : u64]) -> i32
  #:effects (CommitHasObjMiss CommitDdlCowOnce CommitDdlPublish)
  (when (perform CommitHasObjMiss) (return RC_IOERR_READ))
  (var [perr : i32 0])
  (var [is-enospc : bool #f])
  (let* ([status (perform CommitDdlCowOnce idx perr is-enospc)]
         [rc (cond
               [(= status 0) RC_OK]
               [(> status 0) RC_BUSY_SNAPSHOT]
               [(= perr 1) RC_CORRUPT]
               [is-enospc RC_FULL]
               [else RC_IOERR_WRITE])])
    (when (= rc RC_OK)
      (perform CommitDdlPublish idx))
    rc))

(define-fn (sql-commit-one-tx! [idx : u64] [has-ddl : bool] [is-obj : bool]) -> i32
  #:effects (CommitHasObjMiss CommitSingleFast CommitLockSlot CommitDdlCowOnce
             CommitDdlPublish CommitNotifyObj)
  (when (perform CommitHasObjMiss) (return RC_IOERR_READ))
  (when (not has-ddl)
    (return (perform CommitSingleFast idx)))
  (perform CommitLockSlot idx #t #t)
  (let ([rc (sql-commit-ddl-locked! idx)])
    (perform CommitLockSlot idx #t #f)
    (when (and is-obj (= rc RC_OK))
      (perform CommitNotifyObj idx))
    rc))

(define-fn (v-get-u64 [v : (Ref (Vec u64))] [i : u64]) -> u64
  (let-view ([(xs n) (vec-slice v)])
    (if (< i n) (let-view ([e (slice-at xs i)]) (deref e)) 0)))

(define-fn (v-set-u64! [v : (Mut (Vec u64))] [i : u64] [val : u64]) -> Unit
  (let-view #:mut ([(xs n) (vec-mut-slice v)])
    (when (< i n) (let-view #:mut ([e (slice-at xs i)]) (mut-set! e val)))))

(define-fn (v-get-bool [v : (Ref (Vec bool))] [i : u64]) -> bool
  (let-view ([(xs n) (vec-slice v)])
    (if (< i n) (let-view ([e (slice-at xs i)]) (deref e)) #f)))

(define-fn (v-set-bool! [v : (Mut (Vec bool))] [i : u64] [val : bool]) -> Unit
  (let-view #:mut ([(xs n) (vec-mut-slice v)])
    (when (< i n) (let-view #:mut ([e (slice-at xs i)]) (mut-set! e val)))))

(define-fn (sql-commit-multi-atomic! [n : u64]) -> i32
  #:effects (CommitHasObjMiss CommitIoTakeErr CommitSlotInfo CommitOrderLess
             CommitLockSlot CommitObjLockSlot CommitSingleFast CommitDdlCowOnce
             CommitDdlPublish CommitBatchBeginApply CommitBatchPublish CommitNotifyObj)
  (var [order : (Vec u64) (vec-new #:types (u64))])
  (var [addrs : (Vec u64) (vec-new #:types (u64))])
  (var [ddls : (Vec bool) (vec-new #:types (bool))])
  (var [objs : (Vec bool) (vec-new #:types (bool))])
  (for-index ([i n])
    (when (< (vec-len order) 16)
      (var [saddr : u64 0])
      (var [hddl : bool #f])
      (var [iobj : bool #f])
      (when (perform CommitSlotInfo i saddr hddl iobj)
        (let ([m (vec-len order)])
          (var [dup : bool #f])
          (for-index ([j m])
            (when (and (not dup) (= (v-get-u64 addrs j) saddr)) (set! dup #t)))
          (when (not dup)
            (vec-push! order i)
            (vec-push! addrs saddr)
            (vec-push! ddls hddl)
            (vec-push! objs iobj))))))
  (let ([m (vec-len order)])
    (when (= m 0) (return RC_OK))
    (when (= m 1)
      (return (sql-commit-one-tx! (v-get-u64 order 0) (v-get-bool ddls 0) (v-get-bool objs 0))))
    ;; Insertion sort `order[0..m-1]` + parallel `ddls`/`objs` by global deterministic lock order
    (loop ([i : u64 1]) #:invariant (<= i m)
      (when (< i m)
        (let ([key (v-get-u64 order i)]
              [kddl (v-get-bool ddls i)]
              [kobj (v-get-bool objs i)])
          (let ([pos (loop ([j : u64 i]) #:invariant (<= j i)
                       (if (> j 0)
                           (let* ([jm (-! j 1)]
                                  [oj (v-get-u64 order jm)])
                             (if (perform CommitOrderLess key oj)
                                 (begin
                                   (v-set-u64! order j oj)
                                   (v-set-bool! ddls j (v-get-bool ddls jm))
                                   (v-set-bool! objs j (v-get-bool objs jm))
                                   (recur jm))
                                 j))
                           j))])
            (v-set-u64! order pos key)
            (v-set-bool! ddls pos kddl)
            (v-set-bool! objs pos kobj)))
        (recur (+! i 1))))
    ;; Acquire all object-DB locks (lane then flush) BEFORE any local-DB manual lock,
    ;; so `fiber-park!` in object-DB locking never runs while holding a local `rt-manual-lock!`.
    (for-index ([k m])
      (when (v-get-bool objs k) (perform CommitLockSlot (v-get-u64 order k) (v-get-bool ddls k) #t)))
    (for-index ([k m])
      (when (v-get-bool objs k) (perform CommitObjLockSlot (v-get-u64 order k) #t)))
    (for-index ([k m])
      (when (not (v-get-bool objs k)) (perform CommitLockSlot (v-get-u64 order k) (v-get-bool ddls k) #t)))
    ;; Phase 1: Open & validate CommitBatch on EVERY DB before publishing any
    (var [batches : (Vec (OptionalBox CommitBatch)) (vec-new #:types ((OptionalBox CommitBatch)))])
    (var [is-defs : (Vec bool) (vec-new #:types (bool))])
    (var [dirties : (Vec u64) (vec-new #:types (u64))])
    (var [rc : i32 RC_OK])
    (var [d-perr : i32 0])
    (var [d-enospc : bool #f])
    (for-index ([k m])
      (when (= rc RC_OK)
        (let ([idx (v-get-u64 order k)]
              [hd  (v-get-bool ddls k)])
          (perform CommitIoTakeErr #t d-perr d-enospc)
          (var [is-def : bool #f])
          (var [dirty-b : u64 0])
          (let ([arc (perform CommitBatchBeginApply idx hd batches is-def dirty-b)])
            (vec-push! is-defs is-def)
            (vec-push! dirties dirty-b)
            (when (!= arc 0)
              (set! rc (cond [(= arc 3) RC_CORRUPT]
                             [(= arc 2) RC_IOERR_READ]
                             [else RC_BUSY_SNAPSHOT])))))))
    (when (!= rc RC_OK)
      ;; Batches owned by `batches` auto-drop on return; unlock in reverse lock order!
      (loop ([k : u64 m]) #:invariant (<= k m)
        (when (> k 0)
          (let ([km (-! k 1)])
            (when (not (v-get-bool objs km)) (perform CommitLockSlot (v-get-u64 order km) #f #f)))
          (recur (-! k 1))))
      (loop ([k : u64 m]) #:invariant (<= k m)
        (when (> k 0)
          (let ([km (-! k 1)])
            (when (v-get-bool objs km) (perform CommitObjLockSlot (v-get-u64 order km) #f)))
          (recur (-! k 1))))
      (loop ([k : u64 m]) #:invariant (<= k m)
        (when (> k 0)
          (let ([km (-! k 1)])
            (when (v-get-bool objs km) (perform CommitLockSlot (v-get-u64 order km) #f #f)))
          (recur (-! k 1))))
      (return rc))
    ;; Phase 2: Publish every validated batch & staged catalog
    (var [notifies : (Vec bool) (vec-new #:types (bool))])
    (for-index ([k m])
      (let ([idx (v-get-u64 order k)]
            [hd  (v-get-bool ddls k)]
            [id  (v-get-bool is-defs k)]
            [db  (v-get-u64 dirties k)])
        (var [notif : bool #f])
        (var [pub-rc : i32 RC_OK])
        (let-view #:mut ([(bs bn) (vec-mut-slice batches)])
          (when (< k bn)
            (let-view #:mut ([b (slice-at bs k)])
              (set! pub-rc (perform CommitBatchPublish idx id db b notif)))))
        (perform CommitIoTakeErr #t d-perr d-enospc)
        (vec-push! notifies notif)
        (if (= pub-rc RC_OK)
            (when hd (perform CommitDdlPublish idx))
            (when (= rc RC_OK) (set! rc pub-rc)))))
    ;; Release locks in reverse order, then notify object-store local publishes
    (loop ([k : u64 m]) #:invariant (<= k m)
      (when (> k 0)
        (let ([km (-! k 1)])
          (when (not (v-get-bool objs km)) (perform CommitLockSlot (v-get-u64 order km) #f #f)))
        (recur (-! k 1))))
    (loop ([k : u64 m]) #:invariant (<= k m)
      (when (> k 0)
        (let ([km (-! k 1)])
          (when (v-get-bool objs km) (perform CommitObjLockSlot (v-get-u64 order km) #f)))
        (recur (-! k 1))))
    (loop ([k : u64 m]) #:invariant (<= k m)
      (when (> k 0)
        (let ([km (-! k 1)])
          (when (v-get-bool objs km) (perform CommitLockSlot (v-get-u64 order km) #f #f)))
        (recur (-! k 1))))
    (for-index ([k m])
      (when (v-get-bool notifies k) (perform CommitNotifyObj (v-get-u64 order k))))
    rc))

;; ============================================================================
;; 2. Transaction & Savepoint State Machine (`exec-tx-stmt`)
;; ============================================================================

(define-fn (sql-tx-commit! [has-tx : bool]) -> i32
  #:effects (StmtSetDbError StmtTxOp)
  (when (not has-tx)
    (stmt-err-lit! RC_ERROR (bytes-lit "cannot commit - no transaction is active"))
    (return RC_ERROR))
  (let ([fkrc (perform StmtTxOp TX_OP_VERIFY_FKS)])
    (when (!= fkrc RC_OK) (return fkrc)))
  (when (!= (perform StmtTxOp TX_OP_COMMIT_HOOK) 0)
    (ignore (perform StmtTxOp TX_OP_ABORT_MAIN))
    (stmt-err-lit! RC_CONSTRAINT_COMMITHOOK (bytes-lit "constraint failed"))
    (return RC_CONSTRAINT_COMMITHOOK))
  (ignore (perform StmtTxOp TX_OP_MAT_CURSORS))
  (let ([rc (perform StmtTxOp TX_OP_COMMIT_ALL)])
    (when (= rc RC_BUSY_SNAPSHOT)
      (stmt-err-lit! RC_BUSY_SNAPSHOT (bytes-lit "database snapshot conflict (SSI)"))
      (return RC_BUSY_SNAPSHOT))
    (when (!= rc RC_OK)
      (ignore (perform StmtTxOp TX_OP_ABORT_MAIN))
      (stmt-err-lit! rc (bytes-lit "pager commit I/O error"))
      (return rc)))
  (ignore (perform StmtTxOp TX_OP_FINISH_COMMIT))
  RC_OK)

(define-fn (sql-tx-err-no-sp! [name : (Ref CString)]) -> Unit
  #:effects (StmtSetDbError)
  (var [msg : Bytes (bytes-lit "no such savepoint: ")])
  (let-view ([(ns nn) (cstring-view name)])
    (bytes-append-slice! msg ns nn))
  (stmt-err-lit! RC_ERROR msg))

(define-fn (sql-tx-exec! [st : (Ref SqlStatement)] [has-tx : bool] [db-readonly : bool]) -> i32
  #:effects (StmtSetDbError StmtTxBegin StmtTxOp StmtTxSpPush StmtTxSpFind
             StmtTxSpIsImplicit StmtTxSpPopFrom StmtTxSpRollbackAll)
  (let ([kind (field st kind)])
    (cond
      [(= kind STMT_BEGIN)
       (when has-tx
         (stmt-err-lit! RC_ERROR (bytes-lit "cannot start a transaction within a transaction"))
         (return RC_ERROR))
       (let ([ro : i32 (if (or (field st read-only-tx) db-readonly) 1 0)])
         (perform StmtTxBegin ro))]
      [(= kind STMT_COMMIT)
       (sql-tx-commit! has-tx)]
      [(= kind STMT_ROLLBACK)
       (when (not has-tx)
         (stmt-err-lit! RC_ERROR (bytes-lit "cannot rollback - no transaction is active"))
         (return RC_ERROR))
       (ignore (perform StmtTxOp TX_OP_ABORT_MAIN))
       RC_OK]
      [(= kind STMT_SAVEPOINT)
       (var [started : bool #f])
       (when (not has-tx)
         (let ([rc (perform StmtTxBegin (if db-readonly 1 0))])
           (when (!= rc RC_OK) (return rc)))
         (set! started #t))
       (with-view ([nm st -> savepoint-name])
         (let-view ([(ns nn) (cstring-view nm)])
           (perform StmtTxSpPush ns nn started)))
       RC_OK]
      [(= kind STMT_RELEASE)
       (let ([found (with-view ([nm st -> savepoint-name])
                      (let-view ([(ns nn) (cstring-view nm)])
                        (perform StmtTxSpFind ns nn)))])
         (when (< found 0)
           (with-view ([nm st -> savepoint-name]) (sql-tx-err-no-sp! nm))
           (return RC_ERROR))
         (when (and (= found 0) (perform StmtTxSpIsImplicit 0) has-tx)
           (return (sql-tx-commit! #t)))
         (perform StmtTxSpPopFrom found)
         RC_OK)]
      [(= kind STMT_ROLLBACK_TO)
       (let ([found (with-view ([nm st -> savepoint-name])
                      (let-view ([(ns nn) (cstring-view nm)])
                        (perform StmtTxSpFind ns nn)))])
         (when (< found 0)
           (with-view ([nm st -> savepoint-name]) (sql-tx-err-no-sp! nm))
           (return RC_ERROR))
         (when (< found 2147483647) (perform StmtTxSpPopFrom (+! found 1)))
         (ignore (perform StmtTxOp TX_OP_MAT_CURSORS))
         (perform StmtTxSpRollbackAll found)
         RC_OK)]
      [else RC_ERROR])))

;; ============================================================================
;; 3. Top-Level Statement Execution Dispatcher (`execute-stmt-ex-inner`)
;; ============================================================================

(define-fn (stmt-is-ddl? [kind : i32]) -> bool
  (or (= kind STMT_CREATE_TABLE) (= kind STMT_DROP_TABLE)
      (= kind STMT_CREATE_INDEX) (= kind STMT_DROP_INDEX)
      (= kind STMT_CREATE_TRIGGER) (= kind STMT_DROP_TRIGGER)
      (= kind STMT_CREATE_VIEW) (= kind STMT_DROP_VIEW)
      (= kind STMT_ALTER_ADD_COL) (= kind STMT_ALTER_RENAME_TABLE)
      (= kind STMT_ALTER_RENAME_COL) (= kind STMT_ALTER_DROP_COL)
      (= kind STMT_ALTER_COL) (= kind STMT_ALTER_ADD_CONSTRAINT)
      (= kind STMT_ALTER_DROP_CONSTRAINT) (= kind STMT_ALTER_TABLE_OPT)
      (= kind STMT_CREATE_TYPE) (= kind STMT_DROP_TYPE)
      (= kind STMT_ALTER_TYPE)))

(define-fn (stmt-is-branch? [kind : i32]) -> bool
  (or (= kind STMT_CREATE_BRANCH) (= kind STMT_DROP_BRANCH)
      (= kind STMT_USE_BRANCH) (= kind STMT_RESET_BRANCH)
      (= kind STMT_PROMOTE_BRANCH) (= kind STMT_MERGE_BRANCH)
      (= kind STMT_CREATE_SNAPSHOT) (= kind STMT_DROP_SNAPSHOT)))

(define-fn (stmt-is-tx? [kind : i32]) -> bool
  (or (= kind STMT_BEGIN) (= kind STMT_COMMIT) (= kind STMT_ROLLBACK)
      (= kind STMT_SAVEPOINT) (= kind STMT_RELEASE) (= kind STMT_ROLLBACK_TO)))

(define-fn (sql-stmt-exec-analyze! [st : (Ref SqlStatement)]) -> i32
  #:effects (StmtSetDbError StmtAnalyzeHas)
  (with-view ([sc st -> schema-name] [tb st -> table-name])
    (if (not (cstring-null? sc))
        (when (and (not (let-view ([(cs cn) (cstring-view sc)]) (slice-eq-ci-lit? cs cn "main")))
                   (not (perform StmtAnalyzeHas 0 sc)))
          (var [msg : Bytes (bytes-lit "unknown database ")])
          (let-view ([(ss sn) (cstring-view sc)]) (bytes-append-slice! msg ss sn))
          (stmt-err-lit! RC_ERROR msg)
          (return RC_ERROR))
        (when (and (not (cstring-null? tb))
                   (not (let-view ([(ts tn) (cstring-view tb)])
                          (slice-match-ci ts tn
                            [("main" "sqlite_schema" "sqlite_master" "sqlite_temp_schema" "sqlite_temp_master") #t]
                            [else #f])))
                   (not (perform StmtAnalyzeHas 0 tb))
                   (not (perform StmtAnalyzeHas 1 tb)))
          (var [msg : Bytes (bytes-lit "no such table: ")])
          (let-view ([(ts tn) (cstring-view tb)]) (bytes-append-slice! msg ts tn))
          (stmt-err-lit! RC_ERROR msg)
          (return RC_ERROR))))
  RC_OK)

(define-fn (sql-stmt-exec-reindex! [st : (Ref SqlStatement)] [db-readonly : bool]) -> i32
  #:effects (StmtSetDbError StmtAnalyzeHas)
  (when db-readonly
    (stmt-err-lit! RC_READONLY (bytes-lit "attempt to write a readonly database"))
    (return RC_READONLY))
  (with-view ([sc st -> schema-name] [tb st -> table-name])
    (if (not (cstring-null? sc))
        (begin
          (when (and (not (let-view ([(cs cn) (cstring-view sc)])
                            (slice-match-ci cs cn [("main" "temp") #t] [else #f])))
                     (not (perform StmtAnalyzeHas 0 sc)))
            (var [msg : Bytes (bytes-lit "unknown database ")])
            (let-view ([(ss sn) (cstring-view sc)]) (bytes-append-slice! msg ss sn))
            (stmt-err-lit! RC_ERROR msg)
            (return RC_ERROR))
          (when (and (not (cstring-null? tb))
                     (not (perform StmtAnalyzeHas 1 tb)))
            (stmt-err-lit! RC_ERROR (bytes-lit "unable to identify the object to be reindexed"))
            (return RC_ERROR)))
        (when (and (not (cstring-null? tb))
                   (not (let-view ([(ts tn) (cstring-view tb)])
                          (slice-match-ci ts tn [("binary" "nocase" "rtrim") #t] [else #f])))
                   (not (perform StmtAnalyzeHas 2 tb))
                   (not (perform StmtAnalyzeHas 1 tb)))
          (stmt-err-lit! RC_ERROR (bytes-lit "unable to identify the object to be reindexed"))
          (return RC_ERROR))))
  RC_OK)

(define-fn (sql-stmt-exec-vacuum! [has-tx : bool] [db-readonly : bool]) -> i32
  #:effects (StmtSetDbError StmtCheckInterrupt StmtInvokeBusy StmtVacuumOnce)
  (when db-readonly
    (stmt-err-lit! RC_READONLY (bytes-lit "attempt to write a readonly database"))
    (return RC_READONLY))
  (when has-tx
    (stmt-err-lit! RC_ERROR (bytes-lit "cannot VACUUM from within a transaction"))
    (return RC_ERROR))
  (var [attempt : i32 0])
  (loop ()
    (when (perform StmtCheckInterrupt)
      (stmt-err-lit! RC_INTERRUPT (bytes-lit "interrupted"))
      (return RC_INTERRUPT))
    (var [is-enospc : bool #f])
    (let ([vrc (perform StmtVacuumOnce is-enospc)])
      (cond
        [(= vrc 0) (return RC_OK)]
        [(= vrc 1)
         (let ([a attempt])
           (set! attempt (+ attempt 1))
           (when (perform StmtInvokeBusy a) (recur)))
         (stmt-err-lit! RC_BUSY (bytes-lit "cannot VACUUM while other snapshots are active"))
         (return RC_BUSY)]
        [else
         (let ([erc (if is-enospc RC_FULL RC_IOERR_WRITE)])
           (stmt-err-lit! erc (if is-enospc (bytes-lit "database or disk is full") (bytes-lit "VACUUM failed")))
           (return erc))]))))

(define-fn (sql-stmt-exec-read! [st : (Ref SqlStatement)] [has-tx : bool]
                                [has-multi-db : bool] [has-cached-pipe : bool]
                                [has-progress : bool] [has-colls : bool]
                                [has-udfs : bool]) -> i32
  #:effects (StmtReadPipeCheck StmtReadPipeRun StmtReadInitState StmtReadBeginPin
             StmtReadExecRun StmtReadPostSeq StmtReadRetryPin StmtReadFinish)
  (let ([kind (field st kind)])
    ;; 1) Cached pipeline fast path for autocommit single-DB SELECT
    (when (and (= kind STMT_SELECT) (not has-tx) (not has-multi-db) has-cached-pipe)
      (var [n-from : i32 0])
      (var [n-items : i32 0])
      (var [has-core : bool #f])
      (with-view ([sel-b st -> select])
        (let-view ([(ss sn) (optional-box-view sel-b)])
          (when (> sn 0)
            (let-view ([sel (slice-at ss 0)])
              (with-view ([cs sel -> cores])
                (let-view ([(cv cn) (boxed-slice-view cs)])
                  (when (> cn 0)
                    (let-view ([c0 (slice-at cv 0)])
                      (set! has-core #t)
                      (set! n-from (trunc i32 (with-view ([fr c0 -> from]) (boxed-slice-len fr))))
                      (set! n-items (trunc i32 (with-view ([it c0 -> items]) (boxed-slice-len it))))))))))))
      (when has-core
        (var [pseq0 : u64 0])
        (var [cseq0 : u64 0])
        (var [cgen0 : u64 0])
        (when (perform StmtReadPipeCheck n-from n-items pseq0 cseq0 cgen0)
          (var [valid : bool #f])
          (let ([rc (perform StmtReadPipeRun pseq0 cseq0 cgen0 valid)])
            (when (and (>= rc 0) valid)
              (return rc))))))
    ;; 2) Snapshot / wait-free optimistic seqlock selection
    (var [use-tx : bool has-tx])
    (var [owned-tx : bool #f])
    (var [need-opt-validate : bool #f])
    (var [opt-pseq0 : u64 0])
    (var [opt-cseq0 : u64 0])
    (var [opt-gen0 : u64 0])
    (when (not has-tx)
      (if has-multi-db
          (begin
            (let ([prc (perform StmtReadBeginPin #t)])
              (when (!= prc RC_OK) (return prc)))
            (set! use-tx #t)
            (set! owned-tx #t))
          (begin
            ;; Inspect `st.select` for `single-read` and optional single FROM table name
            (var [fast-single-ro : bool #f])
            (var [check-view : bool #f])
            (var [vname : CString (cstring-null)])
            (when (= kind STMT_SELECT)
              (with-view ([sel-b st -> select])
                (let-view ([(ss sn) (optional-box-view sel-b)])
                  (when (> sn 0)
                    (let-view ([sel (slice-at ss 0)])
                      (when (field (field sel facts) single-read)
                        (set! fast-single-ro #t)
                        (with-view ([cs sel -> cores])
                          (let-view ([(cv cn) (boxed-slice-view cs)])
                            (when (> cn 0)
                              (let-view ([c0 (slice-at cv 0)])
                                (with-view ([fr c0 -> from])
                                  (let-view ([(fv fn) (boxed-slice-view fr)])
                                    (when (= fn 1)
                                      (let-view ([f0 (slice-at fv 0)])
                                        (with-view ([tn f0 -> table-name])
                                          (when (not (cstring-null? tn))
                                            (set! check-view #t)
                                            (set! vname (cstring-clone tn))))))))))))))))))
            (var [is-view : bool #f])
            (var [ddl-raced : bool #f])
            (perform StmtReadInitState check-view vname opt-pseq0 opt-cseq0 opt-gen0 is-view ddl-raced)
            (when is-view (set! fast-single-ro #f))
            (when (or (not fast-single-ro) ddl-raced)
              (if (and (= kind STMT_SELECT) (not ddl-raced))
                  (set! need-opt-validate #t)
                  (begin
                    (let ([prc (perform StmtReadBeginPin #f)])
                      (when (!= prc RC_OK) (return prc)))
                    (set! use-tx #t)
                    (set! owned-tx #t)))))))
    ;; Compute execution flags (`allow-hoist`, `allow-scalar-index`, `can-cache-pipe`)
    (let* ([allow-hoist (or (= kind STMT_SELECT) (= kind STMT_EXPLAIN_QP))]
           [allow-scalar-idx
            (and (= kind STMT_SELECT) (not has-multi-db) (not has-progress) (not has-colls)
                 (or need-opt-validate owned-tx (and use-tx (not has-udfs))))]
           [can-cache-pipe
            (and (= kind STMT_SELECT) (not use-tx) (not has-multi-db)
                 (with-view ([sel-b st -> select])
                   (let-view ([(ss sn) (optional-box-view sel-b)])
                     (and (> sn 0)
                          (let-view ([sel (slice-at ss 0)])
                            (and (= (with-view ([ct sel -> ctes]) (boxed-slice-len ct)) 0)
                                 (= (with-view ([cs sel -> cores]) (boxed-slice-len cs)) 1)
                                 (box-empty? (field sel limit-expr))
                                 (box-empty? (field sel offset-expr))
                                 (= (with-view ([ob sel -> order-by]) (boxed-slice-len ob)) 0)))))))])
      (var [idx-lookup : bool #f])
      (var [rc : i32 (perform StmtReadExecRun kind use-tx allow-hoist allow-scalar-idx
                                              can-cache-pipe opt-pseq0 idx-lookup)])
      (when (not use-tx)
        (let ([need-retry (perform StmtReadPostSeq (or need-opt-validate idx-lookup)
                                                   opt-pseq0 opt-cseq0 opt-gen0)])
          (when need-retry
            (let ([retry-scalar (and (not has-multi-db) (not has-progress) (not has-colls))])
              (set! rc (perform StmtReadRetryPin retry-scalar))))))
      (perform StmtReadFinish rc)
      rc)))

(define-fn (sql-stmt-exec-dml! [st : (Ref SqlStatement)] [has-tx : bool]
                               [db-readonly : bool] [has-busy-cb : bool]) -> i32
  #:effects (StmtSetDbError StmtTxOp StmtInvokeBusy StmtDmlResolveTarget StmtDmlBeginAuto
             StmtDmlBeginExplicit StmtDmlRunBody StmtDmlCheckIoErr StmtDmlCommitAuto
             StmtDmlRetryCleanup StmtDmlFreeAutoTxs StmtDmlRollbackMarks
             StmtDmlSetErrFromEnv StmtDmlFinish)
  (var [target-is-temp : bool #f])
  (var [view-name : Bytes (bytes-empty)])
  (let ([tr (perform StmtDmlResolveTarget target-is-temp view-name)])
    (when (< tr 0)
      (var [msg : Bytes (bytes-lit "unknown database ")])
      (with-view ([sc st -> schema-name])
        (let-view ([(ss sn) (cstring-view sc)]) (bytes-append-slice! msg ss sn)))
      (stmt-err-lit! RC_ERROR msg)
      (return RC_ERROR))
    (when (= tr 2)
      (var [msg : Bytes (bytes-lit "cannot modify ")])
      (let-view ([(vs vn) (bytes-slice view-name)]) (bytes-append-slice! msg vs vn))
      (let ([tail (bytes-lit " because it is a view")])
        (let-view ([(ts tn) (bytes-slice tail)]) (bytes-append-slice! msg ts tn)))
      (stmt-err-lit! RC_ERROR msg)
      (return RC_ERROR))
    (when (= tr 0)
      (var [msg : Bytes (bytes-lit "no such table: ")])
      (with-view ([sc st -> schema-name] [tb st -> table-name])
        (when (not (cstring-null? sc))
          (let-view ([(ss sn) (cstring-view sc)]) (bytes-append-slice! msg ss sn))
          (bytes-push! msg 46))
        (let-view ([(ts tn) (cstring-view tb)]) (bytes-append-slice! msg ts tn)))
      (stmt-err-lit! RC_ERROR msg)
      (return RC_ERROR)))
  (when (and db-readonly (not target-is-temp))
    (stmt-err-lit! RC_READONLY (bytes-lit "attempt to write a readonly database"))
    (return RC_READONLY))
  (let ([autocommit (not has-tx)])
    (when (not autocommit)
      (ignore (perform StmtTxOp TX_OP_MAT_CURSORS)))
    (var [marks : SqlStmtMarks (sql-stmt-marks-new)])
    (var [attempt : i32 0])
    (loop ()
      (if autocommit
          (let ([brc (perform StmtDmlBeginAuto)])
            (when (!= brc RC_OK)
              (when (and (= brc RC_BUSY) has-busy-cb)
                (let ([a attempt])
                  (set! attempt (+ attempt 1))
                  (when (perform StmtInvokeBusy a) (recur))))
              (perform StmtDmlFinish 0 brc #t)
              (return brc)))
          (begin
            (sql-stmt-marks-clear! marks)
            (let ([brc (perform StmtDmlBeginExplicit marks)])
              (when (!= brc RC_OK)
                (perform StmtDmlFinish 0 brc #t)
                (return brc)))))
      (var [changes : i32 0])
      (var [raise-rb : bool #f])
      (var [n-trig-txs : i32 1])
      (var [rc : i32 (perform StmtDmlRunBody autocommit changes raise-rb n-trig-txs)])
      (set! rc (perform StmtDmlCheckIoErr rc))
      (if autocommit
          (begin
            (if (= rc RC_OK)
                (if (!= (perform StmtTxOp TX_OP_COMMIT_HOOK) 0)
                    (begin
                      (set! rc RC_CONSTRAINT_COMMITHOOK)
                      (ignore (perform StmtTxOp TX_OP_ROLLBACK_HOOK))
                      (stmt-err-lit! rc (bytes-lit "constraint failed")))
                    (begin
                      (set! rc (perform StmtDmlCommitAuto n-trig-txs))
                      (when (and (= rc RC_BUSY_SNAPSHOT) has-busy-cb)
                        (let ([a attempt])
                          (set! attempt (+ attempt 1))
                          (when (perform StmtInvokeBusy a)
                            (perform StmtDmlRetryCleanup)
                            (recur))))
                      (cond
                        [(= rc RC_BUSY_SNAPSHOT)
                         (stmt-err-lit! rc (bytes-lit "database snapshot conflict"))]
                        [(= rc RC_FULL)
                         (stmt-err-lit! rc (bytes-lit "database or disk is full"))]
                        [(!= rc RC_OK)
                         (stmt-err-lit! rc (bytes-lit "pager commit I/O error"))]
                        [else
                         (ignore (perform StmtTxOp TX_OP_WAL_HOOK))])))
                (perform StmtDmlSetErrFromEnv rc))
            (perform StmtDmlFreeAutoTxs))
          (when (!= rc RC_OK)
            (if raise-rb
                (ignore (perform StmtTxOp TX_OP_ABORT_MAIN))
                (perform StmtDmlRollbackMarks marks))
            (perform StmtDmlSetErrFromEnv rc)))
      (perform StmtDmlFinish changes rc #f)
      (return rc))))

(define-fn (sql-stmt-exec! [st : (Ref SqlStatement)]
                           [has-sdb : bool] [is-cow : bool] [has-tx : bool]
                           [db-readonly : bool] [has-multi-db : bool]
                           [has-cached-pipe : bool] [has-progress : bool]
                           [has-colls : bool] [has-udfs : bool]
                           [has-busy-cb : bool]) -> i32
  #:effects (StmtSetDbError StmtCheckInterrupt StmtSyncCow StmtTxBegin StmtTxOp
             StmtTxSpPush StmtTxSpFind StmtTxSpIsImplicit StmtTxSpPopFrom StmtTxSpRollbackAll
             StmtExecDelegate StmtAnalyzeHas StmtInvokeBusy StmtVacuumOnce
             StmtReadPipeCheck StmtReadPipeRun StmtReadInitState StmtReadBeginPin
             StmtReadExecRun StmtReadPostSeq StmtReadRetryPin StmtReadFinish
             StmtDmlResolveTarget StmtDmlBeginAuto StmtDmlBeginExplicit StmtDmlRunBody
             StmtDmlCheckIoErr StmtDmlCommitAuto StmtDmlRetryCleanup StmtDmlFreeAutoTxs
             StmtDmlRollbackMarks StmtDmlSetErrFromEnv StmtDmlFinish)
  (when (not has-sdb)
    (stmt-err-lit! RC_MISUSE (bytes-lit "database handle is not open"))
    (return RC_MISUSE))
  (when (perform StmtCheckInterrupt)
    (stmt-err-lit! RC_INTERRUPT (bytes-lit "interrupted"))
    (return RC_INTERRUPT))
  (when (and is-cow (not has-tx))
    (let ([src (perform StmtSyncCow)])
      (when (!= src RC_OK) (return src))))
  (let ([kind (field st kind)])
    (cond
      [(stmt-is-tx? kind) (sql-tx-exec! st has-tx db-readonly)]
      [(or (stmt-is-ddl? kind) (= kind STMT_ATTACH) (= kind STMT_DETACH)
           (= kind STMT_PRAGMA) (stmt-is-branch? kind))
       (perform StmtExecDelegate kind)]
      [(= kind STMT_ANALYZE) (sql-stmt-exec-analyze! st)]
      [(= kind STMT_REINDEX) (sql-stmt-exec-reindex! st db-readonly)]
      [(= kind STMT_VACUUM) (sql-stmt-exec-vacuum! has-tx db-readonly)]
      [(or (= kind STMT_SELECT) (= kind STMT_EXPLAIN_QP) (= kind STMT_EXPLAIN))
       (sql-stmt-exec-read! st has-tx has-multi-db has-cached-pipe has-progress has-colls has-udfs)]
      [(or (= kind STMT_INSERT) (= kind STMT_UPDATE) (= kind STMT_DELETE))
       (sql-stmt-exec-dml! st has-tx db-readonly has-busy-cb)]
      [else RC_ERROR])))

;; ============================================================================
;; 4. DDL Target Resolution & Publication Coordinator (`exec-ddl*`)
;; ============================================================================

(define-fn (stmt-is-extended-alter? [kind : i32]) -> bool
  (or (= kind STMT_ALTER_DROP_COL) (= kind STMT_ALTER_COL)
      (= kind STMT_ALTER_ADD_CONSTRAINT) (= kind STMT_ALTER_DROP_CONSTRAINT)
      (= kind STMT_ALTER_TABLE_OPT) (= kind STMT_CREATE_TYPE)
      (= kind STMT_DROP_TYPE) (= kind STMT_ALTER_TYPE)))

(define-fn (ddl-err-name! [prefix : Bytes] [c : (Ref CString)]) -> Unit
  #:effects (StmtSetDbError)
  (var [msg : Bytes prefix])
  (let-view ([(s n) (cstring-view c)]) (bytes-append-slice! msg s n))
  (stmt-err-lit! RC_ERROR msg))

(define-fn (ddl-err-qual! [prefix : Bytes] [sc : (Ref CString)] [tb : (Ref CString)]) -> Unit
  #:effects (StmtSetDbError)
  (var [msg : Bytes prefix])
  (let-view ([(ss sn) (cstring-view sc)]) (bytes-append-slice! msg ss sn))
  (bytes-push! msg 46)
  (let-view ([(ts tn) (cstring-view tb)]) (bytes-append-slice! msg ts tn))
  (stmt-err-lit! RC_ERROR msg))

(define-fn (sql-ddl-exec-staged! [has-db-tx : bool] [db-tx-ro : bool]) -> i32
  #:effects (StmtSetDbError DdlOp)
  (when (and has-db-tx db-tx-ro)
    (stmt-err-lit! RC_READONLY (bytes-lit "attempt to write a readonly database"))
    (return RC_READONLY))
  (var [du : u64 0]) (var [b1 : bool #f]) (var [b2 : bool #f]) (var [b3 : bool #f]) (var [b4 : bool #f])
  (perform DdlOp 0 0 du b1 b2 b3 b4))

(define-fn (sql-ddl-exec-on-sdb! [has-db-tx : bool] [db-readonly : bool] [db-tx-ro : bool]
                                 [target-is-temp : bool] [is-obj : bool] [is-cow : bool]
                                 [target-tx-ro : bool]) -> i32
  #:effects (StmtSetDbError DdlOp)
  (when (and db-readonly (not target-is-temp))
    (stmt-err-lit! RC_READONLY (bytes-lit "attempt to write a readonly database"))
    (return RC_READONLY))
  (when has-db-tx
    (return (sql-ddl-exec-staged! has-db-tx db-tx-ro)))
  (when target-tx-ro
    (stmt-err-lit! RC_READONLY (bytes-lit "attempt to write a readonly database"))
    (return RC_READONLY))
  (var [du : u64 0]) (var [b1 : bool #f]) (var [b2 : bool #f]) (var [b3 : bool #f]) (var [b4 : bool #f])
  (ignore (perform DdlOp 1 0 du b1 b2 b3 b4))
  (when is-obj
    (let ([flrc (perform DdlOp 2 0 du b1 b2 b3 b4)])
      (when (!= flrc RC_OK)
        (stmt-err-lit! flrc (bytes-lit "failed to flush deferred object commits before DDL"))
        (ignore (perform DdlOp 5 0 du b1 b2 b3 b4))
        (return flrc)))
    (let ([syrc (perform DdlOp 3 0 du b1 b2 b3 b4)])
      (when (!= syrc RC_OK)
        (stmt-err-lit! syrc (bytes-lit "failed to sync remote object state before DDL"))
        (ignore (perform DdlOp 5 0 du b1 b2 b3 b4))
        (return syrc))))
  (when (and is-cow (not is-obj))
    (ignore (perform DdlOp 4 0 du b1 b2 b3 b4)))
  (var [rc : i32 RC_OK])
  (loop ([attempt : i32 0]) #:invariant (and (>= attempt 0) (<= attempt 4))
    (when (< attempt 4)
      (var [errmsg-empty : bool #f])
      (set! rc (perform DdlOp 6 0 du errmsg-empty b2 b3 b4))
      (if (= rc RC_BUSY_SNAPSHOT)
          (begin
            (if is-obj
                (ignore (perform DdlOp 3 0 du b1 b2 b3 b4))
                (when is-cow (ignore (perform DdlOp 4 0 du b1 b2 b3 b4))))
            (when (= attempt 3)
              (stmt-err-lit! rc (bytes-lit "database snapshot conflict")))
            (recur (+! attempt 1)))
          (when (and (!= rc RC_OK) errmsg-empty)
            (stmt-err-lit! rc (bytes-lit "schema commit failed"))))))
  (ignore (perform DdlOp 5 0 du b1 b2 b3 b4))
  rc)

(define-fn (sql-ddl-exec! [st : (Ref SqlStatement)] [has-db-tx : bool]
                          [db-readonly : bool] [db-tx-ro : bool]) -> i32
  #:effects (StmtSetDbError DdlResolve DdlOp)
  (let ([kind (field st kind)])
    (var [has-sdb : bool #f])
    (cond
      [(or (= kind STMT_CREATE_TABLE) (= kind STMT_CREATE_TRIGGER) (= kind STMT_CREATE_VIEW))
       (with-view ([sc st -> schema-name])
         (let ([r (perform DdlResolve 0 sc (field st is-temp) #t has-sdb)])
           (when (or (<= r 0) (not has-sdb))
             (if (cstring-null? sc)
                 (stmt-err-lit! RC_ERROR (bytes-lit "unknown database temp"))
                 (ddl-err-name! (bytes-lit "unknown database ") sc))
             (return RC_ERROR))))]
      [(= kind STMT_CREATE_INDEX)
       (with-view ([sc st -> schema-name] [tb st -> table-name])
         (if (not (cstring-null? sc))
             (let ([r (perform DdlResolve 0 sc #f #f has-sdb)])
               (when (or (<= r 0) (not has-sdb))
                 (ddl-err-name! (bytes-lit "unknown database ") sc)
                 (return RC_ERROR)))
             (ignore (perform DdlResolve 1 tb #f #f has-sdb))))]
      [(or (= kind STMT_DROP_TABLE) (= kind STMT_ALTER_ADD_COL)
           (= kind STMT_ALTER_RENAME_TABLE) (= kind STMT_ALTER_RENAME_COL)
           (stmt-is-extended-alter? kind))
       (with-view ([sc st -> schema-name] [tb st -> table-name])
         (if (not (cstring-null? sc))
             (let ([r (perform DdlResolve 0 sc #f #f has-sdb)])
               (when (< r 0)
                 (ddl-err-name! (bytes-lit "unknown database ") sc)
                 (return RC_ERROR))
               (when (= r 0)
                 (when (and (= kind STMT_DROP_TABLE) (field st if-exists)) (return RC_OK))
                 (ddl-err-qual! (bytes-lit "no such table: ") sc tb)
                 (return RC_ERROR)))
             (ignore (perform DdlResolve 1 tb #f #f has-sdb))))]
      [(= kind STMT_DROP_VIEW)
       (with-view ([sc st -> schema-name] [tb st -> table-name])
         (if (not (cstring-null? sc))
             (let ([r (perform DdlResolve 0 sc #f #f has-sdb)])
               (when (< r 0)
                 (ddl-err-name! (bytes-lit "unknown database ") sc)
                 (return RC_ERROR))
               (when (= r 0)
                 (when (field st if-exists) (return RC_OK))
                 (ddl-err-qual! (bytes-lit "no such view: ") sc tb)
                 (return RC_ERROR)))
             (ignore (perform DdlResolve 1 tb #f #f has-sdb))))]
      [(= kind STMT_DROP_INDEX)
       (with-view ([sc st -> schema-name] [ix st -> index-name])
         (if (not (cstring-null? sc))
             (let ([r (perform DdlResolve 0 sc #f #f has-sdb)])
               (when (< r 0)
                 (ddl-err-name! (bytes-lit "unknown database ") sc)
                 (return RC_ERROR))
               (when (= r 0)
                 (when (field st if-exists) (return RC_OK))
                 (ddl-err-name! (bytes-lit "no such index: ") ix)
                 (return RC_ERROR)))
             (ignore (perform DdlResolve 2 ix #f #f has-sdb))))]
      [(= kind STMT_DROP_TRIGGER)
       (with-view ([sc st -> schema-name] [ix st -> index-name])
         (if (not (cstring-null? sc))
             (let ([r (perform DdlResolve 0 sc #f #f has-sdb)])
               (when (< r 0)
                 (ddl-err-name! (bytes-lit "unknown database ") sc)
                 (return RC_ERROR))
               (when (= r 0)
                 (when (field st if-exists) (return RC_OK))
                 (ddl-err-name! (bytes-lit "no such trigger: ") ix)
                 (return RC_ERROR)))
             (ignore (perform DdlResolve 3 ix #f #f has-sdb))))]
      [else (void)])
    (var [before-ftx : u64 0])
    (var [is-temp : bool #f])
    (var [is-obj : bool #f])
    (var [is-cow : bool #f])
    (var [target-tx-ro : bool #f])
    (ignore (perform DdlOp 7 0 before-ftx is-temp is-obj is-cow target-tx-ro))
    (let ([drc (sql-ddl-exec-on-sdb! has-db-tx db-readonly db-tx-ro is-temp is-obj is-cow target-tx-ro)])
      (when (and (= drc RC_OK) is-obj (not has-db-tx))
        (var [du : u64 0]) (var [b1 : bool #f]) (var [b2 : bool #f]) (var [b3 : bool #f]) (var [b4 : bool #f])
        (ignore (perform DdlOp 8 before-ftx du b1 b2 b3 b4)))
      drc)))

;; ============================================================================
;; 5. SELECT Column Count Estimation & Statement Pull State Machine
;; ============================================================================

(define-fn (cstr-ci-eq-cstr? [a : (Ref CString)] [b : (Ref CString)]) -> bool
  (let-view ([(as an) (cstring-view a)]
             [(bs bn) (cstring-view b)])
    (and (= an bn) (= (slice-cmp-nocase as bs an) 0))))

(define-fn (slice-ci-eq-lit? [s : (Ref (Slice u8 n))] [n : u64] [lit : Bytes]) -> bool
  (let-view ([(ls ln) (bytes-slice lit)])
    (and (= n ln) (= (slice-cmp-nocase s ls n) 0))))

(define-fn (est-find-cte-cols [ctes : (Ref (Slice SqlCte n))] [n : u64]
                              [name : (Ref CString)]
                              [outer-ctes : (Ref (Slice SqlCte on))] [on : u64]
                              [depth : i32] [out-found : (Mut bool)]) -> i32
  #:effects (EstTableCols)
  (loop ([k : u64 n]) #:invariant (<= k n)
    (if (> k 0)
        (let ([idx (-! k 1)])
          (let-view ([cd (slice-at ctes idx)])
            (if (with-view ([cn cd -> name]) (cstr-ci-eq-cstr? cn name))
                (begin
                  (mut-set! out-found #t)
                  (let ([nc (with-view ([cs cd -> cols]) (boxed-slice-len cs))])
                    (if (> nc 0)
                        (trunc i32 nc)
                        (with-view ([qb cd -> query])
                          (let-view ([(qs qn) (optional-box-view qb)])
                            (if (> qn 0)
                                (let-view ([q (slice-at qs 0)])
                                  (sql-estimate-select-ncols q outer-ctes on (+ depth 1)))
                                0))))))
                (recur idx))))
        0)))

(define-fn (sql-estimate-select-ncols [s : (Ref SqlSelect)]
                                      [outer-ctes : (Ref (Slice SqlCte on))] [on : u64]
                                      [depth : i32]) -> i32
  #:effects (EstTableCols)
  (when (> depth 32) (return 0))
  (with-view ([cores s -> cores] [s-ctes s -> ctes])
    (let-view ([(cv cn) (boxed-slice-view cores)]
               [(scv scn) (boxed-slice-view s-ctes)])
      (when (= cn 0) (return 0))
      (let-view ([c (slice-at cv 0)])
        (when (field c is-values)
          (return
            (with-view ([vr c -> val-rows])
              (let-view ([(vs vn) (boxed-slice-view vr)])
                (if (> vn 0)
                    (let-view ([r0 (slice-at vs 0)]) (trunc i32 (boxed-slice-len r0)))
                    0)))))
        (var [total : i32 0])
        (with-view ([items c -> items] [froms c -> from])
          (let-view ([(iv in) (boxed-slice-view items)]
                     [(fv fn) (boxed-slice-view froms)])
            (for-index ([i in])
              (let-view ([it (slice-at iv i)])
                (if (not (field it is-star))
                    (set! total (+ total 1))
                    (for-index ([f fn])
                      (let-view ([fi (slice-at fv f)])
                        (let ([tbl-match
                               (with-view ([stbl it -> star-tbl] [al fi -> alias]
                                           [tn fi -> table-name] [te fi -> tvf-expr])
                                 (if (cstring-null? stbl)
                                     #t
                                     (cond
                                       [(not (cstring-null? al)) (cstr-ci-eq-cstr? al stbl)]
                                       [(not (box-empty? te))
                                        (let-view ([(ss sn) (cstring-view stbl)])
                                          (slice-eq-ci-lit? ss sn "unnest"))]
                                       [(not (cstring-null? tn)) (cstr-ci-eq-cstr? tn stbl)]
                                       [else #f])))])
                          (when tbl-match
                            (var [fcols : i32 0])
                            (with-view ([sq fi -> subq] [te fi -> tvf-expr]
                                        [tn fi -> table-name] [sc fi -> schema-name])
                              (cond
                                [(not (box-empty? sq))
                                 (let-view ([(qs qn) (optional-box-view sq)])
                                   (when (> qn 0)
                                     (let-view ([q (slice-at qs 0)])
                                       (set! fcols (sql-estimate-select-ncols q scv scn (+ depth 1))))))]
                                [(not (box-empty? te))
                                 (set! fcols 1)]
                                [(not (cstring-null? tn))
                                 (var [found-cte : bool #f])
                                 (let ([c1 (est-find-cte-cols scv scn tn outer-ctes on depth found-cte)])
                                   (if found-cte
                                       (set! fcols c1)
                                       (let ([c2 (est-find-cte-cols outer-ctes on tn outer-ctes on depth found-cte)])
                                         (if found-cte
                                             (set! fcols c2)
                                             (cond
                                               [(field fi is-tvf)
                                                (let-view ([(ts tnl) (cstring-view tn)])
                                                  (set! fcols (br-tvf-estimated-ncols ts tnl)))]
                                               [(let-view ([(ts tnl) (cstring-view tn)])
                                                  (slice-match-ci ts tnl
                                                    ["sqlite_master"      #t]
                                                    ["sqlite_schema"      #t]
                                                    ["sqlite_temp_master" #t]
                                                    ["sqlite_temp_schema" #t]
                                                    [else                 #f]))
                                                (set! fcols 5)]
                                               [else
                                                (set! fcols (perform EstTableCols sc tn depth))])))))]
                                [else (void)]))
                            (let ([nu (trunc i32 (with-view ([uc fi -> using-cols]) (boxed-slice-len uc)))]
                                  [no-stbl (with-view ([stbl it -> star-tbl]) (cstring-null? stbl))])
                              (when (and (> f 0) no-stbl (> nu 0) (>= fcols nu))
                                (set! fcols (- fcols nu))))
                            (set! total (+ total fcols)))))))))))
        total))))

(define-fn (sql-stmt-pull! [kind : i32] [has-lit : bool] [executed : bool] [has-tx : bool]
                           [ungrouped-agg : bool] [pragma-name : (Ref (Slice u8 pn))] [pn : u64]
                           [scan-budget : u64] [has-budget : bool]) -> i32
  #:effects (PullOp)
  (if (not executed)
      (begin
        (when (!= (perform PullOp 0 0 0 #f) 0)
          (return (perform PullOp 1 0 0 #f)))
        (when has-lit
          (return (perform PullOp 2 0 0 #f)))
        (let ([skip-sync
               (or has-tx
                   (and (= kind STMT_PRAGMA) (> pn 0)
                        (slice-match-ci pragma-name pn
                          ["sync_remote"  #t]
                          ["sync_ms"      #t]
                          ["max_stale_ms" #t]
                          ["branches"     #t]
                          ["snapshots"    #t]
                          [else           #f])))])
          (let ([syrc (perform PullOp 3 0 0 (not skip-sync))])
            (when (!= syrc RC_OK) (return syrc))))
        (let* ([try-plan (and (= kind STMT_SELECT) (not ungrouped-agg))]
               [point (if try-plan (perform PullOp 4 0 0 #f) 0)]
               [stream-rc (if (and try-plan (= point 0)) (perform PullOp 5 0 0 #f) 0)])
          (when (< stream-rc 0)
            (return (perform PullOp 12 0 0 #f)))
          (when try-plan
            (let ([orc (perform PullOp 6 0 0 #f)])
              (when (!= orc RC_OK) (return orc))))
          (when (= stream-rc 1)
            (return (perform PullOp 7 0 scan-budget has-budget)))
          (let ([erc (perform PullOp 8 point 0 #f)])
            (when (!= erc RC_OK) (return erc))))
        (perform PullOp 11 0 0 #f))
      (let ([st (perform PullOp 9 0 0 #f)])
        (cond
          [(< st 0) (- 0 st)]
          [(= st 1) (perform PullOp 10 0 scan-budget has-budget)]
          [else (perform PullOp 11 0 0 #t)]))))
