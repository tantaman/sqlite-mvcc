#lang bedrock/package

(package sqlite/rt
  (description "Safe Bedrock SQLite connection, statement, query, DML/DDL, UDF, admin, library, and cooperative fiber worker runtime")
  (deps bedrock/std sqlite/common sqlite/s3 sqlite/json sqlite/format sqlite/grammar sqlite/storage sqlite/search sqlite/ext sqlite/runtime sqlite/sql-core sqlite/sql-rows sqlite/sql-search sqlite/sql-plan sqlite/sql-exec sqlite/sql-write sqlite/sql-branch sqlite/sql-repl)
  (cone-excludes sqlite/ext-abi sqlite daemon)
  (unsafe (allow "rt-ffi.rkt" "sql-library.rkt" "sql-worker.rkt"))
  (effects (allow
    AggAnalyzeCountIdx AggBaseCount AggBaseFallback AggBindIndexBounds AggBoundLeaf
    AggCheckUdfMatch AggCteFallback AggDetectSearch AggHasUdf AggIdxScanBlocks AggImportMembers AggIndexStats
    AggOuterHasCol AggPrepareBound AggRecordConjunct AggResolveColFast AggRunCountedSkip
    AggRunKeys AggRunProduct AggRunRange AggRunRecords AggRunSkip AggRunTableReduction AggSetError
    AggregatePrefix BackupBeginDest BackupCommitDest BackupCopyRows BackupDdl BackupDestErrmsg
    BaseEmit BoundValue BrApplyRowOp BrCommitLock BrEvalArgText BrExecSql BrGetDbErrmsg
    BrReloadCatalog BrWallMs CacheMiss CheckScalar CheckViolation CommitBatchBeginApply
    CommitBatchPublish CommitDdlCowOnce CommitDdlPublish CommitHasObjMiss CommitIoTakeErr
    CommitLockSlot CommitNotifyObj CommitObjLockSlot CommitOrderLess CommitSingleFast
    CommitSlotInfo Conflict CorrResolveFrom CorrTableHasCol Corrupt CpBatchOp CpCommitSideOp
    CpEvalBoundExpr CpLookupColumn CpLookupKColumn CteCheckInterrupt CteCollation CteDropDirect
    CteEnqueueScope CteEvalLimitOffset CteExecCore CtePrepareDirect CtePriority CteRunDirect
    CteScopeBegin CteScopeClearView CteScopePop CteScopePublish CteScopePush CteScopeSetView
    CteSetAllowHoist CteSetEarlyStop CteSetError CteSortCompound DdlBackfillVirtualCol
    DdlBridgeAddCheck DdlBridgeAddSource DdlBridgeAlterDeps DdlBridgeCheckDropColChecks
    DdlBridgeCheckDropColLocal DdlBridgeCheckDropColParentFk DdlBridgeCreateIndex
    DdlBridgeCreateTable DdlBridgeDropCascadeTrigs DdlBridgeDropCollectIndexes DdlBridgeDropDef
    DdlBridgeDropIndex DdlBridgeDropTable DdlBridgeDropTableFk DdlBridgeEnumAlter
    DdlBridgeEnumColMask DdlBridgeEnumCreate DdlBridgeEnumDropCat DdlBridgeEnumDropDep
    DdlBridgeEnumDropStage DdlBridgeEnumFind DdlBridgeEnumRewriteDefaults DdlBridgeEnumRewriteRows
    DdlBridgeMatIntPk DdlBridgeMissingColl DdlBridgePutDef DdlBridgeRebuildAutoindexes
    DdlBridgeRebuildIndexes DdlBridgeRekeyIntPk DdlBridgeReplStage DdlBridgeRewriteAlterCol
    DdlBridgeRewriteDropCol DdlBridgeSchemaCopy DdlBridgeUpdateTable DdlBridgeValidateRows
    DdlCatClone DdlCatFindIndex DdlCatFindTable DdlCatFindTrigger DdlCatFindView
    DdlCatFindViewSlot DdlCatRelease DdlCatSetTable DdlCatTableAt DdlCatTableCount DdlCheckFkView
    DdlEvalChecks DdlEvalGenCols DdlEvalUsing DdlMissingCollation DdlOp DdlParseTable
    DdlReleaseTable DdlResolve DdlSetError DdlSetTableId DdlStagePopIndex DdlTempFindTable
    DdlTempFindView DdlTmColMeta DdlTmColUniqDiff DdlTmFindCol DdlTmInfo DiskIO DmlAllocScopeId
    DmlCatRelease DmlCatRetain DmlCheckInterrupt DmlCheckPageErr DmlCoerceRichCol
    DmlEvalDefaultExpr DmlEvalGenExpr DmlEvalGenExprCells DmlEvalRowExpr DmlEvalRowWhere
    DmlEvalTableChecks DmlExecSelect DmlFindSeqTid DmlFireTriggers DmlFkHasChildRefs DmlFkLookup
    DmlFkParentActions DmlGetErr DmlHasTriggers DmlNonBtreeDelete DmlNonBtreeInsert DmlReplTag
    DmlScanTable DmlSetError DmlSetHasDeferredFk DmlSetLastInsertRowid DmlStageValues
    DmlTryInsertSelectSrc DmlUpdateAssign DmlUpdateHook DmlUpsertAssign DmlUpsertTargetWhere
    DmlUpsertUpdateWhere EmitKvSpan EmitValSpan EstTableCols EvSubqEvalLhs EvSubqExecSelect
    EvSubqExistsProbe EvSubqInCache EvSubqScalarEarlyStop EvSubqScalarHoist EvSubqSetAff
    EvalAggOrWin EvalCallSpecial EvalCallSpecial2 EvalResolveCol EvalSetError EvalSubq
    ExAllocScopeId ExAnalyzePkIdx ExConstIntBound ExEvalOuterExpr ExEvalRowExpr ExEvalRowWhere
    ExGetRow ExIdxFirst ExIdxKeysBatch ExIdxScanRowsOffset ExIndexFanout ExInitProjCols
    ExOuterHasCol ExPreHoist ExSelectCorrelated ExSetError ExTableScanOffset ExistsTerm ExtClockMillis
    ExtLocalOffset HoistExecSubq HoistExistsFind HoistExistsPut HoistExprKey HoistGetErr
    HoistInHas HoistInPutRows HoistScalarHas HoistScalarPut HoistSetError HoistSetSubqAff
    IcCheckOneDb IcCheckRow IcResolveTable IcSetDbError IndexRows JoinCombine JoinEstimate
    JoinFacts JoinFilter JoinIndex JoinKey JoinMerge JoinOrder JoinPrimary JoinProjected
    JoinProjection JoinRemap JoinRows JoinScan JsonCheckInterrupt KEmitKeySpan KEmitKvSpan LacksColumn MetaExpandView
    MetaLookupTableCol MetaPushTableStar MetaResolve NoImplicitRowid OrderedEmit OrderedLimits
    PlanExprKey PlanHasUdf PlanHoisted PlanOuter PragmaDbIntOp PragmaDbList PragmaFkList PragmaIndexList
    PragmaSearchInfo PragmaSetErr PragmaSpecial PragmaTableInfo PredicateId PrimaryInteger
    PrimaryRows ProbeImport ProbeInfo PullOp QpDescribeSingle QpDetectSearchAt QpOpenBaseScan
    QpPreHoist QpProbeSearchRel QpRunDpJoin QpTryMinmaxOrBestEst QpTryOrderedExplain ReadContinue
    ReadIndexSample RecordAggregate RecordConjunct RecordWindow ReplAbortTx ReplAdminOp
    ReplApplyDdl ReplApplyRow ReplBeginTx ReplCommitTx ReplReadApplied ReplTruncateTable
    RichEnumFindByName RichEnumGetInfo RichEnumLookup ScanShadow ScopeColBind SeCheckInterrupt
    SeEvalExpr SeIdxStats SearchCheckPageErr SearchDetectPredAt SearchEvalExpr SearchEvalPredArgAt
    SearchEvalWhere SearchFuncRunFts SearchFuncRunVec SearchGetRow SearchIndexMetaName
    SearchLookupIndex SearchPredMaskAt SearchPrefetchRowids SearchPrefilterScore
    SearchProbeRelPlan SearchRunFts SearchRunPrefilterScan SearchRunVec SearchRunVecRaw
    SearchSetError SearchVecInfo SelAllocScopeId SelBoundLeaf SelCheckInterrupt SelCoreCleanup
    SelCoreDpFinish SelCoreDpSetup SelCoreEmptySchema SelCoreFastPath SelCoreInitSrcs
    SelCoreLoadSrc SelCorePushWhere SelCoreSeqFinish SelCoreSeqSetup SelDpEmptySchema SelDpEndStep
    SelDpEvalDriveKey SelDpEvalResPair SelDpGetRow SelDpIdxScanOne SelDpPkMatchRow SelDpPrepStep
    SelDpScanCand SelDpStreamHashScan SelEvalExpr SelEvalRemWhere SelEvalWhere SelExprMeta
    SelGetErr SelRunPostBound SelSeqBindEquiOn SelSeqEvalHashKeys SelSeqEvalResOn SelSeqEvalTvf
    SelSeqTakeRight SelSetError SelViewExecBody SelViewHasCycle SourceOuterType SpReleaseCat
    SqlAggInterrupt SqlAuthorize SqlCollate SqlCollateSlices SqlFinalize SqlTempView SqliteFormat
    StmtAnalyzeHas StmtCheckInterrupt StmtDmlBeginAuto StmtDmlBeginExplicit StmtDmlCheckIoErr
    StmtDmlCommitAuto StmtDmlFinish StmtDmlFreeAutoTxs StmtDmlResolveTarget StmtDmlRetryCleanup
    StmtDmlRollbackMarks StmtDmlRunBody StmtDmlSetErrFromEnv StmtExecDelegate StmtInvokeBusy
    StmtReadBeginPin StmtReadExecRun StmtReadFinish StmtReadInitState StmtReadPipeCheck
    StmtReadPipeRun StmtReadPostSeq StmtReadRetryPin StmtSetDbError StmtSyncCow StmtTxBegin
    StmtTxOp StmtTxSpFind StmtTxSpIsImplicit StmtTxSpPopFrom StmtTxSpPush StmtTxSpRollbackAll
    StmtVacuumOnce TableNotFound TableRows TriggerStatement TriggerSyntax TriggerWhen
    VCompoundSrcWidth VJoinBindHash VJoinBindLookup VJoinBindNested VJoinChild VJoinUsingErr
    VcBindOutput VcBindProj VcBuildTableCols VcCheckPageErr VcClearErr VcEvalOuterExpr VcExecSubq
    VcExprMask VcFreeProj VcGetErr VcGroupFinish VcGroupLoose VcJoinBuildCols VcJoinCleanup
    VcJoinEmpty VcJoinMasks VcJoinReset VcJoinRunStream VcJoinSetBase VcJoinSetSubq
    VcMaterializeCore VcOpenBaseScan VcPreHoist VcProjMask VcProjOrderOk VcProjectJoin
    VcResolveTable VcSetError VcTermPush VcTermReset VcTryLooseSkip VcTryOrderedOffset
    VcTrySingleOrderScan WriteExpression WriteInterrupted XsAllocScopeId XsBoundLeaf
    XsCheckInterrupt XsCmpExprAff XsEvalExpr XsEvalWhere XsGetPoint XsMarkIdxRowLookup
    XsPipeCoerceBounds XsPipeDecodeStep XsSetError XsTxIdxCollect))
  (import-c (allow
    ("rt-ffi.rkt" "access" "getenv" "os_*" "sqlite_os_*" "sqlite_io_restore_page_err"
                  "sqlite_obj_*" "bedrock_epoch_reclaim" "bedrock_set_wait_hook" "bedrock_rmutex_*")
    ("sql-library.rkt" "malloc" "free" "memmove" "os_*")
    ("sql-worker.rkt" "bedrock_set_yield_hook" "bedrock_set_wait_hook" "sqlite_obj_*")))
  (exports
    (from "rt-conn.rkt"
      rt-db-errmsg-ptr rt-db-errcode rt-db-extended-errcode rt-db-extended-result-codes!
      rt-db-error-offset rt-db-changes rt-db-changes64 rt-db-total-changes
      rt-db-total-changes64 rt-db-last-insert-rowid rt-db-set-last-insert-rowid!
      rt-sqlite3-open-v2! rt-sqlite3-close! rt-sqlite3-close-v2! rt-sqlite3-txn-state
      rt-sqlite3-db-release-memory rt-sqlite3-file-control! rt-sqlite3-enable-load-extension!
      rt-sqlite3-load-extension! rt-sqlite3-db-mutex rt-sqlite3-wal-hook!
      rt-sqlite3-wal-autocheckpoint! rt-sqlite3-create-collation-v2! rt-sqlite3-trace!
      rt-sqlite3-trace-v2! rt-sqlite3-progress-handler! rt-sqlite3-set-authorizer!
      rt-sqlite3-update-hook! rt-sqlite3-commit-hook! rt-sqlite3-rollback-hook!
      rt-sqlite3-table-column-metadata! rt-sqlite3-get-autocommit rt-sqlite3-db-readonly
      rt-sqlite3-db-filename rt-sqlite3-limit! rt-sqlite3-db-config-va!
      rt-sqlite3-wal-checkpoint-v2! rt-sqlite3-interrupt! rt-sqlite3-is-interrupted
      rt-sqlite3-busy-handler! rt-sqlite3-busy-timeout! rt-sqlite3-mvcc-stats!
      rt-sqlite3-mvcc-sync-remote! rt-sqlite3-mvcc-head-etag! rt-sqlite3-mvcc-set-head-etag!
      rt-sqlite3-mvcc-head-snapshot! rt-sqlite3-mvcc-apply-remote-head!
      rt-sqlite3-mvcc-notify-etag! rt-sqlite3-mvcc-gc-objects! rt-sqlite3-mvcc-sweep-objects!)
    (from "rt-stmt.rkt"
      rt-sqlite3-backup-init-full! rt-sqlite3-backup-step-full! rt-sqlite3-backup-finish-full!
      rt-db-conn-rollback-full! rt-sqlite3-prepare-v3! rt-sqlite3-prepare-v2!
      rt-sqlite3-prepare! rt-sqlite3-reset! rt-sqlite3-finalize! rt-sqlite3-sql
      rt-sqlite3-expanded-sql rt-sqlite3-stmt-readonly rt-sqlite3-stmt-isexplain
      rt-sqlite3-stmt-busy rt-sqlite3-stmt-status! rt-sqlite3-db-handle rt-sqlite3-next-stmt
      rt-sqlite3-bind-parameter-count rt-sqlite3-bind-parameter-index
      rt-sqlite3-bind-parameter-name rt-sqlite3-clear-bindings! rt-sqlite3-bind-null!
      rt-sqlite3-bind-int! rt-sqlite3-bind-int64! rt-sqlite3-bind-double! rt-sqlite3-bind-text!
      rt-sqlite3-bind-text64! rt-sqlite3-bind-blob! rt-sqlite3-bind-blob64!
      rt-sqlite3-bind-zeroblob! rt-sqlite3-bind-zeroblob64! rt-sqlite3-bind-value!
      rt-sqlite3-bind-bool! rt-sqlite3-bind-uuid! rt-sqlite3-bind-json!
      rt-sqlite3-bind-array-json! rt-sqlite3-step! rt-sqlite3-column-count
      rt-sqlite3-data-count rt-sqlite3-column-name rt-sqlite3-column-decltype
      rt-sqlite3-column-database-name rt-sqlite3-column-table-name
      rt-sqlite3-column-origin-name rt-sqlite3-column-type rt-sqlite3-column-subtype
      rt-sqlite3-column-int rt-sqlite3-column-int64 rt-sqlite3-column-double
      rt-sqlite3-column-text! rt-sqlite3-column-text-span! rt-sqlite3-column-blob!
      rt-sqlite3-column-bytes! rt-sqlite3-column-value! rt-sqlite3-exec! rt-db-conn-commit!
      rt-db-conn-exec! rt-db-conn-is-object? rt-db-conn-is-async-commit?)
    (from "rt-admin.rkt"
      rt-sqlite3-backup-remaining rt-sqlite3-backup-pagecount rt-sqlite-rc-to-db-rc
      rt-db-repl-durable-lsn rt-db-repl-db-id rt-db-repl-slot-create! rt-db-repl-slot-get
      rt-db-repl-slot-drop! rt-db-repl-slot-advance! rt-db-repl-prune!
      rt-db-repl-snapshot-open! rt-db-repl-snapshot-lsn rt-db-repl-snapshot-next-batch!
      rt-db-repl-snapshot-close! rt-db-repl-read! rt-db-repl-applied-lsn rt-db-repl-apply!)
    (from "sql-worker.rkt"
      SqlWorker (opaque SqlWorkerStmt) sql-worker-create sql-worker-create-async sql-worker-set-time-slice!
      sql-worker-set-wake-cb! sql-worker-destroy! sql-runtime-shutdown! sql-worker-tick! sql-worker-run!
      sql-worker-yield-count sql-worker-poll! sql-worker-next-ready! sql-worker-wait-count
      sql-worker-ready-count sql-worker-io-wait-count sql-worker-run-yield-vdbe! sql-wstmt-new
      sql-wstmt-bind-null sql-wstmt-bind-int64 sql-wstmt-bind-double sql-wstmt-bind-text
      sql-wstmt-bind-blob sql-wstmt-bind-bool sql-wstmt-bind-uuid sql-wstmt-bind-json
      sql-wstmt-bind-array-json sql-wstmt-step! sql-wstmt-step-blocking! sql-wstmt-reset!
      sql-wstmt-finalize! sql-wstmt-column-count sql-wstmt-column-name sql-wstmt-column-type
      sql-wstmt-column-subtype sql-wstmt-column-bool sql-wstmt-column-uuid
      sql-wstmt-column-int64 sql-wstmt-column-double sql-wstmt-column-text
      sql-wstmt-column-blob sql-wstmt-column-bytes sql-wstmt-column-text-span))
  (entry "rt-admin.rkt"
    rt-sqlite3-backup-remaining rt-sqlite3-backup-pagecount rt-sqlite-rc-to-db-rc
    rt-db-repl-durable-lsn rt-db-repl-db-id rt-db-repl-slot-create! rt-db-repl-slot-get
    rt-db-repl-slot-drop! rt-db-repl-slot-advance! rt-db-repl-prune! rt-db-repl-snapshot-open!
    rt-db-repl-snapshot-lsn rt-db-repl-snapshot-next-batch! rt-db-repl-snapshot-close!
    rt-db-repl-read! rt-db-repl-applied-lsn rt-db-repl-apply!)
  (entry "rt-conn.rkt"
    rt-db-errmsg-ptr rt-db-errcode rt-db-extended-errcode rt-db-extended-result-codes!
    rt-db-error-offset rt-db-changes rt-db-changes64 rt-db-total-changes rt-db-total-changes64
    rt-db-last-insert-rowid rt-db-set-last-insert-rowid! rt-sqlite3-open-v2! rt-sqlite3-close!
    rt-sqlite3-close-v2! rt-sqlite3-txn-state rt-sqlite3-db-release-memory
    rt-sqlite3-file-control! rt-sqlite3-enable-load-extension! rt-sqlite3-load-extension!
    rt-sqlite3-db-mutex rt-sqlite3-wal-hook! rt-sqlite3-wal-autocheckpoint!
    rt-sqlite3-create-collation-v2! rt-sqlite3-trace! rt-sqlite3-trace-v2!
    rt-sqlite3-progress-handler! rt-sqlite3-set-authorizer! rt-sqlite3-update-hook!
    rt-sqlite3-commit-hook! rt-sqlite3-rollback-hook! rt-sqlite3-table-column-metadata!
    rt-sqlite3-get-autocommit rt-sqlite3-db-readonly rt-sqlite3-db-filename rt-sqlite3-limit!
    rt-sqlite3-db-config-va! rt-sqlite3-wal-checkpoint-v2! rt-sqlite3-interrupt!
    rt-sqlite3-is-interrupted rt-sqlite3-busy-handler! rt-sqlite3-busy-timeout!
    rt-sqlite3-mvcc-stats! rt-sqlite3-mvcc-sync-remote! rt-sqlite3-mvcc-head-etag!
    rt-sqlite3-mvcc-set-head-etag! rt-sqlite3-mvcc-head-snapshot!
    rt-sqlite3-mvcc-apply-remote-head! rt-sqlite3-mvcc-notify-etag! rt-sqlite3-mvcc-gc-objects!
    rt-sqlite3-mvcc-sweep-objects!)
  (entry "rt-ffi.rkt"
    rt-handle-alloc rt-handle-free! rt-handle-from-ptr rt-handle-to-ptr rt-handle-view
    rt-null-ptr rt-ptr-null? rt-raw-bytes-view rt-cstr-view rt-copy-slice-to-ptr!
    rt-write-u64-ptr! rt-write-ptr-ptr! rt-rmutex-enter-raw! rt-rmutex-leave-raw!)
  (entry "rt-stmt.rkt"
    rt-sqlite3-backup-init-full! rt-sqlite3-backup-step-full! rt-sqlite3-backup-finish-full!
    rt-db-conn-rollback-full! rt-sqlite3-prepare-v3! rt-sqlite3-prepare-v2! rt-sqlite3-prepare!
    rt-sqlite3-reset! rt-sqlite3-finalize! rt-sqlite3-sql rt-sqlite3-expanded-sql
    rt-sqlite3-stmt-readonly rt-sqlite3-stmt-isexplain rt-sqlite3-stmt-busy
    rt-sqlite3-stmt-status! rt-sqlite3-db-handle rt-sqlite3-next-stmt
    rt-sqlite3-bind-parameter-count rt-sqlite3-bind-parameter-index
    rt-sqlite3-bind-parameter-name rt-sqlite3-clear-bindings! rt-sqlite3-bind-null!
    rt-sqlite3-bind-int! rt-sqlite3-bind-int64! rt-sqlite3-bind-double! rt-sqlite3-bind-text!
    rt-sqlite3-bind-text64! rt-sqlite3-bind-blob! rt-sqlite3-bind-blob64!
    rt-sqlite3-bind-zeroblob! rt-sqlite3-bind-zeroblob64! rt-sqlite3-bind-value!
    rt-sqlite3-bind-bool! rt-sqlite3-bind-uuid! rt-sqlite3-bind-json!
    rt-sqlite3-bind-array-json! rt-sqlite3-step! rt-sqlite3-column-count rt-sqlite3-data-count
    rt-sqlite3-column-name rt-sqlite3-column-decltype rt-sqlite3-column-database-name
    rt-sqlite3-column-table-name rt-sqlite3-column-origin-name rt-sqlite3-column-type
    rt-sqlite3-column-subtype rt-sqlite3-column-int rt-sqlite3-column-int64
    rt-sqlite3-column-double rt-sqlite3-column-text! rt-sqlite3-column-text-span!
    rt-sqlite3-column-blob! rt-sqlite3-column-bytes! rt-sqlite3-column-value! rt-sqlite3-exec!
    rt-db-conn-commit! rt-db-conn-exec! rt-db-conn-is-object? rt-db-conn-is-async-commit?)
  (entry "rt-types.rkt"
    RT_SQLITE_OK RT_SQLITE_OPEN_READWRITE RT_SQLITE_OPEN_CREATE RT_DB_OK RT_DB_MISUSE RtDbConn RtRootPin)
  (entry "rt-udf.rkt"
    rt-sqlite3-create-function-v2! rt-sqlite3-create-function! rt-sqlite3-value-type
    rt-sqlite3-value-numeric-type rt-sqlite3-value-int rt-sqlite3-value-int64
    rt-sqlite3-value-double rt-sqlite3-value-text! rt-sqlite3-value-blob!
    rt-sqlite3-value-bytes! rt-sqlite3-value-subtype rt-sqlite3-value-dup
    rt-sqlite3-value-free! rt-sqlite3-result-null! rt-sqlite3-result-int!
    rt-sqlite3-result-int64! rt-sqlite3-result-double! rt-sqlite3-result-text64!
    rt-sqlite3-result-text! rt-sqlite3-result-blob64! rt-sqlite3-result-blob!
    rt-sqlite3-result-zeroblob! rt-sqlite3-result-value! rt-sqlite3-result-subtype!
    rt-sqlite3-result-error! rt-sqlite3-result-error-code! rt-sqlite3-result-error-nomem!
    rt-sqlite3-result-error-toobig! rt-sqlite3-user-data rt-sqlite3-context-db-handle
    rt-sqlite3-aggregate-context! rt-sqlite3-get-auxdata rt-sqlite3-set-auxdata!
    rt-sqlite-rc-to-db-rc rt-db-engine-open! rt-db-engine-close! rt-db-engine-open-object-ex!
    rt-db-engine-open-object! rt-db-engine-sync-remote! rt-db-engine-set-sync-policy!
    rt-db-engine-head-etag rt-db-engine-notify-etag! rt-db-engine-apply-remote-head!
    rt-db-engine-set-commit-notify! rt-db-engine-set-remote-sync-notify!
    rt-db-engine-gc-objects! rt-db-engine-set-commit-policy! rt-db-engine-flush!
    rt-db-engine-obj-stats rt-db-engine-evict-cache! rt-db-engine-checkpoint!
    rt-db-engine-set-max-snapshot-lag! rt-db-engine-stats rt-db-engine-reclaim-epoch!
    rt-db-engine-branch-create! rt-db-engine-branch-delete! rt-db-engine-branch-list
    rt-db-engine-branch-reset! rt-db-engine-branch-promote! rt-db-engine-snapshot-create!
    rt-db-engine-snapshot-delete! rt-db-engine-snapshot-list rt-db-engine-diff
    rt-db-engine-pin-current-root! rt-db-root-pin-txid rt-db-root-pin-lineage
    rt-db-root-pin-release! rt-db-engine-diff-pins rt-db-conn-open-pinned! rt-db-tx-diff-watched
    rt-db-engine-sweep-objects! rt-db-conn-open! rt-db-conn-close! rt-db-conn-begin!
    rt-db-conn-errmsg rt-db-conn-errcode rt-db-conn-last-insert-rowid rt-db-conn-changes
    rt-db-conn-sqlite3)
  (entry "sql-library.rkt"
    sql-lib-config sql-lib-version sql-lib-version-number sql-lib-sourceid
    sql-lib-threadsafe sql-lib-compileoption-get sql-lib-compileoption-used sql-lib-sleep
    sql-lib-enable-shared-cache sql-lib-stricmp sql-lib-strnicmp sql-lib-complete
    sql-lib-vmprintf sql-lib-vsnprintf sql-lib-errstr)
  (entry "sql-worker.rkt"
    SqlWorker (opaque SqlWorkerStmt) sql-worker-create sql-worker-create-async sql-worker-set-time-slice!
    sql-worker-set-wake-cb! sql-worker-destroy! sql-runtime-shutdown! sql-worker-tick! sql-worker-run!
    sql-worker-yield-count sql-worker-poll! sql-worker-next-ready! sql-worker-wait-count
    sql-worker-ready-count sql-worker-io-wait-count sql-worker-run-yield-vdbe! sql-wstmt-new
    sql-wstmt-bind-null sql-wstmt-bind-int64 sql-wstmt-bind-double sql-wstmt-bind-text
    sql-wstmt-bind-blob sql-wstmt-bind-bool sql-wstmt-bind-uuid sql-wstmt-bind-json
    sql-wstmt-bind-array-json sql-wstmt-step! sql-wstmt-step-blocking! sql-wstmt-reset!
    sql-wstmt-finalize! sql-wstmt-column-count sql-wstmt-column-name sql-wstmt-column-type
    sql-wstmt-column-subtype sql-wstmt-column-bool sql-wstmt-column-uuid sql-wstmt-column-int64
    sql-wstmt-column-double sql-wstmt-column-text sql-wstmt-column-blob sql-wstmt-column-bytes
    sql-wstmt-column-text-span))
