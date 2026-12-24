#lang bedrock/package

(package sqlite/sql-exec
  (description "0-unsafe SQL query executor, Volcano/scan/aggregate/CTE/EXISTS/point/expr execution, PRAGMA, integrity check, EXPLAIN, and statement coordinator")
  (deps bedrock/std sqlite/common sqlite/format sqlite/grammar sqlite/storage sqlite/search sqlite/ext sqlite/runtime sqlite/sql-core sqlite/sql-rows sqlite/sql-search sqlite/sql-plan)
  (cone-excludes sqlite/s3 sqlite/sql-write sqlite/sql-branch sqlite/sql-repl sqlite/rt sqlite/ext-abi sqlite daemon)
  (unsafe none)
  (effects (allow
    CasConflict Conflict CorrResolveFrom CorrTableHasCol DiskIO EmitKvSpan EmitValSpan
    ExtClockMillis ExtLocalOffset IndexCorrupt IndexInterrupt KEmitKeyBlock KEmitKeySpan
    KEmitKvSpan KEmitValSpan KScanKeySpan LacksColumn PlanHoisted PlanOuter ReadIndexSample RecordAggregate
    RichEnumFindByName RichEnumGetInfo RichEnumLookup ScalarCompare ScanTerm ScopeColBind
    SearchIndexMetaName SearchVecInfo SourceOuterType SqlAggInterrupt SqlCheckInterrupt SqlCollate SqlCollateSlices
    SqlFinalize TableNotFound VisitBranch WriteInterrupted WriteRow))
  (import-c none)
  (exports
    (from "sql-stmt-exec.rkt"
      CommitHasObjMiss CommitIoTakeErr CommitSlotInfo CommitOrderLess CommitLockSlot
      CommitObjLockSlot CommitSingleFast CommitDdlPublish CommitBatchBeginApply
      CommitBatchPublish CommitNotifyObj CommitDdlCowOnce StmtSetDbError StmtCheckInterrupt
      StmtSyncCow StmtTxBegin StmtTxOp StmtTxSpPush StmtTxSpFind StmtTxSpIsImplicit
      StmtTxSpPopFrom StmtTxSpRollbackAll StmtExecDelegate StmtAnalyzeHas StmtInvokeBusy
      StmtVacuumOnce StmtReadPipeCheck StmtReadPipeRun StmtReadInitState StmtReadBeginPin
      StmtReadExecRun StmtReadPostSeq StmtReadRetryPin StmtReadFinish StmtDmlResolveTarget
      StmtDmlBeginAuto StmtDmlBeginExplicit StmtDmlRunBody StmtDmlCheckIoErr StmtDmlCommitAuto
      StmtDmlRetryCleanup StmtDmlFreeAutoTxs StmtDmlRollbackMarks StmtDmlSetErrFromEnv
      StmtDmlFinish DdlResolve DdlOp EstTableCols PullOp TX_OP_ABORT_MAIN TX_OP_VERIFY_FKS
      TX_OP_COMMIT_HOOK TX_OP_MAT_CURSORS TX_OP_COMMIT_ALL TX_OP_FINISH_COMMIT
      TX_OP_ROLLBACK_HOOK TX_OP_WAL_HOOK sql-tx-needs-commit? sql-commit-ddl-locked!
      sql-commit-one-tx! sql-commit-multi-atomic! sql-stmt-exec! sql-ddl-exec-staged!
      sql-ddl-exec! sql-estimate-select-ncols sql-stmt-pull!)
    (from "sql-select-exec.rkt"
      SelSetError SelCheckInterrupt SelAllocScopeId SelGetErr SelEvalExpr SelEvalWhere
      SelBoundLeaf SelExprMeta SelSeqTakeRight SelSeqEvalTvf SelSeqEvalResOn SelSeqBindEquiOn
      SelSeqEvalHashKeys SelDpPrepStep SelDpEvalDriveKey SelDpGetRow SelDpPkMatchRow
      SelDpIdxScanOne SelDpStreamHashScan SelDpScanCand SelDpEvalResPair SelDpEmptySchema
      SelDpEndStep SelEvalRemWhere SelRunPostBound SelViewHasCycle SelViewExecBody
      SelCoreFastPath SelCoreInitSrcs SelCoreLoadSrc SelCoreEmptySchema SelCoreDpSetup
      SelCoreDpFinish SelCoreSeqSetup SelCoreSeqFinish SelCorePushWhere SelCoreCleanup
      EvSubqEvalLhs EvSubqInCache EvSubqExecSelect EvSubqExistsProbe EvSubqScalarHoist
      EvSubqSetAff EvSubqScalarEarlyStop sql-sel-eval-limit-offset! sql-sel-eval-where-list!
      sql-sel-eval-pair-where-list! sql-sel-eval-hash-keys! sql-sel-eval-drive-key!
      sql-sel-sort-compound! sql-sel-exec-post-bound! sql-sel-exec-view! sql-sel-exec-core!
      sql-eval-subq!)
    (from "sql-exec-scans.rkt"
      XsEvalExpr XsEvalWhere XsBoundLeaf XsCmpExprAff XsCheckInterrupt XsAllocScopeId
      XsSetError XsMarkIdxRowLookup XsPipeDecodeStep XsPipeCoerceBounds XsGetPoint
      XsTxIdxCollect xs-decode-table-row-into! sql-exec-ordered-scan!
      sql-exec-ordered-scan-obj! sql-exec-ordered-scan-tx! sql-exec-direct-base-scan!
      sql-exec-direct-base-scan-obj! sql-exec-direct-base-scan-tx! sql-exec-materialize-base!
      sql-exec-materialize-base-obj! sql-exec-materialize-base-tx! sql-exec-pipeline-scan!
      sql-exec-pipeline-scan-obj! sql-exec-pipeline-scan-tx! sql-exec-cached-pipeline!
      sql-exec-cached-pipeline-tx! sql-exec-dp-pk-match-row! sql-exec-dp-inlj-probe!
      sql-exec-dp-inlj-probe-tx! sql-exec-dp-stream-hash! sql-exec-dp-stream-hash-tx!
      sql-exec-agg-idx-blocks! sql-exec-agg-idx-blocks-obj! sql-exec-agg-idx-blocks-tx!
      sql-exec-agg-base-fallback! sql-exec-agg-base-fallback-obj!
      sql-exec-agg-base-fallback-tx! sql-exec-agg-cte-fallback! sql-exec-agg-cte-fallback-tx!)
    (from "sql-explain.rkt"
      sql-explain-base-scan! sql-explain-ordered-scan! sql-explain-join-step!
      sql-explain-emit-note! sql-explain-extrema! SqlIcErrors IcCheckRow IcSetDbError
      IcResolveTable IcCheckOneDb sql-integrity-check-table! sql-integrity-exec! QpPreHoist
      QpOpenBaseScan QpDetectSearchAt QpProbeSearchRel QpTryMinmaxOrBestEst QpTryOrderedExplain
      QpRunDpJoin QpDescribeSingle sql-explain-vm-stmt! sql-explain-single-table!
      sql-explain-qp-stmt!))
  (entry "sql-agg-exec.rkt"
    SqlLoosePlanOut SqlDirectPlanOut AggSetError AggIndexStats AggBindIndexBounds
    AggAnalyzeCountIdx AggPrepareBound AggImportMembers AggBoundLeaf AggCheckUdfMatch
    AggIdxScanBlocks AggHasUdf
    AggOuterHasCol AggResolveColFast AggDetectSearch AggRunSkip AggRunCountedSkip AggRunRecords
    AggRunRange AggRunKeys AggRunTableReduction AggRunProduct AggRecordConjunct AggBaseCount
    AggBaseFallback AggCteFallback sql-agg-plan-loose-skip! sql-agg-exec-loose-skip!
    sql-agg-plan-fast-minmax! sql-agg-rebind-range! sql-agg-exists-cte-expr-ok?
    sql-direct-plan-single-table! sql-agg-extrema-error! sql-agg-loose-eligible?
    sql-agg-streaming-eligible? sql-agg-streaming-analyze! sql-agg-exec-base-scan!
    sql-agg-cte-product-eligible? sql-agg-cte-product-exec!)
  (entry "sql-control-plane.rkt"
    CpEvalBoundExpr CpLookupColumn CpLookupKColumn CpBatchOp CpCommitSideOp
    sql-cp-apply-column-affinity sql-cp-stage-non-btree-index! sql-cp-non-btree-insert!
    sql-cp-non-btree-delete-view! sql-cp-non-btree-delete-cells! sql-cp-prepare-index-bound!
    sql-cp-bound-value! sql-cp-init-limits! sql-cp-set-limit! sql-cp-busy-delay-ms
    sql-cp-clamp-commit-policy! sql-cp-clamp-sync-policy! sql-cp-txn-state
    sql-cp-table-col-meta! sql-cp-object-commit-batch! sql-cp-local-commit-batch!
    sql-cp-checkpoint-cow!)
  (entry "sql-cte-exec.rkt"
    CteSetError CteCheckInterrupt CteSetAllowHoist CteSetEarlyStop CteEvalLimitOffset
    CteExecCore CteSortCompound CteScopePush CteScopePop CteScopeBegin CteScopeSetView
    CteScopeClearView CteScopePublish CtePrepareDirect CteRunDirect CteDropDirect
    CteEnqueueScope sql-cte-build-scope! sql-cte-exec-stmt!)
  (entry "sql-exec-cache.rkt"
    SqlExecCache SqlExistsPlan CacheMiss HoistExprKey HoistExecSubq HoistSetSubqAff
    HoistSetError HoistGetErr HoistScalarHas HoistScalarPut HoistInHas HoistInPutRows
    HoistExistsFind HoistExistsPut sql-exec-cache-new empty-exists-plan sql-hoist-scalar-has?
    sql-hoist-scalar-at sql-hoist-scalar-put! sql-hoist-in-has? sql-hoist-in-from-rows!
    sql-hoist-in-test! sql-hoist-in-probe-info sql-hoist-in-probe-import! sql-hoist-in-numbers!
    sql-hoist-in-plan! sql-hoist-link-find sql-hoist-link-put! sql-hoist-links-clear! sql-hoist-exists-find
    sql-hoist-exists-put! sql-pre-hoist-where! sql-exists-plan-find-idx sql-exists-plan-put!
    sql-exists-plan-set-cte-cols! sql-scalar-index-ready! sql-scalar-index-probe!
    sql-scalar-index-visit! sql-scalar-index-mark-done!)
  (entry "sql-exec-scans.rkt"
    XsEvalExpr XsEvalWhere XsBoundLeaf XsCmpExprAff XsCheckInterrupt XsAllocScopeId XsSetError
    XsMarkIdxRowLookup XsPipeDecodeStep XsPipeCoerceBounds XsGetPoint XsTxIdxCollect
    xs-decode-table-row-into! sql-exec-ordered-scan! sql-exec-ordered-scan-obj!
    sql-exec-ordered-scan-tx! sql-exec-direct-base-scan! sql-exec-direct-base-scan-obj!
    sql-exec-direct-base-scan-tx! sql-exec-materialize-base! sql-exec-materialize-base-obj!
    sql-exec-materialize-base-tx! sql-exec-pipeline-scan! sql-exec-pipeline-scan-obj!
    sql-exec-pipeline-scan-tx! sql-exec-cached-pipeline! sql-exec-cached-pipeline-tx!
    sql-exec-dp-pk-match-row! sql-exec-dp-inlj-probe! sql-exec-dp-inlj-probe-tx!
    sql-exec-dp-stream-hash! sql-exec-dp-stream-hash-tx! sql-exec-agg-idx-blocks!
    sql-exec-agg-idx-blocks-obj! sql-exec-agg-idx-blocks-tx! sql-exec-agg-base-fallback!
    sql-exec-agg-base-fallback-obj! sql-exec-agg-base-fallback-tx! sql-exec-agg-cte-fallback!
    sql-exec-agg-cte-fallback-tx!)
  (entry "sql-exists.rkt"
    ExAllocScopeId ExSelectCorrelated ExOuterHasCol ExPreHoist ExIndexFanout ExConstIntBound
    ExEvalOuterExpr ExEvalRowExpr ExEvalRowWhere ExAnalyzePkIdx ExInitProjCols ExSetError
    ExGetRow ExIdxFirst ExIdxKeysBatch ExIdxScanRowsOffset ExTableScanOffset
    sql-exec-exists-fast! sql-try-exec-exists-semijoin!)
  (entry "sql-explain.rkt"
    sql-explain-base-scan! sql-explain-ordered-scan! sql-explain-join-step!
    sql-explain-emit-note! sql-explain-extrema! SqlIcErrors IcCheckRow IcSetDbError
    IcResolveTable IcCheckOneDb sql-integrity-check-table! sql-integrity-exec! QpPreHoist
    QpOpenBaseScan QpDetectSearchAt QpProbeSearchRel QpTryMinmaxOrBestEst QpTryOrderedExplain
    QpRunDpJoin QpDescribeSingle sql-explain-vm-stmt! sql-explain-single-table!
    sql-explain-qp-stmt!)
  (entry "sql-expr-eval.rkt"
    SqlEvalCtx EvalResolveCol EvalAggOrWin EvalSubq EvalCallSpecial EvalCallSpecial2
    EvalSetError sql-eval-pure-expr! sql-eval-pure-where! sql-eval-expr! sql-eval-where-truthy!)
  (entry "sql-integrity-packed.rkt"
    sql-integrity-packed!)
  (entry "sql-integrity.rkt"
    SqlIntegrity SqlIntegrityIssue IntegrityIndex sql-integrity-new sql-integrity-issue!
    sql-integrity-counts!)
  (entry "sql-point.rkt"
    SqlPoint sql-point-candidate? sql-point-plan! sql-point-engine! sql-point-tx!)
  (entry "sql-pragma.rkt"
    PRAGMA_SHAPE_FTS_INFO PRAGMA_SHAPE_VEC_INFO sql-pragma-set-cols! sql-pragma-find-index-slot
    sql-pragma-emit-table-info! sql-pragma-emit-view-info! sql-pragma-emit-index-list!
    sql-pragma-emit-fk-one! sql-pragma-exec-search-info-tx! sql-pragma-exec-search-info-eng!
    sql-master-init-cols! sql-master-push-table! sql-master-push-schema-objs! MetaResolve
    MetaPushTableStar MetaLookupTableCol MetaExpandView sql-meta-push-table-star!
    sql-meta-push-table-col! sql-stmt-resolve-col-meta! PragmaSetErr PragmaDbIntOp PragmaDbList
    PragmaTableInfo PragmaIndexList PragmaFkList PragmaSearchInfo PragmaSpecial
    sql-pragma-exec-all!)
  (entry "sql-read-scan.rkt"
    ReadContinue sql-track-base! sql-base-count sql-base-count-tx!)
  (entry "sql-scan-exec.rkt"
    SeEquiKeyPlan SeExistsCheckOut RecordConjunct SeEvalExpr SeCheckInterrupt SeIdxStats
    sql-se-collect-join-conjuncts! sql-se-join-predicate-facts! sql-se-join-match-cols!
    sql-se-join-index-bounds! sql-se-find-join-index! sql-se-compute-equi-key-plan!
    sql-se-pipeline-prepare! sql-se-pipeline-remember! sql-se-pipeline-coerce-bounds!
    sql-se-exists-semijoin-check! sql-se-direct-single-eligible? sql-se-base-probe-est!)
  (entry "sql-select-exec.rkt"
    SelSetError SelCheckInterrupt SelAllocScopeId SelGetErr SelEvalExpr SelEvalWhere
    SelBoundLeaf SelExprMeta SelSeqTakeRight SelSeqEvalTvf SelSeqEvalResOn SelSeqBindEquiOn
    SelSeqEvalHashKeys SelDpPrepStep SelDpEvalDriveKey SelDpGetRow SelDpPkMatchRow
    SelDpIdxScanOne SelDpStreamHashScan SelDpScanCand SelDpEvalResPair SelDpEmptySchema
    SelDpEndStep SelEvalRemWhere SelRunPostBound SelViewHasCycle SelViewExecBody
    SelCoreFastPath SelCoreInitSrcs SelCoreLoadSrc SelCoreEmptySchema SelCoreDpSetup
    SelCoreDpFinish SelCoreSeqSetup SelCoreSeqFinish SelCorePushWhere SelCoreCleanup
    EvSubqEvalLhs EvSubqInCache EvSubqExecSelect EvSubqExistsProbe EvSubqScalarHoist
    EvSubqSetAff EvSubqScalarEarlyStop sql-sel-eval-limit-offset! sql-sel-eval-where-list!
    sql-sel-eval-pair-where-list! sql-sel-eval-hash-keys! sql-sel-eval-drive-key!
    sql-sel-sort-compound! sql-sel-exec-post-bound! sql-sel-exec-view! sql-sel-exec-core!
    sql-eval-subq!)
  (entry "sql-stmt-exec.rkt"
    CommitHasObjMiss CommitIoTakeErr CommitSlotInfo CommitOrderLess CommitLockSlot
    CommitObjLockSlot CommitSingleFast CommitDdlPublish CommitBatchBeginApply
    CommitBatchPublish CommitNotifyObj CommitDdlCowOnce StmtSetDbError StmtCheckInterrupt
    StmtSyncCow StmtTxBegin StmtTxOp StmtTxSpPush StmtTxSpFind StmtTxSpIsImplicit
    StmtTxSpPopFrom StmtTxSpRollbackAll StmtExecDelegate StmtAnalyzeHas StmtInvokeBusy
    StmtVacuumOnce StmtReadPipeCheck StmtReadPipeRun StmtReadInitState StmtReadBeginPin
    StmtReadExecRun StmtReadPostSeq StmtReadRetryPin StmtReadFinish StmtDmlResolveTarget
    StmtDmlBeginAuto StmtDmlBeginExplicit StmtDmlRunBody StmtDmlCheckIoErr StmtDmlCommitAuto
    StmtDmlRetryCleanup StmtDmlFreeAutoTxs StmtDmlRollbackMarks StmtDmlSetErrFromEnv
    StmtDmlFinish DdlResolve DdlOp EstTableCols PullOp TX_OP_ABORT_MAIN TX_OP_VERIFY_FKS
    TX_OP_COMMIT_HOOK TX_OP_MAT_CURSORS TX_OP_COMMIT_ALL TX_OP_FINISH_COMMIT
    TX_OP_ROLLBACK_HOOK TX_OP_WAL_HOOK sql-tx-needs-commit? sql-commit-ddl-locked!
    sql-commit-one-tx! sql-commit-multi-atomic! sql-stmt-exec! sql-ddl-exec-staged!
    sql-ddl-exec! sql-estimate-select-ncols sql-stmt-pull!))
