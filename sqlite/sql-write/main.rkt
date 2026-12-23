#lang bedrock/package

(package sqlite/sql-write
  (description "0-unsafe SQL DML/DDL write engines, INSERT/UPDATE/DELETE, FK/cascade/RETURNING, ALTER, backup, and cold reopen")
  (deps bedrock/std sqlite/common sqlite/format sqlite/grammar sqlite/storage sqlite/runtime sqlite/sql-core sqlite/sql-rows)
  (cone-excludes sqlite/s3 sqlite/search sqlite/sql-search sqlite/sql-plan sqlite/sql-exec sqlite/sql-branch sqlite/sql-repl sqlite/rt sqlite/ext-abi sqlite daemon)
  (unsafe none)
  (effects (allow
    AutoIndex Conflict Corrupt EmitKvSpan EmitValSpan KScanKvSpan LacksColumn LegacyChoice NoImplicitRowid
    RichEnumFindByName RichEnumGetInfo RichEnumLookup ScanKvSpan ScopeColBind SqlCollate
    TableNotFound WriteExpression WriteInterrupted WriteRow))
  (import-c none)
  (exports
    (from "sql-dml-engine.rkt"
      DmlSetError DmlCheckPageErr DmlCheckInterrupt DmlAllocScopeId DmlHasTriggers
      DmlFkHasChildRefs DmlSetHasDeferredFk DmlSetLastInsertRowid DmlUpdateHook DmlReplTag
      DmlNonBtreeInsert DmlNonBtreeDelete DmlCoerceRichCol DmlEvalDefaultExpr DmlEvalGenExpr
      DmlEvalGenExprCells DmlEvalTableChecks DmlFireTriggers DmlFkLookup DmlFkParentActions
      DmlUpsertTargetWhere DmlUpsertUpdateWhere DmlUpsertAssign DmlUpdateAssign DmlEvalRowExpr
      DmlEvalRowWhere DmlCatRetain DmlCatRelease DmlFindSeqTid DmlTryInsertSelectSrc DmlGetErr
      DmlScanTable DmlExecSelect DmlStageValues SqlWritePlan sql-write-plan-new
      sql-write-plan-clear! sql-dml-eval-generated-cols! sql-dml-fk-check-child-row!
      sql-dml-fk-verify-table! sql-dml-fk-exec-one-fk! sql-dml-try-insert-select!
      sql-dml-backfill-virtual-col! sql-dml-try-prepared-write! sql-dml-exec-write!)
    (from "sql-ddl-engine.rkt"
      DdlTableInfo sql-ddl-tm-info! DdlSetError DdlMissingCollation DdlEvalChecks
      DdlCheckFkView DdlEvalUsing DdlEvalGenCols DdlStagePopIndex DdlBackfillVirtualCol
      DdlCatClone DdlCatRelease DdlCatFindTable DdlCatFindView DdlCatFindViewSlot
      DdlCatFindIndex DdlCatFindTrigger DdlCatTableCount DdlCatTableAt DdlCatSetTable
      DdlParseTable DdlReleaseTable DdlSetTableId DdlTempFindTable DdlTempFindView DdlTmInfo
      DdlTmFindCol DdlTmColMeta DdlTmColUniqDiff DdlBridgeCreateTable DdlBridgeUpdateTable
      DdlBridgeDropTable DdlBridgeDropTableFk DdlBridgeMissingColl DdlBridgeAddCheck
      DdlBridgeAddSource DdlBridgeSchemaCopy DdlBridgeAlterDeps DdlBridgeCreateIndex
      DdlBridgeDropIndex DdlBridgePutDef DdlBridgeDropDef DdlBridgeValidateRows
      DdlBridgeDropCollectIndexes DdlBridgeRebuildIndexes DdlBridgeRebuildAutoindexes
      DdlBridgeRekeyIntPk DdlBridgeMatIntPk DdlBridgeRewriteDropCol DdlBridgeRewriteAlterCol
      DdlBridgeCheckDropColLocal DdlBridgeCheckDropColParentFk DdlBridgeCheckDropColChecks
      DdlBridgeDropCascadeTrigs DdlBridgeEnumCreate DdlBridgeEnumFind DdlBridgeEnumDropDep
      DdlBridgeEnumDropCat DdlBridgeEnumDropStage DdlBridgeEnumAlter DdlBridgeEnumColMask
      DdlBridgeEnumRewriteDefaults DdlBridgeEnumRewriteRows DdlBridgeReplStage
      sql-ddl-validate-table-rows! sql-ddl-rekey-rows-for-int-pk!
      sql-ddl-materialize-int-pk-rows! sql-ddl-rewrite-drop-col-rows!
      sql-ddl-rewrite-alter-col-rows! sql-ddl-rewrite-enum-rows! sql-ddl-drop-collect-indexes!
      sql-ddl-rebuild-indexes! sql-ddl-rename-non-btree-indexes! sql-ddl-check-drop-col-local!
      sql-ddl-check-drop-col-parent-fk! sql-ddl-check-drop-col-surviving-checks!
      sql-ddl-drop-cascade-triggers! sql-ddl-table-enum-col-mask sql-ddl-table-enum-arr-mask
      sql-ddl-enum-drop-has-dep sql-ddl-cols-uniq-diff? sql-ddl-stage-schema-change!)
    (from "sql-backup.rkt"
      (opaque SqlBackup) SqlBackupSession BackupDdl BackupBeginDest BackupCopyRows
      BackupDestErrmsg BackupCommitDest sql-backup-table! sql-backup-drop!
      sql-backup-add-indexes! sql-backup-add-defs! sql-backup-drop-views! sql-backup-add-enums!
      sql-backup-drop-enums! sql-backup-copy! sql-backup-session-new sql-backup-session-step!
      sql-backup-session-remaining sql-backup-session-pagecount)
    (from "sql-reopen.rkt"
      (opaque SqlReopen) sql-reopen sql-reopen-enums! sql-reopen-table! sql-reopen-index!
      sql-reopen-autos!))
  (entry "sql-alter.rkt"
    sql-alter-dependencies! sql-add-source! sql-add-check!)
  (entry "sql-backup.rkt"
    (opaque SqlBackup) SqlBackupSession BackupDdl BackupBeginDest BackupCopyRows
    BackupDestErrmsg BackupCommitDest sql-backup-table! sql-backup-drop!
    sql-backup-add-indexes! sql-backup-add-defs! sql-backup-drop-views! sql-backup-add-enums!
    sql-backup-drop-enums! sql-backup-copy! sql-backup-session-new sql-backup-session-step!
    sql-backup-session-remaining sql-backup-session-pagecount)
  (entry "sql-ddl-engine.rkt"
    DdlTableInfo sql-ddl-tm-info! DdlSetError DdlMissingCollation DdlEvalChecks DdlCheckFkView
    DdlEvalUsing DdlEvalGenCols DdlStagePopIndex DdlBackfillVirtualCol DdlCatClone
    DdlCatRelease DdlCatFindTable DdlCatFindView DdlCatFindViewSlot DdlCatFindIndex
    DdlCatFindTrigger DdlCatTableCount DdlCatTableAt DdlCatSetTable DdlParseTable
    DdlReleaseTable DdlSetTableId DdlTempFindTable DdlTempFindView DdlTmInfo DdlTmFindCol
    DdlTmColMeta DdlTmColUniqDiff DdlBridgeCreateTable DdlBridgeUpdateTable DdlBridgeDropTable
    DdlBridgeDropTableFk DdlBridgeMissingColl DdlBridgeAddCheck DdlBridgeAddSource
    DdlBridgeSchemaCopy DdlBridgeAlterDeps DdlBridgeCreateIndex DdlBridgeDropIndex
    DdlBridgePutDef DdlBridgeDropDef DdlBridgeValidateRows DdlBridgeDropCollectIndexes
    DdlBridgeRebuildIndexes DdlBridgeRebuildAutoindexes DdlBridgeRekeyIntPk DdlBridgeMatIntPk
    DdlBridgeRewriteDropCol DdlBridgeRewriteAlterCol DdlBridgeCheckDropColLocal
    DdlBridgeCheckDropColParentFk DdlBridgeCheckDropColChecks DdlBridgeDropCascadeTrigs
    DdlBridgeEnumCreate DdlBridgeEnumFind DdlBridgeEnumDropDep DdlBridgeEnumDropCat
    DdlBridgeEnumDropStage DdlBridgeEnumAlter DdlBridgeEnumColMask DdlBridgeEnumRewriteDefaults
    DdlBridgeEnumRewriteRows DdlBridgeReplStage sql-ddl-validate-table-rows!
    sql-ddl-rekey-rows-for-int-pk! sql-ddl-materialize-int-pk-rows!
    sql-ddl-rewrite-drop-col-rows! sql-ddl-rewrite-alter-col-rows! sql-ddl-rewrite-enum-rows!
    sql-ddl-drop-collect-indexes! sql-ddl-rebuild-indexes! sql-ddl-rename-non-btree-indexes!
    sql-ddl-check-drop-col-local! sql-ddl-check-drop-col-parent-fk!
    sql-ddl-check-drop-col-surviving-checks! sql-ddl-drop-cascade-triggers!
    sql-ddl-table-enum-col-mask sql-ddl-table-enum-arr-mask sql-ddl-enum-drop-has-dep
    sql-ddl-cols-uniq-diff? sql-ddl-stage-schema-change!)
  (entry "sql-ddl.rkt"
    sql-ddl-create! sql-ddl-update! sql-ddl-drop! sql-ddl-drop-index!
    sql-ddl-rebuild-autoindexes! sql-ddl-put-definition! sql-ddl-drop-definition!)
  (entry "sql-dml-engine.rkt"
    DmlSetError DmlCheckPageErr DmlCheckInterrupt DmlAllocScopeId DmlHasTriggers
    DmlFkHasChildRefs DmlSetHasDeferredFk DmlSetLastInsertRowid DmlUpdateHook DmlReplTag
    DmlNonBtreeInsert DmlNonBtreeDelete DmlCoerceRichCol DmlEvalDefaultExpr DmlEvalGenExpr
    DmlEvalGenExprCells DmlEvalTableChecks DmlFireTriggers DmlFkLookup DmlFkParentActions
    DmlUpsertTargetWhere DmlUpsertUpdateWhere DmlUpsertAssign DmlUpdateAssign DmlEvalRowExpr
    DmlEvalRowWhere DmlCatRetain DmlCatRelease DmlFindSeqTid DmlTryInsertSelectSrc DmlGetErr
    DmlScanTable DmlExecSelect DmlStageValues SqlWritePlan sql-write-plan-new
    sql-write-plan-clear! sql-dml-eval-generated-cols! sql-dml-fk-check-child-row!
    sql-dml-fk-verify-table! sql-dml-fk-exec-one-fk! sql-dml-try-insert-select!
    sql-dml-backfill-virtual-col! sql-dml-try-prepared-write! sql-dml-exec-write!)
  (entry "sql-reopen.rkt"
    (opaque SqlReopen) sql-reopen sql-reopen-enums! sql-reopen-table! sql-reopen-index!
    sql-reopen-autos!)
  (entry "sql-write-candidate.rkt"
    (opaque SqlCandidate) sql-stage-values! sql-candidate-assign!)
  (entry "sql-write-cascade.rkt"
    (opaque SqlCascade) sql-cascade-new sql-cascade-parent! sql-cascade-count sql-cascade-scan!
    sql-cascade-match sql-cascade-still! sql-cascade-recheck! cascade-replacement
    sql-cascade-views!)
  (entry "sql-write-fk.rkt"
    SqlFkTarget sql-fk-target! sql-fk-references? sql-fk-bind-parent! SqlParentKey
    sql-parent-new sql-parent-value! sql-parent-exists! sql-parent-primary!)
  (entry "sql-write-insert.rkt"
    SqlInsert SqlInsertResult)
  (entry "sql-write-int.rkt"
    SqlWriteExpr sql-write-op! sql-write-test)
  (entry "sql-write-plan.rkt"
    SqlWriteRange)
  (entry "sql-write-select.rkt"
    (opaque SqlInsertSelect) SqlInsertSpec sql-insert-select! sql-insert-select-next!
    sql-insert-select-result)
  (entry "sql-write-trigger.rkt"
    TriggerWhen TriggerStatement TriggerSyntax sql-run-triggers!)
  (entry "sql-write-update.rkt"
    (opaque SqlUpdate) sql-update-table! sql-update-next! sql-update-value! sql-update-changes)
  (entry "sql-write-values.rkt"
    SqlInsertValues sql-values-new sql-values-start! sql-values-input! sql-values-run!))
