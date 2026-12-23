#lang bedrock/package

(package sqlite/sql-repl
  (description "SQL logical replication codec, ABI decoder, and streaming replication apply engine")
  (deps bedrock/std sqlite/common sqlite/format sqlite/grammar sqlite/storage sqlite/runtime sqlite/sql-core sqlite/sql-rows sqlite/sql-search)
  (cone-excludes sqlite/s3 sqlite/sql-plan sqlite/sql-exec sqlite/sql-write sqlite/sql-branch sqlite/rt sqlite/ext-abi sqlite daemon)
  (unsafe (allow "sql-repl-decode.rkt"))
  (effects (allow Conflict Corrupt EmitKvSpan KEmitKvSpan ReplCorrupt TableNotFound))
  (import-c none)
  (exports
    (from "sql-repl-codec.rkt"
      SqlReplVal SqlReplColDef SqlReplIndexCol SqlReplSchema SqlReplSchemaCache SqlReplDdlEvent
      SqlReplRowFrame SqlReplDecodedRow SqlReplRawRow (opaque SqlReplScanList) SqlReplBatch
      repl-same-storage-cell? repl-fnv1a-63 repl-append-row-slices! repl-collect-epochs-slice!
      repl-slot-encode-slice repl-slot-decode-slice repl-encode-cells-record!
      repl-validate-raw-record repl-encode-ddl-type! repl-schema-cache-new
      repl-schema-cache-parse-put! repl-parse-ddl-event! repl-parse-row-frame
      repl-decode-row-event repl-extract-last-col-def repl-scan-list-new repl-scan-list-push!
      repl-empty-ddl-event repl-empty-decoded-row)
    (from "sql-repl-engine.rkt"
      ReplSlotInfo SqlReplSnapTable SqlReplSnapPlan ReplReadApplied ReplBeginTx ReplApplyDdl
      ReplTruncateTable ReplApplyRow ReplCommitTx ReplAbortTx ReplAdminOp sql-repl-tag-update!
      sql-repl-tag-delete! sql-repl-tag-pk-move! sql-repl-stage-ddl-create-table!
      sql-repl-stage-ddl-drop-table! sql-repl-stage-ddl-add-col! sql-repl-stage-ddl-rename-col!
      sql-repl-stage-ddl-rename-table! sql-repl-stage-ddl-alter-table!
      sql-repl-stage-ddl-create-index! sql-repl-stage-ddl-drop-index!
      sql-repl-stage-ddl-create-view! sql-repl-stage-ddl-drop-view!
      sql-repl-stage-ddl-create-trigger! sql-repl-stage-ddl-drop-trigger!
      sql-repl-stage-ddl-type! sql-repl-read-db-id-tx! sql-repl-ensure-tables-tx!
      sql-repl-seed-schema-tx! sql-repl-slot-create-tx! sql-repl-slot-get-tx!
      sql-repl-slot-drop-tx! sql-repl-slot-advance-tx! sql-repl-prune-tx!
      sql-repl-applied-lsn-tx! sql-repl-write-progress-tx! sql-repl-snap-new!
      sql-repl-snap-add-table! sql-repl-snap-lsn sql-repl-snap-next-batch! sql-repl-read-tx!
      sql-repl-tx-init-apply! sql-repl-apply-row! sql-repl-apply-batch!
      sql-repl-validate-parsed-ddl! sql-repl-build-synthetic-ddl! sql-repl-run-admin-tx!))
  (entry "sql-repl-codec.rkt"
    SqlReplVal SqlReplColDef SqlReplIndexCol SqlReplSchema SqlReplSchemaCache SqlReplDdlEvent
    SqlReplRowFrame SqlReplDecodedRow SqlReplRawRow (opaque SqlReplScanList) SqlReplBatch
    repl-same-storage-cell? repl-fnv1a-63 repl-append-row-slices! repl-collect-epochs-slice!
    repl-slot-encode-slice repl-slot-decode-slice repl-encode-cells-record!
    repl-validate-raw-record repl-encode-ddl-type! repl-schema-cache-new
    repl-schema-cache-parse-put! repl-parse-ddl-event! repl-parse-row-frame
    repl-decode-row-event repl-extract-last-col-def repl-scan-list-new repl-scan-list-push!
    repl-empty-ddl-event repl-empty-decoded-row)
  (entry "sql-repl-decode.rkt"
    sql-repl-decode)
  (entry "sql-repl-engine.rkt"
    ReplSlotInfo SqlReplSnapTable SqlReplSnapPlan ReplReadApplied ReplBeginTx ReplApplyDdl
    ReplTruncateTable ReplApplyRow ReplCommitTx ReplAbortTx ReplAdminOp sql-repl-tag-update!
    sql-repl-tag-delete! sql-repl-tag-pk-move! sql-repl-stage-ddl-create-table!
    sql-repl-stage-ddl-drop-table! sql-repl-stage-ddl-add-col! sql-repl-stage-ddl-rename-col!
    sql-repl-stage-ddl-rename-table! sql-repl-stage-ddl-alter-table!
    sql-repl-stage-ddl-create-index! sql-repl-stage-ddl-drop-index!
    sql-repl-stage-ddl-create-view! sql-repl-stage-ddl-drop-view!
    sql-repl-stage-ddl-create-trigger! sql-repl-stage-ddl-drop-trigger!
    sql-repl-stage-ddl-type! sql-repl-read-db-id-tx! sql-repl-ensure-tables-tx!
    sql-repl-seed-schema-tx! sql-repl-slot-create-tx! sql-repl-slot-get-tx!
    sql-repl-slot-drop-tx! sql-repl-slot-advance-tx! sql-repl-prune-tx!
    sql-repl-applied-lsn-tx! sql-repl-write-progress-tx! sql-repl-snap-new!
    sql-repl-snap-add-table! sql-repl-snap-lsn sql-repl-snap-next-batch! sql-repl-read-tx!
    sql-repl-tx-init-apply! sql-repl-apply-row! sql-repl-apply-batch!
    sql-repl-validate-parsed-ddl! sql-repl-build-synthetic-ddl! sql-repl-run-admin-tx!))
