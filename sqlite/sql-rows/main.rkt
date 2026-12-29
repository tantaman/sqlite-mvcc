#lang bedrock/package

(package sqlite/sql-rows
  (description "0-unsafe SQL row encoding, point/range scans, index maintenance, check constraints, write batches, schema snapshots, and binding")
  (deps bedrock/std sqlite/common sqlite/format sqlite/grammar sqlite/storage sqlite/runtime sqlite/sql-core)
  (cone-excludes sqlite/s3 sqlite/search sqlite/sql-search sqlite/sql-plan sqlite/sql-exec sqlite/sql-write sqlite/sql-branch sqlite/sql-repl sqlite/rt sqlite/ext-abi sqlite daemon)
  (unsafe none)
  (effects (allow
    Conflict Corrupt EmitKvSpan EmitValSpan KEmitKvSpan KEmitValSpan KScanKeySpan KScanKvSpan
    ScanKvSpan SqlCheckInterrupt SqlCollate TableNotFound))
  (import-c none)
  (exports
    (from "sql-schema.rkt"
      sql-schema-lossless? sql-schema-covers? sql-schema-plan! sql-schema-populate!
      sql-schema-bind-batch! sql-schema-copy! sql-schema-check-drop!)
    (from "sql-bind.rkt"
      sql-compile-source! sql-legacy-index? sql-bind-fields! sql-bind-clustered!
      sql-bind-aggregate! sql-bind-targets! sql-bind-names! sql-upsert-next!
      sql-upsert-next-pk!)
    (from "sql-write-rows.rkt"
      sql-write-view-empty sql-write-view-clear! sql-write-with-cell sql-valid-view-cell?
      SqlWriteRows SqlWriteView WriteCell sql-write-publish! sql-write-publish-as!
      sql-write-rows-new sql-write-rows-value! sql-write-rows-end! sql-write-rows-end-pk!
      sql-write-rows-seal! sql-write-rows-get! sql-write-capture!)
    (from "sql-write-scan.rkt"
      WriteRow SqlWriteCursor sql-write-table-new sql-table-clustered-id sql-write-cursor
      sql-write-cursor-empty sql-write-scan! sql-write-point! sql-write-point-pk!
      SqlWriteReader sql-write-reader sql-write-fetch! sql-write-fetch-pk! SqlWriteWalk
      sql-write-walk! sql-write-walk-next! sql-snapshot-target?))
  (entry "sql-bind.rkt"
    sql-compile-source! sql-legacy-index? sql-bind-fields! sql-bind-clustered!
    sql-bind-aggregate! sql-bind-targets! sql-bind-names! sql-upsert-next! sql-upsert-next-pk!)
  (entry "sql-schema.rkt"
    sql-schema-lossless? sql-schema-covers? sql-schema-plan! sql-schema-populate!
    sql-schema-bind-batch! sql-schema-copy! sql-schema-check-drop!)
  (entry "sql-write-batch.rkt"
    (opaque SqlWriteBatch) sql-batch-window sql-batch-window-clustered sql-batch-save
    sql-batch-tables sql-batch-tid sql-batch-rows sql-batch-bind! sql-batch-default!
    sql-batch-index! sql-batch-where! sql-batch-replay!)
  (entry "sql-write-bulk.rkt"
    SqlBulkPlan SqlBulk WriteInterrupted sql-bulk-column! sql-bulk-size! sql-bulk-prepare!
    sql-bulk-track! sql-bulk-track-buf! sql-bulk-clear!)
  (entry "sql-write-check.rkt"
    CheckScalar WriteExpression CheckViolation sql-table-checks! sql-write-expressions!
    sql-assigned-value! sql-write-row-check! sql-write-view-check! SqlWriteColumn
    (opaque SqlWriteConflicts) sql-write-accepts? sql-write-check! sql-write-unchanged?
    sql-write-equal? sql-write-cols-equal? sql-conflicts-new sql-conflicts-count
    sql-conflict-primary! sql-conflict-clustered-pk! sql-conflict-index! sql-conflict-next!)
  (entry "sql-write-ddl.rkt"
    sql-populate-index! sql-populate-index-partial! (opaque SqlDropRules) sql-drop-rules-new sql-drop-key! sql-drop-check!)
  (entry "sql-write-index.rkt"
    SqlWriteIndexes sql-indexes-new sql-indexes-bind! sql-indexes-mask sql-indexes-bind-schema!
    sql-indexes-collations! sql-indexes-targets! sql-indexes-lookup-slot sql-indexes-table!
    sql-encode-result-pk! sql-encode-cols-pk! sql-indexes-replace! sql-indexes-bulk!
    SqlWriteLookup SqlWriteLookupMeta sql-write-lookup sql-write-lookup-into! sql-delete-table!
    sql-delete-index! sql-indexes-start! sql-indexes-start-pk! sql-indexes-value!
    sql-indexes-cell! sql-indexes-view! sql-indexes-previous! sql-update-remove!
    sql-indexes-changes! sql-indexes-apply! sql-indexes-next! sql-indexes-next-pk!
    sql-indexes-conflicts! sql-indexes-delete-hit! sql-index-bounds!)
  (entry "sql-write-record.rkt"
    write-int-field! sql-write-error sql-put-row! sql-put-krow! sql-put-view! sql-put-kview!
    sql-write-present sql-write-present-pk (opaque SqlWriteRecord) sql-write-start!
    sql-write-bind! sql-write-finish! sql-encode-columns! sql-put-columns! sql-put-kcolumns!
    sql-put-reals!)
  (entry "sql-write-rows.rkt"
    sql-write-view-empty sql-write-view-clear! sql-write-with-cell sql-valid-view-cell?
    SqlWriteRows SqlWriteView WriteCell sql-write-publish! sql-write-publish-as!
    sql-write-rows-new sql-write-rows-value! sql-write-rows-end! sql-write-rows-end-pk!
    sql-write-rows-seal! sql-write-rows-get! sql-write-capture!)
  (entry "sql-write-scan.rkt"
    WriteRow SqlWriteCursor sql-write-table-new sql-table-clustered-id sql-write-cursor
    sql-write-cursor-empty sql-write-scan! sql-write-point! sql-write-point-pk! SqlWriteReader
    sql-write-reader sql-write-fetch! sql-write-fetch-pk! SqlWriteWalk sql-write-walk!
    sql-write-walk-next! sql-snapshot-target?)
  (entry "sql-write-target.rkt"
    SqlTargetMeta SqlWriteTargets sql-write-targets! sql-write-project!))
