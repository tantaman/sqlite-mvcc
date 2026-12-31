#lang bedrock/package

(package sqlite/sql-branch
  (description "SQL branching API, diff JSON/TVF helpers, and 3-way branch merge engine")
  (deps bedrock/std sqlite/common sqlite/json sqlite/format sqlite/grammar sqlite/storage sqlite/runtime sqlite/sql-core sqlite/sql-rows sqlite/sql-search)
  (cone-excludes sqlite/s3 sqlite/sql-plan sqlite/sql-exec sqlite/sql-write sqlite/sql-repl sqlite/rt sqlite/ext-abi sqlite daemon)
  (unsafe (allow "sql-branch-api.rkt" "sql-branch-helpers.rkt"))
  (effects (allow
    Conflict RefEmitRow RichEnumFindByName RichEnumGetInfo RichEnumLookup SqlCollate
    WriteInterrupted))
  (import-c (allow ("sql-branch-api.rkt" "bedrock_epoch_stats")))
  (exports
    (from "sql-branch-api.rkt"
      BrAbiBranchInfo BrAbiSnapshotInfo BrAbiDiffEntry br-rc-to-db-rc br-engine-branch-list!
      br-engine-snapshot-list! br-engine-diff! br-engine-diff-roots! br-tx-diff-watched!
      br-engine-sweep! br-engine-stats!
      br-engine-obj-stats! br-engine-head-snapshot-cstr!)
    (from "sql-branch-merge.rkt"
      BrMergeRowOp BrEvalArgText BrExecSql BrCommitLock BrReloadCatalog BrWallMs BrGetDbErrmsg
      BrApplyRowOp bm-set-col-lit! bm-set-hidden-rowid! br-materialize-tvf! br-materialize-as-of! br-apply-row-with-table!
      br-exec-stmt!))
  (entry "sql-branch-api.rkt"
    BrAbiBranchInfo BrAbiSnapshotInfo BrAbiDiffEntry br-rc-to-db-rc br-engine-branch-list!
    br-engine-snapshot-list! br-engine-diff! br-engine-diff-roots! br-tx-diff-watched!
    br-engine-sweep! br-engine-stats!
    br-engine-obj-stats! br-engine-head-snapshot-cstr!)
  (entry "sql-branch-helpers.rkt"
    (opaque BrJsonBuf) (opaque BrOursIndex) br-rc-to-code br-rc-to-msg br-diff-kind-name
    br-tvf-estimated-ncols br-json-new br-json-push-field! br-json-finish! br-ours-new
    br-ours-add-item! br-ours-probe br-ours-row-convergent? br-ours-classify-item!)
  (entry "sql-branch-merge.rkt"
    BrMergeRowOp BrEvalArgText BrExecSql BrCommitLock BrReloadCatalog BrWallMs BrGetDbErrmsg
    BrApplyRowOp bm-set-col-lit! bm-set-hidden-rowid! br-materialize-tvf! br-materialize-as-of! br-apply-row-with-table!
    br-exec-stmt!))
