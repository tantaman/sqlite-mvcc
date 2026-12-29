#lang bedrock/package

(package sqlite/sql-core
  (description "0-unsafe SQL catalog, tables, indexes, collations, rich types, enums, expression evaluator, aggregates, joins, windows, and plan IR")
  (deps bedrock/std sqlite/common sqlite/json sqlite/format sqlite/grammar sqlite/storage sqlite/ext sqlite/runtime)
  (cone-excludes sqlite/s3 sqlite/search sqlite/sql-rows sqlite/sql-search sqlite/sql-plan sqlite/sql-exec sqlite/sql-write sqlite/sql-branch sqlite/sql-repl sqlite/rt sqlite/ext-abi sqlite daemon)
  (unsafe none)
  (effects (allow
    EmitKvSpan EmitValSpan IndexCorrupt IndexInterrupt KEmitKeySpan KEmitKvSpan KEmitValSpan
    SqlAggInterrupt SqlCheckInterrupt SqlCollate TableNotFound))
  (import-c none)
  (exports
    (from "sql-catalog.rkt"
      SqlDefinition SqlDefinitions sql-parse-definition sql-definitions-new
      sql-definitions-copy! sql-definitions-count sql-definition-at sql-definition-find
      sql-definition-put! sql-definition-drop! schema-find schema-name schema-identifier=?
      schema-contents)
    (from "sql-table.rkt"
      SqlTable SqlCheck SqlField SqlForeignKey sql-table sql-table-column
      sql-field-dynamic-default? sql-table-has-trigger? sql-table-triggers!
      sql-table-set-col-default!)
    (from "sql-eval.rkt"
      sql-cell-integer sql-cell-real sql-truthy? sql-unary sql-arithmetic sql-cast
      sql-with-text sql-cell-length sql-match sql-concat! sql-logical)
    (from "sql-results.rkt"
      SqlResultColumn SqlResultCell SqlResultRow SqlResultRows sql-results-reserve!
      sql-results-drop! sql-null-cell sql-number-cell sql-cell-bytes sql-result-buffer
      sql-result-copy sql-result-zeros sql-result-row-new sql-result-row-drop!
      sql-result-probe! sql-result-rowset sql-results-distinct! sql-results-ordered-distinct!
      sql-results-filter! sql-results-append! sql-results-transfer! sql-results-recycle!
      sql-results-push! sql-results-alloc-row! sql-results-pop! sql-results-push-empty!
      sql-results-push-clone! sql-results-clone-all! sql-results-push-pair!
      sql-results-push-left-vals! sql-results-put! sql-results-take! sql-results-swap!
      sql-results-limit! sql-results-sort!))
  (entry "sql-aggregate-callbacks.rkt"
    SqlUserState sql-user-new sql-user-reset! sql-user-buffer! sql-user-result! sql-user-zeros!
    sql-user-subtype! sql-user-take! sql-user-aux-set! sql-user-aux-get SqlUserGroups
    sql-user-groups sql-user-bind! sql-user-finish! sql-user-visit!)
  (entry "sql-aggregate-expressions.rkt"
    sql-aggregate-id sql-has-aggregate? sql-custom-aggregates? sql-bare-aggregate-column?
    sql-collect-aggregates! sql-collect-fixed! sql-filtered? RecordAggregate RecordWindow sql-bind-node!
    sql-bind-fixed!)
  (entry "sql-aggregate-groups.rkt"
    (opaque SqlGroups) sql-groups-new sql-groups-rule! sql-groups-key! sql-groups-route!
    sql-groups-order! sql-groups-finish! sql-groups-at)
  (entry "sql-aggregate-plan.rkt"
    SqlAggTerm SqlAggFilter sql-agg-filter-new sql-agg-filter-clear! sql-agg-filter-active?
    sql-agg-filter-range! sql-agg-filter-members! sql-agg-match-record sql-aggs-direct-safe? sql-aggs-class
    sql-prefix-column sql-aggs-reduction sql-reduction-index! sql-reduction-table!
    sql-reduction-finish! RangeAggPlan sql-range-agg-new sql-range-agg-slot
    sql-range-agg-match? sql-range-agg-open sql-range-agg-prepare!)
  (entry "sql-aggregate-product.rkt"
    SqlProduct sql-product-new sql-product-bind! sql-product-value! sql-engine-product!
    sql-engine-product-obj! sql-tx-product!)
  (entry "sql-aggregate-scan.rkt"
    SqlColumn sql-engine-column! sql-engine-column-nonobj! sql-tx-column! sql-engine-kcolumn!
    sql-engine-kcolumn-nonobj! sql-tx-kcolumn! sql-engine-point! sql-tx-point!
    sql-engine-records! sql-engine-records-obj! sql-tx-records! sql-engine-range!
    sql-engine-range-obj! sql-tx-range! sql-engine-keys! sql-engine-keys-obj!
    sql-tx-keys! SqlCountPlan sql-count-plan! sql-count-index! sql-engine-count sql-tx-count
    SqlLooseProjection sql-loose-item! sql-loose-column? sql-skip-literal! sql-skip-rows!
    SqlSkipSpec SqlSkip SqlSkipIndex sql-skip-new sql-skip-default! sql-skip-index!
    sql-loose-index! sql-skip-len sql-skip-take! sql-engine-skip! sql-tx-skip! AggregatePrefix
    (opaque SqlExtrema) SqlExtremeInfo sql-extrema-new sql-extrema-table! sql-extrema-count!
    sql-extrema-index! sql-extrema-default! sql-extrema-info! sql-extrema-snapshot?
    sql-engine-extrema! sql-tx-extrema! sql-extrema-take! sql-extrema-row!)
  (entry "sql-aggregate-window.rkt"
    (opaque SqlWindows) sql-windows-new sql-windows-group! sql-windows-argument! SqlWindowInput
    sql-windows-sequence! sql-windows-len sql-windows-joined sql-windows-order!
    sql-windows-bind! sql-windows-offset! sql-windows-next! sql-windows-exchange!
    sql-windows-project!)
  (entry "sql-aggregate.rkt"
    CUSTOM SqlAggSpec SqlAggResult (opaque SqlAggregates) sql-aggs-new sql-aggs-add-group!
    sql-aggs-begin sql-aggs-spec! sql-aggs-custom? sql-aggs-numeric? sql-aggs-representative
    sql-aggs-begin-row! sql-aggs-settle! sql-aggs-step! sql-aggs-reset! sql-aggs-take! sql-aggs-bind-format! sql-aggs-formats!
    sql-aggs-bind-direct! sql-aggs-default! sql-aggs-record! sql-aggs-bind-index! sql-aggs-key!
    sql-aggs-count sql-aggs-row! sql-aggs-count-row! SqlFinalize sql-aggs-weighted!)
  (entry "sql-alter-rewrite.rkt"
    sql-alter-rewrite-drop-col! sql-alter-rewrite-col! sql-alter-rewrite-add-constraint!
    sql-alter-rewrite-drop-constraint! sql-alter-rewrite-table-opt! sql-contains-ident?)
  (entry "sql-buffer.rkt"
    sql-terminate! sql-append-text! sql-append-escaped! sql-append-value! sql-expand!)
  (entry "sql-builtin.rkt"
    sql-builtin! sql-builtin-0! sql-builtin-1! sql-builtin-2! sql-builtin-3! sql-concat-2!
    ScalarCompare)
  (entry "sql-catalog.rkt"
    SqlDefinition SqlDefinitions sql-parse-definition sql-definitions-new sql-definitions-copy!
    sql-definitions-count sql-definition-at sql-definition-find sql-definition-put!
    sql-definition-drop! schema-find schema-name schema-identifier=? schema-contents)
  (entry "sql-collation.rkt"
    SqlCollations sql-collations sql-register-collation! sql-find-collation sql-field-collation
    sql-column-collation sql-missing-collation)
  (entry "sql-compile.rkt"
    SqlExprTerm SqlCompiler sql-term! sql-literal!)
  (entry "sql-enums.rkt"
    SqlEnum SqlEnums sql-enums-new sql-enums-copy! sql-enums-count sql-enums-find-id
    sql-enums-copy-name-by-id! sql-enums-drop! sql-enums-parse-and-put! sql-enums-rich-lookup
    sql-enums-rich-find-by-name sql-enums-rich-get-info sql-enums-cmp-enum-text
    sql-enums-decode-idx-key! sql-table-bind-enums! sql-enum-create-from-sql-tx!
    sql-enum-drop-stage-tx! sql-enum-alter-tx! sql-table-rewrite-enum-defaults!
    sql-enum-rewrite-cell!)
  (entry "sql-eval.rkt"
    sql-cell-integer sql-cell-real sql-truthy? sql-unary sql-arithmetic sql-cast sql-with-text
    sql-cell-length sql-match sql-concat! sql-logical)
  (entry "sql-functions.rkt"
    SqlFunctions sql-functions sql-function? sql-functions-builtin-mask sql-function-edit!
    sql-function-enter! sql-function-leave! sql-functions-close!)
  (entry "sql-hash-join.rkt"
    EquiKeyPlan (opaque SqlHashJoin) sql-hash-join-new sql-hash-join-pairs sql-hash-begin!
    sql-hash-key! sql-hash-store! sql-hash-next!)
  (entry "sql-in.rkt"
    (opaque SqlInSet) sql-in-new sql-in-add! sql-in-test! sql-in-count (opaque SqlNumbers)
    sql-numbers-new sql-numbers-add! sql-numbers-has? sql-in-numbers! SqlProbes sql-probes-new
    sql-probes-add! sql-probes-import! sql-probes-finish! sql-probe-rowid sql-probe-bounds!)
  (entry "sql-index.rkt"
    SqlPartialTerm sql-partial-terms-clone sql-partial-term-match? sql-partial-cell-match?
    sql-partial-match-row? sql-partial-mask
    SqlIndex SqlIndexes sql-index-empty sql-index-clone sql-index-parse sql-index-bind!
    sql-schema-indexes-new sql-schema-indexes-copy! sql-schema-indexes-count sql-index-at
    sql-index-on-table? sql-unique-columns! sql-unique-pk-columns! sql-table-indexes
    sql-table-clustered-idx sql-index-find sql-index-put! sql-index-drop!
    sql-index-drop-table-autos! sql-index-drop-table-non-clustered! AutoIndex LegacyChoice
    sql-index-autos! sql-index-rename!)
  (entry "sql-join-scratch.rkt"
    SqlExprVec sql-expr-vec-push! sql-expr-vec-resize! sql-expr-vec-ensure! sql-expr-vec-clear!
    SqlJoinFactsVec sql-join-facts-resize! sql-join-facts-clear! SqlJoinPushes
    sql-join-pushes-bind! sql-join-pushes-clear! SqlScratchU64 sql-scratch-u64-zero!
    sql-scratch-u64-grow! sql-scratch-u64-clear! sql-cstring-copy sql-cstring-lower
    sql-cstring-join2)
  (entry "sql-join.rkt"
    SCAN PK_LOOKUP INDEX_LOOKUP HASH_JOIN NESTED_LOOP SqlJoinSource SqlJoinEdge SqlJoinStep
    sql-order-joins! sql-stream-joins! SqlJoinPredicate SqlJoinTerms sql-join-push!
    sql-join-step! SqlJoinAccess SqlJoinAction sql-join-estimate! sql-join-action!)
  (entry "sql-key-buffer.rkt"
    SqlIndexKey index-key-release! index-key-truncate! index-key-value! index-key-enum!
    index-key-rowid! index-key-ff9! index-key-push! index-key-copy-span!
    index-key-append-prefix! index-key-compare index-key-bytes)
  (entry "sql-order.rkt"
    SqlOrder SqlCheckInterrupt sql-order-new sql-order-rule! sql-order-key! sql-order-key-sub! sql-order!
    sql-order-output! sql-order-input! sql-order-column sql-order-coll sql-order-keep!
    sql-order-trim! OrderBinding sql-order-row-width SqlOrderMoves SqlRowSwap sql-order-moves
    sql-order-source sql-order-next! sql-window-order! sql-order-project!)
  (entry "sql-parameters.rkt"
    SqlParameters sql-parameters sql-parameters-clear! sql-parameter-set! sql-parameter-zeros!)
  (entry "sql-plan-columns.rkt"
    SqlJoinPair SqlJoinNames SqlJoinLayout sql-join-names sql-join-column! sql-join-using!
    sql-join-layout! sql-join-map! sql-restore-columns! SqlJoinLookup sql-join-lookup!
    sql-join-candidate! SqlProjection SqlProjectionSlot sql-projection sql-projection-input!
    sql-projection-item! sql-projection-slot!)
  (entry "sql-plan-expr.rkt"
    SqlProjected sql-projected-name sql-name=? sql-column? sql-column-index sql-rowid-name?
    sql-integer? sql-explicit-collation sql-keeps-collation? uncollated PlanHoisted PlanOuter PlanColumn
    ScanTerm sql-walk-terms! sql-exists-terms! SqlLink sql-exists-link!
    sql-source-available? sql-inner-column? sql-scan-constant? sql-unhoisted?
    sql-expression-mask! sql-projected-order? sql-expr-same-group-ref? sql-expr-struct-eq?
    sql-expr-only-refs-table? CorrResolveFrom CorrTableHasCol sql-select-is-correlated?)
  (entry "sql-plan-meta.rkt"
    SqlIndexColumn sql-column-lossless? sql-index-coverage sql-index-coverage-pk
    sql-plan-add-column! sql-plan-add-column-sub!)
  (entry "sql-plan.rkt"
    SqlPlan sql-plan-know-value! sql-plan-know-set! sql-plan-known! sql-plan-new sql-plan-resolve! sql-plan-expr! sql-plan-retry! sql-plan-order-col!
    sql-plan-table! sql-plan-clustered! sql-plan-index! sql-plan-empty! sql-plan-point!
    sql-plan-scan! sql-plan-seek! sql-plan-probes! sql-plan-loose! sql-plan-values!
    sql-plan-value! sql-plan-values-rows! sql-plan-filter! sql-plan-remap! sql-plan-output!
    SqlPlanFacts SqlPlanRoute SqlPlanLimits sql-plan-route! sql-plan-limits! sql-plan-union!
    sql-plan-finish! sql-plan-order! SqlHashRule sql-plan-nested! sql-plan-lookup!
    sql-plan-hash! sql-plan-aggregate! sql-plan-checkpoint sql-plan-rollback!
    sql-plan-node-width sql-plan-node-preserves-rowid? sql-plan-node-cols
    sql-plan-set-top-schema! sql-plan-set-top-table-schema! sql-plan-set-right-table-schema!
    sql-plan-set-top-single-col-schema! sql-plan-set-top-cols-copy! sql-plan-take-top-schema!)
  (entry "sql-prepare.rkt"
    SqlStatementInfo sql-parameter-index SqlAuthorize SqlTempView sql-authorize SqlPrepared
    sql-prepare! sql-prepare-ex! sql-prepare-expression! sql-prepare-select! sql-prepare-table!)
  (entry "sql-queue.rkt"
    (opaque SqlQueue) sql-queue-new sql-queue-rule! sql-queue-key! sql-queue-len
    sql-queue-push! sql-queue-pop!)
  (entry "sql-range.rkt"
    SCAN_MODE_EMPTY SCAN_MODE_PK_POINT SCAN_MODE_PK_RANGE SCAN_MODE_SEC_IDX SCAN_MODE_IN_LIST
    SCAN_MODE_OR_UNION SCAN_MODE_FULL SqlScanKinds sql-scan-term! PkRange sql-pk-new
    sql-pk-bound! sql-pk-finish! sql-scan-mode sql-scan-coverage! SqlIndexCost SqlProbeCost
    SqlOrCost sql-index-better? sql-probe-better? sql-prefer-secondary? sql-or-add!
    sql-or-add-ex! sql-or-better? SqlBounds SqlRangeInfo sql-bounds-new sql-bounds-add!
    sql-bounds-merge! sql-bounds-eq-null! sql-bounds-column! sql-bounds-finish!)
  (entry "sql-resolve.rkt"
    LacksColumn sql-select-lacks? sql-view-source!)
  (entry "sql-result-columns.rkt"
    SqlResultColumns sql-columns-init! sql-columns-drop! sql-columns-cte! sql-columns-clear!
    sql-columns-restore! sql-column-name! sql-columns-qualify! sql-column-set!
    sql-columns-table! sql-columns-copy! SqlStmtColMeta SqlStmtMeta sql-stmt-meta-new
    sql-stmt-meta-push! sql-stmt-meta-set-name! sql-stmt-meta-clear! SqlScanRow
    (opaque SqlScanCollector) sql-scan-collector-push! sql-scan-collector-clear!)
  (entry "sql-results.rkt"
    SqlResultColumn SqlResultCell SqlResultRow SqlResultRows sql-results-reserve!
    sql-results-drop! sql-null-cell sql-number-cell sql-cell-bytes sql-result-buffer
    sql-result-copy sql-result-zeros sql-result-row-new sql-result-row-drop! sql-result-probe!
    sql-result-rowset sql-results-distinct! sql-results-ordered-distinct! sql-results-filter!
    sql-results-append! sql-results-transfer! sql-results-recycle! sql-results-push!
    sql-results-alloc-row! sql-results-pop! sql-results-push-empty! sql-results-push-clone!
    sql-results-clone-all! sql-results-push-pair! sql-results-push-left-vals! sql-results-put!
    sql-results-take! sql-results-swap! sql-results-limit! sql-results-sort!)
  (entry "sql-rich-types.rkt"
    RichEnumLookup RichEnumFindByName RichEnumGetInfo SUBTYPE_NONE SUBTYPE_BOOL SUBTYPE_UUID
    SUBTYPE_JSON SUBTYPE_JSONB SUBTYPE_ENUM SUBTYPE_ARRAY RICH_NONE RICH_BOOL RICH_UUID
    RICH_JSON RICH_JSONB RICH_ENUM RICH_ARRAY ELEM_ANY ELEM_INT ELEM_REAL ELEM_TEXT ELEM_BLOB
    rich-uuid-parse! rich-uuid-format! rich-uuid-v4! rich-uuid-v7! rich-val-extract-uuid!
    rich-parse-bool! rich-type-name-is-rich? rich-val-is-array? rich-array-read-count
    rich-array-pack! rich-array-decode-one! rich-array-get-1based! rich-array-compare
    rich-val-cmp-fast rich-array-hash-canonical rich-val-format-text!
    rich-json-parse-array-raw! rich-array-concat! rich-array-contains! rich-array-overlap!
    rich-array-parse-json-text! rich-coerce-col-val! rich-cast-pure! rich-cast!
    rich-eval-builtin!)
  (entry "sql-savepoints.rkt"
    SpReleaseCat DbSaveMark SavepointEntry (opaque SqlSavepoints) sql-savepoints-new
    sql-savepoints-push! sql-savepoints-mark! sql-savepoints-find sql-savepoints-is-implicit?
    sql-savepoints-pop-from! sql-savepoints-rollback-slot! SqlStmtMark (opaque SqlStmtMarks)
    sql-stmt-marks-new sql-stmt-marks-clear! sql-stmt-marks-capture! sql-stmt-marks-rollback!)
  (entry "sql-scalar.rkt"
    sql-substr-span! sql-stricmp sql-integer-op! sql-glob-nul?)
  (entry "sql-scope.rkt"
    SqlScopeHit SqlCollateSlices ScopeColBind sql-rowid-cstring? sql-scope-find-col
    sql-core-needs-join-rowids? sql-cmp-column-affinity sql-expr-affinity
    sql-expr-collation-strength sql-cmp-collation-pair sql-scalar-collation
    sql-cmp-cells-affinity)
  (entry "sql-stats.rkt"
    (opaque SqlStats) sql-stats-empty sql-stats-table! sql-stats-clustered-table!
    sql-stats-index! sql-stats-tx-index! sql-stats-estimate sql-stats-skip? sql-stats-fanout)
  (entry "sql-stream.rkt"
    SqlStream (opaque SqlHeldRow) sql-stream-hold! sql-stream-new sql-stream-publish!
    sql-stream-terminate! sql-stream-clean? sql-stream-can-rebind! sql-stream-rebind!
    sql-stream-error)
  (entry "sql-table.rkt"
    SqlTable SqlCheck SqlField SqlForeignKey sql-table sql-table-column
    sql-field-dynamic-default? sql-table-has-trigger? sql-table-triggers!
    sql-table-set-col-default!)
  (entry "sql-tree.rkt"
    SqlExpr SqlItem SqlTerm SqlWindow SqlFrom SqlCore SqlCte SqlSelect SqlUpsert SqlStatement
    sql-expression sql-expression-name SqlLiterals sql-select-zero-limit! sql-column-term
    sql-literal-offset)
  (entry "sql-value-cache.rkt"
    SqlValueText SqlOwnedValue SqlColumnCache sql-empty-text sql-copy-text sql-format-value
    sql-duplicate-value sql-cache-drop! sql-cache-clear! sql-cache-text! sql-cache-peek-text
    sql-cache-store-text! sql-cache-value!)
  (entry "sql-window.rkt"
    SqlWindowSpec SqlWindowRow sql-window-id sql-window! NTILE LAG LEAD NTH_VALUE))
