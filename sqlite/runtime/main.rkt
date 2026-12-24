#lang bedrock/package

(package sqlite/runtime
  (description "SQL scalar functions, algebraic expression rewriter, VDBE VM, OS boundary, and streaming Volcano operators")
  (deps bedrock/std sqlite/common sqlite/format sqlite/storage)
  (cone-excludes sqlite/s3 sqlite/json sqlite/grammar sqlite/search sqlite/ext sqlite/sql-core sqlite/sql-rows sqlite/sql-search sqlite/sql-plan sqlite/sql-exec sqlite/sql-write sqlite/sql-branch sqlite/sql-repl sqlite/rt sqlite/ext-abi sqlite daemon)
  (unsafe (allow "os-runtime.rkt"))
  (effects (allow
    Clock Corrupt EmitKv EmitValSpan KEmitKeySpan KEmitKvSpan KEmitValSpan KScanKeySpan
    KScanKvSpan Random ScanKvSpan Suspend TableNotFound Track))
  (import-c (allow ("os-runtime.rkt" "sqlite_os_*")))
  (exports
    (from "funcs.rkt"
      Clock Random sql-abs sql-length sql-lower sql-upper sql-substr sql-substr2 sql-trim
      sql-ltrim sql-rtrim sql-trim-space sql-ltrim-space sql-rtrim-space sql-replace sql-instr
      sql-typeof sql-ifnull sql-nullif sql-iif sql-round sql-round1 sql-sign sql-hex
      sql-unicode sql-char1 sql-append-codepoint! sql-min2 sql-max2 sql-like sql-random
      sql-unixepoch agg-count-init agg-count-step agg-count-final agg-count-star-init
      agg-count-star-step agg-count-star-final agg-sum-init agg-sum-step agg-sum-final
      agg-total-init agg-total-step agg-total-final agg-avg-init agg-avg-step agg-avg-final
      agg-min-init agg-min-step agg-min-final agg-max-init agg-max-step agg-max-final
      agg-group-concat-init agg-group-concat-step agg-group-concat-final agg-group-concat1-init
      agg-group-concat1-step agg-group-concat1-final FN_ABS FN_LENGTH FN_LOWER FN_UPPER
      FN_SUBSTR FN_TRIM FN_REPLACE FN_INSTR FN_TYPEOF FN_IFNULL FN_COALESCE FN_NULLIF FN_IIF
      FN_ROUND FN_SIGN FN_HEX FN_UNICODE FN_CHAR FN_MIN FN_LIKE FN_RANDOM FN_UNIXEPOCH FN_LTRIM
      FN_RTRIM FN_MAX AGG_COUNT AGG_COUNT_STAR AGG_SUM AGG_TOTAL AGG_AVG AGG_MIN AGG_MAX
      AGG_GROUP_CONCAT AGG_ARRAY_AGG sql-fn-is-deterministic? sql-fn-id-from-name
      sql-fn-id-from-slice sql-agg-id-from-name sql-agg-id-from-slice sql-agg-id)
    (from "rewrite.rkt"
      ExprAtom EANull EAInt EABool EACol EABoolCol PlanExpr PEAtom PEAdd PESub PEMul PEEq PELt
      PEAnd PEOr PENot atom-literal->sql-val simplify-expr-fixpoint AtomPred APTrue APFalse
      APColEqConst APColNeConst APColLtConst APColGtConst APColEqCol PlanPred PPTrue PPFalse
      PPAtom PPAnd2 PPAnd3 ScanNode SNScan SNFilter CorePlan CPScan CPFilter CPJoin CPProject
      RelPlan RPEmpty RPCore RPFilter RPLimit RPLimit2 optimize-plan-fixpoint)
    (from "volcano.rkt"
      BvExecCtx BvPlan BvStepMeta bv-new-plan bv-prog-single-col1 BvNode BvEmptyState
      BvPkPointState BvTableScanState BvIdxScanState BvInListState BvOrUnionState
      BvLooseSkipState BvFilterState BvRemapColsState BvProjectState BvLimitOffsetState
      BvDistinctState BvTopKState BvTopKEntry BvUnionAllState BvNljState BvPkInljState
      BvIdxInljState BvHashJoinState BvConstRowsState BvAggState BvAggSlot NEmpty NPkPoint
      NTableScan NIdxScan NInListScan NOrUnionScan NLooseSkip NFilter NRemapCols NProject
      NLimitOffset NDistinct NTopK NUnionAll NNlj NPkInlj NIdxInlj NHashJoin NConstRows NAgg
      bv-plan-rewind-index! bv-plan-step!))
  (entry "record-layout.rkt"
    RecordColumn RecordLayouts record-layouts-new record-layouts-steady? record-locate! record-partial record-column
    record-column-mask record-int
    record-real record-boolean record-cell NO_LAYOUT COLUMN_MISSING COLUMN_NULL COLUMN_INT COLUMN_REAL)
  (entry "aggregate-scan.rkt"
    ScanExtreme ScanAggregate IndexCorrupt IndexInterrupt SqlAggInterrupt scan-aggregate-new
    table-aggregate-row! index-aggregate-block!)
  (entry "funcs.rkt"
    Clock Random sql-abs sql-length sql-lower sql-upper sql-substr sql-substr2 sql-trim
    sql-ltrim sql-rtrim sql-trim-space sql-ltrim-space sql-rtrim-space sql-replace sql-instr
    sql-typeof sql-ifnull sql-nullif sql-iif sql-round sql-round1 sql-sign sql-hex sql-unicode
    sql-char1 sql-append-codepoint! sql-min2 sql-max2 sql-like sql-random sql-unixepoch
    agg-count-init agg-count-step agg-count-final agg-count-star-init agg-count-star-step
    agg-count-star-final agg-sum-init agg-sum-step agg-sum-final agg-total-init agg-total-step
    agg-total-final agg-avg-init agg-avg-step agg-avg-final agg-min-init agg-min-step
    agg-min-final agg-max-init agg-max-step agg-max-final agg-group-concat-init
    agg-group-concat-step agg-group-concat-final agg-group-concat1-init agg-group-concat1-step
    agg-group-concat1-final FN_ABS FN_LENGTH FN_LOWER FN_UPPER FN_SUBSTR FN_TRIM FN_REPLACE
    FN_INSTR FN_TYPEOF FN_IFNULL FN_COALESCE FN_NULLIF FN_IIF FN_ROUND FN_SIGN FN_HEX
    FN_UNICODE FN_CHAR FN_MIN FN_LIKE FN_RANDOM FN_UNIXEPOCH FN_LTRIM FN_RTRIM FN_MAX AGG_COUNT
    AGG_COUNT_STAR AGG_SUM AGG_TOTAL AGG_AVG AGG_MIN AGG_MAX AGG_GROUP_CONCAT AGG_ARRAY_AGG
    sql-fn-is-deterministic? sql-fn-id-from-name sql-fn-id-from-slice sql-agg-id-from-name
    sql-agg-id-from-slice sql-agg-id)
  (entry "os-runtime.rkt"
    sql-random-os sql-unixepoch-os call-sql-fn-0-os call-sql-fn-1-os call-sql-fn-2-os
    call-sql-fn-3-os vdbe-exec-verified-os)
  (entry "rewrite.rkt"
    ExprAtom EANull EAInt EABool EACol EABoolCol PlanExpr PEAtom PEAdd PESub PEMul PEEq PELt
    PEAnd PEOr PENot atom-literal->sql-val simplify-expr-fixpoint AtomPred APTrue APFalse
    APColEqConst APColNeConst APColLtConst APColGtConst APColEqCol PlanPred PPTrue PPFalse
    PPAtom PPAnd2 PPAnd3 ScanNode SNScan SNFilter CorePlan CPScan CPFilter CPJoin CPProject
    RelPlan RPEmpty RPCore RPFilter RPLimit RPLimit2 optimize-plan-fixpoint)
  (entry "sql-rows.rkt"
    SqlKeys sql-keys-new sql-keys-len sql-keys-push! sql-keys-push-sub! sql-copy-cell!
    OrderRule sql-key-compare sql-keys-compare sql-row-compare SqlCollate)
  (entry "sql-sets.rkt"
    (opaque SqlRowids) sql-rowids-new sql-rowids-insert! sql-rowids-has?
    (opaque SqlUniqueKeys) sql-unique-keys-new sql-duplicate-key! (opaque SqlBuckets) sql-buckets-new sql-bucket-add!
    sql-bucket-next! SqlRowSet sql-rowset-new sql-rowset-rules sql-rowset-one sql-rowset-key!
    sql-rowset-finish! sql-rowset-affinity-key! sql-rowset-next! sql-rowset-append!
    sql-rowset-reset! sql-bulk-key!)
  (entry "vm.rkt"
    VmErr VdbeVal vdbe-to-i64 SqlVdbe-Inst OP_ADD OP_LT OP_IF OP_HALT vdbe-inst-int
    SqlYieldVdbe-Inst YOP_ADD YOP_LT YOP_IF YOP_HALT verify-SqlYieldVdbe run-SqlYieldVdbe
    yvdbe-inst-int)
  (entry "volcano-expr.rkt"
    BV_TAG_INT BV_TAG_FLOAT BV_TAG_TEXT BV_TAG_BLOB BV_TAG_NULL BvNum bv-num-of BvCell BvRowBuf
    BvTableMeta BvIdxMeta BvInstr BvExprProg BvEvalState StrictIntRes IdxColDec bv-cell-null
    bv-cell-int bv-cell-real bv-cell-text bv-cell-blob bv-cell-is-null? bv-int-arithmetic
    bv-real-arithmetic bv-real-remainder bv-bitwise bv-cast-real-prefix bv-negate-int
    bv-cell-materialize! bv-rowbuf-new bv-rowbuf-reset! bv-rowbuf-with-slab bv-rowbuf-get
    bv-rowbuf-set! bv-rowbuf-ncols bv-rowbuf-set-pk-slice! bv-table-meta-empty
    bv-idx-meta-empty bv-encode-pk-row! RecordInfo bv-decode-record! bv-decode-table-slice!
    bv-decode-table-row! bv-decode-table-column! bv-idx-kbyte bv-idx-real bv-idx-col-len-at
    bv-decode-idx-col-at! bv-decode-idx-slice! bv-idx-needs-row? bv-aff-is-num?
    bv-comparison-affinity bv-aff-needs-conv? bv-tag-needs-conv? bv-apply-numeric
    bv-exact-pk bv-value-to-exact-pk bv-cmp-i64-f64-exact bv-cmp-numbers bv-cmp-bytes-sub
    bv-cell-cmp
    bv-cell-apply-affinity! bv-hash-value bv-hash-mix-step bv-key-encode-cell!
    bv-key-append-ff9! bv-expr-prog-empty BVOP_LIT BVOP_COL1 BVOP_COL2 BVOP_ROWID1 BVOP_ROWID2
    BVOP_NEG BVOP_BITNOT BVOP_NOT BVOP_IS_NULL BVOP_CAST BVOP_ADD BVOP_SUB BVOP_MUL BVOP_DIV
    BVOP_REM BVOP_BITAND BVOP_BITOR BVOP_LSHIFT BVOP_RSHIFT BVOP_CONCAT BVOP_EQ BVOP_NE BVOP_LT
    BVOP_LE BVOP_GT BVOP_GE BVOP_IS BVOP_JMP BVOP_JMP_IF_FALSE BVOP_AND_SC BVOP_AND_FIN
    BVOP_OR_SC BVOP_OR_FIN BVOP_DUP BVOP_POP BVOP_LIKE BVOP_BETWEEN BVOP_IN_START BVOP_IN_CHECK
    BVOP_IN_END BVOP_IN_SET BV_SET_NEGATED BV_SET_NULL BV_SET_EXACT BVOP_FUNC BVOP_COL1_CMP_LIT BVOP_COL1_LIKE_LIT BVOP_COL1_MOD_EQ_LIT
    BVOP_COL1_MOD_LIT)
  (entry "volcano.rkt"
    BvExecCtx BvPlan BvStepMeta bv-new-plan bv-prog-single-col1 BvNode BvEmptyState
    BvPkPointState BvTableScanState BvIdxScanState BvInListState BvOrUnionState
    BvLooseSkipState BvFilterState BvRemapColsState BvProjectState BvLimitOffsetState
    BvDistinctState BvTopKState BvTopKEntry BvUnionAllState BvNljState BvPkInljState
    BvIdxInljState BvHashJoinState BvConstRowsState BvAggState BvAggSlot NEmpty NPkPoint
    NTableScan NIdxScan NInListScan NOrUnionScan NLooseSkip NFilter NRemapCols NProject
    NLimitOffset NDistinct NTopK NUnionAll NNlj NPkInlj NIdxInlj NHashJoin NConstRows NAgg
    bv-plan-rewind-index! bv-plan-step!))
