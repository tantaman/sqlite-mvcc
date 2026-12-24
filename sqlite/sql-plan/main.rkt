#lang bedrock/package

(package sqlite/sql-plan
  (description "0-unsafe cost-based SQL query planner, join/index/OR/ordered/CTE planning, and Volcano plan compilation")
  (deps bedrock/std sqlite/common sqlite/grammar sqlite/storage sqlite/runtime sqlite/sql-core sqlite/sql-rows)
  (cone-excludes sqlite/s3 sqlite/search sqlite/sql-search sqlite/sql-exec sqlite/sql-write sqlite/sql-branch sqlite/sql-repl sqlite/rt sqlite/ext-abi sqlite daemon)
  (unsafe none)
  (effects (allow CorrResolveFrom CorrTableHasCol PlanColumn PlanHoisted PlanOuter ScanTerm ScopeColBind SqlCollate SqlLink))
  (import-c none)
  (exports
    (from "sql-plan-base.rkt"
      SqlBaseRequest SqlBasePlan BaseEmit sql-base! SCAN_MODE_COUNT)
    (from "sql-volcano-plan.rkt"
      sql-volcano-schema-table? sql-volcano-select-route! sql-volcano-ctes sql-volcano-point-probe?
      sql-volcano-note-range! sql-volcano-emit-base-node! sql-volcano-emit-ordered-node!
      sql-volcano-emit-loose-skip! sql-volcano-build-canonical-join-cols!
      sql-volcano-projection-plan! sql-volcano-join-remap! sql-volcano-join-combine!
      sql-volcano-empty-join! sql-volcano-group-finish! VJoinChild VJoinUsingErr
      VJoinBindLookup VJoinBindHash VJoinBindNested VCompoundSrcWidth)
    (from "sql-volcano-compile.rkt"
      VcSetError VcCheckPageErr VcClearErr VcGetErr VcEvalOuterExpr VcResolveTable
      VcBuildTableCols VcBindProj VcFreeProj VcProjMask VcExprMask VcProjOrderOk VcBindOutput
      VcPreHoist VcTryLooseSkip VcTryOrderedOffset VcTermReset VcTermPush VcTrySingleOrderScan
      VcOpenBaseScan VcExecSubq VcMaterializeCore VcJoinReset VcJoinSetBase VcJoinSetSubq
      VcJoinBuildCols VcJoinMasks VcJoinRunStream VcJoinEmpty VcProjectJoin VcJoinCleanup
      VcGroupLoose VcGroupFinish sql-vc-build-table-cols! sql-vc-compile-stream!))
  (entry "sql-cte-plan.rkt"
    sql-primary-order! SqlCtePlan sql-cte-plan! sql-cte-step! sql-cte-input? sql-cte-lazy?
    sql-cte-budget sql-cte-retry)
  (entry "sql-cte.rkt"
    CteEntry SqlCteScope sql-cte-scope sql-cte-begin! sql-cte-lookup sql-cte-publish!
    sql-cte-columns! sql-cte-rename! SqlRecursion sql-recursion-new sql-recursion-rule!
    sql-recursion-key! sql-recursion-accept! sql-recursion-push! sql-recursion-fifo!
    CteCollation CtePriority sql-recursion-enqueue! sql-cte-pair sql-cte-borrow!
    sql-recursion-project! sql-recursion-len sql-recursion-next! sql-recursion-finish!
    sql-recursion-bytes)
  (entry "sql-plan-base.rkt"
    SqlBaseRequest SqlBasePlan BaseEmit sql-base! SCAN_MODE_COUNT)
  (entry "sql-plan-bind.rkt"
    PlanHasUdf PlanExprKey sql-plan-bind-filter! sql-plan-bind-output! sql-plan-bind-nested!
    sql-plan-bind-lookup! sql-plan-bind-hash! sql-plan-bind-agg!)
  (entry "sql-plan-exists.rkt"
    SqlExistsSet sql-exists-set-new sql-exists-shape? sql-exists-set! ExistsTerm sql-exists-inner!)
  (entry "sql-plan-graph.rkt"
    SqlJoinGraph SqlJoinKey SqlJoinPlanStep JoinKey sql-join-graph sql-join-solve!)
  (entry "sql-plan-index.rkt"
    PrimaryRows TableRows sql-index-primary! sql-index-interval! SqlIndexSearch SqlIndexChoice
    ReadIndexSample IndexRows sql-index-choice! sql-index-join!)
  (entry "sql-plan-join.rkt"
    SqlJoinInput SqlJoinShape sql-join-shape! JoinProjection JoinOrder JoinScan JoinProjected)
  (entry "sql-plan-or.rkt"
    OrUnionPlan SqlOrBranch SqlOrInfo VisitBranch sql-or-visit sql-or-info!)
  (entry "sql-plan-order.rkt"
    SqlIndexOrder sql-index-direction sql-order-full! sql-order-range! sql-order-selective?
    sql-order-prefer-table?)
  (entry "sql-plan-ordered.rkt"
    SqlOrderRequest SqlOrderedPlan OrderedLimits OrderedEmit sql-ordered-candidate?
    sql-projection-mask sql-ordered!)
  (entry "sql-plan-pipeline.rkt"
    SqlPipelineSource SqlPipelineLookup SqlPipelineStep SqlPipeline SqlPipelineCache
    sql-join-bounds! sql-pipeline! sql-pipeline-bind! sql-pipeline-cache! sql-pipeline-valid?)
  (entry "sql-plan-predicate.rkt"
    (opaque SqlPredicates) PredicateId PrimaryInteger BoundValue SqlBoundColumn
    sql-primary-column? sql-integer-bound! sql-bound-cell! sql-constant-affinity)
  (entry "sql-plan-probe.rkt"
    InListPlan SqlProbeFacts ProbeInfo ProbeImport)
  (entry "sql-plan-scan.rkt"
    SqlScanOrder ScanShadow sql-scan-order! sql-scan-join)
  (entry "sql-plan-source.rkt"
    SqlPlanSource sql-source-owner sql-source-shadows? sql-source-mask! sql-source-predicates!
    sql-source-pipeline! SourceOuterType SqlOperand sql-source-lookup!)
  (entry "sql-plan-steps.rkt"
    SqlJoinOperator sql-join-stream! JoinFacts JoinEstimate JoinMerge JoinPrimary JoinIndex
    JoinRows JoinCombine JoinRemap JoinFilter)
  (entry "sql-volcano-compile.rkt"
    VcSetError VcCheckPageErr VcClearErr VcGetErr VcEvalOuterExpr VcResolveTable
    VcBuildTableCols VcBindProj VcFreeProj VcProjMask VcExprMask VcProjOrderOk VcBindOutput
    VcPreHoist VcTryLooseSkip VcTryOrderedOffset VcTermReset VcTermPush VcTrySingleOrderScan
    VcOpenBaseScan VcExecSubq VcMaterializeCore VcJoinReset VcJoinSetBase VcJoinSetSubq
    VcJoinBuildCols VcJoinMasks VcJoinRunStream VcJoinEmpty VcProjectJoin VcJoinCleanup
    VcGroupLoose VcGroupFinish sql-vc-build-table-cols! sql-vc-compile-stream!)
  (entry "sql-volcano-plan.rkt"
    sql-volcano-schema-table? sql-volcano-select-route! sql-volcano-ctes sql-volcano-point-probe?
    sql-volcano-note-range! sql-volcano-emit-base-node! sql-volcano-emit-ordered-node!
    sql-volcano-emit-loose-skip! sql-volcano-build-canonical-join-cols!
    sql-volcano-projection-plan! sql-volcano-join-remap! sql-volcano-join-combine!
    sql-volcano-empty-join! sql-volcano-group-finish! VJoinChild VJoinUsingErr VJoinBindLookup
    VJoinBindHash VJoinBindNested VCompoundSrcWidth))
