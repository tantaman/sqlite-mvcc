#lang bedrock/package

(package sqlite/sql-search
  (description "0-unsafe SQL hybrid FTS + vector search functions, search cache/engine, and search predicate matcher")
  (deps bedrock/std sqlite/common sqlite/json sqlite/grammar sqlite/storage sqlite/search sqlite/runtime sqlite/sql-core)
  (cone-excludes sqlite/s3 sqlite/sql-rows sqlite/sql-plan sqlite/sql-exec sqlite/sql-write sqlite/sql-branch sqlite/sql-repl sqlite/rt sqlite/ext-abi sqlite daemon)
  (unsafe none)
  (effects (allow Conflict PlanHoisted TableNotFound))
  (import-c none)
  (exports
    (from "sql-search-engine.rkt"
      (opaque SqlSearchCache) SqlVecHitList sql-search-cache-new sql-search-cat-find-index
      sql-fts-row-tx-op! sql-fts-row-build-add! sql-vec-row-tx-insert! sql-vec-row-tx-delete!
      sql-vec-row-ivf-add! sql-fts-run-and-cache-tx! sql-fts-run-and-cache-eng!
      sql-vec-search-raw-tx! sql-vec-search-raw-eng! sql-vec-run-and-cache-tx!
      sql-vec-run-and-cache-eng! sql-vec-find-any-k-lookup sql-vec-exact-row-dist-tx!
      sql-vec-exact-row-dist-eng! sql-vec-prefilter-score-and-transfer! sql-vec-hitlist-new)
    (from "sql-search-sql.rkt"
      SqlSearchPredInfo SearchSetError SearchCheckPageErr SearchLookupIndex SearchIndexMetaName
      SearchEvalExpr SearchEvalWhere SearchProbeRelPlan SearchRunPrefilterScan SearchGetRow
      SearchPrefetchRowids SearchRunFts SearchRunVec SearchRunVecRaw SearchVecInfo
      SearchPrefilterScore SearchDetectPredAt SearchEvalPredArgAt SearchPredMaskAt
      SearchFuncRunFts SearchFuncRunVec sql-search-detect-pred! sql-search-eval-pred-arg!
      sql-search-try-scan-table! sql-search-eval-pure-func! sql-search-eval-func!)
    (from "sql-vec-funcs.rkt"
      VecCacheHit vec-hits-sort-by-rowid! vec-hits-sort-by-dist! vec-hits-lookup-rowid
      vec-eval-pure-2-fast! vec-eval-pure-func!)
    (from "sql-fts-funcs.rkt"
      fts-eval-pure-func!))
  (entry "sql-fts-funcs.rkt"
    fts-eval-pure-func!)
  (entry "sql-search-engine.rkt"
    (opaque SqlSearchCache) SqlVecHitList sql-search-cache-new sql-search-cat-find-index
    sql-fts-row-tx-op! sql-fts-row-build-add! sql-vec-row-tx-insert! sql-vec-row-tx-delete!
    sql-vec-row-ivf-add! sql-fts-run-and-cache-tx! sql-fts-run-and-cache-eng!
    sql-vec-search-raw-tx! sql-vec-search-raw-eng! sql-vec-run-and-cache-tx!
    sql-vec-run-and-cache-eng! sql-vec-find-any-k-lookup sql-vec-exact-row-dist-tx!
    sql-vec-exact-row-dist-eng! sql-vec-prefilter-score-and-transfer! sql-vec-hitlist-new)
  (entry "sql-search-sql.rkt"
    SqlSearchPredInfo SearchSetError SearchCheckPageErr SearchLookupIndex SearchIndexMetaName
    SearchEvalExpr SearchEvalWhere SearchProbeRelPlan SearchRunPrefilterScan SearchGetRow
    SearchPrefetchRowids SearchRunFts SearchRunVec SearchRunVecRaw SearchVecInfo
    SearchPrefilterScore SearchDetectPredAt SearchEvalPredArgAt SearchPredMaskAt
    SearchFuncRunFts SearchFuncRunVec sql-search-detect-pred! sql-search-eval-pred-arg!
    sql-search-try-scan-table! sql-search-eval-pure-func! sql-search-eval-func!)
  (entry "sql-vec-funcs.rkt"
    VecCacheHit vec-hits-sort-by-rowid! vec-hits-sort-by-dist! vec-hits-lookup-rowid
    vec-eval-pure-2-fast! vec-eval-pure-func!))
